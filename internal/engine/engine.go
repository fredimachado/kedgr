package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/distribution/reference"
	"io"
	"kedgr/internal/api"
	"kedgr/internal/dockername"
	"kedgr/internal/logctx"
	"kedgr/internal/metrics"
	"kedgr/internal/nodeproto"
	"kedgr/internal/observation"
	"kedgr/internal/strictjson"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// dialFunc opens one connection to Docker. The HTTP client and an exec or attach session both use it.
type dialFunc func(ctx context.Context) (net.Conn, error)

// Engine is the agent's view of Docker: the cluster's manager, and the host of each server, which it hands out only by the
// server's name through Hosts. It is no Host itself. Assemble builds it.
type Engine struct {
	cluster Cluster
	hosts   *Hosts
}

// client is one connection to a Docker daemon's API. The manager and the daemon of the agent's server share it.
type client struct {
	http *http.Client
	// streams sends a registered server's long streams, such as a followed log: it has no total timeout, and bounds only
	// the wait for the answer's headers (remoteHeaderTimeout). The agent's own client has none, and streams with untimed.
	streams *http.Client
	// dial opens every connection to Docker: the HTTP client's and an exec or attach session's.
	dial dialFunc
	// token is the node token of a registered server's client, which upgrade sends on its raw connection; the HTTP client's
	// authTransport sends it on every other request. The agent's own client has none.
	token []byte
	// owned caches remote Compose ownership answers by container ID (owned=true = node accepted; owned=false = node
	// refused 403 scope, tagged with the container's Compose project so a successful deploy or adoption of that project
	// on this host drops its cached refusals). ownedEpoch tracks per-project invalidations so an in-flight refusal never
	// overwrites a concurrent adopt/deploy. Entries absent from the latest container list are evicted; errors are never cached.
	ownedMu    sync.Mutex
	owned      map[string]ownedEntry
	ownedEpoch map[string]uint64
}

type ownedEntry struct {
	owned   bool
	project string
}

// manager is the Swarm manager API of the agent's cluster, which the agent's daemon serves.
type manager struct {
	*client
	// hub reads Docker's event feed for the callers of Watch. It is set by NewEventHub before anything watches; nil means no
	// events, and callers poll.
	hub *EventHub
}

// daemon is one server's Docker daemon: its containers, images, volumes and its own state.
type daemon struct {
	*client
	// compose runs the Compose commands of the agent's own Host; UseCompose sets it. A registered server's Host has none.
	compose *Compose
}

// localDaemon is the Host of the agent's own Docker daemon. It embeds *daemon and adds local-only methods (such as
// TagImage) that never cross kedgr node, keeping remote hosts and nodeproto.Routes unchanged.
type localDaemon struct {
	*daemon
}

var (
	_ Cluster = (*manager)(nil)
	_ Host    = (*daemon)(nil)
	_ Host    = localDaemon{}
)

// agentServerName names the agent's server in an Engine built without New, as the tests of this package build one.
const agentServerName = "agent"

// inspectWorkers is the number of concurrent container inspects in FillReplicaDetails.
// It also sizes the idle connection pool per host so each worker can reuse a
// connection. The metrics collector's four concurrent stats calls fit within it too.
const inspectWorkers = 8

// New builds the Engine of the agent server's Docker socket, the server being named server, and of the servers registered
// when the agent started.
func New(socket, server string, remotes []Remote) *Engine {
	if socket == "" {
		socket = "/var/run/docker.sock"
	}
	e := engineOf(dialClient(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}), server)
	e.hosts.remotes = make(map[string]*daemon, len(remotes))
	for _, r := range remotes {
		e.hosts.remotes[r.NodeID] = newRemoteHost(r, nil)
	}
	return e
}

// Assemble is the Engine of the cluster c and the hosts hs. It gives hs the cluster's node list, which names the server of
// each node, so it is called once, before hs is used.
func Assemble(c Cluster, hs *Hosts) *Engine {
	if c != nil && hs != nil {
		hs.nodes = c.Nodes
	}
	return &Engine{cluster: c, hosts: hs}
}

// Cluster is the engine's Swarm manager API. A nil Engine has none.
func (e *Engine) Cluster() Cluster {
	if e == nil {
		return nil
	}
	return e.cluster
}

// Hosts is the engine's lookup of each server's Docker host.
func (e *Engine) Hosts() *Hosts {
	if e == nil {
		return nil
	}
	return e.hosts
}

// dialClient is the client whose connections come from dial. Tests in this package pass a TCP loopback dialer.
func dialClient(dial dialFunc) *client {
	return &client{http: &http.Client{Transport: dialTransport(dial), Timeout: 5 * time.Second}, dial: dial}
}

// untimed is e's HTTP client without its timeout, for a stream or a request under the caller's deadline. It keeps the
// transport and the redirect rule.
func (e *client) untimed() *http.Client {
	return &http.Client{Transport: e.http.Transport, CheckRedirect: e.http.CheckRedirect}
}

// streaming is the client of a stream that only its context ends: a registered server's streams client, which bounds the
// wait for the node's answer, or the agent's own untimed client.
func (e *client) streaming() *http.Client {
	if e.streams != nil {
		return e.streams
	}
	return e.untimed()
}

// dialTransport is the HTTP transport whose connections come from dial.
func dialTransport(dial dialFunc) *http.Transport {
	return &http.Transport{Proxy: nil, MaxIdleConnsPerHost: inspectWorkers, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx)
	}}
}

// engineOf is the Engine whose manager and the daemon of its one server, named server or else "agent", both use c.
func engineOf(c *client, server string) *Engine {
	server = cmp.Or(server, agentServerName)
	return Assemble(&manager{client: c}, &Hosts{agent: server, byName: map[string]Host{server: localDaemon{daemon: &daemon{client: c}}}})
}
func (e *client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://docker"+func() string {
		if path == "/version" {
			return ""
		}
		return "/v1.44"
	}()+path, nil)
	if err != nil {
		return err
	}
	resp, err := doDocker(e.http, req)
	if err != nil {
		return e.transportError(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return e.statusError(resp)
	}
	// The whole body is the answer: decodeAnswer refuses anything after its one value (r2 F8).
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		return e.parseError(ctx, err)
	}
	if err := decodeAnswer(answer, out); err != nil {
		return e.parseError(ctx, err)
	}
	return nil
}

// errNotAList is a Docker answer to a list request that is not a JSON array.
var errNotAList = errors.New("Docker list answer is not an array") //nolint:staticcheck // Docker is a proper name.

// decodeAnswer decodes a Docker answer, the whole body, into out. Both decoders read every answer through it. The body
// must be exactly one JSON value, with only whitespace around it, as json.Unmarshal requires: []null or [] followed by
// anything else is malformed (r2 F8). When out is a slice, the value must be a JSON array. null would decode as an empty
// list and pass a malformed answer off as "nothing there" (r1 F6).
func decodeAnswer(b []byte, out any) error {
	if t := reflect.TypeOf(out); t != nil && t.Kind() == reflect.Pointer && t.Elem().Kind() == reflect.Slice && t.Elem().Elem().Kind() != reflect.Uint8 {
		if trimmed := bytes.TrimLeft(b, " \t\r\n"); len(trimmed) == 0 || trimmed[0] != '[' {
			return errNotAList
		}
	}
	return json.Unmarshal(b, out)
}

// StatusError is a Docker answer other than success. NotKedgrs marks a kedgr node's 403 scope refusal: the object exists,
// and it is not Kedgr's, so a reader treats it as one it cannot see.
type StatusError struct {
	Code      int
	NotKedgrs bool
}

// statusError is resp, an answer other than success, as a StatusError. Only a registered server's node has a scope rule,
// so only a client with a node token reads the body for it. The caller closes the body.
func (e *client) statusError(resp *http.Response) *StatusError {
	return &StatusError{Code: resp.StatusCode, NotKedgrs: e.token != nil && resp.StatusCode == http.StatusForbidden && scopeRefusal(resp.Body)}
}

// maxRefusal bounds the refusal body read from a kedgr node.
const maxRefusal = 256

// scopeRefusal reports whether body is a kedgr node's refusal with the scope fault.
func scopeRefusal(body io.Reader) bool {
	b, err := io.ReadAll(io.LimitReader(body, maxRefusal+1))
	var refusal nodeproto.ErrorBody
	return err == nil && len(b) <= maxRefusal && strictjson.Unmarshal(b, &refusal) == nil && refusal.Fault == nodeproto.FaultScope
}

// composeOwnershipCandidate reports whether a remote container without Kedgr's scope labels is a Compose container whose
// ownership the node must confirm via ScopeContainer inspect.
func composeOwnershipCandidate(c container) bool {
	return !nodeproto.Kedgrs(c.Labels) && ValidComposeProject(c.Labels["com.docker.compose.project"])
}

type ownershipResult struct {
	cache   bool
	owned   bool
	inspect *inspect
}

// checkComposeOwnership resolves remote Compose ownership for candidates (each from cs, with no Kedgr scope labels),
// caching positive answers and project-tagged 403 scope refusals by container ID and evicting cache entries absent from
// cs. Cache misses are inspected concurrently up to inspectWorkers, failing closed on any error other than 403 scope or
// 404 (errors are never cached). It returns the owned ID set and the fresh inspect payloads fetched on cache misses so
// ReplicaInventory can reuse them for ps details.
func (e *client) checkComposeOwnership(ctx context.Context, cs []container, candidates []container) (map[string]bool, map[string]*inspect, error) {
	if e.token == nil {
		return nil, nil, nil
	}
	present := make(map[string]struct{}, len(cs))
	for _, c := range cs {
		present[c.ID] = struct{}{}
	}
	type ownershipMiss struct {
		id         string
		project    string
		startEpoch uint64
	}
	owned := make(map[string]bool, len(candidates))
	var misses []ownershipMiss
	seenMiss := make(map[string]struct{}, len(candidates))
	e.ownedMu.Lock()
	for id := range e.owned {
		if _, ok := present[id]; !ok {
			delete(e.owned, id)
		}
	}
	for _, c := range candidates {
		if !nodeproto.ValidID(nodeproto.ScopeContainer, c.ID) {
			continue
		}
		if entry, ok := e.owned[c.ID]; ok {
			if entry.owned {
				owned[c.ID] = true
			}
			continue
		}
		if _, dup := seenMiss[c.ID]; !dup {
			seenMiss[c.ID] = struct{}{}
			proj := c.Labels["com.docker.compose.project"]
			misses = append(misses, ownershipMiss{id: c.ID, project: proj, startEpoch: e.ownedEpoch[proj]})
		}
	}
	e.ownedMu.Unlock()
	if len(misses) == 0 {
		return owned, nil, nil
	}
	ictx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make([]ownershipResult, len(misses))
	jobs := make(chan int)
	var (
		wg       sync.WaitGroup
		once     sync.Once
		firstErr error
	)
	workers := min(inspectWorkers, len(misses))
	for range workers {
		wg.Go(func() {
			for idx := range jobs {
				id := misses[idx].id
				var d *inspect
				err := e.get(ictx, "/containers/"+url.PathEscape(id)+"/json", &d)
				if err != nil {
					var status *StatusError
					if errors.As(err, &status) && status.NotKedgrs {
						results[idx] = ownershipResult{cache: true, owned: false}
						continue
					}
					if errors.As(err, &status) && status.Code == 404 {
						continue
					}
					once.Do(func() {
						firstErr = err
						cancel()
					})
					continue
				}
				if d == nil || d.ID != id {
					once.Do(func() {
						firstErr = &remoteError{message: errInvalidResponse.Error(), cause: errInvalidResponse}
						cancel()
					})
					continue
				}
				results[idx] = ownershipResult{cache: true, owned: true, inspect: d}
			}
		})
	}
	for i := range misses {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return nil, nil, firstErr
	}
	inspected := make(map[string]*inspect, len(misses))
	e.ownedMu.Lock()
	if e.owned == nil {
		e.owned = make(map[string]ownedEntry, len(misses))
	}
	for i, m := range misses {
		if results[i].cache {
			if results[i].owned {
				e.owned[m.id] = ownedEntry{owned: true, project: m.project}
			} else if e.ownedEpoch[m.project] == m.startEpoch {
				e.owned[m.id] = ownedEntry{owned: false, project: m.project}
			}
		}
		if results[i].owned {
			owned[m.id] = true
			inspected[m.id] = results[i].inspect
		}
	}
	e.ownedMu.Unlock()
	return owned, inspected, nil
}

// invalidateComposeRefusals drops every cached scope refusal for project on this host and advances its epoch so an
// in-flight refusal from before a successful deploy or adoption cannot re-populate the cache.
func (e *client) invalidateComposeRefusals(project string) {
	if project == "" {
		return
	}
	e.ownedMu.Lock()
	if e.ownedEpoch == nil {
		e.ownedEpoch = make(map[string]uint64)
	}
	e.ownedEpoch[project]++
	for id, entry := range e.owned {
		if !entry.owned && entry.project == project {
			delete(e.owned, id)
		}
	}
	e.ownedMu.Unlock()
}

func (e *StatusError) Error() string { return fmt.Sprintf("Docker API status %d", e.Code) }

// PublishedPort is a port that a running container publishes on the host: the host address it is bound to, the host port,
// the protocol, and the validated container name and image repository when Docker supplies usable values.
type PublishedPort struct {
	IP         string
	PublicPort uint16
	Type       string
	Container  string `json:"-"`
	Image      string `json:"-"`
}

// PublishedPorts returns the ports that the running containers publish on the host. A port that a container exposes without
// publishing has no PublicPort, and is left out.
func (e *daemon) PublishedPorts(ctx context.Context) ([]PublishedPort, error) {
	var containers []struct {
		Names   json.RawMessage
		Image   json.RawMessage
		ImageID json.RawMessage
		Ports   []PublishedPort
	}
	if err := e.get(ctx, "/containers/json", &containers); err != nil {
		return nil, err
	}
	var out []PublishedPort
	for _, c := range containers {
		name, image := portPublisher(c.Names, c.Image, c.ImageID)
		for _, p := range c.Ports {
			if p.PublicPort != 0 {
				p.Container, p.Image = name, image
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// portPublisher extracts a validated canonical container name and familiar image repository from one Docker container list
// entry. Each field is dropped independently when absent, mistyped, invalid or an image identifier; raw values and parser
// errors are never returned.
func portPublisher(names, image, imageID json.RawMessage) (string, string) {
	var name, repository string
	var candidates []string
	if json.Unmarshal(names, &candidates) == nil {
		candidate := canonicalName(candidates, "")
		if dockername.Valid(candidate) {
			name = candidate
		}
	}

	var raw, id string
	if json.Unmarshal(imageID, &id) != nil {
		id = ""
	}
	if json.Unmarshal(image, &raw) == nil && raw != "" &&
		!strings.HasPrefix(id, raw) &&
		!strings.HasPrefix(strings.TrimPrefix(id, "sha256:"), raw) {
		ref, err := reference.ParseAnyReference(raw)
		if named, ok := ref.(reference.Named); err == nil && ok {
			repository = reference.FamiliarName(named)
		}
	}
	return name, repository
}

type container struct {
	ID, Image, State, Status string
	Labels                   map[string]string
}

// ExitCodeFromStatus reads the exit code from the status Docker's container list gives an exited container, such as
// "Exited (137) 2 minutes ago". Any other status reports false.
func ExitCodeFromStatus(status string) (int, bool) {
	const prefix = "Exited ("
	if !strings.HasPrefix(status, prefix) {
		return 0, false
	}
	rest := status[len(prefix):]
	end := strings.IndexByte(rest, ')')
	if end < 0 {
		return 0, false
	}
	code, err := strconv.Atoi(rest[:end])
	if err != nil || code < 0 {
		return 0, false
	}
	return code, true
}

type service struct {
	ID   string
	Spec struct {
		Name string
		Mode struct {
			Replicated *struct{ Replicas uint64 }
			Global     *struct{}
		}
	}
	ServiceStatus *ServiceStatus
}
type task struct {
	ID, ServiceID, NodeID, DesiredState string
	Slot                                uint64
	// Spec holds the service's environment values: compare it in memory, never log or return it.
	Spec   json.RawMessage
	Status struct {
		State           string
		ContainerStatus struct{ ContainerID string }
	}
}

// taskGroup names the tasks that replace each other: those of one slot of a service, or of one node for a global service,
// whose tasks have no slot. Only tasks of one spec group together, so a deploy or a restart starts the count again.
type taskGroup struct {
	service string
	slot    uint64
	node    string
	spec    string
}

func groupOf(t task) taskGroup {
	g := taskGroup{service: t.ServiceID, slot: t.Slot, spec: string(t.Spec)}
	if t.Slot == 0 {
		g.node = t.NodeID
	}
	return g
}

// endedByThemselves counts, per group, the tasks that ended without Swarm stopping them.
func endedByThemselves(tasks []task) map[taskGroup]int {
	ended := map[taskGroup]int{}
	for _, t := range tasks {
		switch t.Status.State {
		case "failed", "rejected", "complete":
			ended[groupOf(t)]++
		}
	}
	return ended
}

type inspect struct {
	ID           string `json:"Id"`
	RestartCount int
	State        struct {
		OOMKilled           bool
		Running, Restarting bool
		StartedAt           string
		Health              *struct{ Status string }
	}
}

// AppsOption changes how Apps reads.
type AppsOption struct {
	resolver *Resolver
	coverage map[string]observation.Observation[struct{}]
}

// Through has Apps look its servers up through r, so the rest of the caller's request reuses those lookups: a server
// Apps reached, or failed to reach, answers the same way afterwards.
func Through(r *Resolver) AppsOption { return AppsOption{resolver: r} }

// ComposeInventoryUnavailable is why the Compose apps of a server that Apps could not read cannot be judged.
const ComposeInventoryUnavailable = "Compose server inventory unavailable"

// WithAppCoverage has Apps record in coverage, an empty map the caller makes for this one call, which servers it read: Seen
// for a server whose inventory and details were all read, an empty inventory included, and Unknown for one that failed. A
// server Apps did not try has no entry, whose zero Observation is unknown too. When Apps fails, coverage stays empty.
func WithAppCoverage(coverage map[string]observation.Observation[struct{}]) AppsOption {
	return AppsOption{coverage: coverage}
}

// Apps lists the Swarm services and Compose projects of the cluster, each replica with its container's details as the host
// that runs it reports them. It reads the agent's own server and every server registered with a kedgr node. A task with no
// node yet, or on a node the cluster no longer lists, keeps its replica without a server and without details; a task on a
// node without a registered server keeps its server and has no details. The nodes are listed at most once, and only when a
// server is registered or a task runs elsewhere.
//
// Every local read comes first, on ctx: the containers of each server whose Host the lookup holds itself, the cluster's
// services, the node list, and those servers' container details. The registered servers are then read at once, each on
// its own, under remoteContext, a child of ctx that ends before it: a server that stalls uses up only that share, never
// another server's read, and never the time the caller's own reads after Apps need. A registered server that fails, at
// its hello, its inventory or its details, leaves its Swarm replicas without details and its Compose replicas out of the
// answer, and gets one log line. The agent's own server failing is Apps' error.
//
// Apps looks its servers up through a Resolver of its own, or through the caller's with Through. WithAppCoverage tells the
// caller which servers the answer leaves out.
func (e *Engine) Apps(ctx context.Context, opts ...AppsOption) ([]api.App, error) {
	hs := e.Hosts()
	nodes := hs.Resolver()
	coverage := map[string]observation.Observation[struct{}]{}
	for _, o := range opts {
		if o.resolver != nil {
			nodes = o.resolver
		}
		if o.coverage != nil {
			coverage = o.coverage
		}
	}
	failed := map[string]bool{}
	// fail decides a server's failure: the agent's own is the error, any other server is left out and logged.
	fail := func(server string, err error) error {
		if server == hs.agent {
			return err
		}
		failed[server] = true
		logctx.From(ctx, nil).WarnContext(ctx, "server unavailable for apps", "server", server)
		return nil
	}
	hosts := map[string]Host{}
	inventories := map[string]HostReplicas{}
	local := hs.localServers()
	for _, server := range local {
		h, err := nodes.Host(ctx, server)
		if err == nil {
			hosts[server] = h
			inventories[server], err = h.ReplicaInventory(ctx)
		}
		if err != nil {
			if err = fail(server, err); err != nil {
				return nil, err
			}
		}
	}
	swarm, taskNodes, err := e.cluster.SwarmApps(ctx)
	if err != nil {
		return nil, err
	}
	servers, err := nodes.appServers(ctx)
	if err != nil {
		return nil, err
	}
	// Each Swarm replica on a known node gets its server now, from the one node list, and goes to that server's list. The
	// slice does not grow after this, so the pointers stay valid, and each server's reads touch only its own replicas.
	placed := map[string][]*api.Replica{}
	for i := range swarm {
		a := &swarm[i]
		for ri := range a.Roles {
			for pi := range a.Roles[ri].Replicas {
				r := &a.Roles[ri].Replicas[pi]
				node := taskNodes[r.TaskID]
				if node == "" {
					continue
				}
				server, err := nodes.serverOf(ctx, node)
				var unknown *UnknownNodeError
				if errors.As(err, &unknown) {
					continue
				}
				if err != nil {
					return nil, err
				}
				r.Server = server
				placed[server] = append(placed[server], r)
			}
		}
	}
	for _, server := range local {
		if failed[server] {
			continue
		}
		inv := inventories[server]
		if err := fillServer(ctx, hosts[server], server, placed[server], &inv); err != nil {
			if err = fail(server, err); err != nil {
				return nil, err
			}
		}
	}
	remote := slices.DeleteFunc(slices.Clone(servers), func(s string) bool { return slices.Contains(local, s) })
	read := readRemoteServers(ctx, nodes, remote, placed)
	for i, server := range remote {
		if read[i].err != nil {
			fail(server, read[i].err) //nolint:errcheck // fail records a registered server's failure and answers nil.
			continue
		}
		inventories[server] = read[i].inv
	}
	apps := map[string]*api.App{}
	for i := range swarm {
		apps["swarm:"+swarm[i].Ref.Name] = &swarm[i]
	}
	// No error is returned after this point, so coverage is written only for an answer the caller gets.
	for _, server := range servers {
		if failed[server] {
			coverage[server] = observation.Unknown[struct{}](ComposeInventoryUnavailable)
			continue
		}
		coverage[server] = observation.Seen(struct{}{})
		for _, c := range inventories[server].Compose {
			addComposeApp(apps, c)
		}
	}
	out := make([]api.App, 0, len(apps))
	for _, a := range apps {
		sort.Slice(a.Roles, func(i, j int) bool { return a.Roles[i].Name < a.Roles[j].Name })
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref.Kind+out[i].Ref.Name < out[j].Ref.Kind+out[j].Ref.Name })
	return out, nil
}

// remoteAppsTimeout bounds Apps' reads on the registered servers for a caller whose context has no deadline.
const remoteAppsTimeout = 5 * time.Second

// historyLimitTimeout bounds the read of the task history limit, which the answer can do without.
const historyLimitTimeout = time.Second

// remoteContext is the context of Apps' reads on the registered servers, and of its other reads that must leave the caller
// time: a child of ctx that ends at half of what is left of ctx's deadline, or after remoteAppsTimeout without one. The
// caller keeps the other half for its reads after Apps.
func remoteContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithTimeout(ctx, time.Until(deadline)/2)
	}
	return context.WithTimeout(ctx, remoteAppsTimeout)
}

// remoteRead is one registered server's inventory with its details filled, or why it could not be read.
type remoteRead struct {
	inv HostReplicas
	err error
}

// readRemoteServers reads every registered server in servers at once, one goroutine each, under one remoteContext, and
// joins them all before it returns: each answer is at the server's index. A goroutine writes only its own answer and the
// Swarm replicas placed on its own server.
func readRemoteServers(ctx context.Context, nodes *Resolver, servers []string, placed map[string][]*api.Replica) []remoteRead {
	rctx, cancel := remoteContext(ctx)
	defer cancel()
	out := make([]remoteRead, len(servers))
	var wg sync.WaitGroup
	for i, server := range servers {
		swarm := placed[server]
		wg.Go(func() {
			h, err := nodes.Host(rctx, server)
			if err == nil {
				out[i].inv, err = h.ReplicaInventory(rctx)
			}
			if err == nil {
				err = fillServer(rctx, h, server, swarm, &out[i].inv)
			}
			out[i].err = err
		})
	}
	wg.Wait()
	return out
}

// fillServer fills the details of the replicas server runs: swarm, its Swarm replicas, and the Compose replicas of its
// inventory inv. The details are filled into copies and kept only when every inspect succeeds, so a failed server's
// replicas read as if it had none.
func fillServer(ctx context.Context, h Host, server string, swarm []*api.Replica, inv *HostReplicas) error {
	var targets []*api.Replica
	type prefilled struct {
		r *api.Replica
		d *inspect
	}
	var reused []prefilled
	for _, r := range swarm {
		if r.ContainerID == "" {
			r.ContainerID = inv.TaskContainers[r.TaskID]
		}
		targets = append(targets, r)
	}
	for ci := range inv.Compose {
		for ri := range inv.Compose[ci].Roles {
			for pi := range inv.Compose[ci].Roles[ri].Replicas {
				r := &inv.Compose[ci].Roles[ri].Replicas[pi]
				r.Server = server
				if d := inv.inspected[r.ContainerID]; d != nil {
					reused = append(reused, prefilled{r: r, d: d})
					continue
				}
				targets = append(targets, r)
			}
		}
	}
	if len(targets) > 0 {
		filled := make([]api.Replica, len(targets))
		copies := make([]*api.Replica, len(filled))
		for i, r := range targets {
			filled[i], copies[i] = *r, &filled[i]
		}
		if err := h.FillReplicaDetails(ctx, copies); err != nil {
			return err
		}
		for i, r := range targets {
			*r = filled[i]
		}
	}
	for _, item := range reused {
		applyInspect(item.r, item.d)
	}
	return nil
}

// addComposeApp adds one host's Compose app to apps, joining the roles of a project another host also runs.
func addComposeApp(apps map[string]*api.App, c api.App) {
	key := "compose:" + c.Ref.Name
	a := apps[key]
	if a == nil {
		apps[key] = &c
		return
	}
	for _, role := range c.Roles {
		i := slices.IndexFunc(a.Roles, func(r api.Role) bool { return r.Name == role.Name })
		if i < 0 {
			a.Roles = append(a.Roles, role)
			continue
		}
		a.Roles[i].Running += role.Running
		a.Roles[i].Replicas = append(a.Roles[i].Replicas, role.Replicas...)
	}
}

// SwarmApps lists each service with its active tasks, as replicas without container details, and the node ID of each listed
// task. A task that Swarm has not placed yet has an empty node ID.
func (e *manager) SwarmApps(ctx context.Context) ([]api.App, map[string]string, error) {
	var ss []service
	if err := e.get(ctx, "/services?status=true", &ss); err != nil {
		var info struct {
			Swarm struct{ ControlAvailable bool }
		}
		if x := e.get(ctx, "/info", &info); x != nil {
			return nil, nil, x
		}
		if !info.Swarm.ControlAvailable {
			return nil, nil, api.NewError(http.StatusServiceUnavailable, api.CodeSwarmManagerUnavailable, "swarm manager unavailable", err)
		}
		return nil, nil, err
	}
	var tasks []task
	if len(ss) > 0 {
		if err := e.get(ctx, "/tasks", &tasks); err != nil {
			return nil, nil, err
		}
	}
	apps := make([]api.App, 0, len(ss))
	nodes := map[string]string{}
	ended := endedByThemselves(tasks)
	var restarted []*api.TaskRestarts
	for _, s := range ss {
		a := api.App{Ref: api.AppRef{Kind: "swarm", Name: s.Spec.Name}, ServiceID: s.ID, Roles: []api.Role{{Name: s.Spec.Name, Replicas: []api.Replica{}}}}
		if s.Spec.Mode.Replicated != nil {
			a.Roles[0].Desired = &s.Spec.Mode.Replicated.Replicas
		} else if s.ServiceStatus != nil {
			desired := s.ServiceStatus.DesiredTasks
			a.Roles[0].Desired = &desired
		}
		a.Roles[0].EveryServer = s.Spec.Mode.Global != nil && s.Spec.Mode.Replicated == nil
		for _, t := range tasks {
			if t.ServiceID != s.ID || !activeTask(t) {
				continue
			}
			nodes[t.ID] = t.NodeID
			var spec struct{ ContainerSpec struct{ Image string } }
			if len(t.Spec) > 0 && json.Unmarshal(t.Spec, &spec) != nil {
				return nil, nil, errors.New("invalid Docker response")
			}
			r := api.Replica{TaskID: t.ID, ContainerID: t.Status.ContainerStatus.ContainerID, Image: spec.ContainerSpec.Image, State: t.Status.State, Health: "unknown", TaskRestarts: &api.TaskRestarts{Count: ended[groupOf(t)]}}
			if r.TaskRestarts.Count > 0 {
				restarted = append(restarted, r.TaskRestarts)
			}
			if r.State == "running" {
				a.Roles[0].Running++
			}
			a.Roles[0].Replicas = append(a.Roles[0].Replicas, r)
		}
		apps = append(apps, a)
	}
	if len(restarted) > 0 {
		limit, known := e.taskHistoryLimit(ctx)
		for _, n := range restarted {
			// The listed task takes one of the places Swarm keeps for its slot.
			n.AtLeast = !known || int64(n.Count) >= limit-1
		}
	}
	return apps, nodes, nil
}

// taskHistoryLimit is how many tasks Swarm keeps for each slot. known is false when /info does not say in time.
func (e *manager) taskHistoryLimit(ctx context.Context) (limit int64, known bool) {
	var info struct {
		Swarm struct {
			Cluster struct {
				Spec struct {
					Orchestration struct{ TaskHistoryRetentionLimit *int64 }
				}
			}
		}
	}
	half, cancel := remoteContext(ctx)
	defer cancel()
	limited, stop := context.WithTimeout(half, historyLimitTimeout)
	defer stop()
	if err := e.get(limited, "/info", &info); err != nil || info.Swarm.Cluster.Spec.Orchestration.TaskHistoryRetentionLimit == nil {
		return 0, false
	}
	return *info.Swarm.Cluster.Spec.Orchestration.TaskHistoryRetentionLimit, true
}

// ReplicaInventory lists the daemon's containers once: its Compose apps, and the container of each Swarm task it runs.
func (e *daemon) ReplicaInventory(ctx context.Context) (HostReplicas, error) {
	var cs []container
	if err := e.get(ctx, "/containers/json?all=1", &cs); err != nil {
		return HostReplicas{}, err
	}
	inv := HostReplicas{TaskContainers: map[string]string{}}
	var candidates []container
	if e.token != nil {
		for _, c := range cs {
			if !composeOwnershipCandidate(c) {
				continue
			}
			n := c.Labels["com.docker.compose.service"]
			if n == "" || c.Labels["com.docker.compose.oneoff"] == "True" || c.Labels["com.docker.compose.oneoff"] == "true" {
				continue
			}
			candidates = append(candidates, c)
		}
	}
	owned, inspected, err := e.checkComposeOwnership(ctx, cs, candidates)
	if err != nil {
		return HostReplicas{}, err
	}
	inv.inspected = inspected
	apps := map[string]*api.App{}
	var projects []string
	for _, c := range cs {
		if e.token != nil && !nodeproto.Kedgrs(c.Labels) && !owned[c.ID] {
			continue
		}
		if id := c.Labels["com.docker.swarm.task.id"]; id != "" {
			inv.TaskContainers[id] = c.ID
		}
		p, n := c.Labels["com.docker.compose.project"], c.Labels["com.docker.compose.service"]
		if p == "" || n == "" || c.Labels["com.docker.compose.oneoff"] == "True" || c.Labels["com.docker.compose.oneoff"] == "true" {
			continue
		}
		a := apps[p]
		if a == nil {
			a = &api.App{Ref: api.AppRef{Kind: "compose", Name: p}, Roles: []api.Role{}}
			apps[p] = a
			projects = append(projects, p)
		}
		i := slices.IndexFunc(a.Roles, func(r api.Role) bool { return r.Name == n })
		if i < 0 {
			a.Roles = append(a.Roles, api.Role{Name: n, Replicas: []api.Replica{}})
			i = len(a.Roles) - 1
		}
		r := api.Replica{ContainerID: c.ID, Image: c.Image, State: c.State, Health: "unknown"}
		if code, ok := ExitCodeFromStatus(c.Status); ok && c.State == "exited" {
			r.ExitCode = &code
		}
		if c.State == "running" {
			a.Roles[i].Running++
		}
		a.Roles[i].Replicas = append(a.Roles[i].Replicas, r)
	}
	sort.Strings(projects)
	for _, p := range projects {
		inv.Compose = append(inv.Compose, *apps[p])
	}
	return inv, nil
}

// activeTask keeps tasks that are running (even if being retired during a rollout) or about to run.
func activeTask(t task) bool {
	switch t.Status.State {
	case "complete", "failed", "shutdown", "rejected", "orphaned", "remove":
		return false
	}
	return t.Status.State == "running" || t.DesiredState == "running" || t.DesiredState == "ready"
}

// FillReplicaDetails inspects every target's container with a fixed pool of workers. Each worker
// writes only the replica it was handed, so no locking is needed. The first
// error wins and cancels the inspects still in flight. Targets are still handed
// out after a failure or a dead context: details then fails fast in e.Get, so a
// parent deadline is reported as an error instead of being skipped. A container
// this daemon does not have (404), or that a node refuses because it is not Kedgr's, leaves its replica without details.
// A node's inspect must name the container asked for: one that is null, or of another container, is an error.
func (e *daemon) FillReplicaDetails(ctx context.Context, targets []*api.Replica) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan *api.Replica)
	var (
		wg       sync.WaitGroup
		once     sync.Once
		firstErr error
	)
	for i := 0; i < inspectWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range jobs {
				if err := e.details(ctx, r); err != nil {
					once.Do(func() {
						firstErr = err
						cancel()
					})
				}
			}
		}()
	}
	for _, r := range targets {
		jobs <- r
	}
	close(jobs)
	wg.Wait()
	return firstErr
}
func (e *client) details(ctx context.Context, r *api.Replica) error {
	if r.ContainerID == "" {
		return nil
	}
	var d *inspect
	if err := e.get(ctx, "/containers/"+url.PathEscape(r.ContainerID)+"/json", &d); err != nil {
		if status, ok := err.(*StatusError); ok && (status.Code == 404 || status.NotKedgrs) {
			return nil
		}
		return err
	} else if e.token != nil && (d == nil || d.ID != r.ContainerID) {
		// A node's inspect that is null, or of another container, is a failed read, never details: a zero inspect would
		// read as a container with no health check and no restarts.
		return &remoteError{message: errInvalidResponse.Error(), cause: errInvalidResponse}
	} else if d != nil {
		applyInspect(r, d)
	}
	return nil
}

// rfc3339Wire is the date-time syntax startedAt accepts. time.Parse alone also takes a comma before the fraction, a
// one-digit hour and an offset hour above 23.
var rfc3339Wire = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

// startedAt is when the inspected container's current run began, or nil. Docker keeps the last start on a container
// that stopped or waits to restart, and reports the zero time for one that never started.
func startedAt(d *inspect) *time.Time {
	if !d.State.Running || d.State.Restarting || !rfc3339Wire.MatchString(d.State.StartedAt) {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, d.State.StartedAt)
	if err != nil || t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func applyInspect(r *api.Replica, d *inspect) {
	restarts := d.RestartCount
	r.RestartCount = &restarts
	r.OOMKilled = &d.State.OOMKilled
	r.StartedAt = startedAt(d)
	if d.State.Health == nil {
		r.Health = "none"
	} else {
		r.Health = d.State.Health.Status
	}
}

func (e *daemon) Containers(ctx context.Context) ([]metrics.ContainerRef, error) {
	var cs []container
	if err := e.get(ctx, "/containers/json", &cs); err != nil {
		return nil, err
	}
	var candidates []container
	if e.token != nil {
		for _, c := range cs {
			if composeOwnershipCandidate(c) {
				candidates = append(candidates, c)
			}
		}
	}
	owned, _, err := e.checkComposeOwnership(ctx, cs, candidates)
	if err != nil {
		return nil, err
	}
	out := make([]metrics.ContainerRef, 0, len(cs))
	for _, c := range cs {
		if e.token == nil || nodeproto.Kedgrs(c.Labels) || owned[c.ID] {
			out = append(out, metrics.ContainerRef{ID: c.ID, Labels: c.Labels})
		}
	}
	return out, nil
}
func (e *daemon) Stats(ctx context.Context, id string) (metrics.RawContainer, error) {
	var v struct {
		CPUStats struct {
			CPUUsage struct {
				TotalUsage  *uint64  `json:"total_usage"`
				PercpuUsage []uint64 `json:"percpu_usage"`
			} `json:"cpu_usage"`
			SystemCPUUsage *uint64 `json:"system_cpu_usage"`
			OnlineCPUs     uint32  `json:"online_cpus"`
		} `json:"cpu_stats"`
		MemoryStats struct {
			Usage, Limit *uint64
			Stats        map[string]uint64
		} `json:"memory_stats"`
		Networks map[string]struct {
			RxBytes uint64 `json:"rx_bytes"`
			TxBytes uint64 `json:"tx_bytes"`
		}
		BlkioStats struct {
			IOServiceBytesRecursive []struct {
				Op    string
				Value uint64
			} `json:"io_service_bytes_recursive"`
		} `json:"blkio_stats"`
	}
	if err := e.get(ctx, "/containers/"+url.PathEscape(id)+"/stats?stream=false&one-shot=true", &v); err != nil {
		return metrics.RawContainer{}, err
	}
	if v.CPUStats.CPUUsage.TotalUsage == nil || v.CPUStats.SystemCPUUsage == nil || v.MemoryStats.Usage == nil || v.MemoryStats.Limit == nil {
		return metrics.RawContainer{}, fmt.Errorf("incomplete Docker stats")
	}
	r := metrics.RawContainer{CPUUsage: *v.CPUStats.CPUUsage.TotalUsage, SystemUsage: *v.CPUStats.SystemCPUUsage, OnlineCPUs: v.CPUStats.OnlineCPUs, PerCPUs: uint32(len(v.CPUStats.CPUUsage.PercpuUsage)), MemoryUsage: *v.MemoryStats.Usage, MemoryLimit: *v.MemoryStats.Limit}
	if cache, ok := v.MemoryStats.Stats["total_inactive_file"]; ok {
		r.Cache = cache
	} else {
		r.Cache = v.MemoryStats.Stats["inactive_file"]
	}
	for _, n := range v.Networks {
		r.NetworkRXBytes += n.RxBytes
		r.NetworkTXBytes += n.TxBytes
	}
	for _, b := range v.BlkioStats.IOServiceBytesRecursive {
		switch strings.ToLower(b.Op) {
		case "read":
			r.BlockReadBytes += b.Value
		case "write":
			r.BlockWriteBytes += b.Value
		}
	}
	return r, nil
}

// NodeID returns the Swarm node ID of the node the daemon runs on. It fails when the node is not in a swarm.
func (e *daemon) NodeID(ctx context.Context) (string, error) {
	var info struct{ Swarm struct{ NodeID string } }
	if err := e.get(ctx, "/info", &info); err != nil {
		return "", err
	}
	if info.Swarm.NodeID == "" {
		return "", fmt.Errorf("node is not in a swarm")
	}
	return info.Swarm.NodeID, nil
}

// LoggingDriver returns the daemon's default log driver, as /info reports it ("json-file", "local", "journald", ...). A
// daemon that reports none is an error, so a caller never takes a missing driver for Docker's default.
func (e *daemon) LoggingDriver(ctx context.Context) (string, error) {
	var info struct{ LoggingDriver string }
	if err := e.get(ctx, "/info", &info); err != nil {
		return "", err
	}
	if info.LoggingDriver == "" {
		return "", fmt.Errorf("daemon reports no log driver")
	}
	return info.LoggingDriver, nil
}

// Info reads the daemon's /info.
func (e *daemon) Info(ctx context.Context) (DaemonInfo, error) {
	var info DaemonInfo
	if err := e.get(ctx, "/info", &info); err != nil {
		return DaemonInfo{}, err
	}
	return info, nil
}

// Version reads the API version range the daemon serves, from /version, which has no API version prefix.
func (e *daemon) Version(ctx context.Context) (DaemonVersion, error) {
	var v DaemonVersion
	if err := e.get(ctx, "/version", &v); err != nil {
		return DaemonVersion{}, err
	}
	return v, nil
}

// DiskUsage reads the daemon's /system/df.
func (e *daemon) DiskUsage(ctx context.Context) (api.DockerDisk, error) {
	var d api.DockerDisk
	if err := e.get(ctx, "/system/df", &d); err != nil {
		return api.DockerDisk{}, err
	}
	return d, nil
}

// ProjectNetworks names the networks that carry the Compose project label of project, even when its files are gone.
func (e *daemon) ProjectNetworks(ctx context.Context, project string) ([]string, error) {
	filters, err := json.Marshal(map[string][]string{"label": {"com.docker.compose.project=" + project}})
	if err != nil {
		return nil, err
	}
	var networks []struct{ Name string }
	if err := e.get(ctx, "/networks?"+url.Values{"filters": {string(filters)}}.Encode(), &networks); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(networks))
	for _, n := range networks {
		names = append(names, n.Name)
	}
	return names, nil
}
