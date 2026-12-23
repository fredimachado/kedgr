package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
)

// Host is the part of one server's Docker daemon every deploy needs. The other host capabilities are asserted on the Host
// a deploy looks up, never on the cluster.
type Host interface {
	ResolveImage(context.Context, string, *engine.RegistryAuth) (string, error)
	PullImage(context.Context, string, *engine.RegistryAuth) error
	InspectImage(context.Context, string) (engine.Image, error)
	InspectContainerHealth(context.Context, string) (string, error)
}

// Hosts is the Docker host of each server of the cluster, by server name.
type Hosts interface {
	Host(ctx context.Context, server string) (Host, error)
	Servers(ctx context.Context) ([]string, error)
	AgentServer() string
	ServerOf(ctx context.Context, nodeID string) (string, error)
}

var _ Host = engine.Host(nil)

// errHostsUnavailable is the answer for host work on a controller without hosts.
var errHostsUnavailable = errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name and the public wording is shared.

// EngineHosts adapts the engine's lookup to the one a controller reads.
func EngineHosts(hs *engine.Hosts) Hosts { return engineHosts{hs} }

type engineHosts struct{ *engine.Hosts }

func (hs engineHosts) Host(ctx context.Context, server string) (Host, error) {
	h, err := hs.Hosts.Host(ctx, server)
	if err != nil {
		return nil, err
	}
	return h, nil
}

// OneServer is a cluster of one server, named server, whose Docker host is h.
func OneServer(server string, h Host) Hosts { return oneServer{name: server, host: h} }

type oneServer struct {
	name string
	host Host
}

func (o oneServer) Host(_ context.Context, server string) (Host, error) {
	if server != o.name {
		return nil, &engine.UnknownServerError{Server: server}
	}
	return o.host, nil
}
func (o oneServer) Servers(context.Context) ([]string, error)        { return []string{o.name}, nil }
func (o oneServer) AgentServer() string                              { return o.name }
func (o oneServer) ServerOf(context.Context, string) (string, error) { return o.name, nil }

// engine and hosts are the controller's only readers of its Engine and Hosts fields. Each is nil unless both are set: a
// controller with one part of Docker and not the other reads exactly as one without Docker, on every path.
// TestControllerReadsDockerOnlyThroughItsAccessors keeps every other read out.
func (c *Controller) engine() Engine {
	if c.Engine == nil || c.Hosts == nil {
		return nil
	}
	return c.Engine
}

func (c *Controller) hosts() Hosts {
	if c.Engine == nil || c.Hosts == nil {
		return nil
	}
	return c.Hosts
}

// agentHost is the host of the server the agent runs on: pulls, prunes, Compose, one-off containers and volumes run there
// until placement chooses a server.
func (c *Controller) agentHost() (Host, error) {
	if c.hosts() == nil {
		return nil, errHostsUnavailable
	}
	// The agent's own server is its daemon: Host makes no call for it, so no context bounds the lookup.
	return c.hosts().Host(context.Background(), c.hosts().AgentServer())
}

// agentHostOr is the agent's host, or nil when there is none, for a capability check that treats both alike.
func (c *Controller) agentHostOr() Host {
	h, err := c.agentHost()
	if err != nil {
		return nil
	}
	return h
}

// SoleHost is soleHost for the agent's handoff routes, which ask here before they read the move's state, close a worker
// or build an archiver, and assert the capability they need on the Host. They ask here rather than read Engine and
// Hosts, so the lookup has one owner (TestAgentReadsTheControllersDockerOnlyThroughItsMethods).
func (c *Controller) SoleHost(ctx context.Context) (Host, error) { return c.soleHost(ctx) }

// errMigrateOneServer refuses a move of an environment whose cluster has several nodes (plan §2.7).
var errMigrateOneServer = reason.Fixed(reason.MigrateOneServerOnly)

// hostScope is one operation's view of the cluster for its host work: one read of the node list, and each server's Host
// looked up at most once, shared by every helper call under the operation's context. Its lock serializes the lookups.
type hostScope struct {
	mu   sync.Mutex
	view placementView
	read bool
}

type hostScopeKey struct{}

// withHostScope is ctx for one operation's host work, whose helpers share one view of the cluster. A ctx that has a scope
// keeps it.
func withHostScope(ctx context.Context) context.Context {
	if _, ok := ctx.Value(hostScopeKey{}).(*hostScope); ok {
		return ctx
	}
	return context.WithValue(ctx, hostScopeKey{}, &hostScope{})
}

// withView runs f over the view of the cluster for host work under ctx: the operation's, read at its first use, or, with
// no operation scope, one read for this call. A failed read is not kept, so a later helper reads again.
func (c *Controller) withView(ctx context.Context, f func(pc placementView) error) error {
	hs := c.hosts()
	if hs == nil {
		return errHostsUnavailable
	}
	s, scoped := ctx.Value(hostScopeKey{}).(*hostScope)
	if !scoped {
		pc, err := c.viewPlacement(ctx, hs)
		if err != nil {
			return err
		}
		return f(pc)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.read {
		pc, err := c.viewPlacement(ctx, hs)
		if err != nil {
			return err
		}
		s.view, s.read = pc, true
	}
	return f(s.view)
}

// roleHost is a Host that may run a one-off of the role: OnServer's server; for OnLabels the first, by name, eligible
// node that matches and whose Host answers; for EveryServer the agent's server when it is eligible and matches, else the
// first matching server by name; for Anywhere the agent's server. A role with no such Host is refused with the 4b texts.
func (c *Controller) roleHost(ctx context.Context, m manifest.Manifest, app, role string) (Host, string, error) {
	return c.placedHost(ctx, func(pc placementView) (Host, string, error) {
		return pc.roleHost(ctx, app, role, m.RoleWhere(app, role))
	}, m.RoleWhere(app, role))
}

// appHost is the Host of a Compose app's placement.server, or the agent's server for Anywhere (one server).
func (c *Controller) appHost(ctx context.Context, m manifest.Manifest, app string) (Host, string, error) {
	where := m.RoleWhere(app, "")
	return c.placedHost(ctx, func(pc placementView) (Host, string, error) {
		s := where.(manifest.OnServer).Server
		if _, err := pc.serverNode(app, s); err != nil {
			return nil, "", err
		}
		return pc.serverHost(ctx, s)
	}, where)
}

// AppComposeContainers lists every container of app's Compose project, stopped ones included, on the server its
// placement names (appHost's), so the agent reads a Compose app placed on another server there.
func (c *Controller) AppComposeContainers(ctx context.Context, m manifest.Manifest, app string) ([]engine.ComposeContainer, error) {
	h, _, err := c.appHost(ctx, m, app)
	if err != nil {
		return nil, err
	}
	ce, ok := h.(interface {
		ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error)
	})
	if !ok {
		return nil, errComposeUnavailable
	}
	return ce.ComposeContainers(ctx, m.ComposeProject(c.Environment, app))
}

// localNetworker is a Host that inspects a network as its own daemon knows it.
type localNetworker interface {
	LocalNetwork(context.Context, string) (engine.Network, error)
}

// appNetworks inspects networks on the server that runs app's Compose project, appHost's, with LocalNetwork (4d, S35-8).
// A bridge network Compose made there is known to that daemon only. The Host is looked up at the first inspect, so a
// configuration that names no network looks up none. A failed lookup is returned as it is, with its 4b text; a Host
// without LocalNetwork is errComposeUnavailable.
func (c *Controller) appNetworks(m manifest.Manifest, app string) func(context.Context, string) (engine.Network, error) {
	var h localNetworker
	return func(ctx context.Context, name string) (engine.Network, error) {
		if h == nil {
			found, _, err := c.appHost(ctx, m, app)
			if err != nil {
				return engine.Network{}, appHostError{err}
			}
			ln, ok := found.(localNetworker)
			if !ok {
				return engine.Network{}, appHostError{errComposeUnavailable}
			}
			h = ln
		}
		return h.LocalNetwork(ctx, name)
	}
}

// appHostError is appNetworks failing to find the app's Host, which a network inspect's caller reports as it is.
type appHostError struct{ err error }

func (e appHostError) Error() string { return e.err.Error() }
func (e appHostError) Unwrap() error { return e.err }

// volumeHost is the Host of manifest.VolumeWhere(volume): OnServer's server, else the agent's server. Backup, restore and
// volume removal of an image app use it.
func (c *Controller) volumeHost(ctx context.Context, m manifest.Manifest, volume string) (Host, string, error) {
	where, _ := m.VolumeWhere(volume)
	on, pinned := where.(manifest.OnServer)
	if !pinned {
		return c.placedHost(ctx, nil, manifest.Anywhere{})
	}
	return c.placedHost(ctx, func(pc placementView) (Host, string, error) { return pc.serverHost(ctx, on.Server) }, on)
}

// BackupHost is the Host of the server that holds the volume backup b names in m (4d, S35-11): appHost's for a Compose
// app, whose project's volumes are its server's, and volumeHost's for an image app's volume. A backup archives the
// volume there and a restore fills a new volume there. remote names that server when it is not the agent's, and is empty
// when it is. A refusal of the lookup keeps its typed reason, which backup and restore preserve; any other failure
// is returned as it is.
func (c *Controller) BackupHost(ctx context.Context, m manifest.Manifest, b manifest.Backup) (h Host, remote string, err error) {
	var server string
	if app, ok := m.Apps[b.App]; ok && app.Kind == "compose" {
		h, server, err = c.appHost(ctx, m, b.App)
	} else {
		h, server, err = c.volumeHost(ctx, m, b.Volume)
	}
	if err != nil {
		return nil, "", err
	}
	if server != c.hosts().AgentServer() {
		remote = server
	}
	return h, remote, nil
}

// ServerHost is one server's Host, by the server's name.
type ServerHost struct {
	Server string
	Host   Host
}

// EveryServerHost is everyHost for the agent's routes: every server of a node with a kedgr registration and its Host,
// the agent's server first. unreachable names, sorted, the servers whose Host could not be looked up.
func (c *Controller) EveryServerHost(ctx context.Context) (hosts []ServerHost, unreachable []string, err error) {
	targets, faults, err := c.everyHost(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range targets {
		hosts = append(hosts, ServerHost{Server: t.server, Host: t.Host})
	}
	for _, f := range faults {
		unreachable = append(unreachable, f.server)
	}
	return hosts, unreachable, nil
}

// placedHost is the Host find picks from the operation's view, or the agent's server's, which needs no view, when where
// is Anywhere. Callers pass find callbacks only for the placement types they can receive: roleHost handles OnServer,
// OnLabels and EveryServer; appHost receives only OnServer (Compose validation excludes labels and every_server);
// volumeHost passes only OnServer or Anywhere.
func (c *Controller) placedHost(ctx context.Context, find func(placementView) (Host, string, error), where manifest.Where) (h Host, server string, err error) {
	switch where.(type) {
	case manifest.OnServer, manifest.OnLabels, manifest.EveryServer:
	default:
		h, err = c.agentHost()
		if err != nil {
			return nil, "", err
		}
		return h, c.hosts().AgentServer(), nil
	}
	err = c.withView(ctx, func(pc placementView) error {
		var e error
		h, server, e = find(pc)
		return e
	})
	if err != nil {
		return nil, "", err
	}
	return h, server, nil
}

// nodeHost is a server's Host and the Swarm node ID of its node.
type nodeHost struct {
	Host
	node string
}

// matchingHosts are the Hosts of every eligible node that matches where, by server name. For Anywhere it skips a node
// with no registration (ServerUnregistered): Swarm pulls there itself, as today (S35-14). Any other Host fault of a
// matching node is an error (the 4b texts): a registered server that may run a task must get the image.
func (c *Controller) matchingHosts(ctx context.Context, where manifest.Where) (map[string]nodeHost, error) {
	hosts := map[string]nodeHost{}
	err := c.withView(ctx, func(pc placementView) error {
		_, anywhere := where.(manifest.Anywhere)
		for _, n := range pc.nodes {
			if !eligibleNode(n) || !pc.matches(n, where) {
				continue
			}
			s, named := pc.server[n.ID]
			if !named {
				return errPlacementCheck
			}
			h, err := pc.host(ctx, s)
			var fault *engine.ServerError
			if anywhere && errors.As(err, &fault) && fault.Fault == engine.ServerUnregistered {
				continue
			}
			if err != nil {
				return serverRefusal(err)
			}
			hosts[s] = nodeHost{h, n.ID}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return hosts, nil
}

// pullTarget is a server that may run an image: its name, its Host and its node ID.
type pullTarget struct {
	server string
	nodeHost
}

// imageHosts are the servers that may run a task or a one-off placed by any of wheres, the agent's server first and the
// others by name. Kedgr pulls an image on each, so it can prune it there (4c). A task runs on an eligible node:
// matchingHosts of each. A one-off runs where roleHost puts it, as a plain container that Swarm's drain does not move: the
// agent's server for Anywhere and the pinned server for OnServer, whose image is here drained or not (r1 F1), though
// canAttach refuses a new one-off there. For OnLabels roleHost picks an eligible matching server, which matchingHosts
// holds. So an Anywhere release always has the agent's server, even when no active server has a kedgr node.
func (c *Controller) imageHosts(ctx context.Context, wheres []manifest.Where) ([]pullTarget, error) {
	all := map[string]nodeHost{}
	for _, where := range wheres {
		hosts, err := c.matchingHosts(ctx, where)
		if err != nil {
			return nil, err
		}
		maps.Copy(all, hosts)
	}
	err := c.withView(ctx, func(pc placementView) error {
		for _, where := range wheres {
			s := pc.agent
			switch w := where.(type) {
			case manifest.OnLabels, manifest.EveryServer:
				continue
			case manifest.OnServer:
				s = w.Server
			}
			if _, ok := all[s]; ok {
				continue
			}
			n, ok := pc.node[s]
			if !ok {
				return errPlacementCheck
			}
			h, err := pc.host(ctx, s)
			if err != nil {
				return serverRefusal(err)
			}
			all[s] = nodeHost{h, n.ID}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]pullTarget, 0, len(all))
	for _, s := range slices.Sorted(maps.Keys(all)) {
		out = append(out, pullTarget{s, all[s]})
	}
	agentFirst(out, c.hosts().AgentServer())
	if len(out) == 0 {
		return nil, errPlacementCheck
	}
	return out, nil
}

// agentFirst moves the agent's server to the front of targets, which are sorted by name, and keeps the others' order.
func agentFirst(targets []pullTarget, agent string) {
	slices.SortStableFunc(targets, func(x, y pullTarget) int {
		switch {
		case x.server == agent && y.server != agent:
			return -1
		case y.server == agent && x.server != agent:
			return 1
		}
		return 0
	})
}

// serverFault is a server whose Host could not be looked up, with its 4b refusal.
type serverFault struct {
	server string
	err    error
}

// everyHost is every server of a node in the cluster with its Host and node ID, the agent's server first and the others
// by name: Kedgr may have pulled images or run one-offs on any of them. A node with no kedgr registration is skipped, as
// Kedgr holds nothing there. faults are the other servers, by name, whose Host could not be looked up; the caller decides
// whether one refuses its work or is skipped. A node list without the agent's own node, empty or not, is not the cluster
// the agent runs in, so nothing may be cleaned up or found absent from it: it fails with errPlacementCheck (r1 F5).
func (c *Controller) everyHost(ctx context.Context) (hosts []pullTarget, faults []serverFault, err error) {
	if c.hosts() == nil {
		return nil, nil, errHostsUnavailable
	}
	err = c.withView(ctx, func(pc placementView) error {
		if _, ok := pc.node[pc.agent]; !ok {
			return errPlacementCheck
		}
		for _, n := range pc.nodes {
			s, named := pc.server[n.ID]
			if !named {
				return errPlacementCheck
			}
			h, err := pc.host(ctx, s)
			var fault *engine.ServerError
			switch {
			case errors.As(err, &fault) && fault.Fault == engine.ServerUnregistered:
			case err != nil:
				faults = append(faults, serverFault{s, serverRefusal(err)})
			default:
				hosts = append(hosts, pullTarget{s, nodeHost{h, n.ID}})
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	slices.SortFunc(hosts, func(x, y pullTarget) int { return strings.Compare(x.server, y.server) })
	agentFirst(hosts, c.hosts().AgentServer())
	slices.SortFunc(faults, func(x, y serverFault) int { return strings.Compare(x.server, y.server) })
	return hosts, faults, nil
}

// errImageNotRead is readImage when every server that answered lacked the image.
var errImageNotRead = errors.New("release image unavailable")

// readImage calls read on the Host of each server that wheres match until read reports that it read the image there. A
// pinned image is the same on each server, so one read is enough. Eligible servers come first, the agent's server first
// among them, then the others by name; drained or down servers come last, as one may still hold the image but never ran
// a task (r1 F2). A server is looked up only when every earlier one lacked the image, so a server that cannot answer
// delays nothing an earlier one can read. With no server answering, it returns the first fault, or errPlacementCheck when
// no server matches; with every answering server lacking the image, errImageNotRead.
func (c *Controller) readImage(ctx context.Context, wheres []manifest.Where, read func(Host) bool) error {
	return c.withView(ctx, func(pc placementView) error {
		rank := func(s string) int {
			switch eligible := eligibleNode(pc.node[s]); {
			case eligible && s == pc.agent:
				return 0
			case eligible:
				return 1
			case s == pc.agent:
				return 2
			}
			return 3
		}
		servers := pc.servers()
		slices.SortStableFunc(servers, func(x, y string) int { return rank(x) - rank(y) })
		var fault error
		answered := false
		for _, s := range servers {
			n := pc.node[s]
			if !slices.ContainsFunc(wheres, func(w manifest.Where) bool { return pc.matches(n, w) }) {
				continue
			}
			h, err := pc.host(ctx, s)
			if err != nil {
				if fault == nil {
					fault = serverRefusal(err)
				}
				continue
			}
			answered = true
			if read(h) {
				return nil
			}
		}
		switch {
		case answered:
			return errImageNotRead
		case fault != nil:
			return fault
		}
		return errPlacementCheck
	})
}

// releaseWheres are the placements of everything a release of app runs: each role, and the app's own placement when it
// has no role, or when commands says the operation runs its commands and it has some with no role.
func releaseWheres(m manifest.Manifest, app string, commands bool) []manifest.Where {
	a := m.Apps[app]
	wheres := make([]manifest.Where, 0, len(a.Roles)+1)
	for _, role := range slices.Sorted(maps.Keys(a.Roles)) {
		wheres = append(wheres, m.RoleWhere(app, role))
	}
	if len(a.Roles) == 0 || commands && appCommands(a) {
		wheres = append(wheres, m.RoleWhere(app, ""))
	}
	return wheres
}

// errVolumeCreate is the answer when a registered server fails to create a volume Kedgr is about to mount there.
var errVolumeCreate = reason.Fixed(reason.VolumeCreateFailed)

// volumeMaker is the part of a registered server's Host that ensureVolumes needs.
type volumeMaker interface {
	VolumeExists(ctx context.Context, name string) (bool, error)
	CreateVolume(ctx context.Context, name string, labels map[string]string) error
}

// ensureVolumes creates on server's Host, with Kedgr's labels, each of app's volumes, by manifest name, that it lacks
// (S35-4). It runs before anything there mounts them: Swarm would create a missing volume unlabelled, and the server's
// kedgr node then refuses it as not Kedgr's. A volume the node refuses that way is the 4b refusal; a cancelled check is
// its cancellation. On the agent's server it does nothing, so a single-server deploy and existing volumes are unchanged.
// The plan's signature takes no server or app; the server tells a remote Host and names it in a refusal, with the app.
func (c *Controller) ensureVolumes(ctx context.Context, host Host, server string, m manifest.Manifest, app string, volumes []string) error {
	hs := c.hosts()
	if hs == nil {
		return errHostsUnavailable
	}
	if server == hs.AgentServer() || len(volumes) == 0 {
		return nil
	}
	v, ok := host.(volumeMaker)
	if !ok {
		return errPlacementCheck
	}
	for _, volume := range volumes {
		name := m.VolumeName(c.Environment, volume)
		exists, err := v.VolumeExists(ctx, name)
		var status *engine.StatusError
		var fault *engine.VolumeError
		switch {
		case errors.As(err, &fault) && fault.Fault == engine.VolumeCancelled:
			return volumeFailure(ctx, server, err)
		case errors.As(err, &status) && status.NotKedgrs:
			return unlabelledVolume(app, name, server)
		case err != nil:
			return volumeFailure(ctx, server, err)
		case exists:
			continue
		}
		labels := c.id().Labels()
		if labels[scope.LabelProject] == "" {
			labels[scope.LabelProject] = m.Project
		}
		labels["kedgr.app"] = app
		if err := v.CreateVolume(ctx, name, labels); err != nil {
			if cause := ctx.Err(); cause != nil {
				return cause
			}
			return errVolumeCreate
		}
	}
	return nil
}

// soleHost is the agent's host when a successful read of the cluster's node list shows exactly one node, and that node
// is the agent's own, as everyHost requires: it has an ID and names the agent's server. Several nodes are
// errMigrateOneServer; a node list that cannot be read, an engine without one, and a sole node that is not the agent's
// are refused too (plan §2.7). Every exported handoff method starts with it and returns its refusal before it reads or
// writes anything, so a move changes nothing on a cluster of several servers (TestEveryHandoffEntryRefusesSeveralServers).
func (c *Controller) soleHost(ctx context.Context) (Host, error) {
	e := c.engine()
	if e == nil {
		return nil, errHostsUnavailable
	}
	if _, listed := e.(nodeLister); !listed {
		// viewPlacement reads such a test engine as one node; a move needs the cluster's own list.
		return nil, errPlacementCheck
	}
	err := c.withView(ctx, func(pc placementView) error {
		if len(pc.nodes) != 1 {
			return errMigrateOneServer
		}
		if n := pc.nodes[0]; n.ID == "" || pc.server[n.ID] != pc.agent {
			return errPlacementCheck
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c.agentHost()
}

// roleHost is the view's Host for a one-off of the role placed by where; Anywhere is the agent's server.
func (pc placementView) roleHost(ctx context.Context, app, role string, where manifest.Where) (Host, string, error) {
	switch w := where.(type) {
	case manifest.OnServer:
		if _, err := pc.serverNode(app, w.Server); err != nil {
			return nil, "", err
		}
		return pc.serverHost(ctx, w.Server)
	case manifest.OnLabels:
		return pc.labelledHost(ctx, app, role, w.Labels, "")
	case manifest.EveryServer:
		return pc.labelledHost(ctx, app, role, w.Labels, pc.agent)
	}
	return pc.serverHost(ctx, pc.agent)
}

// labelledHost is the Host of the first eligible server that has every label: first, when it qualifies, then the
// others in name order. first is "" when no server is preferred.
func (pc placementView) labelledHost(ctx context.Context, app, role string, labels manifest.Labels, first string) (Host, string, error) {
	candidates := pc.servers()
	if first != "" {
		ordered := make([]string, 0, len(candidates)+1)
		ordered = append(ordered, first)
		for _, s := range candidates {
			if s != first {
				ordered = append(ordered, s)
			}
		}
		candidates = ordered
	}
	want := manifest.OnLabels{Labels: labels}
	if len(candidates) == 0 && manifest.Admit(want, manifest.ServerFacts{}) == manifest.InvalidRequirement {
		return nil, "", errPlacementCheck
	}
	var fault error
	for _, s := range candidates {
		n, ok := pc.node[s]
		if !ok {
			continue
		}
		reason := manifest.Admit(want, pc.serverFacts(n))
		if reason == manifest.InvalidRequirement {
			return nil, "", errPlacementCheck
		}
		if !eligibleNode(n) || reason != nil {
			continue
		}
		h, err := pc.host(ctx, s)
		if err == nil {
			return h, s, nil
		}
		if fault == nil {
			fault = serverRefusal(err)
		}
	}
	if fault != nil {
		return nil, "", fault
	}
	return nil, "", reason.NoMatchingServer(app, role)
}

// serverHost is the server's Host, or its fault's refusal.
func (pc placementView) serverHost(ctx context.Context, server string) (Host, string, error) {
	h, err := pc.host(ctx, server)
	if err != nil {
		return nil, "", serverRefusal(err)
	}
	return h, server, nil
}

// matches reports whether a task placed by where may run on the node: any node, the named server's, or one with every
// label.
func (pc placementView) matches(n engine.Node, where manifest.Where) bool {
	switch w := where.(type) {
	case manifest.OnServer:
		s, ok := pc.server[n.ID]
		return ok && s == w.Server
	case manifest.OnLabels, manifest.EveryServer:
		return manifest.Admit(w, pc.serverFacts(n)) == nil
	case manifest.Anywhere:
		return true
	default:
		return false
	}
}

// eligibleNode reports whether Swarm runs tasks on the node: it is ready and active.
func eligibleNode(n engine.Node) bool { return n.State == "ready" && n.Availability == "active" }

// taskHost is the host of the server that runs the Swarm task.
func (c *Controller) taskHost(ctx context.Context, t engine.ServiceTask) (Host, error) {
	return hostOfTask(ctx, c.hosts(), t)
}

func hostOfTask(ctx context.Context, hs Hosts, t engine.ServiceTask) (Host, error) {
	if hs == nil {
		return nil, errHostsUnavailable
	}
	server, err := hs.ServerOf(ctx, t.NodeID)
	if err != nil {
		return nil, err
	}
	return hs.Host(ctx, server)
}

// taskHealth is the health of the task's container, as the host that runs it reports it.
func (c *Controller) taskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return c.rollout().TaskHealth(ctx, t)
}

// rollout is what a rollout wait reads: the cluster's services and tasks, and each task's health on its own server.
func (c *Controller) rollout() rolloutView { return rolloutView{Engine: c.engine(), hosts: c.hosts()} }

type rolloutView struct {
	Engine
	hosts Hosts
}

func (v rolloutView) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	h, err := hostOfTask(ctx, v.hosts, t)
	if err != nil {
		return "", err
	}
	return TaskHealthOn(ctx, h, t)
}

// TaskHealthOn is the health of t's container on h, the host of its server. A kedgr node refuses to show a container
// without Kedgr's labels, such as an adopted service's before its first deploy. Swarm sets a task to running only once
// the health check in its spec has passed, so the health of such a task is then Swarm's word. A health check that only
// the image has is not in the spec, and the refusal stands.
func TaskHealthOn(ctx context.Context, h interface {
	InspectContainerHealth(context.Context, string) (string, error)
}, t engine.ServiceTask) (string, error) {
	health, err := h.InspectContainerHealth(ctx, t.ContainerID)
	if notKedgrs(err) && t.State == "running" && t.DesiredState == "running" && hasHealthCheck(t.Spec) {
		return "healthy", nil
	}
	return health, err
}

// notKedgrs reports whether err is a kedgr node's refusal of an object that is not Kedgr's.
func notKedgrs(err error) bool {
	var status *engine.StatusError
	return errors.As(err, &status) && status.NotKedgrs
}

// hasHealthCheck reports whether a task's spec has a health check. One that cannot be read has none.
func hasHealthCheck(taskSpec json.RawMessage) bool {
	var spec struct {
		ContainerSpec struct{ Healthcheck struct{ Test []string } }
	}
	if json.Unmarshal(taskSpec, &spec) != nil {
		return false
	}
	test := spec.ContainerSpec.Healthcheck.Test
	return len(test) > 0 && test[0] != "NONE"
}

type pollHealth struct {
	names  map[string]string // nil when a resolverLookup names each task's server as it is needed
	lookup serverLookup
}

func (h pollHealth) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	if h.lookup == nil || t.NodeID == "" {
		return "", &engine.UnknownNodeError{NodeID: t.NodeID}
	}
	server := h.names[t.NodeID]
	if l, ok := h.lookup.(resolverLookup); ok && h.names == nil {
		var err error
		if server, err = l.r.ServerOf(ctx, t.NodeID); err != nil {
			return "", err
		}
	}
	if server == "" {
		return "", &engine.UnknownNodeError{NodeID: t.NodeID}
	}
	host, err := h.lookup.host(ctx, server)
	if err != nil {
		return "", err
	}
	return TaskHealthOn(ctx, host, t)
}

// connectorReader reads task health for one ingress status, and looks each server up once for all of it. It lists nodes
// only for a task on another node than the agent's, so a local connector is read when the node list fails.
func (v rolloutView) connectorReader() TaskHealthReader {
	if hs, ok := v.hosts.(engineHosts); ok {
		return pollHealth{lookup: resolverLookup{hs.Resolver()}}
	}
	return v
}

func (v rolloutView) pollHealth(ctx context.Context) ([]engine.Node, TaskHealthReader, error) {
	if v.hosts == nil {
		return nil, nil, errHostsUnavailable
	}
	lister, hasNodes := v.Engine.(nodeLister)
	if !hasNodes {
		return nil, v, nil
	}
	nodes, err := lister.Nodes(ctx)
	if err != nil {
		return nil, nil, err
	}
	if nodes == nil {
		nodes = []engine.Node{}
	}
	var lookup serverLookup
	if over, ok := v.hosts.(lookupOver); ok {
		lookup, err = over.over(ctx, nodes)
		if err != nil {
			return nil, nil, err
		}
	} else {
		lookup = hostsLookup{hs: v.hosts, nodes: nodes}
	}
	names, err := lookup.names(ctx)
	if err != nil {
		return nil, nil, err
	}
	if names == nil {
		return nodes, v, nil
	}
	return nodes, pollHealth{names: names, lookup: lookup}, nil
}

// Watch and EventsLive forward to the cluster when it offers events. Otherwise Watch answers (nil, func(){}) and EventsLive
// false, which paces exactly like a source without events.
func (v rolloutView) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	if src, ok := v.Engine.(eventSource); ok {
		return src.Watch(match)
	}
	return nil, func() {}
}

func (v rolloutView) EventsLive() bool {
	src, ok := v.Engine.(eventSource)
	return ok && src.EventsLive()
}
