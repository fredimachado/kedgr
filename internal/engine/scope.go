package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"kedgr/internal/api"
	"kedgr/internal/logs"
	"kedgr/internal/metrics"
	"maps"
	"sort"
	"sync"
	"time"
)

// Cluster is the Swarm manager API of the agent's cluster: services, tasks, networks and the manager's event feed. One per
// agent. It never reads a container, an image, a volume or a daemon's own state; those belong to a Host.
type Cluster interface {
	InspectService(ctx context.Context, id string) (ServiceSnapshot, error)
	CreateService(ctx context.Context, spec json.RawMessage, auth *RegistryAuth) (string, error)
	UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *RegistryAuth) error
	DeleteService(ctx context.Context, id string) error
	// ServiceTasks reads a live service through Docker's service filter.
	ServiceTasks(ctx context.Context, serviceID string) ([]ServiceTask, error)
	// RemovedServiceTasks streams the unfiltered inventory after deletion, selecting the exact service ID.
	RemovedServiceTasks(ctx context.Context, serviceID string) ([]ServiceTask, error)
	InventoryServices(ctx context.Context) ([]InventoryService, error)
	InspectNetwork(ctx context.Context, name string) (Network, error)
	Nodes(ctx context.Context) ([]Node, error)
	// OwnNode, InspectNode, UpdateNode and RemoveNode read, update and remove Swarm nodes.
	OwnNode(ctx context.Context) (NodeSnapshot, error)
	InspectNode(ctx context.Context, id string) (NodeSnapshot, error)
	UpdateNode(ctx context.Context, id string, version uint64, spec json.RawMessage) error
	RemoveNode(ctx context.Context, id string) error
	// SwarmApps is the Swarm part of Apps: each service with its active tasks, as replicas without container details, and
	// the node ID of each listed task, empty while Swarm has not placed it.
	SwarmApps(ctx context.Context) (apps []api.App, taskNodes map[string]string, err error)
	Watch(match func(Event) bool) (<-chan Event, func())
	EventsLive() bool
}

// Host is one server's Docker daemon: its containers, images, volumes, logs, execs, stats and its own state.
type Host interface {
	Info(ctx context.Context) (DaemonInfo, error)
	Version(ctx context.Context) (DaemonVersion, error)
	DiskUsage(ctx context.Context) (api.DockerDisk, error)
	NodeID(ctx context.Context) (string, error)
	LoggingDriver(ctx context.Context) (string, error)
	PublishedPorts(ctx context.Context) ([]PublishedPort, error)
	Events(ctx context.Context, since time.Time, f EventFilter) (EventStream, error)
	ReplicaInventory(ctx context.Context) (HostReplicas, error)
	FillReplicaDetails(ctx context.Context, replicas []*api.Replica) error
	Containers(ctx context.Context) ([]metrics.ContainerRef, error)
	Stats(ctx context.Context, id string) (metrics.RawContainer, error)
	InventoryContainers(ctx context.Context) ([]InventoryContainer, error)
	ComposeContainers(ctx context.Context, project string) ([]ComposeContainer, error)
	ComposeContainerImages(ctx context.Context, containers []ComposeContainer) ([]ComposeContainer, error)
	InspectContainer(ctx context.Context, id string) (ContainerSnapshot, error)
	InspectContainerHealth(ctx context.Context, id string) (string, error)
	InspectContainerDetail(ctx context.Context, id string) (ContainerDetail, error)
	DiagnoseContainer(ctx context.Context, id string) (ContainerDiagnosis, error)
	ContainerEnv(ctx context.Context, id string) ([]string, error)
	LastContainerExitCode(ctx context.Context, id string, since, until time.Time) (int, bool, error)
	CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error)
	StartContainer(ctx context.Context, id string) error
	StopContainer(ctx context.Context, id string, seconds int) error
	WaitContainer(ctx context.Context, id string) (int, error)
	RemoveContainer(ctx context.Context, id string) error
	Open(ctx context.Context, id string, opts logs.OpenOptions) (io.ReadCloser, bool, error)
	LogTail(ctx context.Context, id string, lines, maxBytes int) (string, bool, error)
	ContainerLogs(ctx context.Context, id string) ([]byte, error)
	Exec(ctx context.Context, id string, command []string) (ExecResult, error)
	ExecDiscard(ctx context.Context, id string, command []string) (int, error)
	ExecStream(ctx context.Context, id string, command []string, stdin io.Reader, stdout io.Writer, tailMax int) (exit int, tail string, execID string, err error)
	ExecExitCode(ctx context.Context, execID string) (int, error)
	ExecRunning(ctx context.Context, execID string) (bool, error)
	Attach(ctx context.Context, id string, stdin bool) (io.ReadCloser, io.WriteCloser, *BoundedBuffer, error)
	AttachStream(ctx context.Context, id string, stdin io.Reader, stdout io.Writer, tailMax int, start func() error) (tail string, inErr, err error)
	StartExecSession(ctx context.Context, containerID string, command []string, tty bool) (*Stream, string, error)
	AttachSession(ctx context.Context, containerID string) (*Stream, error)
	ResizeExec(ctx context.Context, execID string, rows, cols uint16) error
	ResizeContainer(ctx context.Context, containerID string, rows, cols uint16) error
	ResolveImage(ctx context.Context, ref string, auth *RegistryAuth) (string, error)
	PullImage(ctx context.Context, ref string, auth *RegistryAuth) error
	InspectImage(ctx context.Context, ref string) (Image, error)
	InspectImageContent(ctx context.Context, ref string) (ImageContent, error)
	InventoryImages(ctx context.Context) ([]InventoryImage, error)
	RemoveImageRef(ctx context.Context, ref string) error
	RemoveUnusedImage(ctx context.Context, ref string) error
	ImportImage(ctx context.Context, repo, tag string, changes []string, archive []byte) error
	CreateVolume(ctx context.Context, name string, labels map[string]string) error
	RemoveVolume(ctx context.Context, name string) error
	InspectVolume(ctx context.Context, name string) (VolumeInfo, error)
	VolumeExists(ctx context.Context, name string) (bool, error)
	VolumeLabels(ctx context.Context, name string) (map[string]string, bool, error)
	ProjectVolumes(ctx context.Context, project string) ([]string, error)
	ProjectNetworks(ctx context.Context, project string) ([]string, error)
	LocalNetwork(ctx context.Context, name string) (Network, error)
	RunCompose(ctx context.Context, r ComposeRun) (stdout, stderr []byte, err error)
}

// DaemonInfo is what a daemon's /info says about itself.
type DaemonInfo struct {
	Name, DockerRootDir, LoggingDriver string
	MemoryLimit                        *bool
	Swarm                              SwarmInfo
}

// SwarmInfo is the daemon's own view of its Swarm membership.
type SwarmInfo struct {
	NodeID, LocalNodeState string
	ControlAvailable       bool
}

// DaemonVersion is the API version range a daemon serves, and the CPU architecture it runs on, in GOARCH's terms
// ("amd64", "arm64").
type DaemonVersion struct{ APIVersion, MinAPIVersion, Arch string }

// HostReplicas is what one daemon knows of the replicas Apps lists: its Compose apps (Health "unknown", ExitCode of an exited
// container), and the container of each Swarm task it runs, from com.docker.swarm.task.id.
type HostReplicas struct {
	Compose        []api.App
	TaskContainers map[string]string
	// inspected holds container inspects already fetched by ReplicaInventory (for remote Compose ownership checks),
	// so fillServer can apply their details without inspecting the same container twice.
	inspected map[string]*inspect
}

// Hosts is the Docker host of each server of the agent's cluster, by server name, and the name of the server of each Swarm
// node. Its servers never change after it is built.
type Hosts struct {
	agent  string
	byName map[string]Host
	// remotes is the Host of each registered server, by Swarm node ID, reached through its kedgr node.
	remotes map[string]*daemon
	// nodes lists the cluster's nodes, which ServerOf names. Assemble sets it; without it only the agent's node has a server.
	nodes func(context.Context) ([]Node, error)
	// agentNode caches the Swarm node ID of the agent's server, as its host last reported it, once it has been read.
	mu        sync.Mutex
	agentNode string
}

// UnknownNodeError is the answer for a Swarm node ID that the cluster does not list, or for no node ID at all. A caller treats
// it like an unreachable host: the task on that node has no server.
type UnknownNodeError struct{ NodeID string }

func (e *UnknownNodeError) Error() string { return "unknown node " + e.NodeID }

// UnknownServerError is the answer for a server name that has no Host.
type UnknownServerError struct{ Server string }

func (e *UnknownServerError) Error() string { return "unknown server " + e.Server }

// HostsOf builds the lookup. The agent's server must be one of the names, and no name may be empty.
func HostsOf(agent string, byName map[string]Host) (*Hosts, error) {
	if _, ok := byName[agent]; !ok || agent == "" {
		return nil, fmt.Errorf("agent server %q has no host", agent)
	}
	copied := make(map[string]Host, len(byName))
	for name, h := range byName {
		if name == "" || h == nil {
			return nil, errors.New("every server needs a name and a host")
		}
		copied[name] = h
	}
	return &Hosts{agent: agent, byName: copied}, nil
}

// Host returns the Host of the named server. The agent's own server is its daemon, with no network call. Any other name is
// a node's, found through ServerNames over one read of the cluster's nodes: a name no node has is an *UnknownServerError,
// and a node with no registered server a *ServerError (ServerUnregistered). A registered server's node is asked for its
// hello, once per call and never cached (a Resolver shares one lookup across a request), which must name that node and a
// protocol this agent speaks; each other answer is a *ServerError with its fault.
func (hs *Hosts) Host(ctx context.Context, server string) (Host, error) {
	h, _, err := hs.Resolver().host(ctx, server)
	return h, err
}

// nodeHost is Host for a server that is a node of names, ServerNames by node ID, and the protocol its node's hello named.
func (hs *Hosts) nodeHost(ctx context.Context, server string, names map[string]string) (Host, int, error) {
	nodeID, ok := "", false
	for id, name := range names {
		if name == server {
			nodeID, ok = id, true
			break
		}
	}
	if !ok {
		return nil, 0, &UnknownServerError{Server: server}
	}
	remote := hs.remotes[nodeID]
	if remote == nil {
		return nil, 0, &ServerError{Server: server, Fault: ServerUnregistered}
	}
	protocol, fault := hs.hello(ctx, nodeID, remote)
	if fault != 0 {
		return nil, 0, &ServerError{Server: server, Fault: fault}
	}
	return remote, protocol, nil
}

// hello asks the node of the server registered as nodeID, through d, for its hello. The agent reads its own server itself,
// so a registration of the agent's own node is refused as a node answering as another, whatever a node there answers; an
// agent that cannot read its own node cannot tell, and treats the server as unreachable.
func (hs *Hosts) hello(ctx context.Context, nodeID string, d *daemon) (int, ServerFault) {
	protocol, fault, _ := hs.helloResult(ctx, nodeID, d)
	return protocol, fault
}

func (hs *Hosts) helloResult(ctx context.Context, nodeID string, d *daemon) (int, ServerFault, bool) {
	own, err := hs.agentNodeID(ctx)
	switch {
	case err != nil:
		return 0, ServerUnreachable, false
	case own == nodeID:
		return 0, ServerMismatch, false
	}
	return d.hello(ctx, nodeID)
}

// Servers names every server, sorted: those whose Host the lookup holds itself, and every node of the cluster, registered
// or not, so a caller sees a node it cannot reach. The caller owns the slice.
func (hs *Hosts) Servers(ctx context.Context) ([]string, error) {
	names, err := hs.Resolver().all(ctx)
	if err != nil {
		return nil, err
	}
	servers := hs.localServers()
	for _, name := range names {
		if _, ok := hs.byName[name]; !ok {
			servers = append(servers, name)
		}
	}
	sort.Strings(servers)
	return servers, nil
}

// localServers names the servers whose Host the lookup holds itself, sorted: in an agent, only the agent's own server.
func (hs *Hosts) localServers() []string {
	names := make([]string, 0, len(hs.byName))
	for name := range hs.byName {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// AgentServer names the server the agent runs on.
func (hs *Hosts) AgentServer() string { return hs.agent }

// RegisteredNodeIDs returns the Swarm node IDs of every registered remote server, sorted.
func (hs *Hosts) RegisteredNodeIDs() []string {
	ids := make([]string, 0, len(hs.remotes))
	for id := range hs.remotes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// NodeIDOf returns the Swarm node ID of the named server: the agent's own node for AgentServer, else the node
// ServerNames maps to server, or *UnknownServerError when no node has that name.
func (hs *Hosts) NodeIDOf(ctx context.Context, server string) (string, error) {
	if server == hs.agent {
		return hs.agentNodeID(ctx)
	}
	names, err := hs.Resolver().all(ctx)
	if err != nil {
		return "", err
	}
	for id, name := range names {
		if name == server {
			return id, nil
		}
	}
	return "", &UnknownServerError{Server: server}
}

// ServerOf names the server of the Swarm node with this ID: AgentServer for the agent's own node, without listing the nodes,
// and the name ServerNames gives any other listed node. An ID the cluster does not list, or no ID, is an *UnknownNodeError,
// never the agent's server.
func (hs *Hosts) ServerOf(ctx context.Context, nodeID string) (string, error) {
	return hs.Resolver().serverOf(ctx, nodeID)
}

// Resolver finds servers for one request. It reads the agent's node ID at most once, lists the cluster's nodes at most
// once, and only when it needs a node other than the agent's, and looks each server's Host up at most once. It keeps each
// answer or its failure: every reader in the request shares one answer, a read that stalls costs the request one timeout,
// and a registered server answers one hello per request. It is safe for concurrent use. A lookup of one server never waits
// on another server's: only a second lookup of the same server, or of the same shared read, waits for the first.
type Resolver struct {
	hs        *Hosts
	agentNode firstRead[string]
	names     firstRead[map[string]string] // ServerNames over the one node list, by node ID
	mu        sync.Mutex                   // guards found
	found     map[string]*resolved
}

// firstRead keeps the outcome of the first read, a failure included, for every later caller.
type firstRead[T any] struct {
	once  sync.Once
	value T
	err   error
}

// get runs read for the first caller only.
func (f *firstRead[T]) get(read func() (T, error)) (T, error) {
	f.once.Do(func() { f.value, f.err = read() })
	return f.value, f.err
}

// resolved is one server's lookup, a failure included: a server a request could not reach stays unreached for the rest
// of it. once runs the lookup.
type resolved struct {
	once     sync.Once
	h        Host
	protocol int // the protocol a registered server's hello named; 0 for a server whose Host the lookup holds itself
	err      error
}

// Resolver starts the server lookups of one request. A caller makes one per request and drops it with the request.
func (hs *Hosts) Resolver() *Resolver {
	return &Resolver{hs: hs, found: map[string]*resolved{}}
}

// ResolverOver is a Resolver whose one node list is nodes, which the caller read from the cluster: it never lists the nodes
// itself, so the names it gives and the servers it looks up all come from that one list. Without a node list on hs, only
// the servers whose Host it holds itself have a name, as in Resolver.
func (hs *Hosts) ResolverOver(ctx context.Context, nodes []Node) (*Resolver, error) {
	r := hs.Resolver()
	if hs.nodes == nil {
		return r, nil
	}
	if _, err := r.namesOver(ctx, func(context.Context) ([]Node, error) { return nodes, nil }); err != nil {
		return nil, err
	}
	return r, nil
}

// Names is ServerNames over the request's one node list, by node ID, which the caller owns; nil without a node list.
func (r *Resolver) Names(ctx context.Context) (map[string]string, error) {
	names, err := r.all(ctx)
	if err != nil || names == nil {
		return nil, err
	}
	return maps.Clone(names), nil
}

// Host is Hosts.Host for this request: the first lookup of a server decides its answer for the rest of the request.
func (r *Resolver) Host(ctx context.Context, server string) (Host, error) {
	f := r.lookup(ctx, server)
	return f.h, f.err
}

// Protocol is the node protocol that a registered server's hello named, through the same lookup as Host: 0 for a server
// whose Host the lookup holds itself, and Host's error for a server it cannot use.
func (r *Resolver) Protocol(ctx context.Context, server string) (int, error) {
	f := r.lookup(ctx, server)
	return f.protocol, f.err
}

// lookup is the server's one lookup in this request, run by the first caller.
func (r *Resolver) lookup(ctx context.Context, server string) *resolved {
	r.mu.Lock()
	f := r.found[server]
	if f == nil {
		f = &resolved{}
		r.found[server] = f
	}
	r.mu.Unlock()
	f.once.Do(func() { f.h, f.protocol, f.err = r.host(ctx, server) })
	return f
}

// host looks the server up.
func (r *Resolver) host(ctx context.Context, server string) (Host, int, error) {
	if h, ok := r.hs.byName[server]; ok {
		return h, 0, nil
	}
	names, err := r.all(ctx)
	if err != nil {
		return nil, 0, err
	}
	return r.hs.nodeHost(ctx, server, names)
}

// all is ServerNames over the one node list, by node ID; nil without a node list.
func (r *Resolver) all(ctx context.Context) (map[string]string, error) {
	if r.hs.nodes == nil {
		return nil, nil
	}
	return r.namesOver(ctx, r.hs.nodes)
}

// namesOver is the request's one ServerNames. The first call's list decides it.
func (r *Resolver) namesOver(ctx context.Context, list func(context.Context) ([]Node, error)) (map[string]string, error) {
	return r.names.get(func() (map[string]string, error) {
		agentNode, err := r.agentNodeID(ctx)
		if err != nil {
			return nil, err
		}
		nodes, err := list(ctx)
		if err != nil {
			return nil, err
		}
		return ServerNames(agentNode, r.hs.agent, nodes), nil
	})
}

// agentNodeID is Hosts.agentNodeID for this request.
func (r *Resolver) agentNodeID(ctx context.Context) (string, error) {
	return r.agentNode.get(func() (string, error) { return r.hs.agentNodeID(ctx) })
}

// ServerOf is Hosts.ServerOf for this request, over its one node list.
func (r *Resolver) ServerOf(ctx context.Context, nodeID string) (string, error) {
	return r.serverOf(ctx, nodeID)
}

func (r *Resolver) serverOf(ctx context.Context, nodeID string) (string, error) {
	if nodeID == "" {
		return "", &UnknownNodeError{}
	}
	agentNode, err := r.agentNodeID(ctx)
	if err != nil {
		return "", err
	}
	if nodeID == agentNode {
		return r.hs.agent, nil
	}
	names, err := r.all(ctx)
	if err != nil {
		return "", err
	}
	if name, ok := names[nodeID]; ok {
		return name, nil
	}
	return "", &UnknownNodeError{NodeID: nodeID}
}

// appServers names, sorted, the servers Apps reads: those whose Host the lookup holds itself, and each node with a
// registered server. It lists the nodes only when a server is registered.
func (r *Resolver) appServers(ctx context.Context) ([]string, error) {
	servers := r.hs.localServers()
	if len(r.hs.remotes) == 0 {
		return servers, nil
	}
	names, err := r.all(ctx)
	if err != nil {
		return nil, err
	}
	for id, name := range names {
		if _, local := r.hs.byName[name]; !local && r.hs.remotes[id] != nil {
			servers = append(servers, name)
		}
	}
	sort.Strings(servers)
	return servers, nil
}

// agentNodeID is the Swarm node ID of the agent's server. It is read from the agent's host the first time it is needed and
// kept, so that a slow or failing Docker of the agent makes no other server look bad; a failed read is not kept, because hs
// lives as long as the agent. RefreshAgentNode replaces it. A Resolver keeps it for its one request.
func (hs *Hosts) agentNodeID(ctx context.Context) (string, error) {
	hs.mu.Lock()
	id := hs.agentNode
	hs.mu.Unlock()
	if id != "" {
		return id, nil
	}
	id, err := hs.byName[hs.agent].NodeID(ctx)
	if err != nil {
		return "", err
	}
	hs.mu.Lock()
	hs.agentNode = id
	hs.mu.Unlock()
	return id, nil
}

// RefreshAgentNode reads the Swarm node ID of the agent's server from its host and returns that answer. The ID replaces the
// kept one, because a server that leaves the swarm and joins it again has another; a failed read or an empty ID leaves the
// kept one as it is. No lookup waits for the read.
func (hs *Hosts) RefreshAgentNode(ctx context.Context) (string, error) {
	id, err := hs.byName[hs.agent].NodeID(ctx)
	if err != nil || id == "" {
		return "", err
	}
	hs.mu.Lock()
	hs.agentNode = id
	hs.mu.Unlock()
	return id, nil
}
