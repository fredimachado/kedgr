package deploy

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
)

// placementEngine is a positiveEngine in a cluster of nodes. It counts every change a deploy could make.
type placementEngine struct {
	*positiveEngine
	nodes         []engine.Node
	mu            sync.Mutex
	calls         []string
	volumeQueries []string
}

func (e *placementEngine) Nodes(context.Context) ([]engine.Node, error) { return e.nodes, nil }
func (e *placementEngine) record(call string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, call)
}
func (e *placementEngine) changes() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.calls...)
}
func (e *placementEngine) CreateService(ctx context.Context, s json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	e.record("create service")
	return e.positiveEngine.CreateService(ctx, s, auth)
}
func (e *placementEngine) UpdateService(ctx context.Context, id string, v uint64, s json.RawMessage, auth *engine.RegistryAuth) error {
	e.record("update service")
	return e.positiveEngine.UpdateService(ctx, id, v, s, auth)
}
func (e *placementEngine) PullImage(ctx context.Context, ref string, auth *engine.RegistryAuth) error {
	e.record("pull")
	return e.positiveEngine.PullImage(ctx, ref, auth)
}

// ServiceTasks runs each task on the first node in the inventory (defaulting to n1), whose host reports its health.
func (e *placementEngine) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := e.positiveEngine.ServiceTasks(ctx, id)
	nodeID := "n1"
	if len(e.nodes) > 0 && e.nodes[0].ID != "" {
		nodeID = e.nodes[0].ID
	}
	for i := range tasks {
		tasks[i].NodeID = nodeID
	}
	return tasks, err
}
func (e *placementEngine) CreateVolume(context.Context, string, map[string]string) error {
	e.record("create volume")
	return nil
}

// placementHosts is the servers of a placementEngine's nodes: the agent's server a, and each other node by name. A server
// in faults answers that error; every other server's host is the engine.
type placementHosts struct {
	e              *placementEngine
	servers        []string
	byNode         map[string]string
	faults         map[string]error
	volumes        map[string]map[string]string   // by server, then by Docker volume name: "yes" or "unlabelled"
	projectVolumes map[string]map[string][]string // by server, then by Compose project name
}

func (h *placementHosts) Host(_ context.Context, server string) (Host, error) {
	if err := h.faults[server]; err != nil {
		return nil, err
	}
	return composeVolumeHost{volumeHost{h.e, server, h.volumes[server]}, h.projectVolumes[server]}, nil
}

type composeVolumeHost struct {
	volumeHost
	projectVolumes map[string][]string
}

func (h composeVolumeHost) ProjectVolumes(_ context.Context, project string) ([]string, error) {
	return append([]string(nil), h.projectVolumes[project]...), nil
}

// volumeHost is one server's host in a placementCluster. It answers VolumeExists from that server's volumes: "yes" for
// one that exists, "unlabelled" for one the server's node refuses with its 403 scope fault, and absent otherwise.
type volumeHost struct {
	*placementEngine
	server  string
	volumes map[string]string
}

// CreateVolume records the create on this server, with its labels, and the volume then exists there.
func (h volumeHost) CreateVolume(_ context.Context, name string, labels map[string]string) error {
	h.record("create volume " + h.server + " " + name + " " + labels[scope.LabelProject] + "/" + labels[scope.LabelEnvironment])
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.volumes != nil {
		h.volumes[name] = "yes"
	}
	return nil
}

func (h volumeHost) VolumeExists(_ context.Context, name string) (bool, error) {
	h.mu.Lock()
	h.volumeQueries = append(h.volumeQueries, h.server+" "+name)
	h.mu.Unlock()
	switch h.volumes[name] {
	case "yes":
		return true, nil
	case "unlabelled":
		return false, &engine.StatusError{Code: 403, NotKedgrs: true}
	}
	return false, nil
}
func (h *placementHosts) Servers(context.Context) ([]string, error) { return h.servers, nil }
func (h *placementHosts) AgentServer() string                       { return "a" }
func (h *placementHosts) ServerOf(_ context.Context, node string) (string, error) {
	if name, ok := h.byNode[node]; ok {
		return name, nil
	}
	return "", &engine.UnknownNodeError{NodeID: node}
}

func readyNode(id, hostname string, labels map[string]string) engine.Node {
	return engine.Node{ID: id, Hostname: hostname, Role: "worker", Availability: "active", State: "ready", Labels: labels}
}

// placementCluster is the agent's node n1 (server a), n2 (server b, tier=db), n3 (server c, named by its hostname, with no
// kedgr.server label) and n4 (server d, tier=db).
func placementCluster(t *testing.T) (*Controller, *placementEngine, *placementHosts) {
	t.Helper()
	e := &placementEngine{positiveEngine: &positiveEngine{}, nodes: []engine.Node{
		readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode("n2", "host-b", map[string]string{"kedgr.server": "b", "tier": "db"}),
		readyNode("n3", "c", nil),
		readyNode("n4", "host-d", map[string]string{"kedgr.server": "d", "tier": "db"}),
	}}
	hs := &placementHosts{e: e, servers: []string{"a", "b", "c", "d"}, byNode: map[string]string{"n1": "a", "n2": "b", "n3": "c", "n4": "d"}, faults: map[string]error{}}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: e, Hosts: hs, Store: openStore(t), Environment: "test"}
	return c, e, hs
}

// placedManifest is dockerManifest with servers a to e, the web role placed by place, and its volumes. It sets no
// deploy_timeout: a placement test waits for the operation's end, never for a deadline on the real clock.
func placedManifest(place *manifest.Placement, servers bool, volumes ...string) manifest.Manifest {
	m := dockerManifest(nil)
	web := m.Apps["web"]
	web.Deploy.DeployTimeout = ""
	m.Apps["web"] = web
	if servers {
		m.Servers = map[string]manifest.Server{}
		for i, s := range []string{"a", "b", "c", "d", "e"} {
			m.Servers[s] = manifest.Server{SSH: "ops@" + s, Address: "10.0.0." + string(rune('1'+i)), Agent: i == 0}
		}
	}
	app := m.Apps["web"]
	app.Placement = place
	role := app.Roles["web"]
	role.Volumes = volumes
	app.Roles = map[string]manifest.Role{"web": role}
	m.Apps["web"] = app
	return m
}

func onServer(s string) *manifest.Placement { return &manifest.Placement{Server: &s} }
func onLabels(l map[string]string) *manifest.Placement {
	return &manifest.Placement{Labels: l}
}

// errText is err's text, or "" for no error, so a test compares a plan's refusal without dereferencing a plan that
// passed.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// deployPlaced plans, then runs, a deploy of m. Both answer the same refusal, or both pass.
func deployPlaced(t *testing.T, c *Controller, id string, m manifest.Manifest) (op, opErr string, planErr error) {
	t.Helper()
	req := Request{DeployRequest: api.DeployRequest{RequestID: id, App: "web", Version: "sha256:" + strings.Repeat("b", 64), Manifest: m}}
	_, planErr = c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	got := runBound(t, c.Store, c, req)
	return got.State, got.Err, planErr
}

// The placement check refuses a deploy before it changes anything: no service is created or updated, no image is pulled
// and no volume is created. kedgr plan shows the same refusal.
func TestPlacementCheckRefusesBeforeAnyChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		m      manifest.Manifest
		fault  error
		refuse string
	}{
		{"a server that has not joined", placedManifest(onServer("e"), true), nil, "app web: server e has not joined the cluster; set it up with kedgr setup"},
		{"a server without its label", placedManifest(onServer("c"), true), nil, "app web: server c has no kedgr.server label; set it up with kedgr setup"},
		{"labels no server has", placedManifest(onLabels(map[string]string{"tier": "gpu"}), false), nil, "app web role web: no ready, active server matches its placement"},
		{"an unreachable server", placedManifest(onServer("b"), true), &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}, "server b is unreachable"},
		{"a server with no node", placedManifest(onLabels(map[string]string{"tier": "db"}), false), &engine.ServerError{Server: "b", Fault: engine.ServerUnregistered}, "server b has no kedgr node"},
		{"data anywhere", placedManifest(nil, false, "data:/data"), nil, "app web has data and must name its server in a cluster of several servers"},
		{"data on labels two servers match", placedManifest(onLabels(map[string]string{"tier": "db"}), false, "data:/data"), nil, "app web has data and must name its server in a cluster of several servers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e, hs := placementCluster(t)
			if tc.fault != nil {
				hs.faults["b"] = tc.fault
			}
			state, opErr, planErr := deployPlaced(t, c, "refused", tc.m)
			if r, ok := reason.From(planErr); !ok || planErr.Error() != tc.refuse || r.PublicText() != tc.refuse {
				t.Errorf("plan: %v, want the public refusal %q", planErr, tc.refuse)
			}
			if state != "failed" || opErr != tc.refuse {
				t.Errorf("deploy %s %q, want failed %q", state, opErr, tc.refuse)
			}
			if got := e.changes(); len(got) != 0 {
				t.Errorf("the refused deploy made changes: %q", got)
			}
		})
	}
	// A placement the cluster can meet passes, and its service is constrained to it.
	c, e, _ := placementCluster(t)
	if state, opErr, planErr := deployPlaced(t, c, "placed", placedManifest(onServer("b"), true, "data:/data")); planErr != nil || state != "succeeded" {
		t.Fatalf("plan %v, deploy %s %q", planErr, state, opErr)
	}
	if !strings.Contains(string(e.spec), `"Constraints":["node.labels.kedgr.server==b"]`) {
		t.Fatalf("service spec %s", e.spec)
	}
}

// A rollback runs the live placement check too. A release deployed when the cluster had one node may keep data with no
// server; once a second node joins, rolling back to it would let Swarm move that data, so it is refused, and nothing
// changes.
func TestRollbackToLegacyDataIsRefusedInSeveralNodes(t *testing.T) {
	const refuse = "app web has data and must name its server in a cluster of several servers"
	c, e, _ := placementCluster(t)
	e.nodes = e.nodes[:1]
	if state, opErr, planErr := deployPlaced(t, c, "legacy", placedManifest(nil, false, "data:/data")); planErr != nil || state != "succeeded" {
		t.Fatalf("legacy release: plan %v, deploy %s %q", planErr, state, opErr)
	}
	req := Request{DeployRequest: api.DeployRequest{RequestID: "pinned", App: "web", Version: "sha256:" + strings.Repeat("c", 64), Manifest: placedManifest(onServer("a"), true, "data:/data")}}
	if op := runBound(t, c.Store, c, req); op.State != "succeeded" {
		t.Fatalf("pinned release: %s %q", op.State, op.Err)
	}
	e.nodes = append(e.nodes, readyNode("n2", "host-b", map[string]string{"kedgr.server": "b"}))
	before := len(e.changes())
	rollback := Request{DeployRequest: api.DeployRequest{RequestID: "rollback", App: "web", Kind: "rollback"}}
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, rollback); err == nil || err.Error() != refuse {
		t.Errorf("plan: %v, want %q", err, refuse)
	}
	if op := runBound(t, c.Store, c, rollback); op.State != "failed" || op.Err != refuse {
		t.Errorf("rollback %s %q, want failed %q", op.State, op.Err, refuse)
	}
	if got := e.changes()[before:]; len(got) != 0 {
		t.Errorf("the refused rollback made changes: %q", got)
	}
}

// A node that is drained, or not ready, runs no task, so it never meets a placement.
func TestPlacementCheckIgnoresDrainedNodes(t *testing.T) {
	const refuse = "app web role web: no ready, active server matches its placement"
	for _, tc := range []struct {
		availability, state string
		passes              bool
	}{
		{"drain", "ready", false},
		{"pause", "ready", false},
		{"active", "down", false},
		{"active", "ready", true},
	} {
		c, e, _ := placementCluster(t)
		e.nodes[1].Availability, e.nodes[1].State = tc.availability, tc.state
		state, opErr, planErr := deployPlaced(t, c, "drained", placedManifest(onServer("b"), true))
		if tc.passes != (planErr == nil && state == "succeeded") || !tc.passes && (errText(planErr) != refuse || opErr != refuse) {
			t.Errorf("%s/%s: plan %v, deploy %s %q", tc.availability, tc.state, planErr, state, opErr)
		}
	}
}
