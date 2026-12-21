package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/session"
	"kedgr/internal/state"
)

// listedEngine is a one-off fake that also lists the cluster's nodes.
type listedEngine struct {
	*hookEngine
	nodes []engine.Node
}

func (e listedEngine) Nodes(context.Context) ([]engine.Node, error) { return e.nodes, nil }

// namedServers is the Host of each server by name, and the server of each node. A server in faults answers that error.
type namedServers struct {
	agent  string
	hosts  map[string]Host
	nodes  map[string]string
	faults map[string]error
}

func (n namedServers) Host(_ context.Context, s string) (Host, error) {
	if err := n.faults[s]; err != nil {
		return nil, err
	}
	h, ok := n.hosts[s]
	if !ok {
		return nil, &engine.UnknownServerError{Server: s}
	}
	return h, nil
}
func (n namedServers) Servers(context.Context) ([]string, error) {
	return slices.Sorted(maps.Keys(n.hosts)), nil
}
func (n namedServers) AgentServer() string { return n.agent }
func (n namedServers) ServerOf(_ context.Context, node string) (string, error) {
	if s, ok := n.nodes[node]; ok {
		return s, nil
	}
	return "", &engine.UnknownNodeError{NodeID: node}
}

// diagnosedHook is a one-off server that also records the diagnosis of a failed one-off.
type diagnosedHook struct{ *hookEngine }

func (h diagnosedHook) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	h.calls = append(h.calls, "diagnose")
	return engine.ContainerDiagnosis{State: "exited"}, nil
}
func (h diagnosedHook) LogTail(context.Context, string, int, int) (string, bool, error) {
	return "", false, nil
}

// twoServerHooks is hookFixture over servers a, the agent's, and b, each with its own one-off engine, the app placed on b.
func twoServerHooks(t *testing.T, b Host) (*Controller, *hookEngine, string, preparedPlan) {
	t.Helper()
	c, fa, id, p := hookFixture(t)
	c.Engine = listedEngine{fa, []engine.Node{
		readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode("n2", "host-b", map[string]string{"kedgr.server": "b"}),
	}}
	c.Hosts = namedServers{agent: "a", hosts: map[string]Host{"a": fa, "b": b}, nodes: map[string]string{"n1": "a", "n2": "b"}}
	a := p.Request.Manifest.Apps["app"]
	a.Placement = onServer("b")
	p.Request.Manifest.Apps["app"] = a
	return c, fa, id, p
}

// A hook of an app placed on server b runs in a container on b, and a failed one is diagnosed there. The agent's server
// records nothing.
func TestHooksRunOnTheRolesServer(t *testing.T) {
	for _, tc := range []struct {
		name string
		exit int
		want []string
	}{
		{"a hook that passes", 0, []string{"create", "start", "wait"}},
		{"a hook that fails", 2, []string{"create", "start", "wait", "diagnose"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fb := &hookEngine{exits: []int{tc.exit}}
			c, fa, id, p := twoServerHooks(t, diagnosedHook{fb})
			fb.store, fb.op = fa.store, id
			fa.exits = []int{tc.exit}
			a := p.Request.Manifest.Apps["app"]
			a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"pre"}}}
			p.Request.Manifest.Apps["app"] = a
			_, _, err := c.runPre(context.Background(), id, p)
			if (err == nil) != (tc.exit == 0) {
				t.Fatalf("pre hooks: %v", err)
			}
			if !slices.Equal(fb.calls, tc.want) || len(fa.calls) != 0 {
				t.Fatalf("server b %q, server a %q, want b %q and a nothing", fb.calls, fa.calls, tc.want)
			}
		})
	}
}

// A hook whose placement no server can meet never runs, and the deploy's failure says why, in a public text.
func TestAHookWithNoServerSaysWhy(t *testing.T) {
	fb := &hookEngine{}
	c, fa, id, p := twoServerHooks(t, fb)
	a := p.Request.Manifest.Apps["app"]
	a.Placement = onLabels(map[string]string{"tier": "none"})
	a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"pre"}}}
	p.Request.Manifest.Apps["app"] = a
	const want = "app app: no ready, active server matches its placement"
	_, _, err := c.runPre(context.Background(), id, p)
	if got := hookFailureText(err, "pre"); got.Text() != want || !PublicMessage(got.Text()) {
		t.Fatalf("pre hooks: %v, reported %q, want %q", err, got.Text(), want)
	}
	if len(fa.calls)+len(fb.calls) != 0 {
		t.Fatalf("a hook ran: a %q, b %q", fa.calls, fb.calls)
	}
}

// listedRun is a run fake that also lists the cluster's nodes.
type listedRun struct {
	*runFake
	nodes []engine.Node
}

func (e listedRun) Nodes(context.Context) ([]engine.Node, error) { return e.nodes, nil }

// volumedRun is a run fake on a registered server, which holds no volume until one is created.
type volumedRun struct{ *runFake }

func (r volumedRun) VolumeExists(context.Context, string) (bool, error) { return false, nil }
func (r volumedRun) CreateVolume(_ context.Context, name string, _ map[string]string) error {
	r.log("create volume " + name)
	return nil
}

// kedgr run of a role placed on server b runs its container on b, once the role's volume exists there. The agent's server
// records nothing.
func TestRunRunsOnTheRolesServer(t *testing.T) {
	m := runManifest("main")
	role := m.Apps["web"].Roles["main"]
	role.Placement, role.Volumes = onServer("b"), []string{"data:/data"}
	m.Apps["web"].Roles["main"] = role
	c, fa, _ := runFixture(t, m)
	fb := newRunFake()
	fb.logs = []byte("done\n")
	c.Engine = listedRun{fa, []engine.Node{
		readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode("n2", "host-b", map[string]string{"kedgr.server": "b"}),
	}}
	// The data check asks every server for the role's volume; a holds none.
	c.Hosts = namedServers{agent: "a", hosts: map[string]Host{"a": holdingRun{fa, ""}, "b": volumedRun{fb}}, nodes: map[string]string{"n1": "a", "n2": "b"}}
	op, _, err := admit(t, c, context.Background(), runAdmin, runRequest("r1", "true"))
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("state %s: %s", got.State, got.Err)
	}
	if got, want := fb.callList(), "create volume proj-test_data,create,start,wait,logs,remove"; got != want || fa.callList() != "" {
		t.Fatalf("server b %s, server a %s, want b %s and a nothing", got, fa.callList(), want)
	}
}

// An image job of a role placed by labels runs on an eligible server that carries them: of a, with no label, and b,
// labelled tier=api, it runs on b. A run session of a role pinned to b opens on b. The agent's server records nothing.
func TestImageJobRunsOnAMatchingServer(t *testing.T) {
	m := runManifest("main")
	role := m.Apps["web"].Roles["main"]
	role.Placement = onLabels(map[string]string{"tier": "api"})
	m.Apps["web"].Roles["main"] = role
	c, fa, _ := runFixture(t, m)
	fb := newRunSessionFake()
	c.Engine = listedRun{fa, []engine.Node{
		readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode("n2", "host-b", map[string]string{"kedgr.server": "b", "tier": "api"}),
	}}
	c.Hosts = namedServers{agent: "a", hosts: map[string]Host{"a": fa, "b": fb}, nodes: map[string]string{"n1": "a", "n2": "b"}}
	out, err := c.RunCommand(context.Background(), m, "job", "nightly", "1", manifest.Job{App: "web", Role: "main", Command: []string{"true"}}, jobs.Streams{})
	if err != nil || out.Exit == nil || *out.Exit != 0 {
		t.Fatalf("job: %+v, %v", out, err)
	}
	if got := fb.callList(); got != "create,start,wait,remove" || fa.callList() != "" {
		t.Fatalf("server b %s, server a %s, want the job on b", got, fa.callList())
	}
	s, err := c.OpenSession(context.Background(), sessionAdmin, session.Request{Kind: "run", App: "web", Command: []string{"sh"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := fb.callList(); !strings.HasPrefix(got, "create,start,wait,remove,create,attach ") || fa.callList() != "" {
		t.Fatalf("server b %s, server a %s, want the session on b", got, fa.callList())
	}
}

// The containers an earlier agent process left are removed on every server. A server that cannot answer is skipped with a
// fixed log line, so the others are still cleaned; a server with no kedgr node holds none and is skipped quietly.
func TestOrphanSessionsAreRemovedOnEveryServer(t *testing.T) {
	c, fa := runSessionFixture(t)
	fb := newRunSessionFake()
	var logs bytes.Buffer
	c.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	fa.labels["mine-a"] = map[string]string{"kedgr.environment": "test", "kedgr.session": "a", "kedgr.oneoff": "session"}
	fb.labels["mine-b"] = map[string]string{"kedgr.environment": "test", "kedgr.job": "report", "kedgr.oneoff": "job"}
	fb.labels["other-b"] = map[string]string{"kedgr.environment": "prod", "kedgr.session": "c"}
	c.Hosts = namedServers{agent: "a", hosts: map[string]Host{"a": fa, "b": fb, "c": fa, "d": fa}, faults: map[string]error{
		"c": &engine.ServerError{Server: "c", Fault: engine.ServerUnreachable},
		"d": &engine.ServerError{Server: "d", Fault: engine.ServerUnregistered},
	}}
	if err := c.RemoveOrphanSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, keptA := fa.labels["mine-a"]
	_, keptB := fb.labels["mine-b"]
	_, otherB := fb.labels["other-b"]
	if keptA || keptB || !otherB {
		t.Fatalf("left on a %v, on b %v, other environment's on b %v, want only the other environment's", keptA, keptB, otherB)
	}
	var lines []map[string]any
	for line := range strings.Lines(logs.String()) {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, record)
	}
	if len(lines) != 1 || lines[0]["msg"] != "session cleanup skipped a server that cannot answer" || lines[0]["server"] != "c" {
		t.Fatalf("log %v, want one fixed line for server c", lines)
	}
}

// recoveryServer is a server for one-off recovery: it holds the containers in held, by name, running until stopped, and
// answers 404 for any other.
type recoveryServer struct {
	Host
	oneOffEngine
	held    map[string]engine.ContainerSnapshot
	stopped []string
}

func (s *recoveryServer) InspectContainer(_ context.Context, name string) (engine.ContainerSnapshot, error) {
	for key, snap := range s.held {
		if key == name || snap.ID == name {
			return snap, nil
		}
	}
	return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
}
func (s *recoveryServer) StopContainer(_ context.Context, id string, _ int) error {
	s.stopped = append(s.stopped, id)
	for key, snap := range s.held {
		if snap.ID == id {
			snap.Running = false
			s.held[key] = snap
		}
	}
	return nil
}

// Recovery of an interrupted one-off asks every server for its container, so one left running on server b is stopped
// there. A server that cannot answer leaves the recovery unfinished rather than the container unseen; a server with no
// kedgr node runs no one-off and is skipped.
func TestRecoveryStopsAOneOffOnItsServer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		faults map[string]error
		fail   bool
	}{
		{"every server answers", nil, false},
		{"a server with no kedgr node", map[string]error{"c": &engine.ServerError{Server: "c", Fault: engine.ServerUnregistered}}, false},
		{"a server that cannot answer", map[string]error{"c": &engine.ServerError{Server: "c", Fault: engine.ServerUnreachable}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, id, _ := hookFixture(t)
			const name = "kedgr-pre_hook-stage-op-1"
			if err := c.Store.RecordIntent(context.Background(), id, state.Intent{Ordinal: preHookOrdinal, Kind: "oneoff", Role: "pre_hook", Name: name, Desired: []byte(`{}`)}); err != nil {
				t.Fatal(err)
			}
			labels := c.id().Labels()
			labels["kedgr.operation"], labels["kedgr.oneoff"] = id, "pre_hook"
			a := &recoveryServer{held: map[string]engine.ContainerSnapshot{}}
			b := &recoveryServer{held: map[string]engine.ContainerSnapshot{name: {ID: "c1", Labels: labels, Running: true}}}
			c.Hosts = namedServers{agent: "a", hosts: map[string]Host{"a": a, "b": b, "c": &recoveryServer{}}, faults: tc.faults}
			err := c.recoverHooks(context.Background(), id)
			if tc.fail {
				if err == nil || len(b.stopped) != 0 {
					t.Fatalf("recovery with a server that cannot answer: %v, stopped on b %q, want an error and nothing stopped", err, b.stopped)
				}
				return
			}
			if err != nil || !slices.Equal(b.stopped, []string{"c1"}) || len(a.stopped) != 0 {
				t.Fatalf("recovery: %v, stopped on b %q and on a %q, want c1 on b", err, b.stopped, a.stopped)
			}
		})
	}
}
