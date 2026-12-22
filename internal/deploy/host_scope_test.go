package deploy

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// scopeNodes is the agent's node and a worker labelled tier=db, each with a Swarm node ID's form.
const (
	scopeNodeA = "scopenodeaaaaaaaaaaaaaaaa"
	scopeNodeB = "scopenodebbbbbbbbbbbbbbbb"
)

// scopeList is a cluster of the two scope nodes that counts each list of them.
type scopeList struct {
	mu    sync.Mutex
	lists int
}

func (l *scopeList) Nodes(context.Context) ([]engine.Node, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lists++
	return []engine.Node{
		readyNode(scopeNodeA, "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode(scopeNodeB, "host-b", map[string]string{"kedgr.server": "b", "tier": "db"}),
	}, nil
}

func (l *scopeList) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lists
}

// listedFinal is a finalCheckEngine in the scope nodes' cluster.
type listedFinal struct {
	*finalCheckEngine
	*scopeList
	listsBeforeRollout int
	serviceID          string
	pollMu             sync.Mutex
	polls              []scopePoll
}

type scopePoll struct {
	final bool
	nodes int
}

func (l *listedFinal) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	l.listsBeforeRollout = l.count()
	id, err := l.finalCheckEngine.CreateService(ctx, spec, auth)
	l.serviceID = id
	return id, err
}

func (l *listedFinal) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	if ref == l.serviceID && ref != "" {
		final := false
		if op, err := l.store.Active(ctx); err == nil {
			if intents, err := l.store.Intents(ctx, op.ID); err == nil {
				for _, i := range intents {
					var receipt struct{ ID string }
					if i.Phase == "verified" && json.Unmarshal(i.Receipt, &receipt) == nil && receipt.ID == ref {
						final = true
					}
				}
			}
		}
		l.pollMu.Lock()
		l.polls = append(l.polls, scopePoll{final: final})
		l.pollMu.Unlock()
	}
	return l.finalCheckEngine.InspectService(ctx, ref)
}

func (l *listedFinal) Nodes(ctx context.Context) ([]engine.Node, error) {
	l.pollMu.Lock()
	if len(l.polls) > 0 {
		l.polls[len(l.polls)-1].nodes++
	}
	l.pollMu.Unlock()
	return l.scopeList.Nodes(ctx)
}

func (l *listedFinal) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := l.finalCheckEngine.ServiceTasks(ctx, id)
	for i := range tasks {
		if tasks[i].NodeID == "" {
			tasks[i].NodeID = scopeNodeA
		}
	}
	return tasks, err
}

// listedRevert is a revertFake in the scope nodes' cluster.
type listedRevert struct {
	*revertFake
	*scopeList
}

// countedServers is servers a, the agent's, and b, both served by h, counting each server's Host lookups. A task's node
// is a's unless it is b's.
type countedServers struct {
	h       Host
	mu      sync.Mutex
	lookups map[string]int
}

func (s *countedServers) Host(_ context.Context, server string) (Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if server != "a" && server != "b" {
		return nil, &engine.UnknownServerError{Server: server}
	}
	s.lookups[server]++
	return s.h, nil
}
func (s *countedServers) Servers(context.Context) ([]string, error) { return []string{"a", "b"}, nil }
func (s *countedServers) AgentServer() string                       { return "a" }
func (s *countedServers) ServerOf(_ context.Context, node string) (string, error) {
	if node == scopeNodeB {
		return "b", nil
	}
	return "a", nil
}

func (s *countedServers) count(server string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookups[server]
}

// Placement and migration share one cluster view and one lookup of b's Host (F5). Each rollout poll and the
// separate final receipt-ID poll consume exactly one fresh node view for their health probes.
func TestADeployReadsTheClusterOnce(t *testing.T) {
	c, s, f := finalFixture(t, "", 1)
	e := &listedFinal{finalCheckEngine: f, scopeList: &scopeList{}}
	hs := &countedServers{h: f, lookups: map[string]int{}}
	c.Engine, c.Hosts = e, hs
	m := budgetManifest()
	a := m.Apps["web"]
	a.Deploy.DeployTimeout = ""
	delete(a.Roles, "b")
	a.Placement = onLabels(map[string]string{"tier": "db"})
	a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
	m.Apps["web"] = a
	f.oneOff.exits = []int{0, 0, 0}
	f.oneOff.versions = []string{"v1\n", "v2\n"}
	if op := finalDeploy(t, c, s, "scoped", "b", m); op.State != "succeeded" || op.SchemaBefore != "v1" || op.SchemaAfter != "v2" {
		t.Fatalf("deploy %s %q, schema %q -> %q", op.State, op.Err, op.SchemaBefore, op.SchemaAfter)
	}
	if e.listsBeforeRollout != 1 || hs.count("b") != 1 {
		t.Fatalf("placement+migration node lists %d, lookups of b %d, want 1 and 1", e.listsBeforeRollout, hs.count("b"))
	}
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	rollout, final := 0, 0
	for n, poll := range e.polls {
		if poll.nodes != 1 {
			t.Errorf("poll %d (final=%t) node lists %d, want 1", n+1, poll.final, poll.nodes)
		}
		if poll.final {
			final++
		} else {
			rollout++
		}
	}
	if rollout == 0 || final != 1 {
		t.Fatalf("rollout polls %d, final polls %d, want at least 1 and exactly 1", rollout, final)
	}
}

// A schema revert is one view of the cluster too: its placement check and its version, revert and final version
// commands, placed by the app's labels on b.
func TestASchemaRevertReadsTheClusterOnce(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	m := revertManifest()
	a := m.Apps["app"]
	a.Placement = onLabels(map[string]string{"tier": "db"})
	m.Apps["app"] = a
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	seed := func(request string, out state.Outcome, image string) {
		op, _, err := s.Admit(ctx, state.Admission{RequestID: request, ActorID: "admin", Kind: "deploy", App: "app", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if image != "" {
			source, err := json.Marshal(struct {
				Manifest manifest.Manifest `json:"manifest"`
				Image    string            `json:"image"`
			}{m, image})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 9000, Kind: "schema_source", Desired: source}); err != nil {
				t.Fatal(err)
			}
		}
		if err = s.Finish(ctx, op.ID, out); err != nil {
			t.Fatal(err)
		}
	}
	seed("old", state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: oldImage, Manifest: raw}}, "")
	seed("bad", state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"}, newImage)
	op := admitRevert(t, s)
	f := newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v1")
	e := &listedRevert{f, &scopeList{}}
	hs := &countedServers{h: f, lookups: map[string]int{}}
	c := &Controller{Engine: e, Hosts: hs, Store: s, Environment: "test"}
	c.execute(ctx, op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	if got, err := s.Operation(ctx, op.ID); err != nil || got.State != "succeeded" || got.SchemaBefore != "v2" || got.SchemaAfter != "v1" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	if lists, lookups := e.count(), hs.count("b"); lists != 1 || lookups != 1 {
		t.Fatalf("node lists %d, lookups of b %d, want 1 and 1", lists, lookups)
	}
}
