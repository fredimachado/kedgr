package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/observation"
	"kedgr/internal/state"
)

// onNodeN2 is a cluster whose every task runs on node n2.
type onNodeN2 struct{ Engine }

func (c onNodeN2) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := c.Engine.ServiceTasks(ctx, id)
	for i := range tasks {
		tasks[i].NodeID = "n2"
	}
	return tasks, err
}

// localConnectorFailingNodes places connector tasks on the agent's node n1 and fails every cluster node listing.
type localConnectorFailingNodes struct {
	Engine
	nodeCalls int
}

func (c *localConnectorFailingNodes) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := c.Engine.ServiceTasks(ctx, id)
	for i := range tasks {
		tasks[i].NodeID = "n1"
	}
	return tasks, err
}

func (c *localConnectorFailingNodes) Nodes(context.Context) ([]engine.Node, error) {
	c.nodeCalls++
	return nil, errors.New("swarm node list failed")
}

// failingNodesCluster satisfies engine.Cluster for engine.Assemble while failing Nodes.
type failingNodesCluster struct{ engine.Cluster }

func (failingNodesCluster) Nodes(context.Context) ([]engine.Node, error) {
	return nil, errors.New("swarm node list failed")
}

// A connector replica counts as running when it is healthy on the server that runs it: the connector's task is on b,
// healthy there, and the agent's server a, which does not have the container, is never asked.
func TestIngressStatusCountsRemoteConnectors(t *testing.T) {
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply", ingressManifest(t, ""))
	hosts := twoServers{a: &serverHost{name: "a"}, b: &serverHost{name: "b", health: "healthy"}}
	f.ctrl.Engine, f.ctrl.Hosts = onNodeN2{f.docker}, hosts
	status, err := f.ctrl.IngressStatus(context.Background())
	if err != nil || len(status.Connector) != 1 || status.Connector[0].Running != 1 || status.Connector[0].Desired != 1 {
		t.Fatalf("connector %+v, %v; want running 1 of 1", status.Connector, err)
	}
	if got := hosts.a.callList(); got != "" {
		t.Errorf("the agent's server a was asked: %q", got)
	}
	if got := hosts.b.callList(); got == "" {
		t.Error("server b, which runs the connector, was not asked")
	}
}

// A healthy connector running on the agent's own node still counts as running when the cluster node inventory fails:
// Resolver.ServerOf resolves the agent's node without listing nodes, so serviceReplicas must not list nodes first.
func TestIngressStatusKeepsLocalConnectorWhenNodesFail(t *testing.T) {
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply", ingressManifest(t, ""))
	agent := &serverHost{name: "a", health: "healthy"}
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agentDaemon{h: agent}})
	if err != nil {
		t.Fatal(err)
	}
	cluster := &localConnectorFailingNodes{Engine: f.docker}
	f.ctrl.Engine = cluster
	f.ctrl.Hosts = EngineHosts(engine.Assemble(failingNodesCluster{}, hs).Hosts())

	status, err := f.ctrl.IngressStatus(context.Background())
	if err != nil || len(status.Connector) != 1 || status.Connector[0].Running != 1 || status.Connector[0].Desired != 1 {
		t.Fatalf("connector %+v, %v; want running 1 of 1", status.Connector, err)
	}
	if cluster.nodeCalls != 0 {
		t.Fatalf("Nodes called %d times, want 0", cluster.nodeCalls)
	}
	if got := agent.callList(); got == "" {
		t.Error("the agent's server a was not asked for local connector health")
	}
}

func uncheckedConnector(role string) string {
	return "role " + role + ": the health of some connector replicas could not be checked"
}

// A connector whose container health cannot be read is named as a problem, and the rest of the status is the same as
// with a readable one.
func TestIngressStatusReportsUncheckedConnectors(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "api")
	f.applyIngress("apply", protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", "api.example.com")))
	f.cf.SetOrganization("fixture.cloudflareaccess.com", "24h")
	b := &serverHost{name: "b", health: "healthy"}
	f.ctrl.Engine, f.ctrl.Hosts = onNodeN2{f.docker}, twoServers{a: &serverHost{name: "a"}, b: b}
	want, err := f.ctrl.IngressStatus(t.Context())
	if err != nil || len(want.Connector) != 1 || want.Connector[0].Running != 1 || want.Problems != nil {
		t.Fatalf("status %+v, %v; want a healthy connector and no problem", want, err)
	}
	if want.Tunnel == nil || len(want.Routes) != 1 || want.Routes[0].Access != "family" || want.GlobalSession != "24h" {
		t.Fatalf("status %+v; want tunnel, route and Access data", want)
	}

	b.health = ""
	got, err := f.ctrl.IngressStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want.Connector[0].Running, want.Problems = 0, []string{uncheckedConnector(want.Connector[0].Role)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("status %+v, want %+v", got, want)
	}

	bindings, err := f.store.Bindings(t.Context(), manifest.ConnectorAppName)
	if err != nil || len(bindings) != 1 {
		t.Fatalf("bindings %+v, %v", bindings, err)
	}
	row, coverage, err := f.ctrl.serviceReplicas(t.Context(), bindings[0], f.ctrl.rollout().connectorReader())
	if err != nil || row != want.Connector[0] {
		t.Errorf("row %+v, %v; want %+v", row, err, want.Connector[0])
	}
	if !observation.Fold(coverage, func(struct{}) bool { return false }, func() bool { return false }, func(string) bool { return true }) {
		t.Errorf("coverage %+v, want unknown", coverage)
	}
}

// connectorUnit is one connector service of a role, with the tasks it lists.
type connectorUnit struct {
	role    string
	desired int
	tasks   []engine.ServiceTask
}

// connectorUnits is a cluster of the agent's node n1, node n2 with server b, and the connector's services by ID.
type connectorUnits struct {
	*countedCluster
	services map[string]*convergeTestCluster
}

func (c connectorUnits) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	return c.services[ref].InspectService(ctx, ref)
}
func (c connectorUnits) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	return c.services[id].ServiceTasks(ctx, id)
}

// seedConnector records managed ingress whose connector app binds one service for each unit, and returns those services.
// The Cloudflare token is missing, so a status makes no network call.
func seedConnector(t *testing.T, s *state.Store, units ...connectorUnit) connectorUnits {
	t.Helper()
	cluster := connectorUnits{
		countedCluster: &countedCluster{nodes: []engine.Node{
			readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
			readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"}),
		}},
		services: map[string]*convergeTestCluster{},
	}
	var bindings []state.Binding
	numbers := map[string]int{}
	for i, u := range units {
		id := connectorService(i)
		numbers[u.role]++
		bindings = append(bindings, state.Binding{App: manifest.ConnectorAppName, Role: u.role, Name: id, ServiceID: id, Unit: numbers[u.role]})
		cluster.services[id] = &convergeTestCluster{service: engine.ServiceSnapshot{ID: id, Spec: convergeReplicatedSpec(id, u.desired, "op-new")}, tasks: u.tasks}
	}
	ctx := t.Context()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "connector", ActorID: "admin", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIngress(ctx, op.ID, state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: "tunnel", TunnelName: ingressTunnel}); err != nil {
		t.Fatal(err)
	}
	release := &state.Release{App: manifest.ConnectorAppName, Digest: "digest", Manifest: json.RawMessage(`{}`), Bindings: bindings}
	if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: release}); err != nil {
		t.Fatal(err)
	}
	return cluster
}

func connectorService(unit int) string { return "svc-" + string(rune('0'+unit)) }

// connectorTask is a running task of the unit's current generation. Its container is "c-" and the ID.
func connectorTask(unit int, id string, slot uint64, node string) engine.ServiceTask {
	return convergeTask(id, connectorService(unit), "op-new", "running", "running", slot, node)
}

// connectorController reads the units through the engine's own server lookup: n1 is agent, and n2 the registered server b.
func connectorController(t *testing.T, s *state.Store, cluster connectorUnits, agent *countingAgentHost, b *healthPipeNode) *Controller {
	t.Helper()
	hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agent})
	if err != nil {
		t.Fatal(err)
	}
	hs.RegisterForTest(engine.Remote{NodeID: "n2", Address: netip.MustParseAddrPort("127.0.0.1:1"), Token: []byte("tok-b")}, b.servePipe(t, "n2"))
	return &Controller{Store: s, Engine: cluster, Hosts: EngineHosts(engine.Assemble(cluster, hs).Hosts()), Environment: "test", Project: "demo"}
}

// The count holds only confirmed healthy replicas. A role is named once when the health of any of its running replicas
// could not be read, and never for a replica that is known not to be healthy.
func TestIngressStatusCountsConfirmedConnectors(t *testing.T) {
	healthy := func(unit int, id string, slot uint64) engine.ServiceTask { return connectorTask(unit, id, slot, "n1") }
	// Server b answers, and has none of the containers.
	unread := func(unit int, id string, slot uint64) engine.ServiceTask { return connectorTask(unit, id, slot, "n2") }
	stopped := unread(0, "t2", 2)
	stopped.State = "failed"
	older := unread(0, "t2", 2)
	older.Labels = map[string]string{"kedgr.operation": "op-old"}
	for _, tc := range []struct {
		name     string
		units    []connectorUnit
		running  []int
		problems []string
	}{
		{"healthy then unread", []connectorUnit{{"connector", 2, []engine.ServiceTask{healthy(0, "t1", 1), unread(0, "t2", 2)}}}, []int{1}, []string{uncheckedConnector("connector")}},
		{"unread then healthy", []connectorUnit{{"connector", 2, []engine.ServiceTask{unread(0, "t2", 2), healthy(0, "t1", 1)}}}, []int{1}, []string{uncheckedConnector("connector")}},
		{"two unread in one role", []connectorUnit{{"connector", 2, []engine.ServiceTask{unread(0, "t1", 1), unread(0, "t2", 2)}}}, []int{0}, []string{uncheckedConnector("connector")}},
		{"two units of one role", []connectorUnit{
			{"connector", 1, []engine.ServiceTask{unread(0, "t1", 1)}},
			{"connector", 1, []engine.ServiceTask{unread(1, "t2", 1)}},
		}, []int{0, 0}, []string{uncheckedConnector("connector")}},
		{"distinct roles", []connectorUnit{
			{"alpha", 1, []engine.ServiceTask{unread(0, "t1", 1)}},
			{"beta", 1, []engine.ServiceTask{healthy(1, "t2", 1)}},
			{"gamma", 1, []engine.ServiceTask{unread(2, "t3", 1)}},
		}, []int{0, 1, 0}, []string{uncheckedConnector("alpha"), uncheckedConnector("gamma")}},
		{"unhealthy", []connectorUnit{{"connector", 2, []engine.ServiceTask{healthy(0, "t1", 1), healthy(0, "sick", 2)}}}, []int{1}, nil},
		{"no health check", []connectorUnit{{"connector", 1, []engine.ServiceTask{healthy(0, "unchecked", 1)}}}, []int{0}, nil},
		{"no tasks", []connectorUnit{{"connector", 2, nil}}, []int{0}, nil},
		{"task not running", []connectorUnit{{"connector", 2, []engine.ServiceTask{healthy(0, "t1", 1), stopped}}}, []int{1}, nil},
		{"task of another generation", []connectorUnit{{"connector", 2, []engine.ServiceTask{healthy(0, "t1", 1), older}}}, []int{1}, nil},
		{"task listed twice", []connectorUnit{{"connector", 2, []engine.ServiceTask{healthy(0, "t1", 1), healthy(0, "t1", 1)}}}, []int{1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t)
			agent := &countingAgentHost{health: map[string]string{"c-t1": "healthy", "c-t2": "healthy", "c-sick": "unhealthy"}}
			status, err := connectorController(t, s, seedConnector(t, s, tc.units...), agent, &healthPipeNode{}).IngressStatus(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var want []RoleStatus
			for i, u := range tc.units {
				want = append(want, RoleStatus{Role: u.role, Service: connectorService(i), Running: tc.running[i], Desired: u.desired})
			}
			if !slices.Equal(status.Connector, want) {
				t.Errorf("connector %+v, want %+v", status.Connector, want)
			}
			if !slices.Equal(status.Problems, tc.problems) {
				t.Errorf("problems %q, want %q", status.Problems, tc.problems)
			}
			if ids := agent.inspectedIDs(); len(slices.Compact(slices.Clone(ids))) != len(ids) {
				t.Errorf("a container was inspected twice: %q", ids)
			}
		})
	}
}

// A server that accepts a hello and never answers costs the whole request one timeout, however many replicas and services
// it runs. The next request asks it again.
func TestIngressStatusSharesStalledServerLookup(t *testing.T) {
	s := openStore(t)
	cluster := seedConnector(t, s,
		connectorUnit{"connector", 5, []engine.ServiceTask{
			connectorTask(0, "b1", 1, "n2"), connectorTask(0, "b2", 2, "n2"), connectorTask(0, "b3", 3, "n2"), connectorTask(0, "b4", 4, "n2"),
			connectorTask(0, "a1", 5, "n1"),
		}},
		connectorUnit{"edge", 1, []engine.ServiceTask{connectorTask(1, "b5", 1, "n2")}},
	)
	synctest.Test(t, func(t *testing.T) {
		b := &healthPipeNode{health: map[string]string{"c-b1": "healthy", "c-b2": "healthy", "c-b3": "healthy", "c-b4": "healthy", "c-b5": "healthy"}}
		b.stalled.Store(true)
		c := connectorController(t, s, cluster, &countingAgentHost{health: map[string]string{"c-a1": "healthy"}}, b)
		read := func(what string, running []int, problems []string, hellos int, took time.Duration) {
			t.Helper()
			start := time.Now()
			status, err := c.IngressStatus(t.Context())
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if got := time.Since(start); got != took {
				t.Errorf("%s took %v, want %v", what, got, took)
			}
			if got := b.helloCount(); got != hellos {
				t.Errorf("%s: %d hellos so far, want %d", what, got, hellos)
			}
			want := []RoleStatus{{Role: "connector", Service: connectorService(0), Running: running[0], Desired: 5}, {Role: "edge", Service: connectorService(1), Running: running[1], Desired: 1}}
			if !slices.Equal(status.Connector, want) {
				t.Errorf("%s: connector %+v, want %+v", what, status.Connector, want)
			}
			if !slices.Equal(status.Problems, problems) {
				t.Errorf("%s: problems %q, want %q", what, status.Problems, problems)
			}
		}
		read("stalled", []int{1, 0}, []string{uncheckedConnector("connector"), uncheckedConnector("edge")}, 1, 5*time.Second)
		if got := b.inspectedIDs(); len(got) != 0 {
			t.Errorf("the stalled server was asked for %q", got)
		}
		b.stalled.Store(false)
		read("recovered", []int{5, 1}, nil, 2, 0)
	})
}

// A manager that stalls on its node list costs the whole request one timeout, however many replicas run on other servers.
// The agent's own replica needs no node list and still counts. The next request lists the nodes again.
func TestIngressStatusSharesStalledNodeList(t *testing.T) {
	s := openStore(t)
	cluster := seedConnector(t, s, connectorUnit{"connector", 5, []engine.ServiceTask{
		connectorTask(0, "b1", 1, "n2"), connectorTask(0, "b2", 2, "n2"), connectorTask(0, "b3", 3, "n2"), connectorTask(0, "b4", 4, "n2"),
		connectorTask(0, "a1", 5, "n1"),
	}})
	synctest.Test(t, func(t *testing.T) {
		b := &healthPipeNode{health: map[string]string{"c-b1": "healthy", "c-b2": "healthy", "c-b3": "healthy", "c-b4": "healthy"}}
		c := connectorController(t, s, cluster, &countingAgentHost{health: map[string]string{"c-a1": "healthy"}}, b)
		read := func(what string, running int, problems []string, lists int, took time.Duration) {
			t.Helper()
			start := time.Now()
			status, err := c.IngressStatus(t.Context())
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if got := time.Since(start); got != took {
				t.Errorf("%s took %v, want %v", what, got, took)
			}
			if got := cluster.listed(); got != lists {
				t.Errorf("%s: %d node lists so far, want %d", what, got, lists)
			}
			if want := []RoleStatus{{Role: "connector", Service: connectorService(0), Running: running, Desired: 5}}; !slices.Equal(status.Connector, want) {
				t.Errorf("%s: connector %+v, want %+v", what, status.Connector, want)
			}
			if !slices.Equal(status.Problems, problems) {
				t.Errorf("%s: problems %q, want %q", what, status.Problems, problems)
			}
		}
		cluster.failNodes = func() error {
			<-time.After(5 * time.Second) // the engine client's limit for one manager read
			return context.DeadlineExceeded
		}
		read("stalled", 1, []string{uncheckedConnector("connector")}, 1, 5*time.Second)
		cluster.failNodes = nil
		read("recovered", 5, nil, 2, 0)
	})
}

// A canceled request has no replica count: the health reads it cut short prove nothing.
func TestServiceReplicasStopsWithItsRequest(t *testing.T) {
	s := openStore(t)
	cluster := seedConnector(t, s, connectorUnit{"connector", 1, []engine.ServiceTask{connectorTask(0, "t1", 1, "n1")}})
	c := connectorController(t, s, cluster, &countingAgentHost{health: map[string]string{"c-t1": "healthy"}}, &healthPipeNode{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	row, _, err := c.serviceReplicas(ctx, state.Binding{Role: "connector", Name: connectorService(0), ServiceID: connectorService(0)}, c.rollout().connectorReader())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("row %+v, %v; want %v", row, err, context.Canceled)
	}
}
