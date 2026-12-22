package agent

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// boundedRead refuses a read without the request's bounded context, as the real engine cannot send a request without one.
func boundedRead(ctx context.Context) error {
	if ctx == nil {
		return errors.New("read without a context")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("read without a deadline")
	}
	return nil
}

// serverCluster is a Swarm cluster of nodes and services, each service with its tasks. Every read fails with err when it is
// set, and when it does not get a bounded context.
type serverCluster struct {
	engine.Cluster
	nodes    []engine.Node
	services []engine.InventoryService
	tasks    map[string][]engine.ServiceTask
	err      error
}

func (c *serverCluster) Nodes(ctx context.Context) ([]engine.Node, error) {
	if err := boundedRead(ctx); err != nil {
		return nil, err
	}
	return c.nodes, c.err
}
func (c *serverCluster) InventoryServices(ctx context.Context) ([]engine.InventoryService, error) {
	if err := boundedRead(ctx); err != nil {
		return nil, err
	}
	return c.services, c.err
}
func (c *serverCluster) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	if err := boundedRead(ctx); err != nil {
		return nil, err
	}
	return c.tasks[id], c.err
}

// nodeDaemon is a daemon that runs on the Swarm node node.
type nodeDaemon struct {
	engine.Host
	node string
}

func (d nodeDaemon) NodeID(ctx context.Context) (string, error) { return d.node, boundedRead(ctx) }

// ownedService is a service labelled as the environment id's, or as no environment's when id is empty.
func ownedService(id scope.ID, serviceID string) engine.InventoryService {
	labels := map[string]string{}
	if id != (scope.ID{}) {
		labels = map[string]string{scope.LabelProject: id.Project, scope.LabelEnvironment: id.Environment}
	}
	spec, err := json.Marshal(map[string]any{"Name": serviceID, "Labels": labels})
	if err != nil {
		panic(err)
	}
	return engine.InventoryService{ID: serviceID, Spec: spec}
}

// serversHost is a host of the environments demo/lab and shop/lab, with a reader token for each, whose engine is the cluster
// c with the agent's server box on node n1.
func serversHost(t *testing.T, c *serverCluster) (*Host, [2]scope.ID, [2]string) {
	t.Helper()
	sh, f, ids, readers := clusterRouteFile(t)
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": nodeDaemon{node: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	sh.Engine = engine.Assemble(c, hs)
	return openClusterRouteHost(t, sh, f), ids, readers
}

func decodeServers(t *testing.T, body string) []api.Server {
	t.Helper()
	var rows []api.Server
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		t.Fatalf("servers %s: %v", body, err)
	}
	return rows
}

func TestServersRouteListsTheAgentsServer(t *testing.T) {
	c := &serverCluster{nodes: []engine.Node{{ID: "n1", Hostname: "box", Role: "manager", Availability: "active", State: "ready", Addr: "10.0.0.1"}}}
	h, ids, readers := serversHost(t, c)
	path := ids[0].APIPath() + "servers"
	w := serve(h, "GET", path, readers[0], "")
	if w.Code != 200 {
		t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
	}
	want := []api.Server{{Name: "box", Role: "manager", Agent: true, Address: "10.0.0.1", State: "ready", Availability: "active", Labels: map[string]string{}, Node: "agent"}}
	if got := decodeServers(t, w.Body.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers %+v; want %+v", got, want)
	}
	for _, tc := range []struct {
		method, token string
		status        int
		body          string
	}{
		{"GET", readers[1], 401, `{"code":"unauthorized","message":"unauthorized"}`},
		{"POST", readers[0], 405, `{"code":"method_not_allowed","message":"method not allowed"}`},
	} {
		if w := serve(h, tc.method, path, tc.token, ""); w.Code != tc.status || strings.TrimSpace(w.Body.String()) != tc.body {
			t.Errorf("%s %s: %d %s; want %d %s", tc.method, path, w.Code, w.Body.String(), tc.status, tc.body)
		}
	}
	c.err = errors.New("private Docker failure")
	if w := serve(h, "GET", path, readers[0], ""); w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"code":"docker_unavailable","message":"docker unavailable"}` {
		t.Errorf("Docker failure: %d %s; want 503 docker_unavailable", w.Code, w.Body.String())
	}
}

func TestServersRouteCountsOnlyThisEnvironmentsTasks(t *testing.T) {
	demo, shop := scope.ID{Project: "demo", Environment: "lab"}, scope.ID{Project: "shop", Environment: "lab"}
	running := func(id, node string) engine.ServiceTask {
		return engine.ServiceTask{ID: id, NodeID: node, State: "running", DesiredState: "running"}
	}
	c := &serverCluster{
		nodes: []engine.Node{
			{ID: "n3", Hostname: "w3", Role: "worker"},
			{ID: "n1", Hostname: "box", Role: "manager"},
			{ID: "n2", Hostname: "w2", Role: "worker", Labels: map[string]string{"kedgr.server": "api2"}},
		},
		services: []engine.InventoryService{ownedService(demo, "s-demo"), ownedService(shop, "s-shop"), ownedService(scope.ID{}, "s-free")},
		tasks: map[string][]engine.ServiceTask{
			"s-demo": {running("t1", "n1"), running("t2", "n2"),
				{ID: "t3", NodeID: "n2", State: "shutdown", DesiredState: "shutdown"},
				{ID: "t4", State: "pending", DesiredState: "running"}},
			"s-shop": {running("t5", "n2"), running("t6", "n3")},
			"s-free": {running("t7", "n1")},
		},
	}
	h, ids, readers := serversHost(t, c)
	for i, want := range [][3]int{{1, 1, 0}, {1, 0, 1}} {
		w := serve(h, "GET", ids[i].APIPath()+"servers", readers[i], "")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", ids[i], w.Code, w.Body.String())
		}
		rows := decodeServers(t, w.Body.String())
		var names []string
		tasks := [3]int{}
		for j, row := range rows {
			names = append(names, row.Name)
			if j < 3 {
				tasks[j] = row.Tasks
			}
		}
		if !reflect.DeepEqual(names, []string{"api2", "box", "w3"}) || tasks != want {
			t.Errorf("%s: servers %v with tasks %v; want [api2 box w3] with %v", ids[i], names, tasks, want)
		}
		if !rows[1].Agent || rows[0].Agent || rows[2].Agent || !reflect.DeepEqual(rows[0].Labels, map[string]string{"kedgr.server": "api2"}) {
			t.Errorf("%s: rows %+v; want only box as the agent, and api2's label", ids[i], rows)
		}
	}
}

// unlabelledService is a service with no Kedgr labels, as an adopted service stays until its first deploy, restart or scale.
func unlabelledService(serviceID, name string) engine.InventoryService {
	spec, err := json.Marshal(map[string]any{"Name": name, "Labels": map[string]string{}})
	if err != nil {
		panic(err)
	}
	return engine.InventoryService{ID: serviceID, Spec: spec}
}

// bindService records b in the environment's store the way a successful deploy does, which is how an adoption records the
// exact service ID it binds.
func bindService(t *testing.T, s *state.Store, b state.Binding) {
	t.Helper()
	ctx := t.Context()
	seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-" + b.ServiceID, ActorID: "admin", Kind: "deploy", App: b.App, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	release := &state.Release{App: b.App, Digest: "digest-" + b.App, Manifest: json.RawMessage(`{}`), Bindings: []state.Binding{b}}
	if err = s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: release}); err != nil {
		t.Fatal(err)
	}
}

func TestServersRouteCountsAdoptedServiceByBinding(t *testing.T) {
	demo := scope.ID{Project: "demo", Environment: "lab"}
	running := func(id, node string) engine.ServiceTask {
		return engine.ServiceTask{ID: id, NodeID: node, State: "running", DesiredState: "running"}
	}
	c := &serverCluster{
		nodes: []engine.Node{
			{ID: "n3", Hostname: "w3", Role: "worker"},
			{ID: "n1", Hostname: "box", Role: "manager"},
			{ID: "n2", Hostname: "w2", Role: "worker"},
		},
		services: []engine.InventoryService{
			unlabelledService("s-adopted", "adopted"),
			// Same name as demo's binding below, but a different service ID: it must not be claimed by name.
			unlabelledService("s-lookalike", "demo-lab-api-web"),
			ownedService(demo, "s-owned"),
		},
		tasks: map[string][]engine.ServiceTask{
			"s-adopted":   {running("t1", "n2"), running("t2", "n2")},
			"s-lookalike": {running("t3", "n3")},
			"s-owned":     {running("t4", "n1")},
		},
	}
	h, ids, readers := serversHost(t, c)
	store := h.runtimes[demo].deployment.Store
	bindService(t, store, state.Binding{App: "api", Role: "web", Unit: 1, Name: "demo-lab-api-web", ServiceID: "s-adopted"})
	// s-owned is both labelled and bound, so its one running task counts once.
	bindService(t, store, state.Binding{App: "api", Role: "worker", Unit: 1, Name: "demo-lab-api-worker", ServiceID: "s-owned"})
	// The shop environment has no binding, so demo's adopted service counts for nothing there.
	for i, want := range [][3]int{{1, 2, 0}, {0, 0, 0}} {
		w := serve(h, "GET", ids[i].APIPath()+"servers", readers[i], "")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", ids[i], w.Code, w.Body.String())
		}
		rows := decodeServers(t, w.Body.String())
		var names []string
		tasks := [3]int{}
		for j, row := range rows {
			names = append(names, row.Name)
			if j < 3 {
				tasks[j] = row.Tasks
			}
		}
		if !reflect.DeepEqual(names, []string{"box", "w2", "w3"}) || tasks != want {
			t.Errorf("%s: servers %v with tasks %v; want [box w2 w3] with %v", ids[i], names, tasks, want)
		}
	}
}
