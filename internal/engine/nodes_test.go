package engine

import (
	"cmp"
	"context"
	"errors"
	"kedgr/internal/api"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestNodesDecodeTheManagersList(t *testing.T) {
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1.44/nodes" {
			t.Errorf("unexpected Docker request %s", r.URL.Path)
			return response(404, `{}`), nil
		}
		// n3 is being demoted: its spec says worker while Docker still reports its manager status.
		return response(200, `[
{"ID":"n1","Description":{"Hostname":"box"},"Spec":{"Role":"manager","Availability":"active","Labels":{"kedgr.server":"api1"}},"Status":{"State":"ready","Addr":"10.0.0.1"},"ManagerStatus":{"Leader":true,"Reachability":"reachable","Addr":"10.0.0.1:2377"}},
{"ID":"n2","Description":{"Hostname":"w2"},"Spec":{"Role":"worker","Availability":"drain"},"Status":{"State":"down","Addr":"10.0.0.2"}},
{"ID":"n3","Description":{"Hostname":"w3"},"Spec":{"Role":"worker","Availability":"pause","Labels":{}},"Status":{"State":"ready","Addr":"10.0.0.3"},"ManagerStatus":{"Reachability":"unreachable","Addr":"10.0.0.3:2377"}}]`), nil
	})
	got, err := e.Nodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Node{
		{ID: "n1", Hostname: "box", Role: "manager", Availability: "active", State: "ready", Addr: "10.0.0.1", ManagerReachability: "reachable", Labels: map[string]string{"kedgr.server": "api1"}},
		{ID: "n2", Hostname: "w2", Role: "worker", Availability: "drain", State: "down", Addr: "10.0.0.2"},
		{ID: "n3", Hostname: "w3", Role: "worker", Availability: "pause", State: "ready", Addr: "10.0.0.3", ManagerReachability: "unreachable", Labels: map[string]string{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("nodes %+v\nwant %+v", got, want)
	}
}

func TestServerNamesAreUnique(t *testing.T) {
	label := func(name string) map[string]string { return map[string]string{"kedgr.server": name} }
	nodes := []Node{
		{ID: "agent00000000000000000001", Hostname: "box"},
		// A worker labelled with the agent's name, and two workers with the same hostname.
		{ID: "likeagent0000000000000002", Hostname: "w2", Labels: label("box")},
		{ID: "webone0000000000000000003", Hostname: "web"},
		{ID: "webtwo0000000000000000004", Hostname: "web"},
		// A label that is no identifier falls back to the hostname; a hostname that is no DNS name, to the ID.
		{ID: "badlabel00000000000000005", Hostname: "db-1", Labels: label("Not An Identifier")},
		{ID: "badhost000000000000000006", Hostname: "-bad-"},
		{ID: "labelled00000000000000007", Hostname: "w7", Labels: label("api2")},
		// Two unnamed nodes whose 12-character prefixes are equal get their full IDs.
		{ID: "sameprefix00aaaaaaaaaaaa8", Hostname: "dup"},
		{ID: "sameprefix00bbbbbbbbbbbb9", Hostname: "dup"},
	}
	got := ServerNames("agent00000000000000000001", "box", nodes)
	want := map[string]string{
		"agent00000000000000000001": "box",
		"likeagent0000000000000002": "likeagent000",
		"webone0000000000000000003": "webone000000",
		"webtwo0000000000000000004": "webtwo000000",
		"badlabel00000000000000005": "db-1",
		"badhost000000000000000006": "badhost00000",
		"labelled00000000000000007": "api2",
		"sameprefix00aaaaaaaaaaaa8": "sameprefix00aaaaaaaaaaaa8",
		"sameprefix00bbbbbbbbbbbb9": "sameprefix00bbbbbbbbbbbb9",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("server names %v\nwant %v", got, want)
	}
	seen := map[string]string{}
	for id, name := range got {
		if other, ok := seen[name]; ok {
			t.Errorf("nodes %s and %s are both named %s", id, other, name)
		}
		seen[name] = id
	}
}

// listedNodes is a cluster whose node list is nodes. It counts the lists it is asked for.
type listedNodes struct {
	Cluster
	nodes []Node
	lists int
}

func (c *listedNodes) Nodes(context.Context) ([]Node, error) {
	c.lists++
	return c.nodes, nil
}

// onNode is a host whose daemon runs on the Swarm node id.
type onNode struct {
	Host
	id string
}

func (h onNode) NodeID(context.Context) (string, error) { return h.id, nil }

// agentOnN1 is the lookup of an engine whose agent server box runs on node n1, in a cluster that lists nodes.
func agentOnN1(t *testing.T, nodes ...Node) (*Hosts, *listedNodes) {
	t.Helper()
	hs, err := HostsOf("box", map[string]Host{"box": onNode{id: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	c := &listedNodes{nodes: append([]Node{{ID: "n1", Hostname: "box"}}, nodes...)}
	return Assemble(c, hs).Hosts(), c
}

func TestServerOfLocalNode(t *testing.T) {
	hs, c := agentOnN1(t, Node{ID: "n2", Hostname: "w2"})
	if got, err := hs.ServerOf(context.Background(), "n1"); err != nil || got != "box" {
		t.Fatalf("ServerOf(n1) = %q, %v; want box", got, err)
	}
	if c.lists != 0 {
		t.Fatalf("the agent's own node listed the nodes %d times; want none", c.lists)
	}
}

func TestServerOfKnownRemoteNode(t *testing.T) {
	hs, c := agentOnN1(t, Node{ID: "n2", Hostname: "w2", Labels: map[string]string{"kedgr.server": "api2"}})
	if got, err := hs.ServerOf(context.Background(), "n2"); err != nil || got != "api2" {
		t.Fatalf("ServerOf(n2) = %q, %v; want api2", got, err)
	}
	if c.lists != 1 {
		t.Fatalf("nodes listed %d times; want once", c.lists)
	}
}

func TestServerOfUnknownNode(t *testing.T) {
	hs, _ := agentOnN1(t, Node{ID: "n2", Hostname: "w2"})
	for _, id := range []string{"n9", ""} {
		got, err := hs.ServerOf(context.Background(), id)
		var unknown *UnknownNodeError
		if got != "" || !errors.As(err, &unknown) || unknown.NodeID != id {
			t.Errorf("ServerOf(%q) = %q, %v; want *UnknownNodeError for it, never the agent's server", id, got, err)
		}
	}
}

// recordedDocker is a fake Docker that answers from bodies by path, 404 otherwise, and records every path it is asked for.
type recordedDocker struct {
	mu     sync.Mutex
	bodies map[string]string
	paths  []string
}

func (d *recordedDocker) engine() *testDocker {
	return fakeEngine(func(r *http.Request) (*http.Response, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.paths = append(d.paths, r.URL.Path)
		if body, ok := d.bodies[r.URL.Path]; ok {
			return response(200, body), nil
		}
		return response(404, `{}`), nil
	})
}

func (d *recordedDocker) asked(path string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, p := range d.paths {
		if p == path {
			n++
		}
	}
	return n
}

func TestAppsKeepsAPendingTaskBesideARunningReplica(t *testing.T) {
	d := &recordedDocker{bodies: map[string]string{
		"/v1.44/containers/json": `[{"Id":"c1","Labels":{"com.docker.swarm.task.id":"T1"}}]`,
		"/v1.44/services":        `[{"ID":"web-id","Spec":{"Name":"web","Mode":{"Replicated":{"Replicas":2}}}}]`,
		"/v1.44/tasks": `[{"ID":"T1","ServiceID":"web-id","NodeID":"n1","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c1"}}},` +
			`{"ID":"T2","ServiceID":"web-id","DesiredState":"running","Status":{"State":"pending"}}]`,
		"/v1.44/info":               `{"Swarm":{"NodeID":"n1"}}`,
		"/v1.44/containers/c1/json": `{"RestartCount":2,"State":{"Health":{"Status":"healthy"}}}`,
	}}
	apps, err := d.engine().Apps(context.Background())
	if err != nil || len(apps) != 1 || len(apps[0].Roles) != 1 || len(apps[0].Roles[0].Replicas) != 2 {
		t.Fatalf("apps %+v, %v; want web with its running and its pending replica", apps, err)
	}
	byTask := map[string]api.Replica{}
	for _, r := range apps[0].Roles[0].Replicas {
		byTask[r.TaskID] = r
	}
	running, pending := byTask["T1"], byTask["T2"]
	if running.ContainerID != "c1" || running.Health != "healthy" || running.RestartCount == nil || *running.RestartCount != 2 {
		t.Errorf("running replica %+v; want c1 with its details", running)
	}
	if running.Server != "agent" {
		t.Errorf("running replica's server %q; want the agent's, agent", running.Server)
	}
	if pending.State != "pending" || pending.ContainerID != "" || pending.Health != "unknown" || pending.RestartCount != nil || pending.Server != "" {
		t.Errorf("pending replica %+v; want it kept, with no server, no container and no details", pending)
	}
	if n := d.asked("/v1.44/containers/c1/json"); n != 1 {
		t.Errorf("c1 inspected %d times; want once", n)
	}
	if n := d.asked("/v1.44/containers//json"); n != 0 {
		t.Errorf("an empty container ID was inspected %d times", n)
	}
}

func TestAppsNamesEachReplicasServer(t *testing.T) {
	d := &recordedDocker{bodies: map[string]string{
		"/v1.44/containers/json": `[{"Id":"c1","Labels":{"com.docker.swarm.task.id":"T1"}},` +
			`{"Id":"k1","Image":"img","State":"running","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}}]`,
		"/v1.44/services": `[{"ID":"web-id","Spec":{"Name":"web","Mode":{"Replicated":{"Replicas":3}}}}]`,
		"/v1.44/tasks": `[{"ID":"T1","ServiceID":"web-id","NodeID":"n1","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c1"}}},` +
			`{"ID":"T2","ServiceID":"web-id","NodeID":"n2","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c2"}}},` +
			`{"ID":"T3","ServiceID":"web-id","NodeID":"n9","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c3"}}}]`,
		"/v1.44/info": `{"Swarm":{"NodeID":"n1"}}`,
		// n9 ran T3 and has left the cluster.
		"/v1.44/nodes": `[{"ID":"n1","Description":{"Hostname":"box"},"Spec":{"Role":"manager"}},` +
			`{"ID":"n2","Description":{"Hostname":"w2"},"Spec":{"Role":"worker","Labels":{"kedgr.server":"api2"}}}]`,
		"/v1.44/containers/c1/json": `{"State":{}}`,
		"/v1.44/containers/k1/json": `{"State":{}}`,
	}}
	apps, err := d.engine().Apps(context.Background())
	if err != nil || len(apps) != 2 {
		t.Fatalf("apps %+v, %v; want shop and web", apps, err)
	}
	servers := map[string]string{}
	for _, a := range apps {
		for _, role := range a.Roles {
			for _, r := range role.Replicas {
				servers[a.Ref.Kind+":"+cmp.Or(r.TaskID, r.ContainerID)] = r.Server
			}
		}
	}
	want := map[string]string{"swarm:T1": "agent", "swarm:T2": "api2", "swarm:T3": "", "compose:k1": "agent"}
	if !reflect.DeepEqual(servers, want) {
		t.Fatalf("servers by replica %v; want %v", servers, want)
	}
	if n := d.asked("/v1.44/nodes"); n != 1 {
		t.Errorf("nodes listed %d times; want once", n)
	}
	for _, c := range []string{"c2", "c3"} {
		if n := d.asked("/v1.44/containers/" + c + "/json"); n != 0 {
			t.Errorf("%s, which runs on another server, was inspected on the agent's daemon", c)
		}
	}
}

func TestServerNamesCountTheAgentsWantedName(t *testing.T) {
	// The agent's node wants web, though it is named box; a worker that also wants web is not the only node that does.
	nodes := []Node{
		{ID: "agent00000000000000000001", Hostname: "box", Labels: map[string]string{"kedgr.server": "web"}},
		{ID: "worker0000000000000000002", Hostname: "w2", Labels: map[string]string{"kedgr.server": "web"}},
	}
	got := ServerNames("agent00000000000000000001", "box", nodes)
	want := map[string]string{"agent00000000000000000001": "box", "worker0000000000000000002": "worker000000"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("server names %v; want %v", got, want)
	}
}

func TestServerOfNeverRoutesANodeWhoseNamesAreAllTaken(t *testing.T) {
	// The agent's server is named after worker w's full node ID. w is labelled with the agent's name, and worker x is
	// labelled with w's 12-character prefix, so w's wanted name, its prefix and its full ID are all taken.
	const w = "w00000000000000000000000w"
	hs, err := HostsOf(w, map[string]Host{w: onNode{id: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	c := &listedNodes{nodes: []Node{
		{ID: "n1", Hostname: "box"},
		{ID: w, Hostname: "w", Labels: map[string]string{"kedgr.server": w}},
		{ID: "x00000000000000000000000x", Hostname: "x", Labels: map[string]string{"kedgr.server": w[:12]}},
	}}
	hs = Assemble(c, hs).Hosts()
	got, err := hs.ServerOf(context.Background(), w)
	var unknown *UnknownNodeError
	if got != "" || !errors.As(err, &unknown) || unknown.NodeID != w {
		t.Fatalf("ServerOf(w) = %q, %v; want *UnknownNodeError, never a taken name such as the agent's", got, err)
	}
	if got, err := hs.ServerOf(context.Background(), "x00000000000000000000000x"); err != nil || got != w[:12] {
		t.Fatalf("ServerOf(x) = %q, %v; want its label %s", got, err, w[:12])
	}
}

func TestAppsReportsASwarmReplicasStart(t *testing.T) {
	d := &recordedDocker{bodies: map[string]string{
		"/v1.44/containers/json": `[{"Id":"c1","Labels":{"com.docker.swarm.task.id":"T1"}}]`,
		"/v1.44/services":        `[{"ID":"web-id","Spec":{"Name":"web","Mode":{"Replicated":{"Replicas":2}}}}]`,
		"/v1.44/tasks": `[{"ID":"T1","ServiceID":"web-id","NodeID":"n1","DesiredState":"running","Status":{"State":"running","ContainerStatus":{"ContainerID":"c1"}}},` +
			`{"ID":"T2","ServiceID":"web-id","NodeID":"n1","DesiredState":"running","Status":{"State":"pending"}}]`,
		"/v1.44/info":               `{"Swarm":{"NodeID":"n1"}}`,
		"/v1.44/containers/c1/json": `{"RestartCount":0,"State":{"Running":true,"StartedAt":"2026-12-01T10:00:00Z","Health":{"Status":"healthy"}}}`,
	}}
	apps, err := d.engine().Apps(context.Background())
	if err != nil || len(apps) != 1 || len(apps[0].Roles) != 1 || len(apps[0].Roles[0].Replicas) != 2 {
		t.Fatalf("apps %+v, %v", apps, err)
	}
	byTask := map[string]api.Replica{}
	for _, r := range apps[0].Roles[0].Replicas {
		byTask[r.TaskID] = r
	}
	want := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if r := byTask["T1"]; r.StartedAt == nil || !r.StartedAt.Equal(want) || r.StartedAt.Location() != time.UTC {
		t.Errorf("running task T1 StartedAt = %v, want %v (UTC)", r.StartedAt, want)
	}
	if r := byTask["T2"]; r.StartedAt != nil {
		t.Errorf("pending task T2 StartedAt = %v, want nil", *r.StartedAt)
	}
}
