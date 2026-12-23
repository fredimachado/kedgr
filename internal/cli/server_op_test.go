package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

const (
	opAgentNodeID = "aaaaaaaaaaaaaaaaaaaaaaaaa"
	opAPI1NodeID  = "bbbbbbbbbbbbbbbbbbbbbbbbb"
	opAPI2NodeID  = "ccccccccccccccccccccccccc"
)

// fakeServerOpCluster is an in-memory Swarm manager for server-op tests.
type fakeServerOpCluster struct {
	mu           sync.Mutex
	nodes        []engine.Node
	specs        map[string]json.RawMessage
	versions     map[string]uint64
	services     []engine.InventoryService
	snaps        map[string]engine.ServiceSnapshot
	tasks        map[string][]engine.ServiceTask
	updates      []string
	removed      []string
	onDrain      func()
	onTaskPoll   func(poll int)
	taskPollSeen int
}

func newFakeServerOpCluster() *fakeServerOpCluster {
	return &fakeServerOpCluster{
		nodes: []engine.Node{
			{ID: opAgentNodeID, Hostname: "s1", Role: "manager", Availability: "active", State: "ready", Labels: map[string]string{"kedgr.server": "s1"}},
			{ID: opAPI1NodeID, Hostname: "api1", Role: "worker", Availability: "active", State: "ready", Labels: map[string]string{"kedgr.server": "api1", "tier": "api"}},
			{ID: opAPI2NodeID, Hostname: "api2", Role: "worker", Availability: "active", State: "ready", Labels: map[string]string{"kedgr.server": "api2", "tier": "api"}},
		},
		specs: map[string]json.RawMessage{
			opAgentNodeID: json.RawMessage(`{"Role":"manager","Availability":"active","Labels":{"kedgr.server":"s1"}}`),
			opAPI1NodeID:  json.RawMessage(`{"Role":"worker","Availability":"active","Labels":{"kedgr.server":"api1","tier":"api"}}`),
			opAPI2NodeID:  json.RawMessage(`{"Role":"worker","Availability":"active","Labels":{"kedgr.server":"api2","tier":"api"}}`),
		},
		versions: map[string]uint64{opAgentNodeID: 1, opAPI1NodeID: 2, opAPI2NodeID: 3},
		snaps:    map[string]engine.ServiceSnapshot{},
		tasks:    map[string][]engine.ServiceTask{},
	}
}

func (f *fakeServerOpCluster) Nodes(context.Context) ([]engine.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]engine.Node, len(f.nodes))
	copy(out, f.nodes)
	return out, nil
}

func (f *fakeServerOpCluster) InspectNode(_ context.Context, id string) (engine.NodeSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	spec, ok := f.specs[id]
	if !ok {
		return engine.NodeSnapshot{}, &engine.StatusError{Code: http.StatusNotFound}
	}
	return engine.NodeSnapshot{ID: id, Version: f.versions[id], Spec: append(json.RawMessage(nil), spec...)}, nil
}

func (f *fakeServerOpCluster) UpdateNode(_ context.Context, id string, version uint64, spec json.RawMessage) error {
	f.mu.Lock()
	if f.versions[id] != version {
		f.mu.Unlock()
		return engine.ErrNodeVersionConflict
	}
	var parsed struct{ Availability string }
	_ = json.Unmarshal(spec, &parsed)
	f.specs[id] = append(json.RawMessage(nil), spec...)
	f.versions[id]++
	for i := range f.nodes {
		if f.nodes[i].ID == id {
			f.nodes[i].Availability = parsed.Availability
		}
	}
	f.updates = append(f.updates, id+":"+parsed.Availability)
	onDrain := f.onDrain
	f.mu.Unlock()
	if parsed.Availability == "drain" && onDrain != nil {
		onDrain()
	}
	return nil
}

func (f *fakeServerOpCluster) RemoveNode(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, id)
	return nil
}

func (f *fakeServerOpCluster) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]engine.InventoryService(nil), f.services...), nil
}

func (f *fakeServerOpCluster) InspectService(_ context.Context, id string) (engine.ServiceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	snap, ok := f.snaps[id]
	if !ok {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: http.StatusNotFound}
	}
	return snap, nil
}

func (f *fakeServerOpCluster) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	f.taskPollSeen++
	poll := f.taskPollSeen
	cb := f.onTaskPoll
	f.mu.Unlock()
	if cb != nil {
		cb(poll)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]engine.ServiceTask(nil), f.tasks[id]...), nil
}

type fakeServerOpHost struct {
	engine.Host
	nodeID   string
	mu       sync.Mutex
	health   map[string]string
	err      error
	onHealth func(ctx context.Context, id string) (string, error)
}

func (h *fakeServerOpHost) NodeID(context.Context) (string, error) { return h.nodeID, nil }
func (h *fakeServerOpHost) InspectContainerHealth(ctx context.Context, id string) (string, error) {
	h.mu.Lock()
	cb := h.onHealth
	h.mu.Unlock()
	if cb != nil {
		return cb(ctx, id)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return "", h.err
	}
	return h.health[id], nil
}

type fakeServerOpHosts struct {
	agentServer string
	byNode      map[string]string
	hosts       map[string]*fakeServerOpHost
	faults      map[string]error
}

func newFakeServerOpHosts() *fakeServerOpHosts {
	return &fakeServerOpHosts{
		agentServer: "s1",
		byNode:      map[string]string{opAgentNodeID: "s1", opAPI1NodeID: "api1", opAPI2NodeID: "api2"},
		hosts: map[string]*fakeServerOpHost{
			"s1":   {nodeID: opAgentNodeID, health: map[string]string{}},
			"api1": {nodeID: opAPI1NodeID, health: map[string]string{}},
			"api2": {nodeID: opAPI2NodeID, health: map[string]string{}},
		},
		faults: map[string]error{},
	}
}

func (h *fakeServerOpHosts) AgentServer() string { return h.agentServer }
func (h *fakeServerOpHosts) ServerOf(_ context.Context, nodeID string) (string, error) {
	if name, ok := h.byNode[nodeID]; ok {
		return name, nil
	}
	return "", &engine.UnknownNodeError{NodeID: nodeID}
}
func (h *fakeServerOpHosts) Host(_ context.Context, server string) (engine.Host, error) {
	if err := h.faults[server]; err != nil {
		return nil, err
	}
	host, ok := h.hosts[server]
	if !ok {
		return nil, &engine.UnknownServerError{Server: server}
	}
	return host, nil
}

func newTestServerOpDeps(cluster *fakeServerOpCluster, hosts *fakeServerOpHosts, envs []agent.Hosted, replies map[string]state.AppliedPlacementsReply, journals *[]string) serverOpDeps {
	return serverOpDeps{
		agentServer:  hosts.agentServer,
		environments: envs,
		cluster:      cluster,
		hosts:        hosts,
		appliedPlacements: func(_ context.Context, stateDir string, _ scope.ID) (state.AppliedPlacementsReply, error) {
			if r, ok := replies[stateDir]; ok {
				return r, nil
			}
			return state.AppliedPlacementsReply{}, nil
		},
		hostedBindings: func(context.Context, string, scope.ID) ([]state.Binding, error) { return nil, nil },
		journal: func(_ context.Context, line string) error {
			*journals = append(*journals, line)
			return nil
		},
		now:   time.Now,
		sleep: sleepWithTimer,
	}
}

func TestServerOpUsage(t *testing.T) {
	bad := [][]string{
		{},
		{"drain"},
		{"drain", "api2"},
		{"bounce", "api2", "ops"},
		{"drain", "bad name", "ops"},
		{"drain", "api2", "bad login"},
		{"drain", "api2", "-flag"},
		{"drain", "api2", "ops", "--timeout"},
		{"drain", "api2", "ops", "--timeout", "nope"},
		{"drain", "api2", "ops", "--timeout", "0s"},
		{"activate", "api2", "ops", "--timeout", "10s"},
		{"remove", "api2", "ops", "--timeout", "10s"},
		{"drain", "api2", "ops", "--unknown"},
		{"drain", "api2", "ops", "--", "extra"},
		{"drain", "api2", "ops", "extra"},
	}
	for _, args := range bad {
		var out, errs bytes.Buffer
		code := Run(append([]string{"agent", "server-op"}, args...), &out, &errs)
		if code != 2 || out.Len() != 0 || !strings.HasPrefix(errs.String(), "usage: kedgr agent server-op ") {
			t.Errorf("args %q: code=%d out=%q err=%q, want exit 2 usage", args, code, out.String(), errs.String())
		}
	}
}

func TestServerDrainRefusesData(t *testing.T) {
	envs := []agent.Hosted{
		{Project: "alpha", Environment: "prod", StateDir: "/var/lib/kedgr/alpha-prod"},
		{Project: "shop", Environment: "staging", StateDir: "/var/lib/kedgr/shop-staging"},
	}
	t.Run("compose data in second hosted environment", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		hosts := newFakeServerOpHosts()
		var journals []string
		replies := map[string]state.AppliedPlacementsReply{
			"/var/lib/kedgr/alpha-prod": {},
			"/var/lib/kedgr/shop-staging": {
				Apps: []state.AppliedPlacement{
					{App: "db", Kind: "compose", HasData: true, Pinned: true, Servers: []string{"api2"}, DataServers: []string{"api2"}},
				},
			},
		}
		deps := newTestServerOpDeps(cluster, hosts, envs, replies, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 30 * time.Second}, deps, &out, &errs)
		want := "app shop/staging/db has data on api2\n"
		if code != 1 || out.Len() != 0 || errs.String() != want {
			t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
		}
		if len(cluster.updates) != 0 || len(journals) != 0 {
			t.Fatalf("refused drain mutated cluster=%v journals=%v", cluster.updates, journals)
		}
	})

	t.Run("retained data on drained server", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		hosts := newFakeServerOpHosts()
		var journals []string
		replies := map[string]state.AppliedPlacementsReply{
			"/var/lib/kedgr/shop-staging": {
				Retained: []state.RetainedData{{App: "olddb", Server: "api2", Kind: "compose"}},
			},
		}
		deps := newTestServerOpDeps(cluster, hosts, envs, replies, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 30 * time.Second}, deps, &out, &errs)
		want := "app shop/staging/olddb kept its data on api2; remove its volumes or deploy it there first\n"
		if code != 1 || errs.String() != want || len(cluster.updates) != 0 {
			t.Fatalf("code=%d err=%q updates=%v, want %q", code, errs.String(), cluster.updates, want)
		}
	})

	t.Run("agent server refused", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		hosts := newFakeServerOpHosts()
		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, envs, nil, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "s1", login: "ops", timeout: 30 * time.Second}, deps, &out, &errs)
		want := "s1 is the agent's server\n"
		if code != 1 || errs.String() != want || len(cluster.updates) != 0 {
			t.Fatalf("code=%d err=%q updates=%v, want %q", code, errs.String(), cluster.updates, want)
		}
	})
}

func TestServerDrainRefusesAnywhereData(t *testing.T) {
	envs := []agent.Hosted{{Project: "shop", Environment: "prod", StateDir: "/var/lib/kedgr/shop-prod"}}
	const wantErr = "app shop/prod/api has data and names no server; set placement.server before draining a server\n"

	cases := []struct {
		name string
		role state.AppliedRolePlacement
	}{
		{"image volume anywhere", state.AppliedRolePlacement{Role: "web", HasData: true}},
		{"image volume on labels", state.AppliedRolePlacement{Role: "web", HasData: true, Labels: map[string]string{"tier": "db"}}},
	}
	for _, tc := range cases {
		for _, action := range []string{"drain", "remove"} {
			t.Run(tc.name+" "+action, func(t *testing.T) {
				cluster := newFakeServerOpCluster()
				if action == "remove" {
					cluster.nodes[2].State = "down"
				}
				hosts := newFakeServerOpHosts()
				var journals []string
				replies := map[string]state.AppliedPlacementsReply{
					"/var/lib/kedgr/shop-prod": {
						Apps: []state.AppliedPlacement{
							{App: "api", Kind: "image", HasData: true, Pinned: false, Roles: []state.AppliedRolePlacement{tc.role}},
						},
					},
				}
				deps := newTestServerOpDeps(cluster, hosts, envs, replies, &journals)
				var out, errs bytes.Buffer
				opts := serverOpOptions{action: action, name: "api2", login: "ops"}
				if action == "drain" {
					opts.timeout = 30 * time.Second
				}
				code := execServerOp(context.Background(), opts, deps, &out, &errs)
				if code != 1 || out.Len() != 0 || errs.String() != wantErr {
					t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), wantErr)
				}
				if len(cluster.updates) != 0 || len(cluster.removed) != 0 || len(journals) != 0 {
					t.Fatalf("refused %s mutated cluster updates=%v removed=%v journals=%v", action, cluster.updates, cluster.removed, journals)
				}
			})
		}
	}
}

func TestServerDrainRefusesUnsatisfiable(t *testing.T) {
	envs := []agent.Hosted{{Project: "shop", Environment: "prod", StateDir: "/var/lib/kedgr/shop-prod"}}
	replies := map[string]state.AppliedPlacementsReply{
		"/var/lib/kedgr/shop-prod": {
			Apps: []state.AppliedPlacement{
				{
					App:  "web",
					Kind: "image",
					Roles: []state.AppliedRolePlacement{
						{Role: "web", Labels: map[string]string{"tier": "api"}},
					},
				},
			},
		},
	}
	cluster := newFakeServerOpCluster()
	// Remove tier=api from api1 so only api2 matches.
	cluster.nodes[1].Labels = map[string]string{"kedgr.server": "api1"}
	hosts := newFakeServerOpHosts()
	var journals []string
	deps := newTestServerOpDeps(cluster, hosts, envs, replies, &journals)
	var out, errs bytes.Buffer
	code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 30 * time.Second}, deps, &out, &errs)
	want := "app shop/prod/web role web: no other ready, active server matches its placement\n"
	if code != 1 || out.Len() != 0 || errs.String() != want {
		t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
	}
	if len(cluster.updates) != 0 || len(journals) != 0 {
		t.Fatalf("refused drain mutated cluster=%v journals=%v", cluster.updates, journals)
	}
}

func TestServerDrainWaitsForReadiness(t *testing.T) {
	svcSpec := func(disableHealth bool) json.RawMessage {
		hc := `{"Test":["CMD","true"]}`
		if disableHealth {
			hc = `{"Test":["NONE"]}`
		}
		return json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"web","kedgr.role":"web"},"Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":` + hc + `}}}`)
	}

	t.Run("tasks move and report healthy before timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			hosts := newFakeServerOpHosts()
			spec := svcSpec(false)
			cluster.services = []engine.InventoryService{{ID: "svc1", Spec: spec}}
			cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: spec}
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
				{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
			}
			hosts.hosts["api1"].health["c1"] = "healthy"
			hosts.hosts["api2"].health["c2"] = "healthy"

			bgCtx, bgCancel := context.WithCancel(context.Background())
			var bgWG sync.WaitGroup
			defer func() {
				bgCancel()
				bgWG.Wait()
			}()
			cluster.onDrain = func() {
				// Replacement task starts on api1 as starting, then becomes healthy after 2s virtual time.
				cluster.mu.Lock()
				cluster.tasks["svc1"] = []engine.ServiceTask{
					{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
					{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
				}
				cluster.mu.Unlock()
				hosts.hosts["api1"].mu.Lock()
				hosts.hosts["api1"].health["c3"] = "starting"
				hosts.hosts["api1"].mu.Unlock()
				bgWG.Add(1)
				go func() {
					defer bgWG.Done()
					timer := time.NewTimer(2 * time.Second)
					defer timer.Stop()
					select {
					case <-timer.C:
						hosts.hosts["api1"].mu.Lock()
						hosts.hosts["api1"].health["c3"] = "healthy"
						hosts.hosts["api1"].mu.Unlock()
					case <-bgCtx.Done():
					}
				}()
			}

			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			start := time.Now()
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 30 * time.Second}, deps, &out, &errs)
			elapsed := time.Since(start)
			if code != 0 || errs.Len() != 0 || out.String() != "drained api2; every moved task is ready elsewhere\n" {
				t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs.String())
			}
			if elapsed < 2*time.Second || elapsed >= 30*time.Second {
				t.Fatalf("elapsed = %v, want between 2s and 30s", elapsed)
			}
			if len(journals) != 1 || journals[0] != "server drain api2 node "+opAPI2NodeID+" by ops" {
				t.Fatalf("journals = %q", journals)
			}
		})
	})

	t.Run("tasks stay starting until timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			hosts := newFakeServerOpHosts()
			spec := svcSpec(false)
			cluster.services = []engine.InventoryService{{ID: "svc1", Spec: spec}}
			cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: spec}
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
				{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
			}
			hosts.hosts["api1"].health["c1"] = "healthy"
			hosts.hosts["api1"].health["c3"] = "starting"
			cluster.onDrain = func() {
				cluster.mu.Lock()
				cluster.tasks["svc1"] = []engine.ServiceTask{
					{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
					{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
				}
				cluster.mu.Unlock()
			}

			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			start := time.Now()
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 30 * time.Second}, deps, &out, &errs)
			elapsed := time.Since(start)
			want := "drained api2, but shop/prod/web role web is not confirmed ready elsewhere after 30s\n"
			if code != 1 || out.Len() != 0 || errs.String() != want {
				t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
			}
			if elapsed != 30*time.Second {
				t.Fatalf("elapsed = %v, want 30s", elapsed)
			}
			if cluster.nodes[2].Availability != "drain" {
				t.Fatalf("node availability = %q, want drain kept", cluster.nodes[2].Availability)
			}
		})
	})

	t.Run("uptime role ready after uptime", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			hosts := newFakeServerOpHosts()
			spec := svcSpec(true)
			cluster.services = []engine.InventoryService{{ID: "svc1", Spec: spec}}
			cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: spec}
			startedAt := time.Now()
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running", RunningSince: startedAt.Add(-time.Minute)},
				{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running", RunningSince: startedAt.Add(-time.Minute)},
			}
			cluster.onDrain = func() {
				cluster.mu.Lock()
				cluster.tasks["svc1"] = []engine.ServiceTask{
					{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running", RunningSince: startedAt.Add(-time.Minute)},
					{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running", RunningSince: time.Now()},
				}
				cluster.mu.Unlock()
			}
			envs := []agent.Hosted{{Project: "shop", Environment: "prod", StateDir: "/var/lib/kedgr/shop-prod"}}
			replies := map[string]state.AppliedPlacementsReply{
				"/var/lib/kedgr/shop-prod": {
					Apps: []state.AppliedPlacement{
						{App: "web", Kind: "image", Roles: []state.AppliedRolePlacement{{Role: "web", Uptime: 10 * time.Second}}},
					},
				},
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, envs, replies, &journals)
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 30 * time.Second}, deps, &out, &errs)
			elapsed := time.Since(startedAt)
			if code != 0 || errs.Len() != 0 || out.String() != "drained api2; every moved task is ready elsewhere\n" {
				t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs.String())
			}
			if elapsed < 10*time.Second || elapsed >= 30*time.Second {
				t.Fatalf("elapsed = %v, want >= 10s and < 30s", elapsed)
			}
		})
	})

	t.Run("remote host unreachable during wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			hosts := newFakeServerOpHosts()
			spec := svcSpec(false)
			cluster.services = []engine.InventoryService{{ID: "svc1", Spec: spec}}
			cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: spec}
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
				{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
			}
			hosts.faults["api1"] = &engine.ServerError{Server: "api1", Fault: engine.ServerUnreachable}
			cluster.onDrain = func() {
				cluster.mu.Lock()
				cluster.tasks["svc1"] = []engine.ServiceTask{
					{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
					{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
				}
				cluster.mu.Unlock()
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 15 * time.Second}, deps, &out, &errs)
			want := "drained api2, but shop/prod/web role web is not confirmed ready elsewhere after 15s; server api1 is unreachable\n"
			if code != 1 || out.Len() != 0 || errs.String() != want {
				t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
			}
		})
	})
}

func TestServerDrainRetryKeepsCheckingUnhealthyReplacement(t *testing.T) {
	svcSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"web","kedgr.role":"web"},"Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}}}}`)

	t.Run("rebuilds moved set from shutdown task on already-drained node", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			hosts := newFakeServerOpHosts()
			cluster.services = []engine.InventoryService{{ID: "svc1", Spec: svcSpec}}
			cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: svcSpec}
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
				{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
			}
			hosts.hosts["api1"].health["c1"] = "healthy"
			hosts.hosts["api1"].health["c3"] = "starting"
			cluster.onDrain = func() {
				cluster.mu.Lock()
				cluster.tasks["svc1"] = []engine.ServiceTask{
					{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
					{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "shutdown", State: "shutdown"},
					{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
				}
				cluster.mu.Unlock()
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			want := "drained api2, but shop/prod/web role web is not confirmed ready elsewhere after 10s\n"

			// First drain moves t2 -> shutdown and times out while c3 stays starting.
			var out, errs bytes.Buffer
			if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || errs.String() != want {
				t.Fatalf("first drain: code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
			}

			// Second drain sees api2 already drained, rebuilds moved set from shutdown t2, and still fails while c3 is starting.
			out.Reset()
			errs.Reset()
			if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || out.Len() != 0 || errs.String() != want {
				t.Fatalf("second drain: code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
			}

			// Once c3 becomes healthy, a third drain confirms readiness and succeeds.
			hosts.hosts["api1"].mu.Lock()
			hosts.hosts["api1"].health["c3"] = "healthy"
			hosts.hosts["api1"].mu.Unlock()
			out.Reset()
			errs.Reset()
			if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 0 || errs.Len() != 0 || out.String() != "drained api2; every moved task is ready elsewhere\n" {
				t.Fatalf("third drain: code=%d out=%q err=%q", code, out.String(), errs.String())
			}
		})
	})

	t.Run("pruned task history on already-drained node fails closed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			hosts := newFakeServerOpHosts()
			cluster.services = []engine.InventoryService{{ID: "svc1", Spec: svcSpec}}
			cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: svcSpec}
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
				{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
			}
			hosts.hosts["api1"].health["c1"] = "healthy"
			hosts.hosts["api1"].health["c3"] = "starting"
			cluster.onDrain = func() {
				cluster.mu.Lock()
				// Swarm pruned t2's history completely; only api1 tasks remain.
				cluster.tasks["svc1"] = []engine.ServiceTask{
					{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
					{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
				}
				cluster.mu.Unlock()
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)

			var out, errs bytes.Buffer
			if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 {
				t.Fatalf("first drain: code=%d out=%q err=%q, want exit 1", code, out.String(), errs.String())
			}

			out.Reset()
			errs.Reset()
			wantUnconfirmed := "drained api2, but shop/prod/web role web is not confirmed ready elsewhere after 10s\n"
			if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || out.Len() != 0 || errs.String() != wantUnconfirmed {
				t.Fatalf("second drain with pruned history: code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), wantUnconfirmed)
			}
		})
	})
}

func TestServerDrainTimeoutBoundsReadinessReads(t *testing.T) {
	svcSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"web","kedgr.role":"web"},"Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}}}}`)

	setupCluster := func() (*fakeServerOpCluster, *fakeServerOpHosts) {
		cluster := newFakeServerOpCluster()
		hosts := newFakeServerOpHosts()
		cluster.services = []engine.InventoryService{{ID: "svc1", Spec: svcSpec}}
		cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: svcSpec}
		cluster.tasks["svc1"] = []engine.ServiceTask{
			{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
			{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
		}
		cluster.onDrain = func() {
			cluster.mu.Lock()
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
				{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
			}
			cluster.mu.Unlock()
		}
		return cluster, hosts
	}

	t.Run("readiness read receives deadline context and cancels at timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster, hosts := setupCluster()
			var seenDeadline bool
			hosts.hosts["api1"].onHealth = func(ctx context.Context, id string) (string, error) {
				if id == "c1" {
					return "healthy", nil
				}
				_, seenDeadline = ctx.Deadline()
				timer := time.NewTimer(15 * time.Second)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-timer.C:
					return "healthy", nil
				}
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			start := time.Now()
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 5 * time.Second}, deps, &out, &errs)
			elapsed := time.Since(start)
			want := "drained api2, but shop/prod/web role web is not confirmed ready elsewhere after 5s\n"
			if code != 1 || out.Len() != 0 || errs.String() != want {
				t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
			}
			if !seenDeadline {
				t.Fatal("health read did not receive a deadline-bound context")
			}
			if elapsed != 5*time.Second {
				t.Fatalf("elapsed = %v, want 5s", elapsed)
			}
		})
	})

	t.Run("healthy answer arriving after deadline is not accepted as success", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster, hosts := setupCluster()
			hosts.hosts["api1"].onHealth = func(_ context.Context, id string) (string, error) {
				if id == "c1" {
					return "healthy", nil
				}
				timer := time.NewTimer(6 * time.Second)
				defer timer.Stop()
				<-timer.C
				return "healthy", nil
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 5 * time.Second}, deps, &out, &errs)
			want := "drained api2, but shop/prod/web role web is not confirmed ready elsewhere after 5s\n"
			if code != 1 || out.Len() != 0 || errs.String() != want {
				t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
			}
		})
	})
}

type unregisterScriptRunner struct {
	scripts []string
}

func (r *unregisterScriptRunner) Target() string { return "ops@s1" }
func (r *unregisterScriptRunner) Run(_ context.Context, script string, _ io.Reader) (setup.Result, error) {
	r.scripts = append(r.scripts, script)
	switch {
	case strings.Contains(script, "id -u"):
		return setup.Result{Stdout: []byte("0\nroot\n")}, nil
	case strings.HasPrefix(script, "cat /etc/kedgr/agent.json"):
		return setup.Result{Stdout: []byte(`{"listen":"127.0.0.1:7700","docker_socket":"/var/run/docker.sock","cluster":{"state_dir":"/var/lib/kedgr/cluster","key_file":"/etc/kedgr/cluster.key"},"environments":[{"project":"shop","environment":"prod","state_dir":"/var/lib/kedgr/shop-prod","key_file":"/etc/kedgr/shop-prod.key","tokens":[{"name":"a","digest":"` + strings.Repeat("a", 64) + `","scope":"admin"}]}]}`)}, nil
	default:
		return setup.Result{Code: 0}, nil
	}
}

func TestServerRemoveRefusesAReadyNode(t *testing.T) {
	envs := []agent.Hosted{{Project: "shop", Environment: "prod", StateDir: "/var/lib/kedgr/shop-prod"}}

	t.Run("ready node refused", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		hosts := newFakeServerOpHosts()
		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, envs, nil, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "remove", name: "api2", login: "ops"}, deps, &out, &errs)
		want := "api2 is ready; drain it and stop it, or use setup --leave\n"
		if code != 1 || out.Len() != 0 || errs.String() != want || len(cluster.removed) != 0 {
			t.Fatalf("code=%d out=%q err=%q removed=%v, want %q", code, out.String(), errs.String(), cluster.removed, want)
		}
	})

	t.Run("placed app refused", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		cluster.nodes[2].State = "down"
		hosts := newFakeServerOpHosts()
		var journals []string
		replies := map[string]state.AppliedPlacementsReply{
			"/var/lib/kedgr/shop-prod": {
				Apps: []state.AppliedPlacement{{App: "web", Kind: "image", Servers: []string{"api2"}}},
			},
		}
		deps := newTestServerOpDeps(cluster, hosts, envs, replies, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "remove", name: "api2", login: "ops"}, deps, &out, &errs)
		want := "app shop/prod/web is placed on api2; move it first\n"
		if code != 1 || errs.String() != want || len(cluster.removed) != 0 {
			t.Fatalf("code=%d err=%q removed=%v, want %q", code, errs.String(), cluster.removed, want)
		}
	})

	t.Run("retained data refused", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		cluster.nodes[2].State = "down"
		hosts := newFakeServerOpHosts()
		var journals []string
		replies := map[string]state.AppliedPlacementsReply{
			"/var/lib/kedgr/shop-prod": {
				Retained: []state.RetainedData{{App: "db", Server: "api2", Kind: "compose"}},
			},
		}
		deps := newTestServerOpDeps(cluster, hosts, envs, replies, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "remove", name: "api2", login: "ops"}, deps, &out, &errs)
		want := "app shop/prod/db kept its data on api2; remove its volumes or deploy it there first\n"
		if code != 1 || errs.String() != want || len(cluster.removed) != 0 {
			t.Fatalf("code=%d err=%q removed=%v, want %q", code, errs.String(), cluster.removed, want)
		}
	})

	t.Run("down node deleted then unregistered", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		cluster.nodes[2].State = "down"
		hosts := newFakeServerOpHosts()
		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, envs, nil, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "remove", name: "api2", login: "ops"}, deps, &out, &errs)
		wantOut := "removed api2 node " + opAPI2NodeID + "\n"
		if code != 0 || errs.Len() != 0 || out.String() != wantOut {
			t.Fatalf("code=%d out=%q err=%q, want %q", code, out.String(), errs.String(), wantOut)
		}
		if len(cluster.removed) != 1 || cluster.removed[0] != opAPI2NodeID {
			t.Fatalf("removed = %v, want [%s]", cluster.removed, opAPI2NodeID)
		}
		if len(journals) != 1 || journals[0] != "server remove api2 node "+opAPI2NodeID+" by ops" {
			t.Fatalf("journals = %q", journals)
		}
		// Parse the reported node ID and run setup.UnregisterServer.
		nodeID, ok := parseServerOpRemovedNode(out.String(), "api2")
		if !ok || nodeID != opAPI2NodeID {
			t.Fatalf("parseServerOpRemovedNode = %q, %v", nodeID, ok)
		}
		r := &unregisterScriptRunner{}
		if err := setup.UnregisterServer(context.Background(), r, nodeID); err != nil {
			t.Fatalf("UnregisterServer: %v", err)
		}
		foundUnreg := false
		for _, sc := range r.scripts {
			if strings.Contains(sc, "agent server-unregister "+opAPI2NodeID) {
				foundUnreg = true
			}
		}
		if !foundUnreg {
			t.Fatalf("UnregisterServer scripts did not run server-unregister: %q", r.scripts)
		}
	})
}

func TestServerActivateAndDryRun(t *testing.T) {
	t.Run("activate on active node is ok", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		hosts := newFakeServerOpHosts()
		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "activate", name: "api2", login: "ops"}, deps, &out, &errs)
		if code != 0 || errs.Len() != 0 || out.String() != "api2 is not drained\n" || len(cluster.updates) != 0 || len(journals) != 0 {
			t.Fatalf("code=%d out=%q err=%q updates=%v journals=%v", code, out.String(), errs.String(), cluster.updates, journals)
		}
	})

	t.Run("activate on drained node activates and journals", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		cluster.nodes[2].Availability = "drain"
		cluster.specs[opAPI2NodeID] = json.RawMessage(`{"Role":"worker","Availability":"drain","Labels":{"kedgr.server":"api2","tier":"api"}}`)
		hosts := newFakeServerOpHosts()
		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "activate", name: "api2", login: "ops"}, deps, &out, &errs)
		if code != 0 || errs.Len() != 0 || out.String() != "activated api2\n" {
			t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs.String())
		}
		if len(cluster.updates) != 1 || cluster.updates[0] != opAPI2NodeID+":active" {
			t.Fatalf("updates = %v", cluster.updates)
		}
		if len(journals) != 1 || journals[0] != "server activate api2 node "+opAPI2NodeID+" by ops" {
			t.Fatalf("journals = %q", journals)
		}
	})

	t.Run("dry-run mutates nothing and writes no journal", func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		cluster.nodes[2].State = "down"
		hosts := newFakeServerOpHosts()
		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "remove", name: "api2", login: "ops", dryRun: true}, deps, &out, &errs)
		if code != 0 || errs.Len() != 0 || out.String() != "would remove api2 node "+opAPI2NodeID+"\n" {
			t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs.String())
		}
		if len(cluster.updates) != 0 || len(cluster.removed) != 0 || len(journals) != 0 {
			t.Fatalf("dry-run mutated updates=%v removed=%v journals=%v", cluster.updates, cluster.removed, journals)
		}
	})
}

func TestServerOpFailsClosedOnMissingHostedStateDB(t *testing.T) {
	missingDir := t.TempDir()
	id := scope.ID{Project: "shop", Environment: "prod"}
	if _, err := readHostedAppliedPlacements(context.Background(), missingDir, id); err == nil {
		t.Fatal("readHostedAppliedPlacements returned nil error for a missing state.db, want fail-closed error")
	}

	envs := []agent.Hosted{{Project: "shop", Environment: "prod", StateDir: missingDir}}
	for _, action := range []string{"remove", "drain"} {
		t.Run(action, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			if action == "remove" {
				cluster.nodes[2].State = "down"
			}
			hosts := newFakeServerOpHosts()
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, envs, nil, &journals)
			deps.appliedPlacements = readHostedAppliedPlacements
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: action, name: "api2", login: "ops", timeout: time.Minute}, deps, &out, &errs)
			want := "server-op: cannot read applied placements for shop/prod\n"
			if code != 1 || out.Len() != 0 || errs.String() != want || len(cluster.removed) != 0 || len(cluster.updates) != 0 {
				t.Fatalf("%s with missing state.db: code=%d out=%q err=%q removed=%v updates=%v, want exit 1 %q", action, code, out.String(), errs.String(), cluster.removed, cluster.updates, want)
			}
		})
	}
}

func TestServerDrainValidatesMovedServiceIdentityLabels(t *testing.T) {
	cases := []struct {
		name   string
		labels map[string]string
	}{
		{
			name:   "newline in role",
			labels: map[string]string{"kedgr.project": "shop", "kedgr.environment": "prod", "kedgr.app": "web", "kedgr.role": "web\nINJECTED"},
		},
		{
			name:   "invalid project",
			labels: map[string]string{"kedgr.project": "Shop/Bad", "kedgr.environment": "prod", "kedgr.app": "web", "kedgr.role": "web"},
		},
		{
			name:   "invalid environment",
			labels: map[string]string{"kedgr.project": "shop", "kedgr.environment": "prod;evil", "kedgr.app": "web", "kedgr.role": "web"},
		},
		{
			name:   "invalid app",
			labels: map[string]string{"kedgr.project": "shop", "kedgr.environment": "prod", "kedgr.app": "web app", "kedgr.role": "web"},
		},
		{
			name:   "partial kedgr labels",
			labels: map[string]string{"kedgr.project": "shop", "kedgr.environment": "prod", "kedgr.app": "web"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cluster := newFakeServerOpCluster()
				hosts := newFakeServerOpHosts()
				rawLabels, err := json.Marshal(tc.labels)
				if err != nil {
					t.Fatal(err)
				}
				spec := json.RawMessage(`{"Labels":` + string(rawLabels) + `,"Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}}}}`)
				cluster.services = []engine.InventoryService{{ID: "svc1", Spec: spec}}
				cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: spec}
				cluster.tasks["svc1"] = []engine.ServiceTask{
					{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
					{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
				}
				hosts.hosts["api1"].health["c1"] = "healthy"
				hosts.hosts["api1"].health["c3"] = "starting"
				cluster.onDrain = func() {
					cluster.mu.Lock()
					cluster.tasks["svc1"] = []engine.ServiceTask{
						{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
						{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
					}
					cluster.mu.Unlock()
				}

				var journals []string
				deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
				var out, errs bytes.Buffer
				code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs)
				want := "drained api2, but a moved service is not confirmed ready elsewhere after 10s\n"
				if code != 1 || out.Len() != 0 || errs.String() != want {
					t.Fatalf("code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
				}
			})
		})
	}
}

func TestServerDrainRetryChecksEveryPlacementMatchingService(t *testing.T) {
	webSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"web","kedgr.role":"web"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}},"Placement":{"Constraints":["node.labels.tier==api"]}}}`)
	workerSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"worker","kedgr.role":"worker"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}},"Placement":{"Constraints":["node.labels.tier==api"]}}}`)
	pinnedSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"pinned","kedgr.role":"pinned"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}},"Placement":{"Constraints":["node.labels.kedgr.server==api1"]}}}`)

	synctest.Test(t, func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		hosts := newFakeServerOpHosts()
		cluster.services = []engine.InventoryService{
			{ID: "svc-web", Spec: webSpec},
			{ID: "svc-worker", Spec: workerSpec},
			{ID: "svc-pinned", Spec: pinnedSpec},
		}
		cluster.snaps["svc-web"] = engine.ServiceSnapshot{ID: "svc-web", Spec: webSpec}
		cluster.snaps["svc-worker"] = engine.ServiceSnapshot{ID: "svc-worker", Spec: workerSpec}
		cluster.snaps["svc-pinned"] = engine.ServiceSnapshot{ID: "svc-pinned", Spec: pinnedSpec}
		cluster.tasks["svc-web"] = []engine.ServiceTask{
			{ID: "w1", ServiceID: "svc-web", NodeID: opAPI2NodeID, ContainerID: "cw1", Slot: 1, DesiredState: "running", State: "running"},
		}
		cluster.tasks["svc-worker"] = []engine.ServiceTask{
			{ID: "k1", ServiceID: "svc-worker", NodeID: opAPI2NodeID, ContainerID: "ck1", Slot: 1, DesiredState: "running", State: "running"},
		}
		cluster.tasks["svc-pinned"] = []engine.ServiceTask{
			{ID: "p1", ServiceID: "svc-pinned", NodeID: opAPI1NodeID, ContainerID: "cp1", Slot: 1, DesiredState: "running", State: "running"},
		}
		hosts.hosts["api1"].health["cw2"] = "healthy"
		hosts.hosts["api1"].health["ck2"] = "starting"
		hosts.hosts["api1"].health["cp1"] = "starting" // pinned to api1 only: must not block api2 drain

		cluster.onDrain = func() {
			cluster.mu.Lock()
			// web keeps its shutdown task on api2 and becomes healthy on api1;
			// worker loses its task history on api2 while its replacement on api1 stays starting.
			cluster.tasks["svc-web"] = []engine.ServiceTask{
				{ID: "w1", ServiceID: "svc-web", NodeID: opAPI2NodeID, ContainerID: "cw1", Slot: 1, DesiredState: "shutdown", State: "shutdown"},
				{ID: "w2", ServiceID: "svc-web", NodeID: opAPI1NodeID, ContainerID: "cw2", Slot: 1, DesiredState: "running", State: "running"},
			}
			cluster.tasks["svc-worker"] = []engine.ServiceTask{
				{ID: "k2", ServiceID: "svc-worker", NodeID: opAPI1NodeID, ContainerID: "ck2", Slot: 1, DesiredState: "running", State: "running"},
			}
			cluster.mu.Unlock()
		}

		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
		wantWorker := "drained api2, but shop/prod/worker role worker is not confirmed ready elsewhere after 10s\n"

		// 1. First drain times out on worker.
		var out, errs bytes.Buffer
		if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || errs.String() != wantWorker {
			t.Fatalf("first drain: code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), wantWorker)
		}

		// 2. Retry on already-drained api2: even though web still has task history and worker does not,
		// worker's placement matches api2 so retry MUST still check worker and fail while ck2 is starting.
		out.Reset()
		errs.Reset()
		if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || out.Len() != 0 || errs.String() != wantWorker {
			t.Fatalf("second drain (K3 two-service retry): code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), wantWorker)
		}

		// 3. Once worker becomes healthy on api1, retry succeeds even though pinned (api1-only) stays starting.
		hosts.hosts["api1"].mu.Lock()
		hosts.hosts["api1"].health["ck2"] = "healthy"
		hosts.hosts["api1"].mu.Unlock()
		out.Reset()
		errs.Reset()
		if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 0 || errs.Len() != 0 || out.String() != "drained api2; every moved task is ready elsewhere\n" {
			t.Fatalf("third drain after worker healthy: code=%d out=%q err=%q", code, out.String(), errs.String())
		}
	})
}

func TestServerDrainLabelConstraintUsesActualLabelsNotDisplayName(t *testing.T) {
	notServerLabelSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"worker","kedgr.role":"worker"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}},"Placement":{"Constraints":["node.labels.kedgr.server!=api2"]}}}`)
	notHostnameSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"byhost","kedgr.role":"byhost"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}},"Placement":{"Constraints":["node.hostname!=api2"]}}}`)
	notIDSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"byid","kedgr.role":"byid"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}},"Placement":{"Constraints":["node.id!=` + opAPI2NodeID + `"]}}}`)

	synctest.Test(t, func(t *testing.T) {
		cluster := newFakeServerOpCluster()
		// Node api2 gets its display name "api2" from Hostname, with NO kedgr.server label.
		cluster.nodes[2].Availability = "drain"
		cluster.nodes[2].Labels = map[string]string{"tier": "api"}
		cluster.specs[opAPI2NodeID] = json.RawMessage(`{"Role":"worker","Availability":"drain","Labels":{"tier":"api"}}`)

		hosts := newFakeServerOpHosts()
		cluster.services = []engine.InventoryService{
			{ID: "svc-worker", Spec: notServerLabelSpec},
			{ID: "svc-byhost", Spec: notHostnameSpec},
			{ID: "svc-byid", Spec: notIDSpec},
		}
		cluster.snaps["svc-worker"] = engine.ServiceSnapshot{ID: "svc-worker", Spec: notServerLabelSpec}
		cluster.snaps["svc-byhost"] = engine.ServiceSnapshot{ID: "svc-byhost", Spec: notHostnameSpec}
		cluster.snaps["svc-byid"] = engine.ServiceSnapshot{ID: "svc-byid", Spec: notIDSpec}
		cluster.tasks["svc-worker"] = []engine.ServiceTask{
			{ID: "w1", ServiceID: "svc-worker", NodeID: opAPI1NodeID, ContainerID: "cw1", Slot: 1, DesiredState: "running", State: "running"},
		}
		cluster.tasks["svc-byhost"] = []engine.ServiceTask{
			{ID: "h1", ServiceID: "svc-byhost", NodeID: opAPI1NodeID, ContainerID: "ch1", Slot: 1, DesiredState: "running", State: "running"},
		}
		cluster.tasks["svc-byid"] = []engine.ServiceTask{
			{ID: "i1", ServiceID: "svc-byid", NodeID: opAPI1NodeID, ContainerID: "ci1", Slot: 1, DesiredState: "running", State: "running"},
		}
		hosts.hosts["api1"].health["cw1"] = "starting"
		// Excluded by node.hostname!=api2 and node.id!=opAPI2NodeID: must not block drain once worker is healthy.
		hosts.hosts["api1"].health["ch1"] = "starting"
		hosts.hosts["api1"].health["ci1"] = "starting"

		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
		wantWorker := "drained api2, but shop/prod/worker role worker is not confirmed ready elsewhere after 10s\n"

		var out, errs bytes.Buffer
		if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || out.Len() != 0 || errs.String() != wantWorker {
			t.Fatalf("drain on unlabelled api2 with kedgr.server!=api2: code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), wantWorker)
		}

		// Once worker is healthy, drain succeeds: node.hostname!=api2 and node.id!=opAPI2NodeID stay excluded.
		hosts.hosts["api1"].mu.Lock()
		hosts.hosts["api1"].health["cw1"] = "healthy"
		hosts.hosts["api1"].mu.Unlock()
		out.Reset()
		errs.Reset()
		if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 0 || errs.Len() != 0 || out.String() != "drained api2; every moved task is ready elsewhere\n" {
			t.Fatalf("drain after worker healthy: code=%d out=%q err=%q", code, out.String(), errs.String())
		}
	})
}

func TestServerDrainFailsClosedOnUndecodableServiceSpec(t *testing.T) {
	badPlacementSpec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"worker","kedgr.role":"worker"},"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"Placement":{"Constraints":"not-an-array"}}}`)

	t.Run("already drained node reports unconfirmed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			cluster.nodes[2].Availability = "drain"
			cluster.specs[opAPI2NodeID] = json.RawMessage(`{"Role":"worker","Availability":"drain","Labels":{"kedgr.server":"api2","tier":"api"}}`)
			hosts := newFakeServerOpHosts()
			cluster.services = []engine.InventoryService{
				{ID: "svc-bad", Spec: badPlacementSpec},
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			var out, errs bytes.Buffer
			want := "drained api2, but moved tasks could not be confirmed ready elsewhere\n"
			if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || out.Len() != 0 || errs.String() != want {
				t.Fatalf("already-drained with bad placement spec: code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
			}
		})
	})

	t.Run("active node refuses before draining", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			hosts := newFakeServerOpHosts()
			cluster.services = []engine.InventoryService{
				{ID: "svc-bad", Spec: badPlacementSpec},
			}
			var journals []string
			deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
			var out, errs bytes.Buffer
			want := "server-op: cannot list Swarm services\n"
			if code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs); code != 1 || out.Len() != 0 || errs.String() != want || len(cluster.updates) != 0 {
				t.Fatalf("active node with bad placement spec: code=%d out=%q err=%q updates=%v, want exit 1 %q and no updates", code, out.String(), errs.String(), cluster.updates, want)
			}
		})
	})
}

type serverOpNodesCluster struct {
	engine.Cluster
	nodes []engine.Node
}

func (c serverOpNodesCluster) Nodes(context.Context) ([]engine.Node, error) { return c.nodes, nil }

type serverOpLocalHost struct {
	engine.Host
	nodeID string
}

func (h serverOpLocalHost) NodeID(context.Context) (string, error) { return h.nodeID, nil }

func TestServerDrainHealthUnansweredInspectDiagnostic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := newNodePipeListener()
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case nodeproto.HelloPath:
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"protocol":%d,"node_id":%q}`, nodeproto.Protocol, opAPI1NodeID)
				case "/v1.44/containers/c1/json":
					select {
					case <-time.After(200 * time.Millisecond):
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"Id":"c1","State":{"Running":true,"Health":{"Status":"healthy"}}}`)
					case <-r.Context().Done():
					}
				case "/v1.44/containers/c3/json":
					<-r.Context().Done()
				default:
					http.NotFound(w, r)
				}
			}),
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ln)
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			_ = srv.Close()
			<-done
		})

		cluster := newFakeServerOpCluster()
		hs, err := engine.HostsOf("s1", map[string]engine.Host{"s1": serverOpLocalHost{nodeID: opAgentNodeID}})
		if err != nil {
			t.Fatalf("engine.HostsOf: %v", err)
		}
		hs.RegisterForTest(engine.Remote{NodeID: opAPI1NodeID, Token: []byte("tok")}, ln.dial)
		engine.Assemble(serverOpNodesCluster{nodes: cluster.nodes}, hs)

		realAPI1, err := hs.Host(t.Context(), "api1")
		if err != nil {
			t.Fatalf("hs.Host(api1): %v", err)
		}

		hosts := newFakeServerOpHosts()
		hosts.hosts["api1"].onHealth = func(ctx context.Context, id string) (string, error) {
			return realAPI1.InspectContainerHealth(ctx, id)
		}
		spec := json.RawMessage(`{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"web","kedgr.role":"web"},"Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{"Test":["CMD","true"]}}}}`)
		cluster.services = []engine.InventoryService{{ID: "svc1", Spec: spec}}
		cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: spec}
		cluster.tasks["svc1"] = []engine.ServiceTask{
			{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
			{ID: "t2", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c2", Slot: 2, DesiredState: "running", State: "running"},
		}
		cluster.onDrain = func() {
			cluster.mu.Lock()
			cluster.tasks["svc1"] = []engine.ServiceTask{
				{ID: "t3", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c3", Slot: 2, DesiredState: "running", State: "running"},
				{ID: "t1", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"},
			}
			cluster.mu.Unlock()
		}

		var journals []string
		deps := newTestServerOpDeps(cluster, hosts, nil, nil, &journals)
		var out, errs bytes.Buffer
		code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 5100 * time.Millisecond}, deps, &out, &errs)
		want := "drained api2, but shop/prod/web role web is not confirmed ready elsewhere after 5.1s\n"
		if code != 1 || out.Len() != 0 || errs.String() != want {
			t.Fatalf("drain with unanswered remote inspect: code=%d out=%q err=%q, want exit 1 %q", code, out.String(), errs.String(), want)
		}
	})
}

// An adopted service has no Kedgr label until its first deploy, restart or scale, so only the binding's service ID says
// whose it is.
func TestServerDrainWaitsForBoundServices(t *testing.T) {
	envs := []agent.Hosted{
		{Project: "shop", Environment: "prod", StateDir: "/var/lib/kedgr/shop-prod"},
		{Project: "alpha", Environment: "prod", StateDir: "/var/lib/kedgr/alpha-prod"},
	}
	// A kedgr node shows only containers with Kedgr's labels.
	refusal := &engine.StatusError{Code: http.StatusForbidden, NotKedgrs: true}
	for _, tc := range []struct {
		name    string
		labels  string
		check   string // the service's own health check
		boundID string
		want    string // the service the drain does not see ready; empty when there is none
		refused error  // what the replacement's server answers instead of its health
	}{
		{"no labels", `{}`, `["CMD","true"]`, "svc1", "shop/prod/legacy role web", nil},
		{"health refused by the node, so the check Swarm ran decides", `{}`, `["CMD","true"]`, "svc1", "", refusal},
		{"health refused by the node, and no check for Swarm to run", `{}`, `[]`, "svc1", "shop/prod/legacy role web", refusal},
		{"valid labels decide", `{"kedgr.project":"shop","kedgr.environment":"prod","kedgr.app":"api","kedgr.role":"worker"}`, `["CMD","true"]`, "svc1", "shop/prod/api role worker", nil},
		{"incomplete labels", `{"kedgr.project":"shop","kedgr.environment":"prod"}`, `["CMD","true"]`, "svc1", "shop/prod/legacy role web", nil},
		{"another service under the bound name", `{}`, `["CMD","true"]`, "svc-gone", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cluster := newFakeServerOpCluster()
				hosts := newFakeServerOpHosts()
				task := json.RawMessage(`{"ContainerSpec":{"Healthcheck":{"Test":` + tc.check + `}},"Placement":{"Constraints":["node.labels.tier==api"]}}`)
				spec := json.RawMessage(`{"Name":"legacy-web","Labels":` + tc.labels + `,"Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":` + string(task) + `}`)
				cluster.services = []engine.InventoryService{{ID: "svc1", Spec: spec}}
				cluster.snaps["svc1"] = engine.ServiceSnapshot{ID: "svc1", Spec: spec}
				cluster.tasks["svc1"] = []engine.ServiceTask{{ID: "t1", ServiceID: "svc1", NodeID: opAPI2NodeID, ContainerID: "c1", Slot: 1, DesiredState: "running", State: "running"}}
				hosts.hosts["api1"].health["c2"] = "starting"
				hosts.hosts["api1"].err = tc.refused
				cluster.onDrain = func() {
					cluster.mu.Lock()
					defer cluster.mu.Unlock()
					cluster.tasks["svc1"] = []engine.ServiceTask{{ID: "t2", ServiceID: "svc1", NodeID: opAPI1NodeID, ContainerID: "c2", Slot: 1, DesiredState: "running", State: "running", Spec: task}}
				}
				var journals []string
				deps := newTestServerOpDeps(cluster, hosts, envs, nil, &journals)
				deps.hostedBindings = func(_ context.Context, stateDir string, _ scope.ID) ([]state.Binding, error) {
					if stateDir == "/var/lib/kedgr/shop-prod" {
						return []state.Binding{{App: "legacy", Role: "web", Name: "legacy-web", ServiceID: tc.boundID}}, nil
					}
					return []state.Binding{{App: "old", Role: "web", Name: "old-web", ServiceID: "svc-removed"}}, nil
				}
				drain := func(step, wantErr string) {
					t.Helper()
					wantCode, wantOut := 0, "drained api2; every moved task is ready elsewhere\n"
					if wantErr != "" {
						wantCode, wantOut = 1, ""
					}
					var out, errs bytes.Buffer
					code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second}, deps, &out, &errs)
					if code != wantCode || out.String() != wantOut || errs.String() != wantErr {
						t.Fatalf("%s: code=%d out=%q err=%q, want exit %d %q %q", step, code, out.String(), errs.String(), wantCode, wantOut, wantErr)
					}
				}
				if tc.want == "" {
					drain("drain", "")
					return
				}
				unready := "drained api2, but " + tc.want + " is not confirmed ready elsewhere after 10s\n"
				drain("drain", unready)
				drain("retry on the drained node", unready)
				hosts.hosts["api1"].health["c2"], hosts.hosts["api1"].err = "healthy", nil
				before := cluster.taskPollSeen
				drain("retry with a healthy replacement", "")
				if polls := cluster.taskPollSeen - before; polls != 1 {
					t.Fatalf("a ready service was checked %d times, want once", polls)
				}
			})
		})
	}
}

func TestServerDrainRefusesUnreadableBindings(t *testing.T) {
	envs := []agent.Hosted{{Project: "shop", Environment: "prod", StateDir: t.TempDir()}}
	for _, dryRun := range []bool{false, true} {
		t.Run(fmt.Sprintf("dry run %t", dryRun), func(t *testing.T) {
			cluster := newFakeServerOpCluster()
			var journals []string
			deps := newTestServerOpDeps(cluster, newFakeServerOpHosts(), envs, nil, &journals)
			deps.hostedBindings = state.HostedBindings // the state directory holds no state.db
			var out, errs bytes.Buffer
			code := execServerOp(context.Background(), serverOpOptions{action: "drain", name: "api2", login: "ops", timeout: 10 * time.Second, dryRun: dryRun}, deps, &out, &errs)
			want := "server-op: cannot read service bindings for shop/prod\n"
			if code != 1 || out.Len() != 0 || errs.String() != want || len(cluster.updates) != 0 || len(journals) != 0 {
				t.Fatalf("code=%d out=%q err=%q updates=%v journals=%v, want exit 1 %q and no update", code, out.String(), errs.String(), cluster.updates, journals, want)
			}
		})
	}
}
