package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/metrics"
	"kedgr/internal/monitor"
	"kedgr/internal/nodeproto"
	"kedgr/internal/state"
)

func TestDockerVersionsResult(t *testing.T) {
	names := map[string]string{
		"n1": "pg",
		"n2": "api1",
		"n3": "api2",
	}
	cases := []struct {
		name      string
		nodes     []engine.Node
		wantState string
		wantText  string
	}{
		{
			name: "all equal is ok",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n3", State: "ready", EngineVersion: "29.7.2"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 3 servers",
		},
		{
			name: "one server is singular",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 1 server",
		},
		{
			name: "mismatch warns with sorted names",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.1.3"},
				{ID: "n3", State: "ready", EngineVersion: "29.7.2"},
			},
			wantState: monitor.Warning,
			wantText:  "Docker differs between servers: api1 29.1.3, api2 29.7.2, pg 29.7.2; run the same Docker build on every server",
		},
		{
			name: "down node with another version does not warn",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n3", State: "down", EngineVersion: "29.1.3"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 2 servers",
		},
		{
			name: "node missing from the names map is skipped",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.7.2"},
				{ID: "orphan", State: "ready", EngineVersion: "29.1.3"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 2 servers",
		},
		{
			name: "ready node without a valid version is unknown",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: ""},
				{ID: "n3", State: "ready", EngineVersion: "bad version"},
			},
			wantState: monitor.Unknown,
			wantText:  "Docker version unknown on api1, api2",
		},
		{
			name:      "no ready node is unknown",
			nodes:     []engine.Node{{ID: "n1", State: "down", EngineVersion: "29.7.2"}},
			wantState: monitor.Unknown,
			wantText:  "no ready Swarm node",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := dockerVersionsResult(names, tc.nodes)
			if got.State != tc.wantState || got.Detail != tc.wantText {
				t.Fatalf("dockerVersionsResult = %+v, want state %q detail %q", got, tc.wantState, tc.wantText)
			}
		})
	}
}

func TestDockerVersionsUsesTheClusterServerNames(t *testing.T) {
	// Two workers want the same label "web"; ServerNames falls back to ID prefixes.
	nodes := []engine.Node{
		{ID: "agent00000000000000000001", Hostname: "box", State: "ready", EngineVersion: "29.7.2", Labels: map[string]string{"kedgr.server": "box"}},
		{ID: "webone0000000000000000003", Hostname: "web", State: "ready", EngineVersion: "29.1.3", Labels: map[string]string{"kedgr.server": "web"}},
		{ID: "webtwo0000000000000000004", Hostname: "web", State: "ready", EngineVersion: "29.7.2", Labels: map[string]string{"kedgr.server": "web"}},
	}
	names := engine.ServerNames("agent00000000000000000001", "box", nodes)
	got := dockerVersionsResult(names, nodes)
	want := "Docker differs between servers: box 29.7.2, webone000000 29.1.3, webtwo000000 29.7.2; run the same Docker build on every server"
	if got.State != monitor.Warning || got.Detail != want {
		t.Fatalf("dockerVersionsResult = %+v, want warning %q", got, want)
	}
}

func TestDoctorReportsDockerVersions(t *testing.T) {
	cases := []struct {
		name         string
		nodes        []engine.Node
		wantOK       bool
		wantCritical bool
		wantParts    []string
	}{
		{
			name: "mismatch is not ok and not critical",
			nodes: []engine.Node{
				{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
				{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.1.3"},
			},
			wantOK:       false,
			wantCritical: false,
			wantParts:    []string{"api1 29.1.3", "pg 29.7.2"},
		},
		{
			name: "equal versions are ok",
			nodes: []engine.Node{
				{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
				{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.7.2"},
			},
			wantOK:       true,
			wantCritical: false,
			wantParts:    []string{"Docker 29.7.2 on 2 servers"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": doctorServerHost{nodeDaemon: nodeDaemon{node: "n1"}}})
			if err != nil {
				t.Fatal(err)
			}
			e := engine.Assemble(&serverCluster{nodes: tc.nodes}, hs)
			h := HandlerWithMetrics(monitoringConfig(""), e, nil)
			w := serveRequest(t, h, http.MethodGet, "/v1/projects/demo/environments/lab/doctor", monitoringToken("a"))
			if w.Code != http.StatusOK {
				t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
			}
			var report api.DoctorReport
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
				t.Fatalf("decode doctor: %v", err)
			}
			var got *api.Check
			for i := range report.Checks {
				if report.Checks[i].Name == "docker_versions" {
					got = &report.Checks[i]
					break
				}
			}
			if got == nil {
				t.Fatalf("docker_versions check missing from doctor report: %+v", report.Checks)
			}
			if got.OK != tc.wantOK || got.Critical != tc.wantCritical {
				t.Errorf("docker_versions check = %+v, want OK=%v Critical=%v", *got, tc.wantOK, tc.wantCritical)
			}
			for _, part := range tc.wantParts {
				if !strings.Contains(got.Detail, part) {
					t.Errorf("docker_versions detail %q missing %q", got.Detail, part)
				}
			}
		})
	}
}

// firstNodesCallSpendsDeadline holds the first Nodes call until its context ends, then fails it.
// That is what a shared servers deadline looks like after a stalled kedgr-node hello: the servers
// check has used the budget; docker_versions must still read the manager's node list on a fresh one.
type firstNodesCallSpendsDeadline struct {
	serverCluster
	calls int
}

func (c *firstNodesCallSpendsDeadline) Nodes(ctx context.Context) ([]engine.Node, error) {
	c.calls++
	if c.calls == 1 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	// A cancelled servers deadline (shared context) must fail like a real Docker read would.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.serverCluster.Nodes(ctx)
}

func TestDoctorReportsDockerVersionsAfterServersDeadlineIsSpent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes := []engine.Node{
			{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
			{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.1.3"},
		}
		hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": doctorServerHost{nodeDaemon: nodeDaemon{node: "n1"}}})
		if err != nil {
			t.Fatal(err)
		}
		e := engine.Assemble(&firstNodesCallSpendsDeadline{serverCluster: serverCluster{nodes: nodes}}, hs)
		h := HandlerWithMetrics(monitoringConfig(""), e, nil)
		w := serveRequest(t, h, http.MethodGet, "/v1/projects/demo/environments/lab/doctor", monitoringToken("a"))
		if w.Code != http.StatusOK {
			t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
		}
		var report api.DoctorReport
		if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode doctor: %v", err)
		}
		var got *api.Check
		for i := range report.Checks {
			if report.Checks[i].Name == "docker_versions" {
				got = &report.Checks[i]
				break
			}
		}
		if got == nil {
			t.Fatalf("docker_versions check missing from doctor report: %+v", report.Checks)
		}
		want := "Docker differs between servers: api1 29.1.3, pg 29.7.2; run the same Docker build on every server"
		if got.OK || got.Critical || got.Detail != want {
			t.Fatalf("docker_versions = %+v, want not ok, not critical, %q", *got, want)
		}
	})
}

func TestClusterChecksIncludeDockerVersions(t *testing.T) {
	cluster := &serverCluster{nodes: []engine.Node{
		{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
		{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.7.2"},
	}}
	hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": opsHost{nodeDaemon: nodeDaemon{node: "n1"}}})
	if err != nil {
		t.Fatal(err)
	}
	sh, f, _, _ := clusterRouteFile(t)
	f.Server = "pg"
	sh.Engine = engine.Assemble(cluster, hs)
	h := openClusterRouteHost(t, sh, f)

	var check monitor.Check
	for _, ch := range h.cluster.checks(context.Background()) {
		if ch.Name() == "docker_versions" {
			check = ch
			break
		}
	}
	if check == nil {
		t.Fatal("docker_versions check missing")
	}
	if check.Interval() != 30*time.Second || check.Failures() != 2 {
		t.Fatalf("docker_versions interval=%s failures=%d, want 30s and 2", check.Interval(), check.Failures())
	}

	got := check.Run(context.Background())
	if got.State != monitor.OK || got.Detail != "Docker 29.7.2 on 2 servers" {
		t.Fatalf("equal versions = %+v, want ok Docker 29.7.2 on 2 servers", got)
	}
	cluster.nodes[1].EngineVersion = "29.1.3"
	wantWarn := "Docker differs between servers: api1 29.1.3, pg 29.7.2; run the same Docker build on every server"
	got = check.Run(context.Background())
	if got.State != monitor.Warning || got.Detail != wantWarn {
		t.Fatalf("mismatch = %+v, want warning %q", got, wantWarn)
	}

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	if err := h.cluster.store.PutCheck(context.Background(), state.CheckState{
		Name: dockerVersionsCheck, State: got.State, Detail: got.Detail, Since: now,
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := h.cluster.CheckRows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Name == dockerVersionsCheck {
			if r.Server != "" {
				t.Fatalf("docker_versions Server = %q, want empty", r.Server)
			}
			return
		}
	}
	t.Fatal("docker_versions row missing from CheckRows")
}

type dockerVersionsFailNodeID struct {
	opsHost
}

func (dockerVersionsFailNodeID) NodeID(context.Context) (string, error) {
	return "", errors.New("node id unavailable")
}

type dockerVersionsFailNodeIDDoctor struct {
	doctorServerHost
}

func (dockerVersionsFailNodeIDDoctor) NodeID(context.Context) (string, error) {
	return "", errors.New("node id unavailable")
}

func TestDockerVersionsUnavailable(t *testing.T) {
	equalNodes := []engine.Node{
		{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
		{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.7.2"},
	}
	t.Run("monitor node list fails", func(t *testing.T) {
		cluster := &serverCluster{nodes: equalNodes, err: errors.New("nodes unavailable")}
		hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": opsHost{nodeDaemon: nodeDaemon{node: "n1"}}})
		if err != nil {
			t.Fatal(err)
		}
		sh, f, _, _ := clusterRouteFile(t)
		f.Server = "pg"
		sh.Engine = engine.Assemble(cluster, hs)
		h := openClusterRouteHost(t, sh, f)
		check := dockerVersionsMonitorCheck(t, h)
		got := check.Run(context.Background())
		if got.State != monitor.Unknown || got.Detail != "Swarm node list unavailable" {
			t.Fatalf("monitor nodes fail = %+v, want unknown Swarm node list unavailable", got)
		}
	})
	t.Run("monitor agent node ID fails", func(t *testing.T) {
		cluster := &serverCluster{nodes: equalNodes}
		hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": dockerVersionsFailNodeID{opsHost: opsHost{nodeDaemon: nodeDaemon{node: "n1"}}}})
		if err != nil {
			t.Fatal(err)
		}
		sh, f, _, _ := clusterRouteFile(t)
		f.Server = "pg"
		sh.Engine = engine.Assemble(cluster, hs)
		h := openClusterRouteHost(t, sh, f)
		check := dockerVersionsMonitorCheck(t, h)
		got := check.Run(context.Background())
		if got.State != monitor.Unknown || got.Detail != "Swarm node list unavailable" {
			t.Fatalf("monitor node ID fail = %+v, want unknown Swarm node list unavailable", got)
		}
	})
	t.Run("doctor node list fails", func(t *testing.T) {
		cluster := &serverCluster{nodes: equalNodes, err: errors.New("nodes unavailable")}
		hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": doctorServerHost{nodeDaemon: nodeDaemon{node: "n1"}}})
		if err != nil {
			t.Fatal(err)
		}
		e := engine.Assemble(cluster, hs)
		got := doctorDockerVersions(t, e)
		if got.OK || got.Critical || got.Detail != "unavailable" {
			t.Fatalf("doctor nodes fail = %+v, want not ok, not critical, unavailable", got)
		}
	})
	t.Run("doctor agent node ID fails", func(t *testing.T) {
		cluster := &serverCluster{nodes: equalNodes}
		hs, err := engine.HostsOf("pg", map[string]engine.Host{
			"pg": dockerVersionsFailNodeIDDoctor{doctorServerHost: doctorServerHost{nodeDaemon: nodeDaemon{node: "n1"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		e := engine.Assemble(cluster, hs)
		got := doctorDockerVersions(t, e)
		if got.OK || got.Critical || got.Detail != "unavailable" {
			t.Fatalf("doctor node ID fail = %+v, want not ok, not critical, unavailable", got)
		}
	})
}

func dockerVersionsMonitorCheck(t *testing.T, h *Host) monitor.Check {
	t.Helper()
	for _, ch := range h.cluster.checks(context.Background()) {
		if ch.Name() == "docker_versions" {
			return ch
		}
	}
	t.Fatal("docker_versions check missing")
	return nil
}

func doctorDockerVersions(t *testing.T, e *engine.Engine) api.Check {
	t.Helper()
	h := HandlerWithMetrics(monitoringConfig(""), e, nil)
	w := serveRequest(t, h, http.MethodGet, "/v1/projects/demo/environments/lab/doctor", monitoringToken("a"))
	if w.Code != http.StatusOK {
		t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
	}
	var report api.DoctorReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode doctor: %v", err)
	}
	for i := range report.Checks {
		if report.Checks[i].Name == "docker_versions" {
			return report.Checks[i]
		}
	}
	t.Fatalf("docker_versions check missing from doctor report: %+v", report.Checks)
	return api.Check{}
}

// rejoiningHost is the agent's own host. Its daemon can join the swarm again under another node ID, and can stop answering
// the read of it.
type rejoiningHost struct {
	opsHost
	mu    sync.Mutex
	id    string
	hangs bool
	reads int
}

func (h *rejoiningHost) set(id string, hangs bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.id, h.hangs, h.reads = id, hangs, 0
}

func (h *rejoiningHost) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reads
}

func (h *rejoiningHost) NodeID(ctx context.Context) (string, error) {
	h.mu.Lock()
	h.reads++
	id, hangs := h.id, h.hangs
	h.mu.Unlock()
	if hangs {
		<-ctx.Done()
		return "", ctx.Err()
	}
	return id, boundedRead(ctx)
}

// The cluster monitor keeps the agent's node ID current: within a minute of a rejoin every lookup has the new one, with no
// read besides the two a minute of the docker_versions check. While the agent's Docker does not answer that read, lookups
// keep the known ID at once, and the other cluster checks run on time and stay ok.
func TestClusterMonitorRefreshesTheAgentsNode(t *testing.T) {
	setHostFiles(t, updateNotifierFiles(""))
	synctest.Test(t, func(t *testing.T) {
		agent := &rejoiningHost{id: "n1"}
		hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": agent})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var hellos []time.Time
		hs.RegisterForTest(engine.Remote{NodeID: "n3", Token: []byte("node-token")}, func(context.Context) (net.Conn, error) {
			near, far := net.Pipe()
			go func() {
				defer far.Close() //nolint:errcheck // A pipe end's close has no failure the test reads.
				if _, err := http.ReadRequest(bufio.NewReader(far)); err != nil {
					return
				}
				mu.Lock()
				hellos = append(hellos, time.Now())
				mu.Unlock()
				body := fmt.Sprintf(`{"protocol":%d,"node_id":"n3"}`, nodeproto.Protocol)
				fmt.Fprintf(far, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body) //nolint:errcheck // The agent's read determines the result.
			}()
			return near, nil
		})
		// minute lets the monitor run for a minute and returns when, within it, the registered server was asked.
		minute := func() []time.Duration {
			mu.Lock()
			hellos = nil
			mu.Unlock()
			start := time.Now()
			<-time.After(time.Minute)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			var at []time.Duration
			for _, hello := range hellos {
				at = append(at, hello.Sub(start))
			}
			return at
		}
		own := func(want string) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			start := time.Now()
			if id, err := hs.NodeIDOf(ctx, "pg"); err != nil || id != want || time.Since(start) != 0 {
				t.Errorf("the agent's node %q, %v after %v; want %s at once", id, err, time.Since(start), want)
			}
		}
		sh, f, _, _ := clusterRouteFile(t)
		f.Server = "pg"
		sh.Engine = engine.Assemble(&serverCluster{nodes: []engine.Node{
			{ID: "n1", Hostname: "old", Role: "worker", State: "down"},
			{ID: "n2", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
			{ID: "n3", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.7.2"},
		}}, hs)
		sh.Collector = metrics.New(fixedHost{metrics.Host{Mounts: []metrics.Mount{{Path: "/", Total: 100, Available: 80}}}}, nilDocker{})
		cutoverSample(t, sh.Collector)
		c := openClusterRouteHost(t, sh, f).cluster
		c.Start(t.Context())
		// The rejoin comes between two runs of the checks.
		<-time.After(time.Second)
		synctest.Wait()
		own("n1")

		agent.set("n2", false)
		usual := minute()
		own("n2")
		if n := agent.count(); n != 2 {
			t.Errorf("%d reads of the agent's node ID in a minute, want the 2 of docker_versions", n)
		}

		agent.set("n9", true)
		if hung := minute(); len(usual) == 0 || !slices.Equal(hung, usual) {
			t.Errorf("the registered server was asked at %v while the agent's Docker hung, want %v as before", hung, usual)
		}
		if agent.count() == 0 {
			t.Error("the hanging read never ran")
		}
		own("n2")
		for _, name := range []string{"server:api1", "swarm_managers"} {
			if row := cutoverCheck(t, c, name); row.State == monitor.Critical || row.State == monitor.Unknown {
				t.Errorf("%s while the agent's Docker hung: %+v", name, row)
			}
		}
	})
}
