package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/setup"
	"kedgr/internal/swarmjoin"
)

// defaultLabelAnswer answers a node-label helper call for fake setupServers that do not wire a custom Docker.
func defaultLabelAnswer(in []byte, fresh bool) setup.Result {
	var req struct {
		Server string            `json:"server"`
		Labels map[string]string `json:"labels"`
	}
	if err := json.Unmarshal(in, &req); err != nil || req.Server == "" {
		return setup.Result{Code: 1, Stderr: []byte("node-label: invalid label request\n")}
	}
	labels := []string{"kedgr.server=" + req.Server}
	for _, k := range slices.Sorted(maps.Keys(req.Labels)) {
		labels = append(labels, k+"="+req.Labels[k])
	}
	b, _ := json.Marshal(struct {
		Changed bool     `json:"changed"`
		Labels  []string `json:"labels"`
	}{Changed: fresh, Labels: labels})
	return setup.Result{Stdout: append(b, '\n')}
}

// firstSeenOrder returns the distinct elements of items in order of first appearance.
func firstSeenOrder(items []string) []string {
	var out []string
	for _, s := range items {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// withMultiSetupRunners routes newSetupRunner by host, records every host called in order, and isolates user config.
func withMultiSetupRunners(t *testing.T, servers map[string]*setupServer) *[]string {
	t.Helper()
	isolatedUserConfig(t)
	var allNodes []string
	for _, k := range slices.Sorted(maps.Keys(servers)) {
		allNodes = append(allNodes, fakeNodeID(servers[k].target))
	}
	for _, s := range servers {
		if len(s.nodes) == 0 {
			s.nodes = allNodes
		}
	}
	saved, savedHidden := newSetupRunner, hiddenInput
	hiddenInput = func() (func(context.Context) ([]byte, error), bool) { return nil, false }
	t.Cleanup(func() { newSetupRunner, hiddenInput = saved, savedHidden })
	var order []string
	newSetupRunner = func(host string, local bool) (setup.Runner, error) {
		key := host
		if local {
			key = "local"
		}
		order = append(order, key)
		s, ok := servers[key]
		if !ok {
			t.Fatalf("unexpected setup runner target %q", key)
		}
		return s, nil
	}
	return &order
}

func freshServerAt(t *testing.T, target, ip string) *setupServer {
	t.Helper()
	s := freshServer(t, target)
	s.probe = strings.ReplaceAll(s.probe, "172.31.250.10", ip)
	return s
}

func writeClusterManifest(t *testing.T, overlay string) string {
	t.Helper()
	dir := projectDir(t)
	if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fakeLabelDocker is a pipe-backed Docker HTTP server that serves GET /info, GET /nodes/{id} and POST /nodes/{id}/update
// for real kedgr agent node-label calls inside setup tests.
type fakeLabelDocker struct {
	mu      sync.Mutex
	nodeID  string
	version uint64
	labels  map[string]string
	updates int
	dial    func(context.Context) (net.Conn, error)
}

func newFakeLabelDocker(t *testing.T, nodeID string, initial map[string]string) *fakeLabelDocker {
	t.Helper()
	d := &fakeLabelDocker{nodeID: nodeID, version: 7, labels: maps.Clone(initial)}
	if d.labels == nil {
		d.labels = map[string]string{}
	}
	type pipeListener struct {
		conns chan net.Conn
		done  chan struct{}
		once  sync.Once
	}
	// Use httptest over a loopback listener only via an in-memory pipe.
	conns := make(chan net.Conn)
	done := make(chan struct{})
	var closeOnce sync.Once
	pl := &testPipeListener{conns: conns, done: done, closeFn: func() { closeOnce.Do(func() { close(done) }) }}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/info":
			_ = json.NewEncoder(w).Encode(map[string]any{"Swarm": map[string]any{"NodeID": d.nodeID}})
		case r.Method == http.MethodGet && r.URL.Path == "/nodes/"+d.nodeID:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ID":      d.nodeID,
				"Version": map[string]any{"Index": d.version},
				"Spec": map[string]any{
					"Role":         "manager",
					"Availability": "active",
					"Labels":       d.labels,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/nodes/"+d.nodeID+"/update":
			var spec struct {
				Role         string            `json:"Role"`
				Availability string            `json:"Availability"`
				Labels       map[string]string `json:"Labels"`
			}
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || spec.Role != "manager" || spec.Availability != "active" {
				http.Error(w, "bad spec", http.StatusBadRequest)
				return
			}
			d.labels = maps.Clone(spec.Labels)
			d.version++
			d.updates++
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
		}
	}))
	if err := srv.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	srv.Listener = pl
	srv.Start()
	t.Cleanup(srv.Close)
	d.dial = func(ctx context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		select {
		case conns <- b:
			return a, nil
		case <-done:
		case <-ctx.Done():
		}
		_ = a.Close()
		_ = b.Close()
		return nil, net.ErrClosed
	}
	return d
}

type testPipeListener struct {
	conns   chan net.Conn
	done    chan struct{}
	closeFn func()
}

func (l *testPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *testPipeListener) Close() error   { l.closeFn(); return nil }
func (l *testPipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

// runRealNodeLabel executes the real kedgr agent node-label subcommand against docker.
func runRealNodeLabel(t *testing.T, docker *fakeLabelDocker) func(context.Context, []byte) (setup.Result, error) {
	t.Helper()
	return func(_ context.Context, in []byte) (setup.Result, error) {
		saved := newSwarmJoinHelper
		newSwarmJoinHelper = func(string, io.Writer) (swarmJoinHelper, bool) {
			return swarmJoinHelper{docker: swarmjoin.New(docker.dial)}, true
		}
		defer func() { newSwarmJoinHelper = saved }()
		var out, errout bytes.Buffer
		code := runSwarmJoinCommand("node-label", nil, bytes.NewReader(in), &out, &errout)
		return setup.Result{Code: code, Stdout: out.Bytes(), Stderr: errout.Bytes()}, nil
	}
}

func TestMultiServerRunOrder(t *testing.T) {
	const clusterOverlay = `servers:
  api2:
    ssh: ops@api2
    address: 172.31.250.12
  api1:
    ssh: ops@api1
    address: 172.31.250.11
  pg:
    ssh: ops@pg
    address: 172.31.250.10
    agent: true
    labels:
      tier: db
`
	t.Run("agent first then names in order", func(t *testing.T) {
		dir := writeClusterManifest(t, clusterOverlay)
		pg := freshServerAt(t, "ops@pg", "172.31.250.10")
		api1 := freshServerAt(t, "ops@api1", "172.31.250.11")
		api2 := freshServerAt(t, "ops@api2", "172.31.250.12")
		order := withMultiSetupRunners(t, map[string]*setupServer{
			"ops@pg":   pg,
			"ops@api1": api1,
			"ops@api2": api2,
		})
		code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir)
		if code != 0 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		wantOrder := []string{"ops@pg", "ops@api1", "ops@api2"}
		if got := firstSeenOrder(*order); !slices.Equal(got, wantOrder) {
			t.Fatalf("run order = %v (raw %v), want %v", got, *order, wantOrder)
		}
		for _, want := range []string{"pg\n  ✓ connect     ops@pg\n", "api1\n  ✓ connect     ops@api1\n", "api2\n  ✓ connect     ops@api2\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("text output lacks heading and indented steps %q:\n%s", want, out)
			}
		}
		if strings.Index(out, "pg\n") > strings.Index(out, "api1\n") || strings.Index(out, "api1\n") > strings.Index(out, "api2\n") {
			t.Errorf("headings out of order:\n%s", out)
		}
	})

	t.Run("failure on api1 stops before api2 with exit 1", func(t *testing.T) {
		dir := writeClusterManifest(t, clusterOverlay)
		pg := freshServerAt(t, "ops@pg", "172.31.250.10")
		api1 := freshServerAt(t, "ops@api1", "172.31.250.11")
		api1.probe = strings.ReplaceAll(api1.probe, "systemd=yes", "systemd=no")
		api2 := freshServerAt(t, "ops@api2", "172.31.250.12")
		order := withMultiSetupRunners(t, map[string]*setupServer{
			"ops@pg":   pg,
			"ops@api1": api1,
			"ops@api2": api2,
		})
		code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir)
		if code != 1 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		wantOrder := []string{"ops@pg", "ops@api1"}
		if !slices.Equal(*order, wantOrder) {
			t.Fatalf("run order = %v, want %v (api2 must not run)", *order, wantOrder)
		}
		if !strings.Contains(out, "✖ check") {
			t.Errorf("output does not show api1 check failure:\n%s", out)
		}
	})

	t.Run("join failure on api1 stops before api2 with exit 1", func(t *testing.T) {
		dir := writeClusterManifest(t, clusterOverlay)
		pg := freshServerAt(t, "ops@pg", "172.31.250.10")
		api1 := freshServerAt(t, "ops@api1", "172.31.250.11")
		api1.probe = strings.ReplaceAll(api1.probe, "swarm=active true", "swarm=active false")
		pg.nodes = []string{fakeNodeID("ops@pg"), fakeNodeID("ops@api2")} // api1's node ID is absent -> "in another Swarm"
		api2 := freshServerAt(t, "ops@api2", "172.31.250.12")
		order := withMultiSetupRunners(t, map[string]*setupServer{
			"ops@pg":   pg,
			"ops@api1": api1,
			"ops@api2": api2,
		})
		code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir)
		if code != 1 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		if slices.Contains(*order, "ops@api2") {
			t.Fatalf("api2 ran after api1 failed in swarm: order=%v", *order)
		}
		if !strings.Contains(out, "this server is in another Swarm") {
			t.Errorf("output does not show api1 swarm refusal:\n%s", out)
		}
	})

	t.Run("--server runs one server", func(t *testing.T) {
		dir := writeClusterManifest(t, clusterOverlay)
		pg := installedManagerBox(t, "ops@pg", "172.31.250.10")
		api1 := freshServerAt(t, "ops@api1", "172.31.250.11")
		order := withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg, "ops@api1": api1})
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir)
		if code != 0 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		if !strings.HasPrefix(out, "api1\n") || strings.Contains(out, "\npg\n") {
			t.Fatalf("expected only api1 to be set up:\n%s", out)
		}
		if pg.ran("cat > /etc/kedgr/agent.json.new") {
			t.Fatal("--server api1 mutated agent server pg")
		}
		if !slices.Equal(firstSeenOrder(*order), []string{"ops@api1", "ops@pg"}) {
			t.Fatalf("run order = %v, want api1 first then agent read on pg", *order)
		}
	})

	t.Run("--host and --local set up one box", func(t *testing.T) {
		dir := writeClusterManifest(t, clusterOverlay)
		other := freshServerAt(t, "ops@other", "172.31.250.10")
		order := withMultiSetupRunners(t, map[string]*setupServer{"ops@other": other})
		code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@other", "--listen", "172.31.250.10:7710", "--manifest-dir", dir)
		if code != 0 || errout != "" || !slices.Equal(*order, []string{"ops@other"}) {
			t.Fatalf("--host: exit %d, order %v, stderr %q\n%s", code, *order, errout, out)
		}
		localSrv := freshServerAt(t, "this server", "172.31.250.10")
		order = withMultiSetupRunners(t, map[string]*setupServer{"local": localSrv})
		code, out, errout = runSetupCmd("-e", "p5", "--local", "--listen", "172.31.250.10:7710", "--manifest-dir", dir)
		if code != 0 || errout != "" || !slices.Equal(*order, []string{"local"}) {
			t.Fatalf("--local: exit %d, order %v, stderr %q\n%s", code, *order, errout, out)
		}
	})
}

func TestAgentServerGetsItsLabel(t *testing.T) {
	const overlay = `servers:
  api1:
    ssh: ops@api1
    address: 172.31.250.11
  pg:
    ssh: ops@pg
    address: 172.31.250.10
    agent: true
    labels:
      tier: db
`
	dir := writeClusterManifest(t, overlay)
	docker := newFakeLabelDocker(t, "nodepg0000000000000000001", nil)
	pg := freshServerAt(t, "ops@pg", "172.31.250.10")
	pg.labelAnswer = runRealNodeLabel(t, docker)
	withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg})

	code, out, errout := runSetupCmd("-e", "p5", "--server", "pg", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report struct {
		Server string             `json:"server"`
		Steps  []setup.StepResult `json:"steps"`
		OK     bool               `json:"ok"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	if !report.OK || report.Server != "pg" {
		t.Fatalf("report = %+v", report)
	}
	swarmIdx, labelIdx := -1, -1
	var labelStep setup.StepResult
	for i, st := range report.Steps {
		if st.Step == "swarm" {
			swarmIdx = i
		}
		if st.Step == "label" {
			labelIdx = i
			labelStep = st
		}
	}
	if labelIdx < 0 || swarmIdx < 0 || labelIdx <= swarmIdx {
		t.Fatalf("label step missing or not after swarm: steps=%+v", report.Steps)
	}
	if labelStep.Status != setup.StatusChanged || labelStep.Detail != "kedgr.server=pg tier=db" {
		t.Fatalf("label step = %+v, want changed with kedgr.server=pg tier=db", labelStep)
	}
	docker.mu.Lock()
	gotLabels, updates := maps.Clone(docker.labels), docker.updates
	docker.mu.Unlock()
	if updates != 1 || gotLabels["kedgr.server"] != "pg" || gotLabels["tier"] != "db" {
		t.Fatalf("docker updates=%d labels=%v", updates, gotLabels)
	}
	// Verify agent.json received server: pg.
	var cfgRaw []byte
	for i, sc := range pg.scripts {
		if strings.Contains(sc, "cat > /etc/kedgr/agent.json.new") {
			cfgRaw = pg.stdins[i]
		}
	}
	var cfg agent.File
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil || cfg.Server != "pg" {
		t.Fatalf("agent.json server = %q (err %v), want pg", cfg.Server, err)
	}

	// Second run on the already-labelled node reports label ok with no update.
	pg2 := installedServer(t, "ops@pg")
	pg2.labelAnswer = runRealNodeLabel(t, docker)
	withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg2})
	code, out, errout = runSetupCmd("-e", "p5", "--server", "pg", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("second run exit %d, stderr %q\n%s", code, errout, out)
	}
	report = struct {
		Server string             `json:"server"`
		Steps  []setup.StepResult `json:"steps"`
		OK     bool               `json:"ok"`
	}{}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode second report: %v\n%s", err, out)
	}
	for _, st := range report.Steps {
		if st.Step == "label" && st.Status != setup.StatusOK {
			t.Fatalf("second run label step = %+v, want ok", st)
		}
	}
	docker.mu.Lock()
	afterUpdates := docker.updates
	docker.mu.Unlock()
	if afterUpdates != 1 {
		t.Fatalf("second run updated node labels (%d updates), want 1", afterUpdates)
	}
}

// A server set up without a manifest server goes by its hostname, on the node's label too. Naming it in the manifest and
// running setup again gives the label and agent.json the manifest's name (#490).
func TestSetupNamesAServerThatWentByItsHostname(t *testing.T) {
	dir := writeClusterManifest(t, `servers:
  desktop-1:
    ssh: ops@desktop
    address: 172.31.250.10
`)
	docker := newFakeLabelDocker(t, "nodepg0000000000000000001", map[string]string{"kedgr.server": "Desktop-1"})
	srv := installedServer(t, "ops@desktop")
	srv.labelAnswer = runRealNodeLabel(t, docker)
	withMultiSetupRunners(t, map[string]*setupServer{"ops@desktop": srv})

	code, out, errout := runSetupCmd("-e", "p5", "--server", "desktop-1", "--manifest-dir", dir)
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	docker.mu.Lock()
	label := docker.labels["kedgr.server"]
	docker.mu.Unlock()
	var cfg agent.File
	for i, sc := range srv.scripts {
		if strings.Contains(sc, "cat > /etc/kedgr/agent.json.new") {
			if err := json.Unmarshal(srv.stdins[i], &cfg); err != nil {
				t.Fatal(err)
			}
		}
	}
	if label != "desktop-1" || cfg.Server != "desktop-1" {
		t.Fatalf("label %q and agent.json server %q, want desktop-1 for both\n%s", label, cfg.Server, out)
	}
}

func TestLabelRefusesCrossEnvironmentServerName(t *testing.T) {
	const overlay = `servers:
  api1:
    ssh: ops@api1
    address: 172.31.250.11
  pg:
    ssh: ops@pg
    address: 172.31.250.10
    agent: true
    labels:
      tier: db
`
	dir := writeClusterManifest(t, overlay)
	docker := newFakeLabelDocker(t, "nodepg0000000000000000001", map[string]string{"kedgr.server": "other"})
	pg := freshServerAt(t, "ops@pg", "172.31.250.10")
	pg.labelAnswer = runRealNodeLabel(t, docker)
	withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg})

	code, out, errout := runSetupCmd("-e", "p5", "--server", "pg", "--manifest-dir", dir)
	want := "server at 172.31.250.10 is named other in the cluster; use that name"
	if code != 1 || errout != "" || !strings.Contains(out, want) {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s\nwant %q", code, errout, out, want)
	}
	docker.mu.Lock()
	updates, current := docker.updates, docker.labels["kedgr.server"]
	docker.mu.Unlock()
	if updates != 0 || current != "other" {
		t.Fatalf("refused label still mutated Docker: updates=%d kedgr.server=%q", updates, current)
	}
	if pg.ran("cat > /etc/kedgr/agent.json.new") {
		t.Fatal("config step ran after label refusal")
	}
}

func TestSetupJSONLinesPerServer(t *testing.T) {
	t.Run("two servers produce two JSON lines with server", func(t *testing.T) {
		dir := writeClusterManifest(t, `servers:
  api1:
    ssh: ops@api1
    address: 172.31.250.11
  pg:
    ssh: ops@pg
    address: 172.31.250.10
    agent: true
`)
		pg := freshServerAt(t, "ops@pg", "172.31.250.10")
		api1 := freshServerAt(t, "ops@api1", "172.31.250.11")
		withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg, "ops@api1": api1})

		code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir, "--json")
		if code != 0 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("got %d JSON lines, want 2:\n%s", len(lines), out)
		}
		type lineReport struct {
			Server string             `json:"server"`
			Target string             `json:"target"`
			Steps  []setup.StepResult `json:"steps"`
			OK     bool               `json:"ok"`
		}
		var first, second lineReport
		if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
			t.Fatalf("line 1: %v\n%s", err, lines[0])
		}
		if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
			t.Fatalf("line 2: %v\n%s", err, lines[1])
		}
		if first.Server != "pg" || first.Target != "ops@pg" || !first.OK {
			t.Fatalf("line 1 = %+v", first)
		}
		if second.Server != "api1" || second.Target != "ops@api1" || !second.OK {
			t.Fatalf("line 2 = %+v", second)
		}
		var nodeSteps []string
		for _, st := range second.Steps {
			nodeSteps = append(nodeSteps, st.Step)
		}
		wantNode := []string{"connect", "check", "docker", "user", "binary", "cluster", "preflight", "placement", "swarm", "network", "label", "rotate", "trivy", "node", "verify"}
		if !slices.Equal(nodeSteps, wantNode) {
			t.Fatalf("non-agent steps = %v, want %v", nodeSteps, wantNode)
		}
	})

	t.Run("one server produces one JSON line with server", func(t *testing.T) {
		dir := writeClusterManifest(t, `servers:
  pg:
    ssh: ops@pg
    address: 172.31.250.10
`)
		pg := freshServerAt(t, "ops@pg", "172.31.250.10")
		withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg})

		code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir, "--json")
		if code != 0 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 1 {
			t.Fatalf("got %d JSON lines, want 1:\n%s", len(lines), out)
		}
		var got struct {
			Server string `json:"server"`
			OK     bool   `json:"ok"`
		}
		if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
			t.Fatalf("decode line: %v\n%s", err, lines[0])
		}
		if got.Server != "pg" || !got.OK {
			t.Fatalf("got = %+v", got)
		}
	})
}
