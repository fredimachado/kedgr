package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/build"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"

	"kedgr/internal/agent"
	"kedgr/internal/api"
	"kedgr/internal/node"
	"kedgr/internal/setup"
	"kedgr/internal/trivy"
)

func multiServerDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	base := "project: shop\nnetwork: p5net\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	overlay := "servers:\n  pg:\n    ssh: ops@pg\n    address: 172.31.250.10\n    agent: true\n  api1:\n    ssh: ops@api1\n    address: 172.31.250.11\n"
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSetupTrivyUsageBeforeResolution(t *testing.T) {
	singleDir := projectDir(t)
	clusterDir := multiServerDir(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"empty first binary before manifest", []string{"-e", "p5", "--manifest-dir", t.TempDir(), "--binary", "", "--binary", "valid"}, "--binary requires a non-empty path"},
		{"empty last binary before credentials", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--binary", "valid", "--binary", "", "--config", filepath.Join(t.TempDir(), "unreadable.json")}, "--binary requires a non-empty path"},
		{"hour without enable", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--trivy-hour", "2"}, "--trivy-hour requires --enable-trivy"},
		{"hour with disable", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--disable-trivy", "--trivy-hour", "2"}, "--trivy-hour requires --enable-trivy"},
		{"enable and disable", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--disable-trivy"}, "cannot combine --enable-trivy and --disable-trivy"},
		{"repeated hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "2", "--trivy-hour", "3"}, "--trivy-hour"},
		{"hour out of range", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "24"}, "trivy hour"},
		{"negative hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "-1"}, "trivy hour"},
		{"plus hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "+2"}, "trivy hour"},
		{"decimal fraction hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "2.0"}, "trivy hour"},
		{"cron expression", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "0 2 * * *"}, "trivy hour"},
		{"empty hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", ""}, "trivy hour"},
		{"enable with remove", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--remove", "--enable-trivy"}, "--enable-trivy cannot be used with --remove"},
		{"disable with remove", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--remove", "--disable-trivy"}, "--disable-trivy cannot be used with --remove"},
		{"hour with remove", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--remove", "--trivy-hour", "2"}, "--trivy-hour cannot be used with --remove"},
		{"enable with leave", []string{"-e", "p5", "--server", "api1", "--manifest-dir", clusterDir, "--leave", "--enable-trivy"}, "--enable-trivy cannot be used with --leave"},
		{"disable with leave", []string{"-e", "p5", "--server", "api1", "--manifest-dir", clusterDir, "--leave", "--disable-trivy"}, "--disable-trivy cannot be used with --leave"},
		{"enable with cluster-secret", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--cluster-secret", "HOOK", "--enable-trivy"}, "--enable-trivy cannot be used with --cluster-secret"},
		{"disable with cluster-secret", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--cluster-secret", "HOOK", "--disable-trivy"}, "--disable-trivy cannot be used with --cluster-secret"},
		{"cluster enable with --server node", []string{"-e", "p5", "--server", "api1", "--manifest-dir", clusterDir, "--enable-trivy"}, "cluster"},
		{"cluster enable with --server agent", []string{"-e", "p5", "--server", "pg", "--manifest-dir", clusterDir, "--enable-trivy"}, "cluster"},
		{"cluster disable with --host", []string{"-e", "p5", "--host", "ops@pg", "--manifest-dir", clusterDir, "--disable-trivy"}, "cluster"},
		{"cluster enable with --local", []string{"-e", "p5", "--local", "--manifest-dir", clusterDir, "--enable-trivy"}, "cluster"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := installedServer(t, "ops@s1")
			made := withSetupRunner(t, server)
			code, out, errout := runSetupCmd(tc.args...)
			if code != 2 || out != "" || made[0] != nil {
				t.Fatalf("exit %d, stdout %q, runner %v, stderr %q", code, out, made, errout)
			}
			if !strings.Contains(errout, "usage: kedgr setup") || !strings.Contains(errout, tc.want) {
				t.Fatalf("stderr = %q, want usage and %q", errout, tc.want)
			}
		})
	}
}

func TestSetupTrivyPreservesAndDisables(t *testing.T) {
	server := &clusterCLIServer{setupServer: installedServer(t, "ops@s1")}
	withClusterCLIServer(t, server)
	base := []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", projectDir(t), "--json"}
	run := func(extra ...string) (agent.File, map[string]any) {
		t.Helper()
		code, out, errout := runSetupCmd(append(slices.Clone(base), extra...)...)
		if code != 0 || errout != "" {
			t.Fatalf("setup %v: exit %d, stderr %q\nstdout:\n%s", extra, code, errout, out)
		}
		file, err := agent.ParseFile([]byte(server.config))
		if err != nil {
			t.Fatalf("parse agent.json: %v\n%s", err, server.config)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(server.config), &raw); err != nil {
			t.Fatal(err)
		}
		cluster, _ := raw["cluster"].(map[string]any)
		return file, cluster
	}

	// 1. First enable defaults to hour 2.
	f, rawCluster := run("--enable-trivy")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 2 {
		t.Fatalf("first enable: got %+v, want hour 2", f.Cluster.Trivy)
	}
	if _, ok := rawCluster["trivy"]; !ok {
		t.Fatalf("raw cluster missing trivy: %v", rawCluster)
	}

	// 2. No-flag rerun preserves hour 2.
	f, _ = run()
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 2 {
		t.Fatalf("no-flag rerun: got %+v, want hour 2", f.Cluster.Trivy)
	}

	// 3. Change hour to 0 (midnight).
	f, _ = run("--enable-trivy", "--trivy-hour", "0")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 0 {
		t.Fatalf("hour 0: got %+v, want hour 0", f.Cluster.Trivy)
	}

	// 4. --enable-trivy without hour preserves saved hour 0.
	f, _ = run("--enable-trivy")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 0 {
		t.Fatalf("enable without hour: got %+v, want preserved hour 0", f.Cluster.Trivy)
	}

	// 5. No-flag rerun preserves hour 0.
	f, _ = run()
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 0 {
		t.Fatalf("no-flag rerun at 0: got %+v, want hour 0", f.Cluster.Trivy)
	}

	// 6. Change hour to 23.
	f, _ = run("--enable-trivy", "--trivy-hour", "23")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 23 {
		t.Fatalf("hour 23: got %+v, want hour 23", f.Cluster.Trivy)
	}

	// 7. Disable removes trivy from agent.json.
	f, rawCluster = run("--disable-trivy")
	if f.Cluster.Trivy != nil {
		t.Fatalf("disable: got %+v, want nil", f.Cluster.Trivy)
	}
	if _, ok := rawCluster["trivy"]; ok {
		t.Fatalf("disable left trivy key in agent.json: %v", rawCluster)
	}

	// 8. No-flag rerun after disable stays disabled.
	f, _ = run()
	if f.Cluster.Trivy != nil {
		t.Fatalf("no-flag after disable: got %+v, want nil", f.Cluster.Trivy)
	}

	// 9. Re-enable without hour defaults to 2 again.
	f, _ = run("--enable-trivy")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 2 {
		t.Fatalf("re-enable: got %+v, want default hour 2", f.Cluster.Trivy)
	}
}

func replaceProbeLine(probe, key, value string) string {
	lines := strings.Split(probe, "\n")
	prefix := key + "="
	replaced := false
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			lines[i] = prefix + value
			replaced = true
		}
	}
	if !replaced {
		lines = append(lines, prefix+value)
	}
	return strings.Join(lines, "\n")
}

func decodeSetupReports(t *testing.T, out string) []setupReport {
	t.Helper()
	var reports []setupReport
	dec := json.NewDecoder(strings.NewReader(out))
	for dec.More() {
		var r setupReport
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("decode report: %v\n%s", err, out)
		}
		reports = append(reports, r)
	}
	return reports
}

func findTrivyReportStep(t *testing.T, r setupReport, name string) setup.StepResult {
	t.Helper()
	for _, st := range r.Steps {
		if st.Step == name {
			return st
		}
	}
	t.Fatalf("report for %s missing step %q: %+v", r.Server, name, r.Steps)
	return setup.StepResult{}
}

type trivyMgrHost struct {
	*nodeFakeHost
	stagedAgentCfg string
}

func (h *trivyMgrHost) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	var in []byte
	if stdin != nil {
		var err error
		in, err = io.ReadAll(stdin)
		if err != nil {
			return setup.Result{}, err
		}
	}
	switch {
	case strings.Contains(script, " agent node-label") && !strings.Contains(string(in), `"node_id"`):
		return defaultLabelAnswer(in, false), nil
	case strings.Contains(script, "cat > /etc/kedgr/agent.json.new"):
		h.stagedAgentCfg = string(in)
	case strings.Contains(script, "mv -f /etc/kedgr/agent.json.new /etc/kedgr/agent.json"):
		if h.stagedAgentCfg != "" {
			h.base.config = h.stagedAgentCfg
		}
	}
	return h.nodeFakeHost.Run(ctx, script, bytes.NewReader(in))
}

func withAgentTrivy(t *testing.T, raw string, hour trivy.Hour) string {
	t.Helper()
	f, err := agent.ParseFile([]byte(raw))
	if err != nil {
		t.Fatalf("parse fixture agent.json: %v", err)
	}
	f.Cluster.Trivy = &trivy.Config{Hour: hour}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func twoServerTrivyFixture(t *testing.T, agentTrivy *trivy.Config, nodeTrivy *trivy.Config) (string, *nodeFakeHost, *nodeFakeHost, map[string]*recordingRunner) {
	t.Helper()
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)

	pgBase := installedManagerBox(t, "ops@pg", "172.31.250.10")
	if agentTrivy != nil {
		pgBase.config = withAgentTrivy(t, pgBase.config, agentTrivy.Hour)
	}
	mgr := &nodeFakeHost{
		joinFakeHost:   &joinFakeHost{base: pgBase, isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		serverDigest:   testNodeDigest,
		registerDigest: testNodeNewDigest,
	}
	box := makeExistingNodeBox(t, fake, joinNodeID, "")
	ncfg := node.File{
		Listen:       "172.31.250.11:7711",
		DockerSocket: node.DefaultDockerSocket,
		TokenDigest:  testNodeDigest,
		Server:       "api1",
		Trivy:        nodeTrivy,
	}
	nb, err := json.Marshal(ncfg)
	if err != nil {
		t.Fatal(err)
	}
	box.nodeConfig = string(nb) + "\n"

	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": &trivyMgrHost{nodeFakeHost: mgr}, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(_ context.Context, _, _, _, _ string) ([]api.Server, error) {
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
	})
	return dir, mgr, box, rec
}

func TestSetupTrivyUsesEachServersClock(t *testing.T) {
	// Same UTC instant 2026-12-15T01:00:00Z (1797296400):
	// - Australia/Brisbane (+1000) is 11:00 on 2026-12-15 -> next 02:00 is 2026-12-16 02:00 +1000 AEST
	// - America/New_York (-0500) is 20:00 on 2026-12-14 -> next 02:00 is 2026-12-15 02:00 -0500 EST
	const instant = "1797296400"
	asset, err := trivy.PinnedAsset("amd64")
	if err != nil {
		t.Fatal(err)
	}
	configure := func(t *testing.T) string {
		t.Helper()
		dir, mgr, box, _ := twoServerTrivyFixture(t, nil, nil)
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "clock", instant+" +1000 AEST")
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "zone_name", "Australia/Brisbane")
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_sha", asset.BinarySHA256)
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_lib_stat", "0:0 755")
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_bin_stat", "0:0 755")
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_dir_stat", "kedgr:kedgr 700")
		box.base.probe = replaceProbeLine(box.base.probe, "clock", instant+" -0500 EST")
		box.base.probe = replaceProbeLine(box.base.probe, "zone_name", "America/New_York")
		box.base.probe = replaceProbeLine(box.base.probe, "trivy_sha", asset.BinarySHA256)
		box.base.probe = replaceProbeLine(box.base.probe, "trivy_lib_stat", "0:0 755")
		box.base.probe = replaceProbeLine(box.base.probe, "trivy_bin_stat", "0:0 755")
		box.base.probe = replaceProbeLine(box.base.probe, "node_trivy_dir_stat", "kedgr:kedgr 700")
		return dir
	}

	// Text output
	dir := configure(t)
	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--enable-trivy", "--trivy-hour", "2")
	if code != 0 || errout != "" {
		t.Fatalf("text exit %d stderr %q\n%s", code, errout, out)
	}
	for _, want := range []string{"Australia/Brisbane (+1000)", "2026-12-16 02:00 +1000 AEST", "America/New_York (-0500)", "2026-12-15 02:00 -0500 EST"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}

	// JSON output
	dir = configure(t)
	code, out, errout = runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--enable-trivy", "--trivy-hour", "2", "--json")
	if code != 0 || errout != "" {
		t.Fatalf("json exit %d stderr %q\n%s", code, errout, out)
	}
	reports := decodeSetupReports(t, out)
	if len(reports) != 2 {
		t.Fatalf("got %d reports, want 2", len(reports))
	}
	pgTrivy := findTrivyReportStep(t, reports[0], "trivy")
	api1Trivy := findTrivyReportStep(t, reports[1], "trivy")
	if !strings.Contains(pgTrivy.Detail, "Australia/Brisbane (+1000)") || !strings.Contains(pgTrivy.Detail, "2026-12-16 02:00 +1000 AEST") {
		t.Errorf("pg json trivy detail = %q", pgTrivy.Detail)
	}
	if !strings.Contains(api1Trivy.Detail, "America/New_York (-0500)") || !strings.Contains(api1Trivy.Detail, "2026-12-15 02:00 -0500 EST") {
		t.Errorf("api1 json trivy detail = %q", api1Trivy.Detail)
	}

	// Dry-run output (including explicit UTC)
	dir, mgr, box, _ := twoServerTrivyFixture(t, nil, nil)
	mgr.base.probe = replaceProbeLine(mgr.base.probe, "clock", instant+" +0000 UTC")
	mgr.base.probe = replaceProbeLine(mgr.base.probe, "zone_name", "UTC")
	box.base.probe = replaceProbeLine(box.base.probe, "clock", instant+" +1000 AEST")
	box.base.probe = replaceProbeLine(box.base.probe, "zone_name", "Australia/Brisbane")
	code, out, errout = runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--enable-trivy", "--trivy-hour", "2", "--dry-run", "--json")
	if code != 0 || errout != "" {
		t.Fatalf("dry-run exit %d stderr %q\n%s", code, errout, out)
	}
	reports = decodeSetupReports(t, out)
	pgTrivy = findTrivyReportStep(t, reports[0], "trivy")
	api1Trivy = findTrivyReportStep(t, reports[1], "trivy")
	if pgTrivy.Status != setup.StatusWouldChange || !strings.Contains(pgTrivy.Detail, "UTC (+0000)") || !strings.Contains(pgTrivy.Detail, "2026-12-15 02:00 +0000 UTC") {
		t.Errorf("pg dry-run trivy = %+v", pgTrivy)
	}
	if api1Trivy.Status != setup.StatusWouldChange || !strings.Contains(api1Trivy.Detail, "Australia/Brisbane (+1000)") || !strings.Contains(api1Trivy.Detail, "2026-12-16 02:00 +1000 AEST") {
		t.Errorf("api1 dry-run trivy = %+v", api1Trivy)
	}

	// A copied /etc/localtime on the worker: its own rules decide the next run across the spring change, not the
	// offset date printed before it or the workstation's zone.
	dir, mgr, box, _ = twoServerTrivyFixture(t, nil, nil)
	springInstant := fmt.Sprint(time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC).Unix())
	mgr.base.probe = replaceProbeLine(mgr.base.probe, "clock", springInstant+" +0000 UTC")
	box.base.probe = replaceProbeLine(box.base.probe, "clock", springInstant+" -0500 EST")
	box.base.probe = replaceProbeLine(box.base.probe, "zone_name", "")
	box.base.probe = replaceProbeLine(box.base.probe, "zone_tzif", newYorkTZif(t))
	code, out, errout = runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--enable-trivy", "--trivy-hour", "2", "--dry-run", "--json")
	if code != 0 || errout != "" {
		t.Fatalf("copied zone exit %d stderr %q\n%s", code, errout, out)
	}
	reports = decodeSetupReports(t, out)
	if got, want := findTrivyReportStep(t, reports[1], "trivy").Detail, "daily at 02:00 localtime (-0400), next 2026-03-09 02:00 -0400 EDT"; !strings.Contains(got, want) {
		t.Errorf("api1 copied zone trivy detail = %q, want %q", got, want)
	}
	if got, want := findTrivyReportStep(t, reports[0], "trivy").Detail, "daily at 02:00 UTC (+0000), next 2026-03-09 02:00 +0000 UTC"; !strings.Contains(got, want) {
		t.Errorf("pg trivy detail = %q, want %q", got, want)
	}
}

func TestNewYorkTZifDoesNotRunGo(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if f := setup.ParseFacts("zone_tzif=" + newYorkTZif(t)); f.ZoneLocation == nil {
		t.Fatal("zone fixture supplied no valid rules without the go command")
	}
}

// newYorkTZif is the zone_tzif probe value for the Go distribution's America/New_York.
func newYorkTZif(t *testing.T) string {
	t.Helper()
	zr, err := zip.OpenReader(filepath.Join(build.Default.GOROOT, "lib", "time", "zoneinfo.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	data, err := fs.ReadFile(zr, "America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d %s", len(data), base64.StdEncoding.EncodeToString(data))
}

func TestNewNodeInheritsEnabledScanner(t *testing.T) {
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)

	pgBase := installedManagerBox(t, "ops@pg", "172.31.250.10")
	pgBase.config = withAgentTrivy(t, pgBase.config, 5)
	pgBase.serverIDsResult = &setup.Result{Code: 2, Stderr: []byte("agent requires --config\n")}
	mgr := &nodeFakeHost{
		joinFakeHost:   &joinFakeHost{base: pgBase, isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		registerDigest: testNodeNewDigest,
	}
	box := &nodeFakeHost{
		joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
	}
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(_ context.Context, _, _, _, _ string) ([]api.Server, error) {
		box.mu.Lock()
		active := box.nodeActive
		box.mu.Unlock()
		state := "unreachable"
		if active {
			state = "current"
		}
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: state}}, nil
	})

	// Node-only setup with NO Trivy CLI flags must inherit the agent's saved hour 5.
	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\n%s", code, errout, out)
	}
	reports := decodeSetupReports(t, out)
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want 1", len(reports))
	}
	trivyRes := findTrivyReportStep(t, reports[0], "trivy")
	if trivyRes.Status != setup.StatusChanged || !strings.Contains(trivyRes.Detail, "05:00") || !strings.Contains(trivyRes.Detail, "/var/lib/kedgr-node/trivy") {
		t.Fatalf("trivy step = %+v", trivyRes)
	}
	if scriptIndex(rec["ops@api1"].scripts, "# install trivy") < 0 {
		t.Fatal("new node did not install Trivy binary")
	}
	box.mu.Lock()
	rawCfg := box.nodeConfig
	box.mu.Unlock()
	cfg, err := node.ParseFile([]byte(rawCfg))
	if err != nil {
		t.Fatalf("parse node.json: %v (%q)", err, rawCfg)
	}
	if cfg.Server != "api1" || cfg.Trivy == nil || cfg.Trivy.Hour != 5 {
		t.Fatalf("node.json = %+v, want server=api1 trivy.hour=5", cfg)
	}
	if scriptIndex(rec["ops@pg"].scripts, " agent server-ids") >= 0 {
		t.Error("node-only inheritance required registration inventory")
	}

}

func TestNodeSettingsOnlyChangeRestartsWithoutRegistration(t *testing.T) {
	asset, err := trivy.PinnedAsset("amd64")
	if err != nil {
		t.Fatal(err)
	}
	// Agent already has trivy hour 3; node is active & registered with custom socket/compose, trivy off.
	dir, mgr, box, rec := twoServerTrivyFixture(t, &trivy.Config{Hour: 3}, nil)
	box.nodeConfig = fmt.Sprintf(`{"listen":"172.31.250.11:7711","docker_socket":"/run/custom-docker.sock","token_digest":%q,"compose_command":["podman","compose"],"server":"api1"}`+"\n", testNodeDigest)
	box.base.probe = replaceProbeLine(box.base.probe, "trivy_sha", asset.BinarySHA256)
	box.base.probe = replaceProbeLine(box.base.probe, "trivy_lib_stat", "0:0 755")
	box.base.probe = replaceProbeLine(box.base.probe, "trivy_bin_stat", "0:0 755")
	box.base.probe = replaceProbeLine(box.base.probe, "node_trivy_dir_stat", "kedgr:kedgr 700")

	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("settings change exit %d, stderr %q\n%s", code, errout, out)
	}
	reports := decodeSetupReports(t, out)
	nodeRes := findTrivyReportStep(t, reports[0], "node")
	if nodeRes.Status != setup.StatusChanged || nodeRes.Detail != "restarted kedgr-node" {
		t.Fatalf("node step = %+v, want changed / restarted kedgr-node", nodeRes)
	}
	mgr.mu.Lock()
	regs := mgr.registerCount
	mgr.mu.Unlock()
	if regs != 0 {
		t.Fatalf("settings-only change rotated token: registerCount=%d, want 0", regs)
	}
	box.mu.Lock()
	rawCfg := box.nodeConfig
	restarted := box.restartedNode
	box.restartedNode = false
	box.mu.Unlock()
	if !restarted {
		t.Fatal("settings-only change did not restart kedgr-node")
	}
	cfg, err := node.ParseFile([]byte(rawCfg))
	if err != nil {
		t.Fatalf("parse node.json: %v (%q)", err, rawCfg)
	}
	if cfg.TokenDigest != testNodeDigest || cfg.DockerSocket != "/run/custom-docker.sock" || !slices.Equal(cfg.ComposeCommand, []string{"podman", "compose"}) || cfg.Server != "api1" || cfg.Trivy == nil || cfg.Trivy.Hour != 3 {
		t.Fatalf("updated node.json = %+v", cfg)
	}

	// Unchanged rerun must hit the fast path without writing node.json, restarting, or registering.
	beforeScripts := len(rec["ops@api1"].scripts)
	code, out, errout = runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("steady rerun exit %d, stderr %q\n%s", code, errout, out)
	}
	reports = decodeSetupReports(t, out)
	nodeRes = findTrivyReportStep(t, reports[0], "node")
	if nodeRes.Status != setup.StatusOK || nodeRes.Detail != "kedgr-node is current" {
		t.Fatalf("steady rerun node step = %+v, want ok / kedgr-node is current", nodeRes)
	}
	box.mu.Lock()
	restarted = box.restartedNode
	box.mu.Unlock()
	if restarted || scriptIndex(rec["ops@api1"].scripts[beforeScripts:], "chmod 0640") >= 0 {
		t.Fatal("steady rerun modified or restarted kedgr-node")
	}

	// Disabling on the agent and reconciling the node clears trivy and restarts without token rotation.
	f, err := agent.ParseFile([]byte(mgr.base.config))
	if err != nil {
		t.Fatal(err)
	}
	f.Cluster.Trivy = nil
	clearedAgent, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	mgr.base.config = string(clearedAgent) + "\n"
	code, out, errout = runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("disable settings change exit %d, stderr %q\n%s", code, errout, out)
	}
	reports = decodeSetupReports(t, out)
	nodeRes = findTrivyReportStep(t, reports[0], "node")
	if nodeRes.Status != setup.StatusChanged || nodeRes.Detail != "restarted kedgr-node" {
		t.Fatalf("disable node step = %+v, want changed / restarted kedgr-node", nodeRes)
	}
	mgr.mu.Lock()
	regs = mgr.registerCount
	mgr.mu.Unlock()
	if regs != 0 {
		t.Fatalf("disable settings change rotated token: registerCount=%d", regs)
	}
	box.mu.Lock()
	rawCfg = box.nodeConfig
	box.mu.Unlock()
	cfg, err = node.ParseFile([]byte(rawCfg))
	if err != nil {
		t.Fatalf("parse disabled node.json: %v (%q)", err, rawCfg)
	}
	if cfg.TokenDigest != testNodeDigest || cfg.Trivy != nil || cfg.Server != "api1" || cfg.DockerSocket != "/run/custom-docker.sock" {
		t.Fatalf("disabled node.json = %+v", cfg)
	}
}

func TestSetupTrivyDryRunCarriesDesiredAgentSetting(t *testing.T) {
	t.Run("enable_carries_desired_hour", func(t *testing.T) {
		dir, mgr, box, rec := twoServerTrivyFixture(t, nil, nil)
		origAgentCfg := mgr.base.config
		origNodeCfg := box.nodeConfig

		code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--enable-trivy", "--trivy-hour", "4", "--dry-run", "--json")
		if code != 0 || errout != "" {
			t.Fatalf("dry-run enable exit %d, stderr %q\n%s", code, errout, out)
		}
		reports := decodeSetupReports(t, out)
		if len(reports) != 2 {
			t.Fatalf("got %d reports, want 2", len(reports))
		}
		pgTrivy := findTrivyReportStep(t, reports[0], "trivy")
		api1Trivy := findTrivyReportStep(t, reports[1], "trivy")
		api1Node := findTrivyReportStep(t, reports[1], "node")
		if pgTrivy.Status != setup.StatusWouldChange || !strings.Contains(pgTrivy.Detail, "04:00") {
			t.Errorf("pg trivy = %+v", pgTrivy)
		}
		if api1Trivy.Status != setup.StatusWouldChange || !strings.Contains(api1Trivy.Detail, "04:00") {
			t.Errorf("api1 trivy did not inherit dry-run agent hour 4: %+v", api1Trivy)
		}
		if api1Node.Status != setup.StatusWouldChange {
			t.Errorf("api1 node should preview config update: %+v", api1Node)
		}
		if mgr.base.config != origAgentCfg || box.nodeConfig != origNodeCfg {
			t.Fatal("dry run modified agent or node configuration")
		}
		for host, r := range rec {
			if scriptIndex(r.scripts, "# install trivy") >= 0 || scriptIndex(r.scripts, "chmod 0640") >= 0 {
				t.Errorf("dry run executed mutating script on %s", host)
			}
		}
	})

	t.Run("disable_carries_disabled_over_live_enabled", func(t *testing.T) {
		asset, err := trivy.PinnedAsset("amd64")
		if err != nil {
			t.Fatal(err)
		}
		dir, mgr, box, rec := twoServerTrivyFixture(t, &trivy.Config{Hour: 4}, &trivy.Config{Hour: 4})
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_sha", asset.BinarySHA256)
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_lib_stat", "0:0 755")
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_bin_stat", "0:0 755")
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "trivy_dir_stat", "kedgr:kedgr 700")
		box.base.probe = replaceProbeLine(box.base.probe, "trivy_sha", asset.BinarySHA256)
		box.base.probe = replaceProbeLine(box.base.probe, "trivy_lib_stat", "0:0 755")
		box.base.probe = replaceProbeLine(box.base.probe, "trivy_bin_stat", "0:0 755")
		box.base.probe = replaceProbeLine(box.base.probe, "node_trivy_dir_stat", "kedgr:kedgr 700")
		origAgentCfg := mgr.base.config
		origNodeCfg := box.nodeConfig

		code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--disable-trivy", "--dry-run", "--json")
		if code != 0 || errout != "" {
			t.Fatalf("dry-run disable exit %d, stderr %q\n%s", code, errout, out)
		}
		reports := decodeSetupReports(t, out)
		if len(reports) != 2 {
			t.Fatalf("got %d reports, want 2", len(reports))
		}
		pgTrivy := findTrivyReportStep(t, reports[0], "trivy")
		api1Trivy := findTrivyReportStep(t, reports[1], "trivy")
		api1Node := findTrivyReportStep(t, reports[1], "node")
		if pgTrivy.Status != setup.StatusOK || pgTrivy.Detail != "scans are off" {
			t.Errorf("pg trivy = %+v", pgTrivy)
		}
		if api1Trivy.Status != setup.StatusOK || api1Trivy.Detail != "scans are off" {
			t.Errorf("api1 trivy did not inherit dry-run disable: %+v", api1Trivy)
		}
		if api1Node.Status != setup.StatusWouldChange {
			t.Errorf("api1 node should preview disabling trivy in node.json: %+v", api1Node)
		}
		if mgr.base.config != origAgentCfg || box.nodeConfig != origNodeCfg {
			t.Fatal("dry run modified agent or node configuration")
		}
		for host, r := range rec {
			if scriptIndex(r.scripts, "chmod 0640") >= 0 || scriptIndex(r.scripts, "systemctl restart") >= 0 {
				t.Errorf("dry run executed mutating script on %s", host)
			}
		}
	})
}
