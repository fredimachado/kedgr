package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"kedgr/deploy/systemd"
	"kedgr/internal/api"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"kedgr/internal/setup"
	"kedgr/internal/trivy"
)

const (
	testNodeDigest    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testNodeNewDigest = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	testNodeAdminTok  = "bty.shop.p5.secret-admin-token-for-node-verify"
)

func nodeUnitSHA() string {
	unit := bytes.ReplaceAll(systemd.NodeUnit, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(unit)
	return hex.EncodeToString(sum[:])
}

// nodeFakeHost wraps joinFakeHost with realistic kedgr-node state on the joining box and
// server-digest / server-register / node-protocol handling on the agent's server.
type nodeFakeHost struct {
	*joinFakeHost
	mu sync.Mutex

	// Agent-side state
	agentProtocol  int    // answer of kedgr agent node-protocol; 0 means nodeproto.Protocol
	serverDigest   string // empty -> "none", else 64 hex
	registerDigest string // digest server-register returns and stores
	registerCount  int
	unregisterCnt  int

	// Node-side state
	nodeConfig       string // contents of /etc/kedgr/node.json
	nodeConfigExists bool
	nodeReadResult   *setup.Result
	nodeConfigWrites int
	restartConfigs   []string
	restartOldBinary []bool
	failRestore      bool
	nodeConfigStat   string // e.g. "root:kedgr 640"
	nodeUnitSHA      string
	nodeUnitBody     string
	nodeActive       bool
	nodeEnabled      bool
	hasPrevBinary    bool
	restoredPrev     bool
	stoppedNode      bool
	startedNode      bool
	restartedNode    bool
	nodeStale        bool // a file kedgr-node runs from changed after it started
	dropRestart      bool // the connection drops at the next restart
	failRollbackErr  error
	failRollbackCode int
	failStopErr      error
	failStopCode     int
	recoveryCtxErr   error
	recoveryDeadline bool
}

func (h *nodeFakeHost) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	var in []byte
	if stdin != nil {
		var err error
		in, err = io.ReadAll(stdin)
		if err != nil {
			return setup.Result{}, err
		}
	}
	h.mu.Lock()
	switch {
	case strings.Contains(script, " agent server-ids"):
		if h.base.serverIDsResult != nil || h.base.serverIDsErr != nil {
			h.mu.Unlock()
			return h.base.Run(ctx, script, bytes.NewReader(in))
		}
		ids := []string{}
		if h.isManager && h.serverDigest != "" {
			ids = append(ids, h.fake.joinNodeID)
		}
		payload, err := json.Marshal(ids)
		h.mu.Unlock()
		return setup.Result{Stdout: append(payload, '\n')}, err

	case script == "systemctl is-active --quiet kedgr-node":
		code := 3
		if h.nodeActive {
			code = 0
		}
		h.mu.Unlock()
		return setup.Result{Code: code}, nil
	case strings.Contains(script, " agent reach ") && strings.Contains(script, ":7711"):
		h.mu.Unlock()
		return setup.Result{Code: 2}, nil
	case strings.Contains(script, " agent node-protocol"):
		p := h.agentProtocol
		if p == 0 {
			p = nodeproto.Protocol
		}
		h.mu.Unlock()
		return setup.Result{Stdout: []byte(fmt.Sprintf("%d\n", p))}, nil

	case strings.Contains(script, " agent server-digest "):
		d := h.serverDigest
		h.mu.Unlock()
		if d == "" {
			return setup.Result{Stdout: []byte("none\n")}, nil
		}
		return setup.Result{Stdout: []byte("sha256:" + d + "\n")}, nil

	case strings.Contains(script, " agent server-register "):
		h.registerCount++
		d := h.registerDigest
		if d == "" {
			d = testNodeNewDigest
		}
		h.serverDigest = d
		h.mu.Unlock()
		return setup.Result{Stdout: []byte("sha256:" + d + "\n")}, nil

	case strings.Contains(script, " agent server-unregister "):
		h.unregisterCnt++
		h.serverDigest = ""
		h.mu.Unlock()
		return setup.Result{}, nil

	case strings.HasPrefix(script, "# probe kedgr-node"):
		var b strings.Builder
		b.WriteString("node_unit_sha=" + h.nodeUnitSHA + "\n")
		if h.nodeActive {
			b.WriteString("node_active=active\n")
		} else {
			b.WriteString("node_active=inactive\n")
		}
		if h.nodeEnabled {
			b.WriteString("node_enabled=enabled\n")
		} else {
			b.WriteString("node_enabled=disabled\n")
		}
		if h.nodeStale {
			b.WriteString("node_stale=yes\n")
		}
		if h.nodeConfigExists || h.nodeConfig != "" {
			b.WriteString("node_config=yes\n")
			b.WriteString("node_config_stat=" + h.nodeConfigStat + "\n")
		} else {
			b.WriteString("node_config=\n")
			b.WriteString("node_config_stat=\n")
		}
		h.mu.Unlock()
		return setup.Result{Stdout: []byte(b.String())}, nil

	case script == "cat /etc/kedgr/node.json":
		cfg := h.nodeConfig
		exists, reply := h.nodeConfigExists || cfg != "", h.nodeReadResult
		h.mu.Unlock()
		if reply != nil {
			return *reply, nil
		}
		if !exists {
			return setup.Result{Code: 1, Stderr: []byte("No such file\n")}, nil
		}
		return setup.Result{Stdout: []byte(cfg)}, nil

	case strings.Contains(script, "mv -f /usr/local/bin/kedgr.new /usr/local/bin/kedgr"):
		prev := "no"
		if !strings.Contains(h.base.probe, "bin_sha=\n") {
			h.hasPrevBinary = true
			prev = "yes"
		}
		h.nodeStale = true
		h.mu.Unlock()
		return setup.Result{Stdout: []byte("prev_bin=" + prev + "\n")}, nil

	case strings.Contains(script, "mv -f /usr/local/bin/kedgr.prev /usr/local/bin/kedgr"):
		h.recoveryCtxErr = ctx.Err()
		_, h.recoveryDeadline = ctx.Deadline()
		failErr, failCode := h.failRollbackErr, h.failRollbackCode
		restoreAt := strings.Index(script, "mv -f \"$tmp\" /etc/kedgr/node.json")
		if h.failRestore && restoreAt >= 0 {
			failCode = 1
		}
		if failErr == nil && failCode == 0 && ctx.Err() == nil {
			if restoreAt >= 0 && restoreAt < strings.Index(script, "systemctl restart kedgr-node") {
				h.nodeConfig = string(in)
			}
			h.restoredPrev = true
			if strings.Contains(script, "systemctl restart kedgr-node") {
				h.restartConfigs = append(h.restartConfigs, h.nodeConfig)
				h.restartOldBinary = append(h.restartOldBinary, true)
				h.restartedNode = true
				h.nodeActive = true
				h.nodeStale = false
			}
		}
		h.mu.Unlock()
		if ctx.Err() != nil {
			return setup.Result{}, ctx.Err()
		}
		if failErr != nil {
			return setup.Result{}, failErr
		}
		if failCode != 0 {
			return setup.Result{Code: failCode, Stderr: []byte("rollback failed\n")}, nil
		}
		return setup.Result{}, nil

	case strings.Contains(script, "/etc/kedgr/node.json") && strings.Contains(script, "chmod 0640"):
		h.nodeConfig = string(in)
		h.nodeConfigExists = true
		h.nodeConfigWrites++
		h.nodeConfigStat = "root:kedgr 640"
		h.nodeStale = true
		h.mu.Unlock()
		return setup.Result{}, nil

	case strings.Contains(script, "/etc/systemd/system/kedgr-node.service") && strings.Contains(script, "systemctl daemon-reload"):
		h.nodeUnitBody = string(in)
		sum := sha256.Sum256(in)
		h.nodeUnitSHA = hex.EncodeToString(sum[:])
		h.nodeStale = true
		h.mu.Unlock()
		return setup.Result{}, nil

	case strings.Contains(script, "systemctl enable kedgr-node"):
		h.nodeEnabled = true
		h.mu.Unlock()
		return setup.Result{}, nil

	case strings.Contains(script, "systemctl start kedgr-node"):
		h.startedNode = true
		h.nodeActive = true
		h.nodeStale = false
		h.mu.Unlock()
		return setup.Result{}, nil

	case strings.Contains(script, "systemctl restart kedgr-node"):
		if h.dropRestart {
			h.dropRestart = false
			h.mu.Unlock()
			return setup.Result{}, errors.New("ssh disconnected")
		}
		h.nodeStale = false
		h.restartConfigs = append(h.restartConfigs, h.nodeConfig)
		h.restartOldBinary = append(h.restartOldBinary, false)
		h.restartedNode = true
		h.nodeActive = true
		h.mu.Unlock()
		return setup.Result{}, nil

	case strings.Contains(script, "systemctl stop kedgr-node"):
		h.recoveryCtxErr = ctx.Err()
		_, h.recoveryDeadline = ctx.Deadline()
		failErr, failCode := h.failStopErr, h.failStopCode
		if failErr == nil && failCode == 0 && ctx.Err() == nil {
			h.stoppedNode = true
			h.nodeActive = false
		}
		h.mu.Unlock()
		if ctx.Err() != nil {
			return setup.Result{}, ctx.Err()
		}
		if failErr != nil {
			return setup.Result{}, failErr
		}
		if failCode != 0 {
			return setup.Result{Code: failCode, Stderr: []byte("stop failed\n")}, nil
		}
		return setup.Result{}, nil
	}
	h.mu.Unlock()
	return h.joinFakeHost.Run(ctx, script, bytes.NewReader(in))
}

func withSetupServers(t *testing.T, fn setup.ServersFunc) {
	t.Helper()
	saved := setupServers
	setupServers = fn
	t.Cleanup(func() { setupServers = saved })
}

func runSetupCtx(ctx context.Context, args ...string) (int, string, string) {
	var out, errout bytes.Buffer
	code := runSetupWithContext(ctx, args, &out, &errout)
	return code, out.String(), errout.String()
}

func scriptIndex(scripts []string, marker string) int {
	for i, sc := range scripts {
		if strings.Contains(sc, marker) {
			return i
		}
	}
	return -1
}

const twoServerNodeOverlay = `servers:
  pg:
    ssh: ops@pg
    address: 172.31.250.10
    agent: true
  api1:
    ssh: ops@api1
    address: 172.31.250.11
    labels:
      tier: api
`

func TestNodeStepFirstInstall(t *testing.T) {
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)
	mgr := &nodeFakeHost{
		joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		registerDigest: testNodeNewDigest,
	}
	box := &nodeFakeHost{
		joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
	}
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(_ context.Context, _, _, _, token string) ([]api.Server, error) {
		if token != testNodeAdminTok {
			return nil, fmt.Errorf("unexpected token %q", token)
		}
		box.mu.Lock()
		active := box.nodeActive
		box.mu.Unlock()
		state := "unreachable"
		if active {
			state = "current"
		}
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: state}}, nil
	})

	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	wantSteps := []string{"connect", "check", "docker", "user", "binary", "cluster", "preflight", "placement", "swarm", "network", "label", "rotate", "trivy", "node", "verify"}
	var gotSteps []string
	byName := map[string]setup.StepResult{}
	for _, st := range report.Steps {
		gotSteps = append(gotSteps, st.Step)
		byName[st.Step] = st
	}
	if !slices.Equal(gotSteps, wantSteps) {
		t.Fatalf("steps = %v, want %v", gotSteps, wantSteps)
	}
	if byName["node"].Status != setup.StatusChanged || byName["node"].Detail != "registered and started kedgr-node" {
		t.Errorf("node step = %+v", byName["node"])
	}
	if byName["verify"].Status != setup.StatusOK || byName["verify"].Detail != "the agent sees api1: ready, active, node current" {
		t.Errorf("verify step = %+v", byName["verify"])
	}
	if strings.Contains(out, testNodeNewDigest) {
		t.Errorf("node token digest leaked into CLI output")
	}

	scripts := rec["ops@api1"].scripts
	actIdx := scriptIndex(scripts, "mv -f /usr/local/bin/kedgr.new /usr/local/bin/kedgr")
	startIdx := scriptIndex(scripts, nodeStartCommand)
	enableIdx := scriptIndex(scripts, "systemctl enable kedgr-node")
	if actIdx < 0 || startIdx < 0 || enableIdx < 0 {
		t.Fatalf("missing required scripts: act=%d enable=%d start=%d", actIdx, enableIdx, startIdx)
	}
	if actIdx > startIdx {
		t.Fatalf("started kedgr-node (%d) before activating binary (%d)", startIdx, actIdx)
	}
	if enableIdx > startIdx {
		t.Fatalf("started kedgr-node (%d) before enabling unit (%d)", startIdx, enableIdx)
	}

	mgr.mu.Lock()
	regs := mgr.registerCount
	mgr.mu.Unlock()
	if regs != 1 {
		t.Errorf("server-register count = %d, want 1", regs)
	}

	box.mu.Lock()
	cfgRaw, unitRaw := box.nodeConfig, box.nodeUnitBody
	box.mu.Unlock()
	var cfg node.File
	if err := json.Unmarshal([]byte(cfgRaw), &cfg); err != nil {
		t.Fatalf("node.json unmarshal: %v (%q)", err, cfgRaw)
	}
	if cfg.Listen != "172.31.250.11:7711" || cfg.TokenDigest != testNodeNewDigest {
		t.Errorf("node.json = %+v", cfg)
	}
	for _, wantLine := range []string{
		"User=kedgr",
		"StateDirectory=kedgr-node",
		"ExecStart=/usr/local/bin/kedgr node --config /etc/kedgr/node.json",
		"Restart=always",
		"RestartSec=2",
	} {
		if !strings.Contains(unitRaw, wantLine) {
			t.Errorf("kedgr-node.service missing %q:\n%s", wantLine, unitRaw)
		}
	}
}

// nodeUnitUploadLengthEq is the expected-byte count after wc -c in the kedgr-node unit install script.
var nodeUnitUploadLengthEq = regexp.MustCompile(`\$\(wc -c <[^)]+\)" -eq (\d+)`)

func TestNodeInstallUploadLengthsMatchStdin(t *testing.T) {
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)
	mgr := &nodeFakeHost{
		joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		registerDigest: testNodeNewDigest,
	}
	box := &nodeFakeHost{
		joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
	}
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(_ context.Context, _, _, _, token string) ([]api.Server, error) {
		if token != testNodeAdminTok {
			return nil, fmt.Errorf("unexpected token %q", token)
		}
		box.mu.Lock()
		active := box.nodeActive
		box.mu.Unlock()
		state := "unreachable"
		if active {
			state = "current"
		}
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: state}}, nil
	})

	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}

	found := false
	api1 := rec["ops@api1"]
	for i, sc := range api1.scripts {
		if !strings.Contains(sc, "mktemp /etc/systemd/system/kedgr-node.service.XXXXXX") || len(api1.stdins[i]) == 0 {
			continue
		}
		found = true
		m := nodeUnitUploadLengthEq.FindStringSubmatch(sc)
		if m == nil {
			t.Fatalf("node unit script has no length check:\n%s", sc)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n != len(api1.stdins[i]) {
			t.Fatalf("node unit length check -eq %s, stdin has %d bytes", m[1], len(api1.stdins[i]))
		}
	}
	if !found {
		t.Fatal("no kedgr-node.service upload with stdin was sent")
	}
}

func makeExistingNodeBox(t *testing.T, fake *joinClusterFake, nodeID, binSHA string) *nodeFakeHost {
	t.Helper()
	base := installedManagerBox(t, "ops@api1", "172.31.250.11")
	base.probe = strings.ReplaceAll(base.probe, "swarm=active true", "swarm=active false")
	if binSHA != "" {
		lines := strings.Split(base.probe, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "bin_sha=") {
				lines[i] = "bin_sha=" + binSHA
			}
		}
		base.probe = strings.Join(lines, "\n")
	}
	fake.mu.Lock()
	fake.managerNodes[nodeID] = map[string]string{"kedgr.server": "api1", "tier": "api"}
	fake.nodeVersions[nodeID] = 3
	fake.mu.Unlock()
	return &nodeFakeHost{
		joinFakeHost:   &joinFakeHost{base: base, isManager: false, fake: fake, nodeID: nodeID},
		nodeConfig:     fmt.Sprintf(`{"listen":"172.31.250.11:7711","docker_socket":"/var/run/docker.sock","token_digest":%q,"server":"api1"}`+"\n", testNodeDigest),
		nodeConfigStat: "root:kedgr 640",
		nodeUnitSHA:    nodeUnitSHA(),
		nodeActive:     true,
		nodeEnabled:    true,
	}
}

func TestNodeStepUpgradeKeepsTheDigest(t *testing.T) {
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)
	mgr := &nodeFakeHost{
		joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		serverDigest: testNodeDigest,
	}
	box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
	})

	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	var nodeStepRes setup.StepResult
	for _, st := range report.Steps {
		if st.Step == "node" {
			nodeStepRes = st
		}
	}
	if nodeStepRes.Status != setup.StatusChanged || nodeStepRes.Detail != "upgraded kedgr-node" {
		t.Fatalf("node step = %+v, want changed upgraded kedgr-node", nodeStepRes)
	}
	mgr.mu.Lock()
	regs := mgr.registerCount
	mgr.mu.Unlock()
	if regs != 0 {
		t.Fatalf("upgrade ran server-register %d times, want 0", regs)
	}
	scripts := rec["ops@api1"].scripts
	actIdx := scriptIndex(scripts, "mv -f /usr/local/bin/kedgr.new /usr/local/bin/kedgr")
	restartIdx := scriptIndex(scripts, "systemctl restart kedgr-node")
	if actIdx < 0 || restartIdx < 0 || actIdx > restartIdx {
		t.Fatalf("expected activation before restart: act=%d restart=%d", actIdx, restartIdx)
	}
	if scriptIndex(scripts, "chmod 0640") >= 0 {
		t.Errorf("upgrade rewrote unchanged node.json")
	}
}

func TestNodeStepRollsBackAFailedUpgrade(t *testing.T) {
	t.Run("failed upgrade restores previous binary and restarts", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		const joinNodeID = "nodeapi100000000000000001"
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest: testNodeDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
			previous := fmt.Sprintf("{\n  \"listen\": \"172.31.250.11:7711\", \"token_digest\": %q,\n  \"compose_command\": [\"podman\", \"compose\"]\n}\n", testNodeDigest)
			box.nodeConfig = previous
			mgr.base.config = withAgentTrivy(t, mgr.base.config, 5)
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)

			var polls int
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				polls++
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "the new kedgr node did not come up; the previous one was put back"
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v, want failed node %q", last, want)
			}
			if polls < 2 {
				t.Errorf("confirm polled only %d times, expected polling up to 60s", polls)
			}
			box.mu.Lock()
			restored := box.restoredPrev
			box.mu.Unlock()
			if !restored {
				t.Fatal("failed upgrade did not restore /usr/local/bin/kedgr.prev")
			}
			if len(box.restartConfigs) != 2 || box.restartConfigs[1] != previous || box.nodeConfig != previous || !slices.Equal(box.restartOldBinary, []bool{false, true}) {
				t.Fatalf("restart snapshots = %q, old binaries = %v; want candidate then exact prior config %q", box.restartConfigs, box.restartOldBinary, previous)
			}
			candidate, err := node.ParseFile([]byte(box.restartConfigs[0]))
			if err != nil || candidate.Server != "api1" || candidate.Trivy == nil || candidate.Trivy.Hour != trivy.Hour(5) {
				t.Fatalf("candidate configuration = %+v, %v", candidate, err)
			}
		})
	})

	for _, dryRun := range []bool{false, true} {
		for _, unreadable := range []bool{false, true} {
			t.Run(fmt.Sprintf("existing snapshot dry=%v unreadable=%v", dryRun, unreadable), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					dir, mgr, box, _ := twoServerTrivyFixture(t, nil, nil)
					box.base.probe = replaceProbeLine(box.base.probe, "bin_sha", strings.Repeat("a", 64))
					box.nodeConfigExists = true
					box.nodeConfig = ""
					want := "cannot upgrade kedgr-node without a complete, nonempty copy of the existing node.json"
					if unreadable {
						box.nodeConfig = "previous unreadable contents"
						box.nodeReadResult = &setup.Result{Code: 1, Stderr: []byte("read failed\n")}
					}
					previous := box.nodeConfig
					args := []string{"-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json"}
					if dryRun {
						args = append(args, "--dry-run")
					}
					code, out, errs := runSetupCtx(t.Context(), args...)
					reports := decodeSetupReports(t, out)
					last := reports[0].Steps[len(reports[0].Steps)-1]
					if code != 1 || errs != "" || last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != want {
						t.Errorf("exit=%d stderr=%q node=%+v; want refusal %q", code, errs, last, want)
					}
					if box.nodeConfig != previous || box.hasPrevBinary || box.nodeConfigWrites != 0 || box.restartedNode || box.startedNode || mgr.registerCount != 0 {
						t.Errorf("refusal changed node: config=%q activated=%v writes=%d restart=%v start=%v register=%d", box.nodeConfig, box.hasPrevBinary, box.nodeConfigWrites, box.restartedNode, box.startedNode, mgr.registerCount)
					}
				})
			})
		}
	}

	for _, previous := range []string{"", "complete but invalid JSON"} {
		t.Run("repair existing configuration "+previous, func(t *testing.T) {
			dir, mgr, box, _ := twoServerTrivyFixture(t, nil, nil)
			box.nodeConfigExists = true
			box.nodeConfig = previous
			if previous != "" {
				box.base.probe = replaceProbeLine(box.base.probe, "bin_sha", strings.Repeat("a", 64))
			}
			code, out, errs := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 0 || errs != "" || box.nodeConfigWrites != 1 || mgr.registerCount != 1 {
				t.Fatalf("complete repair exit=%d stderr=%q writes=%d registrations=%d\n%s", code, errs, box.nodeConfigWrites, mgr.registerCount, out)
			}
		})
	}

	t.Run("failed first install stops unit and keeps registration", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		const joinNodeID = "nodeapi100000000000000001"
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				registerDigest: testNodeNewDigest,
			}
			box := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
			}
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != "kedgr-node did not come up" {
				t.Fatalf("last step = %+v, want failed node 'kedgr-node did not come up'", last)
			}
			box.mu.Lock()
			stopped, restored := box.stoppedNode, box.restoredPrev
			box.mu.Unlock()
			if !stopped || restored {
				t.Errorf("first install failure: stopped=%v restored=%v, want true/false", stopped, restored)
			}
			mgr.mu.Lock()
			regs, unregs := mgr.registerCount, mgr.unregisterCnt
			mgr.mu.Unlock()
			if regs != 1 || unregs != 0 {
				t.Errorf("registration not kept for rerun: register=%d unregister=%d", regs, unregs)
			}
		})
	})

	t.Run("failed rollback on disconnect reports unconfirmed restore", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		const joinNodeID = "nodeapi100000000000000001"
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest: testNodeDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
			box.failRollbackErr = errors.New("ssh disconnected")
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "the new kedgr node did not come up; restoring and restarting the previous one could not be confirmed"
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v, want failed node %q", last, want)
			}
		})
	})

	t.Run("failed rollback exit status reports unconfirmed restore", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		const joinNodeID = "nodeapi100000000000000001"
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest: testNodeDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
			box.failRollbackCode = 1
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "the new kedgr node did not come up; restoring and restarting the previous one could not be confirmed"
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v, want failed node %q", last, want)
			}
		})
	})

	t.Run("rollback uses bounded recovery context when run context is canceled", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		const joinNodeID = "nodeapi100000000000000001"
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest: testNodeDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)

			runCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				box.mu.Lock()
				restarted := box.restartedNode
				box.mu.Unlock()
				if restarted {
					cancel()
				}
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
			})

			code, out, errout := runSetupCtx(runCtx, "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "the new kedgr node did not come up; the previous one was put back"
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v, want failed node %q", last, want)
			}
			box.mu.Lock()
			restored, ctxErr, hasDeadline := box.restoredPrev, box.recoveryCtxErr, box.recoveryDeadline
			box.mu.Unlock()
			if !restored || ctxErr != nil || !hasDeadline {
				t.Fatalf("recovery rollback: restored=%v ctxErr=%v hasDeadline=%v", restored, ctxErr, hasDeadline)
			}
		})
	})

	t.Run("failed first install stop failure reports unconfirmed stop", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		const joinNodeID = "nodeapi100000000000000001"
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				registerDigest: testNodeNewDigest,
			}
			box := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
				failStopCode: 1,
			}
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			want := "kedgr-node did not come up; stopping it could not be confirmed"
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != want {
				t.Fatalf("last step = %+v, want failed node %q", last, want)
			}
		})
	})

	t.Run("first install stop uses bounded recovery context when run context is canceled", func(t *testing.T) {
		t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		const joinNodeID = "nodeapi100000000000000001"
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				registerDigest: testNodeNewDigest,
			}
			box := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
			}
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)

			runCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				box.mu.Lock()
				started := box.startedNode
				box.mu.Unlock()
				if started {
					cancel()
				}
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
			})

			code, out, errout := runSetupCtx(runCtx, "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != "kedgr-node did not come up" {
				t.Fatalf("last step = %+v, want failed node 'kedgr-node did not come up'", last)
			}
			box.mu.Lock()
			stopped, ctxErr, hasDeadline := box.stoppedNode, box.recoveryCtxErr, box.recoveryDeadline
			box.mu.Unlock()
			if !stopped || ctxErr != nil || !hasDeadline {
				t.Fatalf("recovery stop: stopped=%v ctxErr=%v hasDeadline=%v", stopped, ctxErr, hasDeadline)
			}
		})
	})
}

func TestNodeStepIsIdempotent(t *testing.T) {
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)
	mgr := &nodeFakeHost{
		joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		serverDigest: testNodeDigest,
	}
	box := makeExistingNodeBox(t, fake, joinNodeID, "")
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
	})

	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	byName := map[string]setup.StepResult{}
	for _, st := range report.Steps {
		byName[st.Step] = st
	}
	if byName["node"].Status != setup.StatusOK || byName["node"].Detail != "kedgr-node is current" {
		t.Errorf("node step = %+v, want ok kedgr-node is current", byName["node"])
	}
	if byName["verify"].Status != setup.StatusOK || byName["verify"].Detail != "the agent sees api1: ready, active, node current" {
		t.Errorf("verify step = %+v", byName["verify"])
	}
	for _, forbidden := range []string{
		"mv -f /usr/local/bin/kedgr",
		"chmod 0640",
		"systemctl daemon-reload",
		"systemctl enable kedgr-node",
		"systemctl start kedgr-node",
		"systemctl restart kedgr-node",
	} {
		if scriptIndex(rec["ops@api1"].scripts, forbidden) >= 0 {
			t.Errorf("idempotent run executed mutating script containing %q", forbidden)
		}
	}
	mgr.mu.Lock()
	regs := mgr.registerCount
	mgr.mu.Unlock()
	if regs != 0 {
		t.Errorf("idempotent run called server-register %d times", regs)
	}
}

func TestNodeUpgradeRefusedAheadOfTheAgent(t *testing.T) {
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)
	mgr := &nodeFakeHost{
		joinFakeHost:  &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		agentProtocol: nodeproto.Protocol - 1, // agent at protocol 2, CLI at protocol 3 (same release version string!)
		serverDigest:  testNodeDigest,
	}
	box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
		t.Fatal("GET servers should not be called after protocol refusal")
		return nil, nil
	})

	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 1 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	last := report.Steps[len(report.Steps)-1]
	want := "the agent runs an older node protocol; set up the agent's server first"
	if last.Status != setup.StatusFailed || last.Detail != want {
		t.Fatalf("last step = %+v, want failed %q", last, want)
	}
	for _, forbidden := range []string{
		"useradd",
		"cat > /usr/local/bin/kedgr.new",
		"mv -f /usr/local/bin/kedgr",
		"swarm-join",
		"systemctl enable",
		"systemctl start",
		"systemctl restart",
		"systemctl daemon-reload",
		"chmod 0640",
	} {
		if scriptIndex(rec["ops@api1"].scripts, forbidden) >= 0 {
			t.Errorf("protocol refusal ran mutating script containing %q on joining box", forbidden)
		}
	}
}

func TestNodeVerifyRefusalsAndTokenRedaction(t *testing.T) {
	const joinNodeID = "nodeapi100000000000000001"
	for _, tc := range []struct {
		name      string
		serversFn func(calls *int) setup.ServersFunc
		wantStep  string
		wantText  string
	}{
		{
			name: "agent does not see server",
			serversFn: func(calls *int) setup.ServersFunc {
				return func(context.Context, string, string, string, string) ([]api.Server, error) {
					*calls++
					if *calls <= 2 {
						// Let preflight and node confirm succeed so verify runs and observes absence.
						return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
					}
					return []api.Server{{Name: "pg", Role: "manager", Agent: true, State: "ready", Availability: "active", Node: "agent"}}, nil
				}
			},
			wantStep: "verify",
			wantText: "the agent does not see api1",
		},
		{
			name: "agent sees node behind",
			serversFn: func(_ *int) setup.ServersFunc {
				return func(context.Context, string, string, string, string) ([]api.Server, error) {
					return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "behind"}}, nil
				}
			},
			wantStep: "verify",
			wantText: "the agent sees api1 with node behind",
		},
		{
			name: "agent sees server down even when node hello is current",
			serversFn: func(_ *int) setup.ServersFunc {
				return func(context.Context, string, string, string, string) ([]api.Server, error) {
					return []api.Server{{Name: "api1", Role: "worker", State: "down", Availability: "active", Node: "current"}}, nil
				}
			},
			wantStep: "verify",
			wantText: "the agent sees api1 as down",
		},
		{
			name: "token redacted from verify diagnostic",
			serversFn: func(calls *int) setup.ServersFunc {
				return func(context.Context, string, string, string, string) ([]api.Server, error) {
					*calls++
					if *calls <= 2 {
						return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
					}
					return nil, errors.New("agent rejected " + testNodeAdminTok)
				}
			},
			wantStep: "verify",
			wantText: "agent rejected <token>",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			dir := writeClusterManifest(t, twoServerNodeOverlay)
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest: testNodeDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, "")
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			calls := 0
			withSetupServers(t, tc.serversFn(&calls))

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			if strings.Contains(out, testNodeAdminTok) || strings.Contains(errout, testNodeAdminTok) {
				t.Fatalf("admin token leaked in output:\nout=%s\nerr=%s", out, errout)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != tc.wantStep || last.Status != setup.StatusFailed || last.Detail != tc.wantText {
				t.Fatalf("last step = %+v, want %q failed %q", last, tc.wantStep, tc.wantText)
			}
		})
	}
}

func TestServersOnAgentFramesTokenWithCompletionMarker(t *testing.T) {
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	const joinNodeID = "nodeapi100000000000000001"
	fake := newJoinClusterFake(t, joinNodeID)
	mgr := &nodeFakeHost{
		joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
		serverDigest: testNodeDigest,
	}
	box := makeExistingNodeBox(t, fake, joinNodeID, "")
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
		return nil, setup.ErrUnreachable
	})

	code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
	}
	idx := scriptIndex(rec["ops@pg"].scripts, "agent setup-probe servers")
	if idx < 0 {
		t.Fatal("expected fallback to agent setup-probe servers on ops@pg")
	}
	wantStdin := []byte(testNodeAdminTok + "\n" + setup.ClusterSecretEnd)
	if !bytes.Equal(rec["ops@pg"].stdins[idx], wantStdin) {
		t.Fatalf("serversOnAgent stdin = %q, want %q", rec["ops@pg"].stdins[idx], wantStdin)
	}
}

func TestNodeSetupChecksServersAccessBeforeMutating(t *testing.T) {
	const joinNodeID = "nodeapi100000000000000001"
	mutating := []string{
		"useradd",
		"cat > /usr/local/bin/kedgr.new",
		"mv -f /usr/local/bin/kedgr",
		"swarm-join",
		"systemctl enable",
		"systemctl start",
		"systemctl restart",
		"systemctl stop",
		"chmod 0640",
	}

	t.Run("missing admin token refuses before mutating worker", func(t *testing.T) {
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				registerDigest: testNodeNewDigest,
			}
			box := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
			}
			rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			withSetupServers(t, func(_ context.Context, _, _, _, token string) ([]api.Server, error) {
				if token == "" {
					return nil, errors.New("agent returned HTTP 401")
				}
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != "check" || last.Status != setup.StatusFailed || !strings.Contains(last.Detail, "no token for shop/p5") {
				t.Fatalf("last step = %+v, want failed check mentioning missing token", last)
			}
			for _, forbidden := range mutating {
				if scriptIndex(rec["ops@api1"].scripts, forbidden) >= 0 {
					t.Errorf("missing token still ran mutating script containing %q", forbidden)
				}
			}
			mgr.mu.Lock()
			regs := mgr.registerCount
			mgr.mu.Unlock()
			if regs != 0 {
				t.Errorf("missing token still called server-register %d times", regs)
			}
		})
	})

	t.Run("unauthorized GET servers refuses before mutating worker", func(t *testing.T) {
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest: testNodeDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
			rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				return nil, errors.New("agent returned HTTP 401: invalid token " + testNodeAdminTok)
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			if strings.Contains(out, testNodeAdminTok) {
				t.Fatal("admin token leaked in output")
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != "check" || last.Status != setup.StatusFailed || last.Detail != "agent returned HTTP 401: invalid token <token>" {
				t.Fatalf("last step = %+v, want failed check with HTTP 401", last)
			}
			for _, forbidden := range mutating {
				if scriptIndex(rec["ops@api1"].scripts, forbidden) >= 0 {
					t.Errorf("unauthorized token still ran mutating script containing %q", forbidden)
				}
			}
		})
	})

	t.Run("auth failure during confirm does not roll back upgraded node", func(t *testing.T) {
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest: testNodeDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, strings.Repeat("a", 64))
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				box.mu.Lock()
				restarted := box.restartedNode
				box.mu.Unlock()
				if restarted {
					return nil, errors.New("agent returned HTTP 401: revoked")
				}
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != "agent returned HTTP 401: revoked" {
				t.Fatalf("last step = %+v, want failed node HTTP 401", last)
			}
			box.mu.Lock()
			restored := box.restoredPrev
			box.mu.Unlock()
			if restored {
				t.Fatal("auth failure rolled back a healthy upgraded node")
			}
		})
	})

	t.Run("auth failure during confirm does not stop healthy first install", func(t *testing.T) {
		dir := writeClusterManifest(t, twoServerNodeOverlay)
		synctest.Test(t, func(t *testing.T) {
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				registerDigest: testNodeNewDigest,
			}
			box := &nodeFakeHost{
				joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), isManager: false, fake: fake, nodeID: joinNodeID},
			}
			withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				box.mu.Lock()
				started := box.startedNode
				box.mu.Unlock()
				if started {
					return nil, errors.New("agent returned HTTP 401: revoked")
				}
				return []api.Server{{Name: "pg", Role: "manager", Agent: true, State: "ready", Availability: "active", Node: "agent"}}, nil
			})

			code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if code != 1 || errout != "" {
				t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != "agent returned HTTP 401: revoked" {
				t.Fatalf("last step = %+v, want failed node HTTP 401", last)
			}
			box.mu.Lock()
			stopped := box.stoppedNode
			box.mu.Unlock()
			if stopped {
				t.Fatal("auth failure stopped a healthy newly installed node")
			}
		})
	})
}

func TestWorkerOnlySetupRefusesAgentOnlyFlags(t *testing.T) {
	dir := writeClusterManifest(t, twoServerNodeOverlay)
	for _, tc := range []struct {
		flag string
		args []string
	}{
		{"new-token", []string{"--new-token"}},
		{"show-token", []string{"--show-token"}},
		{"listen", []string{"--listen", "172.31.250.11:7710"}},
		{"network", []string{"--network", "p5net"}},
		{"protected", []string{"--protected"}},
		{"key-file", []string{"--key-file", "/tmp/fake.key"}},
		{"cluster-alerts", []string{"--cluster-alerts", "none"}},
	} {
		t.Run("refuses "+tc.flag+" for worker target", func(t *testing.T) {
			isolatedUserConfig(t)
			saved := newSetupRunner
			t.Cleanup(func() { newSetupRunner = saved })
			newSetupRunner = func(host string, _ bool) (setup.Runner, error) {
				t.Fatalf("opened SSH runner for %q despite agent-only flag --%s", host, tc.flag)
				return nil, nil
			}
			args := append([]string{"-e", "p5", "--server", "api1", "--manifest-dir", dir}, tc.args...)
			code, out, errout := runSetupCtx(t.Context(), args...)
			if code != 2 || out != "" || !strings.Contains(errout, "--"+tc.flag) || !strings.Contains(errout, "usage: kedgr setup") {
				t.Fatalf("flag --%s: exit %d, out %q, err %q, want exit 2 with usage", tc.flag, code, out, errout)
			}
		})
	}

	t.Run("keeps agent-only flags for full multi-server run", func(t *testing.T) {
		pg := freshServerAt(t, "ops@pg", "172.31.250.10")
		api1 := freshServerAt(t, "ops@api1", "172.31.250.11")
		withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg, "ops@api1": api1})
		code, out, errout := runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--new-token", "--json")
		if code != 0 || errout != "" {
			t.Fatalf("full run with --new-token: exit %d, err %q\nout:\n%s", code, errout, out)
		}
	})
}

func TestNodeDryRunNamesTheConfigLength(t *testing.T) {
	const upload = "mktemp /etc/kedgr/node.json.XXXXXX"
	for _, tc := range []struct{ name, stat, digest string }{
		{"registered", "root:root 644", testNodeDigest},
		{"to register", "root:kedgr 640", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeClusterManifest(t, twoServerNodeOverlay)
			const joinNodeID = "nodeapi100000000000000001"
			fake := newJoinClusterFake(t, joinNodeID)
			mgr := &nodeFakeHost{
				joinFakeHost:   &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"},
				serverDigest:   tc.digest,
				registerDigest: testNodeNewDigest,
			}
			box := makeExistingNodeBox(t, fake, joinNodeID, "")
			box.nodeConfigStat = tc.stat
			rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
			withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
				return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
			})

			args := []string{"-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json", "--verbose"}
			code, out, errs := runSetupCtx(t.Context(), append(args, "--dry-run")...)
			if code != 0 {
				t.Fatalf("dry run exit %d, stderr %q\n%s", code, errs, out)
			}
			for _, secret := range []string{testNodeAdminTok, testNodeDigest, testNodeNewDigest, `"token_digest"`} {
				if strings.Contains(out+errs, secret) {
					t.Errorf("the dry run shows %q", secret)
				}
			}
			var listed []string
			for _, st := range decodeSetupReports(t, out)[0].Steps {
				if st.Step != "node" || st.Commands == nil {
					continue
				}
				for _, sc := range *st.Commands {
					if strings.Contains(sc, upload) {
						listed = append(listed, sc)
					}
				}
			}
			if len(listed) != 1 {
				t.Fatalf("dry run lists %d node.json uploads, want 1:\n%s", len(listed), out)
			}

			if code, out, errs := runSetupCtx(t.Context(), args...); code != 0 {
				t.Fatalf("real run exit %d, stderr %q\n%s", code, errs, out)
			}
			api1 := rec["ops@api1"]
			i := scriptIndex(api1.scripts, upload)
			if i < 0 {
				t.Fatal("the real run sent no node.json upload")
			}
			if listed[0] != api1.scripts[i] {
				t.Errorf("dry run lists\n%s\nthe real run sends\n%s", listed[0], api1.scripts[i])
			}
			want := fmt.Sprintf("-eq %d ]", len(api1.stdins[i]))
			if !strings.Contains(listed[0], want) {
				t.Errorf("dry run does not check %s:\n%s", want, listed[0])
			}
		})
	}
}
