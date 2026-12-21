package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/setup"
)

func TestSetupAdmissionArchitectureAliases(t *testing.T) {
	writeMarkers := []string{"cat > /usr/local/bin/kedgr.new", "useradd", "docker swarm", "systemctl restart", "systemctl enable"}

	for _, tc := range []struct {
		name        string
		arch        string
		wantMachine uint16
		wantErr     string
	}{
		{name: "x86_64 alias selects amd64", arch: "x86_64", wantMachine: 62},
		{name: "amd64 canonical selects amd64", arch: "amd64", wantMachine: 62},
		{name: "aarch64 alias selects arm64", arch: "aarch64", wantMachine: 183},
		{name: "arm64 canonical selects arm64", arch: "arm64", wantMachine: 183},
		{name: "empty arch refused before writes", arch: "", wantErr: "unsupported CPU architecture an unknown system: Kedgr supports x86_64 and aarch64"},
		{name: "unsupported arch refused before writes", arch: "riscv64", wantErr: "unsupported CPU architecture riscv64: Kedgr supports x86_64 and aarch64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, mgr, box, rec := twoServerTrivyFixture(t, nil, nil)
			amdBin := customSetupBuild(t, 62)
			armBin := customSetupBuild(t, 183)
			mgr.base.probe = replaceProbeLine(mgr.base.probe, "arch", tc.arch)
			mgr.base.probe = replaceProbeLine(mgr.base.probe, "bin_sha", strings.Repeat("9", 64))
			_ = box

			code, out, errs := runSetupCmd("-e", "p5", "--server", "pg", "--manifest-dir", dir, "--binary", amdBin, "--binary", armBin, "--json")
			if tc.wantErr != "" {
				if code != 1 || errs != "" {
					t.Fatalf("exit=%d stderr=%q stdout=%s", code, errs, out)
				}
				var report setupReport
				if err := json.Unmarshal([]byte(out), &report); err != nil {
					t.Fatalf("decode report: %v\n%s", err, out)
				}
				last := report.Steps[len(report.Steps)-1]
				if last.Step != "check" || last.Status != setup.StatusFailed || last.Detail != tc.wantErr {
					t.Fatalf("last step = %+v, want failed check %q", last, tc.wantErr)
				}
				for _, sc := range rec["ops@pg"].scripts {
					for _, marker := range writeMarkers {
						if strings.Contains(sc, marker) {
							t.Fatalf("refused arch run sent write %q:\n%s", marker, sc)
						}
					}
				}
				return
			}

			if code != 0 || errs != "" {
				t.Fatalf("exit=%d stderr=%q stdout=%s", code, errs, out)
			}
			wantPath := amdBin
			if tc.wantMachine == 183 {
				wantPath = armBin
			}
			wantBytes, err := os.ReadFile(wantPath)
			if err != nil {
				t.Fatal(err)
			}
			idx := scriptIndex(rec["ops@pg"].scripts, "cat > /usr/local/bin/kedgr.new")
			if idx < 0 || !bytes.Equal(rec["ops@pg"].stdins[idx], wantBytes) {
				t.Fatalf("ops@pg did not receive canonical binary for arch %q (upload index=%d)", tc.arch, idx)
			}
		})
	}
}

type multiEnvJoinHost struct {
	*joinFakeHost
	hasByDir        map[string]string
	placementsByDir map[string]string
}

func (h *multiEnvJoinHost) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	if strings.Contains(script, " agent has-applied-apps ") {
		for dir, ans := range h.hasByDir {
			if strings.Contains(script, dir) {
				return setup.Result{Stdout: []byte(ans + "\n")}, nil
			}
		}
	}
	if strings.Contains(script, " agent applied-placements ") {
		for dir, ans := range h.placementsByDir {
			if strings.Contains(script, dir) {
				return setup.Result{Stdout: []byte(ans + "\n")}, nil
			}
		}
	}
	return h.joinFakeHost.Run(ctx, script, stdin)
}

func TestJoinAdmissionChecksEveryHostedEnvironment(t *testing.T) {
	const overlay = `servers:
  pg:
    ssh: ops@pg
    address: 172.31.250.10
    agent: true
  api1:
    ssh: ops@api1
    address: 172.31.250.11
`
	const joinNodeID = "nodeapi100000000000000001"
	withExtraEnvs := func(t *testing.T, rawCfg string) string {
		t.Helper()
		var cfg agent.File
		if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
			t.Fatalf("Unmarshal agent.File: %v", err)
		}
		baseEnv := cfg.Environments[0]
		alphaEnv := baseEnv
		alphaEnv.Project, alphaEnv.Environment, alphaEnv.Network = "alpha", "empty", "alphanet"
		alphaEnv.StateDir, alphaEnv.KeyFile = "/var/lib/kedgr/environments/alpha/empty/state", "/var/lib/kedgr/environments/alpha/empty/key"
		alphaEnv.Tokens = []agent.Token{{Name: "admin", Digest: strings.Repeat("b", 64), Scope: "admin"}}
		zetaEnv := baseEnv
		zetaEnv.Project, zetaEnv.Environment, zetaEnv.Network = "zeta", "prod", "zetanet"
		zetaEnv.StateDir, zetaEnv.KeyFile = "/var/lib/kedgr/environments/zeta/prod/state", "/var/lib/kedgr/environments/zeta/prod/key"
		zetaEnv.Tokens = []agent.Token{{Name: "admin", Digest: strings.Repeat("c", 64), Scope: "admin"}}
		cfg.Environments = append(cfg.Environments, alphaEnv, zetaEnv)
		out, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			t.Fatalf("Marshal agent.File: %v", err)
		}
		return string(out) + "\n"
	}

	for _, tc := range []struct {
		name            string
		hasByDir        map[string]string
		placementsByDir map[string]string
		wantOK          bool
		wantDetail      string
	}{
		{
			name: "pinned data in first env and unpinned in second env refuses without join",
			hasByDir: map[string]string{
				"/var/lib/kedgr/environments/alpha/empty/state": "empty",
				"/var/lib/kedgr/environments/shop/p5/state":     "applied",
				"/var/lib/kedgr/environments/zeta/prod/state":   "applied",
			},
			placementsByDir: map[string]string{
				"/var/lib/kedgr/environments/shop/p5/state":   `{"apps":[{"app":"db","has_data":true,"pinned":true}]}`,
				"/var/lib/kedgr/environments/zeta/prod/state": `{"apps":[{"app":"store","has_data":true,"pinned":false}]}`,
			},
			wantDetail: "app zeta/prod/store has data and names no server; set placement.server before adding a server",
		},
		{
			name: "older minimal valid summary and empty environment pass",
			hasByDir: map[string]string{
				"/var/lib/kedgr/environments/alpha/empty/state": "empty",
				"/var/lib/kedgr/environments/shop/p5/state":     "applied",
				"/var/lib/kedgr/environments/zeta/prod/state":   "applied",
			},
			placementsByDir: map[string]string{
				"/var/lib/kedgr/environments/shop/p5/state":   `{"apps":[{"app":"db","has_data":true,"pinned":true}]}`,
				"/var/lib/kedgr/environments/zeta/prod/state": `{"apps":[{"app":"web","has_data":false,"pinned":false}]}`,
			},
			wantOK: true,
		},
		{
			name: "incomplete positive inventory in later environment refuses without join",
			hasByDir: map[string]string{
				"/var/lib/kedgr/environments/alpha/empty/state": "empty",
				"/var/lib/kedgr/environments/shop/p5/state":     "applied",
				"/var/lib/kedgr/environments/zeta/prod/state":   "applied",
			},
			placementsByDir: map[string]string{
				"/var/lib/kedgr/environments/shop/p5/state":   `{"apps":[{"app":"db","has_data":true,"pinned":true}]}`,
				"/var/lib/kedgr/environments/zeta/prod/state": `{"apps":[]}`,
			},
			wantDetail: "could not verify applied placements for zeta/prod",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeClusterManifest(t, overlay)
			fake := newJoinClusterFake(t, joinNodeID)
			baseMgr := &joinFakeHost{
				base:      installedManagerBox(t, "ops@pg", "172.31.250.10"),
				isManager: true,
				fake:      fake,
				nodeID:    "nodepg0000000000000000001",
			}
			baseMgr.base.config = withExtraEnvs(t, baseMgr.base.config)
			mgr := &multiEnvJoinHost{
				joinFakeHost:    baseMgr,
				hasByDir:        tc.hasByDir,
				placementsByDir: tc.placementsByDir,
			}
			box := &joinFakeHost{
				base:      inactiveFreshBox(t, "ops@api1", "172.31.250.11"),
				isManager: false,
				fake:      fake,
				nodeID:    joinNodeID,
			}
			rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
			t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)

			code, out, errs := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			if errs != "" {
				t.Fatalf("unexpected stderr: %q\nstdout:\n%s", errs, out)
			}
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode report: %v\n%s", err, out)
			}
			var gotInventory []string
			for _, sc := range rec["ops@pg"].scripts {
				for _, cmd := range []string{"has-applied-apps", "applied-placements"} {
					if _, after, ok := strings.Cut(sc, " agent "+cmd+" "); ok {
						fields := strings.Fields(after)
						if len(fields) >= 3 {
							proj := strings.Trim(fields[0], "'")
							env := strings.Trim(fields[1], "'")
							dir := strings.Trim(fields[2], "'")
							gotInventory = append(gotInventory, cmd+" "+proj+"/"+env+" "+dir)
						}
					}
				}
			}
			wantInventory := []string{
				"has-applied-apps alpha/empty /var/lib/kedgr/environments/alpha/empty/state",
				"has-applied-apps shop/p5 /var/lib/kedgr/environments/shop/p5/state",
				"applied-placements shop/p5 /var/lib/kedgr/environments/shop/p5/state",
				"has-applied-apps zeta/prod /var/lib/kedgr/environments/zeta/prod/state",
				"applied-placements zeta/prod /var/lib/kedgr/environments/zeta/prod/state",
			}
			if !slices.Equal(gotInventory, wantInventory) {
				t.Fatalf("inventory requests = %q, want exact sorted order %q", gotInventory, wantInventory)
			}
			if tc.wantOK {
				if code != 0 || !report.OK {
					t.Fatalf("exit=%d report=%+v, want OK", code, report)
				}
				return
			}
			if code != 1 {
				t.Fatalf("exit=%d, want 1\nstdout:\n%s", code, out)
			}
			last := report.Steps[len(report.Steps)-1]
			if last.Step != "placement" || last.Status != setup.StatusFailed || last.Detail != tc.wantDetail {
				t.Fatalf("last step = %+v, want failed placement %q", last, tc.wantDetail)
			}
			for _, sc := range rec["ops@pg"].scripts {
				if strings.Contains(sc, "join-token") {
					t.Errorf("requested join token after placement refusal: %q", sc)
				}
			}
			fake.mu.Lock()
			joined := fake.joined
			fake.mu.Unlock()
			if joined {
				t.Fatal("server joined the Swarm after placement refusal")
			}
		})
	}
}
