package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/agent"
	"kedgr/internal/node"
	"kedgr/internal/setup"
	"kedgr/internal/trivy"
)

const (
	coverageRefusal  = "the manifest does not cover every registered node; use a manifest that includes every registered node to change Trivy settings"
	inventoryRefusal = "could not verify all registered nodes; upgrade the agent with setup without Trivy flags and retry"
	identityRefusal  = "could not verify a setup target's Swarm node ID"
	registeredWorker = "nodeapi100000000000000001"
)

func agentOnlyTrivyManifest(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte("servers:\n  pg:\n    ssh: ops@pg\n    address: 172.31.250.10\n    agent: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertNoTrivySetupChanges(t *testing.T, rec map[string]*recordingRunner) {
	t.Helper()
	for host, r := range rec {
		for _, marker := range []string{"useradd", "usermod", "install -d", "cat >", "mv -f", "chown", "chmod", "systemctl restart", "systemctl start ", "systemctl stop ", "server-register"} {
			if scriptIndex(r.scripts, marker) >= 0 {
				t.Errorf("%s ran changing script %q before refusing", host, marker)
			}
		}
	}
}

func TestSetupTrivyRefusesUnlistedRegisteredNode(t *testing.T) {
	for _, choice := range []string{"first enable", "disable", "hour change", "repeated disable", "repeated enable"} {
		for _, dry := range []bool{false, true} {
			for _, target := range []string{"manifest", "host", "local", "without manifest"} {
				t.Run(fmt.Sprintf("%s dry=%v %s", choice, dry, target), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						previous := &trivy.Config{Hour: 2}
						if choice == "first enable" || choice == "repeated disable" {
							previous = nil
						}
						dir, mgr, box, rec := twoServerTrivyFixture(t, previous, &trivy.Config{Hour: 2})
						file, err := agent.ParseFile([]byte(mgr.base.config))
						if err != nil {
							t.Fatal(err)
						}
						other := file.Environments[0]
						other.Environment = "p6"
						other.Network = "p6net"
						other.Tokens = slices.Clone(other.Tokens)
						for i := range other.Tokens {
							other.Tokens[i].Digest = strings.Repeat("b", 64)
						}
						other.StateDir = strings.ReplaceAll(other.StateDir, "/p5/", "/p6/")
						other.KeyFile = strings.ReplaceAll(other.KeyFile, "/p5/", "/p6/")
						file.Environments = append(file.Environments, other)
						raw, err := json.Marshal(file)
						if err != nil {
							t.Fatal(err)
						}
						mgr.base.config = string(raw) + "\n"
						agentOnlyTrivyManifest(t, dir)
						open := newSetupRunner
						newSetupRunner = func(host string, local bool) (setup.Runner, error) {
							if local {
								return rec["ops@pg"], nil
							}
							return open(host, local)
						}
						t.Cleanup(func() { newSetupRunner = open })
						args := []string{"-e", "p5", "--manifest-dir", dir, "--json"}
						switch target {
						case "host":
							args = append(args, "--host", "ops@pg")
						case "local":
							args = append(args, "--local")
						case "without manifest":
							args = []string{"-e", "p5", "--project", "shop", "--host", "ops@pg", "--manifest-dir", t.TempDir(), "--json"}
						}
						switch choice {
						case "disable", "repeated disable":
							args = append(args, "--disable-trivy")
						case "hour change":
							args = append(args, "--enable-trivy", "--trivy-hour", "4")
						default:
							args = append(args, "--enable-trivy")
						}
						if dry {
							args = append(args, "--dry-run")
						}
						beforeAgent, beforeNode := mgr.base.config, box.nodeConfig
						code, out, errs := runSetupCtx(t.Context(), args...)
						reports := decodeSetupReports(t, out)
						if code != 1 || errs != "" || len(reports) != 1 {
							t.Fatalf("unlisted registration exit=%d stderr=%q output=%s", code, errs, out)
						}
						last := reports[0].Steps[len(reports[0].Steps)-1]
						if last.Step != "check" || last.Status != setup.StatusFailed || last.Detail != coverageRefusal {
							t.Errorf("terminal step=%+v; want missing registration coverage", last)
						}
						if mgr.base.config != beforeAgent || box.nodeConfig != beforeNode {
							t.Error("unlisted registration refusal changed configuration bytes")
						}
						assertNoTrivySetupChanges(t, rec)
					})
				})
			}
		}
	}
}

func TestSetupTrivyRequiresCompleteRegistrationEvidence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		result      setup.Result
		err         error
		unreachable bool
	}{
		{"unknown helper", setup.Result{Code: 2, Stderr: []byte("agent requires --config\n")}, nil, false},
		{"failed helper", setup.Result{Code: 1, Stdout: []byte("[]\n")}, nil, false},
		{"SSH failure", setup.Result{}, &setup.SSHTransportError{Target: "ops@pg"}, false},
		{"empty", setup.Result{}, nil, false},
		{"null", setup.Result{Stdout: []byte("null\n")}, nil, false},
		{"malformed", setup.Result{Stdout: []byte("[\n")}, nil, false},
		{"duplicate", setup.Result{Stdout: []byte("[\"" + registeredWorker + "\",\"" + registeredWorker + "\"]\n")}, nil, false},
		{"truncated", setup.Result{Stdout: []byte(strings.Repeat(" ", (1<<20)-3) + "[]\n")}, nil, false},
		{"extra output", setup.Result{Stdout: []byte("[]\nextra\n")}, nil, false},
		{"missing newline", setup.Result{Stdout: []byte("[]")}, nil, false},
		{"unreachable worker", setup.Result{Stdout: []byte("[\"" + registeredWorker + "\"]\n")}, nil, true},
	} {
		for _, dry := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s dry=%v", tc.name, dry), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					dir, mgr, box, rec := twoServerTrivyFixture(t, &trivy.Config{Hour: 2}, &trivy.Config{Hour: 2})
					mgr.base.serverIDsResult = &tc.result
					mgr.base.serverIDsErr = tc.err
					want := inventoryRefusal
					if tc.err != nil {
						want = tc.err.Error()
					}
					if tc.unreachable {
						want = "SSH connection to ops@api1 failed"
						open := newSetupRunner
						newSetupRunner = func(host string, local bool) (setup.Runner, error) {
							if host == "ops@api1" {
								return nil, &setup.SSHTransportError{Target: host}
							}
							return open(host, local)
						}
						t.Cleanup(func() { newSetupRunner = open })
					}
					beforeAgent, beforeNode := mgr.base.config, box.nodeConfig
					args := []string{"-e", "p5", "--manifest-dir", dir, "--disable-trivy", "--json"}
					if dry {
						args = append(args, "--dry-run")
					}
					code, out, errs := runSetupCtx(t.Context(), args...)
					reports := decodeSetupReports(t, out)
					if code != 1 || errs != "" || len(reports) != 1 {
						t.Fatalf("inventory exit=%d stderr=%q output=%s", code, errs, out)
					}
					last := reports[0].Steps[len(reports[0].Steps)-1]
					if last.Step != "check" || last.Status != setup.StatusFailed || last.Detail != want {
						t.Errorf("inventory terminal=%+v; want %q", last, want)
					}
					if mgr.base.config != beforeAgent || box.nodeConfig != beforeNode {
						t.Error("inventory refusal changed configurations")
					}
					assertNoTrivySetupChanges(t, rec)
				})
			})
		}
	}
}

func TestSetupTrivyMatchesRegisteredNodeIDs(t *testing.T) {
	for _, kind := range []string{"renamed", "different kedgr address", "wrong host", "duplicate target ID", "new inactive target", "invalid ID", "failed ID"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir, mgr, box, rec := twoServerTrivyFixture(t, &trivy.Config{Hour: 2}, &trivy.Config{Hour: 2})
				overlay := twoServerNodeOverlay
				want := 0
				message := ""
				switch kind {
				case "renamed":
					overlay = strings.ReplaceAll(overlay, "api1:", "renamed:")
					mgr.fake.mu.Lock()
					mgr.fake.managerNodes[registeredWorker]["kedgr.server"] = "renamed"
					mgr.fake.mu.Unlock()
					box.nodeConfig = strings.ReplaceAll(box.nodeConfig, `"server":"api1"`, `"server":"renamed"`)
				case "different kedgr address":
					overlay = strings.Replace(overlay, "address: 172.31.250.11", "address: 10.21.0.11\n    kedgr_address: 172.31.250.11", 1)
					box.base.probe += "\naddr=10.21.0.11"
				case "wrong host":
					box.nodeID = "wrong" + strings.Repeat("0", 20)
					want, message = 1, coverageRefusal
				case "duplicate target ID":
					mgr.base.serverIDsResult = &setup.Result{Stdout: []byte("[\"" + registeredWorker + "\",\"nodeapi200000000000000001\"]\n")}
					overlay += "  api2:\n    ssh: ops@api2\n    address: 172.31.250.12\n"
					rec["ops@api2"] = &recordingRunner{inner: box}
					open := newSetupRunner
					newSetupRunner = func(host string, local bool) (setup.Runner, error) {
						if host == "ops@api2" {
							return rec[host], nil
						}
						return open(host, local)
					}
					t.Cleanup(func() { newSetupRunner = open })
					want, message = 1, coverageRefusal
				case "new inactive target":
					overlay += "  zznew:\n    ssh: ops@new\n    address: 172.31.250.12\n"
					fresh := &nodeFakeHost{joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@new", "172.31.250.12"), fake: mgr.fake, nodeID: "new0000000000000000000001"}}
					rec["ops@new"] = &recordingRunner{inner: fresh}
					open := newSetupRunner
					newSetupRunner = func(host string, local bool) (setup.Runner, error) {
						if host == "ops@new" {
							return rec[host], nil
						}
						return open(host, local)
					}
					t.Cleanup(func() { newSetupRunner = open })
				case "invalid ID":
					box.nodeID = "not-a-node-id"
					want, message = 1, identityRefusal
				case "failed ID":
					box.nodeID = ""
					want, message = 1, identityRefusal
				}
				if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte(overlay), 0o600); err != nil {
					t.Fatal(err)
				}
				beforeAgent, beforeNode := mgr.base.config, box.nodeConfig
				code, out, errs := runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--disable-trivy", "--dry-run", "--json")
				if code != want || errs != "" {
					t.Fatalf("identity exit=%d stderr=%q output=%s", code, errs, out)
				}
				reports := decodeSetupReports(t, out)
				if want == 1 {
					last := reports[0].Steps[len(reports[0].Steps)-1]
					if len(reports) != 1 || last.Step != "check" || last.Detail != message {
						t.Errorf("identity terminal=%+v; want %q", last, message)
					}
				}
				if mgr.base.config != beforeAgent || box.nodeConfig != beforeNode {
					t.Error("identity dry run changed configurations")
				}
				assertNoTrivySetupChanges(t, rec)
				if kind == "new inactive target" && scriptIndex(rec["ops@new"].scripts, "docker info --format '{{.Swarm.NodeID}}'") >= 0 {
					t.Error("queried Docker identity on inactive target")
				}
			})
		})
	}
}

func TestSetupTrivyUpgradeFromMain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, mgr, box, rec := twoServerTrivyFixture(t, &trivy.Config{Hour: 0}, &trivy.Config{Hour: 0})
		for _, h := range []*nodeFakeHost{mgr, box} {
			asset, err := trivy.PinnedAsset("amd64")
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range map[string]string{"trivy_sha": asset.BinarySHA256, "trivy_lib_stat": "0:0 755", "trivy_bin_stat": "0:0 755", "trivy_dir_stat": "kedgr:kedgr 700", "node_trivy_dir_stat": "kedgr:kedgr 700"} {
				h.base.probe = replaceProbeLine(h.base.probe, k, v)
			}
		}
		mgr.base.serverIDsResult = &setup.Result{Code: 2, Stderr: []byte("agent requires --config\n")}
		base := []string{"-e", "p5", "--manifest-dir", dir, "--json"}
		beforeAgent, beforeNode := mgr.base.config, box.nodeConfig
		code, out, errs := runSetupCtx(t.Context(), append(slices.Clone(base), "--disable-trivy")...)
		if code != 1 || errs != "" || !strings.Contains(out, inventoryRefusal) {
			t.Fatalf("old helper exit=%d stderr=%q output=%s", code, errs, out)
		}
		if mgr.base.config != beforeAgent || box.nodeConfig != beforeNode {
			t.Fatal("old helper refusal changed configuration")
		}
		assertNoTrivySetupChanges(t, rec)
		for _, r := range rec {
			r.scripts = nil
			r.stdins = nil
		}
		mgr.base.probe = replaceProbeLine(mgr.base.probe, "bin_sha", strings.Repeat("9", 64))
		code, out, errs = runSetupCtx(t.Context(), base...)
		if code != 0 || errs != "" {
			t.Fatalf("no-flag upgrade exit=%d stderr=%q output=%s", code, errs, out)
		}
		if scriptIndex(rec["ops@pg"].scripts, "cat > /usr/local/bin/kedgr.new") < 0 {
			t.Fatal("no-flag run did not upgrade the binary")
		}
		file, err := agent.ParseFile([]byte(mgr.base.config))
		if err != nil {
			t.Fatal(err)
		}
		if file.Cluster.Trivy == nil || file.Cluster.Trivy.Hour != 0 || box.nodeConfig != beforeNode {
			t.Fatal("no-flag upgrade lost the current-main setting or node bytes")
		}
		for host, r := range rec {
			if scriptIndex(r.scripts, " agent server-ids") >= 0 {
				t.Errorf("no-flag upgrade required new helper on %s", host)
			}
			for _, marker := range []string{"# install trivy", "# prepare trivy directory", "checkpoint.json"} {
				if scriptIndex(r.scripts, marker) >= 0 {
					t.Errorf("upgrade touched scanner state on %s: %s", host, marker)
				}
			}
		}
		installed, err := os.ReadFile(setupBuild().Path)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range []*nodeFakeHost{mgr, box} {
			h.base.probe = replaceProbeLine(h.base.probe, "bin_sha", sha(installed))
		}
		mgr.base.serverIDsResult = nil
		code, out, errs = runSetupCtx(t.Context(), append(slices.Clone(base), "--enable-trivy", "--trivy-hour", "4")...)
		if code != 0 || errs != "" {
			t.Fatalf("retry exit=%d stderr=%q output=%s", code, errs, out)
		}
		file, err = agent.ParseFile([]byte(mgr.base.config))
		if err != nil {
			t.Fatal(err)
		}
		nodeFile, err := node.ParseFile([]byte(box.nodeConfig))
		if err != nil {
			t.Fatal(err)
		}
		if file.Cluster.Trivy == nil || file.Cluster.Trivy.Hour != 4 || nodeFile.Trivy == nil || nodeFile.Trivy.Hour != 4 {
			t.Fatalf("retry did not update both saved schedules: %s", box.nodeConfig)
		}
	})
}
