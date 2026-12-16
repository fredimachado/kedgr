package cli

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/agent"
	"kedgr/internal/node"
	"kedgr/internal/setup"
	"kedgr/internal/trivy"
)

func customSetupBuild(t *testing.T, machine uint16) string {
	t.Helper()
	p := elfBinary(t)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(b[18:20], machine)
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSetupMixedArchitectureBinaries(t *testing.T) {
	for _, target := range []string{"pg", "api1"} {
		t.Run("single build for "+target, func(t *testing.T) {
			dir, _, _, _ := twoServerTrivyFixture(t, nil, nil)
			code, out, errs := runSetupCtx(t.Context(), "-e", "p5", "--server", target, "--manifest-dir", dir, "--binary", customSetupBuild(t, 62), "--json")
			if code != 0 || errs != "" {
				t.Fatalf("single-target setup exit=%d stderr=%q output=%s", code, errs, out)
			}
			reports := decodeSetupReports(t, out)
			if len(reports) != 1 || reports[0].Server != target || !reports[0].OK {
				t.Fatalf("single-target reports=%+v", reports)
			}
		})
	}
	for _, reverseMachines := range []bool{false, true} {
		for _, reverseFiles := range []bool{false, true} {
			t.Run(fmt.Sprintf("machines=%v files=%v", reverseMachines, reverseFiles), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					dir, mgr, box, rec := twoServerTrivyFixture(t, nil, nil)
					arm, x86 := customSetupBuild(t, 183), customSetupBuild(t, 62)
					builds := []string{arm, x86}
					if reverseMachines {
						slices.Reverse(builds)
					}
					machines := []string{"aarch64", "x86_64"}
					if reverseMachines {
						slices.Reverse(machines)
					}
					mgr.base.probe = replaceProbeLine(mgr.base.probe, "arch", machines[0])
					box.base.probe = replaceProbeLine(box.base.probe, "arch", machines[1])
					mgr.base.probe = replaceProbeLine(mgr.base.probe, "bin_sha", strings.Repeat("9", 64))
					box.base.probe = replaceProbeLine(box.base.probe, "bin_sha", strings.Repeat("9", 64))
					files := slices.Clone(builds)
					if reverseFiles {
						slices.Reverse(files)
					}
					args := []string{"-e", "p5", "--manifest-dir", dir, "--enable-trivy", "--trivy-hour", "4", "--json", "--binary", files[0], "--binary", files[1]}
					code, out, errs := runSetupCtx(t.Context(), args...)
					if code != 0 || errs != "" {
						t.Fatalf("mixed setup exit=%d stderr=%q output=%s", code, errs, out)
					}
					reports := decodeSetupReports(t, out)
					if len(reports) != 2 || reports[0].Server != "pg" || reports[1].Server != "api1" {
						t.Fatalf("reports=%+v", reports)
					}
					for i, host := range []string{"ops@pg", "ops@api1"} {
						index := scriptIndex(rec[host].scripts, "cat > /usr/local/bin/kedgr.new")
						want, err := os.ReadFile(builds[i])
						if err != nil {
							t.Fatal(err)
						}
						if index < 0 || !bytes.Equal(rec[host].stdins[index], want) {
							t.Fatalf("%s did not receive its architecture's bytes", host)
						}
						if st := findStep(t, reports[i], "binary"); st.Status != setup.StatusChanged || !strings.Contains(st.Detail, sha(want)[:12]) {
							t.Fatalf("binary=%+v", st)
						}
					}
					af, err := agent.ParseFile([]byte(mgr.base.config))
					if err != nil {
						t.Fatal(err)
					}
					nf, err := node.ParseFile([]byte(box.nodeConfig))
					if err != nil {
						t.Fatal(err)
					}
					if af.Cluster.Trivy == nil || af.Cluster.Trivy.Hour != 4 || nf.Trivy == nil || nf.Trivy.Hour != 4 {
						t.Fatal("mixed setup lost the saved schedule")
					}
					for i, h := range []*nodeFakeHost{mgr, box} {
						b, err := os.ReadFile(builds[i])
						if err != nil {
							t.Fatal(err)
						}
						h.base.probe = replaceProbeLine(h.base.probe, "bin_sha", sha(b))
						asset, err := trivy.PinnedAsset(map[string]string{"aarch64": "arm64", "x86_64": "amd64"}[machines[i]])
						if err != nil {
							t.Fatal(err)
						}
						for k, v := range map[string]string{"trivy_sha": asset.BinarySHA256, "trivy_lib_stat": "0:0 755", "trivy_bin_stat": "0:0 755", "trivy_dir_stat": "kedgr:kedgr 700", "node_trivy_dir_stat": "kedgr:kedgr 700"} {
							h.base.probe = replaceProbeLine(h.base.probe, k, v)
						}
					}
					before := []int{len(rec["ops@pg"].scripts), len(rec["ops@api1"].scripts)}
					code, out, errs = runSetupCtx(t.Context(), args...)
					if code != 0 || errs != "" {
						t.Fatalf("repeat exit=%d stderr=%q output=%s", code, errs, out)
					}
					for i, host := range []string{"ops@pg", "ops@api1"} {
						if scriptIndex(rec[host].scripts[before[i]:], "cat > /usr/local/bin/kedgr.new") >= 0 {
							t.Errorf("repeat uploaded to %s", host)
						}
					}
				})
			})
		}
	}
}

func TestSetupChecksAllCustomBuildsBeforeChanges(t *testing.T) {
	for _, supplied := range []string{"agent", "worker", "malformed second", "duplicate", "preinstalled worker", "unreachable worker"} {
		for _, dry := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s dry=%v", supplied, dry), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					dir, mgr, box, rec := twoServerTrivyFixture(t, nil, nil)
					mgr.base.probe = replaceProbeLine(mgr.base.probe, "arch", "aarch64")
					arm, x86 := customSetupBuild(t, 183), customSetupBuild(t, 62)
					paths, want := []string{arm}, "server is amd64"
					switch supplied {
					case "worker":
						paths, want = []string{x86}, "server is arm64"
					case "malformed second":
						bad := customSetupBuild(t, 62)
						if err := os.WriteFile(bad, []byte("not ELF"), 0o600); err != nil {
							t.Fatal(err)
						}
						paths, want = []string{arm, bad}, "not a Linux executable"
					case "duplicate":
						paths, want = []string{arm, arm}, "more than one --binary build for Linux arm64"
					case "preinstalled worker":
						b, err := os.ReadFile(x86)
						if err != nil {
							t.Fatal(err)
						}
						box.base.probe = replaceProbeLine(box.base.probe, "bin_sha", sha(b))
					case "unreachable worker":
						paths, want = []string{arm, x86}, "fixture worker unavailable"
						open := newSetupRunner
						newSetupRunner = func(host string, local bool) (setup.Runner, error) {
							if host == "ops@api1" {
								return nil, errors.New("fixture worker unavailable")
							}
							return open(host, local)
						}
						t.Cleanup(func() { newSetupRunner = open })
					}
					beforeAgent, beforeNode := mgr.base.config, box.nodeConfig
					args := []string{"-e", "p5", "--manifest-dir", dir, "--enable-trivy", "--trivy-hour", "4", "--json"}
					for _, p := range paths {
						args = append(args, "--binary", p)
					}
					if dry {
						args = append(args, "--dry-run")
					}
					code, out, errs := runSetupCtx(t.Context(), args...)
					reports := decodeSetupReports(t, out)
					if code != 1 || errs != "" || len(reports) != 1 {
						t.Fatalf("coverage exit=%d stderr=%q reports=%+v", code, errs, reports)
					}
					last := reports[0].Steps[len(reports[0].Steps)-1]
					if reports[0].Server != "pg" || last.Step != "check" || last.Status != setup.StatusFailed || !strings.Contains(last.Detail, want) {
						t.Errorf("terminal step=%+v; want agent check mentioning %q", last, want)
					}
					for host, r := range rec {
						for _, marker := range []string{"useradd", "usermod", "install -d", "cat >", "mv -f", "chown", "chmod", "systemctl restart", "systemctl enable", "server-register", "swarm-join"} {
							if scriptIndex(r.scripts, marker) >= 0 {
								t.Errorf("%s changed before complete custom coverage: %s", host, marker)
							}
						}
					}
					if mgr.base.config != beforeAgent || box.nodeConfig != beforeNode {
						t.Error("coverage refusal changed configuration bytes")
					}
				})
			})
		}
	}
}

func TestSetupDryRunDefersOnlyAutomaticBinaryErrors(t *testing.T) {
	for _, target := range []string{"pg", "api1", ""} {
		for _, source := range []string{"explicit", "automatic development", "automatic invalid release", "automatic no downloader"} {
			t.Run(target+"/"+source, func(t *testing.T) {
				dir, mgr, box, rec := twoServerTrivyFixture(t, nil, nil)
				oldBuild := setupBuild
				t.Cleanup(func() { setupBuild = oldBuild })
				build := setup.Build{OS: "darwin", Arch: "arm64", Version: "dev"}
				wantStep, want, codeWant := "binary", "this CLI is a development build for darwin/arm64", 1
				args := []string{"-e", "p5", "--manifest-dir", dir, "--dry-run", "--json"}
				if target != "" {
					args = append(args, "--server", target)
				}
				switch source {
				case "explicit":
					args = append(args, "--binary", customSetupBuild(t, 183))
					wantStep, want = "check", "server is amd64"
				case "automatic invalid release":
					build.Release = true
					want = "this CLI has no usable release version"
				case "automatic no downloader":
					build.Release, build.Version = true, "v1.2.3"
					wantStep, want, codeWant = "binary", "would replace the agent binary with v1.2.3", 0
					for _, h := range []*nodeFakeHost{mgr, box} {
						h.base.probe = replaceProbeLine(h.base.probe, "curl", "")
						h.base.probe = replaceProbeLine(h.base.probe, "wget", "")
					}
				}
				setupBuild = func() setup.Build { return build }
				beforeAgent, beforeNode := mgr.base.config, box.nodeConfig
				code, out, errs := runSetupCtx(t.Context(), args...)
				if code != codeWant || errs != "" {
					t.Fatalf("dry source exit=%d stderr=%q output=%s", code, errs, out)
				}
				reports := decodeSetupReports(t, out)
				if len(reports) == 0 {
					t.Fatal("no report")
				}
				r := reports[0]
				st := findStep(t, r, wantStep)
				if !strings.Contains(st.Detail, want) {
					t.Errorf("source step=%+v; want %q", st, want)
				}
				if codeWant == 1 {
					last := r.Steps[len(r.Steps)-1]
					if last.Step != wantStep || last.Status != setup.StatusFailed {
						t.Errorf("failure deferred to wrong step: %+v; want %s", last, wantStep)
					}
					if target != "api1" && len(rec["ops@api1"].scripts) != 0 {
						t.Error("automatic-source failure unnecessarily probed a worker")
					}
				} else if st.Status != setup.StatusWouldChange {
					t.Errorf("automatic no-downloader behavior changed: %+v", st)
				}
				if mgr.base.config != beforeAgent || box.nodeConfig != beforeNode {
					t.Error("dry run changed configurations")
				}
				for host, r := range rec {
					for _, marker := range []string{"cat >", "install -d", "systemctl restart", "server-register", "curl -fsSL ", "wget --no-hsts -qO- "} {
						if scriptIndex(r.scripts, marker) >= 0 {
							t.Errorf("dry run on %s sent %s", host, marker)
						}
					}
				}
			})
		}
	}
}
