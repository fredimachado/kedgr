package setup

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"kedgr/internal/trivy"
)

func currentTrivyFacts(t *testing.T) *Facts {
	t.Helper()
	asset, err := trivy.PinnedAsset("amd64")
	if err != nil {
		t.Fatal(err)
	}
	return &Facts{OS: "Linux", Arch: "x86_64", ZoneName: "UTC", ServerTime: time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC), TrivySHA: asset.BinarySHA256, TrivyLibStat: "0:0 755", TrivyBinStat: "0:0 755", TrivyDirStat: wantPrivateDir, NodeTrivyDirStat: wantPrivateDir}
}

func TestTrivyRepairsMatchingInstallation(t *testing.T) {
	for _, node := range []bool{false, true} {
		for _, drift := range []struct{ name, lib, bin string }{
			{"file mode", "0:0 755", "0:0 644"},
			{"file mode 0", "0:0 755", "0:0 0"},
			{"file mode 77", "0:0 755", "0:0 77"},
			{"file mode 700", "0:0 755", "0:0 700"},
			{"directory mode 0", "0:0 0", "0:0 755"},
			{"directory mode 77", "0:0 77", "0:0 755"},
			{"directory mode 700", "0:0 700", "0:0 755"},
			{"file owner", "0:0 755", "1000:0 755"},
			{"directory mode", "0:0 777", "0:0 755"},
			{"directory owner", "1000:0 755", "0:0 755"},
			{"combined drift and private directory", "1000:1000 2777", "1000:1000 4755"},
		} {
			for _, dry := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s node=%v dry=%v", drift.name, node, dry), func(t *testing.T) {
					f := currentTrivyFacts(t)
					f.TrivyLibStat, f.TrivyBinStat = drift.lib, drift.bin
					if strings.HasPrefix(drift.name, "combined") {
						f.TrivyDirStat, f.NodeTrivyDirStat = "", ""
					}
					beforeSHA := f.TrivySHA
					r := &trivyScriptRunner{target: "fixture", installed: "pinned"}
					s := &Session{R: r, F: f, DryRun: dry, Log: NewCommandLog(io.Discard), configRead: true, Opts: Options{Trivy: TrivyChoice{Enable: true}}}
					if node {
						s.Opts.AgentServer = "agent"
					}
					status, detail, err := trivyStep(t.Context(), s)
					want := StatusChanged
					if dry {
						want = StatusWouldChange
					}
					if err != nil || status != want || !strings.Contains(detail, "permissions") || !strings.Contains(detail, "daily at 02:00 UTC") {
						t.Fatalf("repair status=%q detail=%q error=%v", status, detail, err)
					}
					if r.downloadCount != 0 || r.installed != "pinned" || f.TrivySHA != beforeSHA {
						t.Fatal("metadata repair fetched or changed bytes")
					}
					if dry {
						if len(r.scripts) != 0 || f.TrivyLibStat != drift.lib || f.TrivyBinStat != drift.bin {
							t.Fatal("dry run changed installation state")
						}
						return
					}
					if r.repairCount != 1 || f.TrivyLibStat != "0:0 755" || f.TrivyBinStat != "0:0 755" {
						t.Fatalf("repair did not converge: repairs=%d lib=%q bin=%q", r.repairCount, f.TrivyLibStat, f.TrivyBinStat)
					}
					status, _, err = trivyStep(t.Context(), s)
					if err != nil || status != StatusOK || r.repairCount != 1 {
						t.Fatalf("repeat repair status=%q err=%v count=%d", status, err, r.repairCount)
					}
				})
			}
		}
	}
	t.Run("failed repair keeps cached evidence", func(t *testing.T) {
		f := currentTrivyFacts(t)
		f.TrivyBinStat = "0:0 644"
		r := &trivyScriptRunner{target: "fixture", failRepair: true}
		if _, _, err := trivyStep(t.Context(), &Session{R: r, F: f, configRead: true, Opts: Options{Trivy: TrivyChoice{Enable: true}}}); err == nil || f.TrivyBinStat != "0:0 644" {
			t.Fatalf("failed repair error=%v stat=%q", err, f.TrivyBinStat)
		}
	})
}

func TestTrivyRefusesUnsafeInstallation(t *testing.T) {
	for _, tc := range []struct{ lib, bin, message string }{
		{"unsafe", "0:0 755", "trivy install directory is not a regular directory"},
		{"0:0 755", "unsafe", "trivy destination is not a regular file"},
		{"unknown", "unknown", "could not verify trivy installation metadata"},
		{"0:0 755", "unknown", "could not verify trivy installation metadata"},
		{"garbage", "0:0 755", "could not verify trivy installation metadata"},
	} {
		for _, dry := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%s dry=%v", tc.lib, tc.bin, dry), func(t *testing.T) {
				f := currentTrivyFacts(t)
				f.TrivyLibStat, f.TrivyBinStat = tc.lib, tc.bin
				r := &trivyScriptRunner{target: "fixture"}
				_, _, err := trivyStep(t.Context(), &Session{R: r, F: f, DryRun: dry, Log: NewCommandLog(io.Discard), configRead: true, Opts: Options{Trivy: TrivyChoice{Enable: true}}})
				if err == nil || err.Error() != tc.message || len(r.scripts) != 0 {
					t.Fatalf("unsafe installation error=%v scripts=%d", err, len(r.scripts))
				}
			})
		}
	}
}

func TestProbeTrivyInstallPaths(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux service scripts and coreutils")
	}
	for _, kind := range []string{"normal", "missing", "linked directory", "dangling directory", "file directory", "linked file", "dangling file", "directory file", "failed stat"} {
		t.Run(kind, func(t *testing.T) {
			root, tools := shellFixture(t)
			lib, good := filepath.Join(root, "lib"), filepath.Join(root, "good")
			if err := os.Mkdir(good, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(good, "trivy"), []byte("pinned"), 0o755); err != nil {
				t.Fatal(err)
			}
			wantLib, wantBin := fmt.Sprintf("%d:%d 755", os.Getuid(), os.Getgid()), fmt.Sprintf("%d:%d 755", os.Getuid(), os.Getgid())
			switch kind {
			case "missing":
				wantLib, wantBin = "absent", "absent"
			case "linked directory", "dangling directory":
				target := good
				if kind == "dangling directory" {
					target += "-absent"
				}
				if err := os.Symlink(target, lib); err != nil {
					t.Fatal(err)
				}
				wantLib, wantBin = "unsafe", "unknown"
			case "file directory":
				if err := os.WriteFile(lib, []byte("file"), 0o600); err != nil {
					t.Fatal(err)
				}
				wantLib, wantBin = "unsafe", "unknown"
			default:
				if err := os.Mkdir(lib, 0o755); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "linked file", "dangling file":
					target := filepath.Join(good, "trivy")
					if kind == "dangling file" {
						target += "-absent"
					}
					if err := os.Symlink(target, filepath.Join(lib, "trivy")); err != nil {
						t.Fatal(err)
					}
					wantBin = "unsafe"
				case "directory file":
					if err := os.Mkdir(filepath.Join(lib, "trivy"), 0o755); err != nil {
						t.Fatal(err)
					}
					wantBin = "unsafe"
				default:
					if err := os.WriteFile(filepath.Join(lib, "trivy"), []byte("pinned"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			if kind == "failed stat" {
				shellTool(t, tools, "stat", "exit 1")
				wantLib, wantBin = "unknown", "unknown"
			}
			calls := filepath.Join(root, "hash-calls")
			shellTool(t, tools, "sha256sum", `echo hash >> `+shellQuote(calls)+`; exec /usr/bin/sha256sum "$@"`)
			script := probeCommand("p5net")
			start := strings.Index(script, trivyLibDir)
			start = strings.LastIndex(script[:start], "\n") + 1
			end := strings.Index(script[start:], "\ntd=") + start
			script = strings.ReplaceAll(script[start:end], trivyLibDir, lib) + "\nexit 0\n"
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("probe error=%v output=%q", err, out)
			}
			f := ParseFacts(string(out))
			if f.TrivyLibStat != wantLib || f.TrivyBinStat != wantBin {
				t.Errorf("probe metadata %q/%q; want %q/%q; output=%q", f.TrivyLibStat, f.TrivyBinStat, wantLib, wantBin, out)
			}
			if kind == "normal" {
				if f.TrivySHA != sha256Hex([]byte("pinned")) {
					t.Error("normal file was not hashed")
				}
			} else if f.TrivySHA != "" {
				t.Errorf("unsafe or missing installation supplied hash %q", f.TrivySHA)
			}
			if kind != "normal" {
				if _, err := os.Stat(calls); !os.IsNotExist(err) {
					t.Errorf("probe hashed an unverified installation: %v", err)
				}
			}
		})
	}
}
