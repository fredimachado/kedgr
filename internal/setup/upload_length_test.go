package setup

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// uploadLengthEqNum is the expected-byte count after wc -c in an upload script.
var uploadLengthEqNum = regexp.MustCompile(`\$\(wc -c <[^)]+\)" -eq (\d+)`)

func expectedUploadBytes(script string) (int, bool) {
	m := uploadLengthEqNum.FindStringSubmatch(script)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

// checkedUploadWrites are the stdin uploads that refuse a short file by comparing wc -c to a caller-supplied length.
var checkedUploadWrites = []struct {
	name  string
	match func(script string) bool
}{
	{"agent unit", func(s string) bool { return strings.Contains(s, "mktemp "+unitPath+".XXXXXX") }},
	{"agent config", func(s string) bool { return strings.Contains(s, "cat > "+configPath+".new") }},
	{"node unit", func(s string) bool { return strings.Contains(s, "mktemp "+nodeUnitPath+".XXXXXX") }},
}

func assertUploadLengthsMatchStdin(t *testing.T, calls []call, want ...string) {
	t.Helper()
	found := map[string]bool{}
	for _, c := range calls {
		if len(c.stdin) == 0 {
			continue
		}
		for _, w := range checkedUploadWrites {
			if !w.match(c.script) {
				continue
			}
			found[w.name] = true
			n, ok := expectedUploadBytes(c.script)
			if !ok {
				t.Errorf("%s: script has no length check:\n%s", w.name, c.script)
				continue
			}
			if n != len(c.stdin) {
				t.Errorf("%s: length check -eq %d, but stdin has %d bytes", w.name, n, len(c.stdin))
			}
		}
	}
	for _, name := range want {
		if !found[name] {
			t.Errorf("no %s upload with stdin was sent", name)
		}
	}
}

func TestAgentInstallUploadLengthsMatchStdin(t *testing.T) {
	exe := elfFile(t, emX86)
	f := freshAgentServer(t)
	got, ok := runSteps(agentSession(t, f, exe, false, nil))
	if !ok {
		t.Fatalf("setup failed: %s", statuses(got))
	}
	assertUploadLengthsMatchStdin(t, f.calls, "agent unit", "agent config")
}

func TestUnitScriptRefusesShortUpload(t *testing.T) {
	full := "Unit=complete\n"
	for _, truncated := range []bool{true, false} {
		t.Run(map[bool]string{true: "short", false: "complete"}[truncated], func(t *testing.T) {
			dir, tools := shellFixture(t)
			unit := filepath.Join(dir, "kedgr.service")
			if err := os.WriteFile(unit, []byte("old-unit"), 0o644); err != nil {
				t.Fatal(err)
			}
			shellTool(t, tools, "systemctl", `[ "$*" = daemon-reload ] || exit 1; echo reloaded > "$CALLS"`)
			script := strings.ReplaceAll(unitScript(len(full)), unitPath, unit)
			input := full
			if truncated {
				input = full[:len(full)-1]
			}
			err := runShell(t, script, input, tools, dir)
			if (err != nil) != truncated {
				t.Fatalf("run error = %v, truncated=%v", err, truncated)
			}
			got, err := os.ReadFile(unit)
			if err != nil {
				t.Fatal(err)
			}
			want := "old-unit"
			if !truncated {
				want = full
			}
			if string(got) != want {
				t.Fatalf("unit = %q, want %q", got, want)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if strings.Contains(string(calls), "reloaded") == truncated {
				t.Fatalf("daemon-reload calls = %q", calls)
			}
			leftovers, err := filepath.Glob(unit + ".*")
			if err != nil || len(leftovers) != 0 {
				t.Fatalf("temporary files left: %v, %v", leftovers, err)
			}
		})
	}
}

func TestConfigWriteScriptRefusesShortUpload(t *testing.T) {
	full := "{\"listen\":\"127.0.0.1:7710\"}\n"
	for _, truncated := range []bool{true, false} {
		t.Run(map[bool]string{true: "short", false: "complete"}[truncated], func(t *testing.T) {
			dir, tools := shellFixture(t)
			cfgDir := filepath.Join(dir, "kedgr")
			if err := os.Mkdir(cfgDir, 0o750); err != nil {
				t.Fatal(err)
			}
			live := filepath.Join(cfgDir, "agent.json")
			staged := live + ".new"
			if err := os.WriteFile(live, []byte("live-config"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(staged, []byte("previous-staged"), 0o600); err != nil {
				t.Fatal(err)
			}
			shellTool(t, tools, "install", `[ "$1" = -d ] || exit 1; while [ $# -gt 1 ]; do shift; done; mkdir -p "$1"`)
			shellTool(t, tools, "chown", `exit 0`)
			script := strings.NewReplacer(configPath, live, agentConfigDir, cfgDir).Replace(configWriteScript(len(full)))
			input := full
			if truncated {
				input = full[:len(full)-1]
			}
			err := runShell(t, script, input, tools, dir)
			if (err != nil) != truncated {
				t.Fatalf("run error = %v, truncated=%v", err, truncated)
			}
			gotLive, err := os.ReadFile(live)
			if err != nil || string(gotLive) != "live-config" {
				t.Fatalf("live config = %q, %v", gotLive, err)
			}
			gotNew, err := os.ReadFile(staged)
			if truncated {
				if !os.IsNotExist(err) {
					t.Fatalf("short upload left staged config %q, %v", gotNew, err)
				}
				return
			}
			if err != nil || string(gotNew) != full {
				t.Fatalf("staged config = %q, %v", gotNew, err)
			}
		})
	}
}

func TestNodeUnitWriteScriptRefusesShortUpload(t *testing.T) {
	full := "Unit=node-complete\n"
	for _, truncated := range []bool{true, false} {
		t.Run(map[bool]string{true: "short", false: "complete"}[truncated], func(t *testing.T) {
			dir, tools := shellFixture(t)
			unit := filepath.Join(dir, "kedgr-node.service")
			if err := os.WriteFile(unit, []byte("old-node-unit"), 0o644); err != nil {
				t.Fatal(err)
			}
			shellTool(t, tools, "systemctl", `[ "$*" = daemon-reload ] || exit 1; echo reloaded > "$CALLS"`)
			script := strings.ReplaceAll(nodeUnitWriteScript(len(full)), nodeUnitPath, unit)
			input := full
			if truncated {
				input = full[:len(full)-1]
			}
			err := runShell(t, script, input, tools, dir)
			if (err != nil) != truncated {
				t.Fatalf("run error = %v, truncated=%v", err, truncated)
			}
			got, err := os.ReadFile(unit)
			if err != nil {
				t.Fatal(err)
			}
			want := "old-node-unit"
			if !truncated {
				want = full
			}
			if string(got) != want {
				t.Fatalf("unit = %q, want %q", got, want)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if strings.Contains(string(calls), "reloaded") == truncated {
				t.Fatalf("daemon-reload calls = %q", calls)
			}
			leftovers, err := filepath.Glob(unit + ".*")
			if err != nil || len(leftovers) != 0 {
				t.Fatalf("temporary files left: %v, %v", leftovers, err)
			}
		})
	}
}

func TestNodeConfigWriteScriptChecksEveryLength(t *testing.T) {
	for _, n := range []int{0, 17} {
		script := nodeConfigWriteScript(n)
		if got, ok := expectedUploadBytes(script); !ok || got != n {
			t.Errorf("nodeConfigWriteScript(%d) checks %d, %v:\n%s", n, got, ok, script)
		}
	}
}
