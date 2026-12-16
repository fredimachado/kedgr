package setup

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type nodeRollbackFixture struct{ dir, tools, bin, cfg, seen, expected string }

func newNodeRollbackFixture(t *testing.T, previous string) nodeRollbackFixture {
	t.Helper()
	dir, tools := shellFixture(t)
	f := nodeRollbackFixture{dir, tools, filepath.Join(dir, "kedgr"), filepath.Join(dir, "node.json"), filepath.Join(dir, "seen"), filepath.Join(dir, "expected")}
	for path, content := range map[string]string{f.bin: "candidate-bin", f.bin + ".prev": "previous-bin", f.cfg: "candidate-config", f.expected: previous} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Ownership needs root on a real host. Check the requested owner without changing this user's fixture ownership.
	shellTool(t, tools, "chown", `[ "$1" = root:kedgr ] || exit 1; printf '%s\n' "$*" > "$SEEN.owner"`)
	shellTool(t, tools, "install", `[ "$*" = "-d -o root -g kedgr -m 0750 $DIR" ] || exit 1; mkdir -p "$DIR"`)
	shellTool(t, tools, "mv", `if [ "$2" = "$BIN.prev" ]; then cmp -s "$EXPECTED" "$CFG" || exit 1; fi; exec /bin/mv "$@"`)
	shellTool(t, tools, "systemctl", `[ "$*" = 'restart kedgr-node' ] || exit 1; cat "$BIN" > "$SEEN"; printf '\n' >> "$SEEN"; cat "$CFG" >> "$SEEN"`)
	return f
}

func (f nodeRollbackFixture) run(t *testing.T, script, input string) error {
	t.Helper()
	script = strings.NewReplacer(nodeConfigPath, f.cfg, "/etc/kedgr", f.dir, binPath, f.bin).Replace(script)
	cmd := exec.Command("sh", "-c", script)
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = append(os.Environ(), "PATH="+f.tools+":"+os.Getenv("PATH"), "DIR="+f.dir, "BIN="+f.bin, "CFG="+f.cfg, "SEEN="+f.seen, "EXPECTED="+f.expected)
	out, err := cmd.CombinedOutput()
	if len(out) != 0 {
		t.Fatalf("writer or recovery printed configuration data: %q", out)
	}
	return err
}

func TestNodeRollbackRestoresExactConfig(t *testing.T) {
	for _, tc := range []struct{ name, previous string }{
		{"omitted defaults and custom Compose", "{\n  \"listen\": \"172.31.250.11:7711\", \"token_digest\": \"" + strings.Repeat("a", 64) + "\",\n  \"compose_command\": [\"podman\", \"compose\"]\n}\n"},
		{"current-main midnight", `{"listen":"172.31.250.11:7711","docker_socket":"/run/custom.sock","token_digest":"` + strings.Repeat("b", 64) + `","trivy":{"hour":0},"server":"api1"}` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := tc.previous
			f := newNodeRollbackFixture(t, previous)
			if err := f.run(t, nodeRollbackScript(len(previous)), previous); err != nil {
				t.Fatalf("rollback failed before the previous files could restart: %v", err)
			}
			seen, err := os.ReadFile(f.seen)
			if err != nil || string(seen) != "previous-bin\n"+previous {
				t.Fatalf("restart saw %q, %v; want previous binary and byte-identical config", seen, err)
			}
			info, err := os.Stat(f.cfg)
			if err != nil || info.Mode().Perm() != 0o640 {
				t.Fatalf("restored config mode: %v, %v", info, err)
			}
			owner, err := os.ReadFile(f.seen + ".owner")
			if err != nil || !strings.HasPrefix(string(owner), "root:kedgr ") {
				t.Fatalf("restored config ownership request = %q, %v", owner, err)
			}
		})
	}
}

type nodeSnapshotRunner struct{ probe, config Result }

func (r nodeSnapshotRunner) Target() string { return "snapshot fixture" }
func (r nodeSnapshotRunner) Run(_ context.Context, script string, _ io.Reader) (Result, error) {
	if script == probeNodeBoxScript {
		return r.probe, nil
	}
	return r.config, nil
}

func TestNodeRollbackRefusesIncompleteConfig(t *testing.T) {
	valid := []byte(`{"listen":"172.31.250.11:7711","token_digest":"` + strings.Repeat("a", 64) + `"}`)
	probe := []byte("node_config=yes\nnode_config_stat=root:kedgr 640\n")
	for _, tc := range []struct {
		name          string
		probe, config Result
	}{
		{"failed probe", Result{Code: 1, Stdout: probe}, Result{Stdout: valid}},
		{"probe stderr", Result{Stdout: probe, Stderr: []byte("failed read")}, Result{Stdout: valid}},
		{"capture-limited probe", Result{Stdout: append(bytes.Repeat([]byte(" "), maxCaptured-len(probe)), probe...)}, Result{Stdout: valid}},
		{"missing presence evidence", Result{Stdout: []byte("node_active=active\n")}, Result{Stdout: valid}},
		{"failed config read", Result{Stdout: probe}, Result{Code: 1, Stdout: valid}},
		{"capture-limited config", Result{Stdout: probe}, Result{Stdout: append(bytes.Repeat([]byte(" "), maxCaptured-len(valid)), valid...)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := probeNodeBox(t.Context(), nodeSnapshotRunner{tc.probe, tc.config})
			if strings.Contains(tc.name, "config") {
				if st.cfg != nil || len(st.configRaw) != 0 {
					t.Fatal("incomplete configuration read was accepted")
				}
			} else if err == nil {
				t.Fatal("incomplete snapshot was accepted")
			}
		})
	}
	for _, rollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "short write", true: "short recovery"}[rollback], func(t *testing.T) {
			f := newNodeRollbackFixture(t, "previous-config")
			script := nodeConfigWriteScript(len("previous-config"))
			if rollback {
				script = nodeRollbackScript(len("previous-config"))
			}
			if err := f.run(t, script, "previous-confi"); err == nil {
				t.Error("short input was accepted")
			}
			cfg, err := os.ReadFile(f.cfg)
			if err != nil || string(cfg) != "candidate-config" {
				t.Errorf("partial input changed config to %q, %v", cfg, err)
			}
			bin, err := os.ReadFile(f.bin)
			if err != nil || string(bin) != "candidate-bin" {
				t.Errorf("incomplete recovery changed executable to %q, %v", bin, err)
			}
			if _, err := os.Stat(f.seen); !os.IsNotExist(err) {
				t.Errorf("incomplete recovery restarted the service: %v", err)
			}
			leftovers, err := filepath.Glob(f.cfg + ".*")
			if err != nil || len(leftovers) != 0 {
				t.Errorf("writer left temporary files: %v, %v", leftovers, err)
			}
		})
	}
}
