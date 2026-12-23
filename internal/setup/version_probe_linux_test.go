package setup

import (
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestVersionProbeScript(t *testing.T) {
	// The script's own limits, shortened. The kill still has to come from its --kill-after.
	const shorter = `[ "$1" = --kill-after=1s ] && [ "$2" = 10s ] || exit 90
shift 2
exec /usr/bin/timeout --kill-after=0.1s 1s "$@"`
	for name, tc := range map[string]struct {
		timeout, kedgr string
		version, err   string
	}{
		"answers":              {shorter, `echo "kedgr v1.2.3 linux/amd64"`, "v1.2.3", ""},
		"ends with an error":   {shorter, `echo "kedgr v1.2.3 linux/amd64"; exit 3`, "", ""},
		"hangs":                {shorter, `read -r x < "$BLOCK"`, "", silentAgent},
		"hangs, ignoring TERM": {shorter, `trap '' TERM; read -r x < "$BLOCK"`, "", silentAgent},
		"killed at the limit":  {`[ "$3" != true ] || exit 0; exit 137`, `exit 0`, "", silentAgent},
		"no timeout command":   {"", `echo "kedgr v1.2.3 linux/amd64"`, "", "the timeout command does not work on the server"},
		"unusable timeout":     {`echo "unknown option" >&2; exit 1`, `echo "kedgr v1.2.3 linux/amd64"`, "", "the timeout command does not work on the server: unknown option"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, tools := shellFixture(t)
			block := filepath.Join(dir, "block")
			if err := syscall.Mkfifo(block, 0o600); err != nil {
				t.Fatal(err)
			}
			shellTool(t, tools, "true", "exit 0")
			shellTool(t, tools, "kedgr", tc.kedgr)
			if tc.timeout != "" {
				shellTool(t, tools, "timeout", tc.timeout)
			}
			s := &Session{R: funcRunner{run: func(script string, _ io.Reader) Result {
				// PATH holds only the fixture's tools, so a missing timeout stays missing.
				cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(script, binPath, filepath.Join(tools, "kedgr")))
				cmd.Env = []string{"PATH=" + tools, "BLOCK=" + block}
				stdout, err := cmd.Output()
				var exit *exec.ExitError
				if errors.As(err, &exit) {
					return Result{Stdout: stdout, Stderr: exit.Stderr, Code: exit.ExitCode()}
				}
				if err != nil {
					t.Fatal(err)
				}
				return Result{Stdout: stdout}
			}}}
			version, err := s.serverVersion(t.Context())
			if version != tc.version || (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("version %q, err %v; want %q, %q", version, err, tc.version, tc.err)
			}
		})
	}
}
