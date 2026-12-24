package setup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type nodeShellRunner struct {
	tools string
	paths *strings.Replacer
}

func (r nodeShellRunner) Target() string { return "shell fixture" }
func (r nodeShellRunner) Run(ctx context.Context, script string, _ io.Reader) (Result, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", r.paths.Replace(script))
	cmd.Env = append(os.Environ(), "PATH="+r.tools+":"+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Code: exit.ExitCode()}, nil
	}
	return Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, err
}

func TestNodeProbeReportsAServiceOlderThanItsFiles(t *testing.T) {
	const stamp = "Mon 2026-12-07 06:07:33 UTC"
	started := time.Date(2026, 12, 7, 6, 7, 33, 0, time.UTC).Unix()
	// Far enough ahead to be newer than whatever date answers for a bad timestamp.
	const later = int64(4102444800)
	before := started - 1
	for _, tc := range []struct {
		name, active, stamp string
		// Change times of the binary, node.json and the unit; 0 makes stat fail.
		changed [3]int64
		stale   bool
	}{
		{"started after every change", "active", stamp, [3]int64{before, before, before}, false},
		{"started in the same second", "active", stamp, [3]int64{started, started, started}, false},
		{"binary changed since", "active", stamp, [3]int64{started + 1, before, before}, true},
		{"node.json changed since", "active", stamp, [3]int64{before, started + 1, before}, true},
		{"unit changed since", "active", stamp, [3]int64{before, before, started + 1}, true},
		{"not running", "inactive", stamp, [3]int64{later, later, later}, false},
		{"no timestamp", "active", "", [3]int64{later, later, later}, false},
		{"unparsable timestamp", "active", "n/a", [3]int64{later, later, later}, false},
		{"no answer from stat", "active", stamp, [3]int64{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, tools := shellFixture(t)
			bin, cfg, unit := filepath.Join(dir, "kedgr"), filepath.Join(dir, "node.json"), filepath.Join(dir, "kedgr-node.service")
			for i, path := range []string{bin, cfg, unit} {
				if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
				if tc.changed[i] == 0 {
					continue
				}
				if err := os.WriteFile(path+".ctime", []byte(strconv.FormatInt(tc.changed[i], 10)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// A test cannot set a change time, so stat answers it from a file beside each path.
			shellTool(t, tools, "stat", `if [ "$2" = %Z ]; then cat "$3.ctime"; else echo 'root:kedgr 640'; fi`)
			shellTool(t, tools, "systemctl", `case "$1" in
is-active) echo `+tc.active+` ;;
is-enabled) echo enabled ;;
show) [ "$*" = 'show -p ExecMainStartTimestamp kedgr-node' ] && [ "$TZ $LC_ALL" = 'UTC C' ] && echo 'ExecMainStartTimestamp=`+tc.stamp+`' ;;
esac`)
			r := nodeShellRunner{tools, strings.NewReplacer(binPath, bin, nodeConfigPath, cfg, nodeUnitPath, unit)}
			st, err := probeNodeBox(t.Context(), r)
			if err != nil {
				t.Fatal(err)
			}
			if st.stale != tc.stale {
				t.Errorf("stale = %v, want %v", st.stale, tc.stale)
			}
		})
	}
}
