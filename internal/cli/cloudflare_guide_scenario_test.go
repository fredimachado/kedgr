package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func cloudflareScenarioFunction(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("scenario shell functions run on Linux")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "test", "e2e", "scenarios", "139-cloudflare-guided.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, "\n"+name+"() {")
	if start < 0 {
		t.Fatalf("scenario function %s not found", name)
	}
	text = text[start+1:]
	end := strings.Index(text, "\n}")
	if end < 0 {
		t.Fatalf("scenario function %s has no end", name)
	}
	return text[:end+2] + "\n"
}

func TestCloudflareGuideScenarioInteractiveCI(t *testing.T) {
	guide := cloudflareScenarioFunction(t, "guide")
	dir := t.TempDir()
	driver := filepath.Join(dir, "driver")
	if err := os.WriteFile(driver, []byte("#!/bin/bash\nprintf '%s' \"${CI-unset}\" > \"$OBSERVED_CI\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	observed := filepath.Join(dir, "ci")
	script := "work=$TEST_DIR\nLOG=$TEST_DIR\nENVN=fixture\nPROJECT=fixture\ncfg=fixture\nCF_CLI_BIN=fixture\nTUI_BIN=$TEST_DRIVER\n" + guide + "guide fixture signin fixture\n"
	cmd := exec.Command("/bin/bash")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(), "CI=true", "TEST_DIR="+dir, "TEST_DRIVER="+driver, "OBSERVED_CI="+observed)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run simulated interactive guide: %v, %s", err, out)
	}
	got, err := os.ReadFile(observed)
	if err != nil || len(got) != 0 {
		t.Fatalf("simulated interactive CLI inherited CI=%q: %v", got, err)
	}
}

func TestCloudflareGuideScenarioCleanupPreservesFailure(t *testing.T) {
	cleanup := cloudflareScenarioFunction(t, "cleanup")
	for _, tc := range []struct {
		name    string
		status  int
		changed bool
	}{
		{"success", 0, true}, {"failure", 37, true}, {"before-agent-stop", 37, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := ""
			if tc.changed {
				changed = "1"
			}
			script := "stop_agent() { echo stop >>\"$CLEANUP_EVENTS\"; }\nstart_agent() { echo start >>\"$CLEANUP_EVENTS\"; }\ncp() { echo restore >>\"$CLEANUP_EVENTS\"; }\nrm() { echo remove >>\"$CLEANUP_EVENTS\"; }\nfake_started=\nstarted=\nwork=fixture\nRUN=fixture\n" + fmt.Sprintf("agent_changed=%q\n", changed) + cleanup + fmt.Sprintf("trap cleanup EXIT\nexit %d\n", tc.status)
			cmd := exec.Command("/bin/bash")
			cmd.Stdin = strings.NewReader(script)
			events := filepath.Join(t.TempDir(), "events")
			cmd.Env = append(os.Environ(), "CLEANUP_EVENTS="+events)
			out, err := cmd.CombinedOutput()
			status := 0
			if err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					status = exit.ExitCode()
				} else {
					t.Fatal(err)
				}
			}
			if len(out) != 0 {
				t.Fatalf("unexpected cleanup diagnostic: %s", out)
			}
			data, err := os.ReadFile(events)
			if err != nil {
				t.Fatal(err)
			}
			calls := strings.Fields(string(data))
			want := []string{"remove"}
			if tc.changed {
				want = []string{"stop", "restore", "remove"}
				if tc.status == 0 {
					want = []string{"stop", "restore", "start", "remove"}
				}
			}
			if status != tc.status || strings.Join(calls, ",") != strings.Join(want, ",") {
				t.Fatalf("cleanup exit %d calls %v; want exit %d calls %v", status, calls, tc.status, want)
			}
		})
	}
}
