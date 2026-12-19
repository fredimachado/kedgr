package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
)

func TestUsageRefusalsPrintTheUsageLine(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "missing"))
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Chdir(t.TempDir())

	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()

	cfg := filepath.Join(t.TempDir(), "config.json")
	data := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(agentclient.ConfigEnv, cfg)

	for _, tc := range []struct {
		name    string
		args    []string
		refusal string
		usage   string
	}{
		{
			name:    "context current without selector",
			args:    []string{"context", "current"},
			refusal: "valid environment and project selectors required",
			usage:   "usage: " + contextCurrentSyntax,
		},
		{
			name:    "config show with --context",
			args:    []string{"config", "show", "--context", "demo/dev"},
			refusal: "--context is not a flag of config show",
			usage:   "usage: kedgr config show [flags]",
		},
		{
			name:    "read unknown flag",
			args:    []string{"ps", "-e", "dev", "--bogus"},
			refusal: "unknown flag --bogus",
			usage:   "usage: kedgr ps [flags]",
		},
		{
			name:    "read context unknown flag",
			args:    []string{"ps", "--context", "demo/dev", "--tail", "5"},
			refusal: "unknown flag --tail",
			usage:   "usage: kedgr ps [flags]",
		},
		{
			name:    "deploy unknown flag",
			args:    []string{"deploy", "-e", "dev", "--bogus"},
			refusal: "unknown flag --bogus",
			usage:   "usage: kedgr deploy [APP] [flags]",
		},
		{
			name:    "refused change flag",
			args:    []string{"approve", "ap1", "-e", "dev", "--dry-run"},
			refusal: "--dry-run is not a flag of approve",
			usage:   "usage: kedgr approve ID [flags]",
		},
		{
			name:    "change help refused flag",
			args:    []string{"config", "show", "--help", "--dry-run"},
			refusal: "--dry-run is not a flag of config",
			usage:   "usage: kedgr config show [flags]",
		},
		{
			name:    "manual help unknown flag",
			args:    []string{"docs", "--help", "--bogus"},
			refusal: "unknown flag --bogus",
			usage:   "usage: kedgr docs [SECTION]",
		},
		{
			name:    "docs unknown flag",
			args:    []string{"docs", "--bogus"},
			refusal: "unknown flag --bogus",
			usage:   "usage: kedgr docs [SECTION]",
		},
		{
			name:    "config schema refused flag",
			args:    []string{"config", "schema", "--bogus"},
			refusal: "--bogus is not a flag of config schema",
			usage:   "usage: kedgr config schema [flags]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls.Store(0)
			code, out, errs := runCLI(tc.args...)
			if code != 2 {
				t.Errorf("exit %d, want 2 (stdout %q, stderr %q)", code, out, errs)
			}
			if out != "" {
				t.Errorf("stdout %q, want empty", out)
			}
			if !strings.Contains(errs, tc.refusal) {
				t.Errorf("stderr %q missing refusal %q", errs, tc.refusal)
			}
			if !strings.Contains(errs, tc.usage) {
				t.Errorf("stderr %q missing usage line %q", errs, tc.usage)
			}
			if n := calls.Load(); n != 0 {
				t.Errorf("agent received %d requests, want 0", n)
			}
		})
	}
}
