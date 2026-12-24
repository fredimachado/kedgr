package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/scope"
)

func TestEmptyConfigFlagIsRefused(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "missing"))

	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()

	cfg := filepath.Join(t.TempDir(), "config.json")
	data := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	dir := validateDir(t, "project: demo\nnetwork: demonet\napps:\n  api:\n    kind: image\n    image: ghcr.io/acme/api\n    roles:\n      web:\n        replicas: 1\n", "")
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv(agentclient.ConfigEnv, cfg)
	t.Setenv(agentclient.EnvironmentEnv, "")

	for _, tc := range []struct {
		name  string
		args  []string
		usage string
		stdin string
	}{
		{
			name:  "deploy",
			args:  []string{"deploy", "-e", "dev", "--config", ""},
			usage: "usage: kedgr deploy [APP] [flags]",
		},
		{
			name:  "deploy with context",
			args:  []string{"deploy", "--context", "demo/dev", "--config", ""},
			usage: deployContextUsage,
		},
		{
			name:  "ps",
			args:  []string{"ps", "-e", "dev", "--config", ""},
			usage: "usage: kedgr ps [flags]",
		},
		{
			name:  "ps with context",
			args:  []string{"ps", "--context", "demo/dev", "--config", ""},
			usage: "usage: kedgr ps [flags]",
		},
		{
			name:  "context current",
			args:  []string{"context", "current", "-e", "dev", "--config", ""},
			usage: "usage: " + contextCurrentSyntax,
		},
		{
			name:  "context current with context",
			args:  []string{"context", "current", "--context", "demo/dev", "--config", ""},
			usage: "usage: " + contextCurrentSyntax,
		},
		{
			name:  "context list",
			args:  []string{"context", "list", "--config", ""},
			usage: "usage: " + contextListSyntax,
		},
		{
			name:  "secret set",
			args:  []string{"secret", "set", "DB_URL", "-e", "dev", "--config", ""},
			usage: "usage: kedgr secret set NAME [flags]",
			stdin: "secret-value\n",
		},
		{
			name:  "config validate with context",
			args:  []string{"config", "validate", "--context", "demo/dev", "--config", ""},
			usage: "usage: kedgr config validate [flags]",
		},
		{
			name:  "cloudflare status",
			args:  []string{"cloudflare", "status", "-e", "dev", "--config", ""},
			usage: "usage: " + cloudflareStatusSyntax,
		},
		{
			name:  "cloudflare connect",
			args:  []string{"cloudflare", "connect", "-e", "dev", "--config", ""},
			usage: "usage: " + cloudflareConnectSyntax,
		},
		{
			name:  "setup",
			args:  []string{"setup", "-e", "dev", "--local", "--config", ""},
			usage: setupUsage,
		},
		{
			name:  "migrate",
			args:  []string{"migrate", "-e", "dev", "--host", "ops@server", "--config", ""},
			usage: migrateUsage,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls.Store(0)
			if tc.stdin != "" {
				withStdin(t, tc.stdin)
			}
			code, out, errs := runCLI(tc.args...)
			if code != 2 {
				t.Errorf("exit %d, want 2 (stdout %q, stderr %q)", code, out, errs)
			}
			if out != "" {
				t.Errorf("stdout %q, want empty", out)
			}
			if !strings.Contains(errs, "--config requires a file") {
				t.Errorf("stderr %q missing refusal", errs)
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
			usage:   "usage: kedgr docs [SECTION|KEY]",
		},
		{
			name:    "docs unknown flag",
			args:    []string{"docs", "--bogus"},
			refusal: "unknown flag --bogus",
			usage:   "usage: kedgr docs [SECTION|KEY]",
		},
		{
			name:    "config schema refused flag",
			args:    []string{"config", "schema", "--bogus"},
			refusal: "--bogus is not a flag of config schema",
			usage:   "usage: kedgr config schema [flags]",
		},
		{
			name:    "unknown top-level command",
			args:    []string{"nosuch"},
			refusal: "unknown command nosuch",
			usage:   "usage: kedgr <" + strings.Join(publicCommands, "|") + ">",
		},
		{
			name:    "deploy help with trailing args",
			args:    []string{"deploy", "--help", "--", "unexpected"},
			refusal: "this command accepts no arguments after --",
			usage:   "usage: kedgr deploy [APP] [flags]",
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

func TestAMissingAppIsRefusedBeforeTheConfigurationIsRead(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Chdir(t.TempDir())
	missing := filepath.Join(t.TempDir(), "missing.json")
	t.Setenv(agentclient.ConfigEnv, missing)

	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"describe", "-e", "dev"}, []string{"describe requires an app\n", "usage: kedgr describe APP [flags]\n"}},
		{[]string{"describe", "-e", "dev", "--config", missing}, []string{"describe requires an app\n", "usage: kedgr describe APP [flags]\n"}},
		{[]string{"describe", "api", "web", "-e", "dev"}, []string{"describe requires an app\n", "usage: kedgr describe APP [flags]\n"}},
		{[]string{"logs", "-e", "dev"}, []string{"usage: kedgr logs APP [flags]\n"}},
		{[]string{"logs", "-e", "dev", "--config", missing}, []string{"usage: kedgr logs APP [flags]\n"}},
		// An empty shell variable gives an empty word.
		{[]string{"describe", "", "-e", "dev"}, []string{"describe requires an app\n", "usage: kedgr describe APP [flags]\n"}},
		{[]string{"describe", "", "-e", "dev", "--json"}, []string{"describe requires an app\n", "usage: kedgr describe APP [flags]\n"}},
		{[]string{"logs", "", "-e", "dev"}, []string{"usage: kedgr logs APP [flags]\n"}},
		{[]string{"logs", "", "-e", "dev", "--json"}, []string{"usage: kedgr logs APP [flags]\n"}},
	} {
		code, out, errs := runCLI(tc.args...)
		if code != 2 || out != "" || errs != strings.Join(tc.want, "") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q, want exit 2 and %q", tc.args, code, out, errs, strings.Join(tc.want, ""))
		}
	}
}

func TestAliasEmptyConfigRefusedBeforeBrokenManifest(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "missing"))
	t.Setenv(agentclient.EnvironmentEnv, "")

	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()

	cfg := filepath.Join(t.TempDir(), "config.json")
	data := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(agentclient.ConfigEnv, cfg)

	brokenDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(brokenDir, "kedgr.yml"), []byte("broken: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(brokenDir)

	code, out, errs := runCLI("myalias", "-e", "dev", "--config", "")
	wantUsage := "usage: kedgr <" + strings.Join(publicCommands, "|") + ">"
	if code != 2 || out != "" || !strings.Contains(errs, "--config requires a file") || !strings.Contains(errs, wantUsage) {
		t.Fatalf("broken manifest masked empty --config: exit %d stdout %q stderr %q", code, out, errs)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("agent received %d requests, want 0", n)
	}

	// An invalid alias definition in a readable manifest still exits 1 with its alias error.
	badAliasDir := t.TempDir()
	badAliasManifest := "project: demo\nnetwork: demonet\napps:\n  api:\n    kind: image\n    image: ghcr.io/acme/api\n    roles:\n      web:\n        replicas: 1\naliases:\n  bad: setup -e dev\n"
	if err := os.WriteFile(filepath.Join(badAliasDir, "kedgr.yml"), []byte(badAliasManifest), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(badAliasDir)
	code, out, errs = runCLI("bad", "-e", "dev")
	if code != 1 || out != "" || !strings.Contains(errs, "alias bad:") || strings.Contains(errs, "usage: ") {
		t.Fatalf("invalid alias definition: exit %d stdout %q stderr %q", code, out, errs)
	}
}

func TestEveryPublicCommandUsageRefusalPrintsUsage(t *testing.T) {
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

	for _, cmd := range publicCommands {
		t.Run(cmd, func(t *testing.T) {
			calls.Store(0)
			code, out, errs := runCLI(cmd, "--definitely-not-a-flag")
			if code != 2 {
				t.Errorf("exit %d, want 2 (stdout %q, stderr %q)", code, out, errs)
			}
			if out != "" {
				t.Errorf("stdout %q, want empty", out)
			}
			hasUsage := false
			for line := range strings.SplitSeq(errs, "\n") {
				if strings.HasPrefix(line, "usage: ") {
					hasUsage = true
					break
				}
			}
			if !hasUsage {
				t.Errorf("stderr %q has no line starting with \"usage: \"", errs)
			}
			if n := calls.Load(); n != 0 {
				t.Errorf("agent received %d requests, want 0", n)
			}
		})
	}
}

func TestMigrateSessionOptionsPreservesCLIConfigGiven(t *testing.T) {
	cmd := migrateCommand{f: migrateFlags{config: "/tmp/cfg.json", configGiven: true}}
	opts := migrateSessionOptions(cmd, scope.ID{Project: "demo", Environment: "dev"}, migrateSourceEntry{}, api.HandoffStatus{}, "")
	if opts.CLIConfig != "/tmp/cfg.json" || !opts.CLIConfigGiven {
		t.Fatalf("got CLIConfig=%q CLIConfigGiven=%t, want /tmp/cfg.json and true", opts.CLIConfig, opts.CLIConfigGiven)
	}
}
