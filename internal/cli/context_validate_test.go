package cli

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/credstore/credtest"
)

func validateContextFixture(t *testing.T) (string, string, *credtest.Memory, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	server := countingAgent(calls)
	t.Cleanup(server.Close)
	cfg := ingressCLIConfig(t, server.URL)
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("KEDGR_TEST_TOKEN", "")
	store := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = store
	t.Cleanup(func() { agentclient.TokenStore = old })
	dir := validateDir(t, aliasManifest, "")
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	return cfg, dir, store, calls
}

func contextValidate(t *testing.T, cfg, pair string, extra ...string) (int, string, string) {
	t.Helper()
	args := []string{"config", "validate", "--context", pair, "--config", cfg}
	return runCLI(append(args, extra...)...)
}

func contextWrite(t *testing.T, name, data string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestValidateContextUsesLinkedDirectoryAndOverlay(t *testing.T) {
	cfg, dir, _, _ := validateContextFixture(t)
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	contextWrite(t, cfg, strings.Replace(string(data), `"dev":`, `"prod":{"url":"http://127.0.0.1:1","token_env":"KEDGR_TEST_TOKEN"},"dev":`, 1))
	contextWrite(t, filepath.Join(dir, "kedgr.prod.yml"), "apps:\n  api:\n    roles:\n      web:\n        port: 70000\n")
	t.Setenv("KEDGR_ENV", "invalid/name")
	for _, json := range []bool{false, true} {
		var flags []string
		if json {
			flags = append(flags, "--json")
		}
		code, out, errs := contextValidate(t, cfg, "demo/dev", flags...)
		if code != 0 || errs != "" || (!json && out != "manifest valid\n") || (json && !strings.Contains(out, `"warnings": []`)) {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
		}
	}
	code, out, errs := contextValidate(t, cfg, "demo/prod")
	if code != 1 || out != "" || !strings.Contains(errs, "kedgr.prod.yml:5:9: apps.api.roles.web.port") {
		t.Fatalf("overlay exit %d stdout %q stderr %q", code, out, errs)
	}
}

func TestValidateContextIgnoresAnotherCheckout(t *testing.T) {
	cfg, _, _, _ := validateContextFixture(t)
	parent := t.TempDir()
	dir := filepath.Join(parent, ".kedgr")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	contextWrite(t, filepath.Join(dir, "kedgr.yml"), aliasManifest)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	other := validateDir(t, validateBase, "")
	contextWrite(t, filepath.Join(parent, "kedgr.yml"), validateBase)
	for _, cwd := range []string{other, parent, t.TempDir()} {
		t.Chdir(cwd)
		code, out, errs := contextValidate(t, cfg, "demo/dev")
		if code != 0 || out != "manifest valid\n" || errs != "" {
			t.Fatalf("cwd %s: exit %d stdout %q stderr %q", cwd, code, out, errs)
		}
	}
}

func TestValidateContextUsesExactOverride(t *testing.T) {
	cfg, dir, _, _ := validateContextFixture(t)
	links := filepath.Join(filepath.Dir(cfg), "config.links.json")
	parent := t.TempDir()
	if err := os.Mkdir(filepath.Join(parent, ".kedgr"), 0700); err != nil {
		t.Fatal(err)
	}
	contextWrite(t, filepath.Join(parent, ".kedgr", "kedgr.yml"), aliasManifest)
	wrong := validateDir(t, strings.Replace(aliasManifest, "project: demo", "project: other", 1), "")
	for _, mapping := range []string{"{}", "broken"} {
		contextWrite(t, links, mapping)
		for _, tc := range []struct {
			dir  string
			code int
		}{{dir, 0}, {wrong, 1}, {parent, 1}} {
			code, out, errs := contextValidate(t, cfg, "demo/dev", "--manifest-dir", tc.dir)
			if code != tc.code || (code == 0 && out != "manifest valid\n") || (code == 1 && (!strings.Contains(errs, tc.dir) || strings.Contains(errs, "use context link"))) {
				t.Errorf("override %s exit %d stdout %q stderr %q", tc.dir, code, out, errs)
			}
			got, err := os.ReadFile(links)
			if err != nil || string(got) != mapping {
				t.Fatalf("links changed: %q %v", got, err)
			}
		}
	}
}

func TestValidateContextRequiresConfiguredPair(t *testing.T) {
	cfg, dir, _, _ := validateContextFixture(t)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"orphan": dir, "demo": dir}); err != nil {
		t.Fatal(err)
	}
	for _, pair := range []string{"orphan/dev", "demo/unknown"} {
		code, out, errs := contextValidate(t, cfg, pair)
		if code != 1 || out != "" || !strings.Contains(errs, "no environment") {
			t.Errorf("%s exit %d stdout %q stderr %q", pair, code, out, errs)
		}
	}
	code, out, errs := runCLI("config", "validate", "-e", "dev", "--manifest-dir", dir)
	if code != 0 || out != "manifest valid\n" || errs != "" {
		t.Fatalf("ordinary exit %d stdout %q stderr %q", code, out, errs)
	}
}

func TestValidateContextRefusesStaleLinksOffline(t *testing.T) {
	for _, kind := range []string{"missing directory", "absent manifest", "unreadable base", "invalid base", "wrong project", "missing compose"} {
		t.Run(kind, func(t *testing.T) {
			cfg, dir, store, calls := validateContextFixture(t)
			base := filepath.Join(dir, "kedgr.yml")
			want := "use context link from its checkout"
			switch kind {
			case "missing directory":
				if err := os.Remove(base); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
			case "absent manifest":
				if err := os.Remove(base); err != nil {
					t.Fatal(err)
				}
			case "unreadable base":
				if err := os.Remove(base); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(base, 0700); err != nil {
					t.Fatal(err)
				}
			case "invalid base":
				contextWrite(t, base, validateBase)
				want = "kedgr.yml:9:9: apps.api.roles.web.port"
			case "wrong project":
				contextWrite(t, base, strings.Replace(aliasManifest, "project: demo", "project: other", 1))
			case "missing compose":
				contextWrite(t, base, composeManifest)
				want = "compose file not found"
			}
			code, out, errs := contextValidate(t, cfg, "demo/dev")
			if code != 1 || out != "" || !strings.Contains(errs, want) || store.Calls() != 0 || calls.Load() != 0 {
				t.Fatalf("exit %d stdout %q stderr %q credentials %d requests %d", code, out, errs, store.Calls(), calls.Load())
			}
		})
	}
}

func TestValidateContextNeverReadsCredentials(t *testing.T) {
	cfg, _, store, calls := validateContextFixture(t)
	code, out, errs := contextValidate(t, cfg, "demo/dev")
	if code != 0 || out != "manifest valid\n" || errs != "" || store.Calls() != 0 || calls.Load() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q credentials %d requests %d", code, out, errs, store.Calls(), calls.Load())
	}
}

func TestValidateContextPreservesMinimumVersionDiagnostic(t *testing.T) {
	stampCLI(t, "v0.8.2")
	cfg, dir, store, calls := validateContextFixture(t)
	contextWrite(t, filepath.Join(dir, "kedgr.yml"), minVersionManifest)
	code, out, errs := contextValidate(t, cfg, "demo/dev")
	want := "this manifest needs Kedgr 0.9.0 or newer; this CLI is v0.8.2\n"
	if code != 1 || out != "" || errs != want || store.Calls() != 0 || calls.Load() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q credentials %d requests %d", code, out, errs, store.Calls(), calls.Load())
	}
}

func TestValidateContextFlagsAreScoped(t *testing.T) {
	cfg, _, store, calls := validateContextFixture(t)
	code, out, errs := runCLI("config", "validate", "--config", cfg)
	if code != 2 || out != "" || errs != "--config requires --context for config validate\n" {
		t.Fatalf("profile without context: exit %d stdout %q stderr %q", code, out, errs)
	}
	for _, args := range [][]string{
		{"config", "show", "--context", "demo/dev"},
		{"config", "schema", "--context", "demo/dev"},
		{"deploy", "api", "--context", "demo/dev"},
		{"apply", "--context", "demo/dev"},
		{"config", "validate", "--config", cfg},
		{"config", "validate", "--context", "--"},
		{"config", "validate", "--context", "demo/dev", "--context", "demo/dev"},
		{"config", "validate", "--context", "demo/dev", "-e", "dev"},
		{"config", "validate", "--context", "demo/dev", "--project", "demo"},
		{"config", "validate", "--context", "demo"},
		{"config", "validate", "--context", "demo/dev", "--", "extra"},
	} {
		code, out, errs := runCLI(args...)
		if code != 2 || out != "" || errs == "" {
			t.Errorf("%v exit %d stdout %q stderr %q", args, code, out, errs)
		}
	}
	if store.Calls() != 0 || calls.Load() != 0 {
		t.Fatalf("credentials %d requests %d", store.Calls(), calls.Load())
	}
}

func TestMalformedChangeCommandsRefuseContextBeforeResolution(t *testing.T) {
	cfg, _, store, calls := validateContextFixture(t)
	for _, profile := range []string{t.TempDir(), cfg} {
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"job", "run"}, "usage: job run NAME | job logs NAME [--run ID] | job cancel NAME"},
			{[]string{"job", "logs"}, "usage: job run NAME | job logs NAME [--run ID] | job cancel NAME"},
			{[]string{"backup", "run"}, "usage: backup list [--backup NAME] | backup run NAME"},
			{[]string{"token", "create"}, tokenUsage},
			{[]string{"config", "unknown"}, "config requires show or validate"},
			{[]string{"config", "validate", "extra"}, "config requires show or validate"},
			{[]string{"lock", "unknown"}, "invalid lock command"},
			{[]string{"secret", "unknown"}, "invalid secret command"},
			{[]string{"cancel"}, "usage: cancel OPERATION_ID -e ENV [--dry-run] [--json]"},
			{[]string{"cancel", ""}, "usage: cancel OPERATION_ID -e ENV [--dry-run] [--json]"},
			{[]string{"cancel", "one", "two"}, "usage: cancel OPERATION_ID -e ENV [--dry-run] [--json]"},
			{[]string{"versions"}, "versions requires one app"},
			{[]string{"promote"}, "promote requires one app and one different valid --from environment"},
			{[]string{"deploy", "one", "two"}, "command requires an app"},
			{[]string{"apply", "extra"}, "usage: apply -e ENV [--manifest-dir DIR] [--dry-run] [--json]"},
			{[]string{"rollback"}, "command requires an app"},
			{[]string{"restart"}, "command requires an app"},
			{[]string{"scale"}, "command requires an app"},
			{[]string{"exec"}, "command requires an app"},
			{[]string{"exec", "api"}, "exec requires a command after --"},
			{[]string{"run"}, "command requires an app"},
			{[]string{"run", "api"}, "run requires a command after --"},
			{[]string{"prune", "extra"}, "command requires an app"},
			{[]string{"remove"}, "command requires an app"},
			{[]string{"destroy", "extra"}, "destroy takes no app, and --confirm must name the project and the environment, as project/environment"},
			{[]string{"restore"}, restoreUsage},
			{[]string{"restore", ""}, restoreUsage},
			{[]string{"restore", "key", "--exec", "api"}, restoreUsage},
			{[]string{"wait"}, "command requires an app"},
			{[]string{"history"}, "command requires an app"},
			{[]string{"history", "--diff", "2"}, historyDiffUsage},
			{[]string{"history", "api", "--diff", "2", "bad"}, historyDiffUsage},
			{[]string{"diagnostics"}, "usage: diagnostics OPERATION_ID -e ENV [--json]"},
			{[]string{"diagnostics", ""}, "usage: diagnostics OPERATION_ID -e ENV [--json]"},
			{[]string{"follow"}, "usage: follow REQUEST_ID -e ENV [--json]"},
			{[]string{"audit", "extra"}, "usage: kedgr audit [flags]"},
			{[]string{"state-backup", "extra"}, "state-backup takes no arguments"},
			{[]string{"approvals", "extra"}, "usage: approvals [--all] | approve ID | reject ID [-m REASON]"},
			{[]string{"approve"}, "usage: approvals [--all] | approve ID | reject ID [-m REASON]"},
			{[]string{"approve", ""}, "usage: approvals [--all] | approve ID | reject ID [-m REASON]"},
			{[]string{"reject"}, "usage: approvals [--all] | approve ID | reject ID [-m REASON]"},
			{[]string{"reject", ""}, "usage: approvals [--all] | approve ID | reject ID [-m REASON]"},
		} {
			for _, env := range [][]string{nil, {"-e", "dev"}} {
				args := append(append([]string{}, tc.args...), "--context", "shop/prod", "--config", profile)
				args = append(args, env...)
				code, out, errs := runCLI(args...)
				if code != 2 || out != "" || errs != tc.want+"\n" || store.Calls() != 0 || calls.Load() != 0 {
					t.Errorf("%v exit %d stdout %q stderr %q credentials %d requests %d", args, code, out, errs, store.Calls(), calls.Load())
				}
			}
		}
	}
}
