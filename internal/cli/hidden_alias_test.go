package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
)

func hiddenAliasWarning(name string) string {
	return "warning: the built-in command " + name + " hides the manifest's alias " + name + ": rename the alias\n"
}

// writeFiles writes the files into dir, making their directories.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBuiltinThatHidesAnAliasWarnsAndRuns(t *testing.T) {
	const base = "project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) []string
	}{
		{"update", func(t *testing.T) []string {
			updateFixture(t)
			return []string{"update", "--check"}
		}},
		{"ps", func(t *testing.T) []string {
			srv, _ := aliasAgent(t)
			return []string{"ps", "-e", "dev", "--config", ingressCLIConfig(t, srv.URL)}
		}},
		{"deploy", func(t *testing.T) []string {
			cfg, _ := planDiffAgent(t, diffPlanBody)
			return []string{"deploy", "api", "--version", "v1", "--dry-run", "-e", "dev", "--config", cfg}
		}},
	} {
		for _, format := range [][]string{nil, {"--json"}} {
			t.Run(strings.Join(append([]string{tc.name}, format...), " "), func(t *testing.T) {
				t.Setenv(agentclient.EnvironmentEnv, "")
				args := append(tc.setup(t), format...)
				t.Chdir(t.TempDir())
				writeFiles(t, ".", map[string]string{"kedgr.yml": base})
				code, out, errs := runCLI(args...)
				if code != 0 || out == "" || strings.Contains(errs, "warning:") {
					t.Fatalf("without the alias: exit %d, stdout %q, stderr %q", code, out, errs)
				}
				writeFiles(t, ".", map[string]string{"kedgr.yml": base + "aliases:\n  " + tc.name + ": deploy api\n"})
				gotCode, gotOut, gotErrs := runCLI(args...)
				if gotCode != code || gotOut != out {
					t.Errorf("with the alias: exit %d, stdout %q; want exit %d, stdout %q", gotCode, gotOut, code, out)
				}
				if want := hiddenAliasWarning(tc.name) + errs; gotErrs != want {
					t.Errorf("stderr %q, want %q", gotErrs, want)
				}
			})
		}
	}
}

func TestHiddenAliasIsFoundAsTheLoaderFindsIt(t *testing.T) {
	aliases := func(names ...string) string {
		text := "project: demo\naliases:\n"
		for _, name := range names {
			text += "  " + name + ": history api\n"
		}
		return text
	}
	const plain = "project: demo\n"
	overlayOnly := map[string]string{"kedgr.yml": plain, "kedgr.dev.yml": "aliases:\n  version: history api\n"}
	removed := map[string]string{"kedgr.yml": aliases("version", "docs"), "kedgr.dev.yml": "aliases:\n  version: null\n"}
	for _, tc := range []struct {
		name  string
		files map[string]string
		env   string // KEDGR_ENV
		args  []string
		want  string // the alias warned about, none when empty
	}{
		{name: "base", files: map[string]string{"kedgr.yml": aliases("version")}, args: []string{"version"}, want: "version"},
		{name: "overlay with -e", files: overlayOnly, args: []string{"version", "-e", "dev"}, want: "version"},
		{name: "overlay with KEDGR_ENV", files: overlayOnly, env: "dev", args: []string{"version"}, want: "version"},
		{name: "overlay without an environment", files: overlayOnly, args: []string{"version"}},
		{name: "overlay of another environment", files: overlayOnly, env: "dev", args: []string{"version", "-e", "prod"}},
		{name: "empty -e wins over KEDGR_ENV", files: overlayOnly, env: "dev", args: []string{"version", "-e", ""}},
		{name: "overlay removes the alias", files: removed, args: []string{"version", "-e", "dev"}},
		{name: "overlay keeps the other alias", files: removed, args: []string{"docs", "-e", "dev"}, want: "docs"},
		{name: "alias removed elsewhere", files: removed, args: []string{"version"}, want: "version"},
		{name: "overlay removes every alias", files: map[string]string{"kedgr.yml": aliases("version"), "kedgr.dev.yml": "aliases: null\n"}, env: "dev", args: []string{"version"}},
		{name: "invalid environment reads the base", files: map[string]string{"kedgr.yml": aliases("version")}, env: "../x", args: []string{"version"}, want: "version"},
		{name: ".kedgr directory", files: map[string]string{".kedgr/kedgr.yml": aliases("version")}, args: []string{"version"}, want: "version"},
		{name: "--manifest-dir", files: map[string]string{"kedgr.yml": plain, "other/kedgr.yml": aliases("config")}, args: []string{"config", "validate", "-e", "dev", "--manifest-dir", "other"}, want: "config"},
		{name: "--manifest-dir replaces the default", files: map[string]string{"kedgr.yml": aliases("config"), "other/kedgr.yml": plain}, args: []string{"config", "validate", "-e", "dev", "--manifest-dir", "other"}},
		{name: "nothing after -- is read", files: map[string]string{"kedgr.yml": aliases("version"), "other/kedgr.yml": plain}, args: []string{"version", "--", "--manifest-dir", "other"}, want: "version"},
		{name: "no -e after --", files: overlayOnly, args: []string{"version", "--", "-e", "dev"}},
		{name: "another command", files: map[string]string{"kedgr.yml": aliases("ps", "update")}, args: []string{"version"}},
		{name: "one of several clashes", files: map[string]string{"kedgr.yml": aliases("docs", "ps", "version")}, args: []string{"version"}, want: "version"},
		{name: "help", files: map[string]string{"kedgr.yml": aliases("help")}, args: []string{"help"}, want: "help"},
		{name: "help of a command warns for help alone", files: map[string]string{"kedgr.yml": aliases("help", "ps")}, args: []string{"help", "ps"}, want: "help"},
		{name: "help of a hidden command", files: map[string]string{"kedgr.yml": aliases("ps")}, args: []string{"help", "ps"}},
		{name: "a command's own help", files: map[string]string{"kedgr.yml": aliases("ps")}, args: []string{"ps", "--help"}, want: "ps"},
		{name: "ui", files: map[string]string{"kedgr.yml": aliases("ui")}, args: []string{"ui", "-e", "dev"}, want: "ui"},
		{name: "agent", files: map[string]string{"kedgr.yml": aliases("agent")}, args: []string{"agent", "--help"}},
		{name: "node", files: map[string]string{"kedgr.yml": aliases("node")}, args: []string{"node", "--help"}},
		{name: "mcp", files: map[string]string{"kedgr.yml": aliases("mcp")}, args: []string{"mcp", "--help"}},
		{name: "empty --manifest-dir", files: map[string]string{"kedgr.yml": aliases("version")}, args: []string{"version", "--manifest-dir", ""}},
		{name: "no manifest", args: []string{"version"}},
		{name: "not YAML", files: map[string]string{"kedgr.yml": aliases("version") + "  : :\n\t["}, args: []string{"version"}},
		{name: "refused outside aliases", files: map[string]string{"kedgr.yml": aliases("version") + "network: &n demo\n"}, args: []string{"version"}, want: "version"},
		{name: "too large", files: map[string]string{"kedgr.yml": aliases("version") + "#" + strings.Repeat("x", 1<<20) + "\n"}, args: []string{"version"}},
		{name: "unreadable", files: map[string]string{"kedgr.yml/file": ""}, args: []string{"version"}},
		{name: "aliases is not a map", files: map[string]string{"kedgr.yml": "project: demo\naliases: [version]\n"}, args: []string{"version"}},
		{name: "broken overlay", files: map[string]string{"kedgr.yml": aliases("version"), "kedgr.dev.yml": "["}, env: "dev", args: []string{"version"}},
		{name: "overlay refused outside aliases", files: map[string]string{"kedgr.yml": aliases("version"), "kedgr.dev.yml": "project: other\n"}, env: "dev", args: []string{"version"}, want: "version"},
		{name: "too large overlay", files: map[string]string{"kedgr.yml": aliases("version"), "kedgr.dev.yml": "#" + strings.Repeat("x", 1<<20) + "\n"}, env: "dev", args: []string{"version"}},
		{name: "overlay is not a file", files: map[string]string{"kedgr.yml": aliases("version"), "kedgr.dev.yml/file": ""}, env: "dev", args: []string{"version"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(agentclient.EnvironmentEnv, tc.env)
			t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			t.Chdir(t.TempDir())
			// The same line where nothing clashes says what the command itself prints.
			code, out, errs := runCLI(tc.args...)
			writeFiles(t, ".", tc.files)
			// config validate and ui read the manifest, so their own output follows the files.
			own := !slices.Contains(tc.args, "validate") && tc.args[0] != "ui"
			gotCode, gotOut, gotErrs := runCLI(tc.args...)
			warning := ""
			if tc.want != "" {
				warning = hiddenAliasWarning(tc.want)
			}
			if own {
				if gotCode != code || gotOut != out || gotErrs != warning+errs {
					t.Fatalf("exit %d, stdout %q, stderr %q; want exit %d, stdout %q, stderr %q", gotCode, gotOut, gotErrs, code, out, warning+errs)
				}
				return
			}
			if strings.HasPrefix(gotErrs, "warning:") != (warning != "") || !strings.HasPrefix(gotErrs, warning) || strings.Count(gotErrs, "warning:") > 1 {
				t.Fatalf("stderr %q, want the warning %q", gotErrs, warning)
			}
		})
	}
}

// Asked directly: run, a helper would archive or replace the real volume directories of this machine.
func TestHelperCommandsGetNoHiddenAliasWarning(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFiles(t, ".", map[string]string{"kedgr.yml": "aliases:\n  version: ps\n  " + strings.Join(helperCommands, ": ps\n  ") + ": ps\n"})
	for _, name := range append([]string{"version"}, helperCommands...) {
		var errs strings.Builder
		warnHiddenAlias(&errs, []string{name})
		want := ""
		if name == "version" {
			want = hiddenAliasWarning(name)
		}
		if errs.String() != want {
			t.Errorf("%s: stderr %q, want %q", name, errs.String(), want)
		}
	}
}

// A line expanded from an alias is not the typed one: the built-in it names says nothing, even where the manifest it reads has
// an alias of that name.
func TestAliasExpansionDoesNotWarn(t *testing.T) {
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Chdir(t.TempDir())
	const app = "project: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	writeFiles(t, ".", map[string]string{
		"kedgr.yml":       app + "aliases:\n  peek: config validate --manifest-dir other\n",
		"other/kedgr.yml": app + "aliases:\n  config: history api\n",
	})
	code, out, errs := runCLI("peek", "-e", "dev")
	if code != 1 || !strings.Contains(errs, "alias config shadows the built-in command config") || strings.Contains(errs, "warning:") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}
