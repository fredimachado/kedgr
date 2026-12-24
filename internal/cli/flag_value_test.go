package cli

import (
	"errors"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/selfupdate"
	"kedgr/internal/setup"
)

// flagValueFixture gives every command an agent, a server and a release site that only count how often they are reached.
func flagValueFixture(t *testing.T) (cfg string, reached *atomic.Int32) {
	t.Helper()
	discoveryCLI(t, false) // An isolated Cloudflare session store, working directory and environment.
	isolatedUserConfig(t)
	reached = new(atomic.Int32)
	server := countingAgent(reached)
	t.Cleanup(server.Close)
	savedRunner, savedUpdate := newSetupRunner, updateConfig
	t.Cleanup(func() { newSetupRunner, updateConfig = savedRunner, savedUpdate })
	newSetupRunner = func(string, bool) (setup.Runner, error) {
		reached.Add(1)
		return nil, errors.New("no server in this test")
	}
	updateConfig = func() (selfupdate.Config, error) {
		reached.Add(1)
		return selfupdate.Config{}, errors.New("no release site in this test")
	}
	cfg = ingressCLIConfig(t, server.URL)
	t.Setenv(agentclient.ConfigEnv, cfg)
	return cfg, reached
}

func flagValueText(flag, value string) string {
	return flag + " requires a value, but the next word is the flag " + value + "\n"
}

// TestSwallowedFlagIsRefused runs each parser with a value flag followed by another flag, alone and given again with a good
// value. The second form used to run without the flag in between.
func TestSwallowedFlagIsRefused(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "demo")
	for _, tc := range []struct {
		name              string
		command, rest     []string
		flag, other, good string
		usage             string
	}{
		{"local", []string{"agent", "token"}, []string{"--project", "demo", "-e", "dev"}, "--scope", "--agent", "deploy", agentTokenUsage},
		{"update", []string{"update"}, nil, "--version", "--check", "v2.1.0", updateUsage},
		{"change", []string{"restart", "api"}, nil, "-e", "--dry-run", "dev", "usage: kedgr restart APP [flags]"},
		{"change with positionals", []string{"token", "create", "ci"}, []string{"-e", "dev", "--expires", "30d"}, "--scope", "--agent", "deploy", "usage: kedgr token create NAME [flags]"},
		{"change with a parse error", []string{"restart", "api"}, []string{"-e", "dev"}, "--lock-wait", "--dry-run", "5m", "usage: kedgr restart APP [flags]"},
		{"change with context", []string{"deploy", "api"}, []string{"--context", "demo/dev"}, "--commit", "--dry-run", "abc", deployContextUsage},
		{"change with a short flag", []string{"exec", "api"}, []string{"-e", "dev", "--", "true"}, "--role", "-i", "web", "usage: kedgr exec APP [flags] -- COMMAND..."},
		{"change with a flag of another form", []string{"secret", "set"}, nil, "-e", "--dry-run", "dev", "usage: kedgr secret set [flags]"},
		{"local config", []string{"config", "validate"}, []string{"--manifest-dir", dir}, "-e", "--json", "dev", "usage: kedgr config validate [flags]"},
		{"read", []string{"ps"}, nil, "-e", "--json", "dev", "usage: kedgr ps [flags]"},
		{"checks", []string{"checks", "accept", "public_ports"}, nil, "-e", "--json", "dev", "usage: kedgr checks "},
		{"server list", []string{"server", "list"}, nil, "-e", "--json", "dev", serverUsage},
		{"server mutation", []string{"server", "drain", "s1"}, []string{"--manifest-dir", dir}, "-e", "--dry-run", "dev", serverUsage},
		{"mcp", []string{"mcp"}, []string{"--project", "demo"}, "-e", "--config", "dev", "usage: mcp "},
		{"ui", []string{"ui"}, []string{"--project", "demo"}, "-e", "--config", "dev", "usage: ui "},
		{"node", []string{"node"}, nil, "--config", "--help", "node.json", nodeUsage},
		{"setup", []string{"setup"}, []string{"-e", "p5", "--listen", "10.0.0.1:7710", "--network", "n"}, "--host", "--dry-run", "ops@s1", setupUsage},
		{"setup with one dash", []string{"setup"}, []string{"-e", "p5", "--listen", "10.0.0.1:7710", "--network", "n"}, "--host", "-dry-run", "ops@s1", setupUsage},
		{"migrate", []string{"migrate"}, []string{"-e", "dev", "--project", "demo"}, "--host", "--dry-run", "ops@s1", migrateUsage},
		{"context", []string{"context", "add"}, []string{"--project", "shop", "-e", "prod", "--url", "http://10.0.0.1:7710"}, "--token-env", "--save-token", "SHOP_TOKEN", contextUsage},
		{"cloudflare", []string{"cloudflare", "connect"}, []string{"--project", "demo"}, "-e", "--dry-run", "dev", cloudflareUsage},
		{"skill", []string{"skill", "install"}, nil, "--dir", "--user", "skills", skillInstallUsage},
		{"skill with one-dash help", []string{"skill", "install"}, nil, "--dir", "-help", "skills", skillInstallUsage},
		{"skill with two-dash h", []string{"skill", "install"}, nil, "--dir", "--h", "skills", skillInstallUsage},
		// Flags of another form or another command.
		{"cloudflare form", []string{"cloudflare", "rotate"}, []string{"--project", "demo"}, "-e", "--dry-run", "dev", cloudflareUsage},
		{"context form", []string{"context", "remove"}, []string{"--project", "demo"}, "-e", "--json", "dev", contextUsage},
		{"server form", []string{"server", "drain", "s1"}, []string{"--manifest-dir", dir}, "-e", "--config", "dev", serverUsage},
		{"server list form", []string{"server", "list"}, nil, "-e", "--dry-run", "dev", serverUsage},
		{"config form", []string{"config", "validate"}, []string{"--manifest-dir", dir}, "-e", "--overlay", "dev", "usage: kedgr config validate [flags]"},
		{"message", []string{"lock", "acquire"}, []string{"-e", "dev"}, "-m", "--adopt", "fixed", "usage: kedgr lock acquire [flags]"},
		{"grep", []string{"logs", "api"}, []string{"-e", "dev"}, "--grep", "--watch", "watch", "usage: kedgr logs APP [flags]"},
		{"state-restore", []string{"state-restore"}, nil, "--object", "--bucket", "demo/dev/x", stateRestoreUsage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, reached := flagValueFixture(t)
			once := slices.Concat(tc.command, []string{tc.flag, tc.other}, tc.rest)
			twice := slices.Concat(tc.command, []string{tc.flag, tc.other, tc.flag, tc.good}, tc.rest)
			// Reading the missing configuration would exit 1.
			for _, cfg := range []string{os.Getenv(agentclient.ConfigEnv), filepath.Join(t.TempDir(), "missing.json")} {
				t.Setenv(agentclient.ConfigEnv, cfg)
				for _, args := range [][]string{once, twice} {
					code, out, errs := runCLI(args...)
					if code != 2 || out != "" || !strings.HasPrefix(errs, flagValueText(tc.flag, tc.other)+tc.usage) || reached.Load() != 0 {
						t.Errorf("%q: exit %d, stdout %q, stderr %q, reached %d", args, code, out, errs, reached.Load())
					}
				}
			}
			if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
				t.Errorf("the refused command wrote %v (%v)", entries, err)
			}
		})
	}
}

func TestSetupProbeRefusesASwallowedFlag(t *testing.T) {
	code, out, errs := runCLI("agent", "setup-probe", "health", "--timeout", "3s", "--listen", "--timeout", "--listen", "127.0.0.1:1")
	if code != 2 || out != "" || errs != "setup-probe: invalid arguments\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

// commandForm is the command line of a usage line, up to its first flag or optional part. An argument in capitals stands
// for itself: secret set NAME.
func commandForm(usage string) string {
	var words []string
	for _, word := range strings.Fields(strings.TrimPrefix(usage, "usage: kedgr ")) {
		if strings.ContainsAny(word[:1], "[<(-|") {
			break
		}
		words = append(words, word)
	}
	return strings.Join(words, " ")
}

// commandForms are the flags of every command form, each with whether it takes a value. They come from the help output, and
// for the parsers whose help prints no list from the table they parse with.
func commandForms(t *testing.T) map[string]map[string]bool {
	t.Helper()
	forms := make(map[string]map[string]bool)
	add := func(form, name string, takesValue bool) {
		if forms[form] == nil {
			forms[form] = make(map[string]bool)
		}
		if name != "" {
			forms[form][name] = takesValue
		}
	}
	for key, help := range commandHelpArgs() {
		code, out, errs := runCLI(help...)
		if code != 0 || errs != "" {
			t.Fatalf("%s help: exit %d, stderr %q", key, code, errs)
		}
		form, listed := "", false
		for line := range strings.SplitSeq(out, "\n") {
			fields := strings.Fields(line)
			switch {
			case strings.HasPrefix(line, "usage: kedgr "):
				form, listed = commandForm(line), false
				add(form, "", false)
			case line == "Flags:":
				listed = true
			case listed && strings.HasPrefix(line, "  -") && fields[0] != "-h,":
				add(form, fields[0], len(fields) > 1 && fields[1] == "VALUE")
			}
		}
	}
	for _, action := range []string{"drain", "activate", "remove"} {
		for name, takesValue := range serverMutationFlags {
			add("server "+action+" NAME", name, takesValue)
		}
	}
	for _, command := range []string{"health", "doctor", "servers"} {
		setupProbeFlagSet(command, new(string), new(string), new(time.Duration)).VisitAll(func(f *flag.Flag) {
			add("agent setup-probe "+command, "--"+f.Name, flagTakesValue(f))
		})
	}
	return forms
}

func TestFlagNamesListEveryFlag(t *testing.T) {
	flagValueFixture(t)
	used := map[string]bool{"help": true, "h": true}
	for form, flags := range commandForms(t) {
		for name := range flags {
			name = strings.TrimLeft(name, "-")
			used[name] = true
			if !slices.Contains(agentclient.FlagNames, name) {
				t.Errorf("agentclient.FlagNames misses %s of %s", name, form)
			}
		}
	}
	for _, name := range agentclient.FlagNames {
		if !used[name] {
			t.Errorf("agentclient.FlagNames has %s, which no command takes", name)
		}
	}
}

// TestEveryFormRefusesAFlagOfAnotherCommand gives each value flag of each command form a flag that no form of that command
// takes.
func TestEveryFormRefusesAFlagOfAnotherCommand(t *testing.T) {
	_, reached := flagValueFixture(t)
	forms := commandForms(t)
	expected := []string{"agent", "agent token", "agent setup-probe health", "agent setup-probe doctor", "agent setup-probe servers",
		"mcp", "ui", "setup", "migrate", "node", "state-restore", "update", "skill install",
		"server list", "server drain NAME", "server activate NAME", "server remove NAME"}
	for key := range changeFlags {
		expected = append(expected, commandForm(changeHelpUsage(key)))
	}
	for _, name := range readCommandNames {
		if name != "server" {
			expected = append(expected, commandForm(readUsage(name)))
		}
	}
	for name := range contextCommands {
		expected = append(expected, "context "+name)
	}
	for name := range cloudflareCommands {
		if !slices.Contains([]string{"accounts", "logout"}, name) { // They take no value.
			expected = append(expected, "cloudflare "+name)
		}
	}
	exercised := make(map[string]bool)
	for form, flags := range forms {
		command := strings.Fields(form)
		own := make(map[string]bool)
		for other, names := range forms {
			if strings.Fields(other + " ")[0] == command[0] {
				maps.Copy(own, names)
			}
		}
		foreign := agentclient.FlagNames[slices.IndexFunc(agentclient.FlagNames, func(name string) bool { return len(name) > 1 && name != "help" && !hasFlag(own, name) })]
		for name, takesValue := range flags {
			if !takesValue {
				continue
			}
			exercised[form] = true
			want := flagValueText(name, "--"+foreign) + "usage: "
			if strings.HasPrefix(form, "agent setup-probe ") {
				want = "setup-probe: invalid arguments\n"
			}
			for _, tail := range [][]string{{name, "--" + foreign}, {name, "--" + foreign, name, "x"}} {
				args := slices.Concat(command, tail)
				code, out, errs := runCLI(args...)
				if code != 2 || out != "" || !strings.HasPrefix(errs, want) || reached.Load() != 0 {
					t.Errorf("%q: exit %d, stdout %q, stderr %q, reached %d", args, code, out, errs, reached.Load())
				}
			}
		}
	}
	for _, form := range expected {
		if !exercised[form] {
			t.Errorf("no value flag of %q was tried", form)
		}
	}
}

func hasFlag(flags map[string]bool, name string) bool {
	_, ok := flags["--"+name]
	return ok
}

func TestValuesThatAreNoFlagStillWork(t *testing.T) {
	flagValueFixture(t)
	srv, requests := aliasAgent(t)
	t.Setenv(agentclient.ConfigEnv, ingressCLIConfig(t, srv.URL))
	for _, tc := range []struct {
		args []string
		want string // in the request's query or body
	}{
		{[]string{"lock", "acquire", "-e", "dev", "-m", "-- fixed"}, `"-- fixed"`},
		{[]string{"lock", "acquire", "-e", "dev", "-m", "-5"}, `"-5"`},
		{[]string{"lock", "acquire", "-e", "dev", "-m", "--dry-run was wrong"}, `"--dry-run was wrong"`},
		{[]string{"exec", "api", "-e", "dev", "--role", "web", "--", "tool", "-e", "--dry-run", "--role", "--json"}, `["tool","-e","--dry-run","--role","--json"]`},
		{[]string{"logs", "api", "-e", "dev", "--grep", "watch"}, "grep=watch"},
		{[]string{"logs", "api", "-e", "dev", "--grep", "-5"}, "grep=-5"},
	} {
		before := len(requests())
		code, _, errs := runCLI(tc.args...)
		got := requests()[before:]
		if len(got) != 1 || !strings.Contains(got[0].query+string(got[0].body), tc.want) {
			t.Errorf("%q: exit %d, stderr %q, requests %q, want one with %q", tc.args, code, errs, got, tc.want)
		}
	}
	for _, args := range [][]string{{"--dir=--user"}, {"-dir=-user"}, {"--dir", "-skills"}} {
		dir := strings.TrimPrefix(strings.TrimPrefix(args[len(args)-1], "--dir="), "-dir=")
		if code, _, errs := runCLI(append([]string{"skill", "install"}, args...)...); code != 0 {
			t.Errorf("skill install %q: exit %d, stderr %q", args, code, errs)
		} else if _, err := os.Stat(filepath.Join(dir, "kedgr", "SKILL.md")); err != nil {
			t.Errorf("skill install %q: %v", args, err)
		}
	}
	// The agent's configuration is read, so the word was taken as the file's name.
	if code, _, errs := runCLI("agent", "token", "--project", "demo", "-e", "dev", "--config", "-missing.json"); code != 1 || !strings.Contains(errs, "-missing.json") {
		t.Errorf("agent token: exit %d, stderr %q", code, errs)
	}
}

// Every command but exec, run and restore --exec refuses words after --. They are no flags, so the refusal is about them and
// not about a missing value.
func TestWordsAfterDashDashAreNotCheckedAsFlagValues(t *testing.T) {
	_, reached := flagValueFixture(t)
	for _, command := range [][]string{
		{"agent", "token", "--project", "demo"}, {"update"}, {"restart", "api", "-e", "dev"}, {"ps"}, {"server", "drain", "s1"},
		{"mcp"}, {"ui"}, {"setup"}, {"migrate"}, {"context", "current"}, {"cloudflare", "connect"},
	} {
		args := append(slices.Clone(command), "--", "-e", "--json")
		if command[0] == "update" {
			args = append(slices.Clone(command), "--", "--version", "--json")
		}
		code, out, errs := runCLI(args...)
		if code != 2 || out != "" || strings.Contains(errs, "next word") || reached.Load() != 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, reached %d", args, code, out, errs, reached.Load())
		}
	}
}

func TestHelpWinsOverASwallowedFlag(t *testing.T) {
	_, reached := flagValueFixture(t)
	for _, args := range [][]string{
		{"agent", "token", "--scope", "--agent", "--help"},
		{"deploy", "api", "-e", "--dry-run", "--help"},
		{"ps", "-e", "--json", "--help"},
		{"server", "drain", "s1", "-e", "--dry-run", "--help"},
		{"mcp", "-e", "--project", "--help"},
		{"setup", "-e", "--dry-run", "--help"},
		{"skill", "install", "--dir", "--user", "--help"},
	} {
		code, out, errs := runCLI(args...)
		if code != 0 || !strings.HasPrefix(out, "usage: ") || errs != "" || reached.Load() != 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, reached %d", args, code, out, errs, reached.Load())
		}
	}
}

func TestAliasRefusesASwallowedFlag(t *testing.T) {
	for _, tc := range []struct {
		definition        string
		flag, other, good string
		want              string
	}{
		{"deploy api --version v1", "--commit", "--dry-run", "abc", flagValueText("--commit", "--dry-run")},
		{"deploy api --version", "--dry-run", "--version", "v1", flagValueText("--version", "--dry-run")},
		{"deploy api --version v1", "--manifest-dir", "--dry-run", ".", flagValueText("--manifest-dir", "--dry-run")},
		{"restart api", "--manifest-dir", "--dry-run", ".", flagValueText("--manifest-dir", "--dry-run")},
		{"server drain s1", "--manifest-dir", "--dry-run", ".", flagValueText("--manifest-dir", "--dry-run")},
		{"secret import", "--manifest-dir", "--replace", ".", flagValueText("--manifest-dir", "--replace")},
		{"logs api", "--manifest-dir", "--follow", ".", flagValueText("--manifest-dir", "--follow")},
		{"restart api", "--manifest-dir", "--help", ".", flagValueText("--manifest-dir", "--help")},
	} {
		t.Run(tc.definition+" "+tc.flag, func(t *testing.T) {
			_, reached := flagValueFixture(t)
			t.Chdir(writeDevOnlyHoldAlias(t, tc.definition))
			args := []string{"hold", "-e", "dev", tc.flag, tc.other, tc.flag, tc.good}
			if tc.flag == "--dry-run" {
				args = []string{"hold", "-e", "dev", tc.flag, tc.other, tc.good}
			}
			code, out, errs := runCLI(args...)
			if code != 2 || out != "" || !strings.HasPrefix(errs, tc.want+"usage: kedgr ") || reached.Load() != 0 {
				t.Errorf("%q: exit %d, stdout %q, stderr %q, reached %d", args, code, out, errs, reached.Load())
			}
		})
	}
}

// The --help after an alias may belong to the command its text runs after --, so it excuses no swallowed flag.
func TestAliasRefusesASwallowedFlagBeforeHelp(t *testing.T) {
	for _, definition := range []string{"restart api", "exec api --role web -- bin/console"} {
		t.Run(definition, func(t *testing.T) {
			_, reached := flagValueFixture(t)
			t.Chdir(writeDevOnlyHoldAlias(t, definition))
			code, out, errs := runCLI("hold", "-e", "dev", "--manifest-dir", "--dry-run", "--manifest-dir", ".", "--help")
			if code != 2 || out != "" || !strings.HasPrefix(errs, flagValueText("--manifest-dir", "--dry-run")+"usage: kedgr ") || reached.Load() != 0 {
				t.Errorf("exit %d, stdout %q, stderr %q, reached %d", code, out, errs, reached.Load())
			}
		})
	}
}

// serverAliasFixture returns a manifest folder per SSH destination, each with the alias hold, and the destinations reached.
func serverAliasFixture(t *testing.T, definition string) (manifestFor func(host string) string, hosts *[]string) {
	t.Helper()
	flagValueFixture(t)
	hosts = new([]string)
	newSetupRunner = func(host string, _ bool) (setup.Runner, error) {
		*hosts = append(*hosts, host)
		return nil, errors.New("no server in this test")
	}
	return func(host string) string {
		return writeAliasDir(t, aliasManifest+"  hold: "+definition+"\nservers:\n  s1:\n    ssh: "+host+"\n    address: 10.0.0.1\n")
	}, hosts
}

// The directory given to an alias of server drain, activate or remove is the one it reads, not the working directory's.
func TestAliasPassesTheManifestDirToServerCommands(t *testing.T) {
	for _, action := range []string{"drain", "activate", "remove"} {
		t.Run(action, func(t *testing.T) {
			manifestFor, hosts := serverAliasFixture(t, "server "+action+" s1")
			t.Chdir(manifestFor("ops@working"))
			code, out, errs := runCLI("hold", "-e", "dev", "--manifest-dir", manifestFor("ops@given"))
			if code != 1 || out != "" || errs != "no server in this test\n" || !slices.Equal(*hosts, []string{"ops@given"}) {
				t.Errorf("exit %d, stdout %q, stderr %q, connected to %q", code, out, errs, *hosts)
			}
		})
	}
}

// An alias whose text ends in --manifest-dir would take the next word as the directory.
func TestServerAliasRefusesADirectoryItWasNotLoadedFrom(t *testing.T) {
	for _, action := range []string{"drain", "activate", "remove"} {
		t.Run(action, func(t *testing.T) {
			manifestFor, hosts := serverAliasFixture(t, "server "+action+" s1 --manifest-dir")
			code, out, errs := runCLI("hold", "-e", "dev", "--manifest-dir", manifestFor("ops@chosen"), manifestFor("ops@other"))
			if code != 1 || out != "" || errs != "alias hold targets a different manifest directory than the one used to load it\n" || len(*hosts) != 0 {
				t.Errorf("exit %d, stdout %q, stderr %q, connected to %q", code, out, errs, *hosts)
			}
		})
	}
}
