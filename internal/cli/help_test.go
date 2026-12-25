package cli

import (
	"flag"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/mcp"
	"kedgr/internal/tui"
)

func TestConfigValidateContextHelpIsScoped(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	for _, sub := range []string{"validate", "show", "schema"} {
		code, out, errs := runCLI("config", sub, "--help")
		if code != 0 || errs != "" || strings.Contains(out, "--context") != (sub == "validate") || strings.Contains(out, "--config") != (sub == "validate") {
			t.Errorf("%s exit %d stdout %q stderr %q", sub, code, out, errs)
		}
	}
}

func TestContextHelpDocumentsSupportedForms(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	code, out, errs := runCLI("help", "context")
	if code != 0 || errs != "" {
		t.Fatalf("context help exit %d, stderr %q", code, errs)
	}
	for _, want := range []string{
		"kedgr context link [--manifest-dir DIR] [--replace]",
		"kedgr context unlink --project PROJECT",
		"kedgr context list [--config FILE] [--check] [--tree | --json]",
		"kedgr context current --context PROJECT/ENV",
		"Replace the project's linked directory",
		"config.json uses config.links.json",
		"--tree --json is not supported",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("context help missing %q", want)
		}
	}
	for _, sub := range []string{"link", "unlink", "list", "current"} {
		code, named, errs := runCLI("help", "context", sub)
		otherCode, direct, otherErrs := runCLI("context", sub, "--help")
		if code != 0 || otherCode != 0 || errs != "" || otherErrs != "" || named != direct {
			t.Errorf("%s help differs: %d %q %q; %d %q %q", sub, code, named, errs, otherCode, direct, otherErrs)
		}
	}
}

func TestCloudflareHelpDocumentsSupportedForms(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("KEDGR_ENV", "nonexistent-env")
	code, out, errs := runCLI("help", "cloudflare")
	if code != 0 || errs != "" {
		t.Fatalf("cloudflare help exit %d, stderr %q", code, errs)
	}
	for _, want := range []string{
		"usage: kedgr cloudflare <subcommand> [flags]",
		cloudflareAccountsSyntax,
		cloudflareConnectSyntax,
		cloudflareDisconnectSyntax,
		cloudflareLoginSyntax,
		cloudflareLogoutSyntax,
		cloudflareManualSyntax,
		cloudflareRotateSyntax,
		cloudflareStatusSyntax,
		cloudflareZonesSyntax,
		"Local commands: no project checkout or agent configuration is required.",
		"KEDGR_TOKEN_STORE=none",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("cloudflare help missing %q", want)
		}
	}
	for _, sub := range []string{"login", "status", "logout", "accounts", "zones", "connect", "rotate", "disconnect", "use-manual"} {
		code, named, errs := runCLI("help", "cloudflare", sub)
		otherCode, direct, otherErrs := runCLI("cloudflare", sub, "--help")
		shortCode, short, shortErrs := runCLI("cloudflare", sub, "-h")
		if code != 0 || otherCode != 0 || shortCode != 0 || errs != "" || otherErrs != "" || shortErrs != "" || named != direct || named != short {
			t.Errorf("%s help differs: %d %q %q; %d %q %q; %d %q %q", sub, code, named, errs, otherCode, direct, otherErrs, shortCode, short, shortErrs)
		}
	}
}

func TestContextHelpMatchesSelectorRollout(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	commands := commandHelpArgs()
	for _, key := range []string{"context", "cloudflare", "config", "server"} {
		delete(commands, key) // Parent help contains several command forms.
	}
	commands["server list"] = []string{"help", "server", "list"}
	for _, sub := range []string{"drain", "activate", "remove"} {
		commands["server "+sub] = []string{"help", "server", sub}
	}
	supported := []string{"context current", "config validate", "deploy", "apply", "ps", "logs", "server list", "cloudflare connect", "cloudflare disconnect", "cloudflare rotate", "cloudflare status", "cloudflare use-manual"}
	for _, key := range supported {
		if _, ok := commands[key]; !ok {
			t.Fatalf("missing help case %s", key)
		}
	}
	for key, args := range commands {
		code, out, errs := runCLI(args...)
		if code != 0 || errs != "" {
			t.Fatalf("%s help exit %d, stderr %q", key, code, errs)
		}
		got := strings.Contains(out, "--context")
		if want := slices.Contains(supported, key); got != want {
			t.Errorf("%s help advertises --context = %t, want %t", key, got, want)
		}
	}
	if got := commandFlagDescriptions(t, []string{"help", "deploy"})["--context"]; !strings.Contains(got, "linked manifest directory") {
		t.Errorf("deploy --context help does not explain linked manifest directory: %q", got)
	}
}

func TestPublicCommandHelp(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	t.Cleanup(server.Close)
	t.Chdir(t.TempDir())
	t.Setenv(agentclient.EnvironmentEnv, "dev")
	for _, cfg := range []string{ingressCLIConfig(t, server.URL), filepath.Join(t.TempDir(), "missing.json")} {
		t.Setenv(agentclient.ConfigEnv, cfg)
		for _, name := range publicCommands {
			for _, args := range [][]string{{"help", name}, {name, "--help"}, {name, "-h"}} {
				code, out, errs := runCLI(args...)
				if code != 0 || !strings.HasPrefix(out, "usage: kedgr "+name) || errs != "" {
					t.Errorf("%v with %s: exit %d, stdout %q, stderr %q", args, filepath.Base(cfg), code, out, errs)
				}
			}
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("help sent %d requests", n)
	}
}

func TestPublicFlagHelpDescriptions(t *testing.T) {
	commands := commandHelpArgs()
	for _, key := range slices.Sorted(maps.Keys(commands)) {
		t.Run(key, func(t *testing.T) {
			descriptions := commandFlagDescriptions(t, commands[key])
			for name, description := range descriptions {
				if description == "" {
					t.Errorf("%s: %s has no description", key, name)
				}
			}
			if key == "remove" || key == "destroy" {
				want := "Also delete the app's volumes; for Compose, non-external and anonymous ones"
				if got := descriptions["--volumes"]; got != want {
					t.Errorf("%s: --volumes description %q, want %q", key, got, want)
				}
			}
		})
	}
}

func TestHostFlagHelpUsesCommandMeaning(t *testing.T) {
	for _, tc := range []struct {
		command []string
		want    string
	}{
		{[]string{"help", "setup"}, "SSH destination"},
		{[]string{"help", "context", "add"}, "Display label"},
	} {
		if got := commandFlagDescriptions(t, tc.command)["--host"]; !strings.Contains(got, tc.want) {
			t.Errorf("%v: --host description %q does not contain %q", tc.command, got, tc.want)
		}
	}
}

func TestMCPHelpRequiresExplicitEnvironment(t *testing.T) {
	got := commandFlagDescriptions(t, []string{"help", "mcp"})["-e"]
	if !strings.Contains(got, "Required explicitly") || strings.Contains(got, "KEDGR_ENV") {
		t.Errorf("help mcp: -e description %q should require an explicit environment", got)
	}
}

func TestStateRestoreParseErrorPrintsFlagHelp(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	code, out, errs := runCLI("state-restore", "--bogus")
	if code != 2 || out != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	for _, want := range []string{
		"flag provided but not defined: -bogus\n",
		stateRestoreUsage + "\n",
		"Saved encryption key for opening the snapshot",
	} {
		if !strings.Contains(errs, want) {
			t.Errorf("stderr %q is missing %q", errs, want)
		}
	}
}

func TestFlagHelpTableHasNoUnusedEntries(t *testing.T) {
	printed := make(map[string]bool)
	for key, args := range commandHelpArgs() {
		flags, change := changeFlags[key]
		for name := range commandFlagDescriptions(t, args) {
			if canonicalFlag(name) != name || name == "-f" {
				continue
			}
			printed[name] = true
			// Parent help can print several subcommands, including both forms of secret set and generate.
			if key == "context" || key == "cloudflare" || (!change && len(changeHelpKeys(key, nil)) > 0) {
				continue
			}
			if !change || name == "-h, --help" || slices.Contains(flags, name) {
				printed[key+" "+name] = true
			}
		}
	}
	for key := range flagHelp {
		if !printed[key] {
			t.Errorf("unused flag help entry %q", key)
		}
	}
}

func TestContextLinkHelpUsesDirectoryMeaning(t *testing.T) {
	for _, args := range [][]string{{"help", "context", "link"}, {"context", "link", "--help"}} {
		code, out, errs := runCLI(args...)
		if code != 0 || errs != "" || !strings.Contains(out, "Replace the project's linked directory") || !strings.Contains(out, "--manifest-dir") || strings.Contains(out, "--token-env") || strings.Contains(out, "--project") || strings.Contains(out, "stored secret") {
			t.Fatalf("%v: exit %d stdout %q stderr %q", args, code, out, errs)
		}
	}
	for _, args := range [][]string{{"help", "context", "unlink"}, {"context", "unlink", "--help"}} {
		code, out, errs := runCLI(args...)
		if code != 0 || errs != "" || !strings.Contains(out, "--project") || strings.Contains(out, "--replace") || strings.Contains(out, "--manifest-dir") {
			t.Fatalf("%v: %d %q %q", args, code, out, errs)
		}
	}
}

func TestReadHelpLimitsContextToSelectedReads(t *testing.T) {
	for _, cmd := range readCommandNames {
		args := []string{cmd, "--help"}
		if cmd == "server" {
			args = []string{cmd, "list", "--help"}
		}
		code, out, errs := runCLI(args...)
		want := slices.Contains([]string{"ps", "logs", "server"}, cmd)
		if code != 0 || errs != "" || strings.Contains(out, "--context VALUE") != want {
			t.Errorf("%v: exit %d stdout %q stderr %q, context help %t", args, code, out, errs, want)
		}
	}
}

func TestContextCurrentUsageSeparatesSelectionForms(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	want := "usage: kedgr context current --context PROJECT/ENV [--config FILE] [--json]\n" +
		"       kedgr context current [-e ENV] [--project PROJECT] [--config FILE] [--manifest-dir DIR] [--json]\n"
	for _, args := range [][]string{
		{"help", "context", "current"},
		{"context", "current", "--help"},
		{"context", "current", "--context", "shop/prod", "--manifest-dir", "."},
	} {
		code, out, errs := runCLI(args...)
		if args[len(args)-1] == "." {
			if code != 2 || !strings.Contains(errs, want) {
				t.Errorf("%v: exit %d stdout %q stderr %q, want usage %q", args, code, out, errs, want)
			}
		} else if code != 0 || errs != "" || !strings.HasPrefix(out, want) {
			t.Errorf("%v: exit %d stdout %q stderr %q, want usage %q", args, code, out, errs, want)
		}
	}
}

func commandHelpArgs() map[string][]string {
	commands := make(map[string][]string)
	for _, name := range publicCommands {
		commands[name] = []string{"help", name}
	}
	for key := range changeFlags {
		words := strings.Fields(key)
		switch key {
		case "secret set", "secret generate":
			commands[key] = append(words, "NAME", "--help")
		case "secret set missing", "secret generate declared":
			commands[key] = append(words[:2], "--help")
		default:
			commands[key] = append([]string{"help"}, words...)
		}
	}
	for name := range contextCommands {
		commands["context "+name] = []string{"help", "context", name}
	}
	for name := range cloudflareCommands {
		commands["cloudflare "+name] = []string{"help", "cloudflare", name}
	}
	commands["config "+configSchemaSubcommand] = []string{"help", "config", configSchemaSubcommand}
	commands["key "+keyIDSubcommand] = []string{"help", "key", keyIDSubcommand}
	commands["key "+keySaveSubcommand] = []string{"help", "key", keySaveSubcommand}
	commands["agent "+agentTokenSubcommand] = []string{"help", "agent", agentTokenSubcommand}
	commands["skill print"] = []string{"help", "skill", "print"}
	commands["skill install"] = []string{"help", "skill", "install"}
	return commands
}

func commandFlagDescriptions(t *testing.T, args []string) map[string]string {
	t.Helper()
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	code, out, errs := runCLI(args...)
	if code != 0 || errs != "" || !strings.Contains(out, "\nFlags:\n") {
		t.Fatalf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
	}
	descriptions := make(map[string]string)
	for _, section := range strings.Split(out, "\nFlags:\n")[1:] {
		for line := range strings.SplitSeq(section, "\n") {
			if !strings.HasPrefix(line, "  -") {
				break
			}
			name, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
			description := strings.TrimSpace(rest)
			if name == "-h," {
				name = "-h, --help"
				description = strings.TrimSpace(strings.TrimPrefix(description, "--help"))
			}
			description = strings.TrimSpace(strings.TrimPrefix(description, "VALUE"))
			if previous, exists := descriptions[name]; !exists || previous != "" {
				descriptions[name] = description
			}
		}
	}
	if _, ok := descriptions["-h, --help"]; !ok {
		t.Fatalf("%v: no help flag in %q", args, out)
	}
	return descriptions
}

func TestChangeHelpListsParserFlags(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for key, flags := range changeFlags {
		args := strings.Fields(key)
		if len(args) == 3 {
			args = args[:2] // The secret guide and declared generator share their subcommand help.
		}
		code, out, errs := runCLI(append([]string{"help"}, args...)...)
		if code != 0 || errs != "" {
			t.Errorf("%s: exit %d, stderr %q", key, code, errs)
			continue
		}
		for _, flag := range flags {
			if !slices.Contains(strings.Fields(out), flag) {
				t.Errorf("%s help is missing %s", key, flag)
			}
		}
		for short, canonical := range changeFlagAliases {
			if slices.Contains(flags, canonical) && !slices.Contains(strings.Fields(out), short) {
				t.Errorf("%s help is missing %s", key, short)
			}
		}
	}
}

func TestReadAndLocalHelpListsParserFlags(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	check := func(command []string, flags []string) {
		t.Helper()
		code, out, errs := runCLI(append([]string{"help"}, command...)...)
		if code != 0 || errs != "" {
			t.Errorf("%v: exit %d, stderr %q", command, code, errs)
			return
		}
		_, list, _ := strings.Cut(out, "\nFlags:\n")
		for _, name := range flags {
			if !slices.Contains(strings.Fields(list), name) {
				t.Errorf("%v help is missing %s", command, name)
			}
		}
	}
	for _, command := range append(slices.Clone(readCommandNames), "agent") {
		var flags []string
		for name, option := range readFlags {
			if option.appliesTo(command) {
				flags = append(flags, name)
			}
		}
		check([]string{command}, flags)
	}
	check([]string{"mcp"}, mcp.ValueFlags())
	check([]string{"ui"}, tui.ValueFlags())
	sets := []*flag.FlagSet{
		setupFlagSet(&setupCLIFlags{}, io.Discard),
		stateRestoreFlagSet(&stateRestoreCLIFlags{}, io.Discard),
	}
	for name := range contextCommands {
		sets = append(sets, contextFlagSet(name, &contextCLIFlags{}, io.Discard))
	}
	for name := range cloudflareCommands {
		sets = append(sets, cloudflareFlagSet(name, &cloudflareFlags{}, io.Discard))
	}
	for _, set := range sets {
		var flags []string
		set.VisitAll(func(f *flag.Flag) {
			if len(f.Name) == 1 {
				flags = append(flags, "-"+f.Name)
			} else {
				flags = append(flags, "--"+f.Name)
			}
		})
		check(strings.Fields(set.Name()), flags)
	}
}

func TestLocalHelpListsDeclaredFlags(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, tc := range []struct {
		command []string
		options localFlags
	}{
		{[]string{"version"}, versionFlags(new(bool))},
		{[]string{"update"}, updateFlags(&updateOptions{})},
		{[]string{"config", configSchemaSubcommand}, configSchemaFlags(new(bool))},
		{[]string{"agent", agentTokenSubcommand}, agentTokenFlags(&agentTokenOptions{})},
	} {
		code, out, errs := runCLI(append([]string{"help"}, tc.command...)...)
		if code != 0 || errs != "" {
			t.Fatalf("help %v: exit %d, stderr %q", tc.command, code, errs)
		}
		_, list, _ := strings.Cut(out, "\nFlags:\n")
		for _, option := range tc.options {
			if !slices.Contains(strings.Fields(list), option.name) {
				t.Errorf("%v help is missing declared %s", tc.command, option.name)
			}
		}
	}
}

func TestReadHelpListsAppliedFlags(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, tc := range []struct {
		command string
		want    []string
	}{
		{"logs", []string{"--grep", "--tail", "--replica", "--role", "--since", "--follow", "-f"}},
		{"ps", []string{"--all"}},
		{"agent", []string{"--config"}},
	} {
		code, out, errs := runCLI("help", tc.command)
		if code != 0 || errs != "" {
			t.Fatalf("help %s: exit %d, stderr %q", tc.command, code, errs)
		}
		for _, name := range tc.want {
			if !slices.Contains(strings.Fields(out), name) {
				t.Errorf("%s help is missing %s", tc.command, name)
			}
		}
		if tc.command == "logs" {
			continue
		}
		for _, name := range []string{"--grep", "--tail", "--replica", "--watch", "--since"} {
			if slices.Contains(strings.Fields(out), name) {
				t.Errorf("%s help lists unused %s", tc.command, name)
			}
		}
	}
}

func TestChangeHelpShowsAlternateUsage(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, tc := range []struct {
		command string
		want    []string
	}{
		{"history", []string{"history [APP] [flags]", "history APP --diff RELEASE [BASE]"}},
		{"restore", []string{"restore KEY --into VOLUME [--dry-run] | restore KEY --exec APP", "[--timeout 1h] [--dry-run] -- COMMAND..."}},
	} {
		code, out, errs := runCLI("help", tc.command)
		if code != 0 || errs != "" {
			t.Fatalf("help %s: exit %d, stderr %q", tc.command, code, errs)
		}
		usage, _, _ := strings.Cut(out, "\n")
		for _, want := range tc.want {
			if !strings.Contains(usage, want) {
				t.Errorf("%s usage %q is missing %q", tc.command, usage, want)
			}
		}
	}
}

func TestSubcommandHelpFormsAgree(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, command := range [][]string{{"job", "logs"}, {"config", "schema"}, {"context", "list"}, {"cloudflare", "login"}, {"agent", "token"}, {"secret", "set"}} {
		code, want, errs := runCLI(append([]string{"help"}, command...)...)
		if code != 0 || !strings.HasPrefix(want, "usage: kedgr "+strings.Join(command, " ")+" ") || errs != "" {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", command, code, want, errs)
		}
		for _, arg := range []string{"--help", "-h"} {
			code, out, errs := runCLI(append(slices.Clone(command), arg)...)
			if code != 0 || out != want || errs != "" {
				t.Errorf("%v %s: exit %d, stdout %q, stderr %q", command, arg, code, out, errs)
			}
		}
	}
}

func TestApproveHelpSendsNoRequests(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	t.Cleanup(server.Close)
	t.Setenv(agentclient.ConfigEnv, ingressCLIConfig(t, server.URL))
	t.Setenv(agentclient.EnvironmentEnv, "dev")
	code, out, errs := runCLI("approve", "abc", "--help")
	if n := calls.Load(); n != 0 {
		t.Errorf("approve help sent %d requests, want 0", n)
	}
	if code != 0 || !strings.HasPrefix(out, "usage: kedgr approve ") || errs != "" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestRunHelpAfterSeparatorReachesRemoteCommand(t *testing.T) {
	var body string
	server := runAgent(t, "succeeded", "hello from run\n", 0, &body)
	t.Cleanup(server.Close)
	code, out, errs := runCLI("run", "web", "-e", "dev", "--config", ingressCLIConfig(t, server.URL), "--", "echo", "--help")
	if code != 0 || !strings.Contains(out, "hello from run") || !strings.Contains(body, `"command":["echo","--help"]`) {
		t.Errorf("exit %d, stdout %q, stderr %q, request %q", code, out, errs, body)
	}
}

func TestHelpSpellingInFlagValue(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"deploy", "--request-id", "--help"}, "--request-id requires a value, but the next word is the flag --help"},
		{[]string{"deploy", "--request-id", "-h"}, "--request-id requires a value, but the next word is the flag -h"},
		{[]string{"setup", "-e", "--help"}, "-e requires a value, but the next word is the flag --help"},
		{[]string{"mcp", "-e", "--help"}, "-e requires a value, but the next word is the flag --help"},
		{[]string{"ps", "-e", "--help"}, "-e requires a value, but the next word is the flag --help"},
	} {
		code, out, errs := runCLI(tc.args...)
		if code != 2 || out != "" || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, errs)
		}
	}
}

func TestSecretSetHelpSendsNoRequests(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	t.Cleanup(server.Close)
	t.Setenv(agentclient.ConfigEnv, ingressCLIConfig(t, server.URL))
	t.Setenv(agentclient.EnvironmentEnv, "dev")
	code, out, errs := runCLI("secret", "set", "NAME", "--help")
	if code != 0 || !strings.HasPrefix(out, "usage: kedgr secret set NAME ") || errs != "" || calls.Load() != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q, %d requests", code, out, errs, calls.Load())
	}
}

func TestCommandHelpRefusesUnknownCommandAndFlags(t *testing.T) {
	t.Setenv(agentclient.EnvironmentEnv, "dev")
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"help", "nosuch"}, "usage: kedgr help"},
		{[]string{"deploy", "--bogus", "--help"}, "unknown flag --bogus"},
		{[]string{"deploy", "--help", "--bogus"}, "unknown flag --bogus"},
		{[]string{"setup", "--help", "--bogus"}, "flag provided but not defined: -bogus"},
		{[]string{"ui", "--help", "--bogus"}, "unknown flag --bogus"},
	} {
		code, out, errs := runCLI(tc.args...)
		if code != 2 || out != "" || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, errs)
		}
	}
}

func TestCommandSummariesCoverPublicCommands(t *testing.T) {
	if len(commandSummaries) != len(publicCommands) {
		t.Errorf("got %d summaries for %d public commands", len(commandSummaries), len(publicCommands))
	}
	for _, name := range publicCommands {
		if strings.TrimSpace(commandSummaries[name]) == "" {
			t.Errorf("missing summary for %s", name)
		}
	}
}

func TestTopLevelHelpWithMissingConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(agentclient.EnvironmentEnv, "dev")
	t.Setenv(agentclient.ConfigEnv, filepath.Join(dir, "missing.json"))
	for _, arg := range []string{"help", "-h", "--help"} {
		t.Run(arg, func(t *testing.T) {
			code, out, errs := runCLI(arg)
			if code != 0 || errs != "" {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
			lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
			if len(lines) != len(publicCommands)+2 || !strings.HasPrefix(lines[0], "usage: kedgr ") {
				t.Fatalf("expected usage, one line per public command and a help hint, got %q", out)
			}
			for i, name := range publicCommands {
				fields := strings.Fields(lines[i+1])
				if len(fields) < 2 || fields[0] != name {
					t.Errorf("expected %s and a summary, got %q", name, lines[i+1])
				}
			}
			if hint := lines[len(lines)-1]; !strings.Contains(hint, "kedgr help <command>") || !strings.Contains(hint, "kedgr docs") {
				t.Errorf("missing help or manifest reference in %q", hint)
			}
		})
	}
}
