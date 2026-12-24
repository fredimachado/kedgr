package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"kedgr/internal/agentclient"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
)

// deploymentCommands are the commands runDeployment serves: they call the agent and read their own flags.
var deploymentCommands = []string{"config", "versions", "promote", "deploy", "apply", "rollback", "restart", "scale", "exec", "run", "prune", "remove", "destroy", "wait", "history", "diagnostics", "follow", "audit", "lock", "recovery", "stateful", "cancel", "secret", "ingress", "alerts", "job", "backup", "restore", "state-backup", "key", "approvals", "approve", "reject", "token", "authorization"}

// readCommandNames are the commands Run serves through the shared read parser, including checks acceptance.
var readCommandNames = []string{"ps", "describe", "stats", "logs", "df", "doctor", "checks", "jobs", "server", "agent-info"}

// localCommands are the public built-ins that never call the agent through a manifest alias: they serve, set up or print locally.
var localCommands = []string{"help", "version", "update", "docs", "skill", "mcp", "ui", "setup", "migrate", "context", "cloudflare", "state-restore", "agent", "node"}

// helperCommands are internal entry points. They stay in builtinCommands so aliases cannot take their names, but bare usage omits them.
var helperCommands = []string{"probe-helper", "volume-archive", "volume-extract"}

// agentCommands are the commands that call the agent, and so may be the first word of an alias.
var agentCommands = slices.Concat(deploymentCommands, readCommandNames)

// publicCommands is every first word the bare usage lists.
var publicCommands = slices.Concat(localCommands, agentCommands)

var commandSummaries = map[string]string{
	"help":          "List commands and their summaries",
	"update":        "Replace this CLI with the latest release",
	"version":       "Print the CLI version and platform",
	"docs":          "Print the manifest reference",
	"skill":         "Print or install the Kedgr skill",
	"mcp":           "Run the MCP server on standard input and output",
	"ui":            "Open the terminal UI",
	"setup":         "Prepare a server and install or upgrade the agent",
	"migrate":       "Move an environment to another server",
	"context":       "Manage CLI contexts and inspect the effective target",
	"cloudflare":    "Sign in to Cloudflare and manage environment credentials",
	"state-restore": "Rebuild agent state from a snapshot",
	"agent":         "Run the agent or create an offline token",
	"node":          "Serve this server's Docker to the control agent",
	"config":        "Validate or show the manifest, or print its JSON Schema",
	"versions":      "List an image app's registry tags",
	"promote":       "Deploy an applied release from another environment",
	"deploy":        "Deploy an app or every app in the manifest",
	"apply":         "Apply environment settings without deploying an app",
	"rollback":      "Return an app to a previous release",
	"restart":       "Restart an app's tasks or containers",
	"scale":         "Change an image app's replica count",
	"exec":          "Run a command in a running container",
	"run":           "Run a command in a new container of the applied release",
	"prune":         "Remove old images and stopped containers",
	"remove":        "Take down an app and remove its Kedgr resources",
	"destroy":       "Remove everything Kedgr created in the environment",
	"wait":          "Wait for an app to become healthy",
	"history":       "Show an app's releases and failed deploys",
	"diagnostics":   "Show evidence of a failed operation",
	"follow":        "Follow an admitted operation by request ID",
	"audit":         "Show recent changes and their outcomes",
	"lock":          "Inspect or manage the deploy lock",
	"recovery":      "Resolve an operation stuck in recovery",
	"stateful":      "Clear an app's stateful designation",
	"cancel":        "Stop an operation that can still be undone cleanly",
	"secret":        "Store, generate, list, or remove secrets",
	"ingress":       "Inspect or apply tunnel, route, and DNS settings",
	"alerts":        "Send a test message to each alert channel",
	"job":           "Run or cancel a job, or read its saved logs",
	"backup":        "Run or list volume backups",
	"restore":       "Restore a backup into a volume or a command",
	"state-backup":  "Snapshot the agent's state",
	"key":           "Rotate the state encryption key or print a key file's ID",
	"approvals":     "List held changes",
	"approve":       "Approve a held change and follow it",
	"reject":        "Refuse a held change",
	"token":         "Create, list, or revoke agent API tokens",
	"authorization": "Check how the agent would authorize a change",
	"ps":            "List managed apps and their workloads",
	"server":        "List the servers of the cluster",
	"describe":      "Show an app's roles, tasks, deploys, and drift",
	"stats":         "Show server and container metrics",
	"logs":          "Read an app's container logs",
	"df":            "Show disk space and Docker disk usage",
	"doctor":        "Run the agent's own checks",
	"checks":        "Show checks or accept the server's public ports",
	"jobs":          "List jobs, their schedules, and their last runs",
	"agent-info":    "Show the environment, host, protection, and agent version",
}

// builtinCommands is every first word Run dispatches. An alias may not take one of these names. TestBuiltinCommandsAllDispatch
// keeps it in step with Run.
var builtinCommands = slices.Concat(publicCommands, helperCommands)

// checkAliases reports the first alias, in name order, that the CLI cannot run. An alias may not take the name of a built-in
// command. Its first word must be a command that talks to an agent, not another alias. It may not set -e, --config or
// --environment, because the environment comes from the command line or KEDGR_ENV. Each error names the alias.
func checkAliases(aliases map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(aliases)) {
		words := strings.Fields(aliases[name])
		if slices.Contains(builtinCommands, name) {
			return fmt.Errorf("alias %s shadows the built-in command %s", name, name)
		}
		if len(words) == 0 {
			return fmt.Errorf("alias %s: a command is required", name)
		}
		if _, another := aliases[words[0]]; another {
			return fmt.Errorf("alias %s: its first word is another alias", name)
		}
		// `key id` reads a file on this machine, which a line from a manifest may not do.
		if !slices.Contains(agentCommands, words[0]) || (words[0] == "key" && len(words) > 1 && words[1] == keyIDSubcommand) {
			return fmt.Errorf("alias %s: its first word must be a command that talks to an agent", name)
		}
		for i := 1; i < len(words); i++ {
			w := words[i]
			if w == "--" {
				break
			}
			if w == "--context" || strings.HasPrefix(w, "--context=") {
				return fmt.Errorf("alias %s: --context is not allowed", name)
			}
			if w == "-e" || w == "--project" || w == "--config" || w == "--environment" {
				return fmt.Errorf("alias %s: %s is not allowed; the environment is given on the command line or by KEDGR_ENV", name, w)
			}
			if aliasDefFlagTakesValue(words[0], w) {
				i++
			}
		}
	}
	return nil
}

// aliasDefFlagTakesValue is for validating an alias definition: which flags in the alias text take a following word.
func aliasDefFlagTakesValue(cmd, flag string) bool {
	return deploymentFlagTakesValue(cmd, flag) || slices.Contains([]string{"--since", "--tail", "--grep", "--replica"}, flag)
}

// aliasIntent is the environment, project, config and manifest directory the operator chose when invoking an alias, before
// expansion. The real command parsers must resolve the same selectors; ordinary builtin calls carry a nil intent.
type aliasIntent struct {
	name                                string
	env                                 string
	project, config, manifestDir        string
	projectGiven, configGiven, dirGiven bool
}

// programCommands are the public built-ins that programs run, where no one reads a warning about a hidden alias.
var programCommands = []string{"agent", "node", "mcp"}

// warnHiddenAlias says that the built-in command of the typed line runs although the manifest has an alias of its name, as
// one written for a CLI without that command does. The command still runs, and a manifest that cannot be read says nothing
// here: a command that needs it reports it.
func warnHiddenAlias(errout io.Writer, args []string) {
	if len(args) == 0 || !slices.Contains(publicCommands, args[0]) || slices.Contains(programCommands, args[0]) {
		return
	}
	cmd := args[0]
	line, err := readAliasLine(args[1:])
	// An empty --manifest-dir turns discovery off.
	if err == nil && line.dir != "" && manifest.HasAlias(line.dir, line.env, cmd) {
		fmt.Fprintf(errout, "warning: the built-in command %s hides the manifest's alias %s: rename the alias\n", cmd, cmd)
	}
}

// aliasLine is what the words after a command's name say about finding its alias, read before any command parses them. rest
// is every other word, and flags and manifestDir are the selector words as given.
type aliasLine struct {
	dir, env, project, config string
	fromVariable              bool // env is $KEDGR_ENV
	projectGiven, configGiven bool
	flags, manifestDir, rest  []string
}

func readAliasLine(args []string) (aliasLine, error) {
	l := aliasLine{dir: manifest.DefaultDir()}
	envGiven := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			l.rest = append(l.rest, args[i:]...)
			break
		}
		switch a {
		case "-e", "--project", "--config", "--manifest-dir":
			if i+1 == len(args) {
				return aliasLine{}, fmt.Errorf("missing value for %s", a)
			}
			i++
			if refusal := agentclient.FlagValueRefusal(a, args[i]); refusal != "" {
				return aliasLine{}, errors.New(refusal)
			}
			switch a {
			case "-e":
				l.env = args[i]
				envGiven = true
				l.flags = append(l.flags, a, args[i])
			case "--config":
				l.config = args[i]
				l.configGiven = true
				l.flags = append(l.flags, a, args[i])
			case "--project":
				l.project = args[i]
				l.projectGiven = true
				l.flags = append(l.flags, a, args[i])
			case "--manifest-dir":
				l.dir = args[i]
				l.manifestDir = []string{a, args[i]}
			}
		default:
			l.rest = append(l.rest, a)
		}
	}
	l.env, l.fromVariable = agentclient.EnvironmentName(l.env, envGiven)
	return l, nil
}

// expandAlias returns the command line the alias cmd of the manifest stands for. The person's -e, --config and --manifest-dir
// go right after the alias's first word, and every other argument the person gave goes at the end. ok reports whether cmd is
// an alias of the manifest. When it is not, err says why cmd is unknown. When it is, but the manifest's aliases cannot run,
// ok is true and err names the alias. dir is the manifest directory the alias was found in: the expanded line may not take
// --manifest-dir, and the command still has to find its project in that directory, not in the one it runs in. intent holds the
// selectors extracted from the invocation for the dispatcher to check after the real parsers run.
func expandAlias(cmd string, args []string) (expanded []string, dir string, intent *aliasIntent, ok bool, err error) {
	l, err := readAliasLine(args)
	if err != nil {
		return nil, "", nil, false, err
	}
	dir, env, project, config := l.dir, l.env, l.project, l.config
	projectGiven, configGiven := l.projectGiven, l.configGiven
	flags, manifestDir, rest := l.flags, l.manifestDir, l.rest
	if configGiven {
		if _, err := agentclient.ConfigLocation(config, true); err != nil {
			return nil, "", nil, false, err
		}
	}
	unknown := fmt.Errorf("unknown command %s", cmd)
	if env == "" {
		// Aliases live in the manifest, and an overlay is per environment, so -e is needed to read them. Without -e the CLI cannot
		// tell a typo from an alias, so the message says both.
		if _, statErr := os.Stat(filepath.Join(dir, "kedgr.yml")); statErr == nil {
			return nil, "", nil, false, fmt.Errorf("unknown command %s (an alias of the manifest needs -e)", cmd)
		}
		return nil, "", nil, false, unknown
	}
	if l.fromVariable && !scope.ValidEnvironment(env) {
		return nil, "", nil, false, fmt.Errorf("KEDGR_ENV is not a valid environment")
	}
	m, err := manifest.Load(dir, env)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil, false, unknown
	}
	if err != nil {
		return nil, "", nil, false, fmt.Errorf("unknown command %s (the manifest did not load: %v)", cmd, err)
	}
	value, found := m.Aliases[cmd]
	if !found {
		return nil, "", nil, false, unknown
	}
	if err := checkAliases(m.Aliases); err != nil {
		return nil, "", nil, true, err
	}
	words := strings.Fields(value)
	prefix := func(pairs []string) []string {
		out := append([]string{words[0]}, pairs...)
		return append(out, words[1:]...)
	}
	line := func(pairs []string) []string {
		return append(prefix(pairs), rest...)
	}
	// --manifest-dir is read for the lookup above. It goes on to the expanded line only when that command takes it.
	trusted := prefix(flags)
	expanded = line(flags)
	if withDir := line(append(slices.Clone(flags), manifestDir...)); len(manifestDir) > 0 && acceptsFlag(withDir, "--manifest-dir") {
		trusted = prefix(append(slices.Clone(flags), manifestDir...))
		expanded = withDir
	}
	intent = &aliasIntent{
		name: cmd, env: env,
		project: project, config: config,
		projectGiven: projectGiven, configGiven: configGiven,
	}
	// A complete --manifest-dir in the operator flags or the alias definition is trusted, even when the trusted prefix ends
	// in another value flag whose argument the caller will supply. An incomplete --manifest-dir is not (dirSet stays false).
	if tf, _ := parseDeploymentArgs(trusted[0], trusted[1:]); tf.dirSet { //nolint:errcheck // The complete command is parsed later; only the trusted prefix's directory matters here.
		intent.dirGiven = true
		intent.manifestDir = tf.dir
	}
	return expanded, dir, intent, true, nil
}

// checkAliasIntent refuses when the real parser resolved a different environment, project, config or manifest directory than
// the ones used to load the alias. Call it only after the ordinary environment and project validations.
func checkAliasIntent(errout io.Writer, intent *aliasIntent, env, project, config, manifestDir string, projectGiven, configGiven, dirGiven bool) int {
	if intent == nil {
		return 0
	}
	switch {
	case env != intent.env:
		fmt.Fprintf(errout, "alias %s targets environment %s but was loaded for environment %s\n", intent.name, env, intent.env)
	case projectGiven != intent.projectGiven || project != intent.project:
		fmt.Fprintf(errout, "alias %s targets a different project than the one used to load it\n", intent.name)
	case configGiven != intent.configGiven || config != intent.config:
		fmt.Fprintf(errout, "alias %s targets a different config than the one used to load it\n", intent.name)
	case dirGiven && (!intent.dirGiven || manifestDir != intent.manifestDir):
		// Refuse a directory the final parser saw that was not complete in the trusted prefix (operator flags + alias text).
		fmt.Fprintf(errout, "alias %s targets a different manifest directory than the one used to load it\n", intent.name)
	default:
		return 0
	}
	return 1
}

// acceptsFlag reports whether the command line takes flag. It asks the list that already refuses the flags a command does not
// read: changeFlags, under the key of the line's command and subcommand, or serverMutationFlags. Any other command, such as
// a read command, takes none of these flags.
func acceptsFlag(line []string, flag string) bool {
	if sub, _ := serverSubcommand(line[1:]); line[0] == "server" && isServerMutationAction(sub) {
		_, known := serverMutationFlags[flag]
		return known
	}
	f, err := parseDeploymentArgs(line[0], line[1:])
	if err != nil {
		return false
	}
	key, known := changeKey(line[0], f.pos)
	return known && slices.Contains(changeFlags[key], flag)
}
