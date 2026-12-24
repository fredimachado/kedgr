package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/gitcheck"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/session"

	"github.com/distribution/reference"
)

func problemText(p manifest.Problem, s cliStyle) string {
	location := p.File
	if location != "" && p.Line > 0 {
		location += fmt.Sprintf(":%d", p.Line)
		if p.Column > 0 {
			location += fmt.Sprintf(":%d", p.Column)
		}
	}
	p.File = ""
	if location != "" {
		return s.paint(toneAccent, terminalSafe(location)) + ": " + terminalSafe(p.String())
	}
	return terminalSafe(p.String())
}

func printProblems(w io.Writer, problems manifest.Problems, human bool) {
	s := styleFor(w, human)
	for _, p := range problems {
		fmt.Fprintln(w, problemText(p, s))
	}
	count := fmt.Sprintf("%d problems", len(problems))
	if len(problems) == 1 {
		count = "1 problem"
	}
	fmt.Fprintln(w, s.paint(toneError, count))
}

func printWarnings(w io.Writer, warnings manifest.Problems) {
	s := styleFor(w, true)
	for _, p := range warnings {
		fmt.Fprintln(w, s.paint(toneWarning, "warning:")+" "+problemText(p, s))
	}
}

// originColumn is the widest the path and value are padded to. A longer one, such as a list of hooks, is printed in full, and
// its file and line follow it.
const originColumn = 60

// printOrigins prints one line per value: its path and value, padded to the longest of them up to originColumn, then the file
// and line that write it, or default.
func printOrigins(w io.Writer, origins []manifest.Origin) {
	left := make([]string, len(origins))
	width := 0
	for i, o := range origins {
		left[i] = terminalSafe(o.Path) + ": " + originValue(o.Value)
		width = max(width, utf8.RuneCountInString(left[i]))
	}
	width = min(width, originColumn)
	for i, o := range origins {
		where := "default"
		if o.File != "" {
			where = fmt.Sprintf("%s:%d", terminalSafe(o.File), o.Line)
		}
		fmt.Fprintf(w, "%-*s  %s\n", width, left[i], where)
	}
}

// originValue is a value as config show --origin prints it: a string as it is, and anything else as compact JSON.
func originValue(v any) string {
	if s, ok := v.(string); ok {
		return terminalSafe(s)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func isDeploymentCommand(s string) bool {
	return slices.Contains(deploymentCommands, s)
}

// withRemoteFlags is the flags of a command that calls the agent, which all read -e, --config and --json, with extra.
func withRemoteFlags(extra ...string) []string {
	return append([]string{"-e", "--project", "--config", "--json"}, extra...)
}

// changeFlags is the flags each change command reads, keyed by command, or by command and subcommand where the subcommands
// differ. A flag that is not in its command's list is refused before anything is sent: a command given a flag it does not
// read would otherwise run as if the flag were not there, so --dry-run on approve would approve for real. The lists were
// taken from the code: the flags the handler reads, and for the deploy requests the fields the agent acts on for that kind.
// scale uses --manifest-dir only for project lookup when --project is omitted.
// TestScaleDoesNotLoadCheckoutManifest covers scaling without a deployment manifest.
var changeFlags = map[string][]string{
	"versions":                 withRemoteFlags("--manifest-dir"),
	"promote":                  withRemoteFlags("--manifest-dir", "--from", "--dry-run", "--request-id", "--commit"),
	"deploy":                   withRemoteFlags("--context", "--lock-wait", "--dry-run", "--diff", "--detailed-exitcode", "--request-id", "--manifest-dir", "--version", "--commit", "--adopt", "--replace-existing", "--allow-recreate"),
	"apply":                    withRemoteFlags("--context", "--dry-run", "--manifest-dir", "--commit"),
	"rollback":                 withRemoteFlags("--lock-wait", "--dry-run", "--request-id", "--to", "--revert-schema", "--adopt", "--replace-existing", "--allow-recreate"),
	"restart":                  withRemoteFlags("--lock-wait", "--dry-run", "--request-id", "--role"),
	"scale":                    withRemoteFlags("--lock-wait", "--dry-run", "--request-id", "--role", "--replicas", "--manifest-dir"),
	"exec":                     withRemoteFlags("--dry-run", "--request-id", "--role", "--service", "--interactive"),
	"run":                      withRemoteFlags("--dry-run", "--request-id", "--role", "--timeout", "--interactive"),
	"prune":                    withRemoteFlags("--dry-run", "--request-id"),
	"remove":                   withRemoteFlags("--lock-wait", "--dry-run", "--request-id", "--volumes", "--allow-recreate"),
	"destroy":                  withRemoteFlags("--dry-run", "--request-id", "--volumes", "--allow-recreate", "--confirm", "--tunnel"),
	"restore":                  withRemoteFlags("--lock-wait", "--dry-run", "--request-id", "--into", "--exec", "--role", "--service", "--timeout"),
	"wait":                     withRemoteFlags("--role", "--timeout", "--healthy"),
	"history":                  withRemoteFlags("--diff"),
	"diagnostics":              withRemoteFlags(),
	"follow":                   withRemoteFlags(),
	"audit":                    withRemoteFlags(),
	"lock status":              withRemoteFlags(),
	"lock acquire":             withRemoteFlags("--dry-run", "--message"),
	"lock release":             withRemoteFlags("--dry-run"),
	"recovery resolve":         withRemoteFlags("--dry-run", "--message"),
	"stateful clear":           withRemoteFlags("--dry-run"),
	"cancel":                   withRemoteFlags("--dry-run"),
	"job cancel":               withRemoteFlags(),
	"ingress apply":            withRemoteFlags("--lock-wait", "--dry-run", "--manifest-dir", "--request-id", "--replace-existing", "--commit"),
	"ingress status":           withRemoteFlags(),
	"alerts test":              withRemoteFlags(),
	"secret list":              withRemoteFlags("--manifest-dir"),
	"secret import":            withRemoteFlags("--dry-run"),
	"secret set missing":       {"-e", "--project", "--config", "--manifest-dir"},
	"secret set":               withRemoteFlags("--dry-run", "--registry", "--manifest-dir"),
	"secret generate":          withRemoteFlags("--dry-run", "--replace", "--bytes", "--format", "--manifest-dir"),
	"secret generate declared": withRemoteFlags("--dry-run", "--manifest-dir"),
	"secret delete":            withRemoteFlags("--dry-run"),
	"secret rm":                withRemoteFlags("--dry-run"),
	"job run":                  withRemoteFlags(),
	"job logs":                 withRemoteFlags("--run"),
	"backup list":              withRemoteFlags("--backup"),
	"backup run":               withRemoteFlags(),
	"state-backup":             withRemoteFlags(),
	"key rotate":               withRemoteFlags("--dry-run"),
	"approvals":                withRemoteFlags("--all"),
	"approve":                  withRemoteFlags(),
	"reject":                   withRemoteFlags("--message"),
	"token create":             withRemoteFlags("--dry-run", "--scope", "--agent", "--expires"),
	"token list":               withRemoteFlags(),
	"token revoke":             withRemoteFlags("--dry-run"),
	"authorization deploy":     withRemoteFlags("--manifest-dir", "--adopt", "--replace-existing", "--allow-recreate"),
	"config show":              {"-e", "--manifest-dir", "--json", "--origin"},
	"config validate":          {"-e", "--manifest-dir", "--json", "--context", "--config"},
}

type commandFlags struct {
	env, project, config, dir, commit, id, role, service, timeout, registry, message, to, replicas, confirm, backup, into, exec, scope, expires, run string
	bytes, format, diff, from, redactToken, lockWait                                                                                                 string
	json, dry, adopt, healthy, revert, replace, allowRecreate, volumes, tunnel, all, interactive, agent, origin                                      bool
	// replaceGenerated is --replace of secret generate: it replaces a stored secret. It is not replace, which is --replace-existing.
	replaceGenerated bool
	deployDiff       bool
	detailedExitCode bool
	shownDeployDiff  *deploy.Diff
	// deployRun is the lease a deploy of every app holds across its apps; nil for any other command.
	deployRun       *deployRun
	envFromVariable bool
	// dirSet is true only when --manifest-dir's value was assigned. An incomplete --manifest-dir leaves it false even if the
	// flag name was seen, including when parsing stops with a later missing-value error.
	dirSet                        bool
	pos, command, given, versions []string
	// values are the flags that took a value, each with that value, in the order given.
	values   [][2]string
	contexts []string
	help     bool
	// selection is the shared resolver's result for deploy and apply with --context, kept so a local source failure names
	// its directory and whether it is linked; it is the zero value for every other invocation.
	selection commandSelection
}

func (f commandFlags) wantsDeployFieldPreview() bool {
	return f.detailedExitCode || (f.deployDiff && !f.json)
}

func parseDeploymentArgs(cmd string, args []string) (commandFlags, error) {
	f := commandFlags{dir: "."}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			f.command = append(f.command, args[i+1:]...)
			break
		}
		if isHelpFlag(a) {
			f.help = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			f.given = append(f.given, a)
		}
		if cmd == "deploy" && a == "--diff" {
			f.deployDiff = true
			continue
		}
		switch a {
		case "--detailed-exitcode":
			f.detailedExitCode = true
		case "--json":
			f.json = true
		case "--dry-run":
			f.dry = true
		case interactiveShortFlag, "--interactive":
			f.interactive = true
		case "--adopt":
			f.adopt = true
		case "--healthy":
			f.healthy = true
		case "--replace-existing":
			f.replace = true
		case "--replace":
			f.replaceGenerated = true
		case "--allow-recreate":
			f.allowRecreate = true
		case "--volumes":
			f.volumes = true
		case "--tunnel":
			f.tunnel = true
		case "--all":
			f.all = true
		case "--agent":
			f.agent = true
		case "--origin":
			f.origin = true
		case "--revert-schema":
			f.revert = true
		default:
			if !deploymentFlagTakesValue(cmd, a) {
				if strings.HasPrefix(a, "-") {
					return f, fmt.Errorf("unknown flag %s", a)
				}
				f.pos = append(f.pos, a)
				continue
			}
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing value for %s", a)
			}
			i++
			v := args[i]
			f.values = append(f.values, [2]string{a, v})
			if a == "--context" && v == "--" {
				return f, agentclient.UsageError("--context requires PROJECT/ENV")
			}
			switch a {
			case "--context":
				f.contexts = append(f.contexts, v)
			case "--from":
				f.from = v
			case "--bytes":
				f.bytes = v
			case "--format":
				f.format = v
			case "-e":
				f.env = v
			case "--project":
				f.project = v
			case "--config":
				f.config = v
			case "--confirm":
				f.confirm = v
			case "--backup":
				f.backup = v
			case "--into":
				f.into = v
			case "--exec":
				f.exec = v
			case "--manifest-dir":
				f.dir = v
				f.dirSet = true
			case "--version":
				f.versions = append(f.versions, v)
			case "--commit":
				f.commit = v
			case "--request-id":
				if !api.ValidRequestID(v) {
					return f, errors.New("invalid --request-id: use 1 to 128 letters, digits, '.', '_' or '-', starting with a letter or digit")
				}
				f.id = v
			case "--role":
				f.role = v
			case "--service":
				f.service = v
			case "--timeout":
				f.timeout = v
			case "--lock-wait":
				if duration, err := time.ParseDuration(v); err != nil || duration <= 0 {
					return f, fmt.Errorf("--lock-wait requires a positive duration")
				}
				f.lockWait = v
			case "--registry":
				f.registry = v
			case messageShortFlag, "--message":
				f.message = v
			case "--to":
				f.to = v
			case "--replicas":
				f.replicas = v
			case "--scope":
				f.scope = v
			case "--expires":
				f.expires = v
			case "--diff":
				f.diff = v
			case "--run":
				f.run = v
			}
		}
	}
	return f, nil
}

// deploymentFlagTakesValue is shared by parsing and alias validation.
func deploymentFlagTakesValue(cmd, flag string) bool {
	switch flag {
	case "--diff":
		return cmd != "deploy"
	case "--context", "--from", "-e", "--project", "--config", "--confirm", "--backup", "--into", "--exec", "--manifest-dir", "--version", "--commit", "--request-id", "--role", "--service", "--timeout", "--lock-wait", "--registry", messageShortFlag, "--message", "--to", "--replicas", "--bytes", "--format", "--scope", "--expires", "--run":
		return true
	}
	return false
}

func countFlag(flags []string, wanted string) int {
	n := 0
	for _, flag := range flags {
		if flag == wanted {
			n++
		}
	}
	return n
}

const messageShortFlag = "-m"
const interactiveShortFlag = "-i"

var changeFlagAliases = map[string]string{messageShortFlag: "--message", interactiveShortFlag: "--interactive"}

// canonicalFlag is the name changeFlags lists a flag under: -m is --message, and -i is --interactive.
func canonicalFlag(flag string) string {
	if name, ok := changeFlagAliases[flag]; ok {
		return name
	}
	return flag
}

// changeKey is the key of changeFlags for a command and its positional arguments. ok is false when the arguments name no
// known subcommand: the handler then refuses them with its usage message.
func changeKey(cmd string, pos []string) (key string, ok bool) {
	sub := ""
	if len(pos) > 0 {
		sub = pos[0]
	}
	switch cmd {
	case "config":
		if len(pos) == 1 && (sub == "show" || sub == "validate") {
			return cmd + " " + sub, true
		}
	case "lock":
		if len(pos) == 0 || (len(pos) == 1 && sub == "status") {
			return "lock status", true
		}
		if len(pos) == 1 && (sub == "acquire" || sub == "release") {
			return "lock " + sub, true
		}
	case "recovery":
		if len(pos) == 2 && sub == "resolve" {
			return "recovery resolve", true
		}
	case "stateful":
		if len(pos) == 2 && sub == "clear" {
			return "stateful clear", true
		}
	case "ingress":
		if len(pos) == 1 && (sub == "apply" || sub == "status") {
			return "ingress " + sub, true
		}
	case "alerts":
		if len(pos) == 1 && sub == "test" {
			return "alerts test", true
		}
	case "authorization":
		if len(pos) == 1 && sub == "deploy" {
			return "authorization deploy", true
		}
	case "key":
		if len(pos) == 1 && sub == "rotate" {
			return "key rotate", true
		}
	case "job":
		if len(pos) == 2 && (sub == "run" || sub == "logs" || sub == "cancel") {
			return "job " + sub, true
		}
	case "backup":
		if len(pos) == 1 && sub == "list" {
			return "backup list", true
		}
		if len(pos) == 2 && sub == "run" {
			return "backup run", true
		}
	case "token":
		if len(pos) == 2 && (sub == "create" || sub == "revoke") || len(pos) == 1 && sub == "list" {
			return "token " + sub, true
		}
	case "secret":
		if len(pos) == 1 && sub == "list" {
			return "secret list", true
		}
		if len(pos) == 1 && sub == "import" {
			return "secret import", true
		}
		if len(pos) == 1 && sub == "set" {
			return "secret set missing", true
		}
		if len(pos) == 2 && sub == "set" {
			return "secret set", true
		}
		if len(pos) == 1 && sub == "generate" {
			return "secret generate declared", true
		}
		if len(pos) == 2 && sub == "generate" {
			return "secret generate", true
		}
		if len(pos) == 2 && (sub == "delete" || sub == "rm") {
			return "secret " + sub, true
		}
	default:
		if _, known := changeFlags[cmd]; known {
			return cmd, true
		}
	}
	return "", false
}

// refusedFlag returns the first flag given to cmd that its subcommand does not read, as the person typed it, and the name of
// the command it was given to. flag is empty when every flag is read, or when the subcommand is not known.
func refusedFlag(cmd string, f commandFlags) (flag, key string) {
	key, ok := changeKey(cmd, f.pos)
	if !ok {
		return "", ""
	}
	for _, typed := range f.given {
		if !slices.Contains(changeFlags[key], canonicalFlag(typed)) {
			return typed, key
		}
	}
	return "", key
}

// isChangeFlag reports whether word is a flag of the command and subcommand that pos names.
func isChangeFlag(cmd string, pos []string, word string) bool {
	return slices.ContainsFunc(changeCommandKeys(cmd, pos), func(key string) bool {
		return slices.Contains(changeFlags[key], canonicalFlag(word))
	})
}

// flagValueRefusal refuses the first value that is another flag of the command. It needs the whole line, because the
// positional arguments decide which flags the command has.
func flagValueRefusal(cmd string, f commandFlags) string {
	for _, given := range f.values {
		if refusal := agentclient.FlagValueRefusal(given[0], given[1], func(word string) bool { return isChangeFlag(cmd, f.pos, word) }); refusal != "" {
			return refusal
		}
	}
	return ""
}

func contextChangeKey(cmd string, f commandFlags) (string, error) {
	key, known := changeKey(cmd, f.pos)
	if !known {
		usage := argumentsAfterDashDashRefusal(cmd, f)
		switch cmd {
		case "config":
			usage = "config requires show or validate"
		case "lock":
			usage = "invalid lock command"
		case "secret":
			usage = "invalid secret command"
		}
		if specific := subcommandUsage(cmd, f.pos); specific != "" {
			usage = specific
		}
		return "", agentclient.UsageError(usage)
	}
	if !slices.Contains(changeFlags[key], "--context") {
		return "", agentclient.UsageError(fmt.Sprintf("--context is not a flag of %s", key))
	}
	if key == "deploy" || key == "apply" {
		if err := checkDeployArgs(key, f); err != nil {
			return "", err
		}
	}
	return key, nil
}

const deployContextUsage = "usage: kedgr deploy [APP] --context PROJECT/ENV [flags]"
const applyContextUsage = "usage: kedgr apply --context PROJECT/ENV [--config FILE] [--manifest-dir DIR] [--commit COMMIT] [--dry-run] [--json]"

// selectorUsage is the usage line of deploy or apply with --context.
func selectorUsage(cmd string) string {
	if cmd == "apply" {
		return applyContextUsage
	}
	return deployContextUsage
}

// checkDeployArgs refuses what is wrong with the arguments of deploy or apply alone, before configuration, credentials or a
// manifest are read: arguments after --, the number of apps, the --version syntax and flags that need an app. What depends on
// the manifest, such as an app's kind, is checked once it is loaded.
func checkDeployArgs(cmd string, f commandFlags) error {
	if len(f.command) > 0 {
		return agentclient.UsageError(argumentsAfterDashDashRefusal(cmd, f))
	}
	if cmd == "apply" {
		if len(f.pos) != 0 {
			return agentclient.UsageError(argumentsAfterDashDashRefusal(cmd, f))
		}
		return nil
	}
	switch {
	case len(f.pos) > 1 && len(f.contexts) != 0:
		return agentclient.UsageError(selectorUsage(cmd))
	case len(f.pos) > 1:
		return agentclient.UsageError("command requires an app")
	case len(f.pos) == 1 && len(f.versions) > 1:
		return agentclient.UsageError("--version given more than once")
	case len(f.pos) == 1 && len(f.versions) == 1 && strings.Contains(f.versions[0], "="):
		return agentclient.UsageError("--version APP=REF is for deploy without an app")
	case len(f.pos) == 1:
		return nil
	}
	for _, needsApp := range []struct {
		given bool
		flag  string
	}{{f.adopt, "--adopt"}, {f.replace, "--replace-existing"}, {f.allowRecreate, "--allow-recreate"}, {f.id != "", "--request-id"}} {
		if needsApp.given {
			return agentclient.UsageError(fmt.Sprintf("%s needs an app: kedgr deploy APP %s", needsApp.flag, needsApp.flag))
		}
	}
	_, _, err := splitAllVersions(f.versions)
	return err
}

// captureDeployCheckout is the first checkout read of a command that sends the manifest.
var captureDeployCheckout = gitcheck.Capture

// namesTag reports whether the one version of a deploy of one app is a mutable tag.
func namesTag(f commandFlags) bool {
	return len(f.versions) == 1 && !strings.Contains(f.versions[0], "@") && !bareSHA256(f.versions[0])
}

func deployDiffFlagError(f commandFlags) string {
	if f.detailedExitCode && !f.dry {
		return "--detailed-exitcode requires --dry-run"
	}
	if f.detailedExitCode && f.adopt {
		return "--detailed-exitcode with --adopt is unsupported"
	}
	if f.deployDiff && f.adopt {
		return "--diff with --adopt is unsupported"
	}
	return ""
}

var newDeploymentHTTPClient = agentclient.NewHTTPClient

func runLocalConfig(f commandFlags, out, errout io.Writer) int {
	var selected commandSelection
	if len(f.contexts) != 0 {
		var err error
		selected, err = resolveSelection("config validate", selectionInput{
			contexts: f.contexts, project: f.project, env: f.env, config: f.config, dir: f.dir,
			projectGiven: slices.Contains(f.given, "--project"), envGiven: slices.Contains(f.given, "-e"),
			dirGiven: f.dirSet, configGiven: slices.Contains(f.given, "--config"),
		})
		if err != nil {
			var usage agentclient.UsageError
			if errors.As(err, &usage) {
				return refuseUsage(errout, terminalSafe(err.Error()), changeUsage("config", f.pos, false), !f.json)
			}
			fmt.Fprintln(errout, err)
			return 1
		}
		f.dir, f.env = selected.selector.ManifestDir, selected.selector.Environment
	}
	loaded, err := manifest.LoadDetailed(f.dir, f.env)
	if err != nil {
		var problems manifest.Problems
		if f.pos[0] == "validate" && errors.As(err, &problems) {
			printProblems(errout, problems, !f.json)
			return 1
		}
		fmt.Fprintln(errout, localSourceError(selected, err))
		return 1
	}
	if err := checkSelectedProject(selected, loaded.Manifest.Project); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	if f.pos[0] == "validate" {
		return validateConfig(out, errout, f.dir, f.env, f.json, loaded)
	}
	if f.origin {
		origins, err := loaded.Origins()
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		if f.json {
			b, _ := json.Marshal(origins) //nolint:errcheck // Origins decodes these values from the successfully marshaled manifest.
			return printResponse(out, errout, b, true)
		}
		printOrigins(out, origins)
		return 0
	}
	b, _ := json.Marshal(loaded.Manifest) //nolint:errcheck // Manifest loading validates retention.keep as an integer or string.
	return printResponse(out, errout, b, f.json)
}

// subcommandUsage is the usage that a command taking exactly one subcommand and nothing else prints when pos is not that
// subcommand. It is "" for any other command, or when pos is right.
func subcommandUsage(cmd string, pos []string) string {
	var want, usage string
	switch cmd {
	case "key":
		want, usage = "rotate", "usage: key rotate -e ENV [--dry-run] [--json]"
	case "authorization":
		want, usage = "deploy", authorizationUsage
	default:
		return ""
	}
	if len(pos) == 1 && pos[0] == want {
		return ""
	}
	return usage
}

// deploymentTarget resolves the agent target of a command of runDeployment. Deploy and apply with --context take the
// configuration, pair and manifest directory from the shared resolver, and require that directory before reading it. A
// single mutable-tag deploy captures its checkout identity before the target is resolved or the manifest read. code is
// nonzero when the command must end, after its diagnostic is printed.
func deploymentTarget(ctx context.Context, cmd string, f *commandFlags, errout io.Writer) (target *agentclient.Target, cfgPath string, before gitcheck.Identity, code int) {
	if len(f.contexts) != 0 {
		selected, err := resolveSelection(cmd, selectionInput{
			contexts: f.contexts, project: f.project, env: f.env, config: f.config, dir: f.dir,
			projectGiven: slices.Contains(f.given, "--project"), envGiven: slices.Contains(f.given, "-e"),
			dirGiven: f.dirSet, configGiven: slices.Contains(f.given, "--config"),
		})
		if err != nil {
			var usage agentclient.UsageError
			if errors.As(err, &usage) {
				return nil, "", before, refuseUsage(errout, terminalSafe(err.Error()), selectorUsage(cmd), false)
			}
			fmt.Fprintln(errout, terminalSafe(err.Error()))
			return nil, "", before, 1
		}
		f.selection = selected
		f.dir, f.env, f.project = selected.selector.ManifestDir, selected.selector.Environment, selected.selector.Project
		if info, err := os.Stat(f.dir); err != nil || !info.IsDir() {
			if err == nil {
				err = &fs.PathError{Op: "open", Path: f.dir, Err: errors.New("not a directory")}
			}
			fmt.Fprintln(errout, localSourceError(selected, err))
			return nil, "", before, 1
		}
	}
	var err error
	if len(f.contexts) == 0 {
		cfgPath, err = agentclient.ConfigPath(f.config, slices.Contains(f.given, "--config"))
		if err != nil {
			var usage agentclient.UsageError
			if errors.As(err, &usage) {
				return nil, "", before, refuseUsage(errout, err.Error(), changeUsage(cmd, f.pos, false), !f.json)
			}
			fmt.Fprintln(errout, err)
			return nil, "", before, 1
		}
	}
	// A mutable tag needs the identity from before target resolution or manifest loading reads the checkout.
	if cmd == "deploy" && len(f.pos) == 1 && namesTag(*f) {
		before, err = captureDeployCheckout(ctx, f.dir)
		if err != nil {
			fmt.Fprintln(errout, err)
			return nil, "", before, 1
		}
	}
	if len(f.contexts) != 0 {
		target, err = f.selection.target(ctx)
		if err != nil {
			fmt.Fprintln(errout, err)
			return nil, "", before, 1
		}
		return target, f.selection.location.Value, before, 0
	}
	target, err = agentclient.ResolveContext(ctx, cfgPath, agentclient.Selector{Project: f.project, Environment: f.env, ManifestDir: f.dir})
	if err != nil {
		if f.project == "" && (cmd == "deploy" || cmd == "apply" || (cmd == "ingress" && len(f.pos) > 0 && f.pos[0] == "apply")) {
			if _, _, projectErr := manifest.ProjectName(f.dir); projectErr != nil {
				if _, loadErr := manifest.Load(f.dir, f.env); loadErr != nil {
					fmt.Fprintln(errout, loadErr)
					return nil, "", before, 1
				}
			}
		}
		fmt.Fprintln(errout, err)
		return nil, "", before, 1
	}
	return target, cfgPath, before, 0
}

// runDeployment runs a command of deploymentCommands. dir is where the project is looked for when the line has no --manifest-dir.
// intent is non-nil for an expanded alias: after ordinary validation, the parsed selectors must match it.
func runDeployment(cmd string, args []string, out, errout io.Writer, dir string, intent *aliasIntent) (code int) {
	if (cmd == "versions" || cmd == "promote" || cmd == "authorization") && slices.Contains(args, "--") {
		return refuseUsage(errout, fmt.Sprintf("%s accepts no arguments after --", cmd), changeUsage(cmd, nil, false), false)
	}
	f, err := parseDeploymentArgs(cmd, args)
	if refusal := flagValueRefusal(cmd, f); refusal != "" && !f.help {
		return refuseUsage(errout, refusal, changeUsage(cmd, f.pos, len(f.contexts) != 0), !f.json)
	}
	if err != nil {
		return refuseUsage(errout, err.Error(), changeUsage(cmd, f.pos, len(f.contexts) != 0), false)
	}
	if f.help {
		return printChangeHelp(cmd, f, out, errout)
	}
	usageLine := func() string { return changeUsage(cmd, f.pos, len(f.contexts) != 0) }
	if len(f.contexts) > 0 {
		if intent != nil {
			return refuseUsage(errout, "--context is not allowed for an alias", usageLine(), !f.json)
		}
		if _, err := contextChangeKey(cmd, f); err != nil {
			return refuseUsage(errout, err.Error(), usageLine(), !f.json)
		}
	}
	if cmd == "config" && len(f.pos) == 1 && f.pos[0] == "validate" && len(f.contexts) == 0 && slices.Contains(f.given, "--config") {
		return refuseUsage(errout, "--config requires --context for config validate", usageLine(), !f.json)
	}
	if cmd == "config" && len(f.contexts) > 0 && slices.Contains(args, "--") {
		return refuseUsage(errout, argumentsAfterDashDashRefusal(cmd, f), usageLine(), !f.json)
	}
	if len(f.contexts) == 0 {
		f.env, f.envFromVariable = agentclient.EnvironmentName(f.env, slices.Contains(f.given, "-e"))
		if !scope.ValidEnvironment(f.env) {
			if f.envFromVariable {
				return refuseUsage(errout, "KEDGR_ENV is not a valid environment", usageLine(), !f.json)
			}
			return refuseUsage(errout, "valid -e environment required", usageLine(), !f.json)
		}
	}
	projectGiven := slices.Contains(f.given, "--project")
	if projectGiven && !scope.ValidProject(f.project) {
		return refuseUsage(errout, "valid --project required", usageLine(), !f.json)
	}
	if f.volumes && cmd != "remove" && cmd != "destroy" {
		return refuseUsage(errout, "--volumes applies to remove and destroy only", usageLine(), !f.json)
	}
	if f.all && cmd != "approvals" {
		return refuseUsage(errout, "--all applies to approvals only", usageLine(), !f.json)
	}
	if (f.tunnel || f.confirm != "") && cmd != "destroy" {
		return refuseUsage(errout, "--tunnel and --confirm apply to destroy only", usageLine(), !f.json)
	}
	if cmd == "destroy" && len(f.pos) != 0 {
		return refuseUsage(errout, "destroy takes no app, and --confirm must name the project and the environment, as project/environment", usageLine(), !f.json)
	}
	if usage := subcommandUsage(cmd, f.pos); usage != "" {
		return refuseUsage(errout, usage, "", !f.json)
	}
	// Arguments after -- are a command for exec, run and restore --exec only. Anywhere else a flag there is not
	// read, so --dry-run after -- would run the change for real.
	if len(f.command) > 0 && !takesTrailingCommand(cmd, f) {
		return refuseUsage(errout, argumentsAfterDashDashRefusal(cmd, f), usageLine(), !f.json)
	}
	// stateful clear's arguments are checked before the target is resolved, so wrong ones get the usage line.
	if cmd == "stateful" {
		if _, _, usage := targetRequest(cmd, f); usage != "" {
			return refuseUsage(errout, usage, "", !f.json)
		}
	}
	if (f.backup != "" && cmd != "backup") || ((f.into != "" || f.exec != "") && cmd != "restore") {
		return refuseUsage(errout, "--backup applies to backup list, and --into and --exec to restore", usageLine(), !f.json)
	}
	if flag, key := refusedFlag(cmd, f); flag != "" {
		return refuseUsage(errout, fmt.Sprintf("%s is not a flag of %s", flag, key), usageLine(), !f.json)
	}
	if msg := deployDiffFlagError(f); msg != "" {
		return refuseUsage(errout, msg, usageLine(), !f.json)
	}
	// The --context gate already ran these checks for that form.
	if (cmd == "deploy" || cmd == "apply") && len(f.contexts) == 0 {
		if err := checkDeployArgs(cmd, f); err != nil {
			return refuseUsage(errout, err.Error(), usageLine(), !f.json)
		}
	}
	if cmd == "promote" {
		if len(f.pos) != 1 || !scope.ValidEnvironment(f.from) || f.from == f.env || countFlag(f.given, "--from") != 1 {
			return refuseUsage(errout, "promote requires one app and one different valid --from environment", usageLine(), !f.json)
		}
	}
	if cmd == "versions" && len(f.pos) != 1 {
		return refuseUsage(errout, "versions requires one app", usageLine(), !f.json)
	}
	configGiven := slices.Contains(f.given, "--config")
	if code := checkAliasIntent(errout, intent, f.env, f.project, f.config, f.dir, projectGiven, configGiven, f.dirSet); code != 0 {
		return code
	}
	if !f.dirSet && len(f.contexts) == 0 {
		if intent == nil {
			dir = manifest.DefaultDir()
		}
		f.dir = dir
	}
	if cmd == "config" {
		if len(f.pos) != 1 || (f.pos[0] != "show" && f.pos[0] != "validate") {
			return refuseUsage(errout, "config requires show or validate", usageLine(), !f.json)
		}
		return runLocalConfig(f, out, errout)
	}
	ctx, stop := commandContext()
	defer finishInterrupt(ctx, stop, &code)
	target, cfgPath, checkoutBefore, code := deploymentTarget(ctx, cmd, &f, errout)
	if code != 0 {
		return code
	}
	f.project = target.Project
	u, token, prefix := target.Base, target.Token, target.Prefix
	if key, ok := changeKey(cmd, f.pos); ok && !slices.Contains(readOnlyCommands, key) && len(f.contexts) == 0 {
		printBanner(errout, scope.ID{Project: f.project, Environment: f.env}, "at "+u.String(), f.envFromVariable, !f.json)
	}
	if cmd == "destroy" && f.confirm != (scope.ID{Project: f.project, Environment: f.env}).String() {
		return refuseUsage(errout, "destroy takes no app, and --confirm must name the project and the environment, as project/environment", usageLine(), !f.json)
	}
	if cmd == "approvals" || cmd == "approve" || cmd == "reject" {
		return runApprovalCommand(ctx, cmd, f, u, prefix, token, out, errout)
	}
	if cmd == "token" {
		return runTokenCommand(ctx, f, u, prefix, token, out, errout)
	}
	if cmd == "authorization" {
		return runAuthorization(ctx, agentclient.NewHTTPClient(), f, target, out, errout)
	}
	if cmd == "job" {
		return runJobCommand(ctx, f, u, prefix, token, out, errout)
	}
	if cmd == "backup" {
		return runBackupCommand(ctx, f, u, prefix, token, out, errout)
	}
	if cmd == "state-backup" {
		return runStateBackupCommand(ctx, f, u, prefix, token, out, errout)
	}
	if cmd == "secret" {
		if exit, ok := runSecretSubcommand(ctx, f, u, prefix, token, target, out, errout); ok {
			return exit
		}
	}
	client := newDeploymentHTTPClient()
	if cmd == "follow" {
		return runFollow(ctx, client, target, f, out, errout)
	}
	if cmd == "promote" {
		return runPromote(ctx, client, target, cfgPath, f.from, f, out, errout)
	}
	if cmd == "versions" {
		return runVersions(ctx, client, target, f, out, errout)
	}
	method := "GET"
	endpoint := ""
	var body any
	var enteredValues []string
	switch cmd {
	case "deploy", "rollback", "restart", "scale", "exec", "run", "prune", "remove", "destroy":
		if cmd == "deploy" && len(f.pos) == 0 {
			return runDeployAll(ctx, f, target, out, errout)
		}
		if cmd != "prune" && cmd != "destroy" && len(f.pos) != 1 || (cmd == "prune" || cmd == "destroy") && len(f.pos) != 0 {
			return refuseUsage(errout, "command requires an app", usageLine(), !f.json)
		}
		var req api.DeployRequest
		if cmd != "prune" && cmd != "destroy" {
			req.App = f.pos[0]
		}
		req.Confirm = f.confirm
		req.Tunnel = f.tunnel
		if len(f.versions) > 0 {
			req.Version = f.versions[0]
		}
		req.Commit = f.commit
		req.RequestID = f.id
		req.DryRun = f.dry
		req.Adopt = f.adopt
		req.Role = f.role
		req.Service = f.service
		req.RevertSchema = f.revert
		req.ReplaceExisting = f.replace
		req.AllowRecreate = f.allowRecreate
		req.Volumes = f.volumes
		req.Command = f.command
		req.Timeout = f.timeout
		if f.id == "" {
			if req.RequestID, err = agentclient.NewRequestID(); err != nil {
				return 1
			}
		}
		if f.to != "" {
			req.TargetRelease, err = strconv.ParseInt(f.to, 10, 64)
			if err != nil || req.TargetRelease < 1 {
				return refuseUsage(errout, "invalid --to", usageLine(), !f.json)
			}
		}
		if f.replicas != "" {
			v, e := strconv.Atoi(f.replicas)
			if e != nil {
				return refuseUsage(errout, "invalid --replicas", usageLine(), !f.json)
			}
			if v < 0 {
				return refuseUsage(errout, "invalid --replicas: must be 0 or more", usageLine(), !f.json)
			}
			req.Replicas = &v
		}
		if cmd == "scale" && req.Replicas == nil {
			return refuseUsage(errout, "scale requires --replicas", usageLine(), !f.json)
		}
		if cmd == "exec" && f.role != "" && f.service != "" {
			return refuseUsage(errout, "--role and --service cannot be combined", usageLine(), !f.json)
		}
		if cmd == "exec" && len(req.Command) == 0 {
			return refuseUsage(errout, "exec requires a command after --", usageLine(), !f.json)
		}
		if cmd == "run" && len(req.Command) == 0 {
			return refuseUsage(errout, "run requires a command after --", usageLine(), !f.json)
		}
		// A dry run shows what would run, so -i changes nothing about it.
		if f.interactive && !f.dry {
			return runInteractive(ctx, target, session.Request{Kind: cmd, App: req.App, Role: req.Role, Service: req.Service, Command: req.Command, Timeout: req.Timeout}, os.Stdin, out, errout)
		}
		if cmd == "deploy" {
			// The checkout is captured before the manifest is read, and a failure is reported after the usage and the project.
			var checkoutErr error
			if !namesTag(f) {
				checkoutBefore, checkoutErr = captureDeployCheckout(ctx, f.dir)
			}
			loaded, e := loadDeployManifest(f.dir, f.env)
			if e != nil {
				fmt.Fprintln(errout, localSourceError(f.selection, e))
				return 1
			}
			m := loaded.Manifest
			if e := checkSelectedProject(f.selection, m.Project); e != nil {
				fmt.Fprintln(errout, e)
				return 1
			}
			if !manifestMatchesTarget(errout, f.dir, m.Project, target.Project) {
				return 2
			}
			if req.Version != "" && m.Apps[req.App].Kind == "image" {
				selected, selectErr := m.ImageReference(req.App, req.Version)
				if selectErr != nil {
					fmt.Fprintln(errout, selectErr)
					return 1
				}
				if _, canonical := selected.(reference.Canonical); !canonical {
					return runSingleTagDeploy(ctx, client, target, f, loaded, req, selected, checkoutBefore, out, errout)
				}
			}
			if e := agentclient.CheckDeployVersion(m, &req); e != nil {
				switch {
				case errors.Is(e, agentclient.ErrVersionRequired):
					printRefusal(errout, "deploy requires --version", !f.json)
					return 2
				case errors.Is(e, agentclient.ErrVersionNotAllowed):
					printRefusal(errout, "--version does not apply to a compose app", !f.json)
					return 2
				}
				fmt.Fprintln(errout, e)
				return 1
			}
			if checkoutErr != nil {
				fmt.Fprintln(errout, checkoutErr)
				return 1
			}
			co, e := agentclient.PrepareCapturedDeployFiles(ctx, f.dir, f.env, loaded, []*api.DeployRequest{&req}, checkoutBefore)
			if e != nil {
				fmt.Fprintln(errout, e)
				return 1
			}
			printCheckoutBanner(errout, f, target, co)
			warnCheckout(errout, f.commit, co)
			if e := refuseLocalChanges(ctx, client, target, req.Manifest.Protected, co); e != nil {
				fmt.Fprintln(errout, e)
				return 1
			}
			if e := agentclient.CheckAgentVersion(ctx, client, target, req.Manifest); e != nil {
				printRefusal(errout, terminalSafe(e.Error()), !f.json)
				return 1
			}
			if f.wantsDeployFieldPreview() {
				return runDeployFieldPreview(ctx, client, target, f, req, false, out, errout)
			}
		}
		method = "POST"
		endpoint = cmd
		if cmd == "deploy" {
			endpoint = "deploys"
		}
		body = req
	case "apply":
		checkoutBefore, checkoutErr := captureDeployCheckout(ctx, f.dir)
		loaded, e := loadDeployManifest(f.dir, f.env)
		if e != nil {
			fmt.Fprintln(errout, localSourceError(f.selection, e))
			return 1
		}
		m := loaded.Manifest
		if e := checkSelectedProject(f.selection, m.Project); e != nil {
			fmt.Fprintln(errout, e)
			return 1
		}
		if !manifestMatchesTarget(errout, f.dir, m.Project, target.Project) {
			return 2
		}
		// The request carries the checkout's commit and local-changes flag as a deploy does. The checkout is read before
		// the version check, so a failed read contacts no agent.
		if checkoutErr != nil {
			fmt.Fprintln(errout, checkoutErr)
			return 1
		}
		stamp := api.DeployRequest{Commit: f.commit}
		co, e := agentclient.PrepareCapturedDeployFiles(ctx, f.dir, f.env, loaded, []*api.DeployRequest{&stamp}, checkoutBefore)
		if e != nil {
			fmt.Fprintln(errout, e)
			return 1
		}
		printCheckoutBanner(errout, f, target, co)
		warnCheckout(errout, f.commit, co)
		if e := agentclient.CheckAgentVersion(ctx, client, target, *m); e != nil {
			printRefusal(errout, terminalSafe(e.Error()), !f.json)
			return 1
		}
		if e := refuseLocalChanges(ctx, client, target, m.Protected, co); e != nil {
			fmt.Fprintln(errout, e)
			return 1
		}
		method = "POST"
		endpoint = "apply"
		body = api.ApplyRequest{Manifest: stamp.Manifest, Commit: stamp.Commit, Modified: stamp.Modified, DryRun: f.dry}
	case "restore":
		// A restore fills a new volume, or feeds a command in a running container: exactly one of the two.
		if len(f.pos) != 1 || f.pos[0] == "" || (f.into == "") == (f.exec == "") || f.exec != "" && len(f.command) == 0 {
			printRefusal(errout, restoreUsage, !f.json)
			return 2
		}
		if f.into != "" && (f.role != "" || f.service != "" || f.timeout != "" || len(f.command) > 0) {
			return refuseUsage(errout, "--role, --service, --timeout and a command belong to restore --exec", restoreUsage, !f.json)
		}
		if f.role != "" && f.service != "" {
			return refuseUsage(errout, "--role and --service cannot be combined", restoreUsage, !f.json)
		}
		id := f.id
		if id == "" {
			if id, err = agentclient.NewRequestID(); err != nil {
				return 1
			}
		}
		method = "POST"
		endpoint = "restore"
		if f.exec != "" {
			body = api.RestoreRequest{Key: f.pos[0], App: f.exec, Service: &f.service, Role: &f.role, Command: f.command, Timeout: &f.timeout, DryRun: f.dry, RequestID: id}
		} else {
			body = api.RestoreRequest{Key: f.pos[0], Into: f.into, DryRun: f.dry, RequestID: id}
		}
	case "history", "wait":
		if cmd == "history" && f.diff != "" {
			if len(f.pos) < 1 || len(f.pos) > 2 || !releaseNumber(f.diff) || len(f.pos) == 2 && !releaseNumber(f.pos[1]) {
				printRefusal(errout, historyDiffUsage, !f.json)
				return 2
			}
			endpoint = "history/" + url.PathEscape(f.pos[0]) + "/diff"
			break
		}
		if cmd == "history" && len(f.pos) == 0 && !slices.Contains(f.given, "--diff") {
			endpoint = "history"
			break
		}
		if len(f.pos) != 1 {
			return refuseUsage(errout, "command requires an app", usageLine(), !f.json)
		}
		endpoint = cmd + "/" + url.PathEscape(f.pos[0])
	case "diagnostics":
		if len(f.pos) != 1 || f.pos[0] == "" {
			return refuseUsage(errout, "usage: diagnostics OPERATION_ID -e ENV [--json]", "", !f.json)
		}
		endpoint = "operations/" + url.PathEscape(f.pos[0]) + "/diagnostics"
	case "audit":
		if len(f.pos) != 0 {
			return refuseUsage(errout, "", usageLine(), !f.json)
		}
		endpoint = "audit"
	case "lock":
		if len(f.pos) == 0 || len(f.pos) == 1 && f.pos[0] == "status" {
			endpoint = "lock"
		} else if len(f.pos) == 1 && (f.pos[0] == "acquire" || f.pos[0] == "release") {
			if f.pos[0] == "acquire" && f.message == "" {
				return refuseUsage(errout, "lock acquire requires -m", usageLine(), !f.json)
			}
			endpoint = "lock/" + f.pos[0]
			method = "POST"
			body = api.LockRequest{DryRun: f.dry, Message: f.message}
		} else {
			return refuseUsage(errout, "invalid lock command", usageLine(), !f.json)
		}
	case "cancel", "recovery", "stateful":
		var refusal string
		if endpoint, body, refusal = targetRequest(cmd, f); refusal != "" {
			return refuseUsage(errout, refusal, usageLine(), !f.json)
		}
		method = "POST"
	case "ingress":
		if len(f.pos) != 1 || (f.pos[0] != "apply" && f.pos[0] != "status") {
			printRefusal(errout, "usage: ingress apply|status", !f.json)
			return 2
		}
		if f.pos[0] == "status" {
			endpoint = "ingress/status"
		} else {
			checkoutBefore, checkoutErr := captureDeployCheckout(ctx, f.dir)
			loaded, e := loadDeployManifest(f.dir, f.env)
			if e != nil {
				fmt.Fprintln(errout, e)
				return 1
			}
			m := loaded.Manifest
			if !manifestMatchesTarget(errout, f.dir, m.Project, target.Project) {
				return 2
			}
			if e := agentclient.CheckAgentVersion(ctx, client, target, *m); e != nil {
				printRefusal(errout, terminalSafe(e.Error()), !f.json)
				return 1
			}
			if checkoutErr != nil {
				fmt.Fprintln(errout, checkoutErr)
				return 1
			}
			req := api.DeployRequest{RequestID: f.id, DryRun: f.dry, ReplaceExisting: f.replace, Commit: f.commit}
			co, e := agentclient.PrepareCapturedDeployFiles(ctx, f.dir, f.env, loaded, []*api.DeployRequest{&req}, checkoutBefore)
			if e != nil {
				fmt.Fprintln(errout, e)
				return 1
			}
			warnCheckout(errout, f.commit, co)
			if e := refuseLocalChanges(ctx, client, target, m.Protected, co); e != nil {
				fmt.Fprintln(errout, e)
				return 1
			}
			if req.RequestID == "" {
				if req.RequestID, err = agentclient.NewRequestID(); err != nil {
					return 1
				}
			}
			method = "POST"
			endpoint = "ingress/apply"
			body = req
		}
	case "alerts":
		if len(f.pos) != 1 || f.pos[0] != "test" {
			printRefusal(errout, "usage: alerts test", !f.json)
			return 2
		}
		endpoint = "alerts/test"
		method = "POST"
	case "key":
		endpoint = "key/rotate"
		method = "POST"
		body = api.DryRunRequest{DryRun: f.dry}
	case "secret":
		if len(f.pos) == 1 && f.pos[0] == "list" {
			endpoint = "secrets"
		} else if len(f.pos) == 1 && f.pos[0] == "import" {
			imp, values, code := prepareSecretImport(ctx, f, errout)
			if code != 0 {
				return code
			}
			enteredValues = append(enteredValues, values...)
			endpoint = "secrets/import"
			method = "POST"
			body = imp
		} else if len(f.pos) == 2 && (f.pos[0] == "set" || f.pos[0] == "delete" || f.pos[0] == "rm") {
			if f.pos[0] == "set" {
				var inventory []storedSecret
				inventoryLoaded := false
				stored := func() ([]storedSecret, bool) {
					if inventoryLoaded {
						return inventory, true
					}
					var ok bool
					inventory, ok = storedSecrets(ctx, client, agentURL(u, prefix, "secrets"), token, out, errout, !f.json)
					inventoryLoaded = ok
					return inventory, ok
				}
				if handled, code := guideNamedCloudflareCredential(ctx, f, target, stored, out, errout); handled {
					return code
				}
				value, registry, code := secretValue(ctx, f, errout, stored, appliedAccountOf(client, target), token)
				if code != 0 {
					return code
				}
				endpoint = "secrets"
				method = "POST"
				body = api.SecretRequest{Name: &f.pos[1], Value: &value, Registry: &registry, DryRun: &f.dry}
				enteredValues = append(enteredValues, value)
			} else {
				endpoint = "secrets/" + url.PathEscape(f.pos[1])
				method = "DELETE"
				body = api.SecretRequest{DryRun: &f.dry}
			}
		} else if len(f.pos) == 2 && f.pos[0] == "generate" {
			req, code := secretGenerateRequest(f, errout)
			if code != 0 {
				return code
			}
			if !req.Replace {
				m, loadErr := manifest.Load(f.dir, f.env)
				if loadErr != nil {
					if _, statErr := os.Stat(filepath.Join(f.dir, "kedgr.yml")); statErr == nil {
						fmt.Fprintf(errout, "manifest not loaded: %v\n", loadErr)
					}
				} else if m.Project == target.Project && len(m.SecretReaders(req.Name)) > 0 {
					req.Manifest = m
					for _, app := range m.SecretReaders(req.Name) {
						if m.Apps[app].Kind != "compose" {
							continue
						}
						file, err := agentclient.ReadComposeFile(f.dir, m.Apps[app].File)
						if err != nil {
							continue
						}
						if req.ComposeFiles == nil {
							req.ComposeFiles = map[string]string{}
						}
						req.ComposeFiles[app] = file
					}
				}
			}
			endpoint = "secrets/generate"
			method = "POST"
			body = req
		} else {
			return refuseUsage(errout, "invalid secret command", usageLine(), !f.json)
		}
	}
	if cmd == "wait" {
		client = agentclient.WithTimeout(client, 11*time.Minute)
	}
	return sendCommand(ctx, client, u, prefix, token, method, endpoint, body, f, cmd, out, errout, enteredValues...)
}

// runSecretSubcommand serves the secret subcommands runDeployment hands off whole: list with --manifest-dir, and set and
// generate without names. ok is false for every other secret command, which runDeployment sends itself.
func runSecretSubcommand(ctx context.Context, f commandFlags, u *url.URL, prefix, token string, target *agentclient.Target, out, errout io.Writer) (exit int, ok bool) {
	if len(f.pos) != 1 {
		return 0, false
	}
	switch {
	case f.pos[0] == "list" && slices.Contains(f.given, "--manifest-dir"):
		return runSecretList(ctx, f, u, prefix, token, out, errout), true
	case f.pos[0] == "set":
		return runSecretSetMissing(ctx, f, target, f.dir, out, errout), true
	case f.pos[0] == "generate":
		return runSecretGenerateDeclared(ctx, f, target, f.dir, out, errout), true
	}
	return 0, false
}

func requestWaitLabel(cmd string, f commandFlags, method string) string {
	key, ok := changeKey(cmd, f.pos)
	if !ok {
		return ""
	}
	switch key {
	case "wait":
		return "waiting for app"
	case "ingress status":
		return "reading ingress status"
	case "alerts test":
		return "testing alerts"
	case "key rotate":
		if f.dry {
			return "checking key rotation"
		}
		return "rotating key"
	case "secret set":
		if f.dry {
			return "checking secret"
		}
		return "storing secret"
	case "deploy":
		if method == http.MethodPost {
			if f.dry {
				return "checking deploy"
			}
			return "deploying"
		}
	}
	return ""
}

// prepareSecretImport reads the import and keeps its values for later redaction.
func prepareSecretImport(ctx context.Context, f commandFlags, errout io.Writer) (api.SecretImport, []string, int) {
	if stdinTerminal() {
		printRefusal(errout, "pipe NAME=value lines into secret import: standard input is a terminal", !f.json)
		return api.SecretImport{}, nil, 2
	}
	imp, err := readSecretImport(ctx, f.dry)
	if err != nil {
		fmt.Fprintln(errout, err)
		return api.SecretImport{}, nil, 1
	}
	var values []string
	for _, entry := range imp.Secrets {
		values = append(values, entry.Value)
	}
	return imp, values, 0
}

// sendCommand sends one change or read request to the agent and follows what the agent answers: a held approval, an
// operation to watch to its end, or a result to print. It is what runDeployment does once it has built the request. base is
// the agent's URL, which it does not change.
func sendCommand(ctx context.Context, client *http.Client, base *url.URL, prefix, token, method, endpoint string, body any, f commandFlags, cmd string, out, errout io.Writer, enteredValues ...string) int {
	target := &agentclient.Target{Base: base, Prefix: prefix, Token: token, Env: f.env, Project: f.project}
	for _, value := range append([]string(nil), enteredValues...) {
		enteredValues = append(enteredValues, wireSecret(value))
	}
	u := agentURL(base, prefix, endpoint)
	if f.deployRun != nil && method == "POST" && endpoint == "deploys" {
		u.RawQuery = f.deployRun.query()
	}
	if cmd == "wait" {
		q := u.Query()
		if f.role != "" {
			q.Set("role", f.role)
		}
		if f.timeout != "" {
			q.Set("timeout", f.timeout)
		}
		if f.healthy {
			q.Set("healthy", "true")
		}
		u.RawQuery = q.Encode()
	}
	if cmd == "history" && f.diff != "" {
		q := u.Query()
		q.Set("release", f.diff)
		if len(f.pos) == 2 {
			q.Set("base", f.pos[1])
		}
		u.RawQuery = q.Encode()
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return 1
		}
	}
	send := func() (agentclient.Result, error) { return askAgent(ctx, client, u, token, method, payload) }
	if id, ok := changeRequestID(body); ok {
		once := send
		send = func() (agentclient.Result, error) { return agentclient.SendChange(ctx, id, once) }
	}
	progress := startWait(errout, !f.json, requestWaitLabel(cmd, f, method))
	result, err := send()
	progress.Close()
	if err != nil {
		extra := append([]string{f.redactToken}, enteredValues...)
		printChangeSendError(out, errout, *target, err, f.json, extra...)
		return 1
	}
	if f.lockWait != "" && result.Status == http.StatusConflict {
		result, err = waitForDeployLock(ctx, client, target, send, f, result, errout)
		if err != nil {
			var message lockWaitMessage
			if errors.As(err, &message) {
				fmt.Fprintln(errout, safeSecretText(message.Error(), token))
			} else {
				extra := append([]string{f.redactToken}, enteredValues...)
				printChangeSendError(out, errout, *target, err, f.json, extra...)
			}
			return 1
		}
	}
	status, data, older := result.Status, result.Data, result.Older
	// An agent without the route answers 404, which would read as a missing environment.
	if endpoint == "history" && status == http.StatusNotFound {
		printAgentWithoutRoute(errout, !f.json)
		return 1
	}
	var promotionMarkers []cliTone
	if f.redactToken != "" && (status == http.StatusOK || status == http.StatusAccepted) {
		safe, err := safePromotionResponse(data, token, f.redactToken)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		if status == http.StatusAccepted {
			promotionMarkers = diffMarkers(data, true, token, f.redactToken)
		}
		data = safe
	}
	if status == http.StatusAccepted {
		heldValues := append([]string{token, f.redactToken}, enteredValues...)
		if f.redactToken != "" {
			heldValues = nil
		}
		redact := func(s string) string { return redactSecretText(s, heldValues...) }
		if code, held := reportHeldPlan(data, out, errout, f.json, promotionMarkers, redact, f.shownDeployDiff); held {
			return code
		}
		var accepted api.OperationAccepted
		if json.Unmarshal(data, &accepted) != nil || accepted.OperationID == "" {
			fmt.Fprintln(errout, "invalid operation response")
			return 1
		}
		if f.deployRun != nil && f.deployRun.accepted(accepted.Lease) != nil {
			fmt.Fprintln(errout, "invalid operation response")
			return 1
		}
		if !agentclient.ValidOperationEventsURL(target, accepted) {
			fmt.Fprintln(errout, "invalid operation events URL")
			return 1
		}
		return watchOperation(ctx, client, target, accepted.OperationID, out, errout, f.json, cmd, operationWatchOptions{config: f.config, extraTokens: append([]string{f.redactToken}, enteredValues...)})
	}
	if status != http.StatusOK {
		values := append([]string{token, f.redactToken}, enteredValues...)
		printAgentRefusal(errout, safeSecretText(agentclient.Message(status, data), values...), !f.json, older)
		if cmd == "secret" && len(f.pos) == 2 && f.pos[0] == "set" && status == http.StatusConflict {
			var refusal api.Error
			if json.Unmarshal(data, &refusal) == nil && refusal.Code == "conflict" {
				fmt.Fprintln(errout, "If this is a managed Cloudflare credential, use kedgr cloudflare rotate to replace it.")
				fmt.Fprintln(errout, "To manage it by hand instead, first remove its ingress dependencies, then use kedgr cloudflare disconnect (it refuses while ingress still depends on it), and then set the secret.")
			}
		}
		if status == http.StatusConflict && cmd == "deploy" {
			printLockHolder(ctx, client, target, errout, !f.json, values...)
		}
		if payload != nil && agentclient.InvalidRequest(status, data) {
			if hint := agentclient.OlderAgentHint(ctx, client, target); hint != "" {
				fmt.Fprintln(errout, styleFor(errout, !f.json).paint(toneInfo, terminalSafe(hint)))
			}
		}
		return 1
	}
	if cmd == "cancel" && !f.json {
		return reportCancel(ctx, client, base, prefix, token, data, f, out, errout)
	}
	if cmd == "diagnostics" && !f.json {
		return printDiagnostics(out, errout, data)
	}
	if cmd == "remove" && f.dry && !f.json {
		return printRemovePlan(out, errout, data)
	}
	if cmd == "destroy" && f.dry && !f.json {
		return printDestroyPlan(out, errout, data, f.env)
	}
	if cmd == "restore" && f.dry && !f.json {
		return printRestorePlan(out, errout, data)
	}
	if cmd == "history" && f.diff != "" && !f.json {
		return printDiff(out, errout, data)
	}
	if (cmd == "deploy" || cmd == "rollback") && f.dry && !f.json {
		return printDryRun(out, errout, data)
	}
	if cmd == "history" && !f.json {
		return printHistory(out, errout, data)
	}
	if cmd == "alerts" {
		return printAlertsTest(out, errout, data, f.json)
	}
	if cmd == "key" && !f.json {
		return printKeyRotation(out, errout, data, scope.ID{Project: f.project, Environment: f.env})
	}
	if cmd == "apply" && !f.json {
		return printApply(out, errout, data, f.dry)
	}
	if cmd == "secret" && f.pos[0] == "set" && !f.dry && !f.json {
		if printSecretSet(out, data, append([]string{token}, enteredValues...)...) {
			return 0
		}
	}
	if cmd == "secret" && len(f.pos) > 0 && f.pos[0] == "set" {
		data = redactRegistryJSON(data, append([]string{token}, enteredValues...)...)
	}
	if cmd == "secret" && f.pos[0] == "import" && !f.json {
		return printSecretImport(out, errout, data, f.dry)
	}
	if cmd == "secret" && f.pos[0] == "generate" && !f.json {
		return printSecretGenerate(out, errout, data, f.dry, f.replaceGenerated)
	}
	shape := shapeGeneric
	switch cmd {
	case "wait":
		shape = shapeWait
	case "audit":
		shape = shapeAudit
	case "lock":
		if len(f.pos) == 0 || len(f.pos) == 1 && f.pos[0] == "status" {
			shape = shapeLock
		}
	case "secret":
		if len(f.pos) == 1 && f.pos[0] == "list" {
			shape = shapeSecrets
		}
	case "ingress":
		if len(f.pos) > 0 && f.pos[0] == "status" {
			shape = shapeIngress
		}
	}
	code := printResponseShape(out, errout, data, f.json, shape)
	if code == 0 && shape == shapeIngress && !f.json {
		printSessionNote(out, data)
	}
	return code
}

// agentURL returns base with the path of endpoint under prefix. base is not changed.
func agentURL(base *url.URL, prefix, endpoint string) *url.URL {
	copied := *base
	copied.Path = prefix + endpoint
	return &copied
}

// targetRequest is the endpoint and body of a command that acts on one operation or app named in its arguments: cancel,
// recovery resolve and stateful clear, all sent with POST. refusal is the usage line to print, with exit 2, when the
// arguments are wrong; the body is then nil. Trailing arguments after -- are refused earlier in runDeployment.
func targetRequest(cmd string, f commandFlags) (endpoint string, body any, refusal string) {
	switch cmd {
	case "cancel":
		if len(f.pos) != 1 || f.pos[0] == "" {
			return "", nil, "usage: cancel OPERATION_ID -e ENV [--dry-run] [--json]"
		}
		return "operations/" + url.PathEscape(f.pos[0]) + "/cancel", api.DryRunRequest{DryRun: f.dry}, ""
	case "recovery":
		if len(f.pos) != 2 || f.pos[0] != "resolve" || f.pos[1] == "" {
			return "", nil, "usage: recovery resolve OPERATION_ID -m REASON"
		}
		if f.message == "" {
			return "", nil, "recovery resolve requires -m"
		}
		return "operations/" + url.PathEscape(f.pos[1]) + "/resolve", api.ResolveRequest{Reason: f.message, DryRun: f.dry}, ""
	default: // stateful
		if len(f.pos) != 2 || f.pos[0] != "clear" || !manifest.ValidAppName(f.pos[1]) {
			return "", nil, "usage: stateful clear APP -e ENV [--dry-run] [--json]"
		}
		return "stateful/" + url.PathEscape(f.pos[1]) + "/clear", api.DryRunRequest{DryRun: f.dry}, ""
	}
}

// takesTrailingCommand reports whether cmd uses the arguments after -- as a command to run.
func takesTrailingCommand(cmd string, f commandFlags) bool {
	return cmd == "exec" || cmd == "run" || cmd == "restore" && f.exec != ""
}

const restoreUsage = "usage: restore KEY --into VOLUME [--dry-run] | restore KEY --exec APP [--service NAME | --role NAME] [--timeout 1h] [--dry-run] -- COMMAND..."

const historyDiffUsage = "usage: history APP --diff RELEASE [BASE]"

// argumentsAfterDashDashRefusal is the message when a command that takes no command is given arguments after --.
// It reuses the usage line that command prints for wrong arguments. cancel, recovery and stateful keep the targetRequest
// lines; nameless secret generate|set keep "this command accepts no arguments after --". History with --diff uses its
// diff usage line.
func argumentsAfterDashDashRefusal(cmd string, f commandFlags) string {
	if cmd == "history" && f.diff != "" {
		return historyDiffUsage
	}
	switch cmd {
	case "cancel":
		return "usage: cancel OPERATION_ID -e ENV [--dry-run] [--json]"
	case "recovery":
		return "usage: recovery resolve OPERATION_ID -m REASON"
	case "stateful":
		return "usage: stateful clear APP -e ENV [--dry-run] [--json]"
	case "restore":
		return restoreUsage
	case "apply", "deploy":
		if len(f.contexts) != 0 {
			return selectorUsage(cmd)
		}
		if cmd == "deploy" {
			return "this command accepts no arguments after --"
		}
		return "usage: apply -e ENV [--manifest-dir DIR] [--dry-run] [--json]"
	case "follow":
		return "usage: follow REQUEST_ID -e ENV [--json]"
	case "diagnostics":
		return "usage: diagnostics OPERATION_ID -e ENV [--json]"
	case "ingress":
		return "usage: ingress apply|status"
	case "alerts":
		return "usage: alerts test"
	case "key":
		return "usage: key rotate -e ENV [--dry-run] [--json]"
	case "token":
		return tokenUsage
	case "job":
		return "usage: job run NAME | job logs NAME [--run ID] | job cancel NAME"
	case "backup":
		return "usage: backup list [--backup NAME] | backup run NAME"
	case "approvals", "approve", "reject":
		return "usage: approvals [--all] | approve ID | reject ID [-m REASON]"
	case "versions", "promote", "authorization":
		return cmd + " accepts no arguments after --"
	case "secret":
		return "this command accepts no arguments after --"
	default:
		return "this command accepts no arguments after --"
	}
}

// changeRequestID returns the request id of a change the agent admits: a DeployRequest or RestoreRequest that is not a dry run.
// Only such a change is sent again when its answer is lost, because the agent answers a repeat of its request id with the
// operation it already admitted.
func changeRequestID(body any) (string, bool) {
	switch b := body.(type) {
	case api.DeployRequest:
		return b.RequestID, b.RequestID != "" && !b.DryRun
	case api.RestoreRequest:
		return b.RequestID, b.RequestID != "" && !b.DryRun
	}
	return "", false
}

// askAgent sends one request and reads its bounded response.
func askAgent(ctx context.Context, client *http.Client, u *url.URL, token, method string, payload []byte) (agentclient.Result, error) {
	resp, err := agentclient.Send(ctx, client, method, u.String(), token, payload)
	if err != nil {
		return agentclient.Result{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return agentclient.Result{}, agentclient.ErrInvalidResponse
	}
	return agentclient.Result{Status: resp.StatusCode, Data: data, Older: agentclient.IsOlderAgent(resp)}, nil
}

func printResponse(out, errout io.Writer, b []byte, asJSON bool) int {
	return printResponseShape(out, errout, b, asJSON, shapeGeneric)
}

func printResponseShape(out, errout io.Writer, b []byte, asJSON bool, shape textShape) int {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&v) != nil || dec.Decode(&struct{}{}) != io.EOF {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	if asJSON {
		pretty, _ := json.MarshalIndent(v, "", "  ") //nolint:errcheck // v contains only values decoded from JSON.
		fmt.Fprintln(out, string(pretty))
	} else {
		printStyledText(out, v, "", styleFor(out, true), shape)
	}
	return 0
}

// withChecks adds the verify events of an operation to its JSON document as "checks". Without any it returns data as it is.
func withChecks(data []byte, checks []json.RawMessage) []byte {
	if len(checks) == 0 {
		return data
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(data, &doc) != nil {
		return data
	}
	list, err := json.Marshal(checks)
	if err != nil {
		return data
	}
	doc["checks"] = list
	out, err := json.Marshal(doc)
	if err != nil {
		return data
	}
	return out
}

func manifestMatchesTarget(errout io.Writer, dir, project, target string) bool {
	if err := agentclient.CheckManifestProject(dir, project, target); err != nil {
		fmt.Fprintln(errout, err)
		return false
	}
	return true
}

// printSessionNote explains an ingress status whose global login ends before the Access application session: opening
// another protected app then asks for a new login first.
func printSessionNote(out io.Writer, data []byte) {
	var s api.IngressStatus
	if json.Unmarshal(data, &s) != nil || !s.GlobalSessionShorter {
		return
	}
	fmt.Fprintf(out, "Global login lasts %s. Opening another protected app may require a new login before the %s application session ends.\n",
		terminalSafe(s.GlobalSession), terminalSafe(s.AccessSession))
}
