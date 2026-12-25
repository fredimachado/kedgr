package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"kedgr/internal/agentclient"
)

const commandHelpUsage = "usage: kedgr help <command> [subcommand]"

func isHelpFlag(arg string) bool { return arg == "--help" || arg == "-h" }

func runNamedHelp(args []string, out, errout io.Writer, dir string) int {
	if len(args) > 2 || !slices.Contains(publicCommands, args[0]) ||
		(len(args) == 2 && !hasHelpSubcommand(args[0], args[1])) {
		fmt.Fprintln(errout, commandHelpUsage)
		return 2
	}
	return runIn(append(slices.Clone(args), "--help"), out, errout, dir, nil)
}

func hasHelpSubcommand(cmd, sub string) bool {
	switch cmd {
	case "checks":
		return sub == "accept"
	case "skill":
		return sub == "print" || sub == "install"
	case "server":
		return sub == "list" || isServerMutationAction(sub)
	case "context":
		_, ok := contextCommands[sub]
		return ok
	case "cloudflare":
		_, ok := cloudflareCommands[sub]
		return ok
	case "agent":
		return sub == agentTokenSubcommand
	case "config":
		if sub == configSchemaSubcommand {
			return true
		}
	case "key":
		if localKeyCommand(sub) != nil {
			return true
		}
	}
	key := cmd + " " + sub
	return slices.ContainsFunc(changeHelpKeys(cmd, []string{sub}), func(candidate string) bool {
		return candidate == key || strings.HasPrefix(candidate, key+" ")
	}) && len(strings.Fields(sub)) == 1
}

func printCommandHelp(out io.Writer, command, usage string, flags []string, takesValue func(string) bool) {
	fmt.Fprintln(out, "usage: kedgr "+usage)
	printHelpFlags(out, command, flags, takesValue)
}

func printHelpFlags(out io.Writer, command string, flags []string, takesValue func(string) bool) {
	const help = "-h, --help"
	labels := make([]string, len(flags))
	width := len(help)
	for i, name := range flags {
		label := name
		if takesValue != nil && takesValue(name) {
			label += " VALUE"
		}
		labels[i] = label
		width = max(width, len(label))
	}
	fmt.Fprintln(out, "Flags:")
	for i, name := range flags {
		fmt.Fprintf(out, "  %-*s  %s\n", width, labels[i], flagDescription(command, name))
	}
	fmt.Fprintf(out, "  %-*s  %s\n", width, help, flagDescription(command, help))
}

type readFlag struct {
	takesValue bool
	commands   []string
	shared     bool // The read parser also accepts this flag for commands that do not apply it.
}

var readFlags = map[string]readFlag{
	"--context": {takesValue: true, commands: []string{"ps", "logs", "server"}},
	"--config":  {takesValue: true},
	"-e":        {takesValue: true, commands: readCommandNames, shared: true},
	"--project": {takesValue: true, commands: readCommandNames, shared: true},
	"--json":    {commands: readCommandNames, shared: true},
	"--tail":    {takesValue: true, commands: []string{"logs"}, shared: true},
	"--grep":    {takesValue: true, commands: []string{"logs"}, shared: true},
	"--role":    {takesValue: true, commands: []string{"logs"}, shared: true},
	"--replica": {takesValue: true, commands: []string{"logs"}, shared: true},
	"--since":   {takesValue: true, commands: []string{"logs", "stats"}, shared: true},
	"--follow":  {commands: []string{"logs"}, shared: true},
	"-f":        {commands: []string{"logs"}, shared: true},
	"--watch":   {commands: []string{"stats"}, shared: true},
	"--server":  {takesValue: true, commands: []string{"stats", "df"}},
	"--all":     {commands: []string{"ps"}},
	"--cluster": {commands: []string{"checks"}},
}

func (f readFlag) appliesTo(cmd string) bool {
	return f.commands == nil || slices.Contains(f.commands, cmd)
}

// readUsage is the usage line of a command the read parser serves, as its help prints it and as a usage mistake refuses with.
// server keeps serverUsage for refusals so its full subcommand syntax stays pinned; printReadHelp prints server list help.
func readUsage(cmd string) string {
	switch cmd {
	case "checks":
		return "usage: kedgr checks [--cluster | accept public_ports] [flags]"
	case "describe", "logs":
		return "usage: kedgr " + cmd + " APP [flags]"
	case "server":
		return serverUsage
	default:
		return "usage: kedgr " + cmd + " [flags]"
	}
}

func printReadHelp(out io.Writer, cmd string) {
	usage := strings.TrimPrefix(readUsage(cmd), "usage: kedgr ")
	if cmd == "server" {
		usage = "server list [flags]"
	}
	var flags []string
	for _, name := range slices.Sorted(maps.Keys(readFlags)) {
		if readFlags[name].appliesTo(cmd) {
			flags = append(flags, name)
		}
	}
	printCommandHelp(out, cmd, usage, flags, func(name string) bool { return readFlags[name].takesValue })
	if cmd == "ps" {
		fmt.Fprintln(out, "Lists managed apps by default; --all includes other visible workloads.\nApp is the Kedgr key for managed apps and the Docker name for unmanaged workloads.\nDocker name is the service or Compose project, or N services for a multi-role image;\ndescribe lists each service name.\nUse --json for managed apps or --all --json for all visible workloads.")
	}
}

func shownFlagName(arg string) string { return agentclient.ShownFlagName(arg) }

// manualHelp uses the same value flags as the command's parser. It only interprets help in flag position.
func manualHelp(args []string, out, errout io.Writer, command, arguments string, flags, values []string) (int, bool) {
	found, unknown := false, ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		switch {
		case isHelpFlag(arg):
			found = true
		case slices.Contains(values, arg):
			i++
		case unknown == "" && !slices.Contains(flags, arg) && strings.HasPrefix(arg, "-"):
			unknown = arg
		}
	}
	if !found {
		return 0, false
	}
	if unknown != "" {
		return refuseUsage(errout, fmt.Sprintf("unknown flag %s", shownFlagName(unknown)), "usage: kedgr "+command+arguments, false), true
	}
	printCommandHelp(out, command, command+arguments, slices.Concat(flags, values), func(name string) bool { return slices.Contains(values, name) })
	return 0, true
}

type localFlag struct {
	name       string
	takesValue bool
	set        func(string)
}

type localFlags []localFlag

func localBoolFlag(name string, target *bool) localFlag {
	return localFlag{name: name, set: func(string) { *target = true }}
}

func localStringFlag(name string, target *string) localFlag {
	return localFlag{name: name, takesValue: true, set: func(value string) { *target = value }}
}

func (flags localFlags) help(args []string, out, errout io.Writer, command string) (int, bool) {
	var switches, values []string
	for _, option := range flags {
		if option.takesValue {
			values = append(values, option.name)
		} else {
			switches = append(switches, option.name)
		}
	}
	return manualHelp(args, out, errout, command, " [flags]", switches, values)
}

func (flags localFlags) index(name string) int {
	return slices.IndexFunc(flags, func(option localFlag) bool { return option.name == name })
}

// parse sets the flags in args. When it stops, arg is the word it could not use, or refusal says which flag stands where a
// value belongs.
func (flags localFlags) parse(args []string) (arg, refusal string, ok bool) {
	for i := 0; i < len(args); i++ {
		name := args[i]
		index := flags.index(name)
		if index == -1 {
			return name, "", false
		}
		option := flags[index]
		var value string
		if option.takesValue {
			i++
			if i == len(args) {
				return name, "", false
			}
			value = args[i]
			if refusal := agentclient.FlagValueRefusal(name, value); refusal != "" {
				return "", refusal, false
			}
		}
		option.set(value)
	}
	return "", "", true
}

// parseFlagSet is fs.Parse for a command line. It refuses a value that is a Kedgr flag, in the way fs reports its own errors.
func parseFlagSet(fs *flag.FlagSet, args []string) error {
	for i := 0; i < len(args) && args[i] != "--" && args[i] != "-" && strings.HasPrefix(args[i], "-"); i++ {
		if !takesNextWord(fs, args[i]) || i+1 == len(args) {
			continue
		}
		i++
		if refusal := agentclient.FlagValueRefusal(args[i-1], args[i]); refusal != "" {
			printFlagSetRefusal(fs, refusal)
			return agentclient.UsageError(refusal)
		}
	}
	return parseHidingValues(fs, args)
}

// printFlagSetRefusal prints refusal as fs prints its own errors.
func printFlagSetRefusal(fs *flag.FlagSet, refusal string) {
	fmt.Fprintln(fs.Output(), refusal)
	if fs.Usage != nil {
		fs.Usage()
	}
}

// parseHidingValues is fs.Parse, except where fs's error would quote what is attached to a flag, which may be a secret:
// there it refuses in the same words without it.
func parseHidingValues(fs *flag.FlagSet, args []string) error {
	for i := 0; i < len(args) && args[i] != "--" && args[i] != "-" && strings.HasPrefix(args[i], "-"); i++ {
		if refusal := quotingRefusal(fs, args[i]); refusal != "" {
			// An earlier word that is wrong is still the one reported.
			if err := fs.Parse(args[:i]); err != nil {
				return err
			}
			printFlagSetRefusal(fs, refusal)
			return errors.New(refusal)
		}
		if takesNextWord(fs, args[i]) {
			i++
		}
	}
	return fs.Parse(args)
}

// quotingRefusal is the refusal of arg in place of the one of fs that would quote what is attached to it, or "".
func quotingRefusal(fs *flag.FlagSet, arg string) string {
	name, value, inline := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
	switch f := fs.Lookup(name); {
	case f == nil && strings.ContainsFunc(name, unicode.IsSpace):
		return "flag provided but not defined: -" + strings.TrimLeft(shownFlagName(arg), "-")
	case f != nil && inline && value != "" && !flagTakesValue(f):
		if _, err := strconv.ParseBool(value); err != nil {
			return "invalid boolean value for -" + name + ": parse error"
		}
	}
	return ""
}

// takesNextWord reports whether arg is a flag of fs whose value is the next word.
func takesNextWord(fs *flag.FlagSet, arg string) bool {
	name, _, inline := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
	f := fs.Lookup(name)
	return f != nil && !inline && flagTakesValue(f)
}

// flagSetHelp follows flag.FlagSet's token boundaries, including its first positional argument and inline values.
// The FlagSet still validates the other options when help is present.
func flagSetHelp(fs *flag.FlagSet, args []string, out io.Writer, usage string) (int, bool) {
	helpArgs := flagSetHelpArgs(fs, args)
	if helpArgs == nil {
		return 0, false
	}
	if parseHidingValues(fs, helpArgs) != nil {
		return 2, true
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(fs.Output(), usage)
		return 2, true
	}
	printFlagSetHelp(fs, out, usage)
	return 0, true
}

// flagSetHelpArgs returns the arguments with the help flag removed, or nil when help was not requested.
func flagSetHelpArgs(fs *flag.FlagSet, args []string) []string {
	var helpArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			if helpArgs != nil {
				helpArgs = append(helpArgs, args[i:]...)
			}
			break
		}
		if isHelpFlag(arg) {
			if helpArgs == nil {
				helpArgs = append([]string{}, args[:i]...)
			}
			continue
		}
		start := i
		if takesNextWord(fs, arg) && i+1 < len(args) {
			i++
		}
		if helpArgs != nil {
			helpArgs = append(helpArgs, args[start:i+1]...)
		}
	}
	return helpArgs
}

func printFlagSetHelp(fs *flag.FlagSet, out io.Writer, usage string) {
	var flags []string
	fs.VisitAll(func(f *flag.Flag) {
		if len(f.Name) == 1 {
			flags = append(flags, "-"+f.Name)
		} else {
			flags = append(flags, "--"+f.Name)
		}
	})
	fmt.Fprintln(out, usage)
	printHelpFlags(out, fs.Name(), flags, func(name string) bool { return flagTakesValue(fs.Lookup(strings.TrimLeft(name, "-"))) })
	if fs.Name() == "setup" {
		fmt.Fprintln(out, setupCloudflareHelp)
	}
}

const setupCloudflareHelp = `
ingress.cloudflare.account_id and api_token_secret are optional; the secret
defaults to CLOUDFLARE_API_TOKEN. A manifest that does not load, such as one
without a connector image, stops setup before it connects to a server.
After successful activation, an interactive Cloudflare secrets guide uses the
newly activated server. It offers Sign in with Cloudflare, Enter an existing
API token, or Configure later. Sign-in uses cloudflare connect's preview,
consent and approval; a usable saved session skips the browser.
CI, --json, --dry-run, redirected output and nonterminal input suppress these
choices and browser authorization. --remove and failed activation skip the guide.
Configure later leaves missing-secret next steps. A held or uncertain install
keeps setup successful and prints recovery instructions, retaining an explicit
--config, followed by the other missing secrets. Resume does not take --manifest-dir.`

const secretCloudflareHelp = `
Without NAME, secret set guides you through the manifest's missing secrets.
For the missing ingress token secret (ingress.cloudflare.api_token_secret,
CLOUDFLARE_API_TOKEN by default), an interactive terminal offers Sign in with
Cloudflare, Enter an existing API token, or Configure later.
The same choices apply with NAME when it names that missing ingress secret.
A manifest and verified agent inventory are required; registry flags, conflicts
and incompatible declared-secret decisions keep their existing flow.
Sign-in uses cloudflare connect's preview, consent and approval. A usable saved
session skips the browser. Configure later leaves the secret missing.
With NAME, Configure later exits 1 without storing a value. Without NAME, the
guide continues and exits 1 if traversal completes with unmet needs.
A held request stops the guide with exit 3, even after Configure later.
An entered token is checked against ingress.cloudflare.account_id, or else the
account of applied ingress. Without either, as before a first apply, it is
stored unchecked.
CI, --json, --dry-run, redirected output and nonterminal input suppress the
Cloudflare choices and browser authorization. Named writes retain their hidden
token prompt when stdin is a terminal. For unattended writes, pipe a one-line
token into secret set NAME, or use cloudflare connect with a saved login.
To replace a managed credential, use cloudflare rotate. To use a token of your
own instead, use cloudflare use-manual: ingress stays up.`

func flagTakesValue(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return !ok || !b.IsBoolFlag()
}

func changeHelpKeys(cmd string, pos []string) []string {
	if _, ok := changeFlags[cmd]; ok {
		return []string{cmd}
	}
	if len(pos) > 1 {
		if key, ok := changeKey(cmd, pos); ok {
			return []string{key}
		}
	}
	var keys []string
	for _, key := range slices.Sorted(maps.Keys(changeFlags)) {
		command, rest, _ := strings.Cut(key, " ")
		sub, _, _ := strings.Cut(rest, " ")
		if command == cmd && (len(pos) == 0 || sub == pos[0]) {
			keys = append(keys, key)
		}
	}
	return keys
}

func printChangeHelp(cmd string, f commandFlags, out, errout io.Writer) int {
	if len(f.command) > 0 && !takesTrailingCommand(cmd, f) {
		return refuseUsage(errout, argumentsAfterDashDashRefusal(cmd, f), changeUsage(cmd, f.pos, len(f.contexts) != 0), !f.json)
	}
	keys := changeHelpKeys(cmd, f.pos)
	if len(keys) == 0 {
		fmt.Fprintln(errout, commandHelpUsage)
		return 2
	}
	var options []string
	for _, key := range keys {
		options = append(options, changeFlags[key]...)
	}
	for _, name := range f.given {
		if !slices.Contains(options, canonicalFlag(name)) {
			return refuseUsage(errout, fmt.Sprintf("%s is not a flag of %s", name, cmd), changeUsage(cmd, f.pos, false), false)
		}
	}
	for _, key := range keys {
		flags := changeFlags[key]
		for _, short := range slices.Sorted(maps.Keys(changeFlagAliases)) {
			if slices.Contains(flags, canonicalFlag(short)) {
				flags = append(slices.Clone(flags), short)
			}
		}
		printCommandHelp(out, key, changeHelpUsage(key), flags, func(name string) bool { return deploymentFlagTakesValue(cmd, name) })
	}
	if cmd == "config" && len(f.pos) == 0 {
		return runConfigSchema([]string{"--help"}, out, errout)
	}
	if cmd == "key" && len(f.pos) == 0 {
		if code := runKeyID([]string{"--help"}, out, errout); code != 0 {
			return code
		}
		return runKeySave([]string{"--help"}, out, errout)
	}
	if cmd == "secret" && (len(f.pos) == 0 || f.pos[0] == "set") {
		fmt.Fprintln(out, secretCloudflareHelp)
	}
	return 0
}

func changeHelpUsage(command string) string {
	args := ""
	switch command {
	case "deploy":
		args = " [APP]"
	case "versions", "promote", "rollback", "restart", "scale", "remove", "wait", "stateful clear":
		args = " APP"
	case "history":
		return "history [APP] [flags] | " + strings.TrimPrefix(historyDiffUsage, "usage: ")
	case "exec", "run":
		return command + " APP [flags] -- COMMAND..."
	case "restore":
		return strings.TrimPrefix(restoreUsage, "usage: ")
	case "diagnostics", "cancel", "recovery resolve":
		args = " OPERATION_ID"
	case "follow":
		args = " OPERATION_ID|REQUEST_ID"
	case "approve", "reject":
		args = " ID"
	case "job run", "job logs", "job cancel", "backup run", "token create", "token revoke", "secret set", "secret generate", "secret delete", "secret rm":
		args = " NAME"
	case "secret set missing":
		command = "secret set"
	case "secret generate declared":
		command = "secret generate"
	}
	return command + args + " [flags]"
}

// changeUsage is the usage line of a command served by runDeployment, matching its help output.
func changeUsage(cmd string, pos []string, withContext bool) string {
	if withContext && (cmd == "deploy" || cmd == "apply") {
		return selectorUsage(cmd)
	}
	if key, ok := changeKey(cmd, pos); ok {
		return "usage: kedgr " + changeHelpUsage(key)
	}
	keys := changeHelpKeys(cmd, pos)
	if len(keys) == 0 {
		keys = changeHelpKeys(cmd, nil)
	}
	if len(keys) == 0 {
		return "usage: kedgr " + cmd + " [flags]"
	}
	lines := make([]string, len(keys))
	for i, key := range keys {
		lines[i] = "kedgr " + changeHelpUsage(key)
	}
	return "usage: " + strings.Join(lines, "\n       ")
}
