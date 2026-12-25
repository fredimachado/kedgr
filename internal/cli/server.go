package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/strictjson"
)

const serverUsage = "usage: kedgr server <list|drain|activate|remove> [NAME] -e ENV [--project P] [--manifest-dir DIR] [--timeout 10m] [--dry-run] [--json]"

// serverOpReport is the single JSON object printed by kedgr server drain|activate|remove --json.
type serverOpReport struct {
	OK          bool   `json:"ok"`
	Action      string `json:"action"`
	Server      string `json:"server"`
	Environment string `json:"environment"`
	DryRun      bool   `json:"dry_run,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Error       string `json:"error,omitempty"`
}

// serverMembers are the JSON member names of api.Server, exactly as the agent writes them.
var serverMembers = func() []string {
	t := reflect.TypeFor[api.Server]()
	names := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		names = append(names, api.JSONField[api.Server](t.Field(i).Name))
	}
	return names
}()

// decodeServer decodes one server of the agent's answer, reading only the members whose names match api.Server's exactly:
// encoding/json alone would also take "Name" or "NAME" for "name". The record must be one object, with no key twice, and
// with a non-empty name.
func decodeServer(record json.RawMessage) (api.Server, bool) {
	var members map[string]json.RawMessage
	if strictjson.Unmarshal(record, &members) != nil || members == nil {
		return api.Server{}, false
	}
	exact := make(map[string]json.RawMessage, len(serverMembers))
	for _, name := range serverMembers {
		if value, ok := members[name]; ok {
			exact[name] = value
		}
	}
	data, err := json.Marshal(exact)
	var server api.Server
	if err != nil || json.Unmarshal(data, &server) != nil || server.Name == "" {
		return api.Server{}, false
	}
	return server, true
}

// printServers prints the servers of the agent's cluster as a table, or as indented JSON when asJSON is set. The agent's own
// server shows its role as "manager (agent)". An answer that is not a list of objects, each with a name, prints nothing in
// either format.
func printServers(out, errout io.Writer, body []byte, asJSON bool) int {
	var records []json.RawMessage
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(body, &records) != nil {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	servers := make([]api.Server, len(records))
	for i, record := range records {
		var ok bool
		if servers[i], ok = decodeServer(record); !ok {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
	}
	if asJSON {
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "", "  ") != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
		fmt.Fprintln(out, pretty.String())
		return 0
	}
	s := styleFor(out, true)
	var table cliTable
	table.header(s, "Name", "Role", "State", "Availability", "Node", "Address", "Tasks", "Labels")
	for _, server := range servers {
		role := server.Role
		if server.Agent {
			role += " (agent)"
		}
		labels := "-"
		if len(server.Labels) > 0 {
			pairs := make([]string, 0, len(server.Labels))
			for _, key := range slices.Sorted(maps.Keys(server.Labels)) {
				pairs = append(pairs, key+"="+server.Labels[key])
			}
			labels = strings.Join(pairs, ", ")
		}
		table.row(terminalSafe(server.Name), terminalSafe(role), terminalSafe(server.State), terminalSafe(server.Availability),
			terminalSafe(cmp.Or(server.Node, "-")), terminalSafe(server.Address), fmt.Sprint(server.Tasks), terminalSafe(labels))
	}
	if err := table.write(out, s); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	return 0
}

func isServerMutationAction(s string) bool {
	return s == "drain" || s == "activate" || s == "remove"
}

// serverSubcommand returns the first positional argument in a `kedgr server` invocation, skipping known flag values.
// It returns hasDashDash=true when `--` appears anywhere, including as a flag value.
func serverSubcommand(args []string) (sub string, hasDashDash bool) {
	valueFlags := []string{"-e", "--project", "--context", "--config", "--manifest-dir", "--timeout"}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return "", true
		}
		if slices.Contains(valueFlags, arg) {
			if i+1 < len(args) {
				i++
				if args[i] == "--" {
					return "", true
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if sub == "" {
			sub = arg
		}
	}
	return sub, false
}

func serverShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func cleanRemoteLine(out, errs []byte, code int) string {
	pick := func(b []byte) string {
		lines := strings.Split(string(b), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if line := strings.TrimSpace(lines[i]); line != "" {
				return strings.Map(func(r rune) rune {
					if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
						return ' '
					}
					return r
				}, line)
			}
		}
		return ""
	}
	if s := pick(errs); s != "" {
		return s
	}
	if s := pick(out); s != "" {
		return s
	}
	return fmt.Sprintf("exit code %d", code)
}

func printServerMutationHelp(out io.Writer, action string) {
	if action == "drain" {
		fmt.Fprintln(out, "usage: kedgr server drain NAME -e ENV [--project P] [--manifest-dir DIR] [--timeout 10m] [--dry-run] [--json]")
		return
	}
	fmt.Fprintf(out, "usage: kedgr server %s NAME -e ENV [--project P] [--manifest-dir DIR] [--dry-run] [--json]\n", action)
}

// serverMutationFlags are the flags of server drain, activate and remove. The value says whether the flag takes one.
var serverMutationFlags = map[string]bool{
	"-e": true, "--project": true, "--manifest-dir": true, "--timeout": true, "--dry-run": false, "--json": false,
}

// runServerMutation runs server drain, activate or remove. intent is non-nil for an expanded alias: the parsed selectors must
// match it.
func runServerMutation(args []string, out, errout io.Writer, intent *aliasIntent) (code int) {
	var env, project, dir, timeoutRaw string
	var swallowed string
	var dryRun, asJSON, help, envGiven, timeoutGiven, projectGiven, dirGiven bool
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			printRefusal(errout, serverUsage, !asJSON)
			return 2
		}
		if isHelpFlag(arg) {
			help = true
			continue
		}
		takesValue, known := serverMutationFlags[arg]
		if !known {
			if strings.HasPrefix(arg, "-") {
				return refuseUsage(errout, fmt.Sprintf("unknown flag %s", shownFlagName(arg)), serverUsage, false)
			}
			positional = append(positional, arg)
			continue
		}
		var value string
		if takesValue {
			if i+1 == len(args) {
				return refuseUsage(errout, "missing flag value", serverUsage, false)
			}
			i++
			value = args[i]
			if value == "--" {
				printRefusal(errout, serverUsage, !asJSON)
				return 2
			}
			if swallowed == "" {
				swallowed = agentclient.FlagValueRefusal(arg, value)
			}
		}
		switch arg {
		case "-e":
			env, envGiven = value, true
		case "--project":
			project, projectGiven = value, true
		case "--manifest-dir":
			dir, dirGiven = value, true
		case "--timeout":
			timeoutRaw, timeoutGiven = value, true
		case "--dry-run":
			dryRun = true
		case "--json":
			asJSON = true
		}
	}
	if help {
		action := ""
		if len(positional) > 0 && isServerMutationAction(positional[0]) {
			action = positional[0]
		}
		if action == "" {
			printReadHelp(out, "server")
		} else {
			printServerMutationHelp(out, action)
		}
		return 0
	}
	if swallowed != "" {
		return refuseUsage(errout, swallowed, serverUsage, !asJSON)
	}
	if len(positional) != 2 || !isServerMutationAction(positional[0]) || !serverOpName.MatchString(positional[1]) {
		printRefusal(errout, serverUsage, !asJSON)
		return 2
	}
	action, name := positional[0], positional[1]
	var timeout time.Duration
	if timeoutGiven {
		if action != "drain" {
			printRefusal(errout, serverUsage, !asJSON)
			return 2
		}
		d, err := time.ParseDuration(timeoutRaw)
		if err != nil || d <= 0 {
			printRefusal(errout, serverUsage, !asJSON)
			return 2
		}
		timeout = d
	}
	if !envGiven {
		env = strings.TrimSpace(os.Getenv("KEDGR_ENV"))
	}
	if !scope.ValidEnvironment(env) {
		printRefusal(errout, serverUsage, !asJSON)
		return 2
	}
	if projectGiven && !scope.ValidProject(project) {
		printRefusal(errout, serverUsage, !asJSON)
		return 2
	}
	if code := checkAliasIntent(errout, intent, env, project, "", dir, projectGiven, false, dirGiven); code != 0 {
		return code
	}
	if dir == "" {
		dir = "."
	}

	finish := func(detail, errText string, rc int) int {
		if asJSON {
			rep := serverOpReport{
				OK:          rc == 0,
				Action:      action,
				Server:      name,
				Environment: env,
				DryRun:      dryRun,
				Detail:      detail,
				Error:       errText,
			}
			b, err := json.MarshalIndent(rep, "", "  ")
			if err != nil {
				printRefusal(errout, err.Error(), false)
				return 1
			}
			fmt.Fprintln(out, string(b))
			return rc
		}
		if rc != 0 {
			printRefusal(errout, errText, true)
			return rc
		}
		fmt.Fprintln(out, detail)
		return 0
	}

	m, err := manifest.Load(dir, env)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return finish("", fmt.Sprintf("there is no kedgr.yml in %s", dir), 1)
	case err != nil:
		var problems manifest.Problems
		if errors.As(err, &problems) {
			if asJSON {
				return finish("", problems.Error(), 1)
			}
			printProblems(errout, problems, true)
			return 1
		}
		return finish("", err.Error(), 1)
	}
	if projectGiven && project != m.Project {
		return finish("", fmt.Sprintf("--project %s differs from the project %s in the manifest", project, m.Project), 1)
	}
	_, dest, err := setupDestination(m, env, "", false)
	if err != nil {
		return finish("", err.Error(), 1)
	}
	runner, err := newSetupRunner(dest.SSH, false)
	if err != nil {
		return finish("", err.Error(), 1)
	}
	ctx, stop := commandContextFor(os.Interrupt, syscall.SIGTERM)
	defer finishInterrupt(ctx, stop, &code)

	login, err := setup.Connect(ctx, runner)
	if err != nil {
		return finish("", err.Error(), 1)
	}
	cmd := "/usr/local/bin/kedgr agent server-op " + action + " " + serverShellQuote(name) + " " + serverShellQuote(login.User)
	if action == "drain" && timeoutGiven {
		cmd += " --timeout " + serverShellQuote(timeout.String())
	}
	if dryRun {
		cmd += " --dry-run"
	}
	script := "# server " + action + "\nexec setpriv --reuid=kedgr --regid=kedgr --init-groups " + cmd + " </dev/null\n"
	res, err := runner.Run(ctx, script, nil)
	if err != nil {
		return finish("", err.Error(), 1)
	}
	if res.Code != 0 {
		return finish("", cleanRemoteLine(res.Stdout, res.Stderr, res.Code), 1)
	}
	detail := strings.TrimSpace(string(res.Stdout))
	if action == "remove" {
		if dryRun {
			return finish("would remove "+name, "", 0)
		}
		nodeID, ok := parseServerOpRemovedNode(detail, name)
		if !ok {
			return finish("", fmt.Sprintf("removed %s from Swarm, but could not read its node ID to unregister it from the agent; check kedgr.service and server list on the agent's server", name), 1)
		}
		if err := setup.UnregisterServer(ctx, runner, nodeID); err != nil {
			var ue *setup.UnregisterError
			if errors.As(err, &ue) {
				switch ue.Outcome {
				case setup.UnregisterRestartFailed:
					return finish("", fmt.Sprintf("removed %s from Swarm and unregistered it from the agent, but kedgr.service did not come up. Check and restart kedgr.service on the agent's server", name), 1)
				case setup.UnregisterUnconfirmed:
					return finish("", fmt.Sprintf("removed %s from Swarm, but could not confirm whether it was unregistered from the agent or whether kedgr.service came up. Check kedgr.service and the cluster state on the agent's server before cleaning up any stale registration", name), 1)
				}
			}
			return finish("", fmt.Sprintf("removed %s from Swarm, but could not unregister it from the agent: %s. Check kedgr.service on the agent's server and remove the stale registration from the cluster state", name, err.Error()), 1)
		}
		return finish("removed "+name, "", 0)
	}
	return finish(detail, "", 0)
}
