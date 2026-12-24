package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"kedgr/internal/agentclient"
	"kedgr/internal/credstore"
	"kedgr/internal/scope"
)

var contextStoreContext = commandContext
var contextCheckClient = agentclient.NewHTTPClient

type contextTokenLookup struct {
	credstore.Store
	key   credstore.Key
	token string
	err   error
}

func (s contextTokenLookup) Get(key credstore.Key) (string, error) {
	if key == s.key {
		return s.token, s.err
	}
	return s.Store.Get(key)
}

const contextAddSyntax = "kedgr context add --project PROJECT -e ENV --url URL --token-env VAR [--host LABEL] [--save-token] [--config FILE]"
const contextCurrentSyntax = "kedgr context current --context PROJECT/ENV [--config FILE] [--json]\n       kedgr context current [-e ENV] [--project PROJECT] [--config FILE] [--manifest-dir DIR] [--json]"
const contextListSyntax = "kedgr context list [--config FILE] [--check] [--tree | --json]"
const contextRemoveSyntax = "kedgr context remove --project PROJECT -e ENV [--config FILE] [--delete-token]"

const contextUsage = "usage: " + contextAddSyntax + "\n       " + contextCurrentSyntax + "\n       " + contextListSyntax + "\n       " + contextRemoveSyntax + "\n       " + contextLinkSyntax + "\n       " + contextUnlinkSyntax

var contextCommands = map[string]func([]string, io.Writer, io.Writer) int{
	"current": runContextCurrent,
	"add":     runContextAdd,
	"list":    runContextList,
	"remove":  runContextRemove,
	"link":    runContextLink,
	"unlink":  runContextUnlink,
}

// runContext runs commands that inspect or edit the CLI configuration.
func runContext(args []string, out, errout io.Writer) int {
	if len(args) > 0 {
		if command := contextCommands[args[0]]; command != nil {
			return command(args[1:], out, errout)
		}
		if len(args) == 1 && isHelpFlag(args[0]) {
			fmt.Fprintln(out, "usage: kedgr context <subcommand> [flags]")
			for _, name := range slices.Sorted(maps.Keys(contextCommands)) {
				if code := contextCommands[name](args, out, errout); code != 0 {
					return code
				}
			}
			fmt.Fprintln(out, "Links remember one manifest directory per project beside the selected configuration.\nconfig.json uses config.links.json.\n--tree lists contexts by agent URL; --check also discovers hosted names.\n--tree --json is not supported.")
			return 0
		}
	}
	fmt.Fprintln(errout, contextUsage)
	return 2
}

type contextCLIFlags struct {
	contexts                                          []string
	project, env, rawURL, tokenEnv, host, config, dir string
	saveToken, asJSON, check, deleteToken             bool
	tree                                              bool
	replace                                           bool
}

func contextFlagSet(subcommand string, opts *contextCLIFlags, errout io.Writer) *flag.FlagSet {
	fset := flag.NewFlagSet("context "+subcommand, flag.ContinueOnError)
	fset.SetOutput(errout)
	fset.Usage = func() { fmt.Fprintln(errout, contextUsage) }
	fset.StringVar(&opts.config, "config", "", "")
	if subcommand == "current" || subcommand == "add" || subcommand == "remove" {
		fset.StringVar(&opts.env, "e", "", "")
		fset.StringVar(&opts.project, "project", "", "")
	}
	switch subcommand {
	case "link":
		fset.StringVar(&opts.dir, "manifest-dir", ".", "")
		fset.BoolVar(&opts.replace, "replace", false, "")
	case "unlink":
		fset.StringVar(&opts.project, "project", "", "")
	case "current":
		fset.Func("context", "", func(value string) error {
			opts.contexts = append(opts.contexts, value)
			return nil
		})
		fset.StringVar(&opts.dir, "manifest-dir", "", "")
		fset.BoolVar(&opts.asJSON, "json", false, "")
	case "add":
		fset.StringVar(&opts.rawURL, "url", "", "")
		fset.StringVar(&opts.tokenEnv, "token-env", "", "")
		fset.StringVar(&opts.host, "host", "", "")
		fset.BoolVar(&opts.saveToken, "save-token", false, "")
	case "list":
		fset.BoolVar(&opts.tree, "tree", false, "")
		fset.BoolVar(&opts.asJSON, "json", false, "")
		fset.BoolVar(&opts.check, "check", false, "")
	case "remove":
		fset.BoolVar(&opts.deleteToken, "delete-token", false, "")
	}
	return fset
}

func runContextCurrent(args []string, out, errout io.Writer) int {
	var opts contextCLIFlags
	fset := contextFlagSet("current", &opts, errout)
	if code, ok := flagSetHelp(fset, args, out, "usage: "+contextCurrentSyntax); ok {
		return code
	}
	if parseFlagSet(fset, args) != nil {
		return 2
	}
	in := selectionInput{contexts: opts.contexts, project: opts.project, env: opts.env, config: opts.config, dir: opts.dir}
	fset.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "e":
			in.envGiven = true
		case "project":
			in.projectGiven = true
		case "manifest-dir":
			in.dirGiven = true
		case "config":
			in.configGiven = true
		}
	})
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, "usage: "+contextCurrentSyntax)
		return 2
	}
	selection, err := resolveSelection("context current", in)
	if err != nil {
		var usage agentclient.UsageError
		if errors.As(err, &usage) {
			return refuseUsage(errout, terminalSafe(err.Error()), "usage: "+contextCurrentSyntax, false)
		}
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	details, err := selection.inspect()
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	if opts.asJSON {
		b, err := json.MarshalIndent(details, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		fmt.Fprintln(out, string(b))
	} else {
		for _, item := range []struct {
			name   string
			choice agentclient.ChoiceValue
		}{{"project", details.Project}, {"environment", details.Environment}, {"url", details.URL}, {"config", details.Config}} {
			fmt.Fprintf(out, "%s: %s (%s)\n", item.name, terminalSafe(item.choice.Value), terminalSafe(item.choice.From))
		}
	}
	return 0
}

func runContextAdd(args []string, out, errout io.Writer) int {
	var opts contextCLIFlags
	fset := contextFlagSet("add", &opts, errout)
	if code, ok := flagSetHelp(fset, args, out, "usage: "+contextAddSyntax); ok {
		return code
	}
	if err := parseFlagSet(fset, args); err != nil {
		return 2
	}
	usage := func(format string, a ...any) int {
		return refuseUsage(errout, fmt.Sprintf(format, a...), contextUsage, false)
	}
	if fset.NArg() != 0 || opts.project == "" || opts.env == "" || opts.rawURL == "" || opts.tokenEnv == "" {
		return usage("context add needs --project, -e, --url and --token-env")
	}
	var configGiven, hostGiven bool
	fset.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			configGiven = true
		case "host":
			hostGiven = true
		}
	})
	path, err := agentclient.ConfigPath(opts.config, configGiven)
	if err != nil {
		var usageErr agentclient.UsageError
		if errors.As(err, &usageErr) {
			return usage("%v", err)
		}
		fmt.Fprintln(errout, err)
		return 1
	}
	c, err := agentclient.ReadConfig(path)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	have, existed := c.Projects[opts.project].Environments[opts.env]
	entry := agentclient.Environment{URL: opts.rawURL, TokenEnv: opts.tokenEnv, Host: have.Host}
	if hostGiven {
		entry.Host = opts.host
	}
	changed, err := c.Put(opts.project, opts.env, entry)
	if err != nil {
		return usage("%v", err)
	}
	switch {
	case !changed:
		fmt.Fprintf(out, "%s/%s is already at %s in %s (token in $%s)\n", opts.project, opts.env, opts.rawURL, path, opts.tokenEnv)
	default:
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		if err := agentclient.WriteConfig(path, c); err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		verb := "added"
		if existed {
			verb = "updated"
		}
		fmt.Fprintf(out, "%s %s/%s at %s to %s (token in $%s)\n", verb, opts.project, opts.env, opts.rawURL, path, opts.tokenEnv)
	}
	stored := false
	if opts.saveToken {
		if code := saveContextToken(opts.project, opts.env, entry, out, errout); code != 0 {
			return code
		}
		stored = true
	}
	if !stored && os.Getenv(opts.tokenEnv) == "" {
		fmt.Fprintf(errout, "$%s is not set in this shell\n", opts.tokenEnv)
	}
	return 0
}

// oneLine returns data without one trailing LF or CRLF (PowerShell ends a piped string with CRLF). ok is false when what
// is left still holds a CR or LF. It is the one place that decides what a piped single-line value is.
func oneLine(data []byte) (line []byte, ok bool) {
	switch {
	case len(data) >= 2 && data[len(data)-2] == '\r' && data[len(data)-1] == '\n':
		data = data[:len(data)-2]
	case len(data) >= 1 && data[len(data)-1] == '\n':
		data = data[:len(data)-1]
	}
	for _, b := range data {
		if b == '\n' || b == '\r' {
			return nil, false
		}
	}
	return data, true
}

// parseToken returns the token of what was typed or piped: one line. One trailing LF or CRLF is dropped (PowerShell ends
// a piped string with CRLF). Anything else that holds a CR or LF, and an empty token, is refused.
func parseToken(data []byte) (string, error) {
	line, ok := oneLine(data)
	switch {
	case !ok:
		return "", errors.New("the token must be one line")
	case len(line) == 0:
		return "", errors.New("no token entered")
	}
	return string(line), nil
}

// saveContextToken reads a token from the terminal or standard input and stores it under the entry's key. The configuration
// entry is already written; a refusal or store failure leaves it and returns a non-zero exit.
func saveContextToken(project, env string, entry agentclient.Environment, out, errout io.Writer) (code int) {
	read, interactive := hiddenInput()
	var data []byte
	var err error
	if !interactive {
		data, err = io.ReadAll(os.Stdin)
	}
	ctx, stop := contextStoreContext()
	defer finishInterrupt(ctx, stop, &code)
	if interactive {
		fmt.Fprintf(errout, "Token of %s/%s (hidden): ", project, env)
		data, err = read(ctx)
		fmt.Fprintln(errout)
	}
	if err != nil {
		fmt.Fprintln(errout, "no token entered")
		return 1
	}
	token, err := parseToken(data)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	if !agentclient.StoreUsable(project, env, entry) {
		fmt.Fprintln(errout, "unknown environment or missing token_env")
		return 1
	}
	store := agentclient.Tokens(ctx)
	progress := startWait(errout, true, "saving credential")
	err = store.Set(agentclient.StoreKey(project, env, entry), token)
	progress.Close()
	if stop() {
		return credentialSignalStatus(ctx)
	}
	if err != nil {
		if errors.Is(err, credstore.ErrGivenUp) {
			fmt.Fprintf(errout, "could not confirm the save in the %s; set $%s instead\n", store.Name(), entry.TokenEnv)
		} else {
			fmt.Fprintf(errout, "not saved: no credential store on this machine; set $%s instead\n", entry.TokenEnv)
		}
		return 1
	}
	fmt.Fprintf(out, "saved the token of %s/%s in the %s\n", project, env, store.Name())
	return 0
}

func runContextList(args []string, out, errout io.Writer) (code int) {
	var opts contextCLIFlags
	fset := contextFlagSet("list", &opts, errout)
	if code, ok := flagSetHelp(fset, args, out, "usage: "+contextListSyntax); ok {
		return code
	}
	if err := parseFlagSet(fset, args); err != nil {
		return 2
	}
	if fset.NArg() != 0 {
		return refuseUsage(errout, "context list takes no arguments", contextUsage, false)
	}
	if opts.tree && opts.asJSON {
		return refuseUsage(errout, "--tree cannot be combined with --json", "usage: "+contextListSyntax, false)
	}
	var configGiven bool
	fset.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			configGiven = true
		}
	})
	path, err := agentclient.ConfigPath(opts.config, configGiven)
	if err != nil {
		var usageErr agentclient.UsageError
		if errors.As(err, &usageErr) {
			return refuseUsage(errout, err.Error(), "usage: "+contextListSyntax, false)
		}
		fmt.Fprintln(errout, err)
		return 1
	}
	c, err := agentclient.ReadConfig(path)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	var links agentclient.ProjectLinks
	if opts.tree {
		links, err = agentclient.ReadProjectLinks(path)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
	}
	rows := []contextListRow{}
	anchors := map[scope.ID]checkedAnchor{}
	ctx, stop := contextStoreContext()
	defer finishInterrupt(ctx, stop, &code)
	store := agentclient.Tokens(ctx)
	progress := startWait(errout, !opts.asJSON, "checking credentials")
	client := contextCheckClient()
	failed := false
	for _, id := range c.SortedIDs() {
		project, env := id.Project, id.Environment
		e := c.Projects[project].Environments[env]
		status := "unknown"
		stored := false
		entryStore := store
		if agentclient.StoreUsable(project, env, e) {
			key := agentclient.StoreKey(project, env, e)
			token, storeErr := store.Get(key)
			entryStore = contextTokenLookup{Store: store, key: key, token: token, err: storeErr}
			if ctx.Err() != nil {
				progress.Close()
				stop()
				return credentialSignalStatus(ctx)
			}
			if storeErr == nil {
				status, stored = "stored", true
			} else if errors.Is(storeErr, credstore.ErrNotFound) {
				status = "not stored"
			}
		}
		r := contextListRow{TokenStored: stored, storedStatus: status, Project: project, Environment: env, TokenEnv: e.TokenEnv, TokenSet: os.Getenv(e.TokenEnv) != ""}
		if opts.check {
			r.URL = "<invalid URL>"
			u, urlErr := agentclient.ParseAgentURL(e.URL)
			if urlErr != nil {
				r.Check = "invalid context"
			} else {
				r.URL = u.String()
				target, resolveErr := agentclient.ResolveWithStore(path, agentclient.Selector{Project: project, Environment: env}, entryStore)
				if opts.tree {
					anchors[id] = checkedAnchor{target: target, err: resolveErr}
				}
				var missing *agentclient.MissingTokenError
				switch {
				case errors.As(resolveErr, &missing):
					r.Check = "no token"
				case resolveErr != nil:
					r.Check = "invalid context"
				default:
					probeErr := agentclient.CheckContext(ctx, client, target)
					var httpErr *agentclient.HTTPStatusError
					switch {
					case probeErr == nil:
						r.Check = "answers"
					case errors.As(probeErr, &httpErr):
						r.Check = fmt.Sprintf("HTTP %d", httpErr.Status)
					case errors.Is(probeErr, agentclient.ErrInvalidResponse):
						r.Check = "invalid agent response"
					default:
						r.Check = agentclient.ConnectionMessage(target.Base, probeErr, target.Redact)
					}
				}
			}
			if r.Check != "answers" {
				failed = true
			}
		} else {
			r.URL = e.URL
		}
		rows = append(rows, r)
	}

	progress.Close()
	if opts.tree {
		groups := contextGroups(c, rows)
		if opts.check {
			if err := discoverContextGroups(ctx, client, groups, anchors); err != nil {
				if ctx.Err() != nil {
					stop()
					return credentialSignalStatus(ctx)
				}
				fmt.Fprintln(errout, err)
				return 1
			}
		}
		if stop() {
			return credentialSignalStatus(ctx)
		}
		if err := printContextTree(out, groups, links, opts.check); err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		if failed {
			return 1
		}
		return 0
	}
	if stop() {
		return credentialSignalStatus(ctx)
	}
	if opts.asJSON {
		b, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		fmt.Fprintln(out, string(b))
		if failed {
			return 1
		}
		return 0
	}
	if len(rows) == 0 {
		fmt.Fprintln(out, "no contexts configured")
		return 0
	}
	s := styleFor(out, true)
	var table cliTable
	for _, r := range rows {
		set := "no"
		if r.TokenSet {
			set = "yes"
		}
		columns := []string{terminalSafe(r.Project), terminalSafe(r.Environment), terminalSafe(r.URL), terminalSafe(r.TokenEnv), set, s.Status(r.storedStatus)}
		if opts.check {
			columns = append(columns, terminalSafe(r.Check))
		}
		table.row(columns...)
	}
	if err := table.write(out, s); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

func runContextRemove(args []string, out, errout io.Writer) (code int) {
	var opts contextCLIFlags
	fset := contextFlagSet("remove", &opts, errout)
	if code, ok := flagSetHelp(fset, args, out, "usage: "+contextRemoveSyntax); ok {
		return code
	}
	if err := parseFlagSet(fset, args); err != nil {
		return 2
	}
	usage := func(format string, a ...any) int {
		return refuseUsage(errout, fmt.Sprintf(format, a...), contextUsage, false)
	}
	if fset.NArg() != 0 || opts.project == "" || opts.env == "" {
		return usage("context remove needs --project and -e")
	}
	var configGiven bool
	fset.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			configGiven = true
		}
	})
	path, err := agentclient.ConfigPath(opts.config, configGiven)
	if err != nil {
		var usageErr agentclient.UsageError
		if errors.As(err, &usageErr) {
			return usage("%v", err)
		}
		fmt.Fprintln(errout, err)
		return 1
	}
	c, err := agentclient.ReadConfig(path)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	entry, exists := c.Projects[opts.project].Environments[opts.env]
	if !exists {
		fmt.Fprintf(errout, "no environment %s for project %s in the CLI configuration\n", opts.env, opts.project)
		return 1
	}
	if opts.deleteToken {
		if !agentclient.StoreUsable(opts.project, opts.env, entry) {
			fmt.Fprintln(errout, "unknown environment or missing token_env")
			return 1
		}
		ctx, stop := contextStoreContext()
		defer finishInterrupt(ctx, stop, &code)
		store := agentclient.Tokens(ctx)
		progress := startWait(errout, true, "deleting credential")
		removed, err := store.Delete(agentclient.StoreKey(opts.project, opts.env, entry))
		progress.Close()
		if stop() {
			return credentialSignalStatus(ctx)
		}
		if err != nil {
			message := "the stored token was not deleted"
			if errors.Is(err, credstore.ErrGivenUp) {
				message = "the stored token could not be confirmed deleted"
			}
			fmt.Fprintf(errout, "%s (%v): the entry is kept, so the command can be run again\n", message, err)
			return 1
		}
		if removed {
			fmt.Fprintf(out, "deleted the token of %s/%s from the %s\n", opts.project, opts.env, store.Name())
		}
	}
	c.Remove(opts.project, opts.env)
	if err := agentclient.WriteConfig(path, c); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	fmt.Fprintf(out, "removed %s/%s from %s\n", opts.project, opts.env, path)
	return 0
}
