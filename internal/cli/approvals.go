package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
)

// exitHeld is the exit code of a command whose change an AI agent's token asked for on a protected environment: the agent held
// it for a person to approve, so it is not done yet. It is neither success nor failure.
const exitHeld = 3

// approvalsNow is the clock of the approvals table. Tests replace it.
var approvalsNow = time.Now

const agentTokenSubcommand = "token"

type agentTokenOptions struct {
	project, env, name, config, tokenScope string
	isAgent, configGiven                   bool
}

func agentTokenFlags(opts *agentTokenOptions) localFlags {
	return localFlags{
		localBoolFlag("--agent", &opts.isAgent),
		localStringFlag("-e", &opts.env),
		localStringFlag("--project", &opts.project),
		localStringFlag("--name", &opts.name),
		localStringFlag("--scope", &opts.tokenScope),
		{name: "--config", takesValue: true, set: func(value string) { opts.config, opts.configGiven = value, true }},
	}
}

// runAgentToken runs "agent token --project P -e ENV [--agent] [--name NAME] [--scope read|deploy|admin] [--config FILE]": it
// makes a token, prints it once with its digest and the object that goes into the agent's configuration, and a line that adds
// the environment to another machine's CLI configuration. The line never holds the token.
const agentTokenUsage = "usage: agent token --project PROJECT -e ENV [--agent] [--name NAME] [--scope read|deploy|admin] [--config FILE]"

func runAgentToken(args []string, out, errout io.Writer) int {
	opts := agentTokenOptions{tokenScope: "read"}
	flags := agentTokenFlags(&opts)
	if code, ok := flags.help(args, out, errout, "agent "+agentTokenSubcommand); ok {
		return code
	}
	if _, refusal, ok := flags.parse(args); !ok {
		return refuseUsage(errout, refusal, agentTokenUsage, false)
	}
	if !scope.ValidProject(opts.project) {
		return refuseUsage(errout, "invalid project", agentTokenUsage, false)
	}
	if !scope.ValidEnvironment(opts.env) {
		return refuseUsage(errout, "invalid environment", agentTokenUsage, false)
	}
	id := scope.ID{Project: opts.project, Environment: opts.env}
	if err := id.CheckLength(); err != nil {
		return refuseUsage(errout, err.Error(), agentTokenUsage, false)
	}
	if opts.tokenScope != "read" && opts.tokenScope != "deploy" && opts.tokenScope != "admin" {
		return refuseUsage(errout, "invalid scope: use read, deploy or admin", agentTokenUsage, false)
	}
	if opts.name != "" && !agent.ValidTokenName(opts.name) {
		return refuseUsage(errout, "invalid name: use letters, digits, dots, dashes and underscores", agentTokenUsage, false)
	}
	if opts.configGiven && opts.config == "" {
		return refuseUsage(errout, "--config requires a file", agentTokenUsage, false)
	}
	urlHint := "http://ADDRESS:PORT"
	if opts.config != "" {
		f, err := agent.LoadFileForCLI(opts.config)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		urlHint = "http://" + f.Listen
	}
	token, digest, err := agent.NewToken(id)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	entry, err := json.Marshal(agent.Token{Name: opts.name, Digest: digest, Scope: opts.tokenScope, Agent: opts.isAgent})
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	fmt.Fprintf(out, "token: %s\nsha256: %s\n%s\non the machine that will use it: kedgr context add --project %s -e %s --url %s --token-env %s\n",
		token, digest, entry, opts.project, opts.env, shellDoubleQuote(urlHint), setup.DefaultTokenEnv(opts.project, opts.env))
	return 0
}

type heldApproval = api.ApprovalHeld

// reportHeldMarkers reports a held change; held is false when the response is not a hold.
func reportHeldMarkers(data []byte, out, errout io.Writer, asJSON bool, markers []cliTone, values ...string) (code int, held bool) {
	return reportHeldWithRedactor(data, out, errout, asJSON, markers, func(s string) string { return redactSecretText(s, values...) })
}

func reportHeldWithRedactor(data []byte, out, errout io.Writer, asJSON bool, markers []cliTone, redact func(string) string) (code int, held bool) {
	return reportHeldPlan(data, out, errout, asJSON, markers, redact, nil)
}

func reportHeldPlan(data []byte, out, errout io.Writer, asJSON bool, markers []cliTone, redact func(string) string, shown *deploy.Diff) (code int, held bool) {
	var h heldApproval
	if json.Unmarshal(data, &h) != nil || h.ID == "" {
		return 0, false
	}
	line := fmt.Sprintf("held for approval: %s (expires %s)", terminalSafe(redact(h.ID)), terminalSafe(redact(h.Expires.UTC().Format(time.RFC3339))))
	if asJSON {
		var pretty bytes.Buffer
		if json.Indent(&pretty, redactDiagnosticJSONWith(data, false, redact), "", "  ") != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1, true
		}
		fmt.Fprintln(out, pretty.String())
		fmt.Fprintln(errout, line)
		return exitHeld, true
	}
	fmt.Fprintln(out, styleFor(out, true).paint(toneWarning, "held for approval")+strings.TrimPrefix(line, "held for approval"))
	heading := "plan:"
	if shown != nil {
		heading = "held plan:"
		diffKey := api.JSONField[api.DeployPlan]("Diff")
		var plan map[string]json.RawMessage
		var diff deploy.Diff
		if json.Unmarshal(h.Plan, &plan) == nil && validImageDiff(plan[diffKey]) &&
			json.Unmarshal(plan[diffKey], &diff) == nil && shown.New == diff.New && shown.Same == diff.Same && slices.Equal(shown.Changes, diff.Changes) {
			delete(plan, diffKey)
			h.Plan, _ = json.Marshal(plan) //nolint:errcheck // The raw members were decoded from a valid JSON object.
		}
	}
	printNamedPlanMarkers(out, redactDiagnosticJSONWith(h.Plan, false, redact), markers, heading)
	return exitHeld, true
}

// printPlan prints a plan under a "plan:" heading.
func printPlan(out io.Writer, plan json.RawMessage) {
	printPlanMarkers(out, plan, nil)
}

func printPlanMarkers(out io.Writer, plan json.RawMessage, markers []cliTone) {
	printNamedPlanMarkers(out, plan, markers, "plan:")
}

func printNamedPlanMarkers(out io.Writer, plan json.RawMessage, markers []cliTone, heading string) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(plan))
	dec.UseNumber()
	if len(plan) == 0 || dec.Decode(&v) != nil {
		return
	}
	dropAccessDigests(v)
	fmt.Fprintln(out, heading)
	if m, ok := v.(map[string]any); ok {
		if diff, ok := takeDiff(m); ok {
			fmt.Fprintln(out, "  diff:")
			printStyledDiffMarkers(out, "    ", diff, styleFor(out, true), markers)
		}
	}
	printText(out, v, "  ")
}

// dropAccessDigests removes the Access digests from a decoded plan, at any depth: they fingerprint what an approval
// compares and mean nothing to a reader.
func dropAccessDigests(v any) {
	switch x := v.(type) {
	case map[string]any:
		delete(x, api.JSONField[api.IngressPlan]("AccessDigest"))
		for _, child := range x {
			dropAccessDigests(child)
		}
	case []any:
		for _, child := range x {
			dropAccessDigests(child)
		}
	}
}

type approvalRow = api.ApprovalInfo

// runApprovalCommand runs "approvals", "approve ID" and "reject ID".
func runApprovalCommand(ctx context.Context, cmd string, f commandFlags, base *url.URL, prefix, token string, out, errout io.Writer) int {
	want := 1
	if cmd == "approvals" {
		want = 0
	}
	if len(f.pos) != want || (cmd != "approvals" && f.pos[0] == "") {
		fmt.Fprintln(errout, "usage: approvals [--all] | approve ID | reject ID [-m REASON]")
		return 2
	}
	client := agentclient.NewHTTPClient()
	call := func(method, endpoint, query string, body []byte) (agentclient.Result, error) {
		return agentclient.DoResult(ctx, client, base, prefix, token, method, endpoint, query, body)
	}
	switch cmd {
	case "approvals":
		query := "status=pending"
		if f.all {
			query = ""
		}
		result, err := call("GET", "approvals", query, nil)
		data, status := result.Data, result.Status
		if err != nil {
			printAgentRequestError(out, errout, agentclient.Target{Base: base, Token: token}, err, f.json)
			return 1
		}
		if status != http.StatusOK {
			printAgentRefusal(errout, safeSecretText(agentclient.Message(status, data), token), !f.json, result.Older)
			return 1
		}
		return printApprovals(out, errout, data, f.all, f.json)
	case "reject":
		var body []byte
		if f.message != "" {
			body, _ = json.Marshal(api.RejectRequest{Reason: f.message}) //nolint:errcheck // The request contains only a string.
		}
		result, err := call("POST", "approvals/"+url.PathEscape(f.pos[0])+"/reject", "", body)
		data, status := result.Data, result.Status
		if err != nil {
			printAgentRequestError(out, errout, agentclient.Target{Base: base, Token: token}, err, f.json)
			return 1
		}
		if status != http.StatusOK {
			printAgentRefusal(errout, safeSecretText(agentclient.Message(status, data), token), !f.json, result.Older)
			return 1
		}
		if f.json {
			return printResponse(out, errout, data, true)
		}
		fmt.Fprintf(out, "rejected: %s\n", terminalSafe(f.pos[0]))
		return 0
	}
	return runApproveResult(ctx, call, client, f, base, prefix, token, out, errout)
}

// runApprove shows what is approved, then approves it and follows what the agent does with it.
func runApprove(ctx context.Context, call func(method, endpoint, query string, body []byte) ([]byte, int, error), client *http.Client, f commandFlags, base *url.URL, prefix, token string, out, errout io.Writer) int {
	return runApproveResult(ctx, func(method, endpoint, query string, body []byte) (agentclient.Result, error) {
		data, status, err := call(method, endpoint, query, body)
		return agentclient.Result{Data: data, Status: status}, err
	}, client, f, base, prefix, token, out, errout)
}

func runApproveResult(ctx context.Context, call func(method, endpoint, query string, body []byte) (agentclient.Result, error), client *http.Client, f commandFlags, base *url.URL, prefix, token string, out, errout io.Writer) int {
	id := f.pos[0]
	row, code, ok := pendingApproval(call, id, out, errout, f.json, base, token)
	if !ok {
		return code
	}
	if !f.json {
		fmt.Fprintf(out, "approval: %s\nsummary: %s\nrequested by: %s\n", terminalSafe(row.ID), terminalSafe(row.Summary), terminalSafe(row.Actor))
		printPlan(out, row.Plan)
	}
	progress := newProgressLine(errout, !f.json && stderrTerminal(errout))
	if progress.enabled {
		progress.Start("approving")
	}
	result, err := call("POST", "approvals/"+url.PathEscape(id)+"/approve", "", nil)
	data, status := result.Data, result.Status
	progress.Close()
	if err != nil {
		printAgentRequestError(out, errout, agentclient.Target{Base: base, Token: token}, err, f.json)
		return 1
	}
	var accepted api.OperationAccepted
	if status == http.StatusAccepted && json.Unmarshal(data, &accepted) == nil && accepted.OperationID != "" {
		target := &agentclient.Target{Base: base, Prefix: prefix, Token: token, Env: f.env, Project: f.project}
		if !agentclient.ValidOperationEventsURL(target, accepted) {
			fmt.Fprintln(errout, "invalid operation events URL")
			return 1
		}
		cmd, _, _ := strings.Cut(row.Kind, " ")
		return watchOperation(ctx, client, target, accepted.OperationID, out, errout, f.json, cmd, operationWatchOptions{config: f.config})
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		printAgentRefusal(errout, safeSecretText(agentclient.Message(status, data), token), !f.json, result.Older)
		return 1
	}
	return printResponse(out, errout, data, f.json)
}

// pendingApproval reads GET approvals and returns the row for id. On a transport error, refusal, undecodable body or
// missing id it prints why the approval was not sent and returns ok false.
func pendingApproval(call func(method, endpoint, query string, body []byte) (agentclient.Result, error), id string, out, errout io.Writer, asJSON bool, base *url.URL, token string) (approvalRow, int, bool) {
	const readFailed = "approval not sent: the pending approvals could not be read"
	result, err := call("GET", "approvals", "status=pending", nil)
	if err != nil {
		printAgentRequestError(out, errout, agentclient.Target{Base: base, Token: token}, err, asJSON)
		fmt.Fprintln(errout, readFailed)
		return approvalRow{}, 1, false
	}
	if result.Status != http.StatusOK {
		printAgentRefusal(errout, safeSecretText(agentclient.Message(result.Status, result.Data), token), !asJSON, result.Older)
		fmt.Fprintln(errout, readFailed)
		return approvalRow{}, 1, false
	}
	var rows []approvalRow
	dec := json.NewDecoder(bytes.NewReader(result.Data))
	dec.UseNumber()
	if dec.Decode(&rows) != nil || dec.Decode(&struct{}{}) != io.EOF {
		fmt.Fprintln(errout, readFailed)
		return approvalRow{}, 1, false
	}
	if rows == nil {
		fmt.Fprintln(errout, readFailed)
		return approvalRow{}, 1, false
	}
	for _, row := range rows {
		if row.ID != id {
			continue
		}
		if len(row.Plan) == 0 || bytes.Equal(bytes.TrimSpace(row.Plan), []byte("null")) {
			fmt.Fprintln(errout, readFailed)
			return approvalRow{}, 1, false
		}
		return row, 0, true
	}
	fmt.Fprintln(errout, "approval not sent: no pending approval with this id")
	return approvalRow{}, 1, false
}

// ingressAccountLine names the Cloudflare account that a decoded plan's ingress apply or removal acts on, and where the
// account came from. It is empty for any other plan.
func ingressAccountLine(plan map[string]any) string {
	ingress, _ := plan[api.JSONField[api.DeployPlan]("Ingress")].(map[string]any)
	id, _ := ingress[api.JSONField[api.IngressPlan]("AccountID")].(string)
	source, _ := ingress[api.JSONField[api.IngressPlan]("AccountSource")].(string)
	if id == "" {
		return ""
	}
	return fmt.Sprintf("Cloudflare account %s (%s)", terminalSafe(id), terminalSafe(source))
}

// printApprovals prints the approvals as a table, or as indented JSON. all adds the status and decider columns.
func printApprovals(out, errout io.Writer, data []byte, all, asJSON bool) int {
	if asJSON {
		return printResponse(out, errout, data, true)
	}
	var rows []approvalRow
	if json.Unmarshal(data, &rows) != nil {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	if len(rows) == 0 {
		if all {
			fmt.Fprintln(out, "no approvals")
		} else {
			fmt.Fprintln(out, "no pending approvals")
		}
		return 0
	}
	now := approvalsNow()
	s := styleFor(out, true)
	var table cliTable
	if all {
		table.header(s, "ID", "AGE", "EXPIRES IN", "ACTOR", "STATUS", "DECIDED BY", "SUMMARY")
	} else {
		table.header(s, "ID", "AGE", "EXPIRES IN", "ACTOR", "SUMMARY")
	}
	for _, r := range rows {
		expires := "-"
		if r.Status == "pending" {
			expires = api.HumanAge(max(r.Expires.Sub(now), 0))
		}
		age := api.HumanAge(max(now.Sub(r.Created), 0))
		if all {
			decided := "-"
			if r.DecidedBy != "" {
				decided = terminalSafe(r.DecidedBy)
			}
			table.row(terminalSafe(r.ID), s.paint(toneMuted, age), s.paint(toneMuted, expires), terminalSafe(r.Actor), s.Status(r.Status), decided, terminalSafe(r.Summary))
		} else {
			table.row(terminalSafe(r.ID), s.paint(toneMuted, age), s.paint(toneMuted, expires), terminalSafe(r.Actor), terminalSafe(r.Summary))
		}
	}
	if err := table.write(out, s); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	for _, r := range rows {
		var plan map[string]any
		if json.Unmarshal(r.Plan, &plan) != nil {
			continue
		}
		app, _ := plan[api.JSONField[api.DeployPlan]("App")].(string)
		diff, ok := takeDiff(plan)
		// The Access decisions and notes follow the release diff: a request whose release does not change, such as an
		// ingress apply or a hostname losing protection an ingress apply gave it, still warns here.
		access := api.AccessLines(r.Plan)
		account := ingressAccountLine(plan)
		if !ok && len(access) == 0 && account == "" {
			continue
		}
		fmt.Fprintf(out, "\n%s: changes of %s\n", terminalSafe(r.ID), terminalSafe(app))
		if ok {
			printStyledDiff(out, "  ", diff, s)
		}
		if account != "" {
			fmt.Fprintln(out, "  "+account)
		}
		for _, line := range access {
			area, text, _ := strings.Cut(line, " ")
			fmt.Fprintln(out, "  "+s.paint(toneMuted, terminalSafe(area+" "))+terminalSafe(text))
		}
	}
	return 0
}
