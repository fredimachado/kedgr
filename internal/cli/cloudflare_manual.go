package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/strictjson"
)

const cloudflareManualSyntax = "kedgr cloudflare use-manual --context PROJECT/ENV [--config FILE] [--confirm PROJECT/ENV] [--json]\n       kedgr cloudflare use-manual [-e ENV] [--project PROJECT] [--config FILE] [--confirm PROJECT/ENV] [--json]"

const (
	cloudflareManualAction = "replace_manual"
	// cloudflareManualLimit is what the agent's check of a supplied token leaves open.
	cloudflareManualLimit = "Kedgr can check only what the token can read. A missing write permission shows up at the next ingress change."
)

func runCloudflareManual(args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	// The parser repeats a refused argument, which can be a token typed by mistake.
	fset := cloudflareFlagSet("use-manual", &opts, io.Discard)
	usageLine := "usage: " + cloudflareManualSyntax
	if flagSetHasDashDash(fset, args) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if helpCode, ok := flagSetHelp(fset, args, out, usageLine); ok {
		if helpCode != 0 {
			fmt.Fprintln(errout, usageLine)
		}
		return helpCode
	}
	parseErr := parseFlagSet(fset, args)
	if refusal := agentclient.UsageError(""); errors.As(parseErr, &refusal) {
		return refuseUsage(errout, refusal.Error(), usageLine, false) // It names only flags Kedgr knows.
	}
	if parseErr != nil || fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	recordSelectionVisits(fset, &opts.selection)
	confirmVisited := false
	fset.Visit(func(fl *flag.Flag) { confirmVisited = confirmVisited || fl.Name == "confirm" })
	if confirmVisited && strings.TrimSpace(opts.confirm) == "" {
		return refuseUsage(errout, "--confirm requires PROJECT/ENV", usageLine, false)
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	target, err := resolveCloudflareTarget(ctx, "cloudflare use-manual", opts)
	if err != nil {
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		var usage agentclient.UsageError
		if errors.As(err, &usage) {
			return refuseUsage(errout, terminalSafe(err.Error()), usageLine, false)
		}
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}

	plan, outcome, err := replaceCloudflareWithManual(ctx, target, opts, out, errout)
	if err != nil && isInterrupt(ctx) {
		fmt.Fprintln(errout, "interrupted")
		if outcome.State == "uncertain" || outcome.State == "verification_failed" {
			fmt.Fprintf(errout, "Recovery: %s\n", terminalSafe(outcome.Recovery))
		}
		return 130
	}
	if opts.asJSON {
		if jErr := writeCloudflareConnectOutcomeJSON(out, plan, outcome); jErr != nil {
			fmt.Fprintln(errout, jErr)
			return 1
		}
	} else {
		writeCloudflareManualOutcomeText(out, target, outcome)
	}
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	if outcome.State == "held" {
		return exitHeld
	}
	return 0
}

// replaceCloudflareWithManual sends the supplied token to the agent once. A lost answer is settled by one status
// read: the request is never sent again, and it never becomes an ordinary secret write.
func replaceCloudflareWithManual(ctx context.Context, target cloudflareTarget, f cloudflareFlags, out, errout io.Writer) (cloudflarePlan, cloudflareOutcome, error) {
	fail := func(state, recovery string, established cloudflareOutcome) cloudflareOutcome {
		return cloudflareFailureOutcome(cloudflareOutcome{}, cloudflareManualAction, state, recovery, established)
	}
	if target.agent == nil {
		return cloudflarePlan{}, fail("failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	plan := baseRotatePlan(target)
	plan.Action = cloudflareManualAction
	ref := target.agent.Project + "/" + target.agent.Env
	config := givenConfig(target.selection.location)
	selected := " --context " + ref + config
	retire := cloudflareManualRetireCommand(target)
	ordinary := " --project " + target.agent.Project + " -e " + target.agent.Env + config
	installed := cloudflareOutcome{Installed: true}
	if f.confirm != "" && f.confirm != ref {
		return plan, fail("refused", "", cloudflareOutcome{Installed: target.status.Current != nil}), fmt.Errorf("--confirm does not match selected target %s", ref)
	}

	before := target.status
	switch {
	case before.Mode == "manual":
		return plan, fail("refused", "", cloudflareOutcome{}),
			fmt.Errorf("%s already uses a manual Cloudflare token: replace it with kedgr secret set %s%s", ref, before.SecretName, ordinary)
	case before.Mode == "missing":
		store := "with kedgr secret set " + before.SecretName
		if before.SecretName == "" {
			store = "under the name in ingress.cloudflare.api_token_secret with kedgr secret set"
		}
		return plan, fail("refused", "", cloudflareOutcome{}),
			fmt.Errorf("%s has no managed Cloudflare credential to replace: store a manual token %s%s", ref, store, ordinary)
	case before.Mode == "pending":
		return plan, fail("retirement_pending", "run "+retire, cloudflareOutcome{RetirementPending: true}),
			errors.New("the managed Cloudflare credential is already detached and awaits retirement")
	case before.Mode != "managed":
		return plan, fail("failed", "", cloudflareOutcome{}), errors.New("unsupported Cloudflare credential mode")
	case before.Previous != nil:
		return plan, fail("retirement_pending", "run kedgr cloudflare rotate"+selected+" --resume", cloudflareOutcome{Installed: true, RetirementPending: true}),
			errors.New("a previous Cloudflare credential retirement is pending; finish it before using a manual token")
	case before.Current == nil || before.SecretName == "":
		return plan, fail("failed", "", cloudflareOutcome{}), errors.New("agent reported managed Cloudflare credential without current metadata")
	case !cloudflare.ValidResourceID(before.Current.ID) || !cloudflare.ValidResourceID(before.Current.AccountID):
		return plan, fail("failed", "", installed), errors.New("agent reported invalid managed Cloudflare credential identity")
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, fail("failed", "", installed), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attempts, err := readCloudflareAttempts(cloudflareAttemptDir(rt.StateDir, targetKey), targetKey)
	if err != nil {
		return plan, fail("failed", "", installed), err
	}
	if len(attempts) > 0 {
		return plan, fail("unfinished_attempt", "run "+attemptResumeCommand(attempts[0], ref+config), installed),
			errors.New("an unfinished Cloudflare credential attempt exists for this environment; finish it first")
	}

	secrets := []string{target.agent.Token}
	agentHTTP := agentclient.NewHTTPClient()
	if outcome, err := refusePendingBeforeManual(ctx, agentHTTP, target, ref, secrets); err != nil {
		return plan, outcome, err
	}

	// Standard output carries only the document with --json.
	screen := out
	if f.asJSON {
		screen = errout
	}
	printCloudflareManualPreview(screen, ref, retire, before)

	read, interactive := hiddenInput()
	if f.confirm == "" {
		if f.asJSON || !interactive {
			return plan, fail("unconfirmed", "pass --confirm "+ref, installed),
				fmt.Errorf("a piped token or --json requires --confirm %s", ref)
		}
		prompt := fmt.Sprintf("Replace managed Cloudflare credential %s of %s with a token you supply? [y/N] ", before.Current.ID, ref)
		yes, err := cloudflareConfirmFunc(ctx, out, prompt, ref)
		if err != nil {
			return plan, fail("unconfirmed", "", installed), err
		}
		if !yes {
			return plan, fail("unconfirmed", "", installed), errors.New("replacement cancelled")
		}
	}

	var value string
	if interactive {
		var result askResult
		value, result = askSecret(ctx, secretGuide{}, fmt.Sprintf("New Cloudflare token for %s (hidden): ", before.SecretName), func() ([]byte, error) { return read(ctx) }, errout, !f.asJSON, target.agent.Token)
		if result != askGot {
			return plan, fail("unconfirmed", "", installed), errors.New("no token was entered")
		}
	} else {
		var code int
		if value, code = readPipedSecret(ctx, errout); code != 0 {
			return plan, fail("unconfirmed", "", installed), errors.New("no token was read from standard input")
		}
	}
	secrets = append(secrets, value)

	attemptID, err := newCloudflareAttemptID()
	if err != nil {
		return plan, fail("failed", "", installed), err
	}
	if err := agent.CheckManualCloudflareToken(value, before.SecretName, attemptID, *before.Current, before.RequiredZoneIDs); err != nil {
		return plan, fail("refused", "", installed), err
	}

	if err := agentclient.CheckContext(ctx, agentHTTP, target.agent); err != nil {
		return plan, fail("failed", "", installed), fmt.Errorf("agent identity check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	identity, err := agentclient.TokenIdentity(ctx, agentHTTP, target.agent)
	if err != nil {
		return plan, fail("failed", "", installed), fmt.Errorf("agent authentication check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	if identity.Scope != "admin" {
		return plan, fail("refused", "", installed),
			fmt.Errorf("Cloudflare credential management requires an admin token (current token has %s scope)", identity.Scope) //nolint:staticcheck // Cloudflare is a proper name.
	}
	fresh, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, before.SecretName)
	if err != nil {
		return plan, fail("failed", "", installed), err
	}
	if fresh.Mode != "managed" || fresh.Revision != before.Revision || fresh.SecretName != before.SecretName ||
		fresh.Current == nil || fresh.Current.ID != before.Current.ID || fresh.Previous != nil ||
		!sameSortedStrings(fresh.Dependencies, before.Dependencies) || !sameSortedStrings(fresh.RequiredZoneIDs, before.RequiredZoneIDs) ||
		fresh.AccessOutstanding != before.AccessOutstanding {
		return plan, fail("refused", "", cloudflareOutcome{Installed: fresh.Current != nil}),
			fmt.Errorf("environment credential state or requirements changed after the preview; review and run kedgr cloudflare use-manual%s again", selected)
	}
	if outcome, err := refusePendingBeforeManual(ctx, agentHTTP, target, ref, secrets); err != nil {
		return plan, outcome, err
	}

	payload, err := json.Marshal(api.SecretRequest{
		Name:  &before.SecretName,
		Value: &value,
		Cloudflare: &api.CloudflareSecretChange{
			Action:           cloudflareManualAction,
			ExpectedRevision: &before.Revision,
			AttemptID:        attemptID,
		},
	})
	if err != nil {
		return plan, fail("failed", "", installed), errors.New("encode Cloudflare replacement request")
	}
	remaining := cloudflareManualLimit
	unconfirmed := "run kedgr cloudflare status" + selected + " and check that ingress still works before " + retire
	if hint := cloudflareManualAccountHint(before); hint != "" {
		remaining += " " + hint
		unconfirmed += ". " + hint
	}
	done := cloudflareOutcome{
		State: "manual", Action: cloudflareManualAction, Installed: true, Confirmed: true, RetirementPending: true,
		Recovery: "run " + retire + " to retire the previous managed token at Cloudflare. " + remaining,
	}

	res, sendErr := askAgent(ctx, agentHTTP, agentURL(target.agent.Base, target.agent.Prefix, "secrets"), target.agent.Token, http.MethodPost, payload)
	if sendErr == nil {
		var refusal api.Error
		if res.Status >= 400 {
			_ = strictjson.Unmarshal(res.Data, &refusal) //nolint:errcheck // Without a code the answer decides nothing, and the status read below does.
		}
		switch {
		case res.Status == http.StatusOK && validCloudflareManualReceipt(res.Data, before, attemptID):
			return plan, done, nil
		case res.Status == http.StatusAccepted:
			if held, ok := decodeCloudflareManualHeld(res.Data, before, attemptID, secrets); ok {
				return plan, cloudflareOutcome{
					State: "held", Action: cloudflareManualAction, Installed: true, ApprovalID: held.ID,
					Recovery: fmt.Sprintf("approve %s, check kedgr cloudflare status%s, then run %s to retire the previous managed token. %s", held.ID, selected, retire, remaining),
				}, nil
			}
		case refusal.Code == "cloudflare_readback_failed":
			return plan, fail("verification_failed", unconfirmed, cloudflareOutcome{Installed: true, RetirementPending: true}),
				errors.New("the agent stored the supplied Cloudflare token but could not confirm it")
		case definiteCloudflareManualRefusal(res.Status, refusal.Code):
			err := errors.New(redactCloudflareText(agentclient.Message(res.Status, res.Data), secrets...))
			if agentclient.InvalidRequest(res.Status, res.Data) {
				if hint := agentclient.OlderAgentHint(ctx, agentHTTP, target.agent); hint != "" {
					err = fmt.Errorf("%w\n%s", err, hint)
				}
			}
			return plan, fail("refused", "", installed), err
		}
	}

	after, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, before.SecretName)
	if err == nil && statusConfirmsManualReplacement(before, after, attemptID) {
		return plan, done, nil
	}
	return plan, fail("uncertain",
			"run kedgr cloudflare status"+selected+": Management detached_awaiting_retirement means the token was stored, a pending approval means it waits, and managed means nothing changed",
			installed),
		errors.New("the agent's answer was lost or invalid, and its status does not confirm the replacement")
}

// refusePendingBeforeManual refuses while any approval of the environment is undecided: deciding it can change the
// credential this command replaces.
func refusePendingBeforeManual(ctx context.Context, agentHTTP *http.Client, target cloudflareTarget, ref string, secrets []string) (cloudflareOutcome, error) {
	installed := cloudflareOutcome{Installed: true}
	fail := func(state, recovery string) cloudflareOutcome {
		return cloudflareFailureOutcome(cloudflareOutcome{}, cloudflareManualAction, state, recovery, installed)
	}
	approvals, err := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
	if err != nil {
		return fail("failed", "retry when the agent approval inventory is available"), errors.New("agent approval inventory could not be read")
	}
	pending, err := firstPendingEnvironmentApproval(approvals)
	if err != nil {
		return fail("failed", "inspect approvals for "+ref), err
	}
	if pending == nil {
		return cloudflareOutcome{}, nil
	}
	if !validSafeApprovalID(pending.ID, secrets) {
		return fail("failed", "inspect approvals for "+ref), errors.New("agent approval inventory returned an invalid pending approval ID")
	}
	return fail("blocked", fmt.Sprintf("resolve pending approval %s of %s first", pending.ID, ref)),
		errors.New("cannot replace the managed Cloudflare credential while an approval is pending")
}

// definiteCloudflareManualRefusal reports whether the agent answered before it changed anything. Any other failure
// can hide a stored token.
func definiteCloudflareManualRefusal(status int, code api.ErrorCode) bool {
	if code == "" {
		return false
	}
	return status >= 400 && status < 500 ||
		slices.Contains([]api.ErrorCode{"cloudflare_unavailable", "cloudflare_access_unavailable", "cloudflare_invalid_response"}, code)
}

func decodeCloudflareManualHeld(data []byte, before api.CloudflareCredentialStatus, attemptID string, secrets []string) (api.ApprovalHeld, bool) {
	var held api.ApprovalHeld
	if strictjson.Unmarshal(data, &held) != nil || !validSafeApprovalID(held.ID, secrets) || held.Expires.IsZero() || len(held.Plan) == 0 {
		return api.ApprovalHeld{}, false
	}
	var plan api.SecretPlan
	if strictjson.Unmarshal(held.Plan, &plan) != nil || !reflect.DeepEqual(plan, api.SecretPlan{
		Action: "secret set",
		Exists: true,
		Name:   before.SecretName,
		Cloudflare: &api.CloudflareSecretPlan{
			Action:           cloudflareManualAction,
			ExpectedRevision: before.Revision,
			AccountID:        before.Current.AccountID,
			AttemptID:        attemptID,
			Current:          before.Current,
			Dependencies:     before.Dependencies,
			RequiredZoneIDs:  before.RequiredZoneIDs,
		},
	}) {
		return api.ApprovalHeld{}, false
	}
	return held, true
}

func validCloudflareManualReceipt(data []byte, before api.CloudflareCredentialStatus, attemptID string) bool {
	var res api.SecretSetResult
	return strictjson.Unmarshal(data, &res) == nil && reflect.DeepEqual(res, api.SecretSetResult{
		OK:         true,
		Cloudflare: &api.CloudflareReceipt{Revision: before.Revision + 1, AttemptID: attemptID, TokenID: before.Current.ID},
	})
}

// statusConfirmsManualReplacement reports whether after shows exactly the change this attempt asked for.
func statusConfirmsManualReplacement(before, after api.CloudflareCredentialStatus, attemptID string) bool {
	return after.Project == before.Project && after.Environment == before.Environment && after.SecretName == before.SecretName &&
		after.Mode == "pending" && after.Revision == before.Revision+1 && after.AttemptID == attemptID && after.Current == nil &&
		after.Previous != nil && before.Current != nil && after.Previous.ID == before.Current.ID
}

func cloudflareManualRetireCommand(target cloudflareTarget) string {
	return "kedgr cloudflare disconnect --context " + target.agent.Project + "/" + target.agent.Env + givenConfig(target.selection.location) + " --resume"
}

// cloudflareManualAccountHint says what the next ingress apply needs when nothing is applied: the managed credential
// is then the only record of the account, and the replacement ends it.
func cloudflareManualAccountHint(before api.CloudflareCredentialStatus) string {
	if before.AppliedAccountID != "" || before.Current == nil {
		return ""
	}
	return "Set ingress.cloudflare.account_id to " + before.Current.AccountID + " in the manifest before the next ingress apply, because Kedgr no longer records it."
}

func printCloudflareManualPreview(out io.Writer, ref, retire string, st api.CloudflareCredentialStatus) {
	fmt.Fprintf(out, "Replace the managed Cloudflare credential of %s with a token you supply:\n", ref)
	fmt.Fprintf(out, "  Account:      %s\n", terminalSafe(st.Current.AccountID))
	fmt.Fprintf(out, "  Secret:       %s\n", terminalSafe(st.SecretName))
	fmt.Fprintf(out, "  Token:        %s (%s)\n", terminalSafe(st.Current.Name), terminalSafe(st.Current.ID))
	needs := "Cloudflare Tunnel Write on the account"
	if len(st.RequiredZoneIDs) > 0 {
		needs += "; DNS Write and Zone Read on zones " + terminalSafe(strings.Join(st.RequiredZoneIDs, ", "))
	}
	if st.AccessOutstanding {
		needs += "; both Access Write permissions on the account"
	}
	fmt.Fprintf(out, "  Token needs:  %s\n", needs)
	fmt.Fprintln(out, "  Limit:        "+cloudflareManualLimit)
	fmt.Fprintf(out, "  Afterwards:   %s is an ordinary secret: secret commands can change it and apps that name it can read it.\n", terminalSafe(st.SecretName))
	fmt.Fprintf(out, "                Kedgr leaves the managed token at Cloudflare until %s retires it.\n", terminalSafe(retire))
	if hint := cloudflareManualAccountHint(st); hint != "" {
		fmt.Fprintf(out, "                %s\n", terminalSafe(hint))
	}
}

func writeCloudflareManualOutcomeText(out io.Writer, target cloudflareTarget, outcome cloudflareOutcome) {
	switch outcome.State {
	case "manual":
		s := styleFor(out, true)
		fmt.Fprintln(out, s.paint(toneOK, fmt.Sprintf("The agent checked the supplied token, stored it under %s and uses it from now on. Published resources were unchanged.", terminalSafe(target.status.SecretName))))
		fmt.Fprintln(out, cloudflareManualLimit)
		if hint := cloudflareManualAccountHint(target.status); hint != "" {
			fmt.Fprintln(out, terminalSafe(hint))
		}
		fmt.Fprintln(out, "Kedgr did not delete the previous managed token at Cloudflare. To retire it, run:")
		fmt.Fprintf(out, "  %s\n", terminalSafe(cloudflareManualRetireCommand(target)))
	case "held":
		fmt.Fprintf(out, "held for approval: %s\n", terminalSafe(outcome.ApprovalID))
		fmt.Fprintln(out, "Nothing has changed yet: the managed Cloudflare credential stays in use, and the agent checks the supplied token when the request is approved.")
		fmt.Fprintf(out, "Next: %s\n", terminalSafe(outcome.Recovery))
	default:
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Recovery: %s\n", terminalSafe(outcome.Recovery))
		}
	}
}
