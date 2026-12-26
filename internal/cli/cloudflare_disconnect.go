package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/strictjson"
)

const cloudflareDisconnectSyntax = "kedgr cloudflare disconnect --context PROJECT/ENV [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]\n       kedgr cloudflare disconnect [-e ENV] [--project PROJECT] [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]"

func runCloudflareDisconnect(args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	fset := cloudflareFlagSet("disconnect", &opts, errout)
	usageLine := "usage: " + cloudflareDisconnectSyntax
	if flagSetHasDashDash(fset, args) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if helpCode, ok := flagSetHelp(fset, args, out, usageLine); ok {
		return helpCode
	}
	if parseFlagSet(fset, args) != nil {
		return 2
	}
	recordSelectionVisits(fset, &opts.selection)
	markRetiredVisited := false
	confirmVisited := false
	fset.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "mark-retired":
			markRetiredVisited = true
		case "confirm":
			confirmVisited = true
		}
	})
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if markRetiredVisited {
		if !opts.resume {
			return refuseUsage(errout, "--mark-retired requires --resume", usageLine, false)
		}
		if !cloudflare.ValidResourceID(opts.markRetired) {
			return refuseUsage(errout, "invalid Cloudflare token ID for --mark-retired", usageLine, false)
		}
	}
	if confirmVisited && strings.TrimSpace(opts.confirm) == "" {
		return refuseUsage(errout, "--confirm requires PROJECT/ENV", usageLine, false)
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	target, err := resolveCloudflareTarget(ctx, "cloudflare disconnect", opts)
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

	var (
		plan    cloudflarePlan
		outcome cloudflareOutcome
	)
	switch {
	case markRetiredVisited:
		plan, outcome, err = markCloudflareRetiredForCmd(ctx, target, opts.markRetired, opts, out, errout, "disconnect")
	case opts.resume:
		plan, outcome, err = resumeCloudflareDisconnect(ctx, target, opts, out, errout)
	default:
		plan, outcome, err = disconnectCloudflare(ctx, target, opts, out)
	}

	if err != nil && isInterrupt(ctx) {
		fmt.Fprintln(errout, "interrupted")
		return 130
	}
	if opts.asJSON {
		if jErr := writeCloudflareConnectOutcomeJSON(out, plan, outcome); jErr != nil {
			fmt.Fprintln(errout, jErr)
			return 1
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
	if err != nil {
		if outcome.State != "previous_not_visible" {
			writeCloudflareDisconnectOutcomeText(out, plan, outcome)
		}
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	writeCloudflareDisconnectOutcomeText(out, plan, outcome)
	if outcome.State == "held" {
		return exitHeld
	}
	return 0
}

func disconnectCloudflare(ctx context.Context, target cloudflareTarget, f cloudflareFlags, out io.Writer) (cloudflarePlan, cloudflareOutcome, error) {
	plan := baseRotatePlan(target)
	if target.agent == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if f.confirm != "" && f.confirm != wantConfirm {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}

	st := target.status
	switch st.Mode {
	case "manual":
		return plan, cloudflareOutcome{
			State:  "manual",
			Action: "disconnect",
		}, nil
	case "missing":
		return plan, cloudflareOutcome{
			State:  "disconnected",
			Action: "disconnect",
		}, nil
	case "pending":
		rec := "run kedgr cloudflare disconnect --context " + wantConfirm + " --resume"
		if st.Previous != nil && cloudflare.ValidResourceID(st.Previous.ID) {
			rec += " (or --mark-retired " + st.Previous.ID + " if already deleted)"
		}
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "retirement_pending", rec, cloudflareOutcome{RetirementPending: true}),
			errors.New("detached Cloudflare credential is still awaiting retirement; run kedgr cloudflare disconnect --resume")
	case "managed":
		if st.Previous != nil {
			rec := "run kedgr cloudflare rotate --context " + wantConfirm + " --resume"
			if cloudflare.ValidResourceID(st.Previous.ID) {
				rec += " (or --mark-retired " + st.Previous.ID + " if already deleted)"
			}
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "retirement_pending", rec, cloudflareOutcome{Installed: true, RetirementPending: true}),
				errors.New("a previous Cloudflare credential retirement is pending; finish rotation retirement before disconnecting")
		}
		if st.Current == nil || st.SecretName == "" {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{}),
				errors.New("agent reported managed Cloudflare credential without current metadata")
		}
	default:
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{}),
			errors.New("unsupported Cloudflare credential mode")
	}

	cur := st.Current
	if !cloudflare.ValidResourceID(cur.ID) || !cloudflare.ValidResourceID(cur.AccountID) {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}),
			errors.New("agent reported invalid managed Cloudflare credential identity")
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	existing, err := readCloudflareAttempts(attemptDir, targetKey)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}), err
	}
	if len(existing) > 0 {
		return refuseUnfinishedCloudflareAttempt(plan, target, existing[0], cloudflareOutcome{Installed: true})
	}

	secrets := []string{target.agent.Token, f.confirm}

	// Preview validated active credential, actual dependencies, and any kept tunnel record
	// before refusal checks; confirmation and mutations remain behind the refusal gates.
	if !f.asJSON {
		printDisconnectPreview(out, wantConfirm, st)
	}

	// Live dependency gate: refuse applied ingress, managed routes / adopted DNS cleanup,
	// active connector dependencies, and tunnel token secret. Never invoke destroy or ingress.
	if len(st.Dependencies) > 0 {
		safeDeps := safeCloudflareDependencies(st.Dependencies)
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "blocked",
				fmt.Sprintf("remove managed ingress and clean up dependencies (%s) before disconnecting %s", strings.Join(safeDeps, ", "), wantConfirm),
				cloudflareOutcome{Installed: true}),
			fmt.Errorf("cannot disconnect managed Cloudflare credential while dependencies remain: %s", strings.Join(safeDeps, ", "))
	}

	// Refuse unresolved protected-resource work (any pending approval on this environment).
	agentHTTP := agentclient.NewHTTPClient()
	approvals, err := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"retry kedgr cloudflare disconnect --context "+wantConfirm+" when the agent approval inventory is available",
				cloudflareOutcome{Installed: true}),
			errors.New("agent approval inventory could not be read before disconnect")
	}
	pending, apStateErr := firstPendingEnvironmentApproval(approvals)
	if apStateErr != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"inspect approvals for "+wantConfirm+" before retrying kedgr cloudflare disconnect --context "+wantConfirm,
				cloudflareOutcome{Installed: true}),
			apStateErr
	}
	if pending != nil {
		return blockedPendingApprovalDisconnect(plan, wantConfirm, pending, secrets)
	}

	if f.confirm == "" {
		if f.asJSON {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "unconfirmed", "pass --confirm "+wantConfirm, cloudflareOutcome{Installed: true}),
				fmt.Errorf("noninteractive disconnect requires --confirm %s", wantConfirm)
		}
		prompt := fmt.Sprintf("Detach and retire managed Cloudflare credential %s for %s? [y/N] ", cur.ID, wantConfirm)
		yes, cErr := cloudflareConfirmFunc(ctx, out, prompt, wantConfirm)
		if cErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "unconfirmed", "", cloudflareOutcome{Installed: true}), cErr
		}
		if !yes {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "unconfirmed", "", cloudflareOutcome{Installed: true}),
				errors.New("Cloudflare disconnect cancelled") //nolint:staticcheck // Cloudflare is a proper name.
		}
	}

	// Re-read target identity, admin scope, credential status, and approvals after confirmation.
	if err := agentclient.CheckContext(ctx, agentHTTP, target.agent); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}),
			fmt.Errorf("agent identity check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	identity, err := agentclient.TokenIdentity(ctx, agentHTTP, target.agent)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}),
			fmt.Errorf("agent authentication check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	if identity.Scope != "admin" {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "refused", "", cloudflareOutcome{Installed: true}),
			fmt.Errorf("Cloudflare credential management requires an admin token (current token has %s scope)", identity.Scope) //nolint:staticcheck // Cloudflare is a proper name.
	}
	freshStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, st.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}), err
	}
	if freshStatus.Mode != "managed" ||
		freshStatus.Revision != st.Revision ||
		freshStatus.SecretName != st.SecretName ||
		freshStatus.Current == nil ||
		freshStatus.Current.ID != cur.ID ||
		freshStatus.Previous != nil ||
		len(freshStatus.Dependencies) > 0 {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "refused", "", cloudflareOutcome{Installed: freshStatus.Current != nil}),
			errors.New("environment credential state or dependencies changed after confirmation; review and run kedgr cloudflare disconnect again")
	}
	freshApprovals, err := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"retry kedgr cloudflare disconnect --context "+wantConfirm,
				cloudflareOutcome{Installed: true}),
			errors.New("agent approval inventory could not be read after confirmation")
	}
	pending, apStateErr = firstPendingEnvironmentApproval(freshApprovals)
	if apStateErr != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"inspect approvals for "+wantConfirm+" before retrying kedgr cloudflare disconnect --context "+wantConfirm,
				cloudflareOutcome{Installed: true}),
			apStateErr
	}
	if pending != nil {
		return blockedPendingApprovalDisconnect(plan, wantConfirm, pending, secrets)
	}

	// Persist durable local attempt synchronously BEFORE sending DELETE secrets/{name}.
	attemptID, err := newCloudflareAttemptID()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}), err
	}
	attempt := cloudflareAttempt{
		Version:          cloudflareAttemptVersion,
		ID:               attemptID,
		Action:           "disconnect",
		Phase:            cloudflareAttemptPhaseDetaching,
		ClientID:         cur.ClientID,
		TargetKey:        targetKey,
		Project:          target.agent.Project,
		Environment:      target.agent.Env,
		SecretName:       freshStatus.SecretName,
		Name:             cur.Name,
		AccountID:        cur.AccountID,
		TokenID:          cur.ID,
		PreviousTokenID:  cur.ID,
		ExpectedRevision: freshStatus.Revision,
		Policy:           cur.Policy,
		StartedAt:        time.Now().UTC(),
	}
	if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}),
			errors.New("save local disconnect attempt before detaching credential")
	}

	return sendCloudflareDetach(ctx, agentHTTP, target, freshStatus, attemptDir, &attempt, f, out, secrets)
}

func sendCloudflareDetach(
	ctx context.Context,
	agentHTTP *http.Client,
	target cloudflareTarget,
	preDetachStatus api.CloudflareCredentialStatus,
	attemptDir string,
	attempt *cloudflareAttempt,
	f cloudflareFlags,
	out io.Writer,
	secrets []string,
) (cloudflarePlan, cloudflareOutcome, error) {
	plan := baseRotatePlan(target)
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	expectedRev := attempt.ExpectedRevision
	reqBody := api.SecretRequest{
		Cloudflare: &api.CloudflareSecretChange{
			Action:           "detach",
			ExpectedRevision: &expectedRev,
			AttemptID:        attempt.ID,
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{Installed: true}),
			errors.New("encode Cloudflare detach request")
	}

	endpoint := agentURL(target.agent.Base, target.agent.Prefix, "secrets/"+url.PathEscape(preDetachStatus.SecretName))
	agentRes, sendErr := askAgent(ctx, agentHTTP, endpoint, target.agent.Token, http.MethodDelete, payload)
	if sendErr != nil {
		return settleLostDetach(ctx, agentHTTP, target, preDetachStatus, attemptDir, attempt, f, out, sendErr, secrets)
	}

	switch agentRes.Status {
	case http.StatusAccepted:
		held, ok := decodeCloudflareDetachHeld(agentRes.Data, preDetachStatus.SecretName, attempt.ID, attempt.TokenID, secrets)
		if !ok {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
					"run kedgr cloudflare disconnect --context "+wantConfirm+" --resume to reconcile detachment",
					cloudflareOutcome{Installed: true}),
				errors.New("invalid agent detach approval response")
		}
		attempt.ApprovalID = held.ID
		attempt.Phase = cloudflareAttemptPhaseDetachHeld
		if wErr := cloudflareWriteAttempt(attemptDir, *attempt); wErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
					fmt.Sprintf("approve %s and run kedgr cloudflare disconnect --context %s --resume", held.ID, wantConfirm),
					cloudflareOutcome{Installed: true, ApprovalID: held.ID}),
				errors.New("record Cloudflare detach approval ID")
		}
		return plan, cloudflareOutcome{
			State:      "held",
			Action:     "disconnect",
			Installed:  true,
			ApprovalID: held.ID,
			Recovery:   fmt.Sprintf("approve %s and run kedgr cloudflare disconnect --context %s --resume", held.ID, wantConfirm),
		}, nil

	case http.StatusOK:
		if !validCloudflareDetachReceipt(agentRes.Data, attempt.ID, attempt.TokenID, expectedRev) {
			return settleLostDetach(ctx, agentHTTP, target, preDetachStatus, attemptDir, attempt, f, out, errors.New("invalid agent detach receipt"), secrets)
		}
		return confirmDetachedAndRetire(ctx, agentHTTP, target, preDetachStatus, attemptDir, attempt, f, out)

	default:
		// Definite agent refusal before detach: remove local attempt since detach did not commit.
		removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Agent refused detach before committing.
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "refused", "", cloudflareOutcome{Installed: true}),
			fmt.Errorf("the agent refused the Cloudflare credential detachment (HTTP %d)", agentRes.Status)
	}
}

func confirmDetachedAndRetire(
	ctx context.Context,
	agentHTTP *http.Client,
	target cloudflareTarget,
	preDetachStatus api.CloudflareCredentialStatus,
	attemptDir string,
	attempt *cloudflareAttempt,
	f cloudflareFlags,
	out io.Writer,
) (cloudflarePlan, cloudflareOutcome, error) {
	plan := baseRotatePlan(target)
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	postDetach, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, preDetachStatus.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"run kedgr cloudflare disconnect --context "+wantConfirm+" --resume to confirm detachment and retire the previous credential",
				cloudflareOutcome{RetirementPending: true}),
			errors.New("Cloudflare credential status re-read failed after detachment") //nolint:staticcheck // Cloudflare is a proper name.
	}
	if postDetach.Mode == "missing" && postDetach.Current == nil && postDetach.Previous == nil {
		removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Authoritative status confirms disconnect completed.
		return plan, cloudflareOutcome{
			State:  "disconnected",
			Action: "disconnect",
		}, nil
	}
	if postDetach.Mode != "pending" || postDetach.Current != nil || postDetach.Previous == nil || postDetach.Previous.ID != attempt.PreviousTokenID {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"run kedgr cloudflare disconnect --context "+wantConfirm+" --resume to inspect detachment state",
				cloudflareOutcome{Installed: postDetach.Current != nil, RetirementPending: postDetach.Previous != nil}),
			errors.New("agent status did not confirm expected detached Cloudflare credential")
	}
	attempt.Phase = cloudflareAttemptPhaseDetached
	if wErr := cloudflareWriteAttempt(attemptDir, *attempt); wErr != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "retirement_pending",
				"run kedgr cloudflare disconnect --context "+wantConfirm+" --resume to retire previous credential",
				cloudflareOutcome{RetirementPending: true}),
			errors.New("persist detached Cloudflare attempt state before provider deletion")
	}
	target.status = postDetach
	return retireCloudflareTokenForCmd(ctx, target, postDetach, attempt, f, out, "disconnect")
}

func settleLostDetach(
	ctx context.Context,
	agentHTTP *http.Client,
	target cloudflareTarget,
	preDetachStatus api.CloudflareCredentialStatus,
	attemptDir string,
	attempt *cloudflareAttempt,
	f cloudflareFlags,
	out io.Writer,
	cause error,
	secrets []string,
) (cloudflarePlan, cloudflareOutcome, error) {
	plan := baseRotatePlan(target)
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	fresh, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, preDetachStatus.SecretName)
	if err == nil &&
		fresh.Mode == "pending" &&
		fresh.Current == nil &&
		fresh.Previous != nil &&
		fresh.Previous.ID == attempt.PreviousTokenID &&
		fresh.AttemptID == attempt.ID &&
		fresh.Revision == preDetachStatus.Revision+1 {
		attempt.Phase = cloudflareAttemptPhaseDetached
		if wErr := cloudflareWriteAttempt(attemptDir, *attempt); wErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "retirement_pending",
					"run kedgr cloudflare disconnect --context "+wantConfirm+" --resume",
					cloudflareOutcome{RetirementPending: true}),
				errors.New("persist detached Cloudflare attempt state before provider deletion")
		}
		target.status = fresh
		return retireCloudflareTokenForCmd(ctx, target, fresh, attempt, f, out, "disconnect")
	}
	_ = cause
	_ = secrets
	return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
			"run kedgr cloudflare disconnect --context "+wantConfirm+" --resume to reconcile detachment",
			cloudflareOutcome{Installed: preDetachStatus.Current != nil}),
		errors.New("Cloudflare credential detachment outcome is uncertain") //nolint:staticcheck // Cloudflare is a proper name.
}

func resumeCloudflareDisconnect(ctx context.Context, target cloudflareTarget, f cloudflareFlags, out, errout io.Writer) (cloudflarePlan, cloudflareOutcome, error) {
	_ = errout
	plan := baseRotatePlan(target)
	if target.agent == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if f.confirm != "" && f.confirm != wantConfirm {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	attempts, err := readCloudflareAttempts(attemptDir, targetKey)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "failed", "", cloudflareOutcome{}), err
	}

	agentHTTP := agentclient.NewHTTPClient()
	freshStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, target.status.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"retry kedgr cloudflare disconnect --context "+wantConfirm+" --resume when the agent is available",
				cloudflareOutcome{}),
			errors.New("Cloudflare credential status could not be confirmed") //nolint:staticcheck // Cloudflare is a proper name.
	}
	target.status = freshStatus
	plan = baseRotatePlan(target)
	secrets := []string{target.agent.Token, f.confirm}

	var retireAttempt *cloudflareAttempt
	finishedRetirement := false
	for i := range attempts {
		a := attempts[i]
		switch a.Phase {
		case cloudflareAttemptPhaseDetaching, cloudflareAttemptPhaseDetachHeld:
			if freshStatus.Mode == "missing" && freshStatus.Current == nil && freshStatus.Previous == nil {
				removeCloudflareAttempt(attemptDir, a.ID) //nolint:errcheck // Authoritative status confirms disconnect completed.
				continue
			}
			if freshStatus.Mode == "pending" && freshStatus.Current == nil && freshStatus.Previous != nil {
				if bindErr := checkAttemptRetirementBinding(freshStatus, &a); bindErr != nil {
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
							"inspect status and Cloudflare account before retrying kedgr cloudflare disconnect --context "+wantConfirm+" --resume",
							cloudflareOutcome{RetirementPending: true}),
						bindErr
				}
				a.Phase = cloudflareAttemptPhaseDetached
				if a.PreviousTokenID == "" {
					a.PreviousTokenID = freshStatus.Previous.ID
				}
				if wErr := cloudflareWriteAttempt(attemptDir, a); wErr != nil {
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "retirement_pending",
							"run kedgr cloudflare disconnect --context "+wantConfirm+" --resume",
							cloudflareOutcome{RetirementPending: true}),
						errors.New("persist detached Cloudflare attempt state before provider deletion")
				}
				cp := a
				retireAttempt = &cp
				continue
			}
			approvals, apErr := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
			if apErr != nil {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
						"retry kedgr cloudflare disconnect --context "+wantConfirm+" --resume when the agent approval inventory is available",
						cloudflareOutcome{Installed: freshStatus.Current != nil, ApprovalID: a.ApprovalID}),
					errors.New("agent approval inventory could not be read")
			}
			matchedAp, ambiguous := findDetachApproval(approvals, a.SecretName, a.ID, a.ApprovalID)
			if ambiguous {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
						fmt.Sprintf("inspect approvals for %s before retrying kedgr cloudflare disconnect --context %s --resume", wantConfirm, wantConfirm),
						cloudflareOutcome{Installed: freshStatus.Current != nil, ApprovalID: a.ApprovalID}),
					errors.New("agent approval inventory returned conflicting or unresolved detach approval records")
			}
			if matchedAp != nil {
				if !validSafeApprovalID(matchedAp.ID, secrets) || !validApprovalStatus(matchedAp.Status) {
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
							fmt.Sprintf("inspect approvals for %s before retrying", wantConfirm),
							cloudflareOutcome{Installed: freshStatus.Current != nil}),
						errors.New("agent approval inventory returned invalid detach approval metadata")
				}
				switch matchedAp.Status {
				case "pending":
					return plan, cloudflareOutcome{
						State:      "held",
						Action:     "disconnect",
						Installed:  freshStatus.Current != nil,
						ApprovalID: matchedAp.ID,
						Recovery:   fmt.Sprintf("approve %s and run kedgr cloudflare disconnect --context %s --resume", matchedAp.ID, wantConfirm),
					}, nil
				case "approved":
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
							fmt.Sprintf("approval %s is marked approved but credential is still active; retry kedgr cloudflare disconnect --context %s --resume", matchedAp.ID, wantConfirm),
							cloudflareOutcome{Installed: freshStatus.Current != nil, ApprovalID: matchedAp.ID}),
						errors.New("detach approval is marked approved, but managed credential is still active on agent")
				case "rejected", "expired", "failed":
					removeCloudflareAttempt(attemptDir, a.ID) //nolint:errcheck // Terminal decision confirmed no detach committed.
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "refused",
							"run kedgr cloudflare disconnect --context "+wantConfirm+" to start a new disconnect request if desired",
							cloudflareOutcome{Installed: freshStatus.Current != nil, ApprovalID: matchedAp.ID}),
						fmt.Errorf("Cloudflare detach approval %s ended with status %s; active credential was left unchanged", matchedAp.ID, matchedAp.Status) //nolint:staticcheck // Cloudflare is a proper name.
				}
			}
			if a.Phase == cloudflareAttemptPhaseDetaching &&
				a.ApprovalID == "" &&
				freshStatus.Mode == "managed" &&
				freshStatus.Current != nil &&
				freshStatus.Current.ID == a.TokenID &&
				freshStatus.Previous == nil &&
				freshStatus.SecretName == a.SecretName &&
				freshStatus.Revision == a.ExpectedRevision &&
				len(freshStatus.Dependencies) == 0 {
				pendingEnv, apStateErr := firstPendingEnvironmentApproval(approvals)
				if apStateErr == nil && pendingEnv == nil {
					return sendCloudflareDetach(ctx, agentHTTP, target, freshStatus, attemptDir, &a, f, out, secrets)
				}
			}
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
					"inspect status and retry kedgr cloudflare disconnect --context "+wantConfirm+" --resume",
					cloudflareOutcome{Installed: freshStatus.Current != nil, ApprovalID: a.ApprovalID}),
				errors.New("Cloudflare credential detachment outcome is still uncertain") //nolint:staticcheck // Cloudflare is a proper name.

		case cloudflareAttemptPhaseDetached, cloudflareAttemptPhaseRetired, cloudflareAttemptPhaseRetireHeld:
			if freshStatus.Previous == nil && freshStatus.Current == nil {
				removeCloudflareAttempt(attemptDir, a.ID) //nolint:errcheck // Authoritative status confirms disconnect completed.
				finishedRetirement = true
				continue
			}
			if !isDisconnectAttempt(a) {
				return refuseUnfinishedCloudflareAttempt(plan, target, a, cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: freshStatus.Previous != nil})
			}
			if freshStatus.Previous != nil {
				if bindErr := checkAttemptRetirementBinding(freshStatus, &a); bindErr != nil {
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
							"inspect status and Cloudflare account before retrying kedgr cloudflare disconnect --context "+wantConfirm+" --resume",
							cloudflareOutcome{RetirementPending: true}),
						bindErr
				}
				cp := a
				retireAttempt = &cp
			}
		default:
			return refuseUnfinishedCloudflareAttempt(plan, target, a, cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: freshStatus.Previous != nil})
		}
	}

	if freshStatus.Mode == "pending" && freshStatus.Previous != nil {
		return retireCloudflareTokenForCmd(ctx, target, freshStatus, retireAttempt, f, out, "disconnect")
	}
	if freshStatus.Mode == "manual" {
		action := "disconnect"
		if finishedRetirement {
			action = "retire"
		}
		return plan, cloudflareOutcome{
			State:  "manual",
			Action: action,
		}, nil
	}
	if freshStatus.Mode == "missing" {
		return plan, cloudflareOutcome{
			State:  "disconnected",
			Action: "disconnect",
		}, nil
	}
	return plan, cloudflareOutcome{
		State:     "noop",
		Action:    "disconnect",
		Installed: freshStatus.Current != nil,
		Confirmed: freshStatus.Current != nil && allCloudflareChecksOK(freshStatus.Checks),
	}, nil
}

// refuseUnfinishedCloudflareAttempt names the command that settles attempt, because only the command of the attempt's
// own action does. The attempt stays as it is.
func refuseUnfinishedCloudflareAttempt(plan cloudflarePlan, target cloudflareTarget, attempt cloudflareAttempt, established cloudflareOutcome) (cloudflarePlan, cloudflareOutcome, error) {
	cmd := attemptResumeCommand(attempt, target.agent.Project+"/"+target.agent.Env+givenConfig(target.selection.location))
	return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "unfinished_attempt", "run "+cmd+" to reconcile the unfinished operation", established),
		fmt.Errorf("an unfinished Cloudflare credential attempt exists for this environment; run %s first", cmd)
}

func safeCloudflareDependencies(deps []string) []string {
	if len(deps) == 0 {
		return nil
	}
	out := make([]string, 0, len(deps))
	seenUnknown := false
	for _, dep := range deps {
		switch dep {
		case "ingress", "routes", "connector", "tunnel_token", "access":
			out = append(out, dep)
		default:
			if !seenUnknown {
				out = append(out, "another dependency")
				seenUnknown = true
			}
		}
	}
	return out
}

func blockedPendingApprovalDisconnect(plan cloudflarePlan, wantConfirm string, pending *api.ApprovalInfo, secrets []string) (cloudflarePlan, cloudflareOutcome, error) {
	if !validSafeApprovalID(pending.ID, secrets) {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "uncertain",
				"inspect approvals for "+wantConfirm+" before retrying kedgr cloudflare disconnect --context "+wantConfirm,
				cloudflareOutcome{Installed: true}),
			errors.New("agent approval inventory returned an invalid pending approval ID")
	}
	return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "blocked",
			fmt.Sprintf("resolve pending approval %s before disconnecting %s", pending.ID, wantConfirm),
			cloudflareOutcome{Installed: true}),
		errors.New("cannot disconnect managed Cloudflare credential while a pending approval remains")
}

func firstPendingEnvironmentApproval(approvals []api.ApprovalInfo) (*api.ApprovalInfo, error) {
	var firstPending *api.ApprovalInfo
	for i := range approvals {
		if !validApprovalStatus(approvals[i].Status) {
			return nil, errors.New("agent approval inventory returned an unrecognized approval status")
		}
		if firstPending == nil && approvals[i].Status == "pending" {
			firstPending = &approvals[i]
		}
	}
	return firstPending, nil
}

func approvalCanCarryCloudflareDetach(kind string) bool {
	return kind == "" || kind == "secret delete"
}

func findDetachApproval(approvals []api.ApprovalInfo, secretName, attemptID, knownApID string) (matched *api.ApprovalInfo, ambiguous bool) {
	var (
		knownRow   *api.ApprovalInfo
		pending    []*api.ApprovalInfo
		approved   []*api.ApprovalInfo
		terminal   []*api.ApprovalInfo
		unresolved bool
	)
	for i := range approvals {
		row := &approvals[i]
		if !validApprovalStatus(row.Status) {
			return nil, true
		}
		canCarry := approvalCanCarryCloudflareDetach(row.Kind)
		if knownApID != "" && row.ID == knownApID {
			if knownRow != nil || !canCarry {
				return nil, true
			}
			if len(row.Plan) > 0 {
				var sp api.SecretPlan
				if err := strictjson.Unmarshal(row.Plan, &sp); err != nil || !approvalPlanMatchesDetach(sp, secretName, attemptID) {
					return nil, true
				}
			}
			knownRow = row
		} else {
			if len(row.Plan) == 0 {
				if canCarry {
					unresolved = true
				}
				continue
			}
			var sp api.SecretPlan
			if err := strictjson.Unmarshal(row.Plan, &sp); err != nil {
				if canCarry {
					unresolved = true
				}
				continue
			}
			if sp.Cloudflare == nil || sp.Cloudflare.Action != "detach" {
				continue
			}
			if sp.Cloudflare.AttemptID == "" && (sp.Name == "" || sp.Name == secretName) {
				unresolved = true
				continue
			}
			if sp.Cloudflare.AttemptID != attemptID {
				continue
			}
			if !approvalPlanMatchesDetach(sp, secretName, attemptID) {
				return nil, true
			}
		}

		switch row.Status {
		case "pending":
			pending = append(pending, row)
		case "approved":
			approved = append(approved, row)
		case "rejected", "expired", "failed":
			terminal = append(terminal, row)
		default:
			return nil, true
		}
	}
	if unresolved || len(pending) > 1 || len(approved) > 1 {
		return nil, true
	}
	if len(pending) == 1 && len(approved) == 1 {
		return nil, true
	}
	if len(pending) == 1 {
		return pending[0], false
	}
	if len(approved) == 1 {
		return approved[0], false
	}
	if knownRow != nil {
		return knownRow, false
	}
	if len(terminal) > 0 {
		return terminal[len(terminal)-1], false
	}
	return nil, false
}

func approvalPlanMatchesDetach(sp api.SecretPlan, secretName, attemptID string) bool {
	if sp.Action != "secret delete" || sp.Name != secretName || sp.Cloudflare == nil {
		return false
	}
	cf := sp.Cloudflare
	if cf.Action != "detach" || cf.AttemptID != attemptID || cf.Current == nil {
		return false
	}
	return true
}

func decodeCloudflareDetachHeld(data []byte, secretName, attemptID, tokenID string, secrets []string) (api.ApprovalHeld, bool) {
	var held api.ApprovalHeld
	if err := strictjson.Unmarshal(data, &held); err != nil {
		return api.ApprovalHeld{}, false
	}
	if !validSafeApprovalID(held.ID, secrets) || held.Expires.IsZero() || len(held.Plan) == 0 {
		return api.ApprovalHeld{}, false
	}
	var sp api.SecretPlan
	if err := strictjson.Unmarshal(held.Plan, &sp); err != nil {
		return api.ApprovalHeld{}, false
	}
	if !approvalPlanMatchesDetach(sp, secretName, attemptID) || sp.Cloudflare.Current.ID != tokenID {
		return api.ApprovalHeld{}, false
	}
	return held, true
}

func validCloudflareDetachReceipt(data []byte, attemptID, tokenID string, expectedRev int64) bool {
	var res api.SecretSetResult
	if err := strictjson.Unmarshal(data, &res); err != nil {
		return false
	}
	if !res.OK || res.Cloudflare == nil {
		return false
	}
	return res.Cloudflare.Revision == expectedRev+1 &&
		res.Cloudflare.AttemptID == attemptID &&
		res.Cloudflare.TokenID == tokenID
}

func printDisconnectPreview(out io.Writer, targetRef string, st api.CloudflareCredentialStatus) {
	fmt.Fprintf(out, "Disconnect managed Cloudflare credential for %s:\n", targetRef)
	if st.Current != nil {
		fmt.Fprintf(out, "  Account:      %s\n", st.Current.AccountID)
		fmt.Fprintf(out, "  Secret:       %s\n", st.SecretName)
		fmt.Fprintf(out, "  Token:        %s (%s)\n", st.Current.Name, st.Current.ID)
	}
	if safeDeps := safeCloudflareDependencies(st.Dependencies); len(safeDeps) > 0 {
		fmt.Fprintf(out, "  Dependencies: %s\n", strings.Join(safeDeps, ", "))
	} else {
		fmt.Fprintln(out, "  Dependencies: none")
	}
	if st.KeptTunnel != nil {
		fmt.Fprintf(out, "  Kept tunnel:  %s (%s)\n", st.KeptTunnel.Name, st.KeptTunnel.ID)
		fmt.Fprintln(out, "  Note:         Disconnecting removes the managed credential used to inspect this kept tunnel.")
		fmt.Fprintln(out, "                Kedgr will preserve the kept-tunnel record. To clear it cleanly later, delete")
		fmt.Fprintln(out, "                the tunnel in Cloudflare and run kedgr destroy --tunnel with an appropriate credential.")
	}
}

func writeCloudflareDisconnectOutcomeText(out io.Writer, plan cloudflarePlan, outcome cloudflareOutcome) {
	targetRef := plan.Project + "/" + plan.Environment
	switch outcome.State {
	case "disconnected":
		fmt.Fprintf(out, "Disconnected managed Cloudflare credential for %s.\n", targetRef)
	case "retired":
		fmt.Fprintf(out, "Cleared detached Cloudflare credential retirement record for %s.\n", targetRef)
	case "manual":
		if outcome.Action == "retire" {
			fmt.Fprintf(out, "The previous managed Cloudflare token of %s was retired.\n", targetRef)
			fmt.Fprintf(out, "The manual token in %s stays in use.\n", terminalSafe(plan.SecretName))
			return
		}
		fmt.Fprintf(out, "No managed Cloudflare credential is attached to %s (environment uses a manual token).\n", targetRef)
		fmt.Fprintln(out, "The manual token and the secret that holds it were left unchanged.")
	case "held":
		fmt.Fprintf(out, "Cloudflare disconnect action %s held for approval: %s\n", outcome.Action, outcome.ApprovalID)
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Next: %s\n", outcome.Recovery)
		}
	case "noop":
		fmt.Fprintf(out, "No pending Cloudflare disconnect operation to resume for %s.\n", targetRef)
	default:
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Recovery: %s\n", outcome.Recovery)
		}
	}
}
