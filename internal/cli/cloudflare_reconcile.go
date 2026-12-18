package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/strictjson"
)

const (
	cloudflareOrphanClockSkew    = 5 * time.Minute
	cloudflareOrphanCreateWindow = 15 * time.Minute
)

// reconcileCloudflareAttempt reconciles one saved Cloudflare connection attempt
// against authoritative agent state, the agent's approval inventory, and
// Cloudflare account-token metadata without creating a new credential.
func reconcileCloudflareAttempt(ctx context.Context, target cloudflareTarget, attempt cloudflareAttempt) (cloudflareOutcome, error) {
	return reconcileCloudflareAttemptWithFlags(ctx, target, attempt, cloudflareFlags{}, io.Discard, io.Discard)
}

func isDisconnectAttempt(a cloudflareAttempt) bool {
	return a.Action == "disconnect" ||
		a.Phase == cloudflareAttemptPhaseDetaching ||
		a.Phase == cloudflareAttemptPhaseDetachHeld ||
		a.Phase == cloudflareAttemptPhaseDetached
}

func isRotationAttempt(a cloudflareAttempt) bool {
	if isDisconnectAttempt(a) || a.Action == "replace" {
		return false
	}
	return a.Action == "rotate" ||
		a.Phase == cloudflareAttemptPhaseInstalled ||
		a.Phase == cloudflareAttemptPhaseRetired ||
		a.Phase == cloudflareAttemptPhaseRetireHeld ||
		a.DeletedTokenID != "" ||
		a.RetireApprovalID != ""
}

func attemptResumeCommand(a cloudflareAttempt, wantConfirm string) string {
	if isDisconnectAttempt(a) {
		return "kedgr cloudflare disconnect --context " + wantConfirm + " --resume"
	}
	if isRotationAttempt(a) {
		return "kedgr cloudflare rotate --context " + wantConfirm + " --resume"
	}
	return "kedgr cloudflare connect --context " + wantConfirm + " --resume"
}

func attemptBaseCommand(a cloudflareAttempt) string {
	if isDisconnectAttempt(a) {
		return "kedgr cloudflare disconnect"
	}
	if isRotationAttempt(a) {
		return "kedgr cloudflare rotate"
	}
	return "kedgr cloudflare connect"
}

func reconcileCloudflareAttemptWithFlags(ctx context.Context, target cloudflareTarget, attempt cloudflareAttempt, f cloudflareFlags, out, errout io.Writer) (cloudflareOutcome, error) {
	_ = errout
	if target.agent == nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	if attempt.Project != target.agent.Project || attempt.Environment != target.agent.Env {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("attempt %s targets %s/%s, not %s/%s", attempt.ID, attempt.Project, attempt.Environment, target.agent.Project, target.agent.Env)
	}
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	resumeCmd := attemptResumeCommand(attempt, wantConfirm)
	if f.confirm != "" && f.confirm != wantConfirm {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}

	// Never treat an attempt carrying retirement state or a deletion receipt as a connect orphan.
	if attempt.DeletedTokenID != "" ||
		attempt.Phase == cloudflareAttemptPhaseInstalled ||
		attempt.Phase == cloudflareAttemptPhaseDetaching ||
		attempt.Phase == cloudflareAttemptPhaseDetachHeld ||
		attempt.Phase == cloudflareAttemptPhaseDetached ||
		attempt.Phase == cloudflareAttemptPhaseRetired ||
		attempt.Phase == cloudflareAttemptPhaseRetireHeld {
		return cloudflareFailureOutcome(cloudflareOutcome{}, attempt.Action, "retirement_pending", "run "+resumeCmd, cloudflareOutcome{RetirementPending: true}),
			fmt.Errorf("unfinished Cloudflare lifecycle attempt requires %s", resumeCmd)
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "failed", "", cloudflareOutcome{}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	secrets := []string{target.agent.Token, f.confirm}

	agentHTTP := agentclient.NewHTTPClient()
	status, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, attempt.SecretName)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", "retry "+resumeCmd+" when the agent is available", cloudflareOutcome{ApprovalID: attempt.ApprovalID}),
			errors.New(redactCloudflareText("Cloudflare credential status could not be confirmed: "+err.Error(), secrets...))
	}

	// Table rows 1, 2, 8: agent already installed this attempt.
	if attempt.TokenID != "" && statusMatchesCloudflareInstall(status, target, attempt, attempt.TokenID) {
		return reconcileInstalledAttempt(attemptDir, target, attempt, status, resumeCmd)
	}

	// Never treat a token retained as the agent's previous credential as an orphan.
	if attempt.TokenID != "" && status.Previous != nil && status.Previous.ID == attempt.TokenID {
		return cloudflareFailureOutcome(cloudflareOutcome{}, attempt.Action, "retirement_pending", "complete retirement of "+attempt.TokenID+" before cleanup", cloudflareOutcome{RetirementPending: true}),
			errors.New("candidate Cloudflare credential is retained as the agent's previous credential")
	}

	// Read the full approvals inventory (all statuses, never pending-only).
	approvals, err := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", "retry "+resumeCmd+" when the agent approval inventory is available", cloudflareOutcome{ApprovalID: attempt.ApprovalID}),
			errors.New(redactCloudflareText("agent approval inventory could not be read: "+err.Error(), secrets...))
	}

	matched, ambiguous, missingKnown := findAttemptApproval(approvals, attempt)
	if ambiguous {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("review approvals for %s and Cloudflare account %s before retrying", wantConfirm, attempt.AccountID), cloudflareOutcome{ApprovalID: attempt.ApprovalID}),
			errors.New("agent approval inventory returned conflicting approval records for this attempt")
	}
	if missingKnown {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("approval %s is not present in the agent approval inventory; inspect %s and Cloudflare account %s before retrying", attempt.ApprovalID, wantConfirm, attempt.AccountID), cloudflareOutcome{ApprovalID: attempt.ApprovalID}),
			fmt.Errorf("approval %s could not be verified in the agent approval inventory", attempt.ApprovalID)
	}

	terminalApproval := false
	if matched != nil {
		if !validSafeApprovalID(matched.ID, secrets) {
			return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("inspect approvals for %s and Cloudflare account %s before retrying", wantConfirm, attempt.AccountID), cloudflareOutcome{}),
				errors.New("agent approval inventory returned an invalid approval identifier")
		}
		if !validApprovalStatus(matched.Status) {
			return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("inspect approvals for %s and Cloudflare account %s before retrying", wantConfirm, attempt.AccountID), cloudflareOutcome{}),
				errors.New("agent approval inventory returned an unrecognized approval status")
		}
		if attempt.ApprovalID == "" {
			attempt.ApprovalID = matched.ID
			if matched.Status == "pending" {
				attempt.Phase = cloudflareAttemptPhaseHeld
			}
			cloudflareWriteAttempt(attemptDir, attempt) //nolint:errcheck // The authoritative approval record determines the outcome; the pre-POST attempt record already exists.
		}
		switch matched.Status {
		case "pending":
			return cloudflareOutcome{
				State:      "held",
				Action:     attempt.Action,
				ApprovalID: matched.ID,
				Recovery:   "approve " + matched.ID + " and run " + resumeCmd,
			}, nil

		case "approved":
			// Approval is recorded before execution; re-read credential status to confirm.
			reread, rErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, attempt.SecretName)
			if rErr != nil {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", "retry "+resumeCmd+" to confirm approval "+matched.ID, cloudflareOutcome{ApprovalID: matched.ID}),
					errors.New(redactCloudflareText("Cloudflare credential status could not be confirmed after approval: "+rErr.Error(), secrets...))
			}
			if attempt.TokenID != "" && statusMatchesCloudflareInstall(reread, target, attempt, attempt.TokenID) {
				return reconcileInstalledAttempt(attemptDir, target, attempt, reread, resumeCmd)
			}
			return cloudflareFailureOutcome(cloudflareOutcome{}, attempt.Action, "uncertain", "approval "+matched.ID+" is marked approved but installation is not confirmed in credential status; retry "+resumeCmd, cloudflareOutcome{ApprovalID: matched.ID}),
				errors.New("approval is marked approved, but credential installation is not confirmed by agent status")

		case "failed":
			// Execution may have committed before a failed readback: re-read current record.
			reread, rErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, attempt.SecretName)
			if rErr != nil {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", "retry "+resumeCmd+" when the agent is available", cloudflareOutcome{ApprovalID: matched.ID}),
					errors.New(redactCloudflareText("Cloudflare credential status could not be confirmed after failed approval: "+rErr.Error(), secrets...))
			}
			if attempt.TokenID != "" && statusMatchesCloudflareInstall(reread, target, attempt, attempt.TokenID) {
				return reconcileInstalledAttempt(attemptDir, target, attempt, reread, resumeCmd)
			}
			if attempt.TokenID != "" && reread.Previous != nil && reread.Previous.ID == attempt.TokenID {
				return cloudflareFailureOutcome(cloudflareOutcome{}, attempt.Action, "retirement_pending", "complete retirement of "+attempt.TokenID+" before cleanup", cloudflareOutcome{RetirementPending: true}),
					errors.New("candidate Cloudflare credential is retained as the agent's previous credential")
			}
			status = reread
			terminalApproval = true

		case "rejected", "expired":
			// Confirm current agent state did not install or retain the candidate before proposing cleanup.
			reread, rErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, attempt.SecretName)
			if rErr != nil {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", "retry "+resumeCmd+" when the agent is available", cloudflareOutcome{ApprovalID: matched.ID}),
					errors.New(redactCloudflareText("Cloudflare credential status could not be confirmed after terminal approval decision: "+rErr.Error(), secrets...))
			}
			if attempt.TokenID != "" && statusMatchesCloudflareInstall(reread, target, attempt, attempt.TokenID) {
				return reconcileInstalledAttempt(attemptDir, target, attempt, reread, resumeCmd)
			}
			if attempt.TokenID != "" && reread.Previous != nil && reread.Previous.ID == attempt.TokenID {
				return cloudflareFailureOutcome(cloudflareOutcome{}, attempt.Action, "retirement_pending", "complete retirement of "+attempt.TokenID+" before cleanup", cloudflareOutcome{RetirementPending: true}),
					errors.New("candidate Cloudflare credential is retained as the agent's previous credential")
			}
			status = reread
			terminalApproval = true

		default:
			return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("inspect approvals for %s and Cloudflare account %s before retrying", wantConfirm, attempt.AccountID), cloudflareOutcome{}),
				errors.New("agent approval inventory returned an unrecognized approval status")
		}
	}

	// Because the installing phase is durably written before the install POST, a durable
	// pre-install phase (creating, create_uncertain, created) proves the candidate value
	// never reached the agent. Once installation may have been sent (installing, held, or
	// any unrecognized phase), require a terminal approval decision or a superseding agent
	// revision before proposing orphan cleanup.
	preInstallPhase := attempt.Phase == cloudflareAttemptPhaseInit ||
		attempt.Phase == cloudflareAttemptPhaseUncertain ||
		attempt.Phase == cloudflareAttemptPhaseCreated ||
		attempt.Phase == cloudflareAttemptPhaseInstallRefused
	if !preInstallPhase && !terminalApproval && status.Revision <= attempt.ExpectedRevision {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("installation outcome for %s is still uncertain at revision %d; inspect %s and Cloudflare account %s before retrying %s", wantConfirm, status.Revision, wantConfirm, attempt.AccountID, resumeCmd), cloudflareOutcome{ApprovalID: attempt.ApprovalID}),
			errors.New("installation outcome is uncertain: agent revision is unchanged and no terminal approval decision was found")
	}

	// Candidate is not installed, not retained as previous, and has no pending/unconfirmed approval.
	// Never revoke a winning credential installed by another operator.
	if attempt.TokenID != "" && ((status.Current != nil && status.Current.ID == attempt.TokenID) || (status.Previous != nil && status.Previous.ID == attempt.TokenID)) {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "refused", fmt.Sprintf("credential %s is active or retained on %s; do not delete it", attempt.TokenID, wantConfirm), cloudflareOutcome{}),
			fmt.Errorf("refusing to delete Cloudflare credential %s because it is active or retained on the agent", attempt.TokenID)
	}

	return reconcileCloudflareOrphan(ctx, rt, target, attemptDir, attempt, status, f, out, secrets)
}

func fetchAuthoritativeCloudflareStatus(ctx context.Context, agentHTTP *http.Client, target cloudflareTarget, secretName string) (api.CloudflareCredentialStatus, error) {
	status, err := agentclient.CloudflareCredential(ctx, agentHTTP, target.agent, secretName)
	if err != nil {
		return api.CloudflareCredentialStatus{}, sanitizeAgentError(target.agent, err)
	}
	if status.Project != target.agent.Project || status.Environment != target.agent.Env {
		return api.CloudflareCredentialStatus{}, agentclient.ErrInvalidResponse
	}
	return status, nil
}

func reconcileInstalledAttempt(attemptDir string, target cloudflareTarget, attempt cloudflareAttempt, status api.CloudflareCredentialStatus, resumeCmd string) (cloudflareOutcome, error) {
	if statusConfirmsCloudflareAttempt(status, target, attempt) {
		if status.Previous != nil {
			// Preserve the attempt until retirement acknowledgement is confirmed.
			wantConfirm := target.agent.Project + "/" + target.agent.Env
			rec := "run kedgr cloudflare rotate --context " + wantConfirm + " --resume to retire previous Cloudflare credential " + status.Previous.ID
			return cloudflareOutcome{
					State:             "retirement_pending",
					Action:            attempt.Action,
					Installed:         true,
					Confirmed:         true,
					RetirementPending: true,
					Recovery:          rec,
				},
				fmt.Errorf("previous Cloudflare credential %s is still pending retirement", status.Previous.ID)
		}
		removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The verified agent credential status determines the connected outcome.
		return cloudflareOutcome{
			State:     "connected",
			Action:    attempt.Action,
			Installed: true,
			Confirmed: true,
		}, nil
	}
	return cloudflareFailureOutcome(cloudflareOutcome{}, attempt.Action, "verification_failed", "verify the installed credential and retry "+resumeCmd, cloudflareOutcome{
			Installed:         true,
			RetirementPending: status.Previous != nil,
		}),
		errors.New("installed Cloudflare credential failed or could not complete agent verification; previous credential preserved")
}

func statusConfirmsCloudflareAttempt(st api.CloudflareCredentialStatus, target cloudflareTarget, attempt cloudflareAttempt) bool {
	if attempt.TokenID == "" || !statusMatchesCloudflareInstall(st, target, attempt, attempt.TokenID) {
		return false
	}
	zones, err := attempt.Policy.Zones()
	if err != nil {
		return false
	}
	return validateInstallChecksOK(attempt.TokenID, attempt.AccountID, zones, attempt.Policy.HasAccessPermissions(), st.Checks)
}

func validSafeApprovalID(id string, secrets []string) bool {
	if !validCloudflareApprovalID(id) {
		return false
	}
	for _, s := range secrets {
		if s != "" && (id == s || strings.Contains(id, s)) {
			return false
		}
	}
	return true
}

func validApprovalStatus(status string) bool {
	return slices.Contains([]string{"pending", "approved", "failed", "rejected", "expired"}, status)
}

func fetchCloudflareApprovals(ctx context.Context, agentHTTP *http.Client, target *agentclient.Target) ([]api.ApprovalInfo, error) {
	endpoint := agentURL(target.Base, target.Prefix, "approvals")
	res, err := askAgent(ctx, agentHTTP, endpoint, target.Token, http.MethodGet, nil)
	if err != nil {
		return nil, err
	}
	if res.Status != http.StatusOK {
		return nil, errors.New(agentclient.Message(res.Status, res.Data))
	}
	var rows []api.ApprovalInfo
	if err := strictjson.Unmarshal(res.Data, &rows); err != nil || rows == nil {
		return nil, agentclient.ErrInvalidResponse
	}
	return rows, nil
}

func approvalPlanMatchesAttemptInstall(sp api.SecretPlan, attempt cloudflareAttempt) bool {
	if sp.Cloudflare == nil {
		return false
	}
	cf := sp.Cloudflare
	if cf.Action != "install" || cf.AttemptID != attempt.ID {
		return false
	}
	if cf.Candidate == nil || cf.Candidate.ID == "" {
		return false
	}
	if attempt.TokenID != "" && cf.Candidate.ID != attempt.TokenID {
		return false
	}
	if sp.Name != "" && attempt.SecretName != "" && sp.Name != attempt.SecretName {
		return false
	}
	return true
}

func approvalCanCarryCloudflareInstall(kind string) bool {
	return kind == "" || kind == "secret set"
}

func findAttemptApproval(approvals []api.ApprovalInfo, attempt cloudflareAttempt) (matched *api.ApprovalInfo, ambiguous bool, missingKnown bool) {
	var (
		knownRow   *api.ApprovalInfo
		matches    []*api.ApprovalInfo
		unresolved bool
	)
	for i := range approvals {
		row := &approvals[i]
		canCarryInstall := approvalCanCarryCloudflareInstall(row.Kind)
		if attempt.ApprovalID != "" && row.ID == attempt.ApprovalID {
			if knownRow != nil {
				return nil, true, false
			}
			if !canCarryInstall {
				return nil, true, false
			}
			if len(row.Plan) > 0 {
				var sp api.SecretPlan
				if err := strictjson.Unmarshal(row.Plan, &sp); err != nil || !approvalPlanMatchesAttemptInstall(sp, attempt) {
					return nil, true, false
				}
			}
			knownRow = row
			continue
		}
		if len(row.Plan) == 0 {
			if canCarryInstall {
				unresolved = true
			}
			continue
		}
		var sp api.SecretPlan
		if err := strictjson.Unmarshal(row.Plan, &sp); err != nil {
			if canCarryInstall {
				unresolved = true
			}
			continue
		}
		if sp.Cloudflare == nil {
			continue
		}
		if sp.Cloudflare.AttemptID == attempt.ID {
			if attempt.ApprovalID != "" || !approvalPlanMatchesAttemptInstall(sp, attempt) {
				return nil, true, false
			}
			matches = append(matches, row)
			continue
		}
		if attempt.TokenID != "" && sp.Cloudflare.Candidate != nil && sp.Cloudflare.Candidate.ID == attempt.TokenID {
			return nil, true, false
		}
		if sp.Cloudflare.Action == "install" && sp.Cloudflare.AttemptID == "" && (sp.Name == "" || sp.Name == attempt.SecretName) {
			unresolved = true
		}
	}
	if unresolved {
		return nil, true, false
	}
	if attempt.ApprovalID != "" {
		if knownRow == nil {
			return nil, false, true
		}
		return knownRow, false, false
	}
	if len(matches) > 1 {
		return nil, true, false
	}
	if len(matches) == 0 {
		return nil, false, false
	}
	return matches[0], false, false
}

func reconcileCloudflareOrphan(
	ctx context.Context,
	rt cloudflareRuntime,
	target cloudflareTarget,
	attemptDir string,
	attempt cloudflareAttempt,
	status api.CloudflareCredentialStatus,
	f cloudflareFlags,
	out io.Writer,
	secrets []string,
) (cloudflareOutcome, error) {
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("sign in with kedgr cloudflare login and inspect account %s", attempt.AccountID), cloudflareOutcome{}), err
	}
	grant, err := mgr.Access(ctx)
	if err != nil {
		msg := cloudflareIncompleteSessionMessage(err)
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", msg, cloudflareOutcome{}), errors.New(msg)
	}
	secrets = append(secrets, grant.AccessToken)
	if !slices.Contains(grant.Scopes, "account-api-tokens.write") {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("sign in with account-api-tokens.write and inspect Cloudflare account %s", attempt.AccountID), cloudflareOutcome{}),
			errors.New("Cloudflare session is missing account-api-tokens.write to inspect account tokens") //nolint:staticcheck // Cloudflare is a proper name.
	}

	opClient := cloudflareAPIClient(rt, grant.AccessToken)
	candidate, reason, lookupStatus := identifyProvenCloudflareOrphan(ctx, opClient, attempt, secrets)
	resumeCmd := attemptResumeCommand(attempt, wantConfirm)
	baseCmd := attemptBaseCommand(attempt)
	switch lookupStatus {
	case orphanUncertain:
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("inspect Cloudflare account %s for token %q before retrying", attempt.AccountID, attempt.Name), cloudflareOutcome{}),
			errors.New(reason)
	case orphanNoneVisible:
		if !f.resume {
			return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "uncertain", fmt.Sprintf("inspect Cloudflare account %s for token %q, then run %s --confirm %s to close this attempt if no token exists", attempt.AccountID, attempt.Name, resumeCmd, wantConfirm), cloudflareOutcome{}),
				errors.New(reason)
		}
		if f.confirm == "" {
			if f.asJSON {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "close", "unconfirmed", fmt.Sprintf("Cloudflare may still hold a token it cannot list; after checking account %s, re-run %s --confirm %s to close this attempt", attempt.AccountID, resumeCmd, wantConfirm), cloudflareOutcome{}),
					fmt.Errorf("closing attempt %s requires explicit confirmation via --confirm %s", attempt.ID, wantConfirm)
			}
			fmt.Fprintf(out, "No token named %q is visible in Cloudflare account %s.\n", attempt.Name, attempt.AccountID)
			fmt.Fprintln(out, "Cloudflare may still hold a token it cannot list. Inspect the account before closing this attempt.")
			prompt := fmt.Sprintf("Close unfinished Cloudflare attempt %s for %s without deleting a token? [y/N] ", attempt.ID, wantConfirm)
			yes, cErr := cloudflareConfirmFunc(ctx, out, prompt, wantConfirm)
			if cErr != nil {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "close", "unconfirmed", "", cloudflareOutcome{}), cErr
			}
			if !yes {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "close", "unconfirmed", "", cloudflareOutcome{}),
					errors.New("Cloudflare attempt closure cancelled") //nolint:staticcheck // Cloudflare is a proper name.
			}
		}
		removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Operator explicitly confirmed closing the attempt after complete empty inventory.
		return cloudflareOutcome{
			State:    "closed",
			Action:   "close",
			Recovery: fmt.Sprintf("Cloudflare may still hold a token it cannot list; check account %s before running %s to create and install a fresh credential", attempt.AccountID, baseCmd),
		}, nil
	}

	// Re-verify candidate is neither installed nor retained as previous on the agent.
	if (status.Current != nil && status.Current.ID == candidate.ID) || (status.Previous != nil && status.Previous.ID == candidate.ID) {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "reconcile", "refused", fmt.Sprintf("credential %s is active or retained on %s; do not delete it", candidate.ID, wantConfirm), cloudflareOutcome{}),
			fmt.Errorf("refusing to delete Cloudflare credential %s because it is active or retained on the agent", candidate.ID)
	}

	if !f.resume {
		if !f.asJSON {
			fmt.Fprintf(out, "Unused Cloudflare candidate token found:\n  Token ID: %s\n  Name:     %s\n  Account:  %s\n", candidate.ID, candidate.Name, attempt.AccountID)
			fmt.Fprintln(out, "Its single-use secret value cannot be recovered. Re-run with --resume to confirm deleting this unused candidate.")
		}
		return cloudflareFailureOutcome(cloudflareOutcome{}, "cleanup", "unconfirmed", fmt.Sprintf("run %s --context %s --resume --confirm %s to delete unused Cloudflare token %s in account %s", baseCmd, wantConfirm, wantConfirm, candidate.ID, attempt.AccountID), cloudflareOutcome{}),
			fmt.Errorf("unused Cloudflare token %s requires explicit recovery confirmation via %s", candidate.ID, resumeCmd)
	}

	if f.confirm == "" {
		if f.asJSON {
			return cloudflareFailureOutcome(cloudflareOutcome{}, "cleanup", "unconfirmed", fmt.Sprintf("pass --confirm %s to delete unused Cloudflare token %s in account %s", wantConfirm, candidate.ID, attempt.AccountID), cloudflareOutcome{}),
				fmt.Errorf("noninteractive orphan cleanup requires --confirm %s", wantConfirm)
		}
		fmt.Fprintf(out, "Unused Cloudflare candidate token found:\n  Token ID: %s\n  Name:     %s\n  Account:  %s\n", candidate.ID, candidate.Name, attempt.AccountID)
		fmt.Fprintf(out, "Its single-use secret value cannot be recovered. Deleting this unused candidate allows a later %s to create a fresh credential.\n", baseCmd)
		prompt := fmt.Sprintf("Delete unused Cloudflare token %s (%s) in account %s? [y/N] ", candidate.ID, candidate.Name, attempt.AccountID)
		yes, cErr := cloudflareConfirmFunc(ctx, out, prompt, wantConfirm)
		if cErr != nil {
			return cloudflareFailureOutcome(cloudflareOutcome{}, "cleanup", "unconfirmed", "", cloudflareOutcome{}), cErr
		}
		if !yes {
			return cloudflareFailureOutcome(cloudflareOutcome{}, "cleanup", "unconfirmed", "", cloudflareOutcome{}),
				errors.New("Cloudflare orphan cleanup cancelled") //nolint:staticcheck // Cloudflare is a proper name.
		}
	}

	if attempt.TokenID == "" {
		attempt.TokenID = candidate.ID
		cloudflareWriteAttempt(attemptDir, attempt) //nolint:errcheck // The provider deletion result determines the outcome; the pre-POST attempt record already exists.
	}
	if err := opClient.DeleteAccountToken(ctx, attempt.AccountID, candidate.ID); err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "cleanup", "uncertain", fmt.Sprintf("inspect Cloudflare account %s for token %s and retry %s", attempt.AccountID, candidate.ID, resumeCmd), cloudflareOutcome{}),
			errors.New(redactCloudflareText("delete unused Cloudflare token "+candidate.ID+": "+err.Error(), secrets...))
	}

	removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The verified Cloudflare token deletion determines the cleaned outcome.
	return cloudflareOutcome{
		State:    "cleaned",
		Action:   "cleanup",
		Recovery: "run " + baseCmd + " to create and install a fresh credential",
	}, nil
}

type orphanLookupStatus int

const (
	orphanUncertain orphanLookupStatus = iota
	orphanNoneVisible
	orphanFound
)

func identifyProvenCloudflareOrphan(ctx context.Context, opClient *cloudflare.Client, attempt cloudflareAttempt, secrets []string) (cloudflare.AccountToken, string, orphanLookupStatus) {
	// Always read the complete paginated inventory (including expired) so a partial ID
	// from uncertain creation or a duplicate same-name token is never missed.
	allTokens, err := opClient.AccountTokens(ctx, attempt.AccountID)
	if err != nil {
		return cloudflare.AccountToken{}, redactCloudflareText(fmt.Sprintf("unable to list tokens in Cloudflare account %s: %v", attempt.AccountID, err), secrets...), orphanUncertain
	}
	var sameName []cloudflare.AccountToken
	for _, tok := range allTokens {
		if tok.Name == attempt.Name || (attempt.TokenID != "" && tok.ID == attempt.TokenID) {
			sameName = append(sameName, tok)
		}
	}
	if len(sameName) == 0 {
		return cloudflare.AccountToken{}, fmt.Sprintf("no token named %q is visible in Cloudflare account %s; Cloudflare may still hold a token it cannot list, so inspect account %s before retrying", attempt.Name, attempt.AccountID, attempt.AccountID), orphanNoneVisible
	}

	fetched := make([]cloudflare.AccountToken, 0, len(sameName))
	for _, cand := range sameName {
		tok, fErr := opClient.AccountToken(ctx, attempt.AccountID, cand.ID)
		if fErr != nil {
			return cloudflare.AccountToken{}, redactCloudflareText(fmt.Sprintf("unable to verify candidate token %s in Cloudflare account %s: %v", cand.ID, attempt.AccountID, fErr), secrets...), orphanUncertain
		}
		fetched = append(fetched, tok)
	}
	if len(fetched) > 1 {
		return cloudflare.AccountToken{}, fmt.Sprintf("multiple tokens named %q exist in Cloudflare account %s; automatic cleanup stopped for manual review", attempt.Name, attempt.AccountID), orphanUncertain
	}
	cand := fetched[0]
	if attempt.TokenID != "" && cand.ID != attempt.TokenID {
		return cloudflare.AccountToken{}, fmt.Sprintf("token %s in Cloudflare account %s conflicts with recorded attempt token ID %s", cand.ID, attempt.AccountID, attempt.TokenID), orphanUncertain
	}
	if ok, reason := cloudflareListingMatchesDetail(sameName[0], cand); !ok {
		return cloudflare.AccountToken{}, fmt.Sprintf("refusing automatic cleanup of token %s in Cloudflare account %s: %s", cand.ID, attempt.AccountID, reason), orphanUncertain
	}
	if ok, reason := verifyCloudflareOrphanEvidence(attempt, cand); !ok {
		return cloudflare.AccountToken{}, fmt.Sprintf("refusing automatic cleanup of token %s in Cloudflare account %s: %s", cand.ID, attempt.AccountID, reason), orphanUncertain
	}
	return cand, "", orphanFound
}

func cloudflareListingMatchesDetail(listed, detail cloudflare.AccountToken) (bool, string) {
	if listed.ID != detail.ID || listed.Name != detail.Name {
		return false, "token listing identity conflicts with token details"
	}
	if listed.Status != "" && listed.Status != detail.Status {
		return false, "token listing status conflicts with token details"
	}
	if listed.ProvisionerID != "" && listed.ProvisionerID != detail.ProvisionerID {
		return false, "token listing provenance conflicts with token details"
	}
	if !listed.IssuedAt.IsZero() && !listed.IssuedAt.Equal(detail.IssuedAt) {
		return false, "token listing issue time conflicts with token details"
	}
	if !sameOptionalCloudflareTime(listed.ExpiresAt, detail.ExpiresAt) {
		return false, "token listing expiry conflicts with token details"
	}
	if len(listed.Policy.Policies) == 0 || !listed.Policy.Equal(detail.Policy) {
		return false, "token listing policy is missing, unsupported, or conflicts with token details"
	}
	return true, ""
}

func verifyCloudflareOrphanEvidence(attempt cloudflareAttempt, tok cloudflare.AccountToken) (bool, string) {
	if attempt.Name == "" || tok.Name != attempt.Name {
		return false, "token name does not match attempt"
	}
	if attempt.AccountID == "" || tok.Policy.AccountID != attempt.AccountID {
		return false, "token account does not match attempt"
	}
	if attempt.ClientID == "" || tok.ProvisionerID == "" || tok.ProvisionerID != attempt.ClientID {
		return false, "token provenance does not match Kedgr's OAuth client"
	}
	if attempt.StartedAt.IsZero() || tok.IssuedAt.IsZero() {
		return false, "token issue time is missing"
	}
	earliest := attempt.StartedAt.Add(-cloudflareOrphanClockSkew)
	latest := attempt.StartedAt.Add(cloudflareOrphanCreateWindow)
	if tok.IssuedAt.Before(earliest) || tok.IssuedAt.After(latest) {
		return false, "token issue time falls outside the attempt window"
	}
	if !tok.Policy.Equal(attempt.Policy) {
		return false, "token policy does not match attempt"
	}
	if !sameOptionalCloudflareTime(tok.ExpiresAt, attempt.ExpiresAt) {
		return false, "token expiry does not match attempt"
	}
	return true, ""
}

func sameOptionalCloudflareTime(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.UTC().Equal(b.UTC())
}

func runCloudflareResume(ctx context.Context, target cloudflareTarget, f cloudflareFlags, out, errout io.Writer) (cloudflarePlan, cloudflareOutcome, error) {
	plan := cloudflarePlan{
		Project:     target.agent.Project,
		Environment: target.agent.Env,
		Agent:       target.agent.Base.String(),
		SecretName:  target.status.SecretName,
		Revision:    target.status.Revision,
	}
	if target.status.Current != nil {
		plan.Account = cloudflare.Account{ID: target.status.Current.AccountID}
	} else if target.status.Previous != nil {
		plan.Account = cloudflare.Account{ID: target.status.Previous.AccountID}
	}

	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if f.confirm != "" && f.confirm != wantConfirm {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "resume", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "resume", "failed", "", cloudflareOutcome{}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	attempts, err := readCloudflareAttempts(attemptDir, targetKey)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "resume", "failed", "", cloudflareOutcome{}), err
	}

	if len(attempts) == 0 {
		if target.status.Previous != nil {
			installed := target.status.Current != nil
			confirmed := installed && len(target.status.Checks) > 0 && allCloudflareChecksOK(target.status.Checks)
			resumeCmd := "kedgr cloudflare rotate --context " + wantConfirm + " --resume"
			if target.status.Mode == "pending" {
				resumeCmd = "kedgr cloudflare disconnect --context " + wantConfirm + " --resume"
			}
			return plan, cloudflareOutcome{
					State:             "retirement_pending",
					Action:            "resume",
					Installed:         installed,
					Confirmed:         confirmed,
					RetirementPending: true,
					Recovery:          "run " + resumeCmd,
				},
				fmt.Errorf("previous Cloudflare credential %s is still pending retirement; run %s", target.status.Previous.ID, resumeCmd)
		}
		installed := target.status.Mode == "managed" && target.status.Current != nil
		confirmed := installed && len(target.status.Checks) > 0 && allCloudflareChecksOK(target.status.Checks)
		return plan, cloudflareOutcome{
			State:     "noop",
			Action:    "resume",
			Installed: installed,
			Confirmed: confirmed,
		}, nil
	}

	plan.SecretName = attempts[0].SecretName
	if attempts[0].AccountID != "" {
		plan.Account = cloudflare.Account{ID: attempts[0].AccountID}
	}

	// connect --resume never modifies or deletes rotation or disconnect attempts;
	// direct the operator to the matching lifecycle command and leave all local evidence intact.
	for _, attempt := range attempts {
		if isDisconnectAttempt(attempt) {
			cmd := "kedgr cloudflare disconnect --context " + wantConfirm + " --resume"
			plan.Action = "disconnect"
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "unfinished_attempt", "run "+cmd, cloudflareOutcome{RetirementPending: target.status.Previous != nil}),
				fmt.Errorf("an unfinished Cloudflare disconnect attempt exists; run %s", cmd)
		}
		if isRotationAttempt(attempt) {
			cmd := "kedgr cloudflare rotate --context " + wantConfirm + " --resume"
			plan.Action = "rotate"
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "unfinished_attempt", "run "+cmd, cloudflareOutcome{Installed: target.status.Current != nil, RetirementPending: target.status.Previous != nil}),
				fmt.Errorf("an unfinished Cloudflare rotation attempt exists; run %s", cmd)
		}
	}

	var (
		lastOutcome      cloudflareOutcome
		confirmedOutcome *cloudflareOutcome
	)
	agentHTTP := agentclient.NewHTTPClient()
	for _, attempt := range attempts {
		if attempt.Action == "replace" {
			freshStatus, stErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, attempt.SecretName)
			if stErr != nil {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "uncertain",
						"retry kedgr cloudflare connect --context "+wantConfirm+" --resume when the agent is available",
						cloudflareOutcome{ApprovalID: attempt.ApprovalID}),
					errors.New("Cloudflare credential status could not be confirmed") //nolint:staticcheck // Cloudflare is a proper name.
			}
			replaceTarget := target
			replaceTarget.status = freshStatus
			switch attempt.Phase {
			case cloudflareAttemptPhaseInstalled, cloudflareAttemptPhaseRetired, cloudflareAttemptPhaseRetireHeld:
				if freshStatus.Previous == nil {
					removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Authoritative status confirms retirement cleared.
					confirmedOutcome = &cloudflareOutcome{
						State:     "connected",
						Action:    "replace",
						Installed: freshStatus.Current != nil,
						Confirmed: freshStatus.Current != nil && allCloudflareChecksOK(freshStatus.Checks),
					}
					continue
				}
				if bindErr := checkAttemptRetirementBinding(freshStatus, &attempt); bindErr != nil {
					plan.Action = "replace"
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "uncertain",
							"inspect status and Cloudflare account before retrying kedgr cloudflare connect --context "+wantConfirm+" --resume",
							cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
						bindErr
				}
				retPlan, retOutcome, retErr := retireCloudflareTokenForCmd(ctx, replaceTarget, freshStatus, &attempt, f, out, "connect")
				return retPlan, retOutcome, retErr
			default:
				if attempt.TokenID != "" && statusMatchesCloudflareInstall(freshStatus, replaceTarget, attempt, attempt.TokenID) {
					if !statusConfirmsCloudflareAttempt(freshStatus, replaceTarget, attempt) {
						plan.Action = "replace"
						return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "verification_failed",
								"verify the replacement credential before retiring previous credential",
								cloudflareOutcome{Installed: true, RetirementPending: freshStatus.Previous != nil}),
							errors.New("installed Cloudflare replacement failed agent verification; previous credential preserved")
					}
					if freshStatus.Previous != nil {
						if bindErr := checkAttemptRetirementBinding(freshStatus, &attempt); bindErr != nil {
							plan.Action = "replace"
							return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "uncertain",
									"inspect status and Cloudflare account before retrying kedgr cloudflare connect --context "+wantConfirm+" --resume",
									cloudflareOutcome{Installed: true, RetirementPending: true}),
								bindErr
						}
						attempt.Phase = cloudflareAttemptPhaseInstalled
						if attempt.PreviousTokenID == "" {
							attempt.PreviousTokenID = freshStatus.Previous.ID
						}
						if wErr := cloudflareWriteAttempt(attemptDir, attempt); wErr != nil {
							plan.Action = "replace"
							return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "retirement_pending",
									"run kedgr cloudflare connect --context "+wantConfirm+" --resume",
									cloudflareOutcome{Installed: true, RetirementPending: true}),
								errors.New("record installed Cloudflare credential before retirement")
						}
						retPlan, retOutcome, retErr := retireCloudflareTokenForCmd(ctx, replaceTarget, freshStatus, &attempt, f, out, "connect")
						return retPlan, retOutcome, retErr
					}
					removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Authoritative status confirms no pending retirement.
					confirmedOutcome = &cloudflareOutcome{
						State:     "connected",
						Action:    "replace",
						Installed: true,
						Confirmed: true,
					}
					continue
				}
			}
		}
		outcome, recErr := reconcileCloudflareAttemptWithFlags(ctx, target, attempt, f, out, errout)
		lastOutcome = outcome
		if recErr != nil || outcome.State == "held" || outcome.State == "retirement_pending" {
			plan.Action = outcome.Action
			return plan, outcome, recErr
		}
		if outcome.State == "connected" && outcome.Confirmed {
			cp := outcome
			confirmedOutcome = &cp
		}
	}
	if confirmedOutcome != nil {
		plan.Action = confirmedOutcome.Action
		return plan, *confirmedOutcome, nil
	}
	plan.Action = lastOutcome.Action
	return plan, lastOutcome, nil
}

func allCloudflareChecksOK(checks []cloudflare.CapabilityCheck) bool {
	if len(checks) == 0 {
		return false
	}
	for _, ch := range checks {
		if ch.State != "ok" {
			return false
		}
	}
	return true
}

func formatCloudflareResumeOutcome(out io.Writer, plan cloudflarePlan, outcome cloudflareOutcome) {
	switch outcome.State {
	case "noop":
		if strings.EqualFold(outcome.Action, "resume") {
			fmt.Fprintf(out, "No unfinished Cloudflare connection attempts for %s/%s.\n", plan.Project, plan.Environment)
			return
		}
	case "cleaned":
		fmt.Fprintln(out, "Deleted unused Cloudflare candidate token. Run kedgr cloudflare connect to create and install a fresh credential.")
		return
	case "closed":
		fmt.Fprintln(out, "Closed unfinished Cloudflare attempt without deleting any provider token.")
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Recovery: %s\n", terminalSafe(outcome.Recovery))
		}
		return
	case "retirement_pending":
		writeCloudflareRetirementPendingText(out, outcome)
		return
	}
	writeCloudflareConnectOutcomeText(out, plan, outcome)
}

func writeCloudflareRetirementPendingText(out io.Writer, outcome cloudflareOutcome) {
	switch {
	case outcome.Installed && outcome.Confirmed:
		fmt.Fprintln(out, "The agent stored and verified the replacement credential, but retirement of the previous credential is still pending.")
	case outcome.Installed:
		fmt.Fprintln(out, "The replacement credential is installed, but verification and retirement of the previous credential are still pending.")
	default:
		fmt.Fprintln(out, "A detached Cloudflare credential is still pending retirement.")
	}
	if outcome.Recovery != "" {
		fmt.Fprintf(out, "Recovery: %s\n", terminalSafe(outcome.Recovery))
	}
}
