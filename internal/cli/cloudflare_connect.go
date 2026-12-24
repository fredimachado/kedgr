package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/redact"
	"kedgr/internal/strictjson"
)

var (
	cloudflareWriteAttempt = writeCloudflareAttempt
	cloudflareConfirmFunc  = confirmCloudflarePrompt
)

type cloudflareConnectOutcomeJSON struct {
	TargetProject          string                      `json:"target_project"`
	TargetEnvironment      string                      `json:"target_environment"`
	AgentURL               string                      `json:"agent_url"`
	CloudflareAccount      *cloudflareDiscoveryAccount `json:"cloudflare_account,omitempty"`
	TargetSecret           string                      `json:"target_secret,omitempty"`
	OutcomeState           string                      `json:"outcome_state"`
	OutcomeAction          string                      `json:"outcome_action"`
	RecoveryGuidance       string                      `json:"recovery_guidance,omitempty"`
	CredentialInstalled    bool                        `json:"credential_installed"`
	CredentialConfirmed    bool                        `json:"credential_confirmed"`
	RetirementPending      bool                        `json:"retirement_pending"`
	HeldApprovalID         string                      `json:"held_approval_id,omitempty"`
	ExternalTokenLeftAlone bool                        `json:"external_token_left_alone,omitempty"`
}

func confirmCloudflarePrompt(ctx context.Context, out io.Writer, prompt, wantConfirm string) (bool, error) {
	in, ok := cloudflareStdin.(*os.File)
	if !ok {
		in = nil
	}
	return confirmPrompt(ctx, in, out, prompt, "Cloudflare connection confirmation requires a terminal or --confirm "+wantConfirm)
}

// cloudflareFailureOutcome constructs a fresh failure outcome containing only
// facts established for this failure, never inheriting sticky success or
// pending flags from an earlier outcome.
func cloudflareFailureOutcome(prev cloudflareOutcome, action, state, recovery string, established cloudflareOutcome) cloudflareOutcome {
	_ = prev
	return cloudflareOutcome{
		State:             state,
		Action:            action,
		Recovery:          recovery,
		Installed:         established.Installed,
		Confirmed:         false,
		RetirementPending: established.RetirementPending,
		ApprovalID:        established.ApprovalID,
	}
}

func incompleteCloudflareOutcome(target cloudflareTarget, plan cloudflarePlan) cloudflareOutcome {
	return cloudflareFailureOutcome(cloudflareOutcome{}, "incomplete", "incomplete", plan.incompleteRecovery, cloudflareOutcome{Installed: target.status.Current != nil})
}

func authorizeAndResolveCloudflarePlan(ctx context.Context, target cloudflareTarget, plan cloudflarePlan, f cloudflareFlags, out, errout io.Writer) (cloudflarePlan, cloudflareOutcome, error) {
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if f.confirm != "" && f.confirm != wantConfirm {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}
	if !cloudflareCanIncrementalAuthorize(f, out) {
		recovery, scopeErr := cloudflareMissingScopeGuidance("connect", wantConfirm, plan.missingScopes)
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", recovery, cloudflareOutcome{}), scopeErr
	}
	writeCloudflareConnectText(out, plan, styleFor(out, true))
	yes, err := cloudflareConfirmFunc(ctx, out, styleCloudflarePrompt(styleFor(out, true), "Authorize additional Cloudflare permissions? [y/N] "), wantConfirm)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "unconfirmed", "", cloudflareOutcome{}), err
	}
	if !yes {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "unconfirmed", "", cloudflareOutcome{}),
			errors.New("Cloudflare connection cancelled") //nolint:staticcheck // Cloudflare is a proper name.
	}
	mgr, err := f.sessionManager()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
	}
	if err := authorizeAdditionalCloudflareScopes(ctx, mgr, plan.sessionScopes, plan.missingScopes, f, out, errout); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "run kedgr cloudflare connect again to authorize the required permissions", cloudflareOutcome{}), err
	}
	replanFlags := f
	replanFlags.session = mgr
	replanFlags.dryRun = false
	resolved, err := planCloudflareConnection(ctx, target, replanFlags)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
	}
	if plan.Account.ID != "" && resolved.Account.ID != plan.Account.ID {
		return resolved, cloudflareFailureOutcome(cloudflareOutcome{}, resolved.Action, "refused", "", cloudflareOutcome{}),
			errors.New("Cloudflare account changed during authorization. Review and run kedgr cloudflare connect again.") //nolint:staticcheck // Cloudflare is a proper name, and the message is two sentences.
	}
	if resolved.incomplete {
		if len(resolved.missingScopes) > 0 {
			return resolved, cloudflareFailureOutcome(cloudflareOutcome{}, resolved.Action, "refused", "authorize the missing Cloudflare scopes ("+strings.Join(resolved.missingScopes, ", ")+") and retry", cloudflareOutcome{}),
				fmt.Errorf("Cloudflare session is still missing required permissions (%s)", strings.Join(resolved.missingScopes, ", ")) //nolint:staticcheck // Cloudflare is a proper name.
		}
		return resolved, incompleteCloudflareOutcome(target, resolved), errors.New(resolved.incompleteReason)
	}
	resolved.authorizedAdditional = true
	return resolved, cloudflareOutcome{}, nil
}

func connectCloudflare(ctx context.Context, target cloudflareTarget, plan cloudflarePlan, f cloudflareFlags, out, errout io.Writer) (cloudflareOutcome, error) {
	if target.agent == nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	if plan.incomplete && plan.additionalConsent {
		if f.session == nil {
			mgr, err := f.sessionManager()
			if err != nil {
				return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
			}
			f.session = mgr
		}
		var authOutcome cloudflareOutcome
		var err error
		plan, authOutcome, err = authorizeAndResolveCloudflarePlan(ctx, target, plan, f, out, errout)
		if err != nil {
			return authOutcome, err
		}
	}
	if plan.incomplete {
		return incompleteCloudflareOutcome(target, plan), errors.New(plan.incompleteReason)
	}

	switch plan.Action {
	case "noop":
		return cloudflareOutcome{
			State:     "noop",
			Action:    "noop",
			Installed: true,
			Confirmed: true,
		}, nil
	case "unknown":
		return cloudflareFailureOutcome(cloudflareOutcome{}, "unknown", "unknown", "retry when Cloudflare verification is available", cloudflareOutcome{}),
			errors.New("unable to verify current Cloudflare credential; no replacement was created")
	case "resume_required":
		wantConfirm := target.agent.Project + "/" + target.agent.Env
		resumeCmd := "kedgr cloudflare rotate --context " + wantConfirm + " --resume"
		if target.status.Mode == "pending" {
			resumeCmd = "kedgr cloudflare disconnect --context " + wantConfirm + " --resume"
		}
		return cloudflareFailureOutcome(cloudflareOutcome{}, "resume_required", "resume_required", "run "+resumeCmd, cloudflareOutcome{Installed: target.status.Current != nil, RetirementPending: target.status.Previous != nil}),
			fmt.Errorf("a previous Cloudflare credential retirement is pending; run %s", resumeCmd)
	case "create", "migrate", "replace":
		if plan.Action == "replace" {
			if target.status.Mode != "managed" || target.status.Current == nil || target.status.Previous != nil {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "refused", "", cloudflareOutcome{Installed: target.status.Current != nil, RetirementPending: target.status.Previous != nil}),
					errors.New("cannot replace managed Cloudflare credential in current environment state")
			}
			if target.status.Current.AccountID != plan.Account.ID {
				return cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "refused", "", cloudflareOutcome{Installed: true}),
					errors.New("replacing a managed Cloudflare credential across different accounts is not supported")
			}
		}
	default:
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
			fmt.Errorf("unsupported Cloudflare connection action %q", plan.Action)
	}

	if target.loaded == nil || target.loaded.Manifest.Ingress == nil || target.loaded.Manifest.Ingress.Cloudflare == nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), errors.New("manifest does not configure ingress.cloudflare")
	}

	// Confirm before any target re-read, attempt write, or Cloudflare POST.
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if plan.additionalConsent && len(plan.missingScopes) > 0 && !cloudflareCanIncrementalAuthorize(f, out) {
		recovery, scopeErr := cloudflareMissingScopeGuidance("connect", wantConfirm, plan.missingScopes)
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", recovery, cloudflareOutcome{}), scopeErr
	}
	if f.confirm != "" {
		if f.confirm != wantConfirm {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
				fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
		}
		if plan.authorizedAdditional && !f.asJSON {
			fmt.Fprintln(out, "\n"+styleFor(out, true).paint(toneBold, "Resolved after authorization:"))
			writeCloudflareConnectText(out, plan, styleFor(out, true))
		}
	} else {
		if f.asJSON {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "unconfirmed", "pass --confirm "+wantConfirm, cloudflareOutcome{}),
				fmt.Errorf("noninteractive connection requires --confirm %s", wantConfirm)
		}
		if plan.authorizedAdditional {
			fmt.Fprintln(out, "\n"+styleFor(out, true).paint(toneBold, "Resolved after authorization:"))
		}
		writeCloudflareConnectText(out, plan, styleFor(out, true))
		prompt := "Create and install this credential? [y/N] "
		switch plan.Action {
		case "migrate":
			fmt.Fprintf(out, "\nMigrating existing manual secret %s to a managed Cloudflare credential leaves the external token at Cloudflare untouched and makes no ingress changes.\n", terminalSafe(plan.SecretName))
			prompt = fmt.Sprintf("Migrate %s to a managed Cloudflare credential? [y/N] ", plan.SecretName)
		case "replace":
			if plan.additionalConsent || plan.authorizedAdditional {
				prompt = "Update the managed credential? [y/N] "
			} else {
				prompt = fmt.Sprintf("Replace managed Cloudflare credential %s and retire it after verification? [y/N] ", target.status.Current.ID)
			}
		}
		yes, err := cloudflareConfirmFunc(ctx, out, styleCloudflarePrompt(styleFor(out, true), prompt), wantConfirm)
		if err != nil {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "unconfirmed", "", cloudflareOutcome{}), err
		}
		if !yes {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "unconfirmed", "", cloudflareOutcome{}),
				errors.New("Cloudflare connection cancelled") //nolint:staticcheck // Cloudflare is a proper name.
		}
	}

	// Step 1: Re-read target identity, managed revision, and applied dependencies after confirmation; refuse drift.
	agentHTTP := agentclient.NewHTTPClient()
	if err := agentclient.CheckContext(ctx, agentHTTP, target.agent); err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}),
			fmt.Errorf("agent identity check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	identity, err := agentclient.TokenIdentity(ctx, agentHTTP, target.agent)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}),
			fmt.Errorf("agent authentication check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	if identity.Scope != "admin" {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
			fmt.Errorf("Cloudflare credential management requires an admin token (current token has %s scope)", identity.Scope) //nolint:staticcheck // Cloudflare is a proper name.
	}
	freshStatus, err := agentclient.CloudflareCredential(ctx, agentHTTP, target.agent, plan.SecretName)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), sanitizeAgentError(target.agent, err)
	}
	stateChanged := freshStatus.Project != target.agent.Project ||
		freshStatus.Environment != target.agent.Env ||
		freshStatus.Revision != target.status.Revision ||
		freshStatus.Mode != target.status.Mode ||
		(target.status.SecretName != "" && freshStatus.SecretName != target.status.SecretName) ||
		!sameSortedStrings(freshStatus.Dependencies, target.status.Dependencies) ||
		!sameSortedStrings(freshStatus.RequiredZoneIDs, target.status.RequiredZoneIDs) ||
		freshStatus.AccessOutstanding != target.status.AccessOutstanding ||
		freshStatus.AppliedAccountID != target.status.AppliedAccountID ||
		freshStatus.Previous != nil
	if plan.Action == "replace" {
		if freshStatus.Mode != "managed" || freshStatus.Current == nil || freshStatus.Current.ID != target.status.Current.ID {
			stateChanged = true
		}
	} else if freshStatus.Current != nil {
		stateChanged = true
	}
	if stateChanged {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: freshStatus.Previous != nil}),
			errors.New("environment credential state changed after confirmation; review and run kedgr cloudflare connect again")
	}

	// Step 2: Check for existing unfinished attempts before intentionally starting another.
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	existingAttempts, err := readCloudflareAttempts(attemptDir, targetKey)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
	}
	if len(existingAttempts) > 0 {
		for _, a := range existingAttempts {
			if isDisconnectAttempt(a) {
				cmd := "kedgr cloudflare disconnect --context " + wantConfirm + " --resume"
				return cloudflareFailureOutcome(cloudflareOutcome{}, "disconnect", "unfinished_attempt", "run "+cmd, cloudflareOutcome{RetirementPending: freshStatus.Previous != nil}),
					fmt.Errorf("an unfinished Cloudflare disconnect attempt exists; run %s", cmd)
			}
			if isRotationAttempt(a) {
				cmd := "kedgr cloudflare rotate --context " + wantConfirm + " --resume"
				return cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "unfinished_attempt", "run "+cmd, cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: freshStatus.Previous != nil}),
					fmt.Errorf("an unfinished Cloudflare rotation attempt exists; run %s", cmd)
			}
		}
		reconcileTarget := target
		reconcileTarget.status = freshStatus
		var confirmedOutcome *cloudflareOutcome
		for _, existing := range existingAttempts {
			rec, recErr := reconcileCloudflareAttemptWithFlags(ctx, reconcileTarget, existing, f, out, errout)
			if recErr != nil || rec.State == "held" || rec.State == "retirement_pending" {
				return rec, recErr
			}
			if rec.State == "connected" && rec.Confirmed {
				cp := rec
				confirmedOutcome = &cp
			}
		}
		if confirmedOutcome != nil {
			return *confirmedOutcome, nil
		}
		return cloudflareOutcome{
			State:    "cleaned",
			Action:   "cleanup",
			Recovery: "run kedgr cloudflare connect to create and install a fresh credential",
		}, nil
	}

	// Step 3-7: Acquire OAuth credential (running incremental consent once when required),
	// save attempt, issue once, verify, and install in one request.
	mgr, err := f.sessionManager()
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
	}
	if plan.additionalConsent && len(plan.missingScopes) > 0 {
		if !cloudflareCanIncrementalAuthorize(f, out) {
			recovery, scopeErr := cloudflareMissingScopeGuidance("connect", wantConfirm, plan.missingScopes)
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", recovery, cloudflareOutcome{}), scopeErr
		}
		if err := authorizeAdditionalCloudflareScopes(ctx, mgr, plan.sessionScopes, plan.missingScopes, f, out, errout); err != nil {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "run kedgr cloudflare connect again to authorize the required permissions", cloudflareOutcome{}), err
		}
	}
	grant, err := mgr.Access(ctx)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), errors.New(cloudflareIncompleteSessionMessage(err))
	}
	if stillMissing := missingCloudflareScopes(grant.Scopes, requiredCloudflareOAuthScopes(plan.Required.DNS, plan.Required.Access)); len(stillMissing) > 0 {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "authorize the missing Cloudflare scopes ("+strings.Join(stillMissing, ", ")+") and retry", cloudflareOutcome{}),
			fmt.Errorf("Cloudflare session is still missing required permissions (%s)", strings.Join(stillMissing, ", ")) //nolint:staticcheck // Cloudflare is a proper name.
	}
	secrets := []string{grant.AccessToken, target.agent.Token, f.confirm}

	prevTokenID := ""
	keepAttemptOnOK := false
	if plan.Action == "replace" {
		prevTokenID = freshStatus.Current.ID
		keepAttemptOnOK = true
	}
	connectResumeCmd := "kedgr cloudflare connect --context " + wantConfirm + " --resume"
	attempt, outcome, err := issueAndInstallCloudflareCredential(ctx, rt, grant.AccessToken, agentHTTP, target, targetKey, attemptDir, cloudflareIssueRequest{
		action:            plan.Action,
		resumeCmd:         connectResumeCmd,
		secretName:        plan.SecretName,
		accountID:         plan.Account.ID,
		zoneIDs:           slices.Clone(plan.Required.ZoneIDs),
		accessPermissions: plan.accessPermissions,
		policy:            plan.Policy,
		expiresAt:         plan.ExpiresAt,
		expectedRevision:  freshStatus.Revision,
		previousTokenID:   prevTokenID,
		keepAttemptOnOK:   keepAttemptOnOK,
		tunnelName:        target.loaded.Manifest.TunnelName(target.agent.Env),
	}, secrets)
	if err != nil || outcome.State == "held" || plan.Action != "replace" {
		return outcome, err
	}

	postInstallStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, plan.SecretName)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "retirement_pending",
				"run "+connectResumeCmd+" to retire previous credential",
				cloudflareOutcome{Installed: true, RetirementPending: true}),
			errors.New("replacement credential installed, but status re-read failed before retirement")
	}
	_, retOutcome, retErr := retireCloudflareTokenForCmd(ctx, target, postInstallStatus, &attempt, f, out, "connect")
	return retOutcome, retErr
}

type cloudflareIssueRequest struct {
	action            string
	resumeCmd         string
	secretName        string
	accountID         string
	zoneIDs           []string
	accessPermissions bool
	policy            cloudflare.CredentialPolicy
	expiresAt         *time.Time
	expectedRevision  int64
	tunnelName        string
	previousTokenID   string
	keepAttemptOnOK   bool
}

func issueAndInstallCloudflareCredential(
	ctx context.Context,
	rt cloudflareRuntime,
	accessToken string,
	agentHTTP *http.Client,
	target cloudflareTarget,
	targetKey, attemptDir string,
	req cloudflareIssueRequest,
	secrets []string,
) (cloudflareAttempt, cloudflareOutcome, error) {
	resumeCmd := req.resumeCmd
	if resumeCmd == "" {
		resumeCmd = "kedgr cloudflare connect --resume"
	}
	attemptID, err := newCloudflareAttemptID()
	if err != nil {
		return cloudflareAttempt{}, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "failed", "", cloudflareOutcome{}), err
	}
	tokenName := cloudflareTokenName(target.agent.Project, target.agent.Env, attemptID)
	attempt := cloudflareAttempt{
		Version:           cloudflareAttemptVersion,
		ID:                attemptID,
		Action:            req.action,
		Phase:             cloudflareAttemptPhaseInit,
		ClientID:          rt.ClientID,
		TargetKey:         targetKey,
		Project:           target.agent.Project,
		Environment:       target.agent.Env,
		SecretName:        req.secretName,
		Name:              tokenName,
		AccountID:         req.accountID,
		ExpectedRevision:  req.expectedRevision,
		AccessPermissions: req.accessPermissions,
		Policy:            req.policy,
		StartedAt:         time.Now().UTC(),
		ExpiresAt:         req.expiresAt,
		PreviousTokenID:   req.previousTokenID,
	}
	if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "failed", "", cloudflareOutcome{}),
			errors.New(redactCloudflareText("save Cloudflare attempt before creation: "+err.Error(), secrets...))
	}

	// Create once (never retry), record returned ID immediately, verify policy and run child checks.
	opClient := cloudflareAPIClient(rt, accessToken)
	issued, createErr := opClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
		Name:      tokenName,
		Policy:    req.policy,
		ExpiresAt: req.expiresAt,
	})
	if issued.Value != "" {
		secrets = append(secrets, issued.Value)
	}
	if createErr != nil {
		if errors.Is(createErr, cloudflare.ErrCreationRefused) && !errors.Is(createErr, cloudflare.ErrCreationUncertain) {
			removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The definite Cloudflare creation refusal determines the result.
			return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "refused", "", cloudflareOutcome{}),
				errors.New(redactCloudflareText("Cloudflare refused account token creation: "+createErr.Error(), secrets...))
		}
		if issued.Token.ID != "" {
			attempt.TokenID = issued.Token.ID
			attempt.Phase = cloudflareAttemptPhaseUncertain
			cloudflareWriteAttempt(attemptDir, attempt) //nolint:errcheck // The uncertain creation error determines the result; the pre-POST attempt record already exists.
		}
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "uncertain", "run "+resumeCmd+" to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("Cloudflare account token creation outcome is uncertain: "+createErr.Error(), secrets...))
	}

	attempt.TokenID = issued.Token.ID
	attempt.Phase = cloudflareAttemptPhaseCreated
	attempt.ExpiresAt = issued.Token.ExpiresAt
	if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "uncertain", "run "+resumeCmd+" to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("record issued Cloudflare token ID: "+err.Error(), secrets...))
	}

	childClient := cloudflareAPIClient(rt, issued.Value)
	if err := childClient.VerifyAccountToken(ctx, req.accountID, issued.Token.ID, issued.Token.ExpiresAt); err != nil {
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "verification_failed", "run "+resumeCmd+" to reconcile candidate "+issued.Token.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("new Cloudflare credential verification failed: "+err.Error(), secrets...))
	}
	if _, err := childClient.CheckCredentialWithAccess(ctx, req.policy, req.tunnelName, req.accessPermissions); err != nil {
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "verification_failed", "run "+resumeCmd+" to reconcile candidate "+issued.Token.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText(cloudflareCandidateCheckErrorMessage(err), secrets...))
	}

	// Deliver candidate to the agent via askAgent on POST secrets with typed body and redaction.
	// Persist the installing phase durably before sending the secret value so pre-install phases
	// remain authoritative proof that the value never left this process.
	attempt.Phase = cloudflareAttemptPhaseInstall
	if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "failed", "run "+resumeCmd+" to reconcile candidate "+issued.Token.ID, cloudflareOutcome{}),
			errors.New("record Cloudflare installation phase before delivery")
	}

	expectedRev := req.expectedRevision
	createdAt := issued.Token.IssuedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	secretName := req.secretName
	secretValue := issued.Value
	reqBody := api.SecretRequest{
		Name:  &secretName,
		Value: &secretValue,
		Cloudflare: &api.CloudflareSecretChange{
			Action:           "install",
			ExpectedRevision: &expectedRev,
			AttemptID:        attempt.ID,
			Candidate: &api.CloudflareTokenMetadata{
				ID:                issued.Token.ID,
				Name:              issued.Token.Name,
				AccountID:         req.accountID,
				ClientID:          rt.ClientID,
				ZoneIDs:           slices.Clone(req.zoneIDs),
				AccessPermissions: req.accessPermissions,
				Policy:            issued.Token.Policy,
				ExpiresAt:         issued.Token.ExpiresAt,
				CreatedAt:         createdAt.UTC(),
			},
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "failed", "run "+resumeCmd+" to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("encode Cloudflare install request: "+err.Error(), secrets...))
	}

	endpoint := agentURL(target.agent.Base, target.agent.Prefix, "secrets")
	agentRes, sendErr := askAgent(ctx, agentHTTP, endpoint, target.agent.Token, http.MethodPost, payload)

	// Handle lost answer, held approval, verified receipt, or agent failure.
	if sendErr != nil {
		return settleLostCloudflareInstall(ctx, agentHTTP, target, req, attemptDir, attempt, issued.Token.ID, sendErr, secrets)
	}

	switch agentRes.Status {
	case http.StatusAccepted:
		held, ok := decodeCloudflareHeld(agentRes.Data, req.secretName, attempt.ID, issued.Token.ID, secrets)
		if !ok {
			return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "uncertain", "run "+resumeCmd+" to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
				errors.New("invalid agent approval response")
		}
		attempt.ApprovalID = held.ID
		attempt.Phase = cloudflareAttemptPhaseHeld
		if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
			return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "uncertain", "approve "+held.ID+" and run "+resumeCmd, cloudflareOutcome{ApprovalID: held.ID}),
				errors.New(redactCloudflareText("record Cloudflare approval ID: "+err.Error(), secrets...))
		}
		return attempt, cloudflareOutcome{
			State:      "held",
			Action:     req.action,
			ApprovalID: held.ID,
			Recovery:   "approve " + held.ID + " and run " + resumeCmd,
		}, nil

	case http.StatusOK:
		if validCloudflareInstallReceipt(agentRes.Data, attempt.ID, issued.Token.ID, req.accountID, req.zoneIDs, req.accessPermissions, req.expectedRevision) {
			if req.keepAttemptOnOK {
				attempt.Phase = cloudflareAttemptPhaseInstalled
				if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
					return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "retirement_pending", "run "+resumeCmd+" to retire previous credential", cloudflareOutcome{Installed: true, RetirementPending: req.previousTokenID != ""}),
						errors.New("record installed Cloudflare credential before retirement")
				}
				return attempt, cloudflareOutcome{
					State:             "installed",
					Action:            req.action,
					Installed:         true,
					Confirmed:         true,
					RetirementPending: req.previousTokenID != "",
				}, nil
			}
			// Remove completed attempt only after the authoritative outcome is checked.
			removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The verified installation receipt determines the connected outcome.
			return attempt, cloudflareOutcome{
				State:     "connected",
				Action:    req.action,
				Installed: true,
				Confirmed: true,
			}, nil
		}
		return settleLostCloudflareInstall(ctx, agentHTTP, target, req, attemptDir, attempt, issued.Token.ID, errors.New("invalid agent installation receipt"), secrets)

	default:
		installed := false
		st, stErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, req.secretName)
		if stErr == nil {
			installed = statusMatchesCloudflareInstall(st, target, attempt, issued.Token.ID)
		}
		if !installed &&
			stErr == nil &&
			isDefiniteAgentInstallRefusal(agentRes.Status, agentRes.Data) &&
			st.Revision == req.expectedRevision &&
			(st.Current == nil || st.Current.ID != issued.Token.ID) &&
			(st.Previous == nil || st.Previous.ID != issued.Token.ID) {
			attempt.Phase = cloudflareAttemptPhaseInstallRefused
			if wErr := cloudflareWriteAttempt(attemptDir, attempt); wErr == nil {
				return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "failed",
						"run "+resumeCmd+" to clean up unused Cloudflare token "+issued.Token.ID,
						cloudflareOutcome{}),
					fmt.Errorf("the agent refused the Cloudflare credential installation (HTTP %d)", agentRes.Status)
			}
		}
		return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "failed", "run "+resumeCmd+" to reconcile attempt "+attempt.ID, cloudflareOutcome{Installed: installed}),
			fmt.Errorf("the agent refused the Cloudflare credential installation (HTTP %d)", agentRes.Status)
	}
}

func isDefiniteAgentInstallRefusal(status int, body []byte) bool {
	if status == http.StatusBadGateway || status == http.StatusGatewayTimeout || status < 400 || status >= 600 {
		return false
	}
	var apiErr api.Error
	if err := strictjson.Unmarshal(body, &apiErr); err != nil {
		return false
	}
	if apiErr.Code == "" || apiErr.Message == "" || apiErr.Code == "cloudflare_readback_failed" {
		return false
	}
	return true
}

func statusMatchesCloudflareInstall(st api.CloudflareCredentialStatus, target cloudflareTarget, attempt cloudflareAttempt, tokenID string) bool {
	return st.Project == target.agent.Project &&
		st.Environment == target.agent.Env &&
		st.Mode == "managed" &&
		st.SecretName == attempt.SecretName &&
		st.Revision > attempt.ExpectedRevision &&
		st.Current != nil &&
		st.Current.ID == tokenID &&
		st.AttemptID == attempt.ID
}

func statusConfirmsCloudflareInstall(st api.CloudflareCredentialStatus, target cloudflareTarget, accountID string, zoneIDs []string, attempt cloudflareAttempt, tokenID string) bool {
	return statusMatchesCloudflareInstall(st, target, attempt, tokenID) &&
		validateInstallChecksOK(tokenID, accountID, zoneIDs, attempt.AccessPermissions, st.Checks)
}

func settleLostCloudflareInstall(
	ctx context.Context,
	agentHTTP *http.Client,
	target cloudflareTarget,
	req cloudflareIssueRequest,
	attemptDir string,
	attempt cloudflareAttempt,
	tokenID string,
	cause error,
	secrets []string,
) (cloudflareAttempt, cloudflareOutcome, error) {
	resumeCmd := req.resumeCmd
	if resumeCmd == "" {
		resumeCmd = "kedgr cloudflare connect --resume"
	}
	fresh, err := agentclient.CloudflareCredential(ctx, agentHTTP, target.agent, req.secretName)
	if err == nil && statusConfirmsCloudflareInstall(fresh, target, req.accountID, req.zoneIDs, attempt, tokenID) {
		if req.keepAttemptOnOK {
			attempt.Phase = cloudflareAttemptPhaseInstalled
			if wErr := cloudflareWriteAttempt(attemptDir, attempt); wErr != nil {
				return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "retirement_pending", "run "+resumeCmd+" to retire previous credential", cloudflareOutcome{Installed: true, RetirementPending: req.previousTokenID != ""}),
					errors.New("record installed Cloudflare credential before retirement")
			}
			return attempt, cloudflareOutcome{
				State:             "installed",
				Action:            req.action,
				Installed:         true,
				Confirmed:         true,
				RetirementPending: fresh.Previous != nil,
			}, nil
		}
		removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The verified agent credential status determines the connected outcome.
		return attempt, cloudflareOutcome{
			State:     "connected",
			Action:    req.action,
			Installed: true,
			Confirmed: true,
		}, nil
	}
	installed := err == nil && statusMatchesCloudflareInstall(fresh, target, attempt, tokenID)
	return attempt, cloudflareFailureOutcome(cloudflareOutcome{}, req.action, "uncertain", "run "+resumeCmd+" to reconcile attempt "+attempt.ID, cloudflareOutcome{Installed: installed}),
		errors.New(redactCloudflareText("Cloudflare installation outcome is uncertain: "+cause.Error(), secrets...))
}

func decodeCloudflareHeld(data []byte, secretName, attemptID, tokenID string, secrets []string) (api.ApprovalHeld, bool) {
	var h api.ApprovalHeld
	if err := strictjson.Unmarshal(data, &h); err != nil {
		return api.ApprovalHeld{}, false
	}
	if !validCloudflareApprovalID(h.ID) || h.Expires.IsZero() || len(h.Plan) == 0 {
		return api.ApprovalHeld{}, false
	}
	for _, s := range secrets {
		if s != "" && h.ID == s {
			return api.ApprovalHeld{}, false
		}
	}
	var sp api.SecretPlan
	if err := strictjson.Unmarshal(h.Plan, &sp); err != nil {
		return api.ApprovalHeld{}, false
	}
	if sp.Name != secretName || sp.Cloudflare == nil ||
		sp.Cloudflare.Action != "install" ||
		sp.Cloudflare.AttemptID != attemptID ||
		sp.Cloudflare.Candidate == nil ||
		sp.Cloudflare.Candidate.ID != tokenID {
		return api.ApprovalHeld{}, false
	}
	return h, true
}

func validCloudflareApprovalID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func validCloudflareInstallReceipt(data []byte, attemptID, tokenID, accountID string, zoneIDs []string, wantAccess bool, prevRevision int64) bool {
	var reply api.SecretSetResult
	if err := strictjson.Unmarshal(data, &reply); err != nil {
		return false
	}
	if !reply.OK || reply.Cloudflare == nil {
		return false
	}
	rcpt := reply.Cloudflare
	if rcpt.TokenID != tokenID || rcpt.AttemptID != attemptID || rcpt.Revision <= prevRevision {
		return false
	}
	return validateInstallChecksOK(tokenID, accountID, zoneIDs, wantAccess, rcpt.Checks)
}

func validateInstallChecksOK(tokenID, accountID string, zoneIDs []string, wantAccess bool, checks []cloudflare.CapabilityCheck) bool {
	if len(checks) == 0 {
		return false
	}
	var hasVerify, hasTunnel, hasAccessOrgs, hasAccessApps bool
	seenZones := make(map[string]bool, len(zoneIDs))
	for _, ch := range checks {
		if ch.State != "ok" {
			return false
		}
		switch ch.Kind {
		case "verify":
			if hasVerify || ch.ResourceID != tokenID {
				return false
			}
			hasVerify = true
		case "tunnel":
			if hasTunnel || ch.ResourceID != accountID {
				return false
			}
			hasTunnel = true
		case "zone":
			if !slices.Contains(zoneIDs, ch.ResourceID) || seenZones[ch.ResourceID] {
				return false
			}
			seenZones[ch.ResourceID] = true
		case "access_organizations":
			if hasAccessOrgs || ch.ResourceID != accountID {
				return false
			}
			hasAccessOrgs = true
		case "access_apps":
			if hasAccessApps || ch.ResourceID != accountID {
				return false
			}
			hasAccessApps = true
		default:
			return false
		}
	}
	if !hasVerify || !hasTunnel || len(seenZones) != len(zoneIDs) {
		return false
	}
	if wantAccess && (!hasAccessOrgs || !hasAccessApps) {
		return false
	}
	return true
}

const cloudflareAccessOrganizationMissing = "Cloudflare Zero Trust organization not found for this account"

func cloudflareAccessOrganizationRecovery(cmd, contextRef, accountID string) string {
	return fmt.Sprintf("set up a Cloudflare Zero Trust organization for account %s, then re-run kedgr cloudflare %s --context %s", accountID, cmd, contextRef)
}

// missingCloudflareAccessOrganization reads the organization before a token exists. It reports only Cloudflare's answer
// that there is none. A read that fails in any other way proves nothing, so the check of the new token decides.
func missingCloudflareAccessOrganization(ctx context.Context, client *cloudflare.Client, cmd string, target cloudflareTarget, accountID string) (recovery string, err error) {
	if _, err := client.AccessOrganization(ctx, accountID); !errors.Is(err, cloudflare.ErrAccessOrganizationMissing) {
		return "", nil
	}
	recovery = cloudflareAccessOrganizationRecovery(cmd, target.agent.Project+"/"+target.agent.Env, accountID)
	return recovery, errors.New(cloudflareAccessOrganizationMissing + "; " + recovery)
}

func cloudflareCandidateCheckErrorMessage(err error) string {
	switch {
	case errors.Is(err, cloudflare.ErrAccessOrganizationMissing):
		return "new Cloudflare credential check failed: " + cloudflareAccessOrganizationMissing
	case errors.Is(err, cloudflare.ErrAccessOrganizationsRefused):
		return "new Cloudflare credential check failed: Cloudflare refused Access organization or identity provider reads"
	case errors.Is(err, cloudflare.ErrAccessAppsRefused):
		return "new Cloudflare credential check failed: Cloudflare refused Access policy or application reads"
	case errors.Is(err, cloudflare.ErrAccessUnavailable):
		return "new Cloudflare credential check failed: Cloudflare Access API unavailable"
	default:
		return "new Cloudflare credential capability check failed: " + err.Error()
	}
}

func cloudflareCanIncrementalAuthorize(f cloudflareFlags, out io.Writer) bool {
	return !f.asJSON && !f.dryRun && cloudflareCanAsk(out)
}

func cloudflareMissingBaseScopeGuidance(needsDNS bool, missing []string) (recovery string, err error) {
	sorted := slices.Clone(missing)
	slices.Sort(sorted)
	scopeList := strings.Join(sorted, ", ")
	profile := "tunnel"
	if needsDNS || slices.Contains(sorted, cfoauth.ScopeDNSWrite) || slices.Contains(sorted, cfoauth.ScopeZoneRead) {
		profile = "dns"
	}
	recovery = "run kedgr cloudflare login --permissions " + profile
	return recovery, fmt.Errorf("Cloudflare session is missing required scopes (%s); %s", scopeList, recovery) //nolint:staticcheck // Cloudflare is a proper name.
}

func cloudflareMissingScopeGuidance(cmd, contextRef string, missing []string) (recovery string, err error) {
	sorted := slices.Clone(missing)
	slices.Sort(sorted)
	scopeList := strings.Join(sorted, ", ")
	hasAccessScope := slices.Contains(sorted, cfoauth.ScopeAccessWrite) || slices.Contains(sorted, cfoauth.ScopeAccessAcctWrite)
	if hasAccessScope {
		target := "kedgr cloudflare " + cmd
		if contextRef != "" {
			target += " --context " + contextRef
		}
		recovery = fmt.Sprintf("run %s at an interactive terminal to authorize the additional Cloudflare permissions", target)
		return recovery, fmt.Errorf("Cloudflare session is missing required scopes (%s) and cannot authorize interactively in noninteractive mode; %s", scopeList, recovery) //nolint:staticcheck // Cloudflare is a proper name.
	}
	profile := "tunnel"
	if slices.Contains(sorted, cfoauth.ScopeDNSWrite) || slices.Contains(sorted, cfoauth.ScopeZoneRead) {
		profile = "dns"
	}
	recovery = "run kedgr cloudflare login --permissions " + profile
	return recovery, fmt.Errorf("Cloudflare session is missing required scopes (%s) and cannot authorize interactively in noninteractive mode; %s", scopeList, recovery) //nolint:staticcheck // Cloudflare is a proper name.
}

func authorizeAdditionalCloudflareScopes(ctx context.Context, mgr *cfoauth.Manager, sessionScopes, missingScopes []string, f cloudflareFlags, out, errout io.Writer) error {
	if !cloudflareCanIncrementalAuthorize(f, out) {
		_, err := cloudflareMissingScopeGuidance("connect", "", missingScopes)
		return err
	}
	requested := append(slices.Clone(sessionScopes), missingScopes...)
	requested = append(requested, cfoauth.ScopeOfflineAccess)
	requested = cfoauth.KnownScopes(requested)
	loginCtx, cancel := context.WithTimeout(ctx, cloudflareLoginTimeout)
	defer cancel()
	info, loginErr := mgr.Login(loginCtx, cfoauth.Authorization{
		Scopes: requested,
		Start: func(link string) error {
			if f.noBrowser {
				fmt.Fprintf(errout, "Open this link to authorize additional Cloudflare permissions:\n%s\n", link)
				return nil
			}
			if !f.asJSON {
				fmt.Fprintf(out, "Requested permissions: %s\n", formatCloudflareScopes(requested))
				fmt.Fprintln(out, "Opening your browser to authorize additional Cloudflare permissions.")
			}
			if err := cloudflareBrowserOpener(loginCtx, link); err != nil {
				fmt.Fprintf(errout, "Could not open your browser automatically. Open this link to continue:\n%s\n", link)
			}
			return nil
		},
	})
	if loginErr != nil {
		if info.State != cfoauth.StateSessionOnly || (!errors.Is(loginErr, cfoauth.ErrStoreUnavailable) && !errors.Is(loginErr, cfoauth.ErrSessionTooLarge)) {
			if msg := cloudflareLoginErrorMessage(ctx, loginErr); msg != "" {
				return errors.New(msg)
			}
			return errors.New("additional Cloudflare authorization failed; try again or run kedgr cloudflare login")
		}
	}
	if missing := missingCloudflareScopes(info.Scopes, missingScopes); len(missing) > 0 {
		return fmt.Errorf("Cloudflare authorization did not grant required permissions (%s)", strings.Join(missing, ", ")) //nolint:staticcheck // Cloudflare is a proper name.
	}
	return nil
}

func sameSortedStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ca := slices.Clone(a)
	cb := slices.Clone(b)
	slices.Sort(ca)
	slices.Sort(cb)
	return slices.Equal(ca, cb)
}

// redactCloudflareText is hideCloudflareSecrets for text that goes to a terminal.
func redactCloudflareText(text string, secrets ...string) string {
	return terminalSafe(hideCloudflareSecrets(text, secrets...))
}

// hideCloudflareSecrets replaces each secret in text, also where it is escaped as in JSON or Go, or encoded for a URL.
func hideCloudflareSecrets(text string, secrets ...string) string {
	forms := make([][]byte, 0, len(secrets)*2)
	for _, s := range secrets {
		forms = append(forms, []byte(s), []byte(url.QueryEscape(s)))
	}
	return string(redact.New(forms).Replace([]byte(text), "[redacted]"))
}

func writeCloudflareConnectOutcomeJSON(out io.Writer, plan cloudflarePlan, outcome cloudflareOutcome) error {
	doc := cloudflareConnectOutcomeJSON{
		TargetProject:          plan.Project,
		TargetEnvironment:      plan.Environment,
		AgentURL:               plan.Agent,
		TargetSecret:           plan.SecretName,
		OutcomeState:           outcome.State,
		OutcomeAction:          outcome.Action,
		RecoveryGuidance:       outcome.Recovery,
		CredentialInstalled:    outcome.Installed,
		CredentialConfirmed:    outcome.Confirmed,
		RetirementPending:      outcome.RetirementPending,
		HeldApprovalID:         outcome.ApprovalID,
		ExternalTokenLeftAlone: (plan.Action == "migrate" || outcome.Action == "migrate") && outcome.Confirmed,
	}
	if plan.Account.ID != "" {
		doc.CloudflareAccount = &cloudflareDiscoveryAccount{ID: plan.Account.ID, Name: plan.Account.Name}
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}

func writeCloudflareConnectOutcomeText(out io.Writer, plan cloudflarePlan, outcome cloudflareOutcome) {
	switch outcome.State {
	case "noop":
		fmt.Fprintf(out, "Cloudflare credential for %s/%s is already up to date. No change required.\n", plan.Project, plan.Environment)
	case "held":
		fmt.Fprintf(out, "held for approval: %s\n", terminalSafe(outcome.ApprovalID))
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Next: %s\n", terminalSafe(outcome.Recovery))
		} else {
			fmt.Fprintf(out, "The previous credential and Cloudflare tokens were left untouched. Approve %s, then check status or run kedgr cloudflare connect --resume.\n", terminalSafe(outcome.ApprovalID))
		}
	case "connected":
		s := styleFor(out, true)
		if plan.Action == "replace" {
			fmt.Fprintln(out, s.paint(toneOK, fmt.Sprintf("The agent stored %s, verified its access, and retired the previous Cloudflare credential.", terminalSafe(plan.SecretName))))
		} else {
			fmt.Fprintln(out, s.paint(toneOK, fmt.Sprintf("The agent stored %s and verified its access.", terminalSafe(plan.SecretName))))
		}
		if plan.Action == "migrate" || outcome.Action == "migrate" {
			fmt.Fprintln(out, s.paint(toneOK, "Cloudflare connected. The preexisting external token at Cloudflare was left alone and ingress resources were unchanged."))
		} else {
			fmt.Fprintln(out, s.paint(toneOK, "Cloudflare connected. Ingress resources were unchanged."))
		}
	case "cleaned":
		fmt.Fprintln(out, "Deleted unused Cloudflare candidate token. Run kedgr cloudflare connect to create and install a fresh credential.")
	case "retirement_pending":
		writeCloudflareRetirementPendingText(out, outcome)
	default:
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Recovery: %s\n", terminalSafe(outcome.Recovery))
		}
	}
}
