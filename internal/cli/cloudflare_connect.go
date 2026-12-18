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
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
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

func connectCloudflare(ctx context.Context, target cloudflareTarget, plan cloudflarePlan, f cloudflareFlags, out, errout io.Writer) (cloudflareOutcome, error) {
	if target.agent == nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	if plan.preparation != nil {
		return cloudflareOutcome{State: "incomplete", Action: "prepare_manifest"}, nil
	}
	if plan.incomplete {
		return cloudflareFailureOutcome(cloudflareOutcome{}, "incomplete", "incomplete", "", cloudflareOutcome{}), errors.New(plan.incompleteReason)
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
		return cloudflareFailureOutcome(cloudflareOutcome{}, "resume_required", "resume_required", "run kedgr cloudflare connect --resume", cloudflareOutcome{}),
			errors.New("a previous Cloudflare credential retirement is pending; run kedgr cloudflare connect --resume")
	case "replace":
		return cloudflareFailureOutcome(cloudflareOutcome{}, "replace", "refused", "use kedgr cloudflare rotate", cloudflareOutcome{}),
			errors.New("replacing an existing managed Cloudflare credential is not supported by connect yet; use kedgr cloudflare rotate")
	case "create", "migrate":
	default:
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
			fmt.Errorf("unsupported Cloudflare connection action %q", plan.Action)
	}

	if target.loaded == nil || target.loaded.Manifest.Ingress == nil || target.loaded.Manifest.Ingress.Cloudflare == nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), errors.New("manifest does not configure ingress.cloudflare")
	}

	// Confirm before any target re-read, attempt write, or Cloudflare POST.
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if f.confirm != "" {
		if f.confirm != wantConfirm {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
				fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
		}
	} else {
		if f.asJSON {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "unconfirmed", "pass --confirm "+wantConfirm, cloudflareOutcome{}),
				fmt.Errorf("noninteractive connection requires --confirm %s", wantConfirm)
		}
		writeCloudflareConnectText(out, plan)
		prompt := "Create and install this credential? [y/N] "
		if plan.Action == "migrate" {
			fmt.Fprintf(out, "\nMigrating existing manual secret %s to a managed Cloudflare credential leaves the external token at Cloudflare untouched and makes no ingress changes.\n", plan.SecretName)
			prompt = fmt.Sprintf("Migrate %s to a managed Cloudflare credential? [y/N] ", plan.SecretName)
		}
		yes, err := cloudflareConfirmFunc(ctx, out, prompt, wantConfirm)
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
	if freshStatus.Project != target.agent.Project ||
		freshStatus.Environment != target.agent.Env ||
		freshStatus.Revision != target.status.Revision ||
		freshStatus.Mode != target.status.Mode ||
		(target.status.SecretName != "" && freshStatus.SecretName != target.status.SecretName) ||
		!sameSortedStrings(freshStatus.Dependencies, target.status.Dependencies) ||
		!sameSortedStrings(freshStatus.RequiredZoneIDs, target.status.RequiredZoneIDs) ||
		freshStatus.Current != nil ||
		freshStatus.Previous != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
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

	// Step 3: Acquire OAuth credential and save the complete non-secret attempt BEFORE sending POST.
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
	}
	grant, err := mgr.Access(ctx)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), errors.New(cloudflareIncompleteSessionMessage(err))
	}
	secrets := []string{grant.AccessToken, target.agent.Token, f.confirm}

	attemptID, err := newCloudflareAttemptID()
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}), err
	}
	tokenName := cloudflareTokenName(target.agent.Project, target.agent.Env, attemptID)
	attempt := cloudflareAttempt{
		Version:          cloudflareAttemptVersion,
		ID:               attemptID,
		Action:           plan.Action,
		Phase:            cloudflareAttemptPhaseInit,
		ClientID:         rt.ClientID,
		TargetKey:        targetKey,
		Project:          target.agent.Project,
		Environment:      target.agent.Env,
		SecretName:       plan.SecretName,
		Name:             tokenName,
		AccountID:        plan.Account.ID,
		ExpectedRevision: freshStatus.Revision,
		Policy:           plan.Policy,
		StartedAt:        time.Now().UTC(),
		ExpiresAt:        plan.ExpiresAt,
	}
	if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "", cloudflareOutcome{}),
			errors.New(redactCloudflareText("save Cloudflare attempt before creation: "+err.Error(), secrets...))
	}

	// Step 4: Create once (never retry), record returned ID immediately, verify policy and run child checks.
	opClient := cloudflareAPIClient(rt, grant.AccessToken)
	issued, createErr := opClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
		Name:      tokenName,
		Policy:    plan.Policy,
		ExpiresAt: plan.ExpiresAt,
	})
	if issued.Value != "" {
		secrets = append(secrets, issued.Value)
	}
	if createErr != nil {
		if errors.Is(createErr, cloudflare.ErrCreationRefused) && !errors.Is(createErr, cloudflare.ErrCreationUncertain) {
			removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The definite Cloudflare creation refusal determines the result.
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "refused", "", cloudflareOutcome{}),
				errors.New(redactCloudflareText("Cloudflare refused account token creation: "+createErr.Error(), secrets...))
		}
		if issued.Token.ID != "" {
			attempt.TokenID = issued.Token.ID
			attempt.Phase = cloudflareAttemptPhaseUncertain
			cloudflareWriteAttempt(attemptDir, attempt) //nolint:errcheck // The uncertain creation error determines the result; the pre-POST attempt record already exists.
		}
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "uncertain", "run kedgr cloudflare connect --resume to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("Cloudflare account token creation outcome is uncertain: "+createErr.Error(), secrets...))
	}

	attempt.TokenID = issued.Token.ID
	attempt.Phase = cloudflareAttemptPhaseCreated
	attempt.ExpiresAt = issued.Token.ExpiresAt
	if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "uncertain", "run kedgr cloudflare connect --resume to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("record issued Cloudflare token ID: "+err.Error(), secrets...))
	}

	childClient := cloudflareAPIClient(rt, issued.Value)
	if err := childClient.VerifyAccountToken(ctx, plan.Account.ID, issued.Token.ID, issued.Token.ExpiresAt); err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "verification_failed", "run kedgr cloudflare connect --resume to reconcile candidate "+issued.Token.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("new Cloudflare credential verification failed: "+err.Error(), secrets...))
	}
	tunnelName := target.loaded.Manifest.TunnelName(target.agent.Env)
	if _, err := childClient.CheckCredential(ctx, plan.Policy, tunnelName); err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "verification_failed", "run kedgr cloudflare connect --resume to reconcile candidate "+issued.Token.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("new Cloudflare credential capability check failed: "+err.Error(), secrets...))
	}

	// Step 5: Deliver candidate to the agent via askAgent on POST secrets with typed body and redaction.
	// Persist the installing phase durably before sending the secret value so pre-install phases
	// remain authoritative proof that the value never left this process.
	attempt.Phase = cloudflareAttemptPhaseInstall
	if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "run kedgr cloudflare connect --resume to reconcile candidate "+issued.Token.ID, cloudflareOutcome{}),
			errors.New("record Cloudflare installation phase before delivery")
	}

	expectedRev := freshStatus.Revision
	createdAt := issued.Token.IssuedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	secretName := plan.SecretName
	secretValue := issued.Value
	reqBody := api.SecretRequest{
		Name:  &secretName,
		Value: &secretValue,
		Cloudflare: &api.CloudflareSecretChange{
			Action:           "install",
			ExpectedRevision: &expectedRev,
			AttemptID:        attempt.ID,
			Candidate: &api.CloudflareTokenMetadata{
				ID:        issued.Token.ID,
				Name:      issued.Token.Name,
				AccountID: plan.Account.ID,
				ClientID:  rt.ClientID,
				ZoneIDs:   slices.Clone(plan.Required.ZoneIDs),
				Policy:    issued.Token.Policy,
				ExpiresAt: issued.Token.ExpiresAt,
				CreatedAt: createdAt.UTC(),
			},
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "run kedgr cloudflare connect --resume to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
			errors.New(redactCloudflareText("encode Cloudflare install request: "+err.Error(), secrets...))
	}

	endpoint := agentURL(target.agent.Base, target.agent.Prefix, "secrets")
	agentRes, sendErr := askAgent(ctx, agentHTTP, endpoint, target.agent.Token, http.MethodPost, payload)

	// Step 6 & 7: Handle lost answer, held approval, verified receipt, or agent failure.
	if sendErr != nil {
		return settleLostCloudflareInstall(ctx, agentHTTP, target, plan, attemptDir, attempt, issued.Token.ID, sendErr, secrets)
	}

	switch agentRes.Status {
	case http.StatusAccepted:
		held, ok := decodeCloudflareHeld(agentRes.Data, plan.SecretName, attempt.ID, issued.Token.ID, secrets)
		if !ok {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "uncertain", "run kedgr cloudflare connect --resume to reconcile attempt "+attempt.ID, cloudflareOutcome{}),
				errors.New("invalid agent approval response")
		}
		attempt.ApprovalID = held.ID
		attempt.Phase = cloudflareAttemptPhaseHeld
		if err := cloudflareWriteAttempt(attemptDir, attempt); err != nil {
			return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "uncertain", "approve "+held.ID+" and run kedgr cloudflare connect --resume", cloudflareOutcome{ApprovalID: held.ID}),
				errors.New(redactCloudflareText("record Cloudflare approval ID: "+err.Error(), secrets...))
		}
		return cloudflareOutcome{
			State:      "held",
			Action:     plan.Action,
			ApprovalID: held.ID,
			Recovery:   "approve " + held.ID + " and run kedgr cloudflare connect --resume",
		}, nil

	case http.StatusOK:
		if validCloudflareInstallReceipt(agentRes.Data, attempt.ID, issued.Token.ID, plan.Account.ID, plan.Required.ZoneIDs, freshStatus.Revision) {
			// Step 9: Remove completed attempt only after the authoritative outcome is checked.
			removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The verified installation receipt determines the connected outcome.
			return cloudflareOutcome{
				State:     "connected",
				Action:    plan.Action,
				Installed: true,
				Confirmed: true,
			}, nil
		}
		return settleLostCloudflareInstall(ctx, agentHTTP, target, plan, attemptDir, attempt, issued.Token.ID, errors.New("invalid agent installation receipt"), secrets)

	default:
		msg := redactCloudflareText(agentclient.Message(agentRes.Status, agentRes.Data), secrets...)
		installed := false
		if st, stErr := agentclient.CloudflareCredential(ctx, agentHTTP, target.agent, plan.SecretName); stErr == nil {
			installed = statusMatchesCloudflareInstall(st, target, attempt, issued.Token.ID)
		}
		return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "failed", "run kedgr cloudflare connect --resume to reconcile attempt "+attempt.ID, cloudflareOutcome{Installed: installed}),
			errors.New(msg)
	}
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

func statusConfirmsCloudflareInstall(st api.CloudflareCredentialStatus, target cloudflareTarget, plan cloudflarePlan, attempt cloudflareAttempt, tokenID string) bool {
	return statusMatchesCloudflareInstall(st, target, attempt, tokenID) &&
		validateInstallChecksOK(tokenID, plan.Account.ID, plan.Required.ZoneIDs, st.Checks)
}

func settleLostCloudflareInstall(
	ctx context.Context,
	agentHTTP *http.Client,
	target cloudflareTarget,
	plan cloudflarePlan,
	attemptDir string,
	attempt cloudflareAttempt,
	tokenID string,
	cause error,
	secrets []string,
) (cloudflareOutcome, error) {
	fresh, err := agentclient.CloudflareCredential(ctx, agentHTTP, target.agent, plan.SecretName)
	if err == nil && statusConfirmsCloudflareInstall(fresh, target, plan, attempt, tokenID) {
		removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // The verified agent credential status determines the connected outcome.
		return cloudflareOutcome{
			State:     "connected",
			Action:    plan.Action,
			Installed: true,
			Confirmed: true,
		}, nil
	}
	installed := err == nil && statusMatchesCloudflareInstall(fresh, target, attempt, tokenID)
	return cloudflareFailureOutcome(cloudflareOutcome{}, plan.Action, "uncertain", "run kedgr cloudflare connect --resume to reconcile attempt "+attempt.ID, cloudflareOutcome{Installed: installed}),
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

func validCloudflareInstallReceipt(data []byte, attemptID, tokenID, accountID string, zoneIDs []string, prevRevision int64) bool {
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
	return validateInstallChecksOK(tokenID, accountID, zoneIDs, rcpt.Checks)
}

func validateInstallChecksOK(tokenID, accountID string, zoneIDs []string, checks []cloudflare.CapabilityCheck) bool {
	if len(checks) == 0 {
		return false
	}
	var hasVerify, hasTunnel bool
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
		default:
			return false
		}
	}
	return hasVerify && hasTunnel && len(seenZones) == len(zoneIDs)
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

func redactCloudflareText(text string, secrets ...string) string {
	expanded := make([]string, 0, len(secrets)*3)
	for _, s := range secrets {
		if s == "" {
			continue
		}
		expanded = append(expanded, s, wireSecret(s))
		if q := url.QueryEscape(s); q != s {
			expanded = append(expanded, q)
		}
	}
	return safeSecretText(text, expanded...)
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
		fmt.Fprintf(out, "The previous credential and Cloudflare tokens were left untouched. Approve %s, then check status or run kedgr cloudflare connect --resume.\n", terminalSafe(outcome.ApprovalID))
	case "connected":
		fmt.Fprintf(out, "The agent stored %s and verified its access.\n", plan.SecretName)
		if plan.Action == "migrate" || outcome.Action == "migrate" {
			fmt.Fprintln(out, "Cloudflare connected. The preexisting external token at Cloudflare was left alone and ingress resources were unchanged.")
		} else {
			fmt.Fprintln(out, "Cloudflare connected. Ingress resources were unchanged.")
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
