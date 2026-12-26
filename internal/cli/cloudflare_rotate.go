package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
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

const cloudflareRotateSyntax = "kedgr cloudflare rotate --context PROJECT/ENV [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]\n       kedgr cloudflare rotate [-e ENV] [--project PROJECT] [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]"

var errPreviousTokenNotVisible = errors.New("previous Cloudflare credential is no longer visible in this account")

func runCloudflareRotate(args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	fset := cloudflareFlagSet("rotate", &opts, errout)
	usageLine := "usage: " + cloudflareRotateSyntax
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
	fset.Visit(func(fl *flag.Flag) {
		if fl.Name == "mark-retired" {
			markRetiredVisited = true
		}
	})
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if markRetiredVisited {
		if opts.markRetired == "" || !cloudflare.ValidResourceID(opts.markRetired) {
			return refuseUsage(errout, "invalid Cloudflare token ID for --mark-retired", usageLine, false)
		}
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	target, err := resolveCloudflareTarget(ctx, "cloudflare rotate", opts)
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
		plan, outcome, err = markCloudflareRetiredWithFlags(ctx, target, opts.markRetired, opts, out, errout)
	case opts.resume:
		plan, outcome, err = resumeCloudflareRotation(ctx, target, opts, out, errout)
	default:
		plan, outcome, err = rotateCloudflare(ctx, target, opts, out, errout)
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

	writeCloudflareRotateOutcomeText(out, plan, outcome)
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	if outcome.State == "held" {
		return exitHeld
	}
	return 0
}

func retireCloudflareToken(ctx context.Context, target cloudflareTarget, status api.CloudflareCredentialStatus) error {
	_, _, err := retireCloudflareTokenWithFlags(ctx, target, status, nil, cloudflareFlags{}, io.Discard)
	return err
}

func markCloudflareRetired(ctx context.Context, target cloudflareTarget, tokenID string) error {
	_, _, err := markCloudflareRetiredWithFlags(ctx, target, tokenID, cloudflareFlags{
		confirm: target.agent.Project + "/" + target.agent.Env,
	}, io.Discard, io.Discard)
	return err
}

func checkAttemptRetirementBinding(status api.CloudflareCredentialStatus, attempt *cloudflareAttempt) error {
	if attempt == nil || status.Previous == nil {
		return nil
	}
	if isDisconnectAttempt(*attempt) {
		if status.Mode != "pending" || status.Current != nil {
			return errors.New("agent Cloudflare credential state does not match disconnect attempt")
		}
		if attempt.PreviousTokenID == "" || status.Previous.ID != attempt.PreviousTokenID {
			return errors.New("agent previous Cloudflare credential identity does not match recorded attempt")
		}
		return nil
	}
	if status.Mode != "managed" || status.Current == nil {
		return errors.New("agent Cloudflare credential state does not match rotation attempt")
	}
	if attempt.TokenID == "" || status.Current.ID != attempt.TokenID {
		return errors.New("agent current Cloudflare credential identity does not match issued replacement attempt")
	}
	if attempt.PreviousTokenID != "" && status.Previous.ID != attempt.PreviousTokenID {
		return errors.New("agent previous Cloudflare credential identity does not match recorded attempt")
	}
	if status.Current.ID == status.Previous.ID {
		return errors.New("agent current and previous Cloudflare credential identities match")
	}
	return nil
}

func recordedAccountGroupCount(p cloudflare.CredentialPolicy) int {
	acctRes := "com.cloudflare.api.account." + p.AccountID
	n := 0
	for _, pol := range p.Policies {
		if pol.Resource == acctRes {
			n += len(pol.GroupIDs)
		}
	}
	return n
}

func baseRotatePlan(target cloudflareTarget) cloudflarePlan {
	plan := cloudflarePlan{
		Action:      "rotate",
		Project:     target.agent.Project,
		Environment: target.agent.Env,
		Agent:       target.agent.Base.String(),
		SecretName:  target.status.SecretName,
		Revision:    target.status.Revision,
	}
	if target.status.Current != nil {
		plan.Account = cloudflare.Account{ID: target.status.Current.AccountID}
		plan.Policy = target.status.Current.Policy
	} else if target.status.Previous != nil {
		plan.Account = cloudflare.Account{ID: target.status.Previous.AccountID}
	}
	return plan
}

func rotateCloudflare(ctx context.Context, target cloudflareTarget, f cloudflareFlags, out, errout io.Writer) (cloudflarePlan, cloudflareOutcome, error) {
	plan := baseRotatePlan(target)
	if target.agent == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if f.confirm != "" && f.confirm != wantConfirm {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}

	st := target.status
	if st.Previous != nil || st.Mode == "pending" {
		prevID := ""
		if st.Previous != nil {
			prevID = st.Previous.ID
		}
		// Only disconnect --resume retires a detached credential.
		settle := "kedgr cloudflare rotate"
		if st.Mode == "pending" {
			settle = "kedgr cloudflare disconnect"
		}
		settle += cloudflareSelectors(target) + " --resume"
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "retirement_pending",
				fmt.Sprintf("run %s (or --mark-retired %s if already deleted)", settle, prevID),
				cloudflareOutcome{Installed: st.Current != nil, RetirementPending: true}),
			fmt.Errorf("a previous Cloudflare credential retirement is pending; run %s", settle)
	}
	if st.Mode != "managed" || st.Current == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "kedgr cloudflare connect"+cloudflareSelectors(target), cloudflareOutcome{}),
			fmt.Errorf("environment does not have an active managed Cloudflare credential; run kedgr cloudflare connect%s", cloudflareSelectors(target))
	}
	cur := st.Current
	if !cloudflare.ValidResourceID(cur.ID) || !cloudflare.ValidResourceID(cur.AccountID) {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}),
			errors.New("agent reported invalid Cloudflare credential identity")
	}

	// Check unfinished local attempts before starting a new rotation.
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	existingAttempts, err := readCloudflareAttempts(attemptDir, targetKey)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), err
	}
	if len(existingAttempts) > 0 {
		for _, existing := range existingAttempts {
			if existing.Phase == cloudflareAttemptPhaseRetired || existing.Phase == cloudflareAttemptPhaseRetireHeld {
				// Previous is nil so retirement already completed; clean up stale attempt.
				removeCloudflareAttempt(attemptDir, existing.ID) //nolint:errcheck // Authoritative agent status confirms no pending retirement.
				continue
			}
			rec, recErr := reconcileCloudflareAttemptWithFlags(ctx, target, existing, f, out, errout)
			return plan, rec, recErr
		}
	}

	// Step 2: Verify selected account accessibility and recorded resource consistency with agent dependencies.
	if st.AppliedAccountID != "" && st.AppliedAccountID != cur.AccountID {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "kedgr cloudflare connect"+cloudflareSelectors(target), cloudflareOutcome{}),
			errors.New("managed credential account conflicts with applied ingress account")
	}
	for _, reqZ := range st.RequiredZoneIDs {
		if !slices.Contains(cur.ZoneIDs, reqZ) {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "kedgr cloudflare connect"+cloudflareSelectors(target), cloudflareOutcome{}),
				fmt.Errorf("applied ingress requires a zone outside the current credential policy; run kedgr cloudflare connect%s for a policy change", cloudflareSelectors(target))
		}
	}

	mgr, err := cloudflareSessionProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), err
	}
	grant, err := mgr.Access(ctx)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), errors.New(cloudflareIncompleteSessionMessage(err))
	}
	secrets := []string{grant.AccessToken, target.agent.Token, f.confirm}

	needsDNS := len(cur.ZoneIDs) > 0
	baseScopes := []string{"account-settings.read", "account-api-tokens.write"}
	if needsDNS {
		baseScopes = append(baseScopes, "zone.read")
	}
	if missingBase := missingCloudflareScopes(grant.Scopes, baseScopes); len(missingBase) > 0 {
		recovery, scopeErr := cloudflareMissingBaseScopeGuidance(needsDNS, missingBase)
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", recovery, cloudflareOutcome{}), scopeErr
	}

	opClient := cloudflareAPIClient(rt, grant.AccessToken)
	acct, err := verifyAccessibleCloudflareAccount(ctx, opClient, cur.AccountID)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}),
			errors.New(redactCloudflareText(err.Error(), secrets...))
	}
	plan.Account = acct

	zoneNames := make(map[string]string, len(cur.ZoneIDs))
	if needsDNS {
		acctZones, zErr := opClient.Zones(ctx, cur.AccountID)
		if zErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}),
				errors.New(redactCloudflareText("Cloudflare zone lookup failed: "+zErr.Error(), secrets...))
		}
		zoneSet := make(map[string]bool, len(acctZones))
		for _, z := range acctZones {
			zoneSet[z.ID] = true
			zoneNames[z.ID] = z.Name
		}
		for _, zID := range cur.ZoneIDs {
			if !zoneSet[zID] {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "kedgr cloudflare connect"+cloudflareSelectors(target), cloudflareOutcome{}),
					fmt.Errorf("recorded Cloudflare zone is no longer accessible in this account; run kedgr cloudflare connect%s for a policy change", cloudflareSelectors(target))
			}
		}
	}

	// Step 3: Ensure the OAuth session holds all scopes needed for the recorded
	// policy before fetching the filtered permission-group catalog, then
	// re-resolve permission-group IDs and reproduce the exact recorded policy.
	wantAccessScopes := cur.AccessPermissions || recordedAccountGroupCount(cur.Policy) > 1
	requiredScopes := requiredCloudflareOAuthScopes(needsDNS, wantAccessScopes)
	missingScopes := missingCloudflareScopes(grant.Scopes, requiredScopes)
	authorizedAdditional := false
	if len(missingScopes) > 0 {
		if !cloudflareCanIncrementalAuthorize(f, out) {
			recovery, scopeErr := cloudflareMissingScopeGuidance("rotate", cloudflareSelectors(target), missingScopes)
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", recovery, cloudflareOutcome{}), scopeErr
		}
		fmt.Fprintf(out, "Rotate managed Cloudflare credential for %s:\n", terminalSafe(wantConfirm))
		fmt.Fprintf(out, "  Account:  %s (%s)\n", terminalSafe(acct.ID), terminalSafe(acct.Name))
		fmt.Fprintf(out, "  Secret:   %s\n", terminalSafe(st.SecretName))
		fmt.Fprintf(out, "  Current:  %s (%s)\n", terminalSafe(cur.ID), terminalSafe(cur.Name))
		if len(cur.ZoneIDs) > 0 {
			fmt.Fprintf(out, "  Zones:    %s\n", terminalSafe(strings.Join(cur.ZoneIDs, ", ")))
		}
		fmt.Fprintln(out, styleFor(out, true).paint(toneWarning, "Additional Cloudflare consent is required. Sign-in permissions ("+terminalSafe(strings.Join(missingScopes, ", "))+") are needed to read the permission catalog."))
		yes, cErr := cloudflareConfirmFunc(ctx, out, styleCloudflarePrompt(styleFor(out, true), "Authorize additional Cloudflare permissions? [y/N] "), wantConfirm)
		if cErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "unconfirmed", "", cloudflareOutcome{}), cErr
		}
		if !yes {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "unconfirmed", "", cloudflareOutcome{}),
				errors.New("Cloudflare rotation cancelled") //nolint:staticcheck // Cloudflare is a proper name.
		}
		if authErr := authorizeAdditionalCloudflareScopes(ctx, mgr, cloudflareSelectors(target), grant.Scopes, missingScopes, f, out, errout); authErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "run kedgr cloudflare rotate"+cloudflareSelectors(target)+" again to authorize the required permissions", cloudflareOutcome{}), authErr
		}
		grant, err = mgr.Access(ctx)
		if err != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), errors.New(cloudflareIncompleteSessionMessage(err))
		}
		secrets = append(secrets, grant.AccessToken)
		if stillMissing := missingCloudflareScopes(grant.Scopes, requiredScopes); len(stillMissing) > 0 {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "authorize the missing Cloudflare scopes ("+strings.Join(stillMissing, ", ")+") and retry", cloudflareOutcome{}),
				fmt.Errorf("Cloudflare session is still missing required permissions (%s)", strings.Join(stillMissing, ", ")) //nolint:staticcheck // Cloudflare is a proper name.
		}
		opClient = cloudflareAPIClient(rt, grant.AccessToken)
		authorizedAdditional = true
	}

	groups, err := opClient.PermissionGroups(ctx, cur.AccountID)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}),
			errors.New(redactCloudflareText("Cloudflare permission-group lookup failed: "+err.Error(), secrets...))
	}
	needsAccess := cur.Policy.HasAccessPermissions(groups)
	requiredScopes = requiredCloudflareOAuthScopes(needsDNS, needsAccess)
	missingScopes = missingCloudflareScopes(grant.Scopes, requiredScopes)
	reproduced, err := cloudflare.ResolvePolicy(cur.AccountID, cloudflare.Requirements{
		DNS:     needsDNS,
		Access:  needsAccess,
		ZoneIDs: cur.ZoneIDs,
	}, groups)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}),
			errors.New(redactCloudflareText("resolve Cloudflare rotation policy: "+err.Error(), secrets...))
	}
	if !reproduced.Equal(cur.Policy) {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "kedgr cloudflare connect"+cloudflareSelectors(target), cloudflareOutcome{}),
			fmt.Errorf("recorded Cloudflare policy differs from current permission requirements; run kedgr cloudflare connect%s for a policy change", cloudflareSelectors(target))
	}
	plan.Policy = reproduced
	plan.accessPermissions = reproduced.HasAccessPermissions(groups)
	plan.ExpiresAt = nil

	if len(missingScopes) > 0 && !cloudflareCanIncrementalAuthorize(f, out) {
		recovery, scopeErr := cloudflareMissingScopeGuidance("rotate", cloudflareSelectors(target), missingScopes)
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", recovery, cloudflareOutcome{}), scopeErr
	}

	if plan.accessPermissions {
		if recovery, missing := missingCloudflareAccessOrganization(ctx, opClient, "rotate", target, cur.AccountID); missing != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", recovery, cloudflareOutcome{Installed: true}), missing
		}
	}

	// Step 4: Show intended replacement and confirm.
	groupNames := make(map[string]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}
	resolvedGrants, _ := splitFreshGrants(formatPolicyGrants(reproduced, groupNames, zoneNames), nil)
	writeRotatePreview := func() {
		fmt.Fprintf(out, "Rotate managed Cloudflare credential for %s:\n", terminalSafe(wantConfirm))
		fmt.Fprintf(out, "  Account:  %s (%s)\n", terminalSafe(acct.ID), terminalSafe(acct.Name))
		fmt.Fprintf(out, "  Secret:   %s\n", terminalSafe(st.SecretName))
		fmt.Fprintf(out, "  Current:  %s (%s)\n", terminalSafe(cur.ID), terminalSafe(cur.Name))
		if len(cur.ZoneIDs) > 0 {
			fmt.Fprintf(out, "  Zones:    %s\n", terminalSafe(strings.Join(cur.ZoneIDs, ", ")))
		}
		if len(resolvedGrants) > 0 {
			fmt.Fprintln(out, "  Policy:")
			for _, item := range resolvedGrants {
				fmt.Fprintf(out, "    %s\n", terminalSafe(item))
			}
		}
		fmt.Fprintln(out, "  Expiry:   No scheduled expiry")
		if len(missingScopes) > 0 {
			fmt.Fprintln(out, styleFor(out, true).paint(toneWarning, "Additional Cloudflare consent is required."))
		}
	}
	if f.confirm == "" {
		if f.asJSON {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "unconfirmed", "pass --confirm "+wantConfirm, cloudflareOutcome{}),
				fmt.Errorf("noninteractive rotation requires --confirm %s", wantConfirm)
		}
		writeRotatePreview()
		prompt := fmt.Sprintf("Create replacement credential and retire %s for %s? [y/N] ", cur.ID, wantConfirm)
		yes, cErr := cloudflareConfirmFunc(ctx, out, styleCloudflarePrompt(styleFor(out, true), prompt), wantConfirm)
		if cErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "unconfirmed", "", cloudflareOutcome{}), cErr
		}
		if !yes {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "unconfirmed", "", cloudflareOutcome{}),
				errors.New("Cloudflare rotation cancelled") //nolint:staticcheck // Cloudflare is a proper name.
		}
	} else if authorizedAdditional && !f.asJSON {
		writeRotatePreview()
	}

	// Re-read target identity, admin scope, and credential state after confirmation; refuse drift.
	agentHTTP := agentclient.NewHTTPClient()
	if err := agentclient.CheckContext(ctx, agentHTTP, target.agent); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}),
			fmt.Errorf("agent identity check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	identity, err := agentclient.TokenIdentity(ctx, agentHTTP, target.agent)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}),
			fmt.Errorf("agent authentication check failed after confirmation: %w", sanitizeAgentError(target.agent, err))
	}
	if identity.Scope != "admin" {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("Cloudflare credential management requires an admin token (current token has %s scope)", identity.Scope) //nolint:staticcheck // Cloudflare is a proper name.
	}
	freshStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, st.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), err
	}
	if freshStatus.Mode != "managed" ||
		freshStatus.Revision != st.Revision ||
		freshStatus.SecretName != st.SecretName ||
		freshStatus.Current == nil ||
		freshStatus.Current.ID != cur.ID ||
		freshStatus.Previous != nil ||
		!sameSortedStrings(freshStatus.Dependencies, st.Dependencies) ||
		!sameSortedStrings(freshStatus.RequiredZoneIDs, st.RequiredZoneIDs) {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("environment credential state changed after confirmation; review and run kedgr cloudflare rotate%s again", cloudflareSelectors(target))
	}

	if len(missingScopes) > 0 {
		if !cloudflareCanIncrementalAuthorize(f, out) {
			recovery, scopeErr := cloudflareMissingScopeGuidance("rotate", cloudflareSelectors(target), missingScopes)
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", recovery, cloudflareOutcome{}), scopeErr
		}
		if authErr := authorizeAdditionalCloudflareScopes(ctx, mgr, cloudflareSelectors(target), grant.Scopes, missingScopes, f, out, errout); authErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "run kedgr cloudflare rotate"+cloudflareSelectors(target)+" again to authorize the required permissions", cloudflareOutcome{}), authErr
		}
		grant, err = mgr.Access(ctx)
		if err != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), errors.New(cloudflareIncompleteSessionMessage(err))
		}
		secrets = append(secrets, grant.AccessToken)
		if stillMissing := missingCloudflareScopes(grant.Scopes, requiredScopes); len(stillMissing) > 0 {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "authorize the missing Cloudflare scopes ("+strings.Join(stillMissing, ", ")+") and retry", cloudflareOutcome{}),
				fmt.Errorf("Cloudflare session is still missing required permissions (%s)", strings.Join(stillMissing, ", ")) //nolint:staticcheck // Cloudflare is a proper name.
		}
	}

	// Step 5: Reuse B6's issuance and single-request installation path.
	attempt, installOutcome, installErr := issueAndInstallCloudflareCredential(ctx, rt, grant.AccessToken, agentHTTP, target, targetKey, attemptDir, cloudflareIssueRequest{
		action:            "rotate",
		resumeCmd:         "kedgr cloudflare rotate" + cloudflareSelectors(target) + " --resume",
		secretName:        st.SecretName,
		accountID:         cur.AccountID,
		zoneIDs:           slices.Clone(cur.ZoneIDs),
		accessPermissions: plan.accessPermissions,
		policy:            reproduced,
		expiresAt:         nil,
		expectedRevision:  freshStatus.Revision,
		previousTokenID:   cur.ID,
		keepAttemptOnOK:   true,
	}, secrets)
	if installErr != nil || installOutcome.State == "held" {
		return plan, installOutcome, installErr
	}

	// Steps 6-9: Re-read authoritative status, verify current checks, delete previous token,
	// persist receipt synchronously, and submit finish_retirement.
	postInstallStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, st.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "retirement_pending",
				"run kedgr cloudflare rotate"+cloudflareSelectors(target)+" --resume to retire previous credential",
				cloudflareOutcome{Installed: true, RetirementPending: true}),
			errors.New("replacement credential installed, but status re-read failed before retirement")
	}
	return retireCloudflareTokenWithFlags(ctx, target, postInstallStatus, &attempt, f, out)
}

func resumeCloudflareRotation(ctx context.Context, target cloudflareTarget, f cloudflareFlags, out, errout io.Writer) (cloudflarePlan, cloudflareOutcome, error) {
	plan := baseRotatePlan(target)
	if target.agent == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	if f.confirm != "" && f.confirm != wantConfirm {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	attempts, err := readCloudflareAttempts(attemptDir, targetKey)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "failed", "", cloudflareOutcome{}), err
	}

	agentHTTP := agentclient.NewHTTPClient()
	freshStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, target.status.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "uncertain",
				"retry kedgr cloudflare rotate"+cloudflareSelectors(target)+" --resume when the agent is available",
				cloudflareOutcome{}),
			errors.New("Cloudflare credential status could not be confirmed") //nolint:staticcheck // Cloudflare is a proper name.
	}
	target.status = freshStatus
	plan = baseRotatePlan(target)

	// Reconcile any pre-retirement local attempts first (never issues a new token POST).
	var retireAttempt *cloudflareAttempt
	for i := range attempts {
		a := attempts[i]
		switch a.Phase {
		case cloudflareAttemptPhaseInstalled, cloudflareAttemptPhaseRetired, cloudflareAttemptPhaseRetireHeld:
			if freshStatus.Previous == nil {
				// Retirement already completed on the agent.
				removeCloudflareAttempt(attemptDir, a.ID) //nolint:errcheck // Authoritative agent status confirms Previous is cleared.
				continue
			}
			if bindErr := checkAttemptRetirementBinding(freshStatus, &a); bindErr != nil {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "uncertain",
						"inspect status and Cloudflare account before retrying kedgr cloudflare rotate"+cloudflareSelectors(target)+" --resume",
						cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
					bindErr
			}
			cp := a
			retireAttempt = &cp
			continue
		default:
			// Pre-install / installing / held install attempt: reconcile via B6 without creating.
			// If installation succeeded and Previous is now pending, transition straight into
			// retirement Steps 6-9 without losing the attempt or creating another token.
			if a.TokenID != "" && statusMatchesCloudflareInstall(freshStatus, target, a, a.TokenID) {
				if !statusConfirmsCloudflareAttempt(freshStatus, target, a) {
					return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "verification_failed",
							"verify the replacement credential before retiring previous credential",
							cloudflareOutcome{Installed: true, RetirementPending: freshStatus.Previous != nil}),
						errors.New("installed Cloudflare replacement failed agent verification; previous credential preserved")
				}
				if freshStatus.Previous != nil {
					if bindErr := checkAttemptRetirementBinding(freshStatus, &a); bindErr != nil {
						return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "uncertain",
								"inspect status and Cloudflare account before retrying kedgr cloudflare rotate"+cloudflareSelectors(target)+" --resume",
								cloudflareOutcome{Installed: true, RetirementPending: true}),
							bindErr
					}
					a.Phase = cloudflareAttemptPhaseInstalled
					if a.PreviousTokenID == "" {
						a.PreviousTokenID = freshStatus.Previous.ID
					}
					if wErr := cloudflareWriteAttempt(attemptDir, a); wErr != nil {
						return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "rotate", "retirement_pending",
								"run kedgr cloudflare rotate"+cloudflareSelectors(target)+" --resume",
								cloudflareOutcome{Installed: true, RetirementPending: true}),
							errors.New("record installed Cloudflare credential before retirement")
					}
					cp := a
					retireAttempt = &cp
					continue
				}
				removeCloudflareAttempt(attemptDir, a.ID) //nolint:errcheck // Verified status confirms no pending retirement.
				continue
			}
			rec, recErr := reconcileCloudflareAttemptWithFlags(ctx, target, a, f, out, errout)
			return plan, rec, recErr
		}
	}

	if freshStatus.Previous != nil {
		return retireCloudflareTokenWithFlags(ctx, target, freshStatus, retireAttempt, f, out)
	}

	installed := freshStatus.Mode == "managed" && freshStatus.Current != nil
	confirmed := installed && len(freshStatus.Checks) > 0 && allCloudflareChecksOK(freshStatus.Checks)
	state := "noop"
	if len(attempts) > 0 && confirmed {
		state = "rotated"
	}
	return plan, cloudflareOutcome{
		State:     state,
		Action:    "rotate",
		Installed: installed,
		Confirmed: confirmed,
	}, nil
}

func retireCloudflareTokenWithFlags(
	ctx context.Context,
	target cloudflareTarget,
	status api.CloudflareCredentialStatus,
	existingAttempt *cloudflareAttempt,
	f cloudflareFlags,
	out io.Writer,
) (cloudflarePlan, cloudflareOutcome, error) {
	return retireCloudflareTokenForCmd(ctx, target, status, existingAttempt, f, out, "rotate")
}

func retireCloudflareTokenForCmd(
	ctx context.Context,
	target cloudflareTarget,
	status api.CloudflareCredentialStatus,
	existingAttempt *cloudflareAttempt,
	f cloudflareFlags,
	out io.Writer,
	cmdName string,
) (cloudflarePlan, cloudflareOutcome, error) {
	if cmdName == "" {
		cmdName = "rotate"
		if status.Mode == "pending" {
			cmdName = "disconnect"
		}
	}
	doneState := "rotated"
	switch cmdName {
	case "disconnect":
		doneState = "disconnected"
	case "connect":
		doneState = "connected"
	}
	plan := baseRotatePlan(target)
	if target.agent == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	resumeCmd := "kedgr cloudflare " + cmdName + cloudflareSelectors(target) + " --resume"
	markRetiredCmd := resumeCmd
	if cmdName == "connect" {
		markRetiredCmd = "kedgr cloudflare rotate" + cloudflareSelectors(target) + " --resume"
	}
	if status.Previous == nil {
		return plan, cloudflareOutcome{
			State:     "noop",
			Action:    "retire",
			Installed: status.Current != nil,
			Confirmed: status.Current != nil && allCloudflareChecksOK(status.Checks),
		}, nil
	}
	prev := status.Previous
	if !cloudflare.ValidResourceID(prev.ID) || !cloudflare.ValidResourceID(prev.AccountID) {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "failed", "", cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New("agent reported invalid previous Cloudflare credential identity")
	}
	if cmdName == "disconnect" {
		if status.Mode != "pending" || status.Current != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
					"inspect status and Cloudflare account before retrying "+resumeCmd,
					cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
				errors.New("agent Cloudflare credential state does not match disconnect attempt")
		}
	} else {
		if status.Mode != "managed" || status.Current == nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
					"inspect status and Cloudflare account before retrying "+resumeCmd,
					cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
				errors.New("agent Cloudflare credential state does not match rotation attempt")
		}
		if !cloudflare.ValidResourceID(status.Current.ID) {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "failed", "", cloudflareOutcome{RetirementPending: true}),
				errors.New("agent reported invalid current Cloudflare credential identity")
		}
		if status.Current.ID == prev.ID {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "refused", "", cloudflareOutcome{Installed: true, RetirementPending: true}),
				errors.New("refusing to retire Cloudflare credential because current and previous token IDs match")
		}
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "failed", "", cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}), err
	}
	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	secrets := []string{target.agent.Token, f.confirm}

	// Load matching local retirement attempt if not supplied by caller.
	attempt := existingAttempt
	if attempt == nil {
		if rows, rErr := readCloudflareAttempts(attemptDir, targetKey); rErr == nil {
			for i := range rows {
				if rows[i].DeletedTokenID == prev.ID || rows[i].PreviousTokenID == prev.ID {
					cp := rows[i]
					attempt = &cp
					break
				}
			}
		}
	}

	// Bind retirement to the recorded replacement and previous IDs whenever an initiating
	// attempt exists; never authorize deletion on a reversed or mismatched readback.
	if bindErr := checkAttemptRetirementBinding(status, attempt); bindErr != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
				"inspect status and Cloudflare account before retrying "+resumeCmd,
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			bindErr
	}

	agentHTTP := agentclient.NewHTTPClient()
	knownRetireApID := ""
	if attempt != nil {
		knownRetireApID = attempt.RetireApprovalID
	}

	// Inspect the full approvals inventory for any pending, approved, or unresolved
	// finish_retirement approval before deleting or resubmitting.
	approvals, err := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
				"retry "+resumeCmd+" when the agent approval inventory is available",
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true, ApprovalID: knownRetireApID}),
			errors.New("agent approval inventory could not be read")
	}
	matchedAp, ambiguous := findRetireApproval(approvals, status.SecretName, prev.ID, knownRetireApID)
	if ambiguous {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
				fmt.Sprintf("inspect approvals for %s before retrying %s", wantConfirm, resumeCmd),
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true, ApprovalID: knownRetireApID}),
			errors.New("agent approval inventory returned conflicting or unresolved retirement approval records")
	}
	if matchedAp != nil {
		if !validSafeApprovalID(matchedAp.ID, secrets) {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
					fmt.Sprintf("inspect approvals for %s before retrying", wantConfirm),
					cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
				errors.New("agent approval inventory returned an invalid approval identifier")
		}
		if !validApprovalStatus(matchedAp.Status) {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
					fmt.Sprintf("inspect approvals for %s before retrying", wantConfirm),
					cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
				errors.New("agent approval inventory returned an unrecognized approval status")
		}
		switch matchedAp.Status {
		case "pending":
			return plan, cloudflareOutcome{
				State:             "held",
				Action:            "retire",
				Installed:         status.Current != nil,
				Confirmed:         status.Current != nil && allCloudflareChecksOK(status.Checks),
				RetirementPending: true,
				ApprovalID:        matchedAp.ID,
				Recovery:          fmt.Sprintf("approve %s and run %s", matchedAp.ID, resumeCmd),
			}, nil
		case "approved":
			reread, rErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, status.SecretName)
			if rErr != nil {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
						"retry "+resumeCmd,
						cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true, ApprovalID: matchedAp.ID}),
					errors.New("Cloudflare credential status could not be confirmed after retirement approval") //nolint:staticcheck // Cloudflare is a proper name.
			}
			if reread.Previous == nil {
				if attempt != nil {
					removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Authoritative status confirms retirement finished.
				}
				return plan, cloudflareOutcome{
					State:     doneState,
					Action:    cmdName,
					Installed: reread.Current != nil,
					Confirmed: reread.Current != nil && allCloudflareChecksOK(reread.Checks),
				}, nil
			}
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
					fmt.Sprintf("approval %s is marked approved but previous credential %s is still present; retry %s", matchedAp.ID, prev.ID, resumeCmd),
					cloudflareOutcome{Installed: reread.Current != nil, RetirementPending: true, ApprovalID: matchedAp.ID}),
				errors.New("retirement approval is marked approved, but previous credential is still recorded on agent")
		case "failed", "rejected", "expired":
			reread, rErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, status.SecretName)
			if rErr != nil {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
						"retry "+resumeCmd,
						cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
					errors.New("Cloudflare credential status could not be confirmed after terminal retirement approval") //nolint:staticcheck // Cloudflare is a proper name.
			}
			if reread.Previous == nil {
				if attempt != nil {
					removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Authoritative status confirms retirement finished.
				}
				return plan, cloudflareOutcome{
					State:     doneState,
					Action:    cmdName,
					Installed: reread.Current != nil,
					Confirmed: reread.Current != nil && allCloudflareChecksOK(reread.Checks),
				}, nil
			}
			status = reread
		}
	}

	// If a verified local provider deletion receipt already exists for this exact previous ID,
	// NEVER issue another DELETE — submit finish_retirement directly using the receipt.
	if attempt != nil && attempt.DeletedTokenID == prev.ID {
		return submitFinishRetirementForCmd(ctx, agentHTTP, target, status, attemptDir, attempt, prev.ID, false, secrets, cmdName)
	}

	// Step 6: Fetch the previous ID through the correct account, verify managed origin and provenance.
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
			"sign in with kedgr cloudflare login and run "+resumeCmd,
			cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}), err
	}
	grant, err := mgr.Access(ctx)
	if err != nil {
		msg := cloudflareIncompleteSessionMessage(err)
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending", msg,
			cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}), errors.New(msg)
	}
	secrets = append(secrets, grant.AccessToken)
	if !slices.Contains(grant.Scopes, "account-api-tokens.write") {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
				"run kedgr cloudflare login with token provisioning permissions, then "+resumeCmd,
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New("Cloudflare session is missing account-api-tokens.write to retire previous token") //nolint:staticcheck // Cloudflare is a proper name.
	}

	opClient := cloudflareAPIClient(rt, grant.AccessToken)
	if _, err := verifyAccessibleCloudflareAccount(ctx, opClient, prev.AccountID); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
				"verify Cloudflare account access and retry "+resumeCmd,
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New(redactCloudflareText(err.Error(), secrets...))
	}

	if err := verifyManagedPreviousTokenForDeletion(ctx, opClient, prev); err != nil {
		if errors.Is(err, errPreviousTokenNotVisible) {
			if !f.asJSON {
				fmt.Fprintln(out, "The previous credential is no longer visible in this account.")
				fmt.Fprintln(out, "Cloudflare may restrict which credentials you can see.")
				fmt.Fprintln(out, "Verify its retirement in Cloudflare before clearing Kedgr's record.")
				fmt.Fprintf(out, "Run: %s --mark-retired %s\n", markRetiredCmd, prev.ID)
			}
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "previous_not_visible",
					fmt.Sprintf("verify retirement in Cloudflare, then run %s --mark-retired %s", markRetiredCmd, prev.ID),
					cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
				errPreviousTokenNotVisible
		}
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
				"inspect Cloudflare account "+prev.AccountID+" and retry "+resumeCmd,
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New(redactCloudflareText(err.Error(), secrets...))
	}

	// Step 7: Re-read the agent's current identity, previous ID, revision, and current credential
	// checks IMMEDIATELY BEFORE provider deletion.
	freshStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, status.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
				"retry "+resumeCmd,
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New("Cloudflare credential status re-read failed before previous-token deletion") //nolint:staticcheck // Cloudflare is a proper name.
	}
	if freshStatus.Revision != status.Revision ||
		freshStatus.Previous == nil ||
		freshStatus.Previous.ID != prev.ID ||
		freshStatus.Previous.AccountID != prev.AccountID {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "refused",
				"inspect status and retry "+resumeCmd,
				cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: freshStatus.Previous != nil}),
			errors.New("agent credential state changed before previous-token deletion")
	}
	if bindErr := checkAttemptRetirementBinding(freshStatus, attempt); bindErr != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "uncertain",
				"inspect status and Cloudflare account before retrying "+resumeCmd,
				cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: freshStatus.Previous != nil}),
			bindErr
	}
	if status.Mode == "pending" {
		if freshStatus.Mode != "pending" || freshStatus.Current != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "refused",
					"inspect status and retry "+resumeCmd,
					cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
				errors.New("detached Cloudflare credential state changed before previous-token deletion")
		}
	}
	if status.Mode == "managed" {
		if freshStatus.Mode != "managed" ||
			freshStatus.Current == nil ||
			freshStatus.Current.ID != status.Current.ID ||
			freshStatus.Current.ID == prev.ID {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "refused",
					"inspect status and retry "+resumeCmd,
					cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
				errors.New("active Cloudflare credential identity changed before previous-token deletion")
		}
		if !validateInstallChecksOK(freshStatus.Current.ID, freshStatus.Current.AccountID, freshStatus.Current.ZoneIDs, freshStatus.Current.AccessPermissions, freshStatus.Checks) {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "verification_failed",
					"verify replacement credential before retiring "+prev.ID,
					cloudflareOutcome{Installed: true, RetirementPending: true}),
				errors.New("replacement Cloudflare credential failed agent verification; refusing to delete previous token")
		}
	}
	status = freshStatus

	// Ensure a durable local attempt record exists so the provider deletion receipt can be
	// persisted synchronously immediately after DELETE.
	if attempt == nil {
		newID, idErr := newCloudflareAttemptID()
		if idErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
				"retry "+resumeCmd,
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}), idErr
		}
		curID := ""
		var curPolicy cloudflare.CredentialPolicy
		phase := cloudflareAttemptPhaseInstalled
		if status.Current != nil {
			curID = status.Current.ID
			curPolicy = status.Current.Policy
		} else {
			phase = cloudflareAttemptPhaseDetached
		}
		a := cloudflareAttempt{
			Version:          cloudflareAttemptVersion,
			ID:               newID,
			Action:           cmdName,
			Phase:            phase,
			ClientID:         rt.ClientID,
			TargetKey:        targetKey,
			Project:          target.agent.Project,
			Environment:      target.agent.Env,
			SecretName:       status.SecretName,
			Name:             prev.Name,
			AccountID:        prev.AccountID,
			TokenID:          curID,
			PreviousTokenID:  prev.ID,
			ExpectedRevision: status.Revision,
			Policy:           curPolicy,
			StartedAt:        time.Now().UTC(),
		}
		if wErr := cloudflareWriteAttempt(attemptDir, a); wErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
					"retry "+resumeCmd,
					cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
				errors.New("save local retirement attempt before deleting previous token")
		}
		attempt = &a
	}

	// Step 8: Delete the previous token and synchronously persist its non-secret deletion receipt.
	if err := opClient.DeleteAccountToken(ctx, prev.AccountID, prev.ID); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
				"run "+resumeCmd+" to retry retiring "+prev.ID,
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New(redactCloudflareText("delete previous Cloudflare token: "+err.Error(), secrets...))
	}

	attempt.PreviousTokenID = prev.ID
	attempt.DeletedTokenID = prev.ID
	attempt.Phase = cloudflareAttemptPhaseRetired
	if err := cloudflareWriteAttempt(attemptDir, *attempt); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "retire", "retirement_pending",
				"previous token deleted at Cloudflare; run "+markRetiredCmd+" --mark-retired "+prev.ID+" to clear agent record",
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New("persist Cloudflare deletion receipt before finish_retirement")
	}

	// Step 9: Submit finish_retirement through the authorized secret route.
	return submitFinishRetirementForCmd(ctx, agentHTTP, target, status, attemptDir, attempt, prev.ID, false, secrets, cmdName)
}

func markCloudflareRetiredWithFlags(
	ctx context.Context,
	target cloudflareTarget,
	tokenID string,
	f cloudflareFlags,
	out, errout io.Writer,
) (cloudflarePlan, cloudflareOutcome, error) {
	return markCloudflareRetiredForCmd(ctx, target, tokenID, f, out, errout, "rotate")
}

func markCloudflareRetiredForCmd(
	ctx context.Context,
	target cloudflareTarget,
	tokenID string,
	f cloudflareFlags,
	out, errout io.Writer,
	cmdName string,
) (cloudflarePlan, cloudflareOutcome, error) {
	if cmdName == "" {
		cmdName = "rotate"
	}
	_ = errout
	plan := baseRotatePlan(target)
	if target.agent == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "failed", "", cloudflareOutcome{}), errors.New("agent target required")
	}
	if !cloudflare.ValidResourceID(tokenID) {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{}),
			errors.New("invalid Cloudflare token ID for --mark-retired")
	}
	wantConfirm := target.agent.Project + "/" + target.agent.Env
	resumeCmd := "kedgr cloudflare " + cmdName + cloudflareSelectors(target) + " --resume"
	if f.confirm != "" && f.confirm != wantConfirm {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{}),
			fmt.Errorf("--confirm does not match selected target %s", wantConfirm)
	}

	agentHTTP := agentclient.NewHTTPClient()
	freshStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, target.status.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "failed", "", cloudflareOutcome{}), err
	}
	target.status = freshStatus
	plan = baseRotatePlan(target)

	if freshStatus.Current != nil && freshStatus.Current.ID == tokenID {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{Installed: true, RetirementPending: freshStatus.Previous != nil}),
			errors.New("refusing to mark the active Cloudflare credential as retired")
	}
	if freshStatus.Previous == nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{Installed: freshStatus.Current != nil}),
			errors.New("no previous Cloudflare credential is pending retirement on this environment")
	}
	prev := freshStatus.Previous
	if prev.ID != tokenID {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
			errors.New("token ID does not match the environment's previous Cloudflare credential")
	}
	if freshStatus.Mode == "managed" {
		if freshStatus.Current == nil || !validateInstallChecksOK(freshStatus.Current.ID, freshStatus.Current.AccountID, freshStatus.Current.ZoneIDs, freshStatus.Current.AccessPermissions, freshStatus.Checks) {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "verification_failed",
					"verify replacement credential before clearing previous credential",
					cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
				errors.New("replacement Cloudflare credential failed agent verification; refusing to clear previous credential")
		}
	}

	// Check existing retirement approvals so repeating --mark-retired while an acknowledgement
	// is already pending never creates a duplicate approval.
	approvals, err := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "uncertain",
				"retry "+resumeCmd+" --mark-retired "+prev.ID+" when the agent approval inventory is available",
				cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
			errors.New("agent approval inventory could not be read")
	}
	matchedAp, ambiguous := findRetireApproval(approvals, freshStatus.SecretName, prev.ID, "")
	if ambiguous {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "uncertain",
				fmt.Sprintf("inspect approvals for %s before retrying", wantConfirm),
				cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
			errors.New("agent approval inventory returned conflicting or unresolved retirement approval records")
	}
	if matchedAp != nil {
		baseSecrets := []string{target.agent.Token, f.confirm}
		if !validSafeApprovalID(matchedAp.ID, baseSecrets) || !validApprovalStatus(matchedAp.Status) {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "uncertain",
					fmt.Sprintf("inspect approvals for %s before retrying", wantConfirm),
					cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
				errors.New("agent approval inventory returned an invalid retirement approval record")
		}
		switch matchedAp.Status {
		case "pending":
			return plan, cloudflareOutcome{
				State:             "held",
				Action:            "mark_retired",
				Installed:         freshStatus.Current != nil,
				Confirmed:         freshStatus.Current != nil && allCloudflareChecksOK(freshStatus.Checks),
				RetirementPending: true,
				ApprovalID:        matchedAp.ID,
				Recovery:          fmt.Sprintf("approve %s and run %s", matchedAp.ID, resumeCmd),
			}, nil
		case "approved":
			reread, rErr := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, freshStatus.SecretName)
			if rErr == nil && reread.Previous == nil {
				return plan, cloudflareOutcome{
					State:     "retired",
					Action:    "mark_retired",
					Installed: reread.Current != nil,
					Confirmed: reread.Current != nil && allCloudflareChecksOK(reread.Checks),
				}, nil
			}
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "uncertain",
					fmt.Sprintf("approval %s is marked approved but previous credential %s is still present; retry %s", matchedAp.ID, prev.ID, resumeCmd),
					cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true, ApprovalID: matchedAp.ID}),
				errors.New("retirement approval is marked approved, but previous credential is still recorded on agent")
		}
	}

	// Verify the existing account is accessible and no longer shows tokenID through a
	// successful inventory and lookup path (outage, malformed inventory, or wrong account refuse).
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "failed", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}), err
	}
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "failed", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}), err
	}
	grant, err := mgr.Access(ctx)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "failed", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
			errors.New(cloudflareIncompleteSessionMessage(err))
	}
	secrets := []string{grant.AccessToken, target.agent.Token, f.confirm}
	if !slices.Contains(grant.Scopes, "account-api-tokens.write") {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "kedgr cloudflare login", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
			errors.New("Cloudflare session is missing account-api-tokens.write to verify token absence") //nolint:staticcheck // Cloudflare is a proper name.
	}

	opClient := cloudflareAPIClient(rt, grant.AccessToken)
	if _, err := verifyAccessibleCloudflareAccount(ctx, opClient, prev.AccountID); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
			errors.New(redactCloudflareText(err.Error(), secrets...))
	}
	if err := verifyTokenAbsentInAccount(ctx, opClient, prev.AccountID, prev.ID); err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
			errors.New(redactCloudflareText(err.Error(), secrets...))
	}

	// Require explicit affirmative confirmation naming the environment.
	if f.confirm == "" {
		if f.asJSON {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "unconfirmed", "pass --confirm "+wantConfirm, cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
				fmt.Errorf("noninteractive --mark-retired requires --confirm %s", wantConfirm)
		}
		fmt.Fprintf(out, "You are attesting that previous Cloudflare credential %s in account %s is already retired.\n", prev.ID, prev.AccountID)
		fmt.Fprintln(out, "Kedgr will clear the previous credential record on the agent without calling Cloudflare DELETE.")
		prompt := fmt.Sprintf("Mark previous Cloudflare credential %s as retired for %s? [y/N] ", prev.ID, wantConfirm)
		yes, cErr := cloudflareConfirmFunc(ctx, out, prompt, wantConfirm)
		if cErr != nil {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "unconfirmed", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}), cErr
		}
		if !yes {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "unconfirmed", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}),
				errors.New("Cloudflare retirement acknowledgement cancelled") //nolint:staticcheck // Cloudflare is a proper name.
		}
	}

	// Re-read authoritative agent status after confirmation to refuse revision/previous drift.
	confirmedStatus, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, freshStatus.SecretName)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "failed", "", cloudflareOutcome{Installed: freshStatus.Current != nil, RetirementPending: true}), err
	}
	if confirmedStatus.Revision != freshStatus.Revision || confirmedStatus.Previous == nil || confirmedStatus.Previous.ID != prev.ID {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, "mark_retired", "refused", "", cloudflareOutcome{Installed: confirmedStatus.Current != nil, RetirementPending: confirmedStatus.Previous != nil}),
			errors.New("environment credential state changed after confirmation")
	}

	targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
	var matchingAttempt *cloudflareAttempt
	if rows, rErr := readCloudflareAttempts(attemptDir, targetKey); rErr == nil {
		for i := range rows {
			if rows[i].PreviousTokenID == prev.ID || rows[i].DeletedTokenID == prev.ID {
				cp := rows[i]
				matchingAttempt = &cp
				break
			}
		}
	}

	return submitFinishRetirementForCmd(ctx, agentHTTP, target, confirmedStatus, attemptDir, matchingAttempt, prev.ID, true, secrets, cmdName)
}

func submitFinishRetirementForCmd(
	ctx context.Context,
	agentHTTP *http.Client,
	target cloudflareTarget,
	status api.CloudflareCredentialStatus,
	attemptDir string,
	attempt *cloudflareAttempt,
	retireID string,
	markRetired bool,
	secrets []string,
	cmdName string,
) (cloudflarePlan, cloudflareOutcome, error) {
	if cmdName == "" {
		cmdName = "rotate"
	}
	plan := baseRotatePlan(target)
	resumeCmd := "kedgr cloudflare " + cmdName + cloudflareSelectors(target) + " --resume"
	action := "retire"
	if markRetired {
		action = "mark_retired"
	}

	expectedRev := status.Revision
	secretName := status.SecretName
	reqBody := api.SecretRequest{
		Name: &secretName,
		Cloudflare: &api.CloudflareSecretChange{
			Action:           "finish_retirement",
			ExpectedRevision: &expectedRev,
			RetireID:         retireID,
			MarkRetired:      markRetired,
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, action, "failed", "", cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			errors.New("encode Cloudflare finish_retirement request")
	}

	endpoint := agentURL(target.agent.Base, target.agent.Prefix, "secrets")
	agentRes, sendErr := askAgent(ctx, agentHTTP, endpoint, target.agent.Token, http.MethodPost, payload)
	if sendErr != nil {
		return settleLostFinishRetirement(ctx, agentHTTP, target, status, attemptDir, attempt, action, sendErr, secrets, cmdName)
	}

	switch agentRes.Status {
	case http.StatusAccepted:
		held, ok := decodeCloudflareRetireHeld(agentRes.Data, secretName, retireID, markRetired, secrets)
		if !ok {
			return plan, cloudflareFailureOutcome(cloudflareOutcome{}, action, "uncertain",
					"run "+resumeCmd+" to reconcile retirement",
					cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
				errors.New("invalid agent retirement approval response")
		}
		if attempt != nil {
			attempt.RetireApprovalID = held.ID
			attempt.Phase = cloudflareAttemptPhaseRetireHeld
			if wErr := cloudflareWriteAttempt(attemptDir, *attempt); wErr != nil {
				return plan, cloudflareFailureOutcome(cloudflareOutcome{}, action, "uncertain",
						fmt.Sprintf("approve %s and run %s", held.ID, resumeCmd),
						cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true, ApprovalID: held.ID}),
					errors.New("record Cloudflare retirement approval ID")
			}
		}
		return plan, cloudflareOutcome{
			State:             "held",
			Action:            action,
			Installed:         status.Current != nil,
			Confirmed:         status.Current != nil && allCloudflareChecksOK(status.Checks),
			RetirementPending: true,
			ApprovalID:        held.ID,
			Recovery:          fmt.Sprintf("approve %s and run %s", held.ID, resumeCmd),
		}, nil

	case http.StatusOK:
		if validCloudflareRetireReceipt(agentRes.Data, retireID, status.Revision) {
			if attempt != nil {
				removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Verified finish_retirement receipt determines completion.
			}
			doneState := "rotated"
			switch {
			case markRetired:
				doneState = "retired"
			case status.Current == nil:
				doneState = "disconnected"
			case cmdName == "connect":
				doneState = "connected"
			}
			return plan, cloudflareOutcome{
				State:     doneState,
				Action:    action,
				Installed: status.Current != nil,
				Confirmed: status.Current != nil && allCloudflareChecksOK(status.Checks),
			}, nil
		}
		return settleLostFinishRetirement(ctx, agentHTTP, target, status, attemptDir, attempt, action, errors.New("invalid agent finish_retirement receipt"), secrets, cmdName)

	default:
		return plan, cloudflareFailureOutcome(cloudflareOutcome{}, action, "retirement_pending",
				"run "+resumeCmd+" to retry retirement acknowledgement",
				cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
			fmt.Errorf("the agent refused the Cloudflare retirement acknowledgement (HTTP %d)", agentRes.Status)
	}
}

func settleLostFinishRetirement(
	ctx context.Context,
	agentHTTP *http.Client,
	target cloudflareTarget,
	status api.CloudflareCredentialStatus,
	attemptDir string,
	attempt *cloudflareAttempt,
	action string,
	cause error,
	secrets []string,
	cmdName string,
) (cloudflarePlan, cloudflareOutcome, error) {
	if cmdName == "" {
		cmdName = "rotate"
	}
	plan := baseRotatePlan(target)
	resumeCmd := "kedgr cloudflare " + cmdName + cloudflareSelectors(target) + " --resume"
	fresh, err := fetchAuthoritativeCloudflareStatus(ctx, agentHTTP, target, status.SecretName)
	if err == nil && fresh.Previous == nil && fresh.Revision > status.Revision {
		if status.Current == nil || (fresh.Current != nil && fresh.Current.ID == status.Current.ID) {
			if attempt != nil {
				removeCloudflareAttempt(attemptDir, attempt.ID) //nolint:errcheck // Authoritative status confirms Previous is cleared.
			}
			doneState := "rotated"
			switch {
			case action == "mark_retired":
				doneState = "retired"
			case fresh.Current == nil:
				doneState = "disconnected"
			case cmdName == "connect":
				doneState = "connected"
			}
			return plan, cloudflareOutcome{
				State:     doneState,
				Action:    action,
				Installed: fresh.Current != nil,
				Confirmed: fresh.Current != nil && allCloudflareChecksOK(fresh.Checks),
			}, nil
		}
	}
	return plan, cloudflareFailureOutcome(cloudflareOutcome{}, action, "uncertain",
			"run "+resumeCmd+" to reconcile retirement",
			cloudflareOutcome{Installed: status.Current != nil, RetirementPending: true}),
		errors.New(redactCloudflareText("Cloudflare retirement acknowledgement outcome is uncertain: "+cause.Error(), secrets...))
}

func verifyAccessibleCloudflareAccount(ctx context.Context, opClient *cloudflare.Client, accountID string) (cloudflare.Account, error) {
	accounts, err := opClient.Accounts(ctx)
	if err != nil {
		return cloudflare.Account{}, fmt.Errorf("Cloudflare account lookup failed: %w", err) //nolint:staticcheck // Cloudflare is a proper name.
	}
	for _, a := range accounts {
		if a.ID == accountID {
			return a, nil
		}
	}
	return cloudflare.Account{}, fmt.Errorf("Cloudflare account %s is not accessible in the current OAuth session", accountID) //nolint:staticcheck // Cloudflare is a proper name.
}

func verifyManagedPreviousTokenForDeletion(ctx context.Context, opClient *cloudflare.Client, prev *api.CloudflareTokenMetadata) error {
	if prev == nil || prev.ClientID == "" {
		return errors.New("previous Cloudflare credential lacks managed origin metadata")
	}
	allTokens, err := opClient.AccountTokens(ctx, prev.AccountID)
	if err != nil {
		return fmt.Errorf("unable to list tokens in Cloudflare account %s: %w", prev.AccountID, err)
	}
	var (
		listed      cloudflare.AccountToken
		foundListed bool
	)
	for _, tok := range allTokens {
		if tok.ID == prev.ID {
			if foundListed {
				return errors.New("duplicate previous token ID in Cloudflare token inventory")
			}
			listed = tok
			foundListed = true
		}
	}
	if !foundListed {
		// Cross-check direct lookup: only report not-visible when direct lookup returns HTTP 404
		// alongside the complete inventory that omitted the token.
		_, getErr := opClient.AccountToken(ctx, prev.AccountID, prev.ID)
		if getErr == nil {
			return errors.New("previous token was absent from inventory but returned by direct lookup")
		}
		var apiErr *cloudflare.APIError
		if !errors.As(getErr, &apiErr) || apiErr.Status != http.StatusNotFound {
			return fmt.Errorf("unable to verify previous token %s in Cloudflare account %s: %w", prev.ID, prev.AccountID, getErr)
		}
		return errPreviousTokenNotVisible
	}

	detail, err := opClient.AccountToken(ctx, prev.AccountID, prev.ID)
	if err != nil {
		return fmt.Errorf("unable to inspect previous token %s in Cloudflare account %s: %w", prev.ID, prev.AccountID, err)
	}
	if ok, reason := cloudflareListingMatchesDetail(listed, detail); !ok {
		return fmt.Errorf("refusing to delete previous token %s: %s", prev.ID, reason)
	}
	if detail.ID != prev.ID || detail.Name != prev.Name || detail.Policy.AccountID != prev.AccountID {
		return errors.New("previous Cloudflare token identity does not match agent metadata")
	}
	if detail.ProvisionerID == "" || detail.ProvisionerID != prev.ClientID {
		return errors.New("previous Cloudflare token provenance does not match managed OAuth client")
	}
	return nil
}

func verifyTokenAbsentInAccount(ctx context.Context, opClient *cloudflare.Client, accountID, tokenID string) error {
	allTokens, err := opClient.AccountTokens(ctx, accountID)
	if err != nil {
		return fmt.Errorf("Cloudflare token inventory could not be verified: %w", err) //nolint:staticcheck // Cloudflare is a proper name.
	}
	for _, tok := range allTokens {
		if tok.ID == tokenID {
			return fmt.Errorf("previous Cloudflare credential %s is still visible in account %s; retire it with --resume instead of --mark-retired", tokenID, accountID)
		}
	}
	_, getErr := opClient.AccountToken(ctx, accountID, tokenID)
	if getErr == nil {
		return fmt.Errorf("previous Cloudflare credential %s is still present in account %s; retire it with --resume instead of --mark-retired", tokenID, accountID)
	}
	var apiErr *cloudflare.APIError
	if !errors.As(getErr, &apiErr) || apiErr.Status != http.StatusNotFound {
		return fmt.Errorf("Cloudflare token lookup could not confirm absence of %s: %w", tokenID, getErr) //nolint:staticcheck // Cloudflare is a proper name.
	}
	return nil
}

func findRetireApproval(approvals []api.ApprovalInfo, secretName, retireID, knownApID string) (matched *api.ApprovalInfo, ambiguous bool) {
	var (
		knownRow   *api.ApprovalInfo
		pending    []*api.ApprovalInfo
		approved   []*api.ApprovalInfo
		terminal   []*api.ApprovalInfo
		unresolved bool
	)
	for i := range approvals {
		row := &approvals[i]
		canCarry := approvalCanCarryCloudflareInstall(row.Kind)
		if knownApID != "" && row.ID == knownApID {
			if knownRow != nil || !canCarry {
				return nil, true
			}
			if len(row.Plan) > 0 {
				var sp api.SecretPlan
				if err := strictjson.Unmarshal(row.Plan, &sp); err != nil || !approvalPlanMatchesRetire(sp, secretName, retireID) {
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
			if sp.Cloudflare == nil || sp.Cloudflare.Action != "finish_retirement" {
				continue
			}
			if sp.Cloudflare.RetireID == "" && (sp.Name == "" || sp.Name == secretName) {
				unresolved = true
				continue
			}
			if sp.Cloudflare.RetireID != retireID {
				continue
			}
			if !approvalPlanMatchesRetire(sp, secretName, retireID) {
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

func approvalPlanMatchesRetire(sp api.SecretPlan, secretName, retireID string) bool {
	if sp.Cloudflare == nil {
		return false
	}
	cf := sp.Cloudflare
	if cf.Action != "finish_retirement" || cf.RetireID != retireID || cf.MarkRetired == nil {
		return false
	}
	if sp.Name != "" && secretName != "" && sp.Name != secretName {
		return false
	}
	return true
}

func decodeCloudflareRetireHeld(data []byte, secretName, retireID string, markRetired bool, secrets []string) (api.ApprovalHeld, bool) {
	var h api.ApprovalHeld
	if err := strictjson.Unmarshal(data, &h); err != nil {
		return api.ApprovalHeld{}, false
	}
	if !validSafeApprovalID(h.ID, secrets) || h.Expires.IsZero() || len(h.Plan) == 0 {
		return api.ApprovalHeld{}, false
	}
	var sp api.SecretPlan
	if err := strictjson.Unmarshal(h.Plan, &sp); err != nil {
		return api.ApprovalHeld{}, false
	}
	if !approvalPlanMatchesRetire(sp, secretName, retireID) || *sp.Cloudflare.MarkRetired != markRetired {
		return api.ApprovalHeld{}, false
	}
	return h, true
}

func validCloudflareRetireReceipt(data []byte, retireID string, prevRevision int64) bool {
	var reply api.SecretSetResult
	if err := strictjson.Unmarshal(data, &reply); err != nil {
		return false
	}
	if !reply.OK || reply.Cloudflare == nil {
		return false
	}
	rcpt := reply.Cloudflare
	return rcpt.TokenID == retireID && rcpt.Revision > prevRevision
}

func writeCloudflareRotateOutcomeText(out io.Writer, plan cloudflarePlan, outcome cloudflareOutcome) {
	switch outcome.State {
	case "noop":
		fmt.Fprintf(out, "No unfinished Cloudflare rotation or retirement for %s/%s.\n", plan.Project, plan.Environment)
	case "rotated":
		fmt.Fprintf(out, "Rotated Cloudflare credential %s for %s/%s and retired the previous token.\n", plan.SecretName, plan.Project, plan.Environment)
	case "retired":
		fmt.Fprintf(out, "Cleared previous Cloudflare credential retirement record for %s/%s.\n", plan.Project, plan.Environment)
	case "closed":
		fmt.Fprintln(out, "Closed unfinished Cloudflare attempt without deleting any provider token.")
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Recovery: %s\n", terminalSafe(outcome.Recovery))
		}
	case "held":
		fmt.Fprintf(out, "held for approval: %s\n", terminalSafe(outcome.ApprovalID))
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Next: %s\n", terminalSafe(outcome.Recovery))
		}
	case "previous_not_visible":
		// Already printed the exact visibility guidance before returning.
	default:
		if outcome.Recovery != "" {
			fmt.Fprintf(out, "Recovery: %s\n", terminalSafe(outcome.Recovery))
		}
	}
}
