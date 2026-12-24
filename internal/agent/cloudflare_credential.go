package agent

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
)

const (
	cloudflareCheckTimeout     = 10 * time.Second
	maxCloudflareIDLen         = 128
	maxCloudflareTokenNameLen  = 120
	maxCloudflareSecretNameLen = 256
	maxCloudflareMetadataBytes = 64 * 1024
)

func (rt *routeRuntime) handleCloudflareCredential(call routeCall) {
	w, r, d := call.w, call.r, rt.d
	ctx := r.Context()

	queryName, err := parseCloudflareCredentialQuery(r.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request")
		return
	}

	cred, err := d.Store.CloudflareCredential(ctx)
	if err != nil {
		operationError(w, err)
		return
	}
	deps, requiredZones, ingress, secretMap, err := cloudflareDependencies(ctx, d.Store)
	if err != nil {
		operationError(w, err)
		return
	}

	appliedAccountID := ""
	if ingress != nil {
		appliedAccountID = ingress.AccountID
	}
	var keptTunnel *api.CloudflareKeptTunnel
	if kept, kErr := d.Store.KeptTunnel(ctx); kErr == nil && kept.TunnelID != "" && kept.TunnelName != "" {
		keptTunnel = &api.CloudflareKeptTunnel{
			ID:   kept.TunnelID,
			Name: kept.TunnelName,
		}
	}
	accessOutstanding := slices.Contains(deps, "access")
	status := api.CloudflareCredentialStatus{
		Project:           rt.c.Project,
		Environment:       rt.c.Environment,
		AppliedAccountID:  appliedAccountID,
		Revision:          cred.Revision,
		AttemptID:         cred.AttemptID,
		Current:           tokenMetadataFromState(cred.Current),
		Previous:          tokenMetadataFromState(cred.Previous),
		Dependencies:      deps,
		RequiredZoneIDs:   requiredZones,
		AccessOutstanding: accessOutstanding,
		KeptTunnel:        keptTunnel,
	}

	switch {
	case cred.Current != nil:
		status.Mode = "managed"
		status.SecretName = cred.SecretName
		tunnelName := ""
		if ingress != nil {
			tunnelName = ingress.TunnelName
		}
		checks, allOK, hardFail := rt.probeStoredManagedCredential(ctx, cred.SecretName, *cred.Current, tunnelName)
		status.Checks = checks
		switch {
		case allOK && cred.Previous != nil:
			status.ActionRequired = "retire_previous"
		case !allOK && cred.Previous != nil:
			status.ActionRequired = "verify_replacement"
		case !allOK && hardFail:
			status.ActionRequired = "reinstall"
		}
	case cred.Previous != nil:
		status.Mode = "pending"
		status.SecretName = cred.SecretName
		status.ActionRequired = "retire_previous"
	default:
		candidateName := queryName
		if ingress != nil && ingress.APITokenSecret != "" {
			candidateName = ingress.APITokenSecret
		}
		status.SecretName = candidateName
		if info, ok := secretMap[candidateName]; candidateName != "" && ok && info.Registry == "" {
			status.Mode = "manual"
		} else {
			status.Mode = "missing"
		}
	}

	json.NewEncoder(w).Encode(status) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) changeCloudflareSecret(call routeCall, wire api.SecretRequest, deleting bool) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	sa := call.stateActor()

	req, err := validateCloudflareSecretRequest(call, wire, deleting)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request")
		return
	}
	if refusedByHandoff(w, d.Store.Gate(ctx)) {
		return
	}

	cred, err := d.Store.CloudflareCredential(ctx)
	if err != nil {
		operationError(w, err)
		return
	}
	deps, requiredZones, ingress, secretMap, err := cloudflareDependencies(ctx, d.Store)
	if err != nil {
		operationError(w, err)
		return
	}

	existingSecret, exists := secretMap[req.secretName]

	switch req.action {
	case "install":
		rt.handleCloudflareInstall(call, sa, req, cred, deps, requiredZones, ingress, existingSecret, exists)
	case "finish_retirement":
		rt.handleCloudflareFinishRetirement(call, sa, req, cred, deps, requiredZones, exists)
	case "detach":
		rt.handleCloudflareDetach(call, sa, req, cred, deps, requiredZones, exists)
	case "replace_manual":
		rt.handleCloudflareManualReplacement(call, sa, req, cred, deps, requiredZones, ingress, existingSecret, exists)
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request")
	}
}

type validatedCloudflareRequest struct {
	dryRun           bool
	secretName       string
	value            string
	action           string
	expectedRevision int64
	attemptID        string
	candidate        state.CloudflareToken
	candidateMeta    *api.CloudflareTokenMetadata
	retireID         string
	markRetired      bool
}

func validateCloudflareSecretRequest(call routeCall, wire api.SecretRequest, deleting bool) (validatedCloudflareRequest, error) {
	cf := wire.Cloudflare
	if cf == nil || wire.Registry != nil || cf.ExpectedRevision == nil {
		return validatedCloudflareRequest{}, errors.New("invalid cloudflare secret request")
	}
	var out validatedCloudflareRequest
	if wire.DryRun != nil {
		out.dryRun = *wire.DryRun
	}
	out.action = cf.Action
	out.expectedRevision = *cf.ExpectedRevision

	if deleting {
		if wire.Name != nil || wire.Value != nil || cf.Action != "detach" {
			return validatedCloudflareRequest{}, errors.New("invalid detach request")
		}
		if len(call.rest) < 2 {
			return validatedCloudflareRequest{}, errors.New("missing secret name")
		}
		out.secretName = call.rest[1]
	} else {
		if wire.Name == nil || (cf.Action != "install" && cf.Action != "finish_retirement" && cf.Action != "replace_manual") {
			return validatedCloudflareRequest{}, errors.New("invalid secret change action")
		}
		out.secretName = *wire.Name
	}

	if len(out.secretName) > maxCloudflareSecretNameLen || api.CheckSecretName(out.secretName) != nil {
		return validatedCloudflareRequest{}, errors.New("invalid secret name")
	}

	switch out.action {
	case "install":
		if out.expectedRevision < 0 || cf.RetireID != "" || cf.MarkRetired || cf.Candidate == nil || wire.Value == nil {
			return validatedCloudflareRequest{}, errors.New("invalid install fields")
		}
		if !validCloudflareID(cf.AttemptID) {
			return validatedCloudflareRequest{}, errors.New("invalid attempt ID")
		}
		val := *wire.Value
		if len(val) == 0 || len(val) > api.MaxSecretValue || !utf8.ValidString(val) || strings.ContainsAny(val, "\x00\r\n") {
			return validatedCloudflareRequest{}, errors.New("invalid secret value")
		}
		if cloudflareInstallOverlapsSecret(val, out.secretName, cf.AttemptID, *cf.Candidate) {
			return validatedCloudflareRequest{}, errors.New("candidate metadata cannot contain secret value")
		}
		candState, candMeta, err := validateCandidateMetadata(*cf.Candidate)
		if err != nil {
			return validatedCloudflareRequest{}, err
		}
		out.value = val
		out.attemptID = cf.AttemptID
		out.candidate = candState
		out.candidateMeta = candMeta
	case "finish_retirement":
		if out.expectedRevision <= 0 || wire.Value != nil || cf.AttemptID != "" || cf.Candidate != nil {
			return validatedCloudflareRequest{}, errors.New("invalid finish_retirement fields")
		}
		if !validCloudflareID(cf.RetireID) {
			return validatedCloudflareRequest{}, errors.New("invalid retire ID")
		}
		out.retireID = cf.RetireID
		out.markRetired = cf.MarkRetired
	case "detach":
		if out.expectedRevision <= 0 || wire.Value != nil || cf.RetireID != "" || cf.MarkRetired || cf.Candidate != nil {
			return validatedCloudflareRequest{}, errors.New("invalid detach fields")
		}
		if !validCloudflareID(cf.AttemptID) {
			return validatedCloudflareRequest{}, errors.New("invalid attempt ID")
		}
		out.attemptID = cf.AttemptID
	case "replace_manual":
		if out.expectedRevision <= 0 || wire.Value == nil || cf.RetireID != "" || cf.MarkRetired || cf.Candidate != nil || out.secretName == manifest.TunnelTokenSecret {
			return validatedCloudflareRequest{}, errors.New("invalid replace_manual fields")
		}
		if !validCloudflareID(cf.AttemptID) {
			return validatedCloudflareRequest{}, errors.New("invalid attempt ID")
		}
		out.value = *wire.Value
		out.attemptID = cf.AttemptID
	default:
		return validatedCloudflareRequest{}, errors.New("unknown action")
	}
	return out, nil
}

func (rt *routeRuntime) handleCloudflareInstall(
	call routeCall,
	sa state.Actor,
	req validatedCloudflareRequest,
	cred state.CloudflareCredential,
	deps, requiredZones []string,
	ingress *state.IngressState,
	existingSecret state.SecretInfo,
	exists bool,
) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	tunnelName := ""
	if ingress != nil {
		tunnelName = ingress.TunnelName
	}

	// Idempotent replay of an already-committed winning attempt during execution
	// proceeds directly to readback verification.
	isReplay := !req.dryRun &&
		cred.Revision == req.expectedRevision+1 &&
		cred.AttemptID == req.attemptID &&
		cred.SecretName == req.secretName &&
		cred.Current != nil &&
		stateTokensEqual(*cred.Current, req.candidate)

	if !isReplay {
		accessSummary := ""
		if slices.Contains(deps, "access") {
			var sErr error
			accessSummary, sErr = d.Store.CloudflareAccessOutstandingSummary(ctx)
			if sErr != nil {
				operationError(w, sErr)
				return
			}
		}
		if msg := checkInstallPreconditions(req, cred, deps, requiredZones, accessSummary, ingress, existingSecret, exists); msg != "" {
			writeError(w, http.StatusConflict, "conflict", msg)
			return
		}
	}

	if req.dryRun {
		plan := api.SecretPlan{
			Action: call.row.kind,
			Exists: exists,
			Name:   req.secretName,
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           req.action,
				ExpectedRevision: req.expectedRevision,
				AccountID:        req.candidate.AccountID,
				AttemptID:        req.attemptID,
				Current:          tokenMetadataFromState(cred.Current),
				Previous:         tokenMetadataFromState(cred.Previous),
				Candidate:        req.candidateMeta,
				PolicyDiff:       computeCloudflarePolicyDiff(cred.Current, req.candidate.Policy, req.candidate.ZoneIDs),
				ExpiresAt:        req.candidate.ExpiresAt,
				Dependencies:     deps,
				RequiredZoneIDs:  requiredZones,
			},
		}
		json.NewEncoder(w).Encode(plan) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}

	// Step 2: Verify candidate identity, expiry and read capabilities from the
	// agent before any state write. This runs on approval replay too.
	if !isReplay {
		cfClient, err := rt.cloudflareClient(req.value)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "cloudflare_unavailable", "Cloudflare API URL is invalid")
			return
		}
		checkCtx, cancel := context.WithTimeout(ctx, cloudflareCheckTimeout)
		err = cfClient.VerifyAccountToken(checkCtx, req.candidate.AccountID, req.candidate.ID, req.candidate.ExpiresAt)
		if err == nil {
			_, err = cfClient.CheckCredentialWithAccess(checkCtx, req.candidate.Policy, tunnelName, req.candidate.AccessPermissions)
		}
		cancel()
		if err != nil {
			writeCloudflarePrecheckError(w, err)
			return
		}

		// Step 3: Atomically commit value and metadata.
		change := state.CloudflareChange{
			SecretName:       req.secretName,
			ExpectedRevision: req.expectedRevision,
			AttemptID:        req.attemptID,
			Candidate:        req.candidate,
		}
		if err := d.Store.InstallCloudflareCredential(ctx, sa, change, []byte(req.value)); err != nil {
			if errors.Is(err, state.ErrCloudflareAccessPermissionsMissing) {
				accessSummary, _ := d.Store.CloudflareAccessOutstandingSummary(ctx) //nolint:errcheck // Fixed refusal still applies when summary cannot be re-read.
				writeError(w, http.StatusConflict, "conflict", cloudflareAccessInstallRefusalMessage(cred, accessSummary))
				return
			}
			operationError(w, err)
			return
		}
	}

	// Step 4: Reopen stored credential via the trusted ingress credential path
	// and verify the exact expected token ID and read capabilities again.
	info, storedValue, readErr := d.Store.CloudflareSecret(ctx, req.secretName)
	defer clear(storedValue)
	committed, metaErr := d.Store.CloudflareCredential(ctx)
	if readErr != nil || metaErr != nil || info.Registry != "" || len(storedValue) == 0 ||
		committed.Current == nil || committed.Current.ID != req.candidate.ID ||
		committed.Revision != req.expectedRevision+1 ||
		(isReplay && subtle.ConstantTimeCompare(storedValue, []byte(req.value)) != 1) {
		writeCloudflareReadbackError(w)
		return
	}

	readbackClient, err := rt.cloudflareClient(string(storedValue))
	if err != nil {
		writeCloudflareReadbackError(w)
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, cloudflareCheckTimeout)
	verifyErr := readbackClient.VerifyAccountToken(checkCtx, committed.Current.AccountID, committed.Current.ID, committed.Current.ExpiresAt)
	var capChecks []cloudflare.CapabilityCheck
	var capErr error
	if verifyErr == nil {
		capChecks, capErr = readbackClient.CheckCredentialWithAccess(checkCtx, committed.Current.Policy, tunnelName, committed.Current.AccessPermissions)
	}
	cancel()
	if verifyErr != nil || capErr != nil {
		// Step 5 (partial outcome): preserve both Current and Previous metadata.
		writeCloudflareReadbackError(w)
		return
	}

	checks := make([]cloudflare.CapabilityCheck, 0, 1+len(capChecks))
	checks = append(checks, cloudflare.CapabilityCheck{
		Kind:       "verify",
		ResourceID: committed.Current.ID,
		State:      "ok",
	})
	checks = append(checks, capChecks...)

	json.NewEncoder(w).Encode(api.SecretSetResult{ //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		OK: true,
		Cloudflare: &api.CloudflareReceipt{
			Revision:  committed.Revision,
			AttemptID: committed.AttemptID,
			TokenID:   committed.Current.ID,
			Checks:    checks,
		},
	})
}

func (rt *routeRuntime) handleCloudflareFinishRetirement(
	call routeCall,
	sa state.Actor,
	req validatedCloudflareRequest,
	cred state.CloudflareCredential,
	deps, requiredZones []string,
	exists bool,
) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	if cred.Revision != req.expectedRevision {
		writeError(w, http.StatusConflict, "conflict", "stale Cloudflare credential revision")
		return
	}
	if cred.Previous == nil {
		writeError(w, http.StatusConflict, "conflict", "no previous Cloudflare credential to retire")
		return
	}
	if cred.SecretName != req.secretName {
		writeError(w, http.StatusConflict, "conflict", "Cloudflare credential secret name mismatch")
		return
	}
	if cred.Previous.ID != req.retireID {
		writeError(w, http.StatusConflict, "conflict", "previous Cloudflare credential ID mismatch")
		return
	}

	if req.dryRun {
		markRetired := req.markRetired
		plan := api.SecretPlan{
			Action: call.row.kind,
			Exists: exists,
			Name:   req.secretName,
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           req.action,
				ExpectedRevision: req.expectedRevision,
				AccountID:        cred.Previous.AccountID,
				Current:          tokenMetadataFromState(cred.Current),
				Previous:         tokenMetadataFromState(cred.Previous),
				ExpiresAt:        cred.Previous.ExpiresAt,
				Dependencies:     deps,
				RequiredZoneIDs:  requiredZones,
				RetireID:         req.retireID,
				MarkRetired:      &markRetired,
			},
		}
		json.NewEncoder(w).Encode(plan) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}

	if err := d.Store.FinishCloudflareRetirement(ctx, sa, req.expectedRevision, req.retireID); err != nil {
		operationError(w, err)
		return
	}
	if req.markRetired {
		recordRouteAudit(ctx, d.Store, sa, "cloudflare_retire_acknowledged:"+req.secretName, "succeeded", "secret_set")
	}

	json.NewEncoder(w).Encode(api.SecretSetResult{ //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		OK: true,
		Cloudflare: &api.CloudflareReceipt{
			Revision: req.expectedRevision + 1,
			TokenID:  req.retireID,
		},
	})
}

func (rt *routeRuntime) handleCloudflareDetach(
	call routeCall,
	sa state.Actor,
	req validatedCloudflareRequest,
	cred state.CloudflareCredential,
	deps, requiredZones []string,
	exists bool,
) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	isReplay := !req.dryRun &&
		cred.Revision == req.expectedRevision+1 &&
		cred.AttemptID == req.attemptID &&
		cred.SecretName == req.secretName &&
		cred.Current == nil &&
		cred.Previous != nil &&
		!exists

	if !isReplay {
		if cred.Revision != req.expectedRevision {
			writeError(w, http.StatusConflict, "conflict", "stale Cloudflare credential revision")
			return
		}
		if cred.Previous != nil {
			writeError(w, http.StatusConflict, "conflict", "previous Cloudflare credential retirement is pending")
			return
		}
		if cred.Current == nil {
			writeError(w, http.StatusConflict, "conflict", "no active managed Cloudflare credential")
			return
		}
		if cred.SecretName != req.secretName {
			writeError(w, http.StatusConflict, "conflict", "Cloudflare credential secret name mismatch")
			return
		}
		if len(deps) > 0 {
			if slices.Contains(deps, "access") {
				if summary, sErr := d.Store.CloudflareAccessOutstandingSummary(ctx); sErr == nil && summary != "" {
					writeError(w, http.StatusConflict, "conflict", "managed Cloudflare credential is still in use: Cloudflare Access resources remain ("+summary+")")
					return
				}
			}
			writeError(w, http.StatusConflict, "conflict", "managed Cloudflare credential is still in use")
			return
		}
	}

	if req.dryRun {
		plan := api.SecretPlan{
			Action: call.row.kind,
			Exists: exists,
			Name:   req.secretName,
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           req.action,
				ExpectedRevision: req.expectedRevision,
				AccountID:        cred.Current.AccountID,
				AttemptID:        req.attemptID,
				Current:          tokenMetadataFromState(cred.Current),
				ExpiresAt:        cred.Current.ExpiresAt,
				Dependencies:     deps,
				RequiredZoneIDs:  requiredZones,
			},
		}
		json.NewEncoder(w).Encode(plan) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}

	detachedID := ""
	if cred.Current != nil {
		detachedID = cred.Current.ID
	} else if cred.Previous != nil {
		detachedID = cred.Previous.ID
	}
	if err := d.Store.DetachCloudflareCredential(ctx, sa, req.expectedRevision, req.attemptID); err != nil {
		operationError(w, err)
		return
	}
	json.NewEncoder(w).Encode(api.SecretSetResult{ //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		OK: true,
		Cloudflare: &api.CloudflareReceipt{
			Revision:  req.expectedRevision + 1,
			AttemptID: req.attemptID,
			TokenID:   detachedID,
		},
	})
}

// manualTokenSyntax allows only the characters that neither JSON nor a URL
// needs to escape. A peer can still escape them, so redaction must not rely on
// it. Cloudflare's own tokens hold letters, digits and underscores.
var manualTokenSyntax = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

// CheckManualCloudflareToken refuses a supplied token that holds any other
// character, or that repeats what a plan, an audit entry or a status shows of
// the replacement. Its errors are fixed texts that never hold the value.
func CheckManualCloudflareToken(value, secretName, attemptID string, current api.CloudflareTokenMetadata, requiredZones []string) error {
	if len(value) > api.MaxSecretValue || !manualTokenSyntax.MatchString(value) {
		return errors.New("the supplied Cloudflare token may hold only letters, digits and the characters - . _ ~")
	}
	if cloudflareInstallOverlapsSecret(value, secretName, attemptID, current) ||
		slices.ContainsFunc(requiredZones, func(z string) bool { return strings.Contains(z, value) || strings.Contains(value, z) }) {
		return errors.New("the supplied value repeats an ID or name Kedgr shows for this credential: supply the token itself")
	}
	return nil
}

func (rt *routeRuntime) handleCloudflareManualReplacement(
	call routeCall,
	sa state.Actor,
	req validatedCloudflareRequest,
	cred state.CloudflareCredential,
	deps, requiredZones []string,
	ingress *state.IngressState,
	existingSecret state.SecretInfo,
	exists bool,
) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	if msg := checkManualReplacementPreconditions(req, cred, ingress, existingSecret, exists); msg != "" {
		writeError(w, http.StatusConflict, "conflict", msg)
		return
	}
	if err := CheckManualCloudflareToken(req.value, req.secretName, req.attemptID, *tokenMetadataFromState(cred.Current), requiredZones); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	if req.dryRun {
		json.NewEncoder(w).Encode(manualCloudflarePlan(call.row.kind, req, cred, deps, requiredZones)) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		return
	}

	cfClient, err := rt.cloudflareClient(req.value)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "cloudflare_unavailable", "Cloudflare API URL is invalid")
		return
	}
	tunnelName := ""
	if ingress != nil {
		tunnelName = ingress.TunnelName
	}
	reads := cloudflare.CredentialReads{
		AccountID: cred.Current.AccountID,
		ZoneIDs:   requiredZones,
		Access:    slices.Contains(deps, "access"),
	}
	checkCtx, cancel := context.WithTimeout(ctx, cloudflareCheckTimeout)
	err = cfClient.CheckManualCredential(checkCtx, reads, tunnelName, cred.Current.ID)
	cancel()
	if err != nil {
		writeCloudflarePrecheckError(w, err)
		return
	}

	if err := d.Store.ReplaceCloudflareCredentialWithManual(ctx, sa, state.CloudflareManualChange{
		SecretName:       req.secretName,
		ExpectedRevision: req.expectedRevision,
		AttemptID:        req.attemptID,
		Reads:            reads,
	}, []byte(req.value)); err != nil {
		if errors.Is(err, cloudflare.ErrRetiringToken) {
			writeCloudflarePrecheckError(w, err)
			return
		}
		operationError(w, err)
		return
	}

	info, stored, readErr := d.Store.CloudflareSecret(ctx, req.secretName)
	defer clear(stored)
	committed, metaErr := d.Store.CloudflareCredential(ctx)
	if readErr != nil || metaErr != nil || info.Registry != "" ||
		subtle.ConstantTimeCompare(stored, []byte(req.value)) != 1 ||
		committed.Revision != req.expectedRevision+1 || committed.AttemptID != req.attemptID ||
		committed.SecretName != req.secretName || committed.Current != nil ||
		committed.Previous == nil || committed.Previous.ID != cred.Current.ID {
		writeCloudflareReadbackError(w)
		return
	}
	json.NewEncoder(w).Encode(api.SecretSetResult{ //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
		OK: true,
		Cloudflare: &api.CloudflareReceipt{
			Revision:  committed.Revision,
			AttemptID: committed.AttemptID,
			TokenID:   committed.Previous.ID,
		},
	})
}

func manualCloudflarePlan(kind string, req validatedCloudflareRequest, cred state.CloudflareCredential, deps, requiredZones []string) api.SecretPlan {
	return api.SecretPlan{
		Action: kind,
		Exists: true,
		Name:   req.secretName,
		Cloudflare: &api.CloudflareSecretPlan{
			Action:           req.action,
			ExpectedRevision: req.expectedRevision,
			AccountID:        cred.Current.AccountID,
			AttemptID:        req.attemptID,
			Current:          tokenMetadataFromState(cred.Current),
			Dependencies:     deps,
			RequiredZoneIDs:  requiredZones,
		},
	}
}

// checkManualReplacementPreconditions says which condition refuses the
// replacement. The store refuses the same conditions in its transaction, but
// its conflict reaches the operator without the reason.
func checkManualReplacementPreconditions(
	req validatedCloudflareRequest,
	cred state.CloudflareCredential,
	ingress *state.IngressState,
	existingSecret state.SecretInfo,
	exists bool,
) string {
	switch {
	case cred.Current == nil && cred.Previous == nil:
		return "no active managed Cloudflare credential"
	case cred.Revision != req.expectedRevision:
		return "stale Cloudflare credential revision"
	case cred.Previous != nil:
		return "previous Cloudflare credential retirement is pending"
	case cred.SecretName != req.secretName:
		return "Cloudflare credential secret name mismatch"
	case !exists:
		return "the managed Cloudflare credential has no stored value"
	case existingSecret.Registry != "":
		return "secret is a registry password"
	case ingress != nil && ingress.AccountID != cred.Current.AccountID:
		return "applied ingress uses a different Cloudflare account"
	case ingress != nil && ingress.APITokenSecret != req.secretName:
		return "applied ingress uses a different Cloudflare secret name"
	}
	return ""
}

const cloudflareAccessInstallRefusal = "candidate lacks the Cloudflare Access permissions required by outstanding Access state; run kedgr cloudflare connect at an interactive terminal"

func cloudflareAccessInstallRefusalMessage(cred state.CloudflareCredential, accessSummary string) string {
	if cred.Current != nil && cred.Current.AccessPermissions {
		if accessSummary != "" {
			return "cannot remove Cloudflare Access permissions while Access resources remain (" + accessSummary + ")"
		}
		return "cannot remove Cloudflare Access permissions while Access resources remain"
	}
	if accessSummary != "" {
		return cloudflareAccessInstallRefusal + " (" + accessSummary + ")"
	}
	return cloudflareAccessInstallRefusal
}

func checkInstallPreconditions(
	req validatedCloudflareRequest,
	cred state.CloudflareCredential,
	deps, requiredZones []string,
	accessSummary string,
	ingress *state.IngressState,
	existingSecret state.SecretInfo,
	exists bool,
) string {
	if slices.Contains(deps, "access") && !req.candidate.AccessPermissions {
		return cloudflareAccessInstallRefusalMessage(cred, accessSummary)
	}
	if cred.Revision != req.expectedRevision {
		return "stale Cloudflare credential revision"
	}
	if cred.Previous != nil {
		return "previous Cloudflare credential retirement is pending"
	}
	if exists && existingSecret.Registry != "" {
		return "secret is a registry password"
	}
	if cred.Current != nil {
		if cred.SecretName != req.secretName {
			return "Cloudflare credential secret name mismatch"
		}
		if cred.Current.AccountID != req.candidate.AccountID {
			return "Cloudflare credential account mismatch"
		}
		if cred.Current.ID == req.candidate.ID {
			return "candidate token ID matches current Cloudflare credential"
		}
	}
	if ingress != nil {
		if ingress.AccountID != req.candidate.AccountID {
			return "applied ingress uses a different Cloudflare account"
		}
		if ingress.APITokenSecret != req.secretName {
			return "applied ingress uses a different Cloudflare secret name"
		}
	}
	for _, z := range requiredZones {
		if !slices.Contains(req.candidate.ZoneIDs, z) {
			return "candidate omits a required DNS zone"
		}
	}
	return ""
}

func (rt *routeRuntime) cloudflareClient(token string) (*cloudflare.Client, error) {
	if rt.c.CloudflareAPIURL != "" {
		if err := ValidateAPIURL("cloudflare_api_url", rt.c.CloudflareAPIURL); err != nil {
			return nil, err
		}
	}
	return &cloudflare.Client{
		BaseURL: rt.c.CloudflareAPIURL,
		Token:   token,
		HTTP:    rt.c.outboundHTTP(),
	}, nil
}

func (rt *routeRuntime) probeStoredManagedCredential(
	ctx context.Context,
	secretName string,
	cur state.CloudflareToken,
	tunnelName string,
) (checks []cloudflare.CapabilityCheck, allOK bool, hardFail bool) {
	info, value, err := rt.d.Store.CloudflareSecret(ctx, secretName)
	defer clear(value)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (info.Registry != "" || len(value) == 0)) {
		return []cloudflare.CapabilityCheck{{Kind: "verify", ResourceID: cur.ID, State: "missing"}}, false, true
	}
	if err != nil {
		return []cloudflare.CapabilityCheck{{Kind: "verify", ResourceID: cur.ID, State: "unavailable"}}, false, false
	}

	cfClient, err := rt.cloudflareClient(string(value))
	if err != nil {
		return []cloudflare.CapabilityCheck{{Kind: "verify", ResourceID: cur.ID, State: "unavailable"}}, false, false
	}
	checkCtx, cancel := context.WithTimeout(ctx, cloudflareCheckTimeout)
	defer cancel()

	verifyState := "ok"
	allOK = true
	if vErr := cfClient.VerifyAccountToken(checkCtx, cur.AccountID, cur.ID, cur.ExpiresAt); vErr != nil {
		verifyState = checkStateForCloudflareError(vErr)
		allOK = false
		if verifyState == "refused" || verifyState == "invalid" {
			hardFail = true
		}
	}
	checks = append(checks, cloudflare.CapabilityCheck{
		Kind:       "verify",
		ResourceID: cur.ID,
		State:      verifyState,
	})

	capChecks, capErr := cfClient.CheckCredentialWithAccess(checkCtx, cur.Policy, tunnelName, cur.AccessPermissions)
	checks = append(checks, capChecks...)
	if capErr != nil {
		allOK = false
		st := checkStateForCloudflareError(capErr)
		if st == "refused" || st == "invalid" {
			hardFail = true
		}
	}
	for _, ch := range capChecks {
		if ch.State != "ok" {
			allOK = false
			if ch.State == "refused" || ch.State == "invalid" || (ch.State == "missing" && ch.Kind != "access_organizations") {
				hardFail = true
			}
		}
	}
	return checks, allOK, hardFail
}

func checkStateForCloudflareError(err error) string {
	switch {
	case errors.Is(err, cloudflare.ErrAuthRejected),
		errors.Is(err, cloudflare.ErrPermissionRefused),
		errors.Is(err, cloudflare.ErrAccessOrganizationsRefused),
		errors.Is(err, cloudflare.ErrAccessAppsRefused):
		return "refused"
	case errors.Is(err, cloudflare.ErrAccessOrganizationMissing):
		return "missing"
	case errors.Is(err, cloudflare.ErrInvalidProviderData):
		return "invalid"
	default:
		return "unavailable"
	}
}

func writeCloudflarePrecheckError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cloudflare.ErrRetiringToken):
		writeError(w, http.StatusBadRequest, "cloudflare_token_retiring", "the supplied Cloudflare token is the managed token that would be retired: create a separate token and supply that one")
	case errors.Is(err, cloudflare.ErrAuthRejected):
		writeError(w, http.StatusBadRequest, "cloudflare_token_rejected", "candidate Cloudflare token was rejected or is inactive")
	case errors.Is(err, cloudflare.ErrPermissionRefused):
		writeError(w, http.StatusBadRequest, "cloudflare_permission_refused", "candidate Cloudflare token lacks required permissions")
	case errors.Is(err, cloudflare.ErrAccessOrganizationMissing):
		writeError(w, http.StatusConflict, "cloudflare_access_organization_missing", "Cloudflare Zero Trust organization not found for this account")
	case errors.Is(err, cloudflare.ErrAccessOrganizationsRefused):
		writeError(w, http.StatusBadRequest, "cloudflare_access_organizations_refused", "candidate Cloudflare token was refused Access organization or identity provider reads")
	case errors.Is(err, cloudflare.ErrAccessAppsRefused):
		writeError(w, http.StatusBadRequest, "cloudflare_access_apps_refused", "candidate Cloudflare token was refused Access policy or application reads")
	case errors.Is(err, cloudflare.ErrAccessUnavailable):
		writeError(w, http.StatusServiceUnavailable, "cloudflare_access_unavailable", "Cloudflare Access API could not verify the candidate token")
	case errors.Is(err, cloudflare.ErrInvalidProviderData):
		writeError(w, http.StatusBadGateway, "cloudflare_invalid_response", "Cloudflare returned invalid token verification data")
	default:
		writeError(w, http.StatusServiceUnavailable, "cloudflare_unavailable", "Cloudflare could not verify the candidate token")
	}
}

func writeCloudflareReadbackError(w http.ResponseWriter) {
	writeError(w, http.StatusBadGateway, "cloudflare_readback_failed", "Cloudflare credential was stored, but post-install verification failed; inspect status before retiring the previous credential")
}

func parseCloudflareCredentialQuery(u *url.URL) (string, error) {
	if u.ForceQuery && u.RawQuery == "" {
		return "", errors.New("empty query")
	}
	if u.RawQuery == "" {
		return "", nil
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(values) != 1 {
		return "", errors.New("invalid query")
	}
	names, ok := values["name"]
	if !ok || len(names) != 1 || names[0] == "" || len(names[0]) > maxCloudflareSecretNameLen {
		return "", errors.New("invalid secret name query")
	}
	if err := api.CheckSecretName(names[0]); err != nil {
		return "", err
	}
	return names[0], nil
}

func cloudflareDependencies(ctx context.Context, s *state.Store) (deps []string, requiredZones []string, ingress *state.IngressState, secretMap map[string]state.SecretInfo, err error) {
	secrets, err := s.Secrets(ctx)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	secretMap = make(map[string]state.SecretInfo, len(secrets))
	for _, info := range secrets {
		secretMap[info.Name] = info
	}

	if ing, ingErr := s.Ingress(ctx); ingErr == nil {
		ingress = &ing
		deps = append(deps, "ingress")
	} else if !errors.Is(ingErr, sql.ErrNoRows) {
		return nil, nil, nil, nil, ingErr
	}

	routes, err := s.IngressRoutes(ctx, "")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(routes) > 0 {
		deps = append(deps, "routes")
		seenZones := make(map[string]bool)
		for _, r := range routes {
			if r.DNSRecordID != "" && r.ZoneID != "" && !seenZones[r.ZoneID] {
				seenZones[r.ZoneID] = true
				requiredZones = append(requiredZones, r.ZoneID)
			}
		}
		slices.Sort(requiredZones)
	}

	hasConnector := false
	bindings, err := s.Bindings(ctx, manifest.ConnectorAppName)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	for _, b := range bindings {
		if b.Role == "connector" {
			hasConnector = true
			break
		}
	}
	if !hasConnector {
		rel, relErr := s.Applied(ctx, manifest.ConnectorAppName)
		if relErr == nil {
			m, decErr := manifest.DecodeRelease(rel.Manifest, true)
			if decErr != nil || m.Connector {
				hasConnector = true
			}
		} else if !errors.Is(relErr, sql.ErrNoRows) {
			return nil, nil, nil, nil, relErr
		}
	}
	if hasConnector {
		deps = append(deps, "connector")
	}

	if _, hasTunnelToken := secretMap[manifest.TunnelTokenSecret]; hasTunnelToken {
		deps = append(deps, "tunnel_token")
	}
	hasAccess, err := hasOutstandingCloudflareAccess(ctx, s)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if hasAccess {
		deps = append(deps, "access")
	}
	slices.Sort(deps)
	return deps, requiredZones, ingress, secretMap, nil
}

func hasOutstandingCloudflareAccess(ctx context.Context, s *state.Store) (bool, error) {
	return s.CloudflareAccessOutstanding(ctx)
}

func cloudflareInstallOverlapsSecret(secretValue, secretName, attemptID string, meta api.CloudflareTokenMetadata) bool {
	if secretValue == "" {
		return false
	}
	// Secret names can be short (such as CF or CF_TOKEN), so check one-directionally:
	// refuse when the secret name equals or embeds the value, without rejecting a
	// random token value that happens to contain a short secret name.
	if secretName != "" && strings.Contains(secretName, secretValue) {
		return true
	}
	overlaps := func(s string) bool {
		return s != "" && (s == secretValue || strings.Contains(s, secretValue) || strings.Contains(secretValue, s))
	}
	if overlaps(attemptID) ||
		overlaps(meta.ID) ||
		overlaps(meta.Name) ||
		overlaps(meta.AccountID) ||
		overlaps(meta.ClientID) ||
		overlaps(meta.Policy.AccountID) {
		return true
	}
	for _, z := range meta.ZoneIDs {
		if overlaps(z) {
			return true
		}
	}
	for _, p := range meta.Policy.Policies {
		if overlaps(p.Resource) {
			return true
		}
		if dot := strings.LastIndexByte(p.Resource, '.'); dot >= 0 && overlaps(p.Resource[dot+1:]) {
			return true
		}
		for _, g := range p.GroupIDs {
			if overlaps(g) {
				return true
			}
		}
	}
	return false
}

func validateCandidateMetadata(meta api.CloudflareTokenMetadata) (state.CloudflareToken, *api.CloudflareTokenMetadata, error) {
	if !validCloudflareID(meta.ID) ||
		!validCloudflareID(meta.AccountID) ||
		!validCloudflareID(meta.ClientID) ||
		!validPrintableText(meta.Name, maxCloudflareTokenNameLen) ||
		meta.CreatedAt.IsZero() {
		return state.CloudflareToken{}, nil, errors.New("invalid candidate metadata")
	}
	var expiresAt *time.Time
	if meta.ExpiresAt != nil {
		if meta.ExpiresAt.IsZero() {
			return state.CloudflareToken{}, nil, errors.New("zero expires_at")
		}
		t := meta.ExpiresAt.UTC().Round(0)
		expiresAt = &t
	}
	if meta.Policy.AccountID != meta.AccountID || len(meta.Policy.Policies) == 0 {
		return state.CloudflareToken{}, nil, errors.New("invalid candidate policy")
	}
	seenResources := make(map[string]bool, len(meta.Policy.Policies))
	normPolicies := make([]cloudflare.Policy, 0, len(meta.Policy.Policies))
	for _, p := range meta.Policy.Policies {
		if p.Resource == "" || seenResources[p.Resource] || len(p.GroupIDs) == 0 {
			return state.CloudflareToken{}, nil, errors.New("invalid candidate policy entry")
		}
		seenResources[p.Resource] = true
		seenGroups := make(map[string]bool, len(p.GroupIDs))
		groups := make([]string, 0, len(p.GroupIDs))
		for _, g := range p.GroupIDs {
			if !validCloudflareID(g) || seenGroups[g] {
				return state.CloudflareToken{}, nil, errors.New("invalid candidate permission group")
			}
			seenGroups[g] = true
			groups = append(groups, g)
		}
		slices.Sort(groups)
		normPolicies = append(normPolicies, cloudflare.Policy{Resource: p.Resource, GroupIDs: groups})
	}
	slices.SortFunc(normPolicies, func(a, b cloudflare.Policy) int {
		return strings.Compare(a.Resource, b.Resource)
	})
	policy := cloudflare.CredentialPolicy{
		AccountID: meta.AccountID,
		Policies:  normPolicies,
	}
	policyZones, err := policy.Zones()
	if err != nil {
		return state.CloudflareToken{}, nil, err
	}
	var zoneIDs []string
	if len(meta.ZoneIDs) > 0 {
		seenZones := make(map[string]bool, len(meta.ZoneIDs))
		zoneIDs = make([]string, 0, len(meta.ZoneIDs))
		for _, z := range meta.ZoneIDs {
			if !validCloudflareID(z) || seenZones[z] {
				return state.CloudflareToken{}, nil, errors.New("invalid zone_ids")
			}
			seenZones[z] = true
			zoneIDs = append(zoneIDs, z)
		}
		slices.Sort(zoneIDs)
	}
	if !slices.Equal(zoneIDs, policyZones) {
		return state.CloudflareToken{}, nil, errors.New("zone_ids do not match policy resources")
	}

	createdAt := meta.CreatedAt.UTC().Round(0)
	normMeta := &api.CloudflareTokenMetadata{
		ID:                meta.ID,
		Name:              meta.Name,
		AccountID:         meta.AccountID,
		ClientID:          meta.ClientID,
		ZoneIDs:           policyZones,
		AccessPermissions: meta.AccessPermissions,
		Policy:            policy,
		ExpiresAt:         expiresAt,
		CreatedAt:         createdAt,
	}
	encoded, err := json.Marshal(normMeta)
	if err != nil || len(encoded) > maxCloudflareMetadataBytes {
		return state.CloudflareToken{}, nil, errors.New("candidate metadata exceeds size limit")
	}
	tok := state.CloudflareToken{
		ID:                normMeta.ID,
		Name:              normMeta.Name,
		AccountID:         normMeta.AccountID,
		ClientID:          normMeta.ClientID,
		CreatedByKedgr:    true,
		ZoneIDs:           policyZones,
		AccessPermissions: normMeta.AccessPermissions,
		Policy:            policy,
		PolicyHash:        policy.Hash(),
		ExpiresAt:         expiresAt,
		CreatedAt:         createdAt,
	}
	return tok, normMeta, nil
}

func tokenMetadataFromState(tok *state.CloudflareToken) *api.CloudflareTokenMetadata {
	if tok == nil {
		return nil
	}
	var exp *time.Time
	if tok.ExpiresAt != nil {
		t := tok.ExpiresAt.UTC().Round(0)
		exp = &t
	}
	return &api.CloudflareTokenMetadata{
		ID:                tok.ID,
		Name:              tok.Name,
		AccountID:         tok.AccountID,
		ClientID:          tok.ClientID,
		ZoneIDs:           slices.Clone(tok.ZoneIDs),
		AccessPermissions: tok.AccessPermissions,
		Policy:            tok.Policy,
		ExpiresAt:         exp,
		CreatedAt:         tok.CreatedAt.UTC().Round(0),
	}
}

func stateTokensEqual(a, b state.CloudflareToken) bool {
	if a.ID != b.ID || a.Name != b.Name || a.AccountID != b.AccountID || a.ClientID != b.ClientID ||
		a.AccessPermissions != b.AccessPermissions || a.PolicyHash != b.PolicyHash || !a.CreatedAt.Equal(b.CreatedAt) ||
		!slices.Equal(a.ZoneIDs, b.ZoneIDs) || !a.Policy.Equal(b.Policy) {
		return false
	}
	if (a.ExpiresAt == nil) != (b.ExpiresAt == nil) {
		return false
	}
	return a.ExpiresAt == nil || a.ExpiresAt.Equal(*b.ExpiresAt)
}

func computeCloudflarePolicyDiff(current *state.CloudflareToken, candidate cloudflare.CredentialPolicy, candidateZones []string) *api.CloudflarePolicyDiff {
	candHash := candidate.Hash()
	candEntries := canonicalPolicyEntries(candidate)
	if current == nil {
		return &api.CloudflarePolicyDiff{
			Changed:       true,
			CandidateHash: candHash,
			AddedZones:    slices.Clone(candidateZones),
			AddedPolicies: candEntries,
		}
	}
	prevHash := current.Policy.Hash()
	prevEntries := canonicalPolicyEntries(current.Policy)
	addedZones, removedZones := sortedStringDiff(current.ZoneIDs, candidateZones)
	addedPols, removedPols := sortedStringDiff(prevEntries, candEntries)
	return &api.CloudflarePolicyDiff{
		Changed:         !current.Policy.Equal(candidate),
		PreviousHash:    prevHash,
		CandidateHash:   candHash,
		AddedZones:      addedZones,
		RemovedZones:    removedZones,
		AddedPolicies:   addedPols,
		RemovedPolicies: removedPols,
	}
}

func canonicalPolicyEntries(policy cloudflare.CredentialPolicy) []string {
	var out []string
	for _, p := range policy.Policies {
		for _, g := range p.GroupIDs {
			out = append(out, p.Resource+":"+g)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func sortedStringDiff(before, after []string) (added, removed []string) {
	inBefore := make(map[string]bool, len(before))
	for _, s := range before {
		inBefore[s] = true
	}
	inAfter := make(map[string]bool, len(after))
	for _, s := range after {
		inAfter[s] = true
		if !inBefore[s] {
			added = append(added, s)
		}
	}
	for _, s := range before {
		if !inAfter[s] {
			removed = append(removed, s)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

func validCloudflareID(s string) bool {
	if len(s) == 0 || len(s) > maxCloudflareIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validPrintableText(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// redactCloudflareSecretPlan validates a managed Cloudflare SecretPlan and
// preserves every decision field verbatim while failing closed if any decision
// field would be altered by redaction.
func redactCloudflareSecretPlan(kind string, plan []byte, redact func(string) string) (json.RawMessage, error) {
	var p api.SecretPlan
	if err := strictjson.Unmarshal(plan, &p); err != nil {
		return nil, errors.New("invalid cloudflare secret plan")
	}
	if p.Action != kind || p.Name == "" || p.Registry != nil || p.Services != nil || p.ServicesError != "" || p.Cloudflare == nil {
		return nil, errors.New("invalid cloudflare secret plan")
	}
	cf := p.Cloudflare
	switch cf.Action {
	case "install":
		if kind != "secret set" || cf.ExpectedRevision < 0 || cf.Candidate == nil || cf.PolicyDiff == nil || cf.RetireID != "" || cf.MarkRetired != nil {
			return nil, errors.New("invalid cloudflare install plan")
		}
	case "finish_retirement":
		if kind != "secret set" || cf.ExpectedRevision <= 0 || cf.Previous == nil || cf.RetireID == "" || cf.MarkRetired == nil || cf.Candidate != nil {
			return nil, errors.New("invalid cloudflare retirement plan")
		}
	case "detach":
		if kind != "secret delete" || cf.ExpectedRevision <= 0 || cf.Current == nil || cf.Candidate != nil || cf.RetireID != "" || cf.MarkRetired != nil {
			return nil, errors.New("invalid cloudflare detach plan")
		}
	case "replace_manual":
		if kind != "secret set" || !p.Exists || cf.ExpectedRevision <= 0 || cf.Current == nil || cf.AccountID != cf.Current.AccountID ||
			!validCloudflareID(cf.AttemptID) || cf.Previous != nil || cf.Candidate != nil || cf.PolicyDiff != nil || cf.ExpiresAt != nil ||
			cf.RetireID != "" || cf.MarkRetired != nil {
			return nil, errors.New("invalid cloudflare manual replacement plan")
		}
	default:
		return nil, errors.New("invalid cloudflare plan action")
	}

	if err := checkUnredactedCloudflarePlan(p, redact); err != nil {
		return nil, err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return canonicalJSON(b)
}

func checkUnredactedCloudflarePlan(p api.SecretPlan, redact func(string) string) error {
	checkStr := func(s string) error {
		if redact(s) != s {
			return errors.New("cloudflare credential decision unavailable")
		}
		return nil
	}
	checkMeta := func(m *api.CloudflareTokenMetadata) error {
		if m == nil {
			return nil
		}
		if _, _, err := validateCandidateMetadata(*m); err != nil {
			return err
		}
		for _, s := range []string{m.ID, m.Name, m.AccountID, m.ClientID, m.Policy.AccountID} {
			if err := checkStr(s); err != nil {
				return err
			}
		}
		for _, z := range m.ZoneIDs {
			if err := checkStr(z); err != nil {
				return err
			}
		}
		for _, pol := range m.Policy.Policies {
			if err := checkStr(pol.Resource); err != nil {
				return err
			}
			for _, g := range pol.GroupIDs {
				if err := checkStr(g); err != nil {
					return err
				}
			}
		}
		return nil
	}
	cf := p.Cloudflare
	for _, s := range []string{p.Action, p.Name, cf.Action, cf.AccountID, cf.AttemptID, cf.RetireID} {
		if err := checkStr(s); err != nil {
			return err
		}
	}
	for _, list := range [][]string{cf.Dependencies, cf.RequiredZoneIDs} {
		for _, s := range list {
			if err := checkStr(s); err != nil {
				return err
			}
		}
	}
	if err := checkMeta(cf.Current); err != nil {
		return err
	}
	if err := checkMeta(cf.Previous); err != nil {
		return err
	}
	if err := checkMeta(cf.Candidate); err != nil {
		return err
	}
	if cf.PolicyDiff != nil {
		for _, s := range []string{cf.PolicyDiff.PreviousHash, cf.PolicyDiff.CandidateHash} {
			if err := checkStr(s); err != nil {
				return err
			}
		}
		for _, list := range [][]string{cf.PolicyDiff.AddedZones, cf.PolicyDiff.RemovedZones, cf.PolicyDiff.AddedPolicies, cf.PolicyDiff.RemovedPolicies} {
			for _, s := range list {
				if err := checkStr(s); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
