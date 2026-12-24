package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/strictjson"
)

type cloudflareEnvironmentResult struct {
	Project, Environment, Authentication string
	AccountID, Management, Name          string
	ExpiresAt                            *time.Time
	Zones, Required, Verified            []string
	Missing, Unchecked, Recovery         []string
	Checks                               []cloudflare.CapabilityCheck
	PreviousTokenID                      string

	status                api.CloudflareCredentialStatus
	accessRequired        *bool
	agentURL              string
	localAuth             string
	providerVerification  string
	metadataDiscrepancies []string
	pendingApprovalID     string
	uncheckedApprovalID   string
	recordedSummary       string
	agentHealth           string
}

type cloudflareEnvironmentStatusJSON struct {
	api.CloudflareCredentialStatus
	AccessRequired        *bool      `json:"access_required,omitempty"`
	Authentication        string     `json:"authentication"`
	LocalAuthentication   string     `json:"local_authentication"`
	Management            string     `json:"management"`
	TokenName             string     `json:"token_name,omitempty"`
	TokenExpiry           *time.Time `json:"token_expiry,omitempty"`
	CredentialZones       []string   `json:"credential_zones,omitempty"`
	RequiredPermissions   []string   `json:"required_permissions,omitempty"`
	VerifiedPermissions   []string   `json:"verified_permissions,omitempty"`
	MissingPermissions    []string   `json:"missing_permissions,omitempty"`
	UncheckedPermissions  []string   `json:"unchecked_permissions,omitempty"`
	MetadataDiscrepancies []string   `json:"metadata_discrepancies,omitempty"`
	RecoverySteps         []string   `json:"recovery_steps,omitempty"`
	PreviousTokenID       string     `json:"previous_token_id,omitempty"`
	ProviderVerification  string     `json:"provider_verification,omitempty"`
	PendingApprovalID     string     `json:"pending_approval_id,omitempty"`
	RecordedSummary       string     `json:"recorded_summary,omitempty"`
	AgentHealth           string     `json:"agent_health,omitempty"`
}

func cloudflareEnvironmentStatus(ctx context.Context, target cloudflareTarget) (cloudflareEnvironmentResult, error) {
	if target.agent == nil {
		return cloudflareEnvironmentResult{}, errors.New("agent target required")
	}
	st := target.status
	targetRef := st.Project + "/" + st.Environment
	res := cloudflareEnvironmentResult{
		Project:     st.Project,
		Environment: st.Environment,
		Checks:      slices.Clone(st.Checks),
		status:      st,
		agentURL:    target.agent.Base.String(),
	}
	var loadedManifest *manifest.Manifest
	if target.loaded != nil && target.loaded.Manifest != nil {
		loadedManifest = target.loaded.Manifest
		req := cloudflareRequirements(loadedManifest, st)
		res.accessRequired = &req.Access
	}

	// Inspect local attempt records and pending Cloudflare approvals (read-only, best-effort).
	var attempts []cloudflareAttempt
	if rt, err := cloudflareRuntimeProvider(); err == nil {
		tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
		if rows, rErr := readCloudflareAttempts(cloudflareAttemptDir(rt.StateDir, tKey), tKey); rErr == nil {
			attempts = rows
		}
	}
	agentHTTP := agentclient.NewHTTPClient()
	pendingApproval := findPendingCloudflareApproval(ctx, agentHTTP, target, attempts, st)
	if pendingApproval.unchecked {
		res.uncheckedApprovalID = pendingApproval.id
	} else {
		res.pendingApprovalID = pendingApproval.id
	}

	localAuth, err := inspectLocalCloudflareAuth(ctx, st.Mode == "managed" && st.Current != nil)
	if err != nil {
		return cloudflareEnvironmentResult{}, err
	}
	res.localAuth = localAuth.state

	switch st.Mode {
	case "managed":
		populateManagedEnvironmentStatus(ctx, localAuth, &res, st, loadedManifest, targetRef, pendingApproval)
	case "pending":
		populatePendingEnvironmentStatus(&res, st, targetRef, pendingApproval)
	case "manual":
		populateManualEnvironmentStatus(ctx, agentHTTP, target.agent, &res, st, targetRef, pendingApproval)
	default:
		populateMissingEnvironmentStatus(&res, st, targetRef, pendingApproval, attempts)
	}

	return res, nil
}

func populateManagedEnvironmentStatus(ctx context.Context, localAuth localCloudflareAuth, res *cloudflareEnvironmentResult, st api.CloudflareCredentialStatus, m *manifest.Manifest, targetRef string, pending pendingCloudflareApproval) {
	cur := st.Current
	if cur == nil {
		res.Authentication = "managed"
		res.Management = "unavailable_readback"
		return
	}
	res.Authentication = "managed"
	res.AccountID = cur.AccountID
	res.Name = cur.Name
	res.ExpiresAt = cur.ExpiresAt
	zones := slices.Clone(cur.ZoneIDs)
	slices.Sort(zones)
	res.Zones = zones
	if st.Previous != nil {
		res.PreviousTokenID = st.Previous.ID
	}

	// Build required permissions list: live agent GETs can prove read access only;
	// write permissions require independent OAuth provider policy verification.
	needsDNS := len(zones) > 0 || len(st.RequiredZoneIDs) > 0
	needsAccess := cur.AccessPermissions || cloudflareRequirements(m, st).Access
	required := []string{"token:verify", "tunnel:read", "tunnel:write"}
	for _, z := range zones {
		required = append(required, "zone:"+z+":read")
	}
	if needsDNS {
		required = append(required, "dns:write")
	}
	if needsAccess {
		required = append(required, "access_organizations:read", "access_apps:read", "access_organizations:write", "access_apps:write")
	}
	res.Required = required

	// Classify live agent GET checks (read access only). Only an explicit refusal
	// counts as a missing permission; missing means the stored secret is absent on
	// the agent so Cloudflare was never asked; invalid records a fixed discrepancy.
	checkByKey := make(map[string]cloudflare.CapabilityCheck, len(st.Checks))
	hasUnavailable := false
	hasInvalid := false
	hasMissingSecret := false
	hasMissingOrg := false
	hasRefusal := false
	for _, ch := range st.Checks {
		key := ch.Kind
		if ch.Kind == "zone" {
			key = "zone:" + ch.ResourceID
		}
		checkByKey[key] = ch
		switch ch.State {
		case "ok":
		case "refused":
			hasRefusal = true
		case "missing":
			if ch.Kind == "access_organizations" {
				hasMissingOrg = true
			} else {
				hasMissingSecret = true
			}
		case "invalid":
			hasInvalid = true
		default:
			hasUnavailable = true
		}
	}
	classifyRead := func(perm, checkKey string) {
		ch, ok := checkByKey[checkKey]
		if !ok {
			res.Unchecked = append(res.Unchecked, perm)
			return
		}
		switch ch.State {
		case "ok":
			res.Verified = append(res.Verified, perm)
		case "refused":
			res.Missing = append(res.Missing, perm)
		case "invalid":
			res.Unchecked = append(res.Unchecked, perm)
			res.metadataDiscrepancies = append(res.metadataDiscrepancies, "verification returned inconsistent data: "+perm)
		default:
			res.Unchecked = append(res.Unchecked, perm)
		}
	}
	classifyRead("token:verify", "verify")
	classifyRead("tunnel:read", "tunnel")
	for _, z := range zones {
		classifyRead("zone:"+z+":read", "zone:"+z)
	}
	if needsAccess {
		classifyRead("access_organizations:read", "access_organizations")
		classifyRead("access_apps:read", "access_apps")
	}
	for _, reqZ := range st.RequiredZoneIDs {
		if !slices.Contains(zones, reqZ) {
			res.Missing = append(res.Missing, "zone:"+reqZ)
		}
	}

	// Write permissions cannot be proven by agent GETs; check with OAuth only if usable.
	writePerms := []string{"tunnel:write"}
	if needsDNS {
		writePerms = append(writePerms, "dns:write")
	}
	if needsAccess {
		writePerms = append(writePerms, "access_organizations:write", "access_apps:write")
	}
	recordedAccess := ""
	if cur.AccessPermissions {
		recordedAccess = ", access permissions recorded"
	}
	res.recordedSummary = fmt.Sprintf("policy recorded %s (token %s, account %s, %d zone(s)%s)", cur.CreatedAt.UTC().Format(time.RFC3339), cur.ID, cur.AccountID, len(zones), recordedAccess)

	prov := verifyManagedTokenWithOAuth(ctx, localAuth, cur, st.RequiredZoneIDs, needsDNS, needsAccess)
	res.providerVerification = prov.state
	if prov.state == "unchecked_missing_scope" {
		res.localAuth = "signed_in_missing_scope"
	}
	res.metadataDiscrepancies = append(res.metadataDiscrepancies, prov.metadataDiscrepancies...)
	for _, perm := range writePerms {
		switch prov.rights[perm] {
		case rightPresent:
			res.Verified = append(res.Verified, perm)
		case rightAbsent:
			res.Missing = append(res.Missing, perm)
		default:
			// Without usable OAuth or demonstrable policy evidence, never mark write permissions verified or missing.
			res.Unchecked = append(res.Unchecked, perm)
		}
	}

	providerFailed := prov.policyMismatch || prov.statusNotActive

	// Derive distinct management state, reconciled action_required, and recovery steps.
	switch {
	case st.Previous != nil && (hasRefusal || hasMissingSecret || hasMissingOrg || hasInvalid || providerFailed):
		res.Management = "active_replacement_verification_failed"
		res.status.ActionRequired = "verify_replacement"
		res.Recovery = append(res.Recovery, "verify replacement credential before retiring "+st.Previous.ID)
	case st.Previous != nil && hasUnavailable:
		res.Management = "active_replacement_readback_unavailable"
		res.status.ActionRequired = "verify_replacement"
		res.Recovery = append(res.Recovery, "verify replacement credential before retiring "+st.Previous.ID)
	case st.Previous != nil:
		res.Management = "active_replacement_awaiting_retirement"
		res.status.ActionRequired = "retire_previous"
		res.Recovery = append(res.Recovery, fmt.Sprintf("retire previous Cloudflare credential %s (kedgr cloudflare rotate --context %s --resume)", st.Previous.ID, targetRef))
	case pending.id != "":
		res.Management = pending.management()
		res.status.ActionRequired = ""
		res.Recovery = append(res.Recovery, pendingApprovalRecoveryStep(pending, targetRef))
	case hasMissingSecret:
		res.Management = "credential_missing_on_agent"
		res.status.ActionRequired = "reinstall"
		res.Recovery = append(res.Recovery, "reinstall missing Cloudflare credential on agent: kedgr cloudflare connect --context "+targetRef)
	case hasRefusal:
		res.Management = "credential_refused"
		res.status.ActionRequired = "reinstall"
		res.Recovery = append(res.Recovery, "kedgr cloudflare rotate --context "+targetRef)
	case hasMissingOrg:
		res.Management = "access_organization_missing"
		res.status.ActionRequired = ""
		res.Recovery = append(res.Recovery, cloudflareAccessOrganizationRecovery("status", targetRef, cur.AccountID))
	case hasUnavailable:
		res.Management = "unavailable_readback"
		res.status.ActionRequired = ""
		res.Recovery = append(res.Recovery, "retry kedgr cloudflare status --context "+targetRef+" when Cloudflare is reachable")
	case prov.policyMismatch:
		res.Management = "policy_mismatch"
		res.status.ActionRequired = "reinstall"
		res.Recovery = append(res.Recovery, "kedgr cloudflare connect --context "+targetRef)
	case hasInvalid || len(res.metadataDiscrepancies) > 0:
		res.Management = "metadata_mismatch"
		if prov.statusNotActive {
			res.status.ActionRequired = "reinstall"
			res.Recovery = append(res.Recovery, "kedgr cloudflare rotate --context "+targetRef)
		} else {
			res.status.ActionRequired = ""
			res.Recovery = append(res.Recovery, "kedgr cloudflare connect --context "+targetRef)
		}
	default:
		res.Management = "managed"
		res.status.ActionRequired = ""
	}
	// The replacement states outrank a pending approval, but an unchecked ID is reported nowhere else.
	if st.Previous != nil && pending.unchecked {
		res.Recovery = append(res.Recovery, pendingApprovalRecoveryStep(pending, targetRef))
	}
}

type rightVerification int

const (
	rightUnchecked rightVerification = iota
	rightPresent
	rightAbsent
)

type providerTokenComparison struct {
	state                 string
	rights                map[string]rightVerification
	metadataDiscrepancies []string
	policyMismatch        bool
	statusNotActive       bool
}

type localCloudflareAuth struct {
	state string
	rt    cloudflareRuntime
	grant cfoauth.Grant
	ok    bool
}

func inspectLocalCloudflareAuth(ctx context.Context, acquireGrant bool) (localCloudflareAuth, error) {
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return localCloudflareAuth{state: "store_unavailable"}, nil
	}
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		return localCloudflareAuth{state: "store_unavailable"}, nil
	}
	if acquireGrant {
		grant, err := mgr.Access(ctx)
		if err == nil {
			return localCloudflareAuth{state: "signed_in", rt: rt, grant: grant, ok: true}, nil
		}
		if ctx.Err() != nil && isInterrupt(ctx) {
			return localCloudflareAuth{}, ctx.Err()
		}
		switch {
		case errors.Is(err, cfoauth.ErrNotSignedIn):
			return localCloudflareAuth{state: "signed_out"}, nil
		case errors.Is(err, cfoauth.ErrStoreUnavailable), errors.Is(err, cfoauth.ErrCorruptSession):
			return localCloudflareAuth{state: "store_unavailable"}, nil
		default:
			return localCloudflareAuth{state: "renewal_failed"}, nil
		}
	}
	info, err := mgr.Inspect(ctx)
	if err != nil {
		return localCloudflareAuth{state: "store_unavailable"}, nil
	}
	switch info.State {
	case cfoauth.StateSignedIn, cfoauth.StateSessionOnly:
		return localCloudflareAuth{state: "signed_in", rt: rt}, nil
	case cfoauth.StateSignedOut:
		return localCloudflareAuth{state: "signed_out"}, nil
	case cfoauth.StateExpired:
		return localCloudflareAuth{state: "renewal_failed"}, nil
	case cfoauth.StateUnavailable, cfoauth.StateUnreadable:
		return localCloudflareAuth{state: "store_unavailable"}, nil
	default:
		return localCloudflareAuth{state: "signed_out"}, nil
	}
}

func verifyManagedTokenWithOAuth(ctx context.Context, localAuth localCloudflareAuth, cur *api.CloudflareTokenMetadata, requiredZones []string, needsDNS, needsAccess bool) providerTokenComparison {
	if !localAuth.ok {
		return providerTokenComparison{state: "unchecked_offline"}
	}
	if !slices.Contains(localAuth.grant.Scopes, "account-api-tokens.write") {
		return providerTokenComparison{state: "unchecked_missing_scope"}
	}
	opClient := cloudflareAPIClient(localAuth.rt, localAuth.grant.AccessToken)
	liveTok, err := opClient.AccountToken(ctx, cur.AccountID, cur.ID)
	if err != nil || liveTok.ID != cur.ID {
		return providerTokenComparison{state: "unavailable"}
	}

	out := providerTokenComparison{
		rights: make(map[string]rightVerification, 4),
	}
	if liveTok.Status != "active" {
		out.statusNotActive = true
		out.metadataDiscrepancies = append(out.metadataDiscrepancies, "status_not_active")
	}
	if !sameOptionalCloudflareTime(liveTok.ExpiresAt, cur.ExpiresAt) {
		out.metadataDiscrepancies = append(out.metadataDiscrepancies, "expiry_mismatch")
	}

	checkZones := unionSortedStrings(cur.ZoneIDs, requiredZones)
	liveByRes := policyGroupsByResource(liveTok.Policy)
	recByRes := policyGroupsByResource(cur.Policy)
	acctRes := "com.cloudflare.api.account." + cur.AccountID

	if liveTok.Policy.Equal(cur.Policy) {
		if len(recByRes[acctRes]) > 0 {
			out.rights["tunnel:write"] = rightPresent
		}
		if needsDNS {
			allZonesCovered := len(checkZones) > 0
			for _, z := range checkZones {
				if len(recByRes["com.cloudflare.api.account.zone."+z]) == 0 {
					allZonesCovered = false
					break
				}
			}
			if allZonesCovered {
				out.rights["dns:write"] = rightPresent
			} else {
				out.rights["dns:write"] = rightAbsent
				out.policyMismatch = true
			}
		}
		if needsAccess {
			// Never trust stored metadata for OAuth verification: resolve both exact
			// account-scoped Access write groups from the live catalog.
			groups, gErr := opClient.PermissionGroups(ctx, cur.AccountID)
			switch {
			case gErr != nil:
				out.rights["access_organizations:write"] = rightUnchecked
				out.rights["access_apps:write"] = rightUnchecked
			case liveTok.Policy.HasAccessPermissions(groups):
				out.rights["access_organizations:write"] = rightPresent
				out.rights["access_apps:write"] = rightPresent
			default:
				liveAcct := liveByRes[acctRes]
				accessAppsGroupID, hasAccessAppsGroup := uniqueScopedPermissionGroupID(groups, "Access: Apps and Policies Write", "com.cloudflare.api.account")
				accessOrgsGroupID, hasAccessOrgsGroup := uniqueScopedPermissionGroupID(groups, "Access: Organizations, Identity Providers, and Groups Write", "com.cloudflare.api.account")
				switch {
				case hasAccessOrgsGroup && slices.Contains(liveAcct, accessOrgsGroupID):
					out.rights["access_organizations:write"] = rightPresent
				case hasAccessOrgsGroup || len(liveAcct) == 0:
					out.rights["access_organizations:write"] = rightAbsent
				default:
					out.rights["access_organizations:write"] = rightUnchecked
				}
				switch {
				case hasAccessAppsGroup && slices.Contains(liveAcct, accessAppsGroupID):
					out.rights["access_apps:write"] = rightPresent
				case hasAccessAppsGroup || len(liveAcct) == 0:
					out.rights["access_apps:write"] = rightAbsent
				default:
					out.rights["access_apps:write"] = rightUnchecked
				}
				if out.rights["access_organizations:write"] == rightAbsent || out.rights["access_apps:write"] == rightAbsent {
					out.policyMismatch = true
				}
			}
		}
	} else {
		groups, gErr := opClient.PermissionGroups(ctx, cur.AccountID)
		tunnelGroupID, hasTunnelGroup := "", false
		dnsGroupID, hasDNSGroup := "", false
		accessAppsGroupID, hasAccessAppsGroup := "", false
		accessOrgsGroupID, hasAccessOrgsGroup := "", false
		if gErr == nil {
			tunnelGroupID, hasTunnelGroup = uniqueScopedPermissionGroupID(groups, "Cloudflare Tunnel Write", "com.cloudflare.api.account")
			dnsGroupID, hasDNSGroup = uniqueScopedPermissionGroupID(groups, "DNS Write", "com.cloudflare.api.account.zone")
			accessAppsGroupID, hasAccessAppsGroup = uniqueScopedPermissionGroupID(groups, "Access: Apps and Policies Write", "com.cloudflare.api.account")
			accessOrgsGroupID, hasAccessOrgsGroup = uniqueScopedPermissionGroupID(groups, "Access: Organizations, Identity Providers, and Groups Write", "com.cloudflare.api.account")
		}

		// Evaluate tunnel:write on the exact account resource.
		liveAcct := liveByRes[acctRes]
		recAcct := recByRes[acctRes]
		switch {
		case hasTunnelGroup:
			if slices.Contains(liveAcct, tunnelGroupID) {
				out.rights["tunnel:write"] = rightPresent
			} else {
				out.rights["tunnel:write"] = rightAbsent
			}
		case len(recAcct) > 0 && containsAllStrings(liveAcct, recAcct):
			out.rights["tunnel:write"] = rightPresent
		case len(liveAcct) == 0 || (len(recAcct) == 1 && !slices.Contains(liveAcct, recAcct[0])):
			out.rights["tunnel:write"] = rightAbsent
		default:
			out.rights["tunnel:write"] = rightUnchecked
		}

		if needsAccess {
			switch {
			case hasAccessOrgsGroup:
				if slices.Contains(liveAcct, accessOrgsGroupID) {
					out.rights["access_organizations:write"] = rightPresent
				} else {
					out.rights["access_organizations:write"] = rightAbsent
				}
			case len(liveAcct) == 0:
				out.rights["access_organizations:write"] = rightAbsent
			default:
				out.rights["access_organizations:write"] = rightUnchecked
			}
			switch {
			case hasAccessAppsGroup:
				if slices.Contains(liveAcct, accessAppsGroupID) {
					out.rights["access_apps:write"] = rightPresent
				} else {
					out.rights["access_apps:write"] = rightAbsent
				}
			case len(liveAcct) == 0:
				out.rights["access_apps:write"] = rightAbsent
			default:
				out.rights["access_apps:write"] = rightUnchecked
			}
		}

		// Evaluate dns:write across all required zones.
		if needsDNS {
			switch {
			case hasDNSGroup:
				allPresent := len(checkZones) > 0
				for _, z := range checkZones {
					if !slices.Contains(liveByRes["com.cloudflare.api.account.zone."+z], dnsGroupID) {
						allPresent = false
						break
					}
				}
				if allPresent {
					out.rights["dns:write"] = rightPresent
				} else {
					out.rights["dns:write"] = rightAbsent
				}
			default:
				anyAbsent := len(checkZones) == 0
				anyUnresolved := false
				for _, z := range checkZones {
					zRes := "com.cloudflare.api.account.zone." + z
					liveZ := liveByRes[zRes]
					recZ := recByRes[zRes]
					switch {
					case len(liveZ) == 0:
						anyAbsent = true
					case len(recZ) > 0 && containsAllStrings(liveZ, recZ):
					default:
						anyUnresolved = true
					}
				}
				switch {
				case anyAbsent:
					out.rights["dns:write"] = rightAbsent
				case anyUnresolved:
					out.rights["dns:write"] = rightUnchecked
				default:
					out.rights["dns:write"] = rightPresent
				}
			}
		}

		out.policyMismatch = true
		if out.rights["tunnel:write"] != rightAbsent && out.rights["dns:write"] != rightAbsent {
			out.metadataDiscrepancies = append(out.metadataDiscrepancies, "policy_drift")
		}
	}

	switch {
	case out.policyMismatch:
		out.state = "mismatch"
	case len(out.metadataDiscrepancies) > 0:
		out.state = "metadata_mismatch"
	default:
		out.state = "verified"
	}
	return out
}

func policyGroupsByResource(p cloudflare.CredentialPolicy) map[string][]string {
	m := make(map[string][]string, len(p.Policies))
	for _, pol := range p.Policies {
		m[pol.Resource] = append(m[pol.Resource], pol.GroupIDs...)
	}
	return m
}

func uniqueScopedPermissionGroupID(groups []cloudflare.PermissionGroup, name, scope string) (string, bool) {
	wantName := strings.ToLower(strings.TrimSpace(name))
	found := ""
	for _, g := range groups {
		if strings.ToLower(strings.TrimSpace(g.Name)) != wantName {
			continue
		}
		if !slices.Contains(g.Scopes, scope) {
			continue
		}
		if found != "" && found != g.ID {
			return "", false
		}
		found = g.ID
	}
	return found, found != ""
}

func containsAllStrings(haystack, needles []string) bool {
	for _, n := range needles {
		if !slices.Contains(haystack, n) {
			return false
		}
	}
	return true
}

func unionSortedStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func populatePendingEnvironmentStatus(res *cloudflareEnvironmentResult, st api.CloudflareCredentialStatus, targetRef string, pending pendingCloudflareApproval) {
	res.Authentication = "pending_retirement"
	res.Management = "detached_awaiting_retirement"
	if st.Previous != nil {
		res.AccountID = st.Previous.AccountID
		res.PreviousTokenID = st.Previous.ID
		res.Recovery = append(res.Recovery, fmt.Sprintf("retire detached Cloudflare credential %s (kedgr cloudflare disconnect --context %s --resume)", st.Previous.ID, targetRef))
	}
	if pending.id != "" {
		res.Recovery = append(res.Recovery, pendingApprovalRecoveryStep(pending, targetRef))
	}
}

func populateManualEnvironmentStatus(ctx context.Context, agentHTTP *http.Client, target *agentclient.Target, res *cloudflareEnvironmentResult, st api.CloudflareCredentialStatus, targetRef string, pending pendingCloudflareApproval) {
	res.Authentication = "manual"
	res.Management = "manual"
	res.AccountID = st.AppliedAccountID
	// Never invent token name, expiry, or provider ID for a manual credential.
	res.Unchecked = []string{"manual_token_permissions"}
	res.agentHealth = probeManualAgentHealth(ctx, agentHTTP, target, st.SecretName)
	if pending.id != "" {
		res.Management = pending.management()
		res.Recovery = append(res.Recovery, pendingApprovalRecoveryStep(pending, targetRef))
	} else {
		res.Recovery = append(res.Recovery, "kedgr cloudflare connect --context "+targetRef)
	}
}

func populateMissingEnvironmentStatus(res *cloudflareEnvironmentResult, st api.CloudflareCredentialStatus, targetRef string, pending pendingCloudflareApproval, attempts []cloudflareAttempt) {
	res.Authentication = "none"
	res.AccountID = st.AppliedAccountID
	switch {
	case pending.id != "":
		res.Management = pending.management()
		res.Recovery = append(res.Recovery, pendingApprovalRecoveryStep(pending, targetRef))
	case len(attempts) > 0:
		res.Management = "unfinished_attempt"
		cmd := "connect"
		// connect --resume refuses a disconnect or rotation attempt, so the first of those decides the command.
		for _, a := range attempts {
			if c := resumeCmdForAttempt(a); c != "connect" {
				cmd = c
				break
			}
		}
		res.Recovery = append(res.Recovery, "kedgr cloudflare "+cmd+" --context "+targetRef+" --resume")
	case st.SecretName != "" && slices.Contains(st.Dependencies, "ingress"):
		res.Management = "credential_missing_on_agent"
		res.Recovery = append(res.Recovery, fmt.Sprintf("restore missing manual secret on agent: kedgr secret set %s --context %s (or connect with kedgr cloudflare connect --context %s)", st.SecretName, targetRef, targetRef))
	default:
		res.Management = "missing"
		res.Recovery = append(res.Recovery, "kedgr cloudflare connect --context "+targetRef)
	}
}

type pendingCloudflareApproval struct {
	id        string
	action    string
	resumeCmd string
	// unchecked means the agent's approvals could not be read, so only a local attempt says that id was held.
	unchecked bool
}

func (p pendingCloudflareApproval) management() string {
	if p.unchecked {
		return "approval_unchecked"
	}
	return "pending_approval"
}

func pendingApprovalRecoveryStep(pending pendingCloudflareApproval, targetRef string) string {
	if pending.action == cloudflareManualAction {
		return fmt.Sprintf("approve %s, check kedgr cloudflare status --context %s, then run kedgr cloudflare disconnect --context %s --resume", pending.id, targetRef, targetRef)
	}
	cmd := pending.resumeCmd
	if cmd == "" {
		cmd = "connect"
	}
	step := fmt.Sprintf("approve %s and run kedgr cloudflare %s --context %s --resume", pending.id, cmd, targetRef)
	if pending.unchecked {
		return fmt.Sprintf("the agent's approvals could not be read, so retry kedgr cloudflare status --context %s, and if the request still waits, %s", targetRef, step)
	}
	return step
}

func resumeCmdForAttempt(a cloudflareAttempt) string {
	switch {
	case isDisconnectAttempt(a):
		return "disconnect"
	case isRotationAttempt(a):
		return "rotate"
	default:
		return "connect"
	}
}

// heldCloudflareStepDone reports whether the agent's credential status already shows the step that a held attempt
// asked approval for. Verification checks do not count: a failed check does not make the approval wait again.
func heldCloudflareStepDone(st api.CloudflareCredentialStatus, target cloudflareTarget, a cloudflareAttempt) bool {
	switch a.Phase {
	case cloudflareAttemptPhaseHeld:
		return statusMatchesCloudflareInstall(st, target, a, a.TokenID)
	case cloudflareAttemptPhaseDetachHeld:
		return st.Previous != nil && checkAttemptRetirementBinding(st, &a) == nil
	case cloudflareAttemptPhaseRetireHeld:
		return st.Previous == nil || st.Previous.ID != a.PreviousTokenID
	}
	return false
}

func findPendingCloudflareApproval(ctx context.Context, agentHTTP *http.Client, target cloudflareTarget, attempts []cloudflareAttempt, st api.CloudflareCredentialStatus) pendingCloudflareApproval {
	secrets := []string{target.agent.Token}
	rows, err := fetchCloudflareApprovals(ctx, agentHTTP, target.agent)
	if err != nil {
		for _, a := range attempts {
			if heldCloudflareStepDone(st, target, a) {
				continue
			}
			switch a.Phase {
			case cloudflareAttemptPhaseHeld, cloudflareAttemptPhaseDetachHeld:
				if validSafeApprovalID(a.ApprovalID, secrets) {
					return pendingCloudflareApproval{id: a.ApprovalID, action: a.Action, resumeCmd: resumeCmdForAttempt(a), unchecked: true}
				}
			case cloudflareAttemptPhaseRetireHeld:
				if validSafeApprovalID(a.RetireApprovalID, secrets) {
					return pendingCloudflareApproval{id: a.RetireApprovalID, action: "finish_retirement", resumeCmd: resumeCmdForAttempt(a), unchecked: true}
				}
			}
		}
		return pendingCloudflareApproval{}
	}
	for _, row := range rows {
		if row.Status != "pending" || !validSafeApprovalID(row.ID, secrets) {
			continue
		}
		if len(row.Plan) > 0 {
			var sp api.SecretPlan
			if strictjson.Unmarshal(row.Plan, &sp) == nil && sp.Cloudflare != nil {
				var matched *cloudflareAttempt
				for i := range attempts {
					a := &attempts[i]
					if (a.ApprovalID != "" && a.ApprovalID == row.ID) ||
						(a.RetireApprovalID != "" && a.RetireApprovalID == row.ID) ||
						(sp.Cloudflare.AttemptID != "" && a.ID == sp.Cloudflare.AttemptID) {
						matched = a
						break
					}
				}
				cmd := "connect"
				switch sp.Cloudflare.Action {
				case "detach":
					cmd = "disconnect"
				case "install":
					if matched != nil {
						cmd = resumeCmdForAttempt(*matched)
					} else if sp.Cloudflare.Current != nil {
						cmd = "rotate"
					}
				case "finish_retirement":
					if matched != nil {
						cmd = resumeCmdForAttempt(*matched)
					} else if st.Mode == "pending" {
						cmd = "disconnect"
					} else {
						cmd = "rotate"
					}
				}
				return pendingCloudflareApproval{id: row.ID, action: sp.Cloudflare.Action, resumeCmd: cmd}
			}
		}
		for _, a := range attempts {
			if (a.ApprovalID != "" && a.ApprovalID == row.ID) || (a.RetireApprovalID != "" && a.RetireApprovalID == row.ID) {
				return pendingCloudflareApproval{id: row.ID, action: a.Action, resumeCmd: resumeCmdForAttempt(a)}
			}
		}
	}
	return pendingCloudflareApproval{}
}

func probeManualAgentHealth(ctx context.Context, agentHTTP *http.Client, target *agentclient.Target, secretName string) string {
	endpoint := agentURL(target.Base, target.Prefix, "ingress/status")
	res, err := askAgent(ctx, agentHTTP, endpoint, target.Token, http.MethodGet, nil)
	if err != nil {
		return "unavailable: agent ingress status request failed"
	}
	if res.Status != http.StatusOK {
		return fmt.Sprintf("unavailable: agent ingress status returned HTTP %d", res.Status)
	}
	var ing api.IngressStatus
	if err := json.Unmarshal(res.Data, &ing); err != nil {
		return "unavailable: invalid agent ingress status response"
	}
	if ing.Configured {
		if ing.Cloudflare != "" {
			return "ingress configured; cloudflare " + ing.Cloudflare
		}
		return "ingress configured"
	}
	if secretName != "" {
		return "manual secret " + secretName + " stored on agent; ingress not configured"
	}
	return "manual credential stored on agent; ingress not configured"
}

func writeCloudflareEnvironmentStatusJSON(out io.Writer, res cloudflareEnvironmentResult) error {
	doc := cloudflareEnvironmentStatusJSON{
		CloudflareCredentialStatus: res.status,
		AccessRequired:             res.accessRequired,
		Authentication:             res.Authentication,
		LocalAuthentication:        res.localAuth,
		Management:                 res.Management,
		TokenName:                  res.Name,
		TokenExpiry:                res.ExpiresAt,
		CredentialZones:            res.Zones,
		RequiredPermissions:        res.Required,
		VerifiedPermissions:        res.Verified,
		MissingPermissions:         res.Missing,
		UncheckedPermissions:       res.Unchecked,
		MetadataDiscrepancies:      res.metadataDiscrepancies,
		RecoverySteps:              res.Recovery,
		PreviousTokenID:            res.PreviousTokenID,
		ProviderVerification:       res.providerVerification,
		PendingApprovalID:          res.pendingApprovalID,
		RecordedSummary:            res.recordedSummary,
		AgentHealth:                res.agentHealth,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}

func writeCloudflareEnvironmentStatusText(out io.Writer, res cloudflareEnvironmentResult) {
	st := res.status
	fmt.Fprintf(out, "Environment    %s/%s\n", res.Project, res.Environment)
	if res.agentURL != "" {
		fmt.Fprintf(out, "Agent          %s\n", res.agentURL)
	}
	fmt.Fprintf(out, "Authentication %s\n", res.Authentication)
	if res.localAuth != "" {
		fmt.Fprintf(out, "Local auth     %s\n", formatLocalCloudflareAuth(res.localAuth))
	}
	fmt.Fprintf(out, "Management     %s\n", res.Management)
	detached := ""
	if st.Mode == "pending" {
		detached = " (of the detached token)"
	}
	if st.SecretName != "" {
		fmt.Fprintf(out, "Secret         %s%s\n", st.SecretName, detached)
	}
	if res.AccountID != "" {
		fmt.Fprintf(out, "Account        %s%s\n", res.AccountID, detached)
	}
	if st.Mode == "pending" && st.AppliedAccountID != "" {
		fmt.Fprintf(out, "Ingress uses   account %s\n", st.AppliedAccountID)
	}
	if res.Name != "" {
		if st.Current != nil {
			fmt.Fprintf(out, "Token          %s (%s)\n", res.Name, st.Current.ID)
		} else {
			fmt.Fprintf(out, "Token          %s\n", res.Name)
		}
	}
	if st.Mode == "managed" {
		if res.ExpiresAt != nil {
			fmt.Fprintf(out, "Expiry         %s\n", res.ExpiresAt.UTC().Format(time.RFC3339))
		} else {
			fmt.Fprintln(out, "Expiry         No scheduled expiry")
		}
	}
	if res.PreviousTokenID != "" {
		fmt.Fprintf(out, "Previous       %s\n", res.PreviousTokenID)
	}
	if res.pendingApprovalID != "" {
		fmt.Fprintf(out, "Approval       %s (pending)\n", res.pendingApprovalID)
	}
	if res.uncheckedApprovalID != "" {
		fmt.Fprintf(out, "Approval       %s (could not be checked)\n", res.uncheckedApprovalID)
	}
	if st.KeptTunnel != nil {
		fmt.Fprintf(out, "Kept tunnel    %s (%s)\n", st.KeptTunnel.Name, st.KeptTunnel.ID)
	}
	if res.accessRequired != nil && *res.accessRequired {
		fmt.Fprintln(out, "Access         required")
	}
	if res.recordedSummary != "" {
		fmt.Fprintf(out, "Recorded       %s\n", res.recordedSummary)
	}
	if res.providerVerification != "" {
		fmt.Fprintf(out, "Provider check %s\n", formatProviderVerification(res.providerVerification))
	}
	if res.agentHealth != "" {
		fmt.Fprintf(out, "Agent health   %s\n", terminalSafe(res.agentHealth))
	}
	if len(res.Checks) > 0 {
		parts := make([]string, 0, len(res.Checks))
		for _, ch := range res.Checks {
			parts = append(parts, ch.Kind+":"+ch.State)
		}
		fmt.Fprintf(out, "Agent reads    %s\n", strings.Join(parts, ", "))
	}
	if len(res.Zones) > 0 {
		fmt.Fprintf(out, "Zones          %s\n", strings.Join(res.Zones, ", "))
	}
	if len(res.Required) > 0 {
		fmt.Fprintf(out, "Required       %s\n", strings.Join(res.Required, ", "))
	}
	if len(res.Verified) > 0 {
		fmt.Fprintf(out, "Verified       %s\n", strings.Join(res.Verified, ", "))
	}
	if len(res.Missing) > 0 {
		fmt.Fprintf(out, "Missing        %s\n", strings.Join(res.Missing, ", "))
	}
	if len(res.Unchecked) > 0 {
		fmt.Fprintf(out, "Unchecked      %s\n", strings.Join(res.Unchecked, ", "))
	}
	if len(res.metadataDiscrepancies) > 0 {
		fmt.Fprintf(out, "Discrepancies  %s\n", strings.Join(res.metadataDiscrepancies, ", "))
	}
	if len(res.Recovery) > 0 {
		fmt.Fprintf(out, "Recovery       %s\n", strings.Join(res.Recovery, "; "))
	}
}

func formatLocalCloudflareAuth(state string) string {
	switch state {
	case "signed_in":
		return "signed in"
	case "signed_in_missing_scope":
		return "signed in (missing scope to verify tokens: run kedgr cloudflare login again)"
	case "signed_out":
		return "signed out"
	case "store_unavailable":
		return "unavailable store"
	case "renewal_failed":
		return "renewal failed"
	default:
		return state
	}
}

func formatProviderVerification(state string) string {
	switch state {
	case "verified":
		return "verified"
	case "mismatch":
		return "policy mismatch"
	case "metadata_mismatch":
		return "metadata mismatch"
	case "unchecked_offline":
		return "unchecked (offline)"
	case "unchecked_missing_scope":
		return "unchecked (missing account-api-tokens.write scope: run kedgr cloudflare login again)"
	case "unavailable":
		return "unavailable (provider readback failed)"
	default:
		return state
	}
}
