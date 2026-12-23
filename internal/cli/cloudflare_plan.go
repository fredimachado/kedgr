package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
)

const cloudflareConnectSyntax = "kedgr cloudflare connect --context PROJECT/ENV [--config FILE] [--manifest-dir DIR] [--account-id ID] [--dry-run] [--confirm PROJECT/ENV] [--resume] [--json]\n       kedgr cloudflare connect [-e ENV] [--project PROJECT] [--config FILE] [--manifest-dir DIR] [--account-id ID] [--dry-run] [--confirm PROJECT/ENV] [--resume] [--json]"

type cloudflarePlan struct {
	Project, Environment, Agent string
	Account                     cloudflare.Account
	Hosts                       []string
	Zones                       []cloudflare.AccountZone
	Required                    cloudflare.Requirements
	Policy                      cloudflare.CredentialPolicy
	Added, Removed, Retained    []string
	Action, SecretName          string
	ExpiresAt                   *time.Time
	Revision                    int64

	incomplete            bool
	incompleteReason      string
	missingScopes         []string
	additionalConsent     bool
	authorizedAdditional  bool
	accessPermissions     bool
	unresolvedPermissions []string
	preparation           *manifest.CloudflarePreparation
	snippet               string
	existingMode          string
	existingTokenID       string
	expiryKnown           bool

	// Preserve the first access decision without retaining credentials in the plan.
	sessionErr    error
	sessionScopes []string
}

type cloudflareConnectPreview struct {
	TargetProject       string                       `json:"target_project"`
	TargetEnvironment   string                       `json:"target_environment"`
	AgentURL            string                       `json:"agent_url"`
	CloudflareAccount   *cloudflareDiscoveryAccount  `json:"cloudflare_account,omitempty"`
	Hostnames           []string                     `json:"hostnames,omitempty"`
	MatchedZones        []cloudflareDiscoveryZone    `json:"matched_zones,omitempty"`
	CredentialPolicy    *cloudflare.CredentialPolicy `json:"credential_policy,omitempty"`
	AddedPermissions    []string                     `json:"added_permissions,omitempty"`
	RemovedPermissions  []string                     `json:"removed_permissions,omitempty"`
	RetainedPermissions []string                     `json:"retained_permissions,omitempty"`
	PlannedAction       string                       `json:"planned_action"`
	TargetSecret        string                       `json:"target_secret,omitempty"`
	PlannedExpiry       *time.Time                   `json:"planned_expiry,omitempty"`
	ExpiryState         string                       `json:"expiry_state,omitempty"`
	CredentialRevision  int64                        `json:"credential_revision"`
	CredentialMode      string                       `json:"credential_mode,omitempty"`
	CloudflareAccess    bool                         `json:"cloudflare_access,omitempty"`
	AdditionalConsent   bool                         `json:"additional_consent,omitempty"`
	Incomplete          bool                         `json:"incomplete,omitempty"`
	IncompleteReason    string                       `json:"incomplete_reason,omitempty"`
	MissingScopes       []string                     `json:"missing_scopes,omitempty"`
	ManifestOverlay     string                       `json:"manifest_overlay,omitempty"`
	ManifestSnippet     string                       `json:"manifest_snippet,omitempty"`
}

func manifestHasCloudflareAccess(m *manifest.Manifest) bool {
	if m == nil {
		return false
	}
	if m.Ingress != nil && m.Ingress.Cloudflare != nil && m.Ingress.Cloudflare.Access != nil {
		return true
	}
	for _, app := range m.Apps {
		for _, h := range app.Hostnames {
			if h.Access != nil && *h.Access != "" {
				return true
			}
		}
		for _, role := range app.Roles {
			if role.Access != nil && *role.Access != "" {
				return true
			}
		}
	}
	return false
}

func cloudflareRequirements(m *manifest.Manifest, status api.CloudflareCredentialStatus) cloudflare.Requirements {
	var cleanupZones []string
	if len(status.RequiredZoneIDs) > 0 {
		cleanupZones = slices.Clone(status.RequiredZoneIDs)
		slices.Sort(cleanupZones)
		cleanupZones = slices.Compact(cleanupZones)
	}
	dnsEnabled := m != nil && m.Ingress != nil && m.Ingress.Cloudflare != nil &&
		(m.Ingress.Cloudflare.DNS == nil || *m.Ingress.Cloudflare.DNS)
	var hosts []string
	if m != nil {
		hosts = manifest.PublishedHostnames(m)
	}
	needDNS := (dnsEnabled && len(hosts) > 0) || len(cleanupZones) > 0
	needAccess := manifestHasCloudflareAccess(m) || status.AccessOutstanding
	return cloudflare.Requirements{
		DNS:     needDNS,
		Access:  needAccess,
		ZoneIDs: cleanupZones,
	}
}

func planCloudflareConnection(ctx context.Context, target cloudflareTarget, f cloudflareFlags) (cloudflarePlan, error) {
	if target.agent == nil {
		return cloudflarePlan{}, errors.New("agent target required")
	}
	plan := cloudflarePlan{
		Project:      target.agent.Project,
		Environment:  target.agent.Env,
		Agent:        target.agent.Base.String(),
		Revision:     target.status.Revision,
		existingMode: target.status.Mode,
	}
	if target.status.Current != nil {
		plan.existingTokenID = target.status.Current.ID
	}

	if target.prep != nil {
		return planCloudflarePreparation(ctx, target, f, plan)
	}
	if target.loaded == nil || target.loaded.Manifest.Ingress == nil || target.loaded.Manifest.Ingress.Cloudflare == nil {
		return cloudflarePlan{}, errors.New("manifest does not configure ingress.cloudflare")
	}
	if err := checkCloudflareTargetConsistency(target.loaded, nil, target.status, f.accountID); err != nil {
		return cloudflarePlan{}, err
	}

	cf := target.loaded.Manifest.Ingress.Cloudflare
	dnsEnabled := cf.DNS == nil || *cf.DNS
	hosts := manifest.PublishedHostnames(target.loaded.Manifest)
	plan.Hosts = hosts
	plan.SecretName = cf.APITokenSecret

	baseReq := cloudflareRequirements(target.loaded.Manifest, target.status)
	cleanupZoneIDs := baseReq.ZoneIDs
	requiredScopes := requiredCloudflareOAuthScopes(baseReq.DNS, baseReq.Access)
	inspectionScopes := []string{
		cfoauth.ScopeAccountSettingsRead,
		cfoauth.ScopeZoneRead,
		cfoauth.ScopeAccountAPITokensWrite,
	}

	rt, rtErr := cloudflareRuntimeProvider()
	if rtErr != nil {
		plan.sessionErr = rtErr
		if f.dryRun {
			return incompleteCloudflarePlan(plan, cf.AccountID, "Cloudflare runtime is unavailable: "+rtErr.Error(), requiredScopes), nil
		}
		return cloudflarePlan{}, rtErr
	}
	mgr, mgrErr := f.sessionManager()
	if mgrErr != nil {
		plan.sessionErr = mgrErr
		if f.dryRun {
			return incompleteCloudflarePlan(plan, cf.AccountID, "Cloudflare session is unavailable; run kedgr cloudflare login.", requiredScopes), nil
		}
		return cloudflarePlan{}, mgrErr
	}
	grant, accessErr := mgr.Access(ctx)
	plan.sessionErr = accessErr
	plan.sessionScopes = slices.Clone(grant.Scopes)
	if accessErr != nil {
		if ctx.Err() != nil || errors.Is(accessErr, context.Canceled) {
			return cloudflarePlan{}, accessErr
		}
		if f.dryRun {
			return incompleteCloudflarePlan(plan, cf.AccountID, cloudflareIncompleteSessionMessage(accessErr), requiredScopes), nil
		}
		return cloudflarePlan{}, accessErr
	}
	missingAll := missingCloudflareScopes(grant.Scopes, requiredScopes)
	if missingInspect := missingCloudflareScopes(grant.Scopes, inspectionScopes); len(missingInspect) > 0 {
		if f.dryRun {
			reason := "Cloudflare session is missing required permissions (" + strings.Join(missingAll, ", ") + "); run kedgr cloudflare login."
			return incompleteCloudflarePlan(plan, cf.AccountID, reason, missingAll), nil
		}
		return cloudflarePlan{}, fmt.Errorf("Cloudflare session is missing required permissions (%s); run kedgr cloudflare login", strings.Join(missingAll, ", ")) //nolint:staticcheck // Cloudflare is a proper name.
	}

	client := cloudflareAPIClient(rt, grant.AccessToken)
	accounts, err := client.Accounts(ctx)
	if err != nil {
		return cloudflarePlan{}, fmt.Errorf("Cloudflare account discovery failed: %w", err) //nolint:staticcheck // Cloudflare is a proper name.
	}
	allZones, err := discoverAllCloudflareZones(ctx, client, accounts)
	if err != nil {
		return cloudflarePlan{}, fmt.Errorf("Cloudflare zone discovery failed: %w", err) //nolint:staticcheck // Cloudflare is a proper name.
	}
	discovery := cloudflare.Discovery{Accounts: accounts, Zones: allZones}

	fixedAccountID := cf.AccountID
	if fixedAccountID == "" && f.accountID != "" {
		fixedAccountID = f.accountID
	}
	if fixedAccountID == "" {
		if target.status.Current != nil {
			fixedAccountID = target.status.Current.AccountID
		} else if target.status.Previous != nil {
			fixedAccountID = target.status.Previous.AccountID
		} else {
			fixedAccountID = target.status.AppliedAccountID
		}
	}

	account, manifestZoneIDs, err := resolveCloudflareAccountAndZones(discovery, fixedAccountID, dnsEnabled, hosts)
	if err != nil {
		return cloudflarePlan{}, err
	}
	plan.Account = account

	// Ensure no persisted cleanup zone belongs to a different accessible account.
	zoneByID := make(map[string]cloudflare.AccountZone, len(allZones))
	for _, z := range allZones {
		if z.AccountID == account.ID {
			zoneByID[z.Zone.ID] = z
		} else if slices.Contains(cleanupZoneIDs, z.Zone.ID) {
			return cloudflarePlan{}, fmt.Errorf("persisted DNS cleanup zone %s belongs to Cloudflare account %s, not %s", z.Zone.ID, z.AccountID, account.ID)
		}
	}

	manifestZoneSet := make(map[string]bool, len(manifestZoneIDs))
	for _, zID := range manifestZoneIDs {
		manifestZoneSet[zID] = true
	}
	cleanupOnlySet := make(map[string]bool)
	allZoneIDs := slices.Clone(manifestZoneIDs)
	for _, zID := range cleanupZoneIDs {
		if !manifestZoneSet[zID] {
			cleanupOnlySet[zID] = true
			allZoneIDs = append(allZoneIDs, zID)
		}
	}
	slices.Sort(allZoneIDs)
	allZoneIDs = slices.Compact(allZoneIDs)

	plan.Zones = make([]cloudflare.AccountZone, 0, len(allZoneIDs))
	for _, zID := range allZoneIDs {
		if z, ok := zoneByID[zID]; ok {
			plan.Zones = append(plan.Zones, z)
		} else {
			plan.Zones = append(plan.Zones, cloudflare.AccountZone{
				AccountID: account.ID,
				Zone:      cloudflare.Zone{ID: zID},
			})
		}
	}
	slices.SortFunc(plan.Zones, func(a, b cloudflare.AccountZone) int {
		if c := cmp.Compare(a.Zone.Name, b.Zone.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Zone.ID, b.Zone.ID)
	})

	plan.Required = cloudflare.Requirements{
		DNS:     len(allZoneIDs) > 0,
		Access:  baseReq.Access,
		ZoneIDs: allZoneIDs,
	}

	zoneNames := make(map[string]string, len(allZones))
	for _, z := range allZones {
		if z.AccountID == account.ID {
			zoneNames[z.Zone.ID] = z.Zone.Name
		}
	}

	// Cloudflare's OAuth permission_groups endpoint returns only the groups the
	// current grant can confer, so check required OAuth scopes before catalog
	// discovery and policy resolution.
	finalRequiredScopes := requiredCloudflareOAuthScopes(plan.Required.DNS, plan.Required.Access)
	if missing := missingCloudflareScopes(grant.Scopes, finalRequiredScopes); len(missing) > 0 {
		if target.status.Previous != nil {
			plan.Action = "resume_required"
			plan.expiryKnown = false
			plan.Added, plan.Retained = plannedPermissionsByName(plan.Required, target.status, plan.Action, zoneNames, cleanupOnlySet)
			return plan, nil
		}
		return incompleteScopeCloudflarePlan(plan, target.status, zoneNames, cleanupOnlySet, missing), nil
	}

	groups, err := client.PermissionGroups(ctx, account.ID)
	if err != nil {
		return cloudflarePlan{}, fmt.Errorf("Cloudflare permission-group discovery failed: %w", err) //nolint:staticcheck // Cloudflare is a proper name.
	}
	policy, err := cloudflare.ResolvePolicy(account.ID, plan.Required, groups)
	if err != nil {
		return cloudflarePlan{}, fmt.Errorf("Cloudflare policy calculation failed: %w", err) //nolint:staticcheck // Cloudflare is a proper name.
	}
	plan.Policy = policy
	plan.accessPermissions = policy.HasAccessPermissions(groups)

	groupNames := make(map[string]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}

	plannedGrants := formatPolicyGrants(policy, groupNames, zoneNames)
	switch {
	case target.status.Previous != nil:
		plan.Action = "resume_required"
		plan.expiryKnown = false
		plan.Added, plan.Retained = splitFreshGrants(plannedGrants, cleanupOnlySet)
	case target.status.Mode == "managed" && target.status.Current != nil:
		existingGrants := formatPolicyGrants(target.status.Current.Policy, groupNames, zoneNames)
		plan.Added, plan.Removed, plan.Retained = diffPolicyGrants(existingGrants, plannedGrants, cleanupOnlySet)
		plan.Action, plan.ExpiresAt, plan.expiryKnown, err = decideManagedCloudflareAction(ctx, client, account.ID, target, policy)
		if err != nil {
			return cloudflarePlan{}, err
		}
	case target.status.Mode == "manual":
		plan.Action = "migrate"
		plan.expiryKnown = true
		plan.Added, plan.Retained = splitFreshGrants(plannedGrants, cleanupOnlySet)
	default:
		plan.Action = "create"
		plan.expiryKnown = true
		plan.Added, plan.Retained = splitFreshGrants(plannedGrants, cleanupOnlySet)
	}
	return plan, nil
}

var errCloudflareAccountAmbiguous = errors.New("multiple Cloudflare accounts are eligible")

func planCloudflarePreparation(ctx context.Context, target cloudflareTarget, f cloudflareFlags, plan cloudflarePlan) (cloudflarePlan, error) {
	prep := *target.prep
	plan.Hosts = slices.Clone(prep.Hosts)
	if prep.MissingSecret {
		plan.SecretName = "CLOUDFLARE_API_TOKEN"
	} else {
		plan.SecretName = target.status.SecretName
	}
	plan.Action = "prepare_manifest"
	plan.preparation = &prep

	fixedAccountID := prep.AccountID
	if fixedAccountID == "" && f.accountID != "" {
		fixedAccountID = f.accountID
	}
	if fixedAccountID == "" {
		if target.status.Current != nil {
			fixedAccountID = target.status.Current.AccountID
		} else if target.status.Previous != nil {
			fixedAccountID = target.status.Previous.AccountID
		}
	}

	suggestedAccountID := fixedAccountID
	rt, rtErr := cloudflareRuntimeProvider()
	mgr, mgrErr := f.sessionManager()
	if rtErr == nil && mgrErr == nil {
		if grant, err := mgr.Access(ctx); err == nil {
			c := cloudflareAPIClient(rt, grant.AccessToken)
			if accounts, err := c.Accounts(ctx); err == nil {
				var allZones []cloudflare.AccountZone
				zonesOK := true
				if prep.DNS && len(prep.Hosts) > 0 {
					var zErr error
					allZones, zErr = discoverAllCloudflareZones(ctx, c, accounts)
					if zErr != nil {
						zonesOK = false
					}
				}
				if zonesOK {
					discovery := cloudflare.Discovery{Accounts: accounts, Zones: allZones}
					acct, _, eligErr := resolveCloudflareAccountAndZones(discovery, fixedAccountID, prep.DNS, prep.Hosts)
					switch {
					case eligErr == nil:
						suggestedAccountID = acct.ID
						plan.Account = acct
					case errors.Is(eligErr, errCloudflareAccountAmbiguous):
						suggestedAccountID = ""
					default:
						return cloudflarePlan{}, eligErr
					}
				}
			}
		}
	}

	snippet, err := cloudflareManifestSnippet(prep, suggestedAccountID)
	if err != nil {
		return cloudflarePlan{}, err
	}
	plan.snippet = snippet + "After editing the manifest, run kedgr cloudflare connect again.\n"
	return plan, nil
}

func incompleteCloudflarePlan(plan cloudflarePlan, accountID, reason string, missingScopes []string) cloudflarePlan {
	if accountID != "" {
		plan.Account.ID = accountID
	}
	plan.Action = "incomplete"
	plan.incomplete = true
	plan.incompleteReason = reason
	plan.missingScopes = slices.Clone(missingScopes)
	return plan
}

func managedCredentialNeedsReplacement(status api.CloudflareCredentialStatus, req cloudflare.Requirements) bool {
	cur := status.Current
	if cur == nil {
		return false
	}
	if cur.AccessPermissions != req.Access || !sameSortedStrings(cur.ZoneIDs, req.ZoneIDs) {
		return true
	}
	for _, ch := range status.Checks {
		switch ch.State {
		case "ok", "unavailable", "unchecked":
		default:
			return true
		}
	}
	return false
}

func incompleteScopeCloudflarePlan(plan cloudflarePlan, status api.CloudflareCredentialStatus, zoneNames map[string]string, cleanupOnlyZones map[string]bool, missingScopes []string) cloudflarePlan {
	switch {
	case status.Mode == "managed" && status.Current != nil:
		if managedCredentialNeedsReplacement(status, plan.Required) {
			plan.Action = "replace"
		} else {
			plan.Action = "incomplete"
		}
	case status.Mode == "manual":
		plan.Action = "migrate"
	default:
		plan.Action = "create"
	}
	plan.incomplete = true
	plan.additionalConsent = true
	plan.missingScopes = slices.Clone(missingScopes)
	if plan.Action == "incomplete" {
		plan.incompleteReason = fmt.Sprintf("additional Cloudflare sign-in permissions (%s) are required; exact permission groups and whether the managed credential needs updating are resolved after authorization", strings.Join(missingScopes, ", "))
		plan.unresolvedPermissions, plan.Retained = plannedPermissionsByName(plan.Required, status, "create", zoneNames, cleanupOnlyZones)
		return plan
	}
	plan.incompleteReason = fmt.Sprintf("additional Cloudflare sign-in permissions (%s) are required; exact permission groups are resolved after authorization", strings.Join(missingScopes, ", "))
	plan.Added, plan.Retained = plannedPermissionsByName(plan.Required, status, plan.Action, zoneNames, cleanupOnlyZones)
	return plan
}

func plannedPermissionsByName(req cloudflare.Requirements, status api.CloudflareCredentialStatus, action string, zoneNames map[string]string, cleanupOnlyZones map[string]bool) (added, retained []string) {
	perms := cloudflare.Permissions(req.DNS, req.Access)
	if action == "replace" && status.Current != nil {
		cur := status.Current
		for _, perm := range perms {
			if perm.ResourceScope == "com.cloudflare.api.account" {
				isAccess := perm.OAuthScope == cfoauth.ScopeAccessWrite || perm.OAuthScope == cfoauth.ScopeAccessAcctWrite
				if isAccess && !cur.AccessPermissions {
					added = append(added, fmt.Sprintf("%s (account)", perm.Name))
				}
				continue
			}
			for _, zID := range req.ZoneIDs {
				scopeLabel := zID
				if name := zoneNames[zID]; name != "" {
					scopeLabel = fmt.Sprintf("%s, %s", name, zID)
				}
				label := fmt.Sprintf("%s (%s)", perm.Name, scopeLabel)
				if cleanupOnlyZones[zID] {
					retained = append(retained, label)
				} else if !slices.Contains(cur.ZoneIDs, zID) {
					added = append(added, label)
				}
			}
		}
	} else {
		for _, perm := range perms {
			if perm.ResourceScope == "com.cloudflare.api.account" {
				added = append(added, fmt.Sprintf("%s (account)", perm.Name))
				continue
			}
			for _, zID := range req.ZoneIDs {
				scopeLabel := zID
				if name := zoneNames[zID]; name != "" {
					scopeLabel = fmt.Sprintf("%s, %s", name, zID)
				}
				label := fmt.Sprintf("%s (%s)", perm.Name, scopeLabel)
				if cleanupOnlyZones[zID] {
					retained = append(retained, label)
				} else {
					added = append(added, label)
				}
			}
		}
	}

	slices.Sort(added)
	added = slices.Compact(added)
	slices.Sort(retained)
	retained = slices.Compact(retained)
	return added, retained
}

func requiredCloudflareOAuthScopes(needDNS, needAccess bool) []string {
	scopes := []string{"account-settings.read", "zone.read", "account-api-tokens.write"}
	for _, perm := range cloudflare.Permissions(needDNS, needAccess) {
		if perm.OAuthScope != "" && !slices.Contains(scopes, perm.OAuthScope) {
			scopes = append(scopes, perm.OAuthScope)
		}
	}
	slices.Sort(scopes)
	return scopes
}

func missingCloudflareScopes(granted, required []string) []string {
	var missing []string
	for _, s := range required {
		if !slices.Contains(granted, s) {
			missing = append(missing, s)
		}
	}
	return missing
}

func cloudflareIncompleteSessionMessage(err error) string {
	switch {
	case errors.Is(err, cfoauth.ErrPersistenceFailed):
		return "Cloudflare renewed the session but could not save it; run kedgr cloudflare login."
	case errors.Is(err, cfoauth.ErrNotSignedIn):
		return "Not signed in to Cloudflare; run kedgr cloudflare login."
	case errors.Is(err, cfoauth.ErrStoreUnavailable):
		return "Cloudflare credential store is unavailable; sign in interactively or use manual secret setup."
	case errors.Is(err, cfoauth.ErrInvalidGrant), errors.Is(err, cfoauth.ErrAuthorizationFailed), errors.Is(err, cfoauth.ErrMissingRequiredScope):
		return "Cloudflare authorization expired or was refused; run kedgr cloudflare login."
	case errors.Is(err, cfoauth.ErrCorruptSession):
		return "Saved Cloudflare session is unreadable; run kedgr cloudflare logout before signing in again."
	default:
		return "Cloudflare session renewal is unavailable; try again later or run kedgr cloudflare login."
	}
}

func discoverAllCloudflareZones(ctx context.Context, client *cloudflare.Client, accounts []cloudflare.Account) ([]cloudflare.AccountZone, error) {
	var all []cloudflare.AccountZone
	for _, a := range accounts {
		zones, err := client.AccountZones(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		all = append(all, zones...)
	}
	return all, nil
}

func resolveCloudflareAccountAndZones(discovery cloudflare.Discovery, fixedAccountID string, dnsEnabled bool, hosts []string) (cloudflare.Account, []string, error) {
	accountByID := make(map[string]cloudflare.Account, len(discovery.Accounts))
	eligible := make(map[string]bool, len(discovery.Accounts))
	for _, a := range discovery.Accounts {
		accountByID[a.ID] = a
		eligible[a.ID] = true
	}
	if fixedAccountID != "" {
		if _, ok := accountByID[fixedAccountID]; !ok {
			return cloudflare.Account{}, nil, fmt.Errorf("Cloudflare account %s is not accessible to the current Cloudflare session", fixedAccountID) //nolint:staticcheck // Cloudflare is a proper name.
		}
		eligible = map[string]bool{fixedAccountID: true}
	}

	hostMatches := make(map[string][]cloudflare.AccountZone, len(hosts))
	if dnsEnabled && len(hosts) > 0 {
		for _, host := range hosts {
			matches, matchErr := discovery.Match(host)
			if len(matches) == 0 {
				if matchErr != nil {
					return cloudflare.Account{}, nil, fmt.Errorf("no accessible Cloudflare zone matches hostname %s: %w", host, matchErr)
				}
				return cloudflare.Account{}, nil, fmt.Errorf("no accessible Cloudflare zone matches hostname %s", host)
			}
			hostMatches[host] = matches
			matchAccounts := make(map[string]bool, len(matches))
			for _, m := range matches {
				matchAccounts[m.AccountID] = true
			}
			for id := range eligible {
				if !matchAccounts[id] {
					delete(eligible, id)
				}
			}
			if len(eligible) == 0 {
				if fixedAccountID != "" {
					return cloudflare.Account{}, nil, fmt.Errorf("hostname %s resolves to zone %s in Cloudflare account %s, not %s", host, matches[0].Zone.Name, matches[0].AccountID, fixedAccountID)
				}
				return cloudflare.Account{}, nil, fmt.Errorf("manifest hostnames require different Cloudflare accounts (conflict at %s in account %s)", host, matches[0].AccountID)
			}
		}
	}

	eligibleIDs := make([]string, 0, len(eligible))
	for id := range eligible {
		eligibleIDs = append(eligibleIDs, id)
	}
	slices.Sort(eligibleIDs)

	switch len(eligibleIDs) {
	case 0:
		return cloudflare.Account{}, nil, errors.New("no accessible Cloudflare account is eligible for this environment")
	case 1:
		chosen := accountByID[eligibleIDs[0]]
		var zoneIDs []string
		if dnsEnabled {
			for _, host := range hosts {
				for _, m := range hostMatches[host] {
					if m.AccountID == chosen.ID {
						zoneIDs = append(zoneIDs, m.Zone.ID)
					}
				}
			}
			slices.Sort(zoneIDs)
			zoneIDs = slices.Compact(zoneIDs)
		}
		return chosen, zoneIDs, nil
	default:
		return cloudflare.Account{}, nil, fmt.Errorf("%w (%s): specify --account-id", errCloudflareAccountAmbiguous, strings.Join(eligibleIDs, ", "))
	}
}

type formattedGrant struct {
	key    string
	zoneID string
	label  string
}

func formatPolicyGrants(policy cloudflare.CredentialPolicy, groupNames, zoneNames map[string]string) map[string]formattedGrant {
	grants := make(map[string]formattedGrant)
	for _, p := range policy.Policies {
		zoneID, isZone := strings.CutPrefix(p.Resource, "com.cloudflare.api.account.zone.")
		scopeLabel := "account"
		if isZone {
			if name := zoneNames[zoneID]; name != "" {
				scopeLabel = fmt.Sprintf("%s, %s", name, zoneID)
			} else {
				scopeLabel = zoneID
			}
		}
		for _, gid := range p.GroupIDs {
			name := groupNames[gid]
			if name == "" {
				name = gid
			}
			k := p.Resource + "\x00" + gid
			grants[k] = formattedGrant{
				key:    k,
				zoneID: zoneID,
				label:  fmt.Sprintf("%s (%s)", name, scopeLabel),
			}
		}
	}
	return grants
}

func splitFreshGrants(planned map[string]formattedGrant, cleanupOnlyZones map[string]bool) (added, retained []string) {
	for _, g := range planned {
		if g.zoneID != "" && cleanupOnlyZones[g.zoneID] {
			retained = append(retained, g.label)
		} else {
			added = append(added, g.label)
		}
	}
	slices.Sort(added)
	slices.Sort(retained)
	return added, retained
}

func diffPolicyGrants(existing, planned map[string]formattedGrant, cleanupOnlyZones map[string]bool) (added, removed, retained []string) {
	for k, g := range planned {
		if g.zoneID != "" && cleanupOnlyZones[g.zoneID] {
			retained = append(retained, g.label)
		} else if _, ok := existing[k]; !ok {
			added = append(added, g.label)
		}
	}
	for k, g := range existing {
		if _, ok := planned[k]; !ok {
			removed = append(removed, g.label)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	slices.Sort(retained)
	return added, removed, retained
}

func decideManagedCloudflareAction(ctx context.Context, client *cloudflare.Client, accountID string, target cloudflareTarget, planned cloudflare.CredentialPolicy) (action string, expiresAt *time.Time, expiryKnown bool, err error) {
	cur := target.status.Current
	allAgentOK := len(target.status.Checks) > 0
	agentHardFail := false
	agentUnavailable := false
	for _, ch := range target.status.Checks {
		switch ch.State {
		case "ok":
		case "unavailable", "unchecked":
			allAgentOK = false
			agentUnavailable = true
		default:
			allAgentOK = false
			agentHardFail = true
		}
	}

	recordedMatches := cur.Policy.Equal(planned)
	liveTok, err := client.AccountToken(ctx, accountID, cur.ID)
	if err != nil {
		if errors.Is(err, cloudflare.ErrAuthRejected) || errors.Is(err, cloudflare.ErrPermissionRefused) {
			return "", nil, false, fmt.Errorf("Cloudflare token inspection failed: %w", err) //nolint:staticcheck // Cloudflare is a proper name.
		}
		if !recordedMatches || agentHardFail {
			return "replace", nil, true, nil
		}
		return "unknown", nil, false, nil
	}
	if liveTok.ID != cur.ID {
		if !recordedMatches || agentHardFail {
			return "replace", nil, true, nil
		}
		return "unknown", nil, false, nil
	}

	liveActive := strings.EqualFold(liveTok.Status, "active") && (liveTok.ExpiresAt == nil || time.Now().Before(*liveTok.ExpiresAt))
	if !liveActive || !liveTok.Policy.Equal(planned) || !recordedMatches || agentHardFail {
		return "replace", nil, true, nil
	}
	var verifiedExpiry *time.Time
	if liveTok.ExpiresAt != nil {
		t := liveTok.ExpiresAt.UTC()
		verifiedExpiry = &t
	}
	if agentUnavailable || !allAgentOK {
		return "unknown", verifiedExpiry, true, nil
	}
	return "noop", verifiedExpiry, true, nil
}

func runCloudflareConnect(args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	fset := cloudflareFlagSet("connect", &opts, errout)
	usageLine := "usage: " + cloudflareConnectSyntax
	if flagSetHasDashDash(fset, args) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if helpCode, ok := flagSetHelp(fset, args, out, usageLine); ok {
		return helpCode
	}
	if fset.Parse(args) != nil {
		return 2
	}
	recordSelectionVisits(fset, &opts.selection)
	accountIDGiven := false
	fset.Visit(func(fl *flag.Flag) {
		if fl.Name == "account-id" {
			accountIDGiven = true
		}
	})
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if accountIDGiven && !cloudflare.ValidResourceID(opts.accountID) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if opts.resume {
		if opts.dryRun {
			return refuseUsage(errout, "--resume cannot be combined with --dry-run", usageLine, false)
		}
		if accountIDGiven {
			return refuseUsage(errout, "--resume cannot be combined with --account-id", usageLine, false)
		}
		if opts.selection.dirGiven {
			return refuseUsage(errout, "--resume cannot be combined with --manifest-dir", usageLine, false)
		}
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	target, err := resolveCloudflareTarget(ctx, "cloudflare connect", opts)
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

	if opts.resume {
		resumePlan, outcome, rErr := runCloudflareResume(ctx, target, opts, out, errout)
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		if opts.asJSON {
			if encErr := writeCloudflareConnectOutcomeJSON(out, resumePlan, outcome); encErr != nil {
				fmt.Fprintln(errout, encErr)
				return 1
			}
		} else {
			formatCloudflareResumeOutcome(out, resumePlan, outcome)
		}
		if outcome.State == "held" {
			return exitHeld
		}
		if rErr != nil {
			fmt.Fprintln(errout, terminalSafe(rErr.Error()))
			return 1
		}
		return 0
	}

	plan, err := planCloudflareConnection(ctx, target, opts)
	if err != nil {
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}

	if opts.dryRun || plan.preparation != nil || (plan.incomplete && !plan.additionalConsent) {
		if opts.asJSON {
			if err := writeCloudflareConnectJSON(out, plan); err != nil {
				fmt.Fprintln(errout, err)
				return 1
			}
		} else {
			writeCloudflareConnectText(out, plan, styleFor(out, true))
		}
		if plan.preparation != nil || (plan.incomplete && !plan.additionalConsent) {
			return 1
		}
		return 0
	}

	outcome, err := connectCloudflare(ctx, target, plan, opts, out, errout)
	if isInterrupt(ctx) {
		fmt.Fprintln(errout, "interrupted")
		return 130
	}
	if opts.asJSON {
		if encErr := writeCloudflareConnectOutcomeJSON(out, plan, outcome); encErr != nil {
			fmt.Fprintln(errout, encErr)
			return 1
		}
	} else {
		writeCloudflareConnectOutcomeText(out, plan, outcome)
	}
	if outcome.State == "held" {
		return exitHeld
	}
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	return 0
}

func writeCloudflareConnectJSON(out io.Writer, plan cloudflarePlan) error {
	preview := cloudflareConnectPreview{
		TargetProject:       plan.Project,
		TargetEnvironment:   plan.Environment,
		AgentURL:            plan.Agent,
		Hostnames:           plan.Hosts,
		AddedPermissions:    plan.Added,
		RemovedPermissions:  plan.Removed,
		RetainedPermissions: plan.Retained,
		PlannedAction:       plan.Action,
		TargetSecret:        plan.SecretName,
		PlannedExpiry:       plan.ExpiresAt,
		CredentialRevision:  plan.Revision,
		CredentialMode:      plan.existingMode,
		CloudflareAccess:    plan.Required.Access,
		AdditionalConsent:   plan.additionalConsent,
		Incomplete:          plan.incomplete,
		IncompleteReason:    plan.incompleteReason,
		MissingScopes:       plan.missingScopes,
	}
	if plan.preparation == nil && !plan.incomplete {
		switch {
		case plan.ExpiresAt != nil:
			preview.ExpiryState = "scheduled"
		case plan.expiryKnown:
			preview.ExpiryState = "none"
		default:
			preview.ExpiryState = "unknown"
		}
	}
	if plan.Account.ID != "" {
		preview.CloudflareAccount = &cloudflareDiscoveryAccount{ID: plan.Account.ID, Name: plan.Account.Name}
	}
	if len(plan.Zones) > 0 {
		preview.MatchedZones = make([]cloudflareDiscoveryZone, 0, len(plan.Zones))
		for _, z := range plan.Zones {
			preview.MatchedZones = append(preview.MatchedZones, cloudflareDiscoveryZone{
				AccountID: z.AccountID,
				ID:        z.Zone.ID,
				Name:      z.Zone.Name,
				Status:    z.Zone.Status,
			})
		}
	}
	if len(plan.Policy.Policies) > 0 {
		p := plan.Policy
		preview.CredentialPolicy = &p
	}
	if plan.preparation != nil {
		preview.ManifestOverlay = plan.preparation.Overlay
		preview.ManifestSnippet = plan.snippet
	}
	b, err := json.MarshalIndent(preview, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}

func writeCloudflareConnectText(out io.Writer, plan cloudflarePlan, s cliStyle) {
	fmt.Fprintf(out, "%s%s/%s\n", s.paint(toneMuted, "Environment   "), terminalSafe(plan.Project), terminalSafe(plan.Environment))
	fmt.Fprintf(out, "%s%s\n", s.paint(toneMuted, "Agent         "), terminalSafe(plan.Agent))
	if plan.Account.ID != "" {
		if plan.Account.Name != "" {
			fmt.Fprintf(out, "%s%s %s\n", s.paint(toneMuted, "Account       "), terminalSafe(plan.Account.Name), s.paint(toneMuted, "("+terminalSafe(plan.Account.ID)+")"))
		} else {
			fmt.Fprintf(out, "%s%s\n", s.paint(toneMuted, "Account       "), terminalSafe(plan.Account.ID))
		}
	}
	if len(plan.Hosts) > 0 {
		fmt.Fprintf(out, "%s%s\n", s.paint(toneMuted, "Hostnames     "), terminalSafe(strings.Join(plan.Hosts, ", ")))
	}
	if len(plan.Zones) > 0 {
		zoneLabels := make([]string, 0, len(plan.Zones))
		for _, z := range plan.Zones {
			if z.Zone.Name != "" {
				zoneLabels = append(zoneLabels, terminalSafe(z.Zone.Name)+" "+s.paint(toneMuted, "("+terminalSafe(z.Zone.ID)+")"))
			} else {
				zoneLabels = append(zoneLabels, terminalSafe(z.Zone.ID))
			}
		}
		fmt.Fprintf(out, "%s%s\n", s.paint(toneMuted, "Zones         "), strings.Join(zoneLabels, ", "))
	}
	if plan.SecretName != "" {
		fmt.Fprintf(out, "%s%s\n", s.paint(toneMuted, "Secret        "), terminalSafe(plan.SecretName))
	}
	if plan.preparation != nil {
		fmt.Fprintf(out, "\n%s", plan.snippet)
		return
	}
	if plan.incomplete && !plan.additionalConsent {
		fmt.Fprintln(out, "\n"+s.paint(toneWarning, "Preview incomplete: "+terminalSafe(plan.incompleteReason)))
		return
	}
	if plan.Action == "replace" && plan.additionalConsent {
		fmt.Fprintln(out, "\n"+s.paint(toneWarning, "Cloudflare credentials need updating."))
	}
	accessAdded, otherAdded := splitAddedAccessPermissions(plan.Added)
	if len(accessAdded) > 0 {
		fmt.Fprintln(out, "\n"+s.paint(toneBold, "Add account-wide permissions:"))
		for _, item := range accessAdded {
			fmt.Fprintln(out, "  "+s.paint(toneOK, "+ "+terminalSafe(item)))
		}
	}
	if len(otherAdded) > 0 {
		fmt.Fprintln(out, "\n"+s.paint(toneBold, "Added permissions:"))
		for _, item := range otherAdded {
			fmt.Fprintln(out, "  "+s.paint(toneOK, "+ "+terminalSafe(item)))
		}
	}
	if len(plan.Retained) > 0 {
		fmt.Fprintln(out, "\n"+s.paint(toneBold, "Retained for cleanup:"))
		for _, item := range plan.Retained {
			fmt.Fprintln(out, "  "+s.paint(toneWarning, "~ "+terminalSafe(item)))
		}
	}
	if len(plan.Removed) > 0 {
		fmt.Fprintln(out, "\n"+s.paint(toneBold, "Removed permissions:"))
		for _, item := range plan.Removed {
			fmt.Fprintln(out, "  "+s.paint(toneError, "- "+terminalSafe(item)))
		}
	}
	if len(plan.unresolvedPermissions) > 0 {
		fmt.Fprintln(out, "\n"+s.paint(toneBold, "Permissions to verify after authorization:"))
		for _, item := range plan.unresolvedPermissions {
			fmt.Fprintf(out, "  %s\n", terminalSafe(item))
		}
	}
	if plan.additionalConsent {
		fmt.Fprintln(out, "\n"+s.paint(toneWarning, "Additional Cloudflare consent is required."))
	}
	if plan.incomplete {
		fmt.Fprintln(out, "\n"+s.paint(toneWarning, "Preview incomplete: "+terminalSafe(plan.incompleteReason)))
		return
	}
	switch {
	case plan.ExpiresAt != nil:
		fmt.Fprintf(out, "\n%s%s\n", s.paint(toneMuted, "Expiry        "), plan.ExpiresAt.UTC().Format(time.RFC3339))
	case plan.expiryKnown:
		fmt.Fprintln(out, "\n"+s.paint(toneMuted, "Expiry        ")+"No scheduled expiry")
	default:
		fmt.Fprintln(out, "\n"+s.paint(toneMuted, "Expiry        ")+"Unknown")
	}
	fmt.Fprintf(out, "%s%s\n", s.paint(toneMuted, "Action        "), terminalSafe(cloudflareActionDescription(plan.Action)))
}

func cloudflareActionDescription(action string) string {
	switch action {
	case "create":
		return "Create a dedicated Cloudflare credential"
	case "migrate":
		return "Replace manual secret with a managed Cloudflare credential"
	case "replace":
		return "Replace the managed Cloudflare credential"
	case "noop":
		return "No change required"
	case "unknown":
		return "Unable to verify current credential at Cloudflare; no replacement planned"
	case "resume_required":
		return "Finish pending previous credential retirement with --resume"
	case "prepare_manifest":
		return "Update manifest before connecting"
	default:
		return action
	}
}

func splitAddedAccessPermissions(added []string) (accessLabels, other []string) {
	for _, item := range added {
		switch item {
		case "Access: Apps and Policies Write (account)":
			accessLabels = append(accessLabels, "Access Apps and Policies Edit")
		case "Access: Organizations, Identity Providers, and Groups Write (account)":
			accessLabels = append(accessLabels, "Access Organizations, Identity Providers, and Groups Edit")
		default:
			other = append(other, item)
		}
	}
	return accessLabels, other
}
