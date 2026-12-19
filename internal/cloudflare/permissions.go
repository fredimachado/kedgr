package cloudflare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	resourceScopeAccount   = "com.cloudflare.api.account"
	resourceScopeZone      = "com.cloudflare.api.account.zone"
	accountResourcePrefix  = resourceScopeAccount + "."
	zoneResourcePrefix     = resourceScopeZone + "."
	tunnelWriteTemplateKey = "c07321b023e944ff818fec44d8203567"
	maxResourceIDLen       = 128
)

// Permission describes one Cloudflare permission used by managed ingress.
// Name and ResourceScope select the entry in Cloudflare's account permission-group
// catalog; OAuthScope is the corresponding operator OAuth scope identifier;
// TemplateKey and TemplateType populate Cloudflare's manual API token link when
// TemplateKey is non-empty.
type Permission struct {
	Name, ResourceScope string
	OAuthScope          string
	TemplateKey         string
	TemplateType        string
}

// Requirements describes the ingress capabilities and exact zones an
// environment credential requires.
type Requirements struct {
	DNS, Access bool
	ZoneIDs     []string
}

// PermissionGroup is one entry returned by Cloudflare's account permission-group
// catalog.
type PermissionGroup struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

// Policy grants a set of permission group IDs on one exact Cloudflare resource
// key, such as com.cloudflare.api.account.<id> or
// com.cloudflare.api.account.zone.<id>.
type Policy struct {
	Resource string   `json:"resource"`
	GroupIDs []string `json:"group_ids"`
}

// CredentialPolicy is the normalized allow policy for one Cloudflare account
// API token.
type CredentialPolicy struct {
	AccountID string   `json:"account_id"`
	Policies  []Policy `json:"policies"`
}

type wirePermissionGroup struct {
	ID string `json:"id"`
}

type wirePolicy struct {
	Effect           string                     `json:"effect"`
	Resources        map[string]json.RawMessage `json:"resources"`
	PermissionGroups []wirePermissionGroup      `json:"permission_groups"`
	Condition        json.RawMessage            `json:"condition,omitempty"`
}

// Permissions returns the Cloudflare permissions required for managed ingress
// given whether managed DNS and Cloudflare Access are enabled.
func Permissions(dns, access bool) []Permission {
	perms := []Permission{
		{
			Name:          "Cloudflare Tunnel Write",
			ResourceScope: resourceScopeAccount,
			OAuthScope:    "argotunnel.write",
			TemplateKey:   tunnelWriteTemplateKey,
			TemplateType:  "edit",
		},
	}
	if dns {
		perms = append(perms,
			Permission{
				Name:          "DNS Write",
				ResourceScope: resourceScopeZone,
				OAuthScope:    "dns.write",
				TemplateKey:   "dns",
				TemplateType:  "edit",
			},
			// Zone Read is provisioning-only: the manual token template omits it.
			Permission{
				Name:          "Zone Read",
				ResourceScope: resourceScopeZone,
				OAuthScope:    "zone.read",
			},
		)
	}
	if access {
		perms = append(perms,
			Permission{
				Name:          "Access: Apps and Policies Write",
				ResourceScope: resourceScopeAccount,
				OAuthScope:    "access.write",
				TemplateKey:   "access",
				TemplateType:  "edit",
			},
			Permission{
				Name:          "Access: Organizations, Identity Providers, and Groups Write",
				ResourceScope: resourceScopeAccount,
				OAuthScope:    "access-acct.write",
				TemplateKey:   "access_acct",
				TemplateType:  "edit",
			},
		)
	}
	return perms
}

// PermissionGroups lists the complete account permission-group catalog for
// accountID. It requires complete pagination metadata, unique valid group IDs,
// non-empty names and explicit scope lists.
func (c *Client) PermissionGroups(ctx context.Context, accountID string) ([]PermissionGroup, error) {
	if !validResourceID(accountID) {
		return nil, errors.New("invalid cloudflare account ID")
	}
	return listCloudflare(ctx, c, accountPath(accountID)+"/tokens/permission_groups", nil, func(raw json.RawMessage) (PermissionGroup, string, error) {
		var row struct {
			ID     string   `json:"id"`
			Name   string   `json:"name"`
			Scopes []string `json:"scopes"`
		}
		if err := json.Unmarshal(raw, &row); err != nil || strings.TrimSpace(row.Name) == "" || !hasValidScopes(row.Scopes) {
			return PermissionGroup{}, "", errDiscoveryResponse
		}
		return PermissionGroup{
			ID:     row.ID,
			Name:   row.Name,
			Scopes: row.Scopes,
		}, row.ID, nil
	})
}

// ResolvePolicy resolves the required ingress permissions against Cloudflare's
// account permission-group catalog and builds a normalized allow policy for
// exact account and zone resources.
func ResolvePolicy(accountID string, req Requirements, groups []PermissionGroup) (CredentialPolicy, error) {
	if !validResourceID(accountID) {
		return CredentialPolicy{}, errors.New("invalid cloudflare account ID")
	}
	for _, zoneID := range req.ZoneIDs {
		if !validResourceID(zoneID) {
			return CredentialPolicy{}, errors.New("invalid cloudflare zone ID")
		}
	}
	var zones []string
	if req.DNS && len(req.ZoneIDs) > 0 {
		zones = slices.Clone(req.ZoneIDs)
		slices.Sort(zones)
		zones = slices.Compact(zones)
	}
	wantDNS := len(zones) > 0

	idCount := make(map[string]int, len(groups))
	for _, g := range groups {
		if g.ID != "" {
			idCount[g.ID]++
		}
	}

	selectedIDs := make(map[string]bool)
	var accountGroupIDs, zoneGroupIDs []string
	for _, perm := range Permissions(wantDNS, req.Access) {
		id, err := resolvePermissionGroup(perm, groups, idCount, selectedIDs)
		if err != nil {
			return CredentialPolicy{}, err
		}
		selectedIDs[id] = true
		switch perm.ResourceScope {
		case resourceScopeAccount:
			accountGroupIDs = append(accountGroupIDs, id)
		case resourceScopeZone:
			zoneGroupIDs = append(zoneGroupIDs, id)
		default:
			return CredentialPolicy{}, fmt.Errorf("cloudflare permission %q has an unsupported scope", perm.Name)
		}
	}

	policies := make([]Policy, 0, 1+len(zones))
	policies = append(policies, Policy{
		Resource: accountResourcePrefix + accountID,
		GroupIDs: accountGroupIDs,
	})
	for _, zoneID := range zones {
		policies = append(policies, Policy{
			Resource: zoneResourcePrefix + zoneID,
			GroupIDs: slices.Clone(zoneGroupIDs),
		})
	}
	return (CredentialPolicy{
		AccountID: accountID,
		Policies:  policies,
	}).canonical(), nil
}

func resolvePermissionGroup(perm Permission, groups []PermissionGroup, idCount map[string]int, selectedIDs map[string]bool) (string, error) {
	wantName := normalizePermissionName(perm.Name)
	var matchedID string
	matches := 0
	for _, g := range groups {
		if normalizePermissionName(g.Name) != wantName {
			continue
		}
		if !hasValidScopes(g.Scopes) {
			return "", fmt.Errorf("cloudflare permission group %q is missing scope information", perm.Name)
		}
		if !hasResourceScope(g.Scopes, perm.ResourceScope) {
			continue
		}
		matches++
		matchedID = g.ID
	}
	if matches == 0 {
		return "", fmt.Errorf("cloudflare permission group %q not found for scope %s", perm.Name, perm.ResourceScope)
	}
	if matches > 1 {
		return "", fmt.Errorf("cloudflare permission group %q is ambiguous for scope %s", perm.Name, perm.ResourceScope)
	}
	if !validResourceID(matchedID) {
		return "", fmt.Errorf("cloudflare permission group %q has an invalid ID", perm.Name)
	}
	if idCount[matchedID] != 1 || selectedIDs[matchedID] {
		return "", fmt.Errorf("cloudflare permission group %q has a conflicting ID", perm.Name)
	}
	return matchedID, nil
}

// Equal reports whether p and other represent the same canonical policy.
func (p CredentialPolicy) Equal(other CredentialPolicy) bool {
	a := p.canonical()
	b := other.canonical()
	if a.AccountID != b.AccountID || len(a.Policies) != len(b.Policies) {
		return false
	}
	for i := range a.Policies {
		if a.Policies[i].Resource != b.Policies[i].Resource ||
			!slices.Equal(a.Policies[i].GroupIDs, b.Policies[i].GroupIDs) {
			return false
		}
	}
	return true
}

// HasAccessPermissions reports whether p's account resource carries both
// account-scoped Cloudflare Access write permission groups resolved from
// Cloudflare's permission-group catalog.
func (p CredentialPolicy) HasAccessPermissions(groups []PermissionGroup) bool {
	if !validResourceID(p.AccountID) || len(groups) == 0 {
		return false
	}
	idCount := make(map[string]int, len(groups))
	for _, g := range groups {
		if g.ID != "" {
			idCount[g.ID]++
		}
	}
	selectedIDs := make(map[string]bool)
	var accessGroupIDs []string
	for _, perm := range Permissions(false, true) {
		if perm.OAuthScope != "access.write" && perm.OAuthScope != "access-acct.write" {
			continue
		}
		id, err := resolvePermissionGroup(perm, groups, idCount, selectedIDs)
		if err != nil {
			return false
		}
		selectedIDs[id] = true
		accessGroupIDs = append(accessGroupIDs, id)
	}
	if len(accessGroupIDs) != 2 {
		return false
	}
	accountResource := accountResourcePrefix + p.AccountID
	for _, pol := range p.canonical().Policies {
		if pol.Resource != accountResource {
			continue
		}
		for _, wantID := range accessGroupIDs {
			if !slices.Contains(pol.GroupIDs, wantID) {
				return false
			}
		}
		return true
	}
	return false
}

// Hash returns a deterministic SHA-256 hex digest of p's canonical form,
// including the account ID and exact resource-to-group assignments.
func (p CredentialPolicy) Hash() string {
	c := p.canonical()
	var buf []byte
	appendCount := func(n int) {
		buf = binary.BigEndian.AppendUint64(buf, uint64(n))
	}
	appendString := func(s string) {
		appendCount(len(s))
		buf = append(buf, s...)
	}
	appendString("kedgr.cloudflare.policy.v1")
	appendString(c.AccountID)
	appendCount(len(c.Policies))
	for _, pol := range c.Policies {
		appendString(pol.Resource)
		appendCount(len(pol.GroupIDs))
		for _, id := range pol.GroupIDs {
			appendString(id)
		}
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

func (p CredentialPolicy) canonical() CredentialPolicy {
	if len(p.Policies) == 0 {
		return CredentialPolicy{AccountID: p.AccountID}
	}
	byResource := make(map[string][]string, len(p.Policies))
	for _, pol := range p.Policies {
		byResource[pol.Resource] = append(byResource[pol.Resource], pol.GroupIDs...)
	}
	resources := make([]string, 0, len(byResource))
	for res := range byResource {
		resources = append(resources, res)
	}
	slices.Sort(resources)

	out := make([]Policy, 0, len(resources))
	for _, res := range resources {
		ids := byResource[res]
		if len(ids) > 0 {
			ids = slices.Clone(ids)
			slices.Sort(ids)
			ids = slices.Compact(ids)
		} else {
			ids = nil
		}
		out = append(out, Policy{
			Resource: res,
			GroupIDs: ids,
		})
	}
	return CredentialPolicy{
		AccountID: p.AccountID,
		Policies:  out,
	}
}

func normalizeTokenPolicies(accountID string, policies []wirePolicy, tokenCondition json.RawMessage) (CredentialPolicy, error) {
	if !validResourceID(accountID) {
		return CredentialPolicy{}, errors.New("invalid cloudflare account ID")
	}
	if err := checkEmptyCondition(tokenCondition); err != nil {
		return CredentialPolicy{}, err
	}
	if len(policies) == 0 {
		return CredentialPolicy{}, errors.New("cloudflare token policy is empty")
	}
	var out []Policy
	for _, wp := range policies {
		if wp.Effect != "allow" {
			return CredentialPolicy{}, errors.New("cloudflare token policy must have allow effect")
		}
		if err := checkEmptyCondition(wp.Condition); err != nil {
			return CredentialPolicy{}, err
		}
		if len(wp.Resources) == 0 {
			return CredentialPolicy{}, errors.New("cloudflare token policy has an invalid resource")
		}
		if len(wp.PermissionGroups) == 0 {
			return CredentialPolicy{}, errors.New("cloudflare token policy has no permission groups")
		}
		groupIDs := make([]string, 0, len(wp.PermissionGroups))
		for _, pg := range wp.PermissionGroups {
			if !validResourceID(pg.ID) {
				return CredentialPolicy{}, errors.New("cloudflare token policy has an invalid permission group ID")
			}
			groupIDs = append(groupIDs, pg.ID)
		}
		for resKey, rawVal := range wp.Resources {
			if !validResourceKey(accountID, resKey) {
				return CredentialPolicy{}, errors.New("cloudflare token policy has an invalid resource")
			}
			var val string
			if err := json.Unmarshal(rawVal, &val); err != nil || val != "*" {
				return CredentialPolicy{}, errors.New("cloudflare token policy has an invalid resource")
			}
			out = append(out, Policy{
				Resource: resKey,
				GroupIDs: slices.Clone(groupIDs),
			})
		}
	}
	return (CredentialPolicy{
		AccountID: accountID,
		Policies:  out,
	}).canonical(), nil
}

func checkEmptyCondition(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return errors.New("cloudflare token policy has an invalid condition")
	}
	if len(fields) > 0 {
		return errors.New("cloudflare token policy must not contain conditions")
	}
	return nil
}

func validResourceKey(accountID, key string) bool {
	if key == accountResourcePrefix+accountID {
		return true
	}
	if zoneID, ok := strings.CutPrefix(key, zoneResourcePrefix); ok {
		return validResourceID(zoneID)
	}
	return false
}

func validResourceID(id string) bool {
	if len(id) == 0 || len(id) > maxResourceIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func normalizePermissionName(name string) string {
	return strings.ToLower(strings.Join(strings.Fields(name), " "))
}

func hasValidScopes(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, s := range scopes {
		if strings.TrimSpace(s) == "" {
			return false
		}
	}
	return true
}

func hasResourceScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if strings.ToLower(strings.TrimSpace(s)) == want {
			return true
		}
	}
	return false
}
