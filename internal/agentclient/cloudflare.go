package agentclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"unicode"
	"unicode/utf8"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/strictjson"
)

// ErrCloudflareCredentialUnsupported means the agent does not expose the
// managed Cloudflare credential status route and must be upgraded before native
// provisioning.
var ErrCloudflareCredentialUnsupported = errors.New("this agent does not support managed Cloudflare credentials: upgrade the agent, or use manual secret setup")

// CloudflareCredential reads GET cloudflare/credential from the agent and
// strictly validates the response identity, ownership mode and metadata.
func CloudflareCredential(ctx context.Context, c *http.Client, t *Target, name string) (api.CloudflareCredentialStatus, error) {
	if t == nil || t.Base == nil {
		return api.CloudflareCredentialStatus{}, errors.New("agent target required")
	}
	query := ""
	if name != "" {
		if len(name) > 256 || api.CheckSecretName(name) != nil {
			return api.CloudflareCredentialStatus{}, errors.New("invalid secret name")
		}
		query = "name=" + url.QueryEscape(name)
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	result, err := DoResult(ctx, &client, t.Base, t.Prefix, t.Token, http.MethodGet, "cloudflare/credential", query, nil)
	if err != nil {
		return api.CloudflareCredentialStatus{}, err
	}
	if result.Status == http.StatusNotFound {
		return api.CloudflareCredentialStatus{}, ErrCloudflareCredentialUnsupported
	}
	if result.Status != http.StatusOK {
		return api.CloudflareCredentialStatus{}, &HTTPStatusError{Status: result.Status}
	}
	return parseCloudflareCredentialStatus(result.Data, t.Project, t.Env)
}

func parseCloudflareCredentialStatus(data []byte, wantProject, wantEnv string) (api.CloudflareCredentialStatus, error) {
	projectKey := api.JSONField[api.CloudflareCredentialStatus]("Project")
	envKey := api.JSONField[api.CloudflareCredentialStatus]("Environment")
	modeKey := api.JSONField[api.CloudflareCredentialStatus]("Mode")
	secretKey := api.JSONField[api.CloudflareCredentialStatus]("SecretName")
	appliedAcctKey := api.JSONField[api.CloudflareCredentialStatus]("AppliedAccountID")
	revKey := api.JSONField[api.CloudflareCredentialStatus]("Revision")
	attemptKey := api.JSONField[api.CloudflareCredentialStatus]("AttemptID")
	curKey := api.JSONField[api.CloudflareCredentialStatus]("Current")
	prevKey := api.JSONField[api.CloudflareCredentialStatus]("Previous")
	depsKey := api.JSONField[api.CloudflareCredentialStatus]("Dependencies")
	reqZonesKey := api.JSONField[api.CloudflareCredentialStatus]("RequiredZoneIDs")
	accessReqKey := api.JSONField[api.CloudflareCredentialStatus]("AccessRequired")
	accessOutKey := api.JSONField[api.CloudflareCredentialStatus]("AccessOutstanding")
	keptTunnelKey := api.JSONField[api.CloudflareCredentialStatus]("KeptTunnel")
	checksKey := api.JSONField[api.CloudflareCredentialStatus]("Checks")
	actionKey := api.JSONField[api.CloudflareCredentialStatus]("ActionRequired")

	members, err := objectMembers(data,
		projectKey, envKey, modeKey, secretKey, appliedAcctKey, revKey, attemptKey,
		curKey, prevKey, depsKey, reqZonesKey, accessReqKey, accessOutKey, keptTunnelKey, checksKey, actionKey,
	)
	if err != nil {
		return api.CloudflareCredentialStatus{}, err
	}

	var out api.CloudflareCredentialStatus
	var ok bool
	if out.Project, ok = jsonString(members[projectKey]); !ok || out.Project != wantProject {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	if out.Environment, ok = jsonString(members[envKey]); !ok || out.Environment != wantEnv {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	if out.Mode, ok = jsonString(members[modeKey]); !ok || !slices.Contains([]string{"managed", "manual", "missing", "pending"}, out.Mode) {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	rev, ok := jsonNonNegativeInt64(members[revKey])
	if !ok {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	out.Revision = rev

	if raw, present := members[secretKey]; present {
		if out.SecretName, ok = jsonString(raw); !ok {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
		if out.SecretName != "" && (len(out.SecretName) > 256 || api.CheckSecretName(out.SecretName) != nil) {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}
	if raw, present := members[appliedAcctKey]; present {
		if out.AppliedAccountID, ok = jsonString(raw); !ok {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
		if out.AppliedAccountID != "" && !validStatusID(out.AppliedAccountID) {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}
	if raw, present := members[attemptKey]; present {
		if out.AttemptID, ok = jsonString(raw); !ok || !validStatusText(out.AttemptID, 128) {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}
	if raw, present := members[actionKey]; present {
		if out.ActionRequired, ok = jsonString(raw); !ok || !validStatusText(out.ActionRequired, 128) {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}

	if out.Current, err = parseOptionalTokenMetadata(members[curKey]); err != nil {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	if out.Previous, err = parseOptionalTokenMetadata(members[prevKey]); err != nil {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	if out.Dependencies, err = parseOptionalStringSlice(members[depsKey], 64); err != nil {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	if out.RequiredZoneIDs, err = parseOptionalStringSlice(members[reqZonesKey], 128); err != nil {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	if raw, present := members[accessReqKey]; present {
		if out.AccessRequired, ok = jsonOptionalBool(raw); !ok {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}
	if raw, present := members[accessOutKey]; present {
		if out.AccessOutstanding, ok = jsonOptionalBool(raw); !ok {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}
	if out.KeptTunnel, err = parseOptionalKeptTunnel(members[keptTunnelKey]); err != nil {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}
	if out.Checks, err = parseOptionalCapabilityChecks(members[checksKey]); err != nil {
		return api.CloudflareCredentialStatus{}, ErrInvalidResponse
	}

	// Enforce ownership mode and nullable record invariants.
	switch out.Mode {
	case "managed":
		if out.Current == nil || out.SecretName == "" || out.Revision <= 0 || !validStatusID(out.AttemptID) {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
		if err := validateManagedChecks(out.Current, out.Checks); err != nil {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	case "pending":
		if out.Current != nil || out.Previous == nil || out.SecretName == "" || out.Revision <= 0 || !validStatusID(out.AttemptID) {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	case "manual":
		if out.Current != nil || out.Previous != nil || out.SecretName == "" {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	case "missing":
		if out.Current != nil || out.Previous != nil {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}
	if out.Current != nil && out.Previous != nil {
		if out.Current.ID == out.Previous.ID || out.Current.AccountID != out.Previous.AccountID {
			return api.CloudflareCredentialStatus{}, ErrInvalidResponse
		}
	}
	return out, nil
}

func jsonOptionalBool(raw json.RawMessage) (bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, true
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err != nil {
		return false, false
	}
	return b, true
}

func jsonNonNegativeInt64(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '"' || trimmed[0] == '-' {
		return 0, false
	}
	n, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func parseOptionalTokenMetadata(raw json.RawMessage) (*api.CloudflareTokenMetadata, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var meta api.CloudflareTokenMetadata
	if err := strictjson.Unmarshal(trimmed, &meta); err != nil {
		return nil, err
	}
	if !validStatusID(meta.ID) || !validStatusID(meta.AccountID) || !validStatusID(meta.ClientID) ||
		!validStatusText(meta.Name, 120) || meta.Name == "" || meta.CreatedAt.IsZero() {
		return nil, ErrInvalidResponse
	}
	if meta.ExpiresAt != nil && meta.ExpiresAt.IsZero() {
		return nil, ErrInvalidResponse
	}
	if meta.Policy.AccountID != meta.AccountID {
		return nil, ErrInvalidResponse
	}
	policyZones, err := meta.Policy.Zones()
	if err != nil {
		return nil, ErrInvalidResponse
	}
	var zones []string
	if len(meta.ZoneIDs) > 0 {
		seen := make(map[string]bool, len(meta.ZoneIDs))
		for _, z := range meta.ZoneIDs {
			if !validStatusID(z) || seen[z] {
				return nil, ErrInvalidResponse
			}
			seen[z] = true
			zones = append(zones, z)
		}
		slices.Sort(zones)
	}
	if !slices.Equal(zones, policyZones) {
		return nil, ErrInvalidResponse
	}
	meta.ZoneIDs = policyZones
	return &meta, nil
}

func parseOptionalKeptTunnel(raw json.RawMessage) (*api.CloudflareKeptTunnel, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var kt api.CloudflareKeptTunnel
	if err := strictjson.Unmarshal(trimmed, &kt); err != nil {
		return nil, err
	}
	if !cloudflare.ValidResourceID(kt.ID) || kt.Name == "" || !validStatusText(kt.Name, 128) {
		return nil, ErrInvalidResponse
	}
	return &kt, nil
}

func parseOptionalStringSlice(raw json.RawMessage, maxLen int) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var items []json.RawMessage
	if json.Unmarshal(trimmed, &items) != nil {
		return nil, ErrInvalidResponse
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := jsonString(item)
		if !ok || s == "" || !validStatusText(s, maxLen) {
			return nil, ErrInvalidResponse
		}
		out = append(out, s)
	}
	return out, nil
}

func parseOptionalCapabilityChecks(raw json.RawMessage) ([]cloudflare.CapabilityCheck, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var items []json.RawMessage
	if json.Unmarshal(trimmed, &items) != nil {
		return nil, ErrInvalidResponse
	}
	out := make([]cloudflare.CapabilityCheck, 0, len(items))
	for _, item := range items {
		var ch cloudflare.CapabilityCheck
		if err := strictjson.Unmarshal(item, &ch); err != nil {
			return nil, ErrInvalidResponse
		}
		if !slices.Contains([]string{"verify", "tunnel", "zone", "token", "access_organizations", "access_apps"}, ch.Kind) ||
			!slices.Contains([]string{"ok", "refused", "invalid", "unavailable", "missing", "unchecked"}, ch.State) ||
			(ch.ResourceID != "" && !validStatusID(ch.ResourceID)) {
			return nil, ErrInvalidResponse
		}
		out = append(out, ch)
	}
	return out, nil
}

func validateManagedChecks(cur *api.CloudflareTokenMetadata, checks []cloudflare.CapabilityCheck) error {
	if len(checks) == 0 {
		return ErrInvalidResponse
	}
	var hasVerify, hasTunnel, hasAccessOrgs, hasAccessApps bool
	seenZones := make(map[string]bool, len(cur.ZoneIDs))
	allOK := true
	for _, ch := range checks {
		if ch.State != "ok" {
			allOK = false
		}
		switch ch.Kind {
		case "verify":
			if hasVerify || ch.ResourceID != cur.ID {
				return ErrInvalidResponse
			}
			hasVerify = true
		case "tunnel":
			if hasTunnel || ch.ResourceID != cur.AccountID {
				return ErrInvalidResponse
			}
			hasTunnel = true
		case "zone":
			if !slices.Contains(cur.ZoneIDs, ch.ResourceID) || seenZones[ch.ResourceID] {
				return ErrInvalidResponse
			}
			seenZones[ch.ResourceID] = true
		case "access_organizations":
			if hasAccessOrgs || ch.ResourceID != cur.AccountID {
				return ErrInvalidResponse
			}
			hasAccessOrgs = true
		case "access_apps":
			if hasAccessApps || ch.ResourceID != cur.AccountID {
				return ErrInvalidResponse
			}
			hasAccessApps = true
		default:
			return ErrInvalidResponse
		}
	}
	if allOK && (!hasVerify || !hasTunnel || len(seenZones) != len(cur.ZoneIDs)) {
		return ErrInvalidResponse
	}
	if allOK && cur.Policy.HasAccessPermissions() && (!hasAccessOrgs || !hasAccessApps) {
		return ErrInvalidResponse
	}
	return nil
}

func validStatusID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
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

func validStatusText(s string, maxLen int) bool {
	if len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
