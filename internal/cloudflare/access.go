package cloudflare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/scope"
)

type Organization struct {
	AuthDomain      string `json:"auth_domain"`
	SessionDuration string `json:"session_duration"`
}

type IdentityProvider struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type AccessRule struct {
	Email       *AccessEmail               `json:"email,omitempty"`
	EmailDomain *AccessDomain              `json:"email_domain,omitempty"`
	Group       *AccessGroup               `json:"group,omitempty"`
	Extra       map[string]json.RawMessage `json:"-"`
}

type AccessEmail struct {
	Email string `json:"email"`
}
type AccessDomain struct {
	Domain string `json:"domain"`
}
type AccessGroup struct {
	ID string `json:"id"`
}

type AccessPolicySpec struct {
	Name     string       `json:"name"`
	Decision string       `json:"decision"`
	Include  []AccessRule `json:"include"`
}

// AccessPolicy retains foreign rules. Non-empty Unsupported means it differs from Kedgr's model
// and must never be adopted as an exact match. Empty means the object can be represented exactly.
type AccessPolicy struct {
	Unsupported []string `json:"-"`
	AccessPolicySpec
	ID               string            `json:"id"`
	Reusable         *bool             `json:"reusable"`
	Exclude          []json.RawMessage `json:"exclude"`
	Require          []json.RawMessage `json:"require"`
	SessionDuration  string            `json:"session_duration"`
	ApprovalRequired bool              `json:"approval_required"`
	AppCount         *int              `json:"app_count"`
}

type AccessDestination struct {
	Type      string            `json:"type"`
	URI       string            `json:"uri"`
	Overrides []json.RawMessage `json:"overrides,omitempty"`
}

type AccessPolicyLink struct {
	ID         string `json:"id"`
	Precedence int    `json:"precedence"`
}

type AccessAppSpec struct {
	Name                     string              `json:"name"`
	Type                     string              `json:"type"`
	Destinations             []AccessDestination `json:"destinations"`
	AllowedIDPs              []string            `json:"allowed_idps"`
	AutoRedirectToIdentity   bool                `json:"auto_redirect_to_identity"`
	AllowAuthenticateViaWarp bool                `json:"allow_authenticate_via_warp"`
	SessionDuration          string              `json:"session_duration"`
	Policies                 []AccessPolicyLink  `json:"policies"`
}

// AccessApp retains foreign destinations and hostnames. Unsupported blocks adopting an unmarked
// object as an exact match; it does not by itself make an object Kedgr created and marked a conflict.
// Empty means the object's settings can be represented exactly.
type AccessApp struct {
	Unsupported []string `json:"-"`
	AccessAppSpec
	ID                string   `json:"id"`
	AUD               string   `json:"aud"`
	Domain            string   `json:"domain"`
	SelfHostedDomains []string `json:"self_hosted_domains"`
}

type AccessGuard struct {
	Required bool     `json:"required"`
	TeamName string   `json:"teamName"`
	AudTag   []string `json:"audTag"`
}

var errAccessResult = errors.New("invalid or incomplete cloudflare Access result")

type accessResponse struct {
	raw  json.RawMessage
	info *accessPage
}

type accessPage struct {
	Page    *int `json:"page"`
	PerPage *int `json:"per_page"`
	Count   *int `json:"count"`
	Total   *int `json:"total_count"`
	Pages   *int `json:"total_pages"`
}

func (a *accessResponse) receiveCloudflare(e envelope) error {
	if len(e.Result) == 0 || bytes.Equal(bytes.TrimSpace(e.Result), []byte("null")) {
		return errAccessResult
	}
	a.raw = e.Result
	if len(e.ResultInfo) > 0 && json.Unmarshal(e.ResultInfo, &a.info) != nil {
		return errAccessResult
	}
	return nil
}

func (c *Client) accessCall(ctx context.Context, method, path string, q url.Values, body any) (accessResponse, error) {
	var out accessResponse
	if path == "" {
		return out, errAccessResult
	}
	if err := c.call(ctx, method, path, q, body, &out); err != nil {
		var api *APIError
		if errors.As(err, &api) {
			return out, api
		}
		return out, &accessRequestError{cause: err}
	}
	return out, nil
}

func accessPath(account, kind string) string {
	if !validAccessID(account) {
		return ""
	}
	return accountPath(account) + "/access/" + kind
}
func accessItemPath(account, kind, id string) string {
	base := accessPath(account, kind)
	if base == "" || !validAccessID(id) {
		return ""
	}
	return base + "/" + url.PathEscape(id)
}

func accessObject(raw json.RawMessage, out any) error {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' || json.Unmarshal(raw, out) != nil {
		return errAccessResult
	}
	return nil
}

func validAccessID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	hasAlphanumeric := false
	for _, r := range id {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			hasAlphanumeric = true
		} else if r != '-' {
			return false
		}
	}
	return hasAlphanumeric
}

func validAudience(aud string) bool {
	return len(aud) > 0 && len(aud) <= 64 && strings.IndexFunc(aud, func(r rune) bool { return r <= 32 || r >= 127 }) < 0
}

var accessLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func (o Organization) TeamName() (string, error) {
	team, ok := strings.CutSuffix(o.AuthDomain, ".cloudflareaccess.com")
	if !ok || !accessLabel.MatchString(team) {
		return "", errAccessResult
	}
	return team, nil
}

func (c *Client) Organization(ctx context.Context, account string) (Organization, error) {
	response, err := c.accessCall(ctx, http.MethodGet, accessPath(account, "organizations"), nil, nil)
	if err != nil {
		return Organization{}, err
	}
	var out Organization
	if err := accessObject(response.raw, &out); err != nil {
		return out, err
	}
	if _, err := out.TeamName(); err != nil {
		return Organization{}, err
	}
	if out.SessionDuration != "" {
		if d, err := time.ParseDuration(out.SessionDuration); err != nil || d < 0 {
			return Organization{}, errAccessResult
		}
	}
	return out, nil
}

// Access inventories use the server's total, including short pages. A short page alone proves nothing.
func (c *Client) accessInventory(ctx context.Context, account, kind string) ([]json.RawMessage, error) {
	all := []json.RawMessage{}
	seen := map[string]bool{}
	total := -1
	for page := 1; page <= maxPages; page++ {
		response, err := c.accessCall(ctx, http.MethodGet, accessPath(account, kind), url.Values{"page": {strconv.Itoa(page)}, "per_page": {"100"}}, nil)
		if err != nil {
			return nil, err
		}
		var items []json.RawMessage
		if len(bytes.TrimSpace(response.raw)) == 0 || bytes.TrimSpace(response.raw)[0] != '[' || json.Unmarshal(response.raw, &items) != nil || items == nil {
			return nil, errAccessResult
		}
		info := response.info
		if info == nil || info.Page == nil || info.PerPage == nil || info.Count == nil || info.Total == nil {
			return nil, errAccessResult
		}
		if *info.Page != page || *info.PerPage < 1 || *info.Count != len(items) || len(items) > *info.PerPage || *info.Total < 0 {
			return nil, errAccessResult
		}
		if total < 0 {
			total = *info.Total
		} else if total != *info.Total {
			return nil, errAccessResult
		}
		pages := (total + *info.PerPage - 1) / *info.PerPage
		if info.Pages != nil && *info.Pages != pages && (total != 0 || *info.Pages != 1) {
			return nil, errAccessResult
		}
		for _, raw := range items {
			var item struct {
				ID string `json:"id"`
			}
			if accessObject(raw, &item) != nil || !validAccessID(item.ID) || seen[item.ID] {
				return nil, errAccessResult
			}
			seen[item.ID] = true
			all = append(all, raw)
		}
		if len(all) > total {
			return nil, errAccessResult
		}
		if len(all) == total {
			return all, nil
		}
		if len(items) == 0 {
			return nil, errAccessResult
		}
	}
	return nil, errAccessResult
}

func decodeProvider(raw json.RawMessage) (IdentityProvider, error) {
	var out IdentityProvider
	if accessObject(raw, &out) != nil || !validAccessID(out.ID) || out.Type == "" {
		return IdentityProvider{}, errAccessResult
	}
	return out, nil
}

func (c *Client) IdentityProviders(ctx context.Context, account string) ([]IdentityProvider, error) {
	items, err := c.accessInventory(ctx, account, "identity_providers")
	if err != nil {
		return nil, err
	}
	out := make([]IdentityProvider, 0, len(items))
	for _, raw := range items {
		v, err := decodeProvider(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (c *Client) CreateOneTimePIN(ctx context.Context, account string) (IdentityProvider, error) {
	body := struct {
		Name   string            `json:"name"`
		Type   string            `json:"type"`
		Config map[string]string `json:"config"`
	}{"One-time PIN", "onetimepin", map[string]string{}}
	response, err := c.accessCall(ctx, http.MethodPost, accessPath(account, "identity_providers"), nil, body)
	if err != nil {
		return IdentityProvider{}, err
	}
	out, err := decodeProvider(response.raw)
	if err != nil || out.Type != "onetimepin" {
		return IdentityProvider{}, errAccessResult
	}
	return out, nil
}

// UnmarshalJSON keeps unknown selector payloads so reading cannot change a policy's membership.
func (r *AccessRule) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if accessObject(raw, &fields) != nil || len(fields) != 1 {
		return errAccessResult
	}
	*r = AccessRule{}
	for key, value := range fields {
		if key != "email" && key != "email_domain" && key != "group" {
			r.Extra = fields
			continue
		}
		var nested map[string]json.RawMessage
		if accessObject(value, &nested) != nil {
			return errAccessResult
		}
		if len(nested) > 1 {
			r.Extra = fields
			continue
		}
		switch key {
		case "email":
			var v AccessEmail
			if json.Unmarshal(value, &v) != nil || v.Email == "" {
				return errAccessResult
			}
			r.Email = &v
		case "email_domain":
			var v AccessDomain
			if json.Unmarshal(value, &v) != nil || v.Domain == "" {
				return errAccessResult
			}
			r.EmailDomain = &v
		case "group":
			var v AccessGroup
			if json.Unmarshal(value, &v) != nil || !validAccessID(v.ID) {
				return errAccessResult
			}
			r.Group = &v
		}
	}
	return nil
}

func (r AccessRule) MarshalJSON() ([]byte, error) {
	type knownRule AccessRule
	raw, err := json.Marshal(knownRule(r))
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for key, value := range r.Extra {
		fields[key] = value
	}
	return json.Marshal(fields)
}

func decodeAccessPolicy(raw json.RawMessage) (AccessPolicy, error) {
	var out AccessPolicy
	if accessObject(raw, &out) != nil || !validAccessID(out.ID) || out.Name == "" {
		return AccessPolicy{}, errAccessResult
	}
	var fields map[string]json.RawMessage
	if accessObject(raw, &fields) != nil {
		return AccessPolicy{}, errAccessResult
	}
	if out.Decision == "" {
		out.Unsupported = append(out.Unsupported, "decision")
	}
	if out.Include == nil {
		out.Unsupported = append(out.Unsupported, "include")
	}
	if out.Reusable == nil || !*out.Reusable {
		out.Unsupported = append(out.Unsupported, "reusable policy evidence")
	}
	for _, rule := range out.Include {
		keys := make([]string, 0, len(rule.Extra))
		for key := range rule.Extra {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			out.Unsupported = append(out.Unsupported, "selector "+key)
		}
	}
	if len(out.Exclude) > 0 {
		out.Unsupported = append(out.Unsupported, "exclude")
	}
	if len(out.Require) > 0 {
		out.Unsupported = append(out.Unsupported, "require")
	}
	if out.ApprovalRequired {
		out.Unsupported = append(out.Unsupported, "approval_required")
	}
	for _, key := range []string{"approval_groups", "connection_rules", "mfa_config", "purpose_justification_required", "purpose_justification_prompt", "policy_resolution_account_id", "isolation_required"} {
		if value, ok := fields[key]; ok && string(value) != "null" && string(value) != "false" && string(value) != `""` && string(value) != "[]" && string(value) != "{}" {
			out.Unsupported = append(out.Unsupported, key)
		}
	}
	if out.SessionDuration != "" {
		out.Unsupported = append(out.Unsupported, "session_duration")
	}
	return out, nil
}

func (c *Client) AccessPolicy(ctx context.Context, account, id string) (AccessPolicy, error) {
	response, err := c.accessCall(ctx, http.MethodGet, accessItemPath(account, "policies", id), nil, nil)
	if err != nil {
		return AccessPolicy{}, err
	}
	out, err := decodeAccessPolicy(response.raw)
	if err != nil {
		return out, err
	}
	if out.ID != id {
		return AccessPolicy{}, errAccessResult
	}
	return out, nil
}

func (c *Client) AccessPolicies(ctx context.Context, account string) ([]AccessPolicy, error) {
	items, err := c.accessInventory(ctx, account, "policies")
	if err != nil {
		return nil, err
	}
	out := make([]AccessPolicy, 0, len(items))
	for _, raw := range items {
		var item struct {
			ID string `json:"id"`
		}
		if accessObject(raw, &item) != nil {
			return nil, errAccessResult
		}
		policy, err := c.AccessPolicy(ctx, account, item.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, policy)
	}
	return out, nil
}

func (c *Client) writeAccessPolicy(ctx context.Context, method, account, id string, spec AccessPolicySpec) (AccessPolicy, error) {
	path := accessPath(account, "policies")
	if method == http.MethodPut {
		path = accessItemPath(account, "policies", id)
	}
	response, err := c.accessCall(ctx, method, path, nil, spec)
	if err != nil {
		return AccessPolicy{}, err
	}
	out, err := decodeAccessPolicy(response.raw)
	if err != nil {
		return out, err
	}
	if out.Reusable == nil || !*out.Reusable {
		return AccessPolicy{}, errAccessResult
	}
	if id != "" && out.ID != id {
		return AccessPolicy{}, errAccessResult
	}
	return out, nil
}

func (c *Client) CreateAccessPolicy(ctx context.Context, account string, spec AccessPolicySpec) (AccessPolicy, error) {
	return c.writeAccessPolicy(ctx, http.MethodPost, account, "", spec)
}
func (c *Client) UpdateAccessPolicy(ctx context.Context, account, id string, spec AccessPolicySpec) (AccessPolicy, error) {
	return c.writeAccessPolicy(ctx, http.MethodPut, account, id, spec)
}

func decodeAccessApp(raw json.RawMessage) (AccessApp, error) {
	var out AccessApp
	if accessObject(raw, &out) != nil || !validAccessID(out.ID) || out.Name == "" {
		return AccessApp{}, errAccessResult
	}
	if out.Type != "self_hosted" {
		out.Unsupported = append(out.Unsupported, "type "+out.Type)
	}
	if !validAudience(out.AUD) {
		out.Unsupported = append(out.Unsupported, "audience")
	}
	if out.Policies == nil {
		out.Unsupported = append(out.Unsupported, "policies")
	}
	if out.Destinations == nil {
		out.Unsupported = append(out.Unsupported, "destinations")
	}
	if out.SessionDuration == "" {
		out.Unsupported = append(out.Unsupported, "session duration")
	} else if d, err := time.ParseDuration(out.SessionDuration); err != nil || d < 0 {
		out.Unsupported = append(out.Unsupported, "session duration")
	}
	for _, destination := range out.Destinations {
		if destination.Type != "public" {
			out.Unsupported = append(out.Unsupported, "destination type "+destination.Type)
		}
		if len(destination.Overrides) > 0 {
			out.Unsupported = append(out.Unsupported, "destination override")
		}
	}
	for _, id := range out.AllowedIDPs {
		if !validAccessID(id) {
			return AccessApp{}, errAccessResult
		}
	}
	for _, link := range out.Policies {
		if !validAccessID(link.ID) {
			return AccessApp{}, errAccessResult
		}
	}
	var wire struct {
		AllowAuthenticateViaWarp *bool `json:"allow_authenticate_via_warp"`
		Policies                 []struct {
			Reusable *bool `json:"reusable"`
		} `json:"policies"`
	}
	if accessObject(raw, &wire) != nil {
		return AccessApp{}, errAccessResult
	}
	if wire.AllowAuthenticateViaWarp == nil {
		out.Unsupported = append(out.Unsupported, "warp authentication inherited")
	} else if *wire.AllowAuthenticateViaWarp {
		out.Unsupported = append(out.Unsupported, "warp authentication")
	}
	for _, policy := range wire.Policies {
		if policy.Reusable != nil && !*policy.Reusable {
			out.Unsupported = append(out.Unsupported, "inline policy")
		}
	}
	return out, nil
}

func (c *Client) AccessApp(ctx context.Context, account, id string) (AccessApp, error) {
	response, err := c.accessCall(ctx, http.MethodGet, accessItemPath(account, "apps", id), nil, nil)
	if err != nil {
		return AccessApp{}, err
	}
	out, err := decodeAccessApp(response.raw)
	if err != nil {
		return out, err
	}
	if out.ID != id {
		return AccessApp{}, errAccessResult
	}
	return out, nil
}

func (c *Client) AccessApps(ctx context.Context, account string) ([]AccessApp, error) {
	items, err := c.accessInventory(ctx, account, "apps")
	if err != nil {
		return nil, err
	}
	out := make([]AccessApp, 0, len(items))
	for _, raw := range items {
		var item struct {
			ID string `json:"id"`
		}
		if accessObject(raw, &item) != nil {
			return nil, errAccessResult
		}
		app, err := c.AccessApp(ctx, account, item.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, app)
	}
	return out, nil
}

func (c *Client) writeAccessApp(ctx context.Context, method, account, id string, spec AccessAppSpec) (AccessApp, error) {
	spec.AllowAuthenticateViaWarp = false
	path := accessPath(account, "apps")
	if method == http.MethodPut {
		path = accessItemPath(account, "apps", id)
	}
	response, err := c.accessCall(ctx, method, path, nil, spec)
	if err != nil {
		return AccessApp{}, err
	}
	out, err := decodeAccessApp(response.raw)
	if err != nil {
		return out, err
	}
	if id != "" && out.ID != id {
		return AccessApp{}, errAccessResult
	}
	return out, nil
}
func (c *Client) CreateAccessApp(ctx context.Context, account string, spec AccessAppSpec) (AccessApp, error) {
	return c.writeAccessApp(ctx, http.MethodPost, account, "", spec)
}
func (c *Client) UpdateAccessApp(ctx context.Context, account, id string, spec AccessAppSpec) (AccessApp, error) {
	return c.writeAccessApp(ctx, http.MethodPut, account, id, spec)
}

func (c *Client) accessChange(ctx context.Context, method, account, kind, id, suffix string) error {
	path := accessItemPath(account, kind, id)
	if path == "" {
		return errAccessResult
	}
	response, err := c.accessCall(ctx, method, path+suffix, nil, nil)
	if err != nil {
		return err
	}
	var out struct {
		ID string `json:"id"`
	}
	if accessObject(response.raw, &out) != nil || (out.ID != "" && out.ID != id) {
		return errAccessResult
	}
	return nil
}
func (c *Client) DeleteAccessPolicy(ctx context.Context, account, id string) error {
	return c.accessChange(ctx, http.MethodDelete, account, "policies", id, "")
}
func (c *Client) DeleteAccessApp(ctx context.Context, account, id string) error {
	return c.accessChange(ctx, http.MethodDelete, account, "apps", id, "")
}
func (c *Client) RevokeAccessTokens(ctx context.Context, account, appID string) error {
	return c.accessChange(ctx, http.MethodPost, account, "apps", appID, "/revoke_tokens")
}

func validAccessKey(kind, key string) bool {
	if kind == "policy" {
		return scope.ValidProject(key)
	}
	if kind != "app" || len(key) == 0 || len(key) > 253 {
		return false
	}
	for _, label := range strings.Split(key, ".") {
		if !accessLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// AccessName is also compared in full before mutation; parsing a scope alone never grants ownership.
func AccessName(id scope.ID, kind, key string) string {
	if _, err := scope.Parse(id.String()); err != nil || !validAccessKey(kind, key) {
		return ""
	}
	name := "kedgr:" + id.String() + ":" + kind + ":" + key
	if len(name) > 350 {
		sum := sha256.Sum256([]byte(key))
		name = "kedgr:" + id.String() + ":" + kind + ":~" + hex.EncodeToString(sum[:])
	}
	return name
}

func AccessManagedBy(name string) (scope.ID, bool) {
	parts := strings.Split(name, ":")
	if len(parts) != 4 || parts[0] != "kedgr" || len(name) > 350 {
		return scope.ID{}, false
	}
	id, err := scope.Parse(parts[1])
	if err != nil {
		return scope.ID{}, false
	}
	valid := validAccessKey(parts[2], parts[3])
	if (parts[2] == "app" || parts[2] == "policy") && strings.HasPrefix(parts[3], "~") && len(parts[3]) == 65 {
		_, err := hex.DecodeString(parts[3][1:])
		valid = err == nil
	}
	if !valid {
		return scope.ID{}, false
	}
	return id, true
}

func (r Rule) accessOrigin() (map[string]json.RawMessage, error) {
	raw, ok := r.Extra["originRequest"]
	if !ok {
		return map[string]json.RawMessage{}, nil
	}
	var origin map[string]json.RawMessage
	if accessObject(raw, &origin) != nil || origin == nil {
		return nil, errAccessResult
	}
	return origin, nil
}

func validAccessGuard(g *AccessGuard) bool {
	if g == nil || !accessLabel.MatchString(g.TeamName) || len(g.AudTag) == 0 {
		return false
	}
	for _, aud := range g.AudTag {
		if !validAudience(aud) {
			return false
		}
	}
	return true
}

func (r Rule) AccessGuard() (*AccessGuard, error) {
	origin, err := r.accessOrigin()
	if err != nil {
		return nil, err
	}
	raw, ok := origin["access"]
	if !ok {
		return nil, nil
	}
	var guard AccessGuard
	if accessObject(raw, &guard) != nil || !validAccessGuard(&guard) {
		return nil, errAccessResult
	}
	return &guard, nil
}

func (r Rule) WithAccessGuard(guard *AccessGuard) (Rule, error) {
	origin, err := r.accessOrigin()
	if err != nil {
		return Rule{}, err
	}
	extra := make(map[string]json.RawMessage, len(r.Extra)+1)
	for key, raw := range r.Extra {
		extra[key] = append(json.RawMessage(nil), raw...)
	}
	_, hadAccess := origin["access"]
	if guard == nil {
		delete(origin, "access")
	} else {
		if !validAccessGuard(guard) {
			return Rule{}, errAccessResult
		}
		raw, err := json.Marshal(guard)
		if err != nil {
			return Rule{}, errAccessResult
		}
		origin["access"] = raw
	}
	if len(origin) == 0 && hadAccess {
		delete(extra, "originRequest")
	} else if len(origin) > 0 {
		raw, err := json.Marshal(origin)
		if err != nil {
			return Rule{}, errAccessResult
		}
		extra["originRequest"] = raw
	}
	r.Extra = extra
	return r, nil
}
