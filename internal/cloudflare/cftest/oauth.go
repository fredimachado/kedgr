package cftest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"kedgr/internal/strictjson"
)

// Synthetic permission IDs have Cloudflare's opaque 32-hex wire shape.
const (
	TunnelWriteGroupID              = "10000000000000000000000000000001"
	DNSWriteGroupID                 = "10000000000000000000000000000002"
	ZoneReadGroupID                 = "10000000000000000000000000000003"
	AccessAccountWriteGroupID       = "10000000000000000000000000000004"
	AccessZoneWriteGroupID          = "10000000000000000000000000000005"
	AccessOrganizationsWriteGroupID = "10000000000000000000000000000006"
)

// OAuthGrant is the consent attached to one client and synthetic identity.
type OAuthGrant struct {
	ClientID string
	Scopes   []string
	Accounts []string
	Expires  time.Time
}

// APICall contains only fixed operations, opaque resource IDs and outcomes.
type APICall struct {
	Method, Operation, AccountID, ZoneID, TokenID string
	Status                                        int
}

// OAuthConfig selects a synthetic grant for the client's next authorization.
// Reconfiguring one grant preserves the other clients and grants.
type OAuthConfig struct {
	ClientID        string    `json:"client_id"`
	RedirectURI     string    `json:"redirect_uri"`
	GrantID         string    `json:"grant_id"`
	Scopes          []string  `json:"scopes"`
	Accounts        []string  `json:"accounts"`
	ExpiresIn       int       `json:"expires_in"`
	OmitReplacement bool      `json:"omit_replacement"`
	Revoked         bool      `json:"revoked"`
	Expires         time.Time `json:"expires"`
}

// OAuthFault is a one-shot fault at an exact operation and optional target.
// Phase is before or after provider commit. Mode is cut, status, malformed,
// incomplete, or foreign_account for zone listings.
type OAuthFault struct {
	Operation string `json:"operation"`
	AccountID string `json:"account_id"`
	ZoneID    string `json:"zone_id"`
	TokenID   string `json:"token_id"`
	ClientID  string `json:"client_id"`
	GrantID   string `json:"grant_id"`
	Page      int    `json:"page"`
	Phase     string `json:"phase"`
	Mode      string `json:"mode"`
	Status    int    `json:"status"`
}

// PermissionGroup is fake-local Cloudflare wire data. Scope distinguishes homonyms.
type PermissionGroup struct {
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	Category     string   `json:"category,omitempty"`
	IsSelectable *bool    `json:"is_selectable,omitempty"`
}

// TokenPolicy is fake-local Cloudflare wire data for one account token policy.
type TokenPolicy struct {
	ID               string            `json:"id,omitempty"`
	Effect           string            `json:"effect"`
	PermissionGroups []PermissionGroup `json:"permission_groups"`
	Resources        map[string]string `json:"resources"`
}

// SeedTokenFixture seeds an account API token in the OAuth fake for recovery tests.
type SeedTokenFixture struct {
	AccountID     string        `json:"account_id"`
	ID            string        `json:"id,omitempty"`
	Name          string        `json:"name"`
	Status        string        `json:"status,omitempty"`
	ProvisionerID string        `json:"provisioner_id,omitempty"`
	IssuedOn      string        `json:"issued_on,omitempty"`
	ExpiresOn     string        `json:"expires_on,omitempty"`
	Policies      []TokenPolicy `json:"policies,omitempty"`
	Value         string        `json:"value,omitempty"`
}

type accountToken struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Status          string        `json:"status"`
	Policies        []TokenPolicy `json:"policies"`
	ExpiresOn       string        `json:"expires_on,omitempty"`
	IssuedOn        string        `json:"issued_on"`
	ModifiedOn      string        `json:"modified_on"`
	ProvisionerID   string        `json:"provisioner_id,omitempty"`
	ProvisionerType string        `json:"provisioner_type,omitempty"`
	value           string
	account         string
}

type fakeGrant struct {
	OAuthGrant
	id, redirect  string
	lifetime      int
	omit, revoked bool
}

type authorizationCode struct {
	grant               *fakeGrant
	challenge, redirect string
	scopes              []string
}

type oauthAccess struct {
	grant   *fakeGrant
	scopes  []string
	expires time.Time
}

type oauthRefresh struct {
	grant  *fakeGrant
	scopes []string
}

type oauthAccount struct {
	name      string
	resources *Fake
	groups    []PermissionGroup
	tokens    map[string]*accountToken
	order     []string
}

// OAuthBarrier signals arrival at one provider phase and waits for Release.
// The fake releases its state mutex while waiting, so controls and reads remain available.
type OAuthBarrier struct {
	target           OAuthFault
	Reached          <-chan struct{}
	reached, release chan struct{}
	hit, done        sync.Once
}

func (b *OAuthBarrier) Release() { b.done.Do(func() { close(b.release) }) }

// OAuthFake owns isolated grants, accounts, credentials and safe call records.
// Register and Attach must happen before serving the mux.
type OAuthFake struct {
	mu           sync.Mutex
	seq          int
	clients      map[string]*fakeGrant
	grants       map[string]*fakeGrant
	codes        map[string]authorizationCode
	refresh      map[string]oauthRefresh
	access       map[string]oauthAccess
	accounts     map[string]*oauthAccount
	accountOrder []string
	children     map[string]*accountToken
	faults       []OAuthFault
	barriers     map[string]*OAuthBarrier
	calls        []*APICall
}

func NewOAuthFake() *OAuthFake {
	return &OAuthFake{clients: map[string]*fakeGrant{}, grants: map[string]*fakeGrant{}, codes: map[string]authorizationCode{}, refresh: map[string]oauthRefresh{}, access: map[string]oauthAccess{}, accounts: map[string]*oauthAccount{}, children: map[string]*accountToken{}, barriers: map[string]*OAuthBarrier{}}
}

// Register serves Cloudflare's OAuth and versioned API paths plus the isolated controls.
func (f *OAuthFake) Register(mux *http.ServeMux) {
	f.RegisterControls(mux)
	mux.Handle("/client/v4/", http.HandlerFunc(f.handle))
}

// RegisterControls adds OAuth endpoints and controls without replacing an existing API route.
func (f *OAuthFake) RegisterControls(mux *http.ServeMux) {
	mux.Handle("/oauth2/", http.HandlerFunc(f.handle))
	mux.Handle("/_fake/oauth", http.HandlerFunc(f.controlOAuth))
	mux.Handle("/_fake/faults", http.HandlerFunc(f.controlFaults))
	mux.Handle("/_fake/calls", http.HandlerFunc(f.controlCalls))
	mux.Handle("/_fake/barriers", http.HandlerFunc(f.controlBarriers))
}

func (f *OAuthFake) Calls() []APICall {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := make([]APICall, len(f.calls))
	for i, call := range f.calls {
		calls[i] = *call
	}
	return calls
}

func (f *OAuthFake) Configure(c OAuthConfig) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := c.ClientID + "\x00" + c.GrantID
	g := f.grants[key]
	if g == nil {
		g = &fakeGrant{id: c.GrantID}
		f.grants[key] = g
	}
	g.OAuthGrant = OAuthGrant{ClientID: c.ClientID, Scopes: slices.Clone(c.Scopes), Accounts: slices.Clone(c.Accounts), Expires: c.Expires}
	g.redirect, g.lifetime, g.omit, g.revoked = c.RedirectURI, c.ExpiresIn, c.OmitReplacement, c.Revoked
	if g.lifetime == 0 {
		g.lifetime = 3600
	}
	f.clients[c.ClientID] = g
}

func boolPtr(v bool) *bool { return &v }

func defaultGroups() []PermissionGroup {
	return []PermissionGroup{
		{ID: TunnelWriteGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(true)},
		{ID: DNSWriteGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}, Category: "Zone", IsSelectable: boolPtr(true)},
		{ID: ZoneReadGroupID, Name: "Zone Read", Scopes: []string{"com.cloudflare.api.account.zone"}, Category: "Zone", IsSelectable: boolPtr(true)},
		{ID: AccessAccountWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(true)},
		{ID: AccessZoneWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account.zone"}, Category: "Zone", IsSelectable: boolPtr(true)},
		{ID: AccessOrganizationsWriteGroupID, Name: "Access: Organizations, Identity Providers, and Groups Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(true)},
		{ID: "10000000000000000000000000000007", Name: "Legacy Account Admin", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(false)},
		{ID: "10000000000000000000000000000008", Name: "User Details Read", Scopes: []string{"com.cloudflare.api.user"}, Category: "User", IsSelectable: boolPtr(true)},
		{ID: "10000000000000000000000000000009", Name: "Workers R2 Storage Bucket Item Read", Scopes: []string{"com.cloudflare.edge.r2.bucket"}, Category: "R2", IsSelectable: boolPtr(true)},
		{ID: "1000000000000000000000000000000a", Name: "Unscoped Legacy Group", Scopes: []string{}, Category: "Other", IsSelectable: boolPtr(true)},
	}
}

// SetPermissionGroups replaces the permission-group catalog for accountID.
func (f *OAuthFake) SetPermissionGroups(accountID string, groups []PermissionGroup) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.accounts[accountID]
	if a == nil {
		return false
	}
	a.groups = slices.Clone(groups)
	return true
}

// SeedAccountToken registers a synthetic account token directly in an existing
// fake account and returns its token ID. When fix.ID names an existing token
// and fix.Name is empty, its status and expiry are updated in place while
// preserving its secret value and policies.
func (f *OAuthFake) SeedAccountToken(fix SeedTokenFixture) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.accounts[fix.AccountID]
	if a == nil {
		return "", false
	}
	if fix.ID != "" {
		if existing := a.tokens[fix.ID]; existing != nil && fix.Name == "" {
			if fix.Status != "" {
				existing.Status = fix.Status
			}
			existing.ExpiresOn = fix.ExpiresOn
			return existing.ID, true
		}
	}
	if fix.Name == "" {
		return "", false
	}
	id := fix.ID
	if id == "" {
		id = f.nextResourceID()
	}
	status := fix.Status
	if status == "" {
		status = "active"
	}
	issuedOn := fix.IssuedOn
	if issuedOn == "" {
		issuedOn = time.Now().UTC().Format(time.RFC3339)
	}
	policies := slices.Clone(fix.Policies)
	if len(policies) == 0 {
		policies = []TokenPolicy{{
			ID:               f.nextResourceID(),
			Effect:           "allow",
			PermissionGroups: []PermissionGroup{{ID: TunnelWriteGroupID, Name: "Cloudflare Tunnel Write"}},
			Resources:        map[string]string{"com.cloudflare.api.account." + fix.AccountID: "*"},
		}}
	} else {
		for i := range policies {
			if policies[i].ID == "" {
				policies[i].ID = f.nextResourceID()
			}
			if policies[i].Effect == "" {
				policies[i].Effect = "allow"
			}
		}
	}
	provType := ""
	if fix.ProvisionerID != "" {
		provType = "com.cloudflare.api.oauthtoken"
	}
	val := fix.Value
	if val == "" {
		val = f.next("seeded")
	}
	tok := &accountToken{
		ID:              id,
		Name:            fix.Name,
		Status:          status,
		Policies:        policies,
		ExpiresOn:       fix.ExpiresOn,
		IssuedOn:        issuedOn,
		ModifiedOn:      issuedOn,
		ProvisionerID:   fix.ProvisionerID,
		ProvisionerType: provType,
		value:           val,
		account:         fix.AccountID,
	}
	if _, exists := a.tokens[id]; !exists {
		a.order = append(a.order, id)
	}
	a.tokens[id] = tok
	f.children[tok.value] = tok
	return id, true
}

// RemoveAccountToken deletes a previously seeded or issued account token out of
// band (without recording an API call) to simulate an already-deleted token.
func (f *OAuthFake) RemoveAccountToken(accountID, tokenID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.accounts[accountID]
	if a == nil {
		return false
	}
	tok := a.tokens[tokenID]
	if tok == nil {
		return false
	}
	delete(a.tokens, tokenID)
	delete(f.children, tok.value)
	return true
}

// AddAccount returns an account's existing ingress fixture, or creates one.
func (f *OAuthFake) AddAccount(id, name string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a := f.accounts[id]; a != nil {
		return a.resources
	}
	resources := New("fake-internal-bearer", id)
	// Existing Fake IDs are local counters. Give each account a disjoint range.
	resources.seq = (len(f.accounts) + 1) * 1000000
	f.addAccount(resources, name)
	return resources
}

func (f *OAuthFake) addAccount(resources *Fake, name string) {
	f.accounts[resources.AccountID] = &oauthAccount{name: name, resources: resources, groups: defaultGroups(), tokens: map[string]*accountToken{}}
	f.accountOrder = append(f.accountOrder, resources.AccountID)
}

// Attach preserves the manual credential and seeded resources on the executable's existing fake.
func (f *OAuthFake) Attach(legacy *Fake) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addAccount(legacy, "Fake account")
	legacy.oauth = f
}

func (f *OAuthFake) SetFault(ft OAuthFault) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = append(f.faults, ft)
}

func (f *OAuthFake) ArmBarrier(target OAuthFault) (string, *OAuthBarrier) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reached := make(chan struct{})
	b := &OAuthBarrier{target: target, Reached: reached, reached: reached, release: make(chan struct{})}
	id := f.next("barrier")
	f.barriers[id] = b
	return id, b
}

func (f *OAuthFake) next(kind string) string {
	f.seq++
	return fmt.Sprintf("fake-%s-%032x", kind, f.seq)
}

func (f *OAuthFake) nextResourceID() string {
	f.seq++
	return fmt.Sprintf("%032x", f.seq)
}

type oauthTarget struct {
	APICall
	client, grant string
	page          int
}

func (f *OAuthFake) target(r *http.Request) oauthTarget {
	p := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/client/v4"), "/"), "/")
	t := oauthTarget{APICall: APICall{Method: r.Method, Operation: "unknown"}, page: 1}
	if n, ok := parsePageParam(r.URL.Query(), "page", 1); ok {
		t.page = n
	}
	switch {
	case len(p) == 2 && p[0] == "oauth2":
		switch p[1] {
		case "auth":
			t.Operation = "authorize"
		case "token":
			t.Operation = "exchange"
		case "revoke":
			t.Operation = "revoke"
		}
	case len(p) == 1 && p[0] == "accounts":
		t.Operation = "accounts_list"
	case len(p) == 1 && p[0] == "zones":
		t.Operation = "zones_list"
		t.AccountID = r.URL.Query().Get("account.id")
	case len(p) >= 3 && p[0] == "accounts":
		t.AccountID = p[1]
		switch p[2] {
		case "tokens":
			t.Operation = "tokens_list"
			if len(p) == 3 && r.Method == "POST" {
				t.Operation = "tokens_create"
			}
			if len(p) == 4 {
				switch p[3] {
				case "verify":
					t.Operation = "tokens_verify"
				case "permission_groups":
					t.Operation = "permission_groups"
				default:
					t.Operation = "tokens_get"
					t.TokenID = p[3]
					if r.Method == "DELETE" {
						t.Operation = "tokens_delete"
					}
				}
			}
		case "cfd_tunnel":
			t.Operation = "tunnels"
			if len(p) > 3 {
				t.TokenID = ""
			}
			if len(p) > 4 {
				switch p[4] {
				case "token":
					t.Operation = "tunnel_token"
				case "configurations":
					t.Operation = "tunnel_config"
				}
			}
		case "access":
			if len(p) >= 4 {
				switch p[3] {
				case "organizations":
					t.Operation = "access_organizations"
				case "identity_providers":
					t.Operation = "access_identity_providers"
				case "policies":
					t.Operation = "access_policies"
				case "apps":
					t.Operation = "access_apps"
				}
			}
		}
	case len(p) >= 3 && p[0] == "zones" && p[2] == "dns_records":
		t.Operation = "dns_records"
		t.ZoneID = p[1]
		for id, a := range f.accounts {
			a.resources.mu.Lock()
			_, ok := a.resources.zones[t.ZoneID]
			a.resources.mu.Unlock()
			if ok {
				t.AccountID = id
				break
			}
		}
	}
	return t
}

func matches(ft OAuthFault, t oauthTarget, phase string) bool {
	return ft.Operation == t.Operation && (ft.Phase == phase || ft.Phase == "" && phase == "before") &&
		(ft.AccountID == "" || ft.AccountID == t.AccountID) && (ft.ZoneID == "" || ft.ZoneID == t.ZoneID) && (ft.TokenID == "" || ft.TokenID == t.TokenID) && (ft.ClientID == "" || ft.ClientID == t.client) && (ft.GrantID == "" || ft.GrantID == t.grant) && (ft.Page == 0 || ft.Page == t.page)
}

func (f *OAuthFake) phase(r *http.Request, t oauthTarget, phase string) *OAuthFault {
	for _, b := range f.barriers {
		if !matches(b.target, t, phase) {
			continue
		}
		b.hit.Do(func() { close(b.reached) })
		f.mu.Unlock()
		select {
		case <-b.release:
		case <-r.Context().Done():
		}
		f.mu.Lock()
	}
	for i, ft := range f.faults {
		if matches(ft, t, phase) {
			f.faults = append(f.faults[:i], f.faults[i+1:]...)
			return &ft
		}
	}
	return nil
}

func applyOAuthFault(w http.ResponseWriter, ft *OAuthFault) {
	switch ft.Mode {
	case "cut":
		panic(http.ErrAbortHandler)
	case "malformed":
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"success":true,"result":`) //nolint:errcheck // Deliberately incomplete final HTTP response.
	case "incomplete":
		writeJSON(w, 200, map[string]any{"success": true, "result": []any{}, "result_info": map[string]int{"page": 1, "total_count": 2}})
	default:
		status := ft.Status
		if status < 400 || status > 599 {
			status = 503
		}
		writeFailure(w, status, 1000, "injected failure")
	}
}

// Zero denotes an interrupted response, rather than a provider HTTP status.
func faultStatus(ft *OAuthFault) int {
	if ft.Mode == "cut" {
		return 0
	}
	if ft.Mode == "malformed" || ft.Mode == "incomplete" || ft.Mode == "foreign_account" {
		return 200
	}
	if ft.Status == 0 {
		return 503
	}
	return ft.Status
}

func (f *OAuthFake) handle(w http.ResponseWriter, r *http.Request) {
	// Parse forms before locking, and never retain the raw request in fake state.
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if strings.HasPrefix(r.URL.Path, "/oauth2/") && r.Method == "POST" {
		if r.ParseForm() != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.target(r)
	if access, ok := f.access[oauthBearer(r)]; ok {
		t.client, t.grant = access.grant.ClientID, access.grant.id
	}
	if strings.HasPrefix(r.URL.Path, "/oauth2/") {
		t.client, t.grant = "", ""
		client := single(r.PostForm, "client_id")
		var g *fakeGrant
		switch {
		case t.Operation == "authorize":
			client = single(r.URL.Query(), "client_id")
			g = f.clients[client]
		case t.Operation == "revoke":
			g = f.refresh[single(r.PostForm, "token")].grant
		case single(r.PostForm, "grant_type") == "authorization_code":
			g = f.codes[single(r.PostForm, "code")].grant
		case single(r.PostForm, "grant_type") == "refresh_token":
			t.Operation = "refresh"
			g = f.refresh[single(r.PostForm, "refresh_token")].grant
		}
		if g != nil && g.ClientID == client {
			t.client, t.grant = g.ClientID, g.id
		}
	}
	call := t.APICall
	// Unrecognized path components can be secrets, rather than resource IDs.
	if f.accounts[call.AccountID] == nil {
		call.AccountID = ""
	}
	if t.Operation != "dns_records" {
		call.ZoneID = ""
	}
	if t.Operation == "dns_records" && call.AccountID == "" {
		call.ZoneID = ""
	}
	knownToken := false
	for _, a := range f.accounts {
		if slices.Contains(a.order, call.TokenID) {
			knownToken = true
			break
		}
	}
	if !knownToken {
		call.TokenID = ""
	}
	if child := f.children[oauthBearer(r)]; child != nil && t.Operation == "tokens_verify" {
		call.TokenID = child.ID
		t.TokenID = child.ID
	}
	if !slices.Contains([]string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}, call.Method) {
		call.Method = "OTHER"
	}
	f.calls = append(f.calls, &call)
	// Completion can occur out of order while a barrier has released the mutex.
	status := 0
	defer func() { call.Status = status }()
	if ft := f.phase(r, t, "before"); ft != nil {
		status = faultStatus(ft)
		applyOAuthFault(w, ft)
		return
	}
	rec := httptest.NewRecorder()
	if strings.HasPrefix(r.URL.Path, "/oauth2/") {
		f.oauth(rec, r)
	} else {
		f.api(rec, r, t)
	}
	status = rec.Code
	if ft := f.phase(r, t, "after"); ft != nil {
		status = faultStatus(ft)
		if ft.Mode == "foreign_account" {
			var body map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &body) != nil {
				writeFailure(w, 500, 1000, "invalid fixture response")
				return
			}
			if rows, ok := body["result"].([]any); ok && len(rows) > 0 {
				rows[0].(map[string]any)["account"] = map[string]string{"id": t.AccountID + "-foreign"}
			}
			writeJSON(w, rec.Code, body)
			return
		}
		applyOAuthFault(w, ft)
		return
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes()) //nolint:errcheck // Final HTTP response has no remaining error-reporting channel.
}

func validGrant(g *fakeGrant) bool {
	return g != nil && !g.revoked && (g.Expires.IsZero() || time.Now().Before(g.Expires))
}

func single(v url.Values, key string) string {
	if len(v[key]) != 1 {
		return ""
	}
	return v.Get(key)
}

func (f *OAuthFake) oauth(w http.ResponseWriter, r *http.Request) {
	invalid := func(code string) { writeJSON(w, 400, map[string]string{"error": code}) }
	switch r.URL.Path {
	case "/oauth2/auth":
		if !allow(w, r, "GET") {
			return
		}
		q := r.URL.Query()
		g := f.clients[single(q, "client_id")]
		challenge := single(q, "code_challenge")
		raw, err := base64.RawURLEncoding.DecodeString(challenge)
		scopes := strings.Fields(single(q, "scope"))
		if !validGrant(g) || single(q, "response_type") != "code" || single(q, "redirect_uri") != g.redirect || single(q, "state") == "" || single(q, "code_challenge_method") != "S256" || err != nil || len(raw) != 32 || len(scopes) == 0 {
			invalid("invalid_request")
			return
		}
		for _, scope := range scopes {
			if !slices.Contains(g.Scopes, scope) {
				invalid("invalid_scope")
				return
			}
		}
		callback, err := url.Parse(g.redirect)
		if err != nil {
			invalid("invalid_request")
			return
		}
		code := f.next("code")
		f.codes[code] = authorizationCode{g, challenge, g.redirect, scopes}
		values := callback.Query()
		values.Set("code", code)
		values.Set("state", q.Get("state"))
		callback.RawQuery = values.Encode()
		w.Header().Set("Location", callback.String())
		w.WriteHeader(302)
	case "/oauth2/token":
		if !allow(w, r, "POST") {
			return
		}
		v := r.PostForm
		switch single(v, "grant_type") {
		case "authorization_code":
			code, ok := f.codes[single(v, "code")]
			if !ok || !validGrant(code.grant) || single(v, "client_id") != code.grant.ClientID || single(v, "redirect_uri") != code.redirect {
				invalid("invalid_grant")
				return
			}
			verifier := single(v, "code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			if len(verifier) < 43 || len(verifier) > 128 || strings.Trim(verifier, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~") != "" || base64.RawURLEncoding.EncodeToString(sum[:]) != code.challenge {
				invalid("invalid_grant")
				return
			}
			delete(f.codes, v.Get("code"))
			f.issue(w, code.grant, code.scopes, true)
		case "refresh_token":
			value := single(v, "refresh_token")
			refresh := f.refresh[value]
			g := refresh.grant
			if !validGrant(g) || g.ClientID != single(v, "client_id") {
				invalid("invalid_grant")
				return
			}
			if !g.omit {
				delete(f.refresh, value)
			}
			f.issue(w, g, refresh.scopes, !g.omit)
		default:
			invalid("unsupported_grant_type")
		}
	case "/oauth2/revoke":
		if !allow(w, r, "POST") {
			return
		}
		v := r.PostForm
		g := f.refresh[single(v, "token")].grant
		if single(v, "client_id") == "" || single(v, "token") == "" {
			invalid("invalid_request")
			return
		}
		if g != nil && g.ClientID == single(v, "client_id") {
			g.revoked = true
		}
		writeJSON(w, 200, map[string]any{})
	default:
		writeNotFound(w)
	}
}

func (f *OAuthFake) issue(w http.ResponseWriter, g *fakeGrant, scopes []string, replacement bool) {
	access := f.next("access")
	f.access[access] = oauthAccess{g, slices.Clone(scopes), time.Now().Add(time.Duration(g.lifetime) * time.Second)}
	response := map[string]any{"access_token": access, "token_type": "bearer", "expires_in": g.lifetime, "scope": strings.Join(scopes, " ")}
	if replacement {
		refresh := f.next("refresh")
		f.refresh[refresh] = oauthRefresh{g, slices.Clone(scopes)}
		response["refresh_token"] = refresh
	}
	writeJSON(w, 200, response)
}

func oauthBearer(r *http.Request) string {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(r.Header.Values("Authorization")) != 1 || len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return ""
	}
	return fields[1]
}

func (f *OAuthFake) api(w http.ResponseWriter, r *http.Request, t oauthTarget) {
	bearer := oauthBearer(r)
	access, operator := f.access[bearer]
	operator = operator && validGrant(access.grant) && time.Now().Before(access.expires)
	child := f.children[bearer]
	if child != nil && (!f.childActive(child) || child.account != t.AccountID && t.AccountID != "") {
		child = nil
	}
	if !operator && child == nil {
		writeFailure(w, 403, 10000, "Authentication error")
		return
	}
	if operator && t.AccountID != "" && !slices.Contains(access.grant.Accounts, t.AccountID) {
		writeFailure(w, 403, 10000, "Authentication error")
		return
	}
	if t.Operation == "accounts_list" {
		if !allow(w, r, "GET") {
			return
		}
		if !operator || !slices.Contains(access.scopes, "account-settings.read") {
			writeFailure(w, 403, 10000, "Authentication error")
			return
		}
		list := []map[string]string{}
		for _, id := range f.accountOrder {
			if slices.Contains(access.grant.Accounts, id) {
				list = append(list, map[string]string{"id": id, "name": f.accounts[id].name})
			}
		}
		oauthList(w, r, list)
		return
	}
	if t.Operation == "zones_list" {
		f.oauthZones(w, r, access, operator, child)
		return
	}
	a := f.accounts[t.AccountID]
	if a == nil {
		writeNotFound(w)
		return
	}
	if strings.HasPrefix(t.Operation, "tokens_") || t.Operation == "permission_groups" {
		if t.Operation == "tokens_verify" {
			if !allow(w, r, "GET") {
				return
			}
			if child == nil {
				writeFailure(w, 403, 10000, "Authentication error")
				return
			}
			result := map[string]string{"id": child.ID, "status": child.Status}
			if child.ExpiresOn != "" {
				result["expires_on"] = child.ExpiresOn
			}
			writeResult(w, result)
			return
		}
		if !operator || !slices.Contains(access.scopes, "account-api-tokens.write") {
			writeFailure(w, 403, 10000, "Authentication error")
			return
		}
		f.accountTokens(w, r, t, a, access.grant, access.scopes)
		return
	}
	permission := ""
	scope := ""
	switch t.Operation {
	case "tunnels", "tunnel_config", "tunnel_token":
		permission = TunnelWriteGroupID
		scope = "argotunnel.write"
	case "dns_records":
		permission = DNSWriteGroupID
		scope = "dns.write"
	case "access_organizations", "access_identity_providers":
		permission = AccessOrganizationsWriteGroupID
		scope = "access-acct.write"
	case "access_policies", "access_apps":
		permission = AccessAccountWriteGroupID
		scope = "access.write"
	}
	if permission == "" || operator && !slices.Contains(access.scopes, scope) || !operator && !f.permitted(child, t.AccountID, t.ZoneID, permission) {
		writeFailure(w, 403, 10000, "Authentication error")
		return
	}
	// Reuse the existing ingress handlers only after the caller's issued policy passes.
	request := r.Clone(r.Context())
	request.Header = r.Header.Clone()
	request.Header.Set("Authorization", "Bearer "+a.resources.Token)
	a.resources.mu.Lock()
	defer a.resources.mu.Unlock()
	if status := a.resources.faulted(request); status != 0 {
		a.resources.note(request, "injected_failure", fmt.Sprintf("HTTP %d", status))
		writeFailure(w, status, 1000, "injected failure")
		return
	}
	a.resources.serve(w, request)
}

func (f *OAuthFake) childActive(child *accountToken) bool {
	if child.Status != "active" {
		return false
	}
	if child.ExpiresOn == "" {
		return true
	}
	expires, err := time.Parse(time.RFC3339, child.ExpiresOn)
	return err == nil && time.Now().Before(expires)
}

func (f *OAuthFake) permitted(child *accountToken, account, zone, permission string) bool {
	if child == nil || child.account != account {
		return false
	}
	resource := "com.cloudflare.api.account." + account
	if zone != "" {
		resource = "com.cloudflare.api.account.zone." + zone
	}
	for _, policy := range child.Policies {
		if policy.Effect != "allow" || policy.Resources[resource] != "*" {
			continue
		}
		for _, group := range policy.PermissionGroups {
			if group.ID == permission {
				return true
			}
		}
	}
	return false
}

func (f *OAuthFake) oauthZones(w http.ResponseWriter, r *http.Request, access oauthAccess, operator bool, child *accountToken) {
	if !allow(w, r, "GET") {
		return
	}
	list := []map[string]any{}
	for _, account := range f.accountOrder {
		if filter := r.URL.Query().Get("account.id"); filter != "" && filter != account {
			continue
		}
		if operator && (!slices.Contains(access.grant.Accounts, account) || !slices.Contains(access.scopes, "zone.read")) {
			continue
		}
		a := f.accounts[account]
		a.resources.mu.Lock()
		for _, id := range a.resources.zoneOrder {
			z := a.resources.zones[id]
			if name := r.URL.Query().Get("name"); name != "" && name != z.Name {
				continue
			}
			if !operator && !f.permitted(child, account, id, ZoneReadGroupID) {
				continue
			}
			list = append(list, map[string]any{"id": id, "name": z.Name, "status": z.Status, "account": map[string]string{"id": account, "name": a.name}})
		}
		a.resources.mu.Unlock()
	}
	oauthList(w, r, list)
}

func parsePageParam(q url.Values, name string, fallback int) (int, bool) {
	raw := q.Get(name)
	if raw == "" {
		return fallback, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

func oauthList[T any](w http.ResponseWriter, r *http.Request, list []T) {
	q := r.URL.Query()
	n, ok := parsePageParam(q, "page", 1)
	if !ok {
		writeFailure(w, http.StatusBadRequest, 1001, "invalid page parameter")
		return
	}
	per, ok := parsePageParam(q, "per_page", 20)
	if !ok {
		writeFailure(w, http.StatusBadRequest, 1001, "invalid per_page parameter")
		return
	}
	if per > 50 {
		per = 50
	}
	total := len(list)
	start := min((n-1)*per, total)
	end := min(start+per, total)
	info := map[string]int{"page": n, "per_page": per, "count": end - start, "total_count": total}
	if strings.TrimPrefix(r.URL.Path, "/client/v4") == "/zones" {
		info["total_pages"] = (total + per - 1) / per
	}
	writeJSON(w, 200, map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": list[start:end], "result_info": info})
}

// permissionGroupOAuthScopes models the 2026-12-20 real-Cloudflare observation
// that GET /accounts/{id}/tokens/permission_groups called with an OAuth access
// token returns only permission groups the grant can confer. Groups not listed
// here remain visible; manual-token callers receive the full catalog.
var permissionGroupOAuthScopes = map[string][]string{
	"access: apps and policies write":                             {"access.write"},
	"access: organizations, identity providers, and groups write": {"access-acct.write"},
	"cloudflare tunnel write":                                     {"argotunnel.write"},
	"dns write":                                                   {"dns.write"},
	"zone read":                                                   {"zone.read"},
}

func permissionGroupVisibleToOAuth(g PermissionGroup, scopes []string) bool {
	key := strings.ToLower(strings.Join(strings.Fields(g.Name), " "))
	need, restricted := permissionGroupOAuthScopes[key]
	if !restricted {
		return true
	}
	for _, s := range need {
		if !slices.Contains(scopes, s) {
			return false
		}
	}
	return true
}

func writePermissionGroupsCatalog(w http.ResponseWriter, groups []PermissionGroup) {
	type catalogRow struct {
		ID           string   `json:"id"`
		Name         string   `json:"name,omitempty"`
		Scopes       []string `json:"scopes"`
		Category     string   `json:"category,omitempty"`
		IsSelectable *bool    `json:"is_selectable,omitempty"`
	}
	rows := make([]catalogRow, len(groups))
	for i, g := range groups {
		rows[i] = catalogRow(g)
	}
	// Cloudflare's permission_groups endpoint ignores paging parameters and
	// documents an internally inconsistent result_info without total_pages.
	writeJSON(w, 200, map[string]any{
		"success":     true,
		"errors":      []any{},
		"messages":    []any{},
		"result":      rows,
		"result_info": map[string]int{"count": 1, "page": 1, "per_page": 20, "total_count": 2000},
	})
}

func (f *OAuthFake) accountTokens(w http.ResponseWriter, r *http.Request, t oauthTarget, a *oauthAccount, g *fakeGrant, scopes []string) {
	switch t.Operation {
	case "permission_groups":
		if allow(w, r, "GET") {
			visible := make([]PermissionGroup, 0, len(a.groups))
			for _, grp := range a.groups {
				if permissionGroupVisibleToOAuth(grp, scopes) {
					visible = append(visible, grp)
				}
			}
			writePermissionGroupsCatalog(w, visible)
		}
	case "tokens_list":
		if !allow(w, r, "GET") {
			return
		}
		list := []*accountToken{}
		for _, id := range a.order {
			token := a.tokens[id]
			if token != nil && (f.childActive(token) || r.URL.Query().Get("include_expired") == "true") {
				list = append(list, token)
			}
		}
		oauthList(w, r, list)
	case "tokens_create":
		var body struct {
			Name      string        `json:"name"`
			Policies  []TokenPolicy `json:"policies"`
			ExpiresOn string        `json:"expires_on"`
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || !utf8.Valid(raw) || strictjson.Unmarshal(raw, &body) != nil {
			writeFailure(w, 400, 1001, "Bad request body")
			return
		}
		if body.Name == "" || len(body.Name) > 120 || len(body.Policies) == 0 {
			writeFailure(w, 400, 1001, "Invalid token policy")
			return
		}
		if body.ExpiresOn != "" {
			if _, err := time.Parse(time.RFC3339, body.ExpiresOn); err != nil {
				writeFailure(w, 400, 1001, "Invalid token expiry")
				return
			}
		}
		for i, p := range body.Policies {
			if p.Effect != "allow" || len(p.Resources) == 0 || len(p.PermissionGroups) == 0 {
				writeFailure(w, 400, 1001, "Invalid token policy")
				return
			}
			for _, group := range p.PermissionGroups {
				idx := slices.IndexFunc(a.groups, func(known PermissionGroup) bool { return known.ID == group.ID })
				if idx < 0 {
					writeFailure(w, 400, 1001, "Invalid permission group")
					return
				}
				known := a.groups[idx]
				required := map[string]string{TunnelWriteGroupID: "argotunnel.write", DNSWriteGroupID: "dns.write", ZoneReadGroupID: "zone.read", AccessAccountWriteGroupID: "access.write", AccessZoneWriteGroupID: "zone-access.write", AccessOrganizationsWriteGroupID: "access-acct.write"}[known.ID]
				if !slices.Contains(scopes, required) {
					writeFailure(w, 403, 10000, "Authentication error")
					return
				}
				for resource, value := range p.Resources {
					valid := value == "*" && resource == "com.cloudflare.api.account."+t.AccountID && slices.Contains(known.Scopes, "com.cloudflare.api.account")
					if zone, ok := strings.CutPrefix(resource, "com.cloudflare.api.account.zone."); ok && slices.Contains(known.Scopes, "com.cloudflare.api.account.zone") && value == "*" {
						a.resources.mu.Lock()
						_, valid = a.resources.zones[zone]
						a.resources.mu.Unlock()
					}
					if !valid {
						writeFailure(w, 400, 1001, "Invalid policy resource")
						return
					}
				}
			}
			body.Policies[i].ID = f.nextResourceID()
		}
		now := time.Now().UTC().Format(time.RFC3339)
		token := &accountToken{ID: f.nextResourceID(), Name: body.Name, Status: "active", Policies: body.Policies, ExpiresOn: body.ExpiresOn, IssuedOn: now, ModifiedOn: now, ProvisionerID: g.ClientID, ProvisionerType: "com.cloudflare.api.oauthtoken", value: f.next("child"), account: t.AccountID}
		a.tokens[token.ID] = token
		a.order = append(a.order, token.ID)
		f.children[token.value] = token
		writeResult(w, struct {
			*accountToken
			Value string `json:"value"`
		}{token, token.value})
	case "tokens_get", "tokens_delete":
		token := a.tokens[t.TokenID]
		if token == nil {
			writeNotFound(w)
			return
		}
		if t.Operation == "tokens_delete" {
			if !allow(w, r, "DELETE") {
				return
			}
			delete(a.tokens, token.ID)
			delete(f.children, token.value)
			writeResult(w, map[string]string{"id": token.ID})
			return
		}
		if allow(w, r, "GET") {
			writeResult(w, token)
		}
	default:
		writeNotFound(w)
	}
}

func controlDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		writeJSON(w, 400, map[string]string{"error": "invalid request body"})
		return false
	}
	return true
}

// controlOAuth accepts synthetic setup only. Its response never echoes credentials.
func (f *OAuthFake) controlOAuth(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r, "POST") {
		return
	}
	var body struct {
		OAuthConfig
		AccountFixtures []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"account_fixtures"`
		ZoneFixtures []struct {
			AccountID string `json:"account_id"`
			Name      string `json:"name"`
		} `json:"zone_fixtures"`
		PermissionGroupFixtures []struct {
			AccountID string            `json:"account_id"`
			Groups    []PermissionGroup `json:"groups"`
		} `json:"permission_group_fixtures"`
		TokenFixtures       []SeedTokenFixture `json:"token_fixtures"`
		RemoveTokenFixtures []struct {
			AccountID string `json:"account_id"`
			ID        string `json:"id"`
		} `json:"remove_token_fixtures"`
	}
	if !controlDecode(w, r, &body) {
		return
	}
	if body.ClientID == "" || body.GrantID == "" || body.RedirectURI == "" {
		writeJSON(w, 400, map[string]string{"error": "client, grant and redirect are required"})
		return
	}
	callback, err := url.Parse(body.RedirectURI)
	if err != nil || callback.Scheme != "http" || callback.Hostname() != "127.0.0.1" || callback.RawQuery != "" || callback.Fragment != "" {
		writeJSON(w, 400, map[string]string{"error": "invalid callback"})
		return
	}
	for _, a := range body.AccountFixtures {
		f.AddAccount(a.ID, a.Name)
	}
	for _, z := range body.ZoneFixtures {
		f.mu.Lock()
		a := f.accounts[z.AccountID]
		f.mu.Unlock()
		if a == nil {
			writeJSON(w, 400, map[string]string{"error": "unknown account"})
			return
		}
		a.resources.AddZone(z.Name)
	}
	for _, pg := range body.PermissionGroupFixtures {
		if !f.SetPermissionGroups(pg.AccountID, pg.Groups) {
			writeJSON(w, 400, map[string]string{"error": "unknown account"})
			return
		}
	}
	for _, tf := range body.TokenFixtures {
		if _, ok := f.SeedAccountToken(tf); !ok {
			writeJSON(w, 400, map[string]string{"error": "invalid token fixture"})
			return
		}
	}
	for _, rm := range body.RemoveTokenFixtures {
		if !f.RemoveAccountToken(rm.AccountID, rm.ID) {
			writeJSON(w, 400, map[string]string{"error": "unknown token fixture"})
			return
		}
	}
	f.Configure(body.OAuthConfig)
	writeJSON(w, 200, map[string]bool{"configured": true})
}

func validFault(ft OAuthFault) bool {
	return slices.Contains([]string{"authorize", "exchange", "refresh", "revoke", "accounts_list", "zones_list", "tokens_create", "tokens_list", "tokens_get", "tokens_verify", "tokens_delete", "permission_groups", "tunnels", "dns_records", "tunnel_config", "tunnel_token", "access_organizations", "access_identity_providers", "access_policies", "access_apps"}, ft.Operation) && (ft.Phase == "before" || ft.Phase == "after") && (slices.Contains([]string{"cut", "status", "malformed", "incomplete"}, ft.Mode) || ft.Mode == "foreign_account" && ft.Operation == "zones_list" && ft.Phase == "after") && (ft.Status == 0 || ft.Status >= 400 && ft.Status <= 599) && ft.Page >= 0
}

func (f *OAuthFake) controlFaults(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "POST":
		var ft OAuthFault
		if !controlDecode(w, r, &ft) {
			return
		}
		if !validFault(ft) {
			writeJSON(w, 400, map[string]string{"error": "invalid fault"})
			return
		}
		f.SetFault(ft)
	case "DELETE":
		f.mu.Lock()
		f.faults = nil
		f.mu.Unlock()
	default:
		writeMethodNotAllowed(w)
		return
	}
	writeJSON(w, 200, map[string]bool{"configured": true})
}

func (f *OAuthFake) controlCalls(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		writeJSON(w, 200, f.Calls())
	case "DELETE":
		f.mu.Lock()
		f.calls = nil
		f.mu.Unlock()
		writeJSON(w, 200, map[string]bool{"cleared": true})
	default:
		writeMethodNotAllowed(w)
	}
}

func (f *OAuthFake) controlBarriers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "POST":
		var ft OAuthFault
		if !controlDecode(w, r, &ft) {
			return
		}
		ft.Mode = "cut"
		if !validFault(ft) {
			writeJSON(w, 400, map[string]string{"error": "invalid barrier"})
			return
		}
		id, _ := f.ArmBarrier(ft)
		writeJSON(w, 200, map[string]string{"id": id})
	case "GET", "DELETE":
		f.mu.Lock()
		b := f.barriers[r.URL.Query().Get("id")]
		f.mu.Unlock()
		if b == nil {
			writeNotFound(w)
			return
		}
		if r.Method == "DELETE" {
			b.Release()
			writeJSON(w, 200, map[string]bool{"released": true})
			return
		}
		if r.URL.Query().Get("wait") == "true" {
			select {
			case <-b.Reached:
			case <-r.Context().Done():
				return
			}
		}
		reached := false
		select {
		case <-b.Reached:
			reached = true
		default:
		}
		writeJSON(w, 200, map[string]bool{"reached": reached})
	default:
		writeMethodNotAllowed(w)
	}
}
