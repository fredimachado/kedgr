// Package cfoauth implements Cloudflare public-client OAuth 2.0 with PKCE S256
// and a fixed IPv4 loopback callback.
package cfoauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/strictjson"
)

const (
	ScopeAccountSettingsRead   = "account-settings.read"
	ScopeZoneRead              = "zone.read"
	ScopeOfflineAccess         = "offline_access"
	ScopeAccountAPITokensWrite = "account-api-tokens.write"
	ScopeArgoTunnelWrite       = "argotunnel.write"
	ScopeDNSWrite              = "dns.write"
	ScopeAccessWrite           = "access.write"
	ScopeAccessAcctWrite       = "access-acct.write"

	forbiddenZoneAccessScope = "zone-access.write"

	maxOAuthResponse  = 64 << 10
	maxExpiresIn      = 365 * 10 * 24 * 3600 // 10 years in seconds; prevents duration overflow.
	oauthHTTPTimeout  = 30 * time.Second
	maxScopeTokenLen  = 128
	maxSecretTokenLen = 8192
)

var (
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrAccessDenied = errors.New("Cloudflare authorization was denied")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrAuthorizationFailed = errors.New("Cloudflare authorization failed")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrCallbackPortUnavailable = errors.New("Cloudflare login callback port is unavailable")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrInvalidGrant = errors.New("Cloudflare OAuth grant is invalid or expired")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrMissingRequiredScope = errors.New("Cloudflare authorization did not grant required permissions")
	ErrUnexpectedRedirect   = errors.New("unexpected redirect from Cloudflare OAuth endpoint")
	ErrInvalidResponse      = errors.New("invalid response from Cloudflare OAuth endpoint")
	ErrTransport            = errors.New("could not reach Cloudflare OAuth endpoint")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrProviderUnavailable = errors.New("Cloudflare OAuth endpoint is unavailable")
	//nolint:staticcheck // Cloudflare is a proper name.
	ErrRevocationFailed = errors.New("Cloudflare token revocation failed")

	errClientUninitialized = errors.New("oauth client is not initialized")
)

var requiredScopes = []string{ScopeAccountSettingsRead, ScopeZoneRead}

var knownScopes = []string{
	ScopeAccountSettingsRead,
	ScopeZoneRead,
	ScopeAccountAPITokensWrite,
	ScopeArgoTunnelWrite,
	ScopeDNSWrite,
	ScopeAccessWrite,
	ScopeAccessAcctWrite,
	ScopeOfflineAccess,
}

// KnownScopes returns only the recognized Cloudflare OAuth scopes from scopes, preserving order.
func KnownScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if slices.Contains(knownScopes, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// RequiredScopes returns the OAuth scopes required for every Cloudflare login.
func RequiredScopes() []string {
	return slices.Clone(requiredScopes)
}

// ProfileScopes returns the requested OAuth scope list for a standalone login profile.
func ProfileScopes(profile string) ([]string, error) {
	switch profile {
	case "discovery":
		return []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}, nil
	case "tunnel":
		return []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeAccountAPITokensWrite, ScopeArgoTunnelWrite, ScopeOfflineAccess}, nil
	case "dns":
		return []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeAccountAPITokensWrite, ScopeArgoTunnelWrite, ScopeDNSWrite, ScopeOfflineAccess}, nil
	default:
		return nil, errors.New("invalid permission profile: must be discovery, tunnel, or dns")
	}
}

// Endpoints holds the validated Cloudflare OAuth and loopback callback endpoints.
type Endpoints struct {
	AuthorizeURL, TokenURL, RevokeURL, CallbackURL string
}

// Client executes public-client Cloudflare OAuth flows with PKCE S256 and no client secret.
type Client struct {
	clientID     string
	endpoints    Endpoints
	callbackHost string
	callbackPath string
	http         *http.Client
	now          func() time.Time
	listen       func(network, address string) (net.Listener, error)
}

// Grant holds private OAuth tokens and metadata returned by Cloudflare.
type Grant struct {
	AccessToken, RefreshToken string
	// Scopes is nil when the token answer omitted scope (unchanged per RFC 6749 §5.1);
	// a non-nil empty slice means the answer named none.
	Scopes              []string
	IssuedAt, ExpiresAt time.Time
}

// String redacts OAuth credentials from fmt formatting.
func (Grant) String() string { return "[redacted cloudflare oauth grant]" }

// GoString redacts OAuth credentials from %#v formatting.
func (Grant) GoString() string { return "cfoauth.Grant{redacted}" }

// Format ensures no fmt verb can print raw Grant fields.
func (g Grant) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		fmt.Fprint(f, g.GoString())
		return
	}
	fmt.Fprint(f, g.String())
}

// LogValue redacts OAuth credentials if passed to slog.
func (g Grant) LogValue() slog.Value { return slog.StringValue(g.String()) }

// Authorization configures one interactive or headless OAuth authorization flow.
type Authorization struct {
	Scopes []string
	Start  func(string) error
}

// New validates clientID and endpoints and returns a bounded, no-redirect OAuth client.
func New(clientID string, endpoints Endpoints) (*Client, error) {
	if !validClientID(clientID) {
		return nil, errors.New("invalid Cloudflare OAuth client ID")
	}
	for _, raw := range []string{endpoints.AuthorizeURL, endpoints.TokenURL, endpoints.RevokeURL} {
		if !validProviderEndpoint(raw) {
			return nil, errors.New("invalid Cloudflare OAuth endpoint URL")
		}
	}
	cbHost, cbPath, ok := parseCallbackEndpoint(endpoints.CallbackURL)
	if !ok {
		return nil, errors.New("invalid Cloudflare OAuth callback URL")
	}
	return &Client{
		clientID:     clientID,
		endpoints:    endpoints,
		callbackHost: cbHost,
		callbackPath: cbPath,
		http: &http.Client{
			Timeout: oauthHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now:    time.Now,
		listen: net.Listen,
	}, nil
}

// Authorize runs an Authorization Code + PKCE S256 login over the IPv4 loopback listener.
func (c *Client) Authorize(ctx context.Context, in Authorization) (Grant, error) {
	if c == nil || c.http == nil {
		return Grant{}, errClientUninitialized
	}
	if in.Start == nil {
		return Grant{}, errors.New("oauth start handler is required")
	}
	scopes, err := validateRequestedScopes(in.Scopes)
	if err != nil {
		return Grant{}, err
	}
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}

	ln, err := c.listen("tcp4", c.callbackHost)
	if err != nil {
		return Grant{}, ErrCallbackPortUnavailable
	}

	state, err := randomToken()
	if err != nil {
		closeQuiet(ln)
		return Grant{}, errors.New("could not generate OAuth state")
	}
	verifier, err := randomToken()
	if err != nil {
		closeQuiet(ln)
		return Grant{}, errors.New("could not generate PKCE verifier")
	}
	startNonce, err := randomToken()
	if err != nil {
		closeQuiet(ln)
		return Grant{}, errors.New("could not generate login start token")
	}

	boundAddr := ln.Addr().String()
	redirectURI := "http://" + boundAddr + c.callbackPath
	authURL := c.buildAuthorizeURL(redirectURI, state, verifier, scopes)

	cb := newCallbackServer(ln, boundAddr, c.callbackPath, startNonce, authURL, state)
	defer cb.shutdown()

	if err := in.Start(cb.startURL()); err != nil {
		return Grant{}, err
	}

	res, err := cb.wait(ctx)
	if err != nil {
		return Grant{}, err
	}
	if res.errCode != "" {
		if res.errCode == "access_denied" {
			return Grant{}, ErrAccessDenied
		}
		return Grant{}, ErrAuthorizationFailed
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.clientID},
		"code":          {res.code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	grant, err := c.exchangeToken(ctx, form, true)
	if err != nil {
		return Grant{}, err
	}
	if missing := MissingScopes(grant.Scopes, requiredScopes); len(missing) > 0 {
		return Grant{}, fmt.Errorf("%w: %s", ErrMissingRequiredScope, strings.Join(missing, ", "))
	}
	return grant, nil
}

// Refresh exchanges a refresh token for a new access token (and optional replacement refresh token).
func (c *Client) Refresh(ctx context.Context, refreshToken string) (Grant, error) {
	if c == nil || c.http == nil {
		return Grant{}, errClientUninitialized
	}
	if !validSecretToken(refreshToken) {
		return Grant{}, ErrInvalidGrant
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {c.clientID},
		"refresh_token": {refreshToken},
	}
	return c.exchangeToken(ctx, form, false)
}

// Revoke submits a refresh token to Cloudflare's RFC 7009 revocation endpoint.
func (c *Client) Revoke(ctx context.Context, refreshToken string) error {
	if c == nil || c.http == nil {
		return errClientUninitialized
	}
	if !validSecretToken(refreshToken) {
		return ErrRevocationFailed
	}
	form := url.Values{
		"client_id":       {c.clientID},
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
	}
	status, _, err := c.postForm(ctx, c.endpoints.RevokeURL, form)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return ErrRevocationFailed
	}
	return nil
}

// MissingScopes returns each required scope absent from granted, in required order without duplicates.
func MissingScopes(granted, required []string) []string {
	var missing []string
	for _, want := range required {
		if want == "" || slices.Contains(granted, want) || slices.Contains(missing, want) {
			continue
		}
		missing = append(missing, want)
	}
	return missing
}

func (c *Client) buildAuthorizeURL(redirectURI, state, verifier string, scopes []string) string {
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.clientID},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"scope":                 {strings.Join(scopes, " ")},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	return c.endpoints.AuthorizeURL + "?" + params.Encode()
}

func (c *Client) exchangeToken(ctx context.Context, form url.Values, requireScope bool) (Grant, error) {
	status, raw, err := c.postForm(ctx, c.endpoints.TokenURL, form)
	if err != nil {
		return Grant{}, err
	}
	if status != http.StatusOK {
		return Grant{}, classifyTokenError(status, raw)
	}
	return c.parseTokenResponse(raw, requireScope)
}

func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, ErrTransport
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, ctxErr
		}
		return 0, nil, ErrTransport
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return resp.StatusCode, nil, ErrUnexpectedRedirect
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthResponse+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, ctxErr
		}
		return resp.StatusCode, nil, ErrTransport
	}
	if len(raw) > maxOAuthResponse {
		return resp.StatusCode, nil, ErrInvalidResponse
	}
	return resp.StatusCode, raw, nil
}

func classifyTokenError(status int, raw []byte) error {
	if utf8.Valid(raw) {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var members map[string]json.RawMessage
			if strictjson.Unmarshal(trimmed, &members) == nil && members != nil {
				if rawErr, ok := members["error"]; ok {
					var code string
					if strictjson.Unmarshal(rawErr, &code) == nil {
						switch code {
						case "invalid_grant":
							return ErrInvalidGrant
						case "invalid_client", "invalid_request", "invalid_scope", "unauthorized_client", "unsupported_grant_type":
							return ErrAuthorizationFailed
						case "server_error", "temporarily_unavailable":
							return ErrProviderUnavailable
						}
					}
				}
			}
		}
	}
	if status >= 500 && status <= 599 || status == http.StatusTooManyRequests {
		return ErrProviderUnavailable
	}
	return ErrInvalidResponse
}

func (c *Client) parseTokenResponse(raw []byte, requireScope bool) (Grant, error) {
	if !utf8.Valid(raw) {
		return Grant{}, ErrInvalidResponse
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Grant{}, ErrInvalidResponse
	}
	var members map[string]json.RawMessage
	if strictjson.Unmarshal(trimmed, &members) != nil || members == nil {
		return Grant{}, ErrInvalidResponse
	}
	for _, conflicting := range []string{"error", "error_description", "error_uri"} {
		if _, exists := members[conflicting]; exists {
			return Grant{}, ErrInvalidResponse
		}
	}

	accessToken, ok := parseJSONTokenString(members["access_token"])
	if !ok {
		return Grant{}, ErrInvalidResponse
	}
	tokenType, ok := parseJSONString(members["token_type"])
	if !ok || !strings.EqualFold(tokenType, "bearer") {
		return Grant{}, ErrInvalidResponse
	}
	expiresIn, ok := parsePositiveInt64(members["expires_in"])
	if !ok || expiresIn > maxExpiresIn {
		return Grant{}, ErrInvalidResponse
	}

	var refreshToken string
	if rawRefresh, present := members["refresh_token"]; present {
		refreshToken, ok = parseJSONTokenString(rawRefresh)
		if !ok {
			return Grant{}, ErrInvalidResponse
		}
	}

	var scopes []string
	if rawScope, present := members["scope"]; present {
		scopeText, ok := parseJSONString(rawScope)
		if !ok {
			return Grant{}, ErrInvalidResponse
		}
		parsed, ok := parseScopeField(scopeText)
		if !ok {
			return Grant{}, ErrInvalidResponse
		}
		scopes = parsed
	} else if requireScope {
		return Grant{}, ErrInvalidResponse
	}

	issuedAt := c.now().UTC().Truncate(time.Second)
	return Grant{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		Scopes:       scopes,
		IssuedAt:     issuedAt,
		ExpiresAt:    issuedAt.Add(time.Duration(expiresIn) * time.Second),
	}, nil
}

func parseJSONString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", false
	}
	var s string
	if strictjson.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func parseJSONTokenString(raw json.RawMessage) (string, bool) {
	s, ok := parseJSONString(raw)
	if !ok || !validSecretToken(s) {
		return "", false
	}
	return s, true
}

func parsePositiveInt64(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || b[0] < '1' || b[0] > '9' {
		return 0, false
	}
	for _, ch := range b {
		if ch < '0' || ch > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func parseScopeField(raw string) ([]string, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return []string{}, true
	}
	out := make([]string, 0, len(fields))
	for _, scope := range fields {
		if !validScopeToken(scope) {
			return nil, false
		}
		if !slices.Contains(out, scope) {
			out = append(out, scope)
		}
	}
	return out, true
}

func validateRequestedScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("at least one Cloudflare OAuth scope is required")
	}
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if !validScopeToken(scope) || scope == forbiddenZoneAccessScope {
			return nil, errors.New("unsupported Cloudflare OAuth scope")
		}
		if !slices.Contains(out, scope) {
			out = append(out, scope)
		}
	}
	return out, nil
}

func validScopeToken(s string) bool {
	if s == "" || len(s) > maxScopeTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isScopeTokenByte(s[i]) {
			return false
		}
	}
	return true
}

func isScopeTokenByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' || ch == ':' || ch == '/'
}

func validClientID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isClientIDByte(s[i]) {
			return false
		}
	}
	return true
}

func isClientIDByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'
}

func validSecretToken(s string) bool {
	if s == "" || len(s) > maxSecretTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func validProviderEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.Host == "" || !strings.HasPrefix(u.Path, "/") {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		ip := net.ParseIP(u.Hostname())
		return ip != nil && ip.IsLoopback()
	default:
		return false
	}
}

func parseCallbackEndpoint(raw string) (hostPort, path string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return "", "", false
	}
	if !strings.HasPrefix(u.Path, "/") || len(u.Path) < 2 {
		return "", "", false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 0 || port > 65535 {
		return "", "", false
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), u.Path, true
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func closeQuiet(c io.Closer) {
	if err := c.Close(); err != nil {
		return
	}
}
