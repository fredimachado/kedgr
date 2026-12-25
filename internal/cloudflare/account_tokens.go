package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	maxAccountTokenNameLen = 120
	accountTokenTimeout    = 30 * time.Second
)

var (
	// ErrAuthRejected means Cloudflare rejected the caller's authentication.
	ErrAuthRejected = errors.New("cloudflare authorization rejected")
	// ErrPermissionRefused means Cloudflare refused the requested permission or resource.
	ErrPermissionRefused = errors.New("cloudflare permission refused")
	// ErrInvalidProviderData means Cloudflare returned malformed, incomplete or inconsistent response data.
	ErrInvalidProviderData = errors.New("invalid cloudflare provider data")
	// ErrProviderUnavailable means Cloudflare could not be reached or answered with a transient failure.
	ErrProviderUnavailable = errors.New("cloudflare provider unavailable")
	// ErrCreationRefused means Cloudflare definitively refused account-token creation.
	ErrCreationRefused = errors.New("cloudflare account token creation refused")
	// ErrCreationUncertain means account-token creation may have committed before a failure occurred.
	ErrCreationUncertain = errors.New("cloudflare account token creation outcome is uncertain")
	// ErrRetiringToken means the token supplied as a replacement is the managed token it would retire.
	ErrRetiringToken = errors.New("supplied cloudflare token is the managed token to be retired")
)

// TokenSpec describes an account API token to create.
type TokenSpec struct {
	Name      string
	Policy    CredentialPolicy
	ExpiresAt *time.Time
}

// AccountToken is the non-secret metadata and normalized policy of a Cloudflare
// account API token.
type AccountToken struct {
	ID, Name, Status string
	ProvisionerID    string
	IssuedAt         time.Time
	ExpiresAt        *time.Time
	Policy           CredentialPolicy
}

// IssuedToken carries a newly created account token together with its
// single-use secret value. Value is excluded from JSON and formatted output.
type IssuedToken struct {
	Token AccountToken `json:"token"`
	Value string       `json:"-"`
}

// String formats t without revealing its single-use secret Value.
func (t IssuedToken) String() string {
	return fmt.Sprintf("IssuedToken{ID:%s Name:%s Status:%s}", t.Token.ID, t.Token.Name, t.Token.Status)
}

// GoString formats t for %#v without revealing its single-use secret Value.
func (t IssuedToken) GoString() string {
	return fmt.Sprintf("cloudflare.IssuedToken{Token:%#v, Value:[REDACTED]}", t.Token)
}

// Format prevents %v, %+v and %#v from printing the single-use secret Value.
func (t IssuedToken) Format(s fmt.State, verb rune) {
	switch {
	case verb == 'v' && s.Flag('#'):
		fmt.Fprint(s, t.GoString())
	case verb == 'q':
		fmt.Fprint(s, strconv.Quote(t.String()))
	default:
		fmt.Fprint(s, t.String())
	}
}

// CapabilityCheck records the outcome of one read-only capability probe using a
// child credential.
type CapabilityCheck struct {
	Kind       string `json:"kind"`
	ResourceID string `json:"resource_id,omitempty"`
	State      string `json:"state"`
}

// CredentialReads is what a credential must be able to read: its account's tunnels, each zone, and the account's Access
// configuration when Access is set.
type CredentialReads struct {
	AccountID string
	ZoneIDs   []string
	Access    bool
}

type rawCloudflareResult struct {
	raw json.RawMessage
}

func (r *rawCloudflareResult) receiveCloudflare(env envelope) error {
	trimmed := bytes.TrimSpace(env.Result)
	if len(trimmed) == 0 || !utf8.Valid(trimmed) {
		return ErrInvalidProviderData
	}
	r.raw = trimmed
	return nil
}

type createTokenPolicy struct {
	Effect           string                `json:"effect"`
	PermissionGroups []wirePermissionGroup `json:"permission_groups"`
	Resources        map[string]string     `json:"resources"`
}

type createTokenRequest struct {
	Name      string              `json:"name"`
	Policies  []createTokenPolicy `json:"policies"`
	ExpiresOn string              `json:"expires_on,omitempty"`
}

// CreateAccountToken creates one account API token and independently fetches
// and checks its identity, policy and expiry through the OAuth client.
func (c *Client) CreateAccountToken(ctx context.Context, spec TokenSpec) (IssuedToken, error) {
	accountID := spec.Policy.AccountID
	if !validResourceID(accountID) || !validTokenName(spec.Name) {
		return IssuedToken{}, ErrCreationRefused
	}
	wirePolicies, wantPolicy, err := buildCreatePolicies(spec.Policy)
	if err != nil {
		return IssuedToken{}, ErrCreationRefused
	}
	wantExpiry, err := normalizeRequestedExpiry(spec.ExpiresAt)
	if err != nil {
		return IssuedToken{}, ErrCreationRefused
	}

	reqBody := createTokenRequest{
		Name:     spec.Name,
		Policies: wirePolicies,
	}
	if wantExpiry != nil {
		reqBody.ExpiresOn = wantExpiry.Format(time.RFC3339)
	}

	callCtx, cancel := withDefaultTimeout(ctx, accountTokenTimeout)
	defer cancel()

	var res rawCloudflareResult
	if err := c.call(callCtx, http.MethodPost, accountPath(accountID)+"/tokens", nil, reqBody, &res); err != nil {
		return IssuedToken{}, classifyCreateError(err)
	}
	partial, objErr := extractPartialIssued(res.raw, spec.Name, c.Token)
	if objErr != nil {
		return IssuedToken{}, fmt.Errorf("%w: %w", ErrCreationUncertain, ErrInvalidProviderData)
	}

	created, value, err := parseAccountToken(accountID, res.raw, true, true)
	if err != nil {
		return partial, fmt.Errorf("%w: %w", ErrCreationUncertain, err)
	}
	if created.Name != spec.Name ||
		created.Status != "active" ||
		value == "" ||
		value == c.Token ||
		created.ID == value ||
		created.ID == c.Token ||
		created.ProvisionerID == value ||
		created.ProvisionerID == c.Token ||
		!sameOptionalTime(created.ExpiresAt, wantExpiry) ||
		!created.Policy.Equal(wantPolicy) {
		return partial, fmt.Errorf("%w: %w", ErrCreationUncertain, ErrInvalidProviderData)
	}
	partial = IssuedToken{Token: created, Value: value}

	fetched, err := c.AccountToken(ctx, accountID, created.ID)
	if err != nil {
		return partial, fmt.Errorf("%w: %w", ErrCreationUncertain, err)
	}
	if fetched.ID != created.ID ||
		fetched.Name != spec.Name ||
		fetched.Status != "active" ||
		!sameOptionalTime(fetched.ExpiresAt, wantExpiry) ||
		!fetched.Policy.Equal(wantPolicy) {
		return partial, fmt.Errorf("%w: %w", ErrCreationUncertain, ErrInvalidProviderData)
	}
	if created.ProvisionerID != "" && fetched.ProvisionerID != "" && fetched.ProvisionerID != created.ProvisionerID {
		return partial, fmt.Errorf("%w: %w", ErrCreationUncertain, ErrInvalidProviderData)
	}
	if fetched.ProvisionerID == "" {
		fetched.ProvisionerID = created.ProvisionerID
	}
	return IssuedToken{Token: fetched, Value: value}, nil
}

// AccountTokens lists all account API tokens visible in accountID, including
// expired entries, using the shared strict pagination loop.
func (c *Client) AccountTokens(ctx context.Context, accountID string) ([]AccountToken, error) {
	if !validResourceID(accountID) {
		return nil, errors.New("invalid cloudflare account ID")
	}
	tokens, err := listCloudflare(ctx, c, accountPath(accountID)+"/tokens", url.Values{"include_expired": {"true"}}, func(raw json.RawMessage) (AccountToken, string, error) {
		tok, _, err := parseAccountToken(accountID, raw, false, false)
		if err != nil {
			return AccountToken{}, "", errDiscoveryResponse
		}
		return tok, tok.ID, nil
	})
	if err != nil {
		return nil, classifyAPIError(err)
	}
	return tokens, nil
}

// AccountToken fetches one account API token by ID and strictly normalizes its
// identity, expiry and policy.
func (c *Client) AccountToken(ctx context.Context, accountID, tokenID string) (AccountToken, error) {
	if !validResourceID(accountID) {
		return AccountToken{}, errors.New("invalid cloudflare account ID")
	}
	if !validResourceID(tokenID) {
		return AccountToken{}, errors.New("invalid cloudflare token ID")
	}
	callCtx, cancel := withDefaultTimeout(ctx, accountTokenTimeout)
	defer cancel()

	var res rawCloudflareResult
	if err := c.call(callCtx, http.MethodGet, accountTokenPath(accountID, tokenID), nil, nil, &res); err != nil {
		return AccountToken{}, classifyAPIError(err)
	}
	tok, _, err := parseAccountToken(accountID, res.raw, true, false)
	if err != nil {
		return AccountToken{}, err
	}
	if tok.ID != tokenID {
		return AccountToken{}, ErrInvalidProviderData
	}
	return tok, nil
}

// DeleteAccountToken deletes one established account API token by ID and
// requires Cloudflare to confirm that exact ID.
func (c *Client) DeleteAccountToken(ctx context.Context, accountID, tokenID string) error {
	if !validResourceID(accountID) {
		return errors.New("invalid cloudflare account ID")
	}
	if !validResourceID(tokenID) {
		return errors.New("invalid cloudflare token ID")
	}
	callCtx, cancel := withDefaultTimeout(ctx, accountTokenTimeout)
	defer cancel()

	var res rawCloudflareResult
	if err := c.call(callCtx, http.MethodDelete, accountTokenPath(accountID, tokenID), nil, nil, &res); err != nil {
		return classifyAPIError(err)
	}
	fields, err := decodeStrictObject(res.raw)
	if err != nil {
		return ErrInvalidProviderData
	}
	id, err := decodeRequiredString(fields, "id")
	if err != nil || id != tokenID {
		return ErrInvalidProviderData
	}
	return nil
}

// VerifyAccountToken calls the account-scoped verify endpoint using the child
// token and requires matching ID, active status and exact expected expiry.
func (c *Client) VerifyAccountToken(ctx context.Context, accountID, tokenID string, expiresAt *time.Time) error {
	if !validResourceID(accountID) {
		return errors.New("invalid cloudflare account ID")
	}
	if !validResourceID(tokenID) {
		return errors.New("invalid cloudflare token ID")
	}
	wantExpiry, err := normalizeRequestedExpiry(expiresAt)
	if err != nil {
		return errors.New("invalid cloudflare token expiry")
	}

	callCtx, cancel := withDefaultTimeout(ctx, accountTokenTimeout)
	defer cancel()

	var res rawCloudflareResult
	if err := c.call(callCtx, http.MethodGet, accountPath(accountID)+"/tokens/verify", nil, nil, &res); err != nil {
		return classifyAPIError(err)
	}
	fields, err := decodeStrictObject(res.raw)
	if err != nil {
		return ErrInvalidProviderData
	}
	id, err := decodeRequiredString(fields, "id")
	if err != nil || id != tokenID {
		return ErrInvalidProviderData
	}
	status, err := decodeTokenStatus(fields)
	if err != nil {
		return ErrInvalidProviderData
	}
	gotExpiry, err := parseOptionalExpiry(fields)
	if err != nil {
		return ErrInvalidProviderData
	}
	if status != "active" {
		return fmt.Errorf("%w: %w", ErrAuthRejected, ErrTokenInactive)
	}
	if !sameOptionalTime(gotExpiry, wantExpiry) {
		return ErrInvalidProviderData
	}
	return nil
}

// CheckCredential runs read-only capability probes for the account's tunnels
// and each exact required zone using the child credential.
func (c *Client) CheckCredential(ctx context.Context, policy CredentialPolicy, tunnel string) ([]CapabilityCheck, error) {
	return c.CheckCredentialWithAccess(ctx, policy, tunnel, false)
}

// CheckCredentialWithAccess runs read-only capability probes for the account's
// tunnels, each exact required zone, and (when checkAccess is true) Cloudflare
// Access inventory endpoints using the child credential.
func (c *Client) CheckCredentialWithAccess(ctx context.Context, policy CredentialPolicy, tunnel string, checkAccess bool) ([]CapabilityCheck, error) {
	accountID := policy.AccountID
	if !validResourceID(accountID) {
		return nil, errors.New("invalid cloudflare account ID")
	}
	canon := policy.canonical()
	reads := CredentialReads{AccountID: accountID, Access: checkAccess}
	for _, pol := range canon.Policies {
		if !validResourceKey(accountID, pol.Resource) {
			return nil, errors.New("invalid cloudflare policy resource")
		}
		if zoneID, ok := strings.CutPrefix(pol.Resource, zoneResourcePrefix); ok {
			reads.ZoneIDs = append(reads.ZoneIDs, zoneID)
		}
	}

	callCtx, cancel := withDefaultTimeout(ctx, accountTokenTimeout)
	defer cancel()
	return c.checkCredentialReads(callCtx, reads, tunnel, false)
}

// CheckManualCredential checks a token the operator supplied to replace the managed token retiringID: it must be active,
// must not be that token, and must complete every read in reads. It sends GET requests only, so success says nothing
// about the token's write permissions. Errors never hold the token or its ID.
func (c *Client) CheckManualCredential(ctx context.Context, reads CredentialReads, tunnel, retiringID string) error {
	if !validResourceID(reads.AccountID) {
		return errors.New("invalid cloudflare account ID")
	}
	if !validResourceID(retiringID) {
		return errors.New("invalid cloudflare token ID")
	}
	for _, zoneID := range reads.ZoneIDs {
		if !validResourceID(zoneID) {
			return errors.New("invalid cloudflare zone ID")
		}
	}

	callCtx, cancel := withDefaultTimeout(ctx, accountTokenTimeout)
	defer cancel()

	var res rawCloudflareResult
	if err := c.verifyTokenResult(callCtx, reads.AccountID, &res); err != nil {
		err = classifyAPIError(err)
		if Refused(err) && !errors.Is(err, ErrAuthRejected) && !errors.Is(err, ErrPermissionRefused) && !errors.Is(err, ErrInvalidProviderData) {
			// Cloudflare answers a malformed token, which a person can mistype, with HTTP 400.
			return fmt.Errorf("%w: %w", ErrAuthRejected, err)
		}
		return err
	}
	fields, err := decodeStrictObject(res.raw)
	if err != nil {
		return ErrInvalidProviderData
	}
	id, err := decodeRequiredString(fields, "id")
	if err != nil || !validResourceID(id) {
		return ErrInvalidProviderData
	}
	status, err := decodeTokenStatus(fields)
	if err != nil {
		return ErrInvalidProviderData
	}
	if id == retiringID {
		return ErrRetiringToken
	}
	if status != "active" {
		return fmt.Errorf("%w: %w", ErrAuthRejected, ErrTokenInactive)
	}
	_, err = c.checkCredentialReads(callCtx, reads, tunnel, true)
	return err
}

// checkCredentialReads makes every read in reads, whose IDs the caller has validated, and returns one check per
// capability with the first failure. A visible zone passes; with checkDNSRecords its records must be readable too.
func (c *Client) checkCredentialReads(ctx context.Context, reads CredentialReads, tunnel string, checkDNSRecords bool) ([]CapabilityCheck, error) {
	accountID := reads.AccountID
	zoneIDs := slices.Clone(reads.ZoneIDs)
	slices.Sort(zoneIDs)
	zoneIDs = slices.Compact(zoneIDs)

	checks := make([]CapabilityCheck, 0, 1+len(zoneIDs))
	var firstErr error

	if tunnelErr := c.checkTunnelRead(ctx, accountID, tunnel); tunnelErr == nil {
		checks = append(checks, CapabilityCheck{Kind: "tunnel", ResourceID: accountID, State: "ok"})
	} else {
		classified := classifyAPIError(tunnelErr)
		checks = append(checks, CapabilityCheck{Kind: "tunnel", ResourceID: accountID, State: capabilityStateForError(classified)})
		firstErr = classified
	}

	if len(zoneIDs) > 0 {
		zones, zonesErr := c.AccountZones(ctx, accountID)
		if zonesErr != nil {
			classified := classifyAPIError(zonesErr)
			state := capabilityStateForError(classified)
			for _, zoneID := range zoneIDs {
				checks = append(checks, CapabilityCheck{Kind: "zone", ResourceID: zoneID, State: state})
			}
			if firstErr == nil {
				firstErr = classified
			}
		} else {
			visible := make(map[string]string, len(zones)) // zone ID to name
			for _, z := range zones {
				if z.AccountID == accountID {
					visible[z.Zone.ID] = z.Zone.Name
				}
			}
			for _, zoneID := range zoneIDs {
				name, ok := visible[zoneID]
				var zoneErr error
				if !ok {
					zoneErr = ErrPermissionRefused
				} else if checkDNSRecords {
					zoneErr = c.checkDNSRead(ctx, zoneID, name)
				}
				if zoneErr == nil {
					checks = append(checks, CapabilityCheck{Kind: "zone", ResourceID: zoneID, State: "ok"})
					continue
				}
				checks = append(checks, CapabilityCheck{Kind: "zone", ResourceID: zoneID, State: capabilityStateForError(zoneErr)})
				if firstErr == nil {
					firstErr = zoneErr
				}
			}
		}
	}

	if reads.Access {
		_, accessErr := c.AccessInventory(ctx, accountID, AccessSubject{})
		switch {
		case accessErr == nil:
			checks = append(checks,
				CapabilityCheck{Kind: "access_organizations", ResourceID: accountID, State: "ok"},
				CapabilityCheck{Kind: "access_apps", ResourceID: accountID, State: "ok"},
			)
		case errors.Is(accessErr, ErrAccessOrganizationMissing):
			checks = append(checks,
				CapabilityCheck{Kind: "access_organizations", ResourceID: accountID, State: "missing"},
				CapabilityCheck{Kind: "access_apps", ResourceID: accountID, State: "unchecked"},
			)
			if firstErr == nil {
				firstErr = accessErr
			}
		case errors.Is(accessErr, ErrAccessOrganizationsRefused):
			checks = append(checks,
				CapabilityCheck{Kind: "access_organizations", ResourceID: accountID, State: "refused"},
				CapabilityCheck{Kind: "access_apps", ResourceID: accountID, State: "unchecked"},
			)
			if firstErr == nil {
				firstErr = accessErr
			}
		case errors.Is(accessErr, ErrAccessAppsRefused):
			checks = append(checks,
				CapabilityCheck{Kind: "access_organizations", ResourceID: accountID, State: "ok"},
				CapabilityCheck{Kind: "access_apps", ResourceID: accountID, State: "refused"},
			)
			if firstErr == nil {
				firstErr = accessErr
			}
		default:
			checks = append(checks,
				CapabilityCheck{Kind: "access_organizations", ResourceID: accountID, State: "unavailable"},
				CapabilityCheck{Kind: "access_apps", ResourceID: accountID, State: "unavailable"},
			)
			if firstErr == nil {
				firstErr = accessErr
			}
		}
	}
	return checks, firstErr
}

func (c *Client) checkTunnelRead(ctx context.Context, accountID, tunnel string) error {
	q := url.Values{"is_deleted": {"false"}}
	if tunnel != "" {
		q.Set("name", tunnel)
	} else {
		q.Set("per_page", "1")
	}
	var res rawCloudflareResult
	if err := c.call(ctx, http.MethodGet, accountPath(accountID)+"/cfd_tunnel", q, nil, &res); err != nil {
		return classifyAPIError(err)
	}
	if len(res.raw) == 0 || res.raw[0] != '[' {
		return ErrInvalidProviderData
	}
	var rows []json.RawMessage
	if err := strictjson.Unmarshal(res.raw, &rows); err != nil || rows == nil {
		return ErrInvalidProviderData
	}
	var tunnels []Tunnel
	if err := json.Unmarshal(res.raw, &tunnels); err != nil {
		return ErrInvalidProviderData
	}
	return nil
}

// checkDNSRead reads the records at the zone's own name. An empty list proves the read; a missing one does not.
func (c *Client) checkDNSRead(ctx context.Context, zoneID, name string) error {
	records, err := c.DNSRecords(ctx, zoneID, name)
	if err != nil {
		return classifyAPIError(err)
	}
	if records == nil {
		return ErrInvalidProviderData
	}
	return nil
}

func extractPartialIssued(raw json.RawMessage, requestedName, operatorToken string) (IssuedToken, error) {
	fields, err := decodeStrictObject(raw)
	if err != nil {
		return IssuedToken{}, err
	}
	var out IssuedToken
	if value, err := decodeRequiredString(fields, "value"); err == nil && value != "" && value != operatorToken {
		out.Value = value
	}
	if id, err := decodeRequiredString(fields, "id"); err == nil && validResourceID(id) && id != operatorToken && id != out.Value {
		out.Token.ID = id
		out.Token.Name = requestedName
	}
	return out, nil
}

func accountTokenPath(accountID, tokenID string) string {
	return accountPath(accountID) + "/tokens/" + url.PathEscape(tokenID)
}

func withDefaultTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func validTokenName(name string) bool {
	if name == "" || len(name) > maxAccountTokenNameLen || strings.TrimSpace(name) != name || !utf8.ValidString(name) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

func normalizeRequestedExpiry(t *time.Time) (*time.Time, error) {
	if t == nil {
		return nil, nil
	}
	if t.IsZero() {
		return nil, errors.New("zero expiry")
	}
	u := t.UTC().Truncate(time.Second)
	return &u, nil
}

func sameOptionalTime(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.UTC().Equal(b.UTC())
}

func buildCreatePolicies(policy CredentialPolicy) ([]createTokenPolicy, CredentialPolicy, error) {
	if len(policy.Policies) == 0 {
		return nil, CredentialPolicy{}, errors.New("empty policy")
	}
	for _, pol := range policy.Policies {
		if !validResourceKey(policy.AccountID, pol.Resource) || len(pol.GroupIDs) == 0 {
			return nil, CredentialPolicy{}, errors.New("invalid policy")
		}
		for _, id := range pol.GroupIDs {
			if !validResourceID(id) {
				return nil, CredentialPolicy{}, errors.New("invalid group ID")
			}
		}
	}
	want := policy.canonical()
	out := make([]createTokenPolicy, 0, len(want.Policies))
	for _, pol := range want.Policies {
		groups := make([]wirePermissionGroup, 0, len(pol.GroupIDs))
		for _, id := range pol.GroupIDs {
			groups = append(groups, wirePermissionGroup{ID: id})
		}
		out = append(out, createTokenPolicy{
			Effect:           "allow",
			PermissionGroups: groups,
			Resources:        map[string]string{pol.Resource: "*"},
		})
	}
	return out, want, nil
}

func parseAccountToken(accountID string, raw json.RawMessage, strictPolicy, requireValue bool) (AccountToken, string, error) {
	fields, err := decodeStrictObject(raw)
	if err != nil {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	id, err := decodeRequiredString(fields, "id")
	if err != nil || !validResourceID(id) {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	name, err := decodeRequiredString(fields, "name")
	if err != nil || strings.TrimSpace(name) == "" {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	status, err := decodeTokenStatus(fields)
	if err != nil {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	issuedStr, err := decodeRequiredString(fields, "issued_on")
	if err != nil {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	issuedAt, err := time.Parse(time.RFC3339, issuedStr)
	if err != nil || issuedAt.IsZero() {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	expiresAt, err := parseOptionalExpiry(fields)
	if err != nil {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	provisionerID, err := decodeOptionalString(fields, "provisioner_id")
	if err != nil {
		return AccountToken{}, "", ErrInvalidProviderData
	}

	var value string
	if requireValue {
		value, err = decodeRequiredString(fields, "value")
		if err != nil || value == "" {
			return AccountToken{}, "", ErrInvalidProviderData
		}
	}

	rawPols, ok := fields["policies"]
	if !ok || bytes.Equal(bytes.TrimSpace(rawPols), []byte("null")) {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	var wirePols []wirePolicy
	if err := json.Unmarshal(rawPols, &wirePols); err != nil {
		return AccountToken{}, "", ErrInvalidProviderData
	}
	var policy CredentialPolicy
	norm, normErr := normalizeTokenPolicies(accountID, wirePols, fields["condition"])
	if normErr != nil {
		if strictPolicy {
			return AccountToken{}, "", ErrInvalidProviderData
		}
	} else {
		policy = norm
	}

	return AccountToken{
		ID:            id,
		Name:          name,
		Status:        status,
		ProvisionerID: provisionerID,
		IssuedAt:      issuedAt.UTC(),
		ExpiresAt:     expiresAt,
		Policy:        policy,
	}, value, nil
}

func decodeStrictObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(trimmed) {
		return nil, ErrInvalidProviderData
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Unmarshal(trimmed, &fields); err != nil || fields == nil {
		return nil, ErrInvalidProviderData
	}
	return fields, nil
}

func decodeRequiredString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", ErrInvalidProviderData
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil || s == "" {
		return "", ErrInvalidProviderData
	}
	return s, nil
}

func decodeOptionalString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", ErrInvalidProviderData
	}
	return s, nil
}

func decodeTokenStatus(fields map[string]json.RawMessage) (string, error) {
	status, err := decodeRequiredString(fields, "status")
	if err != nil {
		return "", ErrInvalidProviderData
	}
	switch status {
	case "active", "disabled", "expired":
		return status, nil
	default:
		return "", ErrInvalidProviderData
	}
}

func parseOptionalExpiry(fields map[string]json.RawMessage) (*time.Time, error) {
	raw, ok := fields["expires_on"]
	if !ok {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil || s == "" {
		return nil, ErrInvalidProviderData
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.IsZero() {
		return nil, ErrInvalidProviderData
	}
	u := t.UTC()
	return &u, nil
}

func classifyCreateError(err error) error {
	var api *APIError
	if errors.As(err, &api) {
		switch {
		case api.Status == http.StatusUnauthorized:
			return fmt.Errorf("%w: %w: %w", ErrCreationRefused, ErrAuthRejected, api)
		case api.Status == http.StatusForbidden:
			return fmt.Errorf("%w: %w: %w", ErrCreationRefused, ErrPermissionRefused, api)
		case api.Status == http.StatusTooManyRequests:
			return fmt.Errorf("%w: %w: %w", ErrCreationRefused, ErrProviderUnavailable, api)
		case api.Status >= 500:
			return fmt.Errorf("%w: %w: %w", ErrCreationUncertain, ErrProviderUnavailable, api)
		case api.Status >= 300 && api.Status < 400:
			return fmt.Errorf("%w: %w: %w", ErrCreationRefused, ErrInvalidProviderData, api)
		case api.Status >= 200 && api.Status <= 299:
			return fmt.Errorf("%w: %w: %w", ErrCreationUncertain, ErrInvalidProviderData, api)
		default:
			return fmt.Errorf("%w: %w", ErrCreationRefused, api)
		}
	}
	if isInvalidResponseError(err) || errors.Is(err, ErrInvalidProviderData) {
		return fmt.Errorf("%w: %w", ErrCreationUncertain, ErrInvalidProviderData)
	}
	return ErrCreationUncertain
}

func isInvalidResponseError(err error) bool {
	if err == nil {
		return false
	}
	switch err.Error() {
	case "invalid cloudflare response", "invalid cloudflare result", "cloudflare response too large":
		return true
	default:
		return false
	}
}

func classifyAPIError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrAuthRejected) ||
		errors.Is(err, ErrPermissionRefused) ||
		errors.Is(err, ErrInvalidProviderData) ||
		errors.Is(err, ErrProviderUnavailable) {
		return err
	}
	var api *APIError
	if errors.As(err, &api) {
		switch {
		case api.Status == http.StatusUnauthorized:
			return fmt.Errorf("%w: %w", ErrAuthRejected, api)
		case api.Status == http.StatusForbidden:
			return fmt.Errorf("%w: %w", ErrPermissionRefused, api)
		case api.Status == http.StatusTooManyRequests || api.Status >= 500:
			return fmt.Errorf("%w: %w", ErrProviderUnavailable, api)
		case api.Status >= 300 && api.Status < 400:
			return fmt.Errorf("%w: %w", ErrInvalidProviderData, api)
		case api.Status >= 200 && api.Status <= 299:
			return fmt.Errorf("%w: %w", ErrInvalidProviderData, api)
		default:
			return api
		}
	}
	if errors.Is(err, errDiscoveryResponse) || isInvalidResponseError(err) {
		return ErrInvalidProviderData
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", ErrProviderUnavailable, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrProviderUnavailable, context.DeadlineExceeded)
	}
	return ErrProviderUnavailable
}

func capabilityStateForError(err error) string {
	switch {
	case errors.Is(err, ErrAuthRejected), errors.Is(err, ErrPermissionRefused):
		return "refused"
	case errors.Is(err, ErrInvalidProviderData):
		return "invalid"
	default:
		return "unavailable"
	}
}
