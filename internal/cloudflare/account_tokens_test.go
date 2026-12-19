package cloudflare_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

type accountTokenEnv struct {
	fake        *cftest.OAuthFake
	oauthClient *cloudflare.Client
	account0    string
	account1    string
	zoneA       string
	zoneB       string
	zoneOther   string
	clientID    string
}

func newAccountTokenEnv(t *testing.T, change func(*http.Request, map[string]any)) accountTokenEnv {
	t.Helper()
	f := cftest.NewOAuthFake()
	a0 := f.AddAccount("account-0", "Primary")
	zoneA := a0.AddZone("example.com")
	zoneB := a0.AddZone("shop.example.org")
	a1 := f.AddAccount("account-1", "Secondary")
	zoneOther := a1.AddZone("other.example.net")

	cfg := cftest.OAuthConfig{
		ClientID:    "provision-client",
		GrantID:     "grant-1",
		RedirectURI: "http://127.0.0.1:8976/callback",
		Scopes: []string{
			"account-settings.read",
			"zone.read",
			"account-api-tokens.write",
			"argotunnel.write",
			"dns.write",
			"access.write",
			"access-acct.write",
		},
		Accounts: []string{"account-0", "account-1"},
	}
	client := authenticatedOAuthFake(t, f, cfg, change)
	return accountTokenEnv{
		fake:        f,
		oauthClient: client,
		account0:    "account-0",
		account1:    "account-1",
		zoneA:       zoneA,
		zoneB:       zoneB,
		zoneOther:   zoneOther,
		clientID:    cfg.ClientID,
	}
}

func (e accountTokenEnv) resolvePolicy(t *testing.T, accountID string, req cloudflare.Requirements) cloudflare.CredentialPolicy {
	t.Helper()
	groups, err := e.oauthClient.PermissionGroups(context.Background(), accountID)
	if err != nil {
		t.Fatalf("PermissionGroups(%s): %v", accountID, err)
	}
	policy, err := cloudflare.ResolvePolicy(accountID, req, groups)
	if err != nil {
		t.Fatalf("ResolvePolicy(%s): %v", accountID, err)
	}
	return policy
}

func (e accountTokenEnv) childClient(value string) *cloudflare.Client {
	return &cloudflare.Client{
		BaseURL: e.oauthClient.BaseURL,
		Token:   value,
		HTTP:    e.oauthClient.HTTP,
	}
}

func TestIssueAccountTokenExactPolicyAndIdentity(t *testing.T) {
	t.Run("create_fetch_verify_and_check_capabilities", func(t *testing.T) {
		env := newAccountTokenEnv(t, nil)
		ctx := context.Background()
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{
			DNS:     true,
			Access:  true,
			ZoneIDs: []string{env.zoneA, env.zoneB},
		})
		spec := cloudflare.TokenSpec{
			Name:   "kedgr-shop-prod-0123456789ab",
			Policy: policy,
		}
		issued, err := env.oauthClient.CreateAccountToken(ctx, spec)
		if err != nil {
			t.Fatalf("CreateAccountToken: %v", err)
		}
		if issued.Token.ID == "" || issued.Token.Name != spec.Name || issued.Token.Status != "active" {
			t.Fatalf("unexpected token identity: %+v", issued.Token)
		}
		if issued.Token.ProvisionerID != env.clientID || issued.Token.IssuedAt.IsZero() || issued.Token.ExpiresAt != nil {
			t.Fatalf("unexpected token metadata: %+v", issued.Token)
		}
		if !issued.Token.Policy.Equal(policy) || issued.Token.Policy.Hash() != policy.Hash() {
			t.Fatalf("issued policy %+v != requested %+v", issued.Token.Policy, policy)
		}
		if issued.Value == "" || issued.Value == env.oauthClient.Token {
			t.Fatal("expected distinct non-empty child token value")
		}

		// Single-use secret must never leak into JSON or formatted output.
		encoded, err := json.Marshal(issued)
		if err != nil {
			t.Fatalf("json.Marshal(issued): %v", err)
		}
		if strings.Contains(string(encoded), issued.Value) {
			t.Fatalf("IssuedToken JSON leaked value: %s", encoded)
		}
		for _, formatted := range []string{
			fmt.Sprintf("%v", issued),
			fmt.Sprintf("%+v", issued),
			fmt.Sprintf("%#v", issued),
			fmt.Sprintf("%s", issued),
			fmt.Sprintf("%v", &issued),
		} {
			if strings.Contains(formatted, issued.Value) {
				t.Fatalf("IssuedToken formatted output leaked value: %q", formatted)
			}
		}

		// Both POST create and independent GET by exact ID must have been called.
		var creates, gets int
		for _, call := range env.fake.Calls() {
			if call.Operation == "tokens_create" && call.AccountID == env.account0 {
				creates++
			}
			if call.Operation == "tokens_get" && call.AccountID == env.account0 && call.TokenID == issued.Token.ID {
				gets++
			}
		}
		if creates != 1 || gets != 1 {
			t.Fatalf("got creates=%d gets=%d, want 1 and 1", creates, gets)
		}

		// Independent listing and direct GET must match.
		listed, err := env.oauthClient.AccountTokens(ctx, env.account0)
		if err != nil || len(listed) != 1 || listed[0].ID != issued.Token.ID || !listed[0].Policy.Equal(policy) {
			t.Fatalf("AccountTokens: len=%d err=%v", len(listed), err)
		}
		fetched, err := env.oauthClient.AccountToken(ctx, env.account0, issued.Token.ID)
		if err != nil || fetched.ID != issued.Token.ID || !fetched.Policy.Equal(policy) {
			t.Fatalf("AccountToken: %+v err=%v", fetched, err)
		}

		// Distinct child client verifies itself and reads tunnels + exact zones.
		child := env.childClient(issued.Value)
		if err := child.VerifyAccountToken(ctx, env.account0, issued.Token.ID, nil); err != nil {
			t.Fatalf("VerifyAccountToken: %v", err)
		}
		checks, err := child.CheckCredential(ctx, policy, "shop-prod")
		if err != nil {
			t.Fatalf("CheckCredential: %v (checks=%+v)", err, checks)
		}
		wantChecks := []cloudflare.CapabilityCheck{
			{Kind: "tunnel", ResourceID: env.account0, State: "ok"},
			{Kind: "zone", ResourceID: min(env.zoneA, env.zoneB), State: "ok"},
			{Kind: "zone", ResourceID: max(env.zoneA, env.zoneB), State: "ok"},
		}
		if !slices.Equal(checks, wantChecks) {
			t.Fatalf("checks = %+v, want %+v", checks, wantChecks)
		}
	})

	t.Run("independent_get_mismatch_is_rejected", func(t *testing.T) {
		env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/client/v4/accounts/account-0/tokens/") {
				res, ok := body["result"].(map[string]any)
				if !ok {
					return
				}
				pols, _ := res["policies"].([]any)
				if len(pols) > 0 {
					// Add an unrequested permission group on the independent GET only.
					p0 := pols[0].(map[string]any)
					pgs := p0["permission_groups"].([]any)
					p0["permission_groups"] = append(pgs, map[string]any{"id": cftest.AccessAccountWriteGroupID})
				}
			}
		})
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{
			DNS:     true,
			ZoneIDs: []string{env.zoneA},
		})
		issued, err := env.oauthClient.CreateAccountToken(context.Background(), cloudflare.TokenSpec{
			Name:   "kedgr-get-mismatch",
			Policy: policy,
		})
		if !errors.Is(err, cloudflare.ErrInvalidProviderData) || !errors.Is(err, cloudflare.ErrCreationUncertain) {
			t.Fatalf("got err=%v, want ErrCreationUncertain + ErrInvalidProviderData", err)
		}
		if issued.Token.ID == "" || issued.Value == "" {
			t.Fatalf("committed creation should preserve partial identity/value for recovery: id=%q hasValue=%t", issued.Token.ID, issued.Value != "")
		}
		if strings.Contains(err.Error(), issued.Value) {
			t.Fatalf("error leaked child token value: %q", err.Error())
		}
	})
}

func TestIssueRejectsBroaderOrNarrowerPolicy(t *testing.T) {
	mutateCases := []struct {
		name   string
		mutate func(env accountTokenEnv, pols []any) []any
	}{
		{
			name: "missing_group",
			mutate: func(env accountTokenEnv, pols []any) []any {
				for _, raw := range pols {
					p := raw.(map[string]any)
					res := p["resources"].(map[string]any)
					if _, ok := res["com.cloudflare.api.account.zone."+env.zoneA]; ok {
						p["permission_groups"] = []any{map[string]any{"id": cftest.DNSWriteGroupID}}
					}
				}
				return pols
			},
		},
		{
			name: "extra_group",
			mutate: func(env accountTokenEnv, pols []any) []any {
				for _, raw := range pols {
					p := raw.(map[string]any)
					res := p["resources"].(map[string]any)
					if _, ok := res["com.cloudflare.api.account."+env.account0]; ok {
						pgs := p["permission_groups"].([]any)
						p["permission_groups"] = append(pgs, map[string]any{"id": cftest.AccessAccountWriteGroupID})
					}
				}
				return pols
			},
		},
		{
			name: "reassigned_group",
			mutate: func(env accountTokenEnv, pols []any) []any {
				for _, raw := range pols {
					p := raw.(map[string]any)
					res := p["resources"].(map[string]any)
					if _, ok := res["com.cloudflare.api.account."+env.account0]; ok {
						p["permission_groups"] = []any{map[string]any{"id": cftest.DNSWriteGroupID}}
					}
					if _, ok := res["com.cloudflare.api.account.zone."+env.zoneA]; ok {
						p["permission_groups"] = []any{map[string]any{"id": cftest.TunnelWriteGroupID}, map[string]any{"id": cftest.ZoneReadGroupID}}
					}
				}
				return pols
			},
		},
		{
			name: "wrong_account",
			mutate: func(env accountTokenEnv, pols []any) []any {
				for _, raw := range pols {
					p := raw.(map[string]any)
					res := p["resources"].(map[string]any)
					if _, ok := res["com.cloudflare.api.account."+env.account0]; ok {
						p["resources"] = map[string]any{"com.cloudflare.api.account." + env.account1: "*"}
					}
				}
				return pols
			},
		},
		{
			name: "wrong_zone",
			mutate: func(env accountTokenEnv, pols []any) []any {
				for _, raw := range pols {
					p := raw.(map[string]any)
					res := p["resources"].(map[string]any)
					if _, ok := res["com.cloudflare.api.account.zone."+env.zoneA]; ok {
						p["resources"] = map[string]any{"com.cloudflare.api.account.zone." + env.zoneB: "*"}
					}
				}
				return pols
			},
		},
		{
			name: "all_zones_wildcard",
			mutate: func(env accountTokenEnv, pols []any) []any {
				for _, raw := range pols {
					p := raw.(map[string]any)
					res := p["resources"].(map[string]any)
					if _, ok := res["com.cloudflare.api.account.zone."+env.zoneA]; ok {
						p["resources"] = map[string]any{"com.cloudflare.api.account.zone.*": "*"}
					}
				}
				return pols
			},
		},
	}

	for _, phase := range []string{"post", "get"} {
		for _, tc := range mutateCases {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				var env accountTokenEnv
				env = newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
					isPost := r.Method == http.MethodPost && r.URL.Path == "/client/v4/accounts/account-0/tokens"
					isGet := r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/client/v4/accounts/account-0/tokens/")
					if (phase == "post" && !isPost) || (phase == "get" && !isGet) {
						return
					}
					res, ok := body["result"].(map[string]any)
					if !ok {
						return
					}
					if pols, ok := res["policies"].([]any); ok {
						res["policies"] = tc.mutate(env, pols)
					}
				})
				policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{
					DNS:     true,
					ZoneIDs: []string{env.zoneA},
				})
				issued, err := env.oauthClient.CreateAccountToken(context.Background(), cloudflare.TokenSpec{
					Name:   "kedgr-policy-check",
					Policy: policy,
				})
				if !errors.Is(err, cloudflare.ErrInvalidProviderData) || !errors.Is(err, cloudflare.ErrCreationUncertain) {
					t.Fatalf("%s/%s: got err=%v, want ErrCreationUncertain + ErrInvalidProviderData", phase, tc.name, err)
				}
				if issued.Token.ID == "" || issued.Value == "" {
					t.Fatalf("%s/%s: committed creation should preserve received identity/value for recovery", phase, tc.name)
				}
				if strings.Contains(err.Error(), env.oauthClient.Token) || strings.Contains(err.Error(), issued.Value) {
					t.Fatalf("error leaked token: %q", err.Error())
				}
			})
		}
	}
}

func TestManagedTokenExpiryIsExplicit(t *testing.T) {
	ctx := context.Background()
	finite := time.Date(2027, 6, 15, 10, 30, 0, 0, time.UTC)

	t.Run("omitted_and_null_and_finite_accepted", func(t *testing.T) {
		// Omitted expires_on when nil requested.
		env := newAccountTokenEnv(t, nil)
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
		issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
			Name:   "kedgr-no-expiry",
			Policy: policy,
		})
		if err != nil || issued.Token.ExpiresAt != nil {
			t.Fatalf("omitted expiry: token=%+v err=%v", issued.Token, err)
		}
		if err := env.childClient(issued.Value).VerifyAccountToken(ctx, env.account0, issued.Token.ID, nil); err != nil {
			t.Fatalf("verify omitted expiry: %v", err)
		}

		// Explicit null expires_on when nil requested.
		envNull := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
			if strings.Contains(r.URL.Path, "/tokens") {
				if res, ok := body["result"].(map[string]any); ok {
					res["expires_on"] = nil
				}
			}
		})
		policyNull := envNull.resolvePolicy(t, envNull.account0, cloudflare.Requirements{})
		issuedNull, err := envNull.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
			Name:   "kedgr-null-expiry",
			Policy: policyNull,
		})
		if err != nil || issuedNull.Token.ExpiresAt != nil {
			t.Fatalf("null expiry: token=%+v err=%v", issuedNull.Token, err)
		}
		if err := envNull.childClient(issuedNull.Value).VerifyAccountToken(ctx, envNull.account0, issuedNull.Token.ID, nil); err != nil {
			t.Fatalf("verify null expiry: %v", err)
		}

		// Finite expiry matches on create, get, list, and verify.
		issuedFinite, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
			Name:      "kedgr-finite-expiry",
			Policy:    policy,
			ExpiresAt: &finite,
		})
		if err != nil || issuedFinite.Token.ExpiresAt == nil || !issuedFinite.Token.ExpiresAt.Equal(finite) {
			t.Fatalf("finite expiry: token=%+v err=%v", issuedFinite.Token, err)
		}
		if err := env.childClient(issuedFinite.Value).VerifyAccountToken(ctx, env.account0, issuedFinite.Token.ID, &finite); err != nil {
			t.Fatalf("verify finite expiry: %v", err)
		}
	})

	t.Run("malformed_or_unexpected_expiry_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			expected *time.Time
			wireVal  any
		}{
			{name: "invalid_string_when_unlimited", expected: nil, wireVal: "not-a-timestamp"},
			{name: "empty_string_when_unlimited", expected: nil, wireVal: ""},
			{name: "numeric_when_unlimited", expected: nil, wireVal: 123456},
			{name: "unexpected_finite_when_unlimited", expected: nil, wireVal: finite.Format(time.RFC3339)},
			{name: "invalid_string_when_finite", expected: &finite, wireVal: "bad-date"},
			{name: "null_when_finite", expected: &finite, wireVal: nil},
			{name: "wrong_timestamp_when_finite", expected: &finite, wireVal: finite.Add(time.Hour).Format(time.RFC3339)},
		} {
			t.Run("create/"+tc.name, func(t *testing.T) {
				env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
					if r.Method == http.MethodPost && r.URL.Path == "/client/v4/accounts/account-0/tokens" {
						if res, ok := body["result"].(map[string]any); ok {
							res["expires_on"] = tc.wireVal
						}
					}
				})
				policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
				if _, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
					Name:      "kedgr-bad-exp",
					Policy:    policy,
					ExpiresAt: tc.expected,
				}); !errors.Is(err, cloudflare.ErrInvalidProviderData) {
					t.Fatalf("create %s: got err=%v, want ErrInvalidProviderData", tc.name, err)
				}
			})

			t.Run("verify/"+tc.name, func(t *testing.T) {
				env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
					if r.URL.Path == "/client/v4/accounts/account-0/tokens/verify" {
						if res, ok := body["result"].(map[string]any); ok {
							res["expires_on"] = tc.wireVal
						}
					}
				})
				policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
				issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
					Name:      "kedgr-verify-exp",
					Policy:    policy,
					ExpiresAt: tc.expected,
				})
				if err != nil {
					t.Fatalf("CreateAccountToken: %v", err)
				}
				if err := env.childClient(issued.Value).VerifyAccountToken(ctx, env.account0, issued.Token.ID, tc.expected); !errors.Is(err, cloudflare.ErrInvalidProviderData) {
					t.Fatalf("verify %s: got err=%v, want ErrInvalidProviderData", tc.name, err)
				}
			})
		}
	})
	t.Run("rejects_disabled_and_expired_status_on_verify", func(t *testing.T) {
		for _, status := range []string{"disabled", "expired", "unknown"} {
			env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
				if r.URL.Path == "/client/v4/accounts/account-0/tokens/verify" {
					if res, ok := body["result"].(map[string]any); ok {
						res["status"] = status
					}
				}
			})
			policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
			issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-status-" + status, Policy: policy})
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			err = env.childClient(issued.Value).VerifyAccountToken(ctx, env.account0, issued.Token.ID, nil)
			if status == "unknown" {
				if !errors.Is(err, cloudflare.ErrInvalidProviderData) {
					t.Fatalf("status %s: got err=%v, want ErrInvalidProviderData", status, err)
				}
			} else if !errors.Is(err, cloudflare.ErrTokenInactive) || !errors.Is(err, cloudflare.ErrAuthRejected) {
				t.Fatalf("status %s: got err=%v, want ErrAuthRejected + ErrTokenInactive", status, err)
			}
		}
	})
}

func TestVerifyChildUsesChildAuthorization(t *testing.T) {
	env := newAccountTokenEnv(t, nil)
	ctx := context.Background()

	// Issue a child token restricted strictly to account-0 and zoneA (NOT zoneB, NOT account-1).
	policyZoneA := env.resolvePolicy(t, env.account0, cloudflare.Requirements{
		DNS:     true,
		ZoneIDs: []string{env.zoneA},
	})
	issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
		Name:   "kedgr-child-auth",
		Policy: policyZoneA,
	})
	if err != nil {
		t.Fatalf("CreateAccountToken: %v", err)
	}

	// Fake must refuse operator OAuth credentials on account-scoped token verification.
	if err := env.oauthClient.VerifyAccountToken(ctx, env.account0, issued.Token.ID, nil); !errors.Is(err, cloudflare.ErrPermissionRefused) {
		t.Fatalf("OAuth client VerifyAccountToken: got err=%v, want ErrPermissionRefused", err)
	}

	// Child credential succeeds on its own account and token ID.
	child := env.childClient(issued.Value)
	if err := child.VerifyAccountToken(ctx, env.account0, issued.Token.ID, nil); err != nil {
		t.Fatalf("child VerifyAccountToken: %v", err)
	}
	if err := child.VerifyAccountToken(ctx, env.account0, "00000000000000000000000000000099", nil); !errors.Is(err, cloudflare.ErrInvalidProviderData) {
		t.Fatalf("child VerifyAccountToken wrong ID: got err=%v, want ErrInvalidProviderData", err)
	}
	if err := child.VerifyAccountToken(ctx, env.account1, issued.Token.ID, nil); !errors.Is(err, cloudflare.ErrPermissionRefused) {
		t.Fatalf("child VerifyAccountToken wrong account: got err=%v, want ErrPermissionRefused", err)
	}

	// Child capability check succeeds for granted zoneA.
	checks, err := child.CheckCredential(ctx, policyZoneA, "shop-prod")
	if err != nil {
		t.Fatalf("child CheckCredential(zoneA): %v (checks=%+v)", err, checks)
	}

	// Child capability check refuses sibling zoneB (which OAuth CAN see, proving child auth is enforced).
	policyBothZones := env.resolvePolicy(t, env.account0, cloudflare.Requirements{
		DNS:     true,
		ZoneIDs: []string{env.zoneA, env.zoneB},
	})
	checks, err = child.CheckCredential(ctx, policyBothZones, "shop-prod")
	if !errors.Is(err, cloudflare.ErrPermissionRefused) {
		t.Fatalf("child CheckCredential(zoneA+zoneB): got err=%v checks=%+v, want ErrPermissionRefused", err, checks)
	}
	var sawZoneAOK, sawZoneBRefused bool
	for _, ch := range checks {
		if ch.Kind == "zone" && ch.ResourceID == env.zoneA && ch.State == "ok" {
			sawZoneAOK = true
		}
		if ch.Kind == "zone" && ch.ResourceID == env.zoneB && ch.State == "refused" {
			sawZoneBRefused = true
		}
	}
	if !sawZoneAOK || !sawZoneBRefused {
		t.Fatalf("expected zoneA=ok and zoneB=refused, got %+v", checks)
	}

	// Child capability check refuses another account's tunnels.
	policyAccount1 := env.resolvePolicy(t, env.account1, cloudflare.Requirements{})
	checks, err = child.CheckCredential(ctx, policyAccount1, "shop-prod")
	if !errors.Is(err, cloudflare.ErrPermissionRefused) {
		t.Fatalf("child CheckCredential(account-1): got err=%v checks=%+v, want ErrPermissionRefused", err, checks)
	}
	if len(checks) != 1 || checks[0].Kind != "tunnel" || checks[0].State != "refused" {
		t.Fatalf("unexpected account-1 checks: %+v", checks)
	}

	// DNS-off policy checks tunnels only and makes no /zones request.
	beforeCalls := len(env.fake.Calls())
	policyTunnelOnly := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
	checks, err = child.CheckCredential(ctx, policyTunnelOnly, "")
	if err != nil || len(checks) != 1 || checks[0] != (cloudflare.CapabilityCheck{Kind: "tunnel", ResourceID: env.account0, State: "ok"}) {
		t.Fatalf("DNS-off CheckCredential: checks=%+v err=%v", checks, err)
	}
	for _, call := range env.fake.Calls()[beforeCalls:] {
		if call.Operation == "zones_list" {
			t.Fatalf("DNS-off CheckCredential should not list zones: %+v", call)
		}
	}
}

func TestAccountTokenCreationUncertainOnce(t *testing.T) {
	ctx := context.Background()

	for _, mode := range []string{"cut", "malformed"} {
		t.Run("after_commit_"+mode, func(t *testing.T) {
			env := newAccountTokenEnv(t, nil)
			policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{
				DNS:     true,
				ZoneIDs: []string{env.zoneA},
			})
			env.fake.SetFault(cftest.OAuthFault{
				Operation: "tokens_create",
				AccountID: env.account0,
				Phase:     "after",
				Mode:      mode,
			})
			issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
				Name:   "kedgr-uncertain-" + mode,
				Policy: policy,
			})
			if !errors.Is(err, cloudflare.ErrCreationUncertain) {
				t.Fatalf("%s: got err=%v, want ErrCreationUncertain", mode, err)
			}
			if errors.Is(err, cloudflare.ErrCreationRefused) {
				t.Fatalf("%s: uncertain create must not be classified as definite refusal", mode)
			}
			if issued.Value != "" {
				t.Fatalf("%s: uncertain create returned a token value", mode)
			}

			var posts int
			for _, call := range env.fake.Calls() {
				if call.Operation == "tokens_create" {
					posts++
				}
			}
			if posts != 1 {
				t.Fatalf("%s: got %d POST calls, want exactly 1 (no retries)", mode, posts)
			}
			tokens, err := env.oauthClient.AccountTokens(ctx, env.account0)
			if err != nil || len(tokens) != 1 || tokens[0].Name != "kedgr-uncertain-"+mode {
				t.Fatalf("%s: expected 1 committed token in inventory, got %+v err=%v", mode, tokens, err)
			}
		})
	}

	t.Run("timeout_is_uncertain_and_sends_one_post", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var posts atomic.Int32
			client := &cloudflare.Client{
				BaseURL: "https://api.cloudflare.test/client/v4",
				Token:   "operator-sentinel-token",
				HTTP: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						posts.Add(1)
						<-r.Context().Done()
						return nil, r.Context().Err()
					}),
				},
			}
			timeoutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			policy := cloudflare.CredentialPolicy{
				AccountID: "account-0",
				Policies: []cloudflare.Policy{
					{Resource: "com.cloudflare.api.account.account-0", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				},
			}
			_, err := client.CreateAccountToken(timeoutCtx, cloudflare.TokenSpec{
				Name:   "kedgr-timeout",
				Policy: policy,
			})
			if !errors.Is(err, cloudflare.ErrCreationUncertain) {
				t.Fatalf("timeout: got err=%v, want ErrCreationUncertain", err)
			}
			if posts.Load() != 1 {
				t.Fatalf("timeout: got %d POSTs, want 1", posts.Load())
			}
			if strings.Contains(err.Error(), "operator-sentinel-token") {
				t.Fatalf("timeout error leaked token: %q", err.Error())
			}
		})
	})

	t.Run("definite_refusal_categories", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			status   int
			wantAlso error
		}{
			{name: "bad_request_400", status: 400},
			{name: "unauthorized_401", status: 401, wantAlso: cloudflare.ErrAuthRejected},
			{name: "forbidden_403", status: 403, wantAlso: cloudflare.ErrPermissionRefused},
			{name: "rate_limited_429", status: 429, wantAlso: cloudflare.ErrProviderUnavailable},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newAccountTokenEnv(t, nil)
				policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
				env.fake.SetFault(cftest.OAuthFault{
					Operation: "tokens_create",
					AccountID: env.account0,
					Phase:     "before",
					Mode:      "status",
					Status:    tc.status,
				})
				_, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
					Name:   "kedgr-refused",
					Policy: policy,
				})
				if !errors.Is(err, cloudflare.ErrCreationRefused) || errors.Is(err, cloudflare.ErrCreationUncertain) {
					t.Fatalf("status %d: got err=%v, want ErrCreationRefused (not uncertain)", tc.status, err)
				}
				if tc.wantAlso != nil && !errors.Is(err, tc.wantAlso) {
					t.Fatalf("status %d: got err=%v, want also %v", tc.status, err, tc.wantAlso)
				}
				tokens, listErr := env.oauthClient.AccountTokens(ctx, env.account0)
				if listErr != nil || len(tokens) != 0 {
					t.Fatalf("status %d: expected 0 tokens, got %+v err=%v", tc.status, tokens, listErr)
				}
			})
		}
		t.Run("redirect_302", func(t *testing.T) {
			var posts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				w.Header().Set("Location", "https://evil.example/redirect")
				w.WriteHeader(http.StatusFound)
			}))
			t.Cleanup(srv.Close)
			client := &cloudflare.Client{
				BaseURL: srv.URL + "/client/v4",
				Token:   "operator-sentinel-token",
			}
			policy := cloudflare.CredentialPolicy{
				AccountID: "account-0",
				Policies: []cloudflare.Policy{
					{Resource: "com.cloudflare.api.account.account-0", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				},
			}
			_, err := client.CreateAccountToken(ctx, cloudflare.TokenSpec{
				Name:   "kedgr-redirect",
				Policy: policy,
			})
			if !errors.Is(err, cloudflare.ErrCreationRefused) || errors.Is(err, cloudflare.ErrCreationUncertain) {
				t.Fatalf("status 302: got err=%v, want ErrCreationRefused (not uncertain)", err)
			}
			if !errors.Is(err, cloudflare.ErrInvalidProviderData) {
				t.Fatalf("status 302: got err=%v, want also ErrInvalidProviderData", err)
			}
			if posts.Load() != 1 {
				t.Fatalf("status 302: got %d POSTs, want 1", posts.Load())
			}
		})
	})
	t.Run("null_create_result_is_uncertain_and_sends_one_post", func(t *testing.T) {
		env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
			if r.Method == http.MethodPost && r.URL.Path == "/client/v4/accounts/account-0/tokens" {
				body["result"] = nil
			}
		})
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
		if _, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-null-res", Policy: policy}); !errors.Is(err, cloudflare.ErrCreationUncertain) {
			t.Fatalf("null create result: got err=%v, want ErrCreationUncertain", err)
		}
	})

	t.Run("paginated_list_and_external_all_zone_token", func(t *testing.T) {
		env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
			if r.Method == http.MethodGet && r.URL.Path == "/client/v4/accounts/account-0/tokens" {
				rows, ok := body["result"].([]any)
				if !ok || len(rows) == 0 {
					return
				}
				// Simulate an unrelated operator token with an all-zone policy in the same account.
				ext := map[string]any{
					"id":        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
					"name":      "external-operator-token",
					"status":    "active",
					"issued_on": "2026-12-01T00:00:00Z",
					"policies": []any{
						map[string]any{
							"effect":            "allow",
							"resources":         map[string]any{"com.cloudflare.api.account.zone.*": "*"},
							"permission_groups": []any{map[string]any{"id": cftest.DNSWriteGroupID}},
						},
					},
				}
				body["result"] = append(rows, ext)
				info := body["result_info"].(map[string]any)
				info["count"] = len(rows) + 1
				info["total_count"] = len(rows) + 1
			}
		})
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
		issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-with-ext", Policy: policy})
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		listed, err := env.oauthClient.AccountTokens(ctx, env.account0)
		if err != nil || len(listed) != 2 {
			t.Fatalf("AccountTokens with external token: len=%d err=%v", len(listed), err)
		}
		if listed[0].ID != issued.Token.ID || !listed[0].Policy.Equal(policy) || listed[1].Policy.Equal(policy) || len(listed[1].Policy.Policies) != 0 {
			t.Fatalf("unexpected listed policies: %+v", listed)
		}
	})
}

func TestDeleteAccountTokenChecksResultID(t *testing.T) {
	ctx := context.Background()

	t.Run("valid_delete_checks_target_and_preserves_other_token", func(t *testing.T) {
		env := newAccountTokenEnv(t, nil)
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
		tok1, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-del-1", Policy: policy})
		if err != nil {
			t.Fatalf("create tok1: %v", err)
		}
		tok2, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-del-2", Policy: policy})
		if err != nil {
			t.Fatalf("create tok2: %v", err)
		}
		if err := env.oauthClient.DeleteAccountToken(ctx, env.account0, tok1.Token.ID); err != nil {
			t.Fatalf("DeleteAccountToken: %v", err)
		}
		var sawDelete bool
		for _, call := range env.fake.Calls() {
			if call.Operation == "tokens_delete" {
				sawDelete = true
				if call.AccountID != env.account0 || call.TokenID != tok1.Token.ID || call.Status != 200 {
					t.Fatalf("unexpected delete call target: %+v", call)
				}
			}
		}
		if !sawDelete {
			t.Fatal("expected tokens_delete call")
		}
		remaining, err := env.oauthClient.AccountTokens(ctx, env.account0)
		if err != nil || len(remaining) != 1 || remaining[0].ID != tok2.Token.ID {
			t.Fatalf("remaining tokens = %+v err=%v, want only %s", remaining, err, tok2.Token.ID)
		}
	})

	for _, tc := range []struct {
		name   string
		result any
	}{
		{name: "mismatched_id", result: map[string]any{"id": "00000000000000000000000000000099"}},
		{name: "missing_id", result: map[string]any{}},
		{name: "null_result", result: nil},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
				if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/tokens/") {
					body["result"] = tc.result
				}
			})
			policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
			tok, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-del-bad", Policy: policy})
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			if err := env.oauthClient.DeleteAccountToken(ctx, env.account0, tok.Token.ID); !errors.Is(err, cloudflare.ErrInvalidProviderData) {
				t.Fatalf("%s: got err=%v, want ErrInvalidProviderData", tc.name, err)
			}
		})
	}

	t.Run("invalid_ids_make_no_request", func(t *testing.T) {
		env := newAccountTokenEnv(t, nil)
		before := len(env.fake.Calls())
		if err := env.oauthClient.DeleteAccountToken(ctx, "bad/acct", "00000000000000000000000000000001"); err == nil {
			t.Fatal("expected error for invalid account ID")
		}
		if err := env.oauthClient.DeleteAccountToken(ctx, env.account0, "bad/token"); err == nil {
			t.Fatal("expected error for invalid token ID")
		}
		if len(env.fake.Calls()) != before {
			t.Fatalf("invalid delete IDs made %d requests", len(env.fake.Calls())-before)
		}
	})
}

func TestProviderTransportRejectsRedirectsAndLeaks(t *testing.T) {
	const (
		bearerSentinel = "cf-secret-bearer-sentinel-998877"
		bodySentinel   = "provider-raw-body-sentinel-445566"
	)
	var secondHits atomic.Int32
	var leakedAuth atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			leakedAuth.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
	}))
	t.Cleanup(second.Close)

	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", second.URL+"/redirected")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":9999,"message":"` + bodySentinel + `"}]}`))
			}))
			t.Cleanup(first.Close)

			policy := cloudflare.CredentialPolicy{
				AccountID: "account-0",
				Policies: []cloudflare.Policy{
					{Resource: "com.cloudflare.api.account.account-0", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				},
			}

			// Test BOTH default client (HTTP == nil) and caller-supplied client whose CheckRedirect is nil.
			clients := []*cloudflare.Client{
				{BaseURL: first.URL, Token: bearerSentinel},
				{BaseURL: first.URL, Token: bearerSentinel, HTTP: first.Client()},
			}
			ctx := context.Background()
			for i, c := range clients {
				errs := []error{}
				_, err := c.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-redir", Policy: policy})
				errs = append(errs, err)
				_, err = c.AccountTokens(ctx, "account-0")
				errs = append(errs, err)
				_, err = c.AccountToken(ctx, "account-0", "00000000000000000000000000000001")
				errs = append(errs, err)
				err = c.DeleteAccountToken(ctx, "account-0", "00000000000000000000000000000001")
				errs = append(errs, err)
				err = c.VerifyAccountToken(ctx, "account-0", "00000000000000000000000000000001", nil)
				errs = append(errs, err)
				_, err = c.CheckCredential(ctx, policy, "shop-prod")
				errs = append(errs, err)

				for j, e := range errs {
					if e == nil {
						t.Fatalf("client[%d] call[%d] succeeded on HTTP %d redirect", i, j, status)
					}
					if strings.Contains(e.Error(), bearerSentinel) || strings.Contains(e.Error(), bodySentinel) {
						t.Fatalf("client[%d] call[%d] leaked sentinel in error: %q", i, j, e.Error())
					}
				}
			}
		})
	}

	if secondHits.Load() != 0 || leakedAuth.Load() != 0 {
		t.Fatalf("redirect reached second server: hits=%d auth_headers=%d", secondHits.Load(), leakedAuth.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func nopCloserString(s string) io.ReadCloser {
	return io.NopCloser(strings.NewReader(s))
}

func TestCreateAccountTokenUncertainPreservesPartialIdentity(t *testing.T) {
	ctx := context.Background()

	t.Run("incomplete_empty_object_on_200_is_uncertain_with_one_post", func(t *testing.T) {
		env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
			if r.Method == http.MethodPost && r.URL.Path == "/client/v4/accounts/account-0/tokens" {
				body["result"] = map[string]any{}
			}
		})
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
		issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
			Name:   "kedgr-empty-obj",
			Policy: policy,
		})
		if !errors.Is(err, cloudflare.ErrCreationUncertain) || !errors.Is(err, cloudflare.ErrInvalidProviderData) {
			t.Fatalf("empty result object: got err=%v, want ErrCreationUncertain + ErrInvalidProviderData", err)
		}
		if issued.Token.ID != "" || issued.Value != "" {
			t.Fatalf("empty result object returned unexpected identity: %+v", issued)
		}
		var posts int
		for _, call := range env.fake.Calls() {
			if call.Operation == "tokens_create" {
				posts++
			}
		}
		if posts != 1 {
			t.Fatalf("got %d POSTs, want 1", posts)
		}
	})

	t.Run("failed_independent_get_is_uncertain_and_keeps_received_identity_and_value", func(t *testing.T) {
		env := newAccountTokenEnv(t, nil)
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
		env.fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_get",
			AccountID: env.account0,
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusServiceUnavailable,
		})
		issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
			Name:   "kedgr-get-unavailable",
			Policy: policy,
		})
		if !errors.Is(err, cloudflare.ErrCreationUncertain) || !errors.Is(err, cloudflare.ErrProviderUnavailable) {
			t.Fatalf("failed independent GET: got err=%v, want ErrCreationUncertain + ErrProviderUnavailable", err)
		}
		if issued.Token.ID == "" || issued.Token.Name != "kedgr-get-unavailable" || issued.Value == "" {
			t.Fatalf("failed independent GET dropped received identity/value: id=%q name=%q hasValue=%t", issued.Token.ID, issued.Token.Name, issued.Value != "")
		}
		if strings.Contains(err.Error(), issued.Value) {
			t.Fatalf("error leaked child token value: %q", err.Error())
		}
		var posts int
		for _, call := range env.fake.Calls() {
			if call.Operation == "tokens_create" {
				posts++
			}
		}
		if posts != 1 {
			t.Fatalf("got %d POSTs, want 1", posts)
		}
	})

	t.Run("independent_get_timeout_is_uncertain_and_keeps_received_identity_and_value", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const childVal = "child-secret-timeout-value"
			const tokenID = "10000000000000000000000000000099"
			var posts atomic.Int32
			client := &cloudflare.Client{
				BaseURL: "https://api.cloudflare.test/client/v4",
				Token:   "operator-sentinel-token",
				HTTP: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if r.Method == http.MethodPost {
							posts.Add(1)
							body := fmt.Sprintf(`{"success":true,"result":{"id":%q,"name":"kedgr-get-timeout","status":"active","issued_on":"2026-12-18T00:00:00Z","value":%q,"policies":[{"effect":"allow","resources":{"com.cloudflare.api.account.account-0":"*"},"permission_groups":[{"id":%q}]}]}}`, tokenID, childVal, cftest.TunnelWriteGroupID)
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     http.Header{"Content-Type": {"application/json"}},
								Body:       nopCloserString(body),
							}, nil
						}
						<-r.Context().Done()
						return nil, r.Context().Err()
					}),
				},
			}
			timeoutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			policy := cloudflare.CredentialPolicy{
				AccountID: "account-0",
				Policies: []cloudflare.Policy{
					{Resource: "com.cloudflare.api.account.account-0", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				},
			}
			issued, err := client.CreateAccountToken(timeoutCtx, cloudflare.TokenSpec{
				Name:   "kedgr-get-timeout",
				Policy: policy,
			})
			if !errors.Is(err, cloudflare.ErrCreationUncertain) || !errors.Is(err, cloudflare.ErrProviderUnavailable) {
				t.Fatalf("GET timeout: got err=%v, want ErrCreationUncertain + ErrProviderUnavailable", err)
			}
			if issued.Token.ID != tokenID || issued.Value != childVal {
				t.Fatalf("GET timeout dropped partial token: id=%q hasValue=%t", issued.Token.ID, issued.Value == childVal)
			}
			if strings.Contains(err.Error(), childVal) || strings.Contains(err.Error(), "operator-sentinel-token") {
				t.Fatalf("GET timeout leaked secret: %q", err.Error())
			}
			if posts.Load() != 1 {
				t.Fatalf("got %d POSTs, want 1", posts.Load())
			}
		})
	})
}

func TestCreateAccountTokenOmittedSuccessIsUncertain(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "omitted_success", body: `{"result":{"id":"00000000000000000000000000000001"}}`},
		{name: "null_success", body: `{"success":null,"result":{"id":"00000000000000000000000000000001"}}`},
		{name: "ambiguous_200_success_false", body: `{"success":false,"errors":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)

			c := &cloudflare.Client{BaseURL: srv.URL, Token: "operator-sentinel"}
			policy := cloudflare.CredentialPolicy{
				AccountID: "account-0",
				Policies: []cloudflare.Policy{
					{Resource: "com.cloudflare.api.account.account-0", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				},
			}
			_, err := c.CreateAccountToken(ctx, cloudflare.TokenSpec{
				Name:   "kedgr-ambiguous-200",
				Policy: policy,
			})
			if !errors.Is(err, cloudflare.ErrCreationUncertain) {
				t.Fatalf("%s: got err=%v, want ErrCreationUncertain", tc.name, err)
			}
			if errors.Is(err, cloudflare.ErrCreationRefused) {
				t.Fatalf("%s: ambiguous 200 must not be classified as ErrCreationRefused: %v", tc.name, err)
			}
			if posts.Load() != 1 {
				t.Fatalf("%s: got %d POSTs, want 1", tc.name, posts.Load())
			}
		})
	}
}

func TestCheckCredentialRejectsNullOrOmittedTunnelResult(t *testing.T) {
	ctx := context.Background()
	policy := cloudflare.CredentialPolicy{
		AccountID: "account-0",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.account-0", GroupIDs: []string{cftest.TunnelWriteGroupID}},
		},
	}

	for _, tunnel := range []string{"shop-prod", ""} {
		label := "named"
		if tunnel == "" {
			label = "unnamed"
		}
		t.Run(label+"/empty_array_accepted", func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			}))
			t.Cleanup(srv.Close)

			c := &cloudflare.Client{BaseURL: srv.URL, Token: "child-token"}
			checks, err := c.CheckCredential(ctx, policy, tunnel)
			if err != nil {
				t.Fatalf("%s empty array: got err=%v checks=%+v", label, err, checks)
			}
			if len(checks) != 1 || checks[0] != (cloudflare.CapabilityCheck{Kind: "tunnel", ResourceID: "account-0", State: "ok"}) {
				t.Fatalf("%s empty array: checks=%+v", label, checks)
			}
		})

		for _, tc := range []struct {
			name string
			body string
		}{
			{name: "null_result", body: `{"success":true,"result":null}`},
			{name: "omitted_result", body: `{"success":true}`},
			{name: "object_result", body: `{"success":true,"result":{}}`},
		} {
			t.Run(label+"/"+tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.body))
				}))
				t.Cleanup(srv.Close)

				c := &cloudflare.Client{BaseURL: srv.URL, Token: "child-token"}
				checks, err := c.CheckCredential(ctx, policy, tunnel)
				if !errors.Is(err, cloudflare.ErrInvalidProviderData) {
					t.Fatalf("%s/%s: got err=%v checks=%+v, want ErrInvalidProviderData", label, tc.name, err, checks)
				}
				if len(checks) != 1 || checks[0].Kind != "tunnel" || checks[0].State != "invalid" {
					t.Fatalf("%s/%s: got checks=%+v, want tunnel invalid", label, tc.name, checks)
				}
			})
		}
	}
}

func TestInventoryMalformedPaginationIsInvalidProviderData(t *testing.T) {
	ctx := context.Background()

	t.Run("token_inventory_missing_result_info", func(t *testing.T) {
		env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
			if r.Method == http.MethodGet && r.URL.Path == "/client/v4/accounts/account-0/tokens" {
				delete(body, "result_info")
			}
		})
		if _, err := env.oauthClient.AccountTokens(ctx, env.account0); !errors.Is(err, cloudflare.ErrInvalidProviderData) {
			t.Fatalf("AccountTokens missing result_info: got err=%v, want ErrInvalidProviderData", err)
		}
	})

	t.Run("zone_capability_check_missing_result_info", func(t *testing.T) {
		env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
			if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones" {
				delete(body, "result_info")
			}
		})
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{
			DNS:     true,
			ZoneIDs: []string{env.zoneA},
		})
		issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
			Name:   "kedgr-bad-zone-meta",
			Policy: policy,
		})
		if err != nil {
			t.Fatalf("CreateAccountToken: %v", err)
		}
		checks, err := env.childClient(issued.Value).CheckCredential(ctx, policy, "shop-prod")
		if !errors.Is(err, cloudflare.ErrInvalidProviderData) {
			t.Fatalf("CheckCredential missing zone result_info: got err=%v checks=%+v, want ErrInvalidProviderData", err, checks)
		}
		wantZone := cloudflare.CapabilityCheck{Kind: "zone", ResourceID: env.zoneA, State: "invalid"}
		if !slices.Contains(checks, wantZone) {
			t.Fatalf("CheckCredential checks=%+v, want %+v", checks, wantZone)
		}
	})
}

func TestVerifyTokenFallsBackWhenUserVerifyOmitsSuccess(t *testing.T) {
	var userHits, accountHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user/tokens/verify":
			userHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/accounts/acct/tokens/verify":
			accountHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c := &cloudflare.Client{BaseURL: srv.URL, Token: "manual-account-token"}
	if err := c.VerifyToken(context.Background(), "acct"); err != nil {
		t.Fatalf("VerifyToken with HTTP 200 {} on user verify failed: %v (userHits=%d accountHits=%d)", err, userHits.Load(), accountHits.Load())
	}
	if userHits.Load() != 1 || accountHits.Load() != 1 {
		t.Fatalf("hits user=%d account=%d, want 1 and 1", userHits.Load(), accountHits.Load())
	}
}

func TestCreateAccountTokenPartialRecoveryNeverLeaksUntrustedName(t *testing.T) {
	ctx := context.Background()
	const childSecret = "child-secret-echoed-in-name-9911"

	for _, tc := range []struct {
		name   string
		mutate func(res map[string]any)
	}{
		{
			name: "mismatched_name_holds_child_secret",
			mutate: func(res map[string]any) {
				res["name"] = childSecret
				res["value"] = childSecret
			},
		},
		{
			name: "incomplete_object_name_holds_child_secret",
			mutate: func(res map[string]any) {
				id := res["id"]
				for k := range res {
					delete(res, k)
				}
				res["id"] = id
				res["name"] = childSecret
				res["value"] = childSecret
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newAccountTokenEnv(t, func(r *http.Request, body map[string]any) {
				if r.Method == http.MethodPost && r.URL.Path == "/client/v4/accounts/account-0/tokens" {
					if res, ok := body["result"].(map[string]any); ok {
						tc.mutate(res)
					}
				}
			})
			policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{})
			const wantName = "kedgr-safe-requested-name"
			issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{
				Name:   wantName,
				Policy: policy,
			})
			if !errors.Is(err, cloudflare.ErrCreationUncertain) || !errors.Is(err, cloudflare.ErrInvalidProviderData) {
				t.Fatalf("%s: got err=%v, want ErrCreationUncertain + ErrInvalidProviderData", tc.name, err)
			}
			if issued.Token.ID == "" {
				t.Fatalf("%s: expected validated token ID to be preserved for recovery", tc.name)
			}
			if issued.Token.Name != wantName {
				t.Fatalf("%s: got partial name %q, want requested name %q", tc.name, issued.Token.Name, wantName)
			}
			if issued.Value != childSecret {
				t.Fatalf("%s: expected received value to be preserved on IssuedToken.Value", tc.name)
			}
			encoded, marshalErr := json.Marshal(issued)
			if marshalErr != nil {
				t.Fatalf("json.Marshal: %v", marshalErr)
			}
			for label, out := range map[string]string{
				"error": err.Error(),
				"json":  string(encoded),
				"%v":    fmt.Sprintf("%v", issued),
				"%+v":   fmt.Sprintf("%+v", issued),
				"%#v":   fmt.Sprintf("%#v", issued),
				"%s":    fmt.Sprintf("%s", issued),
			} {
				if strings.Contains(out, childSecret) || strings.Contains(out, env.oauthClient.Token) {
					t.Fatalf("%s: %s leaked secret: %q", tc.name, label, out)
				}
			}
		})
	}
}

func TestCheckCredentialRunsAccessInventoryAndPreservesCategories(t *testing.T) {
	ctx := context.Background()

	t.Run("healthy DNS-off Access token passes tunnel and Access inventory checks", func(t *testing.T) {
		env := newAccountTokenEnv(t, nil)
		groups, err := env.oauthClient.PermissionGroups(ctx, env.account0)
		if err != nil {
			t.Fatalf("PermissionGroups: %v", err)
		}
		policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{DNS: false, Access: true})
		if !policy.HasAccessPermissions(groups) {
			t.Fatalf("expected HasAccessPermissions=true for %+v", policy)
		}
		if zones, err := policy.Zones(); err != nil || len(zones) != 0 {
			t.Fatalf("DNS-off Access policy must have no zones, got %v err=%v", zones, err)
		}
		issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-access-ok", Policy: policy})
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		child := env.childClient(issued.Value)
		checks, err := child.CheckCredentialWithAccess(ctx, policy, "", true)
		if err != nil {
			t.Fatalf("CheckCredential: %v (checks=%+v)", err, checks)
		}
		want := map[string]string{
			"tunnel":               "ok",
			"access_organizations": "ok",
			"access_apps":          "ok",
		}
		if len(checks) != len(want) {
			t.Fatalf("got %+v, want %d checks", checks, len(want))
		}
		for _, ch := range checks {
			if want[ch.Kind] != ch.State || ch.ResourceID != env.account0 {
				t.Fatalf("unexpected check %+v", ch)
			}
		}
	})

	cases := []struct {
		name     string
		setup    func(env accountTokenEnv)
		wantErr  error
		wantOrgs string
		wantApps string
	}{
		{
			name: "missing Zero Trust organization",
			setup: func(env accountTokenEnv) {
				env.fake.AddAccount(env.account0, "Account 0").SetOrganization("", "")
			},
			wantErr:  cloudflare.ErrAccessOrganizationMissing,
			wantOrgs: "missing",
			wantApps: "unchecked",
		},
		{
			name: "refused identity provider read",
			setup: func(env accountTokenEnv) {
				env.fake.SetFault(cftest.OAuthFault{
					Operation: "access_identity_providers",
					AccountID: env.account0,
					Phase:     "before",
					Mode:      "status",
					Status:    http.StatusForbidden,
				})
			},
			wantErr:  cloudflare.ErrAccessOrganizationsRefused,
			wantOrgs: "refused",
			wantApps: "unchecked",
		},
		{
			name: "refused Access apps read",
			setup: func(env accountTokenEnv) {
				env.fake.SetFault(cftest.OAuthFault{
					Operation: "access_apps",
					AccountID: env.account0,
					Phase:     "before",
					Mode:      "status",
					Status:    http.StatusForbidden,
				})
			},
			wantErr:  cloudflare.ErrAccessAppsRefused,
			wantOrgs: "ok",
			wantApps: "refused",
		},
		{
			name: "unavailable Access API",
			setup: func(env accountTokenEnv) {
				env.fake.SetFault(cftest.OAuthFault{
					Operation: "access_policies",
					AccountID: env.account0,
					Phase:     "before",
					Mode:      "status",
					Status:    http.StatusServiceUnavailable,
				})
			},
			wantErr:  cloudflare.ErrAccessUnavailable,
			wantOrgs: "unavailable",
			wantApps: "unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newAccountTokenEnv(t, nil)
			policy := env.resolvePolicy(t, env.account0, cloudflare.Requirements{DNS: true, Access: true, ZoneIDs: []string{env.zoneA}})
			issued, err := env.oauthClient.CreateAccountToken(ctx, cloudflare.TokenSpec{Name: "kedgr-access-fail", Policy: policy})
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			tc.setup(env)
			checks, err := env.childClient(issued.Value).CheckCredentialWithAccess(ctx, policy, "", true)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CheckCredential err=%v, want %v (checks=%+v)", err, tc.wantErr, checks)
			}
			got := make(map[string]string, len(checks))
			for _, ch := range checks {
				got[ch.Kind] = ch.State
			}
			if got["access_organizations"] != tc.wantOrgs || got["access_apps"] != tc.wantApps {
				t.Fatalf("checks=%+v, want orgs=%q apps=%q", checks, tc.wantOrgs, tc.wantApps)
			}
		})
	}
}
