package cloudflare_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

func permissionGroupsFixture(t *testing.T, change func(*http.Request, map[string]any)) (*cftest.OAuthFake, *cloudflare.Client, string) {
	t.Helper()
	f := cftest.NewOAuthFake()
	zoneID := f.AddAccount("account-0", "Primary").AddZone("example.com")
	f.AddAccount("account-other", "Other")
	config := cftest.OAuthConfig{
		ClientID:    "perm-client",
		GrantID:     "grant",
		RedirectURI: "http://127.0.0.1:8976/callback",
		Scopes:      []string{"account-settings.read", "zone.read", "account-api-tokens.write", "argotunnel.write", "dns.write", "access.write", "access-acct.write"},
		Accounts:    []string{"account-0"},
	}
	return f, authenticatedOAuthFake(t, f, config, change), zoneID
}

func TestPermissionGroupsAgainstOAuthFake(t *testing.T) {
	t.Run("fetches_catalog_and_resolves_account_homonym", func(t *testing.T) {
		f, c, zoneID := permissionGroupsFixture(t, nil)
		groups, err := c.PermissionGroups(context.Background(), "account-0")
		if err != nil {
			t.Fatalf("PermissionGroups: %v", err)
		}
		// Default fake catalog has 10 rows: 8 usable (6 core + user + R2) and 2 skipped (non-selectable + empty scopes).
		if len(groups) != 8 {
			t.Fatalf("got %d groups (%+v), want 8", len(groups), groups)
		}

		// Verify recorded call target.
		var sawCall bool
		for _, call := range f.Calls() {
			if call.Operation == "permission_groups" {
				sawCall = true
				if call.Method != http.MethodGet || call.AccountID != "account-0" || call.Status != 200 {
					t.Fatalf("unexpected call record: %+v", call)
				}
			}
		}
		if !sawCall {
			t.Fatal("expected permission_groups API call to be recorded")
		}

		// Both account- and zone-scoped Access homonyms exist in the fake; ResolvePolicy must pick account scope.
		policy, err := cloudflare.ResolvePolicy("account-0", cloudflare.Requirements{
			DNS:     true,
			Access:  true,
			ZoneIDs: []string{zoneID},
		}, groups)
		if err != nil {
			t.Fatalf("ResolvePolicy: %v", err)
		}
		want := cloudflare.CredentialPolicy{
			AccountID: "account-0",
			Policies: []cloudflare.Policy{
				{
					Resource: "com.cloudflare.api.account.account-0",
					GroupIDs: []string{
						cftest.TunnelWriteGroupID,
						cftest.AccessAccountWriteGroupID,
						cftest.AccessOrganizationsWriteGroupID,
					},
				},
				{
					Resource: "com.cloudflare.api.account.zone." + zoneID,
					GroupIDs: []string{
						cftest.DNSWriteGroupID,
						cftest.ZoneReadGroupID,
					},
				},
			},
		}
		if !policy.Equal(want) {
			t.Fatalf("got policy %+v, want %+v", policy, want)
		}
		for _, p := range policy.Policies {
			if slices.Contains(p.GroupIDs, cftest.AccessZoneWriteGroupID) {
				t.Fatalf("zone-scoped Access homonym %s leaked into policy %+v", cftest.AccessZoneWriteGroupID, p)
			}
		}
	})

	t.Run("rejects_invalid_and_unauthorized_accounts", func(t *testing.T) {
		f, c, _ := permissionGroupsFixture(t, nil)
		before := len(f.Calls())
		for _, bad := range []string{"", "*", "bad/id", "account.0"} {
			if got, err := c.PermissionGroups(context.Background(), bad); err == nil || got != nil {
				t.Fatalf("invalid account %q accepted: %v %v", bad, got, err)
			}
		}
		if len(f.Calls()) != before {
			t.Fatalf("invalid account IDs made %d unexpected requests", len(f.Calls())-before)
		}

		got, err := c.PermissionGroups(context.Background(), "account-other")
		if err == nil || got != nil {
			t.Fatalf("unauthorized account accepted: %v %v", got, err)
		}
		var apiErr *cloudflare.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
			t.Fatalf("got err %v, want 403 APIError", err)
		}
		if strings.Contains(err.Error(), c.Token) {
			t.Fatalf("error leaked bearer token: %q", err.Error())
		}
	})

	t.Run("reads_large_catalog_in_one_unpaginated_request", func(t *testing.T) {
		const totalGroups = 120
		var catalog []map[string]any
		for i := range totalGroups {
			catalog = append(catalog, map[string]any{
				"id":            fmt.Sprintf("%032x", i+1),
				"name":          fmt.Sprintf("Synthetic Permission %d", i),
				"scopes":        []string{"com.cloudflare.api.account"},
				"category":      "Account",
				"is_selectable": true,
				"meta":          map[string]string{"editable": "true"},
			})
		}
		var requests int
		_, c, _ := permissionGroupsFixture(t, func(r *http.Request, b map[string]any) {
			if r.URL.Path != "/client/v4/accounts/account-0/tokens/permission_groups" {
				return
			}
			requests++
			if r.URL.Query().Has("page") || r.URL.Query().Has("per_page") {
				t.Errorf("unexpected paging query in %s", r.URL.RawQuery)
			}
			b["result"] = catalog
			b["result_info"] = map[string]int{
				"page":        1,
				"per_page":    20,
				"count":       1,
				"total_count": 2000,
			}
		})
		got, err := c.PermissionGroups(context.Background(), "account-0")
		if err != nil {
			t.Fatalf("PermissionGroups single-request: %v", err)
		}
		if requests != 1 {
			t.Fatalf("requests = %d, want 1", requests)
		}
		if len(got) != totalGroups {
			t.Fatalf("got %d groups, want %d", len(got), totalGroups)
		}
		if got[0].ID != fmt.Sprintf("%032x", 1) || got[totalGroups-1].ID != fmt.Sprintf("%032x", totalGroups) {
			t.Fatalf("unexpected boundary items: first=%+v last=%+v", got[0], got[totalGroups-1])
		}
	})

	for _, fault := range []string{
		"duplicate-id",
		"conflicting-id",
		"invalid-id",
		"missing-result",
		"null-result",
		"malformed",
	} {
		t.Run("rejects_"+fault, func(t *testing.T) {
			var change func(*http.Request, map[string]any)
			if fault != "malformed" {
				change = func(r *http.Request, b map[string]any) {
					if r.URL.Path != "/client/v4/accounts/account-0/tokens/permission_groups" {
						return
					}
					rows := make([]any, 0, 3)
					for i := range 3 {
						rows = append(rows, map[string]any{
							"id":            fmt.Sprintf("%032x", i+1),
							"name":          fmt.Sprintf("Permission %d", i),
							"scopes":        []string{"com.cloudflare.api.account"},
							"is_selectable": true,
						})
					}
					b["result"] = rows

					switch fault {
					case "duplicate-id":
						rows[2].(map[string]any)["id"] = fmt.Sprintf("%032x", 1)
						rows[2].(map[string]any)["name"] = "Permission 0"
					case "conflicting-id":
						rows[2].(map[string]any)["id"] = fmt.Sprintf("%032x", 1)
						rows[2].(map[string]any)["name"] = "Account API Tokens Write"
						rows[2].(map[string]any)["scopes"] = []string{"com.cloudflare.api.account.zone"}
					case "invalid-id":
						rows[1].(map[string]any)["id"] = "bad/id"
					case "missing-result":
						delete(b, "result")
					case "null-result":
						b["result"] = nil
					}
				}
			}
			f, c, _ := permissionGroupsFixture(t, change)
			if fault == "malformed" {
				f.SetFault(cftest.OAuthFault{
					Operation: "permission_groups",
					AccountID: "account-0",
					Phase:     "after",
					Mode:      fault,
				})
			}
			got, err := c.PermissionGroups(context.Background(), "account-0")
			if err == nil || got != nil {
				t.Fatalf("fault %s accepted: got=%d err=%v", fault, len(got), err)
			}
			if strings.Contains(err.Error(), c.Token) {
				t.Fatalf("fault %s leaked bearer token: %q", fault, err.Error())
			}
		})
	}

	t.Run("rejects_repeated_json_key_in_row", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := w.Write([]byte(`{"success":true,"result":[{"id":"a","id":"b","name":"DNS Write","scopes":["com.cloudflare.api.account.zone"]}],"result_info":{"page":1,"per_page":50,"count":1,"total_count":1,"total_pages":1}}`)); err != nil {
				t.Error(err)
			}
		}))
		t.Cleanup(srv.Close)
		c := &cloudflare.Client{BaseURL: srv.URL, Token: token}
		if got, err := c.PermissionGroups(context.Background(), "account-0"); err == nil || got != nil {
			t.Fatalf("repeated key accepted: got=%v err=%v", got, err)
		}
	})
}

func TestPermissionGroupsDocumentedShape(t *testing.T) {
	const (
		nonSelectableTunnelID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		nonSelectableLegacyID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		userReadID            = "cccccccccccccccccccccccccccccccc"
		r2ReadID              = "dddddddddddddddddddddddddddddddd"
		emptyScopesID         = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
		blankScopeID          = "ffffffffffffffffffffffffffffffff"
		missingScopesID       = "1234567890abcdef1234567890abcdef"
		emptyNameID           = "fedcba0987654321fedcba0987654321"
		zoneID                = "00000000000000000000000000000042"
	)

	var requests int
	var sawPageParam, sawPerPageParam bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodGet || r.URL.Path != "/accounts/account-0/tokens/permission_groups" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		if r.URL.Query().Has("page") {
			sawPageParam = true
		}
		if r.URL.Query().Has("per_page") {
			sawPerPageParam = true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"success": true,
			"errors": [],
			"messages": [],
			"result_info": {"count": 1, "page": 1, "per_page": 20, "total_count": 2000},
			"result": [
				{"id": "` + nonSelectableTunnelID + `", "name": "Cloudflare Tunnel Write", "scopes": ["com.cloudflare.api.account"], "category": "Account", "is_selectable": false},
				{"id": "` + cftest.TunnelWriteGroupID + `", "name": "Cloudflare Tunnel Write", "scopes": ["com.cloudflare.api.account"], "category": "Account", "is_selectable": true},
				{"id": "` + cftest.DNSWriteGroupID + `", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"], "category": "Zone", "is_selectable": true},
				{"id": "` + cftest.ZoneReadGroupID + `", "name": "Zone Read", "scopes": ["com.cloudflare.api.account.zone"], "category": "Zone"},
				{"id": "` + cftest.AccessZoneWriteGroupID + `", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account.zone"], "category": "Zone", "is_selectable": true},
				{"id": "` + cftest.AccessAccountWriteGroupID + `", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account"], "category": "Account", "is_selectable": true},
				{"id": "` + cftest.AccessOrganizationsWriteGroupID + `", "name": "Access: Organizations, Identity Providers, and Groups Write", "scopes": ["com.cloudflare.api.account"], "category": "Account", "is_selectable": true},
				{"id": "` + nonSelectableLegacyID + `", "name": "Legacy Admin", "scopes": ["com.cloudflare.api.account"], "category": "Account", "is_selectable": false},
				{"id": "` + userReadID + `", "name": "User Details Read", "scopes": ["com.cloudflare.api.user"], "category": "User", "is_selectable": true},
				{"id": "` + r2ReadID + `", "name": "Workers R2 Storage Bucket Item Read", "scopes": ["com.cloudflare.edge.r2.bucket"], "category": "R2", "is_selectable": true},
				{"id": "` + emptyScopesID + `", "name": "Empty Scopes Row", "scopes": [], "category": "Other", "is_selectable": true},
				{"id": "` + blankScopeID + `", "name": "Blank Scopes Row", "scopes": ["   ", ""], "category": "Other", "is_selectable": true},
				{"id": "` + missingScopesID + `", "name": "Missing Scopes Row", "category": "Other", "is_selectable": true},
				{"id": "` + emptyNameID + `", "name": "   ", "scopes": ["com.cloudflare.api.account"], "category": "Other", "is_selectable": true}
			]
		}`))
	}))
	t.Cleanup(srv.Close)

	c := &cloudflare.Client{BaseURL: srv.URL, Token: token}
	groups, err := c.PermissionGroups(context.Background(), "account-0")
	if err != nil {
		t.Fatalf("PermissionGroups documented shape failed: %v", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1", requests)
	}
	if sawPageParam || sawPerPageParam {
		t.Fatalf("unexpected paging query parameters sent: page=%t per_page=%t", sawPageParam, sawPerPageParam)
	}
	// 8 usable rows: 6 core + user + R2. All non-selectable, empty-scope, and empty-name rows skipped.
	if len(groups) != 8 {
		t.Fatalf("got %d usable groups (%+v), want 8", len(groups), groups)
	}
	for _, g := range groups {
		if g.ID == nonSelectableTunnelID || g.ID == nonSelectableLegacyID || g.ID == emptyScopesID || g.ID == blankScopeID || g.ID == missingScopesID || g.ID == emptyNameID {
			t.Fatalf("unusable row leaked into catalog: %+v", g)
		}
	}

	policy, err := cloudflare.ResolvePolicy("account-0", cloudflare.Requirements{
		DNS:     true,
		Access:  true,
		ZoneIDs: []string{zoneID},
	}, groups)
	if err != nil {
		t.Fatalf("ResolvePolicy: %v", err)
	}
	want := cloudflare.CredentialPolicy{
		AccountID: "account-0",
		Policies: []cloudflare.Policy{
			{
				Resource: "com.cloudflare.api.account.account-0",
				GroupIDs: []string{
					cftest.TunnelWriteGroupID,
					cftest.AccessAccountWriteGroupID,
					cftest.AccessOrganizationsWriteGroupID,
				},
			},
			{
				Resource: "com.cloudflare.api.account.zone." + zoneID,
				GroupIDs: []string{
					cftest.DNSWriteGroupID,
					cftest.ZoneReadGroupID,
				},
			},
		},
	}
	if !policy.Equal(want) {
		t.Fatalf("got policy %+v, want %+v", policy, want)
	}
}

func TestPermissionGroupsNonSelectableOnlyRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"success": true,
			"result": [
				{"id": "` + cftest.TunnelWriteGroupID + `", "name": "Cloudflare Tunnel Write", "scopes": ["com.cloudflare.api.account"], "is_selectable": true},
				{"id": "` + cftest.AccessAccountWriteGroupID + `", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account"], "is_selectable": false},
				{"id": "` + cftest.AccessZoneWriteGroupID + `", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account.zone"], "is_selectable": true},
				{"id": "` + cftest.AccessOrganizationsWriteGroupID + `", "name": "Access: Organizations, Identity Providers, and Groups Write", "scopes": ["com.cloudflare.api.account"], "is_selectable": true}
			]
		}`))
	}))
	t.Cleanup(srv.Close)

	c := &cloudflare.Client{BaseURL: srv.URL, Token: token}
	groups, err := c.PermissionGroups(context.Background(), "account-0")
	if err != nil {
		t.Fatalf("PermissionGroups: %v", err)
	}
	if len(groups) != 3 {
		t.Fatalf("got %d usable groups, want 3", len(groups))
	}
	_, err = cloudflare.ResolvePolicy("account-0", cloudflare.Requirements{Access: true}, groups)
	if err == nil {
		t.Fatal("expected ResolvePolicy to refuse when only non-selectable account Access row exists")
	}
	if !strings.Contains(err.Error(), "Access: Apps and Policies Write") || !strings.Contains(err.Error(), "3 usable groups") {
		t.Fatalf("unexpected error: %q, want missing permission name and usable group count", err.Error())
	}
}

func TestPermissionGroupsDiagnosticErrors(t *testing.T) {
	const (
		secretName = "SecretGroupNameXYZ"
		badIDVal   = "not-a-32-hex-id-value"
		dupIDVal   = "11111111111111111111111111111111"
	)
	cases := []struct {
		name     string
		body     string
		wantText string
	}{
		{
			name:     "missing_result",
			body:     `{"success":true}`,
			wantText: "permission-group response: missing result",
		},
		{
			name:     "null_result",
			body:     `{"success":true,"result":null}`,
			wantText: "permission-group response: result is not an array",
		},
		{
			name:     "object_result",
			body:     `{"success":true,"result":{}}`,
			wantText: "permission-group response: result is not an array",
		},
		{
			name:     "invalid_utf8",
			body:     "{\"success\":true,\"result\":[{\"id\":\"" + dupIDVal + "\",\"name\":\"\xff\",\"scopes\":[\"com.cloudflare.api.account\"]}]}",
			wantText: "permission-group response: invalid UTF-8",
		},
		{
			name:     "invalid_utf8_in_result_info",
			body:     "{\"success\":true,\"result\":[{\"id\":\"" + dupIDVal + "\",\"name\":\"" + secretName + "\",\"scopes\":[\"com.cloudflare.api.account\"]}],\"result_info\":{\"note\":\"\xff\"}}",
			wantText: "permission-group response: invalid UTF-8",
		},
		{
			name:     "repeated_json_key",
			body:     `{"success":true,"result":[{"id":"` + dupIDVal + `","id":"22222222222222222222222222222222","name":"` + secretName + `","scopes":["com.cloudflare.api.account"]}]}`,
			wantText: "permission-group response: repeated JSON key",
		},
		{
			name:     "row_not_object",
			body:     `{"success":true,"result":["` + secretName + `"]}`,
			wantText: "permission-group response: row 0: not an object",
		},
		{
			name:     "row_invalid_shape",
			body:     `{"success":true,"result":[{"id":"` + dupIDVal + `","name":"` + secretName + `","scopes":"bad"}]}`,
			wantText: "permission-group response: row 0: invalid row",
		},
		{
			name:     "invalid_id_non_hex",
			body:     `{"success":true,"result":[{"id":"` + dupIDVal + `","name":"` + secretName + `","scopes":["com.cloudflare.api.account"]},{"id":"` + badIDVal + `","name":"` + secretName + `","scopes":["com.cloudflare.api.account"]}]}`,
			wantText: "permission-group response: row 1: invalid id",
		},
		{
			name:     "invalid_id_wrong_length",
			body:     `{"success":true,"result":[{"id":"abcd","name":"` + secretName + `","scopes":["com.cloudflare.api.account"]}]}`,
			wantText: "permission-group response: row 0: invalid id",
		},
		{
			name:     "duplicate_id_selectable",
			body:     `{"success":true,"result":[{"id":"` + dupIDVal + `","name":"` + secretName + `","scopes":["com.cloudflare.api.account"]},{"id":"` + dupIDVal + `","name":"Other","scopes":["com.cloudflare.api.account"]}]}`,
			wantText: "permission-group response: row 1: duplicate id",
		},
		{
			name:     "duplicate_id_on_non_selectable_row",
			body:     `{"success":true,"result":[{"id":"` + dupIDVal + `","name":"` + secretName + `","scopes":["com.cloudflare.api.account"],"is_selectable":true},{"id":"` + dupIDVal + `","name":"Other","scopes":["com.cloudflare.api.account"],"is_selectable":false}]}`,
			wantText: "permission-group response: row 1: duplicate id",
		},
		{
			name:     "invalid_json_envelope",
			body:     `{"success":true,"result":`,
			wantText: "permission-group response: invalid JSON envelope",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			c := &cloudflare.Client{BaseURL: srv.URL, Token: token}
			got, err := c.PermissionGroups(context.Background(), "account-0")
			if err == nil || got != nil {
				t.Fatalf("expected error for %s, got groups=%v err=%v", tc.name, got, err)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantText) {
				t.Fatalf("error = %q, want substring %q", msg, tc.wantText)
			}
			for _, forbidden := range []string{token, secretName, badIDVal, dupIDVal} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("error %q leaked sensitive/provider text %q", msg, forbidden)
				}
			}
		})
	}

	t.Run("redirect_refused", func(t *testing.T) {
		var redirectFollowed bool
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectFollowed = true
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/leaked", http.StatusFound)
		}))
		t.Cleanup(srv.Close)
		c := &cloudflare.Client{BaseURL: srv.URL, Token: token}
		got, err := c.PermissionGroups(context.Background(), "account-0")
		if err == nil || got != nil {
			t.Fatalf("redirect accepted: got=%v err=%v", got, err)
		}
		if redirectFollowed {
			t.Fatal("PermissionGroups followed a redirect")
		}
		var apiErr *cloudflare.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusFound {
			t.Fatalf("got err %v, want 302 APIError", err)
		}
	})

	t.Run("response_too_large", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"success":true,"result":[`))
			pad := strings.Repeat(" ", 1<<20)
			for range 5 {
				_, _ = w.Write([]byte(pad))
			}
			_, _ = w.Write([]byte(`]}`))
		}))
		t.Cleanup(srv.Close)
		c := &cloudflare.Client{BaseURL: srv.URL, Token: token}
		got, err := c.PermissionGroups(context.Background(), "account-0")
		if err == nil || got != nil {
			t.Fatalf("oversized response accepted: got=%v err=%v", got, err)
		}
		if !strings.Contains(err.Error(), "permission-group response: response too large") {
			t.Fatalf("error = %q, want response too large", err.Error())
		}
	})
}
