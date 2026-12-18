package cloudflare_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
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
	f.Configure(cftest.OAuthConfig{
		ClientID:    "perm-client",
		GrantID:     "grant",
		RedirectURI: "http://127.0.0.1:8976/callback",
		Scopes:      []string{"account-settings.read", "zone.read", "account-api-tokens.write"},
		Accounts:    []string{"account-0"},
	})
	mux := http.NewServeMux()
	f.Register(mux)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if change != nil && strings.HasPrefix(r.URL.Path, "/client/v4/") && rec.Code == 200 && json.Valid(rec.Body.Bytes()) {
			var body map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &body) != nil {
				t.Error("invalid fake response")
				return
			}
			change(r, body)
			w.WriteHeader(rec.Code)
			if err := json.NewEncoder(w).Encode(body); err != nil {
				t.Error(err)
			}
			return
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		if _, err := w.Write(rec.Body.Bytes()); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)

	verifier := strings.Repeat("synthetic-verifier-", 4)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {"perm-client"},
		"response_type":         {"code"},
		"redirect_uri":          {"http://127.0.0.1:8976/callback"},
		"scope":                 {"account-settings.read zone.read account-api-tokens.write"},
		"state":                 {"synthetic-state"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	hc := *srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(srv.URL + "/oauth2/auth?" + q.Encode())
	if err != nil {
		t.Fatal("authorize failed")
	}
	resp.Body.Close()
	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != 302 {
		t.Fatal("invalid authorization")
	}
	resp, err = hc.PostForm(srv.URL+"/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"perm-client"},
		"redirect_uri":  {"http://127.0.0.1:8976/callback"},
		"code":          {callback.Query().Get("code")},
		"code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal("exchange failed")
	}
	defer resp.Body.Close()
	var session struct {
		AccessToken string `json:"access_token"`
	}
	if json.NewDecoder(resp.Body).Decode(&session) != nil || session.AccessToken == "" {
		t.Fatal("invalid session")
	}
	return f, &cloudflare.Client{BaseURL: srv.URL + "/client/v4", Token: session.AccessToken, HTTP: &hc}, zoneID
}

func TestPermissionGroupsAgainstOAuthFake(t *testing.T) {
	t.Run("fetches_catalog_and_resolves_account_homonym", func(t *testing.T) {
		f, c, zoneID := permissionGroupsFixture(t, nil)
		groups, err := c.PermissionGroups(context.Background(), "account-0")
		if err != nil {
			t.Fatalf("PermissionGroups: %v", err)
		}
		if len(groups) != 6 {
			t.Fatalf("got %d groups (%+v), want 6", len(groups), groups)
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

	t.Run("paginates_complete_multi_page_catalog", func(t *testing.T) {
		const totalGroups = 53
		var catalog []map[string]any
		for i := range totalGroups {
			catalog = append(catalog, map[string]any{
				"id":     fmt.Sprintf("%032x", i+1),
				"name":   fmt.Sprintf("Synthetic Permission %d", i),
				"scopes": []string{"com.cloudflare.api.account"},
				"meta":   map[string]string{"editable": "true"},
			})
		}
		_, c, _ := permissionGroupsFixture(t, func(r *http.Request, b map[string]any) {
			if r.URL.Path != "/client/v4/accounts/account-0/tokens/permission_groups" {
				return
			}
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
			start := min((page-1)*perPage, totalGroups)
			end := min(start+perPage, totalGroups)
			b["result"] = catalog[start:end]
			b["result_info"] = map[string]int{
				"page":        page,
				"per_page":    perPage,
				"count":       end - start,
				"total_count": totalGroups,
				"total_pages": (totalGroups + perPage - 1) / perPage,
			}
		})
		got, err := c.PermissionGroups(context.Background(), "account-0")
		if err != nil {
			t.Fatalf("PermissionGroups multi-page: %v", err)
		}
		if len(got) != totalGroups {
			t.Fatalf("got %d groups, want %d", len(got), totalGroups)
		}
		if got[0].ID != fmt.Sprintf("%032x", 1) || got[totalGroups-1].ID != fmt.Sprintf("%032x", totalGroups) {
			t.Fatalf("unexpected boundary items: first=%+v last=%+v", got[0], got[totalGroups-1])
		}
	})

	for _, fault := range []string{
		"short",
		"loop",
		"duplicate-id",
		"conflicting-id",
		"missing-scopes",
		"empty-scopes",
		"blank-scope",
		"null-scopes",
		"missing-name",
		"invalid-id",
		"missing-info",
		"missing-result",
		"null-result",
		"count-mismatch",
		"total-mismatch",
		"malformed",
		"incomplete",
	} {
		t.Run("rejects_"+fault, func(t *testing.T) {
			const totalGroups = 53
			var change func(*http.Request, map[string]any)
			if fault != "malformed" && fault != "incomplete" {
				change = func(r *http.Request, b map[string]any) {
					if r.URL.Path != "/client/v4/accounts/account-0/tokens/permission_groups" {
						return
					}
					page, _ := strconv.Atoi(r.URL.Query().Get("page"))
					perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
					start := min((page-1)*perPage, totalGroups)
					end := min(start+perPage, totalGroups)
					rows := make([]any, 0, end-start)
					for i := start; i < end; i++ {
						rows = append(rows, map[string]any{
							"id":     fmt.Sprintf("%032x", i+1),
							"name":   fmt.Sprintf("Permission %d", i),
							"scopes": []string{"com.cloudflare.api.account"},
						})
					}
					info := map[string]any{
						"page":        page,
						"per_page":    perPage,
						"count":       len(rows),
						"total_count": totalGroups,
						"total_pages": (totalGroups + perPage - 1) / perPage,
					}
					b["result"] = rows
					b["result_info"] = info

					switch fault {
					case "short":
						if page == 1 {
							b["result"] = rows[:1]
							info["count"] = 1
						}
					case "loop":
						if page > 1 {
							info["page"] = 1
						}
					case "duplicate-id":
						if page > 1 {
							rows[0].(map[string]any)["id"] = fmt.Sprintf("%032x", 1)
							rows[0].(map[string]any)["name"] = "Permission 0"
						}
					case "conflicting-id":
						if page > 1 {
							rows[0].(map[string]any)["id"] = fmt.Sprintf("%032x", 1)
							rows[0].(map[string]any)["name"] = "Account API Tokens Write"
							rows[0].(map[string]any)["scopes"] = []string{"com.cloudflare.api.account.zone"}
						}
					case "missing-scopes":
						delete(rows[0].(map[string]any), "scopes")
					case "empty-scopes":
						rows[0].(map[string]any)["scopes"] = []string{}
					case "blank-scope":
						rows[0].(map[string]any)["scopes"] = []string{"  "}
					case "null-scopes":
						rows[0].(map[string]any)["scopes"] = nil
					case "missing-name":
						delete(rows[0].(map[string]any), "name")
					case "invalid-id":
						rows[0].(map[string]any)["id"] = "bad/id"
					case "missing-info":
						delete(b, "result_info")
					case "missing-result":
						delete(b, "result")
					case "null-result":
						b["result"] = nil
					case "count-mismatch":
						info["count"] = 999
					case "total-mismatch":
						if page > 1 {
							info["total_count"] = 999
						}
					}
				}
			}
			f, c, _ := permissionGroupsFixture(t, change)
			if fault == "malformed" || fault == "incomplete" {
				f.SetFault(cftest.OAuthFault{
					Operation: "permission_groups",
					AccountID: "account-0",
					Phase:     "after",
					Mode:      fault,
					Page:      1,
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
