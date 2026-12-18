package cloudflare_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

// Discovery faults wrap the real fake so its account filtering and authentication
// still run before a response is changed.
func discoveryFixture(t *testing.T, change func(*http.Request, map[string]any)) (*cftest.OAuthFake, *cloudflare.Client) {
	t.Helper()
	f := cftest.NewOAuthFake()
	for i := range 53 {
		a := f.AddAccount(fmt.Sprintf("account-%d", i), "Same name")
		if i == 0 {
			for j := range 103 {
				a.AddZone(fmt.Sprintf("zone%d.example.com", j))
			}
		}
	}
	f.AddAccount("account-1", "Same name").AddZone("shop.example.com")
	f.Configure(cftest.OAuthConfig{ClientID: "discovery-client", GrantID: "grant", RedirectURI: "http://127.0.0.1:8976/callback", Scopes: []string{"account-settings.read", "zone.read"}, Accounts: func() []string {
		var ids []string
		for i := range 53 {
			ids = append(ids, fmt.Sprintf("account-%d", i))
		}
		return ids
	}()})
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
	q := url.Values{"client_id": {"discovery-client"}, "response_type": {"code"}, "redirect_uri": {"http://127.0.0.1:8976/callback"}, "scope": {"account-settings.read zone.read"}, "state": {"synthetic-state"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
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
	resp, err = hc.PostForm(srv.URL+"/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"discovery-client"}, "redirect_uri": {"http://127.0.0.1:8976/callback"}, "code": {callback.Query().Get("code")}, "code_verifier": {verifier}})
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
	return f, &cloudflare.Client{BaseURL: srv.URL + "/client/v4", Token: session.AccessToken, HTTP: &hc}
}

func TestCloudflareDiscoveryDerivesPageCount(t *testing.T) {
	t.Run("documented-accounts-shape", func(t *testing.T) {
		_, c := discoveryFixture(t, func(r *http.Request, body map[string]any) {
			if r.URL.Path != "/client/v4/accounts" {
				return
			}
			body["result"] = body["result"].([]any)[:1]
			body["result_info"] = map[string]any{"page": 1, "per_page": 50, "count": 1, "total_count": 1}
		})
		got, err := c.Accounts(context.Background())
		if err != nil || len(got) != 1 || got[0].ID != "account-0" {
			t.Fatalf("documented accounts response: got %v, err %v", got, err)
		}
	})
	t.Run("multiple-pages-and-empty", func(t *testing.T) {
		_, c := discoveryFixture(t, func(_ *http.Request, body map[string]any) {
			delete(body["result_info"].(map[string]any), "total_pages")
		})
		accounts, err := c.Accounts(context.Background())
		if err != nil || len(accounts) != 53 {
			t.Fatalf("accounts=%d err=%v, want 53", len(accounts), err)
		}
		zones, err := c.AccountZones(context.Background(), "account-0")
		if err != nil || len(zones) != 103 {
			t.Fatalf("zones=%d err=%v, want 103", len(zones), err)
		}
		empty, err := c.AccountZones(context.Background(), "account-2")
		if err != nil || len(empty) != 0 {
			t.Fatalf("empty=%v err=%v", empty, err)
		}
	})
	t.Run("permission-groups", func(t *testing.T) {
		_, c, _ := permissionGroupsFixture(t, func(_ *http.Request, body map[string]any) {
			delete(body["result_info"].(map[string]any), "total_pages")
		})
		groups, err := c.PermissionGroups(context.Background(), "account-0")
		if err != nil || len(groups) != 6 {
			t.Fatalf("permission groups=%d err=%v, want 6", len(groups), err)
		}
	})
	for _, pages := range []any{nil, "1", 0, 1, 3} {
		t.Run(fmt.Sprintf("invalid-explicit-pages-%v", pages), func(t *testing.T) {
			_, c := discoveryFixture(t, func(_ *http.Request, body map[string]any) {
				body["result_info"].(map[string]any)["total_pages"] = pages
			})
			if got, err := c.Accounts(context.Background()); err == nil || got != nil {
				t.Fatalf("invalid total_pages accepted: %v %v", got, err)
			}
		})
	}
}

func TestCloudflareDiscoveryCompletePages(t *testing.T) {
	t.Run("inventory", func(t *testing.T) {
		f, c := discoveryFixture(t, nil)
		accounts, err := c.Accounts(context.Background())
		if err != nil || len(accounts) != 53 {
			t.Fatalf("accounts=%d err=%v, want 53", len(accounts), err)
		}
		if accounts[0].ID == accounts[1].ID || accounts[0].Name != accounts[1].Name {
			t.Fatal("equal names lost their identities")
		}
		zones, err := c.AccountZones(context.Background(), "account-0")
		if err != nil || len(zones) != 103 {
			t.Fatalf("zones=%d err=%v, want 103", len(zones), err)
		}
		empty, err := c.AccountZones(context.Background(), "account-2")
		if err != nil || len(empty) != 0 {
			t.Fatalf("empty=%v err=%v", empty, err)
		}
		for _, call := range f.Calls() {
			if call.Operation == "zones_list" && call.AccountID != "account-0" && call.AccountID != "account-2" {
				t.Fatalf("wrong call target: %+v", call)
			}
		}
	})
	for _, operation := range []string{"accounts", "zones"} {
		for _, fault := range []string{"short", "loop", "duplicate", "conflict", "total", "count", "missing-info", "missing-result", "null", "invalid-id", "missing-name", "last-page", "page-bound", "malformed", "incomplete"} {
			t.Run(operation+"/"+fault, func(t *testing.T) {
				f, c := discoveryFixture(t, func(r *http.Request, b map[string]any) {
					if r.URL.Path != "/client/v4/"+operation {
						return
					}
					info := b["result_info"].(map[string]any)
					rows := b["result"].([]any)
					page, _ := strconv.Atoi(r.URL.Query().Get("page"))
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
					case "duplicate", "conflict":
						if page > 1 && len(rows) > 0 {
							rows[0].(map[string]any)["id"] = func() string {
								if operation == "accounts" {
									return "account-0"
								}
								return "000000000000000000000000000f4241"
							}()
							if fault == "conflict" {
								rows[0].(map[string]any)["name"] = "different.example.com"
							}
						}
					case "total":
						if page > 1 {
							info["total_count"] = 999
						}
					case "count":
						info["count"] = 999
					case "last-page":
						if page == int(info["total_pages"].(float64)) {
							b["result"] = rows[:len(rows)-1]
							info["count"] = len(rows) - 1
						}
					case "page-bound":
						info["total_count"] = 10001
						info["total_pages"] = 201
					case "missing-name":
						if len(rows) > 0 {
							delete(rows[0].(map[string]any), "name")
						}
					case "missing-info":
						delete(b, "result_info")
					case "missing-result":
						delete(b, "result")
					case "null":
						b["result"] = nil
					case "invalid-id":
						if len(rows) > 0 {
							rows[0].(map[string]any)["id"] = "bad/id"
						}
					}
				})
				if fault == "malformed" || fault == "incomplete" {
					f.SetFault(cftest.OAuthFault{Operation: map[string]string{"accounts": "accounts_list", "zones": "zones_list"}[operation], Phase: "after", Mode: fault, Page: 1})
				}
				var err error
				if operation == "accounts" {
					var got []cloudflare.Account
					got, err = c.Accounts(context.Background())
					if got != nil {
						t.Error("partial accounts escaped")
					}
				} else {
					var got []cloudflare.AccountZone
					got, err = c.AccountZones(context.Background(), "account-0")
					if got != nil {
						t.Error("partial zones escaped")
					}
				}
				if err == nil {
					t.Fatal("incomplete or invalid inventory accepted")
				}
			})
		}
	}
}

func TestCloudflareDiscoveryResponseBoundary(t *testing.T) {
	for _, body := range []string{
		`{"success":true,"result":[{"id":"a","id":"b","name":"Same"}],"result_info":{"page":1,"per_page":50,"count":1,"total_count":1,"total_pages":1}}`,
		`{"success":true,"result":[],"result_info":{"page":1,"page":2,"per_page":50,"count":0,"total_count":0,"total_pages":0}}`,
		`{"success":true,"result":{},"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":0}}`,
		`{"success":true,"result":[],"result_info":{"page":null,"per_page":50,"count":0,"total_count":0,"total_pages":0}}`,
		"{\"success\":true,\"result\":[{\"id\":\"a\",\"name\":\"\xff\"}],\"result_info\":{\"page\":1,\"per_page\":50,\"count\":1,\"total_count\":1,\"total_pages\":1}}",
	} {
		t.Run(fmt.Sprintf("response-%x", sha256.Sum256([]byte(body))), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/accounts" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("unexpected discovery request")
				}
				if _, err := w.Write([]byte(body)); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(srv.Close)
			c := cloudflare.Client{BaseURL: srv.URL, Token: token}
			if got, err := c.Accounts(context.Background()); err == nil || got != nil {
				t.Fatalf("invalid boundary accepted: %v %v", got, err)
			}
		})
	}
}

func TestCloudflareZoneLongestLabelMatch(t *testing.T) {
	parent := cloudflare.AccountZone{AccountID: "account-0", Zone: cloudflare.Zone{ID: "parent", Name: "example.com"}}
	child := cloudflare.AccountZone{AccountID: "account-1", Zone: cloudflare.Zone{ID: "child", Name: "shop.example.com"}}
	other := cloudflare.AccountZone{AccountID: "account-0", Zone: cloudflare.Zone{ID: "other", Name: "notexample.com"}}
	d := cloudflare.Discovery{Accounts: []cloudflare.Account{{ID: "account-0", Name: "Same"}, {ID: "account-1", Name: "Same"}}, Zones: []cloudflare.AccountZone{parent, child, other}}
	for host, want := range map[string]cloudflare.AccountZone{"example.com": parent, "www.example.com": parent, "SHOP.EXAMPLE.COM": child, "api.shop.example.com": child, "www.notexample.com": other} {
		got, err := d.Match(host)
		if err != nil || !reflect.DeepEqual(got, []cloudflare.AccountZone{want}) {
			t.Errorf("Match(%q)=%v,%v want %v", host, got, err, want)
		}
	}
	for _, host := range []string{"badexample.com", "missing.test", "*.example.com", "example.com.", "a..example.com", "-a.example.com", "https://example.com", "a_b.example.com", "localhost", strings.Repeat("a", 64) + ".com"} {
		if got, err := d.Match(host); err == nil || got != nil {
			t.Errorf("accepted %q: %v %v", host, got, err)
		}
	}
}

func TestCloudflareDiscoveryAmbiguousAccounts(t *testing.T) {
	d := cloudflare.Discovery{Accounts: []cloudflare.Account{{ID: "account-0", Name: "Same"}, {ID: "account-1", Name: "Same"}}, Zones: []cloudflare.AccountZone{{AccountID: "account-0", Zone: cloudflare.Zone{ID: "first", Name: "example.com"}}, {AccountID: "account-1", Zone: cloudflare.Zone{ID: "second", Name: "example.com"}}}}
	got, err := d.Match("api.example.com")
	if err == nil || !strings.Contains(err.Error(), "ambiguous") || len(got) != 2 {
		t.Fatalf("ambiguity=%v,%v; want both account identities", got, err)
	}
	if got[0].AccountID == got[1].AccountID {
		t.Fatal("ambiguity lost account IDs")
	}
}

func TestCloudflareDiscoveryRejectsWrongAccount(t *testing.T) {
	f, c := discoveryFixture(t, func(r *http.Request, b map[string]any) {
		if r.URL.Path == "/client/v4/zones" {
			for _, row := range b["result"].([]any) {
				row.(map[string]any)["account"] = map[string]any{"id": "account-1"}
			}
		}
	})
	got, err := c.AccountZones(context.Background(), "account-0")
	if err == nil || got != nil {
		t.Fatalf("foreign-account inventory accepted: %v %v", got, err)
	}
	calls := f.Calls()
	last := calls[len(calls)-1]
	if last.Operation != "zones_list" || last.AccountID != "account-0" {
		t.Fatalf("wrong target: %+v", last)
	}
	before := len(calls)
	if _, err = c.AccountZones(context.Background(), "bad/id"); err == nil {
		t.Fatal("invalid account ID accepted")
	}
	if len(f.Calls()) != before {
		t.Fatal("invalid account made a request")
	}
}
