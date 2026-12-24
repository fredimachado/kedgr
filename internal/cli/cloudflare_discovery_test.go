package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

type discoveryMemory struct {
	*credtest.Memory
	key credstore.Key
}

func (s *discoveryMemory) Set(key credstore.Key, value string) error {
	s.key = key
	return s.Memory.Set(key, value)
}
func (s *discoveryMemory) expire(t *testing.T) {
	t.Helper()
	raw, err := s.Get(s.key)
	if err != nil {
		t.Fatal("read test session")
	}
	var wire map[string]any
	if json.Unmarshal([]byte(raw), &wire) != nil {
		t.Fatal("decode test session")
	}
	wire["i"] = time.Now().Add(-2 * time.Hour).Unix()
	wire["e"] = time.Now().Add(-time.Hour).Unix()
	wire["a"] = "expired-test-access"
	b, err := json.Marshal(wire)
	if err != nil || s.Set(s.key, string(b)) != nil {
		t.Fatal("expire test session")
	}
}

func discoveryCLI(t *testing.T, signedIn bool) (*cftest.OAuthFake, *discoveryMemory) {
	t.Helper()
	return discoveryCLIChange(t, signedIn, nil)
}

func discoveryCLIChange(t *testing.T, signedIn bool, change func(*http.Request, map[string]any)) (*cftest.OAuthFake, *discoveryMemory) {
	t.Helper()
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("KEDGR_ENV", "")
	t.Chdir(t.TempDir())
	fake := cftest.NewOAuthFake()
	fake.AddAccount("account-a", "Same name").AddZone("example.com")
	fake.AddAccount("account-b", "Same name").AddZone("shop.example.com")
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		// The fake issues lower-case tokens; a test can store one with capitals.
		if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			r.Header.Set("Authorization", "Bearer "+strings.ToLower(token))
		}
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
		for k, vs := range rec.Header() {
			w.Header()[k] = vs
		}
		w.WriteHeader(rec.Code)
		if _, err := w.Write(rec.Body.Bytes()); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	mem := &discoveryMemory{Memory: credtest.NewMemory()}
	dir := t.TempDir()
	oldRT, oldSession, oldBrowser := cloudflareRuntimeProvider, cloudflareSessionProvider, cloudflareBrowserOpener
	t.Cleanup(func() {
		cloudflareRuntimeProvider = oldRT
		cloudflareSessionProvider = oldSession
		cloudflareBrowserOpener = oldBrowser
	})
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		return cloudflareRuntime{ClientID: "000000000000000000000000000000d4", Namespace: "kedgr-discovery-test", AuthorizeURL: srv.URL + "/oauth2/auth", TokenURL: srv.URL + "/oauth2/token", RevokeURL: srv.URL + "/oauth2/revoke", CallbackURL: "http://127.0.0.1:0/oauth/callback", APIBase: srv.URL + "/client/v4", StateDir: dir, SessionStore: func(string) (credstore.Store, error) { return mem, nil }}, nil
	}
	cloudflareSessionProvider = cloudflareSession
	cloudflareBrowserOpener = func(context.Context, string) error {
		t.Error("discovery opened a browser")
		return errors.New("unexpected browser")
	}
	if signedIn {
		mgr, err := cloudflareSession()
		if err != nil {
			t.Fatal(err)
		}
		scopes, _ := cfoauth.ProfileScopes("discovery")
		_, err = mgr.Login(context.Background(), cfoauth.Authorization{Scopes: scopes, Start: func(link string) error { return discoveryCompleteLogin(link, fake, scopes) }})
		if err != nil {
			t.Fatal("fixture login failed")
		}
	}
	return fake, mem
}

func discoveryCompleteLogin(link string, fake *cftest.OAuthFake, scopes []string) error {
	const clientID = "000000000000000000000000000000d4"
	return completeFakeStartURL(link, fake, clientID, scopes, "account-a", "account-b")
}

func TestCloudflareDiscoveryUsesIsolatedAPIBase(t *testing.T) {
	fake, _ := discoveryCLI(t, true)
	var otherCalls atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { otherCalls.Add(1); w.WriteHeader(403) }))
	defer other.Close()
	t.Setenv(cloudflareURLEnv, other.URL+"/client/v4")
	code, out, errs := runCLI("cloudflare", "accounts", "--json")
	if code != 0 || errs != "" || !strings.Contains(out, "account-a") {
		t.Fatalf("isolated discovery: exit=%d out=%q err=%q", code, out, errs)
	}
	var result map[string]json.RawMessage
	if json.Unmarshal([]byte(out), &result) != nil || len(result) != 1 || result["accounts"] == nil {
		t.Fatalf("unexpected accounts JSON shape: %q", out)
	}
	if otherCalls.Load() != 0 {
		t.Fatal("OAuth credential reached manual API override")
	}
	calls := fake.Calls()
	if calls[len(calls)-1].Operation != "accounts_list" {
		t.Fatal("validated runtime was not used")
	}
}

func TestCloudflareZoneAccountIDUsesProviderValidation(t *testing.T) {
	for _, candidate := range []struct{ name, id string }{
		{"characters", "Account_42-Z"},
		{"length-128", strings.Repeat("a", 128)},
		{"length-129", strings.Repeat("a", 129)},
		{"length-130", strings.Repeat("a", 130)},
		{"empty", ""}, {"slash", "bad/id"}, {"dot", "bad.id"},
		{"space", "bad id"}, {"unicode", "account-é"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			fake, _ := discoveryCLI(t, true)
			accepted := cloudflare.ValidResourceID(candidate.id)
			if accepted {
				fake.AddAccount(candidate.id, "Selected account").AddZone("example.test")
				scopes, _ := cfoauth.ProfileScopes("discovery")
				fake.Configure(cftest.OAuthConfig{ClientID: "000000000000000000000000000000d4", GrantID: "grant-cli", RedirectURI: "http://127.0.0.1:8976/oauth/callback", Scopes: scopes, Accounts: []string{candidate.id}})
			}
			before := len(fake.Calls())
			code, out, errs := runCLI("cloudflare", "zones", "--account-id", candidate.id, "--json")
			if !accepted {
				if code != 2 || out != "" || len(fake.Calls()) != before {
					t.Fatalf("provider-rejected ID reached discovery: exit=%d stdout=%q stderr=%q", code, out, errs)
				}
				return
			}
			if code != 0 || errs != "" {
				t.Fatalf("provider-accepted ID rejected: exit=%d stderr=%q", code, errs)
			}
			var result cloudflareZonesResult
			if json.Unmarshal([]byte(out), &result) != nil || len(result.Accounts) != 1 || result.Accounts[0].ID != candidate.id || len(result.Zones) != 1 || result.Zones[0].AccountID != candidate.id {
				t.Fatalf("wrong account inventory: %q", out)
			}
			calls := fake.Calls()[before:]
			if len(calls) != 2 || calls[0].Operation != "accounts_list" || calls[1].Operation != "zones_list" || calls[1].AccountID != candidate.id || calls[1].Status != 200 {
				t.Fatalf("wrong discovery targets: %+v", calls)
			}
		})
	}
}

func TestCloudflareCommandsRefreshBeforeDiscovery(t *testing.T) {
	for _, cmd := range []string{"accounts", "zones"} {
		for _, expired := range []bool{false, true} {
			t.Run(cmd+"/"+map[bool]string{false: "fresh", true: "expired"}[expired], func(t *testing.T) {
				fake, mem := discoveryCLI(t, true)
				if expired {
					mem.expire(t)
				}
				before := len(fake.Calls())
				code, out, errs := runCLI("cloudflare", cmd, "--json")
				if code != 0 || errs != "" || !strings.Contains(out, "account-a") {
					t.Fatalf("discovery exit=%d out=%q err=%q", code, out, errs)
				}
				calls := fake.Calls()[before:]
				refreshes := 0
				for i, call := range calls {
					if call.Operation == "refresh" {
						refreshes++
						if i != 0 {
							t.Fatal("discovery preceded refresh")
						}
					}
					if call.Operation == "authorize" || call.Operation == "exchange" {
						t.Fatal("discovery authorized again")
					}
				}
				want := 0
				if expired {
					want = 1
				}
				if refreshes != want {
					t.Fatalf("refreshes=%d want=%d", refreshes, want)
				}
			})
		}
	}
}

func TestCloudflareDiscoveryRefusesRedirects(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls.Add(1); w.WriteHeader(403) }))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-discovery-token" {
			t.Error("missing first request credential")
		}
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()
	c := cloudflareAPIClient(cloudflareRuntime{APIBase: origin.URL}, "synthetic-discovery-token")
	if c.HTTP == nil || c.HTTP.Timeout <= 0 {
		t.Error("API client is unbounded")
	}
	if _, err := c.Accounts(context.Background()); err == nil {
		t.Fatal("redirect accepted")
	}
	if targetCalls.Load() != 0 {
		t.Fatal("redirect target received a second request")
	}
}

func TestCloudflareDiscoveryUsageAndAuthentication(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	for _, args := range [][]string{{"accounts", "extra"}, {"accounts", "--", "x"}, {"accounts", "--account-id", "a"}, {"zones", "--account-id", "bad/id"}, {"zones", "--account-id", ""}, {"zones", "--json", "extra"}, {"accounts", "--help"}, {"zones", "--help"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			old := cloudflareRuntimeProvider
			t.Cleanup(func() { cloudflareRuntimeProvider = old })
			cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
				t.Error("usage reached runtime")
				return cloudflareRuntime{}, errors.New("unexpected runtime")
			}
			code, _, _ := runCLI(append([]string{"cloudflare"}, args...)...)
			want := 2
			if args[len(args)-1] == "--help" {
				want = 0
			}
			if code != want {
				t.Fatalf("exit=%d want=%d", code, want)
			}
		})
	}
	fake, _ := discoveryCLI(t, false)
	for _, cmd := range []string{"accounts", "zones"} {
		code, out, errs := runCLI("cloudflare", cmd, "--json")
		if code != 1 || out != "" || !strings.Contains(errs, "kedgr cloudflare login") {
			t.Fatalf("signed out: %d %q %q", code, out, errs)
		}
	}
	if len(fake.Calls()) != 0 {
		t.Fatal("signed-out discovery contacted provider")
	}
}

func TestCloudflareDiscoveryJSONAndFailures(t *testing.T) {
	t.Run("shape-and-filter", func(t *testing.T) {
		fake, _ := discoveryCLI(t, true)
		code, out, errs := runCLI("cloudflare", "zones", "--account-id", "account-b", "--json")
		if code != 0 || errs != "" {
			t.Fatalf("%d %q", code, errs)
		}
		var result struct {
			Accounts []struct{ ID, Name string }
			Zones    []struct {
				AccountID        string `json:"account_id"`
				ID, Name, Status string
			}
		}
		if json.Unmarshal([]byte(out), &result) != nil || len(result.Accounts) != 1 || result.Accounts[0].ID != "account-b" || len(result.Zones) != 1 || result.Zones[0].Name != "shop.example.com" || result.Zones[0].AccountID != "account-b" {
			t.Fatalf("unexpected JSON %q", out)
		}
		var wire map[string]json.RawMessage
		if json.Unmarshal([]byte(out), &wire) != nil || len(wire) != 2 || wire["accounts"] == nil || wire["zones"] == nil {
			t.Fatalf("unexpected zone JSON shape: %q", out)
		}
		for _, call := range fake.Calls() {
			if call.Operation == "zones_list" && call.AccountID != "account-b" {
				t.Fatal("wrong zone target")
			}
		}
		code, out, errs = runCLI("cloudflare", "zones", "--account-id", "missing", "--json")
		if code != 1 || out != "" || !strings.Contains(errs, "not accessible") {
			t.Fatalf("missing account: %d %q %q", code, out, errs)
		}
	})
	for _, mode := range []string{"refused", "outage"} {
		t.Run(mode, func(t *testing.T) {
			fake, mem := discoveryCLI(t, true)
			mem.expire(t)
			if mode == "refused" {
				fake.Configure(cftest.OAuthConfig{ClientID: "000000000000000000000000000000d4", GrantID: "grant-cli", Revoked: true})
			} else {
				fake.SetFault(cftest.OAuthFault{Operation: "refresh", Phase: "before", Mode: "status", Status: 503})
			}
			before := len(fake.Calls())
			code, out, errs := runCLI("cloudflare", "accounts", "--json")
			want := "unavailable"
			if mode == "refused" {
				want = "kedgr cloudflare login"
			}
			if code != 1 || out != "" || !strings.Contains(errs, want) {
				t.Fatalf("%s: %d %q %q", mode, code, out, errs)
			}
			for _, call := range fake.Calls()[before:] {
				if call.Operation != "refresh" {
					t.Fatal("discovery ran after failed refresh")
				}
			}
		})
	}
}

func TestCloudflareLoginReportsDiscoveryCount(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		t.Run(map[bool]string{false: "available", true: "unavailable"}[unavailable], func(t *testing.T) {
			fake, mem := discoveryCLI(t, false)
			if unavailable {
				fake.SetFault(cftest.OAuthFault{Operation: "accounts_list", Phase: "before", Mode: "status", Status: 503})
			}
			scopes, _ := cfoauth.ProfileScopes("discovery")
			var once sync.Once
			done := make(chan error, 1)
			var out bytes.Buffer
			errs := &lineNotifyWriter{onWrite: func(s string) {
				if link := extractLocalStartURL(s); link != "" {
					once.Do(func() { go func() { done <- discoveryCompleteLogin(link, fake, scopes) }() })
				}
			}}
			code := runCloudflare([]string{"login", "--no-browser", "--permissions", "discovery", "--json"}, &out, errs)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var result cloudflareLoginResult
			if code != 0 || json.Unmarshal(out.Bytes(), &result) != nil || !result.Persistent || mem.Len() != 1 || result.State != cfoauth.StateSignedIn || result.Storage != mem.Name() || result.ExpiresAt == nil || !slices.Equal(result.Granted, scopes) || len(result.Missing) != 0 {
				t.Fatalf("login not saved: %d %q", code, out.String())
			}
			if unavailable {
				if result.AccountCount != nil || !strings.Contains(errs.String(), "account discovery is unavailable") {
					t.Fatalf("discovery failure misreported: %q %q", out.String(), errs.String())
				}
			} else if result.AccountCount == nil || *result.AccountCount != 2 {
				t.Fatalf("missing account count: %q", out.String())
			}
		})
	}
}

func TestCloudflareDiscoveryHelp(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	for _, command := range []string{"accounts", "zones"} {
		t.Run(command, func(t *testing.T) {
			code, out, errs := runCLI("help", "cloudflare", command)
			if code != 0 || errs != "" {
				t.Fatalf("help exit=%d err=%q", code, errs)
			}
			checkGolden(t, filepath.Join("testdata", "help-cloudflare-"+command+".golden"), out, *updateGolden)
		})
	}
}

func TestCloudflareDiscoveryRefusesPartialZones(t *testing.T) {
	for _, mode := range []string{"foreign_account", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			fake, _ := discoveryCLI(t, true)
			fake.SetFault(cftest.OAuthFault{Operation: "zones_list", AccountID: "account-b", Phase: "after", Mode: mode})
			code, out, errs := runCLI("cloudflare", "zones", "--json")
			if code != 1 || out != "" || !strings.Contains(errs, "zone discovery is unavailable") {
				t.Fatalf("partial inventory accepted: %d %q %q", code, out, errs)
			}
			calls := fake.Calls()
			last := calls[len(calls)-1]
			if last.Operation != "zones_list" || last.AccountID != "account-b" || last.Status != 200 {
				t.Fatalf("wrong malformed inventory target or status: %+v", last)
			}
		})
	}
}

func TestCloudflareZonesRefusesRepeatedZoneID(t *testing.T) {
	const repeatedZoneID = "00000000000000000000000000aabb01"
	fake, _ := discoveryCLIChange(t, true, func(r *http.Request, body map[string]any) {
		if r.URL.Path != "/client/v4/zones" {
			return
		}
		rows, _ := body["result"].([]any)
		for _, row := range rows {
			row.(map[string]any)["id"] = repeatedZoneID
		}
	})
	code, out, errs := runCLI("cloudflare", "zones", "--json")
	if code != 1 || out != "" || !strings.Contains(errs, "zone discovery is unavailable") {
		t.Fatalf("repeated zone ID accepted: %d %q %q", code, out, errs)
	}
	var sawA, sawB bool
	for _, call := range fake.Calls() {
		if call.Operation == "zones_list" && call.AccountID == "account-a" {
			sawA = true
		}
		if call.Operation == "zones_list" && call.AccountID == "account-b" {
			sawB = true
		}
	}
	if !sawA || !sawB {
		t.Fatalf("expected zones_list for both accounts; calls=%v", fake.Calls())
	}
}

// A member of a shared account chooses its name, and the provider could echo a credential in any displayed string.
func TestCloudflareDiscoveryFiltersProviderText(t *testing.T) {
	const hostile = "Acme\x1b]0;x\x07\nAccount"
	var access, refresh string
	fake, mem := discoveryCLIChange(t, true, func(r *http.Request, body map[string]any) {
		rows, _ := body["result"].([]any)
		for _, item := range rows {
			row := item.(map[string]any)
			switch {
			case r.URL.Path == "/client/v4/zones":
				if r.URL.Query().Get("account.id") == "account-a" {
					row["id"] = access
				}
				row["name"] = access + ".example.com"
				row["status"] = "active\x1b[2J " + access + " " + refresh
			case row["id"] == "account-a":
				row["name"] = hostile
			case row["id"] == "account-b":
				row["name"] = "Copy " + access + " " + refresh
			}
		}
	})
	raw, err := mem.Get(mem.key)
	if err != nil {
		t.Fatal("read test session")
	}
	var session map[string]any
	if json.Unmarshal([]byte(raw), &session) != nil {
		t.Fatal("decode test session")
	}
	// Capitals, because a zone name is lower-cased before it is shown.
	for key, token := range map[string]*string{"a": &access, "r": &refresh} {
		stored, _ := session[key].(string)
		if !strings.HasPrefix(stored, "fake-") {
			t.Fatal("unexpected test session")
		}
		*token = "FaKe-" + strings.TrimPrefix(stored, "fake-")
		session[key] = *token
	}
	b, err := json.Marshal(session)
	if err != nil || mem.Set(mem.key, string(b)) != nil {
		t.Fatal("store test session")
	}
	fake.AddAccount(access, "Token account").AddZone("token.example.org")
	scopes, _ := cfoauth.ProfileScopes("discovery")
	// The login granted two accounts, so grant the third to the same session.
	fake.Configure(cftest.OAuthConfig{ClientID: "000000000000000000000000000000d4", GrantID: "grant-cli", Scopes: scopes, Accounts: []string{"account-a", "account-b", access}})

	run := func(t *testing.T, args ...string) string {
		t.Helper()
		code, out, errs := runCLI(append([]string{"cloudflare"}, args...)...)
		if code != 0 || errs != "" {
			t.Fatalf("exit=%d err=%q", code, errs)
		}
		for _, secret := range []string{access, refresh} {
			if strings.Contains(strings.ToLower(out), strings.ToLower(secret)) {
				t.Errorf("output holds a session token:\n%q", out)
			}
		}
		if strings.ContainsAny(out, "\x1b\x07") {
			t.Errorf("output holds a control character:\n%q", out)
		}
		return out
	}

	const accountLines = `Account  account-a  Acme\x1b]0;x\x07 Account` + "\n"
	const copyLine = "Account  account-b  Copy [redacted] [redacted]\n"
	for _, command := range []string{"accounts", "zones"} {
		t.Run(command+" text", func(t *testing.T) {
			out := run(t, command)
			want := []string{"Account  [redacted]  Token account\n", accountLines, copyLine}
			if command == "zones" {
				const zoneEnd = `  [redacted].example.com  active\x1b[2J [redacted] [redacted]` + "\n"
				// The zones still group under an account whose ID was hidden.
				want = append(want, "Account  [redacted]  Token account\n  Zone   ", "  Zone   [redacted]"+zoneEnd)
			}
			for _, line := range want {
				if !strings.Contains(out, line) {
					t.Errorf("output lacks %q:\n%q", line, out)
				}
			}
		})
		t.Run(command+" json", func(t *testing.T) {
			var got cloudflareZonesResult
			if err := json.Unmarshal([]byte(run(t, command, "--json")), &got); err != nil {
				t.Fatal(err)
			}
			// A script gets the name as it is, apart from the tokens.
			want := []cloudflareDiscoveryAccount{{ID: "[redacted]", Name: "Token account"}, {ID: "account-a", Name: hostile}, {ID: "account-b", Name: "Copy [redacted] [redacted]"}}
			if !slices.Equal(got.Accounts, want) {
				t.Errorf("accounts=%q want %q", got.Accounts, want)
			}
			if command == "accounts" {
				return
			}
			if len(got.Zones) != 3 {
				t.Fatalf("zones=%q", got.Zones)
			}
			if got.Zones[0].AccountID != "[redacted]" || got.Zones[1].AccountID != "account-a" || got.Zones[1].ID != "[redacted]" {
				t.Errorf("zone IDs=%q", got.Zones)
			}
			for _, z := range got.Zones {
				if z.Name != "[redacted].example.com" || z.Status != "active\x1b[2J [redacted] [redacted]" {
					t.Errorf("zone=%q", z)
				}
			}
		})
	}
}
