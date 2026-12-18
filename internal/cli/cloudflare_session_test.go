package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

func TestMCPNeverOpensCloudflareSession(t *testing.T) {
	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
	})

	var runtimeCalls, sessionCalls atomic.Int32
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		runtimeCalls.Add(1)
		return cloudflareRuntime{}, credstore.ErrUnavailable
	}
	cloudflareSessionProvider = func() (*cfoauth.Manager, error) {
		sessionCalls.Add(1)
		return nil, credstore.ErrUnavailable
	}

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	t.Setenv(agentclient.ConfigEnv, cfg)
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Setenv("KEDGR_MCP_MISSING_TOKEN", "")
	if err := agentclient.WriteConfig(cfg, agentclient.Config{
		Projects: map[string]agentclient.Project{
			"demo": {
				Environments: map[string]agentclient.Environment{
					"dev": {URL: "http://127.0.0.1:1", TokenEnv: "KEDGR_MCP_MISSING_TOKEN"},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	code, _, errs := runCLI("mcp", "-e", "dev", "--project", "demo", "--config", cfg)
	if code == 0 {
		t.Fatalf("expected mcp to fail with missing agent credential, got exit 0")
	}
	if !strings.Contains(errs, "KEDGR_MCP_MISSING_TOKEN") && errs == "" {
		t.Fatalf("unexpected mcp stderr %q", errs)
	}
	if n := runtimeCalls.Load(); n != 0 {
		t.Fatalf("mcp called cloudflareRuntimeProvider %d times, want 0", n)
	}
	if n := sessionCalls.Load(); n != 0 {
		t.Fatalf("mcp called cloudflareSessionProvider %d times, want 0", n)
	}
}

func TestCloudflareStatusAndLogoutCLI(t *testing.T) {
	fake := cftest.NewOAuthFake()
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	const clientID = "000000000000000000000000000000c5"
	mem := credtest.NewMemory()
	stateDir := t.TempDir()

	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
	})
	var seenService string
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		return cloudflareRuntime{
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     srv.URL + "/oauth2/token",
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			APIBase:      srv.URL + "/client/v4",
			StateDir:     stateDir,
			ClientID:     clientID,
			Namespace:    "kedgr-cloudflare-e2e-" + clientID,
			SessionStore: func(service string) (credstore.Store, error) {
				seenService = service
				return mem, nil
			},
		}, nil
	}
	cloudflareSessionProvider = cloudflareSession

	// 1. Bare status stays local even when KEDGR_ENV is set, and reports signed_out cleanly.
	t.Setenv("KEDGR_ENV", "prod")
	code, out, errs := runCLI("cloudflare", "status", "--json")
	if code != 0 || errs != "" {
		t.Fatalf("signed-out status: exit %d stdout %q stderr %q", code, out, errs)
	}
	if seenService == credstore.Service || !strings.Contains(seenService, clientID) {
		t.Fatalf("unexpected credential service %q", seenService)
	}
	var st cloudflareLoginResult
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("decode status JSON %q: %v", out, err)
	}
	if st.State != cfoauth.StateSignedOut || st.Persistent {
		t.Fatalf("signed-out status = %+v", st)
	}

	// 2. Headless login persists into the store and reports signed_in + persistent=true.
	scopes := []string{
		cfoauth.ScopeAccountSettingsRead,
		cfoauth.ScopeZoneRead,
		cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite,
		cfoauth.ScopeDNSWrite,
		cfoauth.ScopeOfflineAccess,
	}
	var loginOut bytes.Buffer
	var triggerOnce sync.Once
	simErr := make(chan error, 1)
	loginErr := &lineNotifyWriter{
		onWrite: func(s string) {
			if link := extractLocalStartURL(s); link != "" {
				triggerOnce.Do(func() {
					go func() {
						simErr <- completeFakeStartURL(link, fake, clientID, scopes)
					}()
				})
			}
		},
	}
	code = runCloudflare([]string{"login", "--no-browser", "--json"}, &loginOut, loginErr)
	if code != 0 {
		t.Fatalf("login exit %d stdout %q stderr %q", code, loginOut.String(), loginErr.String())
	}
	if err := <-simErr; err != nil {
		t.Fatalf("login simulation: %v", err)
	}
	var loginRes cloudflareLoginResult
	if err := json.Unmarshal(loginOut.Bytes(), &loginRes); err != nil {
		t.Fatalf("decode login JSON %q: %v", loginOut.String(), err)
	}
	if loginRes.State != cfoauth.StateSignedIn || !loginRes.Persistent || loginRes.Storage != mem.Name() {
		t.Fatalf("persistent login result = %+v", loginRes)
	}

	// 3. Status now reports signed_in without refreshing.
	callsBeforeStatus := len(fake.Calls())
	code, out, errs = runCLI("cloudflare", "status")
	if code != 0 || errs != "" || !strings.Contains(out, "Signed in") || !strings.Contains(out, mem.Name()) {
		t.Fatalf("signed-in status: exit %d stdout %q stderr %q", code, out, errs)
	}
	if len(fake.Calls()) != callsBeforeStatus {
		t.Fatalf("status made provider calls: %+v", fake.Calls()[callsBeforeStatus:])
	}

	// 4. Default logout removes local session without calling provider revoke.
	callsBeforeLogout := len(fake.Calls())
	code, out, errs = runCLI("cloudflare", "logout", "--json")
	if code != 0 || errs != "" {
		t.Fatalf("logout: exit %d stdout %q stderr %q", code, out, errs)
	}
	if len(fake.Calls()) != callsBeforeLogout {
		t.Fatalf("default logout made provider calls: %+v", fake.Calls()[callsBeforeLogout:])
	}
	var lo cloudflareLogoutResult
	if err := json.Unmarshal([]byte(out), &lo); err != nil {
		t.Fatalf("decode logout JSON %q: %v", out, err)
	}
	if !lo.LocalRemoved || lo.RevokeRequested || lo.Revoked {
		t.Fatalf("default logout result = %+v", lo)
	}

	// 4b. Re-login and test explicit --revoke with provider failure: local still removed, exit 1, distinct fields.
	var loginOut2 bytes.Buffer
	var triggerOnce2 sync.Once
	simErr2 := make(chan error, 1)
	loginErr2 := &lineNotifyWriter{
		onWrite: func(s string) {
			if link := extractLocalStartURL(s); link != "" {
				triggerOnce2.Do(func() {
					go func() {
						simErr2 <- completeFakeStartURL(link, fake, clientID, scopes)
					}()
				})
			}
		},
	}
	code = runCloudflare([]string{"login", "--no-browser", "--json"}, &loginOut2, loginErr2)
	if code != 0 || <-simErr2 != nil {
		t.Fatalf("re-login failed: code=%d", code)
	}
	fake.SetFault(cftest.OAuthFault{Operation: "revoke", Phase: "before", Mode: "status", Status: 503})
	code, out, errs = runCLI("cloudflare", "logout", "--revoke", "--json")
	if code != 1 {
		t.Fatalf("failed revoke logout: exit %d stdout %q stderr %q", code, out, errs)
	}
	var loRevFail cloudflareLogoutResult
	if err := json.Unmarshal([]byte(out), &loRevFail); err != nil {
		t.Fatalf("decode revoke-fail logout JSON %q: %v", out, err)
	}
	if !loRevFail.LocalRemoved || !loRevFail.RevokeRequested || loRevFail.Revoked {
		t.Fatalf("failed revoke logout result = %+v", loRevFail)
	}
	if mem.Len() != 0 {
		t.Fatalf("local store still holds session after failed provider revocation")
	}

	// 5. Usage errors on status and logout return exit 2 without opening a session.
	var usageCalls atomic.Int32
	cloudflareSessionProvider = func() (*cfoauth.Manager, error) {
		usageCalls.Add(1)
		return nil, credstore.ErrUnavailable
	}
	for _, args := range [][]string{
		{"cloudflare", "status", "extra"},
		{"cloudflare", "status", "--"},
		{"cloudflare", "status", "--bogus"},
		{"cloudflare", "logout", "extra"},
		{"cloudflare", "logout", "--"},
		{"cloudflare", "logout", "--bogus"},
	} {
		code, out, errs = runCLI(args...)
		if code != 2 || out != "" || !strings.Contains(errs, "usage: kedgr cloudflare") {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, out, errs)
		}
	}
	if usageCalls.Load() != 0 {
		t.Fatalf("usage errors opened session %d times", usageCalls.Load())
	}
}

func TestCloudflareLogoutRevokeOnlyWhenProviderSucceeds(t *testing.T) {
	var revokeCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/revoke" {
			revokeCalls.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	const clientID = "000000000000000000000000000000f6"
	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
	})
	cloudflareSessionProvider = cloudflareSession

	makeRuntime := func(t *testing.T, store credstore.Store) {
		t.Helper()
		dir := t.TempDir()
		cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
			return cloudflareRuntime{
				AuthorizeURL: srv.URL + "/oauth2/auth",
				TokenURL:     srv.URL + "/oauth2/token",
				RevokeURL:    srv.URL + "/oauth2/revoke",
				CallbackURL:  "http://127.0.0.1:0/oauth/callback",
				APIBase:      srv.URL + "/client/v4",
				StateDir:     dir,
				ClientID:     clientID,
				Namespace:    "kedgr-cloudflare-e2e-" + clientID,
				SessionStore: func(string) (credstore.Store, error) { return store, nil },
			}, nil
		}
	}

	cases := []struct {
		name     string
		setup    func(t *testing.T) credstore.Store
		wantCode int
	}{
		{
			name:     "disabled-storage",
			setup:    func(t *testing.T) credstore.Store { return credstore.None() },
			wantCode: 0,
		},
		{
			name:     "no-saved-session",
			setup:    func(t *testing.T) credstore.Store { return credtest.NewMemory() },
			wantCode: 0,
		},
		{
			name: "unreadable-session",
			setup: func(t *testing.T) credstore.Store {
				m := credtest.NewMemory()
				if err := m.Set(credstore.Key{
					URL:         "https://dash.cloudflare.com",
					Project:     "cloudflare",
					Environment: "operator",
					Variable:    "oauth-session",
				}, `{"v":999,"corrupt":true}`); err != nil {
					t.Fatal(err)
				}
				return m
			},
			wantCode: 1,
		},
		{
			name: "failed-lookup",
			setup: func(t *testing.T) credstore.Store {
				return &failingGetStore{Memory: credtest.NewMemory(), getErr: credstore.ErrUnavailable}
			},
			wantCode: 1,
		},
	}

	for _, tc := range cases {
		for _, asJSON := range []bool{true, false} {
			mode := "text"
			args := []string{"cloudflare", "logout", "--revoke"}
			if asJSON {
				mode = "json"
				args = append(args, "--json")
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				revokeCalls.Store(0)
				makeRuntime(t, tc.setup(t))
				code, out, errs := runCLI(args...)
				if code != tc.wantCode {
					t.Fatalf("exit %d, want %d; stdout=%q stderr=%q", code, tc.wantCode, out, errs)
				}
				if revokeCalls.Load() != 0 {
					t.Fatalf("unexpected provider revoke calls: %d", revokeCalls.Load())
				}
				if asJSON {
					var res cloudflareLogoutResult
					if err := json.Unmarshal([]byte(out), &res); err != nil {
						t.Fatalf("decode JSON %q: %v", out, err)
					}
					if res.Revoked {
						t.Fatalf("reported revoked=true without provider revocation: %+v", res)
					}
				} else {
					if strings.Contains(out, "refresh grant revoked") {
						t.Fatalf("text output falsely claimed grant revoked: %q", out)
					}
				}
			})
		}
	}
}

type failingGetStore struct {
	*credtest.Memory
	getErr error
}

func (s *failingGetStore) Get(k credstore.Key) (string, error) {
	if s.getErr != nil {
		return "", s.getErr
	}
	return s.Memory.Get(k)
}

func TestCloudflareStatusDistinguishesRenewableAndExpiredSessions(t *testing.T) {
	var providerCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	const clientID = "000000000000000000000000000000c8"
	sessionKey := credstore.Key{
		URL:         "https://dash.cloudflare.com",
		Project:     "cloudflare",
		Environment: "operator",
		Variable:    "oauth-session",
	}

	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
	})
	cloudflareSessionProvider = cloudflareSession

	pastIssued := time.Now().UTC().Add(-2 * time.Hour).Unix()
	pastExpired := time.Now().UTC().Add(-time.Hour).Unix()

	cases := []struct {
		name           string
		refreshToken   string
		wantState      string
		wantHeading    string
		wantExpiryLine string
	}{
		{
			name:           "lapsed-access-with-refresh-token",
			refreshToken:   "refresh-still-saved",
			wantState:      cfoauth.StateSignedIn,
			wantHeading:    "Signed in",
			wantExpiryLine: "Access token  Expired (renews on next use)",
		},
		{
			name:           "lapsed-access-without-refresh-token",
			refreshToken:   "",
			wantState:      cfoauth.StateExpired,
			wantHeading:    "Expired",
			wantExpiryLine: "Access token  Expired\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mem := credtest.NewMemory()
			wire := map[string]any{
				"v": 1,
				"c": clientID,
				"a": "access-lapsed",
				"s": []string{cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeOfflineAccess},
				"i": pastIssued,
				"e": pastExpired,
			}
			if tc.refreshToken != "" {
				wire["r"] = tc.refreshToken
			}
			raw, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			if err := mem.Set(sessionKey, string(raw)); err != nil {
				t.Fatal(err)
			}

			stateDir := t.TempDir()
			cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
				return cloudflareRuntime{
					AuthorizeURL: srv.URL + "/oauth2/auth",
					TokenURL:     srv.URL + "/oauth2/token",
					RevokeURL:    srv.URL + "/oauth2/revoke",
					CallbackURL:  "http://127.0.0.1:0/oauth/callback",
					APIBase:      srv.URL + "/client/v4",
					StateDir:     stateDir,
					ClientID:     clientID,
					Namespace:    "kedgr-cloudflare-e2e-" + clientID,
					SessionStore: func(string) (credstore.Store, error) { return mem, nil },
				}, nil
			}

			// Text output
			code, out, errs := runCLI("cloudflare", "status")
			if code != 0 || errs != "" {
				t.Fatalf("status text: exit %d stdout=%q stderr=%q", code, out, errs)
			}
			firstLine, _, _ := strings.Cut(out, "\n")
			if firstLine != tc.wantHeading {
				t.Fatalf("status heading = %q, want %q (full stdout=%q)", firstLine, tc.wantHeading, out)
			}
			if !strings.Contains(out, tc.wantExpiryLine) {
				t.Fatalf("status text missing %q in:\n%s", tc.wantExpiryLine, out)
			}

			// JSON output
			code, jout, jerrs := runCLI("cloudflare", "status", "--json")
			if code != 0 || jerrs != "" {
				t.Fatalf("status json: exit %d stdout=%q stderr=%q", code, jout, jerrs)
			}
			var res cloudflareLoginResult
			if err := json.Unmarshal([]byte(jout), &res); err != nil {
				t.Fatalf("decode status JSON %q: %v", jout, err)
			}
			if res.State != tc.wantState || !res.Persistent {
				t.Fatalf("status JSON = %+v, want state=%q persistent=true", res, tc.wantState)
			}
		})
	}
	if n := providerCalls.Load(); n != 0 {
		t.Fatalf("status made %d provider calls, want 0", n)
	}
}
