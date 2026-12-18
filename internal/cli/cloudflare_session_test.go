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
