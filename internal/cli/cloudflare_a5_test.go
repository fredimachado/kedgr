package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

func TestCloudflareLocalCommandsNeedNoProject(t *testing.T) {
	emptyDir := t.TempDir()
	t.Chdir(emptyDir)
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing-config.json"))
	t.Setenv(agentclient.EnvironmentEnv, "nonexistent-env-sentinel")

	fake := cftest.NewOAuthFake()
	fake.AddAccount("acct-local-1", "Local Account").AddZone("local.example.com")
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	const clientID = "000000000000000000000000000000a5"
	mem := credtest.NewMemory()
	stateDir := t.TempDir()
	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
	})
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
	cloudflareSessionProvider = cloudflareSession

	scopes := []string{
		cfoauth.ScopeAccountSettingsRead,
		cfoauth.ScopeZoneRead,
		cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite,
		cfoauth.ScopeDNSWrite,
		cfoauth.ScopeOfflineAccess,
	}

	// 1. login
	var loginOut bytes.Buffer
	var triggerOnce sync.Once
	simErr := make(chan error, 1)
	loginErr := &lineNotifyWriter{
		onWrite: func(s string) {
			if link := extractLocalStartURL(s); link != "" {
				triggerOnce.Do(func() {
					go func() {
						u, err := url.Parse(link)
						if err != nil {
							simErr <- err
							return
						}
						fake.Configure(cftest.OAuthConfig{
							ClientID:    clientID,
							GrantID:     "grant-a5-local",
							RedirectURI: "http://" + u.Host + "/oauth/callback",
							Scopes:      scopes,
							ExpiresIn:   3600,
							Accounts:    []string{"acct-local-1"},
						})
						hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
						r1, err := hc.Get(link)
						if err != nil {
							simErr <- err
							return
						}
						r1.Body.Close()
						r2, err := hc.Get(r1.Header.Get("Location"))
						if err != nil {
							simErr <- err
							return
						}
						r2.Body.Close()
						r3, err := hc.Get(r2.Header.Get("Location"))
						if err != nil {
							simErr <- err
							return
						}
						r3.Body.Close()
						simErr <- nil
					}()
				})
			}
		},
	}
	if code := Run([]string{"cloudflare", "login", "--no-browser", "--json"}, &loginOut, loginErr); code != 0 {
		t.Fatalf("login in empty dir failed: exit %d stdout=%q stderr=%q", code, loginOut.String(), loginErr.String())
	}
	if err := <-simErr; err != nil {
		t.Fatalf("login redirect sim: %v", err)
	}

	// 2. status, 3. accounts, 4. zones, 5. logout
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"status", []string{"cloudflare", "status", "--json"}, `"signed_in"`},
		{"accounts", []string{"cloudflare", "accounts", "--json"}, `"acct-local-1"`},
		{"zones", []string{"cloudflare", "zones", "--json"}, `"local.example.com"`},
		{"logout", []string{"cloudflare", "logout", "--json"}, `"local_removed": true`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := runCLI(tc.args...)
			if code != 0 || errs != "" || !strings.Contains(out, tc.want) {
				t.Fatalf("%v in empty dir: exit %d stdout=%q stderr=%q, want %q", tc.args, code, out, errs, tc.want)
			}
		})
	}
}

func TestCloudflareConsentProfiles(t *testing.T) {
	const clientID = "000000000000000000000000000000a6"
	var (
		mu             sync.Mutex
		capturedScopes []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/auth":
			scopes := strings.Fields(r.URL.Query().Get("scope"))
			mu.Lock()
			capturedScopes = scopes
			mu.Unlock()
			cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
			q := cb.Query()
			q.Set("code", "code-consent")
			q.Set("state", r.URL.Query().Get("state"))
			cb.RawQuery = q.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/oauth2/token":
			mu.Lock()
			granted := strings.Join(capturedScopes, " ")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "access-consent",
				"refresh_token": "refresh-consent",
				"token_type":    "bearer",
				"expires_in":    3600,
				"scope":         granted,
			})
		}
	}))
	defer srv.Close()
	stubCloudflareRuntime(t, srv.URL, clientID)

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "default-dns",
			args: []string{"login", "--no-browser", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeAccountAPITokensWrite,
				cfoauth.ScopeArgoTunnelWrite,
				cfoauth.ScopeDNSWrite,
				cfoauth.ScopeOfflineAccess,
			},
		},
		{
			name: "explicit-dns",
			args: []string{"login", "--no-browser", "--permissions", "dns", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeAccountAPITokensWrite,
				cfoauth.ScopeArgoTunnelWrite,
				cfoauth.ScopeDNSWrite,
				cfoauth.ScopeOfflineAccess,
			},
		},
		{
			name: "narrow-tunnel",
			args: []string{"login", "--no-browser", "--permissions", "tunnel", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeAccountAPITokensWrite,
				cfoauth.ScopeArgoTunnelWrite,
				cfoauth.ScopeOfflineAccess,
			},
		},
		{
			name: "narrow-discovery",
			args: []string{"login", "--no-browser", "--permissions", "discovery", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeOfflineAccess,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			capturedScopes = nil
			mu.Unlock()
			_, _ = runCloudflareLoginWithRedirectSim(t, tc.args)
			mu.Lock()
			got := slices.Clone(capturedScopes)
			mu.Unlock()
			if !slices.Equal(got, tc.want) {
				t.Fatalf("profile %s requested scopes %v, want %v", tc.name, got, tc.want)
			}
			for _, scope := range got {
				lower := strings.ToLower(scope)
				if scope == "zone-access.write" ||
					strings.Contains(lower, "access") && scope != cfoauth.ScopeOfflineAccess ||
					strings.Contains(lower, "billing") ||
					strings.Contains(lower, "registrar") {
					t.Fatalf("profile %s requested forbidden scope %q", tc.name, scope)
				}
			}
		})
	}
}

type failingCredStore struct {
	err error
}

func (f failingCredStore) Name() string                       { return "failing-store" }
func (f failingCredStore) Get(credstore.Key) (string, error)  { return "", f.err }
func (f failingCredStore) Set(credstore.Key, string) error    { return f.err }
func (f failingCredStore) Delete(credstore.Key) (bool, error) { return false, f.err }

func TestCloudflareRedactsEveryOutput(t *testing.T) {
	const (
		clientID         = "000000000000000000000000000000a7"
		accessSentinel   = "cf-access-sentinel-901"
		refreshSentinel  = "cf-refresh-sentinel-902"
		codeSentinel     = "cf-code-sentinel-903"
		scopeSentinel    = "cf-unknown-scope-sentinel-904"
		errBodySentinel  = "cf-err-body-sentinel-905"
		browserSentinel  = "cf-browser-err-sentinel-906"
		storeErrSentinel = "cf-store-err-sentinel-907"
		urlErrSentinel   = "cf-url-err-sentinel-908"
		redirectSentinel = "cf-redirect-sentinel-909"
	)
	allSentinels := []string{
		accessSentinel,
		refreshSentinel,
		codeSentinel,
		scopeSentinel,
		errBodySentinel,
		browserSentinel,
		storeErrSentinel,
		urlErrSentinel,
		redirectSentinel,
	}

	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	assertNoLeak := func(t *testing.T, label, stdout, stderr string) {
		t.Helper()
		combined := stdout + "\n" + stderr + "\n" + logBuf.String()
		for _, s := range allSentinels {
			if strings.Contains(combined, s) {
				t.Fatalf("%s leaked sentinel %q:\nstdout=%q\nstderr=%q\nlogs=%q", label, s, stdout, stderr, logBuf.String())
			}
		}
	}

	var (
		mu             sync.Mutex
		tokenFailBody  bool
		revokeFailBody bool
		apiMode        string // "", "error", "redirect"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tf, rf, am := tokenFailBody, revokeFailBody, apiMode
		mu.Unlock()
		switch r.URL.Path {
		case "/oauth2/auth":
			cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
			q := cb.Query()
			q.Set("code", codeSentinel)
			q.Set("state", r.URL.Query().Get("state"))
			cb.RawQuery = q.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/oauth2/token":
			if tf {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"` + errBodySentinel + `"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  accessSentinel,
				"refresh_token": refreshSentinel,
				"token_type":    "bearer",
				"expires_in":    3600,
				"scope":         cfoauth.ScopeAccountSettingsRead + " " + cfoauth.ScopeZoneRead + " " + cfoauth.ScopeOfflineAccess + " " + scopeSentinel,
			})
		case "/oauth2/revoke":
			if rf {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("provider error: " + errBodySentinel))
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/client/v4/accounts":
			if am == "redirect" {
				http.Redirect(w, r, "https://evil.example/accounts?secret="+redirectSentinel, http.StatusFound)
				return
			}
			if am == "error" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"` + errBodySentinel + `"}]}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"acct-1","name":"Primary"}],"result_info":{"page":1,"per_page":20,"total_pages":1,"count":1,"total_count":1}}`))
		case "/client/v4/zones":
			if am == "redirect" {
				http.Redirect(w, r, "https://evil.example/zones?secret="+redirectSentinel, http.StatusFound)
				return
			}
			if am == "error" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"` + errBodySentinel + `"}]}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone-1","name":"example.com","status":"active","account":{"id":"acct-1","name":"Primary"}}],"result_info":{"page":1,"per_page":20,"total_pages":1,"count":1,"total_count":1}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mem := credtest.NewMemory()
	stateDir := t.TempDir()
	var currentStore credstore.Store = mem
	tokenURL := srv.URL + "/oauth2/token"

	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	prevOpener := cloudflareBrowserOpener
	prevTTY := cloudflareIsTTY
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
		cloudflareBrowserOpener = prevOpener
		cloudflareIsTTY = prevTTY
	})
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		return cloudflareRuntime{
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     tokenURL,
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			APIBase:      srv.URL + "/client/v4",
			StateDir:     stateDir,
			ClientID:     clientID,
			Namespace:    "kedgr-cloudflare-e2e-" + clientID,
			SessionStore: func(string) (credstore.Store, error) { return currentStore, nil },
		}, nil
	}
	cloudflareSessionProvider = cloudflareSession

	// 1. Happy paths (text & JSON) for all five commands with sentinels in tokens, code, and unknown scope.
	for _, jsonFlag := range [][]string{nil, {"--json"}} {
		suffix := "text"
		if len(jsonFlag) > 0 {
			suffix = "json"
		}
		out, errs := runCloudflareLoginWithRedirectSim(t, append([]string{"login", "--no-browser"}, jsonFlag...))
		assertNoLeak(t, "login-"+suffix, out, errs)

		for _, sub := range []string{"status", "accounts", "zones"} {
			args := append([]string{"cloudflare", sub}, jsonFlag...)
			code, so, se := runCLI(args...)
			if code != 0 {
				t.Fatalf("%v failed: exit %d stdout=%q stderr=%q", args, code, so, se)
			}
			assertNoLeak(t, sub+"-"+suffix, so, se)
		}
		logoutArgs := append([]string{"cloudflare", "logout", "--revoke"}, jsonFlag...)
		code, so, se := runCLI(logoutArgs...)
		if code != 0 {
			t.Fatalf("%v failed: exit %d stdout=%q stderr=%q", logoutArgs, code, so, se)
		}
		assertNoLeak(t, "logout-"+suffix, so, se)
	}

	// 2. Interactive browser launch error containing a sentinel.
	t.Setenv("CI", "")
	cloudflareIsTTY = func(any) bool { return true }
	cloudflareBrowserOpener = func(context.Context, string) error {
		return errors.New("browser command failed: " + browserSentinel)
	}
	out, errs := runCloudflareLoginWithRedirectSim(t, []string{"login"})
	assertNoLeak(t, "login-browser-launch-error", out, errs)

	// 3. Discovery API error bodies and redirect Location headers (text & JSON).
	for _, mode := range []string{"error", "redirect"} {
		mu.Lock()
		apiMode = mode
		mu.Unlock()
		for _, sub := range []string{"accounts", "zones"} {
			for _, jsonFlag := range [][]string{nil, {"--json"}} {
				args := append([]string{"cloudflare", sub}, jsonFlag...)
				code, so, se := runCLI(args...)
				if code == 0 {
					t.Fatalf("%v (%s) unexpectedly succeeded", args, mode)
				}
				assertNoLeak(t, sub+"-"+mode, so, se)
			}
		}
	}
	mu.Lock()
	apiMode = ""
	mu.Unlock()

	// 4. Revoke error body containing a sentinel (text & JSON).
	mu.Lock()
	revokeFailBody = true
	mu.Unlock()
	for _, jsonFlag := range [][]string{nil, {"--json"}} {
		args := append([]string{"cloudflare", "logout", "--revoke"}, jsonFlag...)
		code, so, se := runCLI(args...)
		if code == 0 {
			t.Fatalf("%v unexpectedly succeeded during revoke fault", args)
		}
		assertNoLeak(t, "logout-revoke-error", so, se)
		// Re-login so the second format also exercises revocation.
		if len(jsonFlag) == 0 {
			_, _ = runCloudflareLoginWithRedirectSim(t, []string{"login", "--no-browser", "--json"})
		}
	}
	mu.Lock()
	revokeFailBody = false
	mu.Unlock()

	// 5. Token endpoint error body containing a sentinel during login.
	mu.Lock()
	tokenFailBody = true
	mu.Unlock()
	runLoginExpectFail := func(t *testing.T, label string, args []string) {
		t.Helper()
		var o bytes.Buffer
		var once sync.Once
		simErr := make(chan error, 1)
		ew := &lineNotifyWriter{
			onWrite: func(s string) {
				if link := extractLocalStartURL(s); link != "" {
					once.Do(func() {
						go func() {
							hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
							r1, err := hc.Get(link)
							if err != nil {
								simErr <- err
								return
							}
							r1.Body.Close()
							r2, err := hc.Get(r1.Header.Get("Location"))
							if err != nil {
								simErr <- err
								return
							}
							r2.Body.Close()
							r3, err := hc.Get(r2.Header.Get("Location"))
							if err != nil {
								simErr <- err
								return
							}
							r3.Body.Close()
							simErr <- nil
						}()
					})
				}
			},
		}
		code := runCloudflare(args, &o, ew)
		if err := <-simErr; err != nil {
			t.Fatalf("%s redirect sim: %v", label, err)
		}
		if code == 0 {
			t.Fatalf("%s unexpectedly succeeded", label)
		}
		assertNoLeak(t, label, o.String(), ew.String())
	}
	runLoginExpectFail(t, "login-token-error-text", []string{"login", "--no-browser"})
	runLoginExpectFail(t, "login-token-error-json", []string{"login", "--no-browser", "--json"})
	mu.Lock()
	tokenFailBody = false
	mu.Unlock()

	// 6. Store backend errors containing a sentinel across all five commands.
	currentStore = failingCredStore{err: errors.New("os keyring failed: " + storeErrSentinel)}
	for _, sub := range []string{"status", "logout", "accounts", "zones"} {
		for _, jsonFlag := range [][]string{nil, {"--json"}} {
			args := append([]string{"cloudflare", sub}, jsonFlag...)
			code, so, se := runCLI(args...)
			if code == 0 {
				t.Fatalf("%v unexpectedly succeeded with failing store", args)
			}
			assertNoLeak(t, sub+"-store-error", so, se)
		}
	}
	// Login with failing store keeps session-only and must not leak the backend error sentinel.
	out, errs = runCloudflareLoginWithRedirectSim(t, []string{"login", "--no-browser"})
	assertNoLeak(t, "login-store-error-text", out, errs)
	out, errs = runCloudflareLoginWithRedirectSim(t, []string{"login", "--no-browser", "--json"})
	assertNoLeak(t, "login-store-error-json", out, errs)
	currentStore = mem

	// 7. Transport error against a closed loopback token endpoint whose URL path embeds a sentinel
	// (catches returning a raw *url.Error from OAuth HTTP calls).
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	tokenURL = "http://" + closedAddr + "/oauth2/token/" + urlErrSentinel
	runLoginExpectFail(t, "login-transport-url-error", []string{"login", "--no-browser"})
}
