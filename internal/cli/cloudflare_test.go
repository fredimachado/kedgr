package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

type lineNotifyWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	onWrite func(string)
}

func (w *lineNotifyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	snapshot := w.buf.String()
	cb := w.onWrite
	w.mu.Unlock()
	if cb != nil {
		cb(snapshot)
	}
	return n, err
}

func (w *lineNotifyWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func extractLocalStartURL(text string) string {
	for _, field := range strings.Fields(text) {
		if strings.HasPrefix(field, "http://127.0.0.1:") && strings.Contains(field, "/oauth/start/") {
			return field
		}
	}
	return ""
}

func completeFakeStartURL(startURL string, fake *cftest.OAuthFake, clientID string, scopes []string, accounts ...string) error {
	parsed, err := url.Parse(startURL)
	if err != nil {
		return err
	}
	fake.Configure(cftest.OAuthConfig{
		ClientID:    clientID,
		GrantID:     "grant-cli",
		RedirectURI: "http://" + parsed.Host + "/oauth/callback",
		Scopes:      scopes,
		Accounts:    accounts,
	})
	hc := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	r1, err := hc.Get(startURL)
	if err != nil {
		return err
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusFound {
		return errors.New("start link did not redirect")
	}
	r2, err := hc.Get(r1.Header.Get("Location"))
	if err != nil {
		return err
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusFound {
		return errors.New("authorize endpoint did not redirect")
	}
	r3, err := hc.Get(r2.Header.Get("Location"))
	if err != nil {
		return err
	}
	r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		return errors.New("callback did not return 200")
	}
	return nil
}

func stubCloudflareRuntime(t *testing.T, srvURL, clientID string) {
	t.Helper()
	prev := cloudflareRuntimeProvider
	t.Cleanup(func() { cloudflareRuntimeProvider = prev })
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		return cloudflareRuntime{
			AuthorizeURL: srvURL + "/oauth2/auth",
			TokenURL:     srvURL + "/oauth2/token",
			RevokeURL:    srvURL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			APIBase:      srvURL + "/client/v4",
			StateDir:     t.TempDir(),
			ClientID:     clientID,
			Namespace:    "kedgr-cloudflare-test-" + clientID,
			SessionStore: func(string) (credstore.Store, error) {
				return credstore.None(), nil
			},
		}, nil
	}
}

func TestAuthorizeBrowserFailureOffersStartLink(t *testing.T) {
	t.Setenv("CI", "")
	fake := cftest.NewOAuthFake()
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	const clientID = "000000000000000000000000000000b2"
	stubCloudflareRuntime(t, srv.URL, clientID)

	prevTTY := cloudflareIsTTY
	prevOpen := cloudflareBrowserOpener
	t.Cleanup(func() {
		cloudflareIsTTY = prevTTY
		cloudflareBrowserOpener = prevOpen
	})
	cloudflareIsTTY = func(any) bool { return true }

	var launchAttempts atomic.Int32
	cloudflareBrowserOpener = func(_ context.Context, startURL string) error {
		launchAttempts.Add(1)
		if !strings.HasPrefix(startURL, "http://127.0.0.1:") || !strings.Contains(startURL, "/oauth/start/") {
			return errors.New("unexpected start URL passed to browser")
		}
		return errors.New("simulated browser failure")
	}

	scopes := []string{
		cfoauth.ScopeAccountSettingsRead,
		cfoauth.ScopeZoneRead,
		cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite,
		cfoauth.ScopeDNSWrite,
		cfoauth.ScopeOfflineAccess,
	}

	var out bytes.Buffer
	var triggerOnce sync.Once
	simErr := make(chan error, 1)
	errout := &lineNotifyWriter{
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

	code := runCloudflare([]string{"login"}, &out, errout)
	if code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errout.String())
	}
	if err := <-simErr; err != nil {
		t.Fatalf("manual start link completion failed: %v", err)
	}
	if launchAttempts.Load() != 1 {
		t.Fatalf("browser launch attempts = %d, want 1", launchAttempts.Load())
	}
	if extractLocalStartURL(errout.String()) == "" {
		t.Fatalf("expected fallback start link on stderr, got %q", errout.String())
	}
	if !strings.Contains(strings.ToLower(out.String()), "session-only") {
		t.Fatalf("expected session-only status in stdout, got %q", out.String())
	}
}

func TestCloudflareLoginInteractionAndJSON(t *testing.T) {
	fake := cftest.NewOAuthFake()
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	const clientID = "000000000000000000000000000000b3"
	stubCloudflareRuntime(t, srv.URL, clientID)

	prevTTY := cloudflareIsTTY
	prevOpen := cloudflareBrowserOpener
	prevStdin := cloudflareStdin
	prevCtx := cloudflareCommandContext
	t.Cleanup(func() {
		cloudflareIsTTY = prevTTY
		cloudflareBrowserOpener = prevOpen
		cloudflareStdin = prevStdin
		cloudflareCommandContext = prevCtx
	})

	var (
		browserCalls atomic.Int32
		cancelLogin  func()
	)
	cloudflareBrowserOpener = func(context.Context, string) error {
		browserCalls.Add(1)
		if cancelLogin != nil {
			cancelLogin()
		}
		return nil
	}

	t.Run("redirects-and-ci-and-json-suppress-browser", func(t *testing.T) {
		var stdinBuf, outBuf, errBuf bytes.Buffer
		cloudflareStdin = &stdinBuf

		cases := []struct {
			name   string
			args   []string
			ci     string
			inTTY  bool
			outTTY bool
			errTTY bool
		}{
			{"redirected-stdin", []string{"login"}, "", false, true, true},
			{"redirected-stdout", []string{"login"}, "", true, false, true},
			{"redirected-stderr", []string{"login"}, "", true, true, false},
			{"ci-environment", []string{"login"}, "true", true, true, true},
			{"json-without-no-browser", []string{"login", "--json"}, "", true, true, true},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("CI", tc.ci)
				browserCalls.Store(0)
				outBuf.Reset()
				errBuf.Reset()
				ctx, cancel := context.WithCancel(context.Background())
				cancelLogin = cancel
				prevSubCtx := cloudflareCommandContext
				t.Cleanup(func() {
					cancel()
					cloudflareCommandContext = prevSubCtx
					cancelLogin = nil
				})
				cloudflareCommandContext = func() (context.Context, func() bool) {
					return ctx, func() bool { return false }
				}
				cloudflareIsTTY = func(s any) bool {
					switch s {
					case cloudflareStdin:
						return tc.inTTY
					case &outBuf:
						return tc.outTTY
					case &errBuf:
						return tc.errTTY
					default:
						return false
					}
				}
				code := runCloudflare(tc.args, &outBuf, &errBuf)
				if code != 1 {
					t.Fatalf("exit %d, want 1; stdout %q stderr %q", code, outBuf.String(), errBuf.String())
				}
				if n := browserCalls.Load(); n != 0 {
					t.Fatalf("browser launched %d times, want 0", n)
				}
				if !strings.Contains(errBuf.String(), "--no-browser") {
					t.Fatalf("stderr %q should recommend --no-browser", errBuf.String())
				}
			})
		}
	})

	t.Run("explicit-headless-json-emits-only-safe-start-link-and-typed-result", func(t *testing.T) {
		t.Setenv("CI", "1")
		browserCalls.Store(0)
		cloudflareIsTTY = func(any) bool { return false }

		const (
			accessSentinel  = "sentinel-json-access-secret-9988"
			refreshSentinel = "sentinel-json-refresh-secret-7766"
			codeSentinel    = "sentinel-json-code-secret-5544"
		)
		sentinelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/oauth2/auth":
				cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
				q := cb.Query()
				q.Set("code", codeSentinel)
				q.Set("state", r.URL.Query().Get("state"))
				cb.RawQuery = q.Encode()
				http.Redirect(w, r, cb.String(), http.StatusFound)
			case "/oauth2/token":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  accessSentinel,
					"refresh_token": refreshSentinel,
					"token_type":    "bearer",
					"expires_in":    3600,
					// Omit dns.write to verify Missing is reported in typed JSON too.
					"scope": "account-settings.read zone.read account-api-tokens.write argotunnel.write offline_access",
				})
			}
		}))
		defer sentinelSrv.Close()
		stubCloudflareRuntime(t, sentinelSrv.URL, clientID)

		var out bytes.Buffer
		var triggerOnce sync.Once
		simErr := make(chan error, 1)
		errout := &lineNotifyWriter{
			onWrite: func(s string) {
				if link := extractLocalStartURL(s); link != "" {
					triggerOnce.Do(func() {
						go func() {
							hc := &http.Client{
								CheckRedirect: func(*http.Request, []*http.Request) error {
									return http.ErrUseLastResponse
								},
							}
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

		code := runCloudflare([]string{"login", "--no-browser", "--json"}, &out, errout)
		if code != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errout.String())
		}
		if err := <-simErr; err != nil {
			t.Fatalf("headless flow: %v", err)
		}
		if browserCalls.Load() != 0 {
			t.Fatalf("browser launched %d times on --no-browser --json", browserCalls.Load())
		}
		stderrText := errout.String()
		stdoutText := out.String()
		startLink := extractLocalStartURL(stderrText)
		if startLink == "" {
			t.Fatalf("expected safe start link on stderr, got %q", stderrText)
		}
		if strings.Contains(startLink, "?") || strings.Contains(startLink, "state=") || strings.Contains(startLink, "code_challenge") {
			t.Fatalf("start link leaked OAuth parameters: %q", startLink)
		}
		for _, secret := range []string{accessSentinel, refreshSentinel, codeSentinel} {
			if strings.Contains(stdoutText, secret) || strings.Contains(stderrText, secret) {
				t.Fatalf("secret %q leaked into output: stdout=%q stderr=%q", secret, stdoutText, stderrText)
			}
		}
		var result cloudflareLoginResult
		if err := json.Unmarshal([]byte(stdoutText), &result); err != nil {
			t.Fatalf("stdout is not valid JSON %q: %v", stdoutText, err)
		}
		if result.State != "session_only" || result.Persistent || result.ExpiresAt == nil || result.AccountCount != nil {
			t.Fatalf("unexpected JSON result: %+v", result)
		}
		if !slices.Equal(result.Missing, []string{cfoauth.ScopeDNSWrite}) {
			t.Fatalf("Missing = %v, want [%s]", result.Missing, cfoauth.ScopeDNSWrite)
		}
	})
}

func TestCloudflareLoginRefusesUnreadableSessionWithoutBrowser(t *testing.T) {
	t.Setenv("CI", "")
	fake := cftest.NewOAuthFake()
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	const clientID = "000000000000000000000000000000c9"
	mem := credtest.NewMemory()
	const corrupt = `{"v":999,"corrupt":true}`
	if err := mem.Set(credstore.Key{
		URL:         "https://dash.cloudflare.com",
		Project:     "cloudflare",
		Environment: "operator",
		Variable:    "oauth-session",
	}, corrupt); err != nil {
		t.Fatal(err)
	}

	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	prevTTY := cloudflareIsTTY
	prevOpen := cloudflareBrowserOpener
	prevCtx := cloudflareCommandContext
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
		cloudflareIsTTY = prevTTY
		cloudflareBrowserOpener = prevOpen
		cloudflareCommandContext = prevCtx
	})
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		return cloudflareRuntime{
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     srv.URL + "/oauth2/token",
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			APIBase:      srv.URL + "/client/v4",
			StateDir:     t.TempDir(),
			ClientID:     clientID,
			Namespace:    "kedgr-cloudflare-test-" + clientID,
			SessionStore: func(string) (credstore.Store, error) { return mem, nil },
		}, nil
	}
	cloudflareSessionProvider = cloudflareSession
	cloudflareIsTTY = func(any) bool { return true }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cloudflareCommandContext = func() (context.Context, func() bool) {
		return ctx, func() bool { return false }
	}

	var browserCalls atomic.Int32
	cloudflareBrowserOpener = func(context.Context, string) error {
		browserCalls.Add(1)
		cancel()
		return nil
	}

	var out, errBuf bytes.Buffer
	code := runCloudflare([]string{"login"}, &out, &errBuf)
	if browserCalls.Load() != 0 {
		t.Fatalf("browser launched %d times, want 0", browserCalls.Load())
	}
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout %q stderr %q", code, out.String(), errBuf.String())
	}
	advice := "saved Cloudflare session is unreadable; run kedgr cloudflare logout before signing in again"
	if !strings.Contains(errBuf.String(), advice) {
		t.Fatalf("stderr %q missing advice %q", errBuf.String(), advice)
	}
	if extractLocalStartURL(errBuf.String()) != "" || extractLocalStartURL(out.String()) != "" {
		t.Fatalf("printed a start link; stdout %q stderr %q", out.String(), errBuf.String())
	}
	if n := len(fake.Calls()); n != 0 {
		t.Fatalf("provider calls = %d (%+v), want 0", n, fake.Calls())
	}
	got, getErr := mem.Get(credstore.Key{
		URL:         "https://dash.cloudflare.com",
		Project:     "cloudflare",
		Environment: "operator",
		Variable:    "oauth-session",
	})
	if getErr != nil || got != corrupt {
		t.Fatalf("stored session changed: got %q err %v", got, getErr)
	}
}

func TestCloudflareUsagePrecedesCredentials(t *testing.T) {
	prev := cloudflareRuntimeProvider
	t.Cleanup(func() { cloudflareRuntimeProvider = prev })
	var runtimeCalls atomic.Int32
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		runtimeCalls.Add(1)
		return cloudflareRuntime{}, errors.New("runtime must not be obtained on usage errors")
	}

	cases := [][]string{
		{"cloudflare"},
		{"cloudflare", "bogus"},
		{"cloudflare", "login", "--bogus"},
		{"cloudflare", "login", "--permissions", "invalid"},
		{"cloudflare", "login", "extra"},
		{"cloudflare", "login", "--"},
		{"cloudflare", "login", "--", "extra"},
		{"cloudflare", "login", "--", "--help"},
		{"cloudflare", "login", "--permissions", "dns", "--"},
	}

	for _, args := range cases {
		code, out, errs := runCLI(args...)
		if code != 2 || out != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 2 and empty stdout", args, code, out, errs)
		}
		if !strings.Contains(errs, "usage: kedgr cloudflare login") {
			t.Errorf("%v: stderr %q missing usage line", args, errs)
		}
	}
	if n := runtimeCalls.Load(); n != 0 {
		t.Fatalf("runtime obtained %d times during usage errors, want 0", n)
	}
}

func TestCloudflareLoginInterruptExits130(t *testing.T) {
	prevRuntime := cloudflareRuntimeProvider
	prevCtx := cloudflareCommandContext
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareCommandContext = prevCtx
	})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		return cloudflareRuntime{
			AuthorizeURL: "http://127.0.0.1:1/oauth2/auth",
			TokenURL:     "http://127.0.0.1:1/oauth2/token",
			RevokeURL:    "http://127.0.0.1:1/oauth2/revoke",
			CallbackURL:  "http://" + addr + "/oauth/callback",
			APIBase:      "http://127.0.0.1:1/client/v4",
			StateDir:     t.TempDir(),
			ClientID:     "000000000000000000000000000000b4",
			Namespace:    "kedgr-cloudflare-test-interrupt",
			SessionStore: func(string) (credstore.Store, error) { return credstore.None(), nil },
		}, nil
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	cloudflareCommandContext = func() (context.Context, func() bool) {
		return ctx, func() bool {
			_, ok := context.Cause(ctx).(commandSignal)
			return ok
		}
	}

	var out bytes.Buffer
	var once sync.Once
	errout := &lineNotifyWriter{
		onWrite: func(s string) {
			if extractLocalStartURL(s) != "" {
				once.Do(func() {
					cancel(commandSignal{os.Interrupt.(syscall.Signal)})
				})
			}
		},
	}

	code := runCloudflare([]string{"login", "--no-browser"}, &out, errout)
	if code != 130 {
		t.Fatalf("exit %d, want 130; stdout %q stderr %q", code, out.String(), errout.String())
	}
	rebound, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("listener on %s still bound after interrupt: %v", addr, err)
	}
	rebound.Close()
}

func TestCloudflareBrowserLauncherValidation(t *testing.T) {
	validNonce := strings.Repeat("a", 43)
	validURL := "http://127.0.0.1:18763/oauth/start/" + validNonce
	if err := validateCloudflareStartURL(validURL); err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	for _, bad := range []string{
		"https://dash.cloudflare.com/oauth2/auth?state=abc",
		"http://127.0.0.1:18763/oauth/start/" + validNonce + "?state=leak",
		"http://127.0.0.1:18763/oauth/start/" + validNonce + "#frag",
		"http://127.0.0.1:18763/oauth/callback?code=leak",
		"http://127.0.0.1:0/oauth/start/" + validNonce,
		"http://[::1]:18763/oauth/start/" + validNonce,
		"http://evil.example:18763/oauth/start/" + validNonce,
		"http://127.0.0.1:18763/oauth/start/short",
		"http://127.0.0.1:18763/oauth/start/" + validNonce + ";calc",
	} {
		if err := validateCloudflareStartURL(bad); err == nil {
			t.Errorf("validateCloudflareStartURL(%q) = nil, want error", bad)
		}
	}

	filtered := sanitizedBrowserEnv([]string{
		"PATH=/usr/bin",
		"HOME=/home/op",
		"LC_ALL=C.UTF-8",
		"KEDGR_ADMIN_TOKEN=secret-admin",
		"CLOUDFLARE_API_TOKEN=secret-cf",
		"BERTHY_TOKEN=secret-old",
	}, []string{"PATH", "HOME", "LC_*"})
	want := []string{"PATH=/usr/bin", "HOME=/home/op", "LC_ALL=C.UTF-8"}
	if !slices.Equal(filtered, want) {
		t.Fatalf("sanitizedBrowserEnv = %v, want %v", filtered, want)
	}
}

func runCloudflareLoginWithRedirectSim(t *testing.T, args []string) (string, string) {
	t.Helper()
	var (
		out     bytes.Buffer
		once    sync.Once
		started atomic.Bool
	)
	simErr := make(chan error, 1)
	errout := &lineNotifyWriter{
		onWrite: func(s string) {
			if link := extractLocalStartURL(s); link != "" {
				once.Do(func() {
					started.Store(true)
					go func() {
						hc := &http.Client{
							CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
						}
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
	code := runCloudflare(args, &out, errout)
	if code != 0 {
		if started.Load() {
			<-simErr
		}
		t.Fatalf("%v exit %d stdout=%q stderr=%q", args, code, out.String(), errout.String())
	}
	if !started.Load() {
		t.Fatalf("%v exited 0 without emitting a local start URL: stdout=%q stderr=%q", args, out.String(), errout.String())
	}
	if err := <-simErr; err != nil {
		t.Fatalf("sim %v: %v", args, err)
	}
	return out.String(), errout.String()
}

func TestCloudflareOutputDropsUnknownProviderScopes(t *testing.T) {
	const (
		sentinelSecret = "secret-scope-leak-123"
		unknownScope   = "unknown-provider-scope.write"
		clientID       = "000000000000000000000000000000f1"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/auth":
			cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
			q := cb.Query()
			q.Set("code", "code-f1")
			q.Set("state", r.URL.Query().Get("state"))
			cb.RawQuery = q.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/oauth2/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  sentinelSecret,
				"refresh_token": "refresh-f1",
				"token_type":    "bearer",
				"expires_in":    3600,
				"scope":         "account-settings.read zone.read " + sentinelSecret + " " + unknownScope + " offline_access",
			})
		}
	}))
	defer srv.Close()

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

	wantKnown := []string{cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeOfflineAccess}

	// JSON login
	outJSON, errJSON := runCloudflareLoginWithRedirectSim(t, []string{"login", "--no-browser", "--permissions", "discovery", "--json"})
	for _, forbidden := range []string{sentinelSecret, unknownScope} {
		if strings.Contains(outJSON, forbidden) || strings.Contains(errJSON, forbidden) {
			t.Fatalf("login --json leaked %q: stdout=%q stderr=%q", forbidden, outJSON, errJSON)
		}
	}
	var loginRes cloudflareLoginResult
	if err := json.Unmarshal([]byte(outJSON), &loginRes); err != nil {
		t.Fatalf("decode login JSON: %v", err)
	}
	if !slices.Equal(loginRes.Granted, wantKnown) {
		t.Fatalf("login JSON granted = %v, want %v", loginRes.Granted, wantKnown)
	}

	// Text login
	outText, errText := runCloudflareLoginWithRedirectSim(t, []string{"login", "--no-browser", "--permissions", "discovery"})
	for _, forbidden := range []string{sentinelSecret, unknownScope} {
		if strings.Contains(outText, forbidden) || strings.Contains(errText, forbidden) {
			t.Fatalf("login text leaked %q: stdout=%q stderr=%q", forbidden, outText, errText)
		}
	}

	// JSON and text status
	code, stJSON, stErr := runCLI("cloudflare", "status", "--json")
	if code != 0 || stErr != "" {
		t.Fatalf("status --json exit %d stderr=%q", code, stErr)
	}
	for _, forbidden := range []string{sentinelSecret, unknownScope} {
		if strings.Contains(stJSON, forbidden) {
			t.Fatalf("status --json leaked %q: %q", forbidden, stJSON)
		}
	}
	var statusRes cloudflareLoginResult
	if err := json.Unmarshal([]byte(stJSON), &statusRes); err != nil {
		t.Fatalf("decode status JSON: %v", err)
	}
	if !slices.Equal(statusRes.Granted, wantKnown) {
		t.Fatalf("status JSON granted = %v, want %v", statusRes.Granted, wantKnown)
	}

	code, stText, stErr := runCLI("cloudflare", "status")
	if code != 0 || stErr != "" {
		t.Fatalf("status text exit %d stderr=%q", code, stErr)
	}
	for _, forbidden := range []string{sentinelSecret, unknownScope} {
		if strings.Contains(stText, forbidden) {
			t.Fatalf("status text leaked %q: %q", forbidden, stText)
		}
	}
}

func TestCloudflareConsentProfiles(t *testing.T) {
	const clientID = "000000000000000000000000000000f3"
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
			q.Set("code", "code-profile")
			q.Set("state", r.URL.Query().Get("state"))
			cb.RawQuery = q.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/oauth2/token":
			mu.Lock()
			granted := strings.Join(capturedScopes, " ")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "access-profile",
				"refresh_token": "refresh-profile",
				"token_type":    "bearer",
				"expires_in":    3600,
				"scope":         granted,
			})
		}
	}))
	defer srv.Close()
	stubCloudflareRuntime(t, srv.URL, clientID)

	cases := []struct {
		name      string
		args      []string
		want      []string
		forbidden []string
	}{
		{
			name: "discovery",
			args: []string{"login", "--no-browser", "--permissions", "discovery", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeOfflineAccess,
			},
			forbidden: []string{
				cfoauth.ScopeAccountAPITokensWrite,
				cfoauth.ScopeArgoTunnelWrite,
				cfoauth.ScopeDNSWrite,
				cfoauth.ScopeAccessWrite,
				cfoauth.ScopeAccessAcctWrite,
				"zone-access.write",
			},
		},
		{
			name: "tunnel",
			args: []string{"login", "--no-browser", "--permissions", "tunnel", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeAccountAPITokensWrite,
				cfoauth.ScopeArgoTunnelWrite,
				cfoauth.ScopeOfflineAccess,
			},
			forbidden: []string{
				cfoauth.ScopeDNSWrite,
				cfoauth.ScopeAccessWrite,
				cfoauth.ScopeAccessAcctWrite,
				"zone-access.write",
			},
		},
		{
			name: "dns-explicit",
			args: []string{"login", "--no-browser", "--permissions", "dns", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeAccountAPITokensWrite,
				cfoauth.ScopeArgoTunnelWrite,
				cfoauth.ScopeDNSWrite,
				cfoauth.ScopeOfflineAccess,
			},
			forbidden: []string{
				cfoauth.ScopeAccessWrite,
				cfoauth.ScopeAccessAcctWrite,
				"zone-access.write",
			},
		},
		{
			name: "dns-default",
			args: []string{"login", "--no-browser", "--json"},
			want: []string{
				cfoauth.ScopeAccountSettingsRead,
				cfoauth.ScopeZoneRead,
				cfoauth.ScopeAccountAPITokensWrite,
				cfoauth.ScopeArgoTunnelWrite,
				cfoauth.ScopeDNSWrite,
				cfoauth.ScopeOfflineAccess,
			},
			forbidden: []string{
				cfoauth.ScopeAccessWrite,
				cfoauth.ScopeAccessAcctWrite,
				"zone-access.write",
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
				t.Fatalf("requested scopes = %v, want %v", got, tc.want)
			}
			for _, f := range tc.forbidden {
				if slices.Contains(got, f) {
					t.Fatalf("profile %s unexpectedly requested %q", tc.name, f)
				}
			}
			for _, scope := range got {
				lower := strings.ToLower(scope)
				if scope == "zone-access.write" ||
					(strings.Contains(lower, "access") && scope != cfoauth.ScopeOfflineAccess) ||
					strings.Contains(lower, "billing") ||
					strings.Contains(lower, "registrar") {
					t.Fatalf("profile %s requested forbidden scope %q", tc.name, scope)
				}
			}
		})
	}
}

func TestCloudflareSessionRefusesEmptyRuntimeIdentity(t *testing.T) {
	prevRuntime := cloudflareRuntimeProvider
	prevSession := cloudflareSessionProvider
	t.Cleanup(func() {
		cloudflareRuntimeProvider = prevRuntime
		cloudflareSessionProvider = prevSession
	})
	cloudflareSessionProvider = cloudflareSession

	for _, tc := range []struct {
		name      string
		clientID  string
		namespace string
	}{
		{"empty-client-id", "", "kedgr-cloudflare-e2e-test"},
		{"empty-namespace", "000000000000000000000000000000f5", ""},
		{"both-empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var storeCalled atomic.Bool
			cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
				return cloudflareRuntime{
					AuthorizeURL: "http://127.0.0.1:18787/oauth2/auth",
					TokenURL:     "http://127.0.0.1:18787/oauth2/token",
					RevokeURL:    "http://127.0.0.1:18787/oauth2/revoke",
					CallbackURL:  "http://127.0.0.1:0/oauth/callback",
					APIBase:      "http://127.0.0.1:18787/client/v4",
					StateDir:     t.TempDir(),
					ClientID:     tc.clientID,
					Namespace:    tc.namespace,
					SessionStore: func(string) (credstore.Store, error) {
						storeCalled.Store(true)
						return credstore.None(), nil
					},
				}, nil
			}
			if _, err := cloudflareSession(); err == nil {
				t.Fatalf("%s: cloudflareSession() succeeded without runtime identity", tc.name)
			}
			if storeCalled.Load() {
				t.Fatalf("%s: SessionStore was called despite missing runtime identity", tc.name)
			}
		})
	}
}
