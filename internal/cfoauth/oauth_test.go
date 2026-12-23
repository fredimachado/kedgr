package cfoauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/cloudflare/cftest"
)

func noRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isRFC7636VerifierChar(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' || r == '~'
}

type memAddr string

func (a memAddr) Network() string { return "tcp4" }
func (a memAddr) String() string  { return string(a) }

// memListener durably blocks Accept inside a synctest bubble until Close is called.
type memListener struct {
	addr   memAddr
	closed chan struct{}
	once   sync.Once
	done   atomic.Bool
}

func newMemListener(addr string) *memListener {
	return &memListener{addr: memAddr(addr), closed: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *memListener) Close() error {
	l.once.Do(func() {
		l.done.Store(true)
		close(l.closed)
	})
	return nil
}

func (l *memListener) Addr() net.Addr { return l.addr }
func (l *memListener) isClosed() bool { return l.done.Load() }

func TestAuthorizePKCEAndExactRedirect(t *testing.T) {
	var (
		mu             sync.Mutex
		authQuery      url.Values
		tokenForm      url.Values
		tokenMethod    string
		tokenCT        string
		authCodeIssued = "code-pkce-check-1"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/auth":
			mu.Lock()
			authQuery = r.URL.Query()
			mu.Unlock()
			cb, err := url.Parse(r.URL.Query().Get("redirect_uri"))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			q := cb.Query()
			q.Set("code", authCodeIssued)
			q.Set("state", r.URL.Query().Get("state"))
			cb.RawQuery = q.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/oauth2/token":
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			tokenMethod = r.Method
			tokenCT = r.Header.Get("Content-Type")
			tokenForm = r.PostForm
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "sentinel-access-token-1",
				"refresh_token": "sentinel-refresh-token-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         "account-settings.read zone.read offline_access",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := New("client-pkce-test", Endpoints{
		AuthorizeURL: srv.URL + "/oauth2/auth",
		TokenURL:     srv.URL + "/oauth2/token",
		RevokeURL:    srv.URL + "/oauth2/revoke",
		CallbackURL:  "http://127.0.0.1:0/oauth/callback",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var startSeen string
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	grant, err := client.Authorize(ctx, Authorization{
		Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
		Start: func(startURL string) error {
			startSeen = startURL
			go func() {
				fail := func(err error) {
					done <- err
					cancel()
				}
				hc := noRedirectClient()
				resp, err := hc.Get(startURL)
				if err != nil {
					fail(err)
					return
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusFound {
					fail(fmt.Errorf("start status %d", resp.StatusCode))
					return
				}
				authResp, err := hc.Get(resp.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				authResp.Body.Close()
				if authResp.StatusCode != http.StatusFound {
					fail(fmt.Errorf("auth status %d", authResp.StatusCode))
					return
				}
				cbResp, err := hc.Get(authResp.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				cbResp.Body.Close()
				if cbResp.StatusCode != http.StatusOK {
					fail(fmt.Errorf("callback status %d", cbResp.StatusCode))
					return
				}
				done <- nil
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("browser simulation: %v", err)
	}

	// Start URL must be local, nonce-bearing, and contain no state, verifier, or query.
	parsedStart, err := url.Parse(startSeen)
	if err != nil || parsedStart.Scheme != "http" || parsedStart.Hostname() != "127.0.0.1" || parsedStart.RawQuery != "" || !strings.HasPrefix(parsedStart.Path, "/oauth/start/") {
		t.Fatalf("unexpected start URL %q", startSeen)
	}
	wantRedirect := "http://" + parsedStart.Host + "/oauth/callback"

	mu.Lock()
	defer mu.Unlock()
	if authQuery.Get("response_type") != "code" || authQuery.Get("client_id") != "client-pkce-test" {
		t.Fatalf("unexpected auth params: %v", authQuery)
	}
	if authQuery.Get("redirect_uri") != wantRedirect {
		t.Fatalf("auth redirect_uri = %q, want %q", authQuery.Get("redirect_uri"), wantRedirect)
	}
	if authQuery.Get("code_challenge_method") != "S256" {
		t.Fatalf("code_challenge_method = %q, want S256", authQuery.Get("code_challenge_method"))
	}
	if authQuery.Has("client_secret") {
		t.Fatal("authorization URL must not include client_secret")
	}
	state := authQuery.Get("state")
	if len(state) < 32 {
		t.Fatalf("state too short: %d", len(state))
	}
	challenge := authQuery.Get("code_challenge")
	if tokenMethod != http.MethodPost || !strings.HasPrefix(tokenCT, "application/x-www-form-urlencoded") {
		t.Fatalf("token method=%q content-type=%q", tokenMethod, tokenCT)
	}
	if tokenForm.Get("grant_type") != "authorization_code" || tokenForm.Get("client_id") != "client-pkce-test" ||
		tokenForm.Get("code") != authCodeIssued || tokenForm.Get("redirect_uri") != wantRedirect {
		t.Fatalf("unexpected token form: %v", tokenForm)
	}
	if tokenForm.Has("client_secret") {
		t.Fatal("token form must not include client_secret")
	}
	verifier := tokenForm.Get("code_verifier")
	if len(verifier) < 43 || len(verifier) > 128 {
		t.Fatalf("verifier length %d outside RFC 7636 bounds", len(verifier))
	}
	for _, r := range verifier {
		if !isRFC7636VerifierChar(r) {
			t.Fatalf("verifier contains non-RFC-7636 char %q", r)
		}
	}
	if verifier == challenge {
		t.Fatal("code_challenge must be S256 hash of verifier, not the verifier itself")
	}
	sum := sha256.Sum256([]byte(verifier))
	if wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:]); challenge != wantChallenge {
		t.Fatalf("code_challenge = %q, want %q", challenge, wantChallenge)
	}
	if grant.AccessToken != "sentinel-access-token-1" || grant.RefreshToken != "sentinel-refresh-token-1" {
		t.Fatalf("unexpected grant values")
	}
	if !slices.Equal(grant.Scopes, []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}) {
		t.Fatalf("grant.Scopes = %v", grant.Scopes)
	}
	for _, formatted := range []string{fmt.Sprint(grant), fmt.Sprintf("%+v", grant), fmt.Sprintf("%#v", grant), fmt.Sprintf("%s", grant)} {
		if strings.Contains(formatted, "sentinel-access-token-1") || strings.Contains(formatted, "sentinel-refresh-token-1") {
			t.Fatalf("Grant formatting leaked secret: %q", formatted)
		}
	}
}

func TestAuthorizeRejectsInvalidCallbacks(t *testing.T) {
	fake := cftest.NewOAuthFake()
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New("client-invalid-cb", Endpoints{
		AuthorizeURL: srv.URL + "/oauth2/auth",
		TokenURL:     srv.URL + "/oauth2/token",
		RevokeURL:    srv.URL + "/oauth2/revoke",
		CallbackURL:  "http://127.0.0.1:0/oauth/callback",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	simErr := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	grant, err := client.Authorize(ctx, Authorization{
		Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
		Start: func(startURL string) error {
			go func() {
				fail := func(err error) {
					simErr <- err
					cancel()
				}
				hc := noRedirectClient()
				parsedStart, err := url.Parse(startURL)
				if err != nil {
					fail(err)
					return
				}
				base := "http://" + parsedStart.Host
				fake.Configure(cftest.OAuthConfig{
					ClientID:    "client-invalid-cb",
					GrantID:     "g-1",
					RedirectURI: base + "/oauth/callback",
					Scopes:      []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
				})
				// Obtain the real authorization redirect so we know the real state.
				r1, err := hc.Get(startURL)
				if err != nil {
					fail(err)
					return
				}
				r1.Body.Close()
				authURL, err := url.Parse(r1.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				realState := authURL.Query().Get("state")
				if realState == "" {
					fail(errors.New("missing state in authorize redirect"))
					return
				}

				badRequests := []struct {
					name   string
					method string
					target string
					host   string
				}{
					{"wrong-path", http.MethodGet, base + "/oauth/other?code=abc&state=" + realState, ""},
					{"wrong-method", http.MethodPost, base + "/oauth/callback?code=abc&state=" + realState, ""},
					{"wrong-host", http.MethodGet, base + "/oauth/callback?code=abc&state=" + realState, "evil.example:18763"},
					{"missing-state", http.MethodGet, base + "/oauth/callback?code=abc", ""},
					{"wrong-state", http.MethodGet, base + "/oauth/callback?code=abc&state=wrong-state-value", ""},
					{"duplicate-state", http.MethodGet, base + "/oauth/callback?code=abc&state=" + realState + "&state=other", ""},
					{"duplicate-code", http.MethodGet, base + "/oauth/callback?code=first&code=second&state=" + realState, ""},
					{"duplicate-error", http.MethodGet, base + "/oauth/callback?error=access_denied&error=invalid_request&state=" + realState, ""},
					{"malformed-query", http.MethodGet, base + "/oauth/callback?code=%ZZ&state=" + realState, ""},
					{"semicolon-query", http.MethodGet, base + "/oauth/callback?code=abc;state=" + realState, ""},
					{"both-code-and-error", http.MethodGet, base + "/oauth/callback?code=abc&error=access_denied&state=" + realState, ""},
					{"neither-code-nor-error", http.MethodGet, base + "/oauth/callback?state=" + realState, ""},
					{"code-with-error-desc", http.MethodGet, base + "/oauth/callback?code=abc&error_description=nope&state=" + realState, ""},
					{"unknown-error-code", http.MethodGet, base + "/oauth/callback?error=made_up_error&state=" + realState, ""},
					{"empty-code", http.MethodGet, base + "/oauth/callback?code=&state=" + realState, ""},
				}
				for _, tc := range badRequests {
					req, err := http.NewRequest(tc.method, tc.target, nil)
					if err != nil {
						fail(fmt.Errorf("%s: build request: %w", tc.name, err))
						return
					}
					if tc.host != "" {
						req.Host = tc.host
					}
					resp, err := hc.Do(req)
					if err != nil {
						fail(fmt.Errorf("%s: do: %w", tc.name, err))
						return
					}
					body, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						fail(fmt.Errorf("%s: accepted invalid callback with HTTP 200", tc.name))
						return
					}
					if strings.Contains(string(body), realState) || strings.Contains(string(body), "wrong-state-value") || strings.Contains(string(body), "made_up_error") {
						fail(fmt.Errorf("%s: response reflected callback input", tc.name))
						return
					}
				}

				// Now send the real valid callback via the fake; it must still succeed!
				authResp, err := hc.Get(r1.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				authResp.Body.Close()
				cbResp, err := hc.Get(authResp.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				body, _ := io.ReadAll(cbResp.Body)
				cbResp.Body.Close()
				if cbResp.StatusCode != http.StatusOK {
					fail(fmt.Errorf("valid callback after invalid ones returned HTTP %d", cbResp.StatusCode))
					return
				}
				if cbResp.Header.Get("Cache-Control") != "no-store" || cbResp.Header.Get("Referrer-Policy") != "no-referrer" {
					fail(fmt.Errorf("missing security headers: cache=%q referrer=%q", cbResp.Header.Get("Cache-Control"), cbResp.Header.Get("Referrer-Policy")))
					return
				}
				if strings.Contains(string(body), "http://") || strings.Contains(string(body), "https://") {
					fail(errors.New("completion page contains external URL"))
					return
				}
				simErr <- nil
			}()
			return nil
		},
	})
	if err := <-simErr; err != nil {
		t.Fatalf("simulation failed: %v", err)
	}
	if err != nil {
		t.Fatalf("Authorize failed after invalid callbacks: %v", err)
	}
	if grant.AccessToken == "" || grant.RefreshToken == "" {
		t.Fatal("expected populated grant")
	}
}

func TestAuthorizeStartReusableCallbackOnce(t *testing.T) {
	var exchanges atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/auth":
			cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
			q := cb.Query()
			q.Set("code", "valid-code-race")
			q.Set("state", r.URL.Query().Get("state"))
			cb.RawQuery = q.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/oauth2/token":
			exchanges.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "race-access",
				"refresh_token": "race-refresh",
				"token_type":    "bearer",
				"expires_in":    1800,
				"scope":         "account-settings.read zone.read offline_access",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := New("client-race", Endpoints{
		AuthorizeURL: srv.URL + "/oauth2/auth",
		TokenURL:     srv.URL + "/oauth2/token",
		RevokeURL:    srv.URL + "/oauth2/revoke",
		CallbackURL:  "http://127.0.0.1:0/oauth/callback",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	simErr := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err = client.Authorize(ctx, Authorization{
		Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
		Start: func(startURL string) error {
			go func() {
				fail := func(err error) {
					simErr <- err
					cancel()
				}
				hc := noRedirectClient()
				// Open the start link twice before completion; both must redirect identically.
				r1, err := hc.Get(startURL)
				if err != nil {
					fail(fmt.Errorf("start 1: %w", err))
					return
				}
				r1.Body.Close()
				r2, err := hc.Get(startURL)
				if err != nil {
					fail(fmt.Errorf("start 2: %w", err))
					return
				}
				r2.Body.Close()
				if r1.StatusCode != http.StatusFound || r2.StatusCode != http.StatusFound {
					fail(fmt.Errorf("start statuses %d and %d, want both 302", r1.StatusCode, r2.StatusCode))
					return
				}
				if r1.Header.Get("Location") != r2.Header.Get("Location") {
					fail(errors.New("start link redirects differed"))
					return
				}

				authResp, err := hc.Get(r1.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				authResp.Body.Close()
				cbURL := authResp.Header.Get("Location")

				// Race two valid callbacks simultaneously.
				gate := make(chan struct{})
				statuses := make(chan int, 2)
				errs := make(chan error, 2)
				var wg sync.WaitGroup
				for range 2 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-gate
						resp, err := hc.Get(cbURL)
						if err != nil {
							errs <- err
							return
						}
						resp.Body.Close()
						statuses <- resp.StatusCode
					}()
				}
				close(gate)
				wg.Wait()
				close(statuses)
				close(errs)
				var okCount int
				for st := range statuses {
					if st == http.StatusOK {
						okCount++
					}
				}
				if okCount != 1 {
					fail(fmt.Errorf("raced valid callbacks produced %d HTTP 200 responses, want 1", okCount))
					return
				}
				simErr <- nil
			}()
			return nil
		},
	})
	if err := <-simErr; err != nil {
		t.Fatalf("simulation: %v", err)
	}
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if got := exchanges.Load(); got != 1 {
		t.Fatalf("token exchanges = %d, want 1", got)
	}
}

func TestAuthorizeEndsAndReleasesListener(t *testing.T) {
	pickFreePort := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		return addr
	}

	assertPortFree := func(t *testing.T, addr string) {
		t.Helper()
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatalf("listener on %s was not released: %v", addr, err)
		}
		ln.Close()
	}

	t.Run("denial", func(t *testing.T) {
		addr := pickFreePort(t)
		client, err := New("client-deny", Endpoints{
			AuthorizeURL: "http://127.0.0.1:1/oauth2/auth",
			TokenURL:     "http://127.0.0.1:1/oauth2/token",
			RevokeURL:    "http://127.0.0.1:1/oauth2/revoke",
			CallbackURL:  "http://" + addr + "/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Authorize(context.Background(), Authorization{
			Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			Start: func(startURL string) error {
				go func() {
					hc := noRedirectClient()
					r1, err := hc.Get(startURL)
					if err != nil {
						return
					}
					r1.Body.Close()
					authURL, _ := url.Parse(r1.Header.Get("Location"))
					state := authURL.Query().Get("state")
					cb, _ := hc.Get("http://" + addr + "/oauth/callback?error=access_denied&state=" + url.QueryEscape(state))
					if cb != nil {
						cb.Body.Close()
					}
				}()
				return nil
			},
		})
		if !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("err = %v, want ErrAccessDenied", err)
		}
		assertPortFree(t, addr)
	})

	t.Run("cancellation", func(t *testing.T) {
		addr := pickFreePort(t)
		client, err := New("client-cancel", Endpoints{
			AuthorizeURL: "http://127.0.0.1:1/oauth2/auth",
			TokenURL:     "http://127.0.0.1:1/oauth2/token",
			RevokeURL:    "http://127.0.0.1:1/oauth2/revoke",
			CallbackURL:  "http://" + addr + "/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		_, err = client.Authorize(ctx, Authorization{
			Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			Start: func(string) error {
				cancel()
				return nil
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		assertPortFree(t, addr)
	})

	t.Run("timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, err := New("client-timeout", Endpoints{
				AuthorizeURL: "http://127.0.0.1:1/oauth2/auth",
				TokenURL:     "http://127.0.0.1:1/oauth2/token",
				RevokeURL:    "http://127.0.0.1:1/oauth2/revoke",
				CallbackURL:  "http://127.0.0.1:18763/oauth/callback",
			})
			if err != nil {
				t.Fatal(err)
			}
			ml := newMemListener("127.0.0.1:18763")
			client.listen = func(network, address string) (net.Listener, error) {
				if network != "tcp4" || address != "127.0.0.1:18763" {
					return nil, fmt.Errorf("unexpected listen %s %s", network, address)
				}
				return ml, nil
			}
			startedAt := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_, err = client.Authorize(ctx, Authorization{
				Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
				Start:  func(string) error { return nil },
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want context.DeadlineExceeded", err)
			}
			if elapsed := time.Since(startedAt); elapsed != 2*time.Minute {
				t.Fatalf("elapsed = %v, want 2m", elapsed)
			}
			if !ml.isClosed() {
				t.Fatal("listener was not closed on timeout")
			}
		})
	})

	t.Run("occupied-port", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addr := ln.Addr().String()
		client, err := New("client-occupied", Endpoints{
			AuthorizeURL: "http://127.0.0.1:1/oauth2/auth",
			TokenURL:     "http://127.0.0.1:1/oauth2/token",
			RevokeURL:    "http://127.0.0.1:1/oauth2/revoke",
			CallbackURL:  "http://" + addr + "/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		started := false
		_, err = client.Authorize(context.Background(), Authorization{
			Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			Start: func(string) error {
				started = true
				return nil
			},
		})
		if !errors.Is(err, ErrCallbackPortUnavailable) {
			t.Fatalf("err = %v, want ErrCallbackPortUnavailable", err)
		}
		if started {
			t.Fatal("Start must not be called when callback listener cannot bind")
		}
	})
}

func TestOAuthResponseBoundary(t *testing.T) {
	const sentinel = "TOP-SECRET-SENTINEL-VALUE-991827"

	cases := []struct {
		name    string
		handler http.HandlerFunc
		wantErr error
	}{
		{
			name: "malformed-json",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"`+sentinel+`"`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "duplicate-member",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"a","access_token":"b","token_type":"bearer","expires_in":3600,"scope":"account-settings.read zone.read"}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "conflicting-error-member-on-200",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"a","error":"invalid_grant","token_type":"bearer","expires_in":3600}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "zero-expiry",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"a","token_type":"bearer","expires_in":0,"scope":"account-settings.read zone.read"}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "negative-expiry",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"a","token_type":"bearer","expires_in":-10,"scope":"account-settings.read zone.read"}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "fractional-expiry",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"a","token_type":"bearer","expires_in":12.5,"scope":"account-settings.read zone.read"}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "unsupported-token-type",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"a","token_type":"mac","expires_in":3600}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "empty-access-token",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"","token_type":"bearer","expires_in":3600}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "unexpected-redirect",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://evil.example/steal?leak="+sentinel, http.StatusFound)
			},
			wantErr: ErrUnexpectedRedirect,
		},
		{
			name: "oversized-body-with-secret",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"access_token":"`+sentinel+strings.Repeat("x", 70<<10)+`","token_type":"bearer","expires_in":3600}`)
			},
			wantErr: ErrInvalidResponse,
		},
		{
			name: "error-body-with-sentinel-secret",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"leaked `+sentinel+`"}`)
			},
			wantErr: ErrInvalidGrant,
		},
		{
			name: "plain-text-error-body-with-sentinel-secret",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, "upstream failure containing "+sentinel)
			},
			wantErr: ErrProviderUnavailable,
		},
		{
			name: "plain-text-400-body-with-sentinel-secret",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, "bad request containing "+sentinel)
			},
			wantErr: ErrInvalidResponse,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			client, err := New("client-boundary", Endpoints{
				AuthorizeURL: srv.URL + "/oauth2/auth",
				TokenURL:     srv.URL + "/oauth2/token",
				RevokeURL:    srv.URL + "/oauth2/revoke",
				CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Refresh(context.Background(), "refresh-token-1")
			if err == nil {
				t.Fatalf("expected error %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), "refresh-token-1") {
				t.Fatalf("returned error leaked secret: %q", err.Error())
			}
		})
	}

	t.Run("refresh-and-revoke-protocol", func(t *testing.T) {
		fake := cftest.NewOAuthFake()
		mux := http.NewServeMux()
		fake.Register(mux)
		srv := httptest.NewServer(mux)
		defer srv.Close()

		client, err := New("client-proto", Endpoints{
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     srv.URL + "/oauth2/token",
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		grant, err := client.Authorize(context.Background(), Authorization{
			Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			Start: func(startURL string) error {
				go func() {
					parsed, _ := url.Parse(startURL)
					fake.Configure(cftest.OAuthConfig{
						ClientID:    "client-proto",
						GrantID:     "g-proto",
						RedirectURI: "http://" + parsed.Host + "/oauth/callback",
						Scopes:      []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
					})
					hc := noRedirectClient()
					r1, _ := hc.Get(startURL)
					r1.Body.Close()
					r2, _ := hc.Get(r1.Header.Get("Location"))
					r2.Body.Close()
					r3, _ := hc.Get(r2.Header.Get("Location"))
					r3.Body.Close()
				}()
				return nil
			},
		})
		if err != nil {
			t.Fatalf("Authorize: %v", err)
		}
		renewed, err := client.Refresh(context.Background(), grant.RefreshToken)
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if renewed.AccessToken == "" || renewed.RefreshToken == "" || renewed.RefreshToken == grant.RefreshToken {
			t.Fatal("expected rotated replacement tokens")
		}
		fake.Configure(cftest.OAuthConfig{
			ClientID:        "client-proto",
			GrantID:         "g-proto",
			RedirectURI:     "http://127.0.0.1:18763/oauth/callback",
			Scopes:          []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			OmitReplacement: true,
		})
		nonRotating, err := client.Refresh(context.Background(), renewed.RefreshToken)
		if err != nil {
			t.Fatalf("non-rotating Refresh: %v", err)
		}
		if nonRotating.AccessToken == "" || nonRotating.RefreshToken != "" {
			t.Fatalf("expected access token and omitted replacement, got refresh=%t", nonRotating.RefreshToken != "")
		}
		// Revoke an active grant and verify RFC 7009 form acceptance.
		fake.Configure(cftest.OAuthConfig{
			ClientID:    "client-proto",
			GrantID:     "g-proto-2",
			RedirectURI: "http://127.0.0.1:18763/oauth/callback",
			Scopes:      []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
		})
		grant2, err := client.Authorize(context.Background(), Authorization{
			Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			Start: func(startURL string) error {
				go func() {
					parsed, _ := url.Parse(startURL)
					fake.Configure(cftest.OAuthConfig{
						ClientID:    "client-proto",
						GrantID:     "g-proto-2",
						RedirectURI: "http://" + parsed.Host + "/oauth/callback",
						Scopes:      []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
					})
					hc := noRedirectClient()
					r1, _ := hc.Get(startURL)
					r1.Body.Close()
					r2, _ := hc.Get(r1.Header.Get("Location"))
					r2.Body.Close()
					r3, _ := hc.Get(r2.Header.Get("Location"))
					r3.Body.Close()
				}()
				return nil
			},
		})
		if err != nil {
			t.Fatalf("Authorize 2: %v", err)
		}
		if err := client.Revoke(context.Background(), grant2.RefreshToken); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if _, err := client.Refresh(context.Background(), grant2.RefreshToken); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("refresh after revoke = %v, want ErrInvalidGrant", err)
		}
	})
}

func TestCloudflareGrantedScopeDifference(t *testing.T) {
	t.Run("missing-optional-dns-and-access-detected-individually", func(t *testing.T) {
		requested := []string{
			ScopeAccountSettingsRead,
			ScopeZoneRead,
			ScopeAccountAPITokensWrite,
			ScopeArgoTunnelWrite,
			ScopeDNSWrite,
			ScopeAccessWrite,
			ScopeAccessAcctWrite,
			ScopeOfflineAccess,
		}
		grantedNoDNS := []string{
			ScopeAccountSettingsRead,
			ScopeZoneRead,
			ScopeAccountAPITokensWrite,
			ScopeArgoTunnelWrite,
			ScopeAccessWrite,
			ScopeAccessAcctWrite,
			ScopeOfflineAccess,
		}
		if got := MissingScopes(grantedNoDNS, requested); !slices.Equal(got, []string{ScopeDNSWrite}) {
			t.Fatalf("missing DNS = %v, want [%s]", got, ScopeDNSWrite)
		}
		grantedNoAccess := []string{
			ScopeAccountSettingsRead,
			ScopeZoneRead,
			ScopeAccountAPITokensWrite,
			ScopeArgoTunnelWrite,
			ScopeDNSWrite,
			ScopeOfflineAccess,
		}
		if got := MissingScopes(grantedNoAccess, requested); !slices.Equal(got, []string{ScopeAccessWrite, ScopeAccessAcctWrite}) {
			t.Fatalf("missing Access = %v, want [%s %s]", got, ScopeAccessWrite, ScopeAccessAcctWrite)
		}
	})

	t.Run("authorize-preserves-partial-optional-grant", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/oauth2/auth":
				cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
				q := cb.Query()
				q.Set("code", "code-partial")
				q.Set("state", r.URL.Query().Get("state"))
				cb.RawQuery = q.Encode()
				http.Redirect(w, r, cb.String(), http.StatusFound)
			case "/oauth2/token":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "partial-access",
					"refresh_token": "partial-refresh",
					"token_type":    "bearer",
					"expires_in":    3600,
					// Granted without dns.write
					"scope": "account-settings.read zone.read account-api-tokens.write argotunnel.write offline_access",
				})
			}
		}))
		defer srv.Close()

		client, err := New("client-partial", Endpoints{
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     srv.URL + "/oauth2/token",
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		requested := []string{
			ScopeAccountSettingsRead,
			ScopeZoneRead,
			ScopeAccountAPITokensWrite,
			ScopeArgoTunnelWrite,
			ScopeDNSWrite,
			ScopeOfflineAccess,
		}
		grant, err := client.Authorize(context.Background(), Authorization{
			Scopes: requested,
			Start: func(startURL string) error {
				go func() {
					hc := noRedirectClient()
					r1, _ := hc.Get(startURL)
					r1.Body.Close()
					r2, _ := hc.Get(r1.Header.Get("Location"))
					r2.Body.Close()
					r3, _ := hc.Get(r2.Header.Get("Location"))
					r3.Body.Close()
				}()
				return nil
			},
		})
		if err != nil {
			t.Fatalf("Authorize: %v", err)
		}
		if got := MissingScopes(grant.Scopes, requested); !slices.Equal(got, []string{ScopeDNSWrite}) {
			t.Fatalf("MissingScopes = %v, want [%s]", got, ScopeDNSWrite)
		}
	})

	t.Run("missing-required-scope-fails-login", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/oauth2/auth":
				cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
				q := cb.Query()
				q.Set("code", "code-missing-req")
				q.Set("state", r.URL.Query().Get("state"))
				cb.RawQuery = q.Encode()
				http.Redirect(w, r, cb.String(), http.StatusFound)
			case "/oauth2/token":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "missing-req-access",
					"refresh_token": "missing-req-refresh",
					"token_type":    "bearer",
					"expires_in":    3600,
					// Missing zone.read (required)
					"scope": "account-settings.read offline_access",
				})
			}
		}))
		defer srv.Close()

		client, err := New("client-missing-req", Endpoints{
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     srv.URL + "/oauth2/token",
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Authorize(context.Background(), Authorization{
			Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			Start: func(startURL string) error {
				go func() {
					hc := noRedirectClient()
					r1, _ := hc.Get(startURL)
					r1.Body.Close()
					r2, _ := hc.Get(r1.Header.Get("Location"))
					r2.Body.Close()
					r3, _ := hc.Get(r2.Header.Get("Location"))
					r3.Body.Close()
				}()
				return nil
			},
		})
		if !errors.Is(err, ErrMissingRequiredScope) {
			t.Fatalf("err = %v, want ErrMissingRequiredScope", err)
		}
	})

	t.Run("empty-scope-fails-login", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/oauth2/auth":
				cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
				q := cb.Query()
				q.Set("code", "code-empty-scope")
				q.Set("state", r.URL.Query().Get("state"))
				cb.RawQuery = q.Encode()
				http.Redirect(w, r, cb.String(), http.StatusFound)
			case "/oauth2/token":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "empty-scope-access",
					"refresh_token": "empty-scope-refresh",
					"token_type":    "bearer",
					"expires_in":    3600,
					"scope":         "",
				})
			}
		}))
		defer srv.Close()

		client, err := New("client-empty-scope", Endpoints{
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     srv.URL + "/oauth2/token",
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Authorize(context.Background(), Authorization{
			Scopes: []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess},
			Start: func(startURL string) error {
				go func() {
					hc := noRedirectClient()
					r1, _ := hc.Get(startURL)
					r1.Body.Close()
					r2, _ := hc.Get(r1.Header.Get("Location"))
					r2.Body.Close()
					r3, _ := hc.Get(r2.Header.Get("Location"))
					r3.Body.Close()
				}()
				return nil
			},
		})
		if !errors.Is(err, ErrMissingRequiredScope) {
			t.Fatalf("err = %v, want ErrMissingRequiredScope", err)
		}
	})
}

func TestRefreshScopeOmittedVersusEmpty(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    map[string]any
		wantNil bool
	}{
		{
			name: "omitted",
			body: map[string]any{
				"access_token":  "a",
				"token_type":    "bearer",
				"expires_in":    3600,
				"refresh_token": "r",
			},
			wantNil: true,
		},
		{
			name: "empty",
			body: map[string]any{
				"access_token":  "a",
				"token_type":    "bearer",
				"expires_in":    3600,
				"refresh_token": "r",
				"scope":         "",
			},
			wantNil: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tc.body)
			}))
			defer srv.Close()
			client, err := New("client-scope-shape", Endpoints{
				AuthorizeURL: srv.URL + "/oauth2/auth",
				TokenURL:     srv.URL + "/oauth2/token",
				RevokeURL:    srv.URL + "/oauth2/revoke",
				CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			})
			if err != nil {
				t.Fatal(err)
			}
			grant, err := client.Refresh(context.Background(), "refresh-token-shape")
			if err != nil {
				t.Fatalf("Refresh: %v", err)
			}
			if (grant.Scopes == nil) != tc.wantNil {
				t.Fatalf("Scopes == nil: %v, want %v (Scopes=%#v)", grant.Scopes == nil, tc.wantNil, grant.Scopes)
			}
			if !tc.wantNil && len(grant.Scopes) != 0 {
				t.Fatalf("empty scope Scopes = %v, want non-nil empty", grant.Scopes)
			}
		})
	}
}
