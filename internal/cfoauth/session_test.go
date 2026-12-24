package cfoauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

func loginThroughFake(t *testing.T, mgr *Manager, fake *cftest.OAuthFake, clientID, grantID string, scopes []string, lifetime int) SessionInfo {
	t.Helper()
	simErr := make(chan error, 1)
	started := false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	info, err := mgr.Login(ctx, Authorization{
		Scopes: scopes,
		Start: func(startURL string) error {
			started = true
			go func() {
				fail := func(err error) {
					simErr <- err
					cancel()
				}
				parsed, err := url.Parse(startURL)
				if err != nil {
					fail(err)
					return
				}
				fake.Configure(cftest.OAuthConfig{
					ClientID:    clientID,
					GrantID:     grantID,
					RedirectURI: "http://" + parsed.Host + "/oauth/callback",
					Scopes:      scopes,
					ExpiresIn:   lifetime,
				})
				hc := noRedirectClient()
				r1, err := hc.Get(startURL)
				if err != nil {
					fail(err)
					return
				}
				r1.Body.Close()
				r2, err := hc.Get(r1.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				r2.Body.Close()
				r3, err := hc.Get(r2.Header.Get("Location"))
				if err != nil {
					fail(err)
					return
				}
				r3.Body.Close()
				if r3.StatusCode != http.StatusOK {
					fail(fmt.Errorf("callback status %d", r3.StatusCode))
					return
				}
				simErr <- nil
			}()
			return nil
		},
	})
	if started {
		if simE := <-simErr; simE != nil {
			t.Fatalf("login browser simulation: %v", simE)
		}
	}
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	return info
}

func newTestFakeServer(t *testing.T) (*cftest.OAuthFake, *httptest.Server) {
	t.Helper()
	fake := cftest.NewOAuthFake()
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return fake, srv
}

func newTestClient(t *testing.T, srvURL, clientID string) *Client {
	t.Helper()
	client, err := New(clientID, Endpoints{
		AuthorizeURL: srvURL + "/oauth2/auth",
		TokenURL:     srvURL + "/oauth2/token",
		RevokeURL:    srvURL + "/oauth2/revoke",
		CallbackURL:  "http://127.0.0.1:0/oauth/callback",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

func TestCloudflareSessionRoundTripAndNamespace(t *testing.T) {
	devSvc := ServiceName("dev", "client-dev-1")
	prodSvc := ServiceName("prod", "client-prod-1")
	if devSvc == prodSvc || devSvc == credstore.Service || prodSvc == credstore.Service {
		t.Fatalf("namespaces overlap: dev=%q prod=%q agent=%q", devSvc, prodSvc, credstore.Service)
	}
	if !strings.HasPrefix(devSvc, "kedgr-cloudflare-dev-") || !strings.HasPrefix(prodSvc, "kedgr-cloudflare-prod-") {
		t.Fatalf("unexpected service format: dev=%q prod=%q", devSvc, prodSvc)
	}

	fake, srv := newTestFakeServer(t)
	store := credtest.NewMemory()
	dir := t.TempDir()

	client1 := newTestClient(t, srv.URL, "client-roundtrip")
	mgr1, err := NewManager(client1, store, dir)
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}

	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
	info := loginThroughFake(t, mgr1, fake, "client-roundtrip", "g-rt", scopes, 3600)
	if info.State != StateSignedIn || !info.Persistent || info.Storage != store.Name() || !slices.Equal(info.Scopes, scopes) || info.ExpiresAt.IsZero() {
		t.Fatalf("unexpected login info: %+v", info)
	}
	grant1, err := mgr1.Access(context.Background())
	if err != nil {
		t.Fatalf("mgr1.Access: %v", err)
	}

	// Second independent manager recovers identical saved session without refreshing.
	client2 := newTestClient(t, srv.URL, "client-roundtrip")
	mgr2, err := NewManager(client2, store, dir)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	inspected, err := mgr2.Inspect(context.Background())
	if err != nil {
		t.Fatalf("mgr2.Inspect: %v", err)
	}
	if inspected.State != StateSignedIn || !inspected.Persistent || !slices.Equal(inspected.Scopes, scopes) || !inspected.ExpiresAt.Equal(info.ExpiresAt) {
		t.Fatalf("inspected = %+v, want matching %+v", inspected, info)
	}
	grant2, err := mgr2.Access(context.Background())
	if err != nil {
		t.Fatalf("mgr2.Access: %v", err)
	}
	if grant2.AccessToken != grant1.AccessToken || grant2.RefreshToken != grant1.RefreshToken || !grant2.ExpiresAt.Equal(grant1.ExpiresAt) {
		t.Fatal("second manager did not recover identical saved session")
	}

	// Different client ID pointing at the same store rejects the mismatched session rather than using or overwriting it.
	otherClient := newTestClient(t, srv.URL, "client-other")
	otherMgr, err := NewManager(otherClient, store, dir)
	if err != nil {
		t.Fatalf("NewManager other: %v", err)
	}
	if _, err := otherMgr.Inspect(context.Background()); !errors.Is(err, ErrCorruptSession) {
		t.Fatalf("mismatched client Inspect err = %v, want ErrCorruptSession", err)
	}
}

func TestCloudflareSessionDisabledUnavailableAndOversize(t *testing.T) {
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

	t.Run("disabled-store-is-session-only-with-no-files", func(t *testing.T) {
		fake, srv := newTestFakeServer(t)
		dir := t.TempDir()
		client := newTestClient(t, srv.URL, "client-disabled")
		mgr, err := NewManager(client, credstore.None(), dir)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		info := loginThroughFake(t, mgr, fake, "client-disabled", "g-dis", scopes, 3600)
		if info.State != StateSessionOnly || info.Persistent {
			t.Fatalf("unexpected info: %+v", info)
		}
		if g, err := mgr.Access(context.Background()); err != nil || g.AccessToken == "" {
			t.Fatalf("Access in same process failed: %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("disabled store wrote files into %s: %v %v", dir, entries, err)
		}
	})

	t.Run("unavailable-or-refused-store-falls-back-to-session-only-no-plaintext", func(t *testing.T) {
		fake, srv := newTestFakeServer(t)
		dir := t.TempDir()
		store := credtest.NewMemory()
		store.SetErr = fmt.Errorf("%w: keyring locked", credstore.ErrUnavailable)
		client := newTestClient(t, srv.URL, "client-unavail")
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		simErr := make(chan error, 1)
		started := false
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		info, err := mgr.Login(ctx, Authorization{
			Scopes: scopes,
			Start: func(startURL string) error {
				started = true
				go func() {
					parsed, _ := url.Parse(startURL)
					fake.Configure(cftest.OAuthConfig{
						ClientID:    "client-unavail",
						GrantID:     "g-unavail",
						RedirectURI: "http://" + parsed.Host + "/oauth/callback",
						Scopes:      scopes,
						ExpiresIn:   3600,
					})
					hc := noRedirectClient()
					r1, e := hc.Get(startURL)
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r1.Body.Close()
					r2, e := hc.Get(r1.Header.Get("Location"))
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r2.Body.Close()
					r3, e := hc.Get(r2.Header.Get("Location"))
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r3.Body.Close()
					simErr <- nil
				}()
				return nil
			},
		})
		if started {
			if e := <-simErr; e != nil {
				t.Fatalf("sim: %v", e)
			}
		}
		if !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("err = %v, want ErrStoreUnavailable", err)
		}
		if info.State != StateSessionOnly || info.Persistent {
			t.Fatalf("info = %+v, want session_only non-persistent", info)
		}
		// Must still serve current process without creating any plaintext session file.
		g, err := mgr.Access(context.Background())
		if err != nil || g.AccessToken == "" {
			t.Fatalf("same-process Access failed: %v", err)
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".lock") {
				t.Fatalf("unexpected non-lock file in %s: %s", dir, e.Name())
			}
			data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
			if len(data) != 0 {
				t.Fatalf("lock file contains plaintext data: %d bytes", len(data))
			}
		}
	})

	t.Run("oversized-session-refuses-write-and-never-falls-back-to-file", func(t *testing.T) {
		hugeToken := strings.Repeat("a", 2500)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/oauth2/auth":
				cb, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
				q := cb.Query()
				q.Set("code", "code-oversize")
				q.Set("state", r.URL.Query().Get("state"))
				cb.RawQuery = q.Encode()
				http.Redirect(w, r, cb.String(), http.StatusFound)
			case "/oauth2/token":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  hugeToken,
					"refresh_token": "refresh-oversize",
					"token_type":    "bearer",
					"expires_in":    3600,
					"scope":         "account-settings.read zone.read offline_access",
				})
			}
		}))
		defer srv.Close()

		dir := t.TempDir()
		store := credtest.NewMemory()
		client := newTestClient(t, srv.URL, "client-oversize")
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		simErr := make(chan error, 1)
		started := false
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		info, err := mgr.Login(ctx, Authorization{
			Scopes: scopes,
			Start: func(startURL string) error {
				started = true
				go func() {
					hc := noRedirectClient()
					r1, e := hc.Get(startURL)
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r1.Body.Close()
					r2, e := hc.Get(r1.Header.Get("Location"))
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r2.Body.Close()
					r3, e := hc.Get(r2.Header.Get("Location"))
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r3.Body.Close()
					simErr <- nil
				}()
				return nil
			},
		})
		if started {
			if e := <-simErr; e != nil {
				t.Fatalf("sim: %v", e)
			}
		}
		if !errors.Is(err, ErrSessionTooLarge) {
			t.Fatalf("err = %v, want ErrSessionTooLarge", err)
		}
		if info.State != StateSessionOnly || info.Persistent {
			t.Fatalf("info = %+v, want session_only", info)
		}
		if store.Len() != 0 {
			t.Fatalf("oversized session was written to store: len=%d", store.Len())
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".lock") {
				t.Fatalf("unexpected plaintext fallback file %s", e.Name())
			}
		}
	})
}

func TestCloudflareRefreshUsesLifetimeAndReplacement(t *testing.T) {
	fake, srv := newTestFakeServer(t)
	store := credtest.NewMemory()
	dir := t.TempDir()
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		curTime = curTime.Add(d)
		nowMu.Unlock()
	}

	client := newTestClient(t, srv.URL, "client-refresh")
	client.now = nowFn
	mgr, err := NewManager(client, store, dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.now = nowFn

	// Initial login with 100s lifetime (10% margin = 10s -> fresh until +89s, stale at +91s).
	loginThroughFake(t, mgr, fake, "client-refresh", "g-ref", scopes, 100)
	g0, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatalf("Access 0: %v", err)
	}

	// Still fresh at +50s -> no refresh call.
	advance(50 * time.Second)
	gStillFresh, err := mgr.Access(context.Background())
	if err != nil || gStillFresh.AccessToken != g0.AccessToken {
		t.Fatalf("expected cached token while fresh: %v", err)
	}

	// Past refresh margin (+41s -> +91s total) -> first rotating refresh.
	advance(41 * time.Second)
	g1, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatalf("Access 1 (refresh): %v", err)
	}
	if g1.AccessToken == g0.AccessToken || g1.RefreshToken == g0.RefreshToken || g1.RefreshToken == "" {
		t.Fatalf("first refresh did not rotate tokens")
	}

	// Second rotating refresh proves the saved replacement refresh token is used (old one was consumed by fake).
	advance(95 * time.Second)
	g2, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatalf("Access 2 (second refresh): %v", err)
	}
	if g2.AccessToken == g1.AccessToken || g2.RefreshToken == g1.RefreshToken || g2.RefreshToken == "" {
		t.Fatalf("second refresh did not rotate tokens")
	}

	// Non-rotating response (omitted refresh_token) must retain previous refresh token (g2.RefreshToken).
	fake.Configure(cftest.OAuthConfig{
		ClientID:        "client-refresh",
		GrantID:         "g-ref",
		RedirectURI:     "http://127.0.0.1:18763/oauth/callback",
		Scopes:          scopes,
		ExpiresIn:       100,
		OmitReplacement: true,
	})
	advance(95 * time.Second)
	g3, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatalf("Access 3 (omitted replacement): %v", err)
	}
	if g3.AccessToken == g2.AccessToken || g3.RefreshToken != g2.RefreshToken {
		t.Fatalf("omitted replacement did not retain previous refresh token")
	}
	// Verify a fourth refresh still succeeds using the retained refresh token!
	advance(95 * time.Second)
	g4, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatalf("Access 4 (reusing retained refresh): %v", err)
	}
	if g4.AccessToken == g3.AccessToken || g4.RefreshToken != g2.RefreshToken {
		t.Fatalf("fourth refresh with retained token failed")
	}
}

func TestCloudflareRefreshSaveFailure(t *testing.T) {
	fake, srv := newTestFakeServer(t)
	store := credtest.NewMemory()
	dir := t.TempDir()
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return curTime }

	client := newTestClient(t, srv.URL, "client-savefail")
	client.now = nowFn
	mgr, err := NewManager(client, store, dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.now = nowFn

	loginThroughFake(t, mgr, fake, "client-savefail", "g-sf", scopes, 60)

	// Force the store to refuse writes during refresh.
	store.SetErr = fmt.Errorf("%w: write refused", credstore.ErrUnavailable)
	curTime = curTime.Add(61 * time.Second)

	renewed, err := mgr.Access(context.Background())
	if err == nil {
		t.Fatal("expected persistence failure error, got nil")
	}
	if !errors.Is(err, ErrPersistenceFailed) {
		t.Fatalf("err = %v, want ErrPersistenceFailed", err)
	}
	if errors.Is(err, ErrInvalidGrant) || errors.Is(err, ErrNotSignedIn) {
		t.Fatalf("persistence failure must remain distinct from invalid_grant/signed-out: %v", err)
	}
	if renewed.AccessToken == "" {
		t.Fatal("expected renewed grant to remain available for current process on save failure")
	}
}

func TestCloudflareTimedOutStoreRetainsLock(t *testing.T) {
	fake, srv := newTestFakeServer(t)
	store := credtest.NewMemory()
	dir := t.TempDir()
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return curTime }

	client := newTestClient(t, srv.URL, "client-timeout-lock")
	client.now = nowFn
	mgr1, err := NewManager(client, store, dir)
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	mgr1.now = nowFn

	loginThroughFake(t, mgr1, fake, "client-timeout-lock", "g-tl", scopes, 60)

	// Intercept only the Set call during mgr1's refresh so Get still succeeds and Set blocks on a gate.
	setStarted := make(chan struct{})
	releaseSet := make(chan struct{})
	var setOnce sync.Once
	blockingStore := &setBlockingStore{
		Memory: store,
		onSet: func() {
			setOnce.Do(func() { close(setStarted) })
			<-releaseSet
		},
	}

	mgr1.store = blockingStore
	mgr1.storeTimeout = time.Hour // Caller cancels via ctx, not a short timer!
	curTime = curTime.Add(61 * time.Second)

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1Ch := make(chan error, 1)
	go func() {
		_, err := mgr1.Access(ctx1)
		err1Ch <- err
	}()

	select {
	case <-setStarted:
	case <-time.After(10 * time.Second):
		close(releaseSet)
		t.Fatal("timed out waiting for blocked Set to start")
	}

	// Cancel caller 1 while its Set is still blocked -> caller 1 receives ErrGivenUp.
	cancel1()
	select {
	case err1 := <-err1Ch:
		if !errors.Is(err1, credstore.ErrGivenUp) || !errors.Is(err1, ErrPersistenceFailed) {
			close(releaseSet)
			t.Fatalf("caller 1 err = %v, want ErrPersistenceFailed wrapping ErrGivenUp", err1)
		}
	case <-time.After(10 * time.Second):
		close(releaseSet)
		t.Fatal("caller 1 did not return after cancellation")
	}

	// Start a second manager trying to persist a newer session while caller 1's blocked write is STILL in flight.
	// Because the lock MUST still be held until caller 1's blocked write finishes, mgr2 must block on the lock
	// and write AFTER caller 1 finishes, so caller 1's stale write cannot overwrite mgr2's newer session!
	mgr2, err := NewManager(newTestClient(t, srv.URL, "client-timeout-lock"), store, dir)
	if err != nil {
		close(releaseSet)
		t.Fatalf("NewManager 2: %v", err)
	}
	mgr2.now = nowFn

	mgr2Done := make(chan error, 1)
	newerGrant := Grant{
		AccessToken:  "newer-access-token-must-win",
		RefreshToken: "newer-refresh-token-must-win",
		Scopes:       scopes,
		IssuedAt:     curTime,
		ExpiresAt:    curTime.Add(time.Hour),
	}
	go func() {
		mgr2Done <- mgr2.saveSessionLocked(context.Background(), Session{
			Version:  sessionVersion,
			ClientID: "client-timeout-lock",
			Grant:    newerGrant,
		})
	}()

	// Prove lock is still held while blocked Set has not been released (non-blocking lock probe must report busy).
	unlockProbe, acquired, probeErr := tryLockSession(mgr1.lockPath)
	if probeErr != nil {
		close(releaseSet)
		t.Fatalf("tryLockSession: %v", probeErr)
	}
	if acquired {
		_ = unlockProbe()
		close(releaseSet)
		t.Fatal("lock was released before blocked Set completed")
	}

	// Release blocked Set; mgr1's worker completes and unlocks, then mgr2 acquires lock and saves newerGrant.
	close(releaseSet)
	select {
	case err2 := <-mgr2Done:
		if err2 != nil {
			t.Fatalf("mgr2 save failed: %v", err2)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("mgr2 did not finish after blocked write released")
	}

	// Wait for any remaining in-flight store call and verify the newer update was NOT overwritten!
	store.Wait()
	finalGrant, err := mgr2.Access(context.Background())
	if err != nil {
		t.Fatalf("final Access: %v", err)
	}
	if finalGrant.AccessToken != newerGrant.AccessToken {
		t.Fatalf("blocked write overwrote later update: got %q, want %q", finalGrant.AccessToken, newerGrant.AccessToken)
	}
}

type setBlockingStore struct {
	*credtest.Memory
	onSet func()
}

func (s *setBlockingStore) Set(k credstore.Key, secret string) error {
	if s.onSet != nil {
		s.onSet()
	}
	return s.Memory.Set(k, secret)
}

func TestCloudflareRefreshRecoveryCategories(t *testing.T) {
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
	const secretSentinel = "SECRET-RECOVERY-SENTINEL-445566"

	seedExpired := func(t *testing.T, srvURL string) (*Manager, *credtest.Memory) {
		t.Helper()
		store := credtest.NewMemory()
		dir := t.TempDir()
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		client := newTestClient(t, srvURL, "client-rec")
		client.now = func() time.Time { return now }
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}
		mgr.now = func() time.Time { return now }
		raw, err := encodeSession(Session{
			Version:  sessionVersion,
			ClientID: "client-rec",
			Grant: Grant{
				AccessToken:  "old-access",
				RefreshToken: "old-refresh-" + secretSentinel,
				Scopes:       scopes,
				IssuedAt:     now.Add(-2 * time.Hour),
				ExpiresAt:    now.Add(-1 * time.Hour),
			},
		}, ServiceName("prod", "client-rec"))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Set(sessionKey, raw); err != nil {
			t.Fatal(err)
		}
		return mgr, store
	}

	cases := []struct {
		name         string
		handler      http.HandlerFunc
		wantErr      error
		wantNotErr   error
		keepExisting bool
	}{
		{
			name: "revoked-grant",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"error":"invalid_grant","error_description":"%s"}`, secretSentinel)
			},
			wantErr:      ErrInvalidGrant,
			wantNotErr:   ErrProviderUnavailable,
			keepExisting: true,
		},
		{
			name: "refused-request",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"error":"invalid_client","error_description":"%s"}`, secretSentinel)
			},
			wantErr:      ErrAuthorizationFailed,
			wantNotErr:   ErrInvalidGrant,
			keepExisting: true,
		},
		{
			name: "unavailable-endpoint-503",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprintf(w, "outage %s", secretSentinel)
			},
			wantErr:      ErrProviderUnavailable,
			wantNotErr:   ErrInvalidGrant,
			keepExisting: true,
		},
		{
			name: "ambiguous-delivery-cut-connection",
			handler: func(w http.ResponseWriter, r *http.Request) {
				panic(http.ErrAbortHandler)
			},
			wantErr:      ErrProviderUnavailable,
			wantNotErr:   ErrInvalidGrant,
			keepExisting: true,
		},
		{
			name: "malformed-replacement",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				fmt.Fprintf(w, `{"access_token":"new","refresh_token":"","token_type":"bearer","expires_in":3600,"extra":"%s"}`, secretSentinel)
			},
			wantErr:      ErrInvalidResponse,
			wantNotErr:   ErrInvalidGrant,
			keepExisting: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				tc.handler(w, r)
			}))
			defer srv.Close()

			mgr, store := seedExpired(t, srv.URL)
			before, _ := store.Get(sessionKey)
			_, err := mgr.Access(context.Background())
			if err == nil {
				t.Fatalf("expected error %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantNotErr != nil && errors.Is(err, tc.wantNotErr) {
				t.Fatalf("err %v unexpectedly wrapped %v", err, tc.wantNotErr)
			}
			if strings.Contains(err.Error(), secretSentinel) {
				t.Fatalf("error leaked sentinel: %q", err.Error())
			}
			if calls.Load() != 1 {
				t.Fatalf("refresh made %d attempts, want 1 (no automatic retry)", calls.Load())
			}
			if tc.keepExisting {
				after, getErr := store.Get(sessionKey)
				if getErr != nil || after != before {
					t.Fatalf("failed refresh altered saved session")
				}
			}
		})
	}
}

func TestCloudflareLogoutIsLocalByDefault(t *testing.T) {
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

	t.Run("default-logout-deletes-locally-only", func(t *testing.T) {
		fake, srv := newTestFakeServer(t)
		store := credtest.NewMemory()
		dir := t.TempDir()
		client := newTestClient(t, srv.URL, "client-logout")
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}
		loginThroughFake(t, mgr, fake, "client-logout", "g-lo", scopes, 3600)
		beforeCalls := len(fake.Calls())

		out, err := mgr.Logout(context.Background(), false)
		if err != nil || out.Local != LogoutLocalRemoved || out.Revocation != LogoutRevokeNotRequested {
			t.Fatalf("Logout(false): out=%+v err=%v", out, err)
		}
		if store.Len() != 0 {
			t.Fatalf("store still holds %d entries after logout", store.Len())
		}
		info, err := mgr.Inspect(context.Background())
		if err != nil || info.State != StateSignedOut {
			t.Fatalf("Inspect after logout = %+v, err=%v; want signed_out", info, err)
		}
		// Zero provider calls (no revoke, no token deletion) on default logout.
		if afterCalls := len(fake.Calls()); afterCalls != beforeCalls {
			t.Fatalf("default logout made %d provider calls, want 0: %+v", afterCalls-beforeCalls, fake.Calls()[beforeCalls:])
		}
	})

	t.Run("explicit-revoke-succeeds-and-never-touches-children", func(t *testing.T) {
		fake, srv := newTestFakeServer(t)
		store := credtest.NewMemory()
		dir := t.TempDir()
		client := newTestClient(t, srv.URL, "client-revoke")
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}
		loginThroughFake(t, mgr, fake, "client-revoke", "g-rev", scopes, 3600)
		grant, err := mgr.Access(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		beforeCalls := len(fake.Calls())

		out, err := mgr.Logout(context.Background(), true)
		if err != nil || out.Local != LogoutLocalRemoved || out.Revocation != LogoutRevokeRevoked {
			t.Fatalf("Logout(true): out=%+v err=%v", out, err)
		}
		if store.Len() != 0 {
			t.Fatalf("store still holds entry after revoke logout")
		}
		newCalls := fake.Calls()[beforeCalls:]
		if len(newCalls) != 1 || newCalls[0].Operation != "revoke" || newCalls[0].Status != 200 {
			t.Fatalf("expected single revoke call, got %+v", newCalls)
		}
		// Refresh token must now be revoked at the provider.
		if _, err := client.Refresh(context.Background(), grant.RefreshToken); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("refresh after revoke = %v, want ErrInvalidGrant", err)
		}
	})

	t.Run("explicit-revoke-failure-still-deletes-locally", func(t *testing.T) {
		fake, srv := newTestFakeServer(t)
		store := credtest.NewMemory()
		dir := t.TempDir()
		client := newTestClient(t, srv.URL, "client-revfail")
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}
		loginThroughFake(t, mgr, fake, "client-revfail", "g-rf", scopes, 3600)
		fake.SetFault(cftest.OAuthFault{Operation: "revoke", Phase: "before", Mode: "status", Status: 503})

		out, err := mgr.Logout(context.Background(), true)
		if !errors.Is(err, ErrRevocationFailed) {
			t.Fatalf("Logout(true) err = %v, want ErrRevocationFailed", err)
		}
		if out.Local != LogoutLocalRemoved || out.Revocation != LogoutRevokeFailed {
			t.Fatalf("Logout(true) outcome = %+v, want removed + failed", out)
		}
		if errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("local removal succeeded but error wrapped ErrStoreUnavailable: %v", err)
		}
		if store.Len() != 0 {
			t.Fatalf("local session must still be deleted when remote revocation fails")
		}
	})
}

func TestLockSessionCancellationReleasesWaiter(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "session.lock")
	unlock1, err := lockSession(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("lock 1: %v", err)
	}

	// Start a waiter with a cancellable context, then cancel it while lock 1 is still held.
	ctx, cancel := context.WithCancel(context.Background())
	waitDone := make(chan error, 1)
	go func() {
		unlock2, err := lockSession(ctx, lockPath)
		if err == nil {
			_ = unlock2()
		}
		waitDone <- err
	}()
	cancel()
	select {
	case err := <-waitDone:
		if !errors.Is(err, context.Canceled) {
			_ = unlock1()
			t.Fatalf("canceled waiter err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		_ = unlock1()
		t.Fatal("canceled waiter did not return")
	}

	// Release lock 1; the canceled waiter must release its lock when it wakes so a fresh caller can acquire it.
	if err := unlock1(); err != nil {
		t.Fatalf("unlock 1: %v", err)
	}
	unlock3, err := lockSession(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("lock 3 after canceled waiter: %v", err)
	}
	if err := unlock3(); err != nil {
		t.Fatalf("unlock 3: %v", err)
	}
}

func TestLoginRefusesUnreadableSessionBeforeAuthorize(t *testing.T) {
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	const clientID = "client-precheck"

	seedPayload := func(t *testing.T, raw string) (*Manager, *credtest.Memory, string) {
		t.Helper()
		_, srv := newTestFakeServer(t)
		store := credtest.NewMemory()
		if err := store.Set(sessionKey, raw); err != nil {
			t.Fatal(err)
		}
		client := newTestClient(t, srv.URL, clientID)
		mgr, err := NewManager(client, store, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return mgr, store, raw
	}

	cases := []struct {
		name string
		raw  string
	}{
		{name: "unreadable-text", raw: `{"v":999,"corrupt":true}`},
		{
			name: "other-client",
			raw: func() string {
				payload, err := encodeSession(Session{
					Version:  sessionVersion,
					ClientID: "client-other",
					Grant: Grant{
						AccessToken:  "access-other",
						RefreshToken: "refresh-other",
						Scopes:       scopes,
						IssuedAt:     now,
						ExpiresAt:    now.Add(time.Hour),
					},
				}, ServiceName("prod", "client-other"))
				if err != nil {
					t.Fatal(err)
				}
				return payload
			}(),
		},
		{
			name: "other-version",
			raw: fmt.Sprintf(
				`{"v":2,"c":%q,"a":"access-v2","r":"refresh-v2","s":["account-settings.read","zone.read","offline_access"],"i":%d,"e":%d}`,
				clientID, now.Unix(), now.Add(time.Hour).Unix(),
			),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, store, raw := seedPayload(t, tc.raw)
			started := false
			_, err := mgr.Login(context.Background(), Authorization{
				Scopes: scopes,
				Start: func(string) error {
					started = true
					return errors.New("Authorize Start must not run for an unreadable saved session")
				},
			})
			if started {
				t.Fatal("Authorize Start was called")
			}
			if !errors.Is(err, ErrCorruptSession) {
				t.Fatalf("err = %v, want ErrCorruptSession", err)
			}
			got, getErr := store.Get(sessionKey)
			if getErr != nil || got != raw {
				t.Fatalf("stored session changed: got %q err %v", got, getErr)
			}
		})
	}
}

func TestLoginAllowsExpiredSavedSession(t *testing.T) {
	fake, srv := newTestFakeServer(t)
	store := credtest.NewMemory()
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	const clientID = "client-expired-login"
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

	raw, err := encodeSession(Session{
		Version:  sessionVersion,
		ClientID: clientID,
		Grant: Grant{
			AccessToken: "old-access",
			Scopes:      scopes,
			IssuedAt:    now.Add(-2 * time.Hour),
			ExpiresAt:   now.Add(-1 * time.Hour),
		},
	}, ServiceName("prod", clientID))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(sessionKey, raw); err != nil {
		t.Fatal(err)
	}
	if _, decErr := decodeSession(raw, clientID); decErr != nil {
		t.Fatalf("expired session must decode: %v", decErr)
	}

	client := newTestClient(t, srv.URL, clientID)
	client.now = func() time.Time { return now }
	mgr, err := NewManager(client, store, dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr.now = func() time.Time { return now }

	inspected, err := mgr.Inspect(context.Background())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if inspected.State != StateExpired {
		t.Fatalf("Inspect state = %q, want %q", inspected.State, StateExpired)
	}

	info := loginThroughFake(t, mgr, fake, clientID, "g-expired-login", scopes, 3600)
	if info.State != StateSignedIn || !info.Persistent {
		t.Fatalf("info = %+v, want signed_in persistent", info)
	}
	got, getErr := store.Get(sessionKey)
	if getErr != nil || got == raw {
		t.Fatalf("login did not replace expired session: err=%v same=%v", getErr, got == raw)
	}
}

func TestLoginRefusesToOverwriteUnreadableSession(t *testing.T) {
	fake, srv := newTestFakeServer(t)
	store := credtest.NewMemory()
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	const clientID = "client-corrupt"
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
	readable, err := encodeSession(Session{
		Version:  sessionVersion,
		ClientID: clientID,
		Grant: Grant{
			AccessToken:  "access-before",
			RefreshToken: "refresh-before",
			Scopes:       scopes,
			IssuedAt:     now,
			ExpiresAt:    now.Add(time.Hour),
		},
	}, ServiceName("prod", clientID))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(sessionKey, readable); err != nil {
		t.Fatal(err)
	}
	client := newTestClient(t, srv.URL, clientID)
	mgr, err := NewManager(client, store, dir)
	if err != nil {
		t.Fatal(err)
	}
	const corrupt = `{"v":999,"corrupt":true}`
	simErr := make(chan error, 1)
	started := false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	info, err := mgr.Login(ctx, Authorization{
		Scopes: scopes,
		Start: func(startURL string) error {
			started = true
			if setErr := store.Set(sessionKey, corrupt); setErr != nil {
				return setErr
			}
			go func() {
				parsed, _ := url.Parse(startURL)
				fake.Configure(cftest.OAuthConfig{
					ClientID:    clientID,
					GrantID:     "g-corrupt",
					RedirectURI: "http://" + parsed.Host + "/oauth/callback",
					Scopes:      scopes,
					ExpiresIn:   3600,
				})
				hc := noRedirectClient()
				r1, e := hc.Get(startURL)
				if e != nil {
					simErr <- e
					cancel()
					return
				}
				r1.Body.Close()
				r2, e := hc.Get(r1.Header.Get("Location"))
				if e != nil {
					simErr <- e
					cancel()
					return
				}
				r2.Body.Close()
				r3, e := hc.Get(r2.Header.Get("Location"))
				if e != nil {
					simErr <- e
					cancel()
					return
				}
				r3.Body.Close()
				simErr <- nil
			}()
			return nil
		},
	})
	if !started {
		t.Fatal("Authorize Start was not called")
	}
	if e := <-simErr; e != nil {
		t.Fatalf("sim: %v", e)
	}
	if !errors.Is(err, ErrCorruptSession) {
		t.Fatalf("err = %v, want ErrCorruptSession", err)
	}
	if info.Persistent {
		t.Fatalf("expected non-persistent info, got %+v", info)
	}
	got, getErr := store.Get(sessionKey)
	if getErr != nil || got != corrupt {
		t.Fatalf("unreadable saved session was modified: got %q err %v", got, getErr)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type getBlockingStore struct {
	*credtest.Memory
	onGet func()
}

func (s *getBlockingStore) Get(k credstore.Key) (string, error) {
	if s.onGet != nil {
		s.onGet()
	}
	return s.Memory.Get(k)
}

func TestCloudflareLogoutStalledProviderStillDeletesLocally(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := credtest.NewMemory()
		dir := t.TempDir()
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

		var revokeStarted atomic.Bool
		client, err := New("client-stalled-revoke", Endpoints{
			AuthorizeURL: "http://127.0.0.1:18787/oauth2/auth",
			TokenURL:     "http://127.0.0.1:18787/oauth2/token",
			RevokeURL:    "http://127.0.0.1:18787/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		client.now = func() time.Time { return now }
		client.http = &http.Client{
			Timeout: oauthHTTPTimeout,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				revokeStarted.Store(true)
				<-r.Context().Done()
				return nil, r.Context().Err()
			}),
		}

		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}
		mgr.now = func() time.Time { return now }

		raw, err := encodeSession(Session{
			Version:  sessionVersion,
			ClientID: "client-stalled-revoke",
			Grant: Grant{
				AccessToken:  "access-stalled",
				RefreshToken: "refresh-stalled",
				Scopes:       scopes,
				IssuedAt:     now,
				ExpiresAt:    now.Add(time.Hour),
			},
		}, ServiceName("prod", "client-stalled-revoke"))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Set(sessionKey, raw); err != nil {
			t.Fatal(err)
		}

		out, err := mgr.Logout(context.Background(), true)
		if !revokeStarted.Load() {
			t.Fatal("revocation request was never started")
		}
		if !errors.Is(err, ErrRevocationFailed) {
			t.Fatalf("err = %v, want ErrRevocationFailed", err)
		}
		if errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("stalled revocation caused store timeout error: %v", err)
		}
		if out.Local != LogoutLocalRemoved || out.Revocation != LogoutRevokeFailed {
			t.Fatalf("outcome = %+v, want local=removed revocation=failed", out)
		}
		if store.Len() != 0 {
			t.Fatalf("saved session was not deleted after stalled provider revocation (store.Len() = %d)", store.Len())
		}
	})
}

func TestCloudflareAccessBlockedReadTimesOutAndNeverRefreshes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := credtest.NewMemory()
		dir := t.TempDir()
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

		var refreshCalls atomic.Int32
		client, err := New("client-blocked-read", Endpoints{
			AuthorizeURL: "http://127.0.0.1:18787/oauth2/auth",
			TokenURL:     "http://127.0.0.1:18787/oauth2/token",
			RevokeURL:    "http://127.0.0.1:18787/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		client.now = func() time.Time { return now }
		client.http = &http.Client{
			Timeout: oauthHTTPTimeout,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				refreshCalls.Add(1)
				return nil, errors.New("abandoned read must never call refresh")
			}),
		}

		raw, err := encodeSession(Session{
			Version:  sessionVersion,
			ClientID: "client-blocked-read",
			Grant: Grant{
				AccessToken:  "old-access",
				RefreshToken: "old-refresh",
				Scopes:       scopes,
				IssuedAt:     now.Add(-2 * time.Hour),
				ExpiresAt:    now.Add(-1 * time.Hour),
			},
		}, ServiceName("prod", "client-blocked-read"))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Set(sessionKey, raw); err != nil {
			t.Fatal(err)
		}

		getStarted := make(chan struct{})
		releaseGet := make(chan struct{})
		var once sync.Once
		blockedStore := &getBlockingStore{
			Memory: store,
			onGet: func() {
				once.Do(func() { close(getStarted) })
				<-releaseGet
			},
		}

		mgr, err := NewManager(client, blockedStore, dir)
		if err != nil {
			t.Fatal(err)
		}
		mgr.now = func() time.Time { return now }

		// Call Access with context.Background(): must time out after storeTimeout, NOT block forever!
		errCh := make(chan error, 1)
		go func() {
			_, err := mgr.Access(context.Background())
			errCh <- err
		}()
		<-getStarted
		err = <-errCh
		if !errors.Is(err, ErrStoreUnavailable) || !errors.Is(err, credstore.ErrGivenUp) {
			close(releaseGet)
			t.Fatalf("err = %v, want ErrStoreUnavailable wrapping ErrGivenUp", err)
		}

		// Lock must remain held while the abandoned Get is still blocked.
		unlockProbe, acquired, probeErr := tryLockSession(mgr.lockPath)
		if probeErr != nil {
			close(releaseGet)
			t.Fatalf("tryLockSession: %v", probeErr)
		}
		if acquired {
			_ = unlockProbe()
			close(releaseGet)
			t.Fatal("lock was released while blocked Get was still in flight")
		}

		// Unblock Get; worker must exit without initiating Refresh and release the lock.
		close(releaseGet)
		synctest.Wait()
		if n := refreshCalls.Load(); n != 0 {
			t.Fatalf("abandoned read triggered %d refresh call(s), want 0", n)
		}
		unlockAfter, acquiredAfter, probeErr := tryLockSession(mgr.lockPath)
		if probeErr != nil || !acquiredAfter {
			t.Fatalf("lock was not released after abandoned Get finished: acquired=%t err=%v", acquiredAfter, probeErr)
		}
		_ = unlockAfter()
	})

	t.Run("cancel-during-provider-refresh-is-provider-error-not-store-timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := credtest.NewMemory()
			dir := t.TempDir()
			now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
			scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

			refreshStarted := make(chan struct{})
			client, err := New("client-cancel-refresh", Endpoints{
				AuthorizeURL: "http://127.0.0.1:18787/oauth2/auth",
				TokenURL:     "http://127.0.0.1:18787/oauth2/token",
				RevokeURL:    "http://127.0.0.1:18787/oauth2/revoke",
				CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			})
			if err != nil {
				t.Fatal(err)
			}
			client.now = func() time.Time { return now }
			client.http = &http.Client{
				Timeout: oauthHTTPTimeout,
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					close(refreshStarted)
					<-r.Context().Done()
					return nil, r.Context().Err()
				}),
			}

			raw, err := encodeSession(Session{
				Version:  sessionVersion,
				ClientID: "client-cancel-refresh",
				Grant: Grant{
					AccessToken:  "old-access",
					RefreshToken: "old-refresh",
					Scopes:       scopes,
					IssuedAt:     now.Add(-2 * time.Hour),
					ExpiresAt:    now.Add(-1 * time.Hour),
				},
			}, ServiceName("prod", "client-cancel-refresh"))
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(sessionKey, raw); err != nil {
				t.Fatal(err)
			}

			mgr, err := NewManager(client, store, dir)
			if err != nil {
				t.Fatal(err)
			}
			mgr.now = func() time.Time { return now }

			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				_, err := mgr.Access(ctx)
				errCh <- err
			}()
			<-refreshStarted
			cancel()
			err = <-errCh
			if !errors.Is(err, ErrProviderUnavailable) || !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want ErrProviderUnavailable wrapping context.Canceled", err)
			}
			if errors.Is(err, ErrStoreUnavailable) || errors.Is(err, credstore.ErrGivenUp) {
				t.Fatalf("provider cancellation misclassified as store error: %v", err)
			}
			synctest.Wait()
			unlock, acquired, probeErr := tryLockSession(mgr.lockPath)
			if probeErr != nil || !acquired {
				t.Fatalf("lock was not released after provider refresh cancellation: acquired=%t err=%v", acquired, probeErr)
			}
			_ = unlock()
		})
	})
}

func TestCloudflareAccessPrefersUnsavedLocalGrant(t *testing.T) {
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

	t.Run("refused-login-over-existing-fresh-session", func(t *testing.T) {
		fake, srv := newTestFakeServer(t)
		store := credtest.NewMemory()
		dir := t.TempDir()
		client := newTestClient(t, srv.URL, "client-unsaved-login")
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}

		// Login A succeeds and saves to store.
		loginThroughFake(t, mgr, fake, "client-unsaved-login", "g-a", scopes, 3600)
		grantA, err := mgr.Access(context.Background())
		if err != nil {
			t.Fatal(err)
		}

		// Store now refuses writes; Login B authorizes a new grant whose save fails.
		store.SetErr = fmt.Errorf("%w: write refused", credstore.ErrUnavailable)
		simErr := make(chan error, 1)
		started := false
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		infoB, err := mgr.Login(ctx, Authorization{
			Scopes: scopes,
			Start: func(startURL string) error {
				started = true
				go func() {
					parsed, _ := url.Parse(startURL)
					fake.Configure(cftest.OAuthConfig{
						ClientID:    "client-unsaved-login",
						GrantID:     "g-b",
						RedirectURI: "http://" + parsed.Host + "/oauth/callback",
						Scopes:      scopes,
						ExpiresIn:   3600,
					})
					hc := noRedirectClient()
					r1, e := hc.Get(startURL)
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r1.Body.Close()
					r2, e := hc.Get(r1.Header.Get("Location"))
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r2.Body.Close()
					r3, e := hc.Get(r2.Header.Get("Location"))
					if e != nil {
						simErr <- e
						cancel()
						return
					}
					r3.Body.Close()
					simErr <- nil
				}()
				return nil
			},
		})
		if started {
			if e := <-simErr; e != nil {
				t.Fatalf("sim: %v", e)
			}
		}
		if !errors.Is(err, ErrStoreUnavailable) || infoB.State != StateSessionOnly {
			t.Fatalf("login B = %+v err=%v, want session_only + ErrStoreUnavailable", infoB, err)
		}

		// Next Access in the same process MUST return Grant B, not the older saved Grant A!
		got, err := mgr.Access(context.Background())
		if err != nil {
			t.Fatalf("Access after refused login save: %v", err)
		}
		if got.AccessToken == grantA.AccessToken {
			t.Fatal("Access returned stale saved Grant A instead of unsaved Login B grant")
		}
	})

	t.Run("second-access-after-failed-refresh-save", func(t *testing.T) {
		fake, srv := newTestFakeServer(t)
		store := credtest.NewMemory()
		dir := t.TempDir()
		curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return curTime }

		client := newTestClient(t, srv.URL, "client-unsaved-refresh")
		client.now = nowFn
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}
		mgr.now = nowFn

		loginThroughFake(t, mgr, fake, "client-unsaved-refresh", "g-ur", scopes, 60)

		// Advance past expiry and refuse store writes so rotating refresh succeeds at fake but fails to save.
		store.SetErr = fmt.Errorf("%w: write refused", credstore.ErrUnavailable)
		curTime = curTime.Add(61 * time.Second)
		grantB, err := mgr.Access(context.Background())
		if !errors.Is(err, ErrPersistenceFailed) || grantB.AccessToken == "" {
			t.Fatalf("first Access err=%v token=%q, want ErrPersistenceFailed + renewed grant", err, grantB.AccessToken)
		}

		// Second Access in the same process MUST return Grant B without retrying the consumed saved refresh token!
		got2, err := mgr.Access(context.Background())
		if err != nil {
			t.Fatalf("second Access after failed refresh persistence failed: %v", err)
		}
		if got2.AccessToken != grantB.AccessToken {
			t.Fatalf("second Access token = %q, want renewed %q", got2.AccessToken, grantB.AccessToken)
		}

		// When Grant B itself expires in the same process, Access refreshes using Grant B's refresh token (R2), not consumed R1!
		curTime = curTime.Add(61 * time.Second)
		grantC, err := mgr.Access(context.Background())
		if err != nil {
			t.Fatalf("third Access refreshing unsaved Grant B failed: %v", err)
		}
		if grantC.AccessToken == "" || grantC.AccessToken == grantB.AccessToken {
			t.Fatalf("third Access did not produce new token from Grant B's refresh token")
		}
	})
}

type deleteBlockingStore struct {
	*credtest.Memory
	onDelete func()
}

func (s *deleteBlockingStore) Delete(k credstore.Key) (bool, error) {
	if s.onDelete != nil {
		s.onDelete()
	}
	return s.Memory.Delete(k)
}

func TestCloudflareLogoutLateWorkerReleaseHasNoDataRace(t *testing.T) {
	t.Run("late-delete-after-timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := credtest.NewMemory()
			dir := t.TempDir()
			now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
			scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

			client := newTestClient(t, "http://127.0.0.1:18787", "client-late-del")
			client.now = func() time.Time { return now }
			raw, err := encodeSession(Session{
				Version:  sessionVersion,
				ClientID: "client-late-del",
				Grant: Grant{
					AccessToken:  "access-late-del",
					RefreshToken: "refresh-late-del",
					Scopes:       scopes,
					IssuedAt:     now,
					ExpiresAt:    now.Add(time.Hour),
				},
			}, ServiceName("prod", "client-late-del"))
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(sessionKey, raw); err != nil {
				t.Fatal(err)
			}

			delStarted := make(chan struct{})
			releaseDel := make(chan struct{})
			var once sync.Once
			blocked := &deleteBlockingStore{
				Memory: store,
				onDelete: func() {
					once.Do(func() { close(delStarted) })
					<-releaseDel
				},
			}
			mgr, err := NewManager(client, blocked, dir)
			if err != nil {
				t.Fatal(err)
			}
			mgr.now = func() time.Time { return now }

			// Release the blocked Delete on a separate timer just after the store timeout so
			// there is no happens-before edge between the caller's timeout path and the worker.
			releaseTimer := time.AfterFunc(mgr.storeTimeout+time.Nanosecond, func() {
				close(releaseDel)
			})
			defer releaseTimer.Stop()

			out, err := mgr.Logout(context.Background(), false)
			if !errors.Is(err, ErrStoreUnavailable) || out.Local != LogoutLocalFailed {
				<-releaseDel
				synctest.Wait()
				t.Fatalf("got out=%+v err=%v, want Local=failed + ErrStoreUnavailable", out, err)
			}
			// Wait for the late worker to unblock and finish so -race detects any unsynchronized writes.
			<-delStarted
			<-releaseDel
			synctest.Wait()
		})
	})

	t.Run("late-lookup-after-timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := credtest.NewMemory()
			dir := t.TempDir()
			now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
			scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

			client := newTestClient(t, "http://127.0.0.1:18787", "client-late-get")
			client.now = func() time.Time { return now }
			raw, err := encodeSession(Session{
				Version:  sessionVersion,
				ClientID: "client-late-get",
				Grant: Grant{
					AccessToken:  "access-late-get",
					RefreshToken: "refresh-late-get",
					Scopes:       scopes,
					IssuedAt:     now,
					ExpiresAt:    now.Add(time.Hour),
				},
			}, ServiceName("prod", "client-late-get"))
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(sessionKey, raw); err != nil {
				t.Fatal(err)
			}

			getStarted := make(chan struct{})
			releaseGet := make(chan struct{})
			var getCount atomic.Int32
			blocked := &getBlockingStore{
				Memory: store,
				onGet: func() {
					// Block only the first Get (the revocation token lookup); allow delete verification Get to finish.
					if getCount.Add(1) == 1 {
						close(getStarted)
						<-releaseGet
					}
				},
			}
			mgr, err := NewManager(client, blocked, dir)
			if err != nil {
				t.Fatal(err)
			}
			mgr.now = func() time.Time { return now }

			// Release the blocked Get on a separate timer just after the store timeout so
			// the late lookup worker runs without synchronization against the caller.
			releaseTimer := time.AfterFunc(mgr.storeTimeout+time.Nanosecond, func() {
				close(releaseGet)
			})
			defer releaseTimer.Stop()

			out, err := mgr.Logout(context.Background(), true)
			if !errors.Is(err, ErrRevocationFailed) || out.Revocation != LogoutRevokeLookupFailed {
				<-releaseGet
				synctest.Wait()
				t.Fatalf("got out=%+v err=%v, want Revocation=lookup_failed + ErrRevocationFailed", out, err)
			}
			if out.Local != LogoutLocalRemoved {
				<-releaseGet
				synctest.Wait()
				t.Fatalf("got Local=%q, want removed", out.Local)
			}
			<-getStarted
			<-releaseGet
			synctest.Wait()
		})
	})
}

func TestCloudflareLogoutBlockedLookupDoesNotHangDeletion(t *testing.T) {
	t.Run("permanently-blocked-lookup-still-deletes-locally", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := credtest.NewMemory()
			dir := t.TempDir()
			now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
			scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}

			client := newTestClient(t, "http://127.0.0.1:18787", "client-blocked-lookup")
			client.now = func() time.Time { return now }
			raw, err := encodeSession(Session{
				Version:  sessionVersion,
				ClientID: "client-blocked-lookup",
				Grant: Grant{
					AccessToken:  "access-bl",
					RefreshToken: "refresh-bl",
					Scopes:       scopes,
					IssuedAt:     now,
					ExpiresAt:    now.Add(time.Hour),
				},
			}, ServiceName("prod", "client-blocked-lookup"))
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(sessionKey, raw); err != nil {
				t.Fatal(err)
			}

			releaseGet := make(chan struct{})
			defer func() {
				close(releaseGet)
				synctest.Wait()
			}()
			var getCount atomic.Int32
			blocked := &getBlockingStore{
				Memory: store,
				onGet: func() {
					if getCount.Add(1) == 1 {
						<-releaseGet
					}
				},
			}
			mgr, err := NewManager(client, blocked, dir)
			if err != nil {
				t.Fatal(err)
			}
			mgr.now = func() time.Time { return now }

			// Caller uses context.Background() and does NOT releaseGet until Logout has returned!
			out, err := mgr.Logout(context.Background(), true)
			if !errors.Is(err, ErrRevocationFailed) || out.Revocation != LogoutRevokeLookupFailed {
				t.Fatalf("out=%+v err=%v, want Revocation=lookup_failed + ErrRevocationFailed", out, err)
			}
			if out.Local != LogoutLocalRemoved {
				t.Fatalf("out.Local = %q, want removed", out.Local)
			}
			if store.Len() != 0 {
				t.Fatalf("store still holds %d entries after logout", store.Len())
			}
		})
	})

	t.Run("blocked-lookup-and-blocked-delete-returns-bounded-failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := credtest.NewMemory()
			dir := t.TempDir()
			now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

			client := newTestClient(t, "http://127.0.0.1:18787", "client-blocked-both")
			client.now = func() time.Time { return now }

			release := make(chan struct{})
			defer func() {
				close(release)
				synctest.Wait()
			}()
			blocked := &deleteBlockingStore{
				Memory: store,
				onDelete: func() {
					<-release
				},
			}
			bothBlocked := &getBlockingStore{
				Memory: store,
				onGet: func() {
					<-release
				},
			}
			// Combine blocked Get and blocked Delete.
			combined := &dualBlockingStore{get: bothBlocked, del: blocked}
			mgr, err := NewManager(client, combined, dir)
			if err != nil {
				t.Fatal(err)
			}
			mgr.now = func() time.Time { return now }

			out, err := mgr.Logout(context.Background(), true)
			if !errors.Is(err, ErrRevocationFailed) || !errors.Is(err, ErrStoreUnavailable) {
				t.Fatalf("out=%+v err=%v, want both ErrRevocationFailed and ErrStoreUnavailable", out, err)
			}
			if out.Revocation != LogoutRevokeLookupFailed || out.Local != LogoutLocalFailed {
				t.Fatalf("out=%+v, want lookup_failed + local failed", out)
			}
		})
	})

	t.Run("lock-held-bounds-delete", func(t *testing.T) {
		store := credtest.NewMemory()
		dir := t.TempDir()
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

		client := newTestClient(t, "http://127.0.0.1:18787", "client-lock-held")
		client.now = func() time.Time { return now }
		mgr, err := NewManager(client, store, dir)
		if err != nil {
			t.Fatal(err)
		}
		mgr.now = func() time.Time { return now }
		mgr.storeTimeout = 100 * time.Millisecond

		unlock, err := lockSession(context.Background(), mgr.lockPath)
		if err != nil {
			t.Fatalf("lockSession: %v", err)
		}
		defer func() {
			if uErr := unlock(); uErr != nil {
				t.Errorf("unlock: %v", uErr)
			}
		}()

		type logoutResult struct {
			out LogoutOutcome
			err error
		}
		done := make(chan logoutResult, 1)
		go func() {
			out, err := mgr.Logout(context.Background(), false)
			done <- logoutResult{out: out, err: err}
		}()

		const watchdogLimit = 5 * time.Second
		watchdog := time.NewTimer(watchdogLimit)
		defer watchdog.Stop()

		var got logoutResult
		select {
		case got = <-done:
		case <-watchdog.C:
			if uErr := unlock(); uErr != nil {
				t.Errorf("unlock after watchdog: %v", uErr)
			}
			<-done
			t.Fatalf("Logout did not return within %v while session lock was held", watchdogLimit)
		}
		if !errors.Is(got.err, ErrStoreUnavailable) || got.out.Local != LogoutLocalFailed {
			t.Fatalf("out=%+v err=%v, want Local=failed + ErrStoreUnavailable", got.out, got.err)
		}
	})
}

type dualBlockingStore struct {
	get *getBlockingStore
	del *deleteBlockingStore
}

func (s *dualBlockingStore) Name() string                        { return s.get.Name() }
func (s *dualBlockingStore) Get(k credstore.Key) (string, error) { return s.get.Get(k) }
func (s *dualBlockingStore) Set(k credstore.Key, v string) error { return s.get.Set(k, v) }
func (s *dualBlockingStore) Delete(k credstore.Key) (bool, error) {
	return s.del.Delete(k)
}

func (m *Manager) saveSessionLocked(ctx context.Context, s Session) error {
	payload, err := encodeSession(s, m.service)
	if err != nil {
		return err
	}
	return m.runLockedStore(ctx, m.storeTimeout, func() error {
		return m.writeVerifiedPayload(payload)
	})
}

// refreshScopeRewrite controls how successful token responses present scope after login.
type refreshScopeRewrite int

const (
	refreshScopeAsIssued refreshScopeRewrite = iota
	refreshScopeOmitField
	refreshScopeEmptyString
)

func newRefreshScopeServer(t *testing.T, rewrite *refreshScopeRewrite) (*cftest.OAuthFake, *httptest.Server) {
	t.Helper()
	fake := cftest.NewOAuthFake()
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if r.URL.Path == "/oauth2/token" && rec.Code == http.StatusOK && json.Valid(rec.Body.Bytes()) {
			var body map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &body) == nil && body["access_token"] != nil {
				switch *rewrite {
				case refreshScopeOmitField:
					delete(body, "scope")
				case refreshScopeEmptyString:
					body["scope"] = ""
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(rec.Code)
				if err := json.NewEncoder(w).Encode(body); err != nil {
					t.Error(err)
				}
				return
			}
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
	return fake, srv
}

func TestCloudflareRefreshScopeOmittedKeepsPriorScopes(t *testing.T) {
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
	for _, path := range []string{"persistent", "local"} {
		t.Run(path, func(t *testing.T) {
			rewrite := refreshScopeAsIssued
			fake, srv := newRefreshScopeServer(t, &rewrite)
			curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
			nowFn := func() time.Time { return curTime }
			client := newTestClient(t, srv.URL, "client-scope-omit-"+path)
			client.now = nowFn
			var store credstore.Store = credtest.NewMemory()
			if path == "local" {
				store = credstore.None()
			}
			mgr, err := NewManager(client, store, t.TempDir())
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			mgr.now = nowFn
			loginThroughFake(t, mgr, fake, "client-scope-omit-"+path, "g-omit", scopes, 60)

			rewrite = refreshScopeOmitField
			curTime = curTime.Add(61 * time.Second)
			got, err := mgr.Access(context.Background())
			if err != nil {
				t.Fatalf("Access after omitted scope: %v", err)
			}
			if !slices.Equal(got.Scopes, scopes) {
				t.Fatalf("scopes = %v, want prior %v", got.Scopes, scopes)
			}
		})
	}
}

func TestCloudflareRefreshEmptyScopeRefusesAndLeavesSession(t *testing.T) {
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
	for _, path := range []string{"persistent", "local"} {
		t.Run(path, func(t *testing.T) {
			rewrite := refreshScopeAsIssued
			fake, srv := newRefreshScopeServer(t, &rewrite)
			curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
			nowFn := func() time.Time { return curTime }
			client := newTestClient(t, srv.URL, "client-scope-empty-"+path)
			client.now = nowFn
			mem := credtest.NewMemory()
			var store credstore.Store = mem
			if path == "local" {
				store = credstore.None()
			}
			mgr, err := NewManager(client, store, t.TempDir())
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			mgr.now = nowFn
			loginThroughFake(t, mgr, fake, "client-scope-empty-"+path, "g-empty", scopes, 60)

			var beforeRaw string
			if path == "persistent" {
				beforeRaw, err = mem.Get(sessionKey)
				if err != nil || beforeRaw == "" {
					t.Fatalf("read saved session: %v", err)
				}
			}
			before, err := mgr.Inspect(context.Background())
			if err != nil || !slices.Equal(before.Scopes, scopes) {
				t.Fatalf("Inspect before: %+v err=%v", before, err)
			}

			rewrite = refreshScopeEmptyString
			curTime = curTime.Add(61 * time.Second)
			_, err = mgr.Access(context.Background())
			if !errors.Is(err, ErrMissingRequiredScope) {
				t.Fatalf("Access err = %v, want ErrMissingRequiredScope", err)
			}

			after, err := mgr.Inspect(context.Background())
			if err != nil || !slices.Equal(after.Scopes, scopes) || after.ExpiresAt != before.ExpiresAt {
				t.Fatalf("session changed after refusal: before=%+v after=%+v err=%v", before, after, err)
			}
			if path == "persistent" {
				afterRaw, getErr := mem.Get(sessionKey)
				if getErr != nil || afterRaw != beforeRaw {
					t.Fatalf("stored session changed: before=%q after=%q err=%v", beforeRaw, afterRaw, getErr)
				}
			}
		})
	}
}
