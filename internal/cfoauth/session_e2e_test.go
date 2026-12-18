//go:build kedgr_e2e

package cfoauth

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore/credtest"
)

const (
	helperEnvMode      = "KEDGR_CFOAUTH_TEST_HELPER"
	helperEnvOrigin    = "KEDGR_CFOAUTH_TEST_ORIGIN"
	helperEnvDir       = "KEDGR_CFOAUTH_TEST_DIR"
	helperEnvService   = "KEDGR_CFOAUTH_TEST_SERVICE"
	helperEnvClientID  = "KEDGR_CFOAUTH_TEST_CLIENT"
	helperEnvInterrupt = "KEDGR_CFOAUTH_TEST_INTERRUPT_BEFORE_SAVE"
)

func TestCloudflareSessionHelperProcess(t *testing.T) {
	mode := os.Getenv(helperEnvMode)
	if mode == "" {
		return
	}
	origin := os.Getenv(helperEnvOrigin)
	dir := os.Getenv(helperEnvDir)
	service := os.Getenv(helperEnvService)
	clientID := os.Getenv(helperEnvClientID)

	store, err := credtest.NewFiles(dir, service)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR_STORE:%v\n", err)
		os.Exit(10)
	}
	client, err := New(clientID, Endpoints{
		AuthorizeURL: origin + "/oauth2/auth",
		TokenURL:     origin + "/oauth2/token",
		RevokeURL:    origin + "/oauth2/revoke",
		CallbackURL:  "http://127.0.0.1:0/oauth/callback",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR_CLIENT:%v\n", err)
		os.Exit(11)
	}
	mgr, err := NewManager(client, store, dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR_MGR:%v\n", err)
		os.Exit(12)
	}
	if os.Getenv(helperEnvInterrupt) == "1" {
		mgr.beforeSave = func() {
			fmt.Fprintln(os.Stdout, "INTERRUPTED_BEFORE_SAVE")
			os.Exit(42)
		}
	}

	fmt.Fprintln(os.Stdout, "ACQUIRING_ACCESS")
	grant, err := mgr.Access(context.Background())
	if err != nil {
		if errors.Is(err, ErrInvalidGrant) {
			fmt.Fprintln(os.Stdout, "RESULT:INVALID_GRANT")
			os.Exit(20)
		}
		fmt.Fprintf(os.Stderr, "ERR_ACCESS:%v\n", err)
		os.Exit(21)
	}
	fmt.Fprintf(os.Stdout, "RESULT:OK:%s\n", grant.AccessToken)
	os.Exit(0)
}

func seedExpiredFileSession(t *testing.T, fake *cftest.OAuthFake, srvURL, dir, service, clientID string) {
	t.Helper()
	store, err := credtest.NewFiles(dir, service)
	if err != nil {
		t.Fatalf("NewFiles: %v", err)
	}
	client := newTestClient(t, srvURL, clientID)
	mgr, err := NewManager(client, store, dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
	loginThroughFake(t, mgr, fake, clientID, "g-proc", scopes, 3600)
	grant, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatalf("seed Access: %v", err)
	}
	// Rewrite saved session with an already-expired timestamp so both subprocesses must refresh.
	past := time.Now().UTC().Add(-2 * time.Hour)
	grant.IssuedAt = past
	grant.ExpiresAt = past.Add(time.Hour)
	raw, err := encodeSession(Session{Version: sessionVersion, ClientID: clientID, Grant: grant}, service)
	if err != nil {
		t.Fatalf("encodeSession: %v", err)
	}
	if err := store.Set(sessionKey, raw); err != nil {
		t.Fatalf("store.Set expired: %v", err)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type sessionHelper struct {
	cmd    *exec.Cmd
	lines  chan string
	done   chan error
	stderr *lockedBuffer

	mu     sync.Mutex
	waited bool
	err    error
}

func startSessionHelper(t *testing.T, srvURL, dir, service, clientID string, interruptBeforeSave bool) *sessionHelper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCloudflareSessionHelperProcess$")
	env := append(os.Environ(),
		helperEnvMode+"=access",
		helperEnvOrigin+"="+srvURL,
		helperEnvDir+"="+dir,
		helperEnvService+"="+service,
		helperEnvClientID+"="+clientID,
	)
	if interruptBeforeSave {
		env = append(env, helperEnvInterrupt+"=1")
	}
	cmd.Env = env
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}

	h := &sessionHelper{
		cmd:    cmd,
		lines:  make(chan string, 8),
		done:   make(chan error, 1),
		stderr: stderr,
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			h.lines <- strings.TrimSpace(sc.Text())
		}
		close(h.lines)
		h.done <- cmd.Wait()
	}()
	t.Cleanup(func() { h.cleanup(t) })
	return h
}

func (h *sessionHelper) readLine(t *testing.T) string {
	t.Helper()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case line, ok := <-h.lines:
		if !ok {
			return ""
		}
		return line
	case <-timer.C:
		t.Fatalf("timed out waiting for helper output (stderr %q)", h.stderr.String())
		return ""
	}
}

func (h *sessionHelper) wait(t *testing.T) error {
	t.Helper()
	h.mu.Lock()
	if h.waited {
		err := h.err
		h.mu.Unlock()
		return err
	}
	h.mu.Unlock()

	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case err := <-h.done:
		h.mu.Lock()
		h.waited = true
		h.err = err
		h.mu.Unlock()
		return err
	case <-timer.C:
		h.cleanup(t)
		t.Fatalf("timed out waiting for helper exit (stderr %q)", h.stderr.String())
		return errors.New("helper exit timeout")
	}
}

func (h *sessionHelper) cleanup(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	if h.waited {
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()

	select {
	case err := <-h.done:
		h.mu.Lock()
		h.waited = true
		h.err = err
		h.mu.Unlock()
		return
	default:
	}

	if h.cmd.Process != nil {
		if err := h.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Logf("kill helper: %v", err)
		}
	}
	err := <-h.done
	h.mu.Lock()
	h.waited = true
	h.err = err
	h.mu.Unlock()
}

func TestCloudflareRefreshAcrossProcesses(t *testing.T) {
	fake, srv := newTestFakeServer(t)
	dir := filepath.Join(t.TempDir(), "session")
	const (
		clientID = "000000000000000000000000000000c1"
		service  = "kedgr-cloudflare-e2e-" + clientID
	)
	seedExpiredFileSession(t, fake, srv.URL, dir, service, clientID)

	// Arm a fake barrier on refresh so Process 1 holds the session file lock while Process 2 starts and waits.
	// defer runs before t.Cleanup so any failure releases the barrier before helpers are terminated and waited on.
	_, barrier := fake.ArmBarrier(cftest.OAuthFault{Operation: "refresh", Phase: "before", ClientID: clientID})
	defer barrier.Release()

	beforeCalls := len(fake.Calls())
	h1 := startSessionHelper(t, srv.URL, dir, service, clientID, false)

	if line := h1.readLine(t); line != "ACQUIRING_ACCESS" {
		t.Fatalf("proc1 unexpected start line %q (stderr %q)", line, h1.stderr.String())
	}
	select {
	case <-barrier.Reached:
	case <-time.After(15 * time.Second):
		t.Fatalf("proc1 did not reach refresh barrier (stderr %q)", h1.stderr.String())
	}

	// Start Process 2 while Process 1 holds the lock at the refresh barrier.
	h2 := startSessionHelper(t, srv.URL, dir, service, clientID, false)
	if line := h2.readLine(t); line != "ACQUIRING_ACCESS" {
		t.Fatalf("proc2 unexpected start line %q (stderr %q)", line, h2.stderr.String())
	}

	// Release Process 1's refresh; Process 1 saves replacement and unlocks; Process 2 reloads it without refreshing.
	barrier.Release()

	res1 := h1.readLine(t)
	res2 := h2.readLine(t)
	if err := h1.wait(t); err != nil {
		t.Fatalf("proc1 failed: %v (out=%q stderr=%q)", err, res1, h1.stderr.String())
	}
	if err := h2.wait(t); err != nil {
		t.Fatalf("proc2 failed: %v (out=%q stderr=%q)", err, res2, h2.stderr.String())
	}
	if !strings.HasPrefix(res1, "RESULT:OK:") || res1 != res2 {
		t.Fatalf("subprocesses received different tokens: proc1=%q proc2=%q", res1, res2)
	}

	var refreshes int
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "refresh" {
			refreshes++
		}
	}
	if refreshes != 1 {
		t.Fatalf("refresh calls across two subprocesses = %d, want 1", refreshes)
	}
}

func TestCloudflareRefreshAfterInterruptedSave(t *testing.T) {
	fake, srv := newTestFakeServer(t)
	dir := filepath.Join(t.TempDir(), "session")
	const (
		clientID = "000000000000000000000000000000c2"
		service  = "kedgr-cloudflare-e2e-" + clientID
	)
	seedExpiredFileSession(t, fake, srv.URL, dir, service, clientID)

	// Subprocess 1 exchanges the refresh token at the fake, then exits before writing the replacement to the store.
	h1 := startSessionHelper(t, srv.URL, dir, service, clientID, true)
	if line := h1.readLine(t); line != "ACQUIRING_ACCESS" {
		t.Fatalf("proc1 start line %q (stderr %q)", line, h1.stderr.String())
	}
	if line := h1.readLine(t); line != "INTERRUPTED_BEFORE_SAVE" {
		t.Fatalf("proc1 did not interrupt before save: %q (stderr %q)", line, h1.stderr.String())
	}
	if err := h1.wait(t); err == nil {
		t.Fatal("expected proc1 to exit non-zero on simulated crash")
	}

	// Subprocess 2 reads the old still-saved session, attempts refresh with the consumed token, and gets ErrInvalidGrant.
	h2 := startSessionHelper(t, srv.URL, dir, service, clientID, false)
	if line := h2.readLine(t); line != "ACQUIRING_ACCESS" {
		t.Fatalf("proc2 start line %q (stderr %q)", line, h2.stderr.String())
	}
	res2 := h2.readLine(t)
	err := h2.wait(t)
	if err == nil || res2 != "RESULT:INVALID_GRANT" {
		t.Fatalf("proc2 result = %q err = %v (stderr %q), want RESULT:INVALID_GRANT", res2, err, h2.stderr.String())
	}
}
