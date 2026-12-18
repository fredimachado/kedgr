//go:build kedgr_e2e

package cfoauth

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func startSessionHelper(t *testing.T, srvURL, dir, service, clientID string, interruptBeforeSave bool) (*exec.Cmd, *bufio.Reader, *strings.Builder) {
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
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	return cmd, bufio.NewReader(stdout), &stderr
}

func readHelperLine(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	ch := make(chan string, 1)
	go func() {
		line, _ := r.ReadString('\n')
		ch <- strings.TrimSpace(line)
	}()
	select {
	case line := <-ch:
		return line
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for helper output")
		return ""
	}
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
	_, barrier := fake.ArmBarrier(cftest.OAuthFault{Operation: "refresh", Phase: "before", ClientID: clientID})
	defer barrier.Release()

	beforeCalls := len(fake.Calls())
	cmd1, r1, err1 := startSessionHelper(t, srv.URL, dir, service, clientID, false)
	defer func() { _ = cmd1.Wait() }()

	if line := readHelperLine(t, r1); line != "ACQUIRING_ACCESS" {
		t.Fatalf("proc1 unexpected start line %q (stderr %q)", line, err1.String())
	}
	select {
	case <-barrier.Reached:
	case <-time.After(15 * time.Second):
		t.Fatalf("proc1 did not reach refresh barrier (stderr %q)", err1.String())
	}

	// Start Process 2 while Process 1 holds the lock at the refresh barrier.
	cmd2, r2, err2 := startSessionHelper(t, srv.URL, dir, service, clientID, false)
	defer func() { _ = cmd2.Wait() }()
	if line := readHelperLine(t, r2); line != "ACQUIRING_ACCESS" {
		t.Fatalf("proc2 unexpected start line %q (stderr %q)", line, err2.String())
	}

	// Release Process 1's refresh; Process 1 saves replacement and unlocks; Process 2 reloads it without refreshing.
	barrier.Release()

	res1 := readHelperLine(t, r1)
	res2 := readHelperLine(t, r2)
	if err := cmd1.Wait(); err != nil {
		t.Fatalf("proc1 failed: %v (out=%q stderr=%q)", err, res1, err1.String())
	}
	if err := cmd2.Wait(); err != nil {
		t.Fatalf("proc2 failed: %v (out=%q stderr=%q)", err, res2, err2.String())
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
	cmd1, r1, err1 := startSessionHelper(t, srv.URL, dir, service, clientID, true)
	if line := readHelperLine(t, r1); line != "ACQUIRING_ACCESS" {
		_ = cmd1.Wait()
		t.Fatalf("proc1 start line %q (stderr %q)", line, err1.String())
	}
	if line := readHelperLine(t, r1); line != "INTERRUPTED_BEFORE_SAVE" {
		_ = cmd1.Wait()
		t.Fatalf("proc1 did not interrupt before save: %q (stderr %q)", line, err1.String())
	}
	if err := cmd1.Wait(); err == nil {
		t.Fatal("expected proc1 to exit non-zero on simulated crash")
	}

	// Subprocess 2 reads the old still-saved session, attempts refresh with the consumed token, and gets ErrInvalidGrant.
	cmd2, r2, err2 := startSessionHelper(t, srv.URL, dir, service, clientID, false)
	if line := readHelperLine(t, r2); line != "ACQUIRING_ACCESS" {
		_ = cmd2.Wait()
		t.Fatalf("proc2 start line %q (stderr %q)", line, err2.String())
	}
	res2 := readHelperLine(t, r2)
	err := cmd2.Wait()
	if err == nil || res2 != "RESULT:INVALID_GRANT" {
		t.Fatalf("proc2 result = %q err = %v (stderr %q), want RESULT:INVALID_GRANT", res2, err, err2.String())
	}
}
