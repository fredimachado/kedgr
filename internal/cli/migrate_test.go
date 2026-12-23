package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/keycopy"
	"kedgr/internal/scope"
	"kedgr/internal/session"
	"kedgr/internal/setup"
)

func runMigrateCmd(args ...string) (int, string, string) {
	var out, errout bytes.Buffer
	code := Run(append([]string{"migrate"}, args...), &out, &errout)
	return code, out.String(), errout.String()
}

// A command-line mistake gets the usage line and exit 2 before the configuration, a credential or any request: the
// configuration named here does not exist.
func TestMigrateUsageErrors(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	missing := filepath.Join(t.TempDir(), "absent.json")
	empty := t.TempDir()
	for _, tc := range []struct {
		args []string
		text string
	}{
		{[]string{"-e", "dev", "--host", "op@b", "--", "x"}, "migrate takes no arguments"},
		{[]string{"-e", "dev", "--host", "op@b", "extra"}, "migrate takes no arguments"},
		{[]string{"--host", "op@b"}, "migrate needs -e ENV"},
		{[]string{"-e", "Dev", "--host", "op@b"}, "migrate needs -e ENV"},
		{[]string{"-e", "dev", "--host", "op@b", "--server", "b"}, "use only one of --host and --server"},
		{[]string{"-e", "dev", "--host", "op@b c"}, "invalid --host"},
		{[]string{"-e", "dev", "--host", "op@b", "--listen", "nowhere"}, ""},
		{[]string{"-e", "dev", "--host", "op@b", "--project", "Shop"}, "invalid --project"},
		{[]string{"-e", "dev", "--abort", "--host", "op@b", "--dry-run"}, "--dry-run cannot be used with --abort"},
		{[]string{"-e", "dev", "--abort", "--host", "op@b", "--listen", "10.0.0.2:7710"}, "--listen cannot be used with --abort"},
		{[]string{"-e", "dev", "--abort", "--host", "op@b", "--binary", "k"}, "--binary cannot be used with --abort"},
		{[]string{"-e", "dev", "--abort", "--host", "op@b", "--no-install-docker"}, "--no-install-docker cannot be used with --abort"},
		{[]string{"-e", "dev", "--abort"}, "migrate --abort needs --host USER@SERVER or --server NAME"},
		{[]string{"-e", "dev", "--abort", "--cleanup", "--host", "op@a"}, "use only one of --abort and --cleanup"},
		{[]string{"-e", "dev", "--cleanup", "--host", "op@a", "--listen", "10.0.0.2:7710"}, "--listen cannot be used with --cleanup"},
		{[]string{"-e", "dev", "--cleanup", "--host", "op@a", "--binary", "k"}, "--binary cannot be used with --cleanup"},
		{[]string{"-e", "dev", "--cleanup", "--host", "op@a", "--no-install-docker"}, "--no-install-docker cannot be used with --cleanup"},
		{[]string{"-e", "dev", "--cleanup"}, "migrate --cleanup needs --host USER@SERVER or --server NAME"},
		{[]string{"-e", "dev", "--abort", "--manifest-dir", manifestWithServers(t, "b ops@b 10.0.0.2")}, "migrate --abort needs --host USER@SERVER or --server NAME"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			code, out, errs := runMigrateCmd(append(tc.args, "--config", missing, "--manifest-dir", empty)...)
			if code != 2 || out != "" || !strings.Contains(errs, tc.text) || !strings.Contains(errs, migrateUsage) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errs)
			}
		})
	}
}

// A --server the manifest does not list is a usage mistake, refused before the configuration is read: the one named here
// does not exist (review r2 F8).
func TestMigrateRefusesAnUnknownServerBeforeTheConfiguration(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	missing := filepath.Join(t.TempDir(), "absent.json")
	for name, tc := range map[string]struct {
		servers []string
		text    string
	}{
		"unknown key": {[]string{"b ops@b 10.0.0.2"}, `the manifest of dev has no server "x": use one of b`},
		"no servers":  {nil, "the manifest of dev lists no servers"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errs := runMigrateCmd("-e", "dev", "--config", missing, "--manifest-dir", manifestWithServers(t, tc.servers...), "--server", "x")
			if code != 2 || out != "" || !strings.Contains(errs, tc.text) || !strings.Contains(errs, migrateUsage) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errs)
			}
		})
	}
}

func TestMigrateHelp(t *testing.T) {
	code, out, _ := runCLI("help", "migrate")
	for _, want := range []string{"kedgr migrate --abort", "Give up the move", "SSH destination of the new server"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("exit %d, help %q is missing %q", code, out, want)
		}
	}
}

func TestEntryAgentAddr(t *testing.T) {
	for raw, want := range map[string]string{
		"http://10.0.0.1:7710":       "10.0.0.1:7710",
		"http://10.0.0.1:7710/kedgr": "10.0.0.1:7710",
		"http://10.0.0.1":            "10.0.0.1:80",
		"http://[2001:db8::1]:7710":  "[2001:db8::1]:7710",
		"http://[fe80::1%25eth0]:77": "",
		"http://agent.example:7710":  "",
		"http://localhost:7710":      "",
		"http://10.0.0.1:0":          "",
	} {
		u, err := agentclient.ParseAgentURL(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got := entryAgentAddr(u); got != want {
			t.Errorf("entryAgentAddr(%s) = %q, want %q", raw, got, want)
		}
	}
}

// migrateConfigFile writes a CLI configuration for shop/dev at url and returns its path.
func migrateConfigFile(t *testing.T, url string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	body := fmt.Sprintf(`{"projects":{"shop":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_SHOP_DEV_TOKEN","host":"old"}}}}}`, url)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readEntry(t *testing.T, path string) agentclient.Environment {
	t.Helper()
	c, err := agentclient.ReadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return c.Projects["shop"].Environments["dev"]
}

// Step 15: a stored token is saved under the new address first, then the entry names the new server, then the old key is
// deleted; a re-run with the entry already switched changes nothing (C39-5).
func TestConfigSwitchOrderAndRetries(t *testing.T) {
	id := scope.ID{Project: "shop", Environment: "dev"}
	setupCase := func(t *testing.T) (string, migrateSourceEntry, *credtest.Memory, *[]string) {
		path := migrateConfigFile(t, "http://"+addrA)
		store := credtest.NewMemory()
		entry := readEntry(t, path)
		if err := store.Set(agentclient.StoreKey("shop", "dev", entry), "secret-token"); err != nil {
			t.Fatal(err)
		}
		// Each call to the store records the URL the configuration names at that moment.
		seen := &[]string{}
		store.OnCall = func() { *seen = append(*seen, readEntry(t, path).URL) }
		u, err := url.Parse(entry.URL)
		if err != nil {
			t.Fatal(err)
		}
		src := migrateSourceEntry{target: &agentclient.Target{Project: "shop", Env: "dev", Base: u, Token: "secret-token"}, entry: entry, addr: addrA,
			source: agentclient.TokenFromStore, store: store}
		return path, src, store, seen
	}
	t.Run("switch", func(t *testing.T) {
		path, src, store, seen := setupCase(t)
		status, _, warning, err := switchMigrateConfig(path, id, src, addrB, false)
		if err != nil || status != setup.StatusChanged || warning != "" {
			t.Fatalf("switch = %s %q %v", status, warning, err)
		}
		got := readEntry(t, path)
		if got.URL != "http://"+addrB || got.TokenEnv != "KEDGR_SHOP_DEV_TOKEN" || got.Host != "old" {
			t.Fatalf("entry = %+v", got)
		}
		// Set ran while the entry still named the old server; Delete after it named the new one.
		if want := []string{"http://" + addrA, "http://" + addrB}; strings.Join(*seen, " ") != strings.Join(want, " ") {
			t.Fatalf("store calls saw %q, want %q", *seen, want)
		}
		if v, err := store.Get(agentclient.StoreKey("shop", "dev", got)); err != nil || v != "secret-token" {
			t.Fatalf("new key = %q %v", v, err)
		}
		if _, err := store.Get(agentclient.StoreKey("shop", "dev", src.entry)); err == nil {
			t.Fatal("the old key is still stored")
		}
	})
	t.Run("a save that fails changes nothing", func(t *testing.T) {
		path, src, store, _ := setupCase(t)
		store.SetErr = errors.New("locked")
		if _, _, _, err := switchMigrateConfig(path, id, src, addrB, false); err == nil {
			t.Fatal("the switch succeeded")
		}
		if got := readEntry(t, path); got.URL != "http://"+addrA {
			t.Fatalf("entry = %+v", got)
		}
	})
	t.Run("a delete that fails warns", func(t *testing.T) {
		path, src, store, _ := setupCase(t)
		store.DeleteErr = errors.New("locked")
		status, _, warning, err := switchMigrateConfig(path, id, src, addrB, false)
		if err != nil || status != setup.StatusChanged || warning != migrateTokenLeft || readEntry(t, path).URL != "http://"+addrB {
			t.Fatalf("switch = %s %q %v", status, warning, err)
		}
	})
	// A token from the variable is not saved for the new address, but the credential stored for the old one is removed once
	// the configuration names the new server, and a failed removal only warns (review S8-F7).
	t.Run("a token from the variable", func(t *testing.T) {
		path, src, store, seen := setupCase(t)
		src.source = agentclient.TokenFromEnv
		_, _, warning, err := switchMigrateConfig(path, id, src, addrB, false)
		if err != nil || warning != "" || strings.Join(*seen, " ") != "http://"+addrB || store.Len() != 0 {
			t.Fatalf("switch: %q %v, store calls %q, %d stored", warning, err, *seen, store.Len())
		}
		path, src, store, _ = setupCase(t)
		src.source = agentclient.TokenFromEnv
		store.DeleteErr = errors.New("locked")
		if status, _, warning, err := switchMigrateConfig(path, id, src, addrB, false); err != nil || status != setup.StatusChanged || warning != migrateTokenLeft {
			t.Fatalf("switch = %s %q %v", status, warning, err)
		}
	})
	// With the store turned off (KEDGR_TOKEN_STORE=none, the process store tests use) and a token from the variable, the
	// switch has no old credential to remove and says nothing about one (review S8-F11).
	t.Run("the store turned off", func(t *testing.T) {
		path := migrateConfigFile(t, "http://"+addrA)
		t.Setenv("KEDGR_SHOP_DEV_TOKEN", "secret-token")
		t.Setenv("KEDGR_ENV", "")
		src, err := migrateSource(t.Context(), path, agentclient.Selector{Project: "shop", Environment: "dev"})
		if err != nil || src.source != agentclient.TokenFromEnv {
			t.Fatalf("source entry %+v, %v", src, err)
		}
		status, _, warning, err := switchMigrateConfig(path, id, src, addrB, false)
		if err != nil || status != setup.StatusChanged || warning != "" || readEntry(t, path).URL != "http://"+addrB {
			t.Fatalf("switch = %s %q %v", status, warning, err)
		}
	})
	for _, dry := range []bool{false, true} {
		t.Run(fmt.Sprintf("dry run %v", dry), func(t *testing.T) {
			path, src, _, seen := setupCase(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			addr, want := addrB, setup.StatusWouldChange
			if !dry {
				addr, want = addrA, setup.StatusOK // the entry names the selected server already: a re-run
			}
			status, _, _, err := switchMigrateConfig(path, id, src, addr, dry)
			after, readErr := os.ReadFile(path)
			if err != nil || readErr != nil || status != want || !bytes.Equal(before, after) || len(*seen) != 0 {
				t.Fatalf("status %s %v, changed %v, store calls %q", status, err, !bytes.Equal(before, after), *seen)
			}
		})
	}
}

// importAgent serves a volume's archive and its import, as the source and target agents do.
type importAgent struct {
	archive     []byte
	failArchive bool
	// answer is the import's last frame for what it received; nil reads it all and checks it.
	answer          func(got []byte, end api.HandoffImportEnd) (session.Kind, string)
	early           bool // the import fails at once and drains the rest
	earlyAfterFirst bool // the import reads one Stdin frame before failing and draining
	received        chan []byte
}

func (a *importAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/archive"):
		if a.failArchive {
			refuse(w, http.StatusConflict, "the volume is not recorded for this move")
			return
		}
		w.Write(a.archive) //nolint:errcheck // The client reports a short archive.
	case strings.HasSuffix(r.URL.Path, "/import"):
		if _, err := io.ReadAll(r.Body); err != nil {
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		endImport := func() {
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = io.Copy(io.Discard, brw.Reader) //nolint:errcheck // The client closing or session.End's deadline ends the drain.
			}()
			// session.End matches how the real agent ends an import: half-close and drain until the client closes.
			session.End(conn, done)
		}
		conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + session.Upgrade + "\r\n\r\n")) //nolint:errcheck // The client reports a broken import.
		if a.early || a.earlyAfterFirst {
			if a.earlyAfterFirst {
				if _, _, err := session.ReadFrame(brw.Reader); err != nil {
					return
				}
			}
			session.WriteFrame(conn, session.Failure, []byte("the volume is not empty on the new server")) //nolint:errcheck // As above.
			endImport()
			return
		}
		var got []byte
		for {
			kind, payload, err := session.ReadFrame(brw.Reader)
			if err != nil {
				return
			}
			if kind == session.Stdin {
				got = append(got, payload...)
				continue
			}
			var end api.HandoffImportEnd
			json.Unmarshal(payload, &end) //nolint:errcheck // A broken end frame fails the size check below.
			sum := sha256.Sum256(got)
			kind, text := session.Exit, `{"code":0}`
			if end.Size != int64(len(got)) || end.SHA256 != hex.EncodeToString(sum[:]) {
				kind, text = session.Failure, "the archive does not match what the CLI sent"
			}
			session.WriteFrame(conn, kind, []byte(text)) //nolint:errcheck // As above.
			a.received <- got
			endImport()
			return
		}
	}
}

func TestCopyVolume(t *testing.T) {
	archive := bytes.Repeat([]byte("0123456789abcdef"), session.MaxPayload/8+3) // three frames
	run := func(t *testing.T, a *importAgent) error {
		t.Helper()
		srv := httptest.NewServer(a)
		t.Cleanup(srv.Close)
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		agent := handoffAgent{c: agentclient.NewHTTPClient(), t: &agentclient.Target{Project: "shop", Env: "dev", Base: u,
			Prefix: "/v1/projects/shop/environments/dev/", Token: "secret-token"}}
		done := make(chan error, 1)
		go func() { done <- copyVolume(context.Background(), agent, agent, "shop-dev-data", moveAttempt) }()
		select {
		case err := <-done:
			return err
		case <-time.After(time.Minute): // a failure-only watchdog: the copy ends at once when it works
			t.Fatal("the copy did not end")
			return nil
		}
	}
	t.Run("the archive arrives whole", func(t *testing.T) {
		a := &importAgent{archive: archive, received: make(chan []byte, 1)}
		if err := run(t, a); err != nil {
			t.Fatalf("copy: %v", err)
		}
		if got := <-a.received; !bytes.Equal(got, archive) {
			t.Fatalf("received %d bytes, want %d", len(got), len(archive))
		}
	})
	t.Run("the source refuses the archive", func(t *testing.T) {
		err := run(t, &importAgent{failArchive: true})
		if err == nil || !strings.Contains(err.Error(), "the volume is not recorded for this move") {
			t.Fatalf("copy: %v", err)
		}
	})
	t.Run("the target refuses while the archive is sent", func(t *testing.T) {
		// The archive is larger than the socket buffers, so the copy must read the refusal while it is still sending.
		a := &importAgent{archive: bytes.Repeat(archive, 64), early: true}
		var refusal *handoffRefusal
		if err := run(t, a); !errors.As(err, &refusal) || refusal.text != "the volume is not empty on the new server" {
			t.Fatalf("copy: %v", err)
		}
	})
	t.Run("the target refuses mid-stream while the archive is sent", func(t *testing.T) {
		// Reading the first Stdin frame ensures the 101 headers were consumed separately and streaming is underway.
		a := &importAgent{archive: bytes.Repeat(archive, 64), earlyAfterFirst: true}
		var refusal *handoffRefusal
		if err := run(t, a); !errors.As(err, &refusal) || refusal.text != "the volume is not empty on the new server" {
			t.Fatalf("copy: %v", err)
		}
	})
}

// writeFailThenReadConn is a stubbed net.Conn whose Write fails first and whose Read waits for that failure (and for
// the sender goroutine to settle in synctest) before delivering a queued Failure frame. If the caller closed conn on
// the write error, Read returns net.ErrClosed instead of the frame.
type writeFailThenReadConn struct {
	net.Conn
	writeOnce   sync.Once
	writeFailed chan struct{}
	waitSettled func()
	closed      atomic.Bool
	reply       *bytes.Reader
}

func (c *writeFailThenReadConn) Write([]byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeFailed) })
	return 0, errors.New("write: connection reset by peer")
}

func (c *writeFailThenReadConn) Read(p []byte) (int, error) {
	<-c.writeFailed
	if c.waitSettled != nil {
		c.waitSettled()
	}
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.reply.Read(p)
}

func (c *writeFailThenReadConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *writeFailThenReadConn) SetReadDeadline(time.Time) error { return nil }

// writeFailConn wraps a net.Conn so every Write fails while reads and deadlines use the underlying pipe.
type writeFailConn struct {
	net.Conn
}

func (c *writeFailConn) Write([]byte) (int, error) {
	return 0, errors.New("write: connection reset by peer")
}

// After a target write failure, streamVolume leaves conn open to read a queued Failure frame, but bounds that read with
// agentclient.StreamIdle so a silent target cannot hang the copy forever (review r1 F1).
func TestStreamVolumeReadsFailureAfterWriteError(t *testing.T) {
	t.Run("queued Failure", func(t *testing.T) {
		var frameBuf bytes.Buffer
		want := "the volume is not empty on the new server"
		if err := session.WriteFrame(&frameBuf, session.Failure, []byte(want)); err != nil {
			t.Fatal(err)
		}
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn := &writeFailThenReadConn{
				writeFailed: make(chan struct{}),
				waitSettled: synctest.Wait,
				reply:       bytes.NewReader(frameBuf.Bytes()),
			}
			archive := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), session.MaxPayload)))
			start := time.Now()
			err := streamVolume(ctx, cancel, conn, bufio.NewReader(conn), archive, "secret-token")
			var refusal *handoffRefusal
			if !errors.As(err, &refusal) || refusal.text != want {
				t.Fatalf("streamVolume = %v, want refusal %q", err, want)
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("streamVolume waited %v for a queued Failure, want 0", elapsed)
			}
		})
	})
	t.Run("silent target ends at StreamIdle", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			defer client.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn := &writeFailConn{Conn: client}
			archive := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), session.MaxPayload)))
			start := time.Now()
			done := make(chan error, 1)
			go func() { done <- streamVolume(ctx, cancel, conn, bufio.NewReader(conn), archive, "secret-token") }()
			select {
			case err := <-done:
				if !errors.Is(err, errImportBroke) {
					t.Fatalf("streamVolume = %v, want %v", err, errImportBroke)
				}
				if elapsed := time.Since(start); elapsed != agentclient.StreamIdle {
					t.Fatalf("streamVolume ended after %v, want %v", elapsed, agentclient.StreamIdle)
				}
			case <-time.After(10 * agentclient.StreamIdle): // failure-only watchdog in fake time
				cancel()
				<-done
				t.Fatalf("streamVolume outlived %v on a silent target", agentclient.StreamIdle)
			}
		})
	})
}

type failingArchiveReader struct {
	err error
}

func (r failingArchiveReader) Read([]byte) (int, error) { return 0, r.err }
func (r failingArchiveReader) Close() error             { return nil }

// When the source archive breaks off mid-stream, streamVolume closes conn (so the target does not wait for importIdle)
// and reports the archive read failure instead of masking it with errImportBroke.
func TestStreamVolumeReportsSourceArchiveError(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := streamVolume(ctx, cancel, client, bufio.NewReader(client), failingArchiveReader{err: errors.New("source stream broke")}, "secret-token")
	if !errors.Is(err, errArchiveBroke) {
		t.Fatalf("streamVolume = %v, want %v", err, errArchiveBroke)
	}
}

// blockedArchiveReader blocks Read until Close is called, modeling a healthy source archive interrupted by cancel().
type blockedArchiveReader struct {
	once   sync.Once
	closed chan struct{}
}

func newBlockedArchiveReader() *blockedArchiveReader {
	return &blockedArchiveReader{closed: make(chan struct{})}
}

func (r *blockedArchiveReader) Read([]byte) (int, error) {
	<-r.closed
	return 0, io.ErrClosedPipe
}

func (r *blockedArchiveReader) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

// If the target disconnects without an answer while the sender is blocked reading the source, cancelling the source read
// must not turn the target disconnect into errArchiveBroke (review r1 F2).
func TestStreamVolumeTargetEOFWithBlockedSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		defer client.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		archive := newBlockedArchiveReader()
		defer archive.Close()
		done := make(chan error, 1)
		go func() { done <- streamVolume(ctx, cancel, client, bufio.NewReader(client), archive, "secret-token") }()
		// Both goroutines are now durably blocked: sendArchive in archive.Read, importResult in client.Read.
		synctest.Wait()
		_ = server.Close() //nolint:errcheck // Closing simulates the target disconnecting without an answer.
		err := <-done
		if !errors.Is(err, errImportBroke) {
			t.Fatalf("streamVolume = %v, want %v", err, errImportBroke)
		}
	})
}

// migrateCommandFixture is kedgr migrate through Run: the CLI entry names the fake source agent, the key copy is in a
// home of the test's own, and the selected server is a fake setup runner.
func migrateCommandFixture(t *testing.T, row api.HandoffStatus) (*fakeMoveAgent, *setupServer, string) {
	t.Helper()
	src := newFakeMoveAgent(t, row)
	srv := freshServer(t, "op@c")
	withSetupRunner(t, srv)
	home := t.TempDir()
	savedHome := KeyHome
	KeyHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { KeyHome = savedHome })
	keys := filepath.Join(home, ".kedgr", "keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, keycopy.FileName(scope.ID{Project: "shop", Environment: "dev"}, row.KeyID)), bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_SHOP_DEV_TOKEN", "secret-token")
	t.Setenv("KEDGR_ENV", "")
	return src, srv, migrateConfigFile(t, "http://"+src.addr())
}

// A wrong --host is refused at 3b, after the read-only probe and before anything is provisioned or installed; the probe
// judged the source's network (R5-5, R6-4).
func TestMigrateCommandRefusesAWrongHostBeforeProvisioning(t *testing.T) {
	row := movingRow()
	src, srv, cfg := migrateCommandFixture(t, row)
	src.row.Phase, src.row.Side, src.row.Attempt, src.row.From, src.row.To = "parked", "source", moveAttempt, src.addr(), addrB
	code, out, errs := runMigrateCmd("-e", "dev", "--host", "op@c", "--listen", "172.31.250.10:7710", "--config", cfg, "--manifest-dir", t.TempDir(), "--json")
	var report migrateReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || code != 1 {
		t.Fatalf("exit %d, %v\nstdout %s\nstderr %s", code, err, out, errs)
	}
	last := report.Steps[len(report.Steps)-1]
	want := "the environment is being moved to " + addrB + ": finish that move or run kedgr migrate --abort"
	if last.Step != "destination" || last.Detail != want || report.StoppedAt != "destination" {
		t.Fatalf("steps = %+v", report.Steps)
	}
	var probed bool
	for _, s := range srv.scripts {
		if m := probedNetwork.FindStringSubmatch(s); len(m) == 2 {
			probed = probed || m[1] == "custom-x"
		}
		for _, change := range []string{"cat > /usr/local/bin/kedgr.new", "systemctl restart", "systemctl enable", "docker network create", "docker swarm init", "useradd", "# key copy"} {
			if strings.Contains(s, change) {
				t.Fatalf("the refused run sent %q:\n%s", change, s)
			}
		}
	}
	if !probed || len(posts(src)) != 0 {
		t.Fatalf("probed the source's network %v; source requests %q", probed, posts(src))
	}
}

// --abort --json stops at resume when that request failed, with the message that does not say the source is restoring.
func TestMigrateCommandReportsAFailedResume(t *testing.T) {
	src, _, cfg := migrateCommandFixture(t, movingRow())
	src.row.Phase, src.row.Side, src.row.Attempt, src.row.From, src.row.To = "parked", "source", moveAttempt, src.addr(), addrB
	src.drop = "POST handoff/resume"
	code, out, errs := runMigrateCmd("--abort", "-e", "dev", "--host", "op@c", "--config", cfg, "--manifest-dir", t.TempDir(), "--json")
	var report migrateReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || code != 1 {
		t.Fatalf("exit %d, %v\nstdout %s\nstderr %s", code, err, out, errs)
	}
	if want := []string{"stopped at: resume; " + migrateResumeFailed}; report.StoppedAt != "resume" || !slices.Equal(report.Messages, want) {
		t.Fatalf("stopped at %q, messages %q, want %q", report.StoppedAt, report.Messages, want)
	}
}

type timedConnectRunner struct {
	setup.Runner
	wait func()
}

func (r timedConnectRunner) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	if strings.Contains(script, "uid=$(id -u)") {
		r.wait()
	}
	return r.Runner.Run(ctx, script, stdin)
}

func TestMigrateConnectTimesRunnerConstruction(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	forceProgressVT(t)
	oldWidth, oldTerminal := progressWidth, stderrTerminal
	progressWidth = func(io.Writer) (int, error) { return 80, nil }
	stderrTerminal = func(io.Writer) bool { return true }
	t.Cleanup(func() { progressWidth, stderrTerminal = oldWidth, oldTerminal })
	for _, tc := range []struct {
		name string
		want string
	}{
		{"probe", "ok connect     op@c (0.8s)"},
		{"factory failure", "failed connect     runner construction failed (0.4s)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, srv, cfg := migrateCommandFixture(t, movingRow())
			// An idle HTTP connection would keep the synctest clock from advancing.
			src.srv.Config.SetKeepAlivesEnabled(false)
			src.locked(func() {
				src.row.Phase, src.row.Side, src.row.Attempt, src.row.From, src.row.To = "parked", "source", moveAttempt, src.addr(), addrB
			})
			args := []string{"-e", "dev", "--host", "op@c", "--listen", "172.31.250.10:7710", "--config", cfg, "--manifest-dir", t.TempDir()}
			synctest.Test(t, func(t *testing.T) {
				newSetupRunner = func(string, bool) (setup.Runner, error) {
					observeAt(t, 400*time.Millisecond)
					if tc.name == "factory failure" {
						return nil, errors.New("runner construction failed")
					}
					return timedConnectRunner{Runner: srv, wait: func() { observeAt(t, 400*time.Millisecond) }}, nil
				}
				var out bytes.Buffer
				errout := newFrameWriter()
				if code := runMigrateWithContext(context.Background(), args, &out, errout); code != 1 {
					t.Fatalf("migrate exit %d: stdout %q, stderr %q", code, out.String(), errout.String())
				}
				if firstFrames := strings.Count(errout.String(), "\r\x1b[2K| connect (0.2s)"); firstFrames != 1 {
					t.Errorf("connect started %d times, want 1: %q", firstFrames, errout.String())
				}
				if !strings.Contains(out.String(), tc.want+"\n") {
					t.Errorf("want %q in stdout %q", tc.want, out.String())
				}
			})
		})
	}
}

func TestMigrateStepLinesShowTheirDuration(t *testing.T) {
	t.Setenv("TERM", "dumb")
	t.Setenv("NO_COLOR", "1")
	duration := regexp.MustCompile(`\(\d+\.\ds\)$`)
	for _, tc := range []struct {
		name              string
		terminal, verbose bool
	}{
		{name: "terminal", terminal: true},
		{name: "redirected"},
		{name: "verbose", terminal: true, verbose: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, _, cfg := migrateCommandFixture(t, movingRow())
			src.row.Phase, src.row.Side, src.row.Attempt, src.row.From, src.row.To = "parked", "source", moveAttempt, src.addr(), addrB
			var out, errout bytes.Buffer
			old := stderrTerminal
			stderrTerminal = func(w io.Writer) bool { return tc.terminal && (w == &out || w == &errout) }
			t.Cleanup(func() { stderrTerminal = old })
			args := []string{"-e", "dev", "--host", "op@c", "--listen", "172.31.250.10:7710", "--config", cfg, "--manifest-dir", t.TempDir()}
			if tc.verbose {
				args = append(args, "--verbose")
			}
			code := runMigrateWithContext(context.Background(), args, &out, &errout)
			steps, _, found := strings.Cut(out.String(), "\nmove of shop/dev: stopped at destination")
			if code != 1 || !found || steps == "" {
				t.Fatalf("migrate exit %d: stdout %q, stderr %q", code, out.String(), errout.String())
			}
			for _, line := range strings.Split(steps, "\n") {
				if want := tc.terminal && !tc.verbose; duration.MatchString(line) != want {
					t.Errorf("step line %q, want duration %v", line, want)
				}
			}
		})
	}
}

// Without --host, --server or a single server in the manifest, a run that needs the selected server is a usage mistake,
// found once the configured agent says so; row 0 needs none (A8-23).
func TestMigrateCommandWithoutADestination(t *testing.T) {
	t.Run("a new move", func(t *testing.T) {
		src, srv, cfg := migrateCommandFixture(t, movingRow())
		code, out, errs := runMigrateCmd("-e", "dev", "--config", cfg, "--manifest-dir", t.TempDir())
		if code != 2 || !strings.Contains(errs, "migrate needs --host USER@SERVER or --server NAME") || !strings.Contains(errs, migrateUsage) {
			t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
		}
		if len(srv.scripts) != 0 || len(posts(src)) != 0 {
			t.Fatalf("scripts %d, requests %q", len(srv.scripts), posts(src))
		}
	})
	t.Run("row 0", func(t *testing.T) {
		row := movingRow()
		src, srv, cfg := migrateCommandFixture(t, row)
		src.row.Phase, src.row.Side, src.row.Attempt, src.row.From, src.row.To = "arrived", "target", moveAttempt, addrA, src.addr()
		src.row.Apps[0].Target, src.row.Apps[1].Target = 3, 5
		code, out, errs := runMigrateCmd("-e", "dev", "--config", cfg, "--manifest-dir", t.TempDir())
		if code != 0 || !strings.Contains(out, migrateRowZeroLine) || strings.Contains(out, "was not used") {
			t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
		}
		if len(srv.scripts) != 0 || !src.row.Completed {
			t.Fatalf("scripts %d, row %+v", len(srv.scripts), src.row)
		}
	})
}

// The selected server's session gets the environment's network, protected flag and key copy, and the install flags.
func TestMigrateSessionOptions(t *testing.T) {
	cmd, code := parseMigrate([]string{"-e", "dev", "--host", "op@b", "--listen", "10.0.0.2:7711", "--binary", "/tmp/kedgr", "--no-install-docker",
		"--config", "/tmp/c.json", "--manifest-dir", t.TempDir()}, io.Discard)
	if code != 0 {
		t.Fatalf("parse = %d", code)
	}
	store := credtest.NewMemory()
	o := migrateSessionOptions(cmd, scope.ID{Project: "shop", Environment: "dev"}, migrateSourceEntry{store: store},
		api.HandoffStatus{Network: "custom-x", Protected: true}, "/home/op/key")
	if o.Network != "custom-x" || !o.Protected || o.KeyFile != "/home/op/key" || o.Project != "shop" || o.Env != "dev" || o.CLIConfig != "/tmp/c.json" ||
		o.ListenIP.String() != "10.0.0.2" || o.ListenPort != 7711 || reflect.ValueOf(o.Binary).IsZero() || !o.NoInstallDocker || o.Tokens != store || o.Local {
		t.Fatalf("options = %+v", o)
	}
	if cmd.host != "op@b" || cmd.selector != "--host" {
		t.Fatalf("command = %+v", cmd)
	}
}

// --server is resolved while the command line is checked, from the manifest, with its address as the default listen IP
// (review r2 F8). A missing selector is refused only when a run needs a destination, and the manifest's only server is
// never taken without --server (review S8-F2).
func TestMigrateDestinationFromTheManifest(t *testing.T) {
	dir := manifestWithServers(t, "b ops@b 10.0.0.2")
	for _, tc := range []struct {
		args     []string
		selector string
		host     string
		err      error
	}{
		{[]string{"--server", "b"}, "--server", "ops@b", nil},
		{nil, "", "", errNoDestination},
	} {
		cmd, code := parseMigrate(append([]string{"-e", "dev", "--manifest-dir", dir}, tc.args...), io.Discard)
		if code != 0 || cmd.host != tc.host || cmd.selector != tc.selector {
			t.Fatalf("%v: exit %d, command %+v", tc.args, code, cmd)
		}
		if err := cmd.destination(); err != tc.err || cmd.host != tc.host || tc.host != "" && cmd.defaultListenIP.String() != "10.0.0.2" {
			t.Fatalf("%v: destination %v, command %+v", tc.args, err, cmd)
		}
		// The destination's key is the server setup writes to its agent.json.
		if o := migrateSessionOptions(cmd, scope.ID{Project: "shop", Environment: "dev"}, migrateSourceEntry{}, api.HandoffStatus{}, ""); o.Server != strings.TrimPrefix(tc.host, "ops@") {
			t.Fatalf("%v: options server %q", tc.args, o.Server)
		}
	}
}
