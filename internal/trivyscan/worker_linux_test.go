//go:build linux

package trivyscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/trivy"
)

func TestWorkerRefusesSymlinkScannerRoot(t *testing.T) {
	outside := t.TempDir()
	files := map[string]string{
		filepath.Join(outside, "tmp", "scan-abandoned", "export.tar"): "outside export",
		filepath.Join(outside, "cache", "db", "trivy.db"):             "outside database",
	}
	for path, value := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(t.TempDir(), "scanner")
	if err := os.Symlink(outside, root); err != nil {
		t.Fatal(err)
	}
	w, _ := defaultWorkerFixture(root, 2, time.UTC, trivy.Runner{Dir: root})
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	if err := w.Load(now); err != nil {
		t.Fatal(err)
	}
	snap := w.Snapshot()
	if snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage {
		t.Errorf("symlink root health = %s/%s, want failed/unavailable storage", snap.Status, snap.Reason)
	}
	if err := trivy.ValidateReport(snap, now); err != nil {
		t.Errorf("invalid health: %v", err)
	}
	for path, value := range files {
		if data, err := os.ReadFile(path); err != nil || string(data) != value {
			t.Errorf("outside file changed: %s: %q, %v", path, data, err)
		}
	}
}

const directoryOwnerEnv = "KEDGR_TEST_TRIVY_DIRECTORY_OWNER"

func TestWorkerDirectoryOwnerHelper(t *testing.T) {
	root := os.Getenv(directoryOwnerEnv)
	if root == "" {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fixtureErr error
	scanner := &cleaningFakeScanner{fakeScanner: newFakeScanner()}
	scanner.onClean = func() (err error) {
		defer func() { fixtureErr = err; cancel() }()
		now := trivy.Now().UTC()
		slot := now.Add(-time.Hour).Truncate(time.Minute)
		next, err := trivy.Next(2, time.UTC, now)
		if err != nil {
			return err
		}
		r := record{Version: 1, Claimed: slot, Report: trivy.Report{
			Version: 1, Server: "agent", NodeID: "node-agent", Slot: slot, Next: next, Status: trivy.Running, Images: []trivy.Image{},
		}}
		if err := trivy.ValidateReport(r.Report, now); err != nil {
			return err
		}
		if err := saveRecord(root, r); err != nil {
			return err
		}
		live := filepath.Join(root, "tmp", "scan-live", "export.tar")
		if err := os.MkdirAll(filepath.Dir(live), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(live, []byte("live export"), 0o600); err != nil {
			return err
		}
		if _, err := os.Stdout.Write([]byte{1}); err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, os.Stdin)
		return err
	}
	w, _ := defaultWorkerFixture(root, 2, time.UTC, scanner)
	w.Run(ctx)
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
}

type directoryOwnerProcess struct {
	cmd      *exec.Cmd
	input    io.WriteCloser
	readDone chan struct{}
	stopped  bool
	waitErr  error
}

func (p *directoryOwnerProcess) stop(t *testing.T) {
	t.Helper()
	if p.stopped {
		return
	}
	p.stopped = true
	if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("kill directory owner: %v", err)
	}
	if err := p.input.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		t.Errorf("close directory owner input: %v", err)
	}
	awaitDone(t, p.readDone, 2*time.Minute, "owner acknowledgement reader exit")
	p.waitErr = p.cmd.Wait()
}

func startDirectoryOwner(t *testing.T, root string) *directoryOwnerProcess {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWorkerDirectoryOwnerHelper$", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), directoryOwnerEnv+"="+root)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		_ = input.Close() //nolint:errcheck // StdoutPipe's error determines the fixture failure.
		t.Fatal(err)
	}
	p := &directoryOwnerProcess{cmd: cmd, input: input, readDone: make(chan struct{})}
	started := false
	t.Cleanup(func() {
		if started {
			p.stop(t)
		} else {
			_ = input.Close()  //nolint:errcheck // The failed Start determines the fixture failure.
			_ = output.Close() //nolint:errcheck // The failed Start determines the fixture failure.
		}
	})
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started = true
	acknowledged := make(chan error, 1)
	go func() {
		defer close(p.readDone)
		var marker [1]byte
		_, err := io.ReadFull(output, marker[:])
		if err == nil && marker[0] != 1 {
			err = fmt.Errorf("owner acknowledgement = %d, want 1", marker[0])
		}
		acknowledged <- err
	}()
	if err := awaitSignal(t, acknowledged, 2*time.Minute, "directory owner acknowledgement"); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertScannerDirectoryBusy(t *testing.T, root string) {
	t.Helper()
	f, err := lockScannerDir(root)
	if f != nil {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}
	if !errors.Is(err, errStorage) {
		t.Errorf("directory ownership was not held: %v", err)
	}
}

func assertScannerDirectoryAvailable(t *testing.T, root string) {
	t.Helper()
	f, err := lockScannerDir(root)
	if err != nil || f == nil {
		t.Errorf("directory ownership was not released: handle=%v error=%v", f, err)
		return
	}
	if err := f.Close(); err != nil {
		t.Error(err)
	}
}

func TestWorkerDirectoryLockExcludesAnotherProcess(t *testing.T) {
	for _, method := range []string{"Load", "Run"} {
		t.Run(method, func(t *testing.T) {
			root := t.TempDir()
			owner := startDirectoryOwner(t, root)
			original := persistedWorkerRecord(t, root)
			if original.Report.Status != trivy.Running {
				t.Fatal("owner did not establish a valid running record")
			}
			path := filepath.Join(root, stateFileName)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cleanCalls, writes := 0, 0
			attempted := make(chan struct{}, 1)
			scanner := &cleaningFakeScanner{fakeScanner: newFakeScanner(), onClean: func() error {
				cleanCalls++
				if method == "Run" {
					select {
					case attempted <- struct{}{}:
					default:
					}
				}
				return (trivy.Runner{Dir: root}).CleanTemp()
			}}
			w, docker := defaultWorkerFixture(root, 2, time.UTC, scanner)
			w.save = func(dir string, r record) error { writes++; return saveRecord(dir, r) }
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			if method == "Load" {
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}
			} else {
				done := startWorker(ctx, w)
				t.Cleanup(func() { cancel(); owner.stop(t); awaitDone(t, done, 2*time.Minute, "contending worker exit") })
				select {
				case <-done:
				case <-attempted:
					cancel()
				case <-time.After(2 * time.Minute):
					t.Fatal("contending Run did not promptly refuse ownership")
				}
				awaitDone(t, done, 2*time.Minute, "contending worker refusal")
			}
			if updates, scans := scanner.counts(); cleanCalls != 0 || writes != 0 || docker.listCalls != 0 || updates != 0 || scans != 0 {
				t.Errorf("contender performed protected work: cleanup=%d writes=%d inventory=%d updates=%d scans=%d", cleanCalls, writes, docker.listCalls, updates, scans)
			}
			snap := w.Snapshot()
			if snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage {
				t.Errorf("contender health = %s/%s, want failed/unavailable storage", snap.Status, snap.Reason)
			}
			if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
				t.Errorf("invalid contender health: %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, before) {
				t.Errorf("contender changed owner's record: %v", err)
			}
			if data, err := os.ReadFile(filepath.Join(root, "tmp", "scan-live", "export.tar")); err != nil || string(data) != "live export" {
				t.Errorf("contender removed live export: %v", err)
			}
			owner.stop(t)
			cancel()
			if method == "Load" {
				w.Run(ctx)
				if cleanCalls != 1 || writes != 1 || w.Snapshot().Reason != ReasonInterruptedRun {
					t.Errorf("Run did not initialize after refused Load: cleanup=%d writes=%d snapshot=%+v", cleanCalls, writes, w.Snapshot())
				}
			} else if w.Snapshot().Reason != ReasonUnavailableStorage || cleanCalls != 0 || writes != 0 {
				t.Error("lifetime refusal did not remain storage-failed without further work")
			}
		})
	}
}

func TestWorkerDirectoryLockReleasedOnProcessExit(t *testing.T) {
	root := t.TempDir()
	owner := startDirectoryOwner(t, root)
	original := persistedWorkerRecord(t, root)
	assertScannerDirectoryBusy(t, root)
	owner.stop(t)
	if owner.waitErr == nil {
		t.Error("owner was not terminated")
	}
	assertScannerDirectoryAvailable(t, root)
	scanner := &cleaningFakeScanner{fakeScanner: newFakeScanner(), onClean: func() error { return (trivy.Runner{Dir: root}).CleanTemp() }}
	w, _ := defaultWorkerFixture(root, 2, time.UTC, scanner)
	writes := 0
	w.save = func(dir string, r record) error { writes++; return saveRecord(dir, r) }
	if err := w.Load(trivy.Now()); err != nil {
		t.Fatal(err)
	}
	if err := w.Load(trivy.Now()); err != nil {
		t.Fatal(err)
	}
	r := persistedWorkerRecord(t, root)
	if writes != 1 || r.Report.Reason != ReasonInterruptedRun || !r.Claimed.Equal(original.Claimed) || !reflect.DeepEqual(r, w.committedState()) {
		t.Errorf("process-exit recovery = %+v, writes=%d; want one interrupted recovery with original claim", r, writes)
	}
	if entries, err := os.ReadDir(filepath.Join(root, "tmp")); err != nil || len(entries) != 0 {
		t.Errorf("abandoned temporary files not reclaimed: %v, %v", entries, err)
	}
	if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
		t.Errorf("process exit replayed scan: %d/%d", updates, scans)
	}
	assertScannerDirectoryAvailable(t, root)
}

func TestWorkerDirectoryLockReleasedAfterShutdown(t *testing.T) {
	root := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{}, 1)
		cancelled := make(chan struct{}, 1)
		allowChild := make(chan struct{})
		writing := make(chan bool, 1)
		allowWrite := make(chan struct{})
		var childExited atomic.Bool
		scanner := newFakeScanner()
		scanner.setHooks(nil, func(ctx context.Context, _ string) ([]trivy.Finding, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			select {
			case cancelled <- struct{}{}:
			default:
			}
			<-allowChild
			childExited.Store(true)
			return nil, ctx.Err()
		})
		w, _ := defaultWorkerFixture(root, 2, time.UTC, scanner)
		w.save = func(dir string, r record) error {
			if r.Report.Status == trivy.Failed {
				select {
				case writing <- childExited.Load():
				default:
				}
				<-allowWrite
			}
			return saveRecord(dir, r)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := startWorker(ctx, w)
		release := func(gate chan struct{}) {
			select {
			case <-gate:
			default:
				close(gate)
			}
		}
		defer func() {
			cancel()
			release(allowChild)
			release(allowWrite)
			awaitDone(t, done, time.Hour, "held worker exit")
		}()
		awaitSignal(t, entered, 48*time.Hour, "scan entry")
		assertScannerDirectoryBusy(t, root)
		cancel()
		awaitSignal(t, cancelled, time.Hour, "scanner cancellation")
		synctest.Wait()
		assertScannerDirectoryBusy(t, root)
		release(allowChild)
		if exited := awaitSignal(t, writing, time.Hour, "terminal writer entry"); !exited {
			t.Error("terminal write preceded child exit")
		}
		assertScannerDirectoryBusy(t, root)
		release(allowWrite)
		awaitDone(t, done, time.Hour, "terminal write and shutdown")
		r := persistedWorkerRecord(t, root)
		if r.Report.Reason != ReasonInterruptedRun {
			t.Errorf("terminal report = %s/%s", r.Report.Status, r.Report.Reason)
		}
		assertScannerDirectoryAvailable(t, root)

		freshScanner := newFakeScanner()
		fresh, _ := defaultWorkerFixture(root, 2, time.UTC, freshScanner)
		if err := fresh.Load(trivy.Now()); err != nil {
			t.Fatal(err)
		}
		completed := make(chan struct{}, 1)
		fresh.OnComplete = func() {
			select {
			case completed <- struct{}{}:
			default:
			}
		}
		freshCtx, stopFresh := context.WithCancel(context.Background())
		freshDone := startWorker(freshCtx, fresh)
		defer func() { stopFresh(); awaitDone(t, freshDone, time.Hour, "fresh owner exit") }()
		awaitSignal(t, completed, 48*time.Hour, "fresh owner's daily scan")
		stopFresh()
		awaitDone(t, freshDone, time.Hour, "fresh owner shutdown")
		if fresh.Snapshot().Status != trivy.Succeeded {
			t.Errorf("fresh owner did not complete: %+v", fresh.Snapshot())
		}
		if updates, scans := freshScanner.counts(); updates != 1 || scans != 1 {
			t.Errorf("fresh owner's calls = %d/%d, want 1/1", updates, scans)
		}
		assertScannerDirectoryAvailable(t, root)
	})
}

func TestWorkerDirectoryLockValidatesRoot(t *testing.T) {
	for _, kind := range []string{"empty", "file", "symlink", "missing"} {
		t.Run(kind, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "scanner")
			now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
			switch kind {
			case "empty":
				root = ""
			case "file":
				if err := os.WriteFile(root, []byte("not a directory"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				outside := t.TempDir()
				seedCommittedSuccess(t, outside, now.Add(time.Hour))
				if err := os.Symlink(outside, root); err != nil {
					t.Fatal(err)
				}
			}
			cleanCalls, writes := 0, 0
			scanner := &cleaningFakeScanner{fakeScanner: newFakeScanner(), onClean: func() error { cleanCalls++; return nil }}
			w, docker := defaultWorkerFixture(root, 2, time.UTC, scanner)
			w.save = func(dir string, r record) error { writes++; return saveRecord(dir, r) }
			if err := w.Load(now); err != nil {
				t.Fatal(err)
			}
			snap := w.Snapshot()
			if kind == "missing" {
				if snap.Status != trivy.Pending || cleanCalls != 1 {
					t.Errorf("missing root did not initialize: %+v, cleanup=%d", snap, cleanCalls)
				}
				info, err := os.Lstat(root)
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
					t.Errorf("missing root was not created privately: %v, %v", info, err)
				}
				assertScannerDirectoryAvailable(t, root)
			} else {
				if snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage || !snap.LastSuccess.IsZero() || len(snap.Images) != 0 {
					t.Errorf("invalid root supplied evidence: %+v", snap)
				}
				if cleanCalls != 0 || writes != 0 || docker.listCalls != 0 {
					t.Errorf("invalid root performed protected work: cleanup=%d writes=%d inventory=%d", cleanCalls, writes, docker.listCalls)
				}
			}
		})
	}
}
