//go:build linux

package trivy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

const (
	testImageID  = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testImageID2 = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

type fakeInvocationRecord struct {
	Args    []string         `json:"args"`
	Cwd     string           `json:"cwd"`
	TmpDir  string           `json:"tmp_dir"`
	Home    string           `json:"home"`
	Docker  string           `json:"docker_config"`
	XDG     string           `json:"xdg_config_home"`
	Secret  string           `json:"secret_env"`
	Prio    testPrioSnapshot `json:"prio"`
	TmpMode uint32           `json:"tmp_mode"`
}

func runFakeTrivyHelper(args []string) {
	prio, err := readSelfPriorityForTest()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read priority: %v\n", err)
		os.Exit(1)
	}
	cwd, _ := os.Getwd()
	tmpDir := os.Getenv("TMPDIR")
	var tmpMode uint32
	if info, serr := os.Stat(tmpDir); serr == nil {
		tmpMode = uint32(info.Mode().Perm())
	}

	if os.Getenv("KEDGR_TEST_CREATE_TMPFILE") == "1" && tmpDir != "" {
		if err := os.WriteFile(filepath.Join(tmpDir, "export-part.tar"), []byte("temporary-image-layer"), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write tmp: %v\n", err)
			os.Exit(1)
		}
	}
	if cacheMarker := os.Getenv("KEDGR_TEST_CACHE_MARKER"); cacheMarker != "" {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--cache-dir" {
				if err := os.WriteFile(filepath.Join(args[i+1], cacheMarker), []byte("cached"), 0o600); err != nil {
					fmt.Fprintf(os.Stderr, "write cache: %v\n", err)
					os.Exit(1)
				}
				break
			}
		}
	}
	if recFile := os.Getenv("KEDGR_TEST_RECORD_FILE"); recFile != "" {
		rec := fakeInvocationRecord{
			Args:    args,
			Cwd:     cwd,
			TmpDir:  tmpDir,
			Home:    os.Getenv("HOME"),
			Docker:  os.Getenv("DOCKER_CONFIG"),
			XDG:     os.Getenv("XDG_CONFIG_HOME"),
			Secret:  os.Getenv("KEDGR_UNRELATED_SECRET"),
			Prio:    prio,
			TmpMode: tmpMode,
		}
		line, _ := json.Marshal(rec)
		f, err := os.OpenFile(recFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(1)
		}
		_, _ = f.Write(append(line, '\n'))
		_ = f.Close()
	}

	// Open holdFIFO before signaling enterFIFO so closing holdFIFO in the parent
	// always delivers EOF instead of racing open(O_RDONLY).
	var holdFile *os.File
	if holdFIFO := os.Getenv("KEDGR_TEST_HOLD_FIFO"); holdFIFO != "" {
		var oerr error
		holdFile, oerr = os.OpenFile(holdFIFO, os.O_RDONLY, 0)
		if oerr != nil {
			os.Exit(1)
		}
	}
	if enterFIFO := os.Getenv("KEDGR_TEST_ENTER_FIFO"); enterFIFO != "" {
		f, err := os.OpenFile(enterFIFO, os.O_WRONLY, 0)
		if err != nil {
			os.Exit(1)
		}
		_, _ = f.Write([]byte("E\n"))
		_ = f.Close()
	}
	if holdFile != nil {
		_, _ = io.ReadAll(holdFile)
		_ = holdFile.Close()
	}

	if stderrBytesStr := os.Getenv("KEDGR_TEST_STDERR_BYTES"); stderrBytesStr != "" {
		n, _ := strconv.Atoi(stderrBytesStr)
		chunk := []byte("SECRET_STDERR_TOKEN_DO_NOT_LEAK\n")
		for written := 0; written < n; {
			take := min(len(chunk), n-written)
			_, _ = os.Stderr.Write(chunk[:take])
			written += take
		}
	}
	if stdoutBytesStr := os.Getenv("KEDGR_TEST_STDOUT_BYTES"); stdoutBytesStr != "" {
		n, _ := strconv.Atoi(stdoutBytesStr)
		// Emit valid JSON of exact length n when n >= len(base), or padded 'a' bytes when testing overflow.
		base := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":%q},"Pad":"`, testImageID)
		tail := `"}`
		if n >= len(base)+len(tail) && os.Getenv("KEDGR_TEST_STDOUT_JSON") == "1" {
			_, _ = os.Stdout.Write([]byte(base))
			pad := n - len(base) - len(tail)
			buf := bytes.Repeat([]byte("a"), min(pad, 32768))
			for pad > 0 {
				take := min(len(buf), pad)
				_, _ = os.Stdout.Write(buf[:take])
				pad -= take
			}
			_, _ = os.Stdout.Write([]byte(tail))
		} else {
			buf := bytes.Repeat([]byte("x"), 32768)
			for rem := n; rem > 0; {
				take := min(len(buf), rem)
				_, _ = os.Stdout.Write(buf[:take])
				rem -= take
			}
		}
		os.Exit(0)
	}

	if exitStr := os.Getenv("KEDGR_TEST_EXIT_CODE"); exitStr != "" {
		code, _ := strconv.Atoi(exitStr)
		if code != 0 {
			os.Exit(code)
		}
	}

	if slices.Contains(args, "--download-db-only") {
		os.Exit(0)
	}
	if out := os.Getenv("KEDGR_TEST_STDOUT_LITERAL"); out != "" {
		_, _ = io.WriteString(os.Stdout, out)
		os.Exit(0)
	}
	target := args[len(args)-1]
	_, _ = fmt.Fprintf(os.Stdout, `{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":%q}}`, target)
	os.Exit(0)
}

func writeFakeTrivyWrapper(t *testing.T, dir string) string {
	t.Helper()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "fake-trivy.sh")
	script := fmt.Sprintf("#!/bin/sh\nexec %q %q \"$@\"\n", selfExe, testFakeTrivySentinel)
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func readRecords(t *testing.T, path string) []fakeInvocationRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []fakeInvocationRecord
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var rec fakeInvocationRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("decode record %q: %v", sc.Text(), err)
		}
		out = append(out, rec)
	}
	return out
}

func waitPidfdExit(fd int) error {
	deadline := time.Now().Add(20 * time.Second)
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("process exit timed out")
		}
		n, err := unix.Poll(p, int((remaining+time.Millisecond-1)/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 1 && p[0].Revents&unix.POLLIN != 0 {
			return nil
		}
	}
}

func TestDatabaseAndImageUseSamePriorityPath(t *testing.T) {
	t.Setenv("KEDGR_UNRELATED_SECRET", "top-secret-caller-env")

	helperDir := t.TempDir()
	wrapper := writeFakeTrivyWrapper(t, helperDir)
	recFile := filepath.Join(helperDir, "records.jsonl")
	scannerDir := filepath.Join(t.TempDir(), "scanner")
	sock := filepath.Join(helperDir, "docker.sock")

	r := Runner{
		Socket: sock,
		Dir:    scannerDir,
		extraEnv: []string{
			"KEDGR_TEST_TRIVY_BIN=" + wrapper,
			"KEDGR_TEST_RECORD_FILE=" + recFile,
		},
	}

	if err := r.Update(context.Background()); err != nil {
		t.Fatalf("Update: %v", err)
	}
	findings, err := r.Scan(context.Background(), testImageID)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %v", findings)
	}

	recs := readRecords(t, recFile)
	if len(recs) != 2 {
		t.Fatalf("got %d invocations, want 2", len(recs))
	}
	for i, rec := range recs {
		if rec.Prio.Nice != 19 || rec.Prio.ProcStatNice != 19 || rec.Prio.IOClass != 3 {
			t.Fatalf("invocation %d priorities = %+v, want nice=19 io_class=3", i, rec.Prio)
		}
		if rec.Secret != "" {
			t.Fatalf("invocation %d inherited caller env secret %q", i, rec.Secret)
		}
		if !slices.Contains(rec.Args, "--parallel") || !slices.Contains(rec.Args, "--skip-version-check") || !slices.Contains(rec.Args, "--disable-telemetry") {
			t.Fatalf("invocation %d missing required common flags: %v", i, rec.Args)
		}
		if !slices.Contains(rec.Args, "unix://"+sock) {
			t.Fatalf("invocation %d missing explicit docker host %q: %v", i, "unix://"+sock, rec.Args)
		}
	}
	if !slices.Contains(recs[0].Args, "--download-db-only") {
		t.Fatalf("first invocation was not DB update: %v", recs[0].Args)
	}
	if !slices.Contains(recs[1].Args, "--skip-db-update") || recs[1].Args[len(recs[1].Args)-1] != testImageID {
		t.Fatalf("second invocation was not exact-ID image scan: %v", recs[1].Args)
	}

	// Refuse anything other than a full immutable sha256 ID without launching a child.
	for _, bad := range []string{
		"",
		"postgres:17-alpine",
		"sha256:short",
		"sha256:" + strings.ToUpper(strings.TrimPrefix(testImageID, "sha256:")),
		"repo@" + testImageID,
		"--download-db-only",
	} {
		if _, err := r.Scan(context.Background(), bad); !errors.Is(err, ErrInvalidReport) {
			t.Fatalf("Scan(%q): err=%v, want %v", bad, err, ErrInvalidReport)
		}
	}
	if after := readRecords(t, recFile); len(after) != 2 {
		t.Fatalf("invalid IDs launched %d extra invocations", len(after)-2)
	}

	t.Run("refuses_actionable_report_for_another_image", func(t *testing.T) {
		const other = "sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7"
		data := pinnedReport(t, "vulnerable")
		var fixture struct {
			Metadata struct {
				ImageID string `json:"ImageID"`
			} `json:"Metadata"`
		}
		if err := json.Unmarshal(data, &fixture); err != nil {
			t.Fatal(err)
		}
		if fixture.Metadata.ImageID != other || other == testImageID {
			t.Fatalf("fixture image=%q, want distinct replacement %q", fixture.Metadata.ImageID, other)
		}
		accepted, ownErr := ParseImage(data, other)
		want := []Finding{
			{Advisory: "CVE-2025-68121", Package: "stdlib", Installed: "v1.24.6", Fixed: "1.24.13, 1.25.7, 1.26.0-rc.3", Severity: "CRITICAL"},
			{Advisory: "CVE-2026-140044", Package: "busybox", Installed: "1.37.0-r31", Fixed: "1.37.0-r32", Severity: "HIGH"},
		}
		if ownErr != nil || !slices.Equal(accepted, want) {
			t.Fatalf("fixture's own image: findings=%+v error=%v, want %+v", accepted, ownErr, want)
		}

		before := len(readRecords(t, recFile))
		var scannerResult procResult
		scannerRuns := 0
		rMismatch := r
		rMismatch.extraEnv = append(slices.Clone(r.extraEnv), "KEDGR_TEST_STDOUT_LITERAL="+string(data))
		rMismatch.runProc = func(ctx context.Context, spec procSpec) procResult {
			scannerRuns++
			scannerResult = runOSProcess(ctx, spec)
			return scannerResult
		}
		got, scanErr := rMismatch.Scan(context.Background(), testImageID)
		if scannerRuns != 1 || scannerResult.waitErr != nil || scannerResult.exitCode != 0 ||
			scannerResult.childStatus != 0 || scannerResult.overflow || scannerResult.pipeTimeout || !bytes.Equal(scannerResult.stdout, data) {
			t.Fatalf("scanner did not return the complete fixture normally: runs=%d result=%+v", scannerRuns, scannerResult)
		}
		after := readRecords(t, recFile)
		if len(after) != before+1 {
			t.Fatalf("mismatch scan recorded %d invocations, want 1", len(after)-before)
		}
		args := after[before].Args
		if len(args) != 26 || args[25] != testImageID {
			t.Fatalf("mismatch scan requested args=%v, want original image %s", args, testImageID)
		}
		if got != nil || scanErr != ErrInvalidReport {
			t.Fatalf("mismatched actionable report: findings=%+v error=%v, want nil, %v", got, scanErr, ErrInvalidReport)
		}
		t.Logf("scanner exited 0 for requested %s; report identifies %s with %d actionable findings; runner refused it", testImageID, other, len(accepted))
	})

	// Verify one-at-a-time execution on the same Runner.Dir.
	t.Run("one_at_a_time", func(t *testing.T) {
		enter1, enter1File := makeTestFIFO(t, helperDir, "enter1")
		hold1, hold1File := makeTestFIFO(t, helperDir, "hold1")
		enter2, enter2File := makeTestFIFO(t, helperDir, "enter2")
		t.Cleanup(func() { _ = hold1File.Close() })

		var (
			r1Exited atomic.Bool
			overlap  atomic.Bool
		)
		waitingAtGate := make(chan struct{})
		r2EnteredProc := make(chan struct{}, 1)

		r1 := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_ENTER_FIFO=" + enter1,
				"KEDGR_TEST_HOLD_FIFO=" + hold1,
			},
			runProc: func(ctx context.Context, spec procSpec) procResult {
				res := runOSProcess(ctx, spec)
				r1Exited.Store(true)
				return res
			},
		}
		r2 := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_ENTER_FIFO=" + enter2,
			},
			onGateWait: func() { close(waitingAtGate) },
			runProc: func(ctx context.Context, spec procSpec) procResult {
				if !r1Exited.Load() {
					overlap.Store(true)
				}
				select {
				case r2EnteredProc <- struct{}{}:
				default:
				}
				return runOSProcess(ctx, spec)
			},
		}

		done1 := make(chan error, 1)
		done2 := make(chan error, 1)
		go func() { done1 <- r1.Update(context.Background()) }()

		entered1 := make(chan error, 1)
		go func() {
			buf := make([]byte, 2)
			_, rerr := io.ReadFull(enter1File, buf)
			entered1 <- rerr
		}()
		select {
		case rerr := <-entered1:
			if rerr != nil {
				t.Fatalf("read enter1: %v", rerr)
			}
		case err := <-done1:
			t.Fatalf("first update returned early: %v", err)
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for first invocation")
		}

		// Start second invocation while first holds the gate and wait for the gate-wait event.
		go func() {
			_, err := r2.Scan(context.Background(), testImageID)
			done2 <- err
		}()
		entered2 := make(chan error, 1)
		go func() {
			buf := make([]byte, 2)
			_, rerr := io.ReadFull(enter2File, buf)
			entered2 <- rerr
		}()

		select {
		case <-waitingAtGate:
		case <-r2EnteredProc:
			t.Fatal("second invocation entered process runner while first was still active")
		case <-entered2:
			t.Fatal("second invocation started concurrently while first was still active")
		case err := <-done2:
			t.Fatalf("second invocation finished while first was still active: %v", err)
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for second invocation to reach gate")
		}

		// Prove a blocked waiter cannot proceed while first holds the gate by
		// cancelling a third waiter after it reaches the same gate.
		waiting3 := make(chan struct{})
		var r3Entered atomic.Bool
		ctx3, cancel3 := context.WithCancel(context.Background())
		defer cancel3()
		done3 := make(chan error, 1)
		r3 := Runner{
			Socket:     sock,
			Dir:        scannerDir,
			onGateWait: func() { close(waiting3) },
			runProc: func(ctx context.Context, spec procSpec) procResult {
				r3Entered.Store(true)
				return runOSProcess(ctx, spec)
			},
		}
		go func() {
			_, err := r3.Scan(ctx3, testImageID)
			done3 <- err
		}()
		select {
		case <-waiting3:
		case err := <-done3:
			t.Fatalf("third invocation finished before waiting at gate: %v", err)
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for third invocation to reach gate")
		}
		cancel3()
		select {
		case err := <-done3:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled waiter err=%v, want %v", err, context.Canceled)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("cancelled waiter did not return")
		}
		if r3Entered.Load() {
			t.Fatal("third invocation entered process runner while first held the gate")
		}
		select {
		case <-r2EnteredProc:
			t.Fatal("second invocation entered process runner before first released the gate")
		default:
		}

		_ = hold1File.Close()

		select {
		case err := <-done1:
			if err != nil {
				t.Fatalf("first invocation failed: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for first invocation completion")
		}
		select {
		case <-r2EnteredProc:
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for second invocation to enter process runner")
		}
		select {
		case rerr := <-entered2:
			if rerr != nil {
				t.Fatalf("read enter2: %v", rerr)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for second invocation entry")
		}
		select {
		case err := <-done2:
			if err != nil {
				t.Fatalf("second invocation failed: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for second invocation completion")
		}
		if overlap.Load() {
			t.Fatal("second invocation overlapped with first invocation")
		}
	})
}

func TestScannerCancelReapsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	readyPath, readyFile := makeTestFIFO(t, dir, "ready")
	holdPath, holdFile := makeTestFIFO(t, dir, "hold")
	t.Cleanup(func() { _ = holdFile.Close() })

	// Script starts a grandchild holding holdPath open, reports child+grandchild PIDs, and waits.
	scriptPath := filepath.Join(dir, "group-trivy.sh")
	script := fmt.Sprintf("#!/bin/sh\ncat %q > /dev/null &\ngc=$!\nprintf '%%s %%s\\n' \"$$\" \"$gc\" > %q\nwait\n", holdPath, readyPath)
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	scannerDir := filepath.Join(dir, "scanner")
	r := Runner{
		Socket: filepath.Join(dir, "docker.sock"),
		Dir:    scannerDir,
		extraEnv: []string{
			"KEDGR_TEST_TRIVY_BIN=" + scriptPath,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := r.Scan(ctx, testImageID)
		done <- err
	}()

	type pids struct {
		child, grandchild int
		err               error
	}
	pidCh := make(chan pids, 1)
	go func() {
		var p pids
		_, p.err = fmt.Fscan(bufio.NewReader(readyFile), &p.child, &p.grandchild)
		pidCh <- p
	}()

	var childPID, gcPID int
	select {
	case p := <-pidCh:
		if p.err != nil {
			t.Fatalf("read pids: %v", p.err)
		}
		childPID, gcPID = p.child, p.grandchild
	case err := <-done:
		t.Fatalf("Scan exited before reporting pids: %v", err)
	case <-time.After(20 * time.Second):
		cancel()
		t.Fatal("timed out waiting for child and grandchild pids")
	}

	childFD, err := unix.PidfdOpen(childPID, 0)
	if err != nil {
		t.Fatalf("pidfd child %d: %v", childPID, err)
	}
	t.Cleanup(func() { _ = unix.Close(childFD) })
	gcFD, err := unix.PidfdOpen(gcPID, 0)
	if err != nil {
		t.Fatalf("pidfd grandchild %d: %v", gcPID, err)
	}
	t.Cleanup(func() {
		_ = unix.PidfdSendSignal(childFD, unix.SIGKILL, nil, 0)
		_ = unix.PidfdSendSignal(gcFD, unix.SIGKILL, nil, 0)
		_ = waitPidfdExit(gcFD)
		_ = unix.Close(gcFD)
	})

	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled Scan err=%v, want %v", err, context.Canceled)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Scan did not return after cancel")
	}

	if err := waitPidfdExit(childFD); err != nil {
		t.Fatalf("child pid %d did not exit: %v", childPID, err)
	}
	if err := waitPidfdExit(gcFD); err != nil {
		t.Fatalf("grandchild pid %d did not exit: %v", gcPID, err)
	}

	// Verify tmp root is empty after cancellation cleanup.
	entries, err := os.ReadDir(filepath.Join(scannerDir, "tmp"))
	if err != nil {
		t.Fatalf("read tmp dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("tmp dir not empty after cancel: %v", entries)
	}
}

func TestScannerBoundsOutputAndRuntime(t *testing.T) {
	helperDir := t.TempDir()
	wrapper := writeFakeTrivyWrapper(t, helperDir)
	sock := filepath.Join(helperDir, "docker.sock")

	t.Run("stdout_exact_and_over_limit", func(t *testing.T) {
		const limit = 8192
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		r := Runner{
			Socket:    sock,
			Dir:       scannerDir,
			maxStdout: limit,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_STDOUT_JSON=1",
				"KEDGR_TEST_STDOUT_BYTES=" + strconv.Itoa(limit),
			},
		}
		if _, err := r.Scan(context.Background(), testImageID); err != nil {
			t.Fatalf("stdout at exact limit failed: %v", err)
		}

		rOver := r
		rOver.extraEnv = []string{
			"KEDGR_TEST_TRIVY_BIN=" + wrapper,
			"KEDGR_TEST_STDOUT_BYTES=" + strconv.Itoa(limit+1),
		}
		if _, err := rOver.Scan(context.Background(), testImageID); !errors.Is(err, ErrOutputLimit) {
			t.Fatalf("stdout over limit: err=%v, want %v", err, ErrOutputLimit)
		}
	})

	t.Run("stderr_exact_and_over_limit_never_leaks", func(t *testing.T) {
		const limit = 4096
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		r := Runner{
			Socket:    sock,
			Dir:       scannerDir,
			maxStderr: limit,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_STDERR_BYTES=" + strconv.Itoa(limit),
			},
		}
		if _, err := r.Scan(context.Background(), testImageID); err != nil {
			t.Fatalf("stderr at exact limit failed: %v", err)
		}

		rOver := r
		rOver.extraEnv = []string{
			"KEDGR_TEST_TRIVY_BIN=" + wrapper,
			"KEDGR_TEST_STDERR_BYTES=" + strconv.Itoa(limit+1),
		}
		_, err := rOver.Scan(context.Background(), testImageID)
		if !errors.Is(err, ErrOutputLimit) {
			t.Fatalf("stderr over limit: err=%v, want %v", err, ErrOutputLimit)
		}
		if strings.Contains(err.Error(), "SECRET_STDERR_TOKEN") {
			t.Fatalf("stderr secret leaked in error: %v", err)
		}

		// Nonzero exit with secret stderr also never leaks stderr.
		rFail := r
		rFail.extraEnv = []string{
			"KEDGR_TEST_TRIVY_BIN=" + wrapper,
			"KEDGR_TEST_STDERR_BYTES=128",
			"KEDGR_TEST_EXIT_CODE=1",
		}
		_, err = rFail.Scan(context.Background(), testImageID)
		if !errors.Is(err, ErrInvocation) {
			t.Fatalf("failed scan err=%v, want %v", err, ErrInvocation)
		}
		if strings.Contains(err.Error(), "SECRET_STDERR_TOKEN") {
			t.Fatalf("stderr secret leaked on failure: %v", err)
		}
		err = rFail.Update(context.Background())
		if !errors.Is(err, ErrDatabase) {
			t.Fatalf("failed update err=%v, want %v", err, ErrDatabase)
		}
		if strings.Contains(err.Error(), "SECRET_STDERR_TOKEN") {
			t.Fatalf("stderr secret leaked on update failure: %v", err)
		}
	})

	t.Run("inherited_pipes_stdout_and_stderr", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			discardRedir string
			wantFD1Pipe  bool
			wantFD2Pipe  bool
		}{
			{name: "stdout", discardRedir: "2>/dev/null", wantFD1Pipe: true, wantFD2Pipe: false},
			{name: "stderr", discardRedir: ">/dev/null", wantFD1Pipe: false, wantFD2Pipe: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				readyPath, readyFile := makeTestFIFO(t, dir, "ready")
				holdPath, holdFile := makeTestFIFO(t, dir, "hold")
				ackPath, ackFile := makeTestFIFO(t, dir, "ack")
				t.Cleanup(func() {
					_ = ackFile.Close()
					_ = holdFile.Close()
				})

				selfExe, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				// Grandchild keeps only the stream under test open (discarding the
				// other stream to /dev/null), reports its own PID via a separate fd
				// without touching stdout/stderr, and blocks on holdPath. Direct child
				// waits on ackPath so the test receives the PID and inspects both
				// descriptors before exit.
				scriptPath := filepath.Join(dir, "inherit.sh")
				script := fmt.Sprintf(
					"#!/bin/sh\nexec 3<%q\n%q %q %q %q %s 3<&- &\ncat <&3 > /dev/null\nprintf '{\"SchemaVersion\":2,\"ArtifactType\":\"container_image\",\"Metadata\":{\"ImageID\":\"%s\"}}'\nexit 0\n",
					ackPath, selfExe, testHoldPipeSentinel, readyPath, holdPath, tc.discardRedir, testImageID,
				)
				if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}

				gcCh := make(chan int, 1)
				go func() {
					var pid int
					_, _ = fmt.Fscan(bufio.NewReader(readyFile), &pid)
					gcCh <- pid
				}()

				r := Runner{
					Socket:    sock,
					Dir:       filepath.Join(dir, "scanner"),
					waitDelay: 2 * time.Second,
					extraEnv:  []string{"KEDGR_TEST_TRIVY_BIN=" + scriptPath},
				}
				done := make(chan error, 1)
				go func() {
					_, err := r.Scan(context.Background(), testImageID)
					done <- err
				}()

				var gcPID int
				select {
				case gcPID = <-gcCh:
				case err := <-done:
					t.Fatalf("Scan returned before grandchild reported pid: %v", err)
				case <-time.After(20 * time.Second):
					t.Fatal("timed out waiting for grandchild pid")
				}
				if gcPID <= 0 {
					t.Fatalf("invalid grandchild pid %d", gcPID)
				}
				gcFD, err := unix.PidfdOpen(gcPID, 0)
				if err != nil {
					t.Fatalf("pidfd grandchild %d: %v", gcPID, err)
				}
				t.Cleanup(func() {
					_ = unix.PidfdSendSignal(gcFD, unix.SIGKILL, nil, 0)
					_ = waitPidfdExit(gcFD)
					_ = unix.Close(gcFD)
				})

				fd1, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/1", gcPID))
				if err != nil {
					t.Fatalf("readlink grandchild fd 1: %v", err)
				}
				fd2, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/2", gcPID))
				if err != nil {
					t.Fatalf("readlink grandchild fd 2: %v", err)
				}
				if tc.wantFD1Pipe {
					if !strings.HasPrefix(fd1, "pipe:") || fd2 != "/dev/null" {
						t.Fatalf("stdout case expected fd1=pipe: and fd2=/dev/null, got fd1=%q fd2=%q", fd1, fd2)
					}
				} else {
					if fd1 != "/dev/null" || !strings.HasPrefix(fd2, "pipe:") {
						t.Fatalf("stderr case expected fd1=/dev/null and fd2=pipe:, got fd1=%q fd2=%q", fd1, fd2)
					}
				}

				// Allow the direct child to emit JSON and exit while the grandchild still holds the pipe.
				_ = ackFile.Close()

				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("Scan with inherited %s pipe failed: %v", tc.name, err)
					}
				case <-time.After(20 * time.Second):
					t.Fatalf("Scan hung on inherited %s pipe", tc.name)
				}
				if err := waitPidfdExit(gcFD); err != nil {
					t.Fatalf("grandchild holding %s did not exit: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("deadlines_in_synctest", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			baseDir := t.TempDir()

			// 1. Update hits default 10-minute deadline at exact virtual time.
			start := time.Now()
			var seenArgs []string
			rUpdate := Runner{
				Socket: filepath.Join(baseDir, "docker.sock"),
				Dir:    filepath.Join(baseDir, "s1"),
				runProc: func(ctx context.Context, spec procSpec) procResult {
					seenArgs = slices.Clone(spec.args)
					<-ctx.Done()
					return procResult{waitErr: ctx.Err()}
				},
			}
			err := rUpdate.Update(context.Background())
			elapsed := time.Since(start)
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("Update timeout err=%v, want %v", err, ErrTimeout)
			}
			if elapsed != UpdateTimeout {
				t.Fatalf("Update elapsed=%v, want %v", elapsed, UpdateTimeout)
			}
			if !slices.Contains(seenArgs, "10m0s") {
				t.Fatalf("Update --timeout flag missing 10m0s: %v", seenArgs)
			}

			// 2. Scan hits default 15-minute deadline at exact virtual time.
			start = time.Now()
			seenArgs = nil
			rScan := Runner{
				Socket: filepath.Join(baseDir, "docker.sock"),
				Dir:    filepath.Join(baseDir, "s2"),
				runProc: func(ctx context.Context, spec procSpec) procResult {
					seenArgs = slices.Clone(spec.args)
					<-ctx.Done()
					return procResult{waitErr: ctx.Err()}
				},
			}
			_, err = rScan.Scan(context.Background(), testImageID)
			elapsed = time.Since(start)
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("Scan timeout err=%v, want %v", err, ErrTimeout)
			}
			if elapsed != ScanTimeout {
				t.Fatalf("Scan elapsed=%v, want %v", elapsed, ScanTimeout)
			}
			if !slices.Contains(seenArgs, "15m0s") {
				t.Fatalf("Scan --timeout flag missing 15m0s: %v", seenArgs)
			}

			// 3. Remaining run budget shorter than per-image limit caps both deadline and --timeout.
			start = time.Now()
			seenArgs = nil
			parentCtx, parentCancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer parentCancel()
			_, err = rScan.Scan(parentCtx, testImageID)
			elapsed = time.Since(start)
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("remaining-budget Scan err=%v, want %v", err, ErrTimeout)
			}
			if elapsed != 3*time.Minute {
				t.Fatalf("remaining-budget Scan elapsed=%v, want 3m", elapsed)
			}
			if !slices.Contains(seenArgs, "3m0s") {
				t.Fatalf("remaining-budget --timeout flag missing 3m0s: %v", seenArgs)
			}
		})
	})
}

func TestScannerTemporaryFilesArePrivateAndRemoved(t *testing.T) {
	helperDir := t.TempDir()
	wrapper := writeFakeTrivyWrapper(t, helperDir)
	sock := filepath.Join(helperDir, "docker.sock")

	assertCleanTmp := func(t *testing.T, scannerDir string) {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(scannerDir, "tmp"))
		if err != nil {
			t.Fatalf("read tmp dir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("residual entries in tmp dir: %v", entries)
		}
	}

	t.Run("success_and_private_permissions", func(t *testing.T) {
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		recFile := filepath.Join(helperDir, "tmp-success.jsonl")
		r := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_RECORD_FILE=" + recFile,
				"KEDGR_TEST_CREATE_TMPFILE=1",
				"KEDGR_TEST_CACHE_MARKER=db-persists",
			},
		}
		if _, err := r.Scan(context.Background(), testImageID); err != nil {
			t.Fatalf("Scan: %v", err)
		}
		recs := readRecords(t, recFile)
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		rec := recs[0]
		tmpRoot := filepath.Join(scannerDir, "tmp")
		if filepath.Dir(rec.TmpDir) != tmpRoot || rec.Cwd != rec.TmpDir {
			t.Fatalf("TMPDIR=%q CWD=%q, want child of %q", rec.TmpDir, rec.Cwd, tmpRoot)
		}
		if rec.TmpMode != 0o700 {
			t.Fatalf("invocation TMPDIR mode=%04o, want 0700", rec.TmpMode)
		}
		if rec.Home != filepath.Join(scannerDir, "home") || rec.Docker != filepath.Join(scannerDir, "docker-config") || rec.XDG != filepath.Join(scannerDir, "xdg") {
			t.Fatalf("private env paths unexpected: home=%q docker=%q xdg=%q", rec.Home, rec.Docker, rec.XDG)
		}
		for _, sub := range []string{"cache", "tmp", "home", "docker-config", "xdg"} {
			info, err := os.Stat(filepath.Join(scannerDir, sub))
			if err != nil {
				t.Fatalf("stat %s: %v", sub, err)
			}
			if info.Mode().Perm() != 0o700 {
				t.Fatalf("%s mode=%04o, want 0700", sub, info.Mode().Perm())
			}
		}
		assertCleanTmp(t, scannerDir)
		// Cache must persist separately from tmp cleanup.
		if _, err := os.Stat(filepath.Join(scannerDir, "cache", "db-persists")); err != nil {
			t.Fatalf("cache marker did not persist: %v", err)
		}
	})

	t.Run("failure_cleans_tmp", func(t *testing.T) {
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		r := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_CREATE_TMPFILE=1",
				"KEDGR_TEST_EXIT_CODE=1",
			},
		}
		if _, err := r.Scan(context.Background(), testImageID); !errors.Is(err, ErrInvocation) {
			t.Fatalf("failed Scan err=%v, want %v", err, ErrInvocation)
		}
		assertCleanTmp(t, scannerDir)
	})

	t.Run("cancel_cleans_tmp", func(t *testing.T) {
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		enterPath, enterFile := makeTestFIFO(t, helperDir, "cancel-enter")
		holdPath, holdFile := makeTestFIFO(t, helperDir, "cancel-hold")
		t.Cleanup(func() { _ = holdFile.Close() })
		r := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_CREATE_TMPFILE=1",
				"KEDGR_TEST_ENTER_FIFO=" + enterPath,
				"KEDGR_TEST_HOLD_FIFO=" + holdPath,
			},
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := r.Scan(ctx, testImageID)
			done <- err
		}()
		entered := make(chan error, 1)
		go func() {
			buf := make([]byte, 2)
			_, rerr := io.ReadFull(enterFile, buf)
			entered <- rerr
		}()
		select {
		case rerr := <-entered:
			if rerr != nil {
				t.Fatalf("read enter: %v", rerr)
			}
		case err := <-done:
			t.Fatalf("Scan returned before entry: %v", err)
		case <-time.After(20 * time.Second):
			cancel()
			t.Fatal("timed out waiting for entry")
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled Scan err=%v, want %v", err, context.Canceled)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("Scan did not return after cancel")
		}
		assertCleanTmp(t, scannerDir)
	})

	t.Run("overflow_cleans_tmp", func(t *testing.T) {
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		r := Runner{
			Socket:    sock,
			Dir:       scannerDir,
			maxStdout: 1024,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_CREATE_TMPFILE=1",
				"KEDGR_TEST_STDOUT_BYTES=2048",
			},
		}
		if _, err := r.Scan(context.Background(), testImageID); !errors.Is(err, ErrOutputLimit) {
			t.Fatalf("overflow Scan err=%v, want %v", err, ErrOutputLimit)
		}
		assertCleanTmp(t, scannerDir)
	})

	t.Run("clean_temp_reclaims_crash_leftovers", func(t *testing.T) {
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		if err := os.MkdirAll(filepath.Join(scannerDir, "tmp", "scan-abandoned"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(scannerDir, "cache"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scannerDir, "tmp", "scan-abandoned", "leftover"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scannerDir, "cache", "keep"), []byte("y"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := Runner{Socket: sock, Dir: scannerDir}
		if err := r.CleanTemp(); err != nil {
			t.Fatalf("CleanTemp: %v", err)
		}
		assertCleanTmp(t, scannerDir)
		if _, err := os.Stat(filepath.Join(scannerDir, "cache", "keep")); err != nil {
			t.Fatalf("CleanTemp touched cache: %v", err)
		}
	})
}

func TestScannerStorageFailurePreservesPreviousAssessment(t *testing.T) {
	helperDir := t.TempDir()
	wrapper := writeFakeTrivyWrapper(t, helperDir)
	sock := filepath.Join(helperDir, "docker.sock")

	t.Run("cleanup_failure_overrides_process_failure", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		for _, kind := range []string{"scanner_exit", "priority", "cancellation"} {
			t.Run(kind, func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "scanner")
				tmpRoot := filepath.Join(root, "tmp")
				t.Cleanup(func() { _ = os.Chmod(tmpRoot, 0o700) })
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				r := Runner{Dir: root, Socket: sock,
					availableBlocks: func(string) (uint64, error) { return 1, nil },
					runProc: func(_ context.Context, spec procSpec) procResult {
						if err := os.WriteFile(filepath.Join(spec.dir, "export-part.tar"), []byte("export"), 0o600); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(tmpRoot, 0o500); err != nil {
							t.Fatal(err)
						}
						res := procResult{waitErr: &exec.ExitError{}, exitCode: 1}
						if kind == "priority" {
							res.childStatus = statusPriorityFailed
						}
						if kind == "cancellation" {
							cancel()
						}
						return res
					}}
				findings, err := r.Scan(ctx, testImageID)
				if err != ErrStorage || findings != nil {
					t.Fatalf("cleanup precedence: findings=%v error=%v, want nil, %v", findings, err, ErrStorage)
				}
			})
		}
	})

	t.Run("tmp_creation_failure", func(t *testing.T) {
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		if err := os.MkdirAll(scannerDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Block tmp directory creation with a regular file (works even as root).
		if err := os.WriteFile(filepath.Join(scannerDir, "tmp"), []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(helperDir, "should-not-run")
		r := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_RECORD_FILE=" + sentinel,
			},
		}
		findings, err := r.Scan(context.Background(), testImageID)
		if !errors.Is(err, ErrStorage) || findings != nil {
			t.Fatalf("tmp creation failure: findings=%v err=%v, want nil, %v", findings, err, ErrStorage)
		}
		if _, serr := os.Stat(sentinel); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("scanner ran despite tmp creation failure")
		}
		if strings.Contains(err.Error(), scannerDir) {
			t.Fatalf("storage error leaked path: %v", err)
		}
	})

	t.Run("write_failure", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		cacheDir := filepath.Join(scannerDir, "cache")
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cacheDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cacheDir, 0o700) })

		r := Runner{
			Socket:   sock,
			Dir:      scannerDir,
			extraEnv: []string{"KEDGR_TEST_TRIVY_BIN=" + wrapper},
		}
		findings, err := r.Scan(context.Background(), testImageID)
		if !errors.Is(err, ErrStorage) || findings != nil {
			t.Fatalf("cache write failure: findings=%v err=%v, want nil, %v", findings, err, ErrStorage)
		}
	})

	t.Run("cleanup_failure_fails_scan_and_blocks_next", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		scannerDir := filepath.Join(t.TempDir(), "scanner")
		enterPath, enterFile := makeTestFIFO(t, helperDir, "cleanup-enter")
		holdPath, holdFile := makeTestFIFO(t, helperDir, "cleanup-hold")
		recFile := filepath.Join(helperDir, "cleanup-records.jsonl")
		t.Cleanup(func() {
			_ = os.Chmod(filepath.Join(scannerDir, "tmp"), 0o700)
			_ = holdFile.Close()
		})

		r := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_RECORD_FILE=" + recFile,
				"KEDGR_TEST_CREATE_TMPFILE=1",
				"KEDGR_TEST_ENTER_FIFO=" + enterPath,
				"KEDGR_TEST_HOLD_FIFO=" + holdPath,
			},
		}
		type scanOut struct {
			findings []Finding
			err      error
		}
		done := make(chan scanOut, 1)
		go func() {
			f, err := r.Scan(context.Background(), testImageID)
			done <- scanOut{f, err}
		}()

		entered := make(chan error, 1)
		go func() {
			buf := make([]byte, 2)
			_, rerr := io.ReadFull(enterFile, buf)
			entered <- rerr
		}()
		select {
		case rerr := <-entered:
			if rerr != nil {
				t.Fatalf("read enter: %v", rerr)
			}
		case res := <-done:
			t.Fatalf("Scan finished before entry: %+v", res)
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for entry")
		}

		// Prevent removal of the invocation directory from tmp/.
		tmpRoot := filepath.Join(scannerDir, "tmp")
		if err := os.Chmod(tmpRoot, 0o500); err != nil {
			t.Fatal(err)
		}
		_ = holdFile.Close()

		select {
		case res := <-done:
			if !errors.Is(res.err, ErrStorage) || res.findings != nil {
				t.Fatalf("cleanup failure: findings=%v err=%v, want nil, %v", res.findings, res.err, ErrStorage)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("timed out waiting for scan with cleanup failure")
		}

		// Restore write mode on tmpRoot while leaving the unresolved directory present;
		// the next scan must refuse to start while prior temporary storage is unresolved.
		if err := os.Chmod(tmpRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		rNext := Runner{
			Socket: sock,
			Dir:    scannerDir,
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_RECORD_FILE=" + recFile,
			},
		}
		if findings, err := rNext.Scan(context.Background(), testImageID); !errors.Is(err, ErrStorage) || findings != nil {
			t.Fatalf("next scan with unresolved tmp: findings=%v err=%v, want nil, %v", findings, err, ErrStorage)
		}
		if recs := readRecords(t, recFile); len(recs) != 1 {
			t.Fatalf("second scan started while unresolved tmp remained: %d invocations", len(recs))
		}
	})
}

func TestUpdateDistinguishesExecFailureFromDatabaseFailure(t *testing.T) {
	helperDir := t.TempDir()
	wrapper := writeFakeTrivyWrapper(t, helperDir)
	sock := filepath.Join(helperDir, "docker.sock")

	t.Run("missing_binary_is_invocation_failure", func(t *testing.T) {
		r := Runner{
			Socket: sock,
			Dir:    filepath.Join(t.TempDir(), "scanner"),
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + filepath.Join(helperDir, "does-not-exist"),
			},
		}
		err := r.Update(context.Background())
		if !errors.Is(err, ErrInvocation) || errors.Is(err, ErrDatabase) {
			t.Fatalf("Update with missing binary: err=%v, want %v (not %v)", err, ErrInvocation, ErrDatabase)
		}
	})

	t.Run("non_executable_binary_is_invocation_failure", func(t *testing.T) {
		nonExec := filepath.Join(helperDir, "not-executable")
		if err := os.WriteFile(nonExec, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := Runner{
			Socket: sock,
			Dir:    filepath.Join(t.TempDir(), "scanner"),
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + nonExec,
			},
		}
		err := r.Update(context.Background())
		if !errors.Is(err, ErrInvocation) || errors.Is(err, ErrDatabase) {
			t.Fatalf("Update with non-executable binary: err=%v, want %v (not %v)", err, ErrInvocation, ErrDatabase)
		}
	})

	t.Run("launched_nonzero_exit_is_database_failure", func(t *testing.T) {
		r := Runner{
			Socket: sock,
			Dir:    filepath.Join(t.TempDir(), "scanner"),
			extraEnv: []string{
				"KEDGR_TEST_TRIVY_BIN=" + wrapper,
				"KEDGR_TEST_EXIT_CODE=1",
			},
		}
		err := r.Update(context.Background())
		if !errors.Is(err, ErrDatabase) || errors.Is(err, ErrInvocation) {
			t.Fatalf("Update with launched nonzero exit: err=%v, want %v (not %v)", err, ErrDatabase, ErrInvocation)
		}
	})
}

func TestScannerCleanTempRefusesSymlinkRoot(t *testing.T) {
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
	if err := (Runner{Dir: root}).CleanTemp(); !errors.Is(err, ErrStorage) {
		t.Errorf("CleanTemp() = %v, want storage refusal", err)
	}
	for path, value := range files {
		if data, err := os.ReadFile(path); err != nil || string(data) != value {
			t.Errorf("outside file changed: %s: %q, %v", path, data, err)
		}
	}
}
