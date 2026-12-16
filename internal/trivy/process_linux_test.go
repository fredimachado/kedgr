//go:build linux

package trivy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	testPrioProbeSentinel      = "__kedgr_test_prio_probe"
	testPrioGrandchildSentinel = "__kedgr_test_prio_grandchild"
	testFakeTrivySentinel      = "__kedgr_test_fake_trivy"
	testHoldPipeSentinel       = "__kedgr_test_hold_pipe"
)

type testPrioSnapshot struct {
	Nice         int     `json:"nice"`
	ProcStatNice int     `json:"proc_stat_nice"`
	IOClass      uintptr `json:"io_class"`
}

func readSelfPriorityForTest() (testPrioSnapshot, error) {
	raw, err := unix.Getpriority(unix.PRIO_PROCESS, 0)
	if err != nil {
		return testPrioSnapshot{}, err
	}
	ioVal, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, 1, 0, 0)
	if errno != 0 {
		return testPrioSnapshot{}, errno
	}
	statBytes, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return testPrioSnapshot{}, err
	}
	s := string(statBytes)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return testPrioSnapshot{}, errors.New("malformed /proc/self/stat")
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) <= 16 {
		return testPrioSnapshot{}, errors.New("short /proc/self/stat")
	}
	statNice, err := strconv.Atoi(fields[16])
	if err != nil {
		return testPrioSnapshot{}, err
	}
	return testPrioSnapshot{
		Nice:         20 - raw,
		ProcStatNice: statNice,
		IOClass:      ioVal >> 13,
	}, nil
}

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case childSentinel:
			if bin := os.Getenv("KEDGR_TEST_TRIVY_BIN"); bin != "" {
				scannerBinary = bin
			}
			switch os.Getenv("KEDGR_TEST_TRIVY_FAULT") {
			case "setnice":
				setNiceFunc = func() error { return unix.EPERM }
			case "setioprio":
				setIOPrioFunc = func() error { return unix.EPERM }
			case "getnice_err":
				getNiceFunc = func() (int, error) { return 0, unix.EPERM }
			case "getnice_mismatch":
				getNiceFunc = func() (int, error) { return 0, nil }
			case "getioprio_err":
				getIOPrioFunc = func() (uintptr, error) { return 0, unix.EPERM }
			case "getioprio_mismatch":
				getIOPrioFunc = func() (uintptr, error) { return 0, nil }
			}
			installTestScannerExec()
			if handled, code := Child(os.Args[1:]); handled {
				os.Exit(code)
			}
			os.Exit(99)
		case testPrioGrandchildSentinel:
			snap, err := readSelfPriorityForTest()
			if err != nil {
				fmt.Fprintf(os.Stderr, "grandchild priority: %v\n", err)
				os.Exit(1)
			}
			_ = json.NewEncoder(os.Stdout).Encode(snap)
			os.Exit(0)
		case testPrioProbeSentinel:
			childSnap, err := readSelfPriorityForTest()
			if err != nil {
				fmt.Fprintf(os.Stderr, "child priority: %v\n", err)
				os.Exit(1)
			}
			gcOut, err := exec.Command(os.Args[0], testPrioGrandchildSentinel).Output()
			if err != nil {
				fmt.Fprintf(os.Stderr, "grandchild exec: %v\n", err)
				os.Exit(1)
			}
			var gcSnap testPrioSnapshot
			if err := json.Unmarshal(gcOut, &gcSnap); err != nil {
				fmt.Fprintf(os.Stderr, "grandchild decode: %v\n", err)
				os.Exit(1)
			}
			var holdFile *os.File
			if holdPath := os.Getenv("KEDGR_TEST_HOLD_FIFO"); holdPath != "" {
				var oerr error
				holdFile, oerr = os.OpenFile(holdPath, os.O_RDONLY, 0)
				if oerr != nil {
					os.Exit(1)
				}
			}
			if readyPath := os.Getenv("KEDGR_TEST_READY_FIFO"); readyPath != "" {
				f, err := os.OpenFile(readyPath, os.O_WRONLY, 0)
				if err != nil {
					os.Exit(1)
				}
				_, _ = f.Write([]byte("1\n"))
				_ = f.Close()
			}
			if holdFile != nil {
				_, _ = io.ReadAll(holdFile)
				_ = holdFile.Close()
			}
			_ = json.NewEncoder(os.Stdout).Encode(map[string]testPrioSnapshot{
				"child":      childSnap,
				"grandchild": gcSnap,
			})
			os.Exit(0)
		case testFakeTrivySentinel:
			runFakeTrivyHelper(os.Args[2:])
		case testHoldPipeSentinel:
			if len(os.Args) != 4 {
				os.Exit(2)
			}
			f, err := os.OpenFile(os.Args[2], os.O_WRONLY, 0)
			if err != nil {
				os.Exit(1)
			}
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			hold, err := os.OpenFile(os.Args[3], os.O_RDONLY, 0)
			if err != nil {
				os.Exit(1)
			}
			_, _ = io.ReadAll(hold)
			_ = hold.Close()
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func makeTestFIFO(t *testing.T, dir, name string) (string, *os.File) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := unix.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(p, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), p)
	t.Cleanup(func() { _ = f.Close() })
	return p, f
}

func validTestUpdateArgs(dir string) []string {
	return []string{
		"image",
		"--download-db-only",
		"--cache-dir", filepath.Join(dir, "cache"),
		"--docker-host", "unix://" + filepath.Join(dir, "docker.sock"),
		"--config", filepath.Join(dir, "trivy.yaml"),
		"--ignorefile", filepath.Join(dir, ".trivyignore"),
		"--parallel", "1",
		"--skip-version-check",
		"--disable-telemetry",
		"--timeout", "10m",
	}
}

func TestScannerChildEffectivePriorities(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root, invTmp := prepareTestChildLayout(t, dir)
	readyPath, readyFile := makeTestFIFO(t, dir, "ready")
	holdPath, holdFile := makeTestFIFO(t, dir, "hold")
	t.Cleanup(func() { _ = holdFile.Close() })

	wrapper := filepath.Join(dir, "probe-trivy.sh")
	script := fmt.Sprintf("#!/bin/sh\nexec %q %q \"$@\"\n", selfExe, testPrioProbeSentinel)
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	parentBefore, err := readSelfPriorityForTest()
	if err != nil {
		t.Fatal(err)
	}

	statusR, statusW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer statusR.Close()

	args := append([]string{childSentinel}, validTestUpdateArgs(root)...)
	cmd := exec.Command(selfExe, args...)
	cmd.Dir = invTmp
	cmd.ExtraFiles = []*os.File{statusW}
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"KEDGR_TEST_TRIVY_BIN=" + wrapper,
		"KEDGR_TEST_READY_FIFO=" + readyPath,
		"KEDGR_TEST_HOLD_FIFO=" + holdPath,
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = statusW.Close()
		t.Fatal(err)
	}
	_ = statusW.Close()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = holdFile.Close()
		_ = cmd.Process.Kill()
		<-waitCh
	})

	// Wait for the exec'd child to signal readiness via FIFO, or fail fast if it exited early.
	readyCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 2)
		_, rerr := io.ReadFull(readyFile, buf)
		readyCh <- rerr
	}()

	select {
	case rerr := <-readyCh:
		if rerr != nil {
			t.Fatalf("read ready fifo: %v", rerr)
		}
	case werr := <-waitCh:
		waitCh <- werr
		statusBytes, _ := io.ReadAll(statusR)
		t.Fatalf("child exited before ready: err=%v status=%q stdout=%q stderr=%q", werr, statusBytes, stdout.String(), stderr.String())
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for child probe")
	}

	parentDuring, err := readSelfPriorityForTest()
	if err != nil {
		t.Fatal(err)
	}

	// Release the child so it writes its snapshot and exits.
	_ = holdFile.Close()

	select {
	case werr := <-waitCh:
		waitCh <- werr
		if werr != nil {
			statusBytes, _ := io.ReadAll(statusR)
			t.Fatalf("child probe failed: %v status=%q stderr=%q", werr, statusBytes, stderr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for child exit")
	}

	statusBytes, err := io.ReadAll(statusR)
	if err != nil {
		t.Fatal(err)
	}
	if len(statusBytes) != 0 {
		t.Fatalf("expected closed status pipe after exec, got %q", statusBytes)
	}

	parentAfter, err := readSelfPriorityForTest()
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]testPrioSnapshot
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode child probe output %q: %v", stdout.String(), err)
	}
	for _, role := range []string{"child", "grandchild"} {
		snap, ok := got[role]
		if !ok {
			t.Fatalf("missing %s snapshot in %v", role, got)
		}
		if snap.Nice != 19 || snap.ProcStatNice != 19 {
			t.Fatalf("%s nice=%d (stat=%d), want 19", role, snap.Nice, snap.ProcStatNice)
		}
		if snap.IOClass != 3 {
			t.Fatalf("%s io_class=%d, want 3 (idle)", role, snap.IOClass)
		}
	}
	if parentDuring != parentBefore || parentAfter != parentBefore {
		t.Fatalf("parent priority changed: before=%+v during=%+v after=%+v", parentBefore, parentDuring, parentAfter)
	}
}

func TestScannerRefusesEitherPriorityFailure(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root, invTmp := prepareTestChildLayout(t, dir)
	sentinelPath := filepath.Join(dir, "started")
	sentinelBin := filepath.Join(dir, "sentinel-trivy.sh")
	script := fmt.Sprintf("#!/bin/sh\n: > %q\nexit \"${KEDGR_TEST_SENTINEL_EXIT:-0}\"\n", sentinelPath)
	if err := os.WriteFile(sentinelBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	runChild := func(t *testing.T, extraArgs []string, fault, sentinelExit string) (int, []byte) {
		t.Helper()
		_ = os.Remove(sentinelPath)
		statusR, statusW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer statusR.Close()

		cmd := exec.Command(selfExe, append([]string{childSentinel}, extraArgs...)...)
		cmd.Dir = invTmp
		cmd.ExtraFiles = []*os.File{statusW}
		env := []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"KEDGR_TEST_TRIVY_BIN=" + sentinelBin,
		}
		if fault != "" {
			env = append(env, "KEDGR_TEST_TRIVY_FAULT="+fault)
		}
		if sentinelExit != "" {
			env = append(env, "KEDGR_TEST_SENTINEL_EXIT="+sentinelExit)
		}
		cmd.Env = env
		err = cmd.Run()
		_ = statusW.Close()
		statusBytes, rerr := io.ReadAll(statusR)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if err == nil {
			return 0, statusBytes
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("unexpected run error: %v", err)
		}
		return ee.ExitCode(), statusBytes
	}

	faults := []string{
		"setnice",
		"setioprio",
		"getnice_err",
		"getnice_mismatch",
		"getioprio_err",
		"getioprio_mismatch",
	}
	for _, fault := range faults {
		t.Run("fault_"+fault, func(t *testing.T) {
			code, status := runChild(t, validTestUpdateArgs(root), fault, "0")
			if code != priorityFailure {
				t.Fatalf("exit code=%d, want %d", code, priorityFailure)
			}
			if string(status) != string(statusPriorityFailed) {
				t.Fatalf("status pipe=%q, want %q", status, string(statusPriorityFailed))
			}
			if _, err := os.Stat(sentinelPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sentinel executable ran despite %s failure (stat err=%v)", fault, err)
			}
		})
	}

	t.Run("scanner_exit_125_is_not_priority_failure", func(t *testing.T) {
		code, status := runChild(t, validTestUpdateArgs(root), "", strconv.Itoa(priorityFailure))
		if code != priorityFailure {
			t.Fatalf("exit code=%d, want %d", code, priorityFailure)
		}
		if len(status) != 0 {
			t.Fatalf("status pipe=%q, want empty after exec", status)
		}
		if _, err := os.Stat(sentinelPath); err != nil {
			t.Fatalf("sentinel executable did not run when priorities succeeded: %v", err)
		}
	})

	t.Run("invalid_args_refused_without_exec", func(t *testing.T) {
		for _, bad := range [][]string{
			{"version"},
			{"image", "postgres:17-alpine"},
			append(validTestUpdateArgs(root), "--extra-flag"),
		} {
			code, status := runChild(t, bad, "", "0")
			if code != argFailure {
				t.Fatalf("args %v: exit code=%d, want %d", bad, code, argFailure)
			}
			if string(status) != string(statusInvalidArgs) {
				t.Fatalf("args %v: status pipe=%q, want %q", bad, status, string(statusInvalidArgs))
			}
			if _, err := os.Stat(sentinelPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sentinel executable ran for invalid args %v", bad)
			}
		}
	})
}
