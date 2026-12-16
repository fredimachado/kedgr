//go:build linux

package trivy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"kedgr/internal/procgroup"
)

const (
	scannerSupported = true
	scannerNice      = 19
	ioprioWhoProcess = 1
	ioprioClassIdle  = 3
	ioprioIdleValue  = ioprioClassIdle << 13
	statusFD         = 3
)

// Package-private hooks overridden only inside tests in this package.
var (
	scannerBinary = "/usr/local/lib/kedgr/trivy"
	setNiceFunc   = func() error {
		return unix.Setpriority(unix.PRIO_PROCESS, 0, scannerNice)
	}
	getNiceFunc = func() (int, error) {
		raw, err := unix.Getpriority(unix.PRIO_PROCESS, 0)
		if err != nil {
			return 0, err
		}
		return 20 - raw, nil
	}
	setIOPrioFunc = func() error {
		_, _, errno := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, 0, uintptr(ioprioIdleValue))
		if errno != 0 {
			return errno
		}
		return nil
	}
	getIOPrioFunc = func() (uintptr, error) {
		val, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, ioprioWhoProcess, 0, 0)
		if errno != 0 {
			return 0, errno
		}
		return val >> 13, nil
	}
	execBinaryFunc = unix.Exec
)

func scannerAvailableBlocks(root string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil {
		return 0, err
	}
	return st.Bavail, nil
}

// Child handles the internal low-priority scanner child invocation. It accepts
// only validated Trivy update and scan argument forms, sets and verifies CPU
// nice 19 and idle I/O priority on the locked OS thread, and execs the fixed
// scanner binary.
func Child(args []string) (handled bool, code int) {
	if len(args) == 0 || args[0] != childSentinel {
		return false, 0
	}
	prepareStatusFD()
	trivyArgs := args[1:]
	cwd, err := unix.Getwd()
	paths, valid := childLayout(trivyArgs, cwd)
	if err != nil || !valid {
		writeChildStatus(statusInvalidArgs)
		return true, argFailure
	}
	if err := setScannerPriority(); err != nil {
		writeChildStatus(statusPriorityFailed)
		return true, priorityFailure
	}
	argv := make([]string, 0, 1+len(trivyArgs))
	argv = append(argv, scannerBinary)
	argv = append(argv, trivyArgs...)
	if err := execBinaryFunc(scannerBinary, argv, scannerEnv(paths, cwd)); err != nil {
		writeChildStatus(statusExecFailed)
		return true, execFailure
	}
	return true, execFailure
}

func childLayout(args []string, cwd string) (privatePaths, bool) {
	if !validateChildArgs(args) {
		return privatePaths{}, false
	}
	cache, config, ignore := args[3], args[7], args[9]
	if len(args) == 26 {
		cache, config, ignore = args[12], args[16], args[18]
	}
	root := filepath.Dir(cache)
	paths := scannerPaths(root)
	if cache != paths.cache || config != paths.config || ignore != paths.ignore {
		return privatePaths{}, false
	}
	name := filepath.Base(cwd)
	if filepath.Dir(cwd) != paths.tmp || !strings.HasPrefix(name, "scan-") || len(name) <= len("scan-") {
		return privatePaths{}, false
	}
	validPath := func(path string, directory bool) bool {
		info, err := os.Lstat(path)
		if err != nil {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return false
		}
		if directory {
			return info.IsDir() && info.Mode().Perm() == 0o700
		}
		return info.Mode().IsRegular() && info.Mode().Perm() == 0o600 && info.Size() == 0
	}
	for _, dir := range []string{root, paths.cache, paths.tmp, paths.home, paths.dockerConfig, paths.xdg, cwd} {
		if !validPath(dir, true) {
			return privatePaths{}, false
		}
	}
	for _, file := range []string{paths.config, paths.ignore} {
		if !validPath(file, false) {
			return privatePaths{}, false
		}
	}
	return paths, true
}

func setScannerPriority() error {
	runtime.LockOSThread()
	if err := setNiceFunc(); err != nil {
		return ErrPriority
	}
	if err := setIOPrioFunc(); err != nil {
		return ErrPriority
	}
	nice, err := getNiceFunc()
	if err != nil || nice != scannerNice {
		return ErrPriority
	}
	ioClass, err := getIOPrioFunc()
	if err != nil || ioClass != ioprioClassIdle {
		return ErrPriority
	}
	return nil
}

func hasStatusPipe() bool {
	var st unix.Stat_t
	return unix.Fstat(statusFD, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFIFO
}

func prepareStatusFD() {
	if hasStatusPipe() {
		unix.CloseOnExec(statusFD)
	}
}

func writeChildStatus(code byte) {
	if !hasStatusPipe() {
		return
	}
	if _, err := unix.Write(statusFD, []byte{code}); err != nil {
		return
	}
	if err := unix.Close(statusFD); err != nil {
		return
	}
}

func closeQuietly(f *os.File) {
	if f == nil {
		return
	}
	if err := f.Close(); err != nil {
		return
	}
}

func runOSProcess(ctx context.Context, spec procSpec) procResult {
	selfExe, err := os.Executable()
	if err != nil {
		return procResult{waitErr: err}
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return procResult{waitErr: err}
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		closeQuietly(outR)
		closeQuietly(outW)
		return procResult{waitErr: err}
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		closeQuietly(outR)
		closeQuietly(outW)
		closeQuietly(errR)
		closeQuietly(errW)
		return procResult{waitErr: err}
	}

	closeReadEnds := sync.OnceFunc(func() {
		closeQuietly(outR)
		closeQuietly(errR)
		closeQuietly(statusR)
	})
	defer closeReadEnds()

	procCtx, procCancel := context.WithCancel(ctx)
	defer procCancel()

	cmdArgs := make([]string, 0, 1+len(spec.args))
	cmdArgs = append(cmdArgs, childSentinel)
	cmdArgs = append(cmdArgs, spec.args...)

	cmd := exec.CommandContext(procCtx, selfExe, cmdArgs...)
	procgroup.Prepare(cmd)
	cmd.Cancel = func() error { return procgroup.Kill(cmd) }
	cmd.Dir = spec.dir
	cmd.Env = spec.env
	cmd.Stdout = outW
	cmd.Stderr = errW
	cmd.ExtraFiles = []*os.File{statusW}

	if err := cmd.Start(); err != nil {
		closeQuietly(outW)
		closeQuietly(errW)
		closeQuietly(statusW)
		return procResult{waitErr: err}
	}
	closeQuietly(outW)
	closeQuietly(errW)
	closeQuietly(statusW)

	var (
		overflow    atomic.Bool
		stdoutBuf   bytes.Buffer
		childStatus byte
		wg          sync.WaitGroup
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := outR.Read(buf)
			if n > 0 {
				if stdoutBuf.Len()+n > spec.maxStdout {
					overflow.Store(true)
					procCancel()
					return
				}
				stdoutBuf.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		var total int
		for {
			n, rerr := errR.Read(buf)
			if n > 0 {
				total += n
				if total > spec.maxStderr {
					overflow.Store(true)
					procCancel()
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		var one [1]byte
		if n, rerr := io.ReadFull(statusR, one[:]); n == 1 && rerr == nil {
			childStatus = one[0]
		}
	}()

	waitErr := cmd.Wait()
	if killErr := procgroup.Kill(cmd); killErr != nil && waitErr == nil {
		waitErr = killErr
	}

	readersDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(readersDone)
	}()

	var pipeTimeout bool
	timer := time.NewTimer(spec.waitDelay)
	select {
	case <-readersDone:
		timer.Stop()
	case <-timer.C:
		pipeTimeout = true
		closeReadEnds()
		<-readersDone
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return procResult{
		stdout:      stdoutBuf.Bytes(),
		exitCode:    exitCode,
		childStatus: childStatus,
		overflow:    overflow.Load(),
		pipeTimeout: pipeTimeout,
		waitErr:     waitErr,
	}
}
