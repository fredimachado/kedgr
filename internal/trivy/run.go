package trivy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kedgr/internal/fsretry"
)

const (
	RunTimeout    = 60 * time.Minute
	UpdateTimeout = 10 * time.Minute
	ScanTimeout   = 15 * time.Minute

	defaultWaitDelay = 5 * time.Second
	scannerPath      = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

	childSentinel = "__kedgr_trivy_child"

	priorityFailure = 125
	execFailure     = 126
	argFailure      = 2

	statusPriorityFailed byte = 'P'
	statusExecFailed     byte = 'E'
	statusInvalidArgs    byte = 'A'
)

var (
	ErrPriority      = errors.New("priority")
	ErrDatabase      = errors.New("database")
	ErrTimeout       = errors.New("timeout")
	ErrOutputLimit   = errors.New("output limit")
	ErrStorage       = errors.New("unavailable storage")
	ErrInvocation    = errors.New("scanner invocation failed")
	ErrInvalidReport = errors.New("invalid report")
	errLinuxOnly     = errors.New("trivy scanning requires linux")
	errScannerExit   = scannerExitError{}
)

// scannerExitError marks a nonzero exit from a scanner process that actually
// started (as opposed to child setup or exec failure). It unwraps to
// ErrInvocation so Scan reports ErrInvocation while Update maps it to ErrDatabase.
type scannerExitError struct{}

func (scannerExitError) Error() string { return ErrInvocation.Error() }
func (scannerExitError) Unwrap() error { return ErrInvocation }

type Runner struct {
	Socket string
	Dir    string

	// Test-only seams; zero values select production defaults.
	extraEnv        []string
	updateTimeout   time.Duration
	scanTimeout     time.Duration
	maxStdout       int
	maxStderr       int
	waitDelay       time.Duration
	onGateWait      func()
	runProc         func(ctx context.Context, spec procSpec) procResult
	availableBlocks func(string) (uint64, error)
}

type procSpec struct {
	args      []string
	dir       string
	env       []string
	maxStdout int
	maxStderr int
	waitDelay time.Duration
}

type procResult struct {
	stdout      []byte
	exitCode    int
	childStatus byte
	overflow    bool
	pipeTimeout bool
	waitErr     error
}

var (
	runGatesMu sync.Mutex
	runGates   = map[string]chan struct{}{}
)

func acquireRunGate(ctx context.Context, dir string, onWait func()) (func(), error) {
	if ctx.Err() != nil {
		return nil, classifyContextError(ctx)
	}
	key := filepath.Clean(dir)
	runGatesMu.Lock()
	gate, ok := runGates[key]
	if !ok {
		gate = make(chan struct{}, 1)
		runGates[key] = gate
	}
	runGatesMu.Unlock()

	select {
	case gate <- struct{}{}:
		return func() { <-gate }, nil
	default:
	}
	if onWait != nil {
		onWait()
	}
	select {
	case gate <- struct{}{}:
		return func() { <-gate }, nil
	case <-ctx.Done():
		return nil, classifyContextError(ctx)
	}
}

func classifyContextError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	return ErrTimeout
}

// Update refreshes Trivy's vulnerability database under the runner's private
// cache using the low-priority child path.
func (r Runner) Update(ctx context.Context) error {
	if !scannerSupported && r.runProc == nil {
		return errLinuxOnly
	}
	if ctx.Err() != nil {
		return classifyContextError(ctx)
	}
	dockerHost, err := r.dockerHost()
	if err != nil {
		return err
	}
	root, err := r.cleanRoot()
	if err != nil {
		return err
	}
	budget := r.updateTimeout
	if budget <= 0 {
		budget = UpdateTimeout
	}
	invCtx, cancel, flagDur := deriveTimeout(ctx, budget)
	defer cancel()

	paths := scannerPaths(root)
	args := []string{
		"image",
		"--download-db-only",
		"--cache-dir", paths.cache,
		"--docker-host", dockerHost,
		"--config", paths.config,
		"--ignorefile", paths.ignore,
		"--parallel", "1",
		"--skip-version-check",
		"--disable-telemetry",
		"--timeout", flagDur.String(),
	}
	_, err = r.invoke(invCtx, root, args)
	if err == nil {
		return nil
	}
	if errors.Is(err, errScannerExit) {
		return ErrDatabase
	}
	return err
}

// Scan scans one immutable local Docker image ID through the low-priority child
// path and parses its bounded JSON report.
func (r Runner) Scan(ctx context.Context, id string) ([]Finding, error) {
	if !scannerSupported && r.runProc == nil {
		return nil, errLinuxOnly
	}
	if !imageDigest.MatchString(id) {
		return nil, ErrInvalidReport
	}
	if ctx.Err() != nil {
		return nil, classifyContextError(ctx)
	}
	dockerHost, err := r.dockerHost()
	if err != nil {
		return nil, err
	}
	root, err := r.cleanRoot()
	if err != nil {
		return nil, err
	}
	budget := r.scanTimeout
	if budget <= 0 {
		budget = ScanTimeout
	}
	invCtx, cancel, flagDur := deriveTimeout(ctx, budget)
	defer cancel()

	paths := scannerPaths(root)
	args := []string{
		"image",
		"--image-src", "docker",
		"--scanners", "vuln",
		"--format", "json",
		"--exit-code", "0",
		"--skip-db-update",
		"--list-all-pkgs=false",
		"--cache-dir", paths.cache,
		"--docker-host", dockerHost,
		"--config", paths.config,
		"--ignorefile", paths.ignore,
		"--parallel", "1",
		"--skip-version-check",
		"--disable-telemetry",
		"--timeout", flagDur.String(),
		id,
	}
	out, err := r.invoke(invCtx, root, args)
	if err != nil {
		return nil, err
	}
	findings, err := ParseImage(out, id)
	if err != nil {
		return nil, ErrInvalidReport
	}
	return findings, nil
}

// CleanTemp empties the runner's private temporary directory root at worker
// start without touching the persistent cache.
func (r Runner) CleanTemp() error {
	root, err := r.cleanRoot()
	if err != nil {
		return err
	}
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return ErrStorage
	}
	tmpRoot := filepath.Join(root, "tmp")
	info, err = os.Lstat(tmpRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return ErrStorage
	}
	entries, err := os.ReadDir(tmpRoot)
	if err != nil {
		return ErrStorage
	}
	for _, entry := range entries {
		if err := fsretry.RemoveAll(filepath.Join(tmpRoot, entry.Name())); err != nil {
			return ErrStorage
		}
	}
	return nil
}

func (r Runner) invoke(ctx context.Context, root string, args []string) ([]byte, error) {
	if !scannerSupported && r.runProc == nil {
		return nil, errLinuxOnly
	}
	if !validateChildArgs(args) {
		return nil, ErrInvocation
	}
	release, err := acquireRunGate(ctx, root, r.onGateWait)
	if err != nil {
		return nil, err
	}
	defer release()

	if ctx.Err() != nil {
		return nil, classifyContextError(ctx)
	}

	paths, invTmp, err := prepareInvocationStorage(root)
	if err != nil {
		return nil, ErrStorage
	}

	env := scannerEnv(paths, invTmp)
	if len(r.extraEnv) > 0 {
		env = append(env, r.extraEnv...)
	}

	maxStdout := r.maxStdout
	if maxStdout <= 0 {
		maxStdout = MaxStdoutBytes
	}
	maxStderr := r.maxStderr
	if maxStderr <= 0 {
		maxStderr = MaxStderrBytes
	}
	waitDelay := r.waitDelay
	if waitDelay <= 0 {
		waitDelay = defaultWaitDelay
	}

	spec := procSpec{
		args:      args,
		dir:       invTmp,
		env:       env,
		maxStdout: maxStdout,
		maxStderr: maxStderr,
		waitDelay: waitDelay,
	}
	run := r.runProc
	if run == nil {
		run = runOSProcess
	}
	res := run(ctx, spec)

	resultErr := scannerProcessError(ctx, res)
	if errors.Is(resultErr, errScannerExit) {
		available := r.availableBlocks
		if available == nil {
			available = scannerAvailableBlocks
		}
		if blocks, err := available(root); err == nil && blocks == 0 {
			resultErr = ErrStorage
		}
	}
	cleanupErr := fsretry.RemoveAll(invTmp)
	if cleanupErr != nil {
		return nil, ErrStorage
	}
	if resultErr != nil {
		return nil, resultErr
	}
	return res.stdout, nil
}

func scannerProcessError(ctx context.Context, res procResult) error {
	if res.childStatus == statusPriorityFailed {
		return ErrPriority
	}
	if res.childStatus == statusInvalidArgs {
		return ErrInvocation
	}
	if res.overflow {
		return ErrOutputLimit
	}
	if ctx.Err() != nil {
		return classifyContextError(ctx)
	}
	if res.pipeTimeout || res.childStatus == statusExecFailed {
		return ErrInvocation
	}
	if res.waitErr != nil {
		var exitErr *exec.ExitError
		if res.childStatus == 0 && errors.As(res.waitErr, &exitErr) {
			return errScannerExit
		}
		return ErrInvocation
	}
	return nil
}

type privatePaths struct {
	cache        string
	tmp          string
	home         string
	dockerConfig string
	xdg          string
	config       string
	ignore       string
}

func scannerPaths(root string) privatePaths {
	return privatePaths{
		cache:        filepath.Join(root, "cache"),
		tmp:          filepath.Join(root, "tmp"),
		home:         filepath.Join(root, "home"),
		dockerConfig: filepath.Join(root, "docker-config"),
		xdg:          filepath.Join(root, "xdg"),
		config:       filepath.Join(root, "trivy.yaml"),
		ignore:       filepath.Join(root, ".trivyignore"),
	}
}

func scannerEnv(paths privatePaths, invTmp string) []string {
	return []string{
		"PATH=" + scannerPath,
		"HOME=" + paths.home,
		"TMPDIR=" + invTmp,
		"DOCKER_CONFIG=" + paths.dockerConfig,
		"XDG_CONFIG_HOME=" + paths.xdg,
	}
}

func prepareInvocationStorage(root string) (privatePaths, string, error) {
	if err := ensurePrivateDir(root, true); err != nil {
		return privatePaths{}, "", err
	}
	paths := scannerPaths(root)
	for _, d := range []string{paths.cache, paths.tmp, paths.home, paths.dockerConfig, paths.xdg} {
		if err := ensurePrivateDir(d, false); err != nil {
			return privatePaths{}, "", err
		}
	}
	// Do not start another invocation while an earlier temporary directory remains unresolved.
	entries, err := os.ReadDir(paths.tmp)
	if err != nil || len(entries) > 0 {
		return privatePaths{}, "", ErrStorage
	}
	for _, path := range []string{paths.config, paths.ignore} {
		if err := writeEmptyPrivateFile(path); err != nil {
			return privatePaths{}, "", err
		}
	}
	if err := probeWritableDir(paths.cache); err != nil {
		return privatePaths{}, "", err
	}
	invTmp, err := os.MkdirTemp(paths.tmp, "scan-")
	if err != nil {
		return privatePaths{}, "", err
	}
	if err := os.Chmod(invTmp, 0o700); err != nil {
		_ = fsretry.RemoveAll(invTmp) //nolint:errcheck // chmod failure already returns ErrStorage
		return privatePaths{}, "", err
	}
	if err := probeWritableDir(invTmp); err != nil {
		_ = fsretry.RemoveAll(invTmp) //nolint:errcheck // probe failure already returns ErrStorage
		return privatePaths{}, "", err
	}
	return paths, invTmp, nil
}

func ensurePrivateDir(path string, createParents bool) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return ErrStorage
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ErrStorage
	}
	if createParents {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return ErrStorage
		}
	} else {
		if err := os.Mkdir(path, 0o700); err != nil {
			return ErrStorage
		}
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return ErrStorage
	}
	return nil
}

func writeEmptyPrivateFile(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ErrStorage
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrStorage
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return ErrStorage
	}
	if err := f.Close(); err != nil {
		return ErrStorage
	}
	return nil
}

func probeWritableDir(dir string) error {
	f, err := os.CreateTemp(dir, ".kedgr-probe-")
	if err != nil {
		return ErrStorage
	}
	name := f.Name()
	if _, err := f.Write([]byte("1")); err != nil {
		_ = f.Close()            //nolint:errcheck // write failure already returns ErrStorage
		_ = fsretry.Remove(name) //nolint:errcheck // write failure already returns ErrStorage
		return ErrStorage
	}
	if err := f.Close(); err != nil {
		_ = fsretry.Remove(name) //nolint:errcheck // close failure already returns ErrStorage
		return ErrStorage
	}
	if err := fsretry.Remove(name); err != nil {
		return ErrStorage
	}
	return nil
}

// cleanRoot returns the scanner directory with the symlinks among its parents resolved, because the child compares
// its paths with the working directory the kernel reports. The directory itself is not resolved, so the callers can
// refuse it when it is a symlink. Nothing is created: parents that do not exist yet stay as written.
func (r Runner) cleanRoot() (string, error) {
	if !filepath.IsAbs(r.Dir) {
		return "", ErrStorage
	}
	parent, rest := filepath.Split(filepath.Clean(r.Dir))
	for {
		parent = filepath.Clean(parent)
		resolved, err := filepath.EvalSymlinks(parent)
		if err == nil {
			root := filepath.Join(resolved, rest)
			if !validAbsPath(root) {
				return "", ErrStorage
			}
			return root, nil
		}
		up := filepath.Dir(parent)
		if !errors.Is(err, os.ErrNotExist) || up == parent {
			return "", ErrStorage
		}
		parent, rest = up, filepath.Join(filepath.Base(parent), rest)
	}
}

func (r Runner) dockerHost() (string, error) {
	if r.Socket == "" {
		return "", ErrInvocation
	}
	uri := r.Socket
	if !strings.HasPrefix(uri, "unix://") {
		uri = "unix://" + uri
	}
	if !validUnixSocketURI(uri) {
		return "", ErrInvocation
	}
	return uri, nil
}

func deriveTimeout(ctx context.Context, budget time.Duration) (context.Context, context.CancelFunc, time.Duration) {
	effective := budget
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < effective {
			effective = remaining
		}
	}
	if effective <= 0 {
		effective = time.Nanosecond
	}
	flagDur := effective.Truncate(time.Second)
	if flagDur < time.Second {
		flagDur = time.Second
	}
	if flagDur > RunTimeout {
		flagDur = RunTimeout
	}
	invCtx, cancel := context.WithTimeout(ctx, effective)
	return invCtx, cancel, flagDur
}

func validAbsPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && validText(p, 4096, false)
}

func validUnixSocketURI(uri string) bool {
	if !strings.HasPrefix(uri, "unix://") {
		return false
	}
	return validAbsPath(strings.TrimPrefix(uri, "unix://"))
}

func validFlagTimeout(text string) bool {
	if !validText(text, 32, false) {
		return false
	}
	d, err := time.ParseDuration(text)
	return err == nil && d > 0 && d <= RunTimeout
}

func validateChildArgs(args []string) bool {
	if len(args) == 16 &&
		args[0] == "image" &&
		args[1] == "--download-db-only" &&
		args[2] == "--cache-dir" && validAbsPath(args[3]) &&
		args[4] == "--docker-host" && validUnixSocketURI(args[5]) &&
		args[6] == "--config" && validAbsPath(args[7]) &&
		args[8] == "--ignorefile" && validAbsPath(args[9]) &&
		args[10] == "--parallel" && args[11] == "1" &&
		args[12] == "--skip-version-check" &&
		args[13] == "--disable-telemetry" &&
		args[14] == "--timeout" && validFlagTimeout(args[15]) {
		return true
	}
	if len(args) == 26 &&
		args[0] == "image" &&
		args[1] == "--image-src" && args[2] == "docker" &&
		args[3] == "--scanners" && args[4] == "vuln" &&
		args[5] == "--format" && args[6] == "json" &&
		args[7] == "--exit-code" && args[8] == "0" &&
		args[9] == "--skip-db-update" &&
		args[10] == "--list-all-pkgs=false" &&
		args[11] == "--cache-dir" && validAbsPath(args[12]) &&
		args[13] == "--docker-host" && validUnixSocketURI(args[14]) &&
		args[15] == "--config" && validAbsPath(args[16]) &&
		args[17] == "--ignorefile" && validAbsPath(args[18]) &&
		args[19] == "--parallel" && args[20] == "1" &&
		args[21] == "--skip-version-check" &&
		args[22] == "--disable-telemetry" &&
		args[23] == "--timeout" && validFlagTimeout(args[24]) &&
		imageDigest.MatchString(args[25]) {
		return true
	}
	return false
}
