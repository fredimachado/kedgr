//go:build linux

package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Keep fixture controls at the test executable's exec boundary. Capture the
// production environment before adding any controls, so filtering cannot hide
// a child that forwards its caller's environment.
func installTestScannerExec() {
	if marker := os.Getenv("KEDGR_TEST_PRIORITY_MARKER"); marker != "" {
		setNice := setNiceFunc
		setNiceFunc = func() error {
			if err := os.WriteFile(marker, nil, 0o600); err != nil {
				return err
			}
			return setNice()
		}
	}
	execBinary := execBinaryFunc
	execBinaryFunc = func(bin string, args, env []string) error {
		if capture := os.Getenv("KEDGR_TEST_CAPTURE_CHILD_ENV"); capture != "" {
			data, err := json.Marshal(env)
			if err != nil {
				return err
			}
			if err := os.WriteFile(capture, data, 0o600); err != nil {
				return err
			}
		}
		controls := []string{
			"KEDGR_TEST_CREATE_TMPFILE", "KEDGR_TEST_CACHE_MARKER",
			"KEDGR_TEST_RECORD_FILE", "KEDGR_TEST_HOLD_FIFO",
			"KEDGR_TEST_ENTER_FIFO", "KEDGR_TEST_READY_FIFO",
			"KEDGR_TEST_STDERR_BYTES", "KEDGR_TEST_STDOUT_BYTES",
			"KEDGR_TEST_STDOUT_JSON", "KEDGR_TEST_EXIT_CODE",
			"KEDGR_TEST_STDOUT_LITERAL", "KEDGR_TEST_SENTINEL_EXIT",
		}
		if os.Getenv("KEDGR_TEST_REAL_TRIVY") == "1" {
			controls = append(controls, "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
				"TRIVY_DB_REPOSITORY", "TRIVY_INSECURE")
		}
		for _, key := range controls {
			if value, ok := os.LookupEnv(key); ok {
				env = append(env, key+"="+value)
			}
		}
		return execBinary(bin, args, env)
	}
}

func prepareTestChildLayout(t *testing.T, dir string) (string, string) {
	t.Helper()
	root := filepath.Join(dir, "scanner")
	_, invTmp, err := prepareInvocationStorage(root)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("invalid scanner fixture root: %v, %v", info, err)
	}
	return root, invTmp
}

func validTestScanArgs(root string) []string {
	return []string{
		"image", "--image-src", "docker", "--scanners", "vuln",
		"--format", "json", "--exit-code", "0", "--skip-db-update",
		"--list-all-pkgs=false", "--cache-dir", filepath.Join(root, "cache"),
		"--docker-host", "unix://" + filepath.Join(root, "docker.sock"),
		"--config", filepath.Join(root, "trivy.yaml"),
		"--ignorefile", filepath.Join(root, ".trivyignore"),
		"--parallel", "1", "--skip-version-check", "--disable-telemetry",
		"--timeout", "10m", testImageID,
	}
}

func runTestScannerChild(t *testing.T, args []string, cwd string, env []string) (int, string) {
	t.Helper()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer statusR.Close()
	cmd := exec.Command(selfExe, append([]string{childSentinel}, args...)...)
	cmd.Dir = cwd
	cmd.Env = env
	cmd.ExtraFiles = []*os.File{statusW}
	output, runErr := cmd.CombinedOutput()
	if err := statusW.Close(); err != nil {
		t.Fatal(err)
	}
	// Read only after the child has exited and the parent's writer is closed.
	status, err := io.ReadAll(statusR)
	if err != nil {
		t.Fatal(err)
	}
	if runErr == nil {
		return 0, string(status)
	}
	var exit *exec.ExitError
	if !errors.As(runErr, &exit) {
		t.Fatalf("child launch: %v; output=%q", runErr, output)
	}
	return exit.ExitCode(), string(status)
}

func TestScannerChildRequiresPrivateLayout(t *testing.T) {
	for _, form := range []string{"update", "scan"} {
		t.Run(form, func(t *testing.T) {
			cases := []string{"valid", "cache_argument", "config_argument", "ignore_argument",
				"cwd_parent", "cwd_prefix", "cwd_empty_suffix", "nonempty_config", "nonempty_ignore"}
			for _, name := range []string{"root", "cache", "tmp", "home", "docker-config", "xdg", "invocation", "trivy.yaml", ".trivyignore"} {
				cases = append(cases, "mode_"+name)
			}
			for _, name := range []string{"cache", "home", "trivy.yaml", ".trivyignore"} {
				cases = append(cases, "symlink_"+name)
			}
			for _, name := range cases {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					root, cwd := prepareTestChildLayout(t, dir)
					args := validTestUpdateArgs(root)
					cacheIndex, configIndex, ignoreIndex := 3, 7, 9
					if form == "scan" {
						args = validTestScanArgs(root)
						cacheIndex, configIndex, ignoreIndex = 12, 16, 18
					}
					switch name {
					case "cache_argument":
						args[cacheIndex] = filepath.Join(root, "other-cache")
						if err := os.Mkdir(args[cacheIndex], 0o700); err != nil {
							t.Fatal(err)
						}
					case "config_argument", "ignore_argument":
						i := configIndex
						if name == "ignore_argument" {
							i = ignoreIndex
						}
						args[i] = filepath.Join(root, "other-empty-file")
						if err := os.WriteFile(args[i], nil, 0o600); err != nil {
							t.Fatal(err)
						}
					case "cwd_parent", "cwd_prefix", "cwd_empty_suffix":
						cwd = filepath.Join(root, "tmp", "not-scan")
						if name == "cwd_parent" {
							cwd = filepath.Join(dir, "scan-outside")
						}
						if name == "cwd_empty_suffix" {
							cwd = filepath.Join(root, "tmp", "scan-")
						}
						if err := os.Mkdir(cwd, 0o700); err != nil {
							t.Fatal(err)
						}
					case "nonempty_config", "nonempty_ignore":
						p := args[configIndex]
						if name == "nonempty_ignore" {
							p = args[ignoreIndex]
						}
						if err := os.WriteFile(p, []byte("must remain unchanged"), 0o600); err != nil {
							t.Fatal(err)
						}
					default:
						if leaf, ok := strings.CutPrefix(name, "mode_"); ok {
							p, mode := filepath.Join(root, leaf), os.FileMode(0o755)
							if leaf == "root" {
								p = root
							}
							if leaf == "invocation" {
								p = cwd
							}
							if leaf == "trivy.yaml" || leaf == ".trivyignore" {
								mode = 0o644
							}
							if err := os.Chmod(p, mode); err != nil {
								t.Fatal(err)
							}
						}
						if leaf, ok := strings.CutPrefix(name, "symlink_"); ok {
							p := filepath.Join(root, leaf)
							target := filepath.Join(dir, "target")
							if leaf == "cache" || leaf == "home" {
								if err := os.Mkdir(target, 0o700); err != nil {
									t.Fatal(err)
								}
							} else if err := os.WriteFile(target, nil, 0o600); err != nil {
								t.Fatal(err)
							}
							if err := os.Remove(p); err != nil {
								t.Fatal(err)
							}
							if err := os.Symlink(target, p); err != nil {
								t.Fatal(err)
							}
						}
					}
					marker := filepath.Join(dir, "priorities-started")
					record := filepath.Join(dir, "records.jsonl")
					env := []string{"KEDGR_TEST_TRIVY_BIN=" + writeFakeTrivyWrapper(t, dir),
						"KEDGR_TEST_RECORD_FILE=" + record, "KEDGR_TEST_PRIORITY_MARKER=" + marker}
					code, status := runTestScannerChild(t, args, cwd, env)
					if name == "valid" {
						if code != 0 || status != "" {
							t.Fatalf("valid child: exit=%d status=%q", code, status)
						}
						if got := readRecords(t, record); len(got) != 1 {
							t.Fatalf("executions=%d, want 1", len(got))
						}
						return
					}
					if code != argFailure || status != string(statusInvalidArgs) {
						t.Errorf("invalid layout: exit=%d status=%q, want 2/A", code, status)
					}
					for _, path := range []string{marker, record} {
						if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
							t.Errorf("invalid layout reached priority or exec: %s, stat=%v", filepath.Base(path), err)
						}
					}
					if strings.HasPrefix(name, "nonempty_") {
						p := args[configIndex]
						if name == "nonempty_ignore" {
							p = args[ignoreIndex]
						}
						if data, err := os.ReadFile(p); err != nil || string(data) != "must remain unchanged" {
							t.Fatalf("child changed invalid file: %q, %v", data, err)
						}
					}
				})
			}
		})
	}
}

func TestScannerChildRebuildsEnvironment(t *testing.T) {
	dir := t.TempDir()
	root, cwd := prepareTestChildLayout(t, dir)
	capture := filepath.Join(dir, "environment.json")
	env := []string{"KEDGR_TEST_TRIVY_BIN=" + writeFakeTrivyWrapper(t, dir),
		"KEDGR_TEST_CAPTURE_CHILD_ENV=" + capture,
		"PATH=/forged", "HOME=/forged", "TMPDIR=/forged", "DOCKER_CONFIG=/forged", "XDG_CONFIG_HOME=/forged",
		"KEDGR_UNRELATED_SECRET=secret", "TRIVY_DB_REPOSITORY=hostile", "TRIVY_CONFIG=hostile",
		"HTTP_PROXY=http://hostile", "HTTPS_PROXY=http://hostile", "NO_PROXY=hostile",
		"DOCKER_HOST=tcp://hostile", "FAKETRIVY_DIR=/decoy", "PWD=" + root}
	code, status := runTestScannerChild(t, validTestUpdateArgs(root), cwd, env)
	if code != 0 || status != "" {
		t.Fatalf("child: exit=%d status=%q", code, status)
	}
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + filepath.Join(root, "home"), "TMPDIR=" + cwd,
		"DOCKER_CONFIG=" + filepath.Join(root, "docker-config"), "XDG_CONFIG_HOME=" + filepath.Join(root, "xdg")}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("child exec environment = %q, want exactly %q", got, want)
	}
}

func TestScannerChildPreservesRunnerContract(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "scanner")
	record := filepath.Join(dir, "records.jsonl")
	r := Runner{Dir: root, Socket: filepath.Join(root, "docker.sock"), extraEnv: []string{
		"KEDGR_TEST_TRIVY_BIN=" + writeFakeTrivyWrapper(t, dir), "KEDGR_TEST_RECORD_FILE=" + record}}
	if err := r.Update(context.Background()); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, err := r.Scan(context.Background(), testImageID); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	recs := readRecords(t, record)
	if len(recs) != 2 {
		t.Fatalf("executions=%d, want 2", len(recs))
	}
	for i, rec := range recs {
		if rec.Cwd != rec.TmpDir || filepath.Dir(rec.Cwd) != filepath.Join(root, "tmp") ||
			!strings.HasPrefix(filepath.Base(rec.Cwd), "scan-") || rec.TmpMode != 0o700 ||
			rec.Home != filepath.Join(root, "home") || rec.Docker != filepath.Join(root, "docker-config") || rec.XDG != filepath.Join(root, "xdg") {
			t.Fatalf("invocation %d private layout: %+v", i, rec)
		}
		wantArgs := validTestUpdateArgs(root)
		if i == 1 {
			wantArgs = validTestScanArgs(root)
		}
		// The effective timeout is derived by Runner; all other arguments are exact.
		wantArgs[len(wantArgs)-1] = rec.Args[len(rec.Args)-1]
		if i == 1 {
			wantArgs[24] = rec.Args[24]
			wantArgs[25] = testImageID
		}
		if !slices.Equal(rec.Args, wantArgs) {
			t.Fatalf("invocation %d args=%v, want %v", i, rec.Args, wantArgs)
		}
		if rec.Prio.Nice != 19 || rec.Prio.ProcStatNice != 19 || rec.Prio.IOClass != 3 {
			t.Fatalf("invocation %d priority=%+v, want nice19/idle", i, rec.Prio)
		}
	}
}

// The child reads its working directory from the kernel, which reports it without the alias.
func TestScannerRunsUnderAliasedParent(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent, alias := filepath.Join(dir, "real"), filepath.Join(dir, "alias")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, alias); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(dir, "records.jsonl")
	r := Runner{Dir: filepath.Join(alias, "scanner"), Socket: filepath.Join(dir, "docker.sock"), extraEnv: []string{
		"KEDGR_TEST_TRIVY_BIN=" + writeFakeTrivyWrapper(t, dir), "KEDGR_TEST_RECORD_FILE=" + record}}
	if err := r.Update(context.Background()); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, err := r.Scan(context.Background(), testImageID); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	recs := readRecords(t, record)
	if len(recs) != 2 {
		t.Fatalf("executions=%d, want 2", len(recs))
	}
	root := filepath.Join(parent, "scanner")
	for i, rec := range recs {
		if filepath.Dir(rec.Cwd) != filepath.Join(root, "tmp") || rec.Home != filepath.Join(root, "home") {
			t.Errorf("invocation %d ran in %s with home %s, want both under %s", i, rec.Cwd, rec.Home, root)
		}
	}
}
