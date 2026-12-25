package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/keycopy"
	"kedgr/internal/scope"
	"kedgr/scripts/vault/internal/fake"
)

const usage = "usage: kedgr-vault keys [--project PROJECT] [-e ENV] [--folder NAME | --no-folder]\n" +
	"     kedgr-vault keys get [--project PROJECT] [-e ENV]\n" +
	"     kedgr-vault secret new NAME -e ENV [--paste | [--format hex|alnum] [--bytes N]] [--registry HOST] [--replace] [--folder NAME | --no-folder]\n" +
	"     kedgr-vault secret from-vault NAME -e ENV [--registry HOST]\n"

var fakeBin string

// realJQ is the jq the fake jq runs. TestMain finds it before any test puts the fakes first on PATH.
var realJQ string

type (
	fakeFailure = fake.Failure
	fakeState   = fake.State
	fakeFolder  = fake.Folder
	fakeCall    = fake.Call
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "kedgr-vault-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fakeBin = dir
	// Without jq the sh tests fail in scripts(); the ps1 tests do not call it.
	realJQ, _ = exec.LookPath("jq")
	code := 1
	if err := buildFake(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	} else {
		code = m.Run()
	}
	_ = os.RemoveAll(fakeBin) // The tests have finished using the binary. Cleanup cannot change their result.
	os.Exit(code)
}

func buildFake() error {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("find go: %w", err)
	}
	// Keep the fake plain even if the parent's GOFLAGS includes -race.
	cmd := exec.Command(goBin, "build", "-race=false", "-buildvcs=false", "-o", fakeBWPath(), "./internal/fake/cmd/fakecli")
	cmd.Env = scrubVaultEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build fake CLI: %w\n%s", err, out)
	}
	// One binary serves every tool; it dispatches on its own name. The fake jq records
	// its arguments and runs realJQ.
	data, err := os.ReadFile(fakeBWPath())
	if err != nil {
		return fmt.Errorf("read fake CLI: %w", err)
	}
	tools := []string{"kedgr"}
	if realJQ != "" {
		tools = append(tools, "jq")
	}
	for _, tool := range tools {
		if err := os.WriteFile(fakeToolPath(tool), data, 0o700); err != nil {
			return fmt.Errorf("copy fake %s: %w", tool, err)
		}
	}
	return nil
}

func fakeBWPath() string { return fakeToolPath("bw") }

func fakeToolPath(name string) string {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(fakeBin, name)
}

type script struct {
	name string
	argv func(args ...string) []string
}

type runResult struct {
	stdout, stderr string
	code           int
	calls          []fakeCall // bw and kedgr
	jqCalls        []fakeCall
	state          fakeState
}

type env struct {
	home, tmp, fakeDir string
	path               string
	session            bool
	stdin              string
	extra              map[string]string
	allowWorkLeftover  bool // The cleanup failure test checks the remaining folder itself.
}

func scripts(t *testing.T) []script {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	var result []script
	if runtime.GOOS != "windows" {
		sh, err := exec.LookPath("sh")
		if err != nil {
			t.Fatalf("the sh script tests need sh: %v", err)
		}
		if _, err := exec.LookPath("jq"); err != nil {
			t.Fatalf("the sh script tests need jq: %v", err)
		}
		result = append(result, script{"sh", func(args ...string) []string {
			return append([]string{sh, filepath.Join(dir, "kedgr-vault.sh")}, args...)
		}})
	}
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Fatalf("the ps1 script tests need pwsh: %v", err)
		}
		return result
	}
	result = append(result, script{"ps1", func(args ...string) []string {
		argv := []string{pwsh, "-NoLogo", "-NoProfile", "-NonInteractive"}
		if runtime.GOOS == "windows" {
			argv = append(argv, "-ExecutionPolicy", "Bypass")
		}
		return append(append(argv, "-File", filepath.Join(dir, "kedgr-vault.ps1")), args...)
	}})
	return result
}

func resolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func newEnv(t *testing.T, st fakeState) *env {
	t.Helper()
	e := &env{
		home:    resolvedTempDir(t),
		tmp:     resolvedTempDir(t),
		fakeDir: resolvedTempDir(t),
		path:    fakeBin + string(os.PathListSeparator) + os.Getenv("PATH"),
		session: true,
		extra:   make(map[string]string),
	}
	if st.Session == "" {
		st.Session = "vault-test-session"
	}
	e.writeState(t, st)
	for _, name := range []string{"calls.jsonl", "violations.txt"} {
		if err := os.WriteFile(filepath.Join(e.fakeDir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) writeState(t *testing.T, st fakeState) {
	t.Helper()
	st.RealJQ = realJQ
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.fakeDir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *env) keyFile(t *testing.T, project, envName, keyID string, data []byte) string {
	t.Helper()
	dir := filepath.Join(e.home, ".kedgr", "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, keycopy.FileName(scope.ID{Project: project, Environment: envName}, keyID))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (e *env) read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.fakeDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (e *env) readState(t *testing.T) fakeState {
	t.Helper()
	var st fakeState
	if err := json.Unmarshal(e.read(t, "state.json"), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func scrubVaultEnv() []string {
	env := []string{}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if runtime.GOOS == "windows" {
			name = strings.ToUpper(name)
		}
		if strings.HasPrefix(name, "BW_") || strings.HasPrefix(name, "KEDGR_") {
			continue
		}
		env = append(env, entry)
	}
	return env
}

func workDirEntries(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	// On macOS, the .NET runtime used by PowerShell creates TMPDIR/.dotnet.
	return slices.DeleteFunc(entries, func(entry os.DirEntry) bool {
		return entry.Name() == ".dotnet"
	}), nil
}

func (e *env) run(t *testing.T, s script, args ...string) runResult {
	t.Helper()
	argv := s.argv(args...)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = scrubVaultEnv()
	path := e.path
	if path == "" {
		path = t.TempDir()
	}
	cmd.Env = append(cmd.Env,
		"PATH="+path, "HOME="+e.home,
		"TMPDIR="+e.tmp, "TMP="+e.tmp, "TEMP="+e.tmp,
		"BITWARDENCLI_APPDATA_DIR="+t.TempDir(),
		"KEDGR_CONFIG="+filepath.Join(e.home, "empty-config.json"),
		fake.DirEnv+"="+e.fakeDir,
	)
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, "USERPROFILE="+e.home)
	}
	if e.session {
		cmd.Env = append(cmd.Env, "BW_SESSION="+e.readState(t).Session)
	}
	for name, value := range e.extra {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(e.stdin), &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s %q: %v", s.name, args, ctx.Err())
	}
	result := runResult{
		stdout: strings.ReplaceAll(stdout.String(), "\r\n", "\n"),
		stderr: strings.ReplaceAll(stderr.String(), "\r\n", "\n"),
	}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("%s %q: %v", s.name, args, err)
		}
		result.code = exit.ExitCode()
	}
	if violations := e.read(t, "violations.txt"); len(violations) != 0 {
		t.Errorf("fake command violations:\n%s", violations)
	}
	entries, err := workDirEntries(e.tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 && !e.allowWorkLeftover {
		t.Errorf("temporary directory has leftovers: %v", entries)
	}
	calls := json.NewDecoder(bytes.NewReader(e.read(t, "calls.jsonl")))
	for {
		var call fakeCall
		err := calls.Decode(&call)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if call.Tool == "jq" {
			result.jqCalls = append(result.jqCalls, call)
		} else {
			result.calls = append(result.calls, call)
		}
	}
	if len(args) > 0 && args[0] == "keys" {
		forbidden := []string{"edit", "delete"}
		if len(args) > 1 && args[1] == "get" {
			forbidden = append(forbidden, "create", "encode")
		}
		for _, call := range result.calls {
			i := slices.IndexFunc(call.Args, func(arg string) bool { return arg != "--nointeraction" })
			if call.Tool == "bw" && i >= 0 && slices.Contains(forbidden, call.Args[i]) {
				t.Errorf("keys called forbidden bw command %q", call.Args[i])
			}
		}
	}
	result.state = e.readState(t)
	return result
}

func TestUsageErrors(t *testing.T) {
	for _, s := range scripts(t) {
		t.Run(s.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				args []string
			}{
				{"no_args", nil},
				{"unknown_command", []string{"nope"}},
				{"missing_folder", []string{"keys", "--folder"}},
				{"conflicting_folder", []string{"keys", "--folder", "X", "--no-folder"}},
				{"invalid_env", []string{"keys", "-e", "Prod"}},
				{"invalid_project", []string{"keys", "--project", "a.b"}},
				{"duplicate_env", []string{"keys", "-e", "prod", "-e", "stage"}},
				{"duplicate_project", []string{"keys", "--project", "shop", "--project", "shop"}},
				{"extra_arg", []string{"keys", "extra"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					got := newEnv(t, fakeState{}).run(t, s, tc.args...)
					if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "kedgr-vault: ") ||
						!strings.HasSuffix(got.stderr, "\n"+usage) || len(got.calls) != 0 {
						t.Fatalf("exit %d, stdout %q, stderr %q, calls %v", got.code, got.stdout, got.stderr, got.calls)
					}
				})
			}
		})
	}
}

func TestHelp(t *testing.T) {
	for _, s := range scripts(t) {
		t.Run(s.name, func(t *testing.T) {
			for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"keys", "--help"}, {"keys", "get", "--help"}, {"keys", "get", "-e", "prod", "-h"}} {
				t.Run(strings.Join(args, "_"), func(t *testing.T) {
					t.Parallel()
					got := newEnv(t, fakeState{}).run(t, s, args...)
					if got.code != 0 || got.stdout != usage || got.stderr != "" || len(got.calls) != 0 {
						t.Fatalf("exit %d, stdout %q, stderr %q, calls %v", got.code, got.stdout, got.stderr, got.calls)
					}
				})
			}
		})
	}
}

func TestRunScrubsDeveloperEnvironment(t *testing.T) {
	t.Setenv("BW_SESSION", "dev-real-session")
	t.Setenv("KEDGR_CONFIG", `C:\real`)
	t.Setenv("KEDGR_VAULT_DEV_CANARY", "dev-real-session")

	// Usage and help must never call bw, so run the probe directly as the child.
	probe := script{"bw", func(args ...string) []string {
		return append([]string{fakeBWPath()}, args...)
	}}
	for _, marker := range []string{"dev-real-session", `C:\real`} {
		e := newEnv(t, fakeState{Canary: marker})
		e.session = false
		got := e.run(t, probe, "--nointeraction", "status")
		if got.code != 0 || len(got.calls) != 1 {
			t.Fatalf("exit %d, stdout %q, stderr %q, calls %v", got.code, got.stdout, got.stderr, got.calls)
		}
	}
}

func testKeysScripts(t *testing.T, scenario func(*testing.T, script)) {
	t.Helper()
	for _, s := range scripts(t) {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			scenario(t, s)
		})
	}
}

func newKeysEnv(t *testing.T, st fakeState) *env {
	t.Helper()
	e := newEnv(t, st)
	e.keyFile(t, "shop", "prod", "91c0aa11bb22cc33", make([]byte, 32))
	return e
}

func checkKeysFailure(t *testing.T, got runResult, stderr string, commands ...string) {
	t.Helper()
	if got.code != 1 || got.stdout != "" || got.stderr != stderr || len(got.calls) != len(commands) {
		t.Fatalf("exit %d, stdout %q, stderr %q, calls %v; want exit 1, empty stdout, stderr %q, commands %v",
			got.code, got.stdout, got.stderr, got.calls, stderr, commands)
	}
	for i, command := range commands {
		call := got.calls[i]
		if call.Tool != "bw" || !slices.Contains(call.Args, command) {
			t.Fatalf("call %d = %+v; want bw %s", i, call, command)
		}
	}
}

func TestBwMissing(t *testing.T) {
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newKeysEnv(t, fakeState{})
		e.path = ""
		checkKeysFailure(t, e.run(t, s, "keys"),
			"kedgr-vault: bw is not on PATH: install the Bitwarden CLI\n")
	})
}

func TestLockedVault(t *testing.T) {
	const locked = "kedgr-vault: the vault is locked: unlock it with bw, set BW_SESSION, then run this again\n"
	t.Run("without_session", func(t *testing.T) {
		testKeysScripts(t, func(t *testing.T, s script) {
			e := newKeysEnv(t, fakeState{})
			e.session = false
			checkKeysFailure(t, e.run(t, s, "keys"), locked, "status")
		})
	})
	t.Run("with_developer_session", func(t *testing.T) {
		const developerSession = "dev-real-session"
		t.Setenv("BW_SESSION", developerSession)
		testKeysScripts(t, func(t *testing.T, s script) {
			e := newKeysEnv(t, fakeState{Session: developerSession, Canary: developerSession})
			e.session = false
			checkKeysFailure(t, e.run(t, s, "keys"), locked, "status")
		})
	})
}

func TestNotLoggedIn(t *testing.T) {
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newKeysEnv(t, fakeState{Status: "unauthenticated"})
		checkKeysFailure(t, e.run(t, s, "keys"),
			"kedgr-vault: bw is not logged in: log in and unlock with bw, set BW_SESSION, then run this again\n",
			"status")
	})
}

func TestKeyIdBackfill(t *testing.T) {
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newKeysEnv(t, fakeState{Backfill: true})
		got := e.run(t, s, "keys")
		if strings.Contains(got.stderr, "    at ") {
			t.Errorf("bw stack trace leaked: %q", got.stderr)
		}
		checkKeysFailure(t, got,
			"kedgr-vault: bw failed with KeyIdBackfillError: this bw calls an endpoint that Vaultwarden does not serve yet (dani-garcia/vaultwarden#7750).\n"+
				"kedgr-vault: use bw 2026.8.0 with Vaultwarden until it does.\n", "status", "sync")
	})
}

func TestEveryBwCallIsNonInteractive(t *testing.T) {
	testKeysScripts(t, func(t *testing.T, s script) {
		got := newKeysEnv(t, fakeState{}).run(t, s, "keys")
		if len(got.calls) < 2 || !slices.Contains(got.calls[0].Args, "status") || !slices.Contains(got.calls[1].Args, "sync") {
			t.Fatalf("calls %v; want bw status followed by bw sync", got.calls)
		}
		if strings.Contains(got.stdout, "Syncing complete.") || strings.Contains(got.stderr, "Syncing complete.") {
			t.Error("bw sync output leaked")
		}
		for _, call := range got.calls {
			if !slices.Contains(call.Args, "--nointeraction") || slices.ContainsFunc(call.Args, func(arg string) bool {
				return arg == "--session" || strings.HasPrefix(arg, "--session=")
			}) {
				t.Errorf("bw arguments = %q; want --nointeraction and no --session", call.Args)
			}
		}
	})
}

func TestBwFailureIsFixedText(t *testing.T) {
	const canary = "kedgr-vault-canary-stderr"
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newKeysEnv(t, fakeState{Fail: map[string]fakeFailure{"sync": {Stderr: canary, Code: 7}}})
		got := e.run(t, s, "keys")
		if strings.Contains(got.stdout, canary) || strings.Contains(got.stderr, canary) {
			t.Error("bw diagnostic leaked")
		}
		checkKeysFailure(t, got, "kedgr-vault: bw could not sync the vault (exit 7)\n", "status", "sync")
	})
}

func TestBwFailureWithEmptyStderr(t *testing.T) {
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newKeysEnv(t, fakeState{Fail: map[string]fakeFailure{"sync": {Code: 7}}})
		checkKeysFailure(t, e.run(t, s, "keys"),
			"kedgr-vault: bw could not sync the vault (exit 7)\n", "status", "sync")
	})
}

func TestInheritedBwOutputVariables(t *testing.T) {
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newKeysEnv(t, fakeState{Fail: map[string]fakeFailure{"sync": {Stderr: "fixture failure"}}})
		e.extra = map[string]string{
			"BW_CLEANEXIT": "1", "BW_RESPONSE": "true", "BW_RAW": "true", "BW_PRETTY": "true", "BW_QUIET": "true",
		}
		checkKeysFailure(t, e.run(t, s, "keys"),
			"kedgr-vault: bw could not sync the vault (exit 1)\n", "status", "sync")
	})
}

func (e *env) runPowerShellKeys(t *testing.T, s script, command string) runResult {
	t.Helper()
	argv := s.argv()
	fileFlag := slices.Index(argv, "-File")
	e.extra["KEDGR_VAULT_TEST_SCRIPT"] = argv[fileFlag+1]
	return e.run(t, script{"ps1 caller", func(_ ...string) []string {
		return append(argv[:fileFlag:fileFlag], "-Command", command)
	}}, "keys")
}

func TestPowerShellRestoresCallerSettings(t *testing.T) {
	for _, s := range scripts(t) {
		if s.name != "ps1" {
			continue
		}
		const wrapper = `
$env:BW_CLEANEXIT = '1'
$env:BW_RESPONSE = 'true'
$env:BW_PRETTY = 'caller'
[Console]::OutputEncoding = [Text.Encoding]::ASCII
$OutputEncoding = [Text.Encoding]::ASCII
function Write-CallerSettings {
    [Console]::WriteLine((ConvertTo-Json -Compress -InputObject @(
        $LASTEXITCODE, $env:BW_CLEANEXIT, $env:BW_RESPONSE, $env:BW_RAW,
        $env:BW_PRETTY, $env:BW_QUIET, [Console]::OutputEncoding.CodePage, $OutputEncoding.CodePage
    )))
}
& $env:KEDGR_VAULT_TEST_SCRIPT --help
Write-CallerSettings
& $env:KEDGR_VAULT_TEST_SCRIPT keys --folder Équipe
Write-CallerSettings
exit 0
`
		got := newKeysEnv(t, fakeState{}).runPowerShellKeys(t, s, wrapper)
		const settings = "[0,\"1\",\"true\",null,\"caller\",null,20127,20127]\n"
		file := keycopy.FileName(scope.ID{Project: "shop", Environment: "prod"}, oldKeyID)
		want := usage + settings + file + ": saved\n" + settings
		if got.code != 0 || got.stdout != want || got.stderr != "" {
			t.Errorf("caller exit %d, stdout %q, stderr %q; want stdout %q", got.code, got.stdout, got.stderr, want)
		}
		if countBWCalls(got.calls, "status") != 1 || countBWCalls(got.calls, "sync") != 1 ||
			countBWCalls(got.calls, "get", "attachment") != 1 {
			t.Errorf("calls %v; want one status, sync and verification download", got.calls)
		}
		if len(got.state.Folders) != 1 || got.state.Folders[0].Name != "Équipe" {
			t.Errorf("folders = %+v; want one folder named Équipe", got.state.Folders)
		}
		return
	}
	t.Skip("pwsh is unavailable")
}

func TestKeysCannotMakeWorkFolder(t *testing.T) {
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newKeysEnv(t, fakeState{})
		file := filepath.Join(e.home, "not-a-directory")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		const want = "kedgr-vault: could not make a private temporary folder\n"
		if s.name == "ps1" {
			// PowerShell uses a valid temp path to initialize its Temp drive.
			e.extra["KEDGR_VAULT_TEST_BAD_TEMP"] = file
			got := e.runPowerShellKeys(t, s, `
$env:TMPDIR = $env:KEDGR_VAULT_TEST_BAD_TEMP
$env:TMP = $env:KEDGR_VAULT_TEST_BAD_TEMP
$env:TEMP = $env:KEDGR_VAULT_TEST_BAD_TEMP
& $env:KEDGR_VAULT_TEST_SCRIPT keys
exit $LASTEXITCODE
`)
			checkKeysFailure(t, got, want)
			return
		}
		e.extra = map[string]string{"TMPDIR": file, "TMP": file, "TEMP": file}
		checkKeysFailure(t, e.run(t, s, "keys"), want)
	})
}

func TestStatusShape(t *testing.T) {
	for _, tc := range []struct{ name, output string }{
		{"malformed", "not json"},
		{"array", `[{"status":"unlocked"}]`},
		{"non_string", `{"status":false}`},
		{"wrong_field_case", `{"Status":"unlocked"}`},
		{"two_objects", `{"status":"unlocked"} {"status":"unlocked"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newKeysEnv(t, fakeState{Garbage: map[string]string{"status": tc.output}})
				checkKeysFailure(t, e.run(t, s, "keys"),
					"kedgr-vault: bw could not report its status (unexpected output)\n", "status")
			})
		})
	}
}

func TestKeysNoCopies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, string)
	}{
		{"missing", func(*testing.T, string) {}},
		{"notes_only", func(t *testing.T, dir string) {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"lookalikes", func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Join(dir, "kedgr.shop.prod.3f2a9c01e4b7d210.key"), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"kedgr.Shop.prod.91c0aa11bb22cc33.key", "kedgr.shop.prod.ABCDEF0123456789.key", "kedgr.shop.sta_ge.91c0aa11bb22cc33.key"} {
				if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{})
				dir := filepath.Join(e.home, ".kedgr", "keys")
				tc.prepare(t, dir)
				checkKeysFailure(t, e.run(t, s, "keys"), "kedgr-vault: no key copies to save in "+dir+"\n")
			})
		})
	}
}

const (
	oldKeyID = "91c0aa11bb22cc33"
	newKeyID = "3f2a9c01e4b7d210"
)

func randomKey(size int) []byte {
	data := make([]byte, size)
	rand.Read(data) // crypto/rand.Read fills the buffer or terminates the process.
	return data
}

func checkKeysOutput(t *testing.T, got runResult, code int, lines ...string) {
	t.Helper()
	want := strings.Join(lines, "\n") + "\n"
	if got.code != code || got.stderr != "" || got.stdout != want {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit %d, stdout %q, empty stderr",
			got.code, got.stdout, got.stderr, code, want)
	}
}

func countBWCalls(calls []fakeCall, prefix ...string) int {
	count := 0
	for _, call := range calls {
		if len(call.Args) >= 1+len(prefix) && slices.Equal(call.Args[1:1+len(prefix)], prefix) {
			count++
		}
	}
	return count
}

func TestKeysFirstRun(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{})
		prodKey, stageKey := randomKey(32), randomKey(32)
		prod := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, prodKey))
		stage := filepath.Base(e.keyFile(t, "shop", "stage", newKeyID, stageKey))
		got := e.run(t, s, "keys")
		checkKeysOutput(t, got, 0, prod+": saved", stage+": saved")
		if len(got.state.Folders) != 1 || got.state.Folders[0].Name != "Kedgr" {
			t.Fatalf("folders = %+v; want one folder named Kedgr", got.state.Folders)
		}
		if len(got.state.Items) != 2 {
			t.Fatalf("got %d items; want two", len(got.state.Items))
		}
		for i, fixture := range []struct {
			environment, file string
			key               []byte
		}{{"shop/prod", prod, prodKey}, {"shop/stage", stage, stageKey}} {
			item := got.state.Items[i]
			payload := maps.Clone(item)
			delete(payload, "id")
			delete(payload, "attachments")
			want := map[string]any{
				"organizationId": nil, "folderId": got.state.Folders[0].ID, "type": float64(2),
				"name": "kedgr " + fixture.environment + " key",
				"notes": "Encryption key copies for the Kedgr environment " + fixture.environment +
					". Each attachment is one key; the part of its name before .key is the key ID. Keep every attachment: backups and state snapshots need the key they were made with. To rebuild a server, download the attachment and pass it to kedgr setup with --key-file.",
				"favorite": false, "fields": []any{}, "login": nil, "secureNote": map[string]any{"type": float64(0)},
				"card": nil, "identity": nil, "reprompt": float64(1),
			}
			if !reflect.DeepEqual(payload, want) {
				t.Fatalf("item payload = %#v; want %#v", payload, want)
			}
			attachments, ok := item["attachments"].([]any)
			if !ok || len(attachments) != 1 {
				t.Fatalf("attachments = %v; want one", item["attachments"])
			}
			att, _ := attachments[0].(map[string]any)
			id, _ := att["id"].(string)
			if id == "" || att["fileName"] != fixture.file || !bytes.Equal(got.state.Blobs[id], fixture.key) {
				t.Fatalf("attachment = %v; want %s with the original bytes", att, fixture.file)
			}
		}
	})
}

func TestKeysSecondRunChangesNothing(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{})
		old := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		next := filepath.Base(e.keyFile(t, "shop", "prod", newKeyID, randomKey(32)))
		first := e.run(t, s, "keys")
		checkKeysOutput(t, first, 0, next+": saved", old+": saved")
		second := e.run(t, s, "keys")
		checkKeysOutput(t, second, 0, next+": already saved", old+": already saved")
		calls := second.calls[len(first.calls):]
		if countBWCalls(calls, "create")+countBWCalls(calls, "edit")+countBWCalls(calls, "delete") != 0 ||
			countBWCalls(calls, "get", "attachment") != 2 {
			t.Fatalf("second run calls = %v; want two downloads and no writes", calls)
		}
		downloads := make(map[string]int)
		for _, call := range calls {
			if len(call.Args) == 8 && slices.Equal(call.Args[1:3], []string{"get", "attachment"}) && call.Args[6] == "--output" {
				downloads[filepath.Base(call.Args[7])]++
			}
		}
		if downloads[next] != 1 || downloads[old] != 1 {
			t.Fatalf("downloads = %v; want one per key", downloads)
		}
		if !reflect.DeepEqual(first.state, second.state) {
			t.Fatal("second run changed the vault")
		}
	})
}

func TestKeysRotatedKeyJoinsTheNote(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		oldKey := randomKey(32)
		old := keycopy.FileName(scope.ID{Project: "shop", Environment: "prod"}, oldKeyID)
		note := map[string]any{
			"id": "seed-note", "name": "kedgr shop/prod key", "type": 2,
			"attachments": []any{map[string]any{"id": "seed-att", "fileName": old}},
		}
		e := newEnv(t, fakeState{Items: []map[string]any{note}, Blobs: map[string][]byte{"seed-att": oldKey}})
		e.keyFile(t, "shop", "prod", oldKeyID, oldKey)
		next := filepath.Base(e.keyFile(t, "shop", "prod", newKeyID, randomKey(32)))
		got := e.run(t, s, "keys")
		checkKeysOutput(t, got, 0, next+": saved", old+": already saved")
		if len(got.state.Items) != 1 || countBWCalls(got.calls, "edit", "item") != 0 {
			t.Fatalf("wanted one unedited note, got %d items and calls %v", len(got.state.Items), got.calls)
		}
		attachments, ok := got.state.Items[0]["attachments"].([]any)
		if !ok || len(attachments) != 2 || !reflect.DeepEqual(attachments[0], map[string]any{"id": "seed-att", "fileName": old}) {
			t.Fatalf("attachments = %v; want the original and the new attachment", attachments)
		}
	})
}

func TestKeysExistingNoteWithoutAttachment(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{
			Folders: []fakeFolder{{ID: "other", Name: "Other"}},
			Items: []map[string]any{{
				"id": "note", "name": "kedgr shop/prod key", "type": 2, "folderId": "other", "reprompt": 0,
			}},
		})
		file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		got := e.run(t, s, "keys")
		checkKeysOutput(t, got, 0, file+": saved")
		if countBWCalls(got.calls, "list", "folders")+countBWCalls(got.calls, "create", "folder") != 0 {
			t.Fatalf("existing note caused a folder call: %v", got.calls)
		}
		if len(got.state.Items) != 1 || got.state.Items[0]["folderId"] != "other" {
			t.Fatalf("existing note did not stay in Other: %v", got.state.Items)
		}
	})
}

func TestKeysNot32Bytes(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{})
		prod := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(31)))
		stagePath := e.keyFile(t, "shop", "stage", newKeyID, randomKey(32))
		got := e.run(t, s, "keys")
		checkKeysOutput(t, got, 1, prod+": not saved: not 32 bytes", filepath.Base(stagePath)+": saved")
		if countBWCalls(got.calls, "list", "items") != 2 ||
			countBWCalls(got.calls, "list", "items", "--search", "kedgr shop/stage key") != 2 ||
			countBWCalls(got.calls, "create") != 3 || countBWCalls(got.calls, "create", "folder") != 1 ||
			countBWCalls(got.calls, "create", "attachment", "--file", stagePath) != 1 ||
			len(got.state.Items) != 1 || got.state.Items[0]["name"] != "kedgr shop/stage key" {
			t.Fatalf("invalid prod key reached the vault: items %v, calls %v", got.state.Items, got.calls)
		}
	})
}

func TestKeysFilters(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{})
		prod := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		e.keyFile(t, "shop", "stage", newKeyID, randomKey(32))
		e.keyFile(t, "other", "prod", oldKeyID, randomKey(32))
		got := e.run(t, s, "keys", "--project", "shop", "-e", "prod")
		checkKeysOutput(t, got, 0, prod+": saved")
		if countBWCalls(got.calls, "list", "items") != 2 ||
			countBWCalls(got.calls, "list", "items", "--search", "kedgr shop/prod key") != 2 ||
			countBWCalls(got.calls, "create", "attachment") != 1 {
			t.Fatalf("filtered keys reached the vault: %v", got.calls)
		}
	})
}

func TestKeysHashMismatch(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		name := keycopy.FileName(scope.ID{Project: "shop", Environment: "prod"}, oldKeyID)
		e := newEnv(t, fakeState{Corrupt: map[string]bool{name: true}})
		e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32))
		got := e.run(t, s, "keys")
		checkKeysOutput(t, got, 1, name+": not saved: the vault's copy differs from this file: delete that attachment in the vault, then run this again")
		if len(got.state.Blobs) != 1 || len(got.state.Items) != 1 || countBWCalls(got.calls, "delete") != 0 {
			t.Fatalf("vault attachment was removed: %d items, %d blobs, calls %v", len(got.state.Items), len(got.state.Blobs), got.calls)
		}
		attachments, _ := got.state.Items[0]["attachments"].([]any)
		if len(attachments) != 1 {
			t.Fatalf("attachments = %v; want the saved attachment to remain", attachments)
		}
	})
}

func TestKeysCannotCompareCopy(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{})
		path := e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32))
		state := e.readState(t)
		// Remove the local file after download so both comparators encounter a missing input.
		state.RemoveLocalFile = path
		e.writeState(t, state)
		got := e.run(t, s, "keys")
		checkKeysOutput(t, got, 1, filepath.Base(path)+": not saved: could not compare the vault's copy with this file")
	})
}

func TestKeysReportsCleanupFailure(t *testing.T) {
	// Unix directory permissions make this deterministic. Windows needs an open
	// handle that denies deletion to exercise the same failure reliably.
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires Unix directory permissions enforced against a non-root user")
	}
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{LeaveReadOnlyFolder: true})
		e.allowWorkLeftover = true
		t.Cleanup(func() {
			dirs, err := filepath.Glob(filepath.Join(e.tmp, "*", fake.ReadOnlyWorkFolder))
			if err != nil {
				t.Error(err)
			}
			for _, dir := range dirs {
				if err := os.Chmod(dir, 0o700); err != nil {
					t.Error(err)
				}
			}
		})
		path := e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32))
		got := e.run(t, s, "keys")
		left, err := workDirEntries(e.tmp)
		if err != nil || len(left) != 1 || !left[0].IsDir() {
			t.Fatalf("wanted one work folder left behind, got %v, read error %v, stderr %q", left, err, got.stderr)
		}
		want := "kedgr-vault: could not remove the private temporary folder " +
			filepath.Join(e.tmp, left[0].Name()) + ": delete it by hand\n"
		if got.code != 1 || got.stdout != filepath.Base(path)+": saved\n" || got.stderr != want {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1 and stderr %q after saving the key",
				got.code, got.stdout, got.stderr, want)
		}
	})
}

func TestKeysDuplicateNoteStopsThatEnvironment(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{Items: []map[string]any{
			{"id": "one", "name": "kedgr shop/prod key", "type": 2},
			{"id": "two", "name": "kedgr shop/prod key", "type": 2},
		}})
		first := filepath.Base(e.keyFile(t, "shop", "prod", newKeyID, randomKey(32)))
		second := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		stage := e.keyFile(t, "shop", "stage", newKeyID, randomKey(32))
		got := e.run(t, s, "keys")
		const reason = `: not saved: the vault has 2 items named "kedgr shop/prod key"`
		checkKeysOutput(t, got, 1, first+reason, second+reason, filepath.Base(stage)+": saved")
		if countBWCalls(got.calls, "create", "attachment") != 1 ||
			countBWCalls(got.calls, "create", "attachment", "--file", stage) != 1 ||
			countBWCalls(got.calls, "list", "items", "--search", "kedgr shop/prod key") != 1 {
			t.Fatalf("wanted one prod lookup and an attachment for stage only, got %v", got.calls)
		}
	})
}

func TestKeysMatchesTheExactName(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		seed := []map[string]any{
			{"id": "substring", "name": "kedgr shop/prod key (old)", "type": float64(2)},
			{"id": "case-variant", "name": "Kedgr shop/prod key", "type": float64(2)},
		}
		e := newEnv(t, fakeState{Items: seed})
		path := e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32))
		got := e.run(t, s, "keys")
		checkKeysOutput(t, got, 0, filepath.Base(path)+": saved")
		if len(got.state.Items) != 3 || !reflect.DeepEqual(got.state.Items[:2], seed) ||
			got.state.Items[2]["name"] != "kedgr shop/prod key" {
			t.Fatalf("wanted a new exact-name note and unchanged seed items, got %v", got.state.Items)
		}
		id, _ := got.state.Items[2]["id"].(string)
		if id == "" || countBWCalls(got.calls, "create", "attachment", "--file", path, "--itemid", id) != 1 {
			t.Fatalf("wanted an attachment on the new note, got %v", got.calls)
		}
	})
}

func TestKeysRefusesAnArchivedNote(t *testing.T) {
	t.Parallel()
	const name = "kedgr shop/prod key"
	for _, tc := range []struct {
		name     string
		itemName string
		archived bool
		garbage  string
		reason   string
	}{
		{"exact", name, true, "", `the vault item "kedgr shop/prod key" is archived: unarchive it, then run this again`},
		{"normal", name, false, "", ""},
		{"other-name", name + " (old)", true, "", ""},
		{"malformed-response", name, true, "{}", "bw could not list items (unexpected output)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				seed := map[string]any{"id": "seed", "name": tc.itemName, "type": float64(2), "archived": tc.archived}
				st := fakeState{Items: []map[string]any{seed}}
				if tc.garbage != "" {
					st.Garbage = map[string]string{"list items --archived": tc.garbage}
				}
				e := newEnv(t, st)
				file := filepath.Base(e.keyFile(t, "shop", "prod", newKeyID, randomKey(32)))
				second := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
				got := e.run(t, s, "keys")
				if tc.reason != "" {
					checkKeysOutput(t, got, 1, file+": not saved: "+tc.reason, second+": not saved: "+tc.reason)
					if countBWCalls(got.calls, "create") != 0 || !reflect.DeepEqual(got.state.Items, st.Items) {
						t.Fatalf("archive refusal changed the vault: items %v, calls %v", got.state.Items, got.calls)
					}
				} else {
					checkKeysOutput(t, got, 0, file+": saved", second+": saved")
					if tc.archived && (countBWCalls(got.calls, "create", "item") != 1 || len(got.state.Items) != 2 ||
						!reflect.DeepEqual(got.state.Items[0], seed) || got.state.Items[1]["name"] != name) {
						t.Fatalf("wanted one new note and an unchanged archived note, got %v", got.state.Items)
					}
				}
				wantArchived := 0
				if tc.archived {
					wantArchived = 1
				} else {
					for _, call := range got.calls {
						if slices.Contains(call.Args, "--archived") {
							t.Fatalf("active note triggered an archive lookup: %v", call)
						}
					}
				}
				if n := countBWCalls(got.calls, "list", "items", "--search", name, "--archived"); n != wantArchived {
					t.Fatalf("archived lookups = %d, want %d: %v", n, wantArchived, got.calls)
				}
			})
		})
	}
}

func TestKeysRefusesAnItemThatIsNotAPersonalNote(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		props map[string]any
	}{
		{"login", map[string]any{"type": float64(1)}},
		{"organization", map[string]any{"type": float64(2), "organizationId": "org-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				item := maps.Clone(tc.props)
				item["id"], item["name"] = "seed", "kedgr shop/prod key"
				seed := []map[string]any{item}
				e := newEnv(t, fakeState{Items: seed})
				file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
				got := e.run(t, s, "keys")
				checkKeysOutput(t, got, 1, file+`: not saved: the vault item "kedgr shop/prod key" is not a personal Secure Note`)
				if countBWCalls(got.calls, "create") != 0 || len(got.state.Blobs) != 0 || !reflect.DeepEqual(got.state.Items, seed) {
					t.Fatalf("ineligible item was written: items %v, calls %v", got.state.Items, got.calls)
				}
			})
		})
	}
}

func TestKeysFolderOptions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		args       []string
		seed       []fakeFolder
		wantFolder string
		nullID     bool
	}{
		{"custom", []string{"--folder", "Ops"}, []fakeFolder{{ID: "old", Name: "Ops old"}}, "Ops", false},
		{"reuse", nil, []fakeFolder{{ID: "kept", Name: "Kedgr"}}, "Kedgr", false},
		{"none", []string{"--no-folder"}, []fakeFolder{{ID: "kept", Name: "Kedgr"}}, "", false},
		{"no-folder-entry-null-id", nil, nil, "Kedgr", true},
		{"named-no-folder-create", []string{"--folder", "No Folder"}, nil, "No Folder", false},
		{"named-no-folder-reuse", []string{"--folder", "No Folder"}, []fakeFolder{{ID: "kept", Name: "No Folder"}}, "No Folder", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{Folders: tc.seed, NullVirtualFolderID: tc.nullID})
				file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
				got := e.run(t, s, append([]string{"keys"}, tc.args...)...)
				checkKeysOutput(t, got, 0, file+": saved")
				if len(got.state.Items) != 1 {
					t.Fatalf("items = %v; want one note", got.state.Items)
				}
				folderID, present := got.state.Items[0]["folderId"]
				creates := countBWCalls(got.calls, "create", "folder")
				switch tc.name {
				case "custom", "no-folder-entry-null-id", "named-no-folder-create":
					if creates != 1 || len(got.state.Folders) != len(tc.seed)+1 ||
						got.state.Folders[len(tc.seed)].Name != tc.wantFolder || folderID != got.state.Folders[len(tc.seed)].ID {
						t.Fatalf("wanted a new %q folder, got folders %+v and note folderId %v", tc.wantFolder, got.state.Folders, folderID)
					}
				case "reuse", "named-no-folder-reuse":
					if creates != 0 || !slices.Equal(got.state.Folders, tc.seed) || folderID != tc.seed[0].ID {
						t.Fatalf("wanted to reuse %q, got folders %+v and note folderId %v", tc.wantFolder, got.state.Folders, folderID)
					}
				case "none":
					if !present || folderID != nil || creates != 0 || countBWCalls(got.calls, "list", "folders") != 0 ||
						!slices.Equal(got.state.Folders, tc.seed) {
						t.Fatalf("wanted explicit null folderId and no folder calls, got %v and calls %v", folderID, got.calls)
					}
				}
			})
		})
	}
	t.Run("duplicate", func(t *testing.T) {
		t.Parallel()
		testKeysScripts(t, func(t *testing.T, s script) {
			e := newEnv(t, fakeState{Folders: []fakeFolder{{ID: "one", Name: "Kedgr"}, {ID: "two", Name: "Kedgr"}}})
			prod := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
			stage := filepath.Base(e.keyFile(t, "shop", "stage", newKeyID, randomKey(32)))
			got := e.run(t, s, "keys")
			const reason = `: not saved: the vault has 2 folders named "Kedgr"`
			checkKeysOutput(t, got, 1, prod+reason, stage+reason)
			if countBWCalls(got.calls, "list", "folders") != 1 || countBWCalls(got.calls, "create") != 0 {
				t.Fatalf("wanted one folder lookup and no writes, got %v", got.calls)
			}
		})
	})
}

func TestKeysChecksBwIds(t *testing.T) {
	t.Parallel()
	const note = "kedgr shop/prod key"
	file := keycopy.FileName(scope.ID{Project: "shop", Environment: "prod"}, oldKeyID)
	for _, tc := range []struct {
		name, id, step string
		state          fakeState
	}{
		{"note-metacharacter", "a&b", "list items", fakeState{
			Items: []map[string]any{{"id": "a&b", "name": note, "type": 2}},
		}},
		{"note-leading-hyphen", "-x", "list items", fakeState{
			Items: []map[string]any{{"id": "-x", "name": note, "type": 2}},
		}},
		{"attachment-metacharacter", "x&calc", "list items", fakeState{
			Items: []map[string]any{{
				"id": "seed", "name": note, "type": 2,
				"attachments": []any{map[string]any{"id": "x&calc", "fileName": file}},
			}},
			Blobs: map[string][]byte{"x&calc": make([]byte, 32)},
		}},
		{"created-folder", "-f", "create the folder", fakeState{
			Garbage: map[string]string{"create folder": `{"id":"-f"}`},
		}},
		{"attachment-response-item", "a&b", "attach the file", fakeState{
			Garbage: map[string]string{
				"create attachment": fmt.Sprintf(`{"id":"a&b","attachments":[{"id":"att-safe","fileName":%q}]}`, file),
			},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, tc.state)
				e.keyFile(t, "shop", "prod", oldKeyID, make([]byte, 32))
				got := e.run(t, s, "keys")
				for _, call := range got.calls {
					if slices.Contains(call.Args, tc.id) {
						t.Errorf("bw was called with invalid id %q", tc.id)
					}
				}
				checkKeysOutput(t, got, 1, file+": not saved: bw could not "+tc.step+" (unexpected output)")
			})
		})
	}
}

func TestKeysFolderNameStaysOffTheCommandLine(t *testing.T) {
	t.Parallel()
	const folder = "R&D %USERNAME%"
	for _, tc := range []struct {
		name    string
		folders []fakeFolder
		creates int
	}{
		{"create", nil, 1},
		{"reuse", []fakeFolder{{ID: "existing", Name: folder}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{Folders: tc.folders})
				file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
				got := e.run(t, s, "keys", "--folder", folder)
				checkKeysOutput(t, got, 0, file+": saved")
				for _, call := range got.calls {
					for _, arg := range call.Args {
						if strings.Contains(arg, "R&D") || strings.Contains(arg, "%USERNAME%") {
							t.Errorf("folder name reached the bw command line: %q", call.Args)
						}
					}
				}
				if len(got.state.Folders) != 1 || got.state.Folders[0].Name != folder ||
					countBWCalls(got.calls, "create", "folder") != tc.creates ||
					len(got.state.Items) != 1 || got.state.Items[0]["folderId"] != got.state.Folders[0].ID {
					t.Fatalf("wanted one folder named %q and %d folder creates, got %+v and calls %v",
						folder, tc.creates, got.state.Folders, got.calls)
				}
			})
		})
	}
}

func TestPowerShellThroughCmdShim(t *testing.T) {
	// Windows runs .cmd shims through cmd.exe. Other platforms have no such shim.
	if runtime.GOOS != "windows" {
		t.Skip("requires Windows cmd.exe")
	}
	t.Parallel()
	shimDir := t.TempDir()
	wrapper := fmt.Sprintf("@\"%s\" %%*\r\n", fakeBWPath())
	if err := os.WriteFile(filepath.Join(shimDir, "bw.cmd"), []byte(wrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reason string
		code         int
		attaches     int
	}{
		{"safe", "saved", 0, 1},
		{"unsafe-profile", "not saved: bw could not attach the file (bw.cmd cannot pass an argument safely: use the standalone bw.exe)", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testKeysScripts(t, func(t *testing.T, s script) {
				e := newEnv(t, fakeState{})
				e.path = shimDir
				if tc.name == "unsafe-profile" {
					e.home = filepath.Join(e.home, "a&b")
				}
				file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
				got := e.run(t, s, "keys")
				if countBWCalls(got.calls, "create", "attachment") != tc.attaches {
					t.Errorf("wanted %d create attachment calls, got %v", tc.attaches, got.calls)
				}
				checkKeysOutput(t, got, tc.code, file+": "+tc.reason)
			})
		})
	}
}

func TestKeysOtherBwFailure(t *testing.T) {
	t.Parallel()
	const canary = "kedgr-vault-canary-stderr"
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{Fail: map[string]fakeFailure{"create attachment": {Stderr: canary, Code: 3}}})
		file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		got := e.run(t, s, "keys")
		if strings.Contains(got.stdout, canary) || strings.Contains(got.stderr, canary) {
			t.Fatal("bw attachment diagnostic leaked")
		}
		checkKeysOutput(t, got, 1, file+": not saved: bw could not attach the file (exit 3)")
	})
}

func TestKeysPremiumRequired(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{Fail: map[string]fakeFailure{
			"create attachment": {Stderr: "Premium status is required to use this feature."},
		}})
		file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		checkKeysOutput(t, e.run(t, s, "keys"), 1, file+": not saved: the vault needs Premium or an organization for attachments")
	})
}

func TestKeysBadListShape(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{Garbage: map[string]string{"list items": "{}"}})
		first := filepath.Base(e.keyFile(t, "shop", "prod", newKeyID, randomKey(32)))
		second := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		got := e.run(t, s, "keys")
		const reason = ": not saved: bw could not list items (unexpected output)"
		checkKeysOutput(t, got, 1, first+reason, second+reason)
		if countBWCalls(got.calls, "create") != 0 {
			t.Fatalf("unreadable list caused a create call: %v", got.calls)
		}
	})
}

func TestKeysNeverLeaksKeyBytes(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{})
		var keys [2][]byte
		var lines []string
		for i, id := range []string{newKeyID, oldKeyID} {
			// Printable raw bytes survive both native argument encoding and JSON logging.
			keys[i] = []byte(base64.StdEncoding.EncodeToString(randomKey(24)))
			file := e.keyFile(t, "shop", "prod", id, keys[i])
			lines = append(lines, filepath.Base(file)+": saved")
		}
		got := e.run(t, s, "keys")
		for i, key := range keys {
			for _, form := range []struct{ name, text string }{
				{"raw", string(key)},
				{"hex", hex.EncodeToString(key)},
				{"base64", base64.StdEncoding.EncodeToString(key)},
			} {
				if strings.Contains(got.stdout, form.text) || strings.Contains(got.stderr, form.text) {
					t.Fatalf("key %d leaked as %s in script output", i+1, form.name)
				}
				for j, call := range got.calls {
					for k, arg := range call.Args {
						if strings.Contains(arg, form.text) {
							t.Fatalf("key %d leaked as %s in bw call %d argument %d", i+1, form.name, j+1, k+1)
						}
					}
				}
			}
		}
		checkKeysOutput(t, got, 0, lines...)
	})
}

func TestKeysResumesAfterAFailure(t *testing.T) {
	t.Parallel()
	testKeysScripts(t, func(t *testing.T, s script) {
		e := newEnv(t, fakeState{Fail: map[string]fakeFailure{"get attachment": {Code: 1}}})
		file := filepath.Base(e.keyFile(t, "shop", "prod", oldKeyID, randomKey(32)))
		first := e.run(t, s, "keys")
		checkKeysOutput(t, first, 1, file+": not saved: bw could not download the vault's copy (exit 1)")
		if len(first.state.Items) != 1 || len(first.state.Blobs) != 1 {
			t.Fatalf("wanted a saved note and attachment after the download failed, got %d items and %d blobs",
				len(first.state.Items), len(first.state.Blobs))
		}
		attachments, _ := first.state.Items[0]["attachments"].([]any)
		if len(attachments) != 1 {
			t.Fatalf("attachments = %v; want one saved attachment", attachments)
		}
		first.state.Fail = nil
		e.writeState(t, first.state)
		second := e.run(t, s, "keys")
		checkKeysOutput(t, second, 0, file+": already saved")
		calls := second.calls[len(first.calls):]
		if countBWCalls(calls, "create") != 0 || countBWCalls(calls, "get", "attachment") != 1 ||
			!reflect.DeepEqual(second.state, first.state) {
			t.Fatalf("wanted one download of the unchanged attachment, got %v", calls)
		}
	})
}

type vaultGuideSample struct {
	name string
	line int
	text string
}

var vaultGuideMarker = regexp.MustCompile(`^<!-- kedgr-vault-output: ([A-Za-z0-9][A-Za-z0-9._-]*) -->$`)
var vaultGuideFence = regexp.MustCompile("^(`{3,}|~{3,})")

func readVaultGuideSamples(guide string) ([]vaultGuideSample, error) {
	lines := strings.Split(strings.ReplaceAll(guide, "\r\n", "\n"), "\n")
	var samples []vaultGuideSample
	var fence string
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if fence != "" {
			if line == fence {
				fence = ""
			}
			continue
		}
		if !strings.HasPrefix(line, "<!-- kedgr-vault-output") {
			if match := vaultGuideFence.FindStringSubmatch(line); match != nil {
				fence = match[1]
			}
			continue
		}
		match := vaultGuideMarker.FindStringSubmatch(lines[i])
		if match == nil {
			return nil, fmt.Errorf("docs/user-guide.md:%d: invalid vault output marker", i+1)
		}
		if i+1 >= len(lines) || lines[i+1] != "```text" {
			return nil, fmt.Errorf("docs/user-guide.md:%d: %s expected text fence", i+1, match[1])
		}
		start, end := i+2, i+2
		for end < len(lines) && lines[end] != "```" {
			if vaultGuideFence.MatchString(lines[end]) || strings.HasPrefix(strings.TrimSpace(lines[end]), "<!-- kedgr-vault-output") {
				break
			}
			end++
		}
		if end == len(lines) || lines[end] != "```" {
			return nil, fmt.Errorf("docs/user-guide.md:%d: %s unclosed output fence", i+1, match[1])
		}
		sample := vaultGuideSample{name: match[1], line: i + 1}
		if end > start {
			sample.text = strings.Join(lines[start:end], "\n") + "\n"
		}
		samples = append(samples, sample)
		i = end
	}
	return samples, nil
}

func TestGuideQuotesTheScriptOutput(t *testing.T) {
	t.Parallel()
	newGuideEnv := func(t *testing.T) *env {
		e := newEnv(t, fakeState{})
		e.keyFile(t, "todo", "prod", oldKeyID, randomKey(32))
		return e
	}
	cases := map[string]func(*testing.T, script) runResult{
		"keys-first-run": func(t *testing.T, s script) runResult {
			return newGuideEnv(t).run(t, s, "keys")
		},
		"keys-after-rotation": func(t *testing.T, s script) runResult {
			e := newGuideEnv(t)
			if first := e.run(t, s, "keys"); first.code != 0 || first.stderr != "" {
				t.Fatalf("first copy exited %d, stderr %q", first.code, first.stderr)
			}
			e.keyFile(t, "todo", "prod", newKeyID, randomKey(32))
			return e.run(t, s, "keys")
		},
		// No key has the example IDs of the guide, so the fake kedgr answers without a check.
		"keys-get": func(t *testing.T, s script) runResult {
			st := fakeState{Blobs: map[string][]byte{}, Kedgr: fake.Kedgr{KeySave: &fake.KeySave{Stdout: `{"status":"saved","path":"x"}`}}}
			todo := scope.ID{Project: "todo", Environment: "prod"}
			for _, keyID := range []string{oldKeyID, newKeyID} {
				attach(&st, todo, keycopy.FileName(todo, keyID), randomKey(32))
			}
			return newEnv(t, st).run(t, s, "keys", "get")
		},
		// The fake kedgr prints nothing, so the sample is the script's own line; the guide says
		// Kedgr's output follows it.
		"secret-new": func(t *testing.T, s script) runResult {
			e := newEnv(t, fakeState{Kedgr: fake.Kedgr{Project: "todo"}})
			return e.runSecret(t, s, "secret", "new", "POSTGRES_PASSWORD", "-e", "prod")
		},
	}
	guide, err := os.ReadFile("../../docs/user-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	samples, err := readVaultGuideSamples(string(guide))
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string][]vaultGuideSample)
	for _, sample := range samples {
		if _, ok := cases[sample.name]; !ok {
			t.Errorf("docs/user-guide.md:%d: unknown vault scenario %s", sample.line, sample.name)
			continue
		}
		byName[sample.name] = append(byName[sample.name], sample)
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			if len(byName[name]) == 0 {
				t.Fatalf("docs/user-guide.md: no sample for %s", name)
			}
			t.Parallel()
			testKeysScripts(t, func(t *testing.T, s script) {
				got := run(t, s)
				if got.code != 0 || got.stderr != "" {
					t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
				}
				lines := strings.Split(got.stdout, "\n") // env.run normalizes CRLF.
				for _, sample := range byName[name] {
					if !slices.Equal(lines, strings.Split(sample.text, "\n")) {
						t.Errorf("docs/user-guide.md:%d: %s quotes %q, script prints %q",
							sample.line, name, sample.text, got.stdout)
					}
				}
			})
		})
	}
}
