package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
)

// expectedReadOnlyCommands is the approved set that must print no banner. It is independent of production's
// readOnlyCommands so a mistaken edit there cannot hide a gap.
var expectedReadOnlyCommands = []string{
	"versions", "wait", "history", "diagnostics", "follow", "audit", "lock status", "ingress status", "secret list",
	"job logs", "backup list", "approvals", "token list", "config show", "config validate", "authorization deploy",
}

// bannerTokenCommands are the token subcommands, which changeCommands does not list. token list is read-only; create and
// revoke change things.
var bannerTokenCommands = []changeCommand{
	{name: "token list", pos: []string{"token", "list"}},
	{name: "token create", pos: []string{"token", "create", "ci"}, fixed: []string{"--scope", "deploy"}},
	{name: "token revoke", pos: []string{"token", "revoke", "ci"}},
}

// bannerCoverageCommands is every change command the banner tests exercise, including the token ones.
func bannerCoverageCommands() []changeCommand {
	return append(slices.Clone(changeCommands), bannerTokenCommands...)
}

// forceStderrTerminal makes stderrTerminal report yes or no for the rest of the test.
func forceStderrTerminal(t *testing.T, yes bool) {
	t.Helper()
	old := stderrTerminal
	t.Cleanup(func() { stderrTerminal = old })
	stderrTerminal = func(io.Writer) bool { return yes }
}

// TestBannerNamesProjectEnvironmentAndAgentBeforeAChange: a mutating dry-run prints the banner before any request, then
// exits 0 with exactly one lock/acquire call.
func TestBannerNamesProjectEnvironmentAndAgentBeforeAChange(t *testing.T) {
	var calls atomic.Int32
	var askedAtBanner int32 = -1
	var route string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		route = r.Method + " " + r.URL.Path
		fmt.Fprint(w, `{"action":"lock acquire","message":"banner","currently_locked":false}`)
	}))
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	forceStderrTerminal(t, true)
	var out, errout bytes.Buffer
	w := writeCatch{Writer: &errout, onWrite: func(p []byte) {
		if strings.Contains(string(p), "kedgr:") {
			askedAtBanner = calls.Load()
		}
	}}
	code := Run([]string{"lock", "acquire", "-m", "banner", "--dry-run", "-e", "dev", "--config", cfg}, &out, w)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errout.String())
	}
	want := "kedgr: demo/dev at " + server.URL
	if !strings.HasPrefix(errout.String(), want+"\n") {
		t.Fatalf("stderr %q, want prefix %q", errout.String(), want)
	}
	if askedAtBanner != 0 {
		t.Fatalf("agent was already called %d times when the banner printed", askedAtBanner)
	}
	if n := calls.Load(); n != 1 || route != "POST /v1/projects/demo/environments/dev/lock/acquire" {
		t.Fatalf("after the run: %d calls, route %q", n, route)
	}
}

// TestBannerSaysWhenKedgrEnvChoseTheEnvironment: the banner notes when KEDGR_ENV chose the environment.
func TestBannerSaysWhenKedgrEnvChoseTheEnvironment(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	t.Setenv(agentclient.EnvironmentEnv, "dev")
	forceStderrTerminal(t, true)
	var out, errout bytes.Buffer
	Run([]string{"lock", "acquire", "-m", "from-env", "--config", cfg}, &out, &errout)
	want := "kedgr: demo/dev at " + server.URL + " (environment from KEDGR_ENV)"
	if !strings.HasPrefix(errout.String(), want+"\n") {
		t.Fatalf("stderr %q, want prefix %q", errout.String(), want)
	}
}

// TestBannerStaysOffStdoutWithJSON: under --json the banner is on stderr only, so stdout stays one JSON object.
func TestBannerStaysOffStdoutWithJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"held":false}`)
	}))
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	forceStderrTerminal(t, true)
	var out, errout bytes.Buffer
	if code := Run([]string{"lock", "release", "-e", "dev", "--config", cfg, "--json"}, &out, &errout); code != 0 {
		t.Fatalf("exit %d: %s", code, errout.String())
	}
	if !strings.HasPrefix(errout.String(), "kedgr: demo/dev at "+server.URL+"\n") {
		t.Fatalf("stderr %q", errout.String())
	}
	if strings.Contains(out.String(), "kedgr:") {
		t.Fatalf("banner leaked to stdout: %q", out.String())
	}
	var obj map[string]any
	if err := json.Unmarshal(out.Bytes(), &obj); err != nil {
		t.Fatalf("stdout is not one JSON object: %v (%q)", err, out.String())
	}
}

// TestNoBannerWhenStderrIsNotATerminal: redirected stderr prints nothing.
func TestNoBannerWhenStderrIsNotATerminal(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	forceStderrTerminal(t, false)
	var out, errout bytes.Buffer
	Run([]string{"lock", "acquire", "-m", "quiet", "-e", "dev", "--config", cfg}, &out, &errout)
	if strings.Contains(errout.String(), "kedgr:") || strings.Contains(out.String(), "kedgr:") {
		t.Fatalf("banner appeared without a terminal: out=%q err=%q", out.String(), errout.String())
	}
}

// TestReadOnlyCommandsPrintNoBanner: every approved read-only command prints no banner.
func TestReadOnlyCommandsPrintNoBanner(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	dir := projectDirOf(t, "demo")
	forceStderrTerminal(t, true)
	withStdin(t, "postgres://db\n")
	byName := map[string]changeCommand{}
	for _, cc := range bannerCoverageCommands() {
		byName[cc.name] = cc
	}
	for _, name := range expectedReadOnlyCommands {
		cc, ok := byName[name]
		if !ok {
			t.Fatalf("%s is expected read-only but has no banner coverage command", name)
		}
		var out, errout bytes.Buffer
		args := cc.argv(cfg)
		if cc.local {
			args = append(args, "--manifest-dir", dir)
		}
		Run(args, &out, &errout)
		if strings.Contains(errout.String(), "kedgr:") {
			t.Errorf("%s printed a banner: %q", name, errout.String())
		}
	}
}

// TestEveryOtherChangeCommandPrintsOne: every covered change command outside the approved read-only set prints one banner.
func TestEveryOtherChangeCommandPrintsOne(t *testing.T) {
	// deploy asks git about the current folder, which must not be in the developer's checkout.
	t.Chdir(t.TempDir())
	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	forceStderrTerminal(t, true)
	withStdin(t, "postgres://db\n")
	wantPrefix := "kedgr: demo/dev at " + server.URL
	for _, cc := range bannerCoverageCommands() {
		if slices.Contains(expectedReadOnlyCommands, cc.name) {
			continue
		}
		var out, errout bytes.Buffer
		Run(cc.argv(cfg), &out, &errout)
		lines := strings.Split(strings.TrimSuffix(errout.String(), "\n"), "\n")
		bannerLines := 0
		for _, line := range lines {
			if strings.HasPrefix(line, "kedgr:") {
				bannerLines++
				if line != wantPrefix {
					t.Errorf("%s banner %q, want %q", cc.name, line, wantPrefix)
				}
			}
		}
		if bannerLines != 1 {
			t.Errorf("%s: %d banner lines in %q, want 1", cc.name, bannerLines, errout.String())
		}
	}
}

// TestEveryReadOnlyCommandIsAKeyOfChangeFlags keeps the approved read-only set in step with changeFlags, and pins
// production's list to the same expectation.
func TestEveryReadOnlyCommandIsAKeyOfChangeFlags(t *testing.T) {
	for _, name := range expectedReadOnlyCommands {
		if _, ok := changeFlags[name]; !ok {
			t.Errorf("%q is expected read-only but not a key of changeFlags", name)
		}
	}
	if !slices.Equal(readOnlyCommands, expectedReadOnlyCommands) {
		t.Errorf("production readOnlyCommands %v, want %v", readOnlyCommands, expectedReadOnlyCommands)
	}
}

// writeCatch calls onWrite for each Write, then forwards to Writer.
type writeCatch struct {
	io.Writer
	onWrite func([]byte)
}

func (w writeCatch) Write(p []byte) (int, error) {
	w.onWrite(p)
	return w.Writer.Write(p)
}

// Ensure *os.File stays the type stderrTerminal recognises in production (compile-time reminder for tests).
var _ = os.Stderr

func requireCheckoutBanner(t *testing.T, errs, url, dir, head, commit string) {
	t.Helper()
	want := "kedgr: demo/dev at " + url + " from " + terminalSafe(dir)
	if head != "" {
		want += " revision " + head
	}
	if commit != "" {
		want += " recording " + terminalSafe(commit)
	}
	var lines []string
	for _, line := range strings.Split(errs, "\n") {
		if strings.HasPrefix(line, "kedgr:") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("checkout banner lines %q, want exactly %q (stderr %q)", lines, want, errs)
	}
}

func TestContextBannerPrecedesEveryAgentRequest(t *testing.T) {
	stampCLI(t, "v1.0.0")
	forceStderrTerminal(t, true)
	for _, tc := range []struct {
		name      string
		args      []string
		protected bool
	}{
		{"tag", []string{"deploy", "api", "--version", "stable"}, false},
		{"digest", []string{"deploy", "api", "--version", digest}, false},
		{"compose", []string{"deploy", "web"}, false},
		{"batch", []string{"deploy", "--version", "api=" + digest}, false},
		{"apply", []string{"apply"}, false},
		{"protected preview", []string{"deploy", "api", "--version", "v1"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var banners atomic.Int32
			var calls atomic.Int32
			agent := &fakeDeployAgent{protected: tc.protected, mixedPlans: true}
			base := "min_version: 0.9.0\n" + contextCheckoutManifest
			if tc.protected {
				base = "protected: true\n" + base
			}
			cfg, dir, head := contextDeployFixture(t, contextCheckoutFiles(base, "linked"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if n := banners.Load(); n != 1 {
					t.Errorf("request %s %s preceded the complete checkout banner: %d banners", r.Method, r.URL.Path, n)
				}
				if strings.HasSuffix(r.URL.Path, "/agent") {
					fmt.Fprintf(w, `{"project":"demo","environment":"dev","version":"v1.0.0","protected":%t,"effective_protected":%t}`, tc.protected, tc.protected)
				} else if strings.HasSuffix(r.URL.Path, "/apply") {
					fmt.Fprint(w, `{"changes":[]}`)
				} else {
					agent.serve(w, r)
				}
			}))
			info, err := agentclient.InspectTarget(agentclient.ChoiceValue{Value: cfg}, agentclient.Selector{Project: "demo", Environment: "dev"}, "--context")
			if err != nil {
				t.Fatal(err)
			}
			want := "kedgr: demo/dev at " + info.URL.Value + " from " + dir + " revision " + head + "\n"
			var out, errs bytes.Buffer
			writer := writeCatch{Writer: &errs, onWrite: func(p []byte) {
				if string(p) == want {
					banners.Add(1)
				}
			}}
			args := append(slices.Clone(tc.args), "--context", "demo/dev", "--config", cfg, "--dry-run")
			if code := Run(args, &out, writer); code != 0 {
				t.Fatalf("exit %d: %s", code, errs.String())
			}
			requireCheckoutBanner(t, errs.String(), info.URL.Value, dir, head, "")
			if calls.Load() == 0 {
				t.Fatal("positive control sent no requests")
			}
		})
	}
}

func TestContextBannerDistinguishesCheckoutAndRecordedCommit(t *testing.T) {
	agent := &fakeDeployAgent{}
	cfg, dir, head := contextDeployFixture(t, contextCheckoutFiles(contextCheckoutManifest, "linked"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent.serve(w, r)
	}))
	const recorded = "1234567"
	code, out, errs := contextRun(cfg, "deploy", "web", "--commit", recorded)
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	info, err := agentclient.InspectTarget(agentclient.ChoiceValue{Value: cfg}, agentclient.Selector{Project: "demo", Environment: "dev"}, "--context")
	if err != nil {
		t.Fatal(err)
	}
	requireCheckoutBanner(t, errs, info.URL.Value, dir, head, recorded)
	if strings.Count(errs, "warning: --commit "+recorded+" is not HEAD ("+head+")") != 1 {
		t.Fatalf("warning: %q", errs)
	}
	var sent api.DeployRequest
	bodies := sentBodies(t, agent)
	if len(bodies) != 1 || json.Unmarshal([]byte(bodies[0]), &sent) != nil || sent.Commit != recorded {
		t.Fatalf("recorded commit: %v", bodies)
	}
}

func TestContextBannerWorksWithoutARevision(t *testing.T) {
	agent := &fakeDeployAgent{}
	server := httptest.NewServer(http.HandlerFunc(agent.serve))
	t.Cleanup(server.Close)
	cfg := ingressCLIConfig(t, server.URL)
	dir := writeAliasDir(t, versionsManifest)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	code, out, errs := contextRun(cfg, "deploy", "api", "--version", digest, "--commit", "1234567", "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	requireCheckoutBanner(t, errs, server.URL, dir, "", "1234567")
}

func TestContextBannerKeepsJSONAndSecretsSafe(t *testing.T) {
	forceStderrTerminal(t, false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answerCapablePolicy(w, r) {
			return
		}
		fmt.Fprint(w, `{"app":"api","roles":["web"]}`)
	}))
	t.Cleanup(server.Close)
	url := server.URL + "/test-token/prefix"
	cfg := ingressCLIConfig(t, url)
	dir := writeAliasDir(t, versionsManifest)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	code, out, errs := contextRun(cfg, "deploy", "api", "--version", digest, "--commit", "record\x1b[2K\x85value", "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	requireCheckoutBanner(t, errs, server.URL+"/[redacted]/prefix", dir, "", "record\x1b[2K\x85value")
	var document map[string]any
	if err := json.Unmarshal([]byte(out), &document); err != nil {
		t.Fatalf("stdout is not one JSON document: %v: %q", err, out)
	}
	if strings.Contains(out+errs, "test-token") || strings.Contains(out+errs, "\x1b") || strings.Contains(out+errs, "\x85") || strings.Contains(out, "kedgr:") {
		t.Fatalf("unsafe output: %q %q", out, errs)
	}
}

func TestContextBatchPrintsOneCheckoutBanner(t *testing.T) {
	for _, protected := range []bool{false, true} {
		for _, preview := range []bool{false, true} {
			t.Run(fmt.Sprintf("protected=%t/fields=%t", protected, preview), func(t *testing.T) {
				agent, original := fieldProjectFixture(t, protected)
				dir, cfg := original[6], original[4]
				if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
					t.Fatal(err)
				}
				args := []string{"deploy", "--version", "api=v1", "--dry-run"}
				if preview {
					args = append(args, "--diff")
				}
				code, out, errs := contextRun(cfg, args...)
				if code != 0 {
					t.Fatalf("exit %d: %s %s", code, out, errs)
				}
				data, err := os.ReadFile(cfg)
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := agentclient.ParseConfig(data)
				if err != nil {
					t.Fatal(err)
				}
				requireCheckoutBanner(t, errs, parsed.Projects["demo"].Environments["dev"].URL, filepath.Clean(dir), "", "")
				if len(sentBodies(t, agent)) < 3 {
					t.Fatal("batch did not preview every app")
				}
			})
		}
	}
}
