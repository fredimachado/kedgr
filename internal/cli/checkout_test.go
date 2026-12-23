package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/gitcheck"
	"kedgr/internal/gitcheck/gittest"
	"kedgr/internal/manifest"
)

// digest is a version that a protected environment accepts.
const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// checkoutRepo makes a git repository in a temporary directory with the files committed, and returns the directory and HEAD.
// The config of the tests lives outside it, so it stays clean. The test is skipped when git is not installed.
func checkoutRepo(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	gitRunIn(t, dir, "init", "-q")
	// Written as a file because each git config call starts a process, which is slow on Windows.
	appendGitConfig(t, dir, "[user]\n\temail = test@example.com\n\tname = Test\n[core]\n\tautocrlf = false\n")
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	gitRunIn(t, dir, "add", "-A")
	gitRunIn(t, dir, "commit", "-q", "-m", "manifest")
	return dir, gitRunIn(t, dir, "rev-parse", "HEAD")
}

func appendGitConfig(t *testing.T, dir, settings string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(settings); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func gitRunIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out.String())
	}
	return strings.TrimSpace(out.String())
}

// checkoutFixture is deployAllFixture for a git checkout whose manifest is committed. It returns the checkout's HEAD too.
func checkoutFixture(t *testing.T, manifestYAML string, agent *fakeDeployAgent) (dir, cfg, head string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(agent.serve))
	t.Cleanup(server.Close)
	dir, head = checkoutRepo(t, map[string]string{"kedgr.yml": manifestYAML})
	cfg = filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	return dir, cfg, head
}

// editFile appends a line to a file of dir, so the checkout has a local change to it.
func editFile(t *testing.T, dir, name string) {
	t.Helper()
	p := filepath.Join(dir, name)
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, append(old, []byte("# local edit\n")...), 0600); err != nil {
		t.Fatal(err)
	}
}

// deployApp runs `kedgr deploy APP` against the fixture.
func deployApp(t *testing.T, dir, cfg string, args ...string) (code int, out, errs string) {
	t.Helper()
	var o, e bytes.Buffer
	code = Run(append([]string{"deploy", "-e", "dev", "--config", cfg, "--manifest-dir", dir}, args...), &o, &e)
	return code, o.String(), e.String()
}

// sentDeploy is the request of the one deploy the agent received.
func sentDeploy(t *testing.T, agent *fakeDeployAgent) map[string]any {
	t.Helper()
	agent.mu.Lock()
	defer agent.mu.Unlock()
	if len(agent.deploys) != 1 {
		t.Fatalf("deploys sent: %d", len(agent.deploys))
	}
	return agent.deploys[0]
}

func TestDeployOfAModifiedCheckoutWarnsAndSendsTheFlag(t *testing.T) {
	agent := &fakeDeployAgent{}
	dir, cfg, head := checkoutFixture(t, allAppsManifest, agent)
	editFile(t, dir, "kedgr.yml")
	code, _, errs := deployApp(t, dir, cfg, "api", "--version", "v1.0.2")
	if code != 0 || !strings.Contains(errs, "warning: the manifest has local changes: kedgr.yml\n") {
		t.Fatalf("deploy of a modified checkout: %d %q", code, errs)
	}
	sent := sentDeploy(t, agent)
	if sent["modified"] != true || sent["commit"] != head {
		t.Fatalf("request %v, want commit %s and modified", sent, head)
	}
}

func TestDeployOfACleanCheckoutRecordsHeadWithoutWarning(t *testing.T) {
	agent := &fakeDeployAgent{}
	dir, cfg, head := checkoutFixture(t, allAppsManifest, agent)
	code, _, errs := deployApp(t, dir, cfg, "api", "--version", "v1.0.2")
	if code != 0 || errs != "" {
		t.Fatalf("clean deploy: %d %q", code, errs)
	}
	sent := sentDeploy(t, agent)
	if _, flagged := sent["modified"]; flagged || sent["commit"] != head {
		t.Fatalf("request %v, want commit %s and no flag", sent, head)
	}
}

func TestDeployOutsideAGitRepositoryIsUnchanged(t *testing.T) {
	agent := &fakeDeployAgent{}
	dir, cfg := deployAllFixture(t, allAppsManifest, agent)
	code, _, errs := deployApp(t, dir, cfg, "api", "--version", "v1.0.2")
	if code != 0 || errs != "" {
		t.Fatalf("deploy outside git: %d %q", code, errs)
	}
	sent := sentDeploy(t, agent)
	if _, flagged := sent["modified"]; flagged || sent["commit"] != "" {
		t.Fatalf("request %v, want no commit and no flag", sent)
	}
}

func TestDeployWithACommitThatIsNotHeadWarnsAndKeepsIt(t *testing.T) {
	agent := &fakeDeployAgent{}
	dir, cfg, head := checkoutFixture(t, allAppsManifest, agent)
	code, _, errs := deployApp(t, dir, cfg, "api", "--version", "v1.0.2", "--commit", "deadbeef")
	if code != 0 || !strings.Contains(errs, "warning: --commit deadbeef is not HEAD ("+head+")\n") {
		t.Fatalf("given commit: %d %q", code, errs)
	}
	if sent := sentDeploy(t, agent); sent["commit"] != "deadbeef" {
		t.Fatalf("request %v, want the given commit", sent)
	}
}

func TestDeployOnAProtectedEnvironmentRefusesLocalChangesBeforeSendingAnything(t *testing.T) {
	const want = "the manifest has local changes: commit them first: kedgr.yml"
	t.Run("by the manifest", func(t *testing.T) {
		agent := &fakeDeployAgent{}
		dir, cfg, _ := checkoutFixture(t, allAppsManifest+"protected: true\n", agent)
		editFile(t, dir, "kedgr.yml")
		code, _, errs := deployApp(t, dir, cfg, "api", "--version", digest)
		if code != 1 || !strings.Contains(errs, want) || len(agent.apps()) != 0 {
			t.Fatalf("protected manifest: %d %q, sent %v", code, errs, agent.apps())
		}
	})
	t.Run("by the agent", func(t *testing.T) {
		agent := &fakeDeployAgent{protected: true}
		dir, cfg, _ := checkoutFixture(t, allAppsManifest, agent)
		editFile(t, dir, "kedgr.yml")
		code, _, errs := deployApp(t, dir, cfg, "api", "--version", digest)
		if code != 1 || !strings.Contains(errs, want) || len(agent.apps()) != 0 {
			t.Fatalf("protected agent: %d %q, sent %v", code, errs, agent.apps())
		}
	})
	t.Run("clean", func(t *testing.T) {
		agent := &fakeDeployAgent{}
		dir, cfg, _ := checkoutFixture(t, allAppsManifest+"protected: true\n", agent)
		code, _, errs := deployApp(t, dir, cfg, "api", "--version", digest)
		if code != 0 || strings.Contains(errs, "local changes") || len(agent.apps()) != 1 {
			t.Fatalf("clean protected deploy: %d %q", code, errs)
		}
	})
}

func TestDeployAllWarnsOnceAndFlagsEveryDeploy(t *testing.T) {
	agent := &fakeDeployAgent{}
	dir, cfg, head := checkoutFixture(t, allAppsManifest, agent)
	editFile(t, dir, "kedgr.yml")
	code, _, errs := deployAllCommand(t, dir, cfg, "--version", "api=v1.0.2")
	if code != 0 || strings.Count(errs, "warning: the manifest has local changes: kedgr.yml") != 1 {
		t.Fatalf("deploy without an app: %d %q", code, errs)
	}
	agent.mu.Lock()
	defer agent.mu.Unlock()
	if len(agent.deploys) != 3 {
		t.Fatalf("deploys sent: %d", len(agent.deploys))
	}
	for _, sent := range agent.deploys {
		if sent["modified"] != true || sent["commit"] != head {
			t.Fatalf("request %v, want commit %s and modified", sent, head)
		}
	}
}

func TestDeployAllOnAProtectedEnvironmentRefusesBeforeAnyRequest(t *testing.T) {
	agent := &fakeDeployAgent{}
	dir, cfg, _ := checkoutFixture(t, allAppsManifest+"protected: true\n", agent)
	editFile(t, dir, "kedgr.yml")
	code, _, errs := deployAllCommand(t, dir, cfg, "--version", "api="+digest)
	if code != 1 || !strings.Contains(errs, "the manifest has local changes: commit them first: kedgr.yml") {
		t.Fatalf("deploy without an app on a protected environment: %d %q", code, errs)
	}
	if len(agent.apps()) != 0 || len(agent.reads) != 0 {
		t.Fatalf("requests sent: deploys %v, reads %v", agent.apps(), agent.reads)
	}
}

func TestFailedHeadLookupStopsAProtectedDeployBeforeAnyRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"one app by digest", []string{"api", "--version", digest}},
		{"one app by tag", []string{"api", "--version", "v1.0.2"}},
		{"every app", []string{"--version", "api=" + digest}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := &fakeDeployAgent{}
			dir, cfg, _ := checkoutFixture(t, allAppsManifest+"protected: true\n", agent)
			// git status does not show this edit. Only the comparison with HEAD finds it.
			gitRunIn(t, dir, "update-index", "--assume-unchanged", "kedgr.yml")
			editFile(t, dir, "kedgr.yml")
			gittest.ReplaceHeadLookup(t, "echo canary-secret>&2\nexit 128")
			code, _, errs := deployApp(t, dir, cfg, tc.args...)
			if code != 1 || errs != "git HEAD lookup failed (git rev-parse --verify HEAD): exit status 128\n" || agent.calls != 0 {
				t.Fatalf("exit %d, stderr %q, %d requests", code, errs, agent.calls)
			}
		})
	}
}

func TestIngressApplyOnAProtectedEnvironmentRefusesLocalChanges(t *testing.T) {
	agent := &fakeDeployAgent{}
	dir, cfg, _ := checkoutFixture(t, allAppsManifest+"protected: true\n", agent)
	editFile(t, dir, "kedgr.yml")
	var out, errs bytes.Buffer
	code := Run([]string{"ingress", "apply", "-e", "dev", "--config", cfg, "--manifest-dir", dir}, &out, &errs)
	if code != 1 || !strings.Contains(errs.String(), "the manifest has local changes: commit them first: kedgr.yml") {
		t.Fatalf("ingress apply: %d %q", code, errs.String())
	}
	if len(agent.reads) != 0 {
		t.Fatalf("requests sent: %v", agent.reads)
	}
}

// hiddenEditCommands are the commands that send the manifest, or a Compose file with it, without comparing a tag or a batch.
// Each names the files of contextCheckoutFiles that its request is read from.
var hiddenEditCommands = []struct {
	name, flag string
	args       []string
	files      []string
}{
	{"digest", "--assume-unchanged", []string{"deploy", "api", "--version", digest}, []string{"kedgr.dev.yml", "kedgr.yml"}},
	{"compose", "--assume-unchanged", []string{"deploy", "web"}, []string{"compose.yml", "kedgr.dev.yml", "kedgr.yml"}},
	{"apply", "--assume-unchanged", []string{"apply"}, []string{"kedgr.dev.yml", "kedgr.yml"}},
	{"ingress apply", "--assume-unchanged", []string{"ingress", "apply"}, []string{"kedgr.dev.yml", "kedgr.yml"}},
	{"skip-worktree", "--skip-worktree", []string{"deploy", "api", "--version", digest}, []string{"kedgr.dev.yml", "kedgr.yml"}},
}

// hiddenEditFixture is a committed checkout of contextCheckoutFiles, and an agent that records the body of each change it is
// sent. run runs one command and returns its exit code, stderr and those bodies.
func hiddenEditFixture(t *testing.T) (dir, head string, agent *fakeDeployAgent, run func(args []string) (int, string, []map[string]any)) {
	t.Helper()
	agent = &fakeDeployAgent{}
	var mu sync.Mutex
	var changes []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			raw, err := io.ReadAll(r.Body)
			var body map[string]any
			if err != nil || json.Unmarshal(raw, &body) != nil {
				t.Errorf("%s: body %q, error %v", r.URL.Path, raw, err)
			}
			mu.Lock()
			changes = append(changes, body)
			mu.Unlock()
			if strings.HasSuffix(r.URL.Path, "/apply") {
				fmt.Fprint(w, `{}`)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		agent.serve(w, r)
	}))
	t.Cleanup(server.Close)
	dir, head = checkoutRepo(t, contextCheckoutFiles(contextCheckoutManifest, "committed"))
	cfg := ingressCLIConfig(t, server.URL)
	return dir, head, agent, func(args []string) (int, string, []map[string]any) {
		t.Helper()
		mu.Lock()
		changes = nil
		mu.Unlock()
		var out, errs bytes.Buffer
		code := Run(append(slices.Clone(args), "-e", "dev", "--config", cfg, "--manifest-dir", dir), &out, &errs)
		mu.Lock()
		defer mu.Unlock()
		return code, errs.String(), changes
	}
}

func TestHiddenEditCountsForEveryCommand(t *testing.T) {
	for _, tc := range hiddenEditCommands {
		t.Run(tc.name, func(t *testing.T) {
			dir, head, agent, run := hiddenEditFixture(t)
			code, errs, sent := run(tc.args)
			if code != 0 || errs != "" || len(sent) != 1 || sent[0]["commit"] != head || sent[0]["modified"] != nil {
				t.Fatalf("clean checkout: exit %d, stderr %q, sent %v", code, errs, sent)
			}
			for _, name := range tc.files {
				gitRunIn(t, dir, "update-index", tc.flag, name)
				editFile(t, dir, name)
			}
			if status := gitRunIn(t, dir, "status", "--porcelain"); status != "" {
				t.Fatalf("git status shows the edit: %s", status)
			}
			files := strings.Join(tc.files, ", ")
			code, errs, sent = run(tc.args)
			if code != 0 || errs != "warning: the manifest has local changes: "+files+"\n" || len(sent) != 1 || sent[0]["commit"] != head || sent[0]["modified"] != true {
				t.Fatalf("unprotected: exit %d, stderr %q, sent %v", code, errs, sent)
			}
			agent.protected = true
			code, errs, sent = run(tc.args)
			if code != 1 || !strings.HasSuffix(errs, "the manifest has local changes: commit them first: "+files+"\n") || len(sent) != 0 {
				t.Fatalf("protected: exit %d, stderr %q, sent %v", code, errs, sent)
			}
		})
	}
}

func TestRequestCarriesTheManifestThatWasCompared(t *testing.T) {
	for _, tc := range hiddenEditCommands {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, _, run := hiddenEditFixture(t)
			overlay := filepath.Join(dir, "kedgr.dev.yml")
			committed, err := os.ReadFile(overlay)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(overlay, bytes.Replace(committed, []byte("committed"), []byte("edited"), 1), 0600); err != nil {
				t.Fatal(err)
			}
			old := loadDeployManifest
			t.Cleanup(func() { loadDeployManifest = old })
			loadDeployManifest = func(dir, env string) (*manifest.Loaded, error) {
				loaded, err := old(dir, env)
				if e := os.WriteFile(overlay, committed, 0600); e != nil {
					t.Error(e)
				}
				return loaded, err
			}
			code, errs, sent := run(tc.args)
			if code != 0 || errs != "warning: the manifest has local changes: kedgr.dev.yml\n" || len(sent) != 1 || sent[0]["modified"] != true || !strings.Contains(fmt.Sprint(sent[0]["manifest"]), "LOCATION:edited") {
				t.Fatalf("exit %d, stderr %q, sent %v", code, errs, sent)
			}
		})
	}
}

func TestFailedCheckoutCaptureComesAfterUsageAndProject(t *testing.T) {
	fixtureErr := errors.New("fixture capture failed")
	old := captureDeployCheckout
	t.Cleanup(func() { captureDeployCheckout = old })
	captureDeployCheckout = func(context.Context, string) (gitcheck.Identity, error) { return gitcheck.Identity{}, fixtureErr }
	for _, tc := range hiddenEditCommands {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, agent, run := hiddenEditFixture(t)
			// ingress apply reads the agent's version before it reports the checkout.
			code, errs, sent := run(tc.args)
			if code != 1 || errs != fixtureErr.Error()+"\n" || len(sent) != 0 || tc.name != "ingress apply" && agent.calls != 0 {
				t.Fatalf("exit %d, stderr %q, sent %v, %d requests", code, errs, sent, agent.calls)
			}
			code, errs, sent = run(append(slices.Clone(tc.args), "--project", "demo"))
			if code != 1 || errs != fixtureErr.Error()+"\n" || len(sent) != 0 {
				t.Fatalf("named project: exit %d, stderr %q, sent %v", code, errs, sent)
			}
			if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(strings.Replace(contextCheckoutManifest, "project: demo", "project: other", 1)), 0600); err != nil {
				t.Fatal(err)
			}
			code, errs, sent = run(append(slices.Clone(tc.args), "--project", "demo"))
			if code != 2 || errs != "the manifest in "+dir+" is for project other, not demo\n" || len(sent) != 0 {
				t.Fatalf("another project: exit %d, stderr %q, sent %v", code, errs, sent)
			}
		})
	}
	_, _, agent, run := hiddenEditFixture(t)
	if code, errs, _ := run([]string{"deploy", "api"}); code != 2 || !strings.HasPrefix(errs, "deploy requires --version") || agent.calls != 0 {
		t.Fatalf("no version: exit %d, stderr %q, %d requests", code, errs, agent.calls)
	}
}

// historyFixture serves the history of app api: a release from a modified checkout, and one from a clean one.
func historyFixture(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/demo/environments/dev/history/api" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `[{"id":2,"app":"api","digest":"d2","commit":"abc1234","created":"2026-11-18T10:00:00Z","modified":true},`+
			`{"id":1,"app":"api","digest":"d1","commit":"def5678","created":"2026-11-17T10:00:00Z"}]`)
	}))
	t.Cleanup(server.Close)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	return cfg
}

func TestHistoryShowsTheLocalChangesNextToTheCommit(t *testing.T) {
	cfg := historyFixture(t)
	var out, errs bytes.Buffer
	if code := Run([]string{"history", "api", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 {
		t.Fatalf("history: %d %q", code, errs.String())
	}
	text := out.String()
	if !strings.Contains(text, "commit: abc1234 (modified)") || !strings.Contains(text, "commit: def5678\n") || strings.Contains(text, "def5678 (modified)") {
		t.Fatalf("history text:\n%s", text)
	}
	out.Reset()
	if code := Run([]string{"history", "api", "-e", "dev", "--config", cfg, "--json"}, &out, &errs); code != 0 {
		t.Fatalf("history --json: %d %q", code, errs.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 2 || rows[0]["modified"] != true || rows[0]["commit"] != "abc1234" {
		t.Fatalf("history --json: %v\n%s", err, out.String())
	}
	if _, flagged := rows[1]["modified"]; flagged {
		t.Fatalf("a clean row carries the flag: %v", rows[1])
	}
}

func TestPrintHistoryAnnotatesSharedModifiedRelease(t *testing.T) {
	wire := encodeSweepResponse(t, []api.HistoryEntry{{Commit: "abc1234", Modified: true}})
	key := api.JSONField[api.HistoryEntry]("Commit")
	var out, errs bytes.Buffer
	if code := printHistory(&out, &errs, wire); code != 0 || out.String() == "" {
		t.Fatalf("print history: exit %d, error %q", code, &errs)
	}
	if got, want := strings.TrimSpace(out.String()), key+": abc1234 (modified)"; !strings.Contains(got, want) ||
		strings.Count(got, "abc1234") != 1 || strings.Contains(got, api.JSONField[api.HistoryEntry]("Modified")+":") {
		t.Fatalf("history %q, want %q without the flag", got, want)
	}
}
