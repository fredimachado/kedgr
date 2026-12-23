package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/fsretry"
	"kedgr/internal/gitcheck"
	"kedgr/internal/manifest"
)

// contextCheckoutManifest is an image app and a Compose app whose overlay and Compose file carry a marker of their checkout.
const contextCheckoutManifest = `project: demo
network: demo
apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    roles:
      web: {}
  web:
    kind: compose
    file: compose.yml
`

// contextCheckoutFiles is a committed checkout of contextCheckoutManifest whose dev overlay and Compose file name marker.
func contextCheckoutFiles(base, marker string) map[string]string {
	return map[string]string{
		"kedgr.yml":     base,
		"kedgr.dev.yml": "apps:\n  web:\n    env:\n      plain:\n        LOCATION: " + marker + "\n",
		"compose.yml":   "# " + marker + "\nservices:\n  web:\n    image: alpine\n    environment:\n      LOCATION: ${LOCATION}\n",
	}
}

// contextDeployFixture links a committed checkout of files for demo in a new profile whose dev environment is served by
// handler, and moves to another committed checkout of the same project, so the current directory would select other files.
func contextDeployFixture(t *testing.T, files map[string]string, handler http.Handler) (cfg, dir, head string) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	cfg = ingressCLIConfig(t, server.URL)
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	dir, head = checkoutRepo(t, files)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	other, _ := checkoutRepo(t, contextCheckoutFiles(contextCheckoutManifest, "other"))
	t.Chdir(other)
	return cfg, dir, head
}

func contextRun(cfg string, args ...string) (int, string, string) {
	return runCLI(append(args, "--context", "demo/dev", "--config", cfg)...)
}

// sentBodies is every deploy request the agent received, as JSON text.
func sentBodies(t *testing.T, agent *fakeDeployAgent) []string {
	t.Helper()
	agent.mu.Lock()
	defer agent.mu.Unlock()
	var bodies []string
	for _, d := range agent.deploys {
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, string(b))
	}
	return bodies
}

// requireNoNativeDirectory fails when a request names the linked directory: requests carry relative paths only.
func requireNoNativeDirectory(t *testing.T, body, dir string) {
	t.Helper()
	for _, native := range []string{dir, filepath.ToSlash(dir), filepath.Base(filepath.Dir(dir))} {
		if strings.Contains(body, native) || strings.Contains(body, strings.ReplaceAll(native, `\`, `\\`)) {
			t.Fatalf("request names the native directory %s: %s", native, body)
		}
	}
}

func TestDeployContextUsesOneCheckout(t *testing.T) {
	agent := &fakeDeployAgent{}
	cfg, dir, head := contextDeployFixture(t, contextCheckoutFiles(contextCheckoutManifest, "linked"), http.HandlerFunc(agent.serve))
	for _, args := range [][]string{{"deploy", "web"}, {"deploy", "api", "--version", "v1"}} {
		agent.mu.Lock()
		agent.deploys = nil
		agent.mu.Unlock()
		code, out, errs := contextRun(cfg, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d stdout %q stderr %q", args, code, out, errs)
		}
		bodies := sentBodies(t, agent)
		if len(bodies) != 1 {
			t.Fatalf("%v: requests %v", args, bodies)
		}
		var sent api.DeployRequest
		if err := json.Unmarshal([]byte(bodies[0]), &sent); err != nil {
			t.Fatal(err)
		}
		if sent.Commit != head || sent.Modified || !strings.Contains(bodies[0], `"LOCATION":"linked"`) || strings.Contains(bodies[0], "other") {
			t.Fatalf("%v: request is not from the linked checkout at %s: %s", args, head, bodies[0])
		}
		if args[1] == "web" && !strings.HasPrefix(sent.ComposeFile, "# linked\n") {
			t.Fatalf("compose file %q", sent.ComposeFile)
		}
		requireNoNativeDirectory(t, bodies[0], dir)
	}
}

// recordPreparation records the directory of every checkout capture and manifest load, in order.
func recordPreparation(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var events []string
	record := func(event string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}
	oldCapture, oldLoad := captureDeployCheckout, loadDeployManifest
	captureDeployCheckout = func(ctx context.Context, dir string) (gitcheck.Identity, error) {
		record("capture " + dir)
		return oldCapture(ctx, dir)
	}
	loadDeployManifest = func(dir, env string) (*manifest.Loaded, error) {
		record("load " + dir + " " + env)
		return oldLoad(dir, env)
	}
	t.Cleanup(func() { captureDeployCheckout, loadDeployManifest = oldCapture, oldLoad })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := slices.Clone(events)
		events = nil
		return got
	}
}

func TestDeployContextCoversSingleTagDigestAndBatch(t *testing.T) {
	agent := &fakeDeployAgent{}
	cfg, dir, head := contextDeployFixture(t, contextCheckoutFiles(contextCheckoutManifest, "linked"), http.HandlerFunc(agent.serve))
	events := recordPreparation(t)
	capture, load := "capture "+dir, "load "+dir+" dev"
	for _, tc := range []struct {
		name   string
		args   []string
		events []string
		apps   string
	}{
		{"mutable tag", []string{"deploy", "api", "--version", "v1"}, []string{capture, load}, "api"},
		{"digest", []string{"deploy", "api", "--version", digest}, []string{capture, load}, "api"},
		{"compose", []string{"deploy", "web"}, []string{capture, load}, "web"},
		{"batch", []string{"deploy", "--version", "api=" + digest}, []string{capture, load}, "api,web"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent.mu.Lock()
			agent.deploys = nil
			agent.mu.Unlock()
			code, out, errs := contextRun(cfg, tc.args...)
			if code != 0 {
				t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
			}
			if got := events(); !slices.Equal(got, tc.events) {
				t.Fatalf("preparation %q, want %q", got, tc.events)
			}
			if got := strings.Join(agent.apps(), ","); got != tc.apps {
				t.Fatalf("deployed %s, want %s", got, tc.apps)
			}
			for _, body := range sentBodies(t, agent) {
				if !strings.Contains(body, `"commit":"`+head+`"`) || !strings.Contains(body, `"LOCATION":"linked"`) {
					t.Fatalf("request is not from the linked checkout: %s", body)
				}
				requireNoNativeDirectory(t, body, dir)
			}
		})
	}
}

func TestApplyContextUsesLinkedCheckout(t *testing.T) {
	var path, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answerCapablePolicy(w, r) {
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s: %v", r.Method, r.URL.Path, err)
		}
		path, body = r.URL.Path, string(data)
		fmt.Fprint(w, `{"changes":["peers: changed"]}`)
	}))
	t.Cleanup(server.Close)
	cfg := ingressCLIConfig(t, server.URL)
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("KEDGR_ENV", "prod")
	files := func(marker string) map[string]string {
		return map[string]string{
			"kedgr.yml":      applyKedgrYML,
			"kedgr.dev.yml":  "peers:\n  prod: https://" + marker + "-dev.example.com:443\n",
			"kedgr.prod.yml": "peers:\n  prod: https://" + marker + "-prod.example.com:443\n",
		}
	}
	dir, head := checkoutRepo(t, files("linked"))
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	other, _ := checkoutRepo(t, files("other"))
	t.Chdir(other)
	for _, modified := range []bool{false, true} {
		if modified {
			editFile(t, dir, "kedgr.dev.yml")
		}
		code, out, errs := contextRun(cfg, "apply")
		if code != 0 || out != "changed the environment settings:\n  peers: changed\n" {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
		}
		var sent api.ApplyRequest
		if path != "/v1/projects/demo/environments/dev/apply" || json.Unmarshal([]byte(body), &sent) != nil {
			t.Fatalf("request %s %s", path, body)
		}
		if sent.Commit != head || sent.Modified != modified || sent.DryRun || sent.Manifest.Peers["prod"] != "https://linked-dev.example.com:443" {
			t.Fatalf("modified %t: apply request %s, want commit %s from the linked dev overlay", modified, body, head)
		}
		requireNoNativeDirectory(t, body, dir)
	}
}

func TestContextDeploymentRefusesInvalidSourceBeforeRequests(t *testing.T) {
	// A release-stamped CLI and a min_version make every path ask the agent for its version before it sends a change.
	stampCLI(t, "v1.0.0")
	commands := []struct {
		name string
		args []string
	}{
		{"digest", []string{"deploy", "api", "--version", digest}},
		{"tag", []string{"deploy", "api", "--version", "v1"}},
		{"batch", []string{"deploy", "--version", "api=" + digest}},
		{"apply", []string{"apply"}},
	}
	for _, failure := range []string{"valid", "missing link", "moved directory", "absent manifest", "unreadable manifest", "corrupt mapping", "mismatched project", "failed checkout stamp"} {
		for _, command := range commands {
			t.Run(failure+"/"+command.name, func(t *testing.T) {
				var calls atomic.Int32
				counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(w, `{"code":"test","message":"answered by the test"}`)
				})
				cfg, dir, _ := contextDeployFixture(t, map[string]string{"kedgr.yml": "min_version: 0.9.0\n" + versionsManifest}, counting)
				links := filepath.Join(filepath.Dir(cfg), "config.links.json")
				base := filepath.Join(dir, "kedgr.yml")
				var want []string
				switch failure {
				case "missing link":
					contextWrite(t, links, "{}\n")
					want = []string{"no manifest directory is linked for this project; use context link from its checkout"}
				case "moved directory":
					if err := fsretry.Rename(dir, dir+".moved"); err != nil {
						t.Fatal(err)
					}
					want = []string{"linked manifest directory " + dir + " is unavailable: ", "; use context link from its checkout"}
				case "absent manifest":
					if err := os.Remove(base); err != nil {
						t.Fatal(err)
					}
					want = []string{"linked manifest directory " + dir + " is unavailable: open " + base, "; use context link from its checkout"}
				case "unreadable manifest":
					if err := os.Remove(base); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(base, 0700); err != nil {
						t.Fatal(err)
					}
					want = []string{"linked manifest directory " + dir + " is unavailable: read " + base, "; use context link from its checkout"}
				case "corrupt mapping":
					contextWrite(t, links, "broken")
					want = []string{"invalid project links: " + links}
				case "mismatched project":
					data, err := os.ReadFile(base)
					if err != nil {
						t.Fatal(err)
					}
					contextWrite(t, base, strings.Replace(string(data), "project: demo", "project: other", 1))
					want = []string{"the manifest in " + dir + " is for project other, not demo; use context link from its checkout"}
				case "failed checkout stamp":
					contextWrite(t, filepath.Join(dir, ".git", "index"), "broken")
					want = []string{"git status: "}
				}
				before, err := os.ReadFile(links)
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				code, out, errs := contextRun(cfg, command.args...)
				if failure == "valid" {
					if code == 0 || calls.Load() == 0 {
						t.Fatalf("positive control sent no request: exit %d stdout %q stderr %q", code, out, errs)
					}
					return
				}
				if code != 1 || calls.Load() != 0 {
					t.Fatalf("exit %d requests %d stdout %q stderr %q", code, calls.Load(), out, errs)
				}
				for _, part := range want {
					if !strings.Contains(errs, part) {
						t.Fatalf("stderr %q lacks %q", errs, part)
					}
				}
				if after, err := os.ReadFile(links); string(after) != string(before) || err != nil && !os.IsNotExist(err) {
					t.Fatalf("links changed: %q %v", after, err)
				}
			})
		}
	}
}

func TestContextDeploymentOverrideLeavesLinkUntouched(t *testing.T) {
	agent := &fakeDeployAgent{}
	cfg, dir, head := contextDeployFixture(t, contextCheckoutFiles(contextCheckoutManifest, "linked"), http.HandlerFunc(agent.serve))
	links := filepath.Join(filepath.Dir(cfg), "config.links.json")
	override, overrideHead := checkoutRepo(t, contextCheckoutFiles(contextCheckoutManifest, "override"))
	wrong, _ := checkoutRepo(t, contextCheckoutFiles(strings.Replace(contextCheckoutManifest, "project: demo", "project: other", 1), "wrong"))
	valid, err := os.ReadFile(links)
	if err != nil {
		t.Fatal(err)
	}
	for _, mapping := range []string{string(valid), "broken", "{}\n"} {
		contextWrite(t, links, mapping)
		for _, args := range [][]string{{"deploy", "web"}, {"deploy", "web", "--dry-run"}} {
			agent.mu.Lock()
			agent.deploys = nil
			agent.mu.Unlock()
			code, out, errs := contextRun(cfg, append(args, "--manifest-dir", override)...)
			bodies := sentBodies(t, agent)
			if code != 0 || len(bodies) != 1 || !strings.Contains(bodies[0], `"commit":"`+overrideHead+`"`) || !strings.Contains(bodies[0], `"LOCATION":"override"`) {
				t.Fatalf("matching override %v: exit %d stdout %q stderr %q requests %v", args, code, out, errs, bodies)
			}
			agent.mu.Lock()
			agent.calls = 0
			agent.mu.Unlock()
			code, out, errs = contextRun(cfg, append(args, "--manifest-dir", wrong)...)
			want := "the manifest in " + wrong + " is for project other, not demo\n"
			agent.mu.Lock()
			calls := agent.calls
			agent.mu.Unlock()
			if code != 1 || errs != want || calls != 0 {
				t.Fatalf("mismatched override %v: exit %d stdout %q stderr %q requests %d", args, code, out, errs, calls)
			}
			if got, err := os.ReadFile(links); err != nil || string(got) != mapping {
				t.Fatalf("links changed: %q %v", got, err)
			}
		}
	}
	contextWrite(t, links, string(valid))
	agent.mu.Lock()
	agent.deploys = nil
	agent.mu.Unlock()
	if code, out, errs := contextRun(cfg, "deploy", "web"); code != 0 || !strings.Contains(strings.Join(sentBodies(t, agent), ""), `"commit":"`+head+`"`) {
		t.Fatalf("linked deploy after overrides: exit %d stdout %q stderr %q", code, out, errs)
	}
	requireNoNativeDirectory(t, strings.Join(sentBodies(t, agent), ""), dir)
}

// contextUsageCases are argument mistakes of deploy and apply with --context, and the exact stderr each must print.
var contextUsageCases = []struct {
	args []string
	want string
}{
	{[]string{"deploy", "api", "web", "--context", "demo/dev"}, deployContextUsageText},
	{[]string{"apply", "api", "--context", "demo/dev"}, applyContextUsageText},
	{[]string{"deploy", "api", "--version", "a", "--version", "b", "--context", "demo/dev"}, "--version given more than once\n" + deployContextUsageText},
	{[]string{"deploy", "api", "--version", "api=v1", "--context", "demo/dev"}, "--version APP=REF is for deploy without an app\n" + deployContextUsageText},
	{[]string{"deploy", "--version", "v1", "--version", "api=v2", "--context", "demo/dev"}, "--version REF cannot be combined with --version APP=REF\n" + deployContextUsageText},
	{[]string{"deploy", "--version", "v1", "--version", "v2", "--context", "demo/dev"}, "--version given more than once: use --version APP=REF\n" + deployContextUsageText},
	{[]string{"deploy", "--version", "=v1", "--context", "demo/dev"}, "--version =v1: an app is needed before =\n" + deployContextUsageText},
	{[]string{"deploy", "--version", "api=", "--context", "demo/dev"}, "--version api=: a version is needed after =\n" + deployContextUsageText},
	{[]string{"deploy", "--version", "api=v1", "--version", "api=v2", "--context", "demo/dev"}, "--version given twice for app api\n" + deployContextUsageText},
	{[]string{"deploy", "--version", "", "--context", "demo/dev"}, "--version requires a REF\n" + deployContextUsageText},
	{[]string{"deploy", "--adopt", "--context", "demo/dev"}, "--adopt needs an app: kedgr deploy APP --adopt\n" + deployContextUsageText},
	{[]string{"deploy", "--request-id", "r1", "--context", "demo/dev"}, "--request-id needs an app: kedgr deploy APP --request-id\n" + deployContextUsageText},
	{[]string{"deploy", "api", "--context", "demo/dev", "-e", "dev"}, "--context cannot be repeated or combined with --project or -e\n" + deployContextUsageText},
	{[]string{"deploy", "--context", "demo/dev", "--context", "demo/dev"}, "--context cannot be repeated or combined with --project or -e\n" + deployContextUsageText},
	{[]string{"apply", "--context", "demo/dev", "--project", "demo"}, "--context cannot be repeated or combined with --project or -e\n" + applyContextUsageText},
	{[]string{"deploy", "api", "--context", "demo"}, "--context requires PROJECT/ENV\n" + deployContextUsageText},
	{[]string{"apply", "--context", "demo/dev", "--manifest-dir", ""}, "--manifest-dir requires a directory\n" + applyContextUsageText},
	{[]string{"deploy", "api", "--context", "demo/dev", "--", "--dry-run"}, deployContextUsageText},
	{[]string{"apply", "--context", "demo/dev", "--", "--help"}, applyContextUsageText},
}

// The usage lines are written out here, apart from the constants the CLI prints, so a changed constant fails the test.
const (
	deployContextUsageText = "usage: kedgr deploy [APP] --context PROJECT/ENV [flags]"
	applyContextUsageText  = "usage: kedgr apply --context PROJECT/ENV [--config FILE] [--manifest-dir DIR] [--commit COMMIT] [--dry-run] [--json]"
)

func TestContextDeploymentUsagePrecedesResolution(t *testing.T) {
	cfg, _, store, calls := validateContextFixture(t)
	// An explicitly empty plain version is refused before configuration in the ordinary form too, not taken as absent.
	cases := append(slices.Clone(contextUsageCases), struct {
		args []string
		want string
	}{[]string{"deploy", "-e", "dev", "--version", ""}, "--version requires a REF\nusage: kedgr deploy [APP] [flags]"})
	for _, profile := range []string{t.TempDir(), cfg} {
		for _, tc := range cases {
			args := append(slices.Clone(tc.args), "--config", profile)
			code, out, errs := runCLI(args...)
			if code != 2 || out != "" || errs != tc.want+"\n" || store.Calls() != 0 || calls.Load() != 0 {
				t.Errorf("%v: exit %d stdout %q stderr %q credentials %d requests %d", args, code, out, errs, store.Calls(), calls.Load())
			}
		}
	}
}

func TestContextDeploymentKeepsProtectionAndPreview(t *testing.T) {
	protected := "protected: true\n" + contextCheckoutManifest
	for _, tc := range []struct {
		name, want string
		args       []string
		edit       bool
	}{
		{"changed protected digest", "the manifest has local changes: commit them first: kedgr.yml", []string{"deploy", "api", "--version", digest}, true},
		{"changed protected batch", "the manifest has local changes: commit them first: kedgr.yml (nothing was deployed)", []string{"deploy", "--version", "api=" + digest}, true},
		{"changed protected tag", "the manifest has local changes: commit them first: kedgr.yml", []string{"deploy", "api", "--version", "v1", "--dry-run"}, true},
		{"protected tag needs a terminal", "deploy confirmation requires terminal input and preview output; run interactively or deploy an explicit digest", []string{"deploy", "api", "--version", "v1"}, false},
		{"protected tag preview", "", []string{"deploy", "api", "--version", "stable", "--dry-run", "--json"}, false},
		{"batch preview", "", []string{"deploy", "--version", "api=" + digest, "--dry-run"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := "ghcr.io/acme/api@sha256:" + strings.Repeat("a", 64)
			agent := &fakeDeployAgent{protected: true, mixedPlans: true, plans: map[string]string{"web": `{"app":"web","image":"","roles":[],"compose":{"project":"demo-dev-web","services":[{"name":"web","action":"keep"}],"volumes":[]}}`, "api": fmt.Sprintf(`{"app":"api","image":%q,"tag":"stable","roles":["web"]}`, image)}}
			cfg, dir, _ := contextDeployFixture(t, contextCheckoutFiles(protected, "linked"), http.HandlerFunc(agent.serve))
			if tc.edit {
				editFile(t, dir, "kedgr.yml")
			}
			code, out, errs := contextRun(cfg, tc.args...)
			lines := strings.Split(strings.TrimSpace(errs), "\n")
			if tc.want != "" {
				if code != 1 || lines[len(lines)-1] != tc.want {
					t.Fatalf("exit %d stdout %q stderr %q, want %q", code, out, errs, tc.want)
				}
			} else if code != 0 {
				t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
			}
			for _, body := range sentBodies(t, agent) {
				if !strings.Contains(body, `"dry_run":true`) {
					t.Fatalf("a deploy was admitted: %s", body)
				}
			}
		})
	}
}

func TestDeployWithoutContextKeepsLocalSelection(t *testing.T) {
	agent := &fakeDeployAgent{}
	server := httptest.NewServer(http.HandlerFunc(agent.serve))
	t.Cleanup(server.Close)
	cfg := ingressCLIConfig(t, server.URL)
	contextWrite(t, filepath.Join(filepath.Dir(cfg), "config.links.json"), "broken")
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("KEDGR_ENV", "")
	withImage := func(marker string) string {
		return strings.Replace(aliasManifest, "ghcr.io/acme/api", "ghcr.io/acme/"+marker, 1)
	}
	current := writeAliasDir(t, withImage("current"))
	hidden := t.TempDir()
	if err := os.Mkdir(filepath.Join(hidden, ".kedgr"), 0700); err != nil {
		t.Fatal(err)
	}
	contextWrite(t, filepath.Join(hidden, ".kedgr", "kedgr.yml"), withImage("hidden"))
	explicit := writeAliasDir(t, withImage("explicit"))
	for _, tc := range []struct {
		name, cwd, image string
		args             []string
	}{
		{"current directory", current, "current", []string{"deploy", "api", "--version", digest, "-e", "dev"}},
		{"hidden directory", hidden, "hidden", []string{"deploy", "api", "--version", digest, "-e", "dev"}},
		{"explicit directory", current, "explicit", []string{"deploy", "api", "--version", digest, "-e", "dev", "--manifest-dir", explicit}},
		{"project flag", t.TempDir(), "explicit", []string{"deploy", "api", "--version", digest, "-e", "dev", "--project", "demo", "--manifest-dir", explicit}},
		{"environment variable", current, "current", []string{"apply"}},
		{"alias", current, "current", []string{"ship", "-e", "dev"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent.mu.Lock()
			agent.deploys = nil
			agent.mu.Unlock()
			t.Chdir(tc.cwd)
			var seen string
			if tc.name == "environment variable" {
				t.Setenv("KEDGR_ENV", "dev")
				url, _, body := applyAgent(t, `{"changes":[]}`)
				applyCfg := ingressCLIConfig(t, url)
				contextWrite(t, filepath.Join(filepath.Dir(applyCfg), "config.links.json"), "broken")
				code, out, errs := runCLI(append(tc.args, "--config", applyCfg)...)
				if code != 0 {
					t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
				}
				seen = *body
			} else {
				code, out, errs := runCLI(append(tc.args, "--config", cfg)...)
				if code != 0 {
					t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
				}
				seen = strings.Join(sentBodies(t, agent), "")
			}
			if !strings.Contains(seen, `"image":"ghcr.io/acme/`+tc.image+`"`) {
				t.Fatalf("request is not from the %s manifest: %s", tc.image, seen)
			}
		})
	}
}
