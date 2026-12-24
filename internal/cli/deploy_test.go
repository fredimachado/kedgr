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
	"kedgr/internal/credstore/credtest"
)

// tabKeyBase is a valid image app plus a double-quoted key whose name carries a tab (YAML
// decodes \t). That tab lands in a problem's Path and must be safe on the terminal.
const tabKeyBase = `project: demo
network: demo
"bad\tkey": null
apps:
  api:
    kind: image
    image: alpine
    roles:
      web: {}
`

// TestPrintProblemsMakesAgentTextTerminalSafe: a tab in a manifest key reaches printProblems
// through config validate; stderr stays one safe line per problem.
func TestPrintProblemsMakesAgentTextTerminalSafe(t *testing.T) {
	dir := validateDir(t, tabKeyBase, "")
	var out, errs bytes.Buffer
	code := Run([]string{"config", "validate", "-e", "dev", "--manifest-dir", dir}, &out, &errs)
	text := errs.String()
	if code != 1 || out.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), text)
	}
	if strings.Contains(text, "\t") {
		t.Fatalf("raw tab reached the terminal:\n%q", text)
	}
	if !strings.Contains(text, "bad    key") {
		t.Fatalf("tab in path not shown as four spaces: %q", text)
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) != 2 || lines[1] != "1 problem" {
		t.Fatalf("want one problem line plus the count, got %q", text)
	}
}

// TestPrintWarningsMakesAgentTextTerminalSafe: the same tabbed key in an overlay with no base
// match is a warning Path; text output is safe, JSON still carries the real tab.
func TestPrintWarningsMakesAgentTextTerminalSafe(t *testing.T) {
	base := `project: demo
network: demo
apps:
  api:
    kind: image
    image: alpine
    roles:
      web: {}
`
	dir := validateDir(t, base, `"bad\tkey": null`+"\n")
	var out, errs bytes.Buffer
	code := Run([]string{"config", "validate", "-e", "prod", "--manifest-dir", dir}, &out, &errs)
	text := errs.String()
	if code != 0 || out.String() != "manifest valid\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), text)
	}
	if strings.Contains(text, "\t") {
		t.Fatalf("raw tab reached the terminal:\n%q", text)
	}
	if !strings.Contains(text, "bad    key") {
		t.Fatalf("tab in path not shown as four spaces: %q", text)
	}
	if lines := strings.Split(strings.TrimRight(text, "\n"), "\n"); len(lines) != 1 {
		t.Fatalf("want one warning line, got %q", text)
	}

	out.Reset()
	errs.Reset()
	code = Run([]string{"config", "validate", "-e", "prod", "--manifest-dir", dir, "--json"}, &out, &errs)
	var got struct {
		Warnings []struct {
			Path string `json:"path"`
		} `json:"warnings"`
	}
	if code != 0 || errs.Len() != 0 || json.Unmarshal(out.Bytes(), &got) != nil || len(got.Warnings) != 1 {
		t.Fatalf("json exit %d stdout %q stderr %q", code, out.String(), errs.String())
	}
	if got.Warnings[0].Path != "bad\tkey" {
		t.Fatalf("json path: %q", got.Warnings[0].Path)
	}
}

func TestConfigValidateOffline(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"), 0600)
	var out, errs bytes.Buffer
	if code := Run([]string{"config", "validate", "-e", "dev", "--manifest-dir", dir}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
}
func TestDeployDryRunSendsManifest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answerCapablePolicy(w, r) {
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/projects/demo/environments/dev/deploys" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("bad request %s %s", r.Method, r.URL.Path)
		}
		fmt.Fprint(w, `{"app":"api","roles":["web"]}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"), 0600)
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	var out, errs bytes.Buffer
	if code := Run([]string{"deploy", "api", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--version", "v1", "--dry-run"}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
}

func TestDeployWaitsForTerminalAndRejectsExternalEvents(t *testing.T) {
	for _, tc := range []struct {
		name, events, state string
		want                int
	}{{"success", "/v1/projects/demo/environments/dev/operations/op1/events", "succeeded", 0}, {"rollback", "/v1/projects/demo/environments/dev/operations/op1/events", "rolled_back", 1}, {"external", "https://evil.example/events", "succeeded", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if answerCapablePolicy(w, r) {
					return
				}
				switch r.URL.Path {
				case "/v1/projects/demo/environments/dev/deploys":
					w.WriteHeader(202)
					fmt.Fprintf(w, `{"operation_id":"op1","events_url":%q}`, tc.events)
				case "/v1/projects/demo/environments/dev/operations/op1/events":
					fmt.Fprint(w, "id: 1\nevent: progress\ndata: {}\n\n")
				case "/v1/projects/demo/environments/dev/operations/op1":
					fmt.Fprintf(w, `{"state":%q}`, tc.state)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"), 0600)
			cfg := filepath.Join(dir, "config.json")
			os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
			t.Setenv("KEDGR_TEST_TOKEN", "test-token")
			var out, errs bytes.Buffer
			got := Run([]string{"deploy", "api", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--version", "v1"}, &out, &errs)
			if got != tc.want {
				t.Fatalf("exit %d: %s", got, errs.String())
			}
		})
	}
}

func TestDeployJSONOutputIsSingleDocument(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answerCapablePolicy(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/deploys":
			w.WriteHeader(202)
			fmt.Fprint(w, `{"operation_id":"op1","events_url":"/v1/projects/demo/environments/dev/operations/op1/events"}`)
		case "/v1/projects/demo/environments/dev/operations/op1/events":
			fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: succeeded\ndata: {}\n\n")
		case "/v1/projects/demo/environments/dev/operations/op1":
			fmt.Fprint(w, `{"state":"succeeded"}`)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"), 0600)
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	var out, errs bytes.Buffer
	got := Run([]string{"deploy", "api", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--version", "v1", "--json"}, &out, &errs)
	if got != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("exit %d, invalid JSON output %q, error %s", got, out.String(), errs.String())
	}
}

// A deploy shows what its checks found as lines of text, and --json carries them as "checks" in its one document.
func TestDeployShowsWhatItsChecksFound(t *testing.T) {
	const warning = "role web: healthy, but port 8080 does not answer on the network; is the app listening on 127.0.0.1?"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answerCapablePolicy(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/deploys":
			w.WriteHeader(202)
			fmt.Fprint(w, `{"operation_id":"op1","events_url":"/v1/projects/demo/environments/dev/operations/op1/events"}`)
		case "/v1/projects/demo/environments/dev/operations/op1/events":
			fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {\"role\":\"web\",\"check\":\"network\",\"status\":\"warn\",\"step\":\""+warning+"\"}\n\nid: 3\nevent: succeeded\ndata: {}\n\n")
		case "/v1/projects/demo/environments/dev/operations/op1":
			fmt.Fprint(w, `{"state":"succeeded"}`)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"), 0600)
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	args := []string{"deploy", "api", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--version", "v1"}
	var out, errs bytes.Buffer
	if got := Run(args, &out, &errs); got != 0 || !strings.Contains(out.String(), "\n  "+warning+"\n") || strings.Contains(out.String(), "verify") {
		t.Fatalf("exit %d, output %q, error %s", got, out.String(), errs.String())
	}
	out.Reset()
	if got := Run(append(args, "--json"), &out, &errs); got != 0 {
		t.Fatalf("exit %d, error %s", got, errs.String())
	}
	var doc struct {
		State  string `json:"state"`
		Checks []struct {
			Role, Check, Status, Step string
		} `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.State != "succeeded" || len(doc.Checks) != 1 || doc.Checks[0].Step != warning || doc.Checks[0].Status != "warn" {
		t.Fatalf("json output %q: %v %+v", out.String(), err, doc)
	}
}

func TestScaleDoesNotLoadCheckoutManifest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/demo/environments/dev/scale" {
			t.Errorf("path %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	var out, errs bytes.Buffer
	got := Run([]string{"scale", "api", "-e", "dev", "--config", cfg, "--manifest-dir", filepath.Join(dir, "missing"), "--replicas", "2", "--dry-run"}, &out, &errs)
	if got != 0 {
		t.Fatalf("exit %d: %s", got, errs.String())
	}
}

func TestScaleSendsZeroReplicas(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/projects/demo/environments/dev/scale" {
			t.Errorf("path %s", r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("body %q is not JSON: %v", raw, err)
		}
		if got, ok := body["replicas"]; !ok || got != float64(0) {
			t.Errorf("body %q, want replicas 0", raw)
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	var out, errs bytes.Buffer
	got := Run([]string{"scale", "api", "-e", "dev", "--config", cfg, "--manifest-dir", filepath.Join(dir, "missing"), "--replicas", "0", "--dry-run"}, &out, &errs)
	if got != 0 {
		t.Fatalf("exit %d: %s", got, errs.String())
	}
	if calls.Load() == 0 {
		t.Fatal("no request reached the server")
	}
}

func TestScaleRefusesNegativeReplicasBeforeAnyRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request sent for an invalid replica count: %s %s", r.Method, r.URL.Path)
	}))
	defer server.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	cases := map[string]string{
		"-1": "invalid --replicas: must be 0 or more\nusage: kedgr scale APP [flags]",
		"x":  "invalid --replicas\nusage: kedgr scale APP [flags]",
	}
	for replicas, want := range cases {
		var out, errs bytes.Buffer
		got := Run([]string{"scale", "api", "-e", "dev", "--config", cfg, "--manifest-dir", filepath.Join(dir, "missing"), "--replicas", replicas}, &out, &errs)
		if got != 2 || strings.TrimSpace(errs.String()) != want {
			t.Fatalf("--replicas %s: exit %d, message %q, want exit 2 and %q", replicas, got, strings.TrimSpace(errs.String()), want)
		}
	}
}

func TestScaleSendsTheExpectedCount(t *testing.T) {
	bodies := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies <- string(raw)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	for flags, want := range map[string]string{
		"--current-replicas 2 --replicas 3":    `"replicas":3,"current_replicas":2}`,
		"--replicas 3 --current-replicas 0":    `"replicas":3,"current_replicas":0}`,
		"--replicas 3 --current-replicas 1000": `"replicas":3,"current_replicas":1000}`,
		"--replicas 3":                         `"replicas":3}`,
	} {
		args := append([]string{"scale", "api", "-e", "dev", "--config", cfg, "--dry-run"}, strings.Fields(flags)...)
		code, _, errs := runCLI(args...)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", flags, code, errs)
		}
		if got := <-bodies; !strings.HasSuffix(got, want) {
			t.Errorf("%s: body %s, want the end %s", flags, got, want)
		}
	}
}

func TestScaleRefusesABadExpectedCountBeforeAnyRequest(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	const want = "--current-replicas requires a count from 0 to 1000\nusage: kedgr scale APP [flags]\n"
	for _, value := range []string{"", "-1", "1001", "x", "2.5"} {
		code, out, errs := runCLI("scale", "api", "-e", "dev", "--config", cfg, "--replicas", "3", "--current-replicas", value)
		if code != 2 || out != "" || errs != want {
			t.Errorf("--current-replicas %q: exit %d, stdout %q, stderr %q, want exit 2 and %q", value, code, out, errs, want)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("the agent was called %d times", n)
	}
}

// refusingAgent answers every request with status 400 and body, and returns a CLI config that points at it.
func refusingAgent(t *testing.T, body string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	return cfg
}

func TestAgentErrorMessageReachesOperator(t *testing.T) {
	cfg := refusingAgent(t, `{"code":"operation_failed","message":"a newer release followed the migration; use --to"}`)
	want := "agent returned HTTP 400: a newer release followed the migration; use --to\n"
	var out, errs bytes.Buffer
	if code := Run([]string{"rollback", "api", "-e", "dev", "--config", cfg, "--revert-schema"}, &out, &errs); code != 1 || errs.String() != want {
		t.Fatalf("deploy path: exit %d: %q", code, errs.String())
	}
	errs.Reset()
	if code := Run([]string{"ps", "-e", "dev", "--config", cfg}, &out, &errs); code != 1 || errs.String() != want {
		t.Fatalf("read path: exit %d: %q", code, errs.String())
	}
}

func TestAgentErrorDoesNotEchoControlCharacters(t *testing.T) {
	cfg := refusingAgent(t, `{"code":"operation_failed","message":"bell\u0007here"}`)
	var out, errs bytes.Buffer
	if code := Run([]string{"ps", "-e", "dev", "--config", cfg}, &out, &errs); code != 1 || errs.String() != "agent returned HTTP 400\n" {
		t.Fatalf("exit %d: %q", code, errs.String())
	}
}

func TestRecoveryResolveNeedsReason(t *testing.T) {
	cfg := refusingAgent(t, `{"code":"operation_failed","message":"unexpected"}`)
	var out, errs bytes.Buffer
	if code := Run([]string{"recovery", "resolve", "op1", "-e", "dev", "--config", cfg}, &out, &errs); code != 2 || errs.String() != "recovery resolve requires -m\nusage: kedgr recovery resolve OPERATION_ID [flags]\n" {
		t.Fatalf("without -m: exit %d: %q", code, errs.String())
	}
	errs.Reset()
	if code := Run([]string{"recovery", "status", "-e", "dev", "--config", cfg}, &out, &errs); code != 2 {
		t.Fatalf("unknown subcommand: exit %d: %q", code, errs.String())
	}
}

func TestRecoveryResolvePostsReason(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		extra      []string
	}{
		{"resolve", `{"dry_run":false,"reason":"service deleted outside kedgr"}`, nil},
		{"dry run", `{"dry_run":true,"reason":"service deleted outside kedgr"}`, []string{"--dry-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != "POST" || r.URL.Path != "/v1/projects/demo/environments/dev/operations/OPID/resolve" || r.Header.Get("Authorization") != "Bearer test-token" || string(body) != tc.body {
					t.Errorf("bad request %s %s %s", r.Method, r.URL.Path, body)
				}
				fmt.Fprint(w, `{"operation_id":"OPID","resolved":false}`)
			}))
			defer server.Close()
			cfg := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("KEDGR_TEST_TOKEN", "test-token")
			args := append([]string{"recovery", "resolve", "OPID", "-e", "dev", "--config", cfg, "-m", "service deleted outside kedgr"}, tc.extra...)
			var out, errs bytes.Buffer
			if code := Run(args, &out, &errs); code != 0 {
				t.Fatalf("exit %d: %s", code, errs.String())
			}
		})
	}
}

// TestHistoryShowsTheTagOfAReleaseOnlyWhenThereIsOne: the tag a release was deployed with is a line of its history row, both as
// text and as JSON, and a release with no tag has none.
func TestHistoryShowsTheTagOfAReleaseOnlyWhenThereIsOne(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"id":3,"app":"api","digest":"sha256:111c870af40e","commit":"c3","created":"2026-11-16T12:00:00Z","tag":"v1.0.2"},{"id":2,"app":"api","digest":"sha256:0123456789ab","commit":"c2","created":"2026-11-15T12:00:00Z"}]`)
	}))
	defer server.Close()
	config := diagnosticsConfig(t, server.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"history", "api", "-e", "dev", "--config", config}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if !strings.Contains(out.String(), "tag: v1.0.2") || strings.Count(out.String(), "tag:") != 1 {
		t.Fatalf("text history lacks the tag of release 3 or shows one for release 2:\n%s", out.String())
	}
	out.Reset()
	if code := Run([]string{"history", "api", "-e", "dev", "--config", config, "--json"}, &out, &errs); code != 0 {
		t.Fatalf("json exit %d: %s", code, errs.String())
	}
	if strings.Count(out.String(), `"tag"`) != 1 || !strings.Contains(out.String(), `"v1.0.2"`) {
		t.Fatalf("json history lacks the tag of release 3 or shows one for release 2:\n%s", out.String())
	}
}

// TestExecShowsWhyItFailedBeforeItRan: an exec that fails before its command starts has no output. The CLI shows the operation's
// record, with the reason in it, and exits 1, rather than only saying the output is unavailable.
func TestExecShowsWhyItFailedBeforeItRan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/exec":
			w.WriteHeader(202)
			fmt.Fprint(w, `{"operation_id":"op1","events_url":"/v1/projects/demo/environments/dev/operations/op1/events"}`)
		case "/v1/projects/demo/environments/dev/operations/op1/events":
			fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\n")
		case "/v1/projects/demo/environments/dev/operations/op1":
			fmt.Fprint(w, `{"id":"op1","state":"failed","kind":"exec","app":"db","error":"the app has several services: name one with --service"}`)
		case "/v1/projects/demo/environments/dev/operations/op1/output":
			w.WriteHeader(404)
			fmt.Fprint(w, `{"code":"not_found","message":"output unavailable"}`)
		case "/v1/environments/dev/agent":
			// The CLI asks an agent that answered 404 whether it is one of a release before projects. This one is not.
			w.WriteHeader(404)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600)
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	var out, errs bytes.Buffer
	got := Run([]string{"exec", "db", "-e", "dev", "--config", cfg, "--", "true"}, &out, &errs)
	if got != 1 || !strings.Contains(out.String(), "name one with --service") || strings.Contains(errs.String(), "exec output unavailable") {
		t.Fatalf("exit %d, out %q, err %q", got, out.String(), errs.String())
	}
}

func TestConfigValidateRefusesAServiceNameOver63Characters(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_CONFIG", filepath.Join(dir, "config.json"))
	env := strings.Repeat("a", 51)
	var out, errs bytes.Buffer
	code := Run([]string{"config", "validate", "-e", env, "--manifest-dir", dir}, &out, &errs)
	if code != 1 || !strings.Contains(errs.String(), "is longer than 63 characters; shorten the project, environment, app or role") || !strings.Contains(errs.String(), "kedgr.yml:8:") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
}

func TestDeployRefusesALongServiceNameBeforeSendingAnything(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: demo\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := strings.Repeat("a", 51)
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{%q:{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, env, server.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	var out, errs bytes.Buffer
	code := Run([]string{"deploy", "api", "-e", env, "--config", cfg, "--manifest-dir", dir, "--version", "v1", "--dry-run"}, &out, &errs)
	if code != 1 || !strings.Contains(errs.String(), "is longer than 63 characters; shorten the project, environment, app or role") || calls.Load() != 0 {
		t.Fatalf("exit %d, requests %d, stdout %q, stderr %q", code, calls.Load(), out.String(), errs.String())
	}
}

func TestStatefulClearCommandSendsItsRequest(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		extra      []string
	}{
		{"clear", `{"dry_run":false}`, nil},
		{"dry run", `{"dry_run":true}`, []string{"--dry-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != "POST" || r.URL.Path != "/v1/projects/demo/environments/dev/stateful/db/clear" || r.Header.Get("Authorization") != "Bearer test-token" || string(body) != tc.body {
					t.Errorf("bad request %s %s %s", r.Method, r.URL.Path, body)
				}
				fmt.Fprint(w, `{"app":"db","designated":true,"cleared":false}`)
			}))
			defer server.Close()
			cfg := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, server.URL)), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("KEDGR_TEST_TOKEN", "test-token")
			args := append([]string{"stateful", "clear", "db", "-e", "dev", "--config", cfg}, tc.extra...)
			var out, errs bytes.Buffer
			if code := Run(args, &out, &errs); code != 0 {
				t.Fatalf("exit %d: %s", code, errs.String())
			}
		})
	}
	cfg := refusingAgent(t, `{"code":"operation_failed","message":"unexpected"}`)
	for _, args := range [][]string{{"stateful", "clear"}, {"stateful", "clear", "DB!"}} {
		var out, errs bytes.Buffer
		if code := Run(append(args, "-e", "dev", "--config", cfg), &out, &errs); code != 2 || errs.String() != "usage: stateful clear APP -e ENV [--dry-run] [--json]\n" {
			t.Fatalf("%v: exit %d: %q", args, code, errs.String())
		}
	}
}

// dashDashRefuseWant is the stderr the trailing-- refusal must print for a changeFlags key. Literals are independent of
// argumentsAfterDashDashRefusal so a wrong helper case cannot hide a lost usage line.
func dashDashRefuseWant(name string) string {
	const generic = "this command accepts no arguments after --"
	switch name {
	case "cancel":
		return "usage: cancel OPERATION_ID -e ENV [--dry-run] [--json]"
	case "recovery resolve":
		return "usage: recovery resolve OPERATION_ID -m REASON"
	case "stateful clear":
		return "usage: stateful clear APP -e ENV [--dry-run] [--json]"
	case "restore":
		return "usage: restore KEY --into VOLUME [--dry-run] | restore KEY --exec APP [--service NAME | --role NAME] [--timeout 1h] [--dry-run] -- COMMAND..."
	case "history --diff":
		return "usage: history APP --diff RELEASE [BASE]"
	case "apply":
		return "usage: apply -e ENV [--manifest-dir DIR] [--dry-run] [--json]"
	case "follow":
		return "usage: follow OPERATION_ID|REQUEST_ID -e ENV [--json]"
	case "diagnostics":
		return "usage: diagnostics OPERATION_ID -e ENV [--json]"
	case "ingress apply", "ingress status":
		return "usage: ingress apply|status"
	case "alerts test":
		return "usage: alerts test"
	case "key rotate":
		return "usage: key rotate -e ENV [--dry-run] [--json]"
	case "token create", "token list", "token revoke":
		return "usage: token create NAME [--scope read|deploy|admin] [--agent] [--expires 90d|36h|2027-02-16] [--dry-run] | token list | token revoke NAME [--dry-run]"
	case "job cancel", "job run", "job logs":
		return "usage: job run NAME | job logs NAME [--run ID] | job cancel NAME"
	case "backup list", "backup run":
		return "usage: backup list [--backup NAME] | backup run NAME"
	case "approvals", "approve", "reject":
		return "usage: approvals [--all] | approve ID | reject ID [-m REASON]"
	case "versions":
		return "versions accepts no arguments after --"
	case "promote":
		return "promote accepts no arguments after --"
	case "authorization deploy":
		return "authorization accepts no arguments after --"
	default:
		return generic
	}
}

// dashDashRefuseCommands is every changeFlags command that takes no command after --, with the flags each needs so a
// missing trailing refusal would reach the agent (or its own handler) instead of failing for an unrelated reason.
func dashDashRefuseCommands() []changeCommand {
	var rows []changeCommand
	for _, cc := range append(slices.Clone(changeCommands), bannerTokenCommands...) {
		if cc.name == "exec" || cc.name == "run" {
			continue
		}
		switch cc.name {
		case "scale":
			cc.fixed = append(slices.Clone(cc.fixed), "--replicas", "2")
		case "lock acquire", "recovery resolve":
			cc.fixed = append(slices.Clone(cc.fixed), "-m", "reason")
		case "restore":
			cc.fixed = append(slices.Clone(cc.fixed), "--into", "vol")
		}
		rows = append(rows, cc)
	}
	rows = append(rows, changeCommand{name: "history --diff", pos: []string{"history", "api"}, fixed: []string{"--diff", "2"}})
	return rows
}

// TestChangeCommandsRefuseArgumentsAfterDashes: every changeFlags command that takes no command after -- refuses a
// trailing flag before any request, with that command's usage text. exec, run and restore --exec still send.
func TestChangeCommandsRefuseArgumentsAfterDashes(t *testing.T) {
	var calls atomic.Int32
	server := countingAgent(&calls)
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	withStdin(t, "postgres://db\n")
	covered := map[string]bool{"exec": true, "run": true}
	for _, cc := range dashDashRefuseCommands() {
		covered[cc.name] = true
		calls.Store(0)
		var out, errout bytes.Buffer
		code := Run(append(cc.argv(cfg), "--", "--dry-run"), &out, &errout)
		want := dashDashRefuseWant(cc.name)
		if !strings.HasPrefix(want, "usage: ") {
			want += "\n" + changeUsage(cc.pos[0], cc.pos[1:], false)
		}
		if code != 2 || strings.TrimSpace(errout.String()) != want {
			t.Errorf("%s: exit %d stderr %q, want 2 and %q", cc.name, code, errout.String(), want)
		}
		if n := calls.Load(); n != 0 {
			t.Errorf("%s: the agent was called %d times", cc.name, n)
		}
	}
	for key := range changeFlags {
		if !covered[key] {
			t.Errorf("changeFlags key %q has no refusal or positive row", key)
		}
	}
	for _, args := range [][]string{
		{"run", "api", "-e", "dev", "--config", cfg, "--", "echo", "hi"},
		{"restore", "key", "--exec", "db", "-e", "dev", "--config", cfg, "--", "true"},
		{"exec", "api", "-e", "dev", "--config", cfg, "--", "true"},
	} {
		calls.Store(0)
		var out, errout bytes.Buffer
		code := Run(args, &out, &errout)
		if calls.Load() == 0 {
			t.Errorf("%v: no request reached the agent (exit %d, err %q)", args, code, errout.String())
		}
	}
	// With --context the refusal is that form's usage, and nothing reads the configuration or a credential first.
	t.Setenv("KEDGR_TEST_TOKEN", "")
	store := credtest.NewMemory()
	oldStore := agentclient.TokenStore
	agentclient.TokenStore = store
	t.Cleanup(func() { agentclient.TokenStore = oldStore })
	for _, tc := range []struct {
		cc   changeCommand
		want string
	}{
		{changeCommand{pos: []string{"deploy", "api"}}, "usage: kedgr deploy [APP] --context PROJECT/ENV [flags]\n"},
		{changeCommand{pos: []string{"deploy"}}, "usage: kedgr deploy [APP] --context PROJECT/ENV [flags]\n"},
		{changeCommand{pos: []string{"apply"}}, "usage: kedgr apply --context PROJECT/ENV [--config FILE] [--manifest-dir DIR] [--commit COMMIT] [--dry-run] [--json]\n"},
	} {
		for _, tail := range [][]string{{"--", "--dry-run"}, {"--", "--help"}} {
			calls.Store(0)
			args := append(tc.cc.contextArgv(cfg, ""), tail...)
			code, out, errs := runCLI(args...)
			if code != 2 || out != "" || errs != tc.want || store.Calls() != 0 || calls.Load() != 0 {
				t.Errorf("%v: exit %d stdout %q stderr %q credentials %d requests %d", args, code, out, errs, store.Calls(), calls.Load())
			}
		}
	}
}

// TestStatefulClearChecksItsArgumentsFirst: wrong arguments get the usage line even when the configuration cannot be read.
func TestStatefulClearChecksItsArgumentsFirst(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, tc := range []struct{ pos, trailing []string }{{[]string{"clear"}, nil}, {[]string{"clear", "DB!"}, nil}, {[]string{"clear", "db"}, []string{"--", "x"}}} {
		var out, errs bytes.Buffer
		args := append(append(append([]string{"stateful"}, tc.pos...), "-e", "dev", "--config", missing), tc.trailing...)
		if code := Run(args, &out, &errs); code != 2 || errs.String() != "usage: stateful clear APP -e ENV [--dry-run] [--json]\n" {
			t.Errorf("%v: exit %d: %q", args, code, errs.String())
		}
	}
}
