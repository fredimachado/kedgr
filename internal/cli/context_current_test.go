package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"kedgr/internal/agentclient"
	"kedgr/internal/credstore/credtest"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func currentFixture(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	data := `{"projects":{"shop":{"environments":{"prod":{"url":"http://localhost:1234","token_env":"SHOP_TOKEN"}}},"todo":{"environments":{"prod":{"url":"http://localhost:1235","token_env":"TODO_TOKEN"}}}}}`
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestContextCurrentEmptyManifestDirectoryDisablesDiscovery(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Chdir(writeAliasDir(t, "project: todo\naliases:\n  context: history api\n"))
	config := filepath.Join(t.TempDir(), "config.json")
	data := `{"projects":{"shop":{"environments":{"prod":{"url":"http://localhost:1234","token_env":"SHOP_TOKEN"}}}}}`
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI("context", "current", "-e", "prod", "--manifest-dir", "", "--config", config, "--json")
	var details agentclient.TargetDetails
	if code != 0 || errs != "" || json.Unmarshal([]byte(out), &details) != nil {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	if details.Project != (agentclient.ChoiceValue{Value: "shop", From: "projects.shop.environments.prod"}) || details.Environment.Value != "prod" {
		t.Fatalf("empty directory should select the configured project despite the local manifest: %+v", details)
	}
}

func TestContextCurrentReportsContextSources(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer server.Close()
	config := currentFixture(t)
	data := fmt.Sprintf(`{"projects":{"shop":{"environments":{"prod":{"url":%q,"token_env":"SHOP_TOKEN"}}}}}`, server.URL)
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(config), "config.links.json"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	t.Setenv("KEDGR_ENV", "invalid/name")
	t.Setenv("KEDGR_CONFIG", config)
	t.Setenv("SHOP_TOKEN", "secret-sentinel")
	store := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = store
	t.Cleanup(func() { agentclient.TokenStore = old })
	for _, explicit := range []bool{false, true} {
		for _, asJSON := range []bool{false, true} {
			args := []string{"context", "current", "--context", "shop/prod"}
			from := "KEDGR_CONFIG"
			if explicit {
				args = append(args, "--config", config)
				from = "--config"
			}
			if asJSON {
				args = append(args, "--json")
			}
			code, out, errs := runCLI(args...)
			want := agentclient.TargetDetails{Project: agentclient.ChoiceValue{Value: "shop", From: "--context"}, Environment: agentclient.ChoiceValue{Value: "prod", From: "--context"}, URL: agentclient.ChoiceValue{Value: server.URL, From: "projects.shop.environments.prod.url"}, Config: agentclient.ChoiceValue{Value: config, From: from}}
			if code != 0 || errs != "" {
				t.Fatalf("exit %d: %s %s", code, out, errs)
			}
			if asJSON {
				var got agentclient.TargetDetails
				if err := json.Unmarshal([]byte(out), &got); err != nil || got != want {
					t.Fatalf("details %+v error %v want %+v", got, err, want)
				}
			} else {
				expected := fmt.Sprintf("project: shop (--context)\nenvironment: prod (--context)\nurl: %s (projects.shop.environments.prod.url)\nconfig: %s (%s)\n", server.URL, config, from)
				if out != expected {
					t.Fatalf("output %q want %q", out, expected)
				}
			}
			if store.Calls() != 0 || requests.Load() != 0 || strings.Contains(out+errs, "secret-sentinel") {
				t.Fatalf("store %d requests %d output %q %q", store.Calls(), requests.Load(), out, errs)
			}
		}
	}
}

func TestContextSelectionUsageComesFirst(t *testing.T) {
	for _, name := range []string{"APPDATA", "HOME", "XDG_CONFIG_HOME", "KEDGR_CONFIG"} {
		t.Setenv(name, "")
	}
	t.Chdir(t.TempDir())
	for _, tail := range [][]string{
		{"--context", "shop/prod", "-e", "prod"},
		{"-e", "prod", "--context", "shop/prod"},
		{"--context", "shop/prod", "--project", "shop"},
		{"--project", "shop", "--context", "shop/prod"},
		{"--context", "shop/prod", "--context", "shop/prod"},
		{"--context", ""}, {"--context", "shop"}, {"--context", "shop/prod/extra"},
		{"--context", "shop/prod", "--manifest-dir", "missing"},
		{"--context", "shop/prod", "--", "extra"},
	} {
		code, out, errs := runCLI(append([]string{"context", "current"}, tail...)...)
		if code != 2 || out != "" || !strings.Contains(errs, "usage: kedgr context current") || strings.Contains(errs, "no CLI configuration") {
			t.Errorf("%q exit %d stdout %q stderr %q", tail, code, out, errs)
		}
	}
}

func TestContextCurrentSelectsTheSameProdAsAgentInfo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		fmt.Fprintf(w, `{"project":%q,"environment":%q}`, parts[3], parts[5])
	}))
	defer server.Close()
	config := currentFixture(t)
	data := fmt.Sprintf(`{"projects":{"shop":{"environments":{"prod":{"url":%q,"token_env":"SHOP_TOKEN"}}},"todo":{"environments":{"prod":{"url":%q,"token_env":"TODO_TOKEN"}}}}}`, server.URL, server.URL)
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_ENV", "prod")
	t.Setenv("SHOP_TOKEN", "shop-token")
	t.Setenv("TODO_TOKEN", "todo-token")
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(cwd) })
	for _, project := range []string{"shop", "todo"} {
		dir := t.TempDir()
		root := dir
		if project == "todo" {
			dir = filepath.Join(dir, ".kedgr")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: "+project+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(root); err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		args := []string{"--config", config, "--json"}
		code := Run(append([]string{"context", "current"}, args...), &out, &errs)
		if code != 0 {
			t.Fatalf("code %d out %q err %q", code, out.String(), errs.String())
		}
		var details agentclient.TargetDetails
		if err := json.Unmarshal(out.Bytes(), &details); err != nil {
			t.Fatal(err)
		}
		if details.Project.Value != project || details.Environment.Value != "prod" || details.URL.Value != server.URL || details.Environment.From != "KEDGR_ENV" || details.Project.From != filepath.Join(func() string {
			if project == "todo" {
				return ".kedgr"
			}
			return "."
		}(), "kedgr.yml")+"#project" {
			t.Fatalf("details %+v", details)
		}
		out.Reset()
		errs.Reset()
		code = Run(append([]string{"agent-info"}, args...), &out, &errs)
		var info struct {
			Project     string `json:"project"`
			Environment string `json:"environment"`
		}
		if code != 0 || json.Unmarshal(out.Bytes(), &info) != nil || info.Project != details.Project.Value || info.Environment != details.Environment.Value {
			t.Fatalf("agent-info code %d out %q err %q", code, out.String(), errs.String())
		}
	}
}

func TestContextCurrentReportsOverridesAndConfigSources(t *testing.T) {
	config := currentFixture(t)
	t.Setenv("KEDGR_ENV", "staging")
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "other.json"))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: todo\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	args := []string{"context", "current", "--config", config, "--manifest-dir", dir, "--project", "shop", "-e", "prod"}
	code := Run(append(append([]string{}, args...), "--json"), &out, &errs)
	var got agentclient.TargetDetails
	want := agentclient.TargetDetails{
		Project:     agentclient.ChoiceValue{Value: "shop", From: "--project"},
		Environment: agentclient.ChoiceValue{Value: "prod", From: "-e"},
		URL:         agentclient.ChoiceValue{Value: "http://localhost:1234", From: "projects.shop.environments.prod.url"},
		Config:      agentclient.ChoiceValue{Value: config, From: "--config"},
	}
	if code != 0 || errs.Len() != 0 || json.Unmarshal(out.Bytes(), &got) != nil || got != want {
		t.Fatalf("code %d out %q err %q details %+v", code, out.String(), errs.String(), got)
	}
	out.Reset()
	errs.Reset()
	code = Run(args, &out, &errs)
	wantHuman := fmt.Sprintf("project: shop (--project)\nenvironment: prod (-e)\nurl: http://localhost:1234 (projects.shop.environments.prod.url)\nconfig: %s (--config)\n", config)
	if code != 0 || errs.Len() != 0 || out.String() != wantHuman {
		t.Fatalf("code %d out %q err %q, want %q", code, out.String(), errs.String(), wantHuman)
	}
	t.Setenv("KEDGR_ENV", "prod")
	out.Reset()
	errs.Reset()
	t.Setenv("KEDGR_CONFIG", config)
	unique := filepath.Join(t.TempDir(), "unique.json")
	if err := os.WriteFile(unique, []byte(`{"projects":{"shop":{"environments":{"prod":{"url":"http://localhost:1234","token_env":"SHOP_TOKEN"}}}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_CONFIG", unique)
	code = Run([]string{"context", "current", "--manifest-dir", t.TempDir(), "--json"}, &out, &errs)
	if code != 0 || !strings.Contains(out.String(), `"from": "KEDGR_CONFIG"`) || !strings.Contains(out.String(), `projects.shop.environments.prod`) {
		t.Fatalf("code %d out %q err %q", code, out.String(), errs.String())
	}
	out.Reset()
	errs.Reset()
	if code := Run([]string{"context", "current", "--config", config, "-e", ""}, &out, &errs); code != 2 || out.Len() != 0 {
		t.Fatalf("code %d out %q err %q", code, out.String(), errs.String())
	}
}

func TestContextCurrentRefusesAmbiguousProd(t *testing.T) {
	config := currentFixture(t)
	var out, errs bytes.Buffer
	code := Run([]string{"context", "current", "--config", config, "--manifest-dir", t.TempDir(), "-e", "prod"}, &out, &errs)
	if code != 1 || out.Len() != 0 || !strings.Contains(errs.String(), "shop, todo") {
		t.Fatalf("code %d out %q err %q", code, out.String(), errs.String())
	}
}

func TestContextCurrentRefusesInvalidEnvironmentVariable(t *testing.T) {
	t.Setenv("KEDGR_ENV", "bad/name")
	var out, errs bytes.Buffer
	code := Run([]string{"context", "current"}, &out, &errs)
	if code != 2 || out.Len() != 0 || errs.String() != "KEDGR_ENV is not a valid environment\nusage: "+contextCurrentSyntax+"\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errs.String())
	}
}

func TestContextCurrentMakesResolutionErrorsTerminalSafe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing\n\x1b[31m.json")
	_, readErr := os.ReadFile(path)
	safePath := agentclient.TerminalSafe(path)
	want := "cannot read config " + safePath + "\n"
	if errors.Is(readErr, fs.ErrNotExist) {
		// A missing file (Linux and macOS accept this name) says there is no context yet.
		want = "no context for prod in " + safePath + ": kedgr setup writes one, or add it with kedgr context add\n"
	}
	for _, json := range []bool{false, true} {
		args := []string{"context", "current", "--config", path, "-e", "prod"}
		if json {
			args = append(args, "--json")
		}
		var out, errs bytes.Buffer
		code := Run(args, &out, &errs)
		if code != 1 || out.Len() != 0 || errs.String() != want {
			t.Errorf("json %t: code %d stdout %q stderr %q, want %q", json, code, out.String(), errs.String(), want)
		}
	}
}

func TestContextCurrentNeverReadsCredentialsOrCallsTheAgent(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer server.Close()
	config := filepath.Join(t.TempDir(), "config.json")
	data := fmt.Sprintf(`{"projects":{"shop":{"environments":{"prod":{"url":%q,"token_env":"SHOP_TOKEN"}}}}}`, server.URL)
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	store := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = store
	t.Cleanup(func() { agentclient.TokenStore = old })
	for _, token := range []string{"", "secret-sentinel"} {
		t.Setenv("SHOP_TOKEN", token)
		var out, errs bytes.Buffer
		code := Run([]string{"context", "current", "--config", config, "--project", "shop", "-e", "prod"}, &out, &errs)
		if code != 0 || strings.Contains(out.String()+errs.String(), "secret-sentinel") || store.Calls() != 0 || requests.Load() != 0 {
			t.Fatalf("code %d out %q err %q store calls %d requests %d", code, out.String(), errs.String(), store.Calls(), requests.Load())
		}
	}
}
