package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/credstore/credtest"
)

func TestContextAddWritesAnEntryThatTheOtherCommandsUse(t *testing.T) {
	isolatedUserConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{}`)
	}))
	t.Cleanup(server.Close)
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_ADD_TOKEN", "test-token")
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", server.URL, "--token-env", "CTX_ADD_TOKEN", "--config", cfg)
	if code != 0 {
		t.Fatalf("add: exit %d stderr %q", code, errs)
	}
	if !strings.Contains(out, "added demo/dev at "+server.URL+" to "+cfg) || !strings.Contains(out, "(token in $CTX_ADD_TOKEN)") {
		t.Fatalf("add output %q", out)
	}
	code, _, errs = runCLI("agent-info", "-e", "dev", "--config", cfg)
	if code != 0 {
		t.Fatalf("agent-info through the new entry: exit %d stderr %q", code, errs)
	}
}

func TestContextAddKeepsTheHostLabelUnlessGiven(t *testing.T) {
	isolatedUserConfig(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_HOST_TOKEN", "test-token")
	for _, tc := range []struct {
		name, url, wantHost string
		hostArgs            []string
	}{
		{"set", "http://127.0.0.1:9000", "nas", []string{"--host", "nas"}},
		{"keep", "http://127.0.0.1:9001", "nas", nil},
		{"clear", "http://127.0.0.1:9001", "", []string{"--host", ""}},
	} {
		args := []string{"context", "add", "--project", "demo", "-e", "dev", "--url", tc.url, "--token-env", "CTX_HOST_TOKEN", "--config", cfg}
		code, _, errs := runCLI(append(args, tc.hostArgs...)...)
		if code != 0 {
			t.Fatalf("%s: exit %d stderr %q", tc.name, code, errs)
		}
		b, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := agentclient.ParseConfig(b)
		if err != nil {
			t.Fatal(err)
		}
		entry := got.Projects["demo"].Environments["dev"]
		if entry.URL != tc.url || entry.Host != tc.wantHost {
			t.Fatalf("%s: entry = %+v, want URL %q and host %q", tc.name, entry, tc.url, tc.wantHost)
		}
		if tc.wantHost == "" && strings.Contains(string(b), `"host"`) {
			t.Fatalf("%s: config still has a host key: %s", tc.name, b)
		}
	}
	code, _, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9001", "--token-env", "CTX_HOST_TOKEN", "--config", cfg, "--host", "bad label")
	if code != 2 || !strings.Contains(errs, hostLabelRefusal) || strings.Contains(errs, "bad label") || !strings.Contains(errs, "--host LABEL") {
		t.Fatalf("invalid host: exit %d stderr %q", code, errs)
	}
}

const hostLabelRefusal = "invalid host label: a label is a name for the server, 1 to 63 ASCII letters and digits, '.', '_' or '-', starting with a letter or digit; it is not USER@SERVER"

func TestContextAddHostRefusalNamesWhatALabelIs(t *testing.T) {
	isolatedUserConfig(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_HOST_TOKEN", "test-token")
	code, out, errs := runCLI("context", "add", "--project", "notes", "-e", "prod", "--url", "http://192.0.2.10:7710", "--token-env", "CTX_HOST_TOKEN", "--config", cfg, "--host", "ops@192.0.2.10")
	if code != 2 || out != "" || !strings.Contains(errs, hostLabelRefusal) || !strings.Contains(errs, "--host LABEL") || strings.Contains(errs, "ops@192.0.2.10") {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
}

func TestContextAddCreatesTheFileAndItsDirectory(t *testing.T) {
	isolatedUserConfig(t)
	dir := filepath.Join(t.TempDir(), "fresh")
	cfg := filepath.Join(dir, "config.json")
	t.Setenv(agentclient.ConfigEnv, cfg)
	t.Setenv("CTX_DIR_TOKEN", "tok")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the directory already exists: %v", err)
	}
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_DIR_TOKEN")
	if code != 0 {
		t.Fatalf("add: exit %d stderr %q stdout %q", code, errs, out)
	}
	st, err := os.Stat(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v", st.Mode())
	}
	dst, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && dst.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v", dst.Mode())
	}
	got, err := agentclient.ReadConfig(cfg)
	if err != nil || got.Projects["demo"].Environments["dev"] != (agentclient.Environment{URL: "http://127.0.0.1:9", TokenEnv: "CTX_DIR_TOKEN"}) {
		t.Fatalf("file: %+v %v", got, err)
	}
}

func TestContextAddCreatesTheDirectoryOfAnExplicitConfig(t *testing.T) {
	isolatedUserConfig(t)
	dir := filepath.Join(t.TempDir(), "fresh", "deeper")
	cfg := filepath.Join(dir, "config.json")
	t.Setenv("CTX_EXPLICIT_TOKEN", "tok")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the directory already exists: %v", err)
	}
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_EXPLICIT_TOKEN", "--config", cfg)
	if code != 0 {
		t.Fatalf("add: exit %d stderr %q stdout %q", code, errs, out)
	}
	dst, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && dst.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v", dst.Mode())
	}
	got, err := agentclient.ReadConfig(cfg)
	if err != nil || got.Projects["demo"].Environments["dev"] != (agentclient.Environment{URL: "http://127.0.0.1:9", TokenEnv: "CTX_EXPLICIT_TOKEN"}) {
		t.Fatalf("file: %+v %v", got, err)
	}
}

func TestContextAddLeavesAnExistingDirectoryAsItIs(t *testing.T) {
	isolatedUserConfig(t)
	dir := filepath.Join(t.TempDir(), "existing")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(dir, "config.json")
	t.Setenv("CTX_KEEP_TOKEN", "tok")
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_KEEP_TOKEN", "--config", cfg)
	if code != 0 {
		t.Fatalf("add: exit %d stderr %q stdout %q", code, errs, out)
	}
	dst, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && dst.Mode().Perm() != 0o755 {
		t.Errorf("directory mode = %v", dst.Mode())
	}
}

func TestContextAddUpdatesAnEntryAndKeepsTheOthers(t *testing.T) {
	isolatedUserConfig(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"projects":{"demo":{"environments":{"dev":{"url":"http://10.0.0.1:7710","token_env":"OLD_TOKEN"},"prod":{"url":"http://10.0.0.2:7710","token_env":"PROD_TOKEN"}}},"other":{"environments":{"dev":{"url":"http://10.1.1.1:7710","token_env":"OTHER_TOKEN"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEW_TOKEN", "n")
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://10.9.9.9:7710", "--token-env", "NEW_TOKEN", "--config", cfg)
	if code != 0 || !strings.Contains(out, "updated demo/dev at http://10.9.9.9:7710 to "+cfg) {
		t.Fatalf("update: exit %d stdout %q stderr %q", code, out, errs)
	}
	got, err := agentclient.ReadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Projects["demo"].Environments["dev"] != (agentclient.Environment{URL: "http://10.9.9.9:7710", TokenEnv: "NEW_TOKEN"}) {
		t.Fatalf("updated entry: %+v", got.Projects["demo"].Environments["dev"])
	}
	if got.Projects["demo"].Environments["prod"] != (agentclient.Environment{URL: "http://10.0.0.2:7710", TokenEnv: "PROD_TOKEN"}) ||
		got.Projects["other"].Environments["dev"] != (agentclient.Environment{URL: "http://10.1.1.1:7710", TokenEnv: "OTHER_TOKEN"}) {
		t.Fatalf("other entries: %+v", got)
	}
	code, out, errs = runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://10.9.9.9:7710", "--token-env", "NEW_TOKEN", "--config", cfg)
	if code != 0 || !strings.Contains(out, "demo/dev is already at http://10.9.9.9:7710 in "+cfg) {
		t.Fatalf("already: exit %d stdout %q stderr %q", code, out, errs)
	}
}

func TestContextAddNeedsEveryFlag(t *testing.T) {
	isolatedUserConfig(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	base := []string{"--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "TOK", "--config", cfg}
	for _, drop := range []string{"--project", "-e", "--url", "--token-env"} {
		var args []string
		for i := 0; i < len(base); {
			if base[i] == drop {
				i += 2
				continue
			}
			args = append(args, base[i])
			i++
		}
		code, out, errs := runCLI(append([]string{"context", "add"}, args...)...)
		if code != 2 || out != "" || !strings.Contains(errs, "usage:") {
			t.Errorf("without %s: exit %d stdout %q stderr %q", drop, code, out, errs)
		}
		if _, err := os.Stat(cfg); err == nil {
			t.Errorf("without %s: wrote the file", drop)
		}
	}
}

func TestContextListSaysWhetherTheVariableIsSetAndNeverItsValue(t *testing.T) {
	isolatedUserConfig(t)
	const marker = "marker-token-value-that-must-not-appear"
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"projects":{"zoo":{"environments":{"prod":{"url":"http://10.0.0.2:7710","token_env":"CTX_LIST_UNSET"}}},"demo":{"environments":{"dev":{"url":"http://10.0.0.1:7710","token_env":"CTX_LIST_SET"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CTX_LIST_SET", marker)
	t.Setenv("CTX_LIST_UNSET", "")
	code, out, errs := runCLI("context", "list", "--config", cfg)
	if code != 0 {
		t.Fatalf("list: exit %d stderr %q", code, errs)
	}
	if strings.Contains(out, marker) || strings.Contains(errs, marker) {
		t.Fatalf("the token value leaked:\nstdout %q\nstderr %q", out, errs)
	}
	if !strings.Contains(out, "CTX_LIST_SET") || !strings.Contains(out, "CTX_LIST_UNSET") {
		t.Fatalf("list does not name the variables: %q", out)
	}
	if !strings.Contains(out, "yes") || !strings.Contains(out, "no") {
		t.Fatalf("list does not say whether the variable is set: %q", out)
	}
	// Sorted by project then environment: demo/dev before zoo/prod.
	if i, j := strings.Index(out, "demo"), strings.Index(out, "zoo"); i < 0 || j < 0 || i > j {
		t.Fatalf("not sorted by project: %q", out)
	}
	code, js, errs := runCLI("context", "list", "--config", cfg, "--json")
	if code != 0 {
		t.Fatalf("list --json: exit %d stderr %q", code, errs)
	}
	if strings.Contains(js, marker) {
		t.Fatalf("json leaked the token: %q", js)
	}
	var rows []struct {
		Project     string `json:"project"`
		Environment string `json:"environment"`
		URL         string `json:"url"`
		TokenEnv    string `json:"token_env"`
		TokenSet    bool   `json:"token_set"`
	}
	if err := json.Unmarshal([]byte(js), &rows); err != nil {
		t.Fatalf("json: %v in %q", err, js)
	}
	if len(rows) != 2 || rows[0].Project != "demo" || !rows[0].TokenSet || rows[1].Project != "zoo" || rows[1].TokenSet {
		t.Fatalf("json rows: %+v", rows)
	}
}

func TestContextRemove(t *testing.T) {
	isolatedUserConfig(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"projects":{"demo":{"environments":{"dev":{"url":"http://127.0.0.1:9","token_env":"TOK"},"prod":{"url":"http://10.0.0.1:7710","token_env":"PROD"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg)
	if code != 0 || !strings.Contains(out, "removed demo/dev from "+cfg) {
		t.Fatalf("remove: exit %d stdout %q stderr %q", code, out, errs)
	}
	got, err := agentclient.ReadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Projects["demo"].Environments["dev"]; ok {
		t.Fatal("dev is still there")
	}
	if got.Projects["demo"].Environments["prod"].TokenEnv != "PROD" {
		t.Fatalf("prod was dropped: %+v", got)
	}
	code, out, errs = runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg)
	if code != 1 || out != "" || errs != "no environment dev for project demo in the CLI configuration\n" {
		t.Fatalf("missing: exit %d stdout %q stderr %q", code, out, errs)
	}
}

func TestContextCommandsContactNoAgent(t *testing.T) {
	isolatedUserConfig(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	url := "http://127.0.0.1:1"
	t.Setenv("CTX_DEAD_TOKEN", "tok")
	code, _, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", url, "--token-env", "CTX_DEAD_TOKEN", "--config", cfg)
	if code != 0 {
		t.Fatalf("add: exit %d stderr %q", code, errs)
	}
	code, _, errs = runCLI("context", "list", "--config", cfg)
	if code != 0 {
		t.Fatalf("list: exit %d stderr %q", code, errs)
	}
	code, _, errs = runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg)
	if code != 0 {
		t.Fatalf("remove: exit %d stderr %q", code, errs)
	}
}

func TestContextListReportsNoContexts(t *testing.T) {
	isolatedUserConfig(t)
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"projects":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.json")
	for _, cfg := range []string{empty, missing} {
		for _, tc := range []struct {
			name  string
			json  bool
			check bool
			want  string
		}{
			{name: "human", want: "no contexts configured\n"},
			{name: "json", json: true, want: "[]\n"},
			{name: "checked human", check: true, want: "no contexts configured\n"},
			{name: "checked json", check: true, json: true, want: "[]\n"},
		} {
			t.Run(filepath.Base(cfg)+"/"+tc.name, func(t *testing.T) {
				args := []string{"context", "list", "--config", cfg}
				if tc.check {
					args = append(args, "--check")
				}
				if tc.json {
					args = append(args, "--json")
				}
				code, out, errs := runCLI(args...)
				if code != 0 || errs != "" || out != tc.want {
					t.Fatalf("exit %d stdout %q stderr %q, want %q", code, out, errs, tc.want)
				}
			})
		}
	}
}

func TestContextAddRefusesAnothersTokenVariable(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "cli.json")
	original := `{"projects":{"my-shop":{"environments":{"prod":{"url":"http://127.0.0.1:7710","token_env":"SHARED_TOKEN"}}}}}`
	if err := os.WriteFile(cfg, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI("context", "add", "--project", "my_shop", "-e", "prod", "--url", "http://127.0.0.1:7711", "--token-env", "SHARED_TOKEN", "--config", cfg)
	if code == 0 || !strings.Contains(out+errs, "my-shop/prod") || !strings.Contains(out+errs, "my_shop/prod") || !strings.Contains(out+errs, "--token-env") {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	b, _ := os.ReadFile(cfg)
	if string(b) != original {
		t.Fatal("config changed")
	}
}

func tokenFixture(t *testing.T) (*credtest.Memory, string, string, *string) {
	t.Helper()
	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		fmt.Fprint(w, `[]`)
	}))
	t.Cleanup(server.Close)
	cfg := filepath.Join(t.TempDir(), "config.json")
	body := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"CTX_STORE_TOKEN"}}}}}`, server.URL)
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CTX_STORE_TOKEN", "")
	s := credtest.NewMemory()
	if err := s.Set(agentclient.StoreKey("demo", "dev", agentclient.Environment{URL: server.URL, TokenEnv: "CTX_STORE_TOKEN"}), "stored"); err != nil {
		t.Fatal(err)
	}
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	return s, cfg, server.URL, &auth
}
func TestAnEntryWithAnotherVariableDoesNotGetTheStoredToken(t *testing.T) {
	_, _, url, auth := tokenFixture(t)
	t.Setenv("CTX_SCRIPT_TOKEN", "")
	cfg := filepath.Join(t.TempDir(), "config.json")
	body := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"CTX_SCRIPT_TOKEN"}}}}}`, url)
	_ = os.WriteFile(cfg, []byte(body), 0600)
	code, _, err := runCLI("ps", "-e", "dev", "--config", cfg)
	if code != 1 || !strings.Contains(err, "the test store has none saved for it") || *auth != "" {
		t.Fatalf("%d %q auth %q", code, err, *auth)
	}
}
func TestRemoteCommandSendsTheStoredToken(t *testing.T) {
	_, cfg, _, auth := tokenFixture(t)
	code, _, err := runCLI("ps", "-e", "dev", "--config", cfg)
	if code != 0 || *auth != "Bearer stored" {
		t.Fatalf("%d %q auth %q", code, err, *auth)
	}
}
func TestTheVariableWinsOverTheStoredToken(t *testing.T) {
	_, cfg, _, auth := tokenFixture(t)
	t.Setenv("CTX_STORE_TOKEN", "variable")
	code, _, err := runCLI("ps", "-e", "dev", "--config", cfg)
	if code != 0 || *auth != "Bearer variable" {
		t.Fatalf("%d %q auth %q", code, err, *auth)
	}
}
func TestContextListSaysWhetherATokenIsStored(t *testing.T) {
	store, cfg, url, _ := tokenFixture(t)
	code, out, err := runCLI("context", "list", "--config", cfg)
	if code != 0 || !strings.Contains(out, "stored") {
		t.Fatalf("%d %q %q", code, out, err)
	}
	code, out, err = runCLI("context", "list", "--config", cfg, "--json")
	var rows []struct {
		Stored bool `json:"token_stored"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 1 || !rows[0].Stored {
		t.Fatalf("%d %q %q", code, out, err)
	}
	_, _ = store.Delete(agentclient.StoreKey("demo", "dev", agentclient.Environment{URL: url, TokenEnv: "CTX_STORE_TOKEN"}))
	code, out, err = runCLI("context", "list", "--config", cfg)
	if code != 0 || !strings.Contains(out, "not stored") {
		t.Fatalf("%d %q %q", code, out, err)
	}
	code, out, err = runCLI("context", "list", "--config", cfg, "--json")
	if code != 0 || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 1 || rows[0].Stored {
		t.Fatalf("%d %q %q", code, out, err)
	}
}
func blockTokenStore(t *testing.T, s *credtest.Memory) {
	t.Helper()
	ch := make(chan struct{})
	s.Block = ch
	old := agentclient.StoreWait
	agentclient.StoreWait = time.Millisecond
	t.Cleanup(func() { close(ch); s.Wait(); agentclient.StoreWait = old })
}
func TestContextListDoesNotHangOnAStoreThatNeverAnswers(t *testing.T) {
	s, cfg, _, _ := tokenFixture(t)
	synctest.Test(t, func(t *testing.T) {
		blockTokenStore(t, s)
		code, out, err := runCLI("context", "list", "--config", cfg)
		synctest.Wait()
		if code != 0 || !strings.Contains(out, "unknown") || s.Calls() <= 1 {
			t.Fatalf("%d %q %q calls %d", code, out, err, s.Calls())
		}
	})
}
func TestARemoteCommandDoesNotHangOnAStoreThatNeverAnswers(t *testing.T) {
	s, cfg, _, _ := tokenFixture(t)
	synctest.Test(t, func(t *testing.T) {
		blockTokenStore(t, s)
		code, _, err := runCLI("ps", "-e", "dev", "--config", cfg)
		synctest.Wait()
		if code != 1 || !strings.Contains(err, "the test store did not answer; it may be locked") || s.Calls() <= 1 {
			t.Fatalf("%d %q calls %d", code, err, s.Calls())
		}
	})
}
func TestContextRemoveKeepsTheStoredToken(t *testing.T) {
	s, cfg, _, auth := tokenFixture(t)
	b, _ := os.ReadFile(cfg)
	cfg2 := filepath.Join(t.TempDir(), "config.json")
	_ = os.WriteFile(cfg2, b, 0600)
	calls := s.Calls()
	code, _, err := runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg)
	if code != 0 || s.Calls() != calls {
		t.Fatalf("%d %q calls %d", code, err, s.Calls()-calls)
	}
	code, _, err = runCLI("ps", "-e", "dev", "--config", cfg2)
	if code != 0 || *auth != "Bearer stored" {
		t.Fatalf("%d %q %q", code, err, *auth)
	}
}
func TestContextRemoveDeleteTokenDeletesItFirst(t *testing.T) {
	s, cfg, _, _ := tokenFixture(t)
	original, readErr := os.ReadFile(cfg)
	if readErr != nil {
		t.Fatal(readErr)
	}
	var during []byte
	s.OnCall = func() { during, _ = os.ReadFile(cfg) }
	code, out, err := runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg, "--delete-token")
	if code != 0 || s.Len() != 0 || string(during) != string(original) || !strings.Contains(out, "deleted the token of demo/dev from the test store") {
		t.Fatalf("%d %q %q len %d", code, out, err, s.Len())
	}
}
func TestContextRemoveDeleteTokenThatFailsKeepsTheEntry(t *testing.T) {
	s, cfg, _, _ := tokenFixture(t)
	before, _ := os.ReadFile(cfg)
	s.DeleteErr = errors.New("refused")
	code, _, err := runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg, "--delete-token")
	after, _ := os.ReadFile(cfg)
	if code != 1 || string(before) != string(after) || !strings.Contains(err, "the stored token was not deleted (refused): the entry is kept, so the command can be run again") {
		t.Fatalf("%d %q", code, err)
	}
}

func TestContextCommandsRefuseAmbiguousTokenVariableBeforeStore(t *testing.T) {
	for _, args := range [][]string{{"remove", "--project", "demo", "-e", "dev", "--delete-token"}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			s, cfg, _, _ := tokenFixture(t)
			good := agentclient.Environment{URL: "http://host#X", TokenEnv: "Y"}
			bad := agentclient.Environment{URL: "http://host", TokenEnv: "X#Y"}
			if agentclient.StoreKey("demo", "dev", good).Account() != agentclient.StoreKey("demo", "dev", bad).Account() {
				t.Fatal("fixture keys do not collide")
			}
			if err := s.Set(agentclient.StoreKey("demo", "dev", good), "admin"); err != nil {
				t.Fatal(err)
			}
			original := []byte(`{"projects":{"demo":{"environments":{"dev":{"url":"http://host","token_env":"X#Y"}}}}}`)
			if err := os.WriteFile(cfg, original, 0600); err != nil {
				t.Fatal(err)
			}
			calls := s.Calls()
			code, out, err := runCLI(append(append([]string{"context"}, args...), "--config", cfg)...)
			after, readErr := os.ReadFile(cfg)
			if code != 1 || out != "" || err != "unknown environment or missing token_env\n" || s.Calls() != calls || readErr != nil || string(after) != string(original) {
				t.Fatalf("exit %d stdout %q stderr %q store calls %d file error %v", code, out, err, s.Calls()-calls, readErr)
			}
		})
	}
}

func TestContextRemoveDeleteTokenGivenUpKeepsTheEntry(t *testing.T) {
	s, cfg, _, _ := tokenFixture(t)
	before, readErr := os.ReadFile(cfg)
	if readErr != nil {
		t.Fatal(readErr)
	}
	synctest.Test(t, func(t *testing.T) {
		blockTokenStore(t, s)
		code, out, err := runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg, "--delete-token")
		synctest.Wait()
		after, readErr := os.ReadFile(cfg)
		want := "the stored token could not be confirmed deleted (no credential store on this machine: the store did not answer): the entry is kept, so the command can be run again\n"
		if code != 1 || out != "" || err != want || readErr != nil || string(before) != string(after) || s.Calls() <= 1 {
			t.Fatalf("exit %d stdout %q stderr %q file error %v calls %d", code, out, err, readErr, s.Calls())
		}
	})
}

func TestContextListSkipsFragmentURLsBeforeStore(t *testing.T) {
	s, cfg, url, _ := tokenFixture(t)
	body := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"CTX_STORE_TOKEN"}}},"frag":{"environments":{"empty":{"url":"http://h:7710/#","token_env":"CTX_STORE_TOKEN"},"pop":{"url":"http://h:7710/#x","token_env":"CTX_STORE_TOKEN"}}}}}`, url)
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	calls := s.Calls()
	code, out, err := runCLI("context", "list", "--config", cfg)
	if code != 0 || err != "" || !strings.Contains(out, "demo") || !strings.Contains(out, "frag") || !strings.Contains(out, "http://h:7710/#") || !strings.Contains(out, "http://h:7710/#x") || s.Calls() != calls+1 {
		t.Fatalf("exit %d out %q err %q calls %d", code, out, err, s.Calls()-calls)
	}
	calls = s.Calls()
	code, out, err = runCLI("context", "list", "--config", cfg, "--json")
	var rows []struct {
		Project     string `json:"project"`
		Environment string `json:"environment"`
		Stored      bool   `json:"token_stored"`
	}
	if code != 0 || err != "" || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 3 || s.Calls() != calls+1 {
		t.Fatalf("exit %d out %q err %q calls %d", code, out, err, s.Calls()-calls)
	}
	for _, r := range rows {
		if r.Project == "frag" && r.Stored {
			t.Fatalf("fragment entry marked stored: %q", out)
		}
		if r.Project == "demo" && r.Environment == "dev" && !r.Stored {
			t.Fatalf("good entry not marked stored: %q", out)
		}
	}
}

func TestContextRemoveDeleteTokenRefusesFragmentURL(t *testing.T) {
	s, cfg, _, _ := tokenFixture(t)
	body := `{"projects":{"demo":{"environments":{"dev":{"url":"http://h:7710/#","token_env":"CTX_STORE_TOKEN"}}}}}`
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	calls := s.Calls()
	code, out, err := runCLI("context", "remove", "--project", "demo", "-e", "dev", "--delete-token", "--config", cfg)
	after, _ := os.ReadFile(cfg)
	if code != 1 || out != "" || err != "unknown environment or missing token_env\n" || s.Calls() != calls || string(after) != body {
		t.Fatalf("delete-token: exit %d out %q err %q calls %d file %q", code, out, err, s.Calls()-calls, after)
	}
	code, out, err = runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg)
	after, _ = os.ReadFile(cfg)
	if code != 0 || err != "" || s.Calls() != calls || strings.Contains(string(after), "demo") {
		t.Fatalf("remove: exit %d out %q err %q calls %d file %q", code, out, err, s.Calls()-calls, after)
	}
}

func TestContextListUsesTheSameStoreKeyWithAndWithoutATrailingSlash(t *testing.T) {
	isolatedUserConfig(t)
	s := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	t.Setenv("CTX_SLASH_TOKEN", "")
	base := "http://10.0.0.5:7710"
	if err := s.Set(agentclient.StoreKey("demo", "dev", agentclient.Environment{URL: base, TokenEnv: "CTX_SLASH_TOKEN"}), "stored"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{base, base + "/"} {
		cfg := filepath.Join(t.TempDir(), "config.json")
		body := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"CTX_SLASH_TOKEN"}}}}}`, raw)
		if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		calls := s.Calls()
		code, out, err := runCLI("context", "list", "--config", cfg, "--json")
		var rows []struct {
			Stored bool `json:"token_stored"`
		}
		if code != 0 || err != "" || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 1 || !rows[0].Stored || s.Calls() != calls+1 {
			t.Fatalf("url %s: exit %d out %q err %q calls %d", raw, code, out, err, s.Calls()-calls)
		}
	}
}

func TestContextListSkipsUnsafeStoreKeys(t *testing.T) {
	for _, badProject := range []string{"bad@name", "bad/name", "invalid-var"} {
		t.Run(badProject, func(t *testing.T) {
			badVar := "CTX_STORE_TOKEN"
			if badProject == "invalid-var" {
				badVar = "X#Y"
			}
			s, cfg, _, _ := tokenFixture(t)
			body := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":"http://host","token_env":"CTX_STORE_TOKEN"}}},%q:{"environments":{"dev":{"url":"http://host","token_env":%q}}}}}`, badProject, badVar)
			if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			calls := s.Calls()
			code, out, err := runCLI("context", "list", "--config", cfg)
			if code != 0 || err != "" || !strings.Contains(out, badProject) || !strings.Contains(out, "demo") || !strings.Contains(out, "unknown") || s.Calls() != calls+1 {
				t.Fatalf("exit %d out %q err %q calls %d", code, out, err, s.Calls()-calls)
			}
			calls = s.Calls()
			code, out, err = runCLI("context", "list", "--config", cfg, "--json")
			var rows []struct {
				Project string `json:"project"`
				Stored  bool   `json:"token_stored"`
			}
			if code != 0 || err != "" || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 2 || s.Calls() != calls+1 {
				t.Fatalf("exit %d out %q err %q calls %d", code, out, err, s.Calls()-calls)
			}
			for _, r := range rows {
				if r.Project == badProject && r.Stored {
					t.Fatalf("unsafe entry marked stored: %q", out)
				}
			}
		})
	}
}
func TestContextRemoveRejectsInvalidScopeBeforeStore(t *testing.T) {
	for _, project := range []string{"bad@name", "bad/name"} {
		t.Run(project, func(t *testing.T) {
			s, cfg, _, _ := tokenFixture(t)
			body := fmt.Sprintf(`{"projects":{%q:{"environments":{"dev":{"url":"http://host","token_env":"CTX_STORE_TOKEN"}}}}}`, project)
			if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			calls := s.Calls()
			code, out, err := runCLI("context", "remove", "--project", project, "-e", "dev", "--delete-token", "--config", cfg)
			after, _ := os.ReadFile(cfg)
			if code != 1 || out != "" || err != "unknown environment or missing token_env\n" || s.Calls() != calls || string(after) != body {
				t.Fatalf("exit %d out %q err %q calls %d", code, out, err, s.Calls()-calls)
			}
		})
	}
}

func TestParseToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{name: "plain", in: "token", want: "token"},
		{name: "trailing LF", in: "token\n", want: "token"},
		{name: "trailing CRLF", in: "token\r\n", want: "token"},
		{name: "CR in the middle", in: "tok\ren", wantErr: "the token must be one line"},
		{name: "two lines", in: "one\ntwo\n", wantErr: "the token must be one line"},
		{name: "empty", in: "", wantErr: "no token entered"},
		{name: "only LF", in: "\n", wantErr: "no token entered"},
		{name: "only CRLF", in: "\r\n", wantErr: "no token entered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseToken([]byte(tc.in))
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr || got != "" {
					t.Fatalf("got %q %v", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q %v", got, err)
			}
		})
	}
}

func TestContextAddSaveTokenStoresThePipedToken(t *testing.T) {
	isolatedUserConfig(t)
	s := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_SAVE_TOKEN", "")
	withStdin(t, "piped-secret\n")
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_SAVE_TOKEN", "--config", cfg, "--save-token")
	if code != 0 || !strings.Contains(out, "added demo/dev") || !strings.Contains(out, "saved the token of demo/dev in the test store") || strings.Contains(errs, "is not set") {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	got, err := s.Get(agentclient.StoreKey("demo", "dev", agentclient.Environment{URL: "http://127.0.0.1:9", TokenEnv: "CTX_SAVE_TOKEN"}))
	if err != nil || got != "piped-secret" {
		t.Fatalf("store: %q %v", got, err)
	}
	// An entry that already matches is left as written; --save-token still stores under its key.
	withStdin(t, "replacement\n")
	code, out, errs = runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_SAVE_TOKEN", "--config", cfg, "--save-token")
	if code != 0 || !strings.Contains(out, "already at") || !strings.Contains(out, "saved the token of demo/dev in the test store") {
		t.Fatalf("already: exit %d stdout %q stderr %q", code, out, errs)
	}
	got, err = s.Get(agentclient.StoreKey("demo", "dev", agentclient.Environment{URL: "http://127.0.0.1:9", TokenEnv: "CTX_SAVE_TOKEN"}))
	if err != nil || got != "replacement" {
		t.Fatalf("replacement: %q %v", got, err)
	}
}

func TestContextAddSaveTokenFromPowerShellAuthenticates(t *testing.T) {
	isolatedUserConfig(t)
	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		fmt.Fprint(w, `[]`)
	}))
	t.Cleanup(server.Close)
	s := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_PS_TOKEN", "")
	withStdin(t, "token\r\n")
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", server.URL, "--token-env", "CTX_PS_TOKEN", "--config", cfg, "--save-token")
	if code != 0 || !strings.Contains(out, "saved the token of demo/dev in the test store") {
		t.Fatalf("add: exit %d stdout %q stderr %q", code, out, errs)
	}
	code, _, errs = runCLI("ps", "-e", "dev", "--config", cfg)
	if code != 0 || auth != "Bearer token" {
		t.Fatalf("ps: exit %d stderr %q auth %q", code, errs, auth)
	}
}

func TestContextAddSaveTokenAsksAtATerminal(t *testing.T) {
	isolatedUserConfig(t)
	s := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	t.Chdir(t.TempDir())
	cfg := "config.json"
	want := agentclient.Environment{URL: "http://127.0.0.1:9", TokenEnv: "CTX_TERM_TOKEN"}
	t.Setenv("CTX_TERM_TOKEN", "")
	var reads atomic.Int32
	var during agentclient.Environment
	var duringOK bool
	oldHidden := hiddenInput
	hiddenInput = func() (func(context.Context) ([]byte, error), bool) {
		return func(context.Context) ([]byte, error) {
			reads.Add(1)
			c, err := agentclient.ReadConfig(cfg)
			if err == nil {
				during, duringOK = c.Projects["demo"].Environments["dev"]
			}
			return []byte("typed-secret"), nil
		}, true
	}
	t.Cleanup(func() { hiddenInput = oldHidden })
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", want.URL, "--token-env", want.TokenEnv, "--config", cfg, "--save-token")
	if code != 0 || reads.Load() != 1 || !duringOK || during != want || !strings.Contains(errs, "Token of demo/dev (hidden):") || !strings.Contains(out, "saved the token of demo/dev in the test store") {
		t.Fatalf("exit %d reads %d during %+v ok %v stdout %q stderr %q", code, reads.Load(), during, duringOK, out, errs)
	}
	got, err := s.Get(agentclient.StoreKey("demo", "dev", want))
	if err != nil || got != "typed-secret" {
		t.Fatalf("store: %q %v", got, err)
	}
}

func TestContextAddSaveTokenWithoutAStoreSaysSo(t *testing.T) {
	isolatedUserConfig(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_NONE_TOKEN", "")
	withStdin(t, "secret\n")
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_NONE_TOKEN", "--config", cfg, "--save-token")
	if code != 1 || !strings.Contains(out, "added demo/dev") || errs != "not saved: no credential store on this machine; set $CTX_NONE_TOKEN instead\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	got, err := agentclient.ReadConfig(cfg)
	if err != nil || got.Projects["demo"].Environments["dev"].TokenEnv != "CTX_NONE_TOKEN" {
		t.Fatalf("entry: %+v %v", got, err)
	}
}

func TestContextAddSaveTokenDoesNotHangOnAStoreThatNeverAnswers(t *testing.T) {
	isolatedUserConfig(t)
	s := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_HANG_TOKEN", "")
	synctest.Test(t, func(t *testing.T) {
		blockTokenStore(t, s)
		withStdin(t, "secret\n")
		code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_HANG_TOKEN", "--config", cfg, "--save-token")
		synctest.Wait()
		want := "could not confirm the save in the test store; set $CTX_HANG_TOKEN instead\n"
		if code != 1 || !strings.Contains(out, "added demo/dev") || errs != want || s.Calls() != 1 {
			t.Fatalf("exit %d stdout %q stderr %q calls %d", code, out, errs, s.Calls())
		}
		got, err := agentclient.ReadConfig(cfg)
		if err != nil || got.Projects["demo"].Environments["dev"].TokenEnv != "CTX_HANG_TOKEN" {
			t.Fatalf("entry: %+v %v", got, err)
		}
	})
}

func TestContextAddSaveTokenNeverPrintsTheToken(t *testing.T) {
	isolatedUserConfig(t)
	const marker = "marker-save-token-value-that-must-not-appear"
	s := credtest.NewMemory()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	cfg := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("CTX_MARK_TOKEN", "")
	withStdin(t, marker+"\n")
	code, out, errs := runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://127.0.0.1:9", "--token-env", "CTX_MARK_TOKEN", "--config", cfg, "--save-token")
	if code != 0 || strings.Contains(out, marker) || strings.Contains(errs, marker) {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	got, err := s.Get(agentclient.StoreKey("demo", "dev", agentclient.Environment{URL: "http://127.0.0.1:9", TokenEnv: "CTX_MARK_TOKEN"}))
	if err != nil || got != marker {
		t.Fatalf("store: %q %v", got, err)
	}
}
