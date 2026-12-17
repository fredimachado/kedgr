package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

type treeEntry struct{ project, env, url, variable, label string }

func treeConfig(t *testing.T, entries ...treeEntry) string {
	t.Helper()
	c := agentclient.Config{Projects: map[string]agentclient.Project{}}
	for _, e := range entries {
		p := c.Projects[e.project]
		if p.Environments == nil {
			p.Environments = map[string]agentclient.Environment{}
		}
		p.Environments[e.env] = agentclient.Environment{URL: e.url, TokenEnv: e.variable, Host: e.label}
		c.Projects[e.project] = p
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func treeStore(t *testing.T, store credstore.Store) {
	t.Helper()
	old := agentclient.TokenStore
	agentclient.TokenStore = store
	t.Cleanup(func() { agentclient.TokenStore = old })
}

func treeList(t *testing.T, path string, flags ...string) (int, string, string) {
	t.Helper()
	return runCLI(append([]string{"context", "list", "--config", path}, flags...)...)
}

func TestContextTreeGroupsByFullAgentURL(t *testing.T) {
	treeStore(t, credtest.NewMemory())
	t.Setenv("TREE_TOKEN", "")
	cfg := treeConfig(t,
		treeEntry{"zoo", "prod", "http://agent/b", "TREE_TOKEN", "rack"},
		treeEntry{"demo", "prod", "http://agent/a", "TREE_TOKEN", "rack"},
		treeEntry{"demo", "dev", "http://agent/b", "TREE_TOKEN", "alpha"},
		treeEntry{"shop", "dev", "http://other/a", "TREE_TOKEN", "rack"},
		treeEntry{"bad", "dev", "http://user:private@agent", "TREE_TOKEN", "bad label"})
	linked := t.TempDir()
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": linked}); err != nil {
		t.Fatal(err)
	}
	code, out, errs := treeList(t, cfg, "--tree")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"http://agent/a [rack]", "http://agent/b [alpha, rack]", "http://other/a [rack]", "invalid context", "demo/prod", "demo/dev", "shop/dev", "zoo/prod", linked, "unlinked", "unconfigured"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "private") || strings.Contains(out, "bad label") {
		t.Fatal(out)
	}
	if strings.Index(out, "http://agent/a") >= strings.Index(out, "http://agent/b") || strings.Index(out, "http://agent/b") >= strings.Index(out, "http://other/a") {
		t.Fatal(out)
	}
	section := strings.Split(strings.Split(out, "http://agent/b")[1], "http://other/a")[0]
	if strings.Index(section, "demo/dev") > strings.Index(section, "zoo/prod") {
		t.Fatal(out)
	}
	code, again, errs := treeList(t, cfg, "--tree")
	if code != 0 || again != out {
		t.Fatalf("unstable: %d %q %q", code, again, errs)
	}
}

type treeRequests struct {
	mu    sync.Mutex
	paths []string
}

func (r *treeRequests) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paths = append(r.paths, req.URL.Path+" "+req.Header.Get("Authorization"))
}
func (r *treeRequests) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

func treeIdentity(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.Path, "/")
	for i, p := range parts {
		if p == "projects" && len(parts) > i+3 {
			fmt.Fprintf(w, `{"project":%q,"environment":%q}`, parts[i+1], parts[i+3])
			return
		}
	}
	w.WriteHeader(404)
}

func TestContextTreeOfflineMakesNoRequests(t *testing.T) {
	var calls treeRequests
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.add(r); treeIdentity(w, r) }))
	defer server.Close()
	t.Setenv("TREE_TOKEN", "")
	t.Setenv("TREE_PRESENT", "present-token")
	cfg := treeConfig(t, treeEntry{"demo", "dev", server.URL, "TREE_TOKEN", ""}, treeEntry{"shop", "dev", server.URL, "TREE_PRESENT", ""})
	for _, tc := range []struct {
		store credstore.Store
		want  string
	}{{credtest.NewMemory(), "unconfigured"}, {credstore.None(), "unknown"}} {
		treeStore(t, tc.store)
		code, out, errs := treeList(t, cfg, "--tree")
		if code != 0 || !strings.Contains(out, tc.want) || len(calls.all()) != 0 {
			t.Fatalf("exit %d out %q err %q requests %v", code, out, errs, calls.all())
		}
	}
}

func TestCheckedTreeKeepsHostedNamesOnTheirAgent(t *testing.T) {
	treeStore(t, credtest.NewMemory())
	t.Setenv("TREE_A", "token-a")
	t.Setenv("TREE_B", "token-b")
	var calls treeRequests
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.add(r)
		if strings.HasSuffix(r.URL.Path, "/cluster/environments") {
			fmt.Fprint(w, `["demo/dev","remote/prod","remote/prod","orphan/prod"]`)
			return
		}
		treeIdentity(w, r)
	}))
	defer server.Close()
	cfg := treeConfig(t, treeEntry{"demo", "dev", server.URL + "/a", "TREE_A", "rack"}, treeEntry{"remote", "prod", server.URL + "/b", "TREE_B", "rack"})
	dir := t.TempDir()
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"orphan": dir}); err != nil {
		t.Fatal(err)
	}
	code, out, errs := treeList(t, cfg, "--tree", "--check")
	if code != 0 {
		t.Fatalf("exit %d out %q err %q", code, out, errs)
	}
	a := strings.Split(strings.Split(out, server.URL+"/a")[1], server.URL+"/b")[0]
	if strings.Count(a, "remote/prod") != 1 || !strings.Contains(a, "remote/prod  unlinked  unconfigured") {
		t.Fatal(out)
	}
	if strings.Count(out, "answers") != 2 || strings.Count(out, "unconfigured") != 4 || !strings.Contains(out, "Orphaned links\n  orphan  "+dir) || strings.Count(out, "orphan/prod  "+dir+"  unconfigured") != 2 {
		t.Fatal(out)
	}
	b := strings.Split(strings.Split(out, server.URL+"/b")[1], "Orphaned links")[0]
	if strings.Index(b, "demo/dev") >= strings.Index(b, "orphan/prod") || strings.Index(b, "orphan/prod") >= strings.Index(b, "remote/prod") {
		t.Fatalf("rows are not sorted: %s", b)
	}
	want := []string{"/a/v1/projects/demo/environments/dev/agent Bearer token-a", "/b/v1/projects/remote/environments/prod/agent Bearer token-b", "/a/v1/projects/demo/environments/dev/cluster/environments Bearer token-a", "/b/v1/projects/remote/environments/prod/cluster/environments Bearer token-b"}
	if !reflect.DeepEqual(calls.all(), want) {
		t.Fatalf("requests %v want %v", calls.all(), want)
	}
}

func TestCheckedTreeKeepsConfiguredRowsWhenListingFails(t *testing.T) {
	treeStore(t, credtest.NewMemory())
	t.Setenv("TREE_TOKEN", "token")
	for _, tc := range []struct {
		name       string
		status     int
		body, want string
	}{{"missing", 404, "", "Hosted listing unavailable"}, {"invalid", 200, `null`, "invalid agent response"}, {"refused", 403, "", "HTTP 403"}, {"unreachable", 0, "", "connection failed"}} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/cluster/environments") {
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
					return
				}
				treeIdentity(w, r)
			}))
			defer server.Close()
			url := server.URL
			if tc.status == 0 {
				server.Close()
			}
			cfg := treeConfig(t, treeEntry{"demo", "dev", url, "TREE_TOKEN", ""})
			code, out, errs := treeList(t, cfg, "--tree", "--check")
			wantCode := 0
			if tc.status == 0 {
				wantCode = 1
			}
			if code != wantCode || !strings.Contains(out, "demo/dev") || !strings.Contains(out, tc.want) || tc.status != 0 && !strings.Contains(out, "answers") {
				t.Fatalf("exit %d out %q err %q", code, out, errs)
			}
		})
	}
}

type treeFailedStore struct {
	credstore.Store
	err   error
	calls int
}

func (s *treeFailedStore) Get(credstore.Key) (string, error) { s.calls++; return "", s.err }

func TestCheckedTreeReusesMissingAndUnavailableCredentialResults(t *testing.T) {
	t.Setenv("TREE_TOKEN", "")
	for _, tc := range []struct {
		err  error
		want string
	}{{credstore.ErrNotFound, "unconfigured"}, {credstore.ErrUnavailable, "unknown"}} {
		store := &treeFailedStore{Store: credstore.None(), err: tc.err}
		treeStore(t, store)
		cfg := treeConfig(t, treeEntry{"demo", "dev", "http://127.0.0.1:1", "TREE_TOKEN", ""})
		code, out, errs := treeList(t, cfg, "--tree", "--check")
		if code != 1 || store.calls != 1 || !strings.Contains(out, "no token") || !strings.Contains(out, tc.want) {
			t.Fatalf("exit %d calls %d out %q err %q", code, store.calls, out, errs)
		}
	}
}

func TestContextTreeShowsOrphansForCleanup(t *testing.T) {
	treeStore(t, credtest.NewMemory())
	t.Setenv("TREE_TOKEN", "")
	cfg := treeConfig(t)
	dir := t.TempDir()
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": dir}); err != nil {
		t.Fatal(err)
	}
	code, out, errs := treeList(t, cfg, "--tree")
	if code != 0 || !strings.Contains(out, "Orphaned links\n  demo  "+dir) {
		t.Fatalf("exit %d out %q err %q", code, out, errs)
	}
	code, _, errs = runCLI("context", "add", "--project", "demo", "-e", "dev", "--url", "http://agent", "--token-env", "TREE_TOKEN", "--config", cfg)
	if code != 0 {
		t.Fatal(errs)
	}
	code, out, errs = treeList(t, cfg, "--tree")
	if code != 0 || strings.Contains(out, "Orphaned links") || !strings.Contains(out, "demo/dev  "+dir) {
		t.Fatalf("exit %d out %q err %q", code, out, errs)
	}
	code, _, errs = runCLI("context", "remove", "--project", "demo", "-e", "dev", "--config", cfg)
	if code != 0 {
		t.Fatal(errs)
	}
	code, out, errs = treeList(t, cfg, "--tree")
	if code != 0 || !strings.Contains(out, "Orphaned links\n  demo  "+dir) {
		t.Fatalf("exit %d out %q err %q", code, out, errs)
	}
}

func TestFlatContextListIgnoresBrokenLinks(t *testing.T) {
	treeStore(t, credtest.NewMemory())
	t.Setenv("TREE_TOKEN", "token")
	server := httptest.NewServer(http.HandlerFunc(treeIdentity))
	defer server.Close()
	cfg := treeConfig(t, treeEntry{"demo", "dev", server.URL, "TREE_TOKEN", ""})
	link := strings.TrimSuffix(cfg, ".json") + ".links.json"
	for _, flags := range [][]string{nil, {"--json"}, {"--check"}, {"--check", "--json"}} {
		code, before, errs := treeList(t, cfg, flags...)
		if code != 0 {
			t.Fatal(errs)
		}
		for _, broken := range []string{"invalid", "unreadable"} {
			if broken == "invalid" {
				if err := os.WriteFile(link, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(link, 0700); err != nil {
					t.Fatal(err)
				}
			}
			code, after, errs := treeList(t, cfg, flags...)
			if code != 0 || before != after {
				t.Fatalf("flags %v exit %d before %q after %q err %q", flags, code, before, after, errs)
			}
			code, _, errs = treeList(t, cfg, "--tree")
			if code != 1 || !strings.Contains(errs, "project links") {
				t.Errorf("tree exit %d err %q", code, errs)
			}
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestContextTreeRejectsJSONBeforeConfig(t *testing.T) {
	store := credtest.NewMemory()
	treeStore(t, store)
	cfg := filepath.Join(t.TempDir(), "absent.json")
	for _, flags := range [][]string{{"--tree", "--json"}, {"--tree", "extra"}, {"--tree", "--", "extra"}} {
		code, _, errs := treeList(t, cfg, flags...)
		want := "context list takes no arguments"
		if flags[1] == "--json" {
			want = "--tree cannot be combined with --json"
		}
		if code != 2 || store.Calls() != 0 || strings.Contains(errs, "absent.json") || !strings.Contains(errs, want) {
			t.Fatalf("flags %v exit %d err %q calls %d", flags, code, errs, store.Calls())
		}
	}
}
