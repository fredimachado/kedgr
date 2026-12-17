package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

var contextReadCommands = [][]string{{"ps", "--json"}, {"logs", "api"}, {"server", "list", "--json"}}

func TestContextReadsUseTheSelectedCredential(t *testing.T) {
	store := credtest.NewMemory()
	treeStore(t, store)
	var calls atomic.Int32
	var endpoint atomic.Value
	serve := func(prefix, project, env, token string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if env == "dev" {
				t.Error("selected read reached the environment-default agent")
			}
			base := prefix + "/v1/projects/" + project + "/environments/" + env + "/"
			if r.Method != "GET" || r.URL.Path != base+endpoint.Load().(string) || r.Header.Get("Authorization") != "Bearer "+token {
				t.Errorf("request %s %s bearer %q, want %s and selected credential", r.Method, r.URL.Path, r.Header.Get("Authorization"), base)
			}
			fmt.Fprint(w, `[]`)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	a := serve("/default", "shop", "dev", "default-token")
	b := serve("/selected", "shop", "prod", "selected-token")
	c := serve("/other", "other", "prod", "stored-token")
	cfg := treeConfig(t,
		treeEntry{"shop", "dev", a.URL + "/default", "READ_DEFAULT_TOKEN", ""},
		treeEntry{"shop", "prod", b.URL + "/selected", "READ_SELECTED_TOKEN", ""},
		treeEntry{"other", "prod", c.URL + "/other", "READ_STORED_TOKEN", ""})
	t.Setenv("READ_DEFAULT_TOKEN", "default-token")
	t.Setenv("READ_SELECTED_TOKEN", "selected-token")
	t.Setenv("READ_STORED_TOKEN", "")
	if err := store.Set(credstore.Key{URL: c.URL + "/other", Project: "other", Environment: "prod", Variable: "READ_STORED_TOKEN"}, "stored-token"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_CONFIG", cfg)
	t.Chdir(t.TempDir())
	for _, variable := range []string{"dev", "bad/name"} {
		t.Setenv("KEDGR_ENV", variable)
		for _, pair := range []string{"shop/prod", "other/prod"} {
			for _, command := range contextReadCommands {
				endpoint.Store(map[string]string{"ps": "apps", "logs": "apps/api/logs", "server": "servers"}[command[0]])
				args := append(slices.Clone(command), "--context", pair)
				if code, out, errs := runCLI(args...); code != 0 {
					t.Errorf("%v: exit %d out %s err %s", args, code, out, errs)
				}
			}
		}
	}
	if calls.Load() != 12 {
		t.Fatalf("requests %d, want 12", calls.Load())
	}
}

func TestContextReadsIgnoreCheckoutAndBrokenLinks(t *testing.T) {
	srv, requests := pathLoggingAgent(t)
	cfg := ingressCLIConfig(t, srv.URL)
	t.Setenv("KEDGR_CONFIG", cfg)
	t.Setenv("KEDGR_ENV", "bad/name")
	for _, state := range []string{"no link", "missing directory", "malformed links", "unreadable links", "malformed manifest", "different project"} {
		t.Run(state, func(t *testing.T) {
			t.Chdir(t.TempDir())
			links := filepath.Join(filepath.Dir(cfg), "config.links.json")
			switch state {
			case "missing directory":
				if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"demo": filepath.Join(t.TempDir(), "missing")}); err != nil {
					t.Fatal(err)
				}
			case "malformed links":
				if err := os.WriteFile(links, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "unreadable links":
				if err := os.Remove(links); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(links, 0700); err != nil {
					t.Fatal(err)
				}
			case "malformed manifest":
				if err := os.WriteFile("kedgr.yml", []byte("broken: ["), 0600); err != nil {
					t.Fatal(err)
				}
			case "different project":
				t.Chdir(projectDirOf(t, "other"))
			}
			before := len(requests())
			for _, command := range contextReadCommands {
				args := append(slices.Clone(command), "--context", "demo/dev")
				if code, out, errs := runCLI(args...); code != 0 {
					t.Errorf("%v: exit %d %s %s", args, code, out, errs)
				}
			}
			if len(requests()) != before+3 {
				t.Fatalf("requests %v", requests())
			}
		})
	}
}

func TestContextReadUsagePrecedesResolution(t *testing.T) {
	srv, requests := pathLoggingAgent(t)
	cfg := ingressCLIConfig(t, srv.URL)
	store := &treeFailedStore{Store: credstore.None(), err: credstore.ErrNotFound}
	treeStore(t, store)
	t.Setenv("KEDGR_TEST_TOKEN", "")
	t.Setenv("KEDGR_ENV", "dev")
	for _, config := range []string{cfg, filepath.Join(t.TempDir(), "missing.json")} {
		t.Setenv("KEDGR_CONFIG", config)
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"logs", "--context", "demo/dev"}, "usage: kedgr logs APP"},
			{[]string{"logs", "api", "extra", "--context", "demo/dev"}, "usage: kedgr logs APP"},
			{[]string{"ps", "extra", "--context", "demo/dev"}, "usage: kedgr ps"},
			{[]string{"ps", "extra"}, "usage: kedgr ps"},
			{[]string{"logs"}, "usage: kedgr logs APP"},
			{[]string{"server", "list", "extra", "--context", "demo/dev"}, serverUsage},
			{[]string{"ps", "--context", "demo/dev", "-e", "dev"}, "combined"},
			{[]string{"ps", "--context", "demo/dev", "--project", "demo"}, "combined"},
			{[]string{"ps", "--context", "demo/dev", "--context", "demo/dev"}, "repeated"},
			{[]string{"ps", "--context", "bad"}, "PROJECT/ENV"},
			{[]string{"ps", "--context", "demo/dev", "--tail", "5"}, "unknown flag --tail"},
			{[]string{"ps", "--context", "demo/dev", "--"}, "usage: kedgr ps"},
			{[]string{"logs", "api", "--context", "demo/dev", "--all"}, "unknown flag --all"},
		} {
			if code, _, errs := runCLI(tc.args...); code != 2 || !strings.Contains(errs, tc.want) {
				t.Errorf("%v: exit %d err %s, want %s", tc.args, code, errs, tc.want)
			}
		}
	}
	if store.calls != 0 || len(requests()) != 0 {
		t.Fatalf("store calls %d requests %v", store.calls, requests())
	}
}

func TestServerListRecognizesContextInEitherPosition(t *testing.T) {
	srv, requests := pathLoggingAgent(t)
	t.Setenv("KEDGR_CONFIG", ingressCLIConfig(t, srv.URL))
	for _, args := range [][]string{{"server", "--context", "demo/dev", "list", "--json"}, {"server", "list", "--context", "demo/dev", "--json"}} {
		if code, _, errs := runCLI(args...); code != 0 {
			t.Errorf("%v: exit %d %s", args, code, errs)
		}
	}
	before := len(requests())
	for _, action := range []string{"drain", "activate", "remove"} {
		for _, args := range [][]string{{"server", action, "worker", "--context", "demo/dev"}, {"server", "--context", "demo/dev", action, "worker"}} {
			if code, _, errs := runCLI(args...); code != 2 || !strings.Contains(errs, "context") {
				t.Errorf("%v: exit %d %s", args, code, errs)
			}
		}
	}
	if before != 2 || len(requests()) != before {
		t.Fatalf("requests %v", requests())
	}
}

func TestOnlySelectedReadCommandsAcceptContext(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	for _, cmd := range append(slices.Clone(readCommandNames), "agent") {
		args := []string{cmd, "--context", "demo/dev"}
		if cmd == "server" {
			args = append(args, "list")
		}
		if cmd == "logs" {
			args = append(args, "api")
		}
		code, _, errs := runCLI(args...)
		if slices.Contains([]string{"ps", "logs", "server"}, cmd) {
			if code != 1 || strings.Contains(errs, "unknown flag") {
				t.Errorf("%v: exit %d %s", args, code, errs)
			}
		} else if code != 2 || !strings.Contains(errs, "unknown flag --context") {
			t.Errorf("%v: exit %d %s", args, code, errs)
		}
	}
}

func TestContextLogsKeepFiltersAndFollow(t *testing.T) {
	for _, follow := range []bool{false, true} {
		want := url.Values{"tail": {"5"}, "grep": {"needle"}, "since": {"1h"}, "role": {"web"}, "replica": {"2"}}
		if follow {
			want.Set("follow", "1")
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/projects/demo/environments/dev/apps/api/logs" || !reflect.DeepEqual(r.URL.Query(), want) {
				t.Errorf("request %s, want %v", r.URL, want)
			}
			if follow {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "event: done\ndata: {\"complete\":true}\n\n")
			} else {
				fmt.Fprint(w, `[]`)
			}
		}))
		t.Setenv("KEDGR_CONFIG", ingressCLIConfig(t, srv.URL))
		args := []string{"logs", "api", "--context", "demo/dev", "--tail", "5", "--grep", "needle", "--since", "1h", "--role", "web", "--replica", "2"}
		if follow {
			args = append(args, "--follow")
		}
		code, _, errs := runCLI(args...)
		srv.Close()
		if code != 0 {
			t.Errorf("exit %d %s", code, errs)
		}
	}
}
