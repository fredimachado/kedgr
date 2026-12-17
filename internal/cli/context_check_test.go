package cli

import (
	"bytes"
	"errors"
	"fmt"
	"kedgr/internal/agentclient"
	"kedgr/internal/credstore/credtest"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestContextListCheckReadsEachStoredTokenOnce(t *testing.T) {
	var auth []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		if strings.HasSuffix(r.URL.Path, "/cluster/environments") {
			if r.Header.Get("Authorization") == "Bearer stored-shop" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `["shop/prod","todo/prod"]`)
			return
		}
		parts := strings.Split(r.URL.Path, "/")
		fmt.Fprintf(w, `{"project":%q,"environment":%q}`, parts[3], parts[5])
	}))
	defer server.Close()
	config := filepath.Join(t.TempDir(), "config.json")
	data := fmt.Sprintf(`{"projects":{"shop":{"environments":{"prod":{"url":%q,"token_env":"SHOP_TOKEN"}}},"todo":{"environments":{"prod":{"url":%q,"token_env":"TODO_TOKEN"}}}}}`, server.URL, server.URL)
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	store := credtest.NewMemory()
	for _, pair := range []struct{ project, variable, token string }{{"shop", "SHOP_TOKEN", "stored-shop"}, {"todo", "TODO_TOKEN", "stored-todo"}} {
		if err := store.Set(agentclient.StoreKey(pair.project, "prod", agentclient.Environment{URL: server.URL, TokenEnv: pair.variable}), pair.token); err != nil {
			t.Fatal(err)
		}
	}
	old := agentclient.TokenStore
	agentclient.TokenStore = store
	t.Cleanup(func() { agentclient.TokenStore = old })
	t.Setenv("SHOP_TOKEN", "")
	for _, tree := range []bool{false, true} {
		for _, tc := range []struct{ envToken, todoBearer string }{{"", "Bearer stored-todo"}, {"env-todo", "Bearer env-todo"}} {
			t.Setenv("TODO_TOKEN", tc.envToken)
			auth = nil
			before := store.Calls()
			var out, errs bytes.Buffer
			args := []string{"context", "list", "--check", "--config", config}
			wantAuth := []string{"Bearer stored-shop", tc.todoBearer}
			if tree {
				args = append(args, "--tree")
				wantAuth = append(wantAuth, "Bearer stored-shop", tc.todoBearer)
			}
			code := Run(args, &out, &errs)
			if code != 0 || store.Calls()-before != 2 || !slices.Equal(auth, wantAuth) {
				t.Errorf("code %d out %q err %q calls %d auth %v", code, out.String(), errs.String(), store.Calls()-before, auth)
			}
		}
	}

}

func TestContextListCheckUsesEachEntriesOwnTarget(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path+" "+r.Header.Get("Authorization"))
		if strings.Contains(r.URL.Path, "/shop/") {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"project":"todo","environment":"prod","version":"v0.8.0"}`)
	}))
	defer server.Close()
	config := filepath.Join(t.TempDir(), "config.json")
	data := fmt.Sprintf(`{"projects":{"shop":{"environments":{"prod":{"url":%q,"token_env":"SHOP_TOKEN"}}},"todo":{"environments":{"prod":{"url":%q,"token_env":"TODO_TOKEN"}}}}}`, server.URL, server.URL)
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHOP_TOKEN", "shop-token")
	t.Setenv("TODO_TOKEN", "todo-token")
	for _, json := range []bool{false, true} {
		requests = nil
		args := []string{"context", "list", "--check", "--config", config}
		if json {
			args = append(args, "--json")
		}
		var out, errs bytes.Buffer
		code := Run(args, &out, &errs)
		if code != 1 || !strings.Contains(out.String(), "401") || !strings.Contains(out.String(), "answers") || len(requests) != 2 || requests[0] != "/v1/projects/shop/environments/prod/agent Bearer shop-token" || requests[1] != "/v1/projects/todo/environments/prod/agent Bearer todo-token" {
			t.Fatalf("code %d out %q err %q requests %v", code, out.String(), errs.String(), requests)
		}
	}
}

type contextCheckTransport struct{ next http.RoundTripper }

func (t contextCheckTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == "127.0.0.1:1" {
		return nil, errors.New("transport-private-sentinel")
	}
	return t.next.RoundTrip(r)
}

func TestContextListCheckUsesFixedReasons(t *testing.T) {
	oldClient := contextCheckClient
	contextCheckClient = func() *http.Client {
		c := agentclient.NewHTTPClient()
		c.Transport = contextCheckTransport{next: c.Transport}
		return c
	}
	t.Cleanup(func() { contextCheckClient = oldClient })
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(401)
		fmt.Fprint(w, "private-sentinel")
	}))
	defer server.Close()
	config := filepath.Join(t.TempDir(), "config.json")
	data := fmt.Sprintf(`{"projects":{"a":{"environments":{"prod":{"url":"http://user:password@host","token_env":"BAD_TOKEN"}}},"b":{"environments":{"prod":{"url":%q,"token_env":"MISSING_TOKEN"}}},"c":{"environments":{"prod":{"url":%q,"token_env":"PRESENT_TOKEN"}}},"d":{"environments":{"prod":{"url":"http://127.0.0.1:1","token_env":"PRESENT_TOKEN"}}}}}`, server.URL, server.URL)
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MISSING_TOKEN", "")
	t.Setenv("PRESENT_TOKEN", "token-sentinel")
	for _, json := range []bool{false, true} {
		requests = 0
		args := []string{"context", "list", "--check", "--config", config}
		if json {
			args = append(args, "--json")
		}
		var out, errs bytes.Buffer
		code := Run(args, &out, &errs)
		display := out.String()
		if json {
			display = strings.ReplaceAll(strings.ReplaceAll(display, `\u003c`, "<"), `\u003e`, ">")
		}
		if code != 1 || requests != 1 || !strings.Contains(display, "<invalid URL>") || !strings.Contains(out.String(), "invalid context") || !strings.Contains(out.String(), "no token") || !strings.Contains(out.String(), "401") || !strings.Contains(out.String(), "connection") || strings.Contains(out.String()+errs.String(), "password") || strings.Contains(out.String()+errs.String(), "private-sentinel") || strings.Contains(out.String()+errs.String(), "token-sentinel") {
			t.Fatalf("code %d out %q err %q requests %d", code, out.String(), errs.String(), requests)
		}
	}
}
