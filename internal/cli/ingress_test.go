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
	"reflect"
	"strings"
	"testing"
)

// ingressKedgrYML is a minimal manifest with managed ingress and one hostname.
const ingressKedgrYML = `project: demo
network: demo
ingress:
  cloudflare:
    account_id: acct
    api_token_secret: CF_TOKEN
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: ghcr.io/acme/api
    roles:
      web:
        port: 8080
        hostnames:
          - api.example.com
`

// ingressCLIConfig writes a CLI config that points dev at url, and sets the token it names.
func ingressCLIConfig(t *testing.T, url string) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_TEST_TOKEN"}}}}}`, url)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_TEST_TOKEN", "test-token")
	return cfg
}

func TestIngressApplySendsManifestAndReplaceFlag(t *testing.T) {
	var got string
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("bad request %s", r.Method)
		}
		path, got = r.URL.Path, string(body)
		fmt.Fprint(w, `{"create_tunnel":true}`)
	}))
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(ingressKedgrYML), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := Run([]string{"ingress", "apply", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--dry-run", "--replace-existing"}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if path != "/v1/projects/demo/environments/dev/ingress/apply" {
		t.Fatalf("path %s", path)
	}
	for _, want := range []string{`"replace_existing":true`, `"dry_run":true`, `"project":"demo"`, `"hostnames":["api.example.com"]`} {
		if !strings.Contains(got, want) {
			t.Fatalf("body lacks %s: %s", want, got)
		}
	}
	if code := Run([]string{"ingress", "apply", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--dry-run"}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if strings.Contains(got, "replace_existing") {
		t.Fatalf("flag sent without --replace-existing: %s", got)
	}
}

func TestIngressApplyPrintsItsNotes(t *testing.T) {
	const note = "app blog is skipped: service web has no running container on the shared network"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/ingress/apply":
			w.WriteHeader(202)
			fmt.Fprint(w, `{"operation_id":"op1","events_url":"/v1/projects/demo/environments/dev/operations/op1/events"}`)
		case "/v1/projects/demo/environments/dev/operations/op1/events":
			fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: step\ndata: {\"step\":\""+note+"\"}\n\nid: 3\nevent: succeeded\ndata: {}\n\n")
		case "/v1/projects/demo/environments/dev/operations/op1":
			fmt.Fprint(w, `{"state":"succeeded"}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(ingressKedgrYML), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := Run([]string{"ingress", "apply", "-e", "dev", "--config", cfg, "--manifest-dir", dir}, &out, &errs); code != 0 || !strings.Contains(out.String(), note) {
		t.Fatalf("exit %d: %s\noutput lacks %q:\n%s", code, errs.String(), note, out.String())
	}
}

func TestIngressStatusGetsStatusEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/projects/demo/environments/dev/ingress/status" {
			t.Errorf("bad request %s %s", r.Method, r.URL.Path)
		}
		fmt.Fprint(w, `{"configured":false,"routes":[]}`)
	}))
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"ingress", "status", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
}

// A connector whose health could not be read is a problem line beside the rest of the status, and does not fail the command.
func TestIngressStatusPrintsUncheckedConnector(t *testing.T) {
	const problem = "role connector: the health of some connector replicas could not be checked"
	const body = `{"configured":true,"tunnel":{"name":"tun","id":"id","status":"healthy","connections":2},"cloudflare":"available",` +
		`"connector":[{"role":"connector","service":"svc","running":1,"desired":2}],` +
		`"routes":[{"hostname":"api.example.com","app":"api","role":"web","target":"http://api:80","dns":"managed"}],` +
		`"problems":["` + problem + `"],"access_session":"168h","global_session":"24h","global_session_shorter":true}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"ingress", "status", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	for _, line := range []string{"problems: \n  - " + problem + "\n", "running: 1\n", "desired: 2\n", "hostname: api.example.com\n", "Global login lasts 24h."} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("text lacks %q:\n%s", line, out.String())
		}
	}
	out.Reset()
	if code := Run([]string{"ingress", "status", "-e", "dev", "--config", cfg, "--json"}, &out, &errs); code != 0 {
		t.Fatalf("json exit %d: %s", code, errs.String())
	}
	var got, want any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("json %q: %v", out.String(), err)
	}
	if err := json.Unmarshal([]byte(body), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("json %s, want the agent's %s", out.String(), body)
	}
}

func TestIngressRejectsUnknownSubcommand(t *testing.T) {
	cfg := ingressCLIConfig(t, "http://127.0.0.1:9")
	for _, args := range [][]string{{"ingress", "bogus"}, {"ingress"}, {"ingress", "apply", "status"}} {
		var out, errs bytes.Buffer
		full := append(append([]string{}, args...), "-e", "dev", "--config", cfg)
		if code := Run(full, &out, &errs); code != 2 {
			t.Fatalf("%v: exit %d: %s", args, code, errs.String())
		}
	}
}

// TestIngressStatusAccessSessions renders the Access sessions of ingress status. Text adds a note when the account's
// global login ends before the application session; JSON carries the agent's fields as they are, without the note.
func TestIngressStatusAccessSessions(t *testing.T) {
	const note = "Global login lasts 24h. Opening another protected app may require a new login before the 168h application session ends.\n"
	route := `"routes":[{"hostname":"api.example.com","app":"api","role":"web","access":"family","access_session":"168h"}]`
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	cfg := ingressCLIConfig(t, srv.URL)
	for _, tc := range []struct {
		name, body string
		lines      []string
		note       bool
	}{
		{"shorter", `{"configured":true,` + route + `,"access_session":"168h","global_session":"24h","global_session_shorter":true}`,
			[]string{"access_session: 168h\n", "global_session: 24h\n", "  access: family\n", "  access_session: 168h\n"}, true},
		{"equal", `{"configured":true,` + route + `,"access_session":"24h","global_session":"24h"}`,
			[]string{"access_session: 24h\n", "global_session: 24h\n"}, false},
		{"global longer", `{"configured":true,` + route + `,"access_session":"1h","global_session":"24h"}`,
			[]string{"access_session: 1h\n", "global_session: 24h\n"}, false},
		{"immediate", `{"configured":true,` + route + `,"access_session":"0s","global_session":"24h"}`,
			[]string{"access_session: 0s\n", "global_session: 24h\n"}, false},
		{"unavailable", `{"configured":true,` + route + `,"access_session":"168h","global_session":"unavailable"}`,
			[]string{"access_session: 168h\n", "global_session: unavailable\n"}, false},
		{"public only", `{"configured":true,"routes":[{"hostname":"api.example.com","app":"api","role":"web"}]}`, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body = tc.body
			var out, errs bytes.Buffer
			if code := Run([]string{"ingress", "status", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 {
				t.Fatalf("exit %d: %s", code, errs.String())
			}
			text := out.String()
			for _, line := range tc.lines {
				if !strings.Contains(text, line) {
					t.Errorf("text lacks %q:\n%s", line, text)
				}
			}
			if got := strings.Contains(text, "Global login"); got != tc.note || tc.note && !strings.HasSuffix(text, note) {
				t.Errorf("note %v, want %v:\n%s", got, tc.note, text)
			}
			if tc.lines == nil && strings.Contains(text, "session") {
				t.Errorf("public-only status shows a session:\n%s", text)
			}
			out.Reset()
			if code := Run([]string{"ingress", "status", "-e", "dev", "--config", cfg, "--json"}, &out, &errs); code != 0 {
				t.Fatalf("json exit %d: %s", code, errs.String())
			}
			var got, want any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("json %q: %v", out.String(), err)
			}
			if err := json.Unmarshal([]byte(tc.body), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) || strings.Contains(out.String(), "Global login") {
				t.Errorf("json %s, want the agent's %s", out.String(), tc.body)
			}
		})
	}
}
