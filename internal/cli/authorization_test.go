package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/agentclient"
)

type authorizationRequest struct {
	method, path, authorization, body string
}

// authorizationAgent is a fake agent that answers every request with status, content type and body, and records the
// requests it gets.
func authorizationAgent(t *testing.T, status int, contentType, body string) (*httptest.Server, func() []authorizationRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []authorizationRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body) //nolint:errcheck // A short read shows up as a wrong recorded body.
		mu.Lock()
		requests = append(requests, authorizationRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(b)})
		mu.Unlock()
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body) //nolint:errcheck // The client observes a failed response write.
	}))
	t.Cleanup(server.Close)
	return server, func() []authorizationRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]authorizationRequest(nil), requests...)
	}
}

// authorizationManifest is a checkout whose dev overlay declares the environment protected.
func authorizationManifest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(ingressKedgrYML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kedgr.dev.yml"), []byte("protected: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func authorizationRun(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	t.Setenv(agentclient.EnvironmentEnv, "")
	var out, errs bytes.Buffer
	code = Run(args, &out, &errs)
	return code, out.String(), errs.String()
}

const authorizationAllowed = `{"decision":"allowed","reason":"","caller":{"scope":"deploy","agent":false}}`

func TestAuthorizationDeploySendsTheQuery(t *testing.T) {
	server, requests := authorizationAgent(t, 200, "application/json", authorizationAllowed)
	cfg, dir := ingressCLIConfig(t, server.URL), authorizationManifest(t)
	code, stdout, stderr := authorizationRun(t, "authorization", "deploy", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--allow-recreate")
	if code != 0 || stdout != "allowed\n" || stderr != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	want := []authorizationRequest{{"POST", "/v1/projects/demo/environments/dev/authorization", "Bearer test-token", `{"action":"deploy","allow_recreate":true,"manifest_protected":true}`}}
	if got := requests(); len(got) != 1 || got[0] != want[0] {
		t.Errorf("requests = %+v, want %+v", got, want)
	}
}

func TestAuthorizationDeployExitsZeroForEveryDecision(t *testing.T) {
	for _, tc := range []struct {
		body, human, json string
	}{
		{authorizationAllowed, "allowed", "{\n  \"decision\": \"allowed\",\n  \"reason\": \"\",\n  \"caller\": {\n    \"scope\": \"deploy\",\n    \"agent\": false\n  }\n}"},
		{`{"decision":"requires_approval","reason":"protected","caller":{"scope":"deploy","agent":true},"later":1}`,
			"requires approval: the environment is protected, so a person approves this agent token's deploy",
			"{\n  \"decision\": \"requires_approval\",\n  \"reason\": \"protected\",\n  \"caller\": {\n    \"scope\": \"deploy\",\n    \"agent\": true\n  }\n}"},
		{`{"decision":"denied","reason":"token","caller":{"scope":"read","agent":false}}`,
			"denied: this token cannot deploy here",
			"{\n  \"decision\": \"denied\",\n  \"reason\": \"token\",\n  \"caller\": {\n    \"scope\": \"read\",\n    \"agent\": false\n  }\n}"},
		{`{"decision":"denied","reason":"admin_option","caller":{"scope":"deploy","agent":true}}`,
			"denied: --adopt, --replace-existing and --allow-recreate need an admin token",
			"{\n  \"decision\": \"denied\",\n  \"reason\": \"admin_option\",\n  \"caller\": {\n    \"scope\": \"deploy\",\n    \"agent\": true\n  }\n}"},
	} {
		t.Run(tc.human, func(t *testing.T) {
			server, _ := authorizationAgent(t, 200, "application/json", tc.body)
			cfg, dir := ingressCLIConfig(t, server.URL), authorizationManifest(t)
			base := []string{"authorization", "deploy", "-e", "dev", "--config", cfg, "--manifest-dir", dir}
			if code, stdout, stderr := authorizationRun(t, base...); code != 0 || stdout != tc.human+"\n" || stderr != "" {
				t.Errorf("human: exit %d, stdout %q, stderr %q; want 0, %q", code, stdout, stderr, tc.human+"\n")
			}
			if code, stdout, stderr := authorizationRun(t, append(base, "--json")...); code != 0 || stdout != tc.json+"\n" || stderr != "" {
				t.Errorf("--json: exit %d, stdout %q, stderr %q; want 0, %q", code, stdout, stderr, tc.json+"\n")
			}
		})
	}
}

func TestAuthorizationDeployGivesNoDecisionWhenItCannotAsk(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		closed, json bool
		stderr       string // exact, when not empty
	}{
		{name: "closed server", closed: true, json: true},
		{name: "unauthorized", status: 401, body: `{"code":"unauthorized","message":"unauthorized"}`, stderr: "agent returned HTTP 401: unauthorized\n"},
		{name: "no route on an older agent", status: 404, body: `{"code":"not_found","message":"not found"}`, stderr: "agent returned HTTP 404: " + agentclient.OlderAgentMessage + "\n"},
		{name: "state unavailable", status: 503, body: `{"code":"state_unavailable","message":"state unavailable"}`, stderr: "agent returned HTTP 503: state unavailable\n"},
		{name: "unknown decision", status: 200, body: `{"decision":"maybe","reason":"","caller":{"scope":"deploy","agent":false}}`, stderr: "invalid agent response\n"},
		{name: "null reason", status: 200, body: `{"decision":"allowed","reason":null,"caller":{"scope":"deploy","agent":false}}`, stderr: "invalid agent response\n"},
		{name: "invalid UTF-8", status: 200, body: `{"decision":"allowed","reason":"","caller":{"scope":"deploy","agent":false},"x":"` + "\xff" + `"}`, stderr: "invalid agent response\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := authorizationAgent(t, tc.status, "application/json", tc.body)
			cfg, dir := ingressCLIConfig(t, server.URL), authorizationManifest(t)
			if tc.closed {
				server.Close()
			}
			args := []string{"authorization", "deploy", "-e", "dev", "--config", cfg, "--manifest-dir", dir}
			if tc.json {
				args = append(args, "--json")
			}
			code, stdout, stderr := authorizationRun(t, args...)
			if code != 1 {
				t.Errorf("exit %d, want 1", code)
			}
			if strings.Contains(stdout, "decision") || strings.Contains(stdout+stderr, "test-token") {
				t.Errorf("stdout %q, stderr %q: a decision or the token was printed", stdout, stderr)
			}
			if tc.closed {
				var reply struct{ Code string }
				dec := json.NewDecoder(strings.NewReader(stdout))
				if dec.Decode(&reply) != nil || reply.Code != "agent_connection_failed" || dec.More() {
					t.Errorf("stdout %q, want one agent_connection_failed object", stdout)
				}
				return
			}
			if stdout != "" || stderr != tc.stderr {
				t.Errorf("stdout %q, stderr %q; want empty, %q", stdout, stderr, tc.stderr)
			}
		})
	}
}

func TestAuthorizationDeployRepeatsNoRefusalText(t *testing.T) {
	echo := `{"action":"deploy","allow_recreate":true,"manifest_protected":true}`
	for _, tc := range []struct {
		status            int
		contentType, body string
		stderr            string
	}{
		{400, "application/json", `{"code":"bad_request","message":"{\"action\":\"deploy\",\"allow_recreate\":true,\"manifest_protected\":true}"}`, "agent returned HTTP 400\n"},
		{502, "text/plain", echo, "agent returned HTTP 502\n"},
		{400, "application/json", `{"code":"bad_request","message":"unsupported action"}`, "agent returned HTTP 400: unsupported action\n"},
		{401, "application/json", `{"code":"unauthorized","message":"unauthorized"}`, "agent returned HTTP 401: unauthorized\n"},
	} {
		t.Run(tc.stderr, func(t *testing.T) {
			server, _ := authorizationAgent(t, tc.status, tc.contentType, tc.body)
			cfg, dir := ingressCLIConfig(t, server.URL), authorizationManifest(t)
			code, stdout, stderr := authorizationRun(t, "authorization", "deploy", "-e", "dev", "--config", cfg, "--manifest-dir", dir, "--allow-recreate")
			if code != 1 || stdout != "" || stderr != tc.stderr {
				t.Errorf("exit %d, stdout %q, stderr %q; want 1, empty, %q", code, stdout, stderr, tc.stderr)
			}
			for _, secret := range []string{"allow_recreate", "manifest_protected", "test-token"} {
				if strings.Contains(stdout+stderr, secret) {
					t.Errorf("output repeats %s: %q %q", secret, stdout, stderr)
				}
			}
		})
	}
}

func TestAuthorizationDeployRefusesUsage(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		stderr string
	}{
		{[]string{"authorization"}, authorizationUsage},
		{[]string{"authorization", "rollback"}, authorizationUsage},
		{[]string{"authorization", "deploy", "web"}, authorizationUsage},
		{[]string{"authorization", "deploy", "--dry-run"}, "--dry-run is not a flag of authorization deploy\nusage: kedgr authorization deploy [flags]"},
		{[]string{"authorization", "deploy", "--", "--allow-recreate"}, "authorization accepts no arguments after --\nusage: kedgr authorization deploy [flags]"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			server, requests := authorizationAgent(t, 200, "application/json", authorizationAllowed)
			cfg, dir := ingressCLIConfig(t, server.URL), authorizationManifest(t)
			args := append(append([]string{}, tc.args[:min(2, len(tc.args))]...), "-e", "dev", "--config", cfg, "--manifest-dir", dir)
			args = append(args, tc.args[min(2, len(tc.args)):]...)
			code, stdout, stderr := authorizationRun(t, args...)
			if code != 2 || stdout != "" || stderr != tc.stderr+"\n" {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2, empty, %q", code, stdout, stderr, tc.stderr+"\n")
			}
			if got := requests(); len(got) != 0 {
				t.Errorf("requests = %+v, want none", got)
			}
		})
	}
}
