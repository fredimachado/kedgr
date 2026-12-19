package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/credstore/credtest"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	deployAgentIdentity = `{"scope":"deploy","agent":true}`
	personalIdentity    = `{"scope":"admin","agent":false}`
	wantReadOnly        = "kedgr mcp offers read tools only: "
)

func writeConfig(t *testing.T, url string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	body := fmt.Sprintf(`{"projects":{"demo":{"environments":{"dev":{"url":%q,"token_env":"KEDGR_MCP_TEST_TOKEN"}}}}}`, url)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunRefusesBadArguments(t *testing.T) {
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	good := writeConfig(t, "http://127.0.0.1:1")
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no environment", []string{"--config", good}, 2, "valid -e environment required"},
		{"bad environment", []string{"-e", "Dev!", "--config", good}, 2, "valid -e environment required"},
		{"unknown flag", []string{"-e", "dev", "--config", good, "--follow"}, 2, "unknown argument --follow"},
		{"missing value", []string{"-e", "dev", "--config"}, 2, "missing value for --config"},
		{"unknown environment", []string{"-e", "prod", "--config", good}, 1, "unknown environment"},
		{"missing config file", []string{"-e", "dev", "--config", filepath.Join(t.TempDir(), "none.json")}, 1, "no context for"},
	} {
		var out, errs bytes.Buffer
		if code := Run(t.Context(), tc.args, strings.NewReader(""), &out, &errs); code != tc.code || !strings.Contains(errs.String(), tc.want) || out.Len() != 0 || strings.Contains(errs.String(), testToken) {
			t.Errorf("%s: exit %d stdout %q stderr %q", tc.name, code, out.String(), errs.String())
		}
	}
	t.Setenv("KEDGR_MCP_TEST_TOKEN", "")
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"-e", "dev", "--config", good}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), "no token for demo/dev: its token variable is empty") {
		t.Errorf("empty token: exit %d %q", code, errs.String())
	}
}

func TestRunUsageRefusalsPrintUsage(t *testing.T) {
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Setenv(agentclient.EnvironmentEnv, "")
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	good := writeConfig(t, "http://127.0.0.1:1")
	t.Setenv(agentclient.ConfigEnv, good)
	const wantUsage = "usage: mcp -e ENV [--project NAME] [--config CONFIG] [--manifest-dir DIR]"
	for _, tc := range []struct {
		name    string
		args    []string
		refusal string
	}{
		{"missing value", []string{"-e"}, "missing value for -e"},
		{"invalid environment", []string{"-e", "INVALID"}, "valid -e environment required"},
		{"invalid project", []string{"-e", "dev", "--project", "INVALID"}, "valid --project required"},
		{"empty config", []string{"-e", "dev", "--config", ""}, "--config requires a file"},
		{"unknown flag", []string{"--unknown"}, "unknown argument --unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errs bytes.Buffer
			code := Run(t.Context(), tc.args, strings.NewReader(""), &out, &errs)
			if code != 2 || out.Len() != 0 {
				t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errs.String())
			}
			if !strings.Contains(errs.String(), tc.refusal) {
				t.Errorf("stderr %q missing refusal %q", errs.String(), tc.refusal)
			}
			if !strings.Contains(errs.String(), wantUsage) {
				t.Errorf("stderr %q missing usage line %q", errs.String(), wantUsage)
			}
		})
	}
}

func TestRunIgnoresKedgrEnv(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	t.Setenv(agentclient.EnvironmentEnv, "dev")
	good := writeConfig(t, "http://127.0.0.1:1")
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"--config", good}, strings.NewReader(""), &out, &errs); code != 2 || !strings.Contains(errs.String(), "valid -e environment required") || out.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errs.String())
	}
}

// isolatedUserConfig points the user configuration directory at a new directory for the rest of the test, clears
// KEDGR_CONFIG, and returns that directory as os.UserConfigDir reports it.
func isolatedUserConfig(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv(agentclient.ConfigEnv, "")
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HOME", home)
	t.Setenv("AppData", home)
	dir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunFindsTheDefaultConfigFile(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	dir := isolatedUserConfig(t)
	agent, u := newFakeAgent(t)
	agent.on("GET", "whoami", 200, deployAgentIdentity)
	b, err := os.ReadFile(writeConfig(t, u.String()))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "kedgr"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kedgr", "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"-e", "dev"}, strings.NewReader(""), &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs.String())
	}
}

func TestRunNamesTheMissingDefaultFile(t *testing.T) {
	dir := isolatedUserConfig(t)
	var out, errs bytes.Buffer
	want := filepath.Join(dir, "kedgr", "config.json")
	if code := Run(t.Context(), []string{"-e", "dev"}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), want) || out.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
}

// runMCPSession captures every stdout write, even if the SDK stops reading the pipe.
func runMCPSession(t *testing.T, args []string, exercise func(context.Context, *sdk.ClientSession)) (stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	watchdog, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var wire, errs bytes.Buffer
	var code int
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer outW.Close()
		code = Run(ctx, args, inR, io.MultiWriter(&wire, outW), &errs)
	}()
	defer func() {
		cancel()
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		<-done
	}()
	client := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "v1"}, nil)
	cs, err := client.Connect(watchdog, &sdk.IOTransport{Reader: outR, Writer: inW}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()
	exercise(watchdog, cs)
	if err := inW.Close(); err != nil {
		t.Fatalf("close MCP stdin: %v", err)
	}
	select {
	case <-done:
	case <-watchdog.Done():
		t.Fatal("MCP did not exit when stdin closed")
	}
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs.String())
	}
	return wire.String(), errs.String()
}

func requireRunResources(t *testing.T, ctx context.Context, cs *sdk.ClientSession) {
	t.Helper()
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "list_resources", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("list_resources: %v", err)
	}
	if res.IsError || !strings.Contains(text(t, res), "api") {
		t.Fatalf("list_resources: %v %q", res.IsError, text(t, res))
	}
}

func requireRunRequests(t *testing.T, agent *fakeAgent, paths ...string) {
	t.Helper()
	got := agent.requests()
	if len(got) != len(paths) {
		t.Errorf("got %d agent requests, want %d", len(got), len(paths))
	}
	for i, path := range paths[:min(len(got), len(paths))] {
		req := got[i]
		if req.Method != http.MethodGet || req.Path != path || req.Auth != "Bearer "+testToken {
			t.Errorf("request %d = %s %s, bearer matches = %t, want GET %s with the bearer", i+1, req.Method, req.Path, req.Auth == "Bearer "+testToken, path)
		}
	}
}

func requireRunFrames(t *testing.T, stdout, stderr string) {
	t.Helper()
	if strings.Contains(stdout, testToken) || strings.Contains(stderr, testToken) {
		t.Fatal("the token was printed")
	}
	lines, complete := strings.CutSuffix(stdout, "\n")
	if !complete {
		t.Fatal("stdout did not end with a complete protocol line")
	}
	for _, line := range strings.Split(lines, "\n") {
		var frame struct {
			JSONRPC string `json:"jsonrpc"`
		}
		if json.Unmarshal([]byte(line), &frame) != nil || frame.JSONRPC != "2.0" {
			t.Errorf("stdout has a line that is not a protocol frame: %q", line)
		}
	}
}

func TestRunServesOnlyProtocolOnStdout(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	agent, u := newFakeAgent(t)
	agent.on("GET", "whoami", 200, deployAgentIdentity)
	agent.on("GET", "apps", 200, `[{"ref":{"kind":"image","name":"api"}}]`)
	config := writeConfig(t, u.String())
	stdout, stderr := runMCPSession(t, []string{"-e", "dev", "--config", config, "--manifest-dir", manifestDir(t)}, func(ctx context.Context, cs *sdk.ClientSession) {
		requireRunResources(t, ctx, cs)
	})
	requireRunFrames(t, stdout, stderr)
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	requireRunRequests(t, agent, base+"whoami", base+"apps")
}

func TestRunOffersTheWriteToolOnlyToAnAgentTokenThatMayChange(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	for _, tc := range []struct {
		name, body string
		status     int
		writes     bool
		reason     string
	}{
		{"deploy agent", deployAgentIdentity, 200, true, ""},
		{"admin agent", `{"scope":"admin","agent":true}`, 200, true, ""},
		{"personal admin", personalIdentity, 200, false, "the token is not an agent token, so the agent would not hold its changes for approval; give kedgr mcp a token made with kedgr token create --agent"},
		{"read agent", `{"scope":"read","agent":true}`, 200, false, "the agent token has the read scope; execute_resource_command needs deploy or admin"},
		{"old agent", `{"code":"not_found","message":"not found"}`, 404, false, "the agent cannot describe the token; it may run an older release (upgrade it with kedgr setup)"},
		{"server failure", `{"message":"` + testToken + `"}`, 500, false, "cannot verify the token: agent returned HTTP 500"},
		{"malformed identity", `{"scope":"deploy","agent":"yes"}`, 200, false, "cannot verify the token: invalid agent response"},
		{"mixed-case identity", `{"scope":"deploy","agent":true,"Agent":false}`, 200, false, "cannot verify the token: invalid agent response"},
		{"invalid UTF-8", `{"scope":"deploy","agent":true,"x":"` + "\xff" + `"}`, 200, false, "cannot verify the token: invalid agent response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent, u := newFakeAgent(t)
			agent.on("GET", "whoami", tc.status, tc.body)
			agent.on("GET", "apps", 200, `[{"ref":{"kind":"image","name":"api"}}]`)
			paths := []string{base + "whoami"}
			if tc.status == http.StatusNotFound {
				const legacy = "/v1/environments/dev/agent"
				agent.routes["GET "+legacy] = func(request) reply { return reply{Status: http.StatusNotFound} }
				paths = append(paths, legacy)
			}
			paths = append(paths, base+"apps")
			config := writeConfig(t, u.String())
			stdout, stderr := runMCPSession(t, []string{"-e", "dev", "--config", config, "--manifest-dir", t.TempDir()}, func(ctx context.Context, cs *sdk.ClientSession) {
				list, err := cs.ListTools(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				writes := false
				for _, tool := range list.Tools {
					if tool.Name == "execute_resource_command" {
						writes = true
					}
				}
				if writes != tc.writes {
					t.Errorf("write tool listed = %t, want %t", writes, tc.writes)
				}
				requireRunResources(t, ctx, cs)
			})
			requireRunFrames(t, stdout, stderr)
			want := ""
			if tc.reason != "" {
				want = wantReadOnly + tc.reason + "\n"
			}
			if stderr != want {
				t.Errorf("stderr = %q, want %q", stderr, want)
			}
			requireRunRequests(t, agent, paths...)
		})
	}
}

func TestRunWithAPersonalTokenSubmitsNothing(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	agent, u := newFakeAgent(t)
	agent.on("GET", "whoami", 200, personalIdentity)
	agent.on("POST", "deploys", 403, `{"code":"forbidden","message":"forbidden"}`)
	config := writeConfig(t, u.String())
	runMCPSession(t, []string{"-e", "dev", "--config", config, "--manifest-dir", manifestDir(t)}, func(ctx context.Context, cs *sdk.ClientSession) {
		_, err := cs.CallTool(ctx, &sdk.CallToolParams{
			Name:      "execute_resource_command",
			Arguments: map[string]any{"command": "deploy", "resource_name": "api", "version": "v1"},
		})
		var rpc *jsonrpc.Error
		if !errors.As(err, &rpc) || rpc.Code != jsonrpc.CodeInvalidParams || !strings.Contains(rpc.Message, "unknown tool") {
			t.Errorf("calling execute_resource_command returned %v, want invalid params with unknown tool", err)
		}
	})
	requireRunRequests(t, agent, base+"whoami")
}

func TestRunStopsOnContextCancellation(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	config := writeConfig(t, "http://127.0.0.1:1")
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		var errs bytes.Buffer
		done := make(chan struct{})
		var code int
		go func() {
			defer close(done)
			code = Run(ctx, []string{"-e", "dev", "--config", config}, inR, outW, &errs)
		}()
		defer func() { cancel(); inW.Close(); outR.Close(); <-done }()
		client := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "v1"}, nil)
		setupCtx, stop := context.WithTimeout(t.Context(), time.Minute)
		defer stop()
		cs, err := client.Connect(setupCtx, &sdk.IOTransport{Reader: outR, Writer: inW}, nil)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { inW.Close(); outR.Close(); cs.Close() }()
		cancel()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("MCP stayed open with stdin held open after cancellation")
		}
		line, ends := strings.CutSuffix(errs.String(), "\n")
		if code != 0 || !ends || strings.Contains(line, "\n") || !strings.HasPrefix(line, wantReadOnly+"cannot verify the token: agent connection failed at 127.0.0.1:1: ") {
			t.Fatalf("exit=%d stderr=%q", code, errs.String())
		}
	})
}

func TestRunLooksForTheProjectInTheManifestDirectory(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", testToken)
	good := writeConfig(t, "http://127.0.0.1:1")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: other\nnetwork: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"-e", "dev", "--config", good, "--manifest-dir", dir}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), "no environment dev for project other in the CLI configuration") || out.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
}

func TestRunNeverUsesTheStoredToken(t *testing.T) {
	t.Setenv("KEDGR_MCP_TEST_TOKEN", "")
	s := credtest.NewMemory()
	_ = s.Set(agentclient.StoreKey("demo", "dev", agentclient.Environment{URL: "http://127.0.0.1:1", TokenEnv: "KEDGR_MCP_TEST_TOKEN"}), "admin")
	before := s.Calls()
	old := agentclient.TokenStore
	agentclient.TokenStore = s
	t.Cleanup(func() { agentclient.TokenStore = old })
	var out, errs bytes.Buffer
	code := Run(t.Context(), []string{"-e", "dev", "--config", writeConfig(t, "http://127.0.0.1:1")}, strings.NewReader(""), &out, &errs)
	want := "no token for demo/dev: its token variable is empty (kedgr context list names it)\nkedgr mcp reads the token variable only: give it an agent token made with kedgr token create --agent\n"
	if code != 1 || errs.String() != want || s.Calls() != before {
		t.Fatalf("exit %d stderr %q store calls %d", code, errs.String(), s.Calls()-before)
	}
}
