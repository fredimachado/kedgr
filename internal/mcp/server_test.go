package mcp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/dialtest"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const testToken = "bty.dev.0123456789abcdef-sentinel"

const imageManifest = `project: demo
network: demo
apps:
  api:
    kind: image
    image: alpine
    roles:
      web: {}
`

// request is one request the fake agent received.
type request struct {
	Method, Path, Query, Auth string
	RawBody                   string
	Body                      map[string]any
}

// reply is what the fake agent answers.
type reply struct {
	Status int
	Header map[string]string
	Body   string
}

// fakeAgent is an httptest agent that records every request and answers from a table keyed "METHOD path".
type fakeAgent struct {
	t      *testing.T
	mu     sync.Mutex
	calls  []request
	routes map[string]func(r request) reply
}

const base = "/v1/projects/demo/environments/dev/"

func newFakeAgent(t *testing.T) (*fakeAgent, *url.URL) {
	t.Helper()
	f := &fakeAgent{t: t, routes: map[string]func(r request) reply{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		req := request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization"), RawBody: string(raw)}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &req.Body); err != nil {
				t.Errorf("request body is not JSON: %q", raw)
			}
		}
		f.mu.Lock()
		f.calls = append(f.calls, req)
		route, ok := f.routes[r.Method+" "+r.URL.Path]
		f.mu.Unlock()
		if !ok {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.Error(w, `{"code":"not_found","message":"no such route"}`, 404)
			return
		}
		rep := route(req)
		for k, v := range rep.Header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(rep.Status)
		io.WriteString(w, rep.Body)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return f, u
}

// on registers a fixed answer.
func (f *fakeAgent) on(method, path string, status int, body string) {
	f.routes[method+" "+base+path] = func(request) reply { return reply{Status: status, Body: body} }
}

func (f *fakeAgent) onFunc(method, path string, fn func(r request) reply) {
	f.routes[method+" "+base+path] = fn
}

func (f *fakeAgent) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]request(nil), f.calls...)
}

func (f *fakeAgent) only(t *testing.T) request {
	t.Helper()
	got := f.requests()
	if len(got) != 1 {
		t.Fatalf("want one agent request, got %+v", got)
	}
	return got[0]
}

func testConfig(u *url.URL, dir string) Config {
	return Config{
		Target:       &agentclient.Target{Project: "demo", Env: "dev", Base: u, Prefix: base, Token: testToken},
		ManifestDir:  dir,
		Version:      "test",
		Writes:       true,
		PollInterval: 2 * time.Millisecond,
	}
}

// connect runs the server in process and returns a client session.
func connect(t *testing.T, cfg Config) *sdk.ClientSession {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st, ct := sdk.NewInMemoryTransports()
	server := NewServer(cfg)
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "v1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close(); ss.Wait() })
	return cs
}

func call(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) *sdk.CallToolResult {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	return res
}

func text(t *testing.T, res *sdk.CallToolResult) string {
	t.Helper()
	var b strings.Builder
	for _, c := range res.Content {
		tc, ok := c.(*sdk.TextContent)
		if !ok {
			t.Fatalf("content is %T", c)
		}
		b.WriteString(tc.Text)
		b.WriteString("\n")
	}
	return b.String()
}

func structured(t *testing.T, res *sdk.CallToolResult) map[string]any {
	t.Helper()
	m, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("structured content is %T: %v", res.StructuredContent, res.StructuredContent)
	}
	return m
}

func okResult(t *testing.T, res *sdk.CallToolResult) *sdk.CallToolResult {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool error: %s", text(t, res))
	}
	return res
}

func manifestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(imageManifest), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestToolsListIsExactlyTheToolSet(t *testing.T) {
	_, u := newFakeAgent(t)
	cs := connect(t, testConfig(u, t.TempDir()))
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		if tool.Description == "" {
			t.Errorf("%s has no description", tool.Name)
		}
		if tool.Annotations == nil {
			t.Errorf("%s has no annotations", tool.Name)
			continue
		}
		if readOnly := tool.Name != "execute_resource_command"; tool.Annotations.ReadOnlyHint != readOnly {
			t.Errorf("%s: ReadOnlyHint is %v", tool.Name, tool.Annotations.ReadOnlyHint)
		}
	}
	sort.Strings(names)
	want := []string{"describe_resource", "doctor", "execute_resource_command", "get_deploy_diagnostics", "get_stats", "list_approvals", "list_backups", "list_console_logs", "list_deploys", "list_resources", "list_servers", "wait_for_resources"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("tools %v", names)
	}
	for _, tool := range list.Tools {
		if tool.Name == "execute_resource_command" {
			if !strings.Contains(tool.Description, "held for approval") || !strings.Contains(tool.Description, "protected") {
				t.Errorf("execute_resource_command does not explain the approval: %q", tool.Description)
			}
			if tool.Annotations.DestructiveHint == nil || !*tool.Annotations.DestructiveHint {
				t.Error("execute_resource_command is not marked destructive")
			}
		}
	}
}

func TestTheZeroConfigOffersOnlyReadTools(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on(http.MethodPost, "restart", http.StatusForbidden, `{"code":"forbidden","message":"forbidden"}`)
	cfg := testConfig(u, t.TempDir())
	cfg.Writes = false
	cs := connect(t, cfg)
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	want := []string{"describe_resource", "doctor", "get_deploy_diagnostics", "get_stats", "list_approvals", "list_backups", "list_console_logs", "list_deploys", "list_resources", "list_servers", "wait_for_resources"}
	if !slices.Equal(names, want) {
		t.Errorf("tools %v, want %v", names, want)
	}
	_, err = cs.CallTool(t.Context(), &sdk.CallToolParams{
		Name:      "execute_resource_command",
		Arguments: map[string]any{"command": "restart", "resource_name": "web"},
	})
	var rpc *jsonrpc.Error
	if !errors.As(err, &rpc) || rpc.Code != jsonrpc.CodeInvalidParams || !strings.Contains(rpc.Message, "unknown tool") {
		t.Errorf("calling execute_resource_command returned %v, want invalid params with unknown tool", err)
	}
	if got := agent.requests(); len(got) != 0 {
		t.Errorf("the read-only server sent %d agent requests, want zero", len(got))
	}
}

func TestReadToolsMapToTheAgentRoutes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tool  string
		args  map[string]any
		path  string
		query string
		body  string
		key   string // the key the agent's array is wrapped in; empty when the agent's object is passed on
	}{
		{"ps", "list_resources", nil, "apps", "", `[{"ref":{"kind":"image","name":"api"}}]`, "resources"},
		{"servers", "list_servers", nil, "servers", "", `[{"name":"pg","role":"manager","state":"ready","availability":"active","node":"agent","tasks":1}]`, "servers"},
		{"describe", "describe_resource", map[string]any{"resource_name": "api"}, "apps/api", "", `{"name":"api","roles":[]}`, ""},
		{"describe qualified", "describe_resource", map[string]any{"resource_name": "compose:db"}, "apps/compose:db", "", `{"name":"db"}`, ""},
		{"history", "list_deploys", map[string]any{"resource_name": "api"}, "history/api", "", `[{"operation_id":"op1","state":"failed","reason":"task failed"}]`, "deploys"},
		{"diagnostics", "get_deploy_diagnostics", map[string]any{"operation_id": "op1"}, "operations/op1/diagnostics", "", `{"operation_id":"op1","reason":"x","diagnostics":[]}`, ""},
		{"backups", "list_backups", nil, "backups", "", `[{"backup":"main-db"}]`, "backups"},
		{"backups of one", "list_backups", map[string]any{"backup_name": "main-db"}, "backups", "backup=main-db", `[]`, "backups"},
		{"approvals", "list_approvals", nil, "approvals", "", `[{"id":"a1","status":"pending"}]`, "approvals"},
		{"doctor", "doctor", nil, "doctor", "", `{"checks":[{"name":"host","ok":true,"critical":true}]}`, ""},
		{"wait", "wait_for_resources", map[string]any{"resource_name": "api"}, "wait/api", "healthy=true", `{"status":"healthy"}`, ""},
		{"wait with role and timeout", "wait_for_resources", map[string]any{"resource_name": "api", "role": "web", "timeout": "90s"}, "wait/api", "healthy=true&role=web&timeout=90s", `{"status":"healthy"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent, u := newFakeAgent(t)
			agent.on("GET", tc.path, 200, tc.body)
			res := okResult(t, call(t, connect(t, testConfig(u, t.TempDir())), tc.tool, tc.args))
			req := agent.only(t)
			if req.Method != "GET" || req.Path != base+tc.path || req.Query != tc.query || req.Auth != "Bearer "+testToken {
				t.Fatalf("agent request %+v", req)
			}
			got := structured(t, res)
			var want any
			if err := json.Unmarshal([]byte(tc.body), &want); err != nil {
				t.Fatal(err)
			}
			if tc.key != "" {
				want = map[string]any{tc.key: want}
			}
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(want)
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("structured content %s, want %s", gotJSON, wantJSON)
			}
			if strings.TrimSpace(text(t, res)) == "" {
				t.Fatal("no text summary")
			}
		})
	}
}

func TestListConsoleLogsReturnsLinesAndBoundsTheTail(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("GET", "apps/api/logs", 200, `[{"role":"web","replica":"1","timestamp":"2026-01-02T03:04:05Z","stream":"stdout","message":"listening on :8080"},{"role":"web","replica":"1","timestamp":"2026-01-02T03:04:06Z","stream":"stderr","message":"boom"}]`)
	cs := connect(t, testConfig(u, t.TempDir()))

	res := okResult(t, call(t, cs, "list_console_logs", map[string]any{"resource_name": "api"}))
	req := agent.only(t)
	if req.Query != "tail=200" {
		t.Fatalf("default tail: %q", req.Query)
	}
	if out := text(t, res); !strings.Contains(out, "listening on :8080") || !strings.Contains(out, "boom") || !strings.Contains(out, "2026-01-02T03:04:05Z") {
		t.Fatalf("log lines missing from %q", out)
	}
	if records, ok := structured(t, res)["records"].([]any); !ok || len(records) != 2 {
		t.Fatalf("structured records: %v", res.StructuredContent)
	}

	okResult(t, call(t, cs, "list_console_logs", map[string]any{"resource_name": "api", "tail": 1000, "since": "10m", "grep": "err.*", "role": "web"}))
	q, _ := url.ParseQuery(agent.requests()[1].Query)
	if q.Get("tail") != "1000" || q.Get("since") != "10m" || q.Get("grep") != "err.*" || q.Get("role") != "web" || q.Get("follow") != "" {
		t.Fatalf("query %v", q)
	}

	for _, tail := range []int{1001, -1} {
		res := call(t, cs, "list_console_logs", map[string]any{"resource_name": "api", "tail": tail})
		if !res.IsError || !strings.Contains(text(t, res), "tail") {
			t.Fatalf("tail %d: %v %q", tail, res.IsError, text(t, res))
		}
	}
	if n := len(agent.requests()); n != 2 {
		t.Fatalf("an out-of-range tail reached the agent: %d requests", n)
	}
}

func TestGetStatsCombinesStatsAndDisk(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("GET", "stats", 200, `{"cpu":12.5}`)
	agent.on("GET", "df", 200, `{"host_status":"available"}`)
	res := okResult(t, call(t, connect(t, testConfig(u, t.TempDir())), "get_stats", nil))
	got := structured(t, res)
	if got["stats"].(map[string]any)["cpu"] != 12.5 || got["df"].(map[string]any)["host_status"] != "available" {
		t.Fatalf("combined %v", got)
	}
	agent.on("GET", "df", 503, `{"code":"x","message":"disk unavailable"}`)
	if res := call(t, connect(t, testConfig(u, t.TempDir())), "get_stats", nil); !res.IsError || !strings.Contains(text(t, res), "disk unavailable") {
		t.Fatalf("df failure: %v %q", res.IsError, text(t, res))
	}
}

func TestWaitTimeoutIsBounded(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("GET", "wait/api", 200, `{"status":"healthy"}`)
	cs := connect(t, testConfig(u, t.TempDir()))
	for _, timeout := range []string{"10m1s", "0s", "-5s", "soon"} {
		if res := call(t, cs, "wait_for_resources", map[string]any{"resource_name": "api", "timeout": timeout}); !res.IsError {
			t.Errorf("timeout %q accepted", timeout)
		}
	}
	if len(agent.requests()) != 0 {
		t.Fatal("a bad timeout reached the agent")
	}
	okResult(t, call(t, cs, "wait_for_resources", map[string]any{"resource_name": "api", "timeout": "10m"}))
	if q := agent.only(t).Query; q != "healthy=true&timeout=10m" {
		t.Fatalf("query %q", q)
	}
}

func TestAgentRefusalIsAToolErrorWithItsMessage(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("GET", "operations/op1/diagnostics", 403, `{"code":"forbidden","message":"token scope read cannot read diagnostics"}`)
	agent.on("GET", "apps/dup", 409, `{"code":"conflict","message":"ambiguous app; use image:, swarm: or compose:"}`)
	cs := connect(t, testConfig(u, t.TempDir()))
	res := call(t, cs, "get_deploy_diagnostics", map[string]any{"operation_id": "op1"})
	if !res.IsError || !strings.Contains(text(t, res), "HTTP 403: token scope read cannot read diagnostics") {
		t.Fatalf("403: %v %q", res.IsError, text(t, res))
	}
	res = call(t, cs, "describe_resource", map[string]any{"resource_name": "dup"})
	if !res.IsError || !strings.Contains(text(t, res), "HTTP 409: ambiguous app") {
		t.Fatalf("409: %v %q", res.IsError, text(t, res))
	}
}

func TestAgentUnreachableIsAToolError(t *testing.T) {
	dead, _ := url.Parse("http://" + dialtest.Refused)
	cfg := testConfig(dead, t.TempDir())
	cfg.HTTP = dialtest.Client()
	res := call(t, connect(t, cfg), "list_resources", nil)
	if !res.IsError || text(t, res) != "agent connection failed at "+dialtest.Refused+": connection refused\n" {
		t.Fatalf("%v %q", res.IsError, text(t, res))
	}
}

func TestMalformedAgentStatusIsAFixedToolError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprint(buf, "HTTP/1.1 malformed-status invalid\r\n\r\n")
		_ = buf.Flush()
	}))
	t.Cleanup(server.Close)
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	res := call(t, connect(t, testConfig(u, t.TempDir())), "list_resources", nil)
	want := "agent connection failed at " + u.Host + ": connection failed\n"
	if !res.IsError || text(t, res) != want {
		t.Fatalf("%v %q", res.IsError, text(t, res))
	}
}

func TestExecuteDeployReadsTheManifestAndFollowsTheOperation(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("POST", "deploys", 202, `{"operation_id":"op1","events_url":"/v1/projects/demo/environments/dev/operations/op1/events"}`)
	agent.on("GET", "operations/op1/events", 200, "event: terminal\ndata: {}\n\n")
	var polls int
	agent.onFunc("GET", "operations/op1", func(request) reply {
		polls++
		if polls < 3 {
			return reply{Status: 200, Body: `{"id":"op1","state":"running"}`}
		}
		return reply{Status: 200, Body: `{"id":"op1","state":"succeeded"}`}
	})
	cs := connect(t, testConfig(u, manifestDir(t)))
	res := okResult(t, call(t, cs, "execute_resource_command", map[string]any{"resource_name": "api", "command": "deploy", "version": "1.2.3"}))
	got := structured(t, res)
	if got["operation_id"] != "op1" || got["state"] != "succeeded" {
		t.Fatalf("result %v", got)
	}
	post := agent.requests()[0]
	if post.Method != "POST" || post.Path != base+"deploys" || post.Body["app"] != "api" || post.Body["version"] != "1.2.3" || post.Body["request_id"] == "" || post.Body["dry_run"] != nil {
		t.Fatalf("deploy request %+v", post)
	}
	if m, _ := post.Body["manifest"].(map[string]any); m["project"] != "demo" {
		t.Fatalf("the manifest was not sent: %v", post.Body["manifest"])
	}
	if polls < 3 {
		t.Fatalf("operation was not followed to its end: %d polls", polls)
	}
}

func TestExecuteDeployReportsWhatTheChecksFound(t *testing.T) {
	const warning = "role web: healthy, but port 8080 does not answer on the network; is the app listening on 127.0.0.1?"
	agent, u := newFakeAgent(t)
	agent.on("POST", "deploys", 202, `{"operation_id":"op1","events_url":"/v1/projects/demo/environments/dev/operations/op1/events"}`)
	agent.on("GET", "operations/op1", 200, `{"id":"op1","state":"succeeded"}`)
	agent.on("GET", "operations/op1/events", 200, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {\"role\":\"web\",\"check\":\"network\",\"status\":\"warn\",\"step\":\""+warning+"\"}\n\nevent: terminal\ndata: {}\n\n")
	res := okResult(t, call(t, connect(t, testConfig(u, manifestDir(t))), "execute_resource_command", map[string]any{"resource_name": "api", "command": "deploy", "version": "1.2.3"}))
	got := structured(t, res)
	checks, _ := got["checks"].([]any)
	if got["state"] != "succeeded" || len(checks) != 1 || checks[0] != warning || !strings.Contains(text(t, res), warning) {
		t.Fatalf("result %v, text %q", got, text(t, res))
	}
}

func TestExecuteKeepsOperationResultWhenChecksAreIncomplete(t *testing.T) {
	const frame = "id: 1\nevent: verify\ndata: {\"step\":\"web answers\"}\n\n"
	const bound = 5 * time.Second
	for _, tc := range []struct {
		name   string
		status int
		body   io.Reader
		wait   error
		checks []string
	}{
		{name: "refused", status: 403, body: strings.NewReader(frame)},
		{name: "cut body", status: 200, body: io.MultiReader(strings.NewReader(frame), iotest.ErrReader(io.ErrUnexpectedEOF))},
		{name: "oversized body", status: 200, body: io.MultiReader(strings.NewReader(frame), strings.NewReader(strings.Repeat(" ", 1<<20)))},
		{name: "truncated frame", status: 200, body: strings.NewReader(frame + "id: 2\nevent: verify\ndata: {\"step\":\"cut\"}\n"), checks: []string{"web answers"}},
		{name: "caller cancellation", wait: context.Canceled},
		{name: "operation wait expires", wait: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := manifestDir(t)
			synctest.Test(t, func(t *testing.T) {
				u, _ := url.Parse("http://agent.invalid")
				cfg := testConfig(u, dir)
				cfg.OperationWait = bound
				ctx, cancel := context.WithCancel(t.Context())
				checksStarted, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
				start := time.Now()
				var requests []string
				var checksErr error
				var checksEnded time.Duration
				cfg.HTTP = &http.Client{Transport: watchTransport(func(r *http.Request) (*http.Response, error) {
					request := r.Method + " " + r.URL.RequestURI()
					requests = append(requests, request)
					if r.Header.Get("Authorization") != "Bearer "+testToken {
						t.Error("operation request used the wrong bearer")
					}
					switch request {
					case "POST " + base + "deploys":
						return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader(`{"operation_id":"op1","events_url":"` + base + `operations/op1/events"}`))}, nil
					case "GET " + base + "operations/op1":
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"op1","state":"succeeded"}`))}, nil
					case "GET " + base + "operations/op1/events":
						if tc.wait == nil {
							return &http.Response{StatusCode: tc.status, Body: io.NopCloser(tc.body)}, nil
						}
						select {
						case <-checksStarted:
							t.Error("checks GET was repeated")
							return nil, io.ErrUnexpectedEOF
						default:
							close(checksStarted)
						}
						select {
						case <-r.Context().Done():
							checksErr = r.Context().Err()
							checksEnded = time.Since(start)
							return nil, checksErr
						case <-release:
							return nil, io.ErrUnexpectedEOF
						}
					}
					t.Errorf("unexpected request %s", request)
					return &http.Response{StatusCode: 403, Body: http.NoBody}, nil
				})}
				tool := &tools{c: cfg, http: cfg.HTTP}
				var res *sdk.CallToolResult
				var err error
				go func() {
					defer close(done)
					res, _, err = tool.execute(ctx, nil, executeInput{Command: "deploy", ResourceName: "api", Version: "1.2.3"})
				}()
				defer func() { cancel(); close(release); <-done }()
				if tc.wait != nil {
					synctest.Wait()
					select {
					case <-checksStarted:
					default:
						t.Fatal("checks GET did not start")
					}
					if tc.wait == context.Canceled {
						cancel()
					}
				}
				select {
				case <-done:
				case <-time.After(time.Minute):
					t.Fatal("tool did not finish")
				}
				wantRequests := []string{"POST " + base + "deploys", "GET " + base + "operations/op1", "GET " + base + "operations/op1/events"}
				if !slices.Equal(requests, wantRequests) {
					t.Fatalf("requests %q, want %q", requests, wantRequests)
				}
				switch tc.wait {
				case context.Canceled:
					if !errors.Is(err, context.Canceled) || !errors.Is(checksErr, context.Canceled) || res != nil || checksEnded != 0 {
						t.Fatalf("tool error=%v checks error=%v checks ended at %v result present=%t", err, checksErr, checksEnded, res != nil)
					}
					return
				case context.DeadlineExceeded:
					if !errors.Is(checksErr, context.DeadlineExceeded) || checksEnded != bound || time.Since(start) != bound || ctx.Err() != nil {
						t.Fatalf("checks error=%v checks ended at %v tool ended at %v caller error=%v", checksErr, checksEnded, time.Since(start), ctx.Err())
					}
				}
				if err != nil || res == nil || res.IsError {
					t.Fatalf("error=%v, result=%+v", err, res)
				}
				want := `{"operation_id":"op1","state":"succeeded"}`
				summary := "deploy of api succeeded (operation op1)"
				if len(tc.checks) != 0 {
					want = `{"operation_id":"op1","state":"succeeded","checks":["web answers"]}`
					summary += "\n" + strings.Join(tc.checks, "\n")
				}
				if got, ok := res.StructuredContent.(json.RawMessage); !ok || string(got) != want || text(t, res) != summary+"\n"+want+"\n" {
					t.Fatalf("structured=%s, text=%q", got, text(t, res))
				}
			})
		})
	}
}

func TestExecuteReportsAFailedOperationWithItsReason(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("POST", "deploys", 202, `{"operation_id":"op9","events_url":"`+base+`operations/op9/events"}`)
	agent.on("GET", "operations/op9/events", 200, "event: terminal\ndata: {}\n\n")
	agent.on("GET", "operations/op9", 200, `{"id":"op9","state":"rolled_back","reason":"task web.1 exited with code 1"}`)
	res := call(t, connect(t, testConfig(u, manifestDir(t))), "execute_resource_command", map[string]any{"resource_name": "api", "command": "deploy", "version": "1.2.3"})
	got := structured(t, res)
	if !res.IsError || got["state"] != "rolled_back" || got["reason"] != "task web.1 exited with code 1" || got["operation_id"] != "op9" {
		t.Fatalf("%v %v", res.IsError, got)
	}
	if !strings.Contains(text(t, res), "get_deploy_diagnostics") {
		t.Fatalf("no pointer to the diagnostics: %q", text(t, res))
	}
}

type watchTransport func(*http.Request) (*http.Response, error)

func (f watchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// watchConfig admits one restart and gives the test control of each status GET.
func watchConfig(t *testing.T, read func(*http.Request) (reply, error)) (Config, *int) {
	t.Helper()
	u, _ := url.Parse("http://agent.invalid")
	cfg := testConfig(u, "")
	cfg.PollInterval = 2 * time.Second
	cfg.OperationWait = 3 * time.Minute
	admissions := 0
	cfg.HTTP = &http.Client{Transport: watchTransport(func(r *http.Request) (*http.Response, error) {
		var rep reply
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Error("watch request used the wrong credentials")
		}
		switch r.Method + " " + r.URL.RequestURI() {
		case "POST " + base + "restart":
			admissions++
			var req api.DeployRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.App != "api" || req.Role != "web" || req.RequestID == "" {
				t.Error("restart request did not carry the requested app, role, and request ID")
			}
			rep = reply{Status: 202, Body: `{"operation_id":"op2","events_url":"` + base + `operations/op2/events"}`}
		case "GET " + base + "operations/op2":
			var err error
			rep, err = read(r)
			if err != nil {
				return nil, err
			}
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			return nil, io.ErrUnexpectedEOF
		}
		return &http.Response{StatusCode: rep.Status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(rep.Body))}, nil
	})}
	return cfg, &admissions
}

func executeWatch(t *testing.T, cfg Config) *sdk.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cs := connect(t, cfg)
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "execute_resource_command", Arguments: map[string]any{
		"resource_name": "api", "command": "restart", "role": "web",
	}})
	if err != nil {
		t.Fatalf("watch tool call: %v", err)
	}
	synctest.Wait()
	return res
}

func TestExecuteRejectsUnexpectedOperationEventsURL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u, _ := url.Parse("http://agent.invalid")
		cfg := testConfig(u, "")
		var requests []string
		cfg.HTTP = &http.Client{Transport: watchTransport(func(r *http.Request) (*http.Response, error) {
			request := r.Method + " " + r.URL.RequestURI()
			requests = append(requests, request)
			if request == "POST "+base+"restart" {
				body := `{"operation_id":"op2","events_url":"/v1/projects/demo/environments/other/operations/op2/events"}`
				return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader(body))}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"op2","state":"succeeded"}`))}, nil
		})}
		res := executeWatch(t, cfg)
		if !res.IsError || text(t, res) != "invalid agent response\n" || !slices.Equal(requests, []string{"POST " + base + "restart"}) {
			t.Fatalf("is_error=%t text=%q requests=%q", res.IsError, text(t, res), requests)
		}
	})
}

func TestExecuteRecoversAfterAgentOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var reads []time.Duration
		cfg, admissions := watchConfig(t, func(r *http.Request) (reply, error) {
			reads = append(reads, time.Since(start))
			if len(reads) <= 4 {
				return reply{}, io.ErrUnexpectedEOF
			}
			return reply{Status: 200, Body: `{"id":"op2","state":"failed","error":"restart failed"}`}, nil
		})
		res := executeWatch(t, cfg)
		want := []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second}
		if *admissions != 1 || !slices.Equal(reads, want) {
			t.Fatalf("admissions=%d status GETs=%v result=%q", *admissions, reads, text(t, res))
		}
		got := structured(t, res)
		if !res.IsError || got["operation_id"] != "op2" || got["state"] != "failed" || got["reason"] != "restart failed" ||
			!strings.Contains(text(t, res), "restart failed") {
			t.Fatalf("is_error=%t result=%v text=%q", res.IsError, got, text(t, res))
		}
	})
}

func TestExecuteReportsUnknownOutcome(t *testing.T) {
	for _, tc := range []struct {
		name        string
		bound, want time.Duration
		status      int
		message     string
	}{
		{name: "retry budget", bound: 3 * time.Minute, want: 2 * time.Minute, message: "operation status unavailable"},
		{name: "tool bound", bound: 25 * time.Second, want: 25 * time.Second, message: "operation status unavailable"},
		{name: "HTTP refusal", status: 403, message: "agent returned HTTP 403: bad token [redacted]"},
		{name: "invalid response", status: 200, message: "invalid agent response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				reads := 0
				cfg, admissions := watchConfig(t, func(r *http.Request) (reply, error) {
					reads++
					switch tc.status {
					case 403:
						return reply{Status: 403, Body: `{"message":"bad token ` + testToken + `"}`}, nil
					case 200:
						return reply{Status: 200, Body: `{"state":"succeeded"}{}`}, nil
					}
					switch reads {
					case 1:
						select {
						case <-time.After(5 * time.Second):
						case <-r.Context().Done():
						}
					case 4:
						<-r.Context().Done()
					}
					return reply{}, io.ErrUnexpectedEOF
				})
				cfg.OperationWait = tc.bound
				cfg.ConfigPath = "private config.json"
				res := executeWatch(t, cfg)
				out := text(t, res)
				got, _ := res.StructuredContent.(map[string]any)
				if !res.IsError || got["operation_id"] != "op2" || got["state"] != "unknown" {
					t.Fatalf("admissions=%d reads=%d elapsed=%v is_error=%t result=%v text=%q", *admissions, reads, time.Since(start), res.IsError, got, out)
				}
				wantReads := 1
				if tc.status == 0 {
					wantReads = 4
				}
				if *admissions != 1 || reads != wantReads || time.Since(start) != tc.want {
					t.Fatalf("admissions=%d reads=%d elapsed=%v", *admissions, reads, time.Since(start))
				}
				for _, line := range []string{tc.message, "watch lost; operation op2 may continue",
					"inspect: kedgr diagnostics op2 -e dev --project demo --config 'private config.json'",
					"cancel: kedgr cancel op2 -e dev --project demo --config 'private config.json'"} {
					if !strings.Contains(out, line) {
						t.Errorf("missing %q in %q", line, out)
					}
				}
				if strings.Contains(out, testToken) {
					t.Error("watch diagnostic disclosed the bearer token")
				}
			})
		})
	}
}

func TestExecuteStopsWaitingAfterTheBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var reads []time.Duration
		cfg, admissions := watchConfig(t, func(*http.Request) (reply, error) {
			reads = append(reads, time.Since(start))
			return reply{Status: 200, Body: `{"id":"op2","state":"running"}`}, nil
		})
		cfg.OperationWait = 5 * time.Second
		res := okResult(t, executeWatch(t, cfg))
		got := structured(t, res)
		if got["state"] != "running" || got["operation_id"] != "op2" || !strings.Contains(text(t, res), "still running") {
			t.Fatalf("%v %q", got, text(t, res))
		}
		want := []time.Duration{0, 2 * time.Second, 4 * time.Second}
		if *admissions != 1 || !slices.Equal(reads, want) || time.Since(start) != cfg.OperationWait {
			t.Fatalf("admissions=%d status GETs=%v elapsed=%v", *admissions, reads, time.Since(start))
		}
	})
}

func TestExecuteDeployFlagsAnEditHiddenFromGitStatus(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := manifestDir(t)
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "manifest")
	head := git("rev-parse", "HEAD")
	agent, u := newFakeAgent(t)
	agent.on("POST", "deploys", 200, `{"app":"api"}`)
	cs := connect(t, testConfig(u, dir))
	deploy := func() map[string]any {
		okResult(t, call(t, cs, "execute_resource_command", map[string]any{"resource_name": "api", "command": "deploy", "version": "1.2.3", "dry_run": true}))
		requests := agent.requests()
		return requests[len(requests)-1].Body
	}
	if sent := deploy(); sent["commit"] != head || sent["modified"] != nil {
		t.Fatalf("clean checkout: %v, want commit %s and no flag", sent, head)
	}
	git("update-index", "--assume-unchanged", "kedgr.yml")
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(imageManifest+"# local edit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if sent := deploy(); sent["commit"] != head || sent["modified"] != true {
		t.Fatalf("hidden edit: %v, want commit %s and modified", sent, head)
	}
}

func TestExecuteHeldOnAProtectedEnvironment(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.onFunc("POST", "deploys", func(request) reply {
		return reply{Status: 202, Header: map[string]string{"Kedgr-Approval": "pending"},
			Body: `{"approval_id":"apr-123","expires":"2026-11-16T12:00:00Z","plan":{"app":"api","version":"sha256:abc"}}`}
	})
	cs := connect(t, testConfig(u, manifestDir(t)))
	res := okResult(t, call(t, cs, "execute_resource_command", map[string]any{"resource_name": "api", "command": "deploy", "version": "1.2.3"}))
	got := structured(t, res)
	if got["approval_id"] != "apr-123" || got["status"] != "held for approval" || got["expires"] != "2026-11-16T12:00:00Z" || got["plan"].(map[string]any)["app"] != "api" {
		t.Fatalf("held result %v", got)
	}
	if !strings.Contains(text(t, res), "held for approval apr-123: a person must run kedgr approve apr-123") {
		t.Fatalf("text %q", text(t, res))
	}
	if n := len(agent.requests()); n != 1 {
		t.Fatalf("a held request was followed: %d requests", n)
	}
}

func TestExecuteDryRunReturnsThePlan(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("POST", "deploys", 200, `{"app":"api","steps":["pull","update"]}`)
	cs := connect(t, testConfig(u, manifestDir(t)))
	res := okResult(t, call(t, cs, "execute_resource_command", map[string]any{"resource_name": "api", "command": "deploy", "version": "1.2.3", "dry_run": true}))
	plan, _ := structured(t, res)["plan"].(map[string]any)
	if plan["app"] != "api" || structured(t, res)["dry_run"] != true {
		t.Fatalf("result %v", res.StructuredContent)
	}
	if agent.only(t).Body["dry_run"] != true {
		t.Fatalf("dry_run did not reach the agent: %v", agent.only(t).Body)
	}
}

func TestFullDeployRequestWire(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "api", "testdata", "deploy-requests.json"))
	if err != nil {
		t.Fatal(err)
	}
	var requests map[string]json.RawMessage
	if err := json.Unmarshal(raw, &requests); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"rollback", "restart"} {
		t.Run(command, func(t *testing.T) {
			agent, u := newFakeAgent(t)
			agent.on("POST", command, 200, `{}`)
			cs := connect(t, testConfig(u, t.TempDir()))
			args := map[string]any{"resource_name": "api", "command": command, "dry_run": true}
			if command == "restart" {
				args["role"] = "web"
			}
			okResult(t, call(t, cs, "execute_resource_command", args))
			req := agent.only(t)
			id, _ := req.Body["request_id"].(string)
			if _, err := hex.DecodeString(id); err != nil || len(id) != 32 {
				t.Fatalf("invalid request ID %q", id)
			}
			want := strings.Replace(string(requests[command]), `"request_id":"r"`, `"request_id":"`+id+`"`, 1)
			if req.RawBody != want {
				t.Fatalf("body %q, want %q", req.RawBody, want)
			}
		})
	}
}

func TestExecuteRollbackRestoreAndBackupRun(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("POST", "rollback", 202, `{"operation_id":"op3","events_url":"`+base+`operations/op3/events"}`)
	agent.on("POST", "restore", 202, `{"operation_id":"op4","events_url":"`+base+`operations/op4/events"}`)
	agent.on("GET", "operations/op3/events", 200, "event: terminal\ndata: {}\n\n")
	agent.on("GET", "operations/op3", 200, `{"id":"op3","state":"succeeded"}`)
	agent.on("GET", "operations/op4", 200, `{"id":"op4","state":"succeeded"}`)
	agent.on("POST", "backups/main-db/run", 202, `{"backup_run_id":7}`)
	agent.on("GET", "backups/main-db/runs", 200, `[{"id":7,"backup":"main-db","status":"succeeded","key":"main-db/2026.tar","size":42,"sha256":"abc"}]`)
	cs := connect(t, testConfig(u, t.TempDir()))

	okResult(t, call(t, cs, "execute_resource_command", map[string]any{"resource_name": "api", "command": "rollback", "to": 4}))
	if b := agent.requests()[0].Body; b["app"] != "api" || b["target_release"] != float64(4) {
		t.Fatalf("rollback request %v", b)
	}

	okResult(t, call(t, cs, "execute_resource_command", map[string]any{"command": "restore", "backup_key": "main-db/2026.tar", "into_volume": "restored"}))
	var restore request
	for _, r := range agent.requests() {
		if r.Path == base+"restore" {
			restore = r
		}
	}
	if restore.Body["key"] != "main-db/2026.tar" || restore.Body["into"] != "restored" || restore.Body["request_id"] == "" {
		t.Fatalf("restore request %v", restore.Body)
	}

	res := okResult(t, call(t, cs, "execute_resource_command", map[string]any{"command": "backup_run", "backup_name": "main-db"}))
	got := structured(t, res)
	if got["backup_run_id"] != float64(7) || got["state"] != "succeeded" || got["key"] != "main-db/2026.tar" {
		t.Fatalf("backup result %v", got)
	}
}

func TestExecuteBackupRunHeld(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.onFunc("POST", "backups/main-db/run", func(request) reply {
		return reply{Status: 202, Header: map[string]string{"Kedgr-Approval": "pending"}, Body: `{"approval_id":"apr-9","expires":"2026-11-16T12:00:00Z","plan":{"action":"backup run","target":"main-db"}}`}
	})
	res := okResult(t, call(t, connect(t, testConfig(u, t.TempDir())), "execute_resource_command", map[string]any{"command": "backup_run", "backup_name": "main-db"}))
	if structured(t, res)["approval_id"] != "apr-9" || len(agent.requests()) != 1 {
		t.Fatalf("%v %d", res.StructuredContent, len(agent.requests()))
	}
}

func TestExecuteRefusesBadArgumentsBeforeTheAgent(t *testing.T) {
	agent, u := newFakeAgent(t)
	cs := connect(t, testConfig(u, manifestDir(t)))
	for name, args := range map[string]map[string]any{
		"unknown command":                  {"command": "destroy", "resource_name": "api"},
		"deploy without resource":          {"command": "deploy", "version": "1"},
		"deploy without version":           {"command": "deploy", "resource_name": "api"},
		"deploy with to":                   {"command": "deploy", "resource_name": "api", "version": "1", "to": 2},
		"deploy of another image":          {"command": "deploy", "resource_name": "api", "version": "other/image:1"},
		"rollback with version":            {"command": "rollback", "resource_name": "api", "version": "1"},
		"rollback to zero":                 {"command": "rollback", "resource_name": "api", "to": -1},
		"restart without resource":         {"command": "restart"},
		"restart with backup name":         {"command": "restart", "resource_name": "api", "backup_name": "x"},
		"backup_run without name":          {"command": "backup_run"},
		"backup_run dry run":               {"command": "backup_run", "backup_name": "x", "dry_run": true},
		"restore without key":              {"command": "restore", "into_volume": "v"},
		"restore without volume":           {"command": "restore", "backup_key": "k"},
		"restore with resource":            {"command": "restore", "backup_key": "k", "into_volume": "v", "resource_name": "api"},
		"deploy unknown manifest":          {"command": "deploy", "resource_name": "nope", "version": "1"},
		"backup_run with request_id":       {"command": "backup_run", "backup_name": "x", "request_id": "abc"},
		"dry run with request_id":          {"command": "restart", "resource_name": "api", "dry_run": true, "request_id": "abc"},
		"request_id with a space":          {"command": "restart", "resource_name": "api", "request_id": "a b"},
		"request_id too long":              {"command": "restart", "resource_name": "api", "request_id": strings.Repeat("a", 129)},
		"request_id starting with -":       {"command": "restart", "resource_name": "api", "request_id": "-abc"},
		"empty request_id":                 {"command": "restart", "resource_name": "api", "request_id": ""},
		"dry run with empty request_id":    {"command": "restart", "resource_name": "api", "dry_run": true, "request_id": ""},
		"backup_run with empty request_id": {"command": "backup_run", "backup_name": "x", "request_id": ""},
		"null request_id":                  {"command": "restart", "resource_name": "api", "request_id": nil},
	} {
		if res := call(t, cs, "execute_resource_command", args); !res.IsError {
			t.Errorf("%s: accepted", name)
		}
	}
	if n := len(agent.requests()); n != 0 {
		t.Fatalf("refused arguments reached the agent: %v", agent.requests())
	}
}

func TestExecuteRefusalFromTheAgentIsAToolError(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("POST", "restart", 403, `{"code":"forbidden","message":"token scope read cannot restart"}`)
	res := call(t, connect(t, testConfig(u, t.TempDir())), "execute_resource_command", map[string]any{"resource_name": "api", "command": "restart"})
	if !res.IsError || !strings.Contains(text(t, res), "HTTP 403: token scope read cannot restart") {
		t.Fatalf("%v %q", res.IsError, text(t, res))
	}
}

func TestTheTokenIsNeverInTheOutput(t *testing.T) {
	agent, u := newFakeAgent(t)
	// A careless agent that repeats the credential it was given in its own message and in its data.
	agent.onFunc("GET", "apps", func(r request) reply {
		return reply{Status: 200, Body: `[{"name":"api","note":"` + strings.TrimPrefix(r.Auth, "Bearer ") + `"}]`}
	})
	agent.onFunc("GET", "doctor", func(r request) reply {
		return reply{Status: 401, Body: `{"message":"bad credential ` + strings.TrimPrefix(r.Auth, "Bearer ") + `"}`}
	})
	cs := connect(t, testConfig(u, t.TempDir()))
	for _, res := range []*sdk.CallToolResult{call(t, cs, "list_resources", nil), call(t, cs, "doctor", nil)} {
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), testToken) {
			t.Fatalf("token in output: %s", raw)
		}
	}
}

func TestDoctorSummaryNamesFailingChecks(t *testing.T) {
	agent, u := newFakeAgent(t)
	agent.on("GET", "doctor", 200, `{"checks":[{"name":"host","ok":true,"critical":true},{"name":"disk","ok":false,"critical":true,"detail":"95% used"}]}`)
	res := okResult(t, call(t, connect(t, testConfig(u, t.TempDir())), "doctor", nil))
	if out := text(t, res); !strings.Contains(out, "1 of 2 checks failing") || !strings.Contains(out, "disk") {
		t.Fatalf("summary %q", out)
	}
}

func TestTheMCPServerTakesTheProjectFlag(t *testing.T) {
	t.Setenv("KEDGR_MCP_CT", testToken)
	t.Setenv("KEDGR_MCP_SU", testToken)
	cardioAgent, cardio := newFakeAgent(t)
	sliceAgent, slice := newFakeAgent(t)
	const sliceBase = "/v1/projects/sliceup/environments/prod/"
	sliceAgent.routes["GET "+sliceBase+"whoami"] = func(request) reply {
		return reply{Status: 200, Body: deployAgentIdentity}
	}
	sliceAgent.routes["GET "+sliceBase+"apps"] = func(request) reply {
		return reply{Status: 200, Body: `[{"ref":{"kind":"image","name":"api"}}]`}
	}
	cfg := filepath.Join(t.TempDir(), "config.json")
	body := fmt.Sprintf(`{"projects":{"cardiotennis":{"environments":{"prod":{"url":%q,"token_env":"KEDGR_MCP_CT"}}},"sliceup":{"environments":{"prod":{"url":%q,"token_env":"KEDGR_MCP_SU"}}}}}`, cardio.String(), slice.String())
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte("project: cardiotennis\nnetwork: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr := runMCPSession(t, []string{"-e", "prod", "--project", "sliceup", "--config", cfg, "--manifest-dir", dir}, func(ctx context.Context, cs *sdk.ClientSession) {
		requireRunResources(t, ctx, cs)
	})
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	requireRunRequests(t, cardioAgent)
	requireRunRequests(t, sliceAgent, sliceBase+"whoami", sliceBase+"apps")

	var out, errs bytes.Buffer
	if code := Run(t.Context(), []string{"-e", "prod", "--project", "Bad_Name", "--config", cfg}, strings.NewReader(""), &out, &errs); code != 2 || !strings.Contains(errs.String(), "valid --project required") || out.Len() != 0 {
		t.Fatalf("invalid project: exit %d, stderr %q", code, errs.String())
	}
}

func TestDeployRefusesAManifestOfAnotherProjectBeforeAnyRequest(t *testing.T) {
	cardioN, sliceN := new(atomic.Int32), new(atomic.Int32)
	serve := func(n *atomic.Int32) *url.URL {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			n.Add(1)
		}))
		t.Cleanup(srv.Close)
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	_ = serve(cardioN)
	slice := serve(sliceN)
	dir := t.TempDir()
	manifest := "project: cardiotennis\nnetwork: demo\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(slice, dir)
	cfg.Target.Project = "sliceup"
	cfg.Target.Env = "prod"
	cfg.Target.Prefix = "/v1/projects/sliceup/environments/prod/"
	res := call(t, connect(t, cfg), "execute_resource_command", map[string]any{"resource_name": "api", "command": "deploy", "version": "v1"})
	want := "the manifest in " + dir + " is for project cardiotennis, not sliceup"
	if !res.IsError || !strings.Contains(text(t, res), want) {
		t.Fatalf("%v %q", res.IsError, text(t, res))
	}
	if cardioN.Load() != 0 || sliceN.Load() != 0 {
		t.Fatalf("sent %d and %d requests", cardioN.Load(), sliceN.Load())
	}
}

func TestAToolAgainstAnAgentWithoutProjectsSaysToUpgrade(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/environments/dev/agent" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cs := connect(t, testConfig(u, t.TempDir()))
	res := call(t, cs, "list_resources", nil)
	if !res.IsError || !strings.Contains(text(t, res), agentclient.OlderAgentMessage) {
		t.Fatalf("list_resources: %v %q", res.IsError, text(t, res))
	}
	res = call(t, cs, "execute_resource_command", map[string]any{"resource_name": "api", "command": "restart"})
	if !res.IsError || !strings.Contains(text(t, res), agentclient.OlderAgentMessage) {
		t.Fatalf("execute: %v %q", res.IsError, text(t, res))
	}
}

func TestDeployVersionErrorsAreWordedForMCPNotTheCLI(t *testing.T) {
	_, u := newFakeAgent(t)
	compose := t.TempDir()
	manifest := "project: demo\nnetwork: demo\napps:\n  db:\n    kind: compose\n    file: compose.yaml\n    stateful: true\n"
	if err := os.WriteFile(filepath.Join(compose, "kedgr.yml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(compose, "compose.yaml"), []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, dir string
		args      map[string]any
		want      string
	}{
		{"image without version", manifestDir(t), map[string]any{"command": "deploy", "resource_name": "api"}, "deploy requires version (the image tag or digest)"},
		{"compose with version", compose, map[string]any{"command": "deploy", "resource_name": "db", "version": "1"}, "version does not apply to a compose app"},
	} {
		res := call(t, connect(t, testConfig(u, tc.dir)), "execute_resource_command", tc.args)
		if got := strings.TrimSpace(text(t, res)); !res.IsError || got != tc.want {
			t.Errorf("%s: %v %q", tc.name, res.IsError, got)
		}
	}
}

func TestListConsoleLogsReadsProducerTimestamp(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode([]api.LogRecord{{Timestamp: at, Message: "producer row"}}); err != nil {
		t.Fatal(err)
	}
	agent, u := newFakeAgent(t)
	agent.on("GET", "apps/api/logs", http.StatusOK, body.String())
	res := okResult(t, call(t, connect(t, testConfig(u, t.TempDir())), "list_console_logs", map[string]any{"resource_name": "api"}))
	if got := text(t, res); !strings.Contains(got, at.Format(time.RFC3339Nano)) || !strings.Contains(got, "producer row") {
		t.Fatalf("console log %q", got)
	}
}

func TestListServersTool(t *testing.T) {
	agent, u := newFakeAgent(t)
	body := `[{"name":"pg","role":"manager","agent":true,"address":"10.0.0.1","state":"ready","availability":"active","tasks":1,"labels":{"tier":"db"},"node":"agent"},{"name":"api1","role":"worker","address":"10.0.0.2","state":"ready","availability":"active","tasks":2,"labels":{"tier":"api"},"node":"current"}]`
	agent.on("GET", "servers", http.StatusOK, body)
	cfg := testConfig(u, t.TempDir())
	cfg.Writes = false
	cs := connect(t, cfg)

	list, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	wantDesc := "List the servers of the agent's cluster: name, role, state, availability, node, this environment's running tasks and labels. Read-only. Same as kedgr server list."
	var found bool
	for _, tool := range list.Tools {
		if tool.Name == "list_servers" {
			found = true
			if tool.Description != wantDesc {
				t.Errorf("description = %q, want %q", tool.Description, wantDesc)
			}
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Errorf("list_servers ReadOnlyHint = %+v", tool.Annotations)
			}
		}
	}
	if !found {
		t.Fatal("list_servers tool not registered")
	}

	res := okResult(t, call(t, cs, "list_servers", nil))
	req := agent.only(t)
	if req.Method != "GET" || req.Path != base+"servers" || req.Query != "" || req.Auth != "Bearer "+testToken {
		t.Fatalf("agent request %+v", req)
	}
	if !strings.Contains(text(t, res), "2 servers: pg, api1") {
		t.Errorf("summary = %q, want '2 servers: pg, api1'", text(t, res))
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var shaped struct {
		Servers []api.Server `json:"servers"`
	}
	if err := json.Unmarshal(raw, &shaped); err != nil {
		t.Fatalf("decode structured content: %v (%s)", err, raw)
	}
	if len(shaped.Servers) != 2 || shaped.Servers[0].Name != "pg" || shaped.Servers[1].Name != "api1" || shaped.Servers[1].Node != "current" || shaped.Servers[1].Tasks != 2 {
		t.Fatalf("servers = %+v", shaped.Servers)
	}
}
