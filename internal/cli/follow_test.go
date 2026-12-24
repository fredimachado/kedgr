package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/state"
)

const followPrefix = "/v1/projects/demo/environments/dev/"

// followAgent is an agent at http://agent.invalid for environment dev that loses the answer to every admission. It admitted the
// first one as op1, which ends in state; requests/<the first admission's request id> finds it.
type followAgent struct {
	t        *testing.T
	state    string
	lookup   string // when set, the answer to every requests/ lookup, as "status body"
	previews int
	posts    []string
	requests []string
}

func (a *followAgent) client() *http.Client {
	return &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		a.requests = append(a.requests, r.Method+" "+r.URL.Path)
		if answerCapablePolicy(w, r) {
			return w.Result(), nil
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == followPrefix+"deploys":
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			var req api.DeployRequest
			if err := json.Unmarshal(b, &req); err != nil {
				a.t.Errorf("deploy body %q: %v", b, err)
			}
			if req.DryRun {
				a.previews++
				fmt.Fprint(w, fieldImagePlan("v1", changedFieldDiff, replicaFieldDiff))
				return w.Result(), nil
			}
			a.posts = append(a.posts, string(b))
			return nil, io.ErrUnexpectedEOF
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, followPrefix+"requests/"):
			if a.lookup != "" {
				status, body, _ := strings.Cut(a.lookup, " ")
				code := 0
				fmt.Sscan(status, &code) //nolint:errcheck // The fixture's own status text is always a number.
				w.WriteHeader(code)
				fmt.Fprint(w, body)
				return w.Result(), nil
			}
			var first api.DeployRequest
			if len(a.posts) == 0 || json.Unmarshal([]byte(a.posts[0]), &first) != nil || r.URL.Path != followPrefix+"requests/"+first.RequestID {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"code":"not_found","message":"operation not found"}`)
				return w.Result(), nil
			}
			fmt.Fprint(w, `{"id":"op1","kind":"deploy","state":"running","app":"api"}`)
		case r.Method == http.MethodGet && r.URL.Path == followPrefix+"operations/op1/events":
			fmt.Fprintf(w, "id: 1\nevent: %s\ndata: {}\n\nevent: terminal\ndata: {}\n\n", a.state)
		case r.Method == http.MethodGet && r.URL.Path == followPrefix+"operations/op1":
			fmt.Fprintf(w, `{"id":"op1","kind":"deploy","state":%q,"app":"api"}`, a.state)
		default:
			http.NotFound(w, r)
		}
		return w.Result(), nil
	})}
}

// install makes a the agent of every command Run sends, and returns the config that points dev at it.
func (a *followAgent) install(t *testing.T) string {
	old := newDeploymentHTTPClient
	t.Cleanup(func() { newDeploymentHTTPClient = old })
	newDeploymentHTTPClient = a.client
	return ingressCLIConfig(t, "http://agent.invalid")
}

func (a *followAgent) since(n int) []string {
	return slices.Clone(a.requests[n:])
}

var followedOp1 = []string{"GET " + followPrefix + "operations/op1/events", "GET " + followPrefix + "operations/op1"}

func TestFollowWatchesTheOperationOfARequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &followAgent{t: t, state: "failed", lookup: `200 {"id":"op1","kind":"deploy","state":"failed","app":"api"}`}
		cfg := a.install(t)
		var out, errs bytes.Buffer
		code := Run([]string{"follow", "change-1", "-e", "dev", "--config", cfg, "--json"}, &out, &errs)
		checkFollowedFailedOp1(t, code, &out)
		want := append([]string{"GET " + followPrefix + "requests/change-1"}, followedOp1...)
		if !slices.Equal(a.requests, want) {
			t.Fatalf("requests %q, want %q", a.requests, want)
		}
	})
}

func TestFollowRefusesBeforeTheAgent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		stderr string
	}{
		{"no id", nil, "usage: follow OPERATION_ID|REQUEST_ID -e ENV [--json]\n"},
		{"two ids", []string{"a", "b"}, "usage: follow OPERATION_ID|REQUEST_ID -e ENV [--json]\n"},
		{"space", []string{"a b"}, "invalid request id\nusage: follow OPERATION_ID|REQUEST_ID -e ENV [--json]\n"},
		{"terminal escape", []string{"token\x1b[2J"}, "invalid request id\nusage: follow OPERATION_ID|REQUEST_ID -e ENV [--json]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &followAgent{t: t, state: "succeeded"}
				cfg := a.install(t)
				var out, errs bytes.Buffer
				code := Run(append(append([]string{"follow"}, tc.args...), "-e", "dev", "--config", cfg), &out, &errs)
				if code != 2 || len(a.requests) != 0 || errs.String() != tc.stderr || out.Len() != 0 {
					t.Fatalf("exit=%d requests=%q stdout=%q stderr=%q, want 2, none and %q", code, a.requests, out.String(), errs.String(), tc.stderr)
				}
			})
		})
	}
}

func TestFollowReportsAnUnknownRequest(t *testing.T) {
	for _, tc := range []struct{ name, message, stderr string }{
		{"unknown", "operation not found", "agent returned HTTP 404: operation not found\n"},
		{"token in the answer", "operation not found for test-token", "agent returned HTTP 404: operation not found for [redacted]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &followAgent{t: t, state: "succeeded", lookup: `404 {"code":"not_found","message":"` + tc.message + `"}`}
				cfg := a.install(t)
				var out, errs bytes.Buffer
				code := Run([]string{"follow", "change-1", "-e", "dev", "--config", cfg}, &out, &errs)
				if code != 1 || errs.String() != tc.stderr || slices.ContainsFunc(a.requests, func(r string) bool { return strings.Contains(r, "operations/") }) {
					t.Fatalf("exit=%d stderr=%q requests=%q, want 1 and %q", code, errs.String(), a.requests, tc.stderr)
				}
			})
		})
	}
}

// lostThenFollowed checks that every admission lost its answer, that stderr names the request id of the admission body with the
// follow guidance, and that kedgr follow with that id then follows op1 to success without admitting or previewing again.
func lostThenFollowed(t *testing.T, a *followAgent, cfg string, code int, errs *bytes.Buffer) {
	t.Helper()
	var sent api.DeployRequest
	if code != 1 || len(a.posts) != 3 || json.Unmarshal([]byte(a.posts[0]), &sent) != nil || len(sent.RequestID) != 32 {
		t.Fatalf("exit=%d admissions=%q stderr=%q, want 1 after three lost admissions", code, a.posts, errs.String())
	}
	if want := "request id: " + sent.RequestID + "\n" + followGuidance + "\n"; !strings.HasSuffix(errs.String(), want) {
		t.Fatalf("stderr %q, want it to end with %q", errs.String(), want)
	}
	posts, previews, before := len(a.posts), a.previews, len(a.requests)
	var out, ferrs bytes.Buffer
	if code := Run([]string{"follow", sent.RequestID, "-e", "dev", "--config", cfg, "--json"}, &out, &ferrs); code != 0 {
		t.Fatalf("follow: exit=%d stdout=%q stderr=%q", code, out.String(), ferrs.String())
	}
	var doc struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	// The CLI's request ids have the form of operation ids, so no operation is found by it first, and the CLI probes for an older
	// agent as after any 404.
	want := append([]string{"GET " + followPrefix + "operations/" + sent.RequestID, "GET /v1/environments/dev/agent",
		"GET " + followPrefix + "requests/" + sent.RequestID}, followedOp1...)
	if json.Unmarshal(out.Bytes(), &doc) != nil || doc.ID != "op1" || doc.State != "succeeded" || !slices.Equal(a.since(before), want) || len(a.posts) != posts || a.previews != previews {
		t.Fatalf("follow: stdout=%q requests=%q admissions=%d previews=%d, want op1 succeeded through %q only", out.String(), a.since(before), len(a.posts), a.previews, want)
	}
}

// A promotion cannot be rerun with --request-id (promote refuses it once the destination moved), so a lost promotion is followed.
// The terminal flow with its confirmation prompt is scenario 92's; this test starts at the admission promote sends after it.
func TestLostPromotionIsFollowedNotRerun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &followAgent{t: t, state: "succeeded"}
		cfg := a.install(t)
		expected := int64(17)
		req := api.DeployRequest{App: "api", Version: fieldDiffImage, VersionTag: "v1", ExpectedApplied: &expected, RequestID: resendID}
		base, _ := url.Parse("http://agent.invalid")
		var out, errs bytes.Buffer
		code := sendCommand(t.Context(), a.client(), base, followPrefix, "test-token", "POST", "deploys", req, commandFlags{env: "dev", project: "demo", redactToken: "source-token"}, "deploy", &out, &errs)
		lostThenFollowed(t, a, cfg, code, &errs)
	})
}

// A deploy --diff cannot be rerun with --request-id (its new preview changes ExpectedApplied, so the agent answers 409), so a
// lost one is followed.
func TestLostDiffDeployIsFollowedNotRerun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &followAgent{t: t, state: "succeeded"}
		cfg := a.install(t)
		var out, errs bytes.Buffer
		code := Run([]string{"deploy", "api", "--diff", "--version", "v1", "-e", "dev", "--config", cfg, "--manifest-dir", apiManifestDir(t)}, &out, &errs)
		if a.previews != 1 {
			t.Fatalf("previews=%d stderr=%q, want one preview before the admission", a.previews, errs.String())
		}
		lostThenFollowed(t, a, cfg, code, &errs)
	})
}

// An answer that does not name an operation and its kind cannot be followed.
func TestFollowRefusesAnIncompleteAnswer(t *testing.T) {
	for _, body := range []string{`{"kind":"deploy","state":"running"}`, `{"id":"op1","state":"running"}`, `[]`} {
		t.Run(body, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &followAgent{t: t, state: "succeeded", lookup: "200 " + body}
				cfg := a.install(t)
				var out, errs bytes.Buffer
				code := Run([]string{"follow", "change-1", "-e", "dev", "--config", cfg}, &out, &errs)
				if code != 1 || errs.String() != "invalid agent response\n" || len(a.requests) != 1 {
					t.Fatalf("exit=%d stderr=%q requests=%q, want 1, invalid agent response and only the lookup", code, errs.String(), a.requests)
				}
			})
		})
	}
}

var followTokens = map[string]string{
	"read":   "bty.demo.dev." + strings.Repeat("a", 64),
	"deploy": "bty.demo.dev." + strings.Repeat("b", 64),
	"admin":  "bty.demo.dev." + strings.Repeat("c", 64),
}

// followStore is the real agent handler of environment dev over a real store, with one token of each scope, so a lookup meets
// the agent's own scopes and environments.
type followStore struct {
	t        *testing.T
	dir, key string
	store    *state.Store
	handler  http.Handler
	requests []string
}

// seed writes to the state before dev's store opens it, which holds it from then on.
func newFollowStore(t *testing.T, seed ...func(*followStore)) *followStore {
	t.Helper()
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	f := &followStore{t: t, dir: t.TempDir()}
	if err := os.Chmod(f.dir, 0700); err != nil {
		t.Fatal(err)
	}
	f.key = filepath.Join(f.dir, "key")
	if err := os.WriteFile(f.key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(f.dir); err != nil {
		t.Fatal(err)
	}
	for _, write := range seed {
		write(f)
	}
	f.store = f.open("dev")
	cfg := agent.Config{Project: "demo", Environment: "dev"}
	for scope, token := range followTokens {
		cfg.Tokens = append(cfg.Tokens, agent.Token{Digest: agent.Digest(token), Scope: scope})
	}
	f.handler = agent.NewDeploymentHandler(cfg, nil, nil, &deploy.Controller{Store: f.store, Project: "demo", Environment: "dev", StateDir: f.dir})
	return f
}

func (f *followStore) open(env string) *state.Store {
	f.t.Helper()
	s, err := state.Open(f.dir, f.key, env)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { s.Close() }) //nolint:errcheck // A test store has nothing left to report.
	return s
}

// admit admits a running operation of kind to s under requestID, as the token of scope would.
func (f *followStore) admit(s *state.Store, scope, requestID, kind string) string {
	f.t.Helper()
	// The agent names a token's actor by a fingerprint of the token's digest.
	digest := sha256.Sum256([]byte(followTokens[scope]))
	actor := sha256.Sum256(digest[:])
	op, _, err := s.Admit(f.t.Context(), state.Admission{RequestID: requestID, ActorID: hex.EncodeToString(actor[:]), ActorName: scope,
		Kind: kind, App: "api", PublicRequest: json.RawMessage(`{"app":"api"}`)})
	if err != nil {
		f.t.Fatal(err)
	}
	return op.ID
}

func (f *followStore) finish(id, outcome string) {
	f.t.Helper()
	if err := f.store.Finish(f.t.Context(), id, state.Outcome{State: outcome}); err != nil {
		f.t.Fatal(err)
	}
}

// finishCommand ends an exec or run operation with the output its command left.
func (f *followStore) finishCommand(id, outcome string, output api.OperationOutput) {
	f.t.Helper()
	if err := f.store.RecordIntent(f.t.Context(), id, state.Intent{Ordinal: 30000, Kind: "exec", Name: "container", Desired: json.RawMessage(`{}`)}); err != nil {
		f.t.Fatal(err)
	}
	receipt, err := json.Marshal(output)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.MarkStep(f.t.Context(), id, 30000, "finished", receipt); err != nil {
		f.t.Fatal(err)
	}
	f.finish(id, outcome)
}

// serve is the agent's handler, recording what it was asked. The CLI follows every 404 with a probe for an older agent, on
// the path from before projects; that probe is not recorded.
func (f *followStore) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/v1/environments/") {
		f.requests = append(f.requests, r.Method+" "+strings.TrimPrefix(r.URL.Path, followPrefix))
	}
	f.handler.ServeHTTP(w, r)
}

// follow runs kedgr follow with the token of scope. Only ended operations can be followed this way: their streams end.
func (f *followStore) follow(scope string, args ...string) (code int, stdout, stderr string) {
	f.t.Helper()
	old := newDeploymentHTTPClient
	defer func() { newDeploymentHTTPClient = old }()
	newDeploymentHTTPClient = func() *http.Client {
		return &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
			r = r.Clone(r.Context())
			r.Body = http.NoBody
			w := httptest.NewRecorder()
			f.serve(w, r)
			return w.Result(), nil
		})}
	}
	cfg := ingressCLIConfig(f.t, "http://agent.invalid")
	token, issued := followTokens[scope]
	if !issued {
		token = "bty.demo.dev." + strings.Repeat("d", 64)
	}
	f.t.Setenv("KEDGR_TEST_TOKEN", token)
	f.requests = nil
	var out, errs bytes.Buffer
	code = Run(append([]string{"follow", "-e", "dev", "--config", cfg}, args...), &out, &errs)
	return code, out.String(), errs.String()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func watched(id string) []string {
	return []string{"GET operations/" + id + "/events", "GET operations/" + id}
}

const hiddenOutput = "output not shown: following by operation ID does not fetch a command's output\n"

func TestFollowByOperationIDEveryFinalState(t *testing.T) {
	for _, tc := range []struct {
		kind, state string
		code        int
	}{
		{"deploy", "succeeded", 0},
		{"deploy", "failed", 1},
		{"rollback", "rolled_back", 1},
		{"restart", "interrupted", 1},
		{"ingress", "recovery_required", 1},
		{"prune", "succeeded", 0},
	} {
		t.Run(tc.kind+" "+tc.state, func(t *testing.T) {
			f := newFollowStore(t)
			id := f.admit(f.store, "deploy", "change-1", tc.kind)
			f.finish(id, tc.state)
			code, out, errs := f.follow("read", id)
			if code != tc.code || !strings.Contains(out, tc.state+"\n") || !strings.Contains(out, "state: "+tc.state) || !strings.Contains(out, id) {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want %d with the %s event and record", code, out, errs, tc.code, tc.state)
			}
			if want := append([]string{"GET operations/" + id}, watched(id)...); !slices.Equal(f.requests, want) {
				t.Fatalf("requests %q, want %q", f.requests, want)
			}
			// What the operation left is read by ID alone, so a failed deploy still names its diagnostics.
			hint := tc.state != "succeeded" && tc.state != "interrupted" && (tc.kind == "deploy" || tc.kind == "rollback" || tc.kind == "ingress")
			if got := strings.Contains(out, "kedgr diagnostics "+id); got != hint {
				t.Fatalf("diagnostics hint %t, want %t: %q", got, hint, out)
			}
		})
	}
}

// A request ID can have the form of an operation ID: the CLI makes both as 32 hex digits.
func TestFollowRequestIDThatLooksLikeAnOperationID(t *testing.T) {
	f := newFollowStore(t)
	id := f.admit(f.store, "deploy", resendID, "deploy")
	f.finish(id, "succeeded")
	code, out, errs := f.follow("deploy", resendID, "--json")
	var doc api.Operation
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || doc.ID != id || doc.State != "succeeded" {
		t.Fatalf("exit=%d stdout=%q stderr=%q, want %s succeeded", code, out, errs, id)
	}
	want := append([]string{"GET operations/" + resendID, "GET requests/" + resendID}, watched(id)...)
	if !slices.Equal(f.requests, want) {
		t.Fatalf("requests %q, want %q", f.requests, want)
	}
}

// An ID nobody knows, or one of another environment, is not found, whatever scope the token has. A read token cannot look up
// request IDs, and is not told so.
func TestFollowUnknownOperationID(t *testing.T) {
	var elsewhere string
	f := newFollowStore(t, func(f *followStore) {
		prod := f.open("prod")
		defer prod.Close() //nolint:errcheck // A test store has nothing left to report.
		elsewhere = f.admit(prod, "admin", "change-in-prod", "deploy")
	})
	for _, tc := range []struct{ name, scope, id, stderr string }{
		{"unknown, read token", "read", resendID, "agent returned HTTP 404: not found\n"},
		{"unknown, deploy token", "deploy", resendID, "agent returned HTTP 404: operation not found\n"},
		{"another environment, read token", "read", elsewhere, "agent returned HTTP 404: not found\n"},
		{"another environment, admin token", "admin", elsewhere, "agent returned HTTP 404: operation not found\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.t = t
			code, out, errs := f.follow(tc.scope, tc.id)
			want := []string{"GET operations/" + tc.id, "GET requests/" + tc.id}
			if code != 1 || out != "" || errs != tc.stderr || !slices.Equal(f.requests, want) {
				t.Fatalf("exit=%d stdout=%q stderr=%q requests=%q, want 1, %q and %q", code, out, errs, f.requests, tc.stderr, want)
			}
		})
	}
}

// Only "not found" goes on to the request IDs.
func TestFollowStopsAtARefusedOperationLookup(t *testing.T) {
	f := newFollowStore(t)
	code, out, errs := f.follow("revoked", resendID)
	if code != 1 || out != "" || !strings.HasPrefix(errs, "agent returned HTTP 401") || !slices.Equal(f.requests, []string{"GET operations/" + resendID}) {
		t.Fatalf("exit=%d stdout=%q stderr=%q requests=%q, want the refusal of the one lookup", code, out, errs, f.requests)
	}
}

// The token that follows by operation ID may not be the one that ran the command, so its output is never asked for, with an
// admin token too. The exit code is still the command's: 0 when it succeeded, else 1.
func TestFollowCommandByOperationIDLeavesItsOutput(t *testing.T) {
	for _, tc := range []struct {
		kind, state string
		exit, code  int
	}{
		{"exec", "succeeded", 0, 0},
		{"exec", "failed", 7, 1},
		{"run", "succeeded", 0, 0},
		{"run", "failed", 7, 1},
	} {
		for _, format := range []string{"text", "json"} {
			t.Run(tc.kind+" "+tc.state+" "+format, func(t *testing.T) {
				f := newFollowStore(t)
				id := f.admit(f.store, "admin", "command-1", tc.kind)
				f.finishCommand(id, tc.state, api.OperationOutput{Output: "private output\n", ExitCode: tc.exit})
				args := []string{id}
				if format == "json" {
					args = append(args, "--json")
				}
				code, out, errs := f.follow("admin", args...)
				if code != tc.code || errs != hiddenOutput || strings.Contains(out, "private output") || !strings.Contains(out, tc.state) {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want %d, no output and %q", code, out, errs, tc.code, hiddenOutput)
				}
				if format == "json" {
					var doc map[string]any
					if json.Unmarshal([]byte(out), &doc) != nil || doc["state"] != tc.state || doc["output"] != nil || doc["exit_code"] != nil {
						t.Fatalf("stdout %q, want the operation record alone", out)
					}
				}
				if want := append([]string{"GET operations/" + id}, watched(id)...); !slices.Equal(f.requests, want) {
					t.Fatalf("requests %q, want %q", f.requests, want)
				}
			})
		}
	}
}

func TestFollowCommandByRequestIDShowsItsOutput(t *testing.T) {
	f := newFollowStore(t)
	id := f.admit(f.store, "admin", "command-1", "exec")
	f.finishCommand(id, "succeeded", api.OperationOutput{Output: "command output\n"})
	code, out, errs := f.follow("admin", "command-1")
	if code != 0 || errs != "" || !strings.Contains(out, "command output\n") {
		t.Fatalf("exit=%d stdout=%q stderr=%q, want the output", code, out, errs)
	}
	want := append(append([]string{"GET requests/command-1"}, watched(id)...), "GET operations/"+id+"/output")
	if !slices.Equal(f.requests, want) {
		t.Fatalf("requests %q, want %q", f.requests, want)
	}
}

// Ctrl-C stops this follower alone: it names the command that follows again, and sends the agent nothing but reads.
func TestFollowInterrupted(t *testing.T) {
	f := newFollowStore(t)
	id := f.admit(f.store, "deploy", "change-1", "deploy")
	if err := f.store.AppendEvent(t.Context(), id, state.Event{Kind: "step", Data: json.RawMessage(`{"step":"pulling image"}`)}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	ctx, interrupt := interruptAtEOF(t)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	target := &agentclient.Target{Base: base, Prefix: followPrefix, Token: followTokens["read"], Env: "dev", Project: "demo"}
	var out, errs bytes.Buffer
	seen := writerFunc(func(p []byte) (int, error) {
		out.Write(p)
		if strings.Contains(out.String(), "pulling image") {
			interrupt()
		}
		return len(p), nil
	})
	code := runFollow(ctx, server.Client(), target, commandFlags{pos: []string{id}, env: "dev"}, seen, &errs)
	// Close waits for the handlers, so the requests are complete.
	server.Close()
	suffix := id + " -e dev --project demo\n"
	want := "watch interrupted; operation " + id + " may continue\nfollow: kedgr follow " + suffix +
		"inspect: kedgr diagnostics " + suffix + "cancel: kedgr cancel " + suffix
	if code != 130 || errs.String() != want {
		t.Fatalf("exit=%d stderr=%q, want 130 and %q", code, errs.String(), want)
	}
	if want := []string{"GET operations/" + id, "GET operations/" + id + "/events"}; !slices.Equal(f.requests, want) {
		t.Fatalf("requests %q, want %q", f.requests, want)
	}
}
