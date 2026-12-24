package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
)

// agentRecorder answers each request with the reply set for "METHOD path" and records what it received.
type agentRecorder struct {
	replies map[string]func(w http.ResponseWriter, body []byte)
	seen    []string // "METHOD path?query body"
}

func (a *agentRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body) // A short body shows in the recorded request, which the test compares.
	path := strings.TrimPrefix(r.URL.Path, "/v1/projects/shop/environments/dev/")
	key := r.Method + " " + path
	line := key
	if r.URL.RawQuery != "" {
		line += "?" + r.URL.RawQuery
	}
	if len(body) != 0 {
		line += " " + string(body)
	}
	a.seen = append(a.seen, line)
	if r.Header.Get("Authorization") != "Bearer secret-token" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	reply := a.replies[key]
	if reply == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	reply(w, body)
}

func jsonReply(status int, v any) func(http.ResponseWriter, []byte) {
	return func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v) //nolint:errcheck // The client under test reports a broken answer itself.
	}
}

func testHandoffAgent(t *testing.T, rec *agentRecorder) handoffAgent {
	t.Helper()
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return handoffAgent{c: agentclient.NewHTTPClient(), t: &agentclient.Target{Project: "shop", Env: "dev", Base: u, Prefix: "/v1/projects/shop/environments/dev/",
		Token: "secret-token"}}
}

// Each handoff request goes to its route with its body, and a refusal shows the agent's message without the token.
func TestHandoffAgentRequests(t *testing.T) {
	lockOp := "op1"
	accepted := jsonReply(http.StatusAccepted, api.OperationAccepted{OperationID: "op1", EventsURL: "/v1/projects/shop/environments/dev/operations/op1/events"})
	sealed := jsonReply(http.StatusOK, api.HandoffSealed{Seal: []byte("seal")})
	none := func(w http.ResponseWriter, _ []byte) { w.WriteHeader(http.StatusNoContent) }
	rec := &agentRecorder{replies: map[string]func(http.ResponseWriter, []byte){
		"GET handoff":                 jsonReply(http.StatusOK, api.HandoffStatus{Phase: "parked", Side: "source", Attempt: moveAttempt}),
		"GET handoff/images":          jsonReply(http.StatusOK, api.HandoffImages{Apps: []api.HandoffAppImages{{Name: "web", Reproducible: true}}}),
		"POST handoff/park":           accepted,
		"POST handoff/images/pull":    accepted,
		"POST handoff/apps/web/start": accepted,
		"POST handoff/apps/web/done":  none,
		"POST handoff/apps/web/reset": none,
		"GET handoff/inventory":       sealed,
		"POST handoff/retire":         sealed,
		"POST handoff/activate":       none,
		"POST handoff/seal":           sealed,
		"GET handoff/completion":      sealed,
		"POST handoff/complete":       none,
		"POST handoff/resume":         none,
		"POST handoff/discard":        jsonReply(http.StatusConflict, api.Error{Code: "conflict", Message: "refused for secret-token"}),
		"GET lock":                    jsonReply(http.StatusOK, api.LockStatus{Locked: true, OperationID: &lockOp}),
		"GET operations/op1":          jsonReply(http.StatusOK, api.Operation{ID: "op1", Kind: "park", State: "running"}),
		"GET operations/op2":          jsonReply(http.StatusOK, api.Operation{ID: "op2", Kind: "handoff_pull", State: "succeeded"}),
		"GET operations/op3":          jsonReply(http.StatusOK, api.Operation{ID: "op3", Kind: "handoff_pull", State: "failed"}),
	}}
	a := testHandoffAgent(t, rec)
	ctx := context.Background()
	if s, err := a.status(ctx, true); err != nil || s.Phase != "parked" || s.Attempt != moveAttempt {
		t.Fatalf("status = %+v, %v", s, err)
	}
	if images, err := a.images(ctx); err != nil || len(images.Apps) != 1 {
		t.Fatalf("images = %+v, %v", images, err)
	}
	for name, admit := range map[string]func() (string, error){
		"park":  func() (string, error) { return a.park(ctx, "10.0.0.1:7710", "10.0.0.2:7710", "rid1") },
		"pull":  func() (string, error) { return a.pull(ctx, moveAttempt, "rid2") },
		"start": func() (string, error) { return a.start(ctx, "web", moveAttempt, 3, "rid3") },
	} {
		if id, err := admit(); err != nil || id != "op1" {
			t.Fatalf("%s = %q, %v", name, id, err)
		}
	}
	for name, seal := range map[string]func() ([]byte, error){
		"inventory":  func() ([]byte, error) { return a.inventory(ctx) },
		"retire":     func() ([]byte, error) { return a.retire(ctx, moveAttempt, []byte("inv")) },
		"seal":       func() ([]byte, error) { return a.seal(ctx, moveAttempt) },
		"completion": func() ([]byte, error) { return a.completion(ctx) },
	} {
		if b, err := seal(); err != nil || string(b) != "seal" {
			t.Fatalf("%s = %q, %v", name, b, err)
		}
	}
	for name, post := range map[string]func() error{
		"done":     func() error { return a.done(ctx, "web", moveAttempt, "op1") },
		"reset":    func() error { return a.reset(ctx, "web", moveAttempt) },
		"activate": func() error { return a.activate(ctx, moveAttempt, []byte("receipt")) },
		"complete": func() error { return a.complete(ctx, moveAttempt, []byte("completion")) },
		"resume":   func() error { return a.resume(ctx, moveAttempt) },
	} {
		if err := post(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	err := a.discard(ctx, moveAttempt)
	if !refusedWith(err, http.StatusConflict) || err.Error() != "agent returned HTTP 409: refused for [redacted]" {
		t.Fatalf("discard = %v", err)
	}
	if running, err := a.parkRunning(ctx); err != nil || !running {
		t.Fatalf("parkRunning = %v, %v", running, err)
	}
	if err := a.wait(ctx, "op2"); err != nil {
		t.Fatalf("wait for a succeeded operation: %v", err)
	}
	if err := a.wait(ctx, "op3"); !errors.Is(err, errOperationFailed) {
		t.Fatalf("wait for a failed operation: %v", err)
	}

	want := []string{
		"GET handoff?running=1",
		"GET handoff/images",
	}
	for i, w := range want {
		if rec.seen[i] != w {
			t.Fatalf("request %d = %q, want %q", i, rec.seen[i], w)
		}
	}
	for _, w := range []string{
		`POST handoff/park {"from":"10.0.0.1:7710","to":"10.0.0.2:7710","request_id":"rid1"}`,
		`POST handoff/images/pull {"attempt":"` + moveAttempt + `","request_id":"rid2"}`,
		`POST handoff/apps/web/start {"attempt":"` + moveAttempt + `","release_id":3,"request_id":"rid3"}`,
		`POST handoff/apps/web/done {"attempt":"` + moveAttempt + `","operation":"op1"}`,
		`POST handoff/apps/web/reset {"attempt":"` + moveAttempt + `"}`,
		`POST handoff/retire {"attempt":"` + moveAttempt + `","inventory":"aW52"}`,
		`POST handoff/activate {"attempt":"` + moveAttempt + `","receipt":"cmVjZWlwdA=="}`,
		`POST handoff/seal {"attempt":"` + moveAttempt + `"}`,
		`POST handoff/complete {"attempt":"` + moveAttempt + `","completion":"Y29tcGxldGlvbg=="}`,
		`POST handoff/resume {"attempt":"` + moveAttempt + `"}`,
		`POST handoff/discard {"attempt":"` + moveAttempt + `"}`,
		"GET handoff/inventory",
		"GET handoff/completion",
		"GET lock",
		"GET operations/op1",
	} {
		if !slices.Contains(rec.seen, w) {
			t.Errorf("no request %s in %q", w, rec.seen)
		}
	}
}

// An agent that cannot be reached, or answers what cannot be read, gives one fixed text.
func TestHandoffAgentUnreachable(t *testing.T) {
	rec := &agentRecorder{replies: map[string]func(http.ResponseWriter, []byte){
		"GET handoff":           func(w http.ResponseWriter, _ []byte) { io.WriteString(w, "{not json") }, //nolint:errcheck // The client reports a broken answer.
		"GET handoff/inventory": jsonReply(http.StatusOK, api.HandoffSealed{}),
		"POST handoff/park":     jsonReply(http.StatusAccepted, api.OperationAccepted{}),
	}}
	a := testHandoffAgent(t, rec)
	ctx := context.Background()
	if _, err := a.status(ctx, false); err != errAgentUnreachable {
		t.Fatalf("broken answer: %v", err)
	}
	if _, err := a.inventory(ctx); err != errAgentUnreachable {
		t.Fatalf("empty seal: %v", err)
	}
	if _, err := a.park(ctx, "10.0.0.1:7710", "10.0.0.2:7710", "rid"); err != errAgentUnreachable {
		t.Fatalf("no operation id: %v", err)
	}
	gone := a
	gone.t = &agentclient.Target{Base: &url.URL{Scheme: "http", Host: "127.0.0.1:1"}, Prefix: "/", Token: "secret-token"}
	if _, err := gone.status(ctx, false); err != errAgentUnreachable || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("unreachable: %v", err)
	}
}

// A park still runs only when the lock's operation is a park that is running.
func TestHandoffAgentParkRunning(t *testing.T) {
	for name, tc := range map[string]struct {
		lock api.LockStatus
		op   api.Operation
		want bool
	}{
		"no lock":           {api.LockStatus{}, api.Operation{}, false},
		"a running park":    {api.LockStatus{Locked: true}, api.Operation{Kind: "park", State: "running"}, true},
		"a park that ended": {api.LockStatus{Locked: true}, api.Operation{Kind: "park", State: "failed"}, false},
		"another kind":      {api.LockStatus{Locked: true}, api.Operation{Kind: "deploy", State: "running"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.lock.Locked {
				id := "op9"
				tc.lock.OperationID = &id
			}
			tc.op.ID = "op9"
			a := testHandoffAgent(t, &agentRecorder{replies: map[string]func(http.ResponseWriter, []byte){
				"GET lock": jsonReply(http.StatusOK, tc.lock), "GET operations/op9": jsonReply(http.StatusOK, tc.op)}})
			if got, err := a.parkRunning(context.Background()); err != nil || got != tc.want {
				t.Fatalf("parkRunning = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// handoffTransport answers each request with the next of its replies in turn, in memory, so a test runs in a synctest
// bubble.
type handoffTransport struct {
	replies []func(*http.Request) (*http.Response, error)
	reads   int
}

func (h *handoffTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	reply := h.replies[min(h.reads, len(h.replies)-1)]
	h.reads++
	return reply(r)
}

func operationReply(state string) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		body := `{"id":"op1","kind":"handoff start","state":"` + state + `"}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
}

func droppedConnection(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection reset by peer")
}

// A purge goes on without its client: one dropped connection while its operation is read does not fail it.
func TestHandoffPurgeRetriesATransientRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, _ := url.Parse("http://agent.invalid")
		target := &agentclient.Target{Project: "shop", Env: "dev", Base: base, Prefix: "/v1/projects/shop/environments/dev/", Token: "secret-token"}
		accepted := func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			jsonReply(http.StatusAccepted, purgeAccepted)(w, nil)
			return w.Result(), nil
		}
		tr := &handoffTransport{replies: []func(*http.Request) (*http.Response, error){accepted, operationReply("running"), droppedConnection, operationReply("succeeded")}}
		a := handoffAgent{c: &http.Client{Transport: tr}, t: target}
		if err := a.purge(t.Context(), moveAttempt); err != nil || tr.reads != 4 {
			t.Fatalf("purge: %v after %d requests, want nil after 4", err, tr.reads)
		}
	})
}

// One dropped connection while wait reads a handoff operation is retried with the operation read's own backoff, so the run
// sees the operation end instead of an unreachable agent (council PB-F3). A cancelled run still ends the read at once with
// its cause, not as an unreachable agent.
func TestHandoffWaitRetriesATransientRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, _ := url.Parse("http://agent.invalid")
		target := &agentclient.Target{Project: "shop", Env: "dev", Base: base, Prefix: "/v1/projects/shop/environments/dev/", Token: "secret-token"}
		tr := &handoffTransport{replies: []func(*http.Request) (*http.Response, error){operationReply("running"), droppedConnection, operationReply("succeeded")}}
		a := handoffAgent{c: &http.Client{Transport: tr}, t: target}
		if err := a.wait(t.Context(), "op1"); err != nil {
			t.Fatalf("wait after one dropped read: %v", err)
		}
		if tr.reads != 3 {
			t.Fatalf("reads %d, want 3: running, the dropped one, succeeded", tr.reads)
		}

		ctx, cancel := context.WithCancelCause(t.Context())
		stop := errors.New("the run was cancelled")
		cancelling := &handoffTransport{replies: []func(*http.Request) (*http.Response, error){func(*http.Request) (*http.Response, error) {
			cancel(stop)
			return nil, errors.New("connection reset by peer")
		}}}
		a.c = &http.Client{Transport: cancelling}
		if err := a.wait(ctx, "op1"); !errors.Is(err, stop) || cancelling.reads != 1 {
			t.Fatalf("cancelled wait: %v after %d reads, want the cause after one", err, cancelling.reads)
		}
	})
}
