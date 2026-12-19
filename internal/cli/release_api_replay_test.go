package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/state"
)

func releaseLoad(t *testing.T, path string) (map[string][]byte, map[string]releaseResponse) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(path, "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	var src releaseSource
	if err := json.Unmarshal(raw, &src); err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]byte{}
	responses := map[string]releaseResponse{}
	for _, a := range src.Artifacts {
		body, err := os.ReadFile(filepath.Join(path, a.File))
		if err != nil {
			t.Fatal(err)
		}
		bodies[a.File] = body
		if a.Producer == "agent" {
			responses[a.File] = releaseResponse{Body: body, Status: a.Status, Location: a.Location, Approval: a.Approval, ContentType: a.ContentType}
		}
	}
	return bodies, responses
}

func releaseObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil || v == nil {
		t.Fatalf("invalid JSON object: %s (%v)", data, err)
	}
	return v
}
func releaseEqualJSON(t *testing.T, got, want []byte) {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(got, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("JSON differs: got %s want %s", got, want)
	}
}
func releaseHeaders(t *testing.T, got, want releaseResponse) {
	t.Helper()
	if got.Status != want.Status || got.Approval != want.Approval || (want.Location == "" && got.Location != "") {
		t.Fatalf("response status/approval: %+v want %+v", got, want)
	}
	for _, v := range []string{got.ContentType, want.ContentType} {
		if _, _, err := mime.ParseMediaType(v); err != nil {
			t.Fatalf("content type %q: %v", v, err)
		}
	}
	a, _, _ := mime.ParseMediaType(got.ContentType)
	b, _, _ := mime.ParseMediaType(want.ContentType)
	if a != b {
		t.Fatalf("content type %q want %q", a, b)
	}
}
func releaseAccepted(t *testing.T, r releaseResponse) (string, string) {
	t.Helper()
	o := releaseObject(t, r.Body)
	id, ok := o["operation_id"].(string)
	if !ok || id == "" {
		t.Fatalf("missing operation_id: %s", r.Body)
	}
	events := releasePrefix + "operations/" + id + "/events"
	if r.Status != 202 || o["events_url"] != events || r.Location != events {
		t.Fatalf("admission: status %d body %s location %q, want events_url and Location %q", r.Status, r.Body, r.Location, events)
	}
	return id, events
}
func releaseAdmission(t *testing.T, path string) {
	bodies, old := releaseLoad(t, path)
	fresh := captureAgentResponsesChecked(t, bodies["cli-deploy.golden"], func(op state.Operation) {
		if op.RequestID != "r" || op.App != "api" || op.Commit != "abc123" {
			t.Fatalf("admitted operation: %+v", op)
		}
		req := releaseObject(t, op.PublicRequest)
		if req["app"] != "api" || req["commit"] != "abc123" || req["version"] != "sha256:"+strings.Repeat("a", 64) {
			t.Fatalf("public request: %s", op.PublicRequest)
		}
	})
	a, b := fresh["agent-accepted.golden"], old["agent-accepted.golden"]
	releaseAccepted(t, a)
	releaseAccepted(t, b)
	releaseHeaders(t, a, b)
	got, want := releaseObject(t, a.Body), releaseObject(t, b.Body)
	for _, object := range []map[string]any{got, want} {
		object["operation_id"], object["events_url"] = "<id>", "<events>"
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("admission members differ: %v / %v", got, want)
	}
}

func releaseHTTP(r releaseResponse) *http.Response {
	w := httptest.NewRecorder()
	if r.Location != "" {
		w.Header().Set("Location", r.Location)
	}
	if r.Approval != "" {
		w.Header().Set("Berthy-Approval", r.Approval)
	}
	if r.ContentType != "" {
		w.Header().Set("Content-Type", r.ContentType)
	}
	w.WriteHeader(r.Status)
	_, _ = w.Write(r.Body)
	return w.Result()
}
func releaseClient(t *testing.T, serve func(*http.Request) releaseResponse) {
	t.Helper()
	old := newDeploymentHTTPClient
	t.Cleanup(func() { newDeploymentHTTPClient = old })
	newDeploymentHTTPClient = func() *http.Client {
		return &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Body != nil {
				defer r.Body.Close()
			}
			return releaseHTTP(serve(r)), nil
		})}
	}
}
func releaseCLIArgs(t *testing.T) []string {
	t.Helper()
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	config := envCLIConfig(t, "http://127.0.0.1:1", "lab")
	manifest := secretManifestDir(t, "project: demo\nnetwork: overlay\napps:\n  api:\n    kind: image\n    image: ghcr.io/acme/api\n    roles:\n      web: {}\n")
	return []string{"deploy", "api", "-e", "lab", "--config", config, "--manifest-dir", manifest, "--version", "sha256:" + strings.Repeat("a", 64), "--commit", "abc123", "--request-id", "r"}
}
func releaseCLIDeploy(t *testing.T, path string) {
	bodies, old := releaseLoad(t, path)
	id, events := releaseAccepted(t, old["agent-accepted.golden"])
	args := releaseCLIArgs(t)
	var calls []string
	synctest.Test(t, func(t *testing.T) {
		releaseClient(t, func(r *http.Request) releaseResponse {
			calls = append(calls, r.Method+" "+r.URL.Path)
			switch r.Method + " " + r.URL.Path {
			case "POST " + releasePrefix + "deploys":
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				releaseEqualJSON(t, body, bodies["cli-deploy.golden"])
				obj := releaseObject(t, body)
				for _, key := range []string{"dry_run", "expected_applied"} {
					if _, ok := obj[key]; ok {
						t.Errorf("request contains %s", key)
					}
				}
				return old["agent-accepted.golden"]
			case "GET " + events:
				return old["agent-events.golden"]
			case "GET " + releasePrefix + "operations/" + id:
				return old["agent-operation.golden"]
			default:
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				return releaseResponse{Status: 500}
			}
		})
		var out, errs bytes.Buffer
		code := Run(args, &out, &errs)
		if code != 1 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
		}
		lines := strings.Split(out.String(), "\n")
		for _, want := range []string{"id: " + id, "state: failed", "error: deployment preflight failed"} {
			if !slices.Contains(lines, want) {
				t.Errorf("summary missing line %q: stdout %q, stderr %q", want, out.String(), errs.String())
			}
		}
	})
	want := []string{"POST " + releasePrefix + "deploys", "GET " + events, "GET " + releasePrefix + "operations/" + id}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("requests %v, want %v", calls, want)
	}
}

type operationEvent = agentclient.OperationEvent

// The capture script copies its test file into older tags, which still provide this parser signature.
func readOperationEvents(body io.Reader, after uint64, accept func(operationEvent)) (uint64, error) {
	client := &http.Client{Transport: progressRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
	})}
	target := &agentclient.Target{Base: &url.URL{Scheme: "http", Host: "release.invalid"}, Prefix: releasePrefix, Token: releaseReadToken}
	cursor, _, err := agentclient.ReadOperationEvents(context.Background(), client, target, "op", agentclient.OperationEventOptions{After: after}, func(event operationEvent) error {
		accept(event)
		return nil
	})
	return cursor, err
}

type releaseExchange struct {
	operation map[string]any
	terminal  map[string]any
	frames    []operationEvent
}

func releaseExchangeRead(t *testing.T, records map[string]releaseResponse, reason string) releaseExchange {
	t.Helper()
	id, _ := releaseAccepted(t, records["agent-accepted.golden"])
	doc := records["agent-operation.golden"]
	stream := records["agent-events.golden"]
	if doc.Status != 200 || stream.Status != 200 {
		t.Fatalf("read status %d stream status %d", doc.Status, stream.Status)
	}
	op := releaseObject(t, doc.Body)
	for _, key := range []string{"id", "state", "kind", "app", "commit", "started", "error"} {
		if _, ok := op[key]; !ok {
			t.Fatalf("operation missing %s: %s", key, doc.Body)
		}
	}
	if op["id"] != id || op["state"] != "failed" || op["kind"] != "deploy" || op["app"] != "api" || op["commit"] != "abc123" || op["error"] != "deployment preflight failed" {
		t.Fatalf("operation: %s", doc.Body)
	}
	if got, present := op["reason"]; (reason == "" && present) || (reason != "" && got != reason) {
		t.Fatalf("operation reason: got %v, want %q", got, reason)
	}
	for _, key := range []string{"schema_before", "schema_after"} {
		if _, ok := op[key]; ok {
			t.Fatalf("unexpected optional member %s", key)
		}
	}
	started, ok := op["started"].(string)
	if !ok {
		t.Fatal("invalid started")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, started)
	if err != nil || timestamp.IsZero() {
		t.Fatalf("started %q: %v", started, err)
	}
	var frames []operationEvent
	cursor, err := readOperationEvents(bytes.NewReader(stream.Body), 0, func(e operationEvent) { frames = append(frames, e) })
	if err != nil || cursor != 2 || len(frames) != 3 || frames[0].ID != 1 || frames[0].Kind != "accepted" || frames[1].ID != 2 || frames[1].Kind != "failed" || frames[2].ID != 0 || frames[2].Kind != "terminal" {
		t.Fatalf("events cursor %d frames %+v: %v", cursor, frames, err)
	}
	failed := []byte(`{}`)
	if reason != "" {
		failed, err = json.Marshal(api.OutcomeEvent{State: "failed", Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
	}
	releaseEqualJSON(t, frames[1].Data, failed)
	terminal := releaseObject(t, frames[2].Data)
	nested, ok := terminal["operation"].(map[string]any)
	if !ok || terminal["status"] != "failed" {
		t.Fatalf("terminal: %s", frames[2].Data)
	}
	nestedTime, ok := nested["started"].(string)
	if !ok {
		t.Fatal("missing terminal started")
	}
	parsed, err := time.Parse(time.RFC3339Nano, nestedTime)
	if err != nil || !timestamp.Equal(parsed) {
		t.Fatal("terminal timestamp differs")
	}
	nested["started"] = started
	if !reflect.DeepEqual(op, nested) {
		t.Fatalf("terminal operation differs: %s", frames[2].Data)
	}
	// Exercise the public client decoder against the historical or fresh operation body.
	base, _ := url.Parse("http://127.0.0.1:1")
	client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != releasePrefix+"operations/"+id {
			t.Errorf("operation request %s %s", r.Method, r.URL.Path)
		}
		return releaseHTTP(doc), nil
	})}
	decoded, result, err := agentclient.ReadOperation(context.Background(), client, &agentclient.Target{Base: base, Prefix: releasePrefix, Token: releaseReadToken}, id)
	if err != nil || result.Status != 200 || decoded.ID != id || decoded.State != "failed" || decoded.Kind != "deploy" || decoded.App != "api" || decoded.Commit != "abc123" || !decoded.Started.Equal(timestamp) || decoded.Error != "deployment preflight failed" || decoded.Reason != reason {
		t.Fatalf("decoded operation %+v, status %d: %v", decoded, result.Status, err)
	}
	delete(op, "id")
	delete(op, "started")
	delete(nested, "id")
	delete(nested, "started")
	// v0.8.0 operation_watch.go uses json.Unmarshal for status and decodes event
	// payloads into any; operation_events.go checks json.Valid, not member names.
	// Compare the unchanged contract after checking this tolerated addition above.
	delete(op, "reason")
	delete(nested, "reason")
	return releaseExchange{operation: op, terminal: terminal, frames: frames}
}
func releaseOperationEvents(t *testing.T, path string) {
	bodies, old := releaseLoad(t, path)
	fresh := captureAgentResponses(t, bodies["cli-deploy.golden"])
	for _, name := range []string{"agent-operation.golden", "agent-events.golden"} {
		releaseHeaders(t, fresh[name], old[name])
	}
	synctest.Test(t, func(t *testing.T) {
		a := releaseExchangeRead(t, fresh, "deploy failed before the rollout: deployment plan")
		b := releaseExchangeRead(t, old, "")
		if !reflect.DeepEqual(a.operation, b.operation) || !reflect.DeepEqual(a.terminal, b.terminal) {
			t.Fatalf("operation or terminal differs: %+v / %+v", a, b)
		}
		for i := 0; i < 2; i++ {
			if a.frames[i].ID != b.frames[i].ID || a.frames[i].Kind != b.frames[i].Kind {
				t.Fatalf("frame %d differs", i)
			}
			if i == 0 {
				releaseEqualJSON(t, a.frames[i].Data, b.frames[i].Data)
			}
		}
	})
}
func releaseApprovalPlan(t *testing.T, path string) {
	bodies, old := releaseLoad(t, path)
	fresh := captureAgentResponses(t, bodies["cli-deploy.golden"])
	a, b := fresh["agent-held.golden"], old["agent-held.golden"]
	releaseHeaders(t, a, b)
	if a.Status != 202 || a.Approval != "pending" {
		t.Fatalf("held: %+v", a)
	}
	type held struct {
		ID      string
		Expires time.Time
		Plan    json.RawMessage
	}
	readHeld := func(body []byte) held {
		t.Helper()
		var fields map[string]json.RawMessage
		var h held
		if json.Unmarshal(body, &fields) != nil {
			t.Fatal("invalid held response")
		}
		id, hasID := fields["approval_id"]
		expires, hasExpiry := fields["expires"]
		plan, hasPlan := fields["plan"]
		if !hasID || !hasExpiry || !hasPlan || json.Unmarshal(id, &h.ID) != nil || json.Unmarshal(expires, &h.Expires) != nil || h.Expires.IsZero() {
			t.Fatalf("missing or invalid held response fields: %s", body)
		}
		if _, err := hex.DecodeString(h.ID); err != nil || len(h.ID) != 32 {
			t.Fatalf("invalid approval id %q", h.ID)
		}
		h.Plan = plan
		return h
	}
	x, y := readHeld(a.Body), readHeld(b.Body)
	if !bytes.Equal(x.Plan, y.Plan) || !bytes.Contains(x.Plan, []byte("[redacted]")) {
		t.Fatalf("approval plans differ: %s / %s", x.Plan, y.Plan)
	}
	var plan map[string]json.RawMessage
	var message string
	if json.Unmarshal(y.Plan, &plan) != nil || json.Unmarshal(plan["message"], &message) != nil || !strings.Contains(message, "[redacted]") {
		t.Fatalf("historical plan missing redacted message: %s", y.Plan)
	}
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	config := envCLIConfig(t, "http://127.0.0.1:1", "lab")
	var calls int
	releaseClient(t, func(r *http.Request) releaseResponse {
		calls++
		if r.Method != "POST" || r.URL.Path != releasePrefix+"lock/acquire" {
			t.Errorf("unexpected lock request %s %s", r.Method, r.URL.Path)
		}
		return b
	})
	var out, errs bytes.Buffer
	code := Run([]string{"lock", "acquire", "-e", "lab", "--config", config, "--message", "freeze"}, &out, &errs)
	text := out.String() + errs.String()
	if code != 3 || calls != 1 || !strings.Contains(text, y.ID) || !strings.Contains(text, "lock acquire") {
		t.Fatalf("lock exit %d calls %d stdout %q stderr %q", code, calls, out.String(), errs.String())
	}
	if !slices.Contains(strings.Split(out.String(), "\n"), "  message: "+message) {
		t.Fatalf("lock output missing complete message %q: %q", message, out.String())
	}
}
func releasePublicErrors(t *testing.T, path string) {
	bodies, old := releaseLoad(t, path)
	fresh := captureAgentResponses(t, bodies["cli-deploy.golden"])
	for _, tc := range []struct {
		name          string
		status        int
		code, message string
		invalid       bool
	}{{"agent-bad-request.golden", 400, "bad_request", "invalid request", true}, {"agent-forbidden.golden", 403, "forbidden", "forbidden", false}} {
		a, b := fresh[tc.name], old[tc.name]
		releaseHeaders(t, a, b)
		if a.Status != tc.status {
			t.Fatalf("%s status %d", tc.name, a.Status)
		}
		releaseEqualJSON(t, a.Body, b.Body)
		obj := releaseObject(t, b.Body)
		if obj["code"] != tc.code || obj["message"] != tc.message || agentclient.Message(b.Status, b.Body) != fmt.Sprintf("agent returned HTTP %d: %s", tc.status, tc.message) || agentclient.InvalidRequest(b.Status, b.Body) != tc.invalid {
			t.Fatalf("error contract %s: %s", tc.name, b.Body)
		}
	}
}
