package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/engine"

	"kedgr/internal/state"
)

type wireWaitEngine struct{ gateEngine }

func (wireWaitEngine) InspectService(context.Context, string) (engine.ServiceSnapshot, error) {
	return engine.ServiceSnapshot{ID: "service1", Spec: json.RawMessage(`{"Name":"demo-api-web","TaskTemplate":{"ContainerSpec":{"Labels":{}}},"Mode":{"Replicated":{"Replicas":0}}}`)}, nil
}

func (wireWaitEngine) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return nil, nil
}

func wireReadCheck(t *testing.T, name string, w *httptest.ResponseRecorder, ids ...string) {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
	}
	body := w.Body.String()
	for i, id := range ids {
		body = strings.ReplaceAll(body, id, []string{"{{SUCCESS}}", "{{FAIL}}"}[i])
	}
	path := filepath.Join("..", "api", "testdata", name)

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if body != string(want) {
		t.Fatalf("%s: got %q want %q", name, body, want)
	}
}

func TestOperationReadWire(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	ctx := t.Context()
	op, _, err := f.s.Admit(ctx, state.Admission{RequestID: "wire", ActorID: "ci", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.PutDiagnostics(ctx, op.ID, []json.RawMessage{json.RawMessage(`{"captured":"2026-11-16T10:00:00Z","legacy_note":"retained","logs":"failed\n","exit_code":1,"state":"failed","role":"web","name":"api-web","kind":"task"}`)}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.AppendEvent(ctx, op.ID, state.Event{Kind: "verify", Data: json.RawMessage(`{"step":"ready","app":"legacy","status":"ok","role":"web","check":"network"}`)}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, op.ID, state.Outcome{State: "failed", Event: json.RawMessage(`{"reason":"role web failed","state":"failed"}`)}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(f.dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE operations SET started=1700000000000, error='rollout failed and was cleaned up', reason='role web failed', reason_meta=NULL WHERE id=?`, op.ID); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, path string }{
		{"operation-read.golden", "/operations/" + op.ID},
		{"diagnostics-read.golden", "/operations/" + op.ID + "/diagnostics"},
		{"events-read.golden", "/operations/" + op.ID + "/events?progress=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name != "events-read.golden" {
				wireReadCheck(t, tc.name, f.call("GET", tc.path, apDeployToken, ""), op.ID)
				return
			}
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				r := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/lab"+tc.path, nil).WithContext(ctx)
				r.Header.Set("Authorization", "Bearer "+apDeployToken)
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() { defer close(done); f.h.ServeHTTP(w, r) }()
				defer func() { cancel(); <-done }()
				synctest.Wait()
				select {
				case <-done:
					wireReadCheck(t, tc.name, w, op.ID)
				default:
					t.Fatal("terminal event stream did not finish")
				}
			})
		})
	}
	run, _, err := f.s.Admit(ctx, state.Admission{RequestID: "wire-output", ActorID: "ci", Kind: "run", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.RecordIntent(ctx, run.ID, state.Intent{Ordinal: 1, Kind: "exec", Desired: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.MarkStep(ctx, run.ID, 1, "finished", json.RawMessage(`{"output":"done\n","exit_code":3}`)); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, run.ID, state.Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	t.Run("operation-output.golden", func(t *testing.T) {
		wireReadCheck(t, "operation-output.golden", f.call("GET", "/operations/"+run.ID+"/output", apAdminToken, ""))
	})

}

func TestHistoryReadWire(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	ctx := context.Background()
	success, _, err := f.s.Admit(ctx, state.Admission{RequestID: "wire-ok", ActorID: "ci", ActorName: "ci", Kind: "deploy", App: "api", Commit: "abc", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, success.ID, state.Outcome{State: "succeeded", SchemaBefore: "v0", SchemaAfter: "v1", Release: &state.Release{App: "api", Digest: "sha256:wire", Commit: "abc", Tag: "v1", Manifest: []byte(apManifestSource), Bindings: []state.Binding{{App: "api", Role: "web", Name: "demo-api-web", ServiceID: "service1"}}}}); err != nil {
		t.Fatal(err)
	}
	failed, _, err := f.s.Admit(ctx, state.Admission{RequestID: "wire-fail", ActorID: "ci", ActorName: "ci", Kind: "deploy", App: "api", Commit: "def", Modified: true, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, failed.ID, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(f.dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{`UPDATE releases SET created=1700000000000`, `UPDATE operations SET started=1700000001000, error='rollout failed and was cleaned up', reason='role web failed', reason_meta=NULL WHERE request_id='wire-fail'`, `UPDATE audit SET created=1700000002000`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ name, path, token string }{
		{"history-read.golden", "/history/api", apReadToken},
		{"history-empty.golden", "/history/other", apReadToken},
		{"applied-read.golden", "/applied/api", apReadToken},
		{"audit-read.golden", "/audit", apAdminToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wireReadCheck(t, tc.name, f.call("GET", tc.path, tc.token, ""), success.ID, failed.ID)
		})
	}
	engine1 := wireWaitEngine{}
	f.ctrl.Engine = engine1
	f.ctrl.Hosts = hostOf(engine1)
	t.Run("wait-read.golden", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			wireReadCheck(t, "wait-read.golden", f.call("GET", "/wait/api", apReadToken, ""))
		})
	})
	empty, _, err := f.s.Admit(ctx, state.Admission{RequestID: "empty-digest", ActorID: "ci", Kind: "deploy", App: "empty", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, empty.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "empty", Manifest: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE releases SET created=1700000000000 WHERE app='empty'`); err != nil {
		t.Fatal(err)
	}
	t.Run("history-empty-digest.golden", func(t *testing.T) {
		wireReadCheck(t, "history-empty-digest.golden", f.call("GET", "/history/empty", apReadToken, ""), empty.ID)
	})

}

func TestLegacyReleaseProjectionWire(t *testing.T) {
	got, err := json.Marshal(publicRelease(state.Release{App: "empty"}))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"app":"empty","commit":"","created":"0001-01-01T00:00:00Z","digest":"","id":0}`
	if string(got) != want {
		t.Fatalf("release: %s want %s", got, want)
	}
}
