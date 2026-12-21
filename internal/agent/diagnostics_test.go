package agent

import (
	"context"
	"encoding/json"
	"errors"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type diagnosticsFixture struct {
	h              http.Handler
	store          *state.Store
	read, deployer string
	failed, clean  string
}

func newDiagnosticsFixture(t *testing.T) diagnosticsFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	failed, _, err := s.Admit(ctx, state.Admission{RequestID: "r1", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.PutDiagnostics(ctx, failed.ID, []json.RawMessage{json.RawMessage(`{"kind":"task","name":"proj-app-web","role":"web","state":"failed","exit_code":1,"logs":"config: REQUIRED_SETTING is missing\n","captured":"2026-11-16T10:00:00Z"}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, failed.ID, state.Outcome{State: "failed", Public: reason.RecordOf(reason.Fixed(reason.RolloutFailedCleanedUp), reason.TaskExit("web", 1))}); err != nil {
		t.Fatal(err)
	}
	clean, _, err := s.Admit(ctx, state.Admission{RequestID: "r2", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, clean.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	read := "bty.demo.lab." + strings.Repeat("a", 64)
	deployer := "bty.demo.lab." + strings.Repeat("b", 64)
	cfg := Config{Project: "demo", Environment: "lab", Tokens: []Token{{Digest: Digest(read), Scope: "read"}, {Digest: Digest(deployer), Scope: "deploy"}}}
	return diagnosticsFixture{h: NewDeploymentHandler(cfg, nil, nil, &deploy.Controller{Store: s}), store: s, read: read, deployer: deployer, failed: failed.ID, clean: clean.ID}
}

func (f diagnosticsFixture) get(path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/v1/projects/demo/environments/lab"+path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func TestDiagnosticsNeedDeployScope(t *testing.T) {
	f := newDiagnosticsFixture(t)
	path := "/operations/" + f.failed + "/diagnostics"
	if w := f.get(path, f.read); w.Code != 403 || strings.Contains(w.Body.String(), "REQUIRED_SETTING") {
		t.Fatalf("read token: %d %s", w.Code, w.Body.String())
	}
	if w := f.get(path, ""); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	w := f.get(path, f.deployer)
	if w.Code != 200 {
		t.Fatalf("deploy token: %d %s", w.Code, w.Body.String())
	}
	var got struct {
		OperationID string `json:"operation_id"`
		Reason      string `json:"reason"`
		Diagnostics []struct {
			Kind     string `json:"kind"`
			ExitCode int    `json:"exit_code"`
			Logs     string `json:"logs"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.OperationID != f.failed || got.Reason != "role web: task exited with code 1" || len(got.Diagnostics) != 1 || got.Diagnostics[0].ExitCode != 1 || !strings.Contains(got.Diagnostics[0].Logs, "REQUIRED_SETTING is missing") {
		t.Fatalf("response %s", w.Body.String())
	}
}

func TestDiagnosticsAreNotFoundForUnknownOrSuccessfulOperations(t *testing.T) {
	f := newDiagnosticsFixture(t)
	for _, tc := range []struct{ id, message string }{{f.clean, "no diagnostics for this operation"}, {"unknown", "not found"}} {
		w := f.get("/operations/"+tc.id+"/diagnostics", f.deployer)
		var got api.Error
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 404 || got.Code != "not_found" || got.Message != tc.message {
			t.Fatalf("%s: %d %s: %v", tc.id, w.Code, w.Body.String(), err)
		}
	}
	r := httptest.NewRequest("POST", "/v1/projects/demo/environments/lab/operations/"+f.failed+"/diagnostics", nil)
	r.Header.Set("Authorization", "Bearer "+f.deployer)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	if w.Code != 405 {
		t.Fatalf("POST: %d", w.Code)
	}
}

func TestOperationHistoryAndEventsCarryTheReasonButNotTheLogs(t *testing.T) {
	f := newDiagnosticsFixture(t)
	w := f.get("/operations/"+f.failed, f.read)
	var op map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op["reason"] != "role web: task exited with code 1" || op["error"] != "rollout failed and was cleaned up" {
		t.Fatalf("operation %s", w.Body.String())
	}
	if _, hasMeta := op["reason_meta"]; hasMeta {
		t.Fatalf("operation leaked reason_meta: %s", w.Body.String())
	}
	if w = f.get("/operations/"+f.clean, f.read); strings.Contains(w.Body.String(), `"reason"`) {
		t.Fatalf("a successful operation has no reason: %s", w.Body.String())
	}
	w = f.get("/history/app", f.read)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"reason":"role web: task exited with code 1"`) || strings.Contains(w.Body.String(), "REQUIRED_SETTING") {
		t.Fatalf("history %s", w.Body.String())
	}
	w = f.get("/operations/"+f.failed+"/events", f.read)
	if !strings.Contains(w.Body.String(), `"reason":"role web: task exited with code 1"`) || strings.Contains(w.Body.String(), "REQUIRED_SETTING") {
		t.Fatalf("events %s", w.Body.String())
	}
	w = f.get("/operations/"+f.failed+"/diagnostics", f.deployer)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"reason":"role web: task exited with code 1"`) {
		t.Fatalf("diagnostics %s", w.Body.String())
	}
}

func TestOperationReasonIsDroppedWhenItIsNotPublic(t *testing.T) {
	for _, bad := range []string{"role web: password=hunter2\nsecond line", strings.Repeat("x", 301), "cafÃƒÂ©"} {
		if got := publicOperationReason(state.Operation{State: "recovery_required", Reason: bad}); got != "" {
			t.Fatalf("unsafe legacy reason %q was kept as %q", bad, got)
		}
		if got := publicOperationReason(state.Operation{State: "failed", Err: "private error", Reason: bad}); got != "operation failed" {
			t.Fatalf("unsafe legacy failed reason %q = %q, want operation failed", bad, got)
		}
	}
	if got := publicOperationReason(state.Operation{State: "failed", Reason: "role web: task exited with code 1"}); got != "role web: task exited with code 1" {
		t.Fatalf("public legacy reason dropped: %q", got)
	}
	// A typed record projects directly and ignores any unsafe string columns.
	typed := reason.RecordOf(reason.Fixed(reason.RolloutFailedCleanedUp), reason.TaskExit("web", 1))
	if got := publicOperationReason(state.Operation{State: "failed", Err: "private", Reason: "bad\nline", Public: typed}); got != "role web: task exited with code 1" {
		t.Fatalf("typed reason = %q, want role web: task exited with code 1", got)
	}
}

type failedComposeNetwork struct{ deployEngineHost }

func (failedComposeNetwork) InspectNetwork(context.Context, string) (engine.Network, error) {
	return engine.Network{}, errors.New("private Docker diagnostic")
}

func (failedComposeNetwork) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return nil, nil
}
func (failedComposeNetwork) VolumeExists(context.Context, string) (bool, error) { return false, nil }

type unusedComposeRunner struct{}

func (unusedComposeRunner) Run(context.Context, engine.ComposeRun) ([]byte, []byte, error) {
	return nil, nil, errors.New("unexpected Compose invocation")
}

func TestComposePreflightDiagnosticsAreAvailableOverHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, operationError, check, category string
		registry                              bool
	}{
		{"overlay inspection", "overlay network unavailable", "compose overlay network", "check failed", false},
		{"missing registry credential", "registry credential unavailable", "compose registry credentials", "credential unavailable", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDiagnosticsFixture(t)
			ctx := context.Background()
			engine1 := failedComposeNetwork{}
			c := &deploy.Controller{Store: f.store, Project: "demo", Environment: "lab", StateDir: t.TempDir(), Engine: engine1, Hosts: hostOf(engine1), Compose: unusedComposeRunner{}}
			m := manifest.Manifest{Project: "demo", Network: "demo", Apps: map[string]manifest.App{"web": {Kind: "compose", File: "compose.yaml"}}}
			if tc.registry {
				m.Registries = map[string]manifest.Registry{"registry.example": {Username: "robot", PasswordSecret: "ABSENT"}}
			}
			req := deploy.Request{DeployRequest: api.DeployRequest{RequestID: "compose-preflight", Kind: "deploy", App: "web", Manifest: m, ComposeFile: "services:\n  web:\n    image: alpine:3.20\n"}}
			op, created, err := c.Admit(ctx, deploy.Actor{ID: "admin", Admin: true}, req)
			if err != nil || !created {
				t.Fatalf("admit created=%v: %v", created, err)
			}
			if err := c.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			result, err := f.store.Operation(ctx, op.ID)
			if err != nil || result.State != "failed" || result.Err != tc.operationError {
				t.Fatalf("operation %+v: %v", result, err)
			}
			f.h = NewDeploymentHandler(Config{Project: "demo", Environment: "lab", Tokens: []Token{{Digest: Digest(f.deployer), Scope: "deploy"}}}, nil, nil, c)
			w := f.get("/operations/"+op.ID+"/diagnostics", f.deployer)
			if w.Code != http.StatusOK {
				t.Fatalf("diagnostics HTTP %d: %s", w.Code, w.Body.String())
			}
			var got struct {
				Diagnostics []api.Diagnostic `json:"diagnostics"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Diagnostics) != 1 || got.Diagnostics[0].Kind != "preflight" || got.Diagnostics[0].Name != tc.check || got.Diagnostics[0].Error != tc.category {
				t.Fatalf("diagnostics: %s", w.Body.String())
			}
			stored, err := f.store.Diagnostics(ctx, op.ID)
			if err != nil || len(stored) != 1 {
				t.Fatalf("stored diagnostics %s: %v", stored, err)
			}
			var item api.Diagnostic
			if err := json.Unmarshal(stored[0], &item); err != nil || item.Kind != "preflight" || item.Name != tc.check || item.Error != tc.category {
				t.Fatalf("stored diagnostic %s: %v", stored[0], err)
			}
			if strings.Contains(w.Body.String(), "private Docker diagnostic") {
				t.Fatal("diagnostics exposed Docker error")
			}
		})
	}
}
