package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/state"
)

type waitPauseEngine struct {
	planEngine
	status              string
	refs, lists, probes []string
}

func (f *waitPauseEngine) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.refs = append(f.refs, ref)
	if ref != "app-web" && ref != "wait-service" {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return engine.ServiceSnapshot{ID: "wait-service", Spec: json.RawMessage(`{"Name":"app-web","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Labels":{"kedgr.operation":"wait-generation"}}}}`), UpdateStatus: engine.UpdateStatus{State: f.status, Message: "MANAGER-PAUSE-CANARY password=not-a-real-password"}}, nil
}
func (f *waitPauseEngine) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.lists = append(f.lists, id)
	return []engine.ServiceTask{{ID: "wait-task", ServiceID: "wait-service", ContainerID: "wait-container", NodeID: "kedgrtestnode000000000000", Slot: 1, State: "running", DesiredState: "running", Labels: map[string]string{"kedgr.operation": "wait-generation"}}}, nil
}
func (f *waitPauseEngine) InspectContainerHealth(_ context.Context, id string) (string, error) {
	f.probes = append(f.probes, id)
	return "healthy", nil
}
func TestWaitPauseIsAPublicRefusal(t *testing.T) {
	for _, status := range []string{"paused", "rollback_paused"} {
		t.Run(status, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := openIngressStore(t)
				ctx := t.Context()
				op, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-wait", ActorID: "admin", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				manifest := []byte(`{"project":"demo","apps":{"app":{"kind":"image","image":"example/web","roles":{"web":{"replicas":1,"health":{"test":["CMD","true"]}}}}}}`)
				if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Manifest: manifest, Digest: "example/web@sha256:" + strings.Repeat("a", 64), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "wait-service"}}}}); err != nil {
					t.Fatal(err)
				}
				var logs bytes.Buffer
				logger := slog.New(slog.NewJSONHandler(&logs, nil))
				f := &waitPauseEngine{status: status}
				c := &deploy.Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "lab", Log: logger}
				token := "bty.demo.lab." + strings.Repeat("a", 64)
				cfg := Config{Project: "demo", Environment: "lab", Tokens: []Token{{Digest: Digest(token), Scope: "read"}}}
				h := NewDeploymentHandler(cfg, nil, nil, c)
				r := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/lab/wait/app?role=web", nil).WithContext(logctx.With(ctx, logger))
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var body struct {
					Code    api.ErrorCode `json:"code"`
					Message string        `json:"message"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if w.Code != 400 || body.Code != api.CodeOperationFailed || body.Message != "service update did not complete" {
					t.Errorf("HTTP %d code=%q message=%q body=%s, want 400 / operation_failed / service update did not complete", w.Code, body.Code, body.Message, w.Body.String())
				}
				for _, canary := range []string{"MANAGER-PAUSE-CANARY", "not-a-real-password"} {
					if strings.Contains(w.Body.String(), canary) || strings.Contains(logs.String(), canary) {
						t.Errorf("manager canary %q leaked: body=%s logs=%s", canary, w.Body.String(), logs.String())
					}
				}
				if !slices.Equal(f.refs, []string{"app-web", "wait-service"}) {
					t.Errorf("inspection refs=%v, want [app-web wait-service]", f.refs)
				}
				if !slices.Equal(f.lists, []string{"wait-service"}) {
					t.Errorf("task listings=%v, want [wait-service]", f.lists)
				}
				if len(f.probes) != 0 {
					t.Errorf("health probes=%v, want none for paused service", f.probes)
				}
				if _, err := s.Active(ctx); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("active operation error=%v, want sql.ErrNoRows", err)
				}
				history, err := s.History(ctx, "app")
				if err != nil || len(history) != 1 {
					t.Errorf("release history rows=%d err=%v, want 1 seed row", len(history), err)
				}
				operations, err := s.DeployHistory(ctx, "app")
				if err != nil || len(operations) != 0 {
					t.Errorf("operation history rows=%d err=%v, want 0 failed rows", len(operations), err)
				}
				audit, err := s.AuditLog(ctx, 100)
				if err != nil || len(audit) != 2 {
					t.Errorf("audit rows=%d err=%v, want only the seed admission and completion", len(audit), err)
				} else {
					for n, outcome := range []string{"succeeded", "accepted"} {
						if audit[n].OperationID != op.ID || audit[n].Action != "deploy" || audit[n].Outcome != outcome {
							t.Errorf("audit[%d]=%+v, want seed deploy / %s", n, audit[n], outcome)
						}
					}
				}
			})
		})
	}
}
