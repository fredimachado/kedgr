package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func TestIngressStatusHandlerWire(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	w := f.call("GET", "/ingress/status", apReadToken, "")
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	want, err := os.ReadFile(filepath.Join("..", "api", "testdata", "read8-ingress-status.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if w.Body.String() != string(want) {
		t.Fatalf("body %q want %q", w.Body.String(), want)
	}
}

// failedTasks is a cluster that has the connector's service and cannot list its tasks.
type failedTasks struct{ planEngine }

func (failedTasks) InspectService(context.Context, string) (engine.ServiceSnapshot, error) {
	return engine.ServiceSnapshot{ID: "connector-id", Spec: json.RawMessage(`{"Mode":{"Replicated":{"Replicas":1}}}`)}, nil
}
func (failedTasks) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return nil, errors.New("private task failure")
}

// Without the connector's task list there is no status: the route answers its fixed failure, not a partial status.
func TestIngressStatusTaskReadFailure(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	ctx := t.Context()
	op, _, err := f.s.Admit(ctx, state.Admission{RequestID: "connector", ActorID: "ci", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetIngress(ctx, op.ID, state.IngressState{AccountID: "acct", APITokenSecret: "CF_TOKEN", TunnelID: "tunnel", TunnelName: "demo-lab"}); err != nil {
		t.Fatal(err)
	}
	release := &state.Release{App: manifest.ConnectorAppName, Digest: "digest", Manifest: []byte(`{}`), Bindings: []state.Binding{{App: manifest.ConnectorAppName, Role: "connector", Name: "demo-lab-ingress-connector", ServiceID: "connector-id"}}}
	if err := f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: release}); err != nil {
		t.Fatal(err)
	}
	f.ctrl.Engine = failedTasks{}
	w := f.call("GET", "/ingress/status", apReadToken, "")
	if w.Code != 503 || !strings.Contains(w.Body.String(), "ingress status unavailable") {
		t.Errorf("status %d: %s; want 503 ingress status unavailable", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "configured") || strings.Contains(w.Body.String(), "private") {
		t.Errorf("the failure holds a partial status or its cause: %s", w.Body.String())
	}
}
