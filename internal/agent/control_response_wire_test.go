package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestKeyRotationExecuteWire(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	body, err := os.ReadFile(filepath.Join("..", "api", "testdata", "control-execute.json"))
	if err != nil {
		t.Fatal(err)
	}
	oldID := f.s.KeyID()
	if oldID != "c42f09266aabacab" {
		t.Fatalf("initial key ID = %q", oldID)
	}
	w := f.call("POST", "/key/rotate", apAdminToken, string(body))
	newID := f.s.KeyID()
	if newID == "" || newID == oldID {
		t.Fatalf("rotation did not change key ID: %q -> %q", oldID, newID)
	}
	want := fmt.Sprintf("{\"old_key_id\":\"c42f09266aabacab\",\"new_key_id\":%q,\"values\":1,\"key_file\":%q}\n", newID, filepath.Join(f.dir, "key"))
	if w.Code != 200 || w.Body.String() != want {
		t.Fatalf("key: %d %q, want %q", w.Code, w.Body.String(), want)
	}
}

func TestRecoveryStepWire(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	ctx := t.Context()
	op, _, err := f.s.Admit(ctx, state.Admission{RequestID: "stuck", ActorID: "a", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	step := state.Intent{Ordinal: 7, Kind: "update", Role: "web", Name: "demo-api-web", ServiceID: "service-123", Desired: []byte(`{}`)}
	if err := f.s.RecordIntent(ctx, op.ID, step); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, op.ID, state.Outcome{State: "recovery_required", Public: reason.RecordOf(reason.Fixed(reason.ServiceRecoveryRequired), reason.Reason{})}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join("..", "api", "testdata", "control-resolve.json"))
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/operations/"+op.ID+"/resolve", apAdminToken, string(body))
	want := fmt.Sprintf("{\"operation_id\":%q,\"kind\":\"deploy\",\"app\":\"api\",\"error\":\"service recovery required\",\"steps\":[{\"ordinal\":7,\"kind\":\"update\",\"role\":\"web\",\"name\":\"demo-api-web\",\"service_id\":\"service-123\",\"phase\":\"intent\"}],\"resolved\":false}\n", op.ID)
	if w.Code != 200 || w.Body.String() != want {
		t.Fatalf("recovery: %d %q, want %q", w.Code, w.Body.String(), want)
	}
}
