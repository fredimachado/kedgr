package agent

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestLongWorkloadSecretFailureFinishesAndUnlocks(t *testing.T) {
	ctx := t.Context()
	longName := strings.Repeat("A", 16384)
	wantErr := "secret " + longName + " is not set"
	const wantReason = "deploy failed before the rollout: deployment plan"

	rawManifest := `{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}},"env":{"secret":[{"DB":"` + longName + `"}]}}}}`
	m, err := manifest.DecodeJSON([]byte(rawManifest))
	if err != nil {
		t.Fatalf("DecodeJSON rejected 16384-char secret name: %v", err)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("Validate rejected 16384-char secret name: %v", err)
	}

	// Open a real migrated store on disk (not a pre-copied snapshot).
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(dir, keyPath, "lab")
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = s.Close()
		}
	})

	eng := planEngine{}
	ctrl := &deploy.Controller{Engine: eng, Hosts: hostOf(eng), Store: s, Environment: "lab", Project: "demo"}
	cfg := Config{
		Project:     "demo",
		Environment: "lab",
		Tokens: []Token{
			{Name: "reader", Digest: Digest(apReadToken), Scope: "read"},
			{Name: "ci", Digest: Digest(apDeployToken), Scope: "deploy"},
			{Name: "alice", Digest: Digest(apAdminToken), Scope: "admin"},
		},
	}

	req := deploy.Request{DeployRequest: api.DeployRequest{
		Kind:      "deploy",
		App:       "api",
		Version:   apDigest,
		Manifest:  *m,
		RequestID: "long-secret-req",
	}}
	op, _, err := ctrl.Admit(ctx, deploy.Actor{ID: "admin", Name: "alice", Admin: true}, req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if err := ctrl.Drain(ctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	assertOperation := func(t *testing.T, label string, st *state.Store) {
		t.Helper()
		got, err := st.Operation(ctx, op.ID)
		if err != nil {
			t.Fatalf("%s: Operation: %v", label, err)
		}
		if got.State != "failed" || got.Err != wantErr || got.Reason != wantReason {
			t.Fatalf("%s: state=%q len(err)=%d (want %d) reason=%q (want %q)",
				label, got.State, len(got.Err), len(wantErr), got.Reason, wantReason)
		}
		if len(got.Reason) > reason.MaxExplanationBytes {
			t.Fatalf("%s: reason length %d exceeds %d", label, len(got.Reason), reason.MaxExplanationBytes)
		}
		for i := range len(got.Reason) {
			if got.Reason[i] < 0x20 || got.Reason[i] > 0x7e {
				t.Fatalf("%s: reason contains non-printable ASCII byte 0x%x", label, got.Reason[i])
			}
		}
		if got.Public.Category().Code() != reason.WorkloadSecretAbsent || got.Public.Reason().Code() != reason.DeployPlan {
			t.Fatalf("%s: Public codes = (%q, %q), want (%q, %q)",
				label, got.Public.Category().Code(), got.Public.Reason().Code(), reason.WorkloadSecretAbsent, reason.DeployPlan)
		}

		history, err := st.DeployHistory(ctx, "api")
		if err != nil {
			t.Fatalf("%s: DeployHistory: %v", label, err)
		}
		var found *state.HistoryOperation
		for i := range history {
			if history[i].OperationID == op.ID {
				found = &history[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("%s: DeployHistory missing operation %s", label, op.ID)
		}
		if found.Err != wantErr || found.Reason != wantReason || found.Public.Category().Code() != reason.WorkloadSecretAbsent || found.Public.Reason().Code() != reason.DeployPlan {
			t.Fatalf("%s: DeployHistory row mismatch: len(err)=%d reason=%q codes=(%q,%q)",
				label, len(found.Err), found.Reason, found.Public.Category().Code(), found.Public.Reason().Code())
		}
	}

	assertOperation(t, "before reopen", s)

	// Verify metadata in SQLite is within the SQL bound and does not duplicate the 16384-byte name.
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	var rawMeta []byte
	if err := db.QueryRowContext(ctx, `SELECT reason_meta FROM operations WHERE environment=? AND id=?`, "lab", op.ID).Scan(&rawMeta); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()
	if len(rawMeta) == 0 || len(rawMeta) > 16384 {
		t.Fatalf("reason_meta length = %d, want 1..16384", len(rawMeta))
	}
	if bytes.Contains(rawMeta, []byte(longName)) || bytes.Contains(rawMeta, []byte("AAAA")) {
		t.Fatalf("reason_meta duplicated long secret name: %q", string(rawMeta))
	}

	// Verify terminal event.
	events, err := s.EventsAfter(ctx, op.ID, 0, 100)
	if err != nil || len(events) == 0 {
		t.Fatalf("EventsAfter = %+v, %v", events, err)
	}
	var outcomeEv api.OutcomeEvent
	if err := json.Unmarshal(events[len(events)-1].Data, &outcomeEv); err != nil {
		t.Fatal(err)
	}
	if outcomeEv.State != "failed" || outcomeEv.Reason != wantReason {
		t.Fatalf("terminal event = %+v, want failed / %q", outcomeEv, wantReason)
	}

	// Lock must be released and a subsequent ordinary admission must acquire it cleanly.
	if active, err := s.Active(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("Active after failed deploy = %+v (%v), want sql.ErrNoRows", active, err)
	}
	nextOp, _, err := s.Admit(ctx, state.Admission{
		RequestID:     "after-long-secret",
		ActorID:       "admin",
		Kind:          "deploy",
		App:           "api",
		PublicRequest: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("subsequent Admit failed to acquire lock: %v", err)
	}
	if err := s.Finish(ctx, nextOp.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatalf("Finish subsequent operation: %v", err)
	}

	// Close and reopen the real migrated store and verify both storage and HTTP projections.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true

	reopened, err := state.Open(dir, keyPath, "lab")
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer reopened.Close()

	assertOperation(t, "after reopen", reopened)

	h := NewDeploymentHandler(cfg, nil, nil, &deploy.Controller{Store: reopened, Environment: "lab", Project: "demo"})
	get := func(path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/lab"+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	opW := get("/operations/"+op.ID, apReadToken)
	var shown api.Operation
	if opW.Code != http.StatusOK || json.Unmarshal(opW.Body.Bytes(), &shown) != nil {
		t.Fatalf("GET operation = %d len=%d", opW.Code, opW.Body.Len())
	}
	if shown.State != "failed" || shown.Error != wantErr || shown.Reason != wantReason {
		t.Fatalf("HTTP operation = state:%q len(error):%d (want %d) reason:%q",
			shown.State, len(shown.Error), len(wantErr), shown.Reason)
	}

	diagW := get("/operations/"+op.ID+"/diagnostics", apDeployToken)
	var diag decodedDiagnostics
	if diagW.Code != http.StatusOK || json.Unmarshal(diagW.Body.Bytes(), &diag) != nil {
		t.Fatalf("GET diagnostics = %d %s", diagW.Code, diagW.Body.String())
	}
	if diag.Reason != wantReason || len(diag.Diagnostics) != 1 || diag.Diagnostics[0].Name != "deployment workload secrets" || diag.Diagnostics[0].Error != "check failed" {
		t.Fatalf("HTTP diagnostics = %+v", diag)
	}

	terminal := readTerminalOperationEvent(t, get("/operations/"+op.ID+"/events", apReadToken))
	if terminal.Status != "failed" || terminal.Operation.Error != wantErr || terminal.Operation.Reason != wantReason {
		t.Fatalf("SSE terminal = status:%q len(error):%d reason:%q",
			terminal.Status, len(terminal.Operation.Error), terminal.Operation.Reason)
	}

	histW := get("/history/api", apReadToken)
	var entries []api.HistoryEntry
	if histW.Code != http.StatusOK || json.Unmarshal(histW.Body.Bytes(), &entries) != nil {
		t.Fatalf("GET history = %d %s", histW.Code, histW.Body.String())
	}
	foundHist := false
	for _, entry := range entries {
		if entry.OperationID == op.ID {
			foundHist = true
			if entry.State != "failed" || entry.Reason != wantReason {
				t.Fatalf("HTTP history entry = %+v, want failed / %q", entry, wantReason)
			}
		}
	}
	if !foundHist {
		t.Fatalf("HTTP history missing %s", op.ID)
	}
}
