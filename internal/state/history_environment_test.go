package state

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"kedgr/internal/reason"
)

// insertOperation writes a row as it is, for the rows the store's own writers cannot make here.
func insertOperation(t *testing.T, s *Store, env, id, app, opState string, started int64, errText string) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO operations(id,environment,request_id,actor_id,actor_name,remote,kind,app,commit_sha,request_hash,public_request,state,started,error,schema_before,schema_after)
		VALUES(?,?,?,'a','','','prune',?,'',x'00','{}',?,?,?,'','')`, id, env, id, app, opState, started, errText); err != nil {
		t.Fatal(err)
	}
}

func environmentHistory(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.EnvironmentHistory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.OperationID+" "+r.Kind+" "+r.State)
	}
	return got
}

func admitKind(t *testing.T, s *Store, request, kind, app string) Operation {
	t.Helper()
	op, _, err := s.Admit(t.Context(), Admission{RequestID: request, ActorID: "a", Kind: kind, App: app, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func finishOperation(t *testing.T, s *Store, id string, o Outcome) {
	t.Helper()
	if err := s.Finish(t.Context(), id, o); err != nil {
		t.Fatal(err)
	}
}

func TestEnvironmentHistoryListsTheOperationsOfNoAppInEveryState(t *testing.T) {
	s, _, _ := testStore(t)
	explained := reason.RecordOf(reason.Fixed(reason.OperationOwnershipUnavailable), reason.Fixed(reason.DeployPlan))
	started := func(id string, at int) {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE operations SET started=? WHERE id=?`, at, id); err != nil {
			t.Fatal(err)
		}
	}

	ofApp := admitKind(t, s, "app", "deploy", "web")
	finishOperation(t, s, ofApp.ID, Outcome{State: "failed", Public: explained})
	ids := map[string]string{}
	for i, tc := range []struct{ kind, state string }{
		{"prune", "succeeded"}, {"destroy", "failed"}, {"restore", "rolled_back"}, {"park", "interrupted"},
	} {
		op := admitKind(t, s, tc.kind, tc.kind, "")
		out := Outcome{State: tc.state}
		if tc.state == "failed" {
			out.Public = explained
		}
		finishOperation(t, s, op.ID, out)
		// Out of the order of admission, so the order of the list is by start time.
		started(op.ID, []int{300, 500, 200, 400}[i])
		ids[tc.kind] = op.ID
	}
	// A failed record of an older release has only its text.
	insertOperation(t, s, "test", "old", "", "failed", 100, "stored text")
	insertOperation(t, s, "other", "elsewhere", "", "succeeded", 900, "")

	last := admitKind(t, s, "pull", "handoff_pull", "")
	started(last.ID, 600)
	want := []string{
		last.ID + " handoff_pull running", ids["destroy"] + " destroy failed", ids["park"] + " park interrupted",
		ids["prune"] + " prune succeeded", ids["restore"] + " restore rolled_back", "old prune failed",
	}
	if got := environmentHistory(t, s); !slices.Equal(got, want) {
		t.Fatalf("with a running operation:\ngot  %q\nwant %q", got, want)
	}

	finishOperation(t, s, last.ID, Outcome{State: "recovery_required", Public: explained})
	want[0] = last.ID + " handoff_pull recovery_required"
	if got := environmentHistory(t, s); !slices.Equal(got, want) {
		t.Fatalf("with an operation that needs recovery:\ngot  %q\nwant %q", got, want)
	}
}

func TestEnvironmentHistoryLeavesOutRetiredRowsAndStopsAt100(t *testing.T) {
	s, _, _ := testStore(t)
	// Diagnostics keep a retired row in the table, so only the query can leave it out.
	retired := admitKind(t, s, "first", "prune", "")
	if err := s.PutDiagnostics(t.Context(), retired.ID, []json.RawMessage{[]byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	finishOperation(t, s, retired.ID, Outcome{State: "succeeded"})
	for i := range 5 {
		finishOperation(t, s, admitKind(t, s, fmt.Sprint(i), "prune", "").ID, Outcome{State: "succeeded"})
	}
	if _, err := s.Operation(t.Context(), retired.ID); err != nil {
		t.Fatalf("the retired operation is gone from state: %v", err)
	}
	got := environmentHistory(t, s)
	if len(got) != 5 || slices.Contains(got, retired.ID+" prune succeeded") {
		t.Fatalf("history holds the retired operation %s: %q", retired.ID, got)
	}

	for i := range 101 {
		// Later than any operation above.
		insertOperation(t, s, "test", fmt.Sprintf("row%03d", i), "", "succeeded", 1<<62+int64(i), "")
	}
	got = environmentHistory(t, s)
	if len(got) != 100 || got[0] != "row100 prune succeeded" || got[99] != "row001 prune succeeded" {
		t.Fatalf("got %d rows, from %q to %q", len(got), got[0], got[len(got)-1])
	}
}
