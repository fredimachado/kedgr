//go:build linux

package state

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"kedgr/internal/scope"
)

func TestHostedBindingsFollowTheHandoff(t *testing.T) {
	bindings := []Binding{
		{App: "web", Role: "main", Name: "legacy-web", ServiceID: "svc-1", Unit: 1},
		{App: "web", Role: "main", Name: "legacy-web-2", ServiceID: "svc-2", Unit: 2},
	}
	present := []Binding{
		{App: "web", Role: "main", Name: "legacy-web", ServiceID: "svc-1"},
		{App: "web", Role: "main", Name: "legacy-web-2", ServiceID: "svc-2"},
	}
	for _, c := range []struct {
		phase HandoffPhase
		side  HandoffSide
		want  []Binding
	}{
		{"", "", present}, {HandoffParked, HandoffSource, present}, {HandoffArrived, HandoffTarget, present},
		{HandoffCleared, HandoffSource, nil}, {HandoffParked, HandoffTarget, nil},
	} {
		ctx := t.Context()
		s, dir, _ := testStoreEnv(t, moveScope.Environment)
		if err := s.Claim(ctx, moveScope.Project); err != nil {
			t.Fatal(err)
		}
		op, _, err := s.Admit(ctx, Admission{RequestID: "adopt", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{App: "web", Digest: "d", Manifest: []byte(`{}`), Bindings: bindings}}); err != nil {
			t.Fatal(err)
		}
		if c.phase != "" {
			setHandoff(t, s, Handoff{Phase: c.phase, Side: c.side, Attempt: "00112233445566ff", From: moveFrom, To: moveTo, Since: time.Now()})
		}
		// The store stays open: a running agent owns it.
		if got, err := HostedBindings(ctx, dir, moveScope); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("HostedBindings with %q %q = %+v, %v, want %+v", c.phase, c.side, got, err, c.want)
		}
	}
}

func TestHostedBindingsReadsAStateWithoutUnits(t *testing.T) {
	dir, _ := frozenState(t, "testdata/schema-v30.sql")
	ctx := t.Context()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO metadata VALUES('project','demo'),('environment','test');
		INSERT INTO bindings VALUES('test','api','web','demo-test-api-web','svc-1')`)
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	got, err := HostedBindings(ctx, dir, scope.ID{Project: "demo", Environment: "test"})
	if want := []Binding{{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: "svc-1"}}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("HostedBindings of schema 30 = %+v, %v, want %+v", got, err, want)
	}
}
