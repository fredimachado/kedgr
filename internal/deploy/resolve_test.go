package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"kedgr/internal/reason"
	"kedgr/internal/state"
	"strings"
	"testing"
	"time"
)

// stuckOperation leaves an operation in recovery_required with one unverified update that still holds the lock.
func stuckOperation(t *testing.T, s *state.Store) state.Operation {
	t.Helper()
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "stuck", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Before: json.RawMessage(`{"Name":"svc","Env":["SECRET=x"]}`), Desired: json.RawMessage(`{"Name":"svc","Env":["SECRET=x"]}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, recoveryOutcome(reason.Fixed(reason.ServiceRecoveryRequired), state.Outcome{})); err != nil {
		t.Fatal(err)
	}
	return op
}

func TestResolveRecoveryRequiresAdministrator(t *testing.T) {
	s := openDurableStore(t)
	op := stuckOperation(t, s)
	c := Controller{Store: s}
	ctx := context.Background()
	if _, err := c.ResolveRecovery(ctx, Actor{ID: "deployer"}, op.ID, "service removed", false); !errors.Is(err, errResolveAdmin) {
		t.Fatalf("non-admin: %v", err)
	}
	if lock, err := s.Lock(ctx); err != nil || lock.OperationID != op.ID {
		t.Fatalf("lock after refusal: %+v %v", lock, err)
	}
}

func TestResolveRecoveryRefusesOtherOperations(t *testing.T) {
	s := openDurableStore(t)
	op := stuckOperation(t, s)
	c := Controller{Store: s}
	ctx := context.Background()
	if _, err := c.ResolveRecovery(ctx, Actor{ID: "admin", Admin: true}, "other", "service removed", false); !errors.Is(err, errNotRecovering) {
		t.Fatalf("wrong id: %v", err)
	}
	if lock, err := s.Lock(ctx); err != nil || lock.OperationID != op.ID {
		t.Fatalf("wrong id changed the lock: %+v %v", lock, err)
	}
}

func TestResolveRecoveryDryRunShowsStepsWithoutEnvironment(t *testing.T) {
	s := openDurableStore(t)
	op := stuckOperation(t, s)
	c := Controller{Store: s}
	ctx := context.Background()
	report, err := c.ResolveRecovery(ctx, Actor{ID: "admin", Admin: true}, op.ID, "service removed", true)
	if err != nil || report.Resolved || report.OperationID != op.ID || report.Error != "service recovery required" || len(report.Steps) != 1 {
		t.Fatalf("dry run %+v: %v", report, err)
	}
	step := report.Steps[0]
	if step.Kind != "update" || step.Role != "web" || step.Name != "svc" || step.ServiceID != "id" || step.Phase != "intent" {
		t.Fatalf("step %+v", step)
	}
	b, err := json.Marshal(report)
	if err != nil || strings.Contains(string(b), "SECRET") {
		t.Fatalf("report exposes environment: %s %v", b, err)
	}
	if lock, err := s.Lock(ctx); err != nil || lock.OperationID != op.ID {
		t.Fatalf("dry run released the lock: %+v %v", lock, err)
	}
}

func TestResolveRecoveryReleasesLockForRecover(t *testing.T) {
	s := openDurableStore(t)
	op := stuckOperation(t, s)
	engine1 := &positiveEngine{}
	c := Controller{Engine: engine1, Hosts: hostOf(engine1), Store: s}
	ctx := context.Background()
	report, err := c.ResolveRecovery(ctx, Actor{ID: "admin", Name: "admin", Remote: "10.0.0.2:4000", Admin: true}, op.ID, "service deleted outside kedgr", false)
	if err != nil || !report.Resolved {
		t.Fatalf("resolve %+v: %v", report, err)
	}
	if err = c.Recover(ctx); err != nil {
		t.Fatalf("recover after resolve: %v", err)
	}
	if _, err = s.Active(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("lock still held: %v", err)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "failed" || got.Err != "recovery resolved by admin" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	if _, err = c.ResolveRecovery(ctx, Actor{ID: "admin", Admin: true}, op.ID, "again", false); !errors.Is(err, errNotRecovering) {
		t.Fatalf("second resolve: %v", err)
	}
}

func TestResolveRecoveryPersistsPublicReason(t *testing.T) {
	for _, tc := range []struct{ name, reason string }{{"missing", ""}, {"richer", "role web: task exited with code 1"}} {
		t.Run(tc.name, func(t *testing.T) {
			existing := tc.reason
			s := openDurableStore(t)
			op := stuckOperation(t, s)
			ctx := context.Background()
			if existing != "" {
				if err := s.Finish(ctx, op.ID, recoveryOutcome(reason.Fixed(reason.ServiceRecoveryRequired), withEvidence(state.Outcome{}, reason.TaskExit("web", 1)))); err != nil {
					t.Fatal(err)
				}
			}
			observer := &recordingObserver{}
			c := Controller{Store: s, Observer: observer}
			if _, err := c.ResolveRecovery(ctx, Actor{ID: "admin", Admin: true}, op.ID, "private operator inspection note", false); err != nil {
				t.Fatal(err)
			}
			want := existing
			if want == "" {
				want = "operation failed: recovery resolution"
			}
			got, err := s.Operation(ctx, op.ID)
			if err != nil || got.State != "failed" || got.Reason != want {
				t.Errorf("resolved operation = %+v, %v; want reason %q", got, err, want)
			}
			rows, err := s.DeployHistory(ctx, "web")
			if err != nil || len(rows) != 1 || rows[0].Reason != want {
				t.Errorf("history = %+v, %v; want reason %q", rows, err, want)
			}
			wantCode := reason.RolloutTaskExited
			if existing == "" {
				wantCode = reason.OperationResolution
			}
			if got.Public.Category().Code() != reason.RecoveryResolved || got.Public.Reason().Code() != wantCode {
				t.Errorf("resolved Public = %+v, want (%s, %s)", got.Public, reason.RecoveryResolved, wantCode)
			}
			if ended := observer.waitEnded(t, 1)[0]; ended.Public != got.Public || ended.Public.Reason().Text() != want {
				t.Errorf("observer Public = %+v (reason %q), want %+v (%q)", ended.Public, ended.Public.Reason().Text(), got.Public, want)
			}
		})
	}
}

// Recover and ResolveRecovery share recoverMu, so neither can run while the other holds it.
func TestRecoverAndResolveWaitForEachOther(t *testing.T) {
	s := openDurableStore(t)
	op := stuckOperation(t, s)
	engine2 := &positiveEngine{spec: json.RawMessage(`{"Name":"foreign"}`)}
	c := &Controller{Engine: engine2, Hosts: hostOf(engine2), Store: s}
	calls := map[string]func() error{
		"recover": func() error { return c.Recover(context.Background()) },
		"resolve": func() error {
			_, err := c.ResolveRecovery(context.Background(), Actor{ID: "admin", Admin: true}, op.ID, "service removed", true)
			return err
		},
	}
	for name, call := range calls {
		c.recoverMu.Lock()
		done := make(chan error, 1)
		go func() { done <- call() }()
		select {
		case err := <-done:
			c.recoverMu.Unlock()
			t.Fatalf("%s ran while a recovery attempt held the lock: %v", name, err)
		case <-time.After(50 * time.Millisecond):
		}
		c.recoverMu.Unlock()
		<-done
	}
}
