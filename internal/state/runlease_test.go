package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/reason"
)

// plainAdmission is a valid admission that is not part of a deploy run.
func plainAdmission(requestID string) Admission {
	return Admission{RequestID: requestID, ActorID: "other", ActorName: "other", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)}
}

// runAdmission is an admission by actor under the run lease r.
func runAdmission(requestID, actor string, r RunLease) Admission {
	return Admission{RequestID: requestID, ActorID: actor, ActorName: actor, Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`), Run: r}
}

// admitRun admits a deploy that must be created, and returns its operation id.
func admitRun(t *testing.T, s *Store, requestID, actor string, r RunLease) string {
	t.Helper()
	op, created, err := s.Admit(context.Background(), runAdmission(requestID, actor, r))
	if err != nil || !created {
		t.Fatalf("admit %s by %s: created %v, error %v", requestID, actor, created, err)
	}
	return op.ID
}

func finishFailed(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.Finish(context.Background(), id, Outcome{State: "failed"}); err != nil {
		t.Fatalf("finish %s: %v", id, err)
	}
}

// wantRunLock asserts the lock is the run lease of holder, held by operation op ("" when idle), at the given progress.
func wantRunLock(t *testing.T, s *Store, holder, op string, run LockRun) {
	t.Helper()
	l, err := s.Lock(context.Background())
	if err != nil {
		t.Fatalf("lock: %v, want the run lease of %s", err, holder)
	}
	if l.Holder != holder || l.OperationID != op || l.Run == nil || *l.Run != run {
		t.Fatalf("lock %+v (run %+v), want holder %s, operation %q, run %+v", l, l.Run, holder, op, run)
	}
}

func wantNoLock(t *testing.T, s *Store) {
	t.Helper()
	if l, err := s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("lock %+v, error %v, want no lock", l, err)
	}
}

func TestRunLeaseHoldsTheLockBetweenOperations(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	op1 := admitRun(t, s, "run-1", "ci", RunLease{Apps: 2})
	wantRunLock(t, s, "ci", op1, LockRun{Apps: 2, Done: 0})
	finishFailed(t, s, op1)
	wantRunLock(t, s, "ci", "", LockRun{Apps: 2, Done: 1})
	if _, _, err := s.Admit(ctx, plainAdmission("plain-1")); !errors.Is(err, ErrConflict) {
		t.Fatalf("a deploy outside the run between its operations: %v, want ErrConflict", err)
	}
	if err := s.AcquireManual(ctx, Actor{ID: "admin"}, "admin", "freeze"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a manual lock between the run's operations: %v, want ErrConflict", err)
	}
	op2 := admitRun(t, s, "run-2", "ci", RunLease{ID: op1})
	if op2 == op1 {
		t.Fatal("the run's second deploy reused the first operation")
	}
	wantRunLock(t, s, "ci", op2, LockRun{Apps: 2, Done: 1})
	finishFailed(t, s, op2)
	wantRunLock(t, s, "ci", "", LockRun{Apps: 2, Done: 2})
}

func TestRunLeaseBelongsToItsActor(t *testing.T) {
	s, _, _ := testStore(t)
	op1 := admitRun(t, s, "run-1", "ci", RunLease{Apps: 2})
	finishFailed(t, s, op1)
	if _, _, err := s.Admit(context.Background(), runAdmission("steal-1", "ci-two", RunLease{ID: op1})); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("another actor continues the run: %v, want ErrLeaseLost", err)
	}
	wantRunLock(t, s, "ci", "", LockRun{Apps: 2, Done: 1})
}

func TestRunLeaseExpiresOnlyWhenIdle(t *testing.T) {
	for _, taker := range []struct {
		name   string
		take   func(ctx context.Context, s *Store) error // the first write after expiry
		holder string                                    // the lock the taker leaves; "" for none
	}{
		{"admission", func(ctx context.Context, s *Store) error {
			_, created, err := s.Admit(ctx, plainAdmission("other"))
			if err == nil && !created {
				err = errors.New("not created")
			}
			return err
		}, "other"},
		{"manual lock", func(ctx context.Context, s *Store) error {
			return s.AcquireManual(ctx, Actor{ID: "admin"}, "admin", "freeze")
		}, "admin"},
		{"secret", func(ctx context.Context, s *Store) error {
			return s.PutSecret(ctx, Actor{ID: "admin"}, SecretInfo{Name: "A"}, []byte("v"))
		}, ""},
	} {
		t.Run(taker.name, func(t *testing.T) {
			s, _, _ := testStore(t)
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				op1 := admitRun(t, s, "run-1", "ci", RunLease{Apps: 2})
				<-time.After(2 * leaseIdle)
				if _, _, err := s.Admit(ctx, plainAdmission("early")); !errors.Is(err, ErrConflict) {
					t.Fatalf("a deploy while the run's operation runs past the idle time: %v, want ErrConflict", err)
				}
				finishFailed(t, s, op1)
				wantRunLock(t, s, "ci", "", LockRun{Apps: 2, Done: 1})
				<-time.After(leaseIdle)
				if err := taker.take(ctx, s); err != nil {
					t.Fatalf("the first write after the lease expired: %v", err)
				}
				l, err := s.Lock(ctx)
				switch {
				case taker.holder == "" && !errors.Is(err, sql.ErrNoRows):
					t.Fatalf("lock %+v, error %v, want no lock", l, err)
				case taker.holder != "" && (err != nil || l.Holder != taker.holder || l.Run != nil):
					t.Fatalf("lock %+v, error %v, want the lock of %s", l, err, taker.holder)
				}
				if _, _, err := s.Admit(ctx, runAdmission("run-2", "ci", RunLease{ID: op1})); !errors.Is(err, ErrLeaseLost) {
					t.Fatalf("continuing an expired run: %v, want ErrLeaseLost", err)
				}
			})
		})
	}
}

func TestLockHidesAnExpiredLease(t *testing.T) {
	s, _, _ := testStore(t)
	synctest.Test(t, func(t *testing.T) {
		op1 := admitRun(t, s, "run-1", "ci", RunLease{Apps: 2})
		finishFailed(t, s, op1)
		<-time.After(leaseIdle)
		wantNoLock(t, s)
	})
}

func TestReleaseLease(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	ci := Actor{ID: "ci", Name: "ci"}
	if err := s.ReleaseLease(ctx, ci, ""); err == nil {
		t.Fatal("a release without a lease was accepted")
	}
	op1 := admitRun(t, s, "run-1", "ci", RunLease{Apps: 2})
	if err := s.ReleaseLease(ctx, Actor{}, op1); err == nil {
		t.Fatal("a release without an actor was accepted")
	}
	if err := s.ReleaseLease(ctx, ci, op1); !errors.Is(err, ErrConflict) {
		t.Fatalf("release while the run's operation runs: %v, want ErrConflict", err)
	}
	finishFailed(t, s, op1)
	if err := s.ReleaseLease(ctx, Actor{ID: "ci-two", Name: "ci-two"}, op1); !errors.Is(err, ErrConflict) {
		t.Fatalf("another actor's release: %v, want ErrConflict", err)
	}
	wantRunLock(t, s, "ci", "", LockRun{Apps: 2, Done: 1})
	if err := s.ReleaseLease(ctx, ci, op1); err != nil {
		t.Fatalf("the owner's release: %v", err)
	}
	wantNoLock(t, s)
	if err := s.ReleaseLease(ctx, ci, op1); err != nil {
		t.Fatalf("a repeated release: %v", err)
	}
}

func TestRecoveryKeepsTheRunLeaseOnTheOperation(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	op1 := admitRun(t, s, "run-1", "ci", RunLease{Apps: 2})
	if err := s.Finish(ctx, op1, Outcome{State: "recovery_required"}); err != nil {
		t.Fatal(err)
	}
	wantRunLock(t, s, "ci", op1, LockRun{Apps: 2, Done: 0})
	if err := s.ResolveRecovery(ctx, Actor{ID: "admin"}, op1, "checked by hand", reason.Fixed(reason.OperationResolution)); err != nil {
		t.Fatal(err)
	}
	wantNoLock(t, s)
}

func TestAdmitRefusesBothRunFields(t *testing.T) {
	s, _, _ := testStore(t)
	for _, r := range []RunLease{{Apps: 2, ID: "0123456789abcdef0123456789abcdef"}, {Apps: -1}} {
		if _, _, err := s.Admit(context.Background(), runAdmission("run-1", "ci", r)); err == nil || err.Error() != "invalid admission" {
			t.Fatalf("admission with run %+v: %v, want invalid admission", r, err)
		}
	}
	wantNoLock(t, s)
}

func TestReleaseManualLeavesAnIdleRunLease(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	op1 := admitRun(t, s, "run-1", "ci", RunLease{Apps: 2})
	finishFailed(t, s, op1)
	if err := s.ReleaseManual(ctx, Actor{ID: "ci-two"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a manual release of an idle run lease: %v, want ErrConflict", err)
	}
	wantRunLock(t, s, "ci", "", LockRun{Apps: 2, Done: 1})
	if err := s.ReleaseIdle(ctx, Actor{ID: "admin", Name: "admin"}); err != nil {
		t.Fatalf("the admin release of an idle run lease: %v", err)
	}
	wantNoLock(t, s)
	audit, err := s.AuditLog(ctx, 1)
	if err != nil || len(audit) != 1 || audit[0].Action != "lock_release" || audit[0].ActorID != "admin" {
		t.Fatalf("latest audit %+v, error %v, want the admin's lock_release", audit, err)
	}
}

func TestReleaseIdleEndsAManualLock(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	admin := Actor{ID: "admin", Name: "admin"}
	op := admitRun(t, s, "plain-1", "ci", RunLease{})
	if err := s.ReleaseIdle(ctx, admin); !errors.Is(err, ErrConflict) {
		t.Fatalf("idle release while an operation holds the lock: %v, want ErrConflict", err)
	}
	finishFailed(t, s, op)
	wantNoLock(t, s)
	if err := s.AcquireManual(ctx, admin, "admin", "freeze"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseIdle(ctx, admin); err != nil {
		t.Fatalf("idle release of a manual lock: %v", err)
	}
	wantNoLock(t, s)
	if err := s.ReleaseIdle(ctx, admin); !errors.Is(err, ErrConflict) {
		t.Fatalf("idle release with no lock: %v, want ErrConflict", err)
	}
}
