package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// The journal and applied release are real; only Docker observation and mutation are faked.
func restoreConvergeFixture(t *testing.T, selector string) (*Controller, *runtimeConvergeFake, state.Intent, state.Operation) {
	t.Helper()
	s := openDurableStore(t)
	b := state.Binding{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1}
	prev := seedRuntimeRelease(t, s, runtimeManifest(selector == "global"), "web", []state.Binding{b})
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "restore-convergence", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	before := labelledReplicatedSpec(b.Name, prev.ID, 1)
	desired := labelledReplicatedSpec(b.Name, op.ID, 1)
	switch selector {
	case "unlabelled":
		before = unlabelledReplicatedSpec(b.Name, 1)
	case "count-only":
		two := 2
		desired, _, err = runtimeSpec(before, b, "demo", "test", op.ID, "scale", &two)
		if err != nil {
			t.Fatal(err)
		}
	case "global":
		before = labelledGlobalSpec(b.Name, "web", prev.ID)
		desired = labelledGlobalSpec(b.Name, "web", op.ID)
	case "from-zero":
		before = labelledReplicatedSpec(b.Name, prev.ID, 0)
	}
	if selector != "count-only" {
		desired = json.RawMessage(strings.ReplaceAll(string(desired), digestOfLetter("a"), digestOfLetter("b")))
	}
	i := state.Intent{Ordinal: 1, Kind: "update", Role: "web", Name: b.Name, ServiceID: b.ServiceID, Generation: op.ID, Before: before, Desired: desired}
	if err := s.RecordIntent(t.Context(), op.ID, i); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkStep(t.Context(), op.ID, 1, "issued", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	// An interrupted operation can already have diagnostics. Preserve them, avoiding unrelated diagnostic-host APIs.
	if err := s.PutDiagnostics(t.Context(), op.ID, []json.RawMessage{json.RawMessage(`{"kind":"task","name":"demo-test-web","role":"web","state":"failed","exit_code":1,"captured":"2026-12-22T00:00:00Z"}`)}); err != nil {
		t.Fatal(err)
	}
	f := newRuntimeConvergeFake(b.ServiceID, b.Name, desired)
	f.serviceStatus = &engine.ServiceStatus{DesiredTasks: 1}
	f.updateStatus = engine.UpdateStatus{State: "completed"}
	return &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}, f, i, op
}

func restorePredecessorTask(i state.Intent) engine.ServiceTask {
	task := convergeTask("old", "svc-1", specGeneration(i.Before), "running", "running", 1, "n1")
	if isGlobalSpec(i.Before) {
		task.Slot = 0
	}
	task.Image = "example/web@" + digestOfLetter("a")
	return task
}

func restoreCandidateTask(i state.Intent, stateName string) engine.ServiceTask {
	task := convergeTask("candidate", "svc-1", i.Generation, "shutdown", stateName, 1, "n1")
	task.Image = "example/web@" + digestOfLetter("b")
	if sameTaskTemplate(i.Before, i.Desired) {
		task.Labels["kedgr.operation"] = specGeneration(i.Before)
		task.Image = "example/web@" + digestOfLetter("a")
		task.Slot = 2
	}
	if isGlobalSpec(i.Before) {
		task.Slot = 0
	}
	return task
}

func assertRestoreReads(t *testing.T, f *runtimeConvergeFake, wantListed, wantProbed []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.listingIDs) == 0 {
		t.Error("restoration consumed no task listing")
	}
	for _, ids := range f.listingIDs {
		if !slices.Equal(ids, wantListed) {
			t.Errorf("restore listing IDs = %v, want %v", ids, wantListed)
		}
	}
	got := slices.Clone(f.healthReads)
	slices.Sort(got)
	got = slices.Compact(got)
	if !slices.Equal(got, wantProbed) {
		t.Errorf("restore health probes = %v, want %v", got, wantProbed)
	}
}

func TestRestoreRequiresHealthyAndDrainedInOnePoll(t *testing.T) {
	for _, selector := range []string{"labelled", "unlabelled", "count-only", "global"} {
		for _, already := range []bool{false, true} {
			name := selector + "/write"
			if already {
				name = selector + "/already restored"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, f, i, op := restoreConvergeFixture(t, selector)
					if already {
						f.spec = i.Before
					}
					f.tasks = []engine.ServiceTask{restorePredecessorTask(i), restoreCandidateTask(i, "running")}
					f.health["c-old"] = "healthy"
					f.health["c-candidate"] = "healthy"
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					done := make(chan error, 1)
					joined := make(chan struct{})
					go func() { defer close(joined); done <- c.Recover(ctx) }()
					defer func() { cancel(); <-joined }()
					synctest.Wait()
					assertRestoreReads(t, f, []string{"old", "candidate"}, []string{"c-old"})
					select {
					case err := <-done:
						lock, lockErr := c.Store.Lock(t.Context())
						t.Fatalf("restore accepted healthy predecessor with active candidate: err=%v lock=%+v lockErr=%v", err, lock, lockErr)
					default:
					}
					lock, err := c.Store.Lock(t.Context())
					if err != nil || lock.OperationID != op.ID {
						t.Fatalf("lock during undrained restore = %+v, %v", lock, err)
					}
					f.mu.Lock()
					f.tasks = []engine.ServiceTask{restorePredecessorTask(i), restoreCandidateTask(i, "shutdown")}
					f.health["c-old"] = "starting"
					f.mu.Unlock()
					f.send(healthStatus("svc-1"))
					synctest.Wait()
					select {
					case err := <-done:
						t.Fatalf("restore joined healthy poll 1 with unhealthy drained poll 2: %v", err)
					default:
					}
					lock, err = c.Store.Lock(t.Context())
					if err != nil || lock.OperationID != op.ID {
						t.Fatalf("lock during unhealthy restore = %+v, %v", lock, err)
					}
					f.mu.Lock()
					f.health["c-old"] = "healthy"
					f.mu.Unlock()
					f.send(healthStatus("svc-1"))
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					stored, err := c.Store.Operation(t.Context(), op.ID)
					if err != nil || stored.State != "interrupted" {
						t.Fatalf("complete restore = %s, %v", stored.State, err)
					}
					if _, err := c.Store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
						t.Fatalf("complete restore lock = %v", err)
					}
					wantWrites := 1
					if already {
						wantWrites = 0
					}
					if f.writes != wantWrites {
						t.Fatalf("restore writes = %d, want %d", f.writes, wantWrites)
					}
					assertRestoreReads(t, f, []string{"old", "candidate"}, []string{"c-old"})
				})
			})
		}
	}
	for _, refusal := range []string{"missing image", "unpinned image", "count missing generation", "changed ownership"} {
		t.Run(refusal, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				selector := "unlabelled"
				if refusal == "count missing generation" {
					selector = "count-only"
				}
				c, f, i, _ := restoreConvergeFixture(t, selector)
				var wantRefusal string
				switch refusal {
				case "missing image":
					wantRefusal = "prior image identity unavailable"
					i.Before = json.RawMessage(strings.ReplaceAll(string(i.Before), "example/web@"+digestOfLetter("a"), ""))
				case "unpinned image":
					wantRefusal = "prior image is not pinned"
					i.Before = json.RawMessage(strings.ReplaceAll(string(i.Before), "example/web@"+digestOfLetter("a"), "example/web:latest"))
				case "count missing generation":
					wantRefusal = "prior service health unavailable"
					i.Before = unlabelledReplicatedSpec(i.Name, 1)
					i.Desired = unlabelledReplicatedSpec(i.Name, 2)
				case "changed ownership":
					f.id = "other-service"
				}
				if refusal != "changed ownership" {
					f.spec = i.Before
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				err := c.restoreUpdate(ctx, "web", i)
				if refusal == "changed ownership" {
					var step *compensationStepError
					if !errors.As(err, &step) || step.step != compensationStepChanged {
						t.Errorf("ownership refusal = %T %v, want compensationStepChanged", err, err)
					}
				} else if err == nil || err.Error() != wantRefusal {
					t.Errorf("selector refusal = %v, want %q", err, wantRefusal)
				}
				if ctx.Err() != nil {
					t.Errorf("refusal waited for context expiry: %v", ctx.Err())
				}
				if len(f.listingIDs) != 0 {
					t.Errorf("refusal consumed %d task listings, want 0", len(f.listingIDs))
				}
				if f.writes != 0 {
					t.Fatalf("refused restoration wrote %d times", f.writes)
				}
				if len(f.healthReads) != 0 {
					t.Fatalf("refusal probed containers %v", f.healthReads)
				}
			})
		})
	}
}

func TestRestoreStopsOnPausedService(t *testing.T) {
	for _, selector := range []string{"labelled", "unlabelled", "count-only", "global"} {
		for _, status := range []string{"paused", "rollback_paused"} {
			t.Run(selector+"/"+status, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, f, i, op := restoreConvergeFixture(t, selector)
					f.tasks = []engine.ServiceTask{restorePredecessorTask(i)}
					f.health["c-old"] = "healthy"
					f.updateStatus = engine.UpdateStatus{State: status}
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					started := time.Now()
					if err := c.Recover(ctx); err != nil {
						t.Fatal(err)
					}
					if ctx.Err() != nil || !time.Now().Equal(started) {
						t.Errorf("paused restore waited until expiry: %v", ctx.Err())
					}
					stored, err := c.Store.Operation(t.Context(), op.ID)
					if err != nil || stored.State != "recovery_required" || stored.Public.Category().Code() != reason.ServiceRecoveryRequired {
						t.Errorf("paused restore = state:%s category:%s err:%v, want recovery_required / ServiceRecoveryRequired", stored.State, stored.Public.Category().Code(), err)
					}
					lock, err := c.Store.Lock(t.Context())
					if err != nil || lock.OperationID != op.ID {
						t.Errorf("pause released recovery lock: %+v err=%v", lock, err)
					}
					if f.writes != 1 {
						t.Errorf("paused restore writes = %d, want 1 with no resume", f.writes)
					}
					if !sameSpec(f.spec, i.Before) {
						t.Error("pause changed the restored specification")
					}
					assertRestoreReads(t, f, []string{"old"}, nil)
				})
			})
		}
	}
}

func TestRestoreAcceptsCompletedNativeRollback(t *testing.T) {
	for _, selector := range []string{"global", "from-zero"} {
		for _, status := range []string{"rollback_completed", "rollback_started"} {
			t.Run(selector+"/"+status, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, f, i, _ := restoreConvergeFixture(t, selector)
					f.spec = i.Before
					f.updateStatus = engine.UpdateStatus{State: status}
					f.tasks = []engine.ServiceTask{restorePredecessorTask(i)}
					wantListed, wantProbed := []string{"old"}, []string{"c-old"}
					if selector == "from-zero" {
						f.tasks = nil
						wantListed, wantProbed = []string{}, []string{}
					}
					f.health["c-old"] = "healthy"
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					done := make(chan error, 1)
					joined := make(chan struct{})
					go func() { defer close(joined); done <- c.restoreUpdate(ctx, "web", i) }()
					defer func() { cancel(); <-joined }()
					if status == "rollback_started" {
						synctest.Wait()
						select {
						case err := <-done:
							t.Fatalf("restore completed during rollback_started: %v", err)
						default:
						}
						f.mu.Lock()
						f.updateStatus = engine.UpdateStatus{State: "rollback_completed"}
						f.mu.Unlock()
						f.send(healthStatus("svc-1"))
					}
					if err := <-done; err != nil {
						t.Fatalf("completed native rollback restore = %v", err)
					}
					if f.writes != 0 {
						t.Fatalf("already-restored predecessor rewritten %d times", f.writes)
					}
					assertRestoreReads(t, f, wantListed, wantProbed)
					// The same global / zero-before replacement is forward when used as a new update.
					goal, err := rolloutGoal(taskMatch{serviceID: "svc-1", generation: specGeneration(i.Before)}, i.Before, i.Desired, false)
					if err != nil {
						t.Fatal(err)
					}
					_, err = newRolloutWatch(goal, startBudget{}, rolloutTiming{}).wait(ctx, c.rollout())
					if !errors.Is(err, errNativeUpdateIncomplete) {
						t.Fatalf("forward replacement accepted rollback_completed: %v", err)
					}
				})
			})
		}
	}
}

func TestRestoreConvergenceKeepsTypedCompensationFailure(t *testing.T) {
	for _, selector := range []string{"labelled", "unlabelled", "count-only", "global"} {
		t.Run(selector+"/expiry", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, i, _ := restoreConvergeFixture(t, selector)
				f.live.Store(false)
				f.tasks = []engine.ServiceTask{restorePredecessorTask(i)}
				f.health["c-old"] = "starting"
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				err := c.restoreUpdate(ctx, "web", i)
				var step *compensationStepError
				if !errors.As(err, &step) || step.step != compensationStepHealth {
					t.Fatalf("restore expiry = %T %v, want compensationStepHealth", err, err)
				}
				if step.Reason().Code() != reason.CompensationHealthDeadline || compensationReason(err).Code() != reason.CompensationHealthDeadline {
					t.Fatalf("expiry reason = %s", step.Reason().Code())
				}
				const diagnostic = "compensation: previous release did not become healthy before the deadline"
				if err.Error() != diagnostic || !slices.Equal(compensationMessages(err), []string{diagnostic}) {
					t.Fatalf("expiry diagnostic = %v / %v", err, compensationMessages(err))
				}
				if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
					t.Fatalf("restore expiry context = %v", ctx.Err())
				}
				assertRestoreReads(t, f, []string{"old"}, []string{"c-old"})
			})
		})
		t.Run(selector+"/pause is not a deadline", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, i, _ := restoreConvergeFixture(t, selector)
				f.tasks = []engine.ServiceTask{restorePredecessorTask(i)}
				f.health["c-old"] = "healthy"
				f.updateStatus = engine.UpdateStatus{State: "paused"}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := c.restoreUpdate(ctx, "web", i)
				if err == nil {
					t.Fatal("paused restore returned success instead of non-deadline failure")
				}
				var step *compensationStepError
				if ctx.Err() != nil || (errors.As(err, &step) && step.step == compensationStepHealth) || compensationReason(err).Code() == reason.CompensationHealthDeadline {
					t.Fatalf("native pause relabelled as expired health deadline: %v ctx=%v", err, ctx.Err())
				}
				if f.writes != 1 {
					t.Fatalf("pause writes = %d, want 1", f.writes)
				}
			})
		})
	}
}

func TestRestoreRejectsMalformedPredecessorLabels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, f, i, _ := restoreConvergeFixture(t, "unlabelled")
		i.Before = json.RawMessage(strings.Replace(string(i.Before), `"Image":`, `"Labels":{"kedgr.operation":42},"Image":`, 1))
		f.spec = i.Before
		f.tasks = []engine.ServiceTask{restorePredecessorTask(i)}
		f.health["c-old"] = "healthy"
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := c.restoreUpdate(ctx, "web", i)
		if err == nil || err.Error() != "prior service health unavailable" {
			t.Fatalf("malformed predecessor labels = %v, want prior service health unavailable", err)
		}
		if ctx.Err() != nil || len(f.listingIDs) != 0 {
			t.Fatalf("malformed predecessor waited or listed tasks: ctx=%v listings=%v", ctx.Err(), f.listingIDs)
		}
		if len(f.healthReads) != 0 || f.writes != 0 {
			t.Fatalf("malformed predecessor used: probes=%v writes=%d", f.healthReads, f.writes)
		}
	})
}
