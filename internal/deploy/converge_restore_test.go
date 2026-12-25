package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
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
		desired, _, err = runtimeSpec(before, b, "demo", "test", op.ID, "scale", &two, 0)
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

// pausedRolesFixture is a running operation of an app whose services, one per role, are paused at version 7.
func pausedRolesFixture(t *testing.T, kind string, roles ...string) (*Controller, *multiUnitGlobalFake, []state.Binding, state.Operation) {
	t.Helper()
	s := openDurableStore(t)
	m := runtimeManifest(false)
	var bindings []state.Binding
	for _, role := range roles {
		m.Apps["web"].Roles[role] = m.Apps["web"].Roles["web"]
		bindings = append(bindings, state.Binding{App: "web", Role: role, Name: "demo-test-" + role, ServiceID: "svc-" + role, Unit: 1})
	}
	prev := seedRuntimeRelease(t, s, m, "web", bindings)
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "crashed-update", ActorID: "admin", Kind: kind, App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	// Stored diagnostics keep recovery from calling diagnostic-host APIs the fake does not have.
	if err := s.PutDiagnostics(t.Context(), op.ID, []json.RawMessage{json.RawMessage(`{"kind":"task","name":"demo-test-web","role":"web","state":"failed","exit_code":1,"captured":"2026-12-22T00:00:00Z"}`)}); err != nil {
		t.Fatal(err)
	}
	var services []*runtimeConvergeFake
	for _, b := range bindings {
		f := newRuntimeConvergeFake(b.ServiceID, b.Name, labelledReplicatedSpec(b.Name, prev.ID, 1))
		f.version = 7
		f.updateStatus = engine.UpdateStatus{State: "paused"}
		services = append(services, f)
	}
	eng := newMultiUnitGlobalFake(services...)
	return &Controller{Store: s, Engine: eng, Hosts: hostOf(eng), Environment: "test"}, eng, bindings, op
}

// crashedDeployFixture is a deploy whose agent stopped after it journaled one update per role and sent none.
func crashedDeployFixture(t *testing.T, roles ...string) (*Controller, *multiUnitGlobalFake, []state.Intent, state.Operation) {
	t.Helper()
	c, eng, bindings, op := pausedRolesFixture(t, "deploy", roles...)
	var intents []state.Intent
	for n, b := range bindings {
		live := eng.services[b.ServiceID]
		i := state.Intent{Ordinal: n, Kind: "update", Role: b.Role, Name: b.Name, ServiceID: b.ServiceID, SeenVersion: live.version, Generation: op.ID, Before: live.spec, Desired: labelledReplicatedSpec(b.Name, op.ID, 1)}
		if err := c.Store.RecordIntent(t.Context(), op.ID, i); err != nil {
			t.Fatal(err)
		}
		intents = append(intents, i)
	}
	return c, eng, intents, op
}

func setHealthyPredecessor(f *runtimeConvergeFake, i state.Intent) {
	task := restorePredecessorTask(i)
	task.ServiceID = i.ServiceID
	f.tasks = []engine.ServiceTask{task}
	f.health[task.ContainerID] = "healthy"
	f.updateStatus = engine.UpdateStatus{State: "completed"}
}

func assertRecovered(t *testing.T, c *Controller, op state.Operation, wantState string) {
	t.Helper()
	stored, err := c.Store.Operation(t.Context(), op.ID)
	if err != nil || stored.State != wantState {
		t.Fatalf("recovered operation = %s %q, %v, want %s", stored.State, stored.Err, err, wantState)
	}
	wantReason, wantLock := reason.OperationInterruptedCleaned, error(sql.ErrNoRows)
	if wantState == "recovery_required" {
		wantReason, wantLock = reason.ServiceRecoveryRequired, nil
	}
	if got := stored.Public.Category().Code(); got != wantReason {
		t.Errorf("reason = %s, want %s", got, wantReason)
	}
	if lock, err := c.Store.Lock(t.Context()); !errors.Is(err, wantLock) {
		t.Errorf("lock = %+v, %v, want error %v", lock, err, wantLock)
	}
}

func TestRecoverEndsAnUpdateSwarmNeverGot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*runtimeConvergeFake, state.Intent)
		wantState  string
		wantWrites int
	}{
		{name: "never written", wantState: "interrupted"},
		{
			name: "restored, then paused", wantState: "recovery_required",
			change: func(f *runtimeConvergeFake, _ state.Intent) { f.version += 2 },
		},
		{
			name: "healthy at a version Swarm moved", wantState: "interrupted",
			change: func(f *runtimeConvergeFake, i state.Intent) {
				f.version++
				setHealthyPredecessor(f, i)
			},
		},
		{
			// Swarm moves the version with the spec, so only the spec check stands between this answer and a lost restore.
			name: "desired spec at the recorded version", wantState: "recovery_required", wantWrites: 1,
			change: func(f *runtimeConvergeFake, i state.Intent) { f.spec = i.Desired },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, eng, intents, op := crashedDeployFixture(t, "web")
				if tc.change != nil {
					tc.change(eng.services["svc-web"], intents[0])
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				if err := c.Recover(ctx); err != nil {
					t.Fatal(err)
				}
				assertRecovered(t, c, op, tc.wantState)
				if len(eng.order) != tc.wantWrites {
					t.Errorf("writes = %v, want %d", eng.order, tc.wantWrites)
				}
			})
		})
	}
}

func TestRecoverRestoresTheWrittenRoleBesideAnUnwrittenOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, eng, intents, op := crashedDeployFixture(t, "web", "worker")
		web := eng.services["svc-web"]
		web.version++
		web.spec = intents[0].Desired
		setHealthyPredecessor(web, intents[0])
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := c.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		if !sameSpec(web.spec, intents[0].Before) || !slices.Equal(eng.order, []string{"svc-web"}) {
			t.Errorf("writes = %v, web spec = %s, want only web restored", eng.order, web.spec)
		}
		assertRecovered(t, c, op, "interrupted")
	})
}

func TestRecoverEndsARestartOrScaleSwarmNeverGot(t *testing.T) {
	two := 2
	for _, req := range []api.DeployRequest{
		{Kind: "restart", App: "web"},
		{Kind: "scale", App: "web", Role: "web", Replicas: &two},
	} {
		t.Run(req.Kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, eng, _, op := pausedRolesFixture(t, req.Kind, "web")
				web := eng.services["svc-web"]
				// A scale refuses a paused service before its write, so the pause starts with the lost update.
				web.updateStatus = engine.UpdateStatus{State: "completed"}
				var sent []uint64
				web.onUpdate = func(_ context.Context, _ string, version uint64, _ json.RawMessage) error {
					sent = append(sent, version)
					web.mu.Lock()
					defer web.mu.Unlock()
					web.updateStatus = engine.UpdateStatus{State: "paused"}
					return errors.New("agent stopped")
				}
				// Its outcome is dropped, as a crash drops it: the operation is still running in the store.
				c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: req})
				intents, err := c.Store.Intents(t.Context(), op.ID)
				if err != nil || !slices.Equal(sent, []uint64{7}) || len(intents) != 1 || intents[0].SeenVersion != 7 {
					t.Errorf("updates sent at versions %v, intents = %+v, %v, want one of each at the inspected version 7", sent, intents, err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				if err := c.Recover(ctx); err != nil {
					t.Fatal(err)
				}
				assertRecovered(t, c, op, "interrupted")
				if len(sent) != 1 {
					t.Errorf("recovery wrote the service at versions %v", sent[1:])
				}
			})
		})
	}
}

func TestRestartOrScaleWithoutAnAnswerEndsOnceSwarmCannotApplyIt(t *testing.T) {
	two := 2
	for _, req := range []api.DeployRequest{
		{Kind: "restart", App: "web"},
		{Kind: "scale", App: "web", Role: "web", Replicas: &two},
	} {
		t.Run(req.Kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, eng, _, op := pausedRolesFixture(t, req.Kind, "web")
				web := eng.services["svc-web"]
				web.updateStatus = engine.UpdateStatus{State: "completed"}
				before := web.spec
				var sent, deadline time.Time
				var pending json.RawMessage
				// The answer is lost a second before the operation's own deadline, which then passes during the wait.
				web.onUpdate = func(ctx context.Context, _ string, _ uint64, spec json.RawMessage) error {
					deadline, _ = ctx.Deadline()
					<-time.After(time.Until(deadline) - time.Second)
					web.mu.Lock()
					defer web.mu.Unlock()
					sent, pending, web.onUpdate = time.Now(), spec, nil
					web.updateStatus = engine.UpdateStatus{State: "paused"}
					return errors.New("connection lost")
				}
				// Swarm applies the update at the last moment Docker lets it, 20 seconds later.
				web.onInspect = func(ctx context.Context, _ bool, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
					if pending == nil || time.Since(sent) < 20*time.Second {
						return live, nil
					}
					web.mu.Lock()
					web.version++
					web.spec, pending = pending, nil
					setHealthyPredecessor(web, state.Intent{ServiceID: web.id, Before: before})
					web.mu.Unlock()
					return web.InspectService(ctx, web.id)
				}
				out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: req})
				if out.State != "recovery_required" || out.Public.Category().Code() != reason.ServiceUpdateRecovery || !time.Now().After(deadline) {
					t.Errorf("outcome = %s %+v at %v, want recovery_required of an uncertain update after the deadline %v", out.State, out.Public, time.Now(), deadline)
				}
				if err := c.finish(t.Context(), op, out, target{}); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				if err := c.Recover(ctx); err != nil {
					t.Fatal(err)
				}
				assertRecovered(t, c, op, "interrupted")
				<-time.After(time.Minute)
				if live, err := web.InspectService(t.Context(), web.id); err != nil || !sameSpec(live.Spec, before) || web.writes != 1 {
					t.Errorf("after recovery: restores = %d, live = %s, %v, want the late update restored once", web.writes, live.Spec, err)
				}
			})
		})
	}
}

// failedUpdateEngine is a paused service whose next update fails with err. With lands, Swarm still applies that update at
// the last moment Docker lets it, 20 seconds later.
type failedUpdateEngine struct {
	*diagFake
	err     error
	lands   bool
	mu      sync.Mutex
	version uint64
	status  string
	sent    time.Time
	pending json.RawMessage
	writes  int
}

func (e *failedUpdateEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending != nil && time.Since(e.sent) >= 20*time.Second {
		if err := e.apply(ctx, e.pending); err != nil {
			return engine.ServiceSnapshot{}, err
		}
		e.pending = nil
	}
	live, err := e.diagFake.InspectService(ctx, name)
	live.Version = e.version
	live.UpdateStatus = engine.UpdateStatus{State: e.status}
	return live, err
}

func (e *failedUpdateEngine) UpdateService(ctx context.Context, _ string, version uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if version != e.version {
		return outOfSequence()
	}
	if e.sent.IsZero() {
		e.sent = time.Now()
		if e.lands {
			e.pending = append(json.RawMessage(nil), spec...)
		}
		return e.err
	}
	return e.apply(ctx, spec)
}

func (e *failedUpdateEngine) apply(ctx context.Context, spec json.RawMessage) error {
	e.writes++
	e.version++
	e.status = "completed"
	return e.diagFake.UpdateService(ctx, "id", 0, spec, nil)
}

func TestFailedUpdateOfAPausedServiceEndsOnceSwarmCannotApplyIt(t *testing.T) {
	refused, failed, lost := &engine.StatusError{Code: 400}, &engine.StatusError{Code: 500}, errors.New("connection lost")
	for _, tc := range []struct {
		name       string
		err        error
		lands      bool
		wantWait   time.Duration
		wantWrites int
	}{
		{name: "refused", err: refused},
		{name: "server error", err: failed, wantWait: unansweredUpdateWait},
		{name: "no answer", err: lost, wantWait: unansweredUpdateWait},
		{name: "server error, written later", err: failed, lands: true, wantWait: unansweredUpdateWait, wantWrites: 2},
		{name: "no answer, written later", err: lost, lands: true, wantWait: unansweredUpdateWait, wantWrites: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var e *failedUpdateEngine
				op, s, _ := failSecondRelease(t, func(f *diagFake) Engine {
					e = &failedUpdateEngine{diagFake: f, err: tc.err, lands: tc.lands, version: 5, status: "paused"}
					return e
				}, nil, time.Hour)
				if op.State != "rolled_back" || op.Public.Reason().Code() != reason.RolloutServiceUpdateUncertain {
					t.Errorf("operation = %s %q %+v, want rolled_back", op.State, op.Err, op.Public)
				}
				if waited := time.Since(e.sent); waited != tc.wantWait {
					t.Errorf("operation ended %v after the update, want %v", waited, tc.wantWait)
				}
				<-time.After(time.Minute)
				c := &Controller{Store: s, Engine: e, Hosts: hostOf(e), Environment: "test"}
				if err := c.Recover(t.Context()); err != nil {
					t.Fatal(err)
				}
				live, err := e.InspectService(t.Context(), "id")
				if err != nil || !strings.Contains(string(live.Spec), digestOfLetter("a")) || e.writes != tc.wantWrites {
					t.Errorf("after recovery: writes = %d, want %d, live = %s, %v, want the previous release", e.writes, tc.wantWrites, live.Spec, err)
				}
				if again, err := s.Operation(t.Context(), op.ID); err != nil || !reflect.DeepEqual(again, op) {
					t.Errorf("recovery changed the ended operation: %+v, %v, want %+v", again, err, op)
				}
				if lock, err := s.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("lock = %+v, %v, want none", lock, err)
				}
			})
		})
	}
}
