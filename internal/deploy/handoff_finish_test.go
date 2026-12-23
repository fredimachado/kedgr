package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/observation"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// psJobDone is a worker one-shot that exited 0.
const psJobDone = `{"ID":"job","Service":"worker","State":"exited","ExitCode":0}`

// startedDB is the recorded Compose app of the start fixture, with its pins.
var startedDB = state.HandoffApp{Name: "db", Compose: true, Pins: startPins}

// runningOnPins makes the start fixture's project run database on its pin, with no health check, and worker as a one-shot
// that exited 0 on its own pin; migrate, which has no pin, has no container.
func (f *startFixture) runningOnPins() {
	f.t.Helper()
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	f.docker.containers = []engine.ComposeContainer{
		{ID: "database", Service: "database", State: "running", ImageID: "id-" + dbPin},
		{ID: "job", Service: "worker", State: "exited", ImageID: "id-" + workerPin},
	}
	f.runner.mu.Lock()
	f.runner.ps = []string{psRunning + "\n" + psJobDone}
	f.runner.mu.Unlock()
}

// The check that an app runs now accepts what a deploy accepts: a one-shot that exited 0, a service with no health check,
// a role scaled to 0 replicas, and a service with no pin that has no container (plan-39 N39-5, R5-4, R6-1).
func TestVerifyWorkloadsAcceptsOneShotAndZeroReplicas(t *testing.T) {
	ctx := context.Background()
	t.Run("compose", func(t *testing.T) {
		f := newStartFixture(t, false)
		f.runningOnPins()
		if err := f.ctrl.VerifyWorkloads(ctx, startedDB); err != nil {
			t.Fatalf("verify: %v, want the app running", err)
		}
	})
	t.Run("image", func(t *testing.T) {
		f := newParkFixture(t)
		api := state.HandoffApp{Name: "api"}
		if err := f.ctrl.VerifyWorkloads(ctx, api); err != nil {
			t.Fatalf("verify: %v, want the app running", err)
		}
		f.scaleRoles("api", 0)
		if err := f.ctrl.VerifyWorkloads(ctx, api); err != nil {
			t.Fatalf("verify at 0 replicas: %v, want the app running", err)
		}
	})
}

// A workload that is gone, or that runs another image than its pin, does not run the app; once it is back it does
// (plan-39 N39-5).
func TestVerifyWorkloadsRefusesAGoneWorkload(t *testing.T) {
	ctx := context.Background()
	t.Run("compose containers removed", func(t *testing.T) {
		f := newStartFixture(t, false)
		f.runningOnPins()
		kept := f.docker.containers
		f.docker.containers = nil
		f.runner.mu.Lock()
		f.runner.ps = []string{""}
		f.runner.mu.Unlock()
		if err := f.ctrl.VerifyWorkloads(ctx, startedDB); !errors.Is(err, errNotRunning) {
			t.Fatalf("verify with no container: %v, want %q", err, errNotRunning)
		}
		f.runningOnPins()
		f.docker.containers = kept
		if err := f.ctrl.VerifyWorkloads(ctx, startedDB); err != nil {
			t.Fatalf("verify once the containers are back: %v", err)
		}
	})
	t.Run("compose container off its pin", func(t *testing.T) {
		f := newStartFixture(t, false)
		f.runningOnPins()
		f.docker.containers[0].ImageID = "id-moved-tag"
		if err := f.ctrl.VerifyWorkloads(ctx, startedDB); !errors.Is(err, errNotRunning) {
			t.Fatalf("verify off the pin: %v, want %q", err, errNotRunning)
		}
	})
	t.Run("compose service failed", func(t *testing.T) {
		f := newStartFixture(t, false)
		f.runningOnPins()
		f.runner.mu.Lock()
		f.runner.ps = []string{psRunning + "\n" + `{"ID":"job","Service":"worker","State":"exited","ExitCode":2}`}
		f.runner.mu.Unlock()
		if err := f.ctrl.VerifyWorkloads(ctx, startedDB); !errors.Is(err, errNotRunning) {
			t.Fatalf("verify with a failed one-shot: %v, want %q", err, errNotRunning)
		}
	})
	t.Run("image service removed", func(t *testing.T) {
		f := newParkFixture(t)
		f.removeServices("api")
		if err := f.ctrl.VerifyWorkloads(ctx, state.HandoffApp{Name: "api"}); !errors.Is(err, errNotRunning) {
			t.Fatalf("verify with the service gone: %v, want %q", err, errNotRunning)
		}
	})
}

// Readiness comes from compose ps, read after the containers that were counted against the pins. When that later read
// does not show every counted container, nothing says those containers are ready: the app does not run, and a target
// cannot seal (review S5-F3).
func TestReadinessCoversThePinnedContainers(t *testing.T) {
	ctx := context.Background()
	for name, ps := range map[string]string{
		"empty":               "",
		"without the worker":  psRunning,
		"without the db":      psJobDone,
		"another db instance": `{"ID":"database-2","Service":"database","State":"running"}` + "\n" + psJobDone,
		// A healthy replica that ComposeContainers never showed, so its image was never checked against the pin; the fake
		// Docker inspects "web" as running and healthy (S5-F7).
		"an extra db instance": psRunning + "\n" + `{"ID":"web","Service":"database","State":"running","Health":"healthy"}` + "\n" + psJobDone,
	} {
		t.Run(name, func(t *testing.T) {
			f := newStartFixture(t, false)
			f.recordMove(state.HandoffArrived, state.HandoffTarget)
			f.runningOnPins()
			if err := f.done(""); err != nil {
				t.Fatal(err)
			}
			f.runner.mu.Lock()
			f.runner.ps = []string{ps}
			f.runner.mu.Unlock()
			if err := f.ctrl.VerifyWorkloads(ctx, startedDB); !errors.Is(err, errNotRunning) {
				t.Fatalf("verify: %v, want %q", err, errNotRunning)
			}
			_, err := f.ctrl.SealHandoff(ctx, moveAttempt)
			wantConflict(t, "seal", err, errNotRunning.Text())
		})
	}
}

// Only an explicit replica count of 0 skips an image role's task check. A spec with no count, or a null one, says
// nothing about the role, so the app is not shown running (review S5-F4).
func TestVerifyWorkloadsNeedsAnExplicitReplicaCount(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		replicated map[string]any
		want       error
	}{
		"explicit zero": {map[string]any{"Replicas": 0}, nil},
		"no count":      {map[string]any{}, errNotRunning},
		"null count":    {map[string]any{"Replicas": nil}, errNotRunning},
	} {
		t.Run(name, func(t *testing.T) {
			f := newParkFixture(t)
			f.editServices("api", func(spec map[string]any) bool {
				spec["Mode"] = map[string]any{"Replicated": tc.replicated}
				return true
			})
			if name == "explicit zero" {
				f.ctrl.Engine = emptyHandoffInventory{f.ctrl.Engine}
			}
			if err := f.ctrl.VerifyWorkloads(ctx, state.HandoffApp{Name: "api"}); !errors.Is(err, tc.want) {
				t.Fatalf("verify: %v, want %v", err, tc.want)
			}
		})
	}
}

// scaleRoles sets every bound service of app to replicas, as kedgr scale does.
func (f *parkFixture) scaleRoles(app string, replicas int) {
	f.t.Helper()
	f.editServices(app, func(spec map[string]any) bool {
		spec["Mode"] = map[string]any{"Replicated": map[string]any{"Replicas": replicas}}
		return true
	})
}

// removeServices removes every bound service of app from Docker.
func (f *parkFixture) removeServices(app string) {
	f.t.Helper()
	f.editServices(app, func(map[string]any) bool { return false })
}

// editServices changes the spec of each bound service of app; a false return removes the service.
func (f *parkFixture) editServices(app string, edit func(map[string]any) bool) {
	f.t.Helper()
	bindings, err := f.store.Bindings(context.Background(), app)
	if err != nil || len(bindings) == 0 {
		f.t.Fatalf("bindings %v %v", bindings, err)
	}
	b := f.docker.bound
	b.mu.Lock()
	defer b.mu.Unlock()
	kept := b.services[:0]
	for _, s := range b.services {
		bound := false
		for _, bd := range bindings {
			bound = bound || s.ID == bd.ServiceID
		}
		if !bound {
			kept = append(kept, s)
			continue
		}
		var spec map[string]any
		if err := json.Unmarshal(s.Spec, &spec); err != nil {
			f.t.Fatal(err)
		}
		if !edit(spec) {
			continue
		}
		raw, err := json.Marshal(spec)
		if err != nil {
			f.t.Fatal(err)
		}
		s.Spec = raw
		kept = append(kept, s)
	}
	b.services = kept
}

// moveAttempt is the attempt of the move the finish tests record.
const moveAttempt = "00112233445566ff"

// recordMove records the start fixture's environment as a move at phase on side, with db, its applied release and its pins
// as the one recorded app.
func (f *startFixture) recordMove(phase state.HandoffPhase, side state.HandoffSide) state.HandoffApp {
	f.t.Helper()
	ctx := context.Background()
	rel, err := f.ctrl.Store.Applied(ctx, "db")
	if err != nil {
		f.t.Fatal(err)
	}
	h := state.Handoff{Phase: phase, Side: side, Attempt: moveAttempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := f.ctrl.Store.SetHandoffForTest(ctx, h); err != nil {
		f.t.Fatal(err)
	}
	a := state.HandoffApp{Name: "db", Release: rel.ID, Digest: rel.Digest, Compose: true, Pins: startPins, Stateful: f.m.Apps["db"].Stateful, Since: time.Now()}
	if err := f.ctrl.Store.SetHandoffAppForTest(ctx, a); err != nil {
		f.t.Fatal(err)
	}
	return a
}

// handoffStart asks for a handoff start of db's release in attempt with request id, and waits in fake time for the
// operation it admits. It returns the operation as it ended, or the refusal.
func (f *startFixture) handoffStart(attempt string, release int64, id string) (state.Operation, error) {
	f.t.Helper()
	var op state.Operation
	var refused error
	synctest.Test(f.t, func(t *testing.T) {
		admitted, err := f.ctrl.HandoffStart(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: id, App: "db", TargetRelease: release}}, attempt)
		if err != nil {
			refused = err
			return
		}
		// A failure-only watchdog, in fake time and far past the deploy timeout.
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if op, err = f.ctrl.Store.Operation(ctx, admitted.ID); err != nil || op.State == "running" {
			t.Fatalf("operation %+v %v, want it ended", op, err)
		}
	})
	if f.t.Failed() {
		f.t.FailNow()
	}
	return op, refused
}

// wantConflict asserts that err is the 409 refusal want.
func wantConflict(t *testing.T, what string, err error, want string) {
	t.Helper()
	var public *api.Error
	if !errors.As(err, &public) || public.Status != 409 || public.Message != want {
		t.Fatalf("%s: %v, want the 409 refusal %q", what, err, want)
	}
}

// A handoff start runs only for the row's own attempt, on an arrived target before its seal or a restoring source, for a
// recorded app that is not done, and for the app's target release. It admits an operation of kind handoff_start that
// records the request id, and a resend with the same id returns that operation (plan-39 A6-6, A8-3, A8-5, A8-11).
func TestHandoffStartIsAttemptBound(t *testing.T) {
	t.Run("refusals", func(t *testing.T) {
		f := newStartFixture(t, false)
		earlier, err := f.ctrl.Store.Applied(context.Background(), "db")
		if err != nil {
			t.Fatal(err)
		}
		// A second deploy of the same file from another commit makes a later release with the same digest: only the recorded
		// one is the target.
		again := composeReq("deploy", composeFileOne, f.m)
		again.RequestID, again.Commit = "deploy-again", "0123456789abcdef0123456789abcdef01234567"
		if failed := f.run(again); failed != "" {
			t.Fatalf("second deploy: %s", failed)
		}
		f.runner.mu.Lock()
		f.runner.runs = nil
		f.runner.mu.Unlock()
		a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
		if a.Release == earlier.ID || a.Digest != earlier.Digest {
			t.Fatalf("recorded release %d %s, want a later one than %d with its digest", a.Release, a.Digest, earlier.ID)
		}
		_, err = f.handoffStart("ffeeddccbbaa9988", a.Release, "start-1")
		wantConflict(t, "another attempt", err, errStartState.Text())
		_, err = f.handoffStart(moveAttempt, a.Release+100, "start-2")
		wantConflict(t, "another release", err, errStartRelease.Text())
		_, err = f.handoffStart(moveAttempt, earlier.ID, "start-2b")
		wantConflict(t, "an earlier release with the recorded digest", err, errStartRelease.Text())

		a.Done = true
		if err := f.ctrl.Store.SetHandoffAppForTest(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		_, err = f.handoffStart(moveAttempt, a.Release, "start-3")
		wantConflict(t, "a done app", err, errStartApp.Text())

		sealed := state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: moveAttempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443",
			Since: time.Now(), Completion: []byte("sealed"), CompletionAttempt: moveAttempt, CompletionFrom: "10.0.0.1:7443", CompletionTo: "10.0.0.2:7443"}
		if err := f.ctrl.Store.SetHandoffForTest(context.Background(), sealed); err != nil {
			t.Fatal(err)
		}
		a.Done = false
		if err := f.ctrl.Store.SetHandoffAppForTest(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		_, err = f.handoffStart(moveAttempt, a.Release, "start-4")
		wantConflict(t, "a sealed target", err, errStartState.Text())

		parked := sealed
		parked.Phase, parked.Completion = state.HandoffParked, nil
		parked.CompletionAttempt, parked.CompletionFrom, parked.CompletionTo = "", "", ""
		if err := f.ctrl.Store.SetHandoffForTest(context.Background(), parked); err != nil {
			t.Fatal(err)
		}
		_, err = f.handoffStart(moveAttempt, a.Release, "start-5")
		wantConflict(t, "a parked target", err, errStartState.Text())
		if runs := f.composeRuns("up"); len(runs) != 0 {
			t.Fatalf("a refused start ran up %v", runs)
		}
	})
	for _, tc := range []struct {
		name  string
		phase state.HandoffPhase
		side  state.HandoffSide
	}{
		{"arrived target", state.HandoffArrived, state.HandoffTarget},
		{"restoring source", state.HandoffRestoring, state.HandoffSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFixture(t, false)
			f.docker.local = map[string]bool{dbPin: true, workerPin: true}
			a := f.recordMove(tc.phase, tc.side)
			op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
			if err != nil || op.Kind != handoffStartKind || op.RequestID != "start-1" || op.State != "succeeded" {
				t.Fatalf("start %+v %v, want a succeeded %s with its request id", op, err, handoffStartKind)
			}
			if args := f.upArgs(); !slices.Contains(args, "--no-deps") {
				t.Fatalf("up %v, want the handoff start's up", args)
			}
			again, err := f.handoffStart(moveAttempt, a.Release, "start-1")
			if err != nil || again.ID != op.ID {
				t.Fatalf("resend %+v %v, want operation %s", again, err, op.ID)
			}
			// The gate refuses an ordinary rollback while the move is unfinished.
			_, _, err = f.ctrl.Admit(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "db", Kind: "rollback", TargetRelease: a.Release}})
			if !errors.Is(err, state.ErrArriving) && !errors.Is(err, state.ErrRestoring) {
				t.Fatalf("ordinary rollback: %v, want the gate's refusal", err)
			}
		})
	}
}

// A handoff start's request id belongs to its kind and its attempt: the same id resent for another attempt, or by an
// ordinary rollback with the same body, is another request and conflicts, while an identical resend returns the start
// (review S5-F2).
func TestHandoffStartRequestIDBelongsToItsKindAndAttempt(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffRestoring, state.HandoffSource)
	op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	if again, err := f.handoffStart(moveAttempt, a.Release, "start-1"); err != nil || again.ID != op.ID {
		t.Fatalf("identical resend %+v %v, want operation %s", again, err, op.ID)
	}
	if other, err := f.handoffStart("ffeeddccbbaa9988", a.Release, "start-1"); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("the id resent for another attempt: %+v %v, want a conflict", other, err)
	}
	rollback := Request{DeployRequest: api.DeployRequest{RequestID: "start-1", App: "db", Kind: "rollback", TargetRelease: a.Release}}
	if got, _, err := f.ctrl.Admit(context.Background(), Actor{ID: "admin", Admin: true}, rollback); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("an ordinary rollback with the start's id and body: %+v %v, want a conflict", got, err)
	}
}

// An agent that restarts while a handoff start runs recovers it as it recovers a Compose rollback, though the move's gate
// is closed to ordinary operations: the operation ends interrupted and frees the lock, and no Compose command runs (plan-39
// A8-13).
func TestHandoffStartRecoveredAfterRestart(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeControllerWithStore(t, runner, newComposeDocker(), openDurableStore(t))
	ctx := context.Background()
	h := state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: moveAttempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := s.SetHandoffForTest(ctx, h); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "crash", ActorID: "admin", Kind: handoffStartKind, App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: composeRunOrdinal, Kind: "compose", Name: "shop-test-db", Desired: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, composeRunOrdinal, "issued", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.Kind != handoffStartKind || got.State != "interrupted" || got.Err != "compose deploy interrupted" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	if _, err = s.Active(ctx); err == nil {
		t.Fatal("the interrupted handoff start kept the lock")
	}
	if runner.upRuns() != 0 {
		t.Fatal("recovery ran a Compose command")
	}
}

// recordedApp is the start fixture's recorded app as the store holds it.
func (f *startFixture) recordedApp() state.HandoffApp {
	f.t.Helper()
	apps, err := f.ctrl.Store.HandoffApps(context.Background())
	if err != nil || len(apps) != 1 {
		f.t.Fatalf("recorded apps %+v %v", apps, err)
	}
	return apps[0]
}

// done marks db done for the recorded move, with operation or through the confirm path when it is "".
func (f *startFixture) done(operation string) error {
	f.t.Helper()
	return f.ctrl.HandoffAppDone(context.Background(), state.Actor{ID: "admin"}, moveAttempt, "db", operation)
}

// done with an operation takes only the app's own handoff start: one admitted after the app's start mark, that
// succeeded, whose applied release has the recorded digest and whose pinned containers run their pins. It records the app
// done and restarted; a repeat changes nothing (plan-39 N39-2, A8-5).
func TestDoneNeedsTheAppsOwnHandoffStart(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
	deployOp, _, err := f.ctrl.Store.LatestOperation(context.Background(), "db", "deploy", 0)
	if err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "done with the deploy", f.done(deployOp.ID), errDoneOperation.Text())
	wantConflict(t, "done with no such operation", f.done("00000000000000000000000000000000"), errDoneOperation.Text())

	op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	f.docker.containers = nil
	wantConflict(t, "done with nothing on the pins", f.done(op.ID), errDoneOperation.Text())
	f.runningOnPins()
	f.docker.containers[0].ImageID = "id-moved-tag"
	wantConflict(t, "done off the pin", f.done(op.ID), errDoneOperation.Text())
	f.runningOnPins()
	wantConflict(t, "done with the deploy once a start ran", f.done(deployOp.ID), errDoneOperation.Text())
	if err := f.done(op.ID); err != nil {
		t.Fatalf("done: %v", err)
	}
	if got := f.recordedApp(); !got.Done || !got.Restarted {
		t.Fatalf("app %+v, want it done and restarted", got)
	}
	if err := f.done(op.ID); err != nil {
		t.Fatalf("repeated done: %v", err)
	}
}

// A failed handoff start, or one admitted before the app's start mark, is not the app's restart (plan-39 N39-3, review F2).
func TestDoneRefusesAFailedOrEarlierStart(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
	f.runner.mu.Lock()
	f.runner.upErr = errors.New("compose exited with status 1")
	f.runner.mu.Unlock()
	failed, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || failed.State == "succeeded" {
		t.Fatalf("start %+v %v, want it to fail", failed, err)
	}
	f.runningOnPins()
	wantConflict(t, "done with a failed start", f.done(failed.ID), errDoneOperation.Text())
	if _, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); reconcile != "" {
		t.Fatalf("a failed start is offered as reconcile %q", reconcile)
	}

	f.runner.mu.Lock()
	f.runner.upErr = nil
	f.runner.mu.Unlock()
	op, err := f.handoffStart(moveAttempt, a.Release, "start-2")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	// The app's window reopens past every operation admitted so far, as a reset does.
	a = f.recordedApp()
	a.StartMark = 1 << 40
	if err := f.ctrl.Store.SetHandoffAppForTest(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	f.runningOnPins()
	wantConflict(t, "done with an earlier start", f.done(op.ID), errDoneOperation.Text())
}

// The confirm path marks done an app that runs now on its pins with the recorded digest, without any operation, and
// records it not restarted; a stopped app is refused with 409 (plan-39 R5-1).
func TestConfirmRunningAppWithoutRollback(t *testing.T) {
	f := newStartFixture(t, false)
	f.recordMove(state.HandoffRestoring, state.HandoffSource)
	wantConflict(t, "confirm a stopped app", f.done(""), errNotRunning.Text())
	f.runningOnPins()
	before, _, err := f.ctrl.Store.LatestOperation(context.Background(), "db", handoffStartKind, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.done(""); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if after, _, err := f.ctrl.Store.LatestOperation(context.Background(), "db", handoffStartKind, 0); err != nil || after.ID != before.ID {
		t.Fatalf("the confirm path admitted %+v %v", after, err)
	}
	// The last app of a restoring source ends the move: the row is gone.
	if _, ok, err := f.ctrl.Store.Handoff(context.Background()); err != nil || ok {
		t.Fatalf("row %v %v, want the restore ended", ok, err)
	}

	// On an arrived target the row stays, and shows the app done but not restarted.
	arrived := newStartFixture(t, false)
	arrived.recordMove(state.HandoffArrived, state.HandoffTarget)
	arrived.runningOnPins()
	if err := arrived.done(""); err != nil {
		t.Fatalf("confirm on the target: %v", err)
	}
	if got := arrived.recordedApp(); !got.Done || got.Restarted {
		t.Fatalf("app %+v, want it done and not restarted", got)
	}
}

// A reset takes back the done mark of an arrived target's app only when its workload is lost: it is refused while the app
// runs, and once the workload is gone it succeeds. The start that marked it done is then no longer its restart (plan-39
// R5-2), and the retry of the move starts the app again.
func TestResetLostDoneWorkload(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
	reset := func() error {
		return f.ctrl.HandoffAppReset(context.Background(), state.Actor{ID: "admin"}, moveAttempt, "db")
	}
	wantConflict(t, "reset an app not done", reset(), errResetNotDone.Text())
	op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	f.runningOnPins()
	if err := f.done(op.ID); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "reset a running app", reset(), errAppRunning.Text())
	started := f.docker.containers
	lose := func() {
		f.docker.containers = nil
		f.runner.mu.Lock()
		f.runner.ps = []string{""}
		f.runner.mu.Unlock()
	}
	lose()
	if err := reset(); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if got := f.recordedApp(); got.Done || got.Restarted {
		t.Fatalf("app %+v, want it no longer done", got)
	}
	f.runningOnPins()
	wantConflict(t, "done with the start before the reset", f.done(op.ID), errDoneOperation.Text())
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); !running || reconcile != "" {
		t.Fatalf("after the reset: running %t, reconcile %q, want the old start not offered", running, reconcile)
	}

	// The retry finds no container, so it starts the app, and only up brings the containers back.
	lose()
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); running || reconcile != "" {
		t.Fatalf("before the retry: running %t, reconcile %q, want neither", running, reconcile)
	}
	f.runner.onUp = func(context.Context) { // the fake holds its lock
		f.docker.containers, f.runner.ps = started, []string{psRunning + "\n" + psJobDone}
	}
	again, err := f.handoffStart(moveAttempt, f.ctrl.HandoffTarget(context.Background(), f.sole(), f.recordedApp()), "start-2")
	if err != nil || again.State != "succeeded" {
		t.Fatalf("start after the reset: %+v %v", again, err)
	}
	wantConflict(t, "done with the start before the reset, after the retry", f.done(op.ID), errDoneOperation.Text())
	if err := f.done(again.ID); err != nil {
		t.Fatalf("done with the retry's start: %v", err)
	}
	if got := f.recordedApp(); !got.Done || !got.Restarted {
		t.Fatalf("app %+v, want it done and restarted", got)
	}
}

// resetDocker is a start fixture's Docker whose container list and inspects a test can set.
type resetDocker struct {
	*startDocker
	listErr    error
	inspectErr error
	live       map[string]engine.ContainerSnapshot
}

func (d *resetDocker) ComposeContainers(ctx context.Context, project string) ([]engine.ComposeContainer, error) {
	if d.listErr != nil {
		return nil, d.listErr
	}
	return d.startDocker.ComposeContainers(ctx, project)
}

func (d *resetDocker) InspectContainer(ctx context.Context, id string) (engine.ContainerSnapshot, error) {
	if live, ok := d.live[id]; ok {
		return live, d.inspectErr
	}
	return d.startDocker.InspectContainer(ctx, id)
}

// A reset takes back the done mark of a Compose app only when a pinned service is proven to have fewer containers than its
// scale, counting each that may still run or that finished with exit code 0. An app that is there but not ready, or that
// could not be read, is refused and keeps its mark (#806). None of them counts as running.
func TestResetComposeAppOnlyWhenGone(t *testing.T) {
	const gone, refused = true, false
	unreadable := errors.New("Docker unavailable")
	// database puts the container of the service database in state, as the list, ps and an inspect show it.
	database := func(state, health string, exit int) func(*startFixture, *resetDocker) {
		return func(f *startFixture, d *resetDocker) {
			f.docker.containers[0].State = state
			f.runner.ps = []string{fmt.Sprintf(`{"ID":"database","Service":"database","State":%q,"Health":%q,"ExitCode":%d}`, state, health, exit) + "\n" + psJobDone}
			live := runningComposeSnapshot("database")
			live.State, live.Health, live.ExitCode = state, health, &exit
			live.Running = state == "running" || state == "restarting" || state == "paused"
			d.live = map[string]engine.ContainerSnapshot{"database": live}
		}
	}
	// removed keeps only the containers at the indexes in keep, with ps lines to match.
	removed := func(keep ...int) func(*startFixture, *resetDocker) {
		return func(f *startFixture, _ *resetDocker) {
			lines := []string{psRunning, psJobDone}
			var containers []engine.ComposeContainer
			var ps []string
			for _, i := range keep {
				containers, ps = append(containers, f.docker.containers[i]), append(ps, lines[i])
			}
			f.docker.containers, f.runner.ps = containers, []string{strings.Join(ps, "\n")}
		}
	}
	for name, tc := range map[string]struct {
		change func(*startFixture, *resetDocker)
		want   bool
	}{
		"unhealthy":  {database("running", "unhealthy", 0), refused},
		"starting":   {database("running", "starting", 0), refused},
		"restarting": {database("restarting", "", 1), refused},
		"paused":     {database("paused", "", 0), refused},
		"removing":   {database("removing", "", 0), refused},
		"another image": {func(f *startFixture, _ *resetDocker) {
			f.docker.containers[0].ImageID = "id-moved-tag"
		}, refused},
		"unreadable image": {func(f *startFixture, _ *resetDocker) { f.docker.local = map[string]bool{} }, refused},
		"unreadable config": {func(f *startFixture, d *resetDocker) {
			removed()(f, d)
			f.runner.config = "{"
		}, refused},
		"unreadable list": {func(_ *startFixture, d *resetDocker) { d.listErr = unreadable }, refused},
		"unreadable ps": {func(f *startFixture, d *resetDocker) {
			database("exited", "", 1)(f, d)
			f.runner.ps = []string{"{"}
		}, refused},
		"unreadable inspect": {func(_ *startFixture, d *resetDocker) {
			d.live, d.inspectErr = map[string]engine.ContainerSnapshot{"database": {}}, unreadable
		}, refused},
		"unreadable exit code": {func(f *startFixture, d *resetDocker) {
			database("exited", "", 1)(f, d)
			f.runner.ps = []string{`{"ID":"database","Service":"database","State":"exited"}` + "\n" + psJobDone}
			d.live, d.inspectErr = map[string]engine.ContainerSnapshot{"database": {}}, unreadable
		}, refused},

		"no container":        {removed(), gone},
		"one service removed": {removed(0), gone},
		"one removed, one on another image": {func(f *startFixture, d *resetDocker) {
			removed(0)(f, d)
			f.docker.containers[0].ImageID = "id-moved-tag"
		}, gone},
		"removed with its image": {func(f *startFixture, d *resetDocker) {
			removed()(f, d)
			f.docker.local = map[string]bool{}
		}, gone},
		"one replica of two": {func(f *startFixture, _ *resetDocker) {
			f.runner.config = strings.Replace(startConfig, `"pull_policy":"always"`, `"scale":2`, 1)
		}, gone},
		"only a one-off container": {func(f *startFixture, _ *resetDocker) { f.docker.containers[0].OneOff = true }, gone},
		"exited with 1":            {database("exited", "", 1), gone},
		"created":                  {database("created", "", 0), gone},
		"dead":                     {database("dead", "", 0), gone},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newStartFixture(t, false)
			d := &resetDocker{startDocker: f.docker}
			f.ctrl.Engine, f.ctrl.Hosts = soleNode(d), hostOf(d)
			f.recordMove(state.HandoffArrived, state.HandoffTarget)
			f.runningOnPins()
			if err := f.done(""); err != nil {
				t.Fatal(err)
			}
			tc.change(f, d)
			if err := f.ctrl.VerifyWorkloads(ctx, startedDB); !errors.Is(err, errNotRunning) {
				t.Errorf("verify: %v, want %q", err, errNotRunning)
			}
			_, err := f.ctrl.SealHandoff(ctx, moveAttempt)
			wantConflict(t, "seal", err, errNotRunning.Text())
			err = f.ctrl.HandoffAppReset(ctx, state.Actor{ID: "admin"}, moveAttempt, "db")
			if tc.want == gone && err != nil {
				t.Errorf("reset: %v, want the mark taken back", err)
			}
			if tc.want == refused {
				wantConflict(t, "reset", err, errAppNotReady.Text())
			}
			if done := f.recordedApp().Done; done == tc.want {
				t.Errorf("done %t after the reset", done)
			}
		})
	}
}

// A stateful Compose app's handoff start that succeeded with no done posted is named as the app's Reconcile while its
// workload runs, and done with that id records it restarted. A workload that is gone is not reconciled (plan-39 N39-3,
// R6-2).
func TestReconciledDoneRecordsRestarted(t *testing.T) {
	f := newStartFixture(t, true)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); running || reconcile != "" {
		t.Fatalf("before any start: running %t, reconcile %q", running, reconcile)
	}
	op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	f.docker.containers = nil
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); running || reconcile != "" {
		t.Fatalf("with the workload gone: running %t, reconcile %q, want neither", running, reconcile)
	}
	f.runningOnPins()
	running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp())
	if !running || reconcile != op.ID {
		t.Fatalf("running %t, reconcile %q, want running and %s", running, reconcile, op.ID)
	}
	if err := f.done(reconcile); err != nil {
		t.Fatal(err)
	}
	if got := f.recordedApp(); !got.Done || !got.Restarted || !got.Stateful {
		t.Fatalf("app %+v, want it done, restarted and stateful", got)
	}
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); !running || reconcile != "" {
		t.Fatalf("a done app: running %t, reconcile %q, want running and no reconcile", running, reconcile)
	}
}

// The target's seal needs every app done and running now, checked outside the store transaction; then it is stored and
// returned. A repeat returns the stored seal without a live check, so a workload lost since does not take it back
// (plan-39 A6-6, A8-1, A8-6, A8-10, A8-13).
func TestSealNeedsEveryAppDoneAndRunning(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	f.recordMove(state.HandoffArrived, state.HandoffTarget)
	ctx := context.Background()
	_, err := f.ctrl.SealHandoff(ctx, "ffeeddccbbaa9988")
	wantConflict(t, "seal another attempt", err, errSealState.Text())
	_, err = f.ctrl.SealHandoff(ctx, moveAttempt)
	wantConflict(t, "seal with an app not done", err, errSealNotDone.Text())

	f.runningOnPins()
	if err := f.done(""); err != nil {
		t.Fatal(err)
	}
	f.docker.containers = nil
	_, err = f.ctrl.SealHandoff(ctx, moveAttempt)
	wantConflict(t, "seal with a workload gone", err, errNotRunning.Text())

	f.runningOnPins()
	seal, err := f.ctrl.SealHandoff(ctx, moveAttempt)
	if err != nil || len(seal) == 0 {
		t.Fatalf("seal %q %v", seal, err)
	}
	if h, _, err := f.ctrl.Store.Handoff(ctx); err != nil || !h.Completed() || string(h.Completion) != string(seal) {
		t.Fatalf("row %+v %v, want the seal stored", h, err)
	}
	f.docker.containers = nil
	if again, err := f.ctrl.SealHandoff(ctx, moveAttempt); err != nil || string(again) != string(seal) {
		t.Fatalf("repeated seal %q %v, want the stored one", again, err)
	}
}

// Under deploy.retain: 1 a handoff start retires the recorded release id: the release it applied, with the recorded
// digest, is the app's Target from then on, and it can still be started. A start whose done was lost is reconciled and
// marked done, and no start of the retired id is ever needed (plan-39 N39-3, R5-2).
func TestLostDoneWithRetainOne(t *testing.T) {
	f := newStartFixture(t, false)
	app := f.m.Apps["db"]
	one := 1
	app.Deploy.Retain = &one
	f.m.Apps["db"] = app
	f.runner.mu.Lock()
	f.runner.runs = nil
	f.runner.mu.Unlock()
	if failed := f.run(composeReq("deploy-retain", composeFileOne, f.m)); failed != "" {
		t.Fatalf("deploy with retain 1: %s", failed)
	}
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
	op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	ctx := context.Background()
	applied, err := f.ctrl.Store.Applied(ctx, "db")
	if err != nil || applied.ID == a.Release {
		t.Fatalf("applied %+v %v, want a new release", applied, err)
	}
	if retired, err := f.ctrl.Store.ReleaseWasRetired(ctx, "db", a.Release); err != nil || !retired {
		t.Fatalf("recorded release retired %t %v, want it retired under retain 1", retired, err)
	}
	got := f.recordedApp()
	if target := f.ctrl.HandoffTarget(ctx, f.sole(), got); target != applied.ID {
		t.Fatalf("target %d, want the applied %d", target, applied.ID)
	}
	if reason := f.ctrl.HandoffCheck(ctx, f.sole(), []state.HandoffApp{got})["db"].Reason; reason != "" {
		t.Fatalf("the app's target release is not startable: %s", reason)
	}
	f.runningOnPins()
	running, reconcile := f.ctrl.HandoffProgress(ctx, f.sole(), got)
	if !running || reconcile != op.ID {
		t.Fatalf("running %t, reconcile %q, want %s", running, reconcile, op.ID)
	}
	if err := f.done(reconcile); err != nil {
		t.Fatal(err)
	}
}

// A target activated with a since copied from a source whose clock runs an hour ahead still reconciles its start: only
// admission order places an operation, never a clock (plan-39 N39-3, review F2).
func TestReconcileIgnoresSourceClock(t *testing.T) {
	f := newStartFixture(t, false)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
	a.Since = time.Now().Add(time.Hour)
	if err := f.ctrl.Store.SetHandoffAppForTest(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	f.runningOnPins()
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); !running || reconcile != op.ID {
		t.Fatalf("running %t, reconcile %q, want %s", running, reconcile, op.ID)
	}
}

// sole is the Host SoleHost answers the fixture's cluster of one server, which the move's methods without an error take.
func (f *startFixture) sole() Host {
	f.t.Helper()
	h, err := f.ctrl.SoleHost(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return h
}

// noContainers is a Host that lists no container of any Compose project.
type noContainers struct{ Host }

func (noContainers) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return nil, nil
}

// HandoffProgress reads the workloads on the Host it is given, the one SoleHost returned to its caller, and never looks
// the agent's server up again: an app that runs on its pins there is not running on a Host that lists no container
// (4d review F8).
func TestHandoffProgressReadsTheGivenHost(t *testing.T) {
	f := newStartFixture(t, true)
	f.docker.local = map[string]bool{dbPin: true, workerPin: true}
	a := f.recordMove(state.HandoffArrived, state.HandoffTarget)
	op, err := f.handoffStart(moveAttempt, a.Release, "start-1")
	if err != nil || op.State != "succeeded" {
		t.Fatalf("start %+v %v", op, err)
	}
	f.runningOnPins()
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), f.sole(), f.recordedApp()); !running || reconcile != op.ID {
		t.Fatalf("on the sole host: running %t, reconcile %q, want running and %s", running, reconcile, op.ID)
	}
	if running, reconcile := f.ctrl.HandoffProgress(context.Background(), noContainers{f.sole()}, f.recordedApp()); running || reconcile != "" {
		t.Fatalf("on a Host with no container: running %t, reconcile %q, want neither", running, reconcile)
	}
}

func TestRolloutCharacterizesRunningImageResetRefusal(t *testing.T) {
	f := newParkFixture(t)
	ctx := context.Background()
	rel, err := f.store.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	h := state.Handoff{
		Phase:   state.HandoffArrived,
		Side:    state.HandoffTarget,
		Attempt: moveAttempt,
		From:    "10.0.0.1:7443",
		To:      "10.0.0.2:7443",
		Since:   time.Now(),
	}
	if err := f.store.SetHandoffForTest(ctx, h); err != nil {
		t.Fatal(err)
	}
	a := state.HandoffApp{
		Name:      "api",
		Release:   rel.ID,
		Digest:    rel.Digest,
		Done:      true,
		Restarted: true,
		Since:     time.Now(),
	}
	if err := f.store.SetHandoffAppForTest(ctx, a); err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		bubbleCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()

		err := f.ctrl.HandoffAppReset(bubbleCtx, state.Actor{ID: "admin"}, moveAttempt, "api")
		if errAppRunning.Code() != reason.HandoffAppRunning {
			t.Fatalf("errAppRunning code = %q, want %q", errAppRunning.Code(), reason.HandoffAppRunning)
		}
		wantConflict(t, "reset running image app", err, errAppRunning.Text())

		apps, err := f.store.HandoffApps(bubbleCtx)
		if err != nil {
			t.Fatal(err)
		}
		idx := slices.IndexFunc(apps, func(x state.HandoffApp) bool { return x.Name == "api" })
		if idx < 0 || !apps[idx].Done || !apps[idx].Restarted {
			t.Fatalf("handoff app after refused reset = %+v, want Done=true Restarted=true", apps)
		}

		_, err = f.ctrl.HandoffStart(bubbleCtx, Actor{ID: "admin", Admin: true}, Request{
			DeployRequest: api.DeployRequest{
				RequestID:     "start-after-running-reset-refusal",
				App:           "api",
				TargetRelease: rel.ID,
			},
		}, moveAttempt)
		if err == nil {
			_ = f.ctrl.Drain(bubbleCtx)
		}
		wantConflict(t, "start already-done image app", err, errStartApp.Text())

		if latest, found, err := f.store.LatestOperation(bubbleCtx, "api", handoffStartKind, 0); err != nil || found {
			t.Fatalf("LatestOperation(handoff_start) = %+v found=%v err=%v, want none", latest, found, err)
		}
		if _, err := f.store.Lock(bubbleCtx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock after refused reset = %v, want sql.ErrNoRows", err)
		}
	})
}

// An operator gets a done image app started again by removing its service: the reset then takes the mark back, and a
// handoff start creates the service.
func TestRemovedImageServiceStartsAgain(t *testing.T) {
	f := newParkFixture(t)
	ctx := t.Context()
	rel, err := f.store.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetHandoffForTest(ctx, state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: moveAttempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetHandoffAppForTest(ctx, state.HandoffApp{Name: "api", Release: rel.ID, Digest: rel.Digest, Done: true, Restarted: true, Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f.removeServices("api")
	if err := f.ctrl.HandoffAppReset(ctx, state.Actor{ID: "admin"}, moveAttempt, "api"); err != nil {
		t.Fatalf("reset with the service removed: %v", err)
	}
	apps, err := f.store.HandoffApps(ctx)
	if err != nil || len(apps) != 1 {
		t.Fatalf("recorded apps %+v %v", apps, err)
	}
	host, err := f.ctrl.SoleHost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if running, reconcile := f.ctrl.HandoffProgress(ctx, host, apps[0]); running || reconcile != "" {
		t.Fatalf("before the retry: running %t, reconcile %q, want neither", running, reconcile)
	}
	op, err := f.ctrl.HandoffStart(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "start-again", App: "api", TargetRelease: rel.ID}}, moveAttempt)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if op = waitOperation(t, f.ctrl, op.ID); op.State != "succeeded" {
		t.Fatalf("start = %+v, want it succeeded", op)
	}
	if err := f.ctrl.VerifyWorkloads(ctx, state.HandoffApp{Name: "api"}); err != nil {
		t.Errorf("verify after the start: %v, want the app running", err)
	}
}

// unboundServices is an Engine that only lists the cluster's services.
type unboundServices struct {
	Engine
	list func() ([]engine.InventoryService, error)
}

func (e unboundServices) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	return e.list()
}

// Only a complete list of readable services, none of them the app's, proves that an app with no binding has no service
// (#763).
func TestUnboundImageServiceEvidence(t *testing.T) {
	const (
		target  = `{"Name":"web","Labels":{"kedgr.project":"demo","kedgr.environment":"lab","kedgr.app":"api"},"Mode":{"Replicated":{"Replicas":1}}}`
		scaled0 = `{"Name":"web","Labels":{"kedgr.project":"demo","kedgr.environment":"lab","kedgr.app":"api"},"Mode":{"Replicated":{"Replicas":0}}}`
		foreign = `{"Name":"api","Labels":{"kedgr.project":"demo","kedgr.environment":"lab","kedgr.app":"other"}}`
		// Docker keeps the name an adopted service had, with no label of Kedgr's.
		unlabeled = `{"Name":"api"}`
	)
	service := func(id, spec string) engine.InventoryService {
		return engine.InventoryService{ID: id, Spec: json.RawMessage(spec)}
	}
	listing := func(services ...engine.InventoryService) func() ([]engine.InventoryService, error) {
		return func() ([]engine.InventoryService, error) { return services, nil }
	}
	previous := service("svc1", unlabeled)
	previous.PreviousSpec = json.RawMessage(target)
	observe := func(ctx context.Context, e Engine) string {
		c := &Controller{Engine: e, Hosts: OneServer("test", nil), Project: "demo", Environment: "lab"}
		return observation.Fold(c.observeUnboundImageServices(ctx, "api"),
			func(struct{}) string { return "seen" },
			func() string { return "absent" },
			func(reason string) string { return "unknown: " + reason },
		)
	}
	const unknown = "unknown: service inventory unavailable"
	for _, tc := range []struct {
		name string
		list func() ([]engine.InventoryService, error)
		want string
	}{
		{"empty list", listing([]engine.InventoryService{}...), "absent"},
		{"unrelated services", listing(service("svc1", unlabeled), service("svc2", `{"Name":"b","Labels":null}`), service("svc3", foreign)), "absent"},
		{"previous spec only", listing(previous), "absent"},
		{"the app's service", listing(service("svc1", target)), "seen"},
		{"scaled to zero", listing(service("svc1", scaled0)), "seen"},
		{"in a later row", listing(service("svc1", unlabeled), service("svc2", foreign), service("svc3", target)), "seen"},
		{"failed read", func() ([]engine.InventoryService, error) {
			return []engine.InventoryService{}, errors.New("private service diagnostic")
		}, unknown},
		{"no list", func() ([]engine.InventoryService, error) { return nil, nil }, unknown},
		{"no spec", listing(service("svc1", foreign), service("svc2", "")), unknown},
		{"null spec", listing(service("svc1", "null")), unknown},
		{"cut spec", listing(service("svc1", `{"Name":"web"`)), unknown},
		{"mistyped labels", listing(service("svc1", `{"Name":"web","Labels":{"kedgr.app":1}}`)), unknown},
		{"no service ID", listing(service("", foreign)), unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := observe(t.Context(), unboundServices{list: tc.list}); got != tc.want {
				t.Errorf("observation = %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		e := unboundServices{list: func() ([]engine.InventoryService, error) {
			cancel()
			return []engine.InventoryService{}, nil
		}}
		if got := observe(ctx, e); got != unknown {
			t.Errorf("observation = %q, want %q", got, unknown)
		}
	})
	// An engine that cannot list services proves nothing, and an app with no binding still does not run.
	t.Run("no service inventory", func(t *testing.T) {
		c, f, a := newHandoffObservation(t, "unbound", true, false)
		if got := observe(t.Context(), f); got != unknown {
			t.Errorf("observation = %q, want %q", got, unknown)
		}
		if errAppNotReady.Code() != reason.HandoffAppNotReady {
			t.Fatalf("errAppNotReady code = %q, want %q", errAppNotReady.Code(), reason.HandoffAppNotReady)
		}
		assertHandoffConflict(t, "reset", c.HandoffAppReset(t.Context(), state.Actor{ID: "admin"}, moveAttempt, "app"), errAppNotReady.Text())
		assertHandoffMarks(t, c, true)
		if err := c.VerifyWorkloads(t.Context(), a); !errors.Is(err, errNotRunning) {
			t.Errorf("verify = %v, want %q", err, errNotRunning)
		}
	})
}

// handoffTaskInventory gives the shared bound fake the single-server task inventory its handoff fixture declares.
type handoffTaskInventory struct{ Engine }

func (e handoffTaskInventory) Nodes(ctx context.Context) ([]engine.Node, error) {
	return e.Engine.(nodeLister).Nodes(ctx)
}
func (e handoffTaskInventory) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	live, err := e.InspectService(ctx, id)
	if err != nil {
		return nil, err
	}
	if desired, err := snapshotDesiredTasks(live); err == nil && !isGlobalSpec(live.Spec) && desired == 0 {
		return nil, nil
	}
	tasks, err := e.Engine.ServiceTasks(ctx, id)
	for n := range tasks {
		tasks[n].NodeID = fallbackNodeID
	}
	return tasks, err
}
func (e handoffTaskInventory) InventoryServices(ctx context.Context) ([]engine.InventoryService, error) {
	return e.Engine.(serviceInventory).InventoryServices(ctx)
}
