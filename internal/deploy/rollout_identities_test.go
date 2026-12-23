package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type identityRolloutFake struct {
	*mutationFake
	inspectAfterMutate func() (engine.ServiceSnapshot, error)
	taskHealth         func(engine.ServiceTask) (string, error)
	mutated            bool
}

func (f *identityRolloutFake) TaskHealth(_ context.Context, t engine.ServiceTask) (string, error) {
	if f.taskHealth != nil {
		return f.taskHealth(t)
	}
	return "", nil
}

func (f *identityRolloutFake) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	id, err := f.mutationFake.CreateService(ctx, spec, auth)
	if err == nil {
		f.mutated = true
	}
	return id, err
}

func (f *identityRolloutFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	err := f.mutationFake.UpdateService(ctx, id, version, spec, auth)
	if err == nil {
		f.mutated = true
	}
	return err
}

func (f *identityRolloutFake) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	if f.mutated && f.inspectAfterMutate != nil {
		return f.inspectAfterMutate()
	}
	return f.mutationFake.InspectService(ctx, name)
}

type removedTasksFake struct {
	*diagFake
	removed []engine.ServiceTask
}

func (f *removedTasksFake) RemovedServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return f.removed, nil
}

func TestRolloutProducersReturnFailureIdentities(t *testing.T) {
	assertFallback := func(t *testing.T, err error, wantCode reason.Code, wantText string) {
		t.Helper()
		got := rolloutFallback(err)
		if got.Code() != wantCode || got.Text() != wantText {
			t.Fatalf("rolloutFallback(%v) = (%q, %q), want (%q, %q)", err, got.Code(), got.Text(), wantCode, wantText)
		}
	}
	assertLookalikeGeneric := func(t *testing.T, err, target error) {
		t.Helper()
		lookalike := errors.New(err.Error())
		if errors.Is(lookalike, target) {
			t.Fatalf("text lookalike %q unexpectedly matched %v", lookalike, target)
		}
		assertFallback(t, lookalike, reason.RolloutFailed, "rollout failed")
	}

	t.Run("rolloutWatch health expiry returns errServiceHealthDeadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rep1 := convergeReplicatedSpec("svc", 1, "op")
			goal, err := rolloutGoal(taskMatch{serviceID: "s", generation: "op"}, rep1, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			r := newWatchPollReader("s", pollFixture{
				service: engine.ServiceSnapshot{ID: "s", Spec: rep1},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err = newRolloutWatch(goal, startBudget{}, rolloutTiming{}).wait(ctx, r)
			if !errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || errors.Is(err, errUpdateDeadline) || err.Error() != "service health deadline exceeded" {
				t.Fatalf("rolloutWatch health expiry err = %v, want errServiceHealthDeadline", err)
			}
			assertFallback(t, err, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy")
			assertLookalikeGeneric(t, err, errServiceHealthDeadline)
		})
	})

	t.Run("createRole deadline preserves beforeServiceMutation and errServiceHealthDeadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			desired := convergeReplicatedSpec("svc", 1, "op")
			intent := state.Intent{Ordinal: 0, Kind: "create", Role: "web", Name: "svc", Generation: "op", Desired: desired}

			// Pre-mutation expired context keeps beforeServiceMutation wrapping.
			expiredCtx, cancel := context.WithCancel(context.Background())
			cancel()
			_, err := createRole(expiredCtx, &journalFake{}, &identityRolloutFake{mutationFake: &mutationFake{}}, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			var before beforeServiceMutation
			if !errors.Is(err, errServiceHealthDeadline) || !errors.As(err, &before) || errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errUpdateDeadline) {
				t.Fatalf("createRole pre-mutation err = %v, want beforeServiceMutation{errServiceHealthDeadline}", err)
			}
			assertFallback(t, err, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy")

			// Post-create inspection expiry returns errServiceHealthDeadline without beforeServiceMutation.
			ctx, cancel2 := context.WithCancel(context.Background())
			defer cancel2()
			f := &identityRolloutFake{
				mutationFake: &mutationFake{},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					cancel2()
					return engine.ServiceSnapshot{ID: "id", Spec: desired}, nil
				},
			}
			_, err = createRole(ctx, &journalFake{}, f, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errServiceHealthDeadline) || errors.As(err, &before) {
				t.Fatalf("createRole post-create inspect err = %v, want bare errServiceHealthDeadline", err)
			}
			assertFallback(t, err, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy")

			// Post-create rolloutWatch expiry returns bare errServiceHealthDeadline.
			watchCtx, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel3()
			fWatch := &identityRolloutFake{
				mutationFake: &mutationFake{},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "id", Spec: desired}, nil
				},
			}
			_, err = createRole(watchCtx, &journalFake{}, fWatch, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errServiceHealthDeadline) || errors.As(err, &before) || errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || err.Error() != "service health deadline exceeded" {
				t.Fatalf("createRole post-create watch err = %v, want bare errServiceHealthDeadline", err)
			}
			assertFallback(t, err, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy")

			// Post-create rolloutWatch attempt exhaustion returns *errStartAttempts named with the role.
			fAttempts := &identityRolloutFake{
				mutationFake: &mutationFake{
					tasks: []engine.ServiceTask{
						convergeTask("f1", "id", "op", "shutdown", "failed", 1, "n1"),
						convergeTask("f2", "id", "op", "shutdown", "rejected", 1, "n1"),
					},
				},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "id", Spec: desired}, nil
				},
			}
			_, err = createRole(context.Background(), &journalFake{}, fAttempts, "op", intent, nil, 1, startBudget{limit: 2}, rolloutTiming{})
			var gaveUp *errStartAttempts
			if !errors.As(err, &gaveUp) || errors.As(err, &before) || gaveUp.Role != "web" || gaveUp.Failed != 2 || gaveUp.Limit != 2 || errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errNativeUpdateIncomplete) {
				t.Fatalf("createRole start attempts err = %v, want *errStartAttempts{Role:web Failed:2 Limit:2}", err)
			}
			assertFallback(t, err, reason.RolloutStartAttemptsExhausted, "role web: gave up after 2 failed starts")
			assertLookalikeGeneric(t, err, gaveUp)
		})
	})

	t.Run("updateRole returns errServiceHealthDeadline and errUpdatedServiceInspect across mutation boundary", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			beforeSpec := convergeReplicatedSpec("svc", 1, "op-old")
			desiredSpec := convergeReplicatedSpec("svc", 1, "op")
			intent := state.Intent{Ordinal: 0, Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Generation: "op", Before: beforeSpec, Desired: desiredSpec}

			// Pre-mutation expired context keeps beforeServiceMutation wrapping.
			expiredCtx, cancel := context.WithCancel(context.Background())
			cancel()
			err := updateRole(expiredCtx, &journalFake{}, &identityRolloutFake{mutationFake: &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec}}}, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			var before beforeServiceMutation
			if !errors.Is(err, errServiceHealthDeadline) || !errors.As(err, &before) {
				t.Fatalf("updateRole pre-mutation err = %v, want beforeServiceMutation{errServiceHealthDeadline}", err)
			}
			assertFallback(t, err, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy")

			// Post-update verification mismatch returns errUpdatedServiceInspect without beforeServiceMutation.
			fMismatch := &identityRolloutFake{
				mutationFake: &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec}},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "other-id", Spec: desiredSpec}, nil
				},
			}
			err = updateRole(context.Background(), &journalFake{}, fMismatch, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errUpdatedServiceInspect) || errors.As(err, &before) || errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errUpdateStatus) || err.Error() != "updated service cannot be verified" {
				t.Fatalf("updateRole post-update verify err = %v, want errUpdatedServiceInspect", err)
			}
			assertFallback(t, err, reason.RolloutUpdatedInspectFailed, "updated service cannot be verified")
			assertLookalikeGeneric(t, err, errUpdatedServiceInspect)

			// Post-update inspection deadline returns errServiceHealthDeadline without beforeServiceMutation.
			ctx, cancel2 := context.WithCancel(context.Background())
			defer cancel2()
			fPostDeadline := &identityRolloutFake{
				mutationFake: &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec}},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					cancel2()
					return engine.ServiceSnapshot{ID: "id", Spec: desiredSpec}, nil
				},
			}
			err = updateRole(ctx, &journalFake{}, fPostDeadline, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errServiceHealthDeadline) || errors.As(err, &before) {
				t.Fatalf("updateRole post-update deadline err = %v, want bare errServiceHealthDeadline", err)
			}
			assertFallback(t, err, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy")

			// Post-update rolloutWatch health deadline returns bare errServiceHealthDeadline.
			watchCtx, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel3()
			fWatch := &identityRolloutFake{
				mutationFake: &mutationFake{
					live:  engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec},
					tasks: []engine.ServiceTask{convergeTask("t-new", "id", "op", "running", "running", 1, "n1")},
				},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "id", Version: 2, Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "updating"}}, nil
				},
			}
			err = updateRole(watchCtx, &journalFake{}, fWatch, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errServiceHealthDeadline) || errors.As(err, &before) || errors.Is(err, errUpdateDeadline) || errors.Is(err, errServiceDrainDeadline) || err.Error() != "service health deadline exceeded" {
				t.Fatalf("updateRole post-update watch health err = %v, want bare errServiceHealthDeadline", err)
			}
			assertFallback(t, err, reason.RolloutHealthDeadline, "deploy deadline exceeded before the task was healthy")
		})
	})

	t.Run("waitCountObservation distinguishes errServiceHealthDeadline from errSurplusRunning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel1()
			err := waitCountObservation(ctx1, &observedHealthFake{}, taskMatch{serviceID: "s", generation: "op"}, 1, 0)
			if !errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errSurplusRunning) {
				t.Fatalf("waitCountObservation unhealthy err = %v, want errServiceHealthDeadline", err)
			}

			ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel2()
			surplus := &observedHealthFake{healthFake: healthFake{
				status: "healthy",
				tasks: []engine.ServiceTask{
					{ID: "t1", ServiceID: "s", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": "op"}},
					{ID: "t2", ServiceID: "s", ContainerID: "c2", State: "running", DesiredState: "shutdown", Slot: 2, Labels: map[string]string{"kedgr.operation": "op"}},
				},
			}}
			err = waitCountObservation(ctx2, surplus, taskMatch{serviceID: "s", generation: "op"}, 1, 0)
			if !errors.Is(err, errSurplusRunning) || errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errServiceHealthDeadline) {
				t.Fatalf("waitCountObservation surplus err = %v, want distinct errSurplusRunning", err)
			}
		})
	})

	t.Run("rolloutWatch and updateRole ordinary drain return errServiceDrainDeadline distinct from errSurplusRunning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			beforeSpec := convergeReplicatedSpec("svc", 1, "old")
			desiredSpec := convergeReplicatedSpec("svc", 1, "new")
			goal, err := rolloutGoal(taskMatch{serviceID: "s", generation: "new"}, desiredSpec, beforeSpec, false)
			if err != nil {
				t.Fatal(err)
			}
			r := newWatchPollReader("s", pollFixture{
				service: engine.ServiceSnapshot{ID: "s", Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				tasks: []engine.ServiceTask{
					convergeTask("t-new", "s", "new", "running", "running", 1, "n1"),
					convergeTask("t-old", "s", "old", "shutdown", "running", 1, "n1"),
				},
				health: map[string]string{"c-t-new": "healthy"},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err = newRolloutWatch(goal, startBudget{}, rolloutTiming{}).wait(ctx, r)
			if !errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errUpdateDeadline) || err.Error() != "service drain deadline exceeded" {
				t.Fatalf("rolloutWatch ordinary drain err = %v, want errServiceDrainDeadline distinct from errSurplusRunning", err)
			}
			if err.Error() != errSurplusRunning.Error() {
				t.Fatalf("expected errServiceDrainDeadline (%q) and errSurplusRunning (%q) to share displayed text", err.Error(), errSurplusRunning.Error())
			}
			assertFallback(t, err, reason.RolloutFailed, "rollout failed")
			assertLookalikeGeneric(t, err, errServiceDrainDeadline)
			assertLookalikeGeneric(t, err, errSurplusRunning)

			// Through updateRole, ordinary drain expiry stays bare without beforeServiceMutation.
			ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel2()
			fDrain := &identityRolloutFake{
				mutationFake: &mutationFake{
					live: engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec},
					tasks: []engine.ServiceTask{
						convergeTask("t-new", "id", "new", "running", "running", 1, "n1"),
						convergeTask("t-old", "id", "old", "shutdown", "running", 1, "n1"),
					},
				},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "id", Version: 2, Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "completed"}}, nil
				},
				taskHealth: func(t engine.ServiceTask) (string, error) {
					if t.ContainerID == "c-t-new" {
						return "healthy", nil
					}
					return "", nil
				},
			}
			intent := state.Intent{Ordinal: 0, Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Generation: "new", Before: beforeSpec, Desired: desiredSpec}
			err = updateRole(ctx2, &journalFake{}, fDrain, "new", intent, nil, 1, startBudget{}, rolloutTiming{})
			var before beforeServiceMutation
			if !errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || errors.As(err, &before) || err.Error() != "service drain deadline exceeded" {
				t.Fatalf("updateRole ordinary drain err = %v, want bare errServiceDrainDeadline distinct from errSurplusRunning", err)
			}
			assertFallback(t, err, reason.RolloutFailed, "rollout failed")
		})
	})

	t.Run("waitRemovedTasks returns errServiceDrainDeadline distinct from errSurplusRunning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			e := &removedTasksFake{
				diagFake: newDiagFake(),
				removed:  []engine.ServiceTask{{ID: "t1", ServiceID: "s", NodeID: "n1", State: "running"}},
			}
			c := &Controller{Engine: e, Hosts: hostOf(e)}
			err := c.waitRemovedTasks(ctx, "s")
			if !errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || err.Error() != "service drain deadline exceeded" {
				t.Fatalf("waitRemovedTasks err = %v, want errServiceDrainDeadline distinct from errSurplusRunning", err)
			}
		})
	})

	t.Run("rolloutWatch and updateRole native completion return errUpdateStatus, errUpdateDeadline, and errNativeUpdateIncomplete", func(t *testing.T) {
		beforeSpec := convergeReplicatedSpec("svc", 1, "old")
		desiredSpec := convergeReplicatedSpec("svc", 1, "op")
		goal, err := rolloutGoal(taskMatch{serviceID: "id", generation: "op"}, desiredSpec, beforeSpec, false)
		if err != nil {
			t.Fatal(err)
		}
		healthyUpdating := pollFixture{
			service: engine.ServiceSnapshot{ID: "id", Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "updating"}},
			tasks:   []engine.ServiceTask{convergeTask("t-new", "id", "op", "running", "running", 1, "n1")},
			health:  map[string]string{"c-t-new": "healthy"},
		}
		intent := state.Intent{Ordinal: 0, Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Generation: "op", Before: beforeSpec, Desired: desiredSpec}

		synctest.Test(t, func(t *testing.T) {
			// Unavailable status when inspect fails at required native-completion boundary.
			rInspectErr := newWatchPollReader("id", healthyUpdating, pollFixture{inspectErr: errors.New("boom")})
			rInspectErr.autoAdvance = true
			rInspectErr.live.Store(false)
			ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel1()
			_, err := newRolloutWatch(goal, startBudget{}, rolloutTiming{}).wait(ctx1, rInspectErr)
			if !errors.Is(err, errUpdateStatus) || errors.Is(err, errServiceStatusUnavailable) || errors.Is(err, errUpdateDeadline) || err.Error() != "update status unavailable" {
				t.Fatalf("rolloutWatch native inspect error = %v, want errUpdateStatus", err)
			}
			assertFallback(t, err, reason.RolloutUpdateStatusUnavailable, "update status unavailable")
			assertLookalikeGeneric(t, err, errUpdateStatus)

			// Unavailable status when service ID mismatches at required native-completion boundary.
			rMismatch := newWatchPollReader("id", healthyUpdating, pollFixture{service: engine.ServiceSnapshot{ID: "other", Spec: desiredSpec}})
			rMismatch.autoAdvance = true
			rMismatch.live.Store(false)
			ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel2()
			_, err = newRolloutWatch(goal, startBudget{}, rolloutTiming{}).wait(ctx2, rMismatch)
			if !errors.Is(err, errUpdateStatus) || errors.Is(err, errServiceIdentityChanged) || errors.Is(err, errUpdateDeadline) || err.Error() != "update status unavailable" {
				t.Fatalf("rolloutWatch native mismatched ID = %v, want errUpdateStatus", err)
			}
			assertFallback(t, err, reason.RolloutUpdateStatusUnavailable, "update status unavailable")

			// Deadline while updating.
			rUpdating := newWatchPollReader("id", healthyUpdating)
			ctx3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel3()
			_, err = newRolloutWatch(goal, startBudget{}, rolloutTiming{}).wait(ctx3, rUpdating)
			if !errors.Is(err, errUpdateDeadline) || errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errNativeUpdateIncomplete) || err.Error() != "update completion deadline exceeded" {
				t.Fatalf("rolloutWatch updating deadline = %v, want errUpdateDeadline", err)
			}
			assertFallback(t, err, reason.RolloutUpdateDeadline, "deploy deadline exceeded before the service update completed")
			assertLookalikeGeneric(t, err, errUpdateDeadline)

			// Native incomplete update (paused).
			rPaused := newWatchPollReader("id", pollFixture{
				service: engine.ServiceSnapshot{ID: "id", Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "paused"}},
				tasks:   []engine.ServiceTask{convergeTask("t-new", "id", "op", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t-new": "healthy"},
			})
			_, err = newRolloutWatch(goal, startBudget{}, rolloutTiming{}).wait(context.Background(), rPaused)
			if !errors.Is(err, errNativeUpdateIncomplete) || errors.Is(err, errUpdateDeadline) || errors.Is(err, errUpdateStatus) || err.Error() != "native update did not complete" {
				t.Fatalf("rolloutWatch paused = %v, want errNativeUpdateIncomplete", err)
			}
			assertFallback(t, err, reason.RolloutUpdateIncomplete, "service update did not complete")
			assertLookalikeGeneric(t, err, errNativeUpdateIncomplete)

			// Through updateRole, native completion errors stay bare without beforeServiceMutation.
			var before beforeServiceMutation
			healthyOnly := func(t engine.ServiceTask) (string, error) {
				if t.ContainerID == "c-t-new" {
					return "healthy", nil
				}
				return "", nil
			}

			var statusInspects atomic.Int32
			fStatus := &identityRolloutFake{
				mutationFake: &mutationFake{
					live:  engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec},
					tasks: []engine.ServiceTask{convergeTask("t-new", "id", "op", "running", "running", 1, "n1")},
				},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					if statusInspects.Add(1) <= 2 {
						return engine.ServiceSnapshot{ID: "id", Version: 2, Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "updating"}}, nil
					}
					return engine.ServiceSnapshot{}, errors.New("boom")
				},
				taskHealth: healthyOnly,
			}
			ctx4, cancel4 := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel4()
			err = updateRole(ctx4, &journalFake{}, fStatus, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errUpdateStatus) || errors.As(err, &before) || err.Error() != "update status unavailable" {
				t.Fatalf("updateRole native inspect error = %v, want bare errUpdateStatus", err)
			}
			assertFallback(t, err, reason.RolloutUpdateStatusUnavailable, "update status unavailable")

			// One failed inspect between "updating" and "completed" does not fail the update.
			var recoveredInspects atomic.Int32
			fRecovered := &identityRolloutFake{
				mutationFake: &mutationFake{
					live:  engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec},
					tasks: []engine.ServiceTask{convergeTask("t-new", "id", "op", "running", "running", 1, "n1")},
				},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					live := engine.ServiceSnapshot{ID: "id", Version: 2, Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "updating"}}
					switch recoveredInspects.Add(1) {
					case 1, 2:
					case 3:
						return engine.ServiceSnapshot{}, errors.New("boom")
					default:
						live.UpdateStatus.State = "completed"
					}
					return live, nil
				},
				taskHealth: healthyOnly,
			}
			ctxRecovered, cancelRecovered := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelRecovered()
			if err := updateRole(ctxRecovered, &journalFake{}, fRecovered, "op", intent, nil, 1, startBudget{}, rolloutTiming{}); err != nil {
				t.Fatalf("updateRole with one failed inspect = %v, want success", err)
			}

			fDeadline := &identityRolloutFake{
				mutationFake: &mutationFake{
					live:  engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec},
					tasks: []engine.ServiceTask{convergeTask("t-new", "id", "op", "running", "running", 1, "n1")},
				},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "id", Version: 2, Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "updating"}}, nil
				},
				taskHealth: healthyOnly,
			}
			ctx5, cancel5 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel5()
			err = updateRole(ctx5, &journalFake{}, fDeadline, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errUpdateDeadline) || errors.As(err, &before) || err.Error() != "update completion deadline exceeded" {
				t.Fatalf("updateRole updating deadline = %v, want bare errUpdateDeadline", err)
			}
			assertFallback(t, err, reason.RolloutUpdateDeadline, "deploy deadline exceeded before the service update completed")

			fPaused := &identityRolloutFake{
				mutationFake: &mutationFake{
					live:  engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec},
					tasks: []engine.ServiceTask{convergeTask("t-new", "id", "op", "running", "running", 1, "n1")},
				},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "id", Version: 2, Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "paused"}}, nil
				},
				taskHealth: healthyOnly,
			}
			err = updateRole(context.Background(), &journalFake{}, fPaused, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errNativeUpdateIncomplete) || errors.As(err, &before) || err.Error() != "native update did not complete" {
				t.Fatalf("updateRole paused = %v, want bare errNativeUpdateIncomplete", err)
			}
			assertFallback(t, err, reason.RolloutUpdateIncomplete, "service update did not complete")
		})
	})
}

type verifyBoundaryFake struct {
	*diagFake
	inspectFn   func(call int) (engine.ServiceSnapshot, error)
	tasksFn     func() ([]engine.ServiceTask, error)
	inspectCall atomic.Int32
	updateCalls atomic.Int32
	deleteCalls atomic.Int32
	deleted     atomic.Bool
	updated     atomic.Bool
	updatedSpec json.RawMessage
}

func (f *verifyBoundaryFake) InspectService(ctx context.Context, id string) (engine.ServiceSnapshot, error) {
	if f.deleted.Load() {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	if f.updated.Load() {
		return engine.ServiceSnapshot{ID: "svc-id", Version: 3, Spec: f.updatedSpec, UpdateStatus: engine.UpdateStatus{State: "completed"}}, nil
	}
	n := int(f.inspectCall.Add(1))
	if f.inspectFn != nil {
		return f.inspectFn(n)
	}
	return f.diagFake.InspectService(ctx, id)
}

func (f *verifyBoundaryFake) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	if f.deleted.Load() {
		return nil, nil
	}
	if f.tasksFn != nil {
		return f.tasksFn()
	}
	return f.diagFake.ServiceTasks(ctx, id)
}

func (f *verifyBoundaryFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	f.updateCalls.Add(1)
	f.updatedSpec = spec
	f.updated.Store(true)
	return f.diagFake.UpdateService(ctx, id, version, spec, auth)
}

func (f *verifyBoundaryFake) DeleteService(ctx context.Context, id string) error {
	f.deleteCalls.Add(1)
	f.deleted.Store(true)
	return f.diagFake.DeleteService(ctx, id)
}

func TestFinalVerificationClassificationKeepsRecoveryBoundary(t *testing.T) {
	one := 1
	replicatedSpec := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}`)
	beforeSpec := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`)
	globalSpec := json.RawMessage(`{"Name":"svc","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}`)
	otherGlobalSpec := json.RawMessage(`{"Name":"svc","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}}`)
	badModeSpec := json.RawMessage(`{"Name":"svc","Mode":{}}`)

	makeReceipt := func(id string, spec json.RawMessage) json.RawMessage {
		b, err := json.Marshal(struct {
			ID   string          `json:"id"`
			Spec json.RawMessage `json:"spec"`
		}{id, spec})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	replicatedApp := manifest.App{
		Kind:   "image",
		Deploy: manifest.Deploy{DeployTimeout: "2s"},
		Roles:  map[string]manifest.Role{"web": {Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}},
	}
	globalApp := manifest.App{
		Kind:   "image",
		Deploy: manifest.Deploy{DeployTimeout: "2s"},
		Roles:  map[string]manifest.Role{"web": {Placement: &manifest.Placement{EveryServer: true}, Health: &manifest.Health{Test: []string{"CMD", "true"}}}},
	}
	healthyTask := func(opID string) engine.ServiceTask {
		return engine.ServiceTask{ID: "t1", ServiceID: "svc-id", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": opID}}
	}

	// 1. All six real final-verification branches return finalRolloutFailure{kind} and route verifyDeployRoles to unwindDeploy.
	unwindCases := []struct {
		name     string
		app      manifest.App
		kind     string
		before   json.RawMessage
		desired  json.RawMessage
		wantKind finalFailureKind
		wantCode reason.Code
		wantText string
		setup    func(opID string) *verifyBoundaryFake
	}{
		{
			name:     "failed final inspection",
			app:      replicatedApp,
			kind:     "create",
			desired:  replicatedSpec,
			wantKind: finalInspection,
			wantCode: reason.RolloutFinalVerificationUnavailable,
			wantText: "final verification unavailable",
			setup: func(string) *verifyBoundaryFake {
				f := &verifyBoundaryFake{diagFake: newDiagFake()}
				f.inspectFn = func(call int) (engine.ServiceSnapshot, error) {
					if call == 1 {
						return engine.ServiceSnapshot{}, errors.New("docker unreachable")
					}
					return engine.ServiceSnapshot{ID: "svc-id", Spec: replicatedSpec}, nil
				}
				return f
			},
		},
		{
			name:     "validated global identity change",
			app:      globalApp,
			kind:     "create",
			desired:  globalSpec,
			wantKind: finalIdentityChanged,
			wantCode: reason.RolloutServiceIdentityChanged,
			wantText: "service identity changed during rollout",
			setup: func(string) *verifyBoundaryFake {
				f := &verifyBoundaryFake{diagFake: newDiagFake()}
				f.inspectFn = func(call int) (engine.ServiceSnapshot, error) {
					status := &engine.ServiceStatus{RunningTasks: 1, DesiredTasks: 1}
					if call == 1 {
						return engine.ServiceSnapshot{ID: "svc-id", Spec: globalSpec, ServiceStatus: status}, nil
					}
					if call == 2 {
						return engine.ServiceSnapshot{ID: "replaced-id", Spec: globalSpec, ServiceStatus: status}, nil
					}
					return engine.ServiceSnapshot{ID: "svc-id", Spec: globalSpec}, nil
				}
				return f
			},
		},
		{
			name:     "validated global spec change",
			app:      globalApp,
			kind:     "create",
			desired:  globalSpec,
			wantKind: finalSpecChanged,
			wantCode: reason.RolloutVerifiedServiceChanged,
			wantText: "service changed after verification",
			setup: func(string) *verifyBoundaryFake {
				f := &verifyBoundaryFake{diagFake: newDiagFake()}
				f.inspectFn = func(call int) (engine.ServiceSnapshot, error) {
					status := &engine.ServiceStatus{RunningTasks: 1, DesiredTasks: 1}
					if call == 1 {
						return engine.ServiceSnapshot{ID: "svc-id", Spec: globalSpec, ServiceStatus: status}, nil
					}
					if call == 2 {
						return engine.ServiceSnapshot{ID: "svc-id", Spec: otherGlobalSpec, ServiceStatus: status}, nil
					}
					return engine.ServiceSnapshot{ID: "svc-id", Spec: globalSpec}, nil
				}
				return f
			},
		},
		{
			name:     "final health verification failure",
			app:      replicatedApp,
			kind:     "create",
			desired:  replicatedSpec,
			wantKind: finalHealth,
			wantCode: reason.RolloutFinalHealthFailed,
			wantText: "final health verification failed",
			setup: func(string) *verifyBoundaryFake {
				f := &verifyBoundaryFake{diagFake: newDiagFake()}
				f.inspectFn = func(int) (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "svc-id", Spec: replicatedSpec}, nil
				}
				f.tasksFn = func() ([]engine.ServiceTask, error) { return nil, nil }
				return f
			},
		},
		{
			name:     "final drain verification failure",
			app:      replicatedApp,
			kind:     "create",
			desired:  replicatedSpec,
			wantKind: finalDrain,
			wantCode: reason.RolloutFinalDrainFailed,
			wantText: "final drain verification failed",
			setup: func(opID string) *verifyBoundaryFake {
				f := &verifyBoundaryFake{diagFake: newDiagFake()}
				f.diagnose = map[string]engine.ContainerDiagnosis{"c1": {State: "running", Running: true, Health: "healthy"}}
				f.inspectFn = func(int) (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "svc-id", Spec: replicatedSpec}, nil
				}
				f.tasksFn = func() ([]engine.ServiceTask, error) {
					return []engine.ServiceTask{
						healthyTask(opID),
						{ID: "old", ServiceID: "svc-id", State: "running", Labels: map[string]string{"kedgr.operation": "older"}},
					}, nil
				}
				return f
			},
		},
		{
			name:     "incomplete native update",
			app:      replicatedApp,
			kind:     "update",
			before:   beforeSpec,
			desired:  replicatedSpec,
			wantKind: finalUpdateIncomplete,
			wantCode: reason.RolloutUpdateIncomplete,
			wantText: "service update did not complete",
			setup: func(opID string) *verifyBoundaryFake {
				f := &verifyBoundaryFake{diagFake: newDiagFake()}
				f.diagnose = map[string]engine.ContainerDiagnosis{"c1": {State: "running", Running: true, Health: "healthy"}}
				f.inspectFn = func(int) (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "svc-id", Version: 2, Spec: replicatedSpec, UpdateStatus: engine.UpdateStatus{State: "paused"}}, nil
				}
				f.tasksFn = func() ([]engine.ServiceTask, error) {
					if f.updated.Load() {
						return []engine.ServiceTask{{ID: "t-old", ServiceID: "svc-id", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 1, Image: "img@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}, nil
					}
					return []engine.ServiceTask{healthyTask(opID)}, nil
				}
				return f
			},
		},
	}

	for _, tc := range unwindCases {
		t.Run("unwind/"+tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := openStore(t)
				ctx := context.Background()
				if tc.kind == "update" {
					prevOp, _, err := s.Admit(ctx, state.Admission{RequestID: "prev-" + tc.name, ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
					if err != nil {
						t.Fatal(err)
					}
					rawM, _ := json.Marshal(manifest.Manifest{Project: "demo", Apps: map[string]manifest.App{"web": tc.app}})
					if err := s.Finish(ctx, prevOp.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: "img@sha256:" + strings.Repeat("a", 64), Manifest: rawM}}); err != nil {
						t.Fatal(err)
					}
				}
				op, _, err := s.Admit(ctx, state.Admission{RequestID: tc.name, ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				intent := state.Intent{
					Ordinal:    0,
					Kind:       tc.kind,
					Role:       "web",
					Name:       "svc",
					ServiceID:  "svc-id",
					Generation: op.ID,
					Before:     tc.before,
					Desired:    tc.desired,
					Deadline:   time.Now().Add(time.Minute),
				}
				if err := s.RecordIntent(ctx, op.ID, intent); err != nil {
					t.Fatal(err)
				}
				if err := s.MarkStep(ctx, op.ID, 0, "verified", makeReceipt("svc-id", tc.desired)); err != nil {
					t.Fatal(err)
				}

				fake := tc.setup(op.ID)
				c := &Controller{Store: s, Engine: fake, Hosts: hostOf(fake), Environment: "test"}
				steps, err := s.Intents(ctx, op.ID)
				if err != nil {
					t.Fatal(err)
				}

				// Direct verifyRollout check: closed finalRolloutFailure with exact kind, code and text.
				vCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				err = c.verifyRollout(vCtx, steps, tc.app)
				var final finalRolloutFailure
				if !errors.As(err, &final) {
					t.Fatalf("verifyRollout err = %v, want finalRolloutFailure", err)
				}
				if final.kind != tc.wantKind || final.Reason().Code() != tc.wantCode || final.Error() != tc.wantText {
					t.Fatalf("finalRolloutFailure = {kind:%d code:%q text:%q}, want {kind:%d code:%q text:%q}",
						final.kind, final.Reason().Code(), final.Error(), tc.wantKind, tc.wantCode, tc.wantText)
				}

				// Real verifyDeployRoles check: routes to unwindDeploy instead of recovery_required.
				fake2 := tc.setup(op.ID)
				c2 := &Controller{Store: s, Engine: fake2, Hosts: hostOf(fake2), Environment: "test"}
				d := &deployRun{
					opID: op.ID,
					prepared: preparedPlan{Request: Request{DeployRequest: api.DeployRequest{
						App:      "web",
						Manifest: manifest.Manifest{Project: "demo", Apps: map[string]manifest.App{"web": tc.app}},
					}}},
					work: []roleWork{{intent: intent, recoveryAllowance: time.Minute}},
				}
				vCtx2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
				defer cancel2()
				if c2.verifyDeployRoles(ctx, vCtx2, d) {
					t.Fatal("verifyDeployRoles unexpectedly succeeded")
				}
				wantState := "failed"
				if tc.kind == "update" {
					wantState = "rolled_back"
				}
				if d.outcome.State != wantState || d.outcome.Public.Reason().Text() != tc.wantText {
					t.Fatalf("verifyDeployRoles outcome = state:%q err:%q reason:%q, want state:%q reason:%q",
						d.outcome.State, d.outcome.Public.Category().Text(), d.outcome.Public.Reason().Text(), wantState, tc.wantText)
				}
				if tc.kind == "create" && fake2.deleteCalls.Load() == 0 {
					t.Fatal("expected unwindDeploy to compensate created service via DeleteService")
				}
				if tc.kind == "update" && fake2.updateCalls.Load() == 0 {
					t.Fatal("expected unwindDeploy to compensate updated service via UpdateService")
				}
			})
		})
	}

	// 2. Early recovery-boundary checks must NOT become finalRolloutFailure and must NOT trigger compensation.
	recoveryCases := []struct {
		name    string
		app     manifest.App
		receipt json.RawMessage
		live    engine.ServiceSnapshot
		wantErr string
	}{
		{
			name:    "direct receipt mismatch",
			app:     replicatedApp,
			receipt: makeReceipt("svc-id", replicatedSpec),
			live:    engine.ServiceSnapshot{ID: "other-id", Spec: replicatedSpec},
			wantErr: "service changed after verification",
		},
		{
			name:    "absent receipt",
			app:     replicatedApp,
			receipt: json.RawMessage(`{}`),
			live:    engine.ServiceSnapshot{ID: "svc-id", Spec: replicatedSpec},
			wantErr: "missing service observation",
		},
		{
			name:    "invalid service mode",
			app:     replicatedApp,
			receipt: makeReceipt("svc-id", badModeSpec),
			live:    engine.ServiceSnapshot{ID: "svc-id", Spec: badModeSpec},
			wantErr: "invalid service mode",
		},
		{
			name:    "missing candidate role",
			app:     manifest.App{Kind: "image", Roles: map[string]manifest.Role{}},
			receipt: makeReceipt("svc-id", replicatedSpec),
			live:    engine.ServiceSnapshot{ID: "svc-id", Spec: replicatedSpec},
			wantErr: "candidate role unavailable",
		},
	}

	for _, tc := range recoveryCases {
		t.Run("recovery/"+tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := openStore(t)
				ctx := context.Background()
				op, _, err := s.Admit(ctx, state.Admission{RequestID: "rec-" + tc.name, ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				intent := state.Intent{
					Ordinal:    0,
					Kind:       "create",
					Role:       "web",
					Name:       "svc",
					ServiceID:  "svc-id",
					Generation: op.ID,
					Desired:    replicatedSpec,
					Deadline:   time.Now().Add(time.Minute),
				}
				if err := s.RecordIntent(ctx, op.ID, intent); err != nil {
					t.Fatal(err)
				}
				if err := s.MarkStep(ctx, op.ID, 0, "verified", tc.receipt); err != nil {
					t.Fatal(err)
				}

				fake := &verifyBoundaryFake{
					diagFake: newDiagFake(),
					inspectFn: func(int) (engine.ServiceSnapshot, error) {
						return tc.live, nil
					},
				}
				c := &Controller{Store: s, Engine: fake, Hosts: hostOf(fake), Environment: "test"}
				steps, err := s.Intents(ctx, op.ID)
				if err != nil {
					t.Fatal(err)
				}

				err = c.verifyRollout(ctx, steps, tc.app)
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("verifyRollout err = %v, want %q", err, tc.wantErr)
				}
				var final finalRolloutFailure
				if errors.As(err, &final) {
					t.Fatalf("recovery boundary error %v was wrapped as finalRolloutFailure", err)
				}

				d := &deployRun{
					opID: op.ID,
					prepared: preparedPlan{Request: Request{DeployRequest: api.DeployRequest{
						App:      "web",
						Manifest: manifest.Manifest{Project: "demo", Apps: map[string]manifest.App{"web": tc.app}},
					}}},
					work: []roleWork{{intent: intent, recoveryAllowance: time.Minute}},
				}
				if c.verifyDeployRoles(ctx, ctx, d) {
					t.Fatal("verifyDeployRoles unexpectedly succeeded")
				}
				if d.outcome.State != "recovery_required" || d.outcome.Public.Category().Text() != "verification unavailable" {
					t.Fatalf("verifyDeployRoles outcome = state:%q err:%q reason:%q, want recovery_required / verification unavailable",
						d.outcome.State, d.outcome.Public.Category().Text(), d.outcome.Public.Reason().Text())
				}
				if fake.deleteCalls.Load() != 0 || fake.updateCalls.Load() != 0 {
					t.Fatalf("recovery boundary compensated service: deletes=%d updates=%d", fake.deleteCalls.Load(), fake.updateCalls.Load())
				}
			})
		})
	}
}

type replicatedUpdateFake struct {
	*eventedHealth
	*mutationFake
	mu      sync.Mutex
	tasks   []engine.ServiceTask
	updates int
}

func (f *replicatedUpdateFake) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ref != "svc" && ref != f.mutationFake.live.ID {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return f.mutationFake.live, f.inspectErr
}

func (f *replicatedUpdateFake) UpdateService(_ context.Context, id string, version uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != f.mutationFake.live.ID || version != f.mutationFake.live.Version {
		return engine.ErrServiceVersionConflict
	}
	f.updates++
	f.mutationFake.live.Version++
	f.mutationFake.live.Spec = append(json.RawMessage(nil), spec...)
	f.mutationFake.live.UpdateStatus = engine.UpdateStatus{State: "completed"}
	return nil
}

func (f *replicatedUpdateFake) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != f.mutationFake.live.ID {
		return nil, &engine.StatusError{Code: 404}
	}
	return append([]engine.ServiceTask(nil), f.tasks...), nil
}

func (f *replicatedUpdateFake) TaskHealth(_ context.Context, t engine.ServiceTask) (string, error) {
	if t.ServiceID != "svc-id" || t.ContainerID == "" {
		return "", errors.New("unexpected container health read")
	}
	return "healthy", nil
}

func TestRolloutCharacterizesCompleteReplicatedUpdate(t *testing.T) {
	s := openDurableStore(t)
	op, _, err := s.Admit(context.Background(), state.Admission{
		RequestID:     "replicated-complete",
		ActorID:       "admin",
		Kind:          "deploy",
		App:           "web",
		PublicRequest: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeSpec := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:` + strings.Repeat("a", 64) + `","Labels":{"kedgr.operation":"op-old"}}}}`)
	desiredSpec := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:` + strings.Repeat("b", 64) + `","Labels":{"kedgr.operation":"` + op.ID + `"}}}}`)
	intent := state.Intent{
		Ordinal:    0,
		Kind:       "update",
		Role:       "web",
		Name:       "svc",
		ServiceID:  "svc-id",
		Generation: op.ID,
		Before:     beforeSpec,
		Desired:    desiredSpec,
	}

	synctest.Test(t, func(t *testing.T) {
		f := &replicatedUpdateFake{
			eventedHealth: newEventedHealth(),
			mutationFake:  &mutationFake{live: engine.ServiceSnapshot{ID: "svc-id", Version: 1, Spec: beforeSpec}},
			tasks: []engine.ServiceTask{
				{ID: "t-new", ServiceID: "svc-id", ContainerID: "c-new", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": op.ID}},
				{ID: "t-old", ServiceID: "svc-id", ContainerID: "c-old", State: "running", DesiredState: "shutdown", Slot: 1, Labels: map[string]string{"kedgr.operation": "op-old"}},
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		done := make(chan error, 1)
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			done <- updateRole(ctx, s, f, op.ID, intent, nil, 1, startBudget{limit: 3}, rolloutTiming{drain: time.Minute})
		}()
		defer func() {
			cancel()
			<-exited
		}()

		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("updateRole finished before predecessor retired: %v", err)
		default:
		}
		intents, err := s.Intents(ctx, op.ID)
		if err != nil || len(intents) != 1 || intents[0].Phase != "observed" {
			t.Fatalf("pending intents = %+v, err=%v; want phase observed", intents, err)
		}

		f.mu.Lock()
		f.tasks[1].State = "shutdown"
		f.mu.Unlock()
		f.send(healthStatus("svc-id"))

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("updateRole after predecessor retired: %v", err)
			}
		case <-time.After(2 * time.Minute):
			t.Fatal("updateRole did not finish after predecessor retired")
		}

		if f.updates != 1 {
			t.Fatalf("UpdateService calls = %d, want 1", f.updates)
		}
		intents, err = s.Intents(ctx, op.ID)
		if err != nil || len(intents) != 1 || intents[0].Phase != "verified" {
			t.Fatalf("final intents = %+v, err=%v; want verified", intents, err)
		}
		var receipt struct {
			ID   string          `json:"id"`
			Spec json.RawMessage `json:"spec"`
		}
		if err := json.Unmarshal(intents[0].Receipt, &receipt); err != nil {
			t.Fatalf("unmarshal verified receipt: %v", err)
		}
		if receipt.ID != "svc-id" || !sameSpec(receipt.Spec, desiredSpec) {
			t.Fatalf("receipt = {ID:%q Spec:%s}, want svc-id and desired spec", receipt.ID, receipt.Spec)
		}

		events, err := s.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var sawStarted, sawReady bool
		for _, ev := range events {
			if ev.Kind != "rollout" {
				continue
			}
			var data struct {
				Role   string `json:"role"`
				Status string `json:"status"`
			}
			if json.Unmarshal(ev.Data, &data) == nil && data.Role == "web" {
				if data.Status == "started" {
					sawStarted = true
				}
				if data.Status == "ready" {
					sawReady = true
				}
			}
		}
		if !sawStarted || !sawReady {
			t.Fatalf("rollout milestones started=%v ready=%v, want both true (events=%+v)", sawStarted, sawReady, events)
		}
	})
}
