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
	mutated            bool
}

func (f *identityRolloutFake) TaskHealth(context.Context, engine.ServiceTask) (string, error) {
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
	t.Run("waitHealthyTarget expiry returns errServiceHealthDeadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := waitHealthyTarget(ctx, &observedHealthFake{}, taskMatch{serviceID: "s", generation: "op"}, replicatedTarget(1), startBudget{}, rolloutTiming{})
			if !errors.Is(err, errServiceHealthDeadline) || err.Error() != "service health deadline exceeded" {
				t.Fatalf("waitHealthyTarget err = %v, want errServiceHealthDeadline", err)
			}
		})
	})

	t.Run("createRole deadline preserves beforeServiceMutation and errServiceHealthDeadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			desired := json.RawMessage(`{"Name":"svc"}`)
			intent := state.Intent{Ordinal: 0, Kind: "create", Role: "web", Name: "svc", Generation: "op", Desired: desired}

			// Pre-mutation expired context keeps beforeServiceMutation wrapping.
			expiredCtx, cancel := context.WithCancel(context.Background())
			cancel()
			_, err := createRole(expiredCtx, &journalFake{}, &identityRolloutFake{mutationFake: &mutationFake{}}, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			var before beforeServiceMutation
			if !errors.Is(err, errServiceHealthDeadline) || !errors.As(err, &before) {
				t.Fatalf("createRole pre-mutation err = %v, want beforeServiceMutation{errServiceHealthDeadline}", err)
			}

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
		})
	})

	t.Run("updateRole returns errServiceHealthDeadline and errUpdatedServiceInspect across mutation boundary", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			beforeSpec := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"a"}}}`)
			desiredSpec := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"b"}}}`)
			intent := state.Intent{Ordinal: 0, Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Generation: "op", Before: beforeSpec, Desired: desiredSpec}

			// Pre-mutation expired context keeps beforeServiceMutation wrapping.
			expiredCtx, cancel := context.WithCancel(context.Background())
			cancel()
			err := updateRole(expiredCtx, &journalFake{}, &identityRolloutFake{mutationFake: &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec}}}, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			var before beforeServiceMutation
			if !errors.Is(err, errServiceHealthDeadline) || !errors.As(err, &before) {
				t.Fatalf("updateRole pre-mutation err = %v, want beforeServiceMutation{errServiceHealthDeadline}", err)
			}

			// Post-update verification mismatch returns errUpdatedServiceInspect without beforeServiceMutation.
			fMismatch := &identityRolloutFake{
				mutationFake: &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 1, Spec: beforeSpec}},
				inspectAfterMutate: func() (engine.ServiceSnapshot, error) {
					return engine.ServiceSnapshot{ID: "other-id", Spec: desiredSpec}, nil
				},
			}
			err = updateRole(context.Background(), &journalFake{}, fMismatch, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
			if !errors.Is(err, errUpdatedServiceInspect) || errors.As(err, &before) || err.Error() != "updated service cannot be verified" {
				t.Fatalf("updateRole post-update verify err = %v, want errUpdatedServiceInspect", err)
			}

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
		})
	})

	t.Run("waitScaleSettled distinguishes errServiceHealthDeadline from errSurplusRunning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel1()
			err := waitScaleSettled(ctx1, &observedHealthFake{}, taskMatch{serviceID: "s", generation: "op"}, 1, 0)
			if !errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errSurplusRunning) {
				t.Fatalf("waitScaleSettled unhealthy err = %v, want errServiceHealthDeadline", err)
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
			err = waitScaleSettled(ctx2, surplus, taskMatch{serviceID: "s", generation: "op"}, 1, 0)
			if !errors.Is(err, errSurplusRunning) || errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errServiceHealthDeadline) {
				t.Fatalf("waitScaleSettled surplus err = %v, want distinct errSurplusRunning", err)
			}
		})
	})

	t.Run("waitDrain returns errServiceDrainDeadline distinct from errSurplusRunning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			e := &observedHealthFake{healthFake: healthFake{tasks: []engine.ServiceTask{{ServiceID: "s", State: "running", Labels: map[string]string{"kedgr.operation": "old"}}}}}
			err := waitDrain(ctx, e, "s", "new")
			if !errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || err.Error() != "service drain deadline exceeded" {
				t.Fatalf("waitDrain err = %v, want errServiceDrainDeadline distinct from errSurplusRunning", err)
			}
		})
	})

	t.Run("waitRemovedTasks returns errServiceDrainDeadline distinct from errSurplusRunning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			e := &removedTasksFake{
				diagFake: newDiagFake(),
				removed:  []engine.ServiceTask{{ID: "t1", ServiceID: "s", State: "running"}},
			}
			c := &Controller{Engine: e, Hosts: hostOf(e)}
			err := c.waitRemovedTasks(ctx, "s")
			if !errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || err.Error() != "service drain deadline exceeded" {
				t.Fatalf("waitRemovedTasks err = %v, want errServiceDrainDeadline distinct from errSurplusRunning", err)
			}
		})
	})

	t.Run("waitUpdate returns errUpdateStatus, errUpdateDeadline, and errNativeUpdateIncomplete", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Unavailable status when inspect fails or service ID mismatches.
			err := waitUpdate(context.Background(), &mutationFake{inspectErr: errors.New("boom")}, "svc", "id")
			if !errors.Is(err, errUpdateStatus) || err.Error() != "update status unavailable" {
				t.Fatalf("waitUpdate inspect error = %v, want errUpdateStatus", err)
			}
			err = waitUpdate(context.Background(), &mutationFake{live: engine.ServiceSnapshot{ID: "other"}}, "svc", "id")
			if !errors.Is(err, errUpdateStatus) {
				t.Fatalf("waitUpdate mismatched ID = %v, want errUpdateStatus", err)
			}

			// Deadline while updating.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err = waitUpdate(ctx, &mutationFake{live: engine.ServiceSnapshot{ID: "id", UpdateStatus: engine.UpdateStatus{State: "updating"}}}, "svc", "id")
			if !errors.Is(err, errUpdateDeadline) || err.Error() != "update completion deadline exceeded" {
				t.Fatalf("waitUpdate deadline = %v, want errUpdateDeadline", err)
			}

			// Native incomplete update (paused / rollback).
			err = waitUpdate(context.Background(), &mutationFake{live: engine.ServiceSnapshot{ID: "id", UpdateStatus: engine.UpdateStatus{State: "paused"}}}, "svc", "id")
			if !errors.Is(err, errNativeUpdateIncomplete) || err.Error() != "native update did not complete" {
				t.Fatalf("waitUpdate paused = %v, want errNativeUpdateIncomplete", err)
			}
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
				f.inspectFn = func(call int) (engine.ServiceSnapshot, error) {
					if call == 1 {
						return engine.ServiceSnapshot{ID: "svc-id", Version: 2, Spec: replicatedSpec, UpdateStatus: engine.UpdateStatus{State: "paused"}}, nil
					}
					return engine.ServiceSnapshot{ID: "svc-id", Version: 2, Spec: replicatedSpec, UpdateStatus: engine.UpdateStatus{State: "completed"}}, nil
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
