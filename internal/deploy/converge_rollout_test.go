package deploy

import (
	"context"
	"database/sql"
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

type replicatedMixedPollFake struct {
	*eventedHealth
	mu           sync.Mutex
	spec         json.RawMessage
	version      uint64
	updateStatus engine.UpdateStatus
	tasks        []engine.ServiceTask
	health       map[string]string
	mutated      bool
}

func (f *replicatedMixedPollFake) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ref != "svc" && ref != "svc-id" {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	snap := engine.ServiceSnapshot{
		ID:      "svc-id",
		Version: f.version,
		Spec:    append(json.RawMessage(nil), f.spec...),
	}
	if f.mutated {
		snap.UpdateStatus = f.updateStatus
	}
	return snap, nil
}

func (f *replicatedMixedPollFake) CreateService(_ context.Context, spec json.RawMessage, _ *engine.RegistryAuth) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.spec = append(json.RawMessage(nil), spec...)
	f.version = 1
	f.mutated = true
	return "svc-id", nil
}

func (f *replicatedMixedPollFake) UpdateService(_ context.Context, id string, version uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != "svc-id" || version != f.version {
		return engine.ErrServiceVersionConflict
	}
	f.spec = append(json.RawMessage(nil), spec...)
	f.version++
	f.mutated = true
	return nil
}

func (f *replicatedMixedPollFake) DeleteService(context.Context, string) error {
	return nil
}

func (f *replicatedMixedPollFake) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != "svc-id" {
		return nil, &engine.StatusError{Code: 404}
	}
	return append([]engine.ServiceTask(nil), f.tasks...), nil
}

func (f *replicatedMixedPollFake) TaskHealth(_ context.Context, t engine.ServiceTask) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.health[t.ContainerID], nil
}

func hasReadyMilestone(t *testing.T, s *state.Store, opID, role string) bool {
	t.Helper()
	events, err := s.EventsAfter(context.Background(), opID, 0, 200)
	if err != nil {
		t.Fatalf("EventsAfter: %v", err)
	}
	for _, ev := range events {
		if ev.Kind != "rollout" {
			continue
		}
		var data struct {
			Role   string `json:"role"`
			Status string `json:"status"`
		}
		if json.Unmarshal(ev.Data, &data) == nil && data.Role == role && data.Status == "ready" {
			return true
		}
	}
	return false
}

func TestReplicatedUpdateRequiresOneCompletePoll(t *testing.T) {
	beforeSpec := convergeReplicatedSpec("svc", 1, "op-old")

	t.Run("mixed healthy-undrained then unhealthy-drained cannot verify until a complete third poll", func(t *testing.T) {
		s := openDurableStore(t)
		op, _, err := s.Admit(context.Background(), state.Admission{
			RequestID:     "mixed-polls",
			ActorID:       "admin",
			Kind:          "deploy",
			App:           "web",
			PublicRequest: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		desiredSpec := convergeReplicatedSpec("svc", 1, op.ID)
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
			f := &replicatedMixedPollFake{
				eventedHealth: newEventedHealth(),
				spec:          beforeSpec,
				version:       1,
				updateStatus:  engine.UpdateStatus{State: "updating"},
				tasks: []engine.ServiceTask{
					convergeTask("t-new", "svc-id", op.ID, "running", "running", 1, "n1"),
					convergeTask("t-old", "svc-id", "op-old", "shutdown", "running", 1, "n1"),
				},
				health: map[string]string{"c-t-new": "healthy", "c-t-old": "healthy"},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				done <- updateRole(ctx, s, f, op.ID, intent, nil, 1, startBudget{limit: 3}, rolloutTiming{
					window: 30 * time.Second,
					cutoff: time.Now().Add(30 * time.Second),
					drain:  time.Minute,
				})
			}()
			defer func() { cancel(); <-exited }()

			// Poll 1: candidate healthy, predecessor still running, native update in progress.
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("updateRole finished on poll 1 while predecessor was still running: %v", err)
			default:
			}
			intents, err := s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "observed" {
				t.Fatalf("after poll 1 intents = %+v, err=%v; want phase observed", intents, err)
			}
			if hasReadyMilestone(t, s, op.ID, "web") {
				t.Fatal("ready milestone emitted after poll 1")
			}

			// Poll 2: predecessor retired and native status completed, BUT candidate lost health.
			f.mu.Lock()
			f.updateStatus = engine.UpdateStatus{State: "completed"}
			f.tasks = []engine.ServiceTask{
				convergeTask("t-new", "svc-id", op.ID, "running", "running", 1, "n1"),
				convergeTask("t-old", "svc-id", "op-old", "shutdown", "shutdown", 1, "n1"),
			}
			f.health["c-t-new"] = "starting"
			f.mu.Unlock()
			f.send(healthStatus("svc-id"))
			synctest.Wait()

			select {
			case err := <-done:
				t.Fatalf("updateRole combined healthy poll 1 with drained-but-unhealthy poll 2 (err=%v)", err)
			default:
			}
			intents, err = s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "observed" {
				t.Fatalf("after unhealthy poll 2 intents = %+v, err=%v; want phase observed", intents, err)
			}
			if hasReadyMilestone(t, s, op.ID, "web") {
				t.Fatal("ready milestone emitted on unhealthy poll 2")
			}

			// Poll 3: single complete observation (healthy + retired + completed) verifies and emits ready.
			f.mu.Lock()
			f.health["c-t-new"] = "healthy"
			f.mu.Unlock()
			f.send(healthStatus("svc-id"))
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("updateRole after complete poll 3: %v", err)
				}
			case <-time.After(time.Minute):
				t.Fatal("updateRole did not finish after complete poll 3")
			}
			intents, err = s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "verified" {
				t.Fatalf("after poll 3 intents = %+v, err=%v; want phase verified", intents, err)
			}
			if !hasReadyMilestone(t, s, op.ID, "web") {
				t.Fatal("ready milestone missing after complete poll 3")
			}
		})
	})

	t.Run("control complete second poll verifies without waiting for a third", func(t *testing.T) {
		s := openDurableStore(t)
		op, _, err := s.Admit(context.Background(), state.Admission{
			RequestID:     "mixed-polls-control",
			ActorID:       "admin",
			Kind:          "deploy",
			App:           "web",
			PublicRequest: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		desiredSpec := convergeReplicatedSpec("svc", 1, op.ID)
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
			f := &replicatedMixedPollFake{
				eventedHealth: newEventedHealth(),
				spec:          beforeSpec,
				version:       1,
				updateStatus:  engine.UpdateStatus{State: "updating"},
				tasks: []engine.ServiceTask{
					convergeTask("t-new", "svc-id", op.ID, "running", "running", 1, "n1"),
					convergeTask("t-old", "svc-id", "op-old", "shutdown", "running", 1, "n1"),
				},
				health: map[string]string{"c-t-new": "healthy", "c-t-old": "healthy"},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				done <- updateRole(ctx, s, f, op.ID, intent, nil, 1, startBudget{limit: 3}, rolloutTiming{
					window: 30 * time.Second,
					cutoff: time.Now().Add(30 * time.Second),
					drain:  time.Minute,
				})
			}()
			defer func() { cancel(); <-exited }()

			synctest.Wait()
			f.mu.Lock()
			f.updateStatus = engine.UpdateStatus{State: "completed"}
			f.tasks = []engine.ServiceTask{
				convergeTask("t-new", "svc-id", op.ID, "running", "running", 1, "n1"),
				convergeTask("t-old", "svc-id", "op-old", "shutdown", "shutdown", 1, "n1"),
			}
			f.mu.Unlock()
			f.send(healthStatus("svc-id"))

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("control updateRole: %v", err)
				}
			case <-time.After(time.Minute):
				t.Fatal("control updateRole did not finish on complete poll 2")
			}
			intents, err := s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "verified" {
				t.Fatalf("control intents = %+v, err=%v; want verified", intents, err)
			}
		})
	})
}

type statusGlobalRolloutFake struct {
	*globalRolloutFake
	afterStatus engine.UpdateStatus
	mutated     atomic.Bool
}

func (f *statusGlobalRolloutFake) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	id, err := f.globalRolloutFake.CreateService(ctx, spec, auth)
	if err == nil {
		f.mutated.Store(true)
	}
	return id, err
}

func (f *statusGlobalRolloutFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	err := f.globalRolloutFake.UpdateService(ctx, id, version, spec, auth)
	if err == nil {
		f.mutated.Store(true)
	}
	return err
}

func (f *statusGlobalRolloutFake) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	snap, err := f.globalRolloutFake.InspectService(ctx, name)
	if err == nil && f.mutated.Load() {
		snap.UpdateStatus = f.afterStatus
	}
	return snap, err
}

func TestGlobalPauseCannotVerifyHealthyTasks(t *testing.T) {
	desired := convergeGlobalSpec("connector", "op-new")
	before := convergeGlobalSpec("connector", "op-old")

	for _, kind := range []string{"create", "update"} {
		for _, stateName := range []string{"paused", "rollback_paused"} {
			t.Run(kind+"/"+stateName, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					base := &globalRolloutFake{
						eventedHealth: newEventedHealth(),
						status:        &engine.ServiceStatus{DesiredTasks: 2},
						tasks: []engine.ServiceTask{
							globalTask("t1", "n1", "op-new"),
							globalTask("t2", "n2", "op-new"),
						},
					}
					if kind == "update" {
						base.spec = before
					}
					f := &statusGlobalRolloutFake{
						globalRolloutFake: base,
						afterStatus:       engine.UpdateStatus{State: stateName},
					}
					j := &confirmationJournal{}
					intent := state.Intent{
						Ordinal:    0,
						Kind:       kind,
						Role:       "connector",
						Name:       "connector",
						ServiceID:  "svc-global",
						Generation: "op-new",
						Before:     before,
						Desired:    desired,
					}
					ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
					defer cancel()

					var err error
					if kind == "create" {
						intent.ServiceID = ""
						intent.Before = nil
						_, err = createRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, rolloutTiming{})
					} else {
						err = updateRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, rolloutTiming{drain: time.Minute})
					}
					if !errors.Is(err, errNativeUpdateIncomplete) {
						t.Fatalf("%s with %s err = %v, want errNativeUpdateIncomplete", kind, stateName, err)
					}
					if j.verified.Load() || j.ready.Load() {
						t.Fatalf("%s with %s verified=%v ready=%v, want false/false", kind, stateName, j.verified.Load(), j.ready.Load())
					}
				})
			})
		}
	}

	for _, stateName := range []string{"paused", "rollback_paused"} {
		t.Run("restart/"+stateName, func(t *testing.T) {
			s := openDurableStore(t)
			ctx := context.Background()
			rawManifest, err := json.Marshal(manifest.Manifest{
				Project: "demo",
				Apps: map[string]manifest.App{
					"web": {
						Kind:   "image",
						Deploy: manifest.Deploy{DeployTimeout: "30s"},
						Roles: map[string]manifest.Role{
							"connector": {
								Placement: &manifest.Placement{EveryServer: true},
								Health:    &manifest.Health{Test: []string{"CMD", "true"}},
							},
						},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			prev, _, err := s.Admit(ctx, state.Admission{RequestID: "prev-global-restart-" + stateName, ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Finish(ctx, prev.ID, state.Outcome{
				State: "succeeded",
				Release: &state.Release{
					App:      "web",
					Digest:   digestOfLetter("a"),
					Manifest: rawManifest,
					Bindings: []state.Binding{{App: "web", Role: "connector", Name: "connector", ServiceID: "svc-global", Unit: 1}},
				},
			}); err != nil {
				t.Fatal(err)
			}
			op, _, err := s.Admit(ctx, state.Admission{RequestID: "restart-global-" + stateName, ActorID: "admin", Kind: "restart", App: "web", PublicRequest: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			beforeRestart := json.RawMessage(`{"Name":"connector","Labels":{"kedgr.project":"demo","kedgr.environment":"test","kedgr.app":"web","kedgr.role":"connector","kedgr.operation":"` + prev.ID + `"},"Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"example/web@` + digestOfLetter("a") + `","Labels":{"kedgr.project":"demo","kedgr.environment":"test","kedgr.app":"web","kedgr.role":"connector","kedgr.operation":"` + prev.ID + `"}}}}`)

			synctest.Test(t, func(t *testing.T) {
				base := &globalRolloutFake{
					eventedHealth: newEventedHealth(),
					spec:          beforeRestart,
					status:        &engine.ServiceStatus{DesiredTasks: 2},
					tasks: []engine.ServiceTask{
						globalTask("t1", "n1", op.ID),
						globalTask("t2", "n2", op.ID),
					},
				}
				f := &statusGlobalRolloutFake{
					globalRolloutFake: base,
					afterStatus:       engine.UpdateStatus{State: stateName},
				}
				docker := &loggedEngine{updatableFake: updatableFake{&boundFake{}}, calls: &callLog{}}
				cluster := &globalRestartCluster{
					Engine: docker,
					f:      f,
				}
				c := &Controller{Store: s, Engine: cluster, Hosts: globalDeployHosts{host: docker}, Environment: "test"}
				out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
				if out.State != "recovery_required" || out.Public.Category().Code() != reason.ServiceUpdateRecovery {
					t.Fatalf("restart with %s = state:%q cat:%q (%q), want recovery_required / %q",
						stateName, out.State, out.Public.Category().Code(), out.Public.Category().Text(), reason.ServiceUpdateRecovery)
				}
				intents, err := s.Intents(ctx, op.ID)
				if err != nil || len(intents) != 1 || intents[0].Phase != "issued" {
					t.Fatalf("restart with %s intents = %+v, err=%v; want 1 intent in phase issued", stateName, intents, err)
				}
				if err := c.finish(ctx, op, out, target{}); err != nil {
					t.Fatal(err)
				}
				active, err := s.Active(ctx)
				if err != nil || active.ID != op.ID || active.State != "recovery_required" {
					t.Fatalf("lock after paused global restart = (%+v, %v), want active recovery_required op %q", active, err, op.ID)
				}
			})
		})
	}
}

type globalRestartCluster struct {
	Engine
	f *statusGlobalRolloutFake
}

func (e *globalRestartCluster) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	return e.f.InspectService(ctx, ref)
}
func (e *globalRestartCluster) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	return e.f.UpdateService(ctx, id, version, spec, auth)
}
func (e *globalRestartCluster) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	return e.f.ServiceTasks(ctx, id)
}
func (e *globalRestartCluster) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	return e.f.Watch(match)
}
func (e *globalRestartCluster) EventsLive() bool { return true }

func TestForwardReplacementRejectsCompletedRollback(t *testing.T) {
	t.Run("global replacement with rollback_completed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			before := convergeGlobalSpec("connector", "op-old")
			desired := convergeGlobalSpec("connector", "op-new")
			f := &statusGlobalRolloutFake{
				globalRolloutFake: &globalRolloutFake{
					eventedHealth: newEventedHealth(),
					spec:          before,
					status:        &engine.ServiceStatus{DesiredTasks: 2},
					tasks: []engine.ServiceTask{
						globalTask("t1", "n1", "op-new"),
						globalTask("t2", "n2", "op-new"),
					},
				},
				afterStatus: engine.UpdateStatus{State: "rollback_completed"},
			}
			j := &confirmationJournal{}
			intent := state.Intent{
				Ordinal:    0,
				Kind:       "update",
				Role:       "connector",
				Name:       "connector",
				ServiceID:  "svc-global",
				Generation: "op-new",
				Before:     before,
				Desired:    desired,
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()

			err := updateRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, rolloutTiming{drain: time.Minute})
			if !errors.Is(err, errNativeUpdateIncomplete) {
				t.Fatalf("global replacement with rollback_completed err = %v, want errNativeUpdateIncomplete", err)
			}
			if j.verified.Load() || j.ready.Load() {
				t.Fatalf("verified=%v ready=%v, want false/false", j.verified.Load(), j.ready.Load())
			}
		})
	})

	t.Run("replicated replacement from zero with rollback_completed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			before := convergeReplicatedSpec("svc", 0, "op-old")
			desired := convergeReplicatedSpec("svc", 1, "op-new")
			f := &replicatedMixedPollFake{
				eventedHealth: newEventedHealth(),
				spec:          before,
				version:       1,
				updateStatus:  engine.UpdateStatus{State: "rollback_completed"},
				tasks: []engine.ServiceTask{
					convergeTask("t-new", "svc-id", "op-new", "running", "running", 1, "n1"),
				},
				health: map[string]string{"c-t-new": "healthy"},
			}
			j := &confirmationJournal{}
			intent := state.Intent{
				Ordinal:    0,
				Kind:       "update",
				Role:       "web",
				Name:       "svc",
				ServiceID:  "svc-id",
				Generation: "op-new",
				Before:     before,
				Desired:    desired,
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()

			err := updateRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, rolloutTiming{drain: time.Minute})
			if !errors.Is(err, errNativeUpdateIncomplete) {
				t.Fatalf("replicated replacement from zero with rollback_completed err = %v, want errNativeUpdateIncomplete", err)
			}
			if j.verified.Load() || j.ready.Load() {
				t.Fatalf("verified=%v ready=%v, want false/false", j.verified.Load(), j.ready.Load())
			}
		})
	})
}

type pausedEveryServerEngine struct {
	*everyServerRoleEngine
	pauseMu      sync.Mutex
	pausedDigest string
}

func (e *pausedEveryServerEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	snap, err := e.everyServerRoleEngine.InspectService(ctx, name)
	if err != nil {
		return snap, err
	}
	e.pauseMu.Lock()
	paused := e.pausedDigest
	e.pauseMu.Unlock()
	if paused != "" {
		var s struct {
			TaskTemplate struct {
				ContainerSpec struct{ Image string }
			}
		}
		if json.Unmarshal(snap.Spec, &s) == nil && strings.HasSuffix(s.TaskTemplate.ContainerSpec.Image, "@"+paused) {
			snap.UpdateStatus = engine.UpdateStatus{State: "paused"}
		}
	}
	return snap, nil
}

func (e *pausedEveryServerEngine) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	return engine.ContainerDiagnosis{State: "running", Running: true, Health: "healthy"}, nil
}

func (e *pausedEveryServerEngine) LogTail(context.Context, string, int, int) (string, bool, error) {
	return "", false, nil
}

func pausedEveryServerManifest() manifest.Manifest {
	return manifest.Manifest{
		Project: "demo",
		Apps: map[string]manifest.App{
			"web": {
				Kind:   "image",
				Image:  "example/web",
				Deploy: manifest.Deploy{DeployTimeout: "30s", DrainTimeout: "15s"},
				Roles: map[string]manifest.Role{
					"web": {
						Placement: &manifest.Placement{EveryServer: true},
						Health:    &manifest.Health{Test: []string{"CMD", "true"}},
					},
				},
			},
		},
	}
}

func TestDeployAndRollbackNeverVerifyAPausedGeneration(t *testing.T) {
	digA := digestOfLetter("a")
	digB := digestOfLetter("b")
	nodes := []engine.Node{
		readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
		readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"}),
	}

	assertUnverifiedPaused := func(t *testing.T, s *state.Store, op state.Operation, wantState, wantReleaseDigest string) {
		t.Helper()
		ctx := context.Background()
		if op.State != wantState {
			t.Fatalf("op.State = %q (err=%q reason=%q), want %q", op.State, op.Err, op.Reason, wantState)
		}
		if op.Public.Category().Code() != reason.RolloutFailedCleanedUp {
			t.Fatalf("category code = %q (%q), want %q", op.Public.Category().Code(), op.Public.Category().Text(), reason.RolloutFailedCleanedUp)
		}
		if op.Public.Reason().Code() != reason.RolloutUpdateIncomplete || op.Reason != "service update did not complete" {
			t.Fatalf("reason = (%q, %q), want (%q, %q)", op.Public.Reason().Code(), op.Reason, reason.RolloutUpdateIncomplete, "service update did not complete")
		}
		intents, err := s.Intents(ctx, op.ID)
		if err != nil {
			t.Fatalf("Intents: %v", err)
		}
		for _, in := range intents {
			if in.Kind == "barrier" {
				t.Fatalf("unexpected barrier intent recorded on paused generation: %+v", in)
			}
			if in.Phase == "verified" {
				t.Fatalf("paused generation was marked verified: %+v", in)
			}
		}
		if hasReadyMilestone(t, s, op.ID, "web") {
			t.Fatal("ready milestone emitted for paused generation")
		}
		rel, err := s.Applied(ctx, "web")
		if wantReleaseDigest == "" {
			if !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("Applied = (%+v, %v), want sql.ErrNoRows", rel, err)
			}
		} else {
			if err != nil || !strings.HasSuffix(rel.Digest, wantReleaseDigest) {
				t.Fatalf("Applied = (%+v, %v), want digest ending in %q", rel, err, wantReleaseDigest)
			}
		}
		// Lock must be released after unwind so a new operation on the same app can be admitted.
		probe, _, err := s.Admit(ctx, state.Admission{
			RequestID:     op.ID + "-lock-check",
			ActorID:       "admin",
			Kind:          "deploy",
			App:           "web",
			PublicRequest: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatalf("app lock remained held after paused unwind: %v", err)
		}
		if err := s.Finish(ctx, probe.ID, state.Outcome{State: "failed"}); err != nil {
			t.Fatalf("finish lock probe: %v", err)
		}
	}

	for _, mode := range []string{"deploy-create", "deploy-update", "explicit-rollback"} {
		t.Run(mode, func(t *testing.T) {
			s := openDurableStore(t)
			synctest.Test(t, func(t *testing.T) {
				runExec := func(t *testing.T, c *Controller, s *state.Store, req Request) state.Operation {
					t.Helper()
					ctx := context.Background()
					op, _, err := s.Admit(ctx, state.Admission{
						RequestID:     req.RequestID,
						ActorID:       "admin",
						Kind:          req.Kind,
						App:           req.App,
						PublicRequest: json.RawMessage(`{}`),
					})
					if err != nil {
						t.Fatalf("admit %s %s: %v", req.Kind, req.RequestID, err)
					}
					runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					done := make(chan struct{})
					go func() {
						defer close(done)
						c.execute(runCtx, op, Actor{ID: "admin", Admin: true}, req)
					}()
					defer func() { cancel(); <-done }()
					synctest.Wait()
					<-done
					got, err := s.Operation(ctx, op.ID)
					if err != nil {
						t.Fatalf("Operation(%s): %v", op.ID, err)
					}
					return got
				}
				bound := &boundFake{}
				docker := &loggedEngine{updatableFake: updatableFake{bound}, calls: &callLog{}}
				base := &everyServerRoleEngine{loggedEngine: docker, nodes: nodes}
				eng := &pausedEveryServerEngine{everyServerRoleEngine: base}
				c := &Controller{
					Store:       s,
					Engine:      eng,
					Hosts:       everyServerHosts{host: eng, nodes: nodes},
					Project:     "demo",
					Environment: "test",
					rolloutHold: zeroTestRolloutHold(),
				}
				m := pausedEveryServerManifest()

				switch mode {
				case "deploy-create":
					eng.pauseMu.Lock()
					eng.pausedDigest = digA
					eng.pauseMu.Unlock()
					op := runExec(t, c, s, Request{DeployRequest: api.DeployRequest{
						RequestID: "create-paused",
						Kind:      "deploy",
						App:       "web",
						Version:   digA,
						Manifest:  m,
					}})
					assertUnverifiedPaused(t, s, op, "failed", "")

				case "deploy-update":
					seed := runExec(t, c, s, Request{DeployRequest: api.DeployRequest{
						RequestID: "seed-a",
						Kind:      "deploy",
						App:       "web",
						Version:   digA,
						Manifest:  m,
					}})
					if seed.State != "succeeded" {
						t.Fatalf("seed deploy A: %s %q %q", seed.State, seed.Err, seed.Reason)
					}
					eng.pauseMu.Lock()
					eng.pausedDigest = digB
					eng.pauseMu.Unlock()
					op := runExec(t, c, s, Request{DeployRequest: api.DeployRequest{
						RequestID: "update-paused",
						Kind:      "deploy",
						App:       "web",
						Version:   digB,
						Manifest:  m,
					}})
					assertUnverifiedPaused(t, s, op, "rolled_back", digA)

				case "explicit-rollback":
					seedA := runExec(t, c, s, Request{DeployRequest: api.DeployRequest{
						RequestID: "seed-rb-a",
						Kind:      "deploy",
						App:       "web",
						Version:   digA,
						Manifest:  m,
					}})
					if seedA.State != "succeeded" {
						t.Fatalf("seed deploy A: %s %q %q", seedA.State, seedA.Err, seedA.Reason)
					}
					seedB := runExec(t, c, s, Request{DeployRequest: api.DeployRequest{
						RequestID: "seed-rb-b",
						Kind:      "deploy",
						App:       "web",
						Version:   digB,
						Manifest:  m,
					}})
					if seedB.State != "succeeded" {
						t.Fatalf("seed deploy B: %s %q %q", seedB.State, seedB.Err, seedB.Reason)
					}
					eng.pauseMu.Lock()
					eng.pausedDigest = digA
					eng.pauseMu.Unlock()
					op := runExec(t, c, s, Request{DeployRequest: api.DeployRequest{
						RequestID: "rollback-paused",
						Kind:      "rollback",
						App:       "web",
					}})
					assertUnverifiedPaused(t, s, op, "rolled_back", digB)
				}
			})
		})
	}
}

type onUnsubscribeRoleFake struct {
	*replicatedMixedPollFake
	onUnsub func()
}

func (f *onUnsubscribeRoleFake) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	ch, stop := f.replicatedMixedPollFake.Watch(match)
	return ch, func() {
		stop()
		f.mu.Lock()
		mutated := f.mutated
		f.mu.Unlock()
		if mutated && f.onUnsub != nil {
			f.onUnsub()
		}
	}
}

func TestCreateAndUpdateSkipVerifiedWhenDeadlinePassed(t *testing.T) {
	beforeSpec := convergeReplicatedSpec("svc", 1, "op-old")
	desiredSpec := convergeReplicatedSpec("svc", 1, "op-new")

	for _, kind := range []string{"create", "update"} {
		t.Run(kind+"/expired verification deadline", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				base := &replicatedMixedPollFake{
					eventedHealth: newEventedHealth(),
					spec:          beforeSpec,
					version:       1,
					updateStatus:  engine.UpdateStatus{State: "completed"},
					tasks: []engine.ServiceTask{
						convergeTask("t-new", "svc-id", "op-new", "running", "running", 1, "n1"),
					},
					health: map[string]string{"c-t-new": "healthy"},
				}
				f := &onUnsubscribeRoleFake{
					replicatedMixedPollFake: base,
					onUnsub: func() {
						// Advance past both the 10s startup cutoff and the 15s drain grace before MarkStep("verified").
						timer := time.NewTimer(time.Minute)
						<-timer.C
					},
				}
				j := &confirmationJournal{}
				intent := state.Intent{
					Ordinal:    0,
					Kind:       kind,
					Role:       "web",
					Name:       "svc",
					ServiceID:  "svc-id",
					Generation: "op-new",
					Before:     beforeSpec,
					Desired:    desiredSpec,
				}
				timing := rolloutTiming{
					window: 10 * time.Second,
					cutoff: start.Add(10 * time.Second),
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()

				var err error
				if kind == "create" {
					intent.ServiceID = ""
					intent.Before = nil
					_, err = createRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, timing)
				} else {
					err = updateRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, timing)
				}
				if !errors.Is(err, errServiceHealthDeadline) {
					t.Fatalf("%s with expired verifyCtx err = %v, want errServiceHealthDeadline", kind, err)
				}
				if j.verified.Load() || j.ready.Load() {
					t.Fatalf("%s wrote verified=%v ready=%v after deadline passed", kind, j.verified.Load(), j.ready.Load())
				}
			})
		})

		t.Run(kind+"/cancelled parent context", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				base := &replicatedMixedPollFake{
					eventedHealth: newEventedHealth(),
					spec:          beforeSpec,
					version:       1,
					updateStatus:  engine.UpdateStatus{State: "completed"},
					tasks: []engine.ServiceTask{
						convergeTask("t-new", "svc-id", "op-new", "running", "running", 1, "n1"),
					},
					health: map[string]string{"c-t-new": "healthy"},
				}
				f := &onUnsubscribeRoleFake{
					replicatedMixedPollFake: base,
					onUnsub:                 cancel,
				}
				j := &confirmationJournal{}
				intent := state.Intent{
					Ordinal:    0,
					Kind:       kind,
					Role:       "web",
					Name:       "svc",
					ServiceID:  "svc-id",
					Generation: "op-new",
					Before:     beforeSpec,
					Desired:    desiredSpec,
				}
				timing := rolloutTiming{
					window: 10 * time.Second,
					cutoff: start.Add(10 * time.Second),
				}

				var err error
				if kind == "create" {
					intent.ServiceID = ""
					intent.Before = nil
					_, err = createRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, timing)
				} else {
					err = updateRole(ctx, j, f, "op-new", intent, nil, 1, startBudget{limit: 3}, timing)
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("%s with cancelled parent ctx err = %v, want context.Canceled", kind, err)
				}
				if j.verified.Load() || j.ready.Load() {
					t.Fatalf("%s wrote verified=%v ready=%v after parent cancellation", kind, j.verified.Load(), j.ready.Load())
				}
			})
		})
	}
}
