package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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

func TestGlobalCompletionUsesOnePoll(t *testing.T) {
	for _, path := range []string{"create", "update", "final verification"} {
		for _, scenario := range []string{"zero then ready", "missing then ready", "zero deadline", "missing deadline", "growing target during drain", "all nodes drained"} {
			t.Run(path+"/"+scenario, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := &globalRolloutFake{eventedHealth: newEventedHealth(), status: &engine.ServiceStatus{DesiredTasks: 2}}
					run := globalCompletionRun(t, path, f)
					if strings.HasPrefix(scenario, "zero") {
						f.status.DesiredTasks = 0
					} else if strings.HasPrefix(scenario, "missing") {
						f.status = nil
					} else {
						f.tasks = []engine.ServiceTask{globalTask("new-1", "n1", "op-new"), globalTask("new-2", "n2", "op-new"), globalTask("old", "n-old", "op-old")}
					}
					ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
					defer cancel()
					start := time.Now()
					done := goWait(t, ctx, run)
					synctest.Wait()
					assertGlobalPending(t, done, "initial global state")
					if strings.HasSuffix(scenario, "deadline") {
						assertGlobalDeadline(t, done, path, start, time.After(2*time.Minute))
						return
					}
					f.mu.Lock()
					switch scenario {
					case "zero then ready", "missing then ready":
						f.status = &engine.ServiceStatus{DesiredTasks: 2}
						f.tasks = []engine.ServiceTask{globalTask("new-1", "n1", "op-new"), globalTask("new-2", "n2", "op-new")}
					case "growing target during drain":
						f.status.DesiredTasks = 3
						starting := globalTask("new-3", "n3", "op-new")
						starting.State = "starting"
						f.tasks = append(f.tasks, starting)
					case "all nodes drained":
						f.status.DesiredTasks = 0
						f.tasks = nil
					}
					f.mu.Unlock()
					f.send(healthStatus("svc-global"))
					synctest.Wait()
					if scenario == "all nodes drained" {
						assertGlobalPending(t, done, "zero matching nodes after old tasks drained")
						assertGlobalDeadline(t, done, path, start, time.After(2*time.Minute))
						return
					}
					if scenario == "growing target during drain" {
						assertGlobalPending(t, done, "new node starting while old task drains")
						f.mu.Lock()
						f.tasks[2].State = "shutdown"
						f.mu.Unlock()
						f.send(healthStatus("svc-global"))
						synctest.Wait()
						assertGlobalPending(t, done, "old task drained but new node still starting")
						f.mu.Lock()
						f.tasks[3].State = "running"
						f.mu.Unlock()
						f.send(healthStatus("svc-global"))
					}
					select {
					case err := <-done:
						if err != nil {
							t.Fatalf("global completion: %v", err)
						}
					case <-time.After(2 * time.Minute):
						t.Fatal("global completion did not observe the ready state")
					}
				})
			})
		}
	}
}

func assertGlobalPending(t *testing.T, done <-chan error, phase string) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("completed at %s: %v", phase, err)
	default:
	}
}

func assertGlobalDeadline(t *testing.T, done <-chan error, path string, start time.Time, watchdog <-chan time.Time) {
	t.Helper()
	select {
	case err := <-done:
		want := "service health deadline exceeded"
		if path == "final verification" {
			want = "final health verification failed"
		}
		if err == nil || err.Error() != want {
			t.Fatalf("deadline error=%v, want %q", err, want)
		}
		if elapsed := time.Since(start); elapsed != time.Minute {
			t.Fatalf("deadline after %s, want 1m", elapsed)
		}
	case <-watchdog:
		t.Fatal("global wait exceeded its rollout deadline")
	}
}

func globalCompletionRun(t *testing.T, path string, f *globalRolloutFake) func(context.Context) error {
	t.Helper()
	spec := json.RawMessage(`{"Name":"connector","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("c", 64) + `","Labels":{"kedgr.operation":"op-new"}}}}`)
	before := json.RawMessage(strings.ReplaceAll(string(spec), "op-new", "op-old"))
	f.spec = before
	i := state.Intent{Kind: "update", Role: "connector", Name: "connector", ServiceID: "svc-global", Generation: "op-new", Before: before, Desired: spec}
	switch path {
	case "create":
		return func(ctx context.Context) error {
			i.Kind = "create"
			_, err := createRole(ctx, &journalFake{}, f, "op-new", i, nil, 1, startBudget{}, rolloutTiming{})
			return err
		}
	case "update":
		return func(ctx context.Context) error {
			return updateRole(ctx, &journalFake{}, f, "op-new", i, nil, 1, startBudget{}, rolloutTiming{drain: time.Minute})
		}
	default:
		f.spec = spec
		docker := &loggedEngine{updatableFake: updatableFake{&boundFake{}}, calls: &callLog{}}
		c := &Controller{Engine: globalCompletionCluster{Engine: docker, f: f}, Hosts: globalDeployHosts{host: docker}}
		i.Phase = "verified"
		var err error
		i.Receipt, err = json.Marshal(struct {
			ID   string          `json:"id"`
			Spec json.RawMessage `json:"spec"`
		}{"svc-global", spec})
		if err != nil {
			t.Fatal(err)
		}
		app := manifest.App{Roles: map[string]manifest.Role{"connector": {Health: &manifest.Health{Test: []string{"CMD", "true"}}}}}
		return func(ctx context.Context) error { return c.verifyRollout(ctx, []state.Intent{i}, app) }
	}
}

type globalCompletionCluster struct {
	Engine
	f *globalRolloutFake
}

func (e globalCompletionCluster) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	return e.f.InspectService(ctx, name)
}
func (e globalCompletionCluster) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	return e.f.ServiceTasks(ctx, id)
}
func (e globalCompletionCluster) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	return e.f.Watch(match)
}
func (e globalCompletionCluster) EventsLive() bool { return true }

func TestGlobalRestartWaitsForInitialCount(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing=%v", missing), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, base := newConnectorModeFixture(t)
				f.applyIngress("initial", connectorModeManifest(t, true))
				e := &initialGlobalCountEngine{connectorModeEngine: base, missing: missing}
				e.initial.Store(true)
				f.ctrl.Engine = e
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: manifest.ConnectorAppName}})
				if op.State != "succeeded" {
					t.Fatalf("restart with transient initial count: %s %q", op.State, op.Err)
				}
			})
		})
	}
}

type initialGlobalCountEngine struct {
	*connectorModeEngine
	initial atomic.Bool
	missing bool
}

func (e *initialGlobalCountEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	s, err := e.connectorModeEngine.InspectService(ctx, name)
	if err == nil && isGlobalSpec(s.Spec) && e.initial.Load() {
		if e.missing {
			s.ServiceStatus = nil
		} else {
			s.ServiceStatus = &engine.ServiceStatus{}
		}
	}
	return s, err
}
func (e *initialGlobalCountEngine) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	err := e.connectorModeEngine.UpdateService(ctx, id, version, spec, auth)
	if err == nil {
		e.initial.Store(false)
	}
	return err
}

type restoredGlobalCluster struct {
	globalCompletionCluster
	updateStatus engine.UpdateStatus
	mutations    atomic.Int32
}

func (e *restoredGlobalCluster) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	if ref != "connector" && ref != "svc-global" {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	snap, err := e.globalCompletionCluster.InspectService(ctx, ref)
	if err == nil {
		snap.UpdateStatus = e.updateStatus
	}
	return snap, err
}

func (e *restoredGlobalCluster) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	if id != "svc-global" {
		return nil, &engine.StatusError{Code: 404}
	}
	return e.globalCompletionCluster.ServiceTasks(ctx, id)
}

func (e *restoredGlobalCluster) CreateService(context.Context, json.RawMessage, *engine.RegistryAuth) (string, error) {
	e.mutations.Add(1)
	return "", errors.New("unexpected create during already-restored recovery")
}

func (e *restoredGlobalCluster) UpdateService(context.Context, string, uint64, json.RawMessage, *engine.RegistryAuth) error {
	e.mutations.Add(1)
	return errors.New("unexpected update during already-restored recovery")
}

func (e *restoredGlobalCluster) DeleteService(context.Context, string) error {
	e.mutations.Add(1)
	return errors.New("unexpected delete during already-restored recovery")
}

func TestRolloutCharacterizesObservedRestoredSpec(t *testing.T) {
	s := openDurableStore(t)
	ctx := context.Background()
	priorManifest, err := json.Marshal(manifest.Manifest{
		Project: "demo",
		Apps: map[string]manifest.App{
			"web": {
				Kind: "image",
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
	prior, _, err := s.Admit(ctx, state.Admission{RequestID: "prior", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, prior.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App:      "web",
			Digest:   "sha256:" + strings.Repeat("a", 64),
			Manifest: priorManifest,
			Bindings: []state.Binding{{App: "web", Role: "connector", Name: "connector", ServiceID: "svc-global"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	previous, err := s.Applied(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}

	op, _, err := s.Admit(ctx, state.Admission{RequestID: "interrupted-global", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	beforeSpec := json.RawMessage(`{"Name":"connector","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("a", 64) + `","Labels":{"kedgr.operation":"op-old"}}}}`)
	desiredSpec := json.RawMessage(`{"Name":"connector","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"cloudflare/cloudflared@sha256:` + strings.Repeat("b", 64) + `","Labels":{"kedgr.operation":"` + op.ID + `"}}}}`)
	if err := s.RecordIntent(ctx, op.ID, state.Intent{
		Ordinal:    0,
		Kind:       "update",
		Role:       "connector",
		Name:       "connector",
		ServiceID:  "svc-global",
		Generation: op.ID,
		Before:     beforeSpec,
		Desired:    desiredSpec,
	}); err != nil {
		t.Fatal(err)
	}
	lockBefore, err := s.Lock(ctx)
	if err != nil || lockBefore.OperationID != op.ID {
		t.Fatalf("lock before recovery = %+v, err=%v; want %q", lockBefore, err, op.ID)
	}

	synctest.Test(t, func(t *testing.T) {
		f := &globalRolloutFake{
			eventedHealth: newEventedHealth(),
			spec:          beforeSpec,
			status:        &engine.ServiceStatus{DesiredTasks: 2},
			tasks: []engine.ServiceTask{
				globalTask("old-1", "n1", "op-old"),
				globalTask("old-2", "n2", "op-old"),
			},
		}
		docker := &loggedEngine{updatableFake: updatableFake{&boundFake{}}, calls: &callLog{}}
		cluster := &restoredGlobalCluster{
			globalCompletionCluster: globalCompletionCluster{Engine: docker, f: f},
			updateStatus:            engine.UpdateStatus{State: "rollback_completed"},
		}
		c := &Controller{Store: s, Engine: cluster, Hosts: globalDeployHosts{host: docker}, Environment: "test"}

		recCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := c.Recover(recCtx); err != nil {
			t.Fatalf("Recover on already-restored global predecessor with historical rollback_completed: %v", err)
		}
		if err := c.Drain(recCtx); err != nil {
			t.Fatalf("Drain: %v", err)
		}

		if cluster.mutations.Load() != 0 {
			t.Fatalf("already-restored recovery mutated service %d times, want 0", cluster.mutations.Load())
		}
		if gen := specGeneration(f.spec); gen != "op-old" {
			t.Fatalf("live spec generation = %q, want preserved %q", gen, "op-old")
		}
		got, err := s.Operation(recCtx, op.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		if got.State != "interrupted" {
			t.Fatalf("recovered operation state = %q (category=%q reason=%q), want interrupted", got.State, got.Public.Category().Text(), got.Public.Reason().Text())
		}
		if got.Public.Category().Code() != reason.OperationInterruptedCleaned {
			t.Fatalf("Public.Category().Code() = %q, want %q", got.Public.Category().Code(), reason.OperationInterruptedCleaned)
		}
		if got.Public.Reason().Code() != "" {
			t.Fatalf("Public.Reason().Code() = %q, want empty", got.Public.Reason().Code())
		}
		if _, err := s.Lock(recCtx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock after successful restoration = %v, want sql.ErrNoRows (released)", err)
		}
		applied, err := s.Applied(recCtx, "web")
		if err != nil || applied.ID != previous.ID || applied.Digest != previous.Digest {
			t.Fatalf("applied release = %+v, err=%v; want prior release %d", applied, err, previous.ID)
		}
	})
}
