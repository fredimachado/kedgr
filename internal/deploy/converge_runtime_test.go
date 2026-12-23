package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type runtimeConvergeFake struct {
	engineAndHost
	*eventedHealth
	mu            sync.Mutex
	id            string
	name          string
	version       uint64
	spec          json.RawMessage
	serviceStatus *engine.ServiceStatus
	updateStatus  engine.UpdateStatus
	tasks         []engine.ServiceTask
	health        map[string]string
	listingIDs    [][]string
	healthReads   []string
	healthErr     error
	writes        int
	mutated       bool
	onInspect     func(ctx context.Context, mutated bool, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error)
	onTasks       func(ctx context.Context, mutated bool) ([]engine.ServiceTask, error)
	onUpdate      func(ctx context.Context, id string, version uint64, spec json.RawMessage) error
}

func newRuntimeConvergeFake(id, name string, spec json.RawMessage) *runtimeConvergeFake {
	return &runtimeConvergeFake{
		eventedHealth: newEventedHealth(),
		id:            id,
		name:          name,
		version:       1,
		spec:          append(json.RawMessage(nil), spec...),
		health:        make(map[string]string),
	}
}

func (f *runtimeConvergeFake) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.mu.Lock()
	mutated := f.mutated
	hook := f.onInspect
	if ref != f.name && ref != f.id {
		f.mu.Unlock()
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	live := engine.ServiceSnapshot{
		ID:           f.id,
		Version:      f.version,
		Spec:         append(json.RawMessage(nil), f.spec...),
		UpdateStatus: f.updateStatus,
	}
	if f.serviceStatus != nil {
		st := *f.serviceStatus
		live.ServiceStatus = &st
	}
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, mutated, live)
	}
	return live, nil
}

func (f *runtimeConvergeFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	f.mu.Lock()
	if id != f.id || version != f.version {
		f.mu.Unlock()
		return engine.ErrServiceVersionConflict
	}
	hook := f.onUpdate
	if hook != nil {
		f.mu.Unlock()
		return hook(ctx, id, version, spec)
	}
	f.writes++
	f.version++
	f.spec = append(json.RawMessage(nil), spec...)
	f.mutated = true
	f.mu.Unlock()
	return nil
}

func (f *runtimeConvergeFake) CreateService(context.Context, json.RawMessage, *engine.RegistryAuth) (string, error) {
	return "", errors.New("unexpected create")
}

func (f *runtimeConvergeFake) DeleteService(context.Context, string) error {
	return errors.New("unexpected delete")
}

func (f *runtimeConvergeFake) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	mutated := f.mutated
	hook := f.onTasks
	if id != f.id {
		f.mu.Unlock()
		return nil, &engine.StatusError{Code: 404}
	}
	out := make([]engine.ServiceTask, len(f.tasks))
	for i, task := range f.tasks {
		task.Labels = maps.Clone(task.Labels)
		task.Spec = append(json.RawMessage(nil), task.Spec...)
		out[i] = task
	}
	f.mu.Unlock()
	var err error
	if hook != nil {
		out, err = hook(ctx, mutated)
	}
	if err == nil {
		ids := make([]string, len(out))
		for i, task := range out {
			ids[i] = task.ID
		}
		f.mu.Lock()
		f.listingIDs = append(f.listingIDs, ids)
		f.mu.Unlock()
	}
	return out, err
}

func (f *runtimeConvergeFake) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return f.InspectContainerHealth(ctx, t.ContainerID)
}

func (f *runtimeConvergeFake) InspectContainerHealth(ctx context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.healthReads = append(f.healthReads, id)
	return f.health[id], f.healthErr
}

func seedRuntimeRelease(t *testing.T, s *state.Store, m manifest.Manifest, app string, bindings []state.Binding) state.Operation {
	t.Helper()
	ctx := context.Background()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	prev, _, err := s.Admit(ctx, state.Admission{
		RequestID:     "seed-" + app + "-" + bindings[0].ServiceID,
		ActorID:       "admin",
		Kind:          "deploy",
		App:           app,
		PublicRequest: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, prev.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App:      app,
			Digest:   digestOfLetter("a"),
			Manifest: raw,
			Bindings: bindings,
		},
	}); err != nil {
		t.Fatal(err)
	}
	return prev
}

func runtimeManifest(everyServer bool) manifest.Manifest {
	one := 1
	role := manifest.Role{Health: &manifest.Health{Test: []string{"CMD", "true"}}}
	if everyServer {
		role.Placement = &manifest.Placement{EveryServer: true}
	} else {
		role.Replicas = &one
	}
	return manifest.Manifest{
		Project: "demo",
		Apps: map[string]manifest.App{
			"web": {
				Kind:   "image",
				Deploy: manifest.Deploy{DeployTimeout: "20s"},
				Roles:  map[string]manifest.Role{"web": role},
			},
		},
	}
}

func labelledReplicatedSpec(name, opID string, replicas int) json.RawMessage {
	spec := map[string]any{
		"Name": name,
		"Labels": map[string]string{
			"kedgr.project":     "demo",
			"kedgr.environment": "test",
			"kedgr.app":         "web",
			"kedgr.role":        "web",
			"kedgr.operation":   opID,
		},
		"Mode": map[string]any{
			"Replicated": map[string]any{"Replicas": replicas},
		},
		"TaskTemplate": map[string]any{
			"ContainerSpec": map[string]any{
				"Image": "example/web@" + digestOfLetter("a"),
				"Labels": map[string]string{
					"kedgr.project":     "demo",
					"kedgr.environment": "test",
					"kedgr.app":         "web",
					"kedgr.role":        "web",
					"kedgr.operation":   opID,
				},
			},
		},
	}
	b, _ := json.Marshal(spec)
	return b
}

func unlabelledReplicatedSpec(name string, replicas int) json.RawMessage {
	spec := map[string]any{
		"Name": name,
		"Mode": map[string]any{
			"Replicated": map[string]any{"Replicas": replicas},
		},
		"TaskTemplate": map[string]any{
			"ContainerSpec": map[string]any{
				"Image": "example/web@" + digestOfLetter("a"),
			},
		},
	}
	b, _ := json.Marshal(spec)
	return b
}

func labelledGlobalSpec(name, role, opID string) json.RawMessage {
	spec := map[string]any{
		"Name": name,
		"Labels": map[string]string{
			"kedgr.project":     "demo",
			"kedgr.environment": "test",
			"kedgr.app":         "web",
			"kedgr.role":        role,
			"kedgr.operation":   opID,
		},
		"Mode": map[string]any{
			"Global": map[string]any{},
		},
		"TaskTemplate": map[string]any{
			"ContainerSpec": map[string]any{
				"Image": "example/web@" + digestOfLetter("a"),
				"Labels": map[string]string{
					"kedgr.project":     "demo",
					"kedgr.environment": "test",
					"kedgr.app":         "web",
					"kedgr.role":        role,
					"kedgr.operation":   opID,
				},
			},
		},
	}
	b, _ := json.Marshal(spec)
	return b
}

func TestRestartRequiresOneCompletePoll(t *testing.T) {
	t.Run("mixed healthy-undrained then unhealthy-drained stays issued until a third complete poll", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
			{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
		})
		op, _, err := s.Admit(ctx, state.Admission{
			RequestID:     "restart-mixed-poll",
			ActorID:       "admin",
			Kind:          "restart",
			App:           "web",
			PublicRequest: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}

		synctest.Test(t, func(t *testing.T) {
			f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, 1))
			f.updateStatus = engine.UpdateStatus{State: "completed"}
			f.onUpdate = func(_ context.Context, id string, version uint64, spec json.RawMessage) error {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.writes++
				f.version++
				f.spec = append(json.RawMessage(nil), spec...)
				f.mutated = true
				// Poll 1: candidate healthy, predecessor still active, native update in progress.
				f.updateStatus = engine.UpdateStatus{State: "updating"}
				f.tasks = []engine.ServiceTask{
					convergeTask("t-new", "svc-1", op.ID, "running", "running", 1, "n1"),
					convergeTask("t-old", "svc-1", prev.ID, "shutdown", "running", 1, "n1"),
				}
				f.health["c-t-new"] = "healthy"
				f.health["c-t-old"] = "healthy"
				return nil
			}
			c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}

			runCtx, cancel := context.WithCancel(t.Context())
			result := make(chan state.Outcome, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				result <- c.runOperation(runCtx, op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
			}()
			defer func() { cancel(); <-done }()

			// Poll 1 observed: must remain issued while predecessor is active.
			synctest.Wait()
			select {
			case out := <-result:
				t.Fatalf("restart finished on poll 1 while predecessor was still running: %+v", out)
			default:
			}
			intents, err := s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "issued" {
				t.Fatalf("after poll 1 intents = %+v, err=%v; want phase issued", intents, err)
			}

			// Poll 2: predecessor retired and native status completed, BUT candidate lost health.
			f.mu.Lock()
			f.updateStatus = engine.UpdateStatus{State: "completed"}
			f.tasks = []engine.ServiceTask{
				convergeTask("t-new", "svc-1", op.ID, "running", "running", 1, "n1"),
				convergeTask("t-old", "svc-1", prev.ID, "shutdown", "shutdown", 1, "n1"),
			}
			f.health["c-t-new"] = "starting"
			f.mu.Unlock()
			f.send(healthStatus("svc-1"))
			synctest.Wait()

			select {
			case out := <-result:
				t.Fatalf("restart combined healthy poll 1 with drained-but-unhealthy poll 2: %+v", out)
			default:
			}
			intents, err = s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "issued" {
				t.Fatalf("after unhealthy poll 2 intents = %+v, err=%v; want phase issued", intents, err)
			}

			// Poll 3: single complete observation (healthy + retired + completed) verifies and succeeds.
			f.mu.Lock()
			f.health["c-t-new"] = "healthy"
			f.mu.Unlock()
			f.send(healthStatus("svc-1"))
			select {
			case out := <-result:
				if out.State != "succeeded" {
					t.Fatalf("restart after complete poll 3 = %+v, want succeeded", out)
				}
			case <-time.After(time.Minute):
				t.Fatal("restart did not finish after complete poll 3")
			}
			intents, err = s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "verified" {
				t.Fatalf("after complete poll 3 intents = %+v, err=%v; want phase verified", intents, err)
			}
		})
	})

	t.Run("control complete second poll verifies without waiting for a third", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
			{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
		})
		op, _, err := s.Admit(ctx, state.Admission{
			RequestID:     "restart-mixed-control",
			ActorID:       "admin",
			Kind:          "restart",
			App:           "web",
			PublicRequest: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}

		synctest.Test(t, func(t *testing.T) {
			f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, 1))
			f.updateStatus = engine.UpdateStatus{State: "completed"}
			f.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.writes++
				f.version++
				f.spec = append(json.RawMessage(nil), spec...)
				f.mutated = true
				f.updateStatus = engine.UpdateStatus{State: "updating"}
				f.tasks = []engine.ServiceTask{
					convergeTask("t-new", "svc-1", op.ID, "running", "running", 1, "n1"),
					convergeTask("t-old", "svc-1", prev.ID, "shutdown", "running", 1, "n1"),
				}
				f.health["c-t-new"] = "healthy"
				return nil
			}
			c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}

			runCtx, cancel := context.WithCancel(t.Context())
			result := make(chan state.Outcome, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				result <- c.runOperation(runCtx, op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
			}()
			defer func() { cancel(); <-done }()

			synctest.Wait()
			f.mu.Lock()
			f.updateStatus = engine.UpdateStatus{State: "completed"}
			f.tasks = []engine.ServiceTask{
				convergeTask("t-new", "svc-1", op.ID, "running", "running", 1, "n1"),
				convergeTask("t-old", "svc-1", prev.ID, "shutdown", "shutdown", 1, "n1"),
			}
			f.mu.Unlock()
			f.send(healthStatus("svc-1"))

			select {
			case out := <-result:
				if out.State != "succeeded" {
					t.Fatalf("control restart = %+v, want succeeded", out)
				}
			case <-time.After(time.Minute):
				t.Fatal("control restart did not finish on complete poll 2")
			}
		})
	})
}

func TestRuntimeConvergesAgainstTheWrittenSpec(t *testing.T) {
	one := 1
	two := 2

	type specCase struct {
		name        string
		kind        string
		replicas    *int
		everyServer bool
		initialSpec func(prevID string) json.RawMessage
		initStatus  *engine.ServiceStatus
		afterMutate func(f *runtimeConvergeFake, opID, prevID string)
		wantCat     reason.Code
	}

	cases := []specCase{
		{
			name:        "restart/service disappeared",
			kind:        "restart",
			initialSpec: func(prevID string) json.RawMessage { return labelledReplicatedSpec("demo-test-web", prevID, 1) },
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
				f.health["c-t-new"] = "healthy"
				f.onInspect = func(_ context.Context, mutated bool, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
					if mutated {
						return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
					}
					return live, nil
				}
			},
			wantCat: reason.ServiceHealthRecovery,
		},
		{
			name:        "restart/spec changed after write",
			kind:        "restart",
			initialSpec: func(prevID string) json.RawMessage { return labelledReplicatedSpec("demo-test-web", prevID, 1) },
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
				f.health["c-t-new"] = "healthy"
				f.updateStatus = engine.UpdateStatus{State: "completed"}
				f.spec = labelledReplicatedSpec("demo-test-web", "external-op", 1)
			},
			wantCat: reason.ServiceHealthRecovery,
		},
		{
			name:        "template-scale/spec changed after write",
			kind:        "scale",
			replicas:    &two,
			initialSpec: func(string) json.RawMessage { return unlabelledReplicatedSpec("demo-test-web", 1) },
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.tasks = []engine.ServiceTask{
					convergeTask("t-1", "svc-1", opID, "running", "running", 1, "n1"),
					convergeTask("t-2", "svc-1", opID, "running", "running", 2, "n1"),
				}
				f.health["c-t-1"] = "healthy"
				f.health["c-t-2"] = "healthy"
				f.updateStatus = engine.UpdateStatus{State: "completed"}
				f.spec = labelledReplicatedSpec("demo-test-web", opID, 1) // wrong replica count vs written 2
			},
			wantCat: reason.ServiceHealthRecovery,
		},
		{
			name:        "global-restart/stale zero desired count expires",
			kind:        "restart",
			everyServer: true,
			initialSpec: func(prevID string) json.RawMessage { return labelledGlobalSpec("demo-test-web", "web", prevID) },
			initStatus:  &engine.ServiceStatus{DesiredTasks: 2},
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.serviceStatus = &engine.ServiceStatus{DesiredTasks: 0}
				f.tasks = []engine.ServiceTask{
					convergeTask("t-1", "svc-1", opID, "running", "running", 0, "n1"),
					convergeTask("t-2", "svc-1", opID, "running", "running", 0, "n2"),
				}
				f.health["c-t-1"] = "healthy"
				f.health["c-t-2"] = "healthy"
			},
			wantCat: reason.ServiceHealthRecovery,
		},
		{
			name:        "restart/candidate health lost during drain",
			kind:        "restart",
			initialSpec: func(prevID string) json.RawMessage { return labelledReplicatedSpec("demo-test-web", prevID, 1) },
			afterMutate: func(f *runtimeConvergeFake, opID, prevID string) {
				var taskCalls int
				f.updateStatus = engine.UpdateStatus{State: "completed"}
				f.health["c-t-new"] = "healthy"
				f.onTasks = func(_ context.Context, mutated bool) ([]engine.ServiceTask, error) {
					if !mutated {
						return nil, nil
					}
					taskCalls++
					if taskCalls == 1 {
						return []engine.ServiceTask{
							convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1"),
							convergeTask("t-old", "svc-1", prevID, "shutdown", "running", 1, "n1"),
						}, nil
					}
					f.mu.Lock()
					f.health["c-t-new"] = "starting"
					f.mu.Unlock()
					return []engine.ServiceTask{
						convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1"),
						convergeTask("t-old", "svc-1", prevID, "shutdown", "shutdown", 1, "n1"),
					}, nil
				}
			},
			wantCat: reason.ServiceHealthRecovery,
		},
		{
			name:        "restart/native paused",
			kind:        "restart",
			initialSpec: func(prevID string) json.RawMessage { return labelledReplicatedSpec("demo-test-web", prevID, 1) },
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.updateStatus = engine.UpdateStatus{State: "paused"}
				f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
				f.health["c-t-new"] = "healthy"
			},
			wantCat: reason.ServiceUpdateRecovery,
		},
		{
			name:        "template-scale/native rollback_paused",
			kind:        "scale",
			replicas:    &two,
			initialSpec: func(string) json.RawMessage { return unlabelledReplicatedSpec("demo-test-web", 1) },
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.updateStatus = engine.UpdateStatus{State: "rollback_paused"}
				f.tasks = []engine.ServiceTask{
					convergeTask("t-1", "svc-1", opID, "running", "running", 1, "n1"),
					convergeTask("t-2", "svc-1", opID, "running", "running", 2, "n1"),
				}
				f.health["c-t-1"] = "healthy"
				f.health["c-t-2"] = "healthy"
			},
			wantCat: reason.ServiceUpdateRecovery,
		},
		{
			name:        "global-restart/rejects rollback_completed",
			kind:        "restart",
			everyServer: true,
			initialSpec: func(prevID string) json.RawMessage { return labelledGlobalSpec("demo-test-web", "web", prevID) },
			initStatus:  &engine.ServiceStatus{DesiredTasks: 2},
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.serviceStatus = &engine.ServiceStatus{DesiredTasks: 2}
				f.updateStatus = engine.UpdateStatus{State: "rollback_completed"}
				f.tasks = []engine.ServiceTask{
					convergeTask("t-1", "svc-1", opID, "running", "running", 0, "n1"),
					convergeTask("t-2", "svc-1", opID, "running", "running", 0, "n2"),
				}
				f.health["c-t-1"] = "healthy"
				f.health["c-t-2"] = "healthy"
			},
			wantCat: reason.ServiceUpdateRecovery,
		},
		{
			name:        "template-scale-from-zero/rejects rollback_completed",
			kind:        "scale",
			replicas:    &one,
			initialSpec: func(string) json.RawMessage { return unlabelledReplicatedSpec("demo-test-web", 0) },
			afterMutate: func(f *runtimeConvergeFake, opID, _ string) {
				f.updateStatus = engine.UpdateStatus{State: "rollback_completed"}
				f.tasks = []engine.ServiceTask{convergeTask("t-1", "svc-1", opID, "running", "running", 1, "n1")}
				f.health["c-t-1"] = "healthy"
			},
			wantCat: reason.ServiceUpdateRecovery,
		},
	}

	// First scale after adoption changes the template even when its count stays one.
	// Exercise the same observation failures through that replacement path.
	for _, tc := range slices.Clone(cases) {
		if tc.kind != "restart" || tc.everyServer {
			continue
		}
		tc.name = strings.Replace(tc.name, "restart/", "template-scale-stamps-one/", 1)
		tc.kind = "scale"
		tc.replicas = &one
		tc.initialSpec = func(string) json.RawMessage { return unlabelledReplicatedSpec("demo-test-web", 1) }
		cases = append(cases, tc)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := openDurableStore(t)
			ctx := context.Background()
			prev := seedRuntimeRelease(t, s, runtimeManifest(tc.everyServer), "web", []state.Binding{
				{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
			})
			op, _, err := s.Admit(ctx, state.Admission{
				RequestID:     "rt-spec-" + tc.name,
				ActorID:       "admin",
				Kind:          tc.kind,
				App:           "web",
				PublicRequest: json.RawMessage(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}

			synctest.Test(t, func(t *testing.T) {
				f := newRuntimeConvergeFake("svc-1", "demo-test-web", tc.initialSpec(prev.ID))
				f.serviceStatus = tc.initStatus
				f.live.Store(false)
				f.onUpdate = func(_ context.Context, id string, version uint64, spec json.RawMessage) error {
					f.mu.Lock()
					defer f.mu.Unlock()
					if id != f.id || version != f.version {
						return engine.ErrServiceVersionConflict
					}
					f.writes++
					f.version++
					f.spec = append(json.RawMessage(nil), spec...)
					f.mutated = true
					tc.afterMutate(f, op.ID, prev.ID)
					return nil
				}
				c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
				out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
					Kind:     tc.kind,
					App:      "web",
					Replicas: tc.replicas,
				}})
				if out.State != "recovery_required" || out.Public.Category().Code() != tc.wantCat {
					t.Fatalf("%s = state:%q cat:%q (%q), want recovery_required / %q",
						tc.name, out.State, out.Public.Category().Code(), out.Public.Category().Text(), tc.wantCat)
				}
				intents, err := s.Intents(ctx, op.ID)
				if err != nil || len(intents) != 1 || intents[0].Phase != "issued" {
					t.Fatalf("%s intents = %+v, err=%v; want 1 intent in phase issued", tc.name, intents, err)
				}
				if err := c.finish(ctx, op, out, target{}); err != nil {
					t.Fatal(err)
				}
				active, err := s.Active(ctx)
				if err != nil || active.ID != op.ID || active.State != "recovery_required" {
					t.Fatalf("%s lock = (%+v, %v), want active recovery_required", tc.name, active, err)
				}
			})
		})
	}
}

func TestCountOnlyScaleConvergesAgainstRetainedGeneration(t *testing.T) {
	zero, one, two := 0, 1, 2

	t.Run("scale up down zero historical rollback_completed and empty status retain generation without native requirement", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			from, to     int
			updateStatus engine.UpdateStatus
			afterTasks   func(gen string) []engine.ServiceTask
			wantListed   []string
			wantProbed   []string
			wantState    string
			keptUnready  bool
		}{
			{
				name:       "scale up 1 to 2 without native status",
				wantListed: []string{"task-kept", "task-added"},
				wantProbed: []string{"c-task-added", "c-task-kept"},
				wantState:  "succeeded",
				from:       1, to: 2,
				updateStatus: engine.UpdateStatus{},
				afterTasks: func(gen string) []engine.ServiceTask {
					return []engine.ServiceTask{
						convergeTask("task-kept", "svc-1", gen, "running", "running", 1, "n1"),
						convergeTask("task-added", "svc-1", gen, "running", "running", 2, "n1"),
					}
				},
			},
			{
				name:       "scale down 2 to 1 without native status",
				wantListed: []string{"task-kept", "task-removed"},
				wantProbed: []string{"c-task-kept"},
				wantState:  "succeeded",
				from:       2, to: 1,
				updateStatus: engine.UpdateStatus{},
				afterTasks: func(gen string) []engine.ServiceTask {
					return []engine.ServiceTask{
						convergeTask("task-kept", "svc-1", gen, "running", "running", 1, "n1"),
						convergeTask("task-removed", "svc-1", gen, "remove", "shutdown", 2, "n1"),
					}
				},
			},
			{
				name:       "scale to zero without native status",
				wantListed: []string{"task-1", "task-2"},
				wantProbed: []string{},
				wantState:  "succeeded",
				from:       2, to: 0,
				updateStatus: engine.UpdateStatus{},
				afterTasks: func(gen string) []engine.ServiceTask {
					return []engine.ServiceTask{
						convergeTask("task-1", "svc-1", gen, "remove", "shutdown", 1, "n1"),
						convergeTask("task-2", "svc-1", gen, "remove", "shutdown", 2, "n1"),
					}
				},
			},
			{
				name:       "scale up accepts historical rollback_completed",
				wantListed: []string{"task-kept", "task-added"},
				wantProbed: []string{"c-task-added", "c-task-kept"},
				wantState:  "succeeded",
				from:       1, to: 2,
				updateStatus: engine.UpdateStatus{State: "rollback_completed"},
				afterTasks: func(gen string) []engine.ServiceTask {
					return []engine.ServiceTask{
						convergeTask("task-kept", "svc-1", gen, "running", "running", 1, "n1"),
						convergeTask("task-added", "svc-1", gen, "running", "running", 2, "n1"),
					}
				},
			},
			{
				name: "healthy other generation cannot replace unready retained task",
				from: 2, to: 1,
				wantListed:  []string{"task-kept", "task-foreign"},
				wantProbed:  []string{"c-task-kept"},
				wantState:   "recovery_required",
				keptUnready: true,
				afterTasks: func(gen string) []engine.ServiceTask {
					return []engine.ServiceTask{
						convergeTask("task-kept", "svc-1", gen, "running", "running", 1, "n1"),
						convergeTask("task-foreign", "svc-1", "another-generation", "running", "running", 2, "n1"),
					}
				},
			},
			{
				name: "retired task cannot replace unready retained task",
				from: 2, to: 1,
				wantListed:  []string{"task-kept", "task-removed"},
				wantProbed:  []string{"c-task-kept"},
				wantState:   "recovery_required",
				keptUnready: true,
				afterTasks: func(gen string) []engine.ServiceTask {
					return []engine.ServiceTask{
						convergeTask("task-kept", "svc-1", gen, "running", "running", 1, "n1"),
						convergeTask("task-removed", "svc-1", gen, "remove", "shutdown", 2, "n1"),
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := openDurableStore(t)
				ctx := context.Background()
				prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
					{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
				})
				op, _, err := s.Admit(ctx, state.Admission{
					RequestID:     "count-ok-" + tc.name,
					ActorID:       "admin",
					Kind:          "scale",
					App:           "web",
					PublicRequest: json.RawMessage(`{}`),
				})
				if err != nil {
					t.Fatal(err)
				}

				synctest.Test(t, func(t *testing.T) {
					beforeSpec := labelledReplicatedSpec("demo-test-web", prev.ID, tc.from)
					f := newRuntimeConvergeFake("svc-1", "demo-test-web", beforeSpec)
					f.updateStatus = tc.updateStatus
					f.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
						f.mu.Lock()
						defer f.mu.Unlock()
						if !sameTaskTemplate(beforeSpec, spec) {
							return errors.New("count-only scale altered TaskTemplate")
						}
						if specGeneration(spec) != prev.ID {
							return errors.New("count-only scale replaced task generation")
						}
						f.writes++
						f.version++
						f.spec = append(json.RawMessage(nil), spec...)
						f.mutated = true
						f.updateStatus = tc.updateStatus
						f.tasks = tc.afterTasks(prev.ID)
						f.health["c-task-kept"] = "healthy"
						f.health["c-task-added"] = "healthy"
						f.health["c-task-foreign"] = "healthy"
						f.health["c-task-removed"] = "healthy"
						if tc.keptUnready {
							f.health["c-task-kept"] = "starting"
						}
						return nil
					}
					c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
					to := tc.to
					out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
						Kind:     "scale",
						App:      "web",
						Replicas: &to,
					}})
					if out.State != tc.wantState {
						t.Fatalf("%s = state:%q cat:%q, want %s", tc.name, out.State, out.Public.Category().Text(), tc.wantState)
					}
					if tc.keptUnready && out.Public.Category().Code() != reason.ServiceHealthRecovery {
						t.Fatalf("unready retained task category = %q, want %q", out.Public.Category().Code(), reason.ServiceHealthRecovery)
					}
					if f.writes != 1 {
						t.Fatalf("writes = %d, want 1", f.writes)
					}
					if !sameTaskTemplate(beforeSpec, f.spec) || specGeneration(f.spec) != prev.ID {
						t.Fatal("count-only write replaced the retained task template or generation")
					}
					if len(f.listingIDs) == 0 {
						t.Fatal("operation consumed no task listing")
					}
					for _, ids := range f.listingIDs {
						if !slices.Equal(ids, tc.wantListed) {
							t.Fatalf("consumed task listing = %v, want %v", ids, tc.wantListed)
						}
					}
					probed := slices.Clone(f.healthReads)
					slices.Sort(probed)
					probed = slices.Compact(probed)
					if !slices.Equal(probed, tc.wantProbed) {
						t.Fatalf("health inspected containers = %v, want %v (exclude retired and other-generation tasks)", probed, tc.wantProbed)
					}
					var written struct {
						Labels map[string]string
					}
					if err := json.Unmarshal(f.spec, &written); err != nil || written.Labels["kedgr.operation"] != op.ID {
						t.Fatalf("service label kedgr.operation = %q, want %q", written.Labels["kedgr.operation"], op.ID)
					}
					intents, err := s.Intents(ctx, op.ID)
					wantPhase := "verified"
					if tc.keptUnready {
						wantPhase = "issued"
					}
					if err != nil || len(intents) != 1 || intents[0].Phase != wantPhase {
						t.Fatalf("intents = %+v, err=%v; want %s", intents, err, wantPhase)
					}
				})
			})
		}
	})

	t.Run("live surplus at expiry returns ServiceDrainRecovery including at zero", func(t *testing.T) {
		for _, targetReplicas := range []int{1, 0} {
			t.Run("target="+string(rune('0'+targetReplicas)), func(t *testing.T) {
				s := openDurableStore(t)
				ctx := context.Background()
				prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
					{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
				})
				op, _, err := s.Admit(ctx, state.Admission{
					RequestID:     "count-surplus-" + string(rune('0'+targetReplicas)),
					ActorID:       "admin",
					Kind:          "scale",
					App:           "web",
					PublicRequest: json.RawMessage(`{}`),
				})
				if err != nil {
					t.Fatal(err)
				}

				synctest.Test(t, func(t *testing.T) {
					f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, 2))
					f.live.Store(false)
					f.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
						f.mu.Lock()
						defer f.mu.Unlock()
						f.writes++
						f.version++
						f.spec = append(json.RawMessage(nil), spec...)
						f.mutated = true
						f.updateStatus = engine.UpdateStatus{}
						if targetReplicas == 1 {
							f.tasks = []engine.ServiceTask{
								convergeTask("task-1", "svc-1", prev.ID, "running", "running", 1, "n1"),
								convergeTask("task-2", "svc-1", prev.ID, "remove", "running", 2, "n1"),
							}
							f.health["c-task-1"] = "healthy"
						} else {
							f.tasks = []engine.ServiceTask{
								convergeTask("task-1", "svc-1", prev.ID, "remove", "running", 1, "n1"),
							}
						}
						return nil
					}
					c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
					reqReplicas := &one
					if targetReplicas == 0 {
						reqReplicas = &zero
					}
					out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
						Kind:     "scale",
						App:      "web",
						Replicas: reqReplicas,
					}})
					if out.State != "recovery_required" || out.Public.Category().Code() != reason.ServiceDrainRecovery {
						t.Fatalf("surplus at target %d = state:%q cat:%q, want recovery_required / %q",
							targetReplicas, out.State, out.Public.Category().Code(), reason.ServiceDrainRecovery)
					}
				})
			})
		}
	})

	t.Run("failed listing after healthy-undrained poll clears stale surplus and later recovery settles", func(t *testing.T) {
		t.Run("expires as ServiceHealthRecovery when listing stays failed", func(t *testing.T) {
			s := openDurableStore(t)
			ctx := context.Background()
			prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
				{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
			})
			op, _, err := s.Admit(ctx, state.Admission{
				RequestID:     "count-stale-surplus",
				ActorID:       "admin",
				Kind:          "scale",
				App:           "web",
				PublicRequest: json.RawMessage(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}

			synctest.Test(t, func(t *testing.T) {
				f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, 2))
				f.live.Store(false)
				f.health["c-task-1"] = "healthy"
				var calls int
				f.onTasks = func(_ context.Context, mutated bool) ([]engine.ServiceTask, error) {
					if !mutated {
						return nil, nil
					}
					calls++
					if calls == 1 {
						return []engine.ServiceTask{
							convergeTask("task-1", "svc-1", prev.ID, "running", "running", 1, "n1"),
							convergeTask("task-2", "svc-1", prev.ID, "remove", "running", 2, "n1"),
						}, nil
					}
					return nil, errors.New("task list unavailable")
				}
				c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
				out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
					Kind:     "scale",
					App:      "web",
					Replicas: &one,
				}})
				if out.State != "recovery_required" || out.Public.Category().Code() != reason.ServiceHealthRecovery {
					t.Fatalf("failed listing after surplus = state:%q cat:%q, want recovery_required / %q",
						out.State, out.Public.Category().Code(), reason.ServiceHealthRecovery)
				}
			})
		})

		t.Run("recovers when a later listing succeeds healthy and drained", func(t *testing.T) {
			s := openDurableStore(t)
			ctx := context.Background()
			prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
				{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
			})
			op, _, err := s.Admit(ctx, state.Admission{
				RequestID:     "count-listing-recovers",
				ActorID:       "admin",
				Kind:          "scale",
				App:           "web",
				PublicRequest: json.RawMessage(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}

			synctest.Test(t, func(t *testing.T) {
				f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, 2))
				f.live.Store(false)
				f.health["c-task-1"] = "healthy"
				var calls int
				f.onTasks = func(_ context.Context, mutated bool) ([]engine.ServiceTask, error) {
					if !mutated {
						return nil, nil
					}
					calls++
					switch calls {
					case 1:
						return []engine.ServiceTask{
							convergeTask("task-1", "svc-1", prev.ID, "running", "running", 1, "n1"),
							convergeTask("task-2", "svc-1", prev.ID, "remove", "running", 2, "n1"),
						}, nil
					case 2:
						return nil, errors.New("transient task list failure")
					default:
						return []engine.ServiceTask{
							convergeTask("task-1", "svc-1", prev.ID, "running", "running", 1, "n1"),
							convergeTask("task-2", "svc-1", prev.ID, "remove", "shutdown", 2, "n1"),
						}, nil
					}
				}
				c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
				out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
					Kind:     "scale",
					App:      "web",
					Replicas: &one,
				}})
				if out.State != "succeeded" {
					t.Fatalf("scale after transient listing failure = state:%q cat:%q, want succeeded", out.State, out.Public.Category().Text())
				}
			})
		})
	})

	t.Run("external spec change or post-write pause refuses to verify count-only scale", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			mutate  func(f *runtimeConvergeFake, prevID string)
			wantCat reason.Code
		}{
			{
				name: "changed spec",
				mutate: func(f *runtimeConvergeFake, prevID string) {
					f.spec = labelledReplicatedSpec("demo-test-web", prevID, 1) // external edit back to 1 while scaling to 2
				},
				wantCat: reason.ServiceHealthRecovery,
			},
			{
				name: "post-write pause",
				mutate: func(f *runtimeConvergeFake, _ string) {
					f.updateStatus = engine.UpdateStatus{State: "paused"}
				},
				wantCat: reason.ServiceUpdateRecovery,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := openDurableStore(t)
				ctx := context.Background()
				prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
					{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
				})
				op, _, err := s.Admit(ctx, state.Admission{
					RequestID:     "count-watch-" + tc.name,
					ActorID:       "admin",
					Kind:          "scale",
					App:           "web",
					PublicRequest: json.RawMessage(`{}`),
				})
				if err != nil {
					t.Fatal(err)
				}

				synctest.Test(t, func(t *testing.T) {
					f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, 1))
					f.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
						f.mu.Lock()
						defer f.mu.Unlock()
						f.writes++
						f.version++
						f.spec = append(json.RawMessage(nil), spec...)
						f.mutated = true
						f.tasks = []engine.ServiceTask{
							convergeTask("task-1", "svc-1", prev.ID, "running", "running", 1, "n1"),
							convergeTask("task-2", "svc-1", prev.ID, "running", "running", 2, "n1"),
						}
						f.health["c-task-1"] = "healthy"
						f.health["c-task-2"] = "healthy"
						tc.mutate(f, prev.ID)
						return nil
					}
					c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
					out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
						Kind:     "scale",
						App:      "web",
						Replicas: &two,
					}})
					if out.State != "recovery_required" || out.Public.Category().Code() != tc.wantCat {
						t.Fatalf("%s = state:%q cat:%q, want recovery_required / %q",
							tc.name, out.State, out.Public.Category().Code(), tc.wantCat)
					}
				})
			})
		}
	})
}

type multiUnitGlobalFake struct {
	engineAndHost
	mu       sync.Mutex
	services map[string]*runtimeConvergeFake
	byName   map[string]string
	order    []string
	inspects []string
}

func newMultiUnitGlobalFake(units ...*runtimeConvergeFake) *multiUnitGlobalFake {
	m := &multiUnitGlobalFake{
		services: make(map[string]*runtimeConvergeFake),
		byName:   make(map[string]string),
	}
	for _, u := range units {
		m.services[u.id] = u
		m.byName[u.name] = u.id
	}
	return m
}

func (m *multiUnitGlobalFake) lookup(ref string) (*runtimeConvergeFake, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.services[ref]; ok {
		return u, true
	}
	if id, ok := m.byName[ref]; ok {
		return m.services[id], true
	}
	return nil, false
}

func (m *multiUnitGlobalFake) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	m.mu.Lock()
	m.inspects = append(m.inspects, ref)
	m.mu.Unlock()
	u, ok := m.lookup(ref)
	if !ok {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return u.InspectService(ctx, ref)
}

func (m *multiUnitGlobalFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	u, ok := m.lookup(id)
	if !ok {
		return &engine.StatusError{Code: 404}
	}
	m.mu.Lock()
	m.order = append(m.order, id)
	m.mu.Unlock()
	return u.UpdateService(ctx, id, version, spec, auth)
}

func (m *multiUnitGlobalFake) CreateService(context.Context, json.RawMessage, *engine.RegistryAuth) (string, error) {
	return "", errors.New("unexpected create")
}

func (m *multiUnitGlobalFake) DeleteService(context.Context, string) error {
	return errors.New("unexpected delete")
}

func (m *multiUnitGlobalFake) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	u, ok := m.lookup(id)
	if !ok {
		return nil, &engine.StatusError{Code: 404}
	}
	return u.ServiceTasks(ctx, id)
}

func (m *multiUnitGlobalFake) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	u, ok := m.lookup(t.ServiceID)
	if !ok {
		return "", errors.New("unknown service")
	}
	return u.TaskHealth(ctx, t)
}

func (m *multiUnitGlobalFake) InspectContainerHealth(context.Context, string) (string, error) {
	return "healthy", nil
}

func TestRestartObservesEachGlobalUnitSeparately(t *testing.T) {
	t.Run("preflight failure on unit 2 prevents any mutation of unit 1", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		prev := seedRuntimeRelease(t, s, runtimeManifest(true), "web", []state.Binding{
			{App: "web", Role: "web", Name: "demo-test-web-1", ServiceID: "svc-u1", Unit: 1},
			{App: "web", Role: "web", Name: "demo-test-web-2", ServiceID: "svc-u2", Unit: 2},
		})
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "multi-preflight", ActorID: "admin", Kind: "restart", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}

		synctest.Test(t, func(t *testing.T) {
			u1 := newRuntimeConvergeFake("svc-u1", "demo-test-web-1", labelledGlobalSpec("demo-test-web-1", "web", prev.ID))
			u1.serviceStatus = &engine.ServiceStatus{DesiredTasks: 1}
			// Unit 2 is missing from the cluster.
			eng := newMultiUnitGlobalFake(u1)
			c := &Controller{Store: s, Engine: eng, Hosts: hostOf(eng), Environment: "test"}
			out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
			if out.State != "failed" || out.Public.Category().Code() != reason.OperationPreflightFailed {
				t.Fatalf("preflight failure = state:%q cat:%q, want failed / %q", out.State, out.Public.Category().Code(), reason.OperationPreflightFailed)
			}
			if len(eng.order) != 0 {
				t.Fatalf("mutated units despite unit 2 preflight failure: %v", eng.order)
			}
			intents, err := s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 0 {
				t.Fatalf("intents = %+v, err=%v; want 0", intents, err)
			}
		})
	})

	t.Run("unit 2 that fails before its write leaves unit 1 restarted and nothing to recover", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			unit2    func(ctx context.Context, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error)
			category reason.Code
		}{
			{"unreadable", func(_ context.Context, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
				return live, errors.New("private Docker detail")
			}, reason.OperationPreflightFailed},
			{"unsettled update", func(_ context.Context, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
				live.UpdateStatus.State = "updating"
				return live, nil
			}, reason.PreviousUpdateUnsettled},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := openDurableStore(t)
				prev := seedRuntimeRelease(t, s, runtimeManifest(true), "web", []state.Binding{
					{App: "web", Role: "web", Name: "demo-test-web-1", ServiceID: "svc-u1", Unit: 1},
					{App: "web", Role: "web", Name: "demo-test-web-2", ServiceID: "svc-u2", Unit: 2},
				})
				op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "multi-before-write", ActorID: "admin", Kind: "restart", App: "web", PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				synctest.Test(t, func(t *testing.T) {
					ctx := t.Context()
					unit := func(id, name string) *runtimeConvergeFake {
						u := newRuntimeConvergeFake(id, name, labelledGlobalSpec(name, "web", prev.ID))
						u.serviceStatus = &engine.ServiceStatus{DesiredTasks: 1}
						return u
					}
					u1, u2 := unit("svc-u1", "demo-test-web-1"), unit("svc-u2", "demo-test-web-2")
					u1.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
						u1.mu.Lock()
						defer u1.mu.Unlock()
						u1.version++
						u1.spec = append(json.RawMessage(nil), spec...)
						u1.mutated = true
						u1.tasks = []engine.ServiceTask{convergeTask("t-u1", "svc-u1", op.ID, "running", "running", 0, "n1")}
						u1.health["c-t-u1"] = "healthy"
						return nil
					}
					inspections := 0
					u2.onInspect = func(ctx context.Context, _ bool, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
						if inspections++; inspections == 1 {
							return live, nil
						}
						return tc.unit2(ctx, live)
					}
					eng := newMultiUnitGlobalFake(u1, u2)
					c := &Controller{Store: s, Engine: eng, Hosts: hostOf(eng), Environment: "test"}
					out := c.runOperation(ctx, op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
					if out.State != "failed" || out.Public.Category().Code() != tc.category {
						t.Errorf("outcome = %s / %s, want failed / %s", out.State, out.Public.Category().Code(), tc.category)
					}
					if err := c.finish(ctx, op, out, target{}); err != nil {
						t.Fatal(err)
					}
					intents, err := s.Intents(ctx, op.ID)
					if err != nil || len(intents) != 2 || intents[0].Phase != "verified" || intents[1].Phase != "intent" {
						t.Errorf("intents = %+v, %v, want unit 1 verified and unit 2 in phase intent", intents, err)
					}
					recoverCtx, stop := context.WithTimeout(ctx, time.Minute)
					defer stop()
					if err := c.Recover(recoverCtx); err != nil {
						t.Errorf("Recover = %v, want nothing to recover", err)
					}
					if !slices.Equal(eng.order, []string{"svc-u1"}) || specGeneration(u1.spec) != op.ID {
						t.Errorf("updates = %v, unit 1 generation = %q, want unit 1 restarted once and kept", eng.order, specGeneration(u1.spec))
					}
					if lock, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
						t.Errorf("lock = %+v, %v, want none", lock, err)
					}
				})
			})
		}
	})

	t.Run("healthy unit 1 cannot satisfy paused unit 2 and unit 3 is never mutated", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		prev := seedRuntimeRelease(t, s, runtimeManifest(true), "web", []state.Binding{
			{App: "web", Role: "web", Name: "demo-test-web-1", ServiceID: "svc-u1", Unit: 1},
			{App: "web", Role: "web", Name: "demo-test-web-2", ServiceID: "svc-u2", Unit: 2},
			{App: "web", Role: "web", Name: "demo-test-web-3", ServiceID: "svc-u3", Unit: 3},
		})
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "multi-paused-u2", ActorID: "admin", Kind: "restart", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}

		synctest.Test(t, func(t *testing.T) {
			u1 := newRuntimeConvergeFake("svc-u1", "demo-test-web-1", labelledGlobalSpec("demo-test-web-1", "web", prev.ID))
			u1.serviceStatus = &engine.ServiceStatus{DesiredTasks: 1}
			u1.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
				u1.mu.Lock()
				defer u1.mu.Unlock()
				u1.writes++
				u1.version++
				u1.spec = append(json.RawMessage(nil), spec...)
				u1.mutated = true
				u1.tasks = []engine.ServiceTask{convergeTask("t-u1", "svc-u1", op.ID, "running", "running", 0, "n1")}
				u1.health["c-t-u1"] = "healthy"
				return nil
			}

			u2 := newRuntimeConvergeFake("svc-u2", "demo-test-web-2", labelledGlobalSpec("demo-test-web-2", "web", prev.ID))
			u2.serviceStatus = &engine.ServiceStatus{DesiredTasks: 1}
			u2.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
				u2.mu.Lock()
				defer u2.mu.Unlock()
				u2.writes++
				u2.version++
				u2.spec = append(json.RawMessage(nil), spec...)
				u2.mutated = true
				u2.updateStatus = engine.UpdateStatus{State: "paused"}
				u2.tasks = []engine.ServiceTask{convergeTask("t-u2", "svc-u2", op.ID, "running", "running", 0, "n2")}
				u2.health["c-t-u2"] = "healthy"
				return nil
			}

			u3 := newRuntimeConvergeFake("svc-u3", "demo-test-web-3", labelledGlobalSpec("demo-test-web-3", "web", prev.ID))
			u3.serviceStatus = &engine.ServiceStatus{DesiredTasks: 1}

			eng := newMultiUnitGlobalFake(u1, u2, u3)
			c := &Controller{Store: s, Engine: eng, Hosts: hostOf(eng), Environment: "test"}
			out := c.runOperation(t.Context(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
			if len(eng.inspects) < 3 || !slices.Equal(eng.inspects[:3], []string{"demo-test-web-1", "demo-test-web-2", "demo-test-web-3"}) {
				t.Errorf("preflight order = %v, want all three names before mutation", eng.inspects)
			}
			if len(eng.order) != 2 || eng.order[0] != "svc-u1" || eng.order[1] != "svc-u2" {
				t.Errorf("mutation order = %v, want [svc-u1 svc-u2] (unit 3 must not mutate)", eng.order)
			}
			if out.State != "recovery_required" || out.Public.Category().Code() != reason.ServiceUpdateRecovery {
				t.Errorf("multi-unit restart = state:%q cat:%q, want recovery_required / %q", out.State, out.Public.Category().Code(), reason.ServiceUpdateRecovery)
			}
			if u3.writes != 0 {
				t.Errorf("unit 3 writes = %d, want 0", u3.writes)
			}
			intents, err := s.Intents(ctx, op.ID)
			if err != nil || len(intents) != 2 {
				t.Fatalf("intent count = %d, err=%v; want 2", len(intents), err)
			}
			if intents[0].Ordinal != 1 || intents[0].Phase != "verified" || intents[1].Ordinal != 2 || intents[1].Phase != "issued" {
				t.Fatalf("intents = [%d:%s, %d:%s], want [1:verified, 2:issued]",
					intents[0].Ordinal, intents[0].Phase, intents[1].Ordinal, intents[1].Phase)
			}
		})
	})
}

func assertRuntimeLogLine(t *testing.T, buf *bytes.Buffer, opID, wantPhase, wantCategory, forbidden string) {
	t.Helper()
	raw := buf.String()
	if forbidden != "" && strings.Contains(raw, forbidden) {
		t.Fatalf("slog output leaked raw manager text %q: %s", forbidden, raw)
	}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		if entry["msg"] != "service operation requires recovery" {
			continue
		}
		if entry["operation_id"] != opID || entry["phase"] != wantPhase || entry["error_category"] != wantCategory {
			t.Fatalf("recovery log = %+v, want operation_id=%q phase=%q error_category=%q", entry, opID, wantPhase, wantCategory)
		}
		return
	}
	t.Fatalf("missing recovery log entry for op %q in:\n%s", opID, raw)
}

func TestRuntimeConvergenceKeepsTypedRecoveryCategories(t *testing.T) {
	const rawManagerText = "RAW_MANAGER_SECRET_KZXW_DO_NOT_LEAK"
	one := 1

	t.Run("operation-level runtime recovery rows", func(t *testing.T) {
		type rowCase struct {
			name       string
			kind       string
			replicas   *int
			setup      func(f *runtimeConvergeFake, opID, prevID string)
			wantCode   reason.Code
			wantText   string
			wantPhase  string
			wantLogCat string
		}
		rows := []rowCase{
			{
				name: "health unreadable at expiry",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, _ string) {
					f.updateStatus = engine.UpdateStatus{State: "completed"}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
					f.healthErr = errors.New(rawManagerText)
				},
				wantCode:   reason.ServiceHealthRecovery,
				wantText:   "service health requires recovery",
				wantPhase:  "health",
				wantLogCat: "deadline_exceeded",
			},
			{
				name: "completion pause before healthy coverage",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, _ string) {
					f.updateStatus = engine.UpdateStatus{State: "paused", Message: rawManagerText}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
					f.health["c-t-new"] = "starting"
				},
				wantCode:   reason.ServiceUpdateRecovery,
				wantText:   "service update requires recovery",
				wantPhase:  "completion",
				wantLogCat: "native_update_incomplete",
			},
			{
				name: "health expiry",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, _ string) {
					f.updateStatus = engine.UpdateStatus{State: "updating", Message: rawManagerText}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
					f.health["c-t-new"] = "starting"
				},
				wantCode:   reason.ServiceHealthRecovery,
				wantText:   "service health requires recovery",
				wantPhase:  "health",
				wantLogCat: "deadline_exceeded",
			},
			{
				name:     "drain expiry on count-only surplus",
				kind:     "scale",
				replicas: &one,
				setup: func(f *runtimeConvergeFake, _, prevID string) {
					f.updateStatus = engine.UpdateStatus{Message: rawManagerText}
					f.tasks = []engine.ServiceTask{
						convergeTask("t-1", "svc-1", prevID, "running", "running", 1, "n1"),
						convergeTask("t-2", "svc-1", prevID, "remove", "running", 2, "n1"),
					}
					f.health["c-t-1"] = "healthy"
				},
				wantCode:   reason.ServiceDrainRecovery,
				wantText:   "service drain requires recovery",
				wantPhase:  "drain",
				wantLogCat: "deadline_exceeded",
			},
			{
				name: "drain expiry on replacement predecessor",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, prevID string) {
					f.updateStatus = engine.UpdateStatus{State: "completed", Message: rawManagerText}
					f.tasks = []engine.ServiceTask{
						convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1"),
						convergeTask("t-old", "svc-1", prevID, "shutdown", "running", 1, "n1"),
					}
					f.health["c-t-new"] = "healthy"
				},
				wantCode:   reason.ServiceDrainRecovery,
				wantText:   "service drain requires recovery",
				wantPhase:  "drain",
				wantLogCat: "deadline_exceeded",
			},
			{
				name: "completion paused",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, _ string) {
					f.updateStatus = engine.UpdateStatus{State: "paused", Message: rawManagerText}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
					f.health["c-t-new"] = "healthy"
				},
				wantCode:   reason.ServiceUpdateRecovery,
				wantText:   "service update requires recovery",
				wantPhase:  "completion",
				wantLogCat: "native_update_incomplete",
			},
			{
				name: "completion unavailable status",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, _ string) {
					f.updateStatus = engine.UpdateStatus{Message: rawManagerText}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
					f.health["c-t-new"] = "healthy"
				},
				wantCode:   reason.ServiceUpdateRecovery,
				wantText:   "service update requires recovery",
				wantPhase:  "completion",
				wantLogCat: "deadline_exceeded",
			},
			{
				name: "completion deadline while updating",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, _ string) {
					f.updateStatus = engine.UpdateStatus{State: "updating", Message: rawManagerText}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
					f.health["c-t-new"] = "healthy"
				},
				wantCode:   reason.ServiceUpdateRecovery,
				wantText:   "service update requires recovery",
				wantPhase:  "completion",
				wantLogCat: "deadline_exceeded",
			},
			{
				name: "update uncertain",
				kind: "restart",
				setup: func(f *runtimeConvergeFake, _, _ string) {
					f.onUpdate = func(context.Context, string, uint64, json.RawMessage) error {
						return errors.New(rawManagerText)
					}
				},
				wantCode:   reason.ServiceUpdateRecovery,
				wantText:   "service update requires recovery",
				wantPhase:  "update",
				wantLogCat: "outcome_uncertain",
			},
		}

		for _, native := range []string{"rollback_paused", "rollback_started", "rollback_completed"} {
			rows = append(rows, rowCase{
				name: "completion " + native,
				kind: "restart",
				setup: func(f *runtimeConvergeFake, opID, _ string) {
					f.updateStatus = engine.UpdateStatus{State: native, Message: rawManagerText}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", opID, "running", "running", 1, "n1")}
					f.health["c-t-new"] = "healthy"
				},
				wantCode:   reason.ServiceUpdateRecovery,
				wantText:   "service update requires recovery",
				wantPhase:  "completion",
				wantLogCat: "native_update_incomplete",
			})
		}
		for _, tc := range rows {
			t.Run(tc.name, func(t *testing.T) {
				s := openDurableStore(t)
				ctx := context.Background()
				prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
					{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
				})
				op, _, err := s.Admit(ctx, state.Admission{
					RequestID:     "rt-cat-" + tc.name,
					ActorID:       "admin",
					Kind:          tc.kind,
					App:           "web",
					PublicRequest: json.RawMessage(`{}`),
				})
				if err != nil {
					t.Fatal(err)
				}

				initReplicas := 1
				if tc.kind == "scale" {
					initReplicas = 2
				}
				var logBuf bytes.Buffer
				synctest.Test(t, func(t *testing.T) {
					f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, initReplicas))
					f.live.Store(false)
					f.onUpdate = func(_ context.Context, id string, version uint64, spec json.RawMessage) error {
						f.mu.Lock()
						defer f.mu.Unlock()
						if id != f.id || version != f.version {
							return engine.ErrServiceVersionConflict
						}
						f.writes++
						f.version++
						f.spec = append(json.RawMessage(nil), spec...)
						f.mutated = true
						tc.setup(f, op.ID, prev.ID)
						return nil
					}
					if tc.name == "update uncertain" {
						tc.setup(f, op.ID, prev.ID)
					}
					c := &Controller{
						Store:       s,
						Engine:      f,
						Hosts:       hostOf(f),
						Environment: "test",
						Log:         slog.New(slog.NewJSONHandler(&logBuf, nil)),
					}
					runCtx := logctx.With(t.Context(), c.OperationLogger(op))
					out := c.runOperation(runCtx, op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{
						Kind:     tc.kind,
						App:      "web",
						Replicas: tc.replicas,
					}})
					if out.State != "recovery_required" {
						t.Fatalf("out.State = %q, want recovery_required", out.State)
					}
					if out.Public.Category().Code() != tc.wantCode || out.Public.Category().Text() != tc.wantText {
						t.Errorf("out.Public.Category = (%q, %q), want (%q, %q)",
							out.Public.Category().Code(), out.Public.Category().Text(), tc.wantCode, tc.wantText)
					}
					if !out.Public.Reason().IsZero() {
						t.Fatalf("unexpected explanation on runtime recovery outcome: %q", out.Public.Reason().Text())
					}
					if err := c.finish(ctx, op, out, target{}); err != nil {
						t.Fatal(err)
					}
					stored, err := s.Operation(ctx, op.ID)
					if err != nil {
						t.Fatal(err)
					}
					cat, exp := OperationMessages(stored)
					if stored.State != "recovery_required" || cat != tc.wantText || exp != "" {
						t.Errorf("stored = state:%q projected=(%q, %q), want recovery_required / (%q, \"\")", stored.State, cat, exp, tc.wantText)
					}
					if strings.Contains(cat, rawManagerText) || strings.Contains(exp, rawManagerText) {
						t.Fatalf("projected text leaked raw manager text: (%q, %q)", cat, exp)
					}
					active, err := s.Active(ctx)
					if err != nil || active.ID != op.ID || active.State != "recovery_required" {
						t.Fatalf("lock = (%+v, %v), want active recovery_required op %q", active, err, op.ID)
					}
					assertRuntimeLogLine(t, &logBuf, op.ID, tc.wantPhase, tc.wantLogCat, rawManagerText)
				})
			})
		}

		t.Run("journal failure on verified mark", func(t *testing.T) {
			dir := t.TempDir()
			s := openStoreAt(t, dir)
			failureProbeSQL(t, dir, `CREATE TRIGGER refuse_verified BEFORE UPDATE OF phase ON intents WHEN NEW.phase='verified' BEGIN SELECT RAISE(ABORT, 'RAW_MANAGER_SECRET_KZXW_DO_NOT_LEAK'); END`)
			ctx := context.Background()
			prev := seedRuntimeRelease(t, s, runtimeManifest(false), "web", []state.Binding{
				{App: "web", Role: "web", Name: "demo-test-web", ServiceID: "svc-1", Unit: 1},
			})
			op, _, err := s.Admit(ctx, state.Admission{
				RequestID:     "rt-cat-journal",
				ActorID:       "admin",
				Kind:          "restart",
				App:           "web",
				PublicRequest: json.RawMessage(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			var logBuf bytes.Buffer
			synctest.Test(t, func(t *testing.T) {
				f := newRuntimeConvergeFake("svc-1", "demo-test-web", labelledReplicatedSpec("demo-test-web", prev.ID, 1))
				f.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
					f.mu.Lock()
					defer f.mu.Unlock()
					f.writes++
					f.version++
					f.spec = append(json.RawMessage(nil), spec...)
					f.mutated = true
					f.updateStatus = engine.UpdateStatus{State: "completed"}
					f.tasks = []engine.ServiceTask{convergeTask("t-new", "svc-1", op.ID, "running", "running", 1, "n1")}
					f.health["c-t-new"] = "healthy"
					return nil
				}
				c := &Controller{
					Store:       s,
					Engine:      f,
					Hosts:       hostOf(f),
					Environment: "test",
					Log:         slog.New(slog.NewJSONHandler(&logBuf, nil)),
				}
				runCtx := logctx.With(t.Context(), c.OperationLogger(op))
				out := c.runOperation(runCtx, op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
				if out.State != "recovery_required" || out.Public.Category().Code() != reason.ServiceJournalRecovery || out.Public.Category().Text() != "service journal requires recovery" {
					t.Fatalf("journal failure = state:%q cat:(%q, %q), want recovery_required / ServiceJournalRecovery",
						out.State, out.Public.Category().Code(), out.Public.Category().Text())
				}
				if !out.Public.Reason().IsZero() {
					t.Fatalf("unexpected explanation: %q", out.Public.Reason().Text())
				}
				if err := c.finish(ctx, op, out, target{}); err != nil {
					t.Fatal(err)
				}
				stored, err := s.Operation(ctx, op.ID)
				if err != nil || stored.State != "recovery_required" || stored.Public.Category().Code() != reason.ServiceJournalRecovery {
					t.Fatalf("stored journal recovery = %+v, err=%v", stored, err)
				}
				cat, exp := OperationMessages(stored)
				if cat != "service journal requires recovery" || exp != "" {
					t.Fatalf("journal projection = (%q, %q)", cat, exp)
				}
				active, err := s.Active(ctx)
				if err != nil || active.ID != op.ID || active.State != "recovery_required" {
					t.Fatalf("lock = (%+v, %v), want active journal recovery", active, err)
				}
			})
			assertRuntimeLogLine(t, &logBuf, op.ID, "journal", "state_write_failed", rawManagerText)
		})
	})
}
