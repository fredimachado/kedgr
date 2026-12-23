package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type journalFake struct {
	fail  bool
	saved []state.Intent
}

func (j *journalFake) RecordIntent(_ context.Context, _ string, i state.Intent) error {
	if j.fail {
		return errors.New("disk failed")
	}
	j.saved = append(j.saved, i)
	return nil
}
func (j *journalFake) MarkStep(context.Context, string, int, string, json.RawMessage, ...state.Event) error {
	return nil
}

type mutationFake struct {
	creates       int
	updateVersion uint64
	live          engine.ServiceSnapshot
	inspectErr    error
	tasks         []engine.ServiceTask
}

func (m *mutationFake) InspectService(context.Context, string) (engine.ServiceSnapshot, error) {
	return m.live, m.inspectErr
}
func (m *mutationFake) CreateService(context.Context, json.RawMessage, *engine.RegistryAuth) (string, error) {
	m.creates++
	return "id", nil
}
func (m *mutationFake) UpdateService(_ context.Context, _ string, version uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	m.updateVersion = version
	m.live.Spec = spec
	m.live.UpdateStatus.State = "completed"
	return nil
}
func (m *mutationFake) DeleteService(context.Context, string) error { return nil }
func TestJournalFailurePreventsCreate(t *testing.T) {
	j := &journalFake{fail: true}
	m := &mutationFake{}
	err := applyIntent(context.Background(), j, m, "op", state.Intent{Kind: "create", Name: "svc", Desired: json.RawMessage(`{"Name":"svc"}`)}, nil)
	if err == nil || m.creates != 0 {
		t.Fatalf("journal error %v, creates %d", err, m.creates)
	}
}

func TestUpdateRejectsForeignDriftAfterJournal(t *testing.T) {
	j := &journalFake{}
	m := &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 4, Spec: json.RawMessage(`{"Name":"changed"}`)}}
	err := applyIntent(context.Background(), j, m, "op", state.Intent{Kind: "update", Name: "svc", ServiceID: "id", Before: json.RawMessage(`{"Name":"svc"}`), Desired: json.RawMessage(`{"Name":"new"}`)}, nil)
	if err == nil || len(j.saved) != 1 {
		t.Fatalf("drift error %v, intents %d", err, len(j.saved))
	}
}

func TestCompensationRefusesForeignCreate(t *testing.T) {
	m := &mutationFake{live: engine.ServiceSnapshot{ID: "other", Spec: json.RawMessage(`{"Name":"other"}`)}}
	err := compensate(context.Background(), m, state.Intent{Kind: "create", Name: "svc", Desired: json.RawMessage(`{"Name":"owned"}`)}, nil)
	if err == nil {
		t.Fatal("foreign service accepted")
	}
}

func TestNewServiceUsesStartFirstAndPinnedImage(t *testing.T) {
	one := 1
	r := manifest.Role{Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}
	b, err := serviceSpec("env", "proj", "app", "web", (&manifest.Manifest{Project: "proj"}).ServiceName("env", "app", "web"), "operation", "network", "registry/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", func(v string) string { return (&manifest.Manifest{Project: "proj"}).VolumeName("env", v) }, nil, r, manifest.Anywhere{}, "start-first", "10s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	update := v["UpdateConfig"].(map[string]any)
	if update["Order"] != "start-first" {
		t.Fatalf("update config: %s", b)
	}
}

type healthFake struct {
	tasks  []engine.ServiceTask
	status string
}

func (h healthFake) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return h.tasks, nil
}
func (h healthFake) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return h.InspectContainerHealth(ctx, t.ContainerID)
}

func (h healthFake) InspectContainerHealth(context.Context, string) (string, error) {
	return h.status, nil
}
func TestHealthRejectsStartingContainer(t *testing.T) {
	e := healthFake{tasks: []engine.ServiceTask{{ID: "t", ServiceID: "s", ContainerID: "c", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": "op"}}}, status: "starting"}
	if convergenceError(newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{uptime: 0}, rolloutTiming{}).Converge(context.Background(), replicaReader(e, "s", "op", 1)).state) == nil {
		t.Fatal("starting task counted healthy")
	}
}

func TestHealthRejectsOldGeneration(t *testing.T) {
	e := healthFake{tasks: []engine.ServiceTask{{ID: "t", ServiceID: "s", ContainerID: "c", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": "old"}}}, status: "healthy"}
	if convergenceError(newRolloutWatch(replicaGoal(t, "s", "new", 1), startBudget{uptime: 0}, rolloutTiming{}).Converge(context.Background(), replicaReader(e, "s", "new", 1)).state) == nil {
		t.Fatal("old task counted healthy")
	}
}

type observedHealthFake struct {
	healthFake
	taskReads int
}

func (h *observedHealthFake) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	h.taskReads++
	return h.healthFake.ServiceTasks(ctx, id)
}

func TestHealthWaitHonorsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		e := &observedHealthFake{}
		_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{}, rolloutTiming{}).wait(ctx, replicaReader(e, "s", "op", 1))
		if err == nil || err.Error() != "service health deadline exceeded" {
			t.Fatalf("health wait error: %v", err)
		}
		if e.taskReads == 0 {
			t.Fatal("health wait never read tasks")
		}
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Fatalf("health wait ended after %v, want 3s", elapsed)
		}
	})
}

func TestCreatedSpecRejectsHostPrivileges(t *testing.T) {
	desired := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"x","Labels":{"kedgr.operation":"op"}}}}`)
	live := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"x","Labels":{"kedgr.operation":"op"},"Privileges":{"CredentialSpec":{"File":"evil"}}}}}`)
	if matchesStoredSpec(desired, live) {
		t.Fatal("host privilege accepted")
	}
}

func TestCreatedSpecAcceptsEngineDefaults(t *testing.T) {
	d := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"x"}}}`)
	l := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"x","Isolation":"default"},"Runtime":"container","ForceUpdate":0}}`)
	if !matchesStoredSpec(d, l) {
		t.Fatal("engine defaults differ")
	}
}

func TestServiceSpecUsesNamedVolumesAndResourceLimits(t *testing.T) {
	one := 1
	r := manifest.Role{Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}, Volumes: []string{"data:/data:ro"}, Resources: &manifest.Resources{CPU: "0.5", Memory: "64MiB"}, Port: 8080}
	b, err := serviceSpec("env", "proj", "app", "web", (&manifest.Manifest{Project: "proj"}).ServiceName("env", "app", "web"), "op", "network", "image", func(v string) string { return (&manifest.Manifest{Project: "proj"}).VolumeName("env", v) }, nil, r, manifest.Anywhere{}, "start-first", "10s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err = json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	task := spec["TaskTemplate"].(map[string]any)
	container := task["ContainerSpec"].(map[string]any)
	mount := container["Mounts"].([]any)[0].(map[string]any)
	if mount["Type"] != "volume" || mount["ReadOnly"] != true {
		t.Fatalf("mount: %v", mount)
	}
	limits := task["Resources"].(map[string]any)["Limits"].(map[string]any)
	if limits["NanoCPUs"] != float64(500000000) || limits["MemoryBytes"] != float64(67108864) {
		t.Fatalf("limits: %v", limits)
	}
}

func TestServiceSpecInheritsImageHealth(t *testing.T) {
	b, err := serviceSpec("env", "proj", "app", "web", (&manifest.Manifest{Project: "proj"}).ServiceName("env", "app", "web"), "op", "network", "image", func(v string) string { return (&manifest.Manifest{Project: "proj"}).VolumeName("env", v) }, nil, manifest.Role{}, manifest.Anywhere{}, "start-first", "10s", json.RawMessage(`{"Test":["CMD","true"],"Interval":1000000000}`), "")
	if err != nil || !strings.Contains(string(b), `"Healthcheck"`) {
		t.Fatalf("image health: %s %v", b, err)
	}
}

func TestCreateRoleJournalsAndVerifiesHealthyGeneration(t *testing.T) {
	desired := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"x","Labels":{"kedgr.operation":"op"}}}}`)
	m := &mutationFake{live: engine.ServiceSnapshot{ID: "id", Spec: desired}, tasks: []engine.ServiceTask{{ServiceID: "id", ContainerID: "container", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": "op"}}}}
	j := &journalFake{}
	id, err := createRole(context.Background(), j, m, "op", state.Intent{Kind: "create", Name: "svc", Generation: "op", Desired: desired}, nil, 1, startBudget{limit: 3}, rolloutTiming{})
	if err != nil || id != "id" || len(j.saved) != 1 || m.creates != 1 {
		t.Fatalf("id=%q err=%v intents=%d creates=%d", id, err, len(j.saved), m.creates)
	}
}

func (m *mutationFake) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return m.tasks, nil
}
func (m *mutationFake) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return m.InspectContainerHealth(ctx, t.ContainerID)
}

func (m *mutationFake) InspectContainerHealth(context.Context, string) (string, error) {
	return "healthy", nil
}

func TestSpecComparisonDetectsLargeIntegerDrift(t *testing.T) {
	if sameSpec(json.RawMessage(`{"value":9007199254740992}`), json.RawMessage(`{"value":9007199254740993}`)) {
		t.Fatal("integer drift hidden")
	}
}

func TestAdoptionRefusesAHostMount(t *testing.T) {
	live := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"old","Mounts":[{"Type":"bind","Source":"/","Target":"/host"}]},"Networks":[{"Target":"net"}]},"Mode":{"Replicated":{"Replicas":1}}}`)
	if err := adoptableService(live, "net"); err == nil {
		t.Fatal("host bind accepted")
	}
}

func TestUpdateRoleUsesCurrentVersion(t *testing.T) {
	before := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"old","Labels":{"kedgr.operation":"prev"}}}}`)
	desired := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"new","Labels":{"kedgr.operation":"op"}}}}`)
	m := &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 9, Spec: before}, tasks: []engine.ServiceTask{{ServiceID: "id", ContainerID: "c", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": "op"}}}}
	j := &journalFake{}
	err := updateRole(context.Background(), j, m, "op", state.Intent{Kind: "update", Name: "svc", ServiceID: "id", Generation: "op", Before: before, Desired: desired}, nil, 1, startBudget{limit: 3}, rolloutTiming{})
	if err != nil || m.updateVersion != 9 {
		t.Fatalf("update version %d: %v", m.updateVersion, err)
	}
}

type handUpdateFake struct {
	mutationFake
	events            chan engine.Event
	matchEvent        func(engine.Event) bool
	completeOnInspect bool
	firstWriteErr     error
	writeVersions     []uint64
}

func (f *handUpdateFake) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	f.matchEvent = match
	return f.events, func() { f.matchEvent = nil }
}

func (f *handUpdateFake) EventsLive() bool { return true }

func (f *handUpdateFake) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	live, err := f.mutationFake.InspectService(ctx, name)
	if f.completeOnInspect {
		f.completeOnInspect = false
		f.completeHandUpdate()
	}
	return live, err
}

func (f *handUpdateFake) completeHandUpdate() {
	f.live.UpdateStatus.State = "completed"
	f.live.Version++
	ev := engine.Event{Type: "service", ID: f.live.ID}
	if f.matchEvent != nil && f.matchEvent(ev) {
		f.events <- ev
	}
}

func (f *handUpdateFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	f.writeVersions = append(f.writeVersions, version)
	if len(f.writeVersions) == 1 && f.firstWriteErr != nil {
		f.live.UpdateStatus.State = "updating"
		f.live.Version++
		return f.firstWriteErr
	}
	if f.live.UpdateStatus.State == "updating" {
		// Swarm commits completion between the deploy's inspect and write.
		f.live.UpdateStatus.State = "completed"
		f.live.Version++
	}
	if version != f.live.Version {
		return &engine.StatusError{Code: 500}
	}
	return f.mutationFake.UpdateService(ctx, id, version, spec, auth)
}

func handUpdateFixture() (*handUpdateFake, state.Intent) {
	before := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":2}}}`)
	desired := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}}}`)
	return &handUpdateFake{
		mutationFake: mutationFake{
			live:  engine.ServiceSnapshot{ID: "id", Version: 9, Spec: before, UpdateStatus: engine.UpdateStatus{State: "updating"}},
			tasks: []engine.ServiceTask{{ServiceID: "id", ContainerID: "c", State: "running", DesiredState: "running", Slot: 2, Labels: map[string]string{"kedgr.operation": "op"}}},
		},
		events: make(chan engine.Event, 1),
	}, state.Intent{Kind: "update", Name: "svc", ServiceID: "id", Generation: "op", Before: before, Desired: desired}
}

func TestDeployWaitsForHandUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, intent := handUpdateFixture()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- updateRole(ctx, &journalFake{}, f, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
		}()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("deploy returned before Swarm completed the hand update: %v", err)
		default:
		}
		f.completeHandUpdate()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil || f.updateVersion != 10 || !sameSpec(f.live.Spec, intent.Desired) {
				t.Fatalf("deploy after hand update: version=%d spec=%s err=%v", f.updateVersion, f.live.Spec, err)
			}
		default:
			t.Fatal("deploy did not finish on the Swarm completion event")
		}
	})
}

func TestDeployCatchesHandUpdateCompletionAfterFirstInspect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, intent := handUpdateFixture()
		f.completeOnInspect = true
		start := time.Now()
		timing := rolloutTiming{cutoff: start.Add(time.Second)}
		err := updateRole(t.Context(), &journalFake{}, f, "op", intent, nil, 1, startBudget{}, timing)
		if elapsed := time.Since(start); err != nil || elapsed != 0 || f.updateVersion != 10 {
			t.Fatalf("deploy after first inspect: elapsed=%v version=%d error=%v, want immediate success at version 10", elapsed, f.updateVersion, err)
		}
	})
}

func TestDeployRetriesOnlyConfirmedStaleWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refusal error
		retry   bool
	}{
		{"out of sequence", engine.ErrServiceVersionConflict, true},
		{"unknown server failure", &engine.StatusError{Code: 500}, false},
		{"no response", errors.New("connection lost"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, intent := handUpdateFixture()
				f.live.UpdateStatus.State = ""
				f.firstWriteErr = tc.refusal
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				timing := rolloutTiming{cutoff: start.Add(time.Second)}
				done := make(chan error, 1)
				go func() {
					done <- updateRole(ctx, &journalFake{}, f, "op", intent, nil, 1, startBudget{}, timing)
				}()
				synctest.Wait()
				if len(f.writeVersions) != 1 || f.writeVersions[0] != 9 {
					t.Fatalf("writes before the hand update settled = %v, want [9]", f.writeVersions)
				}
				f.completeHandUpdate()
				if !tc.retry {
					<-time.After(unansweredUpdateWait)
				}
				synctest.Wait()
				select {
				case err := <-done:
					if tc.retry {
						if !slices.Equal(f.writeVersions, []uint64{9, 11}) || err != nil || !time.Now().Equal(start) {
							t.Fatalf("confirmed conflict: writes=%v error=%v elapsed=%v, want [9 11], success and no delay", f.writeVersions, err, time.Since(start))
						}
					} else if len(f.writeVersions) != 1 || !errors.Is(err, errServiceUpdateUncertain) {
						t.Fatalf("ambiguous write: writes=%v error=%v, want [9] and uncertain outcome", f.writeVersions, err)
					}
				default:
					t.Fatal("deploy still waiting after the Swarm completion event")
				}
			})
		})
	}
}

// appliedUpdateFake applies each update and then answers with err.
type appliedUpdateFake struct {
	mutationFake
	err  error
	sent int
}

func (f *appliedUpdateFake) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	f.sent++
	if err := f.mutationFake.UpdateService(ctx, id, version, spec, auth); err != nil {
		return err
	}
	return f.err
}

func TestDeployAcceptsAnUpdateAppliedBeforeItsError(t *testing.T) {
	for name, answer := range map[string]error{"server error": &engine.StatusError{Code: 500}, "no answer": errors.New("connection lost"), "out of sequence": outOfSequence()} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				hand, intent := handUpdateFixture()
				hand.live.UpdateStatus.State = "completed"
				f := &appliedUpdateFake{mutationFake: hand.mutationFake, err: answer}
				start := time.Now()
				err := updateRole(t.Context(), &journalFake{}, f, "op", intent, nil, 1, startBudget{}, rolloutTiming{cutoff: start.Add(time.Minute)})
				if elapsed := time.Since(start); err != nil || elapsed != 0 || f.updateVersion != 9 || f.sent != 1 {
					t.Fatalf("applied update: elapsed=%v version=%d sent=%d error=%v, want immediate success with one update at version 9", elapsed, f.updateVersion, f.sent, err)
				}
			})
		})
	}
}

func TestDeployNamesUnsettledHandUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, intent := handUpdateFixture()
		cutoff := time.Now().Add(time.Minute)
		err := updateRole(t.Context(), &journalFake{}, f, "op", intent, nil, 1, startBudget{}, rolloutTiming{cutoff: cutoff})
		var before beforeServiceMutation
		const want = "deploy deadline exceeded before the previous service update settled"
		if got := rolloutFallback(err); got.Code() != reason.RolloutPreviousUpdateUnsettled || got.Text() != want || !errors.As(err, &before) || f.updateVersion != 0 {
			t.Fatalf("reason=%+v err=%v update version=%d, want %q before mutation", got, err, f.updateVersion, want)
		}
	})
}

func TestDeployNamesUnconfirmedServiceUpdate(t *testing.T) {
	f, intent := handUpdateFixture()
	f.live.UpdateStatus.State = "completed"
	f.live.Version++
	failing := &uncertainUpdateFake{f.mutationFake}
	var err error
	synctest.Test(t, func(t *testing.T) {
		err = updateRole(t.Context(), &journalFake{}, failing, "op", intent, nil, 1, startBudget{}, rolloutTiming{})
	})
	const want = "service update outcome is uncertain"
	if got := rolloutFallback(err); got.Code() != reason.RolloutServiceUpdateUncertain || got.Text() != want {
		t.Fatalf("reason=%+v err=%v, want %q", got, err, want)
	}
}

func TestDrainWaitsForRetiringTask(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		e := &observedHealthFake{healthFake: healthFake{tasks: []engine.ServiceTask{{ServiceID: "s", State: "running", Labels: map[string]string{"kedgr.operation": "old"}}}}}
		err := func() error {
			_, err := newRolloutWatch(replicaGoal(t, "s", "new", 0), startBudget{}, rolloutTiming{}).wait(ctx, replicaReader(e, "s", "new", 0))
			return err
		}()
		if err == nil || err.Error() != "service drain deadline exceeded" {
			t.Fatalf("drain wait error: %v", err)
		}
		if e.taskReads == 0 {
			t.Fatal("drain wait never read tasks")
		}
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Fatalf("drain wait ended after %v, want 3s", elapsed)
		}
	})
}

func TestRejectsInheritedCapabilities(t *testing.T) {
	raw := json.RawMessage(`{"TaskTemplate":{"Runtime":"container","ContainerSpec":{"CapabilityAdd":["SYS_ADMIN"]}}}`)
	if validateInheritedRuntime(raw) == nil {
		t.Fatal("host capabilities accepted")
	}
}

func TestUpdateHasTasks(t *testing.T) {
	tests := []struct {
		name, before string
		want         bool
	}{
		{"stopped at zero replicas", `{"Mode":{"Replicated":{"Replicas":0}}}`, false},
		{"running replicas", `{"Mode":{"Replicated":{"Replicas":1}}}`, true},
		{"negative replicas", `{"Mode":{"Replicated":{"Replicas":-1}}}`, true},
		{"no mode", `{"Name":"x"}`, true},
		{"global mode", `{"Mode":{"Global":{}}}`, true},
		{"unreadable spec", `not json`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := updateHasTasks(json.RawMessage(tt.before)); got != tt.want {
				t.Fatalf("updateHasTasks(%s) = %v, want %v", tt.before, got, tt.want)
			}
		})
	}
}

func TestRolloutStartsGiveAPausingUpdateOneStart(t *testing.T) {
	const (
		twoReplicas  = `{"Mode":{"Replicated":{"Replicas":2}}}`
		zeroReplicas = `{"Mode":{"Replicated":{"Replicas":0}}}`
		globalMode   = `{"Mode":{"Global":{}}}`
		pausing      = `{"UpdateConfig":{"FailureAction":"pause"}}`
		continuing   = `{"UpdateConfig":{"FailureAction":"continue"}}`
		noConfig     = `{"Name":"svc"}`
	)
	tests := []struct {
		name            string
		kind            string
		before, desired string
		wantLimit       int
	}{
		{"replicated update pausing", "update", twoReplicas, pausing, 1},
		{"global update pausing", "update", globalMode, pausing, 1},
		{"zero-replica update pausing", "update", zeroReplicas, pausing, 3},
		{"create pausing", "create", "", pausing, 3},
		{"replicated update continue", "update", twoReplicas, continuing, 3},
		{"replicated update no UpdateConfig", "update", twoReplicas, noConfig, 3},
		{"replicated update invalid JSON", "update", twoReplicas, `not json`, 3},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uptime := time.Duration(i+1) * time.Second
			intent := state.Intent{
				Kind:    tt.kind,
				Before:  json.RawMessage(tt.before),
				Desired: json.RawMessage(tt.desired),
				Uptime:  uptime,
			}
			got := rolloutStarts(intent, 3)
			if got.limit != tt.wantLimit || got.uptime != uptime {
				t.Fatalf("rolloutStarts() = %+v, want limit=%d uptime=%v", got, tt.wantLimit, uptime)
			}
		})
	}
}

func TestAdoptedHealthRequiresPinnedTaskImage(t *testing.T) {
	e := healthFake{tasks: []engine.ServiceTask{{ServiceID: "s", ContainerID: "c", State: "running", DesiredState: "running", Slot: 1, Image: "repo@sha256:old"}}, status: "healthy"}
	if convergenceError(newRolloutWatch(pinnedReplicaGoal(t, "s", "repo@sha256:new", 1), startBudget{}, rolloutTiming{}).Converge(context.Background(), replicaReader(e, "s", "", 1)).state) == nil {
		t.Fatal("wrong predecessor image accepted")
	}
}

func TestRuntimeValidationRejectsUnknownSecuritySettings(t *testing.T) {
	for _, raw := range []string{`{"TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"bind","Source":"/","Target":"/host"}]}}}`, `{"TaskTemplate":{"ContainerSpec":{"UnexpectedHostAccess":true}}}`} {
		if validateInheritedRuntime(json.RawMessage(raw)) == nil {
			t.Fatalf("unsafe runtime accepted: %s", raw)
		}
	}
}

// seqHealth is a healthReader whose task list changes with every poll, like a Swarm that keeps replacing a failing task and
// forgets the oldest ones.
type seqHealth struct {
	mu    sync.Mutex
	polls int
	step  func(poll int) []engine.ServiceTask
}

func (s *seqHealth) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.polls++
	return s.step(s.polls), nil
}
func (s *seqHealth) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return s.InspectContainerHealth(ctx, t.ContainerID)
}

func (s *seqHealth) InspectContainerHealth(context.Context, string) (string, error) {
	return "healthy", nil
}

func failedTask(id, state, generation string) engine.ServiceTask {
	return engine.ServiceTask{ID: id, ServiceID: "s", State: state, DesiredState: "shutdown", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}}
}

// onService returns the tasks as tasks of the service with the given ID.
func onService(id string, tasks ...engine.ServiceTask) []engine.ServiceTask {
	for i := range tasks {
		tasks[i].ServiceID = id
	}
	return tasks
}

func runningTask(id, generation string) engine.ServiceTask {
	return engine.ServiceTask{ID: id, ServiceID: "s", ContainerID: "c-" + id, State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": generation}}
}

type rolloutObservationAt struct {
	at    time.Time
	polls int32
	ended bool
	err   error
}

func observeRolloutAfter(e *monitorHealth, done <-chan error, at <-chan time.Time) rolloutObservationAt {
	<-at
	state := rolloutObservationAt{at: time.Now(), polls: e.polls.Load()}
	select {
	case state.err = <-done:
		state.ended = true
	default:
	}
	return state
}

func triggerRolloutAfter(e *monitorHealth, at <-chan time.Time, change func()) {
	<-at
	change()
	e.send(healthStatus("s"))
	synctest.Wait()
}

func rolloutMonitorResult(t *testing.T, done <-chan error, watchdog <-chan time.Time) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-watchdog:
		t.Fatal("rollout did not finish")
	}
}

func TestRolloutRequiresAFullHealthyMonitor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, two := runningTask("one", "op"), runningTask("two", "op")
		two.Slot = 2
		e := &monitorHealth{eventedHealth: newEventedHealth(), tasks: []engine.ServiceTask{one, two}}
		ctx, cancel := context.WithCancel(context.Background())
		start := time.Now()
		workerGoal1 := replicaGoal(t, "s", "op", 2)
		done := goWait(t, ctx, func(ctx context.Context) error {
			_, err := newRolloutWatch(workerGoal1, startBudget{limit: 3}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(e, "s", "op", 2))
			return err
		})
		defer cancel()
		synctest.Wait()
		triggerRolloutAfter(e, time.After(4200*time.Millisecond), func() {})
		before := observeRolloutAfter(e, done, time.After(800*time.Millisecond-time.Millisecond))
		if before.ended {
			t.Fatalf("returned before the monitor interval ended: %v", before.err)
		}
		if elapsed := before.at.Sub(start); elapsed != rolloutMonitor-time.Millisecond {
			t.Fatalf("observation at %v", elapsed)
		}
		rolloutMonitorResult(t, done, time.After(testWait))
		if elapsed := time.Since(start); elapsed != rolloutMonitor {
			t.Fatalf("hold ended after %v", elapsed)
		}
		if e.polls.Load() <= before.polls {
			t.Fatal("did not make a fresh confirmation observation")
		}
	})
}

type monitorHealth struct {
	*eventedHealth
	tasks              []engine.ServiceTask
	taskErr, healthErr error
}

func (e *monitorHealth) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	e.polls.Add(1)
	return e.tasks, e.taskErr
}
func (e *monitorHealth) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return e.InspectContainerHealth(ctx, t.ContainerID)
}

func (e *monitorHealth) InspectContainerHealth(context.Context, string) (string, error) {
	return "healthy", e.healthErr
}

func TestRolloutRestartsTheHealthyMonitor(t *testing.T) {
	for _, cause := range []string{"missing slot", "task list", "container inspect"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				one, two := runningTask("one", "op"), runningTask("two", "op")
				two.Slot = 2
				e := &monitorHealth{eventedHealth: newEventedHealth(), tasks: []engine.ServiceTask{one, two}}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				workerGoal2 := replicaGoal(t, "s", "op", 2)
				done := goWait(t, ctx, func(ctx context.Context) error {
					_, err := newRolloutWatch(workerGoal2, startBudget{limit: 3}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(e, "s", "op", 2))
					return err
				})
				synctest.Wait()
				triggerRolloutAfter(e, time.After(4*time.Second), func() {
					switch cause {
					case "missing slot":
						e.tasks = []engine.ServiceTask{one}
					case "task list":
						e.taskErr = errors.New("unavailable")
					case "container inspect":
						e.healthErr = errors.New("unavailable")
					}
				})
				e.tasks, e.taskErr, e.healthErr = []engine.ServiceTask{one, two}, nil, nil
				e.send(healthStatus("s"))
				synctest.Wait()
				start := time.Now()
				before := observeRolloutAfter(e, done, time.After(rolloutMonitor-time.Millisecond))
				if before.ended {
					t.Fatalf("returned before replacement interval: %v", before.err)
				}
				if before.at.Sub(start) != rolloutMonitor-time.Millisecond {
					t.Fatalf("replacement observation at %v", before.at.Sub(start))
				}
				rolloutMonitorResult(t, done, time.After(testWait))
				if elapsed := time.Since(start); elapsed != rolloutMonitor {
					t.Fatalf("replacement hold ended after %v", elapsed)
				}
				if e.polls.Load() <= before.polls {
					t.Fatal("replacement interval lacked fresh confirmation")
				}
			})
		})
	}
}

func TestRolloutCountsFailuresDuringTheMonitor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		running := runningTask("running", "op")
		e := &monitorHealth{eventedHealth: newEventedHealth(), tasks: []engine.ServiceTask{running}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		workerGoal3 := replicaGoal(t, "s", "op", 1)
		done := goWait(t, ctx, func(ctx context.Context) error {
			_, err := newRolloutWatch(workerGoal3, startBudget{limit: 2}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(e, "s", "op", 1))
			return withRole(err, "web")
		})
		synctest.Wait()
		triggerRolloutAfter(e, time.After(2*time.Second), func() {
			e.tasks = []engine.ServiceTask{running, failedTask("one", "failed", "op"), failedTask("old", "failed", "old")}
		})
		triggerRolloutAfter(e, time.After(2*time.Second), func() {})
		state := observeRolloutAfter(e, done, time.After(2*time.Second))
		if state.ended {
			t.Fatalf("returned before replacement interval: %v", state.err)
		}
		synctest.Wait()
		e.tasks = []engine.ServiceTask{running, failedTask("one", "failed", "op"), failedTask("two", "rejected", "op")}
		e.send(healthStatus("s"))
		synctest.Wait()
		select {
		case err := <-done:
			var gave *errStartAttempts
			if !errors.As(err, &gave) || gave.Failed != 2 || gave.Limit != 2 || gave.Role != "web" {
				t.Fatalf("failure = %v", err)
			}
		case <-time.After(testWait):
			t.Fatal("did not count failed starts with a healthy replacement")
		}
	})
	t.Run("repeated failure does not reset", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			running := runningTask("running", "op")
			e := &monitorHealth{eventedHealth: newEventedHealth(), tasks: []engine.ServiceTask{running}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			workerGoal4 := replicaGoal(t, "s", "op", 1)
			done := goWait(t, ctx, func(ctx context.Context) error {
				_, err := newRolloutWatch(workerGoal4, startBudget{limit: 2}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(e, "s", "op", 1))
				return err
			})
			synctest.Wait()
			triggerRolloutAfter(e, time.After(time.Second), func() { e.tasks = []engine.ServiceTask{running, failedTask("one", "failed", "op")} })
			start := time.Now()
			triggerRolloutAfter(e, time.After(3*time.Second), func() {})
			before := observeRolloutAfter(e, done, time.After(2*time.Second-time.Millisecond))
			if before.ended {
				t.Fatalf("returned before replacement interval: %v", before.err)
			}
			if before.at.Sub(start) != rolloutMonitor-time.Millisecond {
				t.Fatalf("replacement observation at %v", before.at.Sub(start))
			}
			rolloutMonitorResult(t, done, time.After(testWait))
			if time.Since(start) != rolloutMonitor {
				t.Fatalf("repeated failure changed the interval: %v", time.Since(start))
			}
			if e.polls.Load() <= before.polls {
				t.Fatal("replacement interval lacked a fresh poll")
			}
		})
	})
}

func TestWaitHealthyGivesUpAtTheStartAttemptLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A long deadline: the wait must end because of the failures, not the clock.
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		e := healthFake{tasks: []engine.ServiceTask{failedTask("t1", "failed", "op"), failedTask("t2", "rejected", "op"), failedTask("t3", "failed", "op"), runningTask("t4", "op")}, status: "starting"}
		start := time.Now()
		_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 3}, rolloutTiming{}).wait(ctx, replicaReader(e, "s", "op", 1))
		var gave *errStartAttempts
		if !errors.As(err, &gave) || gave.Failed != 3 || gave.Limit != 3 {
			t.Fatalf("error %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("took %v: waited instead of stopping on first poll", elapsed)
		}
	})
}

func TestRolloutIgnoresTasksSwarmStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		foreign := failedTask("foreign", "complete", "op")
		foreign.ServiceID = "other"
		tasks := []engine.ServiceTask{
			runningTask("healthy", "op"),
			failedTask("stopped", "shutdown", "op"),
			failedTask("lost", "orphaned", "op"),
			failedTask("removed", "remove", "op"),
			failedTask("prior", "complete", "prior"),
			foreign,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 1}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(healthFake{tasks: tasks, status: "healthy"}, "s", "op", 1)); err != nil {
			t.Fatalf("rollout counted non-candidate or Swarm-stopped tasks: %v", err)
		}
	})
}

func TestWaitHealthyIgnoresFailuresOfOtherGenerationsAndBelowTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := healthFake{tasks: []engine.ServiceTask{failedTask("o1", "failed", "other"), failedTask("o2", "failed", "other"), failedTask("o3", "failed", "other"), failedTask("o4", "failed", "other"), failedTask("t1", "failed", "op"), failedTask("t2", "failed", "op")}, status: "starting"}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 3}, rolloutTiming{}).wait(ctx, replicaReader(e, "s", "op", 1))
		var gave *errStartAttempts
		if err == nil || errors.As(err, &gave) {
			t.Fatalf("error %v, want the deadline", err)
		}
		if elapsed := time.Since(start); elapsed != 600*time.Millisecond {
			t.Fatalf("wait ended after %v, want 600ms", elapsed)
		}
	})
}

func TestWaitHealthyWithoutALimitNeverGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var tasks []engine.ServiceTask
		for i := 0; i < 20; i++ {
			tasks = append(tasks, failedTask(fmt.Sprintf("t%d", i), "failed", "op"))
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{}, rolloutTiming{}).wait(ctx, replicaReader(healthFake{tasks: tasks, status: "starting"}, "s", "op", 1))
		var gave *errStartAttempts
		if err == nil || errors.As(err, &gave) {
			t.Fatalf("error %v, want the deadline", err)
		}
		if elapsed := time.Since(start); elapsed != 600*time.Millisecond {
			t.Fatalf("wait ended after %v, want 600ms", elapsed)
		}
	})
}

// Swarm keeps few old tasks, so the count must not depend on seeing every failure at once.
func TestWaitHealthyCountsFailuresAcrossPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &seqHealth{step: func(poll int) []engine.ServiceTask {
			return []engine.ServiceTask{failedTask(fmt.Sprintf("t%d", poll), "failed", "op")} // only the newest failure is ever listed
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 3}, rolloutTiming{}).wait(ctx, replicaReader(e, "s", "op", 1))
		var gave *errStartAttempts
		if e.polls != 3 {
			t.Fatalf("health polls = %d, want 3 (error: %v)", e.polls, err)
		}
		if !errors.As(err, &gave) || gave.Failed != 3 {
			t.Fatalf("error %v after %d polls", err, e.polls)
		}
	})
}

func TestWaitHealthySucceedsAfterFailuresBelowTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &seqHealth{step: func(poll int) []engine.ServiceTask {
			if poll <= 2 {
				return []engine.ServiceTask{failedTask(fmt.Sprintf("t%d", poll), "failed", "op")}
			}
			return []engine.ServiceTask{failedTask("t1", "failed", "op"), failedTask("t2", "failed", "op"), runningTask("t3", "op")}
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 3}, rolloutTiming{}).wait(ctx, replicaReader(e, "s", "op", 1)); err != nil {
			t.Fatalf("a role that started on its third try failed: %v", err)
		}
		if e.polls != 3 {
			t.Fatalf("health polls = %d, want 3", e.polls)
		}
	})
}

func TestCreateRoleStopsAtTheStartAttemptLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		desired := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"x","Labels":{"kedgr.operation":"op"}}}}`)
		m := &mutationFake{live: engine.ServiceSnapshot{ID: "id", Spec: desired}, tasks: onService("id", failedTask("t1", "failed", "op"), failedTask("t2", "failed", "op"))}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, err := createRole(ctx, &journalFake{}, m, "op", state.Intent{Kind: "create", Role: "web", Name: "svc", Generation: "op", Desired: desired}, nil, 1, startBudget{limit: 2}, rolloutTiming{})
		var gave *errStartAttempts
		if !errors.As(err, &gave) || gave.Role != "web" || gave.Failed != 2 || gave.Limit != 2 {
			t.Fatalf("error %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("took %v: waited instead of stopping at attempt limit", elapsed)
		}
	})
}

func TestUpdateRoleStopsAtTheStartAttemptLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		before := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"old","Labels":{"kedgr.operation":"old"}}}}`)
		desired := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"new","Labels":{"kedgr.operation":"op"}}}}`)
		m := &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 9, Spec: before}, tasks: onService("id", failedTask("t1", "failed", "op"), runningTask("t0", "old"))}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		err := updateRole(ctx, &journalFake{}, m, "op", state.Intent{Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Generation: "op", Before: before, Desired: desired}, nil, 1, startBudget{limit: 1}, rolloutTiming{})
		var gave *errStartAttempts
		if !errors.As(err, &gave) || gave.Role != "web" || gave.Failed != 1 {
			t.Fatalf("error %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("took %v: waited instead of stopping at attempt limit", elapsed)
		}
	})
}

func TestServiceSpecPausesAStartFirstUpdateOnFailure(t *testing.T) {
	one := 1
	b, err := serviceSpec("env", "proj", "app", "web", (&manifest.Manifest{Project: "proj"}).ServiceName("env", "app", "web"), "op", "network", "image", func(v string) string { return (&manifest.Manifest{Project: "proj"}).VolumeName("env", v) }, nil, manifest.Role{Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}, manifest.Anywhere{}, "start-first", "10s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		UpdateConfig, RollbackConfig map[string]any
		TaskTemplate                 struct{ RestartPolicy map[string]any }
	}
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	// Swarm pauses a start-first Docker-health update at the first failed candidate so the old tasks keep running.
	if v.UpdateConfig["FailureAction"] != "pause" || v.UpdateConfig["Order"] != "start-first" {
		t.Fatalf("update config %v", v.UpdateConfig)
	}
	if v.RollbackConfig["FailureAction"] != "rollback" || v.RollbackConfig["Order"] != "start-first" {
		t.Fatalf("rollback config %v", v.RollbackConfig)
	}
	if v.UpdateConfig["Monitor"] != float64(5*time.Second) || v.RollbackConfig["Monitor"] != float64(5*time.Second) {
		t.Fatalf("monitor durations: update %v, rollback %v", v.UpdateConfig["Monitor"], v.RollbackConfig["Monitor"])
	}
	rp := v.TaskTemplate.RestartPolicy
	if rp["Condition"] != "any" || rp["Delay"] != float64(5*time.Second) || rp["MaxAttempts"] != float64(0) {
		t.Fatalf("restart policy %v", rp)
	}
}

func TestServiceSpecKeepsContinueForAnUptimeRole(t *testing.T) {
	one := 1
	s := "5s"
	b, err := serviceSpec("env", "proj", "app", "web", (&manifest.Manifest{Project: "proj"}).ServiceName("env", "app", "web"), "op", "network", "image", func(v string) string { return (&manifest.Manifest{Project: "proj"}).VolumeName("env", v) }, nil, manifest.Role{Replicas: &one, Health: &manifest.Health{Uptime: &s}}, manifest.Anywhere{}, "start-first", "10s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ UpdateConfig map[string]any }
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.UpdateConfig["FailureAction"] != "continue" {
		t.Fatalf("update config %v, want FailureAction continue", v.UpdateConfig)
	}
}

// dockerStoredContainer is the shape docker service create leaves in a ContainerSpec: settings Kedgr does not use are
// present, with empty values.
const dockerStoredContainer = `{"Image":"old","Init":false,"Hosts":[],"DNSConfig":{},"Isolation":"default","Privileges":null,"Sysctls":{},"Secrets":[],"Configs":[]}`

func inheritedSpec(container string) json.RawMessage {
	return json.RawMessage(`{"Name":"svc","TaskTemplate":{"Runtime":"container","ContainerSpec":` + container + `,"Networks":[{"Target":"net"}]},"Mode":{"Replicated":{"Replicas":1}}}`)
}

func TestInheritedSettingsAreEmptyWhenDockerStoredThemEmpty(t *testing.T) {
	live := inheritedSpec(dockerStoredContainer)
	if err := validateInheritedRuntime(live); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if err := adoptableService(live, "net"); err != nil {
		t.Fatalf("adopt: %v", err)
	}
}

func TestInheritedSettingsWithAValueAreStillRefused(t *testing.T) {
	for name, container := range map[string]string{
		"nameservers": `{"Image":"old","DNSConfig":{"Nameservers":["1.1.1.1"]}}`,
		"init":        `{"Image":"old","Init":true}`,
		"hosts":       `{"Image":"old","Hosts":["10.0.0.1 evil"]}`,
		"sysctls":     `{"Image":"old","Sysctls":{"net.ipv4.ip_forward":"1"}}`,
		"privileges":  `{"Image":"old","Privileges":{"NoNewPrivileges":false,"SELinuxContext":{"Disable":true}}}`,
		"isolation":   `{"Image":"old","Isolation":"hyperv"}`,
	} {
		live := inheritedSpec(container)
		if adoptableService(live, "net") == nil {
			t.Errorf("%s: adoption accepted it", name)
		}
		if name != "isolation" && validateInheritedRuntime(live) == nil {
			t.Errorf("%s: validate accepted it", name)
		}
	}
}

type containerHealthFake struct {
	byContainer map[string]string
	taskReads   int
}

func (h *containerHealthFake) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	h.taskReads++
	return nil, errors.New("unexpected ServiceTasks call")
}

func (h *containerHealthFake) TaskHealth(_ context.Context, t engine.ServiceTask) (string, error) {
	return h.byContainer[t.ContainerID], nil
}

func TestSurplusDrained(t *testing.T) {
	task := func(serviceID, state, desired string) engine.ServiceTask {
		return engine.ServiceTask{ServiceID: serviceID, State: state, DesiredState: desired}
	}
	tests := []struct {
		name     string
		tasks    []engine.ServiceTask
		replicas int
		want     bool
	}{
		{
			name: "three running for one replica",
			tasks: []engine.ServiceTask{
				task("s", "running", "running"),
				task("s", "running", "running"),
				task("s", "running", "running"),
			},
			replicas: 1,
			want:     false,
		},
		{
			name: "one running and two shutdown",
			tasks: []engine.ServiceTask{
				task("s", "running", "running"),
				task("s", "shutdown", "remove"),
				task("s", "shutdown", "remove"),
			},
			replicas: 1,
			want:     true,
		},
		{
			name: "running task marked remove still counts",
			tasks: []engine.ServiceTask{
				task("s", "running", "running"),
				task("s", "running", "remove"),
			},
			replicas: 1,
			want:     false,
		},
		{
			name: "other service ignored",
			tasks: []engine.ServiceTask{
				task("s", "running", "running"),
				task("other", "running", "running"),
			},
			replicas: 1,
			want:     true,
		},
		{
			name:     "no tasks for zero replicas",
			tasks:    nil,
			replicas: 0,
			want:     true,
		},
		{
			name:     "one running for zero replicas",
			tasks:    []engine.ServiceTask{task("s", "running", "remove")},
			replicas: 0,
			want:     false,
		},
		{
			name: "orphaned counts as ended",
			tasks: []engine.ServiceTask{
				task("s", "running", "running"),
				task("s", "orphaned", "remove"),
			},
			replicas: 1,
			want:     true,
		},
		{
			name:     "reaped orphaned listing",
			tasks:    []engine.ServiceTask{task("s", "running", "running")},
			replicas: 1,
			want:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := listedTasks(tt.tasks, taskMatch{serviceID: "s"}, time.Now()).active <= tt.replicas; got != tt.want {
				t.Fatalf("active task count within target = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestScaleSettledReadsOneListing(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	match := taskMatch{serviceID: "s", generation: "gen1"}
	slotTask := func(id string, slot uint64, state, desired, gen string) engine.ServiceTask {
		return engine.ServiceTask{
			ID:           id,
			ServiceID:    "s",
			ContainerID:  "c-" + id,
			Slot:         slot,
			State:        state,
			DesiredState: desired,
			Labels:       map[string]string{"kedgr.operation": gen},
		}
	}
	maturing := slotTask("t1", 1, "running", "running", "gen1")
	maturing.RunningSince = now.Add(-5 * time.Second)

	tests := []struct {
		name        string
		tasks       []engine.ServiceTask
		health      map[string]string
		replicas    int
		uptime      time.Duration
		wantReady   bool
		wantDrained bool
		wantNext    time.Time
	}{
		{
			name: "slot 1 starting slot 2 healthy",
			tasks: []engine.ServiceTask{
				slotTask("t1", 1, "running", "running", "gen1"),
				slotTask("t2", 2, "running", "running", "gen1"),
			},
			health:      map[string]string{"c-t1": "starting", "c-t2": "healthy"},
			replicas:    1,
			wantReady:   true,
			wantDrained: false,
		},
		{
			name: "slot 1 starting slot 2 desired remove",
			tasks: []engine.ServiceTask{
				slotTask("t1", 1, "running", "running", "gen1"),
				slotTask("t2", 2, "running", "remove", "gen1"),
			},
			health:      map[string]string{"c-t1": "starting", "c-t2": "healthy"},
			replicas:    1,
			wantReady:   false,
			wantDrained: false,
		},
		{
			name: "slot 1 starting slot 2 shutdown",
			tasks: []engine.ServiceTask{
				slotTask("t1", 1, "running", "running", "gen1"),
				slotTask("t2", 2, "shutdown", "remove", "gen1"),
			},
			health:      map[string]string{"c-t1": "starting", "c-t2": "healthy"},
			replicas:    1,
			wantReady:   false,
			wantDrained: true,
		},
		{
			name: "slot 1 healthy slot 2 shutdown",
			tasks: []engine.ServiceTask{
				slotTask("t1", 1, "running", "running", "gen1"),
				slotTask("t2", 2, "shutdown", "remove", "gen1"),
			},
			health:      map[string]string{"c-t1": "healthy", "c-t2": "healthy"},
			replicas:    1,
			wantReady:   true,
			wantDrained: true,
		},
		{
			name: "other generation healthy does not count",
			tasks: []engine.ServiceTask{
				slotTask("t1", 1, "running", "running", "other"),
			},
			health:      map[string]string{"c-t1": "healthy"},
			replicas:    1,
			wantReady:   false,
			wantDrained: true,
		},
		{
			name:        "zero replicas with no tasks",
			tasks:       nil,
			replicas:    0,
			wantReady:   true,
			wantDrained: true,
		},
		{
			name:        "uptime task maturing",
			tasks:       []engine.ServiceTask{maturing},
			replicas:    1,
			uptime:      20 * time.Second,
			wantReady:   false,
			wantDrained: true,
			wantNext:    now.Add(15 * time.Second),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &containerHealthFake{byContainer: tt.health}
			facts := listedTasks(tt.tasks, match, now)
			facts.ready, facts.next = collectReadyTasks(context.Background(), e, tt.tasks, match, false, tt.uptime, now, nil)
			ready, drained, next := facts.ready >= tt.replicas, facts.active <= tt.replicas, facts.next
			if ready != tt.wantReady || drained != tt.wantDrained || !next.Equal(tt.wantNext) {
				t.Fatalf("listed evidence = (ready=%v, drained=%v, next=%v), want (ready=%v, drained=%v, next=%v)",
					ready, drained, next, tt.wantReady, tt.wantDrained, tt.wantNext)
			}
			if e.taskReads != 0 {
				t.Fatalf("evidence check called ServiceTasks %d time(s)", e.taskReads)
			}
		})
	}
}

func TestScaleWaitNamesWhatIsMissing(t *testing.T) {
	t.Run("surplus running", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			one, two := runningTask("one", "op"), runningTask("two", "op")
			two.Slot = 2
			e := &observedHealthFake{healthFake: healthFake{tasks: []engine.ServiceTask{one, two}, status: "healthy"}}
			err := waitCountObservation(ctx, e, taskMatch{serviceID: "s", generation: "op"}, 1, 0)
			if !errors.Is(err, errSurplusRunning) {
				t.Fatalf("scale wait error = %v, want errSurplusRunning", err)
			}
			if e.taskReads == 0 {
				t.Fatal("scale wait never read tasks")
			}
			if elapsed := time.Since(start); elapsed != 3*time.Second {
				t.Fatalf("scale wait ended after %v, want 3s", elapsed)
			}
		})
	})
	t.Run("unhealthy", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			e := &observedHealthFake{healthFake: healthFake{tasks: []engine.ServiceTask{runningTask("one", "op")}, status: "starting"}}
			err := waitCountObservation(ctx, e, taskMatch{serviceID: "s", generation: "op"}, 1, 0)
			if err == nil || err.Error() != "service health deadline exceeded" {
				t.Fatalf("scale wait error = %v, want service health deadline exceeded", err)
			}
			if e.taskReads == 0 {
				t.Fatal("scale wait never read tasks")
			}
			if elapsed := time.Since(start); elapsed != 3*time.Second {
				t.Fatalf("scale wait ended after %v, want 3s", elapsed)
			}
		})
	})
}

func TestSameTaskTemplate(t *testing.T) {
	base := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"deploy1"},"Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Image":"img","Labels":{"kedgr.operation":"deploy1"}},"ForceUpdate":0}}`)
	reScaled := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"scale1"},"Mode":{"Replicated":{"Replicas":3}},"TaskTemplate":{"ContainerSpec":{"Image":"img","Labels":{"kedgr.operation":"deploy1"}}}}`)
	addedLabel := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"scale1"},"Mode":{"Replicated":{"Replicas":3}},"TaskTemplate":{"ContainerSpec":{"Image":"img","Labels":{"kedgr.operation":"deploy1","extra":"1"}}}}`)
	forced := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"deploy1"},"Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Image":"img","Labels":{"kedgr.operation":"deploy1"}},"ForceUpdate":1}}`)
	noTemplate := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":2}}}`)
	noLabel := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"img"}}}`)

	if !sameTaskTemplate(base, reScaled) {
		t.Fatal("same template with different replicas and service labels reported different")
	}
	if sameTaskTemplate(base, addedLabel) {
		t.Fatal("added container label reported same template")
	}
	if sameTaskTemplate(base, forced) {
		t.Fatal("ForceUpdate 0 vs 1 reported same template")
	}
	if sameTaskTemplate(base, json.RawMessage(`not json`)) || sameTaskTemplate(json.RawMessage(`not json`), base) {
		t.Fatal("invalid JSON reported same template")
	}
	if sameTaskTemplate(base, noTemplate) || sameTaskTemplate(noTemplate, noTemplate) {
		t.Fatal("missing TaskTemplate reported same template")
	}
	if got := specGeneration(base); got != "deploy1" {
		t.Fatalf("specGeneration(base) = %q, want deploy1", got)
	}
	if got := specGeneration(noLabel); got != "" {
		t.Fatalf("specGeneration(noLabel) = %q, want empty", got)
	}
	if got := specGeneration(json.RawMessage(`not json`)); got != "" {
		t.Fatalf("specGeneration(invalid) = %q, want empty", got)
	}
}

// countObservationReader supplies the explicit service spec missing from the old health-only fake.
type countObservationReader struct {
	healthReader
	goal serviceGoal
}

func (r countObservationReader) InspectService(_ context.Context, id string) (engine.ServiceSnapshot, error) {
	if id != r.goal.candidate.service() {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return engine.ServiceSnapshot{ID: id, Version: 1, Spec: r.goal.spec}, nil
}

func waitCountObservation(ctx context.Context, e healthReader, match taskMatch, replicas int, uptime time.Duration) error {
	goal, err := rolloutGoal(match, convergeReplicatedSpec("svc", replicas, match.generation), nil, true)
	if err != nil {
		return err
	}
	_, err = newRolloutWatch(goal, startBudget{uptime: uptime}, rolloutTiming{}).wait(ctx, countObservationReader{healthReader: e, goal: goal})
	return err
}
