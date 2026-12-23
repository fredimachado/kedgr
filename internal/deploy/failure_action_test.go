package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// rollingSwarm replaces the tasks of its service as Swarm's updater does, one slot after another and start-first. A failed
// start ends the update as paused, unless the spec Swarm received says "continue": then the slot gets another task and the
// update goes on (https://github.com/moby/swarmkit/blob/v2.1.1/manager/orchestrator/update/updater.go#L203-L250).
type rollingSwarm struct {
	*diagFake
	rmu     sync.Mutex
	version uint64
	status  string
	tasks   []engine.ServiceTask
	started int
	fail    []uint64          // for each coming update, the slot whose first start fails, or 0
	sent    []json.RawMessage // the spec of each update, as sent
}

func (f *rollingSwarm) startLocked(slot uint64, spec json.RawMessage, stateName string) {
	_, tpl, labels, image := specReplicasAndTemplate(spec)
	f.started++
	task := engine.ServiceTask{ID: fmt.Sprintf("task-%d", f.started), ServiceID: "id", ContainerID: fmt.Sprintf("c-%d", f.started), Slot: slot, DesiredState: "running", State: stateName, Image: image, Spec: tpl, Labels: labels}
	if stateName == "failed" {
		task.DesiredState, task.ExitCode, task.Err = "shutdown", exitCode(1), "task: non-zero exit (1)"
	}
	f.tasks = append(f.tasks, task)
}

func (f *rollingSwarm) rollLocked(spec json.RawMessage, failing uint64) string {
	replicas, tpl, _, _ := specReplicasAndTemplate(spec)
	var action struct {
		UpdateConfig struct{ FailureAction string }
	}
	_ = json.Unmarshal(spec, &action)
	for slot := uint64(1); slot <= uint64(replicas); slot++ {
		old := slices.IndexFunc(f.tasks, func(t engine.ServiceTask) bool { return t.Slot == slot && t.State == "running" })
		if old >= 0 && sameSpec(f.tasks[old].Spec, tpl) {
			continue
		}
		if slot == failing {
			f.startLocked(slot, spec, "failed")
			if action.UpdateConfig.FailureAction != "continue" {
				return "paused"
			}
		}
		f.startLocked(slot, spec, "running")
		if old >= 0 {
			f.tasks[old].State, f.tasks[old].DesiredState = "shutdown", "shutdown"
		}
	}
	return "completed"
}

func (f *rollingSwarm) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	live, err := f.diagFake.InspectService(ctx, name)
	live.Version, live.UpdateStatus = f.version, engine.UpdateStatus{State: f.status}
	return live, err
}

func (f *rollingSwarm) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	f.version++
	f.rollLocked(spec, 0)
	return f.diagFake.CreateService(ctx, withDockerDefaults(storedAsDocker(spec)), auth)
}

func (f *rollingSwarm) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	if version != f.version {
		return outOfSequence()
	}
	f.version++
	f.sent = append(f.sent, slices.Clone(spec))
	var failing uint64
	if len(f.fail) > 0 {
		failing, f.fail = f.fail[0], f.fail[1:]
	}
	f.status = f.rollLocked(spec, failing)
	return f.diagFake.UpdateService(ctx, id, version, withDockerDefaults(storedAsDocker(spec)), auth)
}

func (f *rollingSwarm) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	out := slices.Clone(f.tasks)
	for i := range out {
		out[i].Labels = maps.Clone(out[i].Labels)
	}
	return out, nil
}

// running is the generation each slot runs.
func (f *rollingSwarm) running() map[uint64]string {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	out := map[uint64]string{}
	for _, task := range f.tasks {
		if task.State == "running" {
			out[task.Slot] = task.Labels["kedgr.operation"]
		}
	}
	return out
}

func failureAction(t *testing.T, spec json.RawMessage) string {
	t.Helper()
	var v struct {
		UpdateConfig struct{ FailureAction string }
	}
	if err := json.Unmarshal(spec, &v); err != nil {
		t.Fatal(err)
	}
	return v.UpdateConfig.FailureAction
}

func TestFirstScaleOfAPausingAdoptedServiceFinishesAfterAFailedStart(t *testing.T) {
	s := openDurableStore(t)
	public, err := Request{DeployRequest: api.DeployRequest{App: "web", Adopt: true}}.publicRequest()
	if err != nil {
		t.Fatal(err)
	}
	seedUptimeReleaseWithRequest(t, s, dockerManifest(nil), public, boundBinding("existing", "id"))
	synctest.Test(t, func(t *testing.T) {
		adopted := json.RawMessage(`{"Name":"existing","TaskTemplate":{"ContainerSpec":{"Image":"docker.io/example/web@` + digestOfLetter("a") + `","Healthcheck":{"Test":["CMD","true"]}},"Networks":[{"Target":"net"}]},"Mode":{"Replicated":{"Replicas":2}},"UpdateConfig":{"Parallelism":1,"FailureAction":"pause","Order":"start-first"}}`)
		f := &rollingSwarm{diagFake: newDiagFake(), fail: []uint64{1}}
		if _, err := f.CreateService(t.Context(), adopted, nil); err != nil {
			t.Fatal(err)
		}
		c, _ := diagControllerWithStore(f.diagFake, s)
		c.Engine, c.Hosts = f, hostOf(f)
		op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "scale", ActorID: "admin", Kind: "scale", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		three := 3
		out := c.runOperation(t.Context(), op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
		if out.State != "succeeded" {
			t.Errorf("first scale = %s: %s", out.State, out.Public.Category().Text())
		}
		if got, want := f.running(), map[uint64]string{1: op.ID, 2: op.ID, 3: op.ID}; !maps.Equal(got, want) {
			t.Errorf("generation of each slot = %v, want %v", got, want)
		}
	})
}

// continuing is spec with the failure action a restore that replaces tasks sends.
func continuing(spec json.RawMessage) json.RawMessage {
	return json.RawMessage(strings.Replace(string(spec), `"FailureAction":"pause"`, `"FailureAction":"continue"`, 1))
}

func TestRestoreFinishesAfterAFailedStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &rollingSwarm{diagFake: newDiagFake()}
		c, s := diagControllerWithStore(f.diagFake, openDurableStore(t))
		c.Engine, c.Hosts = f, hostOf(f)
		m := webManifest("1m", func(a *manifest.App) {
			four := 4
			role := a.Roles["web"]
			role.Replicas = &four
			a.Roles["web"] = role
		})
		first := deployWeb(t, c, s, "first", "a", m)
		if first.State != "succeeded" {
			t.Fatalf("first deploy = %s %q", first.State, first.Err)
		}
		before, err := f.InspectService(t.Context(), "id")
		if err != nil {
			t.Fatal(err)
		}
		// Slots 1 and 2 run the new version when slot 3 fails. The restore's own first start then fails in slot 1.
		f.fail = []uint64{3, 1}
		second := deployWeb(t, c, s, "second", "b", m)
		if second.State != "rolled_back" {
			t.Errorf("second deploy = %s %q %q, want rolled_back", second.State, second.Err, second.Reason)
		}
		if got, want := f.running(), map[uint64]string{1: first.ID, 2: first.ID, 3: first.ID, 4: first.ID}; !maps.Equal(got, want) {
			t.Errorf("generation of each slot = %v, want %v", got, want)
		}
		intents, err := s.Intents(t.Context(), second.ID)
		if err != nil || len(intents) != 1 || string(intents[0].Before) != string(before.Spec) || failureAction(t, before.Spec) != "pause" {
			t.Errorf("journaled intents = %+v, %v, want the exact pausing spec before the update", intents, err)
		}
		live, err := f.InspectService(t.Context(), "id")
		if err != nil || !sameSpec(live.Spec, continuing(before.Spec)) {
			t.Errorf("restored spec = %s, %v, want the previous one with continue", live.Spec, err)
		}
		if t.Failed() {
			return
		}
		if third := deployWeb(t, c, s, "third", "c", m); third.State != "succeeded" {
			t.Errorf("third deploy = %s %q %q", third.State, third.Err, third.Reason)
		}
		var actions []string
		for _, spec := range f.sent {
			actions = append(actions, failureAction(t, spec))
		}
		if want := []string{"pause", "continue", "pause"}; !slices.Equal(actions, want) {
			t.Errorf("failure actions sent = %v, want %v", actions, want)
		}
	})
}

// writtenUpdateFixture is a crashed operation whose update of a pausing service Swarm got: the service is healthy on its
// previous tasks, two versions after the one the operation saw.
func writtenUpdateFixture(t *testing.T, countOnly bool) (*Controller, *runtimeConvergeFake, state.Intent, state.Operation) {
	t.Helper()
	c, eng, bindings, op := pausedRolesFixture(t, "deploy", "web")
	web := eng.services["svc-web"]
	config := `,"UpdateConfig":{"Parallelism":1,"FailureAction":"pause","Order":"start-first"}}`
	pausing := func(spec json.RawMessage) json.RawMessage {
		return json.RawMessage(strings.TrimSuffix(string(spec), "}") + config)
	}
	before := withDockerDefaults(pausing(web.spec))
	desired := pausing(json.RawMessage(strings.ReplaceAll(string(labelledReplicatedSpec(web.name, op.ID, 1)), digestOfLetter("a"), digestOfLetter("b"))))
	if countOnly {
		var err error
		two := 2
		if desired, _, err = runtimeSpec(before, bindings[0], "demo", "test", op.ID, "scale", &two); err != nil {
			t.Fatal(err)
		}
	}
	i := state.Intent{Ordinal: 1, Kind: "update", Role: "web", Name: web.name, ServiceID: web.id, SeenVersion: web.version, Generation: op.ID, Before: before, Desired: desired}
	if err := c.Store.RecordIntent(t.Context(), op.ID, i); err != nil {
		t.Fatal(err)
	}
	web.version += 2
	setHealthyPredecessor(web, i)
	return c, web, i, op
}

func recoverWithin(t *testing.T, c *Controller) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverWritesNothingOverARestoredOrForeignService(t *testing.T) {
	type change struct{ name, old, new string }
	replace := func(t *testing.T, spec json.RawMessage, ch change) json.RawMessage {
		t.Helper()
		out := strings.Replace(string(spec), ch.old, ch.new, 1)
		if ch.old != "" && out == string(spec) {
			t.Fatalf("%q is not in %s", ch.old, spec)
		}
		return json.RawMessage(out)
	}
	for _, action := range []string{"pause", "continue"} {
		for _, ch := range []change{
			{name: "restored"},
			{"image", digestOfLetter("a"), digestOfLetter("c")},
			{"count", `"Replicas":1`, `"Replicas":2`},
			{"service label", `"Labels":{`, `"Labels":{"team":"x",`},
			{"update order", `"Order":"start-first"`, `"Order":"stop-first"`},
			{"failure action", `"FailureAction":"` + action + `"`, `"FailureAction":"rollback"`},
		} {
			t.Run(action+"/"+ch.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, web, i, op := writtenUpdateFixture(t, false)
					web.spec = i.Before
					if action == "continue" {
						web.spec = storedAsDocker(continuing(i.Before))
					}
					web.spec = replace(t, web.spec, ch)
					want := "recovery_required"
					if ch.old == "" {
						want = "interrupted"
					}
					recoverWithin(t, c)
					assertRecovered(t, c, op, want)
					if web.writes != 0 {
						t.Errorf("recovery wrote the service %d times", web.writes)
					}
				})
			})
		}
	}
	t.Run("count-only update with another failure action", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, web, i, op := writtenUpdateFixture(t, true)
			web.spec = continuing(i.Before)
			recoverWithin(t, c)
			assertRecovered(t, c, op, "recovery_required")
			if web.writes != 0 {
				t.Errorf("recovery wrote the service %d times", web.writes)
			}
		})
	})
	t.Run("continue at the recorded version is not an unwritten update", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, web, i, op := writtenUpdateFixture(t, false)
			web.spec, web.version = continuing(i.Before), i.SeenVersion
			web.updateStatus = engine.UpdateStatus{State: "paused"}
			recoverWithin(t, c)
			assertRecovered(t, c, op, "recovery_required")
		})
	})
}

func TestRestoreThatLandedBehindAConflictIsNotSentAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, web, i, op := writtenUpdateFixture(t, false)
		web.spec = withDockerDefaults(i.Desired)
		sent := 0
		web.onUpdate = func(_ context.Context, _ string, _ uint64, spec json.RawMessage) error {
			web.mu.Lock()
			defer web.mu.Unlock()
			sent++
			web.version++
			web.spec = storedAsDocker(spec)
			return outOfSequence()
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := c.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		assertRecovered(t, c, op, "interrupted")
		if sent != 1 || !sameSpec(web.spec, continuing(i.Before)) {
			t.Errorf("restores sent = %d, live = %s, want the previous spec with continue once", sent, web.spec)
		}
	})
}
