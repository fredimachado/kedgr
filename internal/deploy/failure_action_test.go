package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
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
	var action struct{ UpdateConfig struct{ FailureAction string } }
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
	var v struct{ UpdateConfig struct{ FailureAction string } }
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
