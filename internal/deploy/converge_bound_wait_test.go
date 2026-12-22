package deploy

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/reason"
)

type waitObservationFake struct {
	*runtimeEngine
	live                   engine.ServiceSnapshot
	tasks                  []engine.ServiceTask
	refs, listings, probes []string
	delivered              [][]string
}

func (f *waitObservationFake) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.refs = append(f.refs, ref)
	if ref != "one" && ref != "id" {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return f.live, nil
}
func (f *waitObservationFake) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.listings = append(f.listings, id)
	var ids []string
	for _, task := range f.tasks {
		ids = append(ids, task.ID)
	}
	f.delivered = append(f.delivered, ids)
	return f.tasks, nil
}
func (f *waitObservationFake) InspectContainerHealth(_ context.Context, id string) (string, error) {
	f.probes = append(f.probes, id)
	return "healthy", nil
}
func waitObservationFixture(t *testing.T, mode, status string, desired int, tasks []engine.ServiceTask) (*Controller, *waitObservationFake) {
	t.Helper()
	modeJSON := `"Replicated":{"Replicas":1}`
	if mode == "zero" {
		modeJSON = `"Replicated":{"Replicas":0}`
	}
	if mode == "global" {
		modeJSON = `"Global":{}`
	}
	if mode == "unknown" {
		modeJSON = `"ReplicatedJob":{}`
	}
	spec := json.RawMessage(`{"Name":"one","TaskTemplate":{"ContainerSpec":{"Image":"example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Labels":{"kedgr.operation":"generation"}}},"Mode":{` + modeJSON + `}}`)
	if mode == "zero" {
		spec = json.RawMessage(`{"Name":"one","TaskTemplate":{"ContainerSpec":{}},"Mode":{"Replicated":{"Replicas":0}}}`)
	}
	f := &waitObservationFake{runtimeEngine: &runtimeEngine{}, live: engine.ServiceSnapshot{ID: "id", Spec: spec, UpdateStatus: engine.UpdateStatus{State: status}}, tasks: tasks}
	if mode == "global" && desired >= 0 {
		f.live.ServiceStatus = &engine.ServiceStatus{DesiredTasks: uint64(desired)}
	}
	return &Controller{Store: waitFixture(t), Engine: f, Hosts: hostOf(f)}, f
}
func waitCurrent(id, node string, slot uint64) engine.ServiceTask {
	return engine.ServiceTask{ID: id, ServiceID: "id", ContainerID: "c-" + id, NodeID: node, Slot: slot, State: "running", DesiredState: "running", Labels: map[string]string{"kedgr.operation": "generation"}}
}
func assertWaitRefusal(t *testing.T, err error) {
	t.Helper()
	r, ok := reason.From(err)
	if !ok || r.Code() != reason.RolloutUpdateIncomplete || r.PublicText() != "service update did not complete" {
		t.Errorf("refusal=%v typed=%t code=%q text=%q, want rollout.update_incomplete / service update did not complete", err, ok, r.Code(), r.PublicText())
	}
}
func assertWaitReads(t *testing.T, f *waitObservationFake, ids, probes []string, listed bool) {
	t.Helper()
	if len(f.refs) == 0 || f.refs[0] != "one" {
		t.Errorf("inspection refs=%v, want initial one", f.refs)
	}
	for _, ref := range f.refs[1:] {
		if ref != "id" {
			t.Errorf("later inspection=%q, want id", ref)
		}
	}
	if listed && len(f.listings) != 1 {
		t.Errorf("task listings=%v, want exactly [id]", f.listings)
	}
	if !listed && len(f.listings) != 0 {
		t.Errorf("listings=%v, want none", f.listings)
	}
	for _, id := range f.listings {
		if id != "id" {
			t.Errorf("listed %q, want id", id)
		}
	}
	for _, got := range f.delivered {
		if !slices.Equal(got, ids) {
			t.Errorf("delivered identities=%v, want %v", got, ids)
		}
	}
	if !slices.Equal(f.probes, probes) {
		t.Errorf("health identities=%v, want %v", f.probes, probes)
	}
}
func TestWaitRefusesAPausedService(t *testing.T) {
	for _, status := range []string{"paused", "rollback_paused"} {
		t.Run(status, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f := waitObservationFixture(t, "replicated", status, 1, []engine.ServiceTask{waitCurrent("current", "n1", 1)})
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				start := time.Now()
				err := c.Wait(ctx, "app", "web")
				assertWaitRefusal(t, err)
				if elapsed := time.Since(start); elapsed != 0 {
					t.Errorf("pause refusal after %s, want 0", elapsed)
				}
				assertWaitReads(t, f, []string{"current"}, nil, true)
			})
		})
	}
}
func TestWaitSharesTheObservation(t *testing.T) {
	old := waitCurrent("older", "n-old", 2)
	old.Labels = map[string]string{"kedgr.operation": "previous"}
	old.DesiredState = "shutdown"
	for _, tc := range []struct {
		name, mode, status string
		desired            int
		tasks              []engine.ServiceTask
		ids, probes        []string
		want               string
		listed             bool
	}{
		{"replicated healthy", "replicated", "completed", 1, []engine.ServiceTask{waitCurrent("current", "n1", 1)}, []string{"current"}, []string{"c-current"}, "", true},
		{"global healthy", "global", "completed", 1, []engine.ServiceTask{waitCurrent("current", "n1", 0)}, []string{"current"}, []string{"c-current"}, "", true},
		{"replicated old active", "replicated", "completed", 1, []engine.ServiceTask{waitCurrent("current", "n1", 1), old}, []string{"current", "older"}, []string{"c-current"}, "service drain deadline exceeded", true},
		{"global old active", "global", "completed", 1, []engine.ServiceTask{waitCurrent("current", "n1", 0), old}, []string{"current", "older"}, []string{"c-current"}, "service drain deadline exceeded", true},
		{"global surplus", "global", "completed", 1, []engine.ServiceTask{waitCurrent("current", "n1", 0), waitCurrent("added", "n2", 0)}, []string{"current", "added"}, []string{"c-current", "c-added"}, "service health deadline exceeded", true},
		{"duplicate nodes", "global", "completed", 2, []engine.ServiceTask{waitCurrent("current", "n1", 0), waitCurrent("duplicate", "n1", 0)}, []string{"current", "duplicate"}, []string{"c-current", "c-duplicate"}, "service health deadline exceeded", true},
		{"zero idle", "zero", "", 0, nil, nil, nil, "", true},
		{"zero active", "zero", "", 0, []engine.ServiceTask{old}, []string{"older"}, nil, "service drain deadline exceeded", true},
		{"missing global status", "global", "", -1, nil, nil, nil, "service health deadline exceeded", true},
		{"unknown mode", "unknown", "", 1, nil, nil, nil, "invalid bound service", false},
		{"paused", "replicated", "paused", 1, []engine.ServiceTask{waitCurrent("current", "n1", 1)}, []string{"current"}, nil, "typed pause", true},
		{"rollback paused", "replicated", "rollback_paused", 1, []engine.ServiceTask{waitCurrent("current", "n1", 1)}, []string{"current"}, nil, "typed pause", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f := waitObservationFixture(t, tc.mode, tc.status, tc.desired, tc.tasks)
				ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
				defer cancel()
				err := c.Wait(ctx, "app", "web")
				if tc.want == "typed pause" {
					assertWaitRefusal(t, err)
				} else if tc.want == "" {
					if err != nil {
						t.Errorf("wait=%v, want ready", err)
					}
				} else if err == nil || err.Error() != tc.want {
					t.Errorf("wait=%v, want %q", err, tc.want)
				}
				assertWaitReads(t, f, tc.ids, tc.probes, tc.listed)
			})
		})
	}
}
