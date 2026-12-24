package engine

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The task specs of two versions of a service, and of the first after a forced restart.
const (
	specV1       = `{"ContainerSpec":{"Image":"web:v1","Env":["KEY=one"]},"ForceUpdate":0}`
	specV2       = `{"ContainerSpec":{"Image":"web:v2","Env":["KEY=one"]},"ForceUpdate":0}`
	specV1Forced = `{"ContainerSpec":{"Image":"web:v1","Env":["KEY=one"]},"ForceUpdate":1}`
)

func swarmTask(id, service, node string, slot int, state, spec string) string {
	desired := "shutdown"
	if state == "running" {
		desired = "running"
	}
	return fmt.Sprintf(`{"ID":%q,"ServiceID":%q,"NodeID":%q,"Slot":%d,"DesiredState":%q,"Spec":%s,"Status":{"State":%q}}`,
		id, service, node, slot, desired, spec, state)
}

// historyInfo is /info of a manager that keeps limit tasks per slot.
func historyInfo(limit int) string {
	return fmt.Sprintf(`{"Swarm":{"Cluster":{"Spec":{"Orchestration":{"TaskHistoryRetentionLimit":%d}}}}}`, limit)
}

// taskRestarts lists the services web and worker over tasks and answers the task restarts of each listed task, with how
// often /info was read. An empty info answers /info with an error.
func taskRestarts(t *testing.T, info string, tasks ...string) (map[string]string, int) {
	t.Helper()
	reads := 0
	e := fakeEngine(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1.44/services":
			return response(200, `[{"ID":"web-id","Spec":{"Name":"web"}},{"ID":"worker-id","Spec":{"Name":"worker"}}]`), nil
		case "/v1.44/tasks":
			return response(200, "["+strings.Join(tasks, ",")+"]"), nil
		case "/v1.44/info":
			reads++
			if info == "" {
				return response(500, `{}`), nil
			}
			return response(200, info), nil
		}
		t.Errorf("unexpected Docker request %s", r.URL.Path)
		return response(404, `{}`), nil
	})
	apps, _, err := e.SwarmApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range apps {
		for _, r := range a.Roles[0].Replicas {
			got[r.TaskID] = "none"
			if r.TaskRestarts != nil {
				got[r.TaskID] = r.TaskRestarts.String()
			}
			if !strings.HasPrefix(r.Image, "web:v") {
				t.Errorf("task %s image = %q", r.TaskID, r.Image)
			}
		}
	}
	return got, reads
}

func wantRestarts(t *testing.T, got, want map[string]string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("task restarts = %v, want %v", got, want)
	}
}

func TestSwarmAppsCountsTheEndedTasksOfAReplicasSlot(t *testing.T) {
	got, reads := taskRestarts(t, historyInfo(5),
		swarmTask("run1", "web-id", "n1", 1, "running", specV1),
		swarmTask("failed", "web-id", "n1", 1, "failed", specV1),
		swarmTask("rejected", "web-id", "n2", 1, "rejected", specV1),
		swarmTask("complete", "web-id", "n1", 1, "complete", specV1),
		swarmTask("run2", "web-id", "n1", 2, "running", specV1),
		swarmTask("other", "worker-id", "n1", 1, "running", specV1),
	)
	wantRestarts(t, got, map[string]string{"run1": "3", "run2": "0", "other": "0"})
	if reads != 1 {
		t.Errorf("/info was read %d times, want once", reads)
	}
}

func TestSwarmAppsCountsOnlyTheTasksOfTheSameSpec(t *testing.T) {
	for _, tt := range []struct{ name, spec string }{{"new version", specV2}, {"forced restart", specV1Forced}} {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := taskRestarts(t, historyInfo(5),
				swarmTask("run1", "web-id", "n1", 1, "running", tt.spec),
				swarmTask("old1", "web-id", "n1", 1, "failed", specV1),
				swarmTask("old2", "web-id", "n1", 1, "failed", specV1),
				swarmTask("new1", "web-id", "n1", 1, "failed", tt.spec),
				swarmTask("run2", "web-id", "n1", 2, "running", tt.spec),
				swarmTask("old3", "web-id", "n1", 2, "failed", specV1),
			)
			wantRestarts(t, got, map[string]string{"run1": "1", "run2": "0"})
		})
	}
}

func TestSwarmAppsDoesNotCountStoppedTasks(t *testing.T) {
	got, reads := taskRestarts(t, historyInfo(5),
		swarmTask("run1", "web-id", "n1", 1, "running", specV1),
		swarmTask("stopped", "web-id", "n1", 1, "shutdown", specV1),
		swarmTask("lost", "web-id", "n1", 1, "orphaned", specV1),
		swarmTask("removed", "web-id", "n1", 1, "remove", specV1),
	)
	wantRestarts(t, got, map[string]string{"run1": "0"})
	if reads != 0 {
		t.Errorf("/info was read %d times with no ended task, want none", reads)
	}
}

func TestSwarmAppsCountsAGlobalServicesTasksPerServer(t *testing.T) {
	got, _ := taskRestarts(t, historyInfo(5),
		swarmTask("run-n1", "web-id", "n1", 0, "running", specV1),
		swarmTask("run-n2", "web-id", "n2", 0, "running", specV1),
		swarmTask("a", "web-id", "n1", 0, "failed", specV1),
		swarmTask("b", "web-id", "n2", 0, "failed", specV1),
		swarmTask("c", "web-id", "n2", 0, "failed", specV1),
	)
	wantRestarts(t, got, map[string]string{"run-n1": "1", "run-n2": "2"})
}

func TestSwarmAppsMarksACountAtTheHistoryCeiling(t *testing.T) {
	for _, tt := range []struct {
		name     string
		info     string
		one, two int // the ended tasks of slot 1 and of slot 2
		want     map[string]string
	}{
		{"limit 5", historyInfo(5), 4, 3, map[string]string{"run1": "4+", "run2": "3"}},
		{"limit 3", historyInfo(3), 2, 1, map[string]string{"run1": "2+", "run2": "1"}},
		{"above the limit", historyInfo(3), 3, 0, map[string]string{"run1": "3+", "run2": "0"}},
		{"/info fails", "", 1, 0, map[string]string{"run1": "1+", "run2": "0"}},
		{"/info without the limit", `{"Swarm":{}}`, 1, 0, map[string]string{"run1": "1+", "run2": "0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tasks := []string{swarmTask("run1", "web-id", "n1", 1, "running", specV1), swarmTask("run2", "web-id", "n1", 2, "running", specV1)}
			for slot, n := range []int{tt.one, tt.two} {
				for i := range n {
					tasks = append(tasks, swarmTask(fmt.Sprintf("f%d-%d", slot, i), "web-id", "n1", slot+1, "failed", specV1))
				}
			}
			got, reads := taskRestarts(t, tt.info, tasks...)
			wantRestarts(t, got, tt.want)
			if reads != 1 {
				t.Errorf("/info was read %d times, want once", reads)
			}
		})
	}
}
