package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// swarmTasks is a runtimeEngine whose tasks follow the spec as Swarm's replicated orchestrator moves them (swarmkit v2.0.0
// controlapi/service.go UpdateService, orchestrator/replicated/services.go reconcile, update/updater.go Run,
// orchestrator/task.go IsTaskDirty).
type swarmTasks struct {
	runtimeEngine
	mu               sync.Mutex
	tasks            []engine.ServiceTask // each task's Spec is the task template it was started from
	started          int                  // numbers the tasks it starts: "task-1", container "c-1"
	writes           []string             // "forward" or "restore", one per accepted UpdateService
	pendingReconcile bool
	reconcile        <-chan struct{}            // when set, Swarm has not acted on the last write until it is closed
	stopped          <-chan struct{}            // when set, a removed task keeps running (desired "remove") until it is closed
	unready          map[string]<-chan struct{} // container ID: its health reads "starting" until the channel is closed
	failing          bool                       // an added task is "failed" and never runs
	workerScope      bool                       // health of a container without a valid kedgr.project and kedgr.environment is refused
	failListing      int                        // the next failListing calls of ServiceTasks return an error
	onListing        func([]engine.ServiceTask) // called with each listing just before it is returned
}

func specReplicasAndTemplate(raw json.RawMessage) (int, json.RawMessage, map[string]string, string) {
	var s struct {
		Mode struct {
			Replicated *struct{ Replicas int }
		}
		TaskTemplate struct {
			ContainerSpec struct {
				Image  string
				Labels map[string]string
			}
		}
	}
	_ = json.Unmarshal(raw, &s)
	replicas := 0
	if s.Mode.Replicated != nil {
		replicas = s.Mode.Replicated.Replicas
	}
	tpl, _ := taskTemplateRaw(raw)
	return replicas, tpl, s.TaskTemplate.ContainerSpec.Labels, s.TaskTemplate.ContainerSpec.Image
}

func (f *swarmTasks) newTaskLocked(slot uint64, tpl json.RawMessage, labels map[string]string, image string, failing bool) engine.ServiceTask {
	f.started++
	id := fmt.Sprintf("task-%d", f.started)
	cid := fmt.Sprintf("c-%d", f.started)
	st := "running"
	var exitCode *int
	taskErr := ""
	if failing {
		st = "failed"
		code := 1
		exitCode = &code
		taskErr = "task: non-zero exit (1)"
	}
	return engine.ServiceTask{
		ID:           id,
		ServiceID:    "id",
		ContainerID:  cid,
		Slot:         slot,
		DesiredState: "running",
		State:        st,
		ExitCode:     exitCode,
		Err:          taskErr,
		Image:        image,
		Spec:         append(json.RawMessage(nil), tpl...),
		Labels:       maps.Clone(labels),
	}
}

func (f *swarmTasks) seedTasks() {
	f.mu.Lock()
	defer f.mu.Unlock()
	replicas, tpl, labels, image := specReplicasAndTemplate(f.spec)
	for slot := 1; slot <= replicas; slot++ {
		f.tasks = append(f.tasks, f.newTaskLocked(uint64(slot), tpl, labels, image, false))
	}
}

func (f *swarmTasks) canStopLocked() bool {
	if f.stopped == nil {
		return true
	}
	select {
	case <-f.stopped:
		return true
	default:
		return false
	}
}

func (f *swarmTasks) stepLocked() {
	if f.pendingReconcile {
		ready := true
		if f.reconcile != nil {
			select {
			case <-f.reconcile:
			default:
				ready = false
			}
		}
		if ready {
			f.pendingReconcile = false
			replicas, tpl, labels, image := specReplicasAndTemplate(f.spec)
			var active []int
			usedSlots := map[uint64]bool{}
			for i := range f.tasks {
				if f.tasks[i].DesiredState == "running" {
					active = append(active, i)
					usedSlots[f.tasks[i].Slot] = true
				}
			}
			if len(active) < replicas {
				need := replicas - len(active)
				var slot uint64 = 1
				for added := 0; added < need; slot++ {
					if usedSlots[slot] {
						continue
					}
					usedSlots[slot] = true
					f.tasks = append(f.tasks, f.newTaskLocked(slot, tpl, labels, image, f.failing))
					added++
				}
			} else if len(active) > replicas {
				sort.Slice(active, func(i, j int) bool {
					return f.tasks[active[i]].Slot > f.tasks[active[j]].Slot
				})
				removeCount := len(active) - replicas
				for i := 0; i < removeCount; i++ {
					f.tasks[active[i]].DesiredState = "remove"
				}
			}
			replaced := false
			for i := range f.tasks {
				if f.tasks[i].DesiredState != "running" {
					continue
				}
				if !sameSpec(f.tasks[i].Spec, tpl) {
					slot := f.tasks[i].Slot
					f.tasks[i].DesiredState = "shutdown"
					f.tasks = append(f.tasks, f.newTaskLocked(slot, tpl, labels, image, f.failing))
					replaced = true
				}
			}
			if replaced {
				f.updateStatus.State = "completed"
			}
		}
	}
	if f.canStopLocked() {
		for i := range f.tasks {
			if (f.tasks[i].DesiredState == "remove" || f.tasks[i].DesiredState == "shutdown") && !taskEnded(f.tasks[i].State) {
				f.tasks[i].State = "shutdown"
			}
		}
	}
}

func (f *swarmTasks) InspectService(ctx context.Context, _ string) (engine.ServiceSnapshot, error) {
	f.mu.Lock()
	f.stepLocked()
	live := engine.ServiceSnapshot{
		ID:           "id",
		Version:      f.version,
		Spec:         append(json.RawMessage(nil), f.spec...),
		UpdateStatus: f.updateStatus,
	}
	inspect := f.inspect
	f.mu.Unlock()
	if inspect != nil {
		return inspect(ctx, live)
	}
	return live, nil
}

func (f *swarmTasks) UpdateService(ctx context.Context, _ string, v uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	intents, err := f.store.Intents(ctx, f.op)
	if err != nil || len(intents) != 1 {
		return errors.New("update without durable preimage")
	}
	var dir string
	switch {
	case bytes.Equal(f.spec, intents[0].Before) && bytes.Equal(spec, intents[0].Desired):
		dir = "forward"
	case bytes.Equal(f.spec, intents[0].Desired) && bytes.Equal(spec, intents[0].Before):
		dir = "restore"
	default:
		return errors.New("update without durable preimage")
	}
	if v != f.version {
		return errors.New("stale service version")
	}
	f.updates++
	f.writtenVersion = v
	f.version++
	f.writes = append(f.writes, dir)
	f.spec = append(json.RawMessage(nil), spec...)
	f.updateStatus = engine.UpdateStatus{}
	f.pendingReconcile = true
	f.stepLocked()
	return nil
}

func (f *swarmTasks) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	f.mu.Lock()
	if f.failListing > 0 {
		f.failListing--
		f.mu.Unlock()
		return nil, errors.New("task listing unavailable")
	}
	f.stepLocked()
	out := make([]engine.ServiceTask, len(f.tasks))
	for i, task := range f.tasks {
		task.Labels = maps.Clone(task.Labels)
		task.Spec = append(json.RawMessage(nil), task.Spec...)
		out[i] = task
	}
	hook := f.onListing
	f.mu.Unlock()
	if hook != nil {
		hook(out)
	}
	return out, nil
}

func (f *swarmTasks) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return f.InspectContainerHealth(ctx, t.ContainerID)
}

func (f *swarmTasks) InspectContainerHealth(_ context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found *engine.ServiceTask
	for i := range f.tasks {
		if f.tasks[i].ContainerID == id {
			found = &f.tasks[i]
			break
		}
	}
	if found == nil {
		return "", errors.New("container not found")
	}
	if f.workerScope {
		if !scope.ValidProject(found.Labels[scope.LabelProject]) || !scope.ValidEnvironment(found.Labels[scope.LabelEnvironment]) {
			return "", errors.New("container not owned by Kedgr")
		}
	}
	if ch := f.unready[id]; ch != nil {
		select {
		case <-ch:
		default:
			return "starting", nil
		}
	}
	return "healthy", nil
}

func (f *swarmTasks) liveTasks() []engine.ServiceTask {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stepLocked()
	var out []engine.ServiceTask
	for _, task := range f.tasks {
		if !taskEnded(task.State) {
			task.Labels = maps.Clone(task.Labels)
			out = append(out, task)
		}
	}
	return out
}

func (f *swarmTasks) recordedWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.writes)
}

func (f *swarmTasks) currentSpec() json.RawMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append(json.RawMessage(nil), f.spec...)
}

func (f *swarmTasks) setOnListing(fn func([]engine.ServiceTask)) {
	f.mu.Lock()
	f.onListing = fn
	f.mu.Unlock()
}

func (f *swarmTasks) setFailListing(n int) {
	f.mu.Lock()
	f.failListing = n
	f.mu.Unlock()
}

func (f *swarmTasks) appendTask(task engine.ServiceTask) {
	f.mu.Lock()
	f.tasks = append(f.tasks, task)
	f.mu.Unlock()
}

func labelledScaleFixture(t *testing.T, replicas int, updateState string) (*Controller, *swarmTasks, json.RawMessage) {
	t.Helper()
	s := openDurableStore(t)
	m := dockerManifest(nil)
	app := m.Apps["web"]
	role := app.Roles["web"]
	role.Replicas = &replicas
	app.Roles["web"] = role
	m.Apps["web"] = app
	seedUptimeRelease(t, s, m, boundBinding("existing", "id"))
	spec, err := serviceSpec("test", "proj", "web", "web", "existing", "deploy1", "net",
		"docker.io/example/web@"+digestOfLetter("a"), func(v string) string { return v }, nil, role, manifest.Anywhere{}, "start-first", "1s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	f := &swarmTasks{
		runtimeEngine: runtimeEngine{
			engineAndHost: &boundFake{},
			store:         s,
			version:       9,
			spec:          spec,
			updateStatus:  engine.UpdateStatus{State: updateState},
		},
	}
	f.seedTasks()
	c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
	return c, f, spec
}

func admitSwarmOp(t *testing.T, ctx context.Context, s *state.Store, f *swarmTasks, reqID, kind string) state.Operation {
	t.Helper()
	op, fresh, err := s.Admit(ctx, state.Admission{RequestID: reqID, ActorID: "admin", Kind: kind, App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if !fresh {
		t.Fatalf("admission %q was not fresh", reqID)
	}
	f.mu.Lock()
	f.op = op.ID
	f.mu.Unlock()
	return op
}

func serviceLabelOperation(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var s struct{ Labels map[string]string }
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s.Labels["kedgr.operation"]
}

func TestScaleKeepsRunningTasks(t *testing.T) {
	for _, initialStatus := range []string{"", "completed", "rollback_completed"} {
		name := initialStatus
		if name == "" {
			name = "none"
		}
		t.Run(name, func(t *testing.T) {
			c, f, initialSpec := labelledScaleFixture(t, 2, initialStatus)
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()

				// Scale 2 -> 3.
				op1 := admitSwarmOp(t, ctx, c.Store, f, "scale-up", "scale")
				three := 3
				out := c.runOperation(ctx, op1, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
				if out.State != "succeeded" {
					t.Fatalf("scale 2->3 = %s: %s", out.State, out.Public.Category().Text())
				}
				if err := c.finish(ctx, op1, out, target{}); err != nil {
					t.Fatal(err)
				}
				live := f.liveTasks()
				if len(live) != 3 {
					t.Fatalf("live tasks after 2->3 = %d, want 3", len(live))
				}
				byID := map[string]engine.ServiceTask{}
				for _, task := range live {
					byID[task.ID] = task
				}
				if t1, ok := byID["task-1"]; !ok || t1.Slot != 1 || t1.ContainerID != "c-1" {
					t.Fatalf("task-1 after 2->3 = %+v (present=%v)", t1, ok)
				}
				if t2, ok := byID["task-2"]; !ok || t2.Slot != 2 || t2.ContainerID != "c-2" {
					t.Fatalf("task-2 after 2->3 = %+v (present=%v)", t2, ok)
				}
				if t3, ok := byID["task-3"]; !ok || t3.Labels["kedgr.operation"] != "deploy1" {
					t.Fatalf("added task-3 = %+v (present=%v), want generation deploy1", t3, ok)
				}
				specAfterUp := f.currentSpec()
				if !sameTaskTemplate(initialSpec, specAfterUp) {
					t.Fatalf("scale 2->3 changed TaskTemplate:\nbefore: %s\nafter:  %s", initialSpec, specAfterUp)
				}
				if got := serviceLabelOperation(t, specAfterUp); got != op1.ID {
					t.Fatalf("service label kedgr.operation = %q, want %q", got, op1.ID)
				}
				if got := f.recordedWrites(); !slices.Equal(got, []string{"forward"}) {
					t.Fatalf("writes after 2->3 = %v, want [forward]", got)
				}

				// Scale 3 -> 1 with a distinct request ID (P14).
				op2 := admitSwarmOp(t, ctx, c.Store, f, "scale-down", "scale")
				if op2.ID == op1.ID {
					t.Fatalf("consecutive scales reused operation ID %s", op1.ID)
				}
				one := 1
				out = c.runOperation(ctx, op2, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &one}})
				if out.State != "succeeded" {
					t.Fatalf("scale 3->1 = %s: %s", out.State, out.Public.Category().Text())
				}
				if err := c.finish(ctx, op2, out, target{}); err != nil {
					t.Fatal(err)
				}
				live = f.liveTasks()
				if len(live) != 1 || live[0].ID != "task-1" || live[0].ContainerID != "c-1" {
					t.Fatalf("live tasks after 3->1 = %+v, want only task-1/c-1", live)
				}
			})
		})
	}
}

func TestScaleDownWaitsForRemovedTasksToStop(t *testing.T) {
	c, f, _ := labelledScaleFixture(t, 3, "")
	synctest.Test(t, func(t *testing.T) {
		stopped := make(chan struct{})
		f.stopped = stopped
		op := admitSwarmOp(t, t.Context(), c.Store, f, "scale-down-wait", "scale")
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan state.Outcome, 1)
		done := make(chan struct{})
		one := 1
		go func() {
			defer close(done)
			result <- c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &one}})
		}()
		var stopOnce sync.Once
		release := func() { stopOnce.Do(func() { close(stopped) }) }
		defer func() { release(); cancel(); <-done }()

		synctest.Wait()
		select {
		case out := <-result:
			t.Fatalf("scale down returned before removed tasks stopped: %+v", out)
		default:
		}
		intents, err := c.Store.Intents(ctx, op.ID)
		if err != nil || len(intents) != 1 || intents[0].Phase != "issued" {
			t.Fatalf("intents = %+v, err = %v, want one issued intent", intents, err)
		}

		release()
		select {
		case out := <-result:
			if out.State != "succeeded" {
				t.Fatalf("scale down after stopped = %s: %s", out.State, out.Public.Category().Text())
			}
			if err := c.finish(ctx, op, out, target{}); err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Minute):
			t.Fatal("scale down did not finish after removed tasks stopped")
		}
	})
}

func TestScaleDownStaysPendingUntilTheSurvivorIsHealthy(t *testing.T) {
	c, f, _ := labelledScaleFixture(t, 2, "")
	synctest.Test(t, func(t *testing.T) {
		reconcile := make(chan struct{})
		stopped := make(chan struct{})
		c1Ready := make(chan struct{})
		f.reconcile = reconcile
		f.stopped = stopped
		f.unready = map[string]<-chan struct{}{"c-1": c1Ready}

		alone := make(chan struct{}, 1)
		f.onListing = func(tasks []engine.ServiceTask) {
			select {
			case <-c1Ready:
				return
			default:
			}
			for _, task := range tasks {
				if task.ID == "task-2" && !taskEnded(task.State) {
					return
				}
			}
			select {
			case alone <- struct{}{}:
			default:
			}
		}

		op := admitSwarmOp(t, t.Context(), c.Store, f, "scale-down-p1", "scale")
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan state.Outcome, 1)
		done := make(chan struct{})
		one := 1
		go func() {
			defer close(done)
			result <- c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &one}})
		}()
		var recOnce, stopOnce, c1Once sync.Once
		closeRec := func() { recOnce.Do(func() { close(reconcile) }) }
		closeStop := func() { stopOnce.Do(func() { close(stopped) }) }
		closeC1 := func() { c1Once.Do(func() { close(c1Ready) }) }
		defer func() { closeRec(); closeStop(); closeC1(); cancel(); <-done }()

		// Step 2: while reconcile is open, task-2 still runs and is wanted; scale must stay pending.
		synctest.Wait()
		select {
		case out := <-result:
			t.Fatalf("scale returned before reconcile closed: %+v", out)
		default:
		}

		// Step 3: Swarm keeps slot 1 (unready) and ends task-2.
		closeRec()
		closeStop()

		// Step 4: wait for a listing where task-2 has ended while c-1 is still unready.
		select {
		case <-alone:
		case out := <-result:
			t.Fatalf("returned before the survivor was healthy: %+v", out)
		case <-time.After(10 * time.Minute):
			t.Fatal("worker never observed listing with task-2 ended while c-1 unready")
		}

		// Step 5: worker acted on that listing and must still be waiting with c-1 unready.
		synctest.Wait()
		select {
		case out := <-result:
			t.Fatalf("returned before the survivor was healthy: %+v", out)
		default:
		}

		// Step 6: survivor becomes healthy; scale succeeds.
		closeC1()
		select {
		case out := <-result:
			if out.State != "succeeded" {
				t.Fatalf("scale after survivor healthy = %s: %s", out.State, out.Public.Category().Text())
			}
			if err := c.finish(ctx, op, out, target{}); err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Minute):
			t.Fatal("scale did not finish after survivor became healthy")
		}
	})
}

func TestScaleOfAnAdoptedServiceStampsItOnce(t *testing.T) {
	s := openDurableStore(t)
	image := "docker.io/example/web@" + digestOfLetter("a")
	adoptReq := Request{DeployRequest: api.DeployRequest{App: "web", Adopt: true}}
	public, err := adoptReq.publicRequest()
	if err != nil {
		t.Fatal(err)
	}
	seedUptimeReleaseWithRequest(t, s, dockerManifest(nil), public, boundBinding("existing", "id"))
	// Unlabelled adopted service spec (no Kedgr labels on service or container).
	unlabelled := json.RawMessage(`{"Name":"existing","TaskTemplate":{"Runtime":"container","ContainerSpec":{"Image":"` + image + `","Healthcheck":{"Test":["CMD","true"]}},"Networks":[{"Target":"net"}]},"Mode":{"Replicated":{"Replicas":1}}}`)
	f := &swarmTasks{
		runtimeEngine: runtimeEngine{
			engineAndHost: &boundFake{},
			store:         s,
			version:       9,
			spec:          unlabelled,
		},
		workerScope: true,
	}
	f.seedTasks()
	c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}

	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()

		// First scale 1 -> 2 stamps the template once and replaces task-1.
		op1 := admitSwarmOp(t, ctx, s, f, "adopt-scale-1", "scale")
		two := 2
		out := c.runOperation(ctx, op1, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &two}})
		if out.State != "succeeded" {
			t.Fatalf("first scale of adopted service = %s: %s", out.State, out.Public.Category().Text())
		}
		if err := c.finish(ctx, op1, out, target{}); err != nil {
			t.Fatal(err)
		}
		if got := f.recordedWrites(); !slices.Equal(got, []string{"forward"}) {
			t.Fatalf("writes after first scale = %v, want [forward]", got)
		}
		specAfter1 := f.currentSpec()
		var parsed struct {
			TaskTemplate struct {
				ContainerSpec struct{ Labels map[string]string }
			}
		}
		if err := json.Unmarshal(specAfter1, &parsed); err != nil {
			t.Fatal(err)
		}
		wantContainerLabels := map[string]string{
			"kedgr.project":     "proj",
			"kedgr.environment": "test",
			"kedgr.app":         "web",
			"kedgr.role":        "web",
			"kedgr.operation":   op1.ID,
		}
		if !reflect.DeepEqual(parsed.TaskTemplate.ContainerSpec.Labels, wantContainerLabels) {
			t.Fatalf("container labels after first scale = %v, want %v", parsed.TaskTemplate.ContainerSpec.Labels, wantContainerLabels)
		}
		after1 := f.liveTasks()
		if len(after1) != 2 {
			t.Fatalf("live tasks after first scale = %d, want 2", len(after1))
		}
		keptIDs := map[string]string{}
		for _, task := range after1 {
			if task.ID == "task-1" {
				t.Fatal("task-1 was not replaced when stamping adopted template")
			}
			if task.Labels["kedgr.operation"] != op1.ID {
				t.Fatalf("task %s generation = %q, want %q", task.ID, task.Labels["kedgr.operation"], op1.ID)
			}
			keptIDs[task.ID] = task.ContainerID
		}

		// Second scale 2 -> 3 keeps both tasks and leaves the template unchanged (P14: distinct request ID).
		op2 := admitSwarmOp(t, ctx, s, f, "adopt-scale-2", "scale")
		if op2.ID == op1.ID {
			t.Fatalf("second scale reused operation ID %s", op1.ID)
		}
		three := 3
		out = c.runOperation(ctx, op2, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
		if out.State != "succeeded" {
			t.Fatalf("second scale of adopted service = %s: %s", out.State, out.Public.Category().Text())
		}
		if err := c.finish(ctx, op2, out, target{}); err != nil {
			t.Fatal(err)
		}
		specAfter2 := f.currentSpec()
		if !sameTaskTemplate(specAfter1, specAfter2) || specGeneration(specAfter2) != op1.ID {
			t.Fatalf("second scale changed template or generation (%q != %q)", specGeneration(specAfter2), op1.ID)
		}
		after2 := f.liveTasks()
		if len(after2) != 3 {
			t.Fatalf("live tasks after second scale = %d, want 3", len(after2))
		}
		byID := map[string]engine.ServiceTask{}
		for _, task := range after2 {
			byID[task.ID] = task
		}
		for id, cid := range keptIDs {
			got, ok := byID[id]
			if !ok || got.ContainerID != cid {
				t.Fatalf("second scale did not keep %s/%s: got %+v (present=%v)", id, cid, got, ok)
			}
		}
	})
}

func TestScaleStopsBeforeTheJournalOnAnotherOwnersLabels(t *testing.T) {
	c, f, spec := labelledScaleFixture(t, 2, "")
	var obj map[string]any
	if err := json.Unmarshal(spec, &obj); err != nil {
		t.Fatal(err)
	}
	obj["TaskTemplate"].(map[string]any)["ContainerSpec"].(map[string]any)["Labels"].(map[string]any)["kedgr.project"] = "other"
	tampered, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	f.spec = tampered

	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		op := admitSwarmOp(t, ctx, c.Store, f, "scale-foreign-label", "scale")
		three := 3
		out := c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
		if out.State != "failed" || out.Public.Category().Text() != "operation preflight failed" {
			t.Fatalf("outcome = %s: %s, want failed: operation preflight failed", out.State, out.Public.Category().Text())
		}
		intents, err := c.Store.Intents(ctx, op.ID)
		if err != nil || len(intents) != 0 {
			t.Fatalf("intents = %+v, err = %v, want empty", intents, err)
		}
		if got := f.recordedWrites(); len(got) != 0 {
			t.Fatalf("writes = %v, want empty", got)
		}
		if err := c.finish(ctx, op, out, target{}); err != nil {
			t.Fatal(err)
		}
		if lock, err := c.Store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock = %+v, err = %v, want no lock", lock, err)
		}
	})
}

func pausedUpdateFixture(t *testing.T, status string) (*Controller, *swarmTasks) {
	t.Helper()
	s := openDurableStore(t)
	m := dockerManifest(nil)
	app := m.Apps["web"]
	role := app.Roles["web"]
	two := 2
	role.Replicas = &two
	app.Roles["web"] = role
	m.Apps["web"] = app
	seedUptimeRelease(t, s, m, boundBinding("existing", "id"))
	image := "docker.io/example/web@" + digestOfLetter("a")
	specT1, err := serviceSpec("test", "proj", "web", "web", "existing", "deploy1", "net",
		image, func(v string) string { return v }, []string{"MODE=v1"}, role, manifest.Anywhere{}, "start-first", "1s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	specT2, err := serviceSpec("test", "proj", "web", "web", "existing", "deploy1", "net",
		image, func(v string) string { return v }, []string{"MODE=v2"}, role, manifest.Anywhere{}, "start-first", "1s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	_, tpl1, labels1, img1 := specReplicasAndTemplate(specT1)
	_, tpl2, labels2, img2 := specReplicasAndTemplate(specT2)
	f := &swarmTasks{
		runtimeEngine: runtimeEngine{
			engineAndHost: &boundFake{},
			store:         s,
			version:       9,
			spec:          specT2,
			updateStatus:  engine.UpdateStatus{State: status},
		},
	}
	f.mu.Lock()
	f.tasks = []engine.ServiceTask{
		f.newTaskLocked(1, tpl1, labels1, img1, false),
		f.newTaskLocked(2, tpl2, labels2, img2, false),
	}
	f.mu.Unlock()
	c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
	return c, f
}

func TestScaleRefusesAPausedUpdate(t *testing.T) {
	const (
		wantUpdatePaused   = "the service's last update is paused; deploy or restart the app before scaling"
		wantRollbackPaused = "the service's last rollback is paused; deploy or restart the app before scaling"
	)
	for _, tc := range []struct {
		name        string
		initial     string
		turnsPaused bool
		want        string
	}{
		{"paused", "paused", false, wantUpdatePaused},
		{"rollback_paused", "rollback_paused", false, wantRollbackPaused},
		{"turns paused while the scale waits", "updating", true, wantUpdatePaused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := pausedUpdateFixture(t, tc.initial)
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				op := admitSwarmOp(t, ctx, c.Store, f, "scale-"+tc.name, "scale")
				if tc.turnsPaused {
					sawPostIntent := false
					f.inspect = func(ctx context.Context, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
						intents, err := f.store.Intents(ctx, op.ID)
						if err != nil {
							return live, err
						}
						if len(intents) == 0 {
							live.UpdateStatus.State = "updating"
							return live, nil
						}
						if !sawPostIntent {
							sawPostIntent = true
							live.UpdateStatus.State = "updating"
							return live, nil
						}
						live.UpdateStatus.State = "paused"
						return live, nil
					}
				}
				three := 3
				result := make(chan state.Outcome, 1)
				done := make(chan struct{})
				go func() {
					defer close(done)
					result <- c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
				}()
				defer func() { <-done }()

				var out state.Outcome
				select {
				case out = <-result:
				case <-time.After(10 * time.Minute):
					t.Fatal("scale did not finish")
				}
				if out.State != "failed" || out.Public.Category().Text() != tc.want {
					t.Fatalf("outcome = %s: %q, want failed: %q", out.State, out.Public.Category().Text(), tc.want)
				}
				if !PublicMessage(tc.want) {
					t.Fatalf("PublicMessage(%q) = false", tc.want)
				}
				if got := f.recordedWrites(); len(got) != 0 {
					t.Fatalf("writes = %v, want empty", got)
				}
				live := f.liveTasks()
				foundTask1 := false
				for _, task := range live {
					if task.ID == "task-1" && task.ContainerID == "c-1" {
						foundTask1 = true
					}
				}
				if !foundTask1 {
					t.Fatalf("task-1/c-1 missing from live tasks: %+v", live)
				}
				intents, err := c.Store.Intents(ctx, op.ID)
				if err != nil || len(intents) != 1 || intents[0].Phase != "intent" {
					t.Fatalf("intents = %+v, err = %v, want one intent in phase intent", intents, err)
				}
				if err := c.finish(ctx, op, out, target{}); err != nil {
					t.Fatal(err)
				}
				if lock, err := c.Store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
					t.Fatalf("lock = %+v, err = %v, want no lock", lock, err)
				}
			})
		})
	}
}

func TestScaleDryRunReportsTheLastUpdate(t *testing.T) {
	const waits = "role web: the service's last update is still in progress; the scale waits for it to end"
	for _, tc := range []struct {
		name, kind, status string
		unlabelled         bool
		wantErr            string
		wantNotes          []string
	}{
		{name: "paused", kind: "scale", status: "paused", wantErr: errScaleUpdatePaused.Text()},
		{name: "rollback paused", kind: "scale", status: "rollback_paused", wantErr: errScaleRollbackPaused.Text()},
		{name: "updating", kind: "scale", status: "updating", wantNotes: []string{waits}},
		{name: "rolling back", kind: "scale", status: "rollback_started", wantNotes: []string{waits}},
		{name: "settled", kind: "scale", status: "completed"},
		{name: "never updated", kind: "scale"},
		{name: "paused, and the scale replaces the tasks", kind: "scale", status: "paused", unlabelled: true},
		{name: "restart of a paused service", kind: "restart", status: "paused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			c, f := pausedUpdateFixture(t, tc.status)
			if tc.unlabelled {
				f.spec = json.RawMessage(strings.ReplaceAll(string(f.spec), `"kedgr.app"`, `"other"`))
			}
			req := Request{DeployRequest: api.DeployRequest{Kind: tc.kind, App: "web", RequestID: "dry-run", DryRun: true}}
			if tc.kind == "scale" {
				three := 3
				req.Replicas = &three
			}
			plan, err := c.Plan(ctx, Actor{Admin: true}, req)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("Plan = %+v, %v, want %q", plan, err, tc.wantErr)
				}
			} else if err != nil || !slices.Equal(plan.Roles, []string{"web"}) || !slices.Equal(plan.Notes, tc.wantNotes) {
				t.Fatalf("Plan = %+v, %v, want role web and notes %q", plan, err, tc.wantNotes)
			}
			if op, err := c.Store.OperationForRequest(ctx, req.RequestID); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("operation = %+v, err = %v, want none", op, err)
			}
			if lock, err := c.Store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock = %+v, err = %v, want no lock", lock, err)
			}
			if got := f.recordedWrites(); len(got) != 0 {
				t.Fatalf("writes = %v, want none", got)
			}
		})
	}
}

func TestRestartRepairsAPausedUpdate(t *testing.T) {
	c, f := pausedUpdateFixture(t, "paused")
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		op := admitSwarmOp(t, ctx, c.Store, f, "restart-paused", "restart")
		result := make(chan state.Outcome, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			result <- c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "web"}})
		}()
		defer func() { <-done }()

		var out state.Outcome
		select {
		case out = <-result:
		case <-time.After(10 * time.Minute):
			t.Fatal("restart did not finish")
		}
		if out.State != "succeeded" {
			t.Fatalf("restart = %s: %s, want succeeded", out.State, out.Public.Category().Text())
		}
		if got := f.recordedWrites(); !slices.Equal(got, []string{"forward"}) {
			t.Fatalf("writes = %v, want [forward]", got)
		}
		live := f.liveTasks()
		if len(live) != 2 {
			t.Fatalf("live tasks = %d, want 2", len(live))
		}
		for _, task := range live {
			if task.ID == "task-1" || task.ID == "task-2" {
				t.Fatalf("restart did not replace %s", task.ID)
			}
			if task.Labels["kedgr.operation"] != op.ID {
				t.Fatalf("task %s generation = %q, want %q", task.ID, task.Labels["kedgr.operation"], op.ID)
			}
		}
		if err := c.finish(ctx, op, out, target{}); err != nil {
			t.Fatal(err)
		}
		if lock, err := c.Store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock = %+v, err = %v, want no lock", lock, err)
		}
	})
}

func specReplicaCount(t *testing.T, raw json.RawMessage) int {
	t.Helper()
	n, err := replicatedDesiredTasks(raw)
	if err != nil {
		t.Fatalf("replicatedDesiredTasks: %v", err)
	}
	return n
}

func makeCountOnlyIntent(t *testing.T, before json.RawMessage, opID string, replicas int) (state.Intent, json.RawMessage) {
	t.Helper()
	desired, _, err := runtimeSpec(before, state.Binding{App: "web", Role: "web", Name: "existing", ServiceID: "id"}, "proj", "test", opID, "scale", &replicas, 0)
	if err != nil {
		t.Fatal(err)
	}
	return state.Intent{
		Ordinal:     1,
		Kind:        "update",
		Role:        "web",
		Name:        "existing",
		ServiceID:   "id",
		SeenVersion: 9,
		Generation:  opID,
		Before:      before,
		Desired:     desired,
	}, desired
}

func startRecoverAsync(ctx context.Context, c *Controller) (<-chan error, <-chan struct{}) {
	res := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		res <- c.Recover(ctx)
	}()
	return res, done
}

func TestRecoverUndoesAnUnfinishedScaleWithoutReplacingTasks(t *testing.T) {
	assertSurvivors := func(t *testing.T, f *swarmTasks, beforeSpec json.RawMessage, wantReplicas int, wantIDs map[string]string) {
		t.Helper()
		liveSpec := f.currentSpec()
		if got := specReplicaCount(t, liveSpec); got != wantReplicas {
			t.Fatalf("live replicas = %d, want %d", got, wantReplicas)
		}
		if !sameTaskTemplate(beforeSpec, liveSpec) {
			t.Fatalf("recovery changed TaskTemplate:\nbefore: %s\nafter:  %s", beforeSpec, liveSpec)
		}
		live := f.liveTasks()
		if len(live) != len(wantIDs) {
			t.Fatalf("live tasks = %d (%+v), want %d", len(live), live, len(wantIDs))
		}
		byID := map[string]engine.ServiceTask{}
		for _, task := range live {
			byID[task.ID] = task
		}
		for id, cid := range wantIDs {
			got, ok := byID[id]
			if !ok || got.ContainerID != cid {
				t.Fatalf("task %s/%s not preserved: got %+v (present=%v)", id, cid, got, ok)
			}
		}
	}

	assertHeldRecovery := func(t *testing.T, c *Controller, f *swarmTasks, op state.Operation, beforeSpec json.RawMessage, wantReplicas int, wantIDs map[string]string, wantWrites []string, releaseStop func()) {
		t.Helper()
		held := make(chan struct{}, 1)
		f.setOnListing(func(tasks []engine.ServiceTask) {
			for _, task := range tasks {
				if task.DesiredState == "remove" && !taskEnded(task.State) {
					select {
					case held <- struct{}{}:
					default:
					}
					return
				}
			}
		})
		recCtx, recCancel := context.WithCancel(t.Context())
		recRes, recDone := startRecoverAsync(recCtx, c)
		defer func() { releaseStop(); recCancel(); <-recDone }()

		select {
		case <-held:
		case err := <-recRes:
			t.Fatalf("Recover returned before removed task stopped: %v", err)
		case <-time.After(10 * time.Minute):
			t.Fatal("Recover never observed removed task running")
		}
		synctest.Wait()
		select {
		case err := <-recRes:
			t.Fatalf("Recover returned while removed task still ran: %v", err)
		default:
		}
		active, err := c.Store.Active(t.Context())
		if err != nil || active.ID != op.ID {
			t.Fatalf("active = %+v (err=%v), want %s", active, err, op.ID)
		}
		if lock, err := c.Store.Lock(t.Context()); err != nil || lock.OperationID != op.ID {
			t.Fatalf("lock = %+v (err=%v), want held by %s", lock, err, op.ID)
		}
		if got := f.recordedWrites(); !slices.Equal(got, wantWrites) {
			t.Fatalf("writes while pending = %v, want %v", got, wantWrites)
		}

		releaseStop()
		select {
		case err := <-recRes:
			if err != nil {
				t.Fatalf("Recover returned error: %v", err)
			}
		case <-time.After(10 * time.Minute):
			t.Fatal("Recover did not finish after removed task stopped")
		}
		gotOp, err := c.Store.Operation(t.Context(), op.ID)
		if err != nil || gotOp.State != "interrupted" {
			t.Fatalf("operation = %+v (err=%v), want interrupted", gotOp, err)
		}
		if lock, err := c.Store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock after Recover = %+v (err=%v), want no lock", lock, err)
		}
		assertSurvivors(t, f, beforeSpec, wantReplicas, wantIDs)
	}

	t.Run("recorded not written", func(t *testing.T) {
		c, f, beforeSpec := labelledScaleFixture(t, 2, "")
		synctest.Test(t, func(t *testing.T) {
			stopped := make(chan struct{})
			f.stopped = stopped
			var stopOnce sync.Once
			releaseStop := func() { stopOnce.Do(func() { close(stopped) }) }
			defer releaseStop()

			op := admitSwarmOp(t, t.Context(), c.Store, f, "recover-a", "scale")
			intent, _ := makeCountOnlyIntent(t, beforeSpec, op.ID, 3)
			if err := c.Store.RecordIntent(t.Context(), op.ID, intent); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			recCtx, recCancel := context.WithCancel(t.Context())
			recRes, recDone := startRecoverAsync(recCtx, c)
			defer func() { recCancel(); <-recDone }()

			select {
			case err := <-recRes:
				if err != nil {
					t.Fatalf("Recover error: %v", err)
				}
			case <-time.After(10 * time.Minute):
				t.Fatal("Recover did not finish")
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("Recover elapsed %v, want 0", elapsed)
			}
			gotOp, err := c.Store.Operation(t.Context(), op.ID)
			if err != nil || gotOp.State != "interrupted" {
				t.Fatalf("operation = %+v (err=%v), want interrupted", gotOp, err)
			}
			if got := f.recordedWrites(); len(got) != 0 {
				t.Fatalf("writes = %v, want empty", got)
			}
			assertSurvivors(t, f, beforeSpec, 2, map[string]string{"task-1": "c-1", "task-2": "c-2"})
		})
	})

	t.Run("issued added task unhealthy", func(t *testing.T) {
		c, f, beforeSpec := labelledScaleFixture(t, 2, "")
		synctest.Test(t, func(t *testing.T) {
			stopped := make(chan struct{})
			c3Ready := make(chan struct{})
			f.stopped = stopped
			f.unready = map[string]<-chan struct{}{"c-3": c3Ready}
			var stopOnce, c3Once sync.Once
			releaseStop := func() { stopOnce.Do(func() { close(stopped) }) }
			releaseC3 := func() { c3Once.Do(func() { close(c3Ready) }) }
			defer func() { releaseC3(); releaseStop() }()

			shown := make(chan struct{}, 1)
			f.setOnListing(func(tasks []engine.ServiceTask) {
				select {
				case <-c3Ready:
					return
				default:
				}
				for _, task := range tasks {
					if task.ID == "task-3" && task.DesiredState == "running" && task.State == "running" {
						select {
						case shown <- struct{}{}:
						default:
						}
						return
					}
				}
			})

			op := admitSwarmOp(t, t.Context(), c.Store, f, "recover-b", "scale")
			fwdCtx, fwdCancel := context.WithCancel(t.Context())
			fwdRes := make(chan state.Outcome, 1)
			fwdDone := make(chan struct{})
			three := 3
			go func() {
				defer close(fwdDone)
				fwdRes <- c.runOperation(fwdCtx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
			}()
			defer func() { fwdCancel(); <-fwdDone }()

			select {
			case <-shown:
			case out := <-fwdRes:
				t.Fatalf("forward scale finished early: %+v", out)
			case <-time.After(10 * time.Minute):
				t.Fatal("forward scale never showed unhealthy task-3")
			}
			synctest.Wait()
			select {
			case out := <-fwdRes:
				t.Fatalf("forward scale finished while c-3 unready: %+v", out)
			default:
			}
			fwdCancel()
			<-fwdDone

			assertHeldRecovery(t, c, f, op, beforeSpec, 2, map[string]string{"task-1": "c-1", "task-2": "c-2"}, []string{"forward", "restore"}, releaseStop)

			// Invariant I8: a second Recover after a successful one finds no active operation and writes nothing.
			f.setOnListing(nil)
			rec2Ctx, rec2Cancel := context.WithCancel(t.Context())
			rec2Res, rec2Done := startRecoverAsync(rec2Ctx, c)
			defer func() { rec2Cancel(); <-rec2Done }()
			select {
			case err := <-rec2Res:
				if err != nil {
					t.Fatalf("second Recover error: %v", err)
				}
			case <-time.After(10 * time.Minute):
				t.Fatal("second Recover did not finish")
			}
			if _, err := c.Store.Active(t.Context()); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("active after second Recover = %v, want sql.ErrNoRows", err)
			}
			if got := f.recordedWrites(); !slices.Equal(got, []string{"forward", "restore"}) {
				t.Fatalf("writes after second Recover = %v, want [forward restore]", got)
			}
		})
	})

	t.Run("verified not finished", func(t *testing.T) {
		c, f, beforeSpec := labelledScaleFixture(t, 2, "")
		synctest.Test(t, func(t *testing.T) {
			stopped := make(chan struct{})
			f.stopped = stopped
			var stopOnce sync.Once
			releaseStop := func() { stopOnce.Do(func() { close(stopped) }) }
			defer releaseStop()

			op := admitSwarmOp(t, t.Context(), c.Store, f, "recover-c", "scale")
			fwdCtx, fwdCancel := context.WithCancel(t.Context())
			fwdRes := make(chan state.Outcome, 1)
			fwdDone := make(chan struct{})
			three := 3
			go func() {
				defer close(fwdDone)
				fwdRes <- c.runOperation(fwdCtx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
			}()
			defer func() { fwdCancel(); <-fwdDone }()

			select {
			case out := <-fwdRes:
				if out.State != "succeeded" {
					t.Fatalf("forward scale = %+v, want succeeded", out)
				}
			case <-time.After(10 * time.Minute):
				t.Fatal("forward scale did not finish")
			}
			<-fwdDone
			assertHeldRecovery(t, c, f, op, beforeSpec, 2, map[string]string{"task-1": "c-1", "task-2": "c-2"}, []string{"forward", "restore"}, releaseStop)
		})
	})

	t.Run("written journal still intent", func(t *testing.T) {
		c, f, beforeSpec := labelledScaleFixture(t, 2, "")
		synctest.Test(t, func(t *testing.T) {
			stopped := make(chan struct{})
			f.stopped = stopped
			var stopOnce sync.Once
			releaseStop := func() { stopOnce.Do(func() { close(stopped) }) }
			defer releaseStop()

			op := admitSwarmOp(t, t.Context(), c.Store, f, "recover-d", "scale")
			intent, desired := makeCountOnlyIntent(t, beforeSpec, op.ID, 3)
			if err := c.Store.RecordIntent(t.Context(), op.ID, intent); err != nil {
				t.Fatal(err)
			}
			if err := f.UpdateService(t.Context(), "id", 9, desired, nil); err != nil {
				t.Fatal(err)
			}
			intents, err := c.Store.Intents(t.Context(), op.ID)
			if err != nil || len(intents) != 1 || intents[0].Phase != "intent" {
				t.Fatalf("intents = %+v (err=%v), want phase intent", intents, err)
			}
			assertHeldRecovery(t, c, f, op, beforeSpec, 2, map[string]string{"task-1": "c-1", "task-2": "c-2"}, []string{"forward", "restore"}, releaseStop)
		})
	})

	t.Run("from zero", func(t *testing.T) {
		c, f, beforeSpec := labelledScaleFixture(t, 0, "")
		synctest.Test(t, func(t *testing.T) {
			stopped := make(chan struct{})
			c1Ready := make(chan struct{})
			c2Ready := make(chan struct{})
			f.stopped = stopped
			f.unready = map[string]<-chan struct{}{"c-1": c1Ready, "c-2": c2Ready}
			var stopOnce, c1Once, c2Once sync.Once
			releaseStop := func() { stopOnce.Do(func() { close(stopped) }) }
			releaseC1 := func() { c1Once.Do(func() { close(c1Ready) }) }
			releaseC2 := func() { c2Once.Do(func() { close(c2Ready) }) }
			defer func() { releaseC1(); releaseC2(); releaseStop() }()

			shown := make(chan struct{}, 1)
			f.setOnListing(func(tasks []engine.ServiceTask) {
				select {
				case <-c1Ready:
					return
				case <-c2Ready:
					return
				default:
				}
				running := 0
				for _, task := range tasks {
					if (task.ID == "task-1" || task.ID == "task-2") && task.DesiredState == "running" && task.State == "running" {
						running++
					}
				}
				if running == 2 {
					select {
					case shown <- struct{}{}:
					default:
					}
				}
			})

			op := admitSwarmOp(t, t.Context(), c.Store, f, "recover-e", "scale")
			fwdCtx, fwdCancel := context.WithCancel(t.Context())
			fwdRes := make(chan state.Outcome, 1)
			fwdDone := make(chan struct{})
			two := 2
			go func() {
				defer close(fwdDone)
				fwdRes <- c.runOperation(fwdCtx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &two}})
			}()
			defer func() { fwdCancel(); <-fwdDone }()

			select {
			case <-shown:
			case out := <-fwdRes:
				t.Fatalf("forward 0->2 finished early: %+v", out)
			case <-time.After(10 * time.Minute):
				t.Fatal("forward 0->2 never showed both tasks running")
			}
			synctest.Wait()
			select {
			case out := <-fwdRes:
				t.Fatalf("forward 0->2 finished while unready: %+v", out)
			default:
			}
			fwdCancel()
			<-fwdDone

			assertHeldRecovery(t, c, f, op, beforeSpec, 0, map[string]string{}, []string{"forward", "restore"}, releaseStop)
		})
	})

	t.Run("issued added task failed for good", func(t *testing.T) {
		c, f, beforeSpec := labelledScaleFixture(t, 2, "")
		f.failing = true
		synctest.Test(t, func(t *testing.T) {
			stopped := make(chan struct{})
			f.stopped = stopped
			var stopOnce sync.Once
			releaseStop := func() { stopOnce.Do(func() { close(stopped) }) }
			defer releaseStop()

			shown := make(chan struct{}, 1)
			f.setOnListing(func(tasks []engine.ServiceTask) {
				for _, task := range tasks {
					if task.ID == "task-3" && task.State == "failed" {
						select {
						case shown <- struct{}{}:
						default:
						}
						return
					}
				}
			})

			op := admitSwarmOp(t, t.Context(), c.Store, f, "recover-f", "scale")
			fwdCtx, fwdCancel := context.WithCancel(t.Context())
			fwdRes := make(chan state.Outcome, 1)
			fwdDone := make(chan struct{})
			three := 3
			go func() {
				defer close(fwdDone)
				fwdRes <- c.runOperation(fwdCtx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
			}()
			defer func() { fwdCancel(); <-fwdDone }()

			select {
			case <-shown:
			case out := <-fwdRes:
				t.Fatalf("forward scale finished early: %+v", out)
			case <-time.After(10 * time.Minute):
				t.Fatal("forward scale never showed failed task-3")
			}
			synctest.Wait()
			select {
			case out := <-fwdRes:
				t.Fatalf("forward scale finished with failed task-3: %+v", out)
			default:
			}
			fwdCancel()
			<-fwdDone

			f.setOnListing(nil)
			start := time.Now()
			recCtx, recCancel := context.WithCancel(t.Context())
			recRes, recDone := startRecoverAsync(recCtx, c)
			defer func() { recCancel(); <-recDone }()

			select {
			case err := <-recRes:
				if err != nil {
					t.Fatalf("Recover error: %v", err)
				}
			case <-time.After(10 * time.Minute):
				t.Fatal("Recover did not converge immediately with ended failed task")
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("Recover elapsed %v, want 0", elapsed)
			}
			gotOp, err := c.Store.Operation(t.Context(), op.ID)
			if err != nil || gotOp.State != "interrupted" {
				t.Fatalf("operation = %+v (err=%v), want interrupted", gotOp, err)
			}
			if got := f.recordedWrites(); !slices.Equal(got, []string{"forward", "restore"}) {
				t.Fatalf("writes = %v, want [forward restore]", got)
			}
			assertSurvivors(t, f, beforeSpec, 2, map[string]string{"task-1": "c-1", "task-2": "c-2"})
		})
	})
}

func TestRecoverKeepsTheLockWhileARestoredScaleHasSurplus(t *testing.T) {
	c, f, beforeSpec := labelledScaleFixture(t, 2, "")
	synctest.Test(t, func(t *testing.T) {
		stopped := make(chan struct{})
		c3Ready := make(chan struct{})
		f.stopped = stopped
		f.unready = map[string]<-chan struct{}{"c-3": c3Ready}
		var stopOnce, c3Once sync.Once
		releaseStop := func() { stopOnce.Do(func() { close(stopped) }) }
		releaseC3 := func() { c3Once.Do(func() { close(c3Ready) }) }
		defer func() { releaseC3(); releaseStop() }()

		shown := make(chan struct{}, 1)
		f.setOnListing(func(tasks []engine.ServiceTask) {
			select {
			case <-c3Ready:
				return
			default:
			}
			for _, task := range tasks {
				if task.ID == "task-3" && task.DesiredState == "running" && task.State == "running" {
					select {
					case shown <- struct{}{}:
					default:
					}
					return
				}
			}
		})

		op := admitSwarmOp(t, t.Context(), c.Store, f, "recover-lock", "scale")
		fwdCtx, fwdCancel := context.WithCancel(t.Context())
		fwdRes := make(chan state.Outcome, 1)
		fwdDone := make(chan struct{})
		three := 3
		go func() {
			defer close(fwdDone)
			fwdRes <- c.runOperation(fwdCtx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
		}()
		defer func() { fwdCancel(); <-fwdDone }()

		select {
		case <-shown:
		case out := <-fwdRes:
			t.Fatalf("forward scale finished early: %+v", out)
		case <-time.After(10 * time.Minute):
			t.Fatal("forward scale never showed unhealthy task-3")
		}
		synctest.Wait()
		select {
		case out := <-fwdRes:
			t.Fatalf("forward scale finished while c-3 unready: %+v", out)
		default:
		}
		fwdCancel()
		<-fwdDone

		// First Recover with 30s budget while stopped stays open: ends recovery_required with lock held.
		f.setOnListing(nil)
		start := time.Now()
		rec1Ctx, rec1Cancel := context.WithTimeout(t.Context(), 30*time.Second)
		rec1Res, rec1Done := startRecoverAsync(rec1Ctx, c)
		defer func() { rec1Cancel(); <-rec1Done }()

		select {
		case err := <-rec1Res:
			if err != nil {
				t.Fatalf("first Recover error = %v, want nil (marked recovery_required)", err)
			}
		case <-time.After(10 * time.Minute):
			t.Fatal("first Recover did not return at 30s deadline")
		}
		if elapsed := time.Since(start); elapsed != 30*time.Second {
			t.Fatalf("first Recover elapsed %v, want 30s", elapsed)
		}

		// Precondition (P10): a listing read now shows task-3 with desired "remove" and still running.
		tasks, err := f.ServiceTasks(t.Context(), "id")
		if err != nil {
			t.Fatal(err)
		}
		sawRemoving := false
		for _, task := range tasks {
			if task.ID == "task-3" && task.DesiredState == "remove" && task.State == "running" {
				sawRemoving = true
			}
		}
		if !sawRemoving {
			t.Fatalf("precondition failed: task-3 not running with desired remove: %+v", tasks)
		}
		active, err := c.Store.Active(t.Context())
		if err != nil || active.ID != op.ID || active.State != "recovery_required" || active.Err != "service recovery required" {
			t.Fatalf("active = %+v (err=%v), want recovery_required / service recovery required", active, err)
		}
		if lock, err := c.Store.Lock(t.Context()); err != nil || lock.OperationID != op.ID {
			t.Fatalf("lock = %+v (err=%v), want held by %s", lock, err, op.ID)
		}
		if got := f.recordedWrites(); !slices.Equal(got, []string{"forward", "restore"}) {
			t.Fatalf("writes after first Recover = %v, want [forward restore]", got)
		}

		// Second Recover (P13): start while stopped is still open; fresh signal tied to the convergence wait
		// listing (skipping listing 1 which is captureInterrupted).
		retryObserved := make(chan struct{}, 1)
		retryListings := 0
		f.setOnListing(func(tasks []engine.ServiceTask) {
			retryListings++
			if retryListings < 2 {
				return
			}
			for _, task := range tasks {
				if task.ID == "task-3" && task.DesiredState == "remove" && !taskEnded(task.State) {
					select {
					case retryObserved <- struct{}{}:
					default:
					}
					return
				}
			}
		})
		rec2Ctx, rec2Cancel := context.WithCancel(t.Context())
		rec2Res, rec2Done := startRecoverAsync(rec2Ctx, c)
		defer func() { releaseStop(); rec2Cancel(); <-rec2Done }()

		select {
		case <-retryObserved:
		case err := <-rec2Res:
			t.Fatalf("second Recover returned before surplus stopped: %v", err)
		case <-time.After(10 * time.Minute):
			t.Fatal("second Recover never reached convergence wait listing")
		}
		synctest.Wait()
		select {
		case err := <-rec2Res:
			t.Fatalf("second Recover returned while surplus still ran: %v", err)
		default:
		}
		if lock, err := c.Store.Lock(t.Context()); err != nil || lock.OperationID != op.ID {
			t.Fatalf("lock during retry = %+v (err=%v), want held by %s", lock, err, op.ID)
		}
		if got := f.recordedWrites(); !slices.Equal(got, []string{"forward", "restore"}) {
			t.Fatalf("writes during retry = %v, want [forward restore]", got)
		}

		// Close stopped: second Recover finishes interrupted with no further write and releases lock.
		releaseStop()
		select {
		case err := <-rec2Res:
			if err != nil {
				t.Fatalf("second Recover error = %v", err)
			}
		case <-time.After(10 * time.Minute):
			t.Fatal("second Recover did not finish after stopped closed")
		}
		gotOp, err := c.Store.Operation(t.Context(), op.ID)
		if err != nil || gotOp.State != "interrupted" {
			t.Fatalf("operation after retry = %+v (err=%v), want interrupted", gotOp, err)
		}
		if lock, err := c.Store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock after retry = %+v (err=%v), want no lock", lock, err)
		}
		if got := f.recordedWrites(); !slices.Equal(got, []string{"forward", "restore"}) {
			t.Fatalf("writes after retry = %v, want [forward restore]", got)
		}
		if !sameTaskTemplate(beforeSpec, f.currentSpec()) {
			t.Fatalf("template changed after retry")
		}
	})
}

func TestInterruptedScaleAttributesNoTaskFailure(t *testing.T) {
	runFirstScale := func(t *testing.T, ctx context.Context, c *Controller, f *swarmTasks) state.Operation {
		t.Helper()
		op1 := admitSwarmOp(t, ctx, c.Store, f, "diag-scale-1", "scale")
		three := 3
		res := make(chan state.Outcome, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			res <- c.runOperation(ctx, op1, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
		}()
		defer func() { <-done }()
		select {
		case out := <-res:
			if out.State != "succeeded" {
				t.Fatalf("first scale = %+v, want succeeded", out)
			}
			if err := c.finish(ctx, op1, out, target{}); err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Minute):
			t.Fatal("first scale did not finish")
		}
		return op1
	}

	t.Run("prior failed task of same generation", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "")
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			op1 := runFirstScale(t, ctx, c, f)
			code := 1
			f.appendTask(engine.ServiceTask{
				ID:           "task-old-fail",
				ServiceID:    "id",
				ContainerID:  "c-old-fail",
				Slot:         3,
				State:        "failed",
				DesiredState: "shutdown",
				ExitCode:     &code,
				Err:          "task: non-zero exit (1)",
				Labels:       map[string]string{"kedgr.operation": "deploy1"},
			})

			op2 := admitSwarmOp(t, ctx, c.Store, f, "diag-scale-2", "scale")
			if op2.ID == op1.ID {
				t.Fatalf("second scale reused op ID %s", op1.ID)
			}
			intent, _ := makeCountOnlyIntent(t, f.currentSpec(), op2.ID, 4)
			if err := c.Store.RecordIntent(ctx, op2.ID, intent); err != nil {
				t.Fatal(err)
			}

			recCtx, recCancel := context.WithCancel(ctx)
			recRes, recDone := startRecoverAsync(recCtx, c)
			defer func() { recCancel(); <-recDone }()
			select {
			case err := <-recRes:
				if err != nil {
					t.Fatalf("Recover error: %v", err)
				}
			case <-time.After(10 * time.Minute):
				t.Fatal("Recover did not finish")
			}

			gotOp, err := c.Store.Operation(ctx, op2.ID)
			if err != nil || gotOp.State != "interrupted" || gotOp.Reason != "" {
				t.Fatalf("operation = %+v (err=%v), want interrupted with empty Reason", gotOp, err)
			}
			if evidence := storedDiagnostics(t, c.Store, op2.ID); len(evidence) != 0 {
				t.Fatalf("stored diagnostics = %+v, want empty", evidence)
			}
		})
	})

	t.Run("second scale added task failed", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "")
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			op1 := runFirstScale(t, ctx, c, f)
			f.mu.Lock()
			f.failing = true
			f.mu.Unlock()

			shown := make(chan struct{}, 1)
			f.setOnListing(func(tasks []engine.ServiceTask) {
				for _, task := range tasks {
					if task.ID == "task-4" && task.State == "failed" {
						select {
						case shown <- struct{}{}:
						default:
						}
						return
					}
				}
			})

			op2 := admitSwarmOp(t, ctx, c.Store, f, "diag-scale-2", "scale")
			if op2.ID == op1.ID {
				t.Fatalf("second scale reused op ID %s", op1.ID)
			}
			fwdCtx, fwdCancel := context.WithCancel(ctx)
			fwdRes := make(chan state.Outcome, 1)
			fwdDone := make(chan struct{})
			four := 4
			go func() {
				defer close(fwdDone)
				fwdRes <- c.runOperation(fwdCtx, op2, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &four}})
			}()
			defer func() { fwdCancel(); <-fwdDone }()

			select {
			case <-shown:
			case out := <-fwdRes:
				t.Fatalf("second scale finished early: %+v", out)
			case <-time.After(10 * time.Minute):
				t.Fatal("second scale never showed failed task-4")
			}
			synctest.Wait()
			fwdCancel()
			<-fwdDone

			f.setOnListing(nil)
			recCtx, recCancel := context.WithCancel(ctx)
			recRes, recDone := startRecoverAsync(recCtx, c)
			defer func() { recCancel(); <-recDone }()
			select {
			case err := <-recRes:
				if err != nil {
					t.Fatalf("Recover error: %v", err)
				}
			case <-time.After(10 * time.Minute):
				t.Fatal("Recover did not finish")
			}

			gotOp, err := c.Store.Operation(ctx, op2.ID)
			if err != nil || gotOp.State != "interrupted" || gotOp.Reason != "" {
				t.Fatalf("operation = %+v (err=%v), want interrupted with empty Reason", gotOp, err)
			}
			if evidence := storedDiagnostics(t, c.Store, op2.ID); len(evidence) != 0 {
				t.Fatalf("stored diagnostics = %+v, want empty", evidence)
			}
		})
	})

	t.Run("listing unavailable", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "")
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			op1 := runFirstScale(t, ctx, c, f)
			code := 1
			f.appendTask(engine.ServiceTask{
				ID:           "task-old-fail",
				ServiceID:    "id",
				ContainerID:  "c-old-fail",
				Slot:         3,
				State:        "failed",
				DesiredState: "shutdown",
				ExitCode:     &code,
				Err:          "task: non-zero exit (1)",
				Labels:       map[string]string{"kedgr.operation": "deploy1"},
			})

			op2 := admitSwarmOp(t, ctx, c.Store, f, "diag-scale-2", "scale")
			if op2.ID == op1.ID {
				t.Fatalf("second scale reused op ID %s", op1.ID)
			}
			intent, _ := makeCountOnlyIntent(t, f.currentSpec(), op2.ID, 4)
			if err := c.Store.RecordIntent(ctx, op2.ID, intent); err != nil {
				t.Fatal(err)
			}
			f.setFailListing(1)

			recCtx, recCancel := context.WithCancel(ctx)
			recRes, recDone := startRecoverAsync(recCtx, c)
			defer func() { recCancel(); <-recDone }()
			select {
			case err := <-recRes:
				if err != nil {
					t.Fatalf("Recover error: %v", err)
				}
			case <-time.After(10 * time.Minute):
				t.Fatal("Recover did not finish")
			}

			gotOp, err := c.Store.Operation(ctx, op2.ID)
			if err != nil || gotOp.State != "interrupted" || gotOp.Reason != "" {
				t.Fatalf("operation = %+v (err=%v), want interrupted with empty Reason", gotOp, err)
			}
			evidence := storedDiagnostics(t, c.Store, op2.ID)
			if len(evidence) != 1 {
				t.Fatalf("stored diagnostics = %+v, want 1 tasks unavailable item", evidence)
			}
			d := evidence[0]
			if d.Kind != "task" || d.TaskID != "" || d.Container != "" || d.State != "" || d.ExitCode != nil || d.Error != "tasks unavailable" {
				t.Fatalf("diagnostic = %+v, want Kind=task empty task fields and Error=tasks unavailable", d)
			}
		})
	})
}
