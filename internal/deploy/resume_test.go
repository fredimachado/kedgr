package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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

// orderedWeb is the web role with an update order, or the default start-first when order is empty.
func orderedWeb(order string, replicas, attempts int) func(*manifest.App) {
	return func(a *manifest.App) {
		withReplicasAndStarts(replicas, attempts)(a)
		a.Deploy.Order = order
	}
}

// pausedReleaseFixture has release "first" healthy in each slot: task-1, task-2 and so on.
func pausedReleaseFixture(t *testing.T, s *state.Store, order string, replicas int) (*Controller, *rollingSwarm, state.Operation) {
	t.Helper()
	f := &rollingSwarm{diagFake: newDiagFake()}
	c, _ := diagControllerWithStore(f.diagFake, s)
	c.Engine, c.Hosts = f, hostOf(f)
	first := deployWeb(t, c, s, "first", "a", webManifest("1m", orderedWeb(order, replicas, 3)))
	if first.State != "succeeded" {
		t.Fatalf("first deploy = %s %q", first.State, first.Err)
	}
	return c, f, first
}

// releaseSecond deploys release "second" and waits for its end, however many starts it takes.
func releaseSecond(t *testing.T, c *Controller, m manifest.Manifest) state.Operation {
	t.Helper()
	op, _, err := admit(t, c, t.Context(), Actor{ID: "admin"}, Request{DeployRequest: api.DeployRequest{RequestID: "second", App: "web", Version: digestOfLetter("b"), Manifest: m}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if op, err = c.Store.Operation(t.Context(), op.ID); err != nil {
		t.Fatal(err)
	}
	return op
}

func everySlot(generation string) map[uint64]string {
	return map[uint64]string{1: generation, 2: generation, 3: generation}
}

func TestReleaseSucceedsAfterPausedRetry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		order       string
		fail        []uint64
		failRetries int
		loseOld     bool
		starts      int // of the new version, failed ones included
		resumes     int
	}{
		{name: "second start of the first slot", fail: []uint64{1}, starts: 4, resumes: 1},
		{name: "third start of the second slot", fail: []uint64{2}, failRetries: 1, starts: 5, resumes: 1},
		{name: "a slot fails after another recovered", fail: []uint64{1, 3}, starts: 5, resumes: 2},
		{name: "nothing left to replace", fail: []uint64{3}, loseOld: true, starts: 4, resumes: 1},
		{name: "stop-first, second start of the first slot", order: manifest.StopFirst, fail: []uint64{1}, starts: 4, resumes: 1},
		{name: "stop-first, third start of the last slot", order: manifest.StopFirst, fail: []uint64{3}, failRetries: 1, starts: 5, resumes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openDurableStore(t)
			synctest.Test(t, func(t *testing.T) {
				c, f, _ := pausedReleaseFixture(t, s, tc.order, 3)
				before, err := f.InspectService(t.Context(), "id")
				if err != nil {
					t.Fatal(err)
				}
				f.fail, f.failRetries, f.loseOld = tc.fail, tc.failRetries, tc.loseOld
				second := releaseSecond(t, c, webManifest("1m", orderedWeb(tc.order, 3, 3)))
				if second.State != "succeeded" {
					t.Fatalf("second deploy = %s %q %q", second.State, second.Err, second.Reason)
				}
				if got := f.running(); !maps.Equal(got, everySlot(second.ID)) {
					t.Errorf("generation of each slot = %v", got)
				}
				if f.stoppedTooSoon {
					t.Error("an old container was stopped before its replacement was healthy")
				}
				if got := f.started - 3; got != tc.starts {
					t.Errorf("Swarm started %d tasks of the new version, want %d", got, tc.starts)
				}
				if len(f.sent) != 1+tc.resumes {
					t.Errorf("updates sent = %d, want the release and %d resumes", len(f.sent), tc.resumes)
				}
				for _, spec := range f.sent {
					if string(spec) != string(f.sent[0]) {
						t.Errorf("resume sent another spec: %s, want %s", spec, f.sent[0])
					}
				}
				intents, err := s.Intents(t.Context(), second.ID)
				if err != nil {
					t.Fatal(err)
				}
				intents = slices.DeleteFunc(intents, func(i state.Intent) bool { return i.Kind == "barrier" })
				if len(intents) != 1 || intents[0].SeenVersion != before.Version || string(intents[0].Before) != string(before.Spec) || string(intents[0].Desired) != string(f.sent[0]) {
					t.Errorf("journaled intents = %+v, want the original update alone", intents)
				}
			})
		})
	}
}

func TestReleaseGivesUpWhilePaused(t *testing.T) {
	for _, tc := range []struct {
		name        string
		order       string
		fail        []uint64
		failRetries int
		limit       int
		window      string
		wantReason  string
		wantSent    int
		kept        []string // the tasks of the first release that never stop
	}{
		{"one attempt", "", []uint64{2}, -1, 1, "2m", "(gave up after 1 failed starts)", 2, []string{"task-2", "task-3"}},
		{"three attempts", "", []uint64{2}, -1, 3, "2m", "(gave up after 3 failed starts)", 2, []string{"task-2", "task-3"}},
		{"ten attempts", "", []uint64{2}, -1, 10, "2m", "(gave up after 10 failed starts)", 2, []string{"task-2", "task-3"}},
		{"attempts spent in two slots", "", []uint64{1, 2}, 0, 2, "2m", "(gave up after 2 failed starts)", 3, []string{"task-3"}},
		{"the progress window ends first", "", []uint64{2}, -1, 10, "20s", "", 2, []string{"task-2", "task-3"}},
		{"stop-first, the first slot fails", manifest.StopFirst, []uint64{1}, -1, 3, "2m", "(gave up after 3 failed starts); role web used stop-first updates, so capacity may have been reduced", 2, []string{"task-2", "task-3"}},
		{"stop-first, a slot fails after another completed", manifest.StopFirst, []uint64{2}, -1, 3, "2m", "(gave up after 3 failed starts); role web used stop-first updates, so capacity may have been reduced", 2, []string{"task-3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openDurableStore(t)
			synctest.Test(t, func(t *testing.T) {
				c, f, first := pausedReleaseFixture(t, s, tc.order, 3)
				f.fail, f.failRetries = tc.fail, tc.failRetries
				start := time.Now()
				second := releaseSecond(t, c, webManifest(tc.window, orderedWeb(tc.order, 3, tc.limit)))
				if second.State != "rolled_back" || !strings.HasSuffix(second.Reason, tc.wantReason) || (tc.wantReason == "" && strings.Contains(second.Reason, "gave up")) {
					t.Errorf("second deploy = %s %q %q, want rolled_back %q", second.State, second.Err, second.Reason, tc.wantReason)
				}
				if elapsed := time.Since(start); tc.window == "20s" && (elapsed < 20*time.Second || elapsed > 30*time.Second) {
					t.Errorf("the release ended after %v, want its 20s window", elapsed)
				}
				if len(f.sent) != tc.wantSent {
					t.Errorf("updates sent = %d, want %d", len(f.sent), tc.wantSent)
				}
				if got := f.running(); !maps.Equal(got, everySlot(first.ID)) {
					t.Errorf("generation of each slot = %v, want the first release", got)
				}
				for _, id := range tc.kept {
					if !slices.ContainsFunc(f.tasks, func(task engine.ServiceTask) bool { return task.ID == id && task.State == "running" }) {
						t.Errorf("%s stopped, want %v kept", id, tc.kept)
					}
				}
			})
		})
	}
}

// restartWeb restarts the web app and waits for the end of the operation.
func restartWeb(t *testing.T, c *Controller) state.Operation {
	t.Helper()
	op, _, err := admit(t, c, t.Context(), Actor{ID: "admin"}, Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: "web"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if op, err = c.Store.Operation(t.Context(), op.ID); err != nil {
		t.Fatal(err)
	}
	return op
}

func TestRestartSucceedsAfterPausedRetry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		order   string
		noDelay bool // the release is from before Kedgr sent a delay
	}{
		{name: "start-first"},
		{name: "stop-first", order: manifest.StopFirst},
		{name: "stop-first without a delay", order: manifest.StopFirst, noDelay: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openDurableStore(t)
			synctest.Test(t, func(t *testing.T) {
				c, f, _ := pausedReleaseFixture(t, s, tc.order, 3)
				if tc.noDelay {
					f.spec = edited(t, f.spec, func(spec, _ map[string]any) { delete(spec["UpdateConfig"].(map[string]any), "Delay") })
				}
				f.fail = []uint64{1}
				op := restartWeb(t, c)
				if op.State != "succeeded" {
					t.Fatalf("restart = %s %q %q", op.State, op.Err, op.Reason)
				}
				if got := f.running(); !maps.Equal(got, everySlot(op.ID)) {
					t.Errorf("generation of each slot = %v, want the restart", got)
				}
				if f.stoppedTooSoon {
					t.Error("an old container was stopped before its replacement was healthy")
				}
				if got := f.started - 3; got != 4 {
					t.Errorf("Swarm started %d new tasks, want one failed and three healthy", got)
				}
				if len(f.sent) != 2 || string(f.sent[0]) != string(f.sent[1]) || specFailureAction(f.sent[0]) != "pause" {
					t.Errorf("updates sent = %s, want a pausing restart and the same spec again", f.sent)
				}
				if live, err := f.InspectService(t.Context(), "id"); err != nil || live.UpdateStatus.State != "completed" {
					t.Errorf("update after the restart = %q, %v, want completed", live.UpdateStatus.State, err)
				}
				if drift, err := c.Drift(t.Context(), "web"); err != nil || len(drift.Lines) != 0 {
					t.Errorf("drift after the restart = %q, %v, want none", drift.Lines, err)
				}
			})
		})
	}
}

func TestFailedRestartKeepsTheOldTasks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order string
		kept  []string
	}{
		{"start-first", "", []string{"task-1", "task-2", "task-3"}},
		{"stop-first", manifest.StopFirst, []string{"task-2", "task-3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openDurableStore(t)
			synctest.Test(t, func(t *testing.T) {
				c, f, first := pausedReleaseFixture(t, s, tc.order, 3)
				before, err := f.InspectService(t.Context(), "id")
				if err != nil {
					t.Fatal(err)
				}
				requireKept := func(when string) {
					t.Helper()
					for _, id := range tc.kept {
						if !slices.ContainsFunc(f.tasks, func(task engine.ServiceTask) bool { return task.ID == id && task.State == "running" }) {
							t.Errorf("%s stopped %s, want %v kept", id, when, tc.kept)
						}
					}
				}
				f.fail, f.failRetries = []uint64{1}, -1
				start := time.Now()
				op := restartWeb(t, c)
				if op.State != "recovery_required" {
					t.Fatalf("restart = %s %q %q, want recovery_required", op.State, op.Err, op.Reason)
				}
				if got, want := time.Since(start), serviceCleanupAllowance+3*time.Minute; got != want {
					t.Errorf("the restart ended after %v, want its allowance %v", got, want)
				}
				if len(f.sent) != 1 {
					t.Errorf("updates sent = %d, want the restart alone", len(f.sent))
				}
				requireKept("during the restart")

				recoverWithin(t, c)
				assertRecovered(t, c, op, "interrupted")
				if len(f.sent) != 2 || !sameSpec(f.spec, continuing(before.Spec)) {
					t.Errorf("live = %s after %d updates, want the previous spec with continue after 2", f.spec, len(f.sent))
				}
				if got := f.running(); !maps.Equal(got, everySlot(first.ID)) {
					t.Errorf("generation of each slot = %v, want the first release", got)
				}
				requireKept("by the recovery")
			})
		})
	}
}

func TestOneStopFirstReplicaNeverRunsTwice(t *testing.T) {
	for _, tc := range []struct {
		name        string
		failRetries int
		want        string
		sent        []string // the order and failure action of each update
	}{
		{"the second start is healthy", 0, "succeeded", []string{"stop-first pause", "stop-first pause"}},
		{"no start is healthy", -1, "rolled_back", []string{"stop-first pause", "stop-first continue"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openDurableStore(t)
			synctest.Test(t, func(t *testing.T) {
				c, f, first := pausedReleaseFixture(t, s, manifest.StopFirst, 1)
				f.fail, f.failRetries = []uint64{1}, tc.failRetries
				f.refuse = func(spec json.RawMessage) error {
					if specGeneration(spec) == first.ID && slices.ContainsFunc(f.tasks, func(task engine.ServiceTask) bool { return !taskEnded(task.State) }) {
						t.Errorf("the restore was sent while a container ran: %+v", f.tasks)
					}
					return nil
				}
				second := releaseSecond(t, c, webManifest("1m", orderedWeb(manifest.StopFirst, 1, 3)))
				if second.State != tc.want {
					t.Errorf("second deploy = %s %q %q, want %s", second.State, second.Err, second.Reason, tc.want)
				}
				generation := second.ID
				if tc.want == "rolled_back" {
					generation = first.ID
				}
				if got, want := f.running(), map[uint64]string{1: generation}; !maps.Equal(got, want) {
					t.Errorf("generation of each slot = %v, want %v", got, want)
				}
				if f.overlapped {
					t.Error("two containers ran at the same time")
				}
				var sent []string
				for _, spec := range f.sent {
					sent = append(sent, specUpdateOrder(spec)+" "+specFailureAction(spec))
				}
				if !slices.Equal(sent, tc.sent) {
					t.Errorf("updates sent = %v, want %v", sent, tc.sent)
				}
			})
		})
	}
}

func TestLostResumeRestoresThePreviousRelease(t *testing.T) {
	s := openDurableStore(t)
	synctest.Test(t, func(t *testing.T) {
		c, f, first := pausedReleaseFixture(t, s, "", 3)
		f.fail = []uint64{2}
		f.refuse = func(spec json.RawMessage) error {
			if len(f.sent) == 1 && string(spec) == string(f.sent[0]) {
				return &engine.StatusError{Code: 500}
			}
			return nil
		}
		second := releaseSecond(t, c, webManifest("1m", withReplicasAndStarts(3, 3)))
		if second.State != "rolled_back" {
			t.Errorf("second deploy = %s %q %q, want rolled_back", second.State, second.Err, second.Reason)
		}
		if got := f.running(); !maps.Equal(got, everySlot(first.ID)) {
			t.Errorf("generation of each slot = %v, want the first release", got)
		}
		if _, err := s.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("lock after the restore: %v", err)
		}
	})
}

func TestOnlyAPausingUpdateOfRunningTasksResumes(t *testing.T) {
	spec := func(replicas int, generation, action string) json.RawMessage {
		return json.RawMessage(strings.TrimSuffix(string(convergeReplicatedSpec("svc", replicas, generation)), "}") + `,"UpdateConfig":{"Parallelism":1,"FailureAction":"` + action + `"}}`)
	}
	for _, tc := range []struct {
		name            string
		before, desired json.RawMessage
		fails           uint64 // the slot whose first start fails
		want            error
		sent            int
	}{
		{"pausing update", spec(1, "op-old", "pause"), spec(1, "op-new", "pause"), 1, nil, 2},
		{"predecessor without tasks", spec(0, "op-old", "pause"), spec(1, "op-new", "pause"), 1, errNativeUpdateIncomplete, 1},
		{"update that continues", spec(1, "op-old", "pause"), spec(1, "op-new", "continue"), 1, errNativeUpdateIncomplete, 1},
		{"update of the replica count alone", spec(1, "op-new", "pause"), spec(2, "op-new", "pause"), 2, errNativeUpdateIncomplete, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &rollingSwarm{diagFake: newDiagFake(), fail: []uint64{tc.fails}, alwaysPause: true}
				if _, err := f.CreateService(t.Context(), tc.before, nil); err != nil {
					t.Fatal(err)
				}
				f.spec = tc.before // The fake drops a count of 0. Docker does not.
				i := state.Intent{Kind: "update", Role: "web", Name: "svc", ServiceID: "id", Generation: "op-new", Before: tc.before, Desired: tc.desired}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := updateRole(ctx, &journalFake{}, f, "op-new", i, nil, 1, startBudget{limit: 3}, rolloutTiming{drain: time.Minute})
				if !errors.Is(err, tc.want) || len(f.sent) != tc.sent {
					t.Errorf("updateRole = %v after %d updates, want %v after %d", err, len(f.sent), tc.want, tc.sent)
				}
			})
		})
	}
}

func TestRestoreNeverResumes(t *testing.T) {
	s := openDurableStore(t)
	synctest.Test(t, func(t *testing.T) {
		c, f, _ := pausedReleaseFixture(t, s, "", 3)
		f.fail, f.alwaysPause = []uint64{2, 1}, true
		second := releaseSecond(t, c, webManifest("1m", withReplicasAndStarts(3, 1)))
		if second.State != "recovery_required" || len(f.sent) != 2 {
			t.Errorf("second deploy = %s after %d updates, want recovery_required after the release and one restore", second.State, len(f.sent))
		}
	})
}

// pausingUnits pauses each release of a unit once: its first task on the second server fails, and Swarm's next one there is
// healthy 5 s later. The old task there runs until the update is sent again.
type pausingUnits struct {
	*everyServerRoleEngine
	pmu      sync.Mutex
	versions map[string]uint64
	pauses   map[string]unitPause // by service ID, kept after the pause
	sent     []json.RawMessage
}

type unitPause struct {
	since time.Time
	old   engine.ServiceTask
	over  bool
}

func (f *pausingUnits) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	live, err := f.everyServerRoleEngine.InspectService(ctx, name)
	f.pmu.Lock()
	defer f.pmu.Unlock()
	live.Version = f.versions[live.ID] + 1
	if p, ok := f.pauses[live.ID]; ok && !p.over {
		live.UpdateStatus.State = "paused"
	}
	return live, err
}

func (f *pausingUnits) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := f.everyServerRoleEngine.ServiceTasks(ctx, id)
	f.pmu.Lock()
	defer f.pmu.Unlock()
	p, ok := f.pauses[id]
	if err != nil || !ok {
		return tasks, err
	}
	failed := tasks[1]
	failed.ID, failed.ContainerID, failed.State, failed.DesiredState = failed.ID+"-failed", failed.ContainerID+"-failed", "failed", "shutdown"
	if !p.over && time.Since(p.since) < 5*time.Second {
		tasks = tasks[:1]
	}
	if !p.over {
		tasks = append(tasks, p.old)
	}
	return append(tasks, failed), nil
}

func (f *pausingUnits) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	live, err := f.InspectService(ctx, id)
	if err != nil {
		return err
	}
	if version != live.Version {
		return outOfSequence()
	}
	before, err := f.ServiceTasks(ctx, id)
	if err != nil {
		return err
	}
	if err := f.everyServerRoleEngine.UpdateService(ctx, id, version, spec, auth); err != nil {
		return err
	}
	f.pmu.Lock()
	defer f.pmu.Unlock()
	f.versions[id]++
	f.sent = append(f.sent, spec)
	if p, ok := f.pauses[id]; ok {
		p.over = true
		f.pauses[id] = p
	} else if specFailureAction(spec) == "pause" {
		old := before[1]
		old.ID, old.ContainerID = old.ID+"-old", old.ContainerID+"-old"
		f.pauses[id] = unitPause{since: time.Now(), old: old}
	}
	return nil
}

func TestPausedReleaseResumesEachUnitInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		units := &pausingUnits{everyServerRoleEngine: e, versions: map[string]uint64{}, pauses: map[string]unitPause{}}
		f.ctrl.Engine, f.ctrl.Hosts = units, everyServerHosts{host: units, nodes: e.nodes}
		// Each unit fails one start, so attempts that the units shared would run out in the second one.
		m := everyServerManifest(t, `,"deploy":{"start_attempts":2}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		if op := f.deploy("first", "api", "ghcr.io/acme/api@"+digestOfLetter("a"), m); op.State != "succeeded" {
			t.Fatalf("first deploy = %s %q %q", op.State, op.Err, op.Reason)
		}

		const unit1, unit2 = "demo-test-api-web", "demo-test-api-web-2"
		e.calls.reset()
		firstDone := false
		e.onUpdate = func(name string) {
			if name != unit2 || firstDone {
				return
			}
			active, err := f.store.Active(t.Context())
			if err != nil {
				t.Errorf("read the running release: %v", err)
				return
			}
			intents, err := f.store.Intents(t.Context(), active.ID)
			if err != nil || len(intents) == 0 || intents[0].Name != unit1 || intents[0].Phase != "verified" {
				t.Errorf("intents at the first update of unit 2 = %+v, %v, want unit 1 verified", intents, err)
			}
			firstDone = true
		}
		op := f.deploy("second", "api", "ghcr.io/acme/api@"+digestOfLetter("b"), m)
		if op.State != "succeeded" {
			t.Errorf("second deploy = %s %q %q", op.State, op.Err, op.Reason)
		}
		want := []string{"service update " + unit1, "service update " + unit1, "service update " + unit2, "service update " + unit2}
		if got := e.calls.all(); !slices.Equal(got, want) {
			t.Fatalf("calls = %v, want one update and one resume of each unit in order", got)
		}
		for n := 0; n < len(units.sent); n += 2 {
			if string(units.sent[n]) != string(units.sent[n+1]) {
				t.Errorf("resume sent another spec: %s, want %s", units.sent[n+1], units.sent[n])
			}
		}
		events, err := f.store.EventsAfter(t.Context(), op.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		var milestones []string
		for _, ev := range events {
			if ev.Kind == "rollout" {
				milestones = append(milestones, string(ev.Data))
			}
		}
		if want := []string{string(rolloutMilestone("web", "started").Data), string(rolloutMilestone("web", "ready").Data)}; !slices.Equal(milestones, want) {
			t.Errorf("rollout milestones = %v, want %v", milestones, want)
		}
	})
}

func TestPausedRestartResumesEachUnitInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		units := &pausingUnits{everyServerRoleEngine: e, versions: map[string]uint64{}, pauses: map[string]unitPause{}}
		f.ctrl.Engine, f.ctrl.Hosts = units, everyServerHosts{host: units, nodes: e.nodes}
		m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		if op := f.deploy("first", "api", "ghcr.io/acme/api@"+digestOfLetter("a"), m); op.State != "succeeded" {
			t.Fatalf("deploy = %s %q %q", op.State, op.Err, op.Reason)
		}

		const unit1, unit2 = "demo-test-api-web", "demo-test-api-web-2"
		e.calls.reset()
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: "api"}})
		if op.State != "succeeded" {
			t.Errorf("restart = %s %q %q", op.State, op.Err, op.Reason)
		}
		want := []string{"service update " + unit1, "service update " + unit1, "service update " + unit2, "service update " + unit2}
		if got := e.calls.all(); !slices.Equal(got, want) {
			t.Fatalf("calls = %v, want one update and one resume of each unit in order", got)
		}
		for n := 0; n < len(units.sent); n += 2 {
			if string(units.sent[n]) != string(units.sent[n+1]) {
				t.Errorf("resume sent another spec: %s, want %s", units.sent[n+1], units.sent[n])
			}
		}
	})
}

// resumeSwarm is a paused service whose failed slot has recovered. A write gets the answer err and leaves the service as
// after returns it.
type resumeSwarm struct {
	*watchPollReader
	serviceMutator
	auth       *engine.RegistryAuth
	desired    json.RawMessage
	err        error
	after      func(live *engine.ServiceSnapshot)
	inspectErr error
	versions   []uint64
}

func (f *resumeSwarm) InspectService(ctx context.Context, id string) (engine.ServiceSnapshot, error) {
	if f.inspectErr != nil && len(f.versions) > 0 {
		return engine.ServiceSnapshot{}, f.inspectErr
	}
	return f.watchPollReader.InspectService(ctx, id)
}

func (f *resumeSwarm) UpdateService(_ context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	if id != "svc-1" || string(spec) != string(f.desired) || auth != f.auth {
		return errors.New("the resume names another service, spec or credential")
	}
	f.versions = append(f.versions, version)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.versions) == 1 {
		f.after(&f.polls[0].service)
		return f.err
	}
	f.polls[0].service.Version, f.polls[0].service.UpdateStatus.State = version+1, "completed"
	return nil
}

func TestResumeRequiresProofBeyondMatchingSpec(t *testing.T) {
	goal := replicatedRetryGoal(t, 1)
	unchanged := func(*engine.ServiceSnapshot) {}
	done := func(live *engine.ServiceSnapshot) {
		live.Version, live.UpdateStatus.State = retryVersion+1, "completed"
	}
	pausedAgain := func(live *engine.ServiceSnapshot) { live.Version = retryVersion + 1 }
	lost, serverError, badRequest := errors.New("connection reset"), &engine.StatusError{Code: 500}, &engine.StatusError{Code: 400}
	unreadable := errors.New("unavailable")
	once, twice := []uint64{retryVersion}, []uint64{retryVersion, retryVersion + 1}

	for _, tc := range []struct {
		name       string
		err        error
		after      func(*engine.ServiceSnapshot)
		inspectErr error
		want       error
		versions   []uint64
		elapsed    time.Duration
	}{
		{name: "written", after: done, versions: once},
		{name: "written, and the service pauses again", after: pausedAgain, versions: twice},
		{name: "written, but still read as paused at the old version", after: unchanged, want: errServiceHealthDeadline, versions: once, elapsed: time.Minute},
		{name: "answer lost, written", err: lost, after: done, versions: once},
		{name: "server error, written", err: serverError, after: done, versions: once},
		{name: "refused, written before the refusal", err: outOfSequence(), after: done, versions: once},
		{name: "refused, the version moved and the pause stayed", err: outOfSequence(), after: pausedAgain, versions: twice},
		{name: "answer lost, not written", err: lost, after: unchanged, want: errServiceUpdateUncertain, versions: once, elapsed: unansweredUpdateWait},
		{name: "server error, not written", err: serverError, after: unchanged, want: errServiceUpdateUncertain, versions: once, elapsed: unansweredUpdateWait},
		{name: "bad request", err: badRequest, after: unchanged, want: errServiceUpdateUncertain, versions: once},
		{name: "answer lost, service unreadable", err: lost, after: done, inspectErr: unreadable, want: errServiceUpdateUncertain, versions: once, elapsed: unansweredUpdateWait},
		{name: "another spec was written", err: outOfSequence(), after: func(live *engine.ServiceSnapshot) {
			live.Version, live.Spec = retryVersion+1, convergeReplicatedSpec("svc", 1, "op-other")
		}, want: errVerifiedServiceChanged, versions: once},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &resumeSwarm{
					watchPollReader: retryReader(t, goal, retryPoll{
						tasks:   []engine.ServiceTask{newSlot("fail-1", "shutdown", "failed", 1), newSlot("retry-1", "running", "running", 1)},
						healthy: []string{"retry-1"},
					}),
					auth: &engine.RegistryAuth{}, desired: goal.spec, err: tc.err, after: tc.after, inspectErr: tc.inspectErr,
				}
				start := time.Now()
				w := retryWatch(goal, 3, rolloutTiming{cutoff: start.Add(time.Minute)})
				i := state.Intent{Role: "web", Name: "svc", ServiceID: "svc-1", Desired: goal.spec}
				w.resume = func(ctx context.Context, version uint64) error { return resumeUpdate(ctx, f, i, f.auth, version) }
				_, err := w.wait(t.Context(), f)
				if !errors.Is(err, tc.want) || !slices.Equal(f.versions, tc.versions) || time.Since(start) != tc.elapsed {
					t.Errorf("wait = %v after %v with writes at %v, want %v after %v with %v", err, time.Since(start), f.versions, tc.want, tc.elapsed, tc.versions)
				}
			})
		})
	}
}

func TestResumeIsNoProgress(t *testing.T) {
	for _, tc := range []struct {
		name     string
		replicas int
		want     error
		ended    time.Duration
	}{
		// The window that started when the second slot was first healthy, after 10 s.
		{"a slot waits for its turn", 3, errServiceHealthDeadline, 40 * time.Second},
		// The 10 s drain and its margin, from the first time that every slot was healthy.
		{"every slot was healthy once", 2, errServiceDrainDeadline, 20*time.Second + rolloutVerificationGrace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				goal := replicatedRetryGoal(t, tc.replicas)
				start := time.Now()
				w := retryWatch(goal, 10, rolloutTiming{window: 30 * time.Second, cutoff: start.Add(30 * time.Second), drain: 10 * time.Second})
				r := retryReader(t, goal, retryPoll{healthy: []string{"done-1", "retry-2", "again-2"}})
				var resumes []time.Duration
				w.resume = func(context.Context, uint64) error { resumes = append(resumes, time.Since(start)); return nil }
				// Slot 2 is healthy from 10 s to 20 s, and again from 30 s. Swarm pauses at both failures.
				r.onInspect = func(context.Context, int) (bool, engine.ServiceSnapshot, error) {
					live := r.polls[0].service
					live.Version += uint64(len(resumes))
					if len(resumes) == 2 || (len(resumes) == 1 && time.Since(start) < 20*time.Second) {
						live.UpdateStatus.State = "updating"
					}
					return true, live, nil
				}
				r.onTasks = func(context.Context, int) (bool, []engine.ServiceTask, error) {
					since := time.Since(start)
					tasks := []engine.ServiceTask{newSlot("done-1", "running", "running", 1), newSlot("fail-2", "shutdown", "failed", 2), oldSlot("old", uint64(tc.replicas))}
					switch {
					case since >= 30*time.Second:
						tasks = append(tasks, newSlot("again-2", "running", "running", 2))
					case since >= 20*time.Second:
						tasks = append(tasks, newSlot("retry-2", "shutdown", "failed", 2))
					case since >= 10*time.Second:
						tasks = append(tasks, newSlot("retry-2", "running", "running", 2))
					}
					return true, tasks, nil
				}
				_, err := w.wait(t.Context(), r)
				if want := []time.Duration{10 * time.Second, 30 * time.Second}; !slices.Equal(resumes, want) {
					t.Errorf("resumes after %v, want %v", resumes, want)
				}
				if ended := time.Since(start); !errors.Is(err, tc.want) || ended != tc.ended {
					t.Errorf("wait = %v after %v, want %v after %v", err, ended, tc.want, tc.ended)
				}
			})
		})
	}
}

func TestAbsentStatusCompletesOnlyARepeatedSpec(t *testing.T) {
	goal := replicatedRetryGoal(t, 2)
	first, second := newSlot("new-1", "running", "running", 1), newSlot("new-2", "running", "running", 2)
	for _, tc := range []struct {
		name    string
		change  func(*pollFixture)
		want    convergence
		verdict finalFailureKind
	}{
		{"nothing left to replace", func(*pollFixture) {}, settled{}, 0},
		{"the previous spec is another release", func(p *pollFixture) { p.service.PreviousSpec = convergeReplicatedSpec("svc", 2, "op-old") }, progressing{missing: missingCompletion}, finalUpdateIncomplete},
		{"no previous spec", func(p *pollFixture) { p.service.PreviousSpec = nil }, progressing{missing: missingCompletion}, finalUpdateIncomplete},
		{"a replica is not healthy", func(p *pollFixture) { p.health["c-new-2"] = "starting" }, progressing{missing: missingHealth}, finalHealth},
		{"an old task still runs", func(p *pollFixture) { p.tasks = append(p.tasks, oldSlot("old-2", 2)) }, progressing{missing: missingDrain}, finalDrain},
		{"a new task too many", func(p *pollFixture) { p.tasks = append(p.tasks, newSlot("new-3", "running", "starting", 2)) }, progressing{missing: missingDrain}, finalDrain},
		{"still updating", func(p *pollFixture) { p.service.UpdateStatus.State = "updating" }, progressing{missing: missingCompletion}, finalUpdateIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := retryReader(t, goal, retryPoll{tasks: []engine.ServiceTask{first, second}, healthy: []string{"new-1", "new-2"}})
				r.polls[0].service.UpdateStatus = engine.UpdateStatus{}
				r.polls[0].service.PreviousSpec = goal.spec
				tc.change(&r.polls[0])
				got := newRolloutWatch(goal, startBudget{}, rolloutTiming{}).Converge(t.Context(), r).state
				if done, ok := got.(settled); ok {
					done.deadline = time.Time{}
					got = done
				}
				assertConvergence(t, got, tc.want)

				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := newRolloutWatch(goal, startBudget{}, rolloutTiming{}).verify(ctx, r)
				if tc.verdict == 0 {
					if err != nil {
						t.Errorf("final verification: %v", err)
					}
				} else if final := (finalRolloutFailure{}); !errors.As(err, &final) || final.kind != tc.verdict {
					t.Errorf("final verification: %v, want failure %d", err, tc.verdict)
				}
			})
		})
	}
}
