package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
)

const retryVersion = 41

// retryPoll is one poll of a release and what a watch that waits for Swarm's retries must say about it.
type retryPoll struct {
	name    string
	status  string // "paused" when empty
	tasks   []engine.ServiceTask
	healthy []string // task IDs
	want    convergence
}

func newSlot(id, desired, state string, slot uint64) engine.ServiceTask {
	return convergeTask(id, "svc-1", "op-new", desired, state, slot, "n1")
}

func oldSlot(id string, slot uint64) engine.ServiceTask {
	return convergeTask(id, "svc-1", "op-old", "running", "running", slot, "n1")
}

func onNode(id, gen, desired, state, node string) engine.ServiceTask {
	return convergeTask(id, "svc-1", gen, desired, state, 0, node)
}

func retryGoal(t *testing.T, desired, before json.RawMessage) serviceGoal {
	t.Helper()
	goal, err := rolloutGoal(taskMatch{serviceID: "svc-1", generation: "op-new"}, desired, before, false)
	if err != nil {
		t.Fatal(err)
	}
	return goal
}

func replicatedRetryGoal(t *testing.T, replicas int) serviceGoal {
	t.Helper()
	return retryGoal(t, convergeReplicatedSpec("svc", replicas, "op-new"), convergeReplicatedSpec("svc", replicas, "op-old"))
}

func retryWatch(goal serviceGoal, limit int, timing rolloutTiming) *rolloutWatch {
	w := newRolloutWatch(goal, startBudget{limit: limit}, timing)
	w.resume = func(context.Context, uint64) error { return nil }
	return w
}

// retryReader answers one poll. A health read of anything but a running task of the new version fails the test.
func retryReader(t *testing.T, goal serviceGoal, p retryPoll) *watchPollReader {
	t.Helper()
	status := p.status
	if status == "" {
		status = "paused"
	}
	fixture := pollFixture{
		service: engine.ServiceSnapshot{
			ID: "svc-1", Version: retryVersion, Spec: goal.spec,
			UpdateStatus:  engine.UpdateStatus{State: status},
			ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
		},
		tasks:  p.tasks,
		nodes:  []engine.Node{{ID: "n1"}, {ID: "n2"}},
		health: map[string]string{},
	}
	for _, id := range p.healthy {
		fixture.health["c-"+id] = "healthy"
	}
	r := newWatchPollReader("svc-1", fixture)
	r.onHealth = func(_ context.Context, _ int, task engine.ServiceTask) (bool, string, error) {
		if task.State != "running" || !goal.candidate.matches(task) {
			t.Errorf("read the health of task %s: %s of %v", task.ID, task.State, task.Labels)
		}
		return false, "", nil
	}
	return r
}

func assertRetry(t *testing.T, got, want convergence) {
	t.Helper()
	if _, ok := want.(resumeReady); !ok {
		assertConvergence(t, got, want)
		return
	}
	if got != want {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	if convergenceError(got) == nil {
		t.Fatal("a paused update that can continue counts as a finished one")
	}
}

func runRetryPolls(t *testing.T, goal serviceGoal, polls []retryPoll) {
	t.Helper()
	w := retryWatch(goal, 10, rolloutTiming{})
	for _, p := range polls {
		t.Run(p.name, func(t *testing.T) {
			assertRetry(t, w.Converge(context.Background(), retryReader(t, goal, p)).state, p.want)
		})
	}
}

var (
	waitsForRetry = progressing{missing: missingHealth}
	canResume     = resumeReady{version: retryVersion}
)

func TestPausedReleaseWaitsForItsFailedSlot(t *testing.T) {
	// Slot 1 has finished, slot 2 has failed and slot 3 still waits for its turn.
	base := []engine.ServiceTask{
		newSlot("done-1", "running", "running", 1),
		oldSlot("old-2", 2),
		newSlot("fail-2", "shutdown", "failed", 2),
		oldSlot("old-3", 3),
	}
	with := func(tasks ...engine.ServiceTask) []engine.ServiceTask {
		return append(append([]engine.ServiceTask(nil), base...), tasks...)
	}
	unassigned := newSlot("retry-2", "running", "pending", 2)
	unassigned.ContainerID, unassigned.NodeID = "", ""

	runRetryPolls(t, replicatedRetryGoal(t, 3), []retryPoll{
		{name: "no retry yet", tasks: base, healthy: []string{"done-1"}, want: waitsForRetry},
		{name: "retry waits out its delay", tasks: with(newSlot("retry-2", "ready", "ready", 2)), healthy: []string{"done-1"}, want: waitsForRetry},
		{name: "retry has no server", tasks: with(unassigned), healthy: []string{"done-1"}, want: waitsForRetry},
		{name: "retry starts", tasks: with(newSlot("retry-2", "running", "starting", 2)), healthy: []string{"done-1"}, want: waitsForRetry},
		{name: "retry is unhealthy", tasks: with(newSlot("retry-2", "running", "running", 2)), healthy: []string{"done-1"}, want: waitsForRetry},
		{name: "retry is healthy", tasks: with(newSlot("retry-2", "running", "running", 2)), healthy: []string{"done-1", "retry-2"}, want: canResume},
		{name: "another slot starts", tasks: with(newSlot("retry-2", "running", "running", 2), newSlot("new-3", "running", "starting", 3)), healthy: []string{"done-1", "retry-2"}, want: waitsForRetry},
		{name: "retry fails too", tasks: with(newSlot("retry-2", "shutdown", "failed", 2)), healthy: []string{"done-1"}, want: waitsForRetry},
	})
}

// While an update is paused, Swarm also replaces an old task that dies from the new spec, so the failed slot can run its
// retry and that replacement.
func TestPausedUpdateResumesWithTwoNewTasksInTheFailedSlot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		healthy []string
		resumes int
		want    error
	}{
		{"both are healthy", []string{"done-1", "retry-2", "spare-2", "new-3"}, 1, nil},
		{"one is not healthy", []string{"done-1", "retry-2"}, 0, errServiceHealthDeadline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				goal := replicatedRetryGoal(t, 3)
				r := retryReader(t, goal, retryPoll{healthy: tc.healthy})
				w := retryWatch(goal, 0, rolloutTiming{cutoff: time.Now().Add(time.Minute), drain: time.Minute})
				resumes := 0
				w.resume = func(context.Context, uint64) error { resumes++; return nil }
				r.onInspect = func(context.Context, int) (bool, engine.ServiceSnapshot, error) {
					live := r.polls[0].service
					if resumes > 0 {
						live.Version, live.UpdateStatus.State = retryVersion+1, "completed"
					}
					return true, live, nil
				}
				r.onTasks = func(context.Context, int) (bool, []engine.ServiceTask, error) {
					tasks := []engine.ServiceTask{newSlot("done-1", "running", "running", 1), newSlot("retry-2", "running", "running", 2)}
					if resumes > 0 {
						return true, append(tasks, newSlot("new-3", "running", "running", 3)), nil
					}
					return true, append(tasks, newSlot("fail-2", "shutdown", "failed", 2), newSlot("spare-2", "running", "running", 2), oldSlot("old-3", 3)), nil
				}
				if _, err := w.wait(t.Context(), r); !errors.Is(err, tc.want) || resumes != tc.resumes {
					t.Errorf("wait = %v after %d resumes, want %v after %d", err, resumes, tc.want, tc.resumes)
				}
			})
		})
	}
}

func TestPausedReleaseTracksSlotsAcrossPolls(t *testing.T) {
	t.Run("replicated slots 2 and 7", func(t *testing.T) {
		fail := newSlot("fail-7", "shutdown", "failed", 7)
		// Swarm may start the retry on another server. It is still the retry of slot 7.
		retry := convergeTask("retry-7", "svc-1", "op-new", "running", "running", 7, "n2")
		runRetryPolls(t, replicatedRetryGoal(t, 2), []retryPoll{
			{name: "fails before the pause", status: "updating", tasks: []engine.ServiceTask{newSlot("done-2", "running", "running", 2), fail, fail, oldSlot("old-7", 7)}, healthy: []string{"done-2"}, want: waitsForRetry},
			{name: "history no longer lists the failure", tasks: []engine.ServiceTask{newSlot("done-2", "running", "running", 2), oldSlot("old-7", 7)}, healthy: []string{"done-2"}, want: waitsForRetry},
			{name: "the failed slot recovers", tasks: []engine.ServiceTask{newSlot("done-2", "running", "running", 2), retry, oldSlot("old-7", 7)}, healthy: []string{"done-2", "retry-7"}, want: canResume},
		})
	})

	t.Run("global servers", func(t *testing.T) {
		goal := retryGoal(t, convergeGlobalSpec("svc", "op-new"), convergeGlobalSpec("svc", "op-old"))
		done, old := onNode("done-1", "op-new", "running", "running", "n1"), onNode("old-2", "op-old", "running", "running", "n2")
		runRetryPolls(t, goal, []retryPoll{
			{name: "another server is healthy", tasks: []engine.ServiceTask{done, onNode("fail-2", "op-new", "shutdown", "failed", "n2"), old}, healthy: []string{"done-1"}, want: waitsForRetry},
			{name: "the failed server recovers", tasks: []engine.ServiceTask{done, onNode("retry-2", "op-new", "running", "running", "n2"), old}, healthy: []string{"done-1", "retry-2"}, want: canResume},
		})
	})
}

func TestPausedReleaseCountsBeforeProbing(t *testing.T) {
	goal := replicatedRetryGoal(t, 1)
	for _, ended := range []string{"failed", "rejected", "complete"} {
		for limit := 1; limit <= 3; limit++ {
			t.Run(fmt.Sprintf("%s/limit %d", ended, limit), func(t *testing.T) {
				poll := retryPoll{
					tasks: []engine.ServiceTask{
						newSlot("retry-1", "running", "running", 1),
						oldSlot("old-1", 1),
						convergeTask("other-service", "svc-2", "op-new", "shutdown", ended, 1, "n1"),
						convergeTask("old-failure", "svc-1", "op-old", "shutdown", ended, 1, "n1"),
					},
					healthy: []string{"retry-1"},
				}
				for i := range limit {
					fail := newSlot(fmt.Sprintf("fail-%d", i), "shutdown", ended, 1)
					poll.tasks = append(poll.tasks, fail, fail)
				}

				r := retryReader(t, goal, poll)
				state := retryWatch(goal, limit, rolloutTiming{}).Converge(context.Background(), r).state
				gave := new(errStartAttempts)
				if f, ok := state.(failed); !ok || !errors.As(f.cause, &gave) || gave.Failed != limit || gave.Limit != limit {
					t.Fatalf("got %#v, want %d failed starts of %d", state, limit, limit)
				}
				if _, _, nodes, health := r.pollCounts(); nodes != 0 || health != 0 {
					t.Fatalf("an exhausted release read %d node lists and %d container healths", nodes, health)
				}

				state = retryWatch(goal, limit+1, rolloutTiming{}).Converge(context.Background(), retryReader(t, goal, poll)).state
				assertRetry(t, state, canResume)
			})
		}
	}
}

func TestPausedReleaseRefusesIncompleteEvidence(t *testing.T) {
	replicated := replicatedRetryGoal(t, 1)
	global := retryGoal(t, convergeGlobalSpec("svc", "op-new"), convergeGlobalSpec("svc", "op-old"))
	unreadable := progressing{missing: missingObservation}

	for _, tc := range []struct {
		name    string
		goal    serviceGoal
		corrupt func(p *pollFixture)
		want    convergence
	}{
		{"no service version", replicated, func(p *pollFixture) { p.service.Version = 0 }, unreadable},
		{"another service", replicated, func(p *pollFixture) { p.service.ID = "svc-2" }, failed{errServiceIdentityChanged}},
		{"another spec", replicated, func(p *pollFixture) { p.service.Spec = convergeReplicatedSpec("svc", 1, "op-other") }, failed{errVerifiedServiceChanged}},
		{"no service mode", replicated, func(p *pollFixture) { p.service.Spec = json.RawMessage(`{"Name":"svc"}`) }, failed{errUnsupportedServiceMode}},
		{"service unreadable", replicated, func(p *pollFixture) { p.inspectErr = errors.New("unavailable") }, unreadable},
		{"tasks unreadable", replicated, func(p *pollFixture) { p.tasksErr = errors.New("unavailable") }, unreadable},
		{"no tasks", replicated, func(p *pollFixture) { p.tasks = nil }, paused{}},
		{"no failed task", replicated, func(p *pollFixture) { p.tasks = p.tasks[1:] }, paused{}},
		{"failed task without a slot", replicated, func(p *pollFixture) { p.tasks[0].Slot = 0 }, paused{}},
		{"failed task without an ID", replicated, func(p *pollFixture) { p.tasks[0].ID = "" }, paused{}},
		{"failed task without a server", global, func(p *pollFixture) { p.tasks[0].NodeID = "" }, paused{}},
		{"unknown task state", replicated, func(p *pollFixture) {
			p.tasks = append(p.tasks, newSlot("odd-1", "running", "odd", 1))
		}, waitsForRetry},
		{"retry without a container", replicated, func(p *pollFixture) { p.tasks[1].ContainerID = "" }, waitsForRetry},
		{"retry without a slot", replicated, func(p *pollFixture) { p.tasks[1].Slot = 0 }, waitsForRetry},
		{"retry without a server", global, func(p *pollFixture) { p.tasks[1].NodeID = "" }, waitsForRetry},
		{"server left the swarm", global, func(p *pollFixture) { p.nodes = []engine.Node{{ID: "n2"}} }, waitsForRetry},
		{"servers unreadable", global, func(p *pollFixture) { p.nodesErr = errors.New("unavailable") }, unreadable},
		{"health unreadable", replicated, func(p *pollFixture) { p.healthErr = errors.New("unavailable") }, waitsForRetry},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tasks := func() []engine.ServiceTask {
				if tc.goal.mode == (globalGoal{}) {
					return []engine.ServiceTask{
						onNode("fail-1", "op-new", "shutdown", "failed", "n1"),
						onNode("retry-1", "op-new", "running", "running", "n1"),
					}
				}
				return []engine.ServiceTask{newSlot("fail-1", "shutdown", "failed", 1), newSlot("retry-1", "running", "running", 1)}
			}
			poll := retryPoll{tasks: tasks(), healthy: []string{"retry-1"}}
			bad := retryReader(t, tc.goal, poll)
			tc.corrupt(&bad.polls[0])
			w := retryWatch(tc.goal, 3, rolloutTiming{})
			assertConvergence(t, w.Converge(context.Background(), bad).state, tc.want)

			if _, waits := tc.want.(progressing); waits {
				poll.tasks = tasks()
				assertRetry(t, w.Converge(context.Background(), retryReader(t, tc.goal, poll)).state, canResume)
			}
		})
	}

	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		r := retryReader(t, replicated, retryPoll{tasks: []engine.ServiceTask{newSlot("fail-1", "shutdown", "failed", 1), newSlot("retry-1", "running", "running", 1)}})
		r.onHealth = func(context.Context, int, engine.ServiceTask) (bool, string, error) {
			cancel()
			return true, "healthy", nil
		}
		assertConvergence(t, retryWatch(replicated, 3, rolloutTiming{}).Converge(ctx, r).state, failed{errServiceHealthDeadline})
	})
}

func TestPausedReleaseWaitsForRejectedContainer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		goal := replicatedRetryGoal(t, 1)
		rejected := newSlot("fail-1", "shutdown", "rejected", 1)
		rejected.Timestamp = time.Now()
		rejected.Spec = json.RawMessage(`{"ContainerSpec":{"StopGracePeriod":30000000000}}`)
		poll := retryPoll{tasks: []engine.ServiceTask{rejected, newSlot("retry-1", "running", "running", 1)}, healthy: []string{"retry-1"}}
		w := retryWatch(goal, 3, rolloutTiming{})

		<-time.After(30*time.Second + rejectedStopMargin - time.Nanosecond)
		assertRetry(t, w.Converge(context.Background(), retryReader(t, goal, poll)).state, waitsForRetry)
		<-time.After(time.Nanosecond)
		assertRetry(t, w.Converge(context.Background(), retryReader(t, goal, poll)).state, canResume)
	})
}

func TestPausedReleaseKeepsItsProgressWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const window = 30 * time.Second
		goal := replicatedRetryGoal(t, 2)
		w := retryWatch(goal, 10, rolloutTiming{window: window, cutoff: time.Now().Add(window)})
		done, fail := newSlot("done-1", "running", "running", 1), newSlot("fail-2", "shutdown", "failed", 2)
		observe := func(want convergence, tasks ...engine.ServiceTask) {
			t.Helper()
			r := retryReader(t, goal, retryPoll{tasks: tasks, healthy: []string{"done-1"}})
			assertRetry(t, w.Converge(context.Background(), r).state, want)
		}

		<-time.After(20 * time.Second)
		observe(waitsForRetry, done, fail) // The first healthy slot starts a new window.
		<-time.After(20 * time.Second)
		observe(waitsForRetry, done, fail, newSlot("fail-2b", "shutdown", "failed", 2)) // Another failure does not.
		<-time.After(10 * time.Second)
		observe(failed{errServiceHealthDeadline}, done, fail)
	})
}

func TestOnlyForwardReleaseCanObserveARetry(t *testing.T) {
	desired := convergeReplicatedSpec("svc", 1, "op-new")
	poll := retryPoll{
		tasks:   []engine.ServiceTask{newSlot("fail-1", "shutdown", "failed", 1), newSlot("retry-1", "running", "running", 1)},
		healthy: []string{"retry-1"},
	}
	for _, tc := range []struct {
		name   string
		watch  *rolloutWatch
		status string
		want   convergence
	}{
		{"update that did not ask", newRolloutWatch(replicatedRetryGoal(t, 1), startBudget{limit: 3}, rolloutTiming{}), "paused", paused{}},
		{"create", newRolloutWatch(retryGoal(t, desired, nil), startBudget{limit: 3}, rolloutTiming{}), "paused", paused{}},
		{"uptime", newRolloutWatch(replicatedRetryGoal(t, 1), startBudget{limit: 3, uptime: time.Second}, rolloutTiming{}), "paused", paused{}},
		{"paused rollback", retryWatch(replicatedRetryGoal(t, 1), 3, rolloutTiming{}), "rollback_paused", paused{rollback: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			poll.status = tc.status
			r := retryReader(t, tc.watch.goal, poll)
			assertConvergence(t, tc.watch.Converge(context.Background(), r).state, tc.want)
			if _, _, nodes, health := r.pollCounts(); nodes != 0 || health != 0 {
				t.Fatalf("read %d node lists and %d container healths", nodes, health)
			}
		})
	}
}
