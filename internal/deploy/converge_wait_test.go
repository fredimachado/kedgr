package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/reason"
)

// watchPollReader wraps scripted pollFixtures with an event feed and per-poll progression for rolloutWatch tests.
type watchPollReader struct {
	mu          sync.Mutex
	expectedID  string
	polls       []pollFixture
	index       int
	autoAdvance bool
	inspected   []string
	listed      []string
	nodeReads   int
	healthIDs   []string
	healthCalls atomic.Int32
	onInspect   func(ctx context.Context, poll int) (bool, engine.ServiceSnapshot, error)
	onTasks     func(ctx context.Context, poll int) (bool, []engine.ServiceTask, error)
	onNodes     func(ctx context.Context, poll int) (bool, []engine.Node, error)
	onHealth    func(ctx context.Context, poll int, t engine.ServiceTask) (bool, string, error)
	onPollDone  func(poll int)
	events      chan engine.Event
	live        atomic.Bool
	match       func(engine.Event) bool
	subCount    atomic.Int32
	unsubCount  atomic.Int32
	activeSubs  atomic.Int32
}

func newWatchPollReader(expectedID string, polls ...pollFixture) *watchPollReader {
	r := &watchPollReader{
		expectedID: expectedID,
		polls:      polls,
		events:     make(chan engine.Event, 32),
	}
	r.live.Store(true)
	return r
}

func (r *watchPollReader) snapshotAtLocked() (pollFixture, int) {
	if len(r.polls) == 0 {
		return pollFixture{}, 0
	}
	idx := r.index
	if idx >= len(r.polls) {
		idx = len(r.polls) - 1
	}
	return r.polls[idx], idx
}

func (r *watchPollReader) setPoll(idx int) {
	r.mu.Lock()
	r.index = idx
	r.mu.Unlock()
}

func (r *watchPollReader) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	r.mu.Lock()
	r.inspected = append(r.inspected, ref)
	if r.autoAdvance && len(r.inspected) > 1 && r.index+1 < len(r.polls) {
		r.index++
	}
	p, idx := r.snapshotAtLocked()
	hook := r.onInspect
	expected := r.expectedID
	r.mu.Unlock()

	if hook != nil {
		if handled, snap, err := hook(ctx, idx); handled {
			return snap, err
		}
	}
	if expected != "" && ref != expected {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	if p.inspectErr != nil {
		return engine.ServiceSnapshot{}, p.inspectErr
	}
	snap := p.service
	snap.Spec = append([]byte(nil), p.service.Spec...)
	if p.service.ServiceStatus != nil {
		st := *p.service.ServiceStatus
		snap.ServiceStatus = &st
	}
	return snap, nil
}

func (r *watchPollReader) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	r.mu.Lock()
	r.listed = append(r.listed, id)
	p, idx := r.snapshotAtLocked()
	hook := r.onTasks
	expected := r.expectedID
	doneHook := r.onPollDone
	r.mu.Unlock()

	if hook != nil {
		if handled, tasks, err := hook(ctx, idx); handled {
			if doneHook != nil {
				doneHook(idx)
			}
			return tasks, err
		}
	}
	if expected != "" && id != expected {
		return nil, &engine.StatusError{Code: 404}
	}
	if p.tasksErr != nil {
		if doneHook != nil {
			doneHook(idx)
		}
		return nil, p.tasksErr
	}
	out := make([]engine.ServiceTask, len(p.tasks))
	for i, t := range p.tasks {
		t.Labels = maps.Clone(t.Labels)
		t.Spec = append([]byte(nil), t.Spec...)
		out[i] = t
	}
	if doneHook != nil {
		doneHook(idx)
	}
	return out, nil
}

func (r *watchPollReader) Nodes(ctx context.Context) ([]engine.Node, error) {
	r.mu.Lock()
	r.nodeReads++
	p, idx := r.snapshotAtLocked()
	hook := r.onNodes
	r.mu.Unlock()

	if hook != nil {
		if handled, nodes, err := hook(ctx, idx); handled {
			return nodes, err
		}
	}
	if p.nodesErr != nil {
		return nil, p.nodesErr
	}
	out := make([]engine.Node, len(p.nodes))
	for i, n := range p.nodes {
		n.Labels = maps.Clone(n.Labels)
		out[i] = n
	}
	return out, nil
}

func (r *watchPollReader) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	r.healthCalls.Add(1)
	r.mu.Lock()
	r.healthIDs = append(r.healthIDs, t.ContainerID)
	p, idx := r.snapshotAtLocked()
	hook := r.onHealth
	expected := r.expectedID
	r.mu.Unlock()

	if hook != nil {
		if handled, st, err := hook(ctx, idx, t); handled {
			return st, err
		}
	}
	if expected != "" && t.ServiceID != expected {
		return "", errors.New("unexpected foreign health read")
	}
	if p.healthErr != nil {
		return "", p.healthErr
	}
	return p.health[t.ContainerID], nil
}

func (r *watchPollReader) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	r.mu.Lock()
	r.match = match
	r.mu.Unlock()
	r.subCount.Add(1)
	r.activeSubs.Add(1)
	var once sync.Once
	return r.events, func() {
		once.Do(func() {
			r.unsubCount.Add(1)
			r.activeSubs.Add(-1)
		})
	}
}

func (r *watchPollReader) EventsLive() bool { return r.live.Load() }

func (r *watchPollReader) send(ev engine.Event) {
	r.mu.Lock()
	match := r.match
	r.mu.Unlock()
	if match == nil || match(ev) {
		r.events <- ev
	}
}

func (r *watchPollReader) pollCounts() (inspected, listed, nodes, health int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.inspected), len(r.listed), r.nodeReads, int(r.healthCalls.Load())
}

var (
	_ convergenceReader = (*watchPollReader)(nil)
	_ nodeLister        = (*watchPollReader)(nil)
	_ eventSource       = (*watchPollReader)(nil)
)

func TestConvergeWatchDoesNotJoinPolls(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	beforeRep1 := convergeReplicatedSpec("svc", 1, "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := rolloutGoal(match, rep1, beforeRep1, false)
	if err != nil {
		t.Fatal(err)
	}
	createGoal, err := rolloutGoal(match, rep1, nil, false)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("mixed update polls cannot join health from poll 1 with drain from poll 2", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Poll 0: candidate healthy, old task still active, status updating.
			// Poll 1: old task retired and status completed, but candidate became unhealthy.
			// Poll 2: complete fresh observation (healthy + retired + completed).
			polls := []pollFixture{
				{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "updating"}},
					tasks: []engine.ServiceTask{
						convergeTask("new-1", "svc-1", "op-new", "running", "running", 1, "n1"),
						convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
					},
					health: map[string]string{"c-new-1": "healthy"},
				},
				{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
					tasks: []engine.ServiceTask{
						convergeTask("new-1", "svc-1", "op-new", "running", "running", 1, "n1"),
						convergeTask("old-1", "svc-1", "op-old", "shutdown", "shutdown", 1, "n1"),
					},
					health: map[string]string{"c-new-1": "unhealthy"},
				},
				{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
					tasks: []engine.ServiceTask{
						convergeTask("new-1", "svc-1", "op-new", "running", "running", 1, "n1"),
						convergeTask("old-1", "svc-1", "op-old", "shutdown", "shutdown", 1, "n1"),
					},
					health: map[string]string{"c-new-1": "healthy"},
				},
			}
			r := newWatchPollReader("svc-1", polls...)
			w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{window: 30 * time.Second, cutoff: time.Now().Add(30 * time.Second), drain: time.Minute})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				_, err := w.wait(ctx, r)
				done <- err
			}()
			defer func() { cancel(); <-exited }()

			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("watch settled on poll 0 (active old task): %v", err)
			default:
			}

			r.setPoll(1)
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("watch joined poll 0 health with poll 1 drain/completion: %v", err)
			default:
			}

			r.setPoll(2)
			r.send(healthStatus("svc-1"))
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("watch did not settle on complete poll 2: %v", err)
				}
			case <-time.After(time.Minute):
				t.Fatal("watch timed out waiting for complete poll 2")
			}
		})
	})

	t.Run("loss of health during create hold requires a fresh hold and complete confirmation poll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			healthy := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("new-1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-new-1": "healthy"},
			}
			unhealthy := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("new-1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-new-1": "starting"},
			}
			r := newWatchPollReader("svc-1", healthy, unhealthy, healthy)
			start := time.Now()
			w := newRolloutWatch(createGoal, startBudget{limit: 3}, rolloutTiming{
				window: 30 * time.Second,
				cutoff: start.Add(30 * time.Second),
				hold:   5 * time.Second,
			})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				_, err := w.wait(ctx, r)
				done <- err
			}()
			defer func() { cancel(); <-exited }()

			// Wait 3s into initial 5s hold, then drop health before confirmation.
			timer := time.NewTimer(3 * time.Second)
			<-timer.C
			r.setPoll(1)
			r.send(healthStatus("svc-1"))
			synctest.Wait()

			// Wait past the original 5s hold boundary (t=6s); must NOT settle because health was lost.
			timer2 := time.NewTimer(3 * time.Second)
			<-timer2.C
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("settled despite losing health during hold: %v", err)
			default:
			}

			// Restore health at t=6s; must require a full fresh 5s hold (until >= t=11s).
			regainedAt := time.Now()
			r.setPoll(2)
			r.send(healthStatus("svc-1"))
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("wait after regaining health: %v", err)
				}
				if elapsed := time.Since(regainedAt); elapsed < 5*time.Second {
					t.Fatalf("settled %v after regaining health, want >= 5s fresh hold", elapsed)
				}
			case <-time.After(time.Minute):
				t.Fatal("watch did not settle after fresh hold")
			}
		})
	})
}

func TestConvergeHoldAndDrainShareNoGrace(t *testing.T) {
	rep2 := convergeReplicatedSpec("svc", 2, "op-new")
	beforeRep2 := convergeReplicatedSpec("svc", 2, "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := rolloutGoal(match, rep2, beforeRep2, false)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("startup renews only on new high ready count not on events or repeated counts", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			zeroReady := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "updating"}},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "starting"},
			}
			oneReady := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "updating"}},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "healthy"},
			}
			r := newWatchPollReader("svc-1", zeroReady, oneReady)
			var dlMu sync.Mutex
			var lastDeadline time.Time
			r.onInspect = func(ctx context.Context, _ int) (bool, engine.ServiceSnapshot, error) {
				d, _ := ctx.Deadline()
				dlMu.Lock()
				lastDeadline = d
				dlMu.Unlock()
				return false, engine.ServiceSnapshot{}, nil
			}
			getDeadline := func() time.Time {
				dlMu.Lock()
				defer dlMu.Unlock()
				return lastDeadline
			}
			w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{
				window: 10 * time.Second,
				cutoff: start.Add(10 * time.Second),
			})

			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				_, err := w.wait(ctx, r)
				done <- err
			}()
			defer func() { cancel(); <-exited }()

			// Send an event at t=4s with 0 ready: must NOT renew startup cutoff (still t=10s).
			t1 := time.NewTimer(4 * time.Second)
			<-t1.C
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			if d := getDeadline(); !d.Equal(start.Add(10 * time.Second)) {
				t.Fatalf("event with 0 ready renewed cutoff to %v, want %v", d, start.Add(10*time.Second))
			}

			// Reach 1 ready at t=6s: new high count renews startup cutoff to t=16s (seen by next poll at t=7s).
			t2 := time.NewTimer(2 * time.Second)
			<-t2.C
			r.setPoll(1)
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			t2b := time.NewTimer(time.Second)
			<-t2b.C
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			if d := getDeadline(); !d.Equal(start.Add(16 * time.Second)) {
				t.Fatalf("new high ready count cutoff = %v, want %v", d, start.Add(16*time.Second))
			}

			// Drop back to 0 ready at t=8s and recover to 1 ready at t=10s: neither renews past t=16s.
			t3 := time.NewTimer(time.Second)
			<-t3.C
			r.setPoll(0)
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			t4 := time.NewTimer(2 * time.Second)
			<-t4.C
			r.setPoll(1)
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			t4b := time.NewTimer(time.Second)
			<-t4b.C
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			if d := getDeadline(); !d.Equal(start.Add(16 * time.Second)) {
				t.Fatalf("recovery to earlier high renewed cutoff to %v, want %v", d, start.Add(16*time.Second))
			}

			select {
			case err := <-done:
				if !errors.Is(err, errServiceHealthDeadline) {
					t.Fatalf("err = %v, want errServiceHealthDeadline", err)
				}
				if elapsed := time.Since(start); elapsed != 16*time.Second {
					t.Fatalf("expired at %v, want 16s", elapsed)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("watch did not expire at renewed cutoff")
			}
		})
	})

	t.Run("confirmation poll started before hold boundary cannot complete hold even if it finishes late", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rep1 := convergeReplicatedSpec("svc", 1, "op-new")
			createGoal, err := rolloutGoal(match, rep1, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			w := newRolloutWatch(createGoal, startBudget{limit: 3}, rolloutTiming{
				window: 30 * time.Second,
				cutoff: start.Add(30 * time.Second),
				hold:   5 * time.Second,
			})
			snap1 := rolloutSnapshot{
				started: start,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				facts:   taskEvidence{ready: 1, active: 1, presence: presenceRunning},
			}
			got1 := w.advance(snap1, start)
			assertConvergence(t, got1, progressing{missing: missingHealth, next: start.Add(5 * time.Second)})

			// Poll 2 STARTED at t=4s (before 5s boundary), even though advance runs at t=6s (after boundary).
			snap2 := rolloutSnapshot{
				started: start.Add(4 * time.Second),
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				facts:   taskEvidence{ready: 1, active: 1, presence: presenceRunning},
			}
			got2 := w.advance(snap2, start.Add(6*time.Second))
			assertConvergence(t, got2, progressing{missing: missingHealth, next: start.Add(5 * time.Second)})

			// Poll 3 STARTED at t=5s (at boundary) completes the hold.
			snap3 := rolloutSnapshot{
				started: start.Add(5 * time.Second),
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				facts:   taskEvidence{ready: 1, active: 1, presence: presenceRunning},
			}
			assertConvergence(t, w.advance(snap3, start.Add(6*time.Second)), settled{})
		})
	})

	t.Run("replicated forward update enters fixed drain budget once and lost health invalidates hold without extending drain", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			healthyDraining := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "updating"}},
				tasks: []engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
					convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
				},
				health: map[string]string{"c-t1": "healthy", "c-t2": "healthy"},
			}
			unhealthyDraining := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "updating"}},
				tasks: []engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
					convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
				},
				health: map[string]string{"c-t1": "healthy", "c-t2": "starting"},
			}
			fullyComplete := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				tasks: []engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
				},
				health: map[string]string{"c-t1": "healthy", "c-t2": "healthy"},
			}
			r := newWatchPollReader("svc-1", healthyDraining, unhealthyDraining, fullyComplete)
			var dlMu sync.Mutex
			var lastDeadline time.Time
			r.onInspect = func(ctx context.Context, _ int) (bool, engine.ServiceSnapshot, error) {
				d, _ := ctx.Deadline()
				dlMu.Lock()
				lastDeadline = d
				dlMu.Unlock()
				return false, engine.ServiceSnapshot{}, nil
			}
			getDeadline := func() time.Time {
				dlMu.Lock()
				defer dlMu.Unlock()
				return lastDeadline
			}
			w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{
				window: 30 * time.Second,
				cutoff: start.Add(30 * time.Second),
				hold:   5 * time.Second,
				drain:  20 * time.Second,
			})

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				_, err := w.wait(ctx, r)
				done <- err
			}()
			defer func() { cancel(); <-exited }()

			// At t=5s, hold finishes and enters drainCutoff = t5 + 20s + 15s (rolloutVerificationGrace) = t40s.
			t1 := time.NewTimer(6 * time.Second)
			<-t1.C
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			wantDrainCutoff := start.Add(5*time.Second + 20*time.Second + rolloutVerificationGrace)
			if d := getDeadline(); !d.Equal(wantDrainCutoff) {
				t.Fatalf("drainCutoff observed in poll = %v, want %v", d, wantDrainCutoff)
			}

			// First health loss at t=10s: invalidates the completed hold without changing drainCutoff.
			t2 := time.NewTimer(4 * time.Second)
			<-t2.C
			r.setPoll(1)
			r.send(healthStatus("svc-1"))
			synctest.Wait()

			// At t=15s restore complete coverage WITH retirement and native completion: settlement must wait for a fresh
			// 5s hold (until t=20s), not settle immediately on the invalidated hold.
			t3 := time.NewTimer(5 * time.Second)
			<-t3.C
			r.setPoll(2)
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("settled immediately at t=15s after health loss without a fresh hold (err=%v)", err)
			default:
			}
			t3b := time.NewTimer(3 * time.Second)
			<-t3b.C
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("settled at t=18s before fresh 5s hold elapsed (err=%v)", err)
			default:
			}
			if d := getDeadline(); !d.Equal(wantDrainCutoff) {
				t.Fatalf("restoring coverage changed drainCutoff to %v, want fixed %v", d, wantDrainCutoff)
			}

			// Second health loss at t=19s (before t=20s fresh hold completes), then regain healthy draining at t=22s and
			// hold again past t=27s: original absolute drainCutoff (t=40s) MUST remain unchanged.
			t4 := time.NewTimer(time.Second)
			<-t4.C
			r.setPoll(1)
			r.send(healthStatus("svc-1"))
			synctest.Wait()

			t5 := time.NewTimer(3 * time.Second)
			<-t5.C
			r.setPoll(0)
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			t5b := time.NewTimer(6 * time.Second)
			<-t5b.C
			r.send(healthStatus("svc-1"))
			synctest.Wait()
			if d := getDeadline(); !d.Equal(wantDrainCutoff) {
				t.Fatalf("second loss and recovery extended drainCutoff to %v, want fixed %v", d, wantDrainCutoff)
			}

			select {
			case err := <-done:
				if !errors.Is(err, errServiceDrainDeadline) {
					t.Fatalf("err = %v, want errServiceDrainDeadline", err)
				}
				if now := time.Now(); !now.Equal(wantDrainCutoff) {
					t.Fatalf("expired at %v, want fixed drainCutoff %v", now, wantDrainCutoff)
				}
			case <-time.After(2 * time.Minute):
				t.Fatal("watch did not expire at fixed drainCutoff")
			}
		})
	})

	t.Run("replicated forward update returns drain deadline capped by parent on immediate and delayed settlement", func(t *testing.T) {
		fullyComplete := pollFixture{
			service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
			tasks: []engine.ServiceTask{
				convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
				convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
			},
			health: map[string]string{"c-t1": "healthy", "c-t2": "healthy"},
		}
		healthyDraining := pollFixture{
			service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "updating"}},
			tasks: []engine.ServiceTask{
				convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
				convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
				convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
			},
			health: map[string]string{"c-t1": "healthy", "c-t2": "healthy"},
		}

		t.Run("immediate settlement on hold completion", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				r := newWatchPollReader("svc-1", fullyComplete)
				w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{
					window: 120 * time.Second,
					cutoff: start.Add(120 * time.Second),
					hold:   5 * time.Second,
					drain:  30 * time.Second,
				})
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()

				deadline, err := w.wait(ctx, r)
				if err != nil {
					t.Fatalf("wait: %v", err)
				}
				want := start.Add(5*time.Second + 30*time.Second + rolloutVerificationGrace)
				if !deadline.Equal(want) {
					t.Fatalf("settled deadline = %v, want fixed drain deadline %v", deadline, want)
				}
			})
		})

		t.Run("delayed drain after hold completion", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				r := newWatchPollReader("svc-1", healthyDraining, fullyComplete)
				w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{
					window: 120 * time.Second,
					cutoff: start.Add(120 * time.Second),
					hold:   5 * time.Second,
					drain:  30 * time.Second,
				})
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()

				type waitRes struct {
					deadline time.Time
					err      error
				}
				done := make(chan waitRes, 1)
				exited := make(chan struct{})
				go func() {
					defer close(exited)
					d, err := w.wait(ctx, r)
					done <- waitRes{deadline: d, err: err}
				}()
				defer func() { cancel(); <-exited }()

				// Hold finishes at t=5s while still draining; drain finishes at t=12s.
				t1 := time.NewTimer(12 * time.Second)
				<-t1.C
				r.setPoll(1)
				r.send(healthStatus("svc-1"))
				res := <-done
				if res.err != nil {
					t.Fatalf("wait: %v", res.err)
				}
				want := start.Add(5*time.Second + 30*time.Second + rolloutVerificationGrace)
				if !res.deadline.Equal(want) {
					t.Fatalf("settled deadline = %v, want fixed drain deadline %v", res.deadline, want)
				}
			})
		})

		t.Run("earlier parent deadline caps drain budget", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				r := newWatchPollReader("svc-1", fullyComplete)
				w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{
					window: 120 * time.Second,
					cutoff: start.Add(120 * time.Second),
					hold:   5 * time.Second,
					drain:  30 * time.Second,
				})
				parentDeadline := start.Add(20 * time.Second)
				ctx, cancel := context.WithDeadline(context.Background(), parentDeadline)
				defer cancel()

				deadline, err := w.wait(ctx, r)
				if err != nil {
					t.Fatalf("wait: %v", err)
				}
				if !deadline.Equal(parentDeadline) {
					t.Fatalf("settled deadline = %v, want earlier parent deadline %v", deadline, parentDeadline)
				}
			})
		})
	})
}

func TestConvergeStartFailuresPrecedePause(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	beforeRep1 := convergeReplicatedSpec("svc", 1, "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := rolloutGoal(match, rep1, beforeRep1, false)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("exhausted clean exit rejected and failed tasks precede pause while duplicate and foreign IDs do not", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newWatchPollReader("svc-1", pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "paused"}},
				tasks: []engine.ServiceTask{
					convergeTask("clean-1", "svc-1", "op-new", "shutdown", "complete", 1, "n1"),
					convergeTask("clean-1", "svc-1", "op-new", "shutdown", "complete", 1, "n1"),
					convergeTask("rej-2", "svc-1", "op-new", "shutdown", "rejected", 1, "n1"),
					convergeTask("foreign-3", "svc-other", "op-new", "shutdown", "failed", 1, "n1"),
					convergeTask("old-4", "svc-1", "op-old", "shutdown", "failed", 1, "n1"),
					convergeTask("live-1", "svc-1", "op-new", "running", "running", 1, "n1"),
				},
				health: map[string]string{"c-live-1": "healthy"},
			})

			// Limit 3: only 2 distinct matching failures (clean-1, rej-2) → NOT exhausted → paused wins.
			wBelow := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{})
			obsBelow := wBelow.Converge(context.Background(), r)
			assertConvergence(t, obsBelow.state, paused{rollback: false})
			if obsBelow.presence != presenceRunning {
				t.Fatalf("presence = %v, want presenceRunning", obsBelow.presence)
			}
			if _, _, _, health := r.pollCounts(); health != 0 {
				t.Fatalf("paused service probed health %d times, want 0", health)
			}

			// Limit 2: 2 distinct matching failures exhaust budget → *errStartAttempts precedes pause.
			wExhausted := newRolloutWatch(goal, startBudget{limit: 2}, rolloutTiming{})
			obsExhausted := wExhausted.Converge(context.Background(), r)
			fState, ok := obsExhausted.state.(failed)
			var gaveUp *errStartAttempts
			if !ok || !errors.As(fState.cause, &gaveUp) || gaveUp.Failed != 2 || gaveUp.Limit != 2 {
				t.Fatalf("exhausted state = %#v, want failed{*errStartAttempts{2,2}}", obsExhausted.state)
			}
			if obsExhausted.presence != presenceRunning {
				t.Fatalf("exhausted presence = %v, want presenceRunning", obsExhausted.presence)
			}
		})
	})

	t.Run("failure while otherwise healthy exhausts budget immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newWatchPollReader("svc-1", pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				tasks: []engine.ServiceTask{
					convergeTask("live-1", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("fail-1", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
				},
				health: map[string]string{"c-live-1": "healthy"},
			})
			w := newRolloutWatch(goal, startBudget{limit: 1}, rolloutTiming{})
			obs := w.Converge(context.Background(), r)
			fState, ok := obs.state.(failed)
			var gaveUp *errStartAttempts
			if !ok || !errors.As(fState.cause, &gaveUp) || gaveUp.Failed != 1 || gaveUp.Limit != 1 {
				t.Fatalf("state = %#v, want failed{*errStartAttempts{1,1}}", obs.state)
			}
			if _, _, _, health := r.pollCounts(); health != 0 {
				t.Fatalf("exhausted watch probed health %d times, want 0", health)
			}
		})
	})

	t.Run("paused service with failed task listing still returns paused with presenceUnknown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newWatchPollReader("svc-1", pollFixture{
				service:  engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "paused"}},
				tasksErr: errors.New("task list unavailable"),
			})
			w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{})
			obs := w.Converge(context.Background(), r)
			assertConvergence(t, obs.state, paused{rollback: false})
			if obs.presence != presenceUnknown {
				t.Fatalf("presence = %v, want presenceUnknown", obs.presence)
			}
		})
	})
}

func TestConvergeExhaustsStartsBeforeBlockingHealth(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	beforeRep1 := convergeReplicatedSpec("svc", 1, "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := rolloutGoal(match, rep1, beforeRep1, false)
	if err != nil {
		t.Fatal(err)
	}

	for _, thirdState := range []string{"updating", "paused"} {
		t.Run("third_snapshot="+thirdState, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				// Retain ONLY the latest failed task in each listing so poll-local counting misses exhaustion.
				polls := []pollFixture{
					{
						service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "updating"}},
						tasks:   []engine.ServiceTask{convergeTask("fail-1", "svc-1", "op-new", "shutdown", "failed", 1, "n1")},
					},
					{
						service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "updating"}},
						tasks:   []engine.ServiceTask{convergeTask("fail-2", "svc-1", "op-new", "shutdown", "failed", 1, "n1")},
					},
					{
						service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: thirdState}},
						tasks: []engine.ServiceTask{
							convergeTask("fail-3", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
							convergeTask("run-3", "svc-1", "op-new", "running", "running", 1, "n1"),
						},
					},
				}
				r := newWatchPollReader("svc-1", polls...)
				r.autoAdvance = true
				r.onHealth = func(ctx context.Context, _ int, _ engine.ServiceTask) (bool, string, error) {
					<-ctx.Done()
					return true, "", ctx.Err()
				}

				w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{
					window: 30 * time.Second,
					cutoff: start.Add(30 * time.Second),
				})
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()

				_, err := w.wait(ctx, r)
				var gaveUp *errStartAttempts
				if !errors.As(err, &gaveUp) || gaveUp.Failed != 3 || gaveUp.Limit != 3 {
					t.Fatalf("wait err = %v, want *errStartAttempts{Failed:3, Limit:3}", err)
				}
				_, listed, nodes, health := r.pollCounts()
				if listed != 3 {
					t.Fatalf("listings = %d, want 3", listed)
				}
				if health != 0 || nodes != 0 {
					t.Fatalf("blocking health or node probe called on exhaustion: health=%d nodes=%d", health, nodes)
				}
				if elapsed := time.Since(start); elapsed >= 30*time.Second {
					t.Fatalf("exhaustion waited until health deadline (%v)", elapsed)
				}
			})
		})
	}
}

func TestConvergeResetsHoldBeforeHealthRead(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := rolloutGoal(match, rep1, nil, false)
	if err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		startupCutoff := start.Add(10 * time.Second)
		hold := 5 * time.Second
		// Extended hold cutoff = startupCutoff + rolloutAllowance(5s) = start + 30s.
		var observedDeadlines []time.Time
		polls := []pollFixture{
			{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "healthy"},
			},
			{
				// New failure below limit (1 of 3) during hold must reset hold and restore startupCutoff before TaskHealth.
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks: []engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("fail-1", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
				},
				health: map[string]string{"c-t1": "healthy"},
			},
		}
		r := newWatchPollReader("svc-1", polls...)
		r.onHealth = func(ctx context.Context, _ int, _ engine.ServiceTask) (bool, string, error) {
			d, _ := ctx.Deadline()
			observedDeadlines = append(observedDeadlines, d)
			return false, "", nil
		}

		w := newRolloutWatch(goal, startBudget{limit: 3}, rolloutTiming{
			cutoff: startupCutoff,
			hold:   hold,
		})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()

		// Poll 0 at t=0: healthy → begins hold (extended cutoff = startupCutoff + 20s).
		obs0 := w.Converge(ctx, r)
		assertConvergence(t, obs0.state, progressing{missing: missingHealth, next: start.Add(hold)})
		if !w.cutoff().Equal(startupCutoff.Add(rolloutAllowance(hold))) {
			t.Fatalf("hold cutoff = %v, want %v", w.cutoff(), startupCutoff.Add(rolloutAllowance(hold)))
		}

		// Poll 1 at t=2s with new failure fail-1: resets hold BEFORE TaskHealth so TaskHealth sees startupCutoff!
		t1 := time.NewTimer(2 * time.Second)
		<-t1.C
		r.setPoll(1)
		obs1 := w.Converge(ctx, r)
		assertConvergence(t, obs1.state, progressing{missing: missingHealth, next: start.Add(2*time.Second + hold)})
		if len(observedDeadlines) != 2 || !observedDeadlines[1].Equal(startupCutoff) {
			t.Fatalf("health probe deadline after new failure = %v, want restored startup cutoff %v", observedDeadlines, startupCutoff)
		}

		// Poll 2 at t=3s with REPEATED failure fail-1: must leave the hold started at t=2s alone (extended cutoff kept!).
		t2 := time.NewTimer(time.Second)
		<-t2.C
		obs2 := w.Converge(ctx, r)
		assertConvergence(t, obs2.state, progressing{missing: missingHealth, next: start.Add(2*time.Second + hold)})
		if len(observedDeadlines) != 3 || !observedDeadlines[2].Equal(startupCutoff.Add(rolloutAllowance(hold))) {
			t.Fatalf("health probe deadline on repeated failure = %v, want extended hold cutoff %v", observedDeadlines[2], startupCutoff.Add(rolloutAllowance(hold)))
		}

		// Poll 3 after startupCutoff (t=12s) with a SECOND new failure fail-2: shortened cutoff is ALREADY expired,
		// so Converge fails immediately without calling TaskHealth!
		t3 := time.NewTimer(9 * time.Second)
		<-t3.C
		r.polls = append(r.polls, pollFixture{
			service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
			tasks: []engine.ServiceTask{
				convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
				convergeTask("fail-2", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
			},
			health: map[string]string{"c-t1": "healthy"},
		})
		r.setPoll(2)
		obs3 := w.Converge(ctx, r)
		assertConvergence(t, obs3.state, failed{cause: errServiceHealthDeadline})
		if len(observedDeadlines) != 3 {
			t.Fatalf("TaskHealth called %d times after shortened cutoff expired, want 3", len(observedDeadlines))
		}
	})
}

func TestConvergeRejectsLateReads(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := observedGoal(match, rep1)
	if err != nil {
		t.Fatal(err)
	}

	for _, stage := range []string{"service", "tasks", "nodes", "health"} {
		for _, lateSuccess := range []bool{false, true} {
			name := fmt.Sprintf("%s/lateSuccess=%v", stage, lateSuccess)
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now()
					cutoff := start.Add(10 * time.Second)
					var endedAt time.Time
					r := newWatchPollReader("svc-1", pollFixture{
						service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
						tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
						nodes:   []engine.Node{readyLabelled("n1", "a", nil)},
						health:  map[string]string{"c-t1": "healthy"},
					})
					switch stage {
					case "service":
						r.onInspect = func(ctx context.Context, _ int) (bool, engine.ServiceSnapshot, error) {
							<-ctx.Done()
							endedAt = time.Now()
							if lateSuccess {
								return true, engine.ServiceSnapshot{ID: "svc-1", Spec: rep1}, nil
							}
							return true, engine.ServiceSnapshot{}, ctx.Err()
						}
					case "tasks":
						r.onTasks = func(ctx context.Context, _ int) (bool, []engine.ServiceTask, error) {
							<-ctx.Done()
							endedAt = time.Now()
							if lateSuccess {
								return true, []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")}, nil
							}
							return true, nil, ctx.Err()
						}
					case "nodes":
						r.onNodes = func(ctx context.Context, _ int) (bool, []engine.Node, error) {
							<-ctx.Done()
							endedAt = time.Now()
							if lateSuccess {
								return true, []engine.Node{readyLabelled("n1", "a", nil)}, nil
							}
							return true, nil, ctx.Err()
						}
					case "health":
						r.onHealth = func(ctx context.Context, _ int, _ engine.ServiceTask) (bool, string, error) {
							<-ctx.Done()
							endedAt = time.Now()
							if lateSuccess {
								return true, "healthy", nil
							}
							return true, "", ctx.Err()
						}
					}

					w := newRolloutWatch(goal, startBudget{limit: 1}, rolloutTiming{cutoff: cutoff})
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					_, err := w.wait(ctx, r)
					if !errors.Is(err, errServiceHealthDeadline) {
						t.Fatalf("err = %v, want errServiceHealthDeadline", err)
					}
					if !endedAt.Equal(cutoff) {
						t.Fatalf("blocked read ended at %v, want cutoff %v", endedAt, cutoff)
					}
					if now := time.Now(); !now.Equal(cutoff) {
						t.Fatalf("wait returned at %v, want cutoff %v", now, cutoff)
					}
				})
			})
		}
	}
}

func TestConvergeWakesAndUnsubscribes(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := observedGoal(match, rep1)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("genuine resync wakes immediately while unrelated events do not", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			unhealthy := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "starting"},
			}
			healthy := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "healthy"},
			}
			r := newWatchPollReader("svc-1", unhealthy, healthy)
			w := newRolloutWatch(goal, startBudget{}, rolloutTiming{})
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()

			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				_, err := w.wait(ctx, r)
				done <- err
			}()
			defer func() { cancel(); <-exited }()

			synctest.Wait()
			if r.subCount.Load() != 1 || r.activeSubs.Load() != 1 {
				t.Fatalf("subs = %d active = %d, want 1/1", r.subCount.Load(), r.activeSubs.Load())
			}
			beforeUnrelated, _, _, _ := r.pollCounts()

			// Unrelated service event is ignored by serviceEvents("svc-1").
			r.send(healthStatus("svc-other"))
			synctest.Wait()
			afterUnrelated, _, _, _ := r.pollCounts()
			if afterUnrelated != beforeUnrelated {
				t.Fatalf("unrelated event triggered poll: before=%d after=%d", beforeUnrelated, afterUnrelated)
			}

			// Genuine hub resync is the only wake stimulus and must settle immediately.
			r.setPoll(1)
			r.send(engine.Event{Type: engine.ResyncType, Action: engine.ResyncAction})
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("wait after resync: %v", err)
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("resync event did not wake watch immediately")
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("resync settled after %v, want immediate wake at 0s", elapsed)
			}
			if r.unsubCount.Load() != 1 || r.activeSubs.Load() != 0 {
				t.Fatalf("cleanup unsub=%d active=%d, want 1/0", r.unsubCount.Load(), r.activeSubs.Load())
			}
		})
	})

	t.Run("matching event burst while unhealthy coalesces into one extra observation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			unhealthy := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "starting"},
			}
			healthy := pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "healthy"},
			}
			r := newWatchPollReader("svc-1", unhealthy, healthy)
			inPoll0 := make(chan struct{})
			releasePoll0 := make(chan struct{})
			var held atomic.Bool
			r.onInspect = func(ctx context.Context, idx int) (bool, engine.ServiceSnapshot, error) {
				if idx == 0 && held.CompareAndSwap(false, true) {
					close(inPoll0)
					select {
					case <-releasePoll0:
					case <-ctx.Done():
						return true, engine.ServiceSnapshot{}, ctx.Err()
					}
				}
				return false, engine.ServiceSnapshot{}, nil
			}
			w := newRolloutWatch(goal, startBudget{}, rolloutTiming{})
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()

			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				_, err := w.wait(ctx, r)
				done <- err
			}()
			defer func() { cancel(); <-exited }()

			// Wait until poll 0 (idx == 0) is blocked in InspectService, then queue a burst of 5 matching events while unhealthy.
			<-inPoll0
			synctest.Wait()
			beforeBurst, _, _, _ := r.pollCounts()
			if beforeBurst != 1 {
				t.Fatalf("beforeBurst = %d, want 1", beforeBurst)
			}
			for range 5 {
				r.send(healthStatus("svc-1"))
			}
			if queued := len(r.events); queued != 5 {
				t.Fatalf("queued events before poll 0 returned = %d, want 5", queued)
			}
			close(releasePoll0)
			synctest.Wait()

			afterBurst, _, _, _ := r.pollCounts()
			if afterBurst != beforeBurst+1 {
				t.Fatalf("burst of 5 events caused %d extra polls (before=%d after=%d), want exactly 1", afterBurst-beforeBurst, beforeBurst, afterBurst)
			}
			select {
			case err := <-done:
				t.Fatalf("watch ended while service remained unhealthy: %v", err)
			default:
			}

			// Now let the service become healthy and settle cleanly on one matching event.
			r.setPoll(1)
			r.send(healthStatus("svc-1"))
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("wait after healthy event: %v", err)
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("healthy event did not wake watch immediately")
			}
			if r.unsubCount.Load() != 1 || r.activeSubs.Load() != 0 {
				t.Fatalf("cleanup unsub=%d active=%d, want 1/0", r.unsubCount.Load(), r.activeSubs.Load())
			}
		})
	})

	t.Run("feed loss falls back to fast polling and uptime maturity wakes earlier than slow poll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			task := convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")
			task.RunningSince = start
			r := newWatchPollReader("svc-1", pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{task},
			})
			// Feed live (pollSlow=5s), uptime maturity=1200ms (< 5s): watch must wake at 1200ms!
			w := newRolloutWatch(goal, startBudget{uptime: 1200 * time.Millisecond}, rolloutTiming{})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			_, err := w.wait(ctx, r)
			if err != nil {
				t.Fatalf("uptime wait: %v", err)
			}
			if elapsed := time.Since(start); elapsed != 1200*time.Millisecond {
				t.Fatalf("uptime settled at %v, want 1200ms (< pollSlow 5s)", elapsed)
			}
			if r.activeSubs.Load() != 0 {
				t.Fatalf("activeSubs = %d after settle, want 0", r.activeSubs.Load())
			}

			// Feed loss (EventsLive=false) polls at pollFast (500ms) and unsubscribes on cancellation.
			r2 := newWatchPollReader("svc-1", pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				health:  map[string]string{"c-t1": "starting"},
			})
			r2.live.Store(false)
			w2 := newRolloutWatch(goal, startBudget{}, rolloutTiming{})
			ctx2, cancel2 := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			defer cancel2()
			_, err = w2.wait(ctx2, r2)
			if !errors.Is(err, errServiceHealthDeadline) {
				t.Fatalf("cancelled feed-loss wait err = %v, want errServiceHealthDeadline", err)
			}
			inspected, _, _, _ := r2.pollCounts()
			if inspected < 3 {
				t.Fatalf("feed-loss polls = %d in 1200ms, want >= 3 at pollFast (500ms)", inspected)
			}
			if r2.unsubCount.Load() != 1 || r2.activeSubs.Load() != 0 {
				t.Fatalf("cancel cleanup unsub=%d active=%d, want 1/0", r2.unsubCount.Load(), r2.activeSubs.Load())
			}
		})
	})

	t.Run("terminal pause unsubscribes immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newWatchPollReader("svc-1", pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "paused"}},
				tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
			})
			w := newRolloutWatch(goal, startBudget{}, rolloutTiming{})
			_, err := w.wait(context.Background(), r)
			if !errors.Is(err, errNativeUpdateIncomplete) {
				t.Fatalf("paused wait err = %v, want errNativeUpdateIncomplete", err)
			}
			if r.unsubCount.Load() != 1 || r.activeSubs.Load() != 0 {
				t.Fatalf("terminal cleanup unsub=%d active=%d, want 1/0", r.unsubCount.Load(), r.activeSubs.Load())
			}
		})
	})
}

func TestConvergePreservesFailureIdentities(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	beforeRep1 := convergeReplicatedSpec("svc", 1, "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	fwdGoal, err := rolloutGoal(match, rep1, beforeRep1, false)
	if err != nil {
		t.Fatal(err)
	}
	countGoal1, err := rolloutGoal(match, rep1, beforeRep1, true)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("full rolloutFallback identity mapping and lookalike generic fallback", func(t *testing.T) {
		cases := []struct {
			name     string
			cause    error
			wantCode reason.Code
		}{
			{"errServiceInspectBeforeUpdate", errServiceInspectBeforeUpdate, reason.RolloutServiceInspectBeforeUpdate},
			{"errServiceChangedBeforeUpdate", errServiceChangedBeforeUpdate, reason.RolloutServiceChangedBeforeUpdate},
			{"errPreviousUpdateUnsettled", errPreviousUpdateUnsettled, reason.RolloutPreviousUpdateUnsettled},
			{"errServiceUpdateUncertain", errServiceUpdateUncertain, reason.RolloutServiceUpdateUncertain},
			{"errServiceStatusUnavailable", errServiceStatusUnavailable, reason.RolloutServiceStatusUnavailable},
			{"errServiceIdentityChanged", errServiceIdentityChanged, reason.RolloutServiceIdentityChanged},
			{"errVerifiedServiceChanged", errVerifiedServiceChanged, reason.RolloutVerifiedServiceChanged},
			{"errServiceHealthDeadline", errServiceHealthDeadline, reason.RolloutHealthDeadline},
			{"errUpdateDeadline", errUpdateDeadline, reason.RolloutUpdateDeadline},
			{"errNativeUpdateIncomplete", errNativeUpdateIncomplete, reason.RolloutUpdateIncomplete},
			{"errUpdatedServiceInspect", errUpdatedServiceInspect, reason.RolloutUpdatedInspectFailed},
			{"errUpdateStatus", errUpdateStatus, reason.RolloutUpdateStatusUnavailable},
			{"*errStartAttempts", &errStartAttempts{Role: "web", Failed: 3, Limit: 3}, reason.RolloutGaveUp("web", 3).Code()},
			{"raw errServiceDrainDeadline", errServiceDrainDeadline, reason.RolloutFailed},
			{"raw errSurplusRunning", errSurplusRunning, reason.RolloutFailed},
			{"text lookalike for health deadline", errors.New(errServiceHealthDeadline.Error()), reason.RolloutFailed},
			{"text lookalike for native incomplete", errors.New(errNativeUpdateIncomplete.Error()), reason.RolloutFailed},
			{"text lookalike for update status", errors.New(errUpdateStatus.Error()), reason.RolloutFailed},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := rolloutFallback(tc.cause)
				if got.Code() != tc.wantCode {
					t.Fatalf("rolloutFallback(%v) code = %q, want %q", tc.cause, got.Code(), tc.wantCode)
				}
				if got.Text() == "" {
					t.Fatalf("rolloutFallback(%v) returned empty text", tc.cause)
				}
				// Wrapped sentinel preserves identical classification.
				wrapped := fmt.Errorf("context: %w", tc.cause)
				if gotWrapped := rolloutFallback(wrapped); gotWrapped.Code() != tc.wantCode {
					t.Fatalf("wrapped rolloutFallback(%v) code = %q, want %q", tc.cause, gotWrapped.Code(), tc.wantCode)
				}
			})
		}
	})

	t.Run("watch expiry and native-completion boundary identities", func(t *testing.T) {
		// 1. Health expiry.
		t.Run("health expiry", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newWatchPollReader("svc-1", pollFixture{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "updating"}},
					tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
					health:  map[string]string{"c-t1": "starting"},
				})
				w := newRolloutWatch(fwdGoal, startBudget{}, rolloutTiming{})
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, err := w.wait(ctx, r)
				if !errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errSurplusRunning) || errors.Is(err, errServiceDrainDeadline) {
					t.Fatalf("health expiry err = %v, want errServiceHealthDeadline", err)
				}
			})
		})

		// 2. Ordinary drain expiry (distinct from errSurplusRunning).
		t.Run("ordinary drain expiry", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newWatchPollReader("svc-1", pollFixture{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
					tasks: []engine.ServiceTask{
						convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
						convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
					},
					health: map[string]string{"c-t1": "healthy"},
				})
				w := newRolloutWatch(fwdGoal, startBudget{}, rolloutTiming{})
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, err := w.wait(ctx, r)
				if !errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errSurplusRunning) || err.Error() != "service drain deadline exceeded" {
					t.Fatalf("ordinary drain err = %v, want errServiceDrainDeadline distinct from errSurplusRunning", err)
				}
			})
		})

		// 3. Count-only surplus expiry (errSurplusRunning, distinct from errServiceDrainDeadline).
		t.Run("count-only surplus expiry", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newWatchPollReader("svc-1", pollFixture{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
					tasks: []engine.ServiceTask{
						convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
						convergeTask("t2", "svc-1", "op-new", "shutdown", "running", 2, "n1"),
					},
					health: map[string]string{"c-t1": "healthy"},
				})
				w := newRolloutWatch(countGoal1, startBudget{}, rolloutTiming{})
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, err := w.wait(ctx, r)
				if !errors.Is(err, errSurplusRunning) || errors.Is(err, errServiceDrainDeadline) || errors.Is(err, errServiceHealthDeadline) {
					t.Fatalf("surplus err = %v, want distinct errSurplusRunning", err)
				}
			})
		})

		// 4. Count-only unhealthy or unavailable last listing returns errServiceHealthDeadline, NOT errSurplusRunning.
		t.Run("count-only unhealthy and unavailable listing return errServiceHealthDeadline", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rUnhealthy := newWatchPollReader("svc-1", pollFixture{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
					tasks: []engine.ServiceTask{
						convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
						convergeTask("t2", "svc-1", "op-new", "shutdown", "running", 2, "n1"),
					},
					health: map[string]string{"c-t1": "starting"},
				})
				w1 := newRolloutWatch(countGoal1, startBudget{}, rolloutTiming{})
				ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel1()
				_, err := w1.wait(ctx1, rUnhealthy)
				if !errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errSurplusRunning) {
					t.Fatalf("unhealthy count-only err = %v, want errServiceHealthDeadline", err)
				}

				// Poll 0: ready with surplus; Poll 1: task listing unavailable → clears stale surplus evidence!
				rUnavailable := newWatchPollReader("svc-1",
					pollFixture{
						service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
						tasks: []engine.ServiceTask{
							convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
							convergeTask("t2", "svc-1", "op-new", "shutdown", "running", 2, "n1"),
						},
						health: map[string]string{"c-t1": "healthy"},
					},
					pollFixture{
						service:  engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
						tasksErr: errors.New("listing failed"),
					},
				)
				rUnavailable.autoAdvance = true
				rUnavailable.live.Store(false)
				w2 := newRolloutWatch(countGoal1, startBudget{}, rolloutTiming{})
				ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel2()
				_, err = w2.wait(ctx2, rUnavailable)
				if !errors.Is(err, errServiceHealthDeadline) || errors.Is(err, errSurplusRunning) {
					t.Fatalf("unavailable after surplus err = %v, want errServiceHealthDeadline", err)
				}
			})
		})

		// 5. Native update deadline expiry (errUpdateDeadline).
		t.Run("native update completion expiry", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newWatchPollReader("svc-1", pollFixture{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "updating"}},
					tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
					health:  map[string]string{"c-t1": "healthy"},
				})
				w := newRolloutWatch(fwdGoal, startBudget{}, rolloutTiming{})
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				start := time.Now()
				_, err := w.wait(ctx, r)
				if !errors.Is(err, errUpdateDeadline) || rolloutFallback(err).Code() != reason.RolloutUpdateDeadline {
					t.Fatalf("native update expiry err = %v, want errUpdateDeadline", err)
				}
				if len(r.inspected) == 0 {
					t.Error("native expiry never inspected service")
				}
				if elapsed := time.Since(start); elapsed != 2*time.Second {
					t.Errorf("native expiry elapsed = %v, want 2s", elapsed)
				}
			})
		})

		// 6. A missing or mismatched target at the native-completion boundary returns errUpdateStatus at once.
		for _, tc := range []struct {
			name   string
			second pollFixture
		}{
			{
				name:   "missing native target",
				second: pollFixture{inspectErr: &engine.StatusError{Code: 404}},
			},
			{
				name:   "mismatched native target",
				second: pollFixture{service: engine.ServiceSnapshot{ID: "other-id", Spec: rep1}},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r := newWatchPollReader("svc-1",
						pollFixture{
							service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "updating"}},
							tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
							health:  map[string]string{"c-t1": "healthy"},
						},
						tc.second,
					)
					r.autoAdvance = true
					r.live.Store(false)
					w := newRolloutWatch(fwdGoal, startBudget{}, rolloutTiming{})
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_, err := w.wait(ctx, r)
					if !errors.Is(err, errUpdateStatus) || rolloutFallback(err).Code() != reason.RolloutUpdateStatusUnavailable {
						t.Fatalf("%s err = %v, want errUpdateStatus", tc.name, err)
					}
					inspected, _, _, _ := r.pollCounts()
					if inspected != 2 {
						t.Fatalf("%s inspections = %d, want 2 (no extra inspection)", tc.name, inspected)
					}
				})
			})
		}
	})
}

func TestConvergeRetriesFailedReadBeforeNativeCompletion(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	goal, err := rolloutGoal(taskMatch{serviceID: "svc-1", generation: "op-new"}, rep1, convergeReplicatedSpec("svc", 1, "op-old"), false)
	if err != nil {
		t.Fatal(err)
	}
	healthy := func(updateState string) pollFixture {
		return pollFixture{
			service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: updateState}},
			tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
			health:  map[string]string{"c-t1": "healthy"},
		}
	}
	const (
		hold  = 5 * time.Second
		drain = 30 * time.Second
	)

	// A failed inspect has the same effect on the hold and the deadline as a failed task listing.
	listingFails := healthy("updating")
	listingFails.tasksErr = errors.New("daemon unavailable")
	for _, tc := range []struct {
		name   string
		second pollFixture
	}{
		{"one failed inspect", pollFixture{inspectErr: errors.New("daemon unavailable")}},
		{"one failed task listing", listingFails},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				r := newWatchPollReader("svc-1", healthy("updating"), tc.second, healthy("completed"))
				r.autoAdvance = true
				r.live.Store(false)
				w := newRolloutWatch(goal, startBudget{}, rolloutTiming{cutoff: start.Add(30 * time.Second), hold: hold, drain: drain})
				deadline, err := w.wait(context.Background(), r)
				if err != nil {
					t.Fatalf("wait: %v", err)
				}
				settledAt := start.Add(2*pollFast + hold)
				if now := time.Now(); !now.Equal(settledAt) {
					t.Fatalf("settled after %v, want a fresh hold ending after %v", now.Sub(start), settledAt.Sub(start))
				}
				if want := settledAt.Add(drain + rolloutVerificationGrace); !deadline.Equal(want) {
					t.Fatalf("settled deadline = %v, want %v", deadline, want)
				}
			})
		})
	}

	for _, tc := range []struct {
		name      string
		failsFrom time.Duration
		limit     time.Duration
		timing    rolloutTiming
		expiresAt time.Duration
	}{
		{"inspect fails until the caller's deadline", pollFast, 10 * time.Second, rolloutTiming{}, 10 * time.Second},
		{"inspect fails until the drain cutoff", hold + pollFast, time.Minute, rolloutTiming{hold: hold, drain: drain}, hold + drain + rolloutVerificationGrace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				r := newWatchPollReader("svc-1", healthy("updating"))
				r.live.Store(false)
				r.onInspect = func(context.Context, int) (bool, engine.ServiceSnapshot, error) {
					if time.Since(start) < tc.failsFrom {
						return false, engine.ServiceSnapshot{}, nil
					}
					return true, engine.ServiceSnapshot{}, errors.New("daemon unavailable")
				}
				ctx, cancel := context.WithTimeout(context.Background(), tc.limit)
				defer cancel()
				_, err := newRolloutWatch(goal, startBudget{}, tc.timing).wait(ctx, r)
				if !errors.Is(err, errUpdateStatus) {
					t.Fatalf("err = %v, want errUpdateStatus", err)
				}
				if elapsed := time.Since(start); elapsed != tc.expiresAt {
					t.Fatalf("expired after %v, want %v", elapsed, tc.expiresAt)
				}
			})
		})
	}
}

// Swarm rejects a running task whose server stops meeting a placement constraint before it stops the container, and never
// writes the row again.
func TestConvergeWaitsOutARejectedTask(t *testing.T) {
	const bound = 15 * time.Second // Swarm's default grace period of 10 s, and 5 s for the manager
	const grace = `"StopGracePeriod":%d,"Labels"`
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	withGrace := func(spec json.RawMessage) json.RawMessage {
		return json.RawMessage(strings.Replace(string(spec), `"Labels"`, fmt.Sprintf(grace, 40*time.Second), 1))
	}
	build := func(spec, before json.RawMessage, countOnly bool) serviceGoal {
		t.Helper()
		goal, err := rolloutGoal(match, withGrace(spec), before, countOnly)
		if err != nil {
			t.Fatal(err)
		}
		return goal
	}
	type rollout struct {
		name       string
		goal       serviceGoal
		generation string
		slot       uint64
		status     *engine.ServiceStatus
		healthy    bool
		expired    error
	}
	replicated := rollout{
		name: "replicated", goal: build(convergeReplicatedSpec("svc", 1, "op-new"), convergeReplicatedSpec("svc", 1, "op-old"), false),
		generation: "op-old", slot: 1, healthy: true, expired: errServiceDrainDeadline,
	}
	rollouts := []rollout{
		replicated,
		{
			name: "global", goal: build(convergeGlobalSpec("svc", "op-new"), convergeGlobalSpec("svc", "op-old"), false),
			generation: "op-old", status: &engine.ServiceStatus{DesiredTasks: 1}, healthy: true, expired: errServiceDrainDeadline,
		},
		{
			name: "count-only surplus", goal: build(convergeReplicatedSpec("svc", 1, "op-new"), nil, true),
			generation: "op-new", slot: 2, healthy: true, expired: errSurplusRunning,
		},
		{
			name: "zero replicas", goal: build(convergeReplicatedSpec("svc", 0, "op-new"), nil, false),
			generation: "op-new", slot: 1, expired: errServiceDrainDeadline,
		},
	}
	// watch runs one wait beside a rejected row whose timestamp is age before the first poll. No event arrives.
	watch := func(ctx context.Context, ro rollout, live bool, age time.Duration, change func(*engine.ServiceTask)) (time.Duration, *watchPollReader, error) {
		start := time.Now()
		rejected := convergeTask("rejected", "svc-1", ro.generation, "shutdown", "rejected", ro.slot, "n1")
		rejected.Timestamp = start.Add(-age)
		if change != nil {
			change(&rejected)
		}
		poll := pollFixture{
			service: engine.ServiceSnapshot{ID: "svc-1", Spec: ro.goal.spec, ServiceStatus: ro.status, UpdateStatus: engine.UpdateStatus{State: "completed"}},
			tasks:   []engine.ServiceTask{rejected},
			nodes:   []engine.Node{{ID: "n1"}, {ID: "n2"}},
			health:  map[string]string{"c-new": "healthy"},
		}
		if ro.healthy {
			slot := uint64(1)
			if ro.status != nil {
				slot = 0
			}
			poll.tasks = append(poll.tasks, convergeTask("new", "svc-1", "op-new", "running", "running", slot, "n2"))
		}
		r := newWatchPollReader("svc-1", poll)
		r.live.Store(live)
		_, err := newRolloutWatch(ro.goal, startBudget{}, rolloutTiming{drain: time.Hour}).wait(ctx, r)
		return time.Since(start), r, err
	}
	// The wait ends at the first poll at or after want, and a wait of zero reads Docker once.
	assertSettled := func(t *testing.T, elapsed time.Duration, r *watchPollReader, err error, want, poll time.Duration) {
		t.Helper()
		if err != nil {
			t.Fatalf("wait error = %v", err)
		}
		if elapsed < want || elapsed >= want+poll {
			t.Fatalf("settled after %v, want %v or the next poll", elapsed, want)
		}
		if inspected, listed, _, _ := r.pollCounts(); want == 0 && (inspected != 1 || listed != 1) {
			t.Fatalf("reads = %d inspections, %d listings, want one of each", inspected, listed)
		}
	}

	noContainer := func(task *engine.ServiceTask) { task.ContainerID = "" }
	for _, ro := range rollouts {
		for _, tc := range []struct {
			name   string
			age    time.Duration
			change func(*engine.ServiceTask)
			want   time.Duration
		}{
			{"container may run", 0, nil, bound},
			{"no container", 0, noContainer, 0},
			{"row older than the bound", bound, nil, 0},
		} {
			t.Run(ro.name+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					elapsed, r, err := watch(ctx, ro, true, tc.age, tc.change)
					assertSettled(t, elapsed, r, err, tc.want, pollSlow)
				})
			})
		}
		t.Run(ro.name+"/deadline inside the bound", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), bound-time.Second)
				defer cancel()
				elapsed, _, err := watch(ctx, ro, true, 0, nil)
				if !errors.Is(err, ro.expired) || elapsed != bound-time.Second {
					t.Fatalf("wait = %v after %v, want %v after %v", err, elapsed, ro.expired, bound-time.Second)
				}
			})
		})
	}

	spec := func(raw string) func(*engine.ServiceTask) {
		return func(task *engine.ServiceTask) { task.Spec = json.RawMessage(raw) }
	}
	for _, tc := range []struct {
		name   string
		age    time.Duration
		change func(*engine.ServiceTask)
		want   time.Duration
	}{
		{"own grace period", 0, spec(`{"ContainerSpec":{"StopGracePeriod":20000000000}}`), 25 * time.Second},
		{"zero grace period", 0, spec(`{"ContainerSpec":{"StopGracePeriod":0}}`), 5 * time.Second},
		{"null grace period", 0, spec(`{"ContainerSpec":{"StopGracePeriod":null}}`), bound},
		{"unreadable grace period", 0, spec(`{"ContainerSpec":{"StopGracePeriod":"20s"}}`), bound},
		{"part of the bound is over", bound - time.Second, nil, time.Second},
		{"missing timestamp", 0, func(task *engine.ServiceTask) { task.Timestamp = time.Time{} }, 0},
		{"timestamp a little ahead", -2 * time.Second, nil, bound + 2*time.Second},
		{"timestamp as far ahead as the bound", -bound, nil, 2 * bound},
		{"timestamp further ahead than the bound", -bound - time.Second, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				elapsed, r, err := watch(ctx, replicated, false, tc.age, tc.change)
				assertSettled(t, elapsed, r, err, tc.want, pollFast)
			})
		})
	}

	t.Run("a rejected candidate is a failed start at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			rejected := convergeTask("new", "svc-1", "op-new", "shutdown", "rejected", 1, "n1")
			rejected.Timestamp = start
			r := newWatchPollReader("svc-1", pollFixture{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: replicated.goal.spec, UpdateStatus: engine.UpdateStatus{State: "updating"}},
				tasks:   []engine.ServiceTask{rejected},
			})
			_, err := newRolloutWatch(replicated.goal, startBudget{limit: 1}, rolloutTiming{}).wait(t.Context(), r)
			var gave *errStartAttempts
			if !errors.As(err, &gave) || time.Since(start) != 0 {
				t.Fatalf("wait = %v after %v, want used-up start attempts at once", err, time.Since(start))
			}
		})
	})
}
