package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

type straddlingHealth struct {
	*eventedHealth
	tasks         []engine.ServiceTask
	started       chan struct{}
	polled        chan struct{}
	release       chan struct{}
	slow, stopped bool
}

func (f *straddlingHealth) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	n := f.polls.Add(1)
	if f.polled != nil && n == 3 {
		f.polled <- struct{}{}
	}
	return f.tasks, nil
}
func (f *straddlingHealth) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return f.InspectContainerHealth(ctx, t.ContainerID)
}

func (f *straddlingHealth) InspectContainerHealth(ctx context.Context, id string) (string, error) {
	if id == "c-two" && f.slow {
		f.slow = false
		close(f.started)
		select {
		case <-f.release:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if id == "c-one" && f.stopped {
		return "unhealthy", nil
	}
	return "healthy", nil
}
func TestRolloutPollMustStartAfterHoldBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, two := runningTask("one", "op"), runningTask("two", "op")
		two.Slot = 2
		f := &straddlingHealth{eventedHealth: newEventedHealth(), tasks: []engine.ServiceTask{one, two}, started: make(chan struct{}), release: make(chan struct{}), polled: make(chan struct{}, 1)}
		ctx, cancel := context.WithCancel(context.Background())
		done, exited := make(chan error, 1), make(chan struct{})
		var release sync.Once
		workerGoal1 := replicaGoal(t, "s", "op", 2)
		go func() {
			defer close(exited)
			_, err := newRolloutWatch(workerGoal1, startBudget{limit: 1}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(f, "s", "op", 2))
			done <- err
		}()
		defer func() { cancel(); release.Do(func() { close(f.release) }); <-exited }()
		synctest.Wait()
		time.AfterFunc(4800*time.Millisecond, func() { f.slow = true; f.send(healthStatus("s")) })
		select {
		case <-f.started:
		case <-time.After(testWait):
			t.Fatal("slow poll did not start")
		}
		f.stopped = true
		time.AfterFunc(300*time.Millisecond, func() { release.Do(func() { close(f.release) }) })
		select {
		case <-f.polled:
		case <-time.After(testWait):
			t.Fatal("no fresh poll after boundary")
		}

		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("straddling poll confirmed stopped replica: %v", err)
		default:
		}
		f.stopped = false
		f.send(healthStatus("s"))
		synctest.Wait()
		start := time.Now()
		before := make(chan struct {
			at    time.Time
			polls int32
			ended bool
			err   error
		}, 1)
		time.AfterFunc(rolloutMonitor-time.Millisecond, func() {
			state := struct {
				at    time.Time
				polls int32
				ended bool
				err   error
			}{at: time.Now(), polls: f.polls.Load()}
			select {
			case state.err = <-done:
				state.ended = true
			default:
			}
			before <- state
		})
		var observed struct {
			at    time.Time
			polls int32
			ended bool
			err   error
		}
		select {
		case observed = <-before:
		case <-time.After(testWait):
			t.Fatal("boundary observation did not occur")
		}
		if observed.ended {
			t.Fatalf("returned before replacement interval: %v", observed.err)
		}
		if observed.at.Sub(start) != rolloutMonitor-time.Millisecond {
			t.Fatalf("observation at %v", observed.at.Sub(start))
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(testWait):
			t.Fatal("healthy replacement interval did not confirm")
		}
		if elapsed := time.Since(start); elapsed != rolloutMonitor {
			t.Fatalf("replacement hold ended after %v", elapsed)
		}
		if f.polls.Load() <= observed.polls {
			t.Fatal("replacement interval lacked fresh confirmation")
		}
	})
}

type blockedReceiptEngine struct {
	*budgetEngine
	armed              bool
	blockedAt, endedAt time.Time
}

func (f *blockedReceiptEngine) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	id, err := f.budgetEngine.CreateService(ctx, spec, auth)
	if err == nil {
		f.armed = true
	}
	return id, err
}
func (f *blockedReceiptEngine) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	err := f.budgetEngine.UpdateService(ctx, id, version, spec, auth)
	if err == nil && f.blockedAt.IsZero() {
		f.armed = true
	}
	return err
}
func (f *blockedReceiptEngine) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	if f.armed {
		f.armed = false
		f.blockedAt = time.Now()
		<-ctx.Done()
		f.endedAt = time.Now()
		return engine.ServiceSnapshot{}, ctx.Err()
	}
	return f.budgetEngine.InspectService(ctx, ref)
}
func TestReceiptInspectionStopsAtStartupCutoff(t *testing.T) {
	for _, kind := range []string{"create", "update"} {
		t.Run(kind, func(t *testing.T) {
			s := openDurableStore(t)
			base := &budgetEngine{boundFake: &boundFake{}}
			if kind == "update" {
				seedBudgetUpdate(t, s, base)
			}
			f := &blockedReceiptEngine{budgetEngine: base}
			m := budgetManifest()
			app := m.Apps["web"]
			delete(app.Roles, "b")
			m.Apps["web"] = app
			ctx := context.Background()
			op, _, err := s.Admit(ctx, state.Admission{RequestID: "receipt", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
			synctest.Test(t, func(t *testing.T) {
				c.execute(ctx, op, Actor{ID: "a", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "receipt", App: "web", Version: digestOfLetter("a"), Manifest: m}})
			})
			if f.blockedAt.IsZero() {
				t.Fatal("receipt inspection never started after mutation")
			}
			if got := f.endedAt.Sub(f.start); got != 10*time.Second {
				t.Fatalf("receipt inspection ended at %v, want startup cutoff 10s", got)
			}
			op, err = s.Operation(ctx, op.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := "failed"
			if kind == "update" {
				want = "rolled_back"
			}
			if op.State != want || op.Reason != "deploy deadline exceeded before the task was healthy" {
				t.Fatalf("operation %s reason %q", op.State, op.Reason)
			}
			if _, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock after compensation: %v", err)
			}
			live, err := base.boundFake.InspectService(ctx, "proj-test-web-a")
			if kind == "create" {
				if err == nil {
					t.Fatalf("created service remains: %+v", live)
				}
			} else if err != nil || !matchesStoredSpec(json.RawMessage(`{"Name":"proj-test-web-a","TaskTemplate":{"ContainerSpec":{"Image":"example/web@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Labels":{"kedgr.operation":"previous"}}},"Mode":{"Replicated":{"Replicas":1}}}`), live.Spec) {
				t.Fatalf("previous service not restored: %+v %v", live, err)
			}
		})
	}
}

type blockedObservedJournal struct {
	journalFake
	endedAt time.Time
}

func (j *blockedObservedJournal) MarkStep(ctx context.Context, op string, ordinal int, phase string, receipt json.RawMessage, events ...state.Event) error {
	if phase == "observed" {
		<-ctx.Done()
		j.endedAt = time.Now()
		return ctx.Err()
	}
	return j.journalFake.MarkStep(ctx, op, ordinal, phase, receipt, events...)
}
func TestObservedReceiptWriteStopsAtStartupCutoff(t *testing.T) {
	for _, kind := range []string{"create", "update"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				cutoff := start.Add(10 * time.Second)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				before, desired := json.RawMessage(`{"Name":"svc","version":"old"}`), json.RawMessage(`{"Name":"svc","version":"new"}`)
				m := &mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 9, Spec: before}}
				if kind == "create" {
					m.live.Spec = desired
				}
				j := &blockedObservedJournal{}
				i := state.Intent{Kind: kind, Name: "svc", ServiceID: "id", Before: before, Desired: desired, Generation: "op"}
				var err error
				if kind == "create" {
					_, err = createRole(ctx, j, m, "op", i, nil, 1, startBudget{limit: 1}, rolloutTiming{cutoff: cutoff, hold: rolloutMonitor})
				} else {
					err = updateRole(ctx, j, m, "op", i, nil, 1, startBudget{limit: 1}, rolloutTiming{cutoff: cutoff, hold: rolloutMonitor})
				}
				if j.endedAt.IsZero() {
					t.Fatalf("observed write never started: %v", err)
				}
				if got := j.endedAt.Sub(start); got != 10*time.Second {
					t.Fatalf("observed write ended at %v, want 10s", got)
				}
				if err == nil || err.Error() != "service health deadline exceeded" {
					t.Fatalf("error = %v", err)
				}
			})
		})
	}
}
