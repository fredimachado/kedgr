package deploy

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
)

type uptimeHealthSequence struct{ *seqHealth }

func (u uptimeHealthSequence) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return u.InspectContainerHealth(ctx, t.ContainerID)
}

func (uptimeHealthSequence) InspectContainerHealth(context.Context, string) (string, error) {
	return "none", nil
}

func TestUptimeRolloutCountsDistinctCleanExits(t *testing.T) {
	for _, terminal := range []struct {
		state string
		code  int
	}{{"complete", 0}, {"failed", 1}} {
		t.Run(terminal.state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := failedTask("first", terminal.state, "op")
				second := failedTask("second", terminal.state, "op")
				first.ExitCode, second.ExitCode = &terminal.code, &terminal.code
				second.DesiredState = "running"
				old := failedTask("old", "complete", "prior")
				shutdown := failedTask("stopped", "shutdown", "op")
				foreign := failedTask("foreign", "complete", "op")
				foreign.ServiceID = "other"
				running := runningTask("healthy", "op")
				running.RunningSince = time.Now().Add(-time.Second)
				e := uptimeHealthSequence{&seqHealth{step: func(poll int) []engine.ServiceTask {
					switch poll {
					case 1, 2:
						return []engine.ServiceTask{running, first, old, shutdown, foreign}
					case 3:
						return []engine.ServiceTask{running}
					default:
						return []engine.ServiceTask{running, second}
					}
				}}}
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 2, uptime: time.Second}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(e, "s", "op", 1))
				var gaveUp *errStartAttempts
				if !errors.As(err, &gaveUp) || gaveUp.Failed != 2 || gaveUp.Limit != 2 || e.polls != 4 {
					t.Fatalf("error %v after %d polls, want two distinct failed starts at poll 4", err, e.polls)
				}
			})
		})
	}
}

func TestUptimeRolloutCanRecoverBelowLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hold = 5 * time.Second
		const threshold = 2 * time.Second
		var exitObserved time.Time
		initial := runningTask("initial", "op")
		initial.RunningSince = time.Now().Add(-threshold)
		e := uptimeHealthSequence{&seqHealth{step: func(poll int) []engine.ServiceTask {
			if poll < 3 {
				return []engine.ServiceTask{initial}
			}
			if exitObserved.IsZero() {
				exitObserved = time.Now()
			}
			replacement := runningTask("replacement", "op")
			replacement.RunningSince = exitObserved
			return []engine.ServiceTask{failedTask("initial", "complete", "op"), replacement}
		}}}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 2, uptime: threshold}, rolloutTiming{hold: hold}).wait(ctx, replicaReader(e, "s", "op", 1)); err != nil {
			t.Fatal(err)
		}
		if exitObserved.IsZero() || time.Since(exitObserved) != threshold+hold {
			t.Fatalf("confirmed after %s from the clean exit, want %s", time.Since(exitObserved), threshold+hold)
		}
	})
}

func TestCommandHealthCountsCleanExitsAsFailedStarts(t *testing.T) {
	t.Run("two clean exits exhaust the budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tasks := []engine.ServiceTask{runningTask("healthy", "op"), failedTask("one", "complete", "op"), failedTask("two", "complete", "op")}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 2}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(healthFake{tasks: tasks, status: "healthy"}, "s", "op", 1))
			var gaveUp *errStartAttempts
			if !errors.As(err, &gaveUp) || gaveUp.Failed != 2 || gaveUp.Limit != 2 {
				t.Fatalf("error %v, want *errStartAttempts with Failed=2 Limit=2", err)
			}
		})
	})
	t.Run("failed and rejected exhaust the budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tasks := []engine.ServiceTask{runningTask("healthy", "op"), failedTask("one", "failed", "op"), failedTask("two", "rejected", "op")}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 2}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(healthFake{tasks: tasks, status: "healthy"}, "s", "op", 1))
			var gaveUp *errStartAttempts
			if !errors.As(err, &gaveUp) || gaveUp.Failed != 2 || gaveUp.Limit != 2 {
				t.Fatalf("error %v, want *errStartAttempts with Failed=2 Limit=2", err)
			}
		})
	})
	t.Run("one clean exit listed in every poll counts once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tasks := []engine.ServiceTask{runningTask("healthy", "op"), failedTask("one", "complete", "op")}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := newRolloutWatch(replicaGoal(t, "s", "op", 1), startBudget{limit: 2}, rolloutTiming{hold: rolloutMonitor}).wait(ctx, replicaReader(healthFake{tasks: tasks, status: "healthy"}, "s", "op", 1)); err != nil {
				t.Fatalf("single clean exit failed the rollout: %v", err)
			}
		})
	})
}

func TestUptimeWaitRequiresEveryReplicaToReachThreshold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const threshold = 20 * time.Second
		now := time.Now()
		older, younger := runningTask("older", "op"), runningTask("younger", "op")
		older.Slot, older.RunningSince = 2, now.Add(-threshold)
		younger.Slot, younger.RunningSince = 7, now.Add(-threshold+125*time.Millisecond)
		unknown := runningTask("unknown", "op")
		unknown.Slot, unknown.Timestamp = 7, older.RunningSince
		unidentified := older
		unidentified.Slot, unidentified.ID = 7, ""
		old := older
		old.Slot, old.Labels = 7, map[string]string{"kedgr.operation": "previous"}
		old.State = "shutdown"
		probe := healthFake{tasks: []engine.ServiceTask{older, younger, unknown, unidentified, old}, status: "none"}
		ctx, cancel := context.WithTimeout(context.Background(), threshold)
		defer cancel()
		done := make(chan error, 1)
		workerGoal1 := replicaGoal(t, "s", "op", 2)
		go func() {
			_, err := newRolloutWatch(workerGoal1, startBudget{uptime: threshold}, rolloutTiming{}).wait(ctx, replicaReader(probe, "s", "op", 2))
			done <- err
		}()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		if probeErr := ctx.Err(); probeErr != nil || !time.Now().Equal(now) {
			t.Fatalf("initial poll moved the clock: %v", probeErr)
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("wait finished before the younger task qualified: %v", err)
		default:
		}
		err := <-done
		done <- err
		if err != nil || time.Since(now) != 125*time.Millisecond {
			t.Fatalf("wait after %s: %v, want success at the younger task's threshold", time.Since(now), err)
		}
		// The same tasks cannot satisfy a command role without healthy Docker evidence.
		commandCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if _, err := newRolloutWatch(replicaGoal(t, "s", "op", 2), startBudget{}, rolloutTiming{}).wait(commandCtx, replicaReader(probe, "s", "op", 2)); err == nil {
			t.Fatal("command role accepted running age without Docker health")
		}

		// The full observer sees candidate coverage complete at 125ms, stays pending until the old task ends, and settles once it retires.
		old.State = "running"
		beforeSpec := convergeReplicatedSpec("svc", 2, "previous")
		desiredSpec := convergeReplicatedSpec("svc", 2, "op")
		goal, err := rolloutGoal(taskMatch{serviceID: "s", generation: "op"}, desiredSpec, beforeSpec, false)
		if err != nil {
			t.Fatal(err)
		}
		retiredOld := old
		retiredOld.State = "shutdown"
		retiredOld.DesiredState = "shutdown"
		r := newWatchPollReader("s",
			pollFixture{
				service: engine.ServiceSnapshot{ID: "s", Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				tasks:   []engine.ServiceTask{older, younger, unknown, unidentified, old},
			},
			pollFixture{
				service: engine.ServiceSnapshot{ID: "s", Spec: desiredSpec, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				tasks:   []engine.ServiceTask{older, younger, unknown, unidentified, retiredOld},
			},
		)
		obsCtx, obsCancel := context.WithTimeout(context.Background(), threshold)
		defer obsCancel()
		w := newRolloutWatch(goal, startBudget{uptime: threshold}, rolloutTiming{})
		obsDone := make(chan error, 1)
		obsExited := make(chan struct{})
		go func() {
			defer close(obsExited)
			_, err := w.wait(obsCtx, r)
			obsDone <- err
		}()
		defer func() { obsCancel(); <-obsExited }()
		synctest.Wait()
		select {
		case err := <-obsDone:
			t.Fatalf("full observer settled while old task was still running: %v", err)
		default:
		}
		r.setPoll(1)
		r.send(healthStatus("s"))
		select {
		case err := <-obsDone:
			if err != nil {
				t.Fatalf("full observer after old task ended: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("full observer did not settle after old task ended")
		}
	})
}
