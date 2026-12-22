package deploy

import (
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/state"
)

type cutoffReader struct {
	block string
	late  bool
	ended time.Time
}

func (f *cutoffReader) ServiceTasks(ctx context.Context, _ string) ([]engine.ServiceTask, error) {
	if f.block == "tasks" {
		<-ctx.Done()
		f.ended = time.Now()
		if !f.late {
			return nil, ctx.Err()
		}
	}
	return []engine.ServiceTask{runningTask("one", "op")}, nil
}

func (f *cutoffReader) TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error) {
	return f.InspectContainerHealth(ctx, t.ContainerID)
}

func (f *cutoffReader) InspectContainerHealth(ctx context.Context, _ string) (string, error) {
	if f.block == "health" {
		<-ctx.Done()
		f.ended = time.Now()
		if !f.late {
			return "", ctx.Err()
		}
	}
	return "healthy", nil
}

func TestStartupReadCannotOutliveTheCutoff(t *testing.T) {
	for _, tc := range []struct {
		name, block string
		late        bool
	}{
		{"tasks", "tasks", false}, {"health", "health", false},
		{"late tasks", "tasks", true}, {"late health", "health", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cutoff := time.Now().Add(10 * time.Second)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				done, exited := make(chan error, 1), make(chan struct{})
				reader := &cutoffReader{block: tc.block, late: tc.late}
				workerGoal1 := replicaGoal(t, "s", "op", 1)
				go func() {
					defer close(exited)
					_, err := newRolloutWatch(workerGoal1, startBudget{limit: 1}, rolloutTiming{cutoff: cutoff, hold: rolloutMonitor}).wait(ctx, replicaReader(reader, "s", "op", 1))
					done <- err
				}()
				defer func() { cancel(); <-exited }()
				select {
				case err := <-done:
					if err == nil || err.Error() != "service health deadline exceeded" {
						t.Fatalf("error = %v", err)
					}
					if !reader.ended.Equal(cutoff) {
						t.Fatalf("read ended at %v, want cutoff %v", reader.ended, cutoff)
					}
					if now := time.Now(); !now.Equal(cutoff) {
						t.Fatalf("wait returned at %v, want cutoff %v", now, cutoff)
					}
				case <-time.After(40 * time.Second):
					t.Fatal("startup read did not end")
				}
			})
		})
	}
}

type slowIntentJournal struct{ journalFake }

func (j *slowIntentJournal) RecordIntent(ctx context.Context, op string, i state.Intent) error {
	<-ctx.Done()
	return j.journalFake.RecordIntent(context.WithoutCancel(ctx), op, i)
}

type slowUpdateInspect struct {
	mutationFake
	inspections int
}

func (f *slowUpdateInspect) InspectService(ctx context.Context, id string) (engine.ServiceSnapshot, error) {
	f.inspections++
	if f.inspections == 1 {
		<-ctx.Done()
		return f.mutationFake.InspectService(context.WithoutCancel(ctx), id)
	}
	return f.mutationFake.InspectService(ctx, id)
}

func TestExpiredStartupPreventsServiceMutation(t *testing.T) {
	for _, kind := range []string{"create", "update"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cutoff := time.Now().Add(10 * time.Second)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				before := json.RawMessage(`{"Name":"svc","version":"old"}`)
				desired := json.RawMessage(`{"Name":"svc","version":"new"}`)
				i := state.Intent{Kind: kind, Name: "svc", ServiceID: "id", Before: before, Desired: desired, Generation: "op"}
				m := &slowUpdateInspect{mutationFake: mutationFake{live: engine.ServiceSnapshot{ID: "id", Version: 9, Spec: before}}}
				done, exited := make(chan error, 1), make(chan struct{})
				go func() {
					defer close(exited)
					if kind == "create" {
						_, err := createRole(ctx, &slowIntentJournal{}, &m.mutationFake, "op", i, nil, 1, startBudget{limit: 1}, rolloutTiming{cutoff: cutoff, hold: rolloutMonitor})
						done <- err
						return
					}
					done <- updateRole(ctx, &journalFake{}, m, "op", i, nil, 1, startBudget{limit: 1}, rolloutTiming{cutoff: cutoff, hold: rolloutMonitor})
				}()
				defer func() { cancel(); <-exited }()
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("expected cutoff error")
					}
					if !time.Now().Equal(cutoff) {
						t.Fatalf("role stopped at %v, want %v", time.Now(), cutoff)
					}
					if m.creates != 0 || m.updateVersion != 0 {
						t.Fatalf("mutation after cutoff: creates=%d update version=%d", m.creates, m.updateVersion)
					}
				case <-time.After(40 * time.Second):
					t.Fatal("role did not stop after cutoff")
				}
			})
		})
	}
}
