package trivyscan

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/trivy"
)

type lateInventoryDocker struct {
	*syncDocker
	lateCall   int
	calls      int
	entered    chan struct{}
	entryAt    time.Time
	responseAt time.Time
	deadline   time.Time
	returned   []engine.InventoryContainer
}

func (d *lateInventoryDocker) InventoryContainers(ctx context.Context) ([]engine.InventoryContainer, error) {
	d.calls++
	selected := d.calls == d.lateCall
	if selected {
		d.entryAt = trivy.Now()
		d.deadline, _ = ctx.Deadline()
		select {
		case d.entered <- struct{}{}:
		default:
		}
		<-ctx.Done()
	}
	containers, err := d.syncDocker.InventoryContainers(ctx)
	if selected {
		d.responseAt = trivy.Now()
		d.returned = containers
	}
	return containers, err
}

func assertLateInventoryOutcome(t *testing.T, w *Worker, prior record, slot time.Time, d *lateInventoryDocker, scanner *fakeScanner, reason string, finished time.Time) {
	t.Helper()
	wantScans := d.lateCall - 1
	if updates, scans := scanner.counts(); updates != wantScans || scans != wantScans {
		t.Errorf("scanner calls = %d/%d, want %d/%d", updates, scans, wantScans, wantScans)
	}
	if d.returned == nil || len(d.returned) != wantScans {
		t.Errorf("late inventory response was not the intended valid list: %+v", d.returned)
	}
	if !d.entryAt.Equal(slot) || !d.responseAt.Equal(finished) || !d.deadline.Equal(slot.Add(trivy.RunBudget)) {
		t.Errorf("inventory timing = entry %s response %s deadline %s; want entry %s response %s deadline %s", d.entryAt, d.responseAt, d.deadline, slot, finished, slot.Add(trivy.RunBudget))
	}
	r := w.Snapshot()
	if r.Status != trivy.Failed || r.Reason != reason || !r.Slot.Equal(slot) || !r.Finished.Equal(finished) {
		t.Errorf("late inventory accepted: %+v, want failed/%s at %s", r, reason, finished)
	}
	if !r.LastSuccess.Equal(prior.Report.LastSuccess) || !reflect.DeepEqual(r.Images, prior.Report.Images) {
		t.Errorf("late inventory lost previous findings: %+v", r)
	}
	if err := trivy.ValidateReport(r, trivy.Now()); err != nil {
		t.Errorf("invalid terminal report: %v", err)
	}
	disk := persistedWorkerRecord(t, w.Dir)
	if !disk.Claimed.Equal(slot) || !reflect.DeepEqual(disk.Report, r) || !reflect.DeepEqual(w.committedState(), disk) {
		t.Errorf("terminal state disagrees: disk=%+v snapshot=%+v", disk, r)
	}
}

func TestWorkerRejectsLateSuccessfulInventory(t *testing.T) {
	for _, lateCall := range []int{1, 2} {
		t.Run(map[int]string{1: "empty_first_list", 2: "nonempty_second_list"}[lateCall], func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot := nextWorkerSlot(t)
				prior := seedCommittedSuccess(t, dir, slot)
				scanner := newFakeScanner()
				w, docker := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if lateCall == 1 {
					docker.resetContainers()
				}
				late := &lateInventoryDocker{syncDocker: docker, lateCall: lateCall}
				w.Inventory.Docker = late
				if err := w.runSlot(context.Background(), slot); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("late successful inventory returned %v, want context deadline exceeded", err)
				}
				assertLateInventoryOutcome(t, w, prior, slot, late, scanner, ReasonTimeout, slot.Add(trivy.RunBudget))
			})
		})
	}
}

func TestWorkerRejectsCancelledSuccessfulInventory(t *testing.T) {
	for _, lateCall := range []int{1, 2} {
		t.Run(map[int]string{1: "empty_first_list", 2: "nonempty_second_list"}[lateCall], func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot := nextWorkerSlot(t)
				prior := seedCommittedSuccess(t, dir, slot)
				scanner := newFakeScanner()
				w, docker := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if lateCall == 1 {
					docker.resetContainers()
				}
				late := &lateInventoryDocker{syncDocker: docker, lateCall: lateCall, entered: make(chan struct{}, 1)}
				w.Inventory.Docker = late
				ctx, cancel := context.WithCancel(context.Background())
				result := make(chan error, 1)
				done := make(chan struct{})
				go func() { defer close(done); result <- w.runSlot(ctx, slot) }()
				defer func() { cancel(); awaitDone(t, done, time.Hour, "cancelled inventory worker exit") }()
				awaitSignal(t, late.entered, time.Hour, "late inventory entry")
				synctest.Wait()
				if !late.responseAt.IsZero() {
					t.Fatal("inventory returned before parent cancellation")
				}
				cancel()
				if err := awaitSignal(t, result, time.Hour, "cancelled slot result"); !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled successful inventory returned %v, want context canceled", err)
				}
				awaitDone(t, done, time.Hour, "cancelled inventory worker exit")
				assertLateInventoryOutcome(t, w, prior, slot, late, scanner, ReasonInterruptedRun, slot)
			})
		})
	}
}
