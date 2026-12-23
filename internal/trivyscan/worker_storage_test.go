package trivyscan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/trivy"
)

func seedCommittedSuccess(t *testing.T, dir string, slot time.Time) record {
	t.Helper()
	previous := slot.Add(-24 * time.Hour)
	r := successRecord(previous, previous.Add(5*time.Minute), slot)
	if err := saveRecord(dir, r); err != nil {
		t.Fatal(err)
	}
	return r
}

func nextWorkerSlot(t *testing.T) time.Time {
	t.Helper()
	slot, err := trivy.Next(2, time.UTC, trivy.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := trivy.WaitUntil(context.Background(), slot); err != nil {
		t.Fatal(err)
	}
	return slot
}

func persistedWorkerRecord(t *testing.T, dir string) record {
	t.Helper()
	r, err := loadRecord(dir, trivy.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestWorkerRejectsImpossibleClaimOffsetsAtAdmission(t *testing.T) {
	for _, claim := range append(impossibleClaimTimestamps(), "2026-12-17T02:00:00Z") {
		t.Run(claim, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
				if err := trivy.WaitUntil(context.Background(), slot.Add(-time.Minute)); err != nil {
					t.Fatal(err)
				}
				data := recordWithClaimTimestamp(t, claim)
				path := filepath.Join(dir, stateFileName)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				scanner := newFakeScanner()
				w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}
				if snap := w.Snapshot(); snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage || !snap.LastSuccess.IsZero() || len(snap.Images) != 0 {
					t.Fatalf("startup exposed invalid or future evidence: %+v", snap)
				}
				if unchanged, err := os.ReadFile(path); err != nil || !bytes.Equal(unchanged, data) {
					t.Fatalf("startup changed record: %v", err)
				}
				daily, err := trivy.Daily(2, time.UTC)
				if err != nil {
					t.Fatal(err)
				}
				wake := newScriptedWake()
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); w.runDaily(ctx, daily, wake.wait) }()
				defer func() { cancel(); awaitDone(t, done, time.Hour, "scheduled worker exit") }()
				if requested := awaitSignal(t, wake.requests, time.Hour, "scheduled slot"); !requested.Equal(slot) {
					t.Fatalf("scheduled slot=%s, want %s", requested, slot)
				}
				wake.wakes <- slot
				if next := awaitSignal(t, wake.requests, 48*time.Hour, "next scheduled slot"); !next.Equal(slot.Add(24 * time.Hour)) {
					t.Fatalf("next slot=%s", next)
				}
				cancel()
				awaitDone(t, done, time.Hour, "scheduled worker exit")
				updates, scans := scanner.counts()
				if claim == "2026-12-17T02:00:00Z" {
					if updates != 0 || scans != 0 {
						t.Fatalf("valid saved claim replayed: updates=%d scans=%d", updates, scans)
					}
					if unchanged, err := os.ReadFile(path); err != nil || !bytes.Equal(unchanged, data) {
						t.Fatalf("valid saved claim changed: %v", err)
					}
					return
				}
				if updates != 1 || scans != 1 {
					t.Fatalf("malformed claim suppressed legitimate slot: updates=%d scans=%d, want 1/1", updates, scans)
				}
				rec := persistedWorkerRecord(t, dir)
				if !rec.Claimed.Equal(slot) || rec.Report.Status != trivy.Succeeded {
					t.Fatalf("legitimate scheduled record=%+v", rec)
				}
			})
		})
	}
}

func failRecordWrite(at int, persistent bool) (func(string, record) error, *int) {
	calls := 0
	return func(dir string, r record) error {
		calls++
		if calls == at || (persistent && calls > at) {
			return errStorage
		}
		return saveRecord(dir, r)
	}, &calls
}

func assertStorageFailure(t *testing.T, w *Worker, prior trivy.Report) {
	t.Helper()
	r := w.Snapshot()
	if r.Status != trivy.Failed || r.Reason != ReasonUnavailableStorage {
		t.Fatalf("storage health = %s/%s, want failed/unavailable storage", r.Status, r.Reason)
	}
	if err := trivy.ValidateReport(r, trivy.Now()); err != nil {
		t.Fatalf("storage health is invalid: %v", err)
	}
	if !r.LastSuccess.Equal(prior.LastSuccess) || !reflect.DeepEqual(r.Images, prior.Images) {
		t.Fatalf("storage health lost prior assessment: %+v, want %+v", r, prior)
	}
}

func TestWorkerClaimWriteFailureKeepsCommittedState(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		t.Run(map[bool]string{false: "one_shot", true: "persistent"}[persistent], func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot := nextWorkerSlot(t)
				prior := seedCommittedSuccess(t, dir, slot)
				scanner := newFakeScanner()
				w, docker := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}
				var writes *int
				w.save, writes = failRecordWrite(1, persistent)
				notifications := 0
				w.OnComplete = func() { w.Snapshot(); w.committedState(); notifications++ }
				if err := w.runSlot(context.Background(), slot); !errors.Is(err, errStorage) {
					t.Fatalf("runSlot() = %v, want storage error", err)
				}
				if *writes != 1 {
					t.Fatalf("write attempts = %d, want 1", *writes)
				}
				if got := w.committedState(); !reflect.DeepEqual(got, prior) {
					t.Fatalf("committed state advanced after failed claim: %+v", got)
				}
				if got := persistedWorkerRecord(t, dir); !reflect.DeepEqual(got, prior) {
					t.Fatalf("disk changed after failed claim: %+v", got)
				}
				if updates, scans := scanner.counts(); updates != 0 || scans != 0 || docker.listCalls != 0 {
					t.Fatalf("failed claim performed work: inventory=%d updates=%d scans=%d", docker.listCalls, updates, scans)
				}
				assertStorageFailure(t, w, prior.Report)
				if notifications != 1 {
					t.Fatalf("notifications = %d, want 1", notifications)
				}
			})
		})
	}
}

func TestWorkerCompletionWriteFailureKeepsRunningClaim(t *testing.T) {
	for _, failedScan := range []bool{false, true} {
		for _, persistent := range []bool{false, true} {
			name := map[bool]string{false: "success", true: "scan_failure"}[failedScan] + "/" + map[bool]string{false: "one_shot", true: "persistent"}[persistent]
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				synctest.Test(t, func(t *testing.T) {
					slot := nextWorkerSlot(t)
					prior := seedCommittedSuccess(t, dir, slot)
					scanner := newFakeScanner()
					if failedScan {
						scanner.setErrors(nil, trivy.ErrInvalidReport)
					}
					w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
					if err := w.Load(trivy.Now()); err != nil {
						t.Fatal(err)
					}
					var writes *int
					w.save, writes = failRecordWrite(2, persistent)
					notifications := 0
					w.OnComplete = func() { w.Snapshot(); w.committedState(); notifications++ }
					if err := w.runSlot(context.Background(), slot); !errors.Is(err, errStorage) {
						t.Fatalf("runSlot() = %v, want terminal storage error", err)
					}
					if *writes != 2 {
						t.Fatalf("write attempts = %d, want running and one terminal write", *writes)
					}
					disk := persistedWorkerRecord(t, dir)
					committed := w.committedState()
					if disk.Report.Status != trivy.Running || !disk.Claimed.Equal(slot) || !reflect.DeepEqual(committed, disk) {
						t.Fatalf("failed completion changed running claim: committed=%+v disk=%+v", committed, disk)
					}
					assertStorageFailure(t, w, prior.Report)
					if notifications != 1 {
						t.Fatalf("notifications = %d, want 1", notifications)
					}
					w2, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
					recoveryWrites := 0
					w2.save = func(dir string, r record) error { recoveryWrites++; return saveRecord(dir, r) }
					if err := w2.Load(trivy.Now()); err != nil {
						t.Fatal(err)
					}
					if err := w2.Load(trivy.Now()); err != nil {
						t.Fatal(err)
					}
					if err := w2.runSlot(context.Background(), slot); err != nil {
						t.Fatal(err)
					}
					recovered := persistedWorkerRecord(t, dir)
					if recoveryWrites != 1 || recovered.Report.Reason != ReasonInterruptedRun || !recovered.Claimed.Equal(slot) || !reflect.DeepEqual(recovered.Report.Images, prior.Report.Images) {
						t.Fatalf("recovery = %+v, writes=%d; want one interrupted recovery with original claim and findings", recovered, recoveryWrites)
					}
					if updates, scans := scanner.counts(); updates != 1 || scans != 1 {
						t.Fatalf("recovery replayed scan: updates=%d scans=%d", updates, scans)
					}
				})
			})
		}
	}
}

func TestWorkerRecoveryWriteFailureKeepsRunningRecord(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		t.Run(map[bool]string{false: "one_shot", true: "persistent"}[persistent], func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot := nextWorkerSlot(t)
				prior := seedCommittedSuccess(t, dir, slot)
				running := record{Version: 1, Claimed: slot, Report: prior.Report}
				running.Report.Slot, running.Report.Finished, running.Report.Next, running.Report.Status = slot, time.Time{}, slot.Add(24*time.Hour), trivy.Running
				if err := saveRecord(dir, running); err != nil {
					t.Fatal(err)
				}
				w, _ := defaultWorkerFixture(dir, 2, time.UTC, newFakeScanner())
				var writes *int
				w.save, writes = failRecordWrite(1, persistent)
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}
				if got := w.committedState(); !reflect.DeepEqual(got, running) {
					t.Fatalf("failed recovery published unsaved state: %+v", got)
				}
				if got := persistedWorkerRecord(t, dir); !reflect.DeepEqual(got, running) {
					t.Fatalf("failed recovery changed disk: %+v", got)
				}
				assertStorageFailure(t, w, prior.Report)
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}
				if *writes != 1 {
					t.Fatalf("repeated Load retried recovery: writes=%d", *writes)
				}
				w2, _ := defaultWorkerFixture(dir, 2, time.UTC, newFakeScanner())
				recoveryWrites := 0
				w2.save = func(dir string, r record) error { recoveryWrites++; return saveRecord(dir, r) }
				if err := w2.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}
				if err := w2.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}
				recovered := w2.committedState()
				if recoveryWrites != 1 || recovered.Report.Reason != ReasonInterruptedRun || !recovered.Claimed.Equal(slot) || !reflect.DeepEqual(recovered.Report.Images, prior.Report.Images) || !reflect.DeepEqual(recovered, persistedWorkerRecord(t, dir)) {
					t.Fatalf("restart recovery = %+v, writes=%d", recovered, recoveryWrites)
				}
			})
		})
	}
}

func TestWorkerStorageHealthClearsOnlyOnCommit(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		slot := nextWorkerSlot(t)
		prior := seedCommittedSuccess(t, dir, slot)
		w, _ := defaultWorkerFixture(dir, 2, time.UTC, newFakeScanner())
		if err := w.Load(trivy.Now()); err != nil {
			t.Fatal(err)
		}
		write, _ := failRecordWrite(1, false)
		w.save = write
		if err := w.runSlot(context.Background(), slot); !errors.Is(err, errStorage) {
			t.Fatalf("failed claim = %v", err)
		}
		assertStorageFailure(t, w, prior.Report)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		w.Run(ctx)
		assertStorageFailure(t, w, prior.Report)
		snapshot := w.Snapshot()
		snapshot.Images[0].Owners[0].App = "changed"
		snapshot.Images[0].Findings[0].Package = "changed"
		assertStorageFailure(t, w, prior.Report)
		committed := w.committedState()
		committed.Report.Images[0].Owners[0].App = "changed"
		committed.Report.Images[0].Findings[0].Package = "changed"
		if got := w.committedState(); !reflect.DeepEqual(got, prior) {
			t.Fatalf("committed assessment changed after failed write or caller mutation: %+v", got)
		}
		tomorrow := slot.Add(24 * time.Hour)
		if err := trivy.WaitUntil(context.Background(), tomorrow); err != nil {
			t.Fatal(err)
		}
		atWrite := make(chan trivy.Report, 2)
		w.save = func(dir string, r record) error {
			select {
			case atWrite <- w.Snapshot():
			default:
			}
			return saveRecord(dir, r)
		}
		if err := w.runSlot(context.Background(), tomorrow); err != nil {
			t.Fatal(err)
		}
		beforeClaim := awaitSignal(t, atWrite, time.Hour, "claim writer health")
		if beforeClaim.Status != trivy.Failed || beforeClaim.Reason != ReasonUnavailableStorage {
			t.Fatalf("health cleared before commit: %+v", beforeClaim)
		}
		if got := w.Snapshot(); got.Status != trivy.Succeeded || !got.Slot.Equal(tomorrow) || !reflect.DeepEqual(got, persistedWorkerRecord(t, dir).Report) {
			t.Fatalf("successful persistence did not clear storage health: %+v", got)
		}
	})
}

func TestWorkerUnconfirmedReplacementReportsStorageFailure(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		slot := nextWorkerSlot(t)
		prior := seedCommittedSuccess(t, dir, slot)
		w, _ := defaultWorkerFixture(dir, 2, time.UTC, newFakeScanner())
		if err := w.Load(trivy.Now()); err != nil {
			t.Fatal(err)
		}
		writes := 0
		w.save = func(dir string, r record) error {
			writes++
			if err := saveRecord(dir, r); err != nil {
				return err
			}
			if writes == 2 {
				return errStorage
			}
			return nil
		}
		if err := w.runSlot(context.Background(), slot); !errors.Is(err, errStorage) {
			t.Fatalf("unconfirmed completion = %v", err)
		}
		if writes != 2 {
			t.Fatalf("unconfirmed replacement triggered fallback: writes=%d", writes)
		}
		if got := w.committedState(); got.Report.Status != trivy.Running || !got.Claimed.Equal(slot) {
			t.Fatalf("unconfirmed success published: %+v", got)
		}
		assertStorageFailure(t, w, prior.Report)
		disk := persistedWorkerRecord(t, dir)
		if disk.Report.Status != trivy.Succeeded {
			t.Fatalf("replacement was rolled back: %+v", disk)
		}
		scanner := newFakeScanner()
		w2, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		w2.save = func(string, record) error { t.Error("already completed record was rewritten"); return errStorage }
		if err := w2.Load(trivy.Now()); err != nil {
			t.Fatal(err)
		}
		if err := w2.runSlot(context.Background(), slot); err != nil {
			t.Fatal(err)
		}
		if got := w2.committedState(); !reflect.DeepEqual(got, disk) {
			t.Fatalf("restart did not honor replacement: %+v", got)
		}
		if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
			t.Fatalf("restart replayed replacement: updates=%d scans=%d", updates, scans)
		}
	})
}

func TestWorkerExcludesFutureSavedClaim(t *testing.T) {
	for _, kind := range []string{"success", "running", "wrong_server", "wrong_node"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot, err := trivy.Next(2, time.UTC, trivy.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := trivy.WaitUntil(context.Background(), slot.Add(-time.Minute)); err != nil {
					t.Fatal(err)
				}
				future := successRecord(slot, slot.Add(5*time.Minute), slot.Add(24*time.Hour))
				if kind == "running" {
					future.Report.Status, future.Report.Finished, future.Report.LastSuccess, future.Report.Images = trivy.Running, time.Time{}, time.Time{}, []trivy.Image{}
				}
				if kind == "wrong_server" {
					future.Report.Server = "another"
				}
				if kind == "wrong_node" {
					future.Report.NodeID = "another-node"
				}
				if err := saveRecord(dir, future); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, stateFileName)
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				scanner := newFakeScanner()
				scanner.setErrors(nil, trivy.ErrInvalidReport)
				w, docker := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				completed := make(chan struct{}, 2)
				w.OnComplete = func() {
					select {
					case completed <- struct{}{}:
					default:
					}
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := startWorker(ctx, w)
				defer func() { cancel(); awaitDone(t, done, time.Hour, "worker exit") }()
				synctest.Wait()
				assertStorageFailure(t, w, trivy.Report{Images: []trivy.Image{}})
				if err := trivy.WaitUntil(context.Background(), slot); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				mismatch := kind == "wrong_server" || kind == "wrong_node"
				if mismatch {
					awaitSignal(t, completed, time.Hour, "mismatched identity supplied no exclusion")
					if _, scans := scanner.counts(); scans != 1 {
						t.Fatalf("identity mismatch blocked scan: scans=%d", scans)
					}
					return
				}
				if err := trivy.WaitUntil(context.Background(), slot.Add(5*time.Minute)); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if updates, scans := scanner.counts(); updates != 0 || scans != 0 || docker.listCalls != 0 {
					t.Fatalf("future record replayed: inventory=%d updates=%d scans=%d", docker.listCalls, updates, scans)
				}
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
					t.Fatalf("future record changed before eligibility: %v", err)
				}
				assertStorageFailure(t, w, trivy.Report{Images: []trivy.Image{}})
				awaitSignal(t, completed, 48*time.Hour, "tomorrow's scan")
				r := persistedWorkerRecord(t, dir)
				if !r.Claimed.Equal(slot.Add(24*time.Hour)) || r.Report.Reason != ReasonInvalidReport {
					t.Fatalf("next eligible attempt = %+v", r)
				}
				if !reflect.DeepEqual(r.Report.Images, future.Report.Images) || !r.Report.LastSuccess.Equal(future.Report.LastSuccess) {
					t.Fatalf("eligible saved assessment was not adopted: %+v", r)
				}
				cancel()
				awaitDone(t, done, time.Hour, "worker exit")
				if updates, scans := scanner.counts(); updates != 1 || scans != 1 {
					t.Fatalf("final scanner calls = %d/%d, want 1/1", updates, scans)
				}
			})
		})
	}
}

func TestWorkerRechecksClaimAfterLoadHandoff(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		slot, err := trivy.Next(2, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), slot.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		scanner := newFakeScanner()
		scanner.setErrors(nil, trivy.ErrInvalidReport)
		w, docker := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		if err := w.Load(trivy.Now()); err != nil {
			t.Fatal(err)
		}
		if !w.lastClaimed().IsZero() || w.Snapshot().Status != trivy.Pending {
			t.Fatal("empty directory did not load pending baseline")
		}
		other := successRecord(slot, slot.Add(5*time.Minute), slot.Add(24*time.Hour))
		if err := saveRecord(dir, other); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRecord(dir, trivy.Now()); !errors.Is(err, errInvalidRecord) {
			t.Fatalf("handoff record is not ahead of acquiring clock: %v", err)
		}
		path := filepath.Join(dir, stateFileName)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		completed := make(chan struct{}, 1)
		w.OnComplete = func() {
			select {
			case completed <- struct{}{}:
			default:
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := startWorker(ctx, w)
		defer func() { cancel(); awaitDone(t, done, time.Hour, "handoff worker exit") }()
		synctest.Wait()
		for _, at := range []time.Time{slot, slot.Add(5 * time.Minute)} {
			if err := trivy.WaitUntil(context.Background(), at); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if updates, scans := scanner.counts(); updates != 0 || scans != 0 || docker.listCalls != 0 {
				t.Fatalf("handoff replayed saved claim: inventory=%d updates=%d scans=%d", docker.listCalls, updates, scans)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
				t.Fatalf("handoff overwrote future record: %v", err)
			}
			assertStorageFailure(t, w, trivy.Report{Images: []trivy.Image{}})
		}
		awaitSignal(t, completed, 48*time.Hour, "handoff next daily attempt")
		r := persistedWorkerRecord(t, dir)
		if !r.Claimed.Equal(slot.Add(24*time.Hour)) || r.Report.Reason != ReasonInvalidReport || !reflect.DeepEqual(r.Report.Images, other.Report.Images) {
			t.Fatalf("handoff next assessment = %+v", r)
		}
		cancel()
		awaitDone(t, done, time.Hour, "handoff worker exit")
		if updates, scans := scanner.counts(); updates != 1 || scans != 1 {
			t.Fatalf("handoff scanner calls = %d/%d, want 1/1", updates, scans)
		}
	})
}

// An owner that starts a scan between Load and Run and then crashes leaves a running record and its temporary files.
func TestWorkerReclaimsCrashedScanAfterLoadHandoff(t *testing.T) {
	for _, cleanFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "cleaned", true: "cleanup_fails"}[cleanFails], func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot := nextWorkerSlot(t)
				prior := seedCommittedSuccess(t, dir, slot)
				tmp := filepath.Join(dir, "tmp")
				cleans := 0
				scanner := &cleaningFakeScanner{fakeScanner: newFakeScanner(), onClean: func() error {
					cleans++
					if cleanFails && cleans > 1 {
						return trivy.ErrStorage
					}
					return trivy.Runner{Dir: dir}.CleanTemp()
				}}
				// trivy.Runner refuses an invocation while an earlier one's files remain.
				scanner.setHooks(func(context.Context) error {
					if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
						return trivy.ErrStorage
					}
					return nil
				}, nil)
				w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatal(err)
				}

				crashed := record{Version: 1, Claimed: slot, Report: prior.Report}
				crashed.Report.Slot, crashed.Report.Finished, crashed.Report.Next, crashed.Report.Status = slot, time.Time{}, slot.Add(24*time.Hour), trivy.Running
				if err := saveRecord(dir, crashed); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(tmp, "scan-crashed"), 0o700); err != nil {
					t.Fatal(err)
				}

				completed := make(chan struct{}, 1)
				w.OnComplete = func() { completed <- struct{}{} }
				ctx, cancel := context.WithCancel(context.Background())
				done := startWorker(ctx, w)
				defer func() { cancel(); awaitDone(t, done, time.Hour, "handoff worker exit") }()
				synctest.Wait()
				if cleans != 2 {
					t.Errorf("cleanups = %d, want one by Load and one before recovering the crashed scan", cleans)
				}
				if cleanFails {
					assertStorageFailure(t, w, prior.Report)
					if got := persistedWorkerRecord(t, dir); !reflect.DeepEqual(got, crashed) {
						t.Fatalf("failed cleanup still recovered the record: %+v", got)
					}
					return
				}
				if got := w.Snapshot(); got.Status != trivy.Failed || got.Reason != ReasonInterruptedRun {
					t.Fatalf("crashed scan = %s/%s, want failed/interrupted run", got.Status, got.Reason)
				}
				awaitSignal(t, completed, 48*time.Hour, "next daily scan")
				if got := persistedWorkerRecord(t, dir).Report; got.Status != trivy.Succeeded || !got.Slot.Equal(slot.Add(24*time.Hour)) {
					t.Fatalf("scan after the crashed one = %s/%s at %s, want success at the next slot", got.Status, got.Reason, got.Slot)
				}
			})
		})
	}
}
