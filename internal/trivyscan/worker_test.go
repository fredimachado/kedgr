package trivyscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/trivy"
)

type syncDocker struct {
	mu             sync.Mutex
	list           []engine.InventoryContainer
	listErr        error
	listCalls      int
	failListOnCall int
	failListErr    error
	containers     map[string]engine.ContainerSnapshot
	images         map[string]engine.Image
}

func newSyncDocker() *syncDocker {
	return &syncDocker{
		list:       []engine.InventoryContainer{},
		containers: map[string]engine.ContainerSnapshot{},
		images:     map[string]engine.Image{},
	}
}

func (d *syncDocker) addRunning(id, displayImage, imageID string, labels map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.list = append(d.list, engine.InventoryContainer{
		ID:      id,
		Image:   displayImage,
		ImageID: imageID,
		State:   "running",
		Labels:  labels,
	})
	d.containers[id] = engine.ContainerSnapshot{
		ID:      id,
		ImageID: imageID,
		State:   "running",
		Running: true,
		Labels:  labels,
	}
	d.images[imageID] = engine.Image{ID: imageID}
}

func (d *syncDocker) setListErr(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listErr = err
}

func (d *syncDocker) resetContainers() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.list = []engine.InventoryContainer{}
	d.containers = map[string]engine.ContainerSnapshot{}
}

func (d *syncDocker) setFailListOnCall(call int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listCalls = 0
	d.failListOnCall = call
	d.failListErr = err
}

func (d *syncDocker) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listCalls++
	if d.failListOnCall > 0 && d.listCalls == d.failListOnCall {
		return nil, d.failListErr
	}
	if d.listErr != nil {
		return nil, d.listErr
	}
	return slices.Clone(d.list), nil
}

func (d *syncDocker) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	snap, ok := d.containers[id]
	if !ok {
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
	}
	return snap, nil
}

func (d *syncDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	img, ok := d.images[ref]
	if !ok {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return img, nil
}

type fakeScanner struct {
	mu          sync.Mutex
	updateCalls int
	scanCalls   int
	scanTimes   []time.Time
	scannedIDs  []string

	updateErr error
	scanErr   error
	findings  map[string][]trivy.Finding

	onUpdate func(context.Context) error
	onScan   func(context.Context, string) ([]trivy.Finding, error)
}

func newFakeScanner() *fakeScanner {
	return &fakeScanner{
		findings: map[string][]trivy.Finding{},
	}
}

func (s *fakeScanner) setFindings(id string, list []trivy.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings[id] = slices.Clone(list)
}

func (s *fakeScanner) setErrors(updateErr, scanErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateErr = updateErr
	s.scanErr = scanErr
}

func (s *fakeScanner) setHooks(onUpdate func(context.Context) error, onScan func(context.Context, string) ([]trivy.Finding, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onUpdate = onUpdate
	s.onScan = onScan
}

func (s *fakeScanner) counts() (updates, scans int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateCalls, s.scanCalls
}

func (s *fakeScanner) recordedScans() ([]time.Time, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.scanTimes), slices.Clone(s.scannedIDs)
}

func (s *fakeScanner) Update(ctx context.Context) error {
	s.mu.Lock()
	s.updateCalls++
	hook := s.onUpdate
	err := s.updateErr
	s.mu.Unlock()
	if hook != nil {
		return hook(ctx)
	}
	return err
}

func (s *fakeScanner) Scan(ctx context.Context, id string) ([]trivy.Finding, error) {
	s.mu.Lock()
	s.scanCalls++
	s.scanTimes = append(s.scanTimes, trivy.Now())
	s.scannedIDs = append(s.scannedIDs, id)
	hook := s.onScan
	err := s.scanErr
	list := slices.Clone(s.findings[id])
	s.mu.Unlock()
	if hook != nil {
		return hook(ctx, id)
	}
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []trivy.Finding{}, nil
	}
	return list, nil
}

func defaultWorkerFixture(dir string, hour trivy.Hour, loc *time.Location, scanner Scanner) (*Worker, *syncDocker) {
	wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	docker := newSyncDocker()
	docker.addRunning("ctr-1", "app:v1", imgA,
		swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))
	w := &Worker{
		Config:   trivy.Config{Hour: hour},
		Server:   "agent",
		NodeID:   "node-agent",
		Location: loc,
		Inventory: Inventory{
			Docker: docker,
			Ownership: func(context.Context) (trivy.Ownership, error) {
				return trivy.Ownership{
					Server: "agent",
					NodeID: "node-agent",
					Owners: []trivy.Owner{
						{Workload: wWeb, ServiceID: "svc-web", ServiceName: "shop-prod-api-web"},
					},
				}, nil
			},
		},
		Scanner: scanner,
		Dir:     dir,
	}
	return w, docker
}

func startWorker(ctx context.Context, w *Worker) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	return done
}

func awaitSignal[T any](t *testing.T, ch <-chan T, limit time.Duration, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(limit):
		var zero T
		t.Fatalf("timed out waiting for %s", what)
		return zero
	}
}

func awaitDone(t *testing.T, done <-chan struct{}, limit time.Duration, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestWorkerStartsAtNextLocalSlot(t *testing.T) {
	brisbane := time.FixedZone("AEST", 10*3600)
	cases := []struct {
		name string
		hour trivy.Hour
		loc  *time.Location
	}{
		{name: "hour_0_brisbane", hour: 0, loc: brisbane},
		{name: "hour_2_brisbane", hour: 2, loc: brisbane},
		{name: "hour_23_brisbane", hour: 23, loc: brisbane},
		{name: "hour_0_utc", hour: 0, loc: time.UTC},
		{name: "hour_2_utc", hour: 2, loc: time.UTC},
		{name: "hour_23_utc", hour: 23, loc: time.UTC},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				start := trivy.Now()
				wantSlot, err := trivy.Next(tc.hour, tc.loc, start)
				if err != nil {
					t.Fatalf("trivy.Next() error = %v", err)
				}
				wantNext, err := trivy.Next(tc.hour, tc.loc, wantSlot)
				if err != nil {
					t.Fatalf("trivy.Next(slot) error = %v", err)
				}

				scannedAt := make(chan time.Time, 1)
				scanner := newFakeScanner()
				scanner.setHooks(nil, func(context.Context, string) ([]trivy.Finding, error) {
					select {
					case scannedAt <- trivy.Now():
					default:
					}
					return []trivy.Finding{}, nil
				})

				w, _ := defaultWorkerFixture(dir, tc.hour, tc.loc, scanner)
				ctx, cancel := context.WithCancel(context.Background())
				done := startWorker(ctx, w)
				defer func() {
					cancel()
					awaitDone(t, done, time.Hour, "worker exit")
				}()

				synctest.Wait()
				initial := w.Snapshot()
				if initial.Status != trivy.Pending {
					t.Fatalf("initial Status = %q, want %q", initial.Status, trivy.Pending)
				}
				if !initial.Next.Equal(wantSlot) {
					t.Fatalf("initial Next = %s, want %s", initial.Next, wantSlot)
				}
				if err := trivy.ValidateReport(initial, trivy.Now()); err != nil {
					t.Fatalf("initial ValidateReport() = %v", err)
				}

				gotAt := awaitSignal(t, scannedAt, 48*time.Hour, "first scheduled scan")
				if !gotAt.Equal(wantSlot) {
					t.Fatalf("scan ran at %s, want %s", gotAt, wantSlot)
				}

				synctest.Wait()
				after := w.Snapshot()
				if after.Status != trivy.Succeeded {
					t.Fatalf("after Status = %q (reason %q), want %q", after.Status, after.Reason, trivy.Succeeded)
				}
				if !after.Slot.Equal(wantSlot) || !after.LastSuccess.Equal(wantSlot) || !after.Next.Equal(wantNext) {
					t.Fatalf("after times = (slot=%s, last=%s, next=%s), want (%s, %s, %s)",
						after.Slot, after.LastSuccess, after.Next, wantSlot, wantSlot, wantNext)
				}
				if err := trivy.ValidateReport(after, trivy.Now()); err != nil {
					t.Fatalf("after ValidateReport() = %v", err)
				}
			})
		})
	}
}

func TestWorkerSkipsMissedAndRepeatedSlots(t *testing.T) {
	t.Run("restart_within_slot_minute", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			scanCh := make(chan time.Time, 4)
			scanner := newFakeScanner()
			scanner.setHooks(nil, func(context.Context, string) ([]trivy.Finding, error) {
				scanCh <- trivy.Now()
				return []trivy.Finding{}, nil
			})

			w1, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
			ctx1, cancel1 := context.WithCancel(context.Background())
			done1 := startWorker(ctx1, w1)
			defer func() {
				cancel1()
				awaitDone(t, done1, time.Hour, "worker 1 exit")
			}()

			day1 := awaitSignal(t, scanCh, 48*time.Hour, "day 1 scan")
			synctest.Wait()
			cancel1()
			awaitDone(t, done1, time.Hour, "worker 1 exit")

			// Advance 20 seconds, still inside the 02:00 slot minute.
			if err := trivy.WaitUntil(context.Background(), day1.Add(20*time.Second)); err != nil {
				t.Fatal(err)
			}

			w2, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
			ctx2, cancel2 := context.WithCancel(context.Background())
			done2 := startWorker(ctx2, w2)
			defer func() {
				cancel2()
				awaitDone(t, done2, time.Hour, "worker 2 exit")
			}()

			synctest.Wait()
			if err := trivy.WaitUntil(context.Background(), day1.Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if _, scans := scanner.counts(); scans != 1 {
				t.Fatalf("scans after restart inside slot minute = %d, want 1", scans)
			}

			// The next scan must wait until tomorrow's slot.
			day2 := awaitSignal(t, scanCh, 48*time.Hour, "day 2 scan")
			wantDay2 := day1.Add(24 * time.Hour)
			if !day2.Equal(wantDay2) {
				t.Fatalf("day 2 scan = %s, want %s", day2, wantDay2)
			}
		})
	})

	t.Run("missed_days", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			scanCh := make(chan time.Time, 4)
			scanner := newFakeScanner()
			scanner.setHooks(nil, func(context.Context, string) ([]trivy.Finding, error) {
				scanCh <- trivy.Now()
				return []trivy.Finding{}, nil
			})

			w1, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
			ctx1, cancel1 := context.WithCancel(context.Background())
			done1 := startWorker(ctx1, w1)
			defer func() {
				cancel1()
				awaitDone(t, done1, time.Hour, "worker 1 exit")
			}()

			day1 := awaitSignal(t, scanCh, 48*time.Hour, "day 1 scan")
			synctest.Wait()
			cancel1()
			awaitDone(t, done1, time.Hour, "worker 1 exit")

			// Offline across three scheduled slots (day 2, day 3, day 4 at 02:00).
			restartAt := day1.Add(3*24*time.Hour + 5*time.Hour)
			if err := trivy.WaitUntil(context.Background(), restartAt); err != nil {
				t.Fatal(err)
			}

			w2, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
			ctx2, cancel2 := context.WithCancel(context.Background())
			done2 := startWorker(ctx2, w2)
			defer func() {
				cancel2()
				awaitDone(t, done2, time.Hour, "worker 2 exit")
			}()

			// Must not run any catch-up scan before day 5's scheduled slot.
			wantDay5 := day1.Add(4 * 24 * time.Hour)
			if err := trivy.WaitUntil(context.Background(), wantDay5.Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if _, scans := scanner.counts(); scans != 1 {
				t.Fatalf("scans before next future slot = %d, want 1 (missed slots must be skipped)", scans)
			}

			day5 := awaitSignal(t, scanCh, 2*time.Hour, "day 5 scan")
			if !day5.Equal(wantDay5) {
				t.Fatalf("day 5 scan = %s, want %s", day5, wantDay5)
			}
		})
	})
}

// scriptedWake replaces trivy.WaitUntil in runDaily. It reports each instant
// the worker asks to wait for, then returns at the virtual instant the test
// chooses, which can be before or after the requested one.
type scriptedWake struct {
	requests chan time.Time
	wakes    chan time.Time
}

func newScriptedWake() *scriptedWake {
	return &scriptedWake{requests: make(chan time.Time, 1), wakes: make(chan time.Time, 1)}
}

func (s *scriptedWake) wait(ctx context.Context, at time.Time) error {
	select {
	case s.requests <- at:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case wake := <-s.wakes:
		return trivy.WaitUntil(ctx, wake)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestWorkerRejectsWakeOutsideScheduledMinute(t *testing.T) {
	cases := []struct {
		name     string
		offset   time.Duration
		wantRun  bool
		wantNext time.Duration
	}{
		{name: "just_before_slot", offset: -time.Second, wantRun: false, wantNext: 0},
		{name: "exactly_at_slot", offset: 0, wantRun: true, wantNext: 24 * time.Hour},
		{name: "just_before_minute_end", offset: time.Minute - time.Millisecond, wantRun: true, wantNext: 24 * time.Hour},
		{name: "at_minute_end", offset: time.Minute, wantRun: false, wantNext: 24 * time.Hour},
		{name: "several_days_late", offset: 3*24*time.Hour + 5*time.Hour, wantRun: false, wantNext: 4 * 24 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				scanner := newFakeScanner()
				w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				daily, err := trivy.Daily(2, time.UTC)
				if err != nil {
					t.Fatal(err)
				}
				wantSlot := daily.Next(trivy.Now())

				wake := newScriptedWake()
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					defer close(done)
					w.runDaily(ctx, daily, wake.wait)
				}()
				defer func() {
					cancel()
					awaitDone(t, done, time.Hour, "runDaily exit")
				}()

				slot := awaitSignal(t, wake.requests, time.Hour, "first wait request")
				if !slot.Equal(wantSlot) {
					t.Fatalf("first requested instant = %s, want %s", slot, wantSlot)
				}
				wake.wakes <- slot.Add(tc.offset)
				next := awaitSignal(t, wake.requests, 8*24*time.Hour, "wait request after wake")
				if want := slot.Add(tc.wantNext); !next.Equal(want) {
					t.Fatalf("requested instant after waking at %s = %s, want %s", slot.Add(tc.offset), next, want)
				}

				_, scans := scanner.counts()
				rec, loadErr := loadRecord(dir, trivy.Now())
				if !tc.wantRun {
					if scans != 0 || !errors.Is(loadErr, fs.ErrNotExist) {
						t.Fatalf("wake at %s ran a scan: scans=%d record=%+v err=%v", slot.Add(tc.offset), scans, rec, loadErr)
					}
				} else if scans != 1 || loadErr != nil || !rec.Claimed.Equal(slot) || rec.Report.Status != trivy.Succeeded {
					t.Fatalf("wake at %s: scans=%d record=%+v err=%v, want one succeeded scan claimed at %s", slot.Add(tc.offset), scans, rec, loadErr, slot)
				}
				if tc.offset >= 0 {
					return
				}

				// The early wake waited again for the same slot; a legitimate
				// wake now runs it.
				wake.wakes <- slot
				after := awaitSignal(t, wake.requests, 8*24*time.Hour, "wait request after legitimate wake")
				if want := slot.Add(24 * time.Hour); !after.Equal(want) {
					t.Fatalf("requested instant after legitimate wake = %s, want %s", after, want)
				}
				rec, loadErr = loadRecord(dir, trivy.Now())
				if _, scans := scanner.counts(); scans != 1 || loadErr != nil || !rec.Claimed.Equal(slot) {
					t.Fatalf("after legitimate wake: scans=%d record=%+v err=%v, want one scan claimed at %s", scans, rec, loadErr, slot)
				}
			})
		})
	}
}

func TestWorkerHonorsDSTAtWake(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		hour  trivy.Hour
		start string
		want  []string
	}{
		// 2026-03-08 local 02:00 does not exist, so March 8 has no scan.
		{name: "march_gap", hour: 2, start: "2026-03-07T05:00:00Z", want: []string{"2026-03-07T07:00:00Z", "2026-03-09T06:00:00Z", "2026-03-10T06:00:00Z"}},
		// 2026-11-01 local 01:00 happens at 05:00Z and again at 06:00Z; only
		// the first occurrence runs.
		{name: "november_fold", hour: 1, start: "2026-11-01T04:00:00Z", want: []string{"2026-11-01T05:00:00Z", "2026-11-02T06:00:00Z", "2026-11-03T06:00:00Z"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				start, err := time.Parse(time.RFC3339, tc.start)
				if err != nil {
					t.Fatal(err)
				}
				if err := trivy.WaitUntil(context.Background(), start); err != nil {
					t.Fatal(err)
				}
				scanCh := make(chan time.Time, len(tc.want)+1)
				scanner := newFakeScanner()
				scanner.setHooks(nil, func(context.Context, string) ([]trivy.Finding, error) {
					select {
					case scanCh <- trivy.Now():
					default:
					}
					return []trivy.Finding{}, nil
				})
				w, _ := defaultWorkerFixture(dir, tc.hour, ny, scanner)
				ctx, cancel := context.WithCancel(context.Background())
				done := startWorker(ctx, w)
				defer func() {
					cancel()
					awaitDone(t, done, time.Hour, "worker exit")
					if updates, scans := scanner.counts(); updates != len(tc.want) || scans != len(tc.want) {
						t.Errorf("final calls: updates=%d scans=%d, want %d each", updates, scans, len(tc.want))
					}
				}()

				for i, want := range tc.want {
					got := awaitSignal(t, scanCh, 72*time.Hour, "scan "+want)
					if got.UTC().Format(time.RFC3339) != want {
						t.Fatalf("scan %d ran at %s, want %s", i+1, got.UTC().Format(time.RFC3339), want)
					}
					synctest.Wait()
					rec, err := loadRecord(dir, trivy.Now())
					if err != nil || !rec.Claimed.Equal(got) || rec.Report.Status != trivy.Succeeded {
						t.Fatalf("record after scan %d = %+v, %v; want succeeded claim at %s", i+1, rec, err, want)
					}
				}
			})
		})
	}
}

func TestWorkerRejectsIncompletePersistedEvidence(t *testing.T) {
	cases := []struct {
		name   string
		damage func(t *testing.T, r record) []byte
	}{
		{name: "oversized", damage: func(t *testing.T, r record) []byte { return paddedRecord(t, r, maxRecordBytes+1) }},
		{name: "cut_inside_claimed", damage: func(t *testing.T, r record) []byte { return cutRecord(t, r, `"claimed":"`, 15) }},
		{name: "partially_written_nested_report", damage: func(t *testing.T, r record) []byte { return cutRecord(t, r, `"CVE-2026-0001"`, 6) }},
		{name: "cut_before_outer_closing_brace", damage: func(t *testing.T, r record) []byte {
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			return data[:len(data)-1]
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot, err := trivy.Next(2, time.UTC, trivy.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := trivy.WaitUntil(context.Background(), slot.Add(15*time.Second)); err != nil {
					t.Fatal(err)
				}
				yesterday := slot.Add(-24 * time.Hour)
				damaged := tc.damage(t, successRecord(yesterday, yesterday.Add(5*time.Minute), slot))
				statePath := filepath.Join(dir, stateFileName)
				if err := os.WriteFile(statePath, damaged, 0o600); err != nil {
					t.Fatal(err)
				}

				scanCh := make(chan time.Time, 2)
				scanner := newFakeScanner()
				scanner.setHooks(nil, func(context.Context, string) ([]trivy.Finding, error) {
					select {
					case scanCh <- trivy.Now():
					default:
					}
					return []trivy.Finding{}, nil
				})
				w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if err := w.Load(trivy.Now()); err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := startWorker(ctx, w)
				defer func() {
					cancel()
					awaitDone(t, done, time.Hour, "worker exit")
				}()

				synctest.Wait()
				snap := w.Snapshot()
				if snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage {
					t.Fatalf("Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonUnavailableStorage)
				}
				if !snap.LastSuccess.IsZero() || snap.Images == nil || len(snap.Images) != 0 {
					t.Fatalf("damaged record produced evidence: last=%s images=%+v", snap.LastSuccess, snap.Images)
				}
				if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
					t.Fatalf("ValidateReport() = %v", err)
				}

				if err := trivy.WaitUntil(context.Background(), slot.Add(59*time.Second)); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
					t.Fatalf("damaged record replayed the current slot: updates=%d scans=%d", updates, scans)
				}
				if got, err := os.ReadFile(statePath); err != nil || !bytes.Equal(got, damaged) {
					t.Fatalf("damaged record changed before the next slot (err=%v)", err)
				}

				tomorrow := slot.Add(24 * time.Hour)
				if got := awaitSignal(t, scanCh, 48*time.Hour, "next day's scan"); !got.Equal(tomorrow) {
					t.Fatalf("next scan ran at %s, want %s", got, tomorrow)
				}
				synctest.Wait()
				rec, err := loadRecord(dir, trivy.Now())
				if err != nil || !rec.Claimed.Equal(tomorrow) || rec.Report.Status != trivy.Succeeded {
					t.Fatalf("record after next scan = %+v, %v; want succeeded claim at %s", rec, err, tomorrow)
				}
				if updates, scans := scanner.counts(); updates != 1 || scans != 1 {
					t.Fatalf("next slot calls: updates=%d scans=%d, want 1 each", updates, scans)
				}
				if snap := w.Snapshot(); snap.Status != trivy.Succeeded || !snap.Slot.Equal(tomorrow) {
					t.Fatalf("Snapshot after next scan = (status=%q slot=%s), want (succeeded %s)", snap.Status, snap.Slot, tomorrow)
				}
			})
		})
	}
}

func TestWorkerClaimsBeforeStartingScanner(t *testing.T) {
	dir := t.TempDir()
	crashDir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		finding := trivy.Finding{
			Advisory: "CVE-2026-0001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL",
		}
		day1Done := make(chan struct{}, 1)
		day2Entered := make(chan time.Time, 1)
		releaseDay2 := make(chan struct{})
		defer func() {
			select {
			case <-releaseDay2:
			default:
				close(releaseDay2)
			}
		}()

		var day atomic.Int32
		scanner := newFakeScanner()
		scanner.setFindings(imgA, []trivy.Finding{finding})
		scanner.setHooks(func(ctx context.Context) error {
			if day.Add(1) == 2 {
				select {
				case day2Entered <- trivy.Now():
				default:
				}
				select {
				case <-releaseDay2:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}, func(context.Context, string) ([]trivy.Finding, error) {
			if day.Load() == 1 {
				select {
				case day1Done <- struct{}{}:
				default:
				}
			}
			return []trivy.Finding{finding}, nil
		})

		w1, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		ctx1, cancel1 := context.WithCancel(context.Background())
		done1 := startWorker(ctx1, w1)
		defer func() {
			cancel1()
			awaitDone(t, done1, time.Hour, "worker 1 exit")
		}()

		awaitSignal(t, day1Done, 48*time.Hour, "day 1 scan")
		synctest.Wait()
		day1Success := w1.Snapshot().LastSuccess
		if day1Success.IsZero() {
			t.Fatal("day 1 LastSuccess is zero")
		}

		day2Slot := awaitSignal(t, day2Entered, 48*time.Hour, "day 2 scanner entry")

		// While the scanner is still blocked at Update entry, the claim MUST already
		// be durable on disk with Status == Running and Claimed == day2Slot.
		rec, err := loadRecord(dir, trivy.Now())
		if err != nil {
			t.Fatalf("loadRecord while scanner blocked error = %v", err)
		}
		if !rec.Claimed.Equal(day2Slot) {
			t.Fatalf("persisted Claimed = %s, want %s", rec.Claimed, day2Slot)
		}
		if rec.Report.Status != trivy.Running || !rec.Report.Slot.Equal(day2Slot) {
			t.Fatalf("persisted report = (status=%q slot=%s), want (running %s)", rec.Report.Status, rec.Report.Slot, day2Slot)
		}
		if !rec.Report.LastSuccess.Equal(day1Success) || len(rec.Report.Images) != 1 {
			t.Fatalf("persisted running claim lost prior success: last=%s images=%d", rec.Report.LastSuccess, len(rec.Report.Images))
		}
		if snap := w1.Snapshot(); snap.Status != trivy.Running || !snap.Slot.Equal(day2Slot) {
			t.Fatalf("live Snapshot while scanner blocked = (status=%q slot=%s), want (running %s)", snap.Status, snap.Slot, day2Slot)
		}

		// Copy the exact on-disk running claim to crashDir to simulate hard process death.
		raw, err := os.ReadFile(filepath.Join(dir, stateFileName))
		if err != nil {
			t.Fatalf("read persisted claim: %v", err)
		}
		if err := os.WriteFile(filepath.Join(crashDir, stateFileName), raw, 0o600); err != nil {
			t.Fatalf("write crash fixture: %v", err)
		}

		cancel1()
		awaitDone(t, done1, time.Hour, "worker 1 exit")

		// Restart inside the same minute from crashDir.
		if err := trivy.WaitUntil(context.Background(), day2Slot.Add(25*time.Second)); err != nil {
			t.Fatal(err)
		}
		crashScanner := newFakeScanner()
		w2, _ := defaultWorkerFixture(crashDir, 2, time.UTC, crashScanner)
		ctx2, cancel2 := context.WithCancel(context.Background())
		done2 := startWorker(ctx2, w2)
		defer func() {
			cancel2()
			awaitDone(t, done2, time.Hour, "worker 2 exit")
		}()

		synctest.Wait()
		if updates, scans := crashScanner.counts(); updates != 0 || scans != 0 {
			t.Fatalf("restarted worker invoked scanner (%d updates, %d scans), want 0", updates, scans)
		}
		reopened := w2.Snapshot()
		if reopened.Status != trivy.Failed || reopened.Reason != ReasonInterruptedRun {
			t.Fatalf("reopened Status=%q Reason=%q, want failed/%q", reopened.Status, reopened.Reason, ReasonInterruptedRun)
		}
		if !reopened.Slot.Equal(day2Slot) || !reopened.LastSuccess.Equal(day1Success) || len(reopened.Images) != 1 {
			t.Fatalf("reopened report = %+v, want slot=%s and preserved day 1 success", reopened, day2Slot)
		}
		persisted, err := loadRecord(crashDir, trivy.Now())
		if err != nil {
			t.Fatalf("loadRecord after restart error = %v", err)
		}
		if !persisted.Claimed.Equal(day2Slot) || persisted.Report.Status != trivy.Failed || persisted.Report.Reason != ReasonInterruptedRun {
			t.Fatalf("persisted post-restart record = %+v, want failed/%q at %s", persisted, ReasonInterruptedRun, day2Slot)
		}
	})
}

func TestWorkerNeverOverlapsOrCatchesUp(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		firstEntered := make(chan time.Time, 1)
		firstCancelled := make(chan time.Time, 1)
		nextScan := make(chan time.Time, 4)
		releaseFirst := make(chan struct{})
		defer func() {
			select {
			case <-releaseFirst:
			default:
				close(releaseFirst)
			}
		}()

		var calls atomic.Int32
		scanner := newFakeScanner()
		scanner.setHooks(nil, func(ctx context.Context, _ string) ([]trivy.Finding, error) {
			n := calls.Add(1)
			if n == 1 {
				select {
				case firstEntered <- trivy.Now():
				default:
				}
				// Wait for the per-slot run budget to cancel ctx, then delay
				// child exit across multiple daily slots until releaseFirst closes.
				<-ctx.Done()
				select {
				case firstCancelled <- trivy.Now():
				default:
				}
				<-releaseFirst
				return nil, ctx.Err()
			}
			nextScan <- trivy.Now()
			return []trivy.Finding{}, nil
		})

		w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		ctx, cancel := context.WithCancel(context.Background())
		done := startWorker(ctx, w)
		defer func() {
			cancel()
			select {
			case <-releaseFirst:
			default:
				close(releaseFirst)
			}
			awaitDone(t, done, time.Hour, "worker exit")
		}()

		day1 := awaitSignal(t, firstEntered, 48*time.Hour, "day 1 scan start")
		cancelledAt := awaitSignal(t, firstCancelled, 2*time.Hour, "day 1 run budget cancellation")
		if !cancelledAt.Equal(day1.Add(trivy.RunBudget)) {
			t.Fatalf("day 1 scan cancelled at %s, want %s", cancelledAt, day1.Add(trivy.RunBudget))
		}

		// Delay child exit until 50 hours after day 1, crossing day 2 and day 3's 02:00 slots.
		finishAt := day1.Add(50 * time.Hour)
		if err := trivy.WaitUntil(context.Background(), finishAt); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if updates, scans := scanner.counts(); updates != 1 || scans != 1 {
			t.Fatalf("counts while blocked across 2 slots = (%d, %d), want (1, 1)", updates, scans)
		}

		// Release day 1's delayed scan at day 3 04:00.
		close(releaseFirst)
		synctest.Wait()

		wantDay4 := day1.Add(3 * 24 * time.Hour)
		snap := w.Snapshot()
		if snap.Status != trivy.Failed || snap.Reason != ReasonTimeout || !snap.Slot.Equal(day1) || !snap.Finished.Equal(finishAt) || !snap.Next.Equal(wantDay4) {
			t.Fatalf("after long scan Snapshot = (status=%q reason=%q slot=%s fin=%s next=%s), want (failed %q %s %s %s)",
				snap.Status, snap.Reason, snap.Slot, snap.Finished, snap.Next, ReasonTimeout, day1, finishAt, wantDay4)
		}

		// Must not catch up day 2 or day 3 before day 4's slot.
		if err := trivy.WaitUntil(context.Background(), wantDay4.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if updates, scans := scanner.counts(); updates != 1 || scans != 1 {
			t.Fatalf("counts before day 4 slot = (%d, %d), want (1, 1)", updates, scans)
		}

		day4 := awaitSignal(t, nextScan, 2*time.Hour, "day 4 scan")
		if !day4.Equal(wantDay4) {
			t.Fatalf("day 4 scan = %s, want %s", day4, wantDay4)
		}

		cancel()
		awaitDone(t, done, time.Hour, "worker exit")
		if updates, scans := scanner.counts(); updates != 2 || scans != 2 {
			t.Fatalf("final counts after join = (%d, %d), want (2, 2)", updates, scans)
		}
	})
}

func TestWorkerEnforcesRunBudgetTimeout(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		imageIDs := []string{
			"sha256:1111111111111111111111111111111111111111111111111111111111111111",
			"sha256:2222222222222222222222222222222222222222222222222222222222222222",
			"sha256:3333333333333333333333333333333333333333333333333333333333333333",
			"sha256:4444444444444444444444444444444444444444444444444444444444444444",
			"sha256:5555555555555555555555555555555555555555555555555555555555555555",
		}
		docker := newSyncDocker()
		owners := make([]trivy.Owner, 0, len(imageIDs))
		for i, id := range imageIDs {
			role := "web" + string(rune('1'+i))
			svcID := "svc-" + role
			svcName := "shop-prod-api-" + role
			w := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: role, Kind: "image"}
			docker.addRunning("ctr-"+role, "app:"+role, id,
				swarmLabels(svcID, svcName, "task-"+role, "shop", "prod", "api", role))
			owners = append(owners, trivy.Owner{Workload: w, ServiceID: svcID, ServiceName: svcName})
		}

		priorFinding := trivy.Finding{
			Advisory: "CVE-2026-0001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL",
		}
		inv := Inventory{
			Docker: docker,
			Ownership: func(context.Context) (trivy.Ownership, error) {
				return trivy.Ownership{Server: "agent", NodeID: "node-agent", Owners: slices.Clone(owners)}, nil
			},
		}

		// Day 1: establish a prior successful scan with findings.
		day1, err := trivy.Next(2, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), day1); err != nil {
			t.Fatal(err)
		}
		day1Scanner := newFakeScanner()
		day1Scanner.setFindings(imageIDs[0], []trivy.Finding{priorFinding})
		w1 := &Worker{
			Config:    trivy.Config{Hour: 2},
			Server:    "agent",
			NodeID:    "node-agent",
			Location:  time.UTC,
			Inventory: inv,
			Scanner:   day1Scanner,
			Dir:       dir,
		}
		if err := w1.runSlot(context.Background(), day1); err != nil {
			t.Fatalf("day 1 runSlot() error = %v", err)
		}
		prior := w1.Snapshot()
		if prior.Status != trivy.Succeeded || len(prior.Images) != len(imageIDs) || prior.LastSuccess.IsZero() {
			t.Fatalf("day 1 Snapshot = %+v, want succeeded with %d images", prior, len(imageIDs))
		}

		// Day 2: five images taking 13 minutes each stay under the 15-minute
		// per-image budget but exceed the 60-minute overall RunBudget.
		day2 := day1.Add(24 * time.Hour)
		if err := trivy.WaitUntil(context.Background(), day2); err != nil {
			t.Fatal(err)
		}
		slowScanner := newFakeScanner()
		slowScanner.setHooks(nil, func(ctx context.Context, _ string) ([]trivy.Finding, error) {
			if err := trivy.WaitUntil(ctx, trivy.Now().Add(13*time.Minute)); err != nil {
				return nil, err
			}
			return []trivy.Finding{}, nil
		})
		w2 := &Worker{
			Config:    trivy.Config{Hour: 2},
			Server:    "agent",
			NodeID:    "node-agent",
			Location:  time.UTC,
			Inventory: inv,
			Scanner:   slowScanner,
			Dir:       dir,
		}
		err = w2.runSlot(context.Background(), day2)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("day 2 runSlot() error = %v, want context.DeadlineExceeded", err)
		}
		wantFinished := day2.Add(trivy.RunBudget)
		if gotNow := trivy.Now(); !gotNow.Equal(wantFinished) {
			t.Fatalf("day 2 ended at %s, want %s (elapsed %s)", gotNow, wantFinished, gotNow.Sub(day2))
		}

		snap := w2.Snapshot()
		if snap.Status != trivy.Failed || snap.Reason != ReasonTimeout {
			t.Fatalf("Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonTimeout)
		}
		if !snap.Finished.Equal(wantFinished) {
			t.Fatalf("Finished = %s, want %s", snap.Finished, wantFinished)
		}
		if !snap.LastSuccess.Equal(prior.LastSuccess) || len(snap.Images) != len(prior.Images) || !slices.Equal(snap.Images[0].Findings, []trivy.Finding{priorFinding}) {
			t.Fatalf("Snapshot did not preserve prior success: last=%s images=%+v", snap.LastSuccess, snap.Images)
		}
		if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
			t.Fatalf("ValidateReport() = %v", err)
		}
		rec, err := loadRecord(dir, trivy.Now())
		if err != nil {
			t.Fatalf("loadRecord() = %v", err)
		}
		if rec.Report.Status != trivy.Failed || rec.Report.Reason != ReasonTimeout || !rec.Report.LastSuccess.Equal(prior.LastSuccess) {
			t.Fatalf("persisted record = %+v, want failed/%q with preserved LastSuccess", rec.Report, ReasonTimeout)
		}
	})
}

func TestWorkerPreservesSuccessOnEveryFailure(t *testing.T) {
	finding := trivy.Finding{
		Advisory: "CVE-2026-0001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL",
	}

	// Seed a successful day 1 record and return its timestamp + images.
	seedSuccess := func(t *testing.T, dir string) (time.Time, []trivy.Image) {
		t.Helper()
		scanner := newFakeScanner()
		scanner.setFindings(imgA, []trivy.Finding{finding})
		w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		day1, err := trivy.Next(2, time.UTC, trivy.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := trivy.WaitUntil(context.Background(), day1); err != nil {
			t.Fatal(err)
		}
		if err := w.runSlot(context.Background(), day1); err != nil {
			t.Fatalf("seed runSlot() error = %v", err)
		}
		snap := w.Snapshot()
		if snap.Status != trivy.Succeeded || len(snap.Images) != 1 || snap.LastSuccess.IsZero() {
			t.Fatalf("seed snapshot = %+v, want succeeded with 1 image", snap)
		}
		return snap.LastSuccess, snap.Images
	}

	categories := []struct {
		name       string
		wantReason string
		prepare    func(w *Worker, docker *syncDocker, scanner *fakeScanner)
	}{
		{
			name:       "inventory",
			wantReason: ReasonInventory,
			prepare: func(_ *Worker, docker *syncDocker, _ *fakeScanner) {
				docker.setListErr(errors.New("docker socket /var/run/docker.sock refused"))
			},
		},
		{
			name:       "ownership_unavailable",
			wantReason: ReasonOwnershipUnavailable,
			prepare: func(w *Worker, _ *syncDocker, _ *fakeScanner) {
				w.Inventory.Ownership = func(context.Context) (trivy.Ownership, error) {
					return trivy.Ownership{}, errors.New("no ownership exchange yet")
				}
			},
		},
		{
			name:       "priority",
			wantReason: ReasonPriority,
			prepare: func(_ *Worker, _ *syncDocker, scanner *fakeScanner) {
				scanner.setErrors(trivy.ErrPriority, nil)
			},
		},
		{
			name:       "database",
			wantReason: ReasonDatabase,
			prepare: func(_ *Worker, _ *syncDocker, scanner *fakeScanner) {
				scanner.setErrors(trivy.ErrDatabase, nil)
			},
		},
		{
			name:       "timeout",
			wantReason: ReasonTimeout,
			prepare: func(_ *Worker, _ *syncDocker, scanner *fakeScanner) {
				scanner.setErrors(nil, trivy.ErrTimeout)
			},
		},
		{
			name:       "invalid_report",
			wantReason: ReasonInvalidReport,
			prepare: func(_ *Worker, _ *syncDocker, scanner *fakeScanner) {
				scanner.setErrors(nil, trivy.ErrInvalidReport)
			},
		},
		{
			name:       "output_limit",
			wantReason: ReasonOutputLimit,
			prepare: func(_ *Worker, _ *syncDocker, scanner *fakeScanner) {
				scanner.setErrors(nil, trivy.ErrOutputLimit)
			},
		},
		{
			name:       "unavailable_storage",
			wantReason: ReasonUnavailableStorage,
			prepare: func(_ *Worker, _ *syncDocker, scanner *fakeScanner) {
				scanner.setErrors(nil, trivy.ErrStorage)
			},
		},
	}

	for _, tc := range categories {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				priorSuccess, priorImages := seedSuccess(t, dir)

				day2, err := trivy.Next(2, time.UTC, trivy.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := trivy.WaitUntil(context.Background(), day2); err != nil {
					t.Fatal(err)
				}

				scanner := newFakeScanner()
				w, docker := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				tc.prepare(w, docker, scanner)

				if err := w.runSlot(context.Background(), day2); err == nil {
					t.Fatalf("runSlot() for %s succeeded, want error", tc.name)
				}

				snap := w.Snapshot()
				if snap.Status != trivy.Failed || snap.Reason != tc.wantReason {
					t.Fatalf("Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, tc.wantReason)
				}
				if !snap.LastSuccess.Equal(priorSuccess) {
					t.Fatalf("LastSuccess = %s, want preserved %s", snap.LastSuccess, priorSuccess)
				}
				if len(snap.Images) != len(priorImages) || snap.Images[0].ID != priorImages[0].ID || !slices.Equal(snap.Images[0].Findings, priorImages[0].Findings) {
					t.Fatalf("Images = %+v, want preserved %+v", snap.Images, priorImages)
				}
				if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
					t.Fatalf("ValidateReport() = %v", err)
				}
				rec, err := loadRecord(dir, trivy.Now())
				if err != nil {
					t.Fatalf("loadRecord() = %v", err)
				}
				if rec.Report.Status != trivy.Failed || !rec.Claimed.Equal(day2) || !rec.Report.Slot.Equal(day2) ||
					!rec.Report.LastSuccess.Equal(priorSuccess) || rec.Report.Reason != tc.wantReason || len(rec.Report.Images) != 1 ||
					rec.Report.Images[0].ID != priorImages[0].ID || !slices.Equal(rec.Report.Images[0].Findings, priorImages[0].Findings) {
					t.Fatalf("persisted record = %+v, want preserved success and reason %q", rec.Report, tc.wantReason)
				}
			})
		})
	}

	t.Run("cancellation_preserves_success", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			priorSuccess, priorImages := seedSuccess(t, dir)

			entered := make(chan struct{}, 1)
			scanner := newFakeScanner()
			scanner.setHooks(nil, func(ctx context.Context, _ string) ([]trivy.Finding, error) {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return nil, ctx.Err()
			})

			w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w)
			defer func() {
				cancel()
				awaitDone(t, done, time.Hour, "worker exit")
			}()

			awaitSignal(t, entered, 48*time.Hour, "day 2 scan entry")
			cancel()
			awaitDone(t, done, time.Hour, "worker exit after cancel")

			snap := w.Snapshot()
			if snap.Status != trivy.Failed || snap.Reason != ReasonInterruptedRun {
				t.Fatalf("Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonInterruptedRun)
			}
			if !snap.LastSuccess.Equal(priorSuccess) || len(snap.Images) != len(priorImages) {
				t.Fatalf("Snapshot lost prior success after cancel: last=%s images=%d", snap.LastSuccess, len(snap.Images))
			}
			if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
				t.Fatalf("ValidateReport() = %v", err)
			}
		})
	})

	t.Run("restart_after_failed_run_preserves_prior_success", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			priorSuccess, priorImages := seedSuccess(t, dir)

			day2, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), day2); err != nil {
				t.Fatal(err)
			}

			failScanner := newFakeScanner()
			failScanner.setErrors(trivy.ErrDatabase, nil)
			w1, _ := defaultWorkerFixture(dir, 2, time.UTC, failScanner)
			if err := w1.runSlot(context.Background(), day2); err == nil {
				t.Fatal("day 2 runSlot() succeeded, want database error")
			}

			// Restart a fresh worker after the failed slot and confirm it still
			// exposes the failed status alongside the preserved prior success.
			if err := trivy.WaitUntil(context.Background(), day2.Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
			w2, _ := defaultWorkerFixture(dir, 2, time.UTC, newFakeScanner())
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w2)
			defer func() {
				cancel()
				awaitDone(t, done, time.Hour, "worker exit")
			}()

			synctest.Wait()
			snap := w2.Snapshot()
			if snap.Status != trivy.Failed || snap.Reason != ReasonDatabase {
				t.Fatalf("restarted Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonDatabase)
			}
			if !snap.LastSuccess.Equal(priorSuccess) || len(snap.Images) != len(priorImages) || !slices.Equal(snap.Images[0].Findings, priorImages[0].Findings) {
				t.Fatalf("restarted Snapshot lost prior success: %+v", snap)
			}
			if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
				t.Fatalf("ValidateReport() = %v", err)
			}
		})
	})

	t.Run("corrupt_state_reports_failed_coverage_and_never_replays_current_slot", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			slot, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			// Move inside the slot's minute and corrupt state.json.
			if err := trivy.WaitUntil(context.Background(), slot.Add(15*time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte(`{"version":1,"claimed":bad`), 0o600); err != nil {
				t.Fatal(err)
			}

			scanner := newFakeScanner()
			w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w)
			defer func() {
				cancel()
				awaitDone(t, done, time.Hour, "worker exit")
			}()

			synctest.Wait()
			snap := w.Snapshot()
			if snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage {
				t.Fatalf("corrupt state Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonUnavailableStorage)
			}
			if !snap.LastSuccess.IsZero() || len(snap.Images) != 0 {
				t.Fatalf("corrupt state produced success evidence: last=%s images=%d", snap.LastSuccess, len(snap.Images))
			}
			if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
				t.Fatalf("corrupt state ValidateReport() = %v", err)
			}
			if err := trivy.WaitUntil(context.Background(), slot.Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
				t.Fatalf("corrupt state replayed current slot: updates=%d scans=%d", updates, scans)
			}
		})
	})
}

func TestWorkerWithoutOwnershipRecordsFailedSlot(t *testing.T) {
	t.Run("missing_ownership_fails_and_later_exchange_does_not_replay", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			wWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
			docker := newSyncDocker()
			docker.addRunning("ctr-1", "app:v1", imgA,
				swarmLabels("svc-web", "shop-prod-api-web", "task-1", "shop", "prod", "api", "web"))

			var hasOwnership atomic.Bool
			scanCh := make(chan time.Time, 2)
			scanner := newFakeScanner()
			scanner.setHooks(nil, func(context.Context, string) ([]trivy.Finding, error) {
				scanCh <- trivy.Now()
				return []trivy.Finding{}, nil
			})

			w := &Worker{
				Config:   trivy.Config{Hour: 2},
				Server:   "worker-1",
				NodeID:   "node-worker-1",
				Location: time.UTC,
				Inventory: Inventory{
					Docker: docker,
					Ownership: func(context.Context) (trivy.Ownership, error) {
						if !hasOwnership.Load() {
							return trivy.Ownership{}, errors.New("ownership unavailable")
						}
						return trivy.Ownership{
							Server: "worker-1",
							NodeID: "node-worker-1",
							Owners: []trivy.Owner{
								{Workload: wWeb, ServiceID: "svc-web", ServiceName: "shop-prod-api-web"},
							},
						}, nil
					},
				},
				Scanner: scanner,
				Dir:     dir,
			}

			day1, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w)
			defer func() {
				cancel()
				awaitDone(t, done, time.Hour, "worker exit")
			}()

			synctest.Wait()
			if got := w.Snapshot().Status; got != trivy.Pending {
				t.Fatalf("initial Status = %q, want %q", got, trivy.Pending)
			}

			// Advance past day 1's slot without ownership.
			if err := trivy.WaitUntil(context.Background(), day1.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()

			if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
				t.Fatalf("scanner invoked without ownership: updates=%d scans=%d", updates, scans)
			}
			snap := w.Snapshot()
			if snap.Status != trivy.Failed || snap.Reason != ReasonOwnershipUnavailable {
				t.Fatalf("Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonOwnershipUnavailable)
			}
			if !snap.Slot.Equal(day1) || !snap.LastSuccess.IsZero() {
				t.Fatalf("Snapshot times = (slot=%s last=%s), want (%s zero)", snap.Slot, snap.LastSuccess, day1)
			}
			if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
				t.Fatalf("ValidateReport() = %v", err)
			}

			// Ownership arrives afterwards; it must NOT replay day 1's slot.
			hasOwnership.Store(true)
			day2 := day1.Add(24 * time.Hour)
			if err := trivy.WaitUntil(context.Background(), day2.Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
				t.Fatalf("receiving ownership replayed failed slot: updates=%d scans=%d", updates, scans)
			}

			// Next day's scheduled slot succeeds normally.
			gotDay2 := awaitSignal(t, scanCh, 2*time.Hour, "day 2 scan after ownership")
			if !gotDay2.Equal(day2) {
				t.Fatalf("day 2 scan = %s, want %s", gotDay2, day2)
			}
			synctest.Wait()
			if after := w.Snapshot(); after.Status != trivy.Succeeded || !after.Slot.Equal(day2) {
				t.Fatalf("day 2 Snapshot = (status=%q slot=%s), want (succeeded %s)", after.Status, after.Slot, day2)
			}
		})
	})

	t.Run("positive_empty_inventory_succeeds_without_db_update", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			scanner := newFakeScanner()
			w := &Worker{
				Config:   trivy.Config{Hour: 2},
				Server:   "worker-1",
				NodeID:   "node-worker-1",
				Location: time.UTC,
				Inventory: Inventory{
					Docker: newSyncDocker(),
					Ownership: func(context.Context) (trivy.Ownership, error) {
						return trivy.Ownership{
							Server: "worker-1",
							NodeID: "node-worker-1",
							Owners: []trivy.Owner{},
						}, nil
					},
				},
				Scanner: scanner,
				Dir:     dir,
			}
			day1, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), day1); err != nil {
				t.Fatal(err)
			}
			if err := w.runSlot(context.Background(), day1); err != nil {
				t.Fatalf("runSlot() error = %v", err)
			}
			if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
				t.Fatalf("empty inventory invoked scanner: updates=%d scans=%d", updates, scans)
			}
			snap := w.Snapshot()
			if snap.Status != trivy.Succeeded || snap.Images == nil || len(snap.Images) != 0 {
				t.Fatalf("empty inventory Snapshot = %+v, want succeeded with empty non-nil Images", snap)
			}
		})
	})
}

func TestWorkerScansUnchangedImageAgainTomorrow(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		scanDone := make(chan time.Time, 4)
		scanner := newFakeScanner()
		scanner.setFindings(imgA, []trivy.Finding{})
		scanner.setHooks(nil, func(_ context.Context, id string) ([]trivy.Finding, error) {
			scanner.mu.Lock()
			list := slices.Clone(scanner.findings[id])
			scanner.mu.Unlock()
			scanDone <- trivy.Now()
			if list == nil {
				return []trivy.Finding{}, nil
			}
			return list, nil
		})

		w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		ctx, cancel := context.WithCancel(context.Background())
		done := startWorker(ctx, w)
		defer func() {
			cancel()
			awaitDone(t, done, time.Hour, "worker exit")
		}()

		day1 := awaitSignal(t, scanDone, 48*time.Hour, "day 1 scan")
		synctest.Wait()
		first := w.Snapshot()
		if first.Status != trivy.Succeeded || len(first.Images) != 1 || len(first.Images[0].Findings) != 0 {
			t.Fatalf("day 1 Snapshot = %+v, want clean assessment of imgA", first)
		}

		// Advisory data changes overnight while the running immutable image ID stays identical.
		newCVE := trivy.Finding{
			Advisory: "CVE-2026-9999", Package: "zlib", Installed: "1.3.0", Fixed: "1.3.1", Severity: "CRITICAL",
		}
		scanner.setFindings(imgA, []trivy.Finding{newCVE})

		day2 := awaitSignal(t, scanDone, 48*time.Hour, "day 2 scan")
		if !day2.Equal(day1.Add(24 * time.Hour)) {
			t.Fatalf("day 2 scan = %s, want %s", day2, day1.Add(24*time.Hour))
		}
		synctest.Wait()

		second := w.Snapshot()
		if second.Status != trivy.Succeeded || !second.LastSuccess.After(first.LastSuccess) {
			t.Fatalf("day 2 Snapshot = (status=%q last=%s), want succeeded after %s", second.Status, second.LastSuccess, first.LastSuccess)
		}
		if len(second.Images) != 1 || second.Images[0].ID != imgA || !slices.Equal(second.Images[0].Findings, []trivy.Finding{newCVE}) {
			t.Fatalf("day 2 Images = %+v, want imgA with %+v", second.Images, newCVE)
		}

		updates, scans := scanner.counts()
		_, ids := scanner.recordedScans()
		if updates != 2 || scans != 2 || !slices.Equal(ids, []string{imgA, imgA}) {
			t.Fatalf("invocations = (updates=%d scans=%d ids=%v), want (2, 2, [%s %s])", updates, scans, ids, imgA, imgA)
		}
	})
}

func TestWorkerReclaimsOnlyAbandonedScannerTemporaryFiles(t *testing.T) {
	t.Run("missing_scanner_root_is_not_created", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "missing")
		w, _ := defaultWorkerFixture(t.TempDir(), 2, time.UTC, trivy.Runner{Dir: root})
		if err := w.Load(time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
		if got := w.Snapshot(); got.Status != trivy.Pending {
			t.Fatalf("missing scanner root health = %s/%s, want pending", got.Status, got.Reason)
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cleanup created missing root: %v", err)
		}
	})

	t.Run("reclaims_only_private_tmp_root", func(t *testing.T) {
		workerDir := t.TempDir()
		runnerDir := t.TempDir()
		outside := t.TempDir()

		abandonedDir := filepath.Join(runnerDir, "tmp", "scan-abandoned-1")
		if err := os.MkdirAll(abandonedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(abandonedDir, "export.tar"), []byte("layer"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runnerDir, "tmp", "stray.tmp"), []byte("stray"), 0o600); err != nil {
			t.Fatal(err)
		}

		cacheFile := filepath.Join(runnerDir, "cache", "db", "trivy.db")
		if err := os.MkdirAll(filepath.Dir(cacheFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cacheFile, []byte("cached-db"), 0o600); err != nil {
			t.Fatal(err)
		}

		otherFile := filepath.Join(runnerDir, "other", "keep.txt")
		if err := os.MkdirAll(filepath.Dir(otherFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(otherFile, []byte("keep-inside"), 0o600); err != nil {
			t.Fatal(err)
		}

		outsideFile := filepath.Join(outside, "keep.txt")
		if err := os.WriteFile(outsideFile, []byte("keep-outside"), 0o600); err != nil {
			t.Fatal(err)
		}

		synctest.Test(t, func(t *testing.T) {
			slot := trivy.Now().Add(-time.Hour).UTC().Truncate(time.Minute)
			next, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := saveRecord(workerDir, record{
				Version: 1,
				Claimed: slot,
				Report: trivy.Report{
					Version:     1,
					Server:      "agent",
					NodeID:      "node-agent",
					Slot:        slot,
					Finished:    slot,
					Next:        next,
					LastSuccess: slot,
					Status:      trivy.Succeeded,
					Images:      []trivy.Image{},
				},
			}); err != nil {
				t.Fatal(err)
			}

			w, _ := defaultWorkerFixture(workerDir, 2, time.UTC, trivy.Runner{Dir: runnerDir})
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w)
			synctest.Wait()
			cancel()
			awaitDone(t, done, time.Hour, "worker exit")

			entries, err := os.ReadDir(filepath.Join(runnerDir, "tmp"))
			if err != nil {
				t.Fatalf("ReadDir(runnerDir/tmp) error = %v", err)
			}
			if len(entries) != 0 {
				t.Fatalf("runner tmp entries after startup = %v, want empty", entries)
			}
			for _, p := range []string{cacheFile, otherFile, outsideFile, filepath.Join(workerDir, stateFileName)} {
				if _, err := os.Stat(p); err != nil {
					t.Fatalf("expected %s to remain untouched: %v", p, err)
				}
			}
		})
	})

	t.Run("refuses_non_directory_tmp_root", func(t *testing.T) {
		workerDir := t.TempDir()
		runnerDir := t.TempDir()
		outside := t.TempDir()
		outsideFile := filepath.Join(outside, "keep.txt")
		if err := os.WriteFile(outsideFile, []byte("keep-outside"), 0o600); err != nil {
			t.Fatal(err)
		}

		tmpPath := filepath.Join(runnerDir, "tmp")
		if runtime.GOOS != "windows" {
			if err := os.Symlink(outside, tmpPath); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(tmpPath, []byte("not-a-dir"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		synctest.Test(t, func(t *testing.T) {
			w, _ := defaultWorkerFixture(workerDir, 2, time.UTC, trivy.Runner{Dir: runnerDir})
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w)
			synctest.Wait()
			snap := w.Snapshot()
			cancel()
			awaitDone(t, done, time.Hour, "worker exit")

			if snap.Status != trivy.Failed || snap.Reason != ReasonUnavailableStorage {
				t.Fatalf("invalid tmp root Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonUnavailableStorage)
			}
			if _, err := os.Stat(outsideFile); err != nil {
				t.Fatalf("outside file must remain untouched: %v", err)
			}
		})
	})

	t.Run("calls_scanner_clean_temp_before_first_slot", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var events []string
			scanDone := make(chan struct{}, 1)

			cs := &cleaningFakeScanner{
				fakeScanner: newFakeScanner(),
				onClean: func() error {
					mu.Lock()
					events = append(events, "clean")
					mu.Unlock()
					return nil
				},
			}
			cs.setHooks(func(context.Context) error {
				mu.Lock()
				events = append(events, "update")
				mu.Unlock()
				return nil
			}, func(context.Context, string) ([]trivy.Finding, error) {
				mu.Lock()
				events = append(events, "scan")
				mu.Unlock()
				select {
				case scanDone <- struct{}{}:
				default:
				}
				return []trivy.Finding{}, nil
			})

			w, _ := defaultWorkerFixture(dir, 2, time.UTC, cs)
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w)
			defer func() {
				cancel()
				awaitDone(t, done, time.Hour, "worker exit")
			}()

			synctest.Wait()
			mu.Lock()
			beforeSlot := slices.Clone(events)
			mu.Unlock()
			if !slices.Equal(beforeSlot, []string{"clean"}) {
				t.Fatalf("events before first slot = %v, want [clean]", beforeSlot)
			}

			awaitSignal(t, scanDone, 48*time.Hour, "first scan")
			synctest.Wait()
			mu.Lock()
			got := slices.Clone(events)
			mu.Unlock()
			if !slices.Equal(got, []string{"clean", "update", "scan"}) {
				t.Fatalf("events after first slot = %v, want [clean update scan]", got)
			}
		})
	})
}

func TestWorkerShutdownJoinsChildAndReleasesLock(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{}, 1)
		sawCancel := make(chan struct{}, 1)
		allowChildExit := make(chan struct{})
		defer func() {
			select {
			case <-allowChildExit:
			default:
				close(allowChildExit)
			}
		}()

		var childExited atomic.Bool
		scanner := newFakeScanner()
		scanner.setHooks(nil, func(ctx context.Context, _ string) ([]trivy.Finding, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			select {
			case sawCancel <- struct{}{}:
			default:
			}
			<-allowChildExit
			childExited.Store(true)
			return nil, ctx.Err()
		})

		w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		ctx, cancel := context.WithCancel(context.Background())
		done := startWorker(ctx, w)
		defer func() {
			cancel()
			select {
			case <-allowChildExit:
			default:
				close(allowChildExit)
			}
			awaitDone(t, done, time.Hour, "worker exit")
		}()

		awaitSignal(t, entered, 48*time.Hour, "scanner entry")
		cancel()
		awaitSignal(t, sawCancel, time.Hour, "scanner cancellation")

		// Worker must still be waiting for the scanner to finish before returning.
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("Worker.Run returned before active scanner exited")
		default:
		}

		close(allowChildExit)
		awaitDone(t, done, time.Hour, "worker exit after child join")

		if !childExited.Load() {
			t.Fatal("Worker.Run returned before childExited was recorded")
		}
		snap := w.Snapshot()
		if snap.Status != trivy.Failed || snap.Reason != ReasonInterruptedRun {
			t.Fatalf("post-shutdown Snapshot = (status=%q reason=%q), want (failed %q)", snap.Status, snap.Reason, ReasonInterruptedRun)
		}
	})
}

func TestWorkerReconcilesMultiImageAndChangingOwnership(t *testing.T) {
	wProdWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	wStgWeb := trivy.Workload{Project: "shop", Environment: "staging", App: "api", Role: "web", Kind: "image"}
	wDB := trivy.Workload{Project: "billing", Environment: "prod", App: "ledger", Role: "db", Kind: "image"}

	findingA := trivy.Finding{
		Advisory: "CVE-2026-1001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL",
	}
	findingB := trivy.Finding{
		Advisory: "CVE-2026-2002", Package: "zlib", Installed: "1.3.0", Fixed: "1.3.1", Severity: "HIGH",
	}

	t.Run("two_images_with_shared_owners", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			docker := newSyncDocker()
			// Two replicas of wProdWeb and one replica of wStgWeb share imgA; wDB runs imgB.
			docker.addRunning("ctr-prod-1", "app:v1", imgA,
				swarmLabels("svc-prod-web", "shop-prod-api-web", "task-p1", "shop", "prod", "api", "web"))
			docker.addRunning("ctr-prod-2", "app:v1", imgA,
				swarmLabels("svc-prod-web", "shop-prod-api-web", "task-p2", "shop", "prod", "api", "web"))
			docker.addRunning("ctr-stg-1", "app:staging", imgA,
				swarmLabels("svc-stg-web", "shop-staging-api-web", "task-s1", "shop", "staging", "api", "web"))
			docker.addRunning("ctr-db-1", "postgres:17", imgB,
				swarmLabels("svc-db", "billing-prod-ledger-db", "task-d1", "billing", "prod", "ledger", "db"))

			scanner := newFakeScanner()
			scanner.setFindings(imgA, []trivy.Finding{findingA})
			scanner.setFindings(imgB, []trivy.Finding{findingB})

			w := &Worker{
				Config:   trivy.Config{Hour: 2},
				Server:   "agent",
				NodeID:   "node-agent",
				Location: time.UTC,
				Inventory: Inventory{
					Docker: docker,
					Ownership: func(context.Context) (trivy.Ownership, error) {
						return trivy.Ownership{
							Server: "agent",
							NodeID: "node-agent",
							Owners: []trivy.Owner{
								{Workload: wDB, ServiceID: "svc-db", ServiceName: "billing-prod-ledger-db"},
								{Workload: wStgWeb, ServiceID: "svc-stg-web", ServiceName: "shop-staging-api-web"},
								{Workload: wProdWeb, ServiceID: "svc-prod-web", ServiceName: "shop-prod-api-web"},
							},
						}, nil
					},
				},
				Scanner: scanner,
				Dir:     dir,
			}

			day1, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), day1); err != nil {
				t.Fatal(err)
			}
			if err := w.runSlot(context.Background(), day1); err != nil {
				t.Fatalf("runSlot() error = %v", err)
			}

			updates, scans := scanner.counts()
			_, ids := scanner.recordedScans()
			if updates != 1 || scans != 2 || !slices.Equal(ids, []string{imgA, imgB}) {
				t.Fatalf("scanner calls = (updates=%d scans=%d ids=%v), want (1, 2, [%s %s])", updates, scans, ids, imgA, imgB)
			}

			checkReport := func(label string, r trivy.Report) {
				t.Helper()
				if r.Status != trivy.Succeeded || len(r.Images) != 2 {
					t.Fatalf("%s = (status=%q images=%d), want (succeeded, 2)", label, r.Status, len(r.Images))
				}
				if r.Images[0].ID != imgA || !slices.Equal(r.Images[0].Owners, []trivy.Workload{wProdWeb, wStgWeb}) || !slices.Equal(r.Images[0].Findings, []trivy.Finding{findingA}) {
					t.Fatalf("%s Images[0] = %+v, want imgA with [%+v %+v] and findingA", label, r.Images[0], wProdWeb, wStgWeb)
				}
				if r.Images[1].ID != imgB || !slices.Equal(r.Images[1].Owners, []trivy.Workload{wDB}) || !slices.Equal(r.Images[1].Findings, []trivy.Finding{findingB}) {
					t.Fatalf("%s Images[1] = %+v, want imgB with [%+v] and findingB", label, r.Images[1], wDB)
				}
				if err := trivy.ValidateReport(r, trivy.Now()); err != nil {
					t.Fatalf("%s ValidateReport() = %v", label, err)
				}
			}

			checkReport("Snapshot", w.Snapshot())
			rec, err := loadRecord(dir, trivy.Now())
			if err != nil {
				t.Fatalf("loadRecord() error = %v", err)
			}
			checkReport("persisted record", rec.Report)
		})
	})

	t.Run("ownership_changes_during_blocked_scan", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			docker := newSyncDocker()
			docker.addRunning("ctr-prod-1", "app:v1", imgA,
				swarmLabels("svc-prod-web", "shop-prod-api-web", "task-p1", "shop", "prod", "api", "web"))
			docker.addRunning("ctr-db-1", "postgres:17", imgB,
				swarmLabels("svc-db", "billing-prod-ledger-db", "task-d1", "billing", "prod", "ledger", "db"))

			var ownerMu sync.Mutex
			currentOwners := []trivy.Owner{
				{Workload: wProdWeb, ServiceID: "svc-prod-web", ServiceName: "shop-prod-api-web"},
				{Workload: wDB, ServiceID: "svc-db", ServiceName: "billing-prod-ledger-db"},
			}

			enteredImgA := make(chan struct{}, 1)
			releaseImgA := make(chan struct{})
			defer func() {
				select {
				case <-releaseImgA:
				default:
					close(releaseImgA)
				}
			}()

			scanner := newFakeScanner()
			scanner.setHooks(nil, func(ctx context.Context, id string) ([]trivy.Finding, error) {
				if id == imgA {
					select {
					case enteredImgA <- struct{}{}:
					default:
					}
					select {
					case <-releaseImgA:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					return []trivy.Finding{findingA}, nil
				}
				return []trivy.Finding{findingB}, nil
			})

			w := &Worker{
				Config:   trivy.Config{Hour: 2},
				Server:   "agent",
				NodeID:   "node-agent",
				Location: time.UTC,
				Inventory: Inventory{
					Docker: docker,
					Ownership: func(context.Context) (trivy.Ownership, error) {
						ownerMu.Lock()
						owners := slices.Clone(currentOwners)
						ownerMu.Unlock()
						return trivy.Ownership{Server: "agent", NodeID: "node-agent", Owners: owners}, nil
					},
				},
				Scanner: scanner,
				Dir:     dir,
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w)
			defer func() {
				cancel()
				select {
				case <-releaseImgA:
				default:
					close(releaseImgA)
				}
				awaitDone(t, done, time.Hour, "worker exit")
			}()

			awaitSignal(t, enteredImgA, 48*time.Hour, "imgA scan entry")

			// While imgA is being scanned, wProdWeb stops running imgA and a new owner
			// wStgWeb starts running imgA; wDB stays unchanged on imgB.
			docker.resetContainers()
			docker.addRunning("ctr-stg-1", "app:staging", imgA,
				swarmLabels("svc-stg-web", "shop-staging-api-web", "task-s1", "shop", "staging", "api", "web"))
			docker.addRunning("ctr-db-1", "postgres:17", imgB,
				swarmLabels("svc-db", "billing-prod-ledger-db", "task-d1", "billing", "prod", "ledger", "db"))
			ownerMu.Lock()
			currentOwners = []trivy.Owner{
				{Workload: wStgWeb, ServiceID: "svc-stg-web", ServiceName: "shop-staging-api-web"},
				{Workload: wDB, ServiceID: "svc-db", ServiceName: "billing-prod-ledger-db"},
			}
			ownerMu.Unlock()

			close(releaseImgA)
			synctest.Wait()

			checkReconciled := func(label string, r trivy.Report) {
				t.Helper()
				if r.Status != trivy.Succeeded {
					t.Fatalf("%s Status = %q (reason %q), want succeeded", label, r.Status, r.Reason)
				}
				if len(r.Images) != 1 || r.Images[0].ID != imgB || !slices.Equal(r.Images[0].Owners, []trivy.Workload{wDB}) || !slices.Equal(r.Images[0].Findings, []trivy.Finding{findingB}) {
					t.Fatalf("%s Images = %+v, want only unchanged imgB for wDB (new owner wStgWeb must get no findings)", label, r.Images)
				}
				for _, im := range r.Images {
					if slices.Contains(im.Owners, wStgWeb) {
						t.Fatalf("%s unexpectedly transferred findings to new owner %+v", label, wStgWeb)
					}
				}
			}

			checkReconciled("Snapshot", w.Snapshot())
			rec, err := loadRecord(dir, trivy.Now())
			if err != nil {
				t.Fatalf("loadRecord() error = %v", err)
			}
			checkReconciled("persisted record", rec.Report)
		})
	})

	t.Run("second_inventory_read_fails_preserves_prior_findings", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			docker := newSyncDocker()
			docker.addRunning("ctr-prod-1", "app:v1", imgA,
				swarmLabels("svc-prod-web", "shop-prod-api-web", "task-p1", "shop", "prod", "api", "web"))
			docker.addRunning("ctr-db-1", "postgres:17", imgB,
				swarmLabels("svc-db", "billing-prod-ledger-db", "task-d1", "billing", "prod", "ledger", "db"))

			inv := Inventory{
				Docker: docker,
				Ownership: func(context.Context) (trivy.Ownership, error) {
					return trivy.Ownership{
						Server: "agent",
						NodeID: "node-agent",
						Owners: []trivy.Owner{
							{Workload: wProdWeb, ServiceID: "svc-prod-web", ServiceName: "shop-prod-api-web"},
							{Workload: wDB, ServiceID: "svc-db", ServiceName: "billing-prod-ledger-db"},
						},
					}, nil
				},
			}

			// Day 1: establish prior findings for imgA and imgB.
			day1, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), day1); err != nil {
				t.Fatal(err)
			}
			day1Scanner := newFakeScanner()
			day1Scanner.setFindings(imgA, []trivy.Finding{findingA})
			day1Scanner.setFindings(imgB, []trivy.Finding{findingB})
			w1 := &Worker{
				Config:    trivy.Config{Hour: 2},
				Server:    "agent",
				NodeID:    "node-agent",
				Location:  time.UTC,
				Inventory: inv,
				Scanner:   day1Scanner,
				Dir:       dir,
			}
			if err := w1.runSlot(context.Background(), day1); err != nil {
				t.Fatalf("day 1 runSlot() error = %v", err)
			}
			prior := w1.Snapshot()

			// Day 2: pre-scan inventory and clean scans succeed, then the post-scan
			// (second) inventory read fails. Prior findings must be preserved.
			day2 := day1.Add(24 * time.Hour)
			if err := trivy.WaitUntil(context.Background(), day2); err != nil {
				t.Fatal(err)
			}
			docker.setFailListOnCall(2, errors.New("docker daemon unavailable during post-scan check"))
			day2Scanner := newFakeScanner()
			w2 := &Worker{
				Config:    trivy.Config{Hour: 2},
				Server:    "agent",
				NodeID:    "node-agent",
				Location:  time.UTC,
				Inventory: inv,
				Scanner:   day2Scanner,
				Dir:       dir,
			}
			if err := w2.runSlot(context.Background(), day2); err == nil {
				t.Fatal("day 2 runSlot() succeeded when second inventory read failed, want error")
			}

			checkPreserved := func(label string, r trivy.Report) {
				t.Helper()
				if r.Status != trivy.Failed || r.Reason != ReasonInventory {
					t.Fatalf("%s = (status=%q reason=%q), want (failed %q)", label, r.Status, r.Reason, ReasonInventory)
				}
				if !r.LastSuccess.Equal(prior.LastSuccess) || len(r.Images) != 2 {
					t.Fatalf("%s did not preserve prior success: last=%s images=%d", label, r.LastSuccess, len(r.Images))
				}
				if !slices.Equal(r.Images[0].Findings, []trivy.Finding{findingA}) || !slices.Equal(r.Images[1].Findings, []trivy.Finding{findingB}) {
					t.Fatalf("%s Findings = (%+v, %+v), want preserved prior findings", label, r.Images[0].Findings, r.Images[1].Findings)
				}
				if err := trivy.ValidateReport(r, trivy.Now()); err != nil {
					t.Fatalf("%s ValidateReport() = %v", label, err)
				}
			}

			checkPreserved("Snapshot", w2.Snapshot())
			rec, err := loadRecord(dir, trivy.Now())
			if err != nil {
				t.Fatalf("loadRecord() error = %v", err)
			}
			checkPreserved("persisted record", rec.Report)
		})
	})
}

type cleaningFakeScanner struct {
	*fakeScanner
	onClean func() error
}

func (c *cleaningFakeScanner) CleanTemp() error {
	if c.onClean != nil {
		return c.onClean()
	}
	return nil
}

func TestWorkerMapsAllTrivyRunnerErrors(t *testing.T) {
	priorFinding := trivy.Finding{
		Advisory: "CVE-2026-0001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL",
	}

	cases := []struct {
		name       string
		err        error
		wantReason string
	}{
		{name: "priority", err: trivy.ErrPriority, wantReason: ReasonPriority},
		{name: "database", err: trivy.ErrDatabase, wantReason: ReasonDatabase},
		{name: "timeout", err: trivy.ErrTimeout, wantReason: ReasonTimeout},
		{name: "output_limit", err: trivy.ErrOutputLimit, wantReason: ReasonOutputLimit},
		{name: "storage", err: trivy.ErrStorage, wantReason: ReasonUnavailableStorage},
		{name: "invalid_report", err: trivy.ErrInvalidReport, wantReason: ReasonInvalidReport},
		{name: "invocation", err: trivy.ErrInvocation, wantReason: ReasonInvalidReport},
	}

	for _, phase := range []string{"update", "scan"} {
		for _, tc := range cases {
			t.Run(phase+"_"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				synctest.Test(t, func(t *testing.T) {
					day1, err := trivy.Next(2, time.UTC, trivy.Now())
					if err != nil {
						t.Fatal(err)
					}
					if err := trivy.WaitUntil(context.Background(), day1); err != nil {
						t.Fatal(err)
					}

					seedScanner := newFakeScanner()
					seedScanner.setFindings(imgA, []trivy.Finding{priorFinding})
					w1, _ := defaultWorkerFixture(dir, 2, time.UTC, seedScanner)
					if err := w1.runSlot(context.Background(), day1); err != nil {
						t.Fatalf("seed runSlot() error = %v", err)
					}
					prior := w1.Snapshot()

					day2 := day1.Add(24 * time.Hour)
					if err := trivy.WaitUntil(context.Background(), day2); err != nil {
						t.Fatal(err)
					}

					scanner := newFakeScanner()
					if phase == "update" {
						scanner.setErrors(tc.err, nil)
					} else {
						scanner.setErrors(nil, tc.err)
					}
					w2, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
					if err := w2.runSlot(context.Background(), day2); err == nil {
						t.Fatalf("runSlot() for %s/%s succeeded, want error", phase, tc.name)
					}

					snap := w2.Snapshot()
					if snap.Status != trivy.Failed || snap.Reason != tc.wantReason {
						t.Fatalf("Snapshot for %s/%s = (status=%q reason=%q), want (failed %q)",
							phase, tc.name, snap.Status, snap.Reason, tc.wantReason)
					}
					if !snap.LastSuccess.Equal(prior.LastSuccess) || len(snap.Images) != 1 {
						t.Fatalf("Snapshot did not preserve prior success: last=%s images=%d", snap.LastSuccess, len(snap.Images))
					}
					if err := trivy.ValidateReport(snap, trivy.Now()); err != nil {
						t.Fatalf("ValidateReport() = %v", err)
					}
				})
			})
		}
	}
}

func TestWorkerLoadPublishesPersistedSnapshotBeforeRun(t *testing.T) {
	finding := trivy.Finding{
		Advisory: "CVE-2026-0001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL",
	}

	t.Run("persisted_success_visible_before_run_without_repeated_cleanup", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			day1, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), day1); err != nil {
				t.Fatal(err)
			}

			seedScanner := newFakeScanner()
			seedScanner.setFindings(imgA, []trivy.Finding{finding})
			w1, _ := defaultWorkerFixture(dir, 2, time.UTC, seedScanner)
			if err := w1.runSlot(context.Background(), day1); err != nil {
				t.Fatalf("seed runSlot() error = %v", err)
			}
			want := w1.Snapshot()

			if err := trivy.WaitUntil(context.Background(), day1.Add(10*time.Minute)); err != nil {
				t.Fatal(err)
			}

			var cleanCalls atomic.Int32
			scanner := &cleaningFakeScanner{
				fakeScanner: newFakeScanner(),
				onClean: func() error {
					cleanCalls.Add(1)
					return nil
				},
			}
			w2, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
			if err := w2.Load(trivy.Now()); err != nil {
				t.Fatalf("Load() error = %v", err)
			}

			// Snapshot must expose the persisted report synchronously before Run starts.
			got := w2.Snapshot()
			if got.Status != trivy.Succeeded || !got.LastSuccess.Equal(want.LastSuccess) || !got.Slot.Equal(want.Slot) {
				t.Fatalf("Snapshot after Load = (status=%q slot=%s last=%s), want (succeeded %s %s)",
					got.Status, got.Slot, got.LastSuccess, want.Slot, want.LastSuccess)
			}
			if len(got.Images) != 1 || !slices.Equal(got.Images[0].Findings, []trivy.Finding{finding}) {
				t.Fatalf("Images after Load = %+v, want persisted finding", got.Images)
			}
			if gotCalls := cleanCalls.Load(); gotCalls != 1 {
				t.Fatalf("CleanTemp calls after Load = %d, want 1", gotCalls)
			}

			// Starting Run rechecks the saved record without repeating cleanup.
			ctx, cancel := context.WithCancel(context.Background())
			done := startWorker(ctx, w2)
			synctest.Wait()
			cancel()
			awaitDone(t, done, time.Hour, "worker exit")

			if gotCalls := cleanCalls.Load(); gotCalls != 1 {
				t.Fatalf("CleanTemp calls after Run = %d, want 1 (Run must not clean again)", gotCalls)
			}
		})
	})

	t.Run("interrupted_running_converted_before_run", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			day1, err := trivy.Next(2, time.UTC, trivy.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), day1.Add(30*time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := saveRecord(dir, record{
				Version: 1,
				Claimed: day1,
				Report: trivy.Report{
					Version: 1,
					Server:  "agent",
					NodeID:  "node-agent",
					Slot:    day1,
					Next:    day1.Add(24 * time.Hour),
					Status:  trivy.Running,
					Images:  []trivy.Image{},
				},
			}); err != nil {
				t.Fatal(err)
			}

			w, _ := defaultWorkerFixture(dir, 2, time.UTC, newFakeScanner())
			if err := w.Load(trivy.Now()); err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			got := w.Snapshot()
			if got.Status != trivy.Failed || got.Reason != ReasonInterruptedRun || !got.Slot.Equal(day1) {
				t.Fatalf("Snapshot after Load = (status=%q reason=%q slot=%s), want (failed %q %s)",
					got.Status, got.Reason, got.Slot, ReasonInterruptedRun, day1)
			}
		})
	})
}

func TestWorkerLoadMovesSavedHourLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slot := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
		now := slot.Add(12*time.Hour + 30*time.Minute)
		if err := trivy.WaitUntil(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		prior := successRecord(slot, slot.Add(5*time.Minute), slot.Add(24*time.Hour))
		if err := saveRecord(dir, prior); err != nil {
			t.Fatal(err)
		}
		scanner := newFakeScanner()
		w, _ := defaultWorkerFixture(dir, 23, time.UTC, scanner)
		if err := w.Load(now); err != nil {
			t.Fatal(err)
		}
		expected := time.Date(2026, 12, 17, 23, 0, 0, 0, time.UTC)
		got := w.Snapshot()
		if !got.EffectiveNext().Equal(expected) {
			t.Fatalf("saved hour still controls next run: %s, want %s", got.EffectiveNext(), expected)
		}
		got.ScheduledNext = time.Time{}
		if !reflect.DeepEqual(got, prior.Report) || !w.lastClaimed().Equal(prior.Claimed) {
			t.Fatalf("rescheduling changed scan identity or claim: %+v", w.committedState())
		}
		saved, err := loadRecord(dir, now)
		if err != nil || !reflect.DeepEqual(saved, w.committedState()) {
			t.Fatalf("adjustment was not persisted: %+v, %v", saved, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := startWorker(ctx, w)
		defer func() { cancel(); awaitDone(t, done, time.Hour, "rescheduled worker exit") }()
		synctest.Wait()
		if err := trivy.WaitUntil(t.Context(), expected.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
			t.Fatalf("schedule-only restart scanned early: %d/%d", updates, scans)
		}
		if err := trivy.WaitUntil(t.Context(), expected); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		got = w.Snapshot()
		if updates, scans := scanner.counts(); updates != 1 || scans != 1 || got.Status != trivy.Succeeded || !got.Slot.Equal(expected) || !got.ScheduledNext.IsZero() {
			t.Fatalf("new scheduled scan = %d/%d, %+v", updates, scans, got)
		}
	})
}

func TestWorkerLoadMovesSavedHourEarlierInServerZone(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		month    time.Month
		day      int
		expected time.Time
	}{
		{"skipped hour", time.March, 28, time.Date(2026, 3, 30, 0, 0, 0, 0, time.UTC)},
		{"repeated hour", time.October, 24, time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slot := time.Date(2026, tc.month, tc.day, 11, 0, 0, 0, loc).UTC()
			now := time.Date(2026, tc.month, tc.day, 23, 30, 0, 0, loc).UTC()
			old, err := trivy.Daily(11, loc)
			if err != nil {
				t.Fatal(err)
			}
			daily, err := trivy.Daily(2, loc)
			if err != nil {
				t.Fatal(err)
			}
			if !daily.Next(now).Equal(tc.expected) {
				t.Fatalf("zone fixture occurrence = %s, want %s", daily.Next(now), tc.expected)
			}
			dir := t.TempDir()
			prior := successRecord(slot, slot.Add(5*time.Minute), old.Next(slot))
			if err := saveRecord(dir, prior); err != nil {
				t.Fatal(err)
			}
			scanner := newFakeScanner()
			w, _ := defaultWorkerFixture(dir, 2, loc, scanner)
			if err := w.Load(now); err != nil {
				t.Fatal(err)
			}
			got := w.Snapshot()
			if !got.EffectiveNext().Equal(tc.expected) {
				t.Fatalf("server-zone next = %s, want %s", got.EffectiveNext(), tc.expected)
			}
			got.ScheduledNext = time.Time{}
			if !reflect.DeepEqual(got, prior.Report) || !w.lastClaimed().Equal(prior.Claimed) {
				t.Fatalf("zone adjustment changed evidence: %+v", w.committedState())
			}
			if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
				t.Fatalf("zone adjustment scanned: %d/%d", updates, scans)
			}
		})
	}
}

func TestWorkerRestartCannotPostponeOverdueScan(t *testing.T) {
	for _, hour := range []trivy.Hour{11, 23} {
		t.Run(fmt.Sprint(hour), func(t *testing.T) {
			slot := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
			now := slot.Add(12*time.Hour + 30*time.Minute)
			dir := t.TempDir()
			prior := successRecord(slot, slot.Add(5*time.Minute), slot.Add(24*time.Hour))
			if err := saveRecord(dir, prior); err != nil {
				t.Fatal(err)
			}
			scanner := newFakeScanner()
			w, _ := defaultWorkerFixture(dir, hour, time.UTC, scanner)
			if err := w.Load(now); err != nil {
				t.Fatal(err)
			}
			daily, err := trivy.Daily(hour, time.UTC)
			if err != nil {
				t.Fatal(err)
			}
			deadline := daily.Next(now)
			if got := w.Snapshot(); !got.EffectiveNext().Equal(deadline) {
				t.Fatalf("initial schedule = %s, want %s", got.EffectiveNext(), deadline)
			}
			saved := w.committedState()
			for _, late := range []time.Time{deadline.Add(trivy.RunBudget + time.Second), deadline.Add(48 * time.Hour)} {
				restarted, _ := defaultWorkerFixture(dir, hour, time.UTC, scanner)
				writes := 0
				restarted.save = func(string, record) error { writes++; return errStorage }
				if err := restarted.Load(late); err != nil {
					t.Fatal(err)
				}
				if got := restarted.committedState(); !reflect.DeepEqual(got, saved) || writes != 0 {
					t.Fatalf("unchanged restart postponed overdue scan: %+v, writes %d", got, writes)
				}
			}
			if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
				t.Fatalf("overdue restart replayed scan: %d/%d", updates, scans)
			}
		})
	}
}

func TestWorkerScheduleWriteFailureKeepsCommittedEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slot := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
		now := slot.Add(12*time.Hour + 30*time.Minute)
		if err := trivy.WaitUntil(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		prior := successRecord(slot, slot.Add(5*time.Minute), slot.Add(24*time.Hour))
		if err := saveRecord(dir, prior); err != nil {
			t.Fatal(err)
		}
		scanner := newFakeScanner()
		w, _ := defaultWorkerFixture(dir, 23, time.UTC, scanner)
		writes := 0
		w.save = func(string, record) error {
			writes++
			if !reflect.DeepEqual(w.committedState(), prior) {
				t.Error("schedule published before persistence")
			}
			return errStorage
		}
		if err := w.Load(now); err != nil {
			t.Fatal(err)
		}
		if writes != 1 {
			t.Errorf("reschedule writes = %d, want 1", writes)
		}
		assertStorageFailure(t, w, prior.Report)
		if !reflect.DeepEqual(w.committedState(), prior) || !reflect.DeepEqual(persistedWorkerRecord(t, dir), prior) {
			t.Fatal("failed schedule write changed committed evidence or claim")
		}
		retry, _ := defaultWorkerFixture(dir, 23, time.UTC, scanner)
		retryWrites := 0
		retry.save = func(dir string, r record) error { retryWrites++; return saveRecord(dir, r) }
		if err := retry.Load(now); err != nil {
			t.Fatal(err)
		}
		expected := time.Date(2026, 12, 17, 23, 0, 0, 0, time.UTC)
		if got := retry.Snapshot(); retryWrites != 1 || got.Status != trivy.Succeeded || !got.EffectiveNext().Equal(expected) {
			t.Fatalf("successful retry = writes %d, %+v", retryWrites, got)
		}
		if err := retry.Load(now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if retryWrites != 1 {
			t.Fatalf("adjustment repeated: %d writes", retryWrites)
		}
		if updates, scans := scanner.counts(); updates != 0 || scans != 0 {
			t.Fatalf("schedule recovery scanned: %d/%d", updates, scans)
		}
	})
}
