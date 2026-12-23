package trivyscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/trivy"
)

func reportBytes(t *testing.T, r trivy.Report) int {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return len(data)
}

// sizedSuccessRecord is successRecord with as many findings as make its report exactly size bytes.
func sizedSuccessRecord(t *testing.T, slot, finished, next time.Time, size int) record {
	t.Helper()
	r := successRecord(slot, finished, next)
	finding := func(i, pkg int) trivy.Finding {
		return trivy.Finding{
			Advisory: fmt.Sprintf("CVE-2026-%06d", i), Package: strings.Repeat("p", pkg),
			Installed: strings.Repeat("1", trivy.MaxInstalledBytes), Fixed: strings.Repeat("2", trivy.MaxFixedBytes), Severity: "HIGH",
		}
	}
	r.Report.Images[0].Findings = []trivy.Finding{}
	empty := reportBytes(t, r.Report)
	r.Report.Images[0].Findings = []trivy.Finding{finding(0, 1)}
	fixed := reportBytes(t, r.Report) - empty - 1 + len(",") // One finding without its package name.
	space := size - empty + len(",")
	n := (space + fixed + trivy.MaxPackageBytes - 1) / (fixed + trivy.MaxPackageBytes)
	packages := space - n*fixed
	findings := make([]trivy.Finding, n)
	for i := range findings {
		length := packages / n
		if i < packages%n {
			length++
		}
		findings[i] = finding(i, length)
	}
	r.Report.Images[0].Findings = findings
	if got := reportBytes(t, r.Report); got != size {
		t.Fatalf("fixture report is %d bytes, want %d", got, size)
	}
	if err := trivy.ValidateReport(r.Report, finished); err != nil {
		t.Fatalf("fixture report of %d bytes is invalid: %v", size, err)
	}
	return r
}

func TestReportGrowthRoomHoldsLargestAdditions(t *testing.T) {
	slot := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	success := successRecord(slot, slot, slot.Add(24*time.Hour)).Report
	success.Server = "a"
	size := reportBytes(t, success)
	success.LastSuccess = slot.Add(123456789) // The longest form of each timestamp counts as an addition.

	zone := time.FixedZone("ahead", 10*3600)
	daily, err := trivy.Daily(2, zone)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := trivy.Daily(3, zone)
	if err != nil {
		t.Fatal(err)
	}
	w := &Worker{Server: strings.Repeat("s", 63), NodeID: success.NodeID}
	finished := slot.Add(25*time.Hour + 123456789)
	for _, reason := range []string{
		ReasonInventory, ReasonOwnershipUnavailable, ReasonPriority, ReasonDatabase, ReasonTimeout,
		ReasonInvalidReport, ReasonOutputLimit, ReasonInterruptedRun, ReasonUnavailableStorage,
	} {
		grown, changed := rescheduleReport(w.failedReport(daily, slot.Add(24*time.Hour), finished, success, reason), moved, finished)
		if err := trivy.ValidateReport(grown, finished); err != nil || !changed || len(grown.Images) != 1 {
			t.Fatalf("%s: grown report = %+v, changed %t, %v", reason, grown, changed, err)
		}
		if growth := reportBytes(t, grown) - size; growth > reportGrowthBytes {
			t.Errorf("%s: a report can grow by %d bytes, more than the %d reserved", reason, growth, reportGrowthBytes)
		}
	}
}

func TestWorkerRefusesReportWithoutRoomToGrow(t *testing.T) {
	for _, size := range []int{trivy.MaxReportBytes - reportGrowthBytes + 1, trivy.MaxReportBytes} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				slot := nextWorkerSlot(t)
				prior := seedCommittedSuccess(t, dir, slot)
				scanner := newFakeScanner()
				scanner.setFindings(imgA, sizedSuccessRecord(t, slot, slot, slot.Add(24*time.Hour), size).Report.Images[0].Findings)
				w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
				if err := w.runSlot(context.Background(), slot); err == nil {
					t.Error("runSlot() accepted a report without room for later additions")
				}
				got := persistedWorkerRecord(t, dir).Report
				if got.Status != trivy.Failed || got.Reason != ReasonInvalidReport || !reflect.DeepEqual(got.Images, prior.Report.Images) {
					t.Errorf("saved report = %s/%s with %d images, want failed/invalid report with the earlier findings", got.Status, got.Reason, len(got.Images))
				}
			})
		})
	}
}

func TestWorkerLargestReportSurvivesLaterAdditions(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		slot := nextWorkerSlot(t)
		want := sizedSuccessRecord(t, slot, slot, slot.Add(24*time.Hour), trivy.MaxReportBytes-reportGrowthBytes)
		scanner := newFakeScanner()
		scanner.setFindings(imgA, want.Report.Images[0].Findings)
		w, _ := defaultWorkerFixture(dir, 2, time.UTC, scanner)
		if err := w.runSlot(context.Background(), slot); err != nil {
			t.Fatal(err)
		}
		// check reads the record back as the next process does.
		check := func(step string, status trivy.Status, reason string) trivy.Report {
			t.Helper()
			got := persistedWorkerRecord(t, dir).Report
			if got.Status != status || got.Reason != reason {
				t.Fatalf("%s: saved report = %s/%s, want %s/%s", step, got.Status, got.Reason, status, reason)
			}
			if !got.LastSuccess.Equal(slot) || !reflect.DeepEqual(got.Images, want.Report.Images) {
				t.Fatalf("%s: saved report lost the findings of the last success at %s", step, got.LastSuccess)
			}
			return got
		}
		if got := check("scan", trivy.Succeeded, ""); reportBytes(t, got) != trivy.MaxReportBytes-reportGrowthBytes {
			t.Fatalf("accepted report is %d bytes, want one at the limit", reportBytes(t, got))
		}

		zone := time.FixedZone("ahead", 10*3600)
		reload := func(hour trivy.Hour) *Worker {
			t.Helper()
			w, _ := defaultWorkerFixture(dir, hour, zone, scanner)
			if err := w.Load(trivy.Now()); err != nil {
				t.Fatal(err)
			}
			return w
		}
		reload(23)
		if got := check("schedule change", trivy.Succeeded, ""); got.ScheduledNext.IsZero() {
			t.Fatal("schedule change was not saved")
		}

		interrupted := slot.Add(24 * time.Hour)
		if err := trivy.WaitUntil(context.Background(), interrupted); err != nil {
			t.Fatal(err)
		}
		running := persistedWorkerRecord(t, dir)
		running.Claimed = interrupted
		running.Report.Slot, running.Report.Finished, running.Report.Next, running.Report.ScheduledNext, running.Report.Status = interrupted, time.Time{}, interrupted.Add(24*time.Hour), time.Time{}, trivy.Running
		if err := saveRecord(dir, running); err != nil {
			t.Fatal(err)
		}
		w = reload(23)
		check("interrupted run", trivy.Failed, ReasonInterruptedRun)

		failed := interrupted.Add(24 * time.Hour)
		if err := trivy.WaitUntil(context.Background(), failed); err != nil {
			t.Fatal(err)
		}
		scanner.setErrors(nil, trivy.ErrStorage)
		if err := w.runSlot(context.Background(), failed); !errors.Is(err, trivy.ErrStorage) {
			t.Fatalf("runSlot() = %v, want the scanner's error", err)
		}
		check("failed run", trivy.Failed, ReasonUnavailableStorage)
		reload(5)
		if got := check("schedule change after a failed run", trivy.Failed, ReasonUnavailableStorage); got.ScheduledNext.IsZero() {
			t.Fatal("schedule change after a failed run was not saved")
		}
	})
}

// Versions that reserved no room could accept a report that fills the limit.
func TestWorkerKeepsFullReportOfOlderVersion(t *testing.T) {
	full := func(t *testing.T, dir string) (time.Time, record) {
		t.Helper()
		slot := nextWorkerSlot(t)
		r := sizedSuccessRecord(t, slot, slot, slot.Add(24*time.Hour), trivy.MaxReportBytes)
		if err := saveRecord(dir, r); err != nil {
			t.Fatal(err)
		}
		return slot, r
	}

	t.Run("schedule_change", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			_, prior := full(t, dir)
			before, err := os.ReadFile(filepath.Join(dir, stateFileName))
			if err != nil {
				t.Fatal(err)
			}
			w, _ := defaultWorkerFixture(dir, 23, time.UTC, newFakeScanner())
			if err := w.Load(trivy.Now()); err != nil {
				t.Fatal(err)
			}
			if got := w.Snapshot(); !reflect.DeepEqual(got, prior.Report) {
				t.Errorf("published report = %s/%s with %d images, want the saved success", got.Status, got.Reason, len(got.Images))
			}
			if after, err := os.ReadFile(filepath.Join(dir, stateFileName)); err != nil || !bytes.Equal(after, before) {
				t.Errorf("saved record was replaced: %v", err)
			}
			persistedWorkerRecord(t, dir)
		})
	})

	t.Run("interrupted_run", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			slot, running := full(t, dir)
			day2 := slot.Add(24 * time.Hour)
			if err := trivy.WaitUntil(context.Background(), day2); err != nil {
				t.Fatal(err)
			}
			running.Claimed = day2
			running.Report.Slot, running.Report.Finished, running.Report.Next, running.Report.Status = day2, time.Time{}, day2.Add(24*time.Hour), trivy.Running
			if err := saveRecord(dir, running); err != nil {
				t.Fatal(err)
			}
			w, _ := defaultWorkerFixture(dir, 2, time.UTC, newFakeScanner())
			if err := w.Load(trivy.Now()); err != nil {
				t.Fatal(err)
			}
			got := w.Snapshot()
			if err := trivy.ValidateReport(got, trivy.Now()); err != nil || got.Status != trivy.Failed || got.Reason != ReasonUnavailableStorage {
				t.Errorf("published report = %s/%s, %v; want a valid failed/unavailable storage", got.Status, got.Reason, err)
			}
			if saved := persistedWorkerRecord(t, dir); !reflect.DeepEqual(saved, running) {
				t.Errorf("saved record was replaced by %s/%s", saved.Report.Status, saved.Report.Reason)
			}
			day3 := day2.Add(24 * time.Hour)
			if err := trivy.WaitUntil(context.Background(), day3); err != nil {
				t.Fatal(err)
			}
			if err := w.runSlot(context.Background(), day3); err != nil {
				t.Fatal(err)
			}
			if got := w.Snapshot(); got.Status != trivy.Succeeded || !reflect.DeepEqual(got, persistedWorkerRecord(t, dir).Report) {
				t.Errorf("next daily scan = %s/%s, want a saved success", got.Status, got.Reason)
			}
		})
	})
}
