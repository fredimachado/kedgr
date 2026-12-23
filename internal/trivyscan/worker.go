package trivyscan

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"slices"
	"sync"
	"time"

	"kedgr/internal/schedule"
	"kedgr/internal/trivy"
)

// Fixed failure reasons accepted by trivy.ValidateReport.
const (
	ReasonInventory            = "inventory"
	ReasonOwnershipUnavailable = "ownership unavailable"
	ReasonPriority             = "priority"
	ReasonDatabase             = "database"
	ReasonTimeout              = "timeout"
	ReasonInvalidReport        = "invalid report"
	ReasonOutputLimit          = "output limit"
	ReasonInterruptedRun       = "interrupted run"
	ReasonUnavailableStorage   = "unavailable storage"
)

// Map trivy.Runner sentinel errors to the nine fixed report reasons in
// internal/trivy/types.go. ErrInvocation maps to ReasonInvalidReport so
// binary/exec launch failures during Update remain distinct from ReasonDatabase.
var scannerReasonRules = []struct {
	target error
	reason string
}{
	{target: trivy.ErrPriority, reason: ReasonPriority},
	{target: trivy.ErrDatabase, reason: ReasonDatabase},
	{target: trivy.ErrTimeout, reason: ReasonTimeout},
	{target: trivy.ErrOutputLimit, reason: ReasonOutputLimit},
	{target: trivy.ErrStorage, reason: ReasonUnavailableStorage},
	{target: trivy.ErrInvalidReport, reason: ReasonInvalidReport},
	{target: trivy.ErrInvocation, reason: ReasonInvalidReport},
}

// Scanner updates the Trivy vulnerability database and scans immutable local
// image IDs one at a time.
type Scanner interface {
	Update(context.Context) error
	Scan(context.Context, string) ([]trivy.Finding, error)
}

type tempCleaner interface {
	CleanTemp() error
}

var (
	_ Scanner     = trivy.Runner{}
	_ tempCleaner = trivy.Runner{}
)

// Worker runs daily local image scans on one server and publishes immutable
// snapshots of its latest committed report.
type Worker struct {
	Config     trivy.Config
	Server     string
	NodeID     string
	Location   *time.Location
	Inventory  Inventory
	Scanner    Scanner
	Dir        string
	OnComplete func()

	initMu        sync.Mutex
	mu            sync.RWMutex
	initialized   bool
	committed     record
	storageHealth *trivy.Report
	ahead         *futureClaim
	save          func(string, record) error
}

// Load synchronously reclaims abandoned scanner temporary files, loads any
// persisted state record, converts an interrupted running record to failed
// coverage, and publishes the initial snapshot before Run or collection starts.
// Subsequent calls after a successful Load are no-ops.
func (w *Worker) Load(now time.Time) error {
	if now.IsZero() {
		return errInvalidRecord
	}
	daily, err := trivy.Daily(w.Config.Hour, w.Location)
	if err != nil {
		return err
	}
	w.ensureLoaded(daily, now)
	return nil
}

// Run ensures the worker is loaded and executes scheduled daily scans until
// ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	daily, err := trivy.Daily(w.Config.Hour, w.Location)
	if err != nil {
		return
	}
	w.initMu.Lock()
	owner, err := lockScannerDir(w.Dir)
	if err != nil {
		w.publishStorageFailure(daily, time.Time{}, trivy.Now())
		w.initMu.Unlock()
		return
	}
	if owner != nil {
		defer func() {
			_ = owner.Close() //nolint:errcheck // The worker's final published outcome determines the result; close releases ownership.
		}()
	}
	if w.isInitialized() {
		w.loadOwned(daily, trivy.Now(), false)
	} else {
		w.init(daily, trivy.Now())
	}
	w.initMu.Unlock()
	w.runDaily(ctx, daily, trivy.WaitUntil)
}

// runDaily takes waitUntil as a parameter only so tests can wake it early or
// late; production passes trivy.WaitUntil.
func (w *Worker) runDaily(ctx context.Context, daily schedule.Schedule, waitUntil func(context.Context, time.Time) error) {
	for {
		next := daily.Next(trivy.Now())
		if next.IsZero() {
			return
		}
		if err := waitUntil(ctx, next); err != nil {
			return
		}
		now := trivy.Now()
		// Verify that now belongs to next's scheduled minute and that this
		// slot has not already been claimed.
		if now.Before(next) || !now.Before(next.Add(time.Minute)) {
			continue
		}
		if !w.canClaim(daily, next, now) {
			continue
		}
		_ = w.runSlot(ctx, next) //nolint:errcheck // runSlot persists and publishes the slot's failure report.
		if ctx.Err() != nil {
			return
		}
	}
}

// Snapshot returns a deep copy of the latest health or committed assessment.
func (w *Worker) Snapshot() trivy.Report {
	w.mu.RLock()
	defer w.mu.RUnlock()
	r := w.committed.Report
	if w.storageHealth != nil {
		r = *w.storageHealth
	}
	return cloneReport(r)
}

func (w *Worker) isInitialized() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.initialized
}

func (w *Worker) lastClaimed() time.Time {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.committed.Claimed
}

func (w *Worker) committedState() record {
	w.mu.RLock()
	defer w.mu.RUnlock()
	r := w.committed
	r.Report = cloneReport(r.Report)
	return r
}

func (w *Worker) publishCommitted(r record) {
	r.Claimed = r.Claimed.UTC()
	r.Report = cloneReport(r.Report)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.initialized = true
	w.committed = r
	w.storageHealth = nil
	if w.ahead != nil && !r.Claimed.Before(w.ahead.claimed) && !recordVisibleAt(r).Before(w.ahead.visibleAt) {
		w.ahead = nil
	}
}

func (w *Worker) commit(r record) error {
	save := w.save
	if save == nil {
		save = saveRecord
	}
	if err := save(w.Dir, r); err != nil {
		return err
	}
	w.publishCommitted(r)
	return nil
}

func (w *Worker) failedReport(daily schedule.Schedule, slot, finished time.Time, previous trivy.Report, reason string) trivy.Report {
	slot, finished = slot.UTC(), finished.UTC()
	if finished.Before(slot) {
		finished = slot
	}
	r := trivy.Report{
		Version: 1, Server: w.Server, NodeID: w.NodeID,
		Slot: slot, Finished: finished, Next: daily.Next(finished),
		Status: trivy.Failed, Reason: reason, Images: []trivy.Image{},
	}
	if !previous.LastSuccess.IsZero() && previous.LastSuccess.Before(slot) {
		r.LastSuccess = previous.LastSuccess
		r.Images = cloneImages(previous.Images)
	}
	return r
}

func (w *Worker) publishStorageFailure(daily schedule.Schedule, slot, finished time.Time) {
	previous := w.committedState().Report
	// An empty slot selects startup health rather than a scheduled attempt.
	if slot.IsZero() {
		slot = finished.UTC().Truncate(time.Minute)
		if !previous.LastSuccess.IsZero() && !previous.LastSuccess.Before(slot) && previous.LastSuccess.Before(finished) {
			slot = finished
		}
	}
	r := w.failedReport(daily, slot, finished, previous, ReasonUnavailableStorage)
	if err := trivy.ValidateReport(r, finished); err != nil {
		r = w.failedReport(daily, slot, finished, trivy.Report{}, ReasonUnavailableStorage)
	}
	w.mu.Lock()
	w.storageHealth = &r
	w.mu.Unlock()
}

func (w *Worker) ensureLoaded(daily schedule.Schedule, now time.Time) {
	w.initMu.Lock()
	defer w.initMu.Unlock()
	if w.isInitialized() {
		return
	}
	owner, err := lockScannerDir(w.Dir)
	if err != nil {
		w.publishStorageFailure(daily, time.Time{}, now)
		return
	}
	if owner != nil {
		defer func() {
			_ = owner.Close() //nolint:errcheck // Initialization has published its result; close releases directory ownership.
		}()
	}
	w.init(daily, now)
}

func (w *Worker) cleanScannerTemp() error {
	cleaner, ok := w.Scanner.(tempCleaner)
	if !ok {
		return nil
	}
	return cleaner.CleanTemp()
}

func rescheduleReport(r trivy.Report, daily schedule.Schedule, now time.Time) (trivy.Report, bool) {
	if daily.Matches(r.EffectiveNext()) {
		return r, false
	}
	r.ScheduledNext = daily.Next(now)
	return r, true
}

func (w *Worker) init(daily schedule.Schedule, now time.Time) {
	w.loadOwned(daily, now, true)
}

func (w *Worker) loadOwned(daily schedule.Schedule, now time.Time, reclaim bool) {
	now = now.UTC()
	if !w.isInitialized() {
		w.publishCommitted(record{Version: 1, Report: trivy.Report{
			Version: 1, Server: w.Server, NodeID: w.NodeID,
			Next: daily.Next(now), Status: trivy.Pending, Images: []trivy.Image{},
		}})
	}
	var reclaimErr error
	if reclaim {
		reclaimErr = w.cleanScannerTemp()
	}
	rec, loadErr := readRecord(w.Dir)
	matching := loadErr == nil && rec.Report.Server == w.Server && rec.Report.NodeID == w.NodeID
	w.mu.Lock()
	w.ahead = nil
	if matching && recordVisibleAt(rec).After(now) {
		w.ahead = &futureClaim{claimed: rec.Claimed, visibleAt: recordVisibleAt(rec)}
	}
	future := w.ahead != nil
	w.mu.Unlock()

	if matching && !future {
		w.mu.RLock()
		unchangedFailure := !reclaim && w.storageHealth != nil && reflect.DeepEqual(rec, w.committed)
		w.mu.RUnlock()
		if unchangedFailure {
			return
		}
		w.publishCommitted(rec)
		if !reclaim && rec.Report.Status == trivy.Running {
			// The owner that left this record can have crashed after Load cleaned, and its files would block every scan.
			// The caller holds the scanner directory, so they belong to no live scan.
			reclaimErr = w.cleanScannerTemp()
		}
		if reclaimErr == nil && rec.Report.Status == trivy.Running {
			recovered := w.failedReport(daily, rec.Report.Slot, now, rec.Report, ReasonInterruptedRun)
			if err := w.commit(record{Version: 1, Claimed: rec.Claimed, Report: recovered}); err != nil {
				w.publishStorageFailure(daily, rec.Report.Slot, now)
			}
			return
		}
		if reclaimErr == nil {
			if rec.Report.Status == trivy.Succeeded || rec.Report.Status == trivy.Failed {
				revised, changed := rescheduleReport(rec.Report, daily, now)
				if changed {
					rec.Report = revised
					// A report saved without reportGrowthBytes to spare cannot carry the new schedule. It stays published
					// as it is until the next scan, which follows daily and not the report.
					if err := w.commit(rec); err != nil && !errors.Is(err, errInvalidRecord) {
						w.publishStorageFailure(daily, time.Time{}, now)
					}
				}
			}
			return
		}
	} else if errors.Is(loadErr, fs.ErrNotExist) && reclaimErr == nil {
		return
	}

	w.publishStorageFailure(daily, time.Time{}, now)
}

func (w *Worker) canClaim(daily schedule.Schedule, slot, now time.Time) bool {
	w.mu.RLock()
	claimed := w.committed.Claimed
	var exclusion futureClaim
	hasExclusion := w.ahead != nil
	if hasExclusion {
		exclusion = *w.ahead
	}
	w.mu.RUnlock()
	if !slot.After(claimed) {
		return false
	}
	if hasExclusion {
		if !slot.After(exclusion.claimed) || now.Before(exclusion.visibleAt) {
			return false
		}
		w.loadOwned(daily, now, false)
		w.mu.RLock()
		defer w.mu.RUnlock()
		return w.ahead == nil && slot.After(w.committed.Claimed)
	}
	return true
}

func (w *Worker) runSlot(ctx context.Context, slot time.Time) error {
	daily, err := trivy.Daily(w.Config.Hour, w.Location)
	if err != nil {
		return err
	}
	slot = slot.UTC().Truncate(time.Minute)
	w.ensureLoaded(daily, trivy.Now())
	if !w.canClaim(daily, slot, trivy.Now()) {
		return nil
	}

	prev := w.committedState().Report
	prevSuccess := prev.LastSuccess
	prevImages := []trivy.Image{}
	if !prevSuccess.IsZero() {
		prevImages = cloneImages(prev.Images)
	}

	finishFailure := func(reason string, cause error) error {
		finished := trivy.Now().UTC()
		if finished.Before(slot) {
			finished = slot
		}
		failedReport := w.failedReport(daily, slot, finished, prev, reason)
		if saveErr := w.commit(record{Version: 1, Claimed: slot, Report: failedReport}); saveErr != nil {
			w.publishStorageFailure(daily, slot, finished)
			cause = saveErr
		}
		if w.OnComplete != nil {
			w.OnComplete()
		}
		return cause
	}

	// Claim and persist the running attempt before invoking inventory or scanner.
	now := trivy.Now().UTC()
	runningNext := daily.Next(now)
	if !runningNext.After(slot) {
		runningNext = daily.Next(slot)
	}
	runningReport := trivy.Report{
		Version:     1,
		Server:      w.Server,
		NodeID:      w.NodeID,
		Slot:        slot,
		Next:        runningNext,
		LastSuccess: prevSuccess,
		Status:      trivy.Running,
		Images:      cloneImages(prevImages),
	}
	if err := w.commit(record{Version: 1, Claimed: slot, Report: runningReport}); err != nil {
		w.publishStorageFailure(daily, slot, now)
		if w.OnComplete != nil {
			w.OnComplete()
		}
		return err
	}

	slotCtx, cancelSlot := context.WithTimeout(ctx, trivy.RunBudget)
	defer cancelSlot()

	finishSuccess := func(images []trivy.Image) error {
		finished := trivy.Now().UTC()
		if finished.Before(slot) {
			finished = slot
		}
		if images == nil {
			images = []trivy.Image{}
		}
		succeededReport := trivy.Report{
			Version:     1,
			Server:      w.Server,
			NodeID:      w.NodeID,
			Slot:        slot,
			Finished:    finished,
			Next:        daily.Next(finished),
			LastSuccess: finished,
			Status:      trivy.Succeeded,
			Images:      images,
		}
		if valErr := trivy.ValidateReport(succeededReport, finished); valErr != nil {
			return finishFailure(ReasonInvalidReport, valErr)
		}
		if data, err := json.Marshal(succeededReport); err != nil || len(data) > trivy.MaxReportBytes-reportGrowthBytes {
			return finishFailure(ReasonInvalidReport, trivy.ErrInvalidReport)
		}
		if err := slotCtx.Err(); err != nil {
			return finishFailure(classifyContextError(err), err)
		}
		if saveErr := w.commit(record{Version: 1, Claimed: slot, Report: succeededReport}); saveErr != nil {
			w.publishStorageFailure(daily, slot, finished)
			if w.OnComplete != nil {
				w.OnComplete()
			}
			return saveErr
		}
		if w.OnComplete != nil {
			w.OnComplete()
		}
		return nil
	}

	before, err := w.Inventory.Current(slotCtx)
	if err != nil {
		return finishFailure(classifyInventoryError(slotCtx, err), err)
	}
	if before.Server != w.Server || before.NodeID != w.NodeID {
		return finishFailure(ReasonInventory, errInvalidInventory)
	}

	targets := Targets(before)
	if len(targets) == 0 {
		return finishSuccess([]trivy.Image{})
	}
	if w.Scanner == nil {
		return finishFailure(ReasonInvalidReport, trivy.ErrInvocation)
	}

	if err := w.Scanner.Update(slotCtx); err != nil {
		return finishFailure(classifyScannerError(slotCtx, err, ReasonDatabase), err)
	}

	scanned := make([]trivy.Image, 0, len(targets))
	for _, target := range targets {
		if err := slotCtx.Err(); err != nil {
			return finishFailure(classifyContextError(err), err)
		}
		findings, err := w.Scanner.Scan(slotCtx, target.ImageID)
		if err != nil {
			return finishFailure(classifyScannerError(slotCtx, err, ReasonInvalidReport), err)
		}
		if err := slotCtx.Err(); err != nil {
			return finishFailure(classifyContextError(err), err)
		}
		if findings == nil {
			return finishFailure(ReasonInvalidReport, trivy.ErrInvalidReport)
		}
		scanned = append(scanned, trivy.Image{
			ID:       target.ImageID,
			Owners:   slices.Clone(target.Owners),
			Findings: slices.Clone(findings),
		})
	}

	after, err := w.Inventory.Current(slotCtx)
	if err != nil {
		return finishFailure(classifyInventoryError(slotCtx, err), err)
	}
	if after.Server != w.Server || after.NodeID != w.NodeID {
		return finishFailure(ReasonInventory, errInvalidInventory)
	}

	reconciled, err := Reconcile(before, after, scanned)
	if err != nil {
		return finishFailure(ReasonInventory, err)
	}
	return finishSuccess(reconciled)
}

func classifyContextError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return ReasonTimeout
	}
	return ReasonInterruptedRun
}

func classifyInventoryError(ctx context.Context, err error) string {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return classifyContextError(ctxErr)
	}
	if errors.Is(err, context.Canceled) {
		return ReasonInterruptedRun
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ReasonTimeout
	}
	if errors.Is(err, errOwnershipUnavailable) {
		return ReasonOwnershipUnavailable
	}
	return ReasonInventory
}

func classifyScannerError(ctx context.Context, err error, fallback string) string {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return classifyContextError(ctxErr)
	}
	if errors.Is(err, context.Canceled) {
		return ReasonInterruptedRun
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ReasonTimeout
	}
	for _, rule := range scannerReasonRules {
		if errors.Is(err, rule.target) {
			return rule.reason
		}
	}
	return fallback
}

func cloneImages(images []trivy.Image) []trivy.Image {
	if len(images) == 0 {
		return []trivy.Image{}
	}
	out := make([]trivy.Image, len(images))
	for i, im := range images {
		out[i] = trivy.Image{
			ID:       im.ID,
			Owners:   slices.Clone(im.Owners),
			Findings: slices.Clone(im.Findings),
		}
		if out[i].Findings == nil {
			out[i].Findings = []trivy.Finding{}
		}
	}
	return out
}

func cloneReport(r trivy.Report) trivy.Report {
	out := r
	if r.Images != nil {
		out.Images = cloneImages(r.Images)
	}
	return out
}
