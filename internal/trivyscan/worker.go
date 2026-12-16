package trivyscan

import (
	"context"
	"errors"
	"io/fs"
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

	initMu      sync.Mutex
	mu          sync.RWMutex
	initialized bool
	claimed     time.Time
	snapshot    trivy.Report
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
	w.ensureLoaded(daily, trivy.Now())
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
		if !next.After(w.lastClaimed()) {
			continue
		}
		_ = w.runSlot(ctx, next) //nolint:errcheck // runSlot persists and publishes the slot's failure report.
		if ctx.Err() != nil {
			return
		}
	}
}

// Snapshot returns a deep copy of the worker's latest committed report.
func (w *Worker) Snapshot() trivy.Report {
	w.mu.RLock()
	snap := cloneReport(w.snapshot)
	w.mu.RUnlock()
	return snap
}

func (w *Worker) isInitialized() bool {
	w.mu.RLock()
	ok := w.initialized
	w.mu.RUnlock()
	return ok
}

func (w *Worker) lastClaimed() time.Time {
	w.mu.RLock()
	c := w.claimed
	w.mu.RUnlock()
	return c
}

func (w *Worker) setState(claimed time.Time, report trivy.Report) {
	w.mu.Lock()
	w.initialized = true
	w.claimed = claimed.UTC()
	w.snapshot = cloneReport(report)
	w.mu.Unlock()
}

func (w *Worker) ensureLoaded(daily schedule.Schedule, now time.Time) {
	w.initMu.Lock()
	defer w.initMu.Unlock()
	if w.isInitialized() {
		return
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

func (w *Worker) init(daily schedule.Schedule, now time.Time) {
	now = now.UTC()
	next := daily.Next(now)
	reclaimErr := w.cleanScannerTemp()
	rec, loadErr := loadRecord(w.Dir, now)

	switch {
	case errors.Is(loadErr, fs.ErrNotExist):
		if reclaimErr != nil {
			slot := now.Truncate(time.Minute)
			w.setState(slot, trivy.Report{
				Version:  1,
				Server:   w.Server,
				NodeID:   w.NodeID,
				Slot:     slot,
				Finished: now,
				Next:     next,
				Status:   trivy.Failed,
				Reason:   ReasonUnavailableStorage,
				Images:   []trivy.Image{},
			})
			return
		}
		w.setState(time.Time{}, trivy.Report{
			Version: 1,
			Server:  w.Server,
			NodeID:  w.NodeID,
			Next:    next,
			Status:  trivy.Pending,
			Images:  []trivy.Image{},
		})

	case loadErr == nil && rec.Report.Server == w.Server && rec.Report.NodeID == w.NodeID:
		if rec.Report.Status == trivy.Running {
			finished := now
			if finished.Before(rec.Report.Slot) {
				finished = rec.Report.Slot
			}
			reason := ReasonInterruptedRun
			if reclaimErr != nil {
				reason = ReasonUnavailableStorage
			}
			report := trivy.Report{
				Version:     1,
				Server:      w.Server,
				NodeID:      w.NodeID,
				Slot:        rec.Report.Slot,
				Finished:    finished,
				Next:        daily.Next(finished),
				LastSuccess: rec.Report.LastSuccess,
				Status:      trivy.Failed,
				Reason:      reason,
				Images:      cloneImages(rec.Report.Images),
			}
			if err := saveRecord(w.Dir, record{Version: 1, Claimed: rec.Claimed, Report: report}); err != nil {
				report.Reason = ReasonUnavailableStorage
			}
			w.setState(rec.Claimed, report)
			return
		}
		if reclaimErr != nil {
			slot := now.Truncate(time.Minute)
			if !rec.Report.LastSuccess.IsZero() && !rec.Report.LastSuccess.Before(slot) {
				slot = now
			}
			w.setState(rec.Claimed, trivy.Report{
				Version:     1,
				Server:      w.Server,
				NodeID:      w.NodeID,
				Slot:        slot,
				Finished:    now,
				Next:        next,
				LastSuccess: rec.Report.LastSuccess,
				Status:      trivy.Failed,
				Reason:      ReasonUnavailableStorage,
				Images:      cloneImages(rec.Report.Images),
			})
			return
		}
		w.setState(rec.Claimed, rec.Report)

	default:
		// An unreadable or mismatched record is never treated as clean and
		// never authorizes replay of the current slot.
		slot := now.Truncate(time.Minute)
		w.setState(slot, trivy.Report{
			Version:  1,
			Server:   w.Server,
			NodeID:   w.NodeID,
			Slot:     slot,
			Finished: now,
			Next:     next,
			Status:   trivy.Failed,
			Reason:   ReasonUnavailableStorage,
			Images:   []trivy.Image{},
		})
	}
}

func (w *Worker) runSlot(ctx context.Context, slot time.Time) error {
	daily, err := trivy.Daily(w.Config.Hour, w.Location)
	if err != nil {
		return err
	}
	slot = slot.UTC().Truncate(time.Minute)
	w.ensureLoaded(daily, trivy.Now())
	if !slot.After(w.lastClaimed()) {
		return nil
	}

	prev := w.Snapshot()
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
		failedReport := trivy.Report{
			Version:     1,
			Server:      w.Server,
			NodeID:      w.NodeID,
			Slot:        slot,
			Finished:    finished,
			Next:        daily.Next(finished),
			LastSuccess: prevSuccess,
			Status:      trivy.Failed,
			Reason:      reason,
			Images:      cloneImages(prevImages),
		}
		if saveErr := saveRecord(w.Dir, record{Version: 1, Claimed: slot, Report: failedReport}); saveErr != nil {
			failedReport.Reason = ReasonUnavailableStorage
		}
		w.setState(slot, failedReport)
		if w.OnComplete != nil {
			w.OnComplete()
		}
		return cause
	}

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
		if saveErr := saveRecord(w.Dir, record{Version: 1, Claimed: slot, Report: succeededReport}); saveErr != nil {
			return finishFailure(ReasonUnavailableStorage, saveErr)
		}
		w.setState(slot, succeededReport)
		if w.OnComplete != nil {
			w.OnComplete()
		}
		return nil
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
	if err := saveRecord(w.Dir, record{Version: 1, Claimed: slot, Report: runningReport}); err != nil {
		return finishFailure(ReasonUnavailableStorage, err)
	}
	w.setState(slot, runningReport)

	slotCtx, cancelSlot := context.WithTimeout(ctx, trivy.RunBudget)
	defer cancelSlot()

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
