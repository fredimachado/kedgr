package deploy

import (
	"context"
	"errors"
	"time"
)

type rolloutWatch struct {
	goal         serviceGoal
	budget       startBudget
	timing       rolloutTiming
	failedStarts map[string]bool
	best         int
	healthySince time.Time
	drainCutoff  time.Time
	lastMissing  missingEvidence
}

func newRolloutWatch(goal serviceGoal, budget startBudget, timing rolloutTiming) *rolloutWatch {
	return &rolloutWatch{
		goal:         goal,
		budget:       budget,
		timing:       timing,
		failedStarts: make(map[string]bool),
	}
}

func (w *rolloutWatch) requiresNativeCompletion() bool {
	m, ok := w.goal.mode.(replicatedGoal)
	return ok && m.native
}

func (w *rolloutWatch) Converge(ctx context.Context, e convergenceReader) rolloutObservation {
	readCtx, stopRead := withRolloutCutoff(ctx, w.cutoff())
	defer func() { stopRead() }()

	if readCtx.Err() != nil {
		return rolloutObservation{state: failed{cause: w.expired()}, presence: presenceUnknown}
	}

	snap, err := readRollout(readCtx, e, w.goal)
	if readCtx.Err() != nil {
		return rolloutObservation{state: failed{cause: w.expired()}, presence: presenceUnknown}
	}
	if err != nil {
		if w.requiresNativeCompletion() && w.lastMissing == missingCompletion && snap.service.ID == "" &&
			(errors.Is(err, errServiceStatusUnavailable) || errors.Is(err, errServiceIdentityChanged)) {
			w.healthySince = time.Time{}
			return rolloutObservation{state: failed{cause: errUpdateStatus}, presence: presenceUnknown}
		}
		if errors.Is(err, errUnsupportedServiceMode) || errors.Is(err, errServiceIdentityChanged) || errors.Is(err, errVerifiedServiceChanged) {
			w.healthySince = time.Time{}
			return rolloutObservation{state: failed{cause: err}, presence: presenceUnknown}
		}
		if snap.service.ID != "" {
			return rolloutObservation{state: w.advance(snap, time.Now()), presence: presenceUnknown}
		}
		w.healthySince = time.Time{}
		w.lastMissing = missingObservation
		return rolloutObservation{state: progressing{missing: missingObservation}, presence: presenceUnknown}
	}

	hadHold := !w.healthySince.IsZero()
	if exhausted := w.accountStarts(snap.facts.failures); exhausted != nil {
		return rolloutObservation{
			state:    failed{cause: exhausted},
			presence: snap.facts.presence,
		}
	}
	if hadHold && w.healthySince.IsZero() {
		stopRead()
		readCtx, stopRead = withRolloutCutoff(ctx, w.cutoff())
		if readCtx.Err() != nil {
			return rolloutObservation{
				state:    failed{cause: w.expired()},
				presence: snap.facts.presence,
			}
		}
	}

	// Resolve terminal native states through the shared observer before incurring node or container health probes.
	early := assessRollout(w.goal, rolloutSnapshot{
		started: snap.started,
		service: snap.service,
		facts:   taskEvidence{presence: presenceUnknown},
	})
	switch r := early.(type) {
	case paused, failed:
		w.healthySince = time.Time{}
		return rolloutObservation{state: r, presence: snap.facts.presence}
	case progressing:
		if r.missing == missingCompletion {
			w.healthySince = time.Time{}
			w.lastMissing = missingCompletion
			return rolloutObservation{state: r, presence: snap.facts.presence}
		}
	}

	if readCtx.Err() != nil {
		return rolloutObservation{state: failed{cause: w.expired()}, presence: snap.facts.presence}
	}
	err = inspectTasks(readCtx, e, w.goal, &snap, w.budget.uptime)
	if readCtx.Err() != nil {
		return rolloutObservation{state: failed{cause: w.expired()}, presence: snap.facts.presence}
	}
	if err != nil {
		w.healthySince = time.Time{}
		if errors.Is(err, errUnsupportedServiceMode) {
			return rolloutObservation{state: failed{cause: err}, presence: snap.facts.presence}
		}
		w.lastMissing = missingObservation
		return rolloutObservation{state: progressing{missing: missingObservation}, presence: snap.facts.presence}
	}

	state := w.advance(snap, time.Now())
	if readCtx.Err() != nil {
		return rolloutObservation{state: failed{cause: w.expired()}, presence: snap.facts.presence}
	}
	if s, ok := state.(settled); ok {
		s.deadline, _ = readCtx.Deadline()
		state = s
	}
	return rolloutObservation{
		state:    state,
		presence: snap.facts.presence,
	}
}

func (w *rolloutWatch) accountStarts(failures []string) *errStartAttempts {
	newFailure := false
	for _, id := range failures {
		if id == "" || w.failedStarts[id] {
			continue
		}
		if w.failedStarts == nil {
			w.failedStarts = make(map[string]bool)
		}
		w.failedStarts[id] = true
		newFailure = true
	}
	if newFailure {
		w.healthySince = time.Time{}
	}
	if w.budget.limit > 0 && len(w.failedStarts) >= w.budget.limit {
		return &errStartAttempts{Failed: len(w.failedStarts), Limit: w.budget.limit}
	}
	return nil
}

func (w *rolloutWatch) advance(snap rolloutSnapshot, now time.Time) convergence {
	res := assessRollout(w.goal, snap)

	switch r := res.(type) {
	case failed:
		w.healthySince = time.Time{}
		return r
	case paused:
		w.healthySince = time.Time{}
		return r
	case progressing:
		w.lastMissing = r.missing
		if r.missing == missingObservation {
			w.healthySince = time.Time{}
			return r
		}
		if w.drainCutoff.IsZero() && w.timing.window > 0 && snap.facts.ready > w.best {
			w.best = snap.facts.ready
			w.timing.cutoff = now.Add(w.timing.window)
		}
		if r.missing == missingHealth {
			w.healthySince = time.Time{}
			return r
		}
		_, isReplicated := w.goal.mode.(replicatedGoal)
		if isReplicated && w.goal.forward && (r.missing == missingDrain || r.missing == missingCompletion) {
			if w.healthySince.IsZero() {
				w.healthySince = now
			}
			holdEnd := w.healthySince.Add(w.timing.hold)
			if w.timing.hold > 0 && snap.started.Before(holdEnd) {
				return progressing{missing: r.missing, next: holdEnd}
			}
			if w.drainCutoff.IsZero() && w.timing.drain > 0 {
				w.drainCutoff = now.Add(w.timing.drain).Add(rolloutVerificationGrace)
			}
			return r
		}
		if _, isCount := w.goal.mode.(countGoal); !isCount {
			w.healthySince = time.Time{}
		}
		return r
	case settled:
		if w.drainCutoff.IsZero() && w.timing.window > 0 && snap.facts.ready > w.best {
			w.best = snap.facts.ready
			w.timing.cutoff = now.Add(w.timing.window)
		}
		if w.timing.hold == 0 {
			w.lastMissing = 0
			return r
		}
		if w.healthySince.IsZero() {
			w.healthySince = now
			w.lastMissing = missingHealth
			return progressing{missing: missingHealth, next: w.healthySince.Add(w.timing.hold)}
		}
		holdEnd := w.healthySince.Add(w.timing.hold)
		if snap.started.Before(holdEnd) {
			w.lastMissing = missingHealth
			return progressing{missing: missingHealth, next: holdEnd}
		}
		w.lastMissing = 0
		return r
	default:
		w.healthySince = time.Time{}
		w.lastMissing = missingObservation
		return progressing{missing: missingObservation}
	}
}

func (w *rolloutWatch) cutoff() time.Time {
	if !w.drainCutoff.IsZero() {
		return w.drainCutoff
	}
	if !w.healthySince.IsZero() && !w.timing.cutoff.IsZero() {
		return w.timing.cutoff.Add(rolloutAllowance(w.timing.hold))
	}
	return w.timing.cutoff
}

func (w *rolloutWatch) wait(ctx context.Context, e convergenceReader) (time.Time, error) {
	serviceID := ""
	if w.goal.candidate != nil {
		serviceID = w.goal.candidate.service()
	}
	pace := newPacer(e, serviceEvents(serviceID))
	defer pace.close()

	for {
		observation := w.Converge(ctx, e)
		switch r := observation.state.(type) {
		case settled:
			return r.deadline, nil
		case progressing:
			waitCtx, cancel := withRolloutCutoff(ctx, w.cutoff())
			woke := pace.waitUntil(waitCtx, r.next)
			cancel()
			if !woke {
				return time.Time{}, w.expired()
			}
		default:
			return time.Time{}, convergenceError(observation.state)
		}
	}
}

func (w *rolloutWatch) expired() error {
	switch w.lastMissing {
	case missingDrain:
		if _, ok := w.goal.mode.(countGoal); ok {
			return errSurplusRunning
		}
		return errServiceDrainDeadline
	case missingCompletion:
		if w.requiresNativeCompletion() {
			return errUpdateDeadline
		}
		return errServiceHealthDeadline
	default:
		return errServiceHealthDeadline
	}
}

func convergenceError(result convergence) error {
	switch r := result.(type) {
	case settled:
		return nil
	case paused:
		return errNativeUpdateIncomplete
	case failed:
		if r.cause != nil {
			return r.cause
		}
		return errServiceHealthDeadline
	default:
		return errServiceHealthDeadline
	}
}
