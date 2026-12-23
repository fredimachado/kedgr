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

func (w *rolloutWatch) Converge(ctx context.Context, e convergenceReader) (observation rolloutObservation) {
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
		completing := w.requiresNativeCompletion() && (w.lastMissing == missingCompletion || w.lastMissing == missingUpdateStatus)
		if completing && errors.Is(err, errServiceIdentityChanged) {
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
		if completing {
			w.lastMissing = missingUpdateStatus
		}
		return rolloutObservation{state: progressing{missing: missingObservation}, presence: presenceUnknown}
	}

	// Preserve the current successful listing's activity and target, including early native-state returns.
	defer func() {
		observation.active = snap.facts.active
		if desired, err := snapshotDesiredTasks(snap.service); err == nil {
			observation.desired = desired
		}
	}()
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
		if !w.drainCutoff.IsZero() {
			s.deadline = effectiveDeadline(ctx, w.drainCutoff)
		} else {
			s.deadline, _ = readCtx.Deadline()
		}
		state = s
	}
	return rolloutObservation{
		state:    state,
		presence: snap.facts.presence,
	}
}

func effectiveDeadline(ctx context.Context, cutoff time.Time) time.Time {
	parent, hasParent := ctx.Deadline()
	switch {
	case cutoff.IsZero():
		return parent
	case !hasParent || cutoff.Before(parent):
		return cutoff
	default:
		return parent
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

// confirmHold tracks the healthy hold window and, once the hold completes on a replicated forward update, enters the
// fixed drain budget exactly once. It returns (true, time.Time{}) when the hold is complete, or (false, holdEnd) while
// waiting for a fresh poll started at or after holdEnd.
func (w *rolloutWatch) confirmHold(snap rolloutSnapshot, now time.Time) (bool, time.Time) {
	if w.timing.hold > 0 {
		if w.healthySince.IsZero() {
			w.healthySince = now
			return false, w.healthySince.Add(w.timing.hold)
		}
		holdEnd := w.healthySince.Add(w.timing.hold)
		if snap.started.Before(holdEnd) {
			return false, holdEnd
		}
	}
	_, isReplicated := w.goal.mode.(replicatedGoal)
	if isReplicated && w.goal.forward && w.drainCutoff.IsZero() {
		w.drainCutoff = now.Add(w.timing.drain).Add(rolloutVerificationGrace)
	}
	return true, time.Time{}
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
			if done, next := w.confirmHold(snap, now); !done {
				return progressing{missing: r.missing, next: next}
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
		if done, next := w.confirmHold(snap, now); !done {
			w.lastMissing = missingHealth
			return progressing{missing: missingHealth, next: next}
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

// verify allows established drain to finish, but never joins it to stale health or native status.
func (w *rolloutWatch) verify(ctx context.Context, e convergenceReader) error {
	pace := newPacer(e, serviceEvents(w.goal.candidate.service()))
	defer pace.close()
	_, global := w.goal.mode.(globalGoal)
	for {
		// Final verification owns no rollout drain allowance; every poll uses only the caller's deadline.
		w.drainCutoff = time.Time{}
		previous := w.lastMissing
		observation := w.Converge(ctx, e)
		switch r := observation.state.(type) {
		case settled:
			return nil
		case progressing:
			switch r.missing {
			case missingCompletion:
				return finalRolloutFailure{kind: finalUpdateIncomplete}
			case missingHealth:
				if !global {
					return finalRolloutFailure{kind: finalHealth}
				}
			case missingObservation:
				if !global && previous == missingDrain && observation.presence == presenceUnknown {
					return finalRolloutFailure{kind: finalDrain}
				}
				if !global {
					return finalRolloutFailure{kind: finalHealth}
				}
			}
			if !pace.waitUntil(ctx, r.next) {
				if r.missing == missingDrain {
					return finalRolloutFailure{kind: finalDrain}
				}
				return finalRolloutFailure{kind: finalHealth}
			}
		default:
			err := convergenceError(observation.state)
			switch {
			case errors.Is(err, errUnsupportedServiceMode):
				return err
			case errors.Is(err, errServiceIdentityChanged):
				return finalRolloutFailure{kind: finalIdentityChanged}
			case errors.Is(err, errVerifiedServiceChanged):
				return finalRolloutFailure{kind: finalSpecChanged}
			case errors.Is(err, errNativeUpdateIncomplete), errors.Is(err, errUpdateStatus), errors.Is(err, errUpdateDeadline):
				return finalRolloutFailure{kind: finalUpdateIncomplete}
			case errors.Is(err, errServiceDrainDeadline), errors.Is(err, errSurplusRunning):
				return finalRolloutFailure{kind: finalDrain}
			default:
				return finalRolloutFailure{kind: finalHealth}
			}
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
	case missingUpdateStatus:
		return errUpdateStatus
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
