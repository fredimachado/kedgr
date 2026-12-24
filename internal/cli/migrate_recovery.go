package cli

import (
	"context"

	"kedgr/internal/api"
)

// Recovery after a failure before the fence is a small state machine: observe the source, let nextRecovery choose the
// step, act on it, and observe again only after a wait (owner's design B). Only observeSource reads the source, and only
// nextRecovery decides.

// recoveryObservation is what one observation of the source found. Its variants are the only buildable combinations:
// a park's hold on the deploy lock is read, and so observed, only for a stopping or parked source, and only a failed read
// carries whether a running park was seen before it.
type recoveryObservation interface{ recoveryObservation() }

// readFailed is a read of the source's row, or of its deploy lock and the operation holding it, that failed, or an answer
// without a phase that parseSourceMove refused. parkSeen says a park was seen running on an earlier round.
type readFailed struct{ parkSeen bool }

// budgetEnded is the recovery budget ending while recovery waited for a running park. A wait follows only a park seen
// running.
type budgetEnded struct{}

// noMove is a source that holds no move.
type noMove struct{}

// stoppedSource is a source stopping or parked, and whether a running park holds its deploy lock.
type stoppedSource struct {
	attempt     attemptRelation
	parkRunning bool
}

// restoringSource is a source already restoring a move.
type restoringSource struct{ attempt attemptRelation }

// otherRow is a row recovery does not restore: a target, or a source past the fence or in a phase this CLI does not know.
type otherRow struct{}

func (readFailed) recoveryObservation()      {}
func (budgetEnded) recoveryObservation()     {}
func (noMove) recoveryObservation()          {}
func (stoppedSource) recoveryObservation()   {}
func (restoringSource) recoveryObservation() {}
func (otherRow) recoveryObservation()        {}

// attemptRelation is how the source's move relates to this run.
type attemptRelation int

const (
	// attemptThisRun is this run's attempt.
	attemptThisRun attemptRelation = iota
	// attemptUnknownSameRoute is a move whose attempt this run never learnt, as when the park's answer was lost, from
	// this run's source to its target.
	attemptUnknownSameRoute
	// attemptUnknownOtherRoute is a move whose attempt this run never learnt, between other servers.
	attemptUnknownOtherRoute
	// attemptOther is another attempt than this run's.
	attemptOther
)

// recoveryStep is what recovery does next.
type recoveryStep int

const (
	// recoveryWait waits for a running park to end, then observes again.
	recoveryWait recoveryStep = iota
	// recoveryResume sends resume and restores. Only this step, once the source accepted the resume, and
	// recoveryRestoring may print that the source is restoring.
	recoveryResume
	// recoveryRestoring goes on with the restore the source reported.
	recoveryRestoring
	// recoveryNothing is a source with no move: nothing to restore.
	recoveryNothing
	// refuseParkRunning is a park recovery saw running and could not confirm ended.
	refuseParkRunning
	// refuseUnconfirmed is a failed read before any park was seen running: recovery sent nothing.
	refuseUnconfirmed
	// refuseRunAgain is a move recovery must not restore: past the fence, a target, or another attempt.
	refuseRunAgain
	// refuseNotThisRun is a move between other servers that this run did not start.
	refuseNotThisRun
)

// nextRecovery is the step for what recovery observed.
func nextRecovery(o recoveryObservation) recoveryStep {
	switch o := o.(type) {
	case readFailed:
		if o.parkSeen {
			return refuseParkRunning
		}
		return refuseUnconfirmed
	case budgetEnded:
		return refuseParkRunning
	case noMove:
		return recoveryNothing
	case stoppedSource:
		if o.parkRunning && o.attempt.known() {
			return recoveryWait
		}
		if o.parkRunning {
			return refuseUnconfirmed
		}
		return o.attempt.restore(recoveryResume)
	case restoringSource:
		return o.attempt.restore(recoveryRestoring)
	case otherRow:
		return refuseRunAgain
	}
	// The variants above are every observation; any other confirms nothing, and never resumes (review BC-F4).
	return refuseUnconfirmed
}

// known reports whether r is one of the four relations relation returns.
func (r attemptRelation) known() bool {
	switch r {
	case attemptThisRun, attemptUnknownSameRoute, attemptUnknownOtherRoute, attemptOther:
		return true
	}
	return false
}

// restore is step for a move of this relation that recovery may restore, or the refusal for one it may not. Only the two
// relations listed first allow step; any relation this switch does not list confirms nothing (review BC-F4).
func (r attemptRelation) restore(step recoveryStep) recoveryStep {
	switch r {
	case attemptThisRun, attemptUnknownSameRoute:
		return step
	case attemptOther:
		return refuseRunAgain
	case attemptUnknownOtherRoute:
		return refuseNotThisRun
	}
	return refuseUnconfirmed
}

// observeSource reads the source once: its row and, for a stopping or parked source, whether a running park holds its
// deploy lock. The lock decides, not the phase: the park commits parked before its worker releases the lock (review
// S8-F12, second round). attempt is this run's, or empty when the park's answer was lost.
func (m *migrateRun) observeSource(ctx context.Context, attempt string, parkSeen bool) (recoveryObservation, api.HandoffStatus) {
	c, err := m.source.status(ctx, false)
	switch {
	case err != nil:
		return readFailed{parkSeen: parkSeen}, c
	case c.Phase == "":
		if _, parsed := parseSourceMove(c); !parsed {
			return readFailed{parkSeen: parkSeen}, c
		}
		return noMove{}, c
	case c.Side != "source":
		return otherRow{}, c
	case hasPhase(c.Phase, "stopping", "parked"):
		running, err := m.source.parkRunning(ctx)
		if err != nil {
			return readFailed{parkSeen: parkSeen}, c
		}
		return stoppedSource{attempt: m.relation(c, attempt), parkRunning: running}, c
	case c.Phase == "restoring":
		return restoringSource{attempt: m.relation(c, attempt)}, c
	}
	return otherRow{}, c
}

// relation relates the source's move to this run's attempt, or, with attempt empty, to this run's source and target
// (review S8-F1, third round).
func (m *migrateRun) relation(c api.HandoffStatus, attempt string) attemptRelation {
	switch {
	case attempt != "" && c.Attempt == attempt:
		return attemptThisRun
	case attempt != "":
		return attemptOther
	case c.From == m.srcAddr && c.To == m.selected:
		return attemptUnknownSameRoute
	}
	return attemptUnknownOtherRoute
}

// recoverSource runs recovery within ctx: observe, decide, act, and observe again only after a wait. A wait the budget ends
// is a park recovery could not confirm ended, and nothing is sent (review S8-F14).
func (m *migrateRun) recoverSource(ctx context.Context, attempt string) {
	for parkSeen := false; ; parkSeen = true {
		o, c := m.observeSource(ctx, attempt, parkSeen)
		step := nextRecovery(o)
		if step == recoveryWait {
			if !parkSeen {
				m.begin("restore")
				m.working(migrateParkWait)
			}
			if m.pauseFor(ctx) == nil {
				continue
			}
			step = nextRecovery(budgetEnded{})
		}
		m.actOnRecovery(ctx, step, c)
		return
	}
}

// actOnRecovery takes step with c the source as last observed. recoveryWait, which recoverSource handles, and any step this
// switch does not list are refused as unconfirmed and send nothing (review BC-F4).
func (m *migrateRun) actOnRecovery(ctx context.Context, step recoveryStep, c api.HandoffStatus) {
	switch step {
	case refuseParkRunning:
		m.lines = append(m.lines, "stopped at: restore; "+refuseAbortStopping)
		return
	case recoveryNothing, refuseRunAgain, refuseNotThisRun, recoveryResume, recoveryRestoring:
	default:
		// No resume was sent, so the source is not restoring on this run's account (review S8-F15).
		m.lines = append(m.lines, "stopped at: restore; "+migrateRecoveryUnconfirmed)
		return
	}
	m.c = c
	switch step {
	case recoveryNothing:
		m.lines = append(m.lines, migrateRestored)
		m.parkedLeftLine()
	case refuseRunAgain:
		m.lines = append(m.lines, "stopped at: "+m.stoppedAt+"; "+migrateRunAgain)
	case refuseNotThisRun:
		m.lines = append(m.lines, "stopped at: "+m.stoppedAt+"; "+migrateNotThisRun)
	case recoveryResume:
		m.restored(m.resumeAndRestore(ctx))
	case recoveryRestoring:
		m.restored(m.restoreSource(ctx))
	}
}

// migrateAbortMoveUnconfirmed is --abort's discard step when parseSourceMove refuses the configured agent's answer: the
// discard is tied to the move that answer names, so with none it sends nothing (R472-F2, R472-F6).
const migrateAbortMoveUnconfirmed = "the configured server's answer did not show which move it holds, so no copy on the selected server was discarded"

// migrateParkedLeft follows a restore or an abort of a run that confirmed the selected server holds this move's stopped copy.
const migrateParkedLeft = "the new server keeps this move's stopped copy and the environment's key for a retry; kedgr migrate --cleanup with the new server's --host or --server removes it"

// restored says how the restore recoveryResume or recoveryRestoring ran ended: failed is the step that failed, or "".
func (m *migrateRun) restored(failed string) {
	if failed == "" {
		m.lines = append(m.lines, migrateRestored)
		m.parkedLeftLine()
		m.statefulLine()
	} else {
		m.lines = append(m.lines, restoreFailedLine(failed))
	}
}

// parkedLeftLine says the selected server keeps this move's stopped copy, once this run confirmed it holds one.
func (m *migrateRun) parkedLeftLine() {
	if m.parkedLeft {
		m.lines = append(m.lines, migrateParkedLeft)
	}
}
