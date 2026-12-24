package setup

import (
	"context"
	"errors"
	"fmt"

	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// MovedRemovalSteps runs RemovalSteps(true) for the copy a move left behind, on the server being cleaned. It replaces
// cli_config with finish, which only clears the removal record: the local CLI entry for the environment names another
// server than the one being cleaned, where the environment runs, and cleanup must not touch it. It resumes from its own
// record through prepareRemoval (plan-39 slice 7). moved is what the cleanup checked, which the record keeps (review
// S9-F1).
func MovedRemovalSteps(moved MovedCopy) []Step {
	var steps []Step
	for _, step := range RemovalSteps(true) {
		switch step.Name {
		case "check":
			step.Run = func(ctx context.Context, s *Session) (string, string, error) {
				s.origin = cleanupRemoval{moved: moved}
				return prepareRemoval(ctx, s, true)
			}
		case "cli_config":
			step = Step{"finish", finishMovedRemoval}
		}
		steps = append(steps, step)
	}
	return steps
}

// movedCopy reads the environment's state and returns its probe when it is a copy of kind, and the refusal otherwise: a
// moved removal of a copy that a finished move has not cleared is refused (plan-39 §10 A9-4, N39-1), and a cleanup of
// any other kind refuses any state but that copy.
func (s *Session) movedCopy(ctx context.Context, id scope.ID, stateDir string, kind CopyKind) (state.HandoffProbe, error) {
	if kind == HostedCopy {
		return s.hostedCopy(ctx, id, stateDir)
	}
	p, err := s.handoffState(ctx, stateDir)
	switch {
	case err != nil:
		return p, err
	case kind.holds(p):
		return p, nil
	case kind != ClearedCopy:
		return p, errNotCheckedCopy
	case p.HasRow && p.Handoff.Side == state.HandoffSource &&
		(p.Handoff.Phase == state.HandoffStopping || p.Handoff.Phase == state.HandoffParked || p.Handoff.Phase == state.HandoffMoved):
		return p, ErrMoveNotFinished
	}
	return p, fmt.Errorf("%s on this server has not moved: use kedgr setup --remove", id)
}

var errCopyUnread = errors.New("the stopped copy of a move to this server: nothing was changed")

// refuseParkedCopy refuses kedgr setup --remove of the stopped copy a move left on its new server: only cleanup asks the
// old server whether the move was given up, and removes the volumes the move imported (#496). An agent without the
// handoff-state helper is older than kedgr migrate, so it holds no such copy, and the probe is nil.
func (s *Session) refuseParkedCopy(ctx context.Context, id scope.ID, stateDir string) (*state.HandoffProbe, error) {
	p, err := s.handoffState(ctx, stateDir)
	var transport *SSHTransportError
	switch {
	case errors.Is(err, ErrHelperTooOld):
		return nil, nil
	case errors.As(err, &transport):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("could not read whether %s is %w", id, errCopyUnread)
	case ParkedTargetCopy.holds(p):
		return nil, fmt.Errorf("%s is the stopped copy of a move to this server: finish the move with kedgr migrate or, if the move was given up, remove this copy with kedgr migrate --cleanup", id)
	}
	return &p, nil
}

// recheckParkedCopy runs on every resume of a parked copy's removal, before and after the configuration swap: while
// state.db is at the recorded path it must still be the parked target copy of the recorded attempt, since a new move
// may have installed its own copy there since. A state already removed passes, so a cut removal still finishes.
func (s *Session) recheckParkedCopy(ctx context.Context, rec removal, moved MovedCopy) error {
	pf, err := probePaths(ctx, s.R, rec.StateDir, rec.KeyFile)
	if err != nil {
		return err
	}
	if !pf.StateDB {
		return nil
	}
	p, err := s.handoffState(ctx, rec.StateDir)
	if err != nil {
		return err
	}
	if !ParkedTargetCopy.holds(p) || p.Handoff.Attempt != moved.Attempt {
		return fmt.Errorf("the state at %s is no longer the stopped copy this cleanup recorded: keep %s and check the server by hand", rec.StateDir, removalRecordPath(rec.ID))
	}
	return nil
}

// ErrMoveNotFinished refuses cleanup of a copy whose move is still open: stopping, parked or moved on the source.
var ErrMoveNotFinished = errors.New("the new server has not finished taking over this environment: run kedgr migrate first")

// finishMovedRemoval clears the removal record and keeps the local CLI entry.
func finishMovedRemoval(ctx context.Context, s *Session) (string, string, error) {
	if err := cleanupReady(s); err != nil {
		return "", "", err
	}
	if s.DryRun {
		return StatusWouldChange, "would clear the removal record and keep the local CLI entry for " + s.removal.ID.String(), nil
	}
	if err := clearRemovalRecord(ctx, s); err != nil {
		return "", "", err
	}
	return StatusChanged, "cleared the removal record and kept the local CLI entry for " + s.removal.ID.String(), nil
}
