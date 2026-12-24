package deploy

import (
	"context"
	"errors"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// The refusals of a purge on the source, each answered with 409, and its failures. A purge runs only from kedgr migrate
// --cleanup, so its failures name that command (council PB-F2).
var (
	errPurgeState       = reason.Fixed(reason.HandoffPurgeState)
	errPurgeVolume      = reason.Fixed(reason.HandoffPurgeVolumeFailed)
	errPurgeInterrupted = reason.Fixed(reason.HandoffPurgeInterrupted)
	// ErrPurgeRunning refuses a cleanup that meets an earlier one's purge.
	ErrPurgeRunning error = api.NewError(409, "conflict", "an earlier purge of the moved volumes is still running: run kedgr migrate --cleanup again when it has finished", nil)
)

// handoffPurgeKind is the operation that removes a finished move's volumes on its source. The gate admits it in any phase;
// the controller admits it only on the completed source of its attempt.
const handoffPurgeKind = "handoff_purge"

// checkPurge refuses a purge of attempt anywhere but on the source it left, once the target's completion is stored there.
func (c *Controller) checkPurge(ctx context.Context, attempt string) error {
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return err
	}
	if !ok || h.Attempt != attempt || h.Side != state.HandoffSource || h.Phase != state.HandoffMoved && h.Phase != state.HandoffCleared || !h.Completed() {
		return api.NewError(409, "conflict", errPurgeState.Text(), errPurgeState)
	}
	return nil
}

// HandoffPurge admits PurgeHandoff of the move attempt as an operation, so deleting large volumes does not depend on the
// request that asked for it. While another purge runs it is refused with ErrPurgeRunning.
func (c *Controller) HandoffPurge(ctx context.Context, actor Actor, req Request, attempt string) (state.Operation, error) {
	if _, err := c.soleHost(ctx); err != nil {
		return state.Operation{}, err
	}
	if err := c.checkPurge(ctx, attempt); err != nil {
		return state.Operation{}, err
	}
	req.Kind, req.move = handoffPurgeKind, attempt
	op, _, err := c.Admit(ctx, actor, req)
	if errors.Is(err, state.ErrConflict) {
		err = c.orPurgeRunning(ctx, err)
	}
	return op, err
}

// orPurgeRunning is ErrPurgeRunning when a purge holds the deploy lock, and otherwise err, also when the lock cannot be
// read.
func (c *Controller) orPurgeRunning(ctx context.Context, err error) error {
	if op, activeErr := c.Store.Active(ctx); activeErr == nil && op.Kind == handoffPurgeKind && op.State == "running" {
		return ErrPurgeRunning
	}
	return err
}

func (c *Controller) runHandoffPurge(ctx context.Context, actor Actor, req Request) state.Outcome {
	err := c.PurgeHandoff(ctx, state.Actor{ID: actor.ID, Name: actor.Name, Remote: actor.Remote}, req.move)
	switch {
	case err == nil:
		return state.Outcome{State: "succeeded"}
	case errors.Is(err, errPurgeVolume):
		return failedAt(stepRemoveVolume, errPurgeVolume)
	}
	return failedAt(stepRemoveRecording, refusalOr(err, errRemoveState))
}

// PurgeHandoff removes, on a moved source whose target's completion is stored, the volumes the move copied, then marks
// the move cleared (plan-39 N39-7, C39-2, C39-15). A recorded volume Docker no longer holds counts as purged. One that
// Docker holds and sameVolume proves is the one recorded at park is removed and confirmed gone. Any other volume under
// that name, or one whose identity cannot be proven, is kept and recorded foreign. Each volume's outcome is recorded as it
// happens, so a purge cut short runs again from where it stopped. A cleared source changes nothing.
func (c *Controller) PurgeHandoff(ctx context.Context, actor state.Actor, attempt string) error {
	sole, err := c.soleHost(ctx)
	if err != nil {
		return err
	}
	if err := c.checkPurge(ctx, attempt); err != nil {
		return err
	}
	vols, err := c.Store.HandoffVolumes(ctx)
	if err != nil {
		return err
	}
	ve, canRemove := sole.(purgeEngine)
	for _, v := range vols {
		if v.Status != "" {
			continue
		}
		if !canRemove {
			return errPurgeVolume
		}
		status, err := c.purgeVolume(ctx, ve, v)
		if err != nil {
			logctx.From(ctx, c.Log).WarnContext(ctx, "handoff volume not removed", "failure", "docker")
			return errPurgeVolume
		}
		if err := c.Store.MarkPurged(ctx, attempt, v.Name, status); err != nil {
			return err
		}
	}
	return c.Store.ClearHandoff(ctx, actor, attempt)
}

// purgeEngine is the part of the Docker API a purge uses.
type purgeEngine interface {
	volumeEngine
	InspectVolume(context.Context, string) (engine.VolumeInfo, error)
}

// purgeVolume removes the recorded volume v when Docker still holds that very volume (sameVolume), and says what became
// of it.
func (c *Controller) purgeVolume(ctx context.Context, ve purgeEngine, v state.HandoffVolume) (string, error) {
	live, err := ve.InspectVolume(ctx, v.Name)
	switch {
	case statusIs(err, 404):
		return state.VolumePurged, nil
	case err != nil:
		return "", err
	case !sameVolume(v, live):
		return state.VolumeForeign, nil
	}
	if err := ve.RemoveVolume(ctx, v.Name); err != nil && !statusIs(err, 404) {
		return "", err
	}
	if _, err := ve.InspectVolume(ctx, v.Name); !statusIs(err, 404) {
		return "", errors.Join(err, errors.New("volume still present"))
	}
	return state.VolumePurged, nil
}
