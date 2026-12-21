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

// The refusals of a purge on the source, each answered with 409, and its failure. A purge runs only from kedgr migrate
// --cleanup, so its failure names that command (council PB-F2).
var (
	errPurgeState  = reason.Fixed(reason.HandoffPurgeState)
	errPurgeVolume = reason.Fixed(reason.HandoffPurgeVolumeFailed)
)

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
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return err
	}
	if !ok || h.Attempt != attempt || h.Side != state.HandoffSource || h.Phase != state.HandoffMoved && h.Phase != state.HandoffCleared || !h.Completed() {
		return api.NewError(409, "conflict", errPurgeState.Text(), nil)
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
