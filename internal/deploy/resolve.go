package deploy

import (
	"context"
	"database/sql"
	"errors"

	"kedgr/internal/api"
	"kedgr/internal/logctx"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type RecoveryStep = api.RecoveryStep
type RecoveryReport = api.RecoveryReport

// ResolveRecovery reports what a stuck operation left in flight and, unless dryRun, finishes it as failed.
func (c *Controller) ResolveRecovery(ctx context.Context, actor Actor, id, note string, dryRun bool) (RecoveryReport, error) {
	if !actor.Admin {
		return RecoveryReport{}, errResolveAdmin
	}
	if c.Store == nil {
		return RecoveryReport{}, errors.New("state unavailable")
	}
	c.recoverMu.Lock()
	defer c.recoverMu.Unlock()
	op, err := c.Store.Active(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return RecoveryReport{}, errNotRecovering
	}
	if err != nil {
		return RecoveryReport{}, err
	}
	if op.ID != id || op.State != "recovery_required" {
		return RecoveryReport{}, errNotRecovering
	}
	intents, err := c.Store.Intents(ctx, op.ID)
	if err != nil {
		return RecoveryReport{}, err
	}
	report := RecoveryReport{
		OperationID:  op.ID,
		Kind:         op.Kind,
		App:          op.App,
		Error:        op.Err,
		SchemaBefore: op.SchemaBefore,
		SchemaAfter:  op.SchemaAfter,
		Steps:        make([]RecoveryStep, 0, len(intents)),
	}
	for _, i := range intents {
		report.Steps = append(report.Steps, RecoveryStep{Ordinal: i.Ordinal, Kind: i.Kind, Role: i.Role, Name: i.Name, ServiceID: i.ServiceID, Phase: i.Phase})
	}
	if dryRun {
		return report, nil
	}
	ctx = logctx.With(ctx, c.OperationLogger(op))
	var base state.Outcome
	if !op.Public.IsZero() {
		base.Public = reason.RecordOf(reason.Fixed(reason.RecoveryResolved), op.Public.Reason())
	}
	out := failureOutcomeAt(stepOperationResolution, reason.Fixed(reason.RecoveryResolved), base)
	if op.Public.IsZero() && op.Reason != "" {
		out.Reason = op.Reason
	}
	err = c.reportHistoryMaintenance(ctx, c.Store.ResolveRecovery(ctx, state.Actor{ID: actor.ID, Name: actor.Name, Remote: actor.Remote}, op.ID, note, reason.Fixed(reason.OperationResolution)))
	if errors.Is(err, state.ErrConflict) {
		return RecoveryReport{}, errNotRecovering
	}
	if err != nil {
		return RecoveryReport{}, err
	}
	report.Resolved = true
	c.reportEnd(ctx, op, out, target{})
	return report, nil
}
