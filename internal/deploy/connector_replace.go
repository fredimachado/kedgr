package deploy

import (
	"context"
	"encoding/json"
	"errors"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/observation"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

const (
	connectorRemoveKind  = "connector_remove"
	connectorReplaceNote = "connector replaced: switching between every_server and a fixed replica count restarts it, so the tunnel is briefly down"
)

var (
	errConnectorReplace         = reason.Fixed(reason.ConnectorReplaceFailed)
	errConnectorReplaceRecovery = reason.Fixed(reason.ConnectorReplaceRecovery)
)

func connectorModeChanges(req Request, role string, spec json.RawMessage) bool {
	if !req.Manifest.Connector || req.App != manifest.ConnectorAppName {
		return false
	}
	_, global := req.Manifest.RoleWhere(req.App, role).(manifest.EveryServer)
	return global != isGlobalSpec(spec)
}

func (c *Controller) planConnectorReplacement(ctx context.Context, req Request) (bool, error) {
	if !req.Manifest.Connector || req.App != manifest.ConnectorAppName {
		return false, nil
	}
	bindings, err := c.Store.Bindings(ctx, req.App)
	if err != nil {
		return false, err
	}
	for _, b := range bindings {
		live, err := c.engine().InspectService(ctx, b.Name)
		if serviceMissing(err) {
			continue
		}
		if err != nil || live.ID != b.ServiceID || !ownedBinding(live.Spec, req.Manifest.Project, c.Environment, b) {
			return false, errors.New("bound service unavailable")
		}
		if connectorModeChanges(req, b.Role, live.Spec) {
			return true, nil
		}
	}
	return false, nil
}

func (c *Controller) replaceConnectorRole(ctx context.Context, opID string, prior state.Intent) error {
	// Removal has its own ordinal; the ordinary create keeps its role ordinal for verification and compensation.
	i := state.Intent{Ordinal: 8000 + prior.Ordinal, Kind: connectorRemoveKind, Role: prior.Role, Name: prior.Name, ServiceID: prior.ServiceID, Generation: prior.Generation, Before: prior.Before, Desired: json.RawMessage(`{}`)}
	if err := c.cross(ctx, opID, i, reasonConnectorReplace); err != nil {
		return beforeServiceMutation{err}
	}
	return c.finishConnectorReplacement(ctx, opID, i)
}

// finishConnectorReplacement also replays an interrupted removal. The service-name claim stays held throughout the gap.
// A finished removal guarantees that neither an applied release nor a binding points at the deleted service.
func (c *Controller) finishConnectorReplacement(ctx context.Context, opID string, i state.Intent) error {
	ctx, cancel := context.WithTimeout(ctx, removeServiceWait)
	defer cancel()
	pace := newPacer(c.engine(), serviceEvents(i.ServiceID))
	defer pace.close()
	live, err := c.engine().InspectService(ctx, i.Name)
	if err == nil {
		if live.ID != i.ServiceID || !sameSpec(live.Spec, i.Before) {
			return errConnectorReplaceRecovery
		}
		commitCtx, stop := context.WithTimeout(ctx, removeServiceCommitTimeout)
		err = c.engine().DeleteService(commitCtx, i.ServiceID)
		stop()
	}
	if err != nil && !serviceMissing(err) {
		return err
	}
	for {
		_, nameErr := c.engine().InspectService(ctx, i.Name)
		gone, err := c.boundServiceGone(ctx, state.Binding{Name: i.Name, ServiceID: i.ServiceID}, nameErr)
		if err != nil {
			return err
		}
		if gone {
			break
		}
		if nameErr != nil && !serviceMissing(nameErr) {
			return nameErr
		}
		if !pace.wait(ctx) {
			return errConnectorReplaceRecovery
		}
	}
	if err := c.waitRemovedTasks(ctx, i.ServiceID); err != nil {
		return err
	}
	if err := c.Store.ForgetApp(ctx, opID, manifest.ConnectorAppName); err != nil {
		return err
	}
	return c.Store.MarkStep(ctx, opID, i.Ordinal, "finished", json.RawMessage(`{}`))
}

// waitRemovedTasks returns nil only when the deleted service is proven to have no task that may still run. Tasks that may
// run are waited for; an inconclusive list ends the wait, so that recovery reads again while the binding still exists.
func (c *Controller) waitRemovedTasks(ctx context.Context, id string) error {
	type drainDecision uint8
	const (
		drainUnknown drainDecision = iota
		drainPending
		drainComplete
	)
	reader, ok := c.engine().(engine.RemovedTaskReader)
	if !ok {
		return errors.New("task inspection failed")
	}
	source := engine.RemovedService(reader)
	pace := newPacer(c.engine(), serviceEvents(id))
	defer pace.close()
	for {
		decision := observation.Fold(engine.ObserveServiceTasks(ctx, id, source),
			func([]engine.ServiceTask) drainDecision { return drainPending },
			func() drainDecision { return drainComplete },
			func(string) drainDecision { return drainUnknown },
		)
		if ctx.Err() != nil {
			return errServiceDrainDeadline
		}
		switch decision {
		case drainComplete:
			return nil
		case drainUnknown:
			return errors.New("task inspection failed")
		}
		if !pace.wait(ctx) {
			return errServiceDrainDeadline
		}
	}
}
