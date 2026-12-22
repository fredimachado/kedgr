package deploy

import (
	"context"
	"encoding/json"
	"errors"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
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

// A removed service can no longer be resolved by Docker's service filter. Require a successful complete inventory
// without nonterminal tasks before clearing its binding; desired=remove alone does not mean a task has stopped.
func (c *Controller) waitRemovedTasks(ctx context.Context, id string) error {
	reader, ok := c.engine().(interface {
		RemovedServiceTasks(context.Context, string) ([]engine.ServiceTask, error)
	})
	if !ok {
		return errors.New("task inspection failed")
	}
	pace := newPacer(c.engine(), serviceEvents(id))
	defer pace.close()
	for {
		tasks, err := reader.RemovedServiceTasks(ctx, id)
		if err != nil {
			return errors.New("task inspection failed")
		}
		if ctx.Err() != nil {
			return errServiceDrainDeadline
		}
		drained := true
		for _, task := range tasks {
			if task.ServiceID == id && !taskEnded(task.State) {
				drained = false
				break
			}
		}
		if drained {
			return nil
		}
		if !pace.wait(ctx) {
			return errServiceDrainDeadline
		}
	}
}
