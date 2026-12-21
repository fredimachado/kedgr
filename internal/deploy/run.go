package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// runStopGrace is the seconds a run that ran past its time limit gets to stop on SIGTERM before Docker kills it.
const runStopGrace = 10

// runOrdinal is the journal ordinal of a run's container; its output follows at runOrdinal+1. It is after the ordinals of an
// exec and a schema revert, which an operation of its own kind never shares.
const runOrdinal = 30100

const (
	errRunCommand     Refusal = "run requires a command after --"
	errRunTimeout     Refusal = "timeout must be from 1s to 24h"
	errRunCompose     Refusal = "run is for image apps; use exec --service"
	errRunRoles       Refusal = "the app has several roles: name one with --role"
	errRunRoleUnknown Refusal = "role is not a role of the app"
	errRunNonzero     Refusal = "run returned nonzero"
	errRunPrepare     Refusal = "run preflight failed"
)

// errRunNotDeployed is the refusal of a remove of an app that is not deployed, for a run of one too.
const errRunNotDeployed = errRemoveNotDeployed

// runEngine is what a run needs of Docker beyond the one-off container calls: removing the container once its output is kept.
type runEngine interface {
	oneOffEngine
	RemoveContainer(context.Context, string) error
}

// runTarget is the release, role and time limit resolved for a run. A post-deploy backup can supply its verified release;
// other runs use the applied release.
type runTarget struct {
	Release  state.Release
	Manifest manifest.Manifest
	Role     string
	Limits   *manifest.Resources
	Volumes  []string
	Timeout  time.Duration
}

func (c *Controller) runTarget(ctx context.Context, req Request) (runTarget, error) {
	if len(req.Command) == 0 || req.Command[0] == "" {
		return runTarget{}, errRunCommand
	}
	timeout, err := manifest.ParseCommandTimeout(req.Timeout)
	if err != nil {
		return runTarget{}, errRunTimeout
	}
	if c.Store == nil {
		return runTarget{}, errors.New("state unavailable")
	}
	t := runTarget{Timeout: timeout}
	if verified, ok := jobs.VerifiedFromContext(ctx); ok && verified.App == req.App {
		t.Release = state.Release{App: verified.App, Digest: verified.Image, Tag: verified.Tag}
		t.Manifest = verified.Manifest
	} else {
		release, err := c.Store.Applied(ctx, req.App)
		if errors.Is(err, sql.ErrNoRows) {
			return runTarget{}, errRunNotDeployed
		}
		if err != nil {
			return runTarget{}, errors.New("applied release unavailable")
		}
		t.Release = release
		if json.Unmarshal(release.Manifest, &t.Manifest) != nil {
			return runTarget{}, errors.New("applied manifest unavailable")
		}
	}
	app, ok := t.Manifest.Apps[req.App]
	if !ok {
		return runTarget{}, errRunNotDeployed
	}
	if app.Kind == "compose" {
		return runTarget{}, errRunCompose
	}
	t.Role = req.Role
	if t.Role == "" {
		if len(app.Roles) != 1 {
			return runTarget{}, errRunRoles
		}
		for name := range app.Roles {
			t.Role = name
		}
	}
	role, ok := app.Roles[t.Role]
	if !ok {
		return runTarget{}, errRunRoleUnknown
	}
	t.Limits, t.Volumes = role.Resources, role.Volumes
	return t, nil
}

// prepareRun resolves a role, leases its named mounts, and then makes sure its image is present.
func (c *Controller) prepareRun(ctx context.Context, req Request) (runTarget, preparedPlan, reservation, error) {
	t, err := c.runTarget(ctx, req)
	if err != nil {
		return runTarget{}, preparedPlan{}, reservation{}, err
	}
	p, err := c.prepareExecution(ctx, Request{DeployRequest: api.DeployRequest{App: req.App, Manifest: t.Manifest}}, Plan{Image: t.Release.Digest, Tag: t.Release.Tag})
	if err != nil {
		return runTarget{}, preparedPlan{}, reservation{}, errRunPrepare
	}
	reserved, err := c.reserveOneOffMounts(ctx, p, t.Volumes)
	if err != nil {
		return runTarget{}, preparedPlan{}, reservation{}, err
	}
	transferred := false
	defer func() {
		if !transferred {
			capCtx, done := captureContext(ctx)
			defer done()
			c.dropReservation(capCtx, reserved)
		}
	}()
	if _, failure, err := c.ensureImage(ctx, p, []manifest.Where{t.Manifest.RoleWhere(req.App, t.Role)}); err != nil {
		// Transitional until slice 4 part 3 converts placement refusals to reason.Reason.
		var r Refusal
		if failure.Code() == reason.PlacementCheckFailed && errors.As(err, &r) && placementRefusal(r) && r != errPlacementCheck {
			return runTarget{}, preparedPlan{}, reservation{}, r
		}
		return runTarget{}, preparedPlan{}, reservation{}, refusalOr(failure, reason.Fixed(reason.ImageInspectionFailed))
	}
	transferred = true
	return t, p, reserved, nil
}

// planRun is the dry run and the approval plan of a run: the applied release's image and the role, never a container, so the
// plan stays the same between a hold and its approval.
func (c *Controller) planRun(ctx context.Context, actor Actor, req Request) (Plan, error) {
	if !actor.Admin {
		return Plan{}, errors.New("administrator required")
	}
	t, err := c.runTarget(ctx, req)
	if err != nil {
		return Plan{}, err
	}
	return Plan{App: req.App, Image: t.Release.Digest, Tag: t.Release.Tag, Roles: []string{t.Role}, Command: req.Command}, nil
}

// runRun runs the command in a new container of the applied release and removes the container once its output is recorded.
func (c *Controller) runRun(ctx context.Context, op state.Operation, actor Actor, req Request) (outcome state.Outcome) {
	ctx = withHostScope(ctx)
	if !actor.Admin {
		return failedAt(stepRunAuthorization, "administrator required")
	}
	t, p, reserved, err := c.prepareRun(ctx, req)
	if err != nil {
		if r, ok := reason.From(err); ok {
			return failureAt(stepRunPrepare, r)
		}
		// Transitional until slice 4 part 3 converts placement refusals to reason.Reason.
		var r Refusal
		if errors.As(err, &r) && placementRefusal(r) {
			return failedWithStepReason(stepRunPrepare, string(r))
		}
		return failedAt(stepRunPrepare, publicOr(err, errRunPrepare).Error())
	}
	defer func() {
		capCtx, done := captureContext(ctx)
		defer done()
		c.dropReservation(capCtx, reserved)
	}()
	h, server, err := c.oneOffHost(ctx, p, t.Role, t.Volumes)
	if err != nil {
		return failedAt(stepRunPlacement, publicOr(err, errRunPrepare).Error())
	}
	e, ok := h.(runEngine)
	if !ok {
		return failedAt(stepRunCapability, "one-off containers unavailable")
	}
	redact, ok := c.redactor(ctx)
	if !ok {
		return failedAt(stepRunRedaction, "secret redaction unavailable")
	}
	_, runErr := c.runOneOff(ctx, op.ID, p, oneOff{Ordinal: runOrdinal, Kind: "run", Role: t.Role, Argv: req.Command, Timeout: t.Timeout, Resources: t.Limits, Volumes: t.Volumes, host: h, server: server})
	container, exit, finished, err := c.runContainer(ctx, op.ID)
	if err != nil {
		return state.Outcome{State: "recovery_required", Err: "run journal requires recovery"}
	}
	outcome = failedAt(stepRunExecution, string(errRunNonzero))
	switch {
	case runErr == nil:
		outcome = state.Outcome{State: "succeeded"}
	case isCancelled(runErr):
		// The container was stopped when the cancel was accepted. Its output so far is kept, as for a run that timed out.
		outcome.Err = errCancelled
	case finished:
		// The command ran to an end with a non-zero exit code.
	case errors.Is(runErr, ErrOneOffUncertain):
		// The command may still be running: stop it so its output is complete, and so the lock is not released under it.
		if container != "" {
			stopCtx, cancel := captureContext(ctx)
			err = e.StopContainer(stopCtx, container, runStopGrace)
			cancel()
			var status *engine.StatusError
			if err != nil && (!errors.As(err, &status) || status.Code != 404) {
				return state.Outcome{State: "recovery_required", Err: "one-off outcome uncertain"}
			}
		}
		exit = -1
		outcome.Err = "one-off outcome uncertain"
		var failure *oneOffFailure
		if errors.As(runErr, &failure) && strings.Contains(failure.diagnostic.Error, errTimedOut) {
			outcome = failedAt(stepRunTimeout, "run timed out after "+t.Timeout.String())
		}
	default:
		return failedAt(stepRunPrepare, "run preflight failed")
	}
	if container != "" {
		if err = c.recordRunOutput(ctx, e, op.ID, req.Command, container, exit, redact); err != nil {
			return state.Outcome{State: "recovery_required", Err: "run result unavailable"}
		}
		rmCtx, cancel := captureContext(ctx)
		_ = e.RemoveContainer(rmCtx, container) //nolint:errcheck // The recorded command output and exit status determine the operation outcome.
		cancel()
	}
	return outcome
}

// runContainer reads what the journal says of a run's container: its ID, and its exit code once the command has finished. The
// ID is empty when no container was created. A container that was never confirmed is named, so the name stands for it.
func (c *Controller) runContainer(ctx context.Context, opID string) (id string, exit int, finished bool, err error) {
	steps, err := c.Store.Intents(ctx, opID)
	if err != nil {
		return "", 0, false, err
	}
	for _, step := range steps {
		if step.Kind != "oneoff" || step.Ordinal != runOrdinal {
			continue
		}
		var receipt struct {
			ID   string `json:"id"`
			Exit int    `json:"exit"`
		}
		if len(step.Receipt) > 0 && json.Unmarshal(step.Receipt, &receipt) != nil {
			return "", 0, false, errors.New("invalid one-off receipt")
		}
		if receipt.ID == "" {
			return step.Name, 0, false, nil
		}
		return receipt.ID, receipt.Exit, step.Phase == "finished", nil
	}
	return "", 0, false, nil
}

// recordRunOutput reads the container's output, redacts it and journals it with the exit code as the operation's output,
// which the output route serves. The record has the shape of an exec's, so the same route and recovery serve both.
func (c *Controller) recordRunOutput(ctx context.Context, e runEngine, opID string, command []string, container string, exit int, redact func(string) string) error {
	readCtx, cancel := captureContext(ctx)
	logs, err := e.ContainerLogs(readCtx, container)
	cancel()
	output := redact(string(logs))
	if err != nil {
		output = "[output unavailable]"
	}
	desired, err := json.Marshal(struct {
		Command     []string `json:"command"`
		ContainerID string   `json:"container_id"`
	}{command, container})
	if err != nil {
		return err
	}
	intent := state.Intent{Ordinal: runOrdinal + 1, Kind: "exec", Name: container, Desired: desired}
	if err = c.Store.RecordIntent(ctx, opID, intent); err != nil {
		return err
	}
	receipt, err := json.Marshal(api.OperationOutput{Output: output, ExitCode: exit})
	if err != nil {
		return err
	}
	if err = c.Store.MarkStep(ctx, opID, intent.Ordinal, "finished", receipt); err != nil {
		return err
	}
	data, err := json.Marshal(api.ExitCodeEvent{ExitCode: exit})
	if err != nil {
		return err
	}
	return c.Store.AppendEvent(ctx, opID, state.Event{Kind: "exec_finished", Data: data})
}
