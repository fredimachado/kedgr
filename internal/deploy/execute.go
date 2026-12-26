package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/distribution/reference"
	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/registrycheck"
	"kedgr/internal/state"
)

type preflightFailure struct {
	check    string
	category string
	err      error
	cause    error
}

func (e *preflightFailure) Error() string { return e.err.Error() }
func (e *preflightFailure) Unwrap() error { return e.err }

func resolutionFailure(check string, cause error) *preflightFailure {
	classification := registrycheck.ClassifyResolution(cause)
	public := classification.Reason()
	return &preflightFailure{
		check:    check,
		category: classification.Category(),
		err:      api.OperationFailure(public.Text(), public),
		cause:    cause,
	}
}

func preflightCheck(check string, err error) error {
	var failure *preflightFailure
	if errors.As(err, &failure) {
		return err
	}
	return &preflightFailure{check: check, category: "check failed", err: err}
}

func (c *Controller) recordPreflight(ctx context.Context, opID, fallback string, err error) {
	check, category := fallback, "check failed"
	var failure *preflightFailure
	if errors.As(err, &failure) {
		check, category = failure.check, failure.category
	}
	captureCtx, cancel := captureContext(ctx)
	defer cancel()
	c.storeDiagnostics(captureCtx, opID, []Diagnostic{{Kind: "preflight", Name: check, Error: category, Captured: time.Now().UTC()}})
}

type roleWork struct {
	intent   state.Intent
	replicas int
	replace  bool
	// Recovery allowance if this role and every earlier role in the rollout need to be unwound.
	recoveryAllowance time.Duration
	// readiness is the role's readiness policy, checked before the barrier. Nil: the role sets none.
	readiness   *manifest.ReadinessPolicy
	unit        int
	first, last bool
}

func (c *Controller) execute(ctx context.Context, op state.Operation, actor Actor, req Request) {
	var outcome state.Outcome
	var t target
	switch {
	case req.Kind == "rollback" && req.RevertSchema:
		// A schema revert is a migration from start to end, so a cancel is refused for all of it.
		if _, err := c.enter(ctx, reasonRevert); err != nil {
			outcome = failedAt(stepRollbackEnter, reason.Fixed(reason.DeployPreflightFailed))
			break
		}
		outcome = c.runSchemaRevert(ctx, op, actor, req)
	case req.Kind == "rollback":
		resolved, err := c.rollbackRequest(ctx, req)
		if err != nil {
			outcome = failedAt(stepRollbackRelease, refusalOr(err, reason.Fixed(reason.RollbackNoEarlierRelease)))
			break
		}
		resolved.Kind = "deploy"
		// The alert settings are the environment's, which a rollback never changes, so its manifest does not decide them.
		outcome, t = c.runDeploy(ctx, op, actor, resolved, true)
		if t.Tag == "" {
			t.Tag = resolved.recordTag
		}
	default:
		t.Manifest = &req.Manifest
		resolved, err := c.resolveKeepVersion(ctx, req)
		if err != nil {
			cat := reason.Fixed(reason.DeployPreflightFailed)
			if r, ok := reason.From(err); ok && r.Code() == reason.DeployKeepChanged {
				cat = r
			}
			outcome = failedAt(stepDeployVersion, cat)
			break
		}
		outcome, t = c.runDeploy(ctx, op, actor, resolved, false)
		t.Manifest = &resolved.Manifest
	}
	c.finishWorker(ctx, op, outcome, t)
}

func deployDrainTimeout(app manifest.App) string {
	if app.Deploy.DrainTimeout == "" {
		return "30s"
	}
	return app.Deploy.DrainTimeout
}

// releaseRoleSpec is the Swarm service of a role at the release that prepared describes, as a deploy sends it. operation is
// the generation label of the spec. A deploy and the drift check both build a role's spec here, so what a deploy would send
// and what the check expects are the same.
func (c *Controller) releaseRoleSpec(prepared preparedPlan, img engine.Image, role, operation string) (json.RawMessage, error) {
	req := prepared.Request
	app := req.Manifest.Apps[req.App]
	drain := deployDrainTimeout(app)
	order, _ := app.UpdateOrder(role)
	return serviceSpec(c.Environment, req.Manifest.Project, req.App, role, req.Manifest.ServiceName(c.Environment, req.App, role), operation, prepared.NetworkID, prepared.Image, func(v string) string { return req.Manifest.VolumeName(c.Environment, v) }, prepared.containerEnv(role), app.Roles[role], req.Manifest.RoleWhere(req.App, role), order, drain, img.Healthcheck, prepared.LogDriver)
}

// releaseSettings is the environment settings that the release of req applies: the environment scope of its manifest. A rollback
// applies none, since its manifest is an old one, and neither does the ingress connector's deploy, whose manifest Kedgr
// builds and holds nothing of the environment.
func releaseSettings(req Request, rollback bool) (*state.Settings, error) {
	if rollback || req.App == manifest.ConnectorAppName {
		return nil, nil
	}
	return state.NewSettings(req.Manifest, req.Commit, req.Modified)
}

func (c *Controller) monitorHold() time.Duration {
	if c.rolloutHold != nil {
		return *c.rolloutHold
	}
	return rolloutMonitor
}

// runDeploy rolls out req and returns the outcome for the caller to record, and the image and tag it planned, when it got as
// far as a plan. A rollback runs no migration steps.
func (c *Controller) runDeploy(ctx context.Context, op state.Operation, actor Actor, req Request, rollback bool) (outcome state.Outcome, planned target) {
	ctx = withHostScope(ctx)
	if err := c.refuseStatefulDrop(ctx, req); err != nil {
		c.recordPreflight(ctx, op.ID, "stateful designation", err)
		outcome = failedAt(stepDeployStateful, refusalOr(err, reason.Fixed(reason.DeployPreflightFailed)))
		return // failed with no Release, which Finish accepts
	}
	if composeRequest(req) {
		outcome = c.runCompose(ctx, op, actor, req, rollback)
		return
	}
	checkCtx, stopCheck := interruptible(ctx)
	p, err := c.plan(checkCtx, actor, req)
	stopCheck()
	if err != nil {
		c.recordPreflight(ctx, op.ID, "deployment plan", err)
		outcome = failedAt(stepDeployPlan, refusalOr(err, reason.Fixed(reason.DeployPreflightFailed)))
		return
	}
	if c.Reserve != nil {
		claims, err := c.reserveNames(ctx, req)
		if err != nil {
			c.recordPreflight(ctx, op.ID, "name reservation", err)
			outcome = failedAt(stepDeployReservation, refusalOr(err, reason.Fixed(reason.DeployPreflightFailed)))
			return
		}
		defer func() {
			settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			c.dropReservation(settleCtx, claims)
		}()
	}
	planned = target{Image: p.Image, Tag: p.Tag}
	if req.Adopt {
		return c.runAdoption(ctx, op, req, rollback), planned
	}

	d := deployRun{opID: op.ID, rollback: rollback}
	if !c.prepareDeployRoles(ctx, &d, req, p) {
		return d.outcome, planned
	}
	if !c.ensureDeployVolumes(ctx, &d) {
		return d.outcome, planned
	}
	if !c.runDeployPre(ctx, &d) {
		return d.outcome, planned
	}
	if !c.rollDeployRoles(ctx, &d) {
		return d.outcome, planned
	}
	verifyCtx, stopVerify := context.WithDeadline(ctx, d.deadline)
	defer stopVerify()
	if !c.verifyDeployRoles(ctx, verifyCtx, &d) {
		return d.outcome, planned
	}
	if !c.readyDeployRoles(ctx, verifyCtx, &d) {
		return d.outcome, planned
	}
	if !c.crossDeployBarrier(ctx, verifyCtx, &d, p.Tag) {
		return d.outcome, planned
	}
	c.finishDeployRelease(ctx, &d)
	return d.outcome, planned
}

// boundServiceGone reports whether a bound service was removed: its name and its recorded ID are both unknown to Docker.
func (c *Controller) boundServiceGone(ctx context.Context, b state.Binding, nameErr error) (bool, error) {
	var status *engine.StatusError
	if !errors.As(nameErr, &status) || status.Code != 404 {
		return false, nil
	}
	_, err := c.engine().InspectService(ctx, b.ServiceID)
	if err == nil {
		return false, nil
	}
	if errors.As(err, &status) && status.Code == 404 {
		return true, nil
	}
	return false, err
}

// ensureImage inspects a pinned image on every server that may run what is placed by wheres, and pulls it once where the
// server does not hold it.
func (c *Controller) ensureImage(ctx context.Context, p preparedPlan, wheres []manifest.Where) (engine.Image, reason.Reason, error) {
	return c.ensureReference(ctx, p.Image, p.Auth, wheres)
}

// ensureHandoffReference is ensureReference for a move's pull and start, which must know the image is held: an inspect
// counts only with an image ID, and Docker's {} decodes to none (review S4-F8). An ordinary deploy keeps ensureReference's
// answer, which carries on with the reference it prepared (S4-F9).
func (c *Controller) ensureHandoffReference(ctx context.Context, ref string, auth *engine.RegistryAuth) (engine.Image, reason.Reason, error) {
	// A move runs on a cluster of one server (plan section 2.7), whose image host is the agent's.
	img, failure, err := c.ensureReference(ctx, ref, auth, []manifest.Where{manifest.Anywhere{}})
	if err == nil && img.ID == "" {
		return engine.Image{}, reason.Fixed(reason.ImageInspectionFailed), errors.New("image inspection failed")
	}
	return img, failure, err
}

// ensureReference inspects the image ref names on every server of imageHosts(wheres) and pulls it there once, within two
// minutes, when that server does not hold it. Every server is found before any pull, so a server that cannot be used
// refuses with its 4b text and nothing is pulled. A pulled image is recorded as acquired under the server's node ID. The
// image returned is the first server's; a pinned reference is the same image on each. Every other server must show the
// image ID it holds: an inspect that answers {} is pulled there, and must show one after the pull (r1 F4). The first
// server keeps the answer it has always had, an ordinary deploy carrying on with an incomplete one (S4-F9).
func (c *Controller) ensureReference(ctx context.Context, ref string, auth *engine.RegistryAuth, wheres []manifest.Where) (engine.Image, reason.Reason, error) {
	if c.hosts() == nil {
		return engine.Image{}, reason.Fixed(reason.DockerUnavailable), errHostsUnavailable
	}
	hosts, err := c.imageHosts(ctx, wheres)
	if err != nil {
		if r, ok := reason.From(err); ok {
			return engine.Image{}, r, err
		}
		return engine.Image{}, reason.Fixed(reason.PlacementCheckFailed), err
	}
	var first engine.Image
	for i, ih := range hosts {
		img, failure, err := c.ensureOn(ctx, ih, ref, auth, i > 0)
		if err != nil {
			return img, failure, err
		}
		if i == 0 {
			first = img
		}
	}
	return first, reason.Reason{}, nil
}

// ensureOn is ensureReference on one server. With needID, an inspect without an image ID does not show the image held, so
// the server pulls it.
func (c *Controller) ensureOn(ctx context.Context, ih pullTarget, ref string, auth *engine.RegistryAuth, needID bool) (engine.Image, reason.Reason, error) {
	h := ih.Host
	img, err := h.InspectImage(ctx, ref)
	if err == nil && (img.ID != "" || !needID) {
		return img, reason.Reason{}, nil
	}
	var status *engine.StatusError
	if err != nil && (!errors.As(err, &status) || status.Code != 404) {
		return img, reason.Fixed(reason.ImageInspectionFailed), err
	}
	waitCtx, stop := interruptible(ctx)
	pullCtx, cancel := context.WithTimeout(waitCtx, 2*time.Minute)
	err = h.PullImage(pullCtx, ref, auth)
	cancel()
	stop()
	if err != nil {
		return img, reason.Fixed(reason.ImagePullFailed), err
	}
	img, err = h.InspectImage(ctx, ref)
	if err != nil {
		return engine.Image{}, reason.Fixed(reason.ImageInspectionFailed), err
	}
	if img.ID == "" {
		return engine.Image{}, reason.Fixed(reason.ImageInspectionFailed), errors.New("image inspection failed")
	}
	if err = c.Store.RecordImageAcquired(ctx, ih.node, ref, img.ID); err != nil {
		return img, reason.Fixed(reason.ImageProvenanceFailed), err
	}
	return img, reason.Reason{}, nil
}

type compensationStep uint8

const (
	compensationStepUnknown compensationStep = iota
	compensationStepIntents
	compensationStepChanged
	compensationStepUpdate
	compensationStepHealth
	compensationStepRemove
)

func (s compensationStep) Reason() reason.Reason {
	switch s {
	case compensationStepIntents:
		return reason.Fixed(reason.CompensationIntentsUnavailable)
	case compensationStepChanged:
		return reason.Fixed(reason.CompensationServiceChanged)
	case compensationStepUpdate:
		return reason.Fixed(reason.CompensationRestoreUpdateFailed)
	case compensationStepHealth:
		return reason.Fixed(reason.CompensationHealthDeadline)
	case compensationStepRemove:
		return reason.Fixed(reason.CompensationCreatedRemovalFailed)
	default:
		return reason.Fixed(reason.CompensationFailed)
	}
}

const (
	compensationIntents = "compensation: could not read the operation's intents"
	compensationChanged = "compensation: service changed outside Kedgr"
	compensationUpdate  = "compensation: restore update failed"
	compensationHealth  = "compensation: previous release did not become healthy before the deadline"
	compensationRemove  = "compensation: created service could not be removed"
	compensationFailed  = "compensation: failed"
)

func compensationSteps(err error) []error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var steps []error
		for _, e := range joined.Unwrap() {
			steps = append(steps, compensationSteps(e)...)
		}
		return steps
	}
	return []error{err}
}

func compensationReason(err error) reason.Reason {
	var step *compensationStepError
	if errors.As(err, &step) {
		return step.Reason()
	}
	return reason.Fixed(reason.CompensationFailed)
}

func compensationMessages(err error) []string {
	var messages []string
	for _, step := range compensationSteps(err) {
		messages = append(messages, compensationReason(step).Text())
	}
	return messages
}

type compensationStepError struct {
	step     compensationStep
	cause    error
	deadline time.Duration
}

func (e *compensationStepError) Error() string         { return e.step.Reason().Text() }
func (e *compensationStepError) Unwrap() error         { return e.cause }
func (e *compensationStepError) Reason() reason.Reason { return e.step.Reason() }

func compensationDeadline(ctx context.Context) time.Duration {
	if cutoff, ok := ctx.Deadline(); ok {
		return max(0, time.Until(cutoff))
	}
	return 0
}

func compensationAttributes(err error) []slog.Attr {
	var step *compensationStepError
	if !errors.As(err, &step) || step.cause == nil {
		return nil
	}
	deadline := step.deadline
	var request *engine.RequestError
	if errors.As(step.cause, &request) {
		deadline = request.RequestDeadline()
	}
	attrs := []slog.Attr{slog.Int64("deadline_ms", deadline.Milliseconds())}
	var status *engine.StatusError
	switch {
	case errors.As(step.cause, &status):
		return append(attrs, slog.String("failure", "status"), slog.Int("status", status.Code))
	case errors.Is(step.cause, context.DeadlineExceeded):
		return append(attrs, slog.String("failure", "timeout"))
	default:
		return append(attrs, slog.String("failure", "transport"))
	}
}

func (c *Controller) compensateRollout(ctx context.Context, app string, intents []state.Intent) error {
	var combined error
	for n := len(intents) - 1; n >= 0; n-- {
		i := intents[n]
		var e error
		switch i.Kind {
		case "update":
			e = c.restoreUpdate(ctx, app, i)
		case "create":
			e = c.removeCreated(ctx, i)
		}
		combined = errors.Join(combined, e)
	}
	return combined
}

func (c *Controller) inspectCompensationService(ctx context.Context, name string, step compensationStep) (engine.ServiceSnapshot, error) {
	deadline := compensationDeadline(ctx)
	live, err := c.engine().InspectService(ctx, name)
	if err != nil {
		return live, &compensationStepError{step: step, cause: err, deadline: deadline}
	}
	return live, nil
}

func (c *Controller) removeCreated(ctx context.Context, i state.Intent) error {
	live, e := c.inspectCompensationService(ctx, i.Name, compensationStepRemove)
	if e != nil {
		var status *engine.StatusError
		if errors.As(e, &status) && status.Code == 404 {
			return nil
		}
		return e
	}
	var receipt struct {
		ID   string          `json:"id"`
		Spec json.RawMessage `json:"spec"`
	}
	if json.Unmarshal(i.Receipt, &receipt) != nil {
		return &compensationStepError{step: compensationStepRemove}
	}
	if receipt.ID != "" {
		if live.ID != receipt.ID || !sameSpec(live.Spec, receipt.Spec) {
			return &compensationStepError{step: compensationStepRemove}
		}
	} else {
		var owner struct {
			Labels       map[string]string
			TaskTemplate struct {
				ContainerSpec struct {
					Labels map[string]string
					Image  string
				}
			}
		}
		if live.ID == "" || i.Generation == "" || json.Unmarshal(live.Spec, &owner) != nil || owner.Labels["kedgr.operation"] != i.Generation || owner.TaskTemplate.ContainerSpec.Labels["kedgr.operation"] != i.Generation || !matchesStoredSpec(i.Desired, live.Spec) {
			return &compensationStepError{step: compensationStepRemove}
		}
	}
	deadline := compensationDeadline(ctx)
	if e = c.engine().DeleteService(ctx, live.ID); e != nil {
		return &compensationStepError{step: compensationStepRemove, cause: e, deadline: deadline}
	}
	_, e = c.inspectCompensationService(ctx, i.Name, compensationStepRemove)
	if e == nil {
		return &compensationStepError{step: compensationStepRemove}
	}
	var status *engine.StatusError
	if errors.As(e, &status) && status.Code == 404 {
		return nil
	}
	return e
}

type restoreTarget uint8

const (
	// targetUpdated is a service that holds the intent's desired spec.
	targetUpdated restoreTarget = iota
	// targetRestored is a service that holds the intent's before spec again, exactly or as restoreSpec sends it, or that
	// something else wrote since.
	targetRestored
	// targetUnwritten is a service Swarm never got the intent's write for.
	targetUnwritten
)

// inspectRestoreTarget reads the service an update intent names. An error says that it changed outside Kedgr.
func (c *Controller) inspectRestoreTarget(ctx context.Context, i state.Intent) (engine.ServiceSnapshot, restoreTarget, error) {
	live, err := c.inspectCompensationService(ctx, i.Name, compensationStepUnknown)
	if err != nil {
		return live, targetUpdated, err
	}
	if live.ID != i.ServiceID {
		return live, targetUpdated, &compensationStepError{step: compensationStepChanged}
	}
	exact := sameSpec(live.Spec, i.Before)
	// Every write moves the service's version. SeenVersion 0 is unknown.
	if exact && i.SeenVersion != 0 && live.Version == i.SeenVersion {
		return live, targetUnwritten, nil
	}
	if exact || matchesStoredSpec(restoreSpec(i), live.Spec) {
		return live, targetRestored, nil
	}
	if !matchesStoredSpec(i.Desired, live.Spec) {
		return live, targetUpdated, &compensationStepError{step: compensationStepChanged}
	}
	return live, targetUpdated, nil
}

// restoresCount reports whether undoing the update changes only the replica count, so that no task is replaced.
func restoresCount(i state.Intent) bool {
	return !isGlobalSpec(i.Before) && sameTaskTemplate(i.Before, i.Desired)
}

// restoreSpec is the spec a restore of the update sends: its before spec, which must not pause while it replaces tasks. A
// paused restore would leave the slots Swarm has not reached on the version that failed.
func restoreSpec(i state.Intent) json.RawMessage {
	if restoresCount(i) || !pausesOnFailure(i.Before) {
		return i.Before
	}
	var spec, update map[string]json.RawMessage
	if json.Unmarshal(i.Before, &spec) != nil || json.Unmarshal(spec["UpdateConfig"], &update) != nil {
		return i.Before
	}
	update["FailureAction"] = json.RawMessage(`"continue"`)
	spec["UpdateConfig"], _ = json.Marshal(update) //nolint:errcheck // The values are decoded JSON.
	out, _ := json.Marshal(spec)                   //nolint:errcheck // The values are decoded JSON.
	return out
}

// restoreBeforeSpec puts the intent's before spec back on the service it updated, as restoreSpec sends it. restored is the
// spec the service then has. unwritten reports that there was no update to undo, so the service's health is not this
// operation's to wait for.
func (c *Controller) restoreBeforeSpec(ctx context.Context, app string, i state.Intent) (restored json.RawMessage, unwritten bool, err error) {
	// The pacer listens before the first inspection, so the write that moves the version after it wakes a retry at once.
	pace := newPacer(c.engine(), serviceEvents(i.ServiceID))
	defer pace.close()
	live, target, err := c.inspectRestoreTarget(ctx, i)
	if err != nil || target != targetUpdated {
		return live.Spec, target == targetUnwritten, err
	}
	auth, err := c.operationAuth(ctx, app, i.Before)
	if err != nil {
		return nil, false, err
	}
	spec := restoreSpec(i)
	for {
		deadline := compensationDeadline(ctx)
		err = c.engine().UpdateService(ctx, live.ID, live.Version, spec, auth)
		if err == nil {
			break
		}
		// Another write moved the version after the inspection. It can be the failed rollout's, or this restore itself, when
		// Docker sent it twice (see applyUpdateIntent), so the service is read again before anything is sent. The retry does
		// not wait for that rollout to settle, as the forward path does: one whose tasks keep failing may not settle within
		// the compensation's budget, and the restore replaces it anyway. Without a deadline nothing would end the retries.
		cutoff, bounded := ctx.Deadline()
		if !errors.Is(err, engine.ErrServiceVersionConflict) || !bounded || !pace.wait(ctx) || !time.Now().Before(cutoff) {
			return nil, false, &compensationStepError{step: compensationStepUpdate, cause: err, deadline: deadline}
		}
		if live, target, err = c.inspectRestoreTarget(ctx, i); err != nil || target != targetUpdated {
			return live.Spec, target == targetUnwritten, err
		}
	}
	live, err = c.inspectCompensationService(ctx, i.Name, compensationStepUnknown)
	if err != nil {
		return nil, false, err
	}
	if live.ID != i.ServiceID || !matchesStoredSpec(spec, live.Spec) {
		return nil, false, &compensationStepError{step: compensationStepUnknown}
	}
	return live.Spec, false, nil
}

// restoredGoal is what a restore of the update waits for on the service, whose spec is now restored.
func (c *Controller) restoredGoal(ctx context.Context, app string, i state.Intent, restored json.RawMessage) (serviceGoal, error) {
	var before struct {
		TaskTemplate struct {
			ContainerSpec struct {
				Image  string
				Labels map[string]string
			}
		}
	}
	if json.Unmarshal(i.Before, &before) != nil {
		return serviceGoal{}, errors.New("prior service health unavailable")
	}
	if !isGlobalSpec(i.Before) {
		if _, err := replicatedDesiredTasks(i.Before); err != nil {
			return serviceGoal{}, errors.New("prior service health unavailable")
		}
	}
	if restoresCount(i) {
		// The interrupted operation started no generation, so its ID selects no task.
		match, err := c.retainedTaskMatch(ctx, state.Binding{App: app, Role: i.Role, Name: i.Name, ServiceID: i.ServiceID}, i.Before)
		if err != nil {
			return serviceGoal{}, errors.New("prior service health unavailable")
		}
		return rolloutGoal(match, restored, nil, true)
	}
	generation := specGeneration(i.Before)
	var match candidate = taskMatch{serviceID: i.ServiceID, generation: generation}
	if generation == "" {
		image := before.TaskTemplate.ContainerSpec.Image
		ref, err := reference.ParseNormalizedNamed(image)
		if err != nil {
			return serviceGoal{}, errors.New("prior image identity unavailable")
		}
		if _, ok := ref.(reference.Canonical); !ok {
			return serviceGoal{}, errors.New("prior image is not pinned")
		}
		match = predecessorImage{id: i.ServiceID, image: image}
	}
	return rolloutGoal(match, restored, nil, false)
}

func (c *Controller) restoredStartBudget(ctx context.Context, app string, i state.Intent) (startBudget, error) {
	if restoresCount(i) {
		return startBudget{uptime: i.Uptime}, nil
	}
	if specGeneration(i.Before) == "" {
		return startBudget{}, nil
	}
	rel, err := c.Store.Applied(ctx, app)
	if err != nil {
		return startBudget{}, errors.New("applied release unavailable")
	}
	var m manifest.Manifest
	if json.Unmarshal(rel.Manifest, &m) != nil {
		return startBudget{}, errors.New("applied manifest unavailable")
	}
	role, ok := m.Apps[app].Roles[i.Role]
	if !ok {
		return startBudget{}, errors.New("prior role unavailable")
	}
	uptime, err := retainedUptime(role.Health, i.Before)
	if err != nil {
		return startBudget{}, err
	}
	return startBudget{uptime: uptime}, nil
}

func (c *Controller) restoreUpdate(ctx context.Context, app string, i state.Intent) error {
	restored, unwritten, err := c.restoreBeforeSpec(ctx, app, i)
	if err != nil || unwritten {
		return err
	}
	goal, err := c.restoredGoal(ctx, app, i, restored)
	if err != nil {
		return err
	}
	budget, err := c.restoredStartBudget(ctx, app, i)
	if err != nil {
		return err
	}
	// Observed goals have no forward drain cutoff; the bounded parent owns the entire restore deadline.
	_, err = newRolloutWatch(goal, budget, rolloutTiming{}).wait(ctx, c.rollout())
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &compensationStepError{step: compensationStepHealth}
	}
	return err
}

// renamed is spec with its Name set to name.
func renamed(spec json.RawMessage, name string) (json.RawMessage, error) {
	var v map[string]any
	if err := json.Unmarshal(spec, &v); err != nil {
		return nil, err
	}
	v["Name"] = name
	return json.Marshal(v)
}
