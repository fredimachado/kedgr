package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/distribution/reference"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type deployRun struct {
	opID     string
	rollback bool
	prepared preparedPlan
	work     []roleWork
	ing      *ingressPublish
	budget   time.Duration
	drain    time.Duration
	deadline time.Time
	bindings []state.Binding
	surplus  []state.Binding
	outcome  state.Outcome

	predecessor *manifest.App
}

func (c *Controller) runAdoption(ctx context.Context, op state.Operation, req Request, rollback bool) state.Outcome {
	preflight := reason.Fixed(reason.DeployPreflightFailed)
	plan, bindings, e := c.planAdoption(ctx, req)
	if e != nil {
		c.recordPreflight(ctx, op.ID, "adoption plan", e)
		return failureAt(stepAdoptionRecheck, refusalOr(e, reason.Fixed(reason.AdoptionPreflightFailed)))
	}
	raw, e := json.Marshal(req.Manifest)
	if e != nil {
		return failureAt(stepAdoptionManifest, preflight)
	}
	ing, err := c.publishCheck(ctx, op.ID, req, appRouteWants(req.Manifest, c.Environment, req.App, bindings))
	if err != nil {
		return failureAt(stepAdoptionPublishCheck, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)))
	}
	settings, e := releaseSettings(req, rollback)
	if e != nil {
		return failureAt(stepAdoptionSettings, preflight)
	}
	outcome := state.Outcome{State: "succeeded", Protected: req.Manifest.Protected, Release: &state.Release{App: req.App, Digest: plan.Image, Commit: req.Commit, Modified: req.Modified, Manifest: raw, Bindings: bindings, ClearedRetained: c.accountedRetainedData(req.Manifest, req.App)}, Settings: settings}
	if ing == nil {
		return outcome
	}
	// Adoption starts no service, so its routes follow its bindings at once. The barrier keeps the release if the
	// process stops during the publish, as it does for a deploy.
	barrier, e := json.Marshal(outcome)
	if e != nil || c.cross(ctx, op.ID, state.Intent{Ordinal: 9999, Kind: "barrier", Desired: barrier, Deadline: time.Now()}, reasonSwitched) != nil {
		return failureAt(stepAdoptionBarrier, reason.Fixed(reason.AdoptionBarrierUnavailable))
	}
	if err = c.publishIngress(ctx, op.ID, ing, req.ReplaceExisting); err != nil {
		outcome = failureOutcomeAt(stepAdoptionPublish, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)), outcome)
	}
	return outcome
}

func (c *Controller) prepareDeployRoles(ctx context.Context, d *deployRun, req Request, p Plan) bool {
	prepared, err := c.prepareExecution(ctx, req, p)
	if err != nil {
		d.outcome = failureAt(stepDeployPrepare, reason.Fixed(reason.DeployPreflightFailed))
		return false
	}
	d.prepared = prepared
	req = prepared.Request
	img, failure, err := c.ensureImage(ctx, prepared, releaseWheres(req.Manifest, req.App, !d.rollback))
	if err != nil {
		d.outcome = failureAt(imageFailureStep(failure), refusalOr(failure, reason.Fixed(reason.ImageInspectionFailed)))
		return false
	}
	bindings, err := c.Store.Bindings(ctx, req.App)
	if err != nil {
		d.outcome = failureAt(stepDeployBindings, reason.Fixed(reason.DeployPreflightFailed))
		return false
	}
	bound := map[unitKey]state.Binding{}
	for _, b := range bindings {
		bound[unitKey{b.Role, b.Unit}] = b
	}
	app := req.Manifest.Apps[req.App]
	for key := range bound {
		if _, ok := app.Roles[key.role]; !ok {
			d.outcome = failureAt(stepDeployRoles, reason.Fixed(reason.RemovingManagedRolesUnavailable))
			return false
		}
	}
	budget, err := deployStartupBudget(app)
	if err != nil {
		d.outcome = failureAt(stepDeployBudget, reason.Fixed(reason.DeployPreflightFailed))
		return false
	}
	drain, err := time.ParseDuration(deployDrainTimeout(app))
	if err != nil {
		d.outcome = failureAt(stepDeployDrain, reason.Fixed(reason.DeployPreflightFailed))
		return false
	}
	d.budget = budget
	d.drain = drain
	d.work = make([]roleWork, 0, len(p.Roles))
	for _, role := range p.Roles {
		want := req.Manifest.RoleUnits(req.App, role)
		for unit := 1; unit <= want; unit++ {
			if !c.planRoleWork(ctx, d, img, bound, len(d.work), role, unit) {
				return false
			}
		}
		surplus, ok := c.surplusUnits(ctx, d, bindings, role, want)
		if !ok {
			return false
		}
		d.surplus = append(d.surplus, surplus...)
	}
	// The check step of a publishing deploy confirms, before anything changes, that its routes and records can be published.
	wants, err := c.routeWants(ctx, req.Manifest, []string{req.App})
	if err != nil {
		d.outcome = failureAt(stepDeployRoutes, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)))
		return false
	}
	ing, err := c.publishCheck(ctx, d.opID, req, wants)
	if err != nil {
		d.outcome = failureAt(stepDeployPublishCheck, ingressFailure(err, reason.Fixed(reason.IngressPublishFailed)))
		return false
	}
	d.ing = ing
	// A cancel that came during the checks stops the deploy here, before it changes anything.
	if err = cancelledBy(ctx); err != nil {
		d.outcome = failureAt(stepDeployPrepare, reason.Fixed(reason.DeployPreflightFailed))
		return false
	}
	return true
}

func (c *Controller) planRoleWork(ctx context.Context, d *deployRun, img engine.Image, bound map[unitKey]state.Binding, ordinal int, role string, unit int) bool {
	req := d.prepared.Request
	app := req.Manifest.Apps[req.App]
	r := app.Roles[role]
	uptime, e := r.Health.UptimeThreshold()
	if e != nil {
		d.outcome = failureAt(stepDeployRoleHealth, reason.Fixed(reason.RolePreflightFailed))
		return false
	}
	readiness, e := app.ReadinessPolicy(role)
	if e != nil {
		d.outcome = failureAt(stepDeployRoleReadiness, reason.Fixed(reason.RolePreflightFailed))
		return false
	}
	var recoveryAllowance time.Duration
	if len(d.work) > 0 {
		recoveryAllowance = d.work[len(d.work)-1].recoveryAllowance
	}
	recoveryAllowance, e = addStartupAllowance(recoveryAllowance, serviceCleanupAllowance)
	if e != nil {
		d.outcome = failureAt(stepDeployRecoveryBudget, reason.Fixed(reason.DeployPreflightFailed))
		return false
	}
	spec, e := c.releaseRoleSpec(d.prepared, img, role, d.opID)
	if e != nil {
		if errors.Is(e, errRoleHealthcheck) {
			d.outcome = failureAt(stepDeployRoleSpec, reason.RoleHealthcheck(req.App, role))
		} else {
			d.outcome = failureAt(stepDeployRoleSpec, reason.Fixed(reason.RolePreflightFailed))
		}
		return false
	}
	replicas := 1
	if !isGlobalSpec(spec) {
		replicas, e = replicatedDesiredTasks(spec)
		if e != nil {
			d.outcome = failureAt(stepDeployRoleSpec, reason.Fixed(reason.RolePreflightFailed))
			return false
		}
	}
	name := req.Manifest.UnitServiceName(c.Environment, req.App, role, unit)
	if unit > 1 {
		if spec, e = renamed(spec, name); e != nil {
			d.outcome = failureAt(stepDeployNaming, reason.Fixed(reason.DeployPreflightFailed))
			return false
		}
	}
	intent := state.Intent{Ordinal: ordinal, Kind: "create", Role: role, Name: name, Generation: d.opID, Desired: spec}
	if b, ok := bound[unitKey{role, unit}]; ok {
		name = b.Name
		// The release's spec goes to the bound service under its bound name. An adopted role keeps the name of the
		// service it adopted, which is not the generated one.
		if spec, e = renamed(spec, name); e != nil {
			d.outcome = failureAt(stepDeployNaming, reason.Fixed(reason.DeployPreflightFailed))
			return false
		}
		live, e := c.engine().InspectService(ctx, name)
		if e != nil {
			gone, ge := c.boundServiceGone(ctx, b, e)
			if ge != nil || !gone {
				d.outcome = failureAt(stepDeployBoundInspect, reason.Fixed(reason.BoundServiceUnavailable))
				return false
			}
			// Recreate the role under its bound name; the release re-binds it to the new service.
			intent = state.Intent{Ordinal: ordinal, Kind: "create", Role: role, Name: name, Generation: d.opID, Desired: spec}
		} else {
			if live.ID != b.ServiceID {
				d.outcome = failureAt(stepDeployBoundIdentity, reason.Fixed(reason.BoundServiceUnavailable))
				return false
			}
			var ownership struct {
				Labels       map[string]string
				TaskTemplate struct {
					ContainerSpec struct {
						Labels map[string]string
						Image  string
					}
				}
			}
			if json.Unmarshal(live.Spec, &ownership) != nil {
				d.outcome = failureAt(stepDeployBoundSpec, reason.Fixed(reason.InvalidBoundService))
				return false
			}
			for _, labels := range []map[string]string{ownership.Labels, ownership.TaskTemplate.ContainerSpec.Labels} {
				for key, value := range map[string]string{"kedgr.environment": c.Environment, "kedgr.project": req.Manifest.Project, "kedgr.app": req.App, "kedgr.role": role} {
					if existing, ok := labels[key]; ok && existing != value {
						d.outcome = failureAt(stepDeployBoundOwner, reason.Fixed(reason.BoundServiceOwnershipChanged))
						return false
					}
				}
			}
			var previous struct {
				replacementSpec
				TaskTemplate struct {
					ContainerSpec struct {
						Labels map[string]string
						Image  string
					}
				}
			}
			priorDesired, err := startupTaskCount(live)
			if json.Unmarshal(live.Spec, &previous) != nil || err != nil {
				d.outcome = failureAt(stepDeployPriorHealthConfig, reason.Fixed(reason.PriorServiceHealthUnverified))
				return false
			}
			if priorDesired > 0 {
				if d.predecessor == nil {
					release, err := c.Store.Applied(ctx, req.App)
					var applied manifest.Manifest
					if err != nil || json.Unmarshal(release.Manifest, &applied) != nil {
						d.outcome = failureAt(stepDeployPriorRelease, reason.Fixed(reason.DeployPreflightFailed))
						return false
					}
					priorApp := applied.Apps[req.App]
					d.predecessor = &priorApp
				}
				fromBudget := replicas
				if isGlobalSpec(spec) {
					fromBudget = priorDesired
				}
				startup, err := replacementBudget(*d.predecessor, fromBudget, priorDesired, previous.parallelism())
				if err != nil {
					d.outcome = failureAt(stepDeployPriorBudget, reason.Fixed(reason.DeployPreflightFailed))
					return false
				}
				recoveryAllowance, err = addStartupAllowance(recoveryAllowance, startup)
				if err != nil {
					d.outcome = failureAt(stepDeployRecoveryBudget, reason.Fixed(reason.DeployPreflightFailed))
					return false
				}
			}
			if previous.TaskTemplate.ContainerSpec.Labels["kedgr.operation"] == "" {
				ref, e := reference.ParseNormalizedNamed(previous.TaskTemplate.ContainerSpec.Image)
				if e != nil {
					d.outcome = failureAt(stepDeployPriorImage, reason.Fixed(reason.PriorImageIdentityUnavailable))
					return false
				}
				if _, ok := ref.(reference.Canonical); !ok {
					d.outcome = failureAt(stepDeployPriorPin, reason.Fixed(reason.PriorImageNotPinned))
					return false
				}
				if healthyImageOnceTarget(ctx, c.rollout(), live.ID, previous.TaskTemplate.ContainerSpec.Image, targetForSpec(c.rollout(), live.ID, live.Spec, priorDesired)) != nil {
					d.outcome = failureAt(stepDeployPriorHealth, reason.Fixed(reason.PriorServiceHealthUnverified))
					return false
				}
			}
			if _, e = c.operationAuth(ctx, req.App, live.Spec); e != nil {
				d.outcome = failureAt(stepDeployPriorCredentials, reason.Fixed(reason.PriorImageCredentialUnavailable))
				return false
			}
			// The update sends the release's spec, as a create does. Nothing in it comes from the live spec: whatever the
			// live one has beyond the release is replaced.
			intent = state.Intent{Ordinal: ordinal, Kind: "update", Role: role, Name: name, ServiceID: live.ID, SeenVersion: live.Version, Generation: d.opID, Before: live.Spec, Desired: spec}
		}
	} else {
		_, e = c.engine().InspectService(ctx, name)
		var status *engine.StatusError
		if e == nil || !errors.As(e, &status) || status.Code != 404 {
			d.outcome = failureAt(stepDeployServiceName, reason.Fixed(reason.ServiceNameUnavailable))
			return false
		}
	}
	intent.Uptime = uptime
	want := req.Manifest.RoleUnits(req.App, role)
	d.work = append(d.work, roleWork{
		intent:            intent,
		replicas:          replicas,
		replace:           intent.Kind == "update" && connectorModeChanges(req, role, intent.Before),
		recoveryAllowance: recoveryAllowance,
		readiness:         readiness,
		unit:              unit,
		first:             unit == 1,
		last:              unit == want,
	})
	return true
}

// ensureDeployVolumes creates the volumes of each role pinned to a registered server there, before any hook or service
// change: a refusal leaves nothing changed but the volumes it created.
func (c *Controller) ensureDeployVolumes(ctx context.Context, d *deployRun) bool {
	req := d.prepared.Request
	for _, w := range d.work {
		volumes := req.Manifest.RoleVolumes(req.App, w.intent.Role)
		if _, pinned := req.Manifest.RoleWhere(req.App, w.intent.Role).(manifest.OnServer); !pinned || len(volumes) == 0 {
			continue
		}
		h, server, err := c.roleHost(ctx, req.Manifest, req.App, w.intent.Role)
		if err == nil {
			err = c.ensureVolumes(ctx, h, server, req.Manifest, req.App, volumes)
		}
		if err != nil {
			c.recordPreflight(ctx, d.opID, "remote volumes", err)
			d.outcome = failureAt(stepDeployVolumes, refusalOr(err, reason.Fixed(reason.DeployPreflightFailed)))
			return false
		}
	}
	return true
}

func (c *Controller) runDeployPre(ctx context.Context, d *deployRun) bool {
	if d.rollback {
		return true
	}
	req := d.prepared.Request
	app := req.Manifest.Apps[req.App]
	if app.Migrations != nil {
		source, e := json.Marshal(struct {
			Manifest manifest.Manifest `json:"manifest"`
			Image    string            `json:"image"`
		}{req.Manifest, d.prepared.Image})
		if e != nil {
			d.outcome = failureAt(stepDeployMigrationSource, reason.Fixed(reason.DeployPreflightFailed))
			return false
		}
		if e = c.Store.RecordIntent(ctx, d.opID, state.Intent{Ordinal: 9000, Kind: "schema_source", Desired: source}); e != nil {
			d.outcome = failureAt(stepDeployMigrationSource, reason.Fixed(reason.MigrationSourceJournalFailed))
			return false
		}
	}
	before, after, err := c.runPre(ctx, d.opID, d.prepared)
	d.outcome.SchemaBefore = before
	d.outcome.SchemaAfter = after
	if err != nil {
		ev := c.recordOneOffFailure(ctx, d.opID, err)
		if errors.Is(err, ErrOneOffUncertain) {
			d.outcome.State = "recovery_required"
			d.outcome.Err = "one-off outcome uncertain"
			d.outcome.Reason = ev.Text()
			return false
		}
		cat := hookFailureText(err, "pre")
		base := d.outcome
		if !ev.IsZero() && ev.Evidence() {
			base.Public = reason.RecordOf(cat, ev)
		}
		d.outcome = failureOutcomeAt(stepDeployPre, cat, base)
		return false
	}
	return true
}

func (c *Controller) rollDeployRoles(ctx context.Context, d *deployRun) bool {
	req := d.prepared.Request
	app := req.Manifest.Apps[req.App]
	attempts := app.Deploy.StartAttemptLimit()
	hold := c.monitorHold()
	for n, w := range d.work {
		timing := rolloutTiming{
			window:      d.budget,
			cutoff:      time.Now().Add(d.budget),
			hold:        hold,
			drain:       d.drain,
			skipStarted: !w.first,
			skipReady:   !w.last,
		}
		w.intent.Deadline = timing.cutoff
		rollCtx, stopRoll := interruptible(ctx)
		if w.replace {
			if err := c.replaceConnectorRole(rollCtx, d.opID, w.intent); err != nil {
				stopRoll()
				d.outcome = state.Outcome{State: "recovery_required", Err: errConnectorReplaceRecovery.Text()}
				var before beforeServiceMutation
				if errors.As(err, &before) {
					d.outcome = failureAt(stepDeployConnector, errConnectorReplace)
				}
				return false
			}
			w.intent.Kind, w.intent.ServiceID, w.intent.Before, w.intent.SeenVersion = "create", "", nil, 0
			d.work[n] = w
		}
		id := w.intent.ServiceID
		starts := rolloutStarts(w.intent, attempts)
		var e error
		if w.intent.Kind == "create" {
			id, e = createRole(rollCtx, c.Store, c.rollout(), d.opID, w.intent, d.prepared.Auth, w.replicas, starts, timing)
		} else {
			e = updateRole(rollCtx, c.Store, c.rollout(), d.opID, w.intent, d.prepared.Auth, w.replicas, starts, timing)
		}
		stopRoll()
		if e != nil {
			touched := n + 1
			var before beforeServiceMutation
			if errors.As(e, &before) {
				touched = n
			}
			c.unwindDeploy(ctx, d, e, d.work[:touched])
			return false
		}
		d.bindings = append(d.bindings, state.Binding{App: req.App, Role: w.intent.Role, Name: w.intent.Name, ServiceID: id, Unit: w.unit})
	}
	d.bindings = append(d.bindings, d.surplus...)
	d.deadline = time.Now().Add(d.budget)
	if hold > 0 {
		d.deadline = d.deadline.Add(rolloutVerificationGrace)
	}
	return true
}

// unwindDeploy takes the rollout back after a failure or a cancel, with the roles in touched changed.
func (c *Controller) unwindDeploy(ctx context.Context, d *deployRun, cause error, touched []roleWork) {
	req := d.prepared.Request
	app := req.Manifest.Apps[req.App]
	// The evidence is read first: compensation deletes a created service together with its tasks and their logs.
	var gaveUp *errStartAttempts
	errors.As(cause, &gaveUp)
	ev := addStoppedFirst(c.recordRolloutFailure(ctx, d.opID, d.work, rolloutFallback(cause), gaveUp), app, touched)
	d.outcome.Reason = ev.Text()
	recoveryErr := c.compensateTouchedRoles(ctx, d.opID, req.App, touched)
	if recoveryErr != nil {
		logger := logctx.From(ctx, c.Log)
		for _, step := range compensationSteps(recoveryErr) {
			message := compensationMessages(step)[0]
			logger.LogAttrs(ctx, slog.LevelInfo, message, compensationAttributes(step)...)
			c.storeDiagnostics(context.WithoutCancel(ctx), d.opID, []Diagnostic{{Kind: "compensation", Error: message, Captured: time.Now().UTC()}})
		}
		d.outcome.State = "recovery_required"
		d.outcome.Err = "rollout recovery required"
		return
	}
	cat := reason.Fixed(reason.RolloutFailedCleanedUp)
	base := d.outcome
	if !ev.IsZero() && ev.Evidence() {
		base.Public = reason.RecordOf(cat, ev)
	}
	d.outcome = failureOutcomeAt(stepDeployRollout, cat, base)
	for _, done := range touched {
		if done.intent.Kind == "update" {
			d.outcome.State = "rolled_back"
			break
		}
	}
}

func (c *Controller) compensateTouchedRoles(ctx context.Context, opID, app string, touched []roleWork) error {
	if len(touched) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), touched[len(touched)-1].recoveryAllowance)
	defer cancel()
	intents, err := c.Store.Intents(ctx, opID)
	if err != nil {
		return &compensationStepError{step: compensationStepIntents}
	}
	ordinals := make(map[int]bool, len(touched))
	for _, w := range touched {
		ordinals[w.intent.Ordinal] = true
	}
	intents = slices.DeleteFunc(intents, func(i state.Intent) bool { return !ordinals[i.Ordinal] })
	return c.compensateRollout(ctx, app, intents)
}

func (c *Controller) verifyDeployRoles(ctx, verifyCtx context.Context, d *deployRun) bool {
	unavailable := state.Outcome{
		State: "recovery_required", Err: "verification unavailable",
		SchemaBefore: d.outcome.SchemaBefore, SchemaAfter: d.outcome.SchemaAfter,
	}
	steps, e := c.Store.Intents(verifyCtx, d.opID)
	if e != nil {
		d.outcome = unavailable
		return false
	}
	seen := make(map[int]bool)
	for _, i := range steps {
		if i.Kind != "create" && i.Kind != "update" {
			continue
		}
		if i.Ordinal < 0 || i.Ordinal >= len(d.work) || seen[i.Ordinal] {
			d.outcome = unavailable
			return false
		}
		expected := d.work[i.Ordinal].intent
		if i.Kind != expected.Kind || i.Role != expected.Role || i.Name != expected.Name || i.Generation != expected.Generation || i.ServiceID != expected.ServiceID {
			d.outcome = unavailable
			return false
		}
		seen[i.Ordinal] = true
	}
	if len(seen) != len(d.work) {
		d.outcome = unavailable
		return false
	}
	req := d.prepared.Request
	if e = c.verifyRollout(verifyCtx, steps, req.Manifest.Apps[req.App]); e != nil {
		var failed finalRolloutFailure
		if errors.As(e, &failed) {
			c.unwindDeploy(ctx, d, e, d.work)
			return false
		}
		d.outcome = unavailable
		return false
	}
	return true
}

func (c *Controller) crossDeployBarrier(ctx, verifyCtx context.Context, d *deployRun, tag string) bool {
	req := d.prepared.Request
	before, after := d.outcome.SchemaBefore, d.outcome.SchemaAfter
	recordingFailure := state.Outcome{
		State: "recovery_required", Err: "release recording failed",
		SchemaBefore: before, SchemaAfter: after,
	}
	manifestJSON, err := json.Marshal(req.Manifest)
	if err != nil {
		d.outcome = recordingFailure
		return false
	}
	settings, err := releaseSettings(req, d.rollback)
	if err != nil {
		d.outcome = recordingFailure
		return false
	}
	candidate := state.Outcome{
		State: "succeeded", SchemaBefore: before, SchemaAfter: after, Protected: req.Manifest.Protected,
		Release: &state.Release{
			App: req.App, Digest: d.prepared.Image, Tag: tag, Commit: req.Commit, Modified: req.Modified,
			Manifest: manifestJSON, Bindings: d.bindings,
			ClearedRetained: c.accountedRetainedData(req.Manifest, req.App),
		},
		Settings: settings,
	}
	barrier, err := json.Marshal(candidate)
	if err != nil {
		d.outcome = recordingFailure
		return false
	}
	// Recording the barrier is the point of no return of a deploy: the release is verified, and the routes and the post-deploy
	// commands follow. A cancel that was accepted before it takes the rollout back instead.
	if err = c.cross(verifyCtx, d.opID, state.Intent{Ordinal: 9999, Kind: "barrier", Desired: barrier, Deadline: d.deadline}, reasonSwitched); err != nil {
		if isCancelled(err) {
			d.outcome = state.Outcome{SchemaBefore: before, SchemaAfter: after}
			c.unwindDeploy(ctx, d, err, d.work)
			return false
		}
		d.outcome = state.Outcome{State: "recovery_required", Err: "verification barrier unavailable", SchemaBefore: before, SchemaAfter: after}
		return false
	}
	d.outcome = candidate
	return true
}

func (c *Controller) finishDeployRelease(ctx context.Context, d *deployRun) {
	req := d.prepared.Request
	// The publish follows the barrier. A crash during it leaves the operation to recovery, which keeps the release. The
	// next deploy or ingress apply brings any route or record it missed in line.
	publishErr := c.publishIngress(ctx, d.opID, d.ing, req.ReplaceExisting)
	var err error
	if !d.rollback {
		err = c.runPost(ctx, d.opID, d.prepared)
	}
	switch {
	case err != nil && errors.Is(err, ErrOneOffUncertain):
		d.outcome = state.Outcome{
			State: "recovery_required", Err: "post-deploy command outcome uncertain",
			SchemaBefore: d.outcome.SchemaBefore, SchemaAfter: d.outcome.SchemaAfter,
			Reason: c.recordOneOffFailure(ctx, d.opID, err).Text(),
		}
	case err != nil:
		ev := c.recordOneOffFailure(ctx, d.opID, err)
		cat := hookFailureText(err, "post")
		base := d.outcome
		if !ev.IsZero() && ev.Evidence() {
			base.Public = reason.RecordOf(cat, ev)
		}
		d.outcome = failureOutcomeAt(stepDeployPost, cat, base)
	case publishErr != nil:
		// The new version runs and its release is recorded. Only its routes are missing.
		d.outcome = failureOutcomeAt(stepDeployPublish, ingressFailure(publishErr, reason.Fixed(reason.IngressPublishFailed)), d.outcome)
	}
	if d.outcome.Release != nil && len(d.surplus) > 0 {
		if rmErr := c.removeSurplusUnits(ctx, d); rmErr != nil && d.outcome.State == "succeeded" {
			d.outcome = failureOutcomeAt(stepDeploySurplusRemoval, errUnitRemove, d.outcome)
		}
	}
	if d.outcome.State == "succeeded" {
		// The new version serves and its release is recorded. What the checks find is a warning, never a failure.
		app := req.Manifest.Apps[req.App]
		c.verifyDeploy(ctx, d.opID, req.Manifest.NetworkName(c.Environment), app, d.work, d.ing != nil)
	}
}
