package deploy

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/distribution/reference"
	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/nodeproto"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

var (
	errRuntimePreviousUpdateUnsettled = reason.Fixed(reason.PreviousUpdateUnsettled)
	errScaleUpdatePaused              = reason.Fixed(reason.ScaleUpdatePaused)
	errScaleRollbackPaused            = reason.Fixed(reason.ScaleRollbackPaused)
	errScaleHealthUnavailable         = reason.Fixed(reason.ScaleHealthUnavailable)
)

// runtimeSpec is the spec that a restart or a scale sends for the live spec raw, and its replica count. uptime is the role's
// uptime threshold, or 0 when Docker's health check judges it.
func runtimeSpec(raw json.RawMessage, b state.Binding, project, environment, operation, kind string, count *int, uptime time.Duration) (json.RawMessage, int, error) {
	var spec map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&spec); err != nil {
		return nil, 0, errors.New("invalid service spec")
	}
	if spec["Name"] != b.Name {
		return nil, 0, errors.New("service identity mismatch")
	}
	task, ok := spec["TaskTemplate"].(map[string]any)
	if !ok {
		return nil, 0, errors.New("invalid service task")
	}
	container, ok := task["ContainerSpec"].(map[string]any)
	if !ok {
		return nil, 0, errors.New("invalid service container")
	}
	mode, ok := spec["Mode"].(map[string]any)
	if !ok {
		return nil, 0, errors.New("unsupported service mode")
	}
	replicated, hasReplicated := mode["Replicated"].(map[string]any)
	_, hasGlobal := mode["Global"].(map[string]any)
	if hasReplicated == hasGlobal {
		return nil, 0, errors.New("unsupported service mode")
	}
	var n int
	var err error
	if hasReplicated {
		num, ok := replicated["Replicas"].(json.Number)
		if !ok {
			return nil, 0, errors.New("invalid replica count")
		}
		n, err = strconv.Atoi(string(num))
		if err != nil || n < 0 || n > 1000 {
			return nil, 0, errors.New("invalid replica count")
		}
	}
	owner := map[string]string{"kedgr.project": project, "kedgr.environment": environment, "kedgr.app": b.App, "kedgr.role": b.Role}
	for _, holder := range []map[string]any{spec, container} {
		labels, ok := holder["Labels"].(map[string]any)
		if !ok && holder["Labels"] != nil {
			return nil, 0, errors.New("invalid labels")
		}
		for key, value := range owner {
			if existing, ok := labels[key]; ok && existing != value {
				return nil, 0, errors.New("service ownership mismatch")
			}
		}
	}
	// A scale labels only the service: Swarm replaces every task of a service whose task template changes.
	stamped := []map[string]any{spec}
	if kind == "restart" {
		stamped = append(stamped, container)
		if uc, ok := spec["UpdateConfig"].(map[string]any); ok {
			// Only the restart of a role with a Docker health check is resumed after a pause. The others must go on by
			// themselves.
			uc["FailureAction"] = "continue"
			if uptime == 0 && hasDeployUpdateSettings(uc) {
				uc["FailureAction"] = "pause"
				// serviceSpec sends the same delay and says why. Without an order, Docker stops first.
				if uc["Order"] != manifest.StartFirst && isZeroSpecValue(uc["Delay"]) {
					uc["Delay"] = int64(stopFirstDelay)
				}
			}
		}
	}
	for _, target := range stamped {
		labels, ok := target["Labels"].(map[string]any)
		if !ok {
			labels = map[string]any{}
			target["Labels"] = labels
		}
		for key, value := range owner {
			labels[key] = value
		}
		labels["kedgr.operation"] = operation
	}
	switch kind {
	case "restart":
		if hasReplicated && n == 0 {
			return nil, 0, errors.New("role is stopped")
		}
		var current uint64
		if v, ok := task["ForceUpdate"]; ok {
			num, ok := v.(json.Number)
			if !ok {
				return nil, 0, errors.New("invalid restart counter")
			}
			current, err = strconv.ParseUint(string(num), 10, 64)
			if err != nil || current == ^uint64(0) {
				return nil, 0, errors.New("invalid restart counter")
			}
		}
		task["ForceUpdate"] = current + 1
	case "scale":
		if !hasReplicated {
			return nil, 0, errors.New("service is not replicated")
		}
		if count == nil || *count < 0 || *count > 1000 {
			return nil, 0, errors.New("invalid replica count")
		}
		n = *count
		replicated["Replicas"] = n
	default:
		return nil, 0, errors.New("unsupported operation")
	}
	out, err := json.Marshal(spec)
	return out, n, err
}

// hasDeployUpdateSettings reports whether the update configuration uc updates tasks as a Kedgr deploy does: one at a time,
// without a failure ratio, and with no delay but Kedgr's own. Only with these settings is a pause known to come at the first
// failure and to end when the same spec is sent again. With others, which an adopted service can have until its next deploy,
// Swarm can ignore that spec and leave slots on their old tasks.
func hasDeployUpdateSettings(uc map[string]any) bool {
	delay := uc["Delay"]
	own := json.Number(strconv.FormatInt(int64(stopFirstDelay), 10))
	return uc["Parallelism"] == json.Number("1") && isZeroSpecValue(uc["MaxFailureRatio"]) && (isZeroSpecValue(delay) || delay == own)
}

func (c *Controller) operationBindings(ctx context.Context, app, role string) ([]state.Binding, error) {
	if c.Store == nil || c.engine() == nil || app == "" {
		return nil, errors.New("managed app unavailable")
	}
	bindings, err := c.Store.Bindings(ctx, app)
	if err != nil {
		return nil, err
	}
	var out []state.Binding
	if role == "" {
		roles := map[string]bool{}
		for _, b := range bindings {
			roles[b.Role] = true
		}
		if len(roles) != 1 {
			return nil, errors.New("role required")
		}
		out = slices.Clone(bindings)
	} else {
		for _, b := range bindings {
			if b.Role == role {
				out = append(out, b)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("role not found")
		}
	}
	slices.SortFunc(out, func(a, b state.Binding) int { return cmp.Compare(a.Unit, b.Unit) })
	return out, nil
}

func (c *Controller) operationBinding(ctx context.Context, app, role string) (state.Binding, error) {
	bindings, err := c.operationBindings(ctx, app, role)
	if err != nil {
		return state.Binding{}, err
	}
	if i := slices.IndexFunc(bindings, func(b state.Binding) bool { return b.Unit == 1 }); i >= 0 {
		return bindings[i], nil
	}
	return bindings[0], nil
}

// checkReplicas refuses a scale of role that expects current replicas when spec, the live service's, is configured for
// another count. How many tasks run does not matter. A nil current checks nothing.
func checkReplicas(spec json.RawMessage, role string, current *int) error {
	if current == nil {
		return nil
	}
	have, err := replicatedDesiredTasks(spec)
	if err != nil {
		return err
	}
	if have != *current {
		return reason.ReplicasChanged(role, have, *current)
	}
	return nil
}

// scalePreflight refuses a scale of b's service live to n replicas that must not or cannot be carried out, before anything is
// written. The match it returns selects the tasks of live, which are also the ones the scale adds: a scale starts no
// generation. current is the configured count the scale expects.
func (c *Controller) scalePreflight(ctx context.Context, b state.Binding, live engine.ServiceSnapshot, n int, uptime time.Duration, current *int) (taskMatch, error) {
	if err := checkReplicas(live.Spec, b.Role, current); err != nil {
		return taskMatch{}, err
	}
	if refusal := pausedScale(classifyNative(live.UpdateStatus)); !refusal.IsZero() {
		return taskMatch{}, refusal
	}
	match, err := c.retainedTaskMatch(ctx, b, live.Spec)
	if err != nil {
		return taskMatch{}, err
	}
	return match, c.checkScaleHealth(ctx, live.Spec, n, uptime)
}

// checkScaleHealth refuses a scale to n replicas whose health Kedgr could not read wherever Swarm starts them. Another
// server's kedgr node shows no container without Kedgr's labels, and Swarm's word replaces it only for a health check in the
// task's spec (see TaskHealthOn).
func (c *Controller) checkScaleHealth(ctx context.Context, spec json.RawMessage, n int, uptime time.Duration) error {
	var service struct{ TaskTemplate json.RawMessage }
	var task struct {
		ContainerSpec struct{ Labels map[string]string }
	}
	if json.Unmarshal(spec, &service) != nil || json.Unmarshal(service.TaskTemplate, &task) != nil {
		return errors.New("invalid service task")
	}
	if n == 0 || uptime > 0 || nodeproto.Kedgrs(task.ContainerSpec.Labels) || hasHealthCheck(service.TaskTemplate) {
		return nil
	}
	return c.withView(ctx, func(pc placementView) error {
		if len(pc.nodes) != 1 {
			return errScaleHealthUnavailable
		}
		return nil
	})
}

func (c *Controller) inspectOperation(ctx context.Context, req Request, operation string) (state.Binding, engine.ServiceSnapshot, json.RawMessage, int, error) {
	b, err := c.operationBinding(ctx, req.App, req.Role)
	if err != nil {
		return b, engine.ServiceSnapshot{}, nil, 0, err
	}
	live, err := c.engine().InspectService(ctx, b.Name)
	if err != nil || live.ID != b.ServiceID {
		return b, live, nil, 0, errors.New("bound service unavailable")
	}
	rel, err := c.Store.Applied(ctx, req.App)
	if err != nil {
		return b, live, nil, 0, errors.New("applied release unavailable")
	}
	var m manifest.Manifest
	if json.Unmarshal(rel.Manifest, &m) != nil {
		return b, live, nil, 0, errors.New("applied manifest unavailable")
	}
	if err = validateInheritedRuntime(live.Spec); err != nil {
		return b, live, nil, 0, err
	}
	uptime, err := appliedRoleUptime(m.Apps[req.App], b.Role, live.Spec)
	if err != nil {
		return b, live, nil, 0, err
	}
	desired, n, err := runtimeSpec(live.Spec, b, m.Project, c.Environment, operation, req.Kind, req.Replicas, uptime)
	if err != nil {
		return b, live, nil, 0, err
	}
	if req.Kind == "scale" {
		if _, err = c.scalePreflight(ctx, b, live, n, uptime, req.CurrentReplicas); err != nil {
			return b, live, nil, 0, err
		}
	}
	if isGlobalSpec(live.Spec) {
		n, err = startupTaskCount(live)
		if err != nil {
			return b, live, nil, 0, err
		}
	}
	return b, live, desired, n, nil
}

// errScaleEveryServer refuses scaling a managed connector that runs in Swarm global mode on every matching server.
var errScaleEveryServer = reason.Fixed(reason.ScaleConnectorEveryServer)

// errScaleEveryServerRole refuses scaling an image role that runs on every matching server.
var errScaleEveryServerRole = reason.Fixed(reason.ScaleRoleEveryServer)

// scaleEveryServer is the refusal of a scale of role of app in applied manifest m, or the zero Reason when this check
// does not refuse it: errScaleEveryServer for the managed connector, errScaleEveryServerRole for an image role. It refuses
// an image role only when role names a role of the app, or is empty and the app has exactly one role.
func scaleEveryServer(m manifest.Manifest, app, role string) Refusal {
	if app == manifest.ConnectorAppName {
		if _, ok := m.ConnectorWhere().(manifest.EveryServer); ok {
			return errScaleEveryServer
		}
		return Refusal{}
	}
	a, ok := m.Apps[app]
	if !ok || a.Kind != "image" {
		return Refusal{}
	}
	if role == "" {
		if len(a.Roles) != 1 {
			return Refusal{}
		}
		for name := range a.Roles {
			role = name
		}
	} else if _, exists := a.Roles[role]; !exists {
		return Refusal{}
	}
	if _, ok := m.RoleWhere(app, role).(manifest.EveryServer); ok {
		return errScaleEveryServerRole
	}
	return Refusal{}
}

func (c *Controller) planOperation(ctx context.Context, actor Actor, req Request) (Plan, error) {
	if req.Kind == "restart" || req.Kind == "scale" {
		m, compose, err := c.appliedCompose(ctx, req.App)
		if err != nil {
			return Plan{}, err
		}
		if compose {
			return c.planComposeOperation(ctx, req, m)
		}
		if req.Kind == "scale" {
			if refusal := scaleEveryServer(m, req.App, req.Role); !refusal.IsZero() {
				return Plan{}, refusal
			}
		}
	}
	switch req.Kind {
	case "remove":
		return c.planRemove(ctx, actor, req)
	case "destroy":
		return c.planDestroy(ctx, actor, req)
	case restoreKind:
		return c.planRestore(ctx, actor, req)
	case "exec":
		if !actor.Admin {
			return Plan{}, errors.New("administrator required")
		}
		target, err := c.execTarget(ctx, req)
		if err != nil {
			return Plan{}, err
		}
		return Plan{App: req.App, Command: req.Command, Exec: &ExecPlan{Target: target.name}}, nil
	case "run":
		return c.planRun(ctx, actor, req)
	case "prune":
		if !actor.Admin {
			return Plan{}, errors.New("administrator required")
		}
		ctx = withHostScope(ctx)
		if _, err := c.prunePlan(ctx); err != nil {
			return Plan{}, err
		}
		if _, err := c.prunableHooks(ctx, false); err != nil {
			return Plan{}, err
		}
		return Plan{}, nil
	case "restart", "scale":
		b, live, _, _, err := c.inspectOperation(ctx, req, "plan")
		if err != nil {
			return Plan{}, err
		}
		plan := Plan{App: req.App, Roles: []string{b.Role}}
		if req.Kind == "scale" {
			last := classifyNative(live.UpdateStatus)
			if last == nativeUpdating || last == nativeRollingBack {
				plan.Notes = []string{"role " + b.Role + ": the service's last update is still in progress; the scale waits for it to end"}
			}
		}
		return plan, nil
	default:
		return Plan{}, errors.New("operation unavailable")
	}
}

// serviceImageHost is the registry host of the image a service spec runs.
func serviceImageHost(spec json.RawMessage) (string, error) {
	var v struct {
		TaskTemplate struct{ ContainerSpec struct{ Image string } }
	}
	if err := json.Unmarshal(spec, &v); err != nil {
		return "", errors.New("service image unavailable")
	}
	return imageHost(v.TaskTemplate.ContainerSpec.Image)
}

// imageHost is the registry host of an image reference.
func imageHost(image string) (string, error) {
	ref, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return "", errors.New("service image unavailable")
	}
	return reference.Domain(ref), nil
}
func (c *Controller) operationAuth(ctx context.Context, app string, spec json.RawMessage) (*engine.RegistryAuth, error) {
	r, err := c.Store.Applied(ctx, app)
	if err != nil {
		return nil, errors.New("applied release unavailable")
	}
	var m manifest.Manifest
	if err = json.Unmarshal(r.Manifest, &m); err != nil {
		return nil, errors.New("applied manifest unavailable")
	}
	host, err := serviceImageHost(spec)
	if err != nil {
		return nil, err
	}
	reg, ok := m.Registries[host]
	if !ok {
		return nil, nil
	}
	info, value, err := c.Store.Secret(ctx, reg.PasswordSecret)
	if err != nil || info.Registry != host {
		return nil, errors.New("registry credential unavailable")
	}
	return &engine.RegistryAuth{Username: reg.Username, Password: string(value), ServerAddress: host}, nil
}
func (c *Controller) runOperation(ctx context.Context, op state.Operation, actor Actor, req Request) state.Outcome {
	if req.Kind == "remove" {
		return c.runRemove(ctx, op, actor, req)
	}
	if req.Kind == "destroy" {
		return c.runDestroy(ctx, op, actor, req)
	}
	if req.Kind == restoreKind {
		return c.runRestore(ctx, op, actor, req)
	}
	if req.Kind == "exec" {
		return c.runExec(ctx, op, actor, req)
	}
	if req.Kind == "run" {
		return c.runRun(ctx, op, actor, req)
	}
	if req.Kind == "park" {
		return c.runPark(ctx)
	}
	if req.Kind == handoffPullKind {
		return c.runHandoffPull(ctx, req)
	}
	if req.Kind == handoffPurgeKind {
		return c.runHandoffPurge(ctx, actor, req)
	}
	if req.Kind == "prune" {
		if !actor.Admin {
			return failedAt(stepPruneAuthorization, errSessionAdmin)
		}
		active, err := c.Store.Active(ctx)
		if err != nil || active.ID != op.ID {
			return failedAt(stepPruneOwnership, reason.Fixed(reason.OperationOwnershipUnavailable))
		}
		if _, failure := c.pruneNow(ctx); !failure.IsZero() {
			return failedAt(pruneFailureStep(failure), failure)
		}
		return state.Outcome{State: "succeeded"}
	}
	if req.Kind != "restart" && req.Kind != "scale" {
		return failedAt(stepOperationDispatch, reason.Fixed(reason.OperationUnavailable))
	}
	m, compose, err := c.appliedCompose(ctx, req.App)
	if err != nil {
		return failedAt(runtimeFailureStep(req.Kind, stepRestartApplied, stepScaleApplied), reason.Fixed(reason.OperationPreflightFailed))
	}
	if compose {
		if req.Kind == "scale" {
			return failedAt(stepScaleKind, errScaleCompose)
		}
		return c.runComposeRestart(ctx, m, req)
	}
	if req.Kind == "scale" {
		if refusal := scaleEveryServer(m, req.App, req.Role); !refusal.IsZero() {
			return failedAt(stepScalePlacement, refusal)
		}
	}
	var bindings []state.Binding
	if req.Kind == "restart" {
		bindings, err = c.operationBindings(ctx, req.App, req.Role)
	} else {
		var b state.Binding
		b, err = c.operationBinding(ctx, req.App, req.Role)
		if err == nil {
			bindings = []state.Binding{b}
		}
	}
	if err != nil {
		return failedAt(runtimeFailureStep(req.Kind, stepRestartBindings, stepScaleBindings), reason.Fixed(reason.OperationPreflightFailed))
	}
	// Preflight every unit before mutating the first one, so a gone or unreadable later unit leaves nothing changed.
	steps := make([]restartStep, 0, len(bindings))
	for _, b := range bindings {
		step, err := c.prepareRestartUnit(ctx, m, req, b, op.ID)
		if err != nil {
			return failedAt(runtimeFailureStep(req.Kind, stepRestartPrepare, stepScalePrepare), runtimePreflightCategory(err))
		}
		steps = append(steps, step)
	}
	for idx, step := range steps {
		if out := c.rollRestartUnit(ctx, op, req.Kind, step, idx+1); out != nil {
			return *out
		}
	}
	return state.Outcome{State: "succeeded"}
}

type restartStep struct {
	b         state.Binding
	live      engine.ServiceSnapshot
	desired   json.RawMessage
	n         int
	uptime    time.Duration
	auth      *engine.RegistryAuth
	countOnly bool
	match     taskMatch
	allowance time.Duration
	current   *int // the configured count a scale expects; nil expects none
}

func (c *Controller) prepareRestartUnit(ctx context.Context, m manifest.Manifest, req Request, b state.Binding, opID string) (restartStep, error) {
	live, err := c.engine().InspectService(ctx, b.Name)
	if err != nil || live.ID != b.ServiceID {
		return restartStep{}, errors.New("bound service unavailable")
	}
	if err = validateInheritedRuntime(live.Spec); err != nil {
		return restartStep{}, err
	}
	uptime, err := appliedRoleUptime(m.Apps[req.App], b.Role, live.Spec)
	if err != nil {
		return restartStep{}, err
	}
	desired, n, err := runtimeSpec(live.Spec, b, m.Project, c.Environment, opID, req.Kind, req.Replicas, uptime)
	if err != nil {
		return restartStep{}, err
	}
	countOnly := req.Kind == "scale"
	match := taskMatch{serviceID: b.ServiceID, generation: opID}
	if countOnly {
		if match, err = c.scalePreflight(ctx, b, live, n, uptime, req.CurrentReplicas); err != nil {
			return restartStep{}, err
		}
	}
	if isGlobalSpec(live.Spec) {
		n, err = startupTaskCount(live)
		if err != nil {
			return restartStep{}, err
		}
	}
	auth, err := c.operationAuth(ctx, req.App, live.Spec)
	if err != nil {
		return restartStep{}, err
	}
	var replacement replacementSpec
	replaced, err := startupTaskCount(live)
	if json.Unmarshal(live.Spec, &replacement) != nil || err != nil {
		return restartStep{}, errors.New("service spec unavailable")
	}
	if countOnly {
		replaced = 0
	}
	toBudget := n
	if isGlobalSpec(live.Spec) {
		toBudget = max(1, n)
	}
	budget, err := replacementBudget(m.Apps[req.App], 0, replaced, toBudget, replacement.parallelism())
	if err != nil {
		return restartStep{}, err
	}
	allowance, err := addStartupAllowance(serviceCleanupAllowance, budget)
	if err != nil {
		return restartStep{}, err
	}
	return restartStep{
		b:         b,
		live:      live,
		desired:   desired,
		n:         n,
		uptime:    uptime,
		auth:      auth,
		countOnly: countOnly,
		match:     match,
		allowance: allowance,
		current:   req.CurrentReplicas,
	}, nil
}

func (c *Controller) rollRestartUnit(ctx context.Context, op state.Operation, kind string, step restartStep, ordinal int) *state.Outcome {
	unitCtx, cancel := context.WithTimeout(ctx, step.allowance)
	defer cancel()
	deadline, _ := unitCtx.Deadline()
	i := state.Intent{
		Ordinal:     ordinal,
		Kind:        "update",
		Role:        step.b.Role,
		Name:        step.b.Name,
		ServiceID:   step.b.ServiceID,
		SeenVersion: step.live.Version,
		Generation:  op.ID,
		Deadline:    deadline,
		Before:      step.live.Spec,
		Desired:     step.desired,
		Uptime:      step.uptime,
	}
	if err := applyIntent(unitCtx, c.Store, c.engine(), op.ID, i, step.auth, step.current); err != nil {
		var before beforeServiceMutation
		switch {
		case errors.Is(err, errPreviousUpdateUnsettled):
			out := failedAt(runtimeFailureStep(kind, stepRestartPreviousUpdate, stepScalePreviousUpdate), errRuntimePreviousUpdateUnsettled)
			return &out
		case errors.Is(err, errScaleUpdatePaused):
			out := failedAt(runtimeFailureStep(kind, stepRestartPreviousState, stepScalePreviousState), errScaleUpdatePaused)
			return &out
		case errors.Is(err, errScaleRollbackPaused):
			out := failedAt(runtimeFailureStep(kind, stepRestartPreviousState, stepScalePreviousState), errScaleRollbackPaused)
			return &out
		case errors.As(err, &before):
			out := c.runtimeUnwritten(unitCtx, kind, err)
			return &out
		}
		out := c.runtimeRecovery(unitCtx, "update", reason.Fixed(reason.ServiceUpdateRecovery), err)
		return &out
	}
	goal, err := rolloutGoal(step.match, step.desired, i.Before, step.countOnly)
	if err == nil {
		// The watch's drain cutoff must not shorten the runtime operation's single parent allowance.
		watch := newRolloutWatch(goal, startBudget{uptime: i.Uptime}, rolloutTiming{drain: step.allowance})
		watch.resume = pausedUpdateResume(c.engine(), i, step.auth)
		_, err = watch.wait(unitCtx, c.rollout())
	}
	if err != nil {
		phase, cat := runtimeConvergenceFailure(err)
		out := c.runtimeRecovery(unitCtx, phase, cat, err)
		return &out
	}
	if err := c.Store.MarkStep(unitCtx, op.ID, i.Ordinal, "verified", json.RawMessage(`{}`)); err != nil {
		out := c.runtimeRecovery(unitCtx, "journal", reason.Fixed(reason.ServiceJournalRecovery), err)
		return &out
	}
	return nil
}

func runtimeConvergenceFailure(result error) (phase string, publicCat reason.Reason) {
	var journalErr intentJournalError
	switch {
	case errors.As(result, &journalErr):
		return "journal", reason.Fixed(reason.ServiceJournalRecovery)
	case errors.Is(result, errServiceInspectBeforeUpdate), errors.Is(result, errServiceChangedBeforeUpdate), errors.Is(result, errServiceUpdateUncertain):
		return "update", reason.Fixed(reason.ServiceUpdateRecovery)
	case errors.Is(result, errNativeUpdateIncomplete), errors.Is(result, errUpdateStatus), errors.Is(result, errUpdateDeadline), errors.Is(result, errUpdatedServiceInspect):
		return "completion", reason.Fixed(reason.ServiceUpdateRecovery)
	case errors.Is(result, errSurplusRunning), errors.Is(result, errServiceDrainDeadline):
		return "drain", reason.Fixed(reason.ServiceDrainRecovery)
	default:
		return "health", reason.Fixed(reason.ServiceHealthRecovery)
	}
}

type taskMatch struct {
	serviceID, generation, image string
	template                     map[string]any
}

var errGenerationUnavailable = errors.New("generation unavailable")

func (c *Controller) boundTaskMatch(ctx context.Context, b state.Binding, raw json.RawMessage) (taskMatch, error) {
	var task struct {
		ContainerSpec struct{ Labels map[string]string }
	}
	if json.Unmarshal(raw, &task) != nil {
		return taskMatch{}, errors.New("invalid service task")
	}
	match := taskMatch{serviceID: b.ServiceID, generation: task.ContainerSpec.Labels["kedgr.operation"]}
	if match.generation != "" {
		return match, nil
	}
	release, err := c.Store.Applied(ctx, b.App)
	if err != nil {
		return taskMatch{}, errors.New("applied release unavailable")
	}
	// Adoption keeps the deploy operation kind and records its flag in the public request.
	op, err := c.Store.Operation(ctx, release.OperationID)
	var req struct {
		Adopt bool `json:"adopt"`
	}
	if err != nil || json.Unmarshal(op.PublicRequest, &req) != nil || !req.Adopt {
		return taskMatch{}, errGenerationUnavailable
	}
	image, err := reference.ParseNormalizedNamed(release.Digest)
	pinned, ok := image.(reference.Canonical)
	if err != nil || !ok {
		return taskMatch{}, errors.New("applied image is not pinned")
	}
	return templateTaskMatch(b.ServiceID, pinned, raw), nil
}

// retainedTaskMatch is boundTaskMatch for a write that keeps the task template of b's service spec, and so its tasks.
func (c *Controller) retainedTaskMatch(ctx context.Context, b state.Binding, spec json.RawMessage) (taskMatch, error) {
	template, ok := taskTemplateRaw(spec)
	if !ok {
		return taskMatch{}, errors.New("invalid service task")
	}
	match, err := c.boundTaskMatch(ctx, b, template)
	if err != nil {
		return taskMatch{}, err
	}
	var task struct{ ContainerSpec struct{ Image string } }
	if match.image != "" && (json.Unmarshal(template, &task) != nil || !samePinnedImage(match.image, task.ContainerSpec.Image)) {
		// Changed by hand since the adoption: no task of this template matches the release's image.
		return taskMatch{}, errors.New("service image is not the applied release's")
	}
	return match, nil
}

// templateTaskMatch matches the current tasks of a service without a generation label: its own, that run image with the
// service's task template raw.
func templateTaskMatch(serviceID string, image reference.Canonical, raw json.RawMessage) taskMatch {
	return taskMatch{serviceID: serviceID, image: image.String(), template: normalizedTaskTemplate(raw)}
}

func (m taskMatch) matches(t engine.ServiceTask) bool {
	if t.ServiceID != m.serviceID {
		return false
	}
	if m.image == "" {
		return t.Labels["kedgr.operation"] == m.generation
	}
	// A release holds its image without the tag, which a service adopted with a tag and a digest keeps.
	return samePinnedImage(m.image, t.Image) && m.template != nil && reflect.DeepEqual(m.template, normalizedTaskTemplate(t.Spec))
}

func normalizedTaskTemplate(raw json.RawMessage) map[string]any {
	var spec map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&spec) != nil {
		return nil
	}
	// Moby sets this default only on the service side: https://github.com/moby/moby/blob/6a43e3d/daemon/cluster/convert/service.go#L121-L125
	// The task API omits the endpoint spec, so endpoint-only changes are invisible here.
	if spec["Runtime"] == "container" {
		delete(spec, "Runtime")
	}
	// Swarm keeps a running task when only the placement changed and its node still meets the constraints. The task then
	// keeps the placement it started with: https://github.com/moby/swarmkit/blob/5418507a43a2/manager/orchestrator/task.go#L74-L150
	delete(spec, "Placement")
	return spec
}

func (c *Controller) boundGoal(ctx context.Context, b state.Binding, live engine.ServiceSnapshot, app manifest.App) (serviceGoal, startBudget, error) {
	var v struct {
		Name         string
		TaskTemplate json.RawMessage
	}
	desired, err := startupTaskCount(live)
	if json.Unmarshal(live.Spec, &v) != nil || v.Name != b.Name || err != nil {
		return serviceGoal{}, startBudget{}, errors.New("invalid bound service")
	}
	uptime, err := appliedRoleUptime(app, b.Role, live.Spec)
	if err != nil {
		return serviceGoal{}, startBudget{}, err
	}
	var match candidate = stoppedService{id: b.ServiceID}
	if isGlobalSpec(live.Spec) || desired != 0 {
		match, err = c.boundTaskMatch(ctx, b, v.TaskTemplate)
		if errors.Is(err, errGenerationUnavailable) {
			return serviceGoal{}, startBudget{}, errors.New("service generation unavailable")
		}
		if err != nil {
			return serviceGoal{}, startBudget{}, err
		}
	}
	goal, err := newRolloutGoal(match, live.Spec, nil, false, false)
	return goal, startBudget{uptime: uptime}, err
}
func (c *Controller) Wait(ctx context.Context, app, role string) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("wait requires a deadline")
	}
	if c.Store == nil || c.engine() == nil || app == "" {
		return errors.New("managed app unavailable")
	}
	bindings, err := c.Store.Bindings(ctx, app)
	if err != nil {
		return err
	}
	if len(bindings) == 0 {
		return errors.New("managed app unavailable")
	}
	m, _, err := c.appliedCompose(ctx, app)
	if err != nil {
		return err
	}
	matched := false
	for _, b := range bindings {
		if role != "" && b.Role != role {
			continue
		}
		matched = true
		live, err := c.engine().InspectService(ctx, b.Name)
		if err != nil || live.ID != b.ServiceID {
			return errors.New("bound service unavailable")
		}
		goal, budget, err := c.boundGoal(ctx, b, live, m.Apps[app])
		if err != nil {
			return err
		}
		if _, err = newRolloutWatch(goal, budget, rolloutTiming{}).wait(ctx, c.rollout()); err != nil {
			if errors.Is(err, errNativeUpdateIncomplete) {
				return reason.Fixed(reason.RolloutUpdateIncomplete)
			}
			return err
		}
	}
	if !matched {
		return errors.New("role not found")
	}
	return nil
}

// redactAll replaces every managed secret value (literal, JSON-escaped, or Go-escaped)
// and repairs invalid UTF-8 without truncating.
func redactAll(output []byte, secrets [][]byte) string {
	return newSecretMatcher(secrets).redactAll(output)
}

func redactOutput(output []byte, secrets [][]byte) string {
	return newSecretMatcher(secrets).redactOutput(output)
}

// serviceInventory is the cluster's list of services a prune and the reset of an unbound app read.
type serviceInventory interface {
	InventoryServices(context.Context) ([]engine.InventoryService, error)
}

// hostInventory is a host's images and containers a prune reads, and the image removal it makes.
type hostInventory interface {
	Host
	InventoryImages(context.Context) ([]engine.InventoryImage, error)
	InventoryContainers(context.Context) ([]engine.InventoryContainer, error)
	RemoveImageRef(context.Context, string) error
}

// pruneHost is one server a prune works on: its name, the node its acquired images are recorded under, and its Host.
type pruneHost struct {
	server, node string
	h            hostInventory
}

// hostCandidates are the images a prune removes on one server: those Kedgr acquired on its node that nothing there uses
// and no retained release needs.
type hostCandidates struct {
	pruneHost
	images []state.AcquiredImage
}

// errNoInventory is a prune on Docker that offers no service inventory, or a server whose Host offers no image and
// container inventory.
var errNoInventory = errors.New("image inventory unavailable")

// pruneHosts are the cluster's service inventory and every server a prune works on (everyHost). Prune is maintenance: a
// server whose Host cannot be looked up is skipped and logged, and its acquired images and hook records wait for a later
// prune (4c).
func (c *Controller) pruneHosts(ctx context.Context) (serviceInventory, []pruneHost, error) {
	services, ok := c.engine().(serviceInventory)
	if !ok || c.Store == nil {
		return nil, nil, errNoInventory
	}
	targets, faults, err := c.everyHost(ctx)
	if err != nil {
		return nil, nil, errNoInventory
	}
	for _, f := range faults {
		log := logctx.From(ctx, c.Log)
		if scope.ValidResolvedServer(f.server) {
			log = log.With("server", f.server)
		}
		log.WarnContext(ctx, "prune skipped a server that cannot answer")
	}
	hosts := make([]pruneHost, 0, len(targets))
	for _, t := range targets {
		h, ok := t.Host.(hostInventory)
		if !ok {
			return nil, nil, errNoInventory
		}
		hosts = append(hosts, pruneHost{t.server, t.node, h})
	}
	return services, hosts, nil
}

func pruneCandidates(owned []state.AcquiredImage, refs, ids map[string]bool) []state.AcquiredImage {
	var out []state.AcquiredImage
	for _, i := range owned {
		if !refs[i.Ref] && !ids[i.ID] {
			out = append(out, i)
		}
	}
	return out
}

// errPruneHistory is the failure to read what the state holds about releases and acquired images.
var errPruneHistory = reason.Fixed(reason.PruneReleaseHistoryUnavailable)

var (
	errAppliedRelease  = errors.New("applied release unavailable")
	errAppliedManifest = errors.New("applied manifest unavailable")
	errAppliedApp      = errors.New("applied app unavailable")
)

// pruneCause carries a typed prune failure category internally so prune execution classifies it
// by identity without exposing it as a public reason.Reason to planning or destroy-preflight callers.
type pruneCause struct {
	public reason.Reason
}

func (e pruneCause) Error() string { return e.public.Text() }

// inventoryFailure classifies an inventory read failure by identity: Docker transport/host unavailability
// becomes DockerUnavailable, otherwise the specific typed inventory category.
func inventoryFailure(err error, what reason.Reason) error {
	if errors.Is(err, engine.ErrTransport) || errors.Is(err, engine.ErrUnansweredDeadline) || errors.Is(err, errHostsUnavailable) {
		return pruneCause{public: reason.Fixed(reason.DockerUnavailable)}
	}
	return pruneCause{public: what}
}

// pruneFailure maps a prune planning error to its typed public category by identity, never by error text.
func pruneFailure(err error) reason.Reason {
	var cause pruneCause
	if errors.As(err, &cause) && !cause.public.IsZero() {
		return cause.public
	}
	if r, ok := reason.From(err); ok {
		switch r.Code() {
		case reason.DockerUnavailable,
			reason.PruneImageInventoryUnavailable,
			reason.PruneContainerInventoryUnavailable,
			reason.PruneServiceInventoryUnavailable,
			reason.PruneContainerImageUnknown,
			reason.PruneServiceImageUnknown,
			reason.PruneReleaseHistoryUnavailable:
			return r
		}
	}
	switch {
	case errors.Is(err, engine.ErrTransport), errors.Is(err, engine.ErrUnansweredDeadline), errors.Is(err, errHostsUnavailable):
		return reason.Fixed(reason.DockerUnavailable)
	case errors.Is(err, errPruneHistory), errors.Is(err, errAppliedRelease), errors.Is(err, errAppliedManifest), errors.Is(err, errAppliedApp):
		return reason.Fixed(reason.PruneReleaseHistoryUnavailable)
	}
	return reason.Fixed(reason.PruneImageInventoryUnavailable)
}

// pruneNow removes the finished hook containers Kedgr journaled, and the images Kedgr acquired that no container or
// service uses and no retained release needs. It returns the references of the images it removed, and a typed public
// failure category, which is zero on success.
func (c *Controller) pruneNow(ctx context.Context) (removed []string, failure reason.Reason) {
	return c.pruneNowWithForeign(ctx, nil)
}

// pruneNowWithForeign prunes each server Kedgr may have pulled on or run one-offs on (4c). On each it removes only images
// acquired on that server's node, so an image Kedgr pulled on another server, or before images were recorded by node,
// stays.
func (c *Controller) pruneNowWithForeign(ctx context.Context, foreignImages map[string]bool) (removed []string, failure reason.Reason) {
	ctx = withHostScope(ctx)
	plans, err := c.prunePlanWithForeign(ctx, pruneExclusions{}, foreignImages)
	if err != nil {
		return nil, pruneFailure(err)
	}
	hooks, err := c.prunableHooks(ctx, true)
	if err != nil {
		return nil, reason.Fixed(reason.PruneHookInventoryUnavailable)
	}
	for _, h := range hooks {
		if e := h.on.RemoveContainer(ctx, h.ID); e != nil && !statusIs(e, 404) {
			return nil, reason.Fixed(reason.PruneHookRemovalFailed)
		}
		if e := c.Store.ForgetCompletedOneOff(ctx, h.CompletedOneOff); e != nil {
			return nil, reason.Fixed(reason.PruneHookInventoryUnavailable)
		}
	}
	for _, p := range plans {
		for _, i := range p.images {
			current, err := p.h.InspectImage(ctx, i.Ref)
			if err != nil || current.ID != i.ID {
				return removed, reason.Fixed(reason.PruneImageIdentityChanged)
			}
			if err = p.h.RemoveImageRef(ctx, i.Ref); err != nil {
				return removed, reason.Fixed(reason.PruneImageRemovalFailed)
			}
			if err = c.Store.ForgetImage(ctx, p.node, i.Ref, i.ID); err != nil {
				return removed, reason.Fixed(reason.PruneImageJournalFailed)
			}
			// Name the server so a multi-server prune or destroy does not look like a duplicate line.
			removed = append(removed, i.Ref+" on server "+p.server)
		}
	}
	return removed, reason.Reason{}
}

// pruneExclusions lists what a caller is about to remove, so the images only that needs are counted as unused. A plan made
// with them is what prune would find once the removals are done.
type pruneExclusions struct {
	containers, services, apps map[string]bool // container IDs, service IDs and app names that are going away
}

func (c *Controller) prunePlan(ctx context.Context) ([]hostCandidates, error) {
	return c.prunePlanWithForeign(ctx, pruneExclusions{}, nil)
}

func (c *Controller) foreignImages(ctx context.Context) (map[string]bool, error) {
	images := map[string]bool{}
	if c.Foreign != nil {
		foreign, err := c.Foreign(ctx)
		if err != nil {
			return nil, errPruneHistory
		}
		for ref := range foreign.Images {
			images[ref] = true
		}
	}
	return images, nil
}

// prunePlanWithForeign is what a prune removes on each server of pruneHosts: the images Kedgr acquired on that server's
// node, never those of another node or of none, that no container there uses and no service or retained release needs.
func (c *Controller) prunePlanWithForeign(ctx context.Context, gone pruneExclusions, foreignImages map[string]bool) ([]hostCandidates, error) {
	se, hosts, err := c.pruneHosts(ctx)
	if err != nil {
		return nil, err
	}
	services, err := se.InventoryServices(ctx)
	if err != nil {
		return nil, inventoryFailure(err, reason.Fixed(reason.PruneServiceInventoryUnavailable))
	}
	refs, err := c.retainedImages(ctx, gone.apps)
	if err != nil {
		return nil, err
	}
	if foreignImages == nil {
		foreignImages, err = c.foreignImages(ctx)
		if err != nil {
			return nil, err
		}
	}
	for ref := range foreignImages {
		refs[ref] = true
	}
	for _, svc := range services {
		if gone.services[svc.ID] {
			continue
		}
		for _, spec := range []json.RawMessage{svc.Spec, svc.PreviousSpec} {
			if len(spec) == 0 || string(spec) == "null" {
				continue
			}
			var v struct {
				TaskTemplate struct{ ContainerSpec struct{ Image string } }
			}
			if json.Unmarshal(spec, &v) != nil || v.TaskTemplate.ContainerSpec.Image == "" {
				return nil, pruneCause{public: reason.Fixed(reason.PruneServiceImageUnknown)}
			}
			// A reference a server no longer resolves, such as the previous spec of a service whose old image was removed,
			// protects nothing there: there is no local image for it. Every reference that does resolve stays protected.
			refs[v.TaskTemplate.ContainerSpec.Image] = true
		}
	}
	out := make([]hostCandidates, 0, len(hosts))
	for _, h := range hosts {
		images, err := c.hostCandidates(ctx, h, gone, refs)
		if err != nil {
			return nil, err
		}
		out = append(out, hostCandidates{h, images})
	}
	return out, nil
}

// hostCandidates is what a prune removes on one server: what Kedgr acquired on its node, less every image a container
// there uses and every image there that refs name.
func (c *Controller) hostCandidates(ctx context.Context, h pruneHost, gone pruneExclusions, refs map[string]bool) ([]state.AcquiredImage, error) {
	owned, err := c.Store.AcquiredImages(ctx, h.node)
	if err != nil {
		return nil, errPruneHistory
	}
	images, err := h.h.InventoryImages(ctx)
	if err != nil {
		return nil, inventoryFailure(err, reason.Fixed(reason.PruneImageInventoryUnavailable))
	}
	containers, err := h.h.InventoryContainers(ctx)
	if err != nil {
		return nil, inventoryFailure(err, reason.Fixed(reason.PruneContainerInventoryUnavailable))
	}
	ids := map[string]bool{}
	aliases := map[string]string{}
	for _, img := range images {
		for _, ref := range append(append([]string{}, img.RepoTags...), img.RepoDigests...) {
			aliases[ref] = img.ID
		}
		aliases[img.ID] = img.ID
	}
	for _, ctr := range containers {
		if gone.containers[ctr.ID] {
			continue
		}
		if ctr.ImageID == "" {
			return nil, pruneCause{public: reason.Fixed(reason.PruneContainerImageUnknown)}
		}
		ids[ctr.ImageID] = true
	}
	for ref := range refs {
		if id := aliases[ref]; id != "" {
			ids[id] = true
		}
	}
	return pruneCandidates(owned, refs, ids), nil
}

// RetainedImages returns the references protected by this environment's release history.
func (c *Controller) RetainedImages(ctx context.Context) (map[string]bool, error) {
	return c.retainedImages(ctx, nil)
}

func (c *Controller) retainedImages(ctx context.Context, goneApps map[string]bool) (map[string]bool, error) {
	history, err := c.Store.ReleaseDigestsForAppliedApps(ctx)
	if err != nil {
		return nil, errPruneHistory
	}
	refs := map[string]bool{}
	for app, digests := range history {
		if goneApps[app] {
			continue
		}
		current, err := c.Store.Applied(ctx, app)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, errAppliedRelease
		}
		var m manifest.Manifest
		if json.Unmarshal(current.Manifest, &m) != nil {
			return nil, errAppliedManifest
		}
		if _, ok := m.Apps[app]; !ok {
			return nil, errAppliedApp
		}
		refs[current.Digest] = true
		for _, digest := range digests {
			refs[digest] = true
		}
	}
	return refs, nil
}

type execEngine interface {
	InspectContainer(context.Context, string) (engine.ContainerSnapshot, error)
	Exec(context.Context, string, []string) (engine.ExecResult, error)
}

// composeContainersEngine lists the containers of a Compose project. An exec of a Compose app picks its container from them.
type composeContainersEngine interface {
	ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error)
}

// execKind checks that req names its container the way its app takes it: a role for an image app, a service for a Compose
// app. It reads the applied release only, so Admit can refuse the wrong flag before anything is journaled. It also reports
// whether the app is a Compose app.
func (c *Controller) execKind(ctx context.Context, req Request) (manifest.Manifest, bool, error) {
	m, compose, err := c.appliedCompose(ctx, req.App)
	if err != nil {
		return m, false, err
	}
	switch {
	case compose && req.Role != "":
		return m, true, errComposeRole
	case !compose && req.Service != "":
		return m, false, errExecServiceImage
	}
	return m, compose, nil
}

// execTarget is where an exec runs: the container, the stable name a plan shows (the bound service, or the Compose project
// and service), and the host that runs the container.
type execTarget struct {
	container string
	name      string
	host      Host
}

// execTarget finds the container an exec runs in, and names where it runs: the bound Swarm service of the role for an image
// app, or the Compose project and service of the container for a Compose app. The name is what a plan shows, so it stays the
// same when the container or its server changes.
func (c *Controller) execTarget(ctx context.Context, req Request) (execTarget, error) {
	if len(req.Command) == 0 || req.Command[0] == "" {
		return execTarget{}, errors.New("command required")
	}
	m, compose, err := c.execKind(ctx, req)
	if err != nil {
		return execTarget{}, err
	}
	if c.hosts() == nil {
		return execTarget{}, errHostsUnavailable
	}
	if compose {
		return c.composeExecTarget(ctx, m, req)
	}
	b, err := c.operationBinding(ctx, req.App, req.Role)
	if err != nil {
		return execTarget{}, err
	}
	live, err := c.engine().InspectService(ctx, b.Name)
	if err != nil || live.ID != b.ServiceID {
		return execTarget{}, errors.New("bound service unavailable")
	}
	if err = validateInheritedRuntime(live.Spec); err != nil {
		return execTarget{}, err
	}
	var spec struct {
		Name         string
		TaskTemplate json.RawMessage
	}
	if json.Unmarshal(live.Spec, &spec) != nil || spec.Name != b.Name {
		return execTarget{}, errors.New("invalid service")
	}
	match, err := c.boundTaskMatch(ctx, b, spec.TaskTemplate)
	if err != nil {
		return execTarget{}, err
	}
	uptime, err := appliedRoleUptime(m.Apps[req.App], b.Role, live.Spec)
	if err != nil {
		return execTarget{}, err
	}
	tasks, err := c.engine().ServiceTasks(ctx, b.ServiceID)
	if err != nil {
		return execTarget{}, errors.New("task inspection failed")
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].Slot < tasks[j].Slot })
	now := time.Now()
	for _, task := range tasks {
		if !match.matches(task) || task.State != "running" || task.DesiredState != "running" || task.ContainerID == "" {
			continue
		}
		h, err := c.taskHost(ctx, task)
		if err != nil {
			continue
		}
		e, ok := h.(execEngine)
		if !ok {
			continue
		}
		container, err := e.InspectContainer(ctx, task.ContainerID)
		if err != nil || !container.Running || container.ID != task.ContainerID ||
			match.generation != "" && container.Labels["kedgr.operation"] != match.generation {
			continue
		}
		if ready, _ := taskReady(ctx, c.rollout(), task, isGlobalSpec(live.Spec), uptime, now); ready {
			return execTarget{container: task.ContainerID, name: b.Name, host: h}, nil
		}
	}
	return execTarget{}, errors.New("healthy local container unavailable")
}

// composeExecTarget is the container a Compose app's exec runs in: the running container of the named service, or of the
// app's only service, on the app's server (dockerSite). It is chosen by the rule scheduled jobs use. The target names the
// service of that container. A list that gets no answer from the app's server fails with that server's text.
func (c *Controller) composeExecTarget(ctx context.Context, m manifest.Manifest, req Request) (execTarget, error) {
	site, err := c.dockerSite(ctx, m, req.App)
	if err != nil {
		return execTarget{}, err
	}
	h := site.host
	d, ok := h.(composeContainersEngine)
	if _, exec := h.(execEngine); !ok || !exec {
		return execTarget{}, errors.New("exec unavailable")
	}
	project := m.ComposeProject(c.Environment, req.App)
	containers, err := d.ComposeContainers(ctx, project)
	if err != nil {
		return execTarget{}, site.failure(err, errors.New("container inspection failed"))
	}
	id, err := jobs.PickComposeContainer(containers, req.Service)
	switch {
	case errors.Is(err, jobs.ErrNoRunningContainer):
		return execTarget{}, noRunningContainer(req.App, req.Service)
	case errors.Is(err, jobs.ErrSeveralServices):
		return execTarget{}, errExecServices
	case err != nil:
		return execTarget{}, err
	}
	for _, ct := range containers {
		if ct.ID == id {
			return execTarget{container: id, name: project + "/" + ct.Service, host: h}, nil
		}
	}
	return execTarget{}, errors.New("container inspection failed")
}

// noRunningContainer is the refusal of an exec whose Compose app has no running container of the service it names.
func noRunningContainer(app, service string) reason.Reason {
	return reason.ComposeNoRunningContainer(app, service)
}

func (c *Controller) runExec(ctx context.Context, op state.Operation, actor Actor, req Request) state.Outcome {
	if !actor.Admin {
		return failedAt(stepExecAuthorization, errSessionAdmin)
	}
	target, err := c.execTarget(ctx, req)
	if err != nil {
		if r, ok := reason.From(err); ok {
			return failedAt(stepExecTarget, r)
		}
		return failedAt(stepExecTarget, errSessionTarget)
	}
	secrets, err := c.redactionValues(ctx)
	if err != nil {
		return failedAt(stepExecRedaction, reason.Fixed(reason.SecretRedactionUnavailable))
	}
	desired, err := json.Marshal(struct {
		Command     []string `json:"command"`
		ContainerID string   `json:"container_id"`
	}{req.Command, target.container})
	if err != nil {
		return failedAt(stepExecRecording, reason.Fixed(reason.ExecPreparationFailed))
	}
	intent := state.Intent{Ordinal: 30000, Kind: "exec", Name: target.container, Desired: desired}
	if err = c.Store.RecordIntent(ctx, op.ID, intent); err != nil {
		return failedAt(stepExecRecording, reason.Fixed(reason.ExecJournalFailed))
	}
	if err = c.Store.MarkStep(ctx, op.ID, intent.Ordinal, "start_pending", json.RawMessage(`{}`)); err != nil {
		return failedAt(stepExecRecording, reason.Fixed(reason.ExecJournalFailed))
	}
	execCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	result, err := target.host.(execEngine).Exec(execCtx, target.container, req.Command)
	if err != nil {
		return recoveryOutcome(reason.Fixed(reason.ExecOutcomeUncertain), state.Outcome{})
	}
	receipt, err := json.Marshal(api.OperationOutput{Output: redactOutput(result.Output, secrets), ExitCode: result.ExitCode})
	if err != nil {
		return recoveryOutcome(reason.Fixed(reason.ExecResultUnavailable), state.Outcome{})
	}
	if err = c.Store.MarkStep(ctx, op.ID, intent.Ordinal, "finished", receipt); err != nil {
		return recoveryOutcome(reason.Fixed(reason.ExecResultUnavailable), state.Outcome{})
	}
	event, err := json.Marshal(api.ExitCodeEvent{ExitCode: result.ExitCode})
	if err != nil {
		return recoveryOutcome(reason.Fixed(reason.ExecResultUnavailable), state.Outcome{})
	}
	if err = c.Store.AppendEvent(ctx, op.ID, state.Event{Kind: "exec_finished", Data: event}); err != nil {
		return recoveryOutcome(reason.Fixed(reason.ExecResultUnavailable), state.Outcome{})
	}
	if result.ExitCode != 0 {
		return failedAt(stepExecExecution, reason.Fixed(reason.ExecReturnedNonzero))
	}
	return state.Outcome{State: "succeeded"}
}

type hookPruner interface {
	InspectContainer(context.Context, string) (engine.ContainerSnapshot, error)
	RemoveContainer(context.Context, string) error
}

func ownedFinishedHook(c engine.ContainerSnapshot, h state.CompletedOneOff, id scope.ID) bool {
	return !c.Running && c.ID == h.ID && id.Owns(c.Labels) && c.Labels["kedgr.operation"] == h.OperationID && c.Labels["kedgr.oneoff"] == h.Role
}

// hookOn is a finished one-off container a prune removes, and the Host of the server it is on.
type hookOn struct {
	state.CompletedOneOff
	on hookPruner
}

// prunableHooks are the journaled one-off containers that a prune removes: each is looked for on every server of
// everyHost, as a one-off runs where its role is placed. A record whose container no server holds is forgotten, with
// acknowledgeMissing, only when every server answered: one that could not be asked may still hold it.
func (c *Controller) prunableHooks(ctx context.Context, acknowledgeMissing bool) ([]hookOn, error) {
	hooks, err := c.Store.CompletedOneOffs(ctx)
	if err != nil {
		return nil, err
	}
	if len(hooks) == 0 {
		return nil, nil
	}
	targets, faults, err := c.everyHost(ctx)
	if err != nil {
		return nil, errors.New("hook inventory unavailable")
	}
	hosts := make([]hookPruner, 0, len(targets))
	for _, t := range targets {
		e, ok := t.Host.(hookPruner)
		if !ok {
			return nil, errors.New("hook inventory unavailable")
		}
		hosts = append(hosts, e)
	}
	var out []hookOn
	for _, h := range hooks {
		found := false
		for _, e := range hosts {
			container, err := e.InspectContainer(ctx, h.ID)
			if statusIs(err, 404) {
				continue
			}
			if err != nil {
				return nil, errors.New("hook inspection failed")
			}
			found = true
			if ownedFinishedHook(container, h, c.id()) {
				out = append(out, hookOn{h, e})
			}
			break
		}
		if !found && acknowledgeMissing && len(faults) == 0 {
			if err := c.Store.ForgetCompletedOneOff(ctx, h); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
