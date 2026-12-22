package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/observation"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// The refusals of a handoff start (plan-39 A6-6), each answered with 409.
var (
	errStartState   = reason.Fixed(reason.HandoffStartState)
	errStartApp     = reason.Fixed(reason.HandoffStartAppNotWaiting)
	errStartRelease = reason.Fixed(reason.HandoffStartReleaseMismatch)
)

// handoffStartKind is the operation that starts a recorded app of a move again on an arrived target or a restoring source
// (amendments A8-5, A8-13). It runs the rollback execution; the gate admits it while the ordinary kinds are refused.
const handoffStartKind = "handoff_start"

// HandoffStart admits the start of the recorded app req.App at release req.TargetRelease for the move attempt, as an
// operation of kind handoff_start (amendments A6-6, A8-3, A8-11). The row must be this attempt's, on an arrived target
// without its seal or on a restoring source; the app must be recorded and not done; and the release must be the app's
// Target release, with the recorded digest. The operation runs the rollback execution with the app's pins: up starts
// only the services that had a container at park, each from its pin. A resend with the same request id returns the
// operation admitted first.
func (c *Controller) HandoffStart(ctx context.Context, actor Actor, req Request, attempt string) (state.Operation, error) {
	sole, err := c.soleHost(ctx)
	if err != nil {
		return state.Operation{}, err
	}
	req.Kind = "rollback"
	req.move = handoffStartKind + "\x00" + attempt
	// A resend returns the operation admitted first before any check: that start may since have moved the app's target
	// release or marked it done. The hash holds the kind and the attempt, so the id resent for another attempt or by an
	// ordinary rollback conflicts (review S5-F2); the admission below hashes the same. Pins are not part of the hash.
	if req.RequestID != "" {
		sum, err := requestSum(req)
		if err != nil {
			return state.Operation{}, err
		}
		op, err := c.Store.AdmissionForRequest(ctx, req.RequestID, actor.ID, sum)
		if !errors.Is(err, sql.ErrNoRows) {
			return op, err
		}
	}
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return state.Operation{}, err
	}
	arrived := h.Side == state.HandoffTarget && h.Phase == state.HandoffArrived && !h.Completed()
	restoring := h.Side == state.HandoffSource && h.Phase == state.HandoffRestoring
	if !ok || h.Attempt != attempt || !arrived && !restoring {
		return state.Operation{}, api.NewError(409, "conflict", errStartState.Text(), nil)
	}
	apps, err := c.Store.HandoffApps(ctx)
	if err != nil {
		return state.Operation{}, err
	}
	i := slices.IndexFunc(apps, func(a state.HandoffApp) bool { return a.Name == req.App })
	if i < 0 || apps[i].Done {
		return state.Operation{}, api.NewError(409, "conflict", errStartApp.Text(), nil)
	}
	a := apps[i]
	if req.TargetRelease != c.HandoffTarget(ctx, sole, a) {
		return state.Operation{}, api.NewError(409, "conflict", errStartRelease.Text(), nil)
	}
	if chosen, err := c.selectRollback(ctx, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: a.Name, TargetRelease: req.TargetRelease}}); err != nil || chosen.Digest != a.Digest {
		return state.Operation{}, api.NewError(409, "conflict", errStartRelease.Text(), nil)
	}
	op, _, err := c.Admit(ctx, actor, req.forHandoff(a.Pins))
	return op, err
}

// HandoffTarget is the release a handoff start of a runs: the applied release when its digest is the recorded one, else
// the recorded release. Under deploy.retain: 1 a handoff start may have retired the recorded id, and the applied one is
// that start's durable result (plan-39 R5-2). It returns no error, so it takes the Host SoleHost returned to its caller,
// which refused a cluster of several servers (plan section 2.7); it reads only the store.
func (c *Controller) HandoffTarget(ctx context.Context, _ Host, a state.HandoffApp) int64 {
	if rel, err := c.Store.Applied(ctx, a.Name); err == nil && rel.Digest == a.Digest {
		return rel.ID
	}
	return a.Release
}

// errDoneOperation refuses to mark an app done with an operation that is not its latest successful handoff start since
// its start mark, or whose result no longer runs (plan-39 N39-2, N39-3).
var errDoneOperation = reason.Fixed(reason.HandoffDoneOperationMismatch)

// HandoffAppDone marks the recorded app done on a restoring source or an arrived target (plan-39 slice 5). With an
// operation, that operation must be the app's own restart (verifyAppDone), and the app is recorded restarted. With
// operation "" (the confirm path, R5-1) nothing was run: the applied release must have the recorded digest and the app
// must run now, and the app is recorded not restarted. An app already done is kept as it is. On a source the last app
// ends the move.
func (c *Controller) HandoffAppDone(ctx context.Context, actor state.Actor, attempt, app, operation string) error {
	host, err := c.soleHost(ctx)
	if err != nil {
		return err
	}
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return err
	}
	arrived := h.Side == state.HandoffTarget && h.Phase == state.HandoffArrived
	restoring := h.Side == state.HandoffSource && h.Phase == state.HandoffRestoring
	if !ok || h.Attempt != attempt || !arrived && !restoring {
		return api.NewError(409, "conflict", errStartState.Text(), nil)
	}
	apps, err := c.Store.HandoffApps(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(apps, func(a state.HandoffApp) bool { return a.Name == app })
	if i < 0 {
		return api.NewError(409, "conflict", errStartApp.Text(), nil)
	}
	a := apps[i]
	if a.Done {
		return nil
	}
	if operation == "" {
		err = c.confirmRunning(ctx, host, a)
	} else {
		err = c.verifyAppDone(ctx, host, a, operation)
	}
	if err != nil {
		return err
	}
	return c.Store.HandoffAppDone(ctx, actor, attempt, app, operation != "")
}

// The refusals of a reset (plan-39 R5-2), each answered with 409.
var (
	errResetNotDone = reason.Fixed(reason.HandoffResetNotDone)
	errAppRunning   = reason.Fixed(reason.HandoffAppRunning)
)

// HandoffAppReset takes back the done mark of an app on an arrived target before its seal, when its workload no longer
// runs: the move can then start it again (plan-39 R5-2). An app that runs is refused, so a reset never undoes a start
// that holds. So is an app that may still run: an image app with no binding needs proof that no service of it exists.
func (c *Controller) HandoffAppReset(ctx context.Context, actor state.Actor, attempt, app string) error {
	host, err := c.soleHost(ctx)
	if err != nil {
		return err
	}
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return err
	}
	if !ok || h.Attempt != attempt || h.Side != state.HandoffTarget || h.Phase != state.HandoffArrived || h.Completed() {
		return api.NewError(409, "conflict", errStartState.Text(), nil)
	}
	apps, err := c.Store.HandoffApps(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(apps, func(a state.HandoffApp) bool { return a.Name == app })
	if i < 0 || !apps[i].Done {
		return api.NewError(409, "conflict", errResetNotDone.Text(), nil)
	}
	err = c.workloads(ctx, host, apps[i], true)
	if errors.Is(err, errImageUnbound) {
		err = observation.Fold(c.observeUnboundImageServices(ctx, app),
			func(struct{}) error { return errImageUnsettled },
			func() error { return errNotRunning },
			func(string) error { return errImageUnsettled },
		)
	}
	switch {
	case err == nil, errors.Is(err, errImageUnsettled):
		return api.NewError(409, "conflict", errAppRunning.Text(), nil)
	case !errors.Is(err, errNotRunning):
		return err
	}
	return c.Store.ResetAppDone(ctx, actor, attempt, app)
}

// verifyAppDone requires operation to be the newest handoff start of a admitted after its start mark, to have
// succeeded, and to have left the recorded digest applied with every container of a pinned service on its pin. Only
// admission order places the operation, so no clock copied from another host can (review F2).
func (c *Controller) verifyAppDone(ctx context.Context, host Host, a state.HandoffApp, operation string) error {
	refused := api.NewError(409, "conflict", errDoneOperation.Text(), nil)
	latest, found, err := c.Store.LatestOperation(ctx, a.Name, handoffStartKind, a.StartMark)
	if err != nil {
		return err
	}
	if !found || latest.ID != operation || latest.State != "succeeded" {
		return refused
	}
	if rel, err := c.Store.Applied(ctx, a.Name); err != nil || rel.Digest != a.Digest {
		return refused
	}
	if err := c.workloads(ctx, host, a, false); errors.Is(err, errNotRunning) {
		return refused
	} else if err != nil {
		return err
	}
	return nil
}

// HandoffProgress is what GET handoff?running=1 shows of a recorded app on a restoring source or an arrived target
// (plan-39 n1, R5-1, N39-3): whether it runs now on the recorded digest, and, for an app not done, the id of its handoff
// start to reconcile. That is its newest handoff start since its start mark, when it passes verifyAppDone and the app
// runs; so a start whose workload is gone is never reconciled. It reads Docker and runs Compose, so only that query calls
// it. It returns no error, so it takes the Host SoleHost returned to its caller, which refused a cluster of several
// servers (plan section 2.7).
func (c *Controller) HandoffProgress(ctx context.Context, host Host, a state.HandoffApp) (running bool, reconcile string) {
	running = c.confirmRunning(ctx, host, a) == nil
	if a.Done || !running {
		return running, ""
	}
	latest, found, err := c.Store.LatestOperation(ctx, a.Name, handoffStartKind, a.StartMark)
	if err != nil || !found || c.verifyAppDone(ctx, host, a, latest.ID) != nil {
		return running, ""
	}
	return running, latest.ID
}

// The refusals of the target's seal, each answered with 409.
var (
	errSealState   = reason.Fixed(reason.HandoffSealState)
	errSealNotDone = reason.Fixed(reason.HandoffSealNotDone)
	errSealChanged = reason.Fixed(reason.HandoffSealChanged)
)

// SealHandoff seals an arrived target's completion of attempt and stores it (amendments A6-6, A8-1, A8-6, A8-10, A8-13).
// A seal already stored for this attempt comes back before any live check. Otherwise every recorded app must be done and
// run now on its recorded digest. Those checks read Docker and the store's pool outside any transaction; the store then
// rechecks the attempt, the phase, the done marks and the applied releases read before the checks, in one transaction.
func (c *Controller) SealHandoff(ctx context.Context, attempt string) ([]byte, error) {
	host, err := c.soleHost(ctx)
	if err != nil {
		return nil, err
	}
	h, ok, err := c.Store.Handoff(ctx)
	if err != nil {
		return nil, err
	}
	if !ok || h.Attempt != attempt || h.Side != state.HandoffTarget || h.Phase != state.HandoffArrived {
		return nil, api.NewError(409, "conflict", errSealState.Text(), nil)
	}
	if h.Completed() {
		return h.Completion, nil
	}
	names, err := c.Store.AppliedApps(ctx)
	if err != nil {
		return nil, err
	}
	applied := make(map[string]int64, len(names))
	for _, name := range names {
		rel, err := c.Store.Applied(ctx, name)
		if err != nil {
			return nil, err
		}
		applied[name] = rel.ID
	}
	apps, err := c.Store.HandoffApps(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		if !a.Done {
			return nil, api.NewError(409, "conflict", errSealNotDone.Text(), nil)
		}
		if err := c.confirmRunning(ctx, host, a); err != nil {
			return nil, err
		}
	}
	seal, err := c.Store.SealCompletion(ctx, attempt, applied)
	if errors.Is(err, state.ErrConflict) {
		return nil, api.NewError(409, "conflict", errSealChanged.Text(), err)
	}
	return seal, err
}

// confirmRunning requires the applied release of a to have the recorded digest and a to run now (plan-39 R5-1).
func (c *Controller) confirmRunning(ctx context.Context, host Host, a state.HandoffApp) error {
	refused := api.NewError(409, "conflict", errNotRunning.Text(), nil)
	if rel, err := c.Store.Applied(ctx, a.Name); err != nil || rel.Digest != a.Digest {
		return refused
	}
	if err := c.workloads(ctx, host, a, true); errors.Is(err, errNotRunning) || errors.Is(err, errImageUnsettled) || errors.Is(err, errImageUnbound) {
		return refused
	} else if err != nil {
		return err
	}
	return nil
}

// errNotRunning refuses a move's step that needs an app running now on this server (plan-39 N39-5). The routes answer it
// with 409.
var errNotRunning = reason.Fixed(reason.HandoffAppNotRunning)

// VerifyWorkloads checks that the recorded app a runs now from its applied release (plan-39 N39-5). It reads what runs at
// this moment and waits for nothing. An image app needs every role of its applied release healthy, a role scaled to 0
// replicas with no task. A Compose app needs, for each service that had a container at park, at least as many containers
// as its scale, every one of them on its pin, and all of them ready: a one-shot that exited 0 and a service with no
// health check are. A service with no pin is not checked: a handoff start does not create it (R5-4, R6-1). A workload that
// does not run is errNotRunning; any other error is a read that failed.
func (c *Controller) VerifyWorkloads(ctx context.Context, a state.HandoffApp) error {
	host, err := c.soleHost(ctx)
	if err != nil {
		return err
	}
	if err := c.workloads(ctx, host, a, true); errors.Is(err, errImageUnsettled) || errors.Is(err, errImageUnbound) {
		return errNotRunning
	} else {
		return err
	}
}

// workloads checks the recorded app a as VerifyWorkloads does, reading Docker on host, the Host soleHost returned. Without
// ready it checks only that the containers of a Compose app's pinned services run their pins, and nothing of an image
// app, whose applied digest is its image.
func (c *Controller) workloads(ctx context.Context, host Host, a state.HandoffApp, ready bool) error {
	rel, err := c.Store.Applied(ctx, a.Name)
	if err != nil {
		return err
	}
	var m manifest.Manifest
	if json.Unmarshal(rel.Manifest, &m) != nil {
		return errors.New("applied release unavailable")
	}
	app, ok := m.Apps[a.Name]
	if !ok {
		return errors.New("applied release unavailable")
	}
	if app.Kind == "compose" {
		return c.composeWorkloads(ctx, host, m.ComposeProject(c.Environment, a.Name), a.Pins, ready)
	}
	if !ready {
		return nil
	}
	return c.imageWorkloads(ctx, a.Name, app)
}

// errImageUnsettled keeps unconfirmed or running image workloads ineligible for a lost-workload reset.
var errImageUnsettled = errors.New("image workload is unsettled")

// errImageUnbound is an image app with no recorded binding. It does not count as running, but nothing says its workload is
// gone either.
var errImageUnbound = errors.New("image workload has no bindings")

func imageWorkloadError(observation rolloutObservation) error {
	switch r := observation.state.(type) {
	case settled:
		return nil
	case failed:
		return errImageUnsettled
	case progressing:
		if r.missing == missingObservation {
			return errImageUnsettled
		}
	case paused:
		return errImageUnsettled
	default:
		return errImageUnsettled
	}
	switch observation.presence {
	case presenceRunning:
		return errImageUnsettled
	case presenceAbsent:
		if observation.desired > 0 && observation.active == 0 {
			return errNotRunning
		}
		return errImageUnsettled
	default:
		return errImageUnsettled
	}
}

// imageWorkloads checks each binding once, preserving running or inconclusive evidence across missing bindings.
func (c *Controller) imageWorkloads(ctx context.Context, name string, app manifest.App) error {
	bindings, err := c.Store.Bindings(ctx, name)
	if err != nil {
		return err
	}
	if len(bindings) == 0 {
		return errImageUnbound
	}
	e := c.engine()
	if e == nil {
		return errHostsUnavailable
	}
	var missing, unsettled, running bool
	for _, b := range bindings {
		live, err := e.InspectService(ctx, b.Name)
		if serviceMissing(err) {
			missing = true
			continue
		}
		if err != nil || live.ID != b.ServiceID {
			unsettled = true
			continue
		}
		desired, err := snapshotDesiredTasks(live)
		if err != nil || (isGlobalSpec(live.Spec) && desired <= 0) {
			unsettled = true
			continue
		}
		goal, budget, err := c.boundGoal(ctx, b, live, app)
		if err != nil {
			unsettled = true
			continue
		}
		observation := newRolloutWatch(goal, budget, rolloutTiming{}).Converge(ctx, c.rollout())
		switch err := imageWorkloadError(observation); {
		case err == nil:
			running = running || observation.presence == presenceRunning
		case errors.Is(err, errImageUnsettled):
			unsettled = true
		case errors.Is(err, errNotRunning):
			missing = true
		}
	}
	if unsettled || (missing && running) {
		return errImageUnsettled
	}
	if missing {
		return errNotRunning
	}
	return nil
}

// observeUnboundImageServices looks for a service of the image app name, which has no recorded binding, by the labels each
// service Kedgr creates has. Only a complete list of readable services, none of them the app's, proves absence.
func (c *Controller) observeUnboundImageServices(ctx context.Context, name string) observation.Observation[struct{}] {
	unavailable := observation.Unknown[struct{}]("service inventory unavailable")
	si, ok := c.engine().(serviceInventory)
	if !ok {
		return unavailable
	}
	services, err := si.InventoryServices(ctx)
	if err != nil || services == nil || ctx.Err() != nil {
		return unavailable
	}
	for _, svc := range services {
		var spec *struct{ Labels map[string]string }
		if svc.ID == "" || json.Unmarshal(svc.Spec, &spec) != nil || spec == nil {
			return unavailable
		}
		if c.id().Owns(spec.Labels) && spec.Labels["kedgr.app"] == name {
			return observation.Seen(struct{}{})
		}
	}
	return observation.ProvenAbsent[struct{}]()
}

// composeWorkloads checks the containers of a Compose project's pinned services as they are now, and with ready that
// they are ready: compose ps must show exactly the containers counted against each pin, and each must be ready. With
// no pin there is nothing a move started, so nothing to check. h is the move's Host, the agent's server's (soleHost).
func (c *Controller) composeWorkloads(ctx context.Context, h Host, project string, pins map[string]string, ready bool) error {
	if len(pins) == 0 {
		return nil
	}
	ce, ok := h.(interface {
		ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error)
	})
	if !ok || c.Compose == nil {
		return errComposeUnavailable
	}
	out, _, err := c.Compose.Run(ctx, engine.ComposeRun{Project: project, Dir: c.composeDir(project), Command: engine.ComposeConfig{}})
	if err != nil {
		return errNotRunning
	}
	var cfg composeConfigFile
	if json.Unmarshal(out, &cfg) != nil || len(cfg.Services) == 0 {
		return errNotRunning
	}
	containers, err := ce.ComposeContainers(ctx, project)
	if err != nil {
		return errNotRunning
	}
	names := sortedKeys(pins)
	counted := make(map[string][]string, len(names)) // the containers of each pinned service checked against its pin
	for _, name := range names {
		svc, configured := cfg.Services[name]
		if !configured {
			return errNotRunning
		}
		img, err := h.InspectImage(ctx, pins[name])
		if err != nil || img.ID == "" {
			return errNotRunning
		}
		count := 0
		for _, ct := range containers {
			if ct.Service != name || ct.OneOff {
				continue
			}
			if ct.ImageID != img.ID {
				return errNotRunning
			}
			count++
			counted[name] = append(counted[name], ct.ID)
		}
		if count < svc.scale() {
			return errNotRunning
		}
	}
	if !ready {
		return nil
	}
	ps, _, err := c.Compose.Run(ctx, engine.ComposeRun{Project: project, Dir: c.composeDir(project), Command: engine.ComposePS{}})
	if err != nil {
		return errNotRunning
	}
	services, err := parseComposePS(ps)
	if err != nil {
		return errNotRunning
	}
	for name := range services {
		if !slices.Contains(names, name) {
			delete(services, name)
		}
	}
	// ps is a later read than the containers counted above. For each pinned service it must show exactly those containers:
	// one missing has nothing saying it is ready, and one added was never checked against the pin.
	for _, name := range names {
		shown := make([]string, 0, len(services[name]))
		for _, r := range services[name] {
			shown = append(shown, r.ContainerID)
		}
		slices.Sort(shown)
		ids := slices.Clone(counted[name])
		slices.Sort(ids)
		if !slices.Equal(shown, ids) {
			return errNotRunning
		}
	}
	// A restart counts only from now: this is a read of what runs, not of a deploy that just started it.
	if ready, _, failure := composeVerdict(c.observeCompose(ctx, h, services, time.Now())); !ready || !failure.IsZero() {
		return errNotRunning
	}
	return nil
}
