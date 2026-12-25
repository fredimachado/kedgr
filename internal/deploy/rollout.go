package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/state"
)

type journal interface {
	RecordIntent(context.Context, string, state.Intent) error
	MarkStep(context.Context, string, int, string, json.RawMessage, ...state.Event) error
}

// rolloutMilestone is a started/ready event of a role, persisted inside a journal transaction, or of a Compose service.
func rolloutMilestone(role, status string) state.Event {
	data, err := json.Marshal(api.RolloutEvent{Role: role, Status: status})
	if err != nil {
		return state.Event{}
	}
	return state.Event{Kind: "rollout", Data: data}
}

type serviceMutator interface {
	InspectService(context.Context, string) (engine.ServiceSnapshot, error)
	CreateService(context.Context, json.RawMessage, *engine.RegistryAuth) (string, error)
	UpdateService(context.Context, string, uint64, json.RawMessage, *engine.RegistryAuth) error
	DeleteService(context.Context, string) error
}

// sameSpec reports whether two service specs are the same once each is canonicalized. Docker stores a spec through types
// that omit zero values, so a spec read back never equals the one that was sent unless both sides drop them.
func sameSpec(a, b json.RawMessage) bool {
	var x, y any
	da := json.NewDecoder(bytes.NewReader(a))
	da.UseNumber()
	db := json.NewDecoder(bytes.NewReader(b))
	db.UseNumber()
	if da.Decode(&x) != nil || db.Decode(&y) != nil {
		return false
	}
	ax, _ := json.Marshal(canonicalSpec(x)) //nolint:errcheck // Canonicalization retains only decoded JSON values.
	by, _ := json.Marshal(canonicalSpec(y)) //nolint:errcheck // Canonicalization retains only decoded JSON values.
	return bytes.Equal(ax, by)
}

// sameTaskTemplate reports whether two service specs have the same TaskTemplate, compared as sameSpec compares.
// False when either spec does not decode or has no TaskTemplate.
func sameTaskTemplate(a, b json.RawMessage) bool {
	ta, okA := taskTemplateRaw(a)
	tb, okB := taskTemplateRaw(b)
	return okA && okB && sameSpec(ta, tb)
}

func taskTemplateRaw(spec json.RawMessage) (json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(spec, &m) != nil {
		return nil, false
	}
	t, ok := m["TaskTemplate"]
	if !ok || len(t) == 0 || bytes.Equal(bytes.TrimSpace(t), []byte("null")) {
		return nil, false
	}
	return t, true
}

// specGeneration is a service spec's generation: TaskTemplate.ContainerSpec.Labels["kedgr.operation"], or "".
func specGeneration(spec json.RawMessage) string {
	var s struct {
		TaskTemplate struct {
			ContainerSpec struct {
				Labels map[string]string
			}
		}
	}
	if json.Unmarshal(spec, &s) != nil {
		return ""
	}
	return s.TaskTemplate.ContainerSpec.Labels["kedgr.operation"]
}

// canonicalSpec drops every object field whose value is one Docker omits when it stores a service: null, false, 0, "", an
// empty list, and an empty object, which includes an object whose own fields were all dropped. List elements are kept in
// place, and so are the zero values inside lists, because a list is not omitted field by field.
func canonicalSpec(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if e = canonicalSpec(e); isZeroSpecValue(e) {
				delete(x, k)
			} else {
				x[k] = e
			}
		}
	case []any:
		for i, e := range x {
			x[i] = canonicalSpec(e)
		}
	}
	return v
}

func isZeroSpecValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case string:
		return x == ""
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

type beforeServiceMutation struct{ err error }

func (e beforeServiceMutation) Error() string { return e.err.Error() }
func (e beforeServiceMutation) Unwrap() error { return e.err }

type intentJournalError struct{ err error }

func (e intentJournalError) Error() string { return e.err.Error() }
func (e intentJournalError) Unwrap() error { return e.err }

// unansweredUpdateWait is how long after an update without an answer Swarm can still apply it: Docker bounds its request to
// Swarm by swarmRequestTimeout, 20 seconds, and does not end it when the client is gone
// (https://github.com/moby/moby/blob/docker-v29.0.0/daemon/cluster/cluster.go#L69). The rest is margin.
const unansweredUpdateWait = 25 * time.Second

var (
	errServiceInspectBeforeUpdate = errors.New("service inspection failed before update")
	errServiceChangedBeforeUpdate = errors.New("service changed before update")
	errServiceUpdateUncertain     = errors.New("service update outcome is uncertain")
	errPreviousUpdateUnsettled    = errors.New("deploy deadline exceeded before the previous service update settled")
	errNativeUpdateIncomplete     = errors.New("native update did not complete")
	errServiceHealthDeadline      = errors.New("service health deadline exceeded")
	errServiceDrainDeadline       = errors.New("service drain deadline exceeded")
	errUpdateDeadline             = errors.New("update completion deadline exceeded")
	errUpdatedServiceInspect      = errors.New("updated service cannot be verified")
	errUpdateStatus               = errors.New("update status unavailable")
)

// applyIntent records i and writes it. current is the configured replica count an update expects of every read of the
// service before its write; nil expects none.
func applyIntent(ctx context.Context, j journal, e serviceMutator, op string, i state.Intent, auth *engine.RegistryAuth, current *int) error {
	if err := ctx.Err(); err != nil {
		return beforeServiceMutation{err}
	}
	if err := j.RecordIntent(ctx, op, i); err != nil {
		return beforeServiceMutation{intentJournalError{err}}
	}
	if err := ctx.Err(); err != nil {
		return beforeServiceMutation{err}
	}
	switch i.Kind {
	case "create":
		_, err := e.CreateService(ctx, i.Desired, auth)
		if err != nil {
			live, inspectErr := e.InspectService(ctx, i.Name)
			if inspectErr != nil || !matchesStoredSpec(i.Desired, live.Spec) {
				return errors.New("service create outcome is uncertain")
			}
		}
	case "update":
		if err := applyUpdateIntent(ctx, e, i, auth, current); err != nil {
			return err
		}
	default:
		return beforeServiceMutation{errors.New("invalid service intent")}
	}
	if err := j.MarkStep(ctx, op, i.Ordinal, "issued", json.RawMessage(`{}`)); err != nil {
		return intentJournalError{err}
	}
	return nil
}

// pausedScale refuses an update that keeps the task template of a service whose last update or rollback is paused. It is
// the zero Refusal for any other update.
func pausedScale(before, desired json.RawMessage, last nativeState) Refusal {
	if !sameTaskTemplate(before, desired) {
		return Refusal{}
	}
	switch last {
	case nativePaused:
		return errScaleUpdatePaused
	case nativeRollbackPaused:
		return errScaleRollbackPaused
	}
	return Refusal{}
}

func applyUpdateIntent(ctx context.Context, e serviceMutator, i state.Intent, auth *engine.RegistryAuth, current *int) error {
	for {
		live, err := inspectSettledUpdateTarget(ctx, e, i, current)
		if err != nil {
			return beforeServiceMutation{err}
		}
		if refusal := pausedScale(i.Before, i.Desired, classifyNative(live.UpdateStatus)); !refusal.IsZero() {
			return beforeServiceMutation{refusal}
		}
		err = e.UpdateService(ctx, live.ID, live.Version, i.Desired, auth)
		if err == nil {
			return nil
		}
		// A conflict does not prove that nothing was written: after a broken connection to the leader, Docker sends the
		// update again by itself, and Swarm refuses the second one because the first moved the version
		// (https://github.com/moby/swarmkit/blob/v2.1.1/protobuf/plugin/raftproxy/raftproxy.go).
		after, inspectErr := e.InspectService(ctx, i.Name)
		if inspectErr == nil && after.ID == i.ServiceID && matchesStoredSpec(i.Desired, after.Spec) {
			return nil
		}
		if errors.Is(err, engine.ErrServiceVersionConflict) && inspectErr == nil {
			if _, bounded := ctx.Deadline(); !bounded {
				return beforeServiceMutation{err}
			}
			continue
		}
		return uncertainUpdate(ctx, i.Role, err, live.Version, after.Version)
	}
}

// uncertainUpdate ends an update that failed with err and that the service does not show.
func uncertainUpdate(ctx context.Context, role string, err error, sent, observed uint64) error {
	var status *engine.StatusError
	code := 0
	if errors.As(err, &status) {
		code = status.Code
	}
	logctx.From(ctx, nil).InfoContext(ctx, "service update outcome is uncertain", "role", role,
		"docker_status", code, "sent_version", sent, "observed_version", observed)
	// A 5xx is no refusal: Docker also answers it when it stopped waiting for Swarm. Without the wait, a service that
	// looks unwritten could still change after its operation has ended. No event says that Docker gave up, and the end
	// of ctx does not stop Docker. A conflict is Swarm's own answer, so nothing is left to apply.
	if !errors.Is(err, engine.ErrServiceVersionConflict) && (code < 400 || code >= 500) {
		time.Sleep(unansweredUpdateWait)
	}
	return errServiceUpdateUncertain
}

// resumeUpdate sends the spec of a paused update again, which makes Swarm continue it. Swarm refuses the write unless the
// service still has version, the one whose pause was judged. The spec must be the same to the last field: with another
// ForceUpdate, Swarm also replaces the healthy new tasks.
func resumeUpdate(ctx context.Context, e serviceMutator, i state.Intent, auth *engine.RegistryAuth, version uint64) error {
	err := e.UpdateService(ctx, i.ServiceID, version, i.Desired, auth)
	if err == nil {
		return nil
	}
	// The service had this spec before the write too, so only its version shows a write. Once it has moved, by this write
	// or another, nothing sent for the old version can still be applied. The next observation judges what is there.
	after, inspectErr := e.InspectService(ctx, i.ServiceID)
	if inspectErr == nil && (after.Version > version || errors.Is(err, engine.ErrServiceVersionConflict)) {
		return nil
	}
	return uncertainUpdate(ctx, i.Role, err, version, after.Version)
}

// pausedUpdateResume is the rolloutWatch.resume of the update i: nil unless i replaces running tasks and tells Swarm to pause
// at a failure.
func pausedUpdateResume(e serviceMutator, i state.Intent, auth *engine.RegistryAuth) func(context.Context, uint64) error {
	if !updateHasTasks(i.Before) || restoresCount(i) || !pausesOnFailure(i.Desired) {
		return nil
	}
	return func(ctx context.Context, version uint64) error { return resumeUpdate(ctx, e, i, auth, version) }
}

// Swarm writes the service version when a native update settles. Use the version from the settled inspection.
func inspectSettledUpdateTarget(ctx context.Context, e serviceMutator, i state.Intent, current *int) (engine.ServiceSnapshot, error) {
	pace := newPacer(e, serviceEvents(i.ServiceID))
	defer pace.close()
	waiting := false
	for {
		live, err := e.InspectService(ctx, i.Name)
		if err := ctx.Err(); err != nil {
			if waiting && errors.Is(err, context.DeadlineExceeded) {
				return engine.ServiceSnapshot{}, errPreviousUpdateUnsettled
			}
			return engine.ServiceSnapshot{}, err
		}
		if err != nil {
			return engine.ServiceSnapshot{}, errServiceInspectBeforeUpdate
		}
		if live.ID != i.ServiceID {
			return engine.ServiceSnapshot{}, errServiceChangedBeforeUpdate
		}
		if err := checkReplicas(live.Spec, i.Role, current); err != nil {
			return engine.ServiceSnapshot{}, err
		}
		if !sameSpec(live.Spec, i.Before) {
			return engine.ServiceSnapshot{}, errServiceChangedBeforeUpdate
		}
		switch classifyNative(live.UpdateStatus) {
		case nativeUpdating, nativeRollingBack:
		default:
			return live, nil
		}
		waiting = true
		if !pace.wait(ctx) {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return engine.ServiceSnapshot{}, errPreviousUpdateUnsettled
			}
			return engine.ServiceSnapshot{}, ctx.Err()
		}
	}
}

// compensate touches only a service that still exactly matches the journaled target.
func compensate(ctx context.Context, e serviceMutator, i state.Intent, auth *engine.RegistryAuth) error {
	live, err := e.InspectService(ctx, i.Name)
	if err != nil {
		var status *engine.StatusError
		if i.Kind == "create" && errors.As(err, &status) && status.Code == 404 {
			return nil
		}
		return errors.New("service recovery inspection failed")
	}
	if i.Kind == "update" && live.ID == i.ServiceID && sameSpec(live.Spec, i.Before) {
		return nil
	}
	if (i.Kind == "update" && live.ID != i.ServiceID) || !matchesStoredSpec(i.Desired, live.Spec) {
		return errors.New("service changed outside operation")
	}
	if i.Kind != "create" && i.Kind != "update" {
		return errors.New("invalid service intent")
	}
	ctx, cancel := context.WithTimeout(ctx, serviceCleanupAllowance)
	defer cancel()
	if i.Kind == "create" {
		return e.DeleteService(ctx, live.ID)
	}
	return e.UpdateService(ctx, live.ID, live.Version, i.Before, auth)
}

type healthReader interface {
	ServiceTasks(context.Context, string) ([]engine.ServiceTask, error)
	// TaskHealth is the health of the task's container, read on the server that runs the task.
	TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error)
}

const (
	rolloutMonitor           time.Duration = 5 * time.Second
	rolloutVerificationGrace time.Duration = 15 * time.Second
)

func rolloutAllowance(hold time.Duration) time.Duration {
	if hold <= 0 {
		return 0
	}
	return hold + rolloutVerificationGrace
}

type rolloutTiming struct {
	window      time.Duration
	cutoff      time.Time
	hold        time.Duration
	drain       time.Duration
	skipStarted bool
	skipReady   bool
}

func readyMilestone(role string, skip bool) []state.Event {
	if skip {
		return nil
	}
	return []state.Event{rolloutMilestone(role, "ready")}
}

func withRolloutCutoff(ctx context.Context, cutoff time.Time) (context.Context, context.CancelFunc) {
	if !cutoff.IsZero() {
		return context.WithDeadline(ctx, cutoff)
	}
	return ctx, func() {}
}

type serviceInspector interface {
	InspectService(context.Context, string) (engine.ServiceSnapshot, error)
}

var errServiceIdentityChanged = errors.New("service identity changed during rollout")
var errVerifiedServiceChanged = errors.New("service changed after verification")

// TaskHealthReader reads the health status of a running task's container on the task's server.
type TaskHealthReader interface {
	TaskHealth(ctx context.Context, t engine.ServiceTask) (string, error)
}

// TaskReady reports whether task t is ready by the rollout's own rule: running with a container (and a node ID for a
// global service, or a non-zero slot for a replicated one), and either healthy per TaskHealth in one inspect (when
// uptime is 0) or running for at least uptime (when uptime > 0). When uptime > 0 and the task is not yet mature, next
// is the instant it reaches uptime. err is any error returned by TaskHealth.
func TaskReady(ctx context.Context, e TaskHealthReader, t engine.ServiceTask, global bool, uptime time.Duration, now time.Time) (ready bool, next time.Time, err error) {
	if t.DesiredState != "running" || t.State != "running" || t.ContainerID == "" {
		return false, time.Time{}, nil
	}
	if global {
		if t.NodeID == "" {
			return false, time.Time{}, nil
		}
	} else if t.Slot == 0 {
		return false, time.Time{}, nil
	}
	if uptime == 0 {
		health, err := e.TaskHealth(ctx, t)
		if err != nil {
			return false, time.Time{}, err
		}
		return health == "healthy", time.Time{}, nil
	}
	if t.ID == "" || t.RunningSince.IsZero() {
		return false, time.Time{}, nil
	}
	eligible := t.RunningSince.Add(uptime)
	if now.Before(eligible) {
		return false, eligible, nil
	}
	return true, time.Time{}, nil
}

func taskReady(ctx context.Context, e healthReader, t engine.ServiceTask, global bool, uptime time.Duration, now time.Time) (ready bool, next time.Time) {
	ready, next, err := TaskReady(ctx, e, t, global, uptime, now)
	if err != nil {
		return false, time.Time{}
	}
	return ready, next
}

// Slot numbers are Swarm's names for replicas. A service scaled down to one replica can still be running slot 2.
func slotsCover(slots map[uint64]bool, replicas int) bool { return len(slots) >= replicas }

// errStartAttempts reports that the new version used up its start attempts: a rollout stops waiting as soon as the
// generation has had limit failed task starts, instead of waiting out the deploy timeout.
type errStartAttempts struct {
	Role          string
	Failed, Limit int
}

func (e *errStartAttempts) Error() string { return "service gave up after failed starts" }

type startBudget struct {
	limit  int
	uptime time.Duration
}

// pausesOnFailure reports whether a service spec tells Swarm to pause an update at its first failed task.
func pausesOnFailure(spec json.RawMessage) bool {
	var s struct {
		UpdateConfig *struct{ FailureAction string }
	}
	return json.Unmarshal(spec, &s) == nil && s.UpdateConfig != nil && s.UpdateConfig.FailureAction == "pause"
}

// startFailed reports a candidate task that ended on its own: Swarm's own stops end "shutdown".
func startFailed(t engine.ServiceTask) bool {
	return t.State == "failed" || t.State == "rejected" || t.State == "complete"
}

// dropEngineDefaults removes from a decoded service spec the non-zero defaults Docker adds when it stores a service, on
// create and on update alike: the "container" runtime and the "default" isolation. Zero values it omits are handled by
// canonicalSpec.
func dropEngineDefaults(spec map[string]any) {
	if task, ok := spec["TaskTemplate"].(map[string]any); ok {
		if task["Runtime"] == "container" {
			delete(task, "Runtime")
		}
		if c, ok := task["ContainerSpec"].(map[string]any); ok && c["Isolation"] == "default" {
			delete(c, "Isolation")
		}
	}
}

// matchesStoredSpec reports whether the service Docker stored from desired is live: the two specs are the same once the
// defaults Docker adds are set aside on both sides.
func matchesStoredSpec(desired, live json.RawMessage) bool {
	var d, l map[string]any
	dd := json.NewDecoder(bytes.NewReader(desired))
	dd.UseNumber()
	dl := json.NewDecoder(bytes.NewReader(live))
	dl.UseNumber()
	if dd.Decode(&d) != nil || dl.Decode(&l) != nil {
		return false
	}
	dropEngineDefaults(d)
	dropEngineDefaults(l)
	db, _ := json.Marshal(d) //nolint:errcheck // Defaults are removed from decoded JSON values only.
	lb, _ := json.Marshal(l) //nolint:errcheck // Defaults are removed from decoded JSON values only.
	return sameSpec(db, lb)
}

type rolloutEngine interface {
	serviceMutator
	healthReader
}

// withRole names the role whose rollout gave up; other errors pass through.
func withRole(err error, role string) error {
	var gave *errStartAttempts
	if errors.As(err, &gave) {
		gave.Role = role
	}
	return err
}

func createRole(ctx context.Context, j journal, e rolloutEngine, op string, i state.Intent, auth *engine.RegistryAuth, replicas int, budget startBudget, timing rolloutTiming) (string, error) {
	startupCtx, stopStartup := withRolloutCutoff(ctx, timing.cutoff)
	defer stopStartup()
	if startupCtx.Err() != nil {
		return "", beforeServiceMutation{errServiceHealthDeadline}
	}
	if !timing.skipStarted {
		started := rolloutMilestone(i.Role, "started")
		i.Event = &started
	}
	if err := j.RecordIntent(startupCtx, op, i); err != nil {
		if startupCtx.Err() != nil {
			return "", beforeServiceMutation{errServiceHealthDeadline}
		}
		return "", beforeServiceMutation{err}
	}
	if startupCtx.Err() != nil {
		return "", beforeServiceMutation{errServiceHealthDeadline}
	}
	createdID, err := e.CreateService(startupCtx, i.Desired, auth)
	if err != nil || createdID == "" {
		return "", errors.New("service create outcome uncertain")
	}
	live, err := e.InspectService(startupCtx, i.Name)
	if startupCtx.Err() != nil {
		return "", errServiceHealthDeadline
	}
	if err != nil || live.ID != createdID || !matchesStoredSpec(i.Desired, live.Spec) {
		return "", errors.New("created service cannot be verified")
	}
	receipt, err := json.Marshal(struct {
		ID   string          `json:"id"`
		Spec json.RawMessage `json:"spec"`
	}{live.ID, live.Spec})
	if err != nil {
		return "", err
	}
	err = j.MarkStep(startupCtx, op, i.Ordinal, "observed", receipt)
	if startupCtx.Err() != nil {
		return "", errServiceHealthDeadline
	}
	if err != nil {
		return "", err
	}
	stopStartup()
	goal, err := rolloutGoal(taskMatch{serviceID: live.ID, generation: i.Generation}, i.Desired, nil, false)
	if err != nil {
		return "", withRole(err, i.Role)
	}
	watch := newRolloutWatch(goal, budget, timing)
	deadline, err := watch.wait(ctx, e)
	if err != nil {
		return "", withRole(err, i.Role)
	}
	if err = markRoleVerified(ctx, j, op, i, receipt, timing, watch, deadline); err != nil {
		return "", err
	}
	return live.ID, nil
}

func updateRole(ctx context.Context, j journal, e rolloutEngine, op string, i state.Intent, auth *engine.RegistryAuth, replicas int, budget startBudget, timing rolloutTiming) error {
	startupCtx, stopStartup := withRolloutCutoff(ctx, timing.cutoff)
	defer stopStartup()
	if startupCtx.Err() != nil {
		return beforeServiceMutation{errServiceHealthDeadline}
	}
	if !timing.skipStarted {
		started := rolloutMilestone(i.Role, "started")
		i.Event = &started
	}
	if err := applyIntent(startupCtx, j, e, op, i, auth, nil); err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			var before beforeServiceMutation
			if errors.As(err, &before) {
				return beforeServiceMutation{errServiceHealthDeadline}
			}
			return errServiceHealthDeadline
		}
		return err
	}
	live, err := e.InspectService(startupCtx, i.Name)
	if startupCtx.Err() != nil {
		return errServiceHealthDeadline
	}
	if err != nil || live.ID != i.ServiceID || !matchesStoredSpec(i.Desired, live.Spec) {
		return errUpdatedServiceInspect
	}
	receipt, err := json.Marshal(struct {
		ID   string          `json:"id"`
		Spec json.RawMessage `json:"spec"`
	}{live.ID, live.Spec})
	if err != nil {
		return err
	}
	err = j.MarkStep(startupCtx, op, i.Ordinal, "observed", receipt)
	if startupCtx.Err() != nil {
		return errServiceHealthDeadline
	}
	if err != nil {
		return err
	}
	stopStartup()
	goal, err := rolloutGoal(taskMatch{serviceID: live.ID, generation: i.Generation}, i.Desired, i.Before, false)
	if err != nil {
		return withRole(err, i.Role)
	}
	watch := newRolloutWatch(goal, budget, timing)
	watch.resume = pausedUpdateResume(e, i, auth)
	deadline, err := watch.wait(ctx, e)
	if err != nil {
		return withRole(err, i.Role)
	}
	return markRoleVerified(ctx, j, op, i, receipt, timing, watch, deadline)
}

// markRoleVerified records the verified receipt and ready milestone only while both the caller's context and the
// verification deadline remain live.
func markRoleVerified(ctx context.Context, j journal, op string, i state.Intent, receipt json.RawMessage, timing rolloutTiming, watch *rolloutWatch, deadline time.Time) error {
	verifyCtx, stopVerification := withRolloutCutoff(ctx, deadline)
	defer stopVerification()
	if err := ctx.Err(); err != nil {
		return err
	}
	if verifyCtx.Err() != nil {
		return withRole(watch.expired(), i.Role)
	}
	return j.MarkStep(verifyCtx, op, i.Ordinal, "verified", receipt, readyMilestone(i.Role, timing.skipReady)...)
}

// taskEnded reports whether a task's observed state is final, as Swarm's managers report it.
// "orphaned" means the managers lost the task's server and cannot tell whether the container still runs.
func taskEnded(state string) bool {
	switch state {
	case "complete", "failed", "rejected", "shutdown", "orphaned", "remove":
		return true
	}
	return false
}

// errSurplusRunning distinguishes count-only surplus expiry from replacement drain expiry.
var errSurplusRunning = errors.New("service drain deadline exceeded")

// emptyInherited reports whether an inherited container setting holds nothing: null, false, zero, an empty string, list or
// object, or an object whose fields are all such. It is the rule sameSpec uses, because Docker stores the settings it does
// not use with empty values, and both checks of an inherited service must read those values the same way.
func emptyInherited(v any) bool { return isZeroSpecValue(canonicalSpec(v)) }

// emptyInheritedRaw is emptyInherited for a setting still in JSON form. A missing setting is empty; one that cannot be read
// is not.
func emptyInheritedRaw(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(&v) == nil && emptyInherited(v)
}

var (
	errInheritedRuntime     = errors.New("unsafe service runtime")
	errInheritedUnsupported = errors.New("unsupported inherited container settings")
	errInheritedSettings    = errors.New("unsafe inherited container settings")
	errInheritedMount       = errors.New("unsafe inherited mount")
	errInheritedPorts       = errors.New("published ports unsupported")
)

func validateInheritedRuntime(raw json.RawMessage) error {
	var x struct {
		TaskTemplate struct {
			Runtime       string
			ContainerSpec map[string]json.RawMessage
		}
	}
	if json.Unmarshal(raw, &x) != nil || x.TaskTemplate.ContainerSpec == nil {
		return errors.New("invalid service runtime")
	}
	if x.TaskTemplate.Runtime != "" && x.TaskTemplate.Runtime != "container" {
		return errInheritedRuntime
	}
	allowed := map[string]bool{"Image": true, "Labels": true, "Command": true, "Args": true, "Env": true, "Dir": true, "User": true, "Groups": true, "ReadOnly": true, "Mounts": true, "StopGracePeriod": true, "Healthcheck": true, "Isolation": true, "Hostname": true}
	for k, v := range x.TaskTemplate.ContainerSpec {
		if !allowed[k] && !emptyInheritedRaw(v) {
			return errInheritedUnsupported
		}
	}
	for _, k := range []string{"CapabilityAdd", "CapabilityDrop", "Privileges", "Secrets", "Configs", "DNSConfig", "Hosts", "Sysctls"} {
		if !emptyInheritedRaw(x.TaskTemplate.ContainerSpec[k]) {
			return errInheritedSettings
		}
	}
	if rawMounts := x.TaskTemplate.ContainerSpec["Mounts"]; len(rawMounts) > 0 {
		var mounts []json.RawMessage
		if json.Unmarshal(rawMounts, &mounts) != nil {
			return errors.New("invalid mounts")
		}
		for _, m := range mounts {
			var mount struct{ Type string }
			if json.Unmarshal(m, &mount) != nil {
				return errors.New("invalid mounts")
			}
			if mount.Type != "volume" {
				return errInheritedMount
			}
		}
	}
	var outer struct {
		EndpointSpec struct{ Ports []json.RawMessage }
	}
	if json.Unmarshal(raw, &outer) != nil {
		return errors.New("invalid service runtime")
	}
	if len(outer.EndpointSpec.Ports) > 0 {
		return errInheritedPorts
	}
	return nil
}

// updateHasTasks reports whether the spec an update replaces ran any replicas. Swarm reports an update's status only
// for running tasks it replaces, so an update of a service stopped at zero replicas never reports "completed": it has
// no update to wait for. A spec that cannot be read keeps the wait, the safe default.
func updateHasTasks(before json.RawMessage) bool {
	if isGlobalSpec(before) {
		return true
	}
	n, err := replicatedDesiredTasks(before)
	if err != nil {
		return true
	}
	return n != 0
}
