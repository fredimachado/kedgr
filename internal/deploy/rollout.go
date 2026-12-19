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

// rolloutMilestone is a role started/ready event persisted inside a journal transaction.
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

var (
	errServiceInspectBeforeUpdate = errors.New("service inspection failed before update")
	errServiceChangedBeforeUpdate = errors.New("service changed before update")
	errServiceUpdateUncertain     = errors.New("service update outcome is uncertain")
	errPreviousUpdateUnsettled    = errors.New("deploy deadline exceeded before the previous service update settled")
	errNativeUpdateIncomplete     = errors.New("native update did not complete")
)

func applyIntent(ctx context.Context, j journal, e serviceMutator, op string, i state.Intent, auth *engine.RegistryAuth) error {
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
		if err := applyUpdateIntent(ctx, e, i, auth); err != nil {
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

func applyUpdateIntent(ctx context.Context, e serviceMutator, i state.Intent, auth *engine.RegistryAuth) error {
	for {
		live, err := inspectSettledUpdateTarget(ctx, e, i)
		if err != nil {
			return beforeServiceMutation{err}
		}
		if sameTaskTemplate(i.Before, i.Desired) {
			switch live.UpdateStatus.State {
			case "paused":
				return beforeServiceMutation{errScaleUpdatePaused}
			case "rollback_paused":
				return beforeServiceMutation{errScaleRollbackPaused}
			}
		}
		err = e.UpdateService(ctx, live.ID, live.Version, i.Desired, auth)
		if err == nil {
			return nil
		}
		if errors.Is(err, engine.ErrServiceVersionConflict) {
			if _, bounded := ctx.Deadline(); !bounded {
				return beforeServiceMutation{err}
			}
			continue
		}
		after, inspectErr := e.InspectService(ctx, i.Name)
		if inspectErr == nil && after.ID == i.ServiceID && matchesStoredSpec(i.Desired, after.Spec) {
			return nil
		}
		var status *engine.StatusError
		code := 0
		if errors.As(err, &status) {
			code = status.Code
		}
		logctx.From(ctx, nil).InfoContext(ctx, "service update outcome is uncertain", "role", i.Role,
			"docker_status", code, "sent_version", live.Version, "observed_version", after.Version)
		return errServiceUpdateUncertain
	}
}

// Swarm writes the service version when a native update settles. Use the version from the settled inspection.
func inspectSettledUpdateTarget(ctx context.Context, e serviceMutator, i state.Intent) (engine.ServiceSnapshot, error) {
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
		if live.ID != i.ServiceID || !sameSpec(live.Spec, i.Before) {
			return engine.ServiceSnapshot{}, errServiceChangedBeforeUpdate
		}
		if live.UpdateStatus.State != "updating" && live.UpdateStatus.State != "rollback_started" {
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

// rolloutTarget describes the desired task count and readiness keying for a rollout wait or health check.
// For a replicated service, global is false and replicas is fixed. For a global service, global is true and
// desired inspects the live service fresh on every poll to read Docker's ServiceStatus.DesiredTasks (plan R-C3);
// zero or missing counts are unready observations until the rollout deadline.
type rolloutTarget struct {
	global   bool
	replicas int
	desired  func(context.Context) (int, error)
}

func replicatedTarget(replicas int) rolloutTarget {
	return rolloutTarget{replicas: replicas}
}

var errServiceIdentityChanged = errors.New("service identity changed during rollout")
var errVerifiedServiceChanged = errors.New("service changed after verification")

func targetForSpec(e healthReader, id string, spec json.RawMessage, replicas int) rolloutTarget {
	if !isGlobalSpec(spec) {
		return replicatedTarget(replicas)
	}
	return rolloutTarget{
		global: true,
		desired: func(ctx context.Context) (int, error) {
			inspector, ok := e.(serviceInspector)
			if !ok {
				return 0, errServiceStatusUnavailable
			}
			snap, err := inspector.InspectService(ctx, id)
			if serviceMissing(err) {
				return 0, errServiceIdentityChanged
			}
			if err != nil {
				return 0, err
			}
			if snap.ID != id {
				return 0, errServiceIdentityChanged
			}
			if !matchesStoredSpec(spec, snap.Spec) {
				return 0, errVerifiedServiceChanged
			}
			return snapshotDesiredTasks(snap)
		},
	}
}

func (t rolloutTarget) count(ctx context.Context) (int, error) {
	if !t.global {
		return t.replicas, nil
	}
	return t.desired(ctx)
}

func healthyOnce(ctx context.Context, e healthReader, id, generation string, replicas int, uptime time.Duration) error {
	return healthyOnceTarget(ctx, e, id, generation, replicatedTarget(replicas), uptime)
}

func healthyOnceTarget(ctx context.Context, e healthReader, id, generation string, target rolloutTarget, uptime time.Duration) error {
	want, err := target.count(ctx)
	if err != nil {
		return err
	}
	tasks, err := e.ServiceTasks(ctx, id)
	if err != nil || ctx.Err() != nil {
		return errors.New("task inspection failed")
	}
	ready, _ := readyTasks(ctx, e, tasks, taskMatch{serviceID: id, generation: generation}, target.global, uptime, time.Now())
	covered := ready >= want
	if target.global {
		match := taskMatch{serviceID: id, generation: generation}
		covered = globalComplete(want, ready, tasksDrained(tasks, id, match.matches))
	}
	if !covered || ctx.Err() != nil {
		return errors.New("service generation is not healthy")
	}
	return nil
}

func readyTasks(ctx context.Context, e healthReader, tasks []engine.ServiceTask, match taskMatch, global bool, uptime time.Duration, now time.Time) (int, time.Time) {
	if !global {
		slots, next := readySlots(ctx, e, tasks, match, uptime, now)
		return len(slots), next
	}
	nodes := make(map[string]bool)
	var next time.Time
	for _, t := range tasks {
		if !match.matches(t) {
			continue
		}
		ready, eligible := taskReady(ctx, e, t, true, uptime, now)
		if ctx.Err() != nil {
			break
		}
		if ready {
			nodes[t.NodeID] = true
		} else if !eligible.IsZero() && (next.IsZero() || eligible.Before(next)) {
			next = eligible
		}
	}
	return len(nodes), next
}

func readySlots(ctx context.Context, e healthReader, tasks []engine.ServiceTask, match taskMatch, uptime time.Duration, now time.Time) (map[uint64]bool, time.Time) {
	slots := make(map[uint64]bool)
	var next time.Time
	for _, t := range tasks {
		if !match.matches(t) {
			continue
		}
		ready, eligible := taskReady(ctx, e, t, false, uptime, now)
		if ctx.Err() != nil {
			break
		}
		if ready {
			slots[t.Slot] = true
		} else if !eligible.IsZero() && (next.IsZero() || eligible.Before(next)) {
			next = eligible
		}
	}
	return slots, next
}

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

// rolloutStarts is the failed-start budget of one role of a deploy.
func rolloutStarts(i state.Intent, attempts int) startBudget {
	limit := attempts
	if i.Kind == "update" && updateHasTasks(i.Before) && pausesOnFailure(i.Desired) {
		limit = 1
	}
	return startBudget{limit: limit, uptime: i.Uptime}
}

// startFailed reports a candidate task that ended on its own: Swarm's own stops end "shutdown".
func startFailed(t engine.ServiceTask) bool {
	return t.State == "failed" || t.State == "rejected" || t.State == "complete"
}

func waitHealthy(ctx context.Context, e healthReader, id, generation string, replicas int, budget startBudget, timing rolloutTiming) (time.Time, error) {
	return waitHealthyTasks(ctx, e, taskMatch{serviceID: id, generation: generation}, replicas, budget, timing)
}

func waitHealthyTasks(ctx context.Context, e healthReader, match taskMatch, replicas int, budget startBudget, timing rolloutTiming) (time.Time, error) {
	return waitHealthyTarget(ctx, e, match, replicatedTarget(replicas), budget, timing)
}

// waitHealthyTarget renews startup time on a new high count of healthy tasks (slots for replicated, nodes for global).
// Global completion reads the desired count, candidate health and old-task drain in each poll; zero or missing counts
// remain unready until the deadline. The hold ends only after a fresh complete poll begun at or after its
// boundary. Losing coverage returns the wait to the last startup cutoff.
func waitHealthyTarget(ctx context.Context, e healthReader, match taskMatch, target rolloutTarget, budget startBudget, timing rolloutTiming) (time.Time, error) {
	pace := newPacer(e, serviceEvents(match.serviceID))
	defer pace.close()
	readCutoff := timing.cutoff
	readCtx, stopRead := withRolloutCutoff(ctx, readCutoff)
	defer func() { stopRead() }()
	setReadCutoff := func(cutoff time.Time) {
		if !cutoff.Equal(readCutoff) {
			stopRead()
			readCutoff = cutoff
			readCtx, stopRead = withRolloutCutoff(ctx, cutoff)
		}
	}
	expired := errors.New("service health deadline exceeded")
	failed := map[string]bool{}
	best := 0
	var healthySince time.Time
	for {
		if readCtx.Err() != nil {
			return time.Time{}, expired
		}
		pollStarted := time.Now()
		tasks, err := e.ServiceTasks(readCtx, match.serviceID)
		if readCtx.Err() != nil {
			return time.Time{}, expired
		}
		var next time.Time
		if err == nil {
			newFailure := false
			for _, t := range tasks {
				if t.ID != "" && startFailed(t) && !failed[t.ID] && match.matches(t) {
					failed[t.ID] = true
					newFailure = true
				}
			}
			if budget.limit > 0 && len(failed) >= budget.limit {
				return time.Time{}, &errStartAttempts{Failed: len(failed), Limit: budget.limit}
			}
			if newFailure {
				healthySince = time.Time{}
				setReadCutoff(timing.cutoff)
			}
			if readCtx.Err() != nil {
				return time.Time{}, expired
			}
			want, derr := target.count(readCtx)
			if readCtx.Err() != nil {
				return time.Time{}, expired
			}
			if terminalTargetError(derr) {
				return time.Time{}, derr
			}
			if derr != nil {
				healthySince = time.Time{}
			} else {
				ready, eligible := readyTasks(readCtx, e, tasks, match, target.global, budget.uptime, pollStarted)
				if readCtx.Err() != nil {
					return time.Time{}, expired
				}
				if timing.window > 0 && ready > best {
					best = ready
					timing.cutoff = time.Now().Add(timing.window)
				}
				covered := ready >= want
				if target.global {
					covered = globalComplete(want, ready, tasksDrained(tasks, match.serviceID, match.matches))
				}
				if covered {
					if healthySince.IsZero() {
						healthySince = time.Now()
					}
					if timing.hold == 0 || !pollStarted.Before(healthySince.Add(timing.hold)) {
						deadline, _ := readCtx.Deadline()
						return deadline, nil
					}
				} else {
					healthySince = time.Time{}
					next = eligible
				}
			}
		} else {
			healthySince = time.Time{}
		}
		cutoff := timing.cutoff
		if !healthySince.IsZero() {
			next = healthySince.Add(timing.hold)
			if !cutoff.IsZero() {
				cutoff = cutoff.Add(rolloutAllowance(timing.hold))
			}
		}
		setReadCutoff(cutoff)
		if !pace.waitUntil(readCtx, next) {
			return time.Time{}, expired
		}
	}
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
		return "", beforeServiceMutation{errors.New("service health deadline exceeded")}
	}
	if !timing.skipStarted {
		started := rolloutMilestone(i.Role, "started")
		i.Event = &started
	}
	if err := j.RecordIntent(startupCtx, op, i); err != nil {
		if startupCtx.Err() != nil {
			return "", beforeServiceMutation{errors.New("service health deadline exceeded")}
		}
		return "", beforeServiceMutation{err}
	}
	if startupCtx.Err() != nil {
		return "", beforeServiceMutation{errors.New("service health deadline exceeded")}
	}
	createdID, err := e.CreateService(startupCtx, i.Desired, auth)
	if err != nil || createdID == "" {
		return "", errors.New("service create outcome uncertain")
	}
	live, err := e.InspectService(startupCtx, i.Name)
	if startupCtx.Err() != nil {
		return "", errors.New("service health deadline exceeded")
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
		return "", errors.New("service health deadline exceeded")
	}
	if err != nil {
		return "", err
	}
	stopStartup()
	deadline, err := waitHealthyTarget(ctx, e, taskMatch{serviceID: live.ID, generation: i.Generation}, targetForSpec(e, live.ID, i.Desired, replicas), budget, timing)
	if err != nil {
		return "", withRole(err, i.Role)
	}
	verifyCtx, stopVerification := withRolloutCutoff(ctx, deadline)
	defer stopVerification()
	if err = j.MarkStep(verifyCtx, op, i.Ordinal, "verified", receipt, readyMilestone(i.Role, timing.skipReady)...); err != nil {
		return "", err
	}
	return live.ID, nil
}

func updateRole(ctx context.Context, j journal, e rolloutEngine, op string, i state.Intent, auth *engine.RegistryAuth, replicas int, budget startBudget, timing rolloutTiming) error {
	startupCtx, stopStartup := withRolloutCutoff(ctx, timing.cutoff)
	defer stopStartup()
	if startupCtx.Err() != nil {
		return beforeServiceMutation{errors.New("service health deadline exceeded")}
	}
	if !timing.skipStarted {
		started := rolloutMilestone(i.Role, "started")
		i.Event = &started
	}
	if err := applyIntent(startupCtx, j, e, op, i, auth); err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			deadline := errors.New("service health deadline exceeded")
			var before beforeServiceMutation
			if errors.As(err, &before) {
				return beforeServiceMutation{deadline}
			}
			return deadline
		}
		return err
	}
	live, err := e.InspectService(startupCtx, i.Name)
	if startupCtx.Err() != nil {
		return errors.New("service health deadline exceeded")
	}
	if err != nil || live.ID != i.ServiceID || !matchesStoredSpec(i.Desired, live.Spec) {
		return errors.New("updated service cannot be verified")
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
		return errors.New("service health deadline exceeded")
	}
	if err != nil {
		return err
	}
	stopStartup()
	deadline, err := waitHealthyTarget(ctx, e, taskMatch{serviceID: live.ID, generation: i.Generation}, targetForSpec(e, live.ID, i.Desired, replicas), budget, timing)
	if err != nil {
		return withRole(err, i.Role)
	}
	if isGlobalSpec(i.Desired) {
		verifyCtx, stop := withRolloutCutoff(ctx, deadline)
		defer stop()
		return j.MarkStep(verifyCtx, op, i.Ordinal, "verified", receipt, readyMilestone(i.Role, timing.skipReady)...)
	}
	// Add each duration separately so a long configured drain cannot overflow when the grace is added.
	drainCtx, stopDrain := context.WithDeadline(ctx, time.Now().Add(timing.drain).Add(rolloutVerificationGrace))
	defer stopDrain()
	if !isGlobalSpec(i.Desired) && updateHasTasks(i.Before) {
		if err = waitUpdate(drainCtx, e, i.Name, i.ServiceID); err != nil {
			return err
		}
	}
	if err = waitDrain(drainCtx, e, live.ID, i.Generation); err != nil {
		return err
	}
	return j.MarkStep(drainCtx, op, i.Ordinal, "verified", receipt, readyMilestone(i.Role, timing.skipReady)...)
}

// globalComplete is the completion predicate for one fresh observation of a global service.
func globalComplete(desired, healthy int, drained bool) bool {
	return desired > 0 && healthy == desired && drained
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

func tasksDrained(tasks []engine.ServiceTask, id string, current func(engine.ServiceTask) bool) bool {
	for _, t := range tasks {
		if t.ServiceID != id || current(t) {
			continue
		}
		if !taskEnded(t.State) {
			return false
		}
	}
	return true
}

// surplusDrained reports whether at most replicas tasks of service id have not ended.
func surplusDrained(tasks []engine.ServiceTask, id string, replicas int) bool {
	active := 0
	for _, t := range tasks {
		if t.ServiceID == id && !taskEnded(t.State) {
			active++
		}
	}
	return active <= replicas
}

// scaleSettled judges ONE task listing. ready reports whether at least replicas slots hold a task of match that is
// ready by TaskReady; drained reports surplusDrained(tasks, match.serviceID, replicas); next is the earliest instant
// an unready task matures, as readySlots returns it. It never calls ServiceTasks.
func scaleSettled(ctx context.Context, e healthReader, tasks []engine.ServiceTask, match taskMatch, replicas int, uptime time.Duration, now time.Time) (ready, drained bool, next time.Time) {
	slots, next := readySlots(ctx, e, tasks, match, uptime, now)
	return len(slots) >= replicas, surplusDrained(tasks, match.serviceID, replicas), next
}

// errSurplusRunning reports that the last listing a scale wait read had its replicas healthy and still had surplus.
var errSurplusRunning = errors.New("service drain deadline exceeded")

// waitScaleSettled polls until one listing is both ready and drained. Each poll makes one ServiceTasks call and
// passes that slice to scaleSettled. A failed listing is not settled; the wait polls again. When ctx ends it returns
// errSurplusRunning if the last listing it read was ready and not drained, and otherwise an error with the text
// "service health deadline exceeded".
func waitScaleSettled(ctx context.Context, e healthReader, match taskMatch, replicas int, uptime time.Duration) error {
	pace := newPacer(e, serviceEvents(match.serviceID))
	defer pace.close()
	expired := errors.New("service health deadline exceeded")
	lastReadyUndrained := false
	finish := func() error {
		if lastReadyUndrained {
			return errSurplusRunning
		}
		return expired
	}
	for {
		if ctx.Err() != nil {
			return finish()
		}
		pollStarted := time.Now()
		tasks, err := e.ServiceTasks(ctx, match.serviceID)
		if ctx.Err() != nil {
			return finish()
		}
		var next time.Time
		if err == nil {
			ready, drained, eligible := scaleSettled(ctx, e, tasks, match, replicas, uptime, pollStarted)
			if ctx.Err() != nil {
				return finish()
			}
			if ready && drained {
				return nil
			}
			lastReadyUndrained = ready && !drained
			if !ready {
				next = eligible
			}
		} else {
			lastReadyUndrained = false
		}
		if !pace.waitUntil(ctx, next) {
			return finish()
		}
	}
}

func waitDrain(ctx context.Context, e healthReader, id, generation string) error {
	pace := newPacer(e, serviceEvents(id))
	defer pace.close()
	for {
		tasks, err := e.ServiceTasks(ctx, id)
		if err != nil {
			return errors.New("task inspection failed")
		}
		if ctx.Err() != nil {
			return errors.New("service drain deadline exceeded")
		}
		match := taskMatch{serviceID: id, generation: generation}
		if tasksDrained(tasks, id, match.matches) {
			return nil
		}
		if !pace.wait(ctx) {
			return errors.New("service drain deadline exceeded")
		}
	}
}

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

func waitUpdate(ctx context.Context, e serviceMutator, name, id string) error {
	pace := newPacer(e, serviceEvents(id))
	defer pace.close()
	for {
		live, err := e.InspectService(ctx, name)
		if err != nil || live.ID != id {
			return errors.New("update status unavailable")
		}
		if ctx.Err() != nil {
			return errors.New("update completion deadline exceeded")
		}
		switch live.UpdateStatus.State {
		case "completed":
			return nil
		case "rollback_started", "rollback_paused", "rollback_completed", "paused":
			return errNativeUpdateIncomplete
		}
		if !pace.wait(ctx) {
			return errors.New("update completion deadline exceeded")
		}
	}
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

func healthyImageOnce(ctx context.Context, e healthReader, id, image string, replicas int) error {
	return healthyImageOnceTarget(ctx, e, id, image, replicatedTarget(replicas))
}

func healthyImageOnceTarget(ctx context.Context, e healthReader, id, image string, target rolloutTarget) error {
	want, err := target.count(ctx)
	if err != nil {
		return err
	}
	tasks, err := e.ServiceTasks(ctx, id)
	if err != nil {
		return errors.New("task inspection failed")
	}
	now := time.Now()
	ready := 0
	if target.global {
		nodes := map[string]bool{}
		for _, t := range tasks {
			if t.ServiceID == id && t.Image == image {
				if ok, _ := taskReady(ctx, e, t, true, 0, now); ok {
					nodes[t.NodeID] = true
				}
			}
		}
		ready = len(nodes)
	} else {
		slots := map[uint64]bool{}
		for _, t := range tasks {
			if t.ServiceID == id && t.Image == image {
				if ok, _ := taskReady(ctx, e, t, false, 0, now); ok {
					slots[t.Slot] = true
				}
			}
		}
		ready = len(slots)
	}
	covered := ready >= want
	if target.global {
		covered = globalComplete(want, ready, tasksDrained(tasks, id, func(t engine.ServiceTask) bool { return t.Image == image }))
	}
	if !covered {
		return errors.New("predecessor image is not healthy")
	}
	return nil
}

func waitImageHealthyTarget(ctx context.Context, e healthReader, id, image string, target rolloutTarget) error {
	pace := newPacer(e, serviceEvents(id))
	defer pace.close()
	for {
		err := healthyImageOnceTarget(ctx, e, id, image, target)
		if err == nil {
			return nil
		}
		if terminalTargetError(err) {
			return err
		}
		if !pace.wait(ctx) {
			return errors.New("predecessor health deadline exceeded")
		}
	}
}

func terminalTargetError(err error) bool {
	return errors.Is(err, errUnsupportedServiceMode) || errors.Is(err, errServiceIdentityChanged) || errors.Is(err, errVerifiedServiceChanged)
}
