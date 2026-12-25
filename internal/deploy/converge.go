package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"kedgr/internal/engine"
)

type convergenceReader interface {
	serviceInspector
	healthReader
}

type completionMode interface{ completionMode() }

type replicatedGoal struct {
	replicas int
	native   bool
}

type countGoal struct{ replicas int }

type globalGoal struct{}

func (replicatedGoal) completionMode() {}
func (countGoal) completionMode()      {}
func (globalGoal) completionMode()     {}

type candidate interface {
	service() string
	matches(engine.ServiceTask) bool
}

type predecessorImage struct {
	id    string
	image string
}

type stoppedService struct{ id string }

func (m taskMatch) service() string { return m.serviceID }

func (m predecessorImage) service() string { return m.id }

func (m predecessorImage) matches(t engine.ServiceTask) bool {
	return m.id != "" && m.image != "" && t.ServiceID == m.id && t.Image == m.image
}

func (m stoppedService) service() string { return m.id }

func (m stoppedService) matches(engine.ServiceTask) bool { return false }

type serviceGoal struct {
	candidate candidate
	spec      json.RawMessage
	mode      completionMode
	forward   bool
}

type taskPresence uint8

const (
	presenceUnknown taskPresence = iota
	presenceAbsent
	presenceRunning
)

// taskSlot is the place a task fills: a slot of a replicated service, or a server of a global one. Swarm puts the retry of
// a failed task in the same place. The zero value is no place, so no ready task ever fills it.
type taskSlot struct {
	slot uint64
	node string
}

func slotOf(t engine.ServiceTask, global bool) taskSlot {
	if global {
		return taskSlot{node: t.NodeID}
	}
	return taskSlot{slot: t.Slot}
}

type taskEvidence struct {
	ready    int
	slots    map[taskSlot]int // how many ready tasks each slot has
	active   int
	older    int
	failures []string
	next     time.Time
	presence taskPresence
}

type rolloutSnapshot struct {
	started time.Time
	service engine.ServiceSnapshot
	tasks   []engine.ServiceTask
	nodes   []engine.Node
	facts   taskEvidence
}

type convergence interface{ convergence() }

type settled struct{ deadline time.Time }

type progressing struct {
	missing missingEvidence
	next    time.Time
}

type paused struct{ rollback bool }

type failed struct{ cause error }

// resumeReady is a paused update that Swarm can continue without stopping a task that still has no healthy replacement.
// It holds for this service version only, and it is not completion: slots may still run the old version.
type resumeReady struct{ version uint64 }

func (settled) convergence()     {}
func (progressing) convergence() {}
func (paused) convergence()      {}
func (failed) convergence()      {}
func (resumeReady) convergence() {}

type rolloutObservation struct {
	state    convergence
	presence taskPresence
}

type missingEvidence uint8

const (
	missingHealth missingEvidence = iota + 1
	missingDrain
	missingCompletion
	missingObservation
	// missingUpdateStatus is only a watch's lastMissing: no inspect has succeeded since the last missingCompletion.
	missingUpdateStatus
)

type nativeState uint8

const (
	nativeAbsent nativeState = iota
	nativeUpdating
	nativeCompleted
	nativePaused
	nativeRollingBack
	nativeRollbackPaused
	nativeRolledBack
	nativeUnknown
)

func validCandidate(match candidate, mode completionMode) error {
	if match == nil || match.service() == "" {
		return errUnsupportedServiceMode
	}
	switch m := match.(type) {
	case taskMatch:
		if m.serviceID == "" {
			return errUnsupportedServiceMode
		}
		if m.image == "" && m.generation == "" {
			return errUnsupportedServiceMode
		}
		if m.image != "" && m.template == nil {
			return errUnsupportedServiceMode
		}
		return nil
	case predecessorImage:
		if m.id == "" || m.image == "" {
			return errUnsupportedServiceMode
		}
		return nil
	case stoppedService:
		if m.id == "" {
			return errUnsupportedServiceMode
		}
		rep, ok := mode.(replicatedGoal)
		if !ok || rep.replicas != 0 || rep.native {
			return errUnsupportedServiceMode
		}
		return nil
	default:
		return errUnsupportedServiceMode
	}
}

func validateGoal(goal serviceGoal) error {
	switch m := goal.mode.(type) {
	case replicatedGoal:
		replicas, err := replicatedDesiredTasks(goal.spec)
		if err != nil || m.replicas < 0 || m.replicas != replicas {
			return errUnsupportedServiceMode
		}
		if m.native && (!goal.forward || m.replicas == 0) {
			return errUnsupportedServiceMode
		}
	case countGoal:
		replicas, err := replicatedDesiredTasks(goal.spec)
		if err != nil || goal.forward || m.replicas < 0 || m.replicas != replicas {
			return errUnsupportedServiceMode
		}
	case globalGoal:
		if !isGlobalSpec(goal.spec) {
			return errUnsupportedServiceMode
		}
	default:
		return errUnsupportedServiceMode
	}
	return validCandidate(goal.candidate, goal.mode)
}

func rolloutGoal(match candidate, spec json.RawMessage, before json.RawMessage, countOnly bool) (serviceGoal, error) {
	return newRolloutGoal(match, spec, before, len(bytes.TrimSpace(before)) > 0, countOnly)
}

// newRolloutGoal keeps forward intent independent of whether a historical receipt includes its preimage.
func newRolloutGoal(match candidate, spec json.RawMessage, before json.RawMessage, forward, countOnly bool) (serviceGoal, error) {
	copied := append(json.RawMessage(nil), spec...)
	var goal serviceGoal
	if isGlobalSpec(spec) {
		if countOnly {
			return serviceGoal{}, errUnsupportedServiceMode
		}
		goal = serviceGoal{
			candidate: match,
			spec:      copied,
			mode:      globalGoal{},
			forward:   forward,
		}
	} else {
		replicas, err := replicatedDesiredTasks(spec)
		if err != nil {
			return serviceGoal{}, errUnsupportedServiceMode
		}
		if countOnly {
			goal = serviceGoal{
				candidate: match,
				spec:      copied,
				mode:      countGoal{replicas: replicas},
				forward:   false,
			}
		} else {
			goal = serviceGoal{
				candidate: match,
				spec:      copied,
				mode: replicatedGoal{
					replicas: replicas,
					native:   forward && replicas > 0 && updateHasTasks(before),
				},
				forward: forward,
			}
		}
	}
	if err := validateGoal(goal); err != nil {
		return serviceGoal{}, err
	}
	return goal, nil
}

func observedGoal(match candidate, spec json.RawMessage) (serviceGoal, error) {
	return rolloutGoal(match, spec, nil, false)
}

func classifyNative(status engine.UpdateStatus) nativeState {
	switch status.State {
	case "":
		return nativeAbsent
	case "updating":
		return nativeUpdating
	case "completed":
		return nativeCompleted
	case "paused":
		return nativePaused
	case "rollback_started":
		return nativeRollingBack
	case "rollback_paused":
		return nativeRollbackPaused
	case "rollback_completed":
		return nativeRolledBack
	default:
		return nativeUnknown
	}
}

// rejectedStopMargin is the time a manager has to reach the server of a task it rejected, before the grace period starts.
// Measured on a real Swarm: the container is usually gone about 1.2 s after the grace period.
const rejectedStopMargin = 5 * time.Second

// isActiveServiceTask is the shared exact-ID filter of tasks whose container may still run.
func isActiveServiceTask(t engine.ServiceTask, id string, now time.Time) bool {
	if id == "" || t.ServiceID != id {
		return false
	}
	return !taskEnded(t.State) || (t.State == "rejected" && t.ContainerID != "" && withinStopBound(t, now))
}

// withinStopBound reports whether the container of a rejected task may still be stopping. When a server stops meeting a
// placement constraint, Swarm rejects the running task first and stops its container after that, and never writes the row
// again. Only time ends the doubt: Docker kills the container when its grace period is over. A missing timestamp, or one
// further ahead than the bound, proves nothing and must not hold up a drain.
func withinStopBound(t engine.ServiceTask, now time.Time) bool {
	bound := stopGracePeriod(t.Spec) + rejectedStopMargin
	age := now.Sub(t.Timestamp)
	return -bound <= age && age < bound
}

// stopGracePeriod is the grace period of a task's own spec, which is not the one of the service's current spec.
func stopGracePeriod(taskSpec json.RawMessage) time.Duration {
	var spec struct {
		ContainerSpec struct{ StopGracePeriod *time.Duration }
	}
	if json.Unmarshal(taskSpec, &spec) != nil || spec.ContainerSpec.StopGracePeriod == nil {
		return 10 * time.Second // Swarm's default.
	}
	return *spec.ContainerSpec.StopGracePeriod
}

type pollHealthProvider interface {
	pollHealth(ctx context.Context) ([]engine.Node, TaskHealthReader, error)
}

func readRollout(ctx context.Context, e convergenceReader, goal serviceGoal) (rolloutSnapshot, error) {
	snap := rolloutSnapshot{
		started: time.Now(),
		facts:   taskEvidence{presence: presenceUnknown},
	}
	if err := validateGoal(goal); err != nil {
		return snap, err
	}
	if e == nil {
		return snap, errServiceStatusUnavailable
	}
	if err := ctx.Err(); err != nil {
		return snap, err
	}

	id := goal.candidate.service()
	live, err := e.InspectService(ctx, id)
	if cerr := ctx.Err(); cerr != nil {
		return snap, cerr
	}
	if serviceMissing(err) {
		return snap, errServiceIdentityChanged
	}
	if err != nil {
		return snap, errServiceStatusUnavailable
	}
	if live.ID == "" || live.ID != id {
		return snap, errServiceIdentityChanged
	}
	if _, desiredErr := snapshotDesiredTasks(live); errors.Is(desiredErr, errUnsupportedServiceMode) {
		return snap, errUnsupportedServiceMode
	}
	if !matchesStoredSpec(goal.spec, live.Spec) {
		return snap, errVerifiedServiceChanged
	}
	snap.service = live

	tasks, err := e.ServiceTasks(ctx, id)
	if cerr := ctx.Err(); cerr != nil {
		return snap, cerr
	}
	if err != nil {
		return snap, errServiceStatusUnavailable
	}
	snap.tasks = tasks
	snap.facts = listedTasks(tasks, goal.candidate, snap.started)
	return snap, nil
}

func needsHealthProbe(tasks []engine.ServiceTask, match candidate, global bool) bool {
	for _, t := range tasks {
		if !match.matches(t) {
			continue
		}
		if t.DesiredState != "running" || t.State != "running" || t.ContainerID == "" {
			continue
		}
		if global {
			if t.NodeID != "" {
				return true
			}
		} else if t.Slot != 0 {
			return true
		}
	}
	return false
}

// collectReadyTasks counts the slots of readyTaskSlots.
func collectReadyTasks(
	ctx context.Context, health TaskHealthReader, tasks []engine.ServiceTask,
	match candidate, global bool, uptime time.Duration, now time.Time,
	allowedNodes map[string]bool,
) (int, time.Time) {
	slots, next := readyTaskSlots(ctx, health, tasks, match, global, uptime, now, allowedNodes)
	return len(slots), next
}

// readyTaskSlots evaluates TaskReady over tasks for match, counting the ready tasks of each nonzero slot for replicated
// services and of each nonempty node ID for global services, probing each task ID at most once. When global is true and
// allowedNodes is non-nil, only tasks whose node ID is present in allowedNodes count toward readiness or uptime.
func readyTaskSlots(
	ctx context.Context, health TaskHealthReader, tasks []engine.ServiceTask,
	match candidate, global bool, uptime time.Duration, now time.Time,
	allowedNodes map[string]bool,
) (map[taskSlot]int, time.Time) {
	var (
		slots     = make(map[taskSlot]int)
		seenTasks map[string]bool
		next      time.Time
	)
	for _, t := range tasks {
		if !match.matches(t) {
			continue
		}
		if global && allowedNodes != nil && !allowedNodes[t.NodeID] {
			continue
		}
		if t.ID != "" {
			if seenTasks[t.ID] {
				continue
			}
			if seenTasks == nil {
				seenTasks = make(map[string]bool)
			}
			seenTasks[t.ID] = true
		}
		ready, eligible, err := TaskReady(ctx, health, t, global, uptime, now)
		if ctx.Err() != nil {
			return nil, time.Time{}
		}
		if err != nil {
			continue
		}
		if ready {
			slots[slotOf(t, global)]++
		} else if !eligible.IsZero() && (next.IsZero() || eligible.Before(next)) {
			next = eligible
		}
	}
	return slots, next
}

func inspectTasks(ctx context.Context, e convergenceReader, goal serviceGoal, snap *rolloutSnapshot, uptime time.Duration) error {
	if snap == nil || e == nil {
		return errServiceStatusUnavailable
	}
	if err := validateGoal(goal); err != nil {
		return err
	}
	if uptime < 0 {
		return errUnsupportedServiceMode
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if snap.facts.presence == presenceUnknown {
		return errServiceStatusUnavailable
	}

	_, global := goal.mode.(globalGoal)
	var (
		nodes        []engine.Node
		hasInventory bool
		health       TaskHealthReader = e
		err          error
	)
	if global || (uptime == 0 && needsHealthProbe(snap.tasks, goal.candidate, global)) {
		if provider, ok := e.(pollHealthProvider); ok {
			nodes, health, err = provider.pollHealth(ctx)
			hasInventory = nodes != nil
		} else if lister, ok := e.(nodeLister); ok {
			nodes, err = lister.Nodes(ctx)
			hasInventory = err == nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return errServiceStatusUnavailable
		}
		snap.nodes = nodes
	}

	var allowedNodes map[string]bool
	if global && hasInventory {
		allowedNodes = make(map[string]bool, len(nodes))
		for _, n := range nodes {
			if n.ID != "" {
				allowedNodes[n.ID] = true
			}
		}
	}

	now := snap.started
	if now.IsZero() {
		now = time.Now()
	}
	slots, next := readyTaskSlots(ctx, health, snap.tasks, goal.candidate, global, uptime, now, allowedNodes)
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	snap.facts.ready = len(slots)
	snap.facts.slots = slots
	snap.facts.next = next
	return nil
}

func listedTasks(tasks []engine.ServiceTask, match candidate, now time.Time) taskEvidence {
	if match == nil || match.service() == "" {
		return taskEvidence{presence: presenceUnknown}
	}
	id := match.service()
	facts := taskEvidence{presence: presenceAbsent}
	var seenFailed map[string]bool
	for _, t := range tasks {
		if t.ServiceID != id {
			continue
		}
		if t.State == "running" {
			facts.presence = presenceRunning
		}
		matched := match.matches(t)
		if matched && t.ID != "" && startFailed(t) && !seenFailed[t.ID] {
			if seenFailed == nil {
				seenFailed = make(map[string]bool)
			}
			seenFailed[t.ID] = true
			facts.failures = append(facts.failures, t.ID)
		}
		if isActiveServiceTask(t, id, now) {
			facts.active++
			if !matched {
				facts.older++
			}
		}
	}
	return facts
}

func assessRollout(goal serviceGoal, snap rolloutSnapshot) convergence {
	if err := validateGoal(goal); err != nil {
		return failed{cause: err}
	}
	if snap.service.ID == "" || snap.service.ID != goal.candidate.service() {
		return failed{cause: errServiceIdentityChanged}
	}
	desired, desiredErr := snapshotDesiredTasks(snap.service)
	if errors.Is(desiredErr, errUnsupportedServiceMode) {
		return failed{cause: errUnsupportedServiceMode}
	}
	if !matchesStoredSpec(goal.spec, snap.service.Spec) {
		return failed{cause: errVerifiedServiceChanged}
	}

	native := classifyNative(snap.service.UpdateStatus)
	switch native {
	case nativePaused:
		return paused{rollback: false}
	case nativeRollbackPaused:
		return paused{rollback: true}
	case nativeRollingBack:
		if goal.forward {
			return failed{cause: errNativeUpdateIncomplete}
		}
		return progressing{missing: missingCompletion}
	case nativeRolledBack:
		if goal.forward {
			return failed{cause: errNativeUpdateIncomplete}
		}
	case nativeUnknown:
		return failed{cause: errUpdateStatus}
	}

	if snap.facts.presence == presenceUnknown {
		return progressing{missing: missingObservation}
	}
	switch m := goal.mode.(type) {
	case replicatedGoal:
		if desiredErr != nil || desired != m.replicas {
			return failed{cause: errVerifiedServiceChanged}
		}
		if m.replicas > 0 && snap.facts.ready < m.replicas {
			return progressing{missing: missingHealth, next: snap.facts.next}
		}
		// A paused update that is sent again with nothing left to replace never gets a status. Swarm's two specs are then
		// the same, which no other write of a release leaves behind: each release labels its tasks with its operation.
		sentAgain := m.native && native == nativeAbsent && sameSpec(snap.service.Spec, snap.service.PreviousSpec)
		if snap.facts.older > 0 || (m.replicas == 0 && snap.facts.active > 0) || (sentAgain && snap.facts.active > m.replicas) {
			return progressing{missing: missingDrain}
		}
		if m.native && native != nativeCompleted && !sentAgain {
			return progressing{missing: missingCompletion}
		}
		return settled{}
	case countGoal:
		if desiredErr != nil || desired != m.replicas {
			return failed{cause: errVerifiedServiceChanged}
		}
		if m.replicas > 0 && snap.facts.ready < m.replicas {
			return progressing{missing: missingHealth, next: snap.facts.next}
		}
		if snap.facts.older > 0 || snap.facts.active > m.replicas {
			return progressing{missing: missingDrain}
		}
		return settled{}
	case globalGoal:
		if errors.Is(desiredErr, errServiceStatusUnavailable) || desiredErr != nil || desired <= 0 {
			return progressing{missing: missingObservation}
		}
		if snap.facts.ready != desired {
			return progressing{missing: missingHealth, next: snap.facts.next}
		}
		if snap.facts.older > 0 {
			return progressing{missing: missingDrain}
		}
		return settled{}
	default:
		return failed{cause: errUnsupportedServiceMode}
	}
}
