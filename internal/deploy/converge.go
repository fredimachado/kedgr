package deploy

import (
	"bytes"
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

type taskEvidence struct {
	ready    int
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

func (settled) convergence()     {}
func (progressing) convergence() {}
func (paused) convergence()      {}
func (failed) convergence()      {}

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

func specMode(spec json.RawMessage) (global bool, replicas int, err error) {
	if len(bytes.TrimSpace(spec)) == 0 {
		return false, 0, errUnsupportedServiceMode
	}
	var s serviceModeSpec
	if err := json.Unmarshal(spec, &s); err != nil {
		return false, 0, errUnsupportedServiceMode
	}
	switch {
	case s.Mode.Replicated != nil && s.Mode.Global != nil:
		return false, 0, errUnsupportedServiceMode
	case s.Mode.Global != nil:
		return true, 0, nil
	case s.Mode.Replicated != nil:
		if s.Mode.Replicated.Replicas == nil || *s.Mode.Replicated.Replicas < 0 {
			return false, 0, errUnsupportedServiceMode
		}
		return false, *s.Mode.Replicated.Replicas, nil
	default:
		return false, 0, errUnsupportedServiceMode
	}
}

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
	global, replicas, err := specMode(goal.spec)
	if err != nil {
		return err
	}
	switch m := goal.mode.(type) {
	case replicatedGoal:
		if global || m.replicas < 0 || m.replicas != replicas {
			return errUnsupportedServiceMode
		}
		if m.native && (!goal.forward || m.replicas == 0) {
			return errUnsupportedServiceMode
		}
	case countGoal:
		if global || goal.forward || m.replicas < 0 || m.replicas != replicas {
			return errUnsupportedServiceMode
		}
	case globalGoal:
		if !global {
			return errUnsupportedServiceMode
		}
	default:
		return errUnsupportedServiceMode
	}
	return validCandidate(goal.candidate, goal.mode)
}

func rolloutGoal(match candidate, spec json.RawMessage, before json.RawMessage, countOnly bool) (serviceGoal, error) {
	global, replicas, err := specMode(spec)
	if err != nil {
		return serviceGoal{}, err
	}
	hasBefore := len(bytes.TrimSpace(before)) > 0
	var goal serviceGoal
	switch {
	case countOnly:
		if global {
			return serviceGoal{}, errUnsupportedServiceMode
		}
		goal = serviceGoal{
			candidate: match,
			spec:      append(json.RawMessage(nil), spec...),
			mode:      countGoal{replicas: replicas},
			forward:   false,
		}
	case global:
		goal = serviceGoal{
			candidate: match,
			spec:      append(json.RawMessage(nil), spec...),
			mode:      globalGoal{},
			forward:   hasBefore,
		}
	default:
		goal = serviceGoal{
			candidate: match,
			spec:      append(json.RawMessage(nil), spec...),
			mode: replicatedGoal{
				replicas: replicas,
				native:   hasBefore && replicas > 0 && updateHasTasks(before),
			},
			forward: hasBefore,
		}
	}
	if err := validateGoal(goal); err != nil {
		return serviceGoal{}, err
	}
	return goal, nil
}

func observedGoal(match candidate, spec json.RawMessage) (serviceGoal, error) {
	global, replicas, err := specMode(spec)
	if err != nil {
		return serviceGoal{}, err
	}
	var mode completionMode = replicatedGoal{replicas: replicas}
	if global {
		mode = globalGoal{}
	}
	goal := serviceGoal{
		candidate: match,
		spec:      append(json.RawMessage(nil), spec...),
		mode:      mode,
		forward:   false,
	}
	if err := validateGoal(goal); err != nil {
		return serviceGoal{}, err
	}
	return goal, nil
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

// isActiveServiceTask is the shared exact-ID, nonterminal live-task filter used by activeTasks and listedTasks.
func isActiveServiceTask(t engine.ServiceTask, id string) bool {
	return id != "" && t.ServiceID == id && !taskEnded(t.State)
}

func activeTasks(tasks []engine.ServiceTask, id string) int {
	active := 0
	for _, t := range tasks {
		if isActiveServiceTask(t, id) {
			active++
		}
	}
	return active
}

func listedTasks(tasks []engine.ServiceTask, match candidate) taskEvidence {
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
		if isActiveServiceTask(t, id) {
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
		if snap.facts.older > 0 || (m.replicas == 0 && snap.facts.active > 0) {
			return progressing{missing: missingDrain}
		}
		if m.native && native != nativeCompleted {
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
