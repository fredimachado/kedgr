package cli

import (
	"kedgr/internal/api"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

// migrationView is what kedgr migrate knows when it decides its next step (plan-39 slice 8).
type migrationView struct {
	Configured     api.HandoffStatus  // GET handoff on the agent the CLI entry names
	ConfiguredAddr string             // that entry's ADDRESS:PORT, normalised; empty when the entry names a host
	Selected       string             // the selected server's agent ADDRESS:PORT (setup listen)
	Target         setup.TargetCopy   // ProbeTarget over SSH
	TargetLive     *api.HandoffStatus // GET handoff on the selected agent; nil when not hosted or not ready
	ParkRunning    bool               // the configured agent runs a park operation
	Abort          bool               // --abort
}

// migrationStep is where a run of kedgr migrate starts. From a step of a move, the run goes on through the later steps in
// order: park, state, install, pull, volumes, inventory, retire, activate, start, complete, config.
type migrationStep string

const (
	migrateRefuse       migrationStep = "refuse"
	migrateDone         migrationStep = "done"          // row 1: config, a no-op, then done
	migrateFinish       migrationStep = "finish"        // row 0: start and seal on the configured agent alone (A8-16, A8-20)
	migrateDiscardPark  migrationStep = "discard, park" // discard the target's claimed copy, which must succeed, then park
	migratePark         migrationStep = "park"
	migrateDiscardState migrationStep = "discard, state"
	migrateState        migrationStep = "state"
	migratePull         migrationStep = "pull"
	migrateVolumes      migrationStep = "volumes"
	migrateInventory    migrationStep = "inventory"
	migrateActivate     migrationStep = "activate"
	migrateStart        migrationStep = "start"
	migrateComplete     migrationStep = "complete"
	migrateConfig       migrationStep = "cli_config"

	migrateAbortDiscard migrationStep = "discard" // --abort with no move: discard a claimed target copy, best effort
	migrateResume       migrationStep = "resume"  // --abort before the fence: resume, restore, discard the target copy
	migrateRestore      migrationStep = "restore" // --abort on a restoring source: continue the restore
)

// The refusals of Table 1 and the abort table that need only the configured agent's row.
const (
	refuseRestoring      = "finish restoring the source first: run kedgr migrate --abort"
	refuseStillStopping  = "the apps are still stopping: run kedgr migrate again when it ends"
	refuseAbortStopping  = "the apps are still stopping: run kedgr migrate --abort again when it ends"
	refuseOtherAddress   = "this copy was moved to a different server; select that server"
	refuseNotThisMove    = "the selected server does not hold this move's copy"
	refuseTargetRuns     = "the target already runs this environment"
	refuseTargetMoving   = "the target is moving this environment to another server"
	refuseTargetMovedOut = "the target holds a copy that moved away earlier: remove it with kedgr migrate --cleanup first"
	refuseTargetOtherKey = "the new server holds a stopped copy of an earlier attempt, encrypted with a different key: remove it with kedgr migrate --cleanup first"
	refuseArrivingHere   = "the configured server holds a copy that has not taken over yet: finish the move from the old server"
	alreadyMovedText     = "the environment is already on the new server"
)

func (v migrationView) isSource(phases ...state.HandoffPhase) bool {
	return v.Configured.Side == string(state.HandoffSource) && hasPhase(v.Configured.Phase, phases...)
}

func hasPhase(phase string, phases ...state.HandoffPhase) bool {
	for _, p := range phases {
		if phase == string(p) {
			return true
		}
	}
	return false
}

// arrived reports a configured agent that holds a move's arrived copy, and whether its seal is stored.
func (v migrationView) arrived() (arrived, sealed bool) {
	c := v.Configured
	return c.Side == string(state.HandoffTarget) && c.Phase == string(state.HandoffArrived), c.Completed
}

// sourceMigrationRows are the rows step 1 decides from the configured agent alone: row 0, rows 2, 3 and 7, and every
// abort (plan-39 R5-5, A8-16, A8-21). decided is false when the run needs the selected server first.
func sourceMigrationRows(v migrationView) (step migrationStep, reason string, decided bool) {
	c := v.Configured
	if v.Abort {
		step, reason := abortStep(v)
		return step, reason, true
	}
	if arrived, sealed := v.arrived(); arrived && !sealed {
		switch {
		case v.ConfiguredAddr == "":
			return migrateRefuse, setup.ErrEntryNamesHost.Error(), true
		case v.ConfiguredAddr != c.To:
			return migrateRefuse, refuseOtherAddress, true
		}
		return migrateFinish, "", true
	}
	if c.Side == string(state.HandoffTarget) && c.Phase == string(state.HandoffParked) {
		return migrateRefuse, refuseArrivingHere, true
	}
	switch {
	case v.isSource(state.HandoffRestoring):
		return migrateRefuse, refuseRestoring, true
	case v.isSource(state.HandoffStopping) && v.ParkRunning:
		return migrateRefuse, refuseStillStopping, true
	case v.isSource(state.HandoffCleared):
		return migrateRefuse, "the environment moved to " + c.To + " and this copy was removed", true
	}
	return "", "", false
}

// abortStep is the abort table: every row needs only the configured agent's row.
func abortStep(v migrationView) (migrationStep, string) {
	c := v.Configured
	switch {
	case c.Phase == "":
		return migrateAbortDiscard, ""
	case c.Side == string(state.HandoffTarget):
		return migrateRefuse, "the environment already moved here from " + c.From + ": there is no move to abort"
	case v.isSource(state.HandoffStopping) && v.ParkRunning:
		return migrateRefuse, refuseAbortStopping
	case v.isSource(state.HandoffStopping, state.HandoffParked):
		return migrateResume, ""
	case v.isSource(state.HandoffRestoring):
		return migrateRestore, ""
	}
	return migrateRefuse, "the environment already moved to " + c.To + ": run kedgr migrate again to finish"
}

// sameMove reports a selected agent whose row is this move's: the same attempt, from and to (plan-39 N39-6).
func (v migrationView) sameMove() bool {
	t, c := v.TargetLive, v.Configured
	return t != nil && t.Attempt == c.Attempt && t.From == c.From && t.To == c.To
}

// selectedMigrationRows are rows 1, 4, 5 and 6, and the one refusal of Table 2 that cannot wait for it (otherKey), which
// step 3b decides once the selected server is known, before anything changes on it.
func selectedMigrationRows(v migrationView) (step migrationStep, reason string, decided bool) {
	c := v.Configured
	if arrived, sealed := v.arrived(); arrived && sealed && v.Selected == v.ConfiguredAddr && v.ConfiguredAddr == c.To {
		return migrateDone, alreadyMovedText, true
	}
	switch {
	case v.isSource(state.HandoffStopping, state.HandoffParked) && c.To != v.Selected:
		return migrateRefuse, "the environment is being moved to " + c.To + ": finish that move or run kedgr migrate --abort", true
	case v.isSource(state.HandoffMoved, state.HandoffCleared) && c.To != v.Selected:
		return migrateRefuse, "the environment moved to " + c.To + ": select that server to finish the move", true
	case v.isSource(state.HandoffMoved) && !v.sameMove():
		return migrateRefuse, refuseNotThisMove, true
	case v.otherKey():
		return migrateRefuse, refuseTargetOtherKey, true
	}
	return "", "", false
}

// otherKey reports a new move whose selected server holds a parked copy sealed with another key than the configured
// agent's, as after a rotation: the install's key step would refuse it after the park, since setup never replaces a key. A
// move under way needs no check, because the agent refuses a rotation until it ends. Both IDs are checked where they enter
// (parseSourceMove, and setup's handoff state decoder for a copy with a move).
func (v migrationView) otherKey() bool {
	p := v.Target.Probe
	return !v.isSource(state.HandoffStopping, state.HandoffParked, state.HandoffMoved) &&
		p.Handoff.Side == state.HandoffTarget && p.Handoff.Phase == state.HandoffParked && p.KeyID != v.Configured.KeyID
}

// nextMigrationStep decides where a run starts: Table 1, then the pre-park Table 2, or Table 3 or 4 when a move is under
// way, or the abort table.
func nextMigrationStep(v migrationView) (migrationStep, string) {
	if step, reason, ok := sourceMigrationRows(v); ok {
		return step, reason
	}
	if step, reason, ok := selectedMigrationRows(v); ok {
		return step, reason
	}
	switch {
	case v.isSource(state.HandoffStopping):
		return migratePark, ""
	case v.isSource(state.HandoffParked):
		return parkedStep(v)
	case v.isSource(state.HandoffMoved):
		return movedStep(v)
	}
	return newMoveStep(v)
}

// targetRefusal is the refusal of Table 2 for what the target holds, or "" when it holds no running copy.
func targetRefusal(t setup.TargetCopy) string {
	p := t.Probe
	switch {
	case !t.HasState && t.Hosted, t.HasState && !p.HasRow:
		return refuseTargetRuns
	case !p.HasRow:
		return ""
	case hasPhase(string(p.Handoff.Phase), state.HandoffArrived, state.HandoffRestoring):
		return refuseTargetRuns
	case p.Handoff.Phase == state.HandoffStopping, p.Handoff.Phase == state.HandoffParked && p.Handoff.Side == state.HandoffSource:
		return refuseTargetMoving
	case hasPhase(string(p.Handoff.Phase), state.HandoffMoved, state.HandoffCleared):
		return refuseTargetMovedOut
	}
	return ""
}

// claimed reports a target copy that has imported something, which must be discarded before another copy replaces it.
func claimed(t setup.TargetCopy) bool { return t.Probe.Importing+t.Probe.Done > 0 }

// discardedClaims are the volumes the run's discard removes before it parks, each mapped to the attempt whose label the
// discard removes: the names the selected agent's parked copy records as importing or done. The agent's discard clears
// exactly these (handleDiscard, internal/agent/handoff_import.go), from the same records GET handoff lists. It is nil
// unless step is migrateDiscardPark and the selected agent's row is that parked copy, of the attempt the discard names.
func discardedClaims(step migrationStep, v migrationView) map[string]string {
	live := v.TargetLive
	if step != migrateDiscardPark || live == nil || live.Side != string(state.HandoffTarget) || live.Phase != string(state.HandoffParked) ||
		live.Attempt != v.Target.Probe.Handoff.Attempt {
		return nil
	}
	claims := map[string]string{}
	for _, vol := range live.Volumes {
		if vol.Status == state.VolumeImporting || vol.Status == state.VolumeDone {
			claims[vol.Name] = live.Attempt
		}
	}
	return claims
}

// newMoveStep is Table 2: no move on the configured agent, or a finished one there and another server selected.
func newMoveStep(v migrationView) (migrationStep, string) {
	if reason := targetRefusal(v.Target); reason != "" {
		return migrateRefuse, reason
	}
	if v.Target.Probe.HasRow && claimed(v.Target) {
		return migrateDiscardPark, ""
	}
	return migratePark, ""
}

// parkedStep is Table 3 for a parked source whose move goes to the selected server.
func parkedStep(v migrationView) (migrationStep, string) {
	t, c := v.Target, v.Configured
	p := t.Probe
	if !p.HasRow || p.Handoff.Attempt != c.Attempt || p.Handoff.Side != state.HandoffTarget || p.Handoff.Phase != state.HandoffParked {
		if reason := targetRefusal(t); reason != "" {
			return migrateRefuse, reason
		}
		if p.HasRow && claimed(t) {
			return migrateDiscardState, ""
		}
		return migrateState, ""
	}
	if !t.Hosted || !t.ServiceActive || v.TargetLive == nil {
		return migrateState, ""
	}
	if !v.sameMove() || v.TargetLive.Phase != string(state.HandoffParked) || v.TargetLive.Side != string(state.HandoffTarget) {
		return migrateRefuse, refuseNotThisMove
	}
	for _, a := range v.TargetLive.Apps {
		if !a.Pulled {
			return migratePull, ""
		}
	}
	for _, vol := range v.TargetLive.Volumes {
		if vol.Movable && vol.Status != "done" {
			return migrateVolumes, ""
		}
	}
	return migrateInventory, ""
}

// movedStep is Table 4 for a moved source whose move the selected server holds (sameMove, checked in row 6).
func movedStep(v migrationView) (migrationStep, string) {
	live := v.TargetLive
	switch {
	case live.Side == string(state.HandoffTarget) && live.Phase == string(state.HandoffParked):
		return migrateActivate, ""
	case live.Side != string(state.HandoffTarget) || live.Phase != string(state.HandoffArrived):
		return migrateRefuse, refuseNotThisMove
	case v.Configured.Completed:
		return migrateConfig, ""
	case live.Completed:
		// A sealed target lists its apps live, not done: the stored seal is relayed without starting anything (A8-1).
		return migrateComplete, ""
	}
	for _, a := range live.Apps {
		if !a.Done {
			return migrateStart, ""
		}
	}
	return migrateComplete, ""
}
