package cli

import (
	"maps"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

// The agents of a move: A is the configured (old) server, B the one a move goes to, C another one.
const (
	addrA = "10.0.0.1:7710"
	addrB = "10.0.0.2:7710"
	addrC = "10.0.0.3:7710"

	moveAttempt  = "0123456789abcdef"
	otherAttempt = "fedcba9876543210"

	// moveKeyID is the state key of a move's two copies.
	moveKeyID = "c42f09266aabacab"
)

// sourceRow is the configured agent's GET handoff for a move from A to `to` in phase.
func sourceRow(phase, to string) api.HandoffStatus {
	return api.HandoffStatus{Phase: phase, Side: "source", Attempt: moveAttempt, From: addrA, To: to, KeyID: moveKeyID,
		Apps: []api.HandoffAppStatus{{Name: "web", Release: 3, Target: 3, Done: false}}}
}

// targetRow is the selected agent's GET handoff for a copy of attempt in phase.
func targetRow(phase, attempt string) *api.HandoffStatus {
	return &api.HandoffStatus{Phase: phase, Side: "target", Attempt: attempt, From: addrA, To: addrB,
		Apps:    []api.HandoffAppStatus{{Name: "web", Release: 3, Target: 3, Pulled: true}},
		Volumes: []api.HandoffVolumeStatus{{Name: "shop-p5-data", Movable: true, Status: "done"}}}
}

// targetCopy is what ProbeTarget reads of a server holding a copy of attempt in phase on side.
func targetCopy(phase, side, attempt string, importing, done int) setup.TargetCopy {
	return setup.TargetCopy{Hosted: true, OnlyHosted: true, ServiceActive: true, HasState: true,
		Probe: state.HandoffProbe{HasRow: true, Handoff: state.Handoff{Phase: state.HandoffPhase(phase), Side: state.HandoffSide(side), Attempt: attempt},
			Importing: importing, Done: done, KeyID: moveKeyID}}
}

func TestNextMigrationStep(t *testing.T) {
	empty := setup.TargetCopy{}
	parkedB := targetCopy("parked", "target", moveAttempt, 0, 1)
	arrivedB := targetCopy("arrived", "target", moveAttempt, 0, 1)
	sealedHere := api.HandoffStatus{Phase: "arrived", Side: "target", Attempt: otherAttempt, From: addrC, To: addrA, Completed: true}
	unsealedHere := api.HandoffStatus{Phase: "arrived", Side: "target", Attempt: otherAttempt, From: addrC, To: addrA}
	with := func(h *api.HandoffStatus, edit func(*api.HandoffStatus)) *api.HandoffStatus {
		c := *h
		c.Apps = append([]api.HandoffAppStatus(nil), h.Apps...)
		c.Volumes = append([]api.HandoffVolumeStatus(nil), h.Volumes...)
		edit(&c)
		return &c
	}
	moved := sourceRow("moved", addrB)
	movedCompleted := moved
	movedCompleted.Completed = true
	// A state sealed with oldKey, on the target, and a configured agent that has rotated to newKey since.
	const oldKey, newKey = "1111111111111111", "2222222222222222"
	sealedWith := func(c setup.TargetCopy, key string) setup.TargetCopy {
		c.Probe.KeyID = key
		return c
	}
	rotated := api.HandoffStatus{KeyID: newKey}
	rotatedSealedHere, rotatedParked := sealedHere, sourceRow("parked", addrB)
	rotatedSealedHere.KeyID, rotatedParked.KeyID = newKey, newKey
	earlier := targetCopy("parked", "target", otherAttempt, 0, 0)
	const otherKey = "the new server holds a stopped copy of an earlier attempt, encrypted with a different key: remove it with kedgr migrate --cleanup first"
	for name, tc := range map[string]struct {
		v      migrationView
		step   migrationStep
		reason string
	}{
		// Table 1.
		"row 0: an unsealed arrival on the configured agent": {migrationView{Configured: unsealedHere, ConfiguredAddr: addrA}, migrateFinish, ""},
		"row 0: an arrival opened at another address": {migrationView{Configured: unsealedHere, ConfiguredAddr: addrC}, migrateRefuse,
			"this copy was moved to a different server; select that server"},
		"row 0: an entry that names a host": {migrationView{Configured: unsealedHere}, migrateRefuse, setup.ErrEntryNamesHost.Error()},
		"row 1: the move already finished here": {migrationView{Configured: sealedHere, ConfiguredAddr: addrA, Selected: addrA}, migrateDone,
			"the environment is already on the new server"},
		"row 2: restoring": {migrationView{Configured: sourceRow("restoring", addrB), ConfiguredAddr: addrA, Selected: addrB}, migrateRefuse,
			"finish restoring the source first: run kedgr migrate --abort"},
		"row 3: a park still stopping": {migrationView{Configured: sourceRow("stopping", addrB), ConfiguredAddr: addrA, Selected: addrB, ParkRunning: true}, migrateRefuse,
			"the apps are still stopping: run kedgr migrate again when it ends"},
		"row 4: stopping for another server": {migrationView{Configured: sourceRow("stopping", addrB), ConfiguredAddr: addrA, Selected: addrC}, migrateRefuse,
			"the environment is being moved to " + addrB + ": finish that move or run kedgr migrate --abort"},
		"row 4: parked for another server": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrC}, migrateRefuse,
			"the environment is being moved to " + addrB + ": finish that move or run kedgr migrate --abort"},
		"row 5: moved to another server": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrC}, migrateRefuse,
			"the environment moved to " + addrB + ": select that server to finish the move"},
		"row 6: the selected server holds another move's copy": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: arrivedB,
			TargetLive: with(targetRow("arrived", otherAttempt), func(h *api.HandoffStatus) {})}, migrateRefuse, "the selected server does not hold this move's copy"},
		"row 6: the selected server holds no live copy": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: parkedB}, migrateRefuse,
			"the selected server does not hold this move's copy"},
		"row 6: another move between the same servers": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: with(targetRow("parked", moveAttempt), func(h *api.HandoffStatus) { h.From = addrC })}, migrateRefuse,
			"the selected server does not hold this move's copy"},
		"row 6: another move to another server": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: with(targetRow("parked", moveAttempt), func(h *api.HandoffStatus) { h.To = addrC })}, migrateRefuse,
			"the selected server does not hold this move's copy"},
		"a parked copy on the configured agent": {migrationView{Configured: api.HandoffStatus{Phase: "parked", Side: "target", Attempt: otherAttempt, From: addrC,
			To: addrA}, ConfiguredAddr: addrA, Selected: addrB, Target: empty}, migrateRefuse,
			"the configured server holds a copy that has not taken over yet: finish the move from the old server"},
		"row 7: cleared": {migrationView{Configured: sourceRow("cleared", addrB), ConfiguredAddr: addrA, Selected: addrB}, migrateRefuse,
			"the environment moved to " + addrB + " and this copy was removed"},

		// Table 2.
		"new move: nothing on the target": {migrationView{Configured: api.HandoffStatus{}, ConfiguredAddr: addrA, Selected: addrB, Target: empty}, migratePark, ""},
		"new move after a finished one":   {migrationView{Configured: sealedHere, ConfiguredAddr: addrA, Selected: addrB, Target: empty}, migratePark, ""},
		"new move: a claimed copy of an earlier attempt": {migrationView{Configured: api.HandoffStatus{KeyID: moveKeyID}, ConfiguredAddr: addrA, Selected: addrB,
			Target: targetCopy("parked", "target", otherAttempt, 1, 0)}, migrateDiscardPark, ""},
		"new move: an unclaimed copy of an earlier attempt": {migrationView{Configured: api.HandoffStatus{KeyID: moveKeyID}, ConfiguredAddr: addrA, Selected: addrB,
			Target: targetCopy("parked", "target", otherAttempt, 0, 0)}, migratePark, ""},
		"new move: the target runs the environment": {migrationView{ConfiguredAddr: addrA, Selected: addrB, Target: arrivedB}, migrateRefuse,
			"the target already runs this environment"},
		"new move: the target restores it": {migrationView{ConfiguredAddr: addrA, Selected: addrB, Target: targetCopy("restoring", "source", otherAttempt, 0, 0)}, migrateRefuse,
			"the target already runs this environment"},
		"new move: the target holds state without a move": {migrationView{ConfiguredAddr: addrA, Selected: addrB,
			Target: setup.TargetCopy{Hosted: true, HasState: true}}, migrateRefuse, "the target already runs this environment"},
		"new move: the target hosts it with no state yet": {migrationView{ConfiguredAddr: addrA, Selected: addrB, Target: setup.TargetCopy{Hosted: true}}, migrateRefuse,
			"the target already runs this environment"},
		"new move: the target moves it elsewhere": {migrationView{ConfiguredAddr: addrA, Selected: addrB, Target: targetCopy("stopping", "source", otherAttempt, 0, 0)},
			migrateRefuse, "the target is moving this environment to another server"},
		"new move: the target parked it for another server": {migrationView{ConfiguredAddr: addrA, Selected: addrB,
			Target: targetCopy("parked", "source", otherAttempt, 0, 0)}, migrateRefuse, "the target is moving this environment to another server"},
		"new move: the target holds a moved copy": {migrationView{ConfiguredAddr: addrA, Selected: addrB, Target: targetCopy("moved", "source", otherAttempt, 0, 0)},
			migrateRefuse, "the target holds a copy that moved away earlier: remove it with kedgr migrate --cleanup first"},
		"new move: the target holds a cleared copy": {migrationView{ConfiguredAddr: addrA, Selected: addrB, Target: targetCopy("cleared", "source", otherAttempt, 0, 0)},
			migrateRefuse, "the target holds a copy that moved away earlier: remove it with kedgr migrate --cleanup first"},
		"new move to the configured server itself": {migrationView{ConfiguredAddr: addrA, Selected: addrA, Target: setup.TargetCopy{Hosted: true, HasState: true}},
			migrateRefuse, "the target already runs this environment"},

		// A copy the key step would refuse after the park.
		"new move: an earlier attempt's copy under another key": {migrationView{Configured: rotated, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(earlier, oldKey)}, migrateRefuse, otherKey},
		"new move: a claimed copy under another key": {migrationView{Configured: rotated, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(targetCopy("parked", "target", otherAttempt, 1, 1), oldKey)}, migrateRefuse, otherKey},
		"new move after a finished one: a copy under another key": {migrationView{Configured: rotatedSealedHere, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(earlier, oldKey)}, migrateRefuse, otherKey},
		"new move: a copy under the same key": {migrationView{Configured: rotated, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(earlier, newKey)}, migratePark, ""},
		"new move: a claimed copy under the same key": {migrationView{Configured: rotated, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(targetCopy("parked", "target", otherAttempt, 1, 1), newKey)}, migrateDiscardPark, ""},
		"new move: the target parked it for another server under another key": {migrationView{Configured: rotated, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(targetCopy("parked", "source", otherAttempt, 0, 0), oldKey)}, migrateRefuse, "the target is moving this environment to another server"},
		"new move: no row on the target, another key": {migrationView{Configured: rotated, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(empty, oldKey)}, migratePark, ""},

		// Table 3.
		"stopping, no park running":     {migrationView{Configured: sourceRow("stopping", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: empty}, migratePark, ""},
		"parked, nothing on the target": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: empty}, migrateState, ""},
		"parked, a claimed copy of another attempt": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB,
			Target: targetCopy("parked", "target", otherAttempt, 0, 2)}, migrateDiscardState, ""},
		"parked, an unclaimed copy of another attempt": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB,
			Target: targetCopy("parked", "target", otherAttempt, 0, 0)}, migrateState, ""},
		// The key of a move under way cannot be rotated, so only a new move compares keys.
		"parked, a copy of another attempt under another key": {migrationView{Configured: rotatedParked, ConfiguredAddr: addrA, Selected: addrB,
			Target: sealedWith(earlier, oldKey)}, migrateState, ""},
		"parked, this attempt not hosted": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB,
			Target: func() setup.TargetCopy { c := parkedB; c.Hosted = false; return c }()}, migrateState, ""},
		"parked, this attempt's service inactive": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB,
			Target: func() setup.TargetCopy { c := parkedB; c.ServiceActive = false; return c }(), TargetLive: targetRow("parked", moveAttempt)}, migrateState, ""},
		"parked, this attempt's agent not ready": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: parkedB},
			migrateState, ""},
		"parked, an app not pulled": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: with(targetRow("parked", moveAttempt), func(h *api.HandoffStatus) { h.Apps[0].Pulled = false })}, migratePull, ""},
		"parked, a volume not done": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: with(targetRow("parked", moveAttempt), func(h *api.HandoffStatus) { h.Volumes[0].Status = "importing" })}, migrateVolumes, ""},
		"parked, a volume that does not move": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: with(targetRow("parked", moveAttempt), func(h *api.HandoffStatus) { h.Volumes[0] = api.HandoffVolumeStatus{Name: "shop-p5-cache"} })},
			migrateInventory, ""},
		"parked, all copied": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: targetRow("parked", moveAttempt)}, migrateInventory, ""},
		"parked, the target runs the environment": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB,
			Target: targetCopy("arrived", "target", otherAttempt, 0, 0)}, migrateRefuse, "the target already runs this environment"},
		"parked, the live copy is another move's": {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: with(targetRow("parked", moveAttempt), func(h *api.HandoffStatus) { h.From = addrC })}, migrateRefuse,
			"the selected server does not hold this move's copy"},

		// Table 4.
		"moved, the target parked": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: parkedB,
			TargetLive: targetRow("parked", moveAttempt)}, migrateActivate, ""},
		"moved, an app not started": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: arrivedB,
			TargetLive: targetRow("arrived", moveAttempt)}, migrateStart, ""},
		"moved, every app started": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: arrivedB,
			TargetLive: with(targetRow("arrived", moveAttempt), func(h *api.HandoffStatus) { h.Apps[0].Done = true })}, migrateComplete, ""},
		// A sealed target lists its apps live, not done (A8-1): the stored seal is relayed, never started again.
		"moved, the target sealed": {migrationView{Configured: moved, ConfiguredAddr: addrA, Selected: addrB, Target: arrivedB,
			TargetLive: with(targetRow("arrived", moveAttempt), func(h *api.HandoffStatus) { h.Completed = true })}, migrateComplete, ""},
		"moved, the source holds the completion": {migrationView{Configured: movedCompleted, ConfiguredAddr: addrA, Selected: addrB, Target: arrivedB,
			TargetLive: with(targetRow("arrived", moveAttempt), func(h *api.HandoffStatus) { h.Completed = true })}, migrateConfig, ""},

		// Abort.
		"abort: no move": {migrationView{Abort: true, ConfiguredAddr: addrA, Selected: addrB}, migrateAbortDiscard, ""},
		"abort: a park still stopping": {migrationView{Abort: true, Configured: sourceRow("stopping", addrB), ConfiguredAddr: addrA, ParkRunning: true}, migrateRefuse,
			"the apps are still stopping: run kedgr migrate --abort again when it ends"},
		"abort: stopping":  {migrationView{Abort: true, Configured: sourceRow("stopping", addrB), ConfiguredAddr: addrA}, migrateResume, ""},
		"abort: parked":    {migrationView{Abort: true, Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA}, migrateResume, ""},
		"abort: restoring": {migrationView{Abort: true, Configured: sourceRow("restoring", addrB), ConfiguredAddr: addrA}, migrateRestore, ""},
		"abort: moved": {migrationView{Abort: true, Configured: moved, ConfiguredAddr: addrA}, migrateRefuse,
			"the environment already moved to " + addrB + ": run kedgr migrate again to finish"},
		"abort: cleared": {migrationView{Abort: true, Configured: sourceRow("cleared", addrB), ConfiguredAddr: addrA}, migrateRefuse,
			"the environment already moved to " + addrB + ": run kedgr migrate again to finish"},
		"abort: an arrived copy": {migrationView{Abort: true, Configured: sealedHere, ConfiguredAddr: addrA}, migrateRefuse,
			"the environment already moved here from " + addrC + ": there is no move to abort"},
		"abort: an unsealed arrived copy": {migrationView{Abort: true, Configured: unsealedHere, ConfiguredAddr: addrA}, migrateRefuse,
			"the environment already moved here from " + addrC + ": there is no move to abort"},
	} {
		t.Run(name, func(t *testing.T) {
			step, reason := nextMigrationStep(tc.v)
			if step != tc.step || reason != tc.reason {
				t.Fatalf("nextMigrationStep = %s %q, want %s %q", step, reason, tc.step, tc.reason)
			}
		})
	}
}

// Rows 2, 3 and 7, and row 0, need only the configured agent, so step 1 decides them; rows 1, 4, 5 and 6 need the
// selected server and wait for step 3b (plan-39 R5-5).
func TestMigrationRowsBySource(t *testing.T) {
	for name, tc := range map[string]struct {
		v       migrationView
		decided bool
	}{
		"restoring":                  {migrationView{Configured: sourceRow("restoring", addrB), ConfiguredAddr: addrA}, true},
		"stopping with a park":       {migrationView{Configured: sourceRow("stopping", addrB), ConfiguredAddr: addrA, ParkRunning: true}, true},
		"cleared":                    {migrationView{Configured: sourceRow("cleared", addrB), ConfiguredAddr: addrA}, true},
		"an unsealed arrival":        {migrationView{Configured: api.HandoffStatus{Phase: "arrived", Side: "target", Attempt: otherAttempt, From: addrC, To: addrA}, ConfiguredAddr: addrA}, true},
		"parked for another server":  {migrationView{Configured: sourceRow("parked", addrB), ConfiguredAddr: addrA}, false},
		"moved":                      {migrationView{Configured: sourceRow("moved", addrB), ConfiguredAddr: addrA}, false},
		"no move":                    {migrationView{ConfiguredAddr: addrA}, false},
		"a sealed arrival":           {migrationView{Configured: api.HandoffStatus{Phase: "arrived", Side: "target", Attempt: otherAttempt, From: addrC, To: addrA, Completed: true}, ConfiguredAddr: addrA}, false},
		"stopping with no park":      {migrationView{Configured: sourceRow("stopping", addrB), ConfiguredAddr: addrA}, false},
		"abort of an arrived copy":   {migrationView{Abort: true, Configured: api.HandoffStatus{Phase: "arrived", Side: "target", Attempt: otherAttempt, From: addrC, To: addrA}}, true},
		"abort of a moved source":    {migrationView{Abort: true, Configured: sourceRow("moved", addrB)}, true},
		"abort of a parked source":   {migrationView{Abort: true, Configured: sourceRow("parked", addrB)}, true},
		"abort with no move":         {migrationView{Abort: true}, true},
		"abort of a stopping source": {migrationView{Abort: true, Configured: sourceRow("stopping", addrB), ParkRunning: true}, true},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, decided := sourceMigrationRows(tc.v); decided != tc.decided {
				t.Fatalf("decided = %v, want %v", decided, tc.decided)
			}
		})
	}
}

// The run's discard removes the volumes the selected agent's parked copy records as importing or done, of the attempt the
// discard names, and only on the step that discards before the park. Every other held name is foreign (plan-471 A3).
func TestDiscardedClaims(t *testing.T) {
	live := targetRow("parked", otherAttempt)
	live.Volumes = []api.HandoffVolumeStatus{{Name: "importing", Movable: true, Status: "importing"}, {Name: "done", Movable: true, Status: "done"},
		{Name: "new", Movable: true}, {Name: "purged", Movable: true, Status: "purged"}, {Name: "foreign", Movable: true, Status: "foreign"}}
	view := func(edit func(v *migrationView)) migrationView {
		v := migrationView{Target: targetCopy("parked", "target", otherAttempt, 1, 1), TargetLive: live}
		if edit != nil {
			edit(&v)
		}
		return v
	}
	for _, tc := range []struct {
		name string
		step migrationStep
		v    migrationView
		want map[string]string
	}{
		{"the discarding park", migrateDiscardPark, view(nil), map[string]string{"importing": otherAttempt, "done": otherAttempt}},
		{"a plain park", migratePark, view(nil), nil},
		{"no live row", migrateDiscardPark, view(func(v *migrationView) { v.TargetLive = nil }), nil},
		{"another attempt live", migrateDiscardPark, view(func(v *migrationView) { v.TargetLive = targetRow("parked", moveAttempt) }), nil},
		{"a copy that is not parked", migrateDiscardPark, view(func(v *migrationView) { v.TargetLive = targetRow("arrived", otherAttempt) }), nil},
	} {
		if got := discardedClaims(tc.step, tc.v); !maps.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
			t.Errorf("%s: claims %v, want %v", tc.name, got, tc.want)
		}
	}
}
