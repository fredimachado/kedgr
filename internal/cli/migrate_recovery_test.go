package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
)

var attemptRelations = []attemptRelation{attemptThisRun, attemptUnknownSameRoute, attemptUnknownOtherRoute, attemptOther}

// everyRecoveryObservation is every observation the variants can build.
func everyRecoveryObservation() []recoveryObservation {
	all := []recoveryObservation{readFailed{parkSeen: false}, readFailed{parkSeen: true}, budgetEnded{}, noMove{}, otherRow{}}
	for _, rel := range attemptRelations {
		all = append(all, stoppedSource{attempt: rel, parkRunning: false}, stoppedSource{attempt: rel, parkRunning: true},
			restoringSource{attempt: rel})
	}
	return all
}

// nextRecovery decides every buildable observation, and the table names each one (owner's design B).
func TestNextRecoveryDecidesEveryObservation(t *testing.T) {
	want := map[recoveryObservation]recoveryStep{
		readFailed{parkSeen: false}: refuseUnconfirmed,
		readFailed{parkSeen: true}:  refuseParkRunning,
		budgetEnded{}:               refuseParkRunning,
		noMove{}:                    recoveryNothing,
		otherRow{}:                  refuseRunAgain,

		stoppedSource{attempt: attemptThisRun, parkRunning: true}:           recoveryWait,
		stoppedSource{attempt: attemptUnknownSameRoute, parkRunning: true}:  recoveryWait,
		stoppedSource{attempt: attemptUnknownOtherRoute, parkRunning: true}: recoveryWait,
		stoppedSource{attempt: attemptOther, parkRunning: true}:             recoveryWait,

		stoppedSource{attempt: attemptThisRun}:           recoveryResume,
		stoppedSource{attempt: attemptUnknownSameRoute}:  recoveryResume,
		stoppedSource{attempt: attemptUnknownOtherRoute}: refuseNotThisRun,
		stoppedSource{attempt: attemptOther}:             refuseRunAgain,

		restoringSource{attempt: attemptThisRun}:           recoveryRestoring,
		restoringSource{attempt: attemptUnknownSameRoute}:  recoveryRestoring,
		restoringSource{attempt: attemptUnknownOtherRoute}: refuseNotThisRun,
		restoringSource{attempt: attemptOther}:             refuseRunAgain,
	}
	all := everyRecoveryObservation()
	if len(want) != len(all) {
		t.Fatalf("the table names %d observations, the variants build %d", len(want), len(all))
	}
	for _, o := range all {
		step, ok := want[o]
		if !ok {
			t.Fatalf("the table does not name %#v", o)
		}
		if got := nextRecovery(o); got != step {
			t.Errorf("nextRecovery(%#v) = %d, want %d", o, got, step)
		}
	}
	if got := nextRecovery(nil); got != refuseUnconfirmed {
		t.Errorf("nextRecovery(nil) = %d, want %d", got, refuseUnconfirmed)
	}
}

// strangeObservation is an observation no variant of migrate_recovery.go builds.
type strangeObservation struct{}

func (strangeObservation) recoveryObservation() {}

// A value outside the closed sets never resumes: an unknown attempt relation, an observation variant nextRecovery does not
// list, and a step actOnRecovery does not list are refused as unconfirmed, and actOnRecovery sends nothing for them
// (review BC-F4).
func TestRecoveryNeverResumesAnUnknownValue(t *testing.T) {
	for _, rel := range []attemptRelation{attemptOther + 1, -1, 99} {
		for _, o := range []recoveryObservation{stoppedSource{attempt: rel}, stoppedSource{attempt: rel, parkRunning: true}, restoringSource{attempt: rel}} {
			if got := nextRecovery(o); got != refuseUnconfirmed {
				t.Errorf("nextRecovery(%#v) = %d, want %d", o, got, refuseUnconfirmed)
			}
		}
	}
	if got := nextRecovery(strangeObservation{}); got != refuseUnconfirmed {
		t.Errorf("nextRecovery(strangeObservation) = %d, want %d", got, refuseUnconfirmed)
	}
	for _, step := range []recoveryStep{recoveryWait, refuseNotThisRun + 1, -1, 99} {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			h := newMoveHarness(t)
			start, c := 0, api.HandoffStatus{}
			h.src.locked(func() {
				r := &h.src.row
				r.Phase, r.Side, r.Attempt = "parked", "source", "00000000000000a1"
				start, c = len(h.src.calls), *r
			})
			m := h.newRun(false, false)
			m.stoppedAt = "park"
			m.actOnRecovery(t.Context(), step, c)
			if calls := h.src.requests()[start:]; len(calls) != 0 {
				t.Fatalf("step %d sent %q", step, calls)
			}
			if want := []string{"stopped at: restore; " + migrateRecoveryUnconfirmed}; !slices.Equal(m.lines, want) {
				t.Fatalf("step %d printed %q, want %q", step, m.lines, want)
			}
		})
	}
}

// The step decides the request: recoveryResume sends resume and then restores, recoveryRestoring goes straight to the
// restore, whatever phase the observation passed along says (review BC-F5).
func TestRecoveryStepDecidesTheResume(t *testing.T) {
	const attempt = "00000000000000a1"
	for _, tc := range []struct {
		step      recoveryStep
		row, seen string // the source's phase, and the phase passed to actOnRecovery
	}{
		{recoveryResume, "parked", "parked"},
		{recoveryResume, "parked", "restoring"},
		{recoveryRestoring, "restoring", "restoring"},
		{recoveryRestoring, "restoring", "parked"},
	} {
		t.Run(fmt.Sprintf("%d seen %s", tc.step, tc.seen), func(t *testing.T) {
			h := newMoveHarness(t)
			start, c := 0, api.HandoffStatus{}
			h.src.locked(func() {
				r := &h.src.row
				r.Phase, r.Side, r.Attempt = tc.row, "source", attempt
				start, c = len(h.src.calls), *r
			})
			c.Phase = tc.seen
			m := h.newRun(false, false)
			m.stoppedAt = "park"
			m.actOnRecovery(t.Context(), tc.step, c)
			if !slices.Equal(m.lines, []string{migrateRestored}) {
				t.Fatalf("lines %q", m.lines)
			}
			calls := h.src.requests()[start:]
			resumes := 0
			for _, call := range calls {
				if call == "POST handoff/resume" {
					resumes++
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.step == recoveryResume]; resumes != want || want == 1 && calls[0] != "POST handoff/resume" {
				t.Fatalf("requests %q: %d resumes, want %d first", calls, resumes, want)
			}
			// The shared restore reads the source, then starts or marks each app.
			if len(calls) < resumes+2 || calls[resumes] != "GET handoff" || !strings.HasPrefix(calls[resumes+1], "POST handoff/apps/") {
				t.Fatalf("requests %q: the restore did not follow", calls)
			}
		})
	}
}

// Only a source that reported restoring may be said to be restoring: a resume whose request failed says only that the
// source may not have received it (#465).
func TestOnlyARestoringSourceSaysRestoring(t *testing.T) {
	for step := recoveryWait + 1; step <= refuseNotThisRun; step++ {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.locked(func() { h.src.down = true }) // a resume or a restore fails at once
			m := h.newRun(false, false)
			m.stoppedAt = "park"
			m.actOnRecovery(t.Context(), step, m.c)
			restoring := slices.Contains(m.lines, "stopped at: restore; "+migrateRestoreFailed)
			resume := slices.Contains(m.lines, "stopped at: resume; "+migrateResumeFailed)
			if restoring != (step == recoveryRestoring) || resume != (step == recoveryResume) {
				t.Fatalf("step %d printed %q", step, m.lines)
			}
		})
	}
}

// restore acts on what the source holds: no move is already restored, a restoring source of this attempt goes on restoring
// without a resume, and a parked target is not the source's move to restore (owner's design B; the mutants that read
// these rows as other rows survived the interrupt tables).
func TestRestoreActsOnWhatTheSourceHolds(t *testing.T) {
	const attempt = "00000000000000a1"
	for _, tc := range []struct {
		name        string
		phase, side string
		lines       []string
		requests    []string
	}{
		{"no move", "", "", []string{migrateRestored}, []string{"GET handoff"}},
		{"a restoring source", "restoring", "source", []string{migrateRestored}, nil},
		{"a parked target", "parked", "target", []string{"stopped at: park; " + migrateRunAgain}, []string{"GET handoff"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			start := 0
			h.src.locked(func() {
				r := &h.src.row
				r.Phase, r.Side, r.Attempt = tc.phase, tc.side, attempt
				if tc.phase == "" {
					r.Attempt = ""
				}
				start = len(h.src.calls)
			})
			m := h.newRun(false, false)
			m.stoppedAt = "park"
			m.restore(t.Context(), attempt)
			if !slices.Equal(m.lines, tc.lines) {
				t.Fatalf("lines %q, want %q", m.lines, tc.lines)
			}
			calls := h.src.requests()[start:]
			if slices.Contains(calls, "POST handoff/resume") || slices.Contains(calls, "GET lock") {
				t.Fatalf("requests %q: recovery read the lock or sent a resume", calls)
			}
			if tc.requests != nil && !slices.Equal(calls, tc.requests) {
				t.Fatalf("requests %q, want %q", calls, tc.requests)
			}
		})
	}
}

// Recovery says the environment runs on the old server again only when that server's answer shows no move. An answer
// without a phase that the agent cannot write confirms nothing, and nothing is sent (#499).
func TestRestoreReadsNoMoveOnlyFromAWholeAnswer(t *testing.T) {
	for name, field := range map[string]string{
		"an attempt":      `"attempt":"` + moveAttempt + `"`,
		"an app's target": `"apps":[{"name":"api","release":3,"target":4}]`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.statusBody = `{` + field + `,"key_id":"c42f09266aabacab","caller":{"scope":"admin"}}`
			m := h.newRun(false, false)
			m.stoppedAt = "park"
			m.restore(t.Context(), moveAttempt)
			if want := []string{"stopped at: restore; " + migrateRecoveryUnconfirmed}; !slices.Equal(m.lines, want) || len(posts(h.src)) != 0 {
				t.Fatalf("lines %q, want %q; requests %q", m.lines, want, posts(h.src))
			}
		})
	}
}
