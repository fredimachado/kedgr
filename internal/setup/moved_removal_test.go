package setup

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// handoffLineOf is the line kedgr agent handoff-state prints for a row of phase and side.
func handoffLineOf(t *testing.T, phase state.HandoffPhase, side state.HandoffSide) []byte {
	t.Helper()
	p := state.HandoffProbe{KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}
	if phase != "" {
		p.HasRow, p.Handoff = true, state.Handoff{Phase: phase, Side: side, Attempt: movedAttempt}
	}
	line, err := EncodeHandoffState(p)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// testMoved is the cleanup the moved removal tests run: the attempt and listen address of their fixture.
var testMoved = MovedCopy{Kind: ClearedCopy, Attempt: movedAttempt, Listen: "127.0.0.1:7710", Kept: []string{}}

func runRemovalSteps(r *removalRunner, opts Options, steps []Step) ([]StepResult, bool) {
	var got []StepResult
	s := &Session{R: r, Opts: opts}
	ok := Run(context.Background(), s, steps, func(res StepResult) { got = append(got, res) })
	return got, ok
}

// A moved copy's removal ends with finish instead of cli_config: by then the local CLI entry for the environment names
// the new server, so the removal keeps it and only clears its record (plan-39 slice 7).
func TestMovedRemovalKeepsLocalEntry(t *testing.T) {
	r, opts := newRemovalRunner(t)
	opts.Local = true // the entry's URL is this server's listen address, so cli_config would remove it
	r.handoffLine = handoffLineOf(t, state.HandoffCleared, state.HandoffSource)
	local, err := os.ReadFile(opts.CLIConfig)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := runRemovalSteps(r, opts, MovedRemovalSteps(testMoved))
	if !ok {
		t.Fatalf("moved removal failed: %s", statuses(got))
	}
	if want := "connect=ok check=ok config=changed service=changed state=changed directories=skipped network=changed finish=changed"; statuses(got) != want {
		t.Fatalf("statuses = %s\nwant       %s", statuses(got), want)
	}
	after, err := os.ReadFile(opts.CLIConfig)
	if err != nil || !bytes.Equal(after, local) {
		t.Fatalf("the local CLI entry changed: %q, %v", after, err)
	}
	if r.record != nil {
		t.Fatal("the removal record was not cleared")
	}
	r.checkMutations("record:pending,stage,probe,swap,restart,record:confirmed,state,network,clear")

	// The same fixture's ordinary removal does remove the entry, so keeping it above is the moved removal's doing.
	r, opts = newRemovalRunner(t)
	opts.Local = true
	if got, ok := runRemovalSteps(r, opts, RemovalSteps(true)); !ok || stepOf(t, got, "cli_config").Status != StatusChanged {
		t.Fatalf("ordinary removal: %s", statuses(got))
	}
}

// A moved removal that starts on a hosted environment needs the copy cleared by a finished move: a copy that never moved,
// or one whose move has not finished, is refused before anything changes. A removal resumed from its record is not asked
// again (plan-39 §10 A9-4, N39-1). has-applied-apps answers moving while the move is open (state.HandoffClosed), and the
// moved removal gives that answer its own text, not setup --remove's (review S7-F5).
func TestMovedRemovalRequiresClearedCopy(t *testing.T) {
	const notMoved = "alpha/dev on this server has not moved: use kedgr setup --remove"
	const notFinished = "the new server has not finished taking over this environment: run kedgr migrate first"
	for _, tc := range []struct {
		name   string
		phase  state.HandoffPhase
		side   state.HandoffSide
		moving bool // has-applied-apps answers moving, so the handoff state is not read
		want   string
	}{
		{"never moved", "", "", false, notMoved},
		{"stopping", state.HandoffStopping, state.HandoffSource, true, notFinished},
		{"parked", state.HandoffParked, state.HandoffSource, true, notFinished},
		{"moved", state.HandoffMoved, state.HandoffSource, true, notFinished},
		{"restoring", state.HandoffRestoring, state.HandoffSource, false, notMoved},
		{"an arrived target", state.HandoffArrived, state.HandoffTarget, false, notMoved},
		{"a cleared target", state.HandoffCleared, state.HandoffTarget, false, notMoved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, opts := newRemovalRunner(t)
			r.handoffLine = handoffLineOf(t, tc.phase, tc.side)
			probes := 1
			if tc.moving {
				r.appliedAnswer, probes = "moving\n", 0
			}
			got, ok := runRemovalSteps(r, opts, MovedRemovalSteps(testMoved))
			if ok || stepOf(t, got, "check").Detail != tc.want || r.handoffRuns != probes {
				t.Fatalf("moved removal = %s, check %q after %d probes, want %q", statuses(got), stepOf(t, got, "check").Detail, r.handoffRuns, tc.want)
			}
			r.checkMutations("")
		})
	}
	// A copy that never moved and still has apps is not an open move: it gets the not-moved text.
	t.Run("never moved, with apps", func(t *testing.T) {
		r, opts := newRemovalRunner(t)
		r.handoffLine, r.appliedAnswer = handoffLineOf(t, "", ""), "applied\n"
		if got, ok := runRemovalSteps(r, opts, MovedRemovalSteps(testMoved)); ok || stepOf(t, got, "check").Detail != notMoved {
			t.Fatalf("moved removal = %s, check %q", statuses(got), stepOf(t, got, "check").Detail)
		}
		r.checkMutations("")
	})
	t.Run("unreadable state", func(t *testing.T) {
		r, opts := newRemovalRunner(t)
		r.handoffLine = nil
		if got, ok := runRemovalSteps(r, opts, MovedRemovalSteps(testMoved)); ok || stepOf(t, got, "check").Detail != errHandoffState.Error() {
			t.Fatalf("moved removal = %s", statuses(got))
		}
		r.checkMutations("")
	})

	for name, stop := range map[string]string{"after the record": "config", "after activation": "service"} {
		t.Run("resumed "+name, func(t *testing.T) {
			r, opts := newRemovalRunner(t)
			r.handoffLine = handoffLineOf(t, state.HandoffCleared, state.HandoffSource)
			steps := MovedRemovalSteps(testMoved)
			cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == stop })
			if stop == "config" {
				r.stageErr = true // the record is written, the configuration is not staged
			}
			runRemovalSteps(r, opts, steps[:cut+1])
			r.stageErr, r.handoffLine, r.handoffRuns = false, nil, 0
			if got, ok := runRemovalSteps(r, opts, steps); !ok || r.handoffRuns != 0 || r.record != nil {
				t.Fatalf("resume = %s after %d probes, record %q", statuses(got), r.handoffRuns, r.record)
			}
		})
	}
}

// A moved removal starts its record only for the copy the cleanup checked: the attempt that cleared it and the listen
// address agent.json gives. The record keeps both, so a cut removal resumes only as a cleanup; the decoder refuses a
// cleanup part that is null or malformed (review S9-F1, S9-F2).
func TestMovedRemovalRecordsTheCleanup(t *testing.T) {
	const refused = "the copy on this server is not the one cleanup checked: run kedgr migrate --cleanup again"
	for name, moved := range map[string]MovedCopy{
		"no cleanup":             {},
		"another attempt":        {Kind: ClearedCopy, Attempt: "00112233445566aa", Listen: "127.0.0.1:7710", Kept: []string{}},
		"another listen":         {Kind: ClearedCopy, Attempt: movedAttempt, Listen: "127.0.0.1:7711", Kept: []string{}},
		"an unnormalised listen": {Kind: ClearedCopy, Attempt: movedAttempt, Listen: "[::ffff:127.0.0.1]:7710", Kept: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			r, opts := newRemovalRunner(t)
			r.handoffLine = handoffLineOf(t, state.HandoffCleared, state.HandoffSource)
			var got []StepResult
			Run(context.Background(), &Session{R: r, Opts: opts}, MovedRemovalSteps(moved), func(res StepResult) { got = append(got, res) })
			if c := stepOf(t, got, "check"); c.Status != StatusFailed || c.Detail != refused {
				t.Fatalf("check = %+v, want %q", c, refused)
			}
			r.checkMutations("")
		})
	}

	r, opts := newRemovalRunner(t)
	r.handoffLine = handoffLineOf(t, state.HandoffCleared, state.HandoffSource)
	steps := MovedRemovalSteps(testMoved)
	cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == "check" })
	if got, ok := runRemovalSteps(r, opts, steps[:cut+1]); !ok {
		t.Fatalf("check: %s", statuses(got))
	}
	var rec removal
	if err := decodeRemovalRecord(r.record, &rec); err != nil {
		t.Fatalf("record %s: %v", r.record, err)
	}
	if o, ok := rec.Origin.(cleanupRemoval); !ok || o.moved.Attempt != movedAttempt || o.moved.Listen != "127.0.0.1:7710" || o.moved.Kept == nil {
		t.Fatalf("record %s: origin %#v", r.record, rec.Origin)
	}
	// The record parses once into its kind: an unknown kind, or a cleanup key missing, null or malformed, is refused.
	for name, edit := range map[string]func(string) string{
		"unknown kind":    func(s string) string { return strings.Replace(s, `"Kind":"moved"`, `"Kind":"other"`, 1) },
		"kind not string": func(s string) string { return strings.Replace(s, `"Kind":"moved"`, `"Kind":1`, 1) },
		"no attempt":      func(s string) string { return strings.Replace(s, `"Attempt":"`+movedAttempt+`",`, "", 1) },
		"no listen":       func(s string) string { return strings.Replace(s, `"Listen":"127.0.0.1:7710",`, "", 1) },
		"no kept":         func(s string) string { return strings.Replace(s, `"Kept":[],`, "", 1) },
		"no kind":         func(s string) string { return strings.Replace(s, `"Kind":"moved",`, "", 1) },
		"no activated":    func(s string) string { return strings.Replace(s, `"Activated":false,`, "", 1) },
		"null kept":       func(s string) string { return strings.Replace(s, `"Kept":[]`, `"Kept":null`, 1) },
		"bad kept":        func(s string) string { return strings.Replace(s, `"Kept":[]`, `"Kept":["a b"]`, 1) },
		"bad attempt":     func(s string) string { return strings.Replace(s, `"Attempt":"`+movedAttempt, `"Attempt":"zz`, 1) },
		"bad listen": func(s string) string {
			return strings.Replace(s, `"Listen":"127.0.0.1:7710"`, `"Listen":"0.0.0.0:7710"`, 1)
		},
		"mapped listen": func(s string) string {
			return strings.Replace(s, `"Listen":"127.0.0.1:7710"`, `"Listen":"[::ffff:127.0.0.1]:7710"`, 1)
		},
		"an archive": func(s string) string {
			return strings.Replace(s, `"Archive":""`, `"Archive":"`+rec.StateDir+`.removed-20261128T020000Z"`, 1)
		},
	} {
		edited := edit(string(r.record))
		if edited == string(r.record) {
			t.Fatalf("%s: the edit changed nothing in %s", name, r.record)
		}
		if err := decodeRemovalRecord([]byte(edited), &removal{}); err == nil || err.Error() != "invalid removal record" {
			t.Errorf("%s: decoded, %v", name, err)
		}
	}
	// An ordinary removal's record keeps the shape earlier releases wrote: no cleanup key.
	r, opts = newRemovalRunner(t)
	r.stageErr = true
	runRemovalSteps(r, opts, RemovalSteps(true))
	for _, key := range []string{`"Kind"`, `"Attempt"`, `"Listen"`, `"Kept"`} {
		if strings.Contains(string(r.record), key) {
			t.Fatalf("an ordinary record has %s: %s", key, r.record)
		}
	}
	if err := decodeRemovalRecord(r.record, &rec); err != nil {
		t.Fatal(err)
	}
	if _, ok := rec.Origin.(ordinaryRemoval); !ok {
		t.Fatalf("origin %#v", rec.Origin)
	}
}

// A moved removal resumed from its record refuses, before any change, a server whose agent.json now gives another listen
// address than the one the cleanup recorded: that address is the cleanup's identity (review S9-F2 r2).
func TestMovedRemovalResumeRefusesAChangedListen(t *testing.T) {
	r, opts := newRemovalRunner(t)
	r.handoffLine = handoffLineOf(t, state.HandoffCleared, state.HandoffSource)
	steps := MovedRemovalSteps(testMoved)
	cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == "check" })
	if got, ok := runRemovalSteps(r, opts, steps[:cut+1]); !ok {
		t.Fatalf("check: %s", statuses(got))
	}
	edited := bytes.Replace(r.live, []byte(`"listen":"127.0.0.1:7710"`), []byte(`"listen":"127.0.0.1:7711"`), 1)
	if bytes.Equal(edited, r.live) {
		t.Fatalf("the listen address is not in %s", r.live)
	}
	r.live = edited
	before := slices.Clone(r.mutations)
	got, ok := runRemovalSteps(r, opts, steps)
	if ok || stepOf(t, got, "check").Detail != ErrListenChanged.Error() {
		t.Fatalf("resumed removal = %s, check %q", statuses(got), stepOf(t, got, "check").Detail)
	}
	r.checkMutations(strings.Join(before, ","))
}

// A moved removal resumed from its record keeps the cleanup the record holds, even when it is run with another one and the
// configuration changed so the record is written again; kedgr setup --remove refuses that record before any change
// (review S9-F1; the mutants that took the fresh origin or let setup --remove go on survived the cleanup tests).
func TestMovedRemovalResumeKeepsTheRecordedCleanup(t *testing.T) {
	r, opts := newRemovalRunner(t)
	r.handoffLine = handoffLineOf(t, state.HandoffCleared, state.HandoffSource)
	steps := MovedRemovalSteps(testMoved)
	cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == "check" })
	if got, ok := runRemovalSteps(r, opts, steps[:cut+1]); !ok {
		t.Fatalf("check: %s", statuses(got))
	}
	before := slices.Clone(r.mutations)
	got, ok := runRemovalSteps(r, opts, RemovalSteps(true))
	if ok || stepOf(t, got, "check").Detail != CleanupRemovalPending(scope.ID{Project: "alpha", Environment: "dev"}).Error() {
		t.Fatalf("setup --remove = %s, check %q", statuses(got), stepOf(t, got, "check").Detail)
	}
	r.checkMutations(strings.Join(before, ","))

	r.live = append(bytes.Clone(r.live), '\n') // the record is written again for the changed configuration
	other := MovedCopy{Kind: ClearedCopy, Attempt: testMoved.Attempt, Listen: testMoved.Listen, Kept: []string{"other"}}
	resumed := MovedRemovalSteps(other)
	if got, ok := runRemovalSteps(r, opts, resumed[:cut+1]); !ok {
		t.Fatalf("resumed check: %s", statuses(got))
	}
	var rec removal
	if err := decodeRemovalRecord(r.record, &rec); err != nil {
		t.Fatalf("record %s: %v", r.record, err)
	}
	if o, ok := rec.Origin.(cleanupRemoval); !ok || len(o.moved.Kept) != 0 {
		t.Fatalf("the resumed removal recorded %#v, want the recorded cleanup", rec.Origin)
	}
}

// A moved removal refuses a removal record kedgr setup --remove wrote, before any change, even when the copy was since
// cleared by a move: only setup --remove finishes its own removal (review S9-F1).
func TestMovedRemovalRefusesAnOrdinaryRecord(t *testing.T) {
	r, opts := newRemovalRunner(t)
	r.stageErr = true // the ordinary removal's record is written, the configuration is not staged
	if _, ok := runRemovalSteps(r, opts, RemovalSteps(true)); ok {
		t.Fatal("the cut removal finished")
	}
	r.stageErr = false
	r.handoffLine = handoffLineOf(t, state.HandoffCleared, state.HandoffSource)
	before := slices.Clone(r.mutations)
	got, ok := runRemovalSteps(r, opts, MovedRemovalSteps(testMoved))
	const want = "an unfinished kedgr setup --remove of alpha/dev is recorded on this server: finish it with kedgr setup --remove"
	if ok || stepOf(t, got, "check").Detail != want {
		t.Fatalf("moved removal = %s, check %q", statuses(got), stepOf(t, got, "check").Detail)
	}
	r.checkMutations(strings.Join(before, ","))
}

// testParked is the cleanup of a parked target copy, which keeps no volume.
var testParked = MovedCopy{Kind: ParkedTargetCopy, Attempt: movedAttempt, Listen: "127.0.0.1:7710", Kept: []string{}}

// handoffLineOfAttempt is handoffLineOf for a row of another attempt.
func handoffLineOfAttempt(t *testing.T, phase state.HandoffPhase, side state.HandoffSide, attempt string) []byte {
	t.Helper()
	p := state.HandoffProbe{HasRow: true, Handoff: state.Handoff{Phase: phase, Side: side, Attempt: attempt}, KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}
	line, err := EncodeHandoffState(p)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// The new server's stopped copy of a move its source gave up is removed like a cleared one: the record names its kind,
// and the local entry, which names the old server again, is kept (plan-472 slice 1).
func TestMovedRemovalOfAParkedTargetCopy(t *testing.T) {
	r, opts := newRemovalRunner(t)
	opts.Local = true
	r.handoffLine = handoffLineOf(t, state.HandoffParked, state.HandoffTarget)
	local, err := os.ReadFile(opts.CLIConfig)
	if err != nil {
		t.Fatal(err)
	}
	steps := MovedRemovalSteps(testParked)
	var preview []StepResult
	if !Run(context.Background(), &Session{R: r, Opts: opts, DryRun: true}, steps, func(res StepResult) { preview = append(preview, res) }) {
		t.Fatalf("preview: %s", statuses(preview))
	}
	r.checkMutations("")
	cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == "check" })
	if got, ok := runRemovalSteps(r, opts, steps[:cut+1]); !ok {
		t.Fatalf("check: %s", statuses(got))
	}
	if !strings.Contains(string(r.record), `"Kind":"parked-target"`) {
		t.Fatalf("record %s", r.record)
	}
	if got, ok := runRemovalSteps(r, opts, steps); !ok {
		t.Fatalf("moved removal failed: %s", statuses(got))
	}
	r.checkMutations("record:pending,stage,probe,swap,restart,record:confirmed,state,network,clear")
	after, err := os.ReadFile(opts.CLIConfig)
	if err != nil || !bytes.Equal(after, local) || r.record != nil {
		t.Fatalf("the local CLI entry changed (%v) or the record stayed: %s", err, r.record)
	}
}

// A cleanup removes only the kind of copy it checked: a parked target's cleanup refuses a cleared source, and a cleared
// source's cleanup refuses a parked target, before anything changes (plan-472 slice 1).
func TestMovedRemovalRefusesTheOtherKind(t *testing.T) {
	const notChecked = "the copy on this server is not the one cleanup checked: run kedgr migrate --cleanup again"
	const notMoved = "alpha/dev on this server has not moved: use kedgr setup --remove"
	for _, tc := range []struct {
		name  string
		moved MovedCopy
		phase state.HandoffPhase
		side  state.HandoffSide
		want  string
	}{
		{"a parked cleanup of a cleared source", testParked, state.HandoffCleared, state.HandoffSource, notChecked},
		{"a cleared cleanup of a parked target", testMoved, state.HandoffParked, state.HandoffTarget, notMoved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, opts := newRemovalRunner(t)
			r.handoffLine = handoffLineOf(t, tc.phase, tc.side)
			if got, ok := runRemovalSteps(r, opts, MovedRemovalSteps(tc.moved)); ok || stepOf(t, got, "check").Detail != tc.want {
				t.Fatalf("moved removal = %s, check %q, want %q", statuses(got), stepOf(t, got, "check").Detail, tc.want)
			}
			r.checkMutations("")

			d := newDecomServer(t)
			d.handoff.Handoff.Phase, d.handoff.Handoff.Side = tc.phase, tc.side
			if _, step, detail := runDecommissionOf(d, false, tc.moved); step != "check" || detail != tc.want {
				t.Fatalf("decommission = %s %q, want %q", step, detail, tc.want)
			}
			d.checkMutations("")
		})
	}
}

// Every resume of a parked copy's removal checks, while state.db is still at the recorded path, that it is the parked
// copy of the recorded attempt: a new move's copy installed there since is kept, before or after the configuration swap.
// A removal cut after the state step finishes without reading the state (plan-472 F2).
func TestMovedRemovalResumeKeepsAnotherParkedAttempt(t *testing.T) {
	const refused = "the state at /custom/target/state is no longer the stopped copy this cleanup recorded: keep /etc/kedgr/remove-alpha.dev.json and check the server by hand"
	for _, stop := range []string{"check", "service"} {
		t.Run("cut after "+stop, func(t *testing.T) {
			r, opts := newRemovalRunner(t)
			r.handoffLine = handoffLineOf(t, state.HandoffParked, state.HandoffTarget)
			steps := MovedRemovalSteps(testParked)
			cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == stop })
			if got, ok := runRemovalSteps(r, opts, steps[:cut+1]); !ok {
				t.Fatalf("first run: %s", statuses(got))
			}
			r.handoffLine = handoffLineOfAttempt(t, state.HandoffParked, state.HandoffTarget, earlierAttempt)
			before := slices.Clone(r.mutations)
			if got, ok := runRemovalSteps(r, opts, steps); ok || stepOf(t, got, "check").Detail != refused {
				t.Fatalf("resume = %s, check %q", statuses(got), stepOf(t, got, "check").Detail)
			}
			r.checkMutations(strings.Join(before, ","))
		})
	}
	t.Run("cut after state", func(t *testing.T) {
		r, opts := newRemovalRunner(t)
		r.handoffLine = handoffLineOf(t, state.HandoffParked, state.HandoffTarget)
		steps := MovedRemovalSteps(testParked)
		cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == "state" })
		if got, ok := runRemovalSteps(r, opts, steps[:cut+1]); !ok {
			t.Fatalf("first run: %s", statuses(got))
		}
		r.handoffLine, r.handoffRuns = nil, 0
		if got, ok := runRemovalSteps(r, opts, steps); !ok || r.handoffRuns != 0 || r.record != nil {
			t.Fatalf("resume = %s after %d probes, record %s", statuses(got), r.handoffRuns, r.record)
		}
		r.checkMutations("record:pending,stage,probe,swap,restart,record:confirmed,state,network,clear")
	})
}

// Both cleanup records name the copy's kind and parse it once: an unknown kind, or a parked copy that claims kept
// volumes, is refused. A removal record of rc.1 has the cleared kind's value, and a decommission record of rc.1 has no
// kind at all, which reads as the cleared kind (plan-472 D2).
func TestCleanupRecordKinds(t *testing.T) {
	removalRecord := func(t *testing.T, moved MovedCopy, phase state.HandoffPhase, side state.HandoffSide) string {
		t.Helper()
		r, opts := newRemovalRunner(t)
		r.handoffLine = handoffLineOf(t, phase, side)
		steps := MovedRemovalSteps(moved)
		cut := slices.IndexFunc(steps, func(s Step) bool { return s.Name == "check" })
		if got, ok := runRemovalSteps(r, opts, steps[:cut+1]); !ok {
			t.Fatalf("check: %s", statuses(got))
		}
		return string(r.record)
	}
	decommissionRecord := func(t *testing.T, moved MovedCopy, phase state.HandoffPhase, side state.HandoffSide) string {
		t.Helper()
		d := newDecomServer(t)
		d.handoff.Handoff.Phase, d.handoff.Handoff.Side = phase, side
		d.fail = "# stop agent service"
		if _, step, detail := runDecommissionOf(d, false, moved); step != "service" {
			t.Fatalf("decommission = %s %q", step, detail)
		}
		return string(d.record)
	}
	decodeRemoval := func(raw string) (CopyKind, error) {
		var rec removal
		if err := decodeRemovalRecord([]byte(raw), &rec); err != nil {
			return "", err
		}
		return rec.Origin.(cleanupRemoval).moved.Kind, nil
	}
	decodeDecommission := func(raw string) (CopyKind, error) {
		rec, err := decodeDecommissionRecord([]byte(raw))
		return rec.moved().Kind, err
	}
	for _, tc := range []struct {
		moved       MovedCopy
		phase       state.HandoffPhase
		side        state.HandoffSide
		removalKind string // the removal record's Kind value
	}{
		{testMoved, state.HandoffCleared, state.HandoffSource, `"Kind":"moved"`},
		{testParked, state.HandoffParked, state.HandoffTarget, `"Kind":"parked-target"`},
	} {
		t.Run(string(tc.moved.Kind), func(t *testing.T) {
			for name, rec := range map[string]struct {
				raw    string
				decode func(string) (CopyKind, error)
			}{
				"removal":      {removalRecord(t, tc.moved, tc.phase, tc.side), decodeRemoval},
				"decommission": {decommissionRecord(t, tc.moved, tc.phase, tc.side), decodeDecommission},
			} {
				if kind, err := rec.decode(rec.raw); err != nil || kind != tc.moved.Kind || !strings.Contains(rec.raw, tc.removalKind) {
					t.Fatalf("%s record %s: kind %q, %v", name, rec.raw, kind, err)
				}
				for edit, bad := range map[string]string{
					"unknown kind":         strings.Replace(rec.raw, tc.removalKind, `"Kind":"other"`, 1),
					"empty kind":           strings.Replace(rec.raw, tc.removalKind, `"Kind":""`, 1),
					"no kind, another key": strings.Replace(rec.raw, tc.removalKind, `"Other":"moved"`, 1),
				} {
					if _, err := rec.decode(bad); err == nil {
						t.Errorf("%s record, %s: decoded %s", name, edit, bad)
					}
				}
				kept := strings.Replace(rec.raw, `"Kept":[]`, `"Kept":["alpha-dev-cache"]`, 1)
				if kept == rec.raw {
					t.Fatalf("%s record has no empty Kept: %s", name, rec.raw)
				}
				if _, err := rec.decode(kept); (err == nil) != (tc.moved.Kind == ClearedCopy) {
					t.Errorf("%s record of %s with a kept volume: %v", name, tc.moved.Kind, err)
				}
			}
		})
	}
	// rc.1 wrote decommission records without Kind: they are cleared copies. Without Kind, another key missing is refused.
	rc1 := strings.Replace(decommissionRecord(t, testMoved, state.HandoffCleared, state.HandoffSource), `"Kind":"moved",`, "", 1)
	if kind, err := decodeDecommission(rc1); err != nil || kind != ClearedCopy {
		t.Fatalf("rc.1 decommission record %s: kind %q, %v", rc1, kind, err)
	}
	if _, err := decodeDecommission(strings.Replace(rc1, `"NextIdentity":null,`, "", 1)); err == nil {
		t.Fatal("an rc.1 decommission record missing a field decoded")
	}
}
