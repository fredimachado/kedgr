package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
)

// startingRow is a move's row that starts apps: an arrived target or a restoring source.
func startingRow(phase, side string, apps ...api.HandoffAppStatus) api.HandoffStatus {
	return api.HandoffStatus{Phase: phase, Side: side, Attempt: moveAttempt, From: addrA, To: addrB, Apps: apps}
}

func counter() func() (string, error) {
	n := 0
	return func() (string, error) { n++; return fmt.Sprintf("req%02d", n), nil }
}

// appCalls are the app routes f received, in order, each "action app".
func appCalls(f *fakeMoveAgent) []string {
	var out []string
	for _, c := range f.requests() {
		if rest, ok := strings.CutPrefix(c, "POST handoff/apps/"); ok {
			app, action, _ := strings.Cut(rest, "/")
			out = append(out, action+" "+app)
		}
	}
	return out
}

// The start loop starts each app that is not done at its target release and marks it done with that operation; an app
// that runs already is confirmed without a start, and a start whose done was lost is marked done with its operation
// (plan-39 slice 8, R5-1, N39-3).
func TestStartLoop(t *testing.T) {
	web := api.HandoffAppStatus{Name: "web", Release: 3, Target: 3}
	db := api.HandoffAppStatus{Name: "db", Release: 5, Target: 5, Compose: true, Stateful: true}
	for _, tc := range []struct {
		name     string
		row      api.HandoffStatus
		edit     func(f *fakeMoveAgent)
		calls    string
		stateful []string
	}{
		{"an arrived target starts every app", startingRow("arrived", "target", db, web), nil,
			"start db,done db,start web,done web", []string{"db"}},
		{"a restore confirms an app park never stopped", startingRow("restoring", "source", db, web),
			func(f *fakeMoveAgent) { f.running["db"] = true }, "done db,start web,done web", nil},
		{"a stateful app confirmed last is not named", startingRow("restoring", "source", web, db),
			func(f *fakeMoveAgent) { f.running["db"] = true }, "start web,done web,done db", nil},
		{"a lost done is reconciled", startingRow("arrived", "target", db, web),
			func(f *fakeMoveAgent) {
				f.running["db"], f.recon["db"] = true, "op7"
				f.ops["op7"] = api.Operation{ID: "op7", App: "db", Kind: "handoff_start", State: "succeeded"}
			}, "done db,start web,done web", []string{"db"}},
		{"a done workload lost before completion starts again", startingRow("arrived", "target", web, func() api.HandoffAppStatus { d := db; d.Done = true; return d }()),
			nil, "start web,done web,reset db,start db,done db", []string{"db"}},
		{"every app done when the loop starts", startingRow("arrived", "target", func() api.HandoffAppStatus { d := db; d.Done, d.Restarted = true, true; return d }()),
			func(f *fakeMoveAgent) { f.running["db"] = true }, "", []string{"db"}},
		{"a done app on a restoring source is not reset", startingRow("restoring", "source", func() api.HandoffAppStatus { d := db; d.Done = true; return d }(), web),
			nil, "start web,done web", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeMoveAgent(t, tc.row)
			if tc.edit != nil {
				tc.edit(f)
			}
			stateful, err := startApps(context.Background(), f.agent(), moveAttempt, counter())
			if err != nil {
				t.Fatalf("startApps: %v", err)
			}
			if got := strings.Join(appCalls(f), ","); got != tc.calls {
				t.Fatalf("calls = %s\nwant    %s", got, tc.calls)
			}
			if !slices.Equal(stateful, tc.stateful) {
				t.Fatalf("stateful = %q, want %q", stateful, tc.stateful)
			}
		})
	}
}

// The stateful list is read from the agent just before the last done, which on a source deletes the row: a stateful app
// restarted earlier, or by a reconciled start, is named; the CLI keeps no list of its own (plan-39 R6-2).
func TestStartLoopReadsStatefulBeforeLastDone(t *testing.T) {
	db := api.HandoffAppStatus{Name: "db", Release: 5, Target: 5, Compose: true, Stateful: true, Done: true, Restarted: true}
	web := api.HandoffAppStatus{Name: "web", Release: 3, Target: 3}
	f := newFakeMoveAgent(t, startingRow("restoring", "source", db, web))
	stateful, err := startApps(context.Background(), f.agent(), moveAttempt, counter())
	if err != nil || !slices.Equal(stateful, []string{"db"}) {
		t.Fatalf("startApps = %q, %v", stateful, err)
	}
	if f.row.Phase != "" {
		t.Fatalf("the restore did not end: %+v", f.row)
	}
	reqs := f.requests()
	last := slices.Index(reqs, "POST handoff/apps/web/done")
	if last < 1 || reqs[last-1] != "GET handoff" {
		t.Fatalf("requests = %q: want GET handoff just before the last done", reqs)
	}
}

// A start that fails stops the loop before its done; a start whose answer is lost is sent again with the same request id,
// so the agent admits it once (plan-39 A8-11).
func TestStartLoopFailures(t *testing.T) {
	web := api.HandoffAppStatus{Name: "web", Release: 3, Target: 3}
	t.Run("failed start", func(t *testing.T) {
		f := newFakeMoveAgent(t, startingRow("arrived", "target", web))
		f.failStart["web"] = true
		if _, err := startApps(context.Background(), f.agent(), moveAttempt, counter()); !errors.Is(err, errOperationFailed) {
			t.Fatalf("startApps = %v", err)
		}
		if got := strings.Join(appCalls(f), ","); got != "start web" {
			t.Fatalf("calls = %s", got)
		}
	})
	t.Run("lost start answer", func(t *testing.T) {
		f := newFakeMoveAgent(t, startingRow("arrived", "target", web))
		f.drop, f.dropAfter = "POST handoff/apps/web/start", true
		if _, err := startApps(context.Background(), f.agent(), moveAttempt, counter()); err != nil {
			t.Fatalf("startApps = %v", err)
		}
		if got := strings.Join(appCalls(f), ","); got != "start web,start web,done web" || len(f.ops) != 1 {
			t.Fatalf("calls = %s, %d operations", got, len(f.ops))
		}
	})
}

func TestStartLoopStopsOnRunningImageResetRefusal(t *testing.T) {
	web := api.HandoffAppStatus{Name: "web", Release: 3, Target: 3, Done: true, Restarted: true}
	f := newFakeMoveAgent(t, startingRow("arrived", "target", web))
	f.refuseRunningReset = map[string]bool{"web": true}
	calls := 0
	_, err := startApps(context.Background(), f.agent(), moveAttempt, func() (string, error) { calls++; return "must-not-start", nil })
	if !refusedWith(err, 409) || !strings.Contains(err.Error(), "the app is running") {
		t.Errorf("startApps=%v, want 409 the app is running", err)
	}
	if got := f.requests(); !slices.Equal(got, []string{"GET handoff", "POST handoff/apps/web/reset"}) {
		t.Errorf("requests=%v, want GET handoff then reset only", got)
	}
	if calls != 0 {
		t.Errorf("newID calls=%d, want 0", calls)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.ops) != 0 {
		t.Errorf("operations=%d, want 0", len(f.ops))
	}
	if len(f.row.Apps) != 1 || !f.row.Apps[0].Done || !f.row.Apps[0].Restarted {
		t.Errorf("apps=%+v, want done/restarted web preserved", f.row.Apps)
	}
}
