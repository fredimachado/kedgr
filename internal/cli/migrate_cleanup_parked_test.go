package cli

import (
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/setup/setuptest"
	"kedgr/internal/state"
)

// parkedCleanupHarness is kedgr migrate --cleanup against the new server of a move its source gave up: the server's
// state holds the parked target copy, its agent (agent) holds the row with one imported volume, and the local CLI entry
// names the source (src), which holds no move.
type parkedCleanupHarness struct {
	*cleanupHarness
	src *fakeMoveAgent
}

func newParkedCleanupHarness(t *testing.T, last bool) *parkedCleanupHarness {
	t.Helper()
	// The agent's answer when the environment holds no move: a key ID and the admin caller, no row.
	src := newFakeMoveAgent(t, api.HandoffStatus{KeyID: "c42f09266aabacab", Caller: api.HandoffCaller{Scope: "admin"}})
	a := newFakeMoveAgent(t, api.HandoffStatus{})
	a.locked(func() {
		a.row = api.HandoffStatus{Phase: "parked", Side: "target", Attempt: cleanupAttempt, From: src.addr(), To: a.addr(),
			KeyID: "c42f09266aabacab", Caller: api.HandoffCaller{Scope: "admin"},
			Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
	})
	srv := cleanupServer(t, a.addr(), last, state.Handoff{Phase: state.HandoffParked, Side: state.HandoffTarget, Attempt: cleanupAttempt})
	h := &parkedCleanupHarness{cleanupHarnessOn(t, srv, a, "http://"+src.addr()), src}
	// A stopped one-off of shop/dev from before the move: a parked copy never started one, so cleanup keeps it.
	h.srv.Containers = []setuptest.Container{cleanupContainer(1, "hook-a", "exited")}
	seedCleanupDirectories(h.cleanupHarness)
	return h
}

// srcRow makes the source hold a row as the agent writes it: from the source to the new server, with a receipt on a moved
// source and a completion on a cleared one (internal/agent/handoff.go under the handoff table's CHECKs). The fake adds
// since.
func (h *parkedCleanupHarness) srcRow(side, phase, attempt string) {
	h.src.locked(func() {
		r := &h.src.row
		r.Phase, r.Side, r.Attempt, r.From, r.To = phase, side, attempt, h.src.addr(), h.agent.addr()
		r.Receipt, r.Completed = "", false
		switch phase {
		case "moved":
			r.Receipt = "cmVjZWlwdA=="
		case "cleared":
			r.Completed = true
		}
	})
}

// noPosts checks that neither agent was asked to change anything.
func (h *parkedCleanupHarness) noPosts() {
	h.t.Helper()
	if got := append(posts(h.agent), posts(h.src)...); len(got) != 0 {
		h.t.Fatalf("agent requests that change something: %q", got)
	}
}

// claimCleared checks that the new server's agent forgot its claim of the imported volume, as its discard does.
func (h *parkedCleanupHarness) claimCleared() {
	h.t.Helper()
	h.agent.locked(func() {
		if r := h.agent.row; r.Phase != "parked" || len(r.Volumes) != 1 || r.Volumes[0].Status != "" {
			h.t.Fatalf("the new server's row after cleanup: %+v", r)
		}
	})
}

// A parked target copy whose source gave its move up, by holding no move, restoring that move, or holding another one, is
// removed: the volumes the move imported by the agent's discard, before any change over SSH, then the removal or the
// decommission. No one-off container is removed and the source is only read (plan-472 A1, A3, F6).
func TestCleanupRemovesAGivenUpParkedCopy(t *testing.T) {
	sources := map[string]api.HandoffStatus{
		"no move":         {},
		"restoring":       {Phase: "restoring", Side: "source", Attempt: cleanupAttempt},
		"another attempt": {Phase: "parked", Side: "source", Attempt: otherAttempt},
	}
	for _, last := range []bool{false, true} {
		for name, row := range sources {
			t.Run(fmt.Sprintf("last=%v %s", last, name), func(t *testing.T) {
				h := newParkedCleanupHarness(t, last)
				if row.Phase != "" {
					h.srcRow(row.Side, row.Phase, row.Attempt)
				}
				code, r := h.run()
				if code != 0 {
					t.Fatalf("exit %d: %s", code, failure(r))
				}
				var steps []string
				for _, s := range r.Steps {
					steps = append(steps, s.Step)
				}
				if i := slices.Index(steps, "check"); i < 0 || i+1 >= len(steps) || steps[i+1] != "discard" || slices.Contains(steps, "containers") ||
					slices.Contains(steps, "purge") {
					t.Fatalf("steps %q", steps)
				}
				want := "removal record,stage,swap,restart,removal record,state,directories,clear removal record"
				if last {
					want = "decommission record,service,retire,state,directories,clear decommission record"
				}
				if got := strings.Join(h.srv.Mutations, ","); got != want {
					t.Fatalf("mutations %s, want %s", got, want)
				}
				if got := posts(h.agent); !slices.Equal(got, []string{"POST handoff/discard"}) {
					t.Fatalf("new server's agent requests %q", got)
				}
				if got := h.src.requests(); !slices.Equal(got, []string{"GET handoff"}) {
					t.Fatalf("source requests %q", got)
				}
				h.claimCleared()
				h.serverConverged(last)
				if len(h.srv.Containers) != 1 {
					t.Fatalf("containers %+v", h.srv.Containers)
				}
			})
		}
	}
}

// Cleanup removes nothing while it cannot confirm, before any change on either server, that the copy is the parked one
// the state shows and that the server the local entry names, the one the copy came from, gave its move up (plan-472 A2).
func TestCleanupRefusesAParkedCopyItsSourceStillHolds(t *testing.T) {
	type tc struct {
		name string
		edit func(h *parkedCleanupHarness)
		want string
	}
	cases := []tc{
		{"the source is down", func(h *parkedCleanupHarness) { h.src.down = true }, cleanupSourceUnknown},
		{"the entry names another server", func(h *parkedCleanupHarness) { h.entry("http://127.0.0.1:1") }, cleanupNotFromSource},
		// CheckCleanupEntry refuses a host name first, so givenUp never sees an entry without an address.
		{"the entry names a host name", func(h *parkedCleanupHarness) {
			h.entry("http://" + strings.Replace(h.src.addr(), "127.0.0.1", "localhost", 1))
		}, setup.ErrEntryNamesHost.Error()},
		{"the new server's agent holds another attempt", func(h *parkedCleanupHarness) {
			h.agent.locked(func() { h.agent.row.Attempt = otherAttempt })
		}, cleanupCopyUnknown},
		{"the new server's agent is down", func(h *parkedCleanupHarness) { h.agent.down = true }, cleanupCopyUnknown},
	}
	for _, phase := range []string{"stopping", "parked", "moved", "cleared"} {
		cases = append(cases, tc{"the source is " + phase, func(h *parkedCleanupHarness) {
			h.srcRow("source", phase, cleanupAttempt)
		}, cleanupMoveOpen})
	}
	// A server that refuses the token did answer, so its 401 names the token and the entry's variable; any other refusal
	// keeps the text of an answer that confirms nothing.
	for _, status := range []int{401, 403, 409, 503} {
		copyWant, sourceWant := cleanupCopyUnknown, cleanupSourceUnknown
		if status == 401 {
			const rest = " does not accept the token of the local CLI configuration: nothing was removed. For this command only, set CLEANUP_TOKEN " +
				"to an admin token that both servers accept (the variable is read before the credential store), then run kedgr migrate --cleanup again"
			copyWant, sourceWant = "this server"+rest, "the server this copy was moved from"+rest
		}
		refused := map[string]int{"GET handoff": status}
		cases = append(cases,
			tc{fmt.Sprintf("the new server answers %d", status), func(h *parkedCleanupHarness) { h.agent.refused = refused }, copyWant},
			tc{fmt.Sprintf("the source answers %d", status), func(h *parkedCleanupHarness) { h.src.refused = refused }, sourceWant})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newParkedCleanupHarness(t, true)
			c.edit(h)
			code, r := h.run()
			if code != 1 || failure(r) != "check: "+c.want || r.StoppedAt != "check" {
				t.Fatalf("exit %d, failure %q, want check: %q", code, failure(r), c.want)
			}
			h.noPosts()
			if len(h.srv.Mutations) != 0 || len(h.srv.Containers) != 1 {
				t.Fatalf("mutations %q, containers %+v", h.srv.Mutations, h.srv.Containers)
			}
		})
	}
}

// Once the environment moved on from its first server to a third one, the default configuration names that third server and
// cannot confirm the copy a given-up move left on the second. The refusal names the way that does: a second configuration
// file, given with --config, whose entry names the first server (#495).
func TestCleanupConfirmsAParkedCopyThroughASecondConfiguration(t *testing.T) {
	if !strings.Contains(cleanupNotFromSource, "--config") {
		t.Errorf("the refusal names no way forward: %q", cleanupNotFromSource)
	}
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("last=%v", last), func(t *testing.T) {
			h := newParkedCleanupHarness(t, last)
			h.srcRow("source", "moved", otherAttempt)
			h.src.locked(func() { h.src.row.To, h.src.row.Completed = addrC, true })
			h.entry("http://" + addrC)
			t.Setenv(agentclient.ConfigEnv, h.config)
			second := filepath.Join(t.TempDir(), "first-server.json")

			h.config = "" // no --config: the default file
			if code, r := h.run(); code != 1 || failure(r) != "check: "+cleanupNotFromSource {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			h.noPosts()
			if len(h.srv.Mutations) != 0 || len(h.src.requests()) != 0 {
				t.Fatalf("mutations %q, first server's requests %q", h.srv.Mutations, h.src.requests())
			}

			h.config = second
			h.entry("http://" + h.src.addr())
			if code, r := h.run(); code != 0 {
				t.Fatalf("exit %d: %s", code, failure(r))
			}
			if got := h.src.requests(); !slices.Equal(got, []string{"GET handoff"}) {
				t.Fatalf("first server's requests %q", got)
			}
			if got := posts(h.agent); !slices.Equal(got, []string{"POST handoff/discard"}) {
				t.Fatalf("second server's requests %q", got)
			}
			h.claimCleared()
			h.serverConverged(last)
		})
	}
}

// The source's answer is parsed once where it enters: an answer the agent never writes confirms nothing, even one that
// decodes to the zero value of no move (plan-472 F1).
func TestCleanupRefusesAMalformedSourceAnswer(t *testing.T) {
	for name, body := range map[string]string{
		"an empty object":           `{}`,
		"null":                      `null`,
		"a row without the rest":    `{"side":"source","phase":"parked"}`,
		"a malformed attempt":       `{"phase":"parked","side":"source","attempt":"xyz","key_id":"c42f09266aabacab","caller":{"scope":"admin"}}`,
		"an unknown phase":          `{"phase":"paused","side":"source","attempt":"` + cleanupAttempt + `","key_id":"c42f09266aabacab","caller":{"scope":"admin"}}`,
		"an agent caller":           `{"key_id":"c42f09266aabacab","caller":{"scope":"admin","agent":true}}`,
		"no key ID":                 `{"caller":{"scope":"admin"}}`,
		"another caller scope":      `{"key_id":"c42f09266aabacab","caller":{"scope":"deploy"}}`,
		"a no-row answer with from": `{"from":"10.0.0.1:7710","key_id":"c42f09266aabacab","caller":{"scope":"admin"}}`,
		// The agent sets completed, since and receipt only from a row it holds (R472-F1).
		"a completed no-row answer": `{"completed":true,"key_id":"c42f09266aabacab","caller":{"scope":"admin"}}`,
		// The state cannot hold a cleared row without its completion (R472-F7).
		"a cleared source of another attempt, not completed": `{"phase":"cleared","side":"source","attempt":"` + otherAttempt +
			`","from":"10.0.0.1:7710","to":"10.0.0.2:7710","since":"2026-12-09T10:00:00Z","key_id":"c42f09266aabacab","caller":{"scope":"admin"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newParkedCleanupHarness(t, false)
			h.src.statusBody = body
			code, r := h.run()
			if code != 1 || failure(r) != "check: "+cleanupSourceUnknown {
				t.Fatalf("exit %d, failure %q", code, failure(r))
			}
			h.noPosts()
			if len(h.srv.Mutations) != 0 {
				t.Fatalf("mutations %q", h.srv.Mutations)
			}
		})
	}
}

func TestParseSourceMove(t *testing.T) {
	admin := api.HandoffCaller{Scope: "admin"}
	const key = "c42f09266aabacab"
	since := time.Unix(1, 0)
	row := func(side, phase, attempt string) api.HandoffStatus {
		return api.HandoffStatus{Side: side, Phase: phase, Attempt: attempt, From: "10.0.0.1:7710", To: "10.0.0.2:7710", Since: &since,
			KeyID: key, Caller: admin}
	}
	noRow := func(a api.HandoffAppStatus, v api.HandoffVolumeStatus) api.HandoffStatus {
		return api.HandoffStatus{KeyID: key, Caller: admin, Apps: []api.HandoffAppStatus{a}, Volumes: []api.HandoffVolumeStatus{v}}
	}
	receipt := func(st *api.HandoffStatus) { st.Receipt = "cmVjZWlwdA==" }
	completed := func(st *api.HandoffStatus) { st.Completed = true }
	with := func(st api.HandoffStatus, edits ...func(*api.HandoffStatus)) api.HandoffStatus {
		for _, e := range edits {
			e(&st)
		}
		return st
	}
	for _, tc := range []struct {
		name   string
		st     api.HandoffStatus
		ok     bool
		gaveUp bool // of cleanupAttempt
	}{
		{"no row", api.HandoffStatus{KeyID: key, Caller: admin}, true, true},
		// Every field the agent fills from what it reads live.
		{"no row, with live apps and volumes", noRow(api.HandoffAppStatus{Name: "api", Release: 3, Compose: true, Stateful: true, Startable: true,
			Reason: "x", Servers: []string{"one"}, Labels: []api.HandoffPlacementLabels{{Role: "web"}}},
			api.HandoffVolumeStatus{Name: "data", Movable: true, Reason: "x"}), true, true},
		// One accepted answer per pair the agent writes (internal/agent/handoff.go under the handoff table's CHECKs).
		{"source stopping", row("source", "stopping", cleanupAttempt), true, false},
		{"source parked", row("source", "parked", cleanupAttempt), true, false},
		{"source moved", with(row("source", "moved", cleanupAttempt), receipt), true, false},
		{"source moved, completed", with(row("source", "moved", cleanupAttempt), receipt, completed), true, false},
		{"source cleared, completed", with(row("source", "cleared", cleanupAttempt), completed), true, false},
		{"source restoring", row("source", "restoring", cleanupAttempt), true, true},
		{"target parked, this attempt", row("target", "parked", cleanupAttempt), true, false},
		{"target arrived, this attempt", row("target", "arrived", cleanupAttempt), true, false},
		{"target arrived, completed, this attempt", with(row("target", "arrived", cleanupAttempt), completed), true, false},
		{"source parked, another attempt", row("source", "parked", otherAttempt), true, true},
		{"source restoring, another attempt", row("source", "restoring", otherAttempt), true, true},
		{"source cleared, completed, another attempt", with(row("source", "cleared", otherAttempt), completed), true, true},
		{"target parked, another attempt", row("target", "parked", otherAttempt), true, true},
		{"target arrived, completed, another attempt", with(row("target", "arrived", otherAttempt), completed), true, true},
		// Pairs and fields the agent never writes.
		{"target restoring", row("target", "restoring", cleanupAttempt), false, false},
		{"target cleared", row("target", "cleared", cleanupAttempt), false, false},
		{"source arrived", row("source", "arrived", cleanupAttempt), false, false},
		{"an unknown side", row("elsewhere", "parked", cleanupAttempt), false, false},
		{"a phase without a side", row("", "parked", cleanupAttempt), false, false},
		{"a side without a phase", row("source", "", cleanupAttempt), false, false},
		{"a malformed attempt", row("source", "parked", "xyz"), false, false},
		{"no attempt", row("source", "parked", ""), false, false},
		{"a no-row answer with an attempt", api.HandoffStatus{Attempt: cleanupAttempt, KeyID: key, Caller: admin}, false, false},
		{"a no-row answer with to", api.HandoffStatus{To: "10.0.0.2:7710", KeyID: key, Caller: admin}, false, false},
		{"a malformed key ID", api.HandoffStatus{KeyID: "C42F09266AABACAB", Caller: admin}, false, false},
		{"an agent caller", api.HandoffStatus{KeyID: key, Caller: api.HandoffCaller{Scope: "admin", Agent: true}}, false, false},
		{"the zero value", api.HandoffStatus{}, false, false},
		// The agent sets since, completed and receipt only from a row it holds, receipt only on a moved source, and completed
		// only where the state can hold a completion: a moved or cleared source, or an arrived target (R472-F1).
		{"a no-row answer with since", api.HandoffStatus{Since: &since, KeyID: key, Caller: admin}, false, false},
		{"a completed no-row answer", api.HandoffStatus{Completed: true, KeyID: key, Caller: admin}, false, false},
		// The agent fills these fields of an app and a volume only from a move it recorded.
		{"a no-row answer with an app's target", noRow(api.HandoffAppStatus{Name: "api", Target: 4}, api.HandoffVolumeStatus{}), false, false},
		{"a no-row answer with a pulled app", noRow(api.HandoffAppStatus{Name: "api", Pulled: true}, api.HandoffVolumeStatus{}), false, false},
		{"a no-row answer with a done app", noRow(api.HandoffAppStatus{Name: "api", Done: true}, api.HandoffVolumeStatus{}), false, false},
		{"a no-row answer with a running app", noRow(api.HandoffAppStatus{Name: "api", Running: true}, api.HandoffVolumeStatus{}), false, false},
		{"a no-row answer with a restarted app", noRow(api.HandoffAppStatus{Name: "api", Restarted: true}, api.HandoffVolumeStatus{}), false, false},
		{"a no-row answer with a start to reconcile", noRow(api.HandoffAppStatus{Name: "api", Reconcile: "op1"}, api.HandoffVolumeStatus{}), false, false},
		{"a no-row answer with a volume's status", noRow(api.HandoffAppStatus{}, api.HandoffVolumeStatus{Name: "data", Status: "done"}), false, false},
		{"a no-row answer with a volume's size", noRow(api.HandoffAppStatus{}, api.HandoffVolumeStatus{Name: "data", Size: 1}), false, false},
		{"a no-row answer with a volume's digest", noRow(api.HandoffAppStatus{}, api.HandoffVolumeStatus{Name: "data", SHA256: "ab"}), false, false},
		{"a no-row answer with a receipt", api.HandoffStatus{Receipt: "cmVjZWlwdA==", KeyID: key, Caller: admin}, false, false},
		{"a receipt on a parked source", with(row("source", "parked", cleanupAttempt), receipt), false, false},
		{"a receipt on a cleared source", with(row("source", "cleared", cleanupAttempt), receipt, completed), false, false},
		{"a receipt on a restoring source", with(row("source", "restoring", cleanupAttempt), receipt), false, false},
		{"a receipt on a target", with(row("target", "parked", otherAttempt), receipt), false, false},
		{"a completed parked source", with(row("source", "parked", cleanupAttempt), completed), false, false},
		{"a completed restoring source", with(row("source", "restoring", cleanupAttempt), completed), false, false},
		{"a completed parked target", with(row("target", "parked", otherAttempt), completed), false, false},
		// Fields a row always carries (R472-F7): a cleared source holds a completion, a moved source a receipt, and every row
		// its since, from and to.
		{"a cleared source, not completed", row("source", "cleared", otherAttempt), false, false},
		{"a moved source with no receipt", row("source", "moved", otherAttempt), false, false},
		{"a row with no since", with(row("source", "parked", otherAttempt), func(st *api.HandoffStatus) { st.Since = nil }), false, false},
		{"a row with no from", with(row("source", "parked", otherAttempt), func(st *api.HandoffStatus) { st.From = "" }), false, false},
		{"a row with no to", with(row("source", "parked", otherAttempt), func(st *api.HandoffStatus) { st.To = "" }), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			move, ok := parseSourceMove(tc.st)
			if ok != tc.ok || ok && move.gaveUp(cleanupAttempt) != tc.gaveUp {
				t.Fatalf("parseSourceMove = %+v, %v; want ok %v, gave up %v", move, ok, tc.ok, tc.gaveUp)
			}
		})
	}
}

// A cleanup of a parked copy cut after the discard's answer was lost, or after any change over SSH, converges when it is
// run again, and a third run finds nothing to clean up (plan-472 A4).
func TestCleanupParkedInterruptedAfterEachStep(t *testing.T) {
	id := scope.ID{Project: "shop", Environment: "dev"}
	for _, last := range []bool{false, true} {
		probe := newParkedCleanupHarness(t, last)
		if code, r := probe.run(); code != 0 {
			t.Fatalf("last=%v: an uninterrupted cleanup failed: %s", last, failure(r))
		}
		type cut struct {
			name    string
			at      int  // the server mutation whose answer is lost
			discard bool // the discard's answer is lost instead
		}
		cuts := []cut{{name: "discard", discard: true}}
		for i, m := range probe.srv.Mutations {
			cuts = append(cuts, cut{name: fmt.Sprintf("%d %s", i+1, m), at: i + 1})
		}
		for _, c := range cuts {
			t.Run(fmt.Sprintf("last=%v %s", last, c.name), func(t *testing.T) {
				h := newParkedCleanupHarness(t, last)
				if c.discard {
					h.agent.drop, h.agent.dropAfter = "POST handoff/discard", true
				}
				h.srv.LoseAt = c.at
				if code, r := h.run(); code != 1 {
					t.Fatalf("the interrupted run exited %d: %+v", code, r)
				}
				if code, r := h.run(); code != 0 {
					t.Fatalf("the second run failed: %s", failure(r))
				}
				h.serverConverged(last)
				h.claimCleared()
				if len(h.srv.Containers) != 1 {
					t.Fatalf("containers %+v", h.srv.Containers)
				}
				if code, r := h.run(); code != 0 || !slices.Contains(r.Messages, cleanupNothing(id)) {
					t.Fatalf("the third run: exit %d, %+v", code, r)
				}
			})
		}
	}
}

// A discard the new server's agent refuses, as it does while a volume of the move's name that the move did not create
// stays, stops the cleanup before anything changes over SSH; the one-off container stays too (plan-472 D4, F6).
func TestCleanupParkedStopsWhenTheDiscardIsRefused(t *testing.T) {
	h := newParkedCleanupHarness(t, true)
	h.agent.foreign = map[string]bool{"shop-dev-data": true}
	code, r := h.run()
	const refused = "agent returned HTTP 409: a volume of that name exists that this move did not create: remove it by hand if it holds nothing you need"
	if code != 1 || r.StoppedAt != "discard" || failure(r) != "discard: "+refused {
		t.Fatalf("exit %d, stopped at %q, failure %q", code, r.StoppedAt, failure(r))
	}
	if len(h.srv.Mutations) != 0 || len(h.srv.Containers) != 1 {
		t.Fatalf("mutations %q, containers %+v", h.srv.Mutations, h.srv.Containers)
	}
}

// The agent answers a discard with 204. Another 2xx, as from a proxy, does not show the imported volumes are gone, so
// cleanup stops before it removes the state that names them, and the key (R472-F3).
func TestCleanupParkedStopsOnAnUnconfirmedDiscard(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusAccepted} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			h := newParkedCleanupHarness(t, true)
			h.agent.locked(func() { h.agent.discardAs = status })
			code, r := h.run()
			if code != 1 || r.StoppedAt != "discard" || failure(r) != "discard: "+errDiscardUnconfirmed.Error() {
				t.Fatalf("exit %d, stopped at %q, failure %q", code, r.StoppedAt, failure(r))
			}
			if len(h.srv.Mutations) != 0 || len(h.srv.Containers) != 1 {
				t.Fatalf("mutations %q, containers %+v", h.srv.Mutations, h.srv.Containers)
			}
			h.agent.locked(func() {
				if v := h.agent.row.Volumes[0]; v.Status != "done" {
					t.Fatalf("the claim after the cleanup: %+v", v)
				}
			})
		})
	}
}

// A dry run changes nothing on either server: it says it would remove the volumes the move imported, then shows the
// removal's or the decommission's steps (plan-472 A5).
func TestCleanupParkedDryRun(t *testing.T) {
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("last=%v", last), func(t *testing.T) {
			h := newParkedCleanupHarness(t, last)
			code, r := h.run("--dry-run")
			if code != 0 {
				t.Fatalf("exit %d: %s", code, failure(r))
			}
			i := slices.IndexFunc(r.Steps, func(s setup.StepResult) bool { return s.Step == "discard" })
			if i < 0 || r.Steps[i].Status != setup.StatusWouldChange || r.Steps[i].Detail != "would remove the volumes this move imported" {
				t.Fatalf("steps %+v", r.Steps)
			}
			would := 0
			for _, s := range r.Steps[i+1:] {
				if s.Step == "containers" || s.Status == setup.StatusFailed || s.Status == setup.StatusChanged {
					t.Fatalf("after the discard: %+v", s)
				}
				if s.Status == setup.StatusWouldChange {
					would++
				}
			}
			if would == 0 {
				t.Fatalf("no step after the discard says what it would do: %+v", r.Steps)
			}
			h.noPosts()
			if len(h.srv.Mutations) != 0 || len(h.srv.Containers) != 1 {
				t.Fatalf("mutations %q, containers %+v", h.srv.Mutations, h.srv.Containers)
			}
		})
	}
}
