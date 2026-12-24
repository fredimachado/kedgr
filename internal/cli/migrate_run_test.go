package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

// fakeMoveServer is the selected server's setup session: its probe reports what the fake target agent holds, and its
// install leaves the source's parked copy there, as the real install steps do.
type fakeMoveServer struct {
	t         *testing.T
	src, dst  *fakeMoveAgent
	selected  string // the address the probe reports; the target's when empty
	calls     []string
	network   string
	protected bool
	keyFile   string
	started   func(step string)
	// installOther makes the install leave a copy of another attempt.
	installOther bool
	server       string            // the name the new server's agent will have
	serverErr    error             // the answer of serverName instead
	labels       map[string]string // the new server's Swarm node labels
	labelsErr    error             // the answer of nodeLabels instead
	held         map[string]string // the server's Docker volumes and their move labels
	volumesErr   error             // the answer of the volume check instead
	asked        []string          // the names the volume check asked about
}

func (s *fakeMoveServer) probe(context.Context) (string, setup.TargetCopy, bool) {
	s.calls = append(s.calls, "probe")
	if s.started != nil {
		s.started("destination")
	}
	if s.selected != "" {
		return s.selected, setup.TargetCopy{}, true
	}
	d := s.dst
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.absent {
		return d.addr(), setup.TargetCopy{}, true
	}
	c := setup.TargetCopy{Hosted: true, OnlyHosted: true, ServiceActive: true, HasState: true}
	if r := d.row; r.Phase != "" {
		c.Probe.HasRow, c.Probe.KeyID = true, r.KeyID
		// The SSH probe carries neither from nor to: kedgr agent handoff-state prints no such member (setup.decodeHandoffState).
		c.Probe.Handoff = state.Handoff{Phase: state.HandoffPhase(r.Phase), Side: state.HandoffSide(r.Side), Attempt: r.Attempt}
		for _, v := range r.Volumes {
			if v.Status == "done" {
				c.Probe.Done++
			}
		}
	}
	return d.addr(), c, true
}

func (s *fakeMoveServer) serverName(context.Context) (string, error) {
	s.calls = append(s.calls, "server_name")
	if s.serverErr != nil {
		return "", s.serverErr
	}
	return s.server, nil
}

func (s *fakeMoveServer) nodeLabels(context.Context) (map[string]string, error) {
	s.calls = append(s.calls, "node_labels")
	if s.labelsErr != nil {
		return nil, s.labelsErr
	}
	return s.labels, nil
}

func (s *fakeMoveServer) heldVolumes(_ context.Context, names []string) (map[string]string, error) {
	s.calls = append(s.calls, "volumes")
	s.asked = append(s.asked, names...)
	if s.volumesErr != nil {
		return nil, s.volumesErr
	}
	held := map[string]string{}
	for _, n := range names {
		if attempt, ok := s.held[n]; ok {
			held[n] = attempt
		}
	}
	return held, nil
}

func (s *fakeMoveServer) provision(context.Context) bool {
	s.calls = append(s.calls, "provision")
	return true
}

func (s *fakeMoveServer) install(_ context.Context, moved movedState, token string) bool {
	s.calls = append(s.calls, "install")
	s.src.mu.Lock()
	row, body := s.src.row, s.src.state
	s.src.mu.Unlock()
	if moved.attempt != row.Attempt || moved.keyID != row.KeyID || string(moved.body) != string(body) || token != "secret-token" {
		s.t.Errorf("install of %+v with token %q; the source holds %s", moved, token, row.Attempt)
		return false
	}
	s.dst.adopt(s.src)
	if s.installOther {
		s.dst.row.Attempt = otherAttempt
	}
	return true
}

// moveHarness runs kedgr migrate's driver against a fake source and target agent and a fake selected server. The CLI
// entry names the source until a run switches it to the target.
type moveHarness struct {
	t          *testing.T
	src, dst   *fakeMoveAgent
	srv        *fakeMoveServer
	configured *fakeMoveAgent // the agent the CLI entry names
	steps      []setup.StepResult
	switched   []string // the addresses the config step wrote
	servers    int      // the selected server's sessions the runs made
	ids        func() (string, error)
	failVolume bool // the volume copy fails
	failConfig bool // the config step fails
	mu         sync.Mutex
	events     []string
}

type moveProgress struct{ h *moveHarness }

func (p moveProgress) Start(step string)  { p.h.record("start:" + step) }
func (p moveProgress) Label(label string) { p.h.record("label:" + label) }

func (h *moveHarness) record(event string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, event)
}

func (h *moveHarness) recordedEvents() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.events)
}

func (h *moveHarness) checkBegun(r setup.StepResult) {
	h.t.Helper()
	if r.Status == setup.StatusWouldChange {
		return
	}
	window := h.events
	for i := len(h.events) - 1; i >= 0; i-- {
		if strings.HasPrefix(h.events[i], "show:") {
			window = h.events[i+1:]
			break
		}
	}
	lastStart := -1
	for i, event := range window {
		if strings.HasPrefix(event, "start:") {
			lastStart = i
		}
	}
	if lastStart == -1 {
		h.t.Errorf("%s reported without a start: %q", r.Step, window)
		return
	}
	if window[lastStart] != "start:"+r.Step {
		h.t.Errorf("%s reported without a start of its own: %q", r.Step, window)
		return
	}
	for _, event := range window[:lastStart] {
		if strings.HasPrefix(event, "work:") {
			h.t.Errorf("work before the start of %s: %q", r.Step, window)
			return
		}
	}
}

// movingRow is an environment with an image app and a stateful Compose app, one movable volume and one that stays.
func movingRow() api.HandoffStatus {
	return api.HandoffStatus{KeyID: "c42f09266aabacab", Network: "custom-x", Protected: true, PinsChecked: true, Caller: api.HandoffCaller{Scope: "admin", Origin: "config"},
		Apps:    []api.HandoffAppStatus{{Name: "web", Release: 3, Startable: true}, {Name: "db", Release: 5, Compose: true, Stateful: true, Startable: true}},
		Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true}, {Name: "shared", Reason: "created outside this environment"}}}
}

func newMoveHarness(t *testing.T) *moveHarness {
	src := newFakeMoveAgent(t, movingRow())
	src.running["web"], src.running["db"] = true, true
	src.state = []byte("state snapshot")
	src.images = api.HandoffImages{Apps: []api.HandoffAppImages{{Name: "web", Reproducible: true}, {Name: "db", Reproducible: true}}}
	dst := newFakeMoveAgent(t, api.HandoffStatus{Caller: src.row.Caller})
	dst.absent = true
	h := &moveHarness{t: t, src: src, dst: dst, configured: src, ids: counter()}
	onRequest := func(key string) {
		if strings.HasPrefix(key, "POST ") || key == "GET handoff/state" {
			h.record("work:" + key)
		}
	}
	src.locked(func() { src.onRequest = onRequest })
	dst.locked(func() { dst.onRequest = onRequest })
	h.srv = &fakeMoveServer{t: t, src: src, dst: dst, started: (moveProgress{h}).Start}
	return h
}

// newRun is one run of kedgr migrate with the --host flag, against the agent the CLI entry names now.
func (h *moveHarness) newRun(abort, dry bool) *migrateRun {
	h.steps = nil
	h.mu.Lock()
	h.events = nil
	h.mu.Unlock()
	return &migrateRun{
		id: scope.ID{Project: "shop", Environment: "dev"}, source: h.configured.agent(), srcAddr: h.configured.addr(), selector: "--host",
		abort: abort, dry: dry,
		progress:    moveProgress{h},
		destination: func() error { return nil },
		keyCopy: func(keyID string) (string, bool, error) {
			return "/home/op/.kedgr/keys/shop-dev-" + keyID, keyID == "c42f09266aabacab", nil
		},
		server: func(c api.HandoffStatus, keyFile string) (migrateServer, error) {
			h.servers++
			h.srv.network, h.srv.protected, h.srv.keyFile = c.Network, c.Protected, keyFile
			return h.srv, nil
		},
		dial: func(addr string) handoffAgent {
			switch addr {
			case h.dst.addr():
				return h.dst.agent()
			case h.src.addr():
				return h.src.agent()
			}
			// Another server: a request to it fails.
			a := h.dst.agent()
			base := *a.t.Base
			base.Host = addr
			t := *a.t
			t.Base = &base
			return handoffAgent{c: a.c, t: &t}
		},
		download: downloadMovedState,
		copyVol: func(_ context.Context, src, dst handoffAgent, volume, attempt string) error {
			h.record("work:copy " + volume)
			if src.t.Base.Host != h.src.addr() || dst.t.Base.Host != h.dst.addr() {
				h.t.Errorf("volume copied from %s to %s", src.t.Base.Host, dst.t.Base.Host)
			}
			if h.failVolume {
				return errAgentUnreachable
			}
			return h.dst.copyVolume(volume, attempt)
		},
		config: func(_ context.Context, addr string, dry bool) (string, string, string, error) {
			if dry {
				return setup.StatusWouldChange, "would name " + addr, "", nil
			}
			if h.failConfig {
				return "", "", "", errors.New("the configuration could not be written")
			}
			if !h.src.row.Completed {
				h.t.Errorf("the configuration was switched before the old server recorded the completion")
			}
			h.switched = append(h.switched, addr)
			h.configured = h.dst
			return setup.StatusChanged, "names " + addr, "", nil
		},
		newID: h.ids, // request IDs are unique across runs, as random ones are
		show: func(r setup.StepResult) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.checkBegun(r)
			h.events = append(h.events, "show:"+r.Step)
			h.steps = append(h.steps, r)
		},
		// A test that expects recovery to wait for a running park sets its own pause; any other wait would be on the real
		// clock.
		pause: func(context.Context) error {
			h.t.Error("recovery waited for a running park")
			return errors.New("unexpected wait")
		},
	}
}

// stepLine is the run's steps, each "step=status".
func (h *moveHarness) stepLine() string {
	var out []string
	for _, s := range h.steps {
		out = append(out, s.Step+"="+s.Status)
	}
	return strings.Join(out, " ")
}

// posts are f's requests that change something.
func posts(f *fakeMoveAgent) []string {
	var out []string
	for _, c := range f.requests() {
		if strings.HasPrefix(c, "POST ") {
			out = append(out, c)
		}
	}
	return out
}

// assertMoved checks the end of a finished move: the source moved and holds the completion, the target arrived and
// sealed it, every app runs there, and the configuration names the target.
func (h *moveHarness) assertMoved() {
	h.t.Helper()
	if r := h.src.row; r.Phase != "moved" || !r.Completed {
		h.t.Fatalf("source row = %+v", r)
	}
	if r := h.dst.row; r.Phase != "arrived" || !r.Completed || r.Attempt != h.src.row.Attempt {
		h.t.Fatalf("target row = %+v", r)
	}
	if !h.dst.running["web"] || !h.dst.running["db"] {
		h.t.Fatalf("target workloads = %v", h.dst.running)
	}
	if h.configured != h.dst || h.switched[len(h.switched)-1] != h.dst.addr() {
		h.t.Fatalf("configuration switched to %v", h.switched)
	}
}

func TestMigrateMovesAnEnvironment(t *testing.T) {
	h := newMoveHarness(t)
	m := h.newRun(false, false)
	if !m.run(context.Background()) {
		t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
	}
	want := "source=ok key_copy=ok destination=ok decide=ok park=changed state=ok pull=changed volumes=changed inventory=ok " +
		"retire=changed activate=changed start=changed complete=changed cli_config=changed"
	if got := h.stepLine(); got != want {
		t.Fatalf("steps = %s\nwant    %s", got, want)
	}
	h.assertMoved()
	const wantStateful = "if kedgr doctor reports drift for a stateful Compose app after the move, deploy it once with --allow-recreate"
	if want := []string{migrateNextSteps, wantStateful}; !slices.Equal(m.lines, want) {
		t.Fatalf("lines = %q, want %q", m.lines, want)
	}
	// The selected server's session probes and provisions with the source's network and the key copy (R6-4), and installs
	// the environment protected as it is on the source.
	if got := strings.Join(h.srv.calls, ","); got != "probe,provision,volumes,install" || h.srv.network != "custom-x" || !h.srv.protected ||
		h.srv.keyFile != "/home/op/.kedgr/keys/shop-dev-c42f09266aabacab" {
		t.Fatalf("server calls = %s, network %q, key file %q", got, h.srv.network, h.srv.keyFile)
	}
	// Park records only the movable volume (A9-1).
	if got := h.dst.row.Volumes; len(got) != 1 || got[0].Name != "shop-dev-data" || got[0].Status != "done" {
		t.Fatalf("target volumes = %+v", got)
	}
	// The last done comes before the seal, and the source records the completion before the configuration changes
	// (N39-7, checked in the harness's config).
	dst := posts(h.dst)
	if last, seal := slices.Index(dst, "POST handoff/apps/db/done"), slices.Index(dst, "POST handoff/seal"); last < 0 || seal < last {
		t.Fatalf("target requests = %q", dst)
	}
	if got := posts(h.src); !slices.Equal(got, []string{"POST handoff/park", "POST handoff/retire", "POST handoff/complete"}) {
		t.Fatalf("source requests = %q", got)
	}
}

func TestMigrateVolumesNamesEachCopy(t *testing.T) {
	h := newMoveHarness(t)
	h.src.locked(func() {
		h.src.row.Volumes = append(h.src.row.Volumes,
			api.HandoffVolumeStatus{Name: "shop-dev-cache", Movable: true},
			api.HandoffVolumeStatus{Name: "shop-dev-secret-token-vol", Movable: true},
		)
	})
	m := h.newRun(false, false)
	if !m.run(context.Background()) {
		t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
	}
	events := h.recordedEvents()
	first, last := slices.Index(events, "start:volumes"), slices.Index(events, "show:volumes")
	if first < 0 || last < first {
		t.Fatalf("missing volumes step in %q", events)
	}
	want := []string{
		"start:volumes",
		"label:volumes: copying shop-dev-data (1 of 3)", "work:copy shop-dev-data",
		"label:volumes: copying shop-dev-cache (2 of 3)", "work:copy shop-dev-cache",
		"label:volumes: copying shop-dev-[redacted]-vol (3 of 3)", "work:copy shop-dev-secret-token-vol",
		"show:volumes",
	}
	if got := events[first : last+1]; !slices.Equal(got, want) {
		t.Fatalf("volumes events = %q, want %q", got, want)
	}
}

func TestMigrateRerunAfterSuccessIsNoop(t *testing.T) {
	h := newMoveHarness(t)
	if !h.newRun(false, false).run(context.Background()) {
		t.Fatalf("move failed: %s", h.stepLine())
	}
	before := len(h.dst.requests())
	m := h.newRun(false, false)
	if !m.run(context.Background()) {
		t.Fatalf("re-run failed: %s %v", h.stepLine(), m.lines)
	}
	if got := h.stepLine(); got != "source=ok key_copy=ok destination=ok cli_config=ok" {
		t.Fatalf("steps = %s", got)
	}
	if !slices.Equal(m.lines, []string{alreadyMovedText}) || len(h.switched) != 1 {
		t.Fatalf("lines = %q, switched %v", m.lines, h.switched)
	}
	for _, c := range h.dst.requests()[before:] {
		if strings.HasPrefix(c, "POST ") {
			t.Fatalf("the re-run sent %s", c)
		}
	}
}

// A run interrupted at any request, with the request lost before or after the agent ran it, is finished by the next run;
// a dry run in between changes nothing. Before the fence the interrupted run restores the source first (plan-39 slice 8,
// TestMigrateRerunFromEveryPhase).
func TestMigrateRerunFromEveryPhase(t *testing.T) {
	type cut struct {
		target bool
		key    string
	}
	cuts := []cut{
		{false, "POST handoff/park"}, {false, "GET handoff/state"}, {true, "POST handoff/images/pull"},
		{true, "GET handoff/inventory"}, {false, "POST handoff/retire"}, {true, "POST handoff/activate"},
		{true, "POST handoff/apps/web/start"}, {true, "POST handoff/apps/web/done"}, {true, "POST handoff/apps/db/done"},
		{true, "POST handoff/seal"}, {false, "POST handoff/complete"},
	}
	for _, c := range cuts {
		for _, after := range []bool{false, true} {
			name := c.key + map[bool]string{false: " lost before", true: " lost after"}[after]
			t.Run(name, func(t *testing.T) {
				h := newMoveHarness(t)
				f := h.src
				if c.target {
					f = h.dst
				}
				f.drop, f.dropAfter = c.key, after
				first := h.newRun(false, false)
				ok := first.run(context.Background())
				var unsent bool
				f.locked(func() { unsent = f.drop != "" })
				if unsent {
					t.Fatalf("the run never sent %s: %s", c.key, h.stepLine())
				}
				// The run itself gets over a lost read, which the client retries, a lost start, which it resends with its
				// request ID (A8-11), and a lost activate answer, which it reads back from the target's row.
				inRun := c.key == "GET handoff/inventory" || c.key == "POST handoff/apps/web/start" || c.key == "POST handoff/activate" && after
				if ok != inRun {
					t.Fatalf("run succeeded %v: %s %v", ok, h.stepLine(), first.lines)
				}
				if ok {
					h.assertMoved()
					return
				}
				srcPosts, dstPosts := len(posts(h.src)), len(posts(h.dst))
				if !h.newRun(false, true).run(context.Background()) {
					t.Fatalf("dry run failed: %s", h.stepLine())
				}
				if len(posts(h.src)) != srcPosts || len(posts(h.dst)) != dstPosts {
					t.Fatalf("the dry run changed something: %q %q", posts(h.src)[srcPosts:], posts(h.dst)[dstPosts:])
				}
				second := h.newRun(false, false)
				if !second.run(context.Background()) {
					t.Fatalf("re-run failed: %s %v (first: %v)", h.stepLine(), second.lines, first.lines)
				}
				h.assertMoved()
			})
		}
	}
}

// A park that fails after stopping the dependent web app keeps the stateful Compose dependency db running: the restore
// confirms db without a start and starts web again, and prints no stateful line (R5-1, R5-3).
func TestRestoreAfterPartialParkKeepsStatefulDependency(t *testing.T) {
	h := newMoveHarness(t)
	h.src.failPark, h.src.parkStops = true, []string{"web"}
	m := h.newRun(false, false)
	if m.run(context.Background()) {
		t.Fatal("a failed park succeeded")
	}
	if got := strings.Join(appCalls(h.src), ","); got != "start web,done web,done db" {
		t.Fatalf("restore calls = %s", got)
	}
	if h.src.row.Phase != "" || !slices.Equal(m.lines, []string{migrateRestored}) || m.stoppedAt != "park" {
		t.Fatalf("row %+v, lines %q, stopped at %q", h.src.row, m.lines, m.stoppedAt)
	}
	if got := strings.Join(h.srv.calls, ","); got != "probe,provision,volumes" {
		t.Fatalf("server calls = %s", got)
	}
}

// A failure before the fence restores the source, which starts both apps again and names the stateful one, and discards
// what the target imported. A run that confirmed the target's parked copy of its move says the copy stays there, even
// when the target cannot be read again or its discard fails (plan-39 slice 8, automatic restore range; R5-3; plan-472
// slice 4, F3).
func TestMigrateRestoresBeforeTheFence(t *testing.T) {
	restoredLeft := []string{migrateRestored, migrateParkedLeft, migrateStatefulLine}
	restored := []string{migrateRestored, migrateStatefulLine}
	for _, tc := range []struct {
		name, step, detail string
		edit               func(h *moveHarness)
		discard            string // the discard step's status; "" when the run reports none and sends no discard
		lines              []string
	}{
		{"a failed pull", "pull", errAgentUnreachable.Error(), func(h *moveHarness) { h.dst.drop = "POST handoff/images/pull" }, setup.StatusChanged, restoredLeft},
		{"a failed volume copy", "volumes", "shop-dev-data: " + errAgentUnreachable.Error(), func(h *moveHarness) { h.failVolume = true }, setup.StatusChanged, restoredLeft},
		{"a state snapshot under another key", "state", migrateStateKey, func(h *moveHarness) { h.src.stateKey = "0000000000000000" }, "", restored},
		{"an install that leaves another copy", "install", migrateTargetWrong, func(h *moveHarness) { h.srv.installOther = true }, "", restored},
		{"the new server goes away after the pull fails", "pull", errAgentUnreachable.Error(), func(h *moveHarness) {
			h.dst.drop, h.dst.downAfterDrop = "POST handoff/images/pull", true
		}, "", restoredLeft},
		{"the discard fails after the live check", "pull", errOperationFailed.Error(), func(h *moveHarness) {
			h.dst.failPull, h.dst.drop = true, "POST handoff/discard"
		}, setup.StatusFailed, restoredLeft},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			tc.edit(h)
			m := h.newRun(false, false)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if failed := h.steps[slices.IndexFunc(h.steps, func(r setup.StepResult) bool { return r.Status == setup.StatusFailed })]; failed.Step != tc.step || failed.Detail != tc.detail {
				t.Fatalf("steps = %+v", h.steps)
			}
			if !slices.Equal(m.lines, tc.lines) {
				t.Fatalf("lines = %q, want %q", m.lines, tc.lines)
			}
			if h.src.row.Phase != "" || !h.src.running["web"] || !h.src.running["db"] {
				t.Fatalf("source %+v running %v", h.src.row, h.src.running)
			}
			if got := posts(h.src); !slices.Contains(got, "POST handoff/resume") || slices.Contains(got, "POST handoff/retire") {
				t.Fatalf("source requests = %q", got)
			}
			// What the target imported for this attempt is discarded, and its parked copy stays; a copy of another attempt
			// is not this run's to touch.
			discard := ""
			if i := slices.IndexFunc(h.steps, func(r setup.StepResult) bool { return r.Step == "discard" }); i >= 0 {
				discard = h.steps[i].Status
			}
			if got := slices.Contains(posts(h.dst), "POST handoff/discard"); discard != tc.discard || got != (tc.discard != "") {
				t.Fatalf("discard step %q, target requests = %q", discard, posts(h.dst))
			}
			if tc.discard == setup.StatusChanged {
				h.dst.locked(func() {
					if r := h.dst.row; r.Phase != "parked" || r.Side != "target" || r.Attempt != m.c.Attempt ||
						slices.ContainsFunc(r.Volumes, func(v api.HandoffVolumeStatus) bool { return v.Status == "done" || v.Status == "importing" }) {
						t.Fatalf("the target's copy after the discard: %+v", r)
					}
				})
			}
		})
	}
}

// A park the source records from another origin or for another destination is not this run's move: the run cannot tell
// which attempt it holds, so it resumes nothing and says so (review S8-F1, third round).
func TestMigrateLeavesAParkForAnotherMove(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *fakeMoveAgent)
	}{
		{"another destination", func(f *fakeMoveAgent) { f.parkTo = addrC }},
		{"another origin", func(f *fakeMoveAgent) { f.parkFrom = "10.0.0.8:7443" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			tc.edit(h.src)
			m := h.newRun(false, false)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if failed := h.steps[slices.IndexFunc(h.steps, func(r setup.StepResult) bool { return r.Status == setup.StatusFailed })]; failed.Step != "park" ||
				failed.Detail != "the old server did not park the environment for this move" {
				t.Fatalf("steps = %+v", h.steps)
			}
			if want := []string{"stopped at: park; " + migrateNotThisRun}; !slices.Equal(m.lines, want) {
				t.Fatalf("lines = %q, want %q", m.lines, want)
			}
			if h.src.row.Phase != "parked" || slices.Contains(posts(h.src), "POST handoff/resume") {
				t.Fatalf("source %+v, requests %q", h.src.row, posts(h.src))
			}
		})
	}
}

// A seal the target refuses while it is ready runs the start loop once more; a second refusal stops the run at complete.
func TestRefusedSealRunsTheLoopOnce(t *testing.T) {
	for _, refusals := range []int{1, 2} {
		t.Run(fmt.Sprint(refusals), func(t *testing.T) {
			h := newMoveHarness(t)
			h.dst.failSeal = refusals
			m := h.newRun(false, false)
			ok := m.run(context.Background())
			if refusals == 1 {
				if !ok {
					t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
				}
				h.assertMoved()
				return
			}
			if ok || !slices.Equal(m.lines, []string{"stopped at: complete; " + migrateRunAgain}) || h.src.row.Phase != "moved" {
				t.Fatalf("ok %v, lines %q, source %+v", ok, m.lines, h.src.row)
			}
		})
	}
}

// A park that stopped part way, with no park running, is completed by a re-run; the apps it stopped already are not
// judged again before it (Table 3).
func TestRerunCompletesAStoppingPark(t *testing.T) {
	h := newMoveHarness(t)
	r := &h.src.row
	r.Phase, r.Side, r.Attempt, r.From, r.To = "stopping", "source", moveAttempt, h.src.addr(), h.dst.addr()
	r.Volumes = r.Volumes[:1]
	for i := range r.Apps {
		r.Apps[i].Target = r.Apps[i].Release
	}
	h.src.running["web"] = false
	// With web stopped, the live images read refuses db; a re-run must not ask.
	h.src.images.Apps[1] = api.HandoffAppImages{Name: "db", Reason: "a Compose service image has no registry digest"}
	m := h.newRun(false, false)
	if !m.run(context.Background()) {
		t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
	}
	h.assertMoved()
	if slices.Contains(h.src.requests(), "GET handoff/images") {
		t.Fatalf("source requests = %q", h.src.requests())
	}
}

// What the configured agent says, and the key copy, are checked before any session on the selected server.
func TestMigrateSourceRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, step, text string
		edit             func(h *moveHarness)
	}{
		{"an agent token", "source", migrateNeedsAdmin, func(h *moveHarness) { h.src.row.Caller.Agent = true }},
		{"a deploy token", "source", migrateNeedsAdmin, func(h *moveHarness) { h.src.row.Caller.Scope = "deploy" }},
		{"an agent without moves", "source", migrateAgentTooOld, func(h *moveHarness) { h.src.absent = true }},
		{"no key copy", "key_copy", migrateNoKeyCopy, func(h *moveHarness) { h.src.row.KeyID = "0000000000000000" }},
		{"a park still running", "source", refuseStillStopping, func(h *moveHarness) {
			r := &h.src.row
			r.Phase, r.Side, r.Attempt, r.From, r.To = "stopping", "source", moveAttempt, h.src.addr(), h.dst.addr()
			h.src.parkLock, h.src.ops["op9"] = "op9", api.Operation{ID: "op9", Kind: "park", State: "running"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			tc.edit(h)
			if h.newRun(false, false).run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if last := h.steps[len(h.steps)-1]; last.Step != tc.step || last.Detail != tc.text || h.servers != 0 || len(posts(h.src)) != 0 {
				t.Fatalf("steps = %+v, sessions %d", h.steps, h.servers)
			}
		})
	}
}

// An answer the agent cannot write shows no move and no other row, so a run or a dry run stops at source: it opens no
// session on the selected server, and the copy an earlier attempt left there keeps what it imported (#499).
func TestMigrateRefusesAnAnswerTheAgentCannotWrite(t *testing.T) {
	const agent = `"key_id":"c42f09266aabacab","caller":{"scope":"admin"}`
	const row = `"attempt":"` + moveAttempt + `","from":"10.0.0.1:7710","to":"10.0.0.2:7710",`
	// Each body is malformed on purpose, so it is sent as raw bytes.
	for name, body := range map[string]string{
		"an attempt and addresses without a phase": `{` + row + agent + `}`,
		"a side without a phase":                   `{"side":"source",` + agent + `}`,
		"completed without a phase":                `{"completed":true,` + agent + `}`,
		"an app's target without a phase":          `{"apps":[{"name":"api","release":3,"target":4,"startable":true}],` + agent + `}`,
		"no key ID":                                `{"caller":{"scope":"admin"}}`,
		"an unknown phase":                         `{"phase":"paused","side":"source","since":"2026-12-09T10:00:00Z",` + row + agent + `}`,
		"a sealed arrival without since":           `{"phase":"arrived","side":"target","completed":true,` + row + agent + `}`,
	} {
		for _, dry := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s dry=%v", name, dry), func(t *testing.T) {
				h := newMoveHarness(t)
				h.src.statusBody = body
				h.dst.absent = false
				h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr(),
					Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
				m := h.newRun(false, dry)
				if m.run(context.Background()) {
					t.Fatal("the run succeeded")
				}
				if want := []setup.StepResult{{Step: "source", Status: setup.StatusFailed, Detail: migrateSourceUnread}}; !slices.Equal(h.steps, want) ||
					m.stoppedAt != "source" {
					t.Fatalf("steps = %+v, stopped at %q", h.steps, m.stoppedAt)
				}
				if h.servers != 0 || len(posts(h.src))+len(posts(h.dst)) != 0 || h.dst.row.Volumes[0].Status != "done" {
					t.Fatalf("sessions %d, requests %q %q, target %+v", h.servers, posts(h.src), posts(h.dst), h.dst.row)
				}
			})
		}
	}
}

// The selected server's agent address must be one a move can record.
func TestMigrateRefusesAnUnusableSelectedAddress(t *testing.T) {
	h := newMoveHarness(t)
	h.srv.selected = "agent.example:7710"
	if h.newRun(false, false).run(context.Background()) {
		t.Fatal("the run succeeded")
	}
	if last := h.steps[len(h.steps)-1]; last.Step != "destination" || last.Detail != migrateBadSelected || slices.Contains(h.srv.calls, "provision") {
		t.Fatalf("steps = %+v, server %v", h.steps, h.srv.calls)
	}
}

// A restore that stops before the stateful app's done is finished by --abort, which reconciles the app's start and still
// names it, from the GET handoff it read before the last done (R6-2).
func TestRestoreInterruptedIsResumedByAbort(t *testing.T) {
	h := newMoveHarness(t)
	h.src.failPark = true
	h.src.drop = "POST handoff/apps/db/done"
	m := h.newRun(false, false)
	if m.run(context.Background()) {
		t.Fatal("a failed park succeeded")
	}
	if want := []string{"stopped at: restore; " + migrateRestoreFailed}; !slices.Equal(m.lines, want) {
		t.Fatalf("lines = %q", m.lines)
	}
	n := len(h.src.requests())
	abort := h.newRun(true, false)
	if !abort.run(context.Background()) {
		t.Fatalf("abort failed: %s %v", h.stepLine(), abort.lines)
	}
	if want := []string{migrateStatefulLine}; !slices.Equal(abort.lines, want) {
		t.Fatalf("abort lines = %q", abort.lines)
	}
	rest := h.src.requests()[n:]
	if last := rest[len(rest)-1]; last != "POST handoff/apps/db/done" || slices.Contains(rest, "POST handoff/apps/db/start") {
		t.Fatalf("abort requests = %q", rest)
	}
	if h.src.row.Phase != "" || h.servers != 2 { // the abort reaches the selected server only to discard a copy
		t.Fatalf("source row %+v, sessions %d", h.src.row, h.servers)
	}
}

// A resume request that failed may never have reached the source, so neither the restore after a failed move nor --abort
// says that the source is restoring, and the next --abort finishes the restore wherever the source stands (#465).
func TestFailedResumeDoesNotSayTheSourceIsRestoring(t *testing.T) {
	for _, tc := range []struct {
		name  string
		abort bool
		lost  bool   // the source gave the move up, and only its answer was lost
		phase string // the source's after the failed run
		stop  string
	}{
		{"a failed move, request never arrived", false, false, "parked", "pull"},
		{"a failed move, answer lost", false, true, "restoring", "pull"},
		{"an abort, request never arrived", true, false, "parked", "resume"},
		{"an abort, answer lost", true, true, "restoring", "resume"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.drop, h.src.dropAfter = "POST handoff/resume", tc.lost
			if tc.abort {
				r := &h.src.row
				r.Phase, r.Side, r.Attempt, r.From, r.To = "parked", "source", moveAttempt, h.src.addr(), h.dst.addr()
				for i := range r.Apps {
					r.Apps[i].Target = r.Apps[i].Release
				}
			} else {
				h.dst.failPull = true
			}
			m := h.newRun(tc.abort, false)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if want := []string{"stopped at: resume; " + migrateResumeFailed}; !slices.Equal(m.lines, want) || m.stoppedAt != tc.stop {
				t.Fatalf("lines = %q, want %q; stopped at %q", m.lines, want, m.stoppedAt)
			}
			if last := h.steps[len(h.steps)-1]; last.Step != "resume" || last.Status != setup.StatusFailed {
				t.Fatalf("steps = %s", h.stepLine())
			}
			h.src.locked(func() {
				if h.src.row.Phase != tc.phase {
					t.Fatalf("source %+v, want %s", h.src.row, tc.phase)
				}
			})
			if again := h.newRun(true, false); !again.run(context.Background()) || h.src.row.Phase != "" {
				t.Fatalf("the next abort: %s %q, source %+v", h.stepLine(), again.lines, h.src.row)
			}
		})
	}
}

// The source's own row settles an abort: after the fence, and on an arrived copy, it refuses with no request but GET
// handoff and no session on the selected server (I9).
func TestAbortRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  func(addr string) api.HandoffStatus
		text string
	}{
		{"after retire", func(string) api.HandoffStatus {
			r := movingRow()
			r.Phase, r.Side, r.Attempt, r.From, r.To = "moved", "source", moveAttempt, addrA, addrB
			return r
		}, "the environment already moved to " + addrB + ": run kedgr migrate again to finish"},
		{"on an arrived copy", func(addr string) api.HandoffStatus {
			r := movingRow()
			r.Phase, r.Side, r.Attempt, r.From, r.To = "arrived", "target", moveAttempt, addrA, addr
			return r
		}, "the environment already moved here from " + addrA + ": there is no move to abort"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row = tc.row(h.src.addr())
			m := h.newRun(true, false)
			if m.run(context.Background()) {
				t.Fatal("the abort succeeded")
			}
			if got := h.steps; len(got) != 1 || got[0].Detail != tc.text || got[0].Status != setup.StatusFailed {
				t.Fatalf("steps = %+v", got)
			}
			if got := h.src.requests(); !slices.Equal(got, []string{"GET handoff"}) || h.servers != 0 {
				t.Fatalf("requests = %q, sessions %d", got, h.servers)
			}
		})
	}
}

// After the fence a run finishes only the move the source recorded: a selected server that holds another attempt, or
// another server, is refused before anything changes (N39-6).
func TestPostFenceRefusesOtherMove(t *testing.T) {
	moved := func(h *moveHarness) {
		h.src.row.Phase, h.src.row.Side, h.src.row.Attempt, h.src.row.From, h.src.row.To = "moved", "source", moveAttempt, h.src.addr(), h.dst.addr()
		h.src.row.Receipt = "cmVjZWlwdA=="
	}
	t.Run("another attempt on the selected server", func(t *testing.T) {
		h := newMoveHarness(t)
		moved(h)
		h.dst.absent = false
		h.dst.row = api.HandoffStatus{Phase: "arrived", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr()}
		m := h.newRun(false, false)
		if m.run(context.Background()) {
			t.Fatal("the run succeeded")
		}
		if last := h.steps[len(h.steps)-1]; last.Step != "destination" || last.Detail != refuseNotThisMove {
			t.Fatalf("steps = %+v", h.steps)
		}
		if len(posts(h.src))+len(posts(h.dst)) != 0 || len(h.switched) != 0 || slices.Contains(h.srv.calls, "provision") {
			t.Fatalf("requests %q %q, switched %v, server %v", posts(h.src), posts(h.dst), h.switched, h.srv.calls)
		}
	})
	t.Run("another server", func(t *testing.T) {
		h := newMoveHarness(t)
		moved(h)
		h.srv.selected = addrC
		m := h.newRun(false, false)
		if m.run(context.Background()) {
			t.Fatal("the run succeeded")
		}
		want := "the environment moved to " + h.dst.addr() + ": select that server to finish the move"
		if last := h.steps[len(h.steps)-1]; last.Step != "destination" || last.Detail != want {
			t.Fatalf("steps = %+v", h.steps)
		}
		if len(posts(h.src)) != 0 || slices.Contains(h.srv.calls, "provision") {
			t.Fatalf("requests %q, server %v", posts(h.src), h.srv.calls)
		}
	})
}

// A wrong --host is refused once the read-only probe names the selected server, before anything is provisioned or
// installed there (R5-5).
func TestWrongHostRefusedBeforeInstall(t *testing.T) {
	h := newMoveHarness(t)
	h.src.row.Phase, h.src.row.Side, h.src.row.Attempt, h.src.row.From, h.src.row.To = "parked", "source", moveAttempt, h.src.addr(), addrB
	m := h.newRun(false, false)
	if m.run(context.Background()) {
		t.Fatal("the run succeeded")
	}
	want := "the environment is being moved to " + addrB + ": finish that move or run kedgr migrate --abort"
	if last := h.steps[len(h.steps)-1]; last.Step != "destination" || last.Detail != want {
		t.Fatalf("steps = %+v", h.steps)
	}
	if got := strings.Join(h.srv.calls, ","); got != "probe" || len(posts(h.src)) != 0 {
		t.Fatalf("server calls %s, requests %q", got, posts(h.src))
	}
}

// Before park, an app that cannot start again and a Compose app whose images cannot be reproduced are refused with their
// fixed reasons, in a dry run too.
func TestPreParkRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(h *moveHarness)
		text string
	}{
		{"an app that cannot start again", func(h *moveHarness) {
			h.src.row.Apps[0].Startable, h.src.row.Apps[0].Reason = false, "the recorded release cannot be started again"
		}, "app web: the recorded release cannot be started again"},
		{"an app whose release has local changes on a protected environment (council PB-F1)", func(h *moveHarness) {
			h.src.row.Apps[0].Startable, h.src.row.Apps[0].Reason = false, deploy.HandoffLocalChanges
		}, "app web: " + deploy.HandoffLocalChanges},
		{"a Compose app without registry digests", func(h *moveHarness) {
			h.src.images.Apps[1] = api.HandoffAppImages{Name: "db", Reason: "a Compose service image has no registry digest"}
		}, "app db: a Compose service image has no registry digest"},
	} {
		for _, dry := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: ", dry run"}[dry], func(t *testing.T) {
				h := newMoveHarness(t)
				tc.edit(h)
				if h.newRun(false, dry).run(context.Background()) {
					t.Fatal("the run succeeded")
				}
				if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != tc.text {
					t.Fatalf("steps = %+v", h.steps)
				}
				if len(posts(h.src)) != 0 {
					t.Fatalf("requests %q", posts(h.src))
				}
			})
		}
	}
}

// Row 0: the configured agent holds an arrival it has not sealed. The run finishes it there alone, says the old server
// was not told and that --host was not used, and sends nothing anywhere else (A8-16, A8-20, A8-23).
func TestMigrateFinishesUnsealedArrivalWithSourceGone(t *testing.T) {
	for _, dry := range []bool{false, true} {
		t.Run(map[bool]string{false: "run", true: "dry run"}[dry], func(t *testing.T) {
			h := newMoveHarness(t)
			r := movingRow()
			r.Phase, r.Side, r.Attempt, r.From, r.To = "arrived", "target", moveAttempt, addrA, h.src.addr()
			r.Apps[0].Target, r.Apps[1].Target = 3, 5
			h.src.row = r
			h.src.running = map[string]bool{}
			m := h.newRun(false, dry)
			if !m.run(context.Background()) {
				t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
			}
			if h.servers != 0 || len(h.dst.requests()) != 0 || len(h.switched) != 0 {
				t.Fatalf("sessions %d, target requests %q, switched %v", h.servers, h.dst.requests(), h.switched)
			}
			if dry {
				if len(posts(h.src)) != 0 || h.stepLine() != "source=ok start=would_change seal=would_change" {
					t.Fatalf("dry run: %s, requests %q", h.stepLine(), posts(h.src))
				}
				return
			}
			want := []string{migrateRowZeroLine, "--host was not used: " + migrateRowZeroAgain, migrateStatefulLine}
			if !slices.Equal(m.lines, want) || !h.src.row.Completed {
				t.Fatalf("lines = %q, row %+v", m.lines, h.src.row)
			}
		})
	}
}

// The new server's stopped copy of an earlier attempt is sealed with the key from before a rotation, which the key step
// would refuse after the park. The run and the dry run refuse it once the probe has read it: before anything changes on
// either server, the discard of what that attempt imported and the agent's installation included (#457).
func TestMigrateRefusesACopyUnderAnotherKeyBeforeAnyChange(t *testing.T) {
	const want = "the new server holds a stopped copy of an earlier attempt, encrypted with a different key: remove it with kedgr migrate --cleanup first"
	for _, imported := range []string{"", "done"} {
		for _, dry := range []bool{false, true} {
			t.Run(fmt.Sprintf("imported=%q dry=%v", imported, dry), func(t *testing.T) {
				h := newMoveHarness(t)
				h.dst.absent = false
				h.dst.row = api.HandoffStatus{KeyID: "1111111111111111", Phase: "parked", Side: "target", Attempt: otherAttempt,
					From: h.src.addr(), To: h.dst.addr(), Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: imported}}}
				m := h.newRun(false, dry)
				if m.run(context.Background()) {
					t.Fatalf("the run succeeded: %s", h.stepLine())
				}
				if last := h.steps[len(h.steps)-1]; last.Step != "destination" || last.Detail != want || m.stoppedAt != "destination" {
					t.Fatalf("steps = %+v, stopped at %q", h.steps, m.stoppedAt)
				}
				if got := strings.Join(h.srv.calls, ","); got != "probe" || len(posts(h.src))+len(posts(h.dst)) != 0 {
					t.Fatalf("server calls %s, requests %q %q", got, posts(h.src), posts(h.dst))
				}
			})
		}
	}
}

// A new move from a sealed arrival says nothing of the earlier move: the CLI cannot know whether its source was told,
// and row 0 alone prints that line (#470).
func TestNewMoveFromSealedArrival(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(h *moveHarness)
		dry   bool
		ok    bool
		check func(t *testing.T, h *moveHarness, m *migrateRun)
		lines []string
	}{
		{
			name: "finished",
			ok:   true,
			check: func(t *testing.T, h *moveHarness, m *migrateRun) {
				h.assertMoved()
			},
			lines: []string{migrateNextSteps, migrateStatefulLine},
		},
		{
			name: "restored before the fence",
			edit: func(h *moveHarness) { h.failVolume = true },
			check: func(t *testing.T, h *moveHarness, m *migrateRun) {
				if m.stoppedAt != "volumes" {
					t.Fatalf("stoppedAt = %q, want volumes", m.stoppedAt)
				}
			},
			// The install confirmed the new server's parked copy, which stays there.
			lines: []string{migrateRestored, migrateParkedLeft, migrateStatefulLine},
		},
		{
			name: "stopped after the fence",
			edit: func(h *moveHarness) { h.src.drop = "POST handoff/complete" },
			check: func(t *testing.T, h *moveHarness, m *migrateRun) {
				if m.stoppedAt != "complete" {
					t.Fatalf("stoppedAt = %q, want complete", m.stoppedAt)
				}
			},
			lines: []string{"stopped at: complete; " + migrateRunAgain},
		},
		{
			name: "dry run",
			dry:  true,
			ok:   true,
			check: func(t *testing.T, h *moveHarness, m *migrateRun) {
				if n := len(posts(h.src)); n != 0 {
					t.Fatalf("source posts = %q", posts(h.src))
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.Phase, h.src.row.Side, h.src.row.Attempt, h.src.row.From, h.src.row.To = "arrived", "target", otherAttempt, addrA, h.src.addr()
			h.src.row.Completed = true
			if tc.edit != nil {
				tc.edit(h)
			}
			m := h.newRun(false, tc.dry)
			if got := m.run(context.Background()); got != tc.ok {
				t.Fatalf("run = %v, want %v: %s %v", got, tc.ok, h.stepLine(), m.lines)
			}
			if slices.Contains(m.lines, migrateRowZeroLine) {
				t.Fatalf("lines contain migrateRowZeroLine: %q", m.lines)
			}
			if !slices.Equal(m.lines, tc.lines) {
				t.Fatalf("lines = %q, want %q", m.lines, tc.lines)
			}
			if tc.check != nil {
				tc.check(t, h, m)
			}
		})
	}
}

// A seal the target refuses runs the start loop once more: a workload lost after its done is reset and started again
// (R5-2).
func TestRerunRestartsLostDoneWorkload(t *testing.T) {
	h := newMoveHarness(t)
	h.dst.drop = "POST handoff/seal"
	if h.newRun(false, false).run(context.Background()) {
		t.Fatal("an interrupted seal succeeded")
	}
	h.dst.running["web"] = false
	n := len(h.dst.requests())
	m := h.newRun(false, false)
	if !m.run(context.Background()) {
		t.Fatalf("re-run failed: %s %v", h.stepLine(), m.lines)
	}
	h.assertMoved()
	var calls []string
	for _, c := range h.dst.requests()[n:] {
		if strings.HasPrefix(c, "POST ") {
			calls = append(calls, c)
		}
	}
	want := []string{"POST handoff/apps/web/reset", "POST handoff/apps/web/start", "POST handoff/apps/web/done", "POST handoff/seal"}
	if !slices.Equal(calls, want) {
		t.Fatalf("re-run target requests = %q", calls)
	}
}

// A stored seal is relayed as it is: a re-run after the target sealed starts, resets and checks nothing there (A8-1).
func TestMigrateRetryRelaysStoredSeal(t *testing.T) {
	h := newMoveHarness(t)
	h.dst.drop, h.dst.dropAfter = "POST handoff/seal", true
	if h.newRun(false, false).run(context.Background()) {
		t.Fatal("an interrupted seal succeeded")
	}
	h.dst.locked(func() { h.dst.running["web"] = false }) // a later deploy changed the workload; the stored seal stands
	n := len(h.dst.requests())
	if m := h.newRun(false, false); !m.run(context.Background()) {
		t.Fatalf("re-run failed: %s %v", h.stepLine(), m.lines)
	}
	for _, c := range h.dst.requests()[n:] {
		if strings.HasPrefix(c, "POST ") {
			t.Fatalf("the re-run sent %s to the target", c)
		}
	}
	if !h.src.row.Completed {
		t.Fatalf("source row %+v", h.src.row)
	}
}

// A dry run reads only: no request that changes anything, and the steps a real run would take.
func TestMigrateDryRunPostsNothing(t *testing.T) {
	h := newMoveHarness(t)
	m := h.newRun(false, true)
	if !m.run(context.Background()) {
		t.Fatalf("dry run failed: %s", h.stepLine())
	}
	want := "source=ok key_copy=ok destination=ok decide=ok park=would_change state=would_change install=would_change pull=would_change " +
		"volumes=would_change inventory=would_change retire=would_change activate=would_change start=would_change complete=would_change cli_config=would_change"
	if got := h.stepLine(); got != want {
		t.Fatalf("steps = %s\nwant    %s", got, want)
	}
	if len(posts(h.src)) != 0 || len(h.dst.requests()) != 0 || slices.Contains(h.srv.calls, "install") {
		t.Fatalf("requests %q %q, server %v", posts(h.src), h.dst.requests(), h.srv.calls)
	}
}

// A new move needs the source's address as an IP literal: a CLI entry that names its agent by host name is refused in
// step 1, before any session on the selected server.
func TestFromMustBeAnIPLiteral(t *testing.T) {
	h := newMoveHarness(t)
	m := h.newRun(false, false)
	m.srcAddr = ""
	if m.run(context.Background()) {
		t.Fatal("the run succeeded")
	}
	if got := h.steps; len(got) != 1 || got[0].Detail != migrateNeedsIP || h.servers != 0 {
		t.Fatalf("steps = %+v, sessions %d", got, h.servers)
	}
}

// A retire whose answer is lost leaves the source moved: the run stops without a restore, and the next run activates the
// target with the receipt the source holds (plan-39 slice 8, step 11).
func TestLostRetireResponseGoesForward(t *testing.T) {
	h := newMoveHarness(t)
	h.src.drop, h.src.dropAfter = "POST handoff/retire", true
	m := h.newRun(false, false)
	if m.run(context.Background()) {
		t.Fatal("the run succeeded")
	}
	if !slices.Equal(m.lines, []string{"stopped at: retire; " + migrateRunAgain}) || slices.Contains(posts(h.src), "POST handoff/resume") {
		t.Fatalf("lines %q, source requests %q", m.lines, posts(h.src))
	}
	m = h.newRun(false, false)
	if !m.run(context.Background()) {
		t.Fatalf("re-run failed: %s %v", h.stepLine(), m.lines)
	}
	if !strings.HasPrefix(h.stepLine(), "source=ok key_copy=ok destination=ok decide=ok activate=changed") {
		t.Fatalf("steps = %s", h.stepLine())
	}
	h.assertMoved()
}

// A retire whose answer is lost, with the source gone after it, stops without a restore: only the source could say
// whether it was fenced (plan-39 slice 8, step 11).
func TestLostRetireWithTheSourceGoneStops(t *testing.T) {
	h := newMoveHarness(t)
	h.src.drop, h.src.dropAfter, h.src.downAfterDrop = "POST handoff/retire", true, true
	m := h.newRun(false, false)
	if m.run(context.Background()) {
		t.Fatal("the run succeeded")
	}
	if !slices.Equal(m.lines, []string{"stopped at: retire; " + migrateRunAgain}) || m.stoppedAt != "retire" {
		t.Fatalf("lines %q, stopped at %q", m.lines, m.stoppedAt)
	}
	if posts := posts(h.src); posts[len(posts)-1] != "POST handoff/retire" {
		t.Fatalf("source requests %q", posts)
	}
}

// A copy on the selected server that imported something for another attempt is discarded before the move goes on: before
// park for a new move, before the state for a parked one (Tables 2 and 3, C39-2).
func TestMigrateDiscardsAClaimedCopy(t *testing.T) {
	for _, parked := range []bool{false, true} {
		t.Run(map[bool]string{false: "new move", true: "parked source"}[parked], func(t *testing.T) {
			h := newMoveHarness(t)
			h.dst.absent = false
			h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr(),
				Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
			next := "park=changed"
			if parked {
				r := &h.src.row
				r.Phase, r.Side, r.Attempt, r.From, r.To = "parked", "source", moveAttempt, h.src.addr(), h.dst.addr()
				r.Volumes = r.Volumes[:1]
				for i := range r.Apps {
					r.Apps[i].Target = r.Apps[i].Release
				}
				h.src.running = map[string]bool{}
				next = "state=ok"
			}
			m := h.newRun(false, false)
			if !m.run(context.Background()) {
				t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
			}
			if !strings.HasPrefix(h.stepLine(), "source=ok key_copy=ok destination=ok decide=ok discard=changed "+next) {
				t.Fatalf("steps = %s", h.stepLine())
			}
			h.assertMoved()
		})
	}
}

// --abort discards, best effort, the selected server's parked copy of a move from the configured agent: the copy of the
// aborted attempt, or any copy from this agent when it holds no move. A copy of another move stays (the abort table).
func TestAbortDiscardsTheTargetCopy(t *testing.T) {
	for _, tc := range []struct {
		name          string
		parked        bool   // the source is parked for moveAttempt
		attempt, from string // the target copy's; from "" is the source's address
		phase         string // the target copy's
		discarded     bool
	}{
		{"a parked move's copy", true, moveAttempt, "", "parked", true},
		{"another attempt's copy", true, otherAttempt, "", "parked", false},
		{"no move, a copy from this agent", false, otherAttempt, "", "parked", true},
		{"no move, a copy from another server", false, otherAttempt, addrC, "parked", false},
		{"no move, an arrived copy from this agent", false, otherAttempt, "", "arrived", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			if tc.parked {
				r := &h.src.row
				r.Phase, r.Side, r.Attempt, r.From, r.To = "parked", "source", moveAttempt, h.src.addr(), h.dst.addr()
				r.Volumes = r.Volumes[:1]
				for i := range r.Apps {
					r.Apps[i].Target = r.Apps[i].Release
				}
				h.src.running = map[string]bool{}
			}
			h.dst.absent = false
			h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: tc.phase, Side: "target", Attempt: tc.attempt, From: cmp.Or(tc.from, h.src.addr()), To: h.dst.addr(),
				Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
			m := h.newRun(true, false)
			if !m.run(context.Background()) {
				t.Fatalf("abort failed: %s %v", h.stepLine(), m.lines)
			}
			want := map[bool]string{true: setup.StatusChanged, false: setup.StatusOK}[tc.discarded]
			var lines []string
			if tc.discarded {
				lines = append(lines, migrateParkedLeft)
			}
			if tc.parked {
				lines = append(lines, migrateStatefulLine)
			}
			if !slices.Equal(m.lines, lines) {
				t.Fatalf("lines = %q, want %q", m.lines, lines)
			}
			discarded := slices.Contains(posts(h.dst), "POST handoff/discard")
			if last := h.steps[len(h.steps)-1]; last.Step != "discard" || last.Status != want || discarded != tc.discarded {
				t.Fatalf("steps = %s, target requests %q", h.stepLine(), posts(h.dst))
			}
			if r := h.dst.row; tc.discarded && (r.Phase != "parked" || r.Side != "target" || r.Attempt != tc.attempt ||
				slices.ContainsFunc(r.Volumes, func(v api.HandoffVolumeStatus) bool { return v.Status == "done" || v.Status == "importing" })) {
				t.Fatalf("the target's copy after the discard: %+v", r)
			}
			if h.src.row.Phase != "" {
				t.Fatalf("source row %+v", h.src.row)
			}
			// Only the selected server's agent says where its copy came from; a copy from another server is read, not
			// discarded.
			if tc.from != "" && (!slices.Contains(h.dst.requests(), "GET handoff") || discarded) {
				t.Fatalf("target requests = %q", h.dst.requests())
			}
		})
	}
}

// A new move asks the selected server for the movable volumes before it parks. One that Docker there holds and that this
// move did not create stops the run and the dry run at decide, named on its own line, before any request that changes
// either agent (plan-471 A1, A2).
func TestForeignVolumeStopsANewMoveBeforePark(t *testing.T) {
	for _, dry := range []bool{false, true} {
		t.Run(map[bool]string{false: "run", true: "dry run"}[dry], func(t *testing.T) {
			h := newMoveHarness(t)
			h.srv.held = map[string]string{"shop-dev-data": ""}
			m := h.newRun(false, dry)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != migrateVolumeInTheWay || m.stoppedAt != "decide" {
				t.Fatalf("steps = %+v, stopped at %q", h.steps, m.stoppedAt)
			}
			if want := []string{"volume shop-dev-data" + migrateForeignVolume}; !slices.Equal(m.lines, want) {
				t.Fatalf("lines = %q, want %q", m.lines, want)
			}
			if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 || !h.src.running["web"] || !h.src.running["db"] {
				t.Fatalf("requests %q %q, source runs %v", posts(h.src), posts(h.dst), h.src.running)
			}
			// The volume that stays on the source is not the move's to check.
			if !slices.Equal(h.srv.asked, []string{"shop-dev-data"}) {
				t.Fatalf("asked %q", h.srv.asked)
			}
		})
	}
}

// When the run first discards the selected server's copy of an earlier attempt, a held volume is accepted only when that
// copy records it as imported and its label is that copy's attempt: exactly what the discard removes (plan-471 A3).
func TestForeignVolumeAndTheDiscardedCopy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		held    map[string]string
		foreign string // the one volume named, "" when the move goes on
	}{
		{"the discarded copy's own volume", map[string]string{"shop-dev-data": otherAttempt}, ""},
		{"a volume the copy does not record", map[string]string{"shop-dev-data": otherAttempt, "shop-dev-logs": otherAttempt}, "shop-dev-logs"},
		{"another attempt's label", map[string]string{"shop-dev-data": "0123456789abcdee"}, "shop-dev-data"},
		{"no label", map[string]string{"shop-dev-data": ""}, "shop-dev-data"},
	} {
		for _, dry := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: ", dry run"}[dry], func(t *testing.T) {
				h := newMoveHarness(t)
				h.src.row.Volumes = append(h.src.row.Volumes, api.HandoffVolumeStatus{Name: "shop-dev-logs", Movable: true})
				h.dst.absent = false
				h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr(),
					Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
				h.srv.held = tc.held
				m := h.newRun(false, dry)
				ok := m.run(context.Background())
				if tc.foreign == "" {
					if !ok {
						t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
					}
					if !dry {
						h.assertMoved()
					}
					return
				}
				if ok || m.stoppedAt != "decide" || !slices.Equal(m.lines, []string{"volume " + tc.foreign + migrateForeignVolume}) {
					t.Fatalf("ok %v, stopped at %q, lines %q", ok, m.stoppedAt, m.lines)
				}
				if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 {
					t.Fatalf("requests %q %q", posts(h.src), posts(h.dst))
				}
			})
		}
	}
}

// A re-run of a move already under way does not check the volumes: the source is stopping or parked, and the agent's
// import refusal guards the copy from there (plan-471 A4).
func TestVolumeCheckOnlyForANewMove(t *testing.T) {
	for _, phase := range []string{"stopping", "parked"} {
		t.Run(phase, func(t *testing.T) {
			h := newMoveHarness(t)
			r := &h.src.row
			r.Phase, r.Side, r.Attempt, r.From, r.To = phase, "source", moveAttempt, h.src.addr(), h.dst.addr()
			r.Volumes = r.Volumes[:1]
			for i := range r.Apps {
				r.Apps[i].Target = r.Apps[i].Release
			}
			h.src.running = map[string]bool{"db": phase == "stopping"}
			h.srv.held = map[string]string{"shop-dev-data": ""}
			m := h.newRun(false, false)
			if !m.run(context.Background()) {
				t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
			}
			h.assertMoved()
			if slices.Contains(h.srv.calls, "volumes") {
				t.Fatalf("server calls = %v", h.srv.calls)
			}
		})
	}
}

// A volume check that could not read the volumes, because Docker does not run there or its kedgr has no helper, lets a dry
// run go on with a line that says so, and stops a real run at decide. Any other failure stops both (plan-471 A7, A8).
func TestVolumeCheckUnchecked(t *testing.T) {
	for _, unchecked := range []error{setup.ErrVolumesDockerStopped, setup.ErrVolumesNoHelper} {
		for _, dry := range []bool{false, true} {
			t.Run(unchecked.Error()+map[bool]string{false: "", true: ", dry run"}[dry], func(t *testing.T) {
				h := newMoveHarness(t)
				h.srv.volumesErr = unchecked
				m := h.newRun(false, dry)
				ok := m.run(context.Background())
				if dry {
					if !ok || !slices.Contains(m.lines, unchecked.Error()+migrateVolumesLater) {
						t.Fatalf("ok %v, lines %q", ok, m.lines)
					}
					return
				}
				if ok || m.stoppedAt != "decide" || h.steps[len(h.steps)-1].Detail != unchecked.Error() || len(posts(h.src)) != 0 {
					t.Fatalf("ok %v, steps %+v, requests %q", ok, h.steps, posts(h.src))
				}
			})
		}
	}
	for _, dry := range []bool{false, true} {
		h := newMoveHarness(t)
		h.srv.volumesErr = errors.New("could not read the volumes on ops@b")
		m := h.newRun(false, dry)
		if m.run(context.Background()) || m.stoppedAt != "decide" || h.steps[len(h.steps)-1].Detail != "could not read the volumes on ops@b" ||
			len(posts(h.src)) != 0 {
			t.Fatalf("dry %v: steps %+v, requests %q", dry, h.steps, posts(h.src))
		}
	}
}

// An environment with no volume to copy asks the selected server nothing.
func TestNoMovableVolumeSkipsTheCheck(t *testing.T) {
	h := newMoveHarness(t)
	h.src.row.Volumes = h.src.row.Volumes[1:]
	m := h.newRun(false, false)
	if !m.run(context.Background()) {
		t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
	}
	if got := strings.Join(h.srv.calls, ","); got != "probe,provision,install" {
		t.Fatalf("server calls = %s", got)
	}
}

// --abort that cannot read the selected server's agent does not discard and does not fail: it says the copy could not be
// read (plan-472 slice 3).
func TestAbortSkipsTheDiscardOfACopyItCannotRead(t *testing.T) {
	h := newMoveHarness(t)
	h.dst.absent = false
	h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr()}
	h.dst.drop, h.dst.downAfterDrop = "GET handoff", true
	m := h.newRun(true, false)
	if !m.run(context.Background()) {
		t.Fatalf("abort failed: %s %v", h.stepLine(), m.lines)
	}
	last := h.steps[len(h.steps)-1]
	if want := "the copy on the selected server could not be read: " + errAgentUnreachable.Error(); last.Step != "discard" ||
		last.Status != setup.StatusSkipped || last.Detail != want {
		t.Fatalf("steps = %+v, want %q", h.steps, want)
	}
	if got := h.dst.requests(); !slices.Equal(got, []string{"GET handoff"}) {
		t.Fatalf("target requests = %q", got)
	}
}

// A discard answered with a success other than 204 is reported as not done: the abort, which is best effort, still
// succeeds, and the stopped copy's claim stays as the agent left it (R472-F3).
func TestAbortReportsAnUnconfirmedDiscard(t *testing.T) {
	h := newMoveHarness(t)
	h.dst.absent = false
	h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr(),
		Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
	h.dst.discardAs = 200
	m := h.newRun(true, false)
	if !m.run(context.Background()) {
		t.Fatalf("abort failed: %s %v", h.stepLine(), m.lines)
	}
	last := h.steps[len(h.steps)-1]
	if want := "the copy on the selected server was not discarded: " + errDiscardUnconfirmed.Error(); last.Step != "discard" ||
		last.Status != setup.StatusSkipped || last.Detail != want {
		t.Fatalf("steps = %+v, want %q", h.steps, want)
	}
	if !slices.Equal(m.lines, []string{migrateParkedLeft}) {
		t.Fatalf("lines = %q", m.lines)
	}
}

// --abort of a restoring source whose answer names no attempt still restores, as the abort table says, but the discard is
// tied to an attempt the answer names: with none it is skipped, and a parked copy of another attempt keeps its claim
// (R472-F6).
func TestAbortRestoringWithoutAnAttemptDiscardsNothing(t *testing.T) {
	h := newMoveHarness(t)
	r := &h.src.row
	r.Phase, r.Side, r.From, r.To = "restoring", "source", h.src.addr(), h.dst.addr()
	r.Volumes = r.Volumes[:1]
	for i := range r.Apps {
		r.Apps[i].Target = r.Apps[i].Release
	}
	h.src.running = map[string]bool{}
	h.dst.absent = false
	h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr(),
		Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
	m := h.newRun(true, false)
	ok := m.run(context.Background())
	if !slices.ContainsFunc(h.steps, func(s setup.StepResult) bool { return s.Step == "restore" && s.Status != setup.StatusFailed }) {
		t.Fatalf("the restore did not run: ok %v, steps %s, lines %q", ok, h.stepLine(), m.lines)
	}
	if got := posts(h.dst); len(got) != 0 {
		t.Fatalf("target requests that change something: %q (steps %s)", got, h.stepLine())
	}
	if v := h.dst.row.Volumes[0]; v.Status != "done" {
		t.Fatalf("the target's claim after the abort: %+v", v)
	}
	last := h.steps[len(h.steps)-1]
	if !ok || last.Step != "discard" || last.Status != setup.StatusSkipped || last.Detail != migrateAbortMoveUnconfirmed {
		t.Fatalf("ok %v, steps = %+v", ok, h.steps)
	}
}

// --abort discards a copy of any attempt only on the configured agent's clear answer that it holds no move. A partial
// answer, here an attempt without a phase, confirms nothing, so the selected server's parked copy of another attempt is not
// even read (R472-F2).
func TestAbortSkipsTheDiscardOnAPartialSourceAnswer(t *testing.T) {
	h := newMoveHarness(t)
	h.src.row.Attempt = moveAttempt
	h.dst.absent = false
	h.dst.row = api.HandoffStatus{KeyID: h.src.row.KeyID, Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr(),
		Volumes: []api.HandoffVolumeStatus{{Name: "shop-dev-data", Movable: true, Status: "done"}}}
	m := h.newRun(true, false)
	if !m.run(context.Background()) {
		t.Fatalf("abort failed: %s %v", h.stepLine(), m.lines)
	}
	last := h.steps[len(h.steps)-1]
	if last.Step != "discard" || last.Status != setup.StatusSkipped || last.Detail != migrateAbortMoveUnconfirmed {
		t.Fatalf("steps = %+v", h.steps)
	}
	if got := posts(h.dst); len(got) != 0 {
		t.Fatalf("target requests that change something: %q", got)
	}
	if len(m.lines) != 0 {
		t.Fatalf("lines = %q", m.lines)
	}
	if v := h.dst.row.Volumes[0]; v.Status != "done" {
		t.Fatalf("the target's claim after the abort: %+v", v)
	}
}

// A run that continues a parked move an earlier run installed skips the install, so it confirms the target's parked copy
// only before discarding what it imported; a rollback still says the copy stays (plan-472 slice 4).
func TestMigrateResumedParkSaysTheCopyStays(t *testing.T) {
	h := newMoveHarness(t)
	r := &h.src.row
	r.Phase, r.Side, r.Attempt, r.From, r.To = "parked", "source", moveAttempt, h.src.addr(), h.dst.addr()
	r.Volumes = r.Volumes[:1]
	for i := range r.Apps {
		r.Apps[i].Target = r.Apps[i].Release
	}
	h.src.running = map[string]bool{}
	h.dst.adopt(h.src)
	h.dst.failPull = true
	m := h.newRun(false, false)
	if m.run(context.Background()) {
		t.Fatal("the run succeeded")
	}
	if got := h.stepLine(); strings.Contains(got, "state=") || !strings.Contains(got, "pull=failed") || !strings.HasSuffix(got, "discard=changed") {
		t.Fatalf("steps = %s", got)
	}
	if want := []string{migrateRestored, migrateParkedLeft, migrateStatefulLine}; !slices.Equal(m.lines, want) {
		t.Fatalf("lines = %q, want %q", m.lines, want)
	}
}

// afterInstall is a selected server whose install runs then once it is done.
type afterInstall struct {
	migrateServer
	then func()
}

func (s afterInstall) install(ctx context.Context, moved movedState, token string) bool {
	ok := s.migrateServer.install(ctx, moved, token)
	s.then()
	return ok
}

// Recovery that finds the source holding no move restores nothing, but a run that confirmed the target's parked copy of
// its move still says the copy stays there; one that confirmed no copy says only that the move stopped (plan-472).
func TestRecoveryWithNoMoveSaysTheCopyStays(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(h *moveHarness)
		step  string
		lines []string
	}{
		{"an installed copy", func(h *moveHarness) { h.dst.failPull = true }, "pull", []string{migrateRestored, migrateParkedLeft}},
		{"an install that leaves another copy", func(h *moveHarness) { h.srv.installOther = true }, "install", []string{migrateRestored}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			tc.edit(h)
			m := h.newRun(false, false)
			server := m.server
			m.server = func(c api.HandoffStatus, keyFile string) (migrateServer, error) {
				s, err := server(c, keyFile)
				// The source gives the move up elsewhere while this run installs: recovery finds no move.
				return afterInstall{s, func() {
					h.src.locked(func() { h.src.row = movingRow() })
				}}, err
			}
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if failed := h.steps[slices.IndexFunc(h.steps, func(r setup.StepResult) bool { return r.Status == setup.StatusFailed })]; failed.Step != tc.step {
				t.Fatalf("steps = %s", h.stepLine())
			}
			if !slices.Equal(m.lines, tc.lines) || slices.Contains(posts(h.src), "POST handoff/resume") {
				t.Fatalf("lines = %q, want %q; source requests %q", m.lines, tc.lines, posts(h.src))
			}
		})
	}
}

// Before park, a new move refuses each app whose target release pins placement.server to a server other than the new
// server's agent name, in both real and dry runs, leaving nothing parked. Matching is exact (case-sensitive), as
// placement.go serverNode looks up pc.node[server] by exact name. An old source agent that does not report pins is not
// refused; a dry run notes that the pins could not be checked.
func TestPlacementPinPreParkCheck(t *testing.T) {
	const wantDetail = "an app's placement does not match the new server"
	for _, dry := range []bool{false, true} {
		suffix := map[bool]string{false: "", true: ", dry run"}[dry]
		for _, targetName := range []string{"b", "A"} {
			t.Run("mismatched server "+targetName+" refuses at decide"+suffix, func(t *testing.T) {
				h := newMoveHarness(t)
				h.src.row.PinsChecked = true
				h.src.row.Apps[0].Servers = []string{"a"}
				h.srv.server = targetName
				m := h.newRun(false, dry)
				if m.run(context.Background()) {
					t.Fatal("the run succeeded")
				}
				if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != wantDetail || m.stoppedAt != "decide" {
					t.Fatalf("steps = %+v, stopped at %q, want detail %q", h.steps, m.stoppedAt, wantDetail)
				}
				wantLine := "app web: its placement names server a, but the new server's agent is named " + targetName + ": deploy the app without placement.server before the move"
				if !slices.Equal(m.lines, []string{wantLine}) {
					t.Fatalf("lines = %q, want %q", m.lines, []string{wantLine})
				}
				if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 || !h.src.running["web"] || !h.src.running["db"] {
					t.Fatalf("requests %q %q, source runs %v", posts(h.src), posts(h.dst), h.src.running)
				}
			})
		}
		t.Run("managed ingress connector gets ingress apply remedy"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			h.src.row.Apps = append(h.src.row.Apps, api.HandoffAppStatus{Name: manifest.ConnectorAppName, Release: 7, Startable: true, Servers: []string{"a"}})
			h.srv.server = "b"
			m := h.newRun(false, dry)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != wantDetail || m.stoppedAt != "decide" {
				t.Fatalf("steps = %+v, stopped at %q, want detail %q", h.steps, m.stoppedAt, wantDetail)
			}
			wantLine := "app ingress: its placement names server a, but the new server's agent is named b: remove ingress.cloudflare.placement.server and run kedgr ingress apply before the move"
			if !slices.Equal(m.lines, []string{wantLine}) {
				t.Fatalf("lines = %q, want %q", m.lines, []string{wantLine})
			}
			if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 {
				t.Fatalf("requests %q %q", posts(h.src), posts(h.dst))
			}
		})
		t.Run("multiple mismatched apps emit one line per app"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			h.src.row.Apps[0].Servers = []string{"a"}
			h.src.row.Apps[1].Servers = []string{"a"}
			h.srv.server = "b"
			m := h.newRun(false, dry)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if m.stoppedAt != "decide" || len(m.lines) != 2 || !strings.HasPrefix(m.lines[0], "app web: ") || !strings.HasPrefix(m.lines[1], "app db: ") {
				t.Fatalf("stopped at %q, lines = %q", m.stoppedAt, m.lines)
			}
			if len(posts(h.src)) != 0 {
				t.Fatalf("source requests = %q", posts(h.src))
			}
		})
		t.Run("exact matching server passes"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			h.src.row.Apps[0].Servers = []string{"a"}
			h.srv.server = "a"
			m := h.newRun(false, dry)
			if !m.run(context.Background()) {
				t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
			}
			if !dry {
				h.assertMoved()
			}
		})
		t.Run("old source without pin reporting"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = false
			h.srv.server = "b"
			m := h.newRun(false, dry)
			if !m.run(context.Background()) {
				t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
			}
			if dry {
				if !slices.Contains(m.lines, migratePinsUnchecked) {
					t.Fatalf("dry run lines = %q, want %q", m.lines, migratePinsUnchecked)
				}
				return
			}
			if slices.Contains(m.lines, migratePinsUnchecked) {
				t.Fatalf("real run lines unexpectedly contain %q: %q", migratePinsUnchecked, m.lines)
			}
			h.assertMoved()
		})
	}
	t.Run("stopping source re-run is not re-checked", func(t *testing.T) {
		h := newMoveHarness(t)
		r := &h.src.row
		r.PinsChecked = true
		r.Phase, r.Side, r.Attempt, r.From, r.To = "stopping", "source", moveAttempt, h.src.addr(), h.dst.addr()
		r.Volumes = r.Volumes[:1]
		r.Apps[0].Servers = []string{"a"}
		for i := range r.Apps {
			r.Apps[i].Target = r.Apps[i].Release
		}
		h.src.running["web"] = false
		h.srv.server = "b"
		m := h.newRun(false, false)
		if !m.run(context.Background()) {
			t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
		}
		h.assertMoved()
	})
}

// Before park, a new move refuses each app role (or the managed ingress connector) whose target release requires
// placement labels the new server's Swarm node lacks or mismatches (key exact, value case-insensitive, plus
// kedgr.server=<new agent name>), in both real and dry runs, without probing node labels when no app has labelled
// placement.
func TestPlacementLabelsPreParkCheck(t *testing.T) {
	const wantDetail = "an app's placement does not match the new server"
	for _, dry := range []bool{false, true} {
		suffix := map[bool]string{false: "", true: ", dry run"}[dry]
		for name, nodeLabels := range map[string]map[string]string{
			"missing label":     {},
			"wrong label value": {"tier": "db"},
			"wrong key case":    {"TIER": "api"},
		} {
			t.Run(name+" refuses at decide"+suffix, func(t *testing.T) {
				h := newMoveHarness(t)
				h.src.row.PinsChecked = true
				h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
				h.srv.server = "b"
				h.srv.labels = nodeLabels
				m := h.newRun(false, dry)
				if m.run(context.Background()) {
					t.Fatal("the run succeeded")
				}
				if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != wantDetail || m.stoppedAt != "decide" {
					t.Fatalf("steps = %+v, stopped at %q, want detail %q", h.steps, m.stoppedAt, wantDetail)
				}
				wantLine := "app web role api: its placement needs labels tier=api, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move"
				if !slices.Equal(m.lines, []string{wantLine}) {
					t.Fatalf("lines = %q, want %q", m.lines, []string{wantLine})
				}
				if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 || !h.src.running["web"] || !h.src.running["db"] {
					t.Fatalf("requests %q %q, source runs %v", posts(h.src), posts(h.dst), h.src.running)
				}
			})
		}
		t.Run("matching label value ignoring case passes"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
			h.srv.server = "b"
			h.srv.labels = map[string]string{"tier": "API"}
			m := h.newRun(false, dry)
			if !m.run(context.Background()) {
				t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
			}
			if !dry {
				h.assertMoved()
			}
		})
		t.Run("multiple missing labels listed sorted comma-separated"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"zone": "eu", "tier": "api", "env": "prod"}}}
			h.srv.server = "b"
			h.srv.labels = map[string]string{"env": "PROD"}
			m := h.newRun(false, dry)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			wantLine := "app web role api: its placement needs labels tier=api, zone=eu, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move"
			if !slices.Equal(m.lines, []string{wantLine}) {
				t.Fatalf("lines = %q, want %q", m.lines, []string{wantLine})
			}
		})
		t.Run("managed ingress connector gets ingress apply remedy"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			h.src.row.Apps = append(h.src.row.Apps, api.HandoffAppStatus{
				Name:      manifest.ConnectorAppName,
				Release:   7,
				Startable: true,
				Labels:    []api.HandoffPlacementLabels{{Labels: map[string]string{"tier": "edge"}}},
			})
			h.srv.server = "b"
			h.srv.labels = map[string]string{}
			m := h.newRun(false, dry)
			if m.run(context.Background()) {
				t.Fatal("the run succeeded")
			}
			if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != wantDetail || m.stoppedAt != "decide" {
				t.Fatalf("steps = %+v, stopped at %q, want detail %q", h.steps, m.stoppedAt, wantDetail)
			}
			wantLine := "app ingress: its placement needs labels tier=edge, which the new server's node lacks: label the new server's node with docker node update --label-add, or remove ingress.cloudflare.placement.labels and run kedgr ingress apply, before the move"
			if !slices.Equal(m.lines, []string{wantLine}) {
				t.Fatalf("lines = %q, want %q", m.lines, []string{wantLine})
			}
			if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 {
				t.Fatalf("requests %q %q", posts(h.src), posts(h.dst))
			}
		})
		t.Run("kedgr.server label passes via added target agent name"+suffix, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"kedgr.server": "b"}}}
			h.srv.server = "b"
			h.srv.labels = map[string]string{"kedgr.server": "stale-old"}
			m := h.newRun(false, dry)
			if !m.run(context.Background()) {
				t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
			}
			if !dry {
				h.assertMoved()
			}
		})
	}
	t.Run("no labelled placement does not probe node labels", func(t *testing.T) {
		for name, servers := range map[string][]string{"unpinned": nil, "server pin only": {"a"}} {
			t.Run(name, func(t *testing.T) {
				h := newMoveHarness(t)
				h.src.row.PinsChecked = true
				h.src.row.Apps[0].Servers = servers
				h.srv.server = "a"
				h.srv.labelsErr = errors.New("should not probe labels")
				m := h.newRun(false, true)
				if !m.run(context.Background()) {
					t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
				}
				if slices.Contains(h.srv.calls, "node_labels") {
					t.Fatalf("calls = %q, must not probe node_labels", h.srv.calls)
				}
			})
		}
	})
	t.Run("invalid label value is not echoed in refusal line", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "bad value\x1b"}}}
		h.srv.server = "b"
		h.srv.labels = map[string]string{}
		m := h.newRun(false, true)
		if m.run(context.Background()) {
			t.Fatal("the run succeeded")
		}
		if m.stoppedAt != "decide" || len(m.lines) != 1 || strings.Contains(m.lines[0], "bad value") {
			t.Fatalf("stopped at %q, lines = %q", m.stoppedAt, m.lines)
		}
	})
	t.Run("old source without pin reporting does not refuse or probe labels", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = false
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.server = "b"
		h.srv.labelsErr = errors.New("should not probe labels")
		m := h.newRun(false, false)
		if !m.run(context.Background()) {
			t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
		}
		if slices.Contains(h.srv.calls, "node_labels") {
			t.Fatalf("calls = %q, must not probe node_labels", h.srv.calls)
		}
		h.assertMoved()
	})
	t.Run("stopped Docker on dry run notes labels unchecked and passes", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.server = "b"
		h.srv.labelsErr = setup.ErrLabelsDockerStopped
		m := h.newRun(false, true)
		if !m.run(context.Background()) {
			t.Fatalf("dry run failed: %s %v", h.stepLine(), m.lines)
		}
		want := setup.ErrLabelsDockerStopped.Error() + migrateVolumesLater
		if !slices.Contains(m.lines, want) {
			t.Fatalf("dry run lines = %q, want %q", m.lines, want)
		}
	})
	t.Run("stopped Docker on dry run still refuses mismatched placement.server", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Servers = []string{"a"}
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.server = "b"
		h.srv.labelsErr = setup.ErrLabelsDockerStopped
		m := h.newRun(false, true)
		if m.run(context.Background()) {
			t.Fatal("dry run succeeded despite server mismatch")
		}
		if m.stoppedAt != "decide" {
			t.Fatalf("stopped at %q, want decide", m.stoppedAt)
		}
		wantUnchecked := setup.ErrLabelsDockerStopped.Error() + migrateVolumesLater
		wantServer := "app web: its placement names server a, but the new server's agent is named b: deploy the app without placement.server before the move"
		if !slices.Equal(m.lines, []string{wantUnchecked, wantServer}) {
			t.Fatalf("lines = %q, want %q", m.lines, []string{wantUnchecked, wantServer})
		}
	})
	t.Run("stopped Docker on real run refuses at decide", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.server = "b"
		h.srv.labelsErr = setup.ErrLabelsDockerStopped
		m := h.newRun(false, false)
		if m.run(context.Background()) {
			t.Fatal("real run succeeded")
		}
		if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != setup.ErrLabelsDockerStopped.Error() || m.stoppedAt != "decide" {
			t.Fatalf("steps = %+v, stopped at %q", h.steps, m.stoppedAt)
		}
		if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 {
			t.Fatalf("requests %q %q", posts(h.src), posts(h.dst))
		}
	})
}
