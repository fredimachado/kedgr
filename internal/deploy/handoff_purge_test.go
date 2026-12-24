package deploy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

// purgeDocker holds named volumes, refuses one removal of each name in failOnce, and records every removal.
type purgeDocker struct {
	engineAndHost
	mu       sync.Mutex
	volumes  map[string]engine.VolumeInfo
	failOnce map[string]bool
	removed  []string
	// onInspect and onRemove, when set, run before the call they name. Their error is the call's answer.
	onInspect func(name string) error
	onRemove  func(ctx context.Context, name string) error
}

func (d *purgeDocker) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
	if d.onInspect != nil {
		if err := d.onInspect(name); err != nil {
			return engine.VolumeInfo{}, err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	v, ok := d.volumes[name]
	if !ok {
		return engine.VolumeInfo{}, &engine.StatusError{Code: 404}
	}
	return v, nil
}

func (d *purgeDocker) VolumeExists(_ context.Context, name string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.volumes[name]
	return ok, nil
}

func (d *purgeDocker) RemoveVolume(ctx context.Context, name string) error {
	if d.onRemove != nil {
		if err := d.onRemove(ctx, name); err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failOnce[name] {
		delete(d.failOnce, name)
		return errors.New("docker refused the request")
	}
	if _, ok := d.volumes[name]; !ok {
		return &engine.StatusError{Code: 404}
	}
	delete(d.volumes, name)
	d.removed = append(d.removed, name)
	return nil
}

func (d *purgeDocker) removals() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.removed)
}

// purgeFixture is a moved source whose completion is stored, with the recorded volumes vols; Docker holds each of them as
// recorded unless the test changes it.
type purgeFixture struct {
	t      *testing.T
	ctrl   *Controller
	docker *purgeDocker
	dir    string // the state directory
}

func newPurgeFixture(t *testing.T, completed bool, vols ...state.HandoffVolume) *purgeFixture {
	t.Helper()
	dir := t.TempDir()
	s := openStoreWithOpener(t, dir, state.OpenForTest)
	ctx := context.Background()
	h := state.Handoff{Phase: state.HandoffMoved, Side: state.HandoffSource, Attempt: moveAttempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if completed {
		h.Completion, h.CompletionAttempt, h.CompletionFrom, h.CompletionTo = []byte("sealed"), h.Attempt, h.From, h.To
	}
	if err := s.SetHandoffForTest(ctx, h); err != nil {
		t.Fatal(err)
	}
	d := &purgeDocker{volumes: map[string]engine.VolumeInfo{}, failOnce: map[string]bool{}}
	for _, v := range vols {
		if err := s.SetHandoffVolumeForTest(ctx, v); err != nil {
			t.Fatal(err)
		}
		d.volumes[v.Name] = engine.VolumeInfo{Driver: "local", Labels: maps.Clone(v.Labels), CreatedAt: v.Created}
	}
	return &purgeFixture{t: t, ctrl: &Controller{Store: s, Engine: soleNode(d), Hosts: hostOf(d), Environment: "test"}, docker: d, dir: dir}
}

func (f *purgeFixture) purge() error {
	return f.ctrl.PurgeHandoff(context.Background(), state.Actor{ID: "admin"}, moveAttempt)
}

// statuses is each recorded volume's status by name.
func (f *purgeFixture) statuses() map[string]string {
	f.t.Helper()
	vols, err := f.ctrl.Store.HandoffVolumes(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]string{}
	for _, v := range vols {
		out[v.Name] = v.Status
	}
	return out
}

func (f *purgeFixture) phase() state.HandoffPhase {
	f.t.Helper()
	h, _, err := f.ctrl.Store.Handoff(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return h.Phase
}

var (
	purgeData  = state.HandoffVolume{Name: "demo-test_data", Labels: map[string]string{"kedgr.environment": "test"}, Created: "2026-12-01T10:00:00Z"}
	purgeCache = state.HandoffVolume{Name: "shop-db_cache", Labels: map[string]string{"com.docker.compose.project": "shop-db"}, Created: "2026-12-01T10:00:01Z"}
)

// A purge needs the target's completion stored first; without it nothing is removed (plan-39 N39-7).
func TestPurgeRefusedWithoutStoredCompletion(t *testing.T) {
	f := newPurgeFixture(t, false, purgeData)
	wantConflict(t, "purge without a completion", f.purge(), errPurgeState.Text())
	if got := f.docker.removals(); len(got) != 0 {
		t.Fatalf("removed %v", got)
	}
}

// A volume recreated under a recorded name since park, with another creation time or other labels, is someone else's:
// it is kept and recorded foreign, while the recorded one is removed, and the move ends cleared (plan-39 C39-2).
func TestPurgeKeepsReplacementVolume(t *testing.T) {
	f := newPurgeFixture(t, true, purgeData, purgeCache)
	replaced := f.docker.volumes[purgeCache.Name]
	replaced.CreatedAt = "2026-12-02T08:00:00Z"
	f.docker.volumes[purgeCache.Name] = replaced
	if err := f.purge(); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if got := f.docker.removals(); !slices.Equal(got, []string{purgeData.Name}) {
		t.Fatalf("removed %v, want only %s", got, purgeData.Name)
	}
	if got := f.statuses(); got[purgeData.Name] != state.VolumePurged || got[purgeCache.Name] != state.VolumeForeign {
		t.Fatalf("statuses %v", got)
	}
	if p := f.phase(); p != state.HandoffCleared {
		t.Fatalf("phase %s, want cleared", p)
	}

	relabelled := newPurgeFixture(t, true, purgeData)
	v := relabelled.docker.volumes[purgeData.Name]
	v.Labels = map[string]string{"kedgr.environment": "other"}
	relabelled.docker.volumes[purgeData.Name] = v
	if err := relabelled.purge(); err != nil || len(relabelled.docker.removals()) != 0 || relabelled.statuses()[purgeData.Name] != state.VolumeForeign {
		t.Fatalf("purge of a relabelled volume: %v, removed %v", err, relabelled.docker.removals())
	}
}

// A purge removes only a volume it can prove is the recorded one (sameVolume): no creation time on either side, or the
// recorded time and labels on a volume that no longer holds its own data, is not proof. Such a volume is kept and recorded
// foreign, and the move still ends cleared.
func TestPurgeKeepsVolumeWithoutPositiveIdentity(t *testing.T) {
	for name, change := range map[string]func(*state.HandoffVolume, *engine.VolumeInfo){
		"no creation time on either":   func(r *state.HandoffVolume, v *engine.VolumeInfo) { r.Created, v.CreatedAt = "", "" },
		"no creation time recorded":    func(r *state.HandoffVolume, _ *engine.VolumeInfo) { r.Created = "" },
		"no creation time from Docker": func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.CreatedAt = "" },
		"another driver":               func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.Driver = "rexray/ebs" },
		"a bind option":                func(_ *state.HandoffVolume, v *engine.VolumeInfo) { v.Options = map[string]string{"o": "rbind"} },
		"a device": func(_ *state.HandoffVolume, v *engine.VolumeInfo) {
			v.Options = map[string]string{"device": "/srv/data"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			rec := purgeData
			rec.Labels = maps.Clone(purgeData.Labels)
			live := engine.VolumeInfo{Driver: "local", Labels: maps.Clone(rec.Labels), CreatedAt: rec.Created}
			change(&rec, &live)
			f := newPurgeFixture(t, true, rec)
			f.docker.volumes[rec.Name] = live
			if err := f.purge(); err != nil {
				t.Fatalf("purge: %v", err)
			}
			if got := f.docker.removals(); len(got) != 0 {
				t.Fatalf("removed %v", got)
			}
			if got := f.statuses()[rec.Name]; got != state.VolumeForeign {
				t.Fatalf("status %q, want foreign", got)
			}
			if p := f.phase(); p != state.HandoffCleared {
				t.Fatalf("phase %s, want cleared", p)
			}
		})
	}
}

// A volume already gone counts as purged. A purge interrupted after its first volume is run again: it keeps what it
// recorded, removes the rest, and then clears (plan-39 C39-15).
func TestPurgeResumable(t *testing.T) {
	f := newPurgeFixture(t, true, purgeData, purgeCache)
	f.docker.failOnce[purgeCache.Name] = true
	// The purge runs only from kedgr migrate --cleanup, so its refusal names that command (council PB-F2).
	var refusal Refusal
	if err := f.purge(); !errors.As(err, &refusal) || refusal.Text() != "a volume of the moved copy could not be removed: run kedgr migrate --cleanup again" {
		t.Fatalf("purge with a removal Docker refused: %v", err)
	}
	if got := f.statuses(); got[purgeData.Name] != state.VolumePurged || got[purgeCache.Name] != "" {
		t.Fatalf("statuses after the interruption %v", got)
	}
	if p := f.phase(); p != state.HandoffMoved {
		t.Fatalf("phase %s, want still moved", p)
	}
	if err := f.purge(); err != nil {
		t.Fatalf("purge again: %v", err)
	}
	if got := f.statuses(); got[purgeData.Name] != state.VolumePurged || got[purgeCache.Name] != state.VolumePurged {
		t.Fatalf("statuses %v", got)
	}
	if p := f.phase(); p != state.HandoffCleared {
		t.Fatalf("phase %s, want cleared", p)
	}
	if err := f.purge(); err != nil {
		t.Fatalf("purge of a cleared source: %v", err)
	}

	gone := newPurgeFixture(t, true, purgeData)
	delete(gone.docker.volumes, purgeData.Name)
	if err := gone.purge(); err != nil || gone.statuses()[purgeData.Name] != state.VolumePurged || gone.phase() != state.HandoffCleared {
		t.Fatalf("purge of a volume already gone: %v %v", err, gone.statuses())
	}
}

// A source holds a second attempt with no completion of its own: the state table refuses a completion that is not the
// row's own (one of an earlier attempt between the same addresses, or facts of this attempt naming other addresses), and
// a server that was the first move's target drops that move's completion when it parks again. Neither attempt purges it
// and nothing is removed; once the second attempt's own completion is stored, only that attempt purges it (plan-39 A8-4,
// review S8-F10).
func TestPurgeNeedsTheSecondMovesOwnCompletion(t *testing.T) {
	const first = "00112233445566aa"
	f := newPurgeFixture(t, false, purgeData)
	ctx := context.Background()
	h, _, err := f.ctrl.Store.Handoff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.Completion = []byte("sealed")
	for _, stale := range [][3]string{{first, h.From, h.To}, {first, "10.0.0.0:7443", h.From}, {h.Attempt, "10.0.0.0:7443", h.From}} {
		h.CompletionAttempt, h.CompletionFrom, h.CompletionTo = stale[0], stale[1], stale[2]
		if err := f.ctrl.Store.SetHandoffForTest(ctx, h); err == nil || !strings.Contains(err.Error(), "CHECK constraint failed") {
			t.Fatalf("a completion of %q: error %v, want the table to refuse it", stale, err)
		}
		wantConflict(t, "purge by the second attempt without its completion", f.purge(), errPurgeState.Text())
		wantConflict(t, "purge by the first attempt", f.ctrl.PurgeHandoff(ctx, state.Actor{ID: "admin"}, first), errPurgeState.Text())
	}
	if got := f.docker.removals(); len(got) != 0 {
		t.Fatalf("removed %v", got)
	}
	h.CompletionAttempt, h.CompletionFrom, h.CompletionTo = h.Attempt, h.From, h.To
	if err := f.ctrl.Store.SetHandoffForTest(ctx, h); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "purge by the first attempt after the second completion", f.ctrl.PurgeHandoff(ctx, state.Actor{ID: "admin"}, first), errPurgeState.Text())
	if err := f.purge(); err != nil {
		t.Fatal(err)
	}
	if got := f.phase(); got != state.HandoffCleared {
		t.Fatalf("phase %q, want cleared", got)
	}
}

var (
	purgeAdmin = Actor{ID: "admin", Name: "Ada", Remote: "10.0.0.5", Admin: true}
	purgeLogs  = state.HandoffVolume{Name: "worker-logs", Labels: map[string]string{"kedgr.environment": "test"}, Created: "2026-12-01T10:00:02Z"}
)

func purgeRequest(id string) Request {
	return Request{DeployRequest: api.DeployRequest{RequestID: id}}
}

// ended is the operation id once its worker has ended.
func (f *purgeFixture) ended(id string) state.Operation {
	f.t.Helper()
	if err := f.ctrl.Drain(context.Background()); err != nil {
		f.t.Fatal(err)
	}
	op, err := f.ctrl.Store.Operation(context.Background(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return op
}

// operate runs a purge as an operation to its end.
func (f *purgeFixture) operate(requestID string) state.Operation {
	f.t.Helper()
	op, err := f.ctrl.HandoffPurge(context.Background(), purgeAdmin, purgeRequest(requestID), moveAttempt)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.ended(op.ID)
}

// unlocked checks that no operation holds the environment's deploy lock.
func (f *purgeFixture) unlocked() {
	f.t.Helper()
	if l, err := f.ctrl.Store.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		f.t.Fatalf("the environment is locked: %+v %v", l, err)
	}
}

// A purge runs as an operation that outlives the request that admitted it: three removals of 90 s each finish after the
// request is gone. It holds the deploy lock until it has cleared the move, and the clear is the actor's (#462).
func TestHandoffPurgeIsAnOperation(t *testing.T) {
	f := newPurgeFixture(t, true, purgeData, purgeCache, purgeLogs)
	var id string
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan string, 3)
		f.docker.onRemove = func(ctx context.Context, name string) error {
			entered <- name
			select {
			case <-time.After(90 * time.Second):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		start := time.Now()
		request, disconnect := context.WithCancel(t.Context())
		op, err := f.ctrl.HandoffPurge(request, purgeAdmin, purgeRequest("purge"), moveAttempt)
		if err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(start); waited != 0 || op.Kind != "handoff_purge" || op.State != "running" {
			t.Fatalf("admission %+v after %v, want a running handoff_purge at once", op, waited)
		}
		id = op.ID
		<-entered
		disconnect()
		if l, err := f.ctrl.Store.Lock(t.Context()); err != nil || l.OperationID != op.ID {
			t.Fatalf("lock %+v %v, want the purge to hold it", l, err)
		}
		if p := f.phase(); p != state.HandoffMoved {
			t.Fatalf("phase %s during the purge, want moved", p)
		}
		// A failure-only watchdog, in fake time.
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != 270*time.Second {
			t.Errorf("the purge took %v, want three removals of 90s", took)
		}
	})
	if op := f.ended(id); op.State != "succeeded" {
		t.Fatalf("purge %+v, want it succeeded", op)
	}
	if got := f.docker.removals(); !slices.Equal(got, []string{purgeData.Name, purgeCache.Name, purgeLogs.Name}) {
		t.Fatalf("removed %v", got)
	}
	if p := f.phase(); p != state.HandoffCleared {
		t.Fatalf("phase %s, want cleared", p)
	}
	f.unlocked()
	events, err := f.ctrl.Store.EventsAfter(t.Context(), id, 0, 10)
	if err != nil || len(events) != 2 || events[0].Kind != "accepted" || events[1].Kind != "succeeded" {
		t.Fatalf("events %+v %v, want accepted and succeeded", events, err)
	}
	audit, err := f.ctrl.Store.AuditLog(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range audit {
		got = append(got, fmt.Sprintf("%s %s by %s %s %s", a.Action, a.Outcome, a.ActorID, a.ActorName, a.Remote))
	}
	const by = " by admin Ada 10.0.0.5"
	if want := []string{"handoff_purge succeeded" + by, "handoff_clear succeeded" + by, "handoff_purge accepted" + by}; !slices.Equal(got, want) {
		t.Fatalf("audit %q, want %q", got, want)
	}
}

// A purge that may not run is refused before anything is admitted: no operation exists, nothing is removed and the
// environment is not locked.
func TestHandoffPurgeAdmissionRefusals(t *testing.T) {
	row := func(change func(*state.Handoff)) func(*testing.T, *purgeFixture) {
		return func(t *testing.T, f *purgeFixture) {
			h, _, err := f.ctrl.Store.Handoff(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			change(&h)
			if err := f.ctrl.Store.SetHandoffForTest(t.Context(), h); err != nil {
				t.Fatal(err)
			}
		}
	}
	nodes := func(list ...engine.Node) func(*testing.T, *purgeFixture) {
		return func(_ *testing.T, f *purgeFixture) {
			f.ctrl.Engine = purgeNodes{Engine: f.docker, nodes: list}
			f.ctrl.Hosts = namedNodes{Hosts: f.ctrl.Hosts, names: map[string]string{"n1": "test", "n2": "b"}}
		}
	}
	own := readyLabelled("n1", "test", map[string]string{"kedgr.server": "test"})
	other := readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"})
	for _, tc := range []struct {
		name  string
		edit  func(*testing.T, *purgeFixture)
		actor Actor
		want  string
	}{
		{"no engine", func(_ *testing.T, f *purgeFixture) { f.ctrl.Engine = nil }, purgeAdmin, errHostsUnavailable.Error()},
		{"several servers", nodes(own, other), purgeAdmin, errMigrateOneServer.Text()},
		{"another server's node alone", nodes(other), purgeAdmin, errPlacementCheck.Text()},
		{"not an administrator", nil, Actor{ID: "ci"}, "administrator required"},
		{"another attempt", row(func(h *state.Handoff) { h.Attempt, h.CompletionAttempt = "00112233445566aa", "00112233445566aa" }), purgeAdmin, errPurgeState.Text()},
		{"the target's side", row(func(h *state.Handoff) {
			h.Side, h.Phase, h.Receipt, h.SnapshotSHA256 = state.HandoffTarget, state.HandoffArrived, nil, strings.Repeat("a", 64)
		}), purgeAdmin, errPurgeState.Text()},
		{"a parked source", row(func(h *state.Handoff) {
			h.Phase, h.Receipt = state.HandoffParked, nil
			h.Completion, h.CompletionAttempt, h.CompletionFrom, h.CompletionTo = nil, "", "", ""
		}), purgeAdmin, errPurgeState.Text()},
		{"no completion", row(func(h *state.Handoff) {
			h.Completion, h.CompletionAttempt, h.CompletionFrom, h.CompletionTo = nil, "", "", ""
		}), purgeAdmin, errPurgeState.Text()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPurgeFixture(t, true, purgeData)
			if tc.edit != nil {
				tc.edit(t, f)
			}
			_, err := f.ctrl.HandoffPurge(t.Context(), tc.actor, purgeRequest("purge"), moveAttempt)
			f.refusedPurge(err, tc.want)
		})
	}
	t.Run("no move", func(t *testing.T) {
		f := newPurgeFixture(t, true)
		f.ctrl.Store = openStore(t)
		_, err := f.ctrl.HandoffPurge(t.Context(), purgeAdmin, purgeRequest("purge"), moveAttempt)
		f.refusedPurge(err, errPurgeState.Text())
	})
}

func (f *purgeFixture) refusedPurge(err error, want string) {
	f.t.Helper()
	if errText(err) != want {
		f.t.Fatalf("purge: %v, want %q", err, want)
	}
	if _, err := f.ctrl.Store.OperationForRequest(context.Background(), "purge"); !errors.Is(err, sql.ErrNoRows) {
		f.t.Fatalf("a refused purge was admitted: %v", err)
	}
	if got := f.docker.removals(); len(got) != 0 {
		f.t.Fatalf("a refused purge removed %v", got)
	}
	f.unlocked()
}

// purgeNodes is a purge fixture's Docker in a cluster that lists nodes.
type purgeNodes struct {
	Engine
	nodes []engine.Node
}

func (p purgeNodes) Nodes(context.Context) ([]engine.Node, error) { return p.nodes, nil }

// While a purge runs, a second one is refused with text that says so and when to try again, and starts no worker. A
// conflict with any other holder of the deploy lock keeps its own error.
func TestHandoffPurgeConflict(t *testing.T) {
	f := newPurgeFixture(t, true, purgeData, purgeCache)
	entered, release := make(chan string, 3), make(chan struct{})
	f.docker.onRemove = func(_ context.Context, name string) error {
		entered <- name
		<-release
		return nil
	}
	free := sync.OnceFunc(func() { close(release) })
	defer free()
	first, err := f.ctrl.HandoffPurge(t.Context(), purgeAdmin, purgeRequest("first"), moveAttempt)
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	_, err = f.ctrl.HandoffPurge(t.Context(), purgeAdmin, purgeRequest("second"), moveAttempt)
	wantConflict(t, "a purge during another", err, "an earlier purge of the moved volumes is still running: run kedgr migrate --cleanup again when it has finished")
	if _, err := f.ctrl.Store.OperationForRequest(t.Context(), "second"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the second purge was admitted: %v", err)
	}
	free()
	if op := f.ended(first.ID); op.State != "succeeded" {
		t.Fatalf("first purge %+v", op)
	}
	if got := f.docker.removals(); !slices.Equal(got, []string{purgeData.Name, purgeCache.Name}) {
		t.Fatalf("removed %v, want each volume once", got)
	}

	held := newPurgeFixture(t, true, purgeData)
	if _, _, err := held.ctrl.Store.Admit(t.Context(), state.Admission{RequestID: "park", ActorID: "admin", Kind: "park", PublicRequest: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	var public *api.Error
	if _, err := held.ctrl.HandoffPurge(t.Context(), purgeAdmin, purgeRequest("purge"), moveAttempt); !errors.Is(err, state.ErrConflict) || errors.As(err, &public) {
		t.Fatalf("a purge while a park holds the lock: %v, want the plain conflict", err)
	}
	if got := held.docker.removals(); len(got) != 0 {
		t.Fatalf("removed %v", got)
	}
}

// Whatever stops a purge, the operation fails with public text, the environment is unlocked, the move is not cleared and
// what was decided stays decided. A later purge goes on with the rest, whether the volume it stopped at is still there or
// has gone meanwhile.
func TestHandoffPurgeFailureLeavesProgress(t *testing.T) {
	const (
		volumeText = "a volume of the moved copy could not be removed: run kedgr migrate --cleanup again"
		stateText  = "remove failed: application removal recording"
	)
	private := errors.New("private docker detail")
	at := func(run func(f *purgeFixture) error) func(*purgeFixture) {
		return func(f *purgeFixture) {
			f.docker.onRemove = func(_ context.Context, name string) error {
				if name != purgeCache.Name {
					return nil
				}
				return run(f)
			}
		}
	}
	trigger := func(on string) func(*purgeFixture) {
		return func(f *purgeFixture) {
			failureProbeSQL(f.t, f.dir, `CREATE TRIGGER refuse_step BEFORE UPDATE OF `+on+` BEGIN SELECT RAISE(ABORT, 'private state detail'); END`)
		}
	}
	untrigger := func(f *purgeFixture) { failureProbeSQL(f.t, f.dir, `DROP TRIGGER refuse_step`) }
	noFault := func(f *purgeFixture) { f.docker.onInspect, f.docker.onRemove = nil, nil }
	for _, tc := range []struct {
		name  string
		fault func(*purgeFixture)
		mend  func(*purgeFixture)
		want  string
		// data and cache are the recorded outcomes after the failure, removed what the two purges removed.
		data, cache string
		removed     []string
	}{
		{"an inspect fails", func(f *purgeFixture) {
			f.docker.onInspect = func(name string) error {
				if name == purgeCache.Name {
					return private
				}
				return nil
			}
		}, noFault, volumeText, state.VolumePurged, "", []string{purgeData.Name, purgeCache.Name}},
		{"Docker cannot remove volumes", func(f *purgeFixture) {
			f.ctrl.Hosts = hostOf(struct{ engineAndHost }{&positiveEngine{}})
		}, func(f *purgeFixture) { f.ctrl.Hosts = hostOf(f.docker) }, volumeText, "", "", []string{purgeData.Name, purgeCache.Name}},
		{"Docker refuses the removal", at(func(*purgeFixture) error { return private }), noFault, volumeText, state.VolumePurged, "",
			[]string{purgeData.Name, purgeCache.Name}},
		{"the removal times out and Docker finishes it", at(func(f *purgeFixture) error {
			f.docker.mu.Lock()
			defer f.docker.mu.Unlock()
			delete(f.docker.volumes, purgeCache.Name)
			return context.DeadlineExceeded
		}), noFault, volumeText, state.VolumePurged, "", []string{purgeData.Name}},
		{"the removal leaves the volume", at(func(*purgeFixture) error { return &engine.StatusError{Code: 404} }), noFault, volumeText,
			state.VolumePurged, "", []string{purgeData.Name, purgeCache.Name}},
		{"the outcome is not recorded", trigger("status ON handoff_volumes WHEN NEW.name='" + purgeCache.Name + "'"), untrigger, stateText,
			state.VolumePurged, "", []string{purgeData.Name, purgeCache.Name}},
		{"the clear is not recorded", trigger("phase ON handoff"), untrigger, stateText, state.VolumePurged, state.VolumePurged,
			[]string{purgeData.Name, purgeCache.Name}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPurgeFixture(t, true, purgeData, purgeCache)
			tc.fault(f)
			op := f.operate("purge")
			if _, explanation := OperationMessages(op); op.State != "failed" || explanation != tc.want {
				t.Fatalf("purge %s with %q, want failed with %q", op.State, explanation, tc.want)
			}
			if strings.Contains(op.Err+op.Reason, "private") {
				t.Fatalf("the failure shows its cause: %q %q", op.Err, op.Reason)
			}
			f.unlocked()
			if got := f.statuses(); got[purgeData.Name] != tc.data || got[purgeCache.Name] != tc.cache {
				t.Fatalf("statuses after the failure %v", got)
			}
			if p := f.phase(); p != state.HandoffMoved {
				t.Fatalf("phase %s after the failure, want moved", p)
			}
			tc.mend(f)
			if op := f.operate("purge-again"); op.State != "succeeded" || f.phase() != state.HandoffCleared {
				t.Fatalf("second purge %+v, phase %s", op, f.phase())
			}
			if got := f.docker.removals(); !slices.Equal(got, tc.removed) {
				t.Fatalf("removed %v, want %v", got, tc.removed)
			}
		})
	}
}

// An agent that restarts during a purge fails the operation with text that says what to do, asks Docker for nothing and
// unlocks the environment. The next purge goes on with the volumes that have no outcome yet.
func TestHandoffPurgeRecoveryFailsTheOperation(t *testing.T) {
	f := newPurgeFixture(t, true, purgeData, purgeCache)
	ctx := t.Context()
	op, _, err := f.ctrl.Store.Admit(ctx, state.Admission{RequestID: "crashed", ActorID: "admin", Kind: "handoff_purge", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	delete(f.docker.volumes, purgeData.Name)
	if err := f.ctrl.Store.MarkPurged(ctx, moveAttempt, purgeData.Name, state.VolumePurged); err != nil {
		t.Fatal(err)
	}
	if err := f.ctrl.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	const want = "the purge of the moved volumes was interrupted: run kedgr migrate --cleanup again"
	got := f.ended(op.ID)
	if category, explanation := OperationMessages(got); got.State != "failed" || category != want || explanation != want {
		t.Fatalf("operation %s with (%q, %q), want failed with %q", got.State, category, explanation, want)
	}
	f.unlocked()
	if len(f.docker.removals()) != 0 || f.phase() != state.HandoffMoved {
		t.Fatalf("the recovery removed %v, phase %s", f.docker.removals(), f.phase())
	}
	if op := f.operate("purge"); op.State != "succeeded" || f.phase() != state.HandoffCleared {
		t.Fatalf("the next purge %+v, phase %s", op, f.phase())
	}
	if got := f.docker.removals(); !slices.Equal(got, []string{purgeCache.Name}) {
		t.Fatalf("removed %v, want only the volume with no outcome", got)
	}
}
