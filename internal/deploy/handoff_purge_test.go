package deploy

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
}

func (d *purgeDocker) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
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

func (d *purgeDocker) RemoveVolume(_ context.Context, name string) error {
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
}

func newPurgeFixture(t *testing.T, completed bool, vols ...state.HandoffVolume) *purgeFixture {
	t.Helper()
	s := openStore(t)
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
	return &purgeFixture{t: t, ctrl: &Controller{Store: s, Engine: soleNode(d), Hosts: hostOf(d), Environment: "test"}, docker: d}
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
