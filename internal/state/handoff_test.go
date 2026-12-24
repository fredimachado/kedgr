package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/scope"
)

const (
	moveFrom = "192.0.2.1:7443"
	moveTo   = "192.0.2.2:7443"
)

var (
	mover     = Actor{ID: "admin", Name: "admin"}
	moveScope = scope.ID{Project: "alpha", Environment: "dev"}
	requestN  atomic.Int64
)

// handoffStore is a claimed store of alpha/dev with apps deployed, each once.
func handoffStore(t *testing.T, apps ...string) (*Store, string, string) {
	t.Helper()
	s, dir, key := testStoreEnv(t, moveScope.Environment)
	if err := s.Claim(t.Context(), moveScope.Project); err != nil {
		t.Fatal(err)
	}
	for _, app := range apps {
		deployRelease(t, s, app)
	}
	return s, dir, key
}

// deployRelease records a succeeded deploy of app and returns its applied release id.
func deployRelease(t *testing.T, s *Store, app string) int64 {
	t.Helper()
	ctx := t.Context()
	op, _, err := s.Admit(ctx, Admission{RequestID: fmt.Sprintf("deploy-%s-%d", app, requestN.Add(1)), ActorID: "a", Kind: "deploy", App: app, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{App: app, Digest: "sha256:" + app, Manifest: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT release_id FROM applied WHERE environment=? AND app=?`, s.env, app).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// parkList is the app list a park records: every applied app, the last one a Compose app with pins.
func parkList(t *testing.T, s *Store) []HandoffApp {
	t.Helper()
	rows, err := s.db.QueryContext(t.Context(), `SELECT app, release_id FROM applied WHERE environment=? ORDER BY app`, s.env)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var apps []HandoffApp
	for rows.Next() {
		a := HandoffApp{Pins: map[string]string{}}
		if err := rows.Scan(&a.Name, &a.Release); err != nil {
			t.Fatal(err)
		}
		a.Ordinal, a.Digest = len(apps), "sha256:"+a.Name
		a.Image = "registry.example/" + a.Name + "@sha256:" + hex.EncodeToString(make([]byte, 32))
		apps = append(apps, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n := len(apps); n > 0 {
		last := &apps[n-1]
		last.Compose, last.Stateful, last.Image = true, true, ""
		last.Pins = map[string]string{"api": "registry.example/api@sha256:" + hex.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	}
	return apps
}

var moveVolumes = []HandoffVolume{
	{Name: "dev_cache", Labels: map[string]string{"com.docker.compose.project": "dev"}, Created: "2026-12-01T00:00:00Z"},
	{Name: "dev_data", Labels: map[string]string{"kedgr.environment": "dev"}, Created: "2026-12-01T00:00:01Z"},
}

func volumeSum(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// parkedSource is a source copy of alpha/dev with apps web and worker, parked with moveVolumes.
func parkedSource(t *testing.T) (*Store, Handoff, string) {
	t.Helper()
	ctx := t.Context()
	src, _, key := handoffStore(t, "web", "worker")
	tokens := []FileToken{{Name: "ci", Digest: "digest-ci", Scope: "deploy"}, {Name: "bot", Digest: "digest-bot", Scope: "read", Agent: true}}
	h, err := src.BeginPark(ctx, mover, moveFrom, moveTo, tokens, parkList(t, src))
	if err != nil {
		t.Fatal(err)
	}
	if err := src.FinishPark(ctx, h.Attempt, moveVolumes); err != nil {
		t.Fatal(err)
	}
	h, _, err = src.Handoff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return src, h, key
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// targetCopy installs a snapshot of the parked source as a target copy, as setup does on the new server. It returns the
// target store and the snapshot's SHA-256.
func targetCopy(t *testing.T, src *Store, key string, h Handoff) (*Store, string) {
	t.Helper()
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.db")
	if _, err := src.Snapshot(ctx, path); err != nil {
		t.Fatal(err)
	}
	sha := fileSHA(t, path)
	if err := AdoptCopy(ctx, path, moveScope, h.Attempt, sha); err != nil {
		t.Fatal(err)
	}
	dst, err := Open(dir, key, moveScope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dst.Close() })
	return dst, sha
}

// move is a source and a target of one attempt, with the target holding every image and volume.
type move struct {
	src, dst *Store
	h        Handoff
	sha      string
}

func readyMove(t *testing.T) move {
	t.Helper()
	ctx := t.Context()
	src, h, key := parkedSource(t)
	dst, sha := targetCopy(t, src, key, h)
	apps, err := dst.HandoffApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if err := dst.MarkPulled(ctx, h.Attempt, a.Name); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range moveVolumes {
		if err := dst.BeginImport(ctx, h.Attempt, v.Name); err != nil {
			t.Fatal(err)
		}
		if err := dst.FinishImport(ctx, h.Attempt, v.Name, int64(len(v.Name)), volumeSum(v.Name)); err != nil {
			t.Fatal(err)
		}
	}
	return move{src: src, dst: dst, h: h, sha: sha}
}

// exportAll records on the source every export the target imported.
func (m move) exportAll(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	if err := m.src.RecordExport(ctx, m.h.Attempt, HandoffExport{Kind: "state", SHA256: m.sha, Size: 1}); err != nil {
		t.Fatal(err)
	}
	for _, v := range moveVolumes {
		if err := m.src.RecordExport(ctx, m.h.Attempt, HandoffExport{Kind: "volume", Name: v.Name, SHA256: volumeSum(v.Name), Size: int64(len(v.Name))}); err != nil {
			t.Fatal(err)
		}
	}
}

// retired is a ready move whose source is retired; it returns the receipt.
func (m move) retire(t *testing.T) []byte {
	t.Helper()
	m.exportAll(t)
	inventory, err := m.dst.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := m.src.RetireHandoff(t.Context(), mover, m.h.Attempt, inventory)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

// arrive retires the source and activates the target.
func (m move) arrive(t *testing.T) []byte {
	t.Helper()
	receipt := m.retire(t)
	if err := m.dst.ActivateHandoff(t.Context(), mover, m.h.Attempt, receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

// appliedReleases is the applied release of each app, read the way the seal route reads it before the store call.
func appliedReleases(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	applied := map[string]int64{}
	apps, err := s.AppliedApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range apps {
		r, err := s.Applied(t.Context(), app)
		if err != nil {
			t.Fatal(err)
		}
		applied[app] = r.ID
	}
	return applied
}

// sealTarget seals the target's completion with the releases applied now.
func (m move) sealTarget(t *testing.T) ([]byte, error) {
	t.Helper()
	return m.dst.SealCompletion(t.Context(), m.h.Attempt, appliedReleases(t, m.dst))
}

// completeTarget arrives, marks every app done and seals the target's completion.
func (m move) completeTarget(t *testing.T) []byte {
	t.Helper()
	m.arrive(t)
	for _, app := range []string{"web", "worker"} {
		if err := m.dst.HandoffAppDone(t.Context(), mover, m.h.Attempt, app, false); err != nil {
			t.Fatal(err)
		}
	}
	completion, err := m.sealTarget(t)
	if err != nil {
		t.Fatal(err)
	}
	return completion
}

func sealJSON(t *testing.T, s *Store, record string, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.seal(record, b)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func wantPhase(t *testing.T, s *Store, phase HandoffPhase) Handoff {
	t.Helper()
	h, ok, err := s.Handoff(t.Context())
	if err != nil || !ok || h.Phase != phase {
		t.Fatalf("handoff = %+v, %t, %v, want phase %s", h, ok, err, phase)
	}
	return h
}

func wantConflict(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("%s = %v, want ErrConflict", what, err)
	}
}

// setHandoff writes the handoff row as given, for tests that start from a phase.
// setHandoff writes s's handoff row through SetHandoffForTest, which fills in only what h's transition would have written
// where h leaves it empty: a target's snapshot SHA-256 and a moved or cleared source's receipt.
func setHandoff(t *testing.T, s *Store, h Handoff) {
	t.Helper()
	if err := s.SetHandoffForTest(t.Context(), h); err != nil {
		t.Fatal(err)
	}
}

var attemptPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func TestHandoffTransitions(t *testing.T) {
	const attempt = "00112233445566ff"
	type step struct {
		name  string
		phase HandoffPhase // "" for no row
		side  HandoffSide
		done  bool // every recorded app done
		act   func(*Store) error
		ok    bool
		after HandoffPhase // "" for no row; checked when ok
	}
	parkFrom := func(from, to string) func(*Store) error {
		return func(s *Store) error {
			_, err := s.BeginPark(t.Context(), mover, from, to, nil, parkList(t, s))
			return err
		}
	}
	park := func(to string) func(*Store) error { return parkFrom(moveFrom, to) }
	resume := func(a string) func(*Store) error {
		return func(s *Store) error { return s.ResumeHandoff(t.Context(), mover, a) }
	}
	finish := func(s *Store) error { return s.FinishPark(t.Context(), attempt, moveVolumes) }
	retire := func(s *Store) error {
		_, err := s.RetireHandoff(t.Context(), mover, attempt, nil)
		return err
	}
	done := func(s *Store) error { return s.HandoffAppDone(t.Context(), mover, attempt, "web", false) }
	steps := []step{
		{"park from none", "", "", false, park(moveTo), true, HandoffStopping},
		{"park again while stopping", HandoffStopping, HandoffSource, false, park(moveTo), true, HandoffStopping},
		{"park again while parked", HandoffParked, HandoffSource, false, park(moveTo), true, HandoffParked},
		{"park to another server while parked", HandoffParked, HandoffSource, false, park("192.0.2.3:7443"), false, ""},
		// A retry names the move it retries: both of its addresses (review F21).
		{"park from another address while stopping", HandoffStopping, HandoffSource, false, parkFrom("192.0.2.3:7443", moveTo), false, ""},
		{"park from another address while parked", HandoffParked, HandoffSource, false, parkFrom("192.0.2.3:7443", moveTo), false, ""},
		{"park while restoring", HandoffRestoring, HandoffSource, false, park(moveTo), false, ""},
		{"park while moved", HandoffMoved, HandoffSource, false, park(moveTo), false, ""},
		{"park while cleared", HandoffCleared, HandoffSource, false, park(moveTo), false, ""},
		{"park a target copy while parked", HandoffParked, HandoffTarget, false, park(moveTo), false, ""},
		{"park an arrived copy still starting", HandoffArrived, HandoffTarget, false, park(moveTo), false, ""},
		// Every app done is not enough: an arrived copy parks again only once it holds its seal (amendment A8-13).
		{"park an arrived copy that finished without a seal", HandoffArrived, HandoffTarget, true, park(moveTo), false, ""},
		{"finish park while stopping", HandoffStopping, HandoffSource, false, finish, true, HandoffParked},
		{"finish park again while parked", HandoffParked, HandoffSource, false, finish, true, HandoffParked},
		{"finish park while restoring", HandoffRestoring, HandoffSource, false, finish, false, ""},
		{"resume while stopping", HandoffStopping, HandoffSource, false, resume(attempt), true, HandoffRestoring},
		{"resume while parked", HandoffParked, HandoffSource, false, resume(attempt), true, HandoffRestoring},
		{"resume again while restoring", HandoffRestoring, HandoffSource, false, resume(attempt), true, HandoffRestoring},
		{"resume another attempt", HandoffParked, HandoffSource, false, resume("ffeeddccbbaa9988"), false, ""},
		{"resume a target copy", HandoffParked, HandoffTarget, false, resume(attempt), false, ""},
		{"resume after retire", HandoffMoved, HandoffSource, false, resume(attempt), false, ""},
		{"resume after clear", HandoffCleared, HandoffSource, false, resume(attempt), false, ""},
		{"retire a target copy", HandoffParked, HandoffTarget, false, retire, false, ""},
		{"retire while stopping", HandoffStopping, HandoffSource, false, retire, false, ""},
		{"app done while parked", HandoffParked, HandoffSource, false, done, false, ""},
		{"app done after retire", HandoffMoved, HandoffSource, false, done, false, ""},
		{"app done while restoring", HandoffRestoring, HandoffSource, false, done, true, HandoffRestoring},
		{"app done while arrived", HandoffArrived, HandoffTarget, false, done, true, HandoffArrived},
	}
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			s, _, _ := handoffStore(t, "web", "worker")
			if st.phase != "" {
				if _, err := s.BeginPark(t.Context(), mover, moveFrom, moveTo, nil, parkList(t, s)); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.ExecContext(t.Context(), `UPDATE handoff_apps SET done=? WHERE environment=?`, boolInt(st.done), s.env); err != nil {
					t.Fatal(err)
				}
				setHandoff(t, s, Handoff{Phase: st.phase, Side: st.side, Attempt: attempt, From: moveFrom, To: moveTo, Since: time.Now()})
			}
			before, _, err := s.Handoff(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			err = st.act(s)
			if !st.ok {
				wantConflict(t, st.name, err)
				if after, _, _ := s.Handoff(t.Context()); !reflect.DeepEqual(after, before) {
					t.Fatalf("a refused step changed the row from %+v to %+v", before, after)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: %v", st.name, err)
			}
			wantPhase(t, s, st.after)
		})
	}

	t.Run("activation resets the time to this host's clock", func(t *testing.T) {
		ctx := t.Context()
		m := readyMove(t)
		// The snapshot carried the source's park time; this source's clock ran an hour ahead.
		if _, err := m.dst.db.ExecContext(ctx, `UPDATE handoff SET since=? WHERE environment=?`, time.Now().Add(time.Hour).UnixMilli(), m.dst.env); err != nil {
			t.Fatal(err)
		}
		before := time.Now().Add(-time.Second)
		m.arrive(t)
		h := wantPhase(t, m.dst, HandoffArrived)
		if h.Since.Before(before) || h.Since.After(time.Now().Add(time.Second)) {
			t.Fatalf("since after activation = %s, want this host's now", h.Since)
		}
		apps, err := m.dst.HandoffApps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range apps {
			if !a.Since.Equal(h.Since) {
				t.Fatalf("app %s since after activation = %s, want the handoff's %s", a.Name, a.Since, h.Since)
			}
		}
		op, _, err := m.dst.Admit(ctx, Admission{RequestID: "start-web", ActorID: "a", Kind: "handoff_start", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		latest, found, err := m.dst.LatestOperation(ctx, "web", "handoff_start", appNamed(t, m.dst, "web").StartMark)
		if err != nil || !found || latest.ID != op.ID {
			t.Fatalf("latest start since activation = %+v, %t, %v, want %s", latest, found, err, op.ID)
		}
		if _, found, err := m.dst.LatestOperation(ctx, "worker", "handoff_start", appNamed(t, m.dst, "worker").StartMark); err != nil || found {
			t.Fatalf("latest start of worker = %t, %v, want none", found, err)
		}
	})
}

func TestBeginParkRecordsAppsAtomically(t *testing.T) {
	ctx := context.Background()
	t.Run("records the list, the tokens and a new attempt", func(t *testing.T) {
		s, _, _ := handoffStore(t, "web", "worker")
		apps := parkList(t, s)
		tokens := []FileToken{{Name: "ci", Digest: "digest-ci", Scope: "deploy"}}
		h, err := s.BeginPark(ctx, mover, moveFrom, moveTo, tokens, apps)
		if err != nil {
			t.Fatal(err)
		}
		if h.Phase != HandoffStopping || h.Side != HandoffSource || h.From != moveFrom || h.To != moveTo || !attemptPattern.MatchString(h.Attempt) {
			t.Fatalf("park = %+v", h)
		}
		// Each recorded app starts from the park's own time, and from the newest operation admitted before it.
		var mark int64
		if err := s.db.QueryRowContext(ctx, `SELECT MAX(rowid) FROM operations`).Scan(&mark); err != nil {
			t.Fatal(err)
		}
		for i := range apps {
			apps[i].Since, apps[i].StartMark = h.Since, mark
		}
		got, err := s.HandoffApps(ctx)
		if err != nil || !reflect.DeepEqual(got, apps) {
			t.Fatalf("recorded apps = %+v, %v, want %+v", got, err, apps)
		}
		var name, digest, scopeName string
		var agent bool
		if err := s.db.QueryRowContext(ctx, `SELECT name,digest,scope,agent FROM handoff_file_tokens WHERE environment=?`, s.env).Scan(&name, &digest, &scopeName, &agent); err != nil || name != "ci" || digest != "digest-ci" || scopeName != "deploy" || agent {
			t.Fatalf("recorded token = %s %s %s %t, %v", name, digest, scopeName, agent, err)
		}

		// A retry keeps the first list, whatever it is given.
		again, err := s.BeginPark(ctx, mover, moveFrom, moveTo, nil, nil)
		if err != nil || again.Attempt != h.Attempt {
			t.Fatalf("retry = %+v, %v, want attempt %s", again, err, h.Attempt)
		}
		if got, err := s.HandoffApps(ctx); err != nil || !reflect.DeepEqual(got, apps) {
			t.Fatalf("apps after a retry = %+v, %v, want %+v", got, err, apps)
		}
	})
	t.Run("a changed applied release refuses the whole park", func(t *testing.T) {
		s, _, _ := handoffStore(t, "web", "worker")
		apps := parkList(t, s)
		deployRelease(t, s, "web")
		_, err := s.BeginPark(ctx, mover, moveFrom, moveTo, []FileToken{{Name: "ci", Digest: "d", Scope: "deploy"}}, apps)
		wantConflict(t, "park with a stale release", err)
		if _, ok, err := s.Handoff(ctx); ok || err != nil {
			t.Fatalf("a refused park left a row: %t, %v", ok, err)
		}
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM handoff_apps)+(SELECT count(*) FROM handoff_file_tokens)`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("a refused park left %d app and token rows, %v", n, err)
		}
	})
	t.Run("a list missing an applied app is refused", func(t *testing.T) {
		s, _, _ := handoffStore(t, "web", "worker")
		_, err := s.BeginPark(ctx, mover, moveFrom, moveTo, nil, parkList(t, s)[:1])
		wantConflict(t, "park without every applied app", err)
	})
	t.Run("a held lock refuses the first park", func(t *testing.T) {
		s, _, _ := handoffStore(t, "web")
		if err := s.AcquireManual(ctx, mover, "admin", "maintenance"); err != nil {
			t.Fatal(err)
		}
		_, err := s.BeginPark(ctx, mover, moveFrom, moveTo, nil, parkList(t, s))
		wantConflict(t, "park while locked", err)
	})
}

// A new park from a completed arrived copy starts a new attempt with no receipt and no completion (amendment A8-4).
func TestBeginParkClearsEarlierCompletion(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.completeTarget(t)
	before := wantPhase(t, m.dst, HandoffArrived)
	if !before.Completed() {
		t.Fatal("the sealed target does not count as completed")
	}
	h, err := m.dst.BeginPark(ctx, mover, moveTo, "192.0.2.3:7443", nil, parkList(t, m.dst))
	if err != nil {
		t.Fatal(err)
	}
	if h.Side != HandoffSource || h.Phase != HandoffStopping || h.Attempt == m.h.Attempt || !attemptPattern.MatchString(h.Attempt) {
		t.Fatalf("a new park of an arrived copy = %+v, want a new source attempt", h)
	}
	after := wantPhase(t, m.dst, HandoffStopping)
	if after.Receipt != nil || after.Completion != nil || after.Completed() {
		t.Fatalf("the new attempt kept receipt %x and completion %x", after.Receipt, after.Completion)
	}
}

// An arrived copy without a completion of its own attempt, from and to cannot park again (amendments A8-13 and A8-14). The
// table refuses a completion that is not the row's own, or half of one, so the copy stays unsealed and refused.
func TestBeginParkRefusesUnsealedArrived(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.arrive(t)
	for _, app := range []string{"web", "worker"} {
		if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, app, false); err != nil {
			t.Fatal(err)
		}
	}
	park := func() error {
		_, err := m.dst.BeginPark(ctx, mover, moveTo, "192.0.2.3:7443", nil, parkList(t, m.dst))
		return err
	}
	err := park()
	wantConflict(t, "park an arrived copy with no seal", err)
	if err.Error() != "finish the earlier move first: run kedgr migrate again" {
		t.Fatalf("park an arrived copy with no seal = %q, want the fixed text", err)
	}
	h := wantPhase(t, m.dst, HandoffArrived)
	seal := sealJSON(t, m.dst, handoffCompleteRecord, HandoffSeal{Attempt: h.Attempt, From: h.From, To: h.To, Side: string(HandoffTarget)})
	sealed := func(attempt, from, to string, completion []byte) Handoff {
		c := h
		c.Completion, c.CompletionAttempt, c.CompletionFrom, c.CompletionTo = completion, attempt, from, to
		return c
	}
	for name, c := range map[string]Handoff{
		"another attempt": sealed("0123456789abcdef", h.From, h.To, seal),
		"another from":    sealed(h.Attempt, "192.0.2.9:7443", h.To, seal),
		"another to":      sealed(h.Attempt, h.From, "192.0.2.9:7443", seal),
		"no plain facts":  sealed("", "", "", seal),
		"no sealed bytes": sealed(h.Attempt, h.From, h.To, nil),
	} {
		if err := m.dst.SetHandoffForTest(ctx, c); !isCheckFailure(err) {
			t.Fatalf("a completion of %s: error %v, want the table to refuse it", name, err)
		}
		wantConflict(t, "park an arrived copy after a refused completion of "+name, park())
		if got := wantPhase(t, m.dst, HandoffArrived); got.Attempt != h.Attempt {
			t.Fatalf("a refused park changed the attempt to %s", got.Attempt)
		}
	}
	setHandoff(t, m.dst, sealed(h.Attempt, h.From, h.To, seal))
	if err := park(); err != nil {
		t.Fatalf("park an arrived copy with its seal: %v", err)
	}
}

// A seal of another attempt is refused by the table, and the target and source it was meant for stay without a completion
// wherever a stored completion matters (amendment A8-4).
func TestForeignCompletionCountsAsAbsent(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.arrive(t)
	for _, app := range []string{"web", "worker"} {
		if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, app, false); err != nil {
			t.Fatal(err)
		}
	}
	foreign := sealJSON(t, m.dst, handoffCompleteRecord, HandoffSeal{Attempt: "0123456789abcdef", From: m.h.From, To: m.h.To, Side: string(HandoffTarget)})
	for _, s := range []*Store{m.dst, m.src} {
		if _, err := s.db.ExecContext(ctx, `UPDATE handoff SET completion=?, completion_attempt='0123456789abcdef', completion_from=handoff_from, completion_to=handoff_to WHERE environment=?`, foreign, s.env); !isCheckFailure(err) {
			t.Fatalf("a seal of another attempt: error %v, want the table to refuse it", err)
		}
	}
	if h := wantPhase(t, m.dst, HandoffArrived); h.Completed() {
		t.Fatal("a seal of another attempt counts as completed")
	}
	_, _, err := m.dst.Admit(ctx, Admission{RequestID: "deploy-foreign", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
	if !errors.Is(err, ErrArriving) {
		t.Fatalf("deploy on a target with a foreign seal = %v, want ErrArriving", err)
	}
	wantConflict(t, "purge with a foreign seal", m.src.MarkPurged(ctx, m.h.Attempt, "dev_data", "purged"))
	wantConflict(t, "clear with a foreign seal", m.src.ClearHandoff(ctx, mover, m.h.Attempt))
	if err := m.dst.ResetAppDone(ctx, mover, m.h.Attempt, "web"); err != nil {
		t.Fatalf("reset with a foreign seal: %v", err)
	}
	if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, "web", false); err != nil {
		t.Fatal(err)
	}
	completion, err := m.sealTarget(t)
	if err != nil || bytes.Equal(completion, foreign) {
		t.Fatalf("seal over a foreign seal = %x, %v, want a new seal", completion, err)
	}
	if err := m.src.AcceptCompletion(ctx, mover, m.h.Attempt, completion); err != nil {
		t.Fatal(err)
	}
	if h := wantPhase(t, m.src, HandoffMoved); !bytes.Equal(h.Completion, completion) {
		t.Fatalf("the source kept completion %x, want the accepted %x", h.Completion, completion)
	}
	if err := m.src.MarkPurged(ctx, m.h.Attempt, "dev_data", "purged"); err != nil {
		t.Fatalf("purge after the accepted seal: %v", err)
	}
}

// The seal's store call reads only through its transaction: a pool read there would wait forever on the one connection
// the transaction holds (amendment A8-10).
func TestSealCompletionDoesNotDeadlock(t *testing.T) {
	m := readyMove(t)
	m.arrive(t)
	for _, app := range []string{"web", "worker"} {
		if err := m.dst.HandoffAppDone(t.Context(), mover, m.h.Attempt, app, false); err != nil {
			t.Fatal(err)
		}
	}
	applied := appliedReleases(t, m.dst)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type result struct {
		seal []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		seal, err := m.dst.SealCompletion(ctx, m.h.Attempt, applied)
		done <- result{seal, err}
	}()
	var got result
	select {
	case got = <-done:
	case <-time.After(2 * time.Minute):
		cancel()
		<-done
		t.Fatal("SealCompletion did not return: it waits on the connection its own transaction holds")
	}
	if got.err != nil || len(got.seal) == 0 {
		t.Fatalf("seal = %x, %v", got.seal, got.err)
	}
}

// The applied releases the route verified must still be the applied ones when the seal commits (amendment A8-10).
func TestSealCompletionRefusesChangedRelease(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.arrive(t)
	verified := appliedReleases(t, m.dst)
	// A start applies a new release of web after the route verified the workloads.
	op, _, err := m.dst.Admit(ctx, Admission{RequestID: "start-web-new", ActorID: "a", Kind: "handoff_start", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.dst.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{App: "web", Digest: "sha256:web-new", Manifest: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"web", "worker"} {
		if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, app, false); err != nil {
			t.Fatal(err)
		}
	}
	_, err = m.dst.SealCompletion(ctx, m.h.Attempt, verified)
	wantConflict(t, "seal after the applied release changed", err)
	current := appliedReleases(t, m.dst)
	missing := map[string]int64{"web": current["web"]}
	extra := map[string]int64{"web": current["web"], "worker": current["worker"], "other": 1}
	for name, applied := range map[string]map[string]int64{"a missing app": missing, "an extra app": extra} {
		_, err = m.dst.SealCompletion(ctx, m.h.Attempt, applied)
		wantConflict(t, "seal with "+name, err)
	}
	_, err = m.dst.SealCompletion(ctx, "0123456789abcdef", current)
	wantConflict(t, "seal another attempt", err)
	if h := wantPhase(t, m.dst, HandoffArrived); h.Completion != nil {
		t.Fatal("a refused seal was stored")
	}
	completion, err := m.dst.SealCompletion(ctx, m.h.Attempt, current)
	if err != nil {
		t.Fatal(err)
	}
	// A stored seal of this attempt comes back unchanged, whatever releases are given.
	if again, err := m.dst.SealCompletion(ctx, m.h.Attempt, verified); err != nil || !bytes.Equal(again, completion) {
		t.Fatalf("a repeated seal = %x, %v, want the stored %x", again, err, completion)
	}
}

// The handoff's own start is admitted while the gate refuses ordinary kinds, and a closed row refuses it (amendment A8-5).
func TestAdmitAdmitsHandoffStartWhileGated(t *testing.T) {
	ctx := context.Background()
	admit := func(s *Store, kind string) error {
		op, _, err := s.Admit(ctx, Admission{RequestID: fmt.Sprintf("%s-%d", kind, requestN.Add(1)), ActorID: "a", Kind: kind, App: "web", PublicRequest: []byte(`{}`)})
		if err == nil {
			err = s.Finish(ctx, op.ID, Outcome{State: "succeeded"})
		}
		return err
	}
	m := readyMove(t)
	if err := admit(m.dst, "handoff_start"); !errors.Is(err, ErrMoving) {
		t.Fatalf("handoff_start on a parked target = %v, want ErrMoving", err)
	}
	m.arrive(t)
	if err := admit(m.dst, "rollback"); !errors.Is(err, ErrArriving) {
		t.Fatalf("rollback on an arrived target = %v, want ErrArriving", err)
	}
	if err := admit(m.dst, "handoff_start"); err != nil {
		t.Fatalf("handoff_start on an arrived target = %v", err)
	}
	src, h, _ := parkedSource(t)
	if err := src.ResumeHandoff(ctx, mover, h.Attempt); err != nil {
		t.Fatal(err)
	}
	if err := admit(src, "rollback"); !errors.Is(err, ErrRestoring) {
		t.Fatalf("rollback on a restoring source = %v, want ErrRestoring", err)
	}
	if err := admit(src, "handoff_start"); err != nil {
		t.Fatalf("handoff_start on a restoring source = %v", err)
	}
}

func TestResumeWithNoAppsClearsRow(t *testing.T) {
	ctx := context.Background()
	s, _, _ := handoffStore(t)
	h, err := s.BeginPark(ctx, mover, moveFrom, moveTo, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResumeHandoff(ctx, mover, h.Attempt); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.Handoff(ctx); ok || err != nil {
		t.Fatalf("handoff after resuming an empty park = %+v, %t, %v, want none", got, ok, err)
	}
}

func TestRetireNeedsMatchingInventory(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		inventory func(t *testing.T, m move) []byte
	}{
		{"no inventory", func(t *testing.T, m move) []byte {
			m.exportAll(t)
			return nil
		}},
		{"sealed by a source row", func(t *testing.T, m move) []byte {
			m.exportAll(t)
			inv := HandoffInventory{Attempt: m.h.Attempt, From: m.h.From, To: m.h.To, Side: string(HandoffSource), SnapshotSHA256: m.sha}
			for _, v := range moveVolumes {
				inv.Volumes = append(inv.Volumes, HandoffExport{Kind: "volume", Name: v.Name, SHA256: volumeSum(v.Name), Size: int64(len(v.Name))})
			}
			return sealJSON(t, m.src, handoffInventoryRecord, inv)
		}},
		{"a missing volume", func(t *testing.T, m move) []byte {
			m.exportAll(t)
			inv := HandoffInventory{Attempt: m.h.Attempt, From: m.h.From, To: m.h.To, Side: string(HandoffTarget), SnapshotSHA256: m.sha,
				Volumes: []HandoffExport{{Kind: "volume", Name: "dev_data", SHA256: volumeSum("dev_data"), Size: 8}}}
			return sealJSON(t, m.dst, handoffInventoryRecord, inv)
		}},
		{"an unexported volume SHA-256", func(t *testing.T, m move) []byte {
			if err := m.src.RecordExport(ctx, m.h.Attempt, HandoffExport{Kind: "state", SHA256: m.sha, Size: 1}); err != nil {
				t.Fatal(err)
			}
			for _, v := range moveVolumes {
				if err := m.src.RecordExport(ctx, m.h.Attempt, HandoffExport{Kind: "volume", Name: v.Name, SHA256: volumeSum("other " + v.Name), Size: 1}); err != nil {
					t.Fatal(err)
				}
			}
			inv, err := m.dst.Inventory(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return inv
		}},
		{"an unexported snapshot SHA-256", func(t *testing.T, m move) []byte {
			for _, v := range moveVolumes {
				if err := m.src.RecordExport(ctx, m.h.Attempt, HandoffExport{Kind: "volume", Name: v.Name, SHA256: volumeSum(v.Name), Size: 1}); err != nil {
					t.Fatal(err)
				}
			}
			inv, err := m.dst.Inventory(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return inv
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := readyMove(t)
			_, err := m.src.RetireHandoff(ctx, mover, m.h.Attempt, c.inventory(t, m))
			wantConflict(t, "retire", err)
			h := wantPhase(t, m.src, HandoffParked)
			if len(h.Receipt) != 0 {
				t.Fatal("a refused retire stored a receipt")
			}
			if err := m.src.ResumeHandoff(ctx, mover, m.h.Attempt); err != nil {
				t.Fatalf("resume after a refused retire: %v", err)
			}
			wantPhase(t, m.src, HandoffRestoring)
		})
	}
	t.Run("a matching inventory retires the source", func(t *testing.T) {
		m := readyMove(t)
		if receipt := m.retire(t); len(receipt) == 0 {
			t.Fatal("retire returned no receipt")
		}
		h := wantPhase(t, m.src, HandoffMoved)
		if len(h.Receipt) == 0 {
			t.Fatal("retire stored no receipt")
		}
	})
}

func TestActivateNeedsSourceReceipt(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	receipt := m.retire(t)
	seal := HandoffSeal{Attempt: m.h.Attempt, From: m.h.From, To: m.h.To, Side: string(HandoffSource)}
	other, err := newStateKey(randomKey(t))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := json.Marshal(seal)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err = sealWith(other, m.src.env, handoffFenceRecord, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string][]byte{
		"no receipt":        nil,
		"side target":       sealJSON(t, m.src, handoffFenceRecord, HandoffSeal{Attempt: seal.Attempt, From: seal.From, To: seal.To, Side: string(HandoffTarget)}),
		"another attempt":   sealJSON(t, m.src, handoffFenceRecord, HandoffSeal{Attempt: "0123456789abcdef", From: seal.From, To: seal.To, Side: seal.Side}),
		"another from":      sealJSON(t, m.src, handoffFenceRecord, HandoffSeal{Attempt: seal.Attempt, From: "192.0.2.9:7443", To: seal.To, Side: seal.Side}),
		"another record":    sealJSON(t, m.src, handoffCompleteRecord, seal),
		"another key":       otherKey,
		"another bytestate": append(append([]byte{}, receipt[:len(receipt)-1]...), receipt[len(receipt)-1]^1),
	}
	for name, r := range refused {
		wantConflict(t, "activate with "+name, m.dst.ActivateHandoff(ctx, mover, m.h.Attempt, r))
		wantPhase(t, m.dst, HandoffParked)
	}
	wantConflict(t, "activate another attempt", m.dst.ActivateHandoff(ctx, mover, "0123456789abcdef", receipt))
	if err := m.dst.ActivateHandoff(ctx, mover, m.h.Attempt, receipt); err != nil {
		t.Fatal(err)
	}
	wantPhase(t, m.dst, HandoffArrived)
	if err := m.dst.ActivateHandoff(ctx, mover, m.h.Attempt, receipt); err != nil {
		t.Fatalf("a repeated activation: %v", err)
	}
}

func TestRetireReturnsStoredReceipt(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.exportAll(t)
	inventory, err := m.dst.Inventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first, err := m.src.RetireHandoff(ctx, mover, m.h.Attempt, inventory)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.src.RetireHandoff(ctx, mover, m.h.Attempt, inventory)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("second retire = %x, %v, want the stored receipt %x", second, err, first)
	}
	_, err = m.src.RetireHandoff(ctx, mover, "0123456789abcdef", inventory)
	wantConflict(t, "retire another attempt", err)
}

func TestCompletionOnlyWhenEveryAppDone(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	_, err := m.sealTarget(t)
	wantConflict(t, "completion while parked", err)
	m.arrive(t)
	_, err = m.sealTarget(t)
	wantConflict(t, "completion on arrival", err)
	if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, "web", false); err != nil {
		t.Fatal(err)
	}
	_, err = m.sealTarget(t)
	wantConflict(t, "completion with an app not done", err)
	wantConflict(t, "an unrecorded app done", m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, "other", false))
	if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, "worker", false); err != nil {
		t.Fatal(err)
	}
	completion, err := m.sealTarget(t)
	if err != nil {
		t.Fatal(err)
	}
	// The target stores its completion (A6-6), and a repeat returns the stored seal.
	if h := wantPhase(t, m.dst, HandoffArrived); !bytes.Equal(h.Completion, completion) {
		t.Fatalf("stored completion = %x, want the returned %x", h.Completion, completion)
	}
	if again, err := m.sealTarget(t); err != nil || !bytes.Equal(again, completion) {
		t.Fatalf("a repeated completion = %x, %v, want the stored %x", again, err, completion)
	}

	seal := HandoffSeal{Attempt: m.h.Attempt, From: m.h.From, To: m.h.To, Side: string(HandoffTarget)}
	for name, c := range map[string][]byte{
		"side source":     sealJSON(t, m.dst, handoffCompleteRecord, HandoffSeal{Attempt: seal.Attempt, From: seal.From, To: seal.To, Side: string(HandoffSource)}),
		"another attempt": sealJSON(t, m.dst, handoffCompleteRecord, HandoffSeal{Attempt: "0123456789abcdef", From: seal.From, To: seal.To, Side: seal.Side}),
		"another to":      sealJSON(t, m.dst, handoffCompleteRecord, HandoffSeal{Attempt: seal.Attempt, From: seal.From, To: "192.0.2.9:7443", Side: seal.Side}),
		"the fence":       sealJSON(t, m.dst, handoffFenceRecord, seal),
	} {
		wantConflict(t, "accept a completion with "+name, m.src.AcceptCompletion(ctx, mover, m.h.Attempt, c))
	}
	wantConflict(t, "accept for another attempt", m.src.AcceptCompletion(ctx, mover, "0123456789abcdef", completion))
	if h := wantPhase(t, m.src, HandoffMoved); len(h.Completion) != 0 {
		t.Fatal("a refused completion was stored")
	}
	for range 2 {
		if err := m.src.AcceptCompletion(ctx, mover, m.h.Attempt, completion); err != nil {
			t.Fatal(err)
		}
	}
	if h := wantPhase(t, m.src, HandoffMoved); len(h.Completion) == 0 {
		t.Fatal("the completion was not stored")
	}
	wantConflict(t, "accept a completion on the target", m.dst.AcceptCompletion(ctx, mover, m.h.Attempt, completion))
}

func TestPurgeNeedsStoredCompletion(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.arrive(t)
	wantConflict(t, "purge before completion", m.src.MarkPurged(ctx, m.h.Attempt, "dev_data", "purged"))
	wantConflict(t, "clear before completion", m.src.ClearHandoff(ctx, mover, m.h.Attempt))
	for _, app := range []string{"web", "worker"} {
		if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, app, false); err != nil {
			t.Fatal(err)
		}
	}
	completion, err := m.sealTarget(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.src.AcceptCompletion(ctx, mover, m.h.Attempt, completion); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "clear before every volume is purged", m.src.ClearHandoff(ctx, mover, m.h.Attempt))
	wantConflict(t, "an unknown status", m.src.MarkPurged(ctx, m.h.Attempt, "dev_data", "done"))
	wantConflict(t, "an unrecorded volume", m.src.MarkPurged(ctx, m.h.Attempt, "dev_other", "purged"))
	wantConflict(t, "another attempt", m.src.MarkPurged(ctx, "0123456789abcdef", "dev_data", "purged"))
	if err := m.src.MarkPurged(ctx, m.h.Attempt, "dev_data", "purged"); err != nil {
		t.Fatal(err)
	}
	if err := m.src.MarkPurged(ctx, m.h.Attempt, "dev_data", "purged"); err != nil {
		t.Fatalf("a repeated purge: %v", err)
	}
	wantConflict(t, "a purged volume marked foreign", m.src.MarkPurged(ctx, m.h.Attempt, "dev_data", "foreign"))
	if err := m.src.MarkPurged(ctx, m.h.Attempt, "dev_cache", "foreign"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := m.src.ClearHandoff(ctx, mover, m.h.Attempt); err != nil {
			t.Fatal(err)
		}
	}
	wantPhase(t, m.src, HandoffCleared)
	vols, err := m.src.HandoffVolumes(ctx)
	if err != nil || len(vols) != 2 || vols[0].Status != "foreign" || vols[1].Status != "purged" {
		t.Fatalf("volumes after clear = %+v, %v", vols, err)
	}
}

func appNamed(t *testing.T, s *Store, name string) HandoffApp {
	t.Helper()
	apps, err := s.HandoffApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no recorded app %s in %+v", name, apps)
	return HandoffApp{}
}

func TestResetAppDone(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.arrive(t)
	h := wantPhase(t, m.dst, HandoffArrived)
	wantConflict(t, "reset an app not done", m.dst.ResetAppDone(ctx, mover, h.Attempt, "web"))
	op, _, err := m.dst.Admit(ctx, Admission{RequestID: "start-web", ActorID: "a", Kind: "handoff_start", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.dst.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if err := m.dst.HandoffAppDone(ctx, mover, h.Attempt, "web", true); err != nil {
		t.Fatal(err)
	}
	web := appNamed(t, m.dst, "web")
	if !web.Done || !web.Restarted || !web.Since.Equal(h.Since) {
		t.Fatalf("web after done = %+v, want done, restarted, since %s", web, h.Since)
	}
	if latest, found, err := m.dst.LatestOperation(ctx, "web", "handoff_start", web.StartMark); err != nil || !found || latest.ID != op.ID {
		t.Fatalf("start before the reset = %+v, %t, %v, want %s", latest, found, err, op.ID)
	}

	wantConflict(t, "reset another attempt", m.dst.ResetAppDone(ctx, mover, "0123456789abcdef", "web"))
	wantConflict(t, "reset an unrecorded app", m.dst.ResetAppDone(ctx, mover, h.Attempt, "other"))
	wantConflict(t, "reset on the moved source", m.src.ResetAppDone(ctx, mover, h.Attempt, "web"))
	if err := m.dst.ResetAppDone(ctx, mover, h.Attempt, "web"); err != nil {
		t.Fatal(err)
	}
	markBefore := web.StartMark
	web = appNamed(t, m.dst, "web")
	if web.Done || web.Restarted || web.StartMark <= markBefore {
		t.Fatalf("web after reset = %+v, want not done, not restarted, a start mark past %d", web, markBefore)
	}
	if latest, found, err := m.dst.LatestOperation(ctx, "web", "handoff_start", web.StartMark); err != nil || found {
		t.Fatalf("a start from before the reset = %+v, %t, %v, want none", latest, found, err)
	}
	if worker := appNamed(t, m.dst, "worker"); !worker.Since.Equal(h.Since) {
		t.Fatalf("a reset of web moved worker's since to %s", worker.Since)
	}
	wantConflict(t, "reset again", m.dst.ResetAppDone(ctx, mover, h.Attempt, "web"))
	for _, app := range []string{"web", "worker"} {
		if err := m.dst.HandoffAppDone(ctx, mover, h.Attempt, app, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.sealTarget(t); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "reset after the completion is stored", m.dst.ResetAppDone(ctx, mover, h.Attempt, "web"))

	t.Run("a restoring source", func(t *testing.T) {
		src, h, _ := parkedSource(t)
		if err := src.ResumeHandoff(ctx, mover, h.Attempt); err != nil {
			t.Fatal(err)
		}
		if err := src.HandoffAppDone(ctx, mover, h.Attempt, "web", false); err != nil {
			t.Fatal(err)
		}
		wantConflict(t, "reset on a restoring source", src.ResetAppDone(ctx, mover, h.Attempt, "web"))
	})
}

func TestImportStates(t *testing.T) {
	ctx := context.Background()
	src, h, key := parkedSource(t)
	wantConflict(t, "import on the source", src.BeginImport(ctx, h.Attempt, "dev_data"))
	dst, _ := targetCopy(t, src, key, h)
	wantConflict(t, "finish an unclaimed import", dst.FinishImport(ctx, h.Attempt, "dev_data", 1, volumeSum("dev_data")))
	wantConflict(t, "reset an unclaimed import", dst.ResetImport(ctx, h.Attempt, "dev_data"))
	wantConflict(t, "import an unrecorded volume", dst.BeginImport(ctx, h.Attempt, "dev_other"))
	if err := dst.BeginImport(ctx, h.Attempt, "dev_data"); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "claim an import twice", dst.BeginImport(ctx, h.Attempt, "dev_data"))
	if err := dst.ResetImport(ctx, h.Attempt, "dev_data"); err != nil {
		t.Fatalf("reset an importing volume: %v", err)
	}
	if err := dst.BeginImport(ctx, h.Attempt, "dev_data"); err != nil {
		t.Fatal(err)
	}
	// Only the hex SHA-256 the importer computes finishes an import (review FX-F2).
	sum := volumeSum("dev_data")
	for _, bad := range []string{"", "abc", strings.ToUpper(sum), sum + "0", sum[1:], sum + "\x00x", sum[:62] + "\x00f", sum[:63] + "g"} {
		if err := dst.FinishImport(ctx, h.Attempt, "dev_data", 8, bad); err == nil || err.Error() != "invalid import" {
			t.Fatalf("finish an import with SHA-256 %q: %v, want invalid import", bad, err)
		}
	}
	if err := dst.FinishImport(ctx, h.Attempt, "dev_data", 8, sum); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "claim a done import", dst.BeginImport(ctx, h.Attempt, "dev_data"))
	vols, err := dst.HandoffVolumes(ctx)
	want := HandoffVolume{Name: "dev_data", Labels: moveVolumes[1].Labels, Created: moveVolumes[1].Created, Status: "done", Size: 8, SHA256: volumeSum("dev_data")}
	if err != nil || len(vols) != 2 || !reflect.DeepEqual(vols[1], want) {
		t.Fatalf("volumes after an import = %+v, %v", vols, err)
	}
	if err := dst.ResetImport(ctx, h.Attempt, "dev_data"); err != nil {
		t.Fatalf("reset a done import: %v", err)
	}
	if vols, err := dst.HandoffVolumes(ctx); err != nil || vols[1].Status != "" || vols[1].Size != 0 || vols[1].SHA256 != "" {
		t.Fatalf("volume after a reset = %+v, %v", vols, err)
	}
}

func TestRestoringIsDurableUntilLastApp(t *testing.T) {
	ctx := context.Background()
	src, h, _ := parkedSource(t)
	if err := src.ResumeHandoff(ctx, mover, h.Attempt); err != nil {
		t.Fatal(err)
	}
	if vols, err := src.HandoffVolumes(ctx); err != nil || len(vols) != 0 {
		t.Fatalf("volumes after resume = %+v, %v, want none", vols, err)
	}
	op, _, err := src.Admit(ctx, Admission{RequestID: "start-web", ActorID: "a", Kind: "handoff_start", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatalf("handoff start while restoring: %v", err)
	}
	if err := src.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if err := src.HandoffAppDone(ctx, mover, h.Attempt, "web", true); err != nil {
		t.Fatal(err)
	}
	restoring := wantPhase(t, src, HandoffRestoring)
	apps, err := src.HandoffApps(ctx)
	if err != nil || len(apps) != 2 || !apps[0].Done || !apps[0].Restarted || apps[1].Done {
		t.Fatalf("apps while restoring = %+v, %v", apps, err)
	}
	for _, a := range apps {
		if !a.Since.Equal(restoring.Since) {
			t.Fatalf("app %s since after resume = %s, want the handoff's %s", a.Name, a.Since, restoring.Since)
		}
	}
	if err := src.HandoffAppDone(ctx, mover, h.Attempt, "worker", true); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := src.Handoff(ctx); ok || err != nil {
		t.Fatalf("handoff after the last app = %+v, %t, %v, want none", got, ok, err)
	}
	if apps, err := src.HandoffApps(ctx); err != nil || len(apps) != 0 {
		t.Fatalf("apps after the last app = %+v, %v, want none", apps, err)
	}
}

func TestAdmitRefusedWhileClosed(t *testing.T) {
	ctx := context.Background()
	for _, row := range []struct {
		phase  HandoffPhase
		side   HandoffSide
		closed bool
	}{
		{HandoffStopping, HandoffSource, true}, {HandoffParked, HandoffSource, true}, {HandoffParked, HandoffTarget, true},
		{HandoffMoved, HandoffSource, true}, {HandoffCleared, HandoffSource, true},
		{HandoffRestoring, HandoffSource, false}, {HandoffArrived, HandoffTarget, false},
	} {
		t.Run(string(row.phase)+" "+string(row.side), func(t *testing.T) {
			s, _, _ := handoffStore(t, "web")
			setHandoff(t, s, Handoff{Phase: row.phase, Side: row.side, Attempt: "00112233445566ff", From: moveFrom, To: moveTo, Since: time.Now()})
			if row.closed != (Handoff{Phase: row.phase}).Closed() {
				t.Fatalf("Closed() for %s = %t", row.phase, !row.closed)
			}
			admit := func(kind string) error {
				op, _, err := s.Admit(ctx, Admission{RequestID: kind + "-request", ActorID: "a", Kind: kind, App: "web", PublicRequest: []byte(`{}`)})
				if err == nil {
					err = s.Finish(ctx, op.ID, Outcome{State: "succeeded"})
				}
				return err
			}
			for _, kind := range []string{"deploy", "rollback", "destroy", "run", "handoff_start"} {
				// An open row refuses only the ordinary mutations, with its own error (TestAdmitRefusesOrdinaryMutationsUntilTheHandoffEnds).
				if err := admit(kind); row.closed != errors.Is(err, ErrMoving) {
					t.Fatalf("admit %s = %v, closed %t", kind, err, row.closed)
				}
			}
			for _, kind := range []string{"park", "handoff_pull", "handoff_purge"} {
				if err := admit(kind); err != nil {
					t.Fatalf("admit %s = %v", kind, err)
				}
			}
		})
	}
}

func TestSecretWriteRefusedWhileClosed(t *testing.T) {
	ctx := context.Background()
	s, _, _ := handoffStore(t, "web")
	h, err := s.BeginPark(ctx, mover, moveFrom, moveTo, nil, parkList(t, s))
	if err != nil {
		t.Fatal(err)
	}
	write := []SecretWrite{{Name: "token", Value: []byte("v")}}
	if _, _, err := s.PutSecrets(ctx, mover, write); !errors.Is(err, ErrMoving) {
		t.Fatalf("secret write while stopping = %v, want ErrMoving", err)
	}
	if err := s.PutSecret(ctx, mover, SecretInfo{Name: "token"}, []byte("v")); !errors.Is(err, ErrMoving) {
		t.Fatalf("one secret write while stopping = %v, want ErrMoving", err)
	}
	if err := s.ResumeHandoff(ctx, mover, h.Attempt); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PutSecrets(ctx, mover, write); !errors.Is(err, ErrRestoring) {
		t.Fatalf("secret write while restoring = %v, want ErrRestoring", err)
	}
	if err := s.HandoffAppDone(ctx, mover, h.Attempt, "web", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PutSecrets(ctx, mover, write); err != nil {
		t.Fatalf("secret write after the restore = %v", err)
	}
}

// TestAdmitRefusesOrdinaryMutationsUntilTheHandoffEnds checks amendments A6-6 and A8-7: an arriving target until its
// completion is stored, and a restoring source until the restore ends, refuse every ordinary mutation and write, each with
// its own fixed text, and admit the handoff's own starts. A key rotation's dry run still answers.
func TestAdmitRefusesOrdinaryMutationsUntilTheHandoffEnds(t *testing.T) {
	ctx := context.Background()
	ordinary := []string{"deploy", "rollback", "restart", "scale", "destroy", "remove", "exec", "run", "prune", "ingress", "restore"}
	check := func(t *testing.T, s *Store, want error) {
		t.Helper()
		for _, kind := range ordinary {
			if err := s.AdmissionGate(ctx, kind); err != want {
				t.Fatalf("admission gate for %s = %v, want %v", kind, err, want)
			}
			_, _, err := s.Admit(ctx, Admission{RequestID: fmt.Sprintf("%s-%d", kind, requestN.Add(1)), ActorID: "a", Kind: kind, App: "web", PublicRequest: []byte(`{}`)})
			if want == nil && err != nil || want != nil && !errors.Is(err, want) {
				t.Fatalf("admit %s = %v, want %v", kind, err, want)
			}
			if err == nil {
				op, ferr := s.Active(ctx)
				if ferr == nil {
					ferr = s.Finish(ctx, op.ID, Outcome{State: "succeeded"})
				}
				if ferr != nil {
					t.Fatal(ferr)
				}
			}
		}
		for _, write := range []func() error{
			func() error { return s.PutSecret(ctx, mover, SecretInfo{Name: "one"}, []byte("v")) },
			func() error {
				_, _, err := s.PutSecrets(ctx, mover, []SecretWrite{{Name: "two", Value: []byte("v")}})
				return err
			},
			func() error {
				_, err := s.GenerateSecret(ctx, mover, "three", true, []byte("v"))
				return err
			},
			func() error { return s.DeleteSecret(ctx, mover, "one") },
			func() error { return s.ApplySettings(ctx, mover, *testSettings(t, "demo", "1"), false) },
			func() error {
				_, err := s.ClearStateful(ctx, mover, "web")
				return err
			},
			func() error {
				_, err := s.StartJobRun(ctx, JobRun{Job: "tick", App: "web", Trigger: "manual", Started: time.Now()})
				return err
			},
			func() error {
				b := backupRun("uploads", int(requestN.Add(1)))
				b.App = "web"
				_, err := s.StartBackup(ctx, b)
				return err
			},
			func() error {
				_, err := s.StartStateBackup(ctx, StateBackupRun{Trigger: "manual", Started: time.Now(), Key: fmt.Sprintf("state/%d.db", requestN.Add(1))})
				return err
			},
			func() error { return s.Gate(ctx) },
			func() error {
				return s.CreateToken(ctx, mover, Token{Name: "gate-token", Digest: "gate-digest", Scope: "read", Created: time.Now()})
			},
			func() error { return s.RevokeToken(ctx, mover, "gate-token", nil) },
			func() error {
				_, err := s.RotateKey(ctx, mover, false)
				return err
			},
		} {
			if err := write(); want == nil && err != nil || want != nil && !errors.Is(err, want) {
				t.Fatalf("write = %v, want %v", err, want)
			}
		}
		// A dry run changes nothing, so the gate leaves it open (amendment A8-7).
		if _, err := s.RotateKey(ctx, mover, true); err != nil {
			t.Fatalf("key rotation dry run = %v, want an answer", err)
		}
		// Last: the manual lock it takes holds off every write after it.
		if err := s.AcquireManual(ctx, mover, "ops", "hold"); want == nil && err != nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("manual lock = %v, want %v", err, want)
		}
		// A release is a write too, a release of a run lease that is already gone included (review F20).
		if err := s.ReleaseLease(ctx, mover, "00112233445566778899aabbccddeeff"); want == nil && err != nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("lease release = %v, want %v", err, want)
		}
		if err := s.ReleaseManual(ctx, mover); want == nil && err != nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("manual release = %v, want %v", err, want)
		}
	}
	start := func(t *testing.T, s *Store) {
		t.Helper()
		op, _, err := s.Admit(ctx, Admission{RequestID: fmt.Sprintf("start-%d", requestN.Add(1)), ActorID: "a", Kind: "handoff_start", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatalf("handoff start = %v", err)
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("an arriving target", func(t *testing.T) {
		m := readyMove(t)
		m.arrive(t)
		if ErrArriving.Error() != "this environment is arriving from another server; finish it with kedgr migrate" {
			t.Fatalf("ErrArriving text = %q", ErrArriving)
		}
		check(t, m.dst, ErrArriving)
		start(t, m.dst)
		for _, app := range []string{"web", "worker"} {
			if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, app, true); err != nil {
				t.Fatal(err)
			}
		}
		// Every app done is not yet complete: the target stays closed to ordinary mutations until it stores its completion.
		check(t, m.dst, ErrArriving)
		if _, err := m.sealTarget(t); err != nil {
			t.Fatal(err)
		}
		check(t, m.dst, nil)
	})
	t.Run("a restoring source", func(t *testing.T) {
		src, h, _ := parkedSource(t)
		if err := src.ResumeHandoff(ctx, mover, h.Attempt); err != nil {
			t.Fatal(err)
		}
		if ErrRestoring.Error() != "this environment is being restored after a move; finish it with kedgr migrate --abort" {
			t.Fatalf("ErrRestoring text = %q", ErrRestoring)
		}
		check(t, src, ErrRestoring)
		start(t, src)
		for _, app := range []string{"web", "worker"} {
			if err := src.HandoffAppDone(ctx, mover, h.Attempt, app, true); err != nil {
				t.Fatal(err)
			}
		}
		check(t, src, nil)
	})
}

func TestSnapshotCarriesHandoffTables(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.exportAll(t)
	path := filepath.Join(t.TempDir(), "snapshot.db")
	if _, err := m.src.Snapshot(ctx, path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for table, want := range map[string]int{"handoff": 1, "handoff_volumes": 2, "handoff_apps": 2, "handoff_file_tokens": 2, "handoff_exports": 3} {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != want {
			t.Errorf("snapshot %s rows = %d, %v, want %d", table, n, err, want)
		}
	}
}

func TestSchemaAddsHandoffTables(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v25.sql")
	s, err := Open(dir, keyFile, "dev")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, err := s.SchemaVersion(t.Context()); err != nil || v != schemaVersion {
		t.Fatalf("schema = %d, %v, want %d", v, err, schemaVersion)
	}
	if _, ok, err := s.Handoff(t.Context()); ok || err != nil {
		t.Fatalf("handoff of an upgraded state = %t, %v, want none", ok, err)
	}
	for _, table := range []string{"handoff", "handoff_volumes", "handoff_apps", "handoff_file_tokens", "handoff_exports"} {
		var n int
		if err := s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s in an upgraded state = %d, %v", table, n, err)
		}
	}
}

func TestAdoptCopyFlipsSideBeforePlacement(t *testing.T) {
	ctx := context.Background()
	src, h, _ := parkedSource(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "upload.db")
	if _, err := src.Snapshot(ctx, path); err != nil {
		t.Fatal(err)
	}
	sha := fileSHA(t, path)
	if err := AdoptCopy(ctx, path, moveScope, h.Attempt, volumeSum("not the upload")); err == nil {
		t.Fatal("a wrong SHA-256 was adopted")
	}
	wantConflict(t, "adopt another attempt", AdoptCopy(ctx, path, moveScope, "0123456789abcdef", sha))
	var owner *OwnerError
	if err := AdoptCopy(ctx, path, scope.ID{Project: "beta", Environment: "dev"}, h.Attempt, sha); !errors.As(err, &owner) {
		t.Fatalf("adopt as another project = %v", err)
	}
	if got := fileSHA(t, path); got != sha {
		t.Fatal("a refused adoption changed the file")
	}
	if err := AdoptCopy(ctx, path, moveScope, h.Attempt, sha); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("adoption left %s: %v", suffix, err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var side, phase, attempt, snapshot string
	if err := db.QueryRowContext(ctx, `SELECT side,phase,attempt,snapshot_sha256 FROM handoff`).Scan(&side, &phase, &attempt, &snapshot); err != nil {
		t.Fatal(err)
	}
	if side != string(HandoffTarget) || phase != string(HandoffParked) || attempt != h.Attempt || snapshot != sha {
		t.Fatalf("adopted row = %s %s %s %s, want target parked %s %s", side, phase, attempt, snapshot, h.Attempt, sha)
	}
}

// A target copy never carries a completion over from its source's row (amendment A8-4): the table refuses a completion on a
// parked source, with or without its facts, so the copy adopted from it holds none.
func TestAdoptCopyClearsCompletion(t *testing.T) {
	ctx := context.Background()
	src, h, _ := parkedSource(t)
	stale := sealJSON(t, src, handoffCompleteRecord, HandoffSeal{Attempt: h.Attempt, From: h.From, To: h.To, Side: string(HandoffTarget)})
	if _, err := src.db.ExecContext(ctx, `UPDATE handoff SET completion=? WHERE environment=?`, stale, src.env); !isCheckFailure(err) {
		t.Fatalf("a completion without its facts on a parked source: error %v, want the table to refuse it", err)
	}
	if _, err := src.db.ExecContext(ctx, `UPDATE handoff SET completion=?, completion_attempt=attempt, completion_from=handoff_from, completion_to=handoff_to WHERE environment=?`, stale, src.env); !isCheckFailure(err) {
		t.Fatalf("a completion on a parked source: error %v, want the table to refuse it", err)
	}
	adopted := func(path string) []byte {
		t.Helper()
		if err := AdoptCopy(ctx, path, moveScope, h.Attempt, fileSHA(t, path)); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var completion []byte
		if err := db.QueryRowContext(ctx, `SELECT completion FROM handoff`).Scan(&completion); err != nil {
			t.Fatal(err)
		}
		return completion
	}
	path := filepath.Join(t.TempDir(), "upload.db")
	if _, err := src.Snapshot(ctx, path); err != nil {
		t.Fatal(err)
	}
	if completion := adopted(path); completion != nil {
		t.Fatalf("the adopted copy kept completion %x", completion)
	}
	// A snapshot made under the previous schema has no constraints, so its parked row can hold a completion: adoption
	// still drops it.
	dir, _ := frozenState(t, "testdata/schema-v26.sql")
	path = filepath.Join(dir, "state.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO metadata VALUES('project',?),('environment',?)`, []byte(moveScope.Project), []byte(moveScope.Environment))
	if err == nil {
		err = insertHandoffRow(ctx, db, "handoff", sourceStopping.with(handoffRow{"environment": moveScope.Environment, "phase": "parked",
			"attempt": h.Attempt, "completion": stale}))
	}
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if completion := adopted(path); completion != nil {
		t.Fatalf("the copy adopted from a schema 26 snapshot kept completion %x", completion)
	}
}

// A rotation of the target's key leaves the handoff row's seals as they were issued for the peer, and the plain facts still
// identify the target's completion (amendment A8-14).
func TestRotateKeyLeavesHandoffSealsUntouched(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	completion := m.completeTarget(t)
	source := wantPhase(t, m.src, HandoffMoved)
	// A target never holds a receipt: activation checks the source's receipt and does not store it.
	if _, err := m.dst.db.ExecContext(ctx, `UPDATE handoff SET receipt=? WHERE environment=?`, source.Receipt, m.dst.env); !isCheckFailure(err) {
		t.Fatalf("a receipt on a target: error %v, want the table to refuse it", err)
	}
	for range 2 {
		if _, err := m.dst.RotateKey(ctx, mover, false); err != nil {
			t.Fatal(err)
		}
	}
	h := wantPhase(t, m.dst, HandoffArrived)
	if h.Receipt != nil || !bytes.Equal(h.Completion, completion) {
		t.Fatalf("after two rotations receipt %x and completion %x, want none and %x as issued", h.Receipt, h.Completion, completion)
	}
	if !h.Completed() {
		t.Fatal("the target's completion no longer counts after a rotation")
	}
	again, err := m.sealTarget(t)
	if err != nil || !bytes.Equal(again, completion) {
		t.Fatalf("a repeated seal after rotations = %x, %v, want the stored %x", again, err, completion)
	}
	// The source opens the seal under the key the target made it with.
	if err := m.src.AcceptCompletion(ctx, mover, m.h.Attempt, again); err != nil {
		t.Fatal(err)
	}
}

// A retire that fails after sealing returns no receipt and leaves the source parked (review F1).
func TestRetireFailureReturnsNoReceipt(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.exportAll(t)
	inventory, err := m.dst.Inventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.src.db.ExecContext(ctx, `CREATE TRIGGER fail_retire BEFORE UPDATE OF phase ON handoff WHEN NEW.phase='moved' BEGIN SELECT RAISE(ABORT, 'forced'); END`); err != nil {
		t.Fatal(err)
	}
	receipt, err := m.src.RetireHandoff(ctx, mover, m.h.Attempt, inventory)
	if err == nil || receipt != nil {
		t.Fatalf("a retire whose phase change failed = %x, %v, want no receipt and an error", receipt, err)
	}
	if h := wantPhase(t, m.src, HandoffParked); h.Receipt != nil {
		t.Fatalf("a failed retire stored receipt %x", h.Receipt)
	}
}

// A restart's eligibility follows admission order on this host, not the clock an operation copied from the source carries
// (review F2).
func TestResetAppDoneIgnoresCopiedClock(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.arrive(t)
	// The source's clock ran an hour ahead: the deploy copied with the state is stamped in this host's future.
	if _, err := m.dst.db.ExecContext(ctx, `UPDATE operations SET started=? WHERE environment=? AND app='web'`, time.Now().Add(time.Hour).UnixMilli(), m.dst.env); err != nil {
		t.Fatal(err)
	}
	start := func(id string) Operation {
		t.Helper()
		op, _, err := m.dst.Admit(ctx, Admission{RequestID: id, ActorID: "a", Kind: "handoff_start", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.dst.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		return op
	}
	first := start("start-web-1")
	if err := m.dst.HandoffAppDone(ctx, mover, m.h.Attempt, "web", true); err != nil {
		t.Fatal(err)
	}
	if err := m.dst.ResetAppDone(ctx, mover, m.h.Attempt, "web"); err != nil {
		t.Fatal(err)
	}
	web := appNamed(t, m.dst, "web")
	// Both starts are stamped in the reset's millisecond: only admission order tells them apart.
	stamp := func(id string) {
		t.Helper()
		if _, err := m.dst.db.ExecContext(ctx, `UPDATE operations SET started=? WHERE id=?`, web.Since.UnixMilli(), id); err != nil {
			t.Fatal(err)
		}
	}
	stamp(first.ID)
	if latest, found, err := m.dst.LatestOperation(ctx, "web", "handoff_start", web.StartMark); err != nil || found {
		t.Fatalf("a start from before the reset = %+v, %t, %v, want none", latest, found, err)
	}
	second := start("start-web-2")
	stamp(second.ID)
	if latest, found, err := m.dst.LatestOperation(ctx, "web", "handoff_start", web.StartMark); err != nil || !found || latest.ID != second.ID {
		t.Fatalf("the start after the reset = %+v, %t, %v, want %s", latest, found, err, second.ID)
	}
}

// History retention keeps the newest start of an app whose restart window is open, even when a start copied from a source
// whose clock ran ahead outranks it by time (review F7).
func TestRetentionKeepsNewestHandoffStart(t *testing.T) {
	ctx := context.Background()
	m := readyMove(t)
	m.arrive(t)
	// A second move: the copy holds the start that brought web up on the source, stamped an hour in this host's future.
	// The app keeps one release in its history.
	const retainOne = `{"project":"demo","apps":{"web":{"kind":"image","image":"alpine","roles":{"web":{}},"deploy":{"retain":1}}}}`
	for _, q := range []struct {
		query string
		args  []any
	}{
		{`UPDATE operations SET kind='handoff_start', started=? WHERE environment=? AND app='web'`, []any{time.Now().Add(time.Hour).UnixMilli(), m.dst.env}},
		{`UPDATE releases SET manifest=? WHERE environment=? AND app='web'`, []any{[]byte(retainOne), m.dst.env}},
	} {
		if _, err := m.dst.db.ExecContext(ctx, q.query, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	web := appNamed(t, m.dst, "web")
	start := func(id string) Operation {
		t.Helper()
		op, _, err := m.dst.Admit(ctx, Admission{RequestID: id, ActorID: "a", Kind: "handoff_start", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.dst.Finish(ctx, op.ID, Outcome{State: "failed"}); err != nil {
			t.Fatal(err)
		}
		return op
	}
	first := start("start-web-1")
	latest, found, err := m.dst.LatestOperation(ctx, "web", "handoff_start", web.StartMark)
	if err != nil || !found || latest.ID != first.ID || latest.State != "failed" {
		t.Fatalf("the newest start after history cleanup = %+v, %t, %v, want the failed %s", latest, found, err, first.ID)
	}
	// Only the newest start is pinned: an earlier one still ages out, though another app of the row has no start yet.
	second := start("start-web-2")
	if n := counted(t, m.dst, `SELECT count(*) FROM operations WHERE id=?`, first.ID); n != 0 {
		t.Fatalf("the earlier start is kept %d time(s), want it aged out", n)
	}
	if latest, found, err = m.dst.LatestOperation(ctx, "web", "handoff_start", web.StartMark); err != nil || !found || latest.ID != second.ID {
		t.Fatalf("the newest start = %+v, %t, %v, want %s", latest, found, err, second.ID)
	}
}

// A stale import step of an earlier attempt changes nothing of the current attempt's volume (review F5).
func TestStaleImportStepKeepsCurrentVolume(t *testing.T) {
	ctx := context.Background()
	src, h, key := parkedSource(t)
	dst, _ := targetCopy(t, src, key, h)
	const stale = "0123456789abcdef"
	wantConflict(t, "claim for an earlier attempt", dst.BeginImport(ctx, stale, "dev_data"))
	if err := dst.BeginImport(ctx, h.Attempt, "dev_data"); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "finish for an earlier attempt", dst.FinishImport(ctx, stale, "dev_data", 8, volumeSum("dev_data")))
	if err := dst.FinishImport(ctx, h.Attempt, "dev_data", 8, volumeSum("dev_data")); err != nil {
		t.Fatal(err)
	}
	wantConflict(t, "reset for an earlier attempt", dst.ResetImport(ctx, stale, "dev_data"))
	vols, err := dst.HandoffVolumes(ctx)
	if err != nil || vols[1].Name != "dev_data" || vols[1].Status != VolumeDone || vols[1].Size != 8 || vols[1].SHA256 != volumeSum("dev_data") {
		t.Fatalf("volume after stale steps = %+v, %v, want done with its size and digest", vols, err)
	}
}

// A WAL beside an uploaded copy is not covered by its SHA-256, so the copy is refused before it is opened (review F3).
func TestAdoptCopyRefusesCommittedWAL(t *testing.T) {
	ctx := context.Background()
	src, h, _ := parkedSource(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "upload.db")
	if _, err := src.Snapshot(ctx, path); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`PRAGMA journal_mode=WAL`)
	sha := fileSHA(t, path)
	main, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A write committed to the WAL and never checkpointed: the main file keeps its hash.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA wal_autocheckpoint=0; UPDATE handoff SET handoff_to='192.0.2.9:7443'`); err != nil {
		t.Fatal(err)
	}
	wal, err := os.ReadFile(path + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{path: main, path + "-wal": wal} {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := fileSHA(t, path); got != sha {
		t.Fatal("the fixture changed the main file")
	}
	if err := AdoptCopy(ctx, path, moveScope, h.Attempt, sha); err == nil {
		t.Fatal("a copy with a committed WAL beside it was adopted")
	}
	if got := fileSHA(t, path); got != sha {
		t.Fatal("a refused adoption changed the main file")
	}
	if got, err := os.ReadFile(path + "-wal"); err != nil || !bytes.Equal(got, wal) {
		t.Fatalf("a refused adoption changed the WAL: %v", err)
	}
}
