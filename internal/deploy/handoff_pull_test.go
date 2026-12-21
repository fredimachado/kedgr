package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// pullDocker is the park fixture's Docker on a target: it holds only the digest references in local, and a pull takes
// pullTakes of (fake) time.
type pullDocker struct {
	*parkDocker
	mu        sync.Mutex
	local     map[string]bool
	pulls     []string
	pullTakes time.Duration
	// incomplete, when set, answers an inspect of a held digest reference with no image ID, as Docker's {} decodes.
	incomplete bool
}

func (d *pullDocker) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	if !strings.Contains(ref, "@sha256:") {
		return d.parkDocker.InspectImage(ctx, ref)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.local[ref] {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	if d.incomplete {
		return engine.Image{}, nil
	}
	return engine.Image{ID: "id-" + ref}, nil
}

func (d *pullDocker) PullImage(ctx context.Context, ref string, _ *engine.RegistryAuth) error {
	select {
	case <-time.After(d.pullTakes):
	case <-ctx.Done():
		return ctx.Err()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pulls = append(d.pulls, ref)
	d.local[ref] = true
	return nil
}

// pullFixture is a parked park fixture whose row is turned into the parked target's, as setup installs it there.
type pullFixture struct {
	*parkFixture
	docker  *pullDocker
	attempt string
}

func newPullFixture(t *testing.T, side state.HandoffSide) *pullFixture {
	t.Helper()
	f := newParkFixture(t)
	if op := f.park("park"); op.State != "succeeded" {
		t.Fatalf("park %s: %s", op.State, op.Err)
	}
	ctx := context.Background()
	h, _, err := f.store.Handoff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.Side = side
	if err = f.store.SetHandoffForTest(ctx, h); err != nil {
		t.Fatal(err)
	}
	d := &pullDocker{parkDocker: f.docker, local: map[string]bool{dbPin: true}, pullTakes: 90 * time.Second}
	f.ctrl.Engine = soleNode(d)
	f.ctrl.Hosts = hostOf(d)
	return &pullFixture{parkFixture: f, docker: d, attempt: h.Attempt}
}

// The pull of a move's images runs as an operation: its admission answers at once, though each pull takes 90 s. It pulls
// every recorded image the target lacks, never one it holds, and marks each app pulled (plan-39 a F2).
func TestHandoffPullIsAnOperation(t *testing.T) {
	f := newPullFixture(t, state.HandoffTarget)
	var want []string
	for _, a := range f.recorded() {
		if a.Image != "" {
			want = append(want, a.Image)
		}
	}
	slices.Sort(want)
	if len(want) == 0 {
		t.Fatal("the fixture records no image app")
	}
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		op, err := f.ctrl.HandoffPull(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "pull"}}, f.attempt)
		if err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(start); waited != 0 || op.Kind != "handoff_pull" {
			t.Fatalf("admission %+v after %v, want a handoff_pull operation at once", op, waited)
		}
		// A failure-only watchdog, in fake time.
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != time.Duration(len(want))*90*time.Second {
			t.Errorf("the pulls took %v, want %v", took, time.Duration(len(want))*90*time.Second)
		}
		if op, err = f.store.Operation(ctx, op.ID); err != nil || op.State != "succeeded" {
			t.Fatalf("pull %+v %v, want it succeeded", op, err)
		}
	})
	got := slices.Sorted(slices.Values(f.docker.pulls))
	if !slices.Equal(got, want) {
		t.Fatalf("pulled %v, want only the absent images %v", got, want)
	}
	for _, a := range f.recorded() {
		if !a.Pulled {
			t.Fatalf("app %s not marked pulled", a.Name)
		}
	}
	// A later pull, as a rerun of the move sends, skips every app marked pulled: it reads no image again.
	f.docker.mu.Lock()
	f.docker.local, f.docker.pulls = map[string]bool{}, nil
	f.docker.mu.Unlock()
	synctest.Test(t, func(t *testing.T) {
		op, err := f.ctrl.HandoffPull(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "pull-again"}}, f.attempt)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if op, err = f.store.Operation(ctx, op.ID); err != nil || op.State != "succeeded" {
			t.Fatalf("second pull %+v %v", op, err)
		}
	})
	if len(f.docker.pulls) != 0 {
		t.Fatalf("a second pull pulled %v, want nothing: every app is marked pulled", f.docker.pulls)
	}
}

// A failed pull fails the operation with fixed text and marks nothing pulled for that app.
func TestHandoffPullFailureIsFixedText(t *testing.T) {
	f := newPullFixture(t, state.HandoffTarget)
	f.ctrl.Engine = soleNode(failingPull{f.docker})
	f.ctrl.Hosts = hostOf(failingPull{f.docker})
	synctest.Test(t, func(t *testing.T) {
		op, err := f.ctrl.HandoffPull(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "pull"}}, f.attempt)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if op, err = f.store.Operation(ctx, op.ID); err != nil || op.State != "failed" || op.Err != "image pull failed" || !PublicMessage(op.Err) {
			t.Fatalf("pull %+v %v, want it failed with the public fixed text", op, err)
		}
		if op.Public.Category().Code() != reason.ImagePullFailed || op.Public.Reason().Code() != reason.PullImage {
			t.Fatalf("pull Public = (%q, %q), want (%q, %q)", op.Public.Category().Code(), op.Public.Reason().Code(), reason.ImagePullFailed, reason.PullImage)
		}
	})
	for _, a := range f.recorded() {
		if a.Pulled && a.Image != "" {
			t.Fatalf("app %s marked pulled after a failed pull", a.Name)
		}
	}
}

// An inspect that succeeds with no image ID does not show the image is held: the pull fails and marks nothing (review
// S4-F8).
func TestHandoffPullRefusesAnIncompleteInspect(t *testing.T) {
	f := newPullFixture(t, state.HandoffTarget)
	// Every image is held, so only the first inspect runs: its answer alone must not count as the image.
	for _, a := range f.recorded() {
		for _, ref := range append(slices.Collect(maps.Values(a.Pins)), a.Image) {
			f.docker.local[ref] = true
		}
	}
	f.docker.incomplete = true
	synctest.Test(t, func(t *testing.T) {
		op, err := f.ctrl.HandoffPull(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "pull"}}, f.attempt)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if op, err = f.store.Operation(ctx, op.ID); err != nil || op.State != "failed" || op.Err != "image pull failed" {
			t.Fatalf("pull %+v %v, want it failed with the fixed text", op, err)
		}
	})
	if len(f.docker.pulls) != 0 {
		t.Fatalf("pulled %v, want nothing: every image is held", f.docker.pulls)
	}
	for _, a := range f.recorded() {
		if a.Pulled {
			t.Fatalf("app %s marked pulled after an incomplete inspect", a.Name)
		}
	}
}

// incompleteInspect answers every image inspect with 200 and {}, which decodes to an image with no ID.
type incompleteInspect struct{ *positiveEngine }

func (incompleteInspect) InspectImage(context.Context, string) (engine.Image, error) {
	return engine.Image{}, nil
}

// The same incomplete inspect means two things: an ordinary deploy carries on with the reference it prepared, as it
// always did, while a move, which must know the image is held, refuses it (review S4-F9).
func TestOnlyAMoveRequiresAnImageIDFromItsFirstInspect(t *testing.T) {
	e := incompleteInspect{&positiveEngine{}}
	c := Controller{Store: openStore(t), Engine: e, Hosts: hostOf(e)}
	ctx := context.Background()
	if _, failure, err := c.ensureImage(ctx, preparedPlan{Image: dbPin}, []manifest.Where{manifest.Anywhere{}}); err != nil || !failure.IsZero() {
		t.Fatalf("ordinary deploy: %+v %v, want it to carry on", failure, err)
	}
	if _, failure, err := c.ensureHandoffReference(ctx, dbPin, nil); err == nil || failure != reason.Fixed(reason.ImageInspectionFailed) {
		t.Fatalf("move: %+v %v, want the inspection refused", failure, err)
	}
}

type failingPull struct{ *pullDocker }

func (failingPull) PullImage(context.Context, string, *engine.RegistryAuth) error {
	return errors.New("registry unavailable")
}

// The pull is the move's own operation: Admit takes kind handoff_pull while the gate is closed, but only on the parked
// target of this attempt. A parked source, or another attempt, is refused before anything is admitted.
func TestHandoffPullAdmittedWhileParked(t *testing.T) {
	admin := Actor{ID: "admin", Admin: true}
	for _, tc := range []struct {
		name    string
		side    state.HandoffSide
		attempt func(string) string
	}{
		{"a parked source", state.HandoffSource, func(a string) string { return a }},
		{"another attempt", state.HandoffTarget, func(string) string { return "00112233445566ff" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPullFixture(t, tc.side)
			_, err := f.ctrl.HandoffPull(context.Background(), admin, Request{DeployRequest: api.DeployRequest{RequestID: "pull"}}, tc.attempt(f.attempt))
			var public *api.Error
			if !errors.As(err, &public) || public.Status != 409 || public.Message != "the move is not waiting for its images here" {
				t.Fatalf("pull: %v, want the fixed refusal", err)
			}
			if _, err := f.store.OperationForRequest(context.Background(), "pull"); err == nil {
				t.Fatal("a refused pull was admitted")
			}
		})
	}
	t.Run("a non-admin", func(t *testing.T) {
		f := newPullFixture(t, state.HandoffTarget)
		if _, err := f.ctrl.HandoffPull(context.Background(), Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "pull"}}, f.attempt); err == nil {
			t.Fatal("a non-admin pull was admitted")
		}
	})
	t.Run("the parked target", func(t *testing.T) {
		f := newPullFixture(t, state.HandoffTarget)
		f.docker.local = map[string]bool{}
		for _, a := range f.recorded() {
			for _, ref := range append(slices.Collect(maps.Values(a.Pins)), a.Image) {
				f.docker.local[ref] = true
			}
		}
		synctest.Test(t, func(t *testing.T) {
			op, err := f.ctrl.HandoffPull(t.Context(), admin, Request{DeployRequest: api.DeployRequest{RequestID: "pull"}}, f.attempt)
			if err != nil || op.Kind != "handoff_pull" {
				t.Fatalf("pull %+v %v, want it admitted", op, err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
			defer cancel()
			if err := f.ctrl.Drain(ctx); err != nil {
				t.Fatal(err)
			}
		})
		if len(f.docker.pulls) != 0 {
			t.Fatalf("pulled %v, want nothing: every image is present", f.docker.pulls)
		}
	})
}

// An agent that restarts during a pull fails the operation with fixed text; the next pull starts again, and skips what is
// pulled.
func TestHandoffPullRecoveryFailsTheOperation(t *testing.T) {
	f := newPullFixture(t, state.HandoffTarget)
	ctx := context.Background()
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "crashed", ActorID: "admin", Kind: "handoff_pull", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ctrl.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.Operation(ctx, op.ID)
	if err != nil || got.State != "failed" || got.Err != "the move's image pull was interrupted: run kedgr migrate again" || !PublicMessage(got.Err) {
		t.Fatalf("operation %+v %v", got, err)
	}
}
