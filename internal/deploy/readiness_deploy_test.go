package deploy

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// readyManifest is webManifest with role web on port 8080. With ready, the role has readiness on /healthz within 5s.
func readyManifest(ready bool, app func(*manifest.App)) manifest.Manifest {
	return webManifest(testDeployTimeout, func(a *manifest.App) {
		r := a.Roles["web"]
		r.Port = 8080
		if ready {
			r.Readiness = &manifest.Readiness{Path: "/healthz", Timeout: "5s"}
		}
		a.Roles["web"] = r
		if app != nil {
			app(a)
		}
	})
}

// switchedGet answers Get through the function it holds, which a test swaps between two deploys.
type switchedGet struct {
	mu     sync.Mutex
	answer func(ctx context.Context) error
}

func (s *switchedGet) set(answer func(ctx context.Context) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answer
}

func (s *switchedGet) get(ctx context.Context, _ string, _ int) error {
	s.mu.Lock()
	answer := s.answer
	s.mu.Unlock()
	if answer == nil {
		return nil
	}
	return answer(ctx)
}

func getCalls(r *fakeReacher) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.calls {
		if strings.Contains(c, " GET ") {
			out = append(out, c)
		}
	}
	return out
}

// watchedDeploy is finalDeploy with a watchdog that fires only on failure: if the deploy never ends, it calls release to free
// what the test's fakes hold, waits for the deploy to end, and fails the test.
func watchedDeploy(t *testing.T, c *Controller, s *state.Store, request, digit string, m manifest.Manifest, release func()) state.Operation {
	t.Helper()
	ctx := context.Background()
	op, _, err := c.Admit(ctx, Actor{ID: "a", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: request, App: "web", Version: digestOfLetter(digit), Manifest: m}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Drain(ctx) }()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Hour):
		release()
		<-done
		t.Fatal("the deploy did not end; the readiness fake was released")
	}
	op, err = s.Operation(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

// requireUnreadyRolledBack deploys candidate "b" over the ready release "a" with answer as the candidate's readiness, and
// checks the deploy was taken back: the previous release and service stay, nothing was recorded past the rollout, and the
// lock is free. release frees whatever answer may wait on. It runs if the deploy never ends, and at cleanup before the
// fixture drains.
func requireUnreadyRolledBack(t *testing.T, m manifest.Manifest, answer func(ctx context.Context) error, release func(), reason string) *fakeReacher {
	t.Helper()
	c, s, f := finalFixture(t, "", 1)
	t.Cleanup(release)
	sw := &switchedGet{}
	r := &fakeReacher{get: sw.get}
	c.Reacher = r
	ctx := context.Background()
	prior := finalDeploy(t, c, s, "prior", "a", m)
	if prior.State != "succeeded" {
		t.Fatalf("prior deployment %s: %s", prior.State, prior.Err)
	}
	previous, err := s.Applied(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	before, err := f.boundFake.InspectService(ctx, "proj-test-web-web")
	if err != nil {
		t.Fatal(err)
	}
	sw.set(answer)
	op := watchedDeploy(t, c, s, "candidate", "b", m, release)
	if op.State != "rolled_back" || op.Err != "rollout failed and was cleaned up" || op.Reason != reason {
		t.Fatalf("candidate: state %s, err %q, reason %q; want rolled_back with %q", op.State, op.Err, op.Reason, reason)
	}
	intents, err := s.Intents(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range intents {
		if i.Kind != "update" {
			t.Fatalf("intent %d is %s: readiness records no intent and no barrier", i.Ordinal, i.Kind)
		}
	}
	applied, err := s.Applied(ctx, "web")
	if err != nil || applied.ID != previous.ID || applied.Digest != previous.Digest {
		t.Fatalf("applied %+v %v, want the previous release %+v", applied, err, previous)
	}
	live, err := f.boundFake.InspectService(ctx, "proj-test-web-web")
	if err != nil || live.ID != before.ID || !sameSpec(live.Spec, continuing(before.Spec)) {
		t.Fatalf("previous service not restored: %+v %v", live, err)
	}
	if _, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("lock after the failed readiness: %v", err)
	}
	return r
}

func TestUnreadyCandidateRestoresThePreviousRelease(t *testing.T) {
	const reason = "role web: not ready: HTTP 404, want 200"
	t.Run("wrong status", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			requireUnreadyRolledBack(t, readyManifest(true, nil), func(context.Context) error { return &WrongStatus{Got: 404} }, func() {}, reason)
		})
	})
	t.Run("late success", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// The second answer waits for its deadline. freed, which the test owns, ends that wait if a regression gives
			// Get a context with no deadline.
			var mu sync.Mutex
			calls := 0
			freed := make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(freed) }) }
			answer := func(ctx context.Context) error {
				mu.Lock()
				calls++
				n := calls
				mu.Unlock()
				if n == 1 {
					return &WrongStatus{Got: 404}
				}
				select {
				case <-ctx.Done():
				case <-freed:
				}
				return nil
			}
			requireUnreadyRolledBack(t, readyManifest(true, nil), answer, release, reason)
		})
	})
}

func TestVerifyOffDoesNotTurnOffReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		off := false
		m := readyManifest(true, func(a *manifest.App) { a.Deploy.Verify = &off })
		r := requireUnreadyRolledBack(t, m, func(context.Context) error { return &WrongStatus{Got: 404} }, func() {}, "role web: not ready: HTTP 404, want 200")
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, c := range r.calls {
			if !strings.Contains(c, " GET ") {
				t.Fatalf("reach call %q with deploy.verify: false", c)
			}
		}
	})
}

func TestRoleWithoutReadinessIsNotGated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s, _ := finalFixture(t, "", 1)
		r := &fakeReacher{get: func(context.Context, string, int) error { return &WrongStatus{Got: 404} }}
		c.Reacher = r
		op := finalDeploy(t, c, s, "candidate", "a", readyManifest(false, nil))
		if op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		if got := getCalls(r); len(got) != 0 {
			t.Fatalf("GET calls %q for a role without readiness", got)
		}
	})
}

func TestPublicHostnameFailureAfterReadinessKeepsTheRelease(t *testing.T) {
	f := newIngressFixture(t)
	r := &fakeReacher{}
	f.ctrl.Reacher = r
	f.outsideNothing()
	m := withIngress(t, apiApps(`{"port":8080,"health":{"test":["CMD","true"]},"hostnames":["api.example.com"],"readiness":{"path":"/healthz"}}`, ""))
	f.applyIngress("apply", m)
	op := f.deploy("d1", "api", apiFirst, m)
	if op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	want := []string{
		"role web: ready: GET /healthz answered 200 on the network",
		okNetwork,
		"role web: nothing answers at https://api.example.com from outside; DNS or the route may still be settling",
	}
	if got := verifyLines(t, f.store, op.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("events %q, want %q", got, want)
	}
	if got := getCalls(r); !reflect.DeepEqual(got, []string{"overlay demo-test-api-web:8080 GET /healthz 200"}) {
		t.Fatalf("GET calls %q", got)
	}
	applied, err := f.store.Applied(context.Background(), "api")
	if err != nil || !strings.HasSuffix(applied.Digest, "@"+apiFirst) || applied.OperationID != op.ID {
		t.Fatalf("applied %s from %s (%v), want the new release from %s", applied.Digest, applied.OperationID, err, op.ID)
	}
}
