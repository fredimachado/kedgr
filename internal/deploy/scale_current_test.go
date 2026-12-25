package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

func scaleFrom(current *int, replicas int) Request {
	return Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", RequestID: "scale-from", Replicas: &replicas, CurrentReplicas: current}}
}

// assertScaleRefused proves that a scale ended failed with text, wrote no service and left the environment unlocked.
func assertScaleRefused(t *testing.T, c *Controller, f *swarmTasks, op state.Operation, out state.Outcome, text string) {
	t.Helper()
	if out.State != "failed" || out.Public.Category().Text() != text || out.Public.Reason().Text() != text {
		t.Fatalf("outcome = %s: %q, reason %q, want failed: %q", out.State, out.Public.Category().Text(), out.Public.Reason().Text(), text)
	}
	if got := f.recordedWrites(); len(got) != 0 {
		t.Fatalf("writes = %v, want none", got)
	}
	if err := c.finish(t.Context(), op, out, target{}); err != nil {
		t.Fatal(err)
	}
	if lock, err := c.Store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("lock = %+v, err = %v, want no lock", lock, err)
	}
}

func TestScaleChecksTheConfiguredReplicas(t *testing.T) {
	for _, tc := range []struct {
		name          string
		live, running int
		current       *int
		replicas      int
		want          string
	}{
		{name: "match", live: 2, running: 2, current: intPtr(2), replicas: 3},
		{name: "mismatch", live: 6, running: 6, current: intPtr(2), replicas: 3, want: "role web has 6 replicas, not 2; nothing was changed"},
		{name: "expects zero of a stopped role", current: intPtr(0), replicas: 2},
		{name: "expects zero of a running role", live: 2, running: 2, current: intPtr(0), replicas: 3, want: "role web has 2 replicas, not 0; nothing was changed"},
		{name: "expects replicas of a stopped role", current: intPtr(2), replicas: 3, want: "role web has 0 replicas, not 2; nothing was changed"},
		{name: "scale to the current count", live: 3, running: 3, current: intPtr(3), replicas: 3},
		{name: "fewer tasks run than configured", live: 2, running: 1, current: intPtr(2), replicas: 3},
		{name: "expects the running tasks", live: 2, running: 1, current: intPtr(1), replicas: 3, want: "role web has 2 replicas, not 1; nothing was changed"},
		{name: "omitted", live: 6, running: 6, replicas: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, spec := labelledScaleFixture(t, tc.live, "")
			f.tasks = f.tasks[:tc.running]
			req := scaleFrom(tc.current, tc.replicas)
			dry := req
			dry.DryRun = true
			plan, err := c.Plan(t.Context(), Actor{Admin: true}, dry)
			if tc.want != "" {
				if err == nil || err.Error() != tc.want {
					t.Fatalf("Plan = %+v, %v, want %q", plan, err, tc.want)
				}
			} else if err != nil || !reflect.DeepEqual(plan, Plan{App: "web", Roles: []string{"web"}}) {
				t.Fatalf("Plan = %+v, %v, want only app and role web", plan, err)
			}
			synctest.Test(t, func(t *testing.T) {
				op := admitSwarmOp(t, t.Context(), c.Store, f, req.RequestID, "scale")
				out := c.runOperation(t.Context(), op, Actor{Admin: true}, req)
				if tc.want != "" {
					assertScaleRefused(t, c, f, op, out, tc.want)
					if !slices.Equal(f.currentSpec(), spec) || f.version != 9 {
						t.Fatalf("service changed: version %d, spec %s", f.version, f.currentSpec())
					}
					return
				}
				if out.State != "succeeded" || specReplicaCount(t, f.currentSpec()) != tc.replicas {
					t.Fatalf("scale = %s: %s, spec %s", out.State, out.Public.Category().Text(), f.currentSpec())
				}
				// The expectation reaches neither the service nor the journal.
				want, _, err := runtimeSpec(spec, state.Binding{App: "web", Role: "web", Name: "existing"}, "proj", "test", op.ID, "scale", &tc.replicas, 0)
				if err != nil || !slices.Equal(f.currentSpec(), want) {
					t.Fatalf("written spec %s, want %s (%v)", f.currentSpec(), want, err)
				}
			})
		})
	}
}

// setReplicas is a change by hand of the replica count, as docker service scale makes it.
func (f *swarmTasks) setReplicas(t *testing.T, replicas int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var spec map[string]any
	if err := json.Unmarshal(f.spec, &spec); err != nil {
		t.Fatal(err)
	}
	spec["Mode"] = map[string]any{"Replicated": map[string]any{"Replicas": replicas}}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	f.spec = raw
	f.version++
}

// conflictingEngine refuses its first update out of sequence, because change came just before it.
type conflictingEngine struct {
	*swarmTasks
	change func()
	sent   int
}

func (e *conflictingEngine) UpdateService(ctx context.Context, id string, v uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	e.sent++
	if e.sent == 1 {
		e.change()
		return outOfSequence()
	}
	return e.swarmTasks.UpdateService(ctx, id, v, spec, auth)
}

func TestScaleRefusesACountThatChangesBeforeItsUpdate(t *testing.T) {
	const refused = "role web has 6 replicas, not 2; nothing was changed"
	run := func(t *testing.T, c *Controller, f *swarmTasks) (state.Operation, state.Outcome) {
		op := admitSwarmOp(t, t.Context(), c.Store, f, "scale-race", "scale")
		return op, c.runOperation(t.Context(), op, Actor{Admin: true}, scaleFrom(intPtr(2), 3))
	}
	// changeAt changes the count after the inspection of that number, which still shows the old one.
	changeAt := func(t *testing.T, f *swarmTasks, number int, settled string) {
		inspections := 0
		f.inspect = func(_ context.Context, live engine.ServiceSnapshot) (engine.ServiceSnapshot, error) {
			if inspections++; inspections == number {
				f.setReplicas(t, 6)
				f.mu.Lock()
				f.updateStatus.State = settled
				f.mu.Unlock()
			}
			return live, nil
		}
	}

	t.Run("between the plan and the operation", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "")
		if _, err := c.Plan(t.Context(), Actor{Admin: true}, scaleFrom(intPtr(2), 3)); err != nil {
			t.Fatal(err)
		}
		f.setReplicas(t, 6)
		synctest.Test(t, func(t *testing.T) {
			op, out := run(t, c, f)
			assertScaleRefused(t, c, f, op, out, refused)
			if intents, err := c.Store.Intents(t.Context(), op.ID); err != nil || len(intents) != 0 {
				t.Fatalf("intents = %+v, err = %v, want none", intents, err)
			}
		})
	})
	t.Run("between the snapshot and the next read", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "")
		changeAt(t, f, 1, "")
		synctest.Test(t, func(t *testing.T) {
			op, out := run(t, c, f)
			assertScaleRefused(t, c, f, op, out, refused)
		})
	})
	t.Run("while it waits for an earlier update", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "updating")
		changeAt(t, f, 2, "completed")
		synctest.Test(t, func(t *testing.T) {
			op, out := run(t, c, f)
			assertScaleRefused(t, c, f, op, out, refused)
		})
	})
	t.Run("between the last read and the update", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "")
		e := &conflictingEngine{swarmTasks: f, change: func() { f.setReplicas(t, 6) }}
		c.Engine = e
		synctest.Test(t, func(t *testing.T) {
			op, out := run(t, c, f)
			assertScaleRefused(t, c, f, op, out, refused)
			if e.sent != 1 {
				t.Fatalf("updates sent = %d, want 1", e.sent)
			}
		})
	})
	t.Run("a conflict that keeps the count is tried again", func(t *testing.T) {
		c, f, _ := labelledScaleFixture(t, 2, "")
		e := &conflictingEngine{swarmTasks: f, change: func() { f.version++ }}
		c.Engine = e
		synctest.Test(t, func(t *testing.T) {
			_, out := run(t, c, f)
			if out.State != "succeeded" || e.sent != 2 || specReplicaCount(t, f.currentSpec()) != 3 {
				t.Fatalf("scale = %s: %s, updates sent %d, spec %s", out.State, out.Public.Category().Text(), e.sent, f.currentSpec())
			}
		})
	})
}

// A service without Kedgr's labels, such as an adopted one, takes the same check.
func TestScaleChecksTheConfiguredReplicasOfAnUnlabelledService(t *testing.T) {
	for _, tc := range []struct {
		current int
		state   string
		text    string
		writes  int
	}{
		{current: 1, state: "succeeded", writes: 1},
		{current: 2, state: "failed", text: "role web has 1 replicas, not 2; nothing was changed"},
	} {
		c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
		op := admitSwarmRuntime(t, f, "scale")
		synctest.Test(t, func(t *testing.T) {
			req := scaleFrom(&tc.current, 2)
			req.App = "app"
			out := c.runOperation(t.Context(), op, Actor{}, req)
			if out.State != tc.state || out.Public.Category().Text() != tc.text || f.updates != tc.writes {
				t.Errorf("current %d: %s: %q, writes %d, want %s: %q, writes %d", tc.current, out.State, out.Public.Category().Text(), f.updates, tc.state, tc.text, tc.writes)
			}
		})
	}
}

func TestScaleWithTheRightCountStillReportsTheLastUpdate(t *testing.T) {
	for _, status := range []string{"paused", "rollback_paused", "updating", "rollback_started", "completed"} {
		c, _ := pausedUpdateFixture(t, status)
		want, wantErr := c.Plan(t.Context(), Actor{Admin: true}, scaleFrom(nil, 3))
		got, err := c.Plan(t.Context(), Actor{Admin: true}, scaleFrom(intPtr(2), 3))
		if !reflect.DeepEqual(got, want) || (err == nil) != (wantErr == nil) || err != nil && err.Error() != wantErr.Error() {
			t.Errorf("%s: Plan = %+v, %v, want %+v, %v", status, got, err, want, wantErr)
		}
	}
}

func TestScaleRequestWithAnotherExpectationIsAnotherRequest(t *testing.T) {
	c, _, _ := labelledScaleFixture(t, 2, "")
	req := scaleFrom(intPtr(2), 3)
	op := seedAdmission(t, c.Store, req)
	actor := Actor{ID: "admin", Admin: true}
	if got, created, err := c.Admit(t.Context(), actor, req); err != nil || created || got.ID != op.ID {
		t.Fatalf("resent request = %s, created %v, err %v, want %s", got.ID, created, err, op.ID)
	}
	for _, current := range []*int{nil, intPtr(0), intPtr(3)} {
		changed := scaleFrom(current, 3)
		if _, _, err := c.Admit(t.Context(), actor, changed); !errors.Is(err, state.ErrConflict) {
			t.Errorf("same request ID with expectation %v: %v, want a conflict", current, err)
		}
	}
}

func TestCurrentReplicasBelongToAScale(t *testing.T) {
	c, f, _ := labelledScaleFixture(t, 2, "")
	const want = "current_replicas applies to scale and is 0 to 1000"
	for _, tc := range []struct {
		kind    string
		current int
	}{{"restart", 2}, {"deploy", 2}, {"rollback", 2}, {"scale", -1}, {"scale", 1001}} {
		req := scaleFrom(&tc.current, 3)
		req.Kind = tc.kind
		if _, err := c.Plan(t.Context(), Actor{ID: "admin", Admin: true}, req); err == nil || err.Error() != want {
			t.Errorf("Plan of %s with %d: %v, want %q", tc.kind, tc.current, err, want)
		}
		if _, _, err := c.Admit(t.Context(), Actor{ID: "admin", Admin: true}, req); err == nil || err.Error() != want {
			t.Errorf("Admit of %s with %d: %v, want %q", tc.kind, tc.current, err, want)
		}
	}
	if err := c.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.recordedWrites(); len(got) != 0 {
		t.Fatalf("writes = %v, want none", got)
	}
}
