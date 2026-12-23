package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/reason"
)

// Compile-time check that rolloutEngine satisfies convergenceReader and closed variants stay wired.
var (
	_ convergenceReader = rolloutEngine(nil)
	_ completionMode    = replicatedGoal{}
	_ completionMode    = countGoal{}
	_ completionMode    = globalGoal{}
	_ candidate         = taskMatch{}
	_ candidate         = predecessorImage{}
	_ candidate         = stoppedService{}
	_ convergence       = settled{}
	_ convergence       = progressing{}
	_ convergence       = paused{}
	_ convergence       = failed{}
)

func convergeReplicatedSpec(name string, replicas int, gen string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(
		`{"Name":%q,"Mode":{"Replicated":{"Replicas":%d}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:%s","Labels":{"kedgr.operation":%q}}}}`,
		name, replicas, strings.Repeat("b", 64), gen,
	))
}

func convergeGlobalSpec(name, gen string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(
		`{"Name":%q,"Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"img@sha256:%s","Labels":{"kedgr.operation":%q}}}}`,
		name, strings.Repeat("c", 64), gen,
	))
}

func convergeTask(id, svcID, gen, desired, state string, slot uint64, nodeID string) engine.ServiceTask {
	return engine.ServiceTask{
		ID:           id,
		ServiceID:    svcID,
		ContainerID:  "c-" + id,
		NodeID:       nodeID,
		Slot:         slot,
		DesiredState: desired,
		State:        state,
		Image:        "img@sha256:" + strings.Repeat("b", 64),
		Labels:       map[string]string{"kedgr.operation": gen},
	}
}

func assertConvergence(t *testing.T, got, want convergence) {
	t.Helper()
	switch w := want.(type) {
	case settled:
		g, ok := got.(settled)
		if !ok || !g.deadline.Equal(w.deadline) {
			t.Fatalf("got %#v, want settled %#v", got, w)
		}
	case progressing:
		g, ok := got.(progressing)
		if !ok || g.missing != w.missing || !g.next.Equal(w.next) {
			t.Fatalf("got %#v, want progressing %#v", got, w)
		}
	case paused:
		g, ok := got.(paused)
		if !ok || g.rollback != w.rollback {
			t.Fatalf("got %#v, want paused %#v", got, w)
		}
	case failed:
		g, ok := got.(failed)
		if !ok || !errors.Is(g.cause, w.cause) {
			t.Fatalf("got %#v, want failed{%v}", got, w.cause)
		}
	default:
		t.Fatalf("unexpected want type %#v", want)
	}
}

func TestConvergeGoalConstructors(t *testing.T) {
	rep0 := convergeReplicatedSpec("svc", 0, "op-new")
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	rep2 := convergeReplicatedSpec("svc", 2, "op-new")
	beforeRep0 := convergeReplicatedSpec("svc", 0, "op-old")
	beforeRep2 := convergeReplicatedSpec("svc", 2, "op-old")
	glob := convergeGlobalSpec("connector", "op-new")
	beforeGlob := convergeGlobalSpec("connector", "op-old")

	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	pred := predecessorImage{id: "svc-1", image: "img@sha256:" + strings.Repeat("a", 64)}
	stopped := stoppedService{id: "svc-1"}

	t.Run("binding combinations", func(t *testing.T) {
		cases := []struct {
			name        string
			build       func() (serviceGoal, error)
			wantForward bool
			wantMode    completionMode
		}{
			{
				name:        "replicated create",
				build:       func() (serviceGoal, error) { return rolloutGoal(match, rep2, nil, false) },
				wantForward: false,
				wantMode:    replicatedGoal{replicas: 2, native: false},
			},
			{
				name:        "replicated replacement with positive target and nonzero predecessor",
				build:       func() (serviceGoal, error) { return rolloutGoal(match, rep2, beforeRep2, false) },
				wantForward: true,
				wantMode:    replicatedGoal{replicas: 2, native: true},
			},
			{
				name:        "replicated replacement from zero",
				build:       func() (serviceGoal, error) { return rolloutGoal(match, rep2, beforeRep0, false) },
				wantForward: true,
				wantMode:    replicatedGoal{replicas: 2, native: false},
			},
			{
				name:        "replicated replacement to zero",
				build:       func() (serviceGoal, error) { return rolloutGoal(stopped, rep0, beforeRep2, false) },
				wantForward: true,
				wantMode:    replicatedGoal{replicas: 0, native: false},
			},
			{
				name:        "global create",
				build:       func() (serviceGoal, error) { return rolloutGoal(match, glob, nil, false) },
				wantForward: false,
				wantMode:    globalGoal{},
			},
			{
				name:        "global replacement including disjoint placement move",
				build:       func() (serviceGoal, error) { return rolloutGoal(match, glob, beforeGlob, false) },
				wantForward: true,
				wantMode:    globalGoal{},
			},
			{
				name:        "count-only scale positive",
				build:       func() (serviceGoal, error) { return rolloutGoal(match, rep2, beforeRep2, true) },
				wantForward: false,
				wantMode:    countGoal{replicas: 2},
			},
			{
				name:        "count-only scale or restoration to zero",
				build:       func() (serviceGoal, error) { return rolloutGoal(match, rep0, beforeRep2, true) },
				wantForward: false,
				wantMode:    countGoal{replicas: 0},
			},
			{
				name:        "observed or restored replicated spec",
				build:       func() (serviceGoal, error) { return observedGoal(match, rep1) },
				wantForward: false,
				wantMode:    replicatedGoal{replicas: 1, native: false},
			},
			{
				name:        "observed zero replicated spec with stoppedService",
				build:       func() (serviceGoal, error) { return observedGoal(stopped, rep0) },
				wantForward: false,
				wantMode:    replicatedGoal{replicas: 0, native: false},
			},
			{
				name:        "observed restored replicated spec with predecessorImage",
				build:       func() (serviceGoal, error) { return observedGoal(pred, rep1) },
				wantForward: false,
				wantMode:    replicatedGoal{replicas: 1, native: false},
			},
			{
				name:        "observed or restored global spec",
				build:       func() (serviceGoal, error) { return observedGoal(match, glob) },
				wantForward: false,
				wantMode:    globalGoal{},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := tc.build()
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got.forward != tc.wantForward {
					t.Fatalf("forward = %v, want %v", got.forward, tc.wantForward)
				}
				if got.mode != tc.wantMode {
					t.Fatalf("mode = %#v, want %#v", got.mode, tc.wantMode)
				}
				if got.candidate == nil || got.candidate.service() != "svc-1" {
					t.Fatalf("candidate = %#v", got.candidate)
				}
			})
		}
	})

	t.Run("refusals", func(t *testing.T) {
		badModeEmpty := json.RawMessage(`{"Name":"svc","Mode":{}}`)
		badModeBoth := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1},"Global":{}}}`)
		badCountMissing := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{}}}`)
		badCountNull := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":null}}}`)
		badCountNeg := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":-1}}}`)
		badCountFloat := json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1.5}}}`)
		badJSON := json.RawMessage(`{broken`)

		refusals := []struct {
			name  string
			build func() (serviceGoal, error)
		}{
			{"invalid count-only global goal", func() (serviceGoal, error) { return rolloutGoal(match, glob, beforeGlob, true) }},
			{"nil candidate", func() (serviceGoal, error) { return observedGoal(nil, rep1) }},
			{"empty service ID on taskMatch", func() (serviceGoal, error) { return observedGoal(taskMatch{generation: "op"}, rep1) }},
			{"empty generation wildcard on taskMatch", func() (serviceGoal, error) { return observedGoal(taskMatch{serviceID: "svc-1"}, rep1) }},
			{"adopted taskMatch without template", func() (serviceGoal, error) {
				return observedGoal(taskMatch{serviceID: "svc-1", image: "img@sha256:" + strings.Repeat("a", 64)}, rep1)
			}},
			{"predecessorImage missing service ID", func() (serviceGoal, error) { return observedGoal(predecessorImage{image: "img@sha256:x"}, rep1) }},
			{"predecessorImage missing image", func() (serviceGoal, error) { return observedGoal(predecessorImage{id: "svc-1"}, rep1) }},
			{"stoppedService missing service ID", func() (serviceGoal, error) { return observedGoal(stoppedService{}, rep0) }},
			{"stoppedService on positive replicated goal", func() (serviceGoal, error) { return observedGoal(stopped, rep1) }},
			{"stoppedService on global goal", func() (serviceGoal, error) { return observedGoal(stopped, glob) }},
			{"stoppedService on count-only zero goal", func() (serviceGoal, error) { return rolloutGoal(stopped, rep0, beforeRep2, true) }},
			{"empty mode", func() (serviceGoal, error) { return observedGoal(match, badModeEmpty) }},
			{"both replicated and global modes", func() (serviceGoal, error) { return observedGoal(match, badModeBoth) }},
			{"missing replica count", func() (serviceGoal, error) { return observedGoal(match, badCountMissing) }},
			{"null replica count", func() (serviceGoal, error) { return observedGoal(match, badCountNull) }},
			{"negative replica count", func() (serviceGoal, error) { return observedGoal(match, badCountNeg) }},
			{"nonintegral replica count", func() (serviceGoal, error) { return observedGoal(match, badCountFloat) }},
			{"malformed spec JSON", func() (serviceGoal, error) { return observedGoal(match, badJSON) }},
		}

		for _, tc := range refusals {
			t.Run(tc.name, func(t *testing.T) {
				if got, err := tc.build(); err == nil {
					t.Fatalf("expected refusal, got %#v", got)
				}
			})
		}

		// Hand-built illegal serviceGoal combinations rejected by assessRollout.
		baseSnap := rolloutSnapshot{
			started: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC),
			service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
			facts:   taskEvidence{ready: 1, active: 1, presence: presenceRunning},
		}
		illegalGoals := []struct {
			name string
			goal serviceGoal
			snap rolloutSnapshot
		}{
			{
				name: "observation demanding native completion",
				goal: serviceGoal{candidate: match, spec: rep1, mode: replicatedGoal{replicas: 1, native: true}, forward: false},
				snap: baseSnap,
			},
			{
				name: "zero replicated goal demanding native completion",
				goal: serviceGoal{candidate: match, spec: rep0, mode: replicatedGoal{replicas: 0, native: true}, forward: true},
				snap: rolloutSnapshot{
					started: baseSnap.started,
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep0, UpdateStatus: engine.UpdateStatus{State: "completed"}},
					facts:   taskEvidence{presence: presenceAbsent},
				},
			},
			{
				name: "forward count-only goal",
				goal: serviceGoal{candidate: match, spec: rep1, mode: countGoal{replicas: 1}, forward: true},
				snap: baseSnap,
			},
			{
				name: "count-only goal with global spec",
				goal: serviceGoal{candidate: match, spec: glob, mode: countGoal{replicas: 1}, forward: false},
				snap: rolloutSnapshot{
					started: baseSnap.started,
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1}},
					facts:   taskEvidence{ready: 1, active: 1, presence: presenceRunning},
				},
			},
			{
				name: "nil mode",
				goal: serviceGoal{candidate: match, spec: rep1},
				snap: baseSnap,
			},
			{
				name: "replicated goal with global spec",
				goal: serviceGoal{candidate: match, spec: glob, mode: replicatedGoal{replicas: 1}},
				snap: baseSnap,
			},
			{
				name: "global goal with replicated spec",
				goal: serviceGoal{candidate: match, spec: rep1, mode: globalGoal{}},
				snap: baseSnap,
			},
			{
				name: "stoppedService with positive replicas",
				goal: serviceGoal{candidate: stopped, spec: rep1, mode: replicatedGoal{replicas: 1}},
				snap: baseSnap,
			},
		}
		for _, tc := range illegalGoals {
			t.Run("assessRollout/"+tc.name, func(t *testing.T) {
				assertConvergence(t, assessRollout(tc.goal, tc.snap), failed{cause: errUnsupportedServiceMode})
			})
		}
	})
}

func TestConvergeDistinguishesForwardAndRestoredGoals(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}

	rep2 := convergeReplicatedSpec("svc", 2, "op-new")
	rep0 := convergeReplicatedSpec("svc", 0, "op-old")
	glob := convergeGlobalSpec("connector", "op-new")
	beforeGlob := convergeGlobalSpec("connector", "op-old")

	fwdGlobal, err := rolloutGoal(match, glob, beforeGlob, false)
	if err != nil {
		t.Fatal(err)
	}
	obsGlobal, err := observedGoal(match, glob)
	if err != nil {
		t.Fatal(err)
	}
	if !fwdGlobal.forward || obsGlobal.forward {
		t.Fatalf("global forward flags: fwd=%v obs=%v, want true/false", fwdGlobal.forward, obsGlobal.forward)
	}
	if fwdGlobal.mode != (globalGoal{}) || obsGlobal.mode != (globalGoal{}) {
		t.Fatalf("global modes: fwd=%#v obs=%#v", fwdGlobal.mode, obsGlobal.mode)
	}

	fwdFromZero, err := rolloutGoal(match, rep2, rep0, false)
	if err != nil {
		t.Fatal(err)
	}
	obsRep, err := observedGoal(match, rep2)
	if err != nil {
		t.Fatal(err)
	}
	if !fwdFromZero.forward || obsRep.forward {
		t.Fatalf("replicated-from-zero forward flags: fwd=%v obs=%v, want true/false", fwdFromZero.forward, obsRep.forward)
	}
	if fwdFromZero.mode != (replicatedGoal{replicas: 2, native: false}) || obsRep.mode != (replicatedGoal{replicas: 2, native: false}) {
		t.Fatalf("replicated-from-zero modes must both have native=false: fwd=%#v obs=%#v", fwdFromZero.mode, obsRep.mode)
	}

	pairs := []struct {
		name     string
		forward  serviceGoal
		observed serviceGoal
		makeSnap func(updateState string) rolloutSnapshot
	}{
		{
			name:     "global replacement vs restored global",
			forward:  fwdGlobal,
			observed: obsGlobal,
			makeSnap: func(updateState string) rolloutSnapshot {
				tasks := []engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-new", "running", "running", 0, "n1"),
					convergeTask("t2", "svc-1", "op-new", "running", "running", 0, "n2"),
				}
				facts := listedTasks(tasks, match, now)
				facts.ready = 2
				return rolloutSnapshot{
					started: now,
					service: engine.ServiceSnapshot{
						ID:            "svc-1",
						Spec:          glob,
						ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
						UpdateStatus:  engine.UpdateStatus{State: updateState},
					},
					tasks: tasks,
					facts: facts,
				}
			},
		},
		{
			name:     "replicated replacement from zero vs restored replicated",
			forward:  fwdFromZero,
			observed: obsRep,
			makeSnap: func(updateState string) rolloutSnapshot {
				tasks := []engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
				}
				facts := listedTasks(tasks, match, now)
				facts.ready = 2
				return rolloutSnapshot{
					started: now,
					service: engine.ServiceSnapshot{
						ID:           "svc-1",
						Spec:         rep2,
						UpdateStatus: engine.UpdateStatus{State: updateState},
					},
					tasks: tasks,
					facts: facts,
				}
			},
		},
	}

	for _, pair := range pairs {
		t.Run(pair.name, func(t *testing.T) {
			t.Run("rollback_completed", func(t *testing.T) {
				snap := pair.makeSnap("rollback_completed")
				assertConvergence(t, assessRollout(pair.forward, snap), failed{cause: errNativeUpdateIncomplete})
				assertConvergence(t, assessRollout(pair.observed, snap), settled{})
			})
			t.Run("rollback_started", func(t *testing.T) {
				snap := pair.makeSnap("rollback_started")
				assertConvergence(t, assessRollout(pair.forward, snap), failed{cause: errNativeUpdateIncomplete})
				assertConvergence(t, assessRollout(pair.observed, snap), progressing{missing: missingCompletion})
			})
			t.Run("absent status", func(t *testing.T) {
				snap := pair.makeSnap("")
				assertConvergence(t, assessRollout(pair.forward, snap), settled{})
				assertConvergence(t, assessRollout(pair.observed, snap), settled{})
			})
		})
	}
}

func TestConvergeReplicatedStates(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	nextMature := now.Add(15 * time.Second)
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	rep2 := convergeReplicatedSpec("svc", 2, "op-new")
	beforeRep2 := convergeReplicatedSpec("svc", 2, "op-old")
	rep0 := convergeReplicatedSpec("svc", 0, "op-new")
	otherSpec := convergeReplicatedSpec("svc", 2, "op-other")

	fwdGoal, err := rolloutGoal(match, rep2, beforeRep2, false)
	if err != nil {
		t.Fatal(err)
	}
	createGoal, err := rolloutGoal(match, rep2, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	zeroGoal, err := rolloutGoal(stoppedService{id: "svc-1"}, rep0, beforeRep2, false)
	if err != nil {
		t.Fatal(err)
	}
	zeroMatchGoal, err := rolloutGoal(match, rep0, beforeRep2, false)
	if err != nil {
		t.Fatal(err)
	}
	obsGoal, err := observedGoal(match, rep2)
	if err != nil {
		t.Fatal(err)
	}

	healthyTwo := []engine.ServiceTask{
		convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
		convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
	}
	withFacts := func(tasks []engine.ServiceTask, m candidate, ready int, next time.Time) taskEvidence {
		f := listedTasks(tasks, m, now)
		f.ready = ready
		f.next = next
		return f
	}

	cases := []struct {
		name string
		goal serviceGoal
		snap rolloutSnapshot
		want convergence
	}{
		{
			name: "settled forward replacement with completed status and retired predecessor",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts: withFacts(append(slices.Clone(healthyTwo),
					convergeTask("old-1", "svc-1", "op-old", "shutdown", "shutdown", 1, "n1"),
				), match, 2, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "settled create with absent status",
			goal: createGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "paused update",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "paused"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: paused{rollback: false},
		},
		{
			name: "rollback_paused update",
			goal: obsGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "rollback_paused"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: paused{rollback: true},
		},
		{
			name: "rollback_started fails forward replacement",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "rollback_started"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: failed{cause: errNativeUpdateIncomplete},
		},
		{
			name: "rollback_completed fails forward replacement",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "rollback_completed"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: failed{cause: errNativeUpdateIncomplete},
		},
		{
			name: "rollback_started keeps observation progressing",
			goal: obsGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "rollback_started"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: progressing{missing: missingCompletion},
		},
		{
			name: "unknown nonempty update status fails with errUpdateStatus",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "mystery"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: failed{cause: errUpdateStatus},
		},
		{
			name: "delayed native completion with absent status",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: ""}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: progressing{missing: missingCompletion},
		},
		{
			name: "delayed native completion with updating status",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "updating"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: progressing{missing: missingCompletion},
		},
		{
			name: "active old task blocks completion with missingDrain",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts: withFacts(append(slices.Clone(healthyTwo),
					convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
				), match, 2, time.Time{}),
			},
			want: progressing{missing: missingDrain},
		},
		{
			name: "wrong service ID fails with errServiceIdentityChanged",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-other", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: failed{cause: errServiceIdentityChanged},
		},
		{
			name: "empty service ID fails with errServiceIdentityChanged",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: failed{cause: errServiceIdentityChanged},
		},
		{
			name: "changed spec fails with errVerifiedServiceChanged",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: otherSpec, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: failed{cause: errVerifiedServiceChanged},
		},
		{
			name: "unsupported live service mode fails with errUnsupportedServiceMode",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: json.RawMessage(`{"Name":"svc","Mode":{}}`), UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts:   withFacts(healthyTwo, match, 2, time.Time{}),
			},
			want: failed{cause: errUnsupportedServiceMode},
		},
		{
			name: "incomplete live observation (presenceUnknown)",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts:   taskEvidence{ready: 2, active: 2, presence: presenceUnknown},
			},
			want: progressing{missing: missingObservation},
		},
		{
			name: "insufficient coverage preserves earliest uptime eligibility",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts:   withFacts(healthyTwo, match, 1, nextMature),
			},
			want: progressing{missing: missingHealth, next: nextMature},
		},
		{
			name: "duplicate slot key only covers one of two replicas",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1a", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("t1b", "svc-1", "op-new", "running", "running", 1, "n1"),
				}, match, 1, time.Time{}),
			},
			want: progressing{missing: missingHealth},
		},
		{
			name: "foreign tasks do not satisfy coverage or block drain",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts: withFacts(append(slices.Clone(healthyTwo),
					convergeTask("foreign-old", "svc-1-other", "op-old", "running", "running", 1, "n1"),
				), match, 2, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "positive replicated target with more distinct ready slots than replicas settles",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
					convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n1"),
					convergeTask("t3", "svc-1", "op-new", "running", "running", 3, "n1"),
				}, match, 3, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "zero target settles when no tasks are active",
			goal: zeroGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep0},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("old-1", "svc-1", "op-old", "shutdown", "complete", 1, "n1"),
				}, stoppedService{id: "svc-1"}, 0, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "zero target stays missingDrain while an old task is active",
			goal: zeroGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep0},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
				}, stoppedService{id: "svc-1"}, 0, time.Time{}),
			},
			want: progressing{missing: missingDrain},
		},
		{
			name: "zero target with taskMatch stays missingDrain while a matching task is active",
			goal: zeroMatchGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep0},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("cur-1", "svc-1", "op-new", "shutdown", "running", 1, "n1"),
				}, match, 0, time.Time{}),
			},
			want: progressing{missing: missingDrain},
		},
		{
			name: "pause takes precedence over missing observation and active old task",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "paused"}},
				facts:   taskEvidence{presence: presenceUnknown},
			},
			want: paused{rollback: false},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertConvergence(t, assessRollout(tc.goal, tc.snap), tc.want)
		})
	}
}

func TestConvergeGlobalStates(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	nextMature := now.Add(20 * time.Second)
	match := taskMatch{serviceID: "svc-g", generation: "op-new"}
	glob := convergeGlobalSpec("connector", "op-new")
	beforeGlob := convergeGlobalSpec("connector", "op-old")
	otherGlob := convergeGlobalSpec("connector", "op-other")

	fwdGoal, err := rolloutGoal(match, glob, beforeGlob, false)
	if err != nil {
		t.Fatal(err)
	}
	createGoal, err := rolloutGoal(match, glob, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	obsGoal, err := observedGoal(match, glob)
	if err != nil {
		t.Fatal(err)
	}

	twoNodes := []engine.ServiceTask{
		convergeTask("t1", "svc-g", "op-new", "running", "running", 0, "n1"),
		convergeTask("t2", "svc-g", "op-new", "running", "running", 0, "n2"),
	}
	withFacts := func(tasks []engine.ServiceTask, ready int, next time.Time) taskEvidence {
		f := listedTasks(tasks, match, now)
		f.ready = ready
		f.next = next
		return f
	}

	cases := []struct {
		name string
		goal serviceGoal
		snap rolloutSnapshot
		want convergence
	}{
		{
			name: "disjoint global placement settles without native completed marker",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{
					ID:            "svc-g",
					Spec:          glob,
					ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
					UpdateStatus:  engine.UpdateStatus{State: ""},
				},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1", "svc-g", "op-new", "running", "running", 0, "n3"),
					convergeTask("t2", "svc-g", "op-new", "running", "running", 0, "n4"),
					convergeTask("old-1", "svc-g", "op-old", "shutdown", "shutdown", 0, "n1"),
				}, 2, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "create settles when desired matches ready and no older tasks",
			goal: createGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2}},
				facts:   withFacts(twoNodes, 2, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "paused global update",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{
					ID:            "svc-g",
					Spec:          glob,
					ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
					UpdateStatus:  engine.UpdateStatus{State: "paused"},
				},
				facts: withFacts(twoNodes, 2, time.Time{}),
			},
			want: paused{rollback: false},
		},
		{
			name: "rollback_paused global update",
			goal: obsGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{
					ID:            "svc-g",
					Spec:          glob,
					ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
					UpdateStatus:  engine.UpdateStatus{State: "rollback_paused"},
				},
				facts: withFacts(twoNodes, 2, time.Time{}),
			},
			want: paused{rollback: true},
		},
		{
			name: "rollback_started fails forward global replacement",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{
					ID:            "svc-g",
					Spec:          glob,
					ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
					UpdateStatus:  engine.UpdateStatus{State: "rollback_started"},
				},
				facts: withFacts(twoNodes, 2, time.Time{}),
			},
			want: failed{cause: errNativeUpdateIncomplete},
		},
		{
			name: "rollback_completed fails forward global replacement",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{
					ID:            "svc-g",
					Spec:          glob,
					ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
					UpdateStatus:  engine.UpdateStatus{State: "rollback_completed"},
				},
				facts: withFacts(twoNodes, 2, time.Time{}),
			},
			want: failed{cause: errNativeUpdateIncomplete},
		},
		{
			name: "rollback_completed settles restored global observation",
			goal: obsGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{
					ID:            "svc-g",
					Spec:          glob,
					ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
					UpdateStatus:  engine.UpdateStatus{State: "rollback_completed"},
				},
				facts: withFacts(twoNodes, 2, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "unknown nonempty update status fails with errUpdateStatus",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{
					ID:            "svc-g",
					Spec:          glob,
					ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2},
					UpdateStatus:  engine.UpdateStatus{State: "unexpected"},
				},
				facts: withFacts(twoNodes, 2, time.Time{}),
			},
			want: failed{cause: errUpdateStatus},
		},
		{
			name: "missing ServiceStatus is progressing missingObservation",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: nil},
				facts:   withFacts(twoNodes, 2, time.Time{}),
			},
			want: progressing{missing: missingObservation},
		},
		{
			name: "zero global DesiredTasks is progressing missingObservation",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 0}},
				facts:   withFacts(nil, 0, time.Time{}),
			},
			want: progressing{missing: missingObservation},
		},
		{
			name: "overflowing global DesiredTasks is progressing missingObservation",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: uint64(math.MaxInt) + 1}},
				facts:   withFacts(twoNodes, 2, time.Time{}),
			},
			want: progressing{missing: missingObservation},
		},
		{
			name: "count growth makes previously ready nodes insufficient",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 3}},
				facts:   withFacts(twoNodes, 2, nextMature),
			},
			want: progressing{missing: missingHealth, next: nextMature},
		},
		{
			name: "ready exceeding shrunk desired count does not settle",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1}},
				facts:   withFacts(twoNodes, 2, time.Time{}),
			},
			want: progressing{missing: missingHealth},
		},
		{
			name: "duplicate node key only covers one node of two",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2}},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1a", "svc-g", "op-new", "running", "running", 0, "n1"),
					convergeTask("t1b", "svc-g", "op-new", "running", "running", 0, "n1"),
				}, 1, time.Time{}),
			},
			want: progressing{missing: missingHealth},
		},
		{
			name: "active older global task blocks with missingDrain",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2}},
				facts: withFacts(append(slices.Clone(twoNodes),
					convergeTask("old-1", "svc-g", "op-old", "remove", "running", 0, "n-old"),
				), 2, time.Time{}),
			},
			want: progressing{missing: missingDrain},
		},
		{
			name: "foreign global tasks are ignored",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2}},
				facts: withFacts(append(slices.Clone(twoNodes),
					convergeTask("foreign-1", "svc-g-other", "op-old", "running", "running", 0, "n9"),
				), 2, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "changed global service ID fails with errServiceIdentityChanged",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g-2", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2}},
				facts:   withFacts(twoNodes, 2, time.Time{}),
			},
			want: failed{cause: errServiceIdentityChanged},
		},
		{
			name: "changed global spec fails with errVerifiedServiceChanged",
			goal: fwdGoal,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: otherGlob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2}},
				facts:   withFacts(twoNodes, 2, time.Time{}),
			},
			want: failed{cause: errVerifiedServiceChanged},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertConvergence(t, assessRollout(tc.goal, tc.snap), tc.want)
		})
	}
}

func TestConvergeCountOnlyStates(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	nextMature := now.Add(10 * time.Second)
	match := taskMatch{serviceID: "svc-1", generation: "op-gen"}
	rep0 := convergeReplicatedSpec("svc", 0, "op-gen")
	rep1 := convergeReplicatedSpec("svc", 1, "op-gen")
	beforeRep2 := convergeReplicatedSpec("svc", 2, "op-gen")

	scaleZero, err := rolloutGoal(match, rep0, beforeRep2, true)
	if err != nil {
		t.Fatal(err)
	}
	scaleOne, err := rolloutGoal(match, rep1, beforeRep2, true)
	if err != nil {
		t.Fatal(err)
	}

	withFacts := func(tasks []engine.ServiceTask, ready int, next time.Time) taskEvidence {
		f := listedTasks(tasks, match, now)
		f.ready = ready
		f.next = next
		return f
	}

	cases := []struct {
		name string
		goal serviceGoal
		snap rolloutSnapshot
		want convergence
	}{
		{
			name: "zero replicas settled when no active task remains",
			goal: scaleZero,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep0},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-gen", "shutdown", "shutdown", 1, "n1"),
				}, 0, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "zero replicas with active task is missingDrain",
			goal: scaleZero,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep0},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-gen", "shutdown", "running", 1, "n1"),
				}, 0, time.Time{}),
			},
			want: progressing{missing: missingDrain},
		},
		{
			name: "surplus active same-generation task is missingDrain",
			goal: scaleOne,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-gen", "running", "running", 1, "n1"),
					convergeTask("t2", "svc-1", "op-gen", "shutdown", "running", 2, "n1"),
				}, 1, time.Time{}),
			},
			want: progressing{missing: missingDrain},
		},
		{
			name: "healthy survivor in noncontiguous slot 2 settles",
			goal: scaleOne,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t1", "svc-1", "op-gen", "shutdown", "shutdown", 1, "n1"),
					convergeTask("t2", "svc-1", "op-gen", "running", "running", 2, "n1"),
				}, 1, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "unhealthy survivor is missingHealth",
			goal: scaleOne,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t2", "svc-1", "op-gen", "running", "running", 2, "n1"),
				}, 0, nextMature),
			},
			want: progressing{missing: missingHealth, next: nextMature},
		},
		{
			name: "historical completed status settles",
			goal: scaleOne,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t2", "svc-1", "op-gen", "running", "running", 2, "n1"),
				}, 1, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "historical rollback_completed settles count-only scale",
			goal: scaleOne,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "rollback_completed"}},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t2", "svc-1", "op-gen", "running", "running", 2, "n1"),
				}, 1, time.Time{}),
			},
			want: settled{},
		},
		{
			name: "paused service returns paused",
			goal: scaleOne,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "paused"}},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t2", "svc-1", "op-gen", "running", "running", 2, "n1"),
				}, 1, time.Time{}),
			},
			want: paused{rollback: false},
		},
		{
			name: "rollback_paused service returns paused rollback",
			goal: scaleOne,
			snap: rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "rollback_paused"}},
				facts: withFacts([]engine.ServiceTask{
					convergeTask("t2", "svc-1", "op-gen", "running", "running", 2, "n1"),
				}, 1, time.Time{}),
			},
			want: paused{rollback: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertConvergence(t, assessRollout(tc.goal, tc.snap), tc.want)
		})
	}
}

func TestConvergeLiveTaskRetirement(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	beforeRep1 := convergeReplicatedSpec("svc", 1, "op-old")
	glob := convergeGlobalSpec("connector", "op-new")
	beforeGlob := convergeGlobalSpec("connector", "op-old")

	repGoal, err := rolloutGoal(match, rep1, beforeRep1, false)
	if err != nil {
		t.Fatal(err)
	}
	count1Goal, err := rolloutGoal(match, rep1, beforeRep1, true)
	if err != nil {
		t.Fatal(err)
	}
	globGoal, err := rolloutGoal(match, glob, beforeGlob, false)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		svcID      string
		desired    string
		state      string
		container  string
		wantActive bool
	}{
		{"assigned", "svc-1", "running", "assigned", "c1", true},
		{"running", "svc-1", "running", "running", "c1", true},
		{"desired-remove while running", "svc-1", "remove", "running", "c1", true},
		{"desired-shutdown while running", "svc-1", "shutdown", "running", "c1", true},
		{"shutdown", "svc-1", "shutdown", "shutdown", "c1", false},
		{"complete", "svc-1", "shutdown", "complete", "c1", false},
		{"failed", "svc-1", "shutdown", "failed", "c1", false},
		{"rejected without a container", "svc-1", "shutdown", "rejected", "", false},
		{"rejected with a container", "svc-1", "shutdown", "rejected", "c1", true},
		{"orphaned", "svc-1", "shutdown", "orphaned", "c1", false},
		{"remove", "svc-1", "remove", "remove", "c1", false},
		{"unknown state is nonterminal", "svc-1", "running", "unknown", "c1", true},
		{"different service with matching ID prefix", "svc-1-extra", "running", "running", "c1", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extraOld := convergeTask("extra", tc.svcID, "op-old", tc.desired, tc.state, 2, "n2")
			extraSame := convergeTask("surplus", tc.svcID, "op-new", tc.desired, tc.state, 2, "n2")
			for _, extra := range []*engine.ServiceTask{&extraOld, &extraSame} {
				extra.Timestamp, extra.ContainerID = now, tc.container
			}

			wantExtra := 0
			if tc.wantActive {
				wantExtra = 1
			}

			// Replicated older-task drain check.
			repTasks := []engine.ServiceTask{
				convergeTask("cur", "svc-1", "op-new", "running", "running", 1, "n1"),
				extraOld,
			}
			repFacts := listedTasks(repTasks, match, now)
			repFacts.ready = 1
			if repFacts.older != wantExtra || repFacts.active != 1+wantExtra {
				t.Fatalf("replicated older = %d, active = %d, want %d and %d", repFacts.older, repFacts.active, wantExtra, 1+wantExtra)
			}
			wantState := convergence(settled{})
			if tc.wantActive {
				wantState = progressing{missing: missingDrain}
			}
			assertConvergence(t, assessRollout(repGoal, rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				tasks:   repTasks,
				facts:   repFacts,
			}), wantState)

			// Count-only surplus check with same-generation extra task.
			surplusTasks := []engine.ServiceTask{
				convergeTask("cur", "svc-1", "op-new", "running", "running", 1, "n1"),
				extraSame,
			}
			surplusFacts := listedTasks(surplusTasks, match, now)
			surplusFacts.ready = 1
			if surplusFacts.active != 1+wantExtra {
				t.Fatalf("count-only active = %d, want %d", surplusFacts.active, 1+wantExtra)
			}
			assertConvergence(t, assessRollout(count1Goal, rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:   surplusTasks,
				facts:   surplusFacts,
			}), wantState)

			// Global older-task drain check.
			globTasks := []engine.ServiceTask{
				convergeTask("cur-g", "svc-1", "op-new", "running", "running", 0, "n1"),
				extraOld,
			}
			globFacts := listedTasks(globTasks, match, now)
			globFacts.ready = 1
			if globFacts.older != wantExtra {
				t.Fatalf("global older = %d, want %d", globFacts.older, wantExtra)
			}
			assertConvergence(t, assessRollout(globGoal, rolloutSnapshot{
				started: now,
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1}},
				tasks:   globTasks,
				facts:   globFacts,
			}), wantState)
		})
	}
}

func TestConvergeReportsTaskPresence(t *testing.T) {
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}

	cases := []struct {
		name         string
		tasks        []engine.ServiceTask
		wantPresence taskPresence
		wantActive   int
		wantOlder    int
		wantFailures []string
	}{
		{
			name: "running healthy candidate",
			tasks: []engine.ServiceTask{
				convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1"),
			},
			wantPresence: presenceRunning,
			wantActive:   1,
		},
		{
			name: "unhealthy running candidate still reports presenceRunning without health probe",
			tasks: []engine.ServiceTask{
				{ID: "t1", ServiceID: "svc-1", ContainerID: "", State: "running", DesiredState: "running", Slot: 1, Labels: map[string]string{"kedgr.operation": "op-new"}},
			},
			wantPresence: presenceRunning,
			wantActive:   1,
		},
		{
			name: "running older generation",
			tasks: []engine.ServiceTask{
				convergeTask("old-1", "svc-1", "op-old", "running", "running", 1, "n1"),
			},
			wantPresence: presenceRunning,
			wantActive:   1,
			wantOlder:    1,
		},
		{
			name: "running task marked for shutdown",
			tasks: []engine.ServiceTask{
				convergeTask("t1", "svc-1", "op-new", "shutdown", "running", 1, "n1"),
			},
			wantPresence: presenceRunning,
			wantActive:   1,
		},
		{
			name:         "empty successful listing",
			tasks:        nil,
			wantPresence: presenceAbsent,
		},
		{
			name: "foreign running tasks do not establish presence",
			tasks: []engine.ServiceTask{
				convergeTask("f1", "svc-other", "op-new", "running", "running", 1, "n1"),
				convergeTask("f2", "svc-1-prefix", "op-new", "running", "running", 1, "n1"),
			},
			wantPresence: presenceAbsent,
		},
		{
			name: "ended candidate failures deduplicated and older failures ignored",
			tasks: []engine.ServiceTask{
				convergeTask("fail-1", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
				convergeTask("fail-1", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
				convergeTask("fail-2", "svc-1", "op-new", "shutdown", "complete", 1, "n1"),
				convergeTask("fail-3", "svc-1", "op-new", "shutdown", "rejected", 1, "n1"),
				convergeTask("old-fail", "svc-1", "op-old", "shutdown", "failed", 1, "n1"),
			},
			wantPresence: presenceAbsent,
			wantFailures: []string{"fail-1", "fail-2", "fail-3"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := listedTasks(tc.tasks, match, time.Now())
			if facts.presence != tc.wantPresence {
				t.Fatalf("presence = %v, want %v", facts.presence, tc.wantPresence)
			}
			if facts.active != tc.wantActive || facts.older != tc.wantOlder {
				t.Fatalf("active=%d older=%d, want active=%d older=%d", facts.active, facts.older, tc.wantActive, tc.wantOlder)
			}
			if !slices.Equal(facts.failures, tc.wantFailures) {
				t.Fatalf("failures = %v, want %v", facts.failures, tc.wantFailures)
			}
		})
	}

	// Verify presence in rolloutObservation stays independent of convergence pause/readiness.
	obs := rolloutObservation{
		state:    paused{rollback: false},
		presence: listedTasks([]engine.ServiceTask{convergeTask("old-1", "svc-1", "op-old", "running", "running", 1, "n1")}, match, time.Now()).presence,
	}
	if obs.presence != presenceRunning {
		t.Fatalf("observation presence = %v, want presenceRunning", obs.presence)
	}
	if p, ok := obs.state.(paused); !ok || p.rollback {
		t.Fatalf("observation state = %#v, want paused{rollback:false}", obs.state)
	}

	// Verify predecessorImage exact matching.
	pred := predecessorImage{id: "svc-1", image: "img@sha256:" + strings.Repeat("b", 64)}
	if !pred.matches(convergeTask("t1", "svc-1", "op-old", "running", "running", 1, "n1")) {
		t.Fatal("predecessorImage did not match exact service ID and pinned image")
	}
	if pred.matches(convergeTask("t1", "svc-2", "op-old", "running", "running", 1, "n1")) {
		t.Fatal("predecessorImage matched wrong service ID")
	}
	wrongImg := convergeTask("t1", "svc-1", "op-old", "running", "running", 1, "n1")
	wrongImg.Image = "img@sha256:" + strings.Repeat("a", 64)
	if pred.matches(wrongImg) {
		t.Fatal("predecessorImage matched wrong image")
	}

	t.Run("unavailable listing reports presenceUnknown", func(t *testing.T) {
		rep1 := convergeReplicatedSpec("svc", 1, "op-new")
		goal, err := observedGoal(match, rep1)
		if err != nil {
			t.Fatal(err)
		}
		f := &pollReader{
			expectedID: "svc-1",
			polls: []pollFixture{{
				service:  engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasksErr: errors.New("manager task list timeout"),
			}},
		}
		snap, err := readRollout(context.Background(), f, goal)
		if !errors.Is(err, errServiceStatusUnavailable) {
			t.Fatalf("readRollout err = %v, want errServiceStatusUnavailable", err)
		}
		if snap.facts.presence != presenceUnknown {
			t.Fatalf("unavailable listing presence = %v, want presenceUnknown (%v)", snap.facts.presence, presenceUnknown)
		}
		assertConvergence(t, assessRollout(goal, snap), progressing{missing: missingObservation})
	})
}

type pollFixture struct {
	service engine.ServiceSnapshot
	tasks   []engine.ServiceTask
	nodes   []engine.Node
	health  map[string]string

	inspectErr error
	tasksErr   error
	nodesErr   error
	healthErr  error
}

type pollReader struct {
	expectedID string
	polls      []pollFixture
	index      int
	inspected  []string
	listed     []string
	nodeReads  int
	healthIDs  []string
}

func (f *pollReader) current() pollFixture {
	if len(f.polls) == 0 {
		return pollFixture{}
	}
	i := f.index
	if i >= len(f.polls) {
		i = len(f.polls) - 1
	}
	return f.polls[i]
}

func (f *pollReader) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.inspected = append(f.inspected, ref)
	if f.expectedID != "" && ref != f.expectedID {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	p := f.current()
	if p.inspectErr != nil {
		return engine.ServiceSnapshot{}, p.inspectErr
	}
	snap := p.service
	snap.Spec = append(json.RawMessage(nil), p.service.Spec...)
	if p.service.ServiceStatus != nil {
		st := *p.service.ServiceStatus
		snap.ServiceStatus = &st
	}
	return snap, nil
}

func (f *pollReader) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.listed = append(f.listed, id)
	if f.expectedID != "" && id != f.expectedID {
		return nil, &engine.StatusError{Code: 404}
	}
	p := f.current()
	if p.tasksErr != nil {
		return nil, p.tasksErr
	}
	out := make([]engine.ServiceTask, len(p.tasks))
	for i, task := range p.tasks {
		task.Labels = maps.Clone(task.Labels)
		task.Spec = append(json.RawMessage(nil), task.Spec...)
		out[i] = task
	}
	return out, nil
}

func (f *pollReader) Nodes(_ context.Context) ([]engine.Node, error) {
	f.nodeReads++
	p := f.current()
	if p.nodesErr != nil {
		return nil, p.nodesErr
	}
	if p.nodes == nil {
		return nil, nil
	}
	out := make([]engine.Node, len(p.nodes))
	for i, n := range p.nodes {
		n.Labels = maps.Clone(n.Labels)
		out[i] = n
	}
	return out, nil
}

func (f *pollReader) TaskHealth(_ context.Context, t engine.ServiceTask) (string, error) {
	f.healthIDs = append(f.healthIDs, t.ContainerID)
	if f.expectedID != "" && t.ServiceID != f.expectedID {
		return "", errors.New("unexpected foreign service health probe")
	}
	p := f.current()
	if p.healthErr != nil {
		return "", p.healthErr
	}
	return p.health[t.ContainerID], nil
}

var (
	_ convergenceReader = (*pollReader)(nil)
	_ nodeLister        = (*pollReader)(nil)
)

type latePollReader struct {
	*pollReader
	onInspect func()
	onTasks   func()
}

func (l *latePollReader) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	snap, err := l.pollReader.InspectService(ctx, ref)
	if l.onInspect != nil {
		l.onInspect()
	}
	return snap, err
}

func (l *latePollReader) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := l.pollReader.ServiceTasks(ctx, id)
	if l.onTasks != nil {
		l.onTasks()
	}
	return tasks, err
}

func TestConvergeReadsOneSnapshot(t *testing.T) {
	rep2 := convergeReplicatedSpec("svc", 2, "op-new")
	beforeRep2 := convergeReplicatedSpec("svc", 2, "op-old")
	glob := convergeGlobalSpec("connector", "op-new")
	beforeGlob := convergeGlobalSpec("connector", "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	gMatch := taskMatch{serviceID: "svc-g", generation: "op-new"}

	t.Run("replicated poll inspects once lists once shares node read and deduplicates health probes", func(t *testing.T) {
		goal, err := rolloutGoal(match, rep2, beforeRep2, false)
		if err != nil {
			t.Fatal(err)
		}
		t1 := convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")
		t2 := convergeTask("t2", "svc-1", "op-new", "running", "running", 2, "n2")
		foreign := convergeTask("t-foreign", "svc-other", "op-new", "running", "running", 3, "n1")
		f := &pollReader{
			expectedID: "svc-1",
			polls: []pollFixture{{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				// Duplicate t1 row plus foreign task must not cause a repeat health read or probe foreign task.
				tasks:  []engine.ServiceTask{t1, t1, t2, foreign},
				nodes:  []engine.Node{readyLabelled("n1", "a", nil), readyLabelled("n2", "b", nil)},
				health: map[string]string{"c-t1": "healthy", "c-t2": "healthy"},
			}},
		}
		snap, err := readRollout(context.Background(), f, goal)
		if err != nil {
			t.Fatalf("readRollout: %v", err)
		}
		if snap.started.IsZero() {
			t.Fatal("snap.started is zero")
		}
		if err := inspectTasks(context.Background(), f, goal, &snap, 0); err != nil {
			t.Fatalf("inspectTasks: %v", err)
		}
		if !slices.Equal(f.inspected, []string{"svc-1"}) {
			t.Fatalf("inspected = %v, want [svc-1]", f.inspected)
		}
		if !slices.Equal(f.listed, []string{"svc-1"}) {
			t.Fatalf("listed = %v, want [svc-1]", f.listed)
		}
		if f.nodeReads != 1 {
			t.Fatalf("nodeReads = %d, want 1", f.nodeReads)
		}
		if !slices.Equal(f.healthIDs, []string{"c-t1", "c-t2"}) {
			t.Fatalf("healthIDs = %v, want [c-t1 c-t2]", f.healthIDs)
		}
		assertConvergence(t, assessRollout(goal, snap), settled{})
	})

	t.Run("global poll shares one node read across nodes", func(t *testing.T) {
		goal, err := rolloutGoal(gMatch, glob, beforeGlob, false)
		if err != nil {
			t.Fatal(err)
		}
		f := &pollReader{
			expectedID: "svc-g",
			polls: []pollFixture{{
				service: engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 2}},
				tasks: []engine.ServiceTask{
					convergeTask("g1", "svc-g", "op-new", "running", "running", 0, "n1"),
					convergeTask("g2", "svc-g", "op-new", "running", "running", 0, "n2"),
				},
				nodes:  []engine.Node{readyLabelled("n1", "a", nil), readyLabelled("n2", "b", nil)},
				health: map[string]string{"c-g1": "healthy", "c-g2": "healthy"},
			}},
		}
		snap, err := readRollout(context.Background(), f, goal)
		if err != nil {
			t.Fatalf("readRollout: %v", err)
		}
		if err := inspectTasks(context.Background(), f, goal, &snap, 0); err != nil {
			t.Fatalf("inspectTasks: %v", err)
		}
		if !slices.Equal(f.inspected, []string{"svc-g"}) || !slices.Equal(f.listed, []string{"svc-g"}) || f.nodeReads != 1 {
			t.Fatalf("inspected=%v listed=%v nodeReads=%d, want [svc-g]/[svc-g]/1", f.inspected, f.listed, f.nodeReads)
		}
		if len(snap.nodes) != 2 {
			t.Fatalf("snap.nodes = %d, want 2", len(snap.nodes))
		}
		assertConvergence(t, assessRollout(goal, snap), settled{})
	})

	t.Run("wrong service ID 404 and changed spec fail in readRollout without listing or probing", func(t *testing.T) {
		goal, err := rolloutGoal(match, rep2, beforeRep2, false)
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name    string
			fixture pollFixture
			wantErr error
		}{
			{
				name:    "different ID",
				fixture: pollFixture{service: engine.ServiceSnapshot{ID: "svc-other", Spec: rep2}},
				wantErr: errServiceIdentityChanged,
			},
			{
				name:    "empty ID",
				fixture: pollFixture{service: engine.ServiceSnapshot{ID: "", Spec: rep2}},
				wantErr: errServiceIdentityChanged,
			},
			{
				name:    "typed 404",
				fixture: pollFixture{inspectErr: &engine.StatusError{Code: 404}},
				wantErr: errServiceIdentityChanged,
			},
			{
				name:    "changed spec",
				fixture: pollFixture{service: engine.ServiceSnapshot{ID: "svc-1", Spec: convergeReplicatedSpec("svc", 2, "op-other")}},
				wantErr: errVerifiedServiceChanged,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := &pollReader{expectedID: "svc-1", polls: []pollFixture{tc.fixture}}
				_, err := readRollout(context.Background(), f, goal)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("readRollout err = %v, want %v", err, tc.wantErr)
				}
				if len(f.listed) != 0 || f.nodeReads != 0 || len(f.healthIDs) != 0 {
					t.Fatalf("unexpected calls after failed inspect: listed=%v nodeReads=%d health=%v", f.listed, f.nodeReads, f.healthIDs)
				}
			})
		}
	})

	t.Run("foreign tasks cannot satisfy coverage", func(t *testing.T) {
		goal, err := rolloutGoal(match, rep2, beforeRep2, false)
		if err != nil {
			t.Fatal(err)
		}
		f := &pollReader{
			expectedID: "svc-1",
			polls: []pollFixture{{
				service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2, UpdateStatus: engine.UpdateStatus{State: "completed"}},
				tasks: []engine.ServiceTask{
					convergeTask("f1", "svc-other", "op-new", "running", "running", 1, "n1"),
					convergeTask("f2", "svc-1-extra", "op-new", "running", "running", 2, "n1"),
				},
				health: map[string]string{"c-f1": "healthy", "c-f2": "healthy"},
			}},
		}
		snap, err := readRollout(context.Background(), f, goal)
		if err != nil {
			t.Fatalf("readRollout: %v", err)
		}
		if err := inspectTasks(context.Background(), f, goal, &snap, 0); err != nil {
			t.Fatalf("inspectTasks: %v", err)
		}
		if len(f.healthIDs) != 0 || snap.facts.ready != 0 || snap.facts.presence != presenceAbsent {
			t.Fatalf("foreign tasks leaked: health=%v ready=%d presence=%v", f.healthIDs, snap.facts.ready, snap.facts.presence)
		}
		assertConvergence(t, assessRollout(goal, snap), progressing{missing: missingHealth})
	})

	t.Run("late read after context deadline is rejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			goal, err := observedGoal(match, rep2)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			base := &pollReader{
				expectedID: "svc-1",
				polls: []pollFixture{{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2},
					tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				}},
			}
			lateInspect := &latePollReader{
				pollReader: base,
				onInspect: func() {
					timer := time.NewTimer(2 * time.Second)
					defer timer.Stop()
					<-timer.C
				},
			}
			if _, err := readRollout(ctx, lateInspect, goal); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("late inspect err = %v, want context.DeadlineExceeded", err)
			}

			ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
			defer cancel2()
			lateTasks := &latePollReader{
				pollReader: &pollReader{
					expectedID: "svc-1",
					polls: []pollFixture{{
						service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep2},
						tasks:   []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
					}},
				},
				onTasks: func() {
					timer := time.NewTimer(2 * time.Second)
					defer timer.Stop()
					<-timer.C
				},
			}
			snap, err := readRollout(ctx2, lateTasks, goal)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("late tasks err = %v, want context.DeadlineExceeded", err)
			}
			if snap.facts.presence != presenceUnknown {
				t.Fatalf("late tasks presence = %v, want presenceUnknown", snap.facts.presence)
			}
		})
	})
}

func TestConvergeListsBeforeInspectingHealth(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	beforeRep1 := convergeReplicatedSpec("svc", 1, "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := rolloutGoal(match, rep1, beforeRep1, false)
	if err != nil {
		t.Fatal(err)
	}
	f := &pollReader{
		expectedID: "svc-1",
		polls: []pollFixture{{
			service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1, UpdateStatus: engine.UpdateStatus{State: "completed"}},
			tasks: []engine.ServiceTask{
				convergeTask("fail-1", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
				convergeTask("fail-1", "svc-1", "op-new", "shutdown", "failed", 1, "n1"),
				convergeTask("fail-2", "svc-1", "op-new", "shutdown", "rejected", 1, "n1"),
				convergeTask("old-1", "svc-1", "op-old", "shutdown", "running", 1, "n1"),
				convergeTask("cand-1", "svc-1", "op-new", "running", "running", 1, "n1"),
			},
			nodes:  []engine.Node{readyLabelled("n1", "a", nil)},
			health: map[string]string{"c-cand-1": "healthy", "c-old-1": "healthy"},
		}},
	}

	snap, err := readRollout(context.Background(), f, goal)
	if err != nil {
		t.Fatalf("readRollout: %v", err)
	}
	if !slices.Equal(snap.facts.failures, []string{"fail-1", "fail-2"}) {
		t.Fatalf("failures = %v, want [fail-1 fail-2]", snap.facts.failures)
	}
	if snap.facts.active != 2 || snap.facts.older != 1 || snap.facts.presence != presenceRunning || snap.facts.ready != 0 {
		t.Fatalf("facts after readRollout = %+v, want active=2 older=1 presence=running ready=0", snap.facts)
	}
	if f.nodeReads != 0 || len(f.healthIDs) != 0 {
		t.Fatalf("readRollout probed health or nodes: nodeReads=%d healthIDs=%v", f.nodeReads, f.healthIDs)
	}

	if err := inspectTasks(context.Background(), f, goal, &snap, 0); err != nil {
		t.Fatalf("inspectTasks: %v", err)
	}
	if len(f.inspected) != 1 || len(f.listed) != 1 {
		t.Fatalf("inspectTasks reread service or relisted tasks: inspected=%v listed=%v", f.inspected, f.listed)
	}
	if f.nodeReads != 1 || !slices.Equal(f.healthIDs, []string{"c-cand-1"}) {
		t.Fatalf("inspectTasks probes: nodeReads=%d healthIDs=%v, want 1 and [c-cand-1]", f.nodeReads, f.healthIDs)
	}
	if snap.facts.ready != 1 || len(snap.nodes) != 1 {
		t.Fatalf("facts after inspectTasks = ready:%d nodes:%d, want 1/1", snap.facts.ready, len(snap.nodes))
	}
}

func newUnixDockerEngine(t *testing.T, handler http.Handler) *engine.Engine {
	t.Helper()
	dir, err := os.MkdirTemp("", "kedgr-conv-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
		_ = os.RemoveAll(dir)
	})
	return engine.New(path, "a", nil)
}

func TestConvergeRejectsIncompleteEvidence(t *testing.T) {
	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	glob := convergeGlobalSpec("connector", "op-new")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	gMatch := taskMatch{serviceID: "svc-g", generation: "op-new"}

	t.Run("invalid live service modes and counts", func(t *testing.T) {
		goal, err := observedGoal(match, rep1)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			spec    json.RawMessage
			wantErr error
		}{
			{"empty mode", json.RawMessage(`{"Name":"svc","Mode":{}}`), errUnsupportedServiceMode},
			{"both replicated and global", json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":1},"Global":{}}}`), errUnsupportedServiceMode},
			{"missing count", json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{}}}`), errVerifiedServiceChanged},
			{"null count", json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":null}}}`), errVerifiedServiceChanged},
			{"mistyped count", json.RawMessage(`{"Name":"svc","Mode":{"Replicated":{"Replicas":"one"}}}`), errVerifiedServiceChanged},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &pollReader{expectedID: "svc-1", polls: []pollFixture{{service: engine.ServiceSnapshot{ID: "svc-1", Spec: tc.spec}}}}
				if _, err := readRollout(context.Background(), f, goal); !errors.Is(err, tc.wantErr) {
					t.Fatalf("readRollout err = %v, want %v", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("invalid response shapes through engine fixture", func(t *testing.T) {
		var (
			mu           sync.Mutex
			serviceBody  string
			servicesBody string
			tasksBody    string
			healthBody   string
		)
		eng := newUnixDockerEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			sb, ssb, tb, hb := serviceBody, servicesBody, tasksBody, healthBody
			mu.Unlock()
			switch {
			case strings.HasPrefix(r.URL.Path, "/v1.44/services/"):
				_, _ = w.Write([]byte(sb))
			case r.URL.Path == "/v1.44/services":
				_, _ = w.Write([]byte(ssb))
			case r.URL.Path == "/v1.44/tasks":
				_, _ = w.Write([]byte(tb))
			case strings.HasPrefix(r.URL.Path, "/v1.44/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
				_, _ = w.Write([]byte(hb))
			case r.URL.Path == "/v1.44/nodes":
				_, _ = w.Write([]byte(`[{"ID":"n1","Description":{"Hostname":"a"},"Spec":{"Role":"manager","Availability":"active"},"Status":{"State":"ready"}}]`))
			case r.URL.Path == "/v1.44/info":
				_, _ = w.Write([]byte(`{"Swarm":{"NodeID":"n1"}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		view := rolloutView{Engine: eng.Cluster(), hosts: EngineHosts(eng.Hosts())}

		repGoal, err := observedGoal(match, rep1)
		if err != nil {
			t.Fatal(err)
		}
		globGoal, err := observedGoal(gMatch, glob)
		if err != nil {
			t.Fatal(err)
		}

		// Task list shape refusals: null, non-array, truncated, trailing value.
		for _, tc := range []struct {
			name string
			body string
		}{
			{"null tasks", `null`},
			{"object tasks", `{}`},
			{"truncated tasks", `[{"ID":"t1"`},
			{"trailing value", `[][]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mu.Lock()
				serviceBody = fmt.Sprintf(`{"ID":"svc-1","Version":{"Index":1},"Spec":%s}`, rep1)
				tasksBody = tc.body
				mu.Unlock()
				snap, err := readRollout(context.Background(), view, repGoal)
				if !errors.Is(err, errServiceStatusUnavailable) {
					t.Fatalf("readRollout(%s) err = %v, want errServiceStatusUnavailable", tc.name, err)
				}
				if snap.facts.presence != presenceUnknown {
					t.Fatalf("presence = %v, want presenceUnknown", snap.facts.presence)
				}
			})
		}

		// Missing global ServiceStatus stays progressing missingObservation; ambiguous status fails readRollout with errServiceStatusUnavailable.
		t.Run("missing global status", func(t *testing.T) {
			mu.Lock()
			serviceBody = fmt.Sprintf(`{"ID":"svc-g","Version":{"Index":1},"Spec":%s}`, glob)
			servicesBody = `[{"ID":"svc-g"}]`
			tasksBody = `[{"ID":"t1","ServiceID":"svc-g","NodeID":"n1","DesiredState":"running","Spec":{"ContainerSpec":{"Labels":{"kedgr.operation":"op-new"}}},"Status":{"State":"running","ContainerStatus":{"ContainerID":"c1"}}}]`
			healthBody = `{"State":{"Running":true,"Health":{"Status":"healthy"}}}`
			mu.Unlock()
			snap, err := readRollout(context.Background(), view, globGoal)
			if err != nil {
				t.Fatalf("readRollout(missing global status): %v", err)
			}
			if err := inspectTasks(context.Background(), view, globGoal, &snap, 0); err != nil {
				t.Fatalf("inspectTasks(missing global status): %v", err)
			}
			assertConvergence(t, assessRollout(globGoal, snap), progressing{missing: missingObservation})
		})
		t.Run("ambiguous global status", func(t *testing.T) {
			mu.Lock()
			serviceBody = fmt.Sprintf(`{"ID":"svc-g","Version":{"Index":1},"Spec":%s}`, glob)
			servicesBody = `[{"ID":"svc-g","ServiceStatus":{"DesiredTasks":1}},{"ID":"svc-g-2","ServiceStatus":{"DesiredTasks":1}}]`
			tasksBody = `[]`
			mu.Unlock()
			snap, err := readRollout(context.Background(), view, globGoal)
			if !errors.Is(err, errServiceStatusUnavailable) {
				t.Fatalf("readRollout(ambiguous global status) err = %v, want errServiceStatusUnavailable", err)
			}
			if snap.facts.presence != presenceUnknown {
				t.Fatalf("presence = %v, want presenceUnknown", snap.facts.presence)
			}
		})

		// Stopped container retaining healthy, absent healthcheck, unrecognized health value never produce ready task.
		for _, tc := range []struct {
			name   string
			health string
		}{
			{"stopped container retaining healthy", `{"State":{"Running":false,"Health":{"Status":"healthy"}}}`},
			{"absent healthcheck", `{"State":{"Running":true}}`},
			{"unrecognized health value", `{"State":{"Running":true,"Health":{"Status":"maybe"}}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mu.Lock()
				serviceBody = fmt.Sprintf(`{"ID":"svc-1","Version":{"Index":1},"Spec":%s}`, rep1)
				tasksBody = `[{"ID":"t1","ServiceID":"svc-1","NodeID":"n1","Slot":1,"DesiredState":"running","Spec":{"ContainerSpec":{"Labels":{"kedgr.operation":"op-new"}}},"Status":{"State":"running","ContainerStatus":{"ContainerID":"c1"}}}]`
				healthBody = tc.health
				mu.Unlock()
				snap, err := readRollout(context.Background(), view, repGoal)
				if err != nil {
					t.Fatalf("readRollout(%s): %v", tc.name, err)
				}
				if err := inspectTasks(context.Background(), view, repGoal, &snap, 0); err != nil {
					t.Fatalf("inspectTasks(%s): %v", tc.name, err)
				}
				if snap.facts.ready != 0 {
					t.Fatalf("ready = %d, want 0", snap.facts.ready)
				}
				assertConvergence(t, assessRollout(repGoal, snap), progressing{missing: missingHealth})
			})
		}
	})

	t.Run("unavailable host unknown state missing node slot container and invalid uptime", func(t *testing.T) {
		repGoal, err := observedGoal(match, rep1)
		if err != nil {
			t.Fatal(err)
		}
		globGoal, err := observedGoal(gMatch, glob)
		if err != nil {
			t.Fatal(err)
		}

		// Unavailable host (healthErr) yields ready=0 and progressing missingHealth.
		fHostErr := &pollReader{
			expectedID: "svc-1",
			polls: []pollFixture{{
				service:   engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				tasks:     []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
				healthErr: errors.New("host unreachable"),
			}},
		}
		snap, err := readRollout(context.Background(), fHostErr, repGoal)
		if err != nil {
			t.Fatal(err)
		}
		if err := inspectTasks(context.Background(), fHostErr, repGoal, &snap, 0); err != nil {
			t.Fatalf("inspectTasks host err: %v", err)
		}
		assertConvergence(t, assessRollout(repGoal, snap), progressing{missing: missingHealth})

		// Unavailable node list returns errServiceStatusUnavailable without settling.
		fNodesErr := &pollReader{
			expectedID: "svc-g",
			polls: []pollFixture{{
				service:  engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1}},
				tasks:    []engine.ServiceTask{convergeTask("t1", "svc-g", "op-new", "running", "running", 0, "n1")},
				nodesErr: errors.New("nodes unavailable"),
			}},
		}
		gSnap, err := readRollout(context.Background(), fNodesErr, globGoal)
		if err != nil {
			t.Fatal(err)
		}
		if err := inspectTasks(context.Background(), fNodesErr, globGoal, &gSnap, 0); !errors.Is(err, errServiceStatusUnavailable) {
			t.Fatalf("inspectTasks nodes err = %v, want errServiceStatusUnavailable", err)
		}

		// Missing slot, missing container, unknown state, missing node ID (global).
		for _, tc := range []struct {
			name string
			goal serviceGoal
			svc  engine.ServiceSnapshot
			task engine.ServiceTask
		}{
			{
				name: "missing slot",
				goal: repGoal,
				svc:  engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				task: convergeTask("t1", "svc-1", "op-new", "running", "running", 0, "n1"),
			},
			{
				name: "missing container ID",
				goal: repGoal,
				svc:  engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				task: engine.ServiceTask{ID: "t1", ServiceID: "svc-1", NodeID: "n1", Slot: 1, DesiredState: "running", State: "running", Labels: map[string]string{"kedgr.operation": "op-new"}},
			},
			{
				name: "unknown task state",
				goal: repGoal,
				svc:  engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
				task: convergeTask("t1", "svc-1", "op-new", "running", "mystery", 1, "n1"),
			},
			{
				name: "missing node ID on global task",
				goal: globGoal,
				svc:  engine.ServiceSnapshot{ID: "svc-g", Spec: glob, ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1}},
				task: convergeTask("t1", "svc-g", "op-new", "running", "running", 0, ""),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &pollReader{
					expectedID: tc.svc.ID,
					polls: []pollFixture{{
						service: tc.svc,
						tasks:   []engine.ServiceTask{tc.task},
						nodes:   []engine.Node{readyLabelled("n1", "a", nil)},
						health:  map[string]string{tc.task.ContainerID: "healthy"},
					}},
				}
				s, err := readRollout(context.Background(), f, tc.goal)
				if err != nil {
					t.Fatal(err)
				}
				if err := inspectTasks(context.Background(), f, tc.goal, &s, 0); err != nil {
					t.Fatal(err)
				}
				if s.facts.ready != 0 {
					t.Fatalf("ready = %d, want 0", s.facts.ready)
				}
			})
		}

		// Invalid uptime evidence: missing RunningSince, missing task ID, negative uptime, immature RunningSince.
		synctest.Test(t, func(t *testing.T) {
			noSince := convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")
			noID := convergeTask("", "svc-1", "op-new", "running", "running", 1, "n1")
			noID.RunningSince = time.Now().Add(-time.Minute)
			immature := convergeTask("t2", "svc-1", "op-new", "running", "running", 1, "n1")
			immature.RunningSince = time.Now().Add(-5 * time.Second)

			f := &pollReader{
				expectedID: "svc-1",
				polls: []pollFixture{{
					service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
					tasks:   []engine.ServiceTask{noSince, noID, immature},
				}},
			}
			s, err := readRollout(context.Background(), f, repGoal)
			if err != nil {
				t.Fatal(err)
			}
			if err := inspectTasks(context.Background(), f, repGoal, &s, -time.Second); !errors.Is(err, errUnsupportedServiceMode) {
				t.Fatalf("negative uptime err = %v, want errUnsupportedServiceMode", err)
			}
			if err := inspectTasks(context.Background(), f, repGoal, &s, 20*time.Second); err != nil {
				t.Fatalf("inspectTasks uptime: %v", err)
			}
			if s.facts.ready != 0 || !s.facts.next.Equal(immature.RunningSince.Add(20*time.Second)) {
				t.Fatalf("uptime facts = ready:%d next:%v, want 0 and %v", s.facts.ready, s.facts.next, immature.RunningSince.Add(20*time.Second))
			}
			if len(f.healthIDs) != 0 || f.nodeReads != 0 {
				t.Fatalf("uptime path unexpectedly probed health=%v or nodes=%d", f.healthIDs, f.nodeReads)
			}
		})
	})
}

type healthPipeNode struct {
	mu        sync.Mutex
	stalled   atomic.Bool // a hello is read and never answered
	hellos    int
	health    map[string]string
	inspected []string
}

func (n *healthPipeNode) servePipe(t *testing.T, nodeID string) func(context.Context) (net.Conn, error) {
	t.Helper()
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nodeproto.HelloPath {
			n.mu.Lock()
			n.hellos++
			n.mu.Unlock()
			if n.stalled.Load() {
				<-r.Context().Done()
				return
			}
			fmt.Fprintf(w, `{"protocol":%d,"node_id":%q}`, nodeproto.Protocol, nodeID)
			return
		}
		if _, rest, ok := strings.Cut(r.URL.Path, "/containers/"); ok {
			cid := strings.TrimSuffix(rest, "/json")
			n.mu.Lock()
			n.inspected = append(n.inspected, cid)
			st := n.health[cid]
			n.mu.Unlock()
			if st == "" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"State":{"Running":true,"Health":{"Status":%q}}}`, st)
			return
		}
		http.NotFound(w, r)
	})}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(l)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-served
	})
	return l.connect
}

func (n *healthPipeNode) helloCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hellos
}

func (n *healthPipeNode) inspectedIDs() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.inspected)
}

type convergeTestCluster struct {
	*countedCluster
	mu      sync.Mutex
	service engine.ServiceSnapshot
	tasks   []engine.ServiceTask
}

func (c *convergeTestCluster) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ref != c.service.ID {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	snap := c.service
	if c.service.ServiceStatus != nil {
		st := *c.service.ServiceStatus
		snap.ServiceStatus = &st
	}
	return snap, nil
}

func (c *convergeTestCluster) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id != c.service.ID {
		return nil, &engine.StatusError{Code: 404}
	}
	return slices.Clone(c.tasks), nil
}

type countingAgentHost struct {
	engine.Host
	mu        sync.Mutex
	inspected []string
	health    map[string]string
}

func (h *countingAgentHost) NodeID(context.Context) (string, error) { return "n1", nil }

func (h *countingAgentHost) InspectContainerHealth(_ context.Context, id string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.inspected = append(h.inspected, id)
	return h.health[id], nil
}

func (h *countingAgentHost) inspectedIDs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.inspected)
}

func TestConvergeUsesTheTasksServer(t *testing.T) {
	t.Run("one node list and one lookup per server per poll and fresh view on next poll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			agent := &countingAgentHost{health: map[string]string{"c-a1": "healthy"}}
			nodeB := &healthPipeNode{health: map[string]string{"c-b1": "healthy", "c-b2": "healthy"}}
			nodeC := &healthPipeNode{health: map[string]string{"c-c1": "healthy"}}

			cluster := &convergeTestCluster{
				countedCluster: &countedCluster{nodes: []engine.Node{
					readyLabelled("n1", "a", map[string]string{"kedgr.server": "a"}),
					readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"}),
				}},
			}
			hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agent})
			if err != nil {
				t.Fatal(err)
			}
			addr := netip.MustParseAddrPort("127.0.0.1:1")
			hs.RegisterForTest(engine.Remote{NodeID: "n2", Address: addr, Token: []byte("tok-b")}, nodeB.servePipe(t, "n2"))
			hs.RegisterForTest(engine.Remote{NodeID: "n3", Address: addr, Token: []byte("tok-c")}, nodeC.servePipe(t, "n3"))
			assembled := engine.Assemble(cluster, hs)
			view := rolloutView{Engine: cluster, hosts: EngineHosts(assembled.Hosts())}

			rep3 := convergeReplicatedSpec("svc", 3, "op-new")
			match := taskMatch{serviceID: "svc-1", generation: "op-new"}
			goal, err := observedGoal(match, rep3)
			if err != nil {
				t.Fatal(err)
			}
			cluster.service = engine.ServiceSnapshot{ID: "svc-1", Spec: rep3}
			cluster.tasks = []engine.ServiceTask{
				convergeTask("a1", "svc-1", "op-new", "running", "running", 1, "n1"),
				convergeTask("b1", "svc-1", "op-new", "running", "running", 2, "n2"),
				convergeTask("b2", "svc-1", "op-new", "running", "running", 3, "n2"),
			}

			// Poll 1: 1 task on a, 2 tasks on b → 1 Nodes() call and 1 hello to b.
			snap1, err := readRollout(context.Background(), view, goal)
			if err != nil {
				t.Fatalf("poll 1 readRollout: %v", err)
			}
			if cluster.listed() != 0 {
				t.Fatalf("readRollout listed nodes %d times, want 0", cluster.listed())
			}
			if err := inspectTasks(context.Background(), view, goal, &snap1, 0); err != nil {
				t.Fatalf("poll 1 inspectTasks: %v", err)
			}
			if cluster.listed() != 1 {
				t.Fatalf("poll 1 node lists = %d, want 1", cluster.listed())
			}
			if nodeB.helloCount() != 1 {
				t.Fatalf("poll 1 server b hellos = %d, want 1 across 2 tasks", nodeB.helloCount())
			}
			if !slices.Equal(agent.inspectedIDs(), []string{"c-a1"}) {
				t.Fatalf("poll 1 agent inspected %v, want [c-a1]", agent.inspectedIDs())
			}
			if !slices.Equal(nodeB.inspectedIDs(), []string{"c-b1", "c-b2"}) {
				t.Fatalf("poll 1 server b inspected %v, want [c-b1 c-b2]", nodeB.inspectedIDs())
			}
			assertConvergence(t, assessRollout(goal, snap1), settled{})

			// Poll 2: node n3 joins the cluster and runs slot 3; fresh poll sees the changed node list.
			cluster.countedCluster.mu.Lock()
			cluster.nodes = append(cluster.nodes, readyLabelled("n3", "c", map[string]string{"kedgr.server": "c"}))
			cluster.countedCluster.mu.Unlock()
			cluster.mu.Lock()
			cluster.tasks = []engine.ServiceTask{
				convergeTask("a1", "svc-1", "op-new", "running", "running", 1, "n1"),
				convergeTask("b1", "svc-1", "op-new", "running", "running", 2, "n2"),
				convergeTask("c1", "svc-1", "op-new", "running", "running", 3, "n3"),
			}
			cluster.mu.Unlock()

			snap2, err := readRollout(context.Background(), view, goal)
			if err != nil {
				t.Fatalf("poll 2 readRollout: %v", err)
			}
			if err := inspectTasks(context.Background(), view, goal, &snap2, 0); err != nil {
				t.Fatalf("poll 2 inspectTasks: %v", err)
			}
			if cluster.listed() != 2 {
				t.Fatalf("after poll 2 node lists = %d, want 2", cluster.listed())
			}
			if nodeC.helloCount() != 1 || !slices.Equal(nodeC.inspectedIDs(), []string{"c-c1"}) {
				t.Fatalf("poll 2 server c hellos=%d inspected=%v, want 1 and [c-c1]", nodeC.helloCount(), nodeC.inspectedIDs())
			}
			assertConvergence(t, assessRollout(goal, snap2), settled{})
		})
	})

	t.Run("worker named like the agent and unresolved node never reach the agent daemon", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			taskID string
			nodeID string
		}{
			{"worker labelled with agent name", "spoof", "n2"},
			{"unlisted worker node ID", "unknown", "n-missing"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					agent := &countingAgentHost{health: map[string]string{"c-spoof": "healthy", "c-unknown": "healthy"}}
					cluster := &convergeTestCluster{
						countedCluster: &countedCluster{nodes: []engine.Node{
							readyLabelled("n1", "a", nil),
							readyLabelled("n2", "w2", map[string]string{"kedgr.server": "a"}),
						}},
					}
					hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agent})
					if err != nil {
						t.Fatal(err)
					}
					assembled := engine.Assemble(cluster, hs)
					view := rolloutView{Engine: cluster, hosts: EngineHosts(assembled.Hosts())}

					rep1 := convergeReplicatedSpec("svc", 1, "op-new")
					match := taskMatch{serviceID: "svc-1", generation: "op-new"}
					goal, err := observedGoal(match, rep1)
					if err != nil {
						t.Fatal(err)
					}
					cluster.mu.Lock()
					cluster.service = engine.ServiceSnapshot{ID: "svc-1", Spec: rep1}
					cluster.tasks = []engine.ServiceTask{
						convergeTask(tc.taskID, "svc-1", "op-new", "running", "running", 1, tc.nodeID),
					}
					cluster.mu.Unlock()

					snap, err := readRollout(context.Background(), view, goal)
					if err != nil {
						t.Fatalf("readRollout: %v", err)
					}
					if err := inspectTasks(context.Background(), view, goal, &snap, 0); err != nil {
						t.Fatalf("inspectTasks: %v", err)
					}
					if snap.facts.ready != 0 {
						t.Fatalf("%s counted ready=%d, want 0", tc.name, snap.facts.ready)
					}
					if got := agent.inspectedIDs(); len(got) != 0 {
						t.Fatalf("agent daemon was asked about %s container: %v", tc.name, got)
					}
					assertConvergence(t, assessRollout(goal, snap), progressing{missing: missingHealth})
				})
			})
		}
	})
}

func TestConvergeKeepsDockerDetailsPrivate(t *testing.T) {
	canaries := []string{
		"PLAIN_SECRET_CANARY_987",
		`"QUOTED_SECRET_CANARY_654"`,
		`ESCAPED_SECRET\nCANARY_321`,
	}
	joined := strings.Join(canaries, " | ")
	assertNoCanary := func(t *testing.T, label, text string) {
		t.Helper()
		for _, c := range canaries {
			if strings.Contains(text, c) {
				t.Fatalf("%s leaked canary %q in %q", label, c, text)
			}
		}
	}

	rep1 := convergeReplicatedSpec("svc", 1, "op-new")
	beforeRep1 := convergeReplicatedSpec("svc", 1, "op-old")
	match := taskMatch{serviceID: "svc-1", generation: "op-new"}
	goal, err := rolloutGoal(match, rep1, beforeRep1, false)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("manager inspect tasks and node errors stay private", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			fixture pollFixture
			inStage string
		}{
			{
				name:    "inspect error",
				fixture: pollFixture{inspectErr: errors.New("docker daemon: " + joined)},
				inStage: "read",
			},
			{
				name:    "tasks error",
				fixture: pollFixture{service: engine.ServiceSnapshot{ID: "svc-1", Spec: rep1}, tasksErr: errors.New("tasks failed: " + joined)},
				inStage: "read",
			},
			{
				name: "nodes error",
				fixture: pollFixture{
					service:  engine.ServiceSnapshot{ID: "svc-1", Spec: rep1},
					tasks:    []engine.ServiceTask{convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")},
					nodesErr: errors.New("nodes failed: " + joined),
				},
				inStage: "inspect",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &pollReader{expectedID: "svc-1", polls: []pollFixture{tc.fixture}}
				snap, err := readRollout(context.Background(), f, goal)
				if tc.inStage == "inspect" {
					if err != nil {
						t.Fatalf("readRollout: %v", err)
					}
					err = inspectTasks(context.Background(), f, goal, &snap, 0)
				}
				if !errors.Is(err, errServiceStatusUnavailable) {
					t.Fatalf("err = %v, want errServiceStatusUnavailable", err)
				}
				assertNoCanary(t, "error", err.Error())
				pub := rolloutFallback(err)
				if pub.Code() != reason.RolloutServiceStatusUnavailable {
					t.Fatalf("rolloutFallback code = %q, want %q", pub.Code(), reason.RolloutServiceStatusUnavailable)
				}
				assertNoCanary(t, "public text", pub.Text())
			})
		}
	})

	t.Run("health error status message and task details stay private", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			state     string
			healthErr error
			wantErr   error
			wantCode  reason.Code
		}{
			{
				name:     "rollback_completed with canary message",
				state:    "rollback_completed",
				wantErr:  errNativeUpdateIncomplete,
				wantCode: reason.RolloutUpdateIncomplete,
			},
			{
				name:     "unknown update state with canary message",
				state:    "bogus_state",
				wantErr:  errUpdateStatus,
				wantCode: reason.RolloutUpdateStatusUnavailable,
			},
			{
				name:      "health error with canary never leaks",
				state:     "completed",
				healthErr: errors.New("health inspect: " + joined),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				task := convergeTask("t1", "svc-1", "op-new", "running", "running", 1, "n1")
				task.Err = "task err: " + joined
				task.Message = "task msg: " + joined
				f := &pollReader{
					expectedID: "svc-1",
					polls: []pollFixture{{
						service: engine.ServiceSnapshot{
							ID:           "svc-1",
							Spec:         rep1,
							UpdateStatus: engine.UpdateStatus{State: tc.state, Message: "status msg: " + joined},
						},
						tasks:     []engine.ServiceTask{task},
						nodes:     []engine.Node{readyLabelled("n1", "a", nil)},
						health:    map[string]string{"c-t1": "healthy"},
						healthErr: tc.healthErr,
					}},
				}
				snap, err := readRollout(context.Background(), f, goal)
				if err != nil {
					t.Fatalf("readRollout: %v", err)
				}
				if err := inspectTasks(context.Background(), f, goal, &snap, 0); err != nil {
					t.Fatalf("inspectTasks: %v", err)
				}
				got := assessRollout(goal, snap)
				if tc.wantErr != nil {
					failedState, ok := got.(failed)
					if !ok || !errors.Is(failedState.cause, tc.wantErr) {
						t.Fatalf("assessRollout = %#v, want failed{%v}", got, tc.wantErr)
					}
					assertNoCanary(t, "failed cause", failedState.cause.Error())
					pub := rolloutFallback(failedState.cause)
					if pub.Code() != tc.wantCode {
						t.Fatalf("rolloutFallback code = %q, want %q", pub.Code(), tc.wantCode)
					}
					assertNoCanary(t, "public text", pub.Text())
				} else {
					assertConvergence(t, got, progressing{missing: missingHealth})
				}
			})
		}
	})
}

// noInventoryReader implements convergenceReader without nodeLister or pollHealthProvider, exercising the explicit
// no-inventory test-engine path.
type noInventoryReader struct {
	service engine.ServiceSnapshot
	tasks   []engine.ServiceTask
	health  map[string]string
}

func (r *noInventoryReader) InspectService(_ context.Context, _ string) (engine.ServiceSnapshot, error) {
	return r.service, nil
}

func (r *noInventoryReader) ServiceTasks(_ context.Context, _ string) ([]engine.ServiceTask, error) {
	return slices.Clone(r.tasks), nil
}

func (r *noInventoryReader) TaskHealth(_ context.Context, t engine.ServiceTask) (string, error) {
	return r.health[t.ContainerID], nil
}

func TestConvergeGlobalChecksNodeInventory(t *testing.T) {
	glob := convergeGlobalSpec("connector", "op-new")
	gMatch := taskMatch{serviceID: "svc-g", generation: "op-new"}
	goal, err := observedGoal(gMatch, glob)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unlisted mature candidate does not settle", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mature := convergeTask("t-mature", "svc-g", "op-new", "running", "running", 0, "n-unlisted")
			mature.RunningSince = time.Now().Add(-time.Minute)
			immature := convergeTask("t-immature", "svc-g", "op-new", "running", "running", 0, "n-unlisted-2")
			immature.RunningSince = time.Now().Add(-5 * time.Second)

			f := &pollReader{
				expectedID: "svc-g",
				polls: []pollFixture{{
					service: engine.ServiceSnapshot{
						ID:            "svc-g",
						Spec:          glob,
						ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1},
					},
					tasks:  []engine.ServiceTask{mature, immature},
					nodes:  []engine.Node{readyLabelled("n1", "a", nil)},
					health: map[string]string{"c-t-mature": "healthy"},
				}},
			}
			snap, err := readRollout(context.Background(), f, goal)
			if err != nil {
				t.Fatalf("readRollout: %v", err)
			}
			if err := inspectTasks(context.Background(), f, goal, &snap, 20*time.Second); err != nil {
				t.Fatalf("inspectTasks: %v", err)
			}
			if snap.facts.ready != 0 || !snap.facts.next.IsZero() {
				t.Fatalf("facts = ready:%d next:%v, want 0 and zero", snap.facts.ready, snap.facts.next)
			}
			assertConvergence(t, assessRollout(goal, snap), progressing{missing: missingHealth})
		})
	})

	t.Run("successful empty inventory does not settle", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			nodes  []engine.Node
			uptime time.Duration
		}{
			{"empty slice uptime", []engine.Node{}, 20 * time.Second},
			{"nil slice uptime", nil, 20 * time.Second},
			{"empty slice health", []engine.Node{}, 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					mature := convergeTask("t1", "svc-g", "op-new", "running", "running", 0, "n1")
					mature.RunningSince = time.Now().Add(-time.Minute)
					f := &pollReader{
						expectedID: "svc-g",
						polls: []pollFixture{{
							service: engine.ServiceSnapshot{
								ID:            "svc-g",
								Spec:          glob,
								ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1},
							},
							tasks:  []engine.ServiceTask{mature},
							nodes:  tc.nodes,
							health: map[string]string{"c-t1": "healthy"},
						}},
					}
					snap, err := readRollout(context.Background(), f, goal)
					if err != nil {
						t.Fatalf("readRollout: %v", err)
					}
					if err := inspectTasks(context.Background(), f, goal, &snap, tc.uptime); err != nil {
						t.Fatalf("inspectTasks: %v", err)
					}
					if snap.facts.ready != 0 || !snap.facts.next.IsZero() {
						t.Fatalf("facts = ready:%d next:%v, want 0 and zero", snap.facts.ready, snap.facts.next)
					}
					assertConvergence(t, assessRollout(goal, snap), progressing{missing: missingHealth})
				})
			})
		}

		t.Run("rolloutView empty node inventory uptime", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mature := convergeTask("t1", "svc-g", "op-new", "running", "running", 0, "n1")
				mature.RunningSince = time.Now().Add(-time.Minute)
				agent := &countingAgentHost{health: map[string]string{"c-t1": "healthy"}}
				cluster := &convergeTestCluster{
					countedCluster: &countedCluster{nodes: nil},
					service: engine.ServiceSnapshot{
						ID:            "svc-g",
						Spec:          glob,
						ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1},
					},
					tasks: []engine.ServiceTask{mature},
				}
				hs, err := engine.HostsOf("a", map[string]engine.Host{"a": agent})
				if err != nil {
					t.Fatal(err)
				}
				view := rolloutView{Engine: cluster, hosts: EngineHosts(engine.Assemble(cluster, hs).Hosts())}
				snap, err := readRollout(context.Background(), view, goal)
				if err != nil {
					t.Fatalf("readRollout: %v", err)
				}
				if err := inspectTasks(context.Background(), view, goal, &snap, 20*time.Second); err != nil {
					t.Fatalf("inspectTasks: %v", err)
				}
				if snap.facts.ready != 0 || !snap.facts.next.IsZero() {
					t.Fatalf("facts = ready:%d next:%v, want 0 and zero", snap.facts.ready, snap.facts.next)
				}
				assertConvergence(t, assessRollout(goal, snap), progressing{missing: missingHealth})
			})
		})
	})

	t.Run("explicit no-inventory reader and scheduler desired count", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mature := convergeTask("t1", "svc-g", "op-new", "running", "running", 0, "n1")
			mature.RunningSince = time.Now().Add(-time.Minute)
			svc := engine.ServiceSnapshot{
				ID:            "svc-g",
				Spec:          glob,
				ServiceStatus: &engine.ServiceStatus{DesiredTasks: 1},
			}

			r := &noInventoryReader{service: svc, tasks: []engine.ServiceTask{mature}}
			snap, err := readRollout(context.Background(), r, goal)
			if err != nil {
				t.Fatalf("readRollout noInventoryReader: %v", err)
			}
			if err := inspectTasks(context.Background(), r, goal, &snap, 20*time.Second); err != nil {
				t.Fatalf("inspectTasks noInventoryReader: %v", err)
			}
			assertConvergence(t, assessRollout(goal, snap), settled{})

			// With a 2-node inventory and scheduler DesiredTasks=1, one mature task on a listed node still settles.
			f := &pollReader{
				expectedID: "svc-g",
				polls: []pollFixture{{
					service: svc,
					tasks:   []engine.ServiceTask{mature},
					nodes:   []engine.Node{readyLabelled("n1", "a", nil), readyLabelled("n2", "b", nil)},
				}},
			}
			snap2, err := readRollout(context.Background(), f, goal)
			if err != nil {
				t.Fatalf("readRollout listed: %v", err)
			}
			if err := inspectTasks(context.Background(), f, goal, &snap2, 20*time.Second); err != nil {
				t.Fatalf("inspectTasks listed: %v", err)
			}
			assertConvergence(t, assessRollout(goal, snap2), settled{})
		})
	})
}
