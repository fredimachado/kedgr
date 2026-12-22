package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/engine"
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
				facts := listedTasks(tasks, match)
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
				facts := listedTasks(tasks, match)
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
		f := listedTasks(tasks, m)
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
		f := listedTasks(tasks, match)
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
		f := listedTasks(tasks, match)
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
		wantActive bool
	}{
		{"assigned", "svc-1", "running", "assigned", true},
		{"running", "svc-1", "running", "running", true},
		{"desired-remove while running", "svc-1", "remove", "running", true},
		{"desired-shutdown while running", "svc-1", "shutdown", "running", true},
		{"shutdown", "svc-1", "shutdown", "shutdown", false},
		{"complete", "svc-1", "shutdown", "complete", false},
		{"failed", "svc-1", "shutdown", "failed", false},
		{"rejected", "svc-1", "shutdown", "rejected", false},
		{"orphaned", "svc-1", "shutdown", "orphaned", false},
		{"remove", "svc-1", "remove", "remove", false},
		{"unknown state is nonterminal", "svc-1", "running", "unknown", true},
		{"different service with matching ID prefix", "svc-1-extra", "running", "running", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extraOld := convergeTask("extra", tc.svcID, "op-old", tc.desired, tc.state, 2, "n2")
			extraSame := convergeTask("surplus", tc.svcID, "op-new", tc.desired, tc.state, 2, "n2")

			wantExtra := 0
			if tc.wantActive {
				wantExtra = 1
			}
			if got := activeTasks([]engine.ServiceTask{extraOld}, "svc-1"); got != wantExtra {
				t.Fatalf("activeTasks = %d, want %d", got, wantExtra)
			}

			// Replicated older-task drain check.
			repTasks := []engine.ServiceTask{
				convergeTask("cur", "svc-1", "op-new", "running", "running", 1, "n1"),
				extraOld,
			}
			repFacts := listedTasks(repTasks, match)
			repFacts.ready = 1
			if repFacts.older != wantExtra {
				t.Fatalf("replicated older = %d, want %d", repFacts.older, wantExtra)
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
			surplusFacts := listedTasks(surplusTasks, match)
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
			globFacts := listedTasks(globTasks, match)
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
			facts := listedTasks(tc.tasks, match)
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
		presence: listedTasks([]engine.ServiceTask{convergeTask("old-1", "svc-1", "op-old", "running", "running", 1, "n1")}, match).presence,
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
}
