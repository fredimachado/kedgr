package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type finalObservationFake struct {
	*diagFake
	live                       engine.ServiceSnapshot
	fault                      string
	overlap, restored, foreign bool
	refs, listings, probes     []string
	delivered                  [][]string
	polls, mutations           int
	oldGeneration, generation  string
}

func (f *finalObservationFake) InspectService(_ context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.refs = append(f.refs, ref)
	if ref != "svc" && ref != "svc-id" {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	live := f.live
	if !f.restored {
		active := ref == "svc-id" && (!f.overlap || f.polls > 0)
		if active || f.foreign {
			switch f.fault {
			case "gone":
				f.foreign = true
				return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
			case "identity":
				f.foreign = true
				live.ID = "other-id"
			case "spec":
				f.foreign = true
				live.Spec = labelledReplicatedSpec("svc", "external", 1)
			case "native":
				live.UpdateStatus = engine.UpdateStatus{}
			case "inspect":
				return engine.ServiceSnapshot{}, errors.New("fresh inspection unavailable")
			}
		}
	}
	return live, nil
}
func (f *finalObservationFake) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	f.listings = append(f.listings, id)
	f.polls++
	if id != "svc-id" {
		return nil, &engine.StatusError{Code: 404}
	}
	if f.fault == "read" && f.polls >= 2 && !f.restored {
		return nil, errors.New("listing unavailable during drain")
	}
	gen := f.generation
	if f.restored {
		gen = f.oldGeneration
	}
	n, _ := snapshotDesiredTasks(f.live)
	var tasks []engine.ServiceTask
	if n > 0 {
		task := convergeTask("candidate", "svc-id", gen, "running", "running", 1, "n1")
		if isGlobalSpec(f.live.Spec) {
			task.Slot = 0
		}
		task.Image = "example/web@" + digestOfLetter("b")
		if f.restored {
			task.ID = "predecessor"
			task.ContainerID = "c-predecessor"
			task.Image = "example/web@" + digestOfLetter("a")
		}
		tasks = append(tasks, task)
	}
	if f.overlap && f.polls == 1 && !f.restored {
		older := convergeTask("older", "svc-id", f.oldGeneration, "shutdown", "running", 1, "n1")
		older.Image = "example/web@" + digestOfLetter("a")
		if isGlobalSpec(f.live.Spec) {
			older.Slot = 0
		}
		tasks = append(tasks, older)
	}
	ids := make([]string, len(tasks))
	for n, task := range tasks {
		ids[n] = task.ID
	}
	f.delivered = append(f.delivered, ids)
	return tasks, nil
}
func (f *finalObservationFake) InspectContainerHealth(_ context.Context, id string) (string, error) {
	f.probes = append(f.probes, id)
	if f.fault == "health" && f.polls >= 2 && !f.restored {
		return "starting", nil
	}
	return "healthy", nil
}
func (f *finalObservationFake) UpdateService(_ context.Context, id string, v uint64, spec json.RawMessage, _ *engine.RegistryAuth) error {
	if id != "svc-id" || v != f.live.Version {
		return engine.ErrServiceVersionConflict
	}
	f.mutations++
	f.restored = true
	f.live.Spec = spec
	f.live.Version++
	f.live.UpdateStatus = engine.UpdateStatus{State: "completed"}
	f.spec = spec
	return nil
}
func (f *finalObservationFake) DeleteService(context.Context, string) error {
	f.mutations++
	return errors.New("unexpected deletion")
}

type finalObservationCase struct {
	name, fault           string
	global, zero, overlap bool
	status                string
	kind                  finalFailureKind
	code                  reason.Code
	recovery              bool
}

func finalObservationFixture(t *testing.T, tc finalObservationCase, barrier bool) (*Controller, *finalObservationFake, []state.Intent, *deployRun, state.Operation, state.Release) {
	t.Helper()
	s := openDurableStore(t)
	m := runtimeManifest(tc.global)
	a := m.Apps["web"]
	a.Deploy.DeployTimeout = "2s"
	m.Apps["web"] = a
	binding := state.Binding{App: "web", Role: "web", Name: "svc", ServiceID: "svc-id", Unit: 1}
	prevOp := seedRuntimeRelease(t, s, m, "web", []state.Binding{binding})
	prev, err := s.Applied(t.Context(), "web")
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "candidate", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	before := labelledReplicatedSpec("svc", prevOp.ID, 1)
	spec := labelledReplicatedSpec("svc", op.ID, 1)
	if tc.global {
		before = labelledGlobalSpec("svc", "web", prevOp.ID)
		spec = labelledGlobalSpec("svc", "web", op.ID)
	}
	if tc.zero {
		before = labelledReplicatedSpec("svc", prevOp.ID, 0)
	}
	spec = json.RawMessage(strings.ReplaceAll(string(spec), digestOfLetter("a"), digestOfLetter("b")))
	receipt, err := json.Marshal(map[string]any{"id": "svc-id", "spec": spec})
	if err != nil {
		t.Fatal(err)
	}
	i := state.Intent{Ordinal: 0, Kind: "update", Role: "web", Name: "svc", ServiceID: "svc-id", Generation: op.ID, Before: before, Desired: spec, Receipt: receipt, Phase: "verified"}
	if err := s.RecordIntent(t.Context(), op.ID, i); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkStep(t.Context(), op.ID, 0, "verified", receipt); err != nil {
		t.Fatal(err)
	}
	if barrier {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		settings, err := state.NewSettings(m, "candidate-settings", false)
		if err != nil {
			t.Fatal(err)
		}
		out := state.Outcome{State: "succeeded", Protected: true, Settings: settings, Release: &state.Release{App: "web", Digest: digestOfLetter("b"), Manifest: raw, Bindings: []state.Binding{binding}}}
		payload, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.RecordIntent(t.Context(), op.ID, state.Intent{Ordinal: 9999, Kind: "barrier", Desired: payload}); err != nil {
			t.Fatal(err)
		}
	}
	f := &finalObservationFake{diagFake: newDiagFake(), fault: tc.fault, overlap: tc.overlap, oldGeneration: prevOp.ID, generation: op.ID}
	f.live = engine.ServiceSnapshot{ID: "svc-id", Version: 2, Spec: spec, UpdateStatus: engine.UpdateStatus{State: "completed"}}
	if tc.status != "" {
		f.live.UpdateStatus.State = tc.status
	}
	if tc.global {
		f.live.ServiceStatus = &engine.ServiceStatus{DesiredTasks: 1}
	}
	f.spec = spec
	f.diagnose = map[string]engine.ContainerDiagnosis{"c-candidate": {Running: true, State: "running", Health: "healthy"}}
	c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
	d := &deployRun{opID: op.ID, prepared: preparedPlan{Request: Request{DeployRequest: api.DeployRequest{App: "web", Manifest: m}}}, work: []roleWork{{intent: i, recoveryAllowance: time.Minute}}}
	intents, err := s.Intents(t.Context(), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	return c, f, intents, d, op, prev
}

func assertFinalObservationError(t *testing.T, err error, kind finalFailureKind, code reason.Code) {
	t.Helper()
	var final finalRolloutFailure
	if !errors.As(err, &final) || final.kind != kind || final.Reason().Code() != code {
		t.Errorf("final failure = %T %v (kind=%d code=%q), want kind=%d code=%q", err, err, final.kind, final.Reason().Code(), kind, code)
	}
}
func assertFinalObservationReads(t *testing.T, f *finalObservationFake, overlap bool, wantProbes []string) {
	t.Helper()
	if len(f.refs) < 2 || f.refs[0] != "svc" || f.refs[1] != "svc-id" {
		t.Errorf("inspection refs = %v, want initial svc then receipt svc-id", f.refs)
	}
	for _, id := range f.listings {
		if id != "svc-id" {
			t.Errorf("listed service %q, want svc-id", id)
		}
	}
	probes := slices.Clone(f.probes)
	slices.Sort(probes)
	probes = slices.Compact(probes)
	if !slices.Equal(probes, wantProbes) {
		t.Errorf("health identities=%v, want %v", probes, wantProbes)
	}
	if overlap && (len(f.delivered) == 0 || !slices.Equal(f.delivered[0], []string{"candidate", "older"})) {
		t.Errorf("initial delivered listing = %v, want [candidate older]", f.delivered)
	}
}

func exerciseFinalObservation(t *testing.T, makeContext func() (context.Context, context.CancelFunc), tc finalObservationCase) {
	t.Helper()
	for _, mode := range []string{"direct", "unwind", "barrier"} {
		ctx, cancel := makeContext()
		defer cancel()
		c, f, intents, d, op, prev := finalObservationFixture(t, tc, mode == "barrier")
		switch mode {
		case "direct":
			err := c.verifyRollout(ctx, intents, d.prepared.Request.Manifest.Apps["web"])
			assertFinalObservationError(t, err, tc.kind, tc.code)
			if f.mutations != 0 {
				t.Errorf("verification mutated service %d times", f.mutations)
			}
		case "unwind":
			allowed := c.verifyDeployRoles(t.Context(), ctx, d)
			if allowed {
				t.Error("failed final observation authorized barrier")
			}
			want := "rolled_back"
			wantCategory := reason.RolloutFailedCleanedUp
			if tc.recovery {
				want = "recovery_required"
				wantCategory = reason.RolloutRecoveryRequired
			}
			if d.outcome.State != want || d.outcome.Public.Category().Code() != wantCategory || d.outcome.Public.Reason().Code() != tc.code {
				t.Errorf("unwind = state:%q category:%q reason:%q, want %s / %s / %s", d.outcome.State, d.outcome.Public.Category().Code(), d.outcome.Public.Reason().Code(), want, wantCategory, tc.code)
			}
			if !allowed {
				if err := c.finish(t.Context(), op, d.outcome, target{}); err != nil {
					t.Fatal(err)
				}
			}
			lock, err := c.Store.Lock(t.Context())
			if tc.recovery {
				if err != nil || lock.OperationID != op.ID {
					t.Errorf("unconfirmed recovery lost lock: %+v %v", lock, err)
				}
			} else if !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("confirmed unwind retained lock: %+v %v", lock, err)
			}
			got, err := c.Store.Applied(t.Context(), "web")
			if err != nil || got.ID != prev.ID {
				t.Errorf("failed verification replaced prior release: %+v %v", got, err)
			}
			steps, err := c.Store.Intents(t.Context(), op.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, i := range steps {
				if i.Kind == "barrier" {
					t.Error("barrier recorded after failed verification")
				}
			}
			if !tc.recovery && f.mutations != 1 {
				t.Errorf("restore writes=%d, want 1", f.mutations)
			}
			if tc.recovery && f.mutations != 0 {
				t.Errorf("foreign service mutated %d times", f.mutations)
			}
		case "barrier":
			var b state.Intent
			for _, i := range intents {
				if i.Kind == "barrier" {
					b = i
				}
			}
			_, err := c.recoverBarrier(ctx, intents, b)
			assertFinalObservationError(t, err, tc.kind, tc.code)
			// Recovery of an existing barrier preserves its candidate receipt and never compensates across it.
			f.refs = nil
			f.polls = 0
			f.foreign = false
			if err := c.Recover(ctx); err != nil {
				t.Fatal(err)
			}
			stored, err := c.Store.Operation(t.Context(), op.ID)
			if err != nil || stored.State != "recovery_required" || stored.Public.Category().Code() != reason.VerifiedReleaseInspection {
				t.Errorf("barrier recovery=%s / %s err=%v, want recovery_required / VerifiedReleaseInspection", stored.State, stored.Public.Category().Code(), err)
			}
			lock, err := c.Store.Lock(t.Context())
			if err != nil || lock.OperationID != op.ID {
				t.Errorf("failed barrier released lock: %+v %v", lock, err)
			}
			got, err := c.Store.Applied(t.Context(), "web")
			if err != nil || got.ID != prev.ID {
				t.Errorf("unverified barrier published release ID %d, want prior ID %d; err=%v", got.ID, prev.ID, err)
			}
			if f.mutations != 0 {
				t.Errorf("barrier recovery compensated %d times", f.mutations)
			}
		}
		wantProbes := []string{}
		if tc.overlap {
			wantProbes = []string{"c-candidate"}
		}
		if mode == "unwind" && !tc.recovery && !tc.zero {
			wantProbes = append(wantProbes, "c-predecessor")
		}
		if mode != "unwind" && !tc.overlap {
			if tc.fault == "gone" || tc.fault == "spec" {
				if len(f.delivered) != 0 {
					t.Errorf("invalid receipt observation delivered tasks %v, want none", f.delivered)
				}
			} else {
				if len(f.delivered) == 0 {
					t.Error("final verification consumed no candidate listing")
				}
				for _, ids := range f.delivered {
					if !slices.Equal(ids, []string{"candidate"}) {
						t.Errorf("delivered final identities=%v, want [candidate]", ids)
					}
				}
			}
		}
		assertFinalObservationReads(t, f, tc.overlap, wantProbes)
	}
}

func TestReplicatedFinalVerificationUsesReceiptID(t *testing.T) {
	for _, tc := range []finalObservationCase{
		{name: "disappeared by ID", fault: "gone", kind: finalIdentityChanged, code: reason.RolloutServiceIdentityChanged, recovery: true},
		{name: "changed spec by ID", fault: "spec", kind: finalSpecChanged, code: reason.RolloutVerifiedServiceChanged, recovery: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exerciseFinalObservation(t, func() (context.Context, context.CancelFunc) {
					return context.WithTimeout(t.Context(), 2*time.Second)
				}, tc)
			})
		})
	}
}
func TestFinalVerificationRechecksHealthDuringDrain(t *testing.T) {
	for _, tc := range []finalObservationCase{
		{name: "lost health", fault: "health", overlap: true, kind: finalHealth, code: reason.RolloutFinalHealthFailed},
		{name: "failed listing", fault: "read", overlap: true, kind: finalDrain, code: reason.RolloutFinalDrainFailed},
		{name: "changed receipt identity", fault: "identity", overlap: true, kind: finalIdentityChanged, code: reason.RolloutServiceIdentityChanged, recovery: true},
		{name: "changed spec", fault: "spec", overlap: true, kind: finalSpecChanged, code: reason.RolloutVerifiedServiceChanged, recovery: true},
		{name: "missing completion", fault: "native", overlap: true, kind: finalUpdateIncomplete, code: reason.RolloutUpdateIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exerciseFinalObservation(t, func() (context.Context, context.CancelFunc) {
					return context.WithTimeout(t.Context(), 2*time.Second)
				}, tc)
			})
		})
	}
}

type finalInventoryFake struct {
	*finalObservationFake
	nodeReads []int
}

func (f *finalInventoryFake) Nodes(context.Context) ([]engine.Node, error) {
	f.nodeReads = append(f.nodeReads, f.polls)
	if f.fault == "nodes" && f.polls == 2 {
		return nil, errors.New("candidate node inventory unavailable")
	}
	return []engine.Node{readyNode("n1", "test", map[string]string{"kedgr.server": "test"})}, nil
}

func TestFinalVerificationClassifiesCurrentDrainEvidence(t *testing.T) {
	for _, tc := range []struct {
		fault     string
		kind      finalFailureKind
		code      reason.Code
		nodes     []int
		delivered [][]string
	}{
		{"read", finalDrain, reason.RolloutFinalDrainFailed, []int{1}, [][]string{{"candidate", "older"}}},
		{"nodes", finalHealth, reason.RolloutFinalHealthFailed, []int{1, 2}, [][]string{{"candidate", "older"}, {"candidate"}}},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, intents, d, _, _ := finalObservationFixture(t, finalObservationCase{fault: tc.fault, overlap: true}, false)
				e := &finalInventoryFake{finalObservationFake: f}
				c.Engine = e
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				err := c.verifyRollout(ctx, intents, d.prepared.Request.Manifest.Apps["web"])
				assertFinalObservationError(t, err, tc.kind, tc.code)
				if !slices.Equal(f.refs, []string{"svc", "svc-id", "svc-id"}) || !slices.Equal(f.listings, []string{"svc-id", "svc-id"}) {
					t.Errorf("inspection refs=%v listings=%v, want [svc svc-id svc-id] / [svc-id svc-id]", f.refs, f.listings)
				}
				if !slices.Equal(e.nodeReads, tc.nodes) || !slices.Equal(f.probes, []string{"c-candidate"}) {
					t.Errorf("node polls=%v health probes=%v, want %v / [c-candidate]", e.nodeReads, f.probes, tc.nodes)
				}
				if !slices.EqualFunc(f.delivered, tc.delivered, slices.Equal[[]string]) {
					t.Errorf("delivered=%v, want %v", f.delivered, tc.delivered)
				}
			})
		})
	}
}
func TestFinalGlobalVerificationRejectsPause(t *testing.T) {
	for _, status := range []string{"paused", "rollback_paused"} {
		t.Run(status, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exerciseFinalObservation(t, func() (context.Context, context.CancelFunc) {
					return context.WithTimeout(t.Context(), 2*time.Second)
				}, finalObservationCase{global: true, status: status, kind: finalUpdateIncomplete, code: reason.RolloutUpdateIncomplete})
			})
		})
	}
}
func TestFinalVerificationRetainsForwardReplacement(t *testing.T) {
	for _, tc := range []finalObservationCase{
		{name: "global", global: true, status: "rollback_completed", kind: finalUpdateIncomplete, code: reason.RolloutUpdateIncomplete},
		{name: "from zero", zero: true, status: "rollback_completed", kind: finalUpdateIncomplete, code: reason.RolloutUpdateIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exerciseFinalObservation(t, func() (context.Context, context.CancelFunc) {
					return context.WithTimeout(t.Context(), 2*time.Second)
				}, tc)
			})
		})
	}
}

type predecessorObservationFake struct {
	*runtimeConvergeFake
	refs           []string
	inspectFailure bool
	mutations      int
}

func (f *predecessorObservationFake) InspectService(ctx context.Context, ref string) (engine.ServiceSnapshot, error) {
	f.refs = append(f.refs, ref)
	if f.inspectFailure && ref == "svc-1" {
		return engine.ServiceSnapshot{}, errors.New("ID inspection unavailable")
	}
	return f.runtimeConvergeFake.InspectService(ctx, ref)
}
func (f *predecessorObservationFake) UpdateService(ctx context.Context, id string, v uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	f.mutations++
	return f.runtimeConvergeFake.UpdateService(ctx, id, v, spec, auth)
}
func (f *predecessorObservationFake) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	f.mutations++
	return f.runtimeConvergeFake.CreateService(ctx, spec, auth)
}
func (f *predecessorObservationFake) DeleteService(ctx context.Context, id string) error {
	f.mutations++
	return f.runtimeConvergeFake.DeleteService(ctx, id)
}

func TestPredecessorObservationRejectsMixedTasks(t *testing.T) {
	for _, tc := range []struct {
		name           string
		category, step reason.Code
		explanation    string
		listed         bool
	}{
		{"wrong image", reason.PriorServiceHealthUnverified, reason.DeployPriorHealth, "deploy failed before the rollout: previous service health", true},
		{"active older image", reason.PriorServiceHealthUnverified, reason.DeployPriorHealth, "deploy failed before the rollout: previous service health", true},
		{"malformed image", reason.PriorImageIdentityUnavailable, reason.DeployPriorImage, "deploy failed before the rollout: previous image identity", false},
		{"unpinned image", reason.PriorImageNotPinned, reason.DeployPriorPin, "deploy failed before the rollout: previous image pin", false},
		{"paused", reason.PriorServiceHealthUnverified, reason.DeployPriorHealth, "deploy failed before the rollout: previous service health", true},
		{"rollback paused", reason.PriorServiceHealthUnverified, reason.DeployPriorHealth, "deploy failed before the rollout: previous service health", true},
		{"inspection failure", reason.PriorServiceHealthUnverified, reason.DeployPriorHealth, "deploy failed before the rollout: previous service health", false},
		{"credentials", reason.PriorImageCredentialUnavailable, reason.DeployPriorCredentials, "deploy failed before the rollout: previous image credentials", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := openDurableStore(t)
				m := runtimeManifest(false)
				b := state.Binding{App: "web", Role: "web", Name: "svc", ServiceID: "svc-1", Unit: 1}
				prior := m
				if tc.name == "credentials" {
					prior.Registries = map[string]manifest.Registry{"docker.io": {Username: "robot", PasswordSecret: "MISSING"}}
				}
				seedRuntimeRelease(t, s, prior, "web", []state.Binding{b})
				op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "preflight", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				spec := unlabelledReplicatedSpec("svc", 1)
				if tc.name == "malformed image" {
					spec = json.RawMessage(strings.ReplaceAll(string(spec), "example/web@"+digestOfLetter("a"), "bad image"))
				}
				if tc.name == "unpinned image" {
					spec = json.RawMessage(strings.ReplaceAll(string(spec), "example/web@"+digestOfLetter("a"), "example/web:tag"))
				}
				f := &predecessorObservationFake{runtimeConvergeFake: newRuntimeConvergeFake("svc-1", "svc", spec), inspectFailure: tc.name == "inspection failure"}
				task := convergeTask("predecessor", "svc-1", "", "running", "running", 1, "n1")
				task.Image = "example/web@" + digestOfLetter("a")
				if tc.name == "wrong image" {
					task.Image = "example/web@" + digestOfLetter("b")
				}
				f.tasks = []engine.ServiceTask{task}
				f.health["c-predecessor"] = "healthy"
				if tc.name == "active older image" {
					other := convergeTask("older", "svc-1", "old", "shutdown", "running", 1, "n1")
					other.Image = "example/web@" + digestOfLetter("b")
					f.tasks = append(f.tasks, other)
				}
				if tc.name == "paused" {
					f.updateStatus = engine.UpdateStatus{State: "paused"}
				}
				if tc.name == "rollback paused" {
					f.updateStatus = engine.UpdateStatus{State: "rollback_paused"}
				}
				c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
				d := &deployRun{opID: op.ID, prepared: preparedPlan{Request: Request{DeployRequest: api.DeployRequest{App: "web", Manifest: m}}, Image: "example/web@" + digestOfLetter("b"), NetworkID: "net"}}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				allowed := c.planRoleWork(ctx, d, engine.Image{}, map[unitKey]state.Binding{{role: "web", unit: 1}: b}, 0, "web", 1)
				if allowed || d.outcome.State != "failed" || d.outcome.Public.Category().Code() != tc.category || d.outcome.Public.Reason().Code() != tc.step || d.outcome.Public.Reason().Text() != tc.explanation {
					t.Errorf("predecessor preflight allowed=%v state=%s category=%s step=%s explanation=%q, want failed / %s / %s / %q", allowed, d.outcome.State, d.outcome.Public.Category().Code(), d.outcome.Public.Reason().Code(), d.outcome.Public.Reason().Text(), tc.category, tc.step, tc.explanation)
				}
				if ctx.Err() != nil {
					t.Errorf("preflight waited for deadline: %v", ctx.Err())
				}
				if f.mutations != 0 {
					t.Errorf("preflight mutation attempts = %d, want 0", f.mutations)
				}
				if len(d.work) != 0 {
					t.Errorf("refused predecessor scheduled %d rollout units, want 0", len(d.work))
				}
				journal, err := s.Intents(t.Context(), op.ID)
				if err != nil || len(journal) != 0 {
					t.Errorf("preflight wrote rollout/barrier intents: count=%d err=%v", len(journal), err)
				}
				if len(f.refs) == 0 || f.refs[0] != "svc" {
					t.Errorf("preflight refs=%v, want initial svc", f.refs)
				}
				if tc.name == "inspection failure" && (len(f.refs) < 2 || f.refs[1] != "svc-1") {
					t.Errorf("preflight refs=%v, want fresh receipt svc-1", f.refs)
				}
				if !allowed {
					if err := c.finish(t.Context(), op, d.outcome, target{}); err != nil {
						t.Fatal(err)
					}
					stored, err := s.Operation(t.Context(), op.ID)
					if err != nil || stored.Public.Category().Code() != tc.category {
						t.Errorf("stored preflight=%+v err=%v", stored, err)
					}
					if _, err := s.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
						t.Errorf("pre-write refusal retained lock: %v", err)
					}
				}
				wantListed := []string{"predecessor"}
				if tc.name == "active older image" {
					wantListed = []string{"predecessor", "older"}
				}
				if tc.listed {
					if len(f.listingIDs) == 0 {
						t.Error("preflight did not consume predecessor listing")
					}
					for _, ids := range f.listingIDs {
						if !slices.Equal(ids, wantListed) {
							t.Errorf("preflight listing=%v, want %v", ids, wantListed)
						}
					}
				} else if len(f.listingIDs) != 0 {
					t.Errorf("refusal consumed listings %v", f.listingIDs)
				}
				wantProbes := []string{}
				if tc.name == "active older image" || tc.name == "credentials" {
					wantProbes = []string{"c-predecessor"}
				}
				probes := slices.Clone(f.healthReads)
				slices.Sort(probes)
				probes = slices.Compact(probes)
				if !slices.Equal(probes, wantProbes) {
					t.Errorf("preflight probes=%v, want %v", probes, wantProbes)
				}
			})
		})
	}
}

func TestOldReceiptRecoversThroughConverge(t *testing.T) {
	for _, name := range []string{"original receipt", "resumed update", "zero predecessor rollback", "interrupted count scale"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := finalObservationCase{}
				if name == "zero predecessor rollback" {
					tc.zero = true
					tc.status = "rollback_completed"
				}
				if name == "interrupted count scale" {
					s := openDurableStore(t)
					m := runtimeManifest(false)
					binding := state.Binding{App: "web", Role: "web", Name: "svc", ServiceID: "svc-1", Unit: 1}
					prior := seedRuntimeRelease(t, s, m, "web", []state.Binding{binding})
					op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "interrupted-count", ActorID: "admin", Kind: "scale", App: "web", PublicRequest: json.RawMessage(`{}`)})
					if err != nil {
						t.Fatal(err)
					}
					beforeSpec := labelledReplicatedSpec("svc", prior.ID, 1)
					two := 2
					desired, _, err := runtimeSpec(beforeSpec, binding, "demo", "test", op.ID, "scale", &two, 0)
					if err != nil {
						t.Fatal(err)
					}
					i := state.Intent{Ordinal: 0, Kind: "update", Role: "web", Name: "svc", ServiceID: "svc-1", Generation: op.ID, Before: beforeSpec, Desired: desired}
					if err := s.RecordIntent(t.Context(), op.ID, i); err != nil {
						t.Fatal(err)
					}
					if err := s.MarkStep(t.Context(), op.ID, 0, "issued", json.RawMessage(`{}`)); err != nil {
						t.Fatal(err)
					}
					if err := s.PutDiagnostics(t.Context(), op.ID, []json.RawMessage{json.RawMessage(`{"kind":"task","name":"svc","role":"web","state":"failed","exit_code":1,"captured":"2026-12-22T00:00:00Z"}`)}); err != nil {
						t.Fatal(err)
					}
					f := newRuntimeConvergeFake("svc-1", "svc", desired)
					f.tasks = []engine.ServiceTask{convergeTask("retained", "svc-1", prior.ID, "running", "running", 1, "n1"), convergeTask("retired-added", "svc-1", prior.ID, "shutdown", "shutdown", 2, "n1")}
					for n := range f.tasks {
						f.tasks[n].Image = "example/web@" + digestOfLetter("a")
					}
					f.health["c-retained"] = "healthy"
					c := &Controller{Store: s, Engine: f, Hosts: hostOf(f), Environment: "test"}
					before, err := s.Applied(t.Context(), "web")
					if err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					if err := c.Recover(ctx); err != nil {
						t.Fatal(err)
					}
					stored, err := c.Store.Operation(t.Context(), op.ID)
					if err != nil || stored.State != "interrupted" || stored.Public.Category().Code() != reason.OperationInterruptedCleaned {
						t.Errorf("old count recovery=%s / %s err=%v", stored.State, stored.Public.Category().Code(), err)
					}
					after, err := c.Store.Applied(t.Context(), "web")
					if err != nil || after.ID != before.ID {
						t.Errorf("count recovery changed release: %+v %v", after, err)
					}
					if _, err := c.Store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
						t.Errorf("settled count recovery lock=%v", err)
					}
					assertRestoreReads(t, f, []string{"retained", "retired-added"}, []string{"c-retained"})
					if f.writes != 1 || !sameSpec(f.spec, beforeSpec) {
						t.Errorf("count recovery restore writes=%d spec restored=%v", f.writes, sameSpec(f.spec, beforeSpec))
					}
					return
				}
				c, f, intents, _, op, prev := finalObservationFixture(t, tc, true)
				if name == "resumed update" {
					f.live.UpdateStatus, f.live.PreviousSpec = engine.UpdateStatus{}, f.live.Spec
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				if name == "zero predecessor rollback" {
					var b state.Intent
					for _, i := range intents {
						if i.Kind == "barrier" {
							b = i
						}
					}
					_, err := c.recoverBarrier(ctx, intents, b)
					assertFinalObservationError(t, err, finalUpdateIncomplete, reason.RolloutUpdateIncomplete)
					f.refs = nil
					f.polls = 0
				}
				if err := c.Recover(ctx); err != nil {
					t.Fatal(err)
				}
				got, err := c.Store.Operation(t.Context(), op.ID)
				if err != nil {
					t.Fatal(err)
				}
				applied, err := c.Store.Applied(t.Context(), "web")
				if err != nil {
					t.Fatal(err)
				}
				lock, lockErr := c.Store.Lock(t.Context())
				if name == "zero predecessor rollback" {
					if got.State != "recovery_required" || got.Public.Category().Code() != reason.VerifiedReleaseInspection || applied.ID != prev.ID || lockErr != nil || lock.OperationID != op.ID {
						t.Errorf("old zero receipt recovery state=%s category=%s applied=%d lock=%+v err=%v, want recovery_required / VerifiedReleaseInspection / prior release / retained lock", got.State, got.Public.Category().Code(), applied.ID, lock, lockErr)
					}
				} else {
					if got.State != "failed" || got.Public.Category().Code() != reason.PostDeployCompletionInterrupted || applied.Digest != digestOfLetter("b") || !errors.Is(lockErr, sql.ErrNoRows) {
						t.Errorf("old receipt recovery=%s / %s release=%s lock=%v", got.State, got.Public.Category().Code(), applied.Digest, lockErr)
					}
				}
				settings, exists, err := c.Store.Settings(t.Context())
				if err != nil || exists != (name != "zero predecessor rollback") || (exists && (settings.OperationID != op.ID || settings.Commit != "candidate-settings")) {
					t.Errorf("old receipt settings: exists=%v operation=%s commit=%s err=%v", exists, settings.OperationID, settings.Commit, err)
				}
				protected, err := c.Store.Protected(t.Context())
				if err != nil || protected != (name != "zero predecessor rollback") {
					t.Errorf("old receipt protection=%v err=%v, want preserved candidate protection only after successful verification", protected, err)
				}
				if f.mutations != 0 {
					t.Errorf("barrier recovery mutated service %d times", f.mutations)
				}
				wantProbes := []string{}
				if name != "zero predecessor rollback" {
					wantProbes = []string{"c-candidate"}
				}
				assertFinalObservationReads(t, f, false, wantProbes)
			})
		})
	}
}
