package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

const (
	wantRoleModeSwitch = "a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again"
	wantBoundService   = "bound service unavailable"
	wantAdoptRoleMode  = "the service to adopt runs a fixed replica count; set replicas in place of every_server to adopt it"
)

// roleModeEngine extends everyServerRoleEngine with call counters, pull/missing-image control,
// and custom inspect/name-error injection for Slice 3 invariant tests.
type roleModeEngine struct {
	*everyServerRoleEngine
	mu2          sync.Mutex
	inspects     int
	creates      int
	updates      int
	deletes      int
	pulls        int
	oneOffs      int
	missingImgs  map[string]bool
	inspectErrs  map[string]error
	nameAliasID  map[string]string // optional override: lookup name returns service with this ID instead
	specOverride map[string]json.RawMessage
}

func (e *roleModeEngine) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	e.mu2.Lock()
	e.creates++
	e.mu2.Unlock()
	return e.everyServerRoleEngine.CreateService(ctx, spec, auth)
}

func (e *roleModeEngine) UpdateService(ctx context.Context, id string, version uint64, spec json.RawMessage, auth *engine.RegistryAuth) error {
	e.mu2.Lock()
	e.updates++
	e.mu2.Unlock()
	return e.everyServerRoleEngine.UpdateService(ctx, id, version, spec, auth)
}

func (e *roleModeEngine) DeleteService(ctx context.Context, id string) error {
	e.mu2.Lock()
	e.deletes++
	e.mu2.Unlock()
	return e.everyServerRoleEngine.DeleteService(ctx, id)
}

func (e *roleModeEngine) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	e.mu2.Lock()
	missing := e.missingImgs[ref]
	e.mu2.Unlock()
	if missing {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return e.everyServerRoleEngine.InspectImage(ctx, ref)
}

func (e *roleModeEngine) PullImage(ctx context.Context, ref string, auth *engine.RegistryAuth) error {
	e.mu2.Lock()
	e.pulls++
	e.mu2.Unlock()
	return e.everyServerRoleEngine.PullImage(ctx, ref, auth)
}

func (e *roleModeEngine) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	e.mu2.Lock()
	e.oneOffs++
	e.mu2.Unlock()
	return e.everyServerRoleEngine.CreateContainer(ctx, name, spec)
}

func (e *roleModeEngine) inspectCount() int {
	e.mu2.Lock()
	defer e.mu2.Unlock()
	return e.inspects
}

func (e *roleModeEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	e.mu2.Lock()
	e.inspects++
	errOverride, hasErr := e.inspectErrs[name]
	overrideID, hasOverride := e.nameAliasID[name]
	overrideSpec, hasSpec := e.specOverride[name]
	e.mu2.Unlock()
	if hasErr {
		return engine.ServiceSnapshot{}, errOverride
	}
	snap, err := e.everyServerRoleEngine.InspectService(ctx, name)
	if err == nil && hasOverride {
		snap.ID = overrideID
	}
	if err == nil && hasSpec {
		snap.Spec = append(json.RawMessage(nil), overrideSpec...)
	}
	return snap, err
}

func (e *roleModeEngine) DaemonLogDriver(context.Context) (string, error) { return "json-file", nil }

type roleModeCounts struct {
	creates, updates, deletes, pulls, oneOffs, reservations int
}

type roleModeFixture struct {
	*everyServerFixture
	dir          string
	eng          *roleModeEngine
	bound        *boundFake
	reservations int
}

const (
	roleModeNode1 = "node111111111111111111111"
	roleModeNode2 = "node222222222222222222222"
)

func roleModeNodes() []engine.Node {
	return []engine.Node{
		{ID: roleModeNode1, State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "a", "tier": "api", "zone": "eu"}},
		{ID: roleModeNode2, State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "b", "tier": "api", "zone": "eu"}},
	}
}

func newRoleModeFixture(t *testing.T) *roleModeFixture {
	t.Helper()
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	bound := &boundFake{}
	calls := &callLog{}
	docker := &loggedEngine{updatableFake: updatableFake{bound}, calls: calls}
	nodes := roleModeNodes()
	base := &everyServerRoleEngine{loggedEngine: docker, nodes: nodes}
	eng := &roleModeEngine{
		everyServerRoleEngine: base,
		missingImgs:           map[string]bool{},
		inspectErrs:           map[string]error{},
		nameAliasID:           map[string]string{},
		specOverride:          map[string]json.RawMessage{},
	}
	rf := &roleModeFixture{
		dir:   dir,
		eng:   eng,
		bound: bound,
	}
	ctrl := &Controller{
		Engine:      eng,
		Hosts:       everyServerHosts{host: eng, nodes: nodes},
		Store:       s,
		Project:     ingressID.Project,
		Environment: ingressEnv,
		rolloutHold: zeroTestRolloutHold(),
		Reserve: func(_ context.Context, claims []state.Claim) ([]state.Claim, error) {
			rf.reservations++
			return claims, nil
		},
	}
	rf.everyServerFixture = &everyServerFixture{t: t, store: s, ctrl: ctrl}
	return rf
}

func (f *roleModeFixture) counts() roleModeCounts {
	f.eng.mu2.Lock()
	defer f.eng.mu2.Unlock()
	return roleModeCounts{
		creates:      f.eng.creates,
		updates:      f.eng.updates,
		deletes:      f.eng.deletes,
		pulls:        f.eng.pulls,
		oneOffs:      f.eng.oneOffs,
		reservations: f.reservations,
	}
}

type roleModeSnapshot struct {
	counts   roleModeCounts
	services map[string]engine.ServiceSnapshot
	bindings []state.Binding
	applied  state.Release
	acquired map[string][]state.AcquiredImage
}

func (f *roleModeFixture) snapshot(t *testing.T, app string) roleModeSnapshot {
	t.Helper()
	ctx := context.Background()
	snap := roleModeSnapshot{
		counts:   f.counts(),
		services: map[string]engine.ServiceSnapshot{},
		acquired: map[string][]state.AcquiredImage{},
	}
	f.bound.mu.Lock()
	for _, s := range f.bound.services {
		cp := s
		cp.Spec = append(json.RawMessage(nil), s.Spec...)
		snap.services[s.ID] = cp
	}
	f.bound.mu.Unlock()
	b, err := f.store.Bindings(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	snap.bindings = b
	rel, err := f.store.Applied(ctx, app)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	snap.applied = rel
	for _, nodeID := range []string{roleModeNode1, roleModeNode2} {
		imgs, err := f.store.AcquiredImages(ctx, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		snap.acquired[nodeID] = imgs
	}
	return snap
}

func (f *roleModeFixture) assertUnchanged(t *testing.T, app, opID string, before roleModeSnapshot) {
	t.Helper()
	ctx := context.Background()
	after := f.snapshot(t, app)
	if after.counts != before.counts {
		t.Errorf("side-effect counts changed: before=%+v after=%+v", before.counts, after.counts)
	}
	if len(after.services) != len(before.services) {
		t.Errorf("service count changed: before=%d after=%d", len(before.services), len(after.services))
	}
	for id, bs := range before.services {
		as, ok := after.services[id]
		if !ok || as.ID != bs.ID || !bytes.Equal(as.Spec, bs.Spec) {
			t.Errorf("service %s changed:\nbefore: %s\nafter:  %s", id, bs.Spec, as.Spec)
		}
	}
	if !slices.Equal(after.bindings, before.bindings) {
		t.Errorf("bindings changed: before=%+v after=%+v", before.bindings, after.bindings)
	}
	if after.applied.ID != before.applied.ID || after.applied.Digest != before.applied.Digest || !bytes.Equal(after.applied.Manifest, before.applied.Manifest) {
		t.Errorf("applied release changed: before=%+v after=%+v", before.applied, after.applied)
	}
	for nodeID, bi := range before.acquired {
		if !slices.Equal(after.acquired[nodeID], bi) {
			t.Errorf("acquired images on %s changed: before=%+v after=%+v", nodeID, bi, after.acquired[nodeID])
		}
	}
	if opID != "" {
		intents, err := f.store.Intents(ctx, opID)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range intents {
			if in.Kind == "create" || in.Kind == "update" || in.Kind == "remove" || in.Kind == connectorRemoveKind {
				t.Errorf("unexpected journal intent recorded: %+v", in)
			}
		}
	}
	if active, err := f.store.Active(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("lock still held: active=%+v err=%v", active, err)
	}
}

func roleModeManifest(t *testing.T, webGlobal, workerGlobal bool, withMigrations bool) manifest.Manifest {
	t.Helper()
	roleJSON := func(cmd string, global bool) string {
		if global {
			return `{"command":["` + cmd + `"],"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}}`
		}
		return `{"command":["` + cmd + `"],"replicas":1,"placement":{"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}}`
	}
	mig := ""
	if withMigrations {
		mig = `,"migrations":{"version":["version"],"apply":["apply"],"revert":["migrate","down","{target}"]}`
	}
	raw := `{"project":"demo","network":"overlay",` +
		`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
		`"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api",` +
		`"hooks":{"pre_deploy":[{"run":["pre"]}]},` +
		`"roles":{"web":` + roleJSON("serve", webGlobal) + `,"worker":` + roleJSON("work", workerGlobal) + `}` + mig + `}}}`
	m, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatalf("decode roleModeManifest: %v", err)
	}
	return *m
}

func TestDeployRefusesARoleModeSwitch(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if !PublicMessage(wantRoleModeSwitch) {
		t.Errorf("PublicMessage(%q) = false, want true", wantRoleModeSwitch)
	}

	for _, tc := range []struct {
		name        string
		startGlobal bool
		nextGlobal  bool
	}{
		{"replicated to every_server", false, true},
		{"every_server to replicated", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoleModeFixture(t)
			m1 := roleModeManifest(t, tc.startGlobal, false, false)
			if op := f.deploy("dep-1", "api", img1, m1); op.State != "succeeded" {
				t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
			}
			// A redeploy keeping each role's mode must still plan without error.
			if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: m1, DryRun: true}}); err != nil {
				t.Fatalf("same-mode redeploy Plan err = %v, want nil", err)
			}

			m2 := roleModeManifest(t, tc.nextGlobal, false, false)
			before := f.snapshot(t, "api")

			_, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: m2, DryRun: true}})
			if r, ok := reason.From(err); !ok || r.Code() != reason.RoleModeSwitch || r.Text() != wantRoleModeSwitch {
				t.Fatalf("Plan err = %v (reason %+v, %v), want RoleModeSwitch %q", err, r, ok, wantRoleModeSwitch)
			}
			f.assertUnchanged(t, "api", "", before)

			op := f.deploy("dep-switch", "api", img2, m2)
			if op.State != "failed" || op.Err != wantRoleModeSwitch || op.Public.Category().Code() != reason.RoleModeSwitch || op.Public.Reason().Code() != reason.RoleModeSwitch {
				t.Fatalf("deploy state=%s err=%q public=(%q,%q), want failed %q (RoleModeSwitch)", op.State, op.Err, op.Public.Category().Code(), op.Public.Reason().Code(), wantRoleModeSwitch)
			}
			f.assertUnchanged(t, "api", op.ID, before)
		})
	}
}

func TestRollbackRefusesARoleModeSwitch(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	f := newRoleModeFixture(t)
	m1 := roleModeManifest(t, false, false, false)
	m2 := roleModeManifest(t, true, false, false)

	// Seed release 1 (replicated) in history, then deploy release 2 (global web, replicated worker) live.
	raw1, err := json.Marshal(m1)
	if err != nil {
		t.Fatal(err)
	}
	seedOp, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-r1", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: img1, Manifest: raw1}}); err != nil {
		t.Fatal(err)
	}
	if op := f.deploy("dep-r2", "api", img2, m2); op.State != "succeeded" {
		t.Fatalf("deploy r2 state=%s err=%q", op.State, op.Err)
	}
	orderSeedTimes(t, f.dir, "seed-r1", "dep-r2")

	history, err := f.store.History(ctx, "api")
	if err != nil || len(history) != 2 {
		t.Fatalf("History(api) = %d, %v", len(history), err)
	}
	r1 := history[1]
	before := f.snapshot(t, "api")

	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api", TargetRelease: r1.ID, DryRun: true}}
	if _, err := f.ctrl.Plan(ctx, admin, req); err == nil || err.Error() != wantRoleModeSwitch {
		t.Fatalf("Plan rollback err = %v, want %q", err, wantRoleModeSwitch)
	}
	f.assertUnchanged(t, "api", "", before)

	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rb-switch", Kind: "rollback", App: "api", TargetRelease: r1.ID}})
	if op.State != "failed" || op.Err != wantRoleModeSwitch {
		t.Fatalf("rollback state=%s err=%q, want failed %q", op.State, op.Err, wantRoleModeSwitch)
	}
	f.assertUnchanged(t, "api", op.ID, before)
}

func TestSchemaRevertRefusesARoleModeSwitch(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	f := newRoleModeFixture(t)
	m1 := roleModeManifest(t, false, false, true)
	m2 := roleModeManifest(t, true, false, true)

	// Deploy m2 first so live services (global web, replicated worker) exist with real specs and bindings.
	if op := f.deploy("dep-live", "api", img2, m2); op.State != "succeeded" {
		t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
	}
	bindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}

	// Now build a clean store with release 1 (replicated) and release 2 (global, applied, with migration source).
	dir2 := t.TempDir()
	s2 := openStoreAt(t, dir2)
	f.store = s2
	f.ctrl.Store = s2
	f.dir = dir2

	raw1, err := json.Marshal(m1)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := json.Marshal(m2)
	if err != nil {
		t.Fatal(err)
	}
	op1, _, err := s2.Admit(ctx, state.Admission{RequestID: "r1", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Finish(ctx, op1.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: img1, Manifest: raw1, Bindings: bindings}}); err != nil {
		t.Fatal(err)
	}
	op2, _, err := s2.Admit(ctx, state.Admission{RequestID: "r2", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	source, err := json.Marshal(map[string]any{"manifest": m2, "image": img2})
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.RecordIntent(ctx, op2.ID, state.Intent{Ordinal: 9000, Kind: "schema_source", Desired: source}); err != nil {
		t.Fatal(err)
	}
	if err := s2.Finish(ctx, op2.ID, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: &state.Release{App: "api", Digest: img2, Manifest: raw2, Bindings: bindings}}); err != nil {
		t.Fatal(err)
	}
	orderSeedTimes(t, dir2, "r1", "r2")

	// The migration image is not held locally; any attempt to pull it would fail the invariant.
	f.eng.mu2.Lock()
	f.eng.missingImgs[img2] = true
	f.eng.mu2.Unlock()

	before := f.snapshot(t, "api")

	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api", RevertSchema: true, DryRun: true}}); err == nil || err.Error() != wantRoleModeSwitch {
		t.Fatalf("Plan revert-schema err = %v, want %q", err, wantRoleModeSwitch)
	}
	f.assertUnchanged(t, "api", "", before)

	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "revert-switch", Kind: "rollback", App: "api", RevertSchema: true}})
	if op.State != "failed" || op.Err != wantRoleModeSwitch {
		t.Fatalf("revert-schema state=%s err=%q, want failed %q", op.State, op.Err, wantRoleModeSwitch)
	}
	f.assertUnchanged(t, "api", op.ID, before)
}

func TestBoundServiceFailureIsPublic(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if !PublicMessage(wantBoundService) {
		t.Errorf("PublicMessage(%q) = false, want true", wantBoundService)
	}

	setup := func(t *testing.T) (*roleModeFixture, manifest.Manifest, state.Binding) {
		t.Helper()
		f := newRoleModeFixture(t)
		m := roleModeManifest(t, false, false, false)
		if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
			t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
		}
		bindings, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range bindings {
			if b.Role == "web" {
				return f, m, b
			}
		}
		t.Fatal("missing web binding")
		return nil, manifest.Manifest{}, state.Binding{}
	}

	t.Run("404 by name, bound ID still exists", func(t *testing.T) {
		f, m, webBinding := setup(t)
		f.eng.mu2.Lock()
		f.eng.inspectErrs[webBinding.Name] = &engine.StatusError{Code: 404}
		f.eng.mu2.Unlock()
		before := f.snapshot(t, "api")

		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: m, DryRun: true}}); err == nil {
			t.Fatalf("Plan succeeded, want %q", wantBoundService)
		} else if r, ok := reason.From(err); !ok || r.Code() != reason.BoundServiceUnavailable || r.Text() != wantBoundService {
			t.Fatalf("Plan err = %v (reason %+v, %v), want BoundServiceUnavailable %q", err, r, ok, wantBoundService)
		}
		f.assertUnchanged(t, "api", "", before)

		op := f.deploy("dep-2", "api", img2, m)
		if op.State != "failed" || op.Err != wantBoundService || op.Public.Category().Code() != reason.BoundServiceUnavailable || op.Public.Reason().Code() != reason.DeployPlan {
			t.Fatalf("deploy state=%s err=%q public=(%q,%q), want failed %q (BoundServiceUnavailable, DeployPlan)", op.State, op.Err, op.Public.Category().Code(), op.Public.Reason().Code(), wantBoundService)
		}
		f.assertUnchanged(t, "api", op.ID, before)
	})

	t.Run("404 by name, non-404 error by ID", func(t *testing.T) {
		f, m, webBinding := setup(t)
		f.eng.mu2.Lock()
		f.eng.inspectErrs[webBinding.Name] = &engine.StatusError{Code: 404}
		f.eng.inspectErrs[webBinding.ServiceID] = &engine.StatusError{Code: 500}
		f.eng.mu2.Unlock()
		before := f.snapshot(t, "api")

		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: m, DryRun: true}}); err == nil {
			t.Fatalf("Plan succeeded, want %q", wantBoundService)
		} else if r, ok := reason.From(err); !ok || r.Code() != reason.BoundServiceUnavailable || r.Text() != wantBoundService {
			t.Fatalf("Plan err = %v (reason %+v, %v), want BoundServiceUnavailable %q", err, r, ok, wantBoundService)
		}
		f.assertUnchanged(t, "api", "", before)

		op := f.deploy("dep-2", "api", img2, m)
		if op.State != "failed" || op.Err != wantBoundService || op.Public.Category().Code() != reason.BoundServiceUnavailable || op.Public.Reason().Code() != reason.DeployPlan {
			t.Fatalf("deploy state=%s err=%q public=(%q,%q), want failed %q (BoundServiceUnavailable, DeployPlan)", op.State, op.Err, op.Public.Category().Code(), op.Public.Reason().Code(), wantBoundService)
		}
		f.assertUnchanged(t, "api", op.ID, before)
	})

	t.Run("name resolves to another ID", func(t *testing.T) {
		f, m, webBinding := setup(t)
		f.eng.mu2.Lock()
		f.eng.nameAliasID[webBinding.Name] = "other-service-id"
		f.eng.mu2.Unlock()
		before := f.snapshot(t, "api")

		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: m, DryRun: true}}); err == nil {
			t.Fatalf("Plan succeeded, want %q", wantBoundService)
		} else if r, ok := reason.From(err); !ok || r.Code() != reason.BoundServiceUnavailable || r.Text() != wantBoundService {
			t.Fatalf("Plan err = %v (reason %+v, %v), want BoundServiceUnavailable %q", err, r, ok, wantBoundService)
		}
		f.assertUnchanged(t, "api", "", before)

		op := f.deploy("dep-2", "api", img2, m)
		if op.State != "failed" || op.Err != wantBoundService || op.Public.Category().Code() != reason.BoundServiceUnavailable || op.Public.Reason().Code() != reason.DeployPlan {
			t.Fatalf("deploy state=%s err=%q public=(%q,%q), want failed %q (BoundServiceUnavailable, DeployPlan)", op.State, op.Err, op.Public.Category().Code(), op.Public.Reason().Code(), wantBoundService)
		}
		f.assertUnchanged(t, "api", op.ID, before)
	})

	t.Run("404 by name and ID recreates in new mode", func(t *testing.T) {
		f, _, webBinding := setup(t)
		// Remove web's live service completely so both name and ID return 404.
		if err := f.bound.DeleteService(ctx, webBinding.ServiceID); err != nil {
			t.Fatal(err)
		}
		mGlobal := roleModeManifest(t, true, false, false)

		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: mGlobal, DryRun: true}}); err != nil {
			t.Fatalf("Plan after service gone: %v", err)
		}
		op := f.deploy("dep-recreate", "api", img2, mGlobal)
		if op.State != "succeeded" {
			t.Fatalf("deploy recreate state=%s err=%q", op.State, op.Err)
		}
		live, err := f.eng.InspectService(ctx, webBinding.Name)
		if err != nil {
			t.Fatalf("InspectService recreated web: %v", err)
		}
		if !isGlobalSpec(live.Spec) {
			t.Fatalf("recreated web service is not global: %s", live.Spec)
		}
	})
}

func TestBoundServiceRejectsUnknownMode(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	for _, tc := range []struct {
		name        string
		everyServer bool
	}{
		{"replicated request", false},
		{"every_server request", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoleModeFixture(t)
			m1 := roleModeManifest(t, false, false, false)
			if op := f.deploy("dep-1", "api", img1, m1); op.State != "succeeded" {
				t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
			}
			bindings, err := f.store.Bindings(ctx, "api")
			if err != nil {
				t.Fatal(err)
			}
			var webBinding state.Binding
			for _, b := range bindings {
				if b.Role == "web" {
					webBinding = b
				}
			}
			if webBinding.Name == "" {
				t.Fatal("missing web binding")
			}

			// Live inspect succeeds with the matching ID, but Mode is empty (neither Global nor Replicated).
			f.eng.mu2.Lock()
			f.eng.specOverride[webBinding.Name] = json.RawMessage(`{"Name":"` + webBinding.Name + `","Mode":{}}`)
			f.eng.missingImgs[img2] = true
			f.eng.mu2.Unlock()

			m2 := roleModeManifest(t, tc.everyServer, false, false)
			before := f.snapshot(t, "api")

			if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: m2, DryRun: true}}); err == nil || err.Error() != wantBoundService {
				t.Fatalf("Plan err = %v, want %q", err, wantBoundService)
			}
			f.assertUnchanged(t, "api", "", before)

			op := f.deploy("dep-unknown-mode", "api", img2, m2)
			if op.State != "failed" || op.Err != wantBoundService {
				t.Fatalf("deploy state=%s err=%q, want failed %q", op.State, op.Err, wantBoundService)
			}
			f.assertUnchanged(t, "api", op.ID, before)
		})
	}
}

func TestAdoptionModeRefusals(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if !PublicMessage(wantAdoptRoleMode) {
		t.Errorf("PublicMessage(%q) = false, want true", wantAdoptRoleMode)
	}

	adoptManifest := func(t *testing.T, global bool) manifest.Manifest {
		t.Helper()
		role := `{"service":"existing","replicas":2,"health":{"test":["CMD","true"]}}`
		if global {
			role = `{"service":"existing","placement":{"every_server":true},"health":{"test":["CMD","true"]}}`
		}
		raw := `{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":` + role + `}}}}`
		m, err := manifest.DecodeJSON([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return *m
	}

	replicatedSpec := json.RawMessage(`{"Name":"existing","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"` + img + `","Healthcheck":{"Test":["CMD","true"]}},"Networks":[{"Target":"net"}]}}`)
	replicatedUnpinnedSpec := json.RawMessage(`{"Name":"existing","Mode":{"Replicated":{"Replicas":2}},"TaskTemplate":{"ContainerSpec":{"Image":"ghcr.io/acme/api:v1","Healthcheck":{"Test":["CMD","true"]}},"Networks":[{"Target":"net"}]}}`)
	globalSpec := json.RawMessage(`{"Name":"existing","Mode":{"Global":{}},"TaskTemplate":{"ContainerSpec":{"Image":"` + img + `","Healthcheck":{"Test":["CMD","true"]}},"Networks":[{"Target":"net"}]}}`)

	t.Run("replicated live into every_server role", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			spec json.RawMessage
		}{
			{"pinned healthy service", replicatedSpec},
			{"checked before image and specChanges", replicatedUnpinnedSpec},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newRoleModeFixture(t)
				f.bound.add("existing-id", tc.spec)
				m := adoptManifest(t, true)
				before := f.snapshot(t, "api")

				req := Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Adopt: true, Manifest: m, DryRun: true}}
				plan, err := f.ctrl.Plan(ctx, admin, req)
				if r, ok := reason.From(err); !ok || r.Code() != reason.AdoptRoleMode || r.Text() != wantAdoptRoleMode {
					t.Fatalf("Plan adopt err = %v (reason %+v, %v), want AdoptRoleMode %q", err, r, ok, wantAdoptRoleMode)
				}
				if len(plan.Changes) != 0 {
					t.Fatalf("Plan adopt changes = %q, want none", plan.Changes)
				}
				f.assertUnchanged(t, "api", "", before)

				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "adopt-1", Kind: "deploy", App: "api", Adopt: true, Manifest: m}})
				if op.State != "failed" || op.Err != wantAdoptRoleMode || op.Public.Category().Code() != reason.AdoptRoleMode || op.Public.Reason().Code() != reason.AdoptRoleMode {
					t.Fatalf("adopt run state=%s err=%q public=(%q,%q), want failed %q (AdoptRoleMode)", op.State, op.Err, op.Public.Category().Code(), op.Public.Reason().Code(), wantAdoptRoleMode)
				}
				f.assertUnchanged(t, "api", op.ID, before)

				// Also exercise runAdoption directly so its error exposure is pinned independently of runDeploy's plan check.
				direct := f.ctrl.runAdoption(ctx, op, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Adopt: true, Manifest: m}}, false)
				if direct.State != "failed" || direct.Public.Category().Text() != wantAdoptRoleMode || direct.Public.Category().Code() != reason.AdoptRoleMode || direct.Public.Reason().Code() != reason.AdoptRoleMode {
					t.Fatalf("runAdoption direct state=%s err=%q public=(%q,%q), want failed %q (AdoptRoleMode)", direct.State, direct.Public.Category().Text(), direct.Public.Category().Code(), direct.Public.Reason().Code(), wantAdoptRoleMode)
				}
			})
		}
	})

	t.Run("live global service is refused", func(t *testing.T) {
		const wantGlobal = "cannot adopt a global service; adopt a replicated service"
		if !PublicMessage(wantGlobal) {
			t.Errorf("PublicMessage(%q) = false, want true", wantGlobal)
		}
		for _, tc := range []struct {
			name   string
			global bool
		}{
			{"replicated manifest", false},
			{"every_server manifest", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newRoleModeFixture(t)
				f.bound.add("existing-id", globalSpec)
				m := adoptManifest(t, tc.global)
				before := f.snapshot(t, "api")

				_, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Adopt: true, Manifest: m, DryRun: true}})
				if r, ok := reason.From(err); !ok || r != errAdoptGlobalService || r.Text() != wantGlobal {
					t.Fatalf("Plan adopt live global (%s) err = %v, want typed reason %q", tc.name, err, wantGlobal)
				}
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "adopt-global", Kind: "deploy", App: "api", Adopt: true, Manifest: m}})
				if op.State != "failed" || op.Err != wantGlobal || op.Reason != wantGlobal {
					t.Fatalf("adopt run live global (%s) state=%s err=%q reason=%q, want failed %q", tc.name, op.State, op.Err, op.Reason, wantGlobal)
				}
				f.assertUnchanged(t, "api", op.ID, before)
			})
		}
	})
}

func TestRoleModeCheckLeavesOtherCasesAlone(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	t.Run("store nil plan succeeds", func(t *testing.T) {
		f := newRoleModeFixture(t)
		f.ctrl.Store = nil
		f.ctrl.Reserve = nil
		m := dockerManifest(nil)
		m.Project = "demo"
		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "web", Version: "sha256:" + strings.Repeat("1", 64), Manifest: m}}); err != nil {
			t.Fatalf("Plan with Store == nil: %v", err)
		}
	})

	t.Run("dropped replicated role under app-level every_server keeps removing-roles refusal", func(t *testing.T) {
		f := newRoleModeFixture(t)
		m1 := roleModeManifest(t, true, false, false)
		if op := f.deploy("dep-1", "api", img1, m1); op.State != "succeeded" {
			t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
		}
		bindingsBefore, err := f.store.Bindings(ctx, "api")
		if err != nil || len(bindingsBefore) != 2 {
			t.Fatalf("bindings before = %+v, err=%v", bindingsBefore, err)
		}
		var workerBinding state.Binding
		for _, b := range bindingsBefore {
			if b.Role == "worker" {
				workerBinding = b
			}
		}

		// Manifest drops worker and sets app-level every_server (web stays global).
		rawDropped := `{"project":"demo","network":"overlay",` +
			`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
			`"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","placement":{"every_server":true,"labels":{"tier":"api"}},` +
			`"roles":{"web":{"command":["serve"],"health":{"test":["CMD","true"]}}}}}}`
		mDropped, err := manifest.DecodeJSON([]byte(rawDropped))
		if err != nil {
			t.Fatal(err)
		}

		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img2, Manifest: *mDropped, DryRun: true}}); err != nil {
			t.Fatalf("Plan with dropped role returned error: %v", err)
		}
		op := f.deploy("dep-dropped", "api", img2, *mDropped)
		if op.State != "failed" || op.Err != "removing managed roles unavailable" {
			t.Fatalf("deploy with dropped role state=%s err=%q, want failed %q", op.State, op.Err, "removing managed roles unavailable")
		}
		if _, err := f.eng.InspectService(ctx, workerBinding.Name); err != nil {
			t.Fatalf("dropped role service missing after refused deploy: %v", err)
		}
		bindingsAfter, err := f.store.Bindings(ctx, "api")
		if err != nil || !slices.Equal(bindingsAfter, bindingsBefore) {
			t.Fatalf("bindings changed: before=%+v after=%+v err=%v", bindingsBefore, bindingsAfter, err)
		}
	})

	t.Run("app with no binding deploys every_server", func(t *testing.T) {
		f := newRoleModeFixture(t)
		m := roleModeManifest(t, true, true, false)
		if op := f.deploy("dep-fresh", "api", img1, m); op.State != "succeeded" {
			t.Fatalf("fresh deploy state=%s err=%q", op.State, op.Err)
		}
	})

	t.Run("managed connector mode switch still plans replacement note", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, _ := newConnectorModeFixture(t)
			f.applyIngress("initial", connectorModeManifest(t, false))
			desired := connectorModeManifest(t, true)
			planBytes := connectorModePlan(t, f, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: desired, DryRun: true}})
			if !bytes.Contains(planBytes, []byte(connectorReplaceNote)) {
				t.Fatalf("connector plan = %s, want %q", planBytes, connectorReplaceNote)
			}
		})
	})
}
