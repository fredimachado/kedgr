package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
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

func TestPerServerDeploysOneGlobalServicePerUnit(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"zone":"eu","tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}

	wantCalls := []string{
		"service create demo-test-api-web",
		"service create demo-test-api-web-2",
		"service create demo-test-api-web-3",
	}
	if got := e.calls.all(); !slices.Equal(got, wantCalls) {
		t.Fatalf("calls = %v, want %v", got, wantCalls)
	}

	wantNames := []string{"demo-test-api-web", "demo-test-api-web-2", "demo-test-api-web-3"}
	wantConstraints := []string{"node.labels.tier==api", "node.labels.zone==eu"}
	var unit1Spec json.RawMessage
	var wantBindings []state.Binding
	for idx, name := range wantNames {
		live, err := e.InspectService(ctx, name)
		if err != nil {
			t.Fatalf("InspectService(%s): %v", name, err)
		}
		var spec struct {
			Name string
			Mode struct {
				Global     *struct{}
				Replicated *struct{ Replicas int }
			}
			TaskTemplate struct {
				Placement *struct {
					Constraints []string
				}
				Networks []struct {
					Aliases []string
				}
			}
		}
		if err := json.Unmarshal(live.Spec, &spec); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		if spec.Name != name {
			t.Errorf("%s: Name = %q", name, spec.Name)
		}
		if spec.Mode.Global == nil || spec.Mode.Replicated != nil {
			t.Errorf("%s: Mode = %+v, want Global", name, spec.Mode)
		}
		if len(spec.TaskTemplate.Networks) != 1 || !slices.Contains(spec.TaskTemplate.Networks[0].Aliases, "api-web") {
			t.Errorf("%s: Networks = %+v, want alias api-web", name, spec.TaskTemplate.Networks)
		}
		if spec.TaskTemplate.Placement == nil || !slices.Equal(spec.TaskTemplate.Placement.Constraints, wantConstraints) {
			t.Errorf("%s: Constraints = %+v, want %v", name, spec.TaskTemplate.Placement, wantConstraints)
		}
		if idx == 0 {
			unit1Spec = live.Spec
		} else {
			expected, err := renamed(unit1Spec, name)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(live.Spec, expected) {
				t.Errorf("%s spec differs from renamed unit 1:\ngot:  %s\nwant: %s", name, live.Spec, expected)
			}
		}
		wantBindings = append(wantBindings, state.Binding{App: "api", Role: "web", Name: name, ServiceID: live.ID, Unit: idx + 1})
	}

	gotBindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotBindings, wantBindings) {
		t.Fatalf("bindings = %+v, want %+v", gotBindings, wantBindings)
	}
}

func TestPerServerOneIsTheEveryServerService(t *testing.T) {
	ctx := context.Background()
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	deploySpec := func(roleExtra string) (string, []byte) {
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, "", roleExtra)
		op := f.deploy("dep-1", "api", img, m)
		if op.State != "succeeded" {
			t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
		}
		live, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		normalized := bytes.ReplaceAll(live.Spec, []byte(op.ID), []byte("OP-ID"))
		return specName(live.Spec), normalized
	}

	nameAbsent, specAbsent := deploySpec(`,"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	nameOne, specOne := deploySpec(`,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	if nameAbsent != nameOne {
		t.Fatalf("service names differ: absent=%q per_server:1=%q", nameAbsent, nameOne)
	}
	if !bytes.Equal(specAbsent, specOne) {
		t.Fatalf("spec bytes differ:\nabsent:      %s\nper_server1: %s", specAbsent, specOne)
	}
}

func TestPerServerRedeployUpdatesUnitsInOrder(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	s1Before, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2Before, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}

	e.calls.reset()
	readySeenBeforeUnit2 := false
	e.mu.Lock()
	e.onUpdate = func(name string) {
		if name != "demo-test-api-web-2" {
			return
		}
		active, err := f.store.Active(ctx)
		if err != nil {
			return
		}
		events, err := f.store.EventsAfter(ctx, active.ID, 0, 100)
		if err != nil {
			return
		}
		for _, ev := range events {
			if ev.Kind == "rollout" && strings.Contains(string(ev.Data), `"ready"`) {
				readySeenBeforeUnit2 = true
			}
		}
	}
	e.mu.Unlock()

	op := f.deploy("dep-2", "api", img2, m)
	if op.State != "succeeded" {
		t.Fatalf("deploy 2 state=%s err=%q", op.State, op.Err)
	}
	if readySeenBeforeUnit2 {
		t.Fatal("rollout ready event was emitted before unit 2 was updated")
	}

	wantCalls := []string{
		"service update demo-test-api-web",
		"service update demo-test-api-web-2",
	}
	if got := e.calls.all(); !slices.Equal(got, wantCalls) {
		t.Fatalf("calls = %v, want %v", got, wantCalls)
	}
	s1After, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2After, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	if s1After.ID != s1Before.ID || s2After.ID != s2Before.ID {
		t.Fatalf("service IDs changed: (%s,%s) -> (%s,%s)", s1Before.ID, s2Before.ID, s1After.ID, s2After.ID)
	}

	events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	for _, ev := range events {
		if ev.Kind != "rollout" {
			continue
		}
		var body api.RolloutEvent
		if err := json.Unmarshal(ev.Data, &body); err != nil {
			t.Fatal(err)
		}
		phases = append(phases, body.Role+":"+body.Status)
	}
	if want := []string{"web:started", "web:ready"}; !slices.Equal(phases, want) {
		t.Fatalf("rollout milestones = %v, want %v", phases, want)
	}
}

func TestRaisingPerServerAddsUnitsAfterUpdates(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m2 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m2); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	s1Before, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2Before, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}

	e.calls.reset()
	if op := f.deploy("dep-2", "api", img2, m3); op.State != "succeeded" {
		t.Fatalf("deploy 2 state=%s err=%q", op.State, op.Err)
	}
	wantCalls := []string{
		"service update demo-test-api-web",
		"service update demo-test-api-web-2",
		"service create demo-test-api-web-3",
	}
	if got := e.calls.all(); !slices.Equal(got, wantCalls) {
		t.Fatalf("calls = %v, want %v", got, wantCalls)
	}
	s1After, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2After, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	s3After, err := e.InspectService(ctx, "demo-test-api-web-3")
	if err != nil {
		t.Fatal(err)
	}
	if s1After.ID != s1Before.ID || s2After.ID != s2Before.ID {
		t.Fatalf("existing service IDs changed: (%s,%s) -> (%s,%s)", s1Before.ID, s2Before.ID, s1After.ID, s2After.ID)
	}
	gotBindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	wantBindings := []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1After.ID, Unit: 1},
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: s2After.ID, Unit: 2},
		{App: "api", Role: "web", Name: "demo-test-api-web-3", ServiceID: s3After.ID, Unit: 3},
	}
	if !slices.Equal(gotBindings, wantBindings) {
		t.Fatalf("bindings = %+v, want %+v", gotBindings, wantBindings)
	}
}

func TestRaisingPerServerFailureRemovesOnlyNewUnits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m2 := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		m3 := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m2); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		before1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		before2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		bindingsBefore, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}

		e.mu.Lock()
		e.unhealthyService = "demo-test-api-web-3"
		e.mu.Unlock()
		op := f.deploy("dep-raise-fail", "api", img2, m3)
		if op.State != "rolled_back" {
			t.Fatalf("state=%s err=%q, want rolled_back", op.State, op.Err)
		}
		after1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		after2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after1.Spec, continuing(before1.Spec)) || !bytes.Equal(after2.Spec, continuing(before2.Spec)) {
			t.Fatalf("units 1-2 were not restored to prior specs")
		}
		if _, err := e.InspectService(ctx, "demo-test-api-web-3"); err == nil {
			t.Fatal("unit 3 service still exists after failed raise")
		}
		bindingsAfter, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(bindingsAfter, bindingsBefore) {
			t.Fatalf("bindings = %+v, want %+v", bindingsAfter, bindingsBefore)
		}
	})
}

func TestPerServerFailureInALaterUnitRestoresEarlierUnits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		before1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		before2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		bindingsBefore, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}

		e.mu.Lock()
		e.unhealthyService = "demo-test-api-web-2"
		e.unhealthyImage = img2
		e.mu.Unlock()
		op := f.deploy("dep-unit2-fail", "api", img2, m)
		if op.State != "rolled_back" {
			t.Fatalf("state=%s err=%q, want rolled_back", op.State, op.Err)
		}
		after1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		after2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after1.Spec, continuing(before1.Spec)) {
			t.Fatalf("unit 1 spec not restored:\ngot:  %s\nwant: %s", after1.Spec, continuing(before1.Spec))
		}
		if !bytes.Equal(after2.Spec, continuing(before2.Spec)) {
			t.Fatalf("unit 2 spec not restored:\ngot:  %s\nwant: %s", after2.Spec, continuing(before2.Spec))
		}
		bindingsAfter, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(bindingsAfter, bindingsBefore) {
			t.Fatalf("bindings = %+v, want %+v", bindingsAfter, bindingsBefore)
		}
		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		terminals := 0
		for _, ev := range events {
			if ev.Kind == "rolled_back" || ev.Kind == "failed" || ev.Kind == "succeeded" || ev.Kind == "recovery_required" {
				terminals++
			}
		}
		if terminals != 1 {
			t.Fatalf("terminal events = %d, want 1", terminals)
		}
	})
}

func TestPerServerFirstDeployFailureRemovesCreatedUnits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

		e.mu.Lock()
		e.unhealthyService = "demo-test-api-web-2"
		e.mu.Unlock()
		op := f.deploy("dep-first-fail", "api", img1, m)
		if op.State != "failed" {
			t.Fatalf("state=%s err=%q, want failed", op.State, op.Err)
		}
		for _, name := range []string{"demo-test-api-web", "demo-test-api-web-2"} {
			if _, err := e.InspectService(ctx, name); err == nil {
				t.Errorf("service %s still exists after failed first deploy", name)
			}
		}
		bindings, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		if len(bindings) != 0 {
			t.Fatalf("bindings = %+v, want none", bindings)
		}
	})
}

func TestPerServerClaimsEveryUnitName(t *testing.T) {
	ctx := context.Background()
	f, _ := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	claims, err := f.ctrl.effectiveNames(ctx, Request{DeployRequest: api.DeployRequest{App: "api", Manifest: m}}, nil)
	if err != nil {
		t.Fatalf("effectiveNames: %v", err)
	}
	var services []string
	for _, cl := range claims {
		if cl.Kind == state.ClaimService {
			services = append(services, cl.Name)
		}
	}
	want := []string{"demo-test-api-web", "demo-test-api-web-2", "demo-test-api-web-3"}
	if !slices.Equal(services, want) {
		t.Fatalf("service claims = %v, want %v", services, want)
	}

	// Unit-1 name is 62 chars ("demo-test-<longApp>-web"); per_server: 2 yields 64-char "-2" name and must refuse.
	longApp := strings.Repeat("a", 62-len("demo-test--web"))
	raw := `{"project":"demo","network":"overlay",` +
		`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
		`"apps":{"` + longApp + `":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"command":["serve"],"placement":{"every_server":true,"per_server":2},"health":{"test":["CMD","true"]}}}}}}`
	longM, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ctrl.effectiveNames(ctx, Request{DeployRequest: api.DeployRequest{App: longApp, Manifest: *longM}}, nil)
	wantName := "demo-test-" + longApp + "-web-2"
	if r, ok := reason.From(err); !ok || r.Code() != reason.NameTooLong || !strings.Contains(r.Text(), wantName) {
		t.Fatalf("62-char unit-1 with per_server 2: err = %v, want NameTooLong naming %s", err, wantName)
	}
}

func TestPerServerNetworkNameClashAtTheAgent(t *testing.T) {
	ctx := context.Background()
	f, _ := newEveryServerFixture(t, twoTierAPINodes())

	// Seed another app bound to two units, with unit 1 claiming "demo-test-api-web-2" and unit 2 claiming a different name,
	// so keeping only the last bound name per role would miss the clash.
	seedOp, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-other", ActorID: "admin", Kind: "deploy", App: "other", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App:      "other",
			Digest:   "sha256:" + strings.Repeat("9", 64),
			Manifest: []byte(`{}`),
			Bindings: []state.Binding{
				{App: "other", Role: "web", Name: "demo-test-api-web-2", ServiceID: "other-1", Unit: 1},
				{App: "other", Role: "web", Name: "demo-test-other-web-2", ServiceID: "other-2", Unit: 2},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	err = f.ctrl.checkNetworkNames(ctx, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m}})
	const want = "network name demo-test-api-web-2 is shared by roles api/web and other/web"
	if r, ok := reason.From(err); !ok || r.Code() != reason.NetworkNameShared || r.Text() != want {
		t.Fatalf("checkNetworkNames err = %v, want NetworkNameShared(%q)", err, want)
	}
}

func TestPerServerRecoveryRestoresEveryUnit(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	before1, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	before2, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an interrupted deploy left running after updating unit 1 and issuing unit 2's update.
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "interrupted-per-server", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	spec2Unit1 := bytes.ReplaceAll(before1.Spec, []byte(img1), []byte(img2))
	spec2Unit2 := bytes.ReplaceAll(before2.Spec, []byte(img1), []byte(img2))
	if err := f.store.RecordIntent(ctx, op.ID, state.Intent{
		Ordinal: 0, Kind: "update", Role: "web", Name: "demo-test-api-web",
		ServiceID: before1.ID, SeenVersion: before1.Version, Generation: op.ID,
		Before: before1.Spec, Desired: spec2Unit1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.UpdateService(ctx, before1.ID, before1.Version, spec2Unit1, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.store.MarkStep(ctx, op.ID, 0, "verified", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordIntent(ctx, op.ID, state.Intent{
		Ordinal: 1, Kind: "update", Role: "web", Name: "demo-test-api-web-2",
		ServiceID: before2.ID, SeenVersion: before2.Version, Generation: op.ID,
		Before: before2.Spec, Desired: spec2Unit2,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.UpdateService(ctx, before2.ID, before2.Version, spec2Unit2, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.store.MarkStep(ctx, op.ID, 1, "issued", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}

	if err := f.ctrl.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	gotOp, err := f.store.Operation(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotOp.State != "interrupted" {
		t.Fatalf("recovered op state = %s (err=%q), want interrupted", gotOp.State, gotOp.Err)
	}
	after1, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	after2, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after1.Spec, continuing(before1.Spec)) || !bytes.Equal(after2.Spec, continuing(before2.Spec)) {
		t.Fatalf("recovery did not restore both units to their prior specs")
	}
}

func routedEveryServerManifest(t *testing.T, perServer int) manifest.Manifest {
	t.Helper()
	intPtr := func(n int) *int { return &n }
	return manifest.Manifest{
		Project: "demo",
		Apps: map[string]manifest.App{
			"api": {
				Kind: "image",
				Roles: map[string]manifest.Role{
					"web": {
						Port:      8080,
						Hostnames: []string{"api.example.com"},
						Placement: &manifest.Placement{EveryServer: true, PerServer: intPtr(perServer)},
					},
				},
			},
		},
	}
}

func TestRoutesOfAPerServerRoleUseTheAlias(t *testing.T) {
	mTwo := routedEveryServerManifest(t, 2)
	mOne := routedEveryServerManifest(t, 1)

	gotTwo := appRouteWants(mTwo, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: "s1", Unit: 1},
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: "s2", Unit: 2},
	})
	if len(gotTwo) != 1 || gotTwo[0].Service != "http://api-web:8080" {
		t.Fatalf("two units = %+v, want http://api-web:8080", gotTwo)
	}

	gotBound := appRouteWants(mOne, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "custom-web", ServiceID: "s1", Unit: 1},
	})
	if len(gotBound) != 1 || gotBound[0].Service != "http://custom-web:8080" {
		t.Fatalf("one unit bound = %+v, want http://custom-web:8080", gotBound)
	}

	gotUnbound := appRouteWants(mOne, "test", "api", nil)
	if len(gotUnbound) != 1 || gotUnbound[0].Service != "http://demo-test-api-web:8080" {
		t.Fatalf("one unit unbound = %+v, want http://demo-test-api-web:8080", gotUnbound)
	}
}

func TestRoutesOfAOneUnitRoleIgnoreHigherUnits(t *testing.T) {
	mOne := routedEveryServerManifest(t, 1)

	gotAll := appRouteWants(mOne, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: "s1", Unit: 1},
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: "s2", Unit: 2},
		{App: "api", Role: "web", Name: "demo-test-api-web-3", ServiceID: "s3", Unit: 3},
	})
	if len(gotAll) != 1 || gotAll[0].Service != "http://demo-test-api-web:8080" {
		t.Fatalf("units 1,2,3 = %+v, want http://demo-test-api-web:8080", gotAll)
	}

	gotHigherOnly := appRouteWants(mOne, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: "s2", Unit: 2},
		{App: "api", Role: "web", Name: "demo-test-api-web-3", ServiceID: "s3", Unit: 3},
	})
	if len(gotHigherOnly) != 1 || gotHigherOnly[0].Service != "http://demo-test-api-web:8080" {
		t.Fatalf("units 2,3 only = %+v, want http://demo-test-api-web:8080", gotHigherOnly)
	}
}

func perServerIngressManifest(t *testing.T, perServer int, appExtra string) manifest.Manifest {
	t.Helper()
	raw := `{"project":"demo","network":"overlay",` +
		`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
		`"ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:` + strings.Repeat("c", 64) + `"}},` +
		`"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api"` + appExtra + `,"roles":{"web":{"command":["serve"],"port":8080,"hostnames":["api.example.com"],` +
		`"placement":{"every_server":true,"per_server":` + string(rune('0'+perServer)) + `,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}}}}}}`
	m, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatalf("decode perServerIngressManifest: %v", err)
	}
	return *m
}

func TestLoweringPerServerRemovesHighestUnitsAfterTheBarrier(t *testing.T) {
	ctx := context.Background()
	nodes := twoTierAPINodes()
	f := newIngressFixtureWithStore(t, openStore(t))
	e := &everyServerRoleEngine{loggedEngine: f.docker, nodes: nodes}
	f.ctrl.Engine = e
	f.ctrl.Hosts = everyServerHosts{host: e, nodes: nodes}

	// Record every Cloudflare PUT body so we verify no config written during the lowering run names -2 or -3.
	var cfMu sync.Mutex
	var putBodies []string
	rec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			cfMu.Lock()
			putBodies = append(putBodies, string(body))
			cfMu.Unlock()
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		logRequests(f.calls, f.cf.Handler()).ServeHTTP(w, r)
	}))
	t.Cleanup(rec.Close)
	f.ctrl.CloudflareURL = rec.URL + "/client/v4"

	m3 := perServerIngressManifest(t, 3, "")
	m1 := perServerIngressManifest(t, 1, "")
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	f.applyIngress("apply", m3)
	if op := f.deploy("dep-1", "api", img1, m3); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	s1Before, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}

	f.calls.reset()
	cfMu.Lock()
	putBodies = nil
	cfMu.Unlock()
	barrierMissingAtDelete := false
	e.mu.Lock()
	e.onDelete = func(name string) {
		active, err := f.store.Active(ctx)
		if err != nil {
			barrierMissingAtDelete = true
			return
		}
		intents, err := f.store.Intents(ctx, active.ID)
		if err != nil {
			barrierMissingAtDelete = true
			return
		}
		found := false
		for _, i := range intents {
			if i.Kind == "barrier" {
				found = true
			}
		}
		if !found {
			barrierMissingAtDelete = true
		}
	}
	e.mu.Unlock()

	op := f.deploy("dep-lower", "api", img2, m1)
	if op.State != "succeeded" {
		t.Fatalf("lower deploy state=%s err=%q", op.State, op.Err)
	}
	if barrierMissingAtDelete {
		t.Fatal("DeleteService was called before the barrier intent was recorded")
	}

	var deletes []string
	for _, c := range f.calls.all() {
		if strings.HasPrefix(c, "service delete ") {
			deletes = append(deletes, c)
		}
	}
	wantDeletes := []string{"service delete demo-test-api-web-3", "service delete demo-test-api-web-2"}
	if !slices.Equal(deletes, wantDeletes) {
		t.Fatalf("deletes = %v, want %v", deletes, wantDeletes)
	}

	s1After, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	if s1After.ID != s1Before.ID {
		t.Fatalf("unit 1 ID changed: %s -> %s", s1Before.ID, s1After.ID)
	}
	for _, gone := range []string{"demo-test-api-web-2", "demo-test-api-web-3"} {
		if _, err := e.InspectService(ctx, gone); err == nil {
			t.Errorf("surplus service %s still exists", gone)
		}
	}
	gotBindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	wantBindings := []state.Binding{{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1Before.ID, Unit: 1}}
	if !slices.Equal(gotBindings, wantBindings) {
		t.Fatalf("bindings = %+v, want %+v", gotBindings, wantBindings)
	}

	// Claim 14: Store.Claims no longer holds the removed unit names.
	claims, err := f.store.Claims(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, cl := range claims {
		if cl.Kind == state.ClaimService && (cl.Name == "demo-test-api-web-2" || cl.Name == "demo-test-api-web-3") {
			t.Errorf("claim still held for removed surplus unit: %+v", cl)
		}
	}

	// Published tunnel rule points to unit 1, and no config written during the run names -2 or -3.
	if got := describeRules(f.tunnelConfig(f.tunnel().ID)); !reflect.DeepEqual(got, []string{"api.example.com||http://demo-test-api-web:8080", "||http_status:404"}) {
		t.Fatalf("tunnel rules = %v, want api.example.com||http://demo-test-api-web:8080", got)
	}
	cfMu.Lock()
	bodies := slices.Clone(putBodies)
	cfMu.Unlock()
	if len(bodies) == 0 {
		t.Fatal("expected at least one Cloudflare config PUT during lowering run")
	}
	for i, body := range bodies {
		if strings.Contains(body, "demo-test-api-web-2") || strings.Contains(body, "demo-test-api-web-3") {
			t.Errorf("Cloudflare config PUT %d names a surplus unit: %s", i, body)
		}
	}
}

func TestLoweringPerServerFailureBeforeTheBarrierKeepsEveryUnit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m3 := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		m1 := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m3); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		names := []string{"demo-test-api-web", "demo-test-api-web-2", "demo-test-api-web-3"}
		before := make([]engine.ServiceSnapshot, len(names))
		for i, name := range names {
			snap, err := e.InspectService(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			before[i] = snap
		}
		bindingsBefore, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}

		e.calls.reset()
		e.mu.Lock()
		e.unhealthyImage = img2
		e.mu.Unlock()
		op := f.deploy("dep-lower-fail", "api", img2, m1)
		if op.State != "rolled_back" {
			t.Fatalf("state=%s err=%q, want rolled_back", op.State, op.Err)
		}
		if n := e.calls.count("service delete "); n != 0 {
			t.Fatalf("got %d delete calls before barrier: %v", n, e.calls.all())
		}
		for i, name := range names {
			after, err := e.InspectService(ctx, name)
			if err != nil {
				t.Fatalf("service %s missing: %v", name, err)
			}
			want := before[i].Spec
			if i == 0 {
				// Only the first unit was updated, and then restored.
				want = continuing(want)
			}
			if !bytes.Equal(after.Spec, want) {
				t.Errorf("service %s spec changed:\ngot:  %s\nwant: %s", name, after.Spec, want)
			}
		}
		bindingsAfter, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(bindingsAfter, bindingsBefore) {
			t.Fatalf("bindings = %+v, want %+v", bindingsAfter, bindingsBefore)
		}
	})
}

func TestLoweringPerServerRemovalFailureKeepsTheRelease(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m1 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m3); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	s1, _ := e.InspectService(ctx, "demo-test-api-web")
	s2, _ := e.InspectService(ctx, "demo-test-api-web-2")

	e.mu.Lock()
	e.failDelete = map[string]error{"demo-test-api-web-2": errors.New("docker delete failed")}
	e.mu.Unlock()

	op := f.deploy("dep-lower-rmfail", "api", img2, m1)
	if op.State != "failed" || op.Err != errUnitRemove.Text() {
		t.Fatalf("state=%s err=%q, want failed with %q", op.State, op.Err, errUnitRemove)
	}
	if !PublicMessage(errUnitRemove.Text()) {
		t.Fatalf("PublicMessage(errUnitRemove) = false, want true")
	}

	rel, err := f.store.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Digest != img2 {
		t.Fatalf("applied digest = %s, want %s", rel.Digest, img2)
	}
	var appliedM manifest.Manifest
	if err := json.Unmarshal(rel.Manifest, &appliedM); err != nil {
		t.Fatal(err)
	}
	if got := appliedM.RoleUnits("api", "web"); got != 1 {
		t.Fatalf("applied manifest RoleUnits = %d, want 1", got)
	}
	wantBindings := []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1.ID, Unit: 1},
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: s2.ID, Unit: 2},
	}
	if !slices.Equal(rel.Bindings, wantBindings) {
		t.Fatalf("applied bindings = %+v, want %+v", rel.Bindings, wantBindings)
	}
	if _, err := e.InspectService(ctx, "demo-test-api-web-3"); err == nil {
		t.Error("unit 3 should have been deleted before unit 2 failed")
	}
	if _, err := e.InspectService(ctx, "demo-test-api-web-2"); err != nil {
		t.Errorf("unit 2 should still exist: %v", err)
	}
}

func TestLoweringPerServerConvergesAfterAnInterruptedRemoval(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m1 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	// Start with three live services and bindings.
	if op := f.deploy("dep-1", "api", img1, m3); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	s1, _ := e.InspectService(ctx, "demo-test-api-web")
	s2, _ := e.InspectService(ctx, "demo-test-api-web-2")
	s3, _ := e.InspectService(ctx, "demo-test-api-web-3")

	// Simulate an interrupted lowering release: applied manifest says per_server 1, bindings still hold units 1-3,
	// claims are held for -2 and -3, and -3 is already gone from Docker (by name and ID).
	rawM1, err := json.Marshal(m1)
	if err != nil {
		t.Fatal(err)
	}
	seedOp, _, err := f.store.Admit(ctx, state.Admission{RequestID: "interrupted-lower", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App:      "api",
			Digest:   img1,
			Manifest: rawM1,
			Bindings: []state.Binding{
				{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1.ID, Unit: 1},
				{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: s2.ID, Unit: 2},
				{App: "api", Role: "web", Name: "demo-test-api-web-3", ServiceID: s3.ID, Unit: 3},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.AddClaims(ctx, []state.Claim{
		{Kind: state.ClaimService, Name: "demo-test-api-web-2"},
		{Kind: state.ClaimService, Name: "demo-test-api-web-3"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.loggedEngine.DeleteService(ctx, s3.ID); err != nil {
		t.Fatal(err)
	}

	e.calls.reset()
	op := f.deploy("dep-converge", "api", img2, m1)
	if op.State != "succeeded" {
		t.Fatalf("converge deploy state=%s err=%q", op.State, op.Err)
	}
	var deletes []string
	for _, c := range e.calls.all() {
		if strings.HasPrefix(c, "service delete ") {
			deletes = append(deletes, c)
		}
	}
	if want := []string{"service delete demo-test-api-web-2"}; !slices.Equal(deletes, want) {
		t.Fatalf("deletes = %v, want exactly %v", deletes, want)
	}
	if n := e.calls.count("service create "); n != 0 {
		t.Fatalf("unexpected service creates: %v", e.calls.all())
	}
	gotBindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	wantBindings := []state.Binding{{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1.ID, Unit: 1}}
	if !slices.Equal(gotBindings, wantBindings) {
		t.Fatalf("bindings = %+v, want %+v", gotBindings, wantBindings)
	}
	// Claim 14: neither -2 nor -3 remains in Store.Claims.
	claims, err := f.store.Claims(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, cl := range claims {
		if cl.Kind == state.ClaimService && (cl.Name == "demo-test-api-web-2" || cl.Name == "demo-test-api-web-3") {
			t.Errorf("stale claim still held: %+v", cl)
		}
	}
}

func TestUncertainPostCommandKeepsSurplusUnits(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m1 := everyServerManifest(t, `,"hooks":{"post_deploy":[{"run":["notify"]}]}`, `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m3); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}

	e.calls.reset()
	e.mu.Lock()
	e.createContainerErr = errors.New("docker lost")
	e.mu.Unlock()
	op := f.deploy("dep-uncertain-post", "api", img2, m1)
	if op.State != "recovery_required" {
		t.Fatalf("state=%s err=%q, want recovery_required", op.State, op.Err)
	}
	if n := e.calls.count("service delete "); n != 0 {
		t.Fatalf("surplus units deleted despite uncertain post command: %v", e.calls.all())
	}
	for _, name := range []string{"demo-test-api-web", "demo-test-api-web-2", "demo-test-api-web-3"} {
		if _, err := e.InspectService(ctx, name); err != nil {
			t.Errorf("service %s missing: %v", name, err)
		}
	}
	intents, err := f.store.Intents(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	var candidate state.Outcome
	foundBarrier := false
	for _, i := range intents {
		if i.Kind == "barrier" {
			foundBarrier = true
			if err := json.Unmarshal(i.Desired, &candidate); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !foundBarrier || candidate.Release == nil || len(candidate.Release.Bindings) != 3 {
		t.Fatalf("barrier candidate = %+v (found=%v), want 3 bindings", candidate, foundBarrier)
	}
}

func TestFailedPostCommandStillRemovesSurplusUnits(t *testing.T) {
	t.Run("successful removal after failed post command", func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		m1 := everyServerManifest(t, `,"hooks":{"post_deploy":[{"run":["notify"]}]}`, `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m3); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		s1, _ := e.InspectService(ctx, "demo-test-api-web")

		e.calls.reset()
		e.exit = 1
		op := f.deploy("dep-failed-post", "api", img2, m1)
		if op.State != "failed" || op.Err != "post-deploy command failed" {
			t.Fatalf("state=%s err=%q, want failed with post-deploy command failed", op.State, op.Err)
		}
		oneOffIdx := e.calls.index("one-off kedgr-")
		delIdx := e.calls.index("service delete ")
		if oneOffIdx < 0 || delIdx < 0 || oneOffIdx > delIdx {
			t.Fatalf("calls = %v, want one-off before service delete", e.calls.all())
		}
		rel, err := f.store.Applied(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		wantBindings := []state.Binding{{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1.ID, Unit: 1}}
		if !slices.Equal(rel.Bindings, wantBindings) {
			t.Fatalf("applied bindings = %+v, want %+v", rel.Bindings, wantBindings)
		}
	})

	// Amendment A2: when both the post-deploy command and a surplus deletion fail, the post-command failure text stays
	// public and the undeleted unit stays in the release's bindings.
	t.Run("failed post command and failed surplus deletion keeps post text and undeleted binding", func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		m1 := everyServerManifest(t, `,"hooks":{"post_deploy":[{"run":["notify"]}]}`, `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m3); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		s1, _ := e.InspectService(ctx, "demo-test-api-web")
		s2, _ := e.InspectService(ctx, "demo-test-api-web-2")

		e.calls.reset()
		e.exit = 1
		e.mu.Lock()
		e.failDelete = map[string]error{"demo-test-api-web-2": errors.New("docker delete failed")}
		e.mu.Unlock()
		op := f.deploy("dep-failed-both", "api", img2, m1)
		if op.State != "failed" || op.Err != "post-deploy command failed" {
			t.Fatalf("state=%s err=%q, want failed with post-deploy command failed", op.State, op.Err)
		}
		rel, err := f.store.Applied(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		wantBindings := []state.Binding{
			{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1.ID, Unit: 1},
			{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: s2.ID, Unit: 2},
		}
		if !slices.Equal(rel.Bindings, wantBindings) {
			t.Fatalf("applied bindings = %+v, want %+v", rel.Bindings, wantBindings)
		}
	})
}

func TestPerServerPlanNotes(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	f, _ := newEveryServerFixture(t, twoTierAPINodes())
	m1 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m10 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":10,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	// First deploy has no per_server notes.
	firstPlan, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m10, DryRun: true}})
	if err != nil {
		t.Fatalf("first Plan: %v", err)
	}
	for _, note := range firstPlan.Notes {
		if strings.Contains(note, "per_server") {
			t.Fatalf("first deploy should have no per_server notes, got %v", firstPlan.Notes)
		}
	}

	// Deploy 1 unit, then plan raising 1 -> 10 (unit order: -2 before -10).
	if op := f.deploy("dep-1", "api", img, m1); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	raisePlan, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m10, DryRun: true}})
	if err != nil {
		t.Fatalf("raise Plan: %v", err)
	}
	wantAdd := "role web: per_server 10 adds demo-test-api-web-2, demo-test-api-web-3, demo-test-api-web-4, demo-test-api-web-5, demo-test-api-web-6, demo-test-api-web-7, demo-test-api-web-8, demo-test-api-web-9, demo-test-api-web-10"
	if !slices.Contains(raisePlan.Notes, wantAdd) {
		t.Fatalf("raise notes = %v, want %q", raisePlan.Notes, wantAdd)
	}

	// Deploy 10 units, then plan lowering 10 -> 1 (unit order: -2 before -10).
	if op := f.deploy("dep-10", "api", img, m10); op.State != "succeeded" {
		t.Fatalf("deploy 10 state=%s err=%q", op.State, op.Err)
	}
	lowerPlan, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m1, DryRun: true}})
	if err != nil {
		t.Fatalf("lower Plan: %v", err)
	}
	wantRemove := "role web: per_server 1 removes demo-test-api-web-2, demo-test-api-web-3, demo-test-api-web-4, demo-test-api-web-5, demo-test-api-web-6, demo-test-api-web-7, demo-test-api-web-8, demo-test-api-web-9, demo-test-api-web-10 once the new release is verified"
	if !slices.Contains(lowerPlan.Notes, wantRemove) {
		t.Fatalf("lower notes = %v, want %q", lowerPlan.Notes, wantRemove)
	}
}

func TestPerServerPlanIgnoresNodeCount(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	twoNodes := twoTierAPINodes()
	threeNodes := append(slices.Clone(twoNodes), engine.Node{
		ID: "n3", State: "ready", Availability: "active",
		Labels: map[string]string{"kedgr.server": "c", "tier": "api", "zone": "eu"},
	})
	f, e := newEveryServerFixture(t, twoNodes)
	m2 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m2); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	planBytes := func() []byte {
		t.Helper()
		p, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m3, DryRun: true}})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	first := planBytes()
	second := planBytes()
	if !bytes.Equal(first, second) {
		t.Fatalf("Plan JSON not deterministic across two calls:\n1: %s\n2: %s", first, second)
	}
	e.mu.Lock()
	e.nodes = threeNodes
	e.mu.Unlock()
	f.ctrl.Hosts = everyServerHosts{host: e, nodes: threeNodes}
	withThree := planBytes()
	if !bytes.Equal(first, withThree) {
		t.Fatalf("Plan JSON changed with node count:\n2 nodes: %s\n3 nodes: %s", first, withThree)
	}
}

func TestAdoptionRefusesPerServer(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	replicatedSpec := json.RawMessage(`{"Name":"existing-api","Mode":{"Replicated":{"Replicas":1}},"TaskTemplate":{"ContainerSpec":{"Image":"` + img + `","Healthcheck":{"Test":["CMD","true"]}},"Networks":[{"Target":"net"}]}}`)
	raw := `{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"service":"existing-api","placement":{"every_server":true,"per_server":2},"health":{"test":["CMD","true"]}}}}}}`
	m, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}

	f := newRoleModeFixture(t)
	f.bound.add("existing-id", replicatedSpec)
	before := f.snapshot(t, "api")

	if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Adopt: true, Manifest: *m, DryRun: true}}); err == nil || err.Error() != errAdoptRoleMode.Text() {
		t.Fatalf("Plan adopt err = %v, want %q", err, errAdoptRoleMode)
	}
	f.assertUnchanged(t, "api", "", before)

	got := f.run(Request{DeployRequest: api.DeployRequest{
		RequestID: "adopt-per-server",
		Kind:      "deploy",
		Adopt:     true,
		App:       "api",
		Manifest:  *m,
	}})
	if got.State != "failed" || got.Err != errAdoptRoleMode.Text() {
		t.Fatalf("adopt state=%s err=%q, want failed with %q", got.State, got.Err, errAdoptRoleMode)
	}
	f.assertUnchanged(t, "api", got.ID, before)
}

func TestDiffShowsPerServer(t *testing.T) {
	m1 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m2 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)

	d := ReleaseDiff("api", side(m2, oldDigest, ""), side(m3, oldDigest, ""))
	wantChange := []string{"web: placement every server tier=api, 2 per server -> every server tier=api, 3 per server"}
	wantFields := []DiffField{{
		Path:   []string{"roles", "web", "placement"},
		Before: diffSide("every server tier=api, 2 per server", true),
		After:  diffSide("every server tier=api, 3 per server", true),
	}}
	if d.Same || !reflect.DeepEqual(changesOf(d), wantChange) || !reflect.DeepEqual(d.Fields, wantFields) {
		t.Fatalf("diff 2->3 = %+v, want changes %q and fields %+v", d, wantChange, wantFields)
	}

	d12 := ReleaseDiff("api", side(m1, oldDigest, ""), side(m2, oldDigest, ""))
	want12 := []string{"web: placement every server tier=api -> every server tier=api, 2 per server"}
	if d12.Same || !reflect.DeepEqual(changesOf(d12), want12) {
		t.Fatalf("diff 1->2 = %+v, want changes %q", d12, want12)
	}
}

func specForceUpdate(t *testing.T, raw json.RawMessage) uint64 {
	t.Helper()
	var s struct {
		TaskTemplate struct {
			ForceUpdate uint64
		}
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s.TaskTemplate.ForceUpdate
}

func TestRestartRestartsEveryUnitInOrder(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	s1Before, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2Before, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	fu1Before := specForceUpdate(t, s1Before.Spec)
	fu2Before := specForceUpdate(t, s2Before.Spec)

	e.calls.reset()
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart-1", Kind: "restart", App: "api", Role: "web"}})
	if op.State != "succeeded" {
		t.Fatalf("restart state=%s err=%q", op.State, op.Err)
	}
	wantCalls := []string{
		"service update demo-test-api-web",
		"service update demo-test-api-web-2",
	}
	if got := e.calls.all(); !slices.Equal(got, wantCalls) {
		t.Fatalf("calls = %v, want %v", got, wantCalls)
	}
	s1After, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2After, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	if got := specForceUpdate(t, s1After.Spec); got != fu1Before+1 {
		t.Errorf("unit 1 ForceUpdate = %d, want %d", got, fu1Before+1)
	}
	if got := specForceUpdate(t, s2After.Spec); got != fu2Before+1 {
		t.Errorf("unit 2 ForceUpdate = %d, want %d", got, fu2Before+1)
	}
	intents, err := f.store.Intents(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 2 || intents[0].Phase != "verified" || intents[1].Phase != "verified" || intents[0].Name != "demo-test-api-web" || intents[1].Name != "demo-test-api-web-2" {
		t.Fatalf("intents = %+v, want 2 verified intents for units 1 and 2", intents)
	}
	report, err := f.ctrl.Drift(ctx, "api")
	if err != nil {
		t.Fatalf("Drift after restart: %v", err)
	}
	if len(report.Lines) != 0 || len(report.Scaled) != 0 {
		t.Fatalf("drift after restart = %+v, want empty", report)
	}
}

func TestRestartRefusesBeforeAnyChangeWhenAUnitIsGone(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	s1Before, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2Before, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.loggedEngine.DeleteService(ctx, s2Before.ID); err != nil {
		t.Fatal(err)
	}

	e.calls.reset()
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart-gone", Kind: "restart", App: "api", Role: "web"}})
	if op.State != "failed" || op.Err != "operation preflight failed" {
		t.Fatalf("restart state=%s err=%q, want failed with operation preflight failed", op.State, op.Err)
	}
	if n := e.calls.count("service update "); n != 0 {
		t.Fatalf("expected zero updates when unit 2 is gone, got %v", e.calls.all())
	}
	s1After, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	if s1After.Version != s1Before.Version {
		t.Fatalf("unit 1 version changed from %d to %d", s1Before.Version, s1After.Version)
	}
}

func TestRestartStopsAtTheFirstFailingUnit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s","drain_timeout":"1s"}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

		if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
			t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
		}
		e.calls.reset()
		e.mu.Lock()
		e.unhealthyService = "demo-test-api-web"
		e.mu.Unlock()

		admitted, _, err := admit(t, f.ctrl, ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "restart-fail-u1", Kind: "restart", App: "api", Role: "web"}})
		if err != nil {
			t.Fatalf("admit restart: %v", err)
		}
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatalf("Drain: %v", err)
		}
		op, err := f.store.Operation(ctx, admitted.ID)
		if err != nil {
			t.Fatal(err)
		}
		if op.State != "recovery_required" || op.Err != "service health requires recovery" {
			t.Fatalf("restart state=%s err=%q, want recovery_required with service health requires recovery", op.State, op.Err)
		}
		if got := e.calls.all(); !slices.Equal(got, []string{"service update demo-test-api-web"}) {
			t.Fatalf("calls = %v, want only unit 1 updated", got)
		}
	})
}

func TestScaleRefusesAPerServerRole(t *testing.T) {
	const want = "the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server"
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	three := 3

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	s1Before, _ := e.InspectService(ctx, "demo-test-api-web")
	s2Before, _ := e.InspectService(ctx, "demo-test-api-web-2")

	req := Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "api", Role: "web", Replicas: &three, DryRun: true}}
	if _, err := f.ctrl.Plan(ctx, admin, req); err == nil || err.Error() != want {
		t.Fatalf("Plan scale = %v, want %q", err, want)
	}
	op := f.ctrl.runOperation(ctx, state.Operation{ID: "op-scale"}, admin, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "api", Role: "web", Replicas: &three}})
	if op.State != "failed" || op.Public.Category().Text() != want {
		t.Fatalf("runOperation scale = %+v, want failed %q", op, want)
	}
	s1After, _ := e.InspectService(ctx, "demo-test-api-web")
	s2After, _ := e.InspectService(ctx, "demo-test-api-web-2")
	if s1After.Version != s1Before.Version || s2After.Version != s2Before.Version {
		t.Fatalf("service versions changed: (%d,%d) -> (%d,%d)", s1Before.Version, s2Before.Version, s1After.Version, s2After.Version)
	}
}

func TestRestartWithoutARoleNeedsOneRole(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	t.Run("one role with two units restarts without role", func(t *testing.T) {
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
			t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
		}
		plan, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "api", DryRun: true}})
		if err != nil || !slices.Equal(plan.Roles, []string{"web"}) {
			t.Fatalf("Plan restart = %+v, %v, want roles [web]", plan, err)
		}
		e.calls.reset()
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "restart-no-role", Kind: "restart", App: "api"}})
		if op.State != "succeeded" {
			t.Fatalf("restart state=%s err=%q", op.State, op.Err)
		}
		if want := []string{"service update demo-test-api-web", "service update demo-test-api-web-2"}; !slices.Equal(e.calls.all(), want) {
			t.Fatalf("calls = %v, want %v", e.calls.all(), want)
		}
	})

	t.Run("two roles still give role required", func(t *testing.T) {
		f, _ := newEveryServerFixture(t, twoTierAPINodes())
		raw := `{"project":"demo","network":"overlay",` +
			`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
			`"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{` +
			`"web":{"command":["serve"],"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}},` +
			`"worker":{"command":["work"],"placement":{"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}}}}}}`
		m, err := manifest.DecodeJSON([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if op := f.deploy("dep-1", "api", img, *m); op.State != "succeeded" {
			t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
		}
		if _, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "api", DryRun: true}}); err == nil || err.Error() != "role required" {
			t.Fatalf("Plan restart two roles = %v, want role required", err)
		}
	})
}

func TestDriftOfAPerServerRole(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m2 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m1 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m2); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	report, err := f.ctrl.Drift(ctx, "api")
	if err != nil {
		t.Fatalf("Drift after deploy: %v", err)
	}
	if len(report.Lines) != 0 || len(report.Scaled) != 0 {
		t.Fatalf("drift after deploy = %+v, want empty", report)
	}

	s1, _ := e.InspectService(ctx, "demo-test-api-web")
	s2, _ := e.InspectService(ctx, "demo-test-api-web-2")

	// Deleted unit 2 reports "api/web unit 2: service demo-test-api-web-2 is gone".
	if err := e.loggedEngine.DeleteService(ctx, s2.ID); err != nil {
		t.Fatal(err)
	}
	report, err = f.ctrl.Drift(ctx, "api")
	if err != nil {
		t.Fatalf("Drift after deleting unit 2: %v", err)
	}
	if want := []string{"api/web unit 2: service demo-test-api-web-2 is gone"}; !slices.Equal(report.Lines, want) {
		t.Fatalf("drift after delete = %q, want %q", report.Lines, want)
	}

	// Missing binding for unit 2 reports "api/web unit 2: no service is bound".
	rawM2, _ := json.Marshal(m2)
	seedMissing, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-missing", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedMissing.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App: "api", Digest: img, Manifest: rawM2,
			Bindings: []state.Binding{{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1.ID, Unit: 1}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	report, err = f.ctrl.Drift(ctx, "api")
	if err != nil {
		t.Fatalf("Drift with missing unit 2 binding: %v", err)
	}
	if want := []string{"api/web unit 2: no service is bound"}; !slices.Equal(report.Lines, want) {
		t.Fatalf("drift missing binding = %q, want %q", report.Lines, want)
	}

	// Surplus binding above manifest's per_server reports the surplus line.
	rawM1, _ := json.Marshal(m1)
	seedSurplus, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-surplus", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedSurplus.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App: "api", Digest: img, Manifest: rawM1,
			Bindings: []state.Binding{
				{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1.ID, Unit: 1},
				{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: s2.ID, Unit: 2},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	report, err = f.ctrl.Drift(ctx, "api")
	if err != nil {
		t.Fatalf("Drift with surplus unit 2 binding: %v", err)
	}
	if want := []string{"api/web unit 2: service demo-test-api-web-2 is left from a higher per_server; deploy to remove it"}; !slices.Equal(report.Lines, want) {
		t.Fatalf("drift surplus = %q, want %q", report.Lines, want)
	}
}

func TestRemoveDeletesEveryUnit(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "remove-1", Kind: "remove", App: "api", Manifest: m}})
	if op.State != "succeeded" {
		t.Fatalf("remove state=%s err=%q", op.State, op.Err)
	}
	for _, name := range []string{"demo-test-api-web", "demo-test-api-web-2"} {
		if _, err := e.InspectService(ctx, name); err == nil {
			t.Errorf("service %s still exists after remove", name)
		}
	}
	if bindings, err := f.store.Bindings(ctx, "api"); err != nil || len(bindings) != 0 {
		t.Fatalf("bindings after remove = %+v, %v, want none", bindings, err)
	}

	// Already-gone branch also settles claims for every unit's generated name.
	if err := f.store.AddClaims(ctx, []state.Claim{
		{Kind: state.ClaimService, Name: "demo-test-api-web"},
		{Kind: state.ClaimService, Name: "demo-test-api-web-2"},
	}); err != nil {
		t.Fatal(err)
	}
	op2 := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "remove-again", Kind: "remove", App: "api", Manifest: m}})
	if op2.State != "succeeded" {
		t.Fatalf("second remove state=%s err=%q", op2.State, op2.Err)
	}
	claims, err := f.store.Claims(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, cl := range claims {
		if cl.Kind == state.ClaimService && (cl.Name == "demo-test-api-web" || cl.Name == "demo-test-api-web-2") {
			t.Errorf("already-gone remove left stale claim: %+v", cl)
		}
	}
}

func TestPlanBoundsHugePerServer(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	const wantRange = "must be from 1 to 10"

	t.Run("beyond bound does not claim unit 11", func(t *testing.T) {
		f, _ := newEveryServerFixture(t, twoTierAPINodes())
		f.ctrl.Foreign = func(context.Context) (Foreign, error) {
			return Foreign{Claims: map[state.Claim]bool{
				{Kind: state.ClaimService, Name: "demo-test-api-web-2"}:  true,
				{Kind: state.ClaimService, Name: "demo-test-api-web-11"}: true,
			}}, nil
		}
		eleven := manifest.MaxPerServer + 1
		m := everyServerManifest(t, "", `,"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		web := m.Apps["api"].Roles["web"]
		web.Placement.PerServer = &eleven
		m.Apps["api"].Roles["web"] = web
		req := Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m}}
		claims, err := f.ctrl.effectiveNames(ctx, req)
		if err != nil {
			t.Fatalf("effectiveNames: %v", err)
		}
		if len(claims) != 2 {
			t.Fatalf("effectiveNames(per_server=11) = %+v, want 2 (network + unit 1)", claims)
		}
		if _, err := f.ctrl.Plan(ctx, admin, req); err == nil || !strings.Contains(err.Error(), wantRange) {
			t.Fatalf("Plan(per_server=11) = %v, want %q", err, wantRange)
		}
	})

	t.Run("beyond bound does not trigger network clash on unit 11", func(t *testing.T) {
		f, _ := newEveryServerFixture(t, twoTierAPINodes())
		eleven := manifest.MaxPerServer + 1
		m := everyServerManifest(t, "", `,"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		web := m.Apps["api"].Roles["web"]
		web.Placement.PerServer = &eleven
		m.Apps["api"].Roles["web"] = web
		m.Apps["api"].Roles["web-11"] = manifest.Role{
			Command:   []string{"serve"},
			Placement: &manifest.Placement{EveryServer: true, Labels: map[string]string{"tier": "api"}},
			Health:    &manifest.Health{Test: []string{"CMD", "true"}},
		}
		req := Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m}}
		if _, err := f.ctrl.Plan(ctx, admin, req); err == nil || !strings.Contains(err.Error(), wantRange) {
			t.Fatalf("Plan(per_server=11 with web-11) = %v, want %q", err, wantRange)
		}
	})
}

func TestLoweringPerServerRefusesSurplusUnitOwnedByAnotherApp(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m2 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m1 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m2); op.State != "succeeded" {
		t.Fatalf("initial deploy state=%s err=%q", op.State, op.Err)
	}
	// Relabel unit 2's live service to name another app while keeping its name and ID.
	s2, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := json.Unmarshal(s2.Spec, &spec); err != nil {
		t.Fatal(err)
	}
	spec["Labels"].(map[string]any)["kedgr.app"] = "other"
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.loggedEngine.UpdateService(ctx, s2.ID, s2.Version, raw, nil); err != nil {
		t.Fatal(err)
	}

	e.calls.reset()
	op := f.deploy("dep-2", "api", img2, m1)
	if op.State != "failed" || op.Err != "bound service ownership changed" {
		t.Fatalf("lowering deploy state=%s err=%q, want failed \"bound service ownership changed\"", op.State, op.Err)
	}
	for _, call := range e.calls.all() {
		if strings.HasPrefix(call, "service update ") || strings.HasPrefix(call, "service create ") || strings.HasPrefix(call, "service delete ") {
			t.Errorf("service mutated before refusal: %s", call)
		}
	}
	bindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) != 2 || bindings[0].Unit != 1 || bindings[1].Unit != 2 {
		t.Fatalf("bindings = %+v, want both unit 1 and unit 2 kept", bindings)
	}
}

type perUnitReacher struct {
	mu    sync.Mutex
	calls []string
	errBy map[string]error
}

func (r *perUnitReacher) Reach(_ context.Context, network, host string, port int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, fmt.Sprintf("%s %s:%d", network, host, port))
	return r.errBy[host]
}

func (r *perUnitReacher) Get(context.Context, string, string, int, string, int) error { return nil }
func (r *perUnitReacher) Running(context.Context, string) bool                        { return true }

func TestVerifyDeployProbesEveryUnitAfterFirstUnitFailure(t *testing.T) {
	f, _ := newEveryServerFixture(t, twoTierAPINodes())
	r := &perUnitReacher{
		errBy: map[string]error{"demo-test-api-web": errors.New("connection refused")},
	}
	f.ctrl.Reacher = r
	m := everyServerManifest(t, "", `,"port":8080,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	op := f.deploy("dep-1", "api", img, m)
	if op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}
	wantCalls := []string{"overlay demo-test-api-web:8080", "overlay demo-test-api-web-2:8080"}
	if !slices.Equal(r.calls, wantCalls) {
		t.Fatalf("reach calls = %q, want %q", r.calls, wantCalls)
	}
	got := verifyLines(t, f.store, op.ID)
	if !slices.Equal(got, []string{warnNetwork}) {
		t.Fatalf("verify events = %q, want only %q (no ok)", got, warnNetwork)
	}
}
