package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// The text of each refusal that keeps an app's data on the server that holds it.
const (
	movedData        = "app web keeps its data on server a; moving it to b is not supported. Back up its volumes, remove the app with its volumes, then deploy it on b and restore"
	unlabelledHere   = `app web: volume proj-test_data on server b was not created by Kedgr and may hold data; Kedgr will not mount it. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
	unlabelledThere  = `app web: volume proj-test_data on server d was not created by Kedgr and may hold this app's data; Kedgr will not place the app on b. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
	movedComposeData = "app db keeps its data on server a; moving it to b is not supported. Back up its volumes, remove the app with its volumes, then deploy it on b and restore"
)

// In a cluster of several servers, a deploy never moves an app's data to another server than the one that holds it.
// An image role asks every server whether its volume exists: a yes on another server, or an unlabelled volume there that
// may be this role's data from before placement, refuses the deploy, as does a server that cannot answer. An unlabelled
// volume on the proposed server is never mounted. Each refusal comes before any change. A Compose app keeps the server of
// its applied release, or the agent's server when that release named none.
func TestDataDoesNotMove(t *testing.T) {
	for _, tc := range []struct {
		name    string
		volume  string
		volumes map[string]map[string]string
		fault   map[string]error
		refuse  string
	}{
		{name: "the volume on another server", volume: "data:/data", volumes: map[string]map[string]string{"a": {"proj-test_data": "yes"}}, refuse: movedData},
		{name: "the volume nowhere", volume: "data:/data"},
		{name: "the volume on the proposed server", volume: "data:/data", volumes: map[string]map[string]string{"b": {"proj-test_data": "yes"}}},
		{name: "a server that cannot answer", volume: "data:/data", fault: map[string]error{"c": &engine.ServerError{Server: "c", Fault: engine.ServerUnreachable}}, refuse: "server c is unreachable"},
		{name: "an unlabelled volume on the proposed server", volume: "data:/data", volumes: map[string]map[string]string{"b": {"proj-test_data": "unlabelled"}}, refuse: unlabelledHere},
		// The upgrade case: a role deployed before placement, with no placement, had Swarm create its volume on worker d,
		// unlabelled. Pinned now to b, it is refused, and renaming the volume in the manifest ends the refusal.
		{name: "an unlabelled volume on another server", volume: "data:/data", volumes: map[string]map[string]string{"d": {"proj-test_data": "unlabelled"}}, refuse: unlabelledThere},
		{name: "the volume renamed", volume: "data2:/data", volumes: map[string]map[string]string{"d": {"proj-test_data": "unlabelled"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e, hs := placementCluster(t)
			hs.volumes = tc.volumes
			for s, err := range tc.fault {
				hs.faults[s] = err
			}
			state, opErr, planErr := deployPlaced(t, c, "placed", placedManifest(onServer("b"), true, tc.volume))
			if tc.refuse == "" {
				if planErr != nil || state != "succeeded" {
					t.Fatalf("plan %v, deploy %s %q, want it to pass", planErr, state, opErr)
				}
				return
			}
			if planErr == nil || planErr.Error() != tc.refuse || !PublicMessage(tc.refuse) {
				t.Errorf("plan: %v, want %q", planErr, tc.refuse)
			}
			if state != "failed" || opErr != tc.refuse {
				t.Errorf("deploy %s %q, want failed %q", state, opErr, tc.refuse)
			}
			if got := e.changes(); len(got) != 0 {
				t.Errorf("the refused deploy made changes: %q", got)
			}
		})
	}

	t.Run("one node", func(t *testing.T) {
		c, e, hs := placementCluster(t)
		e.nodes = e.nodes[:1]
		hs.volumes = map[string]map[string]string{"b": {"proj-test_data": "yes"}}
		if state, opErr, planErr := deployPlaced(t, c, "one", placedManifest(onServer("a"), true, "data:/data")); planErr != nil || state != "succeeded" {
			t.Fatalf("plan %v, deploy %s %q", planErr, state, opErr)
		}
		if len(e.volumeQueries) != 0 {
			t.Fatalf("a cluster of one node asked for volumes: %q", e.volumeQueries)
		}
	})

	for _, tc := range []struct {
		name    string
		applied *manifest.Placement
		refuse  string
	}{
		{"applied with no placement", nil, movedComposeData},
		{"applied on the proposed server", onServer("b"), ""},
	} {
		t.Run("compose "+tc.name, func(t *testing.T) {
			c, _, _ := placementCluster(t)
			seedComposeRelease(t, c.Store, placedCompose(tc.applied))
			err := c.checkPlacement(context.Background(), placedCompose(onServer("b")), []string{"db"}, true)
			if tc.refuse == "" && err != nil || tc.refuse != "" && (err == nil || err.Error() != tc.refuse || !PublicMessage(tc.refuse)) {
				t.Fatalf("check: %v, want %q", err, tc.refuse)
			}
		})
	}
	t.Run("compose never applied", func(t *testing.T) {
		c, _, _ := placementCluster(t)
		if err := c.checkPlacement(context.Background(), placedCompose(onServer("b")), []string{"db"}, true); err != nil {
			t.Fatalf("check: %v", err)
		}
	})
	t.Run("compose removed without volumes, redeployed on another server", func(t *testing.T) {
		c, _, hs := placementCluster(t)
		ctx := context.Background()
		seedComposeRelease(t, c.Store, placedCompose(onServer("a")))
		op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "rm-db", ActorID: "admin", Kind: "remove", App: "db", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Store.ForgetApp(ctx, op.ID, "db"); err != nil {
			t.Fatal(err)
		}
		if err := c.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		hs.projectVolumes = map[string]map[string][]string{
			"a": {"shop-test-db": {"shop-test-db_data"}},
		}
		err = c.checkPlacement(ctx, placedCompose(onServer("b")), []string{"db"}, true)
		if err == nil || err.Error() != movedComposeData || !PublicMessage(movedComposeData) {
			t.Fatalf("check: %v, want %q", err, movedComposeData)
		}
	})
	t.Run("compose removed without volumes, another server cannot answer", func(t *testing.T) {
		c, _, hs := placementCluster(t)
		hs.faults["c"] = &engine.ServerError{Server: "c", Fault: engine.ServerUnreachable}
		err := c.checkPlacement(context.Background(), placedCompose(onServer("b")), []string{"db"}, true)
		if err == nil || err.Error() != "server c is unreachable" {
			t.Fatalf("check: %v, want %q", err, "server c is unreachable")
		}
	})
	t.Run("compose applied on worker, cluster shrank to one node", func(t *testing.T) {
		const movedFromB = "app db keeps its data on server b; moving it to a is not supported. Back up its volumes, remove the app with its volumes, then deploy it on a and restore"
		c, e, _ := placementCluster(t)
		seedComposeRelease(t, c.Store, placedCompose(onServer("b")))
		e.nodes = e.nodes[:1] // only agent node a remains
		for _, place := range []*manifest.Placement{onServer("a"), nil} {
			err := c.checkPlacement(context.Background(), placedCompose(place), []string{"db"}, true)
			if err == nil || err.Error() != movedFromB || !PublicMessage(movedFromB) {
				t.Fatalf("check(%v): %v, want %q", place, err, movedFromB)
			}
		}
	})
}

// A plan of a placed role comes out byte-identical when it is re-planned at approval, even after every node rejoined the
// cluster under a new ID and in another order: the plan names servers and labels, never node IDs, and so does the
// service's constraint. A release that changes only the placement, with the same digest, shows the old and new
// placement in its diff.
func TestPlanWithPlacementIsByteIdentical(t *testing.T) {
	ctx := context.Background()
	c, e, hs := placementCluster(t)
	rejoin := func(prefix string) {
		slices.Reverse(e.nodes)
		for i := range e.nodes {
			id := prefix + e.nodes[i].Hostname
			hs.byNode[id] = hs.byNode[e.nodes[i].ID]
			e.nodes[i].ID = id
		}
	}
	if state, opErr, planErr := deployPlaced(t, c, "first", placedManifest(onServer("a"), true)); planErr != nil || state != "succeeded" {
		t.Fatalf("first release: plan %v, deploy %s %q", planErr, state, opErr)
	}
	req := Request{DeployRequest: api.DeployRequest{RequestID: "moved", App: "web", Version: "sha256:" + strings.Repeat("b", 64), Manifest: placedManifest(onLabels(map[string]string{"tier": "db"}), true), DryRun: true}}
	rejoin("nodeid-before-")
	before, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	rejoin("nodeid-after-")
	after, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	a, errA := json.Marshal(before)
	b, errB := json.Marshal(after)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if string(a) != string(b) || strings.Contains(string(a), "nodeid-") {
		t.Fatalf("the re-plan changed, or names a node:\n%s\n%s", a, b)
	}
	moved := []DiffField{{Path: []string{"roles", "web", "placement"}, Before: diffSide("server a", true), After: diffSide("labels tier=db", true)}}
	if before.Diff == nil || before.Diff.Same || !reflect.DeepEqual(changesOf(*before.Diff), []string{"web: placement server a -> labels tier=db"}) || !reflect.DeepEqual(before.Diff.Fields, moved) {
		t.Fatalf("the placement-only plan's diff %+v", before.Diff)
	}
	req.DryRun = false
	if op := runBound(t, c.Store, c, req); op.State != "succeeded" {
		t.Fatalf("deploy %s %q", op.State, op.Err)
	}
	if !strings.Contains(string(e.spec), `"Constraints":["node.labels.tier==db"]`) || strings.Contains(string(e.spec), "nodeid-") {
		t.Fatalf("service spec %s", e.spec)
	}
}

// Each name in a data refusal follows its own domain: a scoped volume is a Docker identifier, mixed case allowed, of at
// most 128 characters; a server found in the inventory, such as FROM, is any name ServerNames gives, a dotted hostname
// included; the proposed server TO is a manifest key.
func TestDataRefusalNamesFollowTheirGrammars(t *testing.T) {
	t.Run("a mixed-case volume", func(t *testing.T) {
		const refuse = `app web: volume proj-test_Data on server d was not created by Kedgr and may hold this app's data; Kedgr will not place the app on b. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
		c, e, hs := placementCluster(t)
		hs.volumes = map[string]map[string]string{"d": {"proj-test_Data": "unlabelled"}}
		state, opErr, planErr := deployPlaced(t, c, "mixed", placedManifest(onServer("b"), true, "Data:/data"))
		if planErr == nil || planErr.Error() != refuse || state != "failed" || opErr != refuse || !PublicMessage(refuse) {
			t.Fatalf("plan %v, deploy %s %q, want %q", planErr, state, opErr, refuse)
		}
		if got := e.changes(); len(got) != 0 {
			t.Fatalf("the refused deploy made changes: %q", got)
		}
	})
	t.Run("data on a server named by its hostname", func(t *testing.T) {
		const refuse = "app web keeps its data on server worker.example; moving it to b is not supported. Back up its volumes, remove the app with its volumes, then deploy it on b and restore"
		c, e, hs := placementCluster(t)
		e.nodes = append(e.nodes, readyNode("n5", "worker.example", nil))
		hs.byNode["n5"] = "worker.example"
		hs.volumes = map[string]map[string]string{"worker.example": {"proj-test_data": "yes"}}
		if err := c.checkPlacement(context.Background(), placedManifest(onServer("b"), true, "data:/data"), []string{"web"}, true); err == nil || err.Error() != refuse || !PublicMessage(refuse) {
			t.Fatalf("check: %v, want %q", err, refuse)
		}
	})
	t.Run("the volume length limit", func(t *testing.T) {
		longest := strings.Repeat("v", 128-len("proj-test_"))
		c, _, hs := placementCluster(t)
		hs.volumes = map[string]map[string]string{"d": {"proj-test_" + longest: "unlabelled"}}
		refuse := "app web: volume proj-test_" + longest + ` on server d was not created by Kedgr and may hold this app's data; Kedgr will not place the app on b. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
		if err := c.checkPlacement(context.Background(), placedManifest(onServer("b"), true, longest+":/data"), []string{"web"}, true); err == nil || err.Error() != refuse || !PublicMessage(refuse) {
			t.Fatalf("a 128-character volume: %v, want %q", err, refuse)
		}
		tooLong := strings.Replace(refuse, longest, longest+"v", 1)
		if PublicMessage(tooLong) {
			t.Fatal("PublicMessage accepts a 129-character volume")
		}
		if err := c.checkPlacement(context.Background(), placedManifest(onServer("b"), true, longest+"v:/data"), []string{"web"}, true); err == nil || err.Error() != errPlacementCheck.Text() {
			t.Fatalf("a 129-character volume: %v, want the fixed failure", err)
		}
		if r, ok := reason.From(c.checkPlacement(context.Background(), placedManifest(onServer("b"), true, longest+"v:/data"), []string{"web"}, true)); !ok || r.Code() != reason.PlacementCheckFailed {
			t.Fatalf("a 129-character volume reason: (%+v, %v), want PlacementCheckFailed", r, ok)
		}
	})
	t.Run("the proposed server is a manifest key", func(t *testing.T) {
		if PublicMessage("app web keeps its data on server a; moving it to worker.example is not supported. Back up its volumes, remove the app with its volumes, then deploy it on worker.example and restore") {
			t.Fatal("PublicMessage accepts a dotted proposed server")
		}
	})
}

// placedCompose is composeApp with servers a to d and the app placed by place.
func placedCompose(place *manifest.Placement) manifest.Manifest {
	m := composeApp(true)
	m.Servers = map[string]manifest.Server{}
	for i, s := range []string{"a", "b", "c", "d"} {
		m.Servers[s] = manifest.Server{SSH: "ops@" + s, Address: "10.0.0." + string(rune('1'+i)), Agent: i == 0}
	}
	app := m.Apps["db"]
	app.Placement = place
	m.Apps["db"] = app
	return m
}

// seedComposeRelease records a succeeded deploy of the Compose app db of m as its applied release.
func seedComposeRelease(t *testing.T, s *state.Store, m manifest.Manifest) {
	t.Helper()
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "applied", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf("compose"), Manifest: raw}}); err != nil {
		t.Fatal(err)
	}
}

// Image adoption runs the live placement and data-location checks before recording a binding or applied release.
// Pinning an adopted service to worker b while its live volume sits on the agent a is refused with no state written (L6).
func TestAdoptionChecksPlacementAndDataLocation(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	c, e, hs := placementCluster(t)
	hs.volumes = map[string]map[string]string{"a": {"proj-test_data": "yes"}}

	adoptManifest := func(server string) manifest.Manifest {
		m := placedManifest(onServer(server), true, "data:/data")
		app := m.Apps["web"]
		app.Image = "docker.io/example/web"
		role := app.Roles["web"]
		role.Service = "existing"
		app.Roles = map[string]manifest.Role{"web": role}
		m.Apps["web"] = app
		return m
	}

	mConflict := adoptManifest("b")
	e.spec = adoptedService(t, mConflict.Apps["web"].Roles["web"], "json-file")

	runAdmin := func(req Request) state.Operation {
		t.Helper()
		op, _, err := admit(t, c, ctx, admin, req)
		if err != nil {
			t.Fatalf("admit(%s): %v", req.RequestID, err)
		}
		return waitOperation(t, c, op.ID)
	}

	// 1. Conflicting pin (worker b while volume is on agent a) is refused in Plan and Execute, leaving no binding or release.
	reqConflict := Request{DeployRequest: api.DeployRequest{RequestID: "adopt-conflict", Kind: "deploy", App: "web", Adopt: true, Manifest: mConflict}}
	if _, err := c.Plan(ctx, admin, reqConflict); err == nil || err.Error() != movedData || !PublicMessage(movedData) {
		t.Fatalf("Plan adoption with conflicting pin = %v, want %q", err, movedData)
	}
	if op := runAdmin(reqConflict); op.State != "failed" || op.Err != movedData {
		t.Fatalf("Execute adoption with conflicting pin = %s %q, want failed %q", op.State, op.Err, movedData)
	}
	if bindings, err := c.Store.Bindings(ctx, "web"); err != nil || len(bindings) != 0 {
		t.Fatalf("refused adoption wrote bindings: %v, %v", bindings, err)
	}
	if _, err := c.Store.Applied(ctx, "web"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("refused adoption wrote applied release: %v", err)
	}

	// 2. Matching pin (agent a where the volume actually lives) succeeds and records the binding and applied release.
	reqMatch := Request{DeployRequest: api.DeployRequest{RequestID: "adopt-match", Kind: "deploy", App: "web", Adopt: true, Manifest: adoptManifest("a")}}
	if _, err := c.Plan(ctx, admin, reqMatch); err != nil {
		t.Fatalf("Plan adoption with matching pin: %v", err)
	}
	if op := runAdmin(reqMatch); op.State != "succeeded" {
		t.Fatalf("Execute adoption with matching pin = %s %q", op.State, op.Err)
	}
	if bindings, err := c.Store.Bindings(ctx, "web"); err != nil || len(bindings) != 1 || bindings[0].Name != "existing" {
		t.Fatalf("matching adoption bindings = %v, %v", bindings, err)
	}
}
