package deploy

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// imageDB is a manifest in which app db is an image app that also carries stateful: true, which validation accepts.
func imageDB() manifest.Manifest {
	one := 1
	return manifest.Manifest{Project: "shop", Network: "kedgr", Apps: map[string]manifest.App{"db": {Kind: "image", Image: "example/web", Stateful: true,
		Deploy: manifest.Deploy{DeployTimeout: testDeployTimeout, DrainTimeout: "1s"},
		Roles:  map[string]manifest.Role{"web": {Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}}}}}
}

// deployCompose admits a deploy of app db and returns its operation once it has finished.
func deployCompose(t *testing.T, c *Controller, actor Actor, req Request) state.Operation {
	t.Helper()
	op, _, err := admit(t, c, context.Background(), actor, req)
	if err != nil {
		t.Fatal(err)
	}
	return waitOperation(t, c, op.ID)
}

// wantDropRefusal asserts err is exactly the drop refusal for app db.
func wantDropRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if r, ok := reason.From(err); !ok || r.Text() != statefulDropBlocker("db").Text() || r.Code() != reason.DeployStatefulStayCompose {
		t.Fatalf("%s: error %v (reason %+v, %v), want %q", what, err, r, ok, statefulDropBlocker("db").Text())
	}
}

// wantDropFailure asserts op failed with exactly the drop refusal for app db.
func wantDropFailure(t *testing.T, what string, op state.Operation) {
	t.Helper()
	if op.State != "failed" || op.Err != statefulDropBlocker("db").Text() {
		t.Fatalf("%s: operation %s %q, want failed %q", what, op.State, op.Err, statefulDropBlocker("db").Text())
	}
}

func appliedID(t *testing.T, s *state.Store) int64 {
	t.Helper()
	r, err := s.Applied(context.Background(), "db")
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

func TestRefuseStatefulDropTable(t *testing.T) {
	ctx := context.Background()
	designated := openStore(t)
	raw, err := json.Marshal(composeApp(true))
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := designated.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = designated.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf(composeFileOne), Manifest: raw}}); err != nil {
		t.Fatal(err)
	}
	missing := composeApp(true)
	missing.Apps = map[string]manifest.App{"other": missing.Apps["db"]}
	rows := []struct {
		name     string
		manifest manifest.Manifest
		refused  bool
	}{
		{"compose and stateful", composeApp(true), false},
		{"compose without stateful", composeApp(false), true},
		{"image with stateful", imageDB(), true},
		{"app missing from the manifest", missing, true},
	}
	for _, store := range []struct {
		name       string
		s          *state.Store
		designated bool
	}{{"designated", designated, true}, {"not designated", openStore(t), false}} {
		c := &Controller{Store: store.s, Environment: "test"}
		for _, row := range rows {
			t.Run(store.name+"/"+row.name, func(t *testing.T) {
				err := c.refuseStatefulDrop(ctx, Request{DeployRequest: api.DeployRequest{App: "db", Manifest: row.manifest}})
				if store.designated && row.refused {
					wantDropRefusal(t, row.name, err)
				} else if err != nil {
					t.Fatalf("%s: error %v, want none", row.name, err)
				}
			})
		}
	}
}

func TestComposeDeployDroppingStatefulIsRefused(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	docker := newComposeDocker()
	c, s := composeController(t, runner, docker)
	ctx := context.Background()
	ci := Actor{ID: "ci"}
	if got := deployCompose(t, c, ci, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first deploy %s: %s", got.State, got.Err)
	}
	first := appliedID(t, s)
	docker.containers = []engine.ComposeContainer{{ID: "c1", Service: "database", ConfigHash: "hash-old-000000000000"}}
	ups := runner.upRuns()

	req := composeReq("drop", composeFileTwo, composeApp(false))
	_, err := c.Plan(ctx, ci, req)
	wantDropRefusal(t, "plan", err)
	wantDropFailure(t, "deploy", deployCompose(t, c, ci, req))

	admin := Actor{ID: "admin", Admin: true}
	req = composeReq("drop-admin", composeFileTwo, composeApp(false))
	req.AllowRecreate = true
	_, err = c.Plan(ctx, admin, req)
	wantDropRefusal(t, "admin plan with --allow-recreate", err)
	wantDropFailure(t, "admin deploy with --allow-recreate", deployCompose(t, c, admin, req))

	if runner.upRuns() != ups {
		t.Fatalf("a refused deploy ran up: %d runs, want %d", runner.upRuns(), ups)
	}
	if got := appliedID(t, s); got != first {
		t.Fatalf("applied release %d, want %d", got, first)
	}
}

func TestDesignatedAppCannotBecomeAnImageApp(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	docker := newComposeDocker()
	c, s := composeController(t, runner, docker)
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	if got := deployCompose(t, c, admin, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first deploy %s: %s", got.State, got.Err)
	}
	first := appliedID(t, s)

	req := Request{DeployRequest: api.DeployRequest{RequestID: "image", App: "db", Version: "sha256:" + strings.Repeat("a", 64), Manifest: imageDB()}}
	_, err := c.Plan(ctx, admin, req)
	wantDropRefusal(t, "plan", err)
	wantDropFailure(t, "deploy", deployCompose(t, c, admin, req))
	docker.mu.Lock()
	spec := docker.spec
	docker.mu.Unlock()
	if spec != nil {
		t.Fatalf("a refused deploy created a Swarm service: %s", spec)
	}
	if got := appliedID(t, s); got != first {
		t.Fatalf("applied release %d, want the Compose release %d", got, first)
	}
}

func TestComposeRollbackToAPreStatefulReleaseIsRefused(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	for _, tc := range []struct {
		id, file string
		stateful bool
	}{{"first", composeFileOne, false}, {"second", composeFileTwo, true}} {
		if got := deployCompose(t, c, admin, composeReq(tc.id, tc.file, composeApp(tc.stateful))); got.State != "succeeded" {
			t.Fatalf("%s: %s %s", tc.id, got.State, got.Err)
		}
	}
	second := appliedID(t, s)
	back := Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "db", Kind: "rollback", Manifest: composeApp(true)}}
	dry := back
	dry.DryRun = true
	_, err := c.Plan(ctx, admin, dry)
	wantDropRefusal(t, "rollback dry run", err)
	wantDropFailure(t, "rollback", deployCompose(t, c, admin, back))
	if got := appliedID(t, s); got != second {
		t.Fatalf("applied release %d, want %d", got, second)
	}
}

func TestRollbackToAnImageReleaseOfADesignatedAppIsRefused(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	raw, err := json.Marshal(imageDB())
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "image", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: "example/web@sha256:" + strings.Repeat("a", 64), Manifest: raw}}); err != nil {
		t.Fatal(err)
	}
	if got := deployCompose(t, c, admin, composeReq("compose", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("compose deploy %s: %s", got.State, got.Err)
	}
	second := appliedID(t, s)
	back := Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "db", Kind: "rollback", Manifest: composeApp(true)}}
	dry := back
	dry.DryRun = true
	_, err = c.Plan(ctx, admin, dry)
	wantDropRefusal(t, "rollback dry run", err)
	wantDropFailure(t, "rollback", deployCompose(t, c, admin, back))
	if got := appliedID(t, s); got != second {
		t.Fatalf("applied release %d, want %d", got, second)
	}
}

func TestAdoptingADesignatedAppAsAnImageAppIsRefused(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, _ := composeController(t, runner, newComposeDocker())
	admin := Actor{ID: "admin", Admin: true}
	if got := deployCompose(t, c, admin, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first deploy %s: %s", got.State, got.Err)
	}
	_, err := c.Plan(context.Background(), admin, Request{DeployRequest: api.DeployRequest{RequestID: "adopt", App: "db", Adopt: true, DryRun: true, Manifest: imageDB()}})
	wantDropRefusal(t, "adoption plan", err)
}

func TestStatefulDropBlockerIsPublic(t *testing.T) {
	if got := statefulDropBlocker("db"); got.Code() != reason.DeployStatefulStayCompose || !PublicMessage(got.Text()) {
		t.Fatalf("%q (code %q) is not public", got.Text(), got.Code())
	}
	if bad := statefulDropBlocker("DB x"); bad != reason.Fixed(reason.OperationFailed) {
		t.Fatalf("invalid app produced %+v, want OperationFailed", bad)
	}
	if PublicMessage("stateful app DB x must stay a stateful Compose app; keep kind: compose and stateful: true, or have an admin run kedgr stateful clear DB x") {
		t.Fatal("invalid app text is public")
	}
}

func TestComposeDryRunIsStableForADesignatedApp(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	docker := newComposeDocker()
	c, _ := composeController(t, runner, docker)
	ci := Actor{ID: "ci"}
	if got := deployCompose(t, c, ci, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first deploy %s: %s", got.State, got.Err)
	}
	docker.containers = []engine.ComposeContainer{{ID: "c1", Service: "database", ConfigHash: "hash-old-000000000000"}}
	req := composeReq("dry", composeFileTwo, composeApp(true))
	req.DryRun = true
	var plans [2][]byte
	for i := range plans {
		p, err := c.Plan(context.Background(), ci, req)
		if err != nil {
			t.Fatal(err)
		}
		if plans[i], err = json.Marshal(p); err != nil {
			t.Fatal(err)
		}
	}
	if string(plans[0]) != string(plans[1]) {
		t.Fatalf("plans differ:\n%s\n%s", plans[0], plans[1])
	}
	if !strings.Contains(string(plans[0]), "would recreate") {
		t.Fatalf("plan %s, want a recreate blocker", plans[0])
	}
}

// prunedRevertFake is revertFake whose migration image has been pruned, so ensureImage would pull it. It counts pulls.
type prunedRevertFake struct {
	*revertFake
	pulls atomic.Int32
}

func (f *prunedRevertFake) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	if ref == newImage {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return f.positiveEngine.InspectImage(ctx, ref)
}

func (f *prunedRevertFake) PullImage(context.Context, string, *engine.RegistryAuth) error {
	f.pulls.Add(1)
	return nil
}

func TestSchemaRevertToAnImageReleaseOfADesignatedAppPullsNothing(t *testing.T) {
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	ctx := context.Background()
	seedDeploy(t, s, "first", oldImage, state.Outcome{State: "succeeded", SchemaBefore: "v0", SchemaAfter: "v1", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "second", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: releaseOf(newImage)})
	// app then became a stateful Compose app, which designates it.
	compose, _ := json.Marshal(manifest.Manifest{Project: "proj", Network: "overlay", Apps: map[string]manifest.App{"app": {Kind: "compose", File: "compose.yaml", Stateful: true}}}) //nolint:errcheck // A literal manifest always marshals.
	seedDeploy(t, s, "compose", "", state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: digestOf("compose"), Manifest: compose}})
	orderSeedTimes(t, dir, "first", "second", "compose")
	if designated, err := s.IsStateful(ctx, "app"); err != nil || !designated {
		t.Fatalf("app designated %v: %v", designated, err)
	}
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true, TargetRelease: releaseID(t, s, oldImage)}}
	op := admitRevert(t, s)
	f := &prunedRevertFake{revertFake: newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v1")}
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}
	admin := Actor{ID: "admin", Admin: true}
	if _, err := c.Plan(ctx, admin, req); err == nil {
		t.Fatalf("dry run succeeded, want %q", statefulDropBlocker("app").Text())
	} else if r, ok := reason.From(err); !ok || r.Text() != statefulDropBlocker("app").Text() || r.Code() != reason.DeployStatefulStayCompose {
		t.Fatalf("dry run: %v (reason %+v, %v), want %q", err, r, ok, statefulDropBlocker("app").Text())
	}
	c.execute(ctx, op, admin, req)
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "failed" || got.Err != statefulDropBlocker("app").Text() {
		t.Fatalf("operation %+v: %v, want failed %q", got, err, statefulDropBlocker("app").Text())
	}
	if n := f.pulls.Load(); n != 0 {
		t.Fatalf("the refused revert pulled %d images", n)
	}
	if acquired, err := s.AcquiredImages(ctx, fallbackNodeID); err != nil || len(acquired) != 0 {
		t.Fatalf("the refused revert recorded acquired images %+v: %v", acquired, err)
	}
}

func TestIngressApplyRecordsTheRefusalOfADesignatedConnectorApp(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	// Before managed ingress, the environment ran a stateful Compose app named like the connector, which designates it.
	compose, _ := json.Marshal(manifest.Manifest{Project: "demo", Network: "overlay", Apps: map[string]manifest.App{manifest.ConnectorAppName: {Kind: "compose", File: "compose.yaml", Stateful: true}}}) //nolint:errcheck // A literal manifest always marshals.
	seed, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "admin", Kind: "deploy", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: manifest.ConnectorAppName, Digest: digestOf("compose"), Manifest: compose}}); err != nil {
		t.Fatal(err)
	}
	want := statefulDropBlocker(manifest.ConnectorAppName).Text()
	m := withIngress(t, `"apps":{"web":{"kind":"image","image":"ghcr.io/acme/web","roles":{"web":`+webRole()+`}}}`)
	if _, err = f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: m, DryRun: true}}); err == nil {
		t.Fatalf("dry run succeeded, want %q", want)
	} else if r, ok := reason.From(err); !ok || r.Text() != want || r.Code() != reason.DeployStatefulStayCompose {
		t.Fatalf("dry run: %v (reason %+v, %v), want %q", err, r, ok, want)
	}
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply", Kind: "ingress", Manifest: m}})
	if op.State != "failed" || op.Err != want {
		t.Fatalf("apply %s %q, want failed %q", op.State, op.Err, want)
	}
}

// A designated app cannot move to another Compose project: the old project would keep running unowned, and another app
// could later claim it and remove its containers as orphans.
func TestDesignatedAppCannotMoveItsComposeProject(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, s := composeController(t, runner, newComposeDocker())
	ctx := context.Background()
	ci, admin := Actor{ID: "ci"}, Actor{ID: "admin", Admin: true}
	if got := deployCompose(t, c, ci, composeReq("first", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("first deploy %s: %s", got.State, got.Err)
	}
	first, ups := appliedID(t, s), runner.upRuns()
	base := composeApp(true)
	original := base.ComposeProject("test", "db")

	moved := composeApp(true)
	db := moved.Apps["db"]
	db.ProjectName = "shop-moved"
	moved.Apps["db"] = db
	want := statefulProjectBlocker("db").Text()
	req := composeReq("move", composeFileOne, moved)
	if _, err := c.Plan(ctx, ci, req); err == nil || err.Error() != want {
		t.Fatalf("plan: %v, want %q", err, want)
	}
	if out, _ := c.runDeploy(ctx, state.Operation{}, ci, req, false); out.State != "failed" || out.Public.Category().Text() != want {
		t.Fatalf("runDeploy: %s %q, want failed %q", out.State, out.Public.Category().Text(), want)
	}
	if op := deployCompose(t, c, ci, req); op.State != "failed" || op.Err != want {
		t.Fatalf("deploy: %s %q, want failed %q", op.State, op.Err, want)
	}
	req = composeReq("move-admin", composeFileOne, moved)
	req.AllowRecreate = true
	if op := deployCompose(t, c, admin, req); op.State != "failed" || op.Err != want {
		t.Fatalf("admin deploy with --allow-recreate: %s %q, want failed %q", op.State, op.Err, want)
	}
	if runner.upRuns() != ups || appliedID(t, s) != first {
		t.Fatalf("a refused move changed the project: %d up runs (want %d), release %d (want %d)", runner.upRuns(), ups, appliedID(t, s), first)
	}

	// The original project stays db's, so another app cannot claim it.
	cache := manifest.App{Kind: "compose", File: "compose.yaml", ProjectName: original, Deploy: manifest.Deploy{DeployTimeout: "30s", DrainTimeout: "5s"}}
	other := Request{DeployRequest: api.DeployRequest{RequestID: "cache", Kind: "deploy", App: "cache", ComposeFile: composeFileOne, DryRun: true,
		Manifest: manifest.Manifest{Project: "shop", Network: "kedgr", Apps: map[string]manifest.App{"cache": cache}}}}
	shared := "Compose project " + original + " is shared by apps cache and db"
	if _, err := c.Plan(ctx, admin, other); err == nil || err.Error() != shared {
		t.Fatalf("another app on the original project: %v, want %q", err, shared)
	}
}

func TestStatefulProjectBlockerIsPublic(t *testing.T) {
	if got := statefulProjectBlocker("db"); got.Code() != reason.DeployStatefulKeepProject || !PublicMessage(got.Text()) {
		t.Fatalf("%q (code %q) is not public", got.Text(), got.Code())
	}
	if bad := statefulProjectBlocker("DB x"); bad != reason.Fixed(reason.OperationFailed) {
		t.Fatalf("invalid app produced %+v, want OperationFailed", bad)
	}
	if PublicMessage("stateful app DB x must keep its Compose project; keep project_name, or have an admin run kedgr stateful clear DB x") {
		t.Fatal("invalid app text is public")
	}
}
