package deploy

import (
	"context"
	"encoding/json"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// A command hook or a migration has no role and runs where the app's placement says, even when every role names its own
// server (F3). An app placement no server meets is refused by the plan and by the deploy before any change, whichever of
// them the app has: a pre-deploy hook, only a post-deploy hook, or migrations.
func TestTheAppsOwnPlacementIsCheckedForItsCommands(t *testing.T) {
	const refuse = "app web: no ready, active server matches its placement"
	for _, tc := range []struct {
		name string
		add  func(*manifest.App)
	}{
		{"a pre-deploy hook", func(a *manifest.App) { a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"true"}}} }},
		{"only a post-deploy hook", func(a *manifest.App) { a.Hooks.PostDeploy = []manifest.Hook{{Run: []string{"true"}}} }},
		{"migrations", func(a *manifest.App) {
			a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := placedManifest(onLabels(map[string]string{"tier": "gpu"}), true)
			app := m.Apps["web"]
			role := app.Roles["web"]
			role.Placement = onServer("b")
			app.Roles["web"] = role
			tc.add(&app)
			m.Apps["web"] = app
			c, e, _ := placementCluster(t)
			state, opErr, planErr := deployPlaced(t, c, "refused", m)
			if planErr == nil || planErr.Error() != refuse {
				t.Errorf("plan: %v, want %q", planErr, refuse)
			}
			if state != "failed" || opErr != refuse {
				t.Errorf("deploy %s %q, want failed %q", state, opErr, refuse)
			}
			if got := e.changes(); len(got) != 0 {
				t.Errorf("the refused deploy made changes: %q", got)
			}
		})
	}
	// Without commands the app's own placement places nothing, so the roles' servers decide.
	c, _, _ := placementCluster(t)
	m := placedManifest(onLabels(map[string]string{"tier": "gpu"}), true)
	role := m.Apps["web"].Roles["web"]
	role.Placement = onServer("b")
	m.Apps["web"].Roles["web"] = role
	if state, opErr, planErr := deployPlaced(t, c, "placed", m); planErr != nil || state != "succeeded" {
		t.Fatalf("plan %v, deploy %s %q", planErr, state, opErr)
	}
}

// A rollback runs no hook and no migration, so the app's own placement, which only those commands use, does not decide
// it (F8). A deploy of a manifest whose hooks have nowhere to run is refused, and a rollback to a release of that same
// manifest succeeds on the roles' servers.
func TestARollbackSkipsTheCommandPlacementItDoesNotRun(t *testing.T) {
	const refuse = "app web: no ready, active server matches its placement"
	m := placedManifest(onLabels(map[string]string{"tier": "gpu"}), true)
	app := m.Apps["web"]
	role := app.Roles["web"]
	role.Placement = onServer("b")
	app.Roles["web"] = role
	app.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"true"}}}
	m.Apps["web"] = app
	c, _, _ := placementCluster(t)
	if state, opErr, planErr := deployPlaced(t, c, "refused", m); planErr == nil || planErr.Error() != refuse || state != "failed" || opErr != refuse {
		t.Fatalf("deploy: plan %v, operation %s %q, want both refused with %q", planErr, state, opErr, refuse)
	}
	seedManifestRelease(t, c.Store, "first", digestOfLetter("a"), m)
	seedManifestRelease(t, c.Store, "second", digestOfLetter("c"), m)
	req := Request{DeployRequest: api.DeployRequest{RequestID: "back", App: "web", Kind: "rollback"}}
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req); err != nil {
		t.Errorf("rollback plan: %v", err)
	}
	if op := runBound(t, c.Store, c, req); op.State != "succeeded" {
		t.Errorf("rollback %s %q, want it to succeed", op.State, op.Err)
	}
}

// gpuApp is revertManifest with the app's own placement, where its migrations run, on a label no server has. Its role
// web runs on the one server, test.
func gpuApp() manifest.Manifest {
	m := revertManifest()
	m.Servers = map[string]manifest.Server{"test": {SSH: "ops@test"}}
	app := m.Apps["app"]
	app.Placement = onLabels(map[string]string{"tier": "gpu"})
	role := app.Roles["web"]
	role.Placement = onServer("test")
	app.Roles["web"] = role
	m.Apps["app"] = app
	return m
}

// seedSchemaRevert records a release of oldImage that ran old, then a migration by newImage that ran source.
func seedSchemaRevert(t *testing.T, s *state.Store, old, source manifest.Manifest) {
	t.Helper()
	ctx := context.Background()
	for _, r := range []struct {
		id, image string
		m         manifest.Manifest
		out       state.Outcome
	}{
		{"old", oldImage, old, state.Outcome{State: "succeeded"}},
		{"new", newImage, source, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2"}},
	} {
		op, _, err := s.Admit(ctx, state.Admission{RequestID: r.id, ActorID: "admin", Kind: "deploy", App: "app", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(r.m)
		if r.id == "new" {
			journal, _ := json.Marshal(struct {
				Manifest manifest.Manifest `json:"manifest"`
				Image    string            `json:"image"`
			}{source, newImage})
			if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 9000, Kind: "schema_source", Desired: journal}); err != nil {
				t.Fatal(err)
			}
		}
		r.out.Release = &state.Release{App: "app", Digest: r.image, Manifest: raw}
		if err = s.Finish(ctx, op.ID, r.out); err != nil {
			t.Fatal(err)
		}
	}
}

// A schema revert runs its revert commands from the migration's release, so that release's placement decides where they
// can run, and the image it rolls back to runs no command (F8). The rollback release's unmatched command placement is
// no refusal; the migration's is, in the plan and in the operation, before anything changes.
func TestASchemaRevertChecksTheMigrationsCommandPlacement(t *testing.T) {
	const refuse = "app app: no ready, active server matches its placement"
	admin := Actor{ID: "admin", Admin: true}
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}}
	t.Run("the rollback release's placement", func(t *testing.T) {
		s := openStore(t)
		seedSchemaRevert(t, s, gpuApp(), revertManifest())
		f := newRevertFake(s, "", nil)
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
		if _, err := c.Plan(context.Background(), admin, req); err != nil {
			t.Fatalf("plan: %v", err)
		}
	})
	t.Run("the migration's placement", func(t *testing.T) {
		s := openStore(t)
		seedSchemaRevert(t, s, revertManifest(), gpuApp())
		f := newRevertFake(s, "", nil)
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
		if _, err := c.Plan(context.Background(), admin, req); err == nil || err.Error() != refuse {
			t.Errorf("plan: %v, want %q", err, refuse)
		}
		if out := c.runSchemaRevert(context.Background(), state.Operation{}, admin, req); out.State != "failed" || out.Public.Category().Text() != refuse {
			t.Errorf("revert %s %q, want failed %q", out.State, out.Public.Category().Text(), refuse)
		}
		if len(f.calls) != 0 || f.spec != nil || len(f.specs) != 0 {
			t.Errorf("the refused revert changed state: %v", f.calls)
		}
	})
}
