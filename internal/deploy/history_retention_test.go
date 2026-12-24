package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestRollbackReportsRetiredTarget(t *testing.T) {
	s := openDurableStore(t)
	ctx := t.Context()
	m := revertManifest()
	a := m.Apps["app"]
	keep := 2
	a.Deploy.Retain = &keep
	m.Apps["app"] = a
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		op := admitRetentionFixture(t, s, fmt.Sprint(i), "deploy", "app")
		finishRetentionFixture(t, s, op, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: oldImage, Manifest: raw}})
		if i == 0 {
			migration := admitRetentionFixture(t, s, "migration", "deploy", "app")
			source, err := json.Marshal(map[string]any{"manifest": m, "image": newImage})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.RecordIntent(ctx, migration.ID, state.Intent{Kind: "schema_source", Desired: source}); err != nil {
				t.Fatal(err)
			}
			finishRetentionFixture(t, s, migration, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
		}
	}
	peerRaw, err := json.Marshal(apiManifest(nil))
	if err != nil {
		t.Fatal(err)
	}
	peer := admitRetentionFixture(t, s, "peer", "deploy", "api")
	finishRetentionFixture(t, s, peer, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: newDigest, Manifest: peerRaw}})
	current, err := s.Applied(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := s.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	engine1 := &positiveEngine{}
	c := &Controller{Store: s, Engine: engine1, Hosts: hostOf(engine1), Environment: "test"}
	actor := Actor{ID: "admin", Admin: true}
	const want = "rollback release is outside retained history; choose a release from kedgr history"
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RequestID: "rollback-admission", TargetRelease: current.ID - 2}}
	check := func(label string, err error) {
		t.Helper()
		if r, ok := reason.From(err); !ok || r != errReleaseRetired || r.Text() != want {
			t.Errorf("%s = %v, want retired release refusal", label, err)
		}
	}
	_, err = c.Plan(ctx, actor, req)
	check("plan", err)
	_, fresh, err := c.Admit(ctx, actor, req)
	if err := c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	check("admission", err)
	if fresh {
		t.Error("admitted a rollback to a retired release")
	}
	op := admitRetentionFixture(t, s, "rollback-worker", "rollback", "app")
	c.execute(ctx, op, actor, req)
	if finished, err := s.Operation(ctx, op.ID); err != nil || finished.State != "failed" || finished.Err != want || !PublicMessage(want) {
		t.Errorf("worker = %s, %q, error %v, want a public retired release refusal", finished.State, finished.Err, err)
	}
	schema := req
	schema.RevertSchema = true
	_, err = c.schemaRevertPlan(ctx, schema)
	check("explicit schema target", err)
	schema.RequestID = "schema-admission"
	_, fresh, err = c.Admit(ctx, actor, schema)
	if err := c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	check("explicit schema admission", err)
	if fresh {
		t.Error("admitted a schema revert to a retired release")
	}
	for _, id := range []int64{foreign.ID, current.ID + 100} {
		other := req
		other.TargetRelease = id
		if _, err := c.selectRollback(ctx, other); err == nil || err.Error() != "rollback release unavailable" {
			t.Errorf("unavailable release %d = %v", id, err)
		}
	}
	schema.TargetRelease = current.ID
	if _, err := c.schemaRevertPlan(ctx, schema); !errors.Is(err, errTargetMissing) {
		t.Errorf("invalid retained schema target = %v", err)
	}
	if applied, err := s.Applied(ctx, "app"); err != nil || applied.ID != current.ID {
		t.Fatalf("applied after refusals = %d, error %v", applied.ID, err)
	}
}

func TestRetiredTargetsUseTheSameRefusal(t *testing.T) {
	s := openDurableStore(t)
	ctx := t.Context()
	keep := 1
	m := apiManifest(func(_ *manifest.Manifest, a *manifest.App) { a.Deploy.Retain = &keep })
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var releases []int64
	for _, request := range []string{"first", "second"} {
		op := admitRetentionFixture(t, s, request, "deploy", "api")
		finishRetentionFixture(t, s, op, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: newDigest, Manifest: raw}})
		release, err := s.Applied(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release.ID)
	}
	retired, current := releases[0], releases[1]
	c := &Controller{Store: s}
	actor := Actor{ID: "admin", Admin: true}
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api"}}
	assertRetired := func(label string, err error) {
		t.Helper()
		if !errors.Is(err, errReleaseRetired) {
			t.Errorf("%s = %v, want %q", label, err, errReleaseRetired)
		}
	}
	_, err = c.Plan(ctx, actor, req)
	assertRetired("implicit rollback", err)
	adopting := req
	adopting.Adopt, adopting.DryRun, adopting.RequestID = true, true, "preview"
	_, err = c.Plan(ctx, actor, adopting)
	assertRetired("adopting rollback", err)
	if _, err := s.OperationForRequest(ctx, "preview"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("dry run recorded an operation: %v", err)
	}
	_, err = c.DiffReleases(ctx, "api", retired, 0)
	assertRetired("diff of retired release", err)
	_, err = c.DiffReleases(ctx, "api", current, retired)
	assertRetired("diff against retired base", err)
	_, err = c.DiffReleases(ctx, "api", current, current+1)
	var public *api.Error
	if want := fmt.Sprintf("release %d is not a release of app api", current+1); !errors.As(err, &public) || public.Status != http.StatusBadRequest || public.Code != "operation_failed" || public.Message != want {
		t.Errorf("diff of unknown base = %T (%v), want HTTP 400 operation_failed / %q", err, err, want)
	}
	req.TargetRelease, req.RevertSchema = retired, true
	_, err = c.Plan(ctx, actor, req)
	assertRetired("schema rollback without a recorded migration", err)
	if _, _, err := c.Admit(ctx, actor, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api", RevertSchema: true, TargetRelease: retired, RequestID: "schema"}}); !errors.Is(err, errReleaseRetired) {
		// On regression the worker may have started, so join it before closing the store.
		if drainErr := c.Drain(ctx); drainErr != nil {
			t.Fatal(drainErr)
		}
		t.Errorf("schema admission without a recorded migration = %v", err)
	}
	remove := admitRetentionFixture(t, s, "remove", "remove", "api")
	if err := s.ForgetApp(ctx, remove.ID, "api"); err != nil {
		t.Fatal(err)
	}
	finishRetentionFixture(t, s, remove, state.Outcome{State: "succeeded"})
	req.RevertSchema = false
	_, err = c.Plan(ctx, actor, req)
	assertRetired("rollback after app removal", err)
	req.TargetRelease = current + 1
	if _, err := c.Plan(ctx, actor, req); err == nil || err.Error() != "applied release unavailable" {
		t.Errorf("rollback of unknown release after removal = %v", err)
	}

	app := m.Apps["api"]
	app.Migrations = revertManifest().Apps["app"].Migrations
	m.Apps["api"] = app
	source, err := json.Marshal(map[string]any{"manifest": m, "image": newImage})
	if err != nil {
		t.Fatal(err)
	}
	migration := admitRetentionFixture(t, s, "migration", "deploy", "api")
	if err := s.RecordIntent(ctx, migration.ID, state.Intent{Kind: "schema_source", Desired: source}); err != nil {
		t.Fatal(err)
	}
	finishRetentionFixture(t, s, migration, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2",
		Release: &state.Release{App: "api", Digest: newDigest, Manifest: raw}})
	_, err = c.schemaRevertPlan(ctx, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api", RevertSchema: true}})
	assertRetired("implicit schema rollback", err)
}

func TestHistoryDiffReportsExpiredPredecessor(t *testing.T) {
	s := openStore(t)
	ctx := t.Context()
	c := &Controller{Store: s}
	keep := 2
	m := apiManifest(func(_ *manifest.Manifest, a *manifest.App) { a.Deploy.Retain = &keep })
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var releases []int64
	for i := range 3 {
		op := admitRetentionFixture(t, s, fmt.Sprint(i), "deploy", "api")
		finishRetentionFixture(t, s, op, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: newDigest, Manifest: raw}})
		r, err := s.Applied(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, r.ID)
		if i == 0 {
			if diff, err := c.DiffReleases(ctx, "api", r.ID, 0); err != nil || !diff.New {
				t.Fatalf("first-ever release diff = %+v, error %v", diff, err)
			}
		}
	}
	want := errReleaseRetired.Text()
	if diff, err := c.DiffReleases(ctx, "api", releases[1], 0); err == nil || err.Error() != want {
		t.Errorf("oldest retained release diff = %+v, error %v, want %q", diff, err, want)
	}
	if diff, err := c.DiffReleases(ctx, "api", releases[2], 0); err != nil || !diff.Same {
		t.Errorf("implicit retained predecessor diff = %+v, error %v", diff, err)
	}
}

func admitRetentionFixture(t *testing.T, s *state.Store, request, kind, app string) state.Operation {
	t.Helper()
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: request, ActorID: "a", Kind: kind, App: app, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func finishRetentionFixture(t *testing.T, s *state.Store, op state.Operation, out state.Outcome) {
	t.Helper()
	if err := s.Finish(t.Context(), op.ID, out); err != nil {
		t.Fatal(err)
	}
}

func TestRetentionPreservesRecoveryAndRollbackSources(t *testing.T) {
	s := openDurableStore(t)
	ctx := t.Context()
	compose := admitRetentionFixture(t, s, "compose", "deploy", "db")
	if err := s.RecordIntent(ctx, compose.ID, state.Intent{Kind: "compose_source", Desired: []byte(`{"compose_file":"services: {db: {image: alpine}}"}`)}); err != nil {
		t.Fatal(err)
	}
	m := []byte(`{"project":"demo","apps":{"db":{"kind":"compose","file":"compose.yaml","deploy":{"retain":1}}}}`)
	finishRetentionFixture(t, s, compose, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Manifest: m}})
	restart := admitRetentionFixture(t, s, "compose-restart", "restart", "db")
	finishRetentionFixture(t, s, restart, state.Outcome{State: "succeeded"})
	migration := admitRetentionFixture(t, s, "migration", "deploy", "app")
	source, err := json.Marshal(map[string]any{"manifest": revertManifest(), "image": newImage})
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []state.Intent{
		{Ordinal: 1, Kind: "schema_source", Desired: source},
		{Ordinal: 2, Kind: "update", Before: []byte(`{"Name":"prior"}`), Desired: []byte(`{"Name":"migration"}`)},
	} {
		if err := s.RecordIntent(ctx, migration.ID, i); err != nil {
			t.Fatal(err)
		}
	}
	finishRetentionFixture(t, s, migration, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
	for i := range 6 {
		op := admitRetentionFixture(t, s, fmt.Sprint(i), "restart", "app")
		finishRetentionFixture(t, s, op, state.Outcome{State: "succeeded"})
	}
	engine2 := &positiveEngine{}
	c := Controller{Store: s, Engine: engine2, Hosts: hostOf(engine2), Environment: "test"}
	if file, err := c.composeSource(ctx, compose.ID); err != nil || file != "services: {db: {image: alpine}}" {
		t.Errorf("Compose source = %q, error %v", file, err)
	}
	if plan, err := c.schemaRevertPlan(ctx, Request{DeployRequest: api.DeployRequest{App: "app"}}); err != nil || plan.Source.ID != migration.ID || plan.Target != "v1" {
		t.Errorf("schema revert source %s target %s, error %v", plan.Source.ID, plan.Target, err)
	}
	if intents, err := s.Intents(ctx, migration.ID); err != nil || len(intents) != 1 || intents[0].Kind != "schema_source" {
		t.Errorf("migration has %d retained intents, want only schema_source, error %v", len(intents), err)
	}
	stuck := admitRetentionFixture(t, s, "stuck", "restart", "app")
	if err := s.RecordIntent(ctx, stuck.ID, state.Intent{Kind: "update", Desired: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	finishRetentionFixture(t, s, stuck, state.Outcome{State: "recovery_required"})
	if report, err := c.ResolveRecovery(ctx, Actor{ID: "a", Admin: true}, stuck.ID, "inspected", true); err != nil || report.OperationID != stuck.ID || len(report.Steps) != 1 || report.Resolved {
		t.Fatalf("recovery report %+v, error %v", report, err)
	}
	if active, err := s.Active(ctx); err != nil || active.ID != stuck.ID {
		t.Fatalf("recovery lock: %+v, error %v", active, err)
	}
}

func restartMaintenanceFixture(t *testing.T) (*Controller, *recordingObserver, *sql.DB, string, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	ctx := t.Context()
	first := admitRetentionFixture(t, s, "deploy", "deploy", "app")
	finishRetentionFixture(t, s, first, state.Outcome{State: "succeeded", Release: &state.Release{App: "app", Digest: oldImage, Manifest: []byte(operationsReleaseManifest), Bindings: []state.Binding{{App: "app", Role: "web", Name: "app-web", ServiceID: "id"}}}})
	old := admitRetentionFixture(t, s, "old", "restart", "app")
	if err := s.RecordIntent(ctx, old.ID, state.Intent{Kind: "retention-fixture", Desired: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	finishRetentionFixture(t, s, old, state.Outcome{State: "succeeded"})
	next := admitRetentionFixture(t, s, "next", "restart", "app")
	finishRetentionFixture(t, s, next, state.Outcome{State: "succeeded"})
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	obs := &recordingObserver{}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil)).With("project", "proj", "environment", "test")
	e := &positiveEngine{spec: []byte(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Image":"example/app:tag"}},"Mode":{"Replicated":{"Replicas":1}}}`)}
	c := &Controller{Engine: e, Hosts: hostOf(e), Store: s, Environment: "test", Observer: obs, Log: logger}
	t.Cleanup(func() {
		if err := c.Drain(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return c, obs, db, old.ID, &output
}

func TestMaintenanceFailureReportsCommittedRestartOnce(t *testing.T) {
	c, obs, db, old, output := restartMaintenanceFixture(t)
	if _, err := db.Exec(`CREATE TRIGGER fail_retention BEFORE DELETE ON intents WHEN OLD.kind='retention-fixture' BEGIN SELECT RAISE(ABORT,'fixture cleanup error'); END`); err != nil {
		t.Fatal(err)
	}
	op := admitAndDrain(t, c, Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: "app"}})
	if op.State != "succeeded" || len(obs.ended) != 1 || obs.ended[0].OperationID != op.ID || obs.ended[0].State != op.State {
		t.Fatalf("committed restart %s, ends %+v", op.State, obs.ended)
	}
	const notice = "operation committed with history cleanup pending"
	checkLogs := func(count int, op state.Operation) {
		t.Helper()
		for _, tc := range []struct{ message, state string }{{notice, ""}, {"operation ended", op.State}} {
			records := localLogs(t, output, tc.message)
			if len(records) != count {
				t.Errorf("found %d %q records, want %d\n%s", len(records), tc.message, count, output)
				continue
			}
			assertLocalOperation(t, records[count-1], op, "proj", "test", "admin", tc.state)
		}
		if strings.Contains(output.String(), "fixture cleanup error") {
			t.Error("history cleanup error text reached the local log")
		}
	}
	checkLogs(1, op)
	ctx := t.Context()
	if _, err := c.Store.Active(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("restart held the lock: %v", err)
	}
	if intents, err := c.Store.Intents(ctx, old); err != nil || len(intents) != 1 {
		t.Fatalf("failed maintenance did not preserve old evidence: %v, %v", intents, err)
	}
	later := admitAndDrain(t, c, Request{DeployRequest: api.DeployRequest{RequestID: "later", Kind: "restart", App: "app"}})
	if later.State != "succeeded" || len(obs.ended) != 2 || obs.ended[1].OperationID != later.ID {
		t.Fatalf("persistent maintenance failure: restart %s, ends %v", later.State, obs.ended)
	}
	checkLogs(2, later)
	if _, err := db.Exec(`DROP TRIGGER fail_retention`); err != nil {
		t.Fatal(err)
	}
	fresh := admitRetentionFixture(t, c.Store, "fresh", "restart", "app")
	if intents, err := c.Store.Intents(ctx, old); err != nil || len(intents) != 1 {
		t.Fatalf("admission changed pending evidence: %v, %v", intents, err)
	}
	finishRetentionFixture(t, c.Store, fresh, state.Outcome{State: "succeeded"})
	if intents, err := c.Store.Intents(ctx, old); err != nil || len(intents) != 0 {
		t.Fatalf("terminal write did not retry pending cleanup: %v, %v", intents, err)
	}
	if len(obs.ended) != 2 {
		t.Fatalf("duplicate reporting: %v", obs.ended)
	}
	checkLogs(2, later)
}

func TestUncommittedOutcomeSendsNoTerminalEvent(t *testing.T) {
	c, obs, db, _, output := restartMaintenanceFixture(t)
	if _, err := db.Exec(`CREATE TRIGGER fail_outcome BEFORE UPDATE OF state ON operations WHEN OLD.state='running' BEGIN SELECT RAISE(ABORT,'fixture outcome error'); END`); err != nil {
		t.Fatal(err)
	}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "admin"}, Request{DeployRequest: api.DeployRequest{RequestID: "restart", Kind: "restart", App: "app"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	if err := c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	op, err = c.Store.Operation(context.Background(), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if op.State != "running" || len(obs.ended) != 0 || len(localLogs(t, output, "operation ended")) != 0 ||
		len(localLogs(t, output, "operation committed with history cleanup pending")) != 0 {
		t.Fatalf("uncommitted restart %s, ends %+v, logs %s", op.State, obs.ended, output)
	}
}
