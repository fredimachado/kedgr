package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

var (
	oldImage   = "docker.io/example/app@sha256:" + strings.Repeat("a", 64)
	newImage   = "docker.io/example/app@sha256:" + strings.Repeat("b", 64)
	newerImage = "docker.io/example/app@sha256:" + strings.Repeat("c", 64)
)

// revertManifest declares the migrations every fixture release carries.
func revertManifest() manifest.Manifest {
	one := 1
	return manifest.Manifest{Project: "proj", Network: "overlay", Apps: map[string]manifest.App{"app": {Kind: "image", Image: "example/app", Deploy: manifest.Deploy{DeployTimeout: testDeployTimeout, DrainTimeout: "1s"}, Roles: map[string]manifest.Role{"web": {Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}}, Migrations: &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}, Revert: []string{"migrate", "down", "{target}"}}}}}
}

// revertFake runs one-offs through hookEngine and serves one service through positiveEngine.
type revertFake struct {
	*positiveEngine
	*hookEngine
	atOneOff []string // live service spec seen when each one-off container is created
}

func (f *revertFake) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	f.atOneOff = append(f.atOneOff, string(f.spec))
	return f.hookEngine.CreateContainer(ctx, name, spec)
}

// newRevertFake scripts the exit code of each one-off and the version output lines.
func newRevertFake(s *state.Store, op string, exits []int, logs ...string) *revertFake {
	h := &hookEngine{store: s, op: op, exits: exits}
	for _, l := range logs {
		h.logs = append(h.logs, []byte(l+"\n"))
	}
	return &revertFake{positiveEngine: &positiveEngine{}, hookEngine: h}
}

// admitRevert admits a schema revert through the store, as the agent does before it executes one.
func admitRevert(t *testing.T, s *state.Store) state.Operation {
	t.Helper()
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "revert", ActorID: "admin", Kind: "rollback", App: "app", PublicRequest: json.RawMessage(`{"app":"app","revert_schema":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

// seedDeploy admits and finishes a deploy. A non-empty image journals the migration source as execute does.
func seedDeploy(t *testing.T, s *state.Store, requestID, image string, out state.Outcome) {
	t.Helper()
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: requestID, ActorID: "admin", Kind: "deploy", App: "app", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if image != "" {
		source, _ := json.Marshal(struct {
			Manifest manifest.Manifest `json:"manifest"`
			Image    string            `json:"image"`
		}{revertManifest(), image})
		if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 9000, Kind: "schema_source", Desired: source}); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Finish(ctx, op.ID, out); err != nil {
		t.Fatal(err)
	}
}

// orderSeedTimes gives timestamp comparisons distinct persisted values.
func orderSeedTimes(t *testing.T, dir string, requests ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for i, request := range requests {
		timestamp := int64(i+1) * 1000
		if _, err := db.Exec(`UPDATE operations SET started=? WHERE request_id=?`, timestamp, request); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE releases SET created=? WHERE operation_id=(SELECT id FROM operations WHERE request_id=?)`, timestamp, request); err != nil {
			t.Fatal(err)
		}
	}
}

// releaseOf is the release a successful deploy of image records.
func releaseOf(image string, bindings ...state.Binding) *state.Release {
	raw, _ := json.Marshal(revertManifest())
	return &state.Release{App: "app", Digest: image, Manifest: raw, Bindings: bindings}
}

func releaseID(t *testing.T, s *state.Store, image string) int64 {
	t.Helper()
	history, err := s.History(context.Background(), "app")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range history {
		if r.Digest == image {
			return r.ID
		}
	}
	t.Fatalf("no release for %s", image)
	return 0
}

func TestSchemaRevertRunsFromFailedMigrationImage(t *testing.T) {
	s := openStore(t)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "bad", newImage, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
	op := admitRevert(t, s)
	f := newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v1")
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil || got.State != "succeeded" || got.SchemaBefore != "v2" || got.SchemaAfter != "v1" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	if f.spec != nil {
		t.Fatal("service was written")
	}
	if len(f.specs) != 3 || !strings.Contains(string(f.specs[1]), `"Image":"`+newImage+`"`) || !strings.Contains(string(f.specs[1]), `"Cmd":["down","v1"]`) {
		t.Fatalf("revert container: %s", f.specs)
	}
}

func TestSchemaRevertPlansImageRollbackFirst(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "new", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: releaseOf(newImage)})
	f := newRevertFake(s, "", nil)
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	sr, err := c.schemaRevertPlan(ctx, Request{DeployRequest: api.DeployRequest{App: "app", RevertSchema: true}})
	if err != nil || sr.Target != "v1" || sr.Image == nil || sr.Image.Digest != oldImage || sr.Prepared.Image != newImage || !reflect.DeepEqual(sr.Revert, []string{"migrate", "down", "v1"}) {
		t.Fatalf("plan %+v: %v", sr, err)
	}
	plan, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	if err != nil || plan.Image != oldImage || plan.SchemaRevert == nil || plan.SchemaRevert.Target != "v1" || plan.SchemaRevert.SourceImage != newImage || plan.SchemaRevert.RollbackRelease != sr.Image.ID || plan.RollbackRelease != 0 {
		t.Fatalf("dry run %+v: %v", plan, err)
	}
	// The image rollback of a revert adopts when asked, so its plan makes the adoption's checks of the stored release.
	_, err = c.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true, Adopt: true, DryRun: true, RequestID: "preview"}})
	if !errors.Is(err, errAdoptServiceName) {
		t.Fatalf("adopting dry run: %v, want %q", err, errAdoptServiceName)
	}
	if _, err := s.OperationForRequest(ctx, "preview"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("dry run recorded an operation: %v", err)
	}
	if len(f.calls) != 0 || f.spec != nil {
		t.Fatalf("dry run changed state: %v", f.calls)
	}
}

// An adoption's own plan accepts a bound service that was recreated under its name; the revert does not.
func TestAdoptingSchemaRevertRefusesRecreatedBoundService(t *testing.T) {
	s := openStore(t)
	ctx := t.Context()
	admin := Actor{ID: "admin", Admin: true}
	m := revertManifest()
	app := m.Apps["app"]
	role := app.Roles["web"]
	role.Service = "existing"
	app.Roles["web"] = role
	m.Apps["app"] = app
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	release := func(image string) *state.Release {
		return &state.Release{App: "app", Digest: image, Manifest: raw, Bindings: []state.Binding{{App: "app", Role: "web", Name: "existing", ServiceID: "replaced"}}}
	}
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: release(oldImage)})
	seedDeploy(t, s, "new", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: release(newImage)})
	live, err := json.Marshal(map[string]any{
		"Name": "existing",
		"Mode": map[string]any{"Replicated": map[string]any{"Replicas": 1}},
		"TaskTemplate": map[string]any{
			"ContainerSpec": map[string]any{"Image": oldImage, "Healthcheck": map[string]any{"Test": []any{"CMD", "true"}}},
			"Networks":      []any{map[string]any{"Target": "net"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newRevertFake(s, "", nil)
	f.spec = live
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true, Adopt: true, DryRun: true, RequestID: "preview"}}
	if plan, err := c.Plan(ctx, admin, req); !errors.Is(err, errBoundService) {
		t.Errorf("dry run %+v: %v, want %q", plan, err, errBoundService)
	}
	if _, err := s.OperationForRequest(ctx, "preview"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("dry run recorded an operation: %v", err)
	}
	req.DryRun, req.RequestID = false, "revert"
	op := admitRevert(t, s)
	c.execute(ctx, op, admin, req)
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "failed" || got.Err != errBoundService.Text() {
		t.Fatalf("operation %s %q, error %v, want failed %q", got.State, got.Err, err, errBoundService.Text())
	}
	if len(f.calls) != 0 || string(f.spec) != string(live) {
		t.Fatalf("refused revert changed state: %v", f.calls)
	}
}

func TestSchemaRevertRefusesComposeRollback(t *testing.T) {
	want := errRevertCompose
	for _, target := range []string{"implicit", "explicit"} {
		t.Run(target, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, s := composeControllerWithStore(t, runner, newComposeDocker(), openStoreAt(t, dir))
			actor := Actor{ID: "admin", Admin: true}

			cacheFile := strings.ReplaceAll(composeFileOne, "database:", "cache:")
			cache := admitRetentionFixture(t, s, "cache-compose", "deploy", "cache")
			source, err := json.Marshal(map[string]string{"compose_file": cacheFile, "project": "shared"})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.RecordIntent(ctx, cache.ID, state.Intent{Ordinal: composeSourceOrdinal, Kind: "compose_source", Name: "shared", Desired: source}); err != nil {
				t.Fatal(err)
			}
			cacheManifest := json.RawMessage(`{"project":"shop","network":"kedgr","apps":{"cache":{"kind":"compose","file":"compose.yaml","project_name":"shared"}}}`)
			finishRetentionFixture(t, s, cache, state.Outcome{State: "succeeded", Release: &state.Release{App: "cache", Digest: digestOf(cacheFile), Manifest: cacheManifest}})
			old, err := s.Applied(ctx, "cache")
			if err != nil {
				t.Fatal(err)
			}

			m := revertManifest()
			m.Apps = map[string]manifest.App{"cache": m.Apps["app"]}
			source, err = json.Marshal(map[string]any{"manifest": m, "image": newImage})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			migration := admitRetentionFixture(t, s, "cache-image", "deploy", "cache")
			if err := s.RecordIntent(ctx, migration.ID, state.Intent{Ordinal: 9000, Kind: "schema_source", Desired: source}); err != nil {
				t.Fatal(err)
			}
			finishRetentionFixture(t, s, migration, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: &state.Release{App: "cache", Digest: newImage, Manifest: raw}})
			orderSeedTimes(t, dir, "cache-compose", "cache-image")

			db := composeApp(true)
			app := db.Apps["db"]
			app.ProjectName = "shared"
			db.Apps["db"] = app
			if op := deployCompose(t, c, actor, composeReq("db", composeFileTwo, db)); op.State != "succeeded" {
				t.Fatalf("deploy db: %s %q", op.State, op.Err)
			}
			dbRelease := appliedID(t, s)
			if designated, err := s.IsStateful(ctx, "db"); err != nil || !designated {
				t.Fatalf("db designation: %v, %v", designated, err)
			}
			reservations := 0
			c.Reserve = func(context.Context, []state.Claim) ([]state.Claim, error) {
				reservations++
				return nil, nil
			}
			req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "cache", RevertSchema: true}}
			if target == "explicit" {
				req.TargetRelease = old.ID
			}
			if _, err := c.Plan(ctx, actor, req); !errors.Is(err, want) {
				t.Errorf("plan error = %v, want %q", err, want)
			}
			op := admitRetentionFixture(t, s, "revert", "rollback", "cache")
			c.execute(ctx, op, actor, req)
			got, err := s.Operation(ctx, op.ID)
			if err != nil || got.State != "failed" || got.Err != want.Text() || got.Reason != want.Text() {
				t.Errorf("run = %s %q %q, error %v, want failed %q", got.State, got.Err, got.Reason, err, want)
			}
			if got.Public.Category().Code() != reason.RollbackRevertCompose || got.Public.Reason().Code() != reason.RollbackRevertCompose {
				t.Errorf("Public codes = (%q, %q), want %q", got.Public.Category().Code(), got.Public.Reason().Code(), reason.RollbackRevertCompose)
			}
			if runner.upRuns() != 1 || reservations != 0 {
				t.Errorf("Compose up ran %d times total, want only the db deploy, and got %d reservations during revert, want zero", runner.upRuns(), reservations)
			}
			file, err := os.ReadFile(filepath.Join(c.composeDir("shared"), "compose.yaml"))
			if err != nil || string(file) != composeFileTwo || appliedID(t, s) != dbRelease {
				t.Errorf("db release or Compose file changed: file %q, error %v", file, err)
			}
		})
	}
	if !PublicMessage(want.Text()) {
		t.Errorf("refusal %q is not public", want)
	}
}

func TestSchemaRevertRefusesNewerReleaseWithoutTarget(t *testing.T) {
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "new", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: releaseOf(newImage)})
	seedDeploy(t, s, "newer", "", state.Outcome{State: "succeeded", Release: releaseOf(newerImage)})
	orderSeedTimes(t, dir, "old", "new", "newer")
	engine1 := newRevertFake(s, "", nil)
	c := &Controller{Engine: engine1, Hosts: hostOf(engine1), Store: s, Environment: "test"}
	if _, err := c.schemaRevertPlan(context.Background(), Request{DeployRequest: api.DeployRequest{App: "app", RevertSchema: true}}); !errors.Is(err, errNewerRelease) {
		t.Fatalf("newer release accepted: %v", err)
	}
}

func TestSchemaRevertTargetNeedsRecordedState(t *testing.T) {
	s := openStore(t)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "new", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: releaseOf(newImage)})
	engine2 := newRevertFake(s, "", nil)
	c := &Controller{Engine: engine2, Hosts: hostOf(engine2), Store: s, Environment: "test"}
	if _, err := c.schemaRevertPlan(context.Background(), Request{DeployRequest: api.DeployRequest{App: "app", RevertSchema: true, TargetRelease: releaseID(t, s, oldImage)}}); !errors.Is(err, errTargetMissing) {
		t.Fatalf("release without a recorded schema accepted as target: %v", err)
	}
}

func TestSchemaRevertToTargetsRecordedRelease(t *testing.T) {
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	seedDeploy(t, s, "first", oldImage, state.Outcome{State: "succeeded", SchemaBefore: "v0", SchemaAfter: "v1", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "second", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: releaseOf(newImage)})
	orderSeedTimes(t, dir, "first", "second")
	engine3 := newRevertFake(s, "", nil)
	c := &Controller{Engine: engine3, Hosts: hostOf(engine3), Store: s, Environment: "test"}
	sr, err := c.schemaRevertPlan(context.Background(), Request{DeployRequest: api.DeployRequest{App: "app", RevertSchema: true, TargetRelease: releaseID(t, s, oldImage)}})
	if err != nil || sr.Target != "v1" || sr.Image == nil || sr.Image.Digest != oldImage || sr.Prepared.Image != newImage {
		t.Fatalf("plan %+v: %v", sr, err)
	}
}

func TestSchemaRevertReportsUnreachedTarget(t *testing.T) {
	s := openStore(t)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "bad", newImage, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
	op := admitRevert(t, s)
	f := newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v3")
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil || got.State != "failed" || got.Err != "schema revert did not reach target" || got.SchemaBefore != "v2" || got.SchemaAfter != "v3" {
		t.Fatalf("operation %+v: %v", got, err)
	}
}

func TestSchemaRevertPlanRequiresAdminWithoutMutation(t *testing.T) {
	s := openStore(t)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "bad", newImage, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
	f := newRevertFake(s, "", nil)
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}}
	if _, err := c.Plan(context.Background(), Actor{ID: "user"}, req); !errors.Is(err, errAdminRequired) {
		t.Fatalf("non-admin dry run: %v", err)
	}
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(plan); !strings.Contains(string(b), `"roles":[]`) {
		t.Fatalf("revert-only plan roles: %s", b)
	}
	if _, err := c.rollbackRequest(context.Background(), req); err == nil {
		t.Fatal("plain rollback accepted the schema flag")
	}
	if len(f.calls) != 0 || f.spec != nil {
		t.Fatalf("dry run changed state: %v", f.calls)
	}
}

func TestSchemaRevertUncertainKeepsLock(t *testing.T) {
	s := openDurableStore(t)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "bad", newImage, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
	op := admitRevert(t, s)
	f := newRevertFake(s, op.ID, []int{0}, "v2")
	f.failStartAt = 2 // the migration_revert container is never confirmed started
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil || got.State != "recovery_required" || got.Err != "schema revert outcome uncertain" || got.SchemaBefore != "v2" || got.SchemaAfter != "" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	lock, err := s.Lock(context.Background())
	if err != nil || lock.OperationID != op.ID {
		t.Fatalf("lock released: %+v %v", lock, err)
	}
}

func TestSchemaRevertRollsBackImageBeforeRevert(t *testing.T) {
	s := openStore(t)
	role := revertManifest().Apps["app"].Roles["web"]
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	binding := state.Binding{App: "app", Role: "web", Name: "proj-app-web", ServiceID: "id"}
	seedDeploy(t, s, "new", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: releaseOf(newImage, binding)})
	live, err := serviceSpec("test", "proj", "app", "web", (&manifest.Manifest{Project: "proj"}).ServiceName("test", "app", "web"), "prior", "net", newImage, func(v string) string { return (&manifest.Manifest{Project: "proj"}).VolumeName("test", v) }, nil, role, manifest.Anywhere{}, "start-first", "1s", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	op := admitRevert(t, s)
	f := newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v1")
	f.spec = live
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil || got.State != "succeeded" || got.SchemaBefore != "v2" || got.SchemaAfter != "v1" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	applied, err := s.Applied(context.Background(), "app")
	if err != nil || applied.Digest != oldImage {
		t.Fatalf("applied %+v: %v", applied, err)
	}
	if len(f.atOneOff) != 3 || !strings.Contains(f.atOneOff[0], oldImage) || strings.Contains(f.atOneOff[0], newImage) {
		t.Fatalf("revert ran before the image rollback: %v", f.atOneOff)
	}
	if !strings.Contains(string(f.specs[1]), newImage) {
		t.Fatalf("revert did not run from the migration image: %s", f.specs[1])
	}
}

// prunedMigrationImage is a revert fake whose host no longer holds the migration's image until it pulls it, and counts
// its pulls.
type prunedMigrationImage struct {
	*revertFake
	mu    sync.Mutex
	pulls []string
}

func (p *prunedMigrationImage) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	p.mu.Lock()
	pulled := slices.Contains(p.pulls, ref)
	p.mu.Unlock()
	if ref == newImage && !pulled {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return p.revertFake.InspectImage(ctx, ref) //nolint:staticcheck // The promoted method would recurse into this fake.
}

func (p *prunedMigrationImage) PullImage(_ context.Context, ref string, _ *engine.RegistryAuth) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pulls = append(p.pulls, ref)
	return nil
}

// A schema revert that rolls the image back checks the rollback target's placement, and the helper its readiness needs,
// before it reserves names or pulls the migration's image, so a refused target pulls nothing and records nothing as
// acquired.
func TestSchemaRevertChecksTheTargetPlacementFirst(t *testing.T) {
	ctx := context.Background()
	onB := revertManifest()
	onB.Servers = map[string]manifest.Server{"b": {SSH: "ops@b"}}
	app := onB.Apps["app"]
	app.Placement = onServer("b")
	onB.Apps["app"] = app
	ready := revertManifest()
	role := ready.Apps["app"].Roles["web"]
	role.Port, role.Readiness = 8080, &manifest.Readiness{Path: "/healthz"}
	ready.Apps["app"].Roles["web"] = role
	joined := newAttachNodes().nodes
	drained := newAttachNodes().nodes
	drained[0].Availability = "drain"
	for _, tc := range []struct {
		name           string
		target, source manifest.Manifest
		nodes          []engine.Node
		want           string
	}{
		{"a server that has not joined", onB, revertManifest(), joined[:1], "app app: server b has not joined the cluster; set it up with kedgr setup"},
		// The revert commands run on b, so only the target's readiness needs the agent's drained server a.
		{"readiness without a helper", ready, onB, drained, drainedText("a")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t)
			seedSchemaRevert(t, s, tc.target, tc.source)
			op := admitRevert(t, s)
			f := &prunedMigrationImage{revertFake: newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v1")}
			reserved := 0
			c := &Controller{
				Engine: struct {
					*prunedMigrationImage
					*attachNodes
				}{f, &attachNodes{nodes: tc.nodes}},
				Hosts:   namedServers{agent: "a", hosts: map[string]Host{"a": f, "b": f}, nodes: map[string]string{netNodeA: "a", netNodeB: "b"}},
				Reacher: &fakeReacher{}, Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold(),
				Reserve: func(_ context.Context, claims []state.Claim) ([]state.Claim, error) { reserved++; return claims, nil },
			}
			admin, req := Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true, DryRun: true}}
			if _, err := c.Plan(ctx, admin, req); errText(err) != tc.want {
				t.Errorf("dry run: %v, want %q", err, tc.want)
			}
			req.DryRun = false
			c.execute(ctx, op, admin, req)
			got, err := s.Operation(ctx, op.ID)
			if err != nil || got.State != "failed" || got.Err != tc.want || got.Public.Category().PublicText() != tc.want {
				t.Errorf("operation %+v: %v, want failed with %q", got, err, tc.want)
			}
			if reserved != 0 || len(f.pulls) != 0 {
				t.Errorf("the refused revert reserved names %d times and pulled %q", reserved, f.pulls)
			}
			for _, node := range []string{netNodeA, netNodeB} {
				if acquired, err := s.AcquiredImages(ctx, node); err != nil || len(acquired) != 0 {
					t.Errorf("acquired images %+v: %v", acquired, err)
				}
			}
			if len(f.specs) != 0 {
				t.Errorf("the refused revert ran a one-off: %q", f.specs)
			}
		})
	}
}

// revertOnB is a revert fake in the cluster of attachNodes, whose service runs its task on b.
type revertOnB struct {
	*revertFake
	*attachNodes
}

func (e revertOnB) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := e.revertFake.ServiceTasks(ctx, id)
	for i := range tasks {
		tasks[i].NodeID = netNodeB
	}
	return tasks, err
}

// An adoption starts no service and waits for no readiness, so an adopting revert goes on with the agent's server a drained
// and no helper, in the dry run and in the operation. Its commands run on b.
func TestAdoptingSchemaRevertNeedsNoHelper(t *testing.T) {
	ctx, admin := t.Context(), Actor{ID: "admin", Admin: true}
	s := openStore(t)
	target, source := revertManifest(), revertManifest()
	role := target.Apps["app"].Roles["web"]
	role.Service, role.Port, role.Readiness = "existing", 8080, &manifest.Readiness{Path: "/healthz"}
	target.Apps["app"].Roles["web"] = role
	source.Servers = map[string]manifest.Server{"b": {SSH: "ops@b"}}
	app := source.Apps["app"]
	app.Placement = onServer("b")
	source.Apps["app"] = app
	seedSchemaRevert(t, s, target, source)
	op := admitRevert(t, s)
	f, nodes := newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v1"), newAttachNodes()
	nodes.nodes[0].Availability = "drain"
	live, err := json.Marshal(map[string]any{
		"Name": "existing",
		"Mode": map[string]any{"Replicated": map[string]any{"Replicas": 1}},
		"TaskTemplate": map[string]any{
			"ContainerSpec": map[string]any{"Image": oldImage, "Healthcheck": map[string]any{"Test": []any{"CMD", "true"}}},
			"Networks":      []any{map[string]any{"Target": "net"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.spec = live
	c := &Controller{
		Engine:  revertOnB{f, nodes},
		Hosts:   namedServers{agent: "a", hosts: map[string]Host{"a": f, "b": f}, nodes: map[string]string{netNodeA: "a", netNodeB: "b"}},
		Reacher: &fakeReacher{}, Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold(),
	}
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true, Adopt: true, DryRun: true}}
	if _, err := c.Plan(ctx, admin, req); err != nil {
		t.Errorf("dry run: %v", err)
	}
	req.DryRun = false
	c.execute(ctx, op, admin, req)
	if got, err := s.Operation(ctx, op.ID); err != nil || got.State != "succeeded" {
		t.Errorf("revert %s %q: %v", got.State, got.Err, err)
	}
}

func TestOnlyPlanningRefusalsArePublic(t *testing.T) {
	for _, r := range []reason.Reason{errNoMigration, errSourceMissing, errNoRevertCommand, errSourceImage, errSourceNotPinned, errTargetMissing, errNoEarlierRelease, errNewerRelease, errBadRevertCommand, errAdminRequired} {
		if r.IsZero() || !PublicMessage(r.Text()) {
			t.Fatalf("refusal %+v is not public", r)
		}
	}
	if PublicMessage("Docker unavailable") || PublicMessage("applied release unavailable") {
		t.Fatal("engine or store failure is public")
	}
	s := openStore(t)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "bad", newImage, state.Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
	// Every refusal check passes before the planner reaches the engine, so this failure is the engine's.
	c := &Controller{Store: s, Environment: "test"}
	if _, err := c.schemaRevertPlan(context.Background(), Request{DeployRequest: api.DeployRequest{App: "app", RevertSchema: true}}); err == nil || errors.As(err, new(Refusal)) {
		t.Fatalf("engine failure reported as refusal: %v", err)
	} else if r, ok := reason.From(err); ok {
		t.Fatalf("engine failure reported as typed reason: %+v", r)
	}
}

func TestSchemaRevertOperationRecordsRefusal(t *testing.T) {
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
	seedDeploy(t, s, "new", newImage, state.Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: releaseOf(newImage)})
	seedDeploy(t, s, "newer", "", state.Outcome{State: "succeeded", Release: releaseOf(newerImage)})
	orderSeedTimes(t, dir, "old", "new", "newer")
	op := admitRevert(t, s)
	engine4 := newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v1")
	c := &Controller{Engine: engine4, Hosts: hostOf(engine4), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil || got.State != "failed" || got.Err != errNewerRelease.Text() || got.Reason != errNewerRelease.Text() {
		t.Fatalf("operation %+v: %v", got, err)
	}
	if got.Public.Category().Code() != reason.RollbackNewerRelease || got.Public.Reason().Code() != reason.RollbackNewerRelease {
		t.Fatalf("Public codes = (%q, %q), want %q", got.Public.Category().Code(), got.Public.Reason().Code(), reason.RollbackNewerRelease)
	}
}

func TestPublicMessageAcceptsDockerNameRefusals(t *testing.T) {
	for _, s := range []string{"name shop-prod-eu-api-web is taken by another project or environment on this server", "name shop-prod-eu-api-web is longer than 63 characters; shorten the project, environment, app or role"} {
		if !PublicMessage(s) {
			t.Errorf("not public: %s", s)
		}
	}
	if PublicMessage("name bad name is taken by another project or environment on this server") {
		t.Fatal("space in name accepted")
	}
}

func TestPublicMessageAcceptsPausedScaleRefusals(t *testing.T) {
	for _, s := range []string{
		"the service's last update is paused; deploy or restart the app before scaling",
		"the service's last rollback is paused; deploy or restart the app before scaling",
	} {
		if !PublicMessage(s) {
			t.Errorf("not public: %s", s)
		}
		if PublicMessage(s + " extra") {
			t.Errorf("extra text accepted: %s", s)
		}
	}
}
