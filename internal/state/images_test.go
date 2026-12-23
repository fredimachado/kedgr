package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestImageProvenanceReopenAndOwnership(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := context.Background()
	if err := s.RecordImageAcquired(ctx, checkNodeID, "example/app@sha256:abc", "sha256:local"); err == nil {
		t.Fatal("unlocked provenance mutation")
	}
	_, _, err := s.Admit(ctx, Admission{RequestID: "p", ActorID: "a", Kind: "deploy", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordImageAcquired(ctx, checkNodeID, "example/app@sha256:abc", "sha256:local"); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordImageAcquired(ctx, checkNodeID, "example/app@sha256:abc", "sha256:other"); err == nil {
		t.Fatal("reassigned provenance")
	}
	s.Close()
	s, err = Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	images, err := s.AcquiredImages(ctx, checkNodeID)
	if err != nil || len(images) != 1 || images[0].ID != "sha256:local" {
		t.Fatalf("provenance %v %v", images, err)
	}
	if err = s.ForgetImage(ctx, checkNodeID, images[0].Ref, "sha256:other"); err == nil {
		t.Fatal("deleted changed image")
	}
	if err = s.ForgetImage(ctx, checkNodeID, images[0].Ref, images[0].ID); err != nil {
		t.Fatal(err)
	}
}
func TestUpgradeVersionOne(t *testing.T) {
	s, dir, key := testStore(t)
	if _, err := s.db.Exec(`DROP TABLE acquired_images; ALTER TABLE releases DROP COLUMN operation_id; ALTER TABLE releases DROP COLUMN schema_before; ALTER TABLE releases DROP COLUMN schema_after; PRAGMA user_version=1`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	upgraded, err := Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var version int
	if err = upgraded.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migration: %d %v", version, err)
	}
	if _, err = upgraded.AcquiredImages(context.Background(), checkNodeID); err != nil {
		t.Fatal(err)
	}
}

// A cancel before the container exists finishes its step without an ID. A started step always has one.
func TestCompletedOneOffsNeedAnIDOnlyForAStartedContainer(t *testing.T) {
	for _, tc := range []struct {
		phase, receipt string
		bad            bool
	}{
		{"finished", `{"id":"","exit":-1}`, false},
		{"started", `{}`, true},
		{"start_pending", `{"id":""}`, true},
		{"finished", `{"id":7}`, true},
	} {
		s, _, _ := testStore(t)
		ctx := context.Background()
		op, _, err := s.Admit(ctx, Admission{RequestID: "r", ActorID: "a", Kind: "deploy", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.RecordIntent(ctx, op.ID, Intent{Ordinal: 10000, Kind: "oneoff", Role: "pre_hook", Name: "task", Desired: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if err = s.MarkStep(ctx, op.ID, 10000, tc.phase, []byte(tc.receipt)); err != nil {
			t.Fatal(err)
		}
		if err = s.Finish(ctx, op.ID, Outcome{State: "failed"}); err != nil {
			t.Fatal(err)
		}
		got, err := s.CompletedOneOffs(ctx)
		if (err != nil) != tc.bad || len(got) != 0 {
			t.Errorf("%s %s: one-offs %v, error %v, want an error: %v", tc.phase, tc.receipt, got, err, tc.bad)
		}
	}
}
func TestCompletedOneOffsExcludeRecovery(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, Admission{RequestID: "r", ActorID: "a", Kind: "deploy", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, Intent{Ordinal: 10000, Kind: "oneoff", Role: "pre_hook", Name: "task", Desired: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, 10000, "finished", []byte(`{"id":"container","exit":0}`)); err != nil {
		t.Fatal(err)
	}
	steps, err := s.CompletedOneOffs(ctx)
	if err != nil || len(steps) != 0 {
		t.Fatalf("active steps: %v %v", steps, err)
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "recovery_required"}); err != nil {
		t.Fatal(err)
	}
	steps, err = s.CompletedOneOffs(ctx)
	if err != nil || len(steps) != 0 {
		t.Fatalf("recovery steps: %v %v", steps, err)
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	steps, err = s.CompletedOneOffs(ctx)
	if err != nil || len(steps) != 1 || steps[0].ID != "container" {
		t.Fatalf("finished steps: %v %v", steps, err)
	}
}
func TestDeployHistoryShowsFailedOnly(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, Admission{RequestID: "r", ActorID: "private", Kind: "deploy", App: "app", Commit: "abc", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.DeployHistory(ctx, "app")
	if err != nil || len(rows) != 1 || rows[0].State != "failed" || rows[0].OperationID != op.ID {
		t.Fatalf("history %v %v", rows, err)
	}
}
func TestReleaseRecordsSchemaAndOperation(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, Admission{RequestID: "release", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "succeeded", SchemaBefore: "v1", SchemaAfter: "v2", Release: &Release{App: "app", Manifest: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	release, err := s.Applied(ctx, "app")
	if err != nil || release.SchemaBefore != "v1" || release.SchemaAfter != "v2" || release.OperationID != op.ID {
		t.Fatalf("release %v %v", release, err)
	}
	history, err := s.History(ctx, "app")
	if err != nil || len(history) != 1 || history[0].SchemaAfter != "v2" {
		t.Fatalf("history %v %v", history, err)
	}
}
func TestReleaseRecordsTag(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	finish := func(id, tag string) {
		t.Helper()
		op, _, err := s.Admit(ctx, Admission{RequestID: id, ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{App: "app", Digest: "digest-" + id, Tag: tag, Manifest: []byte(`{}`)}}); err != nil {
			t.Fatal(err)
		}
	}
	finish("tagged", "v1.0.2")
	if applied, err := s.Applied(ctx, "app"); err != nil || applied.Tag != "v1.0.2" {
		t.Fatalf("applied tag %q: %v", applied.Tag, err)
	}
	finish("untagged", "")
	if applied, err := s.Applied(ctx, "app"); err != nil || applied.Tag != "" {
		t.Fatalf("applied without a tag %q: %v", applied.Tag, err)
	}
	history, err := s.History(ctx, "app")
	if err != nil || len(history) != 2 || history[0].Tag != "" || history[1].Tag != "v1.0.2" {
		t.Fatalf("history tags %+v: %v", history, err)
	}
}

func TestUpgradeVersionTwelveAddsReleaseTag(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, Admission{RequestID: "release", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{App: "app", Digest: "digest", Manifest: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	// A schema 12 database has no tag column.
	if _, err = s.db.Exec(`ALTER TABLE releases DROP COLUMN tag; PRAGMA user_version=12`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	upgraded, err := Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if err = upgraded.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migration: %d %v", version, err)
	}
	history, err := upgraded.History(ctx, "app")
	if err != nil || len(history) != 1 || history[0].Digest != "digest" || history[0].Tag != "" {
		t.Fatalf("history after upgrade %+v: %v", history, err)
	}
	upgraded.Close()
	again, err := Open(dir, key, "test")
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer again.Close()
	if err = again.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("second open migration: %d %v", version, err)
	}
}

func TestUpgradeVersionTwoPreservesProvenance(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := context.Background()
	_, _, err := s.Admit(ctx, Admission{RequestID: "r", ActorID: "a", Kind: "deploy", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordImageAcquired(ctx, checkNodeID, "image@sha256:old", "sha256:id"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`ALTER TABLE releases DROP COLUMN operation_id; ALTER TABLE releases DROP COLUMN schema_before; ALTER TABLE releases DROP COLUMN schema_after; PRAGMA user_version=2`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// An upgrade from before schema 29 keeps the row, as one acquired before Kedgr recorded the node.
	if rows := acquiredRows(t, s.db); len(rows) != 1 || rows[0] != "|image@sha256:old|sha256:id" {
		t.Fatalf("lost provenance: %q", rows)
	}
}
func TestUpgradeVersionThreeAddsIngressTables(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := context.Background()
	if err := s.PutSecret(ctx, Actor{ID: "a"}, SecretInfo{Name: "KEPT"}, []byte("kept-value")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE ingress_routes; DROP TABLE ingress; PRAGMA user_version=3`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	upgraded, err := Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var version int
	if err = upgraded.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migration: %d %v", version, err)
	}
	if _, value, err := upgraded.Secret(ctx, "KEPT"); err != nil || string(value) != "kept-value" {
		t.Fatalf("secret lost in upgrade: %q %v", value, err)
	}
	if _, err = upgraded.Ingress(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ingress after upgrade: %v", err)
	}
	op, _, err := upgraded.Admit(ctx, Admission{RequestID: "r", ActorID: "a", Kind: "ingress", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = upgraded.SetIngress(ctx, op.ID, IngressState{AccountID: "acct", APITokenSecret: "CLOUDFLARE_API_TOKEN", TunnelID: "t", TunnelName: "demo-prod"}); err != nil {
		t.Fatalf("new table unusable after upgrade: %v", err)
	}
}

func TestUnknownSchemaVersionIsRefused(t *testing.T) {
	s, dir, key := testStore(t)
	if _, err := s.db.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, schemaVersion+1)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(dir, key, "test"); err == nil {
		t.Fatal("opened a newer schema")
	}
}

func TestLatestMigrationPicksNewestRecordedDeploy(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	finish := func(id, kind string, out Outcome) Operation {
		t.Helper()
		op, _, err := s.Admit(ctx, Admission{RequestID: id, ActorID: "a", Kind: kind, App: "app", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Finish(ctx, op.ID, out); err != nil {
			t.Fatal(err)
		}
		return op
	}
	if _, err := s.LatestMigration(ctx, "app"); err == nil {
		t.Fatal("migration found without history")
	}
	finish("old", "deploy", Outcome{State: "succeeded", SchemaBefore: "v0", SchemaAfter: "v1"})
	finish("plain", "deploy", Outcome{State: "succeeded"})
	finish("rollback", "rollback", Outcome{State: "succeeded", SchemaBefore: "v9", SchemaAfter: "v8"})
	want := finish("new", "deploy", Outcome{State: "failed", SchemaBefore: "v1", SchemaAfter: "v2"})
	held, _, err := s.Admit(ctx, Admission{RequestID: "held", ActorID: "a", Kind: "deploy", App: "app", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, held.ID, Outcome{State: "recovery_required", SchemaBefore: "v2", SchemaAfter: "v3"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LatestMigration(ctx, "app")
	if err != nil || got.ID != want.ID || got.SchemaBefore != "v1" || got.SchemaAfter != "v2" {
		t.Fatalf("latest migration %+v: %v", got, err)
	}
	if _, err = s.LatestMigration(ctx, "other"); err == nil {
		t.Fatal("migration found for another app")
	}
}
func TestSchemaRevertRequestFieldsArePublic(t *testing.T) {
	s, _, _ := testStore(t)
	if _, _, err := s.Admit(context.Background(), Admission{RequestID: "revert", ActorID: "a", Kind: "rollback", App: "app", PublicRequest: []byte(`{"app":"app","revert_schema":true,"target_release":3}`)}); err != nil {
		t.Fatal(err)
	}
}

func TestCompletedOneOffsIncludeMigrationsAndUnfinishedOnesOfFinishedOperations(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, Admission{RequestID: "r", ActorID: "a", Kind: "deploy", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		ordinal int
		role    string
		phase   string
		receipt string
	}{
		{10000, "pre_hook", "finished", `{"id":"c-pre","exit":0}`},
		{10001, "schema_before", "finished", `{"id":"c-before","exit":0,"version":"v1"}`},
		{10002, "migration_apply", "finished", `{"id":"c-apply","exit":2}`},
		{10003, "schema_after", "started", `{"id":"c-after"}`},
		{10004, "pre_hook", "created", `{"id":"c-created"}`},
		{10005, "pre_hook", "intent", `{}`},
		{10006, "run", "finished", `{"id":"c-run","exit":0}`},
		{30000, "revert_before", "finished", `{"id":"c-revert-before","exit":0,"version":"v2"}`},
		{30001, "migration_revert", "finished", `{"id":"c-revert","exit":0}`},
		{30002, "revert_after", "finished", `{"id":"c-revert-after","exit":0,"version":"v1"}`},
	}
	for _, step := range steps {
		if err = s.RecordIntent(ctx, op.ID, Intent{Ordinal: step.ordinal, Kind: "oneoff", Role: step.role, Name: "task", Desired: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if step.phase != "intent" {
			if err = s.MarkStep(ctx, op.ID, step.ordinal, step.phase, []byte(step.receipt)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.CompletedOneOffs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, one := range got {
		ids = append(ids, one.ID)
	}
	want := "c-pre,c-before,c-apply,c-after,c-created,c-run,c-revert-before,c-revert,c-revert-after"
	if strings.Join(ids, ",") != want {
		t.Fatalf("one-offs %v, want %s (a step that created no container has none)", ids, want)
	}
}
