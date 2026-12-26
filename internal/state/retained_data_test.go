package state

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSchema30AddsRetainedDataToAV29State(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v29.sql")
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var version, existing int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil || version != 29 {
		db.Close()
		t.Fatalf("fixture schema = %d, error %v, want 29", version, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='retained_data'`).Scan(&existing); err != nil || existing != 0 {
		db.Close()
		t.Fatalf("fixture has %d retained_data tables, error %v, want 0", existing, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.SchemaVersion(ctx); err != nil || got != schemaVersion {
		t.Fatalf("schema = %d, error %v, want %d", got, err, schemaVersion)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT name,type,"notnull",pk FROM pragma_table_info('retained_data') ORDER BY cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name, typ string
		var notNull, pk int
		if err := rows.Scan(&name, &typ, &notNull, &pk); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, fmt.Sprintf("%s,%s,%d,%d", name, typ, notNull, pk))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantCols := []string{"environment,TEXT,1,1", "volume,TEXT,1,2", "server,TEXT,1,3", "kind,TEXT,1,0", "app,TEXT,1,0", "project,TEXT,1,0", "external,INTEGER,1,0"}
	if !slices.Equal(columns, wantCols) {
		t.Fatalf("retained_data columns %q, want %q", columns, wantCols)
	}

	// CHECK constraints refuse empty fields, unknown kinds, compose without project, image with project, and invalid external values.
	for _, stmt := range []string{
		`INSERT INTO retained_data VALUES('','v1','pg','compose','db','shop-test-db',0)`,
		`INSERT INTO retained_data VALUES('test','','pg','compose','db','shop-test-db',0)`,
		`INSERT INTO retained_data VALUES('test','v1','','compose','db','shop-test-db',0)`,
		`INSERT INTO retained_data VALUES('test','v1','pg','other','db','',0)`,
		`INSERT INTO retained_data VALUES('test','v1','pg','image','','',0)`,
		`INSERT INTO retained_data VALUES('test','v1','pg','compose','db','',0)`,
		`INSERT INTO retained_data VALUES('test','v1','pg','image','api','shop-test-api',0)`,
		`INSERT INTO retained_data VALUES('test','v1','pg','image','api','',1)`,
		`INSERT INTO retained_data VALUES('test','v1','pg','compose','db','shop-test-db',2)`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err == nil || !strings.Contains(err.Error(), "constraint") {
			t.Errorf("%s: err = %v, want constraint error", stmt, err)
		}
	}
}

func TestForgetAppRetainingWritesAndClearsRetainedData(t *testing.T) {
	s, _, _ := testStoreEnv(t, "test")
	ctx := t.Context()

	admit := func(reqID, kind, app string) Operation {
		t.Helper()
		op, _, err := s.Admit(ctx, Admission{RequestID: reqID, ActorID: "admin", Kind: kind, App: app, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return op
	}
	deploy := func(reqID, app string, cleared ...RetainedData) {
		t.Helper()
		op := admit(reqID, "deploy", app)
		if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{App: app, Digest: "d", Manifest: []byte(`{}`), ClearedRetained: cleared}}); err != nil {
			t.Fatal(err)
		}
	}

	deploy("d1", "db")
	rm1 := admit("rm1", "remove", "db")
	dbRow := RetainedData{App: "db", Volume: "shop-test-db_data", Server: "pg", Kind: "compose", Project: "shop-test-db"}
	// Wrong lock holder is refused without touching retained_data.
	if err := s.ForgetAppRetaining(ctx, "other-op", "db", []RetainedData{dbRow}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong lock holder err = %v, want ErrConflict", err)
	}
	if err := s.ForgetAppRetaining(ctx, rm1.ID, "db", []RetainedData{dbRow}, nil); err != nil {
		t.Fatalf("ForgetAppRetaining: %v", err)
	}
	if err := s.Finish(ctx, rm1.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Applied(ctx, "db"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("Applied after ForgetAppRetaining: %v, want ErrNoRows", err)
	}
	got, err := s.RetainedData(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	want := []RetainedData{dbRow}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RetainedData(db) = %+v, want %+v", got, want)
	}
	if byProj, err := s.RetainedDataByProject(ctx, "shop-test-db"); err != nil || !reflect.DeepEqual(byProj, want) {
		t.Fatalf("RetainedDataByProject = %+v, err=%v, want %+v", byProj, err, want)
	}

	// A release without ClearedRetained leaves retained_data untouched; a release that accounts for the compose project clears it.
	deploy("d2-unmatched", "db")
	if got, err = s.RetainedData(ctx, "db"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("RetainedData(db) after unmatched redeploy = %+v, err=%v, want %+v", got, err, want)
	}
	deploy("d2", "db", RetainedData{App: "db", Server: "pg", Kind: "compose", Project: "shop-test-db"})
	got, err = s.RetainedData(ctx, "db")
	if err != nil || len(got) != 0 {
		t.Fatalf("RetainedData(db) after accounted redeploy = %+v, err=%v, want empty", got, err)
	}

	// Image app with two volumes on the same server and another server: lookup by volume works across apps,
	// clearing one volume keeps the other, and ForgetApp clears all rows for that app.
	deploy("d3", "api")
	rm2 := admit("rm2", "remove", "api")
	retainedAPI := []RetainedData{
		{App: "api", Volume: "shop-test_cache", Server: "db1", Kind: "image"},
		{App: "api", Volume: "shop-test_data", Server: "db1", Kind: "image"},
		{App: "api", Volume: "shop-test_logs", Server: "db2", Kind: "image"},
	}
	if err := s.ForgetAppRetaining(ctx, rm2.ID, "api", retainedAPI, nil); err != nil {
		t.Fatalf("ForgetAppRetaining(api): %v", err)
	}
	if err := s.Finish(ctx, rm2.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	all, err := s.RetainedData(ctx, "")
	if err != nil || !reflect.DeepEqual(all, retainedAPI) {
		t.Fatalf("RetainedData('') = %+v, err=%v, want %+v", all, err, retainedAPI)
	}
	if byVol, err := s.RetainedDataByVolume(ctx, "shop-test_data"); err != nil || !reflect.DeepEqual(byVol, []RetainedData{retainedAPI[1]}) {
		t.Fatalf("RetainedDataByVolume = %+v, err=%v, want [%+v]", byVol, err, retainedAPI[1])
	}
	rm2b := admit("rm2b", "remove", "api")
	if err := s.ForgetAppRetaining(ctx, rm2b.ID, "api", nil, []RetainedData{retainedAPI[0]}); err != nil {
		t.Fatalf("ForgetAppRetaining partial clear: %v", err)
	}
	if err := s.Finish(ctx, rm2b.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if all, err = s.RetainedData(ctx, ""); err != nil || !reflect.DeepEqual(all, retainedAPI[1:]) {
		t.Fatalf("RetainedData('') after clearing cache = %+v, err=%v, want %+v", all, err, retainedAPI[1:])
	}
	rm3 := admit("rm3", "remove", "api")
	if err := s.ForgetApp(ctx, rm3.ID, "api"); err != nil {
		t.Fatalf("ForgetApp(api): %v", err)
	}
	if err := s.Finish(ctx, rm3.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	all, err = s.RetainedData(ctx, "")
	if err != nil || len(all) != 0 {
		t.Fatalf("RetainedData('') after ForgetApp = %+v, err=%v, want empty", all, err)
	}
}

// A volume recorded under both names keeps the row of the new name, whole, and no volume loses its record.
func TestRenameRetainedServer(t *testing.T) {
	s, _, _ := testStoreEnv(t, "test")
	ctx := t.Context()
	insert := func(env string, r RetainedData) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, `INSERT INTO retained_data(environment,volume,server,kind,app,project,external) VALUES(?,?,?,?,?,?,?)`, env, r.Volume, r.Server, r.Kind, r.App, r.Project, boolInt(r.External)); err != nil {
			t.Fatal(err)
		}
	}
	insert("test", RetainedData{App: "db", Volume: "both", Server: "desktop-1", Kind: "compose", Project: "shop-test-db", External: true})
	insert("test", RetainedData{App: "old", Volume: "both", Server: "Desktop-1", Kind: "image"})
	insert("test", RetainedData{App: "db", Volume: "one", Server: "Desktop-1", Kind: "compose", Project: "shop-test-db", External: true})
	insert("test", RetainedData{App: "web", Volume: "one", Server: "Laptop-2", Kind: "image"})
	insert("other", RetainedData{App: "web", Volume: "one", Server: "Desktop-1", Kind: "image"})
	want := []RetainedData{
		{App: "db", Volume: "both", Server: "desktop-1", Kind: "compose", Project: "shop-test-db", External: true},
		{App: "db", Volume: "one", Server: "desktop-1", Kind: "compose", Project: "shop-test-db", External: true},
		{App: "web", Volume: "one", Server: "Laptop-2", Kind: "image"},
	}
	// An interrupted operation still holds the lock when the agent starts.
	if _, _, err := s.Admit(ctx, Admission{RequestID: "interrupted", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	for _, start := range []string{"first", "second"} {
		if err := s.RenameRetainedServer(ctx, "Desktop-1", "desktop-1"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.RetainedData(ctx, ""); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s rename: %+v, %v; want %+v", start, got, err, want)
		}
	}
	var others int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM retained_data WHERE environment='other' AND server='Desktop-1'`).Scan(&others); err != nil || others != 1 {
		t.Fatalf("another environment's rows under the old name = %d, %v; want 1", others, err)
	}
}
