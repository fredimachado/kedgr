package state

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func stateColumns(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT m.name, c.name
		FROM sqlite_master AS m JOIN pragma_table_info(m.name) AS c
		WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%'
		ORDER BY m.name, c.name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, table+"."+column)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return columns
}

func TestFreshAndUpgradedStateHaveTheSameColumns(t *testing.T) {
	fresh, _, _ := testStoreWithSchema(t, "test", true)
	dir, keyFile := frozenState(t, "testdata/schema-v34.sql")
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	var version int
	err = db.QueryRowContext(t.Context(), `PRAGMA user_version`).Scan(&version)
	if err == nil {
		_, err = db.ExecContext(t.Context(), `INSERT INTO ingress VALUES('test','acct-v34','CLOUDFLARE_API_TOKEN','tun-1','demo-test',1,1000,'')`)
	}
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || version != schemaVersion-1 {
		t.Fatalf("predecessor schema = %d, error %v, want %d", version, err, schemaVersion-1)
	}
	upgraded, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	for name, store := range map[string]*Store{"fresh": fresh, "upgraded": upgraded} {
		if version, err := store.SchemaVersion(t.Context()); err != nil || version != schemaVersion {
			t.Fatalf("%s schema = %d, error %v, want %d", name, version, err, schemaVersion)
		}
	}
	ing, err := upgraded.Ingress(t.Context())
	if err != nil || ing.AccountID != "acct-v34" || ing.APITokenSecret != "CLOUDFLARE_API_TOKEN" || ing.TunnelID != "tun-1" {
		t.Fatalf("upgraded ingress = %+v, error %v, want original v34 row preserved", ing, err)
	}
	freshColumns, upgradedColumns := stateColumns(t, fresh.db), stateColumns(t, upgraded.db)
	for _, want := range []string{
		"cloudflare_credentials.env",
		"cloudflare_credentials.secret_name",
		"cloudflare_credentials.revision",
		"cloudflare_credentials.attempt_id",
		"cloudflare_credentials.current_metadata",
		"cloudflare_credentials.previous_metadata",
	} {
		if !slices.Contains(upgradedColumns, want) {
			t.Errorf("upgraded state missing expected column %s", want)
		}
	}
	for _, column := range freshColumns {
		if !slices.Contains(upgradedColumns, column) {
			t.Errorf("upgraded state missing column %s", column)
		}
	}
	for _, column := range upgradedColumns {
		if !slices.Contains(freshColumns, column) {
			t.Errorf("upgraded state has extra column %s", column)
		}
	}
}

func TestSchema22AddsBackupKeysToAV21State(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v21.sql")
	s, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	rows, err := s.db.QueryContext(ctx, `SELECT name,type,"notnull",pk FROM pragma_table_info('backup_keys') ORDER BY cid`)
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
	if want := []string{"environment,TEXT,1,1", "key_id,TEXT,1,2", "sealed,BLOB,1,0"}; !slices.Equal(columns, want) {
		t.Fatalf("backup_keys columns %q, want %q", columns, want)
	}
	const insert = `INSERT INTO backup_keys VALUES('test','0011223344556677',x'00')`
	if _, err := s.db.ExecContext(ctx, insert); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, insert); err == nil || !strings.Contains(err.Error(), "constraint") {
		t.Fatalf("a duplicate backup key: error %v, want a constraint error", err)
	}
	if version, err := s.SchemaVersion(ctx); err != nil || version != schemaVersion {
		t.Fatalf("schema = %d, error %v, want %d", version, err, schemaVersion)
	}
}

func TestSchema23KeepsAManualLock(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v22.sql")
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), `INSERT INTO locks VALUES('test',NULL,'alice','freeze',1)`)
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	l, err := s.Lock(t.Context())
	if err != nil || l.Holder != "alice" || l.Reason != "freeze" || l.OperationID != "" || l.Run != nil {
		t.Fatalf("lock after the upgrade %+v, error %v, want alice's manual lock", l, err)
	}
	if err := s.ReleaseManual(t.Context(), Actor{ID: "alice"}); err != nil {
		t.Fatalf("release of the upgraded manual lock: %v", err)
	}
}
