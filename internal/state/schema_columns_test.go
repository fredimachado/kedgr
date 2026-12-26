package state

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
	dir, keyFile := frozenState(t, "testdata/schema-v37.sql")
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	var version int
	err = db.QueryRowContext(t.Context(), `PRAGMA user_version`).Scan(&version)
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
	freshColumns, upgradedColumns := stateColumns(t, fresh.db), stateColumns(t, upgraded.db)
	for _, column := range []string{"ingress_access_revocations.app_id", "ingress_access_guards.audience"} {
		if !slices.Contains(upgradedColumns, column) {
			t.Errorf("upgraded state missing expected column %s", column)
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

	// Preserve the v34 Cloudflare predecessor regression across multi-step upgrades.
	dir34, keyFile34 := frozenState(t, "testdata/schema-v34.sql")
	db34, err := sql.Open("sqlite", filepath.Join(dir34, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	var version34 int
	err = db34.QueryRowContext(t.Context(), `PRAGMA user_version`).Scan(&version34)
	if err == nil {
		_, err = db34.ExecContext(t.Context(), `INSERT INTO ingress VALUES('test','acct-v34','CLOUDFLARE_API_TOKEN','tun-1','demo-test',1,1000,'')`)
	}
	if closeErr := db34.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || version34 != 34 {
		t.Fatalf("v34 fixture schema = %d, error %v, want 34", version34, err)
	}
	upgraded34, err := Open(dir34, keyFile34, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded34.Close()
	if version, err := upgraded34.SchemaVersion(t.Context()); err != nil || version != schemaVersion {
		t.Fatalf("upgraded v34 schema = %d, error %v, want %d", version, err, schemaVersion)
	}
	ing, err := upgraded34.Ingress(t.Context())
	if err != nil || ing.AccountID != "acct-v34" || ing.APITokenSecret != "CLOUDFLARE_API_TOKEN" || ing.TunnelID != "tun-1" {
		t.Fatalf("upgraded ingress = %+v, error %v, want original v34 row preserved", ing, err)
	}
	upgraded34Columns := stateColumns(t, upgraded34.db)
	for _, want := range []string{
		"cloudflare_credentials.env",
		"cloudflare_credentials.secret_name",
		"cloudflare_credentials.revision",
		"cloudflare_credentials.attempt_id",
		"cloudflare_credentials.current_metadata",
		"cloudflare_credentials.previous_metadata",
		"operations.reason_meta",
	} {
		if !slices.Contains(upgraded34Columns, want) {
			t.Errorf("upgraded v34 state missing expected column %s", want)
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

func TestE2ESchemaVersionHelperMatchesSchemaVersion(t *testing.T) {
	raw, err := os.ReadFile("schema.go")
	if err != nil {
		t.Fatalf("read schema.go: %v", err)
	}
	tableRe := regexp.MustCompile(`(?ms)var\s+schemaSteps\s*=\s*\[\.\.\.\]schemaStep\s*\{(.*?)^\}`)
	m := tableRe.FindSubmatch(raw)
	if m == nil {
		t.Fatal("schemaSteps table not found in schema.go using e2e lib.sh regex")
	}
	stepRe := regexp.MustCompile(`(?m)^\s*([0-9]+)\s*:`)
	matches := stepRe.FindAllSubmatch(m[1], -1)
	if len(matches) == 0 {
		t.Fatal("no schema step numbers matched in schemaSteps")
	}
	highest := 0
	for _, sm := range matches {
		n, err := strconv.Atoi(string(sm[1]))
		if err != nil {
			t.Fatalf("parse step %q: %v", sm[1], err)
		}
		if n > highest {
			highest = n
		}
	}
	if highest != schemaVersion {
		t.Fatalf("e2e helper parsed schema version %d, want schemaVersion %d", highest, schemaVersion)
	}

	root := filepath.Join("..", "..")
	libRaw, err := os.ReadFile(filepath.Join(root, "test", "e2e", "lib.sh"))
	if err != nil {
		t.Fatalf("read test/e2e/lib.sh: %v", err)
	}
	if !strings.Contains(string(libRaw), "current_schema_version()") {
		t.Fatal("test/e2e/lib.sh missing current_schema_version helper")
	}
	for _, rel := range []string{
		filepath.Join("test", "e2e", "scenarios", "79-setup-state-rollback.sh"),
		filepath.Join("test", "e2e", "scenarios", "135-cloudflare-agent.sh"),
	} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !strings.Contains(string(data), "$(current_schema_version)") {
			t.Errorf("%s does not derive schema version via current_schema_version", rel)
		}
	}
}
