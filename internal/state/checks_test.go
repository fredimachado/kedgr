package state

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChecksRoundTripDeleteAndValidation(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	if checks, err := s.Checks(ctx); err != nil || len(checks) != 0 {
		t.Fatalf("empty store: %v %v", checks, err)
	}
	since := time.UnixMilli(1_700_000_000_123).UTC()
	notified := since.Add(time.Minute)
	if err := s.PutCheck(ctx, CheckState{Name: "probe:site", State: "critical", Detail: "HTTP 503", Since: since, NotifiedState: "critical", Notified: notified}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutCheck(ctx, CheckState{Name: "disk:/", State: "ok", Detail: "42.0% used", Since: since}); err != nil {
		t.Fatal(err)
	}
	checks, err := s.Checks(ctx)
	if err != nil || len(checks) != 2 || checks[0].Name != "disk:/" || checks[1].Name != "probe:site" {
		t.Fatalf("checks not sorted by name: %+v %v", checks, err)
	}
	site := checks[1]
	if site.State != "critical" || site.Detail != "HTTP 503" || !site.Since.Equal(since) || site.NotifiedState != "critical" || !site.Notified.Equal(notified) {
		t.Fatalf("stored state changed: %+v", site)
	}
	if disk := checks[0]; disk.NotifiedState != "" || !disk.Notified.IsZero() {
		t.Fatalf("unset alert fields not zero: %+v", disk)
	}
	if err = s.PutCheck(ctx, CheckState{Name: "probe:site", State: "ok", Detail: "HTTP 200", Since: notified}); err != nil {
		t.Fatal(err)
	}
	checks, err = s.Checks(ctx)
	if err != nil || len(checks) != 2 || checks[1].State != "ok" || checks[1].NotifiedState != "" || !checks[1].Notified.IsZero() {
		t.Fatalf("upsert kept old values: %+v %v", checks, err)
	}
	if err = s.DeleteCheck(ctx, "disk:/"); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteCheck(ctx, "disk:/"); err != nil {
		t.Fatalf("deleting a missing check failed: %v", err)
	}
	if checks, _ = s.Checks(ctx); len(checks) != 1 || checks[0].Name != "probe:site" {
		t.Fatalf("delete did not remove the check: %+v", checks)
	}
	for name, bad := range map[string]CheckState{
		"empty name":      {Name: "", State: "ok"},
		"unknown state":   {Name: "x", State: "fine"},
		"unknown notify":  {Name: "x", State: "ok", NotifiedState: "bogus"},
		"oversized value": {Name: "x", State: "ok", Detail: strings.Repeat("d", maxCheckDetail+1)},
	} {
		if err = s.PutCheck(ctx, bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestChecksSurviveReopen(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := context.Background()
	if err := s.PutCheck(ctx, CheckState{Name: "memory", State: "warning", Detail: "8.0% available", Since: time.UnixMilli(5000).UTC(), NotifiedState: "warning", Notified: time.UnixMilli(6000).UTC()}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err := Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	checks, err := s.Checks(ctx)
	if err != nil || len(checks) != 1 || checks[0].State != "warning" || checks[0].NotifiedState != "warning" || checks[0].Notified.UnixMilli() != 6000 {
		t.Fatalf("state lost on reopen: %+v %v", checks, err)
	}
}

func TestUpgradeVersionFourAddsChecksTable(t *testing.T) {
	s, dir, key := testStore(t)
	if _, err := s.db.Exec(`DROP TABLE checks; PRAGMA user_version=4`); err != nil {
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
	if err = upgraded.PutCheck(context.Background(), CheckState{Name: "memory", State: "ok"}); err != nil {
		t.Fatalf("checks table unusable after upgrade: %v", err)
	}
}

func TestSchema25PreservesExistingCheckStates(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v24.sql")
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	_, err = db.ExecContext(ctx, `INSERT INTO checks VALUES
		('test','probe:site','critical','HTTP 503',5000,'critical',6000),
		('test','probe:delivered-warning','warning','HTTP 429',5000,'warning',5000),
		('test','probe:stale-notification','critical','HTTP 503',7000,'critical',6000),
		('test','probe:critical','critical','HTTP 503',7000,'ok',6000),
		('test','probe:warning','warning','HTTP 429',8000,'',0),
		('test','probe:unknown-start','critical','HTTP 503',0,'',0),
		('test','probe:ok','ok','HTTP 200',9000,'',0)`)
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
	want := map[string]CheckIncident{
		"probe:site":               {State: "critical", Started: time.UnixMilli(5000).UTC(), Delivered: true},
		"probe:delivered-warning":  {State: "warning", Started: time.UnixMilli(5000).UTC(), Delivered: true},
		"probe:stale-notification": {},
		"probe:critical":           {State: "critical", Started: time.UnixMilli(7000).UTC()},
		"probe:warning":            {State: "warning", Started: time.UnixMilli(8000).UTC()},
		"probe:unknown-start":      {},
		"probe:ok":                 {},
	}
	checks, err := s.Checks(ctx)
	if err != nil || len(checks) != len(want) {
		t.Fatalf("check after upgrade: %+v, error %v", checks, err)
	}
	for _, c := range checks {
		if incident, ok := want[c.Name]; !ok || c.Incident != incident || c.Summary != (CheckSummary{}) {
			t.Errorf("%s after upgrade: incident %+v, summary %+v, want incident %+v and empty summary", c.Name, c.Incident, c.Summary, incident)
		}
		if c.Name == "probe:site" && (c.State != "critical" || c.Detail != "HTTP 503" || c.Since.UnixMilli() != 5000 ||
			c.NotifiedState != "critical" || c.Notified.UnixMilli() != 6000) {
			t.Errorf("delivered check changed on upgrade: %+v", c)
		}
	}
}

// columnInfo is a table's columns as name,type,notnull,default,pk, in column order.
func columnInfo(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT name,type,"notnull",coalesce(dflt_value,''),pk FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name, typ, dflt string
		var notNull, pk int
		if err := rows.Scan(&name, &typ, &notNull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, fmt.Sprintf("%s,%s,%d,%s,%d", name, typ, notNull, dflt, pk))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return columns
}

// A v32 cluster store keeps every check and its notification history across the upgrade. Its checks start with no
// delivered keys and it has accepted no public port.
func TestSchema33PreservesCheckDelivery(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v32.sql")
	ctx := t.Context()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if err = db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err == nil && version != 32 {
		err = fmt.Errorf("fixture schema %d, want 32", version)
	}
	if err == nil {
		_, err = db.ExecContext(ctx, `INSERT INTO metadata VALUES('project',?),('environment',?)`, []byte(ClusterProject), []byte(ClusterEnvironment))
	}
	if err == nil {
		_, err = db.ExecContext(ctx, `INSERT INTO checks(environment,name,state,detail,since,notified_state,notified,incident_state,incident_started,incident_delivered,summary_state,summary_started,summary_ended,summary_count) VALUES
			('cluster','public_ports','warning','6501 on 0.0.0.0',5000,'warning',6000,'warning',5000,1,'critical',1000,2000,3),
			('cluster','memory','ok','50.0% available',7000,'',0,'',0,0,'',0,0,0)`)
	}
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, keyFile, ClusterEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.SchemaVersion(ctx); err != nil || got != schemaVersion {
		t.Fatalf("schema = %d, error %v, want %d", got, err, schemaVersion)
	}
	ms := func(v int64) time.Time { return time.UnixMilli(v).UTC() }
	want := []CheckState{
		{Name: "memory", State: "ok", Detail: "50.0% available", Since: ms(7000)},
		{Name: "public_ports", State: "warning", Detail: "6501 on 0.0.0.0", Since: ms(5000), NotifiedState: "warning", Notified: ms(6000),
			Incident: CheckIncident{State: "warning", Started: ms(5000), Delivered: true},
			Summary:  CheckSummary{State: "critical", Started: ms(1000), Ended: ms(2000), Count: 3}},
	}
	if checks, err := s.Checks(ctx); err != nil || !reflect.DeepEqual(checks, want) {
		t.Fatalf("checks after the upgrade = %+v, error %v\nwant %+v", checks, err, want)
	}
	if accepted, err := s.AcceptedPublicPorts(ctx); err != nil || len(accepted) != 0 {
		t.Fatalf("accepted public ports after the upgrade = %v, error %v, want none", accepted, err)
	}
	fresh, _, _ := testStoreWithSchema(t, ClusterEnvironment, true)
	for _, table := range []string{"checks", "accepted_public_ports"} {
		upgraded, created := columnInfo(t, s.db, table), columnInfo(t, fresh.db, table)
		if !slices.Equal(upgraded, created) {
			t.Errorf("%s columns: upgraded %q, fresh %q", table, upgraded, created)
		}
	}
	if got := columnInfo(t, s.db, "checks"); len(got) == 0 || got[len(got)-1] != "delivered_keys,TEXT,1,'[]',0" {
		t.Errorf("checks columns %q, want delivered_keys TEXT NOT NULL DEFAULT '[]' last", got)
	}
	if got, want := columnInfo(t, s.db, "accepted_public_ports"), []string{"exposure,TEXT,1,,1"}; !slices.Equal(got, want) {
		t.Errorf("accepted_public_ports columns %q, want %q", got, want)
	}
}

func TestCheckDeliveredKeysRoundTrip(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := t.Context()
	read := func(s *Store) []string {
		t.Helper()
		checks, err := s.Checks(ctx)
		if err != nil || len(checks) != 1 {
			t.Fatalf("checks = %+v, error %v", checks, err)
		}
		return checks[0].DeliveredKeys
	}
	c := CheckState{Name: "public_ports", State: "warning", Detail: "5432 on 0.0.0.0", DeliveredKeys: []string{"tcp/6501/0.0.0.0/host", "tcp/5432/0.0.0.0/host"}}
	if err := s.PutCheck(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := read(s); !slices.Equal(got, c.DeliveredKeys) {
		t.Fatalf("delivered keys = %q, want %q", got, c.DeliveredKeys)
	}
	c.DeliveredKeys = []string{"tcp/8080/0.0.0.0/published"}
	if err := s.PutCheck(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := read(s); !slices.Equal(got, c.DeliveredKeys) {
		t.Fatalf("replaced delivered keys = %q, want %q", got, c.DeliveredKeys)
	}
	s.Close()
	reopened, err := Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got := read(reopened); !slices.Equal(got, c.DeliveredKeys) {
		t.Fatalf("delivered keys after reopen = %q, want %q", got, c.DeliveredKeys)
	}
	for _, empty := range [][]string{{}, nil} {
		c.DeliveredKeys = []string{"tcp/8080/0.0.0.0/published"}
		if err := reopened.PutCheck(ctx, c); err != nil {
			t.Fatal(err)
		}
		c.DeliveredKeys = empty
		if err := reopened.PutCheck(ctx, c); err != nil {
			t.Fatal(err)
		}
		if got := read(reopened); got != nil {
			t.Fatalf("delivered keys after storing %#v = %#v, want nil", empty, got)
		}
		var stored string
		if err := reopened.db.QueryRowContext(ctx, `SELECT delivered_keys FROM checks`).Scan(&stored); err != nil || stored != "[]" {
			t.Fatalf("stored delivered keys for %#v = %q, error %v, want []", empty, stored, err)
		}
	}
	for name, keys := range map[string][]string{
		"empty key":     {"a", ""},
		"repeated key":  {"a", "a"},
		"invalid UTF-8": {"a\xff"},
	} {
		c.DeliveredKeys = keys
		if err := reopened.PutCheck(ctx, c); err == nil {
			t.Errorf("%s: PutCheck accepted %q", name, keys)
		}
	}
	if got := read(reopened); got != nil {
		t.Fatalf("refused writes changed the delivered keys to %q", got)
	}
	c.DeliveredKeys = []string{"café", "a\uFFFD"}
	if err := reopened.PutCheck(ctx, c); err != nil {
		t.Fatalf("valid UTF-8 keys: PutCheck %v", err)
	}
	if got := read(reopened); !slices.Equal(got, c.DeliveredKeys) {
		t.Fatalf("valid UTF-8 keys round trip = %q, want %q", got, c.DeliveredKeys)
	}
}

// A stored delivered-key value that PutCheck would not write fails the whole read, and the error does not repeat it.
func TestCheckDeliveredKeysRejectMalformedStorage(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	if err := s.PutCheck(ctx, CheckState{Name: "public_ports", State: "warning"}); err != nil {
		t.Fatal(err)
	}
	for name, stored := range map[string]string{
		"not JSON":      `marker`,
		"null":          `null`,
		"object":        `{"marker":1}`,
		"number entry":  `["marker",1]`,
		"null entry":    `["marker",null]`,
		"empty entry":   `["marker",""]`,
		"repeated":      `["marker","marker"]`,
		"trailing":      `["marker"] marker`,
		"empty text":    ``,
		"invalid UTF-8": string([]byte(`["marker` + "\xff" + `"]`)),
	} {
		if _, err := s.db.ExecContext(ctx, `UPDATE checks SET delivered_keys=?`, stored); err != nil {
			t.Fatal(err)
		}
		checks, err := s.Checks(ctx)
		if err == nil || checks != nil {
			t.Errorf("%s: checks = %+v, error %v, want a read error", name, checks, err)
			continue
		}
		if strings.Contains(err.Error(), "marker") {
			t.Errorf("%s: error %q repeats the stored value", name, err)
		}
	}
}

func TestRecordAuditKeepsActionAndOutcome(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := context.Background()
	if err := s.RecordAudit(ctx, Actor{}, "alerts_test", "succeeded"); err == nil {
		t.Fatal("audit without an actor accepted")
	}
	if err := s.RecordAudit(ctx, Actor{ID: "fingerprint", Name: "token:abc123", Remote: "10.0.0.2:5555"}, "alerts_test", "failed"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.AuditLog(ctx, 10)
	if err != nil || len(rows) != 1 || rows[0].Action != "alerts_test" || rows[0].Outcome != "failed" || rows[0].ActorName != "token:abc123" || rows[0].OperationID != "" {
		t.Fatalf("audit rows: %+v %v", rows, err)
	}
}
