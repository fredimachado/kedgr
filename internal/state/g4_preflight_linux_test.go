//go:build linux

package state

import (
	"database/sql"
	"maps"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
)

func TestG4RegistrationPreflight(t *testing.T) {
	ctx := t.Context()
	s, dir, _ := testStoreEnv(t, ClusterEnvironment)
	if err := s.Claim(ctx, ClusterProject); err != nil {
		t.Fatal(err)
	}
	read := func(dir string) ([]string, error) {
		ids := []string{}
		err := readHostedState(ctx, dir, clusterOwner, func(tx *sql.Tx) error {
			if has, err := hasServersTable(ctx, tx); err != nil || !has {
				return err
			}
			rows, err := tx.QueryContext(ctx, `SELECT node_id FROM servers ORDER BY node_id`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return err
				}
				ids = append(ids, id)
			}
			return rows.Err()
		})
		return ids, err
	}
	if ids, err := read(dir); err != nil || len(ids) != 0 {
		t.Fatalf("empty query=%v,%v", ids, err)
	}
	for _, id := range []string{"zyxwvutsrqponmlkjihgfedcb", checkNodeID} {
		if err := s.PutServer(ctx, id, netip.MustParseAddrPort("10.0.0.5:7711"), []byte("private token")); err != nil {
			t.Fatal(err)
		}
	}
	before := registrationStateContents(t, dir)
	ids, err := read(dir)
	if err != nil || !reflect.DeepEqual(ids, []string{checkNodeID, "zyxwvutsrqponmlkjihgfedcb"}) {
		t.Fatalf("owned WAL query=%v,%v", ids, err)
	}
	if after := registrationStateContents(t, dir); !maps.Equal(before, after) {
		t.Fatalf("read changed files: %v", changedFiles(before, after))
	}
	if lock, err := lockOwner(filepath.Join(dir, "owner.lock")); err == nil {
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
		t.Fatal("the live store lost its owning lock")
	}
	t.Logf("owned WAL query IDs=%q; files unchanged", ids)
	env, envDir, _ := testStoreEnv(t, "dev")
	if err := env.Claim(ctx, "other"); err != nil {
		t.Fatal(err)
	}
	if _, err := read(envDir); err == nil {
		t.Fatal("wrong owner accepted")
	}
	if _, err := s.db.ExecContext(ctx, `DROP TABLE servers`); err != nil {
		t.Fatal(err)
	}
	if _, err := read(dir); err == nil {
		t.Fatal("required missing table accepted")
	}
	t.Log("wrong owner and required missing table refused")
}

// registrationStateContents excludes SQLite's WAL index: readers update SHM read marks
// by design, and SHM holds no database content. Database, WAL and ownership files stay checked.
func registrationStateContents(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := dirContents(t, dir)
	delete(files, "state.db-shm")
	return files
}
