package state

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/fsretry"
)

func emptyState(t *testing.T) (dir, key string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	return dir, key
}

// stateFiles is every file of dir with its content, except the lock file each open leaves.
func stateFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		if e.Name() == "owner.lock" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(b)
	}
	return files
}

func checkFiles(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	got := stateFiles(t, dir)
	for name, content := range got {
		if w, ok := want[name]; !ok {
			t.Errorf("%s appeared", name)
		} else if w != content {
			t.Errorf("%s changed from %d to %d bytes, or in content", name, len(w), len(content))
		}
	}
	for name := range want {
		if _, ok := got[name]; !ok {
			t.Errorf("%s is gone", name)
		}
	}
}

// staleWAL is the WAL of a running store that committed a table named stale.
func staleWAL(t *testing.T) []byte {
	t.Helper()
	s, dir, _ := testStore(t)
	if _, err := s.db.Exec(`CREATE TABLE stale(x); INSERT INTO stale VALUES(1)`); err != nil {
		t.Fatal(err)
	}
	wal, err := os.ReadFile(filepath.Join(dir, "state.db-wal"))
	if err != nil {
		t.Fatal(err)
	}
	if len(wal) == 0 {
		t.Fatal("the store has no WAL content")
	}
	return wal
}

func checkNoStaleTable(t *testing.T, s *Store) {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='stale'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("the new database holds a table of the old one")
	}
}

func TestOpenAfterAnInterruptedFirstOpen(t *testing.T) {
	for step, name := range map[int]string{1: "file created", 2: "schema committed", 3: "renamed"} {
		t.Run(name, func(t *testing.T) {
			dir, key := emptyState(t)
			next := bytes.Repeat([]byte{7}, 32)
			if err := os.WriteFile(key+KeyNextSuffix, next, 0600); err != nil {
				t.Fatal(err)
			}
			InterruptFirstOpenForTest(t, dir, key, "test", step)

			if _, err := os.Lstat(filepath.Join(dir, "state.db")); (err == nil) != (step == 3) {
				t.Errorf("state.db after the kill: %v", err)
			}
			for path, want := range map[string][]byte{key: make([]byte, 32), key + KeyNextSuffix: next} {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s changed before the database was in place: %v", filepath.Base(path), err)
				}
			}

			s, err := Open(dir, key, "test")
			if err != nil {
				t.Fatalf("open after the kill: %v", err)
			}
			t.Cleanup(func() { s.Close() })
			if v, err := s.SchemaVersion(t.Context()); err != nil || v != schemaVersion {
				t.Errorf("schema = %d, %v, want %d", v, err, schemaVersion)
			}
			if err := s.PutSecret(t.Context(), Actor{ID: "test"}, SecretInfo{Name: "DB_URL"}, []byte("value")); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if s, err = Open(dir, key, "test"); err != nil {
				t.Fatalf("second open: %v", err)
			}
			if _, v, err := s.Secret(t.Context(), "DB_URL"); err != nil || string(v) != "value" {
				t.Errorf("secret = %q, %v", v, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(key); err != nil || !bytes.Equal(got, make([]byte, 32)) {
				t.Errorf("the key changed: %v", err)
			}
			if files := stateFiles(t, dir); len(files) != 1 || files["state.db"] == "" {
				t.Errorf("the state directory holds %d files, want only state.db", len(files))
			}
		})
	}
}

// What a killed build left is never taken over, whatever it holds.
func TestOpenDiscardsAnUnfinishedDatabase(t *testing.T) {
	wal := staleWAL(t)
	dir, key := emptyState(t)
	if err := CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	creating := filepath.Join(dir, "state.db.creating")
	if err := fsretry.Rename(filepath.Join(dir, "state.db"), creating); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := os.WriteFile(creating+suffix, wal, 0600); err != nil {
			t.Fatal(err)
		}
	}
	AllowFreshDatabase(t, dir)
	s, err := Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	checkNoStaleTable(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if files := stateFiles(t, dir); len(files) != 1 || files["state.db"] == "" {
		t.Errorf("the state directory holds %d files, want only state.db", len(files))
	}
}

func TestOpenRefusesAnUnusableDatabaseUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"empty", ""},
		{"WAL mode without a schema", `PRAGMA journal_mode=WAL`},
		{"version 0 with a table", `CREATE TABLE kept(x); INSERT INTO kept VALUES(1)`},
		{"newer schema", fmt.Sprintf(`CREATE TABLE kept(x); PRAGMA user_version=%d`, schemaVersion+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, key := emptyState(t)
			path := filepath.Join(dir, "state.db")
			if err := writeTestDatabase(path, nil); err != nil {
				t.Fatal(err)
			}
			if tc.sql != "" {
				db, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(tc.sql); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before := stateFiles(t, dir)
			s, err := Open(dir, key, "test")
			if err == nil {
				s.Close()
				t.Fatal("opened")
			}
			if err.Error() != "unsupported or uninitialized state schema" {
				t.Errorf("err = %v", err)
			}
			checkFiles(t, dir, before)
		})
	}
}

func TestOpenRefusesSidecarsWithoutADatabase(t *testing.T) {
	wal := staleWAL(t)
	for _, left := range [][]string{
		{"state.db-wal"}, {"state.db-shm"}, {"state.db-journal"},
		{"state.db-wal", "state.db-shm", "state.db-journal"},
	} {
		t.Run(strings.Join(left, " "), func(t *testing.T) {
			dir, key := emptyState(t)
			for _, name := range left {
				if err := os.WriteFile(filepath.Join(dir, name), wal, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := stateFiles(t, dir)
			AllowFreshDatabase(t, dir)
			s, err := Open(dir, key, "test")
			if err == nil {
				s.Close()
				t.Fatal("opened a new database beside the files of a lost one")
			}
			if want := "state.db is missing, but these files of it are there: " + strings.Join(left, ", "); err.Error() != want {
				t.Errorf("err = %q, want %q", err, want)
			}
			checkFiles(t, dir, before)

			for _, name := range left {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			if s, err = Open(dir, key, "test"); err != nil {
				t.Fatalf("open once the files are gone: %v", err)
			}
			defer s.Close()
			checkNoStaleTable(t, s)
		})
	}
}
