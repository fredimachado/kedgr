package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// OpenForTest opens a disposable state store without durable SQLite flushes.
// It is for tests only.
func OpenForTest(stateDir, keyFile, environment string) (*Store, error) {
	return open(stateDir, keyFile, environment, "OFF", true)
}

var freshTestDatabases sync.Map

// AllowFreshDatabase permits Open and OpenForTest to initialize a database in dir for this test.
// The test must own dir.
func AllowFreshDatabase(t testing.TB, dir string) {
	t.Helper()
	dir = filepath.Clean(dir)
	if _, loaded := freshTestDatabases.LoadOrStore(dir, struct{}{}); loaded {
		t.Fatal("fresh database already allowed for this directory")
	}
	t.Cleanup(func() { freshTestDatabases.Delete(dir) })
}

func checkFreshTestDatabase(dir string) error {
	if testing.Testing() {
		if _, err := os.Lstat(filepath.Join(dir, "state.db")); errors.Is(err, os.ErrNotExist) {
			if _, allowed := freshTestDatabases.Load(filepath.Clean(dir)); !allowed {
				return errors.New("test opens a fresh state database: use state.CopyTestDatabase")
			}
		}
	}
	return nil
}

// InterruptFirstOpenForTest leaves dir as an agent killed during its first open leaves it, after the numbered step of
// createDatabase: 1 the unfinished file exists, 2 its schema is committed, 3 it is renamed to state.db. The test must own
// dir, and may open it again afterwards. It is for tests only.
func InterruptFirstOpenForTest(t testing.TB, dir, keyFile, environment string, step int) {
	t.Helper()
	AllowFreshDatabase(t, dir)
	killed := errors.New("killed")
	createStep = func(done int) error {
		if done == step {
			return killed
		}
		return nil
	}
	defer func() { createStep = nil }()
	s, err := Open(dir, keyFile, environment)
	if err == nil {
		s.Close() //nolint:errcheck // The test fails; close only releases the store.
	}
	if !errors.Is(err, killed) {
		t.Fatalf("the first open ended with %v, want it stopped after step %d", err, step)
	}
}

// FailRotationCommitForTest makes the store's key rotations report err after their transaction committed, as a commit whose
// answer was lost would. It is for tests only.
func (s *Store) FailRotationCommitForTest(err error) {
	s.commitRotation = func(tx *sql.Tx) error {
		if cerr := tx.Commit(); cerr != nil {
			return cerr
		}
		return err
	}
}

// The values SetHandoffForTest fills in where a transition would have written one.
const (
	// TestSnapshotSHA256 stands for the snapshot SHA-256 AdoptCopy records on every target copy.
	TestSnapshotSHA256 = "5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed"
	// TestReceipt stands for the receipt RetireHandoff stores on every moved source.
	TestReceipt = "test receipt"
	// TestCompletion stands for the target's completion AcceptCompletion stores on a source before ClearHandoff clears it.
	TestCompletion = "test completion"
)

// SetHandoffForTest writes the environment's handoff row as h gives it, with no app or volume. It is for tests only. The
// table refuses a row no transition writes, so the row gets what its transitions would have written where h leaves it
// empty, and only there: a target its snapshot SHA-256 (TestSnapshotSHA256, as AdoptCopy records one); a moved or
// cleared source its receipt (TestReceipt, as RetireHandoff stores one); a cleared source with no completion facts its
// own completion (TestCompletion with h's attempt, from and to, as AcceptCompletion stores one before ClearHandoff). A
// test that reads one of these values sets it itself.
func (s *Store) SetHandoffForTest(ctx context.Context, h Handoff) error {
	if h.Side == HandoffTarget && h.SnapshotSHA256 == "" {
		h.SnapshotSHA256 = TestSnapshotSHA256
	}
	if h.Side == HandoffSource && (h.Phase == HandoffMoved || h.Phase == HandoffCleared) && h.Receipt == nil {
		h.Receipt = []byte(TestReceipt)
	}
	if h.Side == HandoffSource && h.Phase == HandoffCleared && h.Completion == nil &&
		h.CompletionAttempt == "" && h.CompletionFrom == "" && h.CompletionTo == "" {
		h.Completion, h.CompletionAttempt, h.CompletionFrom, h.CompletionTo = []byte(TestCompletion), h.Attempt, h.From, h.To
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO handoff(environment,`+handoffColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		s.env, string(h.Phase), string(h.Side), h.Attempt, h.From, h.To, h.Since.UnixMilli(), h.Receipt, h.Completion,
		h.SnapshotSHA256, h.CompletionAttempt, h.CompletionFrom, h.CompletionTo)
	return err
}

// SetHandoffAppForTest records one app of the environment's move, as a test needs it, for example on an arrived target.
func (s *Store) SetHandoffAppForTest(ctx context.Context, a HandoffApp) error {
	pins := []byte("{}")
	if a.Pins != nil {
		var err error
		if pins, err = json.Marshal(a.Pins); err != nil {
			return err
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO handoff_apps(environment,app,ordinal,release_id,digest,compose,image,pins,stateful,pulled,done,restarted,since,start_mark) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		s.env, a.Name, a.Ordinal, a.Release, a.Digest, boolInt(a.Compose), a.Image, pins, boolInt(a.Stateful), boolInt(a.Pulled), boolInt(a.Done),
		boolInt(a.Restarted), a.Since.UnixMilli(), a.StartMark)
	return err
}

// HandoffExportsForTest lists the copies the environment's move recorded as streamed out, by kind and name. It is for tests
// only.
func (s *Store) HandoffExportsForTest(ctx context.Context) ([]HandoffExport, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind,name,sha256,size FROM handoff_exports WHERE environment=? ORDER BY kind,name,sha256`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HandoffExport{}
	for rows.Next() {
		var e HandoffExport
		if err := rows.Scan(&e.Kind, &e.Name, &e.SHA256, &e.Size); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

var testDatabase = sync.OnceValues(buildTestDatabase)

// CopyTestDatabase creates an empty, migrated state.db for the all-zero fixture key.
// The test owns dir and opens its copy with the required durability mode.
func CopyTestDatabase(dir string) error {
	if err := checkDir(dir); err != nil {
		return err
	}
	contents, err := testDatabase()
	if err != nil {
		return err
	}
	return writeTestDatabase(filepath.Join(dir, "state.db"), contents)
}

func buildTestDatabase() (_ []byte, err error) {
	dir, err := os.MkdirTemp("", "kedgr-state-template-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()

	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		return nil, err
	}
	store, err := open(dir, key, "test", "FULL", false)
	if err != nil {
		return nil, err
	}
	if err := store.Close(); err != nil {
		return nil, err
	}
	contents, err := os.ReadFile(filepath.Join(dir, "state.db"))
	if err != nil {
		return nil, err
	}

	// Check the copy before an ordinary opener can migrate it.
	path := filepath.Join(dir, "copy.db")
	if err := writeTestDatabase(path, contents); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	var version int
	queryErr := db.QueryRow("PRAGMA user_version").Scan(&version)
	if err := errors.Join(queryErr, db.Close()); err != nil {
		return nil, err
	}
	if version != schemaVersion {
		return nil, fmt.Errorf("test database template schema version %d, want %d", version, schemaVersion)
	}
	return contents, nil
}

func writeTestDatabase(path string, contents []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(contents)
	if err := errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// SetHandoffVolumeForTest records one volume of the environment's move as v gives it. It is for tests only.
func (s *Store) SetHandoffVolumeForTest(ctx context.Context, v HandoffVolume) error {
	labels, err := json.Marshal(v.Labels)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR REPLACE INTO handoff_volumes(environment,name,labels,created,status,size,sha256) VALUES(?,?,?,?,?,?,?)`,
		s.env, v.Name, labels, v.Created, v.Status, v.Size, v.SHA256)
	return err
}
