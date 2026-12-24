package state

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var rotator = Actor{ID: "admin-id", Name: "alice", Remote: "10.0.0.9:2"}

func TestRotateRejectsMalformedRecordNumbers(t *testing.T) {
	for _, table := range []string{"intents", "diagnostics"} {
		t.Run(table, func(t *testing.T) {
			for _, dryRun := range []bool{true, false} {
				t.Run(strconv.FormatBool(dryRun), func(t *testing.T) {
					s, _, _ := testStoreEnv(t, "prod")
					opID := fillState(t, s)
					column := "ordinal"
					if table == "diagnostics" {
						column = "seq"
					}
					if _, err := s.db.Exec("UPDATE "+table+" SET "+column+"='invalid' WHERE operation_id=? AND "+column+"=0", opID); err != nil {
						t.Fatal(err)
					}
					if _, err := s.RotateKey(context.Background(), rotator, dryRun); !errors.Is(err, strconv.ErrSyntax) {
						t.Fatalf("rotation error = %v, want invalid record number", err)
					}
				})
			}
		})
	}
}

// fillState puts one value in every sealed column and returns what a reader must still find after a rotation.
func fillState(t *testing.T, s *Store) (opID string) {
	t.Helper()
	ctx := context.Background()
	if err := s.PutSecret(ctx, rotator, SecretInfo{Name: "DATABASE_URL"}, []byte("postgres://hunter2")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSecret(ctx, rotator, SecretInfo{Name: "REGISTRY_PASSWORD", Registry: "registry.example.com"}, []byte("pull-password")); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, Admission{RequestID: "deploy-1", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, Intent{Ordinal: 0, Kind: "service", Before: json.RawMessage(`{"env":"before"}`), Desired: json.RawMessage(`{"env":"desired"}`), Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, Intent{Ordinal: 1, Kind: "service", Desired: json.RawMessage(`{"env":"second"}`), Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, 0, "finished", json.RawMessage(`{"id":"container-1"}`)); err != nil {
		t.Fatal(err)
	}
	if err = s.PutDiagnostics(ctx, op.ID, []json.RawMessage{json.RawMessage(`{"line":"boom"}`), json.RawMessage(`{"line":"bang"}`)}); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	held := newApproval("secret set DATABASE_URL")
	held.Decision = approvalDecision
	if _, err = s.CreateApproval(ctx, held, []byte(`{"name":"DATABASE_URL","value":"held-value"}`)); err != nil {
		t.Fatal(err)
	}
	run, err := s.StartJobRun(ctx, JobRun{Job: "tick", App: "web", Trigger: "manual", Started: minute(1)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.FinishJobRunWithOutput(ctx, run, "failed", nil, "timed out after 5s", "the last lines"); err != nil {
		t.Fatal(err)
	}
	return op.ID
}

// readsEverything checks that every value fillState wrote opens in s.
func readsEverything(t *testing.T, s *Store, opID string) {
	t.Helper()
	ctx := context.Background()
	if _, v, err := s.Secret(ctx, "DATABASE_URL"); err != nil || string(v) != "postgres://hunter2" {
		t.Fatalf("secret: %q %v", v, err)
	}
	if info, v, err := s.Secret(ctx, "REGISTRY_PASSWORD"); err != nil || string(v) != "pull-password" || info.Registry != "registry.example.com" {
		t.Fatalf("registry secret: %+v %q %v", info, v, err)
	}
	intents, err := s.Intents(ctx, opID)
	if err != nil || len(intents) != 2 {
		t.Fatalf("intents: %v %v", intents, err)
	}
	if string(intents[0].Before) != `{"env":"before"}` || string(intents[0].Desired) != `{"env":"desired"}` || string(intents[0].Receipt) != `{"id":"container-1"}` || string(intents[1].Receipt) != `{}` {
		t.Fatalf("intents: %s %s %s %s", intents[0].Before, intents[0].Desired, intents[0].Receipt, intents[1].Receipt)
	}
	diagnostics, err := s.Diagnostics(ctx, opID)
	if err != nil || len(diagnostics) != 2 || string(diagnostics[1]) != `{"line":"bang"}` {
		t.Fatalf("diagnostics: %s %v", diagnostics, err)
	}
	approvals, err := s.Approvals(ctx, "", approvalT0)
	if err != nil || len(approvals) != 1 {
		t.Fatalf("approvals: %v %v", approvals, err)
	}
	if request, err := s.ApprovalRequest(ctx, approvals[0].ID); err != nil || !strings.Contains(string(request), "held-value") {
		t.Fatalf("approval request: %q %v", request, err)
	}
	if decision, err := s.ApprovalDecision(ctx, approvals[0].ID); err != nil || !bytes.Equal(decision, approvalDecision) {
		t.Fatalf("approval decision: %x %v", decision, err)
	}
	if _, out, err := s.JobOutput(ctx, "tick", 0); err != nil || out != "the last lines" {
		t.Fatalf("job output: %q %v", out, err)
	}
}

func TestRotateKeyResealsEverything(t *testing.T) {
	oldKey := randomKey(t)
	s, dir, keyFile := keyedStore(t, oldKey)
	ctx := context.Background()
	opID := fillState(t, s)
	oldID := s.KeyID()

	rep, err := s.RotateKey(ctx, rotator, false)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	// 2 secrets, 2 intents x 3 columns less the one before that was never set... a missing before is sealed empty, so 6, 2
	// diagnostics, the request and the decision of 1 approval, 1 job output and the key check.
	if rep.OldKeyID != oldID || rep.NewKeyID == oldID || rep.NewKeyID != s.KeyID() || rep.Values != 2+6+2+2+1+1 || rep.KeyFile != keyFile {
		t.Fatalf("report %+v (old %s)", rep, oldID)
	}
	readsEverything(t, s, opID)

	newKey, err := os.ReadFile(keyFile)
	if err != nil || len(newKey) != 32 || bytes.Equal(newKey, oldKey) {
		t.Fatalf("the key file was not replaced: %v", err)
	}
	if prev, err := os.ReadFile(keyFile + ".prev"); err != nil || !bytes.Equal(prev, oldKey) {
		t.Fatalf("the previous key was not kept: %v", err)
	}
	if _, err = os.Stat(keyFile + ".next"); !os.IsNotExist(err) {
		t.Fatalf("the next key file is left: %v", err)
	}
	if actions := auditActions(t, s); !slices.Contains(actions, "alice key_rotate") {
		t.Fatalf("audit: %v", actions)
	}
	s.Close()

	// Only the new key opens the state.
	onlyNew := writeKey(t, keyFile+".only-new", newKey)
	reopened, err := Open(dir, onlyNew, "prod")
	if err != nil {
		t.Fatalf("open with the new key alone: %v", err)
	}
	readsEverything(t, reopened, opID)
	reopened.Close()
	onlyOld := writeKey(t, keyFile+".only-old", oldKey)
	if _, err = Open(dir, onlyOld, "prod"); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("open with the old key alone: %v", err)
	}
}

func TestRotateKeyReportsWhatItWouldDoAndChangesNothing(t *testing.T) {
	oldKey := randomKey(t)
	s, _, keyFile := keyedStore(t, oldKey)
	ctx := context.Background()
	opID := fillState(t, s)
	before := s.KeyID()
	auditBefore := len(auditActions(t, s))
	rep, err := s.RotateKey(ctx, rotator, true)
	if err != nil || rep.Values != 14 || rep.OldKeyID != before || rep.NewKeyID != "" {
		t.Fatalf("dry run: %+v %v", rep, err)
	}
	if s.KeyID() != before || len(auditActions(t, s)) != auditBefore {
		t.Fatal("a dry run changed the key or the audit log")
	}
	if got, _ := os.ReadFile(keyFile); !bytes.Equal(got, oldKey) {
		t.Fatal("a dry run replaced the key file")
	}
	for _, suffix := range []string{".next", ".prev"} {
		if _, err = os.Stat(keyFile + suffix); !os.IsNotExist(err) {
			t.Fatalf("a dry run left %s: %v", suffix, err)
		}
	}
	readsEverything(t, s, opID)
}

func TestRotateKeyIsRefusedWhileTheLockIsHeld(t *testing.T) {
	s, _, keyFile := keyedStore(t, randomKey(t))
	ctx := context.Background()
	if err := s.AcquireManual(ctx, rotator, "alice", "maintenance"); err != nil {
		t.Fatal(err)
	}
	before := s.KeyID()
	for _, dry := range []bool{false, true} {
		if _, err := s.RotateKey(ctx, rotator, dry); !errors.Is(err, ErrConflict) {
			t.Fatalf("rotate (dry run %v) with the lock held: %v", dry, err)
		}
	}
	if err := s.ReleaseManual(ctx, rotator); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.Admit(ctx, Admission{RequestID: "deploy-1", ActorID: "a", Kind: "deploy", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RotateKey(ctx, rotator, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("rotate while an operation runs: %v", err)
	}
	if s.KeyID() != before {
		t.Fatal("a refused rotation changed the key")
	}
	if _, err = os.Stat(keyFile + ".next"); !os.IsNotExist(err) {
		t.Fatalf("a refused rotation left a next key: %v", err)
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RotateKey(ctx, rotator, false); err != nil {
		t.Fatalf("rotate once the lock is free: %v", err)
	}
}

func TestRotateKeyNeedsAnActor(t *testing.T) {
	s, _, _ := keyedStore(t, randomKey(t))
	if _, err := s.RotateKey(context.Background(), Actor{}, false); err == nil {
		t.Fatal("rotated without an actor")
	}
}

// keyDir returns every file in the key file's directory by name, with its contents.
func keyDir(t *testing.T, keyFile string) map[string]string {
	t.Helper()
	dir := filepath.Dir(keyFile)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

// leaveRotationUnsettled rotates s while a leftover <key>.prev.tmp keeps the key files from being renamed, as a full disk
// would. The rotation commits and fails with ErrKeyFiles: the state is sealed with the new key, which is only in <key>.next,
// and the key file still holds the old one. It removes the leftover and returns the new key.
func leaveRotationUnsettled(t *testing.T, s *Store, keyFile string) []byte {
	t.Helper()
	obstacle := keyFile + ".prev.tmp"
	if err := os.Mkdir(obstacle, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(obstacle, "obstacle"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := s.RotateKey(context.Background(), rotator, false)
	if !errors.Is(err, ErrKeyFiles) || s.KeyID() != rep.NewKeyID {
		t.Fatalf("the rotation did not commit with its key files out of place: %v", err)
	}
	if err = os.RemoveAll(obstacle); err != nil {
		t.Fatal(err)
	}
	next, err := os.ReadFile(keyFile + ".next")
	if err != nil || keyIDOf(next).String() != rep.NewKeyID {
		t.Fatalf("the next key file does not hold the new key: %v", err)
	}
	return next
}

// breakResealing stores a value no key opens, so a rotation fails while it reseals, before it commits. The returned function
// removes the value.
func breakResealing(t *testing.T, s *Store) (repair func()) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO secrets VALUES('prod','UNREADABLE','',?)`, []byte("not a sealed value")); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if _, err := s.db.Exec(`DELETE FROM secrets WHERE name='UNREADABLE'`); err != nil {
			t.Fatal(err)
		}
	}
}

// The state of a rotation whose key files were not renamed is sealed with the key in <key>.next. A second rotation must not
// replace or remove that file, even when it fails before its commit: the key file alone does not open the state.
func TestRotateKeyIsRefusedWhileAnEarlierRotationIsUnsettled(t *testing.T) {
	s, dir, keyFile, oldKey := templateStore(t)
	ctx := context.Background()
	opID := fillState(t, s)
	next := leaveRotationUnsettled(t, s, keyFile)
	sealedWith := s.KeyID()
	files := keyDir(t, keyFile)
	audit := auditActions(t, s)
	repair := breakResealing(t, s)

	if _, err := s.RotateKey(ctx, rotator, false); !errors.Is(err, ErrKeyFiles) {
		t.Errorf("a rotation while the earlier one is unsettled: %v, want ErrKeyFiles", err)
	}
	if got := keyDir(t, keyFile); !maps.Equal(got, files) {
		t.Error("the refused rotation changed the key files")
	}
	if s.KeyID() != sealedWith || !slices.Equal(auditActions(t, s), audit) {
		t.Error("the refused rotation changed the key or the audit log")
	}
	repair()
	readsEverything(t, s, opID)
	s.Close()

	reopened, err := Open(dir, keyFile, "prod")
	if err != nil {
		t.Fatalf("open after the refused rotation: %v", err)
	}
	defer reopened.Close()
	readsEverything(t, reopened, opID)
	if got, _ := os.ReadFile(keyFile); !bytes.Equal(got, next) {
		t.Fatal("open did not put the new key in the key file")
	}
	if got, _ := os.ReadFile(keyFile + ".prev"); !bytes.Equal(got, oldKey) {
		t.Fatal("open did not keep the old key as the previous key")
	}
	if _, err = os.Stat(keyFile + ".next"); !os.IsNotExist(err) {
		t.Fatalf("open left the next key: %v", err)
	}
	if _, err = reopened.RotateKey(ctx, rotator, false); err != nil {
		t.Fatalf("rotate once open settled the key files: %v", err)
	}
	readsEverything(t, reopened, opID)
}

func TestRotateKeyDryRunIsRefusedWhileAnEarlierRotationIsUnsettled(t *testing.T) {
	s, _, keyFile, _ := templateStore(t)
	fillState(t, s)
	leaveRotationUnsettled(t, s, keyFile)
	files := keyDir(t, keyFile)
	audit := auditActions(t, s)
	if _, err := s.RotateKey(context.Background(), rotator, true); !errors.Is(err, ErrKeyFiles) {
		t.Fatalf("a dry run while the earlier rotation is unsettled: %v, want ErrKeyFiles", err)
	}
	if !maps.Equal(keyDir(t, keyFile), files) || !slices.Equal(auditActions(t, s), audit) {
		t.Fatal("the refused dry run changed the key files or the audit log")
	}
}

// A key file replaced, deleted or made unusable under the running store must not block a rotation: the rotation is the only
// operation that writes the key in use back to disk. It keeps that key as <key>.prev, puts the new key in the key file, and
// keeps a copy of a file it replaces, as <key>.displaced.<id> when it holds a key and <key>.displaced when it does not.
func TestRotateKeyWritesTheKeyInUseBackOverAnUnsettledKeyFile(t *testing.T) {
	other := bytes.Repeat([]byte{9}, 32)
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, keyFile string)
		// kept names each file the rotation must keep aside, relative to the key's directory, with its contents.
		kept map[string]string
	}{
		{"replaced by another key", func(t *testing.T, keyFile string) { writeKey(t, keyFile, other) },
			map[string]string{"key.displaced." + keyIDOf(other).String(): string(other)}},
		{"deleted", func(t *testing.T, keyFile string) {
			if err := os.Remove(keyFile); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"replaced by a file that is not a key", func(t *testing.T, keyFile string) { writeKey(t, keyFile, []byte("not a key")) },
			map[string]string{"key.displaced": "not a key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, dir, keyFile, oldKey := templateStore(t)
			ctx := context.Background()
			opID := fillState(t, s)
			tc.prepare(t, keyFile)
			if _, err := s.RotateKey(ctx, rotator, true); err != nil {
				t.Fatalf("dry run: %v", err)
			}
			rep, err := s.RotateKey(ctx, rotator, false)
			if err != nil {
				t.Fatalf("rotate: %v", err)
			}
			for name, want := range tc.kept {
				if got, err := os.ReadFile(filepath.Join(filepath.Dir(keyFile), name)); err != nil || string(got) != want {
					t.Fatalf("%s was not kept with its contents: %q %v", name, got, err)
				}
			}
			s.Close()

			reopened, err := Open(dir, keyFile, "prod")
			if err != nil {
				t.Fatalf("open after the rotation: %v", err)
			}
			defer reopened.Close()
			readsEverything(t, reopened, opID)
			if got, err := os.ReadFile(keyFile); err != nil || keyIDOf(got).String() != rep.NewKeyID {
				t.Fatalf("the key file does not hold the new key: %v", err)
			}
			if got, _ := os.ReadFile(keyFile + ".prev"); !bytes.Equal(got, oldKey) {
				t.Fatal("the previous key is not the key that was in use")
			}
		})
	}
}

// A rotation keeps a displaced key file by copying it, so the key file holds what it held before the rotation until one rename
// puts the key in use in its place. A rotation that stops between the two leaves the key file as it found it, the copy beside
// it, and no next key.
func TestRotateKeyThatStopsAfterKeepingTheKeyFileAsideLeavesItInPlace(t *testing.T) {
	s, _, keyFile, _ := templateStore(t)
	other := bytes.Repeat([]byte{9}, 32)
	writeKey(t, keyFile, other)
	stop := errors.New("stopped after keeping the key file aside")
	s.keptAside = func() error { return stop }
	if _, err := s.RotateKey(context.Background(), rotator, false); !errors.Is(err, ErrKeyFiles) || !errors.Is(err, stop) {
		t.Fatalf("rotate that stops after keeping the key file aside: %v, want ErrKeyFiles wrapping the stop", err)
	}
	if got, err := os.ReadFile(keyFile); err != nil || !bytes.Equal(got, other) {
		t.Fatalf("the key file does not hold the replacement: %q %v", got, err)
	}
	if got, err := os.ReadFile(keyFile + ".displaced." + keyIDOf(other).String()); err != nil || !bytes.Equal(got, other) {
		t.Fatalf("the displaced copy does not hold the replacement: %q %v", got, err)
	}
	if _, err := os.Lstat(keyFile + KeyNextSuffix); !os.IsNotExist(err) {
		t.Fatalf("the stopped rotation left a next key: %v", err)
	}
}

// A rotation copies only a regular key file aside: a directory or a symlink in its place refuses the dry run and the rotation
// with ErrKeyFiles, and nothing changes.
func TestRotateKeyIsRefusedWhenTheKeyFileIsNotARegularFile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, keyFile string)
	}{
		{"directory", func(t *testing.T, keyFile string) {
			if err := os.Remove(keyFile); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(keyFile, 0700); err != nil {
				t.Fatal(err)
			}
			writeKey(t, filepath.Join(keyFile, "inside"), []byte("kept"))
		}},
		{"symlink", func(t *testing.T, keyFile string) {
			target := writeKey(t, filepath.Join(t.TempDir(), "target"), bytes.Repeat([]byte{9}, 32))
			if err := os.Remove(keyFile); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, keyFile); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("cannot create a symlink: %v", err)
				}
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, keyFile, _ := templateStore(t)
			before := s.KeyID()
			tc.prepare(t, keyFile)
			names := keyDirNames(t, keyFile)
			for _, dryRun := range []bool{true, false} {
				if _, err := s.RotateKey(context.Background(), rotator, dryRun); !errors.Is(err, ErrKeyFiles) {
					t.Fatalf("rotate (dry run %v) over a key file that is a %s: %v, want ErrKeyFiles", dryRun, tc.name, err)
				}
			}
			if s.KeyID() != before || !slices.Equal(keyDirNames(t, keyFile), names) {
				t.Fatal("the refused rotation changed the key or the key files")
			}
			info, err := os.Lstat(keyFile)
			if err != nil || info.Mode().IsRegular() {
				t.Fatalf("the refused rotation replaced the %s: %v", tc.name, err)
			}
		})
	}
}

// A rotation cannot keep a copy of a key file it cannot open, so the dry run is refused as the rotation is, and nothing changes.
func TestRotateKeyIsRefusedWhenTheKeyFileCannotBeOpened(t *testing.T) {
	s, _, keyFile, _ := templateStore(t)
	before := s.KeyID()
	writeKey(t, keyFile, bytes.Repeat([]byte{9}, 32))
	files, audit := keyDir(t, keyFile), auditActions(t, s)
	allow := denyRead(t, keyFile)
	for _, dryRun := range []bool{true, false} {
		if _, err := s.RotateKey(context.Background(), rotator, dryRun); !errors.Is(err, ErrKeyFiles) {
			t.Errorf("rotate (dry run %v) over a key file that cannot be opened: %v, want ErrKeyFiles", dryRun, err)
		}
	}
	allow()
	if s.KeyID() != before || !maps.Equal(keyDir(t, keyFile), files) || !slices.Equal(auditActions(t, s), audit) {
		t.Fatal("the refused rotation changed the key, the key files or the audit log")
	}
}

// keyDirNames returns the names in the key file's directory, sorted.
func keyDirNames(t *testing.T, keyFile string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(keyFile))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A rotation never replaces a file it would keep a displaced key file as: it is refused, and nothing changes.
func TestRotateKeyIsRefusedWhenTheDisplacedNameIsTaken(t *testing.T) {
	s, _, keyFile, _ := templateStore(t)
	before := s.KeyID()
	other := writeKey(t, keyFile, bytes.Repeat([]byte{9}, 32))
	writeKey(t, keyFile+".displaced."+keyIDOf(bytes.Repeat([]byte{9}, 32)).String(), []byte("an earlier copy"))
	files := keyDir(t, other)
	if _, err := s.RotateKey(context.Background(), rotator, false); !errors.Is(err, ErrKeyFiles) {
		t.Fatalf("rotate with the displaced name taken: %v, want ErrKeyFiles", err)
	}
	if s.KeyID() != before || !maps.Equal(keyDir(t, keyFile), files) {
		t.Fatal("the refused rotation changed the key or the key files")
	}
}

// A rotation over a deleted or displaced key file first writes the key in use back to the key file, so a failure after that
// leaves key files Open settles, as at every other step: a reseal failure or a commit that did not apply leaves the state
// sealed with the key in use, and a commit that applied leaves it sealed with the key in <key>.next.
func TestRotateKeyOverAMissingKeyFileFailsIntoAStateOpenSettles(t *testing.T) {
	lost := errors.New("the commit failed")
	for _, start := range []struct {
		name    string
		prepare func(t *testing.T, keyFile string)
	}{
		{"deleted", func(t *testing.T, keyFile string) {
			if err := os.Remove(keyFile); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced by another key", func(t *testing.T, keyFile string) { writeKey(t, keyFile, bytes.Repeat([]byte{9}, 32)) }},
	} {
		for _, failure := range []struct {
			name string
			// fail makes the rotation fail and returns what repairs the store before it closes.
			fail func(t *testing.T, s *Store) (repair func())
			// committed says whether the state ends sealed with the rotation's new key.
			committed bool
		}{
			{"reseal failure", breakResealing, false},
			{"commit error without the commit", func(t *testing.T, s *Store) func() {
				s.commitRotation = func(*sql.Tx) error { return lost }
				return func() {}
			}, false},
			{"commit error after the commit", func(t *testing.T, s *Store) func() {
				s.FailRotationCommitForTest(lost)
				return func() {}
			}, true},
		} {
			t.Run(start.name+"/"+failure.name, func(t *testing.T) {
				s, dir, keyFile, oldKey := templateStore(t)
				opID := fillState(t, s)
				start.prepare(t, keyFile)
				repair := failure.fail(t, s)
				if _, err := s.RotateKey(context.Background(), rotator, false); err == nil {
					t.Fatal("the rotation succeeded")
				}
				if got, err := os.ReadFile(keyFile); err != nil || !bytes.Equal(got, oldKey) {
					t.Fatalf("the key file does not hold the key in use after the failed rotation: %v", err)
				}
				next, _ := os.ReadFile(keyFile + ".next")
				repair()
				s.Close()

				reopened, err := Open(dir, keyFile, "prod")
				if err != nil {
					t.Fatalf("open after the failed rotation: %v", err)
				}
				defer reopened.Close()
				readsEverything(t, reopened, opID)
				want := oldKey
				if failure.committed {
					want = next
				}
				if got, err := os.ReadFile(keyFile); err != nil || len(want) != 32 || !bytes.Equal(got, want) {
					t.Fatalf("open did not settle the key file to the key that seals the state: %v", err)
				}
				if _, err = os.Stat(keyFile + ".next"); !os.IsNotExist(err) {
					t.Fatalf("open left the next key: %v", err)
				}
			})
		}
	}
}

// A commit that reports an error does not say which key the state is sealed with. Until Open settles it, the store reads
// everything and seals nothing, whether or not the commit applied, so no value depends on a key that a later
// ForgetPreviousKey deletes.
func TestAFailedRotationCommitStopsSealingUntilTheStoreIsOpenedAgain(t *testing.T) {
	lost := errors.New("the answer to the commit was lost")
	for _, tc := range []struct {
		name string
		fail func(*Store)
	}{
		{"the commit applied", func(s *Store) { s.FailRotationCommitForTest(lost) }},
		{"the commit did not apply", func(s *Store) { s.commitRotation = func(*sql.Tx) error { return lost } }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, dir, keyFile, _ := templateStore(t)
			ctx := context.Background()
			opID := fillState(t, s)
			// An earlier rotation leaves a previous key for ForgetPreviousKey to delete.
			if _, err := s.RotateKey(ctx, rotator, false); err != nil {
				t.Fatal(err)
			}
			before := s.KeyID()
			tc.fail(s)
			if _, err := s.RotateKey(ctx, rotator, false); !errors.Is(err, ErrKeyFiles) {
				t.Fatalf("rotate with a failing commit: %v, want ErrKeyFiles", err)
			}

			readsEverything(t, s, opID)
			if err := s.PutSecret(ctx, rotator, SecretInfo{Name: "NEW"}, []byte("new-value")); !errors.Is(err, ErrKeyFiles) {
				t.Errorf("a new secret: %v, want ErrKeyFiles", err)
			}
			if _, _, err := s.Secret(ctx, "NEW"); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("the refused secret was stored: %v", err)
			}
			snapshot := filepath.Join(t.TempDir(), "state.db")
			if _, err := s.Snapshot(ctx, snapshot); !errors.Is(err, ErrKeyFiles) {
				t.Errorf("a snapshot: %v, want ErrKeyFiles", err)
			}
			if _, err := os.Stat(snapshot); !os.IsNotExist(err) {
				t.Errorf("the refused snapshot left a file: %v", err)
			}
			if s.HasPreviousKey() {
				t.Error("the store promises to drop a previous key at the next snapshot, which it refuses")
			}
			if _, err := s.BeginPark(ctx, rotator, "192.0.2.1:7443", "192.0.2.2:7443", nil, nil); !errors.Is(err, ErrKeyFiles) {
				t.Errorf("the start of a move: %v, want ErrKeyFiles", err)
			}
			if _, ok, err := s.Handoff(ctx); ok || err != nil {
				t.Errorf("the refused move was recorded: %v %v", ok, err)
			}
			// A snapshot that was taken before the rotation can finish after it.
			files := keyDir(t, keyFile)
			if err := s.ForgetPreviousKey(ctx, before); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(keyDir(t, keyFile), files) {
				t.Error("ForgetPreviousKey changed the key files")
			}
			readsEverything(t, s, opID)
			backupID, backupKey, err := s.CurrentBackupKey()
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}

			reopened, err := Open(dir, keyFile, "prod")
			if err != nil {
				t.Fatalf("open after the failed commit: %v", err)
			}
			t.Cleanup(func() { reopened.Close() })
			readsEverything(t, reopened, opID)
			if err = reopened.PutSecret(ctx, rotator, SecretInfo{Name: "NEW"}, []byte("new-value")); err != nil {
				t.Fatalf("a new secret after open: %v", err)
			}
			id, err := reopened.Snapshot(ctx, snapshot)
			if err != nil {
				t.Fatalf("a snapshot after open: %v", err)
			}
			if err = reopened.ForgetPreviousKey(ctx, id); err != nil {
				t.Fatal(err)
			}
			if err = reopened.Close(); err != nil {
				t.Fatal(err)
			}

			alone, err := Open(dir, keyFile, "prod")
			if err != nil {
				t.Fatalf("open with the current key alone: %v", err)
			}
			defer alone.Close()
			if alone.HasPreviousKey() {
				t.Error("the previous key was not forgotten")
			}
			readsEverything(t, alone, opID)
			if _, v, err := alone.Secret(ctx, "NEW"); err != nil || string(v) != "new-value" {
				t.Errorf("the new secret: %q %v", v, err)
			}
			if got, err := alone.BackupKey(ctx, backupID); err != nil || got != backupKey {
				t.Errorf("the key of a workload backup made before the store was opened again: %v", err)
			}
		})
	}
}

// A <key>.next beside a key file that cannot be read still marks an unsettled rotation: the refusal names the key files, not a
// read failure.
func TestRotateKeyIsRefusedWithAnUnreadableKeyFileBesideANextKey(t *testing.T) {
	s, _, keyFile, _ := templateStore(t)
	before := s.KeyID()
	next := writeKey(t, keyFile+".next", randomKey(t))
	staged, err := os.ReadFile(next)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(keyFile, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RotateKey(context.Background(), rotator, false); !errors.Is(err, ErrKeyFiles) {
		t.Fatalf("rotate with an unreadable key file beside a next key: %v, want ErrKeyFiles", err)
	}
	if got, err := os.ReadFile(next); err != nil || !bytes.Equal(got, staged) || s.KeyID() != before {
		t.Fatalf("the refused rotation changed the next key or the key in use: %v", err)
	}
}

// A Commit that reports an error may still have applied the transaction, so the rotation keeps <key>.next, as a crash at that
// point would, and Open settles the key files by the key check. Since <key>.next can hold the only copy of the key in use, the
// error is ErrKeyFiles, whose answer tells the operator to keep it.
func TestRotateKeyKeepsTheNextKeyWhenItsCommitReportsAnError(t *testing.T) {
	s, dir, keyFile, oldKey := templateStore(t)
	ctx := context.Background()
	opID := fillState(t, s)
	lost := errors.New("the answer to the commit was lost")
	s.FailRotationCommitForTest(lost)
	rep, err := s.RotateKey(ctx, rotator, false)
	if !errors.Is(err, ErrKeyFiles) || !errors.Is(err, lost) {
		t.Fatalf("rotate with a failing commit: %v, want ErrKeyFiles wrapping the commit error", err)
	}
	next, err := os.ReadFile(keyFile + ".next")
	if err != nil || keyIDOf(next).String() != rep.NewKeyID {
		t.Fatalf("the next key was not kept: %v", err)
	}
	if got, _ := os.ReadFile(keyFile); !bytes.Equal(got, oldKey) {
		t.Fatal("the key file changed")
	}
	s.Close()

	reopened, err := Open(dir, keyFile, "prod")
	if err != nil {
		t.Fatalf("open after the failed commit: %v", err)
	}
	defer reopened.Close()
	readsEverything(t, reopened, opID)
	if got, _ := os.ReadFile(keyFile); !bytes.Equal(got, next) {
		t.Fatal("open did not put the new key in the key file")
	}
	if _, err = os.Stat(keyFile + ".next"); !os.IsNotExist(err) {
		t.Fatalf("open left the next key: %v", err)
	}
}

// A rotation that fails before its commit leaves the state sealed with the key file, so it removes the next key it wrote.
func TestRotateKeyRemovesItsNextKeyWhenItFailsBeforeTheCommit(t *testing.T) {
	s, dir, keyFile, _ := templateStore(t)
	opID := fillState(t, s)
	before := s.KeyID()
	files := keyDir(t, keyFile)
	repair := breakResealing(t, s)
	if _, err := s.RotateKey(context.Background(), rotator, false); err == nil || errors.Is(err, ErrKeyFiles) {
		t.Fatalf("rotate with a value no key opens: %v", err)
	}
	if s.KeyID() != before || !maps.Equal(keyDir(t, keyFile), files) {
		t.Fatal("the failed rotation changed the key or left a key file")
	}
	repair()
	s.Close()

	reopened, err := Open(dir, keyFile, "prod")
	if err != nil {
		t.Fatalf("open after the failed rotation: %v", err)
	}
	defer reopened.Close()
	readsEverything(t, reopened, opID)
	if !maps.Equal(keyDir(t, keyFile), files) {
		t.Fatal("open changed the key files")
	}
}

// Writing <key>.next can rename the file into place and then fail to sync its directory. The rotation stops before its commit,
// so it removes the file it put there: a <key>.next left behind would refuse every later rotation.
func TestRotateKeyRemovesItsNextKeyWhenStagingItFailsAfterTheRename(t *testing.T) {
	s, _, keyFile, _ := templateStore(t)
	ctx := context.Background()
	opID := fillState(t, s)
	before := s.KeyID()
	files := keyDir(t, keyFile)
	s.stageNextKey = func(path string, key []byte) (bool, error) {
		renamed, err := writeKeyFile(path, key)
		if err != nil || !renamed {
			return renamed, fmt.Errorf("the staging fixture did not rename the key: %w", err)
		}
		return true, errors.New("cannot sync the key directory")
	}
	if _, err := s.RotateKey(ctx, rotator, false); err == nil || errors.Is(err, ErrKeyFiles) {
		t.Fatalf("rotate with a failing directory sync: %v", err)
	}
	if s.KeyID() != before || !maps.Equal(keyDir(t, keyFile), files) {
		t.Fatal("the failed rotation changed the key or left a key file")
	}
	s.stageNextKey = nil
	if _, err := s.RotateKey(ctx, rotator, false); err != nil {
		t.Fatalf("rotate after the failed staging: %v", err)
	}
	readsEverything(t, s, opID)
}

// A crash after the next key was written and before the transaction committed leaves a stray next key. The state is still
// sealed with the key file, so Open works and removes the stray.
func TestACrashBeforeTheCommitLeavesTheKeyInUse(t *testing.T) {
	oldKey := randomKey(t)
	s, dir, keyFile := keyedStore(t, oldKey)
	opID := fillState(t, s)
	s.Close()
	writeKey(t, keyFile+".next", randomKey(t))

	reopened, err := Open(dir, keyFile, "prod")
	if err != nil {
		t.Fatalf("open after a crash before the commit: %v", err)
	}
	defer reopened.Close()
	readsEverything(t, reopened, opID)
	if _, err = os.Stat(keyFile + ".next"); !os.IsNotExist(err) {
		t.Fatalf("the stray next key is left: %v", err)
	}
	if got, _ := os.ReadFile(keyFile); !bytes.Equal(got, oldKey) {
		t.Fatal("the key file changed")
	}
}

// A crash after the commit and before the key files were renamed leaves the state sealed with the next key. Open finishes the
// renames, so the key file is the new key and the old one is the previous key.
func TestACrashAfterTheCommitIsFinishedByOpen(t *testing.T) {
	for _, name := range []string{"before any rename", "after the previous key was written"} {
		t.Run(name, func(t *testing.T) {
			oldKey := randomKey(t)
			s, dir, keyFile := keyedStore(t, oldKey)
			opID := fillState(t, s)
			if _, err := s.RotateKey(context.Background(), rotator, false); err != nil {
				t.Fatal(err)
			}
			newKey, err := os.ReadFile(keyFile)
			if err != nil {
				t.Fatal(err)
			}
			s.Close()
			// What the disk held when the agent died: the committed state, the old key still in place, the new one beside it.
			writeKey(t, keyFile, oldKey)
			writeKey(t, keyFile+".next", newKey)
			if name == "before any rename" {
				os.Remove(keyFile + ".prev")
			}

			reopened, err := Open(dir, keyFile, "prod")
			if err != nil {
				t.Fatalf("open after a crash after the commit: %v", err)
			}
			defer reopened.Close()
			readsEverything(t, reopened, opID)
			if got, _ := os.ReadFile(keyFile); !bytes.Equal(got, newKey) {
				t.Fatal("the key file is not the new key")
			}
			if got, _ := os.ReadFile(keyFile + ".prev"); !bytes.Equal(got, oldKey) {
				t.Fatal("the previous key is not the old key")
			}
			if _, err = os.Stat(keyFile + ".next"); !os.IsNotExist(err) {
				t.Fatalf("the next key is left: %v", err)
			}
		})
	}
}

func TestOpenRefusesAKeyThatOpensNeitherTheStateNorItsNextKey(t *testing.T) {
	s, dir, keyFile := keyedStore(t, randomKey(t))
	s.Close()
	other := writeKey(t, keyFile+".other", randomKey(t))
	writeKey(t, other+".next", randomKey(t))
	if _, err := Open(dir, other, "prod"); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("open with a key that is neither: %v", err)
	}
	if _, err := os.Stat(other + ".next"); err != nil {
		t.Fatalf("a refused open removed a key file: %v", err)
	}
}

func TestForgetPreviousKeyWaitsForASnapshotMadeWithTheCurrentKey(t *testing.T) {
	s, _, keyFile := keyedStore(t, randomKey(t))
	ctx := context.Background()
	opID := fillState(t, s)
	old := s.KeyID()
	if _, err := s.RotateKey(ctx, rotator, false); err != nil {
		t.Fatal(err)
	}
	// A snapshot made with the old key does not release the previous key.
	if err := s.ForgetPreviousKey(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyFile + ".prev"); err != nil {
		t.Fatalf("a snapshot of the old key released the previous key: %v", err)
	}
	if !s.HasPreviousKey() {
		t.Fatal("HasPreviousKey is false")
	}
	if err := s.ForgetPreviousKey(ctx, s.KeyID()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyFile + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("the previous key is kept: %v", err)
	}
	if s.HasPreviousKey() {
		t.Fatal("HasPreviousKey is true")
	}
	readsEverything(t, s, opID)
	if err := s.ForgetPreviousKey(ctx, s.KeyID()); err != nil {
		t.Fatalf("forgetting twice: %v", err)
	}
}

func TestSnapshotNamesTheKeyThatSealedIt(t *testing.T) {
	s, _, _ := keyedStore(t, randomKey(t))
	ctx := context.Background()
	fillState(t, s)
	first, err := s.Snapshot(ctx, t.TempDir()+"/a.db")
	if err != nil || first != s.KeyID() {
		t.Fatalf("snapshot key %q (%v), store key %s", first, err, s.KeyID())
	}
	if _, err = s.RotateKey(ctx, rotator, false); err != nil {
		t.Fatal(err)
	}
	second, err := s.Snapshot(ctx, t.TempDir()+"/b.db")
	if err != nil || second != s.KeyID() || second == first {
		t.Fatalf("snapshot key after a rotation %q (%v), store key %s", second, err, s.KeyID())
	}
}

// TestEverySealedColumnIsRotated reads the schema and fails for a column that can hold a sealed value and is missing from
// sealedColumns: one named sealed, ending in _sealed or named receipt, and any BLOB column that is not listed as plain.
func TestEverySealedColumnIsRotated(t *testing.T) {
	s, _, _ := testStoreEnv(t, "prod")
	// BLOB columns that hold plain data. A new BLOB column is either one of these or a sealed column in sealedColumns.
	plain := map[string]bool{
		"operations.request_hash": true, "operations.public_request": true, "operations.reason_meta": true, "audit.retired_request_hash": true,
		"events.data": true, "releases.manifest": true, "environment_settings.manifest": true, "environment_settings.apps": true, "approvals.plan": true,
		"handoff_volumes.labels": true, "handoff_apps.pins": true, "trivy_checkpoint.payload": true,
		"cloudflare_credentials.current_metadata": true, "cloudflare_credentials.previous_metadata": true,
	}
	// Sealed values issued for a peer server: a rotation never reseals or rewrites them (amendment A8-14).
	peer := map[string]bool{"handoff.receipt": true, "handoff.completion": true}
	rotated := map[string]bool{}
	for _, c := range sealedColumns {
		rotated[c.table+"."+c.column] = true
	}
	rows, err := s.db.Query(`SELECT m.name, p.name, p.type FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var table, column, typ string
		if err = rows.Scan(&table, &column, &typ); err != nil {
			t.Fatal(err)
		}
		name := table + "." + column
		seen[name] = true
		looksSealed := column == "sealed" || column == "receipt" || strings.HasSuffix(column, "_sealed")
		switch {
		case rotated[name]:
			if peer[name] {
				t.Errorf("%s holds a seal issued for a peer server and RotateKey must leave it as issued", name)
			}
		case peer[name]:
		case looksSealed:
			t.Errorf("%s holds a sealed value and RotateKey does not reseal it: add it to sealedColumns", name)
		case typ == "BLOB" && !plain[name]:
			t.Errorf("%s is a BLOB column that is neither sealed nor listed as plain: if it holds a sealed value, add it to sealedColumns", name)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	for name := range rotated {
		if !seen[name] {
			t.Errorf("sealedColumns names %s, which is not in the schema", name)
		}
	}
}

func TestRotateKeyKeepsAValueOfAnotherEnvironmentOpenable(t *testing.T) {
	// The state holds one environment's values, but a row of another one must not be lost by a rotation: it is resealed under
	// its own environment.
	s, _, _ := keyedStore(t, randomKey(t))
	ctx := context.Background()
	sealed, err := s.sealFor("other", "secret:X\x00", []byte("other-value"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`INSERT INTO secrets VALUES('other','X','',?)`, sealed); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RotateKey(ctx, rotator, false); err != nil {
		t.Fatal(err)
	}
	var got []byte
	if err = s.db.QueryRow(`SELECT sealed FROM secrets WHERE environment='other'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if plain, err := s.openFor("other", "secret:X\x00", got); err != nil || string(plain) != "other-value" {
		t.Fatalf("other environment's value: %q %v", plain, err)
	}
	var count int
	if err = s.db.QueryRow(`SELECT count(*) FROM secrets WHERE environment='other'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("%d %v", count, err)
	}
}

// A secret written while a rotation runs is sealed with the old key before the commit and the new one after it, never the old
// key after the commit: dropping the previous key must not lose it.
func TestSecretsWrittenDuringARotationSurviveDroppingThePreviousKey(t *testing.T) {
	s, _, _ := keyedStore(t, randomKey(t))
	ctx := context.Background()
	type writes struct {
		names []string
		err   error
	}
	stop := make(chan struct{})
	afterRotation := make(chan struct{})
	requests := make(chan chan struct{})
	done := make(chan writes, 1)
	held := make(chan writes, 1)
	approvalStarted := make(chan struct{})
	go func() {
		var out writes
		defer func() { done <- out }()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			var ack chan struct{}
			select {
			case ack = <-requests:
			default:
			}
			name := "S" + strconv.Itoa(i)
			if out.err = s.PutSecret(ctx, rotator, SecretInfo{Name: name}, []byte("v"+name)); out.err != nil {
				return
			}
			out.names = append(out.names, name)
			if ack != nil {
				close(ack)
			}
		}
	}()
	go func() {
		var out writes
		defer func() { held <- out }()
		for len(out.names) < MaxPendingApprovals-5 {
			if len(out.names) == MaxPendingApprovals-6 {
				select {
				case <-afterRotation:
				case <-stop:
					return
				}
			}
			select {
			case <-stop:
				return
			default:
			}
			a, err := s.CreateApproval(ctx, newApproval("secret set X"), []byte(`{"value":"held"}`))
			if err != nil {
				out.err = err
				return
			}
			out.names = append(out.names, a.ID)
			if len(out.names) == 1 {
				close(approvalStarted)
			}
		}
	}()
	joined := false
	defer func() {
		if !joined {
			close(stop)
			<-done
			<-held
		}
	}()
	waitSecret := func() {
		t.Helper()
		ack := make(chan struct{})
		select {
		case requests <- ack:
		case result := <-done:
			done <- result
			t.Fatalf("secret writer stopped: %v", result.err)
		}
		select {
		case <-ack:
		case result := <-done:
			done <- result
			t.Fatalf("secret writer stopped: %v", result.err)
		}
	}
	waitSecret()
	select {
	case <-approvalStarted:
	case result := <-held:
		held <- result
		t.Fatalf("approval writer stopped: %v", result.err)
	}
	if _, err := s.RotateKey(ctx, rotator, false); err != nil {
		t.Fatal(err)
	}
	close(afterRotation)
	waitSecret()
	approvals := <-held
	if approvals.err != nil {
		held <- approvals
		t.Fatal(approvals.err)
	}
	// Stop and join the secret writer before closing the store.
	close(stop)
	secrets := <-done
	joined = true
	if secrets.err != nil {
		t.Fatal(secrets.err)
	}
	if err := s.ForgetPreviousKey(ctx, s.KeyID()); err != nil {
		t.Fatal(err)
	}
	for _, id := range approvals.names {
		if request, err := s.ApprovalRequest(ctx, id); err != nil || string(request) != `{"value":"held"}` {
			t.Fatalf("approval %s after the previous key was dropped: %q %v", id, request, err)
		}
	}
	for _, name := range secrets.names {
		if _, v, err := s.Secret(ctx, name); err != nil || string(v) != "v"+name {
			t.Fatalf("%s after the previous key was dropped: %q %v", name, v, err)
		}
	}
}
