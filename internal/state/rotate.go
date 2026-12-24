package state

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// sealedColumn is one column that holds sealed values, and how to find the record each value was sealed under. query returns
// one row per value: the row ID, the environment the value belongs to, two strings that name the row, and the sealed value.
// record builds the record from the two names. A rotation reseals every column listed here, so a column that holds sealed
// values and is missing from sealedColumns is a bug; TestEverySealedColumnIsRotated reads the schema to catch it. The
// handoff row's receipt and completion are the one exception: they are seals issued for a peer server, which opens them
// under the key they were made with, so a rotation leaves them as issued (amendment A8-14).
type sealedColumn struct {
	table, column string
	query         string
	record        func(a, b string) (string, error)
}

func secretRecord(name, registry string) string { return "secret:" + name + "\x00" + registry }
func intentRecord(opID string, ordinal int, part string) string {
	return "intent:" + opID + ":" + strconv.Itoa(ordinal) + ":" + part
}
func diagnosticRecord(opID string, seq int) string {
	return "diagnostic:" + opID + ":" + strconv.Itoa(seq)
}
func approvalRecord(id string) string         { return "approval:" + id + ":request" }
func approvalDecisionRecord(id string) string { return "approval:" + id + ":decision" }
func jobOutputRecord(runID string) string     { return "job_output:" + runID }

// serverTokenRecord is the record of a registered server's token. A server belongs to no environment, so its token is
// sealed for the empty one.
func serverTokenRecord(nodeID string) string { return "server:" + nodeID + ":token" }

func intentPart(part string) func(a, b string) (string, error) {
	return func(opID, ordinal string) (string, error) {
		n, err := strconv.Atoi(ordinal)
		if err != nil {
			return "", err
		}
		return intentRecord(opID, n, part), nil
	}
}

const intentRows = `SELECT i.rowid,o.environment,i.operation_id,CAST(i.ordinal AS TEXT),i.%s FROM intents i JOIN operations o ON o.id=i.operation_id WHERE i.%[1]s IS NOT NULL`

var sealedColumns = []sealedColumn{
	{"metadata", "value", `SELECT rowid,'',name,'',value FROM metadata WHERE name='` + keyCheckName + `'`, func(a, b string) (string, error) { return keyCheckName, nil }},
	{"secrets", "sealed", `SELECT rowid,environment,name,registry,sealed FROM secrets`, func(a, b string) (string, error) { return secretRecord(a, b), nil }},
	{"intents", "before_sealed", fmt.Sprintf(intentRows, "before_sealed"), intentPart("before")},
	{"intents", "desired_sealed", fmt.Sprintf(intentRows, "desired_sealed"), intentPart("desired")},
	{"intents", "receipt", fmt.Sprintf(intentRows, "receipt"), intentPart("receipt")},
	{"diagnostics", "sealed", `SELECT d.rowid,o.environment,d.operation_id,CAST(d.seq AS TEXT),d.sealed FROM diagnostics d JOIN operations o ON o.id=d.operation_id`, func(opID, seq string) (string, error) {
		n, err := strconv.Atoi(seq)
		if err != nil {
			return "", err
		}
		return diagnosticRecord(opID, n), nil
	}},
	{"job_runs", "output_sealed", `SELECT rowid,environment,CAST(id AS TEXT),'',output_sealed FROM job_runs WHERE output_sealed IS NOT NULL`, func(id, _ string) (string, error) { return jobOutputRecord(id), nil }},
	{"approvals", "request_sealed", `SELECT rowid,environment,id,'',request_sealed FROM approvals`, func(id, _ string) (string, error) { return approvalRecord(id), nil }},
	{"approvals", "decision_sealed", `SELECT rowid,environment,id,'',decision_sealed FROM approvals WHERE decision_sealed IS NOT NULL`, func(id, _ string) (string, error) { return approvalDecisionRecord(id), nil }},
	{"backup_keys", "sealed", `SELECT rowid,environment,key_id,'',sealed FROM backup_keys`, func(id, _ string) (string, error) { return backupKeyRecord(id), nil }},
	{"servers", "token_sealed", `SELECT rowid,'',node_id,'',token_sealed FROM servers`, func(nodeID, _ string) (string, error) { return serverTokenRecord(nodeID), nil }},
}

type sealedValue struct {
	rowid  int64
	env    string
	record string
	sealed []byte
}

// values reads every value of the column. All rows are read before any is changed.
func (c sealedColumn) values(ctx context.Context, tx *sql.Tx) ([]sealedValue, error) {
	rows, err := tx.QueryContext(ctx, c.query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sealedValue
	for rows.Next() {
		var v sealedValue
		var a, b string
		if err = rows.Scan(&v.rowid, &v.env, &a, &b, &v.sealed); err != nil {
			return nil, err
		}
		v.record, err = c.record(a, b)
		if err != nil {
			return nil, fmt.Errorf("invalid %s record number: %w", c.table, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ErrKeyFiles means the key files do not settle the key the store seals with: a rotation committed and could not rename them,
// so the new key is only in <key>.next; its commit reported an error, so <key>.next stays and may hold the key in use, and
// until Open settles that the store also refuses to seal a value or take a snapshot; or RotateKey refused because <key>.next
// exists or a key file it would keep aside cannot be. The agent shows its text, so it holds in every one of those cases.
var ErrKeyFiles = errors.New("the state key files are not settled; keep the key file and any .next file beside it as they are, and check which key the state is sealed with before restarting the agent")

// RotateReport says what a rotation did, or with a dry run what it would do. The key IDs name keys and never reveal them.
type RotateReport struct {
	OldKeyID string
	// NewKeyID is empty for a dry run.
	NewKeyID string
	// Values is how many sealed values were sealed again.
	Values int
	// KeyFile is the file that holds the current key.
	KeyFile string
}

// RotateKey replaces the key the state is sealed with. It writes a new key beside the key file, seals every value again in one
// transaction and records the rotation in the audit log, then renames the key files: the old key is kept as <key>.prev until
// ForgetPreviousKey drops it. It refuses with ErrConflict while an operation runs or the lock is held, and with ErrKeyFiles
// while an earlier rotation's <key>.next exists. A key file that does not hold the key in use is kept aside (see
// displacedKeyFile), and the key in use is written back to <key> before anything is staged. A crash before that write is
// durable leaves the key files as the rotation found them, plus the displaced copy. A crash after it leaves a state that Open
// settles: the transaction either committed or it did not, and the key check says which key is current.
// With dryRun it checks the same and counts the values, and changes nothing.
func (s *Store) RotateKey(ctx context.Context, actor Actor, dryRun bool) (RotateReport, error) {
	rep := RotateReport{KeyFile: s.keyFile}
	if actor.ID == "" {
		return rep, errors.New("actor required")
	}
	if !s.rotate.TryLock() {
		return rep, ErrConflict
	}
	defer s.rotate.Unlock()
	if err := s.keyFilesSettled(); err != nil {
		return rep, err
	}
	displaced, err := s.displacedKeyFile()
	if err != nil {
		return rep, err
	}
	// The transaction holds the store's only connection, so nothing else changes the state until it ends.
	tx, err := s.begin(ctx)
	if err != nil {
		return rep, err
	}
	defer tx.Rollback()
	// A dry run changes nothing, so a handoff does not refuse it (amendment A8-7); the rotation itself meets the gate.
	check := s.checkNoLock
	if dryRun {
		check = s.checkLockFree
	}
	if err = check(ctx, tx); err != nil {
		return rep, err
	}
	var running int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE environment=? AND state='running'`, s.env).Scan(&running); err != nil {
		return rep, err
	}
	if running != 0 {
		return rep, ErrConflict
	}
	rep.OldKeyID = s.KeyID()
	if dryRun {
		for _, c := range sealedColumns {
			values, err := c.values(ctx, tx)
			if err != nil {
				return rep, err
			}
			rep.Values += len(values)
		}
		return rep, nil
	}
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return rep, err
	}
	next, err := newStateKey(raw)
	if err != nil {
		return rep, err
	}
	rep.NewKeyID = next.id.String()
	// A key file that does not hold the key in use was changed under the running store. A copy of it is kept before anything
	// else is written, and stays whatever happens next.
	if displaced != "" {
		if err = keepAside(s.keyFile, displaced); err != nil {
			return rep, fmt.Errorf("%w: %w", ErrKeyFiles, err)
		}
	}
	if s.keptAside != nil {
		if err = s.keptAside(); err != nil {
			return rep, fmt.Errorf("%w: %w", ErrKeyFiles, err)
		}
	}
	// Open needs the key file, so the key in use replaces it in one rename before <key>.next is staged. Until that rename is
	// durable the key file holds what it held before the rotation, so a crash keeps the starting state: a key file that held
	// another key, or none, still keeps Open from starting until the operator acts, and the displaced copy is kept. Once the
	// key in use is in place, Open recovers from it, and from <key>.next once that is staged.
	if _, err = writeKeyFile(s.keyFile, s.ring().current.raw); err != nil {
		return rep, fmt.Errorf("%w: %w", ErrKeyFiles, err)
	}
	stage := writeKeyFile
	if s.stageNextKey != nil {
		stage = s.stageNextKey
	}
	// The <key>.next this call renamed into place is removed on any failure before the commit, including a failed sync after
	// the rename. keyFilesSettled showed that no other <key>.next existed.
	commitAttempted := false
	staged, err := stage(s.keyFile+KeyNextSuffix, raw)
	if staged {
		defer func() {
			if !commitAttempted {
				os.Remove(s.keyFile + KeyNextSuffix) //nolint:errcheck // The uncommitted rotation error determines the result; this removes its staged key.
			}
		}()
	}
	if err != nil {
		return rep, fmt.Errorf("cannot write the next key: %w", err)
	}

	// No value is sealed or opened by anyone else from here to the swap: seal and open wait for the lock.
	s.mu.Lock()
	locked := true
	unlock := func() {
		if locked {
			s.mu.Unlock()
			locked = false
		}
	}
	defer unlock()
	old := s.keys
	for _, c := range sealedColumns {
		values, err := c.values(ctx, tx)
		if err != nil {
			return rep, err
		}
		for _, v := range values {
			plain, err := openWith(old, v.env, v.record, v.sealed)
			if err != nil {
				return rep, fmt.Errorf("%s.%s: %w", c.table, c.column, err)
			}
			resealed, err := sealWith(next, v.env, v.record, plain)
			if err != nil {
				return rep, err
			}
			if _, err = tx.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.column+`=? WHERE rowid=?`, resealed, v.rowid); err != nil {
				return rep, err
			}
			rep.Values++
		}
	}
	// The old key's backup key is kept, sealed with the next key, so backups sealed under it still restore once the previous
	// key is forgotten. It is inserted after the loop, which opens every row with the old key.
	retired, err := deriveBackupKey(old.current.raw)
	if err != nil {
		return rep, err
	}
	oldID := old.current.id.String()
	sealedRetired, err := sealWith(next, s.env, backupKeyRecord(oldID), retired[:])
	if err != nil {
		return rep, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_keys VALUES(?,?,?)`, s.env, oldID, sealedRetired); err != nil {
		return rep, err
	}
	if err = auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: "key_rotate"}, "succeeded"); err != nil {
		return rep, err
	}
	commit := tx.Commit
	if s.commitRotation != nil {
		commit = func() error { return s.commitRotation(tx) }
	}
	// A Commit that reports an error may still have applied the transaction, so the next key stays from here on. Open settles
	// the key files by the key check, as after a crash. It can be the only copy of the key in use, so the error is ErrKeyFiles.
	// Reading the key check here would prove nothing: the connection can still hold the transaction. The ring keeps both keys to
	// open values and seals with neither.
	commitAttempted = true
	if err = commit(); err != nil {
		s.keys = keyring{current: old.current, others: append([]stateKey{next}, old.others...), unsettled: true}
		return rep, fmt.Errorf("%w: %w", ErrKeyFiles, err)
	}
	s.keys = keyring{current: next, others: []stateKey{old.current}}
	unlock()
	if err = finishRotation(s.keyFile, old.current); err != nil {
		return rep, fmt.Errorf("%w: %v", ErrKeyFiles, err)
	}
	return rep, nil
}

// keyFilesSettled refuses a rotation with ErrKeyFiles while <key>.next exists or its absence cannot be established. It is left
// by an earlier rotation that only Open settles, and the state may be sealed with it, so a rotation never replaces or removes
// it. What the key file holds never refuses a rotation, which is the only operation that writes the key in use back to disk,
// but a directory, a symlink or a file that cannot be opened in its place does (see displacedKeyFile).
func (s *Store) keyFilesSettled() error {
	if nextKeyMayExist(s.keyFile) {
		return fmt.Errorf("%w: %w", ErrKeyFiles, ErrRotationUnsettled)
	}
	return nil
}

// displacedKeyFile names where a rotation copies the key file before the key in use replaces it, or returns "" when the key
// file holds the key in use or is missing. A file that holds another key is kept as <key>.displaced.<id>, and a file it
// cannot read as a key as <key>.displaced, which may still be a key: readKey also refuses a key with another owner or mode.
// A name that is taken, a key file that is not a regular file, or one that cannot be opened refuses the rotation with
// ErrKeyFiles, so a rotation never replaces or deletes anything it cannot keep a copy of.
func (s *Store) displacedKeyFile() (string, error) {
	if info, err := os.Lstat(s.keyFile); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("%w: %w", ErrKeyFiles, err)
	} else if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: the key file is not a regular file", ErrKeyFiles)
	}
	name := s.keyFile + keyDisplacedSuffix
	if raw, err := readKey(s.keyFile); err == nil {
		id := keyIDOf(raw)
		clear(raw)
		if id == s.ring().current.id {
			return "", nil
		}
		name += "." + id.String()
	}
	src, err := openKeyFile(s.keyFile)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrKeyFiles, err)
	}
	src.Close() //nolint:errcheck // Nothing was written; the open shows that keepAside can read the file.
	if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: the name for the displaced key file is taken", ErrKeyFiles)
	}
	return name, nil
}

// openKeyFile opens the key file for a copy. It returns only a regular file, checked on the opened handle, so it never follows
// a symlink to another file.
func openKeyFile(keyFile string) (*os.File, error) {
	info, err := os.Lstat(keyFile)
	if err != nil {
		return nil, err
	}
	src, err := os.Open(keyFile)
	if err != nil {
		return nil, err
	}
	opened, err := src.Stat()
	if err == nil && (!info.Mode().IsRegular() || !os.SameFile(info, opened)) {
		err = errors.New("the key file is not a regular file")
	}
	if err != nil {
		src.Close() //nolint:errcheck // The refusal determines the result; close releases the handle.
		return nil, err
	}
	return src, nil
}

// keepAside copies the key file to name, which it creates, then syncs the copy and its folder. A copy cut short is left as it
// is: the key file itself is untouched, and a displaced file is never removed.
func keepAside(keyFile, name string) error {
	src, err := openKeyFile(keyFile)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(name))
}
