package state

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
)

// A backup key is the 32-byte key that seals workload backups. It is derived from a state key and named by that state key's
// ID, so the operator's saved state key copy is enough to restore the backups sealed under it. A retired backup key is the
// backup key of a state key that a rotation replaced: RotateKey keeps it in backup_keys, sealed with the current state key,
// so older backups still restore after the previous state key is forgotten, and state snapshots carry it.

// ErrNoBackupKey means the state holds no backup key with the ID asked for.
var ErrNoBackupKey = errors.New("no backup key with that ID")

// Stored format: the backup key derived using this info, when retired, is written to the state's backup key table and read back later, also by agents restored from a snapshot or backup
// taken before the rename to Kedgr. Keep these bytes; TestBackupKeyDerivationIsFrozen pins them.
const backupKeyInfo = "berthy-workload-backup-1"

func deriveBackupKey(raw []byte) ([32]byte, error) {
	b, err := hkdf.Key(sha256.New, raw, nil, backupKeyInfo, 32)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(b), nil
}

func backupKeyRecord(id string) string { return "backup_key:" + id }

// CurrentBackupKey is the backup key derived from the state key the store seals with now, and that key's ID. After a rotation
// whose commit reported an error it is still right: if the commit applied, it retired this same backup key.
func (s *Store) CurrentBackupKey() (id string, secret [32]byte, err error) {
	k := s.ring().current
	secret, err = deriveBackupKey(k.raw)
	return k.id.String(), secret, err
}

// BackupKey is the backup key named id: derived from the current state key when id is its ID, otherwise a retired backup key
// of this environment. It returns ErrNoBackupKey when the state holds neither.
func (s *Store) BackupKey(ctx context.Context, id string) ([32]byte, error) {
	if k := s.ring().current; k.id.String() == id {
		return deriveBackupKey(k.raw)
	}
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT sealed FROM backup_keys WHERE environment=? AND key_id=?`, s.env, id).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return [32]byte{}, ErrNoBackupKey
	}
	if err != nil {
		return [32]byte{}, err
	}
	plain, err := s.open(backupKeyRecord(id), sealed)
	if err != nil {
		return [32]byte{}, fmt.Errorf("backup key %s: %w", id, err)
	}
	if len(plain) != 32 {
		return [32]byte{}, fmt.Errorf("backup key %s: %d bytes, want 32", id, len(plain))
	}
	return [32]byte(plain), nil
}

func schema22(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS backup_keys (environment TEXT NOT NULL, key_id TEXT NOT NULL, sealed BLOB NOT NULL, PRIMARY KEY(environment,key_id))`)
	return err
}
