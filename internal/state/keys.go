package state

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"kedgr/internal/fsretry"
)

// A state key lives in one file, and a rotation uses two more beside it: <key>.next while it runs and <key>.prev after it.
//
//	<key>       the key the agent seals with
//	<key>.next  the key a rotation is moving to. It exists from before the rotation commits until its files are renamed.
//	<key>.prev  the key before the last rotation, kept until a state snapshot made with the current key has succeeded.
//
// The state's own key check says which key is current, so once a rotation has written the key in use to <key>, a crash leaves
// a state that Open settles from <key>, or from <key>.next once that is staged. A rotation that finds a key file not holding
// the key in use copies it to <key>.displaced.<id>, or to <key>.displaced when it cannot read the file as a key, before the
// key in use replaces it. A crash before that replacement is durable leaves the key files as the rotation found them, plus the
// copy. That file may still hold a key, even the one in use, so it is never removed.
const (
	KeyNextSuffix      = ".next"
	KeyPrevSuffix      = ".prev"
	keyDisplacedSuffix = ".displaced"
)

// keyFiles are the keys found beside a key file. next and prev are nil when absent or unreadable: only main must be there.
type keyFiles struct {
	main       stateKey
	next, prev *stateKey
}

func loadKeyFiles(keyFile string) (keyFiles, error) {
	raw, err := readKey(keyFile)
	if err != nil {
		return keyFiles{}, err
	}
	var kf keyFiles
	if kf.main, err = newStateKey(raw); err != nil {
		return keyFiles{}, err
	}
	optional := func(suffix string) *stateKey {
		raw, err := readKey(keyFile + suffix)
		if err != nil {
			return nil
		}
		k, err := newStateKey(raw)
		if err != nil {
			return nil
		}
		return &k
	}
	kf.next, kf.prev = optional(KeyNextSuffix), optional(KeyPrevSuffix)
	return kf, nil
}

// KeyIDOfFile is the ID of the key a key file holds, as KeyID shows it for a store. It reads the file as Open does.
func KeyIDOfFile(path string) (string, error) {
	raw, err := readKey(path)
	if err != nil {
		return "", err
	}
	return KeyIDOfBytes(raw)
}

// KeyIDOfBytes returns the ID of a 32-byte key in memory.
func KeyIDOfBytes(raw []byte) (string, error) {
	if len(raw) != 32 {
		return "", os.ErrInvalid
	}
	return keyIDOf(raw).String(), nil
}

// chooseKeys picks the current key from what the state says sealed its key check. The key file is current, unless the state
// was sealed with the next key: then a rotation committed and the agent stopped before it renamed the files. finish says
// so, and settleKeyFiles then renames the files once the state is open.
func chooseKeys(kf keyFiles, check []byte) (ring keyring, finish bool, err error) {
	id, err := sealedKeyID(check)
	if err != nil {
		return keyring{}, false, err
	}
	switch {
	case id == kf.main.id:
		ring = keyring{current: kf.main}
		if kf.prev != nil && kf.prev.id != kf.main.id {
			ring.others = []stateKey{*kf.prev}
		}
	case kf.next != nil && id == kf.next.id:
		ring, finish = keyring{current: *kf.next, others: []stateKey{kf.main}}, true
	default:
		return keyring{}, false, ErrWrongKey
	}
	if plain, err := openWith(ring, "", keyCheckName, check); err != nil || string(plain) != keyCheckPlain {
		return keyring{}, false, ErrWrongKey
	}
	return ring, finish, nil
}

// Stored format: this plaintext, sealed, is written to the state's key check and read back later, also by agents restored from a snapshot or backup
// taken before the rename to Kedgr. Keep these bytes; TestAKeyCheckSealedBeforeTheRenameOpens pins them.
const keyCheckPlain = "berthy-state"

// settleKeyFiles puts the key files in the state the key check says they are in. When the check was sealed with the key file,
// a next key is the leftover of a rotation that never committed and is removed. When it was sealed with the next key, the
// rotation committed and the renames are finished here.
func settleKeyFiles(keyFile string, finish bool, old stateKey) error {
	if finish {
		return finishRotation(keyFile, old)
	}
	if err := os.Remove(keyFile + KeyNextSuffix); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// finishRotation renames the key files after a rotation committed: the old key is kept as <key>.prev and the next key takes
// the key's place. The key file exists at every step, and the steps can be run again after a crash.
func finishRotation(keyFile string, old stateKey) error {
	if _, err := writeKeyFile(keyFile+KeyPrevSuffix, old.raw); err != nil {
		return err
	}
	if err := fsretry.Rename(keyFile+KeyNextSuffix, keyFile); err != nil {
		return err
	}
	return syncDir(filepath.Dir(keyFile))
}

// writeKeyFile writes a private key file that appears whole or not at all. renamed says whether the file is at path, which it
// can be even when the error says the directory could not be synced.
func writeKeyFile(path string, key []byte) (renamed bool, err error) {
	tmp := path + ".tmp"
	if err = os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false, err
	}
	_, err = f.Write(key)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = fsretry.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp) //nolint:errcheck // The write, sync, close or rename error determines the result.
		return false, err
	}
	return true, syncDir(filepath.Dir(path))
}

// syncDir makes the directory's entries durable. Windows cannot sync a directory, and a key rotation there is only for tests.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}

// HasPreviousKey reports whether the store still holds the key from before the last rotation, which the next state snapshot
// releases. It is false in an unsettled ring, where no key is known to be the previous one and snapshots are refused.
func (s *Store) HasPreviousKey() bool {
	r := s.ring()
	return !r.unsettled && len(r.others) > 0
}

// ForgetPreviousKey drops the key from before the last rotation and deletes its file, once a state snapshot sealed with the
// current key, whose ID is snapshotKeyID, has been stored: from then on the copy of the previous key is not needed to restore.
// A snapshot of another key, no previous key, or an unsettled ring, which may need every key it holds, changes nothing.
func (s *Store) ForgetPreviousKey(ctx context.Context, snapshotKeyID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.rotate.Lock()
	defer s.rotate.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys.unsettled || snapshotKeyID != s.keys.current.id.String() {
		return nil
	}
	if err := os.Remove(s.keyFile + KeyPrevSuffix); err != nil && !os.IsNotExist(err) {
		return err
	}
	s.keys.others = nil
	return syncDir(filepath.Dir(s.keyFile))
}
