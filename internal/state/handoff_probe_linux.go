package state

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"kedgr/internal/fsretry"
	"kedgr/internal/scope"
)

// ProbeHandoff reads the hosted environment's handoff without opening an owning Store or its key: the row, how many volumes
// stand in each status, the source's file tokens, and the ID of the key the state is sealed with.
func ProbeHandoff(ctx context.Context, stateDir string, id scope.ID) (HandoffProbe, error) {
	var p HandoffProbe
	err := readHostedState(ctx, stateDir, id, func(tx *sql.Tx) error {
		var check []byte
		if err := tx.QueryRowContext(ctx, `SELECT value FROM metadata WHERE name='key_check'`).Scan(&check); err != nil {
			return err
		}
		keyID, err := sealedKeyID(check)
		if err != nil {
			return err
		}
		p.KeyID = keyID.String()
		if p.Handoff, p.HasRow, err = probeHandoffRow(ctx, tx, id.Environment); err != nil || !p.HasRow {
			return err
		}
		counts := map[string]*int{VolumeImporting: &p.Importing, VolumeDone: &p.Done, VolumePurged: &p.Purged, VolumeForeign: &p.Foreign}
		vols, err := handoffVolumes(ctx, tx, id.Environment)
		if err != nil {
			return err
		}
		for _, v := range vols {
			if n := counts[v.Status]; n != nil {
				*n++
			}
		}
		p.Tokens, err = handoffFileTokens(ctx, tx, id.Environment)
		return err
	})
	return p, err
}

func handoffFileTokens(ctx context.Context, tx *sql.Tx, env string) ([]FileToken, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name,digest,scope,agent FROM handoff_file_tokens WHERE environment=? ORDER BY name`, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tokens []FileToken
	for rows.Next() {
		var t FileToken
		if err := rows.Scan(&t.Name, &t.Digest, &t.Scope, &t.Agent); err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// HandoffClosed reports a hosted environment that is stopped for a move or has moved, and is not yet cleared: stopping,
// parked as the source, or moved. A cleared copy and a target copy still arriving answer false.
func HandoffClosed(ctx context.Context, stateDir string, id scope.ID) (bool, error) {
	var closed bool
	err := readHostedState(ctx, stateDir, id, func(tx *sql.Tx) error {
		h, ok, err := probeHandoffRow(ctx, tx, id.Environment)
		closed = ok && h.Closed() && h.Phase != HandoffCleared && (h.Phase != HandoffParked || h.Side != HandoffTarget)
		return err
	})
	return closed, err
}

// swapStep, when set, runs after each numbered step of SwapCopy. Tests stop the swap there.
var swapStep func(step int) error

// swapSyncDir syncs the directory after the final rename of SwapCopy. Tests make it fail.
var swapSyncDir = syncDir

func afterSwapStep(step int) error {
	if swapStep == nil {
		return nil
	}
	return swapStep(step)
}

// SwapCopy replaces state.db in dir with next while the agent is stopped, keeping the old database as discarded. At every
// point state.db is the complete old database or the complete new one, each with one link and no sidecar:
//
//  1. the old state.db is checkpointed (TRUNCATE) and closed;
//  2. a state.db that still has a sidecar is refused;
//  3. state.db is copied to discarded.part (O_EXCL|O_NOFOLLOW, 0600) and synced;
//  4. discarded.part is renamed to discarded, and the directory synced;
//  5. next is renamed to state.db, and the directory synced.
//
// A re-run repeats from step 1. It removes a leftover discarded.part, and keeps a discarded already in place, which holds
// the same old database. Once next is gone and discarded is in place, the swap is done.
func SwapCopy(ctx context.Context, dir, next, discarded string) error {
	if err := checkDir(dir); err != nil {
		return err
	}
	owner, err := lockOwner(filepath.Join(dir, "owner.lock"))
	if err != nil {
		return err
	}
	defer owner.Close()
	path := filepath.Join(dir, "state.db")
	if _, err := os.Lstat(next); errors.Is(err, os.ErrNotExist) {
		if _, derr := os.Lstat(discarded); derr == nil {
			// The rename is done; its directory sync may not be (review F4).
			return swapSyncDir(dir)
		}
		return err
	}
	for _, p := range []string{path, next} {
		if err := checkPrivateFile(p); err != nil {
			return err
		}
	}
	if err := noSidecars(next); err != nil {
		return err
	}
	if err := checkpointAndClose(ctx, path); err != nil {
		return err
	}
	if err := afterSwapStep(1); err != nil {
		return err
	}
	if err := noSidecars(path); err != nil {
		return err
	}
	if err := afterSwapStep(2); err != nil {
		return err
	}
	if _, err := os.Lstat(discarded); errors.Is(err, os.ErrNotExist) {
		if err := keepOldCopy(path, discarded); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := fsretry.Rename(next, path); err != nil {
		return err
	}
	if err := swapSyncDir(dir); err != nil {
		return err
	}
	return afterSwapStep(5)
}

// publishSyncDir syncs the directory after PublishCopy's rename. Tests make it fail.
var publishSyncDir = syncDir

// PublishCopy does one of two jobs, by whether part exists (review S6-F4, S6-F9):
//
//   - publish a new copy: under the state's owner lock, so an agent cannot create state.db meanwhile, it refuses a
//     state.db or a sidecar already in place with ErrStateExists, renames part to state.db, and reports success only once
//     the directory is synced;
//   - acknowledge an installed copy, when part is gone and state.db is in place: it only syncs the directory, which makes
//     an earlier rename durable. It takes no lock: a directory sync is harmless while the store is open, and the agent a
//     failed swap restarted holds the lock by then.
func PublishCopy(dir, part string) error {
	if err := checkDir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, "state.db")
	if _, err := os.Lstat(part); errors.Is(err, os.ErrNotExist) {
		if _, perr := os.Lstat(path); perr != nil {
			return err
		}
		return publishSyncDir(dir)
	} else if err != nil {
		return err
	}
	owner, err := lockOwner(filepath.Join(dir, "owner.lock"))
	if err != nil {
		return err
	}
	defer owner.Close()
	if err := checkPrivateFile(part); err != nil {
		return err
	}
	if err := noSidecars(part); err != nil {
		return err
	}
	for _, name := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if _, err := os.Lstat(name); err == nil {
			return ErrStateExists
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := fsretry.Rename(part, path); err != nil {
		return err
	}
	return publishSyncDir(dir)
}

// keepOldCopy is steps 3 and 4: a synced private copy of path, renamed into place as discarded.
func keepOldCopy(path, discarded string) error {
	part := discarded + ".part"
	if err := os.Remove(part); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := copySynced(path, part); err != nil {
		return err
	}
	if err := afterSwapStep(3); err != nil {
		return err
	}
	if err := fsretry.Rename(part, discarded); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(discarded)); err != nil {
		return err
	}
	return afterSwapStep(4)
}

func checkpointAndClose(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", stateDSN(path, "FULL"))
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return errors.Join(err, db.Close())
}

func copySynced(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	fd, err := unix.Open(to, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(fd), to)
	if _, err := io.Copy(out, in); err != nil {
		return errors.Join(err, out.Close())
	}
	if err := out.Sync(); err != nil {
		return errors.Join(err, out.Close())
	}
	return out.Close()
}
