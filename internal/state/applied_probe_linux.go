package state

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"kedgr/internal/scope"
)

// HasAppliedApps reads the hosted environment's current applied rows without opening an owning Store. A copy that moved
// away and was cleared, or a target copy still arriving, has none: neither runs anything here.
func HasAppliedApps(ctx context.Context, stateDir string, id scope.ID) (bool, error) {
	var applied bool
	err := readPresentState(ctx, stateDir, id, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM applied WHERE environment = ?)`, id.Environment).Scan(&applied)
	})
	return applied, err
}

// readPresentState is readHostedState for what the environment runs here. It does not call read on a copy that moved away and
// was cleared, or on a target copy still arriving: neither runs anything here.
func readPresentState(ctx context.Context, stateDir string, id scope.ID, read func(*sql.Tx) error) error {
	return readHostedState(ctx, stateDir, id, func(tx *sql.Tx) error {
		h, ok, err := probeHandoffRow(ctx, tx, id.Environment)
		if err != nil {
			return err
		}
		if ok && (h.Phase == HandoffCleared || h.Phase == HandoffParked && h.Side == HandoffTarget) {
			return nil
		}
		return read(tx)
	})
}

// readHostedState runs read in a read-only transaction on the state in stateDir, once its owner is id.
func readHostedState(ctx context.Context, stateDir string, id scope.ID, read func(*sql.Tx) error) error {
	if err := checkDir(stateDir); err != nil {
		return err
	}
	db, done, err := openReadOnly(ctx, filepath.Join(stateDir, "state.db"))
	if err != nil {
		return err
	}
	defer done()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkOwner(ctx, tx, id.Project, id.Environment); err != nil {
		return err
	}
	return read(tx)
}

// probeHandoffRow reads the handoff row of a state that may predate the handoff tables.
func probeHandoffRow(ctx context.Context, tx *sql.Tx, env string) (Handoff, bool, error) {
	var tables int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='handoff'`).Scan(&tables); err != nil || tables == 0 {
		return Handoff{}, false, err
	}
	return handoffTx(ctx, tx, env)
}

// openReadOnly opens the state database at path for reading without writing to it or beside it. How depends on the
// sidecars an agent left:
//
//	-wal and -shm both present (a running agent):  mode=ro&readonly_shm=1
//	neither present (a cleanly stopped agent):     immutable=1; SQLite would create a missing WAL even with mode=ro
//	one of them, or a rollback journal:            the files are copied into a private temporary directory and read there
//
// done closes the database and removes any copy.
func openReadOnly(ctx context.Context, path string) (db *sql.DB, done func(), err error) {
	if err := checkPrivateFile(path, false); err != nil {
		return nil, nil, err
	}
	if err := checkSQLiteHeader(path); err != nil {
		return nil, nil, err
	}
	present := map[string]bool{}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		_, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if err := checkPrivateFile(path+suffix, false); err != nil {
			return nil, nil, err
		}
		present[suffix] = true
	}
	query := "immutable=1"
	switch {
	case present["-journal"] || present["-wal"] != present["-shm"]:
		return openPrivateCopy(ctx, path, present)
	case present["-wal"]:
		query = "mode=ro&readonly_shm=1"
	}
	db, err = sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path, RawQuery: query}).String())
	if err != nil {
		return nil, nil, err
	}
	return db, func() {
		db.Close() //nolint:errcheck // The read-only transaction determined the result; close releases the database.
	}, nil
}

// openPrivateCopy reads a copy of the database and its WAL or journal, so recovering them changes nothing at path.
func openPrivateCopy(ctx context.Context, path string, present map[string]bool) (*sql.DB, func(), error) {
	dir, err := os.MkdirTemp("", "kedgr-state-probe-")
	if err != nil {
		return nil, nil, err
	}
	remove := func() {
		os.RemoveAll(dir) //nolint:errcheck // The read determined the result; the private copy is only cleaned up.
	}
	copyPath := filepath.Join(dir, "state.db")
	names := []string{""}
	for _, suffix := range []string{"-wal", "-journal"} {
		if present[suffix] {
			names = append(names, suffix)
		}
	}
	for _, suffix := range names {
		if err := copyPrivate(ctx, path+suffix, copyPath+suffix); err != nil {
			remove()
			return nil, nil, err
		}
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: copyPath}).String())
	if err != nil {
		remove()
		return nil, nil, err
	}
	return db, func() {
		db.Close() //nolint:errcheck // The read determined the result; close releases the copy before it is removed.
		remove()
	}, nil
}

func copyPrivate(ctx context.Context, from, to string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

func checkSQLiteHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var header [16]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return err
	}
	if string(header[:]) != "SQLite format 3\x00" {
		return errors.New("invalid SQLite header")
	}
	return nil
}
