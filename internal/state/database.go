package state

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kedgr/internal/fsretry"
)

var sidecarSuffixes = []string{"-wal", "-shm", "-journal"}

// createStep, when set, runs after each numbered step of createDatabase. Tests stop the first open there.
var createStep func(step int) error

func afterCreateStep(step int) error {
	if createStep == nil {
		return nil
	}
	return createStep(step)
}

// prepareDatabase checks the files of the state database in dir, and creates the database when there is none. The caller
// holds the owner lock. A state.db that is there is never taken for a new one, whatever it holds.
func prepareDatabase(dir, environment, synchronous string, keys keyFiles) error {
	path := filepath.Join(dir, "state.db")
	var sidecars []string
	for _, suffix := range sidecarSuffixes {
		if err := checkPrivateFile(path + suffix); err == nil {
			sidecars = append(sidecars, "state.db"+suffix)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := checkPrivateFile(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(sidecars) > 0 {
		// The state was here and is lost. SQLite would also replay an old WAL into the new database.
		return fmt.Errorf("state.db is missing, but these files of it are there: %s", strings.Join(sidecars, ", "))
	}
	return createDatabase(path, environment, synchronous, keys)
}

// createDatabase makes a new state database appear at path complete or not at all:
//
//  1. path.creating is created, in place of what an interrupted run left there;
//  2. its schema is committed, and it is closed;
//  3. it is renamed to path, and the directory synced.
func createDatabase(path, environment, synchronous string, keys keyFiles) error {
	creating := path + ".creating"
	for _, suffix := range append([]string{""}, sidecarSuffixes...) {
		if err := fsretry.Remove(creating + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// O_EXCL also refuses a symlink. SQLite would create the file with a wider mode.
	f, err := os.OpenFile(creating, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := afterCreateStep(1); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", stateDSN(creating, synchronous))
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, env: environment}
	_, err = s.initializeSchema(keys, 0)
	if err := errors.Join(err, s.Close()); err != nil {
		return err
	}
	if err := afterCreateStep(2); err != nil {
		return err
	}
	if err := fsretry.Rename(creating, path); err != nil {
		return err
	}
	if synchronous != "OFF" {
		if err := syncDir(filepath.Dir(path)); err != nil {
			return err
		}
	}
	return afterCreateStep(3)
}
