//go:build linux

package state

import (
	"context"
	"database/sql"
	"errors"

	"kedgr/internal/scope"
)

// retainedDataSchema is the schema step that adds the retained_data table.
const retainedDataSchema = 30

var errNoRetainedDataTable = errors.New("the environment state has no retained_data table")

// hasRetainedDataTable reports whether the state has the retained_data table, reading the schema version in the same
// transaction. A state from before schema 30 has none until its agent opens it; a later state must have it.
func hasRetainedDataTable(ctx context.Context, tx *sql.Tx) (bool, error) {
	var version, tables int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return false, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='retained_data'`).Scan(&tables); err != nil {
		return false, err
	}
	switch {
	case tables == 1:
		return true, nil
	case version < retainedDataSchema:
		return false, nil
	}
	return false, errNoRetainedDataTable
}

// AppliedPlacements reads the hosted environment's currently applied apps and retained-data records without opening an
// owning Store. A copy that moved away and was cleared, or a target copy still arriving, has none.
func AppliedPlacements(ctx context.Context, stateDir string, id scope.ID) (AppliedPlacementsReply, error) {
	reply := AppliedPlacementsReply{Apps: []AppliedPlacement{}}
	err := readPresentState(ctx, stateDir, id, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT a.app, r.manifest FROM applied a JOIN releases r ON r.id = a.release_id WHERE a.environment = ? ORDER BY a.app`, id.Environment)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var app string
			var raw []byte
			if err := rows.Scan(&app, &raw); err != nil {
				return err
			}
			item, err := summarizeAppliedPlacement(app, raw)
			if err != nil {
				return err
			}
			reply.Apps = append(reply.Apps, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		hasRetained, err := hasRetainedDataTable(ctx, tx)
		if err != nil || !hasRetained {
			return err
		}
		rrows, err := tx.QueryContext(ctx, `SELECT app, volume, server, kind, project FROM retained_data WHERE environment = ? ORDER BY app, volume, server`, id.Environment)
		if err != nil {
			return err
		}
		defer rrows.Close()
		for rrows.Next() {
			var r RetainedData
			if err := rrows.Scan(&r.App, &r.Volume, &r.Server, &r.Kind, &r.Project); err != nil {
				return err
			}
			reply.Retained = append(reply.Retained, r)
		}
		return rrows.Err()
	})
	return reply, err
}
