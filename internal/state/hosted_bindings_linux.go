//go:build linux

package state

import (
	"context"
	"database/sql"

	"kedgr/internal/scope"
)

// HostedBindings reads the hosted environment's bindings without opening an owning Store. A copy that moved away and was
// cleared, or a target copy still arriving, has none. Unit is left 0: a state from before schema 31 has no unit column until
// its agent opens it.
func HostedBindings(ctx context.Context, stateDir string, id scope.ID) ([]Binding, error) {
	var out []Binding
	err := readPresentState(ctx, stateDir, id, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT app, role, name, service_id FROM bindings WHERE environment = ? ORDER BY app, role, name`, id.Environment)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b Binding
			if err := rows.Scan(&b.App, &b.Role, &b.Name, &b.ServiceID); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}
