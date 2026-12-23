package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"kedgr/internal/reason"
)

type AcquiredImage struct{ Ref, ID string }

// ReleaseDigestsForAppliedApps lists the release digests of apps that are still applied.
func (s *Store) ReleaseDigestsForAppliedApps(ctx context.Context) (map[string][]string, error) {
	rows, err := s.query(ctx, `SELECT a.app,r.digest FROM applied a JOIN releases r ON r.environment=a.environment AND r.app=a.app WHERE a.environment=?`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	digests := map[string][]string{}
	for rows.Next() {
		var app, digest string
		if err := rows.Scan(&app, &digest); err != nil {
			return nil, err
		}
		digests[app] = append(digests[app], digest)
	}
	return digests, rows.Err()
}

// errImageNode refuses a node ID that is not a Swarm node ID, the empty one included: only the schema step writes it.
var errImageNode = errors.New("image provenance needs a Swarm node ID")

// RecordImageAcquired records that Kedgr pulled ref, as image id, onto the server whose Swarm node ID is nodeID.
func (s *Store) RecordImageAcquired(ctx context.Context, nodeID, ref, id string) error {
	if !ValidNodeID(nodeID) {
		return errImageNode
	}
	if ref == "" || id == "" {
		return errors.New("image ref and ID required")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var active string
	if err = tx.QueryRowContext(ctx, `SELECT operation_id FROM locks WHERE environment=? AND operation_id IS NOT NULL`, s.env).Scan(&active); err != nil {
		return ErrConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO acquired_images(environment,node_id,ref,image_id) VALUES(?,?,?,?) ON CONFLICT(environment,node_id,ref) DO NOTHING`,
		s.env, nodeID, ref, id)
	if err != nil {
		return err
	}
	var stored string
	if err = tx.QueryRowContext(ctx, `SELECT image_id FROM acquired_images WHERE environment=? AND node_id=? AND ref=?`, s.env, nodeID, ref).Scan(&stored); err != nil {
		return err
	}
	if stored != id {
		return ErrConflict
	}
	return tx.Commit()
}

// AcquiredImages lists the images Kedgr pulled onto the server whose Swarm node ID is nodeID.
func (s *Store) AcquiredImages(ctx context.Context, nodeID string) ([]AcquiredImage, error) {
	if !ValidNodeID(nodeID) {
		return nil, errImageNode
	}
	rows, err := s.query(ctx, `SELECT ref,image_id FROM acquired_images WHERE environment=? AND node_id=? ORDER BY ref`, s.env, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AcquiredImage
	for rows.Next() {
		var i AcquiredImage
		if err = rows.Scan(&i.Ref, &i.ID); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// ForgetImage drops the record of ref, as image id, on the server whose Swarm node ID is nodeID.
func (s *Store) ForgetImage(ctx context.Context, nodeID, ref, id string) error {
	if !ValidNodeID(nodeID) {
		return errImageNode
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var active string
	if err = tx.QueryRowContext(ctx, `SELECT operation_id FROM locks WHERE environment=? AND operation_id IS NOT NULL`, s.env).Scan(&active); err != nil {
		return ErrConflict
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM acquired_images WHERE environment=? AND node_id=? AND ref=? AND image_id=?`, s.env, nodeID, ref, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

type CompletedOneOff struct{ OperationID, ID, Name, Role string }

const completedOneOffsQuery = `SELECT i.operation_id,i.ordinal,i.name,i.role,i.phase,i.receipt FROM intents i
	JOIN operations o ON o.id=i.operation_id WHERE o.environment=? AND o.state IN ('succeeded','failed','rolled_back','interrupted')
	AND i.kind='oneoff' AND (i.phase<>'finished' OR i.role IN ('pre_hook','post_hook','schema_before','migration_apply','schema_after','run'))`

// CompletedOneOffs lists the one-off containers of finished operations that Kedgr may prune: the hooks and migration
// commands that finished, and any one-off that created a container but never finished, such as one that timed out. Their
// output lives on in the operation's diagnostics. A step that never created a container has none to list.
func (s *Store) CompletedOneOffs(ctx context.Context) ([]CompletedOneOff, error) {
	rows, err := s.query(ctx, completedOneOffsQuery+` ORDER BY i.operation_id,i.ordinal`, s.env)
	if err != nil {
		return nil, err
	}
	out, err := s.readCompletedOneOffs(rows)
	if err != nil {
		return nil, err
	}
	rows, err = s.query(ctx, `SELECT operation_id,id,name,role FROM prune_oneoffs WHERE environment=? ORDER BY operation_id,id`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := make(map[string]bool, len(out))
	for _, hook := range out {
		seen[hook.ID] = true
	}
	for rows.Next() {
		var hook CompletedOneOff
		if err := rows.Scan(&hook.OperationID, &hook.ID, &hook.Name, &hook.Role); err != nil {
			return nil, err
		}
		if !seen[hook.ID] {
			out = append(out, hook)
		}
	}
	return out, rows.Err()
}

func (s *Store) readCompletedOneOffs(rows *sql.Rows) ([]CompletedOneOff, error) {
	defer rows.Close()
	var out []CompletedOneOff
	for rows.Next() {
		var x CompletedOneOff
		var ordinal int
		var phase string
		var sealed []byte
		if err := rows.Scan(&x.OperationID, &ordinal, &x.Name, &x.Role, &phase, &sealed); err != nil {
			return nil, err
		}
		plain, e := s.openFor(s.env, intentRecord(x.OperationID, ordinal, "receipt"), sealed)
		if e != nil {
			return nil, e
		}
		var receipt struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(plain, &receipt) != nil || receipt.ID == "" && phase != "intent" && phase != "created" {
			return nil, errors.New("invalid one-off receipt")
		}
		if receipt.ID == "" {
			continue
		}
		x.ID = receipt.ID
		out = append(out, x)
	}
	return out, rows.Err()
}

// ForgetCompletedOneOff acknowledges a container that Docker confirmed is absent.
func (s *Store) ForgetCompletedOneOff(ctx context.Context, h CompletedOneOff) error {
	_, err := s.exec(ctx, `DELETE FROM prune_oneoffs WHERE environment=? AND id=? AND operation_id=? AND name=? AND role=?`, s.env, h.ID, h.OperationID, h.Name, h.Role)
	return err
}

type HistoryOperation struct {
	OperationID, Kind, App, Commit, State       string
	Err, SchemaBefore, SchemaAfter, Reason, Tag string
	Public                                      reason.Record
	Modified                                    bool
	Started                                     time.Time
}

func (s *Store) DeployHistory(ctx context.Context, app string) ([]HistoryOperation, error) {
	return s.historyOperations(ctx, `app=? AND state IN ('failed','rolled_back','interrupted')`, -1, app)
}

// EnvironmentHistory lists the newest 100 operations that belong to no app, in every state, newest first. Nothing else
// records that one of them succeeded, as a release does for an app.
func (s *Store) EnvironmentHistory(ctx context.Context) ([]HistoryOperation, error) {
	return s.historyOperations(ctx, `app=''`, 100)
}

// historyOperations reads the environment's operations that match filter, newest first, without those history maintenance
// retired. A negative limit reads them all.
func (s *Store) historyOperations(ctx context.Context, filter string, limit int, args ...any) ([]HistoryOperation, error) {
	args = append(append([]any{s.env}, args...), limit)
	rows, err := s.query(ctx, `SELECT id,kind,app,commit_sha,state,started,error,schema_before,schema_after,reason,modified,public_request,reason_meta FROM operations o
		WHERE environment=? AND `+filter+`
		AND NOT EXISTS(SELECT 1 FROM audit WHERE environment=o.environment AND operation_id=o.id AND retired_request_id IS NOT NULL)
		ORDER BY started DESC,rowid DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryOperation
	for rows.Next() {
		var o HistoryOperation
		var ms int64
		var public, meta []byte
		if err = rows.Scan(&o.OperationID, &o.Kind, &o.App, &o.Commit, &o.State, &ms, &o.Err, &o.SchemaBefore, &o.SchemaAfter, &o.Reason, &o.Modified, &public, &meta); err != nil {
			return nil, err
		}
		o.Tag, err = publicRequestTag(public)
		if err != nil {
			return nil, err
		}
		if meta != nil {
			rec, err := decodeOperationReason(meta, o.Err, o.Reason)
			if err != nil {
				return nil, fmt.Errorf("operation %s reason metadata: %w", o.OperationID, err)
			}
			if o.State == "failed" && rec.Reason().IsZero() {
				return nil, fmt.Errorf("operation %s failed record missing explanation", o.OperationID)
			}
			o.Public = rec
		}
		o.Started = time.UnixMilli(ms).UTC()
		out = append(out, o)
	}
	return out, rows.Err()
}
