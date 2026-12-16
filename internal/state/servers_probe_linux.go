package state

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"

	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
)

// clusterOwner is the owner of the cluster store, which the read-only readers check before they read.
var clusterOwner = scope.ID{Project: ClusterProject, Environment: ClusterEnvironment}

// ServerDigest reads the token digest of the server registered as nodeID without opening an owning Store, so it works
// while the agent runs. ok is false when the server is absent, or the state predates the servers table.
func ServerDigest(ctx context.Context, stateDir, nodeID string) (digest string, ok bool, err error) {
	err = readHostedState(ctx, stateDir, clusterOwner, func(tx *sql.Tx) error {
		if has, err := hasServersTable(ctx, tx); err != nil || !has {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT token_digest FROM servers WHERE node_id=?`, nodeID).Scan(&digest)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		ok = err == nil
		return err
	})
	if err != nil {
		return "", false, err
	}
	return digest, ok, nil
}

// ReadRegisteredServers reads every registered server, by node ID, and unseals its token with key, without opening an
// owning Store, so it works while the agent runs. key is the raw state key the caller read with ReadSettledKey.
func ReadRegisteredServers(ctx context.Context, stateDir string, key []byte) ([]RegisteredServer, error) {
	k, err := newStateKey(key)
	if err != nil {
		return nil, err
	}
	ring := keyring{current: k}
	out := []RegisteredServer{}
	err = readHostedState(ctx, stateDir, clusterOwner, func(tx *sql.Tx) error {
		if has, err := hasServersTable(ctx, tx); err != nil || !has {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT node_id,address,token_digest,registered,token_sealed FROM servers ORDER BY node_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, sealed, err := scanServer(rows.Scan, true)
			if err != nil {
				return err
			}
			token, err := openWith(ring, "", serverTokenRecord(r.NodeID), sealed)
			if err != nil {
				return err
			}
			// The node checks the token against the digest its node.json holds, which registration printed from this row.
			if subtle.ConstantTimeCompare([]byte(nodeproto.TokenDigest(token)), []byte(r.Digest)) != 1 {
				clear(token)
				return fmt.Errorf("server %s: token does not match its digest", r.NodeID)
			}
			out = append(out, RegisteredServer{ServerRegistration: r, Token: token})
		}
		return rows.Err()
	})
	if err != nil {
		for _, s := range out {
			clear(s.Token)
		}
		return nil, err
	}
	return out, nil
}

// serversSchema is the schema step that adds the servers table.
const serversSchema = 28

// errNoServersTable is a state at serversSchema or later without the servers table.
var errNoServersTable = errors.New("the cluster state has no servers table")

// hasServersTable reports whether the state has the servers table, reading the schema version in the same transaction. A
// state from before serversSchema has none until its agent opens it, which means no registrations; a later state must have
// it.
func hasServersTable(ctx context.Context, tx *sql.Tx) (bool, error) {
	var version, tables int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return false, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='servers'`).Scan(&tables); err != nil {
		return false, err
	}
	switch {
	case tables == 1:
		return true, nil
	case version < serversSchema:
		return false, nil
	}
	return false, errNoServersTable
}

// RegisteredNodeIDs reads registration identities without ownership or credentials.
func RegisteredNodeIDs(ctx context.Context, stateDir string) ([]string, error) {
	ids := []string{}
	err := readHostedState(ctx, stateDir, clusterOwner, func(tx *sql.Tx) error {
		if has, err := hasServersTable(ctx, tx); err != nil || !has {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT node_id FROM servers ORDER BY node_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			if !ValidNodeID(id) || len(ids) > 0 && ids[len(ids)-1] >= id {
				return errors.New("invalid registered node IDs")
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}
