package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// AccessIntent is the Access policy the latest executing publication selected for a hostname. It is recorded before
// that publication's Access writes, tunnel configuration PUT and DNS writes, and stays independent of the completed
// route row, so a failed attempt to protect a public hostname is still known after a restart. An empty Policy is an
// explicit decision that the hostname is public.
type AccessIntent struct {
	Hostname, App, Role, Policy string
}

// AccessApplication is the Cloudflare Access application Kedgr recorded for a hostname. Created is true for an
// application Kedgr created or took over, which removal deletes; false for a matching one it adopted, which removal
// releases untouched. The row outlives the hostname's route until cleanup settles it.
type AccessApplication struct {
	Hostname, App, Role string
	AccountID, AppID    string
	Policy, PolicyID    string // the policy name in ingress.cloudflare.access.policies and its reusable Cloudflare policy
	Audience, TeamName  string // what the hostname's connector guard requires
	Session             string // the application session the application was given, such as "168h"
	Created             bool
}

// AccessPolicy is the reusable Cloudflare Access policy Kedgr recorded for a policy name. Created is true for a policy
// Kedgr created; false for an adopted one, which Kedgr never edits or deletes.
type AccessPolicy struct {
	AccountID, Name, PolicyID string
	Created                   bool
}

// AccessRevocation is an Access application whose issued tokens Kedgr still has to revoke, because its own write took
// access away from someone. It needs no application row: a policy can be used by one this environment only marked.
type AccessRevocation struct {
	AccountID, AppID string
}

// AccessGuard is the pair an Access guard Kedgr put on the rule of a hostname on one tunnel requires. It outlives the
// hostname's application row, so the guard is still known as Kedgr's on a rule Kedgr released, or after the application
// was replaced. It is memory only: it is no outstanding work and says nothing about whether the hostname is protected.
type AccessGuard struct {
	AccountID, TunnelID, Hostname string
	TeamName, Audience            string
}

var errAccessOutstanding = errors.New("access cleanup outstanding")

type accessOutstandingCounts struct {
	intents, apps, policies, revocations int
}

func (c accessOutstandingCounts) any() bool {
	return c.intents > 0 || c.apps > 0 || c.policies > 0 || c.revocations > 0
}

func (c accessOutstandingCounts) summary() string {
	var parts []string
	if c.intents == 1 {
		parts = append(parts, "1 protected Access intent")
	} else if c.intents > 1 {
		parts = append(parts, fmt.Sprintf("%d protected Access intents", c.intents))
	}
	if c.apps == 1 {
		parts = append(parts, "1 Access application")
	} else if c.apps > 1 {
		parts = append(parts, fmt.Sprintf("%d Access applications", c.apps))
	}
	if c.policies == 1 {
		parts = append(parts, "1 Access policy")
	} else if c.policies > 1 {
		parts = append(parts, fmt.Sprintf("%d Access policies", c.policies))
	}
	if c.revocations == 1 {
		parts = append(parts, "1 Access token revocation")
	} else if c.revocations > 1 {
		parts = append(parts, fmt.Sprintf("%d Access token revocations", c.revocations))
	}
	return strings.Join(parts, ", ")
}

// accessOutstandingCountsTx is the single transactional calculation of persisted
// Cloudflare Access objects and owed token revocations that block ingress clearing, credential permission
// reduction, and credential detachment. Empty public hostname intents
// (policy == "") are excluded.
func accessOutstandingCountsTx(ctx context.Context, tx *sql.Tx, env string) (accessOutstandingCounts, error) {
	var c accessOutstandingCounts
	err := tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM ingress_access_intents WHERE environment=? AND policy<>''),
		(SELECT count(*) FROM ingress_access_apps WHERE environment=?),
		(SELECT count(*) FROM ingress_access_policies WHERE environment=?),
		(SELECT count(*) FROM ingress_access_revocations WHERE environment=?)`,
		env, env, env, env).Scan(&c.intents, &c.apps, &c.policies, &c.revocations)
	return c, err
}

// accessOutstanding refuses while the environment holds an Access application, a policy, a protected intent or an owed
// token revocation.
func accessOutstanding(ctx context.Context, tx *sql.Tx, env string) error {
	c, err := accessOutstandingCountsTx(ctx, tx, env)
	if err == nil && c.any() {
		return errAccessOutstanding
	}
	return err
}

// CloudflareAccessOutstandingSummary returns a fixed-text summary naming the
// kinds and counts of outstanding Cloudflare Access state (never provider or
// hostname values), or "" when no Access state is outstanding.
func (s *Store) CloudflareAccessOutstandingSummary(ctx context.Context) (string, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	c, err := accessOutstandingCountsTx(ctx, tx, s.env)
	if err != nil {
		return "", err
	}
	return c.summary(), nil
}

// CloudflareAccessOutstanding reports whether the environment holds any persisted
// Cloudflare Access application, reusable policy, protected hostname intent, or
// owed token revocation.
// Empty public hostname intents do not count as outstanding Access state.
func (s *Store) CloudflareAccessOutstanding(ctx context.Context) (bool, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	c, err := accessOutstandingCountsTx(ctx, tx, s.env)
	if err != nil {
		return false, err
	}
	return c.any(), nil
}

// AccessIntents returns the Access intents of app, or of every app when app is empty, ordered by hostname.
func (s *Store) AccessIntents(ctx context.Context, app string) ([]AccessIntent, error) {
	rows, err := s.query(ctx, `SELECT hostname,app,role,policy FROM ingress_access_intents WHERE environment=? AND (?='' OR app=?) ORDER BY hostname`, s.env, app, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessIntent
	for rows.Next() {
		var i AccessIntent
		if err = rows.Scan(&i.Hostname, &i.App, &i.Role, &i.Policy); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// SetAccessIntents records the intent of exactly the hostnames in wants, together, replacing their earlier intents. A
// hostname left out keeps its intent: a deployment of one app plans only that app's hostnames, and removing a hostname
// takes DeleteAccessIntent. It requires the environment lock to be held by opID.
func (s *Store) SetAccessIntents(ctx context.Context, opID string, wants []AccessIntent) error {
	seen := make(map[string]bool, len(wants))
	for _, i := range wants {
		if i.Hostname == "" || i.App == "" || i.Role == "" || seen[i.Hostname] {
			return errors.New("invalid access intent")
		}
		seen[i.Hostname] = true
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	for _, i := range wants {
		if _, err = tx.ExecContext(ctx, `INSERT INTO ingress_access_intents(environment,hostname,app,role,policy) VALUES(?,?,?,?,?) ON CONFLICT(environment,hostname) DO UPDATE SET app=excluded.app,role=excluded.role,policy=excluded.policy`, s.env, i.Hostname, i.App, i.Role, i.Policy); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteAccessIntent forgets the intent for hostname once its removal or release is settled. It is not an error when
// there is none. It requires the environment lock to be held by opID.
func (s *Store) DeleteAccessIntent(ctx context.Context, opID, hostname string) error {
	return s.deleteAccessRow(ctx, opID, `DELETE FROM ingress_access_intents WHERE environment=? AND hostname=?`, hostname)
}

// AccessApplications returns the Access applications of app, or of every app when app is empty, ordered by hostname.
func (s *Store) AccessApplications(ctx context.Context, app string) ([]AccessApplication, error) {
	rows, err := s.query(ctx, `SELECT hostname,app,role,account_id,app_id,policy,policy_id,audience,team_name,session,created FROM ingress_access_apps WHERE environment=? AND (?='' OR app=?) ORDER BY hostname`, s.env, app, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessApplication
	for rows.Next() {
		var a AccessApplication
		var created int
		if err = rows.Scan(&a.Hostname, &a.App, &a.Role, &a.AccountID, &a.AppID, &a.Policy, &a.PolicyID, &a.Audience, &a.TeamName, &a.Session, &created); err != nil {
			return nil, err
		}
		a.Created = created != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetAccessApplication records the application for a.Hostname, replacing the row for the same hostname, Created
// included. It requires the environment lock to be held by opID.
func (s *Store) SetAccessApplication(ctx context.Context, opID string, a AccessApplication) error {
	if a.Hostname == "" || a.App == "" || a.Role == "" || a.AccountID == "" || a.AppID == "" || a.Policy == "" || a.PolicyID == "" ||
		a.Audience == "" || a.TeamName == "" || a.Session == "" {
		return errors.New("invalid access application")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO ingress_access_apps(environment,hostname,app,role,account_id,app_id,policy,policy_id,audience,team_name,session,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(environment,hostname) DO UPDATE SET app=excluded.app,role=excluded.role,account_id=excluded.account_id,app_id=excluded.app_id,policy=excluded.policy,policy_id=excluded.policy_id,audience=excluded.audience,team_name=excluded.team_name,session=excluded.session,created=excluded.created`,
		s.env, a.Hostname, a.App, a.Role, a.AccountID, a.AppID, a.Policy, a.PolicyID, a.Audience, a.TeamName, a.Session, boolInt(a.Created)); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteAccessApplication forgets the application for hostname once it is deleted, confirmed absent or released. It
// is not an error when there is none. It requires the environment lock to be held by opID.
func (s *Store) DeleteAccessApplication(ctx context.Context, opID, hostname string) error {
	return s.deleteAccessRow(ctx, opID, `DELETE FROM ingress_access_apps WHERE environment=? AND hostname=?`, hostname)
}

// AccessPolicies returns the environment's Access policies ordered by name.
func (s *Store) AccessPolicies(ctx context.Context) ([]AccessPolicy, error) {
	rows, err := s.query(ctx, `SELECT account_id,name,policy_id,created FROM ingress_access_policies WHERE environment=? ORDER BY name`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessPolicy
	for rows.Next() {
		var p AccessPolicy
		var created int
		if err = rows.Scan(&p.AccountID, &p.Name, &p.PolicyID, &created); err != nil {
			return nil, err
		}
		p.Created = created != 0
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetAccessPolicy records the policy for p.Name, replacing the row for the same name, Created included. It requires
// the environment lock to be held by opID.
func (s *Store) SetAccessPolicy(ctx context.Context, opID string, p AccessPolicy) error {
	if p.AccountID == "" || p.Name == "" || p.PolicyID == "" {
		return errors.New("invalid access policy")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO ingress_access_policies(environment,account_id,name,policy_id,created) VALUES(?,?,?,?,?) ON CONFLICT(environment,name) DO UPDATE SET account_id=excluded.account_id,policy_id=excluded.policy_id,created=excluded.created`,
		s.env, p.AccountID, p.Name, p.PolicyID, boolInt(p.Created)); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteAccessPolicy forgets the policy for name once it is deleted, confirmed absent or released. It is not an error
// when there is none. It requires the environment lock to be held by opID.
func (s *Store) DeleteAccessPolicy(ctx context.Context, opID, name string) error {
	return s.deleteAccessRow(ctx, opID, `DELETE FROM ingress_access_policies WHERE environment=? AND name=?`, name)
}

// AccessRevocations returns the token revocations the environment still owes, ordered by account and application ID.
func (s *Store) AccessRevocations(ctx context.Context) ([]AccessRevocation, error) {
	rows, err := s.query(ctx, `SELECT account_id,app_id FROM ingress_access_revocations WHERE environment=? ORDER BY account_id,app_id`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessRevocation
	for rows.Next() {
		var r AccessRevocation
		if err = rows.Scan(&r.AccountID, &r.AppID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RequireAccessRevocations records together that the applications in rows must have their tokens revoked. One already
// recorded stays. It must commit before the Cloudflare write that takes the access away: once that write is accepted,
// nothing in Cloudflare shows that a revocation is owed. It requires the environment lock to be held by opID.
func (s *Store) RequireAccessRevocations(ctx context.Context, opID string, rows []AccessRevocation) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err = tx.ExecContext(ctx, `INSERT INTO ingress_access_revocations(environment,account_id,app_id) VALUES(?,?,?) ON CONFLICT DO NOTHING`, s.env, r.AccountID, r.AppID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CompleteAccessRevocation forgets the revocation of exactly r once Cloudflare accepted it or the application is gone.
// It is not an error when there is none. It requires the environment lock to be held by opID.
func (s *Store) CompleteAccessRevocation(ctx context.Context, opID string, r AccessRevocation) error {
	return s.deleteAccessRow(ctx, opID, `DELETE FROM ingress_access_revocations WHERE environment=? AND account_id=? AND app_id=?`, r.AccountID, r.AppID)
}

// AccessGuards returns the guards remembered for one tunnel of an account, ordered by hostname.
func (s *Store) AccessGuards(ctx context.Context, accountID, tunnelID string) ([]AccessGuard, error) {
	rows, err := s.query(ctx, `SELECT account_id,tunnel_id,hostname,team_name,audience FROM ingress_access_guards WHERE environment=? AND account_id=? AND tunnel_id=? ORDER BY hostname`, s.env, accountID, tunnelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessGuard
	for rows.Next() {
		var g AccessGuard
		if err = rows.Scan(&g.AccountID, &g.TunnelID, &g.Hostname, &g.TeamName, &g.Audience); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// SetAccessGuard remembers g for its account, tunnel and hostname, replacing the older pair as a whole. Only a guard
// read from the tunnel that requires exactly the pair of an application Kedgr created or took over may be stored: it is
// later enough to remove that guard. It requires the environment lock to be held by opID.
func (s *Store) SetAccessGuard(ctx context.Context, opID string, g AccessGuard) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO ingress_access_guards(environment,account_id,tunnel_id,hostname,team_name,audience) VALUES(?,?,?,?,?,?) ON CONFLICT(environment,account_id,tunnel_id,hostname) DO UPDATE SET team_name=excluded.team_name,audience=excluded.audience`,
		s.env, g.AccountID, g.TunnelID, g.Hostname, g.TeamName, g.Audience); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) deleteAccessRow(ctx context.Context, opID, query string, key ...any) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, query, append([]any{s.env}, key...)...); err != nil {
		return err
	}
	return tx.Commit()
}
