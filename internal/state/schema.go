package state

import (
	"database/sql"
	"errors"
	"fmt"
)

const bootstrapSchema = `
 CREATE TABLE IF NOT EXISTS claims (environment TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(environment, kind, name));
 CREATE TABLE IF NOT EXISTS acquired_images ` + acquiredImagesTable + `;
 CREATE TABLE IF NOT EXISTS protection (environment TEXT PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, environment TEXT NOT NULL, request_id TEXT NOT NULL, actor_id TEXT NOT NULL, actor_name TEXT NOT NULL, remote TEXT NOT NULL, kind TEXT NOT NULL, app TEXT NOT NULL, commit_sha TEXT NOT NULL, request_hash BLOB NOT NULL, public_request BLOB NOT NULL, state TEXT NOT NULL, started INTEGER NOT NULL, error TEXT NOT NULL, schema_before TEXT NOT NULL, schema_after TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', modified INTEGER NOT NULL DEFAULT 0, no_return TEXT NOT NULL DEFAULT '', reason_meta BLOB CHECK (reason_meta IS NULL OR (typeof(reason_meta) = 'blob' AND length(reason_meta) BETWEEN 1 AND 16384)), UNIQUE(environment,request_id));
 CREATE TABLE IF NOT EXISTS locks (environment TEXT PRIMARY KEY, operation_id TEXT REFERENCES operations(id), holder TEXT NOT NULL, reason TEXT NOT NULL, acquired INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, operation_id TEXT NOT NULL REFERENCES operations(id), kind TEXT NOT NULL, data BLOB NOT NULL, created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS intents (operation_id TEXT NOT NULL REFERENCES operations(id), ordinal INTEGER NOT NULL, kind TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, service_id TEXT NOT NULL, generation TEXT NOT NULL, seen_version INTEGER NOT NULL, deadline INTEGER NOT NULL, before_sealed BLOB, desired_sealed BLOB NOT NULL, phase TEXT NOT NULL, receipt BLOB NOT NULL, uptime INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(operation_id,ordinal));
 CREATE TABLE IF NOT EXISTS releases (id INTEGER PRIMARY KEY AUTOINCREMENT, environment TEXT NOT NULL, app TEXT NOT NULL, digest TEXT NOT NULL, commit_sha TEXT NOT NULL, manifest BLOB NOT NULL, created INTEGER NOT NULL, modified INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS applied (environment TEXT NOT NULL, app TEXT NOT NULL, release_id INTEGER NOT NULL REFERENCES releases(id), PRIMARY KEY(environment,app));
 CREATE TABLE IF NOT EXISTS bindings ` + bindingsTable + `;
 CREATE TABLE IF NOT EXISTS secrets (environment TEXT NOT NULL, name TEXT NOT NULL, registry TEXT NOT NULL, sealed BLOB NOT NULL, PRIMARY KEY(environment,name));
 CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, environment TEXT NOT NULL, operation_id TEXT NOT NULL, actor_id TEXT NOT NULL, actor_name TEXT NOT NULL, remote TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL, created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS ingress (environment TEXT PRIMARY KEY, account_id TEXT NOT NULL, api_token_secret TEXT NOT NULL, tunnel_id TEXT NOT NULL, tunnel_name TEXT NOT NULL, dns INTEGER NOT NULL, updated INTEGER NOT NULL, access_session TEXT NOT NULL DEFAULT '');
 CREATE TABLE IF NOT EXISTS ingress_routes (environment TEXT NOT NULL, hostname TEXT NOT NULL, app TEXT NOT NULL, role TEXT NOT NULL, service TEXT NOT NULL, zone_id TEXT NOT NULL, dns_record_id TEXT NOT NULL, route_created INTEGER NOT NULL DEFAULT 1, dns_created INTEGER NOT NULL DEFAULT 1, dns_prior_comment TEXT NOT NULL DEFAULT '', PRIMARY KEY(environment, hostname));
 CREATE TABLE IF NOT EXISTS ingress_access_intents (environment TEXT NOT NULL, hostname TEXT NOT NULL, app TEXT NOT NULL, role TEXT NOT NULL, policy TEXT NOT NULL, PRIMARY KEY(environment, hostname));
 CREATE TABLE IF NOT EXISTS ingress_access_apps (environment TEXT NOT NULL, hostname TEXT NOT NULL, app TEXT NOT NULL, role TEXT NOT NULL, account_id TEXT NOT NULL, app_id TEXT NOT NULL, policy TEXT NOT NULL, policy_id TEXT NOT NULL, audience TEXT NOT NULL, team_name TEXT NOT NULL, session TEXT NOT NULL, created INTEGER NOT NULL CHECK(created IN (0,1)), PRIMARY KEY(environment, hostname));
 CREATE TABLE IF NOT EXISTS ingress_access_policies (environment TEXT NOT NULL, account_id TEXT NOT NULL, name TEXT NOT NULL, policy_id TEXT NOT NULL, created INTEGER NOT NULL CHECK(created IN (0,1)), PRIMARY KEY(environment, name));
 CREATE TABLE IF NOT EXISTS ingress_access_revocations ` + accessRevocationsTable + `;
 CREATE TABLE IF NOT EXISTS ingress_access_guards ` + accessGuardsTable + `;
 CREATE TABLE IF NOT EXISTS checks (environment TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL, since INTEGER NOT NULL, notified_state TEXT NOT NULL, notified INTEGER NOT NULL, incident_state TEXT NOT NULL DEFAULT '', incident_started INTEGER NOT NULL DEFAULT 0, incident_delivered INTEGER NOT NULL DEFAULT 0, summary_state TEXT NOT NULL DEFAULT '', summary_started INTEGER NOT NULL DEFAULT 0, summary_ended INTEGER NOT NULL DEFAULT 0, summary_count INTEGER NOT NULL DEFAULT 0, delivered_keys TEXT NOT NULL DEFAULT '[]', PRIMARY KEY(environment, name));
 CREATE TABLE IF NOT EXISTS job_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, environment TEXT NOT NULL, job TEXT NOT NULL, app TEXT NOT NULL, trigger TEXT NOT NULL, scheduled INTEGER NOT NULL, started INTEGER NOT NULL, finished INTEGER NOT NULL, status TEXT NOT NULL, exit_code INTEGER, detail TEXT NOT NULL, container TEXT NOT NULL, output_sealed BLOB);
 CREATE UNIQUE INDEX IF NOT EXISTS job_runs_occurrence ON job_runs(environment, job, scheduled) WHERE scheduled <> 0;
 CREATE TABLE IF NOT EXISTS backups (id INTEGER PRIMARY KEY AUTOINCREMENT, environment TEXT NOT NULL, backup TEXT NOT NULL, app TEXT NOT NULL, volume TEXT NOT NULL, destination TEXT NOT NULL, object_key TEXT NOT NULL, trigger TEXT NOT NULL, started INTEGER NOT NULL, finished INTEGER NOT NULL, status TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, detail TEXT NOT NULL, scheduled INTEGER NOT NULL DEFAULT 0);
 CREATE UNIQUE INDEX IF NOT EXISTS backups_object ON backups(environment, object_key);
 CREATE TABLE IF NOT EXISTS diagnostics (operation_id TEXT NOT NULL REFERENCES operations(id), seq INTEGER NOT NULL, sealed BLOB NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(operation_id, seq));
 CREATE TABLE IF NOT EXISTS state_backups (id INTEGER PRIMARY KEY AUTOINCREMENT, environment TEXT NOT NULL, trigger TEXT NOT NULL, scheduled INTEGER NOT NULL DEFAULT 0, started INTEGER NOT NULL, finished INTEGER NOT NULL, status TEXT NOT NULL, object_key TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, detail TEXT NOT NULL);
 CREATE UNIQUE INDEX IF NOT EXISTS state_backups_occurrence ON state_backups(environment, scheduled) WHERE scheduled <> 0;
 CREATE TABLE IF NOT EXISTS environment_settings (environment TEXT PRIMARY KEY, project TEXT NOT NULL, manifest BLOB NOT NULL, apps BLOB NOT NULL, commit_sha TEXT NOT NULL, modified INTEGER NOT NULL DEFAULT 0, operation_id TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, environment TEXT NOT NULL, actor_id TEXT NOT NULL, actor_name TEXT NOT NULL, remote TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, request_sealed BLOB NOT NULL, summary TEXT NOT NULL, plan BLOB NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL, decided_by TEXT NOT NULL, decided_at INTEGER NOT NULL, result TEXT NOT NULL, ` + decisionColumn + `);
 CREATE INDEX IF NOT EXISTS approvals_environment ON approvals(environment, status, created);
 CREATE TABLE IF NOT EXISTS tokens (environment TEXT NOT NULL, name TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, scope TEXT NOT NULL, agent INTEGER NOT NULL, created INTEGER NOT NULL, expires INTEGER, PRIMARY KEY(environment,name));
 CREATE TABLE IF NOT EXISTS token_use (environment TEXT NOT NULL, digest TEXT NOT NULL, last_used INTEGER NOT NULL, PRIMARY KEY(environment,digest));
 CREATE TABLE IF NOT EXISTS handoff ` + handoffTable + `;
 CREATE TABLE IF NOT EXISTS handoff_volumes ` + handoffVolumesTable + `;
 CREATE TABLE IF NOT EXISTS handoff_apps ` + handoffAppsTable + `;
 CREATE TABLE IF NOT EXISTS handoff_file_tokens (environment TEXT NOT NULL, name TEXT NOT NULL, digest TEXT NOT NULL, scope TEXT NOT NULL, agent INTEGER NOT NULL, PRIMARY KEY(environment, name));
 CREATE TABLE IF NOT EXISTS handoff_exports (environment TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, PRIMARY KEY(environment, kind, name, sha256));
 CREATE TABLE IF NOT EXISTS servers ` + serversTable + `;
 CREATE TABLE IF NOT EXISTS retained_data ` + retainedDataTable + `;
 CREATE TABLE IF NOT EXISTS trivy_checkpoint ` + trivyCheckpointTable + `;
 CREATE TABLE IF NOT EXISTS accepted_public_ports ` + acceptedPublicPortsTable + `;
 CREATE TABLE IF NOT EXISTS cloudflare_credentials ` + cloudflareCredentialsTable + `;`

// The handoff tables' columns and CHECK constraints, shared by the bootstrap DDL and the schema 27 rebuild. Each
// constraint holds because only the transitions in handoff.go write these tables:
//
//   - side and phase: a source is stopping, parked, moved, cleared or restoring; a target is parked or arrived. BeginPark
//     inserts a stopping source; FinishPark, ResumeHandoff, RetireHandoff and ClearHandoff move a source on; AdoptCopy
//     turns a parked source into a parked target; ActivateHandoff moves it to arrived.
//   - attempt is 16 lowercase hex: only BeginPark writes it, from newAttempt. The pinned SQLite's length() and GLOB stop
//     at a NUL, so a hex column is also checked as text of exactly that many bytes; = and IN compare every byte.
//   - from and to are not empty: BeginPark refuses either empty.
//   - a receipt is held exactly by a moved or cleared source: RetireHandoff stores it with the move to moved, BeginPark
//     inserts none, and AdoptCopy takes only a parked source, which holds none.
//   - a receipt or completion that is held is a non-empty BLOB, and NULL alone means absent: RetireHandoff stores the
//     receipt the source sealed, and storeCompletion the completion the target sealed, both as bytes; a seal is never
//     empty.
//   - the completion and its attempt, from and to are set together and name the row's own attempt, from and to:
//     storeCompletion writes all four from the row, BeginPark inserts none and AdoptCopy clears all four.
//   - a completion is held only by a moved or cleared source (AcceptCompletion) or an arrived target (SealCompletion),
//     and a cleared source always holds one: ClearHandoff requires it.
//   - snapshot_sha256 is empty on a source and 64 lowercase hex on a target: BeginPark inserts it empty, and AdoptCopy
//     sets it, with the side, to the hex SHA-256 it computed of the uploaded file.
//   - a volume's status is "", importing, done, purged or foreign: FinishPark inserts "", BeginImport, FinishImport and
//     ResetImport write importing, done and "", MarkPurged writes purged or foreign.
//   - a volume has a size and a SHA-256 only once imported: FinishImport writes done with a size of at least 0 and the
//     64 lowercase hex SHA-256 the importer computed; BeginImport and ResetImport write 0 and ""; MarkPurged changes only
//     the status of a source's volume, which FinishPark inserted with 0 and "".
//   - an app's compose, stateful, pulled, done and restarted are 0 or 1: each is written by boolInt or as 0 or 1.
//   - an app is restarted only once done: HandoffAppDone sets done with restarted; ResetAppDone and ResumeHandoff clear
//     both.
//   - every INTEGER column of these three tables holds an integer, which the readers scan into Go integers: SQLite keeps a
//     fractional or text value in an INTEGER column as it is. Every writer binds a Go integer, a boolInt or a time's
//     UnixMilli, or selects the operations' largest rowid (operationMark).
//
// handoff_file_tokens and handoff_exports carry no constraint beyond their keys.
const (
	handoffTable = `(environment TEXT PRIMARY KEY, phase TEXT NOT NULL, side TEXT NOT NULL, attempt TEXT NOT NULL, handoff_from TEXT NOT NULL, handoff_to TEXT NOT NULL, since INTEGER NOT NULL, receipt BLOB, completion BLOB, snapshot_sha256 TEXT NOT NULL DEFAULT '', completion_attempt TEXT NOT NULL DEFAULT '', completion_from TEXT NOT NULL DEFAULT '', completion_to TEXT NOT NULL DEFAULT '',` +
		` CHECK (side='source' AND phase IN ('stopping','parked','moved','cleared','restoring') OR side='target' AND phase IN ('parked','arrived')),` +
		` CHECK (typeof(attempt)='text' AND length(attempt)=16 AND length(CAST(attempt AS BLOB))=16 AND attempt NOT GLOB '*[^0-9a-f]*'),` +
		` CHECK (handoff_from<>'' AND handoff_to<>''),` +
		` CHECK (typeof(since)='integer'),` +
		` CHECK ((receipt IS NOT NULL) = (side='source' AND phase IN ('moved','cleared'))),` +
		` CHECK (receipt IS NULL OR typeof(receipt)='blob' AND length(receipt)>0),` +
		` CHECK (completion IS NULL OR typeof(completion)='blob' AND length(completion)>0),` +
		` CHECK (completion IS NULL AND completion_attempt='' AND completion_from='' AND completion_to='' OR completion IS NOT NULL AND completion_attempt=attempt AND completion_from=handoff_from AND completion_to=handoff_to),` +
		` CHECK (completion IS NULL OR side='source' AND phase IN ('moved','cleared') OR side='target' AND phase='arrived'),` +
		` CHECK (phase<>'cleared' OR completion IS NOT NULL),` +
		` CHECK (side='source' AND snapshot_sha256='' OR side='target' AND typeof(snapshot_sha256)='text' AND length(snapshot_sha256)=64 AND length(CAST(snapshot_sha256 AS BLOB))=64 AND snapshot_sha256 NOT GLOB '*[^0-9a-f]*'))`
	handoffVolumesTable = `(environment TEXT NOT NULL, name TEXT NOT NULL, labels BLOB NOT NULL, created TEXT NOT NULL, status TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL DEFAULT '', PRIMARY KEY(environment, name),` +
		` CHECK (status IN ('','importing','done','purged','foreign')),` +
		` CHECK (typeof(size)='integer'),` +
		` CHECK (status='done' AND size>=0 AND typeof(sha256)='text' AND length(sha256)=64 AND length(CAST(sha256 AS BLOB))=64 AND sha256 NOT GLOB '*[^0-9a-f]*' OR status<>'done' AND size=0 AND sha256=''))`
	handoffAppsTable = `(environment TEXT NOT NULL, app TEXT NOT NULL, ordinal INTEGER NOT NULL, release_id INTEGER NOT NULL, digest TEXT NOT NULL, compose INTEGER NOT NULL, image TEXT NOT NULL, pins BLOB NOT NULL, stateful INTEGER NOT NULL DEFAULT 0, pulled INTEGER NOT NULL DEFAULT 0, done INTEGER NOT NULL DEFAULT 0, restarted INTEGER NOT NULL DEFAULT 0, since INTEGER NOT NULL DEFAULT 0, start_mark INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(environment, app),` +
		` CHECK (compose IN (0,1) AND stateful IN (0,1) AND pulled IN (0,1) AND done IN (0,1) AND restarted IN (0,1)),` +
		` CHECK (typeof(ordinal)='integer' AND typeof(release_id)='integer' AND typeof(compose)='integer' AND typeof(stateful)='integer' AND typeof(pulled)='integer' AND typeof(done)='integer' AND typeof(restarted)='integer' AND typeof(since)='integer' AND typeof(start_mark)='integer'),` +
		` CHECK (restarted<=done))`
)

// serversTable is the servers the agent reaches through kedgr node, by Swarm node ID. Only the cluster store writes it.
// Each constraint holds because PutServer is the only writer and checks every value first. The pinned SQLite's length()
// and GLOB stop at a NUL, so each fixed-width text is also checked as text of exactly that many bytes.
const serversTable = `(node_id TEXT PRIMARY KEY, address TEXT NOT NULL, token_sealed BLOB NOT NULL, token_digest TEXT NOT NULL, registered INTEGER NOT NULL,` +
	` CHECK (typeof(node_id)='text' AND length(node_id)=25 AND length(CAST(node_id AS BLOB))=25 AND node_id NOT GLOB '*[^0-9a-z]*'),` +
	` CHECK (typeof(address)='text' AND length(CAST(address AS BLOB)) BETWEEN 3 AND 64 AND length(address)=length(CAST(address AS BLOB))),` +
	` CHECK (typeof(token_sealed)='blob' AND length(token_sealed)>0),` +
	` CHECK (typeof(token_digest)='text' AND length(token_digest)=64 AND length(CAST(token_digest AS BLOB))=64 AND token_digest NOT GLOB '*[^0-9a-f]*'),` +
	` CHECK (typeof(registered)='integer' AND registered>0))`

// acquiredImagesTable is the images Kedgr pulled, by the Swarm node ID of the server that holds them. The empty node
// ID marks an image acquired before Kedgr recorded the node: only schema step 29 writes it, and prune never reads it
// (S35-15). The pinned SQLite's length() and GLOB stop at a NUL, so a node ID is also checked as text of 25 bytes.
const acquiredImagesTable = `(environment TEXT NOT NULL, node_id TEXT NOT NULL, ref TEXT NOT NULL, image_id TEXT NOT NULL, PRIMARY KEY(environment, node_id, ref),` +
	` CHECK (typeof(node_id)='text' AND (node_id='' OR length(node_id)=25 AND length(CAST(node_id AS BLOB))=25 AND node_id NOT GLOB '*[^0-9a-z]*')))`

// bindingsTable maps each (environment, app, role, unit) to its Swarm service name and ID.
const bindingsTable = `(environment TEXT NOT NULL, app TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL UNIQUE, service_id TEXT NOT NULL UNIQUE, unit INTEGER NOT NULL DEFAULT 1 CHECK (unit >= 1), PRIMARY KEY(environment,app,role,unit))`

// retainedDataTable records each Docker volume kept on a server when an app is removed without --volumes, so data-move
// checks (by Docker volume name or Compose project across all apps) and server drain/remove refuse to strand or drop
// that data even after the server leaves Swarm.
const retainedDataTable = `(environment TEXT NOT NULL, volume TEXT NOT NULL, server TEXT NOT NULL, kind TEXT NOT NULL, app TEXT NOT NULL, project TEXT NOT NULL DEFAULT '', external INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(environment, volume, server),` +
	` CHECK (typeof(environment)='text' AND environment<>''),` +
	` CHECK (typeof(volume)='text' AND volume<>''),` +
	` CHECK (typeof(server)='text' AND server<>''),` +
	` CHECK (kind IN ('compose','image')),` +
	` CHECK (typeof(app)='text' AND app<>''),` +
	` CHECK (external IN (0,1)),` +
	` CHECK (kind='image' AND project='' AND external=0 OR kind='compose' AND project<>''))`

// trivyCheckpointTable holds the cluster's single persisted Trivy assessment checkpoint.
// Only the cluster store reads and writes it.
const trivyCheckpointTable = `(id TEXT PRIMARY KEY NOT NULL, payload BLOB NOT NULL,` +
	` CHECK (typeof(id)='text' AND id='cluster' AND length(CAST(id AS BLOB))=7),` +
	` CHECK (typeof(payload)='blob' AND length(payload)>0 AND length(payload)<=33554432))`

// acceptedPublicPortsTable holds the exposure keys the operator accepted on this agent's server. Only the cluster store
// reads and writes it, and it stays apart from the public_ports check so that replacing or deleting the check never
// drops an acceptance.
const acceptedPublicPortsTable = `(exposure TEXT PRIMARY KEY NOT NULL CHECK (length(exposure) > 0))`

// cloudflareCredentialsTable holds per-environment metadata for a Kedgr-managed Cloudflare credential.
// The active secret value stays encrypted in secrets; metadata blobs hold only non-secret canonical JSON.
const cloudflareCredentialsTable = `(env TEXT PRIMARY KEY NOT NULL, secret_name TEXT NOT NULL, revision INTEGER NOT NULL CHECK (revision > 0), attempt_id TEXT NOT NULL, current_metadata BLOB, previous_metadata BLOB)`

// The Cloudflare identifiers of the two tables below, as internal/cloudflare accepts them: an account or application ID
// is 1 to 64 letters, digits and dashes. The pinned SQLite's length() and GLOB stop at a NUL, so each text is also
// checked to hold as many bytes as characters.
const (
	accountIDCheck   = ` CHECK (typeof(account_id)='text' AND length(account_id) BETWEEN 1 AND 64 AND length(CAST(account_id AS BLOB))=length(account_id) AND account_id NOT GLOB '*[^0-9A-Za-z-]*')`
	environmentCheck = ` CHECK (typeof(environment)='text' AND environment<>'')`
)

// accessRevocationsTable holds the Access applications whose tokens Kedgr still has to revoke. A row is written before
// the Cloudflare write that removes a member's access, and goes once Cloudflare accepted the revocation or the
// application is gone.
const accessRevocationsTable = `(environment TEXT NOT NULL, account_id TEXT NOT NULL, app_id TEXT NOT NULL, PRIMARY KEY(environment, account_id, app_id),` +
	environmentCheck + `,` + accountIDCheck + `,` +
	` CHECK (typeof(app_id)='text' AND length(app_id) BETWEEN 1 AND 64 AND length(CAST(app_id AS BLOB))=length(app_id) AND app_id NOT GLOB '*[^0-9A-Za-z-]*'))`

// accessGuardsTable holds the team and audience of the Access guard Kedgr put on a hostname's rule of one tunnel. It
// outlives the hostname's application row, because a released rule keeps its guard.
const accessGuardsTable = `(environment TEXT NOT NULL, account_id TEXT NOT NULL, tunnel_id TEXT NOT NULL, hostname TEXT NOT NULL, team_name TEXT NOT NULL, audience TEXT NOT NULL, PRIMARY KEY(environment, account_id, tunnel_id, hostname),` +
	environmentCheck + `,` + accountIDCheck + `,` +
	` CHECK (typeof(tunnel_id)='text' AND length(tunnel_id) BETWEEN 1 AND 64 AND length(CAST(tunnel_id AS BLOB))=length(tunnel_id) AND tunnel_id NOT GLOB '*[^0-9A-Za-z-]*'),` +
	` CHECK (typeof(hostname)='text' AND length(hostname) BETWEEN 1 AND 253 AND length(CAST(hostname AS BLOB))=length(hostname) AND hostname NOT GLOB '*[^0-9a-z.-]*'),` +
	` CHECK (typeof(team_name)='text' AND length(team_name) BETWEEN 1 AND 63 AND length(CAST(team_name AS BLOB))=length(team_name) AND team_name NOT GLOB '*[^0-9a-z-]*'),` +
	` CHECK (typeof(audience)='text' AND length(audience) BETWEEN 1 AND 64 AND length(CAST(audience AS BLOB))=length(audience) AND audience NOT GLOB '*[^!-~]*'))`

// decisionColumn holds the sealed digest of an approval's plan before redaction, or NULL when the agent that held the
// approval kept none. A SHA-256 is 32 bytes and a sealed one is longer, so a digest in the clear is refused.
const decisionColumn = `decision_sealed BLOB CHECK (decision_sealed IS NULL OR (typeof(decision_sealed)='blob' AND length(decision_sealed)>32))`

type schemaStep struct {
	apply        func(*sql.Tx) error
	existingOnly bool
}

var schemaSteps = [...]schemaStep{
	3:  {apply: schema3},
	8:  {apply: schema8, existingOnly: true},
	9:  {apply: schema9, existingOnly: true},
	10: {apply: schema10, existingOnly: true},
	13: {apply: schema13},
	14: {apply: schema14},
	17: {apply: schema17},
	18: {apply: schema18},
	19: {}, // Claims are created by the unconditional bootstrap DDL.
	20: {apply: schema20},
	21: {apply: schema21, existingOnly: true},
	22: {apply: schema22},
	23: {apply: schema23},
	24: {apply: schema24},
	25: {apply: schema25, existingOnly: true},
	26: {}, // The handoff tables are created by the unconditional bootstrap DDL.
	27: {apply: schema27, existingOnly: true},
	28: {}, // The servers table is created by the unconditional bootstrap DDL.
	29: {apply: schema29, existingOnly: true},
	30: {}, // The retained_data table is created by the unconditional bootstrap DDL.
	31: {apply: schema31, existingOnly: true},
	32: {}, // The trivy_checkpoint table is created by the unconditional bootstrap DDL.
	33: {apply: schema33, existingOnly: true},
	34: {apply: schema34, existingOnly: true},
	35: {}, // The cloudflare_credentials table is created by the unconditional bootstrap DDL.
	36: {apply: schema36, existingOnly: true},
	37: {apply: schema37, existingOnly: true},
	38: {}, // The ingress_access_revocations and ingress_access_guards tables are created by the unconditional bootstrap DDL.
}

const schemaVersion = len(schemaSteps) - 1

// initializeSchema brings the database from version to schemaVersion. Version 0 is the empty file createDatabase made.
func (s *Store) initializeSchema(keys keyFiles, version int) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(bootstrapSchema); err != nil {
		return false, err
	}
	// The key check names the key the state is sealed with, which settles which key file is current.
	var check []byte
	rotationCommitted := false
	err = tx.QueryRow(`SELECT value FROM metadata WHERE name='key_check'`).Scan(&check)
	if errors.Is(err, sql.ErrNoRows) && version == 0 {
		s.keys = keyring{current: keys.main}
		check, err = s.seal(keyCheckName, []byte(keyCheckPlain))
		if err == nil {
			_, err = tx.Exec(`INSERT INTO metadata VALUES('key_check',?)`, check)
		}
	} else if err == nil {
		s.keys, rotationCommitted, err = chooseKeys(keys, check)
	}
	if err != nil {
		return false, fmt.Errorf("state key: %w", err)
	}
	if err = applySchemaSteps(tx, version); err != nil {
		return false, err
	}
	// Each scheduled occurrence of a backup is recorded once.
	if _, err = tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS backups_occurrence ON backups(environment, backup, scheduled) WHERE scheduled <> 0`); err != nil {
		return false, err
	}
	if _, err = tx.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, schemaVersion)); err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return rotationCommitted, nil
}

func applySchemaSteps(tx *sql.Tx, version int) error {
	for target, step := range schemaSteps {
		if target <= version || step.apply == nil || (version == 0 && step.existingOnly) {
			continue
		}
		if err := step.apply(tx); err != nil {
			return err
		}
	}
	return nil
}

func schema3(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE releases ADD COLUMN operation_id TEXT NOT NULL DEFAULT ''; ALTER TABLE releases ADD COLUMN schema_before TEXT NOT NULL DEFAULT ''; ALTER TABLE releases ADD COLUMN schema_after TEXT NOT NULL DEFAULT ''`)
	return err
}

func schema8(tx *sql.Tx) error {
	// A database from before schema 8 lacks the reason column. The column check keeps a repeated upgrade harmless.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('operations') WHERE name='reason'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE operations ADD COLUMN reason TEXT NOT NULL DEFAULT ''`)
	}
	return err
}

func schema9(tx *sql.Tx) error {
	// A database from before schema 9 lacks the ownership columns. Every route it holds counts as created by Kedgr,
	// which is how it was treated until now. The column check keeps a repeated upgrade harmless.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('ingress_routes') WHERE name='route_created'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE ingress_routes ADD COLUMN route_created INTEGER NOT NULL DEFAULT 1; ALTER TABLE ingress_routes ADD COLUMN dns_created INTEGER NOT NULL DEFAULT 1; ALTER TABLE ingress_routes ADD COLUMN dns_prior_comment TEXT NOT NULL DEFAULT ''`)
	}
	return err
}

func schema10(tx *sql.Tx) error {
	// A database from before schema 10 lacks the occurrence of a scheduled backup. The column check keeps a repeated upgrade
	// harmless.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('backups') WHERE name='scheduled'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE backups ADD COLUMN scheduled INTEGER NOT NULL DEFAULT 0`)
	}
	return err
}

func schema13(tx *sql.Tx) error {
	// A database from before schema 13 lacks the tag of a release. The column check keeps a repeated upgrade harmless.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('releases') WHERE name='tag'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE releases ADD COLUMN tag TEXT NOT NULL DEFAULT ''`)
	}
	return err
}

func schema14(tx *sql.Tx) error {
	// A database from before schema 14 lacks the local-changes flag of its releases and operations. The column checks keep a
	// repeated upgrade harmless.
	for _, table := range []string{"releases", "operations"} {
		var has int
		err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name='modified'`, table).Scan(&has)
		if err == nil && has == 0 {
			_, err = tx.Exec(`ALTER TABLE ` + table + ` ADD COLUMN modified INTEGER NOT NULL DEFAULT 0`)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func schema17(tx *sql.Tx) error {
	// A database from before schema 17 lacks the output a failed job run keeps. The column check keeps a repeated upgrade
	// harmless.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('job_runs') WHERE name='output_sealed'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE job_runs ADD COLUMN output_sealed BLOB`)
	}
	return err
}

func schema18(tx *sql.Tx) error {
	// A database from before schema 18 lacks the point of no return of an operation. The column check keeps a repeated upgrade
	// harmless, and every operation it holds counts as not crossed.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('operations') WHERE name='no_return'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE operations ADD COLUMN no_return TEXT NOT NULL DEFAULT ''`)
	}
	return err
}

func schema20(tx *sql.Tx) error {
	for _, column := range []struct{ name, kind string }{
		{"retired_request_id", "TEXT"}, {"retired_request_hash", "BLOB"}, {"retired_app", "TEXT"},
		{"retired_tag", "TEXT"}, {"retired_release_id", "INTEGER"},
	} {
		var has int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('audit') WHERE name=?`, column.name).Scan(&has); err != nil {
			return err
		}
		if has == 0 {
			if _, err := tx.Exec(`ALTER TABLE audit ADD COLUMN ` + column.name + ` ` + column.kind); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(`
		CREATE TABLE IF NOT EXISTS release_facts (environment TEXT NOT NULL, app TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(environment,app,kind,value));
		CREATE INDEX IF NOT EXISTS release_facts_secret_reader ON release_facts(environment,value,app) WHERE kind='secret';
		CREATE TABLE IF NOT EXISTS prune_oneoffs (environment TEXT NOT NULL, operation_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY(environment,id));
		CREATE TABLE IF NOT EXISTS compose_down_targets (environment TEXT NOT NULL, project TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(environment,project,kind,name));
		CREATE UNIQUE INDEX IF NOT EXISTS audit_retired_request ON audit(environment,retired_request_id) WHERE retired_request_id IS NOT NULL;
		CREATE INDEX IF NOT EXISTS audit_retired_release ON audit(environment,retired_app,retired_release_id) WHERE retired_release_id IS NOT NULL;
		CREATE INDEX IF NOT EXISTS audit_operation ON audit(environment,operation_id);
		CREATE INDEX IF NOT EXISTS events_operation ON events(operation_id);
		CREATE INDEX IF NOT EXISTS releases_app_id ON releases(environment,app,id);
		CREATE INDEX IF NOT EXISTS operations_app_started ON operations(environment,app,started);`)
	return err
}

func schema21(tx *sql.Tx) error {
	// Intents written before schema 21 have no recorded candidate uptime threshold.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('intents') WHERE name='uptime'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE intents ADD COLUMN uptime INTEGER NOT NULL DEFAULT 0`)
	}
	return err
}

func schema23(tx *sql.Tx) error {
	// A lock row becomes a deploy run's lease between its operations. A lock from before schema 23 is no run's lease. The
	// column checks keep a repeated upgrade harmless.
	for _, column := range []struct{ name, kind string }{
		{"run_lease", "TEXT NOT NULL DEFAULT ''"}, {"run_actor", "TEXT NOT NULL DEFAULT ''"},
		{"run_apps", "INTEGER NOT NULL DEFAULT 0"}, {"run_done", "INTEGER NOT NULL DEFAULT 0"},
		{"run_expires", "INTEGER NOT NULL DEFAULT 0"},
	} {
		var has int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('locks') WHERE name=?`, column.name).Scan(&has); err != nil {
			return err
		}
		if has == 0 {
			if _, err := tx.Exec(`ALTER TABLE locks ADD COLUMN ` + column.name + ` ` + column.kind); err != nil {
				return err
			}
		}
	}
	return nil
}

func schema25(tx *sql.Tx) error {
	// A state from before checks existed already got the new columns from bootstrapSchema.
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('checks') WHERE name='incident_state'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE checks ADD COLUMN incident_state TEXT NOT NULL DEFAULT '';
			ALTER TABLE checks ADD COLUMN incident_started INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE checks ADD COLUMN incident_delivered INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE checks ADD COLUMN summary_state TEXT NOT NULL DEFAULT '';
			ALTER TABLE checks ADD COLUMN summary_started INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE checks ADD COLUMN summary_ended INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE checks ADD COLUMN summary_count INTEGER NOT NULL DEFAULT 0;
			UPDATE checks SET incident_state=state,incident_started=since
				WHERE state IN ('warning','critical') AND notified_state NOT IN ('warning','critical') AND since<>0;
			UPDATE checks SET incident_state=state,incident_started=since,incident_delivered=1
				WHERE state IN ('warning','critical') AND notified_state=state AND notified>=since;`)
	}
	return err
}

// schema33 gives each check the keys of the findings already delivered for it. An existing check has delivered none
// it can name, so it starts with none; the accepted_public_ports table comes from the unconditional bootstrap DDL. A
// state from before checks existed already got the column from bootstrapSchema.
func schema33(tx *sql.Tx) error {
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('checks') WHERE name='delivered_keys'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE checks ADD COLUMN delivered_keys TEXT NOT NULL DEFAULT '[]'`)
	}
	return err
}

// schema34 gives managed ingress the configured Access application session. Existing ingress has no Access configured,
// so it starts empty; the ingress_access_* tables come from the unconditional bootstrap DDL and start with no intent,
// application or policy. An ingress table the bootstrap DDL just created already has the column.
func schema34(tx *sql.Tx) error {
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('ingress') WHERE name='access_session'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE ingress ADD COLUMN access_session TEXT NOT NULL DEFAULT ''`)
	}
	return err
}

// schema36 adds nullable typed reason metadata beside operations.error and operations.reason.
// Existing rows keep NULL and remain legacy projections; a fresh table already has the column.
func schema36(tx *sql.Tx) error {
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('operations') WHERE name='reason_meta'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE operations ADD COLUMN reason_meta BLOB CHECK (reason_meta IS NULL OR (typeof(reason_meta) = 'blob' AND length(reason_meta) BETWEEN 1 AND 16384))`)
	}
	return err
}

// schema37 adds the sealed decision of a held approval. An approval held before it keeps NULL; an approvals table the
// bootstrap DDL just created already has the column.
func schema37(tx *sql.Tx) error {
	var has int
	err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('approvals') WHERE name='decision_sealed'`).Scan(&has)
	if err == nil && has == 0 {
		_, err = tx.Exec(`ALTER TABLE approvals ADD COLUMN ` + decisionColumn)
	}
	return err
}

// schema29 keys acquired_images by node, rebuilt as schema27 rebuilds a table. Every row it holds was pulled before
// Kedgr recorded the node, so it gets the empty node ID and is never pruned or reassigned: a state snapshot restored onto
// a replacement server cannot mark that server's images as Kedgr's. The old primary key (environment, ref) keeps the
// copies unique.
func schema29(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE acquired_images_next ` + acquiredImagesTable + `;
		INSERT INTO acquired_images_next SELECT environment, '', ref, image_id FROM acquired_images;
		DROP TABLE acquired_images;
		ALTER TABLE acquired_images_next RENAME TO acquired_images`)
	return err
}

// schema31 keys bindings by unit as well as role so an every_server role with per_server > 1 can bind one Swarm service
// per unit. Existing bindings predate per_server and become unit 1.
func schema31(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE bindings_next ` + bindingsTable + `;
		INSERT INTO bindings_next SELECT environment, app, role, name, service_id, 1 FROM bindings;
		DROP TABLE bindings;
		ALTER TABLE bindings_next RENAME TO bindings`)
	return err
}

// schema27 adds to the handoff tables the CHECK constraints their transitions keep (see handoffTable). SQLite cannot add
// a constraint to an existing table, so each table is rebuilt: created under a new name with the bootstrap's columns and
// constraints, filled from the old table, which is then dropped, and renamed. The columns keep their order, so the copy
// moves every row as it is; a row that breaks a constraint fails the upgrade rather than being dropped.
func schema27(tx *sql.Tx) error {
	for _, t := range []struct{ name, columns string }{
		{"handoff", handoffTable}, {"handoff_volumes", handoffVolumesTable}, {"handoff_apps", handoffAppsTable},
	} {
		rebuilt := t.name + "_checked"
		if _, err := tx.Exec(`CREATE TABLE ` + rebuilt + ` ` + t.columns + `;
			INSERT INTO ` + rebuilt + ` SELECT * FROM ` + t.name + `;
			DROP TABLE ` + t.name + `;
			ALTER TABLE ` + rebuilt + ` RENAME TO ` + t.name); err != nil {
			return err
		}
	}
	return nil
}
