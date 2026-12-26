package state

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/reason"

	_ "modernc.org/sqlite"
)

var (
	ErrConflict = errors.New("state conflict")
	// ErrClosed is returned by a method that needs the database after Close.
	ErrClosed = errors.New("state is closed")
)

type Store struct {
	db      *sql.DB
	env     string
	dir     string // the state directory, which holds state.db
	owner   *os.File
	keyFile string
	// keys is the keyring. mu guards it and db: a rotation holds the write lock while it reseals the values and swaps the ring, so no
	// value is sealed with the old key after the new one is committed. That holds for a value sealed after its transaction began,
	// since the rotation holds the only connection until it commits; a value sealed before BeginTx must belong to a lock holder,
	// which a rotation refuses. rotate serializes the rotation with ForgetPreviousKey. Close takes the write lock so a late
	// reader never sees a nil db.
	mu     sync.RWMutex
	keys   keyring
	rotate sync.Mutex
	// hold, if set, runs after a reader has the db handle and before it queries. Tests use it as a barrier.
	hold func()
	// commitRotation, if set, commits a key rotation's transaction in place of tx.Commit. Tests use it to report an error after
	// the transaction was applied.
	commitRotation func(*sql.Tx) error
	// stageNextKey, if set, writes a key rotation's <key>.next in place of writeKeyFile. Tests use it to fail after the rename.
	stageNextKey func(path string, key []byte) (renamed bool, err error)
	// keptAside, if set, runs after a key rotation kept a displaced key file and before it writes the key in use to the key
	// file. Tests use it to fail the rotation there.
	keptAside func() error
}
type Admission struct {
	RequestID, ActorID, ActorName, Remote, Kind, App, Commit string
	// Modified marks a deploy from a checkout with local changes, so Commit does not hold what was deployed.
	Modified        bool
	RequestHash     [32]byte
	PublicRequest   json.RawMessage
	ExpectedApplied *int64
	// Run ties the admission to a deploy of every app. It is not stored with the operation.
	Run RunLease
}

// ErrLeaseLost refuses a deploy that continues a run whose lease no longer holds the lock: released, expired, or another
// actor's.
var ErrLeaseLost = errors.New("run lease lost")

// RunLease ties an admission to a deploy of every app. A run lease is the lock that run holds between its operations.
// At most one of Apps and ID is set; both zero means an ordinary admission.
type RunLease struct {
	Apps int    // > 0: start a run of this many deploys; the lock row becomes the run's lease, named after this operation
	ID   string // continue the run with this lease; only its actor may, and only while no operation holds the lock
}

// LeaseOf is the lease an admission under r holds once it created operation opID; "" for no run.
func (r RunLease) LeaseOf(opID string) string {
	if r.Apps > 0 {
		return opID
	}
	return r.ID
}

// LockRun is the progress of the deploy run whose lease is the lock.
type LockRun struct{ Apps, Done int }

// leaseIdle is how long a run lease that no operation holds keeps the lock. The run's next admission takes it back sooner.
const leaseIdle = 60 * time.Second

// expiredLease matches an idle run lease whose time ran out. Bind the current time in milliseconds.
const expiredLease = `run_lease<>'' AND operation_id IS NULL AND run_expires<=?`

type Operation struct {
	ID string
	Admission
	State                          string
	Started                        time.Time
	Err, SchemaBefore, SchemaAfter string
	// Reason is the public one-line cause of a failed operation. Err stays the fixed category.
	Reason string
	// Public holds the typed category and explanation when the row carries reason_meta; zero for legacy rows.
	Public reason.Record
	// NoReturn is the point of no return of the operation: empty while a cancel can still undo it cleanly, and from the step that
	// crossed it on the reason a cancel is refused, such as "the deploy already switched traffic". It is set once, in the
	// transaction of that step.
	NoReturn string
}
type Intent struct {
	Ordinal                                 int
	Kind, Role, Name, ServiceID, Generation string
	SeenVersion                             uint64
	Deadline                                time.Time
	Before, Desired                         json.RawMessage
	Phase                                   string
	Receipt                                 json.RawMessage
	// Uptime is the candidate task age required by this service intent. Zero selects Docker health.
	Uptime time.Duration
	// NoReturn, when set, makes recording this step the operation's crossing of its point of no return, with this reason. The
	// first reason an operation records stays.
	NoReturn string
	// Event, when set, is appended in the same RecordIntent transaction. It is never stored on the intents row.
	Event *Event
}
type Event struct {
	ID                uint64
	OperationID, Kind string
	Data              json.RawMessage
	Time              time.Time
}
type Binding struct {
	App, Role, Name, ServiceID string
	// Unit is 1-based. Finish writes 0 as 1; Bindings and Applied never return 0.
	Unit int
}
type Release struct {
	ID                  int64
	App, Digest, Commit string
	// Modified is set when the release was deployed from a checkout with local changes: Commit does not hold what ran.
	Modified bool
	// Tag is the tag the deploy asked for (v1.0.2), empty for a digest deploy, a Compose app or an adoption. A label only:
	// the digest is what runs.
	Tag                                    string
	OperationID, SchemaBefore, SchemaAfter string
	Manifest                               json.RawMessage
	Created                                time.Time
	Bindings                               []Binding
	// ClearedRetained lists the retained_data rows whose data placement this release accounted for.
	ClearedRetained []RetainedData
}
type Actor struct{ ID, Name, Remote string }
type SecretInfo struct{ Name, Registry string }
type Outcome struct {
	Protected                 bool
	SchemaBefore, SchemaAfter string
	// Public carries the typed failure record written alongside error and reason.
	Public  reason.Record
	State   string
	Event   json.RawMessage
	Release *Release
	// Settings are the environment settings the release applies. A release without them, such as a rollback's, leaves the
	// settings as they are. It needs a Release.
	Settings *Settings
}
type Lock struct {
	OperationID, Holder, Reason string
	Acquired                    time.Time
	Run                         *LockRun // nil unless the lock is a run lease
}
type Audit struct {
	OperationID, ActorID, ActorName, Remote, Action, Outcome, Tag string
	Time                                                          time.Time
}

// IngressState is the managed ingress configuration of one environment.
type IngressState struct {
	AccountID, APITokenSecret, TunnelID, TunnelName string
	DNS                                             bool
	// AccessSession is the session Kedgr last gave an Access application, such as "168h". While none is recorded it is the
	// session of the last run's ingress.cloudflare.access, and empty when that run had no such block.
	AccessSession string
	Updated       time.Time
}

// IngressRoute is one hostname that routes through the environment's tunnel.
type IngressRoute struct {
	Hostname, App, Role, Service, ZoneID, DNSRecordID string // DNSRecordID is empty when Kedgr manages no DNS record for the hostname
	// RouteCreated and DNSCreated are false when Kedgr adopted an existing rule or record instead of creating it. Removing
	// the app then releases it: an adopted rule stays in the tunnel, and an adopted record keeps living with its old comment.
	RouteCreated, DNSCreated bool
	// DNSPriorComment is the comment an adopted record had before Kedgr marked it. Releasing the record puts it back.
	DNSPriorComment string
}

func Open(stateDir, keyFile, environment string) (*Store, error) {
	return open(stateDir, keyFile, environment, "FULL", true)
}

func stateDSN(path, synchronous string) string {
	return path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(" + synchronous + ")"
}

func open(stateDir, keyFile, environment, synchronous string, guardFresh bool) (*Store, error) {
	if environment == "" || stateDir == "" || keyFile == "" {
		return nil, errors.New("state directory, key file and environment required")
	}
	if strings.ContainsAny(stateDir, "?#") {
		return nil, errors.New("ambiguous state directory")
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	if err := checkDir(stateDir); err != nil {
		return nil, err
	}
	keys, err := loadKeyFiles(keyFile)
	if err != nil {
		return nil, err
	}
	owner, err := lockOwner(filepath.Join(stateDir, "owner.lock"))
	if err != nil {
		return nil, err
	}
	if guardFresh {
		if err := checkFreshTestDatabase(stateDir); err != nil {
			owner.Close() //nolint:errcheck // The test guard determines the result; close releases the lock.
			return nil, err
		}
	}
	if err := prepareDatabase(stateDir, environment, synchronous, keys); err != nil {
		owner.Close() //nolint:errcheck // The database preparation error determines the result.
		return nil, err
	}
	db, err := sql.Open("sqlite", stateDSN(filepath.Join(stateDir, "state.db"), synchronous))
	if err != nil {
		owner.Close() //nolint:errcheck // The database open error determines the result.
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, env: environment, dir: stateDir, owner: owner, keyFile: keyFile}
	fail := func(err error) (*Store, error) {
		s.Close() //nolint:errcheck // The initialization error determines the result; close releases the store.
		return nil, err
	}
	// Switching to WAL writes to the file, so a database that is refused must be refused before it.
	var version int
	if err = db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return fail(err)
	}
	if version < 1 || version > schemaVersion {
		return fail(errors.New("unsupported or uninitialized state schema"))
	}
	// Switching to WAL can flush a new database. The DSN sets synchronous
	// first, and WAL persists after the connection closes.
	if _, err = db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		return fail(err)
	}
	rotationCommitted, err := s.initializeSchema(keys, version)
	if err != nil {
		return fail(err)
	}
	if err = settleKeyFiles(keyFile, rotationCommitted, keys.main); err != nil {
		return fail(fmt.Errorf("state key files: %w", err))
	}
	return s, nil
}
func (s *Store) Close() error {
	s.mu.Lock()
	db, owner := s.db, s.owner
	s.db, s.owner = nil, nil
	s.mu.Unlock()
	var err error
	if db != nil {
		err = db.Close()
	}
	if owner != nil {
		e := owner.Close()
		if err == nil {
			err = e
		}
	}
	return err
}

func (s *Store) handle() (*sql.DB, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	return s.db, nil
}

func (s *Store) closed(err error) error {
	if err == nil {
		return nil
	}
	if _, e := s.handle(); e != nil {
		return e
	}
	return err
}

func (s *Store) begin(ctx context.Context) (*sql.Tx, error) {
	db, err := s.handle()
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	return tx, s.closed(err)
}

func (s *Store) query(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	db, err := s.handle()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, q, args...)
	return rows, s.closed(err)
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	db, err := s.handle()
	if err != nil {
		return nil, err
	}
	res, err := db.ExecContext(ctx, q, args...)
	return res, s.closed(err)
}

func (s *Store) conn(ctx context.Context) (*sql.Conn, error) {
	db, err := s.handle()
	if err != nil {
		return nil, err
	}
	c, err := db.Conn(ctx)
	return c, s.closed(err)
}

type scannedRow struct {
	row *sql.Row
	err error
	s   *Store
}

func (s *Store) queryRow(ctx context.Context, q string, args ...any) scannedRow {
	db, err := s.handle()
	if err != nil {
		return scannedRow{err: err, s: s}
	}
	return scannedRow{row: db.QueryRowContext(ctx, q, args...), s: s}
}

func (r scannedRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	return r.s.closed(r.row.Scan(dest...))
}
func randomID() (string, error) {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}
func now() int64              { return time.Now().UTC().UnixMilli() }
func validJSON(b []byte) bool { return len(b) > 0 && json.Valid(b) }
func publicJSON(b []byte) bool {
	if len(b) == 0 || len(b) > 16384 || !json.Valid(b) {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields == nil {
		return false
	}
	for k, v := range fields {
		switch k {
		case "app", "version", "commit", "state", "role", "step", "check", "status", "digest", "code", "reason", "restore_key", "restore_into", "keep_digest", "version_tag", "App", "Version", "Commit":
			var s string
			if json.Unmarshal(v, &s) != nil || len(s) > 1024 {
				return false
			}
		case "adopt", "Adopt", "revert_schema", "replace_existing", "allow_recreate", "volumes", "tunnel", "keep_version", "modified":
			var x bool
			if json.Unmarshal(v, &x) != nil {
				return false
			}
		case "exit_code", "exit_status", "target_release", "expected_applied":
			var x int
			if json.Unmarshal(v, &x) != nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func (s *Store) Admit(ctx context.Context, a Admission) (Operation, bool, error) {
	if a.RequestID == "" || a.ActorID == "" || a.Kind == "" || !publicJSON(a.PublicRequest) || a.Run.Apps < 0 || (a.Run.Apps > 0 && a.Run.ID != "") {
		return Operation{}, false, errors.New("invalid admission")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return Operation{}, false, err
	}
	defer tx.Rollback()
	op, err := operationQuery(tx.QueryRowContext(ctx, `SELECT `+operationColumns+` FROM operations WHERE environment=? AND request_id=?`, s.env, a.RequestID))
	if errors.Is(err, sql.ErrNoRows) {
		op, err = retiredOperation(tx.QueryRowContext(ctx, retiredOperationSelection+`a.retired_request_id=?`, s.env, a.RequestID))
	}
	if err == nil {
		if op.ActorID != a.ActorID || op.RequestHash != a.RequestHash {
			return Operation{}, false, ErrConflict
		}
		return op, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Operation{}, false, err
	}
	// A handoff admits only the operations of the move itself while it holds the environment.
	h, ok, err := handoffTx(ctx, tx, s.env)
	if err != nil {
		return Operation{}, false, err
	}
	if err := h.admission(ok, a.Kind); err != nil {
		return Operation{}, false, err
	}
	if a.ExpectedApplied != nil {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT release_id FROM applied WHERE environment=? AND app=?`, s.env, a.App).Scan(&id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Operation{}, false, err
		}
		if id != *a.ExpectedApplied {
			return Operation{}, false, ErrConflict
		}
	}
	id, err := randomID()
	if err != nil {
		return Operation{}, false, err
	}
	started := now()
	_, err = tx.ExecContext(ctx, `INSERT INTO operations(id,environment,request_id,actor_id,actor_name,remote,kind,app,commit_sha,request_hash,public_request,state,started,error,schema_before,schema_after,reason,modified) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, s.env, a.RequestID, a.ActorID, a.ActorName, a.Remote, a.Kind, a.App, a.Commit, a.RequestHash[:], []byte(a.PublicRequest), "running", started, "", "", "", "", boolInt(a.Modified))
	if err != nil {
		return Operation{}, false, err
	}
	if err = s.dropExpiredLease(ctx, tx); err != nil {
		return Operation{}, false, err
	}
	if a.Run.ID != "" {
		res, e := tx.ExecContext(ctx, `UPDATE locks SET operation_id=? WHERE environment=? AND run_lease=? AND run_actor=? AND operation_id IS NULL`, id, s.env, a.Run.ID, a.ActorID)
		if e != nil {
			return Operation{}, false, e
		}
		n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
		if n != 1 {
			return Operation{}, false, ErrLeaseLost
		}
	} else {
		var lease, leaseActor string
		var expires int64
		if a.Run.Apps > 0 {
			lease, leaseActor, expires = id, a.ActorID, now()+leaseIdle.Milliseconds()
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO locks(environment,operation_id,holder,reason,acquired,run_lease,run_actor,run_apps,run_done,run_expires) VALUES(?,?,?,?,?,?,?,?,0,?)`, s.env, id, a.ActorName, a.Kind, now(), lease, leaseActor, a.Run.Apps, expires)
		if err != nil {
			return Operation{}, false, ErrConflict
		}
	}
	emptyEvent, err := json.Marshal(api.EmptyEvent{})
	if err != nil {
		return Operation{}, false, err
	}
	if err = eventTx(ctx, tx, id, "accepted", emptyEvent); err != nil {
		return Operation{}, false, err
	}
	if err = auditTxAt(ctx, tx, s.env, id, a, "accepted", started); err != nil {
		return Operation{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return Operation{}, false, err
	}
	return Operation{ID: id, Admission: a, State: "running", Started: time.UnixMilli(started).UTC()}, true, nil
}

const (
	operationColumns          = `id,request_id,actor_id,actor_name,remote,kind,app,commit_sha,request_hash,public_request,state,started,error,schema_before,schema_after,reason,modified,no_return,reason_meta`
	qualifiedOperationColumns = `o.id,o.request_id,o.actor_id,o.actor_name,o.remote,o.kind,o.app,o.commit_sha,o.request_hash,o.public_request,o.state,o.started,o.error,o.schema_before,o.schema_after,o.reason,o.modified,o.no_return,o.reason_meta`
)

func operationQuery(row interface{ Scan(...any) error }) (Operation, error) {
	var o Operation
	var hash, meta []byte
	var started int64
	if err := row.Scan(&o.ID, &o.RequestID, &o.ActorID, &o.ActorName, &o.Remote, &o.Kind, &o.App, &o.Commit, &hash, &o.PublicRequest, &o.State, &started, &o.Err, &o.SchemaBefore, &o.SchemaAfter, &o.Reason, &o.Modified, &o.NoReturn, &meta); err != nil {
		return Operation{}, err
	}
	o.Started = time.UnixMilli(started).UTC()
	copy(o.RequestHash[:], hash)
	if meta != nil {
		rec, err := decodeOperationReason(meta, o.Err, o.Reason)
		if err != nil {
			return Operation{}, fmt.Errorf("operation %s reason metadata: %w", o.ID, err)
		}
		if o.State == "failed" && rec.Reason().IsZero() {
			return Operation{}, fmt.Errorf("operation %s failed record missing explanation", o.ID)
		}
		o.Public = rec
	}
	return o, nil
}

// OperationForRequest returns the live or retired operation admitted under requestID, or sql.ErrNoRows.
func (s *Store) OperationForRequest(ctx context.Context, requestID string) (Operation, error) {
	op, err := operationQuery(s.queryRow(ctx, `SELECT `+operationColumns+` FROM operations WHERE environment=? AND request_id=?`, s.env, requestID))
	if errors.Is(err, sql.ErrNoRows) {
		return retiredOperation(s.queryRow(ctx, retiredOperationSelection+`a.retired_request_id=?`, s.env, requestID))
	}
	return op, err
}

// AdmissionForRequest finds an existing admission and enforces request idempotency.
func (s *Store) AdmissionForRequest(ctx context.Context, requestID, actorID string, hash [32]byte) (Operation, error) {
	op, err := s.OperationForRequest(ctx, requestID)
	if err != nil {
		return Operation{}, err
	}
	if op.ActorID != actorID || op.RequestHash != hash {
		return Operation{}, ErrConflict
	}
	return op, nil
}
func (s *Store) Operation(ctx context.Context, id string) (Operation, error) {
	op, err := operationQuery(s.queryRow(ctx, `SELECT `+operationColumns+` FROM operations WHERE environment=? AND id=?`, s.env, id))
	if errors.Is(err, sql.ErrNoRows) {
		return retiredOperation(s.queryRow(ctx, retiredOperationSelection+`a.operation_id=?`, s.env, id))
	}
	return op, err
}
func (s *Store) Active(ctx context.Context) (Operation, error) {
	return operationQuery(s.queryRow(ctx, `SELECT `+qualifiedOperationColumns+` FROM operations o JOIN locks l ON l.operation_id=o.id WHERE l.environment=?`, s.env))
}
func eventTx(ctx context.Context, tx *sql.Tx, id, kind string, data json.RawMessage) error {
	if !publicJSON(data) {
		return errors.New("invalid event")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO events(operation_id,kind,data,created) VALUES(?,?,?,?)`, id, kind, []byte(data), now())
	return err
}

// errOptionalEvent marks a pre-commit failure of an opt-in journal event insert. The required journal write may still succeed without it.
var errOptionalEvent = errors.New("optional event")

func optionalEventTx(ctx context.Context, tx *sql.Tx, id string, e Event) error {
	if err := eventTx(ctx, tx, id, e.Kind, e.Data); err != nil {
		return fmt.Errorf("%w: %v", errOptionalEvent, err)
	}
	return nil
}
func auditTx(ctx context.Context, tx *sql.Tx, env, id string, a Admission, outcome string) error {
	return auditTxAt(ctx, tx, env, id, a, outcome, now())
}

func auditTxAt(ctx context.Context, tx *sql.Tx, env, id string, a Admission, outcome string, created int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit(environment,operation_id,actor_id,actor_name,remote,action,outcome,created) VALUES(?,?,?,?,?,?,?,?)`, env, id, a.ActorID, a.ActorName, a.Remote, a.Kind, outcome, created)
	return err
}
func owned(ctx context.Context, tx *sql.Tx, env, id string) error {
	var v string
	err := tx.QueryRowContext(ctx, `SELECT operation_id FROM locks WHERE environment=? AND operation_id=?`, env, id).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	return err
}
func (s *Store) RecordIntent(ctx context.Context, id string, i Intent) error {
	if i.Ordinal < 0 || i.Uptime < 0 || !validJSON(i.Desired) || (len(i.Before) > 0 && !validJSON(i.Before)) {
		return errors.New("invalid intent")
	}
	before, err := s.seal(intentRecord(id, i.Ordinal, "before"), i.Before)
	if err != nil {
		return err
	}
	desired, err := s.seal(intentRecord(id, i.Ordinal, "desired"), i.Desired)
	if err != nil {
		return err
	}
	receipt, err := s.seal(intentRecord(id, i.Ordinal, "receipt"), []byte(`{}`))
	if err != nil {
		return err
	}
	err = s.recordIntent(ctx, id, i, before, desired, receipt, i.Event)
	if err != nil && i.Event != nil && errors.Is(err, errOptionalEvent) {
		return s.recordIntent(ctx, id, i, before, desired, receipt, nil)
	}
	return err
}

func (s *Store) recordIntent(ctx context.Context, id string, i Intent, before, desired, receipt []byte, event *Event) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, id); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO intents(operation_id,ordinal,kind,role,name,service_id,generation,seen_version,deadline,before_sealed,desired_sealed,phase,receipt,uptime) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, i.Ordinal, i.Kind, i.Role, i.Name, i.ServiceID, i.Generation, i.SeenVersion, i.Deadline.UnixMilli(), before, desired, "intent", receipt, int64(i.Uptime))
	if err != nil {
		return err
	}
	if i.NoReturn != "" {
		if _, err = tx.ExecContext(ctx, `UPDATE operations SET no_return=? WHERE environment=? AND id=? AND no_return=''`, i.NoReturn, s.env, id); err != nil {
			return err
		}
	}
	if event != nil {
		if err = optionalEventTx(ctx, tx, id, *event); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) MarkStep(ctx context.Context, id string, ordinal int, phase string, receipt json.RawMessage, events ...Event) error {
	if phase == "" || !validJSON(receipt) {
		return errors.New("invalid step")
	}
	sealed, err := s.seal(intentRecord(id, ordinal, "receipt"), receipt)
	if err != nil {
		return err
	}
	err = s.markStep(ctx, id, ordinal, phase, sealed, events)
	if err != nil && len(events) > 0 && errors.Is(err, errOptionalEvent) {
		return s.markStep(ctx, id, ordinal, phase, sealed, nil)
	}
	return err
}

func (s *Store) markStep(ctx context.Context, id string, ordinal int, phase string, sealed []byte, events []Event) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE intents SET phase=?,receipt=? WHERE operation_id=? AND ordinal=?`, phase, sealed, id, ordinal)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return sql.ErrNoRows
	}
	for _, e := range events {
		if err = optionalEventTx(ctx, tx, id, e); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) Intents(ctx context.Context, id string) ([]Intent, error) {
	rows, err := s.query(ctx, `SELECT i.ordinal,i.kind,i.role,i.name,i.service_id,i.generation,i.seen_version,i.deadline,i.before_sealed,i.desired_sealed,i.phase,i.receipt,i.uptime FROM intents i JOIN operations o ON o.id=i.operation_id WHERE o.environment=? AND o.id=? ORDER BY i.ordinal`, s.env, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Intent
	for rows.Next() {
		var i Intent
		var before, desired []byte
		var deadline int64
		if err = rows.Scan(&i.Ordinal, &i.Kind, &i.Role, &i.Name, &i.ServiceID, &i.Generation, &i.SeenVersion, &deadline, &before, &desired, &i.Phase, &i.Receipt, &i.Uptime); err != nil {
			return nil, err
		}
		i.Deadline = time.UnixMilli(deadline).UTC()
		i.Before, err = s.open(intentRecord(id, i.Ordinal, "before"), before)
		if err != nil {
			return nil, err
		}
		i.Desired, err = s.open(intentRecord(id, i.Ordinal, "desired"), desired)
		if err != nil {
			return nil, err
		}
		i.Receipt, err = s.open(intentRecord(id, i.Ordinal, "receipt"), i.Receipt)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// IntentOperations finds operations that journaled a named step in this environment.
func (s *Store) IntentOperations(ctx context.Context, kind, name string) ([]string, error) {
	rows, err := s.query(ctx, `SELECT DISTINCT i.operation_id FROM intents i JOIN operations o ON o.id=i.operation_id WHERE o.environment=? AND i.kind=? AND i.name=?`, s.env, kind, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) AppendEvent(ctx context.Context, id string, e Event) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, id); err != nil {
		return err
	}
	if err = eventTx(ctx, tx, id, e.Kind, e.Data); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) EventsAfter(ctx context.Context, id string, after uint64, limit int) ([]Event, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("invalid limit")
	}
	rows, err := s.query(ctx, `SELECT e.id,e.kind,e.data,e.created FROM events e JOIN operations o ON o.id=e.operation_id WHERE o.environment=? AND o.id=? AND e.id>? ORDER BY e.id LIMIT ?`, s.env, id, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ms int64
		e.OperationID = id
		if err = rows.Scan(&e.ID, &e.Kind, &e.Data, &ms); err != nil {
			return nil, err
		}
		e.Time = time.UnixMilli(ms).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// LatestEvents returns, for each app that an operation of one of kinds has an event for at or after since, the time of its
// latest such event. A running operation counts through the events it has so far. The answer is empty when kinds is.
func (s *Store) LatestEvents(ctx context.Context, kinds []string, since time.Time) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	if len(kinds) == 0 {
		return out, nil
	}
	args := []any{s.env, since.UnixMilli()}
	marks := make([]string, len(kinds))
	for i, k := range kinds {
		marks[i] = "?"
		args = append(args, k)
	}
	rows, err := s.query(ctx, `SELECT o.app,MAX(e.created) FROM events e JOIN operations o ON o.id=e.operation_id WHERE o.environment=? AND e.created>=? AND o.kind IN (`+strings.Join(marks, ",")+`) GROUP BY o.app`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var app string
		var ms int64
		if err = rows.Scan(&app, &ms); err != nil {
			return nil, err
		}
		out[app] = time.UnixMilli(ms).UTC()
	}
	return out, rows.Err()
}

func resolveFinishReason(op Operation, o Outcome) (errText, reasonText string, metadata []byte, err error) {
	if !o.Public.IsZero() {
		if o.Public.Category().Code() == reason.RecoveryResolved {
			return "", "", nil, errors.New("recovery resolution category requires ResolveRecovery")
		}
		rec := reason.RecordOf(o.Public.Category(), o.Public.Reason())
		if rec.Reason().IsZero() && op.Reason != "" {
			if !op.Public.IsZero() && !op.Public.Reason().IsZero() {
				switch {
				case rec.Category().IsZero():
					rec = op.Public
				case op.Public.Reason().Actionable() && (rec.Category().Code() != op.Public.Reason().Code() || rec.Category().Text() != op.Public.Reason().Text()):
					rec = op.Public
				default:
					rec = reason.RecordOf(rec.Category(), op.Public.Reason())
				}
			} else {
				return rec.Category().Text(), op.Reason, nil, nil
			}
		}
		if o.State == "failed" && rec.Reason().IsZero() {
			return "", "", nil, errors.New("failed typed outcome requires an explanation")
		}
		metadata, err = encodeOperationReason(rec)
		if err != nil {
			return "", "", nil, err
		}
		return rec.Category().Text(), rec.Reason().Text(), metadata, nil
	}

	if op.Reason != "" {
		if !op.Public.IsZero() {
			errText = op.Public.Category().Text()
			reasonText = op.Public.Reason().Text()
			metadata, err = encodeOperationReason(op.Public)
			if err != nil {
				return "", "", nil, err
			}
			return errText, reasonText, metadata, nil
		}
		reasonText = op.Reason
	}
	return errText, reasonText, metadata, nil
}

func (s *Store) Finish(ctx context.Context, id string, o Outcome) error {
	if o.State != "succeeded" && o.State != "failed" && o.State != "rolled_back" && o.State != "interrupted" && o.State != "recovery_required" {
		return errors.New("invalid outcome")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, id); err != nil {
		return err
	}
	op, err := operationQuery(tx.QueryRowContext(ctx, `SELECT `+operationColumns+` FROM operations WHERE environment=? AND id=?`, s.env, id))
	if err != nil {
		return err
	}
	errText, reasonText, metadata, err := resolveFinishReason(op, o)
	if err != nil {
		return err
	}
	if len(o.Event) == 0 {
		if reasonText != "" {
			event, e := json.Marshal(api.OutcomeEvent{State: o.State, Reason: reasonText})
			if e != nil {
				return e
			}
			o.Event = event
		} else {
			emptyEvent, e := json.Marshal(api.EmptyEvent{})
			if e != nil {
				return e
			}
			o.Event = emptyEvent
		}
	}
	if o.Protected && o.Release == nil {
		return errors.New("protection requires a successful release")
	}
	if o.Protected {
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO protection VALUES(?)`, s.env); err != nil {
			return err
		}
	}
	if o.Settings != nil && o.Release == nil {
		return errors.New("settings require a release")
	}
	if o.Release != nil {
		if (o.State != "succeeded" && o.State != "failed") || o.Release.App == "" || o.Release.App != op.App || !validJSON(o.Release.Manifest) {
			return errors.New("invalid release")
		}
		r := o.Release
		res, e := tx.ExecContext(ctx, `INSERT INTO releases(environment,app,digest,commit_sha,manifest,created,operation_id,schema_before,schema_after,tag,modified) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, s.env, r.App, r.Digest, r.Commit, []byte(r.Manifest), now(), id, o.SchemaBefore, o.SchemaAfter, r.Tag, boolInt(r.Modified))
		if e != nil {
			return e
		}
		rid, e := res.LastInsertId()
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO applied VALUES(?,?,?) ON CONFLICT(environment,app) DO UPDATE SET release_id=excluded.release_id`, s.env, r.App, rid); e != nil {
			return e
		}
		for _, cr := range r.ClearedRetained {
			if (cr.App != "" && cr.App != r.App) || cr.Server == "" || (cr.Kind != "compose" && cr.Kind != "image") {
				return errors.New("invalid cleared retained data")
			}
			switch cr.Kind {
			case "image":
				if cr.Volume == "" || cr.Project != "" {
					return errors.New("invalid cleared retained data")
				}
				if _, e = tx.ExecContext(ctx, `DELETE FROM retained_data WHERE environment=? AND volume=? AND server=?`, s.env, cr.Volume, cr.Server); e != nil {
					return e
				}
			case "compose":
				if cr.Project == "" {
					return errors.New("invalid cleared retained data")
				}
				if cr.Volume != "" {
					if _, e = tx.ExecContext(ctx, `DELETE FROM retained_data WHERE environment=? AND volume=? AND server=?`, s.env, cr.Volume, cr.Server); e != nil {
						return e
					}
				} else {
					if _, e = tx.ExecContext(ctx, `DELETE FROM retained_data WHERE environment=? AND kind='compose' AND project=? AND server=?`, s.env, cr.Project, cr.Server); e != nil {
						return e
					}
				}
			}
		}
		if e = designateTx(ctx, tx, s.env, r.App, r.Manifest); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `DELETE FROM bindings WHERE environment=? AND app=?`, s.env, r.App); e != nil {
			return e
		}
		for _, b := range r.Bindings {
			if b.App != r.App || b.Role == "" || b.Name == "" || b.ServiceID == "" || b.Unit < 0 {
				return errors.New("invalid binding")
			}
			if _, e = tx.ExecContext(ctx, `INSERT INTO bindings VALUES(?,?,?,?,?,?)`, s.env, b.App, b.Role, b.Name, b.ServiceID, max(b.Unit, 1)); e != nil {
				return e
			}
		}
		if o.Settings != nil {
			if e = s.putSettings(ctx, tx, *o.Settings, id); e != nil {
				return e
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE operations SET state=?,error=?,schema_before=?,schema_after=?,reason=?,reason_meta=? WHERE id=?`, o.State, errText, o.SchemaBefore, o.SchemaAfter, reasonText, metadata, id); err != nil {
		return err
	}
	if err = eventTx(ctx, tx, id, o.State, o.Event); err != nil {
		return err
	}
	if err = auditTx(ctx, tx, s.env, id, op.Admission, o.State); err != nil {
		return err
	}
	if o.State == "recovery_required" {
		return tx.Commit()
	}
	// A run's lock goes back to the run's idle lease, which ends leaseIdle after this write unless the run's next deploy takes
	// it. Any other lock of the operation ends here.
	if _, err = tx.ExecContext(ctx, `UPDATE locks SET operation_id=NULL, run_done=run_done+1, run_expires=? WHERE environment=? AND operation_id=? AND run_lease<>''`, now()+leaseIdle.Milliseconds(), s.env, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM locks WHERE environment=? AND operation_id=?`, s.env, id); err != nil {
		return err
	}
	return s.commitWithHistory(ctx, tx, op.App, true)
}

// ResolveRecovery finishes an operation stuck in recovery_required as failed and releases its lock.
// The operator's note stays in the event; publicReason fills a missing operation reason.
func (s *Store) ResolveRecovery(ctx context.Context, actor Actor, id, note string, publicReason reason.Reason) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	if note == "" {
		return errors.New("reason required")
	}
	if publicReason.IsZero() || !publicReason.FitsExplanation() {
		return errors.New("public reason required")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, id); err != nil {
		return err
	}
	op, err := operationQuery(tx.QueryRowContext(ctx, `SELECT `+operationColumns+` FROM operations WHERE environment=? AND id=?`, s.env, id))
	if err != nil {
		return err
	}
	if op.State != "recovery_required" {
		return ErrConflict
	}
	resolvedCategory := reason.Fixed(reason.RecoveryResolved)
	errText := resolvedCategory.Text()
	var reasonText string
	var metadata []byte
	switch {
	case op.Reason == "":
		rec := reason.RecordOf(resolvedCategory, publicReason)
		if rec.IsZero() || rec.Reason().IsZero() {
			return errors.New("public reason required")
		}
		reasonText = rec.Reason().Text()
		metadata, err = encodeOperationReason(rec)
		if err != nil {
			return err
		}
	case !op.Public.IsZero() && !op.Public.Reason().IsZero():
		rec := reason.RecordOf(resolvedCategory, op.Public.Reason())
		if rec.IsZero() || rec.Reason().IsZero() {
			return errors.New("public reason required")
		}
		reasonText = rec.Reason().Text()
		metadata, err = encodeOperationReason(rec)
		if err != nil {
			return err
		}
	default:
		// Keep a legacy recovery row's richer historical reason as a legacy projection.
		reasonText = op.Reason
	}
	// schema_before and schema_after keep the states the operation recorded.
	if _, err = tx.ExecContext(ctx, `UPDATE operations SET state=?,error=?,reason=?,reason_meta=? WHERE environment=? AND id=?`, "failed", errText, reasonText, metadata, s.env, id); err != nil {
		return err
	}
	data, err := json.Marshal(api.OutcomeEvent{State: "failed", Reason: note})
	if err != nil {
		return err
	}
	if err = eventTx(ctx, tx, id, "failed", data); err != nil {
		return err
	}
	if err = auditTx(ctx, tx, s.env, id, Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: "recovery_resolve"}, "succeeded"); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM locks WHERE environment=? AND operation_id=?`, s.env, id); err != nil {
		return err
	}
	return s.commitWithHistory(ctx, tx, op.App, false)
}
func (s *Store) History(ctx context.Context, app string) ([]Release, error) {
	rows, err := s.query(ctx, `SELECT id,app,digest,commit_sha,manifest,created,operation_id,schema_before,schema_after,tag,modified FROM releases WHERE environment=? AND (?='' OR app=?) ORDER BY id DESC`, s.env, app, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Release
	for rows.Next() {
		var r Release
		var ms int64
		if err = rows.Scan(&r.ID, &r.App, &r.Digest, &r.Commit, &r.Manifest, &ms, &r.OperationID, &r.SchemaBefore, &r.SchemaAfter, &r.Tag, &r.Modified); err != nil {
			return nil, err
		}
		r.Created = time.UnixMilli(ms).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestMigration returns the newest finished deploy of app that recorded a schema state.
func (s *Store) LatestMigration(ctx context.Context, app string) (Operation, error) {
	return operationQuery(s.queryRow(ctx, `SELECT `+operationColumns+` FROM operations WHERE environment=? AND app=? AND `+latestMigrationSelection, s.env, app))
}
func (s *Store) PutSecret(ctx context.Context, actor Actor, info SecretInfo, value []byte) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	if info.Name == "" {
		return errors.New("empty secret name")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return err
	}
	if err = s.checkNotCloudflareManaged(ctx, tx, info.Name); err != nil {
		return err
	}
	if err = s.putSecretTx(ctx, tx, actor, info, value, "secret_set:"+info.Name); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrSecretExists says that a generate names a secret that is stored, and the request did not say to replace it.
var ErrSecretExists = errors.New("secret exists")

// GenerateSecret stores value as the plain secret name, as a generated value, and audits it as secret_generate:NAME. It refuses
// with ErrConflict while an operation holds the lock, with a RegistrySecretError when the name is a registry password, and with
// ErrSecretExists when the name is stored and replace is false. The check and the write share one transaction, so two generates
// of one name cannot both create it. It reports whether the value replaced a stored secret.
func (s *Store) GenerateSecret(ctx context.Context, actor Actor, name string, replace bool, value []byte) (replaced bool, err error) {
	if actor.ID == "" {
		return false, errors.New("actor required")
	}
	if name == "" {
		return false, errors.New("empty secret name")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return false, err
	}
	_, existing, err := s.classifySecrets(ctx, tx, []string{name})
	if err != nil {
		return false, err
	}
	replaced = len(existing) == 1
	if replaced && !replace {
		return false, ErrSecretExists
	}
	if err = s.putSecretTx(ctx, tx, actor, SecretInfo{Name: name}, value, "secret_generate:"+name); err != nil {
		return false, err
	}
	return replaced, tx.Commit()
}

// SecretWrite is one secret of a batch write: the name and the value it takes. A batch write stores plain secrets.
type SecretWrite struct {
	Name  string
	Value []byte
}

// RegistrySecretError says that a name is stored as a registry password. Only a write that names the registry changes one, so
// a plain write of that name is refused.
type RegistrySecretError struct{ Name string }

func (e RegistrySecretError) Error() string { return e.Name + " is a registry password" }

// rowQuerier reads one row, inside a transaction or outside one.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// checkNoLock refuses with the handoff gate's error while a handoff holds the environment, and with ErrConflict while the
// environment is locked: by an operation, a manual lock or a run lease that has not expired.
func (s *Store) checkNoLock(ctx context.Context, tx *sql.Tx) error {
	if err := handoffGate(ctx, tx, s.env); err != nil {
		return err
	}
	return s.checkLockFree(ctx, tx)
}

// checkLockFree refuses with ErrConflict while the environment is locked, whatever its handoff phase.
func (s *Store) checkLockFree(ctx context.Context, tx *sql.Tx) error {
	if err := s.dropExpiredLease(ctx, tx); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM locks WHERE environment=?`, s.env).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrConflict
	}
	return nil
}

// putSecretTx stores one secret inside tx and audits it under kind, such as secret_set:NAME. The caller holds the transaction and
// has checked the lock.
func (s *Store) putSecretTx(ctx context.Context, tx *sql.Tx, actor Actor, info SecretInfo, value []byte, kind string) error {
	sealed, err := s.seal(secretRecord(info.Name, info.Registry), value)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO secrets VALUES(?,?,?,?) ON CONFLICT(environment,name) DO UPDATE SET registry=excluded.registry,sealed=excluded.sealed`, s.env, info.Name, info.Registry, sealed); err != nil {
		return err
	}
	return auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: kind}, "succeeded")
}

// classifySecrets sorts names into those that are new and those that replace a stored plain secret. A name stored as a
// registry password is refused with a RegistrySecretError, since a plain write would make it a plain secret.
func (s *Store) classifySecrets(ctx context.Context, q rowQuerier, names []string) (create, replace []string, err error) {
	create, replace = []string{}, []string{}
	for _, name := range names {
		if err := s.checkNotCloudflareManaged(ctx, q, name); err != nil {
			return nil, nil, err
		}
		var registry string
		err := q.QueryRowContext(ctx, `SELECT registry FROM secrets WHERE environment=? AND name=?`, s.env, name).Scan(&registry)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			create = append(create, name)
		case err != nil:
			return nil, nil, err
		case registry != "":
			return nil, nil, RegistrySecretError{Name: name}
		default:
			replace = append(replace, name)
		}
	}
	return create, replace, nil
}

// ClassifySecrets reports which of names are new and which replace a stored plain secret, as PutSecrets would find them. It
// writes nothing.
func (s *Store) ClassifySecrets(ctx context.Context, names []string) (create, replace []string, err error) {
	db, err := s.handle()
	if err != nil {
		return nil, nil, err
	}
	create, replace, err = s.classifySecrets(ctx, db, names)
	return create, replace, s.closed(err)
}

// PutSecrets stores every write in one transaction: all of them, or none when any one fails. It refuses with ErrConflict while
// an operation holds the lock, and with a RegistrySecretError when a name is stored as a registry password. It returns the
// names it created and the names it replaced, in the order of writes, and audits each secret as PutSecret does.
func (s *Store) PutSecrets(ctx context.Context, actor Actor, writes []SecretWrite) (created, replaced []string, err error) {
	if actor.ID == "" {
		return nil, nil, errors.New("actor required")
	}
	names := make([]string, 0, len(writes))
	seen := make(map[string]bool, len(writes))
	for _, w := range writes {
		if w.Name == "" {
			return nil, nil, errors.New("empty secret name")
		}
		if seen[w.Name] {
			return nil, nil, fmt.Errorf("secret %s is written twice", w.Name)
		}
		seen[w.Name] = true
		names = append(names, w.Name)
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return nil, nil, err
	}
	created, replaced, err = s.classifySecrets(ctx, tx, names)
	if err != nil {
		return nil, nil, err
	}
	for _, w := range writes {
		if err = s.putSecretTx(ctx, tx, actor, SecretInfo{Name: w.Name}, w.Value, "secret_set:"+w.Name); err != nil {
			return nil, nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, err
	}
	return created, replaced, nil
}

// PutOperationSecret stores a secret for the operation that holds the environment lock, such as the tunnel
// token Kedgr fetches during an ingress apply. PutSecret refuses while any lock is held; this does not.
func (s *Store) PutOperationSecret(ctx context.Context, opID, name string, value []byte) error {
	if name == "" {
		return errors.New("empty secret name")
	}
	sealed, err := s.seal(secretRecord(name, ""), value)
	if err != nil {
		return err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if err = s.checkNotCloudflareManaged(ctx, tx, name); err != nil {
		return err
	}
	var a Admission
	if err = tx.QueryRowContext(ctx, `SELECT actor_id,actor_name,remote FROM operations WHERE environment=? AND id=?`, s.env, opID).Scan(&a.ActorID, &a.ActorName, &a.Remote); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO secrets VALUES(?,?,?,?) ON CONFLICT(environment,name) DO UPDATE SET registry=excluded.registry,sealed=excluded.sealed`, s.env, name, "", sealed); err != nil {
		return err
	}
	a.Kind = "secret_set:" + name
	if err = auditTx(ctx, tx, s.env, opID, a, "succeeded"); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteOperationSecret removes a secret for the operation that holds the environment lock, such as the tunnel token
// once the connector is gone. It returns sql.ErrNoRows when there is no such secret. DeleteSecret refuses while any lock
// is held; this does not.
func (s *Store) DeleteOperationSecret(ctx context.Context, opID, name string) error {
	if name == "" {
		return errors.New("empty secret name")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if err = s.checkNotCloudflareManaged(ctx, tx, name); err != nil {
		return err
	}
	var a Admission
	if err = tx.QueryRowContext(ctx, `SELECT actor_id,actor_name,remote FROM operations WHERE environment=? AND id=?`, s.env, opID).Scan(&a.ActorID, &a.ActorName, &a.Remote); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE environment=? AND name=?`, s.env, name)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return sql.ErrNoRows
	}
	a.Kind = "secret_delete:" + name
	if err = auditTx(ctx, tx, s.env, opID, a, "succeeded"); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) Secret(ctx context.Context, name string) (SecretInfo, []byte, error) {
	var b []byte
	var managed bool
	info := SecretInfo{Name: name}
	err := s.queryRow(ctx, `SELECT s.registry, s.sealed, EXISTS(
		SELECT 1 FROM cloudflare_credentials c
		WHERE c.env = s.environment AND c.secret_name = s.name AND c.current_metadata IS NOT NULL
	) FROM secrets s WHERE s.environment=? AND s.name=?`, s.env, name).Scan(&info.Registry, &b, &managed)
	if err != nil {
		return info, nil, err
	}
	if managed {
		return SecretInfo{Name: name}, nil, CloudflareSecretError{Name: name}
	}
	v, err := s.open(secretRecord(name, info.Registry), b)
	return info, v, err
}
func (s *Store) Secrets(ctx context.Context) ([]SecretInfo, error) {
	rows, err := s.query(ctx, `SELECT name,registry FROM secrets WHERE environment=? ORDER BY name`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretInfo
	for rows.Next() {
		var i SecretInfo
		if err = rows.Scan(&i.Name, &i.Registry); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}
func (s *Store) DeleteSecret(ctx context.Context, actor Actor, name string) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return err
	}
	if err = s.checkNotCloudflareManaged(ctx, tx, name); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE environment=? AND name=?`, s.env, name)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return sql.ErrNoRows
	}
	if actor.ID != "" {
		if err = auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: "secret_delete:" + name}, "succeeded"); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) AcquireManual(ctx context.Context, actor Actor, holder, reason string) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	if holder == "" || reason == "" {
		return errors.New("holder and reason required")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A lock taken during an unfinished move would hold off the starts that finish it.
	if err = handoffGate(ctx, tx, s.env); err != nil {
		return err
	}
	if err = s.dropExpiredLease(ctx, tx); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO locks(environment,operation_id,holder,reason,acquired) VALUES(?,NULL,?,?,?)`, s.env, holder, reason, now())
	if err != nil {
		return ErrConflict
	}
	if actor.ID != "" {
		if err = auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: "lock_acquire"}, "succeeded"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReleaseManual ends a manual lock. It leaves an idle run lease in place: only its actor or an admin ends one.
func (s *Store) ReleaseManual(ctx context.Context, actor Actor) error {
	return s.releaseUnheld(ctx, actor, `run_lease=''`)
}

// ReleaseIdle ends whatever lock no operation holds: a manual lock or an idle run lease of any actor. It is the admin
// override; the agent calls it only for an admin token. It audits "lock_release" like ReleaseManual.
func (s *Store) ReleaseIdle(ctx context.Context, actor Actor) error {
	return s.releaseUnheld(ctx, actor, `1`)
}

// releaseUnheld deletes the lock no operation holds when it also matches which, a fixed SQL condition, and audits the
// release. No matching lock is ErrConflict. An unfinished move refuses it first, as it refuses every ordinary write.
func (s *Store) releaseUnheld(ctx context.Context, actor Actor, which string) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = handoffGate(ctx, tx, s.env); err != nil {
		return err
	}
	if err = s.dropExpiredLease(ctx, tx); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM locks WHERE environment=? AND operation_id IS NULL AND `+which, s.env)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return ErrConflict
	}
	if err = auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: "lock_release"}, "succeeded"); err != nil {
		return err
	}
	return tx.Commit()
}

// ReleaseLease ends the run lease of actor. It refuses with ErrConflict while an operation of the run holds the lock or when
// the lease is another actor's. A lease that is already gone is released, so a repeated release is harmless. An unfinished
// move refuses it first, a lease that is already gone included.
func (s *Store) ReleaseLease(ctx context.Context, actor Actor, lease string) error {
	if actor.ID == "" || lease == "" {
		return errors.New("actor and lease required")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = handoffGate(ctx, tx, s.env); err != nil {
		return err
	}
	if err = s.dropExpiredLease(ctx, tx); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM locks WHERE environment=? AND run_lease=? AND run_actor=? AND operation_id IS NULL`, s.env, lease, actor.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n == 1 {
		return tx.Commit()
	}
	var held int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM locks WHERE environment=? AND run_lease=?`, s.env, lease).Scan(&held); err != nil {
		return err
	}
	if held != 0 {
		return ErrConflict
	}
	return tx.Commit()
}

// dropExpiredLease deletes the environment's idle run lease once its time ran out, so the caller finds no lock. Every lock
// taker calls it first.
func (s *Store) dropExpiredLease(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM locks WHERE environment=? AND `+expiredLease, s.env, now())
	return err
}

// Lock reads the environment's lock. An idle run lease whose time ran out counts as no lock.
func (s *Store) Lock(ctx context.Context) (Lock, error) {
	var l Lock
	var ms int64
	var lease string
	var run LockRun
	err := s.queryRow(ctx, `SELECT COALESCE(operation_id,''),holder,reason,acquired,run_lease,run_apps,run_done FROM locks WHERE environment=? AND NOT (`+expiredLease+`)`, s.env, now()).Scan(&l.OperationID, &l.Holder, &l.Reason, &ms, &lease, &run.Apps, &run.Done)
	l.Acquired = time.UnixMilli(ms).UTC()
	if lease != "" {
		l.Run = &run
	}
	return l, err
}

func (s *Store) Applied(ctx context.Context, app string) (Release, error) {
	var r Release
	var ms int64
	err := s.queryRow(ctx, `SELECT r.id,r.app,r.digest,r.commit_sha,r.manifest,r.created,r.operation_id,r.schema_before,r.schema_after,r.tag,r.modified FROM releases r JOIN applied a ON a.release_id=r.id WHERE a.environment=? AND a.app=?`, s.env, app).Scan(&r.ID, &r.App, &r.Digest, &r.Commit, &r.Manifest, &ms, &r.OperationID, &r.SchemaBefore, &r.SchemaAfter, &r.Tag, &r.Modified)
	r.Created = time.UnixMilli(ms).UTC()
	if err != nil {
		return r, err
	}
	rows, err := s.query(ctx, `SELECT app,role,name,service_id,unit FROM bindings WHERE environment=? AND app=? ORDER BY role,unit`, s.env, app)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var b Binding
		if err = rows.Scan(&b.App, &b.Role, &b.Name, &b.ServiceID, &b.Unit); err != nil {
			return r, err
		}
		r.Bindings = append(r.Bindings, b)
	}
	return r, rows.Err()
}
func (s *Store) AuditLog(ctx context.Context, limit int) ([]Audit, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("invalid limit")
	}
	rows, err := s.query(ctx, `SELECT a.operation_id,a.actor_id,a.actor_name,a.remote,a.action,a.outcome,a.created,COALESCE(o.public_request,'{}'),a.retired_tag FROM audit a LEFT JOIN operations o ON o.environment=a.environment AND o.id=a.operation_id WHERE a.environment=? ORDER BY a.id DESC LIMIT ?`, s.env, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Audit
	for rows.Next() {
		var a Audit
		var ms int64
		var public []byte
		var retired sql.NullString
		if err = rows.Scan(&a.OperationID, &a.ActorID, &a.ActorName, &a.Remote, &a.Action, &a.Outcome, &ms, &public, &retired); err != nil {
			return nil, err
		}
		a.Tag, err = publicRequestTag(public)
		if err != nil {
			return nil, err
		}
		if retired.Valid {
			a.Tag = retired.String
		}
		a.Time = time.UnixMilli(ms).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

// Ingress returns the environment's managed ingress configuration. It returns sql.ErrNoRows when there is none.
func (s *Store) Ingress(ctx context.Context) (IngressState, error) {
	var st IngressState
	var dns int
	var ms int64
	err := s.queryRow(ctx, `SELECT account_id,api_token_secret,tunnel_id,tunnel_name,dns,updated,access_session FROM ingress WHERE environment=?`, s.env).Scan(&st.AccountID, &st.APITokenSecret, &st.TunnelID, &st.TunnelName, &dns, &ms, &st.AccessSession)
	if err != nil {
		return IngressState{}, err
	}
	st.DNS = dns != 0
	st.Updated = time.UnixMilli(ms).UTC()
	return st, nil
}

// SetIngress records the environment's managed ingress configuration. A zero Updated is stamped now.
// It requires the environment lock to be held by opID.
func (s *Store) SetIngress(ctx context.Context, opID string, st IngressState) error {
	return s.setIngress(ctx, opID, st, false)
}

// SetIngressWithNewTunnel records ingress and the identity of the tunnel Kedgr created.
// It requires the environment lock to be held by opID.
func (s *Store) SetIngressWithNewTunnel(ctx context.Context, opID string, st IngressState) error {
	return s.setIngress(ctx, opID, st, true)
}

func (s *Store) setIngress(ctx context.Context, opID string, st IngressState, created bool) error {
	if st.AccountID == "" || st.APITokenSecret == "" || st.TunnelID == "" || st.TunnelName == "" {
		return errors.New("invalid ingress state")
	}
	updated := now()
	if !st.Updated.IsZero() {
		updated = st.Updated.UnixMilli()
	}
	dns := 0
	if st.DNS {
		dns = 1
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ingress(environment,account_id,api_token_secret,tunnel_id,tunnel_name,dns,updated,access_session) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(environment) DO UPDATE SET account_id=excluded.account_id,api_token_secret=excluded.api_token_secret,tunnel_id=excluded.tunnel_id,tunnel_name=excluded.tunnel_name,dns=excluded.dns,updated=excluded.updated,access_session=excluded.access_session`, s.env, st.AccountID, st.APITokenSecret, st.TunnelID, st.TunnelName, dns, updated, st.AccessSession)
	if err != nil {
		return err
	}
	if created {
		raw, err := json.Marshal(createdTunnel{AccountID: st.AccountID, TunnelID: st.TunnelID, TunnelName: st.TunnelName})
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO metadata VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, s.createdTunnelName(), raw); err != nil {
			return err
		}
	}

	// A tunnel in use again is no longer one that was left behind.
	if _, err = tx.ExecContext(ctx, `DELETE FROM metadata WHERE name=?`, s.keptTunnelName()); err != nil {
		return err
	}
	return tx.Commit()
}

type createdTunnel struct {
	AccountID  string `json:"account_id"`
	TunnelID   string `json:"tunnel_id"`
	TunnelName string `json:"tunnel_name"`
}

func (s *Store) createdTunnelName() string { return "created_tunnel:" + s.env }

// TunnelCreated reports whether Kedgr recorded creating this exact tunnel for the environment.
func (s *Store) TunnelCreated(ctx context.Context, st IngressState) (bool, error) {
	var raw []byte
	if err := s.queryRow(ctx, `SELECT value FROM metadata WHERE name=?`, s.createdTunnelName()).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	var receipt createdTunnel
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return false, err
	}
	return receipt.AccountID == st.AccountID && receipt.TunnelID == st.TunnelID && receipt.TunnelName == st.TunnelName, nil
}

func (s *Store) keptTunnelName() string { return "kept_tunnel:" + s.env }

// KeptTunnel returns the tunnel that managed ingress left behind when it was removed, or sql.ErrNoRows when there is none.
// Only names and IDs are kept, never a token.
func (s *Store) KeptTunnel(ctx context.Context) (IngressState, error) {
	var raw []byte
	if err := s.queryRow(ctx, `SELECT value FROM metadata WHERE name=?`, s.keptTunnelName()).Scan(&raw); err != nil {
		return IngressState{}, err
	}
	var st IngressState
	if err := json.Unmarshal(raw, &st); err != nil || st.TunnelID == "" || st.AccountID == "" {
		return IngressState{}, errors.New("invalid kept tunnel")
	}
	return st, nil
}

// SetKeptTunnel remembers the tunnel of st, so a later run can still find it after the ingress state is cleared. It
// requires the environment lock to be held by opID.
func (s *Store) SetKeptTunnel(ctx context.Context, opID string, st IngressState) error {
	if st.AccountID == "" || st.APITokenSecret == "" || st.TunnelID == "" || st.TunnelName == "" {
		return errors.New("invalid tunnel")
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO metadata VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, s.keptTunnelName(), raw); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearKeptTunnel forgets the remembered tunnel. It is not an error when there is none. It requires the environment lock to
// be held by opID.
func (s *Store) ClearKeptTunnel(ctx context.Context, opID string) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM metadata WHERE name=?`, s.keptTunnelName()); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM metadata WHERE name=?`, s.createdTunnelName()); err != nil {
		return err
	}

	return tx.Commit()
}

// ClearIngress removes the environment's managed ingress configuration, every route in it and its remaining public
// Access intents. It refuses while an Access application, policy, protected intent or token revocation is outstanding:
// cleanup settles those first, and clearing them here would lose what a retry needs. It requires the environment lock to be held by opID.
func (s *Store) ClearIngress(ctx context.Context, opID string) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if err = accessOutstanding(ctx, tx, s.env); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM ingress_routes WHERE environment=?`, s.env); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM ingress_access_intents WHERE environment=?`, s.env); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM ingress WHERE environment=?`, s.env); err != nil {
		return err
	}
	return tx.Commit()
}

// RetainedData records one Docker volume kept on server when an app was removed without --volumes.
// External is true when a Compose file declared the volume external: true, so cleanup never deletes it.
type RetainedData struct {
	App      string `json:"app"`
	Volume   string `json:"volume"`
	Server   string `json:"server"`
	Kind     string `json:"kind"`
	Project  string `json:"project,omitempty"`
	External bool   `json:"external,omitempty"`
}

func scanRetainedRows(rows *sql.Rows) ([]RetainedData, error) {
	var out []RetainedData
	for rows.Next() {
		var r RetainedData
		var ext int
		if err := rows.Scan(&r.App, &r.Volume, &r.Server, &r.Kind, &r.Project, &ext); err != nil {
			return nil, err
		}
		r.External = ext != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// RetainedData returns the retained-data records for app, or for every app in the environment when app is empty,
// ordered by app, volume and server.
func (s *Store) RetainedData(ctx context.Context, app string) ([]RetainedData, error) {
	rows, err := s.query(ctx, `SELECT app,volume,server,kind,project,external FROM retained_data WHERE environment=? AND (?='' OR app=?) ORDER BY app,volume,server`, s.env, app, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRetainedRows(rows)
}

// RetainedDataByVolume returns every retained-data record in this environment for the Docker volume name, across all apps.
func (s *Store) RetainedDataByVolume(ctx context.Context, volume string) ([]RetainedData, error) {
	rows, err := s.query(ctx, `SELECT app,volume,server,kind,project,external FROM retained_data WHERE environment=? AND volume=? ORDER BY server,app`, s.env, volume)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRetainedRows(rows)
}

// RetainedDataByProject returns every retained-data record in this environment for the Compose project, across all apps.
func (s *Store) RetainedDataByProject(ctx context.Context, project string) ([]RetainedData, error) {
	rows, err := s.query(ctx, `SELECT app,volume,server,kind,project,external FROM retained_data WHERE environment=? AND kind='compose' AND project=? ORDER BY volume,server,app`, s.env, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRetainedRows(rows)
}

// ForgetApp removes an app's bindings, applied release and any retained-data records, and keeps its release history.
// Removing managed ingress uses it for the connector app. It requires the environment lock to be held by opID.
func (s *Store) ForgetApp(ctx context.Context, opID, app string) error {
	return s.forgetApp(ctx, opID, app, true, nil, nil)
}

// ForgetAppRetaining removes an app's bindings and applied release, deletes only the retained-data rows in clear, and
// records the rows in keep in the same transaction, leaving any other retained-data rows untouched.
// It requires the environment lock to be held by opID.
func (s *Store) ForgetAppRetaining(ctx context.Context, opID, app string, keep, clear []RetainedData) error {
	return s.forgetApp(ctx, opID, app, false, keep, clear)
}

// RenameRetainedServer moves the environment's retained-data rows from server from to server to. The caller decides that
// both name one machine. A volume that already has a row under to keeps that row as it is and loses the one under from,
// so it still has a record. The agent calls it at start, before it recovers or admits an operation, so
// it asks for no operation lock: one that an interrupted operation left must not stop it. Running it again changes
// nothing.
func (s *Store) RenameRetainedServer(ctx context.Context, from, to string) error {
	if from == "" || to == "" || from == to {
		return errors.New("invalid retained data")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM retained_data WHERE environment=? AND server=? AND volume IN (SELECT volume FROM retained_data WHERE environment=? AND server=?)`, s.env, from, s.env, to); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE retained_data SET server=? WHERE environment=? AND server=?`, to, s.env, from); err != nil {
		return err
	}
	return tx.Commit()
}

func validRetainedKeep(r RetainedData, app string) bool {
	if (r.App != "" && r.App != app) || r.Volume == "" || r.Server == "" {
		return false
	}
	return (r.Kind == "image" && r.Project == "" && !r.External) || (r.Kind == "compose" && r.Project != "")
}

func validRetainedClear(r RetainedData, app string) bool {
	if (r.App != "" && r.App != app) || r.Server == "" {
		return false
	}
	switch r.Kind {
	case "image":
		return r.Volume != "" && r.Project == ""
	case "compose":
		return r.Project != ""
	default:
		return false
	}
}

func (s *Store) forgetApp(ctx context.Context, opID, app string, clearAll bool, keep, clear []RetainedData) error {
	if app == "" {
		return errors.New("app required")
	}
	for _, r := range keep {
		if !validRetainedKeep(r, app) {
			return errors.New("invalid retained data")
		}
	}
	for _, r := range clear {
		if !validRetainedClear(r, app) {
			return errors.New("invalid retained data")
		}
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM applied WHERE environment=? AND app=?`, s.env, app); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM bindings WHERE environment=? AND app=?`, s.env, app); err != nil {
		return err
	}
	if clearAll {
		if _, err = tx.ExecContext(ctx, `DELETE FROM retained_data WHERE environment=? AND app=?`, s.env, app); err != nil {
			return err
		}
	} else {
		for _, r := range clear {
			if r.Kind == "compose" && r.Volume == "" {
				if _, err = tx.ExecContext(ctx, `DELETE FROM retained_data WHERE environment=? AND kind='compose' AND project=? AND server=? AND external=0`, s.env, r.Project, r.Server); err != nil {
					return err
				}
				continue
			}
			if _, err = tx.ExecContext(ctx, `DELETE FROM retained_data WHERE environment=? AND volume=? AND server=?`, s.env, r.Volume, r.Server); err != nil {
				return err
			}
		}
	}
	for _, r := range keep {
		if _, err = tx.ExecContext(ctx, `INSERT INTO retained_data(environment,volume,server,kind,app,project,external) VALUES(?,?,?,?,?,?,?) ON CONFLICT(environment,volume,server) DO UPDATE SET kind=excluded.kind, app=excluded.app, project=excluded.project, external=excluded.external`, s.env, r.Volume, r.Server, r.Kind, app, r.Project, boolInt(r.External)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// IngressRoutes returns the routes of app, or of every app when app is empty, ordered by hostname.
func (s *Store) IngressRoutes(ctx context.Context, app string) ([]IngressRoute, error) {
	rows, err := s.query(ctx, `SELECT hostname,app,role,service,zone_id,dns_record_id,route_created,dns_created,dns_prior_comment FROM ingress_routes WHERE environment=? AND (?='' OR app=?) ORDER BY hostname`, s.env, app, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IngressRoute
	for rows.Next() {
		var r IngressRoute
		var routeCreated, dnsCreated int
		if err = rows.Scan(&r.Hostname, &r.App, &r.Role, &r.Service, &r.ZoneID, &r.DNSRecordID, &routeCreated, &dnsCreated, &r.DNSPriorComment); err != nil {
			return nil, err
		}
		r.RouteCreated, r.DNSCreated = routeCreated != 0, dnsCreated != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetIngressRoute records a route, replacing the route for the same hostname.
// It requires the environment lock to be held by opID.
func (s *Store) SetIngressRoute(ctx context.Context, opID string, r IngressRoute) error {
	if r.Hostname == "" || r.App == "" || r.Role == "" || r.Service == "" {
		return errors.New("invalid ingress route")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ingress_routes(environment,hostname,app,role,service,zone_id,dns_record_id,route_created,dns_created,dns_prior_comment) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(environment,hostname) DO UPDATE SET app=excluded.app,role=excluded.role,service=excluded.service,zone_id=excluded.zone_id,dns_record_id=excluded.dns_record_id,route_created=excluded.route_created,dns_created=excluded.dns_created,dns_prior_comment=excluded.dns_prior_comment`, s.env, r.Hostname, r.App, r.Role, r.Service, r.ZoneID, r.DNSRecordID, boolInt(r.RouteCreated), boolInt(r.DNSCreated), r.DNSPriorComment)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ForgetIngressRoutes removes every route row of app. It is not an error when app has none. Removing an app uses it to
// leave no row behind once Cloudflare is done. It requires the environment lock to be held by opID.
func (s *Store) ForgetIngressRoutes(ctx context.Context, opID, app string) error {
	if app == "" {
		return errors.New("app required")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM ingress_routes WHERE environment=? AND app=?`, s.env, app); err != nil {
		return err
	}
	return tx.Commit()
}

// AppliedApps lists the apps that have an applied release, in name order.
func (s *Store) AppliedApps(ctx context.Context) ([]string, error) {
	rows, err := s.query(ctx, `SELECT app FROM applied WHERE environment=? ORDER BY app`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var app string
		if err = rows.Scan(&app); err != nil {
			return nil, err
		}
		out = append(out, app)
	}
	return out, rows.Err()
}

// DeleteIngressRoute removes the route for hostname. It returns sql.ErrNoRows when there is none.
// It requires the environment lock to be held by opID.
func (s *Store) DeleteIngressRoute(ctx context.Context, opID, hostname string) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = owned(ctx, tx, s.env, opID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM ingress_routes WHERE environment=? AND hostname=?`, s.env, hostname)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *Store) Protected(ctx context.Context) (bool, error) {
	var n int
	err := s.queryRow(ctx, `SELECT count(*) FROM protection WHERE environment=?`, s.env).Scan(&n)
	return n != 0, err
}
func (s *Store) Bindings(ctx context.Context, app string) ([]Binding, error) {
	rows, err := s.query(ctx, `SELECT app,role,name,service_id,unit FROM bindings WHERE environment=? AND (?='' OR app=?) ORDER BY app,role,unit`, s.env, app, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Binding
	for rows.Next() {
		var b Binding
		if err = rows.Scan(&b.App, &b.Role, &b.Name, &b.ServiceID, &b.Unit); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Releases returns all releases in this environment, oldest first.
func (s *Store) Releases(ctx context.Context) ([]Release, error) {
	out, err := s.History(ctx, "")
	slices.Reverse(out)
	return out, err
}

// DeployAttempted reports whether an operation to deploy app was admitted.
func (s *Store) DeployAttempted(ctx context.Context, app string) (bool, error) {
	var found bool
	err := s.queryRow(ctx, `SELECT EXISTS(SELECT 1 FROM operations WHERE environment=? AND kind='deploy' AND app=?)`, s.env, app).Scan(&found)
	return found, err
}
