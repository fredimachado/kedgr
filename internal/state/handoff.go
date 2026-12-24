package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"kedgr/internal/scope"
)

// HandoffPhase is where a move of the environment to another server stands on this copy. A missing row is no move.
//
//	source: none -park-> stopping -> parked -retire-> moved -accept completion, purge-> cleared
//	        stopping|parked -resume-> restoring -last app done-> none
//	target: installed parked -activate-> arrived; once every app is done it may park again as a source
type HandoffPhase string

// HandoffSide says whether this copy is the server the environment leaves or the one it arrives on.
type HandoffSide string

const (
	HandoffStopping  HandoffPhase = "stopping"
	HandoffParked    HandoffPhase = "parked"
	HandoffMoved     HandoffPhase = "moved"
	HandoffCleared   HandoffPhase = "cleared"
	HandoffRestoring HandoffPhase = "restoring"
	HandoffArrived   HandoffPhase = "arrived"

	HandoffSource HandoffSide = "source"
	HandoffTarget HandoffSide = "target"
)

// Volume statuses. A target imports a volume ("" -> importing -> done); a source marks each volume after the target's
// completion (purged, or foreign when the volume found is not the one recorded at park).
const (
	VolumeImporting = "importing"
	VolumeDone      = "done"
	VolumePurged    = "purged"
	VolumeForeign   = "foreign"
)

// HandoffVolumeLabel marks a volume a target's import created, with the move's attempt as its value. Only a volume that
// carries it with the current attempt is ever removed by a later import or a discard: a volume of that name the move did not
// create is never touched.
const HandoffVolumeLabel = "kedgr.handoff-attempt"

// Handoff is the environment's one handoff row.
type Handoff struct {
	Phase          HandoffPhase
	Side           HandoffSide
	Attempt        string    // 16 lowercase hex
	From, To       string    // canonical ADDRESS:PORT (api.ValidAgentAddr)
	Since          time.Time // this host's clock: park on the source, reset by ResumeHandoff and ActivateHandoff
	Receipt        []byte    // the source's fence seal, stored at retire
	Completion     []byte    // the target's completion seal: stored by SealCompletion on the target, AcceptCompletion on the source
	SnapshotSHA256 string    // on a target copy: the SHA-256 of the snapshot it was installed from

	// The plain facts of the stored completion, written with it when it was made or opened (amendment A8-14). Completed
	// compares them with the row; nothing reopens the stored bytes, which key rotation never touches.
	CompletionAttempt, CompletionFrom, CompletionTo string
}

// Completed reports whether h holds the target's completion of h's own attempt, from and to (amendments A8-4 and A8-14).
// A completion of another attempt counts as absent.
func (h Handoff) Completed() bool {
	return len(h.Completion) != 0 && h.CompletionAttempt == h.Attempt && h.CompletionFrom == h.From && h.CompletionTo == h.To
}

// Closed reports a phase in which no service worker runs and only the handoff routes and the park, handoff_pull and
// handoff_purge operations change the environment.
func (h Handoff) Closed() bool {
	switch h.Phase {
	case HandoffStopping, HandoffParked, HandoffMoved, HandoffCleared:
		return true
	}
	return false
}

type HandoffVolume struct {
	Name    string
	Labels  map[string]string // the source volume's labels, copied verbatim
	Created string            // the source volume's Docker CreatedAt, recorded at park
	Status  string            // target: "", "importing", "done"; source after completion: "", "purged", "foreign"
	Size    int64
	SHA256  string
}

type HandoffApp struct {
	Name     string
	Ordinal  int
	Release  int64
	Digest   string // the release digest (image digest, or Compose file digest)
	Compose  bool
	Image    string            // image apps: the release's repo@sha256 reference
	Pins     map[string]string // Compose service -> repo@sha256:<digest> that ran at park; a service with no container has none
	Stateful bool              // a Compose app whose recorded release manifest sets stateful
	Pulled   bool              // target: every image above is present locally
	Done     bool
	// Restarted marks an app done with an operation (admitted or reconciled) rather than confirmed as running.
	Restarted bool
	// Since is this host's clock: the handoff's since, or the app's last reset.
	Since time.Time
	// StartMark is the newest operation this host had admitted when the app's restart window opened: at park, resume,
	// activation or its last reset. Only an operation admitted after it is taken as the app's restart (review F2). It
	// follows admission order, so neither a clock copied from the source nor two writes in one millisecond can misplace it.
	StartMark int64
}

// HandoffExport is one copy the source streamed out for this attempt: kind "state" (Name "") or "volume".
type HandoffExport struct {
	Kind, Name, SHA256 string
	Size               int64
}

// FileToken is one of the source's agent.json tokens, carried so it works on the target.
type FileToken struct {
	Name, Digest, Scope string
	Agent               bool
}

// HandoffInventory is what a parked target holds, sealed for the source's retire.
type HandoffInventory struct {
	Attempt, From, To, Side, SnapshotSHA256 string
	Volumes                                 []HandoffExport
}

// HandoffSeal is the content of the fence receipt (Side "source") and of the completion (Side "target").
type HandoffSeal struct{ Attempt, From, To, Side string }

// ErrMoving refuses a change while the environment is stopped for a move, or has moved.
var ErrMoving = errors.New("the environment is being moved to another server")

// ErrArriving and ErrRestoring refuse an ordinary mutation while a handoff is unfinished but open: on a target that has not
// stored its completion, and on a source restoring after a stopped move. The texts are the API's fixed refusals.
var (
	ErrArriving  = errors.New("this environment is arriving from another server; finish it with kedgr migrate")
	ErrRestoring = errors.New("this environment is being restored after a move; finish it with kedgr migrate --abort")
)

// ErrEarlierMove refuses a new park of an arrived copy that holds no completion of its own attempt (amendment A8-13): the
// earlier source never got its proof. It is an ErrConflict with the fixed text the CLI shows.
var ErrEarlierMove error = conflictText("finish the earlier move first: run kedgr migrate again")

// conflictText is an ErrConflict with its own fixed text.
type conflictText string

func (e conflictText) Error() string        { return string(e) }
func (e conflictText) Is(target error) bool { return target == ErrConflict }

// gate is the one refusal of every ordinary write while a handoff holds the environment (amendments A6-6, A8-2 and A8-7):
// ErrMoving in a closed phase, ErrArriving on an arrived target with no completion of its attempt, ErrRestoring on a
// restoring source, and nil otherwise. ok is false when there is no row.
func (h Handoff) gate(ok bool) error {
	switch {
	case !ok:
		return nil
	case h.Closed():
		return ErrMoving
	case h.Phase == HandoffArrived && h.Side == HandoffTarget && !h.Completed():
		return ErrArriving
	case h.Phase == HandoffRestoring && h.Side == HandoffSource:
		return ErrRestoring
	}
	return nil
}

// admission is the gate for admitting an operation of kind. The move's own operations pass: park, handoff_pull and
// handoff_purge in any phase, and handoff_start (amendment A8-5) in any open one. Every other kind meets the gate.
func (h Handoff) admission(ok bool, kind string) error {
	switch kind {
	case "park", "handoff_pull", "handoff_purge":
		return nil
	case "handoff_start":
		if ok && h.Closed() {
			return ErrMoving
		}
		return nil
	}
	return h.gate(ok)
}

// handoffGate is the gate read inside a transaction. Every ordinary write calls it before it changes anything.
func handoffGate(ctx context.Context, q rowQuerier, env string) error {
	h, ok, err := handoffTx(ctx, q, env)
	if err != nil {
		return err
	}
	return h.gate(ok)
}

// AdmissionGate refuses an operation of kind as Admit would. A caller uses it to refuse at once, before checks that need
// Docker or a manifest; Admit checks again in its own transaction.
func (s *Store) AdmissionGate(ctx context.Context, kind string) error {
	h, ok, err := s.Handoff(ctx)
	if err != nil {
		return err
	}
	return h.admission(ok, kind)
}

// Gate refuses an ordinary write as the store's own writes do. A caller uses it to refuse at once; the write checks again
// in its own transaction.
func (s *Store) Gate(ctx context.Context) error {
	h, ok, err := s.Handoff(ctx)
	if err != nil {
		return err
	}
	return h.gate(ok)
}

// The record names the handoff proofs are sealed under, so one proof never opens as another.
const (
	handoffInventoryRecord = "handoff_inventory"
	handoffFenceRecord     = "handoff_fence"
	handoffCompleteRecord  = "handoff_complete"
)

// handoffTables are every table that belongs to a move, in the order a whole move is deleted.
var handoffTables = []string{"handoff_volumes", "handoff_apps", "handoff_file_tokens", "handoff_exports", "handoff"}

const handoffColumns = `phase,side,attempt,handoff_from,handoff_to,since,receipt,completion,snapshot_sha256,completion_attempt,completion_from,completion_to`

func scanHandoff(row interface{ Scan(...any) error }) (Handoff, bool, error) {
	var h Handoff
	var since int64
	err := row.Scan(&h.Phase, &h.Side, &h.Attempt, &h.From, &h.To, &since, &h.Receipt, &h.Completion, &h.SnapshotSHA256, &h.CompletionAttempt, &h.CompletionFrom, &h.CompletionTo)
	if errors.Is(err, sql.ErrNoRows) {
		return Handoff{}, false, nil
	}
	if err != nil {
		return Handoff{}, false, err
	}
	h.Since = time.UnixMilli(since).UTC()
	return h, true, nil
}

func handoffTx(ctx context.Context, q rowQuerier, env string) (Handoff, bool, error) {
	return scanHandoff(q.QueryRowContext(ctx, `SELECT `+handoffColumns+` FROM handoff WHERE environment=?`, env))
}

// Handoff returns the environment's handoff row, if any.
func (s *Store) Handoff(ctx context.Context) (Handoff, bool, error) {
	return scanHandoff(s.queryRow(ctx, `SELECT `+handoffColumns+` FROM handoff WHERE environment=?`, s.env))
}

// at reports whether h is in phase on side for attempt.
func (h Handoff) at(phase HandoffPhase, side HandoffSide, attempt string) bool {
	return h.Phase == phase && h.Side == side && h.Attempt == attempt
}

// in reports whether h is in one of phases on side for attempt.
func (h Handoff) in(side HandoffSide, attempt string, phases ...HandoffPhase) bool {
	return h.Side == side && h.Attempt == attempt && slices.Contains(phases, h.Phase)
}

// handoffStep runs change in one transaction with the row as it stands, then audits action for actor (when given) and
// commits. change returns false when the step was already done and nothing was written.
func (s *Store) handoffStep(ctx context.Context, actor Actor, action string, change func(tx *sql.Tx, h Handoff, ok bool) (bool, error)) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	h, ok, err := handoffTx(ctx, tx, s.env)
	if err != nil {
		return err
	}
	changed, err := change(tx, h, ok)
	if err != nil {
		return err
	}
	if changed && actor.ID != "" {
		if err = auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: action}, "succeeded"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func newAttempt() (string, error) {
	b := make([]byte, 8)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}

// BeginPark starts a move of the environment to the server at to. From no row, or from an arrived target copy that holds
// the completion of its own attempt (amendment A8-13), it records a new attempt on side source in phase stopping, with the
// file tokens and the app list, in one transaction. The new row holds no receipt and no completion (amendment A8-4). The app list must name every applied app at its applied release. A park of the same attempt that is
// stopping or parked, from and to the same servers, changes nothing and keeps the list recorded first, whatever it is given.
func (s *Store) BeginPark(ctx context.Context, actor Actor, from, to string, tokens []FileToken, apps []HandoffApp) (Handoff, error) {
	if actor.ID == "" || from == "" || to == "" {
		return Handoff{}, errors.New("actor, from and to required")
	}
	var parked Handoff
	err := s.handoffStep(ctx, actor, "handoff_park", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if ok && h.Side == HandoffSource && (h.Phase == HandoffStopping || h.Phase == HandoffParked) {
			// A retry names the move it retries by both addresses; any other is refused before the caller admits anything.
			if h.From != from || h.To != to {
				return false, ErrConflict
			}
			parked = h
			return false, nil
		}
		if ok {
			if !h.at(HandoffArrived, HandoffTarget, h.Attempt) {
				return false, ErrConflict
			}
			if !h.Completed() {
				return false, ErrEarlierMove
			}
		}
		if err := s.checkLockFree(ctx, tx); err != nil {
			return false, err
		}
		if err := matchApplied(ctx, tx, s.env, apps); err != nil {
			return false, err
		}
		// A move needs a snapshot, and giving it up journals the starts of the apps it stopped. Neither can be sealed for now.
		if _, err := s.settledKey(); err != nil {
			return false, err
		}
		attempt, err := newAttempt()
		if err != nil {
			return false, err
		}
		parked = Handoff{Phase: HandoffStopping, Side: HandoffSource, Attempt: attempt, From: from, To: to, Since: time.UnixMilli(now()).UTC()}
		for _, table := range handoffTables {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE environment=?`, s.env); err != nil {
				return false, err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO handoff(environment,`+handoffColumns+`) VALUES(?,?,?,?,?,?,?,NULL,NULL,'','','','')`,
			s.env, parked.Phase, parked.Side, parked.Attempt, parked.From, parked.To, parked.Since.UnixMilli()); err != nil {
			return false, err
		}
		for _, tok := range tokens {
			if _, err := tx.ExecContext(ctx, `INSERT INTO handoff_file_tokens(environment,name,digest,scope,agent) VALUES(?,?,?,?,?)`, s.env, tok.Name, tok.Digest, tok.Scope, boolInt(tok.Agent)); err != nil {
				return false, err
			}
		}
		for i, a := range apps {
			pins, err := json.Marshal(nonNil(a.Pins))
			if err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO handoff_apps(environment,app,ordinal,release_id,digest,compose,image,pins,stateful,since,start_mark) VALUES(?,?,?,?,?,?,?,?,?,?,(`+operationMark+`))`,
				s.env, a.Name, i, a.Release, a.Digest, boolInt(a.Compose), a.Image, pins, boolInt(a.Stateful), parked.Since.UnixMilli()); err != nil {
				return false, err
			}
		}
		return true, nil
	})
	if err != nil {
		return Handoff{}, err
	}
	return parked, nil
}

// conflictUnless is ErrConflict for a nil err: a refused precondition rather than a failed read.
func conflictUnless(err error) error {
	if err != nil {
		return nil
	}
	return ErrConflict
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// matchApplied refuses an app list that is not exactly the applied apps at their applied releases.
func matchApplied(ctx context.Context, tx *sql.Tx, env string, apps []HandoffApp) error {
	applied, err := appliedTx(ctx, tx, env)
	if err != nil {
		return err
	}
	if len(apps) != len(applied) {
		return ErrConflict
	}
	for _, a := range apps {
		if id, ok := applied[a.Name]; !ok || id != a.Release {
			return ErrConflict
		}
		delete(applied, a.Name)
	}
	return nil
}

// appliedTx is the applied release id of every app, read through tx.
func appliedTx(ctx context.Context, tx *sql.Tx, env string) (map[string]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT app, release_id FROM applied WHERE environment=?`, env)
	if err != nil {
		return nil, err
	}
	applied := map[string]int64{}
	for rows.Next() {
		var app string
		var id int64
		if err := rows.Scan(&app, &id); err != nil {
			rows.Close() //nolint:errcheck // The scan error determines the result; close releases the rows.
			return nil, err
		}
		applied[app] = id
	}
	return applied, errors.Join(rows.Err(), rows.Close())
}

func everyAppDone(ctx context.Context, q rowQuerier, env string) (bool, error) {
	var notDone int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM handoff_apps WHERE environment=? AND done=0`, env).Scan(&notDone)
	return notDone == 0, err
}

// FinishPark records the volumes the stopped environment leaves and moves stopping to parked. On a parked row of the same
// attempt it changes nothing.
func (s *Store) FinishPark(ctx context.Context, attempt string, vols []HandoffVolume) error {
	return s.handoffStep(ctx, Actor{}, "", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if ok && h.at(HandoffParked, HandoffSource, attempt) {
			return false, nil
		}
		if !ok || !h.at(HandoffStopping, HandoffSource, attempt) {
			return false, ErrConflict
		}
		for _, v := range vols {
			labels, err := json.Marshal(nonNil(v.Labels))
			if err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO handoff_volumes(environment,name,labels,created) VALUES(?,?,?,?)`, s.env, v.Name, labels, v.Created); err != nil {
				return false, err
			}
		}
		return true, setPhase(ctx, tx, s.env, HandoffParked)
	})
}

// setPhase moves the row to phase.
func setPhase(ctx context.Context, tx *sql.Tx, env string, phase HandoffPhase) error {
	_, err := tx.ExecContext(ctx, `UPDATE handoff SET phase=? WHERE environment=?`, phase, env)
	return err
}

// restartClock moves the row to phase and sets its since, and every app's, to this host's now.
func restartClock(ctx context.Context, tx *sql.Tx, env string, phase HandoffPhase) error {
	since := now()
	if _, err := tx.ExecContext(ctx, `UPDATE handoff_apps SET since=?, start_mark=(`+operationMark+`) WHERE environment=?`, since, env); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE handoff SET phase=?, since=? WHERE environment=?`, phase, since, env)
	return err
}

// operationMark is the newest operation admitted on this host: the largest rowid of the operations table.
const operationMark = `SELECT COALESCE(MAX(rowid), 0) FROM operations`

// deleteHandoff removes every handoff row of the environment.
func deleteHandoff(ctx context.Context, tx *sql.Tx, env string) error {
	for _, table := range handoffTables {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE environment=?`, env); err != nil {
			return err
		}
	}
	return nil
}

// ResumeHandoff gives up a move before the fence: a stopping or parked source with no lock held moves to restoring, with
// every recorded app to start again, and forgets its volumes and exports. With no recorded app the move is forgotten.
func (s *Store) ResumeHandoff(ctx context.Context, actor Actor, attempt string) error {
	return s.handoffStep(ctx, actor, "handoff_resume", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if ok && h.at(HandoffRestoring, HandoffSource, attempt) {
			return false, nil
		}
		if !ok || !h.in(HandoffSource, attempt, HandoffStopping, HandoffParked) {
			return false, ErrConflict
		}
		if err := s.checkLockFree(ctx, tx); err != nil {
			return false, err
		}
		var apps int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM handoff_apps WHERE environment=?`, s.env).Scan(&apps); err != nil {
			return false, err
		}
		if apps == 0 {
			return true, deleteHandoff(ctx, tx, s.env)
		}
		for _, q := range []string{
			`UPDATE handoff_apps SET done=0, pulled=0, restarted=0 WHERE environment=?`,
			`DELETE FROM handoff_volumes WHERE environment=?`,
			`DELETE FROM handoff_exports WHERE environment=?`,
		} {
			if _, err := tx.ExecContext(ctx, q, s.env); err != nil {
				return false, err
			}
		}
		return true, restartClock(ctx, tx, s.env, HandoffRestoring)
	})
}

// HandoffAppDone records that app started again on a restoring source or an arrived target, and whether an operation
// restarted it. An app already done is kept as it is. On the source, the last app ends the move and deletes every handoff
// row.
func (s *Store) HandoffAppDone(ctx context.Context, actor Actor, attempt, app string, restarted bool) error {
	return s.handoffStep(ctx, actor, "handoff_app_done:"+app, func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.in(HandoffSource, attempt, HandoffRestoring) && !h.in(HandoffTarget, attempt, HandoffArrived) {
			return false, ErrConflict
		}
		var done bool
		err := tx.QueryRowContext(ctx, `SELECT done FROM handoff_apps WHERE environment=? AND app=?`, s.env, app).Scan(&done)
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrConflict
		}
		if err != nil || done {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE handoff_apps SET done=1, restarted=? WHERE environment=? AND app=?`, boolInt(restarted), s.env, app); err != nil {
			return false, err
		}
		if h.Side == HandoffSource {
			if all, err := everyAppDone(ctx, tx, s.env); err != nil || !all {
				return true, err
			}
			return true, deleteHandoff(ctx, tx, s.env)
		}
		return true, nil
	})
}

// ResetAppDone takes back the done mark of an app on an arrived target whose workload the caller proved failing. The app's
// since moves to this host's now, and its start mark past every operation already admitted, so none of them is taken as
// its restart.
func (s *Store) ResetAppDone(ctx context.Context, actor Actor, attempt, app string) error {
	return s.handoffStep(ctx, actor, "handoff_app_reset:"+app, func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.at(HandoffArrived, HandoffTarget, attempt) || h.Completed() {
			return false, ErrConflict
		}
		return true, updateOne(ctx, tx, `UPDATE handoff_apps SET done=0, restarted=0, since=?, start_mark=(`+operationMark+`) WHERE environment=? AND app=? AND done=1`, now(), s.env, app)
	})
}

// MarkPulled records on a parked target that every image of app is present locally.
func (s *Store) MarkPulled(ctx context.Context, attempt, app string) error {
	return s.handoffStep(ctx, Actor{}, "", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.at(HandoffParked, HandoffTarget, attempt) {
			return false, ErrConflict
		}
		return true, updateOne(ctx, tx, `UPDATE handoff_apps SET pulled=1 WHERE environment=? AND app=?`, s.env, app)
	})
}

// updateOne runs an update that must change exactly one row; any other count is ErrConflict.
func updateOne(ctx context.Context, tx *sql.Tx, q string, args ...any) error {
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return ErrConflict
	}
	return nil
}

// RecordExport records on a parked source a copy it streamed out for this attempt: the state, or a recorded volume.
func (s *Store) RecordExport(ctx context.Context, attempt string, e HandoffExport) error {
	if e.SHA256 == "" || e.Size < 0 || (e.Kind != "state" && e.Kind != "volume") || (e.Kind == "state") != (e.Name == "") {
		return errors.New("invalid export")
	}
	return s.handoffStep(ctx, Actor{}, "", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.at(HandoffParked, HandoffSource, attempt) {
			return false, ErrConflict
		}
		if e.Kind == "volume" {
			if _, found, err := volumeStatus(ctx, tx, s.env, e.Name); err != nil || !found {
				return false, errors.Join(err, conflictUnless(err))
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO handoff_exports(environment,kind,name,sha256,size) VALUES(?,?,?,?,?)`, s.env, e.Kind, e.Name, e.SHA256, e.Size)
		return true, err
	})
}

func volumeStatus(ctx context.Context, q rowQuerier, env, name string) (string, bool, error) {
	var status string
	err := q.QueryRowContext(ctx, `SELECT status FROM handoff_volumes WHERE environment=? AND name=?`, env, name).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return status, err == nil, err
}

// Inventory seals what a parked target holds once every app is pulled and every volume imported. It writes nothing.
func (s *Store) Inventory(ctx context.Context) ([]byte, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	h, ok, err := handoffTx(ctx, tx, s.env)
	if err != nil {
		return nil, err
	}
	if !ok || h.Phase != HandoffParked || h.Side != HandoffTarget {
		return nil, ErrConflict
	}
	var notPulled int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM handoff_apps WHERE environment=? AND pulled=0`, s.env).Scan(&notPulled); err != nil {
		return nil, err
	}
	vols, err := handoffVolumes(ctx, tx, s.env)
	if err != nil {
		return nil, err
	}
	inv := HandoffInventory{Attempt: h.Attempt, From: h.From, To: h.To, Side: string(HandoffTarget), SnapshotSHA256: h.SnapshotSHA256, Volumes: []HandoffExport{}}
	for _, v := range vols {
		if v.Status != VolumeDone {
			return nil, ErrConflict
		}
		inv.Volumes = append(inv.Volumes, HandoffExport{Kind: "volume", Name: v.Name, SHA256: v.SHA256, Size: v.Size})
	}
	if notPulled != 0 {
		return nil, ErrConflict
	}
	return s.sealJSON(handoffInventoryRecord, inv)
}

func (s *Store) sealJSON(record string, v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return s.seal(record, b)
}

// openJSON opens a proof sealed under record into v. A proof that does not open, under this key, environment and record,
// is ErrConflict.
func (s *Store) openJSON(record string, sealed []byte, v any) error {
	b, err := s.open(record, sealed)
	if err != nil || json.Unmarshal(b, v) != nil {
		return ErrConflict
	}
	return nil
}

// RetireHandoff is the fence. A parked source opens the target's inventory and requires it to come from a target copy of
// this attempt, from and to, installed from a state this source exported, and holding exactly the recorded volumes, each
// with a SHA-256 this source exported for it. It then seals the receipt, stores it and moves to moved, after which the
// source never resumes. On a moved source of the same attempt it returns the stored receipt.
func (s *Store) RetireHandoff(ctx context.Context, actor Actor, attempt string, inventory []byte) ([]byte, error) {
	var receipt []byte
	err := s.handoffStep(ctx, actor, "handoff_retire", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if ok && h.at(HandoffMoved, HandoffSource, attempt) {
			receipt = h.Receipt
			return false, nil
		}
		if !ok || !h.at(HandoffParked, HandoffSource, attempt) {
			return false, ErrConflict
		}
		var inv HandoffInventory
		if err := s.openJSON(handoffInventoryRecord, inventory, &inv); err != nil {
			return false, err
		}
		if inv.Side != string(HandoffTarget) || inv.Attempt != h.Attempt || inv.From != h.From || inv.To != h.To {
			return false, ErrConflict
		}
		if err := s.matchExports(ctx, tx, inv); err != nil {
			return false, err
		}
		var err error
		receipt, err = s.sealJSON(handoffFenceRecord, HandoffSeal{Attempt: h.Attempt, From: h.From, To: h.To, Side: string(HandoffSource)})
		if err != nil {
			return false, err
		}
		// One statement stores the receipt and moves to moved: the table refuses a receipt in any other phase.
		_, err = tx.ExecContext(ctx, `UPDATE handoff SET receipt=?, phase=? WHERE environment=?`, receipt, HandoffMoved, s.env)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// matchExports refuses an inventory whose snapshot or volumes are not what this source exported for the attempt.
func (s *Store) matchExports(ctx context.Context, tx *sql.Tx, inv HandoffInventory) error {
	exported := func(kind, name, sum string) (bool, error) {
		var n int
		err := tx.QueryRowContext(ctx, `SELECT count(*) FROM handoff_exports WHERE environment=? AND kind=? AND name=? AND sha256=?`, s.env, kind, name, sum).Scan(&n)
		return n != 0, err
	}
	if ok, err := exported("state", "", inv.SnapshotSHA256); err != nil || !ok || inv.SnapshotSHA256 == "" {
		return errors.Join(err, conflictUnless(err))
	}
	vols, err := handoffVolumes(ctx, tx, s.env)
	if err != nil {
		return err
	}
	recorded := make([]string, 0, len(vols))
	for _, v := range vols {
		recorded = append(recorded, v.Name)
	}
	held := make([]string, 0, len(inv.Volumes))
	for _, v := range inv.Volumes {
		if v.Kind != "volume" {
			return ErrConflict
		}
		if ok, err := exported("volume", v.Name, v.SHA256); err != nil || !ok {
			return errors.Join(err, conflictUnless(err))
		}
		held = append(held, v.Name)
	}
	slices.Sort(held)
	if !slices.Equal(held, recorded) {
		return ErrConflict
	}
	return nil
}

// ActivateHandoff lets a parked target take over: every volume is imported and the receipt opens to a source seal of this
// row's attempt, from and to. It moves to arrived and sets since to this host's now, so a later operation is compared with
// this host's clock rather than the source's. On an arrived target of the same attempt it changes nothing.
func (s *Store) ActivateHandoff(ctx context.Context, actor Actor, attempt string, receipt []byte) error {
	return s.handoffStep(ctx, actor, "handoff_activate", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if ok && h.at(HandoffArrived, HandoffTarget, attempt) {
			return false, nil
		}
		if !ok || !h.at(HandoffParked, HandoffTarget, attempt) {
			return false, ErrConflict
		}
		var waiting int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM handoff_volumes WHERE environment=? AND status<>?`, s.env, VolumeDone).Scan(&waiting); err != nil {
			return false, err
		}
		if waiting != 0 {
			return false, ErrConflict
		}
		if err := s.checkSeal(handoffFenceRecord, receipt, h, HandoffSource); err != nil {
			return false, err
		}
		return true, restartClock(ctx, tx, s.env, HandoffArrived)
	})
}

// discardedCopyPrefix names what a move's install keeps beside state.db when it replaces a parked copy of an earlier attempt
// (SwapCopy): state.db.discarded-<earlier attempt>, and the .part a cut copy leaves.
const discardedCopyPrefix = "state.db.discarded-"

// nextCopyPrefix names a replacement upload that never swapped in: state.db.next-<attempt>, with its SQLite sidecars.
// A later attempt removes only its own next file, so leftovers from abandoned attempts stay until activation.
const nextCopyPrefix = "state.db.next-"

// RemoveDiscardedCopies removes, from the state directory, the discarded copies a move's install kept aside and the next-*
// uploads of abandoned attempts, then syncs the directory when it removed one. The caller runs it once this copy has taken
// over (ActivateHandoff): no recovery reads them, and an arrived target never swaps a leftover next file in (council PB-F4).
// One already gone counts as removed.
func (s *Store) RemoveDiscardedCopies() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	removed := false
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, discardedCopyPrefix) && !strings.HasPrefix(name, nextCopyPrefix) {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		removed = true
	}
	if !removed {
		return nil
	}
	return syncDir(s.dir)
}

// checkSeal opens sealed under record and requires it to be side's seal of h's attempt, from and to.
func (s *Store) checkSeal(record string, sealed []byte, h Handoff, side HandoffSide) error {
	var got HandoffSeal
	if err := s.openJSON(record, sealed, &got); err != nil {
		return err
	}
	if got != (HandoffSeal{Attempt: h.Attempt, From: h.From, To: h.To, Side: string(side)}) {
		return ErrConflict
	}
	return nil
}

// SealCompletion seals an arrived target's proof that it serves the environment and stores it, with its plain facts, in the
// row (amendments A6-6 and A8-14): from then on the target is complete, opens to ordinary mutations and refuses an app
// reset. The caller first proves, outside any transaction, that the workloads of the releases in applied are running. In
// one transaction, reading only through it (amendment A8-10), this rechecks the attempt, the phase, that every app is
// done and that applied is still the applied release of every app. A seal of this attempt already stored comes back
// unchanged, whatever applied is.
func (s *Store) SealCompletion(ctx context.Context, attempt string, applied map[string]int64) ([]byte, error) {
	var completion []byte
	err := s.handoffStep(ctx, Actor{}, "", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.at(HandoffArrived, HandoffTarget, attempt) {
			return false, ErrConflict
		}
		if h.Completed() {
			completion = h.Completion
			return false, nil
		}
		if done, err := everyAppDone(ctx, tx, s.env); err != nil || !done {
			return false, errors.Join(err, conflictUnless(err))
		}
		current, err := appliedTx(ctx, tx, s.env)
		if err != nil {
			return false, err
		}
		if !maps.Equal(current, applied) {
			return false, ErrConflict
		}
		completion, err = s.sealJSON(handoffCompleteRecord, HandoffSeal{Attempt: h.Attempt, From: h.From, To: h.To, Side: string(HandoffTarget)})
		if err != nil {
			return false, err
		}
		return true, storeCompletion(ctx, tx, s.env, h, completion)
	})
	if err != nil {
		return nil, err
	}
	return completion, nil
}

// AcceptCompletion stores on a moved or cleared source the target's completion of this attempt, from and to. Only then may
// the source's copy be destroyed. A completion already stored is kept. It is the one reader that opens a completion's bytes.
func (s *Store) AcceptCompletion(ctx context.Context, actor Actor, attempt string, completion []byte) error {
	return s.handoffStep(ctx, actor, "handoff_complete", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.in(HandoffSource, attempt, HandoffMoved, HandoffCleared) {
			return false, ErrConflict
		}
		if err := s.checkSeal(handoffCompleteRecord, completion, h, HandoffTarget); err != nil {
			return false, err
		}
		if h.Completed() {
			return false, nil
		}
		return true, storeCompletion(ctx, tx, s.env, h, completion)
	})
}

// storeCompletion stores completion, a target's seal of h's attempt, from and to, with those plain facts beside it.
func storeCompletion(ctx context.Context, tx *sql.Tx, env string, h Handoff, completion []byte) error {
	_, err := tx.ExecContext(ctx, `UPDATE handoff SET completion=?, completion_attempt=?, completion_from=?, completion_to=? WHERE environment=?`,
		completion, h.Attempt, h.From, h.To, env)
	return err
}

// MarkPurged records on a moved source, after the completion is stored, that a recorded volume was removed ("purged") or
// found to be another volume and kept ("foreign").
func (s *Store) MarkPurged(ctx context.Context, attempt, name, status string) error {
	if status != VolumePurged && status != VolumeForeign {
		return ErrConflict
	}
	return s.handoffStep(ctx, Actor{}, "", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.in(HandoffSource, attempt, HandoffMoved, HandoffCleared) || !h.Completed() {
			return false, ErrConflict
		}
		have, found, err := volumeStatus(ctx, tx, s.env, name)
		switch {
		case err != nil:
			return false, err
		case !found || (have != "" && have != status):
			return false, ErrConflict
		case have == status:
			return false, nil
		}
		_, err = tx.ExecContext(ctx, `UPDATE handoff_volumes SET status=? WHERE environment=? AND name=?`, status, s.env, name)
		return true, err
	})
}

// ClearHandoff moves a moved source whose completion is stored and whose every volume is purged or foreign to cleared.
func (s *Store) ClearHandoff(ctx context.Context, actor Actor, attempt string) error {
	return s.handoffStep(ctx, actor, "handoff_clear", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if ok && h.at(HandoffCleared, HandoffSource, attempt) {
			return false, nil
		}
		if !ok || !h.at(HandoffMoved, HandoffSource, attempt) || !h.Completed() {
			return false, ErrConflict
		}
		var left int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM handoff_volumes WHERE environment=? AND status NOT IN (?,?)`, s.env, VolumePurged, VolumeForeign).Scan(&left); err != nil {
			return false, err
		}
		if left != 0 {
			return false, ErrConflict
		}
		return true, setPhase(ctx, tx, s.env, HandoffCleared)
	})
}

// importStep changes a recorded volume of a parked target of attempt from one of from to the given values.
func (s *Store) importStep(ctx context.Context, attempt, name string, from []string, status string, size int64, sum string) error {
	return s.handoffStep(ctx, Actor{}, "", func(tx *sql.Tx, h Handoff, ok bool) (bool, error) {
		if !ok || !h.at(HandoffParked, HandoffTarget, attempt) {
			return false, ErrConflict
		}
		have, found, err := volumeStatus(ctx, tx, s.env, name)
		if err != nil {
			return false, err
		}
		if !found || !slices.Contains(from, have) {
			return false, ErrConflict
		}
		_, err = tx.ExecContext(ctx, `UPDATE handoff_volumes SET status=?, size=?, sha256=? WHERE environment=? AND name=?`, status, size, sum, s.env, name)
		return true, err
	})
}

// BeginImport claims a recorded volume for import on a parked target. The caller proved the volume absent.
func (s *Store) BeginImport(ctx context.Context, attempt, name string) error {
	return s.importStep(ctx, attempt, name, []string{""}, VolumeImporting, 0, "")
}

// FinishImport records a claimed volume as imported, with the size and SHA-256 of the stream it received.
func (s *Store) FinishImport(ctx context.Context, attempt, name string, size int64, sum string) error {
	if size < 0 || !hexSHA256.MatchString(sum) {
		return errors.New("invalid import")
	}
	return s.importStep(ctx, attempt, name, []string{VolumeImporting}, VolumeDone, size, sum)
}

// ResetImport forgets a claimed or imported volume. The caller proved the volume absent.
func (s *Store) ResetImport(ctx context.Context, attempt, name string) error {
	return s.importStep(ctx, attempt, name, []string{VolumeImporting, VolumeDone}, "", 0, "")
}

// HandoffVolumes lists the recorded volumes by name.
func (s *Store) HandoffVolumes(ctx context.Context) ([]HandoffVolume, error) {
	db, err := s.handle()
	if err != nil {
		return nil, err
	}
	vols, err := handoffVolumes(ctx, db, s.env)
	return vols, s.closed(err)
}

type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func handoffVolumes(ctx context.Context, q rowsQuerier, env string) ([]HandoffVolume, error) {
	rows, err := q.QueryContext(ctx, `SELECT name,labels,created,status,size,sha256 FROM handoff_volumes WHERE environment=? ORDER BY name`, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	vols := []HandoffVolume{}
	for rows.Next() {
		var v HandoffVolume
		var labels []byte
		if err := rows.Scan(&v.Name, &labels, &v.Created, &v.Status, &v.Size, &v.SHA256); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(labels, &v.Labels); err != nil {
			return nil, err
		}
		vols = append(vols, v)
	}
	return vols, rows.Err()
}

// HandoffApps lists the recorded apps in the order the park recorded them.
func (s *Store) HandoffApps(ctx context.Context) ([]HandoffApp, error) {
	rows, err := s.query(ctx, `SELECT app,ordinal,release_id,digest,compose,image,pins,stateful,pulled,done,restarted,since,start_mark FROM handoff_apps WHERE environment=? ORDER BY ordinal`, s.env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []HandoffApp{}
	for rows.Next() {
		var a HandoffApp
		var pins []byte
		var since int64
		if err := rows.Scan(&a.Name, &a.Ordinal, &a.Release, &a.Digest, &a.Compose, &a.Image, &pins, &a.Stateful, &a.Pulled, &a.Done, &a.Restarted, &since, &a.StartMark); err != nil {
			return nil, err
		}
		a.Since = time.UnixMilli(since).UTC()
		if err := json.Unmarshal(pins, &a.Pins); err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, s.closed(rows.Err())
}

// LatestOperation returns the newest operation of kind for app admitted after mark, an app's StartMark.
func (s *Store) LatestOperation(ctx context.Context, app, kind string, mark int64) (Operation, bool, error) {
	op, err := operationQuery(s.queryRow(ctx, `SELECT `+operationColumns+` FROM operations WHERE environment=? AND app=? AND kind=? AND rowid>? ORDER BY rowid DESC LIMIT 1`, s.env, app, kind, mark))
	if errors.Is(err, sql.ErrNoRows) {
		return Operation{}, false, nil
	}
	return op, err == nil, err
}

// HandoffProbe is what the agent's helper reads of a hosted state without its key.
type HandoffProbe struct {
	Handoff                          Handoff
	HasRow                           bool
	Importing, Done, Purged, Foreign int
	Tokens                           []FileToken
	KeyID                            string
}

// ErrStateExists is PublishCopy's refusal: the environment already has a state.db or one of its sidecars.
var ErrStateExists = errors.New("the environment already has a state.db")

// AdoptCopy runs on an uploaded snapshot before it is put in place. The file must hash to sha. In one transaction the
// parked source row of attempt becomes a target copy that records sha and holds no completion (amendment A8-4). The file is then checkpointed and closed, so it
// leaves no sidecar for the swap to carry.
func AdoptCopy(ctx context.Context, path string, id scope.ID, attempt, sha string) (err error) {
	if strings.ContainsAny(path, "?#") {
		return errors.New("ambiguous state path")
	}
	got, err := fileSHA256(path)
	if err != nil {
		return err
	}
	if got != sha {
		return fmt.Errorf("%w: the uploaded state does not match its SHA-256", ErrConflict)
	}
	// The SHA-256 covers only the main file: a sidecar beside it could feed in changes it does not cover (review F3).
	if err := noSidecars(path); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", stateDSN(path, "FULL"))
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	defer func() { err = errors.Join(err, db.Close(), noSidecars(path)) }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkOwner(ctx, tx, id.Project, id.Environment); err != nil {
		return err
	}
	h, ok, err := handoffTx(ctx, tx, id.Environment)
	if err != nil {
		return err
	}
	if !ok || !h.at(HandoffParked, HandoffSource, attempt) {
		return ErrConflict
	}
	// The uploaded file brings its own schema: one made before the handoff constraints can hold a completion on its parked
	// row, so the update drops any.
	if _, err := tx.ExecContext(ctx, `UPDATE handoff SET side=?, snapshot_sha256=?, completion=NULL, completion_attempt='', completion_from='', completion_to='' WHERE environment=?`,
		HandoffTarget, sha, id.Environment); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// noSidecars refuses a database at path that left a WAL, shared memory or rollback journal beside it.
func noSidecars(path string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return fmt.Errorf("state file has a %s file beside it", suffix)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
