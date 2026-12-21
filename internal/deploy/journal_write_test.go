package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/state"
)

func refuseFinishedReceipt(t *testing.T, dir, kind string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec(`CREATE TRIGGER refuse_finished BEFORE UPDATE OF phase ON intents WHEN NEW.phase = 'finished' AND OLD.kind = '` + kind + `' BEGIN SELECT RAISE(ABORT, 'fixture secret'); END`)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestComposeFailureReportsUnwrittenReceipt(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, upErr: errors.New("up failed")}
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	c, _ := composeControllerWithStore(t, runner, newComposeDocker(), s)
	refuseFinishedReceipt(t, dir, "compose")
	op := admitAndDrain(t, c, composeReq("receipt-failure", composeFileOne, composeApp(false)))
	if op.State != "failed" || op.Err != errComposeJournal.Text() {
		t.Fatalf("operation %s %q, want journal failure", op.State, op.Err)
	}
	steps, err := s.Intents(context.Background(), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if step.Ordinal == composeRunOrdinal && step.Phase == "issued" {
			return
		}
	}
	t.Fatalf("issued intent not retained: %+v", steps)
}

func TestRemoveFailureReportsUnwrittenReceipt(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne, downErr: errors.New("down failed")}
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	c, _ := composeControllerWithStore(t, runner, newComposeDocker(), s)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "receipt-failure", ActorID: "admin", Kind: "remove", App: "db", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	refuseFinishedReceipt(t, dir, composeDownKind)
	journal := 0
	err = c.removeProject(ctx, op.ID, c.agentSite("shop-test-db"), "shop-test-db", false, &journal)
	if err != errRemoveJournal {
		t.Errorf("removeProject = %v, want %v", err, errRemoveJournal)
	}
	steps, readErr := s.Intents(ctx, op.ID)
	if readErr != nil || len(steps) != 1 || steps[0].Phase != "issued" {
		t.Errorf("issued intent: %+v, %v", steps, readErr)
	}
	if err := c.Recover(ctx); err != nil {
		t.Fatalf("recover: %v", err)
	}
	stored, err := s.Operation(ctx, op.ID)
	if err != nil || stored.State != "interrupted" {
		t.Fatalf("recovered operation: %+v, %v", stored, err)
	}
}

func TestRecoveryKeepsRemovalWhenReceiptCannotBeWritten(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "recover-receipt", ActorID: "admin", Kind: "remove", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Ordinal: 1, Kind: removeServiceKind, Name: "gone", ServiceID: "id", Desired: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	db := refuseFinishedReceipt(t, dir, removeServiceKind)
	engine1 := &positiveEngine{}
	c := &Controller{Store: s, Engine: engine1, Hosts: hostOf(engine1), Environment: "test"}
	err = c.Recover(ctx)
	if err == nil {
		t.Error("recovery succeeded without its receipt")
	}
	active, readErr := s.Active(ctx)
	if readErr != nil || active.ID != op.ID || active.State != "running" {
		t.Errorf("active operation: %+v, %v", active, readErr)
	}
	if _, err = db.Exec(`DROP TRIGGER refuse_finished`); err != nil {
		t.Fatal(err)
	}
	if err = c.Recover(ctx); err != nil {
		t.Fatalf("retry recovery: %v", err)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.State != "interrupted" {
		t.Fatalf("operation: %+v, %v", got, err)
	}
}

func TestRestoreFailureReportsUnwrittenReceipt(t *testing.T) {
	r := &fakeRestorer{err: errors.New("restore failed")}
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	c := restoreControllerWithStore(r, s)
	refuseFinishedReceipt(t, dir, restoreKind)
	ctx := context.Background()
	started, _, err := admit(t, c, ctx, restoreAdmin, restoreRequest("receipt-failure"))
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	op, err := s.Operation(ctx, started.ID)
	if err != nil {
		t.Fatal(err)
	}
	if op.State != "failed" || op.Err != errRestoreJournal.Text() {
		t.Fatalf("operation %s %q, want journal failure", op.State, op.Err)
	}
	steps, err := s.Intents(ctx, op.ID)
	if err != nil || len(steps) != 1 || steps[0].Phase != "issued" {
		t.Fatalf("issued intent: %+v, %v", steps, err)
	}
}

func TestRestoreCommandFailureReportsUnwrittenReceipt(t *testing.T) {
	ctx := context.Background()
	r := &fakeRestorer{execErr: errors.New("command failed")}
	c, _ := execRestoreControllerWithStore(t, r, openDurableStore(t))
	release, err := c.Store.Applied(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: &release}); err != nil {
		t.Fatal(err)
	}
	c.Store = s
	refuseFinishedReceipt(t, dir, restoreKind)
	started, _, err := admit(t, c, ctx, restoreAdmin, execRestoreRequest("receipt-failure"))
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	op, err := s.Operation(ctx, started.ID)
	if err != nil {
		t.Fatal(err)
	}
	if op.State != "failed" || op.Err != errRestoreJournal.Text() {
		t.Fatalf("operation %s %q, want journal failure", op.State, op.Err)
	}
	steps, err := s.Intents(ctx, op.ID)
	if err != nil || len(steps) != 1 || steps[0].Phase != "issued" {
		t.Fatalf("issued intent: %+v, %v", steps, err)
	}
}

func TestCancelReportsAuditWriteFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "audit", ActorID: "admin", Kind: "remove", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, op.ID, state.Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err = db.Exec(`CREATE TRIGGER refuse_cancel_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'private-audit-detail'); END`); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	c := &Controller{Store: s, Log: slog.New(slog.NewJSONHandler(&output, nil))}
	plan, err := c.Cancel(ctx, Actor{ID: "admin", Name: "ops"}, op.ID, false)
	var refusal CancelRefused
	if !errors.As(err, &refusal) || string(refusal) != "a remove cannot be cancelled" || plan.Accepted {
		t.Fatalf("cancel: %+v, %v", plan, err)
	}
	if records := localLogs(t, &output, "audit record failed"); len(records) != 1 || strings.Contains(output.String(), "private-audit-detail") {
		t.Fatalf("want one fixed audit diagnostic without store details, got %s", output.String())
	}
}

func TestSuccessfulComposeDownReportsUnwrittenReceipt(t *testing.T) {
	ctx := context.Background()
	c, old, runner, _ := composeRemoveFixtureWithStore(t, false, openDurableStore(t))
	if err := c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	release, err := old.Applied(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := openStoreAt(t, dir)
	seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "admin", Kind: "deploy", App: "db", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: &release}); err != nil {
		t.Fatal(err)
	}
	c.Store = s
	refuseFinishedReceipt(t, dir, composeDownKind)
	req := Request{DeployRequest: api.DeployRequest{RequestID: "remove-receipt", Kind: "remove", App: "db"}}
	started, _, err := admit(t, c, ctx, Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	op, err := s.Operation(ctx, started.ID)
	if err != nil || op.State != "failed" || op.Err != errRemoveJournal.Text() {
		t.Fatalf("operation: %+v, %v", op, err)
	}
	if len(downRuns(runner)) != 1 {
		t.Fatalf("down calls: %v", downRuns(runner))
	}
	if _, err := os.Stat(c.composeDir("shop-test-db")); !os.IsNotExist(err) {
		t.Fatalf("project directory remains: %v", err)
	}
	steps, err := s.Intents(ctx, op.ID)
	if err != nil || len(steps) != 1 || steps[0].Phase != "issued" {
		t.Fatalf("issued intent: %+v, %v", steps, err)
	}
}
