package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type localLogRecord struct {
	line []byte
	attr map[string]any
}

func localLogs(t *testing.T, output *bytes.Buffer, message string) []localLogRecord {
	t.Helper()
	var records []localLogRecord
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var attrs map[string]any
		if err := json.Unmarshal(line, &attrs); err != nil {
			t.Fatal(err)
		}
		if attrs["msg"] == message {
			records = append(records, localLogRecord{line, attrs})
		}
	}
	return records
}

func assertLocalOperation(t *testing.T, record localLogRecord, op state.Operation, project, env, actor, state string) {
	t.Helper()
	want := map[string]string{"level": "INFO", "project": project, "environment": env, "actor": actor, "operation_id": op.ID, "operation_kind": op.Kind, "state": state}
	for key, value := range want {
		count := 1
		if key == "state" && value == "" {
			count = 0
		}
		actual, _ := record.attr[key].(string)
		if actual != value || bytes.Count(record.line, []byte(`"`+key+`":`)) != count {
			t.Errorf("%q record: want %d occurrence(s) of %s=%q, got %s", record.attr["msg"], count, key, value, record.line)
		}
	}
}

type loggingDeployEngine struct{ *boundFake }

func (e loggingDeployEngine) CreateService(ctx context.Context, spec json.RawMessage, auth *engine.RegistryAuth) (string, error) {
	logctx.From(ctx, nil).InfoContext(ctx, "worker fixture")
	return e.boundFake.CreateService(ctx, spec, auth)
}

func TestAdmittedOperationLogsCarryIdentity(t *testing.T) {
	s := openDurableStore(t)
	digest := "sha256:" + strings.Repeat("c", 64)
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil)).With("project", "proj", "environment", "prod")
	engine1 := tagResolver{engineAndHost: loggingDeployEngine{&boundFake{}}, digest: digest}
	c := &Controller{
		rolloutHold: zeroTestRolloutHold(), Engine: engine1, Hosts: hostOf(engine1),
		Store: s, Environment: "prod", Project: "proj", Log: logger,
	}
	ctx := t.Context()
	req := Request{DeployRequest: api.DeployRequest{RequestID: "local-log", App: "web", Version: "v1.4.2", Manifest: dockerManifest(nil)}}
	actor := Actor{ID: "id-ci", Name: "ci"}
	op, created, err := admit(t, c, ctx, actor, req)
	if err != nil || !created {
		t.Fatalf("admit: created %v, %v", created, err)
	}
	if err := c.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	stored, err := s.Operation(ctx, op.ID)
	if err != nil || stored.State != "succeeded" {
		t.Fatalf("stored operation: %+v, %v", stored, err)
	}
	replay, created, err := admit(t, c, ctx, actor, req)
	if err != nil || created || replay.ID != op.ID {
		t.Fatalf("replay: operation %s, created %v, %v", replay.ID, created, err)
	}
	history, err := s.History(ctx, req.App)
	if err != nil || len(history) != 1 {
		t.Errorf("deploy history: %+v, %v", history, err)
	}
	for _, tc := range []struct{ message, state string }{
		{"operation started", ""}, {"worker fixture", ""}, {"operation ended", stored.State},
	} {
		records := localLogs(t, &output, tc.message)
		if len(records) != 1 {
			t.Errorf("found %d %q records, want one", len(records), tc.message)
			continue
		}
		assertLocalOperation(t, records[0], stored, "proj", "prod", "ci", tc.state)
	}
}

// recordingObserver keeps every event it hears, in order.
type recordingObserver struct {
	mu       sync.Mutex
	started  []OperationEvent
	ended    []OperationEvent
	store    *state.Store
	stored   []state.Operation
	storeErr error
}

func (r *recordingObserver) OperationStarted(_ context.Context, e OperationEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started = append(r.started, e)
}

func (r *recordingObserver) OperationEnded(_ context.Context, e OperationEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ended = append(r.ended, e)
	if r.store != nil {
		op, err := r.store.Operation(context.Background(), e.OperationID)
		r.stored = append(r.stored, op)
		r.storeErr = err
	}
}

// waitEnded reads events after the worker or synchronous recovery has returned.
func (r *recordingObserver) waitEnded(t *testing.T, n int) []OperationEvent {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ended) < n {
		t.Fatalf("observer heard %d ends, want %d", len(r.ended), n)
	}
	return append([]OperationEvent(nil), r.ended...)
}

func (r *recordingObserver) starts() []OperationEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]OperationEvent(nil), r.started...)
}

func TestObserverHearsASuccessfulDeploy(t *testing.T) {
	s := openDurableStore(t)
	digest := "sha256:" + strings.Repeat("c", 64)
	obs := &recordingObserver{store: s}
	engine2 := tagResolver{engineAndHost: &boundFake{}, digest: digest}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine2, Hosts: hostOf(engine2), Store: s, Environment: "prod", Observer: obs}
	op, _, err := admit(t, c, context.Background(), Actor{ID: "id-ci", Name: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "ok", App: "web", Version: "v1.4.2", Manifest: dockerManifest(nil)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("state %s: %s", got.State, got.Err)
	}
	ends := obs.waitEnded(t, 1)
	if obs.storeErr != nil || len(obs.stored) != 1 || obs.stored[0].State != "succeeded" {
		t.Fatalf("state at end event: %+v, %v", obs.stored, obs.storeErr)
	}
	starts := obs.starts()
	if len(starts) != 1 || len(ends) != 1 {
		t.Fatalf("starts %d ends %d", len(starts), len(ends))
	}
	start, end := starts[0], ends[0]
	if start.OperationID != op.ID || start.State != "running" || start.Kind != "deploy" || start.App != "web" || start.Environment != "prod" || start.Actor != "ci" || start.Version != "v1.4.2" || !start.Ended.IsZero() || start.Started.IsZero() {
		t.Fatalf("start %+v", start)
	}
	if end.OperationID != op.ID || end.State != "succeeded" || end.Version != "v1.4.2" || end.Digest != digest || end.Actor != "ci" || !end.Public.IsZero() || end.Resumed {
		t.Fatalf("end %+v", end)
	}
	if !end.Started.Equal(start.Started) || end.Ended.Before(end.Started) || end.Manifest == nil || end.Manifest.Project != "proj" {
		t.Fatalf("end times or manifest: %+v", end)
	}
}

func TestObserverHearsADeployByDigestWithTheShortDigestAsItsVersion(t *testing.T) {
	s := openStore(t)
	digest := "sha256:" + strings.Repeat("d", 64)
	obs := &recordingObserver{}
	engine3 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine3, Hosts: hostOf(engine3), Store: s, Environment: "prod", Observer: obs}
	runBound(t, s, c, Request{DeployRequest: api.DeployRequest{RequestID: "by-digest", App: "web", Version: digest, Manifest: dockerManifest(nil)}})
	end := obs.waitEnded(t, 1)[0]
	if end.Version != "sha256:"+strings.Repeat("d", 12) || end.Digest != digest {
		t.Fatalf("end %+v", end)
	}
}

func TestObserverHearsAFailedDeployWithItsPublicReason(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openStore(t)
		obs := &recordingObserver{}
		m := webManifest("1m", withStartAttempts(1))
		f := newDiagFake()
		f.tasksFor = func(generation, _ string) []engine.ServiceTask { return failedTasks(generation, 1)[:1] }
		c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: f, Hosts: hostOf(f), Store: s, Environment: "prod", Observer: obs}
		op, _, err := admit(t, c, context.Background(), Actor{ID: "id-ci", Name: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "bad", App: "web", Version: "sha256:" + strings.Repeat("a", 64), Manifest: m}})
		if err != nil {
			t.Fatal(err)
		}
		got := waitOperation(t, c, op.ID)
		end := obs.waitEnded(t, 1)[0]
		if end.State != got.State || (end.State != "failed" && end.State != "rolled_back") {
			t.Fatalf("event state %s, operation %s", end.State, got.State)
		}
		if end.Public.IsZero() || end.Public != got.Public {
			t.Fatalf("event Public %+v, operation Public %+v", end.Public, got.Public)
		}
		if end.Public.Category().Code() != reason.RolloutFailedCleanedUp || end.Public.Reason().Code() != reason.RolloutTaskExited {
			t.Fatalf("event Public codes = (%s, %s)", end.Public.Category().Code(), end.Public.Reason().Code())
		}
		if end.Public.Reason().Text() != got.Reason || end.Public.Reason().Text() != "role web: task exited with code 1 (gave up after 1 failed starts)" || end.Public.Category().Text() != got.Err || end.Public.Category().Text() == "" {
			t.Fatalf("event reason %q err %q, operation reason %q err %q", end.Public.Reason().Text(), end.Public.Category().Text(), got.Reason, got.Err)
		}
		if end.Digest != "sha256:"+strings.Repeat("a", 64) {
			t.Fatalf("digest %q", end.Digest)
		}
	})
}

func TestObserverHearsARollbackWithTheVersionItReturnsTo(t *testing.T) {
	s := openStore(t)
	seedTaggedRelease(t, s, "older", "sha256:"+strings.Repeat("a", 64), "v1.0.1")
	seedTaggedRelease(t, s, "current", "sha256:"+strings.Repeat("b", 64), "v1.0.2", boundBinding("legacy-web", "old-id"))
	obs := &recordingObserver{}
	engine4 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine4, Hosts: hostOf(engine4), Store: s, Environment: "prod", Observer: obs}
	op := runBound(t, s, c, Request{DeployRequest: api.DeployRequest{RequestID: "rollback", App: "web", Kind: "rollback"}})
	if op.State != "succeeded" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
	end := obs.waitEnded(t, 1)[0]
	start := obs.starts()[0]
	if start.Kind != "rollback" || end.Kind != "rollback" || end.State != "succeeded" || end.Version != "v1.0.1" || end.Digest != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("start %+v end %+v", start, end)
	}
	if end.Manifest != nil {
		t.Fatalf("a rollback is judged by the environment's settings, not by the release it returns to: %+v", end.Manifest)
	}
}

func TestObserverHearsEveryKindOfOperation(t *testing.T) {
	s := openStore(t)
	obs := &recordingObserver{}
	engine5 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine5, Hosts: hostOf(engine5), Store: s, Environment: "prod", Observer: obs}
	// Nothing is deployed, so the restart ends as failed: its start and end are still told.
	op := runBound(t, s, c, Request{DeployRequest: api.DeployRequest{RequestID: "restart", App: "web", Kind: "restart", Manifest: dockerManifest(nil)}})
	ends := obs.waitEnded(t, 1)
	starts := obs.starts()
	if len(starts) != 1 || starts[0].Kind != "restart" || starts[0].OperationID != op.ID || starts[0].State != "running" {
		t.Fatalf("starts %+v", starts)
	}
	if ends[0].Kind != "restart" || ends[0].OperationID != op.ID || ends[0].State != op.State || ends[0].Manifest != nil {
		t.Fatalf("end %+v, operation %+v", ends[0], op)
	}
}

func TestObserverHearsAnOperationThatRecoveryInterrupted(t *testing.T) {
	s := openDurableStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "r", ActorID: "a", ActorName: "ci", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{"version":"v2"}`)})
	if err != nil {
		t.Fatal(err)
	}
	spec := json.RawMessage(`{"Name":"svc"}`)
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Kind: "create", Name: "svc", Desired: spec}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, 0, "observed", json.RawMessage(`{"id":"id","spec":{"Name":"svc"}}`)); err != nil {
		t.Fatal(err)
	}
	obs := &recordingObserver{}
	engine6 := &positiveEngine{spec: spec}
	c := &Controller{Engine: engine6, Hosts: hostOf(engine6), Store: s, Environment: "prod", Observer: obs}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	ends := obs.waitEnded(t, 1)
	e := ends[0]
	if len(ends) != 1 || e.OperationID != op.ID || e.State != "interrupted" || e.Actor != "ci" || e.Version != "v2" || e.Resumed || e.Manifest != nil || e.Public.IsZero() || e.Public.Category().Code() != reason.OperationInterruptedCleaned {
		t.Fatalf("ends %+v", ends)
	}
	if len(obs.starts()) != 0 {
		t.Fatal("recovery told the observer of a start: the process that admitted the operation did")
	}
}

// An operation that ends as recovery_required and is later decided by a person is told twice, and the second end says it
// resumes the first, so the alert channel stays quiet.
func TestObserverMarksTheLaterEndOfARecoveryRequiredOperation(t *testing.T) {
	s := openDurableStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "r", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Kind: "update", Name: "svc", ServiceID: "id", Before: json.RawMessage(`{"Name":"old"}`), Desired: json.RawMessage(`{"Name":"new"}`)}); err != nil {
		t.Fatal(err)
	}
	obs := &recordingObserver{}
	e := &positiveEngine{spec: json.RawMessage(`{"Name":"foreign"}`)}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil)).With("project", "proj", "environment", "prod")
	c := &Controller{Engine: e, Hosts: hostOf(e), Store: s, Environment: "prod", Observer: obs, Log: logger}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if first := obs.waitEnded(t, 1)[0]; first.State != "recovery_required" || first.Resumed {
		t.Fatalf("first end %+v", first)
	}
	const note = "private-resolution-detail"
	if _, err = c.ResolveRecovery(ctx, Actor{ID: "admin", Name: "admin", Admin: true}, op.ID, note, false); err != nil {
		t.Fatal(err)
	}
	ends := obs.waitEnded(t, 2)
	if ends[1].State != "failed" || !ends[1].Resumed || ends[1].OperationID != op.ID || ends[1].Public.Category().Code() != reason.RecoveryResolved || ends[1].Public.Category().Text() != "recovery resolved by admin" {
		t.Fatalf("second end %+v", ends[1])
	}
	records := localLogs(t, &output, "operation ended")
	if len(records) != 2 || strings.Contains(output.String(), note) {
		t.Fatalf("want two local ends and no resolution detail, got %q", output.String())
	}
	assertLocalOperation(t, records[0], op, "proj", "prod", "a", "recovery_required")
	assertLocalOperation(t, records[1], op, "proj", "prod", "a", "failed")
}

func TestRecoveryThatLaterFinishesARecoveryRequiredOperationIsMarkedResumed(t *testing.T) {
	s := openDurableStore(t)
	ctx := context.Background()
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "r", ActorID: "a", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	spec := json.RawMessage(`{"Name":"svc"}`)
	if err = s.RecordIntent(ctx, op.ID, state.Intent{Kind: "create", Name: "svc", Desired: spec}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkStep(ctx, op.ID, 0, "observed", json.RawMessage(`{"id":"id","spec":{"Name":"svc"}}`)); err != nil {
		t.Fatal(err)
	}
	// An earlier recovery attempt gave up.
	if err = s.Finish(ctx, op.ID, recoveryOutcome(reason.Fixed(reason.ServiceRecoveryRequired), state.Outcome{})); err != nil {
		t.Fatal(err)
	}
	obs := &recordingObserver{}
	engine7 := &positiveEngine{spec: spec}
	c := &Controller{Engine: engine7, Hosts: hostOf(engine7), Store: s, Environment: "prod", Observer: obs}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if e := obs.waitEnded(t, 1)[0]; e.State != "interrupted" || !e.Resumed {
		t.Fatalf("end %+v", e)
	}
}

func TestAnUnwrittenFinishIsNotReported(t *testing.T) {
	s := openStore(t)
	obs := &recordingObserver{}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	c := &Controller{Store: s, Observer: obs, Log: logger}
	// The operation does not hold the lock, so the store refuses the write.
	if err := c.finish(context.Background(), state.Operation{ID: "unknown"}, state.Outcome{State: "failed"}, target{}); err == nil {
		t.Fatal("finish of an unknown operation succeeded")
	}
	obs.mu.Lock()
	defer obs.mu.Unlock()
	if len(obs.ended) != 0 {
		t.Fatalf("observer heard %+v", obs.ended)
	}
	if records := localLogs(t, &output, "operation ended"); len(records) != 0 {
		t.Errorf("uncommitted operation logged an end: %s", output.String())
	}
}

func TestWorkerLogsUnwrittenFinish(t *testing.T) {
	s := openStore(t)
	obs := &recordingObserver{}
	var output bytes.Buffer
	c := &Controller{Store: s, Observer: obs, Log: slog.New(slog.NewJSONHandler(&output, nil))}
	op := state.Operation{ID: "unknown"}
	c.start(op.ID, c.OperationLogger(op), func(ctx context.Context) {
		c.execute(ctx, op, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "web"}})
	})
	if err := c.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if records := localLogs(t, &output, "operation finish write failed"); len(records) != 1 {
		t.Errorf("want one finish diagnostic, got %s", output.String())
	}
	obs.mu.Lock()
	defer obs.mu.Unlock()
	if len(obs.ended) != 0 {
		t.Errorf("observer heard %+v", obs.ended)
	}
}

func TestVersionParts(t *testing.T) {
	d := "sha256:" + strings.Repeat("e", 64)
	for _, tc := range []struct{ in, tag, digest string }{
		{"", "", ""},
		{"v1.4.2", "v1.4.2", ""},
		{d, "", d},
		{"example/web@" + d, "", d},
		{"example/web:v3", "v3", ""},
		{"example/web:v3@" + d, "v3", d},
	} {
		tag, digest := versionParts(tc.in)
		if tag != tc.tag || digest != tc.digest {
			t.Errorf("versionParts(%q) = %q, %q; want %q, %q", tc.in, tag, digest, tc.tag, tc.digest)
		}
	}
}

// Every terminal write of an operation goes through finish, which tells the observer. A behavioural test cannot see a write
// that skips it, so this one reads the package's sources.
func TestNoTerminalWriteBypassesFinish(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "Store.Finish(") && (f != "observer.go" || !strings.Contains(line, "c.Store.Finish(ctx, op.ID, o)")) {
				t.Errorf("%s:%d writes an operation's end without finish: %s", f, n+1, strings.TrimSpace(line))
			}
			if strings.Contains(line, "Store.ResolveRecovery(") && f != "resolve.go" {
				t.Errorf("%s:%d resolves recovery outside ResolveRecovery", f, n+1)
			}
		}
	}
}

func TestAutomaticRecoveryPreservesRetainedExplanationInObserver(t *testing.T) {
	const priorReason = "role web: task exited with code 1"
	for _, tc := range []struct {
		name   string
		legacy bool
	}{
		{"typed_resumed", false},
		{"legacy_resumed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := openStoreAt(t, dir)
			ctx := context.Background()
			op, _, err := s.Admit(ctx, state.Admission{
				RequestID:     "auto-" + tc.name,
				ActorID:       "a",
				ActorName:     "ci",
				Kind:          "deploy",
				App:           "web",
				PublicRequest: json.RawMessage(`{"version":"v2"}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			spec := json.RawMessage(`{"Name":"svc"}`)
			if err := s.RecordIntent(ctx, op.ID, state.Intent{Kind: "create", Name: "svc", Desired: spec}); err != nil {
				t.Fatal(err)
			}
			if err := s.MarkStep(ctx, op.ID, 0, "observed", json.RawMessage(`{"id":"id","spec":{"Name":"svc"}}`)); err != nil {
				t.Fatal(err)
			}
			// Existing diagnostics make captureInterrupted return zero, so Recover relies on the store retaining the prior explanation.
			if err := s.PutDiagnostics(ctx, op.ID, []json.RawMessage{json.RawMessage(`{"kind":"task","name":"svc","role":"web","state":"failed","exit_code":1,"captured":"2026-11-16T10:00:00Z"}`)}); err != nil {
				t.Fatal(err)
			}
			if tc.legacy {
				if err := s.Finish(ctx, op.ID, state.Outcome{State: "recovery_required"}); err != nil {
					t.Fatal(err)
				}
				db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.ExecContext(ctx, `UPDATE operations SET error=?, reason=?, reason_meta=NULL WHERE id=?`, "service recovery required", priorReason, op.ID); err != nil {
					db.Close()
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				out := recoveryOutcome(reason.Fixed(reason.ServiceRecoveryRequired), withEvidence(state.Outcome{}, reason.TaskExit("web", 1)))
				if err := s.Finish(ctx, op.ID, out); err != nil {
					t.Fatal(err)
				}
			}

			obs := &recordingObserver{}
			eng := &positiveEngine{spec: spec}
			c := &Controller{Engine: eng, Hosts: hostOf(eng), Store: s, Environment: "prod", Observer: obs}
			if err := c.Recover(ctx); err != nil {
				t.Fatalf("Recover: %v", err)
			}

			got, err := s.Operation(ctx, op.ID)
			if err != nil || got.State != "interrupted" || got.Err != "operation interrupted and cleaned up" || got.Reason != priorReason {
				t.Fatalf("stored operation = %+v, %v; want interrupted with reason %q", got, err, priorReason)
			}
			ends := obs.waitEnded(t, 1)
			e := ends[0]
			if e.State != "interrupted" || !e.Resumed {
				t.Fatalf("observer event = %+v, want interrupted with Resumed=true", e)
			}
			gotCat, gotExp := e.Messages()
			if gotCat != "operation interrupted and cleaned up" || gotExp != priorReason {
				t.Fatalf("observer Messages() = (%q, %q), want (%q, %q)", gotCat, gotExp, "operation interrupted and cleaned up", priorReason)
			}
			if tc.legacy {
				if !got.Public.IsZero() || !e.Public.IsZero() {
					t.Fatalf("legacy resumed row gained typed Public: store=%+v observer=%+v", got.Public, e.Public)
				}
			} else {
				if e.Public != got.Public || e.Public.Category().Code() != reason.OperationInterruptedCleaned || e.Public.Reason().Code() != reason.RolloutTaskExited {
					t.Fatalf("typed resumed observer Public = %+v, store Public = %+v", e.Public, got.Public)
				}
			}
		})
	}
}
