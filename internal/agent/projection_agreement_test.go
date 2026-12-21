package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

type captureObserver struct {
	mu   sync.Mutex
	ends []deploy.OperationEvent
	ch   chan deploy.OperationEvent
}

func newCaptureObserver() *captureObserver {
	return &captureObserver{ch: make(chan deploy.OperationEvent, 8)}
}

func (o *captureObserver) OperationStarted(context.Context, deploy.OperationEvent) {}

func (o *captureObserver) OperationEnded(_ context.Context, e deploy.OperationEvent) {
	o.mu.Lock()
	o.ends = append(o.ends, e)
	o.mu.Unlock()
	o.ch <- e
}

func openProjectionStore(t *testing.T) (*state.Store, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func readTerminalSSE(t *testing.T, h http.Handler, token, opID string) api.TerminalEvent {
	t.Helper()
	var term api.TerminalEvent
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		req := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/lab/operations/"+opID+"/events", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { defer close(done); h.ServeHTTP(w, req) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatalf("SSE stream did not finish for terminal operation %s", opID)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("SSE status %d: %s", w.Code, w.Body.String())
		}
		var payload string
		lines := strings.Split(w.Body.String(), "\n")
		for i := 0; i < len(lines)-1; i++ {
			if strings.TrimSpace(lines[i]) == "event: terminal" {
				payload = strings.TrimPrefix(strings.TrimSpace(lines[i+1]), "data: ")
				break
			}
		}
		if payload == "" {
			t.Fatalf("missing terminal SSE event in:\n%s", w.Body.String())
		}
		if err := json.Unmarshal([]byte(payload), &term); err != nil {
			t.Fatalf("decode terminal SSE %q: %v", payload, err)
		}
	})
	return term
}

func getJSON[T any](t *testing.T, h http.Handler, token, path string) T {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/lab"+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s -> %d: %s", path, w.Code, w.Body.String())
	}
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("GET %s decode %s: %v", path, w.Body.String(), err)
	}
	return out
}

func setLegacyColumns(t *testing.T, dir, opID, errText, reasonText string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE operations SET error=?, reason=?, reason_meta=NULL WHERE id=?`, errText, reasonText, opID); err != nil {
		t.Fatal(err)
	}
}

func TestOperationReasonProjectionAgreement(t *testing.T) {
	readTok := "bty.demo.lab." + strings.Repeat("a", 64)
	deployTok := "bty.demo.lab." + strings.Repeat("b", 64)
	id := scope.ID{Project: "demo", Environment: "lab"}
	cfg := Config{Project: "demo", Environment: "lab", Tokens: []Token{
		{Digest: Digest(readTok), Scope: "read"},
		{Digest: Digest(deployTok), Scope: "deploy"},
	}}

	t.Run("real failed deploy agrees across observer, alert, GET, SSE, history and diagnostics", func(t *testing.T) {
		s, _ := openProjectionStore(t)
		obs := newCaptureObserver()
		eng := gateEngine{}
		c := &deploy.Controller{Engine: eng, Hosts: hostOf(eng), Store: s, Project: "demo", Environment: "lab", Observer: obs}
		h := NewDeploymentHandler(cfg, nil, nil, c)

		replicas := 1
		m := manifest.Manifest{
			Project: "demo",
			Apps: map[string]manifest.App{
				"web": {
					Kind:  "image",
					Image: "ghcr.io/example/web",
					Env:   manifest.Env{Secret: []manifest.SecretVar{{Var: "DB_URL", Secret: "LATE_DB"}}},
					Roles: map[string]manifest.Role{"web": {Replicas: &replicas, Health: &manifest.Health{Test: []string{"CMD", "true"}}}},
				},
			},
		}
		op, _, err := c.Admit(t.Context(), deploy.Actor{ID: "ci", Name: "ci"}, deploy.Request{
			DeployRequest: api.DeployRequest{RequestID: "real-fail", App: "web", Version: "sha256:" + strings.Repeat("a", 64), Manifest: m},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.Drain(t.Context())
		endEv := <-obs.ch

		wantText := "secret LATE_DB is not set"
		stored, err := s.Operation(t.Context(), op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if endEv.Public.IsZero() || endEv.Public != stored.Public {
			t.Fatalf("observer Public = %+v, want %+v", endEv.Public, stored.Public)
		}

		gotOp := getJSON[api.Operation](t, h, readTok, "/operations/"+op.ID)
		term := readTerminalSSE(t, h, readTok, op.ID)
		hist := getJSON[[]api.HistoryEntry](t, h, readTok, "/history/web")
		diag := getJSON[api.Diagnostics](t, h, deployTok, "/operations/"+op.ID+"/diagnostics")
		alert := deployAlert(id, endEv)

		if gotOp.State != "failed" || gotOp.Error != wantText || gotOp.Reason != wantText {
			t.Fatalf("GET = %+v, want error/reason %q", gotOp, wantText)
		}
		if term.Status != "failed" || term.Operation.Error != wantText || term.Operation.Reason != wantText {
			t.Fatalf("SSE = %+v, want error/reason %q", term, wantText)
		}
		if len(hist) != 1 || hist[0].State != "failed" || hist[0].Reason != wantText {
			t.Fatalf("history = %+v, want reason %q", hist, wantText)
		}
		if diag.Reason != wantText {
			t.Fatalf("diagnostics reason = %q, want %q", diag.Reason, wantText)
		}
		if alert.Detail != wantText || !strings.Contains(alert.Text, ": "+wantText+"\n") {
			t.Fatalf("alert = %+v, want detail %q", alert, wantText)
		}
	})

	t.Run("all record shapes agree across projections", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			state       string
			public      reason.Record
			legacy      bool
			legacyErr   string
			legacyReas  string
			withRelease bool
			inHistory   bool
			wantErr     string
			wantReason  string
			wantAlert   string
		}{
			{
				name:       "typed failed private category",
				state:      "failed",
				public:     reason.RecordOf(reason.Fixed(reason.OperationOwnershipUnavailable), reason.Fixed(reason.DeployPlan)),
				inHistory:  true,
				wantErr:    "operation failed",
				wantReason: "deploy failed before the rollout: deployment plan",
				wantAlert:  "deploy failed before the rollout: deployment plan",
			},
			{
				name:       "legacy failed public error and reason",
				state:      "failed",
				legacy:     true,
				legacyErr:  "rollout failed and was cleaned up",
				legacyReas: "role web: task exited with code 1",
				inHistory:  true,
				wantErr:    "rollout failed and was cleaned up",
				wantReason: "role web: task exited with code 1",
			},
			{
				name:       "legacy failed private error and unsafe reason",
				state:      "failed",
				legacy:     true,
				legacyErr:  "private sqlite error",
				legacyReas: "bad\nline",
				inHistory:  true,
				wantErr:    "operation failed",
				wantReason: "operation failed",
			},
			{
				name:       "rolled back typed",
				state:      "rolled_back",
				public:     reason.RecordOf(reason.Fixed(reason.RolloutFailedCleanedUp), reason.TaskExit("web", 1)),
				inHistory:  true,
				wantErr:    "rollout failed and was cleaned up",
				wantReason: "role web: task exited with code 1",
				wantAlert:  "role web: task exited with code 1",
			},
			{
				name:       "interrupted with evidence",
				state:      "interrupted",
				public:     reason.RecordOf(reason.Fixed(reason.OperationInterruptedCleaned), reason.TaskExit("web", 1)),
				inHistory:  true,
				wantErr:    "operation interrupted and cleaned up",
				wantReason: "role web: task exited with code 1",
				wantAlert:  "role web: task exited with code 1",
			},
			{
				name:       "interrupted category only",
				state:      "interrupted",
				public:     reason.RecordOf(reason.Fixed(reason.ComposeDeployInterrupted), reason.Reason{}),
				inHistory:  true,
				wantErr:    "compose deploy interrupted",
				wantReason: "",
				wantAlert:  "compose deploy interrupted",
			},
			{
				name:       "recovery required with evidence",
				state:      "recovery_required",
				public:     reason.RecordOf(reason.Fixed(reason.ServiceRecoveryRequired), reason.TaskExit("web", 1)),
				inHistory:  false,
				wantErr:    "service recovery required",
				wantReason: "role web: task exited with code 1",
				wantAlert:  "role web: task exited with code 1",
			},
			{
				name:       "recovery required category only",
				state:      "recovery_required",
				public:     reason.RecordOf(reason.Fixed(reason.ServiceRecoveryRequired), reason.Reason{}),
				inHistory:  false,
				wantErr:    "service recovery required",
				wantReason: "",
				wantAlert:  "service recovery required",
			},
			{
				name:        "successful",
				state:       "succeeded",
				withRelease: true,
				inHistory:   true,
				wantErr:     "",
				wantReason:  "",
				wantAlert:   "v1.0.0",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, dir := openProjectionStore(t)
				h := NewDeploymentHandler(cfg, nil, nil, &deploy.Controller{Store: s})
				ctx := t.Context()

				op, _, err := s.Admit(ctx, state.Admission{
					RequestID:     "req-" + tc.name,
					ActorID:       "ci",
					ActorName:     "ci",
					Kind:          "deploy",
					App:           "web",
					PublicRequest: json.RawMessage(`{}`),
				})
				if err != nil {
					t.Fatal(err)
				}
				out := state.Outcome{State: tc.state, Public: tc.public}
				if tc.withRelease {
					out.Release = &state.Release{App: "web", Digest: "sha256:abc", Tag: "v1.0.0", Manifest: json.RawMessage(`{}`)}
				}
				if tc.state != "failed" {
					if err := s.PutDiagnostics(ctx, op.ID, []json.RawMessage{json.RawMessage(`{"kind":"task","name":"demo-web","role":"web","state":"failed","captured":"2026-11-16T10:00:00Z"}`)}); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.Finish(ctx, op.ID, out); err != nil {
					t.Fatalf("Finish: %v", err)
				}
				if tc.legacy {
					setLegacyColumns(t, dir, op.ID, tc.legacyErr, tc.legacyReas)
				}

				gotOp := getJSON[api.Operation](t, h, readTok, "/operations/"+op.ID)
				if gotOp.State != tc.state || gotOp.Error != tc.wantErr || gotOp.Reason != tc.wantReason {
					t.Fatalf("GET = {state:%q err:%q reason:%q}, want {%q %q %q}", gotOp.State, gotOp.Error, gotOp.Reason, tc.state, tc.wantErr, tc.wantReason)
				}

				term := readTerminalSSE(t, h, readTok, op.ID)
				if term.Status != tc.state || term.Operation.Error != tc.wantErr || term.Operation.Reason != tc.wantReason {
					t.Fatalf("SSE = {status:%q err:%q reason:%q}, want {%q %q %q}", term.Status, term.Operation.Error, term.Operation.Reason, tc.state, tc.wantErr, tc.wantReason)
				}

				diag := getJSON[api.Diagnostics](t, h, deployTok, "/operations/"+op.ID+"/diagnostics")
				if diag.Reason != tc.wantReason {
					t.Fatalf("diagnostics reason = %q, want %q", diag.Reason, tc.wantReason)
				}

				hist := getJSON[[]api.HistoryEntry](t, h, readTok, "/history/web")
				if tc.inHistory {
					if len(hist) != 1 || hist[0].Reason != tc.wantReason {
						t.Fatalf("history = %+v, want 1 entry with reason %q", hist, tc.wantReason)
					}
				} else if len(hist) != 0 {
					t.Fatalf("history = %+v, want empty for %s", hist, tc.state)
				}

				if !tc.legacy {
					start := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
					ev := deploy.OperationEvent{
						OperationID: op.ID, Environment: "lab", Kind: "deploy", App: "web", Actor: "ci", Version: "v1.0.0",
						State: tc.state, Public: tc.public, Started: start, Ended: start.Add(10 * time.Second),
					}
					alert := deployAlert(id, ev)
					if alert.Detail != tc.wantAlert {
						t.Fatalf("alert detail = %q, want %q", alert.Detail, tc.wantAlert)
					}
				}
			})
		}
	})

	t.Run("historyEntry projects typed Public instead of string fields", func(t *testing.T) {
		r := reason.ManifestVersionTooOld("2.0.0", "1.0.0")
		rec := reason.RecordOf(r, r)
		entry := historyEntry(state.HistoryOperation{
			OperationID: "op-typed-hist",
			Kind:        "deploy",
			App:         "web",
			State:       "failed",
			Err:         "stale private error",
			Reason:      "stale string reason",
			Public:      rec,
		})
		if entry.Reason != r.Text() {
			t.Fatalf("historyEntry Reason = %q, want %q", entry.Reason, r.Text())
		}
	})
}

func TestPublicReasonDoesNotDependOnLegacyVocabulary(t *testing.T) {
	r := reason.ManifestVersionTooOld("2.0.0", "1.0.0")
	if deploy.PublicMessage(r.Text()) {
		t.Fatalf("test fixture %q must be absent from legacy PublicMessage", r.Text())
	}
	if got := deploy.LegacyOperationError(r.Text()); got != "operation failed" {
		t.Fatalf("test fixture %q must be absent from LegacyOperationError, got %q", r.Text(), got)
	}

	readTok := "bty.demo.lab." + strings.Repeat("a", 64)
	deployTok := "bty.demo.lab." + strings.Repeat("b", 64)
	cfg := Config{Project: "demo", Environment: "lab", Tokens: []Token{
		{Digest: Digest(readTok), Scope: "read"},
		{Digest: Digest(deployTok), Scope: "deploy"},
	}}
	id := scope.ID{Project: "demo", Environment: "lab"}
	s, dir := openProjectionStore(t)
	h := NewDeploymentHandler(cfg, nil, nil, &deploy.Controller{Store: s})
	ctx := t.Context()

	// Typed record survives storage and every projection even though its text is outside the frozen legacy set.
	typedOp, _, err := s.Admit(ctx, state.Admission{RequestID: "typed-nonlegacy", ActorID: "ci", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	rec := reason.RecordOf(r, r)
	if err := s.Finish(ctx, typedOp.ID, state.Outcome{State: "failed", Public: rec}); err != nil {
		t.Fatal(err)
	}

	gotOp := getJSON[api.Operation](t, h, readTok, "/operations/"+typedOp.ID)
	if gotOp.Error != r.Text() || gotOp.Reason != r.Text() {
		t.Fatalf("GET typed non-legacy = {err:%q reason:%q}, want %q", gotOp.Error, gotOp.Reason, r.Text())
	}
	term := readTerminalSSE(t, h, readTok, typedOp.ID)
	if term.Operation.Error != r.Text() || term.Operation.Reason != r.Text() {
		t.Fatalf("SSE typed non-legacy = {err:%q reason:%q}, want %q", term.Operation.Error, term.Operation.Reason, r.Text())
	}
	diag := getJSON[api.Diagnostics](t, h, deployTok, "/operations/"+typedOp.ID+"/diagnostics")
	if diag.Reason != r.Text() {
		t.Fatalf("diagnostics typed non-legacy = %q, want %q", diag.Reason, r.Text())
	}
	hist := getJSON[[]api.HistoryEntry](t, h, readTok, "/history/web")
	if len(hist) != 1 || hist[0].Reason != r.Text() {
		t.Fatalf("history typed non-legacy = %+v, want %q", hist, r.Text())
	}
	start := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	alertFailed := deployAlert(id, deploy.OperationEvent{
		OperationID: typedOp.ID, Environment: "lab", Kind: "deploy", App: "web", Actor: "ci",
		State: "failed", Public: rec, Started: start, Ended: start.Add(5 * time.Second),
	})
	if alertFailed.Detail != r.Text() {
		t.Fatalf("alert failed non-legacy = %q, want %q", alertFailed.Detail, r.Text())
	}
	alertRec := deployAlert(id, deploy.OperationEvent{
		OperationID: typedOp.ID, Environment: "lab", Kind: "deploy", App: "web", Actor: "ci",
		State: "recovery_required", Public: reason.RecordOf(r, reason.Reason{}), Started: start, Ended: start.Add(5 * time.Second),
	})
	if alertRec.Detail != r.Text() {
		t.Fatalf("alert recovery non-legacy = %q, want %q", alertRec.Detail, r.Text())
	}

	// A plain error with the exact same text is refused by operationError.
	plain := httptest.NewRecorder()
	operationError(plain, errors.New(r.Text()))
	assertErrorResponse(t, plain, http.StatusBadRequest, "operation_failed", "operation unavailable or invalid")

	// A legacy row (NULL reason_meta) with the exact same error text and no reason is refused by the frozen legacy reader.
	legacyOp, _, err := s.Admit(ctx, state.Admission{RequestID: "legacy-nonlegacy", ActorID: "ci", Kind: "deploy", App: "other", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, legacyOp.ID, state.Outcome{State: "failed"}); err != nil {
		t.Fatal(err)
	}
	setLegacyColumns(t, dir, legacyOp.ID, r.Text(), "")

	gotLegacy := getJSON[api.Operation](t, h, readTok, "/operations/"+legacyOp.ID)
	if gotLegacy.Error != "operation failed" || gotLegacy.Reason != "operation failed" {
		t.Fatalf("GET legacy non-legacy = %+v, want operation failed", gotLegacy)
	}
	termLegacy := readTerminalSSE(t, h, readTok, legacyOp.ID)
	if termLegacy.Operation.Error != "operation failed" || termLegacy.Operation.Reason != "operation failed" {
		t.Fatalf("SSE legacy non-legacy = %+v, want operation failed", termLegacy)
	}
	diagLegacy := getJSON[api.Diagnostics](t, h, deployTok, "/operations/"+legacyOp.ID+"/diagnostics")
	if diagLegacy.Reason != "operation failed" {
		t.Fatalf("diagnostics legacy non-legacy = %q, want operation failed", diagLegacy.Reason)
	}
	histLegacy := getJSON[[]api.HistoryEntry](t, h, readTok, "/history/other")
	if len(histLegacy) != 1 || histLegacy[0].Reason != "operation failed" {
		t.Fatalf("history legacy non-legacy = %+v, want operation failed", histLegacy)
	}
}

func TestSharedSyncRefusalCategoriesMaskOnStoredOperation(t *testing.T) {
	readTok := "bty.demo.lab." + strings.Repeat("a", 64)
	deployTok := "bty.demo.lab." + strings.Repeat("b", 64)
	cfg := Config{Project: "demo", Environment: "lab", Tokens: []Token{
		{Digest: Digest(readTok), Scope: "read"},
		{Digest: Digest(deployTok), Scope: "deploy"},
	}}

	for _, tc := range []struct {
		name      string
		reqID     string
		cat       reason.Reason
		step      reason.Reason
		wantError string
		wantSync  string
	}{
		{
			name:      "registry credential unavailable masks as stored operation error",
			reqID:     "shared-reg-cred",
			cat:       reason.Fixed(reason.RegistryCredentialUnavailable),
			step:      reason.Fixed(reason.ComposeRegistry),
			wantError: "operation failed",
			wantSync:  "registry credential unavailable",
		},
		{
			name:      "run preflight failed masks as stored operation error",
			reqID:     "shared-run-preflight",
			cat:       reason.Fixed(reason.RunPreflightFailed),
			step:      reason.Fixed(reason.RunPrepare),
			wantError: "operation failed",
			wantSync:  "run preflight failed",
		},
		{
			name:      "exec target unavailable masks as stored operation error",
			reqID:     "shared-exec-target",
			cat:       reason.Fixed(reason.SessionTargetUnavailable),
			step:      reason.Fixed(reason.ExecTarget),
			wantError: "operation failed",
			wantSync:  "exec target unavailable",
		},
		{
			name:      "image inspection failed stays visible as stored operation error",
			reqID:     "visible-img-inspect",
			cat:       reason.Fixed(reason.ImageInspectionFailed),
			step:      reason.Fixed(reason.DeployImageInspect),
			wantError: "image inspection failed",
			wantSync:  "image inspection failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openProjectionStore(t)
			h := NewDeploymentHandler(cfg, nil, nil, &deploy.Controller{Store: s})
			ctx := t.Context()

			// Synchronous refusal keeps verbatim public wording.
			syncRec := httptest.NewRecorder()
			operationError(syncRec, tc.cat)
			assertErrorResponse(t, syncRec, http.StatusBadRequest, "operation_failed", tc.wantSync)

			op, _, err := s.Admit(ctx, state.Admission{
				RequestID:     tc.reqID,
				ActorID:       tokenID(sha256.Sum256([]byte(deployTok))),
				Kind:          "deploy",
				App:           "web",
				PublicRequest: json.RawMessage(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			rec := reason.RecordOf(tc.cat, tc.step)
			if err := s.Finish(ctx, op.ID, state.Outcome{State: "failed", Public: rec}); err != nil {
				t.Fatal(err)
			}

			gotOp := getJSON[api.Operation](t, h, readTok, "/operations/"+op.ID)
			if gotOp.Error != tc.wantError || gotOp.Reason != tc.step.Text() {
				t.Fatalf("GET /operations/%s = {error:%q reason:%q}, want {error:%q reason:%q}", op.ID, gotOp.Error, gotOp.Reason, tc.wantError, tc.step.Text())
			}

			gotReq := getJSON[api.Operation](t, h, deployTok, "/requests/"+tc.reqID)
			if gotReq.Error != tc.wantError || gotReq.Reason != tc.step.Text() {
				t.Fatalf("GET /requests/%s = {error:%q reason:%q}, want {error:%q reason:%q}", tc.reqID, gotReq.Error, gotReq.Reason, tc.wantError, tc.step.Text())
			}

			term := readTerminalSSE(t, h, readTok, op.ID)
			if term.Operation.Error != tc.wantError || term.Operation.Reason != tc.step.Text() {
				t.Fatalf("SSE terminal = {error:%q reason:%q}, want {error:%q reason:%q}", term.Operation.Error, term.Operation.Reason, tc.wantError, tc.step.Text())
			}
		})
	}
}
