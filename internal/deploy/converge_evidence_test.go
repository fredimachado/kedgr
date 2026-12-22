package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type convergeEvidenceFake struct {
	*diagFake
	statusMu  sync.Mutex
	statusFor func(image string) engine.UpdateStatus
}

func (f *convergeEvidenceFake) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	snap, err := f.diagFake.InspectService(ctx, name)
	if err != nil {
		return snap, err
	}
	f.statusMu.Lock()
	fn := f.statusFor
	f.statusMu.Unlock()
	if fn != nil {
		var s struct {
			TaskTemplate struct {
				ContainerSpec struct{ Image string }
			}
		}
		if json.Unmarshal(snap.Spec, &s) == nil {
			if st := fn(s.TaskTemplate.ContainerSpec.Image); st.State != "" || st.Message != "" {
				snap.UpdateStatus = st
			}
		}
	}
	return snap, nil
}

type failingSecretInventory struct{ err error }

func (f failingSecretInventory) Secrets(context.Context) ([]state.SecretInfo, error) {
	return nil, f.err
}

func (f failingSecretInventory) CloudflareSecret(context.Context, string) (state.SecretInfo, []byte, error) {
	return state.SecretInfo{}, nil, f.err
}

func (f failingSecretInventory) History(context.Context, string) ([]state.Release, error) {
	return nil, f.err
}

func (f failingSecretInventory) HistoricalTemplates(context.Context) ([]string, error) {
	return nil, f.err
}

func TestConvergePreservesRedactedRolloutEvidence(t *testing.T) {
	const (
		plainSecret   = "CanaryPlain-KZXW"
		escapedSecret = "CanEsc\tQZX-K\\x"
		quotedSecret  = `CanQ "RWY-J" \z`
		managerCanary = "ManagerStatusCanary-MNPQ"
		probeCanary   = "ProbeOnlyCanary-PRST"
		logCanary     = "LogOnlyCanary-VWXY"
	)

	jsonBytes, err := json.Marshal(escapedSecret)
	if err != nil {
		t.Fatal(err)
	}
	jsonEscaped := strings.Trim(string(jsonBytes), `"`)
	goQuoted := strconv.Quote(quotedSecret)

	// Keep the combined task text under maxSwarmErrorBytes (100) so an unredacted bypass leaks all three canaries.
	taskErrText := "mount " + plainSecret + " " + jsonEscaped + " " + goQuoted
	taskMsgText := "reject " + plainSecret + " " + jsonEscaped + " " + goQuoted
	managerStatusMsg := "paused " + managerCanary + " " + plainSecret + " " + jsonEscaped + " " + goQuoted

	secretForbidden := []string{
		plainSecret,
		escapedSecret,
		jsonEscaped,
		quotedSecret,
		goQuoted,
		"CanEsc",
		"QZX-K",
		"CanQ",
		"RWY-J",
		managerCanary,
	}
	publicForbidden := append(append([]string(nil), secretForbidden...), probeCanary, logCanary, "LATE_DB")

	seedSecrets := func(t *testing.T, s *state.Store) {
		t.Helper()
		ctx := context.Background()
		for name, val := range map[string]string{
			"CANARY_PLAIN":   plainSecret,
			"CANARY_ESCAPED": escapedSecret,
			"CANARY_QUOTED":  quotedSecret,
		} {
			if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: name}, []byte(val)); err != nil {
				t.Fatalf("PutSecret(%s): %v", name, err)
			}
		}
	}

	assertNoForbidden := func(t *testing.T, surface, content string, forbidden []string) {
		t.Helper()
		var leaked []string
		for _, tok := range forbidden {
			if strings.Contains(content, tok) {
				leaked = append(leaked, tok)
			}
		}
		if len(leaked) > 0 {
			t.Fatalf("%s leaked canaries %q: %q", surface, leaked, content)
		}
	}

	assertPublicSurfacesClean := func(t *testing.T, s *state.Store, obs *recordingObserver, logBuf *lockedBuffer, op state.Operation) {
		t.Helper()
		ctx := context.Background()

		assertNoForbidden(t, "op.Err", op.Err, publicForbidden)
		assertNoForbidden(t, "op.Reason", op.Reason, publicForbidden)
		assertNoForbidden(t, "op.Public.Category", op.Public.Category().Text(), publicForbidden)
		assertNoForbidden(t, "op.Public.Reason", op.Public.Reason().Text(), publicForbidden)

		cat, exp := OperationMessages(op)
		if cat != op.Err || exp != op.Reason {
			t.Fatalf("OperationMessages = (%q, %q), want (%q, %q)", cat, exp, op.Err, op.Reason)
		}
		assertNoForbidden(t, "projected category", cat, publicForbidden)
		assertNoForbidden(t, "projected explanation", exp, publicForbidden)

		hist, err := s.DeployHistory(ctx, "web")
		if err != nil {
			t.Fatalf("DeployHistory: %v", err)
		}
		for _, h := range hist {
			assertNoForbidden(t, "history.Err", h.Err, publicForbidden)
			assertNoForbidden(t, "history.Reason", h.Reason, publicForbidden)
			assertNoForbidden(t, "history.Public.Reason", h.Public.Reason().Text(), publicForbidden)
		}

		events, err := s.EventsAfter(ctx, op.ID, 0, 200)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		for _, ev := range events {
			assertNoForbidden(t, "operation event "+ev.Kind, string(ev.Data), publicForbidden)
		}

		obs.mu.Lock()
		ended := append([]OperationEvent(nil), obs.ended...)
		obs.mu.Unlock()
		for _, ev := range ended {
			assertNoForbidden(t, "observer event category", ev.Public.Category().Text(), publicForbidden)
			assertNoForbidden(t, "observer event reason", ev.Public.Reason().Text(), publicForbidden)
		}

		assertNoForbidden(t, "slog output", logBuf.String(), publicForbidden)
	}

	manifestFor := func() manifest.Manifest {
		return webManifest("30s", func(a *manifest.App) {
			a.Deploy.DrainTimeout = "15s"
		})
	}

	runExec := func(t *testing.T, runCtx context.Context, cancel context.CancelFunc, c *Controller, s *state.Store, req Request) state.Operation {
		t.Helper()
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{
			RequestID:     req.RequestID,
			ActorID:       "admin",
			Kind:          req.Kind,
			App:           req.App,
			PublicRequest: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatalf("admit %s: %v", req.RequestID, err)
		}
		execCtx := logctx.With(runCtx, c.OperationLogger(op))
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.execute(execCtx, op, Actor{ID: "admin", Admin: true}, req)
		}()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		<-done
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatalf("Operation(%s): %v", op.ID, err)
		}
		return got
	}

	digA := digestOfLetter("a")
	digB := digestOfLetter("b")

	t.Run("createRole paused with rejected task keeps redacted typed evidence over fallback", func(t *testing.T) {
		s := openStore(t)
		seedSecrets(t, s)

		synctest.Test(t, func(t *testing.T) {
			base := newDiagFake()
			base.tasksFor = func(generation, _ string) []engine.ServiceTask {
				return []engine.ServiceTask{{
					ID:           "t-rej",
					ContainerID:  "c-rej",
					State:        "rejected",
					DesiredState: "shutdown",
					Slot:         1,
					Err:          taskErrText,
					Labels:       map[string]string{"kedgr.operation": generation},
				}}
			}
			base.diagnose = map[string]engine.ContainerDiagnosis{
				"c-rej": {
					State:  "created",
					Health: "starting",
					Error:  "secret LATE_DB is not set",
					HealthLog: []engine.HealthProbe{{
						ExitCode: 0,
						Output:   "probe " + probeCanary + " " + plainSecret + " " + jsonEscaped,
					}},
				},
			}
			base.tails = map[string]string{
				"c-rej": "stderr " + logCanary + " " + plainSecret + " " + goQuoted + "\n",
			}
			eng := &convergeEvidenceFake{
				diagFake: base,
				statusFor: func(string) engine.UpdateStatus {
					return engine.UpdateStatus{State: "paused", Message: managerStatusMsg}
				},
			}
			var logBuf lockedBuffer
			obs := &recordingObserver{}
			c := &Controller{
				Store:       s,
				Engine:      eng,
				Hosts:       hostOf(eng),
				Environment: "test",
				Log:         slog.New(slog.NewJSONHandler(&logBuf, nil)),
				Observer:    obs,
				rolloutHold: zeroTestRolloutHold(),
			}

			runCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			op := runExec(t, runCtx, cancel, c, s, Request{DeployRequest: api.DeployRequest{
				RequestID: "converge-create-redacted",
				Kind:      "deploy",
				App:       "web",
				Version:   digA,
				Manifest:  manifestFor(),
			}})

			if op.State != "failed" {
				t.Fatalf("op.State = %q (err=%q reason=%q), want failed", op.State, op.Err, op.Reason)
			}
			if op.Public.Category().Code() != reason.RolloutFailedCleanedUp {
				t.Fatalf("category code = %q, want %q", op.Public.Category().Code(), reason.RolloutFailedCleanedUp)
			}
			if op.Public.Reason().Code() != reason.RolloutTaskRejected {
				t.Fatalf("reason code = %q (%q), want typed task evidence %q over fallback", op.Public.Reason().Code(), op.Reason, reason.RolloutTaskRejected)
			}
			assertPublicSurfacesClean(t, s, obs, &logBuf, op)

			if !strings.Contains(op.Reason, "[redacted]") {
				t.Fatalf("expected redacted task excerpt in op.Reason, got %q", op.Reason)
			}

			rawDiags, err := s.Diagnostics(context.Background(), op.ID)
			if err != nil {
				t.Fatalf("s.Diagnostics: %v", err)
			}
			if len(rawDiags) != 1 {
				t.Fatalf("stored diagnostics = %d, want 1", len(rawDiags))
			}
			assertNoForbidden(t, "stored diagnostic JSON", string(rawDiags[0]), secretForbidden)

			diags := storedDiagnostics(t, s, op.ID)
			if !strings.Contains(diags[0].Error, "[redacted]") {
				t.Fatalf("diagnostic Error = %q, want [redacted]", diags[0].Error)
			}
			if !strings.Contains(diags[0].Logs, "[redacted]") || !strings.Contains(diags[0].Logs, logCanary) {
				t.Fatalf("diagnostic Logs = %q, want [redacted] and retained non-secret log line", diags[0].Logs)
			}
			if len(diags[0].HealthLog) != 1 || !strings.Contains(diags[0].HealthLog[0].Output, "[redacted]") || !strings.Contains(diags[0].HealthLog[0].Output, probeCanary) {
				t.Fatalf("diagnostic HealthLog = %+v, want [redacted] and retained non-secret probe output", diags[0].HealthLog)
			}
		})
	})

	t.Run("updateRole paused with rejected message keeps redacted typed evidence over fallback and rolls back", func(t *testing.T) {
		s := openStore(t)
		seedSecrets(t, s)

		synctest.Test(t, func(t *testing.T) {
			base := newDiagFake()
			base.tasksFor = func(generation, image string) []engine.ServiceTask {
				if strings.HasSuffix(image, "@"+digB) {
					return []engine.ServiceTask{{
						ID:           "t-upd-rej",
						ContainerID:  "c-upd-rej",
						State:        "rejected",
						DesiredState: "shutdown",
						Slot:         1,
						Message:      taskMsgText,
						Labels:       map[string]string{"kedgr.operation": generation},
					}}
				}
				return []engine.ServiceTask{{
					ID:           "t-a",
					ContainerID:  "c-a",
					State:        "running",
					DesiredState: "running",
					Slot:         1,
					Image:        image,
					Labels:       map[string]string{"kedgr.operation": generation},
				}}
			}
			base.diagnose = map[string]engine.ContainerDiagnosis{
				"c-a": {State: "running", Running: true, Health: "healthy"},
				"c-upd-rej": {
					State:  "created",
					Health: "starting",
					Error:  "secret LATE_DB is not set",
					HealthLog: []engine.HealthProbe{{
						ExitCode: 0,
						Output:   "probe " + probeCanary + " " + plainSecret + " " + goQuoted,
					}},
				},
			}
			base.tails = map[string]string{
				"c-upd-rej": "stderr " + logCanary + " " + jsonEscaped + "\n",
			}
			eng := &convergeEvidenceFake{
				diagFake: base,
				statusFor: func(image string) engine.UpdateStatus {
					if strings.HasSuffix(image, "@"+digB) {
						return engine.UpdateStatus{State: "paused", Message: managerStatusMsg}
					}
					return engine.UpdateStatus{State: "completed"}
				},
			}
			var logBuf lockedBuffer
			obs := &recordingObserver{}
			c := &Controller{
				Store:       s,
				Engine:      eng,
				Hosts:       hostOf(eng),
				Environment: "test",
				Log:         slog.New(slog.NewJSONHandler(&logBuf, nil)),
				Observer:    obs,
				rolloutHold: zeroTestRolloutHold(),
			}

			seedCtx, seedCancel := context.WithTimeout(context.Background(), 2*time.Minute)
			seed := runExec(t, seedCtx, seedCancel, c, s, Request{DeployRequest: api.DeployRequest{
				RequestID: "converge-update-seed",
				Kind:      "deploy",
				App:       "web",
				Version:   digA,
				Manifest:  manifestFor(),
			}})
			if seed.State != "succeeded" {
				t.Fatalf("seed deploy A failed: state=%q err=%q reason=%q", seed.State, seed.Err, seed.Reason)
			}

			runCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			op := runExec(t, runCtx, cancel, c, s, Request{DeployRequest: api.DeployRequest{
				RequestID: "converge-update-redacted",
				Kind:      "deploy",
				App:       "web",
				Version:   digB,
				Manifest:  manifestFor(),
			}})

			if op.State != "rolled_back" {
				t.Fatalf("op.State = %q (err=%q reason=%q), want rolled_back", op.State, op.Err, op.Reason)
			}
			if op.Public.Category().Code() != reason.RolloutFailedCleanedUp {
				t.Fatalf("category code = %q, want %q", op.Public.Category().Code(), reason.RolloutFailedCleanedUp)
			}
			if op.Public.Reason().Code() != reason.RolloutTaskRejected {
				t.Fatalf("reason code = %q (%q), want typed task evidence %q over fallback", op.Public.Reason().Code(), op.Reason, reason.RolloutTaskRejected)
			}
			assertPublicSurfacesClean(t, s, obs, &logBuf, op)

			if !strings.Contains(op.Reason, "[redacted]") {
				t.Fatalf("expected redacted task message excerpt in op.Reason, got %q", op.Reason)
			}

			rawDiags, err := s.Diagnostics(context.Background(), op.ID)
			if err != nil {
				t.Fatalf("s.Diagnostics: %v", err)
			}
			if len(rawDiags) != 1 {
				t.Fatalf("stored diagnostics = %d, want 1", len(rawDiags))
			}
			assertNoForbidden(t, "stored diagnostic JSON", string(rawDiags[0]), secretForbidden)
		})
	})

	t.Run("failed inventory read produces no unsafe excerpt and drops unsafe diagnostic text", func(t *testing.T) {
		s := openStore(t)
		seedSecrets(t, s)

		synctest.Test(t, func(t *testing.T) {
			base := newDiagFake()
			base.tasksFor = func(generation, _ string) []engine.ServiceTask {
				return []engine.ServiceTask{{
					ID:           "t-inv",
					ContainerID:  "c-inv",
					State:        "rejected",
					DesiredState: "shutdown",
					Slot:         1,
					Err:          taskErrText,
					Message:      taskMsgText,
					Labels:       map[string]string{"kedgr.operation": generation},
				}}
			}
			base.diagnose = map[string]engine.ContainerDiagnosis{
				"c-inv": {
					State:  "created",
					Health: "starting",
					Error:  "secret LATE_DB is not set",
					HealthLog: []engine.HealthProbe{{
						ExitCode: 0,
						Output:   "probe " + probeCanary + " " + plainSecret,
					}},
				},
			}
			base.tails = map[string]string{
				"c-inv": "stderr " + logCanary + " " + plainSecret + "\n",
			}
			eng := &convergeEvidenceFake{
				diagFake: base,
				statusFor: func(string) engine.UpdateStatus {
					return engine.UpdateStatus{State: "paused", Message: managerStatusMsg}
				},
			}
			var logBuf lockedBuffer
			obs := &recordingObserver{}
			c := &Controller{
				Store:           s,
				Engine:          eng,
				Hosts:           hostOf(eng),
				Environment:     "test",
				Log:             slog.New(slog.NewJSONHandler(&logBuf, nil)),
				Observer:        obs,
				rolloutHold:     zeroTestRolloutHold(),
				secretInventory: failingSecretInventory{err: errors.New("secret inventory unavailable")},
			}

			runCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			op := runExec(t, runCtx, cancel, c, s, Request{DeployRequest: api.DeployRequest{
				RequestID: "converge-failed-inventory",
				Kind:      "deploy",
				App:       "web",
				Version:   digA,
				Manifest:  manifestFor(),
			}})

			if op.State != "failed" {
				t.Fatalf("op.State = %q (err=%q reason=%q), want failed", op.State, op.Err, op.Reason)
			}
			if op.Public.Category().Code() != reason.RolloutFailedCleanedUp {
				t.Fatalf("category code = %q, want %q", op.Public.Category().Code(), reason.RolloutFailedCleanedUp)
			}
			if op.Public.Reason().Code() != reason.RolloutTaskFailed || op.Reason != "role web: task failed" {
				t.Fatalf("failed inventory reason = (%q, %q), want (%q, %q) with no unsafe excerpt",
					op.Public.Reason().Code(), op.Reason, reason.RolloutTaskFailed, "role web: task failed")
			}

			assertPublicSurfacesClean(t, s, obs, &logBuf, op)

			rawDiags, err := s.Diagnostics(context.Background(), op.ID)
			if err != nil {
				t.Fatalf("s.Diagnostics: %v", err)
			}
			if len(rawDiags) != 1 {
				t.Fatalf("stored diagnostics = %d, want 1", len(rawDiags))
			}
			assertNoForbidden(t, "stored diagnostic JSON on failed inventory", string(rawDiags[0]), publicForbidden)

			diags := storedDiagnostics(t, s, op.ID)
			if diags[0].Logs != "" || diags[0].Error != errLogsUnavailable {
				t.Fatalf("failed inventory diagnostic = {Error:%q Logs:%q}, want {%q, \"\"}", diags[0].Error, diags[0].Logs, errLogsUnavailable)
			}
			if len(diags[0].HealthLog) != 1 || diags[0].HealthLog[0].Output != "" {
				t.Fatalf("failed inventory HealthLog = %+v, want empty probe output", diags[0].HealthLog)
			}
		})
	})

	t.Run("paused manager status without failing task uses safe fallback with no canary leak", func(t *testing.T) {
		s := openStore(t)
		seedSecrets(t, s)

		synctest.Test(t, func(t *testing.T) {
			base := newDiagFake()
			base.diagnose = map[string]engine.ContainerDiagnosis{
				"healthy-c": {State: "running", Running: true, Health: "healthy"},
			}
			eng := &convergeEvidenceFake{
				diagFake: base,
				statusFor: func(string) engine.UpdateStatus {
					return engine.UpdateStatus{State: "paused", Message: managerStatusMsg}
				},
			}
			var logBuf lockedBuffer
			obs := &recordingObserver{}
			c := &Controller{
				Store:       s,
				Engine:      eng,
				Hosts:       hostOf(eng),
				Environment: "test",
				Log:         slog.New(slog.NewJSONHandler(&logBuf, nil)),
				Observer:    obs,
				rolloutHold: zeroTestRolloutHold(),
			}

			runCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			op := runExec(t, runCtx, cancel, c, s, Request{DeployRequest: api.DeployRequest{
				RequestID: "converge-paused-fallback",
				Kind:      "deploy",
				App:       "web",
				Version:   digA,
				Manifest:  manifestFor(),
			}})

			if op.State != "failed" {
				t.Fatalf("op.State = %q (err=%q reason=%q), want failed", op.State, op.Err, op.Reason)
			}
			if op.Public.Category().Code() != reason.RolloutFailedCleanedUp {
				t.Fatalf("category code = %q, want %q", op.Public.Category().Code(), reason.RolloutFailedCleanedUp)
			}
			if op.Public.Reason().Code() != reason.RolloutUpdateIncomplete || op.Reason != "service update did not complete" {
				t.Fatalf("fallback reason = (%q, %q), want (%q, %q)",
					op.Public.Reason().Code(), op.Reason, reason.RolloutUpdateIncomplete, "service update did not complete")
			}

			assertPublicSurfacesClean(t, s, obs, &logBuf, op)

			rawDiags, err := s.Diagnostics(context.Background(), op.ID)
			if err != nil {
				t.Fatalf("s.Diagnostics: %v", err)
			}
			for _, raw := range rawDiags {
				assertNoForbidden(t, "stored diagnostic JSON on fallback", string(raw), publicForbidden)
			}
		})
	})
}
