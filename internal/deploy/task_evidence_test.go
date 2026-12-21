package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type staticDiagEngine struct {
	diag engine.ContainerDiagnosis
	logs string
}

func (e staticDiagEngine) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	return e.diag, nil
}
func (e staticDiagEngine) LogTail(context.Context, string, int, int) (string, bool, error) {
	return e.logs, false, nil
}

func TestEvidenceCannotPromoteDiagnosticText(t *testing.T) {
	t.Run("remoteDiagnosis hides every nonempty remote ContainerDiagnosis.Error including public refusal lookalikes", func(t *testing.T) {
		ctx := context.Background()
		for _, tc := range []struct {
			name string
			err  string
		}{
			{"unrecognised remote text", "open /etc/shadow: permission denied"},
			{"public refusal lookalike", "secret LATE_DB is not set"},
			{"compose refusal lookalike", "no running container for db/postgres"},
		} {
			rd := remoteDiagnosis{staticDiagEngine{diag: engine.ContainerDiagnosis{
				State:  "bogus-state",
				Health: "bogus-health",
				Error:  tc.err,
			}}}
			got, err := rd.DiagnoseContainer(ctx, "c1")
			if err != nil {
				t.Fatalf("%s: unexpected err %v", tc.name, err)
			}
			if got.State != "unknown" || got.Health != "unknown" || got.Error != errContainerHidden {
				t.Fatalf("%s: remoteDiagnosis = {State:%q Health:%q Error:%q}, want unknown/unknown/%q",
					tc.name, got.State, got.Health, got.Error, errContainerHidden)
			}
		}
	})

	t.Run("public reason never leaks printable password, quoted/escaped tokens, health output, logs, or raw Diagnostic.Error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const (
				plainSecret  = "PlainPass-9911"
				quotedSecret = `it's "quoted" \escaped $TOKEN`
				healthSecret = "HEALTH_PROBE_SECRET_441"
				logSecret    = "RAW_LOG_LINE_SECRET_772"
			)
			observed := make(chan struct{}, 1)
			f := newDiagFake()
			f.tasksFor = func(generation, _ string) []engine.ServiceTask {
				select {
				case observed <- struct{}{}:
				default:
				}
				return []engine.ServiceTask{{
					ID:           "t-rej",
					ContainerID:  "c-rej",
					State:        "rejected",
					DesiredState: "shutdown",
					Slot:         1,
					Err:          "cannot mount " + plainSecret + " and " + quotedSecret,
					Labels:       map[string]string{"kedgr.operation": generation},
				}}
			}
			f.diagnose = map[string]engine.ContainerDiagnosis{
				"c-rej": {
					State:  "created",
					Health: "starting",
					Error:  "secret LATE_DB is not set",
					HealthLog: []engine.HealthProbe{{
						ExitCode: 0,
						Output:   "probe saw " + healthSecret,
					}},
				},
			}
			f.tails = map[string]string{
				"c-rej": "stderr " + logSecret + " and " + plainSecret + "\n",
			}

			c, s := diagController(t, f)
			ctx := context.Background()
			if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "P1"}, []byte(plainSecret)); err != nil {
				t.Fatal(err)
			}
			if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "P2"}, []byte(quotedSecret)); err != nil {
				t.Fatal(err)
			}

			op := deployWebAfterTasks(t, c, "ev-leak", "a", webManifest("200ms", nil), observed)
			if op.State != "failed" {
				t.Fatalf("op state = %q, want failed", op.State)
			}
			for _, forbidden := range []string{plainSecret, quotedSecret, healthSecret, logSecret, "LATE_DB"} {
				if strings.Contains(op.Reason, forbidden) {
					t.Fatalf("public reason leaked %q: %q", forbidden, op.Reason)
				}
			}
			if !strings.Contains(op.Reason, "[redacted]") {
				t.Fatalf("expected redacted task excerpt in public reason, got %q", op.Reason)
			}

			// Sealed diagnostics keep redacted logs and health output separately from the public reason.
			diags := storedDiagnostics(t, s, op.ID)
			if len(diags) != 1 {
				t.Fatalf("expected 1 sealed diagnostic, got %d", len(diags))
			}
			if strings.Contains(diags[0].Logs, plainSecret) || !strings.Contains(diags[0].Logs, logSecret) {
				t.Fatalf("sealed logs = %q, want redacted secret and retained log line", diags[0].Logs)
			}
			if len(diags[0].HealthLog) != 1 || !strings.Contains(diags[0].HealthLog[0].Output, healthSecret) {
				t.Fatalf("sealed health log = %+v", diags[0].HealthLog)
			}
		})
	})

	t.Run("failureReason never promotes raw Diagnostic.Error into public reason", func(t *testing.T) {
		for _, rawErr := range []string{
			"PlainPass-9911",
			"secret LATE_DB is not set",
			"open /var/run/docker.sock: permission denied",
		} {
			d := []Diagnostic{{Kind: "task", Role: "web", State: "rejected", Error: rawErr}}
			got := failureReason(d, reason.Fixed(reason.RolloutFailed))
			if strings.Contains(got.Text(), rawErr) || got.Text() != "role web: task failed" || got.Code() != reason.RolloutTaskFailed {
				t.Fatalf("failureReason promoted raw Diagnostic.Error %q into %q (%q)", rawErr, got.Text(), got.Code())
			}
		}
	})

	t.Run("failureReason never decides one-off timeout from Diagnostic.Error text", func(t *testing.T) {
		d := []Diagnostic{{Kind: "oneoff", Name: "pre_hook", Index: 1, ExitCode: exitCode(2), Error: errTimedOut + " reading logs"}}
		got := failureReason(d, reason.Fixed(reason.RolloutFailed))
		if got.Code() != reason.OneOffExited || got.Text() != "pre-deploy command 1 exited with code 2" {
			t.Fatalf("failureReason classified Diagnostic.Error as timeout: got (%q, %q), want (%q, %q)",
				got.Code(), got.Text(), reason.OneOffExited, "pre-deploy command 1 exited with code 2")
		}
	})
}

func TestTypedEvidenceRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		s := openStoreAt(t, dir)
		observed := make(chan struct{}, 1)
		f := newDiagFake()
		f.tasksFor = func(generation, _ string) []engine.ServiceTask {
			select {
			case observed <- struct{}{}:
			default:
			}
			return []engine.ServiceTask{{
				ID:           "t-rt",
				ContainerID:  "c-rt",
				State:        "rejected",
				DesiredState: "shutdown",
				Slot:         1,
				Err:          "no suitable node for placement",
				Labels:       map[string]string{"kedgr.operation": generation},
			}}
		}
		f.diagnose = map[string]engine.ContainerDiagnosis{"c-rt": {State: "created"}}
		obs := &recordingObserver{}
		c, _ := diagControllerWithStore(f, s)
		c.Observer = obs

		op := deployWebAfterTasks(t, c, "rt-evidence", "a", webManifest("200ms", func(a *manifest.App) {
			withStartAttempts(1)(a)
		}), observed)
		ended := obs.waitEnded(t, 1)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}

		// Reopen the durable store and verify operation lookup, history, terminal event, diagnostics and raw metadata.
		reopened, err := state.Open(dir, filepath.Join(dir, "key"), "test")
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		ctx := context.Background()

		gotOp, err := reopened.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		wantReason := "role web: task failed: no suitable node for placement (gave up after 1 failed starts)"
		if gotOp.State != "failed" || gotOp.Err != "rollout failed and was cleaned up" || gotOp.Reason != wantReason {
			t.Fatalf("reopened op = state:%q err:%q reason:%q, want failed / rollout failed and was cleaned up / %q",
				gotOp.State, gotOp.Err, gotOp.Reason, wantReason)
		}
		if gotOp.Public.Category().Code() != reason.RolloutFailedCleanedUp || gotOp.Public.Reason().Code() != reason.RolloutTaskRejected || gotOp.Public.Reason().Advice() != "" {
			t.Fatalf("reopened op.Public = (%q, %q, advice=%q), want (%q, %q, \"\")",
				gotOp.Public.Category().Code(), gotOp.Public.Reason().Code(), gotOp.Public.Reason().Advice(),
				reason.RolloutFailedCleanedUp, reason.RolloutTaskRejected)
		}

		hist, err := reopened.DeployHistory(ctx, "web")
		if err != nil || len(hist) != 1 {
			t.Fatalf("DeployHistory = %+v, %v", hist, err)
		}
		if hist[0].Err != gotOp.Err || hist[0].Reason != wantReason || hist[0].Public != gotOp.Public {
			t.Fatalf("history mismatch: %+v vs %+v", hist[0], gotOp)
		}

		if len(ended) != 1 || ended[0].State != "failed" || ended[0].Err != gotOp.Err || ended[0].Reason != wantReason {
			t.Fatalf("terminal event = %+v, want failed / %q / %q", ended, gotOp.Err, wantReason)
		}

		diags := storedDiagnostics(t, reopened, op.ID)
		if len(diags) != 1 || diags[0].Role != "web" || !strings.Contains(diags[0].Error, "no suitable node for placement") {
			t.Fatalf("reopened diagnostics = %+v", diags)
		}

		// Raw SQLite reason_meta holds only codes (no excerpt text or role operand).
		db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var rawMeta []byte
		if err := db.QueryRowContext(ctx, `SELECT reason_meta FROM operations WHERE id=?`, op.ID).Scan(&rawMeta); err != nil {
			t.Fatal(err)
		}
		if len(rawMeta) == 0 {
			t.Fatal("reason_meta was NULL, want encoded typed metadata")
		}
		metaStr := string(rawMeta)
		for _, forbidden := range []string{"no suitable node", "web", "failed starts"} {
			if strings.Contains(metaStr, forbidden) {
				t.Fatalf("reason_meta leaked excerpt/operand %q: %s", forbidden, metaStr)
			}
		}
		var decoded map[string]any
		if err := json.Unmarshal(rawMeta, &decoded); err != nil {
			t.Fatalf("reason_meta invalid JSON: %v", err)
		}
		if decoded["category_code"] != string(reason.RolloutFailedCleanedUp) || decoded["reason_code"] != string(reason.RolloutTaskRejected) {
			t.Fatalf("reason_meta codes = %+v", decoded)
		}
	})
}

func TestTypedEvidenceKeepsExistingSummaries(t *testing.T) {
	t.Run("task evidence summaries cover every branch and precedence", func(t *testing.T) {
		c, _ := diagController(t, newDiagFake())
		ctx := context.Background()
		excerpt := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: "no suitable node"})
		longExcerpt := c.captureTaskExcerpt(ctx, engine.ServiceTask{State: "rejected", Err: strings.Repeat("x", 150)})
		if len(longExcerpt.Text()) != 100 {
			t.Fatalf("captureTaskExcerpt length = %d, want 100", len(longExcerpt.Text()))
		}
		for _, tc := range []struct {
			name     string
			items    []rolloutDiagnostic
			fallback reason.Reason
			wantCode reason.Code
			wantText string
		}{
			{
				name:     "empty falls back",
				fallback: reason.Fixed(reason.RolloutFailed),
				wantCode: reason.RolloutFailed,
				wantText: "rollout failed",
			},
			{
				name:     "OOM beats health and exit",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "failed", OOMKilled: true, ExitCode: exitCode(137), Health: "unhealthy", HealthLog: []engine.HealthProbe{{ExitCode: 2}}}}},
				wantCode: reason.RolloutTaskOOM,
				wantText: "role web: task was killed: out of memory",
			},
			{
				name:     "unhealthy with last check exit",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(137), Health: "unhealthy", HealthLog: []engine.HealthProbe{{ExitCode: 7}}}}},
				wantCode: reason.RolloutTaskUnhealthy,
				wantText: "role web: container never became healthy (last check: exit 7)",
			},
			{
				name:     "unhealthy without health log or exit",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "running", Health: "unhealthy"}}},
				wantCode: reason.RolloutTaskUnhealthy,
				wantText: "role web: container never became healthy",
			},
			{
				name:     "exit code 0 distinct from missing exit",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "complete", ExitCode: exitCode(0)}}},
				wantCode: reason.RolloutTaskExited,
				wantText: "role web: task exited with code 0",
			},
			{
				name: "exit code 2 with retry count",
				items: []rolloutDiagnostic{
					{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(2)}},
					{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(2)}},
				},
				wantCode: reason.RolloutTaskExited,
				wantText: "role web: task exited with code 2 (2 failed tasks)",
			},
			{
				name:     "exit code with gave up after",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(1), GaveUpAfter: 3}}},
				wantCode: reason.RolloutTaskExited,
				wantText: "role web: task exited with code 1 (gave up after 3 failed starts)",
			},
			{
				name:     "rejected with reviewed excerpt",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "rejected"}, excerpt: excerpt}},
				wantCode: reason.RolloutTaskRejected,
				wantText: "role web: task failed: no suitable node",
			},
			{
				name:     "rejected with 100-byte excerpt truncation boundary",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "rejected"}, excerpt: longExcerpt}},
				wantCode: reason.RolloutTaskRejected,
				wantText: "role web: task failed: " + strings.Repeat("x", 100),
			},
			{
				name:     "rejected without excerpt falls back to fixed task failed",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "rejected", Error: "unreviewed error"}}},
				wantCode: reason.RolloutTaskFailed,
				wantText: "role web: task failed",
			},
			{
				name:     "non-failed task hits deadline",
				items:    []rolloutDiagnostic{{Diagnostic: Diagnostic{Kind: "task", Role: "web", TaskID: "t1", State: "starting"}}},
				wantCode: reason.RolloutTaskDeadline,
				wantText: "role web: deploy deadline exceeded before the task was healthy",
			},
			{
				name: "multi-role combined evidence",
				items: []rolloutDiagnostic{
					{Diagnostic: Diagnostic{Kind: "task", Role: "web", State: "failed", ExitCode: exitCode(2)}},
					{Diagnostic: Diagnostic{Kind: "task", Role: "worker", State: "failed", OOMKilled: true}},
				},
				wantCode: reason.RolloutCombinedEvidence,
				wantText: "role web: task exited with code 2; role worker: task was killed: out of memory",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := summarizeEvidence(tc.items, tc.fallback)
				if got.Code() != tc.wantCode || got.Text() != tc.wantText {
					t.Fatalf("got (%q, %q), want (%q, %q)", got.Code(), got.Text(), tc.wantCode, tc.wantText)
				}
			})
		}
	})

	t.Run("oneOffReason covers every outcome, kind, and retry suffix", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			diag     Diagnostic
			timedOut bool
			wantCode reason.Code
			wantText string
		}{
			{"OOM pre_hook", Diagnostic{Kind: "oneoff", Name: "pre_hook", Index: 2, OOMKilled: true}, false, reason.OneOffKilled, "pre-deploy command 2 was killed: out of memory"},
			{"timeout post_hook with retries", Diagnostic{Kind: "oneoff", Name: "post_hook", Index: 1, Attempts: 2}, true, reason.OneOffTimedOut, "post-deploy command 1 timed out (after 2 attempts)"},
			{"exit migration_apply", Diagnostic{Kind: "oneoff", Name: "migration_apply", ExitCode: exitCode(3), Attempts: 3}, false, reason.OneOffExited, "migration apply exited with code 3 (after 3 attempts)"},
			{"exit migration_revert", Diagnostic{Kind: "oneoff", Name: "migration_revert", ExitCode: exitCode(1)}, false, reason.OneOffExited, "migration revert exited with code 1"},
			{"exit schema_before", Diagnostic{Kind: "oneoff", Name: "schema_before", ExitCode: exitCode(4)}, false, reason.OneOffExited, "schema version command exited with code 4"},
			{"uncertain outcome", Diagnostic{Kind: "oneoff", Name: "pre_hook", Index: 1}, false, reason.OneOffOutcomeUncertain, "pre-deploy command 1 outcome uncertain"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := oneOffReason(tc.diag, tc.timedOut)
				if got.Code() != tc.wantCode || got.Text() != tc.wantText {
					t.Fatalf("got (%q, %q), want (%q, %q)", got.Code(), got.Text(), tc.wantCode, tc.wantText)
				}
			})
		}
	})

	t.Run("addStoppedFirst covers every stop-first branch and 300-byte truncation", func(t *testing.T) {
		stopFirst := manifest.App{
			Roles: map[string]manifest.Role{
				"web":    {Volumes: []string{"data:/data"}},
				"worker": {Volumes: []string{"jobs:/jobs"}},
				"cron":   {},
			},
		}
		base := reason.TaskExit("web", 1)

		// Created-only stop-first role and start-first update role are not named.
		unchanged := addStoppedFirst(base, stopFirst, []roleWork{
			{intent: state.Intent{Kind: "create", Role: "web"}},
			{intent: state.Intent{Kind: "update", Role: "cron"}},
		})
		if unchanged != base {
			t.Fatalf("unchanged = %q, want %q", unchanged.Text(), base.Text())
		}

		// Updated stop-first roles are deduplicated and ordered.
		both := addStoppedFirst(base, stopFirst, []roleWork{
			{intent: state.Intent{Kind: "update", Role: "web"}},
			{intent: state.Intent{Kind: "update", Role: "web"}},
			{intent: state.Intent{Kind: "update", Role: "worker"}},
		})
		wantBoth := "role web: task exited with code 1; role web was stopped first, so it was down until the previous version came back; role worker was stopped first, so it was down until the previous version came back"
		if both.Code() != reason.RolloutStoppedFirst || both.Text() != wantBoth {
			t.Fatalf("both = (%q, %q), want (%q, %q)", both.Code(), both.Text(), reason.RolloutStoppedFirst, wantBoth)
		}

		// Long combined reason exceeds 300 bytes before stop-first, proving JoinEvidence's 300-byte cut
		// and WithStoppedFirst's suffix preservation independently.
		roles := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india"}
		var many []rolloutDiagnostic
		var fullParts []string
		for _, role := range roles {
			many = append(many, rolloutDiagnostic{Diagnostic: Diagnostic{Kind: "task", Role: role, State: "failed", ExitCode: exitCode(1)}})
			fullParts = append(fullParts, "role "+role+": task exited with code 1")
		}
		fullJoined := strings.Join(fullParts, "; ")
		if len(fullJoined) <= reason.MaxExplanationBytes {
			t.Fatalf("fixture joined length = %d, want > %d", len(fullJoined), reason.MaxExplanationBytes)
		}
		longBase := summarizeEvidence(many, reason.Fixed(reason.RolloutFailed))
		wantTruncated := fullJoined[:reason.MaxExplanationBytes]
		if longBase.Code() != reason.RolloutCombinedEvidence || longBase.Text() != wantTruncated {
			t.Fatalf("JoinEvidence truncation = (%q, len %d %q), want (%q, len %d %q)",
				longBase.Code(), len(longBase.Text()), longBase.Text(),
				reason.RolloutCombinedEvidence, len(wantTruncated), wantTruncated)
		}
		withSuffix := addStoppedFirst(longBase, stopFirst, []roleWork{{intent: state.Intent{Kind: "update", Role: "web"}}})
		const suffix = "; role web was stopped first, so it was down until the previous version came back"
		if len(withSuffix.Text()) > reason.MaxExplanationBytes || !strings.HasSuffix(withSuffix.Text(), suffix) {
			t.Fatalf("withSuffix len=%d text=%q, want <=%d with suffix %q", len(withSuffix.Text()), withSuffix.Text(), reason.MaxExplanationBytes, suffix)
		}
	})
}
