package deploy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/backup"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

type seqCheckRestorer struct {
	fakeRestorer
	checks []error
}

func (r *seqCheckRestorer) CheckRestore(_ context.Context, key, into string) (RestorePlan, error) {
	var err error
	if len(r.checks) > 0 {
		err = r.checks[0]
		r.checks = r.checks[1:]
	}
	if err != nil {
		return RestorePlan{}, err
	}
	return RestorePlan{Key: key, Backup: "uploads", App: "files", Volume: "uploads", Into: into}, nil
}

func TestBackupAndRestoreKeepTypedServerFaults(t *testing.T) {
	fallback := reason.Fixed(reason.RestoreFailed)

	t.Run("every backup sentinel maps to exact typed reason bare and wrapped", func(t *testing.T) {
		for _, tc := range []struct {
			ref  backup.Refusal
			code reason.Code
		}{
			{backup.ErrBackupRunning, reason.BackupRefusalRunning},
			{backup.ErrUnknownBackup, reason.BackupRefusalUnknown},
			{backup.ErrCredentials, reason.BackupRefusalCredentials},
			{backup.ErrStorage, reason.BackupRefusalStorage},
			{backup.ErrNotFound, reason.BackupRefusalNotFound},
			{backup.ErrInvalidSidecar, reason.BackupRefusalInvalidSidecar},
			{backup.ErrVolumeName, reason.BackupRefusalVolumeName},
			{backup.ErrVolumeExists, reason.BackupRefusalVolumeExists},
			{backup.ErrCommandBackup, reason.BackupRefusalCommandBackup},
			{backup.ErrVolumeBackup, reason.BackupRefusalVolumeBackup},
			{backup.ErrCommands, reason.BackupRefusalCommands},
			{backup.ErrBackupKey, reason.BackupRefusalKey},
		} {
			got := restoreRefusal(tc.ref, fallback)
			if got.Code() != tc.code || got.Text() != string(tc.ref) {
				t.Fatalf("restoreRefusal(%q) = (%q, %q), want (%q, %q)", tc.ref, got.Code(), got.Text(), tc.code, string(tc.ref))
			}
			wrapped := fmt.Errorf("wrap: %w", tc.ref)
			gotWrapped := restoreRefusal(wrapped, fallback)
			if gotWrapped != got {
				t.Fatalf("restoreRefusal(wrapped %q) = %+v, want %+v", tc.ref, gotWrapped, got)
			}
			// Unrelated errors.New with the exact same spelling must fall back.
			if gotPlain := restoreRefusal(errors.New(string(tc.ref)), fallback); gotPlain != fallback {
				t.Fatalf("restoreRefusal(errors.New(%q)) = %+v, want fallback %+v", tc.ref, gotPlain, fallback)
			}
		}
	})

	t.Run("both architecture refusals, server faults, invalid server, checksum, decrypt, and unknown helper error", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			err      error
			wantCode reason.Code
			wantText string
		}{
			{"arch unknown", reason.ServerArchUnknown("b"), reason.ServerArchUnknownCode, "server b did not report its CPU architecture"},
			{"arch mismatch", reason.ServerArchMismatch("b"), reason.ServerArchMismatchCode, "server b runs a different CPU architecture; update Kedgr there with kedgr setup --server b, then try again"},
			{"server unreachable", &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}, reason.ServerUnreachable, "server b is unreachable"},
			{"server refused", &engine.ServerError{Server: "b", Fault: engine.ServerRefused}, reason.ServerNodeRefused, "server b refused the agent's node token"},
			{"invalid server name", &engine.ServerError{Server: "bad server", Fault: engine.ServerUnreachable}, reason.RestoreFailed, "restore failed"},
			{"checksum wrapped", fmt.Errorf("verify: %w", backup.ErrChecksumMismatch), reason.RestoreChecksumMismatch, "backup checksum mismatch"},
			{"decrypt wrapped", fmt.Errorf("open: %w", backup.ErrDecrypt), reason.RestoreDecryptFailed, "backup could not be decrypted"},
			{"unknown helper error", errors.New("helper exited 1: /var/secret"), reason.RestoreFailed, "restore failed"},
			{"plain arch lookalike", errors.New("server b did not report its CPU architecture"), reason.RestoreFailed, "restore failed"},
			{"bare Refusal arch lookalike", backup.Refusal("server b runs a different CPU architecture; update Kedgr there with kedgr setup --server b, then try again"), reason.RestoreFailed, "restore failed"},
			{"bare Refusal server lookalike", backup.Refusal("server b is unreachable"), reason.RestoreFailed, "restore failed"},
			{"plain checksum lookalike", errors.New("backup checksum mismatch"), reason.RestoreFailed, "restore failed"},
			{"plain decrypt lookalike", errors.New("backup could not be decrypted"), reason.RestoreFailed, "restore failed"},
			{"dynamic backup Refusal", backup.Refusal("backup main-db: unknown destination"), reason.RestoreFailed, "restore failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := restoreRefusal(tc.err, fallback)
				if got.Code() != tc.wantCode || got.Text() != tc.wantText {
					t.Fatalf("got (%q, %q), want (%q, %q)", got.Code(), got.Text(), tc.wantCode, tc.wantText)
				}
			})
		}
	})

	t.Run("unavailable redaction drops stderr excerpt on failed restore command", func(t *testing.T) {
		ctx := context.Background()
		c, f := jobFixture(t)
		c.Store = nil
		f.composeOf = []engine.ComposeContainer{{ID: "c1", Service: "postgres", State: "running", Number: 1}}
		f.execExit = 1
		f.execTail = "pg_restore: error: SECRET_VALUE_LEAK\n"
		out, err := c.RunCommand(ctx, composeJobManifest(), "restore", "dump", "11", manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_restore"}}, jobs.Streams{Stdin: bytes.NewBufferString("in")})
		if err != nil || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("RunCommand = %+v, %v", out, err)
		}
		if out.Output != "" || !out.Excerpt.IsZero() {
			t.Fatalf("unavailable redaction kept output=%q excerpt=%q", out.Output, out.Excerpt.Text())
		}
		r := commandReason(&backup.CommandError{Outcome: out, Timeout: time.Minute})
		if r.Code() != reason.CommandExited || r.Text() != "command exited with code 1" || strings.Contains(r.Text(), "SECRET") {
			t.Fatalf("commandReason = (%q, %q)", r.Code(), r.Text())
		}
	})

	t.Run("repeated restore check preserves typed arch refusal and converts unavailable fallback", func(t *testing.T) {
		// Repeated restoreRefusal: arch refusal survives admission -> execution check;
		// generic RestoreUnavailable turns into RestoreFailed during execution.
		firstArch := restoreRefusal(reason.ServerArchMismatch("b"), reason.Fixed(reason.RestoreUnavailable))
		secondArch := restoreRefusal(firstArch, fallback)
		if secondArch.Code() != reason.ServerArchMismatchCode || secondArch.Text() != "server b runs a different CPU architecture; update Kedgr there with kedgr setup --server b, then try again" {
			t.Fatalf("repeated arch refusal = (%q, %q)", secondArch.Code(), secondArch.Text())
		}
		firstUnavail := restoreRefusal(errors.New("storage timeout"), reason.Fixed(reason.RestoreUnavailable))
		if firstUnavail != reason.Fixed(reason.RestoreUnavailable) {
			t.Fatalf("first unavailable = %+v", firstUnavail)
		}
		secondUnavail := restoreRefusal(firstUnavail, fallback)
		if secondUnavail != fallback {
			t.Fatalf("repeated unavailable = %+v, want %+v", secondUnavail, fallback)
		}

		// End-to-end repeated check through admit + runRestore: passes admit, fails second check with arch mismatch.
		r := &seqCheckRestorer{checks: []error{nil, reason.ServerArchMismatch("b")}}
		c := restoreController(t, &r.fakeRestorer)
		c.Restorer = r
		op, _, err := admit(t, c, context.Background(), restoreAdmin, restoreRequest("repeat-arch"))
		if err != nil {
			t.Fatalf("admit: %v", err)
		}
		done := waitOperation(t, c, op.ID)
		if done.State != "failed" || done.Err != "server b runs a different CPU architecture; update Kedgr there with kedgr setup --server b, then try again" || done.Public.Category().Code() != reason.ServerArchMismatchCode {
			t.Fatalf("repeated check op = state:%q err:%q public:%+v", done.State, done.Err, done.Public)
		}
	})
}

func TestPruneAndCompensationUseTypedCauses(t *testing.T) {
	t.Run("pruneFailure maps every typed planning cause and rejects plain lookalikes", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			err      error
			wantCode reason.Code
			wantText string
		}{
			{"docker transport", fmt.Errorf("dial: %w", engine.ErrTransport), reason.DockerUnavailable, "Docker unavailable"},
			{"hosts unavailable", errHostsUnavailable, reason.DockerUnavailable, "Docker unavailable"},
			{"image inventory", reason.Fixed(reason.PruneImageInventoryUnavailable), reason.PruneImageInventoryUnavailable, "image inventory unavailable"},
			{"container inventory", reason.Fixed(reason.PruneContainerInventoryUnavailable), reason.PruneContainerInventoryUnavailable, "container inventory unavailable"},
			{"service inventory", reason.Fixed(reason.PruneServiceInventoryUnavailable), reason.PruneServiceInventoryUnavailable, "service inventory unavailable"},
			{"container image unknown", reason.Fixed(reason.PruneContainerImageUnknown), reason.PruneContainerImageUnknown, "container image unknown"},
			{"service image unknown", reason.Fixed(reason.PruneServiceImageUnknown), reason.PruneServiceImageUnknown, "service image unknown"},
			{"history sentinel", errPruneHistory, reason.PruneReleaseHistoryUnavailable, "release history unavailable"},
			{"applied release sentinel", errAppliedRelease, reason.PruneReleaseHistoryUnavailable, "release history unavailable"},
			{"applied manifest sentinel", errAppliedManifest, reason.PruneReleaseHistoryUnavailable, "release history unavailable"},
			{"applied app sentinel", errAppliedApp, reason.PruneReleaseHistoryUnavailable, "release history unavailable"},
			{"unknown error falls back", errors.New("unexpected disk I/O"), reason.PruneImageInventoryUnavailable, "image inventory unavailable"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := pruneFailure(tc.err)
				if got.Code() != tc.wantCode || got.Text() != tc.wantText {
					t.Fatalf("pruneFailure(%v) = (%q, %q), want (%q, %q)", tc.err, got.Code(), got.Text(), tc.wantCode, tc.wantText)
				}
			})
		}

		// Plain errors.New with the exact spelling of every prune cause must get the generic fallback.
		for _, text := range []string{
			"Docker unavailable",
			"container inventory unavailable",
			"service inventory unavailable",
			"container image unknown",
			"service image unknown",
			"release history unavailable",
			"applied release unavailable",
			"applied manifest unavailable",
			"applied app unavailable",
		} {
			got := pruneFailure(errors.New(text))
			if got != reason.Fixed(reason.PruneImageInventoryUnavailable) {
				t.Fatalf("pruneFailure(errors.New(%q)) = %+v, want PruneImageInventoryUnavailable", text, got)
			}
		}
	})

	t.Run("pruneFailureStep maps typed cleanup and inventory categories by code", func(t *testing.T) {
		for _, tc := range []struct {
			cat  reason.Reason
			want failureStep
		}{
			{reason.Fixed(reason.PruneReleaseHistoryUnavailable), stepPruneHistory},
			{reason.Fixed(reason.PruneHookInventoryUnavailable), stepPruneHooks},
			{reason.Fixed(reason.PruneHookRemovalFailed), stepPruneHookRemoval},
			{reason.Fixed(reason.PruneImageIdentityChanged), stepPruneImageIdentity},
			{reason.Fixed(reason.PruneImageRemovalFailed), stepPruneImageRemoval},
			{reason.Fixed(reason.PruneImageJournalFailed), stepPruneImageRecording},
			{reason.Fixed(reason.PruneContainerInventoryUnavailable), stepPruneInventory},
			{reason.Fixed(reason.DockerUnavailable), stepPruneInventory},
		} {
			if got := pruneFailureStep(tc.cat); got != tc.want {
				t.Fatalf("pruneFailureStep(%q) = %v, want %v", tc.cat.Code(), got, tc.want)
			}
		}
	})

	t.Run("compensation uses typed steps, preserves attributes, and rejects plain lookalikes", func(t *testing.T) {
		for _, tc := range []struct {
			step     compensationStep
			wantCode reason.Code
			wantText string
		}{
			{compensationStepIntents, reason.CompensationIntentsUnavailable, compensationIntents},
			{compensationStepChanged, reason.CompensationServiceChanged, compensationChanged},
			{compensationStepUpdate, reason.CompensationRestoreUpdateFailed, compensationUpdate},
			{compensationStepHealth, reason.CompensationHealthDeadline, compensationHealth},
			{compensationStepRemove, reason.CompensationCreatedRemovalFailed, compensationRemove},
			{compensationStepUnknown, reason.CompensationFailed, compensationFailed},
			{compensationStep(99), reason.CompensationFailed, compensationFailed},
		} {
			err := &compensationStepError{step: tc.step}
			if got := compensationReason(err); got.Code() != tc.wantCode || got.Text() != tc.wantText {
				t.Fatalf("step %d: reason = (%q, %q), want (%q, %q)", tc.step, got.Code(), got.Text(), tc.wantCode, tc.wantText)
			}
			if msgs := compensationMessages(err); len(msgs) != 1 || msgs[0] != tc.wantText {
				t.Fatalf("step %d: messages = %v, want [%q]", tc.step, msgs, tc.wantText)
			}
			if attrs := compensationAttributes(err); len(attrs) != 0 {
				t.Fatalf("step %d without cause should have no attrs, got %v", tc.step, attrs)
			}
		}

		// Wrapped cause preserves diagnostic attributes (deadline_ms and failure kind).
		statusErr := &compensationStepError{step: compensationStepUpdate, cause: &engine.StatusError{Code: 500}, deadline: 2 * time.Second}
		attrs := compensationAttributes(statusErr)
		if len(attrs) != 3 || attrs[0].Key != "deadline_ms" || attrs[0].Value.Int64() != 2000 || attrs[1].Value.String() != "status" || attrs[2].Value.Int64() != 500 {
			t.Fatalf("status attrs = %v", attrs)
		}
		timeoutErr := &compensationStepError{step: compensationStepRemove, cause: context.DeadlineExceeded, deadline: 500 * time.Millisecond}
		tAttrs := compensationAttributes(timeoutErr)
		if len(tAttrs) != 2 || tAttrs[1].Value.String() != "timeout" {
			t.Fatalf("timeout attrs = %v", tAttrs)
		}

		// Unrelated errors spelling exact compensation messages must get generic compensation: failed.
		for _, text := range []string{
			compensationIntents,
			compensationChanged,
			compensationUpdate,
			compensationHealth,
			compensationRemove,
		} {
			got := compensationMessages(errors.New(text))
			if len(got) != 1 || got[0] != compensationFailed {
				t.Fatalf("compensationMessages(errors.New(%q)) = %v, want [%q]", text, got, compensationFailed)
			}
		}
		if got := compensationMessages(fmt.Errorf("wrapped: %w", context.DeadlineExceeded)); len(got) != 1 || got[0] != compensationFailed {
			t.Fatalf("compensationMessages(deadline) = %v, want [%q]", got, compensationFailed)
		}
	})

	t.Run("ingressFailure uses identities and rejects plain-text lookalikes", func(t *testing.T) {
		fb := reason.Fixed(reason.IngressPublishFailed)
		if got := ingressFailure(errIngressConflict, fb); got != reason.Fixed(reason.IngressHostnameConflict) {
			t.Fatalf("ingressFailure(errIngressConflict) = %+v", got)
		}
		if got := ingressFailure(errCloudflareUnavailable, fb); got != reason.Fixed(reason.CloudflareUnavailable) {
			t.Fatalf("ingressFailure(errCloudflareUnavailable) = %+v", got)
		}
		for _, lookalike := range []string{
			errIngressConflict.Text(),
			errCloudflareUnavailable.Text(),
			errIngressNotApplied.Text(),
			errAccessUpdate.Text(),
		} {
			if got := ingressFailure(errors.New(lookalike), fb); got != fb {
				t.Fatalf("ingressFailure(errors.New(%q)) = %+v, want fallback %+v", lookalike, got, fb)
			}
		}
	})
}

type failingDestroyInventoryEngine struct {
	*destroyDocker
	servicesErr error
}

func (e *failingDestroyInventoryEngine) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	return nil, e.servicesErr
}

func TestDestroyPreflightInventoryFailurePersistsDestroyPreflightFailed(t *testing.T) {
	s := openDurableStore(t)
	f := newDestroyFixtureWithStore(t, false, s)
	wrapped := &failingDestroyInventoryEngine{
		destroyDocker: f.docker,
		servicesErr:   errors.New("500 internal daemon error"),
	}
	f.ctrl.Engine = wrapped
	f.ctrl.Hosts = hostOf(wrapped)

	op := f.destroy("destroy-inv-fail", nil)
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil {
		t.Fatalf("Store.Operation: %v", err)
	}
	wantErr := reason.Fixed(reason.DestroyPreflightFailed)
	wantStep := reason.Fixed(reason.DestroyCheck)
	if got.State != "failed" || got.Err != wantErr.Text() || got.Reason != wantStep.Text() {
		t.Fatalf("destroy = state:%q err:%q reason:%q, want failed %q / %q", got.State, got.Err, got.Reason, wantErr.Text(), wantStep.Text())
	}
	if got.Public.Category().Code() != reason.DestroyPreflightFailed || got.Public.Reason().Code() != reason.DestroyCheck {
		t.Fatalf("destroy Public = %+v, want (%s, %s)", got.Public, reason.DestroyPreflightFailed, reason.DestroyCheck)
	}
}

func TestPruneUnansweredTimeoutVsBodyTimeout(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		wantCode reason.Code
		wantText string
	}{
		{
			name:     "unanswered_before_headers",
			err:      errors.Join(context.DeadlineExceeded, engine.ErrUnansweredDeadline),
			wantCode: reason.DockerUnavailable,
			wantText: "Docker unavailable",
		},
		{
			name:     "response_body_timeout",
			err:      fmt.Errorf("Docker response read failed: %w", context.DeadlineExceeded),
			wantCode: reason.PruneServiceInventoryUnavailable,
			wantText: "service inventory unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &pruneEngine{servicesErr: tc.err}
			c := &Controller{Engine: f, Hosts: hostOf(f), Store: openDurableStore(t), Environment: "prod"}
			op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "prune-" + tc.name, Kind: "prune"}})
			if err != nil {
				t.Fatalf("admit prune: %v", err)
			}
			got := waitOperation(t, c, op.ID)
			if got.State != "failed" || got.Err != tc.wantText || got.Public.Category().Code() != tc.wantCode {
				t.Fatalf("prune = state:%q err:%q code:%s, want failed %q (%s)", got.State, got.Err, got.Public.Category().Code(), tc.wantText, tc.wantCode)
			}
		})
	}
}
