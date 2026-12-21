package reason

import (
	"strings"
	"testing"
	"time"
)

func TestRedactorAndRedacted(t *testing.T) {
	var zero Redactor
	if zero.Ready() {
		t.Fatal("zero Redactor reported Ready() == true")
	}
	if got := zero.Redact("secret"); got.String() != "" {
		t.Fatalf("zero Redactor.Redact = %q, want empty", got.String())
	}
	if nilRed := NewRedactor(nil); nilRed.Ready() || nilRed.Redact("secret").String() != "" {
		t.Fatalf("NewRedactor(nil) = ready:%v text:%q", nilRed.Ready(), nilRed.Redact("secret").String())
	}
	r := NewRedactor(func(s string) string { return strings.ReplaceAll(s, "SECRET", "[redacted]") })
	if !r.Ready() {
		t.Fatal("NewRedactor(fn).Ready() == false")
	}
	red := r.Redact("first\nsecond SECRET\nthird")
	if red.String() != "first\nsecond [redacted]\nthird" {
		t.Fatalf("Redact = %q", red.String())
	}
	if dropped := red.DropFirstLine(); dropped.String() != "second [redacted]\nthird" {
		t.Fatalf("DropFirstLine = %q", dropped.String())
	}
	if noNL := r.Redact("only SECRET").DropFirstLine(); noNL.String() != "only [redacted]" {
		t.Fatalf("DropFirstLine(no newline) = %q", noNL.String())
	}
	if tailed := red.TailLinesBytes(1, 64); tailed.String() != "third" {
		t.Fatalf("TailLinesBytes(1, 64) = %q", tailed.String())
	}
	// Multi-byte UTF-8 rune ("€" = 3 bytes) cut cleanly on a rune start.
	utfRed := r.Redact("a€bc")
	if cut := utfRed.TailLinesBytes(10, 4); cut.String() != "bc" {
		t.Fatalf("TailLinesBytes rune cut = %q, want %q", cut.String(), "bc")
	}
	if empty := r.Redact("abc").TailLinesBytes(0, 10); empty.String() != "" {
		t.Fatalf("TailLinesBytes(0, 10) = %q, want empty", empty.String())
	}
}

func TestCommandEvidenceConstructors(t *testing.T) {
	pass := NewRedactor(func(s string) string { return s })
	if ex := CaptureCommandExcerpt(pass.Redact("")); !ex.IsZero() || ex.Text() != "" {
		t.Fatalf("CaptureCommandExcerpt(empty) = %+v", ex)
	}
	if ex := CaptureCommandExcerpt(pass.Redact("\n\r\n")); !ex.IsZero() {
		t.Fatalf("CaptureCommandExcerpt(blank) = %+v", ex)
	}
	ex := CaptureCommandExcerpt(pass.Redact("pg_restore: error: first\npg_restore: error: could not connect, café\r\n"))
	if ex.IsZero() || ex.Text() != "pg_restore: error: could not connect, caf?" {
		t.Fatalf("CaptureCommandExcerpt = %+v", ex)
	}

	r := CommandExit(1, ex)
	want := "command exited with code 1: pg_restore: error: could not connect, caf?"
	if r.Code() != CommandExited || r.Text() != want || !r.Evidence() || !r.FitsExplanation() {
		t.Fatalf("CommandExit = %+v, want %q", r, want)
	}
	if bare := CommandExit(2, CommandExcerpt{}); bare.Code() != CommandExited || bare.Text() != "command exited with code 2" {
		t.Fatalf("CommandExit(bare) = %+v", bare)
	}
	longEx := CaptureCommandExcerpt(pass.Redact(strings.Repeat("x", 400)))
	if len(longEx.Text()) != maxCommandReasonBytes {
		t.Fatalf("longEx len = %d, want %d", len(longEx.Text()), maxCommandReasonBytes)
	}
	if bounded := CommandExit(1, longEx); len(bounded.Text()) != maxCommandReasonBytes || !bounded.FitsExplanation() {
		t.Fatalf("CommandExit(long) len = %d %q", len(bounded.Text()), bounded.Text())
	}
	for _, badExit := range []int{0, -2, 256} {
		if bad := CommandExit(badExit, ex); bad != Fixed(OperationFailed) {
			t.Fatalf("CommandExit(%d) = %+v, want OperationFailed", badExit, bad)
		}
	}

	to := CommandTimeout(time.Hour, ex)
	wantTo := "command timed out after 1h0m0s: pg_restore: error: could not connect, caf?"
	if to.Code() != CommandTimedOut || to.Text() != wantTo || !to.Evidence() || !to.FitsExplanation() {
		t.Fatalf("CommandTimeout = %+v, want %q", to, wantTo)
	}
	if bareTo := CommandTimeout(time.Second, CommandExcerpt{}); bareTo.Code() != CommandTimedOut || bareTo.Text() != "command timed out after 1s" {
		t.Fatalf("CommandTimeout(bare) = %+v", bareTo)
	}
	if boundedTo := CommandTimeout(24*time.Hour, longEx); len(boundedTo.Text()) != maxCommandReasonBytes || !boundedTo.FitsExplanation() {
		t.Fatalf("CommandTimeout(long) len = %d %q", len(boundedTo.Text()), boundedTo.Text())
	}
	for _, badLimit := range []time.Duration{0, time.Second - time.Nanosecond, 24*time.Hour + time.Nanosecond} {
		if bad := CommandTimeout(badLimit, ex); bad != Fixed(OperationFailed) {
			t.Fatalf("CommandTimeout(%v) = %+v, want OperationFailed", badLimit, bad)
		}
	}
}

func TestTaskAndCancelEvidenceConstructors(t *testing.T) {
	pass := NewRedactor(func(s string) string { return s })
	if ex := CaptureTaskExcerpt(pass.Redact("")); !ex.IsZero() || ex.Text() != "" {
		t.Fatalf("CaptureTaskExcerpt(empty) = %+v", ex)
	}
	ex := CaptureTaskExcerpt(pass.Redact("bad\x00image café \n" + strings.Repeat("e", 200)))
	if ex.IsZero() || len(ex.Text()) != maxTaskExcerptBytes || strings.Contains(ex.Text(), "\x00") || !strings.HasPrefix(ex.Text(), "bad?image caf? ?") {
		t.Fatalf("CaptureTaskExcerpt = len %d %q", len(ex.Text()), ex.Text())
	}

	if r := TaskRejected("web", TaskExcerpt{}); r.Code() != RolloutTaskFailed || r.Text() != "role web: task failed" || !r.Evidence() {
		t.Fatalf("TaskRejected(zero) = %+v", r)
	}
	if r := TaskRejected("web", CaptureTaskExcerpt(pass.Redact("no suitable node"))); r.Code() != RolloutTaskRejected || r.Text() != "role web: task failed: no suitable node" || !r.Evidence() {
		t.Fatalf("TaskRejected(excerpt) = %+v", r)
	}
	if r := TaskRejected("BAD", CaptureTaskExcerpt(pass.Redact("x"))); r != Fixed(RolloutFailed) {
		t.Fatalf("TaskRejected(BAD) = %+v", r)
	}
	if r := TaskExit("web", 0); r.Code() != RolloutTaskExited || r.Text() != "role web: task exited with code 0" {
		t.Fatalf("TaskExit(0) = %+v", r)
	}
	if r := CancelledBy("tok"); r.Code() != OperationCancelledBy || r.Text() != "cancelled by tok" || !r.Evidence() {
		t.Fatalf("CancelledBy(tok) = %+v", r)
	}
	for _, bad := range []string{"", "bad\nactor", strings.Repeat("a", MaxExplanationBytes)} {
		if r := CancelledBy(bad); r != Fixed(OperationFailed) {
			t.Fatalf("CancelledBy(%q) = %+v, want OperationFailed", bad, r)
		}
	}

	if got := JoinEvidence(nil); !got.IsZero() {
		t.Fatalf("JoinEvidence(nil) = %+v, want zero", got)
	}
	one := TaskExit("web", 2)
	if got := JoinEvidence([]Reason{{}, one}); got != one {
		t.Fatalf("JoinEvidence(one) = %+v, want %+v", got, one)
	}
	two := TaskOOM("worker")
	joined := JoinEvidence([]Reason{one, two})
	want := "role web: task exited with code 2; role worker: task was killed: out of memory"
	if joined.Code() != RolloutCombinedEvidence || joined.Text() != want || !joined.Evidence() || !joined.FitsExplanation() {
		t.Fatalf("JoinEvidence(two) = %+v, want %q", joined, want)
	}
}

func TestBackupCategoryClosedAndUnknownFallback(t *testing.T) {
	expected := map[BackupCategory]string{
		BackupStagePreparation:           "preparation failed",
		BackupStageArchive:               "archive failed",
		BackupStageUpload:                "upload failed",
		BackupStageSidecar:               "sidecar failed",
		BackupStageCommand:               "command failed",
		BackupStageCompress:              "compress failed",
		BackupStageEncrypt:               "encrypt failed",
		BackupAlreadyRunning:             "a backup of this volume is already running",
		BackupUnknown:                    "unknown backup",
		BackupCredentialsUnavailable:     "backup credentials unavailable",
		BackupStorageUnavailable:         "backup storage unavailable",
		BackupNotFound:                   "backup not found",
		BackupSidecarInvalid:             "backup sidecar invalid",
		BackupVolumeNameInvalid:          "invalid volume name",
		BackupTargetVolumeExists:         "target volume already exists; choose an unused name",
		BackupIsCommandBackup:            "this is a command backup; restore it with --exec",
		BackupIsVolumeBackup:             "this is a volume backup; restore it with --into",
		BackupCommandsUnavailable:        "commands unavailable",
		BackupKeyUnavailable:             "backup key unavailable",
		BackupRunnerUnavailable:          "backups unavailable",
		BackupStateUnavailable:           "state unavailable",
		BackupAppliedManifestUnavailable: "applied manifest unavailable",
		BackupAppliedAppUnavailable:      "applied app unavailable",
		BackupTargetNotOwned:             "backup target is not owned by this environment",
		BackupCouldNotRun:                "backup could not run",
		BackupFailed:                     "backup failed",
	}
	if len(expected) != len(backupCategoryTexts) {
		t.Fatalf("expected table has %d categories, backupCategoryTexts has %d", len(expected), len(backupCategoryTexts))
	}
	for cat, wantText := range expected {
		if cat.IsZero() {
			t.Errorf("category %q unexpectedly zero", wantText)
		}
		if got := cat.Text(); got != wantText {
			t.Errorf("category %d Text() = %q, want %q", cat, got, wantText)
		}
		pre := BackupHookStage(false, "main-db", cat)
		if pre.Code() != BackupHookEvidence || pre.Text() != "pre-deploy backup main-db failed: "+wantText || !pre.Evidence() {
			t.Errorf("BackupHookStage(pre, %q) = %+v", wantText, pre)
		}
		post := BackupHookStage(true, "main-db", cat)
		if post.Code() != BackupHookEvidence || post.Text() != "post-deploy backup main-db failed: "+wantText || !post.Evidence() {
			t.Errorf("BackupHookStage(post, %q) = %+v", wantText, post)
		}
	}

	// Zero and unknown BackupCategory values always render the generic fallback.
	for _, unknown := range []BackupCategory{0, BackupCategory(255)} {
		if got := unknown.Text(); got != "backup could not run" {
			t.Fatalf("unknown BackupCategory(%d).Text() = %q, want %q", unknown, got, "backup could not run")
		}
		r := BackupHookStage(false, "main-db", unknown)
		if r.Code() != BackupHookEvidence || r.Text() != "pre-deploy backup main-db failed: backup could not run" {
			t.Fatalf("BackupHookStage(unknown %d) = %+v", unknown, r)
		}
	}

	// Invalid backup name falls back to OperationFailed.
	if got := BackupHookStage(false, "BAD NAME", BackupStageUpload); got != Fixed(OperationFailed) {
		t.Fatalf("BackupHookStage(invalid name) = %+v, want OperationFailed", got)
	}
}

func TestCommandRefusalRestriction(t *testing.T) {
	t.Run("rejects every private fixed category", func(t *testing.T) {
		privateCount := 0
		for _, code := range FixedCodes() {
			r := Fixed(code)
			if r.PublicText() == r.Text() {
				continue
			}
			privateCount++
			if got := CommandRefusal(r); !got.IsZero() {
				t.Errorf("CommandRefusal(%s) promoted private label %q into %+v", code, r.Text(), got)
			}
		}
		if privateCount == 0 {
			t.Fatal("expected private fixed categories in vocabulary")
		}
		if got := CommandRefusal(Fixed(ExecJournalFailed)); !got.IsZero() {
			t.Fatalf("CommandRefusal(ExecJournalFailed) = %+v, want zero", got)
		}
	})

	t.Run("rejects zero and evidence reasons", func(t *testing.T) {
		for _, bad := range []Reason{
			{},
			TaskExit("web", 1),
			CommandExit(1, CommandExcerpt{}),
		} {
			if got := CommandRefusal(bad); !got.IsZero() {
				t.Errorf("CommandRefusal(%+v) = %+v, want zero", bad, got)
			}
		}
	})

	t.Run("accepts non-private carried command refusals including VolumeCreateFailed and bounds long refusals to 280 bytes", func(t *testing.T) {
		short := ComposeNoRunningContainer("db", "postgres")
		if got := CommandRefusal(short); got.Code() != CommandRefusalEvidence || !got.Evidence() || got.Text() != short.Text() {
			t.Fatalf("CommandRefusal(short) = %+v, want %q", got, short.Text())
		}
		for _, ok := range []Reason{
			Fixed(VolumeCreateFailed),
			Fixed(CommandAppNotInManifest),
			Fixed(ComposeServiceRequired),
			Fixed(RunCommandRequired),
			Fixed(AppNotDeployed),
			Fixed(RunPreflightFailed),
			DockerNameTaken("proj-test_uploads"),
			ServerUnavailable("node-b"),
		} {
			got := CommandRefusal(ok)
			if got.Code() != CommandRefusalEvidence || !got.Evidence() || got.Text() != ok.Text() {
				t.Errorf("CommandRefusal(%s) = %+v, want %q", ok.Code(), got, ok.Text())
			}
		}
		longUnlabelled := UnlabelledVolume("web", "myproject-production_database", "worker", "")
		if len(longUnlabelled.Text()) <= maxCommandReasonBytes {
			t.Fatalf("expected >280-byte fixture, got %d", len(longUnlabelled.Text()))
		}
		gotLong := CommandRefusal(longUnlabelled)
		if gotLong.Code() != CommandRefusalEvidence || !gotLong.Evidence() || len(gotLong.Text()) != maxCommandReasonBytes || gotLong.Text() != longUnlabelled.Text()[:maxCommandReasonBytes] {
			t.Fatalf("CommandRefusal(longUnlabelled) = len %d %q, want %d %q", len(gotLong.Text()), gotLong.Text(), maxCommandReasonBytes, longUnlabelled.Text()[:maxCommandReasonBytes])
		}
		longSecret := MissingSecret(strings.Repeat("A", 320))
		gotSecret := CommandRefusal(longSecret)
		if gotSecret.Code() != CommandRefusalEvidence || !gotSecret.Evidence() || len(gotSecret.Text()) != maxCommandReasonBytes || gotSecret.Text() != longSecret.Text()[:maxCommandReasonBytes] {
			t.Fatalf("CommandRefusal(longSecret) = len %d %q, want %d %q", len(gotSecret.Text()), gotSecret.Text(), maxCommandReasonBytes, longSecret.Text()[:maxCommandReasonBytes])
		}
	})
}
