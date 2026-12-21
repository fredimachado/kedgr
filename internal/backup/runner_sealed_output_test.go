package backup

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kedgr/internal/jobs"
	"kedgr/internal/reason"
)

// plaintextMarker stands for backup data a failing command prints: the dump it was writing, or the input it echoes back.
const plaintextMarker = "PLAINTEXT-MARKER-4f1c"

func TestAFailedEncryptedCommandBackupKeepsNoCommandOutput(t *testing.T) {
	g, cmds := commandRig(t)
	encrypt(g, "main-db")
	cmds.outcome = exited(1)
	cmds.outcome.Output = "dumping row " + plaintextMarker + "\n"
	res := g.run("main-db")
	if res.Run.Status != "failed" || res.Run.Detail != "command failed: exited with code 1" {
		t.Fatalf("run: %+v", res.Run)
	}
	if rec := g.lastRun("main-db"); strings.Contains(rec.Detail, plaintextMarker) {
		t.Fatalf("the stored detail holds the command's output: %q", rec.Detail)
	}
}

func TestAFailedEncryptedCommandRestoreKeepsNoCommandOutput(t *testing.T) {
	g, cmds, res := sealedCommandRig(t)
	cmds.outcome = jobs.Outcome{Exit: new(int), Output: "echoed " + plaintextMarker + "\n"}
	*cmds.outcome.Exit = 1
	out, err := g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-1")
	var failure *CommandError
	if !errors.As(err, &failure) || out.Exit == nil || *out.Exit != 1 {
		t.Fatalf("error %v, outcome %+v", err, out)
	}
	if out.Output != "" || failure.Outcome.Output != "" || failure.Error() != "exited with code 1" {
		t.Fatalf("the failure keeps the command's output: %q, %q, %q", out.Output, failure.Outcome.Output, failure.Error())
	}
}

func TestSealedCommandsClearBothOutputRepresentations(t *testing.T) {
	const canary = "SEALED-CANARY-77a9"
	testRedactor := reason.NewRedactor(func(s string) string { return s })

	t.Run("sealed backup clears both Output and Excerpt", func(t *testing.T) {
		g, cmds := commandRig(t)
		encrypt(g, "main-db")
		cmds.outcome = exited(1)
		cmds.outcome.Output = "dumping row " + canary + "\n"
		cmds.outcome.Excerpt = reason.CaptureCommandExcerpt(testRedactor.Redact("dumping row " + canary))

		pending, err := g.runner.Begin(context.Background(), g.m, "main-db", "manual")
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, err = pending.transferCommand(context.Background())
		var failure *CommandError
		if !errors.As(err, &failure) {
			t.Fatalf("transferCommand err = %v, want *CommandError", err)
		}
		if failure.Outcome.Output != "" || !failure.Outcome.Excerpt.IsZero() {
			t.Fatalf("sealed backup kept output: Output=%q Excerpt=%q", failure.Outcome.Output, failure.Outcome.Excerpt.Text())
		}
		if strings.Contains(failure.Error(), canary) || failure.Error() != "exited with code 1" {
			t.Fatalf("sealed backup CommandError = %q, want exited with code 1 without canary", failure.Error())
		}
	})

	t.Run("sealed restore clears both Output and Excerpt on exit and timeout", func(t *testing.T) {
		g, cmds, res := sealedCommandRig(t)
		code := 1
		cmds.outcome = jobs.Outcome{
			Exit:    &code,
			Output:  "echoed " + canary + "\n",
			Excerpt: reason.CaptureCommandExcerpt(testRedactor.Redact("echoed " + canary)),
		}
		out, err := g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-sealed-exit")
		var failure *CommandError
		if !errors.As(err, &failure) || out.Exit == nil || *out.Exit != 1 {
			t.Fatalf("sealed restore exit: err=%v out=%+v", err, out)
		}
		if out.Output != "" || !out.Excerpt.IsZero() || failure.Outcome.Output != "" || !failure.Outcome.Excerpt.IsZero() {
			t.Fatalf("sealed restore kept output: out=(%q,%q) failure=(%q,%q)", out.Output, out.Excerpt.Text(), failure.Outcome.Output, failure.Outcome.Excerpt.Text())
		}

		// Timeout with canary.
		cmds.outcome = jobs.Outcome{
			TimedOut: true,
			Output:   "slow " + canary + "\n",
			Excerpt:  reason.CaptureCommandExcerpt(testRedactor.Redact("slow " + canary)),
		}
		out, err = g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-sealed-to")
		failure = nil
		if !errors.As(err, &failure) || !out.TimedOut {
			t.Fatalf("sealed restore timeout: err=%v out=%+v", err, out)
		}
		if out.Output != "" || !out.Excerpt.IsZero() || failure.Outcome.Output != "" || !failure.Outcome.Excerpt.IsZero() {
			t.Fatalf("sealed restore timeout kept output: out=(%q,%q) failure=(%q,%q)", out.Output, out.Excerpt.Text(), failure.Outcome.Output, failure.Outcome.Excerpt.Text())
		}

		// Pre-execution refusal survives suppression while any output/excerpt is cleared.
		wantRef := reason.ComposeNoRunningContainer("db", "postgres")
		cmds.outcome = jobs.Outcome{
			Refusal: wantRef,
			Detail:  wantRef.Text(),
			Output:  canary + "\n",
			Excerpt: reason.CaptureCommandExcerpt(testRedactor.Redact(canary)),
		}
		out, err = g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-sealed-ref")
		failure = nil
		if !errors.As(err, &failure) {
			t.Fatalf("sealed restore refusal: err=%v out=%+v", err, out)
		}
		if failure.Outcome.Refusal != wantRef || failure.Outcome.Output != "" || !failure.Outcome.Excerpt.IsZero() {
			t.Fatalf("sealed restore refusal = %+v, want Refusal=%+v and empty output/excerpt", failure.Outcome, wantRef)
		}
	})
}
