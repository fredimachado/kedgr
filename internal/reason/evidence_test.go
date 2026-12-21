package reason

import (
	"strings"
	"testing"
	"time"
)

func TestCommandEvidenceConstructors(t *testing.T) {
	if ex := CaptureCommandExcerpt(""); !ex.IsZero() || ex.Text() != "" {
		t.Fatalf("CaptureCommandExcerpt(empty) = %+v", ex)
	}
	if ex := CaptureCommandExcerpt("\n\r\n"); !ex.IsZero() {
		t.Fatalf("CaptureCommandExcerpt(blank) = %+v", ex)
	}
	ex := CaptureCommandExcerpt("pg_restore: error: first\npg_restore: error: could not connect, café\r\n")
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
	longEx := CaptureCommandExcerpt(strings.Repeat("x", 400))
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
