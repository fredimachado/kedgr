package deploy

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"kedgr/internal/engine"
	"kedgr/internal/state"
)

// referenceCaptureCommandTail is the verbatim pre-refactor captureCommandTail algorithm
// from commit 5604ea50, retained here to verify byte-for-byte equivalence across every
// trimming, boundary, UTF-8, and redaction edge case.
func referenceCaptureCommandTail(secrets [][]byte, readable bool, tail string) (string, string) {
	if !readable {
		return "", ""
	}
	matcher := newSecretMatcher(secrets)
	full := len(tail) >= diagnosticLogBytes
	redacted := matcher.redactAll([]byte(tail))
	if full {
		if _, rest, found := strings.Cut(redacted, "\n"); found {
			redacted = rest
		}
	}
	lines := strings.SplitAfter(redacted, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > diagnosticLogLines {
		lines = lines[len(lines)-diagnosticLogLines:]
	}
	kept := strings.Join(lines, "")
	if len(kept) > diagnosticLogBytes {
		start := len(kept) - diagnosticLogBytes
		for start < len(kept) && !utf8.RuneStart(kept[start]) {
			start++
		}
		kept = kept[start:]
	}
	var excerpt string
	if last := lastOutputLines(kept, 1); len(last) == 1 {
		excerpt = referenceSanitize(last[0], 280)
	}
	return kept, excerpt
}

// referenceCaptureTaskExcerpt is the verbatim pre-refactor taskExcerptCapturer.capture
// algorithm from commit 5604ea50.
func referenceCaptureTaskExcerpt(secrets [][]byte, readable bool, task engine.ServiceTask) string {
	if !readable {
		return ""
	}
	raw := task.Err
	if raw == "" && (task.State == "rejected" || task.State == "failed") {
		raw = task.Message
	}
	if raw == "" {
		return ""
	}
	matcher := newSecretMatcher(secrets)
	return referenceSanitize(matcher.redactAll([]byte(raw)), 100)
}

func referenceSanitize(s string, maxBytes int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
		if b.Len() >= maxBytes {
			break
		}
	}
	return b.String()
}

func TestCommandTailAndTaskExcerptEquivalence(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	secretVal := `s3cr"et\café`
	if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "API_KEY"}, []byte(secretVal)); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	c := &Controller{Store: s, Environment: "test"}
	secrets, err := c.redactionValues(ctx)
	if err != nil {
		t.Fatalf("redactionValues: %v", err)
	}

	// Build a tail that crosses diagnosticLogBytes right inside a 3-byte UTF-8 rune ("€" = E2 82 AC):
	// after dropping the leading partial line, len is diagnosticLogBytes+2 so start=2 lands on 0xAC.
	runeBoundaryTail := "first-partial-line\n" + "€" + strings.Repeat("b", diagnosticLogBytes-1)
	// Build a tail with more than diagnosticLogLines lines.
	var manyLines strings.Builder
	for i := range diagnosticLogLines + 25 {
		manyLines.WriteString("line ")
		manyLines.WriteString(strings.Repeat("x", i%7+1))
		manyLines.WriteByte('\n')
	}
	manyLines.WriteString("final secret=" + secretVal + " café\r\n")
	// Build a single line longer than 64 KiB with a secret past byte 65536 and non-ASCII runes.
	longLine := strings.Repeat("z", 70000) + ` json="s3cr\"et\\caf\u00e9" é` + strings.Repeat("q", 50)

	for _, tc := range []struct {
		name     string
		readable bool
		tail     string
	}{
		{"empty", true, ""},
		{"blank lines only", true, "\n\r\n\n"},
		{"short multiline with literal and escaped secrets", true, "ok\nfail " + secretVal + ` and s3cr\"et\\caf\u00e9` + "\r\n"},
		{"full tail drops leading partial line", true, strings.Repeat("p", diagnosticLogBytes-5) + "\nlast-line\n"},
		{"full tail without newline keeps single line", true, strings.Repeat("k", diagnosticLogBytes+40)},
		{"more than diagnosticLogLines", true, manyLines.String()},
		{"byte bound rune-start cut", true, runeBoundaryTail},
		{"non-ASCII and control bytes", true, "first\nbad\x00\x1b café 🚀 end\r\n"},
		{"single line longer than 64 KiB", true, longLine},
		{"line exceeding 280-byte excerpt cap", true, "hdr\n" + strings.Repeat("w", 400) + "\n"},
		{"unreadable inventory returns empty", false, "important failure line\n"},
	} {
		t.Run("command/"+tc.name, func(t *testing.T) {
			ctrl := c
			if !tc.readable {
				ctrl = &Controller{Environment: "test"}
			}
			gotTail, gotExcerpt := ctrl.captureCommandTail(ctx, tc.tail)
			wantTail, wantExcerpt := referenceCaptureCommandTail(secrets, tc.readable, tc.tail)
			if gotTail != wantTail {
				t.Fatalf("tail mismatch (len got=%d want=%d):\ngot  %q\nwant %q", len(gotTail), len(wantTail), gotTail, wantTail)
			}
			if gotExcerpt.Text() != wantExcerpt {
				t.Fatalf("excerpt mismatch:\ngot  %q\nwant %q", gotExcerpt.Text(), wantExcerpt)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		readable bool
		task     engine.ServiceTask
	}{
		{"empty task", true, engine.ServiceTask{State: "failed"}},
		{"err with literal and json secret", true, engine.ServiceTask{State: "failed", Err: `boom ` + secretVal + ` s3cr\"et\\caf\u00e9`}},
		{"rejected falls back to message", true, engine.ServiceTask{State: "rejected", Message: "no suitable node: café " + secretVal}},
		{"failed falls back to message", true, engine.ServiceTask{State: "failed", Message: "starting container failed\x00\x1b"}},
		{"running ignores message when err empty", true, engine.ServiceTask{State: "running", Message: "started"}},
		{"single line longer than 64 KiB", true, engine.ServiceTask{State: "failed", Err: longLine}},
		{"unreadable inventory returns empty", false, engine.ServiceTask{State: "failed", Err: "boom"}},
	} {
		t.Run("task/"+tc.name, func(t *testing.T) {
			ctrl := c
			if !tc.readable {
				ctrl = &Controller{Environment: "test"}
			}
			got := ctrl.captureTaskExcerpt(ctx, tc.task)
			want := referenceCaptureTaskExcerpt(secrets, tc.readable, tc.task)
			if got.Text() != want {
				t.Fatalf("task excerpt mismatch:\ngot  %q\nwant %q", got.Text(), want)
			}
		})
	}
}
