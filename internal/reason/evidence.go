package reason

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxCommandReasonBytes = 280

// CommandExcerpt is a bounded, printable-ASCII single-line excerpt captured from
// a reviewed command tail after complete secret redaction. Its private field
// prevents arbitrary strings from being placed directly into command reasons.
type CommandExcerpt struct {
	text string
}

// CaptureCommandExcerpt wraps an already-redacted command tail line as a
// CommandExcerpt, keeping the last non-empty line, replacing non-printable-ASCII
// runes with '?' and bounding the length to maxCommandReasonBytes.
// Only reviewed deploy command-tail capture functions may call it in production.
func CaptureCommandExcerpt(redacted string) CommandExcerpt {
	last := ""
	for _, line := range strings.Split(redacted, "\n") {
		if line = strings.TrimRight(line, "\r"); line != "" {
			last = line
		}
	}
	if last == "" {
		return CommandExcerpt{}
	}
	return CommandExcerpt{text: sanitizeCommandText(last, maxCommandReasonBytes)}
}

func (e CommandExcerpt) Text() string { return e.text }
func (e CommandExcerpt) IsZero() bool { return e.text == "" }

// CommandExit builds the public evidence reason for a command that exited
// non-zero, optionally followed by the captured redacted stderr excerpt.
func CommandExit(exit int, lastLine CommandExcerpt) Reason {
	if exit == 0 || exit < -1 || exit > 255 {
		return Fixed(OperationFailed)
	}
	text := "command exited with code " + strconv.Itoa(exit)
	if !lastLine.IsZero() {
		text = sanitizeCommandText(text+": "+lastLine.text, maxCommandReasonBytes)
	}
	return Reason{
		code: CommandExited,
		text: text,
		kind: evidence,
	}
}

// CommandTimeout builds the public evidence reason for a command that ran past
// its time limit, optionally followed by the captured redacted stderr excerpt.
func CommandTimeout(limit time.Duration, lastLine CommandExcerpt) Reason {
	if limit < minRunTimeout || limit > maxRunTimeout {
		return Fixed(OperationFailed)
	}
	text := "command timed out after " + limit.String()
	if !lastLine.IsZero() {
		text = sanitizeCommandText(text+": "+lastLine.text, maxCommandReasonBytes)
	}
	return Reason{
		code: CommandTimedOut,
		text: text,
		kind: evidence,
	}
}

func sanitizeCommandText(s string, limit int) string {
	var b strings.Builder
	for len(s) > 0 && b.Len() < limit {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
