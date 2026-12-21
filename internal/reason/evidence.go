package reason

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/manifest"
)

const (
	maxCommandReasonBytes = 280
	maxTaskExcerptBytes   = 100
)

// TaskExcerpt is a bounded, printable-ASCII excerpt captured from a reviewed
// Swarm task error or message after complete secret redaction.
type TaskExcerpt struct {
	text string
}

// CaptureTaskExcerpt wraps an already-redacted Swarm task error or message as a
// TaskExcerpt, replacing non-printable-ASCII runes with '?' and bounding length
// to maxTaskExcerptBytes (100 bytes). Only reviewed deploy capture functions
// may call it in production.
func CaptureTaskExcerpt(redacted string) TaskExcerpt {
	if redacted == "" {
		return TaskExcerpt{}
	}
	return TaskExcerpt{text: sanitizeCommandText(redacted, maxTaskExcerptBytes)}
}

func (e TaskExcerpt) Text() string { return e.text }
func (e TaskExcerpt) IsZero() bool { return e.text == "" }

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

func TaskOOM(role string) Reason {
	if !validIdentifier(role) {
		return Fixed(RolloutFailed)
	}
	return Reason{
		code: RolloutTaskOOM,
		text: "role " + role + ": task was killed: out of memory",
		kind: evidence,
	}
}

func TaskUnhealthy(role string, lastExit *int) Reason {
	if !validIdentifier(role) {
		return Fixed(RolloutFailed)
	}
	text := "role " + role + ": container never became healthy"
	if lastExit != nil {
		if *lastExit < -1 || *lastExit > 255 {
			return Fixed(RolloutFailed)
		}
		text += " (last check: exit " + strconv.Itoa(*lastExit) + ")"
	}
	return Reason{
		code: RolloutTaskUnhealthy,
		text: text,
		kind: evidence,
	}
}

func TaskExit(role string, exit int) Reason {
	if !validIdentifier(role) || exit < 0 {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: RolloutTaskExited,
		text: "role " + role + ": task exited with code " + strconv.Itoa(exit),
		kind: evidence,
	}
}

func TaskRejected(role string, detail TaskExcerpt) Reason {
	if !validIdentifier(role) {
		return Fixed(RolloutFailed)
	}
	if detail.IsZero() {
		return Reason{
			code: RolloutTaskFailed,
			text: "role " + role + ": task failed",
			kind: evidence,
		}
	}
	return Reason{
		code: RolloutTaskRejected,
		text: "role " + role + ": task failed: " + detail.text,
		kind: evidence,
	}
}

func TaskDeadline(role string) Reason {
	if !validIdentifier(role) {
		return Fixed(RolloutFailed)
	}
	return Reason{
		code: RolloutTaskDeadline,
		text: "role " + role + ": deploy deadline exceeded before the task was healthy",
		kind: evidence,
	}
}

// WithTaskAttempts appends the start-attempt exhaustion or failed-task count suffix
// to a parameterised task evidence reason, keeping the total within MaxExplanationBytes.
func WithTaskAttempts(cause Reason, gaveUpAfter, failedTasks int) Reason {
	if cause.IsZero() || !cause.Evidence() {
		return cause
	}
	var suffix string
	switch {
	case gaveUpAfter > 0 && gaveUpAfter <= manifest.MaxStartAttempts:
		suffix = " (gave up after " + strconv.Itoa(gaveUpAfter) + " failed starts)"
	case failedTasks > 1 && failedTasks <= 1000:
		suffix = " (" + strconv.Itoa(failedTasks) + " failed tasks)"
	default:
		return cause
	}
	code := cause.code
	if _, isFixed := fixedByCode[code]; isFixed {
		code = RolloutCombinedEvidence
	}
	text := sanitizeCommandText(cause.text+suffix, MaxExplanationBytes)
	return Reason{
		code: code,
		text: text,
		kind: evidence,
	}
}

func oneOffLabelText(kind string, index int) (string, bool) {
	switch kind {
	case "pre_hook":
		if index < 1 {
			index = 1
		}
		if index > 1000 {
			return "", false
		}
		return "pre-deploy command " + strconv.Itoa(index), true
	case "post_hook":
		if index < 1 {
			index = 1
		}
		if index > 1000 {
			return "", false
		}
		return "post-deploy command " + strconv.Itoa(index), true
	case "migration_apply":
		return "migration apply", true
	case "schema_before", "schema_after", "revert_before", "revert_after":
		return "schema version command", true
	case "migration_revert":
		return "migration revert", true
	default:
		if !validIdentifier(kind) {
			return "", false
		}
		return "one-off command " + kind, true
	}
}

func appendOneOffAttempts(text string, attempts int) string {
	if attempts > 1 && attempts <= 1000 {
		text += " (after " + strconv.Itoa(attempts) + " attempts)"
	}
	return sanitizeCommandText(text, MaxExplanationBytes)
}

func OneOffOOM(kind string, index, attempts int) Reason {
	what, ok := oneOffLabelText(kind, index)
	if !ok {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: OneOffKilled,
		text: appendOneOffAttempts(what+" was killed: out of memory", attempts),
		kind: evidence,
	}
}

func OneOffTimeout(kind string, index, attempts int) Reason {
	what, ok := oneOffLabelText(kind, index)
	if !ok {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: OneOffTimedOut,
		text: appendOneOffAttempts(what+" timed out", attempts),
		kind: evidence,
	}
}

func OneOffExit(kind string, index, exit, attempts int) Reason {
	what, ok := oneOffLabelText(kind, index)
	if !ok || exit < 0 || exit > 255 {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: OneOffExited,
		text: appendOneOffAttempts(what+" exited with code "+strconv.Itoa(exit), attempts),
		kind: evidence,
	}
}

func OneOffUncertain(kind string, index, attempts int) Reason {
	what, ok := oneOffLabelText(kind, index)
	if !ok {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: OneOffOutcomeUncertain,
		text: appendOneOffAttempts(what+" outcome uncertain", attempts),
		kind: evidence,
	}
}

var allowedBackupHookCategories = map[string]bool{
	"preparation failed":                   true,
	"archive failed":                       true,
	"upload failed":                        true,
	"sidecar failed":                       true,
	"command failed":                       true,
	"compress failed":                      true,
	"encrypt failed":                       true,
	"unknown backup":                       true,
	"backups unavailable":                  true,
	"state unavailable":                    true,
	"applied manifest unavailable":         true,
	"applied app unavailable":              true,
	"backup could not run":                 true,
	"backup credentials unavailable":       true,
	"backup destination unavailable":       true,
	"backup key unavailable":               true,
	"backup is already running":            true,
	"backup volume unavailable":            true,
	"backup command unavailable":           true,
	"backup not found":                     true,
	"backup destination not configured":    true,
	"backup encryption key unavailable":    true,
	"volume is not mounted":                true,
	"backup cannot be taken on this host":  true,
	"backup requires a deployed app":       true,
}

// BackupHookStage formats the public summary of a failed pre- or post-deploy backup hook
// from a validated backup name and closed stage/refusal category.
func BackupHookStage(post bool, name, category string) Reason {
	if !validIdentifier(name) {
		return Fixed(OperationFailed)
	}
	if !allowedBackupHookCategories[category] {
		category = "backup could not run"
	}
	when := "pre-deploy"
	if post {
		when = "post-deploy"
	}
	return Reason{
		code: BackupHookEvidence,
		text: when + " backup " + name + " failed: " + category,
		kind: evidence,
	}
}

// CancelledBy builds the public cancellation explanation naming the cancelling actor.
func CancelledBy(actor string) Reason {
	const prefix = "cancelled by "
	if actor == "" || len(prefix)+len(actor) > MaxExplanationBytes || !isPrintableASCII(actor) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: OperationCancelledBy,
		text: prefix + actor,
		kind: evidence,
	}
}

// JoinEvidence combines non-zero evidence reasons with "; " bounded to MaxExplanationBytes.
// A single non-zero part keeps its own code; multiple parts use RolloutCombinedEvidence.
func JoinEvidence(parts []Reason) Reason {
	var valid []Reason
	for _, p := range parts {
		if !p.IsZero() && p.Evidence() {
			valid = append(valid, p)
		}
	}
	if len(valid) == 0 {
		return Reason{}
	}
	if len(valid) == 1 {
		return valid[0]
	}
	texts := make([]string, len(valid))
	for i, p := range valid {
		texts[i] = p.text
	}
	return Reason{
		code: RolloutCombinedEvidence,
		text: sanitizeCommandText(strings.Join(texts, "; "), MaxExplanationBytes),
		kind: evidence,
	}
}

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
