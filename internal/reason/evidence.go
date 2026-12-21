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

// Redactor removes every managed secret from text. Only deploy's complete-inventory
// redactor builds one; the guard owns that rule, by identity, for NewRedactor.
type Redactor struct {
	redact func(string) string
}

// NewRedactor constructs a Redactor from a complete-inventory secret redaction function.
// A nil function yields the zero (unready) Redactor. Only Controller.inventoryRedactors
// may call NewRedactor in production.
func NewRedactor(redact func(string) string) Redactor {
	if redact == nil {
		return Redactor{}
	}
	return Redactor{redact: redact}
}

// Ready reports whether the Redactor carries a secret redaction function.
func (r Redactor) Ready() bool { return r.redact != nil }

// Redacted is text that has passed a Redactor. Its unexported field ensures no plain
// string can be converted to Redacted without calling Redactor.Redact; methods that
// only shorten it preserve its provenance.
type Redacted struct {
	text string
}

// Redact runs r on s and returns the result as Redacted text. A zero Redactor
// returns a zero Redacted.
func (r Redactor) Redact(s string) Redacted {
	if r.redact == nil {
		return Redacted{}
	}
	return Redacted{text: r.redact(s)}
}

// String returns the redacted text for diagnostic display.
func (t Redacted) String() string { return t.text }

// DropFirstLine removes everything up to and including the first newline, if one is
// present. If no newline is present, t is returned unchanged.
func (t Redacted) DropFirstLine() Redacted {
	if _, rest, found := strings.Cut(t.text, "\n"); found {
		return Redacted{text: rest}
	}
	return t
}

// TailLinesBytes keeps at most the last maxLines lines (ignoring a single trailing
// empty segment after a final newline) and at most maxBytes bytes from the end,
// advancing past any leading UTF-8 continuation bytes so the cut lands on a rune start.
func (t Redacted) TailLinesBytes(maxLines, maxBytes int) Redacted {
	if t.text == "" || maxLines <= 0 || maxBytes <= 0 {
		return Redacted{}
	}
	lines := strings.SplitAfter(t.text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	kept := strings.Join(lines, "")
	if len(kept) > maxBytes {
		start := len(kept) - maxBytes
		for start < len(kept) && !utf8.RuneStart(kept[start]) {
			start++
		}
		kept = kept[start:]
	}
	return Redacted{text: kept}
}

// TaskExcerpt is a bounded, printable-ASCII excerpt captured from a reviewed
// Swarm task error or message after complete secret redaction.
type TaskExcerpt struct {
	text string
}

// CaptureTaskExcerpt wraps redacted Swarm task error or message text as a
// TaskExcerpt, replacing non-printable-ASCII runes with '?' and bounding length
// to maxTaskExcerptBytes (100 bytes). Only reviewed deploy capture functions
// may call it in production.
func CaptureTaskExcerpt(redacted Redacted) TaskExcerpt {
	if redacted.text == "" {
		return TaskExcerpt{}
	}
	return TaskExcerpt{text: sanitizeCommandText(redacted.text, maxTaskExcerptBytes)}
}

func (e TaskExcerpt) Text() string { return e.text }
func (e TaskExcerpt) IsZero() bool { return e.text == "" }

// CommandExcerpt is a bounded, printable-ASCII single-line excerpt captured from
// a reviewed command tail after complete secret redaction. Its private field
// prevents arbitrary strings from being placed directly into command reasons.
type CommandExcerpt struct {
	text string
}

// CaptureCommandExcerpt wraps redacted command tail text as a CommandExcerpt,
// keeping the last non-empty line, replacing non-printable-ASCII runes with '?'
// and bounding the length to maxCommandReasonBytes.
// Only reviewed deploy command-tail capture functions may call it in production.
func CaptureCommandExcerpt(redacted Redacted) CommandExcerpt {
	last := ""
	for _, line := range strings.Split(redacted.text, "\n") {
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

// BackupCategory is a closed, producer-owned category for a failed backup hook.
// It cannot be constructed from a string; zero and any unknown value render "backup could not run".
type BackupCategory uint8

const (
	// Backup execution stages.
	BackupStagePreparation BackupCategory = iota + 1
	BackupStageArchive
	BackupStageUpload
	BackupStageSidecar
	BackupStageCommand
	BackupStageCompress
	BackupStageEncrypt

	// Fixed backup package refusals.
	BackupAlreadyRunning
	BackupUnknown
	BackupCredentialsUnavailable
	BackupStorageUnavailable
	BackupNotFound
	BackupSidecarInvalid
	BackupVolumeNameInvalid
	BackupTargetVolumeExists
	BackupIsCommandBackup
	BackupIsVolumeBackup
	BackupCommandsUnavailable
	BackupKeyUnavailable

	// Hook-owned fixed refusals and fallbacks.
	BackupRunnerUnavailable
	BackupStateUnavailable
	BackupAppliedManifestUnavailable
	BackupAppliedAppUnavailable
	BackupTargetNotOwned
	BackupCouldNotRun
	BackupFailed
)

var backupCategoryTexts = map[BackupCategory]string{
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

// IsZero reports whether c is the unset zero category.
func (c BackupCategory) IsZero() bool { return c == 0 }

// Text returns the fixed public phrase for c, or "backup could not run" for zero or unknown values.
func (c BackupCategory) Text() string {
	if text, ok := backupCategoryTexts[c]; ok {
		return text
	}
	return backupCategoryTexts[BackupCouldNotRun]
}

// BackupHookStage formats the public summary of a failed pre- or post-deploy backup hook
// from a validated backup name and a closed BackupCategory.
func BackupHookStage(post bool, name string, c BackupCategory) Reason {
	if !validIdentifier(name) {
		return Fixed(OperationFailed)
	}
	when := "pre-deploy"
	if post {
		when = "post-deploy"
	}
	return Reason{
		code: BackupHookEvidence,
		text: sanitizeCommandText(when+" backup "+name+" failed: "+c.Text(), MaxExplanationBytes),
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

// CommandRefusal turns a carried pre-execution command refusal into a bounded
// command-failure explanation (at most 280 bytes of printable ASCII), preserving
// the operation's command-failure category without string fields on Outcome.
// Zero, evidence, and private reasons are rejected; ownership and jobs.Outcome.Refusal
// provenance are enforced by the deploy guard.
func CommandRefusal(r Reason) Reason {
	if r.IsZero() || r.Evidence() || r.private {
		return Reason{}
	}
	return Reason{
		code: CommandRefusalEvidence,
		text: sanitizeCommandText(r.text, maxCommandReasonBytes),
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
