package reason

import (
	"errors"
	"strconv"
	"time"

	"kedgr/internal/dockername"
	"kedgr/internal/manifest"
	"kedgr/internal/session"
	"kedgr/internal/version"
)

// Code is an explicit, stable identifier for one public failure meaning.
type Code string

type kind uint8

const (
	category kind = iota + 1
	actionable
	evidence
)

const (
	MaxExplanationBytes = 300
	MaxCategoryBytes    = (1 << 20) + 1024
	MaxCodeBytes        = 96
	MaxAdviceBytes      = MaxExplanationBytes
)

const (
	minRunTimeout = time.Second
	maxRunTimeout = 24 * time.Hour

	roleHealthcheckAdvice = "set health on the role or add a HEALTHCHECK to its image"
	adoptVolumeAdvice     = "align the manifest first"
)

// Reason is an immutable, comparable public failure value whose constructor
// establishes that its wording may be shown to operators.
type Reason struct {
	code             Code
	text             string
	advice           string
	kind             kind
	private          bool
	operationPrivate bool
}

func (r Reason) Code() Code       { return r.code }
func (r Reason) Text() string     { return r.text }
func (r Reason) Advice() string   { return r.advice }
func (r Reason) Error() string    { return r.text }
func (r Reason) IsZero() bool     { return r.code == "" || r.text == "" || r.kind == 0 }
func (r Reason) Actionable() bool { return !r.IsZero() && r.kind == actionable }
func (r Reason) Evidence() bool   { return !r.IsZero() && r.kind == evidence }
func (r Reason) Step() bool       { return !r.IsZero() && fixedSteps[r.code] }

// PublicText returns the outward-safe synchronous refusal text: internal fixed labels
// marked private mask to "operation failed" while keeping their stored diagnostic label in Text.
func (r Reason) PublicText() string {
	if r.IsZero() {
		return ""
	}
	if r.private {
		return fixedByCode[OperationFailed].text
	}
	return r.text
}

// OperationCategoryText returns the outward-safe category text for a stored operation's
// error field. Categories marked private or operationPrivate mask to "operation failed"
// while keeping their stored diagnostic Text() and, for shared refusals, PublicText().
func (r Reason) OperationCategoryText() string {
	if r.IsZero() {
		return ""
	}
	if r.private || r.operationPrivate {
		return fixedByCode[OperationFailed].text
	}
	return r.text
}

func (r Reason) FitsExplanation() bool {
	return !r.IsZero() && len(r.text) <= MaxExplanationBytes && isPrintableASCII(r.text)
}

// From extracts a non-zero Reason from err's error chain.
// It matches only the concrete Reason type and rejects zero values.
func From(err error) (Reason, bool) {
	if err == nil {
		return Reason{}, false
	}
	var r Reason
	if !errors.As(err, &r) || r.IsZero() {
		return Reason{}, false
	}
	return r, true
}

// Fixed returns the fixed Reason registered for code, or Fixed(OperationFailed)
// when code is unknown or belongs to a parameterised family.
func Fixed(code Code) Reason {
	if r, ok := fixedByCode[code]; ok {
		return r
	}
	return fixedByCode[OperationFailed]
}

func MissingSecret(name string) Reason {
	return secretReason(WorkloadSecretAbsent, name, " is not set")
}

func ManagedCredential(name string) Reason {
	return secretReason(WorkloadSecretManagedCredential, name, " is a managed Cloudflare credential, not a workload secret")
}

func RegistryPassword(name string) Reason {
	return secretReason(WorkloadSecretRegistryPassword, name, " is a registry password, not a workload secret")
}

func RoleHealthcheck(app, role string) Reason {
	if !validIdentifier(app) || !validIdentifier(role) {
		return Fixed(OperationFailed)
	}
	return Reason{
		code:   RoleHealthMissing,
		text:   "role " + app + "/" + role + " has no health check; " + roleHealthcheckAdvice,
		advice: roleHealthcheckAdvice,
		kind:   actionable,
	}
}

func AdoptionVolumeChange(volume string) Reason {
	if !dockername.Valid(volume) {
		return Fixed(AdoptVolumeMismatch)
	}
	return Reason{
		code:   AdoptVolumeChange,
		text:   "adoption would change volume " + volume + "; " + adoptVolumeAdvice,
		advice: adoptVolumeAdvice,
		kind:   actionable,
	}
}

func RunTimeout(limit time.Duration) Reason {
	if limit < minRunTimeout || limit > maxRunTimeout {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: RunTimedOut,
		text: "run timed out after " + limit.String(),
		kind: actionable,
	}
}

func ManifestVersionTooOld(need, have string) Reason {
	const advice = "upgrade it with kedgr setup"
	if !manifest.ValidMinVersion(need) || !version.ValidRelease(have) {
		return Fixed(ManifestVersionUnsupported)
	}
	text := "this manifest needs Kedgr " + need + " or newer; this agent runs " + have + ": " + advice
	if len(text) > MaxCategoryBytes {
		return Fixed(ManifestVersionUnsupported)
	}
	return Reason{
		code:   ManifestMinVersion,
		text:   text,
		advice: advice,
		kind:   actionable,
	}
}

func SecretGuardAppState(app string) Reason {
	if !manifest.ValidIdentifier(app) {
		return Fixed(SecretGuardHistoryUnavailable)
	}
	return Reason{
		code: SecretGuardAppStateUnknown,
		text: "the state of app " + app + " cannot be established, so nothing is generated",
		kind: actionable,
	}
}

func SessionTerminalSize(rows, cols uint16) Reason {
	if (session.Size{Rows: rows, Cols: cols}).Valid() {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: SessionTerminalSizeOutOfRange,
		text: "terminal size " + strconv.FormatUint(uint64(rows), 10) + "x" + strconv.FormatUint(uint64(cols), 10) + " is out of range",
		kind: actionable,
	}
}

func secretReason(code Code, name, suffix string) Reason {
	const prefix = "secret "
	if !validSecretName(name) || len(prefix)+len(name)+len(suffix) > MaxCategoryBytes {
		return Fixed(OperationFailed)
	}
	return Reason{
		code: code,
		text: prefix + name + suffix,
		kind: actionable,
	}
}

func isPrintableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validSecretName matches [A-Za-z_][A-Za-z0-9_]*.
func validSecretName(s string) bool {
	if len(s) == 0 {
		return false
	}
	b0 := s[0]
	if (b0 < 'A' || b0 > 'Z') && (b0 < 'a' || b0 > 'z') && b0 != '_' {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if (b < 'A' || b > 'Z') && (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' {
			return false
		}
	}
	return true
}

// validIdentifier delegates to the manifest package's single identifier grammar.
func validIdentifier(s string) bool {
	return manifest.ValidIdentifier(s)
}
