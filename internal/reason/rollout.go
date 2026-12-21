package reason

import (
	"strconv"
	"strings"

	"kedgr/internal/manifest"
)

const stoppedFirstSuffix = " was stopped first, so it was down until the previous version came back"

func RolloutGaveUp(role string, limit int) Reason {
	if !validIdentifier(role) || limit < 1 || limit > manifest.MaxStartAttempts {
		return Fixed(RolloutFailed)
	}
	return Reason{
		code: RolloutStartAttemptsExhausted,
		text: "role " + role + ": gave up after " + strconv.Itoa(limit) + " failed starts",
		kind: evidence,
	}
}

func RolloutReadinessUnavailable(role string) Reason {
	if !validIdentifier(role) {
		return Fixed(RolloutFailed)
	}
	return Reason{
		code: RolloutReadinessCheckUnavailable,
		text: "role " + role + ": readiness could not be checked on the network",
		kind: evidence,
	}
}

func RolloutReadinessStatus(role string, got, want int) Reason {
	if !validIdentifier(role) || got < manifest.MinReadinessStatus || got > manifest.MaxReadinessStatus || want < manifest.MinReadinessStatus || want > manifest.MaxReadinessStatus {
		return Fixed(RolloutFailed)
	}
	return Reason{
		code: RolloutReadinessWrongStatus,
		text: "role " + role + ": not ready: HTTP " + strconv.Itoa(got) + ", want " + strconv.Itoa(want),
		kind: evidence,
	}
}

func RolloutReadinessNoHTTP(role string, port int) Reason {
	if !validIdentifier(role) || port <= 0 || port > 65535 {
		return Fixed(RolloutFailed)
	}
	return Reason{
		code: RolloutReadinessPortNoHTTP,
		text: "role " + role + ": not ready: port " + strconv.Itoa(port) + " did not answer HTTP",
		kind: evidence,
	}
}

// WithStoppedFirst appends the stop-first downtime note for each distinct valid role in roles,
// cutting cause before the note so the returned explanation never exceeds MaxExplanationBytes.
func WithStoppedFirst(cause Reason, roles []string) Reason {
	var clauses []string
	seen := make(map[string]bool, len(roles))
	for _, role := range roles {
		if !validIdentifier(role) || seen[role] {
			continue
		}
		seen[role] = true
		clauses = append(clauses, "role "+role+stoppedFirstSuffix)
	}
	if len(clauses) == 0 {
		return cause
	}
	note := strings.Join(clauses, "; ")
	if len(note) > MaxExplanationBytes {
		note = note[:MaxExplanationBytes]
	}
	text := cause.text
	if !isPrintableASCII(text) {
		text = ""
	}
	if room := MaxExplanationBytes - len(note) - len("; "); len(text) > room {
		if room <= 0 {
			text = ""
		} else {
			text = text[:room]
		}
	}
	if text == "" {
		return Reason{
			code: RolloutStoppedFirst,
			text: note,
			kind: evidence,
		}
	}
	return Reason{
		code: RolloutStoppedFirst,
		text: text + "; " + note,
		kind: evidence,
	}
}
