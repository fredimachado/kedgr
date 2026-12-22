// Package observation keeps "not found" apart from "could not tell".
package observation

type kind uint8

// unknown is the zero kind, so a zero Observation never reads as absence.
const (
	unknown kind = iota
	seen
	absent
)

// Observation is what one read established: a value, proof that there is none, or neither, with a reason. Its zero value is
// unknown. Fold is the only way to read one.
type Observation[T any] struct {
	kind   kind
	value  T
	reason string
}

// Seen is an observation of value, which can be T's zero value.
func Seen[T any](value T) Observation[T] { return Observation[T]{kind: seen, value: value} }

// ProvenAbsent is a complete answer that held nothing. Only a producer that checked the answer is complete may use it.
func ProvenAbsent[T any]() Observation[T] { return Observation[T]{kind: absent} }

// Unknown is evidence that proves neither. The reason is a fixed category: consumers show it, so it never holds an error
// or an outside system's text.
func Unknown[T any](reason string) Observation[T] {
	return Observation[T]{kind: unknown, reason: reason}
}

// Fold calls the one callback for o's case and returns its result.
func Fold[T, R any](o Observation[T], onSeen func(T) R, onAbsent func() R, onUnknown func(string) R) R {
	switch o.kind {
	case seen:
		return onSeen(o.value)
	case absent:
		return onAbsent()
	default:
		reason := o.reason
		if reason == "" {
			reason = "observation unavailable"
		}
		return onUnknown(reason)
	}
}
