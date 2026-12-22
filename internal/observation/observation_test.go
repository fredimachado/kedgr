package observation

import (
	"fmt"
	"testing"
)

// outcome folds o into the name of its case and what that case received.
func outcome[T any](o Observation[T]) string {
	return Fold(o,
		func(v T) string { return fmt.Sprintf("seen %#v", v) },
		func() string { return "absent" },
		func(reason string) string { return "unknown " + reason },
	)
}

func TestFoldDispatchesExactlyOneCase(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    Observation[int]
		want string
	}{
		{"seen", Seen(7), "seen"},
		{"absent", ProvenAbsent[int](), "absent"},
		{"unknown", Unknown[int]("inventory unavailable"), "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			selected := func(name string) int {
				calls++
				if name != tc.want {
					t.Errorf("%s callback ran, want only %s", name, tc.want)
				}
				return 42
			}
			got := Fold(tc.o,
				func(v int) int {
					if v != 7 {
						t.Errorf("seen value = %d, want 7", v)
					}
					return selected("seen")
				},
				func() int { return selected("absent") },
				func(reason string) int {
					if reason != "inventory unavailable" {
						t.Errorf("reason = %q", reason)
					}
					return selected("unknown")
				},
			)
			if calls != 1 || got != 42 {
				t.Errorf("Fold ran %d callbacks and returned %d, want one callback's 42", calls, got)
			}
		})
	}
}

func TestZeroObservationIsUnknown(t *testing.T) {
	const want = "unknown observation unavailable"
	var zero Observation[[]string]
	if got := outcome(zero); got != want {
		t.Errorf("zero observation = %q, want %q", got, want)
	}
	missing := map[string]Observation[[]string]{"web": ProvenAbsent[[]string]()}["db"]
	if got := outcome(missing); got != want {
		t.Errorf("missing map entry = %q, want %q", got, want)
	}
}

func TestSeenPreservesZeroValues(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"false", outcome(Seen(false)), "seen false"},
		{"zero", outcome(Seen(0)), "seen 0"},
		{"empty string", outcome(Seen("")), `seen ""`},
		{"nil slice", outcome(Seen([]string(nil))), "seen []string(nil)"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestUnknownPreservesFixedReason(t *testing.T) {
	if got := outcome(Unknown[int]("task inventory unavailable")); got != "unknown task inventory unavailable" {
		t.Errorf("supplied reason: %q", got)
	}
	if got := outcome(Unknown[int]("")); got != "unknown observation unavailable" {
		t.Errorf("empty reason: %q", got)
	}
}

func TestInvalidObservationKindIsUnknown(t *testing.T) {
	if got := outcome(Observation[int]{kind: absent + 1, value: 7}); got != "unknown observation unavailable" {
		t.Errorf("invalid kind: %q", got)
	}
}
