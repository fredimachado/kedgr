package reason

import (
	"strconv"
	"strings"
	"testing"
)

func TestRolloutReasonConstructors(t *testing.T) {
	t.Run("RolloutGaveUp", func(t *testing.T) {
		for _, limit := range []int{1, 3, 10} {
			want := "role web: gave up after " + strconv.Itoa(limit) + " failed starts"
			if r := RolloutGaveUp("web", limit); r.Code() != RolloutStartAttemptsExhausted || r.Text() != want || !r.Evidence() {
				t.Fatalf("RolloutGaveUp(web, %d) = %+v, want %q", limit, r, want)
			}
		}
		for _, tc := range []struct {
			role  string
			limit int
		}{{"", 3}, {"BAD", 3}, {"web", 0}, {"web", -1}, {"web", 11}} {
			if r := RolloutGaveUp(tc.role, tc.limit); r != Fixed(RolloutFailed) {
				t.Fatalf("RolloutGaveUp(%q, %d) = %+v, want RolloutFailed", tc.role, tc.limit, r)
			}
		}
	})

	t.Run("RolloutReadinessUnavailable", func(t *testing.T) {
		if r := RolloutReadinessUnavailable("web"); r.Code() != RolloutReadinessCheckUnavailable || r.Text() != "role web: readiness could not be checked on the network" || !r.Evidence() {
			t.Fatalf("RolloutReadinessUnavailable = %+v", r)
		}
		if r := RolloutReadinessUnavailable("BAD ROLE"); r != Fixed(RolloutFailed) {
			t.Fatalf("RolloutReadinessUnavailable(BAD) = %+v", r)
		}
	})

	t.Run("RolloutReadinessStatus", func(t *testing.T) {
		for _, tc := range []struct {
			got, want int
		}{{100, 100}, {503, 200}, {599, 599}, {100, 599}, {599, 100}} {
			want := "role web: not ready: HTTP " + strconv.Itoa(tc.got) + ", want " + strconv.Itoa(tc.want)
			if r := RolloutReadinessStatus("web", tc.got, tc.want); r.Code() != RolloutReadinessWrongStatus || r.Text() != want || !r.Evidence() {
				t.Fatalf("RolloutReadinessStatus(web, %d, %d) = %+v, want %q", tc.got, tc.want, r, want)
			}
		}
		for _, tc := range []struct {
			role      string
			got, want int
		}{{"BAD", 503, 200}, {"web", 0, 200}, {"web", 99, 200}, {"web", 600, 200}, {"web", 1000, 200}, {"web", 503, 0}, {"web", 503, 99}, {"web", 503, 600}, {"web", 503, 1000}} {
			if r := RolloutReadinessStatus(tc.role, tc.got, tc.want); r != Fixed(RolloutFailed) {
				t.Fatalf("RolloutReadinessStatus(%q, %d, %d) = %+v, want RolloutFailed", tc.role, tc.got, tc.want, r)
			}
		}
	})

	t.Run("RolloutReadinessNoHTTP", func(t *testing.T) {
		for _, port := range []int{1, 8080, 65535} {
			want := "role web: not ready: port " + strconv.Itoa(port) + " did not answer HTTP"
			if r := RolloutReadinessNoHTTP("web", port); r.Code() != RolloutReadinessPortNoHTTP || r.Text() != want || !r.Evidence() {
				t.Fatalf("RolloutReadinessNoHTTP(web, %d) = %+v, want %q", port, r, want)
			}
		}
		for _, tc := range []struct {
			role string
			port int
		}{{"BAD", 8080}, {"web", 0}, {"web", -1}, {"web", 65536}} {
			if r := RolloutReadinessNoHTTP(tc.role, tc.port); r != Fixed(RolloutFailed) {
				t.Fatalf("RolloutReadinessNoHTTP(%q, %d) = %+v, want RolloutFailed", tc.role, tc.port, r)
			}
		}
	})

	base := Fixed(RolloutFailed)
	if got := WithStoppedFirst(base, nil); got != base {
		t.Fatalf("WithStoppedFirst(nil) = %+v, want %+v", got, base)
	}
	if got := WithStoppedFirst(base, []string{"BAD"}); got != base {
		t.Fatalf("WithStoppedFirst(invalid role) = %+v, want %+v", got, base)
	}
	got := WithStoppedFirst(base, []string{"web", "web", "worker"})
	want := "rollout failed; role web was stopped first, so it was down until the previous version came back; role worker was stopped first, so it was down until the previous version came back"
	if got.Code() != RolloutStoppedFirst || got.Text() != want || !got.Evidence() || !got.FitsExplanation() {
		t.Fatalf("WithStoppedFirst = %+v, want %q", got, want)
	}
	longCause := MissingSecret(strings.Repeat("X", 280))
	cut := WithStoppedFirst(longCause, []string{"web"})
	if len(cut.Text()) > MaxExplanationBytes || !strings.HasSuffix(cut.Text(), "role web was stopped first, so it was down until the previous version came back") || !cut.FitsExplanation() {
		t.Fatalf("WithStoppedFirst truncation = len %d %q", len(cut.Text()), cut.Text())
	}
}
