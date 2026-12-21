package reason

import (
	"strings"
	"testing"
)

func TestRolloutReasonConstructors(t *testing.T) {
	if r := RolloutGaveUp("web", 3); r.Code() != RolloutStartAttemptsExhausted || r.Text() != "role web: gave up after 3 failed starts" || !r.Evidence() {
		t.Fatalf("RolloutGaveUp(web, 3) = %+v", r)
	}
	for _, tc := range []struct {
		role  string
		limit int
	}{{"", 3}, {"BAD", 3}, {"web", 0}, {"web", -1}, {"web", maxStartAttemptLimit + 1}} {
		if r := RolloutGaveUp(tc.role, tc.limit); r != Fixed(RolloutFailed) {
			t.Fatalf("RolloutGaveUp(%q, %d) = %+v, want RolloutFailed", tc.role, tc.limit, r)
		}
	}

	if r := RolloutReadinessUnavailable("web"); r.Code() != RolloutReadinessCheckUnavailable || r.Text() != "role web: readiness could not be checked on the network" || !r.Evidence() {
		t.Fatalf("RolloutReadinessUnavailable = %+v", r)
	}
	if r := RolloutReadinessUnavailable("BAD ROLE"); r != Fixed(RolloutFailed) {
		t.Fatalf("RolloutReadinessUnavailable(BAD) = %+v", r)
	}

	if r := RolloutReadinessStatus("web", 503, 200); r.Code() != RolloutReadinessWrongStatus || r.Text() != "role web: not ready: HTTP 503, want 200" || !r.Evidence() {
		t.Fatalf("RolloutReadinessStatus = %+v", r)
	}
	for _, tc := range []struct {
		role      string
		got, want int
	}{{"BAD", 503, 200}, {"web", 0, 200}, {"web", 1000, 200}, {"web", 503, 0}, {"web", 503, 1000}} {
		if r := RolloutReadinessStatus(tc.role, tc.got, tc.want); r != Fixed(RolloutFailed) {
			t.Fatalf("RolloutReadinessStatus(%q, %d, %d) = %+v, want RolloutFailed", tc.role, tc.got, tc.want, r)
		}
	}

	if r := RolloutReadinessNoHTTP("web", 8080); r.Code() != RolloutReadinessPortNoHTTP || r.Text() != "role web: not ready: port 8080 did not answer HTTP" || !r.Evidence() {
		t.Fatalf("RolloutReadinessNoHTTP = %+v", r)
	}
	for _, tc := range []struct {
		role string
		port int
	}{{"BAD", 8080}, {"web", 0}, {"web", -1}, {"web", 65536}} {
		if r := RolloutReadinessNoHTTP(tc.role, tc.port); r != Fixed(RolloutFailed) {
			t.Fatalf("RolloutReadinessNoHTTP(%q, %d) = %+v, want RolloutFailed", tc.role, tc.port, r)
		}
	}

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
