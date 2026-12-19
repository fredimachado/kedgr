package deploy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/state"
)

func TestFailureStepReasonsArePublic(t *testing.T) {
	if len(failureReasons) != int(failureStepCount) {
		t.Fatal("failure vocabulary is incomplete")
	}
	seen := map[string]bool{}
	for step := failureStep(0); step < failureStepCount; step++ {
		out := failedAt(step, "private Docker or SQLite detail")
		// The agent's safeReason accepts at most 300 bytes of printable ASCII.
		if out.State != "failed" || out.Reason == "" || !safeReasonOK(out.Reason) || !strings.Contains(out.Reason, "failed") || !strings.Contains(out.Reason, ": ") || strings.Contains(out.Reason, "private") {
			t.Errorf("step %d: invalid public failure %+v", step, out)
		}
		if seen[out.Reason] {
			t.Errorf("duplicate failure step %q", out.Reason)
		}
		seen[out.Reason] = true
	}
}

func TestFailureAnnotationPreservesVerifiedOutcome(t *testing.T) {
	for _, reason := range []string{"", "role web: task exited with code 1"} {
		t.Run(reason, func(t *testing.T) {
			before := state.Outcome{
				State: "succeeded", Reason: reason, Protected: true,
				Release:  &state.Release{App: "web", Digest: "verified"},
				Settings: &state.Settings{}, SchemaBefore: "v1", SchemaAfter: "v2",
				Event: json.RawMessage(`{"state":"succeeded"}`),
			}
			want := before
			want.State, want.Err = "failed", "ingress publish failed"
			if want.Reason == "" {
				want.Reason = "deploy failed after the rollout: ingress publishing"
			}
			if got := failedOutcomeAt(stepDeployPublish, want.Err, before); !reflect.DeepEqual(got, want) {
				t.Fatalf("failure changed verified deployment data: got %+v, want %+v", got, want)
			}
		})
	}
	got := failedAt(stepDeployPrepare, "deployment preflight failed")
	if got.Release != nil || got.Settings != nil || got.Protected || got.SchemaBefore != "" || got.SchemaAfter != "" {
		t.Fatalf("fresh failure carries deployment data: %+v", got)
	}
}
