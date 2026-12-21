package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestFailureStepReasonsArePublic(t *testing.T) {
	if len(failureReasons) != int(failureStepCount) {
		t.Fatal("failure vocabulary is incomplete")
	}
	seenText := map[string]bool{}
	seenCode := map[reason.Code]bool{}
	for step := failureStep(0); step < failureStepCount; step++ {
		r := failureReasons[step]
		if r.IsZero() || r.Code() == "" || !r.FitsExplanation() || r.Actionable() || r.Evidence() {
			t.Errorf("step %d: invalid fixed step reason %+v", step, r)
		}
		if seenCode[r.Code()] {
			t.Errorf("duplicate failure step code %q", r.Code())
		}
		seenCode[r.Code()] = true

		// Typed constructor with zero category falls back to OperationFailed and keeps the step.
		typed := failureAt(step, reason.Reason{})
		if typed.State != "failed" || typed.Public.Category() != reason.Fixed(reason.OperationFailed) || typed.Public.Reason() != r {
			t.Errorf("step %d: typed failureAt(zero) = %+v", step, typed)
		}
		if typed.Err != reason.Fixed(reason.OperationFailed).Text() || typed.Reason != r.Text() {
			t.Errorf("step %d: rendered strings err=%q reason=%q disagree with Public %+v", step, typed.Err, typed.Reason, typed.Public)
		}

		// Transitional string constructor keeps exact existing text.
		out := failedAt(step, "private Docker or SQLite detail")
		// The agent's safeReason accepts at most 300 bytes of printable ASCII.
		if out.State != "failed" || out.Reason == "" || !safeReasonOK(out.Reason) || !strings.Contains(out.Reason, "failed") || !strings.Contains(out.Reason, ": ") || strings.Contains(out.Reason, "private") {
			t.Errorf("step %d: invalid public failure %+v", step, out)
		}
		if out.Reason != r.Text() {
			t.Errorf("step %d: legacy reason %q != typed step %q", step, out.Reason, r.Text())
		}
		if seenText[out.Reason] {
			t.Errorf("duplicate failure step %q", out.Reason)
		}
		seenText[out.Reason] = true
	}

	// Out-of-range steps cannot panic or yield a zero reason.
	for _, invalid := range []failureStep{failureStepCount, failureStepCount + 100} {
		got := failureAt(invalid, reason.Reason{})
		wantStep := reason.Fixed(reason.OperationDispatch)
		if got.State != "failed" || got.Public.Category() != reason.Fixed(reason.OperationFailed) || got.Public.Reason() != wantStep || got.Reason != wantStep.Text() {
			t.Errorf("invalid step %d: got %+v, want fallback step %+v", invalid, got, wantStep)
		}
	}
}

func TestFailureAnnotationPreservesVerifiedOutcome(t *testing.T) {
	ev := reason.TaskExit("web", 1)
	if !ev.Evidence() {
		t.Fatalf("expected TaskExit to be evidence, got %+v", ev)
	}
	for _, tc := range []struct {
		name     string
		public   reason.Record
		category reason.Reason
		wantExp  reason.Reason
	}{
		{"no prior evidence uses step", reason.Record{}, reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPublish)},
		{"verified evidence beats step", reason.RecordOf(reason.Reason{}, ev), reason.Fixed(reason.OperationFailed), ev},
		{"verified evidence beats actionable refusal", reason.RecordOf(reason.Reason{}, ev), reason.MissingSecret("LATE_DB"), ev},
	} {
		t.Run("typed/"+tc.name, func(t *testing.T) {
			before := state.Outcome{
				State: "succeeded", Public: tc.public, Protected: true,
				Release:  &state.Release{App: "web", Digest: "verified"},
				Settings: &state.Settings{}, SchemaBefore: "v1", SchemaAfter: "v2",
				Event: json.RawMessage(`{"state":"succeeded"}`),
			}
			wantRec := reason.RecordOf(tc.category, tc.wantExp)
			want := before
			want.State = "failed"
			want.Public = wantRec
			want.Err = wantRec.Category().Text()
			want.Reason = wantRec.Reason().Text()
			if got := failureOutcomeAt(stepDeployPublish, tc.category, before); !reflect.DeepEqual(got, want) {
				t.Fatalf("typed failure changed verified deployment data: got %+v, want %+v", got, want)
			}
		})
	}

	// Never derive Public from legacy string fields on the incoming outcome.
	stringOnly := state.Outcome{
		Err:    "secret LATE_DB is not set",
		Reason: "role web: task exited with code 1",
	}
	gotFromStrings := failureOutcomeAt(stepDeployPublish, reason.Reason{}, stringOnly)
	wantFallback := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPublish))
	if gotFromStrings.Public != wantFallback || gotFromStrings.Err != wantFallback.Category().Text() || gotFromStrings.Reason != wantFallback.Reason().Text() {
		t.Fatalf("failureOutcomeAt derived Public from string fields: got %+v, want %+v", gotFromStrings, wantFallback)
	}

	gotTypedFresh := failureAt(stepDeployPrepare, reason.Fixed(reason.OperationFailed))
	if gotTypedFresh.Release != nil || gotTypedFresh.Settings != nil || gotTypedFresh.Protected || gotTypedFresh.SchemaBefore != "" || gotTypedFresh.SchemaAfter != "" {
		t.Fatalf("fresh typed failure carries deployment data: %+v", gotTypedFresh)
	}

	// Legacy transitional constructor retains its verified-outcome preservation.
	for _, r := range []string{"", "role web: task exited with code 1"} {
		t.Run("legacy/"+r, func(t *testing.T) {
			before := state.Outcome{
				State: "succeeded", Reason: r, Protected: true,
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

func TestFailureReasonPrefersActionablePublicError(t *testing.T) {
	const stepReason = "deploy failed before the rollout: role specification"
	stepFixed := reason.Fixed(reason.DeployRoleSpec)
	ev := reason.TaskExit("web", 1)
	longSecret := reason.MissingSecret(strings.Repeat("A", 16384))
	overLimitSecret := reason.MissingSecret(strings.Repeat("B", reason.MaxExplanationBytes-len("secret  is not set")+1))

	for _, tc := range []struct {
		name           string
		category       reason.Reason
		wantCat        reason.Reason
		wantExp        reason.Reason
		wantPublicText string
	}{
		{"zero category", reason.Reason{}, reason.Fixed(reason.OperationFailed), stepFixed, "operation failed"},
		{"invalid evidence category", ev, reason.Fixed(reason.OperationFailed), stepFixed, "operation failed"},
		{"invalid recovery category", reason.Fixed(reason.RecoveryResolved), reason.Fixed(reason.OperationFailed), stepFixed, "operation failed"},
		{"generic category", reason.Fixed(reason.OperationFailed), reason.Fixed(reason.OperationFailed), stepFixed, "operation failed"},
		{"private internal fixed category", reason.Fixed(reason.OperationPreflightFailed), reason.Fixed(reason.OperationPreflightFailed), stepFixed, "operation failed"},
		{"fixed actionable refusal", reason.Fixed(reason.ReleaseRetired), reason.Fixed(reason.ReleaseRetired), reason.Fixed(reason.ReleaseRetired), reason.Fixed(reason.ReleaseRetired).Text()},
		{"missing secret refusal", reason.MissingSecret("LATE_DB"), reason.MissingSecret("LATE_DB"), reason.MissingSecret("LATE_DB"), "secret LATE_DB is not set"},
		{"missing health check", reason.RoleHealthcheck("web", "worker"), reason.RoleHealthcheck("web", "worker"), reason.RoleHealthcheck("web", "worker"), reason.RoleHealthcheck("web", "worker").Text()},
		{"run timeout refusal", reason.RunTimeout(5 * time.Second), reason.RunTimeout(5 * time.Second), reason.RunTimeout(5 * time.Second), "run timed out after 5s"},
		{"301-byte actionable refusal keeps full error and step reason", overLimitSecret, overLimitSecret, stepFixed, overLimitSecret.Text()},
		{"16384-char actionable refusal keeps full error and step reason", longSecret, longSecret, stepFixed, longSecret.Text()},
	} {
		t.Run("typed/"+tc.name, func(t *testing.T) {
			out := failureAt(stepDeployRoleSpec, tc.category)
			if out.State != "failed" {
				t.Fatalf("state = %q, want failed", out.State)
			}
			if out.Public.Category() != tc.wantCat || out.Public.Reason() != tc.wantExp {
				t.Fatalf("Public = {cat:%+v exp:%+v}, want {cat:%+v exp:%+v}", out.Public.Category(), out.Public.Reason(), tc.wantCat, tc.wantExp)
			}
			if out.Err != tc.wantCat.Text() || out.Reason != tc.wantExp.Text() {
				t.Fatalf("rendered err=%q reason=%q; want err=%q reason=%q", out.Err, out.Reason, tc.wantCat.Text(), tc.wantExp.Text())
			}
			if out.Public.Category().PublicText() != tc.wantPublicText {
				t.Fatalf("PublicText() = %q, want %q", out.Public.Category().PublicText(), tc.wantPublicText)
			}
			if !out.Public.Reason().FitsExplanation() {
				t.Fatalf("selected explanation does not fit: %q", out.Reason)
			}

			// Existing verified evidence wins over both step and actionable category.
			withEv := failureOutcomeAt(stepDeployRoleSpec, tc.category, state.Outcome{Public: reason.RecordOf(reason.Reason{}, ev)})
			if withEv.Public.Reason() != ev || withEv.Reason != ev.Text() || withEv.Public.Category() != tc.wantCat || withEv.Err != tc.wantCat.Text() {
				t.Fatalf("verified evidence overwritten: got %+v", withEv)
			}
		})
	}

	// Prove a long valid actionable refusal finishes cleanly through the real Store.Finish.
	t.Run("typed/long refusal finishes in store", func(t *testing.T) {
		s := openStore(t)
		ctx := t.Context()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "long-typed-failure", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		out := failureAt(stepDeployPlan, longSecret)
		if err := s.Finish(ctx, op.ID, out); err != nil {
			t.Fatalf("Finish rejected long refusal outcome: %v", err)
		}
		stored, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.State != "failed" || stored.Err != longSecret.Text() || stored.Reason != reason.Fixed(reason.DeployPlan).Text() || stored.Public != out.Public {
			t.Fatalf("stored long failure mismatch: state=%q len(err)=%d reason=%q public=%+v", stored.State, len(stored.Err), stored.Reason, stored.Public)
		}
	})

	// refusalOr extracts typed provenance and falls back for private/plain errors.
	fallback := reason.Fixed(reason.OperationPreflightFailed)
	for _, tc := range []struct {
		name string
		err  error
		fb   reason.Reason
		want reason.Reason
	}{
		{"direct typed", reason.MissingSecret("LATE_DB"), fallback, reason.MissingSecret("LATE_DB")},
		{"wrapped typed", fmt.Errorf("plan: %w", reason.Fixed(reason.ReleaseRetired)), fallback, reason.Fixed(reason.ReleaseRetired)},
		{"plain spelling public text", errors.New("secret LATE_DB is not set"), fallback, fallback},
		{"private error", errors.New("docker dial refused"), fallback, fallback},
		{"nil error", nil, fallback, fallback},
		{"zero fallback uses generic", errors.New("private"), reason.Reason{}, reason.Fixed(reason.OperationFailed)},
	} {
		t.Run("refusalOr/"+tc.name, func(t *testing.T) {
			if got := refusalOr(tc.err, tc.fb); got != tc.want {
				t.Fatalf("refusalOr(%v, %+v) = %+v, want %+v", tc.err, tc.fb, got, tc.want)
			}
		})
	}

	// Transitional legacy constructor tests remain pinned during migration.
	for _, tc := range []struct{ name, category, want string }{
		{"missing health check", "role web/worker has no health check; set health on the role or add a HEALTHCHECK to its image", "role web/worker has no health check; set health on the role or add a HEALTHCHECK to its image"},
		{"fixed actionable refusal", string(errCloudflareReconnect), string(errCloudflareReconnect)},
		{"retired release", string(errReleaseRetired), string(errReleaseRetired)},
		{"missing revert command", string(errNoRevertCommand), string(errNoRevertCommand)},
		{"unpinned source", string(errSourceNotPinned), string(errSourceNotPinned)},
		{"global adoption", string(errAdoptGlobalService), string(errAdoptGlobalService)},
		{"zero replica adoption", string(errAdoptZeroReplicas), string(errAdoptZeroReplicas)},
		{"generic public category", string(errComposeUp), stepReason},
		{"generic public availability", string(errComposeUnavailable), stepReason},
		{"generic ingress category", string(errIngressPublish), stepReason},
		{"generic backup category", "backup credentials unavailable", stepReason},
		{"generic cancellation category", errCancelled, stepReason},
		{"paused service", string(errScaleUpdatePaused), string(errScaleUpdatePaused)},
		{"named server", "server worker1 is unreachable", "server worker1 is unreachable"},
		{"generic private category", "role preflight failed", stepReason},
		{"private detail", "Docker response private sentinel", stepReason},
		{"invalid public pattern", "role web/worker has no health check; set health on the role or add a HEALTHCHECK to its image\nprivate sentinel", stepReason},
	} {
		t.Run("legacy/"+tc.name, func(t *testing.T) {
			out := failedAt(stepDeployRoleSpec, tc.category)
			if out.Err != tc.category || out.Reason != tc.want {
				t.Errorf("outcome = %+v, want reason %q", out, tc.want)
			}
			existing := state.Outcome{Reason: "role web: task exited with code 1"}
			if out := failedOutcomeAt(stepDeployRoleSpec, tc.category, existing); out.Reason != existing.Reason {
				t.Errorf("richer reason overwritten: %+v", out)
			}
		})
	}
}
