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
		typed := failedAt(step, reason.Reason{})
		if typed.State != "failed" || typed.Public.Category() != reason.Fixed(reason.OperationFailed) || typed.Public.Reason() != r {
			t.Errorf("step %d: typed failedAt(zero) = %+v", step, typed)
		}
		if !safeReasonOK(typed.Public.Reason().Text()) || !strings.Contains(typed.Public.Reason().Text(), "failed") || !strings.Contains(typed.Public.Reason().Text(), ": ") {
			t.Errorf("step %d: invalid public failure %+v", step, typed)
		}
		if seenText[typed.Public.Reason().Text()] {
			t.Errorf("duplicate failure step %q", typed.Public.Reason().Text())
		}
		seenText[typed.Public.Reason().Text()] = true
	}

	// Out-of-range steps cannot panic or yield a zero reason.
	for _, invalid := range []failureStep{failureStepCount, failureStepCount + 100} {
		got := failedAt(invalid, reason.Reason{})
		wantStep := reason.Fixed(reason.OperationDispatch)
		if got.State != "failed" || got.Public.Category() != reason.Fixed(reason.OperationFailed) || got.Public.Reason() != wantStep {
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
			if got := failedOutcomeAt(stepDeployPublish, tc.category, before); !reflect.DeepEqual(got, want) {
				t.Fatalf("typed failure changed verified deployment data: got %+v, want %+v", got, want)
			}
		})
	}

	gotFromZero := failedOutcomeAt(stepDeployPublish, reason.Reason{}, state.Outcome{})
	wantFallback := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPublish))
	if gotFromZero.Public != wantFallback {
		t.Fatalf("failedOutcomeAt(zero) = %+v, want %+v", gotFromZero.Public, wantFallback)
	}

	gotTypedFresh := failedAt(stepDeployPrepare, reason.Fixed(reason.OperationFailed))
	if gotTypedFresh.Release != nil || gotTypedFresh.Settings != nil || gotTypedFresh.Protected || gotTypedFresh.SchemaBefore != "" || gotTypedFresh.SchemaAfter != "" {
		t.Fatalf("fresh typed failure carries deployment data: %+v", gotTypedFresh)
	}

	got := failedAt(stepDeployPrepare, reason.Fixed(reason.DeployPreflightFailed))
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
			out := failedAt(stepDeployRoleSpec, tc.category)
			if out.State != "failed" {
				t.Fatalf("state = %q, want failed", out.State)
			}
			if out.Public.Category() != tc.wantCat || out.Public.Reason() != tc.wantExp {
				t.Fatalf("Public = {cat:%+v exp:%+v}, want {cat:%+v exp:%+v}", out.Public.Category(), out.Public.Reason(), tc.wantCat, tc.wantExp)
			}
			if out.Public.Category().PublicText() != tc.wantPublicText {
				t.Fatalf("PublicText() = %q, want %q", out.Public.Category().PublicText(), tc.wantPublicText)
			}
			if !out.Public.Reason().FitsExplanation() {
				t.Fatalf("selected explanation does not fit: %q", out.Public.Reason().Text())
			}

			// Existing verified evidence wins over both step and actionable category.
			withEv := failedOutcomeAt(stepDeployRoleSpec, tc.category, withEvidence(state.Outcome{}, ev))
			if withEv.Public.Reason() != ev || withEv.Public.Category() != tc.wantCat {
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
		out := failedAt(stepDeployPlan, longSecret)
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
}
