package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestFailurePayloadCannotLoseVerifiedRelease(t *testing.T) {
	t.Run("withEvidence ignores zero and non-evidence reasons", func(t *testing.T) {
		existing := reason.RecordOf(reason.Fixed(reason.PostDeployCommandFailed), reason.OneOffExit("post_hook", 1, 2, 1))
		base := state.Outcome{
			State:        "failed",
			Public:       existing,
			SchemaBefore: "v1",
			SchemaAfter:  "v2",
			Protected:    true,
			Release:      &state.Release{App: "api", Digest: "sha256:111111111111"},
		}
		if got := withEvidence(base, reason.Reason{}); got.Public != existing || got.Release != base.Release || !got.Protected {
			t.Fatalf("withEvidence(zero) mutated outcome: %+v", got)
		}
		if got := withEvidence(state.Outcome{}, reason.Reason{}); !got.Public.IsZero() {
			t.Fatalf("withEvidence(empty, zero) = %+v, want zero Public", got.Public)
		}
		if got := withEvidence(base, reason.Fixed(reason.OperationFailed)); got.Public != existing {
			t.Fatalf("withEvidence(category) mutated outcome: %+v", got.Public)
		}
		if got := withEvidence(base, reason.MissingSecret("DB_URL")); got.Public != existing {
			t.Fatalf("withEvidence(actionable) mutated outcome: %+v", got.Public)
		}
		ev := reason.TaskExit("web", 137)
		got := withEvidence(base, ev)
		if got.Public.Category() != existing.Category() || got.Public.Reason() != ev {
			t.Fatalf("withEvidence(valid) = %+v, want category %v reason %v", got.Public, existing.Category(), ev)
		}
		if got.Release != base.Release || !got.Protected || got.SchemaBefore != "v1" || got.SchemaAfter != "v2" {
			t.Fatalf("withEvidence dropped sticky fields: %+v", got)
		}
	})

	t.Run("failed post-barrier outcome keeps release, settings, protection, schema and unlocks", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{
			RequestID:     "req-sticky-fail",
			ActorID:       "ci",
			ActorName:     "ci",
			Remote:        "127.0.0.1",
			Kind:          "deploy",
			App:           "api",
			Commit:        "abc123",
			RequestHash:   [32]byte{1},
			PublicRequest: json.RawMessage(`{"app":"api"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		settings := &state.Settings{
			Project:  "demo",
			Commit:   "abc123",
			Modified: true,
			Manifest: json.RawMessage(`{"project":"demo"}`),
		}
		rel := &state.Release{
			App:      "api",
			Digest:   "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Tag:      "v1.2.3",
			Commit:   "abc123",
			Modified: true,
			Manifest: json.RawMessage(`{"project":"demo"}`),
			Bindings: []state.Binding{{App: "api", Role: "web", Name: "demo-lab-api-web", ServiceID: "svc-1", Unit: 1}},
		}
		candidate := state.Outcome{
			State:        "succeeded",
			Protected:    true,
			SchemaBefore: "v1",
			SchemaAfter:  "v2",
			Release:      rel,
			Settings:     settings,
		}
		ev := reason.OneOffExit("post_hook", 1, 7, 1)
		out := failedOutcomeAt(stepDeployPost, reason.Fixed(reason.PostDeployCommandFailed), withEvidence(candidate, ev))
		if err := s.Finish(ctx, op.ID, out); err != nil {
			t.Fatalf("Finish: %v", err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "failed" || got.SchemaBefore != "v1" || got.SchemaAfter != "v2" {
			t.Fatalf("operation = %+v", got)
		}
		if got.Public.Category().Code() != reason.PostDeployCommandFailed || got.Public.Reason() != ev {
			t.Fatalf("operation Public = %+v, want (%s, %v)", got.Public, reason.PostDeployCommandFailed, ev)
		}
		hist, err := s.History(ctx, "api")
		if err != nil || len(hist) != 1 {
			t.Fatalf("History = %+v, %v", hist, err)
		}
		cur := hist[0]
		if cur.Digest != rel.Digest || cur.Tag != rel.Tag || !cur.Modified || cur.SchemaBefore != "v1" || cur.SchemaAfter != "v2" {
			t.Fatalf("Current release lost sticky fields: %+v", cur)
		}
		bindings, err := s.Bindings(ctx, "api")
		if err != nil || len(bindings) != 1 || bindings[0].ServiceID != "svc-1" {
			t.Fatalf("Bindings = %+v, %v", bindings, err)
		}
		gotSettings, ok, err := s.Settings(ctx)
		if err != nil || !ok || gotSettings.Project != "demo" || gotSettings.Commit != "abc123" || !gotSettings.Modified {
			t.Fatalf("Settings = %+v, ok=%v, %v", gotSettings, ok, err)
		}
		prot, err := s.Protected(ctx)
		if err != nil || !prot {
			t.Fatalf("Protected = %v, %v; want true", prot, err)
		}
		if _, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("Lock after failed finish = %v, want sql.ErrNoRows", err)
		}
	})

	t.Run("recoveryOutcome preserves schema, attaches evidence, and holds lock", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{
			RequestID:     "req-sticky-recovery",
			ActorID:       "ci",
			ActorName:     "ci",
			Remote:        "127.0.0.1",
			Kind:          "deploy",
			App:           "api",
			RequestHash:   [32]byte{2},
			PublicRequest: json.RawMessage(`{"app":"api"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		ev := reason.OneOffUncertain("post_hook", 1, 1)
		base := state.Outcome{SchemaBefore: "v1", SchemaAfter: "v2"}
		out := recoveryOutcome(reason.Fixed(reason.PostDeployUncertain), withEvidence(base, ev))
		if err := s.Finish(ctx, op.ID, out); err != nil {
			t.Fatalf("Finish recovery: %v", err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "recovery_required" || got.SchemaBefore != "v1" || got.SchemaAfter != "v2" {
			t.Fatalf("operation = %+v", got)
		}
		if got.Public.Category().Code() != reason.PostDeployUncertain || got.Public.Reason() != ev {
			t.Fatalf("operation Public = %+v", got.Public)
		}
		lock, err := s.Lock(ctx)
		if err != nil || lock.OperationID != op.ID {
			t.Fatalf("Lock during recovery_required = %+v, %v; want held by %s", lock, err, op.ID)
		}
	})

	t.Run("interruptedOutcome preserves schema, attaches evidence, and releases lock", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{
			RequestID:     "req-sticky-interrupted",
			ActorID:       "ci",
			ActorName:     "ci",
			Remote:        "127.0.0.1",
			Kind:          "deploy",
			App:           "api",
			RequestHash:   [32]byte{3},
			PublicRequest: json.RawMessage(`{"app":"api"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		ev := reason.TaskExit("web", 1)
		base := state.Outcome{SchemaBefore: "v1", SchemaAfter: "v2"}
		out := interruptedOutcome(reason.Fixed(reason.OperationInterruptedCleaned), withEvidence(base, ev))
		if err := s.Finish(ctx, op.ID, out); err != nil {
			t.Fatalf("Finish interrupted: %v", err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "interrupted" || got.SchemaBefore != "v1" || got.SchemaAfter != "v2" {
			t.Fatalf("operation = %+v", got)
		}
		if got.Public.Category().Code() != reason.OperationInterruptedCleaned || got.Public.Reason() != ev {
			t.Fatalf("operation Public = %+v", got.Public)
		}
		if _, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("Lock after interrupted finish = %v, want sql.ErrNoRows", err)
		}
	})
}
