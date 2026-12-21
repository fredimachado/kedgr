package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func installTestManagedCloudflareSecret(t *testing.T, s *state.Store, secretName, value string) {
	t.Helper()
	policy := cloudflare.CredentialPolicy{
		AccountID: "acct-1",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{cftest.TunnelWriteGroupID}},
			{Resource: "com.cloudflare.api.account.zone.zone-1", GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
		},
	}
	tok := state.CloudflareToken{
		ID:             "tok-managed-1",
		Name:           "kedgr-demo-test-1",
		AccountID:      "acct-1",
		ClientID:       "client-test-1",
		CreatedByKedgr: true,
		ZoneIDs:        []string{"zone-1"},
		Policy:         policy,
		PolicyHash:     policy.Hash(),
		CreatedAt:      time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}
	if err := s.InstallCloudflareCredential(t.Context(), state.Actor{ID: "admin", Name: "Admin"}, state.CloudflareChange{
		SecretName:       secretName,
		ExpectedRevision: 0,
		AttemptID:        "att-managed-1",
		Candidate:        tok,
	}, []byte(value)); err != nil {
		t.Fatalf("InstallCloudflareCredential: %v", err)
	}
}

func TestPlanningRefusalReachesOperationAndHistory(t *testing.T) {
	assertFailureSurfaces := func(t *testing.T, s *state.Store, got state.Operation, wantErr, wantReason string, wantCatCode, wantReasonCode reason.Code, wantDiagCheck string) {
		t.Helper()
		if got.State != "failed" || got.Err != wantErr || got.Reason != wantReason {
			t.Fatalf("operation state=%q err=%q reason=%q; want state=%q err=%q reason=%q",
				got.State, got.Err, got.Reason, "failed", wantErr, wantReason)
		}
		if got.Public.Category().Code() != wantCatCode || got.Public.Reason().Code() != wantReasonCode {
			t.Fatalf("operation Public = (%q, %q); want (%q, %q)",
				got.Public.Category().Code(), got.Public.Reason().Code(), wantCatCode, wantReasonCode)
		}

		ctx := context.Background()
		history, err := s.DeployHistory(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 1 || history[0].OperationID != got.ID || history[0].Err != wantErr || history[0].Reason != wantReason {
			t.Fatalf("DeployHistory = %+v; want 1 row for %s with err=%q reason=%q", history, got.ID, wantErr, wantReason)
		}
		if history[0].Public.Category().Code() != wantCatCode || history[0].Public.Reason().Code() != wantReasonCode {
			t.Fatalf("DeployHistory Public = (%q, %q); want (%q, %q)",
				history[0].Public.Category().Code(), history[0].Public.Reason().Code(), wantCatCode, wantReasonCode)
		}

		events, err := s.EventsAfter(ctx, got.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 {
			t.Fatal("expected terminal event, got none")
		}
		last := events[len(events)-1]
		var outcome api.OutcomeEvent
		if err := json.Unmarshal(last.Data, &outcome); err != nil {
			t.Fatalf("unmarshal final event %q: %v", last.Kind, err)
		}
		if last.Kind != "failed" || outcome.State != "failed" || outcome.Reason != wantReason {
			t.Fatalf("final event kind=%q data=%+v; want kind=%q state=%q reason=%q",
				last.Kind, outcome, "failed", "failed", wantReason)
		}

		diag := storedDiagnostics(t, s, got.ID)
		if len(diag) != 1 || diag[0].Kind != "preflight" || diag[0].Name != wantDiagCheck || diag[0].Error != "check failed" {
			t.Fatalf("diagnostics = %+v; want 1 preflight check for %q", diag, wantDiagCheck)
		}
	}

	t.Run("missing secret", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}

		req := failureProbeRequest()
		app := req.Manifest.Apps["web"]
		app.Env.Secret = []manifest.SecretVar{{Var: "DATABASE_URL", Secret: "LATE_DB"}}
		req.Manifest.Apps["web"] = app

		got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
		const want = "secret LATE_DB is not set"
		assertFailureSurfaces(t, s, got, want, want, reason.WorkloadSecretAbsent, reason.WorkloadSecretAbsent, "deployment workload secrets")
	})

	t.Run("registry password used as workload secret", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		if err := s.PutSecret(t.Context(), state.Actor{ID: "admin", Name: "Admin"}, state.SecretInfo{Name: "REG_PASS", Registry: "ghcr.io"}, []byte("reg-secret-canary")); err != nil {
			t.Fatal(err)
		}
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}

		req := failureProbeRequest()
		app := req.Manifest.Apps["web"]
		app.Env.Secret = []manifest.SecretVar{{Var: "DATABASE_URL", Secret: "REG_PASS"}}
		req.Manifest.Apps["web"] = app

		got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
		const want = "secret REG_PASS is a registry password, not a workload secret"
		assertFailureSurfaces(t, s, got, want, want, reason.WorkloadSecretRegistryPassword, reason.WorkloadSecretRegistryPassword, "deployment workload secrets")
	})

	t.Run("managed Cloudflare credential used as workload secret", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		installTestManagedCloudflareSecret(t, s, "CF_TOKEN", "cf-secret-canary")
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}

		req := failureProbeRequest()
		app := req.Manifest.Apps["web"]
		app.Env.Secret = []manifest.SecretVar{{Var: "DATABASE_URL", Secret: "CF_TOKEN"}}
		req.Manifest.Apps["web"] = app

		got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
		const want = "secret CF_TOKEN is a managed Cloudflare credential, not a workload secret"
		assertFailureSurfaces(t, s, got, want, want, reason.WorkloadSecretManagedCredential, reason.WorkloadSecretManagedCredential, "deployment workload secrets")
	})

	t.Run("malformed secret name", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}

		for _, bad := range []string{"", "BAD NAME", "1BAD", "A=hunter2", "BAD\nLINE"} {
			_, err := c.workloadSecret(t.Context(), bad)
			r, ok := reason.From(err)
			if !ok || r != reason.Fixed(reason.OperationFailed) {
				t.Fatalf("workloadSecret(%q) = (%v, %+v, %v), want OperationFailed", bad, err, r, ok)
			}
			if bad != "" && strings.Contains(r.Text(), bad) {
				t.Fatalf("malformed name %q interpolated into %q", bad, r.Text())
			}
		}

		req := failureProbeRequest()
		app := req.Manifest.Apps["web"]
		app.Env.Secret = []manifest.SecretVar{{Var: "DATABASE_URL", Secret: "BAD NAME"}}
		req.Manifest.Apps["web"] = app

		got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
		assertFailureSurfaces(t, s, got, "deployment preflight failed", "deploy failed before the rollout: deployment plan", reason.DeployPreflightFailed, reason.DeployPlan, "manifest validation")
		if strings.Contains(got.Err, "BAD NAME") || strings.Contains(got.Reason, "BAD NAME") {
			t.Fatalf("malformed secret leaked into operation: err=%q reason=%q", got.Err, got.Reason)
		}
	})

	t.Run("private store failure never becomes is not set", func(t *testing.T) {
		dir := t.TempDir()
		s := openStoreAt(t, dir)
		if err := s.PutSecret(t.Context(), state.Actor{ID: "admin", Name: "Admin"}, state.SecretInfo{Name: "CORRUPT_DB"}, []byte("real-secret-canary")); err != nil {
			t.Fatal(err)
		}
		// Corrupt the sealed secret's authenticated registry metadata so Store.Secret returns a real read/decryption failure.
		db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.ExecContext(t.Context(), `UPDATE secrets SET registry=? WHERE environment=? AND name=?`, "corrupted-private-host", "test", "CORRUPT_DB"); err != nil {
			t.Fatal(err)
		}

		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}

		if _, err := c.workloadSecret(t.Context(), "CORRUPT_DB"); err == nil {
			t.Fatal("workloadSecret succeeded on corrupted secret")
		} else if r, ok := reason.From(err); ok {
			t.Fatalf("corrupted store read produced public reason %+v", r)
		}

		req := failureProbeRequest()
		app := req.Manifest.Apps["web"]
		app.Env.Secret = []manifest.SecretVar{{Var: "DATABASE_URL", Secret: "CORRUPT_DB"}}
		req.Manifest.Apps["web"] = app

		got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
		assertFailureSurfaces(t, s, got, "deployment preflight failed", "deploy failed before the rollout: deployment plan", reason.DeployPreflightFailed, reason.DeployPlan, "deployment workload secrets")
		if strings.Contains(got.Err, "is not set") || strings.Contains(got.Reason, "is not set") || strings.Contains(got.Err, "corrupted-private-host") {
			t.Fatalf("store failure misreported: err=%q reason=%q", got.Err, got.Reason)
		}
	})

	t.Run("plain error lookalike stays generic preflight", func(t *testing.T) {
		lookalike := errors.New("secret LATE_DB is not set")
		out := failureAt(stepDeployPlan, refusalOr(lookalike, reason.Fixed(reason.DeployPreflightFailed)))
		if out.Err != "deployment preflight failed" || out.Reason != "deploy failed before the rollout: deployment plan" {
			t.Fatalf("lookalike outcome = {err:%q reason:%q}, want generic preflight", out.Err, out.Reason)
		}
		if out.Public.Category().Code() != reason.DeployPreflightFailed || out.Public.Reason().Code() != reason.DeployPlan {
			t.Fatalf("lookalike Public = (%q, %q), want (%q, %q)", out.Public.Category().Code(), out.Public.Reason().Code(), reason.DeployPreflightFailed, reason.DeployPlan)
		}
	})
}
