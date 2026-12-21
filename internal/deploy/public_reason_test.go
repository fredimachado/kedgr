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

func TestAdoptionAndSchemaRevertDefinitionsAreStableAndBounded(t *testing.T) {
	cases := []struct {
		name string
		r    reason.Reason
		want string
	}{
		{"adopt service name", errAdoptServiceName, "adoption requires a service name for every role"},
		{"adopt binding conflict", errAdoptBindingConflict, "service is already bound to another app or role"},
		{"adopt global service", errAdoptGlobalService, "cannot adopt a global service; adopt a replicated service"},
		{"adopt zero replicas", errAdoptZeroReplicas, "cannot adopt a service scaled to zero; scale it up before adopting"},
		{"adopt running image", errAdoptRunningImage, "running image must be a pinned digest from the configured repository"},
		{"adopt different digests", errAdoptDifferentDigests, "roles run different image digests"},
		{"adopt health", errAdoptHealth, "adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)"},
		{"adopt published ports", errAdoptPublishedPorts, "cannot adopt a service with published ports; remove its published ports before adopting"},
		{"adopt host mount", errAdoptHostMount, "cannot adopt a service with host or non-volume mounts; use named Docker volumes instead"},
		{"adopt runtime", errAdoptRuntime, "cannot adopt a service with an unsupported runtime or container isolation"},
		{"adopt container settings", errAdoptContainerSettings, "cannot adopt a service with unsafe or unsupported container settings"},
		{"adopt network", errAdoptNetwork, "cannot adopt a service unless it is attached only to the environment overlay network"},
		{"adopt volume mismatch", errAdoptVolumeMismatch, "adoption would change a volume; align the manifest first"},
		{"adopt not healthy", errAdoptNotHealthy, "adoption service is not healthy"},
		{"adopt selector", errAdoptSelector, "adoption selector must match the running digest"},
		{"adopt role mode", errAdoptRoleMode, "the service to adopt runs a fixed replica count; set replicas in place of every_server to adopt it"},
		{"role mode switch", errRoleModeSwitch, "a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again"},
		{"bound service unavailable", errBoundService, "bound service unavailable"},

		{"no migration", errNoMigration, "no recorded migration to revert"},
		{"source missing", errSourceMissing, "migration source unavailable"},
		{"no revert command", errNoRevertCommand, "schema revert command unavailable"},
		{"source image", errSourceImage, "source image unavailable"},
		{"source not pinned", errSourceNotPinned, "source image is not pinned"},
		{"target missing", errTargetMissing, "schema revert target unavailable"},
		{"no earlier release", errNoEarlierRelease, "rollback release unavailable"},
		{"revert compose", errRevertCompose, "schema revert cannot roll back to a Compose release"},
		{"release retired", errReleaseRetired, "rollback release is outside retained history; choose a release from kedgr history"},
		{"newer release", errNewerRelease, "a newer release followed the migration; use --to"},
		{"bad revert command", errBadRevertCommand, "invalid schema revert command"},
		{"admin required", errAdminRequired, "schema revert requires administrator access"},
		{"not recovering", errNotRecovering, "operation is not waiting for recovery"},
		{"resolve admin", errResolveAdmin, "resolving recovery requires administrator access"},
	}

	seenCodes := make(map[reason.Code]string, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.r.IsZero() {
				t.Fatalf("reason is zero")
			}
			if tc.r.Text() != tc.want {
				t.Fatalf("Text() = %q, want %q", tc.r.Text(), tc.want)
			}
			if !tc.r.FitsExplanation() {
				t.Fatalf("Text() %q does not fit 300-byte explanation limit", tc.r.Text())
			}
			if prev, dup := seenCodes[tc.r.Code()]; dup {
				t.Fatalf("duplicate code %q (already used by %q)", tc.r.Code(), prev)
			}
			seenCodes[tc.r.Code()] = tc.name
			if !errors.Is(tc.r, tc.r) {
				t.Fatalf("errors.Is(%q, self) = false", tc.r.Code())
			}
			if got, ok := reason.From(tc.r); !ok || got != tc.r {
				t.Fatalf("reason.From = (%+v, %v), want %+v", got, ok, tc.r)
			}
		})
	}

	t.Run("adoption volume change constructor and fallback", func(t *testing.T) {
		valid := reason.AdoptionVolumeChange("legacy_data")
		if valid.Code() != reason.AdoptVolumeChange || valid.Text() != "adoption would change volume legacy_data; align the manifest first" || !valid.FitsExplanation() {
			t.Fatalf("valid volume change = %+v", valid)
		}
		if prev, dup := seenCodes[valid.Code()]; dup {
			t.Fatalf("volume change code %q collides with %q", valid.Code(), prev)
		}
		invalid := reason.AdoptionVolumeChange("../bad name")
		if invalid != errAdoptVolumeMismatch || strings.Contains(invalid.Text(), "bad name") {
			t.Fatalf("invalid volume change = %+v, want %+v", invalid, errAdoptVolumeMismatch)
		}
	})
}

func TestImageTupleKeepsDockerErrorSeparateAndMapsStepByCode(t *testing.T) {
	const canary = "private-docker-socket-canary"
	f := &failureReasonEngine{positiveEngine: &positiveEngine{}, imageErr: errors.New(canary)}
	c := &Controller{Engine: f, Hosts: hostOf(f), Store: openStore(t), Environment: "test"}
	_, gotReason, gotErr := c.ensureOn(t.Context(), pullTarget{nodeHost: nodeHost{Host: f}}, "ghcr.io/acme/web@sha256:"+strings.Repeat("a", 64), nil, false)
	if gotErr == nil || !strings.Contains(gotErr.Error(), canary) {
		t.Fatalf("expected raw Docker error in 3rd result, got %v", gotErr)
	}
	if gotReason.Code() != reason.ImageInspectionFailed || gotReason.Text() != "image inspection failed" || strings.Contains(gotReason.Text(), canary) {
		t.Fatalf("reason = %+v, want ImageInspectionFailed without canary", gotReason)
	}
	if step := imageFailureStep(gotReason); step != stepDeployImageInspect {
		t.Fatalf("imageFailureStep(%+v) = %v, want stepDeployImageInspect", gotReason, step)
	}
	// Unknown / zero reason falls back to stepDeployImagePrepare even if another code is passed.
	if step := imageFailureStep(reason.Fixed(reason.DeployPlan)); step != stepDeployImagePrepare {
		t.Fatalf("imageFailureStep(DeployPlan) = %v, want stepDeployImagePrepare", step)
	}
	// A different code carrying the same text cannot match an image step by text.
	if rec, err := reason.Restore(reason.WorkloadSecretAbsent, reason.DeployPlan, "image pull failed", reason.Fixed(reason.DeployPlan).Text(), ""); err != nil {
		t.Fatalf("Restore failed to build synthetic text-lookalike reason: %v", err)
	} else if step := imageFailureStep(rec.Category()); step != stepDeployImagePrepare {
		t.Fatalf("imageFailureStep(code=%q text=%q) = %v, want stepDeployImagePrepare", rec.Category().Code(), rec.Category().Text(), step)
	}
	if step := imageFailureStep(reason.Fixed(reason.ImagePullFailed)); step != stepDeployImagePull {
		t.Fatalf("imageFailureStep(ImagePullFailed) = %v, want stepDeployImagePull", step)
	}
	if step := imageFailureStep(reason.Fixed(reason.ImageProvenanceFailed)); step != stepDeployImageProvenance {
		t.Fatalf("imageFailureStep(ImageProvenanceFailed) = %v, want stepDeployImageProvenance", step)
	}
}
