package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type failingNetworkPlacementEngine struct {
	*placementEngine
}

func (e failingNetworkPlacementEngine) InspectNetwork(context.Context, string) (engine.Network, error) {
	return engine.Network{}, errors.New("network unavailable")
}

// runPublicReasonDeploy executes one admitted deploy synchronously on the
// controller without real-time waits.
func runPublicReasonDeploy(t *testing.T, c *Controller, actor Actor, req Request) state.Operation {
	t.Helper()
	ctx := t.Context()
	op, _, err := c.Store.Admit(ctx, state.Admission{
		RequestID:     "public-reason-probe",
		ActorID:       actor.ID,
		Kind:          req.admissionKind(),
		App:           req.App,
		PublicRequest: []byte(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	c.execute(ctx, op, actor, req)
	got, err := c.Store.Operation(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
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

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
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

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		const want = "secret REG_PASS is a registry password, not a workload secret"
		assertFailureSurfaces(t, s, got, want, want, reason.WorkloadSecretRegistryPassword, reason.WorkloadSecretRegistryPassword, "deployment workload secrets")
	})

	t.Run("managed Cloudflare credential used as workload secret", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		installManagedCloudflare(t, s, "CF_TOKEN", "acct-1", []string{"zone-1"}, "cf-secret-canary")
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}

		req := failureProbeRequest()
		app := req.Manifest.Apps["web"]
		app.Env.Secret = []manifest.SecretVar{{Var: "DATABASE_URL", Secret: "CF_TOKEN"}}
		req.Manifest.Apps["web"] = app

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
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

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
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

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		assertFailureSurfaces(t, s, got, "deployment preflight failed", "deploy failed before the rollout: deployment plan", reason.DeployPreflightFailed, reason.DeployPlan, "deployment workload secrets")
		if strings.Contains(got.Err, "is not set") || strings.Contains(got.Reason, "is not set") || strings.Contains(got.Err, "corrupted-private-host") {
			t.Fatalf("store failure misreported: err=%q reason=%q", got.Err, got.Reason)
		}
	})

	t.Run("plain error lookalike stays generic preflight", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		c := &Controller{
			Engine:      f,
			Hosts:       hostOf(f),
			Store:       s,
			Environment: "test",
			rolloutHold: zeroTestRolloutHold(),
			planHook: func(context.Context, Request) error {
				return errors.New("secret LATE_DB is not set")
			},
		}

		req := failureProbeRequest()
		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		assertFailureSurfaces(t, s, got, "deployment preflight failed", "deploy failed before the rollout: deployment plan", reason.DeployPreflightFailed, reason.DeployPlan, "deployment workload secrets")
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

	t.Run("post-pull inspect preserves Docker error in third result", func(t *testing.T) {
		sentinel := errors.New("post-pull-inspect-sentinel")
		pf := &failureReasonEngine{
			positiveEngine: &positiveEngine{},
			imageMisses:    1,
			imageErr:       sentinel,
		}
		pc := &Controller{Engine: pf, Hosts: hostOf(pf), Store: openStore(t), Environment: "test"}
		_, gotReason, gotErr := pc.ensureOn(t.Context(), pullTarget{nodeHost: nodeHost{Host: pf}}, "ghcr.io/acme/web@sha256:"+strings.Repeat("a", 64), nil, false)
		if !errors.Is(gotErr, sentinel) {
			t.Fatalf("post-pull inspect err = %v, want sentinel %v", gotErr, sentinel)
		}
		if gotReason != reason.Fixed(reason.ImageInspectionFailed) || strings.Contains(gotReason.Text(), sentinel.Error()) {
			t.Fatalf("post-pull inspect reason = %+v, want fixed ImageInspectionFailed without sentinel text", gotReason)
		}
	})
}

func TestLongUnlabelledVolumeKeepsBoundedStepReason(t *testing.T) {
	vol := "Data_" + strings.Repeat("v", 27)
	refuse := "app web: volume proj-test_" + vol + ` on server d was not created by Kedgr and may hold this app's data; Kedgr will not place the app on b. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
	if len(refuse) <= reason.MaxExplanationBytes {
		t.Fatalf("fixture length = %d, want > %d", len(refuse), reason.MaxExplanationBytes)
	}
	c, _, hs := placementCluster(t)
	hs.volumes = map[string]map[string]string{"d": {"proj-test_" + vol: "unlabelled"}}
	req := Request{DeployRequest: api.DeployRequest{
		RequestID: "long-unlabelled-volume",
		App:       "web",
		Version:   "sha256:" + strings.Repeat("b", 64),
		Manifest:  placedManifest(onServer("b"), true, vol+":/data"),
	}}
	op, _, err := c.Admit(t.Context(), Actor{ID: "admin", Admin: true}, req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if err := c.Drain(t.Context()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	got, err := c.Store.Operation(t.Context(), op.ID)
	if err != nil {
		t.Fatalf("Operation: %v", err)
	}
	wantStep := reason.Fixed(reason.DeployPlan).Text()
	if got.State != "failed" || got.Err != refuse {
		t.Fatalf("operation state=%q err=%q; want failed %q", got.State, got.Err, refuse)
	}
	if got.Reason != wantStep || len(got.Reason) > reason.MaxExplanationBytes {
		t.Fatalf("operation reason=%q (len %d); want fixed step %q (<= %d bytes)", got.Reason, len(got.Reason), wantStep, reason.MaxExplanationBytes)
	}
	if got.Public.Category().Code() != reason.PlacementUnlabelledPlace || got.Public.Reason().Code() != reason.DeployPlan {
		t.Fatalf("operation Public = (%q, %q); want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.PlacementUnlabelledPlace, reason.DeployPlan)
	}
}

func TestDeploymentRefusalPrecedence(t *testing.T) {
	seedStateful := func(t *testing.T, s *state.Store, reqID string, retain *int) int64 {
		t.Helper()
		ctx := t.Context()
		req := failureProbeRequest()
		req.Manifest.Apps["web"] = manifest.App{
			Kind:     "compose",
			File:     "compose.yml",
			Stateful: true,
			Deploy:   manifest.Deploy{Retain: retain},
		}
		raw, err := json.Marshal(req.Manifest)
		if err != nil {
			t.Fatal(err)
		}
		op, _, err := s.Admit(ctx, state.Admission{RequestID: reqID, ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: "docker.io/example/web@" + req.Version, Manifest: raw}}); err != nil {
			t.Fatal(err)
		}
		rel, err := s.Applied(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		designated, err := s.IsStateful(ctx, "web")
		if err != nil || !designated {
			t.Fatalf("IsStateful(web) = (%v, %v), want (true, nil)", designated, err)
		}
		return rel.ID
	}

	t.Run("keep-version change beats stateful, placement, and role health", func(t *testing.T) {
		c, _, _ := placementCluster(t)
		seedStateful(t, c.Store, "seed-stateful", nil)
		seedRelease(t, c.Store, "r1", "example/web@"+keepDigest("a"))
		seedRelease(t, c.Store, "r2", "example/web@"+keepDigest("b"))

		m := placedManifest(onServer("e"), true)
		app := m.Apps["web"]
		role := app.Roles["web"]
		role.Health = nil
		app.Roles["web"] = role
		m.Apps["web"] = app
		req := Request{DeployRequest: api.DeployRequest{
			RequestID:   "prec-keep",
			App:         "web",
			KeepVersion: true,
			KeepDigest:  "example/web@" + keepDigest("a"),
			Manifest:    m,
		}}

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		want := reason.KeepChanged("web", "example/web@"+keepDigest("b"), "example/web@"+keepDigest("a")).Text()
		const wantStep = "deploy failed before the rollout: version selection"
		if got.State != "failed" || got.Err != want || got.Reason != wantStep {
			t.Fatalf("got state=%q err=%q reason=%q, want failed %q / %q", got.State, got.Err, got.Reason, want, wantStep)
		}
		if got.Public.Category().Code() != reason.DeployKeepChanged || got.Public.Reason().Code() != reason.DeployVersion {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.DeployKeepChanged, reason.DeployVersion)
		}
		cat, exp := OperationMessages(got)
		if cat != want || exp != wantStep {
			t.Fatalf("GET OperationMessages = (%q, %q), want (%q, %q)", cat, exp, want, wantStep)
		}
		hist, err := c.Store.DeployHistory(t.Context(), req.App)
		if err != nil {
			t.Fatalf("DeployHistory: %v", err)
		}
		var matched bool
		for _, h := range hist {
			if h.OperationID == got.ID {
				matched = true
				hCat, hExp := OperationMessages(state.Operation{State: h.State, Err: h.Err, Reason: h.Reason, Public: h.Public})
				if hCat != want || hExp != wantStep {
					t.Fatalf("history OperationMessages = (%q, %q), want (%q, %q)", hCat, hExp, want, wantStep)
				}
			}
		}
		if !matched {
			t.Fatalf("operation %s missing from DeployHistory", got.ID)
		}
	})

	t.Run("retired release beats stateful and plan", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}, failNetwork: 1}
		s := openStore(t)
		one := 1
		oldID := seedStateful(t, s, "seed-1", &one)
		req2 := failureProbeRequest()
		app2 := req2.Manifest.Apps["web"]
		app2.Deploy.Retain = &one
		req2.Manifest.Apps["web"] = app2
		raw, err := json.Marshal(req2.Manifest)
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-2", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "web", Digest: "docker.io/example/web@" + req2.Version, Manifest: raw}}); err != nil {
			t.Fatal(err)
		}
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}

		req := failureProbeRequest()
		req.Kind = "rollback"
		req.TargetRelease = oldID
		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		want := reason.Fixed(reason.ReleaseRetired).Text()
		if got.State != "failed" || got.Err != want || got.Reason != want {
			t.Fatalf("got state=%q err=%q reason=%q, want %q", got.State, got.Err, got.Reason, want)
		}
		if got.Public.Category().Code() != reason.ReleaseRetired || got.Public.Reason().Code() != reason.ReleaseRetired {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.ReleaseRetired, reason.ReleaseRetired)
		}
	})

	t.Run("stateful designation beats placement, plan, and reservation", func(t *testing.T) {
		c, _, _ := placementCluster(t)
		c.Reserve = func(context.Context, []state.Claim) ([]state.Claim, error) {
			return nil, ClaimConflict{Claim: state.Claim{Kind: state.ClaimService, Name: "proj-test-web-web"}}
		}
		seedStateful(t, c.Store, "seed-stateful", nil)

		req := Request{DeployRequest: api.DeployRequest{
			RequestID: "prec-stateful",
			App:       "web",
			Version:   "sha256:" + strings.Repeat("b", 64),
			Manifest:  placedManifest(onServer("e"), true),
		}}
		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		want := reason.StatefulStayCompose("web").Text()
		if got.State != "failed" || got.Err != want || got.Reason != want {
			t.Fatalf("got state=%q err=%q reason=%q, want %q", got.State, got.Err, got.Reason, want)
		}
		if got.Public.Category().Code() != reason.DeployStatefulStayCompose || got.Public.Reason().Code() != reason.DeployStatefulStayCompose {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.DeployStatefulStayCompose, reason.DeployStatefulStayCompose)
		}
	})

	t.Run("placement beats reservation and role health", func(t *testing.T) {
		c, _, _ := placementCluster(t)
		c.Reserve = func(context.Context, []state.Claim) ([]state.Claim, error) {
			return nil, ClaimConflict{Claim: state.Claim{Kind: state.ClaimService, Name: "proj-test-web-web"}}
		}
		m := placedManifest(onServer("e"), true)
		app := m.Apps["web"]
		role := app.Roles["web"]
		role.Health = nil
		app.Roles["web"] = role
		m.Apps["web"] = app
		req := Request{DeployRequest: api.DeployRequest{
			RequestID: "prec-placement",
			App:       "web",
			Version:   "sha256:" + strings.Repeat("b", 64),
			Manifest:  m,
		}}

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		want := reason.ServerNotJoined("web", "e").Text()
		if got.State != "failed" || got.Err != want || got.Reason != want {
			t.Fatalf("got state=%q err=%q reason=%q, want %q", got.State, got.Err, got.Reason, want)
		}
		if got.Public.Category().Code() != reason.PlacementServerNotJoined || got.Public.Reason().Code() != reason.PlacementServerNotJoined {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.PlacementServerNotJoined, reason.PlacementServerNotJoined)
		}
	})

	t.Run("placement beats ordinary preflight", func(t *testing.T) {
		c, pe, _ := placementCluster(t)
		c.Engine = failingNetworkPlacementEngine{pe}
		req := Request{DeployRequest: api.DeployRequest{
			RequestID: "prec-placement-preflight",
			App:       "web",
			Version:   "sha256:" + strings.Repeat("b", 64),
			Manifest:  placedManifest(onServer("e"), true),
		}}

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		want := reason.ServerNotJoined("web", "e").Text()
		if got.State != "failed" || got.Err != want || got.Reason != want {
			t.Fatalf("got state=%q err=%q reason=%q, want %q", got.State, got.Err, got.Reason, want)
		}
		if got.Public.Category().Code() != reason.PlacementServerNotJoined || got.Public.Reason().Code() != reason.PlacementServerNotJoined {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.PlacementServerNotJoined, reason.PlacementServerNotJoined)
		}
	})

	t.Run("ordinary preflight failure beats reservation, role health, and bound identity", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}, failNetwork: 1}
		s := openStore(t)
		c := &Controller{
			Engine:      f,
			Hosts:       hostOf(f),
			Store:       s,
			Environment: "test",
			rolloutHold: zeroTestRolloutHold(),
			Reserve: func(context.Context, []state.Claim) ([]state.Claim, error) {
				return nil, ClaimConflict{Claim: state.Claim{Kind: state.ClaimService, Name: "proj-test-web-web"}}
			},
		}
		req := failureProbeRequest()
		role := adoptionRole()
		role.Service = req.Manifest.ServiceName("test", "web", "web")
		f.spec = adoptedService(t, role, "json-file")
		seedFailureProbe(t, c, req, []state.Binding{{App: "web", Role: "web", Name: role.Service, ServiceID: "id", Unit: 1}})
		f.serviceID = "replacement"
		app := req.Manifest.Apps["web"]
		app.Roles["web"] = manifest.Role{}
		req.Manifest.Apps["web"] = app

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		wantReason := reason.Fixed(reason.DeployPlan).Text()
		if got.State != "failed" || got.Err != "deployment preflight failed" || got.Reason != wantReason {
			t.Fatalf("got state=%q err=%q reason=%q, want preflight / %q", got.State, got.Err, got.Reason, wantReason)
		}
		if got.Public.Category().Code() != reason.DeployPreflightFailed || got.Public.Reason().Code() != reason.DeployPlan {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.DeployPreflightFailed, reason.DeployPlan)
		}
	})

	t.Run("name reservation beats role health", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		c := &Controller{
			Engine:      f,
			Hosts:       hostOf(f),
			Store:       s,
			Environment: "test",
			rolloutHold: zeroTestRolloutHold(),
			Reserve: func(context.Context, []state.Claim) ([]state.Claim, error) {
				return nil, ClaimConflict{Claim: state.Claim{Kind: state.ClaimService, Name: "proj-test-web-web"}}
			},
		}
		req := failureProbeRequest()
		app := req.Manifest.Apps["web"]
		app.Roles["web"] = manifest.Role{}
		req.Manifest.Apps["web"] = app

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		want := reason.DockerNameTaken("proj-test-web-web").Text()
		if got.State != "failed" || got.Err != want || got.Reason != want {
			t.Fatalf("got state=%q err=%q reason=%q, want %q", got.State, got.Err, got.Reason, want)
		}
		if got.Public.Category().Code() != reason.NameTaken || got.Public.Reason().Code() != reason.NameTaken {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.NameTaken, reason.NameTaken)
		}
	})

	t.Run("role health beats bound identity", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}
		req := failureProbeRequest()
		role := adoptionRole()
		role.Service = req.Manifest.ServiceName("test", "web", "web")
		f.spec = adoptedService(t, role, "json-file")
		seedFailureProbe(t, c, req, []state.Binding{{App: "web", Role: "web", Name: role.Service, ServiceID: "id", Unit: 1}})
		// Mutate live service ID right after checkRoleModes (during ensureImage) so planRoleWork has both missing role health and bound identity mismatch.
		f.onImage = func() { f.serviceID = "replacement" }
		app := req.Manifest.Apps["web"]
		app.Roles["web"] = manifest.Role{}
		req.Manifest.Apps["web"] = app

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		want := reason.RoleHealthcheck("web", "web").Text()
		if got.State != "failed" || got.Err != want || got.Reason != want {
			t.Fatalf("got state=%q err=%q reason=%q, want %q", got.State, got.Err, got.Reason, want)
		}
		if got.Public.Category().Code() != reason.RoleHealthMissing || got.Public.Reason().Code() != reason.RoleHealthMissing {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.RoleHealthMissing, reason.RoleHealthMissing)
		}
	})

	t.Run("bound identity fails at bound identity step after role health passes", func(t *testing.T) {
		f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
		s := openStore(t)
		c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test", rolloutHold: zeroTestRolloutHold()}
		req := failureProbeRequest()
		role := adoptionRole()
		role.Service = req.Manifest.ServiceName("test", "web", "web")
		f.spec = adoptedService(t, role, "json-file")
		seedFailureProbe(t, c, req, []state.Binding{{App: "web", Role: "web", Name: role.Service, ServiceID: "id", Unit: 1}})
		// Mutate live service ID right after checkRoleModes (during ensureImage) so planRoleWork hits stepDeployBoundIdentity.
		f.onImage = func() { f.serviceID = "replacement" }

		got := runPublicReasonDeploy(t, c, Actor{ID: "admin", Admin: true}, req)
		wantReason := reason.Fixed(reason.DeployBoundIdentity).Text()
		if got.State != "failed" || got.Err != "bound service unavailable" || got.Reason != wantReason {
			t.Fatalf("got state=%q err=%q reason=%q, want bound service unavailable / %q", got.State, got.Err, got.Reason, wantReason)
		}
		if got.Public.Category().Code() != reason.BoundServiceUnavailable || got.Public.Reason().Code() != reason.DeployBoundIdentity {
			t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.BoundServiceUnavailable, reason.DeployBoundIdentity)
		}
	})
}
