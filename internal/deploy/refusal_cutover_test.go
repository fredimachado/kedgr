package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/tools/go/packages"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/session"
	"kedgr/internal/state"
)

type singlePkgImporter struct {
	path string
	pkg  *types.Package
}

func (i singlePkgImporter) Import(path string) (*types.Package, error) {
	if path == i.path {
		return i.pkg, nil
	}
	return nil, errors.New("unexpected import " + path)
}

func TestRefusalCannotBeBuiltFromAString(t *testing.T) {
	t.Run("type_forbids_string_conversion", func(t *testing.T) {
		cfg := &packages.Config{Mode: packages.NeedName | packages.NeedTypes}
		pkgs, err := packages.Load(cfg, ".")
		if err != nil {
			t.Fatalf("load deploy package: %v", err)
		}
		if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
			t.Fatalf("load deploy package errors: %v", pkgs)
		}
		deployPkg := pkgs[0].Types
		obj := deployPkg.Scope().Lookup("Refusal")
		if obj == nil {
			t.Fatal("deploy.Refusal not found")
		}
		if types.ConvertibleTo(types.Typ[types.String], obj.Type()) {
			t.Fatalf("string must not be convertible to deploy.Refusal (got %s)", obj.Type())
		}
		for name, src := range map[string]string{
			"literal": `package probe
import "kedgr/internal/deploy"
var _ deploy.Refusal = deploy.Refusal("x")
`,
			"variable": `package probe
import "kedgr/internal/deploy"
func f(s string) deploy.Refusal { return deploy.Refusal(s) }
`,
		} {
			t.Run(name, func(t *testing.T) {
				fset := token.NewFileSet()
				file, err := parser.ParseFile(fset, name+".go", src, 0)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				tcfg := types.Config{Importer: singlePkgImporter{path: deployPkg.Path(), pkg: deployPkg}}
				if _, err := tcfg.Check("probe", fset, []*ast.File{file}, nil); err == nil {
					t.Fatalf("expected type error converting string to deploy.Refusal in %s", name)
				}
			})
		}
	})

	t.Run("refusedRun_rejects_plain_error_lookalike", func(t *testing.T) {
		plain := errors.New(errRunCommand.Error())
		out, err := refusedRun(jobs.Outcome{}, plain)
		if !errors.Is(err, plain) {
			t.Fatalf("refusedRun(plain) err = %v, want %v", err, plain)
		}
		if !out.Refusal.IsZero() {
			t.Fatalf("refusedRun(plain) recorded refusal %+v", out.Refusal)
		}
		out, err = refusedRun(jobs.Outcome{}, errRunCommand)
		if err != nil {
			t.Fatalf("refusedRun(errRunCommand) err = %v, want nil", err)
		}
		if out.Refusal.Code() != reason.RunCommandRequired || out.Detail != errRunCommand.Error() {
			t.Fatalf("refusedRun(errRunCommand) = (%s, %q)", out.Refusal.Code(), out.Detail)
		}
	})

	t.Run("stageCompose_plain_error_uses_fallback", func(t *testing.T) {
		s := openDurableStore(t)
		_ = s.Close()
		c := &Controller{
			Store:       s,
			Environment: "prod",
		}
		req := Request{
			DeployRequest: api.DeployRequest{
				App:         "web",
				ComposeFile: "services:\n  web:\n    image: nginx:1\n",
				Manifest: manifest.Manifest{
					Project: "proj",
					Network: "overlay",
					Apps: map[string]manifest.App{
						"web": {
							Kind: "compose",
							Env:  manifest.Env{Secret: []manifest.SecretVar{{Var: "DB_URL", Secret: "DB_URL"}}},
						},
					},
				},
			},
		}
		_, err := c.stageCompose(context.Background(), t.TempDir(), req)
		if !errors.Is(err, errComposeEnv) {
			t.Fatalf("stageCompose plain error = %v, want %v", err, errComposeEnv)
		}
	})

	t.Run("removeProjectVolumes_plain_error_uses_fallback", func(t *testing.T) {
		s := openDurableStore(t)
		ctx := context.Background()
		op, _, err := s.Admit(ctx, state.Admission{RequestID: "rem-plain", ActorID: "admin", Kind: "remove", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		eng := &projectNetworkErrHost{positiveEngine: &positiveEngine{}, err: errors.New("server b is unreachable")}
		c := &Controller{
			Store:       s,
			Environment: "prod",
			StateDir:    t.TempDir(),
			Engine:      eng,
			Hosts:       hostOf(eng),
			Compose:     &composeRunErrHost{err: errors.New("server b is unreachable")},
		}
		dir := t.TempDir()
		site := composeSite{
			composeHost: &composeRunErrHost{err: errors.New("server b is unreachable")},
			host:        eng,
			server:      "b",
			dir:         dir,
		}
		journal := 0
		_, err = c.removeProjectVolumes(ctx, op.ID, site, "proj-prod-web", false, &journal)
		if !errors.Is(err, errRemoveCompose) {
			t.Fatalf("removeProjectVolumes plain error = %v, want %v", err, errRemoveCompose)
		}
	})

	t.Run("runRun_prepare_and_placement_plain_errors_use_fallback", func(t *testing.T) {
		c, _, _ := runFixtureWithStore(t, runManifest("main"), openDurableStore(t))
		c.Engine = &networkErrEngine{positiveEngine: &positiveEngine{}, err: errors.New("secret TOKEN is not set")}
		op, _, err := admit(t, c, context.Background(), runAdmin, runRequest("r-plain-prep", "true"))
		if err != nil {
			t.Fatal(err)
		}
		got := waitOperation(t, c, op.ID)
		if got.State != "failed" || got.Err != errRunPrepare.Error() {
			t.Fatalf("runRun prepare plain error = (%s, %q), want %q", got.State, got.Err, errRunPrepare.Error())
		}

		badMount := runManifest("main")
		r := badMount.Apps["web"].Roles["main"]
		r.Volumes = []string{"bad-mount-without-colon"}
		badMount.Apps["web"].Roles["main"] = r
		c2, _, _ := runFixtureWithStore(t, badMount, openDurableStore(t))
		op2, _, err := admit(t, c2, context.Background(), runAdmin, runRequest("r-plain-place", "true"))
		if err != nil {
			t.Fatal(err)
		}
		got2 := waitOperation(t, c2, op2.ID)
		if got2.State != "failed" || got2.Err != errRunPrepare.Error() {
			t.Fatalf("runRun placement plain error = (%s, %q), want %q", got2.State, got2.Err, errRunPrepare.Error())
		}
	})

	t.Run("openRunSession_plain_error_uses_fallback", func(t *testing.T) {
		c, _, _ := runFixtureWithStore(t, runManifest("main"), openDurableStore(t))
		c.Engine = &networkErrEngine{positiveEngine: &positiveEngine{}, err: errors.New("secret TOKEN is not set")}
		_, err := c.OpenSession(context.Background(), runAdmin, session.Request{Kind: "run", App: "web", Command: []string{"true"}})
		if !errors.Is(err, errRunPrepare) {
			t.Fatalf("OpenSession(run) prepare plain error = %v, want %v", err, errRunPrepare)
		}

		badMount := runManifest("main")
		r := badMount.Apps["web"].Roles["main"]
		r.Volumes = []string{"bad-mount-without-colon"}
		badMount.Apps["web"].Roles["main"] = r
		c2, _, _ := runFixtureWithStore(t, badMount, openDurableStore(t))
		_, err = c2.OpenSession(context.Background(), runAdmin, session.Request{Kind: "run", App: "web", Command: []string{"true"}})
		if !errors.Is(err, errRunPrepare) {
			t.Fatalf("OpenSession(run) placement plain error = %v, want %v", err, errRunPrepare)
		}
	})

	t.Run("openExecSession_plain_error_uses_fallback", func(t *testing.T) {
		c, _, _ := runFixtureWithStore(t, runManifest("main"), openDurableStore(t))
		c.Engine = &serviceTasksErrEngine{positiveEngine: &positiveEngine{}, err: errors.New("app is not deployed")}
		_, err := c.OpenSession(context.Background(), runAdmin, session.Request{Kind: "exec", App: "web", Command: []string{"true"}})
		if !errors.Is(err, errSessionTarget) {
			t.Fatalf("OpenSession(exec) plain error = %v, want %v", err, errSessionTarget)
		}
	})
}

type composeRunErrHost struct {
	err error
}

func (h *composeRunErrHost) Run(context.Context, engine.ComposeRun) ([]byte, []byte, error) {
	return nil, nil, h.err
}

func (h *composeRunErrHost) RunCompose(context.Context, engine.ComposeRun) ([]byte, []byte, error) {
	return nil, nil, h.err
}

type projectNetworkErrHost struct {
	*positiveEngine
	err error
}

func (h *projectNetworkErrHost) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return nil, nil
}

func (h *projectNetworkErrHost) VolumeExists(context.Context, string) (bool, error) {
	return false, nil
}

func (h *projectNetworkErrHost) ProjectNetworks(context.Context, string) ([]string, error) {
	return nil, h.err
}

type networkErrEngine struct {
	*positiveEngine
	err error
}

func (e *networkErrEngine) InspectNetwork(context.Context, string) (engine.Network, error) {
	return engine.Network{}, e.err
}

type serviceTasksErrEngine struct {
	*positiveEngine
	err error
}

func (e *serviceTasksErrEngine) ServiceTasks(context.Context, string) ([]engine.ServiceTask, error) {
	return nil, e.err
}

type runWaitErrFake struct {
	*runFake
	waitErr error
	logsErr error
}

func (f *runWaitErrFake) WaitContainer(_ context.Context, _ string) (int, error) {
	f.log("wait")
	return 0, f.waitErr
}

func (f *runWaitErrFake) DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error) {
	return engine.ContainerDiagnosis{}, context.DeadlineExceeded
}

func (f *runWaitErrFake) LogTail(context.Context, string, int, int) (string, bool, error) {
	f.log("tail")
	return string(f.logs), false, f.logsErr
}

func TestOneOffTimeoutUsesTypedFlag(t *testing.T) {
	t.Run("text_containing_timed_out_without_flag_is_not_timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			base := newRunFake()
			fake := &runWaitErrFake{
				runFake: base,
				waitErr: errors.New("docker disconnected"),
				logsErr: context.DeadlineExceeded,
			}
			s := openDurableStore(t)
			c, _, _ := runFixtureWithStore(t, runManifest("main"), s)
			c.Engine = fake
			c.Hosts = hostOf(fake)
			req := runRequest("r-fake-timeout", "sleep", "1")
			req.Timeout = "5s"
			op, _, err := admit(t, c, context.Background(), runAdmin, req)
			if err != nil {
				t.Fatal(err)
			}
			got := waitOperation(t, c, op.ID)
			if got.State != "failed" {
				t.Fatalf("state = %s, want failed", got.State)
			}
			if strings.HasPrefix(got.Err, "run timed out after ") {
				t.Fatalf("non-timeout error with 'timed out' text was classified as timeout: err=%q reason=%q", got.Err, got.Reason)
			}
			if got.Err != "one-off outcome uncertain" {
				t.Fatalf("err = %q, want %q", got.Err, "one-off outcome uncertain")
			}
		})
	})

	// The capture notes precede the timeout in the diagnostic's error, so its text does not start with the timeout.
	t.Run("timeout_with_a_failed_log_read_reports_limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			fake := &runWaitErrFake{
				runFake: newRunFake(),
				waitErr: context.DeadlineExceeded,
				logsErr: errors.New("docker disconnected"),
			}
			c, _, _ := runFixtureWithStore(t, runManifest("main"), openDurableStore(t))
			c.Engine = fake
			c.Hosts = hostOf(fake)
			req := runRequest("r-timeout-no-log", "sleep", "30")
			req.Timeout = "5s"
			op, _, err := admit(t, c, context.Background(), runAdmin, req)
			if err != nil {
				t.Fatal(err)
			}
			got := waitOperation(t, c, op.ID)
			if calls := fake.callList(); !strings.Contains(calls, "tail") {
				t.Fatalf("calls %s, want a log read", calls)
			}
			if got.State != "failed" || got.Err != "run timed out after 5s" {
				t.Fatalf("outcome = (%s, %q), want (failed, %q)", got.State, got.Err, "run timed out after 5s")
			}
		})
	})

	t.Run("real_timeout_reports_limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, f, _ := runFixtureWithStore(t, runManifest("main"), openDurableStore(t))
			f.block = true
			release := make(chan struct{})
			f.release = release
			req := runRequest("r-real-timeout", "sleep", "30")
			req.Timeout = "2s"
			start := time.Now()
			op, _, err := admit(t, c, context.Background(), runAdmin, req)
			t.Cleanup(func() { close(release) })
			if err != nil {
				t.Fatal(err)
			}
			got := waitOperation(t, c, op.ID)
			if elapsed := time.Since(start); elapsed != 2*time.Second {
				t.Fatalf("elapsed = %v, want 2s", elapsed)
			}
			if got.State != "failed" || got.Err != "run timed out after 2s" {
				t.Fatalf("outcome = (%s, %q), want (failed, %q)", got.State, got.Err, "run timed out after 2s")
			}
		})
	})
}

func TestFixedCategoryPrivacyMatchesLegacyOutwardProjection(t *testing.T) {
	// Synchronous HTTP Refusal categories that operationError historically returned verbatim
	// rather than masking through safeOperationError.
	syncRefusalCategories := map[reason.Code]bool{
		reason.SessionTargetUnavailable:      true,
		reason.AdminRequired:                 true,
		reason.AgentStopping:                 true,
		reason.SessionEndedOpening:           true,
		reason.RunPreflightFailed:            true,
		reason.RegistryCredentialUnavailable: true,
		reason.SavedReleaseInvalid:           true,
		reason.LogDriverUnavailable:          true,
	}

	privateCount := 0
	for _, code := range reason.FixedCodes() {
		r := reason.Fixed(code)
		if r.Step() || r.Actionable() || r.Evidence() || code == reason.OperationFailed {
			continue
		}
		if syncRefusalCategories[code] {
			if r.PublicText() != r.Text() {
				t.Errorf("%s (%q): sync refusal category must not mask PublicText (got %q)", code, r.Text(), r.PublicText())
			}
			continue
		}
		legacy := LegacyOperationError(r.Text())
		if legacy == "operation failed" {
			privateCount++
			if r.PublicText() != "operation failed" {
				t.Errorf("%s: stored text %q masks to %q in LegacyOperationError, but PublicText() = %q (mark private: true)", code, r.Text(), legacy, r.PublicText())
			}
			if r.Text() == "" || r.Text() == "operation failed" {
				t.Errorf("%s: private category lost stored diagnostic text %q", code, r.Text())
			}
		} else if r.PublicText() != r.Text() {
			t.Errorf("%s (%q): LegacyOperationError keeps %q, but PublicText() = %q", code, r.Text(), legacy, r.PublicText())
		}
	}
	if privateCount < 6 {
		t.Fatalf("checked only %d private fixed categories; expected at least 6", privateCount)
	}
}

// codesAfterLegacyFreeze names the operation-visible codes added after the legacy vocabulary was frozen. No legacy row holds
// their texts, so the frozen rules must not know them.
var codesAfterLegacyFreeze = map[reason.Code]bool{
	reason.CloudflareAccountUnknown:  true,
	reason.CloudflareAccountConflict: true,
	reason.HandoffReplicaOffPin:      true,
	reason.HandoffImagesUnconfirmed:  true,
	reason.HandoffPurgeInterrupted:   true,
	reason.ConnectorUnconfirmed:      true,
	reason.ScaleHealthUnavailable:    true,
}

// actionableSinceLegacyFreeze names codes that live as categories in the frozen legacy
// vocabulary, so old text-only rows may still hold their text as a category, while new
// failures store the same wording as actionable advice. Remove an entry when the live
// code no longer needs that exception from the base PublicMessage rule.
var actionableSinceLegacyFreeze = map[reason.Code]bool{
	reason.UnitRemovalFailed: true,
}

func TestCodesAfterLegacyFreezeStayOutOfLegacyVocabulary(t *testing.T) {
	for code := range codesAfterLegacyFreeze {
		r := reason.Fixed(code)
		if PublicMessage(r.Text()) {
			t.Errorf("%s: PublicMessage accepts %q", code, r.Text())
		}
		if got := LegacyOperationError(r.Text()); got != "operation failed" {
			t.Errorf("%s: LegacyOperationError(%q) = %q, want it masked", code, r.Text(), got)
		}
		category, explanation := OperationMessages(state.Operation{State: "failed", Public: reason.RecordOf(r, r)})
		if category != r.Text() || explanation != r.Text() {
			t.Errorf("%s: a typed record shows (%q, %q), want %q twice", code, category, explanation, r.Text())
		}
	}
}

// TestStoredOperationCategoryVisibilityMatchesBaseRule freezes the 1572f640 stored-operation
// category rule (the 62-entry switch in safeOperationError plus PublicMessage) and asserts
// that every fixed category shown by OperationMessages was accepted by that rule, while every
// other fixed category masks to "operation failed" as a stored operation error. It leaves out
// codesAfterLegacyFreeze.
func TestStoredOperationCategoryVisibilityMatchesBaseRule(t *testing.T) {
	baseSafeOperationErrors := map[string]bool{
		"pre-deploy command failed":                         true,
		"one-off outcome uncertain":                         true,
		"post-deploy command failed":                        true,
		"post-deploy command outcome uncertain":             true,
		"rollout recovery required":                         true,
		"rollout failed and was cleaned up":                 true,
		"rollback release unavailable":                      true,
		"schema revert unavailable":                         true,
		"schema revert failed":                              true,
		"schema revert did not reach target":                true,
		"schema revert outcome uncertain":                   true,
		"operation interrupted and cleaned up":              true,
		"post-deploy completion was interrupted":            true,
		"unsupported recovery step":                         true,
		"one-off recovery required":                         true,
		"verified release requires inspection":              true,
		"service recovery required":                         true,
		"service update requires recovery":                  true,
		"service health requires recovery":                  true,
		"service drain requires recovery":                   true,
		"service journal requires recovery":                 true,
		"exec outcome uncertain":                            true,
		"exec returned nonzero":                             true,
		"deployment preflight failed":                       true,
		"image pull failed":                                 true,
		"unsafe or incompatible service":                    true,
		"service name is unavailable":                       true,
		"recovery resolved by admin":                        true,
		"Docker unavailable":                                true,
		"image inventory unavailable":                       true,
		"container inventory unavailable":                   true,
		"service inventory unavailable":                     true,
		"container image unknown":                           true,
		"service image unknown":                             true,
		"release history unavailable":                       true,
		"hook inventory unavailable":                        true,
		"bound service unavailable":                         true,
		"invalid bound service":                             true,
		"bound service ownership changed":                   true,
		"prior service health cannot be verified":           true,
		"prior image identity unavailable":                  true,
		"prior image is not pinned":                         true,
		"prior image credential unavailable":                true,
		"removing managed roles unavailable":                true,
		"role preflight failed":                             true,
		"image inspection failed":                           true,
		"image provenance recording failed":                 true,
		"adoption preflight failed":                         true,
		"migration source journal failed":                   true,
		"Cloudflare API token secret unavailable":           true,
		"Cloudflare token check failed":                     true,
		"Cloudflare unavailable":                            true,
		"tunnel is not remotely managed":                    true,
		"ingress hostname conflict":                         true,
		"ingress publish failed":                            true,
		"managed ingress is not configured":                 true,
		"tunnel token unavailable":                          true,
		"tunnel token removal failed":                       true,
		"connector removal failed":                          true,
		"ingress state recording failed":                    true,
		"managed ingress is not applied; run ingress apply": true,
		"managed ingress changed; run ingress apply":        true,
	}

	maskedCount := 0
	for _, code := range reason.FixedCodes() {
		r := reason.Fixed(code)
		if r.Step() || r.Evidence() || code == reason.OperationFailed || codesAfterLegacyFreeze[code] {
			continue
		}
		exp := reason.Fixed(reason.DeployPlan)
		if r.Actionable() && r.FitsExplanation() {
			exp = r
		}
		rec := reason.RecordOf(r, exp)
		if rec.IsZero() {
			t.Fatalf("%s: could not build test record", code)
		}
		gotCat, _ := OperationMessages(state.Operation{State: "failed", Public: rec})
		baseAllowed := baseSafeOperationErrors[r.Text()] || PublicMessage(r.Text())
		if !baseAllowed {
			maskedCount++
			if gotCat != "operation failed" {
				t.Errorf("%s (%q): not accepted by base stored-operation rule, but OperationMessages returned %q", code, r.Text(), gotCat)
			}
		} else if gotCat != r.Text() {
			t.Errorf("%s (%q): accepted by base stored-operation rule, but OperationMessages returned %q", code, r.Text(), gotCat)
		}
	}
	if maskedCount == 0 {
		t.Fatal("expected masked stored-operation categories")
	}
}

func TestRestoreCommandTargetContract(t *testing.T) {
	one := 1
	m := manifest.Manifest{
		Project: "proj",
		Network: "overlay",
		Apps: map[string]manifest.App{
			"single": {
				Kind:  "image",
				Image: "example/single",
				Roles: map[string]manifest.Role{"main": {Replicas: &one}},
			},
			"multi": {
				Kind:  "image",
				Image: "example/multi",
				Roles: map[string]manifest.Role{
					"web":    {Replicas: &one},
					"worker": {Replicas: &one},
				},
			},
			"db": {
				Kind: "compose",
				File: "compose.yaml",
			},
		},
	}

	t.Run("manifest_classifications_and_precedence", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			app     string
			role    string
			service string
			want    manifest.CommandTargetProblem
		}{
			{"single_role_default_ok", "single", "", "", manifest.CommandTargetOK},
			{"multi_role_named_ok", "multi", "web", "", manifest.CommandTargetOK},
			{"compose_service_ok", "db", "", "postgres", manifest.CommandTargetOK},
			{"missing_app_beats_role_and_service", "ghost", "web", "postgres", manifest.CommandTargetAppMissing},
			{"role_and_service_beats_compose_role", "db", "web", "postgres", manifest.CommandTargetRoleAndService},
			{"role_and_service_beats_image_service", "multi", "nope", "postgres", manifest.CommandTargetRoleAndService},
			{"compose_with_role", "db", "web", "", manifest.CommandTargetUseServiceForCompose},
			{"image_with_service", "single", "", "postgres", manifest.CommandTargetUseRoleForImage},
			{"image_with_unknown_role", "multi", "nope", "", manifest.CommandTargetRoleUnknown},
			{"multi_role_omitted", "multi", "", "", manifest.CommandTargetRoleRequired},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := m.CheckCommandTarget(tc.app, tc.role, tc.service); got != tc.want {
					t.Fatalf("CheckCommandTarget(%q, %q, %q) = %v, want %v", tc.app, tc.role, tc.service, got, tc.want)
				}
			})
		}
	})

	t.Run("restoreJob_refusals_and_precedence", func(t *testing.T) {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name     string
			app      string
			role     string
			service  string
			wantCode reason.Code
			wantText string
		}{
			{"role_and_service_precedence_over_compose", "db", "web", "postgres", reason.CommandRoleOrServiceOnly, "name a role or a service, not both"},
			{"role_and_service_precedence_over_unknown_role", "multi", "nope", "postgres", reason.CommandRoleOrServiceOnly, "name a role or a service, not both"},
			{"compose_with_role", "db", "web", "", reason.CommandServiceForCompose, "use service for a Compose app"},
			{"image_with_service", "single", "", "postgres", reason.CommandRoleForImage, "use role for an image app"},
			{"unknown_role", "multi", "nope", "", reason.RunRoleUnknown, "role is not a role of the app"},
			{"multi_role_omitted", "multi", "", "", reason.CommandRoleRequired, "role required for an app with several roles"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := openDurableStore(t)
				ctx := context.Background()
				op, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-" + tc.name, ActorID: "admin", Kind: "deploy", App: tc.app, PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: tc.app, Digest: runDigest, Tag: "v1", Manifest: raw}}); err != nil {
					t.Fatal(err)
				}
				c := &Controller{Store: s, Environment: "prod", Engine: &positiveEngine{}, Hosts: hostOf(&positiveEngine{})}
				_, _, err = c.restoreJob(ctx, Request{DeployRequest: api.DeployRequest{
					App:     tc.app,
					Role:    tc.role,
					Service: tc.service,
					Command: []string{"psql"},
				}})
				r, ok := reason.From(err)
				if !ok || r.Code() != tc.wantCode || r.Text() != tc.wantText {
					t.Fatalf("restoreJob(%s) = (%v, %+v), want (%s, %q)", tc.name, err, r, tc.wantCode, tc.wantText)
				}
			})
		}

		// Direct translation of CommandTargetAppMissing (restoreJob returns errRunNotDeployed earlier if app not in release).
		if r, refused := commandTargetReason(manifest.CommandTargetAppMissing); !refused || r.Code() != reason.CommandAppNotInManifest || r.Text() != "app is not in the manifest" {
			t.Fatalf("commandTargetReason(AppMissing) = (%+v, %v)", r, refused)
		}
	})
}
