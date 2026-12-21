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
	return string(f.logs), false, nil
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

func TestRestoreUsesManifestCheckCommandTarget(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "restore.go", nil, 0)
	if err != nil {
		t.Fatalf("parse restore.go: %v", err)
	}
	foundCall := false
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if ok && sel.Sel.Name == "CheckCommandTarget" {
			foundCall = true
		}
		return true
	})
	if !foundCall {
		t.Fatal("restore.go must call Manifest.CheckCommandTarget rather than duplicating command-target validation")
	}
}
