package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// The worker is entered after admission, as in the preflight diagnostics tests:
// failures here must finish an operation, rather than merely refuse a request.
func finishFailureProbe(t *testing.T, c *Controller, actor Actor, req Request) state.Operation {
	t.Helper()
	ctx := context.Background()
	kind := req.admissionKind()
	if kind == "ingress" {
		req.App = manifest.ConnectorAppName
	}
	op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "failure-probe", ActorID: actor.ID, Kind: kind, App: req.App, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	switch kind {
	case "deploy", "rollback", handoffStartKind:
		c.execute(ctx, op, actor, req)
	case "ingress":
		c.finishWorker(ctx, op, c.runIngress(ctx, op, actor, req), target{})
	default:
		c.finishWorker(ctx, op, c.runOperation(ctx, op, actor, req), target{})
	}
	return waitOperation(t, c, op.ID)
}

func requireFailureReason(t *testing.T, c *Controller, got state.Operation, wantErr string) {
	t.Helper()
	if got.State != "failed" || got.Err != wantErr {
		t.Fatalf("wrong failure path: state=%q Err=%q Reason=%q; want failed Err=%q", got.State, got.Err, got.Reason, wantErr)
	}
	if got.Err == "" {
		t.Error("finished failed operation has empty Err")
	}
	if strings.TrimSpace(got.Reason) == "" {
		items, err := c.Store.Diagnostics(context.Background(), got.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Errorf("finished %s has empty Reason: Err=%q diagnostics=%d", got.Kind, got.Err, len(items))
	}
}

type failureReasonEngine struct {
	*positiveEngine
	networkCalls, failNetwork int
	imageErr, pullErr         error
	serviceErr                error
	serviceID                 string
	logErr                    error
	serviceCalls              int
	failServiceFrom           int
	onImage                   func()
	imageCalls, imageMisses   int
}

func (f *failureReasonEngine) InspectNetwork(ctx context.Context, name string) (engine.Network, error) {
	f.networkCalls++
	if f.networkCalls == f.failNetwork {
		return engine.Network{}, errors.New("private network detail")
	}
	return f.positiveEngine.InspectNetwork(ctx, name)
}

func (f *failureReasonEngine) InspectImage(ctx context.Context, ref string) (engine.Image, error) {
	f.imageCalls++
	if f.onImage != nil {
		fn := f.onImage
		f.onImage = nil
		fn()
	}
	if f.imageCalls <= f.imageMisses {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	if f.imageErr != nil {
		return engine.Image{}, f.imageErr
	}
	return f.positiveEngine.InspectImage(ctx, ref)
}

func (f *failureReasonEngine) PullImage(context.Context, string, *engine.RegistryAuth) error {
	return f.pullErr
}

func (f *failureReasonEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	f.serviceCalls++
	if f.serviceErr != nil && f.serviceCalls >= f.failServiceFrom {
		return engine.ServiceSnapshot{}, f.serviceErr
	}
	live, err := f.positiveEngine.InspectService(ctx, name)
	if f.serviceID != "" {
		live.ID = f.serviceID
	}
	return live, err
}

func (f *failureReasonEngine) LoggingDriver(context.Context) (string, error) {
	return "json-file", f.logErr
}

func failureProbeRequest() Request {
	return Request{DeployRequest: api.DeployRequest{App: "web", Version: "sha256:" + strings.Repeat("a", 64), Manifest: dockerManifest(nil)}}
}

func seedFailureProbe(t *testing.T, c *Controller, req Request, bindings []state.Binding) int64 {
	t.Helper()
	raw, err := json.Marshal(req.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "admin", Kind: "deploy", App: req.App, PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: req.App, Digest: "docker.io/example/web@" + req.Version, Manifest: raw, Bindings: bindings}}); err != nil {
		t.Fatal(err)
	}
	release, err := c.Store.Applied(ctx, req.App)
	if err != nil {
		t.Fatal(err)
	}
	return release.ID
}

func TestFailedImageOperationHasReason(t *testing.T) {
	for _, tc := range []struct {
		name, want     string
		wantReason     string
		wantCatCode    reason.Code
		wantReasonCode reason.Code
		setup          func(*testing.T, *Controller, *failureReasonEngine, *Request)
	}{
		{"keep version resolution", "deployment preflight failed", "deploy failed before the rollout: version selection", reason.DeployPreflightFailed, reason.DeployVersion, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) { req.KeepVersion = true }},
		{"rollback release", "rollback release unavailable", "", reason.RollbackNoEarlierRelease, reason.RollbackRelease, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) { req.Kind = "rollback" }},
		{"stateful designation", statefulDropBlocker("web").Text(), "", reason.DeployStatefulStayCompose, reason.DeployStatefulStayCompose, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			old := failureProbeRequest()
			app := old.Manifest.Apps["web"]
			app.Kind = "compose"
			app.Stateful = true
			old.Manifest.Apps["web"] = app
			seedFailureProbe(t, c, old, nil)
		}},
		{"deployment plan", "deployment preflight failed", "", reason.DeployPreflightFailed, reason.DeployPlan, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) { f.failNetwork = 1 }},
		{"name reservation", "deployment preflight failed", "", reason.DeployPreflightFailed, reason.DeployReservation, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			c.Reserve = func(context.Context, []state.Claim) ([]state.Claim, error) {
				return nil, errors.New("private reservation detail")
			}
		}},
		{"execution network", "deployment preflight failed", "", "", "", func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) { f.failNetwork = 2 }},
		{"execution log driver", "deployment preflight failed", "", "", "", func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			f.logErr = errors.New("private daemon detail")
		}},
		{"image inspection", "image inspection failed", "", reason.ImageInspectionFailed, reason.DeployImageInspect, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			f.imageErr = errors.New("private image detail")
		}},
		{"image pull", "image pull failed", "", reason.ImagePullFailed, reason.DeployImagePull, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			f.imageErr = &engine.StatusError{Code: 404}
			f.pullErr = errors.New("private pull detail")
		}},
		{"image inspection after pull", "image inspection failed", "", reason.ImageInspectionFailed, reason.DeployImageInspect, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			f.imageErr = &engine.StatusError{Code: 404}
		}},
		{"role health specification", "role web/web has no health check; set health on the role or add a HEALTHCHECK to its image", "", reason.RoleHealthMissing, reason.RoleHealthMissing, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			app := req.Manifest.Apps["web"]
			app.Roles["web"] = manifest.Role{}
			req.Manifest.Apps["web"] = app
		}},
		{"unbound service name", "service name is unavailable", "", "", "", func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			f.serviceErr = errors.New("private service detail")
		}},
		{"adoption plan", "deployment preflight failed", "", reason.DeployPreflightFailed, reason.DeployPlan, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			*req = adoptionRequest(adoptionRole())
		}},
		{"adoption recheck", "adoption preflight failed", "", reason.AdoptionPreflightFailed, reason.AdoptionRecheck, func(t *testing.T, c *Controller, f *failureReasonEngine, req *Request) {
			*req = adoptionRequest(adoptionRole())
			f.spec = adoptedService(t, adoptionRole(), "json-file")
			f.failNetwork = 2
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
			c := &Controller{Engine: f, Hosts: hostOf(f), Store: openStore(t), Environment: "test", rolloutHold: zeroTestRolloutHold()}
			req := failureProbeRequest()
			tc.setup(t, c, f, &req)
			got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
			requireFailureReason(t, c, got, tc.want)
			if tc.wantReason != "" {
				if got.Reason != tc.wantReason {
					t.Fatalf("got.Reason = %q, want %q", got.Reason, tc.wantReason)
				}
				cat, exp := OperationMessages(got)
				if cat != tc.want || exp != tc.wantReason {
					t.Fatalf("OperationMessages = (%q, %q), want (%q, %q)", cat, exp, tc.want, tc.wantReason)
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
						if hCat != tc.want || hExp != tc.wantReason {
							t.Fatalf("history OperationMessages = (%q, %q), want (%q, %q)", hCat, hExp, tc.want, tc.wantReason)
						}
					}
				}
				if !matched {
					t.Fatalf("operation %s missing from DeployHistory", got.ID)
				}
			}
			if tc.wantCatCode != "" && (got.Public.Category().Code() != tc.wantCatCode || got.Public.Reason().Code() != tc.wantReasonCode) {
				t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), tc.wantCatCode, tc.wantReasonCode)
			}
		})
	}
}

func TestFailedBoundOperationHasReason(t *testing.T) {
	for _, kind := range []string{"deploy", "rollback", "restart", "scale"} {
		for _, fault := range []string{"inspection", "identity", "ownership", "mode"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
				c := &Controller{Engine: f, Hosts: hostOf(f), Store: openStore(t), Environment: "test", rolloutHold: zeroTestRolloutHold()}
				req := failureProbeRequest()
				role := adoptionRole()
				role.Service = req.Manifest.ServiceName("test", "web", "web")
				f.spec = adoptedService(t, role, "json-file")
				req.TargetRelease = seedFailureProbe(t, c, req, []state.Binding{{App: "web", Role: "web", Name: role.Service, ServiceID: "id", Unit: 1}})
				switch fault {
				case "inspection":
					f.serviceErr = errors.New("private service detail")
				case "identity":
					f.serviceID = "replacement"
				case "ownership":
					f.spec = json.RawMessage(strings.ReplaceAll(string(f.spec), `"kedgr.project":"proj"`, `"kedgr.project":"other"`))
				case "mode":
					f.spec = json.RawMessage(strings.ReplaceAll(string(f.spec), `"Replicated":{"Replicas":1}`, `"Replicated":{}`))
				}
				req.Kind = kind
				count := 2
				req.Replicas = &count
				want := "operation preflight failed"
				wantCatCode := reason.OperationPreflightFailed
				wantReasonCode := reason.RestartPrepare
				if kind == "scale" {
					wantReasonCode = reason.ScalePrepare
				}
				if kind == "deploy" || kind == "rollback" {
					want = "bound service unavailable"
					wantCatCode = reason.BoundServiceUnavailable
					wantReasonCode = reason.DeployPlan
					if fault == "ownership" {
						want = "bound service ownership changed"
						wantCatCode = reason.BoundServiceOwnershipChanged
						wantReasonCode = reason.DeployBoundOwner
					}
					if fault == "mode" {
						want = "prior service health cannot be verified"
						wantCatCode = reason.PriorServiceHealthUnverified
						wantReasonCode = reason.DeployPriorHealthConfig
					}
				}
				got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
				requireFailureReason(t, c, got, want)
				if (kind == "deploy" || kind == "rollback") && fault == "mode" {
					const wantStepReason = "deploy failed before the rollout: previous service health configuration"
					if got.Reason != wantStepReason {
						t.Fatalf("got.Reason = %q, want %q", got.Reason, wantStepReason)
					}
					cat, exp := OperationMessages(got)
					if cat != want || exp != wantStepReason {
						t.Fatalf("GET OperationMessages = (%q, %q), want (%q, %q)", cat, exp, want, wantStepReason)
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
							if hCat != want || hExp != wantStepReason {
								t.Fatalf("history OperationMessages = (%q, %q), want (%q, %q)", hCat, hExp, want, wantStepReason)
							}
						}
					}
					if !matched {
						t.Fatalf("operation %s missing from DeployHistory", got.ID)
					}
				}
				if got.Public.Category().Code() != wantCatCode || got.Public.Reason().Code() != wantReasonCode {
					t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), wantCatCode, wantReasonCode)
				}
			})
		}
	}
}

func TestFailedComposeOperationHasReason(t *testing.T) {
	for _, fault := range []string{"manifest", "availability", "file", "stage", "environment", "registry", "configuration", "hashes", "reservation", "blocker", "adoption", "source journal", "replace directory", "run intent", "issued journal", "finished journal", "failed receipt", "up", "wait", "restart files", "restart", "scale"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runner := &fakeCompose{config: configOne, hashes: hashOne}
				dir := t.TempDir()
				c, _ := composeControllerWithStore(t, runner, newComposeDocker(), openStoreAt(t, dir))
				req := composeReq("probe", composeFileOne, composeApp(false))
				want := "compose configuration invalid"
				var wantCatCode, wantReasonCode reason.Code
				switch fault {
				case "manifest":
					req.Manifest.Project = "INVALID"
				case "availability":
					c.Compose = nil
					want = errComposeUnavailable.Text()
				case "file":
					req.ComposeFile = ""
					want = errComposeFile.Text()
				case "stage":
					c.StateDir = filepath.Join(dir, "key")
					want = errComposeFiles.Text()
				case "environment":
					app := req.Manifest.Apps["db"]
					app.Env.Secret = []manifest.SecretVar{{Var: "MISSING", Secret: "MISSING"}}
					req.Manifest.Apps["db"] = app
					want = "secret MISSING is not set"
					wantCatCode, wantReasonCode = reason.WorkloadSecretAbsent, reason.WorkloadSecretAbsent
				case "registry":
					req.Manifest.Registries = map[string]manifest.Registry{"registry.example": {Username: "robot", PasswordSecret: "MISSING"}}
					want = errComposeRegistry.Text()
				case "configuration":
					runner.config = "{}"
				case "hashes":
					runner.hashes = ""
				case "reservation":
					c.Reserve = func(context.Context, []state.Claim) ([]state.Claim, error) {
						return nil, errors.New("private reservation detail")
					}
					want = errComposeFailed.Text()
				case "blocker":
					runner.config = strings.ReplaceAll(configOne, "127.0.0.1", "0.0.0.0")
					want = PortBlocker("database", "18080")
					wantCatCode, wantReasonCode = reason.ComposePublicPort, reason.ComposePublicPort
				case "adoption":
					req.Adopt = true
					want = "adoption would change service database; align the manifest first"
					wantCatCode, wantReasonCode = reason.ComposeAdoptServiceChange, reason.ComposeAdoptServiceChange
				case "replace directory":
					runner.configIn = func(stage string) string {
						if err := os.RemoveAll(stage); err != nil {
							t.Fatal(err)
						}
						return configOne
					}
					want = errComposeFiles.Text()
				case "source journal", "run intent", "issued journal", "finished journal", "failed receipt":
					db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { db.Close() })
					query := `CREATE TRIGGER refuse_probe BEFORE INSERT ON intents WHEN NEW.kind='compose_source' BEGIN SELECT RAISE(ABORT, 'private journal detail'); END`
					if fault == "run intent" {
						query = `CREATE TRIGGER refuse_probe BEFORE INSERT ON intents WHEN NEW.kind='compose' BEGIN SELECT RAISE(ABORT, 'private journal detail'); END`
					}
					if fault == "issued journal" {
						query = `CREATE TRIGGER refuse_probe BEFORE UPDATE OF phase ON intents WHEN NEW.kind='compose' AND NEW.phase='issued' BEGIN SELECT RAISE(ABORT, 'private journal detail'); END`
					}
					if fault == "finished journal" || fault == "failed receipt" {
						query = `CREATE TRIGGER refuse_probe BEFORE UPDATE OF phase ON intents WHEN NEW.kind='compose' AND NEW.phase='finished' BEGIN SELECT RAISE(ABORT, 'private journal detail'); END`
					}
					if fault == "failed receipt" {
						runner.upErr = errors.New("private up detail")
					}
					if _, err := db.Exec(query); err != nil {
						t.Fatal(err)
					}
					want = errComposeJournal.Text()
				case "up":
					runner.upErr = errors.New("private compose detail")
					want = errComposeUp.Text()
					wantCatCode, wantReasonCode = reason.ComposeUpFailed, reason.ComposeUp
				case "wait":
					runner.ps = []string{`{"ID":"database","Service":"database","State":"exited","ExitCode":1}`}
					want = "service database exited with code 1"
					wantCatCode, wantReasonCode = reason.ComposeServiceExit, reason.ComposeServiceExit
				case "restart files", "restart", "scale":
					if fault == "restart" {
						if got := admitAndDrain(t, c, req); got.State != "succeeded" {
							t.Fatalf("seed deploy: %+v", got)
						}
					} else {
						seedFailureProbe(t, c, req, nil)
					}
					req.Kind = "restart"
					req.Role = ""
					runner.restartErr = errors.New("private restart detail")
					want = errComposeRestart.Text()
					if fault == "restart files" {
						want = errComposeNoFiles.Text()
					}
					if fault == "scale" {
						req.Kind = "scale"
						want = errScaleCompose.Text()
					}
				}
				got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
				requireFailureReason(t, c, got, want)
				if wantCatCode != "" && (got.Public.Category().Code() != wantCatCode || got.Public.Reason().Code() != wantReasonCode) {
					t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), wantCatCode, wantReasonCode)
				}
			})
		})
	}
}

var testedNonDeployOperationKinds = []string{
	"restart", "scale", "remove", "destroy", "restore", "exec", "run",
	"prune", "ingress", "rollback", "park", handoffPullKind, handoffPurgeKind, handoffStartKind,
}

func TestFailedOperationKindHasReason(t *testing.T) {
	for _, kind := range testedNonDeployOperationKinds {
		t.Run(kind, func(t *testing.T) {
			c := &Controller{Store: openStore(t), Environment: "test"}
			req := failureProbeRequest()
			req.Kind = kind
			want := "administrator required"
			switch kind {
			case "restart", "scale":
				want = "operation preflight failed"
			case "remove":
				want = errRemoveAdmin.Text()
			case "destroy":
				want = errDestroyAdmin.Text()
			case "restore":
				want = errRestoreFailed.Text()
			case "ingress":
				want = errIngressNotConfigured.Text()
			case "rollback":
				req.RevertSchema = true
				want = "no recorded migration to revert"
			case "park":
				want = errParkState.Text()
			case handoffPullKind:
				want = errPullState.Text()
			case handoffPurgeKind:
				want = errRemoveState.Text()
			case handoffStartKind:
				req = req.forHandoff(nil)
				req.Kind = "rollback"
				want = "rollback release unavailable"
			}
			requireFailureReason(t, c, finishFailureProbe(t, c, Actor{ID: "actor"}, req), want)
		})
	}
}

func TestFailedDeployPhaseHasReason(t *testing.T) {
	for _, fault := range []string{"bound inspection after plan", "invalid bound spec after plan", "removed role", "prior image syntax", "prior image tag", "prior health", "prior credential", "prior startup budget", "pre command preparation", "post command preparation", "migration journal", "bindings read", "prior manifest", "image provenance"} {
		t.Run(fault, func(t *testing.T) {
			f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
			dir := t.TempDir()
			c := &Controller{Engine: f, Hosts: hostOf(f), Store: openStoreAt(t, dir), Environment: "test", rolloutHold: zeroTestRolloutHold()}
			req := failureProbeRequest()
			want := "deployment preflight failed"
			switch fault {
			case "pre command preparation", "post command preparation", "migration journal":
				app := req.Manifest.Apps["web"]
				switch fault {
				case "pre command preparation":
					app.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"true"}}}
					want = "pre-deploy command failed"
				case "post command preparation":
					app.Hooks.PostDeploy = []manifest.Hook{{Run: []string{"true"}}}
					want = "post-deploy command failed"
				case "migration journal":
					app.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
					db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { db.Close() })
					if _, err := db.Exec(`CREATE TRIGGER refuse_source BEFORE INSERT ON intents WHEN NEW.kind='schema_source' BEGIN SELECT RAISE(ABORT, 'private journal detail'); END`); err != nil {
						t.Fatal(err)
					}
					want = "migration source journal failed"
				}
				req.Manifest.Apps["web"] = app
			case "bindings read":
				f.onImage = func() { failureProbeSQL(t, dir, `ALTER TABLE bindings RENAME TO bindings_hidden`) }
			case "image provenance":
				f.imageMisses = 1
				failureProbeSQL(t, dir, `CREATE TRIGGER refuse_provenance BEFORE INSERT ON acquired_images BEGIN SELECT RAISE(ABORT, 'private provenance detail'); END`)
				want = "image provenance recording failed"
			default:
				role := adoptionRole()
				role.Service = req.Manifest.ServiceName("test", "web", "web")
				f.spec = adoptedService(t, role, "json-file")
				seed := failureProbeRequest()
				b := state.Binding{App: "web", Role: "web", Name: role.Service, ServiceID: "id", Unit: 1}
				switch fault {
				case "bound inspection after plan":
					f.serviceErr = errors.New("private bound detail")
					f.failServiceFrom = 2
					want = "bound service unavailable"
				case "invalid bound spec after plan":
					f.onImage = func() { f.spec = []byte(`{`) }
					want = "invalid bound service"
				case "prior manifest":
					f.onImage = func() { failureProbeSQL(t, dir, `UPDATE releases SET manifest='{'`) }
				case "removed role":
					b.Role = "old"
					b.Name = "proj-test-web-old"
					want = "removing managed roles unavailable"
				case "prior image syntax", "prior image tag", "prior health":
					var spec map[string]any
					if err := json.Unmarshal(f.spec, &spec); err != nil {
						t.Fatal(err)
					}
					container := spec["TaskTemplate"].(map[string]any)["ContainerSpec"].(map[string]any)
					delete(container["Labels"].(map[string]any), "kedgr.operation")
					if fault == "prior image syntax" {
						container["Image"] = "bad image"
						want = "prior image identity unavailable"
					}
					if fault == "prior image tag" {
						container["Image"] = "example/web:old"
						want = "prior image is not pinned"
					}
					if fault == "prior health" {
						f.unhealthy = true
						want = "prior service health cannot be verified"
					}
					var err error
					f.spec, err = json.Marshal(spec)
					if err != nil {
						t.Fatal(err)
					}
				case "prior credential":
					seed.Manifest.Registries = map[string]manifest.Registry{"docker.io": {Username: "robot", PasswordSecret: "MISSING"}}
					want = "prior image credential unavailable"
				case "prior startup budget":
					app := seed.Manifest.Apps["web"]
					app.Deploy.DeployTimeout = "invalid"
					seed.Manifest.Apps["web"] = app
				}
				seedFailureProbe(t, c, seed, []state.Binding{b})
			}
			got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
			requireFailureReason(t, c, got, want)
			if fault == "prior health" {
				const wantStepReason = "deploy failed before the rollout: previous service health"
				if got.Reason != wantStepReason {
					t.Fatalf("got.Reason = %q, want %q", got.Reason, wantStepReason)
				}
				if got.Public.Category().Code() != reason.PriorServiceHealthUnverified || got.Public.Reason().Code() != reason.DeployPriorHealth {
					t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.PriorServiceHealthUnverified, reason.DeployPriorHealth)
				}
				cat, exp := OperationMessages(got)
				if cat != want || exp != wantStepReason {
					t.Fatalf("GET OperationMessages = (%q, %q), want (%q, %q)", cat, exp, want, wantStepReason)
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
						if hCat != want || hExp != wantStepReason {
							t.Fatalf("history OperationMessages = (%q, %q), want (%q, %q)", hCat, hExp, want, wantStepReason)
						}
					}
				}
				if !matched {
					t.Fatalf("operation %s missing from DeployHistory", got.ID)
				}
			}
		})
	}
}

// TestFixedActionableCodesMatchBasePublicMessage verifies systematically across every fixed
// code in internal/reason that:
//   - any non-operation-private actionable code satisfies the base 4671ff4c rule
//     PublicMessage(text) && !publicFailureCategory(text), except codesAfterLegacyFreeze
//     and actionableSinceLegacyFreeze;
//   - no category code satisfies PublicMessage(text) && !publicFailureCategory(text);
//   - operation-private keep_version validation refusals (and KeepNotDeployed) do not replace
//     DeployPreflightFailed / stepDeployVersion when resolveKeepVersion runs inside execute.
func TestFixedActionableCodesMatchBasePublicMessage(t *testing.T) {
	t.Run("fixed vocabulary classification matches base PublicMessage rule", func(t *testing.T) {
		opVisibleActionable := 0
		categories := 0
		for _, code := range reason.FixedCodes() {
			r := reason.Fixed(code)
			baseActionable := PublicMessage(r.Text()) && !publicFailureCategory(r.Text())
			operationVisible := r.OperationCategoryText() == r.Text()
			if actionableSinceLegacyFreeze[code] {
				if !r.Actionable() || !operationVisible || baseActionable {
					t.Errorf("actionableSinceLegacyFreeze entry %s (%q) is no longer needed: actionable=%v operation-visible=%v baseActionable=%v",
						code, r.Text(), r.Actionable(), operationVisible, baseActionable)
				}
			}
			if r.Actionable() {
				if operationVisible {
					opVisibleActionable++
					if !baseActionable && !codesAfterLegacyFreeze[code] && !actionableSinceLegacyFreeze[code] {
						t.Errorf("fixed code %s (%q) is actionable and operation-visible, but failed PublicMessage && !publicFailureCategory at base", code, r.Text())
					}
				}
			} else {
				categories++
				if baseActionable {
					t.Errorf("fixed code %s (%q) is category, but satisfied PublicMessage && !publicFailureCategory at base", code, r.Text())
				}
			}
		}
		if opVisibleActionable == 0 {
			t.Fatal("classification loop covered 0 operation-visible actionable fixed codes")
		}
		if categories == 0 {
			t.Fatal("classification loop covered 0 category fixed codes")
		}
	})

	t.Run("execute keep_version falls back to DeployPreflightFailed except KeepChanged", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			edit func(*Request)
		}{
			{"keep_version with version", func(r *Request) { r.KeepVersion = true }},
			{"keep_digest alone", func(r *Request) { r.KeepDigest = keepDigest("a") }},
			{"keep_version on compose app", func(r *Request) {
				r.App = "db"
				r.KeepVersion = true
				r.Version = ""
				r.Manifest = composeApp(false)
			}},
			{"keep_version on adoption", func(r *Request) { r.KeepVersion = true; r.Version = ""; r.Adopt = true }},
			{"keep_version never deployed", func(r *Request) { r.KeepVersion = true; r.Version = "" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &failureReasonEngine{positiveEngine: &positiveEngine{}}
				c := &Controller{Engine: f, Hosts: hostOf(f), Store: openStore(t), Environment: "test", rolloutHold: zeroTestRolloutHold()}
				req := failureProbeRequest()
				tc.edit(&req)
				got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
				const wantCat = "deployment preflight failed"
				const wantStep = "deploy failed before the rollout: version selection"
				if got.State != "failed" || got.Err != wantCat || got.Reason != wantStep {
					t.Fatalf("got state=%q err=%q reason=%q, want failed %q / %q", got.State, got.Err, got.Reason, wantCat, wantStep)
				}
				if got.Public.Category().Code() != reason.DeployPreflightFailed || got.Public.Reason().Code() != reason.DeployVersion {
					t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.DeployPreflightFailed, reason.DeployVersion)
				}
				cat, exp := OperationMessages(got)
				if cat != wantCat || exp != wantStep {
					t.Fatalf("OperationMessages = (%q, %q), want (%q, %q)", cat, exp, wantCat, wantStep)
				}
			})
		}
	})
}

func failureProbeSQL(t *testing.T, dir, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func TestFailedAdoptionBarrierHasReason(t *testing.T) {
	// A publishing adoption crosses a barrier even though it changes no service.
	p := newIngressFixture(t)
	m := ingressManifest(t, "")
	p.applyIngress("apply", m)
	m = adoptableIngressApp(t, p)
	c := p.ctrl
	c.barrierWrite = func(context.Context, string, state.Intent) error { return errors.New("private barrier detail") }
	req := Request{DeployRequest: api.DeployRequest{App: "api", Adopt: true, Manifest: m}}
	got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
	requireFailureReason(t, c, got, "verification barrier unavailable")
	if got.Public.Category().Code() != reason.AdoptionBarrierUnavailable || got.Public.Reason().Code() != reason.AdoptionBarrier {
		t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.AdoptionBarrierUnavailable, reason.AdoptionBarrier)
	}
}

func TestFailedRemoteVolumeHasReason(t *testing.T) {
	c, _, hs := placementCluster(t)
	hs.volumes = map[string]map[string]string{"a": {}, "b": {}}
	c.Hosts = failureVolumeHosts{hs}
	req := failureProbeRequest()
	req.Manifest = placedManifest(onServer("b"), true, "data:/data")
	got := finishFailureProbe(t, c, Actor{ID: "admin", Admin: true}, req)
	requireFailureReason(t, c, got, errVolumeCreate.Text())
	if got.Public.Category().Code() != reason.VolumeCreateFailed || got.Public.Reason().Code() != reason.DeployVolumes {
		t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.VolumeCreateFailed, reason.DeployVolumes)
	}
}

type failureVolumeHosts struct{ Hosts }

func (h failureVolumeHosts) Host(ctx context.Context, server string) (Host, error) {
	host, err := h.Hosts.Host(ctx, server)
	if err != nil || server != "b" {
		return host, err
	}
	return failureVolumeHost{host}, nil
}

type failureVolumeHost struct{ Host }

func (h failureVolumeHost) VolumeExists(context.Context, string) (bool, error) { return false, nil }
func (h failureVolumeHost) CreateVolume(context.Context, string, map[string]string) error {
	return errors.New("private volume detail")
}

func TestFailedSurplusRemovalHasReason(t *testing.T) {
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	many := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	fewer := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	if got := f.deploy("seed", "api", "ghcr.io/acme/api@sha256:"+strings.Repeat("1", 64), many); got.State != "succeeded" {
		t.Fatalf("seed: %+v", got)
	}
	e.mu.Lock()
	e.failDelete = map[string]error{"demo-test-api-web-2": errors.New("private deletion detail")}
	e.mu.Unlock()
	got := f.deploy("probe", "api", "ghcr.io/acme/api@sha256:"+strings.Repeat("2", 64), fewer)
	want := errUnitRemove.Text()
	requireFailureReason(t, f.ctrl, got, want)
	if got.Reason != want {
		t.Fatalf("Reason = %q, want %q", got.Reason, want)
	}
	if got.Public.Category().Code() != reason.UnitRemovalFailed || got.Public.Reason().Code() != reason.UnitRemovalFailed {
		t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.UnitRemovalFailed, reason.UnitRemovalFailed)
	}
	if got.Public.Reason().Advice() != "deploy again" {
		t.Fatalf("Advice() = %q, want %q", got.Public.Reason().Advice(), "deploy again")
	}
}

func TestFailedSchemaRevertHasReason(t *testing.T) {
	for _, tc := range []struct {
		fault          string
		want           string
		wantCatCode    reason.Code
		wantReasonCode reason.Code
	}{
		{"target mismatch", "schema revert did not reach target", reason.SchemaRevertTargetMismatch, reason.RollbackTarget},
		{"command preparation", "schema revert failed", reason.SchemaRevertFailed, reason.RollbackCommand},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			s := openStore(t)
			seedDeploy(t, s, "old", "", state.Outcome{State: "succeeded", Release: releaseOf(oldImage)})
			seedDeploy(t, s, "bad", newImage, failedOutcomeAt(stepDeployPre, reason.Fixed(reason.PreDeployCommandFailed), state.Outcome{SchemaBefore: "v1", SchemaAfter: "v2"}))
			op := admitRevert(t, s)
			f := newRevertFake(s, op.ID, []int{0, 0, 0}, "v2", "v3")
			c := &Controller{Engine: f, Hosts: hostOf(f), Store: s, Environment: "test"}
			if tc.fault == "command preparation" {
				c.Hosts = hostOf(f.positiveEngine)
			}
			c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}})
			got := waitOperation(t, c, op.ID)
			requireFailureReason(t, c, got, tc.want)
			if got.Public.Category().Code() != tc.wantCatCode || got.Public.Reason().Code() != tc.wantReasonCode {
				t.Fatalf("Public codes = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), tc.wantCatCode, tc.wantReasonCode)
			}
		})
	}
}

func TestFailedRuntimeRefusalHasReason(t *testing.T) {
	for _, status := range []string{"paused", "rollback_paused", "updating"} {
		t.Run(status, func(t *testing.T) {
			c, f := pausedUpdateFixture(t, status)
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				op := admitSwarmOp(t, ctx, c.Store, f, "probe", "scale")
				three := 3
				out := c.runOperation(ctx, op, Actor{Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "scale", App: "web", Replicas: &three}})
				c.finishWorker(ctx, op, out, target{})
				want := errScaleUpdatePaused.Text()
				if status == "rollback_paused" {
					want = errScaleRollbackPaused.Text()
				}
				if status == "updating" {
					want = errRuntimePreviousUpdateUnsettled.Text()
				}
				requireFailureReason(t, c, waitOperation(t, c, op.ID), want)
			})
		})
	}
}

func TestFailedPublishHasReason(t *testing.T) {
	for _, fault := range []string{"image preflight", "image publish", "adoption preflight", "adoption publish", "compose preflight", "compose publish"} {
		t.Run(fault, func(t *testing.T) {
			if strings.HasPrefix(fault, "compose") {
				p := newComposePublish(t, false, webHostname)
				p.seedIngress(false)
				if fault == "compose preflight" {
					p.cf.FailRequests("GET", "/accounts/", http.StatusInternalServerError)
				} else {
					p.cf.FailRequests("PUT", "/accounts/", http.StatusInternalServerError)
				}
				want := "ingress publish failed"
				if fault == "compose preflight" {
					want = "Cloudflare unavailable"
				}
				requireFailureReason(t, p.c, finishFailureProbe(t, p.c, Actor{ID: "admin", Admin: true}, p.req("probe")), want)
				return
			}
			f := newIngressFixture(t)
			m := ingressManifest(t, "")
			f.applyIngress("apply", m)
			req := Request{DeployRequest: api.DeployRequest{App: "api", Version: apiFirst, Manifest: m}}
			if strings.HasPrefix(fault, "adoption") {
				req.Adopt = true
				req.Version = ""
				req.Manifest = adoptableIngressApp(t, f)
			}
			if strings.HasSuffix(fault, "preflight") {
				f.cf.FailRequests("GET", "/accounts/", http.StatusInternalServerError)
			} else {
				f.cf.FailRequests("PUT", "/accounts/", http.StatusInternalServerError)
			}
			want := "ingress publish failed"
			if strings.HasSuffix(fault, "preflight") {
				want = "Cloudflare unavailable"
			}
			requireFailureReason(t, f.ctrl, finishFailureProbe(t, f.ctrl, Actor{ID: "admin", Admin: true}, req), want)
		})
	}
}

func TestFailedRolloutHasReason(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newDiagFake()
		f.tasksFor = func(generation, _ string) []engine.ServiceTask { return failedTasks(generation, 1)[:1] }
		c, s := diagController(t, f)
		got := deployWeb(t, c, s, "probe", "a", webManifest("1m", withStartAttempts(1)))
		requireFailureReason(t, c, got, "rollout failed and was cleaned up")
	})
}

func TestFailedConnectorReplacementHasReason(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
		e := &connectorModeEngine{loggedEngine: f.docker, store: f.store, events: newEventedHealth()}
		f.ctrl.Engine, f.ctrl.Hosts = e, globalDeployHosts{host: f.docker}
		seedDeployed(t, f.store, "api", apiBinding())
		f.applyIngress("initial", connectorModeManifest(t, false))
		failureProbeSQL(t, dir, `CREATE TRIGGER refuse_replace BEFORE INSERT ON intents WHEN NEW.kind='connector_remove' BEGIN SELECT RAISE(ABORT, 'private replacement detail'); END`)
		req := Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: connectorModeManifest(t, true)}}
		requireFailureReason(t, f.ctrl, finishFailureProbe(t, f.ctrl, Actor{ID: "admin", Admin: true}, req), errConnectorReplace.Text())
	})
}
