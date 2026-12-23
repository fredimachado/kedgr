package deploy

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

const connectorServiceName = "demo-test-ingress-connector"

const connectorUnconfirmed = "ingress removal stopped before any change: Docker did not confirm the connector's services"

// muteEngine fails every read of the connector service while mute is set, as a Docker that cannot answer does.
type muteEngine struct {
	engineAndHost
	mute *atomic.Bool
}

func (e muteEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	if e.mute.Load() && name == connectorServiceName {
		return engine.ServiceSnapshot{}, engine.ErrTransport
	}
	return e.engineAndHost.InspectService(ctx, name)
}

// labelConnector sets a label of the connector service, as an operator could.
func (f *ingressFixture) labelConnector(key, value string) {
	f.t.Helper()
	svc := f.connectorService()
	var spec map[string]any
	if err := json.Unmarshal(svc.Spec, &spec); err != nil {
		f.t.Fatal(err)
	}
	spec["Labels"].(map[string]any)[key] = value
	raw, err := json.Marshal(spec)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.docker.UpdateService(context.Background(), svc.ID, 0, raw, nil); err != nil {
		f.t.Fatal(err)
	}
}

// removalRequest removes managed ingress: its manifest has no ingress block.
func removalRequest(t *testing.T, id string) Request {
	t.Helper()
	return Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "ingress", Manifest: plainManifest(t)}}
}

func (f *ingressFixture) planRemoval() error {
	f.t.Helper()
	req := removalRequest(f.t, "")
	req.DryRun = true
	_, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req)
	return err
}

func TestIngressRemovalChangesNothingWhenTheConnectorCannotBeDeleted(t *testing.T) {
	for _, tc := range []struct {
		name string
		// fault makes the connector undeletable and returns the repair.
		fault func(f *ingressFixture) func()
	}{
		{"Docker missing", func(f *ingressFixture) func() {
			e, h := f.ctrl.Engine, f.ctrl.Hosts
			halfDocker(f.ctrl, false, false)
			return func() { f.ctrl.Engine, f.ctrl.Hosts = e, h }
		}},
		{"Docker cannot answer", func(f *ingressFixture) func() {
			mute := &atomic.Bool{}
			mute.Store(true)
			e := muteEngine{engineAndHost: f.docker, mute: mute}
			f.ctrl.Engine, f.ctrl.Hosts = e, hostOf(e)
			return func() { mute.Store(false) }
		}},
		{"service of another environment", func(f *ingressFixture) func() {
			f.labelConnector("kedgr.environment", "other")
			return func() { f.labelConnector("kedgr.environment", ingressEnv) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			ctx := context.Background()
			seedDeployed(t, f.store, "api", apiBinding())
			f.applyIngress("apply", ingressManifest(t, ""))
			repair := tc.fault(f)
			f.calls.reset()

			if err := f.planRemoval(); err == nil || err.Error() != connectorUnconfirmed {
				t.Errorf("dry run = %v, want %q", err, connectorUnconfirmed)
			}
			op := f.run(removalRequest(t, "remove"))
			if op.State != "failed" || op.Err != connectorUnconfirmed {
				t.Errorf("removal %s: %q, want it refused with %q", op.State, op.Err, connectorUnconfirmed)
			}
			if calls := f.calls.all(); len(calls) != 0 {
				t.Fatalf("a refused removal wrote: %v", calls)
			}
			if _, err := f.store.Ingress(ctx); err != nil || len(f.routes("")) != 1 {
				t.Fatalf("stored ingress %v, routes %+v; want both kept", err, f.routes(""))
			}

			repair()
			if op := f.run(removalRequest(t, "retry")); op.State != "succeeded" || !f.connectorMissing() || len(f.cf.Records(f.zone)) != 0 {
				t.Fatalf("removal after the repair %s: %s; connector missing %v, records %+v", op.State, op.Err, f.connectorMissing(), f.cf.Records(f.zone))
			}
		})
	}
}

// A destroy removes the apps and their routes before managed ingress, so it must know about the connector up front.
func TestDestroyIsRefusedWholeWhenTheConnectorCannotBeDeleted(t *testing.T) {
	f := newDestroyFixture(t, true)
	rel, err := f.store.Applied(context.Background(), manifest.ConnectorAppName)
	if err != nil {
		t.Fatal(err)
	}
	// The connector runs an image Kedgr pulled, so the plan lists that image only while it counts the connector as going.
	f.docker.images = []engine.InventoryImage{{ID: "id-acquired", RepoDigests: []string{acquiredRef, rel.Digest}}}
	want := f.plan(nil)
	if !slices.Equal(want.Images, []string{acquiredRef}) {
		t.Fatalf("images of the plan before the fault %v, want %s", want.Images, acquiredRef)
	}
	want.Blockers = []string{connectorUnconfirmed}
	f.labelConnector("kedgr.environment", "other")
	f.calls.reset()
	if got := f.plan(nil); !reflect.DeepEqual(got, want) {
		t.Errorf("destroy plan %+v, want %+v", got, want)
	}
	if op := f.destroy("destroy", nil); op.State != "failed" || op.Err != connectorUnconfirmed {
		t.Errorf("destroy %s: %q, want it refused with %q", op.State, op.Err, connectorUnconfirmed)
	}
	if calls := f.calls.all(); len(calls) != 0 {
		t.Fatalf("a refused destroy wrote: %v", calls)
	}
}

// With only the connector deployed, no app's removal reads Docker first. The refusal must name the connector even when the
// rest of the plan cannot be read.
func TestDestroyNamesTheConnectorWhenThePlanCannotBeRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(t *testing.T, f *ingressFixture, dir string)
	}{
		{"Docker fails every call", func(t *testing.T, f *ingressFixture, _ string) {
			silent := engine.New(filepath.Join(t.TempDir(), "docker.sock"), "test", nil)
			f.ctrl.Engine, f.ctrl.Hosts = silent.Cluster(), EngineHosts(silent.Hosts())
		}},
		{"bindings unreadable", func(t *testing.T, _ *ingressFixture, dir string) {
			failureProbeSQL(t, dir, `ALTER TABLE bindings RENAME TO bindings_hidden`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
			f.applyIngress("apply", ingressManifest(t, ""))
			tc.fault(t, f, dir)
			f.calls.reset()

			req := Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: f.ctrl.id().String(), DryRun: true}}
			p, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, req)
			refused := err != nil && err.Error() == connectorUnconfirmed ||
				err == nil && slices.Equal(p.Destroy.Blockers, []string{connectorUnconfirmed})
			if !refused {
				t.Errorf("dry run: %v, plan %+v; want it refused with %q", err, p.Destroy, connectorUnconfirmed)
			}
			req.RequestID, req.DryRun = "destroy", false
			if op := f.run(req); op.State != "failed" || op.Err != connectorUnconfirmed {
				t.Errorf("destroy %s: %q, want it refused with %q", op.State, op.Err, connectorUnconfirmed)
			}
			if calls := f.calls.all(); len(calls) != 0 || f.connectorMissing() {
				t.Errorf("a refused destroy wrote %v; connector missing %v", calls, f.connectorMissing())
			}
			if _, err := f.store.Ingress(t.Context()); err != nil {
				t.Errorf("stored ingress after a refused destroy: %v", err)
			}
		})
	}
}

func TestIngressRemovalSucceedsWhenTheConnectorServiceIsAlreadyGone(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply", ingressManifest(t, ""))
	claim := state.Claim{Kind: state.ClaimService, Name: connectorServiceName}
	if err := f.store.AddClaims(ctx, []state.Claim{claim}); err != nil {
		t.Fatal(err)
	}
	if err := f.docker.DeleteService(ctx, f.connectorService().ID); err != nil {
		t.Fatal(err)
	}
	if err := f.planRemoval(); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if claims, err := f.store.Claims(ctx); err != nil || !slices.Contains(claims, claim) {
		t.Fatalf("claims after the dry run %v, %v; want the connector's kept", claims, err)
	}
	if op := f.run(removalRequest(t, "remove")); op.State != "succeeded" || len(f.routes("")) != 0 || len(f.cf.Records(f.zone)) != 0 {
		t.Fatalf("removal %s: %s; routes %+v, records %+v", op.State, op.Err, f.routes(""), f.cf.Records(f.zone))
	}
	if claims, err := f.store.Claims(ctx); err != nil || slices.Contains(claims, claim) {
		t.Fatalf("claims after the removal %v, %v; want the connector's released", claims, err)
	}
}

// Without a connector there is nothing to delete in Docker, so its absence refuses nothing.
func TestIngressRemovalWithoutAConnectorNeedsNoDocker(t *testing.T) {
	f := newIngressFixture(t)
	failedConnectorApply(t, f)
	halfDocker(f.ctrl, false, false)
	if err := f.planRemoval(); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if op := f.run(removalRequest(t, "remove")); op.State != "succeeded" {
		t.Fatalf("removal %s: %s", op.State, op.Err)
	}
}

func TestIngressStatusReportsMissingDockerBeforeAskingCloudflare(t *testing.T) {
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	f.applyIngress("apply", ingressManifest(t, ""))
	halfDocker(f.ctrl, false, false)
	var requests atomic.Int32
	f.ctrl.CloudflareHTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		start := time.Now()
		_, err := f.ctrl.IngressStatus(ctx)
		if err == nil || err.Error() != "Docker unavailable" {
			t.Errorf("ingress status = %v, want Docker unavailable", err)
		}
		if waited := time.Since(start); waited != 0 || requests.Load() != 0 {
			t.Errorf("ingress status answered after %v and %d Cloudflare requests, want at once and none", waited, requests.Load())
		}
	})
}
