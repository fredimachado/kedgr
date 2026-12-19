package deploy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

type preflightNetworkFailure struct{ *positiveEngine }

func (f preflightNetworkFailure) InspectNetwork(context.Context, string) (engine.Network, error) {
	return engine.Network{}, errors.New("private docker error sentinel")
}

func TestAdoptionPreflightRecordsFailedCheck(t *testing.T) {
	s := openStore(t)
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "preflight", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	engine1 := preflightNetworkFailure{&positiveEngine{}}
	c := &Controller{Engine: engine1, Hosts: hostOf(engine1), Store: s, Environment: "test"}
	req := Request{DeployRequest: api.DeployRequest{App: "web", Adopt: true, Manifest: dockerManifest(nil)}}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, req)
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil || got.State != "failed" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	d := storedDiagnostics(t, s, op.ID)
	if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != "adoption network" || d[0].Error != "check failed" {
		t.Fatalf("diagnostics %+v", d)
	}
}

func TestAdoptionPreflightRecordsUnhealthyService(t *testing.T) {
	s := openStore(t)
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "unhealthy", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	role := adoptionRole()
	engine2 := &positiveEngine{spec: adoptedService(t, role, "json-file"), unhealthy: true}
	c := &Controller{Engine: engine2, Hosts: hostOf(engine2), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, adoptionRequest(role))
	d := storedDiagnostics(t, s, op.ID)
	if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != "adoption health" || d[0].Error != "service not healthy" {
		t.Fatalf("diagnostics %+v", d)
	}
}

func TestAdoptionPreflightDistinguishesServiceAndImageChecks(t *testing.T) {
	role := adoptionRole()
	spec := adoptedService(t, role, "json-file")
	wrongImage := []byte(strings.Replace(string(spec), "example/web@", "example/other@", 1))
	if string(wrongImage) == string(spec) {
		t.Fatal("fixture image was not changed")
	}
	for _, tc := range []struct {
		name string
		spec []byte
		want string
	}{
		{"service inspection", nil, "adoption service inspection"},
		{"image mismatch", wrongImage, "adoption running image"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t)
			op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "adoption", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			engine3 := &positiveEngine{spec: tc.spec}
			c := &Controller{Engine: engine3, Hosts: hostOf(engine3), Store: s, Environment: "test"}
			c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, adoptionRequest(role))
			got, err := s.Operation(context.Background(), op.ID)
			if err != nil || got.State != "failed" {
				t.Fatalf("operation %+v: %v", got, err)
			}
			d := storedDiagnostics(t, s, op.ID)
			if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != tc.want || d[0].Error != "check failed" {
				t.Fatalf("diagnostics %+v; want %q", d, tc.want)
			}
		})
	}
}

type resolveTimeoutEngine struct{ *positiveEngine }

func (resolveTimeoutEngine) ResolveImage(ctx context.Context, _ string, _ *engine.RegistryAuth) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestDeployPreflightDistinguishesNetworkAndImageResolution(t *testing.T) {
	for _, tc := range []struct {
		name, want, category string
		engine               Engine
	}{
		{"overlay network", "deployment overlay network", "check failed", preflightNetworkFailure{&positiveEngine{}}},
		{"image resolution", "deployment image resolution", "check failed", &positiveEngine{}},
		{"image resolution timeout", "deployment image resolution", "timeout", resolveTimeoutEngine{&positiveEngine{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := openStore(t)
				op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "deploy", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				c := &Controller{Engine: tc.engine, Hosts: hostOf(tc.engine), Store: s, Environment: "test"}
				req := Request{DeployRequest: api.DeployRequest{App: "web", Version: "v1", Manifest: dockerManifest(nil)}}
				c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, req)
				got, err := s.Operation(context.Background(), op.ID)
				if err != nil || got.State != "failed" || got.Err != "deployment preflight failed" {
					t.Fatalf("operation %+v: %v", got, err)
				}
				d := storedDiagnostics(t, s, op.ID)
				if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != tc.want || d[0].Error != tc.category {
					t.Fatalf("diagnostics %+v; want check %q category %q", d, tc.want, tc.category)
				}
			})
		})
	}
}
