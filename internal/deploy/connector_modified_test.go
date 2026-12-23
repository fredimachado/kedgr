package deploy

import (
	"context"
	"reflect"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

const connectorHandoffRefusal = "the recorded ingress connector release has local changes and the environment is protected: run kedgr ingress apply from a clean checkout first"

// connectorHandoff returns why a move could not start the applied connector release again, or "".
func (f *ingressFixture) connectorHandoff() string {
	f.t.Helper()
	rel, err := f.store.Applied(context.Background(), manifest.ConnectorAppName)
	if err != nil {
		f.t.Fatal(err)
	}
	apps := []state.HandoffApp{{Name: manifest.ConnectorAppName, Release: rel.ID, Digest: rel.Digest}}
	return f.ctrl.HandoffCheck(context.Background(), f.ctrl.agentHostOr(), apps)[manifest.ConnectorAppName].Reason
}

// A connector applied from a checkout with local changes keeps an environment from moving once it is protected. The way
// out the refusal names must work there: a clean apply of the same manifest records a clean release, once.
func TestCleanIngressApplyReplacesAModifiedConnectorRelease(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	seedDeployed(t, f.store, "api", apiBinding())
	m := ingressManifest(t, "")
	apply := func(id string, modified bool) state.Operation {
		t.Helper()
		f.calls.reset()
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "ingress", Commit: id, Modified: modified, Manifest: m}})
		if op.State != "succeeded" {
			t.Fatalf("%s: %s: %s", id, op.State, op.Err)
		}
		return op
	}
	unchanged := func(op state.Operation, commit string) {
		t.Helper()
		if steps := operationSteps(t, f.store, op.ID); !reflect.DeepEqual(steps, []string{`{"step":"connector unchanged"}`}) || len(f.calls.all()) != 0 {
			t.Fatalf("%s: steps %v, writes %v; want the connector unchanged and no write", op.RequestID, steps, f.calls.all())
		}
		if rel, err := f.store.Applied(ctx, manifest.ConnectorAppName); err != nil || rel.Commit != commit {
			t.Fatalf("%s: applied release of commit %q, %v; want %q kept", op.RequestID, rel.Commit, err, commit)
		}
	}
	apply("modified", true)
	unchanged(apply("modified-again", true), "modified")

	f.ctrl.Protected = true
	if got := f.connectorHandoff(); got != connectorHandoffRefusal {
		t.Fatalf("handoff of the modified connector = %q, want %q", got, connectorHandoffRefusal)
	}
	clean := Request{DeployRequest: api.DeployRequest{Kind: "ingress", DryRun: true, Manifest: m}}
	if p, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, clean); err != nil || p.Ingress.ConnectorUnchanged {
		t.Errorf("clean dry run: %v, plan %+v; want a connector rollout", err, p.Ingress)
	}
	apply("clean", false)
	if n := f.calls.count("service update " + connectorServiceName); n != 1 {
		t.Errorf("the clean apply updated the connector %d times, want once: %v", n, f.calls.all())
	}
	if rel, err := f.store.Applied(ctx, manifest.ConnectorAppName); err != nil || rel.Modified || rel.Commit != "clean" {
		t.Errorf("applied connector release: modified %v, commit %q, %v; want the clean one", rel.Modified, rel.Commit, err)
	}
	if got := f.connectorHandoff(); got != "" {
		t.Errorf("handoff after the clean apply = %q, want none", got)
	}
	unchanged(apply("clean-again", false), "clean")

	// What runs is what the clean release describes, so a modified apply that changes nothing keeps it.
	f.ctrl.Protected = false
	unchanged(apply("modified-over-clean", true), "clean")
}
