package deploy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
)

// The connector's release carries a manifest that Kedgr builds, so an ingress apply never writes the environment's settings.
func TestAnIngressApplyLeavesTheSettingsAlone(t *testing.T) {
	f := newIngressFixture(t)
	m := withIngress(t, removeApps("api.example.com"))
	f.applyIngress("apply", m)
	if _, ok, err := f.store.Settings(t.Context()); ok || err != nil {
		t.Fatalf("settings after an ingress apply: %v %v", ok, err)
	}
	if op := f.deploy("deploy-api", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy api %s: %s", op.State, op.Err)
	}
	st, ok, err := f.store.Settings(t.Context())
	if err != nil || !ok || st.Project != "demo" || len(st.Apps) != 1 || st.Apps[0] != "api" {
		t.Fatalf("settings after the deploy: %+v %v %v", st, ok, err)
	}
	f.applyIngress("apply-again", m)
	if again, _, _ := f.store.Settings(t.Context()); again.OperationID != st.OperationID {
		t.Fatalf("an ingress apply rewrote the settings: %+v", again)
	}
}

// TestIngressResolutionPreservesManifest checks that the account an ingress run finds stays out of the request's manifest
// and out of what a deploy stores.
func TestIngressResolutionPreservesManifest(t *testing.T) {
	f := newIngressFixture(t)
	recordIngress(t, f.store, ingressAccount, ingressSecret)
	m := withoutAccount(withIngress(t, removeApps("api.example.com")))
	m.Ingress.Cloudflare.APITokenSecret = ingressSecret
	before, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(after string) {
		t.Helper()
		if got, err := json.Marshal(m); err != nil || !bytes.Equal(got, before) {
			t.Errorf("%s changed the request's manifest: %v\n%s\n%s", after, err, got, before)
		}
	}
	f.planOf(api.DeployRequest{Kind: "ingress", Manifest: m})
	unchanged("the dry run")
	f.applyIngress("apply", m)
	unchanged("the apply")
	f.cf.FailRequests("GET", "/accounts/", http.StatusInternalServerError)
	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-failed", Kind: "ingress", Manifest: m}}); op.State != "failed" {
		t.Fatalf("apply %s, want failed", op.State)
	}
	unchanged("the failed apply")
	f.cf.FailRequests("GET", "/accounts/", 0)
	if _, ok, err := f.store.Settings(t.Context()); ok || err != nil {
		t.Fatalf("settings after an ingress apply: %v %v", ok, err)
	}

	if op := f.deploy("deploy-api", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy api %s: %s", op.State, op.Err)
	}
	unchanged("the deploy")
	settings, ok, err := f.store.Settings(t.Context())
	if err != nil || !ok {
		t.Fatalf("settings after the deploy: %v %v", ok, err)
	}
	stored, err := manifest.DecodeSettings(settings.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if got := stored.Ingress.Cloudflare.AccountID; got != "" {
		t.Errorf("the settings name account %q", got)
	}
	rel, err := f.store.Applied(t.Context(), "api")
	if err != nil {
		t.Fatal(err)
	}
	release, err := manifest.DecodeRelease(rel.Manifest, false)
	if err != nil {
		t.Fatal(err)
	}
	if release.Ingress != nil && release.Ingress.Cloudflare.AccountID != "" {
		t.Errorf("the release names account %q", release.Ingress.Cloudflare.AccountID)
	}
}
