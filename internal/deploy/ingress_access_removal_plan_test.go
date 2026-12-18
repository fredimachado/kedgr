package deploy

import (
	"net/http"
	"regexp"
	"slices"
	"testing"

	"kedgr/internal/api"
)

// removalDigest is the form of a plan's Access digest.
var removalDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// planOf is the dry run of req as an administrator.
func (f *ingressFixture) planOf(req api.DeployRequest) Plan {
	f.t.Helper()
	req.DryRun = true
	p, err := f.ctrl.Plan(f.t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: req})
	if err != nil {
		f.t.Fatalf("%s preview: %v", req.Kind, err)
	}
	return p
}

// TestAccessRemovalPreviewsCarryNotes checks that a removal's preview names the Access work that has no route change of
// its own, and fingerprints it: the application a cut-short removal left, once its route is gone, and the policies a
// destroy deletes after the last application.
func TestAccessRemovalPreviewsCarryNotes(t *testing.T) {
	const appDeletion = accessHost + ": Kedgr stops publishing it, then deletes its Access application"
	const policyDeletion = "access policy family: Kedgr deletes it after its last application"
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")

	t.Run("route-free retry", func(t *testing.T) {
		f := newIngressFixture(t)
		f.applyIngress("ingress", ingressManifest(t, ""))
		if op := f.deploy("protect", "api", apiFirst, protectedManifest(t, family, imageApp("api", "family", accessHost))); op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		f.cf.FailRequests("DELETE", "/accounts/"+ingressAccount+"/access/apps", http.StatusInternalServerError)
		if op := f.removeApp("remove", "api"); op.State != "failed" || op.Err != string(errAccessUpdate) {
			t.Fatalf("remove %s: %s", op.State, op.Err)
		}
		f.cf.ClearFailures()
		p := f.planOf(api.DeployRequest{Kind: "remove", App: "api"})
		if p.Remove == nil || len(p.Remove.Ingress) != 0 {
			f.t.Fatalf("remove preview %+v", p.Remove)
		}
		if !slices.Equal(p.Remove.Notes, []string{policyDeletion, appDeletion}) {
			t.Errorf("remove preview notes %q, want the policy and application deletions", p.Remove.Notes)
		}
		if !removalDigest.MatchString(p.Remove.AccessDigest) {
			t.Errorf("remove preview digest %q", p.Remove.AccessDigest)
		}
	})

	t.Run("destroy", func(t *testing.T) {
		f := newIngressFixture(t)
		docker := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}, bound: f.bound}
		f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
		f.applyIngress("ingress", ingressManifest(t, ""))
		m := protectedManifest(t, family, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling))
		for _, app := range []string{"api", "web"} {
			if op := f.deploy("deploy-"+app, app, apiFirst, m); op.State != "succeeded" {
				t.Fatalf("deploy %s %s: %s", app, op.State, op.Err)
			}
		}
		p := f.planOf(api.DeployRequest{Kind: "destroy", Confirm: f.ctrl.id().String()})
		if p.Destroy == nil || len(p.Destroy.Apps) != 2 {
			f.t.Fatalf("destroy preview %+v", p.Destroy)
		}
		if !slices.Contains(p.Destroy.Notes, policyDeletion) {
			t.Errorf("destroy preview notes %q, want %q", p.Destroy.Notes, policyDeletion)
		}
		if !removalDigest.MatchString(p.Destroy.AccessDigest) {
			t.Errorf("destroy preview digest %q", p.Destroy.AccessDigest)
		}
		for _, a := range p.Destroy.Apps {
			if !removalDigest.MatchString(a.AccessDigest) {
				t.Errorf("%s preview digest %q", a.App, a.AccessDigest)
			}
		}
	})
}
