package deploy

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/state"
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

// TestAccessIntentsOfFailedFirstApplyDoNotBlockRemoval checks that the intents a protected ingress apply records before
// its first tunnel, when creating that tunnel fails, are forgotten by remove and destroy without a Cloudflare call.
func TestAccessIntentsOfFailedFirstApplyDoNotBlockRemoval(t *testing.T) {
	const forgotten = ": Kedgr forgets the Access protection an ingress apply recorded before its tunnel existed; nothing changes in Cloudflare"
	m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling))
	for _, tc := range []struct {
		name    string
		preview func(f *ingressFixture) []string
		run     func(f *ingressFixture) state.Operation
		left    []string // the hostnames whose intents stay
	}{
		{"remove", func(f *ingressFixture) []string {
			p := f.planOf(api.DeployRequest{Kind: "remove", App: "api"})
			if p.Remove == nil || len(p.Remove.Blockers) != 0 {
				f.t.Fatalf("remove preview %+v", p.Remove)
			}
			return p.Remove.Notes
		}, func(f *ingressFixture) state.Operation { return f.removeApp("remove", "api") }, []string{accessSibling}},
		{"destroy", func(f *ingressFixture) []string {
			p := f.planOf(api.DeployRequest{Kind: "destroy", Confirm: f.ctrl.id().String()})
			if p.Destroy == nil || len(p.Destroy.Blockers) != 0 || len(p.Destroy.Apps) != 2 {
				f.t.Fatalf("destroy preview %+v", p.Destroy)
			}
			notes := slices.Clone(p.Destroy.Notes)
			for _, a := range p.Destroy.Apps {
				notes = append(notes, a.Notes...)
			}
			return notes
		}, func(f *ingressFixture) state.Operation {
			return f.run(Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: f.ctrl.id().String()}})
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			docker := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}, bound: f.bound}
			f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
			for _, app := range []string{"api", "web"} {
				if op := f.deploy("deploy-"+app, app, apiFirst, m); op.State != "succeeded" {
					t.Fatalf("deploy %s %s: %s", app, op.State, op.Err)
				}
			}
			f.cf.FailRequests("POST", "/accounts/"+ingressAccount+"/cfd_tunnel", http.StatusInternalServerError)
			if op := applyAccess(f, "protect", m, false); op.State != "failed" {
				t.Fatalf("ingress apply %s: %s", op.State, op.Err)
			}
			f.cf.ClearFailures()
			if _, err := f.store.Ingress(t.Context()); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("stored ingress after the failed apply: %v", err)
			}
			if _, _, intents := accessRows(t, f.store); len(intents) != 2 {
				t.Fatalf("intents %+v, want both recorded", intents)
			}
			n := writeCount(f)
			if notes := tc.preview(f); !slices.Contains(notes, accessHost+forgotten) {
				t.Errorf("preview notes %q, want %q", notes, accessHost+forgotten)
			}
			if op := tc.run(f); op.State != "succeeded" {
				t.Fatalf("%s %s: %s", tc.name, op.State, op.Err)
			}
			var left []string
			_, _, intents := accessRows(t, f.store)
			for _, i := range intents {
				left = append(left, i.Hostname)
			}
			if !slices.Equal(left, tc.left) {
				t.Errorf("intents left for %q, want %q", left, tc.left)
			}
			if log := writeLog(f, n); len(log) != 0 {
				t.Errorf("%s wrote to Cloudflare: %q", tc.name, log)
			}
		})
	}
}

// privateDestinations points f's controller at a proxy of its Cloudflare fake that lists every public destination of
// marker as a private destination of host. The fake keeps public destinations only, as Kedgr writes them.
func privateDestinations(t *testing.T, f *ingressFixture, marker, host string) {
	t.Helper()
	target, err := url.Parse(f.ctrl.CloudflareURL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: target.Scheme, Host: target.Host})
	proxy.ModifyResponse = func(resp *http.Response) error {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		resp.Body.Close() //nolint:errcheck,gosec // The body was read whole.
		body = bytes.ReplaceAll(body, []byte(`{"type":"public","uri":"`+marker+`"}`), []byte(`{"type":"private","uri":"`+host+`"}`))
		resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		return nil
	}
	srv := httptest.NewServer(proxy)
	t.Cleanup(srv.Close)
	f.ctrl.CloudflareURL = srv.URL + target.Path
}

// TestAccessReleaseOfMovedAdoptedAppIsPublic checks that an adopted application that no longer covers its hostname is
// not promised to control access there: the hostname becomes public once its guard comes off. A private destination
// under the same hostname does not cover it.
func TestAccessReleaseOfMovedAdoptedAppIsPublic(t *testing.T) {
	const marker = "private-marker.example.com"
	for _, tc := range []struct {
		name    string
		to      string // the public destination the application moves to
		private bool   // Cloudflare lists that destination as a private one under the hostname
	}{
		{"another hostname", "elsewhere.example.com", false},
		{"private destination", marker, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			f.applyIngress("ingress", ingressManifest(t, ""))
			w := &accessWorld{t: t, f: f}
			w.otp()
			manual := w.policy("manual", emailRule("a@example.com"))
			adopted := w.app("manual adopt", accessHost, "168h", manual.ID)
			decl := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
			if op := f.deploy("adopt", "api", apiFirst, protectedManifest(t, decl, imageApp("api", "family", accessHost))); op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
			if rows, _, _ := accessRows(t, f.store); len(rows) != 1 || rows[0].Created || rows[0].AppID != adopted.ID {
				t.Fatalf("application rows %+v, want the adopted one", rows)
			}
			public := func(t *testing.T) string {
				t.Helper()
				p := f.planOf(api.DeployRequest{Kind: "ingress", Manifest: protectedManifest(t, decl, imageApp("api", "", accessHost))})
				if p.Ingress == nil {
					t.Fatalf("ingress preview %+v", p)
				}
				for _, ch := range p.Ingress.Changes {
					if ch.Hostname == accessHost {
						return ch.Access
					}
				}
				t.Fatalf("no change for %s: %+v", accessHost, p.Ingress.Changes)
				return ""
			}
			if got := public(t); !strings.Contains(got, "still controls access") {
				t.Fatalf("release of the covering application %q", got)
			}
			spec := adopted.AccessAppSpec
			spec.Destinations = []cloudflare.AccessDestination{{Type: "public", URI: tc.to}}
			if _, err := f.api.UpdateAccessApp(t.Context(), ingressAccount, adopted.ID, spec); err != nil {
				t.Fatal(err)
			}
			if tc.private {
				privateDestinations(t, f, marker, accessHost)
			}
			if got, want := public(t), accessHost+" becomes public; its adopted Access application no longer covers it"; got != want {
				t.Errorf("release of the moved application %q, want %q", got, want)
			}
		})
	}
}
