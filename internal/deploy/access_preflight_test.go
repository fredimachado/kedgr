package deploy

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// accessManifest is ingressManifest with Access configured and api's web role protected by the policy family.
func accessManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	m := ingressManifest(t, `,"access":{"login":["onetimepin"],"policies":{"family":{"emails":["a@example.com"]}}}`)
	app := m.Apps["api"]
	role := app.Roles["web"]
	policy := "family"
	role.Access = &policy
	app.Roles["web"] = role
	m.Apps["api"] = app
	return m
}

// accessFault is one way the Access reads fail, and the public reason that must stop the operation.
type accessFault struct {
	name   string
	inject func(*cftest.Fake)
	reason Refusal
}

func accessReadFaults() []accessFault {
	fail := func(path string, status int) func(*cftest.Fake) {
		return func(f *cftest.Fake) { f.FailRequests("GET", "/accounts/"+ingressAccount+"/access/"+path, status) }
	}
	return []accessFault{
		{"missing team", func(f *cftest.Fake) { f.SetOrganization("", "") }, errAccessTeam},
		{"malformed organization", func(f *cftest.Fake) { f.SetOrganization("team.example.com", "24h") }, errAccessUnavailable},
		{"organization forbidden", fail("organizations", http.StatusForbidden), errAccessOrganizationsPermission},
		{"providers unauthorized", fail("identity_providers", http.StatusUnauthorized), errAccessOrganizationsPermission},
		{"policies forbidden", fail("policies", http.StatusForbidden), errAccessAppsPermission},
		{"applications forbidden", fail("apps", http.StatusForbidden), errAccessAppsPermission},
		{"applications unavailable", fail("apps", http.StatusServiceUnavailable), errAccessUnavailable},
	}
}

// cloudflareMutations lists the Cloudflare writes the fixture saw.
func cloudflareMutations(f *ingressFixture) []string {
	var out []string
	for _, call := range f.calls.all() {
		if strings.HasPrefix(call, "cloudflare ") {
			out = append(out, call)
		}
	}
	return out
}

func TestAccessPreflightStopsBeforePublication(t *testing.T) {
	for _, fault := range accessReadFaults() {
		t.Run(fault.name, func(t *testing.T) {
			t.Run("first ingress apply", func(t *testing.T) {
				f := newIngressFixture(t)
				seedDeployed(t, f.store, "api", apiBinding())
				fault.inject(f.cf)
				f.calls.reset()
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "protected-apply", Kind: "ingress", Manifest: accessManifest(t)}})
				if op.State != "failed" || op.Err != string(fault.reason) {
					t.Fatalf("apply = %s: %q, want %q", op.State, op.Err, fault.reason)
				}
				if writes := cloudflareMutations(f); len(writes) != 0 {
					t.Errorf("failed preflight changed Cloudflare: %v", writes)
				}
				if f.tunnel() != nil || !f.connectorMissing() {
					t.Error("failed preflight created a tunnel or connector")
				}
				if _, err := f.store.Ingress(t.Context()); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("failed preflight recorded ingress: %v", err)
				}
				if _, err := f.store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("failed preflight retained the lock: %v", err)
				}
			})
			t.Run("deploy after ingress", func(t *testing.T) {
				f := newIngressFixture(t)
				f.applyIngress("initial", ingressManifest(t, ""))
				tunnel := f.tunnel()
				if tunnel == nil {
					t.Fatal("no tunnel")
				}
				config := f.cf.Config(tunnel.ID)
				records := f.cf.Records(f.zone)
				protectedBefore, err := f.store.Protected(t.Context())
				if err != nil || protectedBefore {
					t.Fatalf("Protected before = %v, %v", protectedBefore, err)
				}
				m := accessManifest(t)
				m.Protected = true
				fault.inject(f.cf)
				f.calls.reset()
				op := f.deploy("protected-deploy", "api", apiFirst, m)
				if op.State != "failed" || op.Err != string(fault.reason) {
					t.Fatalf("deploy = %s: %q, want %q", op.State, op.Err, fault.reason)
				}
				if calls := f.calls.all(); len(calls) != 0 {
					t.Errorf("failed preflight changed Cloudflare or Docker: %v", calls)
				}
				if got := f.cf.Config(tunnel.ID); string(got) != string(config) {
					t.Errorf("tunnel configuration changed: %s", got)
				}
				if got := f.cf.Records(f.zone); !slices.Equal(got, records) {
					t.Errorf("DNS records changed: %+v", got)
				}
				if protected, err := f.store.Protected(t.Context()); err != nil || protected != protectedBefore {
					t.Errorf("Protected = %v, %v; want %v", protected, err, protectedBefore)
				}
				if _, err := f.store.Applied(t.Context(), "api"); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("failed preflight recorded a release: %v", err)
				}
				if _, err := f.store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("failed preflight retained the lock: %v", err)
				}
			})
			t.Run("dry runs", func(t *testing.T) {
				f := newIngressFixture(t)
				f.applyIngress("initial", ingressManifest(t, ""))
				seedDeployed(t, f.store, "api", apiBinding())
				fault.inject(f.cf)
				f.calls.reset()
				actor := Actor{ID: "admin", Admin: true}
				plan, err := f.ctrl.Plan(t.Context(), actor, Request{DeployRequest: api.DeployRequest{RequestID: "dry-deploy", App: "api", Version: apiFirst, Manifest: accessManifest(t), DryRun: true}})
				if err != nil || !slices.Contains(plan.Blockers, string(fault.reason)) {
					t.Errorf("deploy dry run blockers %q, %v; want %q", plan.Blockers, err, fault.reason)
				}
				_, err = f.ctrl.Plan(t.Context(), actor, Request{DeployRequest: api.DeployRequest{RequestID: "dry-apply", Kind: "ingress", Manifest: accessManifest(t), DryRun: true}})
				var r Refusal
				if !errors.As(err, &r) || r != fault.reason {
					t.Errorf("ingress dry run = %v, want %q", err, fault.reason)
				}
				if writes := cloudflareMutations(f); len(writes) != 0 {
					t.Errorf("dry run changed Cloudflare: %v", writes)
				}
			})
		})
	}
	t.Run("Compose deploy", func(t *testing.T) {
		policy := "family"
		host := webHostname
		host.Access = &policy
		p := newComposePublish(t, false, host)
		p.m.Ingress.Cloudflare.Access = &manifest.CloudflareAccess{Login: []string{"onetimepin"}, Policies: map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}}
		p.seedIngress(true)
		p.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/policies", http.StatusForbidden)
		op := p.deploy("protected-compose")
		if op.State != "failed" || op.Err != string(errAccessAppsPermission) {
			t.Fatalf("Compose = %s: %q", op.State, op.Err)
		}
		for _, call := range p.calls.all() {
			if strings.HasPrefix(call, "cloudflare ") {
				t.Errorf("failed preflight changed Cloudflare: %s", call)
			}
		}
		if _, err := p.store.Applied(t.Context(), "db"); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("failed preflight applied the Compose release: %v", err)
		}
	})
	t.Run("public manifest reads no Access", func(t *testing.T) {
		f := newIngressFixture(t)
		for _, path := range []string{"organizations", "identity_providers", "policies", "apps"} {
			f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/"+path, http.StatusForbidden)
		}
		seedDeployed(t, f.store, "api", apiBinding())
		f.applyIngress("public", ingressManifest(t, ""))
		if op := f.deploy("public-deploy", "api", apiFirst, ingressManifest(t, "")); op.State != "succeeded" {
			t.Fatalf("public deploy = %s: %s", op.State, op.Err)
		}
	})
	t.Run("stored Access work in scope reads Access", func(t *testing.T) {
		for _, owner := range []string{"api", "other"} {
			f := newIngressFixture(t)
			seedDeployed(t, f.store, "api", apiBinding())
			f.applyIngress("public", ingressManifest(t, ""))
			op, _, err := f.store.Admit(t.Context(), state.Admission{RequestID: "seed-access-" + owner, ActorID: "admin", Kind: "ingress", App: "ingress", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			row := state.AccessApplication{Hostname: owner + ".example.com", App: owner, Role: "web", AccountID: ingressAccount, AppID: "00000000-0000-4000-8000-0000000000aa",
				Policy: "family", PolicyID: "00000000-0000-4000-8000-0000000000bb", Audience: "aud", TeamName: "fixture", Session: "168h", Created: true}
			if err := f.store.SetAccessApplication(t.Context(), op.ID, row); err != nil {
				t.Fatal(err)
			}
			if err := f.store.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}
			f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/apps", http.StatusForbidden)
			op = f.deploy("public-deploy-"+owner, "api", apiFirst, ingressManifest(t, ""))
			want := map[string]string{"api": string(errAccessAppsPermission), "other": ""}[owner]
			if op.Err != want {
				t.Errorf("deploy of api with a stored Access application of %s = %s: %q, want %q", owner, op.State, op.Err, want)
			}
		}
	})
	t.Run("passing preflight reaches the temporary refusal", func(t *testing.T) {
		f := newIngressFixture(t)
		seedDeployed(t, f.store, "api", apiBinding())
		f.calls.reset()
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "protected-apply", Kind: "ingress", Manifest: accessManifest(t)}})
		if op.State != "failed" || op.Err != string(errAccessPublicationUnavailable) {
			t.Fatalf("apply = %s: %q", op.State, op.Err)
		}
		if writes := cloudflareMutations(f); len(writes) != 0 || f.tunnel() != nil {
			t.Errorf("refused apply changed Cloudflare: %v", writes)
		}
	})
}

// TestAccessWritePermissionRefusals checks the D2 mapping slice 6's Access preparation applies to its first real write.
// The reads succeed through the shared planner, then each write is refused by the account.
func TestAccessWritePermissionRefusals(t *testing.T) {
	ctx := context.Background()
	spec := cloudflare.AccessPolicySpec{Name: "p", Decision: "allow", Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}}}
	appSpec := func(idp, policy string) cloudflare.AccessAppSpec {
		return cloudflare.AccessAppSpec{Name: "a", Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: "api.example.com"}},
			AllowedIDPs: []string{idp}, AutoRedirectToIdentity: true, SessionDuration: "168h", Policies: []cloudflare.AccessPolicyLink{{ID: policy, Precedence: 1}}}
	}
	type seeded struct{ idp, policy, app string }
	for _, tc := range []struct {
		name   string
		family accessFamily
		method string
		path   func(seeded) string
		write  func(*cloudflare.Client, seeded) error
		want   Refusal
	}{
		{"one-time PIN creation", accessOrganizations, "POST", func(seeded) string { return "/identity_providers" },
			func(c *cloudflare.Client, _ seeded) error {
				_, err := c.CreateOneTimePIN(ctx, ingressAccount)
				return err
			}, errAccessOrganizationsPermission},
		{"policy creation", accessApps, "POST", func(seeded) string { return "/policies" },
			func(c *cloudflare.Client, _ seeded) error {
				_, err := c.CreateAccessPolicy(ctx, ingressAccount, spec)
				return err
			}, errAccessAppsPermission},
		{"policy update", accessApps, "PUT", func(s seeded) string { return "/policies/" + s.policy },
			func(c *cloudflare.Client, s seeded) error {
				_, err := c.UpdateAccessPolicy(ctx, ingressAccount, s.policy, spec)
				return err
			}, errAccessAppsPermission},
		{"application creation", accessApps, "POST", func(seeded) string { return "/apps" },
			func(c *cloudflare.Client, s seeded) error {
				_, err := c.CreateAccessApp(ctx, ingressAccount, appSpec(s.idp, s.policy))
				return err
			}, errAccessAppsPermission},
		{"application update", accessApps, "PUT", func(s seeded) string { return "/apps/" + s.app },
			func(c *cloudflare.Client, s seeded) error {
				_, err := c.UpdateAccessApp(ctx, ingressAccount, s.app, appSpec(s.idp, s.policy))
				return err
			}, errAccessAppsPermission},
	} {
		for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
			t.Run(tc.name+" "+http.StatusText(status), func(t *testing.T) {
				f := newIngressFixture(t)
				tid := f.cf.AddTunnel(ingressTunnel, true)
				var s seeded
				idp, err := f.api.CreateOneTimePIN(ctx, ingressAccount)
				if err != nil {
					t.Fatal(err)
				}
				policy, err := f.api.CreateAccessPolicy(ctx, ingressAccount, spec)
				if err != nil {
					t.Fatal(err)
				}
				app, err := f.api.CreateAccessApp(ctx, ingressAccount, cloudflare.AccessAppSpec{Name: "seed", Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: "seed.example.com"}},
					AllowedIDPs: []string{idp.ID}, AutoRedirectToIdentity: true, SessionDuration: "168h", Policies: []cloudflare.AccessPolicyLink{{ID: policy.ID, Precedence: 1}}})
				if err != nil {
					t.Fatal(err)
				}
				s = seeded{idp.ID, policy.ID, app.ID}
				before := len(f.cf.Snapshot().Writes)
				op := openIngressPlan(t, f.store)
				sy := &ingressSync{c: f.ctrl, cf: f.api, opID: op.ID, st: state.IngressState{AccountID: ingressAccount, TunnelID: tid, DNS: true}}
				wants := []RouteWant{{Hostname: "api.example.com", App: "api", Role: "web", Service: "http://api:80", Access: "family"}}
				if _, _, _, err := sy.plan(ctx, wants, everyRoute, false); err != nil {
					t.Fatalf("reads refused: %v", err)
				}
				f.cf.FailRequests(tc.method, "/accounts/"+ingressAccount+"/access"+tc.path(s), status)
				err = accessWriteRefusal(tc.family, tc.write(f.api, s))
				want := tc.want
				if status == http.StatusInternalServerError {
					want = errAccessUpdate
				}
				var r Refusal
				if !errors.As(err, &r) || r != want || !PublicMessage(err.Error()) {
					t.Fatalf("refusal %v, want %q", err, want)
				}
				for _, w := range f.cf.Snapshot().Writes[before:] {
					if w.Kind != "injected_failure" {
						t.Errorf("refused write changed Cloudflare: %+v", w)
					}
				}
			})
		}
	}
	if err := accessWriteRefusal(accessApps, nil); err != nil {
		t.Fatalf("a successful write is refused: %v", err)
	}
}
