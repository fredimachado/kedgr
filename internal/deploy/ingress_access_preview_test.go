package deploy

import (
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// dryDeploy previews a deploy of app at version as an admin and fails unless the plan carries an ingress decision.
func dryDeploy(t *testing.T, f *ingressFixture, app, version string, m manifest.Manifest, replace bool) Plan {
	t.Helper()
	p, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{App: app, Version: version, Manifest: m, ReplaceExisting: replace, DryRun: true}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Ingress == nil {
		t.Fatalf("plan without ingress: %+v", p)
	}
	return p
}

// dryApply previews an ingress apply of m as an admin.
func dryApply(t *testing.T, f *ingressFixture, m manifest.Manifest) Plan {
	t.Helper()
	p, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: m, DryRun: true}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Ingress == nil {
		t.Fatalf("plan without ingress: %+v", p)
	}
	return p
}

// accessDecision returns the Access decision of host's change in p.
func accessDecision(t *testing.T, p Plan, host string) string {
	t.Helper()
	for _, ch := range p.Ingress.Changes {
		if ch.Hostname == host {
			return ch.Access
		}
	}
	t.Fatalf("no change for %s in %+v", host, p.Ingress.Changes)
	return ""
}

// reloginNotes counts each re-login note of p by its hostname.
func reloginNotes(p Plan) map[string]int {
	out := map[string]int{}
	for _, n := range p.Ingress.Notes {
		if host, ok := strings.CutSuffix(n, ": users will log in again after the access policy changes"); ok {
			out[host]++
		}
	}
	return out
}

func TestAccessDryRunExplainsLiveChanges(t *testing.T) {
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")

	t.Run("recorded protection drives the warning", func(t *testing.T) {
		f := newIngressFixture(t)
		f.applyIngress("public", ingressManifest(t, ""))
		public := protectedManifest(t, family, imageApp("api", "", accessHost))
		protected := protectedManifest(t, family, imageApp("api", "family", accessHost))
		if op := f.deploy("first", "api", apiFirst, public); op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		// An ingress apply protects the hostname. No release of api records it.
		f.applyIngress("protect", protected)

		p := dryDeploy(t, f, "api", apiSecond, public, false)
		if p.Diff == nil || slices.ContainsFunc(p.Diff.Changes, func(c DiffChange) bool { return c.Area == "ingress" }) {
			t.Fatalf("releases declare the same public hostname, diff %+v", p.Diff)
		}
		want := accessHost + " becomes public; Kedgr removes the route's Access guard, then deletes its Access application"
		if got := accessDecision(t, p, accessHost); got != want {
			t.Errorf("public preview decision %q, want %q", got, want)
		}

		// The release comparison and the live decision disagree, and the preview keeps both.
		p = dryDeploy(t, f, "api", apiSecond, protected, false)
		if p.Diff == nil || !slices.Contains(p.Diff.Changes, DiffChange{Area: "ingress", Change: "~ " + accessHost + " becomes protected by access policy family"}) {
			t.Errorf("release diff %+v lacks the declared protection", p.Diff)
		}
		if got, want := accessDecision(t, p, accessHost), accessHost+" stays protected by access policy family (session 168h)"; got != want {
			t.Errorf("protected preview decision %q, want %q", got, want)
		}
	})

	t.Run("re-login notes list every affected application once", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api", "web")
		both := accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]},"ops":{"emails":["c@example.com"]}}`, "")
		f.applyIngress("apply", protectedManifest(t, both, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling)))
		narrowed := accessDecl(`{"family":{"emails":["a@example.com"]},"ops":{"emails":["c@example.com"]}}`, "")

		// A deploy of api narrows the policy web also uses: both users log in again.
		p := dryDeploy(t, f, "api", apiFirst, protectedManifest(t, narrowed, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling)), false)
		if got := reloginNotes(p); len(got) != 2 || got[accessHost] != 1 || got[accessSibling] != 1 {
			t.Errorf("deploy re-login notes %v in %q", got, p.Ingress.Notes)
		}
		if !slices.Contains(p.Ingress.Notes, "access policy family changes for every hostname that uses it") {
			t.Errorf("deploy notes %q do not name the shared policy", p.Ingress.Notes)
		}

		// api is rebound to ops and family is narrowed at once: api is still named once.
		p = dryApply(t, f, protectedManifest(t, narrowed, imageApp("api", "ops", accessHost), imageApp("web", "family", accessSibling)))
		if got := reloginNotes(p); len(got) != 2 || got[accessHost] != 1 || got[accessSibling] != 1 {
			t.Errorf("apply re-login notes %v in %q", got, p.Ingress.Notes)
		}
		want := accessHost + " changes from access policy family to ops (session 168h); Kedgr updates its Access application"
		if got := accessDecision(t, p, accessHost); got != want {
			t.Errorf("rebind decision %q, want %q", got, want)
		}

		// A pure addition widens the policy and logs no one out.
		wider := accessDecl(`{"family":{"emails":["a@example.com","b@example.com","d@example.com"]}}`, "")
		p = dryApply(t, f, protectedManifest(t, wider, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling)))
		if got := reloginNotes(p); len(got) != 0 {
			t.Errorf("addition re-login notes %v", got)
		}
	})

	takeoverFixture := func(t *testing.T, session string) *ingressFixture {
		f := newIngressFixture(t)
		f.applyIngress("public", ingressManifest(t, ""))
		ctx := t.Context()
		idp, err := f.api.CreateOneTimePIN(ctx, ingressAccount)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := f.api.CreateAccessPolicy(ctx, ingressAccount, cloudflare.AccessPolicySpec{Name: "family-manual", Decision: "allow", Include: []cloudflare.AccessRule{emailRule("a@example.com")}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.api.CreateAccessApp(ctx, ingressAccount, cloudflare.AccessAppSpec{Name: "manual", Type: "self_hosted",
			Destinations: []cloudflare.AccessDestination{{Type: "public", URI: accessHost}}, AllowedIDPs: []string{idp.ID}, AutoRedirectToIdentity: true,
			SessionDuration: session, Policies: []cloudflare.AccessPolicyLink{{ID: policy.ID, Precedence: 1}}}); err != nil {
			t.Fatal(err)
		}
		return f
	}
	const takeover = accessHost + ": Kedgr will take over the existing Access application"

	t.Run("an authorized replacement names the takeover", func(t *testing.T) {
		f := takeoverFixture(t, "24h")
		protected := protectedManifest(t, family, imageApp("api", "family", accessHost))
		p := dryDeploy(t, f, "api", apiFirst, protected, true)
		want := takeover + ", update it in place, mark it as Kedgr's and delete it when the hostname is removed; " + accessHost + " becomes protected by access policy family (session 168h)"
		if got := accessDecision(t, p, accessHost); got != want {
			t.Errorf("takeover decision %q, want %q", got, want)
		}
		p = dryDeploy(t, f, "api", apiFirst, protected, false)
		if !slices.Contains(p.Blockers, "Access application for "+accessHost+" is used by another configuration") {
			t.Errorf("blockers without replacement %q", p.Blockers)
		}
	})

	t.Run("a matching application is adopted without the takeover warning", func(t *testing.T) {
		f := takeoverFixture(t, "168h")
		p := dryDeploy(t, f, "api", apiFirst, protectedManifest(t, family, imageApp("api", "family", accessHost)), true)
		got := accessDecision(t, p, accessHost)
		if want := accessHost + " becomes protected by access policy family (session 168h); Kedgr adopts the matching Access application and its policy without changing them"; got != want {
			t.Errorf("adoption decision %q, want %q", got, want)
		}
	})

	t.Run("an adopted application already gone leaves the hostname public", func(t *testing.T) {
		f := takeoverFixture(t, "168h")
		seedApps(t, f.store, "api")
		protected := protectedManifest(t, family, imageApp("api", "family", accessHost))
		f.applyIngress("adopt", protected)
		rows, err := f.store.AccessApplications(t.Context(), "api")
		if err != nil || len(rows) != 1 || rows[0].Created {
			t.Fatalf("adopted rows %+v: %v", rows, err)
		}
		public := protectedManifest(t, family, imageApp("api", "", accessHost))
		release := accessHost + ": Kedgr releases the existing Access application; it stays in Cloudflare and still controls access, and deleting it there would make " + accessHost + " public"
		if got := accessDecision(t, dryApply(t, f, public), accessHost); got != release {
			t.Errorf("release decision %q, want %q", got, release)
		}
		// Someone deletes the adopted application in Cloudflare: nothing guards the hostname once its rule is public.
		if err = f.api.DeleteAccessApp(t.Context(), ingressAccount, rows[0].AppID); err != nil {
			t.Fatal(err)
		}
		want := accessHost + " becomes public; its adopted Access application is no longer in Cloudflare"
		if got := accessDecision(t, dryApply(t, f, public), accessHost); got != want {
			t.Errorf("decision without the adopted application %q, want %q", got, want)
		}
	})
}

// previewState is everything a preview must leave as it was: the operation history and releases, the stored ingress,
// routes, protection intents and Access rows, and the fake account's write log, login methods, policies, applications and
// tunnel configuration.
type previewState struct {
	History   []state.HistoryOperation
	Releases  []state.Release
	Ingress   state.IngressState
	Routes    []state.IngressRoute
	Intents   []state.AccessIntent
	Apps      []state.AccessApplication
	Policies  []state.AccessPolicy
	Writes    int
	Providers []cloudflare.IdentityProvider
	Live      []cloudflare.AccessPolicy
	LiveApps  []cloudflare.AccessApp
	Config    cloudflare.TunnelConfig
}

func capturePreviewState(t *testing.T, f *ingressFixture) previewState {
	t.Helper()
	ctx := t.Context()
	var s previewState
	var err error
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	s.History, err = f.store.DeployHistory(ctx, "api")
	check(err)
	s.Releases, err = f.store.Releases(ctx)
	check(err)
	s.Ingress, err = f.store.Ingress(ctx)
	check(err)
	s.Routes, err = f.store.IngressRoutes(ctx, "")
	check(err)
	s.Intents, err = f.store.AccessIntents(ctx, "")
	check(err)
	s.Apps, err = f.store.AccessApplications(ctx, "")
	check(err)
	s.Policies, err = f.store.AccessPolicies(ctx)
	check(err)
	s.Writes = writeCount(f)
	s.Providers, err = f.api.IdentityProviders(ctx, ingressAccount)
	check(err)
	s.Live, err = f.api.AccessPolicies(ctx, ingressAccount)
	check(err)
	s.LiveApps, err = f.api.AccessApps(ctx, ingressAccount)
	check(err)
	s.Config = f.tunnelConfig(f.tunnel().ID)
	return s
}

func TestAccessDryRunHasNoSideEffects(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "web")
	both := accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]}}`, "")
	narrowed := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "24h")
	public := protectedManifest(t, both, imageApp("api", "", accessHost), imageApp("web", "", accessSibling))
	protected := protectedManifest(t, both, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling))
	f.applyIngress("public", public)
	if op := f.deploy("first", "api", apiFirst, public); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	admin := Actor{ID: "admin", Admin: true}
	preview := func(name string, req Request, check func(Plan)) {
		t.Helper()
		before := capturePreviewState(t, f)
		req.RequestID, req.DryRun = "preview-"+strings.ReplaceAll(name, " ", "-"), true
		p, err := f.ctrl.Plan(t.Context(), admin, req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		check(p)
		if after := capturePreviewState(t, f); !reflect.DeepEqual(after, before) {
			t.Errorf("%s changed state:\nbefore %+v\nafter  %+v", name, before, after)
		}
		if _, err := f.store.OperationForRequest(t.Context(), req.RequestID); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("%s: operation for the preview: %v", name, err)
		}
	}
	planned := func(name, host, want string) func(Plan) {
		return func(p Plan) {
			t.Helper()
			if p.Ingress == nil || len(p.Blockers) != 0 {
				t.Fatalf("%s: plan %+v", name, p)
			}
			if got := accessDecision(t, p, host); !strings.Contains(got, want) {
				t.Errorf("%s: decision %q lacks %q", name, got, want)
			}
		}
	}

	// No login method, policy or application exists yet: the previews plan them all and create none.
	preview("first protection", Request{DeployRequest: api.DeployRequest{App: "api", Version: apiSecond, Manifest: protected}},
		planned("first protection", accessHost, "Kedgr creates its Access application"))
	preview("protecting apply", Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: protected}},
		planned("protecting apply", accessSibling, "Kedgr creates its Access application"))

	f.applyIngress("protect", protected)
	if op := f.deploy("second", "api", apiSecond, protected); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	// A narrowing that would revoke sessions, a removal of protection and a rollback to the public release.
	preview("narrowing", Request{DeployRequest: api.DeployRequest{App: "api", Version: apiFirst, Manifest: protectedManifest(t, narrowed, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling))}},
		planned("narrowing", accessHost, "Kedgr updates its Access application"))
	preview("unprotecting apply", Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: public}},
		planned("unprotecting apply", accessSibling, accessSibling+" becomes public"))
	preview("rollback", Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api"}},
		planned("rollback", accessHost, accessHost+" becomes public"))
}
