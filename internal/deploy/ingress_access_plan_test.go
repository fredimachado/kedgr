package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// Hostnames of the Access planning tests. api.example.com belongs to the deployed api app; web.example.com and
// other.example.com belong to apps outside the planned deployment.
const (
	accessHost      = "api.example.com"
	accessSibling   = "web.example.com"
	accessUnrelated = "other.example.com"
)

func emailRule(a string) cloudflare.AccessRule {
	return cloudflare.AccessRule{Email: &cloudflare.AccessEmail{Email: a}}
}

func domainRule(d string) cloudflare.AccessRule {
	return cloudflare.AccessRule{EmailDomain: &cloudflare.AccessDomain{Domain: d}}
}

func groupRule(id string) cloudflare.AccessRule {
	return cloudflare.AccessRule{Group: &cloudflare.AccessGroup{ID: id}}
}

// describeRules lists policy includes in a stable form, such as email:a@example.com.
func describeIncludes(rules []cloudflare.AccessRule) []string {
	var out []string
	for _, r := range rules {
		switch {
		case r.Email != nil:
			out = append(out, "email:"+r.Email.Email)
		case r.EmailDomain != nil:
			out = append(out, "domain:"+r.EmailDomain.Domain)
		case r.Group != nil:
			out = append(out, "group:"+r.Group.ID)
		default:
			out = append(out, "other")
		}
	}
	slices.Sort(out)
	return out
}

// accessWorld seeds the fake account directly through the API client. Seeding writes are not part of what a test
// observes: writesSince counts from the last mark.
type accessWorld struct {
	t     *testing.T
	f     *ingressFixture
	tid   string
	idp   string
	mark  int
	seeds int
}

func newAccessWorld(t *testing.T) *accessWorld {
	t.Helper()
	f := newIngressFixture(t)
	return &accessWorld{t: t, f: f, tid: f.cf.AddTunnel(ingressTunnel, true)}
}

func (w *accessWorld) otp() string {
	w.t.Helper()
	idp, err := w.f.api.CreateOneTimePIN(w.t.Context(), ingressAccount)
	if err != nil {
		w.t.Fatal(err)
	}
	w.idp = idp.ID
	return idp.ID
}

func (w *accessWorld) policy(name string, rules ...cloudflare.AccessRule) cloudflare.AccessPolicy {
	w.t.Helper()
	p, err := w.f.api.CreateAccessPolicy(w.t.Context(), ingressAccount, cloudflare.AccessPolicySpec{Name: name, Decision: "allow", Include: rules})
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

// app seeds a self-hosted application for host that matches Kedgr's desired settings, with the given name, session and
// policy.
func (w *accessWorld) app(name, host, session, policyID string) cloudflare.AccessApp {
	w.t.Helper()
	a, err := w.f.api.CreateAccessApp(w.t.Context(), ingressAccount, cloudflare.AccessAppSpec{Name: name, Type: "self_hosted",
		Destinations: []cloudflare.AccessDestination{{Type: "public", URI: host}}, AllowedIDPs: []string{w.idp}, AutoRedirectToIdentity: true,
		SessionDuration: session, Policies: []cloudflare.AccessPolicyLink{{ID: policyID, Precedence: 1}}})
	if err != nil {
		w.t.Fatal(err)
	}
	return a
}

// record stores Access rows as an earlier operation would have.
func (w *accessWorld) record(policies []state.AccessPolicy, apps []state.AccessApplication) {
	w.t.Helper()
	ctx := w.t.Context()
	w.seeds++
	op, _, err := w.f.store.Admit(ctx, state.Admission{RequestID: fmt.Sprintf("seed-access-%s-%d", w.t.Name(), w.seeds), ActorID: "admin", Kind: "ingress", App: "ingress", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		w.t.Fatal(err)
	}
	for _, p := range policies {
		if err = w.f.store.SetAccessPolicy(ctx, op.ID, p); err != nil {
			w.t.Fatal(err)
		}
	}
	for _, a := range apps {
		if err = w.f.store.SetAccessApplication(ctx, op.ID, a); err != nil {
			w.t.Fatal(err)
		}
	}
	if err = w.f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		w.t.Fatal(err)
	}
}

// ownedApp is the row of an application Kedgr created for host under policy.
func ownedApp(app string, a cloudflare.AccessApp, host, policy, policyID string) state.AccessApplication {
	return state.AccessApplication{Hostname: host, App: app, Role: "web", AccountID: ingressAccount, AppID: a.ID, Policy: policy, PolicyID: policyID,
		Audience: a.AUD, TeamName: "fixture", Session: "168h", Created: true}
}

func (w *accessWorld) markWrites() { w.mark = len(w.f.cf.Snapshot().Writes) }

func (w *accessWorld) writesSince() []string {
	var out []string
	for _, wr := range w.f.cf.Snapshot().Writes[w.mark:] {
		out = append(out, wr.Method+" "+wr.Kind)
	}
	return out
}

// plan runs one read-only ingress pass over wants with the given Access block.
func (w *accessWorld) plan(access *manifest.CloudflareAccess, wants []RouteWant, replace, rollback bool) ingressWork {
	w.t.Helper()
	w.markWrites()
	sy := &ingressSync{c: w.f.ctrl, cf: w.f.api, access: access, rollback: rollback, st: state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: w.tid, TunnelName: ingressTunnel, DNS: true}}
	work, err := sy.plan(w.t.Context(), wants, everyRoute, replace)
	if err != nil {
		w.t.Fatal(err)
	}
	if writes := w.writesSince(); len(writes) != 0 {
		w.t.Fatalf("planning wrote to Cloudflare: %v", writes)
	}
	return work
}

func accessBlock(policies map[string]manifest.AccessPolicy) *manifest.CloudflareAccess {
	return &manifest.CloudflareAccess{Login: []string{"onetimepin"}, Policies: policies}
}

func protectedWant(host, app, policy string) RouteWant {
	return RouteWant{Hostname: host, App: app, Role: "web", Service: "http://" + app + ":80", Access: policy}
}

func policyStep(t *testing.T, w accessWork, name string) accessPolicyStep {
	t.Helper()
	for _, p := range w.Policies {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no policy step %s in %+v", name, w.Policies)
	return accessPolicyStep{}
}

func appStep(t *testing.T, w accessWork, host string) accessAppStep {
	t.Helper()
	for _, a := range w.Apps {
		if a.Want.Hostname == host {
			return a
		}
	}
	t.Fatalf("no application step %s in %+v", host, w.Apps)
	return accessAppStep{}
}

func revoked(w accessWork) []string {
	var out []string
	for _, r := range w.Revoke {
		out = append(out, r.Hostname+"="+r.AppID)
	}
	return out
}

func TestAccessAdoptionAndReplacement(t *testing.T) {
	family := map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com", "b@example.com"}}}
	want := []RouteWant{protectedWant(accessHost, "api", "family")}
	foreign := scope.ID{Project: "demo", Environment: "other"}

	t.Run("an exact unmarked application and policy are adopted read-only", func(t *testing.T) {
		w := newAccessWorld(t)
		w.otp()
		p := w.policy("family-manual", emailRule("b@example.com"), emailRule("a@example.com"))
		a := w.app("manual", accessHost, "168h", p.ID)
		work := w.plan(accessBlock(family), want, false, false)
		if len(work.Plan.Conflicts) != 0 {
			t.Fatalf("conflicts %q", work.Plan.Conflicts)
		}
		ps, as := policyStep(t, work.Access, "family"), appStep(t, work.Access, accessHost)
		if ps.Action != accessAdopt || ps.Live == nil || ps.Live.ID != p.ID {
			t.Errorf("policy step %+v, want adoption of %s", ps, p.ID)
		}
		if as.Action != accessAdopt || as.Live == nil || as.Live.ID != a.ID || as.Policy != "family" {
			t.Errorf("application step %+v, want adoption of %s", as, a.ID)
		}
		if len(work.Access.Revoke) != 0 || work.Access.CreateProvider || work.Access.ProviderID != w.idp || work.Access.TeamName != "fixture" {
			t.Errorf("access work %+v", work.Access)
		}
	})

	t.Run("a member change to an adopted policy conflicts", func(t *testing.T) {
		w := newAccessWorld(t)
		w.otp()
		p := w.policy("family-manual", emailRule("a@example.com"), emailRule("b@example.com"))
		a := w.app("manual", accessHost, "168h", p.ID)
		row := ownedApp("api", a, accessHost, "family", p.ID)
		row.Created = false
		w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: p.ID}}, []state.AccessApplication{row})
		narrowed := map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}
		work := w.plan(accessBlock(narrowed), want, false, false)
		if !slices.Contains(work.Plan.Conflicts, "access policy family was adopted; Kedgr does not change its members") {
			t.Errorf("conflicts %q", work.Plan.Conflicts)
		}
		for _, s := range work.Access.Policies {
			if s.Live != nil && s.Live.ID == p.ID && s.Action != accessKeep {
				t.Errorf("adopted policy planned for %v", s.Action)
			}
		}
	})

	differing := func(t *testing.T, name string) (*accessWorld, cloudflare.AccessPolicy, cloudflare.AccessApp) {
		w := newAccessWorld(t)
		w.otp()
		p := w.policy("family-manual", emailRule("a@example.com"), emailRule("b@example.com"))
		return w, p, w.app(name, accessHost, "24h", p.ID)
	}
	t.Run("a differing unmarked application conflicts without replacement", func(t *testing.T) {
		w, p, _ := differing(t, "manual")
		work := w.plan(accessBlock(family), want, false, false)
		if !slices.Contains(work.Plan.Conflicts, "Access application for "+accessHost+" is used by another configuration") {
			t.Errorf("conflicts %q", work.Plan.Conflicts)
		}
		if s := policyStep(t, work.Access, "family"); s.Live != nil && s.Live.ID == p.ID {
			t.Errorf("unmarked policy of a differing application selected: %+v", s)
		}
	})

	t.Run("replacement is refused to a non-admin", func(t *testing.T) {
		w, _, _ := differing(t, "manual")
		_, err := w.f.ctrl.Plan(t.Context(), Actor{ID: "deployer"}, Request{DeployRequest: api.DeployRequest{App: "api", Manifest: accessManifest(t), ReplaceExisting: true, DryRun: true}})
		if err == nil || err.Error() != string(errReplaceAdmin) {
			t.Errorf("non-admin replacement = %v", err)
		}
	})

	t.Run("an admin replacement takes over the same application", func(t *testing.T) {
		w, p, a := differing(t, "manual")
		work := w.plan(accessBlock(family), want, true, false)
		if len(work.Plan.Conflicts) != 0 {
			t.Fatalf("conflicts %q", work.Plan.Conflicts)
		}
		as := appStep(t, work.Access, accessHost)
		if as.Action != accessTakeOver || as.Live == nil || as.Live.ID != a.ID {
			t.Errorf("application step %+v, want takeover of %s", as, a.ID)
		}
		ps := policyStep(t, work.Access, "family")
		if ps.Action != accessCreate || ps.Live != nil || ps.Desired.Name != cloudflare.AccessName(ingressID, "policy", "family") {
			t.Errorf("policy step %+v, want an owned policy", ps)
		}
		for _, s := range work.Access.Policies {
			if s.Live != nil && s.Live.ID == p.ID {
				t.Errorf("unmarked policy in the work: %+v", s)
			}
		}
	})

	t.Run("another environment's mark blocks replacement", func(t *testing.T) {
		w, _, _ := differing(t, cloudflare.AccessName(foreign, "app", accessHost))
		for _, replace := range []bool{false, true} {
			work := w.plan(accessBlock(family), want, replace, false)
			if !slices.Contains(work.Plan.Conflicts, "Access application for "+accessHost+" is managed by another hosted environment") {
				t.Errorf("replace %v: conflicts %q", replace, work.Plan.Conflicts)
			}
			for _, s := range work.Access.Apps {
				if s.Action == accessTakeOver {
					t.Errorf("replace %v took over a foreign application", replace)
				}
			}
		}
	})
}

// sharedFamily seeds an owned family policy with includes, used by api.example.com in the deployment and by
// web.example.com of an app outside it, and an owned unrelated policy used by other.example.com.
func sharedFamily(t *testing.T, includes ...cloudflare.AccessRule) (w *accessWorld, family cloudflare.AccessPolicy, apiA, webA, otherA cloudflare.AccessApp) {
	w = newAccessWorld(t)
	w.otp()
	family = w.policy(cloudflare.AccessName(ingressID, "policy", "family"), includes...)
	unrelated := w.policy(cloudflare.AccessName(ingressID, "policy", "other"), emailRule("x@example.com"))
	apiA = w.app(cloudflare.AccessName(ingressID, "app", accessHost), accessHost, "168h", family.ID)
	webA = w.app(cloudflare.AccessName(ingressID, "app", accessSibling), accessSibling, "168h", family.ID)
	otherA = w.app(cloudflare.AccessName(ingressID, "app", accessUnrelated), accessUnrelated, "168h", unrelated.ID)
	w.record([]state.AccessPolicy{
		{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true},
		{AccountID: ingressAccount, Name: "other", PolicyID: unrelated.ID, Created: true},
	}, []state.AccessApplication{
		ownedApp("api", apiA, accessHost, "family", family.ID),
		ownedApp("web", webA, accessSibling, "family", family.ID),
		ownedApp("other", otherA, accessUnrelated, "other", unrelated.ID),
	})
	return w, family, apiA, webA, otherA
}

func TestAccessMembershipRemovalRevokesAllUsers(t *testing.T) {
	want := []RouteWant{protectedWant(accessHost, "api", "family")}
	for _, tc := range []struct {
		name     string
		live     []cloudflare.AccessRule
		desired  manifest.AccessPolicy
		action   accessAction
		revoking bool
	}{
		{"email removed", []cloudflare.AccessRule{emailRule("a@example.com"), emailRule("b@example.com")}, manifest.AccessPolicy{Emails: []string{"a@example.com"}}, accessUpdate, true},
		{"domain removed", []cloudflare.AccessRule{emailRule("a@example.com"), domainRule("example.org")}, manifest.AccessPolicy{Emails: []string{"a@example.com"}}, accessUpdate, true},
		{"live group removed", []cloudflare.AccessRule{emailRule("a@example.com"), groupRule("0123456789abcdef0123456789abcdef")}, manifest.AccessPolicy{Emails: []string{"a@example.com"}}, accessUpdate, true},
		{"mixed add and remove", []cloudflare.AccessRule{emailRule("a@example.com"), emailRule("b@example.com")}, manifest.AccessPolicy{Emails: []string{"a@example.com", "c@example.com"}}, accessUpdate, true},
		{"pure addition", []cloudflare.AccessRule{emailRule("a@example.com")}, manifest.AccessPolicy{Emails: []string{"a@example.com", "b@example.com"}, EmailDomains: []string{"example.org"}}, accessUpdate, false},
		{"reordering", []cloudflare.AccessRule{emailRule("b@example.com"), emailRule("a@example.com")}, manifest.AccessPolicy{Emails: []string{"a@example.com", "b@example.com"}}, accessKeep, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, family, apiA, webA, _ := sharedFamily(t, tc.live...)
			work := w.plan(accessBlock(map[string]manifest.AccessPolicy{"family": tc.desired}), want, false, false)
			if len(work.Plan.Conflicts) != 0 {
				t.Fatalf("conflicts %q", work.Plan.Conflicts)
			}
			if s := policyStep(t, work.Access, "family"); s.Action != tc.action || s.Live == nil || s.Live.ID != family.ID {
				t.Errorf("policy step %+v, want %v of %s", s, tc.action, family.ID)
			}
			var expect []string
			if tc.revoking {
				expect = []string{accessHost + "=" + apiA.ID, accessSibling + "=" + webA.ID}
			}
			if got := revoked(work.Access); !reflect.DeepEqual(got, expect) {
				t.Errorf("revocations %q, want %q", got, expect)
			}
		})
	}

	rebind := func(t *testing.T, ops manifest.AccessPolicy, live []cloudflare.AccessRule, revoking bool) {
		w, family, apiA, _, _ := sharedFamily(t, emailRule("a@example.com"), emailRule("b@example.com"))
		opsPolicy := w.policy(cloudflare.AccessName(ingressID, "policy", "ops"), live...)
		w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "ops", PolicyID: opsPolicy.ID, Created: true}}, nil)
		block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com", "b@example.com"}}, "ops": ops})
		work := w.plan(block, []RouteWant{protectedWant(accessHost, "api", "ops")}, false, false)
		if len(work.Plan.Conflicts) != 0 {
			t.Fatalf("conflicts %q", work.Plan.Conflicts)
		}
		if s := appStep(t, work.Access, accessHost); s.Action != accessUpdate || s.Policy != "ops" || s.Live == nil || s.Live.ID != apiA.ID {
			t.Errorf("application step %+v, want a rebind of %s", s, apiA.ID)
		}
		for _, s := range work.Access.Policies {
			if s.Live != nil && s.Live.ID == family.ID && s.Action != accessKeep {
				t.Errorf("rebind changed family: %+v", s)
			}
		}
		var expect []string
		if revoking {
			expect = []string{accessHost + "=" + apiA.ID}
		}
		if got := revoked(work.Access); !reflect.DeepEqual(got, expect) {
			t.Errorf("revocations %q, want %q", got, expect)
		}
	}
	t.Run("rebind to a policy without an old member", func(t *testing.T) {
		rebind(t, manifest.AccessPolicy{Emails: []string{"b@example.com", "c@example.com"}}, []cloudflare.AccessRule{emailRule("b@example.com"), emailRule("c@example.com")}, true)
	})
	t.Run("rebind to a superset", func(t *testing.T) {
		rebind(t, manifest.AccessPolicy{Emails: []string{"a@example.com", "b@example.com", "c@example.com"}}, []cloudflare.AccessRule{emailRule("a@example.com"), emailRule("b@example.com"), emailRule("c@example.com")}, false)
	})
}

// accessDeployManifest is a manifest whose api role publishes api.example.com under policy ref, with the given policies
// as JSON.
func accessDeployManifest(t *testing.T, policies, ref string) manifest.Manifest {
	t.Helper()
	input := `{"project":"demo","network":"overlay","ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:` +
		strings.Repeat("c", 64) + `","access":{"login":["onetimepin"],"policies":` + policies + `}}},` +
		apiApps(`{"port":8080,"health":{"test":["CMD","true"]},"hostnames":["`+accessHost+`"],"access":"`+ref+`"}`, "") + `}`
	m, err := manifest.DecodeJSON([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return *m
}

// rollbackHistory deploys api twice, from first and then from second. The writer does not publish protected hostnames
// yet, so each deploy keeps its release and settings and fails at publication.
func rollbackHistory(t *testing.T, w *accessWorld, first, second manifest.Manifest) {
	t.Helper()
	w.f.applyIngress("ingress", ingressManifest(t, ""))
	w.tid = w.f.tunnel().ID
	for i, m := range []manifest.Manifest{first, second} {
		version := []string{apiFirst, apiSecond}[i]
		op := w.f.deploy("release-"+version, "api", version, m)
		if release, err := w.f.store.Applied(t.Context(), "api"); err != nil || release.OperationID != op.ID {
			t.Fatalf("release %d not applied: %s %s, %v", i+1, op.State, op.Err, err)
		}
	}
}

// rollbackWork plans the publication of a rollback of api the way a deploy's check step does, through the resolved
// rollback request.
func rollbackWork(t *testing.T, w *accessWorld) ingressWork {
	t.Helper()
	ctx := t.Context()
	resolved, wants := rollbackWants(t, w)
	w.markWrites()
	ing, err := w.f.ctrl.publishCheck(ctx, "", resolved, wants)
	if err != nil || ing == nil {
		t.Fatalf("publish check: %v", err)
	}
	work, err := ing.sync.plan(ctx, ing.wants, ing.removable, false)
	if err != nil {
		t.Fatal(err)
	}
	if writes := w.writesSince(); len(writes) != 0 {
		t.Fatalf("planning the rollback wrote to Cloudflare: %v", writes)
	}
	return work
}

// rollbackWants resolves a rollback of api to its previous release, as execution does, and lists that release's routes.
func rollbackWants(t *testing.T, w *accessWorld) (Request, []RouteWant) {
	t.Helper()
	resolved, err := w.f.ctrl.rollbackRequest(t.Context(), Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api"}})
	if err != nil || !resolved.rollback {
		t.Fatalf("rollback request %v, rollback %v", err, resolved.rollback)
	}
	wants, err := w.f.ctrl.routeWants(t.Context(), resolved.Manifest, []string{"api"})
	if err != nil {
		t.Fatal(err)
	}
	return resolved, wants
}

func storedFamily(t *testing.T, s *state.Store) []string {
	t.Helper()
	st, ok, err := s.Settings(t.Context())
	if err != nil || !ok {
		t.Fatalf("settings %v %v", ok, err)
	}
	m, err := manifest.DecodeSettings(st.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	return m.Ingress.Cloudflare.Access.Policies["family"].Emails
}

func TestAccessRollbackPreservesLivePolicyAfterIngressApply(t *testing.T) {
	both := `{"family":{"emails":["a@example.com","b@example.com"]}}`
	w := newAccessWorld(t)
	rollbackHistory(t, w, accessDeployManifest(t, both, "family"), accessDeployManifest(t, both, "family"))
	// An ingress apply removed b from the shared policy without a settings-writing deploy.
	w.otp()
	family := w.policy(cloudflare.AccessName(ingressID, "policy", "family"), emailRule("a@example.com"))
	apiApp := w.app(cloudflare.AccessName(ingressID, "app", accessHost), accessHost, "168h", family.ID)
	webApp := w.app(cloudflare.AccessName(ingressID, "app", accessSibling), accessSibling, "168h", family.ID)
	w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true}},
		[]state.AccessApplication{ownedApp("api", apiApp, accessHost, "family", family.ID), ownedApp("web", webApp, accessSibling, "family", family.ID)})
	if got := storedFamily(t, w.f.store); !reflect.DeepEqual(got, []string{"a@example.com", "b@example.com"}) {
		t.Fatalf("stored settings %q, want both members", got)
	}

	work := rollbackWork(t, w)
	if len(work.Plan.Conflicts) != 0 {
		t.Fatalf("conflicts %q", work.Plan.Conflicts)
	}
	s := policyStep(t, work.Access, "family")
	if s.Action != accessKeep || s.Live == nil || s.Live.ID != family.ID || !reflect.DeepEqual(describeIncludes(s.Desired.Include), []string{"email:a@example.com"}) {
		t.Errorf("rollback policy step %+v, want the live policy kept with a only", s)
	}
	if a := appStep(t, work.Access, accessHost); a.Action != accessKeep || a.Live == nil || a.Live.ID != apiApp.ID {
		t.Errorf("rollback application step %+v", a)
	}
	if len(work.Access.Revoke) != 0 {
		t.Errorf("rollback revokes %q", revoked(work.Access))
	}

	// An ordinary deploy of the same declaration restores b, which is an addition.
	sy := &ingressSync{c: w.f.ctrl, cf: w.f.api, access: accessDeployManifest(t, both, "family").Ingress.Cloudflare.Access, st: state.IngressState{AccountID: ingressAccount, TunnelID: w.tid, DNS: true}}
	deploy, err := sy.plan(t.Context(), []RouteWant{protectedWant(accessHost, "api", "family")}, ownedBy("api"), false)
	if err != nil {
		t.Fatal(err)
	}
	if s := policyStep(t, deploy.Access, "family"); s.Action != accessUpdate || !reflect.DeepEqual(describeIncludes(s.Desired.Include), []string{"email:a@example.com", "email:b@example.com"}) {
		t.Errorf("deploy policy step %+v", s)
	}
}

func TestAccessRollbackCreatesOnlyMissingPolicy(t *testing.T) {
	both := `{"family":{"emails":["a@example.com","b@example.com"]}}`
	onlyA := `{"family":{"emails":["a@example.com"]}}`
	t.Run("an absent policy is created from the current settings", func(t *testing.T) {
		w := newAccessWorld(t)
		rollbackHistory(t, w, accessDeployManifest(t, both, "family"), accessDeployManifest(t, onlyA, "family"))
		work := rollbackWork(t, w)
		if len(work.Plan.Conflicts) != 0 {
			t.Fatalf("conflicts %q", work.Plan.Conflicts)
		}
		s := policyStep(t, work.Access, "family")
		if s.Action != accessCreate || s.Live != nil || s.Desired.Name != cloudflare.AccessName(ingressID, "policy", "family") ||
			!reflect.DeepEqual(describeIncludes(s.Desired.Include), []string{"email:a@example.com"}) {
			t.Errorf("policy step %+v, want creation from the settings' definition", s)
		}
	})
	t.Run("a policy the settings do not define refuses publication", func(t *testing.T) {
		w := newAccessWorld(t)
		rollbackHistory(t, w, accessDeployManifest(t, both, "family"), accessDeployManifest(t, `{"ops":{"emails":["c@example.com"]}}`, "ops"))
		resolved, wants := rollbackWants(t, w)
		var preview Plan
		w.markWrites()
		if err := w.f.ctrl.dryRunPublish(t.Context(), &preview, resolved, wants); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(preview.Blockers, "access policy family is not defined in the environment's settings") || len(w.writesSince()) != 0 {
			t.Errorf("blockers %q, writes %q", preview.Blockers, w.writesSince())
		}
		if _, err := w.f.ctrl.publishCheck(t.Context(), "", resolved, wants); !errors.Is(err, errIngressConflict) {
			t.Errorf("publish check = %v, want the conflict", err)
		}
	})
	t.Run("an existing policy is never updated", func(t *testing.T) {
		w := newAccessWorld(t)
		rollbackHistory(t, w, accessDeployManifest(t, both, "family"), accessDeployManifest(t, onlyA, "family"))
		w.otp()
		family := w.policy(cloudflare.AccessName(ingressID, "policy", "family"), emailRule("z@example.com"))
		w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true}}, nil)
		work := rollbackWork(t, w)
		s := policyStep(t, work.Access, "family")
		if s.Action != accessKeep || s.Live == nil || s.Live.ID != family.ID || !reflect.DeepEqual(describeIncludes(s.Desired.Include), []string{"email:z@example.com"}) {
			t.Errorf("policy step %+v, want the live policy kept", s)
		}
	})
}

// TestAccessGuardDecidesRouteChange checks that a kept route previews as a change exactly when its connector guard
// must be written: a protected rule whose guard already requires its application's audience stays kept, a stale
// audience changes, a public rule loses only the guard of an application Kedgr recorded, and a manual guard on a public
// rule stays.
func TestAccessGuardDecidesRouteChange(t *testing.T) {
	block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
	guarded := func(aud string) string {
		return `{"hostname":"` + accessHost + `","service":"http://api:80","originRequest":{"noTLSVerify":true,"access":{"required":true,"teamName":"fixture","audTag":["` + aud + `"]}}},`
	}
	for _, tc := range []struct {
		name     string
		policy   string // the want's reference
		record   bool   // Kedgr recorded the application
		audience func(app cloudflare.AccessApp) string
		route    string
	}{
		{"protected guard is current", "family", true, func(a cloudflare.AccessApp) string { return a.AUD }, "keep"},
		{"protected guard has a stale audience", "family", true, func(cloudflare.AccessApp) string { return "old-audience" }, "change"},
		{"public rule keeps a guard Kedgr did not record", "", false, func(a cloudflare.AccessApp) string { return a.AUD }, "keep"},
		{"public rule loses Kedgr's guard", "", true, func(a cloudflare.AccessApp) string { return a.AUD }, "change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newAccessWorld(t)
			w.otp()
			family := w.policy(cloudflare.AccessName(ingressID, "policy", "family"), emailRule("a@example.com"))
			app := w.app(cloudflare.AccessName(ingressID, "app", accessHost), accessHost, "168h", family.ID)
			var apps []state.AccessApplication
			if tc.record {
				apps = append(apps, ownedApp("api", app, accessHost, "family", family.ID))
			}
			w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true}}, apps)
			w.f.cf.SetConfig(w.tid, json.RawMessage(`{"ingress":[`+guarded(tc.audience(app))+`{"service":"http_status:404"}]}`))
			seedOwnedRoute(t, w.f, state.IngressRoute{Hostname: accessHost, App: "api", Role: "web", Service: "http://api:80", RouteCreated: true})
			wants := []RouteWant{{Hostname: accessHost, App: "api", Role: "web", Service: "http://api:80", Access: tc.policy}}
			work := w.plan(block, wants, false, false)
			if len(work.Plan.Conflicts) != 0 || len(work.Plan.Changes) != 1 || work.Plan.Changes[0].Route != tc.route {
				t.Errorf("changes %+v conflicts %q, want route %s", work.Plan.Changes, work.Plan.Conflicts, tc.route)
			}
		})
	}
}
