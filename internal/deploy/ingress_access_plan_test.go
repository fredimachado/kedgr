package deploy

import (
	"encoding/json"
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
	t.Run("execution", adoptionWrites)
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
	t.Run("execution", membershipWrites)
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
			if s.Live != nil && s.Live.ID == family.ID && s.Action == accessUpdate {
				t.Errorf("rebind updated family: %+v", s)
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

// storedFamily is the members of the family policy in the environment's stored settings.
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

// restart replaces the fixture's controller with a new one on the same store, engine and Cloudflare account, as an agent
// restart does. Nothing the old controller held in memory carries over.
func (f *ingressFixture) restart() {
	old := f.ctrl
	f.ctrl = &Controller{Engine: old.Engine, Hosts: old.Hosts, Store: old.Store, Project: old.Project, Environment: old.Environment,
		CloudflareURL: old.CloudflareURL, rolloutHold: old.rolloutHold, Outside: old.Outside, outsidePause: old.outsidePause}
}

// previewRollback plans a rollback of api as a dry run and fails unless it has no blocker and writes nothing.
func previewRollback(t *testing.T, f *ingressFixture) Plan {
	t.Helper()
	n := writeCount(f)
	p, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api", DryRun: true}})
	if err != nil {
		t.Fatal(err)
	}
	if got := writesSince(f, n); len(got) != 0 {
		t.Fatalf("rollback preview wrote %q", got)
	}
	return p
}

// sharedManifest is api and web protected by one family policy with the given emails, JSON strings, and session.
func sharedManifest(t *testing.T, emails, session string) manifest.Manifest {
	return protectedManifest(t, accessDecl(`{"family":{"emails":[`+emails+`]}}`, session), imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling))
}

func TestAccessRollbackPreservesLivePolicyAfterIngressApply(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "web")
	both := sharedManifest(t, `"a@example.com","b@example.com"`, "")
	f.applyIngress("apply", both)
	for i, version := range []string{apiFirst, apiSecond} {
		if op := f.deploy(fmt.Sprintf("release-%d", i+1), "api", version, both); op.State != "succeeded" {
			t.Fatalf("release %d: %s: %s", i+1, op.State, op.Err)
		}
	}
	// An ingress apply removes b and shortens the session. No deploy writes the settings afterwards.
	f.applyIngress("narrow", sharedManifest(t, `"a@example.com"`, "24h"))
	if got := storedFamily(t, f.store); !reflect.DeepEqual(got, []string{"a@example.com", "b@example.com"}) {
		t.Fatalf("stored settings %q, want both members", got)
	}
	policy := livePolicy(t, f, "family")
	f.restart()
	if p := previewRollback(t, f); len(p.Blockers) != 0 {
		t.Fatalf("rollback preview blockers %q", p.Blockers)
	}
	n := writeCount(f)
	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback", Kind: "rollback", App: "api"}}); op.State != "succeeded" {
		t.Fatalf("rollback %s: %s", op.State, op.Err)
	}
	if got := writesSince(f, n); len(got) != 0 {
		t.Errorf("rollback wrote %q", got)
	}
	after := livePolicy(t, f, "family")
	if after.ID != policy.ID || !reflect.DeepEqual(describeIncludes(after.Include), []string{"email:a@example.com"}) {
		t.Errorf("policy after rollback %s %q, was %s", after.ID, describeIncludes(after.Include), policy.ID)
	}
	cfg := f.tunnelConfig(f.tunnel().ID)
	for _, host := range []string{accessHost, accessSibling} {
		checkProtected(t, f, cfg, host, "family", "24h")
	}
}

func TestAccessRollbackCreatesOnlyMissingPolicy(t *testing.T) {
	// history deploys r1 and then r2 of api before managed ingress, then applies ingress with r2, so only r2's policy exists.
	history := func(t *testing.T, r1, r2 manifest.Manifest) *ingressFixture {
		f := newIngressFixture(t)
		for i, m := range []manifest.Manifest{r1, r2} {
			if op := f.deploy(fmt.Sprintf("release-%d", i+1), "api", []string{apiFirst, apiSecond}[i], m); op.State != "succeeded" {
				t.Fatalf("release %d: %s: %s", i+1, op.State, op.Err)
			}
		}
		f.applyIngress("apply", r2)
		return f
	}
	opsRelease := protectedManifest(t, accessDecl(`{"ops":{"emails":["c@example.com"]}}`, ""), imageApp("api", "ops", accessHost))
	t.Run("an absent policy is created from the current settings", func(t *testing.T) {
		f := history(t, opsRelease, protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]},"ops":{"emails":["c@example.com","d@example.com"]}}`, ""), imageApp("api", "family", accessHost)))
		if p := previewRollback(t, f); len(p.Blockers) != 0 {
			t.Fatalf("rollback preview blockers %q", p.Blockers)
		}
		n := writeCount(f)
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback", Kind: "rollback", App: "api"}}); op.State != "succeeded" {
			t.Fatalf("rollback %s: %s", op.State, op.Err)
		}
		// The rebind from family {a} to ops removes a, so the application's users log in again. family, which no binding uses
		// any longer, goes after the rebind.
		if got := writesSince(f, n); !slices.Equal(got, []string{"policy_create", "app_update", "revoke_tokens", "policy_delete"}) {
			t.Errorf("rollback wrote %q", got)
		}
		if ops := livePolicy(t, f, "ops"); !reflect.DeepEqual(describeIncludes(ops.Include), []string{"email:c@example.com", "email:d@example.com"}) {
			t.Errorf("created ops %q, want the settings' definition", describeIncludes(ops.Include))
		}
		checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), accessHost, "ops", "168h")
	})
	t.Run("a policy the settings do not define refuses publication", func(t *testing.T) {
		f := history(t, opsRelease, protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", accessHost)))
		const reason = "access policy ops is not defined in the environment's settings"
		if p := previewRollback(t, f); !slices.Contains(p.Blockers, reason) {
			t.Errorf("rollback preview blockers %q", p.Blockers)
		}
		n := writeCount(f)
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback", Kind: "rollback", App: "api"}})
		if op.State != "failed" || op.Err != string(errIngressConflict) || !slices.Contains(conflictReasons(t, f.store, op.ID), reason) {
			t.Errorf("rollback %s: %s", op.State, op.Err)
		}
		if got := writesSince(f, n); len(got) != 0 {
			t.Errorf("refused rollback wrote %q", got)
		}
		if release, err := f.store.Applied(t.Context(), "api"); err != nil || release.Digest != "ghcr.io/acme/api@"+apiSecond {
			t.Errorf("refused rollback changed the release: %+v %v", release, err)
		}
	})
	t.Run("an existing policy is never updated", func(t *testing.T) {
		f := history(t, sharedManifest(t, `"a@example.com","b@example.com"`, ""), sharedManifest(t, `"a@example.com"`, ""))
		policy := livePolicy(t, f, "family")
		n := writeCount(f)
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback", Kind: "rollback", App: "api"}}); op.State != "succeeded" {
			t.Fatalf("rollback %s: %s", op.State, op.Err)
		}
		if got := writesSince(f, n); len(got) != 0 {
			t.Errorf("rollback wrote %q", got)
		}
		if after := livePolicy(t, f, "family"); after.ID != policy.ID || !reflect.DeepEqual(describeIncludes(after.Include), []string{"email:a@example.com"}) {
			t.Errorf("policy after rollback %s %q", after.ID, describeIncludes(after.Include))
		}
	})
}

// TestAccessGuardDecidesRouteChange checks that a kept route previews as a change exactly when its connector guard
// must be written, and that a guard Kedgr does not own is never overwritten or stripped silently: a protected rule whose
// guard already requires its application's audience stays kept, the guard of a recreated application changes, a public
// rule loses only the guard of an application Kedgr recorded, and a protected want over someone else's guard conflicts
// unless an admin replaces it.
func TestAccessGuardDecidesRouteChange(t *testing.T) {
	block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
	guarded := func(aud string) string {
		return `{"hostname":"` + accessHost + `","service":"http://api:80","originRequest":{"noTLSVerify":true,"access":{"required":true,"teamName":"fixture","audTag":["` + aud + `"]}}},`
	}
	const foreignGuard = "route " + accessHost + " has an Access guard Kedgr does not manage"
	live := func(a cloudflare.AccessApp) string { return a.AUD }
	fixed := func(aud string) func(cloudflare.AccessApp) string {
		return func(cloudflare.AccessApp) string { return aud }
	}
	for _, tc := range []struct {
		name     string
		policy   string                            // the want's reference
		recorded func(cloudflare.AccessApp) string // the recorded application's audience; nil when none is recorded
		guard    func(cloudflare.AccessApp) string // the audience the rule's guard requires
		replace  bool
		route    string
		conflict string
	}{
		{"protected guard is current", "family", live, live, false, "keep", ""},
		{"protected guard of a recreated application", "family", fixed("old-audience"), fixed("old-audience"), false, "change", ""},
		{"protected want over a manual guard", "family", live, fixed("manual-audience"), false, "", foreignGuard},
		{"admin replaces a manual guard", "family", live, fixed("manual-audience"), true, "change", ""},
		{"public rule keeps a guard Kedgr did not record", "", nil, live, false, "keep", ""},
		{"public rule keeps a manual guard", "", live, fixed("manual-audience"), false, "keep", ""},
		{"public rule loses Kedgr's guard", "", live, live, false, "change", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newAccessWorld(t)
			w.otp()
			family := w.policy(cloudflare.AccessName(ingressID, "policy", "family"), emailRule("a@example.com"))
			app := w.app(cloudflare.AccessName(ingressID, "app", accessHost), accessHost, "168h", family.ID)
			var apps []state.AccessApplication
			if tc.recorded != nil {
				row := ownedApp("api", app, accessHost, "family", family.ID)
				row.Audience = tc.recorded(app)
				apps = append(apps, row)
			}
			w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true}}, apps)
			w.f.cf.SetConfig(w.tid, json.RawMessage(`{"ingress":[`+guarded(tc.guard(app))+`{"service":"http_status:404"}]}`))
			seedOwnedRoute(t, w.f, state.IngressRoute{Hostname: accessHost, App: "api", Role: "web", Service: "http://api:80", RouteCreated: true})
			wants := []RouteWant{{Hostname: accessHost, App: "api", Role: "web", Service: "http://api:80", Access: tc.policy}}
			work := w.plan(block, wants, tc.replace, false)
			if tc.conflict != "" {
				if !slices.Contains(work.Plan.Conflicts, tc.conflict) {
					t.Errorf("conflicts %q, want %q", work.Plan.Conflicts, tc.conflict)
				}
				return
			}
			if len(work.Plan.Conflicts) != 0 || len(work.Plan.Changes) != 1 || work.Plan.Changes[0].Route != tc.route {
				t.Errorf("changes %+v conflicts %q, want route %s", work.Plan.Changes, work.Plan.Conflicts, tc.route)
			}
		})
	}
}

// writeLog lists the fake account's writes after the first n as kind:target, injected failures included.
func writeLog(f *ingressFixture, n int) []string {
	var out []string
	for _, w := range f.cf.Snapshot().Writes[n:] {
		out = append(out, w.Kind+":"+w.Target)
	}
	return out
}

// adoptionWrites executes adoption and takeover through ingress apply.
func adoptionWrites(t *testing.T) {
	m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]}}`, ""), imageApp("api", "family", accessHost))
	seed := func(t *testing.T, session string) (*ingressFixture, cloudflare.AccessPolicy, cloudflare.AccessApp) {
		w := newAccessWorld(t)
		w.f.cf.DeleteTunnel(w.tid)
		seedApps(t, w.f.store, "api")
		w.otp()
		p := w.policy("family-manual", emailRule("b@example.com"), emailRule("a@example.com"))
		return w.f, p, w.app("manual", accessHost, session, p.ID)
	}
	t.Run("an exact unmarked application and policy are adopted without Access writes", func(t *testing.T) {
		f, p, a := seed(t, "168h")
		policyBefore := f.cf.Snapshot().Policies[p.ID]
		n := writeCount(f)
		f.applyIngress("adopt", m)
		if got := writesSince(f, n); !slices.Equal(got, []string{"tunnel_create", "config_put", "record_create"}) {
			t.Errorf("writes %q", got)
		}
		policies, err := f.store.AccessPolicies(t.Context())
		if err != nil || !reflect.DeepEqual(policies, []state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: p.ID}}) {
			t.Errorf("policy rows %+v: %v", policies, err)
		}
		row := ownedApp("api", a, accessHost, "family", p.ID)
		row.Created = false
		if apps, err := f.store.AccessApplications(t.Context(), ""); err != nil || !reflect.DeepEqual(apps, []state.AccessApplication{row}) {
			t.Errorf("application rows %+v: %v", apps, err)
		}
		if guard := guardOf(t, f.tunnelConfig(f.tunnel().ID), accessHost); guard == nil || !slices.Equal(guard.AudTag, []string{a.AUD}) {
			t.Errorf("guard %+v, want the adopted audience %s", guard, a.AUD)
		}
		if string(f.cf.Snapshot().Policies[p.ID]) != string(policyBefore) {
			t.Error("adopted policy changed")
		}
	})
	t.Run("an admin replacement takes over the same application", func(t *testing.T) {
		f, p, a := seed(t, "24h")
		policyBefore := f.cf.Snapshot().Policies[p.ID]
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "plain", Kind: "ingress", Manifest: m}}); op.State != "failed" || op.Err != string(errIngressConflict) {
			t.Fatalf("apply without replacement %s: %s", op.State, op.Err)
		}
		n := writeCount(f)
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "replace", Kind: "ingress", Manifest: m, ReplaceExisting: true}}); op.State != "succeeded" {
			t.Fatalf("replacement %s: %s", op.State, op.Err)
		}
		log := writeLog(f, n)
		if !slices.Contains(log, "app_update:"+a.ID) || slices.ContainsFunc(log, func(w string) bool { return strings.HasPrefix(w, "app_delete") || strings.HasPrefix(w, "app_create") }) {
			t.Errorf("writes %q, want an update of %s and no deletion or creation", log, a.ID)
		}
		taken := checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), accessHost, "family", "168h")
		if taken.ID != a.ID || taken.AUD != a.AUD {
			t.Errorf("taken over application %s %s, was %s %s", taken.ID, taken.AUD, a.ID, a.AUD)
		}
		apps, err := f.store.AccessApplications(t.Context(), "")
		if err != nil || len(apps) != 1 || apps[0].AppID != a.ID || !apps[0].Created {
			t.Errorf("application rows %+v: %v", apps, err)
		}
		if string(f.cf.Snapshot().Policies[p.ID]) != string(policyBefore) {
			t.Error("the unmarked policy changed")
		}
	})
}

// membershipWrites executes membership removal and rebinding through deploys of api, whose policy web shares.
func membershipWrites(t *testing.T) {
	declare := func(t *testing.T, apiPolicy, policies string) manifest.Manifest {
		return protectedManifest(t, accessDecl(policies, ""), imageApp("api", apiPolicy, accessHost), imageApp("web", "family", accessSibling), imageApp("other", "other", accessUnrelated))
	}
	const other = `"other":{"emails":["x@example.com"]}`
	f := newIngressFixture(t)
	seedApps(t, f.store, "api", "web", "other")
	f.applyIngress("apply", declare(t, "family", `{"family":{"emails":["a@example.com","b@example.com"]},`+other+`}`))
	apps := liveApps(t, f)
	n := writeCount(f)
	if op := f.deploy("narrow", "api", apiFirst, declare(t, "family", `{"family":{"emails":["a@example.com"]},`+other+`}`)); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	family := livePolicy(t, f, "family")
	want := []string{"policy_update:" + family.ID, "revoke_tokens:" + apps[accessHost].ID, "revoke_tokens:" + apps[accessSibling].ID}
	if got := writeLog(f, n); !slices.Equal(got, want) {
		t.Errorf("narrowing wrote %q, want %q", got, want)
	}
	n = writeCount(f)
	if op := f.deploy("rebind", "api", apiSecond, declare(t, "ops", `{"family":{"emails":["a@example.com"]},"ops":{"emails":["c@example.com"]},`+other+`}`)); op.State != "succeeded" {
		t.Fatalf("rebind %s: %s", op.State, op.Err)
	}
	ops := livePolicy(t, f, "ops")
	want = []string{"policy_create:" + ops.ID, "app_update:" + apps[accessHost].ID, "revoke_tokens:" + apps[accessHost].ID}
	if got := writeLog(f, n); !slices.Equal(got, want) {
		t.Errorf("rebind wrote %q, want %q", got, want)
	}
}
