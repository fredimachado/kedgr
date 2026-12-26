package deploy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// adoptedSiblingRule is the manual rule the guard tests let Kedgr adopt: it has a setting Kedgr must keep.
const adoptedSiblingRule = `{"hostname":"` + accessSibling + `","service":"http://demo-test-web-web:8080","originRequest":{"connectTimeout":"5s"}}`

const familyDecl = `{"family":{"emails":["a@example.com"]}}`

// guardNote is what a preview says of a public hostname whose rule still has a guard Kedgr left on it.
const guardNote = accessSibling + " becomes public; Kedgr removes the Access guard it left on the route"

// siblingRule returns the one rule of the sibling hostname as JSON.
func siblingRule(t *testing.T, f *ingressFixture) string {
	t.Helper()
	rules := rulesFor(f.tunnelConfig(f.tunnel().ID).Ingress, accessSibling)
	if len(rules) != 1 {
		t.Fatalf("rules of %s: %+v", accessSibling, rules)
	}
	raw, err := json.Marshal(rules[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// releasedGuard protects the sibling hostname over a manual rule Kedgr adopts, then drops it and restarts the agent: the
// application is gone and the rule still requires its audience. drop ends the protection.
func releasedGuard(t *testing.T, drop func(t *testing.T, f *ingressFixture)) (f *ingressFixture, family string) {
	t.Helper()
	f = newIngressFixture(t)
	docker := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}, bound: f.bound}
	f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
	f.cf.SetConfig(f.cf.AddTunnel(ingressTunnel, true), json.RawMessage(`{"ingress":[`+adoptedSiblingRule+`,{"service":"http_status:404"}]}`))
	family = accessDecl(familyDecl, "")
	protected := protectedManifest(t, family, imageApp("api", "", accessHost), imageApp("web", "family", accessSibling))
	f.applyIngress("ingress", ingressManifest(t, ""))
	f.deployed("api", "api", apiFirst, protected)
	f.deployed("web", "web", apiFirst, protected)
	guarded := siblingRule(t, f)
	drop(t, f)
	if got := liveAppIDs(t, f); len(got) != 0 {
		t.Fatalf("applications after the release: %q", got)
	}
	if got := siblingRule(t, f); got != guarded || guardOf(t, f.tunnelConfig(f.tunnel().ID), accessSibling) == nil {
		t.Fatalf("released rule %s, want %s with its guard", got, guarded)
	}
	f.restart()
	return f, family
}

// releases are the ways a hostname with an adopted rule stops being published.
var releases = map[string]func(t *testing.T, f *ingressFixture){
	"hostname dropped": func(t *testing.T, f *ingressFixture) {
		f.applyIngress("drop", protectedManifest(t, accessDecl(familyDecl, ""), imageApp("api", "", accessHost), unpublishedApp("web")))
	},
	"app removed": func(t *testing.T, f *ingressFixture) {
		if op := f.removeApp("remove", "web"); op.State != "succeeded" {
			t.Fatalf("removal %s: %s", op.State, op.Err)
		}
		seedApps(t, f.store, "web")
	},
	"managed ingress removed": func(t *testing.T, f *ingressFixture) {
		if op := applyAccess(f, "remove-ingress", plainManifest(t), false); op.State != "succeeded" {
			t.Fatalf("ingress removal %s: %s", op.State, op.Err)
		}
	},
	"environment destroyed": func(t *testing.T, f *ingressFixture) {
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: f.ctrl.id().String()}}); op.State != "succeeded" {
			t.Fatalf("destroy %s: %s", op.State, op.Err)
		}
		seedApps(t, f.store, "api", "web")
	},
}

// adoptedStill checks that web's route is still one Kedgr adopted.
func adoptedStill(t *testing.T, f *ingressFixture) {
	t.Helper()
	if routes := f.routes("web"); len(routes) != 1 || routes[0].RouteCreated {
		t.Errorf("web's routes %+v, want one Kedgr adopted", routes)
	}
}

// TestAccessReleasedRuleCanBeProtectedAgain checks that a hostname declared protected again replaces the guard Kedgr left
// on its released rule, without an admin's replacement, and that the rule stays adopted (#677).
func TestAccessReleasedRuleCanBeProtectedAgain(t *testing.T) {
	for name, drop := range releases {
		t.Run(name, func(t *testing.T) {
			f, family := releasedGuard(t, drop)
			again := protectedManifest(t, family, imageApp("api", "", accessHost), imageApp("web", "family", accessSibling))
			if op := applyAccess(f, "again", again, false); op.State != "succeeded" {
				t.Fatalf("protecting again %s: %s %q", op.State, op.Err, conflictReasons(t, f.store, op.ID))
			}
			checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), accessSibling, "family", "168h")
			adoptedStill(t, f)
			n := writeCount(f)
			f.applyIngress("repeat", again)
			if got := writeLog(f, n); len(got) != 0 {
				t.Errorf("a repeated apply wrote %q", got)
			}
		})
	}
}

// TestAccessReleasedRuleCanBePublicAgain checks that a hostname declared public again loses only the guard Kedgr left on
// its released rule, without an Access block or an Access request, and that the preview says so.
func TestAccessReleasedRuleCanBePublicAgain(t *testing.T) {
	for name, drop := range releases {
		t.Run(name, func(t *testing.T) {
			f, _ := releasedGuard(t, drop)
			public := protectedManifest(t, "", imageApp("api", "", accessHost), imageApp("web", "", accessSibling))
			failAccessReads(f)
			p := dryApply(t, f, public)
			if !slices.Equal(p.Ingress.Notes, []string{guardNote}) || p.Ingress.AccessDigest == "" {
				t.Errorf("preview notes %q, digest %q", p.Ingress.Notes, p.Ingress.AccessDigest)
			}
			n := writeCount(f)
			f.applyIngress("public", public)
			if got := kindsOf(writeLog(f, n), "config_put", "app_create", "app_delete", "policy_create", "injected_failure"); len(got) != 1 {
				t.Errorf("writes %q, want one configuration", got)
			}
			if reads := accessReads(f); reads != 0 {
				t.Errorf("%d Access reads", reads)
			}
			if got := siblingRule(t, f); !sameJSON(t, got, adoptedSiblingRule) {
				t.Errorf("public rule %s, want %s", got, adoptedSiblingRule)
			}
			adoptedStill(t, f)
			if p = dryApply(t, f, public); len(p.Ingress.Notes) != 0 || p.Ingress.AccessDigest != "" {
				t.Errorf("preview after the publication: notes %q, digest %q", p.Ingress.Notes, p.Ingress.AccessDigest)
			}
		})
	}
}

func sameJSON(t *testing.T, a, b string) bool {
	t.Helper()
	var x, y bytes.Buffer
	for _, v := range []struct {
		raw string
		out *bytes.Buffer
	}{{a, &x}, {b, &y}} {
		var decoded any
		if err := json.Unmarshal([]byte(v.raw), &decoded); err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(v.out).Encode(decoded); err != nil {
			t.Fatal(err)
		}
	}
	return x.String() == y.String()
}

// TestAccessRecreatedApplicationRetriesGuard checks that a run which recreated an application deleted outside Kedgr and
// then failed to write the tunnel is finished by the next one after a restart: the guard of the old application is still
// known as Kedgr's, protected or public, and no second application is created (#672).
func TestAccessRecreatedApplicationRetriesGuard(t *testing.T) {
	for _, policy := range []string{"family", ""} {
		t.Run("then "+policy, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api")
			family := accessDecl(familyDecl, "")
			m := protectedManifest(t, family, imageApp("api", "family", accessHost))
			f.applyIngress("protect", m)
			tid := f.tunnel().ID
			old := liveApps(t, f)[accessHost]
			if !f.cf.DeleteAccessApp(old.ID) {
				t.Fatal("no application to delete")
			}
			f.cf.FailRequests("PUT", "/accounts/"+ingressAccount+"/cfd_tunnel/"+tid+"/configurations", http.StatusInternalServerError)
			if op := applyAccess(f, "repair", m, false); op.State != "failed" || op.Err != errIngressPublish.Text() {
				t.Fatalf("repair %s: %s", op.State, op.Err)
			}
			recreated := liveApps(t, f)[accessHost]
			if recreated.ID == "" || recreated.AUD == old.AUD {
				t.Fatalf("application after the failed repair %+v, was %+v", recreated, old)
			}
			if guard := guardOf(t, f.tunnelConfig(tid), accessHost); guard == nil || !slices.Equal(guard.AudTag, []string{old.AUD}) {
				t.Fatalf("guard after the failed repair %+v, want the old audience", guard)
			}
			f.cf.ClearFailures()
			f.restart()
			n := writeCount(f)
			if op := applyAccess(f, "retry", protectedManifest(t, family, imageApp("api", policy, accessHost)), false); op.State != "succeeded" {
				t.Fatalf("retry %s: %s %q", op.State, op.Err, conflictReasons(t, f.store, op.ID))
			}
			writes := kindsOf(writeLog(f, n), "app_create", "app_delete")
			if policy == "" {
				if guard := guardOf(t, f.tunnelConfig(tid), accessHost); guard != nil || !slices.Equal(writes, []string{"app_delete:" + recreated.ID}) {
					t.Errorf("public guard %+v, writes %q", guard, writes)
				}
				return
			}
			if got := checkProtected(t, f, f.tunnelConfig(tid), accessHost, "family", "168h"); got.ID != recreated.ID || len(writes) != 0 {
				t.Errorf("application %s, writes %q, want %s kept", got.ID, writes, recreated.ID)
			}
		})
	}
}

// TestAccessRememberedGuardIsExact checks that a remembered guard identifies only a rule on its account, tunnel and
// hostname that requires exactly its team and its one audience. Any other guard stops a protected want and stays on a
// public one, and a receipt that matches nothing leaves the preview as it was.
func TestAccessRememberedGuardIsExact(t *testing.T) {
	const foreignGuard = "route " + accessSibling + " has an Access guard Kedgr does not manage"
	receipt := func(change func(*state.AccessGuard)) func(tid string) state.AccessGuard {
		return func(tid string) state.AccessGuard {
			g := state.AccessGuard{AccountID: ingressAccount, TunnelID: tid, Hostname: accessSibling, TeamName: "fixture", Audience: "old-audience"}
			if change != nil {
				change(&g)
			}
			return g
		}
	}
	const guard = `{"required":true,"teamName":"fixture","audTag":["old-audience"]}`
	for _, tc := range []struct {
		name    string
		guard   string
		receipt func(tid string) state.AccessGuard
		own     bool
	}{
		{"exact", guard, receipt(nil), true},
		{"another team", `{"required":true,"teamName":"elsewhere","audTag":["old-audience"]}`, receipt(nil), false},
		{"another audience", `{"required":true,"teamName":"fixture","audTag":["manual-audience"]}`, receipt(nil), false},
		{"an extra audience", `{"required":true,"teamName":"fixture","audTag":["old-audience","manual-audience"]}`, receipt(nil), false},
		{"not required", `{"required":false,"teamName":"fixture","audTag":["old-audience"]}`, receipt(nil), false},
		{"another account", guard, receipt(func(g *state.AccessGuard) { g.AccountID = "elsewhere" }), false},
		{"another tunnel", guard, receipt(func(g *state.AccessGuard) { g.TunnelID = "elsewhere" }), false},
		{"another hostname", guard, receipt(func(g *state.AccessGuard) { g.Hostname = accessHost }), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newAccessWorld(t)
			w.otp()
			w.f.cf.SetConfig(w.tid, json.RawMessage(`{"ingress":[{"hostname":"`+accessSibling+`","service":"http://web:80","originRequest":{"connectTimeout":"5s","access":`+tc.guard+`}},{"service":"http_status:404"}]}`))
			public := []RouteWant{{Hostname: accessSibling, App: "web", Role: "web", Service: "http://web:80"}}
			before := w.plan(nil, public, false, false)
			if len(before.Plan.Notes) != 0 || before.Plan.AccessDigest != "" {
				t.Errorf("without a receipt: notes %q, digest %q", before.Plan.Notes, before.Plan.AccessDigest)
			}
			w.remember(tc.receipt(w.tid))
			work := w.plan(nil, public, false, false)
			cfg, err := work.Access.guardedConfig(work.Config)
			if err != nil {
				t.Fatal(err)
			}
			if removed := guardOf(t, cfg, accessSibling) == nil; removed != tc.own {
				t.Errorf("public rule %+v, guard removed %v, want %v", rulesFor(cfg.Ingress, accessSibling), removed, tc.own)
			}
			if noted := slices.Equal(work.Plan.Notes, []string{guardNote}); noted != tc.own || (work.Plan.AccessDigest != before.Plan.AccessDigest) != tc.own {
				t.Errorf("notes %q, digest %q", work.Plan.Notes, work.Plan.AccessDigest)
			}
			protected := w.plan(accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}),
				[]RouteWant{{Hostname: accessSibling, App: "web", Role: "web", Service: "http://web:80", Access: "family"}}, false, false)
			if refused := slices.Contains(protected.Plan.Conflicts, foreignGuard); refused == tc.own {
				t.Errorf("protected conflicts %q", protected.Plan.Conflicts)
			}
		})
	}
}

// TestAccessOperatorsGuardIsNeverRemembered checks that the guard of an application Kedgr only adopted stays the
// operator's: once the hostname was released, declaring it public leaves the guard on the rule.
func TestAccessOperatorsGuardIsNeverRemembered(t *testing.T) {
	w := newAccessWorld(t)
	f := w.f
	seedApps(t, f.store, "api", "web")
	w.otp()
	manual := w.app("web manual", accessSibling, "168h", w.policy("family-manual", emailRule("a@example.com")).ID)
	rule := `{"hostname":"` + accessSibling + `","service":"http://demo-test-web-web:8080","originRequest":{"access":{"required":true,"teamName":"fixture","audTag":["` + manual.AUD + `"]}}}`
	f.cf.SetConfig(w.tid, json.RawMessage(`{"ingress":[`+rule+`,{"service":"http_status:404"}]}`))
	family := accessDecl(familyDecl, "")
	n := writeCount(f)
	protected := protectedManifest(t, family, imageApp("api", "", accessHost), imageApp("web", "family", accessSibling))
	f.applyIngress("adopt", protected)
	f.applyIngress("adopt-again", protected)
	if apps, _, _ := accessRows(t, f.store); len(apps) != 1 || apps[0].AppID != manual.ID || apps[0].Created {
		t.Fatalf("recorded applications %+v, want the adopted one", apps)
	}
	f.applyIngress("drop", protectedManifest(t, family, imageApp("api", "", accessHost), unpublishedApp("web")))
	f.restart()
	f.applyIngress("public", protectedManifest(t, "", imageApp("api", "", accessHost), imageApp("web", "", accessSibling)))
	if got := siblingRule(t, f); !sameJSON(t, got, rule) {
		t.Errorf("the operator's rule %s, want %s", got, rule)
	}
	if got := kindsOf(writeLog(f, n), "app_create", "app_update", "app_delete"); len(got) != 0 {
		t.Errorf("application writes %q", got)
	}
}

// TestAccessUnrememberedGuardStopsTheRun checks that a run which cannot store the guard it is about to lose track of
// writes nothing to Cloudflare.
func TestAccessUnrememberedGuardStopsTheRun(t *testing.T) {
	dir := t.TempDir()
	f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
	seedApps(t, f.store, "api")
	f.applyIngress("protect", protectedManifest(t, accessDecl(familyDecl, ""), imageApp("api", "family", accessHost)))
	refuseInserts(t, dir, "ingress_access_guards")
	n := writeCount(f)
	if op := applyAccess(f, "public", protectedManifest(t, "", imageApp("api", "", accessHost)), false); op.State != "failed" || op.Err != errIngressState.Text() {
		t.Fatalf("apply %s: %s, want the state refusal", op.State, op.Err)
	}
	if got := writeLog(f, n); len(got) != 0 {
		t.Errorf("the refused run wrote %q", got)
	}
}

// TestAccessRememberedGuardIsPassive checks that a guard left on a released rule shows in no status and needs no Access
// request of a run that does not publish its hostname.
func TestAccessRememberedGuardIsPassive(t *testing.T) {
	f, _ := releasedGuard(t, releases["hostname dropped"])
	if out, err := f.store.CloudflareAccessOutstanding(t.Context()); err != nil || out {
		t.Errorf("outstanding %v: %v", out, err)
	}
	failAccessReads(f)
	other := protectedManifest(t, "", imageApp("api", "", accessHost), unpublishedApp("web"))
	if p := dryApply(t, f, other); len(p.Ingress.Notes) != 0 || p.Ingress.AccessDigest != "" {
		t.Errorf("preview notes %q, digest %q", p.Ingress.Notes, p.Ingress.AccessDigest)
	}
	f.applyIngress("other", other)
	st, err := f.ctrl.IngressStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.AccessSession != "" || slices.ContainsFunc(st.Routes, func(r api.RouteStatus) bool { return r.Access != "" || r.Hostname == accessSibling }) {
		t.Errorf("status %+v", st)
	}
	if reads := accessReads(f); reads != 0 {
		t.Errorf("%d Access reads", reads)
	}
	if guard := guardOf(t, f.tunnelConfig(f.tunnel().ID), accessSibling); guard == nil {
		t.Error("the released rule lost its guard")
	}
}

// remember stores g as an earlier operation would have.
func (w *accessWorld) remember(g state.AccessGuard) {
	w.t.Helper()
	op, _, err := w.f.store.Admit(w.t.Context(), state.Admission{RequestID: "remember", ActorID: "admin", Kind: "ingress", App: "ingress", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		w.t.Fatal(err)
	}
	if err = w.f.store.SetAccessGuard(w.t.Context(), op.ID, g); err != nil {
		w.t.Fatal(err)
	}
	if err = w.f.store.Finish(w.t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
		w.t.Fatal(err)
	}
}
