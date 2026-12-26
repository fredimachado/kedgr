package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// protectedManifest is a manifest with managed ingress whose Access block is access, JSON or empty for none, and whose
// apps are the given JSON members.
func protectedManifest(t *testing.T, access string, apps ...string) manifest.Manifest {
	t.Helper()
	block := ""
	if access != "" {
		block = `,"access":` + access
	}
	input := `{"project":"demo","network":"overlay","ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:` +
		strings.Repeat("c", 64) + `"` + block + `}},"apps":{` + strings.Join(apps, ",") + `}}`
	m, err := manifest.DecodeJSON([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return *m
}

// accessDecl is an Access block with the given policies JSON and session, which is the default when empty.
func accessDecl(policies, session string) string {
	if session != "" {
		session = `,"session":"` + session + `"`
	}
	return `{"login":["onetimepin"]` + session + `,"policies":` + policies + `}`
}

// imageApp is the JSON member of an image app whose web role publishes hosts under policy, or publicly when it is empty.
func imageApp(name, policy string, hosts ...string) string {
	access := ""
	if policy != "" {
		access = `,"access":"` + policy + `"`
	}
	return `"` + name + `":{"kind":"image","image":"ghcr.io/acme/` + name + `","roles":{"web":{"port":8080,"health":{"test":["CMD","true"]},"hostnames":["` +
		strings.Join(hosts, `","`) + `"]` + access + `}}}`
}

// seedApps records image apps as deployed, each bound to its web service.
func seedApps(t *testing.T, s *state.Store, apps ...string) {
	t.Helper()
	for _, app := range apps {
		seedDeployed(t, s, app, state.Binding{App: app, Role: "web", Name: "demo-test-" + app + "-web", ServiceID: app + "-web-id"})
	}
}

// writesSince lists the kinds of the fake account's writes after the first n, injected failures included.
func writesSince(f *ingressFixture, n int) []string {
	var out []string
	for _, w := range f.cf.Snapshot().Writes[n:] {
		out = append(out, w.Kind)
	}
	return out
}

func writeCount(f *ingressFixture) int { return len(f.cf.Snapshot().Writes) }

// liveApps returns the account's Access applications by their hostname.
func liveApps(t *testing.T, f *ingressFixture) map[string]cloudflare.AccessApp {
	t.Helper()
	apps, err := f.api.AccessApps(t.Context(), ingressAccount)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]cloudflare.AccessApp{}
	for _, a := range apps {
		out[a.Destinations[0].URI] = a
	}
	return out
}

// livePolicy returns the account's policy carrying the environment's mark for key.
func livePolicy(t *testing.T, f *ingressFixture, key string) cloudflare.AccessPolicy {
	return livePolicyOf(t, f, ingressID, key)
}

// livePolicyOf returns the account's policy carrying the mark of environment id for key.
func livePolicyOf(t *testing.T, f *ingressFixture, id scope.ID, key string) cloudflare.AccessPolicy {
	t.Helper()
	policies, err := f.api.AccessPolicies(t.Context(), ingressAccount)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range policies {
		if p.Name == cloudflare.AccessName(id, "policy", key) {
			return p
		}
	}
	t.Fatalf("no policy %s in %+v", key, policies)
	return cloudflare.AccessPolicy{}
}

// guardOf returns the connector guard of host's only rule in cfg.
func guardOf(t *testing.T, cfg cloudflare.TunnelConfig, host string) *cloudflare.AccessGuard {
	t.Helper()
	rules := rulesFor(cfg.Ingress, host)
	if len(rules) != 1 {
		t.Fatalf("rules of %s: %+v", host, rules)
	}
	guard, err := rules[0].AccessGuard()
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

// checkProtected fails unless host has the application Kedgr declares, with the one-time PIN login only, session and
// the policy of key, and cfg's rule for host requires that application's audience.
func checkProtected(t *testing.T, f *ingressFixture, cfg cloudflare.TunnelConfig, host, key, session string) cloudflare.AccessApp {
	return checkProtectedIn(t, f, ingressID, cfg, host, key, session)
}

// checkProtectedIn is checkProtected for the objects of environment id.
func checkProtectedIn(t *testing.T, f *ingressFixture, id scope.ID, cfg cloudflare.TunnelConfig, host, key, session string) cloudflare.AccessApp {
	t.Helper()
	app, ok := liveApps(t, f)[host]
	if !ok {
		t.Fatalf("no Access application for %s", host)
	}
	providers, err := f.api.IdentityProviders(t.Context(), ingressAccount)
	if err != nil || len(providers) != 1 || providers[0].Type != "onetimepin" {
		t.Fatalf("providers %+v: %v", providers, err)
	}
	policy := livePolicyOf(t, f, id, key)
	want := cloudflare.AccessAppSpec{Name: cloudflare.AccessName(id, "app", host), Type: "self_hosted",
		Destinations: []cloudflare.AccessDestination{{Type: "public", URI: host}}, AllowedIDPs: []string{providers[0].ID}, AutoRedirectToIdentity: true,
		SessionDuration: session, Policies: []cloudflare.AccessPolicyLink{{ID: policy.ID, Precedence: 1}}}
	if len(app.Unsupported) != 0 || !reflect.DeepEqual(app.AccessAppSpec, want) {
		t.Errorf("application of %s = %+v (unsupported %v), want %+v", host, app.AccessAppSpec, app.Unsupported, want)
	}
	if guard := guardOf(t, cfg, host); guard == nil || !reflect.DeepEqual(*guard, cloudflare.AccessGuard{Required: true, TeamName: "fixture", AudTag: []string{app.AUD}}) {
		t.Errorf("guard of %s = %+v, want audience %s", host, guard, app.AUD)
	}
	return app
}

func TestProtectedRoutesPublishAfterAccess(t *testing.T) {
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	t.Run("ingress apply", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api", "pub", "web")
		m := protectedManifest(t, family, imageApp("api", "family", "api.example.com"), imageApp("pub", "", "pub.example.com"), imageApp("web", "family", "web.example.com"))
		f.applyIngress("protected", m)
		want := []string{"tunnel_create", "idp_create", "policy_create", "app_create", "app_create", "config_put", "record_create", "record_create", "record_create"}
		if got := writesSince(f, 0); !slices.Equal(got, want) {
			t.Fatalf("writes %q, want %q", got, want)
		}
		cfg := f.tunnelConfig(f.tunnel().ID)
		apiApp := checkProtected(t, f, cfg, "api.example.com", "family", "168h")
		webApp := checkProtected(t, f, cfg, "web.example.com", "family", "168h")
		if guard := guardOf(t, cfg, "pub.example.com"); guard != nil {
			t.Errorf("public sibling guarded: %+v", guard)
		}
		policy := livePolicy(t, f, "family")
		policies, err := f.store.AccessPolicies(t.Context())
		if err != nil || !reflect.DeepEqual(policies, []state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: policy.ID, Created: true}}) {
			t.Errorf("policy rows %+v: %v", policies, err)
		}
		apps, err := f.store.AccessApplications(t.Context(), "")
		wantApps := []state.AccessApplication{ownedApp("api", apiApp, "api.example.com", "family", policy.ID), ownedApp("web", webApp, "web.example.com", "family", policy.ID)}
		if err != nil || !reflect.DeepEqual(apps, wantApps) {
			t.Errorf("application rows %+v, want %+v: %v", apps, wantApps, err)
		}
		intents, err := f.store.AccessIntents(t.Context(), "")
		wantIntents := []state.AccessIntent{{Hostname: "api.example.com", App: "api", Role: "web", Policy: "family"}, {Hostname: "pub.example.com", App: "pub", Role: "web"}, {Hostname: "web.example.com", App: "web", Role: "web", Policy: "family"}}
		if err != nil || !reflect.DeepEqual(intents, wantIntents) {
			t.Errorf("intents %+v: %v", intents, err)
		}
		if st, err := f.store.Ingress(t.Context()); err != nil || st.AccessSession != "168h" {
			t.Errorf("stored session %q: %v", st.AccessSession, err)
		}
	})
	t.Run("image deploy", func(t *testing.T) {
		f := newIngressFixture(t)
		f.applyIngress("public", ingressManifest(t, ""))
		n := writeCount(f)
		if op := f.deploy("protected", "api", apiFirst, protectedManifest(t, family, imageApp("api", "family", "api.example.com"))); op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		want := []string{"idp_create", "policy_create", "app_create", "config_put", "record_create"}
		if got := writesSince(f, n); !slices.Equal(got, want) {
			t.Fatalf("writes %q, want %q", got, want)
		}
		checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), "api.example.com", "family", "168h")
	})
	t.Run("Compose deploy", func(t *testing.T) {
		policy := "family"
		host := webHostname
		host.Access = &policy
		p := newComposePublish(t, false, host)
		p.m.Ingress.Cloudflare.Access = &manifest.CloudflareAccess{Login: []string{"onetimepin"}, Policies: map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}}
		p.m = p.m.Defaulted()
		p.seedIngress(true)
		n := writeCount(p.ingressFixture)
		if op := p.deploy("protected-compose"); op.State != "succeeded" {
			t.Fatalf("Compose deploy %s: %s", op.State, op.Err)
		}
		want := []string{"idp_create", "policy_create", "app_create", "config_put", "record_create"}
		if got := writesSince(p.ingressFixture, n); !slices.Equal(got, want) {
			t.Fatalf("writes %q, want %q", got, want)
		}
		checkProtectedIn(t, p.ingressFixture, p.c.id(), p.tunnelConfig(p.tunnel), host.Hostname, "family", "168h")
	})
}

// observedIntents records the Access intents stored when the first Access write and the first tunnel configuration PUT
// left. Those are the writes that can publish or guard a hostname; creating a tunnel publishes none.
type observedIntents struct {
	mu   sync.Mutex
	seen map[string][]state.AccessIntent // by the first entry of each watched kind
}

func observeIntents(t *testing.T, f *ingressFixture) *observedIntents {
	o := &observedIntents{seen: map[string][]state.AccessIntent{}}
	f.calls.watch(func(entry string) {
		kind := ""
		switch {
		case strings.HasPrefix(entry, "cloudflare ") && strings.Contains(entry, "/access/"):
			kind = "access"
		case strings.HasPrefix(entry, "cloudflare PUT ") && strings.HasSuffix(entry, "/configurations"):
			kind = "config"
		default:
			return
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		if _, ok := o.seen[kind]; ok {
			return
		}
		intents, err := f.store.AccessIntents(context.Background(), "")
		if err != nil {
			t.Errorf("read intents: %v", err)
		}
		o.seen[kind] = intents
	})
	t.Cleanup(func() { f.calls.watch(nil) })
	return o
}

func (o *observedIntents) at(kind string) ([]state.AccessIntent, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	intents, ok := o.seen[kind]
	return intents, ok
}

func TestAccessIntentPrecedesPublication(t *testing.T) {
	protected := []state.AccessIntent{{Hostname: "api.example.com", App: "api", Role: "web", Policy: "family"}}
	m := func(t *testing.T) manifest.Manifest {
		m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", "api.example.com"))
		m.Protected = true
		return m
	}
	publicFirst := func(t *testing.T) *ingressFixture {
		f := newIngressFixture(t)
		f.applyIngress("public", ingressManifest(t, ""))
		if op := f.deploy("public-deploy", "api", apiFirst, ingressManifest(t, "")); op.State != "succeeded" {
			t.Fatalf("public deploy %s: %s", op.State, op.Err)
		}
		return f
	}
	t.Run("deploy", func(t *testing.T) {
		f := publicFirst(t)
		seen := observeIntents(t, f)
		if op := f.deploy("protect", "api", apiSecond, m(t)); op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		for _, kind := range []string{"access", "config"} {
			if got, ok := seen.at(kind); !ok || !reflect.DeepEqual(got, protected) {
				t.Errorf("intents at the first %s write = %+v (written %v), want %+v", kind, got, ok, protected)
			}
		}
	})
	t.Run("ingress apply", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api")
		seen := observeIntents(t, f)
		f.applyIngress("protect", m(t))
		for _, kind := range []string{"access", "config"} {
			if got, ok := seen.at(kind); !ok || !reflect.DeepEqual(got, protected) {
				t.Errorf("intents at the first %s write = %+v (written %v), want %+v", kind, got, ok, protected)
			}
		}
	})
	t.Run("failed policy creation", func(t *testing.T) {
		f := publicFirst(t)
		tid := f.tunnel().ID
		config, records := f.cf.Config(tid), f.cf.Records(f.zone)
		f.cf.FailRequests("POST", "/accounts/"+ingressAccount+"/access/policies", http.StatusInternalServerError)
		seen := observeIntents(t, f)
		op := f.deploy("protect", "api", apiSecond, m(t))
		if op.State != "failed" || op.Err != errAccessUpdate.Text() {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		if got, ok := seen.at("access"); !ok || !reflect.DeepEqual(got, protected) {
			t.Errorf("intents at the refused policy creation = %+v (written %v)", got, ok)
		}
		if intents, err := f.store.AccessIntents(t.Context(), ""); err != nil || !reflect.DeepEqual(intents, protected) {
			t.Errorf("intents after the failure %+v: %v", intents, err)
		}
		if apps, err := f.store.AccessApplications(t.Context(), ""); err != nil || len(apps) != 0 {
			t.Errorf("application rows %+v: %v", apps, err)
		}
		if got := f.cf.Config(tid); string(got) != string(config) {
			t.Errorf("the public route changed: %s", got)
		}
		if got := f.cf.Records(f.zone); !reflect.DeepEqual(got, records) {
			t.Errorf("records changed: %+v", got)
		}
	})
}

func TestAccessPreparationFailurePublishesNothing(t *testing.T) {
	ctx := context.Background()
	prefix := "/accounts/" + ingressAccount + "/access/"
	manifestOf := func(t *testing.T, policies, session string, apps ...string) manifest.Manifest {
		return protectedManifest(t, accessDecl(policies, session), apps...)
	}
	a := `{"family":{"emails":["a@example.com"]}}`
	ab := `{"family":{"emails":["a@example.com","b@example.com"]}}`
	bothProtected := func(t *testing.T, policies, session string) manifest.Manifest {
		return manifestOf(t, policies, session, imageApp("api", "family", "api.example.com"), imageApp("web", "family", "web.example.com"))
	}
	// seedOther puts a login method, policy and application Kedgr did not create in the account. Their details are read when
	// host is one of the manifest's.
	seedOther := func(t *testing.T, f *ingressFixture, session string, host string) {
		idp, err := f.api.CreateOneTimePIN(ctx, ingressAccount)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := f.api.CreateAccessPolicy(ctx, ingressAccount, cloudflare.AccessPolicySpec{Name: "manual", Decision: "allow", Include: []cloudflare.AccessRule{emailRule("x@example.com")}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.api.CreateAccessApp(ctx, ingressAccount, cloudflare.AccessAppSpec{Name: "manual", Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: host}},
			AllowedIDPs: []string{idp.ID}, AutoRedirectToIdentity: true, SessionDuration: session, Policies: []cloudflare.AccessPolicyLink{{ID: policy.ID, Precedence: 1}}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, f *ingressFixture)
		apply   func(t *testing.T) manifest.Manifest
		replace bool
		method  string
		path    string
		status  int
		reason  Refusal
		writes  []string
	}{
		{"organization read", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "GET", "organizations", 500, errAccessUnavailable, []string{"injected_failure"}},
		{"login method list", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "GET", "identity_providers", 500, errAccessUnavailable, []string{"injected_failure"}},
		{"login method creation", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "POST", "identity_providers", 500, errAccessUpdate, []string{"injected_failure"}},
		{"login method creation refused", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "POST", "identity_providers", 403, errAccessOrganizationsPermission, []string{"injected_failure"}},
		{"policy list", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "GET", "policies", 500, errAccessUnavailable, []string{"injected_failure"}},
		{"policy detail", func(t *testing.T, f *ingressFixture) { seedOther(t, f, "168h", "api.example.com") },
			func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "GET", "policies/", 500, errAccessUnavailable, []string{"injected_failure"}},
		{"policy creation", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "POST", "policies", 500, errAccessUpdate, []string{"idp_create", "injected_failure"}},
		{"policy creation refused", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "POST", "policies", 403, errAccessAppsPermission, []string{"idp_create", "injected_failure"}},
		{"policy update", func(t *testing.T, f *ingressFixture) {
			f.applyIngress("protect-api", manifestOf(t, ab, "", imageApp("api", "family", "api.example.com"), imageApp("web", "", "web.example.com")))
		}, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "PUT", "policies/", 500, errAccessUpdate, []string{"injected_failure"}},
		{"application list", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "GET", "apps", 500, errAccessUnavailable, []string{"injected_failure"}},
		{"application detail", func(t *testing.T, f *ingressFixture) { seedOther(t, f, "168h", "api.example.com") },
			func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "GET", "apps/", 500, errAccessUnavailable, []string{"injected_failure"}},
		{"application creation", nil, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "POST", "apps", 500, errAccessUpdate, []string{"idp_create", "policy_create", "injected_failure"}},
		{"second application", func(t *testing.T, f *ingressFixture) {
			f.applyIngress("protect-web", manifestOf(t, a, "", imageApp("api", "", "api.example.com"), imageApp("web", "family", "web.example.com")))
		}, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "24h") }, false, "PUT", "apps/", 500, errAccessUpdate, []string{"app_create", "injected_failure"}},
		{"takeover", func(t *testing.T, f *ingressFixture) { seedOther(t, f, "24h", "api.example.com") },
			func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, true, "PUT", "apps/", 500, errAccessUpdate, []string{"policy_create", "injected_failure"}},
		{"revocation", func(t *testing.T, f *ingressFixture) {
			f.applyIngress("protect-api", manifestOf(t, ab, "", imageApp("api", "family", "api.example.com"), imageApp("web", "", "web.example.com")))
		}, func(t *testing.T) manifest.Manifest { return bothProtected(t, a, "") }, false, "POST", "apps/", 500, errAccessRevoke, []string{"policy_update", "injected_failure", "app_create"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api", "web")
			f.applyIngress("public", manifestOf(t, a, "", imageApp("api", "", "api.example.com"), imageApp("web", "", "web.example.com")))
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			tid := f.tunnel().ID
			config, records := f.cf.Config(tid), f.cf.Records(f.zone)
			n := writeCount(f)
			f.cf.FailRequests(tc.method, prefix+tc.path, tc.status)
			op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "fail", Kind: "ingress", Manifest: tc.apply(t), ReplaceExisting: tc.replace}})
			if op.State != "failed" || op.Err != tc.reason.Text() {
				t.Fatalf("apply = %s: %q, want %q", op.State, op.Err, tc.reason)
			}
			if got := writesSince(f, n); !slices.Equal(got, tc.writes) {
				t.Errorf("writes %q, want %q", got, tc.writes)
			}
			if got := f.cf.Config(tid); string(got) != string(config) {
				t.Errorf("tunnel configuration changed: %s", got)
			}
			if got := f.cf.Records(f.zone); !reflect.DeepEqual(got, records) {
				t.Errorf("records changed: %+v", got)
			}
			if _, err := f.store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("failed apply kept the lock: %v", err)
			}
		})
	}
}

func TestAccessReapplyKeepsIDsAndRepairsAudience(t *testing.T) {
	ctx := context.Background()
	f := newIngressFixture(t)
	seedApps(t, f.store, "api", "web")
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	m := protectedManifest(t, family, imageApp("api", "family", "api.example.com"), imageApp("web", "family", "web.example.com"))
	f.applyIngress("public", protectedManifest(t, "", imageApp("api", "", "api.example.com"), imageApp("web", "", "web.example.com")))
	tid := f.tunnel().ID
	// A rule Kedgr does not manage keeps its own guard and fields, and the configuration keeps its other members.
	manual := `{"hostname":"manual.example.com","service":"http://manual:80","originRequest":{"connectTimeout":"5s","access":{"required":true,"teamName":"fixture","audTag":["manual-audience"]}}}`
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(f.cf.Config(tid), &cfg); err != nil {
		t.Fatal(err)
	}
	var rules []json.RawMessage
	if err := json.Unmarshal(cfg["ingress"], &rules); err != nil {
		t.Fatal(err)
	}
	rules = append(rules[:len(rules)-1:len(rules)-1], json.RawMessage(manual), rules[len(rules)-1])
	raw, err := json.Marshal(map[string]any{"ingress": rules, "warp-routing": map[string]bool{"enabled": false}})
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(tid, raw)
	f.applyIngress("protect", m)
	before := liveApps(t, f)
	policy := livePolicy(t, f, "family")
	dryRun := func() map[string]string {
		t.Helper()
		p, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: m}})
		if err != nil || p.Ingress == nil {
			t.Fatalf("dry run: %v", err)
		}
		out := map[string]string{}
		for _, ch := range p.Ingress.Changes {
			out[ch.Hostname] = ch.Route
		}
		return out
	}
	if got := dryRun(); !reflect.DeepEqual(got, map[string]string{"api.example.com": "keep", "web.example.com": "keep"}) {
		t.Errorf("dry run of an applied configuration %v", got)
	}
	n := writeCount(f)
	f.applyIngress("again", m)
	if got := writesSince(f, n); len(got) != 0 {
		t.Errorf("reapply wrote %q", got)
	}

	if !f.cf.DeleteAccessApp(before["api.example.com"].ID) {
		t.Fatal("no application to delete")
	}
	if got := dryRun(); !reflect.DeepEqual(got, map[string]string{"api.example.com": "change", "web.example.com": "keep"}) {
		t.Errorf("dry run after the application was deleted %v", got)
	}
	n = writeCount(f)
	f.applyIngress("repair", m)
	if got := writesSince(f, n); !slices.Equal(got, []string{"app_create", "config_put"}) {
		t.Errorf("repair wrote %q", got)
	}
	after := f.tunnelConfig(tid)
	repaired := checkProtected(t, f, after, "api.example.com", "family", "168h")
	if repaired.AUD == before["api.example.com"].AUD {
		t.Errorf("audience not replaced: %s", repaired.AUD)
	}
	if web := checkProtected(t, f, after, "web.example.com", "family", "168h"); web.ID != before["web.example.com"].ID {
		t.Errorf("sibling application replaced: %s, was %s", web.ID, before["web.example.com"].ID)
	}
	if got := livePolicy(t, f, "family"); got.ID != policy.ID {
		t.Errorf("policy replaced: %s, was %s", got.ID, policy.ID)
	}
	kept := rulesFor(after.Ingress, "manual.example.com")
	if len(kept) != 1 || string(kept[0].Extra["originRequest"]) != `{"connectTimeout":"5s","access":{"required":true,"teamName":"fixture","audTag":["manual-audience"]}}` {
		t.Errorf("manual rule %+v", kept)
	}
	if string(after.Extra["warp-routing"]) != `{"enabled":false}` {
		t.Errorf("configuration members %+v", after.Extra)
	}
}

func TestAccessChangesDoNotRestartConnector(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "api")
	f.applyIngress("protect", protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", "api.example.com")))
	releases := f.connectorReleases()
	service := f.connectorService().ID
	n := writeCount(f)
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "change", Kind: "ingress",
		Manifest: protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]}}`, "24h"), imageApp("api", "family", "api.example.com"))}})
	if op.State != "succeeded" {
		t.Fatalf("apply %s: %s", op.State, op.Err)
	}
	if got := writesSince(f, n); !slices.Equal(got, []string{"policy_update", "app_update"}) {
		t.Errorf("writes %q", got)
	}
	if steps := operationSteps(t, f.store, op.ID); !slices.Contains(steps, `{"step":"connector unchanged"}`) {
		t.Errorf("steps %q", steps)
	}
	if f.connectorReleases() != releases || f.connectorService().ID != service {
		t.Errorf("connector restarted: %d releases (was %d), service %s (was %s)", f.connectorReleases(), releases, f.connectorService().ID, service)
	}
	if st, err := f.store.Ingress(t.Context()); err != nil || st.AccessSession != "24h" {
		t.Errorf("stored session %q: %v", st.AccessSession, err)
	}
}

// checkKeptRelease fails unless the failed operation op kept everything a verified release records.
func checkKeptRelease(t *testing.T, s *state.Store, op state.Operation, app, digest string, bindings bool) {
	t.Helper()
	ctx := context.Background()
	if op.State != "failed" || op.Err != errAccessUpdate.Text() {
		t.Fatalf("operation %s: %s", op.State, op.Err)
	}
	release, err := s.Applied(ctx, app)
	if err != nil || release.OperationID != op.ID || release.Digest != digest || release.Commit != "abc1234" {
		t.Fatalf("release %+v: %v", release, err)
	}
	if protected, err := s.Protected(ctx); err != nil || !protected {
		t.Errorf("Protected = %v: %v", protected, err)
	}
	settings, stored, err := s.Settings(ctx)
	if err != nil || !stored {
		t.Fatalf("settings stored %v: %v", stored, err)
	}
	if m, err := manifest.DecodeSettings(settings.Manifest); err != nil || m.Ingress == nil || m.Ingress.Cloudflare.Access == nil {
		t.Errorf("settings lost the Access block: %v", err)
	}
	if got, err := s.Bindings(ctx, app); err != nil || (len(got) > 0) != bindings {
		t.Errorf("bindings %+v: %v", got, err)
	}
	if intents, err := s.AccessIntents(ctx, app); err != nil || len(intents) != 1 || intents[0].Policy != "family" {
		t.Errorf("intents %+v: %v", intents, err)
	}
	if _, err := s.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("lock kept: %v", err)
	}
}

func TestAccessLateFailureKeepsReleaseAndFlags(t *testing.T) {
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	failPolicy := func(f *ingressFixture) {
		f.cf.FailRequests("POST", "/accounts/"+ingressAccount+"/access/policies", http.StatusInternalServerError)
	}
	t.Run("image deploy", func(t *testing.T) {
		f := newIngressFixture(t)
		f.applyIngress("public", ingressManifest(t, ""))
		m := protectedManifest(t, family, imageApp("api", "family", "api.example.com"))
		m.Protected = true
		// The fixture's one-off containers all print v1, so the migration observes v1 before and after.
		a := m.Apps["api"]
		a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
		m.Apps["api"] = a
		failPolicy(f)
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "deploy", App: "api", Version: apiFirst, Manifest: m, Commit: "abc1234"}})
		checkKeptRelease(t, f.store, op, "api", "ghcr.io/acme/api@"+apiFirst, true)
		release, err := f.store.Applied(t.Context(), "api")
		if err != nil || op.SchemaBefore != "v1" || op.SchemaAfter != "v1" || release.SchemaBefore != "v1" || release.SchemaAfter != "v1" {
			t.Errorf("schema states: operation %q -> %q, release %q -> %q: %v", op.SchemaBefore, op.SchemaAfter, release.SchemaBefore, release.SchemaAfter, err)
		}
	})
	t.Run("Compose deploy", func(t *testing.T) {
		policy := "family"
		host := webHostname
		host.Access = &policy
		p := newComposePublish(t, false, host)
		p.m.Protected = true
		p.m.Ingress.Cloudflare.Access = &manifest.CloudflareAccess{Login: []string{"onetimepin"}, Policies: map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}}
		p.m = p.m.Defaulted()
		p.seedIngress(true)
		failPolicy(p.ingressFixture)
		req := p.req("compose")
		req.Commit = "abc1234"
		checkKeptRelease(t, p.store, p.runOn(req), "db", digestOf(hostnameComposeFile), false)
	})
	t.Run("adoption", func(t *testing.T) {
		f := newIngressFixture(t)
		f.applyIngress("public", ingressManifest(t, ""))
		m := adoptableIngressApp(t, f)
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		input := strings.Replace(string(raw), `"hostnames":["api.example.com"]`, `"hostnames":["api.example.com"],"access":"family"`, 1)
		input = strings.Replace(input, `"account_id":"acct"`, `"account_id":"acct","access":`+family, 1)
		if err = json.Unmarshal([]byte(input), &m); err != nil {
			t.Fatal(err)
		}
		m = m.Defaulted()
		m.Protected = true
		failPolicy(f)
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "adopt", Adopt: true, App: "api", Manifest: m, Commit: "abc1234"}})
		release, _ := f.store.Applied(t.Context(), "api") //nolint:errcheck // checkKeptRelease reads it again.
		checkKeptRelease(t, f.store, op, "api", release.Digest, true)
	})
	t.Run("first ingress apply", func(t *testing.T) {
		// The connector's release keeps no environment settings; the apply that fails after it keeps the release.
		f := newIngressFixture(t)
		seedApps(t, f.store, "api")
		m := protectedManifest(t, family, imageApp("api", "family", "api.example.com"))
		m.Protected = true
		failPolicy(f)
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply", Kind: "ingress", Manifest: m}})
		if op.State != "failed" || op.Err != errAccessUpdate.Text() {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		if release, err := f.store.Applied(t.Context(), manifest.ConnectorAppName); err != nil || release.OperationID != op.ID {
			t.Fatalf("connector release %+v: %v", release, err)
		}
		if _, stored, err := f.store.Settings(t.Context()); err != nil || stored {
			t.Errorf("connector release stored settings %v: %v", stored, err)
		}
		// No application exists yet, so no session is stored.
		if st, err := f.store.Ingress(t.Context()); err != nil || st.TunnelID == "" || st.AccessSession != "" {
			t.Errorf("ingress state %+v: %v", st, err)
		}
		if intents, err := f.store.AccessIntents(t.Context(), ""); err != nil || len(intents) != 1 || intents[0].Policy != "family" {
			t.Errorf("intents %+v: %v", intents, err)
		}
		if f.cf.Snapshot().ConfigPuts != 0 {
			t.Error("the failed apply published routes")
		}
		if _, err := f.store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("lock kept: %v", err)
		}
	})
}

// TestAccessGuardedConfigStripsOnlyOwnGuards checks the configuration a public hostname is published with: the guard of
// the application Kedgr recorded for it comes off, a manual guard stays, and a protected hostname gets its audience.
func TestAccessGuardedConfigStripsOnlyOwnGuards(t *testing.T) {
	guarded := func(host, aud string) cloudflare.Rule {
		r, err := cloudflare.Rule{Hostname: host, Service: "http://" + host}.WithAccessGuard(&cloudflare.AccessGuard{Required: true, TeamName: "fixture", AudTag: []string{aud}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	row := &state.AccessApplication{Audience: "recorded-audience", TeamName: "fixture"}
	work := accessWork{TeamName: "fixture", Apps: []accessAppStep{
		{Want: RouteWant{Hostname: "manual.example.com"}, Action: accessDelete, Previous: row},
		{Want: RouteWant{Hostname: "own.example.com"}, Action: accessRelease, Previous: row},
		{Want: RouteWant{Hostname: "protected.example.com", Access: "family"}, Action: accessKeep, Live: &cloudflare.AccessApp{AUD: "live-audience"}},
	}}
	cfg := rulesOf(guarded("manual.example.com", "manual-audience"), guarded("own.example.com", "recorded-audience"), rule("protected.example.com", "http://p"), rule("", "http_status:404"))
	out, err := work.guardedConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string][]string{"manual.example.com": {"manual-audience"}, "own.example.com": nil, "protected.example.com": {"live-audience"}} {
		guard := guardOf(t, out, host)
		if (guard == nil) != (want == nil) || (guard != nil && !slices.Equal(guard.AudTag, want)) {
			t.Errorf("guard of %s = %+v, want %v", host, guard, want)
		}
	}
	if guard := guardOf(t, cfg, "own.example.com"); guard == nil {
		t.Error("guardedConfig changed its input")
	}
}
