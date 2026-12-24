package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// removeApp admits a removal of app and waits for it to finish.
func (f *ingressFixture) removeApp(requestID, app string) state.Operation {
	f.t.Helper()
	return f.run(Request{DeployRequest: api.DeployRequest{RequestID: requestID, Kind: "remove", App: app}})
}

// withDNS is m with managed DNS switched on or off.
func withDNS(m manifest.Manifest, dns bool) manifest.Manifest {
	m.Ingress.Cloudflare.DNS = &dns
	return m
}

// unpublishedApp is the JSON member of an image app whose web role publishes no hostname.
func unpublishedApp(name string) string {
	return `"` + name + `":{"kind":"image","image":"ghcr.io/acme/` + name + `","roles":{"web":{"port":8080,"health":{"test":["CMD","true"]}}}}`
}

// accessRows returns the environment's Access application rows, policy rows and intents.
func accessRows(t *testing.T, s *state.Store) ([]state.AccessApplication, []state.AccessPolicy, []state.AccessIntent) {
	t.Helper()
	apps, err := s.AccessApplications(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	policies, err := s.AccessPolicies(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	intents, err := s.AccessIntents(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	return apps, policies, intents
}

// liveAppIDs returns the IDs of the account's Access applications, and livePolicyIDs those of its policies, sorted.
func liveAppIDs(t *testing.T, f *ingressFixture) []string {
	t.Helper()
	apps, err := f.api.AccessApps(t.Context(), ingressAccount)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range apps {
		out = append(out, a.ID)
	}
	slices.Sort(out)
	return out
}

func livePolicyIDs(t *testing.T, f *ingressFixture) []string {
	t.Helper()
	policies, err := f.api.AccessPolicies(t.Context(), ingressAccount)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range policies {
		out = append(out, p.ID)
	}
	slices.Sort(out)
	return out
}

// kindsOf lists the writes of log, as writeLog gives them, whose kind is one of kinds.
func kindsOf(log []string, kinds ...string) []string {
	var out []string
	for _, w := range log {
		kind, _, _ := strings.Cut(w, ":")
		if slices.Contains(kinds, kind) {
			out = append(out, w)
		}
	}
	return out
}

// TestAccessUnprotectUpdatesRuleBeforeDeletingApp checks that a retained hostname losing protection keeps its record and
// service, loses only the guard, and has its application deleted after the configuration PUT. Its intent becomes public.
func TestAccessUnprotectUpdatesRuleBeforeDeletingApp(t *testing.T) {
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	both := func(t *testing.T, apiPolicy string) manifest.Manifest {
		return protectedManifest(t, family, imageApp("api", apiPolicy, accessHost), imageApp("web", "family", accessSibling))
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, f *ingressFixture, m manifest.Manifest)
	}{
		{"ingress apply", func(t *testing.T, f *ingressFixture, m manifest.Manifest) { f.applyIngress("unprotect", m) }},
		{"deploy", func(t *testing.T, f *ingressFixture, m manifest.Manifest) {
			if op := f.deploy("unprotect", "api", apiSecond, m); op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "web")
			f.applyIngress("protect", both(t, "family"))
			if op := f.deploy("first", "api", apiFirst, both(t, "family")); op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
			tid := f.tunnel().ID
			before := rulesFor(f.tunnelConfig(tid).Ingress, accessHost)
			records := f.cf.Records(f.zone)
			apiApp, family := liveApps(t, f)[accessHost], livePolicy(t, f, "family")
			n := writeCount(f)
			tc.run(t, f, both(t, ""))
			if got, want := writeLog(f, n), []string{"config_put:" + tid, "app_delete:" + apiApp.ID}; !slices.Equal(got, want) {
				t.Errorf("writes %q, want %q", got, want)
			}
			cfg := f.tunnelConfig(tid)
			unguarded, err := before[0].WithAccessGuard(nil)
			if err != nil {
				t.Fatal(err)
			}
			wantRule, err := json.Marshal([]cloudflare.Rule{unguarded})
			if err != nil {
				t.Fatal(err)
			}
			if after, err := json.Marshal(rulesFor(cfg.Ingress, accessHost)); err != nil || len(before) != 1 || string(after) != string(wantRule) {
				t.Errorf("rule %s, want %s: %v", after, wantRule, err)
			}
			if got := f.cf.Records(f.zone); !reflect.DeepEqual(got, records) {
				t.Errorf("records changed: %+v", got)
			}
			web := checkProtected(t, f, cfg, accessSibling, "family", "168h")
			apps, policies, intents := accessRows(t, f.store)
			if want := []state.AccessApplication{ownedApp("web", web, accessSibling, "family", family.ID)}; !reflect.DeepEqual(apps, want) {
				t.Errorf("application rows %+v, want %+v", apps, want)
			}
			if want := []state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true}}; !reflect.DeepEqual(policies, want) {
				t.Errorf("policy rows %+v", policies)
			}
			want := []state.AccessIntent{{Hostname: accessHost, App: "api", Role: "web"}, {Hostname: accessSibling, App: "web", Role: "web", Policy: "family"}}
			if !reflect.DeepEqual(intents, want) {
				t.Errorf("intents %+v, want %+v", intents, want)
			}
		})
	}
}

// TestAccessRemovalWaitsForRuleAndDNS checks that a dropped hostname's application and its last policy stay until the
// rule and the DNS record are settled: a failed configuration PUT, record deletion or record release leaves both, and
// the retry deletes them.
func TestAccessRemovalWaitsForRuleAndDNS(t *testing.T) {
	policies := `{"family":{"emails":["a@example.com"]},"ops":{"emails":["b@example.com"]}}`
	published := func(t *testing.T) manifest.Manifest {
		return protectedManifest(t, accessDecl(policies, ""), imageApp("api", "family", accessHost), imageApp("web", "ops", accessSibling))
	}
	dropped := func(t *testing.T) manifest.Manifest {
		return protectedManifest(t, accessDecl(policies, ""), imageApp("api", "family", accessHost), unpublishedApp("web"))
	}
	for _, tc := range []struct {
		name  string
		adopt bool // the sibling's DNS record was there before Kedgr, which adopted it
		fault func(f *ingressFixture, tid, record string) (method, prefix string)
		retry []string // the kinds the retry writes before the Access cleanup
	}{
		{"configuration PUT", false, func(f *ingressFixture, tid, _ string) (string, string) {
			return "PUT", "/accounts/" + ingressAccount + "/cfd_tunnel/" + tid
		}, []string{"config_put", "record_delete"}},
		{"record deletion", false, func(f *ingressFixture, _, record string) (string, string) {
			return "DELETE", "/zones/" + f.zone + "/dns_records/" + record
		}, []string{"record_delete"}},
		{"record release", true, func(f *ingressFixture, _, record string) (string, string) {
			return "PUT", "/zones/" + f.zone + "/dns_records/" + record
		}, []string{"record_update"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api", "web")
			tid := f.cf.AddTunnel(ingressTunnel, true)
			if tc.adopt {
				f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: accessSibling, Content: cloudflare.TunnelTarget(tid), Proxied: true, Comment: teamComment})
			}
			f.applyIngress("protect", published(t))
			web, ops := liveApps(t, f)[accessSibling], livePolicy(t, f, "ops")
			var record string
			for _, r := range f.cf.Records(f.zone) {
				if r.Name == accessSibling {
					record = r.ID
				}
			}
			appsBefore, policiesBefore, _ := accessRows(t, f.store)
			method, prefix := tc.fault(f, tid, record)
			f.cf.FailRequests(method, prefix, http.StatusInternalServerError)
			n := writeCount(f)
			if op := applyAccess(f, "drop", dropped(t), false); op.State != "failed" || op.Err != errIngressPublish.Text() {
				t.Fatalf("apply %s: %s", op.State, op.Err)
			}
			if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete"); len(got) != 0 {
				t.Errorf("the failed run deleted %q", got)
			}
			if got := liveApps(t, f)[accessSibling]; got.ID != web.ID {
				t.Errorf("the application of %s is %+v, want %s", accessSibling, got, web.ID)
			}
			if !slices.Contains(livePolicyIDs(t, f), ops.ID) {
				t.Error("the ops policy is gone")
			}
			apps, policies, intents := accessRows(t, f.store)
			if !reflect.DeepEqual(apps, appsBefore) || !reflect.DeepEqual(policies, policiesBefore) {
				t.Errorf("rows %+v %+v, want %+v %+v", apps, policies, appsBefore, policiesBefore)
			}
			if !slices.Contains(intents, state.AccessIntent{Hostname: accessSibling, App: "web", Role: "web", Policy: "ops"}) {
				t.Errorf("intents %+v lost the sibling's", intents)
			}
			f.cf.ClearFailures()
			n = writeCount(f)
			f.applyIngress("retry", dropped(t))
			want := append(slices.Clone(tc.retry), "app_delete", "policy_delete")
			if got := writesSince(f, n); !slices.Equal(got, want) {
				t.Errorf("retry wrote %q, want %q", got, want)
			}
			if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete"); !slices.Equal(got, []string{"app_delete:" + web.ID, "policy_delete:" + ops.ID}) {
				t.Errorf("retry deleted %q", got)
			}
			apps, policies, intents = accessRows(t, f.store)
			if len(apps) != 1 || apps[0].Hostname != accessHost || len(policies) != 1 || policies[0].Name != "family" {
				t.Errorf("rows after the retry %+v %+v", apps, policies)
			}
			if slices.ContainsFunc(intents, func(i state.AccessIntent) bool { return i.Hostname == accessSibling }) {
				t.Errorf("the dropped hostname keeps its intent: %+v", intents)
			}
		})
	}
}

// TestAccessCleanupRetriesWithoutRoutes checks that a removal whose Access cleanup failed is finished by repeating it,
// after its routes are gone and the agent restarted, with no repeated write.
func TestAccessCleanupRetriesWithoutRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		failed       func(app, policy string) []string // what the failed run writes after the DNS record
		retry        func(app, policy string) []string
		session      string // the session after the failed run: empty once no application has one
	}{
		{"application deletion", "/accounts/" + ingressAccount + "/access/apps",
			func(string, string) []string { return []string{"injected_failure:HTTP 500"} },
			func(app, policy string) []string { return []string{"app_delete:" + app, "policy_delete:" + policy} }, "168h"},
		{"policy deletion", "/accounts/" + ingressAccount + "/access/policies",
			func(app, _ string) []string { return []string{"app_delete:" + app, "injected_failure:HTTP 500"} },
			func(_, policy string) []string { return []string{"policy_delete:" + policy} }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			f.applyIngress("ingress", ingressManifest(t, ""))
			m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", accessHost))
			if op := f.deploy("protect", "api", apiFirst, m); op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
			app, policy := liveApps(t, f)[accessHost], livePolicy(t, f, "family")
			f.cf.FailRequests("DELETE", tc.prefix, http.StatusInternalServerError)
			n := writeCount(f)
			if op := f.removeApp("remove", "api"); op.State != "failed" || op.Err != errAccessUpdate.Text() {
				t.Fatalf("remove %s: %s", op.State, op.Err)
			}
			log := writeLog(f, n)
			if want := tc.failed(app.ID, policy.ID); len(log) < len(want) || !slices.Equal(log[len(log)-len(want):], want) {
				t.Errorf("failed removal wrote %q, want it to end with %q", log, want)
			}
			if routes, err := f.store.IngressRoutes(t.Context(), "api"); err != nil || len(routes) != 0 {
				t.Fatalf("route rows %+v %v, want none before the retry", routes, err)
			}
			if _, err := f.store.Applied(t.Context(), "api"); err != nil {
				t.Fatalf("api is no longer applied: %v", err)
			}
			if _, _, intents := accessRows(t, f.store); len(intents) != 1 || intents[0].Policy != "family" {
				t.Errorf("intents %+v, want the protected one kept for the retry", intents)
			}
			checkSession(t, f, "after the failed removal", tc.session)
			f.cf.ClearFailures()
			f.restart()
			n = writeCount(f)
			if op := f.removeApp("retry", "api"); op.State != "succeeded" {
				t.Fatalf("retry %s: %s", op.State, op.Err)
			}
			if got, want := writeLog(f, n), tc.retry(app.ID, policy.ID); !slices.Equal(got, want) {
				t.Errorf("retry wrote %q, want %q", got, want)
			}
			if apps, policies, intents := accessRows(t, f.store); len(apps)+len(policies)+len(intents) != 0 {
				t.Errorf("rows left: %+v %+v %+v", apps, policies, intents)
			}
			if ids := liveAppIDs(t, f); len(ids) != 0 {
				t.Errorf("applications left: %q", ids)
			}
			if ids := livePolicyIDs(t, f); len(ids) != 0 {
				t.Errorf("policies left: %q", ids)
			}
		})
	}
}

// TestAccessSharedPolicySurvivesPartialRemoval checks that a policy stays while any binding uses it: removing one of two
// apps, or leaving a deployed app out of the manifest, keeps the other app's policy, intent and guard. Removing the last
// user deletes the policy once.
func TestAccessSharedPolicySurvivesPartialRemoval(t *testing.T) {
	f := newIngressFixture(t)
	f.applyIngress("ingress", ingressManifest(t, ""))
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	both := protectedManifest(t, family, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling))
	for _, app := range []string{"api", "web"} {
		if op := f.deploy("deploy-"+app, app, apiFirst, both); op.State != "succeeded" {
			t.Fatalf("deploy %s %s: %s", app, op.State, op.Err)
		}
	}
	policy := livePolicy(t, f, "family")
	web, apiApp := liveApps(t, f)[accessSibling], liveApps(t, f)[accessHost]
	webRow := ownedApp("web", web, accessSibling, "family", policy.ID)
	webIntent := state.AccessIntent{Hostname: accessSibling, App: "web", Role: "web", Policy: "family"}
	survives := func(t *testing.T, when string) {
		t.Helper()
		checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), accessSibling, "family", "168h")
		apps, policies, intents := accessRows(t, f.store)
		if !slices.Contains(apps, webRow) || !slices.Contains(intents, webIntent) {
			t.Errorf("%s: web's rows %+v %+v", when, apps, intents)
		}
		if !reflect.DeepEqual(policies, []state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: policy.ID, Created: true}}) {
			t.Errorf("%s: policy rows %+v", when, policies)
		}
	}
	n := writeCount(f)
	f.applyIngress("omit-web", protectedManifest(t, family, imageApp("api", "family", accessHost)))
	if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete", "app_update", "policy_update"); len(got) != 0 {
		t.Errorf("leaving web out of the manifest wrote %q", got)
	}
	survives(t, "web left out")
	n = writeCount(f)
	if op := f.removeApp("remove-api", "api"); op.State != "succeeded" {
		t.Fatalf("remove api %s: %s", op.State, op.Err)
	}
	if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete"); !slices.Equal(got, []string{"app_delete:" + apiApp.ID}) {
		t.Errorf("removing api deleted %q", got)
	}
	survives(t, "api removed")
	start := n
	if op := f.removeApp("remove-web", "web"); op.State != "succeeded" {
		t.Fatalf("remove web %s: %s", op.State, op.Err)
	}
	if got := kindsOf(writeLog(f, 0), "policy_delete"); !slices.Equal(got, []string{"policy_delete:" + policy.ID}) {
		t.Errorf("policy deletions %q, want one", got)
	}
	if got := kindsOf(writeLog(f, start), "app_delete"); len(got) != 2 || got[1] != "app_delete:"+web.ID {
		t.Errorf("application deletions %q", got)
	}
	if apps, policies, intents := accessRows(t, f.store); len(apps)+len(policies)+len(intents) != 0 {
		t.Errorf("rows left: %+v %+v %+v", apps, policies, intents)
	}
}

// peer is a second hosted environment of the same project, env, with its own store, Docker and tunnel, on f's Cloudflare
// account.
func (f *ingressFixture) peer(t *testing.T, env string) *ingressFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenForTest(dir, key, env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err = s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: ingressSecret}, []byte(ingressToken)); err != nil {
		t.Fatal(err)
	}
	bound := &boundFake{}
	calls := &callLog{}
	docker := &loggedEngine{updatableFake: updatableFake{bound}, calls: calls}
	ctrl := &Controller{Engine: docker, Hosts: hostOf(docker), Store: s, Project: ingressID.Project, Environment: env, CloudflareURL: f.ctrl.CloudflareURL,
		rolloutHold: zeroTestRolloutHold(), Outside: f.ctrl.Outside, outsidePause: f.ctrl.outsidePause}
	return &ingressFixture{t: t, store: s, docker: docker, bound: bound, calls: calls, cf: f.cf, api: f.api, zone: f.zone, ctrl: ctrl}
}

// TestAccessRemoveAndDestroyReleaseAdoptedObjects checks which Access objects removal, destroy and the removal of managed
// ingress delete: the applications Kedgr created or took over, and the policies only they used. An adopted application
// and policy, an application that lost Kedgr's name and the policy it still uses, a taken over application's original
// policy and another environment's objects keep their IDs and content.
func TestAccessRemoveAndDestroyReleaseAdoptedObjects(t *testing.T) {
	const adoptHost, ownHost, takeHost, lostHost, foreignHost = "adopt.example.com", "own.example.com", "take.example.com", "lost.example.com", "foreign.example.com"
	role := func(name string, port int, policy string, hosts ...string) string {
		return `"` + name + `":{"port":` + strconv.Itoa(port) + `,"health":{"test":["CMD","true"]},"hostnames":["` + strings.Join(hosts, `","`) + `"],"access":"` + policy + `"}`
	}
	apps := `"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{` + role("web", 8080, "family", adoptHost) + `,` +
		role("admin", 9090, "ops", ownHost, takeHost) + `,` + role("worker", 7070, "lone", lostHost) + `}}`
	policies := `{"family":{"emails":["a@example.com"]},"ops":{"emails":["b@example.com"]},"lone":{"emails":["c@example.com"]}}`
	type seeded struct {
		f       *ingressFixture
		deleted []string // the applications that go: the created one and the taken over one
		ops     string   // the policy only they used
		kept    []string // the applications and policies that stay, by ID
	}
	setup := func(t *testing.T, dns bool) seeded {
		f := newIngressFixture(t)
		docker := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}, bound: f.bound}
		f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
		f.applyIngress("ingress", withDNS(ingressManifest(t, ""), dns))
		w := &accessWorld{t: t, f: f}
		w.otp()
		manual := w.policy("manual", emailRule("a@example.com"))
		adopted := w.app("manual adopt", adoptHost, "168h", manual.ID)
		original := w.policy("manual take", emailRule("x@example.com"))
		taken := w.app("manual take", takeHost, "24h", original.ID)
		foreignPolicy := w.policy(cloudflare.AccessName(otherEnvironment, "policy", "family"), emailRule("a@example.com"))
		foreign := w.app(cloudflare.AccessName(otherEnvironment, "app", foreignHost), foreignHost, "168h", foreignPolicy.ID)
		m := withDNS(protectedManifest(t, accessDecl(policies, ""), apps), dns)
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "protect", App: "api", Version: apiFirst, Manifest: m, ReplaceExisting: true}}); op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		live := liveApps(t, f)
		rows, policyRows, _ := accessRows(t, f.store)
		created := map[string]bool{}
		for _, r := range rows {
			created[r.Hostname] = r.Created
		}
		if !reflect.DeepEqual(created, map[string]bool{adoptHost: false, ownHost: true, takeHost: true, lostHost: true}) || live[takeHost].ID != taken.ID || live[adoptHost].ID != adopted.ID {
			t.Fatalf("application rows %+v", rows)
		}
		if len(policyRows) != 3 || policyRows[0].Name != "family" || policyRows[0].PolicyID != manual.ID || policyRows[0].Created {
			t.Fatalf("policy rows %+v", policyRows)
		}
		lost := live[lostHost]
		spec := lost.AccessAppSpec
		spec.Name = "renamed by hand"
		if _, err := f.api.UpdateAccessApp(t.Context(), ingressAccount, lost.ID, spec); err != nil {
			t.Fatal(err)
		}
		lone := livePolicy(t, f, "lone")
		return seeded{f: f, deleted: []string{"app_delete:" + live[ownHost].ID, "app_delete:" + taken.ID}, ops: livePolicy(t, f, "ops").ID,
			kept: []string{adopted.ID, lost.ID, foreign.ID, manual.ID, original.ID, lone.ID, foreignPolicy.ID}}
	}
	for _, tc := range []struct {
		name string
		dns  bool
		run  func(t *testing.T, f *ingressFixture) state.Operation
		gone bool // the stored managed ingress goes too
		// preview is the dry run's ingress changes for the run.
		preview func(t *testing.T, f *ingressFixture) []api.IngressChange
	}{
		{"remove", true, func(t *testing.T, f *ingressFixture) state.Operation { return f.removeApp("remove", "api") }, false,
			func(t *testing.T, f *ingressFixture) []api.IngressChange {
				p, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "remove", App: "api", DryRun: true}})
				if err != nil || p.Remove == nil {
					t.Fatalf("remove preview %+v: %v", p, err)
				}
				return p.Remove.Ingress
			}},
		{"destroy", true, func(t *testing.T, f *ingressFixture) state.Operation {
			return f.run(Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: f.ctrl.id().String()}})
		}, true, func(t *testing.T, f *ingressFixture) []api.IngressChange {
			p, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: f.ctrl.id().String(), DryRun: true}})
			if err != nil || p.Destroy == nil || len(p.Destroy.Apps) != 1 || len(p.Destroy.Ingress) != 0 {
				t.Fatalf("destroy preview %+v: %v", p.Destroy, err)
			}
			return p.Destroy.Apps[0].Ingress
		}},
		{"ingress removal without DNS", false, func(t *testing.T, f *ingressFixture) state.Operation {
			return applyAccess(f, "remove-ingress", plainManifest(t), false)
		}, true, func(t *testing.T, f *ingressFixture) []api.IngressChange {
			p, err := f.ctrl.Plan(t.Context(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: plainManifest(t), DryRun: true}})
			if err != nil || p.Ingress == nil {
				t.Fatalf("ingress removal preview %+v: %v", p, err)
			}
			return p.Ingress.Changes
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t, tc.dns)
			f := s.f
			decisions := map[string]string{}
			for _, ch := range tc.preview(t, f) {
				decisions[ch.Hostname] = ch.Access
			}
			const release = ": Kedgr releases the existing Access application; it stays in Cloudflare and still controls access"
			const deletion = ": Kedgr stops publishing it, then deletes its Access application"
			if want := map[string]string{adoptHost: adoptHost + release, lostHost: lostHost + release, ownHost: ownHost + deletion, takeHost: takeHost + deletion}; !reflect.DeepEqual(decisions, want) {
				t.Errorf("preview decisions %q, want %q", decisions, want)
			}
			before := f.cf.Snapshot()
			n := writeCount(f)
			if op := tc.run(t, f); op.State != "succeeded" {
				t.Fatalf("%s %s: %s", tc.name, op.State, op.Err)
			}
			log := writeLog(f, n)
			if got := kindsOf(log, "app_delete"); !slices.Equal(got, s.deleted) {
				t.Errorf("application deletions %q, want %q", got, s.deleted)
			}
			if got := kindsOf(log, "policy_delete", "policy_update", "policy_create", "app_update", "app_create", "idp_create"); !slices.Equal(got, []string{"policy_delete:" + s.ops}) {
				t.Errorf("other Access writes %q, want only the deletion of the policy the deleted applications used", got)
			}
			after := f.cf.Snapshot()
			for _, id := range s.kept {
				was, ok := before.Apps[id]
				now := after.Apps[id]
				if !ok {
					was, now = before.Policies[id], after.Policies[id]
				}
				if string(was) != string(now) {
					t.Errorf("object %s changed: %s, was %s", id, now, was)
				}
			}
			if len(after.Providers) != 1 {
				t.Errorf("login methods %v", after.Providers)
			}
			if rows, policies, intents := accessRows(t, f.store); len(rows)+len(policies)+len(intents) != 0 {
				t.Errorf("rows left: %+v %+v %+v", rows, policies, intents)
			}
			if _, err := f.store.Ingress(t.Context()); tc.gone != errors.Is(err, sql.ErrNoRows) {
				t.Errorf("stored ingress: %v, want it gone %v", err, tc.gone)
			}
			if _, _, err := f.store.Secret(t.Context(), ingressSecret); err != nil {
				t.Errorf("the API token secret: %v", err)
			}
		})
	}
}

// TestAccessRemovalIsEnvironmentScoped checks that removing protected hostnames in one environment, with an admin's
// replacement, deletes only that environment's own application and policy, and never one another environment took over,
// although both environments name their policy family and share the account.
func TestAccessRemovalIsEnvironmentScoped(t *testing.T) {
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	setup := func(t *testing.T) (f, peer *ingressFixture) {
		f = newIngressFixture(t)
		peer = f.peer(t, otherEnvironment.Environment)
		seedApps(t, f.store, "api")
		seedApps(t, peer.store, "web")
		f.applyIngress("protect", protectedManifest(t, family, imageApp("api", "family", accessHost)))
		peer.applyIngress("protect", protectedManifest(t, family, imageApp("web", "family", accessSibling)))
		return f, peer
	}
	dropped := protectedManifest(t, family, unpublishedApp("api"))
	peerState := func(t *testing.T, peer *ingressFixture) (string, string, []byte) {
		t.Helper()
		tunnel, err := peer.api.FindTunnel(t.Context(), ingressAccount, ingressID.Project+"-"+otherEnvironment.Environment)
		if err != nil || tunnel == nil {
			t.Fatalf("the other environment's tunnel %+v: %v", tunnel, err)
		}
		cfg := peer.cf.Config(tunnel.ID)
		app, policy := liveApps(t, peer)[accessSibling], livePolicyOf(t, peer, otherEnvironment, "family")
		return string(peer.cf.Snapshot().Apps[app.ID]), string(peer.cf.Snapshot().Policies[policy.ID]), cfg
	}
	t.Run("own objects", func(t *testing.T) {
		f, peer := setup(t)
		mine, myPolicy := liveApps(t, f)[accessHost], livePolicy(t, f, "family")
		peerApp, peerPolicy, peerConfig := peerState(t, peer)
		peerRows, peerPolicies, peerIntents := accessRows(t, peer.store)
		n := writeCount(f)
		if op := applyAccess(f, "drop", dropped, true); op.State != "succeeded" {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete", "app_update", "policy_update"); !slices.Equal(got, []string{"app_delete:" + mine.ID, "policy_delete:" + myPolicy.ID}) {
			t.Errorf("writes %q, want only this environment's application and policy", got)
		}
		app, policy, cfg := peerState(t, peer)
		if app != peerApp || policy != peerPolicy || string(cfg) != string(peerConfig) {
			t.Errorf("the other environment changed: %s %s %s", app, policy, cfg)
		}
		rows, policies, intents := accessRows(t, peer.store)
		if !reflect.DeepEqual(rows, peerRows) || !reflect.DeepEqual(policies, peerPolicies) || !reflect.DeepEqual(intents, peerIntents) {
			t.Errorf("the other environment's rows changed: %+v %+v %+v", rows, policies, intents)
		}
	})
	t.Run("an application another environment took over", func(t *testing.T) {
		f, _ := setup(t)
		mine := liveApps(t, f)[accessHost]
		takeOverAs(t, f, otherEnvironment, mine, "24h")
		taken := string(f.cf.Snapshot().Apps[mine.ID])
		n := writeCount(f)
		if op := applyAccess(f, "drop", dropped, true); op.State != "succeeded" {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete", "app_update", "policy_update"); len(got) != 0 {
			t.Errorf("writes %q, want none to the application the other environment took over or the policy it uses", got)
		}
		if got := string(f.cf.Snapshot().Apps[mine.ID]); got != taken {
			t.Errorf("the taken over application changed: %s", got)
		}
		if rows, policies, intents := accessRows(t, f.store); len(rows)+len(policies)+len(intents) != 0 {
			t.Errorf("rows left: %+v %+v %+v", rows, policies, intents)
		}
	})
	t.Run("a policy another environment marked", func(t *testing.T) {
		f, _ := setup(t)
		mine, policy := liveApps(t, f)[accessHost], livePolicy(t, f, "family")
		putRawPolicy(t, f, policy.ID, `{"name":"`+cloudflare.AccessName(otherEnvironment, "policy", "taken")+`","decision":"allow","include":[{"email":{"email":"a@example.com"}}]}`)
		marked := string(f.cf.Snapshot().Policies[policy.ID])
		n := writeCount(f)
		if op := applyAccess(f, "drop", dropped, true); op.State != "succeeded" {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete", "app_update", "policy_update"); !slices.Equal(got, []string{"app_delete:" + mine.ID}) {
			t.Errorf("writes %q, want only this environment's application deleted", got)
		}
		if got := string(f.cf.Snapshot().Policies[policy.ID]); got != marked {
			t.Errorf("the policy the other environment marked changed: %s", got)
		}
		if rows, policies, intents := accessRows(t, f.store); len(rows)+len(policies)+len(intents) != 0 {
			t.Errorf("rows left: %+v %+v %+v", rows, policies, intents)
		}
	})
}

// TestAccessRefusesMovingProtection checks that an ingress apply cannot move the environment to another tunnel while it
// still records Access objects or protection: they would stay behind. Once protection is removed, the move goes ahead.
func TestAccessRefusesMovingProtection(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "api")
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	f.applyIngress("protect", protectedManifest(t, family, imageApp("api", "family", accessHost)))
	moved := func(m manifest.Manifest) manifest.Manifest {
		m.Ingress.Cloudflare.Tunnel = "elsewhere"
		return m
	}
	const reason = "Cloudflare Access protection is managed in the current account and tunnel; remove it before changing them"
	n := writeCount(f)
	op := applyAccess(f, "move", moved(protectedManifest(t, family, imageApp("api", "family", accessHost))), false)
	if op.State != "failed" || op.Err != errIngressConflict.Text() || !slices.Contains(conflictReasons(t, f.store, op.ID), reason) {
		t.Fatalf("move %s: %s %q", op.State, op.Err, conflictReasons(t, f.store, op.ID))
	}
	if got := writeLog(f, n); len(got) != 0 {
		t.Errorf("the refused move wrote %q", got)
	}
	f.applyIngress("unprotect", protectedManifest(t, "", imageApp("api", "", accessHost)))
	f.applyIngress("move-again", moved(protectedManifest(t, "", imageApp("api", "", accessHost))))
	if tunnel, err := f.api.FindTunnel(t.Context(), ingressAccount, "elsewhere"); err != nil || tunnel == nil {
		t.Errorf("tunnel elsewhere %+v: %v", tunnel, err)
	}
}

// TestAccessReleasedRuleKeepsGuard checks that dropping a protected hostname whose rule Kedgr adopted releases the rule
// unchanged, its guard still on so it fails closed, and deletes the application.
func TestAccessReleasedRuleKeepsGuard(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "api", "web")
	tid := f.cf.AddTunnel(ingressTunnel, true)
	cfg, err := json.Marshal(cloudflare.TunnelConfig{Ingress: []cloudflare.Rule{{Hostname: accessSibling, Service: "http://demo-test-web-web:8080"}, {Service: "http_status:404"}}})
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(tid, cfg)
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	f.applyIngress("protect", protectedManifest(t, family, imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling)))
	if routes, err := f.store.IngressRoutes(t.Context(), "web"); err != nil || len(routes) != 1 || routes[0].RouteCreated {
		t.Fatalf("web's route %+v %v, want one Kedgr adopted", routes, err)
	}
	web := liveApps(t, f)[accessSibling]
	guarded := rulesFor(f.tunnelConfig(tid).Ingress, accessSibling)
	n := writeCount(f)
	f.applyIngress("drop", protectedManifest(t, family, imageApp("api", "family", accessHost), unpublishedApp("web")))
	if got := kindsOf(writeLog(f, n), "config_put", "app_delete", "policy_delete"); !slices.Equal(got, []string{"app_delete:" + web.ID}) {
		t.Errorf("writes %q, want only the deletion of web's application", got)
	}
	after, err := json.Marshal(rulesFor(f.tunnelConfig(tid).Ingress, accessSibling))
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := json.Marshal(guarded); len(guarded) != 1 || string(after) != string(want) {
		t.Errorf("released rule %s, want %s with its guard", after, want)
	}
}

// TestAccessIngressRemovalFinishesAccessFirst checks that removing managed ingress keeps the connector, its release and the
// stored ingress while an Access deletion fails, and that the retry completes the removal.
func TestAccessIngressRemovalFinishesAccessFirst(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "api")
	f.applyIngress("protect", protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", accessHost)))
	policy := livePolicy(t, f, "family")
	f.cf.FailRequests("DELETE", "/accounts/"+ingressAccount+"/access/apps", http.StatusInternalServerError)
	if op := applyAccess(f, "remove", plainManifest(t), false); op.State != "failed" || op.Err != errAccessUpdate.Text() {
		t.Fatalf("removal %s: %s", op.State, op.Err)
	}
	if _, err := f.store.Ingress(t.Context()); err != nil {
		t.Errorf("stored ingress after the failure: %v", err)
	}
	if _, err := f.store.Applied(t.Context(), manifest.ConnectorAppName); err != nil {
		t.Errorf("the connector release after the failure: %v", err)
	}
	if _, _, err := f.store.Secret(t.Context(), manifest.TunnelTokenSecret); err != nil {
		t.Errorf("the tunnel token after the failure: %v", err)
	}
	checkSession(t, f, "after the failed application deletion", "168h")
	f.cf.ClearFailures()
	f.cf.FailRequests("DELETE", "/accounts/"+ingressAccount+"/access/policies", http.StatusInternalServerError)
	if op := applyAccess(f, "remove-policy", plainManifest(t), false); op.State != "failed" || op.Err != errAccessUpdate.Text() {
		t.Fatalf("second removal %s: %s", op.State, op.Err)
	}
	if got := liveAppIDs(t, f); len(got) != 0 {
		t.Errorf("applications after the failed policy deletion: %q", got)
	}
	checkSession(t, f, "after the failed policy deletion", "")
	f.cf.ClearFailures()
	n := writeCount(f)
	if op := applyAccess(f, "remove-again", plainManifest(t), false); op.State != "succeeded" {
		t.Fatalf("retry %s: %s", op.State, op.Err)
	}
	if got := kindsOf(writeLog(f, n), "app_delete", "policy_delete"); !slices.Equal(got, []string{"policy_delete:" + policy.ID}) {
		t.Errorf("retry deleted %q", got)
	}
	if _, err := f.store.Ingress(t.Context()); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("stored ingress after the retry: %v", err)
	}
	if _, err := f.store.Applied(t.Context(), manifest.ConnectorAppName); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the connector release after the retry: %v", err)
	}
}
