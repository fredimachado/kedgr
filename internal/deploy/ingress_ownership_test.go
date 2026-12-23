package deploy

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

const teamComment = "the team's own record"

// adoptedFixture is an environment whose tunnel already routes api.example.com to the api service and whose zone already
// holds a proxied CNAME to the tunnel, both made by someone else, with api deployed so Kedgr adopts them.
func adoptedFixture(t *testing.T) (f *ingressFixture, tunnelID, recordID string) {
	t.Helper()
	f = newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	tunnelID = f.tunnel().ID
	cfg, err := json.Marshal(rulesOf(rule("api.example.com", apiTarget), rule("", "http_status:404")))
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(tunnelID, cfg)
	recordID = f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "api.example.com", Content: cloudflare.TunnelTarget(tunnelID), Proxied: true, Comment: teamComment})
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	return f, tunnelID, recordID
}

func TestIngressApplyRefusesARecordManagedByAnotherProject(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	other := scope.ID{Project: "other", Environment: "prod"}
	foreign := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{
		Type: "CNAME", Name: "api.example.com", Content: cloudflare.TunnelTarget(tunnelID), Proxied: true,
		Comment: cloudflare.RecordComment(other),
	})
	writes := f.cf.RecordWrites
	op := f.deploy("deploy", "api", apiFirst, m)
	if op.State != "failed" || op.Err != "ingress hostname conflict" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
	if reasons := conflictReasons(t, f.store, op.ID); !reflect.DeepEqual(reasons, []string{"DNS name api.example.com is managed by another hosted environment"}) {
		t.Fatalf("conflicts %v", reasons)
	}
	records := f.cf.Records(f.zone)
	if len(records) != 1 || records[0].ID != foreign || records[0].Comment != cloudflare.RecordComment(other) || f.cf.RecordWrites != writes {
		t.Fatalf("foreign record changed: %+v writes %d->%d", records, writes, f.cf.RecordWrites)
	}
}

func TestIngressReplaceRefusesARecordManagedByAnotherProject(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	other := scope.ID{Project: "other", Environment: "prod"}
	foreign := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{
		Type: "CNAME", Name: "api.example.com", Content: "elsewhere.example.net", Proxied: true,
		Comment: cloudflare.RecordComment(other),
	})
	writes := f.cf.RecordWrites
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "takeover", App: "api", Version: apiFirst, Manifest: m, ReplaceExisting: true}})
	if op.State != "failed" || op.Err != "ingress hostname conflict" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
	if reasons := conflictReasons(t, f.store, op.ID); !reflect.DeepEqual(reasons, []string{"DNS name api.example.com is managed by another hosted environment"}) {
		t.Fatalf("conflicts %v", reasons)
	}
	records := f.cf.Records(f.zone)
	if len(records) != 1 || records[0].ID != foreign || records[0].Comment != cloudflare.RecordComment(other) || records[0].Content != "elsewhere.example.net" || f.cf.RecordWrites != writes {
		t.Fatalf("foreign record changed: %+v writes %d->%d", records, writes, f.cf.RecordWrites)
	}
}

func TestDeployRecordsWhatKedgrCreatedAsCreated(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	routes, err := f.store.IngressRoutes(context.Background(), "api")
	if err != nil || len(routes) != 1 {
		t.Fatalf("routes %+v %v", routes, err)
	}
	if !routes[0].RouteCreated || !routes[0].DNSCreated || routes[0].DNSPriorComment != "" {
		t.Fatalf("a rule and a record Kedgr added are Kedgr's to remove: %+v", routes[0])
	}
}

func TestDeployRecordsAdoptedRuleAndRecordAsNotCreated(t *testing.T) {
	f, _, recordID := adoptedFixture(t)
	routes, err := f.store.IngressRoutes(context.Background(), "api")
	if err != nil || len(routes) != 1 {
		t.Fatalf("routes %+v %v", routes, err)
	}
	r := routes[0]
	if r.RouteCreated || r.DNSCreated || r.DNSPriorComment != teamComment || r.DNSRecordID != recordID {
		t.Fatalf("an adopted rule and record must be marked as not created, with the old comment kept: %+v", r)
	}
	// Kedgr marks the adopted record, so it can tell it from a record it never touched.
	records := f.cf.Records(f.zone)
	if len(records) != 1 || records[0].Comment != cloudflare.RecordComment(ingressID) {
		t.Fatalf("records %+v", records)
	}
}

func TestRepeatDeployKeepsTheAdoptedMarks(t *testing.T) {
	f, _, _ := adoptedFixture(t)
	if op := f.deploy("again", "api", apiSecond, ingressManifest(t, "")); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	routes, err := f.store.IngressRoutes(context.Background(), "api")
	if err != nil || len(routes) != 1 {
		t.Fatalf("routes %+v %v", routes, err)
	}
	if r := routes[0]; r.RouteCreated || r.DNSCreated || r.DNSPriorComment != teamComment {
		t.Fatalf("a later deploy must not turn an adopted rule or record into one Kedgr created: %+v", r)
	}
}

func TestTakeOverCountsAsCreated(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	cfg, err := json.Marshal(rulesOf(rule("api.example.com", "http://elsewhere:80"), rule("", "http_status:404")))
	if err != nil {
		t.Fatal(err)
	}
	f.cf.SetConfig(tunnelID, cfg)
	f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "api.example.com", Content: "elsewhere.example.net", Proxied: true, Comment: teamComment})
	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "takeover", App: "api", Version: apiFirst, Manifest: m, ReplaceExisting: true}}); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	routes, err := f.store.IngressRoutes(context.Background(), "api")
	if err != nil || len(routes) != 1 {
		t.Fatalf("routes %+v %v", routes, err)
	}
	if r := routes[0]; !r.RouteCreated || !r.DNSCreated || r.DNSPriorComment != "" {
		t.Fatalf("a rule and a record that replace foreign ones are Kedgr's own: %+v", r)
	}
}

// removeAppRoutes plans and applies the removal of every route of app, as a removal does.
func removeAppRoutes(t *testing.T, f *ingressFixture, app string) IngressPlan {
	t.Helper()
	ctx := context.Background()
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "remove-routes-" + t.Name(), ActorID: "admin", Kind: "remove", App: app, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}) }()
	sy, err := f.ctrl.publishSync(ctx, ingressManifest(t, ""), op.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	work, err := sy.plan(ctx, nil, ownedBy(app), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = sy.apply(ctx, work); err != nil {
		t.Fatal(err)
	}
	return work.Plan
}

func TestRemovalDeletesWhatKedgrCreated(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	plan := removeAppRoutes(t, f, "api")
	if len(plan.Changes) != 1 || plan.Changes[0].Route != "remove" || plan.Changes[0].DNS != "remove" {
		t.Fatalf("plan %+v", plan.Changes)
	}
	if got := describeRules(f.tunnelConfig(tunnelID)); !reflect.DeepEqual(got, []string{"||http_status:404"}) {
		t.Fatalf("rules %v", got)
	}
	if records := f.cf.Records(f.zone); len(records) != 0 {
		t.Fatalf("records %+v", records)
	}
	if routes, err := f.store.IngressRoutes(context.Background(), "api"); err != nil || len(routes) != 0 {
		t.Fatalf("routes %+v %v", routes, err)
	}
}

func TestRemovalReleasesAdoptedRecordAndKeepsAdoptedRule(t *testing.T) {
	f, tunnelID, recordID := adoptedFixture(t)
	plan := removeAppRoutes(t, f, "api")
	if len(plan.Changes) != 1 || plan.Changes[0].Route != "release" || plan.Changes[0].DNS != "release" {
		t.Fatalf("an adopted rule and record are released, not removed: %+v", plan.Changes)
	}
	if got := describeRules(f.tunnelConfig(tunnelID)); !reflect.DeepEqual(got, []string{"api.example.com||" + apiTarget, "||http_status:404"}) {
		t.Fatalf("the adopted rule must stay in the tunnel: %v", got)
	}
	records := f.cf.Records(f.zone)
	if len(records) != 1 || records[0].ID != recordID || records[0].Comment != teamComment || records[0].Content != cloudflare.TunnelTarget(tunnelID) || !records[0].Proxied {
		t.Fatalf("the adopted record must stay with its old comment: %+v", records)
	}
	if routes, err := f.store.IngressRoutes(context.Background(), "api"); err != nil || len(routes) != 0 {
		t.Fatalf("Kedgr's rows must go: %+v %v", routes, err)
	}
}

func TestReleasingARecordWithoutAnOldCommentClearsKedgrsMark(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	recordID := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "api.example.com", Content: cloudflare.TunnelTarget(tunnelID), Proxied: true})
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	removeAppRoutes(t, f, "api")
	records := f.cf.Records(f.zone)
	if len(records) != 1 || records[0].ID != recordID || records[0].Comment != "" {
		t.Fatalf("the record had no comment and must have none again: %+v", records)
	}
}

func TestRemovalLeavesARecordThatLostKedgrsMark(t *testing.T) {
	f, _, recordID := adoptedFixture(t)
	// Someone edited the record since: it is no longer marked, so Kedgr must not touch it.
	zone := f.zone
	rec := f.cf.Records(zone)[0]
	rec.Comment = "edited by hand"
	if _, err := f.api.UpdateDNSRecord(context.Background(), zone, recordID, rec); err != nil {
		t.Fatal(err)
	}
	removeAppRoutes(t, f, "api")
	records := f.cf.Records(zone)
	if len(records) != 1 || records[0].Comment != "edited by hand" {
		t.Fatalf("records %+v", records)
	}
}

func TestMergeRoutesReleasesAnAdoptedRuleInsteadOfRemovingIt(t *testing.T) {
	adopted := map[string]state.IngressRoute{"api.example.com": {Hostname: "api.example.com", App: "api", Role: "web", Service: apiTarget, RouteCreated: false}}
	created := map[string]state.IngressRoute{"api.example.com": {Hostname: "api.example.com", App: "api", Role: "web", Service: apiTarget, RouteCreated: true}}
	cfg := rulesOf(rule("api.example.com", apiTarget), rule("other.example.com", "http://other:80"), rule("", "http_status:404"))
	removable := map[string]bool{"api.example.com": true}

	out, changes, conflicts := mergeRoutes(cfg, nil, adopted, removable, false)
	if len(conflicts) != 0 || len(changes) != 1 || changes[0].Route != "release" {
		t.Fatalf("adopted: %+v %v", changes, conflicts)
	}
	if got := describeRules(out); !reflect.DeepEqual(got, []string{"api.example.com||" + apiTarget, "other.example.com||http://other:80", "||http_status:404"}) {
		t.Fatalf("an adopted rule stays where it is: %v", got)
	}

	out, changes, conflicts = mergeRoutes(cfg, nil, created, removable, false)
	if len(conflicts) != 0 || len(changes) != 1 || changes[0].Route != "remove" {
		t.Fatalf("created: %+v %v", changes, conflicts)
	}
	if got := describeRules(out); !reflect.DeepEqual(got, []string{"other.example.com||http://other:80", "||http_status:404"}) {
		t.Fatalf("a created rule goes: %v", got)
	}
}

func TestIngressApplyKeepsRoutesOfADeployedAppMissingFromTheManifest(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	// The manifest drops api while its services keep running.
	dropped := withIngress(t, `"apps":{"web":{"kind":"image","image":"ghcr.io/acme/web","roles":{"web":`+webRole()+`}}}`)
	plan, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: dropped, DryRun: true}})
	if err != nil {
		t.Fatal(err)
	}
	want := "app api is deployed but not in the manifest; run kedgr remove api"
	if plan.Ingress == nil || !reflect.DeepEqual(plan.Ingress.Notes, []string{want}) {
		t.Fatalf("the dry run must say why the routes stay: %+v", plan.Ingress)
	}
	for _, ch := range plan.Ingress.Changes {
		if ch.Route == "remove" || ch.DNS == "remove" {
			t.Fatalf("the dry run would remove a deployed app's route: %+v", ch)
		}
	}
	if len(plan.Blockers) != 0 {
		t.Fatalf("the note is not a failure: %v", plan.Blockers)
	}
	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-dropped", Kind: "ingress", Manifest: dropped}}); op.State != "succeeded" {
		t.Fatalf("apply %s: %s", op.State, op.Err)
	}
	if got := describeRules(f.tunnelConfig(tunnelID)); !reflect.DeepEqual(got, []string{"api.example.com||" + apiTarget, "||http_status:404"}) {
		t.Fatalf("the route of a deployed app must stay: %v", got)
	}
	if records := f.cf.Records(f.zone); len(records) != 1 {
		t.Fatalf("the record must stay: %+v", records)
	}
	if routes, err := f.store.IngressRoutes(context.Background(), "api"); err != nil || len(routes) != 1 {
		t.Fatalf("routes %+v %v", routes, err)
	}
	events, err := f.store.EventsAfter(context.Background(), lastOperationID(t, f), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		found = found || strings.Contains(string(ev.Data), want)
	}
	if !found {
		t.Fatalf("the real run must record the note too: %+v", events)
	}
}

func TestIngressApplyStillRemovesRoutesOfAnAppWithNoRelease(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	tunnelID := f.tunnel().ID
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	// api has no applied release any more, as after kedgr remove, though a row is left over.
	ctx := context.Background()
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "forget", ActorID: "admin", Kind: "remove", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.ForgetApp(ctx, op.ID, "api"); err != nil {
		t.Fatal(err)
	}
	if err = f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	dropped := withIngress(t, `"apps":{"web":{"kind":"image","image":"ghcr.io/acme/web","roles":{"web":`+webRole()+`}}}`)
	if applied := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-dropped", Kind: "ingress", Manifest: dropped}}); applied.State != "succeeded" {
		t.Fatalf("apply %s: %s", applied.State, applied.Err)
	}
	if got := describeRules(f.tunnelConfig(tunnelID)); !reflect.DeepEqual(got, []string{"||http_status:404"}) {
		t.Fatalf("rules %v", got)
	}
}

// failedPublish deploys api with m while every Cloudflare request of method to a zone fails, then lifts the fault.
func (f *ingressFixture) failedPublish(requestID, method string, m manifest.Manifest) {
	f.t.Helper()
	f.cf.FailRequests(method, "/zones/", http.StatusInternalServerError)
	if op := f.deploy(requestID, "api", apiFirst, m); op.State != "failed" || op.Err != errIngressPublish.Text() {
		f.t.Fatalf("deploy with failing DNS writes %s: %s", op.State, op.Err)
	}
	f.cf.ClearFailures()
}

func TestARuleWhoseRecordFailedStaysKedgrsToRemove(t *testing.T) {
	for _, tc := range []struct {
		name  string
		retry bool
	}{{"after a retry", true}, {"without a retry", false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			m := ingressManifest(t, "")
			f.applyIngress("apply", m)
			tunnelID := f.tunnel().ID
			f.failedPublish("dns-down", http.MethodPost, m)
			if got := describeRules(f.tunnelConfig(tunnelID)); !reflect.DeepEqual(got, []string{"api.example.com||" + apiTarget, "||http_status:404"}) {
				t.Fatalf("rules after the failed record %v", got)
			}
			if tc.retry {
				if op := f.deploy("retry", "api", apiFirst, m); op.State != "succeeded" {
					t.Fatalf("retry %s: %s", op.State, op.Err)
				}
				if records := f.cf.Records(f.zone); len(records) != 1 || records[0].Comment != cloudflare.RecordComment(ingressID) {
					t.Fatalf("the retry must create the record: %+v", records)
				}
			} else if st, err := f.ctrl.IngressStatus(context.Background()); err != nil || len(st.Routes) != 1 || st.Routes[0].DNS != "missing" {
				t.Fatalf("status must show the route without its record: %+v %v", st.Routes, err)
			}
			if op := f.deploy("drop", "api", apiSecond, withIngress(t, apiApps(webRole(), ""))); op.State != "succeeded" {
				t.Fatalf("drop %s: %s", op.State, op.Err)
			}
			if got := describeRules(f.tunnelConfig(tunnelID)); !reflect.DeepEqual(got, []string{"||http_status:404"}) {
				t.Fatalf("Kedgr's rule survived the removal of its hostname: %v", got)
			}
			if records, routes := f.cf.Records(f.zone), f.routes(""); len(records) != 0 || len(routes) != 0 {
				t.Fatalf("records %+v, routes %+v", records, routes)
			}
		})
	}
}

func TestAComposeRuleWhoseRecordFailedStaysKedgrsToRemove(t *testing.T) {
	for _, tc := range []struct {
		name  string
		retry bool
	}{{"after a retry", true}, {"without a retry", false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := newComposePublish(t, false, webHostname)
			p.seedIngress(true)
			p.cf.FailRequests(http.MethodPost, "/zones/", http.StatusInternalServerError)
			if op := p.deploy("dns-down"); op.State != "failed" || op.Err != errIngressPublish.Text() {
				t.Fatalf("deploy with failing DNS writes %s: %s", op.State, op.Err)
			}
			p.cf.ClearFailures()
			p.published(publishHost + "|http://" + defaultWeb + ":80")
			if tc.retry {
				if op := p.deploy("retry"); op.State != "succeeded" {
					t.Fatalf("retry %s: %s", op.State, op.Err)
				}
				p.managedRecord(publishHost)
			}
			p.withHosts()
			if op := p.deploy("drop"); op.State != "succeeded" {
				t.Fatalf("drop %s: %s", op.State, op.Err)
			}
			p.published()
			if records, routes := p.cf.Records(p.zone), p.routes(""); len(records) != 0 || len(routes) != 0 {
				t.Fatalf("records %+v, routes %+v", records, routes)
			}
		})
	}
}

func TestAnAdoptedRecordIsReleasedAfterALaterRecordFailed(t *testing.T) {
	f := newIngressFixture(t)
	m := withIngress(t, apiApps(webRole("api.example.com", "b.example.com"), ""))
	f.applyIngress("apply", m)
	recordID := f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: "api.example.com", Content: cloudflare.TunnelTarget(f.tunnel().ID), Proxied: true, Comment: teamComment})
	// api.example.com is adopted with a PUT, then the POST for b.example.com fails.
	f.failedPublish("dns-down", http.MethodPost, m)
	if records := f.cf.Records(f.zone); len(records) != 1 || records[0].Comment != cloudflare.RecordComment(ingressID) {
		t.Fatalf("the first record must be adopted before the second fails: %+v", records)
	}
	if op := f.deploy("retry", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("retry %s: %s", op.State, op.Err)
	}
	removeAppRoutes(t, f, "api")
	if records := f.cf.Records(f.zone); len(records) != 1 || records[0].ID != recordID || records[0].Comment != teamComment {
		t.Fatalf("the adopted record must stay with its old comment: %+v", records)
	}
}

func TestAChangedRuleKeepsItsAdoptedRecordWhenAnotherRecordFails(t *testing.T) {
	f, _, recordID := adoptedFixture(t)
	// The port moves api.example.com's rule. The record of a.example.com, which comes first, then fails.
	role := strings.Replace(webRole("a.example.com", "api.example.com"), "8080", "8081", 1)
	m := withIngress(t, apiApps(role, ""))
	f.failedPublish("dns-down", http.MethodPost, m)
	if op := f.deploy("retry", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("retry %s: %s", op.State, op.Err)
	}
	removeAppRoutes(t, f, "api")
	if records := f.cf.Records(f.zone); len(records) != 1 || records[0].ID != recordID || records[0].Comment != teamComment {
		t.Fatalf("the adopted record must stay with its old comment: %+v", records)
	}
}

func TestAFailedTunnelConfigurationWriteStoresNoRoute(t *testing.T) {
	f, _, _ := adoptedFixture(t)
	before := f.routes("")
	f.cf.FailRequests(http.MethodPut, "/accounts/", http.StatusInternalServerError)
	role := strings.Replace(webRole("a.example.com", "api.example.com"), "8080", "8081", 1)
	if op := f.deploy("config-down", "api", apiFirst, withIngress(t, apiApps(role, ""))); op.State != "failed" || op.Err != errIngressPublish.Text() {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	if after := f.routes(""); !reflect.DeepEqual(after, before) {
		t.Fatalf("routes %+v, want them as they were: %+v", after, before)
	}
}

func TestATakenOverRuleNamesItsNewAppWhenItsRecordFails(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	// The record was edited to point elsewhere, so the takeover has to write it.
	record := f.cf.Records(f.zone)[0]
	record.Content = "elsewhere.example.net"
	if _, err := f.api.UpdateDNSRecord(context.Background(), f.zone, record.ID, record); err != nil {
		t.Fatal(err)
	}
	both := withIngress(t, `"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":`+webRole()+`}},"admin":{"kind":"image","image":"ghcr.io/acme/admin","roles":{"web":`+webRole("api.example.com")+`}}}`)
	f.cf.FailRequests(http.MethodPut, "/zones/", http.StatusInternalServerError)
	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "takeover", App: "admin", Version: apiFirst, Manifest: both, ReplaceExisting: true}}); op.State != "failed" || op.Err != errIngressPublish.Text() {
		t.Fatalf("takeover %s: %s", op.State, op.Err)
	}
	f.cf.ClearFailures()
	want := state.IngressRoute{Hostname: "api.example.com", App: "admin", Role: "web", Service: "http://demo-test-admin-web:8080", ZoneID: f.zone, DNSRecordID: record.ID, RouteCreated: true, DNSCreated: true}
	if routes := f.routes(""); !reflect.DeepEqual(routes, []state.IngressRoute{want}) {
		t.Fatalf("routes %+v, want %+v", routes, want)
	}
	// The next run needs no takeover: the rule is the app's own and only the record is left to write.
	plan, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{App: "admin", Version: apiFirst, Manifest: both, DryRun: true}})
	if err != nil || plan.Ingress == nil || len(plan.Blockers) != 0 {
		t.Fatalf("plan %+v %v", plan, err)
	}
	if ch := plan.Ingress.Changes; len(ch) != 1 || ch[0].App != "admin" || ch[0].Route != "keep" || ch[0].DNS != "change" {
		t.Fatalf("changes %+v", ch)
	}
}

// lastOperationID is the newest operation of the environment, found through the audit log.
func lastOperationID(t *testing.T, f *ingressFixture) string {
	t.Helper()
	audit, err := f.store.AuditLog(context.Background(), 1)
	if err != nil || len(audit) != 1 {
		t.Fatalf("audit %v %v", audit, err)
	}
	return audit[0].OperationID
}
