package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// accessApprovalRig is a protected environment whose ingress is applied and whose Cloudflare account holds this
// environment's family policy {a, b}, used by the Kedgr applications of api.example.com and web.example.com. Its proxy can
// list Access objects in reverse order, as another page order of the real API would.
type accessApprovalRig struct {
	*approvalFixture
	fake    *cftest.Fake
	cf      *cloudflare.Client
	reverse atomic.Bool
	idp     string
	family  cloudflare.AccessPolicy
	seeds   int
}

var accessApprovalScope = scope.ID{Project: "demo", Environment: "lab"}

// accessApprovalManifest is api and web, each publishing its hostnames under the family policy with emails.
func accessApprovalManifest(t *testing.T, emails string, apiHosts ...string) manifest.Manifest {
	t.Helper()
	input := `{"project":"demo","network":"overlay","ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:` + strings.Repeat("c", 64) +
		`","access":{"login":["onetimepin"],"policies":{"family":{"emails":[` + emails + `]}}}}},"apps":{` +
		`"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"port":8080,"hostnames":["` + strings.Join(apiHosts, `","`) + `"],"access":"family"}}},` +
		`"web":{"kind":"image","image":"ghcr.io/acme/web","roles":{"web":{"port":8080,"hostnames":["web.example.com"],"access":"family"}}}}}`
	m, err := manifest.DecodeJSON([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return *m
}

func newAccessApprovalRig(t *testing.T) *accessApprovalRig {
	t.Helper()
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	f.ctrl.StateDir = f.dir
	// An approved run fails at its first Docker call: what it would do in Cloudflare is not what these tests check.
	f.ctrl.Engine, f.ctrl.Hosts = gateEngine{}, hostOf(gateEngine{})
	t.Cleanup(func() { drainApprovalController(t, f.ctrl) })
	ctx := context.Background()
	if err := f.s.PutSecret(ctx, state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(ingressTestCFToken)); err != nil {
		t.Fatal(err)
	}
	r := &accessApprovalRig{approvalFixture: f, fake: cftest.New(ingressTestCFToken, "acct")}
	r.fake.AddZone("example.com")
	handler := r.fake.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		list := strings.HasSuffix(req.URL.Path, "/access/apps") || strings.HasSuffix(req.URL.Path, "/access/policies") || strings.HasSuffix(req.URL.Path, "/access/identity_providers")
		if req.Method != http.MethodGet || !list || !r.reverse.Load() {
			handler.ServeHTTP(w, req)
			return
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var body map[string]json.RawMessage
		var items []json.RawMessage
		if json.Unmarshal(rec.Body.Bytes(), &body) != nil || json.Unmarshal(body["result"], &items) != nil {
			t.Errorf("unexpected list answer %s", rec.Body.String())
			return
		}
		slices.Reverse(items)
		body["result"], _ = json.Marshal(items) //nolint:errcheck // Raw JSON values always marshal.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.Code)
		_ = json.NewEncoder(w).Encode(body) //nolint:errcheck // The client sees a cut answer as a failure.
	}))
	t.Cleanup(srv.Close)
	f.ctrl.CloudflareURL = srv.URL + "/client/v4"
	r.cf = &cloudflare.Client{BaseURL: srv.URL + "/client/v4", Token: ingressTestCFToken}

	op := r.admitSeed()
	if err := f.s.SetIngress(ctx, op.ID, state.IngressState{AccountID: "acct", APITokenSecret: "CF_TOKEN", TunnelID: r.fake.AddTunnel("demo-lab", true), TunnelName: "demo-lab", DNS: true, AccessSession: "168h"}); err != nil {
		t.Fatal(err)
	}
	idp, err := r.cf.CreateOneTimePIN(ctx, "acct")
	if err != nil {
		t.Fatal(err)
	}
	r.idp = idp.ID
	if r.family, err = r.cf.CreateAccessPolicy(ctx, "acct", cloudflare.AccessPolicySpec{Name: cloudflare.AccessName(accessApprovalScope, "policy", "family"), Decision: "allow",
		Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}, {Email: &cloudflare.AccessEmail{Email: "b@example.com"}}}}); err != nil {
		t.Fatal(err)
	}
	if err = f.s.SetAccessPolicy(ctx, op.ID, state.AccessPolicy{AccountID: "acct", Name: "family", PolicyID: r.family.ID, Created: true}); err != nil {
		t.Fatal(err)
	}
	for app, host := range map[string]string{"api": "api.example.com", "web": "web.example.com"} {
		a := r.app(cloudflare.AccessName(accessApprovalScope, "app", host), host, "168h", r.family.ID)
		if err = f.s.SetAccessApplication(ctx, op.ID, state.AccessApplication{Hostname: host, App: app, Role: "web", AccountID: "acct", AppID: a.ID, Policy: "family", PolicyID: r.family.ID,
			Audience: a.AUD, TeamName: "fixture", Session: "168h", Created: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	recordAppRelease(t, f.s, "seed", manifest.ConnectorAppName, `{"project":"demo","network":"overlay","apps":{"ingress":{"kind":"image","image":"cloudflare/cloudflared","roles":{"connector":{}}}}}`)
	for _, app := range []string{"api", "web"} {
		recordAppRelease(t, f.s, "seed", app, `{"project":"demo","network":"overlay","apps":{"`+app+`":{"kind":"image","image":"ghcr.io/acme/`+app+`","roles":{"web":{"port":8080}}}}}`)
	}
	return r
}

// admitSeed admits an operation that holds the lock for seeding state, as an earlier ingress apply would have.
func (r *accessApprovalRig) admitSeed() state.Operation {
	r.t.Helper()
	r.seeds++
	op, _, err := r.s.Admit(context.Background(), state.Admission{RequestID: "seed-access-" + strings.Repeat("x", r.seeds), ActorID: "human", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: []byte(`{}`)})
	if err != nil {
		r.t.Fatal(err)
	}
	return op
}

// app creates an application for host with the one-time PIN login, the session and the policy, named name.
func (r *accessApprovalRig) app(name, host, session, policy string) cloudflare.AccessApp {
	r.t.Helper()
	a, err := r.cf.CreateAccessApp(context.Background(), "acct", cloudflare.AccessAppSpec{Name: name, Type: "self_hosted",
		Destinations: []cloudflare.AccessDestination{{Type: "public", URI: host}}, AllowedIDPs: []string{r.idp}, AutoRedirectToIdentity: true,
		SessionDuration: session, Policies: []cloudflare.AccessPolicyLink{{ID: policy, Precedence: 1}}})
	if err != nil {
		r.t.Fatal(err)
	}
	return a
}

func TestAccessApprovalIsStableAndDetectsChanges(t *testing.T) {
	narrowed := `"a@example.com"`
	deployBody := func(t *testing.T, replace bool, hosts ...string) string {
		b, err := json.Marshal(api.DeployRequest{App: "api", Version: apDigest, Manifest: accessApprovalManifest(t, narrowed, hosts...), RequestID: "access-deploy", ReplaceExisting: replace})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// swapBody deploys api with family {a, c}: the same size as the live {a, b}.
	swapBody := func(t *testing.T) string {
		b, err := json.Marshal(api.DeployRequest{App: "api", Version: apDigest, Manifest: accessApprovalManifest(t, `"a@example.com","c@example.com"`, "api.example.com"), RequestID: "access-swap"})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// widenBody deploys api with family {a, b, c}: a pure widening of the live {a, b}, which revokes no one.
	widenBody := func(t *testing.T) string {
		b, err := json.Marshal(api.DeployRequest{App: "api", Version: apDigest, Manifest: accessApprovalManifest(t, `"a@example.com","b@example.com","c@example.com"`, "api.example.com"), RequestID: "access-widen"})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// putFamily writes the live family policy as the raw JSON body, so its selectors keep the key order given.
	putFamily := func(t *testing.T, r *accessApprovalRig, body string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, r.cf.BaseURL+"/accounts/acct/access/policies/"+r.family.ID, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+ingressTestCFToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close() //nolint:errcheck,gosec // The status says whether the write took.
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("policy write %d", resp.StatusCode)
		}
	}
	// nested is the family policy with a require selector and an include Kedgr does not model, whose nested keys come in
	// the order first, then second.
	nested := func(first, second string) string {
		return `{"name":"` + cloudflare.AccessName(accessApprovalScope, "policy", "family") + `","decision":"allow","include":[{"email":{"email":"a@example.com"}},{"email":{"email":"b@example.com"}},` +
			`{"saml":{` + first + `,` + second + `}}],"require":[{"auth_context":{` + first + `,` + second + `}}]}`
	}
	// setLive replaces the live family members.
	setLive := func(t *testing.T, r *accessApprovalRig, emails ...string) {
		var include []cloudflare.AccessRule
		for _, e := range emails {
			include = append(include, cloudflare.AccessRule{Email: &cloudflare.AccessEmail{Email: e}})
		}
		if _, err := r.cf.UpdateAccessPolicy(t.Context(), "acct", r.family.ID, cloudflare.AccessPolicySpec{Name: r.family.Name, Decision: "allow", Include: include}); err != nil {
			t.Fatal(err)
		}
	}
	// replaceApp deletes the live application of host and creates another like it, with a new ID.
	replaceApp := func(t *testing.T, r *accessApprovalRig, host string) {
		apps, err := r.cf.AccessApps(t.Context(), "acct")
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range apps {
			if len(a.Destinations) != 1 || a.Destinations[0].URI != host {
				continue
			}
			if err = r.cf.DeleteAccessApp(t.Context(), "acct", a.ID); err != nil {
				t.Fatal(err)
			}
			if b := r.app(a.Name, host, a.SessionDuration, a.Policies[0].ID); b.ID == a.ID {
				t.Fatalf("the replacement kept ID %s", a.ID)
			}
			return
		}
		t.Fatalf("no application for %s", host)
	}
	// manualApp protects host by hand, with a policy of its own and a 24h session.
	manualApp := func(t *testing.T, r *accessApprovalRig, host string) {
		manual, err := r.cf.CreateAccessPolicy(t.Context(), "acct", cloudflare.AccessPolicySpec{Name: "manual", Decision: "allow", Include: r.family.Include[1:]})
		if err != nil {
			t.Fatal(err)
		}
		r.app("manual", host, "24h", manual.ID)
	}
	applyBody := func(t *testing.T) string {
		b, err := json.Marshal(api.DeployRequest{Manifest: accessApprovalManifest(t, narrowed, "api.example.com"), RequestID: "access-apply"})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// owe records a's revocation, instead of any other, as one an earlier run still owed.
	owe := func(t *testing.T, r *accessApprovalRig, a cloudflare.AccessApp) {
		op := r.admitSeed()
		old, err := r.s.AccessRevocations(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range old {
			if err = r.s.CompleteAccessRevocation(t.Context(), op.ID, row); err != nil {
				t.Fatal(err)
			}
		}
		if err = r.s.RequireAccessRevocations(t.Context(), op.ID, []state.AccessRevocation{{AccountID: "acct", AppID: a.ID}}); err != nil {
			t.Fatal(err)
		}
		if err = r.s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
	}
	// below is another application of the environment under other.example.com.
	below := func(r *accessApprovalRig, path string) cloudflare.AccessApp {
		return r.app(cloudflare.AccessName(accessApprovalScope, "app", "other.example.com"), "other.example.com"+path, "168h", r.family.ID)
	}
	var second cloudflare.AccessApp
	const relogin = ": users will log in again after the access policy changes"
	for _, tc := range []struct {
		name, path, token string
		body              func(t *testing.T) string
		// planned checks the held plan's ingress decision.
		planned func(t *testing.T, ip api.IngressPlan)
		change  func(t *testing.T, r *accessApprovalRig)
		want    int
		// setup changes Cloudflare before the request is held.
		setup func(t *testing.T, r *accessApprovalRig)
	}{
		{"deploy unchanged", "/deploys", apAgentDeploy, func(t *testing.T) string { return deployBody(t, false, "api.example.com") }, func(t *testing.T, ip api.IngressPlan) {
			if len(ip.Changes) != 1 || ip.Changes[0].Access != "api.example.com stays protected by access policy family (session 168h)" ||
				!slices.Equal(ip.Notes, []string{"access policy family changes for every hostname that uses it", "api.example.com" + relogin, "web.example.com" + relogin}) {
				t.Errorf("held decision %+v", ip)
			}
		}, func(*testing.T, *accessApprovalRig) {}, http.StatusAccepted, nil},
		{"apply unchanged", "/ingress/apply", apAgentAdmin, applyBody, func(t *testing.T, ip api.IngressPlan) {
			if len(ip.Changes) != 2 || !slices.Contains(ip.Notes, "web.example.com"+relogin) {
				t.Errorf("held decision %+v", ip)
			}
		}, func(*testing.T, *accessApprovalRig) {}, http.StatusAccepted, nil},
		{"membership changed", "/deploys", apAgentDeploy, func(t *testing.T) string { return deployBody(t, false, "api.example.com") }, nil, func(t *testing.T, r *accessApprovalRig) {
			// The policy already has the narrowed members: nothing is updated and no one logs in again.
			if _, err := r.cf.UpdateAccessPolicy(t.Context(), "acct", r.family.ID, cloudflare.AccessPolicySpec{Name: r.family.Name, Decision: "allow", Include: r.family.Include[:1]}); err != nil {
				t.Fatal(err)
			}
		}, http.StatusConflict, nil},
		{"protection changed", "/ingress/apply", apAgentAdmin, applyBody, nil, func(t *testing.T, r *accessApprovalRig) {
			// An earlier run recorded api.example.com under another policy.
			apps, err := r.s.AccessApplications(t.Context(), "api")
			if err != nil || len(apps) != 1 {
				t.Fatalf("api rows %+v: %v", apps, err)
			}
			row := apps[0]
			row.Policy = "ops"
			op := r.admitSeed()
			if err = r.s.SetAccessApplication(t.Context(), op.ID, row); err != nil {
				t.Fatal(err)
			}
			if err = r.s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}
		}, http.StatusConflict, nil},
		{"takeover appears", "/deploys", apAgentAdmin, func(t *testing.T) string { return deployBody(t, true, "api.example.com", "new.example.com") }, func(t *testing.T, ip api.IngressPlan) {
			if len(ip.Changes) != 2 || ip.Changes[1].Access != "new.example.com becomes protected by access policy family (session 168h); Kedgr creates its Access application" {
				t.Errorf("held decision %+v", ip)
			}
		}, func(t *testing.T, r *accessApprovalRig) {
			// Someone protects the new hostname by hand, with a policy of their own.
			manual, err := r.cf.CreateAccessPolicy(t.Context(), "acct", cloudflare.AccessPolicySpec{Name: "manual", Decision: "allow", Include: r.family.Include[1:]})
			if err != nil {
				t.Fatal(err)
			}
			r.app("manual", "new.example.com", "24h", manual.ID)
		}, http.StatusConflict, nil},
		{"revocation targets changed", "/deploys", apAgentDeploy, func(t *testing.T) string { return deployBody(t, false, "api.example.com") }, nil, func(t *testing.T, r *accessApprovalRig) {
			r.app(cloudflare.AccessName(accessApprovalScope, "app", "other.example.com"), "other.example.com", "168h", r.family.ID)
		}, http.StatusConflict, nil},
		// Another application attaches to the policy the request widens: the widening now grants access to one more hostname.
		{name: "widening reaches another application", path: "/deploys", token: apAgentDeploy, body: widenBody, change: func(t *testing.T, r *accessApprovalRig) {
			r.app(cloudflare.AccessName(accessApprovalScope, "app", "other.example.com"), "other.example.com", "168h", r.family.ID)
		}, want: http.StatusConflict},
		// Cloudflare returns the same selectors with their nested keys in another order: the authorization is the same.
		{name: "reordered selector keys", path: "/deploys", token: apAgentDeploy, body: swapBody, setup: func(t *testing.T, r *accessApprovalRig) {
			putFamily(t, r, nested(`"attribute_name":"group"`, `"attribute_value":"ops"`))
		}, change: func(t *testing.T, r *accessApprovalRig) {
			putFamily(t, r, nested(`"attribute_value":"ops"`, `"attribute_name":"group"`))
		}, want: http.StatusAccepted},
		// The live members change to others of the same number: the decisions and notes read the same, but b loses
		// access before and d after the swap, so the plan the person approved is not the one that would run.
		{name: "equal-size member swap", path: "/deploys", token: apAgentDeploy, body: swapBody, change: func(t *testing.T, r *accessApprovalRig) {
			setLive(t, r, "a@example.com", "d@example.com")
		}, want: http.StatusConflict},
		{name: "reordered live members", path: "/deploys", token: apAgentDeploy, body: swapBody, change: func(t *testing.T, r *accessApprovalRig) {
			setLive(t, r, "b@example.com", "a@example.com")
		}, want: http.StatusAccepted},
		// The differing application under the new hostname is replaced by another: the takeover would update an
		// application the person never saw.
		{name: "takeover target replaced", path: "/deploys", token: apAgentAdmin, body: func(t *testing.T) string { return deployBody(t, true, "api.example.com", "new.example.com") },
			planned: func(t *testing.T, ip api.IngressPlan) {
				if len(ip.Changes) != 2 || !strings.HasPrefix(ip.Changes[1].Access, "new.example.com: Kedgr will take over the existing Access application") {
					t.Errorf("held decision %+v", ip)
				}
			}, change: func(t *testing.T, r *accessApprovalRig) { replaceApp(t, r, "new.example.com") }, want: http.StatusConflict,
			setup: func(t *testing.T, r *accessApprovalRig) { manualApp(t, r, "new.example.com") }},
		// The revocation owed to one application is settled, and one is owed to another under the same hostname: the preview
		// reads the same.
		{name: "owed revocation moved", path: "/deploys", token: apAgentDeploy, body: widenBody, planned: func(t *testing.T, ip api.IngressPlan) {
			if !slices.Contains(ip.Notes, "other.example.com: users will log in again; an earlier run did not finish revoking their sessions") {
				t.Errorf("held decision %+v", ip)
			}
		}, setup: func(t *testing.T, r *accessApprovalRig) {
			first := below(r, "/a")
			second = below(r, "/b")
			owe(t, r, first)
		}, change: func(t *testing.T, r *accessApprovalRig) { owe(t, r, second) }, want: http.StatusConflict},
		// web's application is replaced under the same hostname: the narrowing would revoke another application.
		{name: "revocation target replaced", path: "/deploys", token: apAgentDeploy, body: func(t *testing.T) string { return deployBody(t, false, "api.example.com") },
			change: func(t *testing.T, r *accessApprovalRig) { replaceApp(t, r, "web.example.com") }, want: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newAccessApprovalRig(t)
			if tc.setup != nil {
				tc.setup(t, r)
			}
			body := tc.body(t)
			dryBody := strings.Replace(body, `{"app"`, `{"dry_run":true,"app"`, 1)
			if !strings.HasPrefix(body, `{"app"`) {
				dryBody = `{"dry_run":true,` + strings.TrimPrefix(body, "{")
			}
			writes := len(r.fake.Snapshot().Writes)
			dry := r.call(http.MethodPost, tc.path, apAdminToken, dryBody)
			h := r.hold(http.MethodPost, tc.path, tc.token, body)
			if dry.Code != http.StatusOK || !sameJSON(t, h.Plan, dry.Body.Bytes()) {
				t.Fatalf("held plan differs from the dry run: %d\n%s\n%s", dry.Code, h.Plan, dry.Body.String())
			}
			var plan api.DeployPlan
			if err := json.Unmarshal(h.Plan, &plan); err != nil || plan.Ingress == nil {
				t.Fatalf("held plan without ingress: %s", h.Plan)
			}
			if tc.planned != nil {
				tc.planned(t, *plan.Ingress)
			}
			// Cloudflare lists the same objects in another order: the plan cannot depend on it.
			r.reverse.Store(true)
			again := r.call(http.MethodPost, tc.path, apAdminToken, dryBody)
			if !bytes.Equal(again.Body.Bytes(), dry.Body.Bytes()) {
				t.Fatalf("reversed inventories changed the plan:\n%s\n%s", dry.Body.String(), again.Body.String())
			}
			r.noOperation()
			if got := len(r.fake.Snapshot().Writes); got != writes {
				t.Fatalf("planning wrote to Cloudflare: %+v", r.fake.Snapshot().Writes[writes:])
			}
			tc.change(t, r)
			w := r.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, "")
			if w.Code != tc.want {
				t.Fatalf("approval %d %s, want %d", w.Code, w.Body.String(), tc.want)
			}
			if tc.want == http.StatusConflict && r.status(h.ID) != "failed" {
				t.Fatalf("approval status %s, want failed", r.status(h.ID))
			}
			if tc.want == http.StatusAccepted {
				// The approved request runs once, under its own request ID.
				var req api.DeployRequest
				if err := json.Unmarshal([]byte(body), &req); err != nil {
					t.Fatal(err)
				}
				if _, err := r.s.OperationForRequest(t.Context(), req.RequestID); err != nil {
					t.Fatalf("no operation for the approved request: %v", err)
				}
				if again := r.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, ""); again.Code == http.StatusAccepted {
					t.Fatalf("a second approval ran again: %s", again.Body.String())
				}
			}
		})
	}
}
