package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/state"
)

// accessReads counts the fake's refused Access requests after a fault on every Access read: a check that makes none
// leaves none.
func accessReads(f *ingressFixture) int {
	n := 0
	for _, w := range f.cf.Snapshot().Writes {
		if w.Kind == "injected_failure" && strings.Contains(w.Path, "/access/") {
			n++
		}
	}
	return n
}

func failAccessReads(f *ingressFixture) {
	f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/", http.StatusInternalServerError)
}

func TestIngressStatusAccessSessions(t *testing.T) {
	family := `{"family":{"emails":["a@example.com"]}}`
	cases := []struct {
		name, session, global string
		unavailable           bool
		want                  api.IngressStatus // only the Access fields
	}{
		{name: "global shorter", global: "24h", want: api.IngressStatus{AccessSession: "168h", GlobalSession: "24h", GlobalSessionShorter: true}},
		{name: "equal", session: "24h", global: "24h", want: api.IngressStatus{AccessSession: "24h", GlobalSession: "24h"}},
		{name: "global longer", session: "1h", global: "24h", want: api.IngressStatus{AccessSession: "1h", GlobalSession: "24h"}},
		{name: "compound global shorter", session: "2h", global: "1h30m", want: api.IngressStatus{AccessSession: "2h", GlobalSession: "1h30m", GlobalSessionShorter: true}},
		{name: "immediate", session: "0s", global: "24h", want: api.IngressStatus{AccessSession: "0s", GlobalSession: "24h"}},
		{name: "unavailable", global: "24h", unavailable: true, want: api.IngressStatus{AccessSession: "168h", GlobalSession: "unavailable"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api", "pub")
			f.applyIngress("apply", protectedManifest(t, accessDecl(family, tc.session), imageApp("api", "family", "api.example.com"), imageApp("pub", "", "pub.example.com")))
			f.cf.SetOrganization("fixture.cloudflareaccess.com", tc.global)
			if tc.unavailable {
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/organizations", http.StatusInternalServerError)
			}
			status, err := f.ctrl.IngressStatus(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			got := api.IngressStatus{AccessSession: status.AccessSession, GlobalSession: status.GlobalSession, GlobalSessionShorter: status.GlobalSessionShorter}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("sessions %+v, want %+v", got, tc.want)
			}
			session := tc.want.AccessSession
			want := []api.RouteStatus{
				{Hostname: "api.example.com", App: "api", Role: "web", Target: "http://demo-test-api-web:8080", DNS: "managed", Access: "family", AccessSession: session},
				{Hostname: "pub.example.com", App: "pub", Role: "web", Target: "http://demo-test-pub-web:8080", DNS: "managed"},
			}
			if !reflect.DeepEqual(status.Routes, want) {
				t.Errorf("routes %+v, want %+v", status.Routes, want)
			}
		})
	}
	t.Run("public only", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "pub")
		f.applyIngress("apply", protectedManifest(t, accessDecl(family, ""), imageApp("pub", "", "pub.example.com")))
		failAccessReads(f)
		status, err := f.ctrl.IngressStatus(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "session") || strings.Contains(string(raw), `"access"`) {
			t.Errorf("public-only status names Access: %s", raw)
		}
		if n := accessReads(f); n != 0 {
			t.Errorf("public-only status made %d Access requests", n)
		}
	})
}

// TestAccessHealthKeepsConfirmedProblems leaves members out of Cloudflare's answers for two protected hostnames that also
// have confirmed problems. Every confirmed problem is reported, by hostname, and nothing the missing members would only
// suggest; the error says the check could not finish.
func TestAccessHealthKeepsConfirmedProblems(t *testing.T) {
	const apiHost, webHost = "api.example.com", "web.example.com"
	type members = map[string]json.RawMessage
	drop := func(member string) func(members) { return func(result members) { delete(result, member) } }
	for _, tc := range []struct {
		name          string
		api, web      func(members) // change the result of the application's detail
		policy        func(members)
		config        func(members)
		gone          []string // hostnames whose application is deleted
		policyDeleted bool
		want          []AccessHealth
		wantErr       error
	}{
		{name: "complete answers"},
		{name: "no policies and another destination", api: func(result members) {
			delete(result, "policies")
			result["destinations"] = json.RawMessage(`[{"type":"public","uri":"other.example.com"}]`)
		}, want: []AccessHealth{{apiHost, accessProblemDestination}}, wantErr: errAccessHealthCF},
		{name: "no destinations and another type", api: func(result members) {
			delete(result, "destinations")
			result["type"] = json.RawMessage(`"saas"`)
		}, want: []AccessHealth{{apiHost, accessProblemDestination}}, wantErr: errAccessHealthCF},
		{name: "no destinations and a detached policy", api: func(result members) {
			delete(result, "destinations")
			result["policies"] = json.RawMessage(`[]`)
		}, want: []AccessHealth{{apiHost, accessProblemDetached}}, wantErr: errAccessHealthCF},
		{name: "no policies and another audience", api: func(result members) {
			delete(result, "policies")
			result["aud"] = json.RawMessage(`"other"`)
		}, want: []AccessHealth{{apiHost, accessProblemGuard}}, wantErr: errAccessHealthCF},
		{name: "no configuration and a deleted policy", config: drop("config"), policyDeleted: true,
			want: []AccessHealth{{apiHost, accessProblemPolicyGone}, {webHost, accessProblemPolicyGone}}, wantErr: errAccessHealthCF},
		{name: "incomplete hostname before a confirmed one", api: drop("policies"), gone: []string{webHost},
			want: []AccessHealth{{webHost, accessProblemNoApp}}, wantErr: errAccessHealthCF},
		{name: "incomplete hostname after a confirmed one", web: drop("destinations"), gone: []string{apiHost},
			want: []AccessHealth{{apiHost, accessProblemNoApp}}, wantErr: errAccessHealthCF},
		{name: "incomplete policy detail", policy: drop("reusable"), gone: []string{webHost},
			want: []AccessHealth{{webHost, accessProblemNoApp}}, wantErr: errAccessHealthPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api", "web")
			f.applyIngress("apply", protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""),
				imageApp("api", "family", apiHost), imageApp("web", "family", webHost)))
			apps, policyPath := liveApps(t, f), "/access/policies/"+livePolicy(t, f, "family").ID
			edits := map[string]func(members){
				"/access/apps/" + apps[apiHost].ID:                 tc.api,
				"/access/apps/" + apps[webHost].ID:                 tc.web,
				policyPath:                                         tc.policy,
				"/cfd_tunnel/" + f.tunnel().ID + "/configurations": tc.config,
			}
			for _, host := range tc.gone {
				if !f.cf.DeleteAccessApp(apps[host].ID) {
					t.Fatalf("no application of %s", host)
				}
			}
			if tc.policyDeleted {
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+policyPath, http.StatusNotFound)
			}
			f.ctrl.CloudflareHTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				f.cf.Handler().ServeHTTP(rec, r)
				resp := rec.Result()
				_, path, _ := strings.Cut(r.URL.Path, "/accounts/"+ingressAccount)
				if change := edits[path]; change != nil {
					var answer, result members
					if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
						return nil, err
					}
					if err := json.Unmarshal(answer["result"], &result); err != nil {
						return nil, err
					}
					change(result)
					var err error
					if answer["result"], err = json.Marshal(result); err != nil {
						return nil, err
					}
					body, err := json.Marshal(answer)
					if err != nil {
						return nil, err
					}
					resp.Body = io.NopCloser(strings.NewReader(string(body)))
				}
				return resp, nil
			})}

			rows, err := f.ctrl.AccessHealth(t.Context())
			if !errors.Is(err, tc.wantErr) || !reflect.DeepEqual(rows, tc.want) {
				t.Errorf("health %+v (%v), want %+v (%v)", rows, err, tc.want, tc.wantErr)
			}
		})
	}
}

// TestFailedPublicToProtectedTransitionStaysCritical publishes a public hostname, then fails the deploy that protects it at
// the policy POST after the release barrier. The release, its sticky Protected flag and the protected intent stay, the
// public route is unchanged and no application exists. After a restart the hostname is still missing its protection.
func TestFailedPublicToProtectedTransitionStaysCritical(t *testing.T) {
	ctx := context.Background()
	f := newIngressFixture(t)
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	public := protectedManifest(t, family, imageApp("api", "", "api.example.com"))
	f.applyIngress("apply", public)
	if op := f.deploy("public", "api", apiFirst, public); op.State != "succeeded" {
		t.Fatalf("public deploy %s: %s", op.State, op.Err)
	}
	tid := f.tunnel().ID
	routes, err := f.store.IngressRoutes(ctx, "")
	if err != nil || len(routes) != 1 {
		t.Fatalf("routes %+v: %v", routes, err)
	}
	rule := describeConfig(t, f.tunnelConfig(tid))
	records := f.cf.Records(f.zone)

	m := protectedManifest(t, family, imageApp("api", "family", "api.example.com"))
	m.Protected = true
	f.cf.FailRequests("POST", "/accounts/"+ingressAccount+"/access/policies", http.StatusInternalServerError)
	op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "protect", App: "api", Version: apiSecond, Manifest: m, Commit: "abc1234"}})
	checkKeptRelease(t, f.store, op, "api", "ghcr.io/acme/api@"+apiSecond, true)
	if after, err := f.store.IngressRoutes(ctx, ""); err != nil || !reflect.DeepEqual(after, routes) {
		t.Errorf("routes after the failure %+v, want %+v: %v", after, routes, err)
	}
	if got := describeConfig(t, f.tunnelConfig(tid)); !reflect.DeepEqual(got, rule) {
		t.Errorf("rules after the failure %q, want %q", got, rule)
	}
	if got := f.cf.Records(f.zone); !reflect.DeepEqual(got, records) {
		t.Errorf("records after the failure %+v, want %+v", got, records)
	}
	if apps := liveApps(t, f); len(apps) != 0 {
		t.Errorf("applications after the failure %+v", apps)
	}

	f.cf.ClearFailures()
	f.restart()
	if protected, err := f.store.Protected(ctx); err != nil || !protected {
		t.Errorf("Protected after the restart = %v: %v", protected, err)
	}
	if intents, err := f.store.AccessIntents(ctx, ""); err != nil || len(intents) != 1 || intents[0].Policy != "family" {
		t.Errorf("intents after the restart %+v: %v", intents, err)
	}
	rows, err := f.ctrl.AccessHealth(ctx)
	if want := []AccessHealth{{Hostname: "api.example.com", Problem: "no Access application"}}; err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("health %+v (%v), want %+v", rows, err, want)
	}
}

// TestIngressApplyUnprotectionSurvivesRestart deploys a protected release, then removes its access reference through
// ingress apply alone. The latest release still declares protection, but after a restart the persisted public intent
// decides: nothing is expected to be protected, and no Access request is made.
func TestIngressApplyUnprotectionSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	f := newIngressFixture(t)
	family := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	protected := protectedManifest(t, family, imageApp("api", "family", "api.example.com"))
	f.applyIngress("apply", protected)
	if op := f.deploy("protected", "api", apiFirst, protected); op.State != "succeeded" {
		t.Fatalf("protected deploy %s: %s", op.State, op.Err)
	}
	if rows, err := f.ctrl.AccessHealth(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("health of the protected release %+v: %v", rows, err)
	}
	f.applyIngress("unprotect", protectedManifest(t, family, imageApp("api", "", "api.example.com")))
	f.restart()

	release, err := f.store.Applied(ctx, "api")
	if err != nil || !strings.Contains(string(release.Manifest), `"access":"family"`) {
		t.Fatalf("the latest release no longer declares protection: %s %v", release.Manifest, err)
	}
	intents, err := f.store.AccessIntents(ctx, "")
	if want := []state.AccessIntent{{Hostname: "api.example.com", App: "api", Role: "web"}}; err != nil || !reflect.DeepEqual(intents, want) {
		t.Fatalf("intents %+v (%v), want %+v", intents, err, want)
	}
	failAccessReads(f)
	rows, err := f.ctrl.AccessHealth(ctx)
	if err != nil || len(rows) != 0 {
		t.Errorf("health after the restart %+v: %v", rows, err)
	}
	if n := accessReads(f); n != 0 {
		t.Errorf("health made %d Access requests without a protected hostname", n)
	}
}
