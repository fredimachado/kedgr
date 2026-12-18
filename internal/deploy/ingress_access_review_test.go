package deploy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// otherEnvironment is a second hosted environment of the same project that shares the Cloudflare account.
var otherEnvironment = scope.ID{Project: ingressID.Project, Environment: "other"}

// applyAccess runs an ingress apply of m and returns the operation.
func applyAccess(f *ingressFixture, id string, m manifest.Manifest, replace bool) state.Operation {
	return f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "ingress", Manifest: m, ReplaceExisting: replace}})
}

// expectConflict fails unless op stopped on the hostname conflict refusal with reason, and the account saw no write
// after the first n.
func expectConflict(t *testing.T, f *ingressFixture, op state.Operation, n int, reason string) {
	t.Helper()
	if op.State != "failed" || op.Err != string(errIngressConflict) {
		t.Fatalf("operation %s: %s, want the hostname conflict", op.State, op.Err)
	}
	if reasons := conflictReasons(t, f.store, op.ID); !slices.Contains(reasons, reason) {
		t.Errorf("conflicts %q, want %q", reasons, reason)
	}
	if got := writeLog(f, n); len(got) != 0 {
		t.Errorf("a refused run wrote %q", got)
	}
}

// takeOverAs simulates another environment taking over a: it puts that environment's mark on a, with session.
func takeOverAs(t *testing.T, f *ingressFixture, env scope.ID, a cloudflare.AccessApp, session string) {
	t.Helper()
	spec := a.AccessAppSpec
	spec.Name, spec.SessionDuration = cloudflare.AccessName(env, "app", a.Destinations[0].URI), session
	if _, err := f.api.UpdateAccessApp(t.Context(), ingressAccount, a.ID, spec); err != nil {
		t.Fatal(err)
	}
}

// putRawPolicy replaces policy id with body, a JSON object, as a dashboard edit would.
func putRawPolicy(t *testing.T, f *ingressFixture, id, body string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, f.ctrl.CloudflareURL+"/accounts/"+ingressAccount+"/access/policies/"+id, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+ingressToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("seeding policy %s: %s", id, resp.Status)
	}
}

func revocationsOf(log []string) []string {
	var out []string
	for _, w := range log {
		if strings.HasPrefix(w, "revoke_tokens:") {
			out = append(out, w)
		}
	}
	return out
}

// TestAccessRevocationFollowsEachWrite checks that the users of a narrowed policy, and of a rebound application, lose
// their sessions right after that write. A later failure in the same run must not lose the revocation: the retry no
// longer sees the narrowing or the rebind.
func TestAccessRevocationFollowsEachWrite(t *testing.T) {
	t.Run("narrowed policy, then a failed policy update", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api", "web")
		declare := func(family, ops string) manifest.Manifest {
			return protectedManifest(t, accessDecl(`{"family":{"emails":[`+family+`]},"ops":{"emails":[`+ops+`]}}`, ""),
				imageApp("api", "family", accessHost), imageApp("web", "ops", accessSibling))
		}
		f.applyIngress("apply", declare(`"a@example.com","b@example.com"`, `"c@example.com","d@example.com"`))
		apps, family, ops := liveApps(t, f), livePolicy(t, f, "family"), livePolicy(t, f, "ops")
		narrowed := declare(`"a@example.com"`, `"c@example.com"`)
		n := writeCount(f)
		f.cf.FailRequests("PUT", "/accounts/"+ingressAccount+"/access/policies/"+ops.ID, http.StatusInternalServerError)
		if op := applyAccess(f, "fail", narrowed, false); op.State != "failed" || op.Err != string(errAccessUpdate) {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		want := []string{"policy_update:" + family.ID, "revoke_tokens:" + apps[accessHost].ID, "injected_failure:HTTP 500"}
		if got := writeLog(f, n); !slices.Equal(got, want) {
			t.Errorf("failed run wrote %q, want %q", got, want)
		}
		f.cf.ClearFailures()
		m := writeCount(f)
		f.applyIngress("retry", narrowed)
		want = []string{"policy_update:" + ops.ID, "revoke_tokens:" + apps[accessSibling].ID}
		if got := writeLog(f, m); !slices.Equal(got, want) {
			t.Errorf("retry wrote %q, want %q", got, want)
		}
		all := revocationsOf(writeLog(f, n))
		if !slices.Equal(all, []string{"revoke_tokens:" + apps[accessHost].ID, "revoke_tokens:" + apps[accessSibling].ID}) {
			t.Errorf("revocations over both runs %q, want each application once", all)
		}
	})
	t.Run("rebound application, then a failed application update", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api", "web")
		declare := func(apiPolicy, session string) manifest.Manifest {
			return protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]},"ops":{"emails":["a@example.com"]}}`, session),
				imageApp("api", apiPolicy, accessHost), imageApp("web", "family", accessSibling))
		}
		f.applyIngress("apply", declare("family", ""))
		apps := liveApps(t, f)
		rebound := declare("ops", "24h")
		n := writeCount(f)
		f.cf.FailRequests("PUT", "/accounts/"+ingressAccount+"/access/apps/"+apps[accessSibling].ID, http.StatusInternalServerError)
		if op := applyAccess(f, "fail", rebound, false); op.State != "failed" || op.Err != string(errAccessUpdate) {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		ops := livePolicy(t, f, "ops")
		want := []string{"policy_create:" + ops.ID, "app_update:" + apps[accessHost].ID, "revoke_tokens:" + apps[accessHost].ID, "injected_failure:HTTP 500"}
		if got := writeLog(f, n); !slices.Equal(got, want) {
			t.Errorf("failed run wrote %q, want %q", got, want)
		}
		f.cf.ClearFailures()
		m := writeCount(f)
		f.applyIngress("retry", rebound)
		if got := writeLog(f, m); !slices.Equal(got, []string{"app_update:" + apps[accessSibling].ID}) {
			t.Errorf("retry wrote %q", got)
		}
		if all := revocationsOf(writeLog(f, n)); !slices.Equal(all, []string{"revoke_tokens:" + apps[accessHost].ID}) {
			t.Errorf("revocations over both runs %q, want the rebound application once", all)
		}
	})
}

// TestAccessRecordedApplicationMustStillBeOurs checks D1 for recorded applications: one that another environment has
// since marked is never trusted by its recorded ID, replaced, or counted as this environment's user of a policy.
func TestAccessRecordedApplicationMustStillBeOurs(t *testing.T) {
	const managed = "Access application for " + accessHost + " is managed by another hosted environment"
	m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]}}`, ""), imageApp("api", "family", accessHost))
	adopted := func(t *testing.T) (*ingressFixture, cloudflare.AccessApp) {
		w := newAccessWorld(t)
		w.f.cf.DeleteTunnel(w.tid)
		seedApps(t, w.f.store, "api")
		w.otp()
		p := w.policy("family-manual", emailRule("a@example.com"), emailRule("b@example.com"))
		a := w.app("manual", accessHost, "168h", p.ID)
		w.f.applyIngress("adopt", m)
		if apps, err := w.f.store.AccessApplications(t.Context(), ""); err != nil || len(apps) != 1 || apps[0].Created {
			t.Fatalf("adoption rows %+v: %v", apps, err)
		}
		return w.f, a
	}
	for _, tc := range []struct {
		name    string
		seed    func(t *testing.T) (*ingressFixture, cloudflare.AccessApp)
		session string // the other environment's session
		replace bool
	}{
		{"adopted, then marked by another environment with the same settings", adopted, "168h", false},
		{"adopted, then taken over by another environment, replaced here", adopted, "24h", true},
		{"created, then taken over by another environment, replaced here", func(t *testing.T) (*ingressFixture, cloudflare.AccessApp) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api")
			f.applyIngress("create", m)
			return f, liveApps(t, f)[accessHost]
		}, "24h", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, a := tc.seed(t)
			takeOverAs(t, f, otherEnvironment, a, tc.session)
			n := writeCount(f)
			expectConflict(t, f, applyAccess(f, "again", m, tc.replace), n, managed)
		})
	}
	t.Run("a recorded sibling marked by another environment is not an own user", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api", "web")
		both := func(emails string) manifest.Manifest {
			return protectedManifest(t, accessDecl(`{"family":{"emails":[`+emails+`]}}`, ""), imageApp("api", "family", accessHost), imageApp("web", "family", accessSibling))
		}
		f.applyIngress("apply", both(`"a@example.com","b@example.com"`))
		takeOverAs(t, f, otherEnvironment, liveApps(t, f)[accessSibling], "168h")
		n := writeCount(f)
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "narrow", App: "api", Version: apiFirst, Manifest: both(`"a@example.com"`)}})
		expectConflict(t, f, op, n, "access policy family is shared with an application Kedgr does not manage")
	})
}

// TestAccessAdoptedPolicyMustStillMatch checks that an adopted policy stays usable only while it is exactly what Kedgr
// adopted: allow, the declared members, and nothing Kedgr does not model. Kedgr never edits it.
func TestAccessAdoptedPolicyMustStillMatch(t *testing.T) {
	m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]}}`, ""), imageApp("api", "family", accessHost))
	const include = `"include":[{"email":{"email":"a@example.com"}},{"email":{"email":"b@example.com"}}]`
	for _, tc := range []struct{ name, body string }{
		{"decision changed to bypass", `{"name":"family-manual","decision":"bypass",` + include + `}`},
		{"an added requirement", `{"name":"family-manual","decision":"allow",` + include + `,"require":[{"email":{"email":"x@example.com"}}]}`},
		{"a session override", `{"name":"family-manual","decision":"allow",` + include + `,"session_duration":"1h"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newAccessWorld(t)
			w.f.cf.DeleteTunnel(w.tid)
			seedApps(t, w.f.store, "api")
			w.otp()
			p := w.policy("family-manual", emailRule("a@example.com"), emailRule("b@example.com"))
			w.app("manual", accessHost, "168h", p.ID)
			w.f.applyIngress("adopt", m)
			putRawPolicy(t, w.f, p.ID, tc.body)
			n := writeCount(w.f)
			expectConflict(t, w.f, applyAccess(w.f, "again", m, false), n, "access policy family was adopted and has changed; Kedgr does not change it")
		})
	}
}

// TestAccessTakeoverKeepsOtherDestinations checks that an admin's replacement never takes over an application that
// protects more than the hostname, and never lets one application serve two hostnames.
func TestAccessTakeoverKeepsOtherDestinations(t *testing.T) {
	declare := func(t *testing.T, hosts ...string) manifest.Manifest {
		apps := []string{imageApp("api", "family", accessHost)}
		if len(hosts) > 1 {
			apps = append(apps, imageApp("web", "family", accessSibling))
		}
		return protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), apps...)
	}
	shared := func(t *testing.T) *ingressFixture {
		w := newAccessWorld(t)
		w.f.cf.DeleteTunnel(w.tid)
		seedApps(t, w.f.store, "api", "web")
		w.otp()
		p := w.policy("manual", emailRule("x@example.com"))
		if _, err := w.f.api.CreateAccessApp(t.Context(), ingressAccount, cloudflare.AccessAppSpec{Name: "manual", Type: "self_hosted",
			Destinations: []cloudflare.AccessDestination{{Type: "public", URI: accessHost}, {Type: "public", URI: accessSibling}}, AllowedIDPs: []string{w.idp},
			AutoRedirectToIdentity: true, SessionDuration: "24h", Policies: []cloudflare.AccessPolicyLink{{ID: p.ID, Precedence: 1}}}); err != nil {
			t.Fatal(err)
		}
		return w.f
	}
	t.Run("one wanted hostname of a two-destination application", func(t *testing.T) {
		f := shared(t)
		n := writeCount(f)
		expectConflict(t, f, applyAccess(f, "replace", declare(t, accessHost), true), n, "Access application for "+accessHost+" also protects other destinations")
	})
	t.Run("both hostnames of a two-destination application", func(t *testing.T) {
		f := shared(t)
		n := writeCount(f)
		op := applyAccess(f, "replace", declare(t, accessHost, accessSibling), true)
		expectConflict(t, f, op, n, "Access application for "+accessSibling+" also protects other destinations")
	})
	t.Run("two recorded hostnames of one application", func(t *testing.T) {
		w := newAccessWorld(t)
		w.f.cf.DeleteTunnel(w.tid)
		seedApps(t, w.f.store, "api", "web")
		w.otp()
		p := w.policy("manual", emailRule("a@example.com"))
		a := w.app("manual", accessHost, "168h", p.ID)
		apiRow := ownedApp("api", a, accessHost, "family", p.ID)
		webRow := ownedApp("web", a, accessSibling, "family", p.ID)
		apiRow.Created, webRow.Created = false, false
		w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: p.ID}}, []state.AccessApplication{apiRow, webRow})
		n := writeCount(w.f)
		op := applyAccess(w.f, "replace", declare(t, accessHost, accessSibling), true)
		expectConflict(t, w.f, op, n, "Access application for "+accessSibling+" also protects other destinations")
	})
	t.Run("one live application for two protected steps", func(t *testing.T) {
		// No planned path produces this once the destination check holds; the check stands guard before any write.
		live := &cloudflare.AccessApp{ID: "shared"}
		work := accessWork{Apps: []accessAppStep{
			{Want: protectedWant(accessHost, "api", "family"), Action: accessKeep, Live: live},
			{Want: protectedWant(accessSibling, "web", "family"), Action: accessTakeOver, Live: live},
			{Want: RouteWant{Hostname: accessUnrelated}, Action: accessRelease, Live: live},
		}}
		want := []string{"Access application for " + accessHost + " and " + accessSibling + " is one application"}
		if got := work.sharedApplications(); !slices.Equal(got, want) {
			t.Errorf("conflicts %q, want %q", got, want)
		}
	})
}

// TestAccessGuardOwnershipIsExact checks that a guard is Kedgr's only when its team is the recorded team and its audience
// list is exactly the recorded audience. Any other guard is kept on a public rule and conflicts on a protected one.
func TestAccessGuardOwnershipIsExact(t *testing.T) {
	block := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}})
	const foreignGuard = "route " + accessHost + " has an Access guard Kedgr does not manage"
	for _, tc := range []struct {
		name    string
		policy  string
		team    string
		extra   bool // the guard also requires an audience Kedgr does not own
		replace bool
		route   string
		reason  string
	}{
		{"public rule keeps a guard with an extra audience", "", "fixture", true, false, "keep", ""},
		{"public rule keeps a guard of another team", "", "elsewhere", false, false, "keep", ""},
		{"protected rule conflicts on a guard with an extra audience", "family", "fixture", true, false, "", foreignGuard},
		{"protected rule conflicts on a guard of another team", "family", "elsewhere", false, false, "", foreignGuard},
		{"admin replaces a guard with an extra audience", "family", "fixture", true, true, "change", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newAccessWorld(t)
			w.otp()
			family := w.policy(cloudflare.AccessName(ingressID, "policy", "family"), emailRule("a@example.com"))
			app := w.app(cloudflare.AccessName(ingressID, "app", accessHost), accessHost, "168h", family.ID)
			w.record([]state.AccessPolicy{{AccountID: ingressAccount, Name: "family", PolicyID: family.ID, Created: true}},
				[]state.AccessApplication{ownedApp("api", app, accessHost, "family", family.ID)})
			auds := []string{app.AUD}
			if tc.extra {
				auds = append(auds, "manual-audience")
			}
			guard, err := json.Marshal(cloudflare.AccessGuard{Required: true, TeamName: tc.team, AudTag: auds})
			if err != nil {
				t.Fatal(err)
			}
			w.f.cf.SetConfig(w.tid, json.RawMessage(`{"ingress":[{"hostname":"`+accessHost+`","service":"http://api:80","originRequest":{"access":`+string(guard)+`}},{"service":"http_status:404"}]}`))
			seedOwnedRoute(t, w.f, state.IngressRoute{Hostname: accessHost, App: "api", Role: "web", Service: "http://api:80", RouteCreated: true})
			work := w.plan(block, []RouteWant{{Hostname: accessHost, App: "api", Role: "web", Service: "http://api:80", Access: tc.policy}}, tc.replace, false)
			if tc.reason != "" {
				if !slices.Contains(work.Plan.Conflicts, tc.reason) {
					t.Errorf("conflicts %q, want %q", work.Plan.Conflicts, tc.reason)
				}
				return
			}
			if len(work.Plan.Conflicts) != 0 || len(work.Plan.Changes) != 1 || work.Plan.Changes[0].Route != tc.route {
				t.Fatalf("changes %+v conflicts %q, want route %s", work.Plan.Changes, work.Plan.Conflicts, tc.route)
			}
			cfg, err := work.Access.guardedConfig(work.Config)
			if err != nil {
				t.Fatal(err)
			}
			got := guardOf(t, cfg, accessHost)
			if tc.policy == "" && (got == nil || got.TeamName != tc.team || !slices.Equal(got.AudTag, auds)) {
				t.Errorf("public rule's foreign guard became %+v", got)
			}
		})
	}
}

// TestAccessWriteAnswersAreVerified checks that the policy and application an Access write answers with are what Kedgr
// asked for before any route is published. A missing field is read back; a differing one stops the run.
func TestAccessWriteAnswersAreVerified(t *testing.T) {
	m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", accessHost))
	prefix := "/accounts/" + ingressAccount + "/access/"
	for _, tc := range []struct {
		name   string
		method string
		path   string
		change func(result map[string]json.RawMessage)
		ok     bool
	}{
		{"application answer without its policy link", "POST", prefix + "apps", func(r map[string]json.RawMessage) { delete(r, "policies") }, true},
		{"application answer with another policy link", "POST", prefix + "apps", func(r map[string]json.RawMessage) {
			r["policies"] = json.RawMessage(`[{"id":"0000ffff-0000-4000-8000-00000000ffff","precedence":1}]`)
		}, false},
		{"application answer with another login method", "POST", prefix + "apps", func(r map[string]json.RawMessage) {
			r["allowed_idps"] = json.RawMessage(`["0000ffff-0000-4000-8000-00000000ffff"]`)
		}, false},
		{"application answer without its session", "POST", prefix + "apps", func(r map[string]json.RawMessage) { delete(r, "session_duration") }, true},
		{"application answer without the warp setting", "POST", prefix + "apps", func(r map[string]json.RawMessage) { delete(r, "allow_authenticate_via_warp") }, true},
		{"policy answer without its members", "POST", prefix + "policies", func(r map[string]json.RawMessage) { delete(r, "include") }, true},
		{"policy answer with another decision", "POST", prefix + "policies", func(r map[string]json.RawMessage) { r["decision"] = json.RawMessage(`"bypass"`) }, false},
		{"policy answer with other members", "POST", prefix + "policies", func(r map[string]json.RawMessage) {
			r["include"] = json.RawMessage(`[{"email":{"email":"x@example.com"}}]`)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api")
			f.applyIngress("public", protectedManifest(t, "", imageApp("api", "", accessHost)))
			config := f.cf.Config(f.tunnel().ID)
			editAnswer(f, tc.method, tc.path, tc.change)
			op := applyAccess(f, "protect", m, false)
			if !tc.ok {
				if op.State != "failed" || op.Err != string(errAccessUpdate) {
					t.Fatalf("apply %s: %s, want the Access update refusal", op.State, op.Err)
				}
				if got := f.cf.Config(f.tunnel().ID); !bytes.Equal(got, config) {
					t.Errorf("a differing answer published routes: %s", got)
				}
				return
			}
			if op.State != "succeeded" {
				t.Fatalf("apply %s: %s", op.State, op.Err)
			}
			checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), accessHost, "family", "168h")
		})
	}
}

// editAnswer rewrites the answer to the first write of method under prefix with change, applied to its result object.
// Cloudflare stores what was sent; only the answer differs.
func editAnswer(f *ingressFixture, method, prefix string, change func(result map[string]json.RawMessage)) {
	done := false
	f.calls.rewrite(func(m, path string, body []byte) []byte {
		if done || m != method || !strings.HasPrefix(path, prefix) {
			return body
		}
		done = true
		var answer map[string]json.RawMessage
		var result map[string]json.RawMessage
		if json.Unmarshal(body, &answer) != nil || json.Unmarshal(answer["result"], &result) != nil {
			return body
		}
		change(result)
		raw, _ := json.Marshal(result) //nolint:errcheck // A map of raw messages always encodes.
		answer["result"] = raw
		out, _ := json.Marshal(answer) //nolint:errcheck // As above.
		return out
	})
}

// TestAccessRevocationSurvivesABadAnswer checks that a narrowing or rebind Cloudflare accepted still revokes its users when
// its answer fails the check. The retry finds the live state already matching and must not need the revocation again.
func TestAccessRevocationSurvivesABadAnswer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		before  string // api's policy before the run
		after   string // api's policy in the run
		emails  string // the family members in the run
		answer  func(f *ingressFixture, apps map[string]cloudflare.AccessApp) (method, path string, change func(map[string]json.RawMessage))
		written func(f *ingressFixture, apps map[string]cloudflare.AccessApp) []string
	}{
		{"narrowing answered with other members", "family", "family", `"a@example.com"`,
			func(f *ingressFixture, _ map[string]cloudflare.AccessApp) (string, string, func(map[string]json.RawMessage)) {
				return "PUT", "/accounts/" + ingressAccount + "/access/policies/" + livePolicy(t, f, "family").ID, func(r map[string]json.RawMessage) {
					r["include"] = json.RawMessage(`[{"email":{"email":"x@example.com"}}]`)
				}
			},
			func(f *ingressFixture, apps map[string]cloudflare.AccessApp) []string {
				return []string{"policy_update:" + livePolicy(t, f, "family").ID, "revoke_tokens:" + apps[accessHost].ID}
			}},
		{"rebind answered with another session", "family", "ops", `"a@example.com","b@example.com"`,
			func(_ *ingressFixture, apps map[string]cloudflare.AccessApp) (string, string, func(map[string]json.RawMessage)) {
				return "PUT", "/accounts/" + ingressAccount + "/access/apps/" + apps[accessHost].ID, func(r map[string]json.RawMessage) {
					r["session_duration"] = json.RawMessage(`"1h"`)
				}
			},
			func(f *ingressFixture, apps map[string]cloudflare.AccessApp) []string {
				return []string{"policy_create:" + livePolicy(t, f, "ops").ID, "app_update:" + apps[accessHost].ID, "revoke_tokens:" + apps[accessHost].ID}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api")
			declare := func(policy, emails string) manifest.Manifest {
				return protectedManifest(t, accessDecl(`{"family":{"emails":[`+emails+`]},"ops":{"emails":["a@example.com"]}}`, ""), imageApp("api", policy, accessHost))
			}
			f.applyIngress("apply", declare(tc.before, `"a@example.com","b@example.com"`))
			apps := liveApps(t, f)
			config := f.cf.Config(f.tunnel().ID)
			method, path, change := tc.answer(f, apps)
			editAnswer(f, method, path, change)
			n := writeCount(f)
			m := declare(tc.after, tc.emails)
			if op := applyAccess(f, "bad-answer", m, false); op.State != "failed" || op.Err != string(errAccessUpdate) {
				t.Fatalf("apply %s: %s, want the Access update refusal", op.State, op.Err)
			}
			if got, want := writeLog(f, n), tc.written(f, apps); !slices.Equal(got, want) {
				t.Errorf("failed run wrote %q, want %q", got, want)
			}
			if got := f.cf.Config(f.tunnel().ID); !bytes.Equal(got, config) {
				t.Errorf("a bad answer published routes: %s", got)
			}
			f.calls.rewrite(nil)
			n = writeCount(f)
			f.applyIngress("retry", m)
			if got := revocationsOf(writeLog(f, n)); len(got) != 0 {
				t.Errorf("retry revoked again: %q", got)
			}
		})
	}
}

// TestAccessTakeoverRetriesAfterABadAnswer checks that a takeover Cloudflare accepted, whose answer failed the check before
// Kedgr recorded it, completes on the next run: the application at the recorded ID carries this environment's exact mark,
// so it is Kedgr's and is recorded as created.
func TestAccessTakeoverRetriesAfterABadAnswer(t *testing.T) {
	// The adopted application moves to a new policy, so it differs and only an admin's replacement takes it over.
	m := protectedManifest(t, accessDecl(`{"family":{"emails":["x@example.com"]},"ops":{"emails":["a@example.com"]}}`, ""), imageApp("api", "ops", accessHost))
	for _, replace := range []bool{true, false} {
		t.Run(map[bool]string{true: "retry with the replacement flag", false: "retry without the flag"}[replace], func(t *testing.T) {
			w := newAccessWorld(t)
			w.f.cf.DeleteTunnel(w.tid)
			seedApps(t, w.f.store, "api")
			w.otp()
			p := w.policy("manual", emailRule("x@example.com"))
			a := w.app("manual", accessHost, "168h", p.ID)
			w.f.applyIngress("adopt", protectedManifest(t, accessDecl(`{"family":{"emails":["x@example.com"]}}`, ""), imageApp("api", "family", accessHost)))
			config := w.f.cf.Config(w.f.tunnel().ID)
			editAnswer(w.f, "PUT", "/accounts/"+ingressAccount+"/access/apps/"+a.ID, func(r map[string]json.RawMessage) { r["session_duration"] = json.RawMessage(`"1h"`) })
			if op := applyAccess(w.f, "takeover", m, true); op.State != "failed" || op.Err != string(errAccessUpdate) {
				t.Fatalf("takeover %s: %s, want the Access update refusal", op.State, op.Err)
			}
			if got := w.f.cf.Config(w.f.tunnel().ID); !bytes.Equal(got, config) {
				t.Errorf("a bad answer published routes: %s", got)
			}
			w.f.calls.rewrite(nil)
			if op := applyAccess(w.f, "retry", m, replace); op.State != "succeeded" {
				t.Fatalf("retry %s: %s", op.State, op.Err)
			}
			apps, err := w.f.store.AccessApplications(t.Context(), "")
			if err != nil || len(apps) != 1 || apps[0].AppID != a.ID || !apps[0].Created {
				t.Errorf("application rows %+v: %v", apps, err)
			}
			checkProtected(t, w.f, w.f.tunnelConfig(w.f.tunnel().ID), accessHost, "ops", "168h")
		})
	}
}
