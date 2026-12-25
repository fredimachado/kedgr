package cloudflare_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/scope"
)

func TestAccessInventoryClassifiesFailures(t *testing.T) {
	kinds := []error{cloudflare.ErrAccessOrganizationMissing, cloudflare.ErrAccessOrganizationsRefused, cloudflare.ErrAccessAppsRefused, cloudflare.ErrAccessUnavailable}
	for _, tc := range []struct {
		name   string
		setup  func(f *cftest.Fake, policy string)
		want   error
		status int // the cause's HTTP status, or 0 when Cloudflare gave no API error
	}{
		{"complete", func(*cftest.Fake, string) {}, nil, 0},
		{"organization absent", func(f *cftest.Fake, _ string) { f.SetOrganization("", "") }, cloudflare.ErrAccessOrganizationMissing, http.StatusNotFound},
		{"organization forbidden", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/organizations", 403) }, cloudflare.ErrAccessOrganizationsRefused, 403},
		{"organization malformed", func(f *cftest.Fake, _ string) { f.SetOrganization("team.example.com", "24h") }, cloudflare.ErrAccessUnavailable, 0},
		{"organization server error", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/organizations", 500) }, cloudflare.ErrAccessUnavailable, 500},
		{"providers unauthorized", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/identity_providers", 401) }, cloudflare.ErrAccessOrganizationsRefused, 401},
		{"policies forbidden", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/policies", 403) }, cloudflare.ErrAccessAppsRefused, 403},
		{"policy detail forbidden", func(f *cftest.Fake, policy string) {
			f.FailRequests("GET", "/accounts/acct/access/policies/"+policy, 403)
		}, cloudflare.ErrAccessAppsRefused, 403},
		{"policy the list named not found", func(f *cftest.Fake, policy string) {
			f.FailRequests("GET", "/accounts/acct/access/policies/"+policy, 404)
		}, cloudflare.ErrAccessUnavailable, 404},
		{"policies not found", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/policies", 404) }, cloudflare.ErrAccessUnavailable, 404},
		{"apps forbidden", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/apps", 403) }, cloudflare.ErrAccessAppsRefused, 403},
		{"app the list named not found", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/apps/", 404) }, cloudflare.ErrAccessUnavailable, 404},
		{"incomplete app not found", func(f *cftest.Fake, _ string) {
			f.OmitFromLists("apps", "destinations")
			f.FailRequests("GET", "/accounts/acct/access/apps/", 404)
		}, cloudflare.ErrAccessUnavailable, 404},
		{"apps rate limited", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/apps", 429) }, cloudflare.ErrAccessUnavailable, 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cftest.New(token, "acct")
			var mu sync.Mutex
			var methods []string
			handler := f.Handler()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				methods = append(methods, r.Method+" "+r.URL.Path)
				mu.Unlock()
				handler.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			c := &cloudflare.Client{BaseURL: server.URL + "/client/v4", Token: token}
			ctx := context.Background()
			idp, err := c.CreateOneTimePIN(ctx, "acct")
			if err != nil {
				t.Fatal(err)
			}
			policy, err := c.CreateAccessPolicy(ctx, "acct", cloudflare.AccessPolicySpec{Name: "p", Decision: "allow", Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}}})
			if err != nil {
				t.Fatal(err)
			}
			app, err := c.CreateAccessApp(ctx, "acct", cloudflare.AccessAppSpec{Name: "a", Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: "a.example.com"}},
				AllowedIDPs: []string{idp.ID}, AutoRedirectToIdentity: true, SessionDuration: "168h", Policies: []cloudflare.AccessPolicyLink{{ID: policy.ID, Precedence: 1}}})
			if err != nil {
				t.Fatal(err)
			}
			tc.setup(f, policy.ID)
			mu.Lock()
			methods = nil
			mu.Unlock()
			inv, err := c.AccessInventory(ctx, "acct", cloudflare.AccessSubject{Hostnames: []string{"a.example.com"}})
			mu.Lock()
			for _, m := range methods {
				if !strings.HasPrefix(m, "GET ") {
					t.Errorf("inventory changed Cloudflare: %s", m)
				}
			}
			mu.Unlock()
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				if inv.Organization.AuthDomain != "fixture.cloudflareaccess.com" || len(inv.Providers) != 1 || inv.Providers[0].ID != idp.ID ||
					len(inv.Policies) != 1 || inv.Policies[0].ID != policy.ID || len(inv.Apps) != 1 || inv.Apps[0].ID != app.ID || inv.Apps[0].AUD != app.AUD ||
					!reflect.DeepEqual(inv.Users, []cloudflare.AccessAppUse{app.Use()}) {
					t.Fatalf("inventory %+v", inv)
				}
				return
			}
			for _, kind := range kinds {
				if errors.Is(err, kind) != (kind == tc.want) {
					t.Errorf("errors.Is(%v, %v) = %v", err, kind, kind != tc.want)
				}
			}
			var api *cloudflare.APIError
			if got := errors.As(err, &api); got != (tc.status != 0) || got && api.Status != tc.status {
				t.Errorf("cause of %v: API error %v %+v, want status %d", err, got, api, tc.status)
			}
			if err != nil && err.Error() != tc.want.Error() {
				t.Errorf("error text %q, want the kind's fixed text %q", err, tc.want)
			}
			if inv.Organization != (cloudflare.Organization{}) || inv.Providers != nil || inv.Policies != nil || inv.Apps != nil || inv.Users != nil {
				t.Errorf("failed inventory returned partial data: %+v", inv)
			}
		})
	}
}

// seedAccessPair creates a policy named after host and an application for host that uses it.
func seedAccessPair(t *testing.T, c *cloudflare.Client, host string) (cloudflare.AccessPolicy, cloudflare.AccessApp) {
	t.Helper()
	policy, err := c.CreateAccessPolicy(t.Context(), "acct", cloudflare.AccessPolicySpec{Name: "policy " + host, Decision: "allow", Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	app, err := c.CreateAccessApp(t.Context(), "acct", cloudflare.AccessAppSpec{Name: "app " + host, Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: host}},
		SessionDuration: "168h", Policies: []cloudflare.AccessPolicyLink{{ID: policy.ID, Precedence: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	return policy, app
}

// TestAccessInventoryReadsTheSubjectInFull gives each part of a subject one object of its own, beside a pair no subject
// covers, and checks which objects are read by ID.
func TestAccessInventoryReadsTheSubjectInFull(t *testing.T) {
	owner, other := scope.ID{Project: "demo", Environment: "dev"}, scope.ID{Project: "demo", Environment: "other"}
	for _, incomplete := range []bool{false, true} {
		e := newManualEnv(t)
		seedAccessPair(t, e.client, "unrelated.example.com")
		recordedPolicy, recordedApp := seedAccessPair(t, e.client, "recorded.example.com")
		claimPolicy, claimApp := seedAccessPair(t, e.client, "claimed.example.com/admin")
		markedPolicy, markedApp := seedAccessPair(t, e.client, "marked.example.com")
		lonePolicy, _ := seedAccessPair(t, e.client, "lone.example.com")
		spec := markedApp.AccessAppSpec
		spec.Name = cloudflare.AccessName(other, "app", "marked.example.com")
		if _, err := e.client.UpdateAccessApp(t.Context(), "acct", markedApp.ID, spec); err != nil {
			t.Fatal(err)
		}
		policySpec := lonePolicy.AccessPolicySpec
		policySpec.Name = cloudflare.AccessName(other, "policy", "lone")
		if _, err := e.client.UpdateAccessPolicy(t.Context(), "acct", lonePolicy.ID, policySpec); err != nil {
			t.Fatal(err)
		}
		if incomplete {
			e.fake.OmitFromLists("apps", "destinations", "policies", "name")
			e.fake.OmitFromLists("policies", "name")
		}
		for _, tc := range []struct {
			name           string
			subject        cloudflare.AccessSubject
			policies, apps []string
		}{
			{"zero", cloudflare.AccessSubject{}, nil, nil},
			{"hostname", cloudflare.AccessSubject{Hostnames: []string{"claimed.example.com"}}, []string{claimPolicy.ID}, []string{claimApp.ID}},
			{"application", cloudflare.AccessSubject{AppIDs: []string{recordedApp.ID}}, []string{recordedPolicy.ID}, []string{recordedApp.ID}},
			{"policy", cloudflare.AccessSubject{PolicyIDs: []string{recordedPolicy.ID}}, []string{recordedPolicy.ID}, nil},
			{"owner", cloudflare.AccessSubject{Owner: owner}, []string{markedPolicy.ID, lonePolicy.ID}, []string{markedApp.ID}},
			{"nothing of the account", cloudflare.AccessSubject{Hostnames: []string{"example.com"}, AppIDs: []string{"gone"}, PolicyIDs: []string{"gone"}}, nil, nil},
		} {
			name := tc.name
			if incomplete {
				name += ", incomplete lists"
			}
			t.Run(name, func(t *testing.T) {
				e.mu.Lock()
				e.requests = nil
				e.mu.Unlock()
				inv, err := e.client.AccessInventory(t.Context(), "acct", tc.subject)
				if err != nil {
					t.Fatal(err)
				}
				var policies, apps, details []string
				for _, p := range inv.Policies {
					policies = append(policies, p.ID)
				}
				for _, a := range inv.Apps {
					apps = append(apps, a.ID)
				}
				if !slices.Equal(policies, tc.policies) || !slices.Equal(apps, tc.apps) {
					t.Errorf("policies %q and applications %q, want %q and %q", policies, apps, tc.policies, tc.apps)
				}
				for _, path := range e.paths(t) {
					if id := path[strings.LastIndex(path, "/")+1:]; strings.Count(path, "/") == 5 {
						details = append(details, id)
					}
				}
				if want := slices.Concat(tc.apps, tc.policies); !incomplete && !slices.Equal(details, want) {
					t.Errorf("read %q by ID, want %q", details, want)
				}
				if tc.name == "zero" {
					if len(details) != 0 || inv.Users != nil {
						t.Errorf("the zero subject read %q by ID and returned users %+v", details, inv.Users)
					}
					return
				}
				var users []cloudflare.AccessAppUse
				for id := range e.fake.Snapshot().Apps {
					app, err := e.client.AccessApp(t.Context(), "acct", id)
					if err != nil {
						t.Fatal(err)
					}
					users = append(users, app.Use())
				}
				slices.SortFunc(users, func(a, b cloudflare.AccessAppUse) int { return strings.Compare(a.ID, b.ID) })
				if !reflect.DeepEqual(inv.Users, users) {
					t.Errorf("users %+v, want %+v", inv.Users, users)
				}
			})
		}
	}
}

// listOf is a complete list answer with one item.
func listOf(item string) cannedAnswer {
	return cannedAnswer{http.StatusOK, `{"success":true,"result":[` + item + `],"result_info":{"page":1,"per_page":100,"count":1,"total_count":1}}`}
}

// TestAccessInventoryDoubtsListItems lists one application in a shape that may hide something, while a read by ID shows
// that it claims the subject's hostname and uses the policy.
func TestAccessInventoryDoubtsListItems(t *testing.T) {
	const destinations, links = `"destinations":[{"type":"public","uri":"a.example.com"}]`, `"policies":[{"id":"` + accessID + `","precedence":1}]`
	const private = `"destinations":[{"type":"private","cidr":"192.0.2.0/24"}]`
	const mixed = `"destinations":[{"type":"private","cidr":"192.0.2.0/24"},{"type":"public","uri":"b.example.com"}]`
	elsewhere := strings.Replace(appJSON, "a.example.com", "b.example.com", 1)
	for _, tc := range []struct {
		name, app string
		trusted   bool
	}{
		{"complete", elsewhere, true},
		{"private destination with a domain", strings.Replace(appJSON, destinations, `"domain":"b.example.com",`+private, 1), true},
		{"private destination without a domain", strings.Replace(appJSON, destinations, private, 1), false},
		{"private destination with an empty domain", strings.Replace(appJSON, destinations, `"domain":"",`+private, 1), false},
		{"private and public destination with a domain", strings.Replace(appJSON, destinations, `"domain":"b.example.com",`+mixed, 1), true},
		{"private and public destination without a domain", strings.Replace(appJSON, destinations, mixed, 1), false},
		{"no destination and no domain", strings.Replace(appJSON, destinations, `"destinations":[]`, 1), false},
		{"destinations null", strings.Replace(appJSON, destinations, `"destinations":null`, 1), false},
		{"destinations an object", strings.Replace(appJSON, destinations, `"destinations":{}`, 1), false},
		{"destination without a URI", strings.Replace(appJSON, destinations, `"destinations":[{"type":"public"}]`, 1), false},
		{"destination null", strings.Replace(appJSON, destinations, `"destinations":[null]`, 1), false},
		{"policies absent", strings.Replace(elsewhere, ","+links, "", 1), false},
		{"policies null", strings.Replace(elsewhere, links, `"policies":null`, 1), false},
		{"policies as plain IDs", strings.Replace(elsewhere, links, `"policies":["`+accessID+`"]`, 1), false},
		{"policy link without an ID", strings.Replace(elsewhere, links, `"policies":[{"precedence":1}]`, 1), false},
		{"policy link with an invalid ID", strings.Replace(elsewhere, links, `"policies":[{"id":"bad/id"}]`, 1), false},
		{"application name null", strings.Replace(elsewhere, `"name":"web"`, `"name":null`, 1), false},
		{"domain a number", strings.Replace(elsewhere, `"name":"web"`, `"name":"web","domain":7`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.app == appJSON {
				t.Fatal("the case changes nothing")
			}
			e := newManualEnv(t)
			e.canned[accessBase+"apps"], e.canned[accessBase+"policies"] = listOf(tc.app), listOf(policyJSON)
			e.canned[accessBase+"apps/"+accessID], e.canned[accessBase+"policies/"+accessID] = verified(appJSON), verified(policyJSON)
			inv, err := e.client.AccessInventory(t.Context(), "acct", cloudflare.AccessSubject{Hostnames: []string{"a.example.com"}})
			if err != nil {
				t.Fatal(err)
			}
			if len(inv.Users) != 1 || inv.Users[0].ID != accessID || !inv.Users[0].UsesPolicy(accessID) {
				t.Fatalf("users %+v, want the application with its policy", inv.Users)
			}
			want := 1
			if tc.trusted {
				want = 0
			}
			if len(inv.Apps) != want || len(inv.Policies) != want || inv.Users[0].Claims("a.example.com") == tc.trusted {
				t.Errorf("applications %+v, policies %+v, users %+v; list item trusted: want %v", inv.Apps, inv.Policies, inv.Users, tc.trusted)
			}
		})
	}
}

// TestAccessInventoryDoubtsPolicyNames lists a policy without a usable name that no application uses and no record names,
// while a read by ID shows a Kedgr mark.
func TestAccessInventoryDoubtsPolicyNames(t *testing.T) {
	id := scope.ID{Project: "demo", Environment: "dev"}
	marked := strings.Replace(policyJSON, `"family"`, `"`+cloudflare.AccessName(id, "policy", "family")+`"`, 1)
	for name, item := range map[string]string{
		"a number": strings.Replace(policyJSON, `"family"`, `7`, 1),
		"null":     strings.Replace(policyJSON, `"family"`, `null`, 1),
		"absent":   strings.Replace(policyJSON, `"name":"family",`, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			e := newManualEnv(t)
			e.canned[accessBase+"policies"], e.canned[accessBase+"policies/"+accessID] = listOf(item), verified(marked)
			inv, err := e.client.AccessInventory(t.Context(), "acct", cloudflare.AccessSubject{Owner: id})
			if err != nil {
				t.Fatal(err)
			}
			if len(inv.Policies) != 1 || inv.Policies[0].ID != accessID {
				t.Errorf("policies %+v, want the marked one", inv.Policies)
			}
		})
	}
}

func TestAccessAppUseClaims(t *testing.T) {
	for _, tc := range []struct {
		uri  string
		want bool
	}{{"a.example.com", true}, {"a.example.com/admin", true}, {"a.example.com.example.org", false}, {"b.a.example.com", false}, {"example.com", false}, {"", false}} {
		for field, use := range map[string]cloudflare.AccessAppUse{
			"destination":        {Destinations: []cloudflare.AccessDestination{{URI: "first.example.com"}, {URI: tc.uri}}},
			"domain":             {Domain: tc.uri},
			"self-hosted domain": {SelfHostedDomains: []string{"first.example.com", tc.uri}},
		} {
			if got := use.Claims("a.example.com"); got != tc.want {
				t.Errorf("%s %q claims a.example.com: %v, want %v", field, tc.uri, got, tc.want)
			}
		}
	}
}
