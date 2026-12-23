package cloudflare_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/scope"
)

const accessID = "f174e90a-fafe-4643-bbbc-4a0ed4fc8415"
const policyJSON = `{"id":"` + accessID + `","name":"family","decision":"allow","include":[{"email":{"email":"a@example.com"}}],"reusable":true,"app_count":0}`
const appJSON = `{"id":"` + accessID + `","aud":"audience","name":"web","type":"self_hosted","destinations":[{"type":"public","uri":"a.example.com"}],"allowed_idps":["` + accessID + `"],"auto_redirect_to_identity":true,"allow_authenticate_via_warp":false,"session_duration":"0s","policies":[{"id":"` + accessID + `","precedence":1}]}`

func accessServer(t *testing.T, handler http.HandlerFunc) *cloudflare.Client {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	return &cloudflare.Client{BaseURL: s.URL, Token: token}
}

func TestAccessClientWireContracts(t *testing.T) {
	f := cftest.New(token, "acct")
	type call struct {
		method, path string
		body         json.RawMessage
	}
	var calls []call
	var callsMu sync.Mutex
	c := accessServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		callsMu.Lock()
		calls = append(calls, call{r.Method, r.URL.EscapedPath(), raw})
		callsMu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("missing bearer")
		}
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		f.Handler().ServeHTTP(w, r)
	})
	ctx := context.Background()
	account := "acct"
	org, err := c.Organization(ctx, account)
	if err != nil || org.AuthDomain != "fixture.cloudflareaccess.com" {
		t.Fatalf("organization: %+v, %v", org, err)
	}
	idp, err := c.CreateOneTimePIN(ctx, account)
	if err != nil || idp.Type != "onetimepin" || idp.ID == "" {
		t.Fatalf("OTP: %+v, %v", idp, err)
	}
	providers, err := c.IdentityProviders(ctx, account)
	if err != nil || len(providers) != 1 || providers[0] != idp {
		t.Fatalf("providers: %+v, %v", providers, err)
	}
	spec := cloudflare.AccessPolicySpec{Name: "family", Decision: "allow", Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}, {EmailDomain: &cloudflare.AccessDomain{Domain: "example.org"}}, {Group: &cloudflare.AccessGroup{ID: accessID}}}}
	p, err := c.CreateAccessPolicy(ctx, account, spec)
	if err != nil || p.ID == "" || p.Reusable == nil || !*p.Reusable || !reflect.DeepEqual(p.Include, spec.Include) {
		t.Fatalf("policy: %+v, %v", p, err)
	}
	p2, err := c.AccessPolicy(ctx, account, p.ID)
	if err != nil || p2.ID != p.ID {
		t.Fatalf("get policy: %+v, %v", p2, err)
	}
	spec.Name = "changed"
	p2, err = c.UpdateAccessPolicy(ctx, account, p.ID, spec)
	if err != nil || p2.Name != "changed" {
		t.Fatalf("update policy: %+v, %v", p2, err)
	}
	policies, err := c.AccessPolicies(ctx, account)
	if err != nil || len(policies) != 1 || policies[0].ID != p.ID {
		t.Fatalf("policies: %+v, %v", policies, err)
	}
	appSpec := cloudflare.AccessAppSpec{Name: "web", Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: "a.example.com"}}, AllowedIDPs: []string{idp.ID}, AutoRedirectToIdentity: true, SessionDuration: "0s", Policies: []cloudflare.AccessPolicyLink{{ID: p.ID, Precedence: 1}}}
	app, err := c.CreateAccessApp(ctx, account, appSpec)
	if err != nil || app.ID == "" || app.AUD == "" || !reflect.DeepEqual(app.Policies, appSpec.Policies) || app.SessionDuration != "0s" || len(app.Unsupported) != 0 {
		t.Fatalf("app: %+v, %v", app, err)
	}
	var savedApp map[string]json.RawMessage
	if err := json.Unmarshal(f.Snapshot().Apps[app.ID], &savedApp); err != nil {
		t.Fatal(err)
	}
	if string(savedApp["allow_authenticate_via_warp"]) != "false" {
		t.Fatal("fake did not echo explicit false WARP authentication")
	}
	got, err := c.AccessApp(ctx, account, app.ID)
	if err != nil || got.AUD != app.AUD || len(got.Unsupported) != 0 {
		t.Fatalf("get app: %+v, %v", got, err)
	}
	appSpec.Name = "takeover"
	got, err = c.UpdateAccessApp(ctx, account, app.ID, appSpec)
	if err != nil || got.ID != app.ID || got.AUD != app.AUD || got.Name != "takeover" || len(got.Unsupported) != 0 {
		t.Fatalf("update app: %+v, %v", got, err)
	}
	apps, err := c.AccessApps(ctx, account)
	if err != nil || len(apps) != 1 || apps[0].Policies[0].ID != p.ID || len(apps[0].Unsupported) != 0 {
		t.Fatalf("apps: %+v, %v", apps, err)
	}
	if err := c.RevokeAccessTokens(ctx, account, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteAccessApp(ctx, account, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteAccessPolicy(ctx, account, p.ID); err != nil {
		t.Fatal(err)
	}
	base := "/accounts/acct/access/"
	var writes []call
	callsMu.Lock()
	for _, v := range calls {
		if v.method != "GET" {
			writes = append(writes, v)
		}
	}
	callsMu.Unlock()
	want := []call{{"POST", base + "identity_providers", nil}, {"POST", base + "policies", nil}, {"PUT", base + "policies/" + p.ID, nil}, {"POST", base + "apps", nil}, {"PUT", base + "apps/" + app.ID, nil}, {"POST", base + "apps/" + app.ID + "/revoke_tokens", nil}, {"DELETE", base + "apps/" + app.ID, nil}, {"DELETE", base + "policies/" + p.ID, nil}}
	if len(writes) != len(want) {
		t.Fatalf("writes: %+v", writes)
	}
	for i, v := range writes {
		if v.method != want[i].method || v.path != want[i].path {
			t.Fatalf("call %d: %+v", i, v)
		}
	}
	assertSameJSON(t, []byte(`{"name":"One-time PIN","type":"onetimepin","config":{}}`), writes[0].body)
	assertSameJSON(t, []byte(`{"name":"family","decision":"allow","include":[{"email":{"email":"a@example.com"}},{"email_domain":{"domain":"example.org"}},{"group":{"id":"`+accessID+`"}}]}`), writes[1].body)
	appWire := `{"name":"takeover","type":"self_hosted","destinations":[{"type":"public","uri":"a.example.com"}],"allowed_idps":["` + idp.ID + `"],"auto_redirect_to_identity":true,"allow_authenticate_via_warp":false,"session_duration":"0s","policies":[{"id":"` + p.ID + `","precedence":1}]}`
	assertSameJSON(t, []byte(appWire), writes[4].body)
	assertSameJSON(t, []byte(strings.Replace(appWire, `"takeover"`, `"web"`, 1)), writes[3].body)
	for _, v := range writes[5:] {
		if len(v.body) != 0 {
			t.Fatalf("unexpected write payload: %s", v.body)
		}
	}
	// Reusable evidence must come from the response, never the fact that POST succeeded.
	bad := accessServer(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"success":true,"result":{"id":"`+accessID+`","name":"family","decision":"allow","include":[{"email":{"email":"a@example.com"}}]}}`)
	})
	if _, err := bad.CreateAccessPolicy(ctx, account, spec); err == nil {
		t.Fatal("accepted missing reusable evidence")
	}
	var escaped atomic.Value
	escapeClient := accessServer(t, func(w http.ResponseWriter, r *http.Request) {
		escaped.Store(r.URL.EscapedPath())
		fmt.Fprintf(w, `{"success":true,"result":%s}`, appJSON)
	})
	if _, err := escapeClient.AccessApp(ctx, "acct/ space", "id/?#"); err == nil {
		t.Fatal("accepted a response for another requested ID")
	}
	if escaped.Load() != nil {
		t.Fatalf("invalid item target reached HTTP: %s", escaped.Load())
	}
	onePolicy := []cloudflare.AccessPolicyLink{{ID: accessID, Precedence: 1}}
	oneDestination := []cloudflare.AccessDestination{{Type: "public", URI: "a.example.com"}}
	const policiesJSON = `,"policies":[{"id":"` + accessID + `","precedence":1}]`
	const destinationsJSON = `,"destinations":[{"type":"public","uri":"a.example.com"}]`
	for _, tc := range []struct {
		name, old, new string
		policies       []cloudflare.AccessPolicyLink
		destinations   []cloudflare.AccessDestination
		unsupported    []string
	}{
		{"populated lists", "", "", onePolicy, oneDestination, nil},
		{"policies absent", policiesJSON, "", nil, oneDestination, []string{"policies"}},
		{"policies null", policiesJSON, `,"policies":null`, nil, oneDestination, []string{"policies"}},
		{"policies empty", policiesJSON, `,"policies":[]`, []cloudflare.AccessPolicyLink{}, oneDestination, nil},
		{"destinations absent", destinationsJSON, "", onePolicy, nil, []string{"destinations"}},
		{"destinations null", destinationsJSON, `,"destinations":null`, onePolicy, nil, []string{"destinations"}},
		{"destinations empty", destinationsJSON, `,"destinations":[]`, onePolicy, []cloudflare.AccessDestination{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(appJSON, tc.old) {
				t.Fatalf("the application has no %s", tc.old)
			}
			c := accessServer(t, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"success":true,"result":%s}`, strings.Replace(appJSON, tc.old, tc.new, 1))
			})
			got, err := c.AccessApp(ctx, account, accessID)
			if err != nil {
				t.Fatal(err)
			}
			// DeepEqual tells a nil list from an empty one.
			if !reflect.DeepEqual(got.Policies, tc.policies) || !reflect.DeepEqual(got.Destinations, tc.destinations) || !reflect.DeepEqual(got.Unsupported, tc.unsupported) {
				t.Errorf("policies %#v, destinations %#v, unsupported %q", got.Policies, got.Destinations, got.Unsupported)
			}
		})
	}
}

func TestAccessClientRequiresCompleteInventory(t *testing.T) {
	for _, kind := range []string{"identity_providers", "policies", "apps"} {
		t.Run(kind, func(t *testing.T) {
			var count atomic.Int32
			c := accessServer(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.Count(r.URL.Path, "/") == 4 {
					count.Add(1)
					page := r.URL.Query().Get("page")
					id := accessID
					if page == "2" {
						id = "f174e90a-fafe-4643-bbbc-4a0ed4fc8416"
					}
					fmt.Fprintf(w, `{"success":true,"result":[{"id":%q,"type":"onetimepin"}],"result_info":{"page":%s,"per_page":1,"count":1,"total_count":2,"total_pages":2}}`, id, page)
					return
				}
				id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
				raw := policyJSON
				if kind == "apps" {
					raw = appJSON
				}
				fmt.Fprintf(w, `{"success":true,"result":%s}`, strings.ReplaceAll(raw, accessID, id))
			})
			n, err := listAccess(context.Background(), c, kind)
			if err != nil || n != 2 || count.Load() != 2 {
				t.Fatalf("paged inventory: %d, %v, calls %d", n, err, count.Load())
			}
			for _, raw := range []string{`{"success":true}`, `{"success":true,"result":null}`, `{"success":true,"result":{}}`, `{"result":[]}`, `{"success":true,"result":[],"result_info":{"page":1,"per_page":100,"count":0,"total_count":1,"total_pages":1}}`, `{"success":true,"result":[{"id":"bad/id"}],"result_info":{"page":1,"per_page":1,"count":1,"total_count":1,"total_pages":1}}`, `{"success":true,"result":[{"id":"` + accessID + `"}],"result_info":{"page":1,"per_page":1,"count":1,"total_count":2,"total_pages":2}}`} {
				bad := accessServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, raw) })
				if _, err := listAccess(context.Background(), bad, kind); err == nil {
					t.Fatalf("accepted incomplete inventory: %s", raw)
				}
			}
		})
	}
	for _, include := range []string{`[{"email":{"email":"a@example.com"},"group":{"id":"` + accessID + `"}}]`, `[{}]`} {
		raw := strings.Replace(policyJSON, `[{"email":{"email":"a@example.com"}}]`, include, 1)
		c := accessServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"success":true,"result":%s}`, raw) })
		if _, err := c.AccessPolicy(context.Background(), "acct", accessID); err == nil {
			t.Fatalf("ignored selector: %s", include)
		}
	}
}

func listAccess(ctx context.Context, c *cloudflare.Client, kind string) (int, error) {
	switch kind {
	case "apps":
		v, e := c.AccessApps(ctx, "acct")
		return len(v), e
	case "policies":
		v, e := c.AccessPolicies(ctx, "acct")
		return len(v), e
	default:
		v, e := c.IdentityProviders(ctx, "acct")
		return len(v), e
	}
}

type accessTransport func(*http.Request) (*http.Response, error)

func (f accessTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAccessClientErrorsHideCredentials(t *testing.T) {
	ctx := context.Background()
	c := &cloudflare.Client{Token: token, HTTP: &http.Client{Transport: accessTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("transport " + token + " RESPONSE-CONTENT")
	})}}
	_, err := c.Organization(ctx, "acct")
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "RESPONSE-CONTENT") {
		t.Fatalf("unsafe transport error: %v", err)
	}
	for _, status := range []int{200, 403, 500} {
		c := accessServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"success":false,"errors":[{"code":10000,"message":%q}],"result":%q}`, token+" RESPONSE-CONTENT", token)
		})
		_, err := c.Organization(ctx, "acct")
		if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "RESPONSE-CONTENT") {
			t.Fatalf("unsafe response error: %v", err)
		}
		var api *cloudflare.APIError
		if !errors.As(err, &api) || api.Status != status || cloudflare.Refused(err) != (status < 500) {
			t.Fatalf("lost API error classification: %v", err)
		}
	}
}

func TestAccessNamesSeparateScopes(t *testing.T) {
	a, b := scope.ID{Project: "demo", Environment: "dev"}, scope.ID{Project: "demo", Environment: "prod"}
	for _, kind := range []string{"app", "policy"} {
		key := "family"
		if kind == "app" {
			key = "a.example.com"
		}
		name := cloudflare.AccessName(a, kind, key)
		if name != "kedgr:demo/dev:"+kind+":"+key || name == cloudflare.AccessName(b, kind, key) {
			t.Fatalf("name = %q", name)
		}
		if got, ok := cloudflare.AccessManagedBy(name); !ok || got != a {
			t.Fatalf("owner = %+v, %v", got, ok)
		}
	}
	for _, name := range []string{"kedgr:demo/dev", "kedgr:demo/dev:app:", "kedgr:demo/dev:policy:family:extra", "kedgr:demo/dev:other:family", "kedgr:demo/:policy:family", "xkedgr:demo/dev:policy:family", "kedgr:demo/dev:app:bad/host"} {
		if _, ok := cloudflare.AccessManagedBy(name); ok {
			t.Fatalf("accepted malformed mark %q", name)
		}
	}
	long := scope.ID{Project: strings.Repeat("p", 63), Environment: strings.Repeat("e", 63)}
	key := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	name := cloudflare.AccessName(long, "app", key)
	if len(name) > 350 || name == "" || name != cloudflare.AccessName(long, "app", key) || name == cloudflare.AccessName(long, "app", key[:len(key)-1]+"x") {
		t.Fatalf("unbounded or ambiguous name: %q", name)
	}
	if got, ok := cloudflare.AccessManagedBy(name); !ok || got != long {
		t.Fatalf("bounded owner = %+v, %v", got, ok)
	}
}

func TestRuleAccessGuardRoundTrip(t *testing.T) {
	var rule cloudflare.Rule
	raw := []byte(`{"hostname":"a.example.com","service":"http://web:80","path":"/api","custom":{"keep":true},"originRequest":{"connectTimeout":30,"httpHostHeader":"private"}}`)
	if err := json.Unmarshal(raw, &rule); err != nil {
		t.Fatal(err)
	}
	if guard, err := rule.AccessGuard(); err != nil || guard != nil {
		t.Fatalf("absent guard: %+v, %v", guard, err)
	}
	guard := &cloudflare.AccessGuard{Required: true, TeamName: "fixture", AudTag: []string{"audience"}}
	added, err := rule.WithAccessGuard(guard)
	if err != nil {
		t.Fatal(err)
	}
	got, err := added.AccessGuard()
	if err != nil || !reflect.DeepEqual(got, guard) {
		t.Fatalf("guard: %+v, %v", got, err)
	}
	disabled := *guard
	disabled.Required = false
	disabledRule, err := added.WithAccessGuard(&disabled)
	if err != nil {
		t.Fatalf("explicitly disabled guard: %v", err)
	}
	if observed, err := disabledRule.AccessGuard(); err != nil || observed == nil || observed.Required {
		t.Fatalf("lost explicit disabled guard: %+v, %v", observed, err)
	}
	original, _ := json.Marshal(rule)
	assertSameJSON(t, raw, original)
	guard.AudTag[0] = "other"
	replaced, err := added.WithAccessGuard(guard)
	if err != nil {
		t.Fatal(err)
	}
	previous, _ := added.AccessGuard()
	if previous.AudTag[0] != "audience" {
		t.Fatal("mutated original origin object")
	}
	removed, err := replaced.WithAccessGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, _ := json.Marshal(removed)
	assertSameJSON(t, raw, restored)
	solo := cloudflare.Rule{Service: "http://web"}
	solo, err = solo.WithAccessGuard(guard)
	if err != nil {
		t.Fatal(err)
	}
	solo, err = solo.WithAccessGuard(nil)
	if err != nil || len(solo.Extra) != 0 {
		t.Fatal("did not remove emptied origin object")
	}
	for _, origin := range []string{`null`, `[]`, `"bad"`, `{"access":null}`, `{"access":{}}`, `{"access":{"required":true,"teamName":"bad.domain","audTag":["audience"]}}`} {
		r := cloudflare.Rule{Extra: map[string]json.RawMessage{"originRequest": json.RawMessage(origin)}}
		if _, err := r.AccessGuard(); err == nil {
			t.Fatalf("accepted malformed guard/origin %s", origin)
		}
		if origin == `null` || origin == `[]` || origin == `"bad"` {
			if _, err := r.WithAccessGuard(guard); err == nil {
				t.Fatal("replaced malformed origin")
			}
		}
	}
}

func TestOrganizationTeamAndSession(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	org, err := c.Organization(ctx, "acct")
	if err != nil {
		t.Fatal(err)
	}
	team, err := org.TeamName()
	if err != nil || team != "fixture" || org.SessionDuration != "24h" {
		t.Fatalf("organization = %+v, team %q, %v", org, team, err)
	}
	for _, session := range []string{"", "0s", "2h45m"} {
		f.SetOrganization("team.cloudflareaccess.com", session)
		if _, err := c.Organization(ctx, "acct"); err != nil {
			t.Fatalf("session %q: %v", session, err)
		}
	}
	idp, err := c.CreateOneTimePIN(ctx, "acct")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := c.CreateAccessPolicy(ctx, "acct", cloudflare.AccessPolicySpec{Name: "family", Decision: "allow", Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	app, err := c.CreateAccessApp(ctx, "acct", cloudflare.AccessAppSpec{Name: "immediate", Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: "immediate.example.com"}}, AllowedIDPs: []string{idp.ID}, Policies: []cloudflare.AccessPolicyLink{{ID: policy.ID, Precedence: 1}}, SessionDuration: "0s"})
	if err != nil || app.SessionDuration != "0s" {
		t.Fatalf("immediate application session: %+v, %v", app, err)
	}
	for _, domain := range []string{"", "other.com", "https://team.cloudflareaccess.com", "x.y.cloudflareaccess.com", "-bad.cloudflareaccess.com", "bad-.cloudflareaccess.com"} {
		if _, err := (cloudflare.Organization{AuthDomain: domain}).TeamName(); err == nil {
			t.Fatalf("accepted domain %q", domain)
		}
	}
	f.SetOrganization("fixture.cloudflareaccess.com", "nonsense")
	if _, err := c.Organization(ctx, "acct"); err == nil {
		t.Fatal("accepted malformed global session")
	}
	f.SetOrganization("", "")
	if _, err := c.Organization(ctx, "acct"); err == nil {
		t.Fatal("absent organization succeeded")
	}
}
