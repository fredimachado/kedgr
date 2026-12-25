package cloudflare_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

// retiringID is the managed token a supplied token would displace. The fake's manual token has another ID.
const retiringID = "30000000000000000000000000000001"

const (
	userVerify    = "/user/tokens/verify"
	accountVerify = "/accounts/acct/tokens/verify"
	accessBase    = "/accounts/acct/access/"
)

type cannedAnswer struct {
	status int
	body   string // the target, for a redirect status
}

// manualEnv is the shared fake behind a server that logs every request and can answer a path with canned bytes.
type manualEnv struct {
	fake   *cftest.Fake
	client *cloudflare.Client
	canned map[string]cannedAnswer // by path without /client/v4; set before the call under test

	mu       sync.Mutex
	requests []string // "METHOD path?query"
}

func newManualEnv(t *testing.T) *manualEnv {
	t.Helper()
	e := &manualEnv{fake: cftest.New(token, "acct"), canned: map[string]cannedAnswer{}}
	handler := e.fake.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/client/v4")
		e.mu.Lock()
		e.requests = append(e.requests, r.Method+" "+path+"?"+r.URL.RawQuery)
		e.mu.Unlock()
		if a, ok := e.canned[path]; ok {
			if a.status >= 300 && a.status < 400 {
				w.Header().Set("Location", a.body)
			}
			w.WriteHeader(a.status)
			_, _ = io.WriteString(w, a.body)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	e.client = &cloudflare.Client{BaseURL: srv.URL + "/client/v4", Token: token}
	return e
}

// paths returns the path of each request in order, and fails the test when one was not a GET.
func (e *manualEnv) paths(t *testing.T) []string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, r := range e.requests {
		method, target, _ := strings.Cut(r, " ")
		if method != http.MethodGet {
			t.Errorf("the check sent %s", r)
		}
		path, _, _ := strings.Cut(target, "?")
		out = append(out, path)
	}
	return out
}

// sent reports whether request, as "METHOD path?query", was sent.
func (e *manualEnv) sent(request string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Contains(e.requests, request)
}

// requireCredentialError checks the error's kind and that its text holds neither the token nor an ID of either token.
func requireCredentialError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	for _, private := range []string{token, cftest.ManualTokenID, retiringID, "body-sentinel"} {
		if strings.Contains(err.Error(), private) {
			t.Fatalf("error text holds %q: %q", private, err.Error())
		}
	}
}

func verified(result string) cannedAnswer {
	return cannedAnswer{http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":` + result + `}`}
}

func TestCheckManualCredentialIdentity(t *testing.T) {
	ctx := context.Background()
	reads := cloudflare.CredentialReads{AccountID: "acct"}
	refusedUser := cannedAnswer{http.StatusUnauthorized, `{"success":false,"errors":[{"code":1000,"message":"body-sentinel"}]}`}
	malformed := cannedAnswer{http.StatusBadRequest, `{"success":false,"errors":[{"code":6003,"message":"body-sentinel"}]}`}
	const good = `{"id":"` + cftest.ManualTokenID + `","status":"active"}`
	const tunnels = "/accounts/acct/cfd_tunnel"

	for _, tc := range []struct {
		name     string
		canned   map[string]cannedAnswer
		retiring string
		want     error
		paths    []string
	}{
		{name: "user token", paths: []string{userVerify, tunnels}},
		{name: "account token", canned: map[string]cannedAnswer{userVerify: refusedUser}, paths: []string{userVerify, accountVerify, tunnels}},
		{name: "unrelated members are ignored", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"` + cftest.ManualTokenID + `","status":"active","expires_on":"soon","extra":{"a":1}}`)}, paths: []string{userVerify, tunnels}},
		{name: "retiring user token", retiring: cftest.ManualTokenID, want: cloudflare.ErrRetiringToken, paths: []string{userVerify}},
		{name: "retiring account token", retiring: cftest.ManualTokenID, canned: map[string]cannedAnswer{userVerify: refusedUser}, want: cloudflare.ErrRetiringToken, paths: []string{userVerify, accountVerify}},
		{name: "disabled", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"` + cftest.ManualTokenID + `","status":"disabled"}`)}, want: cloudflare.ErrTokenInactive, paths: []string{userVerify}},
		{name: "expired", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"` + cftest.ManualTokenID + `","status":"expired"}`)}, want: cloudflare.ErrTokenInactive, paths: []string{userVerify}},
		{name: "unknown status", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"` + cftest.ManualTokenID + `","status":"body-sentinel"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "missing status", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"` + cftest.ManualTokenID + `"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "null status", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"` + cftest.ManualTokenID + `","status":null}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "missing ID", canned: map[string]cannedAnswer{userVerify: verified(`{"status":"active"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "null ID", canned: map[string]cannedAnswer{userVerify: verified(`{"id":null,"status":"active"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "mistyped ID", canned: map[string]cannedAnswer{userVerify: verified(`{"id":7,"status":"active"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "mis-cased ID", canned: map[string]cannedAnswer{userVerify: verified(`{"ID":"` + cftest.ManualTokenID + `","status":"active"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "repeated ID", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"` + retiringID + `","id":"` + cftest.ManualTokenID + `","status":"active"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "invalid ID", canned: map[string]cannedAnswer{userVerify: verified(`{"id":"body-sentinel/1","status":"active"}`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "null result", canned: map[string]cannedAnswer{userVerify: verified(`null`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "list result", canned: map[string]cannedAnswer{userVerify: verified(`[` + good + `]`)}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "omitted result", canned: map[string]cannedAnswer{userVerify: {http.StatusOK, `{"success":true}`}}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "not JSON", canned: map[string]cannedAnswer{userVerify: {http.StatusOK, `body-sentinel`}}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "rejected by both endpoints", canned: map[string]cannedAnswer{userVerify: refusedUser, accountVerify: refusedUser}, want: cloudflare.ErrAuthRejected, paths: []string{userVerify, accountVerify}},
		{name: "malformed token", canned: map[string]cannedAnswer{userVerify: malformed, accountVerify: malformed}, want: cloudflare.ErrAuthRejected, paths: []string{userVerify, accountVerify}},
		{name: "malformed token without an envelope", canned: map[string]cannedAnswer{userVerify: {http.StatusBadRequest, `body-sentinel`}}, want: cloudflare.ErrAuthRejected, paths: []string{userVerify}},
		{name: "redirect", canned: map[string]cannedAnswer{userVerify: {http.StatusFound, `body-sentinel`}}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify}},
		{name: "failed envelope from both endpoints", canned: map[string]cannedAnswer{userVerify: {http.StatusOK, `{"success":false,"result":` + good + `}`}, accountVerify: {http.StatusOK, `{"success":false,"result":` + good + `}`}}, want: cloudflare.ErrInvalidProviderData, paths: []string{userVerify, accountVerify}},
		{name: "rate limited", canned: map[string]cannedAnswer{userVerify: {http.StatusTooManyRequests, ``}}, want: cloudflare.ErrProviderUnavailable, paths: []string{userVerify}},
		{name: "server error", canned: map[string]cannedAnswer{userVerify: {http.StatusBadGateway, `body-sentinel`}}, want: cloudflare.ErrProviderUnavailable, paths: []string{userVerify}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newManualEnv(t)
			e.canned = tc.canned
			if tc.retiring == "" {
				tc.retiring = retiringID
			}
			err := e.client.CheckManualCredential(ctx, reads, "", tc.retiring)
			if tc.want == nil && err != nil {
				t.Fatal(err)
			}
			if tc.want != nil {
				requireCredentialError(t, err, tc.want)
				if refused := errors.Is(tc.want, cloudflare.ErrAuthRejected) || errors.Is(tc.want, cloudflare.ErrTokenInactive); errors.Is(err, cloudflare.ErrAuthRejected) != refused {
					t.Fatalf("rejected token %t, want %t: %v", !refused, refused, err)
				}
			}
			if got := e.paths(t); !slices.Equal(got, tc.paths) {
				t.Fatalf("requests %v, want %v", got, tc.paths)
			}
		})
	}

	t.Run("wrong bearer", func(t *testing.T) {
		e := newManualEnv(t)
		e.client.Token = "body-sentinel"
		requireCredentialError(t, e.client.CheckManualCredential(ctx, reads, "", retiringID), cloudflare.ErrPermissionRefused)
	})

	for _, tc := range []struct {
		name     string
		reads    cloudflare.CredentialReads
		retiring string
	}{
		{"no account", cloudflare.CredentialReads{}, retiringID},
		{"no retiring ID", reads, ""},
		{"empty zone ID", cloudflare.CredentialReads{AccountID: "acct", ZoneIDs: []string{""}}, retiringID},
		{"unusable zone ID", cloudflare.CredentialReads{AccountID: "acct", ZoneIDs: []string{"a/b"}}, retiringID},
	} {
		t.Run(tc.name+" sends nothing", func(t *testing.T) {
			e := newManualEnv(t)
			if err := e.client.CheckManualCredential(ctx, tc.reads, "", tc.retiring); err == nil {
				t.Fatal("accepted")
			}
			if got := e.paths(t); len(got) != 0 {
				t.Fatalf("requests %v", got)
			}
		})
	}
}

func TestCheckManualCredentialReads(t *testing.T) {
	ctx := context.Background()
	dnsPath := func(zone string) string { return "/zones/" + zone + "/dns_records" }
	const tunnels = "/accounts/acct/cfd_tunnel"
	accessPaths := []string{accessBase + "organizations", accessBase + "identity_providers", accessBase + "policies", accessBase + "apps"}

	t.Run("tunnel filter follows the applied name", func(t *testing.T) {
		for tunnel, query := range map[string]string{"shop-prod": "is_deleted=false&name=shop-prod", "": "is_deleted=false&per_page=1"} {
			e := newManualEnv(t)
			if err := e.client.CheckManualCredential(ctx, cloudflare.CredentialReads{AccountID: "acct"}, tunnel, retiringID); err != nil {
				t.Fatalf("tunnel %q: %v", tunnel, err)
			}
			if !e.sent("GET " + tunnels + "?" + query) {
				t.Errorf("tunnel %q: the tunnel list was not read with %s", tunnel, query)
			}
			if got, want := e.paths(t), []string{userVerify, tunnels}; !slices.Equal(got, want) {
				t.Errorf("tunnel %q: requests %v, want only %v", tunnel, got, want)
			}
		}
	})

	t.Run("every required zone and Access kind is read once", func(t *testing.T) {
		e := newManualEnv(t)
		// The last zone is on the second page of the account's list.
		var ids []string
		for i := range 60 {
			ids = append(ids, e.fake.AddZone(fmt.Sprintf("zone%02d.example", i)))
		}
		first, last := ids[0], ids[59]
		seedAccessPair(t, e.client, "seed.example")
		e.fake.OmitFromLists("apps", "destinations", "policies")
		e.fake.OmitFromLists("policies", "name")
		e.mu.Lock()
		e.requests = nil
		e.mu.Unlock()
		seeded := len(e.fake.Snapshot().Writes)
		reads := cloudflare.CredentialReads{AccountID: "acct", ZoneIDs: []string{last, first, last}, Access: true}
		if err := e.client.CheckManualCredential(ctx, reads, "shop-prod", retiringID); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(reads.ZoneIDs, []string{last, first, last}) {
			t.Errorf("the check changed its caller's zones: %v", reads.ZoneIDs)
		}
		want := append([]string{userVerify, tunnels, "/zones", "/zones", dnsPath(first), dnsPath(last)}, accessPaths...)
		if got := e.paths(t); !slices.Equal(got, want) {
			t.Errorf("requests %v, want %v", got, want)
		}
		if want := "GET " + dnsPath(last) + "?name=zone59.example&per_page=100"; !e.sent(want) {
			t.Errorf("no request %s", want)
		}
		if writes := e.fake.Snapshot().Writes[seeded:]; len(writes) != 0 {
			t.Errorf("the check changed Cloudflare: %+v", writes)
		}
	})

	zoneRow := func(id, account string) string {
		return `{"id":"` + id + `","name":"example.com","status":"active","account":{"id":"` + account + `"}}`
	}
	zoneList := func(total int, rows ...string) cannedAnswer {
		return cannedAnswer{http.StatusOK, fmt.Sprintf(`{"success":true,"result":[%s],"result_info":{"page":1,"per_page":50,"count":%d,"total_count":%d}}`, strings.Join(rows, ","), len(rows), total)}
	}
	ok := func(result string) cannedAnswer {
		return cannedAnswer{http.StatusOK, `{"success":true,"result":` + result + `}`}
	}
	refused := cannedAnswer{http.StatusForbidden, `{"success":false,"errors":[{"code":10000,"message":"body-sentinel"}]}`}

	for _, tc := range []struct {
		name  string
		setup func(e *manualEnv, a, b string)
		want  error
	}{
		{"tunnel read refused", func(e *manualEnv, _, _ string) { e.canned[tunnels] = refused }, cloudflare.ErrPermissionRefused},
		{"tunnel list null", func(e *manualEnv, _, _ string) { e.canned[tunnels] = ok(`null`) }, cloudflare.ErrInvalidProviderData},
		{"zone list refused", func(e *manualEnv, _, _ string) { e.canned["/zones"] = refused }, cloudflare.ErrPermissionRefused},
		{"one zone not visible", func(e *manualEnv, a, _ string) { e.canned["/zones"] = zoneList(1, zoneRow(a, "acct")) }, cloudflare.ErrPermissionRefused},
		{"zone of another account", func(e *manualEnv, a, _ string) { e.canned["/zones"] = zoneList(1, zoneRow(a, "other")) }, cloudflare.ErrInvalidProviderData},
		{"zone list incomplete", func(e *manualEnv, a, b string) {
			e.canned["/zones"] = zoneList(3, zoneRow(a, "acct"), zoneRow(b, "acct"))
		}, cloudflare.ErrInvalidProviderData},
		{"zone list without page data", func(e *manualEnv, a, b string) {
			e.canned["/zones"] = ok(`[` + zoneRow(a, "acct") + `,` + zoneRow(b, "acct") + `]`)
		}, cloudflare.ErrInvalidProviderData},
		{"first zone's records refused", func(e *manualEnv, a, _ string) { e.canned[dnsPath(a)] = refused }, cloudflare.ErrPermissionRefused},
		{"second zone's records refused", func(e *manualEnv, _, b string) { e.canned[dnsPath(b)] = refused }, cloudflare.ErrPermissionRefused},
		{"records null", func(e *manualEnv, _, b string) { e.canned[dnsPath(b)] = ok(`null`) }, cloudflare.ErrInvalidProviderData},
		{"records omitted", func(e *manualEnv, _, b string) {
			e.canned[dnsPath(b)] = cannedAnswer{http.StatusOK, `{"success":true}`}
		}, cloudflare.ErrInvalidProviderData},
		{"records not a list", func(e *manualEnv, _, b string) { e.canned[dnsPath(b)] = ok(`{}`) }, cloudflare.ErrInvalidProviderData},
		{"records unavailable", func(e *manualEnv, _, b string) {
			e.canned[dnsPath(b)] = cannedAnswer{http.StatusServiceUnavailable, `body-sentinel`}
		}, cloudflare.ErrProviderUnavailable},
		{"organization missing", func(e *manualEnv, _, _ string) { e.fake.SetOrganization("", "") }, cloudflare.ErrAccessOrganizationMissing},
		{"organization refused", func(e *manualEnv, _, _ string) { e.canned[accessPaths[0]] = refused }, cloudflare.ErrAccessOrganizationsRefused},
		{"identity providers refused", func(e *manualEnv, _, _ string) { e.canned[accessPaths[1]] = refused }, cloudflare.ErrAccessOrganizationsRefused},
		{"policies refused", func(e *manualEnv, _, _ string) { e.canned[accessPaths[2]] = refused }, cloudflare.ErrAccessAppsRefused},
		{"applications refused", func(e *manualEnv, _, _ string) { e.canned[accessPaths[3]] = refused }, cloudflare.ErrAccessAppsRefused},
		{"applications null", func(e *manualEnv, _, _ string) { e.canned[accessPaths[3]] = ok(`null`) }, cloudflare.ErrAccessUnavailable},
		{"policies incomplete", func(e *manualEnv, _, _ string) {
			e.canned[accessPaths[2]] = cannedAnswer{http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":100,"count":0,"total_count":1}}`}
		}, cloudflare.ErrAccessUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newManualEnv(t)
			a, b := e.fake.AddZone("example.com"), e.fake.AddZone("example.org")
			reads := cloudflare.CredentialReads{AccountID: "acct", ZoneIDs: []string{a, b}, Access: true}
			tc.setup(e, a, b)
			requireCredentialError(t, e.client.CheckManualCredential(ctx, reads, "shop-prod", retiringID), tc.want)
			e.paths(t)
		})
	}
}

func TestCheckManualCredentialDeadline(t *testing.T) {
	reads := cloudflare.CredentialReads{AccountID: "acct", ZoneIDs: []string{"zone-1"}, Access: true}
	answers := map[string]string{
		userVerify:                  `{"success":true,"result":{"id":"` + cftest.ManualTokenID + `","status":"active"}}`,
		"/accounts/acct/cfd_tunnel": `{"success":true,"result":[]}`,
		"/zones":                    `{"success":true,"result":[{"id":"zone-1","name":"example.com","status":"active","account":{"id":"acct"}}],"result_info":{"page":1,"per_page":50,"count":1,"total_count":1}}`,
	}
	for _, tc := range []struct {
		name        string
		cancelAfter time.Duration // 0 leaves only the caller's 10 s budget
		took        time.Duration
		requests    int // 0 when the count is not the point
	}{
		{name: "one budget covers the whole pass", took: 10 * time.Second},
		{name: "cancellation ends the pass", cancelAfter: time.Second, took: time.Second, requests: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				requests := 0
				// Each answer takes 3 s, so no single request reaches the budget.
				client := &cloudflare.Client{BaseURL: "https://api.cloudflare.test", Token: token, HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					requests++
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-time.After(3 * time.Second):
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: nopCloserString(answers[r.URL.Path])}, nil
				})}}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if tc.cancelAfter != 0 {
					time.AfterFunc(tc.cancelAfter, cancel)
				}
				start := time.Now()
				requireCredentialError(t, client.CheckManualCredential(ctx, reads, "shop-prod", retiringID), cloudflare.ErrProviderUnavailable)
				if took := time.Since(start); took != tc.took {
					t.Fatalf("the check took %s, want %s", took, tc.took)
				}
				if tc.requests != 0 && requests != tc.requests {
					t.Fatalf("the check sent %d requests, want %d", requests, tc.requests)
				}
			})
		})
	}

	t.Run("a redirect is refused", func(t *testing.T) {
		for _, path := range []string{userVerify, "/accounts/acct/cfd_tunnel", "/zones", accessBase + "apps"} {
			e := newManualEnv(t)
			zone := e.fake.AddZone("example.com")
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s: redirect followed", path) }))
			t.Cleanup(target.Close)
			e.canned[path] = cannedAnswer{http.StatusTemporaryRedirect, target.URL}
			err := e.client.CheckManualCredential(context.Background(), cloudflare.CredentialReads{AccountID: "acct", ZoneIDs: []string{zone}, Access: true}, "", retiringID)
			if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), target.URL) {
				t.Fatalf("%s: redirect answer gave %v", path, err)
			}
		}
	})
}
