package cloudflare_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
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
		{"policies not found", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/policies", 404) }, cloudflare.ErrAccessUnavailable, 404},
		{"apps forbidden", func(f *cftest.Fake, _ string) { f.FailRequests("GET", "/accounts/acct/access/apps", 403) }, cloudflare.ErrAccessAppsRefused, 403},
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
			inv, err := c.AccessInventory(ctx, "acct")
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
					len(inv.Policies) != 1 || inv.Policies[0].ID != policy.ID || len(inv.Apps) != 1 || inv.Apps[0].ID != app.ID || inv.Apps[0].AUD != app.AUD {
					t.Fatalf("inventory %+v", inv)
				}
				return
			}
			for _, kind := range kinds {
				if errors.Is(err, kind) != (kind == tc.want) {
					t.Errorf("errors.Is(%v, %v) = %v", err, kind, !(kind == tc.want))
				}
			}
			var api *cloudflare.APIError
			if got := errors.As(err, &api); got != (tc.status != 0) || got && api.Status != tc.status {
				t.Errorf("cause of %v: API error %v %+v, want status %d", err, got, api, tc.status)
			}
			if err != nil && err.Error() != tc.want.Error() {
				t.Errorf("error text %q, want the kind's fixed text %q", err, tc.want)
			}
			if inv.Organization != (cloudflare.Organization{}) || inv.Providers != nil || inv.Policies != nil || inv.Apps != nil {
				t.Errorf("failed inventory returned partial data: %+v", inv)
			}
		})
	}
}
