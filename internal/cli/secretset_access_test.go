package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
)

// accessKedgrYML is ingressKedgrYML with Cloudflare Access configured and the web role's hostname protected.
var accessKedgrYML = strings.Replace(strings.Replace(ingressKedgrYML,
	"    image: cloudflare/cloudflared:2026.11.0\n",
	"    image: cloudflare/cloudflared:2026.11.0\n    access:\n      login: [onetimepin]\n      policies:\n        family:\n          emails: [a@example.com]\n", 1),
	"          - api.example.com\n", "          - api.example.com\n        access: family\n", 1)

// accessKedgrYMLWithoutDNS is accessKedgrYML with DNS turned off.
var accessKedgrYMLWithoutDNS = strings.Replace(accessKedgrYML, "    image: cloudflare/cloudflared:2026.11.0\n", "    image: cloudflare/cloudflared:2026.11.0\n    dns: false\n", 1)

// requestLog records the method and path of each request a test Cloudflare receives.
type requestLog struct {
	mu   sync.Mutex
	seen []string
}

func (l *requestLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/client/v4"))
}

func (l *requestLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.seen)
}

func (l *requestLog) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = nil
}

// loggedCloudflare starts an in-memory Cloudflare account like fakeCloudflare, records every request it receives and
// returns a client for seeding the account outside the check.
func loggedCloudflare(t *testing.T, token string, zones ...string) (*cftest.Fake, *requestLog, *cloudflare.Client) {
	t.Helper()
	fake := cftest.New(token, "acct")
	for _, z := range zones {
		fake.AddZone(z)
	}
	handler := fake.Handler()
	log := &requestLog{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	t.Setenv("KEDGR_CLOUDFLARE_API_URL", server.URL+"/client/v4")
	return fake, log, &cloudflare.Client{BaseURL: server.URL + "/client/v4", Token: token}
}

// seedAccess creates a one-time PIN provider, a reusable policy and an application, so the check's lists have items.
func seedAccess(t *testing.T, cf *cloudflare.Client) {
	t.Helper()
	ctx := context.Background()
	idp, err := cf.CreateOneTimePIN(ctx, "acct")
	if err != nil {
		t.Fatal(err)
	}
	p, err := cf.CreateAccessPolicy(ctx, "acct", cloudflare.AccessPolicySpec{Name: "seed", Decision: "allow", Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = cf.CreateAccessApp(ctx, "acct", cloudflare.AccessAppSpec{Name: "seed", Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: "seed.example.com"}},
		AllowedIDPs: []string{idp.ID}, AutoRedirectToIdentity: true, SessionDuration: "168h", Policies: []cloudflare.AccessPolicyLink{{ID: p.ID, Precedence: 1}}})
	if err != nil {
		t.Fatal(err)
	}
}

// zoneAdvice limits DNS to zones without narrowing the account permissions: a policy has one resource scope.
const zoneAdvice = "Keep the account permissions in a policy for the whole account, and put DNS in a second policy limited to the zones with your hostnames."

func TestAccessTokenTemplatePermissions(t *testing.T) {
	tunnel := permissionGroup{"c07321b023e944ff818fec44d8203567", "edit"}
	dnsEdit := permissionGroup{"dns", "edit"}
	apps := permissionGroup{"access", "edit"}
	organizations := permissionGroup{"access_acct", "edit"}
	for _, tc := range []struct {
		name        string
		dns, access bool
		want        []permissionGroup
	}{
		{"DNS on, public", true, false, []permissionGroup{tunnel, dnsEdit}},
		{"DNS off, public", false, false, []permissionGroup{tunnel}},
		{"DNS on, Access", true, true, []permissionGroup{tunnel, dnsEdit, apps, organizations}},
		{"DNS off, Access", false, true, []permissionGroup{tunnel, apps, organizations}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := tc.dns
			m := cloudflareManifest(&dns)
			if tc.access {
				m.Ingress.Cloudflare.Access = &manifest.CloudflareAccess{Login: []string{"onetimepin"}, Policies: map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}}
			}
			g := guideFor(m, "prod", "CF_TOKEN", "", nil)
			text := guideText(g)
			link := urlLine(t, text)
			if !strings.HasPrefix(link, "https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=%5B%7B") {
				t.Fatalf("link %s is not Cloudflare's account token template with escaped permission groups", link)
			}
			if got := permissionGroups(t, link); !slices.Equal(got, tc.want) {
				t.Fatalf("permission groups %+v, want %+v", got, tc.want)
			}
			if name := parseLink(t, link).Query().Get("name"); name != "kedgr-demo-prod" {
				t.Fatalf("token name %q, want kedgr-demo-prod", name)
			}
			for _, phrase := range []string{"Access: Apps and Policies > Write", "Access: Organizations, Identity Providers, and Groups > Write", "one-time PIN"} {
				if strings.Contains(text, phrase) != tc.access {
					t.Errorf("guide mentions %q = %v, want %v:\n%s", phrase, !tc.access, tc.access, text)
				}
			}
			if strings.Contains(text, "\n"+zoneAdvice) != tc.dns || strings.Contains(text, "zones") != tc.dns {
				t.Errorf("zone advice with DNS %v:\n%s", tc.dns, text)
			}
			if strings.Contains(text, "Edit") {
				t.Errorf("guide names a permission Edit:\n%s", text)
			}
		})
	}
}

// TestCloudflareGuideMatchesPermissionTemplates keeps the guide's link and cloudflare.Permissions' token template entries
// one list: both must equal the pinned groups, and the link must stay byte for byte what Cloudflare's form reads.
func TestCloudflareGuideMatchesPermissionTemplates(t *testing.T) {
	const tunnel = `{"key":"c07321b023e944ff818fec44d8203567","type":"edit"}`
	const dnsEdit, apps, organizations = `{"key":"dns","type":"edit"}`, `{"key":"access","type":"edit"}`, `{"key":"access_acct","type":"edit"}`
	for _, tc := range []struct {
		dns, access bool
		want        []string
	}{
		{false, false, []string{tunnel}},
		{true, false, []string{tunnel, dnsEdit}},
		{false, true, []string{tunnel, apps, organizations}},
		{true, true, []string{tunnel, dnsEdit, apps, organizations}},
	} {
		want := "[" + strings.Join(tc.want, ",") + "]"
		var templates []permissionGroup
		for _, p := range cloudflare.Permissions(tc.dns, tc.access) {
			if p.TemplateKey != "" {
				templates = append(templates, permissionGroup{p.TemplateKey, p.TemplateType})
			}
		}
		got, err := json.Marshal(templates)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("dns %v, access %v: cloudflare.Permissions template entries %s, want %s", tc.dns, tc.access, got, want)
		}
		link := urlLine(t, guideText(cloudflareGuide("CF_TOKEN", "kedgr-demo-prod", tc.dns, tc.access)))
		if wantLink := "https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=" + url.QueryEscape(want) + "&name=kedgr-demo-prod"; link != wantLink {
			t.Errorf("dns %v, access %v: link\n%s\nwant\n%s", tc.dns, tc.access, link, wantLink)
		}
	}
}

func TestAccessSecretPreflightReadsOnly(t *testing.T) {
	accessGets := []string{"GET /accounts/acct/access/organizations", "GET /accounts/acct/access/identity_providers", "GET /accounts/acct/access/policies", "GET /accounts/acct/access/apps"}
	for _, dns := range []bool{true, false} {
		manifestText := map[bool]string{true: accessKedgrYML, false: accessKedgrYMLWithoutDNS}[dns]
		t.Run(map[bool]string{true: "DNS on", false: "DNS off"}[dns], func(t *testing.T) {
			fake, log, cf := loggedCloudflare(t, "right-token", "example.com")
			seedAccess(t, cf)
			// Reading a permission needs no detail, not even of an item whose list entry lacks fields.
			fake.OmitFromLists("apps", "destinations", "policies")
			fake.OmitFromLists("policies", "name")
			log.reset()
			var bodies []string
			server := recordingAgent(&bodies)
			defer server.Close()
			code, _, errout := secretSetAtTerminal(t, "right-token", server.URL, secretManifestDir(t, manifestText), "CF_TOKEN")
			if code != 0 || len(secretChanges(bodies)) != 1 {
				t.Fatalf("exit %d, agent requests %q: stderr %q", code, bodies, errout)
			}
			if !strings.Contains(errout, "checked: the token can read Cloudflare Access in account acct") {
				t.Errorf("stderr %q lacks the Access check", errout)
			}
			seen := log.all()
			access := slices.DeleteFunc(slices.Clone(seen), func(req string) bool { return !strings.Contains(req, "/access/") })
			if !slices.Equal(access, accessGets) {
				t.Errorf("Access requests %q, want one per permission family's list: %q", access, accessGets)
			}
			for _, req := range seen {
				if !strings.HasPrefix(req, "GET ") {
					t.Errorf("the check changed Cloudflare: %s", req)
				}
				if !dns && strings.HasPrefix(req, "GET /zones") {
					t.Errorf("DNS off still asked about zones: %s", req)
				}
			}
		})
	}
	t.Run("public manifest asks nothing about Access", func(t *testing.T) {
		_, log, _ := loggedCloudflare(t, "right-token", "example.com")
		var bodies []string
		server := recordingAgent(&bodies)
		defer server.Close()
		if code, _, errout := secretSetAtTerminal(t, "right-token", server.URL, secretManifestDir(t, ingressKedgrYML), "CF_TOKEN"); code != 0 {
			t.Fatalf("exit %d: %s", code, errout)
		}
		for _, req := range log.all() {
			if strings.Contains(req, "/access/") {
				t.Errorf("a manifest without Access asked %s", req)
			}
		}
	})
	appsRefusal := "not stored: the token cannot read Cloudflare Access applications and policies in account acct: it needs Account > Access: Apps and Policies > Write"
	orgRefusal := "not stored: the token cannot read the Cloudflare Zero Trust organization and identity providers in account acct: it needs Account > Access: Organizations, Identity Providers, and Groups > Write"
	for _, tc := range []struct {
		name, path string
		status     int
		refusal    string
	}{
		{"organization forbidden", "/accounts/acct/access/organizations", http.StatusForbidden, orgRefusal},
		{"providers unauthorized", "/accounts/acct/access/identity_providers", http.StatusUnauthorized, orgRefusal},
		{"policies forbidden", "/accounts/acct/access/policies", http.StatusForbidden, appsRefusal},
		{"applications forbidden", "/accounts/acct/access/apps", http.StatusForbidden, appsRefusal},
	} {
		for _, dns := range []bool{true, false} {
			t.Run(tc.name+map[bool]string{true: ", DNS on", false: ", DNS off"}[dns], func(t *testing.T) {
				fake, log, _ := loggedCloudflare(t, "right-token", "example.com")
				fake.FailRequests("GET", tc.path, tc.status)
				var calls atomic.Int32
				server := countingSecretAgent(&calls)
				defer server.Close()
				manifestText := map[bool]string{true: accessKedgrYML, false: accessKedgrYMLWithoutDNS}[dns]
				code, out, errout := secretSetAtTerminal(t, "right-token", server.URL, secretManifestDir(t, manifestText), "CF_TOKEN")
				if code != 1 || !strings.Contains(errout, tc.refusal) || calls.Load() != 0 {
					t.Fatalf("exit %d stderr %q (agent calls %d), want exit 1 with %q and no call", code, errout, calls.Load(), tc.refusal)
				}
				assertNotPrinted(t, "right-token", out, errout)
				for _, req := range log.all() {
					if !strings.HasPrefix(req, "GET ") {
						t.Errorf("the check changed Cloudflare: %s", req)
					}
				}
			})
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(*cftest.Fake)
		note  string
	}{
		{"missing organization", func(f *cftest.Fake) { f.SetOrganization("", "") }, "not ready: account acct has no Cloudflare Zero Trust team name; set up Zero Trust before publishing a protected hostname"},
		{"malformed organization", func(f *cftest.Fake) { f.SetOrganization("example.com", "24h") }, "not checked: Cloudflare could not be asked from this machine"},
		{"server error", func(f *cftest.Fake) {
			f.FailRequests("GET", "/accounts/acct/access/apps", http.StatusInternalServerError)
		}, "not checked: Cloudflare could not be asked from this machine"},
		{"rate limit", func(f *cftest.Fake) {
			f.FailRequests("GET", "/accounts/acct/access/policies", http.StatusTooManyRequests)
		}, "not checked: Cloudflare could not be asked from this machine"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, _, _ := loggedCloudflare(t, "right-token", "example.com")
			tc.setup(fake)
			var bodies []string
			server := recordingAgent(&bodies)
			defer server.Close()
			code, _, errout := secretSetAtTerminal(t, "right-token", server.URL, secretManifestDir(t, accessKedgrYMLWithoutDNS), "CF_TOKEN")
			if code != 0 || len(secretChanges(bodies)) != 1 {
				t.Fatalf("exit %d, agent requests %q: stderr %q", code, bodies, errout)
			}
			if !strings.Contains(errout, tc.note) || strings.Contains(errout, "not stored") || strings.Contains(errout, "checked: the token can read Cloudflare Access") {
				t.Fatalf("stderr %q, want %q and no refusal or Access success", errout, tc.note)
			}
		})
	}
}

// TestAccessCredentialsNeverEscape checks the CLI half: the token, the operator's bearer, a provider's error text and the
// API URL stay out of what secret set prints when an Access read is refused or cannot be made.
func TestAccessCredentialsNeverEscape(t *testing.T) {
	const (
		tokenSentinel    = "cf-token-sentinel-6d1e"
		bearerSentinel   = "operator-bearer-sentinel-9a42"
		providerSentinel = "provider-body-sentinel-03bc"
		urlSentinel      = "url-sentinel-58f7"
	)
	hijack := func(w http.ResponseWriter) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	for _, tc := range []struct {
		name, path, want string
		code             int
		answer           func(w http.ResponseWriter)
	}{
		{"refused with a provider message", "/client/v4/accounts/acct/access/policies", "not stored: the token cannot read Cloudflare Access applications and policies", 1, func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"` + providerSentinel + ` ` + tokenSentinel + ` ` + bearerSentinel + `"}],"result":null}`))
		}},
		{"Access transport failure", "/client/v4/accounts/acct/access/policies", "not checked: Cloudflare could not be asked from this machine", 0, hijack},
		{"token check transport failure", "/client/v4/user/tokens/verify", "not checked: Cloudflare could not be asked from this machine", 0, hijack},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := cftest.New(tokenSentinel, "acct")
			fake.AddZone("example.com")
			handler := fake.Handler()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := strings.TrimPrefix(r.URL.Path, "/"+urlSentinel)
				if path == tc.path {
					tc.answer(w)
					return
				}
				r.URL.Path = path
				handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			t.Setenv("KEDGR_CLOUDFLARE_API_URL", server.URL+"/"+urlSentinel+"/client/v4")
			var bodies []string
			agentServer := recordingAgent(&bodies)
			defer agentServer.Close()
			fakeTerminal(t, tokenSentinel)
			cfg := ingressCLIConfig(t, agentServer.URL)
			t.Setenv("KEDGR_TEST_TOKEN", bearerSentinel)
			var out, errout bytes.Buffer
			code := Run([]string{"secret", "set", "CF_TOKEN", "-e", "dev", "--config", cfg, "--manifest-dir", secretManifestDir(t, accessKedgrYML)}, &out, &errout)
			if code != tc.code || !strings.Contains(errout.String(), tc.want) {
				t.Fatalf("exit %d stderr %q, want exit %d with %q", code, errout.String(), tc.code, tc.want)
			}
			for _, sentinel := range []string{tokenSentinel, bearerSentinel, providerSentinel, urlSentinel} {
				if strings.Contains(out.String()+errout.String(), sentinel) {
					t.Errorf("%s printed: stdout %q stderr %q", sentinel, out.String(), errout.String())
				}
			}
		})
	}
}
