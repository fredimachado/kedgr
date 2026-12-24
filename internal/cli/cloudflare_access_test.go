package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
)

const accessProtectedManifest = `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
    access:
      login:
        - onetimepin
      policies:
        team:
          emails:
            - ops@example.com
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
        access: team
  admin:
    kind: compose
    file: admin.compose.yml
    hostnames:
      - hostname: admin.example.com
        service: web
        port: 80
        access: team
`

const accessProtectedDNSOffManifest = `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: false
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
    access:
      login:
        - onetimepin
      policies:
        team:
          emails:
            - ops@example.com
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
        access: team
`

func writeAccessManifestFixture(t *testing.T, root, yml string) string {
	t.Helper()
	kedgrDir := writeManifestFixture(t, root, yml, nil)
	if strings.Contains(yml, "admin.compose.yml") {
		if err := os.WriteFile(filepath.Join(kedgrDir, "admin.compose.yml"), []byte("services:\n  web:\n    image: ghcr.io/example/admin\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return kedgrDir
}

func TestCloudflareProtectedPolicyUsesBothAccountGroups(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")

	// 1. cloudflareRequirements derives Access from image/Compose manifest config or outstanding state, including DNS-off.
	dirPublic := writeAccessManifestFixture(t, t.TempDir(), connectBaseManifest)
	loadedPublic, err := manifest.LoadDetailed(dirPublic, "prod")
	if err != nil {
		t.Fatal(err)
	}
	dirProtected := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
	loadedProtected, err := manifest.LoadDetailed(dirProtected, "prod")
	if err != nil {
		t.Fatal(err)
	}
	dirDNSOff := writeAccessManifestFixture(t, t.TempDir(), accessProtectedDNSOffManifest)
	loadedDNSOff, err := manifest.LoadDetailed(dirDNSOff, "prod")
	if err != nil {
		t.Fatal(err)
	}

	reqPub := cloudflareRequirements(loadedPublic.Manifest, api.CloudflareCredentialStatus{})
	if !reqPub.DNS || reqPub.Access {
		t.Fatalf("public DNS manifest requirements = %+v, want DNS=true Access=false", reqPub)
	}
	reqProt := cloudflareRequirements(loadedProtected.Manifest, api.CloudflareCredentialStatus{})
	if !reqProt.DNS || !reqProt.Access {
		t.Fatalf("protected DNS manifest requirements = %+v, want DNS=true Access=true", reqProt)
	}
	reqDNSOff := cloudflareRequirements(loadedDNSOff.Manifest, api.CloudflareCredentialStatus{})
	if reqDNSOff.DNS || !reqDNSOff.Access {
		t.Fatalf("DNS-off protected manifest requirements = %+v, want DNS=false Access=true", reqDNSOff)
	}
	reqOutstanding := cloudflareRequirements(loadedPublic.Manifest, api.CloudflareCredentialStatus{AccessOutstanding: true})
	if !reqOutstanding.Access {
		t.Fatalf("outstanding Access state must retain Access=true, got %+v", reqOutstanding)
	}

	// 2. OAuth scope derivation uses access.write and access-acct.write, never zone-access.write, and omits them for public envs.
	pubScopes := requiredCloudflareOAuthScopes(true, false)
	if slices.Contains(pubScopes, "access.write") || slices.Contains(pubScopes, "access-acct.write") || slices.Contains(pubScopes, "zone-access.write") {
		t.Fatalf("public OAuth scopes unexpectedly include Access: %v", pubScopes)
	}
	protScopes := requiredCloudflareOAuthScopes(false, true)
	if !slices.Contains(protScopes, "access.write") || !slices.Contains(protScopes, "access-acct.write") {
		t.Fatalf("protected OAuth scopes missing Access scopes: %v", protScopes)
	}
	if slices.Contains(protScopes, "zone-access.write") {
		t.Fatalf("protected OAuth scopes must never request zone-access.write: %v", protScopes)
	}

	// 3. Full connect dry-run on DNS-off protected environment resolves both account Access groups and zero zone grants.
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dirDNSOff}); err != nil {
		t.Fatal(err)
	}
	allScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite, cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite,
		cfoauth.ScopeOfflineAccess,
	}
	_, _ = setupCloudflareOAuthFixture(t, allScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("DNS-off protected dry-run exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	var preview cloudflareConnectPreview
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatalf("decode preview JSON: %v\n%s", err, out.String())
	}
	if preview.CredentialPolicy == nil {
		t.Fatalf("missing credential_policy in preview: %+v", preview)
	}
	if strings.Contains(out.String(), "unresolved_permissions") {
		t.Fatalf("complete preview must omit unresolved_permissions:\n%s", out.String())
	}
	if len(preview.CredentialPolicy.Policies) != 1 {
		t.Fatalf("DNS-off protected policy must have only the account policy (no zone grants), got %+v", preview.CredentialPolicy.Policies)
	}
	acctPol := preview.CredentialPolicy.Policies[0]
	if acctPol.Resource != "com.cloudflare.api.account.acct-shop" {
		t.Fatalf("unexpected policy resource %q", acctPol.Resource)
	}
	for _, wantGroup := range []string{cftest.TunnelWriteGroupID, cftest.AccessAccountWriteGroupID, cftest.AccessOrganizationsWriteGroupID} {
		if !slices.Contains(acctPol.GroupIDs, wantGroup) {
			t.Fatalf("DNS-off protected account policy missing group %s: %+v", wantGroup, acctPol.GroupIDs)
		}
	}
	if slices.Contains(acctPol.GroupIDs, cftest.AccessZoneWriteGroupID) {
		t.Fatalf("policy must never include zone-scoped Access homonym: %+v", acctPol.GroupIDs)
	}
}

func TestCloudflareAccessIncrementalConsentOnce(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("CI", "")

	agent := newFakeConnectAgent(t, "shop", "prod")
	root := t.TempDir()
	dir := writeAccessManifestFixture(t, root, connectBaseManifest)
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
		t.Fatal(err)
	}

	// Start signed in with standard DNS profile (NO Access scopes).
	stdScopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, stdScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	var browserOpens atomic.Int32
	authURLCh := make(chan string, 4)
	origBrowser := cloudflareBrowserOpener
	cloudflareBrowserOpener = func(_ context.Context, link string) error {
		browserOpens.Add(1)
		go func() {
			hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			r1, err := hc.Get(link)
			if err != nil {
				t.Errorf("start URL: %v", err)
				return
			}
			r1.Body.Close()
			authURL := r1.Header.Get("Location")
			authURLCh <- authURL
			parsed, err := url.Parse(authURL)
			if err != nil {
				t.Errorf("parse auth URL %q: %v", authURL, err)
				return
			}
			reqScopes := strings.Fields(parsed.Query().Get("scope"))
			if slices.Contains(reqScopes, "zone-access.write") {
				t.Errorf("incremental consent requested forbidden zone-access.write: %v", reqScopes)
			}
			fake.Configure(cftest.OAuthConfig{
				ClientID:    parsed.Query().Get("client_id"),
				GrantID:     "grant-upgraded",
				RedirectURI: parsed.Query().Get("redirect_uri"),
				Scopes:      reqScopes,
				Accounts:    []string{"acct-shop"},
				ExpiresIn:   3600,
			})
			r2, err := hc.Get(authURL)
			if err != nil {
				t.Errorf("authorize URL: %v", err)
				return
			}
			r2.Body.Close()
			cbURL := r2.Header.Get("Location")
			r3, err := http.Get(cbURL)
			if err != nil {
				t.Errorf("callback URL: %v", err)
				return
			}
			r3.Body.Close()
		}()
		return nil
	}
	t.Cleanup(func() { cloudflareBrowserOpener = origBrowser })

	// 1. Standard public DNS connection requires ZERO reauthorization and requests NO Access scopes.
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("public connect exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	if browserOpens.Load() != 0 {
		t.Fatalf("public connect unexpectedly opened browser %d time(s)", browserOpens.Load())
	}
	firstTokenID := agent.credential.Current.ID
	if agent.credential.Current.AccessPermissions || agent.credential.Current.Policy.HasAccessPermissions(cftestDefaultAccessGroups()) {
		t.Fatalf("public connect token unexpectedly granted Access permissions: %+v", agent.credential.Current.Policy)
	}

	// 2. Switch manifest to add protected image and Compose hostnames.
	// Preview must show precisely the two account-wide Access additions and additional consent, with zero mutations/browser opens.
	writeAccessManifestFixture(t, root, accessProtectedManifest)
	beforePreviewCalls := len(fake.Calls())
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("upgrade dry-run text exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	previewText := out.String()
	if strings.Contains(previewText, "Resolved after authorization:") {
		t.Fatalf("unexpected resolved heading: %q", previewText)
	}
	for _, want := range []string{
		"Cloudflare credentials need updating.",
		"Add account-wide permissions:",
		"+ Access Apps and Policies Write",
		"+ Access Organizations, Identity Providers, and Groups Write",
		"Additional Cloudflare consent is required.",
	} {
		if !strings.Contains(previewText, want) {
			t.Fatalf("upgrade preview missing %q:\n%s", want, previewText)
		}
	}
	if browserOpens.Load() != 0 {
		t.Fatalf("dry-run opened browser")
	}
	if countFakeOp(fake.Calls()[beforePreviewCalls:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforePreviewCalls:])) != 0 {
		t.Fatalf("dry-run mutated Cloudflare tokens")
	}

	// JSON preview reports additional_consent and exact missing scopes (never zone-access.write).
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("upgrade dry-run JSON exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	var previewJSON cloudflareConnectPreview
	if err := json.Unmarshal(out.Bytes(), &previewJSON); err != nil {
		t.Fatalf("decode JSON preview: %v\n%s", err, out.String())
	}
	if previewJSON.PlannedAction != "replace" || !previewJSON.AdditionalConsent || !previewJSON.CloudflareAccess {
		t.Fatalf("unexpected upgrade preview JSON: %+v", previewJSON)
	}
	if !slices.Contains(previewJSON.MissingScopes, "access.write") || !slices.Contains(previewJSON.MissingScopes, "access-acct.write") || slices.Contains(previewJSON.MissingScopes, "zone-access.write") {
		t.Fatalf("unexpected missing_scopes: %v", previewJSON.MissingScopes)
	}

	// 3. Declining interactive consent opens no browser and changes nothing.
	t.Setenv("CI", "")
	prevTTY := cloudflareIsTTY
	cloudflareIsTTY = func(any) bool { return true }
	t.Cleanup(func() { cloudflareIsTTY = prevTTY })

	origConfirm := cloudflareConfirmFunc
	t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })
	var seenPrompt string
	cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, want string) (bool, error) {
		seenPrompt = prompt
		return false, nil
	}
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
	if code != 1 {
		t.Fatalf("declined upgrade exit=%d, want 1", code)
	}
	if seenPrompt != "Authorize additional Cloudflare permissions? [y/N] " {
		t.Fatalf("upgrade prompt = %q, want %q", seenPrompt, "Authorize additional Cloudflare permissions? [y/N] ")
	}
	if browserOpens.Load() != 0 {
		t.Fatalf("declined upgrade opened browser")
	}

	// 4. Accepting consent authorizes ONCE with access.write + access-acct.write, resolves full catalog, confirms update, replaces token, and retires old token.
	var upgradePrompts []string
	cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, want string) (bool, error) {
		upgradePrompts = append(upgradePrompts, prompt)
		return true, nil
	}
	beforeUpgradeCalls := len(fake.Calls())
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("confirmed upgrade exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	const resolvedHeading = "\nResolved after authorization:\n"
	previews := strings.Split(out.String(), "Environment   shop/prod\n")
	if len(previews) != 3 || strings.Count(out.String(), resolvedHeading) != 1 || !strings.HasSuffix(previews[1], resolvedHeading) {
		t.Fatalf("resolved heading must separate the previews: %q", out.String())
	}
	wantPrompts := []string{"Authorize additional Cloudflare permissions? [y/N] ", "Update the managed credential? [y/N] "}
	if !slices.Equal(upgradePrompts, wantPrompts) {
		t.Fatalf("upgrade prompts = %q, want %q", upgradePrompts, wantPrompts)
	}
	if browserOpens.Load() != 1 {
		t.Fatalf("expected exactly 1 browser authorization for incremental consent, got %d", browserOpens.Load())
	}
	authParsed, err := url.Parse(<-authURLCh)
	if err != nil {
		t.Fatal(err)
	}
	authScopes := strings.Fields(authParsed.Query().Get("scope"))
	if !slices.Contains(authScopes, "access.write") || !slices.Contains(authScopes, "access-acct.write") || slices.Contains(authScopes, "zone-access.write") {
		t.Fatalf("incremental authorize scopes = %v, want access.write + access-acct.write and no zone-access.write", authScopes)
	}
	if agent.credential.Current == nil || agent.credential.Current.ID == firstTokenID || !agent.credential.Current.AccessPermissions || !agent.credential.Current.Policy.HasAccessPermissions(cftestDefaultAccessGroups()) {
		t.Fatalf("expected replaced Access-capable credential, got %+v", agent.credential)
	}
	if agent.credential.Previous != nil {
		t.Fatalf("expected previous credential retired after verification, got %+v", agent.credential.Previous)
	}
	if deletes := deletedTokenIDs(fake.Calls()[beforeUpgradeCalls:]); len(deletes) != 1 || deletes[0] != firstTokenID {
		t.Fatalf("expected 1 DELETE of previous token %s, got %v", firstTokenID, deletes)
	}

	// 5. Subsequent equivalent connection is a no-op and does NOT reauthorize.
	beforeRepeatCalls := len(fake.Calls())
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("repeat equivalent connect exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	if browserOpens.Load() != 1 {
		t.Fatalf("subsequent equivalent connection reauthorized (%d browser opens)", browserOpens.Load())
	}
	if countFakeOp(fake.Calls()[beforeRepeatCalls:], "tokens_create") != 0 {
		t.Fatalf("subsequent equivalent connection created another token")
	}
	var repeatDoc cloudflareConnectOutcomeJSON
	if err := json.Unmarshal(out.Bytes(), &repeatDoc); err != nil {
		t.Fatal(err)
	}
	if repeatDoc.OutcomeState != "noop" {
		t.Fatalf("repeat connect state=%q, want noop", repeatDoc.OutcomeState)
	}
}

func TestCloudflareAccessInventoryFailurePreventsInstall(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")

	allScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite, cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite,
		cfoauth.ScopeOfflineAccess,
	}

	cases := []struct {
		name        string
		fault       func(f *cftest.OAuthFake)
		wantErrPart string
	}{
		{
			// The operator's session cannot read the organization, so only the candidate finds it missing.
			name: "missing Zero Trust organization",
			fault: func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").SetOrganization("", "")
				f.SetFault(cftest.OAuthFault{
					Operation: "access_organizations",
					AccountID: "acct-shop",
					Phase:     "before",
					Mode:      "status",
					Status:    http.StatusForbidden,
				})
			},
			wantErrPart: "Zero Trust organization",
		},
		{
			name: "refused organization or identity provider reads",
			fault: func(f *cftest.OAuthFake) {
				f.SetFault(cftest.OAuthFault{
					Operation: "access_identity_providers",
					AccountID: "acct-shop",
					Phase:     "before",
					Mode:      "status",
					Status:    http.StatusForbidden,
				})
			},
			wantErrPart: "organization or identity provider",
		},
		{
			name: "refused Access policy or application reads",
			fault: func(f *cftest.OAuthFake) {
				f.SetFault(cftest.OAuthFault{
					Operation: "access_apps",
					AccountID: "acct-shop",
					Phase:     "before",
					Mode:      "status",
					Status:    http.StatusForbidden,
				})
			},
			wantErrPart: "policy or application",
		},
		{
			name: "unavailable Access API",
			fault: func(f *cftest.OAuthFake) {
				f.SetFault(cftest.OAuthFault{
					Operation: "access_policies",
					AccountID: "acct-shop",
					Phase:     "before",
					Mode:      "status",
					Status:    http.StatusServiceUnavailable,
				})
			},
			wantErrPart: "Access API unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			agent.credential.Mode = "manual"
			agent.credential.SecretName = "CF_TOKEN"
			agent.credential.AppliedAccountID = "acct-shop"

			dir := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
			cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
			if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
				t.Fatal(err)
			}
			fake, _ := setupCloudflareOAuthFixture(t, allScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			tc.fault(fake)

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
			}
			var doc cloudflareConnectOutcomeJSON
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("%s: decode JSON: %v\n%s", tc.name, err, out.String())
			}
			if doc.OutcomeState != "verification_failed" || doc.CredentialInstalled {
				t.Fatalf("%s: expected verification_failed and not installed, got %+v", tc.name, doc)
			}
			if !strings.Contains(errs.String(), tc.wantErrPart) {
				t.Fatalf("%s: error %q missing distinct category %q", tc.name, errs.String(), tc.wantErrPart)
			}
			if len(agent.secretPosts) != 0 || agent.ingressMutations != 0 {
				t.Fatalf("%s: inventory failure still mutated agent/ingress (posts=%d ingress=%d)", tc.name, len(agent.secretPosts), agent.ingressMutations)
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
				t.Fatalf("%s: unexpectedly deleted tokens %v", tc.name, deletes)
			}
		})
	}
}

func cftestDefaultAccessGroups() []cloudflare.PermissionGroup {
	return []cloudflare.PermissionGroup{
		{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: cftest.DNSWriteGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
		{ID: cftest.ZoneReadGroupID, Name: "Zone Read", Scopes: []string{"com.cloudflare.api.account.zone"}},
		{ID: cftest.AccessAccountWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: cftest.AccessZoneWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
		{ID: cftest.AccessOrganizationsWriteGroupID, Name: "Access: Organizations, Identity Providers, and Groups Write", Scopes: []string{"com.cloudflare.api.account"}},
	}
}

func TestCloudflareStatusRefusesReadOnlyAccessGroups(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")

	const (
		readAppsID = "20000000000000000000000000000004"
		readOrgsID = "20000000000000000000000000000006"
		tokID      = "tok-readonly-access-1"
	)
	readOnlyPolicy := cloudflare.CredentialPolicy{
		AccountID: "acct-shop",
		Policies: []cloudflare.Policy{{
			Resource: "com.cloudflare.api.account.acct-shop",
			GroupIDs: []string{cftest.TunnelWriteGroupID, readAppsID, readOrgsID},
		}},
	}

	allScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite,
		cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite, cfoauth.ScopeOfflineAccess,
	}

	t.Run("OAuth status marks three read-only account groups as missing edit permissions even when stored policy matches", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		setupCloudflareOAuthFixture(t, allScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			if _, ok := f.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID: "acct-shop",
				ID:        tokID,
				Name:      "kedgr-shop-prod-ro",
				Status:    "active",
				Policies: []cftest.TokenPolicy{{
					Effect:           "allow",
					Resources:        map[string]string{"com.cloudflare.api.account.acct-shop": "*"},
					PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID}, {ID: readAppsID}, {ID: readOrgsID}},
				}},
			}); !ok {
				t.Fatal("failed to seed read-only Access token")
			}
		})

		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.Revision = 2
		agent.credential.AttemptID = "att-ro-status-1"
		agent.credential.AccessOutstanding = true
		agent.credential.Dependencies = []string{"access", "ingress"}
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                tokID,
			Name:              "kedgr-shop-prod-ro",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			AccessPermissions: true, // Even if stored metadata claimed true, OAuth must verify against live catalog.
			Policy:            readOnlyPolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: tokID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
		}

		var out, errs bytes.Buffer
		code := runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("status exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var doc cloudflareEnvironmentStatusJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode status JSON: %v\n%s", err, out.String())
		}
		if doc.Management != "policy_mismatch" {
			t.Fatalf("management = %q, want policy_mismatch (doc=%+v)", doc.Management, doc)
		}
		if slices.Contains(doc.VerifiedPermissions, "access_apps:write") || slices.Contains(doc.VerifiedPermissions, "access_organizations:write") {
			t.Fatalf("read-only groups must never report Access edit rights as verified: %+v", doc.VerifiedPermissions)
		}
		if !slices.Contains(doc.MissingPermissions, "access_apps:write") || !slices.Contains(doc.MissingPermissions, "access_organizations:write") {
			t.Fatalf("expected both Access edit rights missing, got %+v", doc.MissingPermissions)
		}
	})

	t.Run("matching policy with filtered Access group keeps right unchecked without policy_mismatch", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		boolPtr := func(v bool) *bool { return &v }
		matchingPolicy := cloudflare.CredentialPolicy{
			AccountID: "acct-shop",
			Policies: []cloudflare.Policy{{
				Resource: "com.cloudflare.api.account.acct-shop",
				GroupIDs: []string{
					cftest.TunnelWriteGroupID,
					cftest.AccessAccountWriteGroupID,
					cftest.AccessOrganizationsWriteGroupID,
				},
			}},
		}
		setupCloudflareOAuthFixture(t, allScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			// Filter out account-scoped Access Apps Write via is_selectable=false while keeping Access Orgs Write usable.
			f.SetPermissionGroups("acct-shop", []cftest.PermissionGroup{
				{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(true)},
				{ID: cftest.AccessAccountWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(false)},
				{ID: cftest.AccessZoneWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account.zone"}, Category: "Zone", IsSelectable: boolPtr(true)},
				{ID: cftest.AccessOrganizationsWriteGroupID, Name: "Access: Organizations, Identity Providers, and Groups Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(true)},
			})
			if _, ok := f.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID: "acct-shop",
				ID:        tokID,
				Name:      "kedgr-shop-prod-access",
				Status:    "active",
				Policies: []cftest.TokenPolicy{{
					Effect:    "allow",
					Resources: map[string]string{"com.cloudflare.api.account.acct-shop": "*"},
					PermissionGroups: []cftest.PermissionGroup{
						{ID: cftest.TunnelWriteGroupID},
						{ID: cftest.AccessAccountWriteGroupID},
						{ID: cftest.AccessOrganizationsWriteGroupID},
					},
				}},
			}); !ok {
				t.Fatal("failed to seed matching Access token")
			}
		})

		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.Revision = 2
		agent.credential.AttemptID = "att-filtered-access-1"
		agent.credential.AccessOutstanding = true
		agent.credential.Dependencies = []string{"access", "ingress"}
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                tokID,
			Name:              "kedgr-shop-prod-access",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			AccessPermissions: true,
			Policy:            matchingPolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: tokID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
		}

		var out, errs bytes.Buffer
		code := runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("status exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var doc cloudflareEnvironmentStatusJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode status JSON: %v\n%s", err, out.String())
		}
		if doc.Management != "managed" || doc.ActionRequired != "" || len(doc.RecoverySteps) != 0 {
			t.Fatalf("filtered Access group must not report policy_mismatch or reinstall: management=%q action_required=%q recovery=%v", doc.Management, doc.ActionRequired, doc.RecoverySteps)
		}
		if doc.ProviderVerification == "mismatch" {
			t.Fatalf("provider_verification = %q, must not be mismatch", doc.ProviderVerification)
		}
		if !slices.Contains(doc.VerifiedPermissions, "access_organizations:write") || !slices.Contains(doc.VerifiedPermissions, "tunnel:write") {
			t.Fatalf("expected verified tunnel:write and access_organizations:write, got %+v", doc.VerifiedPermissions)
		}
		if !slices.Contains(doc.UncheckedPermissions, "access_apps:write") {
			t.Fatalf("expected access_apps:write unchecked, got %+v", doc.UncheckedPermissions)
		}
		if len(doc.MissingPermissions) != 0 {
			t.Fatalf("expected zero missing permissions, got %+v", doc.MissingPermissions)
		}
	})

	t.Run("offline status reports Access permissions from bit as recorded and unchecked", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		setupCloudflareOAuthFixture(t, nil, nil, nil) // signed out

		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.Revision = 2
		agent.credential.AttemptID = "att-offline-access"
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                tokID,
			Name:              "kedgr-shop-prod-off",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			AccessPermissions: true,
			Policy:            readOnlyPolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: tokID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
		}

		var out, errs bytes.Buffer
		code := runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("offline status exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var doc cloudflareEnvironmentStatusJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode offline status JSON: %v\n%s", err, out.String())
		}
		if slices.Contains(doc.VerifiedPermissions, "access_apps:write") || slices.Contains(doc.VerifiedPermissions, "access_organizations:write") {
			t.Fatalf("offline status must never report Access write rights as verified: %+v", doc.VerifiedPermissions)
		}
		if !slices.Contains(doc.UncheckedPermissions, "access_apps:write") || !slices.Contains(doc.UncheckedPermissions, "access_organizations:write") {
			t.Fatalf("offline status must list Access write rights as unchecked: %+v", doc.UncheckedPermissions)
		}
	})
}

func TestCloudflareAccessIncrementalConsentRequiresInteractiveTerminal(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	standardScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite, cfoauth.ScopeOfflineAccess,
	}

	cases := []struct {
		name   string
		ci     string
		tty    bool
		args   []string
		isJSON bool
	}{
		{
			name:   "json_confirm_never_opens_browser",
			ci:     "",
			tty:    true,
			args:   []string{"--confirm", "shop/prod", "--json"},
			isJSON: true,
		},
		{
			name: "ci_env_never_opens_browser",
			ci:   "true",
			tty:  true,
			args: []string{"--confirm", "shop/prod"},
		},
		{
			name: "non_tty_never_opens_browser",
			ci:   "",
			tty:  false,
			args: []string{"--confirm", "shop/prod"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CI", tc.ci)
			prevTTY := cloudflareIsTTY
			cloudflareIsTTY = func(any) bool { return tc.tty }
			t.Cleanup(func() { cloudflareIsTTY = prevTTY })

			agent := newFakeConnectAgent(t, "shop", "prod")
			root := t.TempDir()
			dir := writeAccessManifestFixture(t, root, accessProtectedManifest)
			cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
			if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
				t.Fatal(err)
			}
			fake, _ := setupCloudflareOAuthFixture(t, standardScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})

			var browserOpens atomic.Int32
			origBrowser := cloudflareBrowserOpener
			origTimeout := cloudflareLoginTimeout
			cloudflareLoginTimeout = 50 * time.Millisecond
			cloudflareBrowserOpener = func(ctx context.Context, link string) error {
				browserOpens.Add(1)
				return nil
			}
			t.Cleanup(func() {
				cloudflareBrowserOpener = origBrowser
				cloudflareLoginTimeout = origTimeout
			})

			beforeCalls := len(fake.Calls())
			args := append([]string{"--context", "shop/prod", "--config", cfg}, tc.args...)
			var out, errs bytes.Buffer
			code := runCloudflareConnect(args, &out, &errs)
			if code != 1 {
				t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
			}
			if browserOpens.Load() != 0 {
				t.Fatalf("%s: opened browser %d time(s), want 0", tc.name, browserOpens.Load())
			}
			if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
				t.Fatalf("%s: mutated tokens or agent", tc.name)
			}
			errText := errs.String()
			for _, want := range []string{"access.write", "access-acct.write", "kedgr cloudflare connect --context shop/prod", "interactive terminal"} {
				if !strings.Contains(errText, want) {
					t.Fatalf("%s: stderr %q missing %q", tc.name, errText, want)
				}
			}
			if strings.Contains(errText, "kedgr cloudflare login") {
				t.Fatalf("%s: stderr %q must not recommend standalone cloudflare login for Access scopes", tc.name, errText)
			}
			if tc.isJSON {
				var doc cloudflareConnectOutcomeJSON
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("%s: decode JSON: %v\n%s", tc.name, err, out.String())
				}
				if doc.OutcomeState != "refused" || doc.CredentialInstalled {
					t.Fatalf("%s: unexpected JSON outcome %+v", tc.name, doc)
				}
				if strings.Contains(doc.RecoveryGuidance, "kedgr cloudflare login") {
					t.Fatalf("%s: JSON recovery %q must not recommend standalone cloudflare login for Access scopes", tc.name, doc.RecoveryGuidance)
				}
			}
		})
	}
}

// managedAccessFixture is shop/prod with an installed Access-capable credential, signed in with scopes. It has no
// checkout and no project link.
func managedAccessFixture(t *testing.T, scopes []string) (agent *fakeConnectAgent, cfg string, fake *cftest.OAuthFake, tokenID string) {
	t.Helper()
	agent = newFakeConnectAgent(t, "shop", "prod")
	cfg = writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	t.Chdir(t.TempDir()) // No checkout and no project link.

	var zoneID string
	fake, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		zoneID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	accessPolicy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
		DNS:     true,
		Access:  true,
		ZoneIDs: []string{zoneID},
	}, cftestDefaultAccessGroups())
	if err != nil {
		t.Fatalf("ResolvePolicy: %v", err)
	}
	tokenID = "00000000000000000000000000000091"
	if _, ok := fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     "acct-shop",
		ID:            tokenID,
		Name:          "kedgr-shop-prod-orig",
		Status:        "active",
		ProvisionerID: "000000000000000000000000000000a1",
		Policies: []cftest.TokenPolicy{
			{
				Effect:    "allow",
				Resources: map[string]string{"com.cloudflare.api.account.acct-shop": "*"},
				PermissionGroups: []cftest.PermissionGroup{
					{ID: cftest.TunnelWriteGroupID},
					{ID: cftest.AccessAccountWriteGroupID},
					{ID: cftest.AccessOrganizationsWriteGroupID},
				},
			},
			{
				Effect:    "allow",
				Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
				PermissionGroups: []cftest.PermissionGroup{
					{ID: cftest.DNSWriteGroupID},
					{ID: cftest.ZoneReadGroupID},
				},
			},
		},
	}); !ok {
		t.Fatal("failed to seed existing Access token")
	}

	agent.credential.Mode = "managed"
	agent.credential.SecretName = "CF_TOKEN"
	agent.credential.AppliedAccountID = "acct-shop"
	agent.credential.Revision = 2
	agent.credential.AttemptID = "att-orig-access-1"
	agent.credential.RequiredZoneIDs = []string{zoneID}
	agent.credential.AccessOutstanding = true
	agent.credential.Dependencies = []string{"access", "ingress"}
	agent.credential.Current = &api.CloudflareTokenMetadata{
		ID:                tokenID,
		Name:              "kedgr-shop-prod-orig",
		AccountID:         "acct-shop",
		ClientID:          "000000000000000000000000000000a1",
		ZoneIDs:           []string{zoneID},
		AccessPermissions: true,
		Policy:            accessPolicy,
		CreatedAt:         time.Now().UTC().Add(-time.Hour),
	}
	agent.credential.Checks = []cloudflare.CapabilityCheck{
		{Kind: "verify", ResourceID: tokenID, State: "ok"},
		{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
		{Kind: "zone", ResourceID: zoneID, State: "ok"},
		{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
		{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
	}
	return agent, cfg, fake, tokenID
}

func TestCloudflareRotateAccessFromStandardSessionWithoutCheckout(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	standardScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite, cfoauth.ScopeOfflineAccess,
	}

	setup := func(t *testing.T) (*fakeConnectAgent, string, *cftest.OAuthFake, string, chan string, *atomic.Int32) {
		t.Helper()
		agent, cfg, fake, oldTokenID := managedAccessFixture(t, standardScopes)

		var browserOpens atomic.Int32
		authURLCh := make(chan string, 4)
		origBrowser := cloudflareBrowserOpener
		cloudflareBrowserOpener = func(ctx context.Context, link string) error {
			browserOpens.Add(1)
			go func() {
				httpClient := &http.Client{
					CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				}
				resp1, err := httpClient.Get(link)
				if err != nil {
					return
				}
				authLoc := resp1.Header.Get("Location")
				resp1.Body.Close()
				authURLCh <- authLoc
				u, err := url.Parse(authLoc)
				if err != nil {
					return
				}
				reqScopes := strings.Fields(u.Query().Get("scope"))
				fake.Configure(cftest.OAuthConfig{
					ClientID:    u.Query().Get("client_id"),
					RedirectURI: u.Query().Get("redirect_uri"),
					GrantID:     "grant-rotate-upgraded",
					Scopes:      reqScopes,
					Accounts:    []string{"acct-shop"},
				})
				resp2, err := httpClient.Get(authLoc)
				if err != nil {
					return
				}
				cbLoc := resp2.Header.Get("Location")
				resp2.Body.Close()
				if resp3, err := httpClient.Get(cbLoc); err == nil {
					resp3.Body.Close()
				}
			}()
			return nil
		}
		t.Cleanup(func() { cloudflareBrowserOpener = origBrowser })
		return agent, cfg, fake, oldTokenID, authURLCh, &browserOpens
	}

	t.Run("noninteractive rotate refuses without opening browser", func(t *testing.T) {
		agent, cfg, fake, _, _, browserOpens := setup(t)
		t.Setenv("CI", "true")
		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return false }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("noninteractive rotate exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if browserOpens.Load() != 0 {
			t.Fatalf("noninteractive rotate opened browser %d time(s)", browserOpens.Load())
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("noninteractive rotate mutated tokens or agent")
		}
		for _, want := range []string{"access.write", "access-acct.write", "kedgr cloudflare rotate --context shop/prod", "interactive terminal"} {
			if !strings.Contains(errs.String(), want) {
				t.Fatalf("stderr %q missing %q", errs.String(), want)
			}
		}
		if strings.Contains(errs.String(), "kedgr cloudflare login") {
			t.Fatalf("stderr %q must not recommend standalone cloudflare login for Access scopes", errs.String())
		}
	})

	t.Run("interactive rotate with discovery-only session recommends login profile without claiming noninteractive", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		t.Chdir(t.TempDir())
		discoveryScopes := []string{cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeOfflineAccess}
		var zoneID string
		setupCloudflareOAuthFixture(t, discoveryScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			zoneID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		policy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
			DNS:     true,
			Access:  true,
			ZoneIDs: []string{zoneID},
		}, cftestDefaultAccessGroups())
		if err != nil {
			t.Fatal(err)
		}
		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.AppliedAccountID = "acct-shop"
		agent.credential.Revision = 2
		agent.credential.AttemptID = "att-disc-rot-1"
		agent.credential.RequiredZoneIDs = []string{zoneID}
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                "00000000000000000000000000000092",
			Name:              "kedgr-shop-prod-orig",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			ZoneIDs:           []string{zoneID},
			AccessPermissions: true,
			Policy:            policy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: agent.credential.Current.ID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
		}

		t.Setenv("CI", "")
		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		if code != 1 {
			t.Fatalf("discovery-only rotate exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		errText := errs.String()
		if !strings.Contains(errText, "kedgr cloudflare login --permissions dns") {
			t.Fatalf("stderr %q missing supported login profile guidance", errText)
		}
		if strings.Contains(strings.ToLower(errText), "noninteractive") {
			t.Fatalf("interactive discovery-only rotation must not claim noninteractive mode: %q", errText)
		}
	})

	t.Run("declining interactive rotate consent opens no browser and changes nothing", func(t *testing.T) {
		agent, cfg, fake, oldTokenID, _, browserOpens := setup(t)
		t.Setenv("CI", "")
		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		origConfirm := cloudflareConfirmFunc
		var seenPrompt string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			seenPrompt = prompt
			return false, nil
		}
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		if code != 1 || seenPrompt != "Authorize additional Cloudflare permissions? [y/N] " {
			t.Fatalf("declined rotate exit=%d prompt=%q err=%q", code, seenPrompt, errs.String())
		}
		if browserOpens.Load() != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 || agent.credential.Current.ID != oldTokenID {
			t.Fatalf("declined rotate mutated state: browsers=%d posts=%d", browserOpens.Load(), len(agent.secretPosts))
		}
	})

	t.Run("interactive rotate authorizes Access scopes once and rotates without checkout", func(t *testing.T) {
		agent, cfg, fake, oldTokenID, authURLCh, browserOpens := setup(t)
		t.Setenv("CI", "")
		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		origConfirm := cloudflareConfirmFunc
		var rotatePrompts []string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, want string) (bool, error) {
			rotatePrompts = append(rotatePrompts, prompt)
			return true, nil
		}
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("interactive rotate exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if len(rotatePrompts) != 2 || rotatePrompts[0] != "Authorize additional Cloudflare permissions? [y/N] " || !strings.HasPrefix(rotatePrompts[1], "Create replacement credential and retire ") {
			t.Fatalf("rotate prompts = %q, want incremental auth consent followed by replacement confirmation", rotatePrompts)
		}
		if !strings.Contains(out.String(), "Additional Cloudflare consent is required.") {
			t.Fatalf("interactive rotate output missing incremental consent notice:\n%s", out.String())
		}
		if browserOpens.Load() != 1 {
			t.Fatalf("expected 1 browser authorization for interactive rotate, got %d", browserOpens.Load())
		}
		authParsed, err := url.Parse(<-authURLCh)
		if err != nil {
			t.Fatal(err)
		}
		authScopes := strings.Fields(authParsed.Query().Get("scope"))
		if !slices.Contains(authScopes, "access.write") || !slices.Contains(authScopes, "access-acct.write") || slices.Contains(authScopes, "zone-access.write") {
			t.Fatalf("rotate incremental scopes = %v, want access.write + access-acct.write and no zone-access.write", authScopes)
		}
		if agent.credential.Current == nil || agent.credential.Current.ID == oldTokenID || !agent.credential.Current.AccessPermissions {
			t.Fatalf("expected rotated Access-capable credential, got %+v", agent.credential)
		}
		if agent.credential.Previous != nil {
			t.Fatalf("expected previous credential retired, got %+v", agent.credential.Previous)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldTokenID {
			t.Fatalf("expected 1 DELETE of old token %s, got %v", oldTokenID, deletes)
		}
	})
}

func TestCloudflareStatusMissingAccessOrganizationPrerequisite(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	const tokID = "tok-missing-org-1"
	accessPolicy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
		DNS:    false,
		Access: true,
	}, cftestDefaultAccessGroups())
	if err != nil {
		t.Fatalf("ResolvePolicy: %v", err)
	}

	t.Run("missing Zero Trust organization reports prerequisite instead of missing stored secret", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		setupCloudflareOAuthFixture(t, nil, nil, nil)

		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.Revision = 2
		agent.credential.AttemptID = "att-missing-org-1"
		agent.credential.AccessOutstanding = true
		agent.credential.Dependencies = []string{"access"}
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                tokID,
			Name:              "kedgr-shop-prod-org",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			AccessPermissions: true,
			Policy:            accessPolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: tokID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "missing"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "unchecked"},
		}
		// Even if an older agent sent ActionRequired:"reinstall", CLI reconciles it away.
		agent.credential.ActionRequired = "reinstall"

		var out, errs bytes.Buffer
		code := runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("status exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var doc cloudflareEnvironmentStatusJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode status JSON: %v\n%s", err, out.String())
		}
		if doc.Management != "access_organization_missing" {
			t.Fatalf("management = %q, want access_organization_missing (doc=%+v)", doc.Management, doc)
		}
		if doc.ActionRequired != "" {
			t.Fatalf("action_required = %q, want empty (reinstalling cannot create Zero Trust org)", doc.ActionRequired)
		}
		joined := strings.Join(doc.RecoverySteps, "\n")
		if !strings.Contains(joined, "Zero Trust organization") || strings.Contains(joined, "reinstall") {
			t.Fatalf("unexpected recovery steps for missing Zero Trust org: %v", doc.RecoverySteps)
		}
		if !slices.Contains(doc.VerifiedPermissions, "token:verify") || !slices.Contains(doc.VerifiedPermissions, "tunnel:read") {
			t.Fatalf("expected verify and tunnel read verified: %v", doc.VerifiedPermissions)
		}
		if slices.Contains(doc.VerifiedPermissions, "access_organizations:read") || !slices.Contains(doc.UncheckedPermissions, "access_organizations:read") {
			t.Fatalf("access_organizations:read should be unchecked, got verified=%v unchecked=%v", doc.VerifiedPermissions, doc.UncheckedPermissions)
		}
	})

	t.Run("missing Zero Trust org with pending previous credential blocks retirement", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		setupCloudflareOAuthFixture(t, nil, nil, nil)

		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.Revision = 3
		agent.credential.AttemptID = "att-missing-org-2"
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                tokID,
			Name:              "kedgr-shop-prod-org",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			AccessPermissions: true,
			Policy:            accessPolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Previous = &api.CloudflareTokenMetadata{
			ID:        "tok-prev-1",
			Name:      "kedgr-shop-prod-prev",
			AccountID: "acct-shop",
			ClientID:  "000000000000000000000000000000a1",
			Policy:    accessPolicy,
			CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: tokID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "missing"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "unchecked"},
		}
		agent.credential.ActionRequired = "verify_replacement"

		var out, errs bytes.Buffer
		code := runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("status exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var doc cloudflareEnvironmentStatusJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Management != "active_replacement_verification_failed" || doc.ActionRequired != "verify_replacement" {
			t.Fatalf("expected active_replacement_verification_failed / verify_replacement, got %q / %q", doc.Management, doc.ActionRequired)
		}
	})
}

func TestCloudflareAccessCleanupRetainsPermissions(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	allScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite,
		cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite, cfoauth.ScopeOfflineAccess,
	}

	agent := newFakeConnectAgent(t, "shop", "prod")
	root := t.TempDir()
	// Manifest has removed ingress.cloudflare.access (public only).
	dir := writeAccessManifestFixture(t, root, connectBaseManifest)
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
		t.Fatal(err)
	}

	var zoneID string
	fake, _ := setupCloudflareOAuthFixture(t, allScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		zoneID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	accessPolicy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
		DNS:     true,
		Access:  true,
		ZoneIDs: []string{zoneID},
	}, cftestDefaultAccessGroups())
	if err != nil {
		t.Fatal(err)
	}
	const curTokID = "00000000000000000000000000000081"
	if _, ok := fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     "acct-shop",
		ID:            curTokID,
		Name:          "kedgr-shop-prod-acc",
		Status:        "active",
		ProvisionerID: "000000000000000000000000000000a1",
		Policies: []cftest.TokenPolicy{
			{
				Effect:    "allow",
				Resources: map[string]string{"com.cloudflare.api.account.acct-shop": "*"},
				PermissionGroups: []cftest.PermissionGroup{
					{ID: cftest.TunnelWriteGroupID},
					{ID: cftest.AccessAccountWriteGroupID},
					{ID: cftest.AccessOrganizationsWriteGroupID},
				},
			},
			{
				Effect:    "allow",
				Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
				PermissionGroups: []cftest.PermissionGroup{
					{ID: cftest.DNSWriteGroupID},
					{ID: cftest.ZoneReadGroupID},
				},
			},
		},
	}); !ok {
		t.Fatal("failed to seed Access token")
	}

	agent.credential.Mode = "managed"
	agent.credential.SecretName = "CF_TOKEN"
	agent.credential.AppliedAccountID = "acct-shop"
	agent.credential.Revision = 2
	agent.credential.AttemptID = "att-cleanup-retain-1"
	agent.credential.RequiredZoneIDs = []string{zoneID}
	agent.credential.AccessOutstanding = true
	agent.credential.Dependencies = []string{"access"} // Outstanding intent/app/policy with NO committed routes!
	agent.credential.Current = &api.CloudflareTokenMetadata{
		ID:                curTokID,
		Name:              "kedgr-shop-prod-acc",
		AccountID:         "acct-shop",
		ClientID:          "000000000000000000000000000000a1",
		ZoneIDs:           []string{zoneID},
		AccessPermissions: true,
		Policy:            accessPolicy,
		CreatedAt:         time.Now().UTC().Add(-time.Hour),
	}
	agent.credential.Checks = []cloudflare.CapabilityCheck{
		{Kind: "verify", ResourceID: curTokID, State: "ok"},
		{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
		{Kind: "zone", ResourceID: zoneID, State: "ok"},
		{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
		{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
	}

	// While Access state is outstanding (even with zero committed routes), connect retains both Access permissions (noop).
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("dry-run while Access outstanding exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	var preview cloudflareConnectPreview
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatalf("decode preview: %v\n%s", err, out.String())
	}
	if !preview.CloudflareAccess || preview.PlannedAction != "noop" || len(preview.RemovedPermissions) != 0 {
		t.Fatalf("outstanding Access state must retain permissions and block reduction, got %+v", preview)
	}

	// Once Access cleanup completes, connect previews reduction removing both account-wide Access write groups.
	agent.credential.AccessOutstanding = false
	agent.credential.Dependencies = nil
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("dry-run after cleanup exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	var reduced cloudflareConnectPreview
	if err := json.Unmarshal(out.Bytes(), &reduced); err != nil {
		t.Fatalf("decode reduced preview: %v\n%s", err, out.String())
	}
	if reduced.CloudflareAccess || reduced.PlannedAction != "replace" || len(reduced.RemovedPermissions) != 2 {
		t.Fatalf("expected reduction preview removing 2 Access permissions, got %+v", reduced)
	}
	if reduced.CredentialPolicy == nil || reduced.CredentialPolicy.HasAccessPermissions(cftestDefaultAccessGroups()) {
		t.Fatalf("reduced policy still has Access permissions: %+v", reduced.CredentialPolicy)
	}
}

func TestCloudflareAccessDisconnectProtectsOutstandingState(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	allScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite,
		cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite, cfoauth.ScopeOfflineAccess,
	}

	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	fake, _ := setupCloudflareOAuthFixture(t, allScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	accessPolicy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
		DNS:    false,
		Access: true,
	}, cftestDefaultAccessGroups())
	if err != nil {
		t.Fatal(err)
	}
	const curTokID = "00000000000000000000000000000082"
	agent.credential.Mode = "managed"
	agent.credential.SecretName = "CF_TOKEN"
	agent.credential.Revision = 2
	agent.credential.AttemptID = "att-disc-acc-1"
	agent.credential.AccessOutstanding = true
	agent.credential.Dependencies = []string{"access"} // Prepublication protected intent only; zero ingress/routes.
	agent.credential.Current = &api.CloudflareTokenMetadata{
		ID:                curTokID,
		Name:              "kedgr-shop-prod-acc",
		AccountID:         "acct-shop",
		ClientID:          "000000000000000000000000000000a1",
		AccessPermissions: true,
		Policy:            accessPolicy,
		CreatedAt:         time.Now().UTC().Add(-time.Hour),
	}
	agent.credential.Checks = []cloudflare.CapabilityCheck{
		{Kind: "verify", ResourceID: curTokID, State: "ok"},
		{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
		{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
		{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
	}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 1 {
		t.Fatalf("disconnect with outstanding Access exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
	}
	var doc cloudflareConnectOutcomeJSON
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode disconnect JSON: %v\n%s", err, out.String())
	}
	if doc.OutcomeState != "blocked" || !strings.Contains(errs.String(), "access") {
		t.Fatalf("expected blocked outcome naming access dependency, got doc=%+v err=%q", doc, errs.String())
	}
	if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 || len(agent.secretPosts) != 0 {
		t.Fatalf("blocked disconnect mutated provider or agent")
	}
}

func TestCloudflareStatusDerivesAccessRequiredFromManifest(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	dnsScopes := []string{
		cfoauth.ScopeAccountSettingsRead, cfoauth.ScopeZoneRead, cfoauth.ScopeAccountAPITokensWrite,
		cfoauth.ScopeArgoTunnelWrite, cfoauth.ScopeDNSWrite, cfoauth.ScopeOfflineAccess,
	}

	t.Run("manifest gaining Access with non-Access credential and no outstanding state reports Access required", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		var zoneID string
		cfg, _, _ := connectFixture(t, agent, accessProtectedManifest, func(f *cftest.OAuthFake) {
			acct := f.AddAccount("acct-shop", "Shop")
			zoneID = acct.AddZone("example.com")
		})
		basePolicy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
			DNS:     true,
			Access:  false,
			ZoneIDs: []string{zoneID},
		}, cftestDefaultAccessGroups())
		if err != nil {
			t.Fatal(err)
		}
		const curTokID = "00000000000000000000000000000091"
		accessScopes := append(slices.Clone(dnsScopes), cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite)
		setupCloudflareOAuthFixture(t, accessScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			acct := f.AddAccount("acct-shop", "Shop")
			acct.AddZone("example.com")
			if _, ok := f.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID: "acct-shop",
				ID:        curTokID,
				Name:      "kedgr-shop-prod-base",
				Status:    "active",
				Policies: []cftest.TokenPolicy{
					{
						Effect: "allow",
						PermissionGroups: []cftest.PermissionGroup{
							{ID: cftest.TunnelWriteGroupID},
						},
						Resources: map[string]string{"com.cloudflare.api.account.acct-shop": "*"},
					},
					{
						Effect: "allow",
						PermissionGroups: []cftest.PermissionGroup{
							{ID: cftest.DNSWriteGroupID},
							{ID: cftest.ZoneReadGroupID},
						},
						Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
					},
				},
			}); !ok {
				t.Fatal("failed to seed base token")
			}
		})

		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.AppliedAccountID = "acct-shop"
		agent.credential.Revision = 2
		agent.credential.AttemptID = "att-base-1"
		agent.credential.RequiredZoneIDs = []string{zoneID}
		agent.credential.AccessOutstanding = false
		agent.credential.Dependencies = []string{"ingress"}
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                curTokID,
			Name:              "kedgr-shop-prod-base",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			ZoneIDs:           []string{zoneID},
			AccessPermissions: false,
			Policy:            basePolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: curTokID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}

		// JSON status derives access_required=true from manifest + outstanding state,
		// marks Access write permissions missing, and reports policy_mismatch.
		var out, errs bytes.Buffer
		code := runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("status --json exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var raw map[string]any
		if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
			t.Fatalf("decode raw JSON: %v\n%s", err, out.String())
		}
		if reqVal, ok := raw["access_required"].(bool); !ok || !reqVal {
			t.Fatalf("JSON access_required = %v (present=%v), want true\n%s", raw["access_required"], ok, out.String())
		}
		if _, hasOut := raw["access_outstanding"]; hasOut {
			t.Fatalf("JSON access_outstanding should be omitted when false, got %v", raw["access_outstanding"])
		}
		var doc cloudflareEnvironmentStatusJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode typed JSON: %v", err)
		}
		if doc.Management != "policy_mismatch" {
			t.Fatalf("Management = %q, want policy_mismatch", doc.Management)
		}
		for _, want := range []string{"access_organizations:write", "access_apps:write"} {
			if !slices.Contains(doc.RequiredPermissions, want) {
				t.Fatalf("RequiredPermissions = %v, want %s", doc.RequiredPermissions, want)
			}
			if !slices.Contains(doc.MissingPermissions, want) {
				t.Fatalf("MissingPermissions = %v, want %s", doc.MissingPermissions, want)
			}
		}

		// Text status reports Access required.
		out.Reset()
		errs.Reset()
		code = runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("status text exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if !strings.Contains(out.String(), "Access         required") {
			t.Fatalf("text status missing Access required line:\n%s", out.String())
		}
	})

	t.Run("unlinked context without manifest omits access_required in JSON", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		setupCloudflareOAuthFixture(t, nil, nil, nil)
		agent.credential.Mode = "manual"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.AppliedAccountID = "acct-shop"

		var out, errs bytes.Buffer
		code := runCloudflareStatus([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("unlinked status exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var raw map[string]any
		if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
			t.Fatalf("decode raw JSON: %v", err)
		}
		if _, ok := raw["access_required"]; ok {
			t.Fatalf("unlinked status without manifest must omit access_required, got %v\n%s", raw["access_required"], out.String())
		}
	})
}

func TestCloudflareAccessScopesBeforePolicy(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("CI", "")

	stdScopes, _ := cfoauth.ProfileScopes("dns")
	allScopes := append(slices.Clone(stdScopes), cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite)

	installFakeBrowser := func(t *testing.T, fake *cftest.OAuthFake, authURLCh chan string, browserOpens *atomic.Int32) {
		t.Helper()
		origBrowser := cloudflareBrowserOpener
		cloudflareBrowserOpener = func(_ context.Context, link string) error {
			browserOpens.Add(1)
			go func() {
				hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				r1, err := hc.Get(link)
				if err != nil {
					t.Errorf("start URL: %v", err)
					return
				}
				r1.Body.Close()
				authURL := r1.Header.Get("Location")
				authURLCh <- authURL
				parsed, err := url.Parse(authURL)
				if err != nil {
					t.Errorf("parse auth URL %q: %v", authURL, err)
					return
				}
				reqScopes := strings.Fields(parsed.Query().Get("scope"))
				fake.Configure(cftest.OAuthConfig{
					ClientID:    parsed.Query().Get("client_id"),
					GrantID:     "grant-access-upgraded",
					RedirectURI: parsed.Query().Get("redirect_uri"),
					Scopes:      reqScopes,
					Accounts:    []string{"acct-shop"},
					ExpiresIn:   3600,
				})
				r2, err := hc.Get(authURL)
				if err != nil {
					t.Errorf("authorize URL: %v", err)
					return
				}
				r2.Body.Close()
				r3, err := http.Get(r2.Header.Get("Location"))
				if err != nil {
					t.Errorf("callback URL: %v", err)
					return
				}
				r3.Body.Close()
			}()
			return nil
		}
		t.Cleanup(func() { cloudflareBrowserOpener = origBrowser })
	}

	t.Run("fresh_access_env_dry_run_reports_incomplete_plan_without_policy_error", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		dir := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
			t.Fatal(err)
		}
		fake, _ := setupCloudflareOAuthFixture(t, stdScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		beforeCalls := len(fake.Calls())

		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("dry-run text exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		text := out.String()
		for _, want := range []string{
			"Access Apps and Policies Write",
			"Access Organizations, Identity Providers, and Groups Write",
			"Cloudflare Tunnel Write",
			"DNS Write",
			"Zone Read",
			"access.write",
			"access-acct.write",
			"resolved after authorization",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("dry-run text missing %q:\n%s", want, text)
			}
		}

		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("dry-run JSON exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var preview cloudflareConnectPreview
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatalf("decode JSON preview: %v\n%s", err, out.String())
		}
		if !preview.Incomplete || !preview.AdditionalConsent || !preview.CloudflareAccess || preview.PlannedAction != "create" {
			t.Fatalf("unexpected dry-run JSON preview: %+v", preview)
		}
		if preview.CredentialPolicy != nil {
			t.Fatalf("incomplete dry-run must not invent credential_policy before authorization: %+v", preview.CredentialPolicy)
		}
		if !slices.Contains(preview.MissingScopes, "access.write") || !slices.Contains(preview.MissingScopes, "access-acct.write") {
			t.Fatalf("missing_scopes = %v, want access.write and access-acct.write", preview.MissingScopes)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "permission_groups") != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("dry-run with missing scopes must not call permission_groups or tokens_create")
		}
	})

	t.Run("fresh_access_env_interactive_connect_authorizes_then_resolves_and_creates", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		dir := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
			t.Fatal(err)
		}
		fake, _ := setupCloudflareOAuthFixture(t, stdScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		var browserOpens atomic.Int32
		authURLCh := make(chan string, 2)
		installFakeBrowser(t, fake, authURLCh, &browserOpens)

		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		origConfirm := cloudflareConfirmFunc
		var prompts []string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			prompts = append(prompts, prompt)
			return true, nil
		}
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("interactive connect exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if browserOpens.Load() != 1 {
			t.Fatalf("browser opens = %d, want 1", browserOpens.Load())
		}
		if len(prompts) != 2 {
			t.Fatalf("prompts = %q, want consent before auth plus create confirmation after policy resolution", prompts)
		}
		if agent.credential.Current == nil || !agent.credential.Current.AccessPermissions || !agent.credential.Current.Policy.HasAccessPermissions(cftestDefaultAccessGroups()) {
			t.Fatalf("expected Access-capable credential installed, got %+v", agent.credential)
		}
	})

	t.Run("fresh_access_env_declined_consent_opens_no_browser_and_changes_nothing", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		dir := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
			t.Fatal(err)
		}
		fake, _ := setupCloudflareOAuthFixture(t, stdScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		var browserOpens atomic.Int32
		authURLCh := make(chan string, 2)
		installFakeBrowser(t, fake, authURLCh, &browserOpens)

		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		origConfirm := cloudflareConfirmFunc
		var prompted bool
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			prompted = true
			if prompt != "Authorize additional Cloudflare permissions? [y/N] " {
				t.Errorf("unexpected prompt %q", prompt)
			}
			return false, nil
		}
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		if code != 1 || !prompted || !strings.Contains(errs.String(), "cancelled") {
			t.Fatalf("declined connect exit=%d prompted=%t err=%q", code, prompted, errs.String())
		}
		if browserOpens.Load() != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("declined consent mutated state: browsers=%d posts=%d", browserOpens.Load(), len(agent.secretPosts))
		}
	})

	t.Run("session_with_access_scopes_already_present_needs_no_reauthorization", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		dir := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
			t.Fatal(err)
		}
		fake, _ := setupCloudflareOAuthFixture(t, allScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		var browserOpens atomic.Int32
		authURLCh := make(chan string, 2)
		installFakeBrowser(t, fake, authURLCh, &browserOpens)

		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("already-scoped connect exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if browserOpens.Load() != 0 {
			t.Fatalf("already-scoped session opened browser %d time(s)", browserOpens.Load())
		}
		if agent.credential.Current == nil || !agent.credential.Current.AccessPermissions || !agent.credential.Current.Policy.HasAccessPermissions(cftestDefaultAccessGroups()) {
			t.Fatalf("expected Access-capable credential installed, got %+v", agent.credential)
		}
	})

	t.Run("secret_guide_offer_authorizes_access_scopes_and_installs", func(t *testing.T) {
		f := newCloudflareGuideFixture(t, true)
		f.dir = writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		authURLCh := make(chan string, 2)
		installFakeBrowser(t, f.fake, authURLCh, &f.browsers)

		var prompts []string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			prompts = append(prompts, prompt)
			return true, nil
		}
		fakeTerminalLines(t, "1")
		code, out, errs := f.run()
		if code != 0 {
			t.Fatalf("secret guide with Access manifest exit=%d out=%q err=%q", code, out, errs)
		}
		if f.browsers.Load() != 1 || len(prompts) != 2 {
			t.Fatalf("expected 1 browser auth and 2 consent prompts, got browsers=%d prompts=%q", f.browsers.Load(), prompts)
		}
		if f.agent.credential.Current == nil || !f.agent.credential.Current.AccessPermissions || !f.agent.credential.Current.Policy.HasAccessPermissions(cftestDefaultAccessGroups()) {
			t.Fatalf("expected Access-capable credential installed via secret guide, got %+v", f.agent.credential)
		}
	})

	t.Run("setup_offer_authorizes_access_scopes_and_installs", func(t *testing.T) {
		f := newSetupCloudflareReportFixture(t, true)
		f.guide.dir = writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		f.flags.dir = f.guide.dir
		m, err := manifest.Load(f.guide.dir, "prod")
		if err != nil {
			t.Fatal(err)
		}
		from, err := setupSettings(f.guide.dir, "prod", "", "", false, m)
		if err != nil {
			t.Fatal(err)
		}
		f.from = from
		authURLCh := make(chan string, 2)
		installFakeBrowser(t, f.guide.fake, authURLCh, &f.guide.browsers)

		var prompts []string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			prompts = append(prompts, prompt)
			return true, nil
		}
		fakeTerminalLines(t, "1")
		code, out, errs := f.run()
		if code != 0 {
			t.Fatalf("setup offer with Access manifest exit=%d out=%q err=%q", code, out, errs)
		}
		if f.guide.browsers.Load() != 1 || len(prompts) != 2 {
			t.Fatalf("expected 1 browser auth and 2 consent prompts, got browsers=%d prompts=%q\nout=%s\nerr=%s", f.guide.browsers.Load(), prompts, out, errs)
		}
		if f.guide.agent.credential.Current == nil || !f.guide.agent.credential.Current.AccessPermissions || !f.guide.agent.credential.Current.Policy.HasAccessPermissions(cftestDefaultAccessGroups()) {
			t.Fatalf("expected Access-capable credential installed via setup offer, got %+v\nout=%s\nerr=%s", f.guide.agent.credential, out, errs)
		}
	})
}

// installCloudflareConsentBrowser completes each browser authorization with
// exactly the scopes that were asked for.
func installCloudflareConsentBrowser(t *testing.T, fake *cftest.OAuthFake, browserOpens *atomic.Int32) {
	t.Helper()
	origBrowser := cloudflareBrowserOpener
	cloudflareBrowserOpener = func(_ context.Context, link string) error {
		browserOpens.Add(1)
		go func() {
			hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			r1, err := hc.Get(link)
			if err != nil {
				t.Errorf("start URL: %v", err)
				return
			}
			r1.Body.Close()
			authURL := r1.Header.Get("Location")
			parsed, err := url.Parse(authURL)
			if err != nil {
				t.Errorf("parse auth URL: %v", err)
				return
			}
			fake.Configure(cftest.OAuthConfig{
				ClientID:    parsed.Query().Get("client_id"),
				GrantID:     "grant-confirm-upgraded",
				RedirectURI: parsed.Query().Get("redirect_uri"),
				Scopes:      strings.Fields(parsed.Query().Get("scope")),
				Accounts:    []string{"acct-shop"},
				ExpiresIn:   3600,
			})
			r2, err := hc.Get(authURL)
			if err != nil {
				t.Errorf("authorize URL: %v", err)
				return
			}
			r2.Body.Close()
			r3, err := http.Get(r2.Header.Get("Location"))
			if err != nil {
				t.Errorf("callback URL: %v", err)
				return
			}
			r3.Body.Close()
		}()
		return nil
	}
	t.Cleanup(func() { cloudflareBrowserOpener = origBrowser })
}

// snapshotBeforeCloudflareCreate records out when the first token create
// request reaches the fake Cloudflare.
func snapshotBeforeCloudflareCreate(t *testing.T, out *bytes.Buffer, snapshot *string) {
	t.Helper()
	origRT, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") && *snapshot == "" {
			*snapshot = out.String()
		}
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		upstream := strings.TrimSuffix(origRT.APIBase, "/client/v4") + r.URL.RequestURI()
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, upstream, bytes.NewReader(body.Bytes()))
		req.Header = r.Header.Clone()
		resp, rErr := http.DefaultClient.Do(req)
		if rErr != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)
	prevRT := cloudflareRuntimeProvider
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		rt := origRT
		rt.APIBase = proxy.URL + "/client/v4"
		return rt, nil
	}
	t.Cleanup(func() { cloudflareRuntimeProvider = prevRT })
}

func TestCloudflareAccessConfirmShowsResolvedPreviewBeforeIssuance(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("CI", "")

	stdScopes, _ := cfoauth.ProfileScopes("dns")

	t.Run("connect_with_confirm_displays_resolved_policy_before_token_create", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		dir := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
			t.Fatal(err)
		}
		fake, _ := setupCloudflareOAuthFixture(t, stdScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		var browserOpens atomic.Int32
		installCloudflareConsentBrowser(t, fake, &browserOpens)

		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		origConfirm := cloudflareConfirmFunc
		var prompts []string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			prompts = append(prompts, prompt)
			return true, nil
		}
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

		var out, errs bytes.Buffer
		var beforeCreate string
		snapshotBeforeCloudflareCreate(t, &out, &beforeCreate)

		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("connect --confirm exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if browserOpens.Load() != 1 || !slices.Equal(prompts, []string{"Authorize additional Cloudflare permissions? [y/N] "}) {
			t.Fatalf("expected 1 browser auth and 1 auth consent prompt (--confirm preserves target confirmation), got browsers=%d prompts=%q", browserOpens.Load(), prompts)
		}
		authIdx := strings.Index(beforeCreate, "Opening your browser to authorize additional Cloudflare permissions.")
		resolvedIdx := strings.Index(beforeCreate, "Action        Create a dedicated Cloudflare credential")
		if authIdx < 0 || resolvedIdx < 0 || resolvedIdx <= authIdx {
			t.Fatalf("expected resolved policy preview after incremental authorization and before POST /tokens:\n%s", beforeCreate)
		}
		if !strings.Contains(beforeCreate[authIdx:], "No scheduled expiry") || !strings.Contains(beforeCreate[authIdx:], "Access Apps and Policies Write") {
			t.Fatalf("resolved preview before POST /tokens missing expiry or Access permissions:\n%s", beforeCreate[authIdx:])
		}
	})

	t.Run("rotate_with_confirm_displays_resolved_policy_before_token_create", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		t.Chdir(t.TempDir())

		var zoneID string
		fake, _ := setupCloudflareOAuthFixture(t, stdScopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			zoneID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		accessPolicy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
			DNS:     true,
			Access:  true,
			ZoneIDs: []string{zoneID},
		}, cftestDefaultAccessGroups())
		if err != nil {
			t.Fatal(err)
		}
		const oldTokenID = "00000000000000000000000000000097"
		if _, ok := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     "acct-shop",
			ID:            oldTokenID,
			Name:          "kedgr-shop-prod-orig",
			Status:        "active",
			ProvisionerID: "000000000000000000000000000000a1",
			Policies: []cftest.TokenPolicy{
				{
					Effect:    "allow",
					Resources: map[string]string{"com.cloudflare.api.account.acct-shop": "*"},
					PermissionGroups: []cftest.PermissionGroup{
						{ID: cftest.TunnelWriteGroupID},
						{ID: cftest.AccessAccountWriteGroupID},
						{ID: cftest.AccessOrganizationsWriteGroupID},
					},
				},
				{
					Effect:    "allow",
					Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
					PermissionGroups: []cftest.PermissionGroup{
						{ID: cftest.DNSWriteGroupID},
						{ID: cftest.ZoneReadGroupID},
					},
				},
			},
		}); !ok {
			t.Fatal("failed to seed existing Access token")
		}
		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.AppliedAccountID = "acct-shop"
		agent.credential.Revision = 2
		agent.credential.AttemptID = "att-rot-confirm-1"
		agent.credential.RequiredZoneIDs = []string{zoneID}
		agent.credential.AccessOutstanding = true
		agent.credential.Dependencies = []string{"access", "ingress"}
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                oldTokenID,
			Name:              "kedgr-shop-prod-orig",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			ZoneIDs:           []string{zoneID},
			AccessPermissions: true,
			Policy:            accessPolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: oldTokenID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
		}

		var browserOpens atomic.Int32
		installCloudflareConsentBrowser(t, fake, &browserOpens)

		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		origConfirm := cloudflareConfirmFunc
		var prompts []string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			prompts = append(prompts, prompt)
			return true, nil
		}
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

		var out, errs bytes.Buffer
		var beforeCreate string
		snapshotBeforeCloudflareCreate(t, &out, &beforeCreate)

		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("rotate --confirm exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if browserOpens.Load() != 1 || !slices.Equal(prompts, []string{"Authorize additional Cloudflare permissions? [y/N] "}) {
			t.Fatalf("expected 1 browser auth and 1 auth consent prompt, got browsers=%d prompts=%q", browserOpens.Load(), prompts)
		}
		authIdx := strings.Index(beforeCreate, "Opening your browser to authorize additional Cloudflare permissions.")
		if authIdx < 0 {
			t.Fatalf("missing browser authorization line before POST /tokens:\n%s", beforeCreate)
		}
		afterAuth := beforeCreate[authIdx:]
		for _, want := range []string{
			"Expiry:   No scheduled expiry",
			"Access: Apps and Policies Write (account)",
			"Access: Organizations, Identity Providers, and Groups Write (account)",
			"Cloudflare Tunnel Write (account)",
		} {
			if !strings.Contains(afterAuth, want) {
				t.Fatalf("resolved rotation preview before POST /tokens missing %q:\n%s", want, afterAuth)
			}
		}
	})
}

func TestCloudflareSavedDiscoverySessionRequiresConsentInGuides(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("CI", "")

	saveDiscoverySession := func(t *testing.T, f *cloudflareGuideFixture) {
		t.Helper()
		discScopes, err := cfoauth.ProfileScopes("discovery")
		if err != nil {
			t.Fatal(err)
		}
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := cloudflareSessionProvider()
		if err != nil {
			t.Fatal(err)
		}
		origBrowser := cloudflareBrowserOpener
		cloudflareBrowserOpener = func(_ context.Context, link string) error {
			return completeFakeStartURL(link, f.fake, rt.ClientID, discScopes)
		}
		t.Cleanup(func() { cloudflareBrowserOpener = origBrowser })
		if _, err := mgr.Login(context.Background(), cfoauth.Authorization{
			Scopes: discScopes,
			Start:  func(link string) error { return cloudflareBrowserOpener(context.Background(), link) },
		}); err != nil {
			t.Fatalf("seed discovery session: %v", err)
		}
		// Restore tracking browser opener so any unexpected browser open during the guide fails immediately.
		origTimeout := cloudflareLoginTimeout
		cloudflareLoginTimeout = 50 * time.Millisecond
		t.Cleanup(func() { cloudflareLoginTimeout = origTimeout })
		cloudflareBrowserOpener = func(_ context.Context, _ string) error {
			f.browsers.Add(1)
			return nil
		}
	}

	t.Run("secret_guide_declines_expanding_saved_discovery_session", func(t *testing.T) {
		f := newCloudflareGuideFixture(t, false)
		saveDiscoverySession(t, f)

		var seenPrompt string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			seenPrompt = prompt
			return false, nil
		}
		fakeTerminalLines(t, "1")
		code, out, errs := f.run()
		if code != 1 {
			t.Fatalf("declined secret guide exit=%d, want 1 (out=%q err=%q)", code, out, errs)
		}
		if seenPrompt != "Authorize additional Cloudflare permissions? [y/N] " {
			t.Fatalf("prompt = %q, want incremental consent prompt (out=%q err=%q)", seenPrompt, out, errs)
		}
		if f.browsers.Load() != 0 || len(f.agent.secretPosts) != 0 {
			t.Fatalf("declined discovery expansion mutated state: browsers=%d posts=%d", f.browsers.Load(), len(f.agent.secretPosts))
		}
	})

	t.Run("setup_offer_declines_expanding_saved_discovery_session", func(t *testing.T) {
		f := newSetupCloudflareReportFixture(t, false)
		saveDiscoverySession(t, f.guide)

		var seenPrompt string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			seenPrompt = prompt
			return false, nil
		}
		fakeTerminalLines(t, "1")
		_, out, errs := f.run()
		if seenPrompt != "Authorize additional Cloudflare permissions? [y/N] " {
			t.Fatalf("prompt = %q, want incremental consent prompt (out=%q err=%q)", seenPrompt, out, errs)
		}
		if f.guide.browsers.Load() != 0 || len(f.guide.agent.secretPosts) != 0 {
			t.Fatalf("declined discovery expansion in setup mutated state: browsers=%d posts=%d", f.guide.browsers.Load(), len(f.guide.agent.secretPosts))
		}
		if !strings.Contains(errs, "cancelled") {
			t.Fatalf("expected cancelled message on stderr, got %q", errs)
		}
	})
}

func TestCloudflareEquivalentManagedAccessCredentialWithNarrowSession(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("CI", "")

	stdScopes, _ := cfoauth.ProfileScopes("dns")

	setup := func(t *testing.T, scopes []string) (*fakeConnectAgent, string, *cftest.OAuthFake) {
		t.Helper()
		agent := newFakeConnectAgent(t, "shop", "prod")
		dir := writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
			t.Fatal(err)
		}
		var zoneID string
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			zoneID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		accessPolicy, err := cloudflare.ResolvePolicy("acct-shop", cloudflare.Requirements{
			DNS:     true,
			Access:  true,
			ZoneIDs: []string{zoneID},
		}, cftestDefaultAccessGroups())
		if err != nil {
			t.Fatal(err)
		}
		const curTokID = "00000000000000000000000000000098"
		if _, ok := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     "acct-shop",
			ID:            curTokID,
			Name:          "kedgr-shop-prod-access",
			Status:        "active",
			ProvisionerID: "000000000000000000000000000000a1",
			Policies: []cftest.TokenPolicy{
				{
					Effect:    "allow",
					Resources: map[string]string{"com.cloudflare.api.account.acct-shop": "*"},
					PermissionGroups: []cftest.PermissionGroup{
						{ID: cftest.TunnelWriteGroupID},
						{ID: cftest.AccessAccountWriteGroupID},
						{ID: cftest.AccessOrganizationsWriteGroupID},
					},
				},
				{
					Effect:    "allow",
					Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
					PermissionGroups: []cftest.PermissionGroup{
						{ID: cftest.DNSWriteGroupID},
						{ID: cftest.ZoneReadGroupID},
					},
				},
			},
		}); !ok {
			t.Fatal("failed to seed managed Access token")
		}
		agent.credential.Mode = "managed"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.AppliedAccountID = "acct-shop"
		agent.credential.Revision = 3
		agent.credential.AttemptID = "att-equiv-access-1"
		agent.credential.RequiredZoneIDs = []string{zoneID}
		agent.credential.AccessOutstanding = true
		agent.credential.Dependencies = []string{"access", "ingress"}
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID:                curTokID,
			Name:              "kedgr-shop-prod-access",
			AccountID:         "acct-shop",
			ClientID:          "000000000000000000000000000000a1",
			ZoneIDs:           []string{zoneID},
			AccessPermissions: true,
			Policy:            accessPolicy,
			CreatedAt:         time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: curTokID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "ok"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "ok"},
		}
		return agent, cfg, fake
	}

	t.Run("dry_run_reports_unresolved_managed_action_without_claiming_update_or_additions", func(t *testing.T) {
		_, cfg, fake := setup(t, stdScopes)
		beforeCalls := len(fake.Calls())

		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("dry-run text exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		text := out.String()
		for _, forbidden := range []string{
			"Cloudflare credentials need updating.",
			"Add account-wide permissions:",
			"Added permissions:",
		} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("equivalent managed Access dry-run must not contain %q:\n%s", forbidden, text)
			}
		}
		for _, want := range []string{
			"Additional Cloudflare consent is required.",
			"access.write",
			"access-acct.write",
			"resolved after authorization",
			"Access: Apps and Policies Write",
			"Access: Organizations, Identity Providers, and Groups Write",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("dry-run text missing %q:\n%s", want, text)
			}
		}

		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("dry-run JSON exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var preview cloudflareConnectPreview
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatalf("decode JSON preview: %v\n%s", err, out.String())
		}
		if preview.PlannedAction != "incomplete" || !preview.Incomplete || !preview.AdditionalConsent || !preview.CloudflareAccess {
			t.Fatalf("expected unresolved incomplete managed preview, got %+v", preview)
		}
		var unresolved struct {
			Permissions []string `json:"unresolved_permissions"`
		}
		if err := json.Unmarshal(out.Bytes(), &unresolved); err != nil {
			t.Fatal(err)
		}
		zoneID := preview.MatchedZones[0].ID
		wantUnresolved := []string{
			"Access: Apps and Policies Write (account)",
			"Access: Organizations, Identity Providers, and Groups Write (account)",
			"Cloudflare Tunnel Write (account)",
			"DNS Write (example.com, " + zoneID + ")",
			"Zone Read (example.com, " + zoneID + ")",
		}
		if !slices.Equal(unresolved.Permissions, wantUnresolved) {
			t.Fatalf("unresolved_permissions = %q, want %q\n%s", unresolved.Permissions, wantUnresolved, out.String())
		}
		if len(preview.AddedPermissions) != 0 || preview.CredentialPolicy != nil {
			t.Fatalf("equivalent managed Access dry-run must not report additions or invented policy: %+v", preview)
		}
		if !slices.Contains(preview.MissingScopes, "access.write") || !slices.Contains(preview.MissingScopes, "access-acct.write") {
			t.Fatalf("missing_scopes = %v, want access.write and access-acct.write", preview.MissingScopes)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "permission_groups") != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("dry-run called permission_groups or created tokens")
		}
	})

	t.Run("interactive_connect_authorizes_then_resolves_to_noop_without_creating_token", func(t *testing.T) {
		agent, cfg, fake := setup(t, stdScopes)
		var browserOpens atomic.Int32
		origBrowser := cloudflareBrowserOpener
		cloudflareBrowserOpener = func(_ context.Context, link string) error {
			browserOpens.Add(1)
			go func() {
				hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				r1, err := hc.Get(link)
				if err != nil {
					t.Errorf("start URL: %v", err)
					return
				}
				r1.Body.Close()
				authURL := r1.Header.Get("Location")
				parsed, err := url.Parse(authURL)
				if err != nil {
					t.Errorf("parse auth URL: %v", err)
					return
				}
				fake.Configure(cftest.OAuthConfig{
					ClientID:    parsed.Query().Get("client_id"),
					GrantID:     "grant-equiv-upgraded",
					RedirectURI: parsed.Query().Get("redirect_uri"),
					Scopes:      strings.Fields(parsed.Query().Get("scope")),
					Accounts:    []string{"acct-shop"},
					ExpiresIn:   3600,
				})
				r2, err := hc.Get(authURL)
				if err != nil {
					t.Errorf("authorize URL: %v", err)
					return
				}
				r2.Body.Close()
				r3, err := http.Get(r2.Header.Get("Location"))
				if err != nil {
					t.Errorf("callback URL: %v", err)
					return
				}
				r3.Body.Close()
			}()
			return nil
		}
		t.Cleanup(func() { cloudflareBrowserOpener = origBrowser })

		prevTTY := cloudflareIsTTY
		cloudflareIsTTY = func(any) bool { return true }
		t.Cleanup(func() { cloudflareIsTTY = prevTTY })

		origConfirm := cloudflareConfirmFunc
		var prompts []string
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			prompts = append(prompts, prompt)
			return true, nil
		}
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("interactive connect exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if browserOpens.Load() != 1 || !slices.Equal(prompts, []string{"Authorize additional Cloudflare permissions? [y/N] "}) {
			t.Fatalf("expected 1 browser auth and 1 auth prompt resolving to noop, got browsers=%d prompts=%q", browserOpens.Load(), prompts)
		}
		if !strings.Contains(out.String(), "already up to date. No change required.") {
			t.Fatalf("expected noop outcome after authorization, got:\n%s", out.String())
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("equivalent managed Access connect unexpectedly mutated tokens or agent")
		}
	})

	for _, tc := range []struct {
		name              string
		signedIn, confirm bool
	}{
		{name: "confirm", confirm: true},
		{name: "prompt"},
		{name: "prompt_without_extra_sign_in", signedIn: true},
	} {
		t.Run("expired_replacement_names_every_grant_before_token_create_"+tc.name, func(t *testing.T) {
			scopes := stdScopes
			if tc.signedIn {
				scopes = requiredCloudflareOAuthScopes(true, true)
			}
			agent, cfg, fake := setup(t, scopes)
			cur := agent.credential.Current
			expired := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
			cur.ExpiresAt = &expired
			if _, ok := fake.SeedAccountToken(cftest.SeedTokenFixture{AccountID: cur.AccountID, ID: cur.ID, Status: "active", ExpiresOn: expired.Format(time.RFC3339)}); !ok {
				t.Fatal("failed to expire managed token")
			}
			var browserOpens atomic.Int32
			installCloudflareConsentBrowser(t, fake, &browserOpens)

			prevTTY := cloudflareIsTTY
			cloudflareIsTTY = func(any) bool { return true }
			t.Cleanup(func() { cloudflareIsTTY = prevTTY })

			var out, errs bytes.Buffer
			var beforeCreate string
			snapshotBeforeCloudflareCreate(t, &out, &beforeCreate)

			origConfirm := cloudflareConfirmFunc
			var prompts []string
			var atLastPrompt string
			cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
				prompts = append(prompts, prompt)
				atLastPrompt = out.String()
				return true, nil
			}
			t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })

			args := []string{"--context", "shop/prod", "--config", cfg}
			wantPrompts := []string{"Authorize additional Cloudflare permissions? [y/N] "}
			switch {
			case tc.signedIn:
				wantPrompts = []string{"Replace managed Cloudflare credential " + cur.ID + " and retire it after verification? [y/N] "}
			case tc.confirm:
				args = append(args, "--confirm", "shop/prod")
			default:
				wantPrompts = append(wantPrompts, "Update the managed credential? [y/N] ")
			}
			zoneID := cur.ZoneIDs[0]
			wantPolicy := "\nPolicy:\n" +
				"  Access: Apps and Policies Write (account)\n" +
				"  Access: Organizations, Identity Providers, and Groups Write (account)\n" +
				"  Cloudflare Tunnel Write (account)\n" +
				"  DNS Write (example.com, " + zoneID + ")\n" +
				"  Zone Read (example.com, " + zoneID + ")\n\n"
			if tc.signedIn {
				if code := runCloudflareConnect(append(slices.Clone(args), "--dry-run"), &out, &errs); code != 0 || !strings.Contains(out.String(), wantPolicy) {
					t.Errorf("dry-run exit=%d, must name every grant:\n%s", code, out.String())
				}
				out.Reset()
			}
			if code := runCloudflareConnect(args, &out, &errs); code != 0 || errs.Len() != 0 {
				t.Fatalf("connect exit=%d err=%q out=%q", code, errs.String(), out.String())
			}
			if !slices.Equal(prompts, wantPrompts) {
				t.Fatalf("prompts = %q, want %q", prompts, wantPrompts)
			}

			shown := []string{beforeCreate}
			if !tc.confirm {
				shown = append(shown, atLastPrompt)
			}
			for _, text := range shown {
				resolved, found := text, true
				if !tc.signedIn {
					_, resolved, found = strings.Cut(text, "Resolved after authorization:\n")
				}
				if !found || !strings.Contains(resolved, wantPolicy) || !strings.Contains(resolved, "Replace the managed Cloudflare credential") {
					t.Fatalf("resolved preview must name every grant%q:\n%s", wantPolicy, text)
				}
				if strings.Contains(resolved, "Add account-wide permissions:") || strings.Contains(resolved, "Added permissions:") {
					t.Fatalf("unchanged grants shown as added:\n%s", resolved)
				}
			}
		})
	}
}
