package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
)

func TestCloudflareConnectPreviewsOmittedManifestFields(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	agent := newFakeCloudflareAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})

	baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - shop.example.com
`
	overlayYAML := "{}\n"
	manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, map[string]string{"prod": overlayYAML})
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}

	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop", "acct-other"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		f.AddAccount("acct-other", "Other").AddZone("other.test")
	})
	beforeCalls := len(fake.Calls())

	t.Chdir(t.TempDir())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("expected a preview for omitted manifest fields, got exit %d (out=%q err=%q)", code, out.String(), errs.String())
	}
	for _, want := range []string{"Account       Shop (acct-shop)", "Secret        CLOUDFLARE_API_TOKEN", "Action        Create a dedicated Cloudflare credential"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in the preview:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "After editing the manifest") {
		t.Errorf("the preview asks for a manifest edit:\n%s", out.String())
	}

	// Source files must remain byte-identical.
	gotBase, err := os.ReadFile(filepath.Join(manifestDir, "kedgr.yml"))
	if err != nil || string(gotBase) != baseYAML {
		t.Fatalf("base manifest changed: %q err=%v", gotBase, err)
	}
	gotOverlay, err := os.ReadFile(filepath.Join(manifestDir, "kedgr.prod.yml"))
	if err != nil || string(gotOverlay) != overlayYAML {
		t.Fatalf("overlay manifest changed: %q err=%v", gotOverlay, err)
	}

	// No token creation or agent mutations may occur.
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
			t.Fatalf("unexpected provider mutation %+v in a dry run", call)
		}
	}
	if agent.mutationCount() != 0 {
		t.Fatalf("agent received %d mutations in a dry run", agent.mutationCount())
	}
}

func TestCloudflareEffectiveHostsAndAccounts(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	agent := newFakeCloudflareAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})

	baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: ghcr.io/example/api
    roles:
      web:
        port: 8080
        hostnames:
          - api.example.com
`
	overlayYAML := `apps:
  storefront:
    kind: compose
    file: compose.yml
    hostnames:
      - {hostname: www.shop.test, service: web, port: 80}
`
	manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, map[string]string{"prod": overlayYAML})
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}

	var zExample, zShopTest string
	scopes, _ := cfoauth.ProfileScopes("dns")
	_, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop", "acct-delegated"}, func(f *cftest.OAuthFake) {
		a1 := f.AddAccount("acct-shop", "Shop")
		zExample = a1.AddZone("example.com")
		zShopTest = a1.AddZone("shop.test")
		a2 := f.AddAccount("acct-delegated", "Delegated")
		a2.AddZone("sub.example.com")
		a2.AddZone("other.net")
	})

	t.Chdir(t.TempDir())
	flags := cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		dryRun:    true,
	}
	target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
	if err != nil {
		t.Fatalf("resolveCloudflareTarget: %v", err)
	}
	plan, err := planCloudflareConnection(context.Background(), target, flags)
	if err != nil {
		t.Fatalf("planCloudflareConnection: %v", err)
	}

	wantHosts := []string{"api.example.com", "www.shop.test"}
	if !slices.Equal(plan.Hosts, wantHosts) {
		t.Fatalf("plan.Hosts = %v, want %v", plan.Hosts, wantHosts)
	}
	if plan.Account.ID != "acct-shop" {
		t.Fatalf("plan.Account.ID = %q, want acct-shop", plan.Account.ID)
	}
	gotZones, err := plan.Policy.Zones()
	if err != nil {
		t.Fatalf("plan.Policy.Zones: %v", err)
	}
	wantZones := []string{zExample, zShopTest}
	slices.Sort(wantZones)
	if !slices.Equal(gotZones, wantZones) {
		t.Fatalf("plan.Policy.Zones() = %v, want %v", gotZones, wantZones)
	}

	// Delegated subzone owned by another account must be refused instead of falling back to parent zone.
	delegatedOverlay := `apps:
  api:
    roles:
      web:
        hostnames:
          - app.sub.example.com
`
	delegatedDir := writeManifestFixture(t, t.TempDir(), baseYAML, map[string]string{"prod": delegatedOverlay})
	delegatedFlags := cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg, dir: delegatedDir, dirGiven: true},
		dryRun:    true,
	}
	delegatedTarget, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", delegatedFlags)
	if err != nil {
		t.Fatalf("delegated target: %v", err)
	}
	if _, err := planCloudflareConnection(context.Background(), delegatedTarget, delegatedFlags); err == nil {
		t.Fatal("expected refusal when hostname matches delegated subzone in another account")
	}

	// Multi-host plan whose hosts require different accounts must be refused.
	splitBase := `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: ghcr.io/example/api
    roles:
      web:
        port: 8080
        hostnames:
          - api.example.com
          - app.other.net
`
	splitDir := writeManifestFixture(t, t.TempDir(), splitBase, nil)
	splitFlags := cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg, dir: splitDir, dirGiven: true},
		dryRun:    true,
	}
	splitTarget, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", splitFlags)
	if err != nil {
		t.Fatalf("split target: %v", err)
	}
	if _, err := planCloudflareConnection(context.Background(), splitTarget, splitFlags); err == nil {
		t.Fatal("expected refusal when hostnames require different Cloudflare accounts")
	}

	// Without a fixed account ID, hosts requiring different accounts must also be refused.
	if _, _, err := resolveCloudflareAccountAndZones(cloudflare.Discovery{
		Accounts: []cloudflare.Account{{ID: "acct-shop", Name: "Shop"}, {ID: "acct-delegated", Name: "Delegated"}},
		Zones: []cloudflare.AccountZone{
			{AccountID: "acct-shop", Zone: cloudflare.Zone{ID: zExample, Name: "example.com", Status: "active"}},
			{AccountID: "acct-delegated", Zone: cloudflare.Zone{ID: "zone-other-net", Name: "other.net", Status: "active"}},
		},
	}, "", true, []string{"api.example.com", "app.other.net"}); err == nil || !strings.Contains(err.Error(), "different Cloudflare accounts") {
		t.Fatalf("expected multi-host cross-account refusal without fixed account, got %v", err)
	}
}

func TestCloudflareCleanupRetainsRequiredZones(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	var zCurrent, zRemoved, zAdopted string
	scopes, _ := cfoauth.ProfileScopes("dns")
	_, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		a := f.AddAccount("acct-shop", "Shop")
		zCurrent = a.AddZone("current.example.com")
		zRemoved = a.AddZone("removed.example.com")
		zAdopted = a.AddZone("adopted.example.com")
	})

	baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: ghcr.io/example/api
    roles:
      web:
        port: 8080
        hostnames:
          - app.current.example.com
`
	dnsOffOverlay := `ingress:
  cloudflare:
    dns: false
`
	manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, nil)
	dnsOffDir := writeManifestFixture(t, t.TempDir(), baseYAML, map[string]string{"prod": dnsOffOverlay})

	t.Run("removed and adopted routes stay in policy and Retained", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		agent.credential.Dependencies = []string{"ingress", "routes"}
		agent.credential.RequiredZoneIDs = []string{zRemoved, zAdopted}
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg, dir: manifestDir, dirGiven: true},
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatalf("planCloudflareConnection: %v", err)
		}
		gotZones, err := plan.Policy.Zones()
		if err != nil {
			t.Fatal(err)
		}
		wantZones := []string{zCurrent, zRemoved, zAdopted}
		slices.Sort(wantZones)
		if !slices.Equal(gotZones, wantZones) {
			t.Fatalf("plan.Policy.Zones() = %v, want %v", gotZones, wantZones)
		}
		joinedRetained := strings.Join(plan.Retained, "\n")
		if !strings.Contains(joinedRetained, zRemoved) || !strings.Contains(joinedRetained, zAdopted) {
			t.Fatalf("plan.Retained = %v, want retained entries for %s and %s", plan.Retained, zRemoved, zAdopted)
		}
	})

	t.Run("DNS disabled overlay retains only cleanup zones until confirmed", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		agent.credential.Dependencies = []string{"ingress", "routes"}
		agent.credential.RequiredZoneIDs = []string{zRemoved}
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg, dir: dnsOffDir, dirGiven: true},
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatalf("planCloudflareConnection: %v", err)
		}
		gotZones, err := plan.Policy.Zones()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(gotZones, []string{zRemoved}) {
			t.Fatalf("DNS-off with cleanup: got zones %v, want [%s]", gotZones, zRemoved)
		}
		if len(plan.Retained) == 0 || !strings.Contains(strings.Join(plan.Retained, "\n"), zRemoved) {
			t.Fatalf("DNS-off with cleanup: expected Retained to name %s, got %v", zRemoved, plan.Retained)
		}
	})

	t.Run("DNS disabled overlay with no cleanup dependencies omits all zone permissions", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg, dir: dnsOffDir, dirGiven: true},
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatalf("planCloudflareConnection: %v", err)
		}
		gotZones, err := plan.Policy.Zones()
		if err != nil {
			t.Fatal(err)
		}
		if len(gotZones) != 0 {
			t.Fatalf("DNS-off without cleanup: got zones %v, want none", gotZones)
		}
	})
}

func TestCloudflareDryRunHasNoSideEffects(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	agent := newFakeCloudflareAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})
	baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: ghcr.io/example/api
    roles:
      web:
        port: 8080
        hostnames:
          - api.example.com
`
	manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, nil)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}

	t.Run("expired session refreshes once and produces complete preview with zero mutations", func(t *testing.T) {
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, mem := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		mem.expire(t)
		beforeCalls := len(fake.Calls())

		t.Chdir(t.TempDir())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
		if code != 0 {
			t.Fatalf("dry-run exit=%d out=%q err=%q", code, out.String(), errs.String())
		}
		refreshes := 0
		for _, call := range fake.Calls()[beforeCalls:] {
			switch call.Operation {
			case "refresh":
				refreshes++
			case "authorize", "exchange", "tokens_create", "tokens_delete":
				t.Fatalf("unexpected side-effect operation during dry run: %+v", call)
			}
		}
		if refreshes != 1 {
			t.Fatalf("expected exactly 1 refresh during dry run, got %d", refreshes)
		}
		if agent.mutationCount() != 0 {
			t.Fatalf("agent received %d mutations during dry run", agent.mutationCount())
		}
		gotBase, err := os.ReadFile(filepath.Join(manifestDir, "kedgr.yml"))
		if err != nil || string(gotBase) != baseYAML {
			t.Fatalf("manifest changed during dry run")
		}
		if !strings.Contains(out.String(), "api.example.com") || !strings.Contains(out.String(), "acct-shop") {
			t.Fatalf("dry-run output missing preview details:\n%s", out.String())
		}
	})

	t.Run("missing session yields clearly incomplete preview without browser", func(t *testing.T) {
		_, _ = setupCloudflareOAuthFixture(t, nil, nil, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		t.Chdir(t.TempDir())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
		if code != 1 {
			t.Fatalf("expected exit 1 for incomplete signed-out preview, got %d (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(strings.ToLower(out.String()+errs.String()), "incomplete") {
			t.Fatalf("expected incomplete preview notice, got out=%q err=%q", out.String(), errs.String())
		}
	})

	t.Run("unavailable provider probe does not plan replacement", func(t *testing.T) {
		var zID string
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			zID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		policy := cloudflare.CredentialPolicy{
			AccountID: "acct-shop",
			Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account.acct-shop", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				{Resource: "com.cloudflare.api.account.zone." + zID, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
			},
		}
		managedAgent := newFakeCloudflareAgent(t, "shop", "prod")
		managedAgent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    2,
			AttemptID:   "att-2",
			Current: &api.CloudflareTokenMetadata{
				ID:        "tok-existing",
				Name:      "kedgr-shop-prod-1",
				AccountID: "acct-shop",
				ClientID:  "000000000000000000000000000000b5",
				ZoneIDs:   []string{zID},
				Policy:    policy,
				CreatedAt: time.Now().UTC(),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: "tok-existing", State: "ok"},
				{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
				{Kind: "zone", ResourceID: zID, State: "ok"},
			},
		}
		managedCfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": managedAgent.server.URL},
		})
		if err := agentclient.WriteProjectLinks(managedCfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_get",
			AccountID: "acct-shop",
			TokenID:   "tok-existing",
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusServiceUnavailable,
		})
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: managedCfg},
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatalf("planCloudflareConnection: %v", err)
		}
		if plan.Action == "replace" || plan.Action == "create" {
			t.Fatalf("unavailable provider check must not plan replacement, got Action=%q", plan.Action)
		}
		if plan.Action != "unknown" {
			t.Fatalf("expected Action=unknown on unavailable provider check, got %q", plan.Action)
		}
	})

	t.Run("healthy matching managed credential plans noop", func(t *testing.T) {
		var zID string
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			zID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		policy := cloudflare.CredentialPolicy{
			AccountID: "acct-shop",
			Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account.acct-shop", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				{Resource: "com.cloudflare.api.account.zone." + zID, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
			},
		}
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := cloudflareSessionProvider()
		if err != nil {
			t.Fatal(err)
		}
		grant, err := mgr.Access(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		issued, err := cloudflareAPIClient(rt, grant.AccessToken).CreateAccountToken(context.Background(), cloudflare.TokenSpec{
			Name:   "kedgr-shop-prod-1",
			Policy: policy,
		})
		if err != nil {
			t.Fatalf("seed child token: %v", err)
		}
		managedAgent := newFakeCloudflareAgent(t, "shop", "prod")
		managedAgent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    2,
			AttemptID:   "att-2",
			Current: &api.CloudflareTokenMetadata{
				ID:        issued.Token.ID,
				Name:      issued.Token.Name,
				AccountID: "acct-shop",
				ClientID:  rt.ClientID,
				ZoneIDs:   []string{zID},
				Policy:    policy,
				CreatedAt: time.Now().UTC(),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: issued.Token.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
				{Kind: "zone", ResourceID: zID, State: "ok"},
			},
		}
		managedCfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": managedAgent.server.URL},
		})
		if err := agentclient.WriteProjectLinks(managedCfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		before := len(fake.Calls())
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: managedCfg},
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatalf("planCloudflareConnection: %v", err)
		}
		if plan.Action != "noop" {
			t.Fatalf("healthy matching credential: got Action=%q, want noop", plan.Action)
		}
		for _, call := range fake.Calls()[before:] {
			if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
				t.Fatalf("unexpected mutation on noop dry-run: %+v", call)
			}
		}
	})
}

func TestCloudflareConnectAndStatusHelp(t *testing.T) {
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	for _, command := range []string{"connect", "status"} {
		t.Run(command, func(t *testing.T) {
			code, out, errs := runCLI("help", "cloudflare", command)
			if code != 0 || errs != "" {
				t.Fatalf("help exit=%d err=%q", code, errs)
			}
			checkGolden(t, filepath.Join("testdata", "help-cloudflare-"+command+".golden"), out, *updateGolden)
		})
	}
}

func TestCloudflareRemoteStatusAndFlagValidation(t *testing.T) {
	agent := newFakeCloudflareAgent(t, "shop", "prod")
	agent.credential = api.CloudflareCredentialStatus{
		Project:     "shop",
		Environment: "prod",
		Mode:        "manual",
		SecretName:  "CF_TOKEN",
		Revision:    0,
	}
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})
	_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)

	// Bare status stays local even when KEDGR_ENV is set; --config alone stays local too.
	t.Setenv("KEDGR_ENV", "prod")
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"cloudflare", "status", "--json"},
		{"cloudflare", "status", "--config", cfg, "--json"},
	} {
		code, out, errs := runCLI(args...)
		if code != 0 || errs != "" || !strings.Contains(out, `"signed_out"`) {
			t.Fatalf("%v should stay local: exit=%d out=%q err=%q", args, code, out, errs)
		}
		if agent.requestCount() != 0 {
			t.Fatalf("%v contacted agent unexpectedly (%d calls)", args, agent.requestCount())
		}
	}

	// Explicit --context enters remote mode without any checkout or manifest link.
	code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
	if code != 0 || errs != "" {
		t.Fatalf("remote status exit=%d out=%q err=%q", code, out, errs)
	}
	var status api.CloudflareCredentialStatus
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("decode remote status JSON: %v (%q)", err, out)
	}
	if status.Project != "shop" || status.Environment != "prod" || status.Mode != "manual" {
		t.Fatalf("unexpected remote status: %+v", status)
	}

	// Remote status rejects --manifest-dir with exit 2.
	code, _, _ = runCLI("cloudflare", "status", "--context", "shop/prod", "--manifest-dir", ".")
	if code != 2 {
		t.Fatalf("status --manifest-dir exit=%d, want 2", code)
	}

	// connect rejects invalid flag combinations with exit 2 before config/credential lookup.
	for _, args := range [][]string{
		{"cloudflare", "connect", "--resume", "--dry-run"},
		{"cloudflare", "connect", "--resume", "--account-id", "acct-1"},
		{"cloudflare", "connect", "--resume", "--manifest-dir", "."},
	} {
		code, _, _ = runCLI(args...)
		if code != 2 {
			t.Fatalf("%v exit=%d, want 2", args, code)
		}
	}
}

func TestCloudflarePlanMalformedTokenLookupReturnsUnknown(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	var zID string
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		zID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	policy := cloudflare.CredentialPolicy{
		AccountID: "acct-shop",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.acct-shop", GroupIDs: []string{cftest.TunnelWriteGroupID}},
			{Resource: "com.cloudflare.api.account.zone." + zID, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
		},
	}
	baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: ghcr.io/example/api
    roles:
      web:
        port: 8080
        hostnames:
          - api.example.com
`
	manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, nil)
	managedAgent := newFakeCloudflareAgent(t, "shop", "prod")
	managedAgent.credential = api.CloudflareCredentialStatus{
		Project:     "shop",
		Environment: "prod",
		Mode:        "managed",
		SecretName:  "CF_TOKEN",
		Revision:    2,
		AttemptID:   "att-2",
		Current: &api.CloudflareTokenMetadata{
			ID:        "tok-existing",
			Name:      "kedgr-shop-prod-1",
			AccountID: "acct-shop",
			ClientID:  "000000000000000000000000000000b5",
			ZoneIDs:   []string{zID},
			Policy:    policy,
			CreatedAt: time.Now().UTC(),
		},
		Checks: []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: "tok-existing", State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "zone", ResourceID: zID, State: "ok"},
		},
	}
	managedCfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": managedAgent.server.URL},
	})
	if err := agentclient.WriteProjectLinks(managedCfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}

	// Malformed 200 token lookup returns ErrInvalidProviderData and must yield Action=unknown, never replace.
	fake.SetFault(cftest.OAuthFault{
		Operation: "tokens_get",
		AccountID: "acct-shop",
		TokenID:   "tok-existing",
		Phase:     "before",
		Mode:      "malformed",
	})
	flags := cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: managedCfg},
		dryRun:    true,
	}
	target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
	if err != nil {
		t.Fatalf("resolveCloudflareTarget: %v", err)
	}
	plan, err := planCloudflareConnection(context.Background(), target, flags)
	if err != nil {
		t.Fatalf("planCloudflareConnection: %v", err)
	}
	if plan.Action != "unknown" {
		t.Fatalf("malformed provider token lookup: got Action=%q, want unknown", plan.Action)
	}

	// HTTP 404 (including routing error 7003) with healthy agent checks must yield Action=unknown, never replace.
	plan2, err := planCloudflareConnection(context.Background(), target, flags)
	if err != nil {
		t.Fatalf("planCloudflareConnection (404 + healthy checks): %v", err)
	}
	if plan2.Action != "unknown" {
		t.Fatalf("404 token lookup with healthy checks: got Action=%q, want unknown", plan2.Action)
	}

	// HTTP 404 combined with failed agent checks provides affirmative breakage evidence -> replace.
	managedAgent.mu.Lock()
	managedAgent.credential.Checks = []cloudflare.CapabilityCheck{
		{Kind: "verify", ResourceID: "tok-existing", State: "refused"},
		{Kind: "tunnel", ResourceID: "acct-shop", State: "refused"},
		{Kind: "zone", ResourceID: zID, State: "refused"},
	}
	managedAgent.mu.Unlock()
	failedTarget, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
	if err != nil {
		t.Fatalf("resolveCloudflareTarget (failed checks): %v", err)
	}
	plan3, err := planCloudflareConnection(context.Background(), failedTarget, flags)
	if err != nil {
		t.Fatalf("planCloudflareConnection (404 + failed checks): %v", err)
	}
	if plan3.Action != "replace" {
		t.Fatalf("404 token lookup with failed agent checks: got Action=%q, want replace", plan3.Action)
	}
}

func TestConnectAccountEligibility(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")

	t.Run("explicit --account-id conflicting with published hostname is refused", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - shop.example.com
`
		manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, map[string]string{"prod": "{}\n"})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		scopes, _ := cfoauth.ProfileScopes("dns")
		_, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop", "acct-other"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			f.AddAccount("acct-other", "Other").AddZone("other.test")
		})
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			accountID: "acct-other",
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		if plan, err := planCloudflareConnection(context.Background(), target, flags); err == nil {
			t.Fatalf("expected conflict error for --account-id acct-other, got account %q action %q", plan.Account.ID, plan.Action)
		}
	})

	t.Run("tunnel-only connect with dns false selects single accessible account despite external hostname", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    dns: false
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.external.invalid
`
		manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, map[string]string{"prod": "{}\n"})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		scopes, _ := cfoauth.ProfileScopes("dns")
		_, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatalf("planCloudflareConnection: %v", err)
		}
		if plan.Account.ID != "acct-shop" || plan.Action != "create" {
			t.Fatalf("account %q action %q, want a credential created in acct-shop", plan.Account.ID, plan.Action)
		}
	})

	t.Run("empty successful account inventory refuses explicit --account-id as inaccessible", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		baseYAML := `project: shop
network: shop
ingress:
  cloudflare:
    dns: false
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
`
		manifestDir := writeManifestFixture(t, t.TempDir(), baseYAML, map[string]string{"prod": "{}\n"})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		scopes, _ := cfoauth.ProfileScopes("dns")
		_, _ = setupCloudflareOAuthFixture(t, scopes, []string{}, func(f *cftest.OAuthFake) {
			// Session has zero accessible accounts: GET /accounts succeeds with [].
		})
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			accountID: "acct-shop",
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatalf("resolveCloudflareTarget: %v", err)
		}
		if plan, err := planCloudflareConnection(context.Background(), target, flags); err == nil || !strings.Contains(err.Error(), "not accessible") {
			t.Fatalf("expected inaccessible account error for empty inventory + --account-id acct-shop, got err=%v account %q", err, plan.Account.ID)
		}
	})
}

func TestCloudflareConnectValidatesAccountIDFlagEarly(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	agent := newFakeCloudflareAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})
	manifestDir := writeManifestFixture(t, t.TempDir(), `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
`, nil)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	beforeCalls := len(fake.Calls())

	for _, args := range [][]string{
		{"cloudflare", "connect", "--context", "shop/prod", "--config", cfg, "--dry-run", "--account-id="},
		{"cloudflare", "connect", "--context", "shop/prod", "--config", cfg, "--dry-run", "--account-id", "bad/id"},
	} {
		code, out, errs := runCLI(args...)
		if code != 2 || out != "" {
			t.Fatalf("%v: exit=%d out=%q err=%q, want exit 2 with empty stdout", args, code, out, errs)
		}
		if agent.requestCount() != 0 {
			t.Fatalf("%v: contacted agent before rejecting invalid --account-id (%d calls)", args, agent.requestCount())
		}
		if len(fake.Calls()) != beforeCalls {
			t.Fatalf("%v: contacted Cloudflare before rejecting invalid --account-id", args)
		}
	}

	code, out, errs := runCLI("cloudflare", "connect", "--context", "shop/prod", "--config", cfg, "--dry-run", "--account-id", "acct-other")
	if code != 1 || out != "" || !strings.Contains(errs, "--account-id acct-other conflicts with manifest account_id acct-shop") || len(fake.Calls()) != beforeCalls {
		t.Fatalf("flag against the manifest account: exit=%d out=%q err=%q", code, out, errs)
	}
}

func TestCloudflareDryRunIncompletePreviewOnUnavailableStoreAndRenewal(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	agent := newFakeCloudflareAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})
	manifestDir := writeManifestFixture(t, t.TempDir(), `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
`, nil)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}

	t.Run("unavailable credential store produces typed incomplete JSON preview", func(t *testing.T) {
		_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
		prevRT := cloudflareRuntimeProvider
		cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
			rt, err := prevRT()
			if err != nil {
				return rt, err
			}
			rt.SessionStore = func(string) (credstore.Store, error) { return unavailableTestStore{}, nil }
			return rt, nil
		}
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("unavailable store exit=%d, want 1", code)
		}
		var preview cloudflareConnectPreview
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatalf("expected typed incomplete JSON preview on stdout, got out=%q err=%q (unmarshal: %v)", out.String(), errs.String(), err)
		}
		if !preview.Incomplete || preview.PlannedAction != "incomplete" || preview.TargetProject != "shop" || preview.IncompleteReason == "" {
			t.Fatalf("unexpected incomplete preview: %+v", preview)
		}
	})

	t.Run("unavailable token renewal produces typed incomplete JSON preview", func(t *testing.T) {
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, mem := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		mem.expire(t)
		fake.SetFault(cftest.OAuthFault{
			Operation: "refresh",
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusServiceUnavailable,
		})
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("renewal unavailable exit=%d, want 1", code)
		}
		var preview cloudflareConnectPreview
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatalf("expected typed incomplete JSON preview on stdout, got out=%q err=%q (unmarshal: %v)", out.String(), errs.String(), err)
		}
		if !preview.Incomplete || preview.PlannedAction != "incomplete" || preview.IncompleteReason == "" {
			t.Fatalf("unexpected incomplete preview on renewal failure: %+v", preview)
		}
	})

	t.Run("canceled context is preserved as error, not swallowed into incomplete preview", func(t *testing.T) {
		scopes, _ := cfoauth.ProfileScopes("dns")
		_, mem := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		mem.expire(t)
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			dryRun:    true,
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := planCloudflareConnection(ctx, target, flags); err == nil {
			t.Fatal("expected canceled context to return an error instead of an incomplete preview")
		}
	})
}

type unavailableTestStore struct{}

func (unavailableTestStore) Get(credstore.Key) (string, error) { return "", credstore.ErrUnavailable }
func (unavailableTestStore) Set(credstore.Key, string) error   { return credstore.ErrUnavailable }
func (unavailableTestStore) Delete(credstore.Key) (bool, error) {
	return false, credstore.ErrUnavailable
}
func (unavailableTestStore) Name() string     { return "unavailable test store" }
func (unavailableTestStore) Persistent() bool { return false }

func TestCloudflarePlanCarriesVerifiedExpiryAndDistinguishesUnknown(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	var zID string
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		zID = f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	policy := cloudflare.CredentialPolicy{
		AccountID: "acct-shop",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.acct-shop", GroupIDs: []string{cftest.TunnelWriteGroupID}},
			{Resource: "com.cloudflare.api.account.zone." + zID, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
		},
	}
	manifestDir := writeManifestFixture(t, t.TempDir(), `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: ghcr.io/example/api
    roles:
      web:
        port: 8080
        hostnames:
          - api.example.com
`, nil)

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	futureExpiry := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	issued, err := cloudflareAPIClient(rt, grant.AccessToken).CreateAccountToken(context.Background(), cloudflare.TokenSpec{
		Name:      "kedgr-shop-prod-exp",
		Policy:    policy,
		ExpiresAt: &futureExpiry,
	})
	if err != nil {
		t.Fatalf("seed expiring child token: %v", err)
	}

	managedAgent := newFakeCloudflareAgent(t, "shop", "prod")
	managedAgent.credential = api.CloudflareCredentialStatus{
		Project:     "shop",
		Environment: "prod",
		Mode:        "managed",
		SecretName:  "CF_TOKEN",
		Revision:    2,
		AttemptID:   "att-exp",
		Current: &api.CloudflareTokenMetadata{
			ID:        issued.Token.ID,
			Name:      issued.Token.Name,
			AccountID: "acct-shop",
			ClientID:  rt.ClientID,
			ZoneIDs:   []string{zID},
			Policy:    policy,
			ExpiresAt: &futureExpiry,
			CreatedAt: time.Now().UTC(),
		},
		Checks: []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: issued.Token.ID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "zone", ResourceID: zID, State: "ok"},
		},
	}
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": managedAgent.server.URL},
	})
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}

	// 1. Healthy matching token with future expiry carries the expiry into noop text and JSON.
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
	if code != 0 {
		t.Fatalf("noop text preview exit=%d out=%q err=%q", code, out.String(), errs.String())
	}
	wantRFC := futureExpiry.Format(time.RFC3339)
	if !strings.Contains(out.String(), wantRFC) || strings.Contains(out.String(), "No scheduled expiry") {
		t.Fatalf("expected verified expiry %s in noop text output, got:\n%s", wantRFC, out.String())
	}

	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
	if code != 0 {
		t.Fatalf("noop JSON preview exit=%d out=%q err=%q", code, out.String(), errs.String())
	}
	var preview cloudflareConnectPreview
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatalf("decode noop JSON: %v", err)
	}
	if preview.PlannedExpiry == nil || !preview.PlannedExpiry.Equal(futureExpiry) || preview.ExpiryState != "scheduled" {
		t.Fatalf("noop JSON expiry = %v state=%q, want %v state=scheduled", preview.PlannedExpiry, preview.ExpiryState, futureExpiry)
	}

	// 2. When provider lookup is unavailable (Action=unknown), text and JSON report unknown expiry, NOT "No scheduled expiry".
	fake.SetFault(cftest.OAuthFault{
		Operation: "tokens_get",
		AccountID: "acct-shop",
		TokenID:   issued.Token.ID,
		Phase:     "before",
		Mode:      "status",
		Status:    http.StatusServiceUnavailable,
	})
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
	if code != 0 {
		t.Fatalf("unknown text preview exit=%d out=%q err=%q", code, out.String(), errs.String())
	}
	if strings.Contains(out.String(), "No scheduled expiry") || !strings.Contains(out.String(), "Unknown") {
		t.Fatalf("unknown probe text must distinguish unknown expiry from no expiry:\n%s", out.String())
	}

	fake.SetFault(cftest.OAuthFault{
		Operation: "tokens_get",
		AccountID: "acct-shop",
		TokenID:   issued.Token.ID,
		Phase:     "before",
		Mode:      "status",
		Status:    http.StatusServiceUnavailable,
	})
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
	if code != 0 {
		t.Fatalf("unknown JSON preview exit=%d out=%q err=%q", code, out.String(), errs.String())
	}
	preview = cloudflareConnectPreview{}
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatalf("decode unknown JSON: %v", err)
	}
	if preview.ExpiryState != "unknown" || preview.PlannedExpiry != nil {
		t.Fatalf("unknown probe JSON expiry = %v state=%q, want nil state=unknown", preview.PlannedExpiry, preview.ExpiryState)
	}
}

func TestCloudflareLogoutNeverDispatchesRemoteStatus(t *testing.T) {
	t.Setenv("KEDGR_ENV", "prod")
	agent := newFakeCloudflareAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})
	t.Setenv("KEDGR_CONFIG", cfg)
	scopes, _ := cfoauth.ProfileScopes("discovery")
	_, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	// Environment selectors are rejected with exit 2, send zero agent requests, and preserve the local session.
	for _, args := range [][]string{
		{"cloudflare", "logout", "--context", "shop/prod"},
		{"cloudflare", "logout", "-e", "prod"},
		{"cloudflare", "logout", "--project", "shop"},
		{"cloudflare", "logout", "--config", cfg},
	} {
		code, out, _ := runCLI(args...)
		if code != 2 || out != "" {
			t.Fatalf("%v: exit=%d out=%q, want exit 2 with empty stdout", args, code, out)
		}
		if agent.requestCount() != 0 {
			t.Fatalf("%v: contacted agent unexpectedly (%d calls)", args, agent.requestCount())
		}
		stCode, stOut, stErr := runCLI("cloudflare", "status", "--json")
		if stCode != 0 || stErr != "" || !strings.Contains(stOut, `"signed_in"`) {
			t.Fatalf("after invalid %v, session was not preserved: exit=%d out=%q err=%q", args, stCode, stOut, stErr)
		}
	}

	// Ordinary logout removes the local session without contacting any agent.
	code, out, errs := runCLI("cloudflare", "logout", "--json")
	if code != 0 || errs != "" || !strings.Contains(out, `"local_removed": true`) {
		t.Fatalf("ordinary logout failed: exit=%d out=%q err=%q", code, out, errs)
	}
	if agent.requestCount() != 0 {
		t.Fatalf("ordinary logout contacted agent unexpectedly (%d calls)", agent.requestCount())
	}
	stCode, stOut, stErr := runCLI("cloudflare", "status", "--json")
	if stCode != 0 || stErr != "" || !strings.Contains(stOut, `"signed_out"`) {
		t.Fatalf("expected signed_out after logout: exit=%d out=%q err=%q", stCode, stOut, stErr)
	}
}

func TestCloudflareTargetRefusesManualAppliedAccountMismatchBeforeDiscovery(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	agent := newFakeConnectAgent(t, "shop", "prod")
	agent.credentialHook = func(*http.Request) (int, []byte, bool) {
		return http.StatusOK, []byte(`{"project":"shop","environment":"prod","mode":"manual","secret_name":"CF_TOKEN","applied_account_id":"acct-applied","revision":0,"dependencies":["ingress"]}`), true
	}
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})
	manifestDir := writeManifestFixture(t, t.TempDir(), `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-other
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
`, nil)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
		t.Fatal(err)
	}
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-applied", "acct-other"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-applied", "Applied").AddZone("example.com")
		f.AddAccount("acct-other", "Other").AddZone("other.example.com")
	})
	beforeCalls := len(fake.Calls())

	// Manifest account_id differs from applied manual ingress account: must refuse before OAuth discovery.
	_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		dryRun:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "acct-applied") || !strings.Contains(err.Error(), "acct-other") {
		t.Fatalf("expected applied manual account mismatch error naming both accounts, got %v", err)
	}
	if len(fake.Calls()) != beforeCalls {
		t.Fatalf("contacted Cloudflare OAuth/API before refusing manual account mismatch: %d calls", len(fake.Calls())-beforeCalls)
	}

	// Explicit --account-id differing from applied manual ingress account (with omitted manifest account) is also refused before discovery.
	omittedDir := writeManifestFixture(t, t.TempDir(), `project: shop
network: shop
ingress:
  cloudflare:
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
`, nil)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": omittedDir}); err != nil {
		t.Fatal(err)
	}
	_, err = resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		accountID: "acct-other",
		dryRun:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "acct-applied") || !strings.Contains(err.Error(), "acct-other") {
		t.Fatalf("expected --account-id conflict with applied manual account, got %v", err)
	}
	if len(fake.Calls()) != beforeCalls {
		t.Fatalf("contacted Cloudflare OAuth/API before refusing --account-id manual conflict: %d calls", len(fake.Calls())-beforeCalls)
	}
}
