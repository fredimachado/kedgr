package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
)

func TestCloudflareStatusWithoutCheckoutOrOAuth(t *testing.T) {
	const (
		accountID  = "acct-shop"
		zoneID     = "zone-shop-1"
		approvalID = "0123456789abcdef0123456789abcdef"
	)
	makePolicy := func(withDNS bool) cloudflare.CredentialPolicy {
		pols := []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
		}
		if withDNS {
			pols = append(pols, cloudflare.Policy{
				Resource: "com.cloudflare.api.account.zone." + zoneID,
				GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID},
			})
		}
		return cloudflare.CredentialPolicy{AccountID: accountID, Policies: pols}
	}

	setupNoCheckoutNoOAuth := func(t *testing.T, agent *fakeConnectAgent) string {
		t.Helper()
		t.Setenv("KEDGR_ENV", "")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			agent.project: {agent.env: agent.server.URL},
		})
		t.Setenv("KEDGR_CONFIG", cfg)
		// Deliberately DO NOT write config.links.json and sign out OAuth (empty scopes).
		_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
		t.Chdir(t.TempDir())
		return cfg
	}

	t.Run("manual mode reports manual without inventing name expiry or provider ID", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		agent.credential = api.CloudflareCredentialStatus{
			Project:      "shop",
			Environment:  "prod",
			Mode:         "manual",
			SecretName:   "CF_TOKEN",
			Revision:     0,
			Dependencies: []string{"ingress"},
		}
		cfg := setupNoCheckoutNoOAuth(t, agent)

		target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil {
			t.Fatalf("cloudflareEnvironmentStatus: %v", err)
		}
		if res.Project != "shop" || res.Environment != "prod" || res.Authentication != "manual" || res.Management != "manual" {
			t.Fatalf("unexpected manual status: %+v", res)
		}
		if res.Name != "" || res.ExpiresAt != nil || res.PreviousTokenID != "" {
			t.Fatalf("manual mode must never invent name, expiry or provider ID: %+v", res)
		}
		if len(res.Verified) != 0 || len(res.Unchecked) == 0 {
			t.Fatalf("manual mode must mark permissions unchecked, not verified: verified=%v unchecked=%v", res.Verified, res.Unchecked)
		}

		// CLI text & JSON work without checkout or OAuth.
		code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("manual status --json exit=%d err=%q", code, errs)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out)
		}
		if doc["authentication"] != "manual" || doc["management"] != "manual" {
			t.Fatalf("unexpected JSON manual fields: %v", doc)
		}
		if _, hasName := doc["token_name"]; hasName {
			t.Fatalf("manual JSON must not invent token_name: %v", doc)
		}
	})

	t.Run("managed mode without OAuth separates recorded policy from live reads and marks writes unchecked", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		policy := makePolicy(true)
		createdAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   "0123456789abcdef0123456789abcdef",
			Current: &api.CloudflareTokenMetadata{
				ID:        "tok-managed-1",
				Name:      "kedgr-shop-prod-1",
				AccountID: accountID,
				ClientID:  "000000000000000000000000000000b5",
				ZoneIDs:   []string{zoneID},
				Policy:    policy,
				CreatedAt: createdAt,
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: "tok-managed-1", State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
		}
		cfg := setupNoCheckoutNoOAuth(t, agent)

		target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil {
			t.Fatalf("cloudflareEnvironmentStatus: %v", err)
		}
		if res.Authentication != "managed" || res.Management != "managed" || res.AccountID != accountID || res.Name != "kedgr-shop-prod-1" {
			t.Fatalf("unexpected managed status: %+v", res)
		}
		// Successful GETs prove read access only; write permissions MUST remain unchecked without OAuth.
		if !slices.Contains(res.Verified, "tunnel:read") || !slices.Contains(res.Verified, "zone:"+zoneID+":read") {
			t.Fatalf("expected live GET reads in Verified, got %v", res.Verified)
		}
		if slices.Contains(res.Verified, "tunnel:write") || slices.Contains(res.Verified, "dns:write") {
			t.Fatalf("unchecked write permissions must NEVER be labeled verified: %v", res.Verified)
		}
		if !slices.Contains(res.Unchecked, "tunnel:write") || !slices.Contains(res.Unchecked, "dns:write") {
			t.Fatalf("expected write permissions in Unchecked offline, got %v", res.Unchecked)
		}

		// Text output reports recorded policy separately from current agent reads.
		code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg)
		if code != 0 || errs != "" {
			t.Fatalf("managed status text exit=%d err=%q", code, errs)
		}
		if !strings.Contains(out, "Unchecked") || !strings.Contains(out, "Recorded") {
			t.Fatalf("text output must report recorded verification separately from live reads:\n%s", out)
		}
	})

	t.Run("managed mode with usable OAuth independently verifies provider policy", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		t.Setenv("KEDGR_ENV", "")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		t.Setenv("KEDGR_CONFIG", cfg)
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{accountID}, func(f *cftest.OAuthFake) {
			f.AddAccount(accountID, "Shop").AddZone("example.com")
		})
		t.Chdir(t.TempDir())
		realZone := firstZoneID(t, fake, accountID)
		policy := cloudflare.CredentialPolicy{
			AccountID: accountID,
			Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
				{Resource: "com.cloudflare.api.account.zone." + realZone, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
			},
		}
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     accountID,
			Name:          "kedgr-shop-prod-live",
			ProvisionerID: "000000000000000000000000000000b5",
			Policies: []cftest.TokenPolicy{
				{
					Effect:           "allow",
					PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write"}},
					Resources:        map[string]string{"com.cloudflare.api.account." + accountID: "*"},
				},
				{
					Effect: "allow",
					PermissionGroups: []cftest.PermissionGroup{
						{ID: cftest.DNSWriteGroupID, Name: "DNS Write"},
						{ID: cftest.ZoneReadGroupID, Name: "Zone Read"},
					},
					Resources: map[string]string{"com.cloudflare.api.account.zone." + realZone: "*"},
				},
			},
		})
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   "0123456789abcdef0123456789abcdef",
			Current: &api.CloudflareTokenMetadata{
				ID:        tokID,
				Name:      "kedgr-shop-prod-live",
				AccountID: accountID,
				ClientID:  "000000000000000000000000000000b5",
				ZoneIDs:   []string{realZone},
				Policy:    policy,
				CreatedAt: time.Now().UTC(),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: realZone, State: "ok"},
			},
		}

		target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil {
			t.Fatalf("cloudflareEnvironmentStatus with OAuth: %v", err)
		}
		if !slices.Contains(res.Verified, "tunnel:write") || !slices.Contains(res.Verified, "dns:write") || len(res.Unchecked) != 0 {
			t.Fatalf("expected OAuth policy verification to verify write permissions: verified=%v unchecked=%v", res.Verified, res.Unchecked)
		}
	})

	t.Run("distinguishes missing, unavailable readback, pending approval, active replacement, and detached retirement", func(t *testing.T) {
		policy := makePolicy(true)
		now := time.Now().UTC()

		// Missing with no pending approval.
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg := setupNoCheckoutNoOAuth(t, agent)
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil || res.Authentication != "none" || res.Management != "missing" {
			t.Fatalf("missing status: res=%+v err=%v", res, err)
		}

		// Pending approval.
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Status:  "pending",
			Plan:    json.RawMessage(`{"action":"set","name":"CF_TOKEN","exists":false,"cloudflare":{"action":"install","expected_revision":0,"account_id":"acct-shop","attempt_id":"0123456789abcdef0123456789abcdef"}}`),
			Created: now,
			Expires: now.Add(time.Hour),
		}}
		target, _ = resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		res, err = cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil || res.Management != "pending_approval" {
			t.Fatalf("pending approval status: res=%+v err=%v", res, err)
		}
		agent.approvals = nil

		// Unavailable readback on managed credential.
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   "0123456789abcdef0123456789abcdef",
			Current: &api.CloudflareTokenMetadata{
				ID: "tok-1", Name: "kedgr-shop-prod-1", AccountID: accountID, ClientID: "c1",
				ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: now,
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: "tok-1", State: "unavailable"},
				{Kind: "tunnel", ResourceID: accountID, State: "unavailable"},
				{Kind: "zone", ResourceID: zoneID, State: "unavailable"},
			},
		}
		target, _ = resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		res, err = cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil || res.Management != "unavailable_readback" || len(res.Verified) != 0 {
			t.Fatalf("unavailable readback status: res=%+v err=%v", res, err)
		}

		// Active replacement awaiting retirement.
		agent.credential.Revision = 2
		agent.credential.Current.ID = "tok-2"
		agent.credential.Previous = &api.CloudflareTokenMetadata{
			ID: "tok-1", Name: "kedgr-shop-prod-1", AccountID: accountID, ClientID: "c1",
			ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: now.Add(-time.Hour),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: "tok-2", State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}
		target, _ = resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		res, err = cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil || res.Management != "active_replacement_awaiting_retirement" || res.PreviousTokenID != "tok-1" {
			t.Fatalf("active replacement awaiting retirement: res=%+v err=%v", res, err)
		}

		// Detached credential awaiting retirement (mode: pending).
		agent.credential.Mode = "pending"
		agent.credential.Current = nil
		agent.credential.Checks = nil
		target, _ = resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		res, err = cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil || res.Authentication != "pending_retirement" || res.Management != "detached_awaiting_retirement" || res.PreviousTokenID != "tok-1" {
			t.Fatalf("detached awaiting retirement: res=%+v err=%v", res, err)
		}
	})
}

func TestCloudflareManualStatusUsesIngressStatusEndpoint(t *testing.T) {
	setupManual := func(t *testing.T, agent *fakeConnectAgent) string {
		t.Helper()
		t.Setenv("KEDGR_ENV", "")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			agent.project: {agent.env: agent.server.URL},
		})
		t.Setenv("KEDGR_CONFIG", cfg)
		_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
		t.Chdir(t.TempDir())
		return cfg
	}

	t.Run("healthy configured ingress reports available Cloudflare health", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		agent.credential = api.CloudflareCredentialStatus{
			Project:      "shop",
			Environment:  "prod",
			Mode:         "manual",
			SecretName:   "CF_TOKEN",
			Dependencies: []string{"ingress"},
		}
		agent.ingress = &api.IngressStatus{
			Configured: true,
			Cloudflare: "available",
		}
		cfg := setupManual(t, agent)

		code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("manual status --json exit=%d err=%q", code, errs)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out)
		}
		health, _ := doc["agent_health"].(string)
		if health != "ingress configured; cloudflare available" {
			t.Fatalf("expected healthy ingress readback, got agent_health=%q (requests=%v)", health, agent.requests)
		}
		if !slices.ContainsFunc(agent.requests, func(req string) bool { return strings.HasSuffix(req, "/ingress/status") }) {
			t.Fatalf("expected GET /ingress/status request, got %v", agent.requests)
		}
	})

	t.Run("unavailable ingress status endpoint is distinguished from healthy readback", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		agent.credential = api.CloudflareCredentialStatus{
			Project:      "shop",
			Environment:  "prod",
			Mode:         "manual",
			SecretName:   "CF_TOKEN",
			Dependencies: []string{"ingress"},
		}
		agent.ingressStatus = 503
		cfg := setupManual(t, agent)

		code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("manual status --json exit=%d err=%q", code, errs)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out)
		}
		health, _ := doc["agent_health"].(string)
		if !strings.Contains(health, "unavailable") {
			t.Fatalf("expected unavailable agent_health on 503, got %q", health)
		}

		// Text output also surfaces the unavailable health rather than generic stored fallback.
		code, txt, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg)
		if code != 0 || errs != "" {
			t.Fatalf("manual status text exit=%d err=%q", code, errs)
		}
		if !strings.Contains(txt, "Agent health") || !strings.Contains(txt, "unavailable") {
			t.Fatalf("expected unavailable Agent health in text output:\n%s", txt)
		}
	})
}

// The agent's ingress health string is printed as it arrives, so the text output filters it.
func TestCloudflareManualStatusFiltersAgentHealth(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	agent.credential = api.CloudflareCredentialStatus{Project: "shop", Environment: "prod", Mode: "manual", SecretName: "CF_TOKEN"}
	agent.ingress = &api.IngressStatus{Configured: true, Cloudflare: "available\x1b]0;x\x07\nManagement     managed"}
	t.Setenv("KEDGR_ENV", "")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	t.Setenv("KEDGR_CONFIG", cfg)
	_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
	t.Chdir(t.TempDir())

	code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg)
	if code != 0 || errs != "" {
		t.Fatalf("exit=%d err=%q", code, errs)
	}
	want := `Agent health   ingress configured; cloudflare available\x1b]0;x\x07 Management     managed` + "\n"
	if !strings.Contains(out, want) || strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("status output lacks %q:\n%q", want, out)
	}
}

func TestCloudflareManualStatusReportsAppliedAccountID(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	agent.credentialHook = func(*http.Request) (int, []byte, bool) {
		return http.StatusOK, []byte(`{"project":"shop","environment":"prod","mode":"manual","secret_name":"CF_TOKEN","applied_account_id":"acct-manual-1","revision":0,"dependencies":["ingress"]}`), true
	}
	agent.ingress = &api.IngressStatus{Configured: true, Cloudflare: "available"}
	t.Setenv("KEDGR_ENV", "")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": agent.server.URL},
	})
	t.Setenv("KEDGR_CONFIG", cfg)
	_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
	t.Chdir(t.TempDir())

	code, txt, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg)
	if code != 0 || errs != "" {
		t.Fatalf("manual status text exit=%d err=%q", code, errs)
	}
	if !strings.Contains(txt, "Account        acct-manual-1") {
		t.Fatalf("expected applied account in manual text output:\n%s", txt)
	}

	code, js, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
	if code != 0 || errs != "" {
		t.Fatalf("manual status JSON exit=%d err=%q", code, errs)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(js), &doc); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, js)
	}
	if doc["applied_account_id"] != "acct-manual-1" {
		t.Fatalf("expected applied_account_id=acct-manual-1 in manual JSON, got %v", doc)
	}
}

func TestCloudflareStatusSeparatesPerRightDriftFromMetadataDiscrepancies(t *testing.T) {
	const accountID = "acct-shop"

	setupLive := func(t *testing.T, livePolicies []cftest.TokenPolicy, liveStatus string, liveExpiry *time.Time, recordedExpiry *time.Time, verifyState string, catalogFault bool) (string, *fakeConnectAgent, cloudflareEnvironmentResult) {
		t.Helper()
		agent := newFakeConnectAgent(t, "shop", "prod")
		t.Setenv("KEDGR_ENV", "")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		t.Setenv("KEDGR_CONFIG", cfg)
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{accountID}, func(f *cftest.OAuthFake) {
			f.AddAccount(accountID, "Shop").AddZone("example.com")
		})
		t.Chdir(t.TempDir())
		realZone := firstZoneID(t, fake, accountID)
		recordedPolicy := cloudflare.CredentialPolicy{
			AccountID: accountID,
			Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
				{Resource: "com.cloudflare.api.account.zone." + realZone, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
			},
		}
		// Replace placeholder zone resource with realZone.
		resolvedPolicies := make([]cftest.TokenPolicy, len(livePolicies))
		for i, p := range livePolicies {
			res := make(map[string]string, len(p.Resources))
			for k, v := range p.Resources {
				res[strings.ReplaceAll(k, "<ZONE>", realZone)] = v
			}
			p.Resources = res
			resolvedPolicies[i] = p
		}
		liveExpiryStr := ""
		if liveExpiry != nil {
			liveExpiryStr = liveExpiry.UTC().Format(time.RFC3339)
		}
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     accountID,
			Name:          "kedgr-shop-prod-live",
			Status:        liveStatus,
			ExpiresOn:     liveExpiryStr,
			ProvisionerID: "000000000000000000000000000000b5",
			Policies:      resolvedPolicies,
		})
		if catalogFault {
			fake.SetFault(cftest.OAuthFault{
				Operation: "permission_groups",
				AccountID: accountID,
				Phase:     "before",
				Mode:      "status",
				Status:    http.StatusServiceUnavailable,
			})
		}
		agent.credential = api.CloudflareCredentialStatus{
			Project:          "shop",
			Environment:      "prod",
			Mode:             "managed",
			SecretName:       "CF_TOKEN",
			AppliedAccountID: accountID,
			Revision:         1,
			AttemptID:        "0123456789abcdef0123456789abcdef",
			Current: &api.CloudflareTokenMetadata{
				ID:        tokID,
				Name:      "kedgr-shop-prod-live",
				AccountID: accountID,
				ClientID:  "000000000000000000000000000000b5",
				ZoneIDs:   []string{realZone},
				Policy:    recordedPolicy,
				ExpiresAt: recordedExpiry,
				CreatedAt: time.Now().UTC(),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: verifyState},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: realZone, State: "ok"},
			},
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		return cfg, agent, res
	}

	t.Run("partial policy drift marks only absent DNS Write missing and keeps Tunnel Write verified", func(t *testing.T) {
		_, _, res := setupLive(t, []cftest.TokenPolicy{
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write"}},
				Resources:        map[string]string{"com.cloudflare.api.account." + accountID: "*"},
			},
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.ZoneReadGroupID, Name: "Zone Read"}},
				Resources:        map[string]string{"com.cloudflare.api.account.zone.<ZONE>": "*"},
			},
		}, "active", nil, nil, "ok", false)

		if !slices.Contains(res.Verified, "tunnel:write") {
			t.Fatalf("expected intact tunnel:write in Verified, got verified=%v missing=%v unchecked=%v", res.Verified, res.Missing, res.Unchecked)
		}
		if slices.Contains(res.Missing, "tunnel:write") {
			t.Fatalf("intact tunnel:write must not be marked missing: %v", res.Missing)
		}
		if !slices.Contains(res.Missing, "dns:write") {
			t.Fatalf("expected absent dns:write in Missing, got missing=%v verified=%v unchecked=%v", res.Missing, res.Verified, res.Unchecked)
		}
	})

	t.Run("expiry-only change with agent verify invalid keeps permissions non-missing and reports discrepancy", func(t *testing.T) {
		future := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
		cfg, _, res := setupLive(t, []cftest.TokenPolicy{
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write"}},
				Resources:        map[string]string{"com.cloudflare.api.account." + accountID: "*"},
			},
			{
				Effect: "allow",
				PermissionGroups: []cftest.PermissionGroup{
					{ID: cftest.DNSWriteGroupID, Name: "DNS Write"},
					{ID: cftest.ZoneReadGroupID, Name: "Zone Read"},
				},
				Resources: map[string]string{"com.cloudflare.api.account.zone.<ZONE>": "*"},
			},
		}, "active", &future, nil, "invalid", false)

		if !slices.Contains(res.Verified, "tunnel:write") || !slices.Contains(res.Verified, "dns:write") {
			t.Fatalf("expiry-only change must keep write permissions verified: verified=%v missing=%v unchecked=%v", res.Verified, res.Missing, res.Unchecked)
		}
		if len(res.Missing) != 0 {
			t.Fatalf("expiry-only change with verify:invalid must not mark any permission missing: %v", res.Missing)
		}
		if !slices.Contains(res.Unchecked, "token:verify") {
			t.Fatalf("verify:invalid must classify token:verify as unchecked: unchecked=%v", res.Unchecked)
		}
		if res.Management == "credential_refused" || res.Management != "metadata_mismatch" {
			t.Fatalf("Management = %q, want metadata_mismatch (not credential_refused)", res.Management)
		}
		code, js, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("status --json exit=%d err=%q", code, errs)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(js), &doc); err != nil {
			t.Fatalf("decode JSON: %v", err)
		}
		rawDisc, ok := doc["metadata_discrepancies"].([]any)
		var discs []string
		if ok {
			for _, item := range rawDisc {
				if s, ok := item.(string); ok {
					discs = append(discs, s)
				}
			}
		}
		if !slices.Contains(discs, "expiry_mismatch") || !slices.ContainsFunc(discs, func(s string) bool { return strings.HasPrefix(s, "verification returned inconsistent data:") }) {
			t.Fatalf("expected inconsistent-data and expiry_mismatch discrepancies, got %v", doc["metadata_discrepancies"])
		}
		code, txt, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg)
		if code != 0 || errs != "" {
			t.Fatalf("status text exit=%d err=%q", code, errs)
		}
		if strings.Contains(txt, "Missing") || strings.Contains(txt, "credential_refused") || !strings.Contains(txt, "verification returned inconsistent data:") {
			t.Fatalf("unexpected text output for expiry-only verify:invalid:\n%s", txt)
		}
	})

	t.Run("unresolved zone right when permission catalog is unavailable stays unchecked", func(t *testing.T) {
		_, _, res := setupLive(t, []cftest.TokenPolicy{
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write"}},
				Resources:        map[string]string{"com.cloudflare.api.account." + accountID: "*"},
			},
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.ZoneReadGroupID, Name: "Zone Read"}},
				Resources:        map[string]string{"com.cloudflare.api.account.zone.<ZONE>": "*"},
			},
		}, "active", nil, nil, "ok", true)

		if !slices.Contains(res.Verified, "tunnel:write") {
			t.Fatalf("expected intact account right tunnel:write verified even without catalog, got verified=%v missing=%v unchecked=%v", res.Verified, res.Missing, res.Unchecked)
		}
		if slices.Contains(res.Missing, "dns:write") || slices.Contains(res.Verified, "dns:write") || !slices.Contains(res.Unchecked, "dns:write") {
			t.Fatalf("expected unresolved dns:write to stay unchecked when catalog is unavailable: verified=%v missing=%v unchecked=%v", res.Verified, res.Missing, res.Unchecked)
		}
	})
}

func TestCloudflareReplacementProviderMismatchBlocksRetirementGuidance(t *testing.T) {
	const accountID = "acct-shop"

	runCase := func(t *testing.T, livePolicies []cftest.TokenPolicy, liveStatus string) (cloudflareEnvironmentResult, map[string]any) {
		t.Helper()
		agent := newFakeConnectAgent(t, "shop", "prod")
		t.Setenv("KEDGR_ENV", "")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		t.Setenv("KEDGR_CONFIG", cfg)
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{accountID}, func(f *cftest.OAuthFake) {
			f.AddAccount(accountID, "Shop").AddZone("example.com")
		})
		t.Chdir(t.TempDir())
		realZone := firstZoneID(t, fake, accountID)
		recordedPolicy := cloudflare.CredentialPolicy{
			AccountID: accountID,
			Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
				{Resource: "com.cloudflare.api.account.zone." + realZone, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
			},
		}
		resolvedPolicies := make([]cftest.TokenPolicy, len(livePolicies))
		for i, p := range livePolicies {
			res := make(map[string]string, len(p.Resources))
			for k, v := range p.Resources {
				res[strings.ReplaceAll(k, "<ZONE>", realZone)] = v
			}
			p.Resources = res
			resolvedPolicies[i] = p
		}
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     accountID,
			Name:          "kedgr-shop-prod-new",
			Status:        liveStatus,
			ProvisionerID: "000000000000000000000000000000b5",
			Policies:      resolvedPolicies,
		})
		now := time.Now().UTC()
		agent.credential = api.CloudflareCredentialStatus{
			Project:          "shop",
			Environment:      "prod",
			Mode:             "managed",
			SecretName:       "CF_TOKEN",
			AppliedAccountID: accountID,
			Revision:         2,
			AttemptID:        "0123456789abcdef0123456789abcdef",
			Current: &api.CloudflareTokenMetadata{
				ID: tokID, Name: "kedgr-shop-prod-new", AccountID: accountID, ClientID: "000000000000000000000000000000b5",
				ZoneIDs: []string{realZone}, Policy: recordedPolicy, CreatedAt: now,
			},
			Previous: &api.CloudflareTokenMetadata{
				ID: "tok-prev-1", Name: "kedgr-shop-prod-old", AccountID: accountID, ClientID: "000000000000000000000000000000b5",
				ZoneIDs: []string{realZone}, Policy: recordedPolicy, CreatedAt: now.Add(-time.Hour),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: realZone, State: "ok"},
			},
			ActionRequired: "retire_previous",
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := cloudflareEnvironmentStatus(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		code, js, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("status --json exit=%d err=%q", code, errs)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(js), &doc); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, js)
		}
		return res, doc
	}

	t.Run("missing DNS Write with healthy read probes refuses retirement guidance", func(t *testing.T) {
		res, doc := runCase(t, []cftest.TokenPolicy{
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write"}},
				Resources:        map[string]string{"com.cloudflare.api.account." + accountID: "*"},
			},
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.ZoneReadGroupID, Name: "Zone Read"}},
				Resources:        map[string]string{"com.cloudflare.api.account.zone.<ZONE>": "*"},
			},
		}, "active")
		if res.Management != "active_replacement_verification_failed" {
			t.Fatalf("Management = %q, want active_replacement_verification_failed (recovery=%v)", res.Management, res.Recovery)
		}
		if doc["action_required"] != "verify_replacement" {
			t.Fatalf("JSON action_required = %v, want verify_replacement (must not preserve agent retire_previous)", doc["action_required"])
		}
		joined := strings.Join(res.Recovery, " ")
		if strings.Contains(joined, "retire previous") || strings.Contains(joined, "--resume") {
			t.Fatalf("must not instruct retiring previous credential when replacement lost DNS Write: %v", res.Recovery)
		}
	})

	t.Run("inactive replacement token refuses retirement guidance", func(t *testing.T) {
		res, doc := runCase(t, []cftest.TokenPolicy{
			{
				Effect:           "allow",
				PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write"}},
				Resources:        map[string]string{"com.cloudflare.api.account." + accountID: "*"},
			},
			{
				Effect: "allow",
				PermissionGroups: []cftest.PermissionGroup{
					{ID: cftest.DNSWriteGroupID, Name: "DNS Write"},
					{ID: cftest.ZoneReadGroupID, Name: "Zone Read"},
				},
				Resources: map[string]string{"com.cloudflare.api.account.zone.<ZONE>": "*"},
			},
		}, "disabled")
		if res.Management != "active_replacement_verification_failed" {
			t.Fatalf("Management = %q, want active_replacement_verification_failed (recovery=%v)", res.Management, res.Recovery)
		}
		if doc["action_required"] != "verify_replacement" {
			t.Fatalf("JSON action_required = %v, want verify_replacement (must not preserve agent retire_previous)", doc["action_required"])
		}
		joined := strings.Join(res.Recovery, " ")
		if strings.Contains(joined, "retire previous") || strings.Contains(joined, "--resume") {
			t.Fatalf("must not instruct retiring previous credential when replacement is disabled: %v", res.Recovery)
		}
	})
}

func TestCloudflareStatusReportsLocalAuthProviderCheckAndRequiredPermissions(t *testing.T) {
	const accountID = "acct-shop"

	t.Run("manual environment reports local sign-in state separately from manual credential mode", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			setupAuth   func(t *testing.T)
			wantJSON    string
			wantTextSub string
		}{
			{
				name: "signed in",
				setupAuth: func(t *testing.T) {
					scopes, _ := cfoauth.ProfileScopes("discovery")
					_, _ = setupCloudflareOAuthFixture(t, scopes, []string{accountID}, func(f *cftest.OAuthFake) {
						f.AddAccount(accountID, "Shop")
					})
				},
				wantJSON:    "signed_in",
				wantTextSub: "Local auth     signed in",
			},
			{
				name: "signed out",
				setupAuth: func(t *testing.T) {
					_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
				},
				wantJSON:    "signed_out",
				wantTextSub: "Local auth     signed out",
			},
			{
				name: "unavailable store",
				setupAuth: func(t *testing.T) {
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
				},
				wantJSON:    "store_unavailable",
				wantTextSub: "Local auth     unavailable store",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				agent.credential = api.CloudflareCredentialStatus{
					Project:          "shop",
					Environment:      "prod",
					Mode:             "manual",
					SecretName:       "CF_TOKEN",
					AppliedAccountID: accountID,
					Dependencies:     []string{"ingress"},
				}
				agent.ingress = &api.IngressStatus{Configured: true, Cloudflare: "available"}
				t.Setenv("KEDGR_ENV", "")
				cfg := writeCLIConfigEntries(t, map[string]map[string]string{
					"shop": {"prod": agent.server.URL},
				})
				t.Setenv("KEDGR_CONFIG", cfg)
				tc.setupAuth(t)
				t.Chdir(t.TempDir())

				code, txt, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg)
				if code != 0 || errs != "" {
					t.Fatalf("text exit=%d err=%q", code, errs)
				}
				if !strings.Contains(txt, "Authentication manual") || !strings.Contains(txt, tc.wantTextSub) {
					t.Fatalf("expected manual credential mode and %q in text:\n%s", tc.wantTextSub, txt)
				}

				code, js, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
				if code != 0 || errs != "" {
					t.Fatalf("json exit=%d err=%q", code, errs)
				}
				var doc map[string]any
				if err := json.Unmarshal([]byte(js), &doc); err != nil {
					t.Fatalf("decode JSON: %v", err)
				}
				if doc["authentication"] != "manual" || doc["local_authentication"] != tc.wantJSON {
					t.Fatalf("JSON authentication=%v local_authentication=%v, want manual / %s", doc["authentication"], doc["local_authentication"], tc.wantJSON)
				}
			})
		}
	})

	t.Run("managed status distinguishes offline, renewal failure, and unavailable provider readback and prints Required in text", func(t *testing.T) {
		makeManagedAgent := func(t *testing.T, realZone, tokID string) (*fakeConnectAgent, string) {
			t.Helper()
			agent := newFakeConnectAgent(t, "shop", "prod")
			policy := cloudflare.CredentialPolicy{
				AccountID: accountID,
				Policies: []cloudflare.Policy{
					{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
					{Resource: "com.cloudflare.api.account.zone." + realZone, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
				},
			}
			agent.credential = api.CloudflareCredentialStatus{
				Project:          "shop",
				Environment:      "prod",
				Mode:             "managed",
				SecretName:       "CF_TOKEN",
				AppliedAccountID: accountID,
				Revision:         1,
				AttemptID:        "0123456789abcdef0123456789abcdef",
				Current: &api.CloudflareTokenMetadata{
					ID: tokID, Name: "kedgr-shop-prod-1", AccountID: accountID, ClientID: "000000000000000000000000000000b5",
					ZoneIDs: []string{realZone}, Policy: policy, CreatedAt: time.Now().UTC(),
				},
				Checks: []cloudflare.CapabilityCheck{
					{Kind: "verify", ResourceID: tokID, State: "ok"},
					{Kind: "tunnel", ResourceID: accountID, State: "ok"},
					{Kind: "zone", ResourceID: realZone, State: "ok"},
				},
			}
			t.Setenv("KEDGR_ENV", "")
			cfg := writeCLIConfigEntries(t, map[string]map[string]string{
				"shop": {"prod": agent.server.URL},
			})
			t.Setenv("KEDGR_CONFIG", cfg)
			t.Chdir(t.TempDir())
			return agent, cfg
		}

		// 1. Logged out (offline).
		_, cfgOff := makeManagedAgent(t, "zone-shop-1", "tok-off-1")
		_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
		code, txtOff, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfgOff)
		if code != 0 || errs != "" {
			t.Fatalf("offline text exit=%d err=%q", code, errs)
		}
		if !strings.Contains(txtOff, "Local auth     signed out") ||
			!strings.Contains(txtOff, "Provider check unchecked (offline)") ||
			!strings.Contains(txtOff, "Required       token:verify, tunnel:read, tunnel:write, zone:zone-shop-1:read, dns:write") {
			t.Fatalf("offline text must distinguish signed out / unchecked (offline) and include Required:\n%s", txtOff)
		}

		// 2. Signed in, but provider token lookup fails (503).
		scopes, _ := cfoauth.ProfileScopes("dns")
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{accountID}, func(f *cftest.OAuthFake) {
			f.AddAccount(accountID, "Shop").AddZone("example.com")
		})
		realZone := firstZoneID(t, fake, accountID)
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     accountID,
			Name:          "kedgr-shop-prod-1",
			ProvisionerID: "000000000000000000000000000000b5",
		})
		_, cfgUnavail := makeManagedAgent(t, realZone, tokID)
		fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_get",
			AccountID: accountID,
			TokenID:   tokID,
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusServiceUnavailable,
		})
		code, txtUnavail, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfgUnavail)
		if code != 0 || errs != "" {
			t.Fatalf("unavailable text exit=%d err=%q", code, errs)
		}
		if !strings.Contains(txtUnavail, "Local auth     signed in") ||
			!strings.Contains(txtUnavail, "Provider check unavailable") ||
			!strings.Contains(txtUnavail, "Required       ") {
			t.Fatalf("provider-unavailable text must distinguish signed in / unavailable from offline:\n%s", txtUnavail)
		}
		if txtOff == txtUnavail {
			t.Fatalf("signed-out and provider-unavailable outputs must differ")
		}

		// 3. Expired session with failed renewal (503 on refresh).
		fakeRen, memRen := setupCloudflareOAuthFixture(t, scopes, []string{accountID}, func(f *cftest.OAuthFake) {
			f.AddAccount(accountID, "Shop").AddZone("example.com")
		})
		memRen.expire(t)
		fakeRen.SetFault(cftest.OAuthFault{
			Operation: "refresh",
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusServiceUnavailable,
		})
		_, cfgRen := makeManagedAgent(t, "zone-shop-1", "tok-ren-1")
		code, jsRen, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfgRen, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("renewal failed json exit=%d err=%q", code, errs)
		}
		var docRen map[string]any
		if err := json.Unmarshal([]byte(jsRen), &docRen); err != nil {
			t.Fatalf("decode renewal JSON: %v", err)
		}
		if docRen["local_authentication"] != "renewal_failed" || docRen["provider_verification"] != "unchecked_offline" {
			t.Fatalf("renewal failed JSON = %v, want local_authentication=renewal_failed provider_verification=unchecked_offline", docRen)
		}

		// 4. Discovery-only login (signed in without account-api-tokens.write): distinct from offline in text and JSON.
		discScopes, err := cfoauth.ProfileScopes("discovery")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = setupCloudflareOAuthFixture(t, discScopes, []string{accountID}, func(f *cftest.OAuthFake) {
			f.AddAccount(accountID, "Shop").AddZone("example.com")
		})
		_, cfgDisc := makeManagedAgent(t, "zone-shop-1", "tok-disc-1")
		code, txtDisc, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfgDisc)
		if code != 0 || errs != "" {
			t.Fatalf("discovery-only text exit=%d err=%q", code, errs)
		}
		if strings.Contains(txtDisc, "offline") ||
			!strings.Contains(txtDisc, "Local auth     signed in (missing scope to verify tokens: run kedgr cloudflare login again)") ||
			!strings.Contains(txtDisc, "Provider check unchecked (missing account-api-tokens.write scope") {
			t.Fatalf("discovery-only text must distinguish missing scope from offline:\n%s", txtDisc)
		}

		code, jsDisc, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfgDisc, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("discovery-only json exit=%d err=%q", code, errs)
		}
		var docDisc map[string]any
		if err := json.Unmarshal([]byte(jsDisc), &docDisc); err != nil {
			t.Fatalf("decode discovery JSON: %v", err)
		}
		if docDisc["local_authentication"] != "signed_in_missing_scope" || docDisc["provider_verification"] != "unchecked_missing_scope" {
			t.Fatalf("discovery-only JSON local_authentication=%v provider_verification=%v, want signed_in_missing_scope / unchecked_missing_scope", docDisc["local_authentication"], docDisc["provider_verification"])
		}
	})
}

func TestCloudflareStatusClassifiesAllAgentCheckStates(t *testing.T) {
	const (
		accountID = "acct-shop"
		zoneID    = "zone-shop-1"
		tokID     = "tok-state-1"
	)
	policy := cloudflare.CredentialPolicy{
		AccountID: accountID,
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
			{Resource: "com.cloudflare.api.account.zone." + zoneID, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
		},
	}

	cases := []struct {
		state              string
		checks             []cloudflare.CapabilityCheck
		wantVerifyBucket   string // "verified", "missing", "unchecked"
		wantDiscrepancy    bool
		wantManagement     string
		wantActionRequired string
		wantRecoverySub    string
	}{
		{
			state: "ok",
			checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
			wantVerifyBucket:   "verified",
			wantDiscrepancy:    false,
			wantManagement:     "managed",
			wantActionRequired: "",
		},
		{
			state: "refused",
			checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "refused"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
			wantVerifyBucket:   "missing",
			wantDiscrepancy:    false,
			wantManagement:     "credential_refused",
			wantActionRequired: "reinstall",
			wantRecoverySub:    "kedgr cloudflare rotate --context shop/prod",
		},
		{
			state: "missing",
			checks: []cloudflare.CapabilityCheck{
				// Real agent returns only verify:missing when the secret is absent on the agent.
				{Kind: "verify", ResourceID: tokID, State: "missing"},
			},
			wantVerifyBucket:   "unchecked",
			wantDiscrepancy:    false,
			wantManagement:     "credential_missing_on_agent",
			wantActionRequired: "reinstall",
			wantRecoverySub:    "kedgr cloudflare connect --context shop/prod",
		},
		{
			state: "invalid",
			checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "invalid"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
			wantVerifyBucket:   "unchecked",
			wantDiscrepancy:    true,
			wantManagement:     "metadata_mismatch",
			wantActionRequired: "",
			wantRecoverySub:    "kedgr cloudflare connect --context shop/prod",
		},
		{
			state: "unavailable",
			checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "unavailable"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
			wantVerifyBucket:   "unchecked",
			wantDiscrepancy:    false,
			wantManagement:     "unavailable_readback",
			wantActionRequired: "",
			wantRecoverySub:    "kedgr cloudflare status --context shop/prod",
		},
		{
			state: "unchecked",
			checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "unchecked"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
			wantVerifyBucket:   "unchecked",
			wantDiscrepancy:    false,
			wantManagement:     "unavailable_readback",
			wantActionRequired: "",
			wantRecoverySub:    "kedgr cloudflare status --context shop/prod",
		},
	}

	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			agent.credential = api.CloudflareCredentialStatus{
				Project:          "shop",
				Environment:      "prod",
				Mode:             "managed",
				SecretName:       "CF_TOKEN",
				AppliedAccountID: accountID,
				Revision:         1,
				AttemptID:        "0123456789abcdef0123456789abcdef",
				Current: &api.CloudflareTokenMetadata{
					ID: tokID, Name: "kedgr-shop-prod-1", AccountID: accountID, ClientID: "c1",
					ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: time.Now().UTC(),
				},
				Checks: tc.checks,
			}
			t.Setenv("KEDGR_ENV", "")
			cfg := writeCLIConfigEntries(t, map[string]map[string]string{
				"shop": {"prod": agent.server.URL},
			})
			t.Setenv("KEDGR_CONFIG", cfg)
			_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
			t.Chdir(t.TempDir())

			target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
				selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := cloudflareEnvironmentStatus(context.Background(), target)
			if err != nil {
				t.Fatal(err)
			}

			inVerified := slices.Contains(res.Verified, "token:verify")
			inMissing := slices.Contains(res.Missing, "token:verify")
			inUnchecked := slices.Contains(res.Unchecked, "token:verify")
			switch tc.wantVerifyBucket {
			case "verified":
				if !inVerified || inMissing || inUnchecked {
					t.Fatalf("state %s: expected token:verify in Verified only, got verified=%v missing=%v unchecked=%v", tc.state, res.Verified, res.Missing, res.Unchecked)
				}
			case "missing":
				if inVerified || !inMissing || inUnchecked {
					t.Fatalf("state %s: expected token:verify in Missing only, got verified=%v missing=%v unchecked=%v", tc.state, res.Verified, res.Missing, res.Unchecked)
				}
			case "unchecked":
				if inVerified || inMissing || !inUnchecked {
					t.Fatalf("state %s: expected token:verify in Unchecked only, got verified=%v missing=%v unchecked=%v", tc.state, res.Verified, res.Missing, res.Unchecked)
				}
			}

			if tc.state == "missing" {
				if len(res.Missing) != 0 || !slices.Contains(res.Unchecked, "tunnel:read") || !slices.Contains(res.Unchecked, "zone:"+zoneID+":read") {
					t.Fatalf("missing secret must leave all read rights unchecked and none missing: verified=%v missing=%v unchecked=%v", res.Verified, res.Missing, res.Unchecked)
				}
			}

			hasDisc := len(res.metadataDiscrepancies) > 0
			if hasDisc != tc.wantDiscrepancy {
				t.Fatalf("state %s: metadataDiscrepancies=%v, wantDiscrepancy=%v", tc.state, res.metadataDiscrepancies, tc.wantDiscrepancy)
			}
			if res.Management != tc.wantManagement {
				t.Fatalf("state %s: Management=%q, want %q", tc.state, res.Management, tc.wantManagement)
			}
			if res.status.ActionRequired != tc.wantActionRequired {
				t.Fatalf("state %s: ActionRequired=%q, want %q", tc.state, res.status.ActionRequired, tc.wantActionRequired)
			}
			if tc.wantRecoverySub != "" && !strings.Contains(strings.Join(res.Recovery, " "), tc.wantRecoverySub) {
				t.Fatalf("state %s: Recovery=%v, want substring %q", tc.state, res.Recovery, tc.wantRecoverySub)
			}
		})
	}

	for _, explicitConfig := range []bool{true, false} {
		name := "missing manual secret on applied ingress, KEDGR_CONFIG"
		if explicitConfig {
			name = "missing manual secret on applied ingress, --config"
		}
		t.Run(name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			agent.credential = api.CloudflareCredentialStatus{
				Project:          "shop",
				Environment:      "prod",
				Mode:             "missing",
				SecretName:       "CF_TOKEN",
				AppliedAccountID: accountID,
				Dependencies:     []string{"ingress"},
			}
			t.Setenv("KEDGR_ENV", "")
			cfg := writeCLIConfigEntries(t, map[string]map[string]string{
				"shop": {"prod": agent.server.URL},
			})
			t.Setenv("KEDGR_CONFIG", cfg)
			_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
			t.Chdir(t.TempDir())

			selection := selectionInput{contexts: []string{"shop/prod"}}
			config := ""
			if explicitConfig {
				selection.config = cfg
				config = ` --config "` + cfg + `"`
			}
			target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{selection: selection})
			if err != nil {
				t.Fatal(err)
			}
			res, err := cloudflareEnvironmentStatus(context.Background(), target)
			if err != nil {
				t.Fatal(err)
			}
			set := "kedgr secret set CF_TOKEN --project shop -e prod" + config
			want := "restore missing manual secret on agent: " + set + " (or connect with kedgr cloudflare connect --context shop/prod" + config + ")"
			if res.Management != "credential_missing_on_agent" || !slices.Equal(res.Recovery, []string{want}) {
				t.Fatalf("management=%q recovery=%q, want %q", res.Management, res.Recovery, want)
			}

			// secret set reads every flag of the printed command.
			words := strings.Fields(strings.Replace(strings.TrimPrefix(res.Recovery[0], "restore missing manual secret on agent: kedgr secret "), `"`+cfg+`"`, "CONFIG_PATH", 1))
			if end := slices.Index(words, "(or"); end >= 0 {
				words = words[:end]
			}
			parsed, err := parseDeploymentArgs("secret", words)
			if err != nil {
				t.Fatalf("secret %q: %v", words, err)
			}
			if flag, key := refusedFlag("secret", parsed); flag != "" || key != "secret set" {
				t.Fatalf("secret %q: %q is not a flag of %q", words, flag, key)
			}
		})
	}
}

func TestCloudflareStatusPendingApprovalGuidanceByAction(t *testing.T) {
	const (
		accountID  = "acct-shop"
		zoneID     = "zone-shop-1"
		approvalID = "0123456789abcdef0123456789abcdef"
		attemptID  = "fedcba9876543210fedcba9876543210"
	)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	policy := cloudflare.CredentialPolicy{
		AccountID: accountID,
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
			{Resource: "com.cloudflare.api.account.zone." + zoneID, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
		},
	}
	curMeta := &api.CloudflareTokenMetadata{
		ID:        "tok-managed-1",
		Name:      "kedgr-shop-prod-1",
		AccountID: accountID,
		ClientID:  "000000000000000000000000000000b5",
		ZoneIDs:   []string{zoneID},
		Policy:    policy,
		CreatedAt: now,
	}

	setup := func(t *testing.T, agent *fakeConnectAgent) string {
		t.Helper()
		t.Setenv("KEDGR_ENV", "")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		t.Setenv("KEDGR_CONFIG", cfg)
		_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
		t.Chdir(t.TempDir())
		return cfg
	}

	t.Run("held detach approval recommends disconnect --resume", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   attemptID,
			Current:     curMeta,
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: curMeta.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
		}
		planBytes, _ := json.Marshal(api.SecretPlan{
			Action: "secret delete",
			Exists: true,
			Name:   "CF_TOKEN",
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           "detach",
				ExpectedRevision: 1,
				AccountID:        accountID,
				AttemptID:        attemptID,
				Current:          curMeta,
			},
		})
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Kind:    "secret delete",
			Status:  "pending",
			Plan:    planBytes,
			Created: now,
			Expires: now.Add(time.Hour),
		}}
		cfg := setup(t, agent)

		code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("status --json exit=%d err=%q", code, errs)
		}
		if !strings.Contains(out, inJSON(`kedgr cloudflare disconnect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("held detach status must recommend disconnect --resume, got:\n%s", out)
		}
		if strings.Contains(out, "cloudflare connect --context shop/prod --resume") {
			t.Fatalf("held detach status must not recommend connect --resume, got:\n%s", out)
		}
	})

	t.Run("held rotation install approval recommends rotate --resume", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   attemptID,
			Current:     curMeta,
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: curMeta.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
		}
		planBytes, _ := json.Marshal(api.SecretPlan{
			Action: "secret set",
			Exists: true,
			Name:   "CF_TOKEN",
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           "install",
				ExpectedRevision: 1,
				AccountID:        accountID,
				AttemptID:        attemptID,
				Current:          curMeta,
			},
		})
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Kind:    "secret set",
			Status:  "pending",
			Plan:    planBytes,
			Created: now,
			Expires: now.Add(time.Hour),
		}}
		cfg := setup(t, agent)

		code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("status --json exit=%d err=%q", code, errs)
		}
		if !strings.Contains(out, inJSON(`kedgr cloudflare rotate --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("held rotation install status must recommend rotate --resume, got:\n%s", out)
		}
	})

	t.Run("held initial connect install approval recommends connect --resume", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "missing",
		}
		planBytes, _ := json.Marshal(api.SecretPlan{
			Action: "secret set",
			Exists: false,
			Name:   "CF_TOKEN",
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           "install",
				ExpectedRevision: 0,
				AccountID:        accountID,
				AttemptID:        attemptID,
			},
		})
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Kind:    "secret set",
			Status:  "pending",
			Plan:    planBytes,
			Created: now,
			Expires: now.Add(time.Hour),
		}}
		cfg := setup(t, agent)

		code, out, errs := runCLI("cloudflare", "status", "--context", "shop/prod", "--config", cfg, "--json")
		if code != 0 || errs != "" {
			t.Fatalf("status --json exit=%d err=%q", code, errs)
		}
		if !strings.Contains(out, inJSON(`kedgr cloudflare connect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("held connect install status must recommend connect --resume, got:\n%s", out)
		}
	})
}

func TestCloudflareStatusWithLocalAttempts(t *testing.T) {
	const (
		account    = "acct-shop"
		approvalID = "0123456789abcdef0123456789abcdef"
		otherID    = "fedcba9876543210fedcba9876543210"
		attemptID  = "11111111111111111111111111111111"
	)
	token := func(id string) *api.CloudflareTokenMetadata {
		return &api.CloudflareTokenMetadata{
			ID: id, Name: "kedgr-" + id, AccountID: account, ClientID: "c1",
			Policy: cloudflare.CredentialPolicy{AccountID: account, Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account." + account, GroupIDs: []string{cftest.TunnelWriteGroupID}},
			}},
			CreatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		}
	}
	managed := func(current, previous string) api.CloudflareCredentialStatus {
		st := api.CloudflareCredentialStatus{
			Mode: "managed", SecretName: "CF_TOKEN", Revision: 2, AttemptID: attemptID, Current: token(current),
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: current, State: "ok"},
				{Kind: "tunnel", ResourceID: account, State: "ok"},
			},
		}
		if previous != "" {
			st.Previous = token(previous)
		}
		return st
	}
	detached := api.CloudflareCredentialStatus{Mode: "pending", SecretName: "CF_TOKEN", Revision: 2, AttemptID: attemptID, Previous: token("tok-1")}
	refused := managed("tok-2", "")
	refused.Checks[1].State = "refused"

	held := cloudflareAttempt{Action: "connect", Phase: cloudflareAttemptPhaseHeld, TokenID: "tok-2", ExpectedRevision: 1, ApprovalID: approvalID}
	detachHeld := cloudflareAttempt{Action: "disconnect", Phase: cloudflareAttemptPhaseDetachHeld, TokenID: "tok-1", PreviousTokenID: "tok-1", ApprovalID: approvalID}
	retireHeld := cloudflareAttempt{Action: "rotate", Phase: cloudflareAttemptPhaseRetireHeld, TokenID: "tok-2", PreviousTokenID: "tok-1", RetireApprovalID: approvalID}
	disconnectRetireHeld := cloudflareAttempt{Action: "disconnect", Phase: cloudflareAttemptPhaseRetireHeld, TokenID: "tok-1", PreviousTokenID: "tok-1", RetireApprovalID: approvalID}
	uncertain := cloudflareAttempt{Action: "connect", Phase: cloudflareAttemptPhaseUncertain}
	laterHeld := cloudflareAttempt{Action: "rotate", Phase: cloudflareAttemptPhaseHeld, TokenID: "tok-3", ExpectedRevision: 2, ApprovalID: otherID}

	unchecked := func(id, command string) string {
		return "the agent's approvals could not be read, so retry kedgr cloudflare status --context shop/prod, and if the request still waits, approve " +
			id + " and run kedgr cloudflare " + command + " --context shop/prod --resume"
	}
	const (
		retireDetached = "retire detached Cloudflare credential tok-1 (kedgr cloudflare disconnect --context shop/prod --resume)"
		retirePrevious = "retire previous Cloudflare credential tok-1 (kedgr cloudflare rotate --context shop/prod --resume)"
	)

	for _, tc := range []struct {
		name       string
		status     api.CloudflareCredentialStatus
		attempts   []cloudflareAttempt
		management string
		approval   string // the ID that status could not check
		recovery   []string
		readable   bool // the agent's approvals can be read, and none is pending
	}{
		{"held detach done", detached, []cloudflareAttempt{detachHeld}, "detached_awaiting_retirement", "", []string{retireDetached}, false},
		{"held detach not done", managed("tok-1", ""), []cloudflareAttempt{detachHeld}, "approval_unchecked", approvalID, []string{unchecked(approvalID, "disconnect")}, false},
		{"held retirement done", managed("tok-2", ""), []cloudflareAttempt{retireHeld}, "managed", "", nil, false},
		{"held retirement not done", managed("tok-2", "tok-1"), []cloudflareAttempt{retireHeld}, "active_replacement_awaiting_retirement", approvalID, []string{retirePrevious, unchecked(approvalID, "rotate")}, false},
		{"held retirement of a detached token not done", detached, []cloudflareAttempt{disconnectRetireHeld}, "detached_awaiting_retirement", approvalID, []string{retireDetached, unchecked(approvalID, "disconnect")}, false},
		{"held install done", managed("tok-2", ""), []cloudflareAttempt{held}, "managed", "", nil, false},
		{"held install done with a refused check", refused, []cloudflareAttempt{held}, "credential_refused", "", []string{"kedgr cloudflare rotate --context shop/prod"}, false},
		{"held install not done", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{held}, "approval_unchecked", approvalID, []string{unchecked(approvalID, "connect")}, false},
		{"held install over a manual token not done", api.CloudflareCredentialStatus{Mode: "manual", SecretName: "CF_TOKEN"}, []cloudflareAttempt{held}, "approval_unchecked", approvalID, []string{unchecked(approvalID, "connect")}, false},
		{"first of two held attempts done", managed("tok-2", ""), []cloudflareAttempt{held, laterHeld}, "approval_unchecked", otherID, []string{unchecked(otherID, "rotate")}, false},
		{"no attempt", api.CloudflareCredentialStatus{Mode: "missing"}, nil, "missing", "", []string{"kedgr cloudflare connect --context shop/prod"}, false},
		{"finished disconnect retirement, no credential left, approvals unreadable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{disconnectRetireHeld}, "unfinished_attempt", "", []string{"kedgr cloudflare disconnect --context shop/prod --resume"}, false},
		{"finished rotation retirement, no credential left, approvals unreadable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{retireHeld}, "unfinished_attempt", "", []string{"kedgr cloudflare rotate --context shop/prod --resume"}, false},
		{"unfinished connect, no credential left, approvals unreadable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{uncertain}, "unfinished_attempt", "", []string{"kedgr cloudflare connect --context shop/prod --resume"}, false},
		{"disconnect after a connect, no credential left, approvals unreadable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{uncertain, disconnectRetireHeld}, "unfinished_attempt", "", []string{"kedgr cloudflare disconnect --context shop/prod --resume"}, false},
		{"finished disconnect retirement, no credential left, approvals readable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{disconnectRetireHeld}, "unfinished_attempt", "", []string{"kedgr cloudflare disconnect --context shop/prod --resume"}, true},
		{"finished rotation retirement, no credential left, approvals readable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{retireHeld}, "unfinished_attempt", "", []string{"kedgr cloudflare rotate --context shop/prod --resume"}, true},
		{"unfinished connect, no credential left, approvals readable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{uncertain}, "unfinished_attempt", "", []string{"kedgr cloudflare connect --context shop/prod --resume"}, true},
		{"disconnect after a connect, no credential left, approvals readable", api.CloudflareCredentialStatus{Mode: "missing"}, []cloudflareAttempt{uncertain, disconnectRetireHeld}, "unfinished_attempt", "", []string{"kedgr cloudflare disconnect --context shop/prod --resume"}, true},
	} {
		for _, explicitConfig := range []bool{true, false} {
			name := tc.name + ", KEDGR_CONFIG"
			if explicitConfig {
				name = tc.name + ", --config"
			}
			t.Run(name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				agent.approvalsErr = !tc.readable
				agent.credential = tc.status
				agent.credential.Project, agent.credential.Environment = "shop", "prod"
				t.Setenv("KEDGR_ENV", "")
				cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
				t.Setenv("KEDGR_CONFIG", cfg)
				_, _ = setupCloudflareOAuthFixture(t, nil, nil, nil)
				t.Chdir(t.TempDir())

				target, err := resolveCloudflareTarget(context.Background(), "cloudflare status", cloudflareFlags{
					selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
				})
				if err != nil {
					t.Fatal(err)
				}
				rt, err := cloudflareRuntimeProvider()
				if err != nil {
					t.Fatal(err)
				}
				key := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
				for i, a := range tc.attempts {
					a.ID = attemptID
					if i > 0 {
						a.ID = "22222222222222222222222222222222"
					}
					a.TargetKey, a.Project, a.Environment, a.SecretName, a.AccountID = key, "shop", "prod", "CF_TOKEN", account
					a.StartedAt = time.Date(2026, 12, 1, 10, i, 0, 0, time.UTC)
					if err := writeCloudflareAttempt(cloudflareAttemptDir(rt.StateDir, key), a); err != nil {
						t.Fatal(err)
					}
				}

				statusArgs := []string{"cloudflare", "status", "--context", "shop/prod"}
				recovery := slices.Clone(tc.recovery)
				if explicitConfig {
					statusArgs = append(statusArgs, "--config", cfg)
					for i := range recovery {
						recovery[i] = strings.ReplaceAll(recovery[i], "--context shop/prod", `--context shop/prod --config "`+cfg+`"`)
					}
				}
				code, text, errs := runCLI(statusArgs...)
				if code != 0 || errs != "" {
					t.Fatalf("status exit=%d err=%q", code, errs)
				}
				wantLine := ""
				if tc.approval != "" {
					wantLine = "Approval       " + tc.approval + " (could not be checked)"
				}
				gotLine := ""
				for line := range strings.Lines(text) {
					if strings.HasPrefix(line, "Approval ") {
						gotLine = strings.TrimRight(line, "\n")
					}
				}
				if gotLine != wantLine || !strings.Contains(text, "Management     "+tc.management+"\n") {
					t.Fatalf("want management %s and approval line %q:\n%s", tc.management, wantLine, text)
				}
				if len(recovery) > 0 && !strings.Contains(text, "Recovery       "+strings.Join(recovery, "; ")+"\n") {
					t.Fatalf("want recovery %q:\n%s", recovery, text)
				}

				code, out, errs := runCLI(append(statusArgs, "--json")...)
				if code != 0 || errs != "" {
					t.Fatalf("status --json exit=%d err=%q", code, errs)
				}
				var doc cloudflareEnvironmentStatusJSON
				if err := json.Unmarshal([]byte(out), &doc); err != nil {
					t.Fatalf("decode JSON: %v\n%s", err, out)
				}
				if doc.Management != tc.management || doc.PendingApprovalID != "" || !slices.Equal(doc.RecoverySteps, recovery) {
					t.Fatalf("management=%q pending_approval_id=%q recovery=%q, want %q, none and %q",
						doc.Management, doc.PendingApprovalID, doc.RecoverySteps, tc.management, recovery)
				}
			})
		}
	}
}
