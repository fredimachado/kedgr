package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

func reconcileAttemptFixture(t *testing.T, agent *fakeConnectAgent, cfg string, accountID, zoneID string) (cloudflareTarget, string, cloudflareAttempt, []cftest.TokenPolicy) {
	t.Helper()
	target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
		selection: selectionInput{contexts: []string{agent.project + "/" + agent.env}, config: cfg},
		resume:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	dir := cloudflareAttemptDir(rt.StateDir, tKey)

	groups := []cloudflare.PermissionGroup{
		{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: cftest.DNSWriteGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
		{ID: cftest.ZoneReadGroupID, Name: "Zone Read", Scopes: []string{"com.cloudflare.api.account.zone"}},
	}
	policy, err := cloudflare.ResolvePolicy(accountID, cloudflare.Requirements{
		DNS:     true,
		ZoneIDs: []string{zoneID},
	}, groups)
	if err != nil {
		t.Fatal(err)
	}
	attemptID, err := newCloudflareAttemptID()
	if err != nil {
		t.Fatal(err)
	}
	attempt := cloudflareAttempt{
		Version:          cloudflareAttemptVersion,
		ID:               attemptID,
		Action:           "create",
		Phase:            cloudflareAttemptPhaseInit,
		ClientID:         rt.ClientID,
		TargetKey:        tKey,
		Project:          agent.project,
		Environment:      agent.env,
		SecretName:       "CF_TOKEN",
		Name:             cloudflareTokenName(agent.project, agent.env, attemptID),
		AccountID:        accountID,
		ExpectedRevision: 0,
		Policy:           policy,
		StartedAt:        time.Now().UTC(),
	}
	wirePolicies := []cftest.TokenPolicy{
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
			Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
		},
	}
	return target, dir, attempt, wirePolicies
}

func firstZoneID(t *testing.T, fake *cftest.OAuthFake, accountID string) string {
	t.Helper()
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
	client := cloudflareAPIClient(rt, grant.AccessToken)
	zones, err := client.Zones(context.Background(), accountID)
	if err != nil || len(zones) == 0 {
		t.Fatalf("list zones for %s: zones=%+v err=%v", accountID, zones, err)
	}
	_ = fake
	return zones[0].ID
}

func makeApprovalPlanJSON(t *testing.T, attempt cloudflareAttempt, tokID string) json.RawMessage {
	t.Helper()
	zones, err := attempt.Policy.Zones()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(api.SecretPlan{
		Action: "set",
		Name:   attempt.SecretName,
		Exists: false,
		Cloudflare: &api.CloudflareSecretPlan{
			Action:           "install",
			ExpectedRevision: attempt.ExpectedRevision,
			AccountID:        attempt.AccountID,
			AttemptID:        attempt.ID,
			Candidate: &api.CloudflareTokenMetadata{
				ID:        tokID,
				Name:      attempt.Name,
				AccountID: attempt.AccountID,
				ClientID:  attempt.ClientID,
				ZoneIDs:   zones,
				Policy:    attempt.Policy,
				ExpiresAt: attempt.ExpiresAt,
				CreatedAt: attempt.StartedAt,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func countFakeOp(calls []cftest.APICall, op string) int {
	n := 0
	for _, c := range calls {
		if c.Operation == op {
			n++
		}
	}
	return n
}

func deletedTokenIDs(calls []cftest.APICall) []string {
	var ids []string
	for _, c := range calls {
		if c.Operation == "tokens_delete" {
			ids = append(ids, c.TokenID)
		}
	}
	return ids
}

func TestConnectOrphanRequiresIndependentEvidence(t *testing.T) {
	t.Run("unique proven orphan requires explicit confirmation then deletes exact ID", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		// Trigger a real committed create cut so the attempt has TokenID == "" while Cloudflare holds the orphan.
		fake.SetFault(cftest.OAuthFault{Operation: "tokens_create", AccountID: "acct-shop", Phase: "after", Mode: "cut"})
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("committed create cut exit=%d, want 1", code)
		}

		// Resume without --confirm in JSON mode must refuse deletion and keep the attempt.
		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("unconfirmed resume exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_delete") != 0 {
			t.Fatalf("unconfirmed resume deleted token: %+v", fake.Calls()[beforeCalls:])
		}

		// Resume with --confirm deletes the single proven orphan and removes the attempt.
		beforeCalls = len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 {
			t.Fatalf("confirmed orphan cleanup exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_delete") != 1 {
			t.Fatalf("expected 1 tokens_delete, got calls=%+v", fake.Calls()[beforeCalls:])
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("--resume must never create tokens: %+v", fake.Calls()[beforeCalls:])
		}
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode cleanup JSON: %v\n%s", err, out.String())
		}
		if doc.OutcomeState != "cleaned" || doc.CredentialInstalled || doc.CredentialConfirmed {
			t.Fatalf("unexpected cleanup outcome: %+v", doc)
		}
	})

	blockedCases := []struct {
		name string
		seed func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy)
	}{
		{
			name: "same-name external credential without provisioner",
			seed: func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy) {
				fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID: attempt.AccountID,
					Name:      attempt.Name,
					IssuedOn:  attempt.StartedAt.Format(time.RFC3339),
					Policies:  policies,
				})
			},
		},
		{
			name: "wrong issuer provisioner_id",
			seed: func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy) {
				fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID:     attempt.AccountID,
					Name:          attempt.Name,
					ProvisionerID: "000000000000000000000000000000ff",
					IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
					Policies:      policies,
				})
			},
		},
		{
			name: "issued outside attempt window",
			seed: func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy) {
				fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID:     attempt.AccountID,
					Name:          attempt.Name,
					ProvisionerID: attempt.ClientID,
					IssuedOn:      attempt.StartedAt.Add(-2 * time.Hour).Format(time.RFC3339),
					Policies:      policies,
				})
			},
		},
		{
			name: "wrong policy permissions",
			seed: func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy) {
				fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID:     attempt.AccountID,
					Name:          attempt.Name,
					ProvisionerID: attempt.ClientID,
					IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
					Policies:      policies[:1], // account-only, missing zone policy
				})
			},
		},
		{
			name: "wrong zone resource",
			seed: func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy) {
				wrongZonePolicies := []cftest.TokenPolicy{
					policies[0],
					{
						Effect:           "allow",
						PermissionGroups: policies[1].PermissionGroups,
						Resources:        map[string]string{"com.cloudflare.api.account.zone." + otherZoneID: "*"},
					},
				}
				fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID:     attempt.AccountID,
					Name:          attempt.Name,
					ProvisionerID: attempt.ClientID,
					IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
					Policies:      wrongZonePolicies,
				})
			},
		},
		{
			name: "duplicate same-name matches",
			seed: func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy) {
				for i := 0; i < 2; i++ {
					fake.SeedAccountToken(cftest.SeedTokenFixture{
						AccountID:     attempt.AccountID,
						Name:          attempt.Name,
						ProvisionerID: attempt.ClientID,
						IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
						Policies:      policies,
					})
				}
			},
		},
		{
			name: "incomplete token inventory after ambiguous create reports uncertainty",
			seed: func(t *testing.T, fake *cftest.OAuthFake, attempt cloudflareAttempt, zoneID, otherZoneID string, policies []cftest.TokenPolicy) {
				fake.SetFault(cftest.OAuthFault{
					Operation: "tokens_list",
					AccountID: attempt.AccountID,
					Phase:     "before",
					Mode:      "incomplete",
				})
			},
		},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				acct := f.AddAccount("acct-shop", "Shop")
				acct.AddZone("example.com")
				acct.AddZone("other.example.com")
			})
			rt, _ := cloudflareRuntimeProvider()
			mgr, _ := cloudflareSessionProvider()
			grant, _ := mgr.Access(context.Background())
			zones, err := cloudflareAPIClient(rt, grant.AccessToken).Zones(context.Background(), "acct-shop")
			if err != nil || len(zones) < 2 {
				t.Fatalf("expected 2 zones, got %+v err=%v", zones, err)
			}
			var exampleZone, otherZone string
			for _, z := range zones {
				if z.Name == "example.com" {
					exampleZone = z.ID
				} else {
					otherZone = z.ID
				}
			}

			_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", exampleZone)
			if err := writeCloudflareAttempt(dir, attempt); err != nil {
				t.Fatal(err)
			}
			tc.seed(t, fake, attempt, exampleZone, otherZone, policies)

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
			}
			var doc cloudflareConnectOutcomeJSON
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("%s: decode JSON: %v\n%s", tc.name, err, out.String())
			}
			if doc.OutcomeState != "uncertain" || !strings.Contains(doc.RecoveryGuidance, "acct-shop") {
				t.Fatalf("%s: expected uncertain outcome with account guidance, got %+v", tc.name, doc)
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
				t.Fatalf("%s: unexpectedly deleted tokens %v", tc.name, deletes)
			}
			if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
				t.Fatalf("%s: unexpectedly created token", tc.name)
			}
			// Attempt record must be retained for manual review / later retry.
			remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
			if err != nil || len(remaining) != 1 {
				t.Fatalf("%s: expected retained attempt, got %+v err=%v", tc.name, remaining, err)
			}
		})
	}

	t.Run("empty token list never auto-closes without resume confirmation", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		rt, _ := cloudflareRuntimeProvider()
		mgr, _ := cloudflareSessionProvider()
		grant, _ := mgr.Access(context.Background())
		zones, err := cloudflareAPIClient(rt, grant.AccessToken).Zones(context.Background(), "acct-shop")
		if err != nil || len(zones) != 1 {
			t.Fatalf("expected 1 zone, got %+v err=%v", zones, err)
		}
		_, dir, attempt, _ := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zones[0].ID)
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}

		beforeCalls := len(fake.Calls())
		// Ordinary connect --confirm (without --resume) must stay uncertain and retain the attempt.
		var out, errs bytes.Buffer
		if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != 1 {
			t.Fatalf("ordinary connect exit=%d, want 1", code)
		}
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.OutcomeState != "uncertain" || !strings.Contains(doc.RecoveryGuidance, "--resume --confirm shop/prod") {
			t.Fatalf("ordinary connect expected uncertain with resume guidance, got %+v", doc)
		}

		// Unconfirmed --resume (without --confirm) must stay unconfirmed and retain the attempt.
		out.Reset()
		errs.Reset()
		if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs); code != 1 {
			t.Fatalf("unconfirmed resume exit=%d, want 1", code)
		}
		doc = cloudflareConnectOutcomeJSON{}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.OutcomeState != "unconfirmed" || doc.OutcomeAction != "close" || !strings.Contains(doc.RecoveryGuidance, "Cloudflare may still hold a token it cannot list") {
			t.Fatalf("unconfirmed resume expected close warning, got %+v", doc)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("unexpected provider mutations during unconfirmed empty-list reconcile")
		}
		remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
		if err != nil || len(remaining) != 1 {
			t.Fatalf("expected retained attempt, got %+v err=%v", remaining, err)
		}
	})

	t.Run("candidate retained as agent previous credential is never deleted as orphan", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		attempt.TokenID = tokID
		attempt.Phase = cloudflareAttemptPhaseCreated
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "pending",
			SecretName:  "CF_TOKEN",
			Revision:    2,
			AttemptID:   attempt.ID,
			Previous: &api.CloudflareTokenMetadata{
				ID:        tokID,
				Name:      attempt.Name,
				AccountID: attempt.AccountID,
				ClientID:  attempt.ClientID,
				ZoneIDs:   []string{zoneID},
				Policy:    attempt.Policy,
				CreatedAt: attempt.StartedAt,
			},
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("retained previous exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("retained previous token was deleted as orphan")
		}
	})
}

func TestConnectHeldAndLostTransfer(t *testing.T) {
	const approvalID = "0123456789abcdef0123456789abcdef"

	t.Run("pending approval reports held ID without revoking or resubmitting", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		tokID, ok := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		if !ok {
			t.Fatal("seed token failed")
		}
		attempt.TokenID = tokID
		attempt.Phase = cloudflareAttemptPhaseHeld
		attempt.ApprovalID = approvalID
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Status:  "pending",
			Plan:    makeApprovalPlanJSON(t, attempt, tokID),
			Created: attempt.StartedAt,
			Expires: attempt.StartedAt.Add(time.Hour),
		}}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("pending resume exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), approvalID) {
			t.Fatalf("pending resume output missing approval ID: %s", out.String())
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("pending resume mutated provider: %+v", fake.Calls()[beforeCalls:])
		}
		if len(agent.secretPosts) != 0 {
			t.Fatalf("pending resume resubmitted secret POST")
		}
	})

	t.Run("lost 202 response finds pending approval in GET approvals and records ID", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		attempt.TokenID = tokID
		attempt.Phase = cloudflareAttemptPhaseInstall
		attempt.ApprovalID = "" // lost 202 response
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Status:  "pending",
			Plan:    makeApprovalPlanJSON(t, attempt, tokID),
			Created: attempt.StartedAt,
			Expires: attempt.StartedAt.Add(time.Hour),
		}}

		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("lost 202 resume exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
		if err != nil || len(remaining) != 1 || remaining[0].ApprovalID != approvalID {
			t.Fatalf("expected recorded approval ID %s, got %+v err=%v", approvalID, remaining, err)
		}
	})

	// The next step selects the environment, and the configuration when --config did, so it can be run as printed.
	cleanups := []struct {
		name, approval, command        string
		explicitConfig, asJSON, unsent bool
	}{
		{name: "rejected approval, --config, JSON", approval: "rejected", command: "connect", explicitConfig: true, asJSON: true},
		{name: "expired approval, --config, text", approval: "expired", command: "connect", explicitConfig: true},
		{name: "rejected approval, KEDGR_CONFIG, text", approval: "rejected", command: "connect"},
		{name: "expired approval, KEDGR_CONFIG, JSON", approval: "expired", command: "connect", asJSON: true},
		{name: "candidate never sent", command: "connect", explicitConfig: true, asJSON: true, unsent: true},
		{name: "rotation candidate", approval: "rejected", command: "rotate", explicitConfig: true, asJSON: true},
	}
	for _, tc := range cleanups {
		t.Run("terminal approval or unused candidate cleans up proven orphan: "+tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			zoneID := firstZoneID(t, fake, "acct-shop")
			_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
			tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID:     attempt.AccountID,
				Name:          attempt.Name,
				ProvisionerID: attempt.ClientID,
				IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
				Policies:      policies,
			})
			attempt.TokenID = tokID
			if tc.command == "rotate" {
				attempt.Action = "rotate"
			}
			if tc.unsent {
				attempt.Phase = cloudflareAttemptPhaseCreated
			} else {
				attempt.Phase = cloudflareAttemptPhaseHeld
				attempt.ApprovalID = approvalID
				agent.approvals = []api.ApprovalInfo{{
					ID:      approvalID,
					Status:  tc.approval,
					Plan:    makeApprovalPlanJSON(t, attempt, tokID),
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}
			}
			if err := writeCloudflareAttempt(dir, attempt); err != nil {
				t.Fatal(err)
			}

			args := []string{"--context", "shop/prod", "--resume", "--confirm", "shop/prod"}
			selected := " --context shop/prod"
			if tc.explicitConfig {
				args = append(args, "--config", cfg)
				selected += ` --config "` + cfg + `"`
			} else {
				t.Setenv("KEDGR_CONFIG", cfg)
			}
			if tc.asJSON {
				args = append(args, "--json")
			}
			run := runCloudflareConnect
			if tc.command == "rotate" {
				run = runCloudflareRotate
			}

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := run(args, &out, &errs)
			if code != 0 {
				t.Fatalf("resume exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != tokID {
				t.Fatalf("resume deleted=%v, want [%s]", deletes, tokID)
			}
			remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
			if err != nil || len(remaining) != 0 {
				t.Fatalf("resume did not remove completed attempt: %+v err=%v", remaining, err)
			}
			want := "run kedgr cloudflare " + tc.command + selected + " to create and install a fresh credential"
			if tc.asJSON {
				var doc cloudflareConnectOutcomeJSON
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("decode %q: %v", out.String(), err)
				}
				if doc.OutcomeState != "cleaned" || doc.RecoveryGuidance != want {
					t.Fatalf("state=%q recovery=%q, want cleaned and %q", doc.OutcomeState, doc.RecoveryGuidance, want)
				}
			} else if wantText := "Deleted unused Cloudflare candidate token.\nRecovery: " + want + "\n"; out.String() != wantText {
				t.Fatalf("text=%q, want %q", out.String(), wantText)
			}
		})
	}

	t.Run("lost response where agent installed and checks pass confirms without mutation", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		attempt.TokenID = tokID
		attempt.Phase = cloudflareAttemptPhaseInstall
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   attempt.ID,
			Current: &api.CloudflareTokenMetadata{
				ID:        tokID,
				Name:      attempt.Name,
				AccountID: attempt.AccountID,
				ClientID:  attempt.ClientID,
				ZoneIDs:   []string{zoneID},
				Policy:    attempt.Policy,
				CreatedAt: attempt.StartedAt,
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: tokID, State: "ok"},
				{Kind: "tunnel", ResourceID: attempt.AccountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 {
			t.Fatalf("confirmed install resume exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("confirmed install resume mutated provider: %+v", fake.Calls()[beforeCalls:])
		}
		remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
		if err != nil || len(remaining) != 0 {
			t.Fatalf("expected attempt removed after confirmed install, got %+v err=%v", remaining, err)
		}
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.OutcomeState != "connected" || !doc.CredentialInstalled || !doc.CredentialConfirmed {
			t.Fatalf("unexpected confirmed outcome: %+v", doc)
		}
	})

	t.Run("agent approvals error or missing known approval ID keeps attempt and deletes nothing", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			setup func(a *fakeConnectAgent)
		}{
			{name: "approvals 503", setup: func(a *fakeConnectAgent) { a.approvalsErr = true }},
			{name: "known approval absent from list", setup: func(a *fakeConnectAgent) { a.approvals = []api.ApprovalInfo{} }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				zoneID := firstZoneID(t, fake, "acct-shop")
				_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
				tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID:     attempt.AccountID,
					Name:          attempt.Name,
					ProvisionerID: attempt.ClientID,
					IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
					Policies:      policies,
				})
				attempt.TokenID = tokID
				attempt.Phase = cloudflareAttemptPhaseHeld
				attempt.ApprovalID = approvalID
				if err := writeCloudflareAttempt(dir, attempt); err != nil {
					t.Fatal(err)
				}
				tc.setup(agent)

				beforeCalls := len(fake.Calls())
				var out, errs bytes.Buffer
				code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
				if code != 1 {
					t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
				}
				if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
					t.Fatalf("%s: deleted candidate despite uncertain approval state", tc.name)
				}
				remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
				if err != nil || len(remaining) != 1 {
					t.Fatalf("%s: expected retained attempt, got %+v err=%v", tc.name, remaining, err)
				}
			})
		}
	})

	t.Run("failed approval re-reads current record and handles both committed and uncommitted states", func(t *testing.T) {
		t.Run("committed before readback failure completes on re-read", func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			zoneID := firstZoneID(t, fake, "acct-shop")
			target, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
			tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID:     attempt.AccountID,
				Name:          attempt.Name,
				ProvisionerID: attempt.ClientID,
				IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
				Policies:      policies,
			})
			attempt.TokenID = tokID
			attempt.Phase = cloudflareAttemptPhaseHeld
			attempt.ApprovalID = approvalID
			if err := writeCloudflareAttempt(dir, attempt); err != nil {
				t.Fatal(err)
			}
			agent.approvals = []api.ApprovalInfo{{
				ID:      approvalID,
				Status:  "failed",
				Plan:    makeApprovalPlanJSON(t, attempt, tokID),
				Created: attempt.StartedAt,
				Expires: attempt.StartedAt.Add(time.Hour),
			}}
			// First status read sees missing; second status read (after checking failed approval) sees committed install!
			reads := 0
			agent.credentialHook = func(r *http.Request) (int, []byte, bool) {
				reads++
				if reads == 1 {
					return 0, nil, false
				}
				b, _ := json.Marshal(api.CloudflareCredentialStatus{
					Project:     "shop",
					Environment: "prod",
					Mode:        "managed",
					SecretName:  "CF_TOKEN",
					Revision:    1,
					AttemptID:   attempt.ID,
					Current: &api.CloudflareTokenMetadata{
						ID:        tokID,
						Name:      attempt.Name,
						AccountID: attempt.AccountID,
						ClientID:  attempt.ClientID,
						ZoneIDs:   []string{zoneID},
						Policy:    attempt.Policy,
						CreatedAt: attempt.StartedAt,
					},
					Checks: []cloudflare.CapabilityCheck{
						{Kind: "verify", ResourceID: tokID, State: "ok"},
						{Kind: "tunnel", ResourceID: attempt.AccountID, State: "ok"},
						{Kind: "zone", ResourceID: zoneID, State: "ok"},
					},
				})
				return http.StatusOK, b, true
			}

			beforeCalls := len(fake.Calls())
			outcome, err := reconcileCloudflareAttempt(context.Background(), target, attempt)
			if err != nil || outcome.State != "connected" || !outcome.Installed || !outcome.Confirmed {
				t.Fatalf("failed-approval committed re-read: outcome=%+v err=%v", outcome, err)
			}
			if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
				t.Fatalf("failed-approval committed re-read deleted installed token")
			}
		})

		t.Run("uncommitted failed approval cleans up proven orphan after confirmation", func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			zoneID := firstZoneID(t, fake, "acct-shop")
			_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
			tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID:     attempt.AccountID,
				Name:          attempt.Name,
				ProvisionerID: attempt.ClientID,
				IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
				Policies:      policies,
			})
			attempt.TokenID = tokID
			attempt.Phase = cloudflareAttemptPhaseHeld
			attempt.ApprovalID = approvalID
			if err := writeCloudflareAttempt(dir, attempt); err != nil {
				t.Fatal(err)
			}
			agent.approvals = []api.ApprovalInfo{{
				ID:      approvalID,
				Status:  "failed",
				Plan:    makeApprovalPlanJSON(t, attempt, tokID),
				Created: attempt.StartedAt,
				Expires: attempt.StartedAt.Add(time.Hour),
			}}

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 0 {
				t.Fatalf("uncommitted failed approval exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != tokID {
				t.Fatalf("uncommitted failed approval deleted=%v, want [%s]", deletes, tokID)
			}
		})
	})
}

func TestConnectApprovedIsNotProofOfInstallation(t *testing.T) {
	const approvalID = "fedcba9876543210fedcba9876543210"

	t.Run("approved status without installed credential does not confirm or authorize retirement", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		attempt.TokenID = tokID
		attempt.Phase = cloudflareAttemptPhaseHeld
		attempt.ApprovalID = approvalID
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Status:  "approved",
			Plan:    makeApprovalPlanJSON(t, attempt, tokID),
			Created: attempt.StartedAt,
			Expires: attempt.StartedAt.Add(time.Hour),
		}}
		// Agent credential status still shows missing (approval recorded before execution finished).

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("approved-but-uninstalled exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("approved-but-uninstalled deleted token: %+v", fake.Calls()[beforeCalls:])
		}
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.CredentialInstalled || doc.CredentialConfirmed {
			t.Fatalf("approved record alone must not prove installation: %+v", doc)
		}
		remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
		if err != nil || len(remaining) != 1 {
			t.Fatalf("expected attempt retained, got %+v err=%v", remaining, err)
		}
	})

	t.Run("installed candidate with failed post-commit checks preserves previous credential", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		oldTokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          "kedgr-shop-prod-old",
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Add(-time.Hour).Format(time.RFC3339),
			Policies:      policies,
		})
		newTokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		attempt.TokenID = newTokID
		attempt.Action = "replace"
		attempt.Phase = cloudflareAttemptPhaseHeld
		attempt.ApprovalID = approvalID
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}
		agent.approvals = []api.ApprovalInfo{{
			ID:      approvalID,
			Status:  "approved",
			Plan:    makeApprovalPlanJSON(t, attempt, newTokID),
			Created: attempt.StartedAt,
			Expires: attempt.StartedAt.Add(time.Hour),
		}}
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    2,
			AttemptID:   attempt.ID,
			Current: &api.CloudflareTokenMetadata{
				ID:        newTokID,
				Name:      attempt.Name,
				AccountID: attempt.AccountID,
				ClientID:  attempt.ClientID,
				ZoneIDs:   []string{zoneID},
				Policy:    attempt.Policy,
				CreatedAt: attempt.StartedAt,
			},
			Previous: &api.CloudflareTokenMetadata{
				ID:        oldTokID,
				Name:      "kedgr-shop-prod-old",
				AccountID: attempt.AccountID,
				ClientID:  attempt.ClientID,
				ZoneIDs:   []string{zoneID},
				Policy:    attempt.Policy,
				CreatedAt: attempt.StartedAt.Add(-time.Hour),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: newTokID, State: "ok"},
				{Kind: "tunnel", ResourceID: attempt.AccountID, State: "refused"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("failed post-commit checks exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("failed checks must never delete previous or new token: %+v", fake.Calls()[beforeCalls:])
		}
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.CredentialConfirmed || !doc.CredentialInstalled || !doc.RetirementPending {
			t.Fatalf("expected installed=true confirmed=false retirement_pending=true, got %+v", doc)
		}
	})
}

func TestConnectConcurrentOperatorsOneWinner(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	zoneID := firstZoneID(t, fake, "acct-shop")
	_, dir, attemptA, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
	_, _, attemptB, _ := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
	if attemptA.ID == attemptB.ID {
		t.Fatal("expected distinct attempt IDs for concurrent operators")
	}

	tokenA, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     attemptA.AccountID,
		Name:          attemptA.Name,
		ProvisionerID: attemptA.ClientID,
		IssuedOn:      attemptA.StartedAt.Format(time.RFC3339),
		Policies:      policies,
	})
	tokenB, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     attemptB.AccountID,
		Name:          attemptB.Name,
		ProvisionerID: attemptB.ClientID,
		IssuedOn:      attemptB.StartedAt.Format(time.RFC3339),
		Policies:      policies,
	})
	attemptA.TokenID = tokenA
	attemptA.Phase = cloudflareAttemptPhaseInstall
	attemptB.TokenID = tokenB
	attemptB.Phase = cloudflareAttemptPhaseInstall

	// Both attempt records coexist in distinct per-attempt files without overwriting each other.
	if err := writeCloudflareAttempt(dir, attemptA); err != nil {
		t.Fatal(err)
	}
	if err := writeCloudflareAttempt(dir, attemptB); err != nil {
		t.Fatal(err)
	}
	stored, err := readCloudflareAttempts(dir, attemptA.TargetKey)
	if err != nil || len(stored) != 2 {
		t.Fatalf("expected 2 distinct attempt records, got %+v err=%v", stored, err)
	}

	// Operator A won revision 0 -> 1; Operator B lost at stale revision 0.
	agent.credential = api.CloudflareCredentialStatus{
		Project:     "shop",
		Environment: "prod",
		Mode:        "managed",
		SecretName:  "CF_TOKEN",
		Revision:    1,
		AttemptID:   attemptA.ID,
		Current: &api.CloudflareTokenMetadata{
			ID:        tokenA,
			Name:      attemptA.Name,
			AccountID: attemptA.AccountID,
			ClientID:  attemptA.ClientID,
			ZoneIDs:   []string{zoneID},
			Policy:    attemptA.Policy,
			CreatedAt: attemptA.StartedAt,
		},
		Checks: []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: tokenA, State: "ok"},
			{Kind: "tunnel", ResourceID: attemptA.AccountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		},
	}

	// Reconciling via --resume confirms winner A and cleans up ONLY loser B; winner A is never deleted.
	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 0 {
		t.Fatalf("concurrent resume exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
	}
	deletes := deletedTokenIDs(fake.Calls()[beforeCalls:])
	if len(deletes) != 1 || deletes[0] != tokenB {
		t.Fatalf("expected only loser %s deleted, got %v (winner=%s)", tokenB, deletes, tokenA)
	}
	// Winner A must still exist in Cloudflare.
	rt, _ := cloudflareRuntimeProvider()
	mgr, _ := cloudflareSessionProvider()
	grant, _ := mgr.Access(context.Background())
	if _, err := cloudflareAPIClient(rt, grant.AccessToken).AccountToken(context.Background(), "acct-shop", tokenA); err != nil {
		t.Fatalf("winner token %s was not preserved: %v", tokenA, err)
	}
	remaining, err := readCloudflareAttempts(dir, attemptA.TargetKey)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected both reconciled attempts removed, got %+v err=%v", remaining, err)
	}

	// Even if a losing attempt record mistakenly points at the winning token ID, reconciliation refuses to revoke the winner.
	badLoser := attemptB
	badLoser.ID, _ = newCloudflareAttemptID()
	badLoser.TokenID = tokenA
	if err := writeCloudflareAttempt(dir, badLoser); err != nil {
		t.Fatal(err)
	}
	beforeCalls = len(fake.Calls())
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 1 {
		t.Fatalf("loser targeting winner exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
	}
	if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
		t.Fatalf("loser revoked winner token: %v", deletes)
	}
}

func TestConnectResumeNoOpWhenNoUnfinishedAttempts(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
	if code != 0 {
		t.Fatalf("--resume with no attempts exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
	}
	if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_delete") != 0 {
		t.Fatalf("--resume no-op mutated provider: %+v", fake.Calls()[beforeCalls:])
	}
	if len(agent.secretPosts) != 0 {
		t.Fatalf("--resume no-op sent secret POST")
	}
	var doc cloudflareConnectOutcomeJSON
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode noop JSON: %v\n%s", err, out.String())
	}
	if doc.OutcomeState != "noop" || doc.CredentialInstalled || doc.CredentialConfirmed {
		t.Fatalf("unexpected --resume no-op outcome: %+v", doc)
	}
}

func TestConnectStep2ReconcilesUnfinishedAttemptBeforeCreating(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	zoneID := firstZoneID(t, fake, "acct-shop")
	_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
	tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     attempt.AccountID,
		Name:          attempt.Name,
		ProvisionerID: attempt.ClientID,
		IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
		Policies:      policies,
	})
	attempt.TokenID = tokID
	attempt.Phase = cloudflareAttemptPhaseHeld
	attempt.ApprovalID = "0123456789abcdef0123456789abcdef"
	if err := writeCloudflareAttempt(dir, attempt); err != nil {
		t.Fatal(err)
	}
	agent.approvals = []api.ApprovalInfo{{
		ID:      attempt.ApprovalID,
		Status:  "pending",
		Plan:    makeApprovalPlanJSON(t, attempt, tokID),
		Created: attempt.StartedAt,
		Expires: attempt.StartedAt.Add(time.Hour),
	}}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != exitHeld {
		t.Fatalf("connect with pending attempt exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
	}
	if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
		t.Fatalf("connect created a second token instead of reconciling existing attempt")
	}
}

func TestConnectReconcileInstallingLostResponseUnchangedRevisionStaysUncertain(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	zoneID := firstZoneID(t, fake, "acct-shop")
	_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
	tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     attempt.AccountID,
		Name:          attempt.Name,
		ProvisionerID: attempt.ClientID,
		IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
		Policies:      policies,
	})
	attempt.TokenID = tokID
	attempt.Phase = cloudflareAttemptPhaseInstall
	attempt.ExpectedRevision = 0
	if err := writeCloudflareAttempt(dir, attempt); err != nil {
		t.Fatal(err)
	}
	// Agent revision is still 0 (unchanged), candidate not installed, and approval inventory is empty:
	// the agent may still be verifying/committing the candidate.
	agent.approvals = []api.ApprovalInfo{}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 1 {
		t.Fatalf("installing lost-response with unchanged revision exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
	}
	if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
		t.Fatalf("lost-response with unchanged revision deleted candidate %v", deletes)
	}
	remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
	if err != nil || len(remaining) != 1 {
		t.Fatalf("expected attempt retained while installation outcome is uncertain, got %+v err=%v", remaining, err)
	}
	var doc cloudflareConnectOutcomeJSON
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if doc.OutcomeState != "uncertain" {
		t.Fatalf("expected uncertain state, got %+v", doc)
	}
}

func TestConnectReconcileUnresolvedOrConflictingApprovalBlocksCleanup(t *testing.T) {
	const approvalID = "0123456789abcdef0123456789abcdef"
	cases := []struct {
		name      string
		approvals func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo
	}{
		{
			name: "pending secret approval with missing plan",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{{
					ID:      approvalID,
					Kind:    "secret set",
					Status:  "pending",
					Plan:    nil, // agent omits plan when redaction fails
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}
			},
		},
		{
			name: "pending secret approval with undecodable plan",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{{
					ID:      approvalID,
					Kind:    "secret set",
					Status:  "pending",
					Plan:    json.RawMessage(`{"unexpected_shape":true}`),
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}
			},
		},
		{
			name: "approval with matching attempt ID and conflicting candidate ID",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{{
					ID:      approvalID,
					Kind:    "secret set",
					Status:  "rejected",
					Plan:    makeApprovalPlanJSON(t, attempt, "different-candidate-id"),
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			zoneID := firstZoneID(t, fake, "acct-shop")
			_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
			tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID:     attempt.AccountID,
				Name:          attempt.Name,
				ProvisionerID: attempt.ClientID,
				IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
				Policies:      policies,
			})
			attempt.TokenID = tokID
			attempt.Phase = cloudflareAttemptPhaseCreated
			attempt.ApprovalID = ""
			if err := writeCloudflareAttempt(dir, attempt); err != nil {
				t.Fatal(err)
			}
			agent.approvals = tc.approvals(t, attempt, tokID)

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
				t.Fatalf("%s: deleted candidate %v despite unresolved/conflicting approval", tc.name, deletes)
			}
			remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
			if err != nil || len(remaining) != 1 {
				t.Fatalf("%s: expected attempt retained, got %+v err=%v", tc.name, remaining, err)
			}
		})
	}
}

func TestConnectCreateConfirmNeverAutoDeletesOrphan(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	fake.SetFault(cftest.OAuthFault{Operation: "tokens_create", AccountID: "acct-shop", Phase: "after", Mode: "cut"})
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 1 {
		t.Fatalf("committed create cut exit=%d, want 1", code)
	}

	// Repeating ordinary connect --confirm shop/prod --json confirmed creation, NOT deletion.
	// It must report the proposed cleanup and direct the operator to --resume without deleting anything.
	beforeCalls := len(fake.Calls())
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 1 {
		t.Fatalf("ordinary connect with --confirm exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
	}
	if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
		t.Fatalf("ordinary connect --confirm silently deleted orphan %v", deletes)
	}
	if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
		t.Fatalf("ordinary connect created a second token despite unfinished orphan")
	}
	var doc cloudflareConnectOutcomeJSON
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if doc.OutcomeState != "unconfirmed" || !strings.Contains(doc.RecoveryGuidance, "--resume") {
		t.Fatalf("expected unconfirmed outcome directing to --resume, got %+v", doc)
	}

	// Explicit --resume --confirm shop/prod performs the confirmed orphan deletion.
	beforeCalls = len(fake.Calls())
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 0 {
		t.Fatalf("confirmed --resume exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
	}
	if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 {
		t.Fatalf("confirmed --resume deleted=%v, want 1", deletes)
	}
}

func TestConnectUncertainPartialIDRequiresFullInventoryAndConsistentListing(t *testing.T) {
	t.Run("partial ID from uncertain create still checks full inventory and blocks on duplicate same-name token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		// Fail the independent GET right after POST /tokens commits so CreateAccountToken
		// returns a partial IssuedToken (non-empty ID) alongside ErrCreationUncertain.
		fake.SetFault(cftest.OAuthFault{Operation: "tokens_get", AccountID: "acct-shop", Phase: "before", Mode: "status", Status: 503})
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("uncertain create with partial ID exit=%d, want 1", code)
		}

		// Read saved attempt: it has a partial TokenID and must record uncertain issuance (not verified "created").
		rt, _ := cloudflareRuntimeProvider()
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			resume:    true,
		})
		if err != nil {
			t.Fatal(err)
		}
		tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
		dir := cloudflareAttemptDir(rt.StateDir, tKey)
		attempts, err := readCloudflareAttempts(dir, tKey)
		if err != nil || len(attempts) != 1 || attempts[0].TokenID == "" {
			t.Fatalf("expected 1 attempt with partial TokenID, got %+v err=%v", attempts, err)
		}
		if attempts[0].Phase == cloudflareAttemptPhaseCreated {
			t.Fatalf("uncertain create with partial ID must not be recorded as verified phase %q", attempts[0].Phase)
		}

		// Seed a second same-name token in the account; full inventory must detect it and block cleanup.
		fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     "acct-shop",
			Name:          attempts[0].Name,
			ProvisionerID: attempts[0].ClientID,
			IssuedOn:      attempts[0].StartedAt.Format(time.RFC3339),
		})

		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("partial-ID uncertain resume with duplicate same-name exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("bypassed full inventory and deleted token %v despite duplicate same-name", deletes)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_list") == 0 {
			t.Fatalf("expected full inventory tokens_list call for uncertain partial-ID attempt")
		}
	})

	t.Run("conflicting listing and detail metadata blocks orphan cleanup", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}

		// Wrap the fake API server so GET /tokens (listing) returns a conflicting status ("disabled")
		// while GET /tokens/{id} (detail) returns the original "active" token.
		origRT, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstream := strings.TrimSuffix(origRT.APIBase, "/client/v4") + r.URL.RequestURI()
			req, _ := http.NewRequestWithContext(r.Context(), r.Method, upstream, r.Body)
			req.Header = r.Header.Clone()
			resp, rErr := http.DefaultClient.Do(req)
			if rErr != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			var body bytes.Buffer
			_, _ = body.ReadFrom(resp.Body)
			outBody := body.Bytes()
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
				outBody = bytes.ReplaceAll(outBody, []byte(`"status":"active"`), []byte(`"status":"disabled"`))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(outBody)
		}))
		t.Cleanup(proxy.Close)
		prevProvider := cloudflareRuntimeProvider
		t.Cleanup(func() { cloudflareRuntimeProvider = prevProvider })
		cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
			rt := origRT
			rt.APIBase = proxy.URL + "/client/v4"
			return rt, nil
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("conflicting listing vs detail exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("deleted token %v despite conflicting listing and detail metadata (tok=%s)", deletes, tokID)
		}
	})

	t.Run("listing with unsupported deny policy blocks cleanup even when detail matches attempt", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     attempt.AccountID,
			Name:          attempt.Name,
			ProvisionerID: attempt.ClientID,
			IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
			Policies:      policies,
		})
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}

		// Wrap the fake API server so GET /tokens (listing) returns a deny policy (which
		// AccountTokens normalizes to an empty CredentialPolicy) while GET /tokens/{id}
		// (detail) still returns the expected allow policy.
		origRT, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstream := strings.TrimSuffix(origRT.APIBase, "/client/v4") + r.URL.RequestURI()
			req, _ := http.NewRequestWithContext(r.Context(), r.Method, upstream, r.Body)
			req.Header = r.Header.Clone()
			resp, rErr := http.DefaultClient.Do(req)
			if rErr != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			var body bytes.Buffer
			_, _ = body.ReadFrom(resp.Body)
			outBody := body.Bytes()
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
				outBody = bytes.ReplaceAll(outBody, []byte(`"effect":"allow"`), []byte(`"effect":"deny"`))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(outBody)
		}))
		t.Cleanup(proxy.Close)
		prevProvider := cloudflareRuntimeProvider
		t.Cleanup(func() { cloudflareRuntimeProvider = prevProvider })
		cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
			rt := origRT
			rt.APIBase = proxy.URL + "/client/v4"
			return rt, nil
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("unsupported listing policy exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("deleted token %v despite unsupported deny policy in listing (tok=%s)", deletes, tokID)
		}
	})
}

func TestConnectReconcileValidatesApprovalIDAndStatusWithoutLeakingSecrets(t *testing.T) {
	const (
		hexAgentToken = "abcdef0123456789abcdef0123456789"
		validID       = "0123456789abcdef0123456789abcdef"
		urlSentinel   = "https://evil.example/cb?token=secret-url-approval-sentinel"
		statSentinel  = "weird-status-secret-sentinel"
	)
	cases := []struct {
		name     string
		id       string
		status   string
		sentinel string
	}{
		{name: "32-hex agent token echoed as approval ID", id: hexAgentToken, status: "pending", sentinel: hexAgentToken},
		{name: "secret-bearing URL as approval ID", id: urlSentinel, status: "pending", sentinel: "secret-url-approval-sentinel"},
		{name: "unrecognized status carrying secret sentinel", id: validID, status: statSentinel, sentinel: statSentinel},
	}

	for _, tc := range cases {
		for _, asJSON := range []bool{false, true} {
			mode := "text"
			if asJSON {
				mode = "json"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				t.Setenv("KEDGR_TEST_TOKEN_SHOP_PROD", hexAgentToken)
				zoneID := firstZoneID(t, fake, "acct-shop")
				_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
				tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID:     attempt.AccountID,
					Name:          attempt.Name,
					ProvisionerID: attempt.ClientID,
					IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
					Policies:      policies,
				})
				attempt.TokenID = tokID
				attempt.Phase = cloudflareAttemptPhaseInstall
				attempt.ApprovalID = ""
				if err := writeCloudflareAttempt(dir, attempt); err != nil {
					t.Fatal(err)
				}
				agent.approvals = []api.ApprovalInfo{{
					ID:      tc.id,
					Kind:    "secret set",
					Status:  tc.status,
					Plan:    makeApprovalPlanJSON(t, attempt, tokID),
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}

				args := []string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod"}
				if asJSON {
					args = append(args, "--json")
				}
				var out, errs bytes.Buffer
				code := runCloudflareConnect(args, &out, &errs)
				if code != 1 {
					t.Fatalf("%s (%s): exit=%d, want 1 (out=%q err=%q)", tc.name, mode, code, out.String(), errs.String())
				}
				combined := out.String() + "\n" + errs.String()
				if strings.Contains(combined, tc.sentinel) {
					t.Fatalf("%s (%s): output leaked sentinel %q:\n%s", tc.name, mode, tc.sentinel, combined)
				}
				rawAttempt, err := os.ReadFile(filepath.Join(dir, attempt.ID+".json"))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(rawAttempt), tc.sentinel) {
					t.Fatalf("%s (%s): saved attempt leaked sentinel %q:\n%s", tc.name, mode, tc.sentinel, string(rawAttempt))
				}
			})
		}
	}
}

func TestConnectReconcilePendingRetirementAlwaysExitsNonZeroAndAccurateText(t *testing.T) {
	t.Run("verified replacement with pending retirement exits 1 consistently before and after attempt removal", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		oldID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID: attempt.AccountID, Name: "kedgr-shop-prod-old", ProvisionerID: attempt.ClientID,
			IssuedOn: attempt.StartedAt.Add(-time.Hour).Format(time.RFC3339), Policies: policies,
		})
		newID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID: attempt.AccountID, Name: attempt.Name, ProvisionerID: attempt.ClientID,
			IssuedOn: attempt.StartedAt.Format(time.RFC3339), Policies: policies,
		})
		attempt.TokenID = newID
		attempt.Action = "create"
		attempt.Phase = cloudflareAttemptPhaseInstall
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			t.Fatal(err)
		}
		agent.credential = api.CloudflareCredentialStatus{
			Project: "shop", Environment: "prod", Mode: "managed", SecretName: "CF_TOKEN",
			Revision: 2, AttemptID: attempt.ID,
			Current: &api.CloudflareTokenMetadata{
				ID: newID, Name: attempt.Name, AccountID: attempt.AccountID, ClientID: attempt.ClientID,
				ZoneIDs: []string{zoneID}, Policy: attempt.Policy, CreatedAt: attempt.StartedAt,
			},
			Previous: &api.CloudflareTokenMetadata{
				ID: oldID, Name: "kedgr-shop-prod-old", AccountID: attempt.AccountID, ClientID: attempt.ClientID,
				ZoneIDs: []string{zoneID}, Policy: attempt.Policy, CreatedAt: attempt.StartedAt.Add(-time.Hour),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: newID, State: "ok"},
				{Kind: "tunnel", ResourceID: attempt.AccountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			},
		}

		// First --resume (with attempt file present) must exit 1 for incomplete pending retirement
		// and preserve the attempt record until retirement acknowledgement is confirmed.
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("first resume with pending retirement exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.OutcomeState != "retirement_pending" || !doc.CredentialInstalled || !doc.CredentialConfirmed || !doc.RetirementPending {
			t.Fatalf("unexpected first resume outcome: %+v", doc)
		}
		surviving, err := readCloudflareAttempts(dir, attempt.TargetKey)
		if err != nil {
			t.Fatalf("readCloudflareAttempts after pending retirement: %v", err)
		}
		if len(surviving) != 1 || surviving[0].ID != attempt.ID {
			t.Fatalf("attempt must survive reconciliation while Previous is pending retirement, got %+v", surviving)
		}

		// Second --resume while Previous is still pending must still exit 1 and keep the attempt.
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("second resume with pending retirement exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		surviving, err = readCloudflareAttempts(dir, attempt.TargetKey)
		if err != nil || len(surviving) != 1 || surviving[0].ID != attempt.ID {
			t.Fatalf("attempt must continue surviving while Previous is pending retirement, got %+v (err=%v)", surviving, err)
		}

		// Once retirement is confirmed cleared on the agent (Previous == nil), resume removes the attempt.
		agent.credential.Previous = nil
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("resume after retirement cleared exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		afterClear, err := readCloudflareAttempts(dir, attempt.TargetKey)
		if err != nil || len(afterClear) != 0 {
			t.Fatalf("attempt should be removed after retirement is cleared, got %+v (err=%v)", afterClear, err)
		}
	})

	t.Run("detached previous credential text does not claim a verified replacement", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		zoneID := firstZoneID(t, fake, "acct-shop")
		_, _, attempt, _ := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
		agent.credential = api.CloudflareCredentialStatus{
			Project: "shop", Environment: "prod", Mode: "pending", SecretName: "CF_TOKEN",
			Revision: 2, AttemptID: attempt.ID,
			Previous: &api.CloudflareTokenMetadata{
				ID: "tok-detached-1", Name: "kedgr-shop-prod-old", AccountID: attempt.AccountID, ClientID: attempt.ClientID,
				ZoneIDs: []string{zoneID}, Policy: attempt.Policy, CreatedAt: attempt.StartedAt.Add(-time.Hour),
			},
		}

		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume"}, &out, &errs)
		if code != 1 {
			t.Fatalf("detached pending retirement exit=%d, want 1", code)
		}
		if strings.Contains(out.String(), "stored and verified the replacement") {
			t.Fatalf("detached text falsely claimed verified replacement:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "detached") {
			t.Fatalf("detached text missing detached wording:\n%s", out.String())
		}
	})
}

func TestConnectResumedMigrationReportsExternalTokenLeftAlone(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		mode := "text"
		if asJSON {
			mode = "json"
		}
		t.Run(mode, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			zoneID := firstZoneID(t, fake, "acct-shop")
			_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
			tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID: attempt.AccountID, Name: attempt.Name, ProvisionerID: attempt.ClientID,
				IssuedOn: attempt.StartedAt.Format(time.RFC3339), Policies: policies,
			})
			attempt.TokenID = tokID
			attempt.Action = "migrate"
			attempt.Phase = cloudflareAttemptPhaseInstall
			if err := writeCloudflareAttempt(dir, attempt); err != nil {
				t.Fatal(err)
			}
			agent.credential = api.CloudflareCredentialStatus{
				Project: "shop", Environment: "prod", Mode: "managed", SecretName: "CF_TOKEN",
				Revision: 1, AttemptID: attempt.ID,
				Current: &api.CloudflareTokenMetadata{
					ID: tokID, Name: attempt.Name, AccountID: attempt.AccountID, ClientID: attempt.ClientID,
					ZoneIDs: []string{zoneID}, Policy: attempt.Policy, CreatedAt: attempt.StartedAt,
				},
				Checks: []cloudflare.CapabilityCheck{
					{Kind: "verify", ResourceID: tokID, State: "ok"},
					{Kind: "tunnel", ResourceID: attempt.AccountID, State: "ok"},
					{Kind: "zone", ResourceID: zoneID, State: "ok"},
				},
			}

			args := []string{"--context", "shop/prod", "--config", cfg, "--resume"}
			if asJSON {
				args = append(args, "--json")
			}
			var out, errs bytes.Buffer
			code := runCloudflareConnect(args, &out, &errs)
			if code != 0 || errs.Len() != 0 {
				t.Fatalf("resumed migration (%s) exit=%d err=%q", mode, code, errs.String())
			}
			if asJSON {
				var doc cloudflareConnectOutcomeJSON
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("decode JSON: %v\n%s", err, out.String())
				}
				if doc.OutcomeAction != "migrate" || !doc.ExternalTokenLeftAlone || !doc.CredentialConfirmed {
					t.Fatalf("resumed migration JSON lost migration reporting: %+v", doc)
				}
			} else {
				if !strings.Contains(out.String(), "external token at Cloudflare was left alone") {
					t.Fatalf("resumed migration text lost external-token explanation:\n%s", out.String())
				}
			}
		})
	}
}

func TestConnectFailsClosedWhenInstallingPhaseWriteFailsAndPreInstallCleanupAllowed(t *testing.T) {
	t.Run("failed installing phase write sends no agent install POST and leaves created attempt recoverable", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		origWrite := cloudflareWriteAttempt
		t.Cleanup(func() { cloudflareWriteAttempt = origWrite })
		failedInstallWrite := false
		cloudflareWriteAttempt = func(dir string, a cloudflareAttempt) error {
			if a.Phase == cloudflareAttemptPhaseInstall {
				failedInstallWrite = true
				return errors.New("simulated disk full")
			}
			return origWrite(dir, a)
		}

		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if !failedInstallWrite {
			t.Fatal("expected connect to attempt durable write of installing phase")
		}
		if code != 1 {
			t.Fatalf("connect after failed installing write exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if len(agent.secretPosts) != 0 {
			t.Fatalf("sent %d install POST(s) despite failed installing-phase write", len(agent.secretPosts))
		}
		if strings.Contains(out.String()+errs.String(), "simulated disk full") {
			t.Fatalf("expected fixed diagnostic error without raw OS error details, got out=%q err=%q", out.String(), errs.String())
		}

		// Saved attempt must remain in durable "created" phase at unchanged revision 0.
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			resume:    true,
		})
		if err != nil {
			t.Fatal(err)
		}
		tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
		dir := cloudflareAttemptDir(rt.StateDir, tKey)
		attempts, err := readCloudflareAttempts(dir, tKey)
		if err != nil || len(attempts) != 1 || attempts[0].Phase != cloudflareAttemptPhaseCreated || attempts[0].TokenID == "" {
			t.Fatalf("expected 1 durable created attempt with TokenID, got %+v err=%v", attempts, err)
		}

		// Restore writer: because the durable phase is "created", confirmed --resume cleans up the orphan at unchanged revision 0.
		cloudflareWriteAttempt = origWrite
		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 {
			t.Fatalf("confirmed resume of created attempt exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != attempts[0].TokenID {
			t.Fatalf("confirmed resume deleted=%v, want [%s]", deletes, attempts[0].TokenID)
		}
	})

	t.Run("pre-install phases allow confirmed resume cleanup at unchanged revision", func(t *testing.T) {
		for _, phase := range []string{cloudflareAttemptPhaseInit, cloudflareAttemptPhaseUncertain, cloudflareAttemptPhaseCreated} {
			t.Run(phase, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				zoneID := firstZoneID(t, fake, "acct-shop")
				_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
				tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
					AccountID:     attempt.AccountID,
					Name:          attempt.Name,
					ProvisionerID: attempt.ClientID,
					IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
					Policies:      policies,
				})
				attempt.Phase = phase
				if phase == cloudflareAttemptPhaseCreated {
					attempt.TokenID = tokID
				}
				attempt.ExpectedRevision = 0
				if err := writeCloudflareAttempt(dir, attempt); err != nil {
					t.Fatal(err)
				}

				beforeCalls := len(fake.Calls())
				var out, errs bytes.Buffer
				code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
				if code != 0 {
					t.Fatalf("phase %s confirmed resume exit=%d, want 0 (out=%q err=%q)", phase, code, out.String(), errs.String())
				}
				if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != tokID {
					t.Fatalf("phase %s deleted=%v, want [%s]", phase, deletes, tokID)
				}
			})
		}
	})
}

func TestConnectReconcileKnownApprovalScansFullInventoryAndValidatesPlan(t *testing.T) {
	const (
		knownApprovalID = "0123456789abcdef0123456789abcdef"
		otherApprovalID = "fedcba9876543210fedcba9876543210"
	)

	makePlan := func(t *testing.T, sp api.SecretPlan) json.RawMessage {
		t.Helper()
		b, err := json.Marshal(sp)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	cases := []struct {
		name      string
		approvals func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo
	}{
		{
			name: "rejected known approval followed by conflicting pending row for same attempt",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{
					{
						ID:      knownApprovalID,
						Kind:    "secret set",
						Status:  "rejected",
						Plan:    makeApprovalPlanJSON(t, attempt, tokID),
						Created: attempt.StartedAt,
						Expires: attempt.StartedAt.Add(time.Hour),
					},
					{
						ID:      otherApprovalID,
						Kind:    "secret set",
						Status:  "pending",
						Plan:    makeApprovalPlanJSON(t, attempt, tokID),
						Created: attempt.StartedAt,
						Expires: attempt.StartedAt.Add(time.Hour),
					},
				}
			},
		},
		{
			name: "known approval plan with empty attempt_id",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{{
					ID:     knownApprovalID,
					Kind:   "secret set",
					Status: "rejected",
					Plan: makePlan(t, api.SecretPlan{
						Action: "secret set",
						Name:   attempt.SecretName,
						Cloudflare: &api.CloudflareSecretPlan{
							Action:           "install",
							ExpectedRevision: attempt.ExpectedRevision,
							AccountID:        attempt.AccountID,
							AttemptID:        "",
							Candidate:        &api.CloudflareTokenMetadata{ID: tokID},
						},
					}),
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}
			},
		},
		{
			name: "known approval plan with missing candidate",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{{
					ID:     knownApprovalID,
					Kind:   "secret set",
					Status: "rejected",
					Plan: makePlan(t, api.SecretPlan{
						Action: "secret set",
						Name:   attempt.SecretName,
						Cloudflare: &api.CloudflareSecretPlan{
							Action:           "install",
							ExpectedRevision: attempt.ExpectedRevision,
							AccountID:        attempt.AccountID,
							AttemptID:        attempt.ID,
							Candidate:        nil,
						},
					}),
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}
			},
		},
		{
			name: "known approval plan with wrong action",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{{
					ID:     knownApprovalID,
					Kind:   "secret set",
					Status: "rejected",
					Plan: makePlan(t, api.SecretPlan{
						Action: "secret set",
						Name:   attempt.SecretName,
						Cloudflare: &api.CloudflareSecretPlan{
							Action:           "finish_retirement",
							ExpectedRevision: attempt.ExpectedRevision,
							AccountID:        attempt.AccountID,
							AttemptID:        attempt.ID,
							Candidate:        &api.CloudflareTokenMetadata{ID: tokID},
						},
					}),
					Created: attempt.StartedAt,
					Expires: attempt.StartedAt.Add(time.Hour),
				}}
			},
		},
		{
			name: "known rejected approval plus pending secret set with omitted plan",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{
					{
						ID:      knownApprovalID,
						Kind:    "secret set",
						Status:  "rejected",
						Plan:    makeApprovalPlanJSON(t, attempt, tokID),
						Created: attempt.StartedAt,
						Expires: attempt.StartedAt.Add(time.Hour),
					},
					{
						ID:      otherApprovalID,
						Kind:    "secret set",
						Status:  "pending",
						Plan:    nil, // omitted when redaction failed
						Created: attempt.StartedAt,
						Expires: attempt.StartedAt.Add(time.Hour),
					},
				}
			},
		},
		{
			name: "known rejected approval plus pending secret set with undecodable plan carrying attempt and candidate IDs",
			approvals: func(t *testing.T, attempt cloudflareAttempt, tokID string) []api.ApprovalInfo {
				return []api.ApprovalInfo{
					{
						ID:      knownApprovalID,
						Kind:    "secret set",
						Status:  "rejected",
						Plan:    makeApprovalPlanJSON(t, attempt, tokID),
						Created: attempt.StartedAt,
						Expires: attempt.StartedAt.Add(time.Hour),
					},
					{
						ID:      otherApprovalID,
						Kind:    "secret set",
						Status:  "pending",
						Plan:    json.RawMessage(`{"unexpected":true,"attempt_id":"` + attempt.ID + `","candidate_id":"` + tokID + `"}`),
						Created: attempt.StartedAt,
						Expires: attempt.StartedAt.Add(time.Hour),
					},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			zoneID := firstZoneID(t, fake, "acct-shop")
			_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
			tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
				AccountID:     attempt.AccountID,
				Name:          attempt.Name,
				ProvisionerID: attempt.ClientID,
				IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
				Policies:      policies,
			})
			attempt.TokenID = tokID
			attempt.Phase = cloudflareAttemptPhaseHeld
			attempt.ApprovalID = knownApprovalID
			if err := writeCloudflareAttempt(dir, attempt); err != nil {
				t.Fatal(err)
			}
			agent.approvals = tc.approvals(t, attempt, tokID)

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
				t.Fatalf("%s: deleted candidate %v despite conflicting/incomplete approval evidence", tc.name, deletes)
			}
			remaining, err := readCloudflareAttempts(dir, attempt.TargetKey)
			if err != nil || len(remaining) != 1 {
				t.Fatalf("%s: expected retained attempt, got %+v err=%v", tc.name, remaining, err)
			}
		})
	}
}

func TestConnectReconcileIgnoresUnrelatedSecretGenerateApprovals(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	zoneID := firstZoneID(t, fake, "acct-shop")
	_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
	tokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     attempt.AccountID,
		Name:          attempt.Name,
		ProvisionerID: attempt.ClientID,
		IssuedOn:      attempt.StartedAt.Format(time.RFC3339),
		Policies:      policies,
	})
	attempt.TokenID = tokID
	attempt.Phase = cloudflareAttemptPhaseCreated
	attempt.ApprovalID = ""
	if err := writeCloudflareAttempt(dir, attempt); err != nil {
		t.Fatal(err)
	}

	// Historical unrelated secret approvals whose valid plans have non-SecretPlan fields
	// (or omitted plans) must not block Cloudflare attempt reconciliation.
	agent.approvals = []api.ApprovalInfo{
		{
			ID:      "11111111111111111111111111111111",
			Kind:    "secret generate",
			Status:  "approved",
			Plan:    json.RawMessage(`{"action":"secret generate","name":"APP_KEY","exists":false,"bytes":32,"format":"hex"}`),
			Created: attempt.StartedAt.Add(-2 * time.Hour),
			Expires: attempt.StartedAt.Add(-time.Hour),
		},
		{
			ID:      "22222222222222222222222222222222",
			Kind:    "secret generate declared",
			Status:  "approved",
			Plan:    json.RawMessage(`{"action":"secret generate declared","create":[{"name":"DB_PASS","bytes":32,"format":"base64url"}],"keep":["APP_KEY"]}`),
			Created: attempt.StartedAt.Add(-2 * time.Hour),
			Expires: attempt.StartedAt.Add(-time.Hour),
		},
		{
			ID:      "33333333333333333333333333333333",
			Kind:    "secret import",
			Status:  "rejected",
			Plan:    json.RawMessage(`{"action":"secret import","create":["OTHER"],"replace":[]}`),
			Created: attempt.StartedAt.Add(-2 * time.Hour),
			Expires: attempt.StartedAt.Add(-time.Hour),
		},
		{
			ID:      "44444444444444444444444444444444",
			Kind:    "secret delete",
			Status:  "approved",
			Plan:    nil,
			Created: attempt.StartedAt.Add(-2 * time.Hour),
			Expires: attempt.StartedAt.Add(-time.Hour),
		},
	}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 0 {
		t.Fatalf("resume with unrelated secret generate approvals exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
	}
	if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != tokID {
		t.Fatalf("resume deleted=%v, want [%s]", deletes, tokID)
	}
}

func TestCloudflareInstallRefusalAllowsOrphanCleanupAndRetry(t *testing.T) {
	refusalCases := []struct {
		name   string
		status int
		body   api.Error
	}{
		{
			name:   "409 environment lock conflict",
			status: http.StatusConflict,
			body:   api.Error{Code: "conflict", Message: "environment locked"},
		},
		{
			name:   "503 agent candidate precheck unavailable",
			status: http.StatusServiceUnavailable,
			body:   api.Error{Code: "cloudflare_unavailable", Message: "Cloudflare could not verify the candidate token"},
		},
	}

	for _, tc := range refusalCases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})

			var refusedTokenID string
			agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
				if req.Cloudflare != nil && req.Cloudflare.Candidate != nil {
					refusedTokenID = req.Cloudflare.Candidate.ID
				}
				b, _ := json.Marshal(tc.body)
				return tc.status, b
			}

			var out, errs bytes.Buffer
			code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("refused install exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
			}
			if refusedTokenID == "" {
				t.Fatalf("expected created candidate token ID before refusal")
			}

			// Resume without --confirm reports the proven orphan and requires explicit recovery consent.
			beforeDeletes := len(fake.Calls())
			out.Reset()
			errs.Reset()
			code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("unconfirmed resume exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
			}
			var unconf cloudflareConnectOutcomeJSON
			if err := json.Unmarshal(out.Bytes(), &unconf); err != nil {
				t.Fatalf("decode unconfirmed resume JSON: %v\n%s", err, out.String())
			}
			if unconf.OutcomeState != "unconfirmed" || !strings.Contains(unconf.RecoveryGuidance, refusedTokenID) {
				t.Fatalf("expected unconfirmed orphan cleanup naming %s, got %+v", refusedTokenID, unconf)
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeDeletes:]); len(deletes) != 0 {
				t.Fatalf("unconfirmed resume deleted tokens: %v", deletes)
			}

			// Confirmed --resume cleans up the proven orphan token.
			out.Reset()
			errs.Reset()
			code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 0 || errs.Len() != 0 {
				t.Fatalf("confirmed resume cleanup exit=%d err=%q out=%q", code, errs.String(), out.String())
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeDeletes:]); len(deletes) != 1 || deletes[0] != refusedTokenID {
				t.Fatalf("expected 1 DELETE of orphan %s, got %v", refusedTokenID, deletes)
			}

			// After cleanup, a fresh connect succeeds cleanly.
			agent.mu.Lock()
			agent.installHook = nil
			agent.mu.Unlock()
			out.Reset()
			errs.Reset()
			code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 0 || errs.Len() != 0 {
				t.Fatalf("fresh connect after cleanup exit=%d err=%q out=%q", code, errs.String(), out.String())
			}
			if agent.credential.Mode != "managed" || agent.credential.Current == nil || agent.credential.Current.ID == refusedTokenID {
				t.Fatalf("expected fresh installed credential, got %+v", agent.credential)
			}
		})
	}

	t.Run("502 readback failure and gateway HTML 503 stay uncertain and never delete on resume", func(t *testing.T) {
		uncertainCases := []struct {
			name   string
			status int
			raw    []byte
		}{
			{
				name:   "502 cloudflare_readback_failed",
				status: http.StatusBadGateway,
				raw:    []byte(`{"code":"cloudflare_readback_failed","message":"post-install verification failed"}`),
			},
			{
				name:   "502 generic agent error",
				status: http.StatusBadGateway,
				raw:    []byte(`{"code":"bad_gateway","message":"upstream gateway error"}`),
			},
			{
				name:   "500 cloudflare_readback_failed",
				status: http.StatusInternalServerError,
				raw:    []byte(`{"code":"cloudflare_readback_failed","message":"post-install verification failed"}`),
			},
			{
				name:   "gateway HTML 503",
				status: http.StatusServiceUnavailable,
				raw:    []byte(`<html><body>503 Service Temporarily Unavailable</body></html>`),
			},
		}
		for _, tc := range uncertainCases {
			t.Run(tc.name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				agent.installHook = func(_ api.SecretRequest, _ []byte) (int, []byte) {
					return tc.status, tc.raw
				}

				var out, errs bytes.Buffer
				if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != 1 {
					t.Fatalf("initial %s exit=%d, want 1", tc.name, code)
				}

				beforeDeletes := len(fake.Calls())
				out.Reset()
				errs.Reset()
				code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
				if code != 1 {
					t.Fatalf("%s resume exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
				}
				var doc cloudflareConnectOutcomeJSON
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("decode JSON: %v\n%s", err, out.String())
				}
				if doc.OutcomeState != "uncertain" {
					t.Fatalf("%s resume state=%q, want uncertain", tc.name, doc.OutcomeState)
				}
				if deletes := deletedTokenIDs(fake.Calls()[beforeDeletes:]); len(deletes) != 0 {
					t.Fatalf("%s resume deleted tokens: %v", tc.name, deletes)
				}
			})
		}
	})
}

func TestCloudflareCreate429And3xxCloseAttemptAndTransportCloseRequiresConfirmation(t *testing.T) {
	t.Run("429 and 302 on create are definite non-creation and close the attempt immediately", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			redirect bool
		}{
			{name: "http_429"},
			{name: "http_302", redirect: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				redirectOnce := tc.redirect
				if tc.redirect {
					origRT := cloudflareRuntimeProvider
					baseRT, err := origRT()
					if err != nil {
						t.Fatal(err)
					}
					upstream := strings.TrimSuffix(baseRT.APIBase, "/client/v4")
					proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if redirectOnce && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
							redirectOnce = false
							w.Header().Set("Location", "https://evil.example/redirect")
							w.WriteHeader(http.StatusFound)
							return
						}
						req, err := http.NewRequestWithContext(r.Context(), r.Method, upstream+r.URL.RequestURI(), r.Body)
						if err != nil {
							http.Error(w, err.Error(), http.StatusInternalServerError)
							return
						}
						req.Header = r.Header.Clone()
						resp, err := http.DefaultClient.Do(req)
						if err != nil {
							http.Error(w, err.Error(), http.StatusBadGateway)
							return
						}
						defer resp.Body.Close()
						for k, vals := range resp.Header {
							for _, v := range vals {
								w.Header().Add(k, v)
							}
						}
						w.WriteHeader(resp.StatusCode)
						_, _ = io.Copy(w, resp.Body)
					}))
					t.Cleanup(proxy.Close)
					cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
						rt, err := origRT()
						if err != nil {
							return rt, err
						}
						rt.APIBase = proxy.URL + "/client/v4"
						return rt, nil
					}
					t.Cleanup(func() { cloudflareRuntimeProvider = origRT })
				} else {
					fake.SetFault(cftest.OAuthFault{
						Operation: "tokens_create",
						AccountID: "acct-shop",
						Phase:     "before",
						Mode:      "status",
						Status:    http.StatusTooManyRequests,
					})
				}

				var out, errs bytes.Buffer
				code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
				if code != 1 {
					t.Fatalf("%s connect exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
				}
				target, tErr := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
					selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
					resume:    true,
				})
				if tErr != nil {
					t.Fatal(tErr)
				}
				rt, _ := cloudflareRuntimeProvider()
				targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
				attempts, err := readCloudflareAttempts(cloudflareAttemptDir(rt.StateDir, targetKey), targetKey)
				if err != nil {
					t.Fatal(err)
				}
				if len(attempts) != 0 {
					t.Fatalf("%s left unfinished attempt behind: %+v", tc.name, attempts)
				}

				// Clearing the fault lets a fresh connect succeed immediately.
				fake.SetFault(cftest.OAuthFault{})
				out.Reset()
				errs.Reset()
				code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
				if code != 0 || errs.Len() != 0 {
					t.Fatalf("%s retry connect exit=%d err=%q out=%q", tc.name, code, errs.String(), out.String())
				}
			})
		}
	})

	t.Run("transport failure before create allows operator-confirmed close after complete empty inventory", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_create",
			AccountID: "acct-shop",
			Phase:     "before",
			Mode:      "cut",
		})
		var out, errs bytes.Buffer
		if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != 1 {
			t.Fatalf("before-create cut exit=%d, want 1", code)
		}
		fake.SetFault(cftest.OAuthFault{})

		// Unconfirmed --resume refuses to close and warns that Cloudflare may still hold an unlisted token.
		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("unconfirmed close exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		var unconf cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &unconf); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out.String())
		}
		if unconf.OutcomeState != "unconfirmed" || !strings.Contains(unconf.RecoveryGuidance, "Cloudflare may still hold a token") {
			t.Fatalf("expected unconfirmed close warning, got %+v", unconf)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("unconfirmed close mutated provider")
		}

		// Incomplete/unavailable inventory refuses even with --confirm and keeps the attempt.
		fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_list",
			AccountID: "acct-shop",
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusServiceUnavailable,
		})
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("close with unavailable inventory exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		var unavail cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &unavail); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out.String())
		}
		if unavail.OutcomeState != "uncertain" {
			t.Fatalf("unavailable inventory close state=%q, want uncertain", unavail.OutcomeState)
		}
		fake.SetFault(cftest.OAuthFault{})

		// Interactive --resume prints warning and requires confirmation; declining keeps attempt.
		origConfirm := cloudflareConfirmFunc
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, want string) (bool, error) {
			if want != "shop/prod" {
				t.Errorf("confirm target=%q, want shop/prod (prompt=%q)", want, prompt)
			}
			return false, nil
		}
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume"}, &out, &errs)
		if code != 1 {
			t.Fatalf("cancelled interactive close exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), "Cloudflare may still hold a token") {
			t.Fatalf("interactive close missing warning:\n%s", out.String())
		}

		// Confirmed --resume closes the attempt with zero POST and zero DELETE, allowing a fresh connect.
		beforeClose := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("confirmed close exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var closed cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &closed); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out.String())
		}
		if closed.OutcomeState != "closed" {
			t.Fatalf("confirmed close state=%q, want closed", closed.OutcomeState)
		}
		if !strings.Contains(closed.RecoveryGuidance, "Cloudflare may still hold a token it cannot list") || !strings.Contains(closed.RecoveryGuidance, "acct-shop") {
			t.Fatalf("confirmed JSON close missing unlisted-token warning: %+v", closed)
		}
		if countFakeOp(fake.Calls()[beforeClose:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeClose:])) != 0 {
			t.Fatalf("confirmed close mutated provider: creates=%d deletes=%v",
				countFakeOp(fake.Calls()[beforeClose:], "tokens_create"), deletedTokenIDs(fake.Calls()[beforeClose:]))
		}

		// Fresh connect now succeeds.
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("fresh connect after confirmed close exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
	})

	t.Run("up-front confirmed close warns in both text and JSON without prior preview", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			asJSON bool
		}{
			{name: "text", asJSON: false},
			{name: "json", asJSON: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				fake.SetFault(cftest.OAuthFault{
					Operation: "tokens_create",
					AccountID: "acct-shop",
					Phase:     "before",
					Mode:      "cut",
				})
				var out, errs bytes.Buffer
				if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != 1 {
					t.Fatalf("before-create cut exit=%d, want 1", code)
				}
				fake.SetFault(cftest.OAuthFault{})

				// Supply --confirm up front with no prior unconfirmed --resume preview.
				beforeClose := len(fake.Calls())
				out.Reset()
				errs.Reset()
				args := []string{"--context", "shop/prod", "--config", cfg, "--resume", "--confirm", "shop/prod"}
				if tc.asJSON {
					args = append(args, "--json")
				}
				code := runCloudflareConnect(args, &out, &errs)
				if code != 0 || errs.Len() != 0 {
					t.Fatalf("up-front confirmed %s close exit=%d err=%q out=%q", tc.name, code, errs.String(), out.String())
				}
				if countFakeOp(fake.Calls()[beforeClose:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeClose:])) != 0 {
					t.Fatalf("up-front confirmed %s close mutated provider", tc.name)
				}
				if tc.asJSON {
					var closed cloudflareConnectOutcomeJSON
					if err := json.Unmarshal(out.Bytes(), &closed); err != nil {
						t.Fatalf("decode JSON: %v\n%s", err, out.String())
					}
					if closed.OutcomeState != "closed" || closed.OutcomeAction != "close" {
						t.Fatalf("unexpected JSON close outcome: %+v", closed)
					}
					if !strings.Contains(closed.RecoveryGuidance, "Cloudflare may still hold a token it cannot list") || !strings.Contains(closed.RecoveryGuidance, "acct-shop") {
						t.Fatalf("up-front confirmed JSON close missing unlisted-token warning: %+v", closed)
					}
				} else {
					text := out.String()
					if !strings.Contains(text, "Closed unfinished Cloudflare attempt") ||
						!strings.Contains(text, "Cloudflare may still hold a token it cannot list") ||
						!strings.Contains(text, "acct-shop") {
						t.Fatalf("up-front confirmed text close missing unlisted-token warning:\n%s", text)
					}
				}
			})
		}
	})
}

// A next step is run as printed, so each one selects the environment, and the configuration when --config did. The value
// typed at a prompt or given to --confirm stays PROJECT/ENV.
func TestCloudflarePrintedNextStepsSelectTheTarget(t *testing.T) {
	const approvalID = "0123456789abcdef0123456789abcdef"
	type fixture struct {
		agent    *fakeConnectAgent
		fake     *cftest.OAuthFake
		dir      string
		attempt  cloudflareAttempt
		policies []cftest.TokenPolicy
		token    func(id string) *api.CloudflareTokenMetadata
	}
	managed := func(f *fixture, previous bool) {
		f.agent.credential = api.CloudflareCredentialStatus{
			Project: "shop", Environment: "prod", Mode: "managed", SecretName: "CF_TOKEN", Revision: 2, AttemptID: f.attempt.ID,
			Current: f.token("tok-new"),
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: "tok-new", State: "ok"},
				{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
				{Kind: "zone", ResourceID: f.attempt.Policy.Policies[len(f.attempt.Policy.Policies)-1].Resource[len("com.cloudflare.api.account.zone."):], State: "ok"},
			},
		}
		if previous {
			f.agent.credential.Previous = f.token("tok-old")
		}
	}
	pending := func(f *fixture) {
		f.agent.credential = api.CloudflareCredentialStatus{
			Project: "shop", Environment: "prod", Mode: "pending", SecretName: "CF_TOKEN", Revision: 2, AttemptID: f.attempt.ID,
			Previous: f.token("tok-old"),
		}
	}
	save := func(t *testing.T, f *fixture, action, phase string) {
		t.Helper()
		f.attempt.Action, f.attempt.Phase = action, phase
		if err := writeCloudflareAttempt(f.dir, f.attempt); err != nil {
			t.Fatal(err)
		}
	}
	// In want, {sel} stands for the selectors.
	cases := []struct {
		name, command string
		args          []string
		prepare       func(*testing.T, *fixture)
		want          []string
	}{
		{"disconnect, detached", "disconnect", nil, func(_ *testing.T, f *fixture) { pending(f) },
			[]string{"run kedgr cloudflare disconnect{sel} --resume (add --mark-retired tok-old if already deleted)", "run kedgr cloudflare disconnect{sel} --resume\n"}},
		{"disconnect, retirement pending", "disconnect", nil, func(_ *testing.T, f *fixture) { managed(f, true) },
			[]string{"run kedgr cloudflare rotate{sel} --resume (or --mark-retired tok-old if already deleted)"}},
		{"disconnect, approvals unreadable", "disconnect", nil, func(_ *testing.T, f *fixture) { managed(f, false); f.agent.approvalsErr = true },
			[]string{"retry kedgr cloudflare disconnect{sel} when the agent approval inventory"}},
		{"disconnect resume, approvals unreadable", "disconnect", []string{"--resume"},
			func(t *testing.T, f *fixture) {
				managed(f, false)
				f.agent.approvalsErr = true
				save(t, f, "disconnect", cloudflareAttemptPhaseDetaching)
			},
			[]string{"retry kedgr cloudflare disconnect{sel} --resume when the agent approval inventory"}},
		{"rotate, retirement pending", "rotate", nil, func(_ *testing.T, f *fixture) { managed(f, true) },
			[]string{"run kedgr cloudflare rotate{sel} --resume (or --mark-retired tok-old if already deleted)", "run kedgr cloudflare rotate{sel} --resume\n"}},
		{"rotate, detached", "rotate", nil, func(_ *testing.T, f *fixture) { pending(f) },
			[]string{"Recovery: run kedgr cloudflare disconnect{sel} --resume (add --mark-retired tok-old if already deleted)", "retirement is pending; run kedgr cloudflare disconnect{sel} --resume\n"}},
		{"rotate, no credential", "rotate", nil, func(*testing.T, *fixture) {},
			[]string{"Recovery: kedgr cloudflare connect{sel}\n", "run kedgr cloudflare connect{sel}\n"}},
		{"rotate, unused candidate", "rotate", nil,
			func(t *testing.T, f *fixture) {
				managed(f, false)
				if _, ok := f.fake.SeedAccountToken(cftest.SeedTokenFixture{AccountID: f.attempt.AccountID, Name: f.attempt.Name, ProvisionerID: f.attempt.ClientID, IssuedOn: f.attempt.StartedAt.Format(time.RFC3339), Policies: f.policies}); !ok {
					t.Fatal("seed token failed")
				}
				save(t, f, "rotate", cloudflareAttemptPhaseCreated)
			},
			[]string{"run kedgr cloudflare rotate{sel} --resume --confirm shop/prod to delete"}},
		{"rotate, unused candidate deleted", "rotate", []string{"--resume"},
			func(t *testing.T, f *fixture) {
				managed(f, false)
				if _, ok := f.fake.SeedAccountToken(cftest.SeedTokenFixture{AccountID: f.attempt.AccountID, Name: f.attempt.Name, ProvisionerID: f.attempt.ClientID, IssuedOn: f.attempt.StartedAt.Format(time.RFC3339), Policies: f.policies}); !ok {
					t.Fatal("seed token failed")
				}
				save(t, f, "rotate", cloudflareAttemptPhaseCreated)
				confirm := cloudflareConfirmFunc
				t.Cleanup(func() { cloudflareConfirmFunc = confirm })
				cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) { return true, nil }
			},
			[]string{"allows a later kedgr cloudflare rotate{sel} to create", "Recovery: run kedgr cloudflare rotate{sel} to create and install a fresh credential"}},
		{"rotate, no token listed", "rotate", nil,
			func(t *testing.T, f *fixture) {
				managed(f, false)
				save(t, f, "rotate", cloudflareAttemptPhaseUncertain)
			},
			[]string{"then run kedgr cloudflare rotate{sel} --resume --confirm shop/prod to close"}},
		{"connect resume, closed", "connect", []string{"--resume", "--confirm", "shop/prod"},
			func(t *testing.T, f *fixture) { save(t, f, "create", cloudflareAttemptPhaseUncertain) },
			[]string{"before running kedgr cloudflare connect{sel} to create"}},
		{"connect resume, approvals unreadable", "connect", []string{"--resume"},
			func(t *testing.T, f *fixture) {
				f.agent.approvalsErr = true
				save(t, f, "create", cloudflareAttemptPhaseUncertain)
			},
			[]string{"retry kedgr cloudflare connect{sel} --resume when the agent approval inventory"}},
		{"connect resume, approval waits", "connect", []string{"--resume"},
			func(t *testing.T, f *fixture) {
				f.attempt.TokenID, f.attempt.ApprovalID = "tok-new", approvalID
				save(t, f, "create", cloudflareAttemptPhaseHeld)
				f.agent.approvals = []api.ApprovalInfo{{ID: approvalID, Status: "pending", Plan: makeApprovalPlanJSON(t, f.attempt, "tok-new")}}
			},
			[]string{"approve " + approvalID + " and run kedgr cloudflare connect{sel} --resume"}},
		{"connect resume, retirement pending", "connect", []string{"--resume"}, func(_ *testing.T, f *fixture) { managed(f, true) },
			[]string{"run kedgr cloudflare rotate{sel} --resume"}},
		{"connect resume, detached", "connect", []string{"--resume"}, func(_ *testing.T, f *fixture) { pending(f) },
			[]string{"run kedgr cloudflare disconnect{sel} --resume"}},
		{"connect resume, disconnect attempt", "connect", []string{"--resume"},
			func(t *testing.T, f *fixture) { save(t, f, "disconnect", cloudflareAttemptPhaseDetaching) },
			[]string{"run kedgr cloudflare disconnect{sel} --resume"}},
		{"connect resume, rotation attempt", "connect", []string{"--resume"},
			func(t *testing.T, f *fixture) { save(t, f, "rotate", cloudflareAttemptPhaseUncertain) },
			[]string{"run kedgr cloudflare rotate{sel} --resume"}},
		{"connect, retirement pending", "connect", []string{"--confirm", "shop/prod"}, func(_ *testing.T, f *fixture) { managed(f, true) },
			[]string{"run kedgr cloudflare rotate{sel} --resume"}},
		{"connect, disconnect attempt", "connect", []string{"--confirm", "shop/prod"},
			func(t *testing.T, f *fixture) { save(t, f, "disconnect", cloudflareAttemptPhaseDetaching) },
			[]string{"run kedgr cloudflare disconnect{sel} --resume"}},
		{"connect, rotation attempt", "connect", []string{"--confirm", "shop/prod"},
			func(t *testing.T, f *fixture) { save(t, f, "rotate", cloudflareAttemptPhaseUncertain) },
			[]string{"run kedgr cloudflare rotate{sel} --resume"}},
	}
	commands := map[string]func([]string, io.Writer, io.Writer) int{
		"connect": runCloudflareConnect, "rotate": runCloudflareRotate, "disconnect": runCloudflareDisconnect,
	}
	offered := regexp.MustCompile(`kedgr cloudflare (rotate|disconnect) [^
]*?--resume \((or|add) --mark-retired (\S+) if already deleted\)`)
	for _, tc := range cases {
		for _, explicitConfig := range []bool{true, false} {
			name := tc.name + ", KEDGR_CONFIG"
			if explicitConfig {
				name = tc.name + ", --config"
			}
			t.Run(name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				t.Setenv("KEDGR_CONFIG", cfg)
				zoneID := firstZoneID(t, fake, "acct-shop")
				_, dir, attempt, policies := reconcileAttemptFixture(t, agent, cfg, "acct-shop", zoneID)
				f := &fixture{agent: agent, fake: fake, dir: dir, attempt: attempt, policies: policies}
				f.token = func(id string) *api.CloudflareTokenMetadata {
					return &api.CloudflareTokenMetadata{ID: id, Name: id, AccountID: "acct-shop", ClientID: attempt.ClientID, ZoneIDs: []string{zoneID}, Policy: attempt.Policy, CreatedAt: attempt.StartedAt}
				}
				tc.prepare(t, f)

				args := append([]string{"--context", "shop/prod"}, tc.args...)
				selected := " --context shop/prod"
				if explicitConfig {
					args = append(args, "--config", cfg)
					selected += ` --config "` + cfg + `"`
				}
				var out, errs bytes.Buffer
				commands[tc.command](args, &out, &errs)
				printed := out.String() + errs.String()
				// The alternative a message offers passes the flag rules of its command: "add" keeps --resume, "or" replaces it.
				if m := offered.FindStringSubmatch(printed); m != nil {
					retire := []string{"--context", "shop/prod", "--config", cfg, "--mark-retired", m[3]}
					if m[2] == "add" {
						retire = append(retire, "--resume")
					}
					var retired, refused bytes.Buffer
					if code := commands[m[1]](retire, &retired, &refused); code == 2 {
						t.Errorf("%q: %s %v is refused: %s", m[0], m[1], retire, refused.String())
					}
				}
				for _, want := range tc.want {
					if want = strings.ReplaceAll(want, "{sel}", selected); !strings.Contains(printed, want) {
						t.Errorf("missing %q in:\n%s", want, printed)
					}
				}
			})
		}
	}
}

// inJSON returns s as it reads inside a JSON string, where the quotes and backslashes of a --config selector are escaped.
func inJSON(s string) string {
	data, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(data[1 : len(data)-1])
}
