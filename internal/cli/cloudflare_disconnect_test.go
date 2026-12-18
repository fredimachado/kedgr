package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare/cftest"
)

func TestCloudflareDisconnectRequiresNoLiveDependencies(t *testing.T) {
	blockingCases := []struct {
		name      string
		deps      []string
		approvals []api.ApprovalInfo
		wantErr   string
	}{
		{
			name:    "applied ingress blocks detach",
			deps:    []string{"ingress"},
			wantErr: "ingress",
		},
		{
			name:    "outstanding adopted DNS or routes block detach",
			deps:    []string{"routes"},
			wantErr: "routes",
		},
		{
			name:    "active connector blocks detach",
			deps:    []string{"connector"},
			wantErr: "connector",
		},
		{
			name:    "tunnel token secret blocks detach",
			deps:    []string{"tunnel_token"},
			wantErr: "tunnel_token",
		},
		{
			name: "unresolved protected-resource approval blocks detach",
			deps: nil,
			approvals: []api.ApprovalInfo{
				{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: "ingress apply", Status: "pending"},
			},
			wantErr: "pending approval",
		},
	}

	for _, tc := range blockingCases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)
			agent.credential.Dependencies = tc.deps
			agent.approvals = tc.approvals

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
			}
			if !strings.Contains(strings.ToLower(errs.String()+out.String()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("%s: expected %q in output/stderr, got out=%q err=%q", tc.name, tc.wantErr, out.String(), errs.String())
			}
			if len(agent.secretDeletes) != 0 || len(agent.secretPosts) != 0 || agent.ingressMutations != 0 {
				t.Fatalf("%s: refused disconnect sent agent mutations: deletes=%d posts=%d ingress=%d",
					tc.name, len(agent.secretDeletes), len(agent.secretPosts), agent.ingressMutations)
			}
			if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
				t.Fatalf("%s: refused disconnect deleted Cloudflare token %v", tc.name, deletes)
			}
			if agent.credential.Current == nil || agent.credential.Current.ID != oldTokID {
				t.Fatalf("%s: active credential changed after refusal", tc.name)
			}
		})
	}

	t.Run("kept tunnel alone does not block detach and explains name, ID and consequence", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil
		agent.credential.KeptTunnel = &api.CloudflareKeptTunnel{
			ID:   "tun-kept-9988",
			Name: "shop-prod-kept",
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("disconnect with kept tunnel exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		text := out.String()
		for _, want := range []string{"shop-prod-kept", "tun-kept-9988", "destroy --tunnel"} {
			if !strings.Contains(text, want) {
				t.Errorf("disconnect text missing kept-tunnel explanation %q:\n%s", want, text)
			}
		}
		if len(agent.secretDeletes) != 1 {
			t.Fatalf("expected 1 detach DELETE, got %d", len(agent.secretDeletes))
		}
		if len(agent.secretPosts) != 1 || agent.secretPosts[0].Cloudflare == nil || agent.secretPosts[0].Cloudflare.Action != "finish_retirement" {
			t.Fatalf("expected 1 finish_retirement POST, got %+v", agent.secretPosts)
		}
		if agent.ingressMutations != 0 {
			t.Fatalf("disconnect must not invoke ingress or destroy endpoints, got %d mutations", agent.ingressMutations)
		}
		for _, req := range agent.requests {
			if strings.Contains(req, "/destroy") || strings.Contains(req, "/ingress") {
				t.Fatalf("disconnect called forbidden endpoint %q", req)
			}
		}
		if agent.credential.KeptTunnel == nil || agent.credential.KeptTunnel.ID != "tun-kept-9988" {
			t.Fatalf("disconnect must preserve kept tunnel record on agent, got %+v", agent.credential.KeptTunnel)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldTokID {
			t.Fatalf("expected provider DELETE of %s, got %v", oldTokID, deletes)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("disconnect must never create tokens")
		}
	})
}

func TestCloudflareDisconnectNeverRetiresExternal(t *testing.T) {
	t.Run("manual environment reports no managed credential and leaves external secret and token intact", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, _, _ := rotateFixture(t, agent)
		extID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     accountID,
			Name:          "manual-external-token",
			ProvisionerID: "000000000000000000000000000000ff",
		})
		agent.credential = api.CloudflareCredentialStatus{
			Project:          "shop",
			Environment:      "prod",
			Mode:             "manual",
			SecretName:       "CF_TOKEN",
			AppliedAccountID: accountID,
			Revision:         0,
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("manual disconnect exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("invalid disconnect JSON %q: %v", out.String(), err)
		}
		if doc["outcome_state"] != "manual" {
			t.Fatalf("outcome_state = %v, want manual (out=%s)", doc["outcome_state"], out.String())
		}
		if len(agent.secretDeletes) != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("manual disconnect mutated agent secrets: deletes=%d posts=%d", len(agent.secretDeletes), len(agent.secretPosts))
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("manual disconnect deleted provider token %v (extID=%s)", deletes, extID)
		}
	})

	t.Run("same-name external provider token with different provenance is never deleted", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, policy := rotateFixture(t, agent)
		// Replace the token in Cloudflare with a same-name external token having a different provisioner_id.
		if !fake.RemoveAccountToken(accountID, oldTokID) {
			t.Fatalf("failed to remove seeded token")
		}
		extID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     accountID,
			Name:          "kedgr-shop-prod-old",
			ProvisionerID: "000000000000000000000000000000ff",
		})
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil
		agent.credential.Current.ID = extID
		agent.credential.Current.Policy = policy
		agent.credential.Checks[0].ResourceID = extID

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("external provenance disconnect exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("deleted same-name external token %v despite mismatched provenance", deletes)
		}
		if agent.credential.Previous == nil || agent.credential.Previous.ID != extID {
			t.Fatalf("expected detached pending record preserved without deleting external token")
		}
	})

	t.Run("repeated completed disconnect is harmless", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, _, _ := rotateFixture(t, agent)
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "missing",
			Revision:    3,
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("repeated disconnect exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if len(agent.secretDeletes) != 0 || len(agent.secretPosts) != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("repeated disconnect sent unexpected mutations")
		}
	})

	t.Run("lost deletion response followed by disconnect --resume --mark-retired clears cleanly with zero second DELETE", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, _ := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil

		// Arm a committed-DELETE cut: Cloudflare deletes the token, then cuts the HTTP response.
		fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_delete",
			AccountID: accountID,
			Phase:     "after",
			Mode:      "cut",
		})
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("disconnect with lost DELETE response exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if agent.credential.Mode != "pending" || agent.credential.Previous == nil || agent.credential.Previous.ID != oldTokID {
			t.Fatalf("lost DELETE response should keep detached Previous=%s, got %+v", oldTokID, agent.credential)
		}

		// Plain --resume sees token absent in Cloudflare -> refuses automatic clear, guides to disconnect --resume --mark-retired.
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume"}, &out, &errs)
		if code != 1 {
			t.Fatalf("plain disconnect --resume after lost DELETE exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), "kedgr cloudflare disconnect --context shop/prod --resume --mark-retired "+oldTokID) {
			t.Fatalf("expected disconnect --mark-retired guidance, got:\n%s", out.String())
		}

		// Explicit disconnect --resume --mark-retired <id> --confirm clears Previous with zero second DELETE.
		callsBeforeMark := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("disconnect --resume --mark-retired exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[callsBeforeMark:]); len(deletes) != 0 {
			t.Fatalf("--mark-retired issued provider DELETE: %v", deletes)
		}
		if agent.credential.Previous != nil || agent.credential.Mode != "missing" {
			t.Fatalf("expected Previous cleared after --mark-retired, got %+v", agent.credential)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("disconnect recovery must never create tokens")
		}
	})

	t.Run("disconnect resume refuses mismatched previous ID when initiating attempt recorded a different token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, policy := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		otherID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID: accountID, Name: "kedgr-shop-prod-other", ProvisionerID: rt.ClientID,
		})

		const detApID = "34343434343434343434343434343434"
		var detReq *api.SecretRequest
		agent.detachHook = func(secretName string, req api.SecretRequest, _ []byte) (int, []byte) {
			cp := req
			detReq = &cp
			planBytes, _ := json.Marshal(api.SecretPlan{
				Action: "secret delete", Exists: true, Name: secretName,
				Cloudflare: &api.CloudflareSecretPlan{
					Action: "detach", ExpectedRevision: *req.Cloudflare.ExpectedRevision,
					AccountID: accountID, AttemptID: req.Cloudflare.AttemptID, Current: agent.credential.Current,
				},
			})
			agent.mu.Lock()
			agent.approvals = append(agent.approvals, api.ApprovalInfo{
				ID: detApID, Kind: "secret delete", Status: "pending", Plan: planBytes,
			})
			agent.mu.Unlock()
			b, _ := json.Marshal(api.ApprovalHeld{
				ID: detApID, Expires: time.Now().UTC().Add(time.Hour), Plan: planBytes,
			})
			return http.StatusAccepted, b
		}

		var out, errs bytes.Buffer
		if code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != exitHeld {
			t.Fatalf("held detach exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}

		// Agent detaches but reports Previous=otherID instead of recorded oldTokID.
		agent.mu.Lock()
		agent.credential.Mode = "pending"
		agent.credential.Current = nil
		agent.credential.Previous = &api.CloudflareTokenMetadata{
			ID: otherID, Name: "kedgr-shop-prod-other", AccountID: accountID, ClientID: rt.ClientID,
			ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Revision = 2
		agent.credential.AttemptID = detReq.Cloudflare.AttemptID
		agent.credential.Checks = nil
		agent.credential.ActionRequired = "retire_previous"
		agent.approvals[0].Status = "approved"
		agent.mu.Unlock()

		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("disconnect resume with mismatched previous ID exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("disconnect resume deleted mismatched token %v (recorded=%s, reported=%s)", deletes, oldTokID, otherID)
		}
	})
}

func TestCloudflareDisconnectRefusesInvalidApprovalInventory(t *testing.T) {
	cases := []struct {
		name      string
		approvals []api.ApprovalInfo
	}{
		{
			name: "missing approval status refuses detach",
			approvals: []api.ApprovalInfo{
				{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: "ingress apply", Status: ""},
			},
		},
		{
			name: "unknown approval status refuses detach",
			approvals: []api.ApprovalInfo{
				{ID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Kind: "deploy", Status: "queued_unknown"},
			},
		},
		{
			name: "invalid status alongside decided row refuses detach",
			approvals: []api.ApprovalInfo{
				{ID: "cccccccccccccccccccccccccccccccc", Kind: "deploy", Status: "approved"},
				{ID: "dddddddddddddddddddddddddddddddd", Kind: "ingress apply", Status: "corrupt"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)
			agent.credential.Dependencies = nil
			agent.credential.RequiredZoneIDs = nil
			agent.approvals = tc.approvals

			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
			if code != 1 {
				t.Fatalf("%s: exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
			}
			if len(agent.secretDeletes) != 0 || len(agent.secretPosts) != 0 {
				t.Fatalf("%s: invalid approval inventory sent agent mutations: deletes=%d posts=%d",
					tc.name, len(agent.secretDeletes), len(agent.secretPosts))
			}
			if len(fake.Calls()[beforeCalls:]) != 0 {
				t.Fatalf("%s: invalid approval inventory made Cloudflare calls: %+v", tc.name, fake.Calls()[beforeCalls:])
			}
			if agent.credential.Current == nil || agent.credential.Current.ID != oldTokID {
				t.Fatalf("%s: active credential changed after invalid inventory refusal", tc.name)
			}
		})
	}
}
