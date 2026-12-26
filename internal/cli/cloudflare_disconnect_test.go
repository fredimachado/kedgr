package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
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
		if !strings.Contains(out.String(), `kedgr cloudflare disconnect --context shop/prod --config "`+cfg+`" --resume --mark-retired `+oldTokID) {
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

	t.Run("disconnect attempt refuses managed readback with active current and zero DELETE", func(t *testing.T) {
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

		// Arm a 403 DELETE fault so disconnect confirms detach and persists a detached attempt.
		fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_delete",
			AccountID: accountID,
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusForbidden,
		})
		var out, errs bytes.Buffer
		if code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != 1 {
			t.Fatalf("initial disconnect with delete refusal exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		fake.SetFault(cftest.OAuthFault{})

		// Corrupt/flip agent status back to managed mode with Previous=oldTokID and Current=otherID.
		agent.mu.Lock()
		agent.credential.Mode = "managed"
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID: otherID, Name: "kedgr-shop-prod-other", AccountID: accountID, ClientID: rt.ClientID,
			ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: time.Now().UTC(),
		}
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: otherID, State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}
		agent.mu.Unlock()

		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("disconnect resume with managed readback exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("disconnect resume with managed readback deleted token(s) %v (old=%s)", deletes, oldTokID)
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("invalid JSON %q: %v", out.String(), err)
		}
		if doc["outcome_state"] != "uncertain" {
			t.Fatalf("outcome_state = %v, want uncertain (out=%s)", doc["outcome_state"], out.String())
		}
		if !strings.Contains(errs.String(), "does not match disconnect attempt") {
			t.Fatalf("expected disconnect-mode mismatch diagnostic, got err=%q", errs.String())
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

func TestCloudflareDisconnectResumeRetriesDroppedDetach(t *testing.T) {
	t.Run("dropped detach request retries safely on resume and completes with two approvals total", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, _ := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil

		// Drop the initial detach request before the agent receives/applies it.
		agent.detachErr = true
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("dropped detach exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		deletes := agent.recordedSecretDeletes()
		if len(deletes) != 1 || deletes[0].Cloudflare == nil {
			t.Fatalf("expected 1 dropped detach attempt, got %+v", deletes)
		}
		firstAttemptID := deletes[0].Cloudflare.AttemptID
		if firstAttemptID == "" {
			t.Fatalf("expected non-empty AttemptID on dropped detach")
		}

		// Clear transport failure and require approvals for both detach (#1) and finish_retirement (#2).
		const detApID = "41414141414141414141414141414141"
		const retApID = "42424242424242424242424242424242"
		agent.mu.Lock()
		agent.detachErr = false
		agent.detachHook = func(secretName string, req api.SecretRequest, _ []byte) (int, []byte) {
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
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare == nil || req.Cloudflare.Action != "finish_retirement" {
				return http.StatusBadRequest, nil
			}
			mark := req.Cloudflare.MarkRetired
			planBytes, _ := json.Marshal(api.SecretPlan{
				Action: "secret set", Exists: true, Name: *req.Name,
				Cloudflare: &api.CloudflareSecretPlan{
					Action: "finish_retirement", ExpectedRevision: *req.Cloudflare.ExpectedRevision,
					AccountID: accountID, RetireID: req.Cloudflare.RetireID, MarkRetired: &mark, Previous: agent.credential.Previous,
				},
			})
			agent.mu.Lock()
			agent.approvals = append(agent.approvals, api.ApprovalInfo{
				ID: retApID, Kind: "secret set", Status: "pending", Plan: planBytes,
			})
			agent.mu.Unlock()
			b, _ := json.Marshal(api.ApprovalHeld{
				ID: retApID, Expires: time.Now().UTC().Add(time.Hour), Plan: planBytes,
			})
			return http.StatusAccepted, b
		}
		agent.mu.Unlock()

		// First --resume: credential and revision unchanged, approvals empty -> retries the same detach.
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("resume after dropped detach exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		deletes = agent.recordedSecretDeletes()
		if len(deletes) != 2 {
			t.Fatalf("expected retried detach DELETE, got %d deletes", len(deletes))
		}
		retryReq := deletes[1].Cloudflare
		if retryReq == nil || retryReq.AttemptID != firstAttemptID || retryReq.ExpectedRevision == nil || *retryReq.ExpectedRevision != 1 {
			t.Fatalf("retried detach did not preserve attempt/revision: %+v (want attempt=%s rev=1)", retryReq, firstAttemptID)
		}

		// Approve detach (#1) and apply detached state on agent.
		agent.mu.Lock()
		prevCopy := *agent.credential.Current
		agent.credential.Mode = "pending"
		agent.credential.Current = nil
		agent.credential.Previous = &prevCopy
		agent.credential.Revision = 2
		agent.credential.AttemptID = firstAttemptID
		agent.credential.Checks = nil
		agent.credential.ActionRequired = "retire_previous"
		agent.approvals[0].Status = "approved"
		agent.mu.Unlock()

		// Second --resume: confirms detached, deletes provider token once, holds finish_retirement (#2).
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("resume after detach approval exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}

		// Approve finish_retirement (#2) and clear Previous on agent.
		agent.mu.Lock()
		agent.credential.Mode = "missing"
		agent.credential.Previous = nil
		agent.credential.Revision = 3
		agent.credential.ActionRequired = ""
		agent.approvals[1].Status = "approved"
		agent.mu.Unlock()

		// Final --resume: confirms completion, cleans attempt, zero second provider DELETE.
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("final resume exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if len(agent.approvals) != 2 {
			t.Fatalf("expected exactly 2 approvals total, got %d", len(agent.approvals))
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldTokID {
			t.Fatalf("expected exactly 1 provider DELETE of %s, got %v", oldTokID, deletes)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("disconnect must never create tokens")
		}
	})

	t.Run("revision change without detached state stops uncertain without retrying detach", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, _, _ := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil

		agent.detachErr = true
		var out, errs bytes.Buffer
		if code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != 1 {
			t.Fatalf("dropped detach exit=%d, want 1", code)
		}

		agent.mu.Lock()
		agent.detachErr = false
		agent.credential.Revision = 2
		agent.mu.Unlock()

		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("resume after revision drift exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := agent.recordedSecretDeletes(); len(deletes) != 1 {
			t.Fatalf("expected no detach retry after revision drift, got %d deletes", len(deletes))
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("revision drift deleted provider token %v", deletes)
		}
	})

	t.Run("unresolved secret delete approval prevents detach retry on resume", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, _, _ := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil

		agent.detachErr = true
		var out, errs bytes.Buffer
		if code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != 1 {
			t.Fatalf("dropped detach exit=%d, want 1", code)
		}

		agent.mu.Lock()
		agent.detachErr = false
		agent.approvals = []api.ApprovalInfo{
			{ID: "43434343434343434343434343434343", Kind: "secret delete", Status: "pending", Plan: nil},
		}
		agent.mu.Unlock()

		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("resume with unresolved detach approval exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := agent.recordedSecretDeletes(); len(deletes) != 1 {
			t.Fatalf("expected no detach retry with unresolved approval, got %d deletes", len(deletes))
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("unresolved approval deleted provider token %v", deletes)
		}
	})
}

func TestCloudflareDisconnectSanitizesHostileAgentResponses(t *testing.T) {
	const (
		msgCanary  = "SECRET_CANARY_DETACH_MSG"
		depCanary  = "SECRET_CANARY_DEP_LABEL"
		apIDCanary = "SECRET_CANARY_APPROVAL_ID"
		kindCanary = "SECRET_CANARY_APPROVAL_KIND"
	)

	formats := []struct {
		name string
		args []string
	}{
		{name: "text", args: nil},
		{name: "json", args: []string{"--json"}},
	}

	t.Run("detach refusal does not echo agent message", func(t *testing.T) {
		for _, fmtCase := range formats {
			t.Run(fmtCase.name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, _, _, _, _, _ := rotateFixture(t, agent)
				agent.credential.Dependencies = nil
				agent.credential.RequiredZoneIDs = nil
				agent.detachHook = func(_ string, _ api.SecretRequest, _ []byte) (int, []byte) {
					b, _ := json.Marshal(api.Error{Code: "conflict", Message: msgCanary})
					return http.StatusConflict, b
				}

				args := append([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, fmtCase.args...)
				var out, errs bytes.Buffer
				code := runCloudflareDisconnect(args, &out, &errs)
				if code != 1 {
					t.Fatalf("exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
				}
				combined := out.String() + "\n" + errs.String()
				if strings.Contains(combined, msgCanary) {
					t.Fatalf("detach refusal echoed sensitive message %q:\n%s", msgCanary, combined)
				}
			})
		}
	})

	t.Run("unknown dependency label is replaced by allowlisted fallback", func(t *testing.T) {
		for _, fmtCase := range formats {
			t.Run(fmtCase.name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, _, _, _, _, _ := rotateFixture(t, agent)
				agent.credential.Dependencies = []string{"ingress", depCanary}

				args := append([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, fmtCase.args...)
				var out, errs bytes.Buffer
				code := runCloudflareDisconnect(args, &out, &errs)
				if code != 1 {
					t.Fatalf("exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
				}
				combined := out.String() + "\n" + errs.String()
				if strings.Contains(combined, depCanary) {
					t.Fatalf("dependency refusal echoed hostile label %q:\n%s", depCanary, combined)
				}
				if !strings.Contains(combined, "another dependency") || !strings.Contains(combined, "ingress") {
					t.Fatalf("expected allowlisted ingress and fallback label, got:\n%s", combined)
				}
			})
		}
	})

	t.Run("hostile pending approval ID and kind are never echoed", func(t *testing.T) {
		cases := []struct {
			name     string
			approval api.ApprovalInfo
		}{
			{
				name:     "hostile ID and kind",
				approval: api.ApprovalInfo{ID: apIDCanary, Kind: kindCanary, Status: "pending"},
			},
			{
				name:     "valid ID with hostile kind",
				approval: api.ApprovalInfo{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: kindCanary, Status: "pending"},
			},
		}
		for _, tc := range cases {
			for _, fmtCase := range formats {
				t.Run(tc.name+"/"+fmtCase.name, func(t *testing.T) {
					agent := newFakeConnectAgent(t, "shop", "prod")
					cfg, _, _, _, _, _ := rotateFixture(t, agent)
					agent.credential.Dependencies = nil
					agent.credential.RequiredZoneIDs = nil
					agent.approvals = []api.ApprovalInfo{tc.approval}

					args := append([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, fmtCase.args...)
					var out, errs bytes.Buffer
					code := runCloudflareDisconnect(args, &out, &errs)
					if code != 1 {
						t.Fatalf("exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
					}
					combined := out.String() + "\n" + errs.String()
					if strings.Contains(combined, apIDCanary) || strings.Contains(combined, kindCanary) {
						t.Fatalf("pending approval refusal echoed hostile text:\n%s", combined)
					}
				})
			}
		}
	})
}

func TestCloudflareDisconnectMarkRetiredUsesDisconnectGuidance(t *testing.T) {
	setupDetached := func(t *testing.T) (*fakeConnectAgent, string, string, string) {
		t.Helper()
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, accountID, _, oldTokID, _ := rotateFixture(t, agent)
		prevCopy := *agent.credential.Current
		agent.credential.Mode = "pending"
		agent.credential.Current = nil
		agent.credential.Previous = &prevCopy
		agent.credential.Revision = 2
		agent.credential.Checks = nil
		agent.credential.ActionRequired = "retire_previous"
		return agent, cfg, accountID, oldTokID
	}

	makeRetirePlan := func(accountID string, prev *api.CloudflareTokenMetadata) []byte {
		mark := true
		b, _ := json.Marshal(api.SecretPlan{
			Action: "secret set",
			Exists: true,
			Name:   "CF_TOKEN",
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           "finish_retirement",
				ExpectedRevision: 2,
				AccountID:        accountID,
				RetireID:         prev.ID,
				MarkRetired:      &mark,
				Previous:         prev,
			},
		})
		return b
	}

	t.Run("pending mark-retired acknowledgement guides to disconnect --resume", func(t *testing.T) {
		agent, cfg, accountID, oldTokID := setupDetached(t)
		agent.approvals = []api.ApprovalInfo{{
			ID:     "51515151515151515151515151515151",
			Kind:   "secret set",
			Status: "pending",
			Plan:   makeRetirePlan(accountID, agent.credential.Previous),
		}}
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("pending mark-retired exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), inJSON(`kedgr cloudflare disconnect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("expected disconnect --resume guidance, got:\n%s", out.String())
		}
		if strings.Contains(out.String(), "cloudflare rotate") {
			t.Fatalf("disconnect --mark-retired must not emit rotate guidance:\n%s", out.String())
		}
	})

	t.Run("approved but unconfirmed mark-retired acknowledgement guides to disconnect --resume", func(t *testing.T) {
		agent, cfg, accountID, oldTokID := setupDetached(t)
		agent.approvals = []api.ApprovalInfo{{
			ID:     "52525252525252525252525252525252",
			Kind:   "secret set",
			Status: "approved",
			Plan:   makeRetirePlan(accountID, agent.credential.Previous),
		}}
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("approved-unconfirmed mark-retired exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), inJSON(`kedgr cloudflare disconnect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("expected disconnect --resume guidance, got:\n%s", out.String())
		}
		if strings.Contains(out.String(), "cloudflare rotate") {
			t.Fatalf("disconnect --mark-retired must not emit rotate guidance:\n%s", out.String())
		}
	})

	t.Run("unavailable approval inventory guides to disconnect --resume --mark-retired", func(t *testing.T) {
		agent, cfg, _, oldTokID := setupDetached(t)
		agent.approvalsErr = true
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("inventory failure mark-retired exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), inJSON(`kedgr cloudflare disconnect --context shop/prod --config "`+cfg+`" --resume --mark-retired `+oldTokID)) {
			t.Fatalf("expected disconnect --resume --mark-retired guidance, got:\n%s", out.String())
		}
		if strings.Contains(out.String(), "cloudflare rotate") {
			t.Fatalf("disconnect --mark-retired must not emit rotate guidance:\n%s", out.String())
		}
	})
}

func TestCloudflareDisconnectPreviewsCredentialAndDependenciesBeforeRefusal(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, accountID, _, oldTokID, _ := rotateFixture(t, agent)
	agent.credential.Dependencies = []string{"ingress", "routes"}

	origConfirm := cloudflareConfirmFunc
	t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })
	confirmCalled := false
	cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, _, _ string) (bool, error) {
		confirmCalled = true
		return false, nil
	}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
	if code != 1 {
		t.Fatalf("blocked disconnect exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
	}
	if confirmCalled {
		t.Fatalf("confirmation prompt must not run when disconnect is blocked by dependencies")
	}
	preview := out.String()
	for _, want := range []string{
		"Disconnect managed Cloudflare credential for shop/prod:",
		"Account:      " + accountID,
		"Secret:       CF_TOKEN",
		"Token:        kedgr-shop-prod-old (" + oldTokID + ")",
		"Dependencies: ingress, routes",
	} {
		if !strings.Contains(preview, want) {
			t.Errorf("disconnect preview missing %q:\n%s", want, preview)
		}
	}
	if strings.Contains(preview, "Dependencies: none") {
		t.Errorf("blocked disconnect preview must not claim Dependencies: none:\n%s", preview)
	}
	if len(agent.secretDeletes) != 0 || len(agent.secretPosts) != 0 || len(fake.Calls()[beforeCalls:]) != 0 {
		t.Fatalf("blocked disconnect sent mutations: deletes=%d posts=%d cf=%d",
			len(agent.secretDeletes), len(agent.secretPosts), len(fake.Calls()[beforeCalls:]))
	}
}

func TestCloudflareDisconnectNamesTheCommandThatSettlesTheAttempt(t *testing.T) {
	const goneTokenID = "0123456789abcdef0123456789abcd01"
	settlers := map[string]func([]string, io.Writer, io.Writer) int{
		"connect": runCloudflareConnect,
		"rotate":  runCloudflareRotate,
	}
	cases := []struct {
		name, action, phase, command string
		// ownResume marks an attempt that disconnect --resume settles itself.
		ownResume, runCommand bool
		// previousPending leaves the previous credential on the agent, which only --resume reaches.
		previousPending bool
	}{
		{name: "approved retirement of a rotation", action: "rotate", phase: cloudflareAttemptPhaseRetireHeld, command: "rotate", runCommand: true},
		{name: "approved retirement of a connect replacement", action: "replace", phase: cloudflareAttemptPhaseRetireHeld, command: "connect", runCommand: true},
		{name: "uncertain connect creation", action: "create", phase: cloudflareAttemptPhaseUncertain, command: "connect"},
		{name: "uncertain rotation creation", action: "rotate", phase: cloudflareAttemptPhaseUncertain, command: "rotate"},
		{name: "installed rotation awaiting retirement", action: "rotate", phase: cloudflareAttemptPhaseInstalled, command: "rotate", previousPending: true},
		{name: "unfinished disconnect", action: "disconnect", phase: cloudflareAttemptPhaseDetaching, command: "disconnect", ownResume: true},
	}
	for _, tc := range cases {
		for _, explicitConfig := range []bool{true, false} {
			name := tc.name + ", KEDGR_CONFIG"
			if explicitConfig {
				name = tc.name + ", --config"
			}
			t.Run(name, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				cfg, fake, accountID, zoneID, curTokID, policy := rotateFixture(t, agent)
				agent.credential.Dependencies = nil
				agent.credential.RequiredZoneIDs = nil
				agent.credential.Revision = 3
				if tc.previousPending {
					previous := *agent.credential.Current
					previous.ID, previous.Name = goneTokenID, goneTokenID
					agent.credential.Previous = &previous
				}
				_, dir, attempt, _ := reconcileAttemptFixture(t, agent, cfg, accountID, zoneID)
				attempt.Action = tc.action
				attempt.Phase = tc.phase
				attempt.Policy = policy
				attempt.TokenID = curTokID
				if tc.phase == cloudflareAttemptPhaseRetireHeld {
					attempt.PreviousTokenID = goneTokenID
					attempt.DeletedTokenID = goneTokenID
					attempt.RetireApprovalID = "61616161616161616161616161616161"
				}
				if err := writeCloudflareAttempt(dir, attempt); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, attempt.ID+".json")
				saved, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}

				target := []string{"--context", "shop/prod"}
				selected := " --context shop/prod"
				if explicitConfig {
					target = append(target, "--config", cfg)
					selected += ` --config "` + cfg + `"`
				}
				with := func(extra ...string) []string { return append(append([]string(nil), target...), extra...) }
				command := "kedgr cloudflare " + tc.command + selected + " --resume"
				recovery := "run " + command + " to reconcile the unfinished operation"
				refusal := "an unfinished Cloudflare credential attempt exists for this environment; run " + command + " first\n"

				var invocations [][]string
				if !tc.previousPending {
					invocations = append(invocations, with("--confirm", "shop/prod"))
				}
				if !tc.ownResume {
					invocations = append(invocations, with("--resume"))
				}
				beforeCalls := len(fake.Calls())
				for _, args := range invocations {
					var out, errs bytes.Buffer
					code := runCloudflareDisconnect(append(args, "--json"), &out, &errs)
					var doc cloudflareConnectOutcomeJSON
					if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
						t.Fatalf("%v: decode %q: %v (err=%q)", args, out.String(), err, errs.String())
					}
					if code != 1 || doc.OutcomeState != "unfinished_attempt" || doc.RecoveryGuidance != recovery || errs.String() != refusal {
						t.Fatalf("%v: exit=%d state=%q recovery=%q err=%q, want 1, unfinished_attempt, %q, %q",
							args, code, doc.OutcomeState, doc.RecoveryGuidance, errs.String(), recovery, refusal)
					}

					if !doc.CredentialInstalled || doc.RetirementPending {
						t.Fatalf("%v: credential_installed=%v retirement_pending=%v, want true and false", args, doc.CredentialInstalled, doc.RetirementPending)
					}

					out.Reset()
					errs.Reset()
					code = runCloudflareDisconnect(args, &out, &errs)
					if code != 1 || !strings.HasSuffix(out.String(), "Recovery: "+recovery+"\n") || errs.String() != refusal {
						t.Fatalf("%v text: exit=%d out=%q err=%q", args, code, out.String(), errs.String())
					}
				}
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, saved) {
					t.Fatalf("attempt changed: err=%v\n%s", err, after)
				}
				if len(agent.secretDeletes) != 0 || len(agent.secretPosts) != 0 || len(fake.Calls()) != beforeCalls {
					t.Fatalf("refusal mutated: deletes=%d posts=%d provider=%+v", len(agent.secretDeletes), len(agent.secretPosts), fake.Calls()[beforeCalls:])
				}
				if !tc.runCommand {
					return
				}

				var out, errs bytes.Buffer
				if code := settlers[tc.command](with("--resume"), &out, &errs); code != 0 {
					t.Fatalf("%s exit=%d out=%q err=%q", command, code, out.String(), errs.String())
				}
				out.Reset()
				errs.Reset()
				code := runCloudflareDisconnect(with("--confirm", "shop/prod"), &out, &errs)
				if code != 0 || !strings.Contains(out.String(), "Disconnected managed Cloudflare credential for shop/prod.") {
					t.Fatalf("disconnect after %s: exit=%d out=%q err=%q", command, code, out.String(), errs.String())
				}
			})
		}
	}
}
