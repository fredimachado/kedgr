package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

// rotateFixture sets up an active managed environment with no checkout or
// config.links.json, returning the CLI config path, fake Cloudflare server,
// account ID, zone ID, and active token ID.
func rotateFixture(t *testing.T, agent *fakeConnectAgent) (cfg string, fake *cftest.OAuthFake, accountID, zoneID, oldTokID string, policy cloudflare.CredentialPolicy) {
	t.Helper()
	accountID = "acct-shop"
	t.Setenv("KEDGR_ENV", "")
	cfg = writeCLIConfigEntries(t, map[string]map[string]string{
		agent.project: {agent.env: agent.server.URL},
	})
	t.Setenv("KEDGR_CONFIG", cfg)
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ = setupCloudflareOAuthFixture(t, scopes, []string{accountID}, func(f *cftest.OAuthFake) {
		f.AddAccount(accountID, "Shop").AddZone("example.com")
	})
	// Empty directory with no manifest checkout and no project links.
	t.Chdir(t.TempDir())

	zoneID = firstZoneID(t, fake, accountID)
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	policy = cloudflare.CredentialPolicy{
		AccountID: accountID,
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
			{Resource: "com.cloudflare.api.account.zone." + zoneID, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
		},
	}
	now := time.Now().UTC().Add(-time.Hour)
	oldTokID, _ = fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID:     accountID,
		Name:          "kedgr-shop-prod-old",
		ProvisionerID: rt.ClientID,
		IssuedOn:      now.Format(time.RFC3339),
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
				Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
			},
		},
	})
	agent.credential = api.CloudflareCredentialStatus{
		Project:          agent.project,
		Environment:      agent.env,
		Mode:             "managed",
		SecretName:       "CF_TOKEN",
		AppliedAccountID: accountID,
		Revision:         1,
		AttemptID:        "0123456789abcdef0123456789abcdef",
		Current: &api.CloudflareTokenMetadata{
			ID:        oldTokID,
			Name:      "kedgr-shop-prod-old",
			AccountID: accountID,
			ClientID:  rt.ClientID,
			ZoneIDs:   []string{zoneID},
			Policy:    policy,
			CreatedAt: now,
		},
		Dependencies:    []string{"ingress", "routes"},
		RequiredZoneIDs: []string{zoneID},
		Checks: []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: oldTokID, State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		},
	}
	return cfg, fake, accountID, zoneID, oldTokID, policy
}

func makeRetireApprovalPlanJSON(t *testing.T, secretName, accountID, retireID string, expectedRev int64, markRetired bool) json.RawMessage {
	t.Helper()
	mr := markRetired
	plan := api.SecretPlan{
		Action: "secret set",
		Exists: true,
		Name:   secretName,
		Cloudflare: &api.CloudflareSecretPlan{
			Action:           "finish_retirement",
			ExpectedRevision: expectedRev,
			AccountID:        accountID,
			RetireID:         retireID,
			MarkRetired:      &mr,
		},
	}
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCloudflareRotateOrder(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)

	var (
		mu       sync.Mutex
		timeline []string
	)
	record := func(ev string) {
		mu.Lock()
		timeline = append(timeline, ev)
		mu.Unlock()
	}

	// Wrap Cloudflare API to record exact chronological ordering alongside agent calls.
	origRT, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	cfProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/tokens"):
			record("cf:tokens_create")
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/tokens/verify"):
			record("cf:tokens_verify")
		case r.Method == http.MethodGet && strings.Contains(p, "/tokens/") && !strings.HasSuffix(p, "/permission_groups"):
			record("cf:tokens_get")
		case r.Method == http.MethodDelete && strings.Contains(p, "/tokens/"):
			record("cf:tokens_delete")
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/cfd_tunnel"):
			record("cf:tunnels")
		}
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body.Bytes())
	}))
	t.Cleanup(cfProxy.Close)
	prevProvider := cloudflareRuntimeProvider
	t.Cleanup(func() { cloudflareRuntimeProvider = prevProvider })
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		rt := origRT
		rt.APIBase = cfProxy.URL + "/client/v4"
		return rt, nil
	}

	postCount := 0
	agent.onRequest = func(method, path string) {
		switch {
		case method == http.MethodGet && strings.HasSuffix(path, "/cloudflare/credential"):
			record("agent:credential_status")
		case method == http.MethodPost && strings.HasSuffix(path, "/secrets"):
			postCount++
			if postCount == 1 {
				record("agent:install")
			} else {
				record("agent:finish_retirement")
			}
		}
	}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("rotate exit=%d err=%q out=%q", code, errs.String(), out.String())
	}

	// Verify exact ordering:
	// create -> policy/token get -> child verify -> install -> agent status re-read -> delete old -> finish_retirement.
	idx := func(name string, after int) int {
		for i := after + 1; i < len(timeline); i++ {
			if timeline[i] == name {
				return i
			}
		}
		return -1
	}
	iCreate := idx("cf:tokens_create", -1)
	iGetNew := idx("cf:tokens_get", iCreate)
	iVerify := idx("cf:tokens_verify", iGetNew)
	iInstall := idx("agent:install", iVerify)
	iReread := idx("agent:credential_status", iInstall)
	iDelete := idx("cf:tokens_delete", iReread)
	iAck := idx("agent:finish_retirement", iDelete)
	if iCreate < 0 || iGetNew < 0 || iVerify < 0 || iInstall < 0 || iReread < 0 || iDelete < 0 || iAck < 0 {
		t.Fatalf("rotation did not follow required step order; timeline=%v (indices: create=%d get=%d verify=%d install=%d reread=%d delete=%d ack=%d)",
			timeline, iCreate, iGetNew, iVerify, iInstall, iReread, iDelete, iAck)
	}
	// Mutation check: old token must NOT be deleted before agent re-read after install.
	if firstDelete := idx("cf:tokens_delete", -1); firstDelete < iReread {
		t.Fatalf("deleted old token before post-install agent status re-read: timeline=%v", timeline)
	}

	// Verify final agent and provider state.
	if agent.credential.Current == nil || agent.credential.Current.ID == oldTokID || agent.credential.Previous != nil {
		t.Fatalf("unexpected final agent state: current=%+v previous=%+v", agent.credential.Current, agent.credential.Previous)
	}
	if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldTokID {
		t.Fatalf("deleted tokens=%v, want [%s]", deletes, oldTokID)
	}
	if len(agent.secretPosts) != 2 || agent.secretPosts[0].Cloudflare.Action != "install" || agent.secretPosts[1].Cloudflare.Action != "finish_retirement" || agent.secretPosts[1].Cloudflare.MarkRetired {
		t.Fatalf("unexpected secret POSTs: %+v", agent.secretPosts)
	}
}

func TestCloudflareRotateEveryFailureBoundary(t *testing.T) {
	t.Run("failed creation never deletes previous token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, _ := rotateFixture(t, agent)
		fake.SetFault(cftest.OAuthFault{Operation: "tokens_create", AccountID: accountID, Phase: "before", Mode: "status", Status: 400})

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("failed create exit=%d, want 1", code)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("failed creation deleted tokens %v", deletes)
		}
		if agent.credential.Current == nil || agent.credential.Current.ID != oldTokID {
			t.Fatalf("active token changed on failed creation: %+v", agent.credential.Current)
		}
	})

	t.Run("failed child verification never deletes previous token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, _ := rotateFixture(t, agent)
		fake.SetFault(cftest.OAuthFault{Operation: "tokens_verify", AccountID: accountID, Phase: "before", Mode: "status", Status: 401})

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("failed verify exit=%d, want 1", code)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("failed verification deleted tokens %v", deletes)
		}
		if agent.credential.Current == nil || agent.credential.Current.ID != oldTokID {
			t.Fatalf("active token changed on failed verification")
		}
	})

	t.Run("failed attempt persistence before install never sends install or deletes previous token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)
		origWrite := cloudflareWriteAttempt
		t.Cleanup(func() { cloudflareWriteAttempt = origWrite })
		cloudflareWriteAttempt = func(dir string, a cloudflareAttempt) error {
			if a.Phase == cloudflareAttemptPhaseInstall {
				return errors.New("disk full")
			}
			return origWrite(dir, a)
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("failed persistence exit=%d, want 1", code)
		}
		if len(agent.secretPosts) != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("failed installing write sent posts=%d deletes=%v", len(agent.secretPosts), deletedTokenIDs(fake.Calls()[beforeCalls:]))
		}
		if agent.credential.Current.ID != oldTokID {
			t.Fatalf("active token changed unexpectedly")
		}
	})

	t.Run("held installation never deletes previous token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)
		const holdID = "11111111111111111111111111111111"
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			plan, _ := json.Marshal(api.SecretPlan{
				Action: "secret set",
				Exists: true,
				Name:   *req.Name,
				Cloudflare: &api.CloudflareSecretPlan{
					Action:           "install",
					ExpectedRevision: *req.Cloudflare.ExpectedRevision,
					AccountID:        req.Cloudflare.Candidate.AccountID,
					AttemptID:        req.Cloudflare.AttemptID,
					Candidate:        req.Cloudflare.Candidate,
				},
			})
			b, _ := json.Marshal(api.ApprovalHeld{
				ID:      holdID,
				Expires: time.Now().UTC().Add(time.Hour),
				Plan:    plan,
			})
			return http.StatusAccepted, b
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("held rotation install exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("held installation deleted previous token %v", deletes)
		}
		if agent.credential.Current.ID != oldTokID {
			t.Fatalf("held installation changed active credential")
		}
	})

	t.Run("post-install check failure with updated current metadata never deletes previous token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, _ := rotateFixture(t, agent)
		// Install succeeds and updates Current/Previous, but subsequent status re-read
		// reports tunnel:refused — current metadata alone must NOT authorize deletion.
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare == nil || req.Cloudflare.Action != "install" {
				agent.mu.Lock()
				defer agent.mu.Unlock()
				agent.credential.Previous = nil
				agent.credential.Revision++
				b, _ := json.Marshal(api.SecretSetResult{
					OK: true,
					Cloudflare: &api.CloudflareReceipt{
						Revision: agent.credential.Revision,
						TokenID:  req.Cloudflare.RetireID,
					},
				})
				return http.StatusOK, b
			}
			cand := req.Cloudflare.Candidate
			agent.mu.Lock()
			defer agent.mu.Unlock()
			prevCopy := *agent.credential.Current
			agent.credential.Previous = &prevCopy
			agent.credential.Current = cand
			agent.credential.Revision++
			agent.credential.AttemptID = req.Cloudflare.AttemptID
			agent.credential.ActionRequired = "verify_replacement"
			agent.credential.Checks = []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: cand.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "refused"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			}
			rev := agent.credential.Revision
			b, _ := json.Marshal(api.SecretSetResult{
				OK: true,
				Cloudflare: &api.CloudflareReceipt{
					Revision:  rev,
					AttemptID: req.Cloudflare.AttemptID,
					TokenID:   cand.ID,
					Checks: []cloudflare.CapabilityCheck{
						{Kind: "verify", ResourceID: cand.ID, State: "ok"},
						{Kind: "tunnel", ResourceID: accountID, State: "ok"},
						{Kind: "zone", ResourceID: zoneID, State: "ok"},
					},
				},
			})
			return http.StatusOK, b
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("failed post-install check exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("deleted previous token %v despite failed agent checks on replacement", deletes)
		}
		if agent.credential.Previous == nil || agent.credential.Previous.ID != oldTokID {
			t.Fatalf("previous metadata was cleared despite failed replacement checks")
		}
	})

	t.Run("interrupted transfer never deletes previous token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)
		agent.installErr = true

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("interrupted transfer exit=%d, want 1", code)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("interrupted transfer deleted previous token %v", deletes)
		}
		if agent.credential.Current.ID != oldTokID {
			t.Fatalf("interrupted transfer altered active credential")
		}
	})

	t.Run("failed deletion receipt persistence stops before finish_retirement", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, _, _, oldTokID, _ := rotateFixture(t, agent)
		origWrite := cloudflareWriteAttempt
		t.Cleanup(func() { cloudflareWriteAttempt = origWrite })
		cloudflareWriteAttempt = func(dir string, a cloudflareAttempt) error {
			if a.Phase == cloudflareAttemptPhaseRetired {
				return errors.New("simulated receipt write failure")
			}
			return origWrite(dir, a)
		}
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("failed receipt persistence exit=%d, want 1", code)
		}
		if len(agent.secretPosts) != 1 || agent.secretPosts[0].Cloudflare.Action != "install" {
			t.Fatalf("expected only install POST and zero finish_retirement POSTs, got %+v", agent.secretPosts)
		}
		if agent.credential.Previous == nil || agent.credential.Previous.ID != oldTokID {
			t.Fatalf("Previous should remain pending when deletion receipt could not be saved")
		}
	})

	t.Run("policy change required refuses rotation and directs to connect", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, _, _ := rotateFixture(t, agent)
		agent.credential.RequiredZoneIDs = append(agent.credential.RequiredZoneIDs, "zone-extra-missing")

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 || !strings.Contains(errs.String(), "kedgr cloudflare connect") {
			t.Fatalf("policy-change rotate exit=%d err=%q, want refusal directing to connect", code, errs.String())
		}
		if len(agent.secretPosts) != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("policy-change refusal mutated provider or agent")
		}
	})
}

func TestCloudflareProtectedLifecycleApprovalCounts(t *testing.T) {
	// Part 1: First connect with a protected agent costs exactly 1 approval.
	t.Run("first connect costs exactly one approval", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		const apID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		approvalsCreated := 0
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			approvalsCreated++
			plan, _ := json.Marshal(api.SecretPlan{
				Action: "secret set",
				Name:   *req.Name,
				Cloudflare: &api.CloudflareSecretPlan{
					Action:           "install",
					ExpectedRevision: *req.Cloudflare.ExpectedRevision,
					AccountID:        req.Cloudflare.Candidate.AccountID,
					AttemptID:        req.Cloudflare.AttemptID,
					Candidate:        req.Cloudflare.Candidate,
				},
			})
			b, _ := json.Marshal(api.ApprovalHeld{ID: apID, Expires: time.Now().UTC().Add(time.Hour), Plan: plan})
			return http.StatusAccepted, b
		}
		var out, errs bytes.Buffer
		if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != exitHeld {
			t.Fatalf("protected connect exit=%d, want %d", code, exitHeld)
		}
		if approvalsCreated != 1 {
			t.Fatalf("first connect created %d approvals, want 1", approvalsCreated)
		}
	})

	// Part 2: Rotation with a protected agent costs exactly 2 approvals (install + finish_retirement).
	t.Run("rotation costs exactly two approvals and held acknowledgement preserves previous without extra DELETE", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, _ := rotateFixture(t, agent)
		const (
			installApID = "11111111111111111111111111111111"
			retireApID  = "22222222222222222222222222222222"
		)
		var (
			mu                sync.Mutex
			approvalsCreated  []string
			pendingInstallReq *api.SecretRequest
			pendingRetireReq  *api.SecretRequest
		)
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			mu.Lock()
			defer mu.Unlock()
			switch req.Cloudflare.Action {
			case "install":
				approvalsCreated = append(approvalsCreated, "install")
				cp := req
				pendingInstallReq = &cp
				plan, _ := json.Marshal(api.SecretPlan{
					Action: "secret set",
					Exists: true,
					Name:   *req.Name,
					Cloudflare: &api.CloudflareSecretPlan{
						Action:           "install",
						ExpectedRevision: *req.Cloudflare.ExpectedRevision,
						AccountID:        req.Cloudflare.Candidate.AccountID,
						AttemptID:        req.Cloudflare.AttemptID,
						Candidate:        req.Cloudflare.Candidate,
					},
				})
				agent.approvals = append(agent.approvals, api.ApprovalInfo{
					ID: installApID, Kind: "secret set", Status: "pending", Plan: plan,
					Created: time.Now().UTC(), Expires: time.Now().UTC().Add(time.Hour),
				})
				b, _ := json.Marshal(api.ApprovalHeld{ID: installApID, Expires: time.Now().UTC().Add(time.Hour), Plan: plan})
				return http.StatusAccepted, b
			case "finish_retirement":
				approvalsCreated = append(approvalsCreated, "finish_retirement")
				cp := req
				pendingRetireReq = &cp
				plan := makeRetireApprovalPlanJSON(t, *req.Name, accountID, req.Cloudflare.RetireID, *req.Cloudflare.ExpectedRevision, req.Cloudflare.MarkRetired)
				agent.approvals = append(agent.approvals, api.ApprovalInfo{
					ID: retireApID, Kind: "secret set", Status: "pending", Plan: plan,
					Created: time.Now().UTC(), Expires: time.Now().UTC().Add(time.Hour),
				})
				b, _ := json.Marshal(api.ApprovalHeld{ID: retireApID, Expires: time.Now().UTC().Add(time.Hour), Plan: plan})
				return http.StatusAccepted, b
			default:
				return http.StatusBadRequest, nil
			}
		}

		// Step 1: rotate -> held install (Approval #1), zero DELETE, active token unchanged.
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("protected rotate install exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 || agent.credential.Current.ID != oldTokID {
			t.Fatalf("held install mutated provider or active credential")
		}

		// Step 2: approve install -> agent installs replacement with Previous = oldTokID.
		cand := pendingInstallReq.Cloudflare.Candidate
		prevCopy := *agent.credential.Current
		agent.credential.Previous = &prevCopy
		agent.credential.Current = cand
		agent.credential.Revision = 2
		agent.credential.AttemptID = pendingInstallReq.Cloudflare.AttemptID
		agent.credential.ActionRequired = "retire_previous"
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: cand.ID, State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}
		agent.approvals[0].Status = "approved"

		// Step 3: rotate --resume -> deletes old token once, submits finish_retirement -> held (Approval #2).
		out.Reset()
		errs.Reset()
		code = runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("protected rotate resume (retirement ack) exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldTokID {
			t.Fatalf("expected 1 delete of %s, got %v", oldTokID, deletes)
		}
		if agent.credential.Previous == nil || agent.credential.Previous.ID != oldTokID {
			t.Fatalf("held acknowledgement must preserve Previous record")
		}

		// Step 4: repeating --resume while retirement ack is still pending must stay held with zero second DELETE.
		out.Reset()
		errs.Reset()
		code = runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("repeat resume while ack pending exit=%d, want %d", code, exitHeld)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 {
			t.Fatalf("repeat resume issued second DELETE: %v", deletes)
		}

		// Step 5: approve retirement ack -> agent clears Previous; final --resume completes cleanly.
		if pendingRetireReq == nil || pendingRetireReq.Cloudflare.RetireID != oldTokID || pendingRetireReq.Cloudflare.MarkRetired {
			t.Fatalf("unexpected finish_retirement request: %+v", pendingRetireReq)
		}
		agent.credential.Previous = nil
		agent.credential.Revision = 3
		agent.credential.ActionRequired = ""
		agent.approvals[1].Status = "approved"

		out.Reset()
		errs.Reset()
		code = runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("final resume after approved retirement exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if !slices.Equal(approvalsCreated, []string{"install", "finish_retirement"}) {
			t.Fatalf("rotation approvals = %v, want exactly [install finish_retirement]", approvalsCreated)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 1 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 1 {
			t.Fatalf("expected 1 create and 1 delete across entire rotation: creates=%d deletes=%v",
				countFakeOp(fake.Calls()[beforeCalls:], "tokens_create"), deletedTokenIDs(fake.Calls()[beforeCalls:]))
		}
	})

	// Part 3: Eligible disconnection with a protected agent costs exactly 2 approvals (detach + finish_retirement).
	t.Run("eligible disconnection costs exactly two approvals and held acknowledgement preserves previous without extra DELETE", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, _ := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil

		var approvalsCreated []string
		var pendingDetachReq *api.SecretRequest
		var pendingRetireReq *api.SecretRequest
		const detachApID = "cccccccccccccccccccccccccccccccc"
		const retireApID = "dddddddddddddddddddddddddddddddd"

		agent.detachHook = func(secretName string, req api.SecretRequest, _ []byte) (int, []byte) {
			approvalsCreated = append(approvalsCreated, "detach")
			cp := req
			pendingDetachReq = &cp
			planBytes, _ := json.Marshal(api.SecretPlan{
				Action: "secret delete",
				Exists: true,
				Name:   secretName,
				Cloudflare: &api.CloudflareSecretPlan{
					Action:           "detach",
					ExpectedRevision: *req.Cloudflare.ExpectedRevision,
					AccountID:        accountID,
					AttemptID:        req.Cloudflare.AttemptID,
					Current:          agent.credential.Current,
				},
			})
			agent.mu.Lock()
			agent.approvals = append(agent.approvals, api.ApprovalInfo{
				ID:     detachApID,
				Kind:   "secret delete",
				Status: "pending",
				Plan:   planBytes,
			})
			agent.mu.Unlock()
			b, _ := json.Marshal(api.ApprovalHeld{
				ID:      detachApID,
				Expires: time.Now().UTC().Add(time.Hour),
				Plan:    planBytes,
			})
			return http.StatusAccepted, b
		}
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare == nil || req.Cloudflare.Action != "finish_retirement" {
				return http.StatusBadRequest, []byte(`{"error":"unexpected post"}`)
			}
			approvalsCreated = append(approvalsCreated, "finish_retirement")
			cp := req
			pendingRetireReq = &cp
			planBytes := makeRetireApprovalPlanJSON(t, *req.Name, accountID, req.Cloudflare.RetireID, *req.Cloudflare.ExpectedRevision, req.Cloudflare.MarkRetired)
			agent.mu.Lock()
			agent.approvals = append(agent.approvals, api.ApprovalInfo{
				ID:     retireApID,
				Kind:   "secret set",
				Status: "pending",
				Plan:   planBytes,
			})
			agent.mu.Unlock()
			b, _ := json.Marshal(api.ApprovalHeld{
				ID:      retireApID,
				Expires: time.Now().UTC().Add(time.Hour),
				Plan:    planBytes,
			})
			return http.StatusAccepted, b
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		// Step 1: disconnect -> held detach (Approval #1), active credential unchanged, zero provider DELETE.
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("protected disconnect detach exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("held detach deleted provider token %v", deletes)
		}
		if agent.credential.Current == nil || agent.credential.Current.ID != oldTokID || agent.credential.Previous != nil {
			t.Fatalf("held detach altered credential state: %+v", agent.credential)
		}

		// Step 2: repeating --resume while detach is still pending stays held with zero provider DELETE.
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("resume while detach pending exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("resume while detach pending deleted token %v", deletes)
		}

		// Step 3: approve detach -> agent moves Current to Previous (mode: pending).
		if pendingDetachReq == nil || pendingDetachReq.Cloudflare.Action != "detach" {
			t.Fatalf("missing pending detach request")
		}
		prevCopy := *agent.credential.Current
		agent.credential.Previous = &prevCopy
		agent.credential.Current = nil
		agent.credential.Mode = "pending"
		agent.credential.Revision = 2
		agent.credential.AttemptID = pendingDetachReq.Cloudflare.AttemptID
		agent.credential.Checks = nil
		agent.credential.ActionRequired = "retire_previous"
		agent.approvals[0].Status = "approved"

		// Step 4: disconnect --resume -> deletes proven token once, submits finish_retirement -> held (Approval #2).
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("protected disconnect resume (retirement ack) exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldTokID {
			t.Fatalf("expected 1 delete of %s, got %v", oldTokID, deletes)
		}
		if agent.credential.Previous == nil || agent.credential.Previous.ID != oldTokID {
			t.Fatalf("held retirement acknowledgement must preserve Previous record")
		}

		// Step 5: repeating --resume while retirement ack is pending stays held with zero second DELETE.
		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("repeat resume while retirement ack pending exit=%d, want %d", code, exitHeld)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 {
			t.Fatalf("repeat resume issued second DELETE: %v", deletes)
		}

		// Step 6: approve retirement ack -> agent clears Previous; final --resume completes cleanly.
		if pendingRetireReq == nil || pendingRetireReq.Cloudflare.RetireID != oldTokID || pendingRetireReq.Cloudflare.MarkRetired {
			t.Fatalf("unexpected finish_retirement request: %+v", pendingRetireReq)
		}
		agent.credential.Previous = nil
		agent.credential.Mode = "missing"
		agent.credential.Revision = 3
		agent.credential.ActionRequired = ""
		agent.approvals[1].Status = "approved"

		out.Reset()
		errs.Reset()
		code = runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("final disconnect resume exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if !slices.Equal(approvalsCreated, []string{"detach", "finish_retirement"}) {
			t.Fatalf("disconnect approvals = %v, want exactly [detach finish_retirement]", approvalsCreated)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 1 {
			t.Fatalf("expected 0 creates and 1 delete across disconnect: creates=%d deletes=%v",
				countFakeOp(fake.Calls()[beforeCalls:], "tokens_create"), deletedTokenIDs(fake.Calls()[beforeCalls:]))
		}
	})
}

func TestCloudflareResumeRetirementDoesNotReissue(t *testing.T) {
	t.Run("failed deletion resumes without new token POST", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, _ := rotateFixture(t, agent)
		fake.SetFault(cftest.OAuthFault{Operation: "tokens_delete", AccountID: accountID, TokenID: oldTokID, Phase: "before", Mode: "status", Status: 403})

		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("rotate with delete refusal exit=%d, want 1", code)
		}
		if agent.credential.Current == nil || agent.credential.Current.ID == oldTokID || agent.credential.Previous == nil || agent.credential.Previous.ID != oldTokID {
			t.Fatalf("expected replacement active and old pending after delete refusal: cur=%+v prev=%+v", agent.credential.Current, agent.credential.Previous)
		}
		newID := agent.credential.Current.ID

		// Resume succeeds: deletes old token, clears Previous, and sends ZERO tokens_create.
		beforeResume := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("resume after delete refusal exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if countFakeOp(fake.Calls()[beforeResume:], "tokens_create") != 0 {
			t.Fatalf("resume re-issued a new token")
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeResume:]); len(deletes) != 1 || deletes[0] != oldTokID {
			t.Fatalf("resume deleted=%v, want [%s]", deletes, oldTokID)
		}
		if agent.credential.Current.ID != newID || agent.credential.Previous != nil {
			t.Fatalf("unexpected post-resume state: cur=%+v prev=%+v", agent.credential.Current, agent.credential.Previous)
		}
	})

	t.Run("rejected acknowledgement resumes using verified local deletion receipt with zero second DELETE or POST", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, _, _ := rotateFixture(t, agent)
		const (
			rejApID = "33333333333333333333333333333333"
			newApID = "44444444444444444444444444444444"
		)
		retireAttempts := 0
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare.Action == "install" {
				// Let install succeed immediately (direct commit).
				cand := req.Cloudflare.Candidate
				agent.mu.Lock()
				prevCopy := *agent.credential.Current
				agent.credential.Previous = &prevCopy
				agent.credential.Current = cand
				agent.credential.Revision++
				agent.credential.AttemptID = req.Cloudflare.AttemptID
				agent.credential.ActionRequired = "retire_previous"
				checks := []cloudflare.CapabilityCheck{
					{Kind: "verify", ResourceID: cand.ID, State: "ok"},
					{Kind: "tunnel", ResourceID: cand.AccountID, State: "ok"},
					{Kind: "zone", ResourceID: cand.ZoneIDs[0], State: "ok"},
				}
				agent.credential.Checks = checks
				rev := agent.credential.Revision
				agent.mu.Unlock()
				b, _ := json.Marshal(api.SecretSetResult{
					OK: true,
					Cloudflare: &api.CloudflareReceipt{
						Revision: rev, AttemptID: req.Cloudflare.AttemptID, TokenID: cand.ID, Checks: checks,
					},
				})
				return http.StatusOK, b
			}
			retireAttempts++
			if retireAttempts == 1 {
				plan := makeRetireApprovalPlanJSON(t, *req.Name, accountID, req.Cloudflare.RetireID, *req.Cloudflare.ExpectedRevision, false)
				agent.approvals = []api.ApprovalInfo{{
					ID: rejApID, Kind: "secret set", Status: "pending", Plan: plan,
					Created: time.Now().UTC(), Expires: time.Now().UTC().Add(time.Hour),
				}}
				b, _ := json.Marshal(api.ApprovalHeld{ID: rejApID, Expires: time.Now().UTC().Add(time.Hour), Plan: plan})
				return http.StatusAccepted, b
			}
			// Second finish_retirement (after rejection) is held as a new approval and succeeds.
			plan := makeRetireApprovalPlanJSON(t, *req.Name, accountID, req.Cloudflare.RetireID, *req.Cloudflare.ExpectedRevision, false)
			agent.approvals = append(agent.approvals, api.ApprovalInfo{
				ID: newApID, Kind: "secret set", Status: "pending", Plan: plan,
				Created: time.Now().UTC(), Expires: time.Now().UTC().Add(time.Hour),
			})
			b, _ := json.Marshal(api.ApprovalHeld{ID: newApID, Expires: time.Now().UTC().Add(time.Hour), Plan: plan})
			return http.StatusAccepted, b
		}

		var out, errs bytes.Buffer
		if code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != exitHeld {
			t.Fatalf("initial rotate exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		// Reject the first retirement acknowledgement.
		agent.approvals[0].Status = "rejected"

		beforeResume := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("resume after rejected ack exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if countFakeOp(fake.Calls()[beforeResume:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeResume:])) != 0 {
			t.Fatalf("resume after rejected ack mutated provider: creates=%d deletes=%v",
				countFakeOp(fake.Calls()[beforeResume:], "tokens_create"), deletedTokenIDs(fake.Calls()[beforeResume:]))
		}
		if retireAttempts != 2 {
			t.Fatalf("expected second finish_retirement submission, got %d", retireAttempts)
		}
	})

	t.Run("lost acknowledgement settles from agent state without new POST or DELETE", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _, _, oldTokID, _ := rotateFixture(t, agent)
		// Cut response on finish_retirement AFTER committing Previous = nil on the agent.
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare.Action == "install" {
				cand := req.Cloudflare.Candidate
				agent.mu.Lock()
				prevCopy := *agent.credential.Current
				agent.credential.Previous = &prevCopy
				agent.credential.Current = cand
				agent.credential.Revision++
				agent.credential.AttemptID = req.Cloudflare.AttemptID
				checks := []cloudflare.CapabilityCheck{
					{Kind: "verify", ResourceID: cand.ID, State: "ok"},
					{Kind: "tunnel", ResourceID: cand.AccountID, State: "ok"},
					{Kind: "zone", ResourceID: cand.ZoneIDs[0], State: "ok"},
				}
				agent.credential.Checks = checks
				rev := agent.credential.Revision
				agent.mu.Unlock()
				b, _ := json.Marshal(api.SecretSetResult{
					OK: true,
					Cloudflare: &api.CloudflareReceipt{
						Revision: rev, AttemptID: req.Cloudflare.AttemptID, TokenID: cand.ID, Checks: checks,
					},
				})
				return http.StatusOK, b
			}
			// Commit finish_retirement on agent, then return malformed body (simulating lost/corrupt ack).
			agent.mu.Lock()
			agent.credential.Previous = nil
			agent.credential.Revision++
			agent.credential.ActionRequired = ""
			agent.mu.Unlock()
			return http.StatusOK, []byte(`{corrupt`)
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("lost ack with committed agent state should settle cleanly: exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 1 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 1 {
			t.Fatalf("lost ack caused extra provider calls: creates=%d deletes=%v",
				countFakeOp(fake.Calls()[beforeCalls:], "tokens_create"), deletedTokenIDs(fake.Calls()[beforeCalls:]))
		}
		if agent.credential.Previous != nil || agent.credential.Current.ID == oldTokID {
			t.Fatalf("unexpected state after lost ack settlement: cur=%+v prev=%+v", agent.credential.Current, agent.credential.Previous)
		}
	})
}

func TestCloudflareMarkRetiredRequiresExactPreviousID(t *testing.T) {
	setupAbsentPrevious := func(t *testing.T, detached bool) (string, *fakeConnectAgent, *cftest.OAuthFake, string, string, string) {
		t.Helper()
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, policy := rotateFixture(t, agent)
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		newTokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     accountID,
			Name:          "kedgr-shop-prod-new",
			ProvisionerID: rt.ClientID,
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
					Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"},
				},
			},
		})
		// Simulate previous token already deleted outside Kedgr with NO local attempt record.
		if !fake.RemoveAccountToken(accountID, oldTokID) {
			t.Fatal("failed to remove previous token out of band")
		}
		prevMeta := *agent.credential.Current
		agent.credential.Previous = &prevMeta
		agent.credential.Revision = 2
		agent.credential.ActionRequired = "retire_previous"
		if detached {
			agent.credential.Mode = "pending"
			agent.credential.Current = nil
			agent.credential.Checks = nil
		} else {
			agent.credential.Current = &api.CloudflareTokenMetadata{
				ID: newTokID, Name: "kedgr-shop-prod-new", AccountID: accountID, ClientID: rt.ClientID,
				ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: time.Now().UTC(),
			}
			agent.credential.Checks = []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: newTokID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			}
		}
		return cfg, agent, fake, accountID, oldTokID, newTokID
	}

	t.Run("absent previous ID is never cleared automatically by plain resume", func(t *testing.T) {
		cfg, agent, fake, _, oldTokID, _ := setupAbsentPrevious(t, false)
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume"}, &out, &errs)
		if code != 1 {
			t.Fatalf("plain resume for absent previous exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if agent.credential.Previous == nil || len(agent.secretPosts) != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("plain resume mutated state or provider for absent previous")
		}
		combined := out.String() + errs.String()
		if !strings.Contains(combined, "--mark-retired "+oldTokID) {
			t.Fatalf("expected --mark-retired %s guidance, got:\n%s", oldTokID, combined)
		}
	})

	t.Run("wrong ID, active ID, missing confirmation, visible token, and provider outage all refuse with zero DELETE", func(t *testing.T) {
		cfg, agent, fake, accountID, oldTokID, newTokID := setupAbsentPrevious(t, false)

		for _, tc := range []struct {
			name  string
			args  []string
			fault *cftest.OAuthFault
		}{
			{
				name: "wrong ID",
				args: []string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", "tok-wrong-id", "--confirm", "shop/prod", "--json"},
			},
			{
				name: "active current ID",
				args: []string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", newTokID, "--confirm", "shop/prod", "--json"},
			},
			{
				name: "missing confirmation in JSON mode",
				args: []string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--json"},
			},
			{
				name: "mismatched confirmation",
				args: []string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "other/prod", "--json"},
			},
			{
				name:  "provider inventory outage",
				args:  []string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"},
				fault: &cftest.OAuthFault{Operation: "tokens_list", AccountID: accountID, Phase: "before", Mode: "status", Status: 503},
			},
			{
				name:  "malformed provider inventory",
				args:  []string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"},
				fault: &cftest.OAuthFault{Operation: "tokens_list", AccountID: accountID, Phase: "before", Mode: "malformed"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.fault != nil {
					fake.SetFault(*tc.fault)
				}
				beforeCalls := len(fake.Calls())
				beforePosts := len(agent.secretPosts)
				var out, errs bytes.Buffer
				code := runCloudflareRotate(tc.args, &out, &errs)
				if code == 0 {
					t.Fatalf("%s: expected non-zero exit, got 0 (out=%q)", tc.name, out.String())
				}
				if len(agent.secretPosts) != beforePosts || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
					t.Fatalf("%s: unexpectedly mutated agent or provider", tc.name)
				}
				if agent.credential.Previous == nil || agent.credential.Previous.ID != oldTokID {
					t.Fatalf("%s: cleared Previous unexpectedly", tc.name)
				}
			})
		}
	})

	t.Run("explicit mark-retired across machines clears exact previous ID with MarkRetired=true and zero DELETE", func(t *testing.T) {
		for _, detached := range []bool{false, true} {
			name := "managed_replacement"
			if detached {
				name = "detached_pending"
			}
			t.Run(name, func(t *testing.T) {
				cfg, agent, fake, _, oldTokID, _ := setupAbsentPrevious(t, detached)
				beforeCalls := len(fake.Calls())
				var out, errs bytes.Buffer
				code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"}, &out, &errs)
				if code != 0 || errs.Len() != 0 {
					t.Fatalf("%s mark-retired exit=%d err=%q out=%q", name, code, errs.String(), out.String())
				}
				if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
					t.Fatalf("%s mark-retired must send zero provider DELETE/POST calls", name)
				}
				if len(agent.secretPosts) != 1 || agent.secretPosts[0].Cloudflare.Action != "finish_retirement" ||
					agent.secretPosts[0].Cloudflare.RetireID != oldTokID || !agent.secretPosts[0].Cloudflare.MarkRetired {
					t.Fatalf("%s unexpected finish_retirement request: %+v", name, agent.secretPosts)
				}
				if agent.credential.Previous != nil {
					t.Fatalf("%s Previous was not cleared", name)
				}
			})
		}
	})

	t.Run("visible previous token and invalid flag syntax refuse mark-retired with zero DELETE", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, policy := rotateFixture(t, agent)
		rt, _ := cloudflareRuntimeProvider()
		newTokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID: accountID, Name: "kedgr-shop-prod-new", ProvisionerID: rt.ClientID,
		})
		prevCopy := *agent.credential.Current
		agent.credential.Previous = &prevCopy
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID: newTokID, Name: "kedgr-shop-prod-new", AccountID: accountID, ClientID: rt.ClientID,
			ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: time.Now().UTC(),
		}
		agent.credential.Revision = 2
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: newTokID, State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}

		// Empty / malformed --mark-retired exits 2 before contacting agent or Cloudflare.
		for _, badArgs := range [][]string{
			{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired="},
			{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", "bad/id"},
		} {
			beforeReqs := len(agent.requests)
			var out, errs bytes.Buffer
			if code := runCloudflareRotate(badArgs, &out, &errs); code != 2 {
				t.Fatalf("%v: exit=%d, want 2", badArgs, code)
			}
			if len(agent.requests) != beforeReqs {
				t.Fatalf("%v: contacted agent before rejecting invalid --mark-retired", badArgs)
			}
		}

		// Token still visible in Cloudflare account must refuse --mark-retired.
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--mark-retired", oldTokID, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("still-visible --mark-retired exit=%d, want 1", code)
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("still-visible --mark-retired unexpectedly mutated provider or agent")
		}
	})
}

func TestCloudflareRotateRefusesReversedIdentityReadback(t *testing.T) {
	t.Run("reversed current and previous after install never deletes issued replacement", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, _ := rotateFixture(t, agent)

		var issuedNewID string
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare == nil || req.Cloudflare.Action != "install" {
				return http.StatusBadRequest, []byte(`{"error":"unexpected post"}`)
			}
			cand := req.Cloudflare.Candidate
			issuedNewID = cand.ID
			agent.mu.Lock()
			// Malicious/corrupted readback swaps Current=A (oldTokID) and Previous=B (issuedNewID),
			// while reporting healthy checks for Current=A.
			origCur := *agent.credential.Current
			agent.credential.Current = &origCur
			agent.credential.Previous = cand
			agent.credential.Revision++
			agent.credential.AttemptID = req.Cloudflare.AttemptID
			agent.credential.ActionRequired = "retire_previous"
			agent.credential.Checks = []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: origCur.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			}
			rev := agent.credential.Revision
			agent.mu.Unlock()
			b, _ := json.Marshal(api.SecretSetResult{
				OK: true,
				Cloudflare: &api.CloudflareReceipt{
					Revision:  rev,
					AttemptID: req.Cloudflare.AttemptID,
					TokenID:   cand.ID,
					Checks: []cloudflare.CapabilityCheck{
						{Kind: "verify", ResourceID: cand.ID, State: "ok"},
						{Kind: "tunnel", ResourceID: accountID, State: "ok"},
						{Kind: "zone", ResourceID: zoneID, State: "ok"},
					},
				},
			})
			return http.StatusOK, b
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("reversed identity readback exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if issuedNewID == "" || issuedNewID == oldTokID {
			t.Fatalf("expected distinct issued replacement ID, got %q", issuedNewID)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("reversed identity readback deleted token(s) %v (old=%s new=%s)", deletes, oldTokID, issuedNewID)
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("invalid JSON %q: %v", out.String(), err)
		}
		if doc["outcome_state"] != "uncertain" {
			t.Fatalf("outcome_state = %v, want uncertain (out=%s)", doc["outcome_state"], out.String())
		}
	})

	t.Run("held-install resume never overwrites recorded previous ID with unexpected token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, policy := rotateFixture(t, agent)
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		otherID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID: accountID, Name: "kedgr-shop-prod-other", ProvisionerID: rt.ClientID,
		})

		const instApID = "12121212121212121212121212121212"
		var issuedReq *api.SecretRequest
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			cp := req
			issuedReq = &cp
			planBytes, _ := json.Marshal(api.SecretPlan{
				Action: "secret set",
				Exists: true,
				Name:   *req.Name,
				Cloudflare: &api.CloudflareSecretPlan{
					Action:           "install",
					ExpectedRevision: *req.Cloudflare.ExpectedRevision,
					AccountID:        accountID,
					AttemptID:        req.Cloudflare.AttemptID,
					Candidate:        req.Cloudflare.Candidate,
				},
			})
			agent.mu.Lock()
			agent.approvals = append(agent.approvals, api.ApprovalInfo{
				ID: instApID, Kind: "secret set", Status: "pending", Plan: planBytes,
			})
			agent.mu.Unlock()
			b, _ := json.Marshal(api.ApprovalHeld{
				ID: instApID, Expires: time.Now().UTC().Add(time.Hour), Plan: planBytes,
			})
			return http.StatusAccepted, b
		}

		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("held rotate install exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}

		// Simulate agent reporting Current=newTokID, but Previous=otherID instead of recorded oldTokID.
		agent.mu.Lock()
		agent.credential.Current = issuedReq.Cloudflare.Candidate
		agent.credential.Previous = &api.CloudflareTokenMetadata{
			ID: otherID, Name: "kedgr-shop-prod-other", AccountID: accountID, ClientID: rt.ClientID,
			ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: time.Now().UTC().Add(-time.Hour),
		}
		agent.credential.Revision = 2
		agent.credential.AttemptID = issuedReq.Cloudflare.AttemptID
		agent.credential.ActionRequired = "retire_previous"
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: issuedReq.Cloudflare.Candidate.ID, State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}
		agent.approvals[0].Status = "approved"
		agent.mu.Unlock()

		beforeCalls := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("held-install resume with unexpected previous ID exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("held-install resume deleted unexpected previous token %v (recorded=%s, reported=%s)", deletes, oldTokID, otherID)
		}
	})

	t.Run("rotation attempt refuses detached pending readback with nil current and zero DELETE", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, _ := rotateFixture(t, agent)

		var issuedNewID string
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare == nil || req.Cloudflare.Action != "install" {
				return http.StatusBadRequest, []byte(`{"error":"unexpected post"}`)
			}
			cand := req.Cloudflare.Candidate
			issuedNewID = cand.ID
			agent.mu.Lock()
			// Malicious/corrupted readback claims detached Mode:"pending", Current:nil, Previous:A.
			origCur := *agent.credential.Current
			agent.credential.Mode = "pending"
			agent.credential.Current = nil
			agent.credential.Previous = &origCur
			agent.credential.Revision++
			agent.credential.AttemptID = req.Cloudflare.AttemptID
			agent.credential.ActionRequired = "retire_previous"
			agent.credential.Checks = nil
			rev := agent.credential.Revision
			agent.mu.Unlock()
			b, _ := json.Marshal(api.SecretSetResult{
				OK: true,
				Cloudflare: &api.CloudflareReceipt{
					Revision:  rev,
					AttemptID: req.Cloudflare.AttemptID,
					TokenID:   cand.ID,
					Checks: []cloudflare.CapabilityCheck{
						{Kind: "verify", ResourceID: cand.ID, State: "ok"},
						{Kind: "tunnel", ResourceID: accountID, State: "ok"},
						{Kind: "zone", ResourceID: zoneID, State: "ok"},
					},
				},
			})
			return http.StatusOK, b
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("detached readback during rotation exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if issuedNewID == "" || issuedNewID == oldTokID {
			t.Fatalf("expected distinct issued replacement ID, got %q", issuedNewID)
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 0 {
			t.Fatalf("rotation with pending/nil-current readback deleted token(s) %v (old=%s new=%s)", deletes, oldTokID, issuedNewID)
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("invalid JSON %q: %v", out.String(), err)
		}
		if doc["outcome_state"] != "uncertain" {
			t.Fatalf("outcome_state = %v, want uncertain (out=%s)", doc["outcome_state"], out.String())
		}
	})
}

func TestCloudflareRefusedAgentResponsesUseFixedDiagnostics(t *testing.T) {
	const sentinel = "sensitive-unrecognized-agent-secret-9999"
	refusalBody := []byte(`{"error":"conflict","message":"` + sentinel + `"}`)

	t.Run("refused installation uses fixed text and hides arbitrary agent message", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, _, _, _, _ := rotateFixture(t, agent)
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			return http.StatusConflict, refusalBody
		}
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("refused install exit=%d, want 1", code)
		}
		if strings.Contains(out.String()+errs.String(), sentinel) {
			t.Fatalf("refused install echoed arbitrary agent message %q:\nout=%s\nerr=%s", sentinel, out.String(), errs.String())
		}
	})

	t.Run("refused retirement acknowledgement uses fixed text and hides arbitrary agent message", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, accountID, zoneID, _, _ := rotateFixture(t, agent)
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare != nil && req.Cloudflare.Action == "finish_retirement" {
				return http.StatusConflict, refusalBody
			}
			cand := req.Cloudflare.Candidate
			agent.mu.Lock()
			prevCopy := *agent.credential.Current
			agent.credential.Previous = &prevCopy
			agent.credential.Current = cand
			agent.credential.Revision++
			agent.credential.AttemptID = req.Cloudflare.AttemptID
			agent.credential.ActionRequired = "retire_previous"
			agent.credential.Checks = []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: cand.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: accountID, State: "ok"},
				{Kind: "zone", ResourceID: zoneID, State: "ok"},
			}
			rev := agent.credential.Revision
			agent.mu.Unlock()
			b, _ := json.Marshal(api.SecretSetResult{
				OK: true,
				Cloudflare: &api.CloudflareReceipt{
					Revision: rev, AttemptID: req.Cloudflare.AttemptID, TokenID: cand.ID,
					Checks: []cloudflare.CapabilityCheck{
						{Kind: "verify", ResourceID: cand.ID, State: "ok"},
						{Kind: "tunnel", ResourceID: accountID, State: "ok"},
						{Kind: "zone", ResourceID: zoneID, State: "ok"},
					},
				},
			})
			return http.StatusOK, b
		}
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("refused retirement ack exit=%d, want 1", code)
		}
		if strings.Contains(out.String()+errs.String(), sentinel) {
			t.Fatalf("refused retirement ack echoed arbitrary agent message %q:\nout=%s\nerr=%s", sentinel, out.String(), errs.String())
		}
	})

	t.Run("refused detachment uses fixed text and hides arbitrary agent message", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, _, _, _, _ := rotateFixture(t, agent)
		agent.credential.Dependencies = nil
		agent.credential.RequiredZoneIDs = nil
		agent.detachHook = func(_ string, _ api.SecretRequest, _ []byte) (int, []byte) {
			return http.StatusConflict, refusalBody
		}
		var out, errs bytes.Buffer
		code := runCloudflareDisconnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("refused detach exit=%d, want 1", code)
		}
		if strings.Contains(out.String()+errs.String(), sentinel) {
			t.Fatalf("refused detach echoed arbitrary agent message %q:\nout=%s\nerr=%s", sentinel, out.String(), errs.String())
		}
	})
}

func TestCloudflareRotationAndDisconnectResumeRouting(t *testing.T) {
	t.Run("held rotation install resume guidance names rotate --resume and completes rotation", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, accountID, zoneID, oldTokID, _ := rotateFixture(t, agent)

		const instApID = "56565656565656565656565656565656"
		var pendingInstallReq *api.SecretRequest
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare != nil && req.Cloudflare.Action == "finish_retirement" {
				agent.mu.Lock()
				agent.credential.Previous = nil
				agent.credential.Revision++
				rev := agent.credential.Revision
				agent.mu.Unlock()
				b, _ := json.Marshal(api.SecretSetResult{
					OK:         true,
					Cloudflare: &api.CloudflareReceipt{Revision: rev, TokenID: req.Cloudflare.RetireID},
				})
				return http.StatusOK, b
			}
			cp := req
			pendingInstallReq = &cp
			planBytes, _ := json.Marshal(api.SecretPlan{
				Action: "secret set", Exists: true, Name: *req.Name,
				Cloudflare: &api.CloudflareSecretPlan{
					Action: "install", ExpectedRevision: *req.Cloudflare.ExpectedRevision,
					AccountID: accountID, AttemptID: req.Cloudflare.AttemptID, Candidate: req.Cloudflare.Candidate,
				},
			})
			agent.mu.Lock()
			agent.approvals = append(agent.approvals, api.ApprovalInfo{
				ID: instApID, Kind: "secret set", Status: "pending", Plan: planBytes,
			})
			agent.mu.Unlock()
			b, _ := json.Marshal(api.ApprovalHeld{
				ID: instApID, Expires: time.Now().UTC().Add(time.Hour), Plan: planBytes,
			})
			return http.StatusAccepted, b
		}

		// 1. Initial rotate -> held install.
		var out, errs bytes.Buffer
		if code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs); code != exitHeld {
			t.Fatalf("initial held rotate exit=%d, want %d", code, exitHeld)
		}

		// 2. Resume while STILL held -> hits shared reconciliation; guidance MUST name rotate --resume, never connect --resume.
		out.Reset()
		errs.Reset()
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("still-held rotate --resume exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if strings.Contains(out.String()+errs.String(), "connect --resume") {
			t.Fatalf("held rotation resume directed operator to connect --resume:\n%s", out.String())
		}
		if !strings.Contains(out.String(), inJSON(`kedgr cloudflare rotate --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("held rotation resume missing rotate --resume guidance:\n%s", out.String())
		}

		// 3. Approve install -> follow printed guidance (rotate --resume) -> completes retirement cleanly.
		agent.mu.Lock()
		prevCopy := *agent.credential.Current
		agent.credential.Previous = &prevCopy
		agent.credential.Current = pendingInstallReq.Cloudflare.Candidate
		agent.credential.Revision = 2
		agent.credential.AttemptID = pendingInstallReq.Cloudflare.AttemptID
		agent.credential.ActionRequired = "retire_previous"
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: pendingInstallReq.Cloudflare.Candidate.ID, State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}
		agent.approvals[0].Status = "approved"
		agent.mu.Unlock()

		out.Reset()
		errs.Reset()
		code = runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("rotate --resume after approval exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if agent.credential.Previous != nil || agent.credential.Current.ID == oldTokID {
			t.Fatalf("expected completed rotation, got %+v", agent.credential)
		}
	})

	t.Run("connect --resume refuses rotation attempt with saved deletion receipt and preserves it", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, zoneID, oldTokID, policy := rotateFixture(t, agent)
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		newTokID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID: accountID, Name: "kedgr-shop-prod-new", ProvisionerID: rt.ClientID,
		})
		const attID = "78787878787878787878787878787878"
		prevCopy := *agent.credential.Current
		agent.credential.Previous = &prevCopy
		agent.credential.Current = &api.CloudflareTokenMetadata{
			ID: newTokID, Name: "kedgr-shop-prod-new", AccountID: accountID, ClientID: rt.ClientID,
			ZoneIDs: []string{zoneID}, Policy: policy, CreatedAt: time.Now().UTC(),
		}
		agent.credential.Revision = 2
		agent.credential.AttemptID = attID
		agent.credential.ActionRequired = "retire_previous"
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: newTokID, State: "ok"},
			{Kind: "tunnel", ResourceID: accountID, State: "ok"},
			{Kind: "zone", ResourceID: zoneID, State: "ok"},
		}

		// Write a rotation attempt with a saved deletion receipt awaiting finish_retirement.
		target, err := resolveCloudflareTarget(t.Context(), "cloudflare rotate", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg, configGiven: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
		attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
		saved := cloudflareAttempt{
			Version:          cloudflareAttemptVersion,
			ID:               attID,
			Action:           "rotate",
			Phase:            cloudflareAttemptPhaseRetired,
			ClientID:         rt.ClientID,
			TargetKey:        targetKey,
			Project:          "shop",
			Environment:      "prod",
			SecretName:       "CF_TOKEN",
			Name:             "kedgr-shop-prod-new",
			AccountID:        accountID,
			TokenID:          newTokID,
			PreviousTokenID:  oldTokID,
			DeletedTokenID:   oldTokID,
			ExpectedRevision: 1,
			Policy:           policy,
			StartedAt:        time.Now().UTC(),
		}
		if err := writeCloudflareAttempt(attemptDir, saved); err != nil {
			t.Fatal(err)
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("connect --resume on rotation attempt exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(out.String()+errs.String(), inJSON(`kedgr cloudflare rotate --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("expected rotate --resume guidance, got out=%q err=%q", out.String(), errs.String())
		}
		if len(fake.Calls()) != beforeCalls || len(agent.secretPosts) != 0 || len(agent.secretDeletes) != 0 {
			t.Fatalf("connect --resume mutated provider or agent on rotation attempt")
		}
		remaining, rErr := readCloudflareAttempts(attemptDir, targetKey)
		if rErr != nil || len(remaining) != 1 || remaining[0].DeletedTokenID != oldTokID {
			t.Fatalf("connect --resume discarded or altered rotation receipt: %+v err=%v", remaining, rErr)
		}
	})

	t.Run("connect --resume refuses disconnect attempt and preserves it untouched", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, oldTokID, policy := rotateFixture(t, agent)
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		const attID = "90909090909090909090909090909090"
		prevCopy := *agent.credential.Current
		agent.credential.Mode = "pending"
		agent.credential.Current = nil
		agent.credential.Previous = &prevCopy
		agent.credential.Revision = 2
		agent.credential.AttemptID = attID
		agent.credential.Checks = nil

		target, err := resolveCloudflareTarget(t.Context(), "cloudflare disconnect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg, configGiven: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		targetKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
		attemptDir := cloudflareAttemptDir(rt.StateDir, targetKey)
		saved := cloudflareAttempt{
			Version:          cloudflareAttemptVersion,
			ID:               attID,
			Action:           "disconnect",
			Phase:            cloudflareAttemptPhaseRetired,
			ClientID:         rt.ClientID,
			TargetKey:        targetKey,
			Project:          "shop",
			Environment:      "prod",
			SecretName:       "CF_TOKEN",
			Name:             "kedgr-shop-prod-old",
			AccountID:        accountID,
			TokenID:          oldTokID,
			PreviousTokenID:  oldTokID,
			DeletedTokenID:   oldTokID,
			ExpectedRevision: 1,
			Policy:           policy,
			StartedAt:        time.Now().UTC(),
		}
		if err := writeCloudflareAttempt(attemptDir, saved); err != nil {
			t.Fatal(err)
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("connect --resume on disconnect attempt exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(out.String()+errs.String(), inJSON(`kedgr cloudflare disconnect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("expected disconnect --resume guidance, got out=%q err=%q", out.String(), errs.String())
		}
		if len(fake.Calls()) != beforeCalls || len(agent.secretPosts) != 0 || len(agent.secretDeletes) != 0 {
			t.Fatalf("connect --resume mutated provider or agent on disconnect attempt")
		}
		remaining, rErr := readCloudflareAttempts(attemptDir, targetKey)
		if rErr != nil || len(remaining) != 1 || remaining[0].DeletedTokenID != oldTokID {
			t.Fatalf("connect --resume discarded or altered disconnect receipt: %+v err=%v", remaining, rErr)
		}
	})
}

func TestCloudflareRotateOmitsExpiryAndPreviewsNoScheduledExpiry(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, _, _, _, _, _ := rotateFixture(t, agent)
	// Give the existing credential a finite 26-hour lifetime (previously reproduced with >1h cutoff).
	exp := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	agent.credential.Current.CreatedAt = time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	agent.credential.Current.ExpiresAt = &exp

	var createBody []byte
	origRT, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	cfProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			createBody = append([]byte(nil), body.Bytes()...)
		}
		upstream := strings.TrimSuffix(origRT.APIBase, "/client/v4") + r.URL.RequestURI()
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, upstream, bytes.NewReader(body.Bytes()))
		req.Header = r.Header.Clone()
		resp, rErr := http.DefaultClient.Do(req)
		if rErr != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		var respBody bytes.Buffer
		_, _ = respBody.ReadFrom(resp.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody.Bytes())
	}))
	t.Cleanup(cfProxy.Close)
	prevRT := cloudflareRuntimeProvider
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		rt := origRT
		rt.APIBase = cfProxy.URL + "/client/v4"
		return rt, nil
	}
	t.Cleanup(func() { cloudflareRuntimeProvider = prevRT })

	prevConfirm := cloudflareConfirmFunc
	var previewText string
	cloudflareConfirmFunc = func(_ context.Context, out io.Writer, _ string, _ string) (bool, error) {
		if buf, ok := out.(*bytes.Buffer); ok {
			previewText = buf.String()
		}
		return true, nil
	}
	t.Cleanup(func() { cloudflareConfirmFunc = prevConfirm })

	var out, errs bytes.Buffer
	code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
	if code != 0 || errs.Len() != 0 {
		t.Fatalf("interactive rotate exit=%d err=%q out=%q", code, errs.String(), out.String())
	}
	if !strings.Contains(previewText, "No scheduled expiry") {
		t.Fatalf("interactive rotation preview omitted expiry disclosure:\n%s", previewText)
	}
	var payload map[string]any
	if err := json.Unmarshal(createBody, &payload); err != nil {
		t.Fatalf("decode create POST body %q: %v", string(createBody), err)
	}
	if _, hasExpiry := payload["expires_on"]; hasExpiry {
		t.Fatalf("rotation create POST unexpectedly sent expires_on: %s", string(createBody))
	}
	if agent.credential.Current == nil || agent.credential.Current.ExpiresAt != nil {
		t.Fatalf("expected installed replacement to have nil ExpiresAt, got %+v", agent.credential.Current)
	}
}

func TestCloudflareRotatePermissionGroupDiagnostics(t *testing.T) {
	t.Run("catalog_refusal_prints_named_check", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, _, _ := rotateFixture(t, agent)
		fake.SetPermissionGroups(accountID, []cftest.PermissionGroup{
			{ID: "bad-id", Name: "SecretRowName", Scopes: []string{"com.cloudflare.api.account"}},
		})
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
		if code != 1 {
			t.Fatalf("rotate exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		errText := errs.String()
		if !strings.Contains(errText, "Cloudflare permission-group lookup failed: permission-group response: row 0: invalid id") {
			t.Fatalf("stderr = %q, want named permission-group check", errText)
		}
		if strings.Contains(errText, "bad-id") || strings.Contains(errText, "SecretRowName") {
			t.Fatalf("stderr leaked provider data: %q", errText)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("rotate mutated provider or agent")
		}
	})

	t.Run("missing_required_group_prints_permission_name_and_usable_count", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, accountID, _, _, _ := rotateFixture(t, agent)
		fake.SetPermissionGroups(accountID, []cftest.PermissionGroup{
			{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
			{ID: cftest.DNSWriteGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
		})
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
		if code != 1 {
			t.Fatalf("rotate exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		errText := errs.String()
		if !strings.Contains(errText, "resolve Cloudflare rotation policy:") ||
			!strings.Contains(errText, "Zone Read") ||
			!strings.Contains(errText, "2 usable groups") {
			t.Fatalf("stderr = %q, want missing Zone Read and 2 usable groups", errText)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("rotate mutated provider or agent")
		}
	})
}
