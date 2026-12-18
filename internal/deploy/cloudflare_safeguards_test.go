package deploy

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func installManagedCloudflare(t *testing.T, s *state.Store, secretName, accountID string, zoneIDs []string, value string) {
	t.Helper()
	policies := []cloudflare.Policy{
		{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
	}
	for _, z := range zoneIDs {
		policies = append(policies, cloudflare.Policy{
			Resource: "com.cloudflare.api.account.zone." + z,
			GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID},
		})
	}
	policy := cloudflare.CredentialPolicy{AccountID: accountID, Policies: policies}
	tok := state.CloudflareToken{
		ID:             "tok-managed-deploy-1",
		Name:           "kedgr-demo-test-1",
		AccountID:      accountID,
		ClientID:       "client-test-1",
		CreatedByKedgr: true,
		ZoneIDs:        slices.Clone(zoneIDs),
		Policy:         policy,
		PolicyHash:     policy.Hash(),
		CreatedAt:      time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}
	cred, err := s.CloudflareCredential(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InstallCloudflareCredential(t.Context(), state.Actor{ID: "admin", Name: "Alice"}, state.CloudflareChange{
		SecretName:       secretName,
		ExpectedRevision: cred.Revision,
		AttemptID:        "att-deploy-" + strings.Join(zoneIDs, "-"),
		Candidate:        tok,
	}, []byte(value)); err != nil {
		t.Fatalf("install managed cloudflare credential: %v", err)
	}
}

func customHostIngressManifest(t *testing.T, accountID, hostname string, protected bool) manifest.Manifest {
	t.Helper()
	img := "cloudflare/cloudflared@sha256:" + strings.Repeat("c", 64)
	prot := "false"
	if protected {
		prot = "true"
	}
	input := `{"project":"demo","network":"overlay","protected":` + prot + `,"ingress":{"cloudflare":{"account_id":"` + accountID + `","api_token_secret":"CF_TOKEN","image":"` + img + `"}},"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"port":8080,"health":{"test":["CMD","true"]},"hostnames":["` + hostname + `"]}}}}}`
	m, err := manifest.DecodeJSON([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return *m
}

func TestCloudflareRestrictedZoneGuardRefusesUnauthorizedZone(t *testing.T) {
	ctx := t.Context()

	t.Run("restricted to subzone refuses parent domain hostname and preserves sticky state", func(t *testing.T) {
		f := newIngressFixture(t)
		shopZone := f.cf.AddZone("shop.example.com")
		installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{shopZone}, ingressToken)

		// Apply ingress and publish an authorized hostname under shop.example.com.
		goodM := customHostIngressManifest(t, ingressAccount, "app.shop.example.com", true)
		seedDeployed(t, f.store, "api", apiBinding())
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-shop", Kind: "ingress", Manifest: goodM}}); op.State != "succeeded" {
			t.Fatalf("apply authorized shop.example.com: %s %q", op.State, op.Err)
		}
		// Seed sticky protection + settings + applied release before attempting unauthorized hostname deploy (#654).
		seedRaw, _ := json.Marshal(goodM)
		seedSettings, err := state.NewSettings(goodM, "seed-sha", false)
		if err != nil {
			t.Fatal(err)
		}
		opSeed, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-sticky-zone", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Finish(ctx, opSeed.ID, state.Outcome{
			State:     "succeeded",
			Protected: true,
			Release:   &state.Release{App: "api", Digest: "sha256:" + strings.Repeat("a", 64), Commit: "seed-sha", Manifest: seedRaw, Bindings: []state.Binding{apiBinding()}},
			Settings:  seedSettings,
		}); err != nil {
			t.Fatal(err)
		}

		// Attempting to publish api.example.com (under unauthorized example.com) must fail with reconnect refusal and zero Cloudflare writes.
		badM := customHostIngressManifest(t, ingressAccount, "api.example.com", true)
		beforeSnap := f.cf.Snapshot()
		_, planErr := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: badM, DryRun: true}})
		if planErr == nil || !strings.Contains(planErr.Error(), "kedgr cloudflare connect") || !PublicMessage(planErr.Error()) {
			t.Fatalf("ingress preview for unauthorized example.com = %v, want public reconnect refusal", planErr)
		}
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-unauthorized-example", Kind: "ingress", Manifest: badM}})
		if op.State != "failed" || !strings.Contains(op.Err, "kedgr cloudflare connect") || !PublicMessage(op.Err) {
			t.Fatalf("ingress apply for unauthorized example.com = %s %q, want failed with reconnect refusal", op.State, op.Err)
		}
		// Deploy path (publishCheck) must also refuse cleanly without losing sticky state or leaving lock held.
		depDone := f.run(Request{DeployRequest: api.DeployRequest{
			RequestID: "deploy-unauthorized-example", App: "api", Version: "ghcr.io/acme/api@sha256:" + strings.Repeat("a", 64), Manifest: badM, Kind: "deploy",
		}})
		if depDone.State != "failed" || !strings.Contains(depDone.Err, "kedgr cloudflare connect") || !PublicMessage(depDone.Err) {
			t.Fatalf("deploy for unauthorized example.com = %s %q, want failed with reconnect refusal", depDone.State, depDone.Err)
		}
		if _, err := f.store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock after failed deploy = %v, want sql.ErrNoRows", err)
		}
		if prot, err := f.store.Protected(ctx); err != nil || !prot {
			t.Fatalf("Protected = %v, %v; want true", prot, err)
		}
		if rel, err := f.store.Applied(ctx, "api"); err != nil || rel.Commit != "seed-sha" {
			t.Fatalf("Applied release changed: %+v %v", rel, err)
		}
		afterSnap := f.cf.Snapshot()
		if afterSnap.ConfigPuts != beforeSnap.ConfigPuts || afterSnap.RecordWrites != beforeSnap.RecordWrites {
			t.Fatalf("unauthorized zone triggered Cloudflare writes: before=(%d,%d) after=(%d,%d)", beforeSnap.ConfigPuts, beforeSnap.RecordWrites, afterSnap.ConfigPuts, afterSnap.RecordWrites)
		}
	})

	t.Run("restricted to parent zone refuses delegated subzone without suffix fallback", func(t *testing.T) {
		f := newIngressFixture(t)
		// Subcase A: delegated subzone shop.example.com is visible in Cloudflare, but managed credential only authorizes example.com (f.zone).
		_ = f.cf.AddZone("shop.example.com")
		installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)

		subM := customHostIngressManifest(t, ingressAccount, "api.shop.example.com", false)
		seedDeployed(t, f.store, "api", apiBinding())
		beforeSnap := f.cf.Snapshot()
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-delegated-visible", Kind: "ingress", Manifest: subM}})
		if op.State != "failed" || !strings.Contains(op.Err, "kedgr cloudflare connect") || !PublicMessage(op.Err) {
			t.Fatalf("visible delegated subzone apply = %s %q, want failed with reconnect refusal", op.State, op.Err)
		}
		afterSnap := f.cf.Snapshot()
		if afterSnap.ConfigPuts != beforeSnap.ConfigPuts || afterSnap.RecordWrites != beforeSnap.RecordWrites {
			t.Fatalf("visible delegated subzone wrote to Cloudflare")
		}

		// Subcase B: delegated subzone shop.example.com is hidden from zone listing (simulating restricted token visibility),
		// while example.com holds an NS delegation record for shop.example.com.
		f2 := newIngressFixture(t)
		f2.cf.AddRecord(f2.zone, cloudflare.DNSRecord{Type: "NS", Name: "shop.example.com", Content: "ns1.delegated.example"})
		installManagedCloudflare(t, f2.store, ingressSecret, ingressAccount, []string{f2.zone}, ingressToken)

		subM2 := customHostIngressManifest(t, ingressAccount, "api.shop.example.com", false)
		seedDeployed(t, f2.store, "api", apiBinding())
		before2 := f2.cf.Snapshot()
		op2 := f2.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-delegated-ns", Kind: "ingress", Manifest: subM2}})
		if op2.State != "failed" || !strings.Contains(op2.Err, "kedgr cloudflare connect") || !PublicMessage(op2.Err) {
			t.Fatalf("NS-delegated subzone apply = %s %q, want failed with reconnect refusal", op2.State, op2.Err)
		}
		after2 := f2.cf.Snapshot()
		if after2.ConfigPuts != before2.ConfigPuts || after2.RecordWrites != before2.RecordWrites {
			t.Fatalf("NS-delegated subzone wrote to Cloudflare parent zone")
		}
	})

	t.Run("account mismatch refused before Cloudflare calls", func(t *testing.T) {
		f := newIngressFixture(t)
		installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
		var hits int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			f.cf.Handler().ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		f.ctrl.CloudflareURL = srv.URL + "/client/v4"

		wrongAcctM := customHostIngressManifest(t, "other-account", "api.example.com", false)
		if _, err := f.ctrl.ingressTargetFor(ctx, wrongAcctM); err == nil || !strings.Contains(err.Error(), "kedgr cloudflare connect") || !PublicMessage(err.Error()) {
			t.Fatalf("ingressTargetFor wrong account = %v, want public reconnect refusal", err)
		}
		if hits != 0 {
			t.Fatalf("account mismatch still made %d Cloudflare requests", hits)
		}
	})
}

func TestCloudflareManagedDNS403RequestsReconnect(t *testing.T) {
	ctx := t.Context()

	t.Run("managed record lookup 403 after zone discovery requests reconnect", func(t *testing.T) {
		f := newIngressFixture(t)
		installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
		f.cf.FailRequests(http.MethodGet, "/zones/"+f.zone+"/dns_records", http.StatusForbidden)

		m := customHostIngressManifest(t, ingressAccount, "api.example.com", false)
		seedDeployed(t, f.store, "api", apiBinding())
		before := f.cf.Snapshot()
		if _, err := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: m, DryRun: true}}); err == nil || !strings.Contains(err.Error(), "kedgr cloudflare connect") || !PublicMessage(err.Error()) {
			t.Fatalf("managed DNS 403 preview = %v, want public reconnect refusal", err)
		}
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "dns-403-lookup", Kind: "ingress", Manifest: m}}); op.State != "failed" || !strings.Contains(op.Err, "kedgr cloudflare connect") || !PublicMessage(op.Err) {
			t.Fatalf("managed DNS 403 apply = %s %q, want failed with reconnect refusal", op.State, op.Err)
		}
		if after := f.cf.Snapshot(); after.ConfigPuts != before.ConfigPuts || after.RecordWrites != before.RecordWrites {
			t.Fatalf("managed DNS 403 triggered Cloudflare writes")
		}
	})

	t.Run("managed delegation check 403 requests reconnect", func(t *testing.T) {
		f := newIngressFixture(t)
		installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dns_records") && r.URL.Query().Get("name") == "sub.example.com" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
				return
			}
			f.cf.Handler().ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		f.ctrl.CloudflareURL = srv.URL + "/client/v4"

		m := customHostIngressManifest(t, ingressAccount, "api.sub.example.com", false)
		seedDeployed(t, f.store, "api", apiBinding())
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "dns-403-delegation", Kind: "ingress", Manifest: m}}); op.State != "failed" || !strings.Contains(op.Err, "kedgr cloudflare connect") || !PublicMessage(op.Err) {
			t.Fatalf("managed delegation 403 apply = %s %q, want failed with reconnect refusal", op.State, op.Err)
		}
	})

	t.Run("managed DNS removal 403 requests reconnect", func(t *testing.T) {
		f := newIngressFixture(t)
		installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)

		m := customHostIngressManifest(t, ingressAccount, "api.example.com", false)
		seedDeployed(t, f.store, "api", apiBinding())
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "dns-403-seed", Kind: "ingress", Manifest: m}}); op.State != "succeeded" {
			t.Fatalf("seed apply = %s %q", op.State, op.Err)
		}
		f.cf.FailRequests(http.MethodGet, "/zones/"+f.zone+"/dns_records", http.StatusForbidden)
		removeInput := `{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"port":8080,"health":{"test":["CMD","true"]}}}}}}`
		removeM, err := manifest.DecodeJSON([]byte(removeInput))
		if err != nil {
			t.Fatal(err)
		}
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "dns-403-remove", Kind: "ingress", Manifest: *removeM}}); op.State != "failed" || !strings.Contains(op.Err, "kedgr cloudflare connect") || !PublicMessage(op.Err) {
			t.Fatalf("managed DNS removal 403 = %s %q, want failed with reconnect refusal", op.State, op.Err)
		}
	})

	t.Run("managed DNS 503 outage stays Cloudflare unavailable", func(t *testing.T) {
		f := newIngressFixture(t)
		installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
		f.cf.FailRequests(http.MethodGet, "/zones/"+f.zone+"/dns_records", http.StatusServiceUnavailable)

		m := customHostIngressManifest(t, ingressAccount, "api.example.com", false)
		seedDeployed(t, f.store, "api", apiBinding())
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "dns-503-outage", Kind: "ingress", Manifest: m}}); op.State != "failed" || op.Err != string(errCloudflareUnavailable) {
			t.Fatalf("managed DNS 503 = %s %q, want %q", op.State, op.Err, errCloudflareUnavailable)
		}
	})

	t.Run("manual credential DNS 403 stays Cloudflare unavailable", func(t *testing.T) {
		f := newIngressFixture(t)
		f.cf.FailRequests(http.MethodGet, "/zones/"+f.zone+"/dns_records", http.StatusForbidden)

		m := customHostIngressManifest(t, ingressAccount, "api.example.com", false)
		seedDeployed(t, f.store, "api", apiBinding())
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "manual-dns-403", Kind: "ingress", Manifest: m}}); op.State != "failed" || op.Err != string(errCloudflareUnavailable) {
			t.Fatalf("manual DNS 403 = %s %q, want %q", op.State, op.Err, errCloudflareUnavailable)
		}
	})
}

func TestDestroyKeepsTunnelWhenZoneInventoryRestricted(t *testing.T) {
	ctx := t.Context()
	f := newDestroyFixture(t, false)
	// Migrate the fixture's Cloudflare credential to a managed exact-zone credential restricted to f.zone.
	installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)

	// 1. Preview retains the existing tunnel with a fixed explanation and makes zero Cloudflare writes.
	before := f.cf.Snapshot()
	plan := f.plan(func(r *Request) { r.Tunnel = true })
	if plan.Tunnel == nil {
		t.Fatal("destroy preview returned nil TunnelPlan")
	}
	if plan.Tunnel.Delete {
		t.Fatalf("destroy preview proposed deleting tunnel under restricted managed credential: %+v", plan.Tunnel)
	}
	if len(plan.Tunnel.Reasons) == 0 || !strings.Contains(strings.Join(plan.Tunnel.Reasons, " "), "other zones") {
		t.Fatalf("destroy preview reasons = %v, want restricted-zone explanation", plan.Tunnel.Reasons)
	}
	if after := f.cf.Snapshot(); after.ConfigPuts != before.ConfigPuts || after.RecordWrites != before.RecordWrites {
		t.Fatalf("destroy preview wrote to Cloudflare")
	}

	// 2. Execution removes apps, routes and connector, but retains the existing tunnel and kept_tunnel record.
	op := f.destroy("destroy-restricted-1", func(r *Request) { r.Tunnel = true })
	if op.State != "succeeded" {
		t.Fatalf("destroy execution = %s %q", op.State, op.Err)
	}
	if f.tunnel() == nil {
		t.Fatal("destroy deleted tunnel under restricted managed credential")
	}
	if kept, err := f.store.KeptTunnel(ctx); err != nil || kept.TunnelID != f.tunnelID {
		t.Fatalf("KeptTunnel after restricted destroy = %+v %v, want %s", kept, err, f.tunnelID)
	}
	events, err := f.store.EventsAfter(ctx, op.ID, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	rawEvents, _ := json.Marshal(events)
	if !strings.Contains(string(rawEvents), "other zones") {
		t.Fatalf("destroy events missing restricted-zone kept-tunnel explanation: %s", rawEvents)
	}

	// 3. Once the operator deletes the tunnel in Cloudflare (soft-delete sets deleted_at), preview and destroy --tunnel clear kept_tunnel.
	f.cf.DeleteTunnel(f.tunnelID)
	planAfterDelete := f.plan(func(r *Request) { r.Tunnel = true })
	if planAfterDelete.Tunnel == nil || !slices.Equal(planAfterDelete.Tunnel.Reasons, []string{"the tunnel no longer exists"}) {
		t.Fatalf("preview after external tunnel delete = %+v, want 'the tunnel no longer exists'", planAfterDelete.Tunnel)
	}
	op2 := f.destroy("destroy-restricted-clear-deleted", func(r *Request) { r.Tunnel = true })
	if op2.State != "succeeded" {
		t.Fatalf("second destroy after external delete = %s %q", op2.State, op2.Err)
	}
	if _, err := f.store.KeptTunnel(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("KeptTunnel after external delete = %v, want sql.ErrNoRows", err)
	}

	// 4. An observed HTTP 404 on GetTunnel also reports absence in preview and clears kept_tunnel on execution.
	f404 := newDestroyFixture(t, false)
	installManagedCloudflare(t, f404.store, ingressSecret, ingressAccount, []string{f404.zone}, ingressToken)
	if op := f404.destroy("destroy-restricted-keep-404", func(r *Request) { r.Tunnel = true }); op.State != "succeeded" {
		t.Fatalf("first destroy = %s %q", op.State, op.Err)
	}
	notFoundSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/cfd_tunnel/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1003,"message":"tunnel not found"}]}`))
			return
		}
		f404.cf.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(notFoundSrv.Close)
	f404.ctrl.CloudflareURL = notFoundSrv.URL + "/client/v4"
	plan404 := f404.plan(func(r *Request) { r.Tunnel = true })
	if plan404.Tunnel == nil || !slices.Equal(plan404.Tunnel.Reasons, []string{"the tunnel no longer exists"}) {
		t.Fatalf("preview on 404 = %+v, want 'the tunnel no longer exists'", plan404.Tunnel)
	}
	if op := f404.destroy("destroy-restricted-clear-404", func(r *Request) { r.Tunnel = true }); op.State != "succeeded" {
		t.Fatalf("second destroy on 404 = %s %q", op.State, op.Err)
	}
	if _, err := f404.store.KeptTunnel(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("KeptTunnel after observed 404 = %v, want sql.ErrNoRows", err)
	}
}
