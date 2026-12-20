package deploy

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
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
	installManagedCloudflareWithAccess(t, s, secretName, accountID, zoneIDs, value, false)
}

func installManagedCloudflareWithAccess(t *testing.T, s *state.Store, secretName, accountID string, zoneIDs []string, value string, access bool) {
	t.Helper()
	acctGroups := []string{cftest.TunnelWriteGroupID}
	if access {
		acctGroups = append(acctGroups, cftest.AccessAccountWriteGroupID, cftest.AccessOrganizationsWriteGroupID)
	}
	policies := []cloudflare.Policy{
		{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: acctGroups},
	}
	for _, z := range zoneIDs {
		policies = append(policies, cloudflare.Policy{
			Resource: "com.cloudflare.api.account.zone." + z,
			GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID},
		})
	}
	policy := cloudflare.CredentialPolicy{AccountID: accountID, Policies: policies}
	tok := state.CloudflareToken{
		ID:                "tok-managed-deploy-1",
		Name:              "kedgr-demo-test-1",
		AccountID:         accountID,
		ClientID:          "client-test-1",
		CreatedByKedgr:    true,
		ZoneIDs:           slices.Clone(zoneIDs),
		AccessPermissions: access,
		Policy:            policy,
		PolicyHash:        policy.Hash(),
		CreatedAt:         time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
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

	target := fmt.Sprintf("%s-%.8s-kept-by-kedgr", ingressTunnel, f.tunnelID)
	before := f.cf.Snapshot()
	preview := func(r *Request) { r.Tunnel = true; r.RequestID = "restricted-preview" }
	plan := f.plan(preview)
	wantReasons := []string{
		"managed Cloudflare credential is restricted to configured zones and cannot verify whether records in other zones point at the tunnel; delete the tunnel in Cloudflare and run kedgr destroy --tunnel again",
		"will rename the kept tunnel to " + target,
	}
	if plan.Tunnel == nil || plan.Tunnel.Delete || plan.Tunnel.Name != ingressTunnel || plan.Tunnel.ID != f.tunnelID || !slices.Equal(plan.Tunnel.Reasons, wantReasons) {
		t.Fatalf("restricted preview: %+v, want reasons %v", plan.Tunnel, wantReasons)
	}
	if again := f.plan(preview); !reflect.DeepEqual(again.Tunnel, plan.Tunnel) {
		t.Fatalf("preview changed: %+v -> %+v", plan.Tunnel, again.Tunnel)
	}
	if after := f.cf.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("preview wrote to Cloudflare: before %+v after %+v", before, after)
	}
	if _, err := f.store.OperationForRequest(ctx, "restricted-preview"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("preview operation: %v", err)
	}
	if _, err := f.store.KeptTunnel(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("preview wrote kept state: %v", err)
	}

	op := f.destroy("destroy-restricted-1", func(r *Request) { r.Tunnel = true })
	if op.State != "succeeded" {
		t.Fatalf("destroy execution = %s %q", op.State, op.Err)
	}
	live, err := f.api.GetTunnel(ctx, ingressAccount, f.tunnelID)
	if err != nil || live.ID != f.tunnelID || live.Name != target || live.DeletedAt != nil {
		t.Fatalf("kept live tunnel: %+v %v", live, err)
	}
	if kept, err := f.store.KeptTunnel(ctx); err != nil || kept.TunnelID != f.tunnelID || kept.TunnelName != target || kept.APITokenSecret != ingressSecret || kept.AccountID != ingressAccount {
		t.Fatalf("KeptTunnel after restricted destroy = %+v %v", kept, err)
	}
	renames := 0
	for _, w := range f.cf.Snapshot().Writes[len(before.Writes):] {
		if w.Kind == "tunnel_rename" {
			renames++
			if w.Target != f.tunnelID || w.Method != http.MethodPatch || w.Path != "/accounts/"+ingressAccount+"/cfd_tunnel/"+f.tunnelID {
				t.Fatalf("rename target: %+v", w)
			}
		}
	}
	if renames != 1 {
		t.Fatalf("rename writes = %d, want 1", renames)
	}
	if got := steps(t, f.store, op.ID); !slices.Contains(got, "renamed kept tunnel "+ingressTunnel+" to "+target) || !slices.Contains(got, "kept tunnel "+target+": "+wantReasons[0]) {
		t.Fatalf("destroy steps: %v", got)
	}
	after := f.cf.Snapshot()
	if repeat := f.plan(func(r *Request) { r.Tunnel = true }); repeat.Tunnel == nil || repeat.Tunnel.Name != target || !slices.Equal(repeat.Tunnel.Reasons, wantReasons[:1]) {
		t.Fatalf("repeat preview: %+v", repeat.Tunnel)
	}
	repeat := f.destroy("destroy-restricted-repeat", func(r *Request) { r.Tunnel = true })
	if repeat.State != "succeeded" {
		t.Fatalf("repeat destroy: %+v", repeat)
	}
	if got := f.cf.Snapshot(); !reflect.DeepEqual(after, got) {
		t.Fatalf("repeat wrote to Cloudflare: before %+v after %+v", after, got)
	}
	if got := steps(t, f.store, repeat.ID); slices.Contains(got, "renamed kept tunnel "+target+" to "+target) {
		t.Fatalf("repeat rename step: %v", got)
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

func TestCloudflareManagedTokenCannotPublishWithoutProtection(t *testing.T) {
	ctx := t.Context()
	prefix := "/accounts/" + ingressAccount + "/access/"
	familyA := accessDecl(`{"family":{"emails":["a@example.com"]}}`, "")
	familyAB := accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]}}`, "")

	t.Run("managed token lacking Access permissions refuses apply, preview, and deploy before barrier without stale release", func(t *testing.T) {
		f := newIngressFixture(t)
		installManagedCloudflareWithAccess(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken, false)

		publicM := protectedManifest(t, "", imageApp("api", "", "pub.example.com"))
		seedDeployed(t, f.store, "api", apiBinding())
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-pub-first", Kind: "ingress", Manifest: publicM}}); op.State != "succeeded" {
			t.Fatalf("initial public ingress apply = %s %q", op.State, op.Err)
		}

		// Seed prior sticky protection, settings and applied release before attempting a refused pre-barrier deploy.
		seedDigest := "ghcr.io/acme/api@sha256:" + strings.Repeat("a", 64)
		seedRaw, _ := json.Marshal(publicM)
		seedSettings, err := state.NewSettings(publicM, "seed-sticky-sha", false)
		if err != nil {
			t.Fatal(err)
		}
		opSeed, _, err := f.store.Admit(ctx, state.Admission{
			RequestID: "seed-sticky-access", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Finish(ctx, opSeed.ID, state.Outcome{
			State:        "succeeded",
			Protected:    true,
			SchemaBefore: "001",
			SchemaAfter:  "002",
			Release: &state.Release{
				App:      "api",
				Digest:   seedDigest,
				Tag:      "v1",
				Commit:   "seed-sticky-sha",
				Modified: true,
				Manifest: seedRaw,
				Bindings: []state.Binding{apiBinding()},
			},
			Settings: seedSettings,
		}); err != nil {
			t.Fatal(err)
		}

		protM := protectedManifest(t, familyA, imageApp("api", "family", "priv.example.com"))
		protM.Protected = true
		apiApp := protM.Apps["api"]
		apiApp.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
		protM.Apps["api"] = apiApp
		beforeSnap := f.cf.Snapshot()

		// 1. Preview refuses with managed Access update guidance.
		_, planErr := f.ctrl.Plan(ctx, Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{Kind: "ingress", Manifest: protM, DryRun: true}})
		if planErr == nil || !strings.Contains(planErr.Error(), "kedgr cloudflare connect") || !PublicMessage(planErr.Error()) {
			t.Fatalf("ingress preview = %v, want public refusal naming kedgr cloudflare connect", planErr)
		}
		// 2. Ingress apply refuses without writing any unprotected route or DNS record.
		opApply := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply-prot-no-access", Kind: "ingress", Manifest: protM}})
		if opApply.State != "failed" || !strings.Contains(opApply.Err, "kedgr cloudflare connect") || !PublicMessage(opApply.Err) {
			t.Fatalf("ingress apply = %s %q, want failed with managed Access refusal", opApply.State, opApply.Err)
		}
		// 3. Deploy refuses cleanly before pre-hooks and barrier, recording no release from the refused operation.
		opDep := f.run(Request{DeployRequest: api.DeployRequest{
			RequestID: "deploy-prot-no-access",
			Kind:      "deploy",
			App:       "api",
			Version:   "ghcr.io/acme/api@sha256:" + strings.Repeat("b", 64),
			Commit:    "unapplied-sha",
			Manifest:  protM,
		}})
		if opDep.State != "failed" || !strings.Contains(opDep.Err, "kedgr cloudflare connect") || !PublicMessage(opDep.Err) {
			t.Fatalf("deploy = %s %q, want failed with managed Access refusal", opDep.State, opDep.Err)
		}
		storedOp, err := f.store.Operation(ctx, opDep.ID)
		if err != nil || storedOp.State != "failed" || storedOp.Err != opDep.Err || storedOp.SchemaBefore != "" || storedOp.SchemaAfter != "" {
			t.Fatalf("persisted refused deploy = %+v err=%v", storedOp, err)
		}
		if _, err := f.store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("lock after refused deploy = %v, want sql.ErrNoRows", err)
		}
		if prot, err := f.store.Protected(ctx); err != nil || !prot {
			t.Fatalf("Protected = %v (%v), want true", prot, err)
		}
		gotSettings, stored, err := f.store.Settings(ctx)
		if err != nil || !stored || gotSettings.OperationID != opSeed.ID || gotSettings.Commit != "seed-sticky-sha" {
			t.Fatalf("Settings mutated by pre-barrier refusal: %+v stored=%v err=%v", gotSettings, stored, err)
		}
		rel, err := f.store.Applied(ctx, "api")
		if err != nil || rel.Digest != seedDigest || rel.Tag != "v1" || rel.Commit != "seed-sticky-sha" || !rel.Modified {
			t.Fatalf("Applied release mutated or stale: %+v err=%v", rel, err)
		}
		history, err := f.store.History(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range history {
			if h.OperationID == opDep.ID || h.Commit == "unapplied-sha" {
				t.Fatalf("pre-barrier refused deploy left stale release in history: %+v", h)
			}
		}
		afterSnap := f.cf.Snapshot()
		if afterSnap.ConfigPuts != beforeSnap.ConfigPuts || afterSnap.RecordWrites != beforeSnap.RecordWrites || len(afterSnap.Apps) != 0 || len(afterSnap.Policies) != 0 {
			t.Fatalf("refused publication mutated Cloudflare: before=(puts=%d,rec=%d) after=(puts=%d,rec=%d,apps=%d,pols=%d)",
				beforeSnap.ConfigPuts, beforeSnap.RecordWrites, afterSnap.ConfigPuts, afterSnap.RecordWrites, len(afterSnap.Apps), len(afterSnap.Policies))
		}
	})

	t.Run("denied first Access writes after successful inventory never publish unprotected routes", func(t *testing.T) {
		writeCases := []struct {
			name    string
			prepare func(t *testing.T, f *ingressFixture)
			apply   func(t *testing.T) manifest.Manifest
			method  string
			path    string
			wantErr string
		}{
			{
				name: "POST identity_providers 403",
				apply: func(t *testing.T) manifest.Manifest {
					return protectedManifest(t, familyA, imageApp("api", "family", "api.example.com"))
				},
				method:  "POST",
				path:    "identity_providers",
				wantErr: string(errManagedAccessOrganizationsPermission),
			},
			{
				name: "POST policies 403",
				apply: func(t *testing.T) manifest.Manifest {
					return protectedManifest(t, familyA, imageApp("api", "family", "api.example.com"))
				},
				method:  "POST",
				path:    "policies",
				wantErr: string(errManagedAccessAppsPermission),
			},
			{
				name: "POST apps 403",
				apply: func(t *testing.T) manifest.Manifest {
					return protectedManifest(t, familyA, imageApp("api", "family", "api.example.com"))
				},
				method:  "POST",
				path:    "apps",
				wantErr: string(errManagedAccessAppsPermission),
			},
			{
				name: "PUT policies 403 on narrowing",
				prepare: func(t *testing.T, f *ingressFixture) {
					f.applyIngress("protect-ab", protectedManifest(t, familyAB, imageApp("api", "family", "api.example.com")))
				},
				apply: func(t *testing.T) manifest.Manifest {
					return protectedManifest(t, familyA, imageApp("api", "family", "api.example.com"))
				},
				method:  "PUT",
				path:    "policies/",
				wantErr: string(errManagedAccessAppsPermission),
			},
			{
				name: "POST revoke_tokens 403 on narrowing",
				prepare: func(t *testing.T, f *ingressFixture) {
					f.applyIngress("protect-ab-rev", protectedManifest(t, familyAB, imageApp("api", "family", "api.example.com")))
				},
				apply: func(t *testing.T) manifest.Manifest {
					return protectedManifest(t, familyA, imageApp("api", "family", "api.example.com"))
				},
				method:  "POST",
				path:    "apps/",
				wantErr: string(errManagedAccessAppsPermission),
			},
		}

		for _, tc := range writeCases {
			t.Run(tc.name, func(t *testing.T) {
				f := newIngressFixture(t)
				installManagedCloudflareWithAccess(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken, true)
				seedApps(t, f.store, "api")
				f.applyIngress("seed-pub", protectedManifest(t, familyA, imageApp("api", "", "pub.example.com")))
				if tc.prepare != nil {
					tc.prepare(t, f)
				}
				tid := f.tunnel().ID
				beforeCfg := string(f.cf.Config(tid))
				beforeRecs := f.cf.Records(f.zone)

				f.cf.FailRequests(tc.method, prefix+tc.path, http.StatusForbidden)
				op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "deny-" + tc.name, Kind: "ingress", Manifest: tc.apply(t)}})
				if op.State != "failed" || op.Err != tc.wantErr || !PublicMessage(op.Err) {
					t.Fatalf("apply = %s %q, want %q", op.State, op.Err, tc.wantErr)
				}
				if gotCfg := string(f.cf.Config(tid)); gotCfg != beforeCfg {
					t.Fatalf("denied Access write altered tunnel config:\ngot:  %s\nwant: %s", gotCfg, beforeCfg)
				}
				if gotRecs := f.cf.Records(f.zone); !slices.Equal(gotRecs, beforeRecs) {
					t.Fatalf("denied Access write altered DNS records: got=%+v want=%+v", gotRecs, beforeRecs)
				}
			})
		}
	})

	t.Run("denied first Access write after barrier with every sticky outcome field set", func(t *testing.T) {
		t.Run("image deploy", func(t *testing.T) {
			f := newIngressFixture(t)
			installManagedCloudflareWithAccess(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken, true)
			pubM := protectedManifest(t, familyA, imageApp("api", "", "pub.example.com"))
			f.applyIngress("apply-pub", pubM)
			if op := f.deploy("deploy-pub", "api", apiFirst, pubM); op.State != "succeeded" {
				t.Fatalf("public deploy = %s %q", op.State, op.Err)
			}
			if prot, err := f.store.Protected(ctx); err != nil || prot {
				t.Fatalf("Protected before post-barrier deploy = %v (%v), want false", prot, err)
			}
			tid := f.tunnel().ID
			beforeCfg := string(f.cf.Config(tid))
			beforeRecs := f.cf.Records(f.zone)

			// Populate every sticky outcome field allowed on a protected deploy on this failing
			// operation itself: Protected=true, SchemaBefore/SchemaAfter via migrations, Settings,
			// and Release with Digest, Commit, Manifest and Bindings.
			protM := protectedManifest(t, familyA, imageApp("api", "family", "priv.example.com"))
			protM.Protected = true
			app := protM.Apps["api"]
			app.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
			protM.Apps["api"] = app

			f.cf.FailRequests("POST", prefix+"policies", http.StatusForbidden)
			op := f.run(Request{DeployRequest: api.DeployRequest{
				RequestID: "deploy-prot-denied",
				App:       "api",
				Version:   apiSecond,
				Commit:    "post-barrier-sha",
				Manifest:  protM,
			}})
			if op.State != "failed" || op.Err != string(errManagedAccessAppsPermission) || !PublicMessage(op.Err) {
				t.Fatalf("protected deploy = %s %q, want %q", op.State, op.Err, errManagedAccessAppsPermission)
			}
			storedOp, err := f.store.Operation(ctx, op.ID)
			if err != nil || storedOp.State != "failed" || storedOp.Err != string(errManagedAccessAppsPermission) || storedOp.SchemaBefore != "v1" || storedOp.SchemaAfter != "v1" {
				t.Fatalf("persisted operation = %+v err=%v", storedOp, err)
			}
			if _, err := f.store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock after post-barrier refusal = %v, want sql.ErrNoRows", err)
			}
			if prot, err := f.store.Protected(ctx); err != nil || !prot {
				t.Fatalf("Protected after post-barrier refusal = %v (%v), want true", prot, err)
			}
			rel, err := f.store.Applied(ctx, "api")
			if err != nil || rel.OperationID != op.ID || rel.Digest != "ghcr.io/acme/api@"+apiSecond || rel.Commit != "post-barrier-sha" || rel.SchemaBefore != "v1" || rel.SchemaAfter != "v1" {
				t.Fatalf("Applied release = %+v err=%v", rel, err)
			}
			gotSettings, stored, err := f.store.Settings(ctx)
			if err != nil || !stored || gotSettings.OperationID != op.ID || gotSettings.Commit != "post-barrier-sha" {
				t.Fatalf("Settings = %+v stored=%v err=%v", gotSettings, stored, err)
			}
			if decoded, err := manifest.DecodeSettings(gotSettings.Manifest); err != nil || decoded.Ingress == nil || decoded.Ingress.Cloudflare.Access == nil {
				t.Fatalf("Settings lost Access block: err=%v", err)
			}
			if bindings, err := f.store.Bindings(ctx, "api"); err != nil || len(bindings) == 0 {
				t.Fatalf("Bindings = %+v err=%v, want non-empty", bindings, err)
			}
			if intents, err := f.store.AccessIntents(ctx, "api"); err != nil || len(intents) != 1 || intents[0].Hostname != "priv.example.com" || intents[0].Policy != "family" {
				t.Fatalf("AccessIntents = %+v err=%v", intents, err)
			}
			if gotCfg := string(f.cf.Config(tid)); gotCfg != beforeCfg {
				t.Fatalf("denied deploy leaked unprotected tunnel rule: %s", gotCfg)
			}
			if gotRecs := f.cf.Records(f.zone); !slices.Equal(gotRecs, beforeRecs) {
				t.Fatalf("denied deploy leaked DNS record: %+v", gotRecs)
			}
		})

		t.Run("Compose deploy", func(t *testing.T) {
			policy := "family"
			host := webHostname
			host.Access = &policy
			p := newComposePublish(t, false, host)
			installManagedCloudflareWithAccess(t, p.store, ingressSecret, ingressAccount, []string{p.zone}, ingressToken, true)
			p.m.Protected = true
			p.m.Ingress.Cloudflare.Access = &manifest.CloudflareAccess{
				Login:    []string{"onetimepin"},
				Policies: map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}},
			}
			p.m = p.m.Defaulted()
			p.seedIngress(true)
			tid := p.tunnel
			beforeCfg := string(p.cf.Config(tid))
			beforeRecs := p.cf.Records(p.zone)

			p.cf.FailRequests("POST", prefix+"policies", http.StatusForbidden)
			req := p.req("compose-prot-denied")
			req.Commit = "compose-post-barrier-sha"
			op := p.runOn(req)
			if op.State != "failed" || op.Err != string(errManagedAccessAppsPermission) || !PublicMessage(op.Err) {
				t.Fatalf("Compose deploy = %s %q, want %q", op.State, op.Err, errManagedAccessAppsPermission)
			}
			storedOp, err := p.store.Operation(ctx, op.ID)
			if err != nil || storedOp.State != "failed" || storedOp.Err != string(errManagedAccessAppsPermission) {
				t.Fatalf("persisted Compose operation = %+v err=%v", storedOp, err)
			}
			if _, err := p.store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock after Compose refusal = %v, want sql.ErrNoRows", err)
			}
			if prot, err := p.store.Protected(ctx); err != nil || !prot {
				t.Fatalf("Protected after Compose refusal = %v (%v), want true", prot, err)
			}
			rel, err := p.store.Applied(ctx, "db")
			if err != nil || rel.OperationID != op.ID || rel.Digest != digestOf(hostnameComposeFile) || rel.Commit != "compose-post-barrier-sha" {
				t.Fatalf("Applied Compose release = %+v err=%v", rel, err)
			}
			gotSettings, stored, err := p.store.Settings(ctx)
			if err != nil || !stored || gotSettings.OperationID != op.ID || gotSettings.Commit != "compose-post-barrier-sha" {
				t.Fatalf("Compose Settings = %+v stored=%v err=%v", gotSettings, stored, err)
			}
			if decoded, err := manifest.DecodeSettings(gotSettings.Manifest); err != nil || decoded.Ingress == nil || decoded.Ingress.Cloudflare.Access == nil {
				t.Fatalf("Compose Settings lost Access block: err=%v", err)
			}
			if intents, err := p.store.AccessIntents(ctx, "db"); err != nil || len(intents) != 1 || intents[0].Hostname != publishHost || intents[0].Policy != "family" {
				t.Fatalf("Compose AccessIntents = %+v err=%v", intents, err)
			}
			if gotCfg := string(p.cf.Config(tid)); gotCfg != beforeCfg {
				t.Fatalf("denied Compose deploy leaked unprotected tunnel rule: %s", gotCfg)
			}
			if gotRecs := p.cf.Records(p.zone); !slices.Equal(gotRecs, beforeRecs) {
				t.Fatalf("denied Compose deploy leaked DNS record: %+v", gotRecs)
			}
		})

		t.Run("first ingress apply", func(t *testing.T) {
			f := newIngressFixture(t)
			installManagedCloudflareWithAccess(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken, true)
			seedApps(t, f.store, "api")
			protM := protectedManifest(t, familyA, imageApp("api", "family", "priv.example.com"))
			protM.Protected = true

			f.cf.FailRequests("POST", prefix+"policies", http.StatusForbidden)
			op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "first-apply-denied", Kind: "ingress", Manifest: protM}})
			if op.State != "failed" || op.Err != string(errManagedAccessAppsPermission) || !PublicMessage(op.Err) {
				t.Fatalf("first ingress apply = %s %q, want %q", op.State, op.Err, errManagedAccessAppsPermission)
			}
			storedOp, err := f.store.Operation(ctx, op.ID)
			if err != nil || storedOp.State != "failed" || storedOp.Err != string(errManagedAccessAppsPermission) {
				t.Fatalf("persisted ingress operation = %+v err=%v", storedOp, err)
			}
			if _, err := f.store.Lock(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock after first ingress refusal = %v, want sql.ErrNoRows", err)
			}
			if prot, err := f.store.Protected(ctx); err != nil || !prot {
				t.Fatalf("Protected after first ingress refusal = %v (%v), want true", prot, err)
			}
			if rel, err := f.store.Applied(ctx, manifest.ConnectorAppName); err != nil || rel.OperationID != op.ID {
				t.Fatalf("connector release = %+v err=%v", rel, err)
			}
			if _, stored, err := f.store.Settings(ctx); err != nil || stored {
				t.Fatalf("connector release should not store environment settings: stored=%v err=%v", stored, err)
			}
			if intents, err := f.store.AccessIntents(ctx, ""); err != nil || len(intents) != 1 || intents[0].Hostname != "priv.example.com" || intents[0].Policy != "family" {
				t.Fatalf("first ingress AccessIntents = %+v err=%v", intents, err)
			}
			if snap := f.cf.Snapshot(); snap.ConfigPuts != 0 || snap.RecordWrites != 0 {
				t.Fatalf("denied first ingress apply published routes/DNS: puts=%d recs=%d", snap.ConfigPuts, snap.RecordWrites)
			}
		})
	})
}
