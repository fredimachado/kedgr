package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
)

func TestCloudflareCredentialClientStrictDecodingAndOlderAgent(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	exp := now.Add(30 * 24 * time.Hour)
	validPolicy := cloudflare.CredentialPolicy{
		AccountID: "acct-1",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"10000000000000000000000000000001"}},
			{Resource: "com.cloudflare.api.account.zone.zone-1", GroupIDs: []string{"10000000000000000000000000000002", "10000000000000000000000000000003"}},
		},
	}
	validStatus := api.CloudflareCredentialStatus{
		Project:     "demo",
		Environment: "lab",
		Mode:        "managed",
		SecretName:  "CF_TOKEN",
		Revision:    2,
		AttemptID:   "att-1",
		Current: &api.CloudflareTokenMetadata{
			ID:        "tok-1",
			Name:      "kedgr-demo-lab",
			AccountID: "acct-1",
			ClientID:  "client-1",
			ZoneIDs:   []string{"zone-1"},
			Policy:    validPolicy,
			ExpiresAt: &exp,
			CreatedAt: now,
		},
		Dependencies:    []string{"ingress"},
		RequiredZoneIDs: []string{"zone-1"},
		Checks: []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: "tok-1", State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-1", State: "ok"},
			{Kind: "zone", ResourceID: "zone-1", State: "ok"},
		},
	}
	validBody, err := json.Marshal(validStatus)
	if err != nil {
		t.Fatal(err)
	}

	var responseStatus int
	var responseBody []byte
	var gotQuery string
	var gotAuth string
	var redirectTo string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		if redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(responseStatus)
		_, _ = w.Write(responseBody)
	}))
	t.Cleanup(srv.Close)

	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	target := &Target{
		Base:    base,
		Prefix:  "/v1/projects/demo/environments/lab/",
		Token:   "bty.demo.lab.token",
		Project: "demo",
		Env:     "lab",
	}

	// Valid managed response with optional name query.
	responseStatus = http.StatusOK
	responseBody = validBody
	st, err := CloudflareCredential(context.Background(), srv.Client(), target, "CF_TOKEN")
	if err != nil {
		t.Fatalf("valid response failed: %v", err)
	}
	if gotQuery != "name=CF_TOKEN" || gotAuth != "Bearer "+target.Token {
		t.Fatalf("query=%q auth=%q", gotQuery, gotAuth)
	}
	if st.Mode != "managed" || st.Revision != 2 || st.Current == nil || st.Current.ID != "tok-1" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Rejects invalid client-side secret name before sending request.
	if _, err := CloudflareCredential(context.Background(), srv.Client(), target, "TUNNEL_TOKEN"); err == nil {
		t.Fatalf("expected error for reserved name TUNNEL_TOKEN")
	}

	// 404 from an older agent stops native provisioning cleanly.
	responseStatus = http.StatusNotFound
	responseBody = []byte(`{"code":"not_found","message":"not found"}`)
	_, err = CloudflareCredential(context.Background(), srv.Client(), target, "")
	if !errors.Is(err, ErrCloudflareCredentialUnsupported) {
		t.Fatalf("404 error = %v, want ErrCloudflareCredentialUnsupported", err)
	}

	// Redirect is refused without sending Authorization to the target.
	secondGotAuth := ""
	secondSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondGotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(secondSrv.Close)
	redirectTo = secondSrv.URL + "/stolen"
	_, err = CloudflareCredential(context.Background(), srv.Client(), target, "")
	if err == nil {
		t.Fatalf("expected redirect refusal")
	}
	if secondGotAuth != "" {
		t.Fatalf("redirect forwarded Authorization header: %q", secondGotAuth)
	}
	redirectTo = ""

	// Explicit failure states on a managed credential still decode cleanly so callers can recover.
	for _, tc := range []struct {
		name   string
		checks []cloudflare.CapabilityCheck
	}{
		{"missing secret", []cloudflare.CapabilityCheck{{Kind: "verify", ResourceID: "tok-1", State: "missing"}}},
		{"provider unavailable", []cloudflare.CapabilityCheck{{Kind: "verify", ResourceID: "tok-1", State: "unavailable"}}},
		{"verify refused", []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: "tok-1", State: "refused"},
			{Kind: "tunnel", ResourceID: "acct-1", State: "refused"},
			{Kind: "zone", ResourceID: "zone-1", State: "refused"},
		}},
	} {
		t.Run("failure_state/"+tc.name, func(t *testing.T) {
			stCopy := validStatus
			stCopy.Checks = tc.checks
			b, err := json.Marshal(stCopy)
			if err != nil {
				t.Fatal(err)
			}
			responseStatus = http.StatusOK
			responseBody = b
			got, err := CloudflareCredential(context.Background(), srv.Client(), target, "")
			if err != nil {
				t.Fatalf("explicit failure state %s refused: %v", tc.name, err)
			}
			if len(got.Checks) != len(tc.checks) || got.Checks[0].State != tc.checks[0].State {
				t.Fatalf("decoded checks = %+v, want %+v", got.Checks, tc.checks)
			}
		})
	}

	// Invalid response bodies are rejected with ErrInvalidResponse.
	responseStatus = http.StatusOK
	badBodies := []struct {
		name string
		body string
	}{
		{"wrong project echo", `{"project":"other","environment":"lab","mode":"missing","revision":0}`},
		{"wrong environment echo", `{"project":"demo","environment":"prod","mode":"missing","revision":0}`},
		{"unknown mode", `{"project":"demo","environment":"lab","mode":"weird","revision":0}`},
		{"managed without current", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1"}`},
		{"managed without attempt_id", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[{"kind":"verify","resource_id":"tok-1","state":"ok"},{"kind":"tunnel","resource_id":"acct-1","state":"ok"}]}`},
		{"managed with missing checks", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","action_required":"retire_previous","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"}}`},
		{"managed with null checks", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":null}`},
		{"managed with empty checks", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[]}`},
		{"pending without attempt_id", `{"project":"demo","environment":"lab","mode":"pending","secret_name":"CF_TOKEN","revision":1,"previous":{"id":"tok-old","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"}}`},
		{"managed verify ok for wrong token ID", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","current":{"id":"tok-new","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[{"kind":"verify","resource_id":"tok-old","state":"ok"},{"kind":"tunnel","resource_id":"acct-1","state":"ok"}]}`},
		{"managed tunnel ok for wrong account ID", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[{"kind":"verify","resource_id":"tok-1","state":"ok"},{"kind":"tunnel","resource_id":"acct-other","state":"ok"}]}`},
		{"managed zone ok for wrong zone ID", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","zone_ids":["zone-1"],"policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]},{"resource":"com.cloudflare.api.account.zone.zone-1","group_ids":["g2"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[{"kind":"verify","resource_id":"tok-1","state":"ok"},{"kind":"tunnel","resource_id":"acct-1","state":"ok"},{"kind":"zone","resource_id":"zone-other","state":"ok"}]}`},
		{"managed incomplete ok checks", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","zone_ids":["zone-1"],"policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]},{"resource":"com.cloudflare.api.account.zone.zone-1","group_ids":["g2"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[{"kind":"verify","resource_id":"tok-1","state":"ok"}]}`},
		{"manual with current", `{"project":"demo","environment":"lab","mode":"manual","secret_name":"CF_TOKEN","revision":0,"current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"}}`},
		{"pending without previous", `{"project":"demo","environment":"lab","mode":"pending","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1"}`},
		{"negative revision", `{"project":"demo","environment":"lab","mode":"missing","revision":-1}`},
		{"duplicate key", `{"project":"demo","project":"demo","environment":"lab","mode":"missing","revision":0}`},
		{"case variant key", `{"project":"demo","Project":"demo","environment":"lab","mode":"missing","revision":0}`},
		{"current and previous same ID", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":2,"attempt_id":"att-1","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"},"previous":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"}}`},
		{"zone_ids mismatch policy", `{"project":"demo","environment":"lab","mode":"managed","secret_name":"CF_TOKEN","revision":1,"attempt_id":"att-1","current":{"id":"tok-1","name":"n","account_id":"acct-1","client_id":"c1","zone_ids":["zone-9"],"policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g1"]}]},"created_at":"2026-12-18T12:00:00Z"}}`},
		{"invalid check state", `{"project":"demo","environment":"lab","mode":"missing","revision":0,"checks":[{"kind":"verify","state":"bogus"}]}`},
		{"invalid applied_account_id", `{"project":"demo","environment":"lab","mode":"manual","secret_name":"CF_TOKEN","applied_account_id":"bad/acct","revision":0}`},
		{"invalid kept_tunnel id", `{"project":"demo","environment":"lab","mode":"missing","revision":0,"kept_tunnel":{"id":"bad/id","name":"demo-tun"}}`},
		{"empty kept_tunnel name", `{"project":"demo","environment":"lab","mode":"missing","revision":0,"kept_tunnel":{"id":"tun-1","name":""}}`},
		{"control char kept_tunnel name", `{"project":"demo","environment":"lab","mode":"missing","revision":0,"kept_tunnel":{"id":"tun-1","name":"demo\ntun"}}`},
		{"unknown kept_tunnel field", `{"project":"demo","environment":"lab","mode":"missing","revision":0,"kept_tunnel":{"id":"tun-1","name":"demo-tun","extra":"x"}}`},
	}
	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			responseBody = []byte(tc.body)
			if _, err := CloudflareCredential(context.Background(), srv.Client(), target, ""); !errors.Is(err, ErrInvalidResponse) {
				t.Errorf("%s: err = %v, want ErrInvalidResponse", tc.name, err)
			}
		})
	}

	t.Run("manual status with applied_account_id decodes cleanly", func(t *testing.T) {
		responseStatus = http.StatusOK
		responseBody = []byte(`{"project":"demo","environment":"lab","mode":"manual","secret_name":"CF_TOKEN","applied_account_id":"acct-1","revision":0,"dependencies":["ingress"]}`)
		got, err := CloudflareCredential(context.Background(), srv.Client(), target, "CF_TOKEN")
		if err != nil {
			t.Fatalf("manual status with applied_account_id failed: %v", err)
		}
		if got.Mode != "manual" || got.SecretName != "CF_TOKEN" || got.AppliedAccountID != "acct-1" {
			t.Fatalf("unexpected decoded manual status: %+v", got)
		}
	})

	t.Run("kept_tunnel decodes cleanly when present or null", func(t *testing.T) {
		responseStatus = http.StatusOK
		responseBody = []byte(`{"project":"demo","environment":"lab","mode":"missing","revision":0,"kept_tunnel":{"id":"tun-kept-1","name":"demo-lab"}}`)
		got, err := CloudflareCredential(context.Background(), srv.Client(), target, "")
		if err != nil {
			t.Fatalf("status with kept_tunnel failed: %v", err)
		}
		if got.KeptTunnel == nil || got.KeptTunnel.ID != "tun-kept-1" || got.KeptTunnel.Name != "demo-lab" {
			t.Fatalf("unexpected kept_tunnel: %+v", got.KeptTunnel)
		}

		responseBody = []byte(`{"project":"demo","environment":"lab","mode":"missing","revision":0,"kept_tunnel":null}`)
		gotNull, err := CloudflareCredential(context.Background(), srv.Client(), target, "")
		if err != nil {
			t.Fatalf("status with null kept_tunnel failed: %v", err)
		}
		if gotNull.KeptTunnel != nil {
			t.Fatalf("expected nil kept_tunnel, got %+v", gotNull.KeptTunnel)
		}
	})
}

func TestCloudflareCredentialDecodesAccessProjectionAndChecks(t *testing.T) {
	raw := `{"project":"shop","environment":"prod","mode":"managed","secret_name":"CF_TOKEN","revision":2,"attempt_id":"att-2","access_outstanding":true,"dependencies":["access","ingress"],"current":{"id":"tok-1","name":"kedgr-shop-prod","account_id":"acct-1","client_id":"client-1","access_permissions":true,"policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g-tunnel","g-apps","g-orgs"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[{"kind":"verify","resource_id":"tok-1","state":"ok"},{"kind":"tunnel","resource_id":"acct-1","state":"ok"},{"kind":"access_organizations","resource_id":"acct-1","state":"ok"},{"kind":"access_apps","resource_id":"acct-1","state":"ok"}]}`
	st, err := parseCloudflareCredentialStatus([]byte(raw), "shop", "prod")
	if err != nil {
		t.Fatalf("parseCloudflareCredentialStatus: %v", err)
	}
	if !st.AccessOutstanding || st.Current == nil || !st.Current.AccessPermissions {
		t.Fatalf("expected AccessOutstanding and AccessPermissions true, got %+v", st)
	}
	// Unknown access_required wire member is rejected by strict parsing.
	withReq := `{"project":"shop","environment":"prod","mode":"manual","revision":1,"access_required":true}`
	if _, err := parseCloudflareCredentialStatus([]byte(withReq), "shop", "prod"); err == nil {
		t.Fatal("expected unknown access_required wire member to be rejected")
	}
	missingAccessChecks := `{"project":"shop","environment":"prod","mode":"managed","secret_name":"CF_TOKEN","revision":2,"attempt_id":"att-2","current":{"id":"tok-1","name":"kedgr-shop-prod","account_id":"acct-1","client_id":"client-1","access_permissions":true,"policy":{"account_id":"acct-1","policies":[{"resource":"com.cloudflare.api.account.acct-1","group_ids":["g-tunnel","g-apps","g-orgs"]}]},"created_at":"2026-12-18T12:00:00Z"},"checks":[{"kind":"verify","resource_id":"tok-1","state":"ok"},{"kind":"tunnel","resource_id":"acct-1","state":"ok"}]}`
	if _, err := parseCloudflareCredentialStatus([]byte(missingAccessChecks), "shop", "prod"); err == nil {
		t.Fatal("expected missing Access checks on Access-capable token to be rejected")
	}
}
