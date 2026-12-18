package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/strictjson"
)

func TestCloudflareAPIContracts(t *testing.T) {
	// Ordinary SecretPlan and SecretSetResult omit Cloudflare fields when nil.
	planBytes, err := json.Marshal(SecretPlan{Action: "secret set", Name: "DB_PASS", Exists: false})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(planBytes), "cloudflare") {
		t.Fatalf("ordinary SecretPlan should omit cloudflare: %s", planBytes)
	}
	resBytes, err := json.Marshal(SecretSetResult{OK: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resBytes), "cloudflare") {
		t.Fatalf("ordinary SecretSetResult should omit cloudflare: %s", resBytes)
	}

	// CloudflareSecretChange refuses caller-supplied ownership flags and previous records.
	for _, raw := range []string{
		`{"name":"CF_TOKEN","cloudflare":{"action":"install","expected_revision":0,"created_by_kedgr":true}}`,
		`{"name":"CF_TOKEN","cloudflare":{"action":"install","expected_revision":0,"previous":{"id":"tok-old"}}}`,
		`{"name":"CF_TOKEN","cloudflare":{"action":"install","expected_revision":0,"candidate":{"id":"tok-1","created_by_kedgr":true}}}`,
	} {
		var req SecretRequest
		if err := strictjson.Unmarshal([]byte(raw), &req); err == nil {
			t.Errorf("strictjson.Unmarshal accepted forbidden field in %s", raw)
		}
	}

	// ExpectedRevision distinguishes omitted (nil) from explicit 0.
	var omitted, zero SecretRequest
	if err := strictjson.Unmarshal([]byte(`{"name":"CF_TOKEN","cloudflare":{"action":"install"}}`), &omitted); err != nil {
		t.Fatal(err)
	}
	if omitted.Cloudflare == nil || omitted.Cloudflare.ExpectedRevision != nil {
		t.Fatalf("omitted expected_revision = %+v, want nil", omitted.Cloudflare)
	}
	if err := strictjson.Unmarshal([]byte(`{"name":"CF_TOKEN","cloudflare":{"action":"install","expected_revision":0}}`), &zero); err != nil {
		t.Fatal(err)
	}
	if zero.Cloudflare == nil || zero.Cloudflare.ExpectedRevision == nil || *zero.Cloudflare.ExpectedRevision != 0 {
		t.Fatalf("explicit 0 expected_revision = %+v, want pointer to 0", zero.Cloudflare)
	}

	// Round-trip status and receipt metadata.
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	exp := now.Add(30 * 24 * time.Hour)
	meta := &CloudflareTokenMetadata{
		ID:        "tok-1",
		Name:      "kedgr-demo-lab",
		AccountID: "acct-1",
		ClientID:  "client-1",
		ZoneIDs:   []string{"zone-1"},
		Policy: cloudflare.CredentialPolicy{
			AccountID: "acct-1",
			Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"grp-tunnel"}},
				{Resource: "com.cloudflare.api.account.zone.zone-1", GroupIDs: []string{"grp-dns", "grp-zone"}},
			},
		},
		ExpiresAt: &exp,
		CreatedAt: now,
	}
	status := CloudflareCredentialStatus{
		Project:         "demo",
		Environment:     "lab",
		Mode:            "managed",
		SecretName:      "CF_TOKEN",
		Revision:        2,
		AttemptID:       "att-1",
		Current:         meta,
		Dependencies:    []string{"ingress"},
		RequiredZoneIDs: []string{"zone-1"},
		Checks:          []cloudflare.CapabilityCheck{{Kind: "tunnel", ResourceID: "acct-1", State: "ok"}},
	}
	rawStatus, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	var decoded CloudflareCredentialStatus
	if err := strictjson.Unmarshal(rawStatus, &decoded); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if decoded.Project != "demo" || decoded.Environment != "lab" || decoded.Current == nil || decoded.Current.ID != "tok-1" {
		t.Fatalf("decoded status = %+v", decoded)
	}
}
