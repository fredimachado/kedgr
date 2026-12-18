package cloudflare

import (
	"slices"
	"testing"
)

func TestCredentialPolicyZonesValidatesResources(t *testing.T) {
	accountOnly := CredentialPolicy{
		AccountID: "acct-1",
		Policies: []Policy{
			{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"grp-tunnel"}},
		},
	}
	zones, err := accountOnly.Zones()
	if err != nil || len(zones) != 0 {
		t.Fatalf("account-only Zones() = %v, %v; want empty, nil", zones, err)
	}

	multiZone := CredentialPolicy{
		AccountID: "acct-1",
		Policies: []Policy{
			{Resource: "com.cloudflare.api.account.zone.zone-b", GroupIDs: []string{"grp-dns"}},
			{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"grp-tunnel"}},
			{Resource: "com.cloudflare.api.account.zone.zone-a", GroupIDs: []string{"grp-dns"}},
			{Resource: "com.cloudflare.api.account.zone.zone-b", GroupIDs: []string{"grp-read"}},
		},
	}
	zones, err = multiZone.Zones()
	if err != nil || !slices.Equal(zones, []string{"zone-a", "zone-b"}) {
		t.Fatalf("multi-zone Zones() = %v, %v; want [zone-a zone-b], nil", zones, err)
	}

	invalid := []struct {
		name   string
		policy CredentialPolicy
	}{
		{
			name: "empty account ID",
			policy: CredentialPolicy{
				AccountID: "",
				Policies:  []Policy{{Resource: "com.cloudflare.api.account.", GroupIDs: []string{"g"}}},
			},
		},
		{
			name: "wildcard account ID",
			policy: CredentialPolicy{
				AccountID: "*",
				Policies:  []Policy{{Resource: "com.cloudflare.api.account.*", GroupIDs: []string{"g"}}},
			},
		},
		{
			name: "empty policies",
			policy: CredentialPolicy{
				AccountID: "acct-1",
			},
		},
		{
			name: "missing account resource",
			policy: CredentialPolicy{
				AccountID: "acct-1",
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account.zone.zone-1", GroupIDs: []string{"g"}},
				},
			},
		},
		{
			name: "wrong account resource",
			policy: CredentialPolicy{
				AccountID: "acct-1",
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account.acct-other", GroupIDs: []string{"g"}},
					{Resource: "com.cloudflare.api.account.zone.zone-1", GroupIDs: []string{"g"}},
				},
			},
		},
		{
			name: "wildcard zone resource alongside valid zone",
			policy: CredentialPolicy{
				AccountID: "acct-1",
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"g"}},
					{Resource: "com.cloudflare.api.account.zone.zone-1", GroupIDs: []string{"g"}},
					{Resource: "com.cloudflare.api.account.zone.*", GroupIDs: []string{"g"}},
				},
			},
		},
		{
			name: "unknown resource prefix",
			policy: CredentialPolicy{
				AccountID: "acct-1",
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"g"}},
					{Resource: "com.cloudflare.api.user.user-1", GroupIDs: []string{"g"}},
				},
			},
		},
		{
			name: "policy entry with empty permission groups",
			policy: CredentialPolicy{
				AccountID: "acct-1",
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: nil},
				},
			},
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.policy.Zones(); err == nil {
				t.Fatalf("Zones() succeeded with %v, want error", got)
			}
		})
	}
}
