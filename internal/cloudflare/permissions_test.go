package cloudflare

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	testAccountID = "acct0000000000000000000000000001"
	testZoneA     = "zone0000000000000000000000000001"
	testZoneB     = "zone0000000000000000000000000002"

	testTunnelGroupID      = "c07321b023e944ff818fec44d8203567"
	testDNSGroupID         = "4755a26eedb94da69e1066d98aa820be"
	testZoneReadGroupID    = "c8fed203ed3043cba015a93ad1616f1f"
	testAccessAcctAppsID   = "11111111111111111111111111111111"
	testAccessZoneAppsID   = "22222222222222222222222222222222"
	testAccessIdentityID   = "33333333333333333333333333333333"
	testAPITokensWriteID   = "44444444444444444444444444444444"
	testAcctSettingsReadID = "55555555555555555555555555555555"
	testBillingWriteID     = "66666666666666666666666666666666"
	testRegistrarWriteID   = "77777777777777777777777777777777"
)

func testCatalog(accountAccessFirst bool) []PermissionGroup {
	acctAccess := PermissionGroup{
		ID:     testAccessAcctAppsID,
		Name:   "Access: Apps and Policies Write",
		Scopes: []string{"com.cloudflare.api.account"},
	}
	zoneAccess := PermissionGroup{
		ID:     testAccessZoneAppsID,
		Name:   "Access: Apps and Policies Write",
		Scopes: []string{"com.cloudflare.api.account.zone"},
	}
	groups := []PermissionGroup{
		{ID: testTunnelGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: testDNSGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
		{ID: testZoneReadGroupID, Name: "Zone Read", Scopes: []string{"com.cloudflare.api.account.zone"}},
		{ID: testAccessIdentityID, Name: "Access: Organizations, Identity Providers, and Groups Write", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: testAPITokensWriteID, Name: "Account API Tokens Write", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: testAcctSettingsReadID, Name: "Account Settings Read", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: testBillingWriteID, Name: "Billing Write", Scopes: []string{"com.cloudflare.api.account"}},
		{ID: testRegistrarWriteID, Name: "Registrar Domains Write", Scopes: []string{"com.cloudflare.api.account"}},
	}
	if accountAccessFirst {
		return append(groups, acctAccess, zoneAccess)
	}
	return append(groups, zoneAccess, acctAccess)
}

func TestPermissionGroupsRequireResourceScope(t *testing.T) {
	req := Requirements{DNS: true, Access: true, ZoneIDs: []string{testZoneA}}

	for _, tc := range []struct {
		name               string
		accountAccessFirst bool
	}{
		{name: "account_first", accountAccessFirst: true},
		{name: "zone_first", accountAccessFirst: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolvePolicy(testAccountID, req, testCatalog(tc.accountAccessFirst))
			if err != nil {
				t.Fatalf("ResolvePolicy(%s): %v", tc.name, err)
			}
			want := CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{
					{
						Resource: "com.cloudflare.api.account." + testAccountID,
						GroupIDs: []string{testAccessAcctAppsID, testAccessIdentityID, testTunnelGroupID},
					},
					{
						Resource: "com.cloudflare.api.account.zone." + testZoneA,
						GroupIDs: []string{testDNSGroupID, testZoneReadGroupID},
					},
				},
			}
			if !got.Equal(want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
			for _, pol := range got.Policies {
				if slices.Contains(pol.GroupIDs, testAccessZoneAppsID) {
					t.Fatalf("zone-scoped Access homonym %s leaked into policy %+v", testAccessZoneAppsID, pol)
				}
			}
		})
	}

	t.Run("zone_only_access_homonym_rejected", func(t *testing.T) {
		groups := []PermissionGroup{
			{ID: testTunnelGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
			{ID: testAccessZoneAppsID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
			{ID: testAccessIdentityID, Name: "Access: Organizations, Identity Providers, and Groups Write", Scopes: []string{"com.cloudflare.api.account"}},
		}
		if _, err := ResolvePolicy(testAccountID, Requirements{Access: true}, groups); err == nil {
			t.Fatal("expected error when only zone-scoped Access homonym is present")
		}
	})

	t.Run("homonym_with_missing_scopes_rejected", func(t *testing.T) {
		for _, missingScopes := range [][]string{nil, {}, {"", "   "}} {
			groups := append(testCatalog(true), PermissionGroup{
				ID:     "88888888888888888888888888888888",
				Name:   "Access: Apps and Policies Write",
				Scopes: missingScopes,
			})
			if _, err := ResolvePolicy(testAccountID, Requirements{Access: true}, groups); err == nil {
				t.Fatalf("expected error when homonym has missing scopes %#v", missingScopes)
			}
		}
	})

	t.Run("multiple_suitable_entries_rejected", func(t *testing.T) {
		groups := append(testCatalog(true), PermissionGroup{
			ID:     "99999999999999999999999999999999",
			Name:   "Access: Apps and Policies Write",
			Scopes: []string{"com.cloudflare.api.account"},
		})
		if _, err := ResolvePolicy(testAccountID, Requirements{Access: true}, groups); err == nil {
			t.Fatal("expected error when two account-scoped Access entries exist")
		}
	})

	t.Run("conflicting_group_ids_rejected", func(t *testing.T) {
		groups := []PermissionGroup{
			{ID: testTunnelGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
			{ID: testTunnelGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
			{ID: testZoneReadGroupID, Name: "Zone Read", Scopes: []string{"com.cloudflare.api.account.zone"}},
		}
		if _, err := ResolvePolicy(testAccountID, Requirements{DNS: true, ZoneIDs: []string{testZoneA}}, groups); err == nil {
			t.Fatal("expected error when two required permissions share one ID")
		}
	})

	t.Run("missing_required_group_rejected", func(t *testing.T) {
		groups := []PermissionGroup{
			{ID: testTunnelGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
			{ID: testDNSGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
			// Zone Read deliberately omitted.
		}
		_, err := ResolvePolicy(testAccountID, Requirements{DNS: true, ZoneIDs: []string{testZoneA}}, groups)
		if err == nil {
			t.Fatal("expected error when Zone Read is absent")
		}
		if !strings.Contains(err.Error(), "Zone Read") || !strings.Contains(err.Error(), "2 usable groups") {
			t.Fatalf("unexpected error %q, want Zone Read and 2 usable groups", err.Error())
		}
	})

	t.Run("exact_normalized_name_only", func(t *testing.T) {
		groups := []PermissionGroup{
			{ID: testTunnelGroupID, Name: "  cloudflare   tunnel write ", Scopes: []string{" com.cloudflare.api.account "}},
			{ID: testDNSGroupID, Name: "DNS Write Extra", Scopes: []string{"com.cloudflare.api.account.zone"}},
			{ID: testZoneReadGroupID, Name: "Zone Read", Scopes: []string{"com.cloudflare.api.account.zone"}},
		}
		if _, err := ResolvePolicy(testAccountID, Requirements{}, groups); err != nil {
			t.Fatalf("normalized name/scope should match: %v", err)
		}
		if _, err := ResolvePolicy(testAccountID, Requirements{DNS: true, ZoneIDs: []string{testZoneA}}, groups); err == nil {
			t.Fatal("expected non-exact name \"DNS Write Extra\" not to match \"DNS Write\"")
		}
	})

	t.Run("permissions_table_uses_account_access_scope", func(t *testing.T) {
		perms := Permissions(true, true)
		var sawAccess bool
		for _, p := range perms {
			if p.OAuthScope == "zone-access.write" {
				t.Fatal("Permissions must never return zone-access.write")
			}
			if p.Name == "Access: Apps and Policies Write" {
				sawAccess = true
				if p.ResourceScope != "com.cloudflare.api.account" || p.OAuthScope != "access.write" || p.TemplateKey != "access" || p.TemplateType != "edit" {
					t.Fatalf("unexpected Access permission entry: %+v", p)
				}
			}
		}
		if !sawAccess {
			t.Fatal("expected Access: Apps and Policies Write in Permissions(true, true)")
		}
	})
}

func TestCredentialPolicyExactResources(t *testing.T) {
	t.Run("two_zones_exact_resources_and_dedup", func(t *testing.T) {
		zones := []string{testZoneB, testZoneA, testZoneB}
		got, err := ResolvePolicy(testAccountID, Requirements{DNS: true, ZoneIDs: zones}, testCatalog(true))
		if err != nil {
			t.Fatalf("ResolvePolicy: %v", err)
		}
		// Input slice must not be mutated.
		if !slices.Equal(zones, []string{testZoneB, testZoneA, testZoneB}) {
			t.Fatalf("input ZoneIDs mutated: %v", zones)
		}
		want := CredentialPolicy{
			AccountID: testAccountID,
			Policies: []Policy{
				{
					Resource: "com.cloudflare.api.account." + testAccountID,
					GroupIDs: []string{testTunnelGroupID},
				},
				{
					Resource: "com.cloudflare.api.account.zone." + testZoneA,
					GroupIDs: []string{testDNSGroupID, testZoneReadGroupID},
				},
				{
					Resource: "com.cloudflare.api.account.zone." + testZoneB,
					GroupIDs: []string{testDNSGroupID, testZoneReadGroupID},
				},
			},
		}
		if got.AccountID != want.AccountID || len(got.Policies) != len(want.Policies) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		for i := range want.Policies {
			if got.Policies[i].Resource != want.Policies[i].Resource || !slices.Equal(got.Policies[i].GroupIDs, want.Policies[i].GroupIDs) {
				t.Fatalf("policy[%d] = %+v, want %+v", i, got.Policies[i], want.Policies[i])
			}
			if strings.Contains(got.Policies[i].Resource, "*") {
				t.Fatalf("wildcard resource not allowed: %q", got.Policies[i].Resource)
			}
		}
	})

	t.Run("dns_off_has_only_account_policy", func(t *testing.T) {
		// Even with only Tunnel in the catalog and zones supplied, DNS-off omits zone policies.
		tunnelOnly := []PermissionGroup{
			{ID: testTunnelGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
		}
		for _, zones := range [][]string{nil, {}, {testZoneA}} {
			got, err := ResolvePolicy(testAccountID, Requirements{DNS: false, ZoneIDs: zones}, tunnelOnly)
			if err != nil {
				t.Fatalf("ResolvePolicy(DNS:false, zones:%v): %v", zones, err)
			}
			if len(got.Policies) != 1 {
				t.Fatalf("DNS-off with zones=%v produced %d policies: %+v", zones, len(got.Policies), got.Policies)
			}
			if got.Policies[0].Resource != "com.cloudflare.api.account."+testAccountID || !slices.Equal(got.Policies[0].GroupIDs, []string{testTunnelGroupID}) {
				t.Fatalf("unexpected DNS-off policy: %+v", got.Policies[0])
			}
		}
	})

	t.Run("dns_on_without_zones_has_no_empty_or_all_zone_policy", func(t *testing.T) {
		got, err := ResolvePolicy(testAccountID, Requirements{DNS: true, ZoneIDs: nil}, testCatalog(true))
		if err != nil {
			t.Fatalf("ResolvePolicy(DNS:true, no zones): %v", err)
		}
		if len(got.Policies) != 1 {
			t.Fatalf("expected only account policy when no zones exist, got %+v", got.Policies)
		}
		if got.Policies[0].Resource != "com.cloudflare.api.account."+testAccountID {
			t.Fatalf("unexpected resource %q", got.Policies[0].Resource)
		}
	})

	t.Run("wildcard_and_invalid_ids_rejected", func(t *testing.T) {
		for _, badAcct := range []string{"", "*", "acct.*", "zone.123", "acct 1"} {
			if _, err := ResolvePolicy(badAcct, Requirements{}, testCatalog(true)); err == nil {
				t.Fatalf("expected invalid account ID %q to be rejected", badAcct)
			}
		}
		for _, badZone := range []string{"", "*", "zone.*", "a.b", "com.cloudflare.api.account.zone.*"} {
			if _, err := ResolvePolicy(testAccountID, Requirements{DNS: true, ZoneIDs: []string{badZone}}, testCatalog(true)); err == nil {
				t.Fatalf("expected invalid zone ID %q to be rejected", badZone)
			}
		}
	})

	t.Run("permissions_table_entries", func(t *testing.T) {
		wantFull := []Permission{
			{
				Name:          "Cloudflare Tunnel Write",
				ResourceScope: "com.cloudflare.api.account",
				OAuthScope:    "argotunnel.write",
				TemplateKey:   "c07321b023e944ff818fec44d8203567",
				TemplateType:  "edit",
			},
			{
				Name:          "DNS Write",
				ResourceScope: "com.cloudflare.api.account.zone",
				OAuthScope:    "dns.write",
				TemplateKey:   "dns",
				TemplateType:  "edit",
			},
			{
				Name:          "Zone Read",
				ResourceScope: "com.cloudflare.api.account.zone",
				OAuthScope:    "zone.read",
				TemplateKey:   "",
				TemplateType:  "",
			},
			{
				Name:          "Access: Apps and Policies Write",
				ResourceScope: "com.cloudflare.api.account",
				OAuthScope:    "access.write",
				TemplateKey:   "access",
				TemplateType:  "edit",
			},
			{
				Name:          "Access: Organizations, Identity Providers, and Groups Write",
				ResourceScope: "com.cloudflare.api.account",
				OAuthScope:    "access-acct.write",
				TemplateKey:   "access_acct",
				TemplateType:  "edit",
			},
		}
		if got := Permissions(true, true); !slices.Equal(got, wantFull) {
			t.Fatalf("Permissions(true, true) =\n%#v\nwant\n%#v", got, wantFull)
		}
		if got := Permissions(false, false); !slices.Equal(got, wantFull[:1]) {
			t.Fatalf("Permissions(false, false) = %#v, want %#v", got, wantFull[:1])
		}
		if got := Permissions(true, false); !slices.Equal(got, wantFull[:3]) {
			t.Fatalf("Permissions(true, false) = %#v, want %#v", got, wantFull[:3])
		}
		wantAccessNoDNS := []Permission{wantFull[0], wantFull[3], wantFull[4]}
		if got := Permissions(false, true); !slices.Equal(got, wantAccessNoDNS) {
			t.Fatalf("Permissions(false, true) = %#v, want %#v", got, wantAccessNoDNS)
		}
	})
}

func TestCredentialPolicyCanonicalEquality(t *testing.T) {
	base := CredentialPolicy{
		AccountID: testAccountID,
		Policies: []Policy{
			{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testTunnelGroupID, testAccessAcctAppsID}},
			{Resource: "com.cloudflare.api.account.zone." + testZoneA, GroupIDs: []string{testDNSGroupID, testZoneReadGroupID}},
		},
	}

	reordered := CredentialPolicy{
		AccountID: testAccountID,
		Policies: []Policy{
			{Resource: "com.cloudflare.api.account.zone." + testZoneA, GroupIDs: []string{testZoneReadGroupID, testDNSGroupID, testZoneReadGroupID}},
			{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testAccessAcctAppsID}},
			{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testTunnelGroupID}},
		},
	}

	if !base.Equal(reordered) || !reordered.Equal(base) {
		t.Fatalf("reordered/deduplicated policies should be equal:\nbase=%+v\nreordered=%+v", base, reordered)
	}
	if len(base.Hash()) != 64 {
		t.Fatalf("expected 64-hex SHA-256 hash, got %q", base.Hash())
	}
	if base.Hash() != reordered.Hash() {
		t.Fatalf("equivalent policies produced different hashes: %s vs %s", base.Hash(), reordered.Hash())
	}

	differences := []struct {
		name  string
		other CredentialPolicy
	}{
		{
			name: "added_right",
			other: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testTunnelGroupID, testAccessAcctAppsID, testAccessIdentityID}},
					{Resource: "com.cloudflare.api.account.zone." + testZoneA, GroupIDs: []string{testDNSGroupID, testZoneReadGroupID}},
				},
			},
		},
		{
			name: "missing_right",
			other: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testTunnelGroupID}},
					{Resource: "com.cloudflare.api.account.zone." + testZoneA, GroupIDs: []string{testDNSGroupID, testZoneReadGroupID}},
				},
			},
		},
		{
			name: "different_group_same_count",
			other: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testTunnelGroupID, testAccessIdentityID}},
					{Resource: "com.cloudflare.api.account.zone." + testZoneA, GroupIDs: []string{testDNSGroupID, testZoneReadGroupID}},
				},
			},
		},
		{
			name: "reassigned_group_across_resources",
			other: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testTunnelGroupID, testDNSGroupID}},
					{Resource: "com.cloudflare.api.account.zone." + testZoneA, GroupIDs: []string{testAccessAcctAppsID, testZoneReadGroupID}},
				},
			},
		},
		{
			name: "changed_account",
			other: CredentialPolicy{
				AccountID: "acct0000000000000000000000000002",
				Policies:  base.Policies,
			},
		},
		{
			name: "changed_zone",
			other: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{
					{Resource: "com.cloudflare.api.account." + testAccountID, GroupIDs: []string{testTunnelGroupID, testAccessAcctAppsID}},
					{Resource: "com.cloudflare.api.account.zone." + testZoneB, GroupIDs: []string{testDNSGroupID, testZoneReadGroupID}},
				},
			},
		},
	}

	for _, tc := range differences {
		t.Run(tc.name, func(t *testing.T) {
			if base.Equal(tc.other) || tc.other.Equal(base) {
				t.Fatalf("%s should not equal base", tc.name)
			}
			if base.Hash() == tc.other.Hash() {
				t.Fatalf("%s hash collided with base: %s", tc.name, base.Hash())
			}
		})
	}

	t.Run("normalize_wire_policies_reordered_matches", func(t *testing.T) {
		raw := []wirePolicy{
			{
				Effect:           "allow",
				Resources:        map[string]json.RawMessage{"com.cloudflare.api.account.zone." + testZoneA: json.RawMessage(`"*"`)},
				PermissionGroups: []wirePermissionGroup{{ID: testZoneReadGroupID}, {ID: testDNSGroupID}},
			},
			{
				Effect:           "allow",
				Resources:        map[string]json.RawMessage{"com.cloudflare.api.account." + testAccountID: json.RawMessage(`"*"`)},
				PermissionGroups: []wirePermissionGroup{{ID: testAccessAcctAppsID}, {ID: testTunnelGroupID}},
			},
		}
		for _, emptyCond := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`{}`)} {
			got, err := normalizeTokenPolicies(testAccountID, raw, emptyCond)
			if err != nil {
				t.Fatalf("normalizeTokenPolicies(cond=%s): %v", emptyCond, err)
			}
			if !got.Equal(base) || got.Hash() != base.Hash() {
				t.Fatalf("normalized wire policy %+v != base %+v", got, base)
			}
		}
	})

	t.Run("normalize_rejects_deny_conditions_and_broader_resources", func(t *testing.T) {
		allowAccount := wirePolicy{
			Effect:           "allow",
			Resources:        map[string]json.RawMessage{"com.cloudflare.api.account." + testAccountID: json.RawMessage(`"*"`)},
			PermissionGroups: []wirePermissionGroup{{ID: testTunnelGroupID}},
		}
		badCases := []struct {
			name      string
			policies  []wirePolicy
			tokenCond json.RawMessage
		}{
			{
				name: "deny_effect",
				policies: []wirePolicy{{
					Effect:           "deny",
					Resources:        map[string]json.RawMessage{"com.cloudflare.api.account." + testAccountID: json.RawMessage(`"*"`)},
					PermissionGroups: []wirePermissionGroup{{ID: testTunnelGroupID}},
				}},
			},
			{
				name: "extra_deny_policy",
				policies: []wirePolicy{
					allowAccount,
					{
						Effect:           "deny",
						Resources:        map[string]json.RawMessage{"com.cloudflare.api.account.zone." + testZoneA: json.RawMessage(`"*"`)},
						PermissionGroups: []wirePermissionGroup{{ID: testDNSGroupID}},
					},
				},
			},
			{
				name:      "token_condition",
				policies:  []wirePolicy{allowAccount},
				tokenCond: json.RawMessage(`{"request_ip":{"in":["192.0.2.0/24"]}}`),
			},
			{
				name: "policy_condition",
				policies: []wirePolicy{{
					Effect:           "allow",
					Resources:        map[string]json.RawMessage{"com.cloudflare.api.account." + testAccountID: json.RawMessage(`"*"`)},
					PermissionGroups: []wirePermissionGroup{{ID: testTunnelGroupID}},
					Condition:        json.RawMessage(`{"request_ip":{"in":["192.0.2.0/24"]}}`),
				}},
			},
			{
				name: "all_zones_wildcard",
				policies: []wirePolicy{{
					Effect:           "allow",
					Resources:        map[string]json.RawMessage{"com.cloudflare.api.account.zone.*": json.RawMessage(`"*"`)},
					PermissionGroups: []wirePermissionGroup{{ID: testDNSGroupID}},
				}},
			},
			{
				name: "all_accounts_wildcard",
				policies: []wirePolicy{{
					Effect:           "allow",
					Resources:        map[string]json.RawMessage{"com.cloudflare.api.account.*": json.RawMessage(`"*"`)},
					PermissionGroups: []wirePermissionGroup{{ID: testTunnelGroupID}},
				}},
			},
			{
				name: "wrong_account_resource",
				policies: []wirePolicy{{
					Effect:           "allow",
					Resources:        map[string]json.RawMessage{"com.cloudflare.api.account.acct0000000000000000000000000099": json.RawMessage(`"*"`)},
					PermissionGroups: []wirePermissionGroup{{ID: testTunnelGroupID}},
				}},
			},
			{
				name: "nested_resource_map",
				policies: []wirePolicy{{
					Effect:           "allow",
					Resources:        map[string]json.RawMessage{"com.cloudflare.api.account." + testAccountID: json.RawMessage(`{"com.cloudflare.api.account.zone.*":"*"}`)},
					PermissionGroups: []wirePermissionGroup{{ID: testTunnelGroupID}},
				}},
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := normalizeTokenPolicies(testAccountID, tc.policies, tc.tokenCond); err == nil {
					t.Fatalf("expected normalizeTokenPolicies to reject %s", tc.name)
				}
			})
		}
	})
}

func TestEnvironmentPolicyCannotManageTokens(t *testing.T) {
	forbiddenIDs := map[string]string{
		testAPITokensWriteID:   "Account API Tokens Write",
		testAcctSettingsReadID: "Account Settings Read",
		testBillingWriteID:     "Billing Write",
		testRegistrarWriteID:   "Registrar Domains Write",
		testAccessZoneAppsID:   "zone-scoped Access homonym",
	}
	forbiddenOAuth := map[string]bool{
		"account-api-tokens.write": true,
		"account-settings.read":    true,
		"offline_access":           true,
		"zone-access.write":        true,
	}

	combos := []struct {
		name        string
		req         Requirements
		allowedIDs  map[string]bool
		wantMinPols int
	}{
		{
			name:        "tunnel_only",
			req:         Requirements{DNS: false, Access: false},
			allowedIDs:  map[string]bool{testTunnelGroupID: true},
			wantMinPols: 1,
		},
		{
			name:        "tunnel_and_dns",
			req:         Requirements{DNS: true, Access: false, ZoneIDs: []string{testZoneA, testZoneB}},
			allowedIDs:  map[string]bool{testTunnelGroupID: true, testDNSGroupID: true, testZoneReadGroupID: true},
			wantMinPols: 3,
		},
		{
			name:        "tunnel_and_access",
			req:         Requirements{DNS: false, Access: true},
			allowedIDs:  map[string]bool{testTunnelGroupID: true, testAccessAcctAppsID: true, testAccessIdentityID: true},
			wantMinPols: 1,
		},
		{
			name:        "tunnel_dns_and_access",
			req:         Requirements{DNS: true, Access: true, ZoneIDs: []string{testZoneA}},
			allowedIDs:  map[string]bool{testTunnelGroupID: true, testDNSGroupID: true, testZoneReadGroupID: true, testAccessAcctAppsID: true, testAccessIdentityID: true},
			wantMinPols: 2,
		},
	}

	catalog := testCatalog(false)
	for _, tc := range combos {
		t.Run(tc.name, func(t *testing.T) {
			for _, perm := range Permissions(tc.req.DNS, tc.req.Access) {
				if forbiddenOAuth[perm.OAuthScope] {
					t.Fatalf("forbidden OAuth scope %q in Permissions(%t, %t)", perm.OAuthScope, tc.req.DNS, tc.req.Access)
				}
				if strings.EqualFold(perm.Name, "Account API Tokens Write") {
					t.Fatalf("token-management permission %q in Permissions(%t, %t)", perm.Name, tc.req.DNS, tc.req.Access)
				}
			}

			got, err := ResolvePolicy(testAccountID, tc.req, catalog)
			if err != nil {
				t.Fatalf("ResolvePolicy(%s): %v", tc.name, err)
			}
			if len(got.Policies) != tc.wantMinPols {
				t.Fatalf("got %d policies (%+v), want %d", len(got.Policies), got.Policies, tc.wantMinPols)
			}
			for _, pol := range got.Policies {
				for _, id := range pol.GroupIDs {
					if label, bad := forbiddenIDs[id]; bad {
						t.Fatalf("forbidden group %s (%s) appeared in child policy %+v", label, id, pol)
					}
					if !tc.allowedIDs[id] {
						t.Fatalf("unexpected group ID %s appeared in child policy %+v", id, pol)
					}
				}
			}
		})
	}

	t.Run("aliased_token_management_id_rejected", func(t *testing.T) {
		aliased := []PermissionGroup{
			{ID: testAPITokensWriteID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}},
			{ID: testAPITokensWriteID, Name: "Account API Tokens Write", Scopes: []string{"com.cloudflare.api.account"}},
		}
		if _, err := ResolvePolicy(testAccountID, Requirements{}, aliased); err == nil {
			t.Fatal("expected error when Account API Tokens Write shares an ID with a required permission")
		}
	})
}

func TestCredentialPolicyHasAccessPermissions(t *testing.T) {
	const (
		readAppsID = "88888888888888888888888888888888"
		readOrgsID = "99999999999999999999999999999999"
	)
	catalog := append(testCatalog(false),
		PermissionGroup{ID: readAppsID, Name: "Access: Apps and Policies Read", Scopes: []string{"com.cloudflare.api.account"}},
		PermissionGroup{ID: readOrgsID, Name: "Access: Organizations, Identity Providers, and Groups Read", Scopes: []string{"com.cloudflare.api.account"}},
	)
	acctRes := "com.cloudflare.api.account." + testAccountID

	valid, err := ResolvePolicy(testAccountID, Requirements{Access: true}, catalog)
	if err != nil {
		t.Fatalf("ResolvePolicy(Access=true): %v", err)
	}
	if !valid.HasAccessPermissions(catalog) {
		t.Fatalf("expected HasAccessPermissions=true for resolved Access policy %+v", valid)
	}

	cases := []struct {
		name   string
		policy CredentialPolicy
		groups []PermissionGroup
	}{
		{
			name: "three_account_groups_with_access_read_only",
			policy: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{{
					Resource: acctRes,
					GroupIDs: []string{testTunnelGroupID, readAppsID, readOrgsID},
				}},
			},
			groups: catalog,
		},
		{
			name: "three_account_groups_with_unrelated_permissions",
			policy: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{{
					Resource: acctRes,
					GroupIDs: []string{testTunnelGroupID, testBillingWriteID, testRegistrarWriteID},
				}},
			},
			groups: catalog,
		},
		{
			name: "three_account_groups_with_zone_homonym_id",
			policy: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{{
					Resource: acctRes,
					GroupIDs: []string{testTunnelGroupID, testAccessZoneAppsID, testAccessIdentityID},
				}},
			},
			groups: catalog,
		},
		{
			name: "only_one_access_write_group_plus_read",
			policy: CredentialPolicy{
				AccountID: testAccountID,
				Policies: []Policy{{
					Resource: acctRes,
					GroupIDs: []string{testTunnelGroupID, testAccessAcctAppsID, readOrgsID},
				}},
			},
			groups: catalog,
		},
		{
			name:   "missing_catalog",
			policy: valid,
			groups: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.policy.HasAccessPermissions(tc.groups) {
				t.Fatalf("HasAccessPermissions(%s) = true, want false", tc.name)
			}
		})
	}
}
