package cloudflare_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/cloudflare"
)

// Serve raw provider objects so the production wire types cannot erase fixture fields.
func foreignAccessInventory(t *testing.T, kind string, items []string) *cloudflare.Client {
	t.Helper()
	return accessServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/accounts/acct/access/"+kind {
			fmt.Fprintf(w, `{"success":true,"result":[%s],"result_info":{"page":1,"per_page":100,"count":%d,"total_count":%d,"total_pages":1}}`, strings.Join(items, ","), len(items), len(items))
			return
		}
		for _, raw := range items {
			var item struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal([]byte(raw), &item); err != nil {
				t.Error(err)
				return
			}
			if r.URL.Path == "/accounts/acct/access/"+kind+"/"+item.ID {
				fmt.Fprintf(w, `{"success":true,"result":%s}`, raw)
				return
			}
		}
		http.NotFound(w, r)
	})
}

func foreignAccessObjects(raw string, n int) []string {
	items := make([]string, n)
	for i := range items {
		id := fmt.Sprintf("%08x-0000-4000-8000-%012x", i+1, i+1)
		items[i] = strings.Replace(raw, `"id":"`+accessID+`"`, `"id":"`+id+`"`, 1)
	}
	return items
}

func TestAccessMixedPolicyInventory(t *testing.T) {
	items := foreignAccessObjects(policyJSON, 7)
	include := `[{"email":{"email":"a@example.com"}}]`
	items[1] = strings.Replace(items[1], include, `[{"everyone":{}}]`, 1)
	items[2] = strings.Replace(items[2], include, `[{"ip":{"ip":"192.0.2.0/24"}}]`, 1)
	items[3] = strings.TrimSuffix(items[3], "}") + `,"mfa_config":{"session_duration":"24h"}}`
	items[4] = strings.TrimSuffix(items[4], "}") + `,"approval_groups":[{"approvals_needed":1,"email_addresses":["admin@example.com"]}]}`
	items[5] = strings.TrimSuffix(items[5], "}") + `,"isolation_required":true}`
	items[6] = strings.Replace(items[6], include, `[{"email":{"email":"a@example.com","extra":true}}]`, 1)
	c := foreignAccessInventory(t, "policies", items)
	policies, err := c.AccessPolicies(context.Background(), "acct")
	if err != nil {
		t.Fatalf("mixed policy inventory: %v", err)
	}
	if len(policies) != len(items) {
		t.Fatalf("lost foreign policies: %d", len(policies))
	}
	reasons := []string{"", "selector everyone", "selector ip", "mfa_config", "approval_groups", "isolation_required", "selector email"}
	for i, p := range policies {
		if (i == 0 && len(p.Unsupported) != 0) || (i > 0 && !containsReason(p.Unsupported, reasons[i])) {
			t.Fatalf("policy %d unsupported = %v, want %q", i, p.Unsupported, reasons[i])
		}
		item, err := c.AccessPolicy(context.Background(), "acct", p.ID)
		if err != nil || !reflect.DeepEqual(p, item) {
			t.Fatalf("policy item differs from inventory: %+v, %v", item, err)
		}
	}
	for _, i := range []int{1, 2, 6} {
		if len(policies[i].Include) != 1 {
			t.Fatal("foreign selector was dropped")
		}
		raw, err := json.Marshal(policies[i].Include)
		if err != nil {
			t.Fatal(err)
		}
		var fixture struct {
			Include json.RawMessage `json:"include"`
		}
		if err := json.Unmarshal([]byte(items[i]), &fixture); err != nil {
			t.Fatal(err)
		}
		assertSameJSON(t, fixture.Include, raw)
	}
}

func containsReason(reasons []string, want string) bool {
	for _, reason := range reasons {
		if reason == want {
			return true
		}
	}
	return false
}

func TestAccessMixedAppInventory(t *testing.T) {
	items := foreignAccessObjects(appJSON, 9)
	items[1] = strings.Replace(items[1], `"self_hosted"`, `"saas"`, 1)
	items[1] = strings.TrimSuffix(items[1], "}") + `,"domain":"saas.example.com","self_hosted_domains":["alias.example.com"]}`
	items[2] = strings.Replace(items[2], `"uri":"a.example.com"`, `"uri":"a.example.com","overrides":[{"behavior":"public","path_pattern":"/health/*"}]`, 1)
	items[3] = strings.Replace(items[3], `"allow_authenticate_via_warp":false`, `"allow_authenticate_via_warp":true`, 1)
	items[4] = strings.Replace(items[4], `"precedence":1`, `"precedence":1,"reusable":false`, 1)
	items[5] = strings.Replace(items[5], `,"session_duration":"0s"`, "", 1)
	items[6] = strings.Replace(items[6], `,"policies":[{"id":"`+accessID+`","precedence":1}]`, "", 1)
	items[7] = strings.Replace(items[7], `"type":"public"`, `"type":"private"`, 1)
	items[8] = strings.Replace(items[8], `,"allow_authenticate_via_warp":false`, "", 1)
	c := foreignAccessInventory(t, "apps", items)
	apps, err := c.AccessApps(context.Background(), "acct")
	if err != nil {
		t.Fatalf("mixed app inventory: %v", err)
	}
	if len(apps) != len(items) {
		t.Fatalf("lost foreign apps: %d", len(apps))
	}
	reasons := []string{"", "type saas", "destination override", "warp authentication", "inline policy", "session duration", "policies", "destination type private", "warp authentication inherited"}
	for i, app := range apps {
		if (i == 0 && len(app.Unsupported) != 0) || (i > 0 && !containsReason(app.Unsupported, reasons[i])) {
			t.Fatalf("app %d unsupported = %v, want %q", i, app.Unsupported, reasons[i])
		}
		if len(app.Destinations) != 1 || app.Destinations[0].URI != "a.example.com" {
			t.Fatal("lost foreign hostname conflict")
		}
		item, err := c.AccessApp(context.Background(), "acct", app.ID)
		if err != nil || !reflect.DeepEqual(item, app) {
			t.Fatalf("app item differs from inventory: %+v, %v", item, err)
		}
	}
	if apps[1].Domain != "saas.example.com" || !reflect.DeepEqual(apps[1].SelfHostedDomains, []string{"alias.example.com"}) {
		t.Fatal("lost foreign self-hosted domains")
	}
	raw, err := json.Marshal(apps[2].Destinations)
	if err != nil {
		t.Fatal(err)
	}
	assertSameJSON(t, []byte(`[{"type":"public","uri":"a.example.com","overrides":[{"behavior":"public","path_pattern":"/health/*"}]}]`), raw)
}

func TestAccessAppWritesDisableWarp(t *testing.T) {
	var requests atomic.Int32
	c := accessServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Error(err)
			return
		}
		if string(body["allow_authenticate_via_warp"]) != "false" {
			t.Errorf("%s missing explicit false warp authentication: %s", r.Method, raw)
		}
		requests.Add(1)
		fmt.Fprintf(w, `{"success":true,"result":%s}`, appJSON)
	})
	var spec cloudflare.AccessAppSpec
	if err := json.Unmarshal([]byte(strings.Replace(appJSON, `"allow_authenticate_via_warp":false`, `"allow_authenticate_via_warp":true`, 1)), &spec); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateAccessApp(context.Background(), "acct", spec); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateAccessApp(context.Background(), "acct", accessID, spec); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatal("did not capture create and update")
	}
}

func TestAccessIDsAcceptProviderIdentifiers(t *testing.T) {
	for _, id := range []string{"699d98642c564d2e855e9661899b7252", accessID, "a-b-Z9", strings.Repeat("A", 64), "", strings.Repeat("-", 36), "../x", "a/b", strings.Repeat("a", 65)} {
		t.Run(id, func(t *testing.T) {
			want := id != "" && id != strings.Repeat("-", 36) && id != "../x" && id != "a/b" && len(id) <= 64
			c := accessServer(t, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"type":"onetimepin"}}`, id)
			})
			provider, err := c.CreateOneTimePIN(context.Background(), accessID)
			if want && (err != nil || provider.ID != id) {
				t.Fatalf("valid provider ID %q refused: %v", id, err)
			}
			if !want && err == nil {
				t.Fatalf("invalid provider ID %q accepted", id)
			}
			var calls atomic.Int32
			pathClient := accessServer(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				fmt.Fprintf(w, `{"success":true,"result":{"id":%q}}`, id)
			})
			err = pathClient.RevokeAccessTokens(context.Background(), accessID, id)
			if want && (err != nil || calls.Load() != 1) {
				t.Fatalf("valid path ID %q refused: %v", id, err)
			}
			if !want && (err == nil || calls.Load() != 0) {
				t.Fatalf("invalid path ID %q reached HTTP: calls %d, err %v", id, calls.Load(), err)
			}
		})
	}
	// The compact ID must also be accepted in a returned application's allowed_idps.
	raw := strings.Replace(appJSON, `"allowed_idps":["`+accessID+`"]`, `"allowed_idps":["699d98642c564d2e855e9661899b7252"]`, 1)
	c := accessServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"success":true,"result":%s}`, raw) })
	if _, err := c.AccessApp(context.Background(), accessID, accessID); err != nil {
		t.Fatalf("compact allowed_idps rejected: %v", err)
	}
}

// TestAccessRevocationAcceptsTheDocumentedAnswer checks that Cloudflare's answer to an accepted revocation, HTTP 202 with
// an empty result, is a success. Refusing it would leave a finished revocation recorded, and each later run would log the
// same users out again.
func TestAccessRevocationAcceptsTheDocumentedAnswer(t *testing.T) {
	c := accessServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"success":true,"errors":[],"messages":[],"result":{}}`)
	})
	if err := c.RevokeAccessTokens(context.Background(), accessID, accessID); err != nil {
		t.Fatalf("accepted revocation refused: %v", err)
	}
}

func TestAccessMalformedForeignObjectsStillFail(t *testing.T) {
	for _, kind := range []string{"apps", "policies"} {
		t.Run(kind, func(t *testing.T) {
			raw := policyJSON
			name := "family"
			if kind == "apps" {
				raw = appJSON
				name = "web"
			}
			for _, malformed := range []string{strings.Replace(raw, `"id":"`+accessID+`",`, "", 1), strings.Replace(raw, `"name":"`+name+`",`, "", 1), `[]`} {
				c := accessServer(t, func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprintf(w, `{"success":true,"result":%s}`, malformed)
				})
				if kind == "apps" {
					if _, err := c.AccessApp(context.Background(), "acct", accessID); err == nil {
						t.Fatalf("accepted malformed app %s", malformed)
					}
				} else {
					if _, err := c.AccessPolicy(context.Background(), "acct", accessID); err == nil {
						t.Fatalf("accepted malformed policy %s", malformed)
					}
				}
			}
		})
	}
}
