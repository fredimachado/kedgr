package cftest

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

const accessPath = "/accounts/acct/access/"

func accessRequest(t *testing.T, f *Fake, method, path, body string, status int) json.RawMessage {
	t.Helper()
	r := httptest.NewRequest(method, "/client/v4"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+testToken)
	w := httptest.NewRecorder()
	f.Handler().ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, w.Code, status, w.Body)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Result
}

func accessObject(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func createAccessFixtures(t *testing.T, f *Fake) (string, string) {
	t.Helper()
	idp := accessObject(t, accessRequest(t, f, "POST", accessPath+"identity_providers", `{"name":"OTP","type":"onetimepin","config":{}}`, 200))["id"].(string)
	policy := accessObject(t, accessRequest(t, f, "POST", accessPath+"policies", policyBody("family"), 200))
	if policy["reusable"] != true {
		t.Fatal("policy POST did not return reusable: true")
	}
	return idp, policy["id"].(string)
}

func policyBody(name string) string {
	return fmt.Sprintf(`{"name":%q,"decision":"allow","include":[{"email":{"email":"a@example.com"}},{"email_domain":{"domain":"example.org"}}]}`, name)
}

func appBody(host, idp, policy string) string {
	return fmt.Sprintf(`{"name":%q,"type":"self_hosted","destinations":[{"type":"public","uri":%q}],"allowed_idps":[%q],"auto_redirect_to_identity":true,"session_duration":"168h","policies":[{"id":%q,"precedence":1}]}`, host, host, idp, policy)
}

func TestAccessFakeRoundTripAndOrder(t *testing.T) {
	f := New(testToken, "acct")
	tunnel := f.AddTunnel("fixture", true)
	zone := f.AddZone("example.com")
	org := accessObject(t, accessRequest(t, f, "GET", accessPath+"organizations", "", 200))
	if org["auth_domain"] != "fixture.cloudflareaccess.com" || org["session_duration"] != "24h" {
		t.Fatalf("organization = %v", org)
	}
	idp, policy := createAccessFixtures(t, f)
	app := accessObject(t, accessRequest(t, f, "POST", accessPath+"apps", appBody("a.example.com", idp, policy), 200))
	id, aud := app["id"].(string), app["aud"].(string)
	if id == "" || aud == "" {
		t.Fatal("missing application identity")
	}
	read := accessObject(t, accessRequest(t, f, "GET", accessPath+"apps/"+id, "", 200))
	link := read["policies"].([]any)[0].(map[string]any)
	if link["id"] != policy || link["decision"] != "allow" || link["reusable"] != true || len(link["include"].([]any)) != 2 {
		t.Fatalf("expanded policy = %v", link)
	}
	cfg := fmt.Sprintf(`{"config":{"ingress":[{"hostname":"a.example.com","service":"http://web:80","originRequest":{"access":{"required":true,"teamName":"fixture","audTag":[%q]}}},{"service":"http_status:404"}]}}`, aud)
	accessRequest(t, f, "PUT", "/accounts/acct/cfd_tunnel/"+tunnel+"/configurations", cfg, 200)
	rec := accessObject(t, accessRequest(t, f, "POST", "/zones/"+zone+"/dns_records", `{"type":"CNAME","name":"a.example.com","content":"fixture.cfargotunnel.com","proxied":true}`, 200))["id"].(string)
	saved := accessObject(t, f.Config(tunnel))
	guard := saved["ingress"].([]any)[0].(map[string]any)["originRequest"].(map[string]any)["access"].(map[string]any)
	if guard["required"] != true || guard["teamName"] != "fixture" || guard["audTag"].([]any)[0] != aud {
		t.Fatalf("guard = %v", guard)
	}
	accessRequest(t, f, "POST", accessPath+"apps/"+id+"/revoke_tokens", "", 200)
	accessRequest(t, f, "DELETE", "/zones/"+zone+"/dns_records/"+rec, "", 200)
	accessRequest(t, f, "DELETE", accessPath+"apps/"+id, "", 200)
	accessRequest(t, f, "DELETE", accessPath+"policies/"+policy, "", 200)
	want := []string{"idp_create", "policy_create", "app_create", "config_put", "record_create", "revoke_tokens", "record_delete", "app_delete", "policy_delete"}
	targets := []string{idp, policy, id, tunnel, "a.example.com", id, rec, id, policy}
	paths := []string{accessPath + "identity_providers", accessPath + "policies", accessPath + "apps", "/accounts/acct/cfd_tunnel/" + tunnel + "/configurations", "/zones/" + zone + "/dns_records", accessPath + "apps/" + id + "/revoke_tokens", "/zones/" + zone + "/dns_records/" + rec, accessPath + "apps/" + id, accessPath + "policies/" + policy}
	methods := []string{"POST", "POST", "POST", "PUT", "POST", "POST", "DELETE", "DELETE", "DELETE"}
	for i, w := range f.Snapshot().Writes {
		if i >= len(want) || w.Seq != i+1 || w.Kind != want[i] || w.At == "" {
			t.Fatalf("write %d = %+v", i, w)
		}
		if w.Target != targets[i] || w.Path != paths[i] || w.Method != methods[i] {
			t.Fatalf("write %d targets the wrong resource: %+v", i, w)
		}
	}
	if len(f.Snapshot().Writes) != len(want) {
		t.Fatal("incomplete write log")
	}
	f.SetTunnelStatus(tunnel, "healthy", 1)
	f.DeleteTunnel(tunnel)
	stable, err := json.Marshal(f.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	copy := f.Snapshot()
	copy.Configs[tunnel][0] = '!'
	copy.Tunnels[0].Connections[0].ID = "changed"
	*copy.Tunnels[0].DeletedAt = "changed"
	after, err := json.Marshal(f.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if string(stable) != string(after) {
		t.Fatal("snapshot aliases nested tunnel state")
	}
}

func TestAccessFakeTargetsOnlyRequestedObjects(t *testing.T) {
	f := New(testToken, "acct")
	idp, p1 := createAccessFixtures(t, f)
	p2 := accessObject(t, accessRequest(t, f, "POST", accessPath+"policies", policyBody("second"), 200))["id"].(string)
	a1 := accessObject(t, accessRequest(t, f, "POST", accessPath+"apps", appBody("a.example.com", idp, p1), 200))
	a2 := accessObject(t, accessRequest(t, f, "POST", accessPath+"apps", appBody("b.example.com", idp, p2), 200))
	id := a2["id"].(string)
	if a1["aud"] == a2["aud"] || a1["id"] == id {
		t.Fatal("application identities collide")
	}
	// Every Access list has real page metadata and selects the requested page.
	for _, collection := range []string{"identity_providers", "policies", "apps"} {
		r := httptest.NewRequest("GET", "/client/v4"+accessPath+collection+"?page=2&per_page=1", nil)
		r.Header.Set("Authorization", "Bearer "+testToken)
		w := httptest.NewRecorder()
		f.Handler().ServeHTTP(w, r)
		var list struct {
			Result []map[string]any `json:"result"`
			Info   struct {
				Page, Count int
				Total       int `json:"total_count"`
				Pages       int `json:"total_pages"`
			} `json:"result_info"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		wantID, total := id, 2
		if collection == "policies" {
			wantID = p2
		}
		if collection == "identity_providers" {
			total = 1
		}
		if list.Info.Page != 2 || list.Info.Total != total || list.Info.Pages != total || list.Info.Count != len(list.Result) {
			t.Fatalf("%s pagination = %+v", collection, list)
		}
		if total == 2 && (len(list.Result) != 1 || list.Result[0]["id"] != wantID) {
			t.Fatalf("%s page = %+v", collection, list.Result)
		}
		if total == 1 && len(list.Result) != 0 {
			t.Fatal("provider page should be empty")
		}
	}
	before := f.Snapshot()
	for _, method := range []string{"GET", "PUT", "DELETE", "POST"} {
		path := "/accounts/other/access/apps/" + id
		if method == "POST" {
			path += "/revoke_tokens"
		}
		accessRequest(t, f, method, path, appBody("changed.example.com", idp, p2), 404)
	}
	accessRequest(t, f, "PUT", "/accounts/other/access/policies/"+p2, policyBody("wrong"), 404)
	accessRequest(t, f, "DELETE", accessPath+"policies/"+p2, "", 400)
	if !reflect.DeepEqual(before, f.Snapshot()) {
		t.Fatal("wrong account or in-use deletion changed state")
	}
	updated := accessObject(t, accessRequest(t, f, "PUT", accessPath+"apps/"+id, appBody("changed.example.com", idp, p2), 200))
	if updated["id"] != id || updated["aud"] != a2["aud"] {
		t.Fatal("update replaced identity")
	}
	changedPolicy := `{"name":"updated","decision":"allow","include":[{"email":{"email":"b@example.com"}}]}`
	changed := accessObject(t, accessRequest(t, f, "PUT", accessPath+"policies/"+p2, changedPolicy, 200))
	if changed["id"] != p2 || changed["name"] != "updated" || changed["app_count"] != float64(1) || len(changed["include"].([]any)) != 1 {
		t.Fatalf("policy replacement = %v", changed)
	}
	accessRequest(t, f, "POST", accessPath+"apps/"+id+"/revoke_tokens", "", 200)
	accessRequest(t, f, "DELETE", accessPath+"apps/"+id, "", 200)
	accessRequest(t, f, "DELETE", accessPath+"policies/"+p2, "", 200)
	if len(f.Snapshot().Apps) != 1 || len(f.Snapshot().Policies) != 1 {
		t.Fatal("deletion changed another object's inventory")
	}
	if got := accessObject(t, accessRequest(t, f, "GET", accessPath+"apps/"+a1["id"].(string), "", 200)); !reflect.DeepEqual(got, a1) {
		t.Fatalf("other app changed: %v", got)
	}
	if got := accessObject(t, accessRequest(t, f, "GET", accessPath+"policies/"+p1, "", 200)); got["name"] != "family" {
		t.Fatalf("other policy changed: %v", got)
	}
	wantWrites := []struct{ kind, target, method, suffix string }{
		{"app_create", id, "POST", "apps"},
		{"app_update", id, "PUT", "apps/" + id},
		{"policy_update", p2, "PUT", "policies/" + p2},
		{"revoke_tokens", id, "POST", "apps/" + id + "/revoke_tokens"},
		{"app_delete", id, "DELETE", "apps/" + id},
		{"policy_delete", p2, "DELETE", "policies/" + p2},
	}
	writes := f.Snapshot().Writes[4:]
	if len(writes) != len(wantWrites) {
		t.Fatalf("targeted writes = %+v", writes)
	}
	for i, w := range writes {
		want := wantWrites[i]
		if w.Kind != want.kind || w.Target != want.target || w.Method != want.method || w.Path != accessPath+want.suffix {
			t.Fatalf("wrong write target: %+v, want %+v", w, want)
		}
	}
	for _, suffix := range []string{"apps/missing", "policies/missing"} {
		accessRequest(t, f, "PUT", accessPath+suffix, `{}`, 404)
	}
	// Snapshot buffers and maps belong to the caller, including after later API writes.
	stable := f.Snapshot()
	for _, inventory := range []map[string]json.RawMessage{before.Apps, before.Policies, before.Providers} {
		for key, raw := range inventory {
			raw[0] = '!'
			delete(inventory, key)
		}
	}
	before.Organization[0] = '!'
	if !reflect.DeepEqual(stable, f.Snapshot()) {
		t.Fatal("snapshot aliases fake state")
	}
	f.SetOrganization("", "")
	accessRequest(t, f, "GET", accessPath+"organizations", "", 404)
	f.SetOrganization("other.cloudflareaccess.com", "12h")
	if accessObject(t, accessRequest(t, f, "GET", accessPath+"organizations", "", 200))["auth_domain"] != "other.cloudflareaccess.com" {
		t.Fatal("organization setup ignored")
	}
}

func TestAccessFakeRejectsInvalidLinksAndLogsFailures(t *testing.T) {
	f := New(testToken, "acct")
	idp, policy := createAccessFixtures(t, f)
	app := accessObject(t, accessRequest(t, f, "POST", accessPath+"apps", appBody("a.example.com", idp, policy), 200))["id"].(string)
	before := f.Snapshot()
	for _, body := range []string{appBody("b.example.com", "missing", policy), appBody("b.example.com", idp, "missing"), appBody("a.example.com", idp, policy)} {
		accessRequest(t, f, "POST", accessPath+"apps", body, 400)
		if !reflect.DeepEqual(before, f.Snapshot()) {
			t.Fatal("invalid app changed inventory")
		}
	}
	accessRequest(t, f, "PUT", accessPath+"apps/"+app, appBody("a.example.com", idp, "missing"), 400)
	if !reflect.DeepEqual(before, f.Snapshot()) {
		t.Fatal("invalid update changed inventory")
	}
	f.FailRequests("POST", accessPath+"apps", 503)
	accessRequest(t, f, "POST", accessPath+"apps", appBody("b.example.com", idp, policy), 503)
	after := f.Snapshot()
	if len(after.Writes) != len(before.Writes)+1 {
		t.Fatal("failure missing from log")
	}
	w := after.Writes[len(after.Writes)-1]
	if w.Kind != "injected_failure" || w.Method != "POST" || w.Path != accessPath+"apps" || w.Target != "HTTP 503" {
		t.Fatalf("failure = %+v", w)
	}
	after.Writes = before.Writes
	if !reflect.DeepEqual(before, after) {
		t.Fatal("failure changed inventory")
	}
	raw, err := json.Marshal(f.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), testToken) || strings.Contains(string(raw), "Bearer") || strings.Contains(string(raw), "Authorization") {
		t.Fatal("snapshot leaked credentials")
	}
}
