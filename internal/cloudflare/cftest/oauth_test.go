package cftest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func oauthFixture(t *testing.T) (*OAuthFake, *httptest.Server) {
	t.Helper()
	f := NewOAuthFake()
	f.AddAccount("account-a", "Same name")
	f.AddAccount("account-b", "Same name")
	mux := http.NewServeMux()
	f.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return f, srv
}

func oauthRequest(t *testing.T, srv *httptest.Server, method, path, bearer, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal("fixture request failed")
	}
	defer resp.Body.Close()
	var result map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal("invalid fixture JSON")
	}
	return resp.StatusCode, result
}

func oauthForm(t *testing.T, srv *httptest.Server, path string, values url.Values) (int, map[string]any) {
	t.Helper()
	resp, err := srv.Client().PostForm(srv.URL+path, values)
	if err != nil {
		t.Fatal("OAuth request failed")
	}
	defer resp.Body.Close()
	var result map[string]any
	if json.NewDecoder(resp.Body).Decode(&result) != nil {
		t.Fatal("invalid OAuth JSON")
	}
	return resp.StatusCode, result
}

func loginFake(t *testing.T, f *OAuthFake, srv *httptest.Server, grant string) map[string]any {
	t.Helper()
	return loginFakeClient(t, f, srv, "client-a", grant)
}

func loginFakeClient(t *testing.T, f *OAuthFake, srv *httptest.Server, clientID, grant string) map[string]any {
	t.Helper()
	f.Configure(OAuthConfig{ClientID: clientID, GrantID: grant, RedirectURI: "http://127.0.0.1:8976/callback", Scopes: []string{"account-settings.read", "zone.read", "account-api-tokens.write", "dns.write", "argotunnel.write", "offline_access"}, Accounts: []string{"account-a", "account-b"}, ExpiresIn: 3600})
	verifier := strings.Repeat("verifier-sentinel-", 4)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"http://127.0.0.1:8976/callback"}, "state": {"state-sentinel"}, "scope": {"account-settings.read zone.read account-api-tokens.write dns.write argotunnel.write offline_access"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	client := *srv.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(srv.URL + "/oauth2/auth?" + q.Encode())
	if err != nil {
		t.Fatal("authorize failed")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize HTTP %d, want 302", resp.StatusCode)
	}
	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || callback.Query().Get("state") != "state-sentinel" || callback.Query().Get("code") == "" {
		t.Fatal("invalid callback")
	}
	code := callback.Query().Get("code")
	values := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "redirect_uri": {"http://127.0.0.1:8976/callback"}, "code": {code}, "code_verifier": {verifier}}
	for key, wrong := range map[string]string{"code_verifier": strings.Repeat("wrong-verifier", 4), "redirect_uri": "http://127.0.0.1:8977/callback", "client_id": "wrong-client"} {
		original := values.Get(key)
		values.Set(key, wrong)
		if status, body := oauthForm(t, srv, "/oauth2/token", values); status != 400 || body["error"] != "invalid_grant" {
			t.Fatal("invalid exchange was accepted")
		}
		values.Set(key, original)
	}
	status, result := oauthForm(t, srv, "/oauth2/token", values)
	if status != 200 || result["refresh_token"] == nil {
		t.Fatalf("exchange HTTP %d", status)
	}
	status, _ = oauthForm(t, srv, "/oauth2/token", values)
	if status != 400 {
		t.Fatal("authorization code was reusable")
	}
	return result
}

func TestOAuthFakeRejectsInvalidAuthorizationParameters(t *testing.T) {
	f, srv := oauthFixture(t)
	loginFake(t, f, srv, "grant-a")
	sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	valid := url.Values{"response_type": {"code"}, "client_id": {"client-a"}, "redirect_uri": {"http://127.0.0.1:8976/callback"}, "state": {"state"}, "scope": {"zone.read"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	for key, wrong := range map[string]string{"response_type": "token", "client_id": "client-b", "redirect_uri": "http://127.0.0.1:8977/callback", "state": "", "scope": "billing.write", "code_challenge_method": "plain", "code_challenge": "bad"} {
		original := valid.Get(key)
		valid.Set(key, wrong)
		resp, err := srv.Client().Get(srv.URL + "/oauth2/auth?" + valid.Encode())
		if err != nil {
			t.Fatal("invalid authorization redirected")
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("invalid %s accepted", key)
		}
		valid.Set(key, original)
	}
	valid.Add("state", "duplicate")
	resp, err := srv.Client().Get(srv.URL + "/oauth2/auth?" + valid.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal("duplicate authorization state accepted")
	}
}

func refreshFake(t *testing.T, srv *httptest.Server, client, refresh string) (int, map[string]any) {
	t.Helper()
	return oauthForm(t, srv, "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {refresh}})
}

func TestOAuthFakeRotatesOnlyThePresentedGrant(t *testing.T) {
	f, srv := oauthFixture(t)
	a := loginFake(t, f, srv, "grant-a")
	b := loginFake(t, f, srv, "grant-b")
	ra, rb := a["refresh_token"].(string), b["refresh_token"].(string)
	if status, _ := refreshFake(t, srv, "wrong-client", ra); status != 400 {
		t.Fatal("wrong client consumed grant")
	}
	status, next := refreshFake(t, srv, "client-a", ra)
	if status != 200 || next["refresh_token"] == ra {
		t.Fatal("selected grant did not rotate")
	}
	if status, body := refreshFake(t, srv, "client-a", ra); status != 400 || body["error"] != "invalid_grant" {
		t.Fatal("consumed refresh was accepted")
	}
	if status, _ := refreshFake(t, srv, "client-a", rb); status != 200 {
		t.Fatal("refreshing grant-a changed grant-b")
	}
	if status, _ := refreshFake(t, srv, "client-a", next["refresh_token"].(string)); status != 200 {
		t.Fatal("grant-b changed grant-a replacement")
	}
	otherClient := loginFakeClient(t, f, srv, "client-b", "grant-a")
	current := loginFake(t, f, srv, "grant-a")
	f.SetFault(OAuthFault{Operation: "refresh", ClientID: "client-b", GrantID: "grant-a", Phase: "before", Mode: "status", Status: 503})
	if status, _ := refreshFake(t, srv, "client-a", current["refresh_token"].(string)); status != 200 {
		t.Fatal("fault hit another client")
	}
	if status, _ := refreshFake(t, srv, "client-b", otherClient["refresh_token"].(string)); status != 503 {
		t.Fatal("fault missed exact client and grant")
	}
	if status, _ := refreshFake(t, srv, "client-b", otherClient["refresh_token"].(string)); status != 200 {
		t.Fatal("pre-commit fault consumed refresh")
	}
}

func createChild(t *testing.T, srv *httptest.Server, access, zone string) map[string]any {
	t.Helper()
	body := `{"name":"child","policies":[{"effect":"allow","permission_groups":[{"id":"` + DNSWriteGroupID + `"},{"id":"` + ZoneReadGroupID + `"}],"resources":{"com.cloudflare.api.account.zone.` + zone + `":"*"}},{"effect":"allow","permission_groups":[{"id":"` + TunnelWriteGroupID + `"}],"resources":{"com.cloudflare.api.account.account-a":"*"}}]}`
	status, result := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", access, body)
	if status != 200 {
		t.Fatalf("create child HTTP %d", status)
	}
	return result["result"].(map[string]any)
}

func TestOAuthFakeEnforcesAccountAndZonePolicy(t *testing.T) {
	f, srv := oauthFixture(t)
	a := f.AddAccount("account-a", "Same name")
	b := f.AddAccount("account-b", "Same name")
	zone := a.AddZone("example.com")
	sibling := a.AddZone("shop.example.com")
	other := b.AddZone("example.com")
	login := loginFake(t, f, srv, "grant-a")
	child := createChild(t, srv, login["access_token"].(string), zone)
	token := child["value"].(string)
	for _, method := range []string{"GET", "POST"} {
		for _, tc := range []struct {
			path string
			want int
		}{
			{"/accounts/account-a/cfd_tunnel", 200}, {"/accounts/account-b/cfd_tunnel", 403},
			{"/zones/" + zone + "/dns_records", 200}, {"/zones/" + sibling + "/dns_records", 403}, {"/zones/" + other + "/dns_records", 403},
		} {
			body := `{"type":"TXT","name":"test.example.com","content":"ok","name_unused":"unused"}`
			if strings.Contains(tc.path, "cfd_tunnel") {
				body = `{"name":"test","config_src":"cloudflare"}`
			}
			status, _ := oauthRequest(t, srv, method, "/client/v4"+tc.path, token, body)
			if status != tc.want {
				t.Fatalf("%s %s HTTP %d, want %d", method, tc.path, status, tc.want)
			}
		}
	}
	calls := f.Calls()
	found := false
	for _, c := range calls {
		if c.Operation == "dns_records" && c.ZoneID == sibling && c.AccountID == "account-a" && c.Status == 403 {
			found = true
		}
	}
	if !found {
		t.Fatal("refused sibling target missing from calls")
	}
	if len(a.Records(sibling)) != 0 || len(b.Records(other)) != 0 {
		t.Fatal("refusal changed another zone")
	}
}

func TestOAuthFakeAmbiguousCreateCommitsOnce(t *testing.T) {
	f, srv := oauthFixture(t)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	login := loginFake(t, f, srv, "grant-a")
	access := login["access_token"].(string)
	f.SetFault(OAuthFault{Operation: "tokens_create", AccountID: "account-b", Phase: "after", Mode: "cut"})
	_ = createChild(t, srv, access, zone)
	f.SetFault(OAuthFault{Operation: "tokens_create", AccountID: "account-a", Phase: "after", Mode: "cut"})
	req, _ := http.NewRequest("POST", srv.URL+"/client/v4/accounts/account-a/tokens", strings.NewReader(`{"name":"ambiguous","policies":[{"effect":"allow","permission_groups":[{"id":"`+ZoneReadGroupID+`"}],"resources":{"com.cloudflare.api.account.zone.`+zone+`":"*"}}]}`))
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := srv.Client().Do(req)
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("post-commit response was not interrupted")
	}
	status, listed := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens?per_page=1&page=2", access, "")
	if status != 200 {
		t.Fatal("cannot reconcile ambiguous create")
	}
	items := listed["result"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "ambiguous" {
		t.Fatal("lost response did not leave exactly one committed child")
	}
	info := listed["result_info"].(map[string]any)
	if info["total_count"] != float64(2) {
		t.Fatal("create committed more than once")
	}
	for _, item := range items {
		if _, ok := item.(map[string]any)["value"]; ok {
			t.Fatal("list leaked child value")
		}
	}
}

func TestCloudflareFakeRecordsNoCredentials(t *testing.T) {
	f, srv := oauthFixture(t)
	login := loginFake(t, f, srv, "grant-a")
	access, refresh := login["access_token"].(string), login["refresh_token"].(string)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	child := createChild(t, srv, access, zone)
	oauthRequest(t, srv, "GET", "/client/v4/accounts?code=code-sentinel&token=token-sentinel", access, "")
	oauthForm(t, srv, "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"client-a"}, "refresh_token": {"refresh-sentinel"}, "code_verifier": {"verifier-sentinel"}})
	f.SetFault(OAuthFault{Operation: "accounts_list", Phase: "before", Mode: "status", Status: 503})
	oauthRequest(t, srv, "GET", "/client/v4/accounts?code=code-sentinel", access, "")
	f.SetFault(OAuthFault{Operation: "accounts_list", Phase: "after", Mode: "cut"})
	req, _ := http.NewRequest("POST", srv.URL+"/client/v4/accounts?code=cut-code-sentinel", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := srv.Client().Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("redaction fixture did not interrupt response")
	}
	raw, _ := json.Marshal(f.Calls())
	for _, secret := range []string{access, refresh, child["value"].(string), "fake-code-", "code-sentinel", "token-sentinel", "refresh-sentinel", "verifier-sentinel", "state-sentinel", "?"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("call record contains credential material")
		}
	}
	for _, a := range f.accounts {
		snapshot, _ := json.Marshal(a.resources.Snapshot())
		for _, secret := range []string{access, refresh, child["value"].(string), "fake-code-"} {
			if strings.Contains(string(snapshot), secret) {
				t.Fatal("snapshot contains credentials")
			}
		}
	}
	oauthRequest(t, srv, "GET", "/client/v4/accounts/credential-path-sentinel/tokens", access, "")
	raw, _ = json.Marshal(f.Calls())
	if strings.Contains(string(raw), "credential-path-sentinel") {
		t.Fatal("unrecognized path target leaked into call records")
	}
	if len(f.Calls()) < 5 {
		t.Fatal("success and failure calls were not recorded")
	}
}

func TestOAuthFakeControlsExpiryRevocationAndMissingReplacement(t *testing.T) {
	f, srv := oauthFixture(t)
	a := loginFake(t, f, srv, "grant-a")
	b := loginFake(t, f, srv, "grant-b")
	f.Configure(OAuthConfig{ClientID: "client-a", GrantID: "grant-a", RedirectURI: "http://127.0.0.1:8976/callback", Scopes: []string{"zone.read"}, Accounts: []string{"account-a"}, ExpiresIn: 17, OmitReplacement: true})
	status, result := refreshFake(t, srv, "client-a", a["refresh_token"].(string))
	if status != 200 || result["expires_in"] != float64(17) || result["refresh_token"] != nil {
		t.Fatal("missing replacement or configured lifetime ignored")
	}
	if status, _ := refreshFake(t, srv, "client-a", a["refresh_token"].(string)); status != 200 {
		t.Fatal("omission without rotation consumed refresh")
	}
	oauthForm(t, srv, "/oauth2/revoke", url.Values{"client_id": {"wrong-client"}, "token": {b["refresh_token"].(string)}, "token_type_hint": {"refresh_token"}})
	if status, _ := refreshFake(t, srv, "client-a", b["refresh_token"].(string)); status != 200 {
		t.Fatal("wrong client revoked grant")
	}
	c := loginFake(t, f, srv, "grant-c")
	oauthForm(t, srv, "/oauth2/revoke", url.Values{"client_id": {"client-a"}, "token": {c["refresh_token"].(string)}, "token_type_hint": {"refresh_token"}})
	if status, body := refreshFake(t, srv, "client-a", c["refresh_token"].(string)); status != 400 || body["error"] != "invalid_grant" {
		t.Fatal("revoked refresh accepted")
	}
	d := loginFake(t, f, srv, "grant-d")
	f.Configure(OAuthConfig{ClientID: "client-a", GrantID: "grant-d", Expires: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)})
	if status, _ := oauthRequest(t, srv, "GET", "/client/v4/accounts", d["access_token"].(string), ""); status != 403 {
		t.Fatal("controlled expiry ignored")
	}
}

func TestOAuthFakeBarrierExposesOnlyCommittedState(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			f, srv := oauthFixture(t)
			zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
			access := loginFake(t, f, srv, "grant-a")["access_token"].(string)
			_, barrier := f.ArmBarrier(OAuthFault{Operation: "tokens_create", AccountID: "account-a", Phase: phase})
			defer barrier.Release()
			done := make(chan error, 1)
			req, _ := http.NewRequest("POST", srv.URL+"/client/v4/accounts/account-a/tokens", strings.NewReader(`{"name":"barrier","policies":[{"effect":"allow","permission_groups":[{"id":"`+ZoneReadGroupID+`"}],"resources":{"com.cloudflare.api.account.zone.`+zone+`":"*"}}]}`))
			req.Header.Set("Authorization", "Bearer "+access)
			go func() {
				resp, err := srv.Client().Do(req)
				if resp != nil {
					resp.Body.Close()
				}
				done <- err
			}()
			defer func() {
				barrier.Release()
				if err := <-done; err != nil {
					t.Error("barrier request failed")
				}
			}()
			select {
			case <-barrier.Reached:
			case <-time.After(30 * time.Second):
				t.Fatal("barrier not reached")
			}
			_, body := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens", access, "")
			want := 0
			if phase == "after" {
				want = 1
			}
			if len(body["result"].([]any)) != want {
				t.Fatal("barrier exposed wrong commit phase")
			}
			// Clearing records during a held request must not break its completion.
			oauthRequest(t, srv, "DELETE", "/_fake/calls", "", "")
		})
	}
}

func TestOAuthFakeChildLifecycleAndPagedInventory(t *testing.T) {
	f, srv := oauthFixture(t)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	f.AddAccount("account-a", "Same name").AddZone("shop.example.com")
	login := loginFake(t, f, srv, "grant-a")
	access := login["access_token"].(string)
	for page := 1; page <= 2; page++ {
		path := "/client/v4/accounts?per_page=1&page=" + string(rune('0'+page))
		status, body := oauthRequest(t, srv, "GET", path, access, "")
		if status != 200 {
			t.Fatal("accounts list failed")
		}
		result := body["result"].([]any)
		if len(result) != 1 || result[0].(map[string]any)["id"] != []string{"account-a", "account-b"}[page-1] {
			t.Fatal("account pagination confused duplicate names")
		}
	}
	_, body := oauthRequest(t, srv, "GET", "/client/v4/zones?account.id=account-a&per_page=1&page=2", access, "")
	zones := body["result"].([]any)
	if len(zones) != 1 || zones[0].(map[string]any)["name"] != "shop.example.com" {
		t.Fatal("delegated subzone missing from page")
	}
	_, body = oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/permission_groups", access, "")
	for _, item := range body["result"].([]any) {
		g := item.(map[string]any)
		if g["name"] == "Access: Apps and Policies Write" {
			t.Fatal("Access homonyms should be filtered when grant lacks access.write")
		}
	}
	if body["result_info"] == nil {
		t.Fatal("permission groups omitted Cloudflare pagination metadata")
	}
	child := createChild(t, srv, access, zone)
	token, id := child["value"].(string), child["id"].(string)
	if _, ok := child["expires_on"]; ok {
		t.Fatal("omitted expiry gained a default")
	}
	status, got := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/verify", token, "")
	if status != 200 || got["result"].(map[string]any)["id"] != id {
		t.Fatal("child bearer did not verify its own identity")
	}
	if status, _ := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-b/tokens/"+id, access, ""); status != 404 {
		t.Fatal("wrong-account get found token")
	}
	if status, _ := oauthRequest(t, srv, "DELETE", "/client/v4/accounts/account-b/tokens/"+id, access, ""); status != 404 {
		t.Fatal("wrong-account delete found token")
	}
	_, got = oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/"+id, access, "")
	local := got["result"].(map[string]any)
	if local["value"] != nil || local["expires_on"] != nil || local["provisioner_id"] != "client-a" || local["provisioner_type"] != "com.cloudflare.api.oauthtoken" {
		t.Fatal("get has wrong exact local token data")
	}
	delete(child, "value")
	if !reflect.DeepEqual(child, local) {
		t.Fatal("get changed issued policies or identity")
	}
	if status, _ := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", token, `{}`); status != 403 {
		t.Fatal("child could manage account tokens")
	}
	if status, _ := oauthRequest(t, srv, "DELETE", "/client/v4/accounts/account-a/tokens/"+id, access, ""); status != 200 {
		t.Fatal("delete failed")
	}
	if status, _ := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/verify", token, ""); status != 403 {
		t.Fatal("deleted child remained usable")
	}
	wrongAccountRecorded := false
	for _, c := range f.Calls() {
		if c.Operation == "tokens_delete" && c.AccountID == "account-b" && c.TokenID == id && c.Status == 404 {
			wrongAccountRecorded = true
		}
		if c.Operation == "tokens_verify" && c.Status == 200 && c.TokenID != id {
			t.Fatal("verify record lost exact child ID")
		}
	}
	if !wrongAccountRecorded {
		t.Fatal("refused deletion lost the requested account and token ID")
	}
}

func TestOAuthFakeTargetedPageFaultsAndBeforeCommitCut(t *testing.T) {
	f, srv := oauthFixture(t)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	access := loginFake(t, f, srv, "grant-a")["access_token"].(string)
	f.SetFault(OAuthFault{Operation: "accounts_list", Page: 2, Phase: "before", Mode: "incomplete"})
	_, body := oauthRequest(t, srv, "GET", "/client/v4/accounts?per_page=1", access, "")
	if len(body["result"].([]any)) != 1 {
		t.Fatal("fault hit wrong page")
	}
	_, body = oauthRequest(t, srv, "GET", "/client/v4/accounts?per_page=1&page=2", access, "")
	if body["result_info"].(map[string]any)["per_page"] != nil {
		t.Fatal("incomplete fault did not remove completeness evidence")
	}
	f.SetFault(OAuthFault{Operation: "tokens_create", AccountID: "account-a", Phase: "before", Mode: "cut"})
	req, _ := http.NewRequest("POST", srv.URL+"/client/v4/accounts/account-a/tokens", strings.NewReader(`{"name":"never-committed","policies":[{"effect":"allow","permission_groups":[{"id":"`+ZoneReadGroupID+`"}],"resources":{"com.cloudflare.api.account.zone.`+zone+`":"*"}}]}`))
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := srv.Client().Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("before-commit response was not cut")
	}
	_, body = oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens", access, "")
	if len(body["result"].([]any)) != 0 {
		t.Fatal("before-commit interruption created a child")
	}
	f.SetFault(OAuthFault{Operation: "accounts_list", Phase: "before", Mode: "malformed"})
	req, _ = http.NewRequest("GET", srv.URL+"/client/v4/accounts", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if json.NewDecoder(resp.Body).Decode(new(any)) == nil {
		t.Fatal("malformed fault returned complete JSON")
	}
}

func TestOAuthFakeConsumedRefreshCannotTargetAnotherGrant(t *testing.T) {
	for _, kind := range []string{"fault", "barrier"} {
		t.Run(kind, func(t *testing.T) {
			f, srv := oauthFixture(t)
			a := loginFake(t, f, srv, "grant-a")
			b := loginFake(t, f, srv, "grant-b")
			status, next := refreshFake(t, srv, "client-a", a["refresh_token"].(string))
			if status != 200 {
				t.Fatal("initial rotation failed")
			}
			target := OAuthFault{Operation: "refresh", ClientID: "client-a", GrantID: "grant-b", Phase: "before", Mode: "status", Status: 503}
			var barrier *OAuthBarrier
			if kind == "fault" {
				f.SetFault(target)
			} else {
				_, barrier = f.ArmBarrier(target)
				barrier.Release()
			}
			for _, credential := range []string{a["refresh_token"].(string), "unknown-refresh"} {
				status, body := refreshFake(t, srv, "client-a", credential)
				if status != 400 || body["error"] != "invalid_grant" {
					t.Fatalf("consumed or unknown refresh inherited another grant's target: HTTP %d", status)
				}
			}
			if barrier != nil {
				select {
				case <-barrier.Reached:
					t.Fatal("consumed refresh reached another grant's barrier")
				default:
				}
			}
			status, _ = refreshFake(t, srv, "client-a", b["refresh_token"].(string))
			if kind == "fault" {
				if status != 503 {
					t.Fatal("replay consumed grant-b fault")
				}
				if status, _ := refreshFake(t, srv, "client-a", b["refresh_token"].(string)); status != 200 {
					t.Fatal("fault consumed grant-b refresh")
				}
			} else {
				if status != 200 {
					t.Fatal("grant-b refresh failed")
				}
				select {
				case <-barrier.Reached:
				default:
					t.Fatal("valid refresh missed its barrier")
				}
			}
			if status, _ := refreshFake(t, srv, "client-a", next["refresh_token"].(string)); status != 200 {
				t.Fatal("another grant changed replacement")
			}
		})
	}
}

func TestOAuthFakeRequiresBearerScheme(t *testing.T) {
	f, srv := oauthFixture(t)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	access := loginFake(t, f, srv, "grant-a")["access_token"].(string)
	child := createChild(t, srv, access, zone)["value"].(string)
	for _, tc := range []struct{ name, method, path, credential, body string }{
		{"access", "GET", "/client/v4/accounts", access, ""},
		{"child_verify", "GET", "/client/v4/accounts/account-a/tokens/verify", child, ""},
		{"child_write", "POST", "/client/v4/zones/" + zone + "/dns_records", child, `{"type":"TXT","name":"test.example.com","content":"value"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, prefix := range []string{"", "Basic "} {
				req, _ := http.NewRequest(tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
				req.Header.Set("Authorization", prefix+tc.credential)
				resp, err := srv.Client().Do(req)
				if err != nil {
					t.Fatal("request failed")
				}
				resp.Body.Close()
				if resp.StatusCode != 403 {
					t.Errorf("credential without Bearer scheme authenticated: HTTP %d", resp.StatusCode)
				}
			}
		})
	}
	if len(f.AddAccount("account-a", "Same name").Records(zone)) != 0 {
		t.Fatal("invalid authorization wrote a record")
	}
}

func TestOAuthFakeStrictlyDecodesTokenCreation(t *testing.T) {
	f, srv := oauthFixture(t)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	access := loginFake(t, f, srv, "grant-a")["access_token"].(string)
	policy := `{"effect":"allow","permission_groups":[{"id":"` + ZoneReadGroupID + `"}],"resources":{"com.cloudflare.api.account.zone.` + zone + `":"*"}}`
	valid := `{"name":"expiry-test","expires_on":"2030-01-01T00:00:00Z","policies":[` + policy + `]}`
	for _, body := range []string{
		strings.Replace(valid, "expires_on", "expiresOn", 1),
		strings.Replace(valid, `"effect":"allow"`, `"effect":"allow","efect":"allow"`, 1),
		strings.Replace(valid, `"id":"`+ZoneReadGroupID+`"`, `"id":"`+ZoneReadGroupID+`","ID":"`+ZoneReadGroupID+`"`, 1),
		strings.Replace(valid, `"name":"expiry-test"`, `"name":"expiry-test","name":"duplicate"`, 1),
	} {
		status, _ := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", access, body)
		if status != 400 {
			t.Errorf("invalid token request was accepted: HTTP %d", status)
		}
	}
	_, listed := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens", access, "")
	if len(listed["result"].([]any)) != 0 {
		t.Fatal("invalid token request committed a credential")
	}
	status, created := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", access, valid)
	if status != 200 || created["result"].(map[string]any)["expires_on"] != "2030-01-01T00:00:00Z" {
		t.Fatal("valid explicit expiry was not preserved")
	}
}

func authorizeAndExchangeFake(t *testing.T, f *OAuthFake, srv *httptest.Server, scopes []string, verifier string) (int, map[string]any) {
	t.Helper()
	redirect := "http://127.0.0.1:8976/callback"
	f.Configure(OAuthConfig{ClientID: "client-a", GrantID: "grant-a", RedirectURI: redirect, Scopes: scopes, Accounts: []string{"account-a"}})
	sum := sha256.Sum256([]byte(verifier))
	query := url.Values{"response_type": {"code"}, "client_id": {"client-a"}, "redirect_uri": {redirect}, "state": {"state"}, "scope": {strings.Join(scopes, " ")}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	client := *srv.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(srv.URL + "/oauth2/auth?" + query.Encode())
	if err != nil {
		t.Fatal("authorize failed")
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatal("authorize was refused")
	}
	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal("invalid callback")
	}
	return oauthForm(t, srv, "/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"client-a"}, "redirect_uri": {redirect}, "code": {callback.Query().Get("code")}, "code_verifier": {verifier}})
}

func TestOAuthFakeRejectsInvalidVerifierWithMatchingChallenge(t *testing.T) {
	f, srv := oauthFixture(t)
	for _, verifier := range []string{strings.Repeat("+", 43), strings.Repeat("/", 43), strings.Repeat("=", 43), strings.Repeat("a", 42) + "é"} {
		status, body := authorizeAndExchangeFake(t, f, srv, []string{"zone.read"}, verifier)
		if status != 400 || body["error"] != "invalid_grant" {
			t.Errorf("invalid PKCE verifier with matching digest accepted: HTTP %d", status)
		}
	}
	if status, _ := authorizeAndExchangeFake(t, f, srv, []string{"zone.read"}, strings.Repeat("AZaz09-._~", 5)); status != 200 {
		t.Fatal("unreserved verifier refused")
	}
}

func TestOAuthFakeRevokeRequiresOneNonemptyToken(t *testing.T) {
	for _, kind := range []string{"missing", "empty", "misspelled", "repeated"} {
		t.Run(kind, func(t *testing.T) {
			f, srv := oauthFixture(t)
			login := loginFake(t, f, srv, "grant-a")
			refresh := login["refresh_token"].(string)
			values := url.Values{"client_id": {"client-a"}}
			switch kind {
			case "empty":
				values["token"] = []string{""}
			case "misspelled":
				values["refresh_token"] = []string{refresh}
			case "repeated":
				values["token"] = []string{refresh, refresh}
			}
			status, body := oauthForm(t, srv, "/oauth2/revoke", values)
			if status != 400 || body["error"] != "invalid_request" {
				t.Errorf("malformed revoke request accepted: HTTP %d", status)
			}
			if status, _ := refreshFake(t, srv, "client-a", refresh); status != 200 {
				t.Fatal("malformed revoke changed grant")
			}
			if status, _ := oauthForm(t, srv, "/oauth2/revoke", url.Values{"client_id": {"client-a"}, "token": {"unknown-token"}}); status != 200 {
				t.Fatal("well-formed unknown revocation refused")
			}
		})
	}
}

func TestOAuthFakeAccessHomonymsRequireTheirOwnOAuthScopes(t *testing.T) {
	f, srv := oauthFixture(t)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	status, login := authorizeAndExchangeFake(t, f, srv, []string{"account-api-tokens.write", "access.write"}, strings.Repeat("v", 43))
	if status != 200 {
		t.Fatal("login failed")
	}
	access := login["access_token"].(string)
	zonePolicy := `{"name":"access-zone","policies":[{"effect":"allow","permission_groups":[{"id":"` + AccessZoneWriteGroupID + `"}],"resources":{"com.cloudflare.api.account.zone.` + zone + `":"*"}}]}`
	if status, _ := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", access, zonePolicy); status != 403 {
		t.Errorf("account OAuth scope authorized the zone homonym: HTTP %d", status)
	}
	_, listed := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens", access, "")
	if len(listed["result"].([]any)) != 0 {
		t.Error("refused zone homonym committed a token")
	}
	accountPolicy := `{"name":"access-account","policies":[{"effect":"allow","permission_groups":[{"id":"` + AccessAccountWriteGroupID + `"}],"resources":{"com.cloudflare.api.account.account-a":"*"}}]}`
	if status, _ := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", access, accountPolicy); status != 200 {
		t.Fatal("account OAuth scope could not issue account group")
	}
	status, login = authorizeAndExchangeFake(t, f, srv, []string{"account-api-tokens.write", "zone-access.write"}, strings.Repeat("v", 43))
	if status != 200 {
		t.Fatal("zone grant failed")
	}
	if status, _ := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", login["access_token"].(string), zonePolicy); status != 200 {
		t.Fatal("zone-specific scope could not issue zone group")
	}
}

func TestOAuthFakeOmissionRetainsRefreshAndLostResponseConsumesIt(t *testing.T) {
	f, srv := oauthFixture(t)
	login := loginFake(t, f, srv, "grant-a")
	refresh := login["refresh_token"].(string)
	f.Configure(OAuthConfig{ClientID: "client-a", GrantID: "grant-a", RedirectURI: "http://127.0.0.1:8976/callback", Scopes: []string{"zone.read"}, Accounts: []string{"account-a"}, ExpiresIn: 17, OmitReplacement: true})
	for i := 0; i < 2; i++ {
		status, body := refreshFake(t, srv, "client-a", refresh)
		if status != 200 || body["refresh_token"] != nil || body["expires_in"] != float64(17) {
			t.Fatalf("omission did not retain refresh for renewal %d: HTTP %d", i+1, status)
		}
	}
	f.Configure(OAuthConfig{ClientID: "client-a", GrantID: "grant-a", RedirectURI: "http://127.0.0.1:8976/callback", Scopes: []string{"zone.read"}, Accounts: []string{"account-a"}, ExpiresIn: 17})
	f.SetFault(OAuthFault{Operation: "refresh", ClientID: "client-a", GrantID: "grant-a", Phase: "after", Mode: "cut"})
	resp, err := srv.Client().PostForm(srv.URL+"/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"client-a"}, "refresh_token": {refresh}})
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("replacement response was not lost")
	}
	if status, body := refreshFake(t, srv, "client-a", refresh); status != 400 || body["error"] != "invalid_grant" {
		t.Fatal("lost replacement left consumed refresh usable")
	}
}

func TestOAuthFakeListMetadataMatchesEachEndpoint(t *testing.T) {
	f, srv := oauthFixture(t)
	zone := f.AddAccount("account-a", "Same name").AddZone("example.com")
	f.AddAccount("account-a", "Same name").AddZone("shop.example.com")
	access := loginFake(t, f, srv, "grant-a")["access_token"].(string)
	createChild(t, srv, access, zone)
	createChild(t, srv, access, zone)
	for _, tc := range []struct {
		path  string
		total int
		pages bool
	}{
		{"/accounts", 2, false}, {"/accounts/account-a/tokens", 2, false}, {"/zones", 2, true},
	} {
		t.Run(tc.path, func(t *testing.T) {
			for page := 1; page <= 2; page++ {
				status, body := oauthRequest(t, srv, "GET", "/client/v4"+tc.path+"?per_page=1&page="+string(rune('0'+page)), access, "")
				if status != 200 {
					t.Fatal("list failed")
				}
				info := body["result_info"].(map[string]any)
				want := map[string]any{"page": float64(page), "per_page": float64(1), "count": float64(1), "total_count": float64(tc.total)}
				if tc.pages {
					want["total_pages"] = float64(tc.total)
				}
				if !reflect.DeepEqual(info, want) {
					t.Errorf("unexpected list metadata: got %v, want %v", info, want)
				}
			}
		})
	}
}

func TestOAuthFakeRejectsInvalidPaginationParameters(t *testing.T) {
	f, srv := oauthFixture(t)
	f.AddAccount("account-a", "Same name").AddZone("example.com")
	access := loginFake(t, f, srv, "grant-a")["access_token"].(string)

	for _, endpoint := range []string{"/client/v4/accounts", "/client/v4/zones"} {
		t.Run(endpoint+"/defaults", func(t *testing.T) {
			status, body := oauthRequest(t, srv, "GET", endpoint, access, "")
			if status != 200 || body["success"] != true {
				t.Fatalf("omitted pagination failed: HTTP %d body=%v", status, body)
			}
			info := body["result_info"].(map[string]any)
			if info["page"] != float64(1) || info["per_page"] != float64(20) {
				t.Fatalf("omitted pagination defaults = %v, want page=1 per_page=20", info)
			}
		})
		for _, tc := range []struct {
			name  string
			query string
		}{
			{"page_non_numeric", "?page=bad"},
			{"page_zero", "?page=0"},
			{"page_negative", "?page=-1"},
			{"per_page_non_numeric", "?per_page=bad"},
			{"per_page_zero", "?per_page=0"},
			{"per_page_negative", "?per_page=-5"},
		} {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				status, body := oauthRequest(t, srv, "GET", endpoint+tc.query, access, "")
				if status != 400 || body["success"] != false {
					t.Fatalf("GET %s%s: got HTTP %d body=%v, want HTTP 400 with success=false", endpoint, tc.query, status, body)
				}
			})
		}
	}
}

func TestOAuthFakeControlSeedsPermissionGroups(t *testing.T) {
	f, srv := oauthFixture(t)
	body := `{"client_id":"client-pg","grant_id":"grant-pg","redirect_uri":"http://127.0.0.1:9999/oauth/callback","scopes":["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],"accounts":["account-a"],"permission_group_fixtures":[{"account_id":"account-a","groups":[{"id":"` + ZoneReadGroupID + `","name":"Zone Read","scopes":["com.cloudflare.api.account.zone"]},{"id":"` + TunnelWriteGroupID + `","name":"Cloudflare Tunnel Write","scopes":["com.cloudflare.api.account"]}]}]}`
	status, _ := oauthRequest(t, srv, "POST", "/_fake/oauth", "", body)
	if status != 200 {
		t.Fatalf("seed permission groups: status %d", status)
	}
	access := loginFake(t, f, srv, "grant-pg")["access_token"].(string)
	status, resp := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/permission_groups", access, "")
	if status != 200 {
		t.Fatalf("list permission groups: status %d", status)
	}
	rows := resp["result"].([]any)
	if len(rows) != 2 || rows[0].(map[string]any)["id"] != ZoneReadGroupID {
		t.Fatalf("unexpected seeded permission groups: %v", rows)
	}
}

func TestOAuthFakePermissionGroupsDocumentedShape(t *testing.T) {
	f, srv := oauthFixture(t)
	f.AddAccount("account-a", "Primary")

	// With standard DNS scopes (no Access scopes), Access groups are filtered out
	// while Tunnel, DNS, Zone Read, and unmapped groups remain visible.
	dnsAccess := loginFake(t, f, srv, "grant-a")["access_token"].(string)
	status, dnsResp := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/permission_groups?per_page=1&page=2", dnsAccess, "")
	if status != 200 || dnsResp["success"] != true {
		t.Fatalf("permission_groups (dns) failed: HTTP %d body=%v", status, dnsResp)
	}
	dnsRows := dnsResp["result"].([]any)
	if len(dnsRows) != 7 {
		t.Fatalf("dns grant got %d rows, want 7 (3 Access groups filtered)", len(dnsRows))
	}
	for _, raw := range dnsRows {
		name, _ := raw.(map[string]any)["name"].(string)
		if strings.HasPrefix(name, "Access:") {
			t.Fatalf("dns grant unexpectedly saw Access group %q", name)
		}
	}

	// With Access scopes granted, all 10 catalog rows (including both Access homonyms) are returned.
	allScopes := []string{"account-settings.read", "zone.read", "account-api-tokens.write", "argotunnel.write", "dns.write", "access.write", "access-acct.write", "offline_access"}
	status, tokResp := authorizeAndExchangeFake(t, f, srv, allScopes, strings.Repeat("perm-groups-verifier-", 3))
	if status != 200 {
		t.Fatalf("oauth exchange: status %d body=%v", status, tokResp)
	}
	fullAccess := tokResp["access_token"].(string)
	// Query parameters page and per_page are ignored; the full catalog is returned in one response.
	status, resp := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/permission_groups?per_page=1&page=2", fullAccess, "")
	if status != 200 || resp["success"] != true {
		t.Fatalf("permission_groups failed: HTTP %d body=%v", status, resp)
	}
	wantInfo := map[string]any{"count": float64(1), "page": float64(1), "per_page": float64(20), "total_count": float64(2000)}
	if !reflect.DeepEqual(resp["result_info"], wantInfo) {
		t.Fatalf("result_info = %v, want %v", resp["result_info"], wantInfo)
	}
	rows := resp["result"].([]any)
	if len(rows) != 10 {
		t.Fatalf("got %d rows, want 10", len(rows))
	}
	var sawNonSelectable, sawUserScope, sawR2Scope, sawEmptyScopes bool
	homonyms := 0
	for _, raw := range rows {
		row := raw.(map[string]any)
		if row["name"] == "Access: Apps and Policies Write" {
			homonyms++
		}
		if row["category"] == nil || row["category"] == "" {
			t.Fatalf("row missing category: %v", row)
		}
		sel, hasSel := row["is_selectable"].(bool)
		if !hasSel {
			t.Fatalf("row missing is_selectable bool: %v", row)
		}
		if !sel {
			sawNonSelectable = true
		}
		scopes, ok := row["scopes"].([]any)
		if !ok {
			t.Fatalf("row missing scopes array: %v", row)
		}
		if len(scopes) == 0 {
			sawEmptyScopes = true
		}
		for _, s := range scopes {
			switch s {
			case "com.cloudflare.api.user":
				sawUserScope = true
			case "com.cloudflare.edge.r2.bucket":
				sawR2Scope = true
			}
		}
	}
	if homonyms != 2 {
		t.Fatalf("got %d Access homonyms, want 2", homonyms)
	}
	if !sawNonSelectable || !sawUserScope || !sawR2Scope || !sawEmptyScopes {
		t.Fatalf("missing documented row kinds: nonSelectable=%t user=%t r2=%t emptyScopes=%t", sawNonSelectable, sawUserScope, sawR2Scope, sawEmptyScopes)
	}

	// Manual-token callers on the legacy Fake keep the full unfiltered catalog.
	manual := New("manual-token", "account-m")
	manualSrv := httptest.NewServer(manual.Handler())
	t.Cleanup(manualSrv.Close)
	status, manualResp := oauthRequest(t, manualSrv, "GET", "/client/v4/accounts/account-m/tokens/permission_groups", "manual-token", "")
	if status != 200 || manualResp["success"] != true {
		t.Fatalf("manual permission_groups failed: HTTP %d body=%v", status, manualResp)
	}
	if got := len(manualResp["result"].([]any)); got != 10 {
		t.Fatalf("manual caller got %d rows, want full unfiltered 10", got)
	}
}

func TestOAuthFakeControlSeedsTokens(t *testing.T) {
	f, srv := oauthFixture(t)
	body := `{"client_id":"client-tok","grant_id":"grant-tok","redirect_uri":"http://127.0.0.1:9999/oauth/callback","scopes":["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],"accounts":["account-a"],"token_fixtures":[{"account_id":"account-a","id":"seed-tok-1","name":"kedgr-shop-prod-same","provisioner_id":"other-client","issued_on":"2026-01-01T00:00:00Z"}]}`
	status, _ := oauthRequest(t, srv, "POST", "/_fake/oauth", "", body)
	if status != 200 {
		t.Fatalf("seed tokens: status %d", status)
	}
	access := loginFake(t, f, srv, "grant-tok")["access_token"].(string)
	status, resp := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/tokens/seed-tok-1", access, "")
	if status != 200 {
		t.Fatalf("get seeded token: status %d body=%v", status, resp)
	}
	res := resp["result"].(map[string]any)
	if res["name"] != "kedgr-shop-prod-same" || res["provisioner_id"] != "other-client" || res["issued_on"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("unexpected seeded token: %v", res)
	}
}

func TestOAuthFakeRoutesAccessWithChildPermissions(t *testing.T) {
	f, srv := oauthFixture(t)
	f.AddAccount("account-a", "Account A").AddZone("example.com")
	scopes := []string{"account-settings.read", "zone.read", "account-api-tokens.write", "argotunnel.write", "access.write", "access-acct.write", "offline_access"}
	status, tokResp := authorizeAndExchangeFake(t, f, srv, scopes, strings.Repeat("access-route-verifier-", 3))
	if status != 200 {
		t.Fatalf("oauth exchange: status %d body=%v", status, tokResp)
	}
	access := tokResp["access_token"].(string)

	// Child with both account Access groups can read all four Access inventory endpoints.
	bothBody := `{"name":"child-access-both","policies":[{"effect":"allow","resources":{"com.cloudflare.api.account.account-a":"*"},"permission_groups":[{"id":"` + TunnelWriteGroupID + `"},{"id":"` + AccessAccountWriteGroupID + `"},{"id":"` + AccessOrganizationsWriteGroupID + `"}]}]}`
	status, resp := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", access, bothBody)
	if status != 200 {
		t.Fatalf("create Access child: status %d body=%v", status, resp)
	}
	bothVal := resp["result"].(map[string]any)["value"].(string)
	for _, ep := range []string{"organizations", "identity_providers", "policies", "apps"} {
		st, _ := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/access/"+ep, bothVal, "")
		if st != 200 {
			t.Fatalf("both-group child GET access/%s = %d, want 200", ep, st)
		}
	}

	// Child with only AccessAccountWriteGroupID is refused on organizations/identity_providers and allowed on policies/apps.
	appsOnlyBody := `{"name":"child-apps-only","policies":[{"effect":"allow","resources":{"com.cloudflare.api.account.account-a":"*"},"permission_groups":[{"id":"` + TunnelWriteGroupID + `"},{"id":"` + AccessAccountWriteGroupID + `"}]}]}`
	status, resp = oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/tokens", access, appsOnlyBody)
	if status != 200 {
		t.Fatalf("create apps-only child: status %d", status)
	}
	appsOnlyVal := resp["result"].(map[string]any)["value"].(string)
	for _, ep := range []string{"organizations", "identity_providers"} {
		if st, _ := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/access/"+ep, appsOnlyVal, ""); st != 403 {
			t.Fatalf("apps-only child GET access/%s = %d, want 403", ep, st)
		}
	}
	for _, ep := range []string{"policies", "apps"} {
		if st, _ := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/access/"+ep, appsOnlyVal, ""); st != 200 {
			t.Fatalf("apps-only child GET access/%s = %d, want 200", ep, st)
		}
	}

	// Account-level FailRequests applies to child requests (method-specific) without breaking reads.
	acct := f.AddAccount("account-a", "Account A")
	acct.FailRequests("POST", "/accounts/account-a/access/policies", 403)
	if st, _ := oauthRequest(t, srv, "GET", "/client/v4/accounts/account-a/access/policies", bothVal, ""); st != 200 {
		t.Fatalf("child GET access/policies under POST fault = %d, want 200", st)
	}
	if st, _ := oauthRequest(t, srv, "POST", "/client/v4/accounts/account-a/access/policies", bothVal, `{"name":"p","decision":"allow","include":[]}`); st != 403 {
		t.Fatalf("child POST access/policies under POST fault = %d, want 403", st)
	}
	acct.ClearFailures()
}
