package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"kedgr/internal/cloudflare/cftest"
)

func TestOAuthRegistrationPreservesManualIngress(t *testing.T) {
	f := cftest.New("manual-sentinel", "account-a")
	zone := f.AddZone("example.com")
	var logs bytes.Buffer
	srv := httptest.NewServer(newMux(f, "", &logs))
	defer srv.Close()
	body := `{"client_id":"client-a","grant_id":"grant-a","redirect_uri":"http://127.0.0.1:8976/callback","scopes":["account-settings.read","zone.read"],"accounts":["account-a","account-b"],"account_fixtures":[{"id":"account-b","name":"Fake account"}],"zone_fixtures":[{"account_id":"account-b","name":"shop.example.com"}]}`
	if resp := post(t, srv.URL+"/_fake/oauth", body); resp.StatusCode != 200 {
		t.Fatalf("OAuth control HTTP %d", resp.StatusCode)
	}
	if resp := post(t, srv.URL+"/_fake/faults", `{"operation":"accounts_list","account_id":"account-b","phase":"before","mode":"malformed"}`); resp.StatusCode != 200 {
		t.Fatalf("fault control HTTP %d", resp.StatusCode)
	}
	if resp := post(t, srv.URL+"/_fake/barriers", `{"operation":"tokens_create","account_id":"account-b","phase":"after"}`); resp.StatusCode != 200 {
		t.Fatalf("barrier control HTTP %d", resp.StatusCode)
	}
	for _, path := range []string{"/client/v4/zones?name=example.com&account.id=account-a", "/client/v4/zones/" + zone + "/dns_records", "/client/v4/accounts/account-a/cfd_tunnel"} {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer manual-sentinel")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("manual route HTTP %d", resp.StatusCode)
		}
	}
	resp, err := srv.Client().Get(srv.URL + "/oauth2/auth?client_id=client-a&code=code-sentinel&code_verifier=verifier-sentinel")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("invalid authorization HTTP %d", resp.StatusCode)
	}
	resp, err = srv.Client().Get(srv.URL + "/_fake/calls")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var calls []cftest.APICall
	if json.Unmarshal(raw, &calls) != nil || len(calls) != 1 || calls[0].Operation != "authorize" || calls[0].Status != 400 {
		t.Fatal("OAuth call registration missing")
	}
	state, _ := json.Marshal(f.Snapshot())
	for _, out := range []string{string(raw), string(state), logs.String()} {
		for _, secret := range []string{"manual-sentinel", "code-sentinel", "verifier-sentinel", "?client_id"} {
			if strings.Contains(out, secret) {
				t.Fatal("fake output leaked credentials")
			}
		}
	}
}

func TestOAuthExecutableLostCreateResponseLeavesOneToken(t *testing.T) {
	srv, f := newTestServer(t, "")
	config := `{"client_id":"client-a","grant_id":"grant-a","redirect_uri":"http://127.0.0.1:8976/callback","scopes":["account-settings.read","zone.read","account-api-tokens.write","dns.write"],"accounts":["acct"]}`
	if resp := post(t, srv.URL+"/_fake/oauth", config); resp.StatusCode != 200 {
		t.Fatal("configure failed")
	}
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	query := url.Values{"response_type": {"code"}, "client_id": {"client-a"}, "redirect_uri": {"http://127.0.0.1:8976/callback"}, "state": {"state"}, "scope": {"account-settings.read zone.read account-api-tokens.write dns.write"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	client := *srv.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(srv.URL + "/oauth2/auth?" + query.Encode())
	if err != nil {
		t.Fatal("authorize failed")
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("authorize HTTP %d", resp.StatusCode)
	}
	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal("invalid callback")
	}
	resp, err = srv.Client().PostForm(srv.URL+"/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"client-a"}, "redirect_uri": {"http://127.0.0.1:8976/callback"}, "code": {callback.Query().Get("code")}, "code_verifier": {verifier}})
	if err != nil {
		t.Fatal("exchange failed")
	}
	var login struct {
		Access string `json:"access_token"`
	}
	err = json.NewDecoder(resp.Body).Decode(&login)
	resp.Body.Close()
	if err != nil || login.Access == "" {
		t.Fatal("exchange missing access token")
	}
	if resp := post(t, srv.URL+"/_fake/faults", `{"operation":"tokens_create","account_id":"acct","phase":"after","mode":"cut"}`); resp.StatusCode != 200 {
		t.Fatal("configure cut failed")
	}
	zone, _ := f.ZoneID("example.com")
	req, _ := http.NewRequest("POST", srv.URL+"/client/v4/accounts/acct/tokens", strings.NewReader(`{"name":"lost-response","policies":[{"effect":"allow","permission_groups":[{"id":"`+cftest.DNSWriteGroupID+`"}],"resources":{"com.cloudflare.api.account.zone.`+zone+`":"*"}}]}`))
	req.Header.Set("Authorization", "Bearer "+login.Access)
	resp, err = srv.Client().Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("executable delivered post-commit cut response")
	}
	req, _ = http.NewRequest("GET", srv.URL+"/client/v4/accounts/acct/tokens", nil)
	req.Header.Set("Authorization", "Bearer "+login.Access)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal("reconcile failed")
	}
	defer resp.Body.Close()
	var listed struct {
		Success bool `json:"success"`
		Result  []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.NewDecoder(resp.Body).Decode(&listed) != nil || !listed.Success || len(listed.Result) != 1 || len(listed.Result[0].ID) != 32 || listed.Result[0].Name != "lost-response" || listed.Result[0].Value != "" {
		t.Fatal("executable did not retain exactly one non-secret token identity")
	}
}

func TestOAuthControlsRejectInvalidBodies(t *testing.T) {
	srv, _ := newTestServer(t, "")
	for _, tc := range []struct{ path, body string }{
		{"oauth", `{"client_id":"client-a","grant_id":"grant-a","redirect_uri":"https://cloudflare.com/callback"}`},
		{"oauth", `{"client_id":"client-a","unknown":true}`},
		{"faults", `{"operation":"wrong","phase":"after","mode":"cut"}`},
		{"faults", `{"operation":"refresh","phase":"after","mode":"cut"} {}`},
		{"barriers", `{"operation":"tokens_create","phase":"wrong"}`},
	} {
		if resp := post(t, srv.URL+"/_fake/"+tc.path, tc.body); resp.StatusCode != 400 {
			t.Fatalf("%s HTTP %d, want 400", tc.path, resp.StatusCode)
		}
	}
}
