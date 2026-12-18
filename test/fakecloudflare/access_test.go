package main

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/cloudflare/cftest"
)

func TestAccessControlPlaneDeletesOneApp(t *testing.T) {
	f := cftest.New("api-token", "acct")
	mux := newMux(f, "", &strings.Builder{})
	request := func(method, path, body string, status int) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer api-token")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, w.Code, status)
		}
		var result map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	base := "/client/v4/accounts/acct/access/"
	provider := request("POST", base+"identity_providers", `{"name":"OTP","type":"onetimepin","config":{}}`, 200)["result"].(map[string]any)["id"].(string)
	policy := request("POST", base+"policies", `{"name":"family","decision":"allow","include":[{"email":{"email":"a@example.com"}}]}`, 200)["result"].(map[string]any)["id"].(string)
	create := func(host string) map[string]any {
		return request("POST", base+"apps", `{"name":"fixture","type":"self_hosted","destinations":[{"type":"public","uri":"`+host+`"}],"allowed_idps":["`+provider+`"],"policies":[{"id":"`+policy+`","precedence":1}]}`, 200)["result"].(map[string]any)
	}
	a, b := create("a.example.com"), create("b.example.com")
	tunnel := f.AddTunnel("fixture", true)
	f.SetConfig(tunnel, json.RawMessage(`{"ingress":[{"hostname":"a.example.com","service":"http://web:80","originRequest":{"access":{"required":true,"audTag":["`+a["aud"].(string)+`"]}}},{"service":"http_status:404"}]}`))
	before := f.Snapshot()
	request("DELETE", "/_fake/access/apps/"+a["id"].(string), "", 200)
	state := request("GET", "/_fake/state", "", 200)
	apps := state["access_apps"].(map[string]any)
	if len(apps) != 1 || apps[b["id"].(string)] == nil {
		t.Fatalf("remaining apps = %v", apps)
	}
	if !reflect.DeepEqual(f.Snapshot().Configs, before.Configs) {
		t.Fatal("control deletion changed saved rule")
	}
	if !reflect.DeepEqual(f.Snapshot().Writes, before.Writes) {
		t.Fatal("control deletion recorded a Kedgr write")
	}
	request("DELETE", "/_fake/access/apps/"+a["id"].(string), "", 404)
}
