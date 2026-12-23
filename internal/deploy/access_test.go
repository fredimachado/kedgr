package deploy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/manifest"
)

func TestCloudflareAccessManifest(t *testing.T) {
	var m manifest.Manifest
	if err := json.Unmarshal([]byte(`{"project":"demo","apps":{"api":{"kind":"image","roles":{"web":{"port":80,"hostnames":["api.example.com"],"access":"family"}}},"compose":{"kind":"compose","hostnames":[{"hostname":"compose.example.com","service":"web","port":80,"access":"ops"},{"hostname":"public.example.com","service":"web","port":80}]}}}`), &m); err != nil {
		t.Fatal(err)
	}
	image := appRouteWants(m, "test", "api", nil)
	compose := composeRouteWants("compose", m.Apps["compose"].Hostnames, map[string]composeRouteTarget{"web": {name: "compose-web-1"}})
	for _, tc := range []struct {
		wants  []RouteWant
		policy string
	}{{image, "family"}, {compose[:1], "ops"}, {compose[1:], ""}} {
		if len(tc.wants) != 1 {
			t.Fatalf("wants = %+v", tc.wants)
		}
		b, err := json.Marshal(tc.wants[0])
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ Access string }
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.Access != tc.policy {
			t.Fatalf("route lost policy %q: %s", tc.policy, b)
		}
	}
	for _, extra := range []string{"", `,"placement":{"labels":{"tier":"edge"}}`} {
		m = ingressManifest(t, extra)
		before, err := connectorRequest(m, Request{}, "test", false)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(strings.Replace(string(b), `"account_id":"acct"`, `"account_id":"acct","access":{"login":["onetimepin"],"policies":{"family":{"emails":["a@example.com"]}}}`, 1)), &m); err != nil {
			t.Fatal(err)
		}
		after, err := connectorRequest(m, Request{}, "test", false)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatal("Access changed connector request")
		}
	}
}
