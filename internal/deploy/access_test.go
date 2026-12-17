package deploy

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func TestProtectedWantsCannotUsePublicWriter(t *testing.T) {
	const refusal = "Cloudflare Access publication is not available in this build"
	t.Run("first ingress apply", func(t *testing.T) {
		f := newIngressFixture(t)
		m := ingressManifest(t, `,"access":{"login":["onetimepin"],"policies":{"family":{"emails":["a@example.com"]}}}`)
		app := m.Apps["api"]
		role := app.Roles["web"]
		policy := "family"
		role.Access = &policy
		app.Roles["web"] = role
		m.Apps["api"] = app
		seedDeployed(t, f.store, "api", apiBinding())
		f.calls.reset()
		op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "first-protected-apply", Kind: "ingress", Manifest: m}})
		if op.State != "failed" || op.Err != refusal {
			t.Errorf("first apply = %s: %s", op.State, op.Err)
		}
		if writes := f.cf.Snapshot().Writes; len(writes) != 0 {
			t.Errorf("first protected apply changed fake write log: %+v", writes)
		}
		for _, call := range f.calls.all() {
			if strings.HasPrefix(call, "cloudflare ") {
				t.Errorf("first protected apply mutated Cloudflare: %s", call)
			}
		}
		if !f.connectorMissing() {
			t.Error("first protected apply left a connector")
		}
		if f.tunnel() != nil {
			t.Error("first protected apply left a tunnel")
		}
		if _, err := f.store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("failed first apply retained lock: %v", err)
		}
	})
	for _, dns := range []bool{false, true} {
		t.Run(map[bool]string{false: "DNS off", true: "DNS on"}[dns], func(t *testing.T) {
			f := newIngressFixture(t)
			tid := f.cf.AddTunnel(ingressTunnel, true)
			op := openIngressPlan(t, f.store)
			sy := &ingressSync{c: f.ctrl, cf: f.api, opID: op.ID, st: state.IngressState{AccountID: ingressAccount, TunnelID: tid, DNS: dns}}
			var wants []RouteWant
			if err := json.Unmarshal([]byte(`[{"Hostname":"public.example.com","App":"api","Role":"web","Service":"http://api:80"},{"Hostname":"api.example.com","App":"api","Role":"web","Service":"http://api:80","Access":"family"}]`), &wants); err != nil {
				t.Fatal(err)
			}
			plan, cfg, steps, err := sy.plan(t.Context(), wants, everyRoute, false)
			if err != nil {
				t.Fatal(err)
			}
			before := f.cf.Config(tid)
			f.calls.reset()
			err = sy.apply(t.Context(), plan, cfg, steps)
			if err == nil || err.Error() != refusal || !PublicMessage(err.Error()) {
				t.Errorf("protected publication refusal = %v", err)
			}
			if calls := f.calls.all(); len(calls) != 0 {
				t.Errorf("protected writer mutated Cloudflare: %v", calls)
			}
			if !reflect.DeepEqual(before, f.cf.Config(tid)) {
				t.Error("tunnel configuration changed")
			}
			routes, err := f.store.IngressRoutes(t.Context(), "")
			if err != nil || len(routes) != 0 {
				t.Errorf("publication recorded routes: %v, %v", routes, err)
			}
		})
	}
	for _, entry := range []string{"deploy", "ingress"} {
		t.Run(entry, func(t *testing.T) {
			f := newIngressFixture(t)
			m := ingressManifest(t, "")
			f.applyIngress("initial", m)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			input := strings.Replace(string(b), `"hostnames":["api.example.com"]`, `"hostnames":["api.example.com"],"access":"family"`, 1)
			input = strings.Replace(input, `"account_id":"acct"`, `"account_id":"acct","access":{"login":["onetimepin"],"policies":{"family":{"emails":["a@example.com"]}}}`, 1)
			if err := json.Unmarshal([]byte(input), &m); err != nil {
				t.Fatal(err)
			}
			m = m.Defaulted()
			m.Protected = true
			seedDeployed(t, f.store, "api", apiBinding())
			f.calls.reset()
			var op state.Operation
			if entry == "deploy" {
				op = f.deploy("protected", "api", apiFirst, m)
			} else {
				op = f.run(Request{DeployRequest: api.DeployRequest{RequestID: "protected", Kind: "ingress", Manifest: m}})
			}
			if op.State != "failed" || op.Err != refusal {
				t.Errorf("%s = %s: %s", entry, op.State, op.Err)
			}
			if entry == "deploy" {
				release, err := f.store.Applied(t.Context(), "api")
				if err != nil || release.OperationID != op.ID || release.Digest != "ghcr.io/acme/api@"+apiFirst {
					t.Fatalf("failed publication lost applied release: operation %s, digest %s, %v", release.OperationID, release.Digest, err)
				}
				if protected, err := f.store.Protected(t.Context()); err != nil || !protected {
					t.Fatalf("failed publication lost protection: %v, %v", protected, err)
				}
				if _, stored, err := f.store.Settings(t.Context()); err != nil || !stored {
					t.Fatalf("failed publication lost settings: %v, %v", stored, err)
				}
			}
			if _, err := f.store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("failed publication retained lock: %v", err)
			}
			for _, call := range f.calls.all() {
				if strings.Contains(call, "cloudflare PUT") || strings.Contains(call, "/dns_records") {
					t.Errorf("published protected hostname: %s", call)
				}
			}
		})
	}
	t.Run("Compose deploy", func(t *testing.T) {
		policy := "family"
		host := webHostname
		host.Access = &policy
		p := newComposePublish(t, false, host)
		p.m.Protected = true
		p.m.Ingress.Cloudflare.Access = &manifest.CloudflareAccess{Login: []string{"onetimepin"}, Policies: map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}}
		p.seedIngress(true)
		op := p.deploy("protected-compose")
		if op.State != "failed" || op.Err != refusal {
			t.Fatalf("Compose = %s: %s", op.State, op.Err)
		}
		for _, call := range p.calls.all() {
			if strings.Contains(call, "cloudflare PUT") || strings.Contains(call, "/dns_records") {
				t.Errorf("published protected Compose hostname: %s", call)
			}
		}
		release, err := p.store.Applied(t.Context(), "db")
		if err != nil || release.OperationID != op.ID || release.Digest != digestOf(hostnameComposeFile) {
			t.Fatalf("failed publication lost Compose release: %+v, %v", release, err)
		}
		if protected, err := p.store.Protected(t.Context()); err != nil || !protected {
			t.Fatalf("failed publication lost protection: %v, %v", protected, err)
		}
		if _, stored, err := p.store.Settings(t.Context()); err != nil || !stored {
			t.Fatalf("failed publication lost settings: %v, %v", stored, err)
		}
		if _, err := p.store.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("failed publication retained lock: %v", err)
		}
	})
}

func TestCloudflareAccessManifest(t *testing.T) {
	var m manifest.Manifest
	if err := json.Unmarshal([]byte(`{"project":"demo","apps":{"api":{"kind":"image","roles":{"web":{"port":80,"hostnames":["api.example.com"],"access":"family"}}},"compose":{"kind":"compose","hostnames":[{"hostname":"compose.example.com","service":"web","port":80,"access":"ops"},{"hostname":"public.example.com","service":"web","port":80}]}}}`), &m); err != nil {
		t.Fatal(err)
	}
	image := appRouteWants(m, "test", "api", nil)
	compose := composeRouteWants("compose", m.Apps["compose"].Hostnames, map[string]string{"web": "compose-web-1"})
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
