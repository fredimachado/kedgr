package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/state"
)

func accessLogRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	for _, secret := range []string{ingressToken, ingressAccount, "external diagnostic", "Authorization", "http://"} {
		if strings.Contains(buf.String(), secret) {
			t.Errorf("log contains forbidden value %q: %s", secret, buf.String())
		}
	}
	var records []map[string]any
	dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	for {
		var record map[string]any
		err := dec.Decode(&record)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records
}

func TestAccessHealthLogsTheFailedRead(t *testing.T) {
	cases := []struct {
		name         string
		step         string
		read         string
		failure      string
		status       int
		codes        []any
		wantErr      error
		wantRows     []AccessHealth
		wantPathPart string
	}{
		{name: "app_401", step: "inventory", read: "apps", failure: "status", status: 401, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "app_403", step: "inventory", read: "apps", failure: "status", status: 403, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "app_429", step: "inventory", read: "apps", failure: "status", status: 429, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "app_500", step: "inventory", read: "apps", failure: "status", status: 500, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "app_response", step: "inventory", read: "apps", failure: "response", wantErr: errAccessHealthCF},
		{name: "policy_401", step: "inventory", read: "policies", failure: "status", status: 401, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "policy_403", step: "inventory", read: "policies", failure: "status", status: 403, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "policy_429", step: "inventory", read: "policies", failure: "status", status: 429, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "policies", step: "inventory", read: "policies", failure: "status", status: 500, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "organization_404", step: "inventory", read: "organization", failure: "status", status: 404, codes: []any{float64(7003)}, wantErr: errAccessHealthCF},
		{name: "tunnel_config_404", step: "tunnel_config", failure: "status", status: 404, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "tunnel_config", step: "tunnel_config", failure: "status", status: 503, codes: []any{float64(1000)}, wantErr: errAccessHealthCF},
		{name: "secret", step: "client", failure: "secret", wantErr: errAccessHealthCF},
		{name: "timeout", step: "inventory", read: "policies", failure: "timeout", wantErr: errAccessHealthCF},
		{name: "response", step: "inventory", read: "policies", failure: "response", wantErr: errAccessHealthCF},
		{name: "canceled", step: "inventory", read: "policies", failure: "canceled", wantErr: errAccessHealthCF},
		{name: "transport", step: "inventory", read: "policies", failure: "transport", wantErr: errAccessHealthCF},
		{name: "app_deleted", wantRows: []AccessHealth{{Hostname: "api.example.com", Problem: accessProblemNoApp}}, wantPathPart: "/access/apps/"},
		{name: "policy_deleted", wantRows: []AccessHealth{
			{Hostname: "api.example.com", Problem: accessProblemDetached},
			{Hostname: "api.example.com", Problem: accessProblemPolicyGone},
		}, wantPathPart: "/access/policies/"},
		{name: "healthy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", "api.example.com"))
			f.applyIngress("apply", m)
			if op := f.deploy("protected", "api", apiFirst, m); op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
			app := liveApps(t, f)["api.example.com"]
			appID := app.ID
			policyID := livePolicy(t, f, "family").ID
			tunnelID := f.tunnel().ID

			var buf bytes.Buffer
			f.ctrl.Log = slog.New(slog.NewJSONHandler(&buf, nil))

			var reqMu sync.Mutex
			var requests []string
			intercept := func(r *http.Request) (*http.Response, error) { return nil, nil }

			switch tc.name {
			case "app_401", "app_403", "app_429", "app_500":
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/apps/"+appID, tc.status)
			case "app_response":
				intercept = func(r *http.Request) (*http.Response, error) {
					if strings.HasSuffix(r.URL.Path, "/access/apps/"+appID) {
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(ingressToken)), Header: make(http.Header)}, nil
					}
					return nil, nil
				}
			case "policy_401", "policy_403", "policy_429", "policies":
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/policies/"+policyID, tc.status)
			case "organization_404":
				f.cf.SetOrganization("", "")
			case "tunnel_config_404", "tunnel_config":
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/cfd_tunnel/"+tunnelID+"/configurations", tc.status)
			case "secret":
				if err := f.store.DeleteSecret(t.Context(), state.Actor{ID: "admin"}, ingressSecret); err != nil {
					t.Fatal(err)
				}
			case "timeout", "response", "canceled", "transport":
				intercept = func(r *http.Request) (*http.Response, error) {
					if strings.HasSuffix(r.URL.Path, "/access/policies/"+policyID) {
						switch tc.name {
						case "timeout":
							<-r.Context().Done()
							return nil, r.Context().Err()
						case "canceled":
							return nil, context.Canceled
						case "transport":
							return nil, errors.New("external diagnostic " + ingressToken)
						case "response":
							return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(ingressToken)), Header: make(http.Header)}, nil
						}
					}
					return nil, nil
				}
			case "app_deleted":
				if !f.cf.DeleteAccessApp(appID) {
					t.Fatalf("failed to delete app %s", appID)
				}
			case "policy_deleted":
				other, err := f.api.CreateAccessPolicy(t.Context(), ingressAccount, cloudflare.AccessPolicySpec{
					Name:     "other",
					Decision: "allow",
					Include:  []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}},
				})
				if err != nil {
					t.Fatal(err)
				}
				spec := cloudflare.AccessAppSpec{
					Name:                   app.Name,
					Type:                   app.Type,
					Destinations:           app.Destinations,
					AllowedIDPs:            app.AllowedIDPs,
					AutoRedirectToIdentity: true,
					SessionDuration:        app.SessionDuration,
					Policies:               []cloudflare.AccessPolicyLink{{ID: other.ID, Precedence: 1}},
				}
				if _, err := f.api.UpdateAccessApp(t.Context(), ingressAccount, appID, spec); err != nil {
					t.Fatal(err)
				}
				if err := f.api.DeleteAccessPolicy(t.Context(), ingressAccount, policyID); err != nil {
					t.Fatal(err)
				}
			}

			f.ctrl.CloudflareHTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				reqMu.Lock()
				requests = append(requests, r.Method+" "+r.URL.Path)
				reqMu.Unlock()
				if resp, err := intercept(r); resp != nil || err != nil {
					return resp, err
				}
				rec := httptest.NewRecorder()
				f.cf.Handler().ServeHTTP(rec, r)
				return rec.Result(), nil
			})}

			check := func(t *testing.T, ctx context.Context) {
				rows, err := f.ctrl.AccessHealth(ctx)
				if tc.wantErr == nil {
					if err != nil || !reflect.DeepEqual(rows, tc.wantRows) {
						t.Fatalf("health result = %+v (%v), want %+v (nil)", rows, err, tc.wantRows)
					}
				} else {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("health error %v, want %v", err, tc.wantErr)
					}
					if len(rows) != 0 {
						t.Fatalf("failed read reported rows %+v, want none", rows)
					}
				}
			}
			if tc.name == "timeout" {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					check(t, ctx)
				})
			} else {
				check(t, t.Context())
			}

			reqMu.Lock()
			gotReqs := slices.Clone(requests)
			reqMu.Unlock()
			for _, req := range gotReqs {
				if !strings.HasPrefix(req, "GET ") {
					t.Errorf("health check made non-GET request: %s", req)
				}
				if strings.HasSuffix(req, "/access/identity_providers") || strings.HasSuffix(req, "/access/policies") || strings.HasSuffix(req, "/access/apps") {
					t.Errorf("health check made collection request %s in %v", req, gotReqs)
				}
			}
			if tc.wantPathPart != "" {
				wantDetail := tc.wantPathPart + policyID
				if tc.name == "app_deleted" {
					wantDetail = tc.wantPathPart + appID
				}
				if !slices.ContainsFunc(gotReqs, func(req string) bool { return strings.HasSuffix(req, wantDetail) }) {
					t.Errorf("requests %v did not include detail path %s", gotReqs, wantDetail)
				}
			}

			for _, forbidden := range []string{appID, policyID, tunnelID, "injected failure", "Could not route"} {
				if strings.Contains(buf.String(), forbidden) {
					t.Errorf("log contains forbidden value %q: %s", forbidden, buf.String())
				}
			}
			records := accessLogRecords(t, &buf)
			if tc.wantErr == nil {
				if len(records) != 0 {
					t.Fatalf("unexpected logs %+v", records)
				}
				return
			}
			if len(records) != 1 {
				t.Fatalf("got %d records, want exactly one: %s", len(records), buf.String())
			}
			r := records[0]
			for key, want := range map[string]any{"msg": "Access health check could not read Cloudflare", "level": "WARN", "step": tc.step, "failure": tc.failure} {
				if r[key] != want {
					t.Errorf("%s = %v, want %v", key, r[key], want)
				}
			}
			if tc.read != "" && r["read"] != tc.read {
				t.Errorf("read = %v, want %s", r["read"], tc.read)
			}
			if tc.read == "" && r["read"] != nil {
				t.Errorf("unexpected read %v", r["read"])
			}
			if ms, ok := r["elapsed_ms"].(float64); !ok || ms < 0 {
				t.Errorf("elapsed_ms = %v", r["elapsed_ms"])
			}
			if tc.failure == "status" {
				if r["status"] != float64(tc.status) || !reflect.DeepEqual(r["codes"], tc.codes) {
					t.Errorf("status/codes %+v, want status=%d codes=%v", r, tc.status, tc.codes)
				}
			} else if r["status"] != nil || r["codes"] != nil {
				t.Errorf("non-status has status/codes %+v", r)
			}
			if tc.name == "timeout" {
				if r["elapsed_ms"] != float64(1000) || r["deadline_ms"] != float64(0) {
					t.Errorf("timeout timing %+v", r)
				}
			} else if _, ok := r["deadline_ms"]; ok {
				t.Errorf("unexpected deadline %+v", r)
			}
		})
	}
}

func TestGlobalSessionLogsWhyItIsUnavailable(t *testing.T) {
	for _, name := range []string{"read_failed", "session_duration_missing", "available"} {
		t.Run(name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api")
			f.applyIngress("apply", protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", "api.example.com")))
			var buf bytes.Buffer
			f.ctrl.Log = slog.New(slog.NewJSONHandler(&buf, nil))
			switch name {
			case "read_failed":
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/organizations", 500)
			case "session_duration_missing":
				f.cf.SetOrganization("fixture.cloudflareaccess.com", "")
			case "available":
				f.cf.SetOrganization("fixture.cloudflareaccess.com", "24h")
			}
			status, err := f.ctrl.IngressStatus(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			records := accessLogRecords(t, &buf)
			if name == "available" {
				if status.GlobalSession != "24h" || len(records) != 0 {
					t.Fatalf("available session %s, logs %+v", status.GlobalSession, records)
				}
				return
			}
			if status.GlobalSession != "unavailable" {
				t.Errorf("session %s, want unavailable", status.GlobalSession)
			}
			if len(records) != 1 {
				t.Fatalf("got %d records, want exactly one: %s", len(records), buf.String())
			}
			r := records[0]
			if r["msg"] != "global Access session unavailable" || r["reason"] != name || r["level"] != "WARN" {
				t.Errorf("record %+v", r)
			}
			if name == "read_failed" && (r["failure"] != "status" || r["status"] != float64(500) || !reflect.DeepEqual(r["codes"], []any{float64(1000)})) {
				t.Errorf("failure attributes %+v", r)
			}
			if name == "session_duration_missing" && (r["failure"] != nil || r["status"] != nil || r["codes"] != nil) {
				t.Errorf("missing duration has request failure %+v", r)
			}
		})
	}
}
