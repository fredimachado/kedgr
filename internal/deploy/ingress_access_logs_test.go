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
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
	for _, name := range []string{"policies", "timeout", "tunnel_config", "secret", "response", "canceled", "transport", "healthy"} {
		t.Run(name, func(t *testing.T) {
			f := newIngressFixture(t)
			m := protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com"]}}`, ""), imageApp("api", "family", "api.example.com"))
			f.applyIngress("apply", m)
			if op := f.deploy("protected", "api", apiFirst, m); op.State != "succeeded" {
				t.Fatalf("deploy %s: %s", op.State, op.Err)
			}
			var buf bytes.Buffer
			f.ctrl.Log = slog.New(slog.NewJSONHandler(&buf, nil))
			step, read, failure := "inventory", "policies", "status"
			status := 500
			switch name {
			case "policies":
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/policies", 500)
			case "tunnel_config":
				f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/cfd_tunnel/"+f.tunnel().ID+"/configurations", 503)
				step, read, status = "tunnel_config", "", 503
			case "secret":
				if err := f.store.DeleteSecret(t.Context(), state.Actor{ID: "admin"}, ingressSecret); err != nil {
					t.Fatal(err)
				}
				step, read, failure = "client", "", "secret"
			case "timeout", "response", "canceled", "transport":
				failure = name
				f.ctrl.CloudflareHTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if strings.HasSuffix(r.URL.Path, "/access/policies") {
						switch name {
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
					rec := httptest.NewRecorder()
					f.cf.Handler().ServeHTTP(rec, r)
					return rec.Result(), nil
				})}
			}
			check := func(t *testing.T, ctx context.Context) {
				rows, err := f.ctrl.AccessHealth(ctx)
				if name == "healthy" {
					if err != nil || len(rows) != 0 {
						t.Fatalf("healthy result %+v: %v", rows, err)
					}
				} else if !errors.Is(err, errAccessHealthCF) {
					t.Fatalf("health error %v, want %v", err, errAccessHealthCF)
				}
			}
			if name == "timeout" {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					check(t, ctx)
				})
			} else {
				check(t, t.Context())
			}
			records := accessLogRecords(t, &buf)
			if name == "healthy" {
				if len(records) != 0 {
					t.Fatalf("healthy logs %+v", records)
				}
				return
			}
			if len(records) != 1 {
				t.Fatalf("got %d records, want exactly one: %s", len(records), buf.String())
			}
			r := records[0]
			for key, want := range map[string]any{"msg": "Access health check could not read Cloudflare", "level": "WARN", "step": step, "failure": failure} {
				if r[key] != want {
					t.Errorf("%s = %v, want %v", key, r[key], want)
				}
			}
			if read != "" && r["read"] != read {
				t.Errorf("read = %v, want %s", r["read"], read)
			}
			if read == "" && r["read"] != nil {
				t.Errorf("unexpected read %v", r["read"])
			}
			if ms, ok := r["elapsed_ms"].(float64); !ok || ms < 0 {
				t.Errorf("elapsed_ms = %v", r["elapsed_ms"])
			}
			if failure == "status" {
				if r["status"] != float64(status) || !reflect.DeepEqual(r["codes"], []any{float64(1000)}) {
					t.Errorf("status/codes %+v", r)
				}
			} else if r["status"] != nil || r["codes"] != nil {
				t.Errorf("non-status has status/codes %+v", r)
			}
			if name == "timeout" {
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
