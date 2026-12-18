package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/deploy"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func TestAccessRefusalsReachOperators(t *testing.T) {
	for _, text := range []string{
		"Cloudflare Zero Trust needs a team name; set up Zero Trust for this account",
		"Cloudflare Access needs Apps and Policies Edit permission",
		"Cloudflare Access needs Organizations, Identity Providers, and Groups Edit permission",
		"Cloudflare Access is unavailable",
		"Cloudflare Access configuration conflicts with this hostname",
		"Cloudflare Access update failed",
		"Cloudflare Access token revocation failed",
	} {
		if got := safeOperationError(state.Operation{Err: text}); got != text {
			t.Errorf("%q hidden: %q", text, got)
		}
	}
}

// TestAccessCredentialsNeverEscape checks the agent half: an ingress apply whose Access read Cloudflare refuses with a
// hostile message, or cannot answer, ends with a fixed public error, and neither the API token, the operator's bearer,
// the provider's text nor the API URL reaches a response, an event or the fake's snapshot.
func TestAccessCredentialsNeverEscape(t *testing.T) {
	const (
		tokenSentinel    = "cf-token-sentinel-agent-41c2"
		providerSentinel = "provider-body-sentinel-agent-7e90"
		urlSentinel      = "url-sentinel-agent-2b6d"
	)
	bearer := "bty.demo.lab." + strings.Repeat("e", 64)
	for _, tc := range []struct {
		name, want string
		answer     func(http.ResponseWriter)
	}{
		{"refused with a provider message", "Cloudflare Access needs Apps and Policies Edit permission", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"` + providerSentinel + ` ` + tokenSentinel + ` ` + bearer + `"}],"result":null}`))
		}},
		{"transport failure", "Cloudflare Access is unavailable", func(w http.ResponseWriter) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = conn.(net.Conn).Close()
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openIngressStore(t)
			ctx := context.Background()
			if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(tokenSentinel)); err != nil {
				t.Fatal(err)
			}
			seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-api", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			release := &state.Release{App: "api", Digest: "digest-api", Manifest: json.RawMessage(`{}`), Bindings: []state.Binding{{App: "api", Role: "web", Unit: 1, Name: "demo-lab-api-web", ServiceID: "svc-1"}}}
			if err = s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: release}); err != nil {
				t.Fatal(err)
			}
			fake := cftest.New(tokenSentinel, "acct")
			fake.AddZone("example.com")
			handler := fake.Handler()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := strings.TrimPrefix(r.URL.Path, "/"+urlSentinel)
				if path == "/client/v4/accounts/acct/access/policies" {
					tc.answer(w)
					return
				}
				r.URL.Path = path
				handler.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			engine1 := planEngine{}
			ctrl := &deploy.Controller{Engine: engine1, Hosts: hostOf(engine1), Store: s, Project: "demo", Environment: "lab", CloudflareURL: srv.URL + "/" + urlSentinel + "/client/v4"}
			cfg := Config{Project: "demo", Environment: "lab", Tokens: []Token{{Digest: Digest(bearer), Scope: "admin"}}}
			h := NewDeploymentHandler(cfg, nil, nil, ctrl)
			var seen strings.Builder
			call := func(method, path string, body []byte) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, "/v1/projects/demo/environments/lab/"+path, strings.NewReader(string(body)))
				r.Header.Set("Authorization", "Bearer "+bearer)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				seen.WriteString(w.Body.String())
				return w
			}
			m, err := manifest.DecodeJSON([]byte(`{"project":"demo","network":"overlay","ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:` + strings.Repeat("c", 64) + `","access":{"login":["onetimepin"],"policies":{"family":{"emails":["a@example.com"]}}}}},"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"port":8080,"hostnames":["api.example.com"],"access":"family"}}}}}`))
			if err != nil {
				t.Fatal(err)
			}
			for _, dry := range []bool{true, false} {
				body, err := json.Marshal(api.DeployRequest{Manifest: *m, RequestID: "access-apply-" + map[bool]string{true: "dry", false: "real"}[dry], DryRun: dry})
				if err != nil {
					t.Fatal(err)
				}
				w := call("POST", "ingress/apply", body)
				if dry {
					if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
						t.Fatalf("dry run: %d %s", w.Code, w.Body.String())
					}
					continue
				}
				var accepted struct {
					ID string `json:"operation_id"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != http.StatusAccepted || accepted.ID == "" {
					t.Fatalf("admission: %d %s %v", w.Code, w.Body.String(), err)
				}
				drain, cancel := context.WithTimeout(ctx, 2*time.Minute)
				err = ctrl.Drain(drain)
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				var op api.Operation
				if w := call("GET", "operations/"+accepted.ID, nil); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &op) != nil || op.State != "failed" || op.Error != tc.want {
					t.Fatalf("operation: %d %s", w.Code, w.Body.String())
				}
				if w := call("GET", "operations/"+accepted.ID+"/events", nil); w.Code != http.StatusOK {
					t.Fatalf("events: %d %s", w.Code, w.Body.String())
				}
				stored, err := s.EventsAfter(ctx, accepted.ID, 0, 1000)
				if err != nil {
					t.Fatal(err)
				}
				for _, ev := range stored {
					seen.Write(ev.Data)
				}
			}
			snapshot, err := json.Marshal(fake.Snapshot())
			if err != nil {
				t.Fatal(err)
			}
			seen.Write(snapshot)
			for _, sentinel := range []string{tokenSentinel, bearer, providerSentinel, urlSentinel} {
				if strings.Contains(seen.String(), sentinel) {
					t.Errorf("%s escaped into a response, an event or the fake's snapshot", sentinel)
				}
			}
			for _, w := range fake.Snapshot().Writes {
				t.Errorf("failed preflight changed Cloudflare: %+v", w)
			}
		})
	}
}
