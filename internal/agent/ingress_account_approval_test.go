package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// TestIngressApprovalPinsAccount checks that an approval runs an ingress apply only in the account, and from the source,
// that the person saw, also when both accounts are stored secrets and the plan shows them the same.
func TestIngressApprovalPinsAccount(t *testing.T) {
	m, err := manifest.DecodeJSON([]byte(`{"project":"demo","network":"overlay","ingress":{"cloudflare":{"api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:` +
		strings.Repeat("c", 64) + `"}},"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"port":8080}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	request := func(dry bool) string {
		return string(mustJSON(t, api.DeployRequest{Manifest: *m, RequestID: "account-apply", DryRun: dry}))
	}
	// serve points the agent at an account that holds the environment's tunnel. Every account gives it the same ID.
	serve := func(t *testing.T, f *approvalFixture, account string) (zone, tunnel string) {
		t.Helper()
		fake := cftest.New(ingressTestCFToken, account)
		zone, tunnel = fake.AddZone("example.com"), fake.AddTunnel("demo-lab", true)
		srv := httptest.NewServer(fake.Handler())
		t.Cleanup(srv.Close)
		f.ctrl.CloudflareURL = srv.URL + "/client/v4"
		return zone, tunnel
	}
	apply := func(t *testing.T, f *approvalFixture, requestID, account, tunnel string) {
		t.Helper()
		op, _, err := f.s.Admit(t.Context(), state.Admission{RequestID: requestID, ActorID: "human", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = f.s.SetIngress(t.Context(), op.ID, state.IngressState{AccountID: account, APITokenSecret: "CF_TOKEN", TunnelID: tunnel, TunnelName: "demo-lab", DNS: true}); err != nil {
			t.Fatal(err)
		}
		if err = f.s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
	}
	otherAccount := func(t *testing.T, f *approvalFixture, _ string) {
		t.Helper()
		_, tunnel := serve(t, f, "other")
		apply(t, f, "seed-other", "other", tunnel)
	}
	for _, tc := range []struct {
		name               string
		change             func(t *testing.T, f *approvalFixture, zone string)
		wantID, wantSource string
		want               int
		shown              string // the account the held plan shows
	}{
		{"unchanged", func(*testing.T, *approvalFixture, string) {}, "acct", "applied_ingress", http.StatusAccepted, "acct"},
		{"unchanged, account hidden", func(*testing.T, *approvalFixture, string) {}, "acct", "applied_ingress", http.StatusAccepted, "[redacted]"},
		{"source changed", func(t *testing.T, f *approvalFixture, zone string) {
			installManagedCloudflareSecret(t, f.s, "CF_TOKEN", "acct", []string{zone}, ingressTestCFToken)
		}, "acct", "credential", http.StatusConflict, "acct"},
		{"account changed", otherAccount, "other", "applied_ingress", http.StatusConflict, "acct"},
		{"account changed, both hidden", otherAccount, "other", "applied_ingress", http.StatusConflict, "[redacted]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, true, nil)
			f.ctrl.StateDir = f.dir
			// An approved run fails at its first Docker call: what it would do is not what this test checks.
			f.ctrl.Engine, f.ctrl.Hosts = gateEngine{}, hostOf(gateEngine{})
			t.Cleanup(func() { drainApprovalController(t, f.ctrl) })
			if err := f.s.PutSecret(t.Context(), state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(ingressTestCFToken)); err != nil {
				t.Fatal(err)
			}
			if tc.shown == "[redacted]" {
				for name, account := range map[string]string{"CF_ACCOUNT": "acct", "CF_OTHER_ACCOUNT": "other"} {
					if err := f.s.PutSecret(t.Context(), state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: name}, []byte(account)); err != nil {
						t.Fatal(err)
					}
				}
			}
			zone, tunnel := serve(t, f, "acct")
			apply(t, f, "seed-acct", "acct", tunnel)

			h := f.hold(http.MethodPost, "/ingress/apply", apAgentAdmin, request(false))
			var before, after api.DeployPlan
			if err := json.Unmarshal(h.Plan, &before); err != nil || before.Ingress == nil || before.Ingress.AccountID != tc.shown || before.Ingress.AccountSource != "applied_ingress" {
				t.Fatalf("held plan %s, want %s from applied_ingress", h.Plan, tc.shown)
			}
			tc.change(t, f, zone)
			dry := f.call(http.MethodPost, "/ingress/apply", apAdminToken, request(true))
			if err := json.Unmarshal(dry.Body.Bytes(), &after); err != nil || dry.Code != http.StatusOK || after.Ingress == nil || after.Ingress.AccountID != tc.wantID || after.Ingress.AccountSource != tc.wantSource {
				t.Fatalf("plan at approval %d %s, want %s from %s", dry.Code, dry.Body.String(), tc.wantID, tc.wantSource)
			}
			// Nothing but the account and its source tells the two plans apart.
			after.Ingress.AccountID, after.Ingress.AccountSource = before.Ingress.AccountID, before.Ingress.AccountSource
			if !sameJSON(t, mustJSON(t, before), mustJSON(t, after)) {
				t.Fatalf("the change reached more than the account:\n%s\n%s", h.Plan, dry.Body.String())
			}

			w := f.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, "")
			if w.Code != tc.want {
				t.Fatalf("approve: %d %s, want %d", w.Code, w.Body.String(), tc.want)
			}
			_, err := f.s.OperationForRequest(t.Context(), "account-apply")
			if tc.want == http.StatusConflict {
				if !strings.Contains(w.Body.String(), "the plan changed since it was requested; ask for a new request") || f.status(h.ID) != "failed" {
					t.Errorf("approve: %s, status %s", w.Body.String(), f.status(h.ID))
				}
				if err == nil {
					t.Error("the refused request ran")
				}
				return
			}
			if err != nil {
				t.Fatalf("no operation for the approved request: %v", err)
			}
			if again := f.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, ""); again.Code == http.StatusAccepted {
				t.Fatalf("a second approval ran again: %s", again.Body.String())
			}
		})
	}
}
