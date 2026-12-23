package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
)

// TestIngressAccountOutput checks that every view of an ingress plan names the account and where it came from.
func TestIngressAccountOutput(t *testing.T) {
	plans := map[string]api.DeployPlan{}
	for _, source := range []string{"manifest", "credential", "applied_ingress"} {
		plans[source] = api.DeployPlan{App: "ingress", Roles: []string{}, Ingress: &api.IngressPlan{Tunnel: "demo-dev", AccountID: "acct", AccountSource: source}}
	}
	plans["unchanged"] = api.DeployPlan{App: "ingress", Roles: []string{}, Ingress: &api.IngressPlan{Tunnel: "demo-dev", ConnectorUnchanged: true, AccountID: "acct", AccountSource: "applied_ingress"}}
	plans["removal"] = api.DeployPlan{App: "ingress", Roles: []string{}, Ingress: &api.IngressPlan{Tunnel: "demo-dev", RemoveConnector: true, AccountID: "acct", AccountSource: "applied_ingress"}}
	created := time.Date(2026, 11, 16, 11, 58, 30, 0, time.UTC)

	for name, plan := range plans {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(plan)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(raw) //nolint:errcheck // The client sees a cut answer as a failure.
			}))
			defer server.Close()
			args := []string{"ingress", "apply", "-e", "dev", "--config", ingressCLIConfig(t, server.URL), "--manifest-dir", secretManifestDir(t, ingressKedgrYML), "--dry-run"}
			var out, errs bytes.Buffer
			if code := Run(args, &out, &errs); code != 0 {
				t.Fatalf("exit %d: %s", code, errs.String())
			}
			for _, want := range []string{"account_id: acct\n", "account_source: " + plan.Ingress.AccountSource + "\n"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("the dry run lacks %q:\n%s", want, out.String())
				}
			}
			out.Reset()
			var got api.DeployPlan
			if code := Run(append(args, "--json"), &out, &errs); code != 0 || json.Unmarshal(out.Bytes(), &got) != nil || got.Ingress == nil ||
				got.Ingress.AccountID != "acct" || got.Ingress.AccountSource != plan.Ingress.AccountSource {
				t.Errorf("exit %d, the JSON dry run lost the account:\n%s", code, out.String())
			}

			rows, err := json.Marshal([]api.ApprovalInfo{{ID: "ap1", Actor: "claude", Kind: "ingress", Summary: "ingress apply", Plan: raw, Created: created, Expires: created.Add(15 * time.Minute), Status: "pending"}})
			if err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if code := printApprovals(&out, &errs, rows, false, false); code != 0 {
				t.Fatalf("exit %d: %s", code, errs.String())
			}
			if want := "\nap1: changes of ingress\n  Cloudflare account acct (" + plan.Ingress.AccountSource + ")\n"; !strings.HasSuffix(out.String(), want) {
				t.Errorf("approvals lack the account; want the suffix\n%s\ngot\n%s", want, out.String())
			}
		})
	}

	t.Run("control characters", func(t *testing.T) {
		raw, err := json.Marshal(api.DeployPlan{App: "ingress", Ingress: &api.IngressPlan{AccountID: "acct\x1b[2J", AccountSource: "cred\nential"}})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := json.Marshal([]api.ApprovalInfo{{ID: "ap1", Plan: raw, Created: created, Status: "approved"}})
		if err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		if code := printApprovals(&out, &errs, rows, false, false); code != 0 {
			t.Fatalf("exit %d: %s", code, errs.String())
		}
		if want := "  Cloudflare account " + terminalSafe("acct\x1b[2J") + " (" + terminalSafe("cred\nential") + ")\n"; !strings.HasSuffix(out.String(), want) || strings.Contains(out.String(), "\x1b[2J") {
			t.Errorf("approvals %q, want the suffix %q", out.String(), want)
		}
	})
}
