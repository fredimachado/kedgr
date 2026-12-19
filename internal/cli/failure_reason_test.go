package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/state"
)

func TestHistoryAndDiagnosticsOfFailureWithoutPublicReason(t *testing.T) {
	for _, tc := range []struct{ name, storedError, reason, publicError string }{
		{"fixed error", "image inspection failed", "", "image inspection failed"},
		{"private error", "private Docker response sentinel", "", "operation failed"},
		{"rejected reason", "private Docker response sentinel", "private\nreason", "operation failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEDGR_TOKEN_STORE", "none")
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			key := filepath.Join(dir, "key")
			if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
				t.Fatal(err)
			}
			if err := state.CopyTestDatabase(dir); err != nil {
				t.Fatal(err)
			}
			s, err := state.OpenForTest(dir, key, "dev")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			ctx := context.Background()
			op, _, err := s.Admit(ctx, state.Admission{RequestID: "failure", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Finish(ctx, op.ID, state.Outcome{State: "failed", Err: tc.storedError, Reason: tc.reason}); err != nil {
				t.Fatal(err)
			}
			token := "bty.demo.dev." + strings.Repeat("c", 64)
			handler := agent.NewDeploymentHandler(agent.Config{Project: "demo", Environment: "dev", Tokens: []agent.Token{{Digest: agent.Digest(token), Scope: "deploy"}}}, nil, nil, &deploy.Controller{Store: s})
			server := httptest.NewServer(handler)
			t.Cleanup(server.Close)
			cfg := diagnosticsConfig(t, server.URL)
			t.Setenv("KEDGR_TEST_TOKEN", token)
			for _, asJSON := range []bool{false, true} {
				var out, errs bytes.Buffer
				args := []string{"history", "web", "-e", "dev", "--config", cfg}
				if asJSON {
					args = append(args, "--json")
				}
				if code := Run(args, &out, &errs); code != 0 {
					t.Fatalf("history exit %d: %s", code, errs.String())
				}
				if !strings.Contains(out.String(), "failed") || strings.Contains(out.String(), "reason") || strings.Contains(out.String(), "error") || strings.Contains(out.String(), "private") || strings.Contains(out.String(), tc.publicError) {
					t.Fatalf("history should expose the lost reason without leaking Err: %s", out.String())
				}
				t.Logf("history json=%t: %s", asJSON, out.String())
			}
			r := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/dev/operations/"+op.ID, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var public api.Operation
			if err := json.Unmarshal(w.Body.Bytes(), &public); err != nil || w.Code != 200 || public.Error != tc.publicError || public.Reason != "" {
				t.Fatalf("operation mapping: HTTP %d %s: %v", w.Code, w.Body.String(), err)
			}
			var out, errs bytes.Buffer
			if code := Run([]string{"diagnostics", op.ID, "-e", "dev", "--config", cfg}, &out, &errs); code != 1 || !strings.Contains(out.String()+errs.String(), "no diagnostics for this operation") {
				t.Fatalf("diagnostics: stdout=%q stderr=%q exit=%d", out.String(), errs.String(), code)
			}
			t.Logf("diagnostics: %s%s", out.String(), errs.String())
		})
	}
}
