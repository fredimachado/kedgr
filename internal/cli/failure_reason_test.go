package cli

import (
	"bytes"
	"context"
	"database/sql"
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
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestHistoryAndDiagnosticsOfFailure(t *testing.T) {
	for _, tc := range []struct{ name, storedError, reason, publicError, publicReason string }{
		{"step reason", "image inspection failed", "deploy failed before the rollout: image inspection", "image inspection failed", "deploy failed before the rollout: image inspection"},
		{"old fixed error", "image inspection failed", "", "image inspection failed", "image inspection failed"},
		{"old private error", "private Docker response sentinel", "", "operation failed", "operation failed"},
		{"rejected reason", "private Docker response sentinel", "private\nreason", "operation failed", "operation failed"},
		{"old empty error", "", "", "", "operation failed"},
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
			if tc.name == "step reason" {
				rec := reason.RecordOf(reason.Fixed(reason.ImageInspectionFailed), reason.Fixed(reason.DeployImageInspect))
				if err := s.Finish(ctx, op.ID, state.Outcome{State: "failed", Public: rec}); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := s.Finish(ctx, op.ID, state.Outcome{State: "failed"}); err != nil {
					t.Fatal(err)
				}
				db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
				if err != nil {
					t.Fatal(err)
				}
				_, err = db.ExecContext(ctx, `UPDATE operations SET error=?, reason=?, reason_meta=NULL WHERE id=?`, tc.storedError, tc.reason, op.ID)
				closeErr := db.Close()
				if err != nil || closeErr != nil {
					t.Fatalf("legacy row update: %v / %v", err, closeErr)
				}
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
				if !strings.Contains(out.String(), tc.publicReason) || strings.Contains(out.String(), "private") {
					t.Errorf("history json=%t: want reason %q without private text: %s", asJSON, tc.publicReason, out.String())
				}
				if asJSON {
					var rows []api.HistoryEntry
					if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 1 || rows[0].OperationID != op.ID || rows[0].State != "failed" || rows[0].Reason != tc.publicReason {
						t.Errorf("history JSON: %s: %v", out.String(), err)
					}
				}
				t.Logf("history json=%t: %s", asJSON, out.String())
			}
			r := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/dev/operations/"+op.ID, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var public api.Operation
			if err := json.Unmarshal(w.Body.Bytes(), &public); err != nil || w.Code != 200 || public.Error != tc.publicError || public.Reason != tc.publicReason || strings.Contains(w.Body.String(), "private") {
				t.Errorf("operation mapping: HTTP %d %s: %v", w.Code, w.Body.String(), err)
			}
			for _, asJSON := range []bool{false, true} {
				var out, errs bytes.Buffer
				args := []string{"diagnostics", op.ID, "-e", "dev", "--config", cfg}
				if asJSON {
					args = append(args, "--json")
				}
				if code := Run(args, &out, &errs); code != 0 || !strings.Contains(out.String(), tc.publicReason) || strings.Contains(out.String()+errs.String(), "private") {
					t.Errorf("diagnostics json=%t: stdout=%q stderr=%q exit=%d", asJSON, out.String(), errs.String(), code)
				}
				if asJSON {
					var report api.Diagnostics
					if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.OperationID != op.ID || report.Reason != tc.publicReason || report.Diagnostics == nil || len(report.Diagnostics) != 0 {
						t.Errorf("reason-only diagnostics JSON: %s: %v", out.String(), err)
					}
				}
				t.Logf("diagnostics json=%t: %s%s", asJSON, out.String(), errs.String())
			}
		})
	}
}
