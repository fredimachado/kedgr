package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestAccessCLIOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	for _, jsonOutput := range []bool{false, true} {
		name := "access-status"
		if jsonOutput {
			name += "-json"
		}
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/demo/environments/dev/ingress/status" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				fmt.Fprint(w, `{"configured":true,"access_session":"168h","global_session":"24h","global_session_shorter":true,"routes":[{"hostname":"app.example.com","app":"app","role":"web","access":"family","access_session":"168h"}]}`)
			}))
			defer srv.Close()
			args := []string{"ingress", "status", "-e", "dev", "--config", ingressCLIConfig(t, srv.URL)}
			if jsonOutput {
				args = append(args, "--json")
			}
			code, out, errs := runCLI(args...)
			if code != 0 || errs != "" {
				t.Fatalf("exit %d: %s", code, errs)
			}
			checkGolden(t, filepath.Join("testdata", name+".golden"), out, *updateGolden)
		})
	}
	for name, decision := range map[string]string{
		"access-public":   accessPublic,
		"access-takeover": "api.example.com: Kedgr will take over the existing Access application, update it in place, mark it as Kedgr's and delete it when the hostname is removed; api.example.com becomes protected by access policy family (session 168h)",
	} {
		t.Run(name, func(t *testing.T) {
			encoded, err := json.Marshal(decision)
			if err != nil {
				t.Fatal(err)
			}
			plan := fmt.Sprintf(`{"app":"api","image":%q,"tag":"stable","roles":["web"],"ingress":%s,"diff":{"changes":[{"area":"ingress","change":"~ api.example.com changes access"}]}}`, fieldDiffImage, accessIngress("api", string(encoded)))
			agent := &selectionAgent{policy: `{"project":"demo","environment":"dev","protected":true,"effective_protected":true}`, resolved: fmt.Sprintf(`{"image":%q,"tag":"stable"}`, fieldDiffImage), plan: plan}
			code, out, errs := runSelection(t, agent, "protected: true\n"+versionsManifest, "--version", "stable", "--dry-run")
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errs)
			}
			checkGolden(t, filepath.Join("testdata", name+".golden"), out, *updateGolden)
		})
	}
	t.Run("access-token-guide", func(t *testing.T) {
		checkGolden(t, filepath.Join("testdata", "access-token-guide.golden"), guideText(cloudflareGuide("CF_API_TOKEN", "kedgr-example-env", true, true)), *updateGolden)
	})
	t.Run("access-doctor", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"checks":[{"name":"ingress_access","ok":false,"critical":true,"detail":"app.example.com: no Access application"}]}`)
		}))
		defer srv.Close()
		code, out, _ := runCLI("doctor", "-e", "dev", "--config", ingressCLIConfig(t, srv.URL))
		if code != 1 {
			t.Fatalf("doctor exit %d, want critical failure", code)
		}
		checkGolden(t, filepath.Join("testdata", "access-doctor.golden"), out, *updateGolden)
	})
}
