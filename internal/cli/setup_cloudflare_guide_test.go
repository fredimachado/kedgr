package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
	"kedgr/internal/setup"
)

type setupCloudflareReportFixture struct {
	guide   *cloudflareGuideFixture
	flags   setupFlags
	from    setupFrom
	report  setupReport
	session *setup.Session
	runner  *setupServer
	ssh     *bytes.Buffer
}

func newSetupCloudflareReportFixture(t *testing.T, saved bool) *setupCloudflareReportFixture {
	t.Helper()
	g := newCloudflareGuideFixture(t, saved)
	m, err := manifest.Load(g.dir, "prod")
	if err != nil {
		t.Fatal(err)
	}
	from, err := setupSettings(g.dir, "prod", "", "", false, m)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(cliConfigAgentURL(t, g.cfg))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	commands := []string{"printf setup-fixture"}
	runner := &setupServer{target: "ops@fixture"}
	ssh := &bytes.Buffer{}
	return &setupCloudflareReportFixture{
		guide: g, from: from, runner: runner, ssh: ssh,
		flags:   setupFlags{env: "prod", dir: g.dir, dirGiven: true, config: g.cfg},
		report:  setupReport{Project: "shop", Environment: "prod", Target: "ops@fixture", OK: true, Steps: []setup.StepResult{{Step: "verify", Status: setup.StatusOK, Detail: "activated", Commands: &commands}}},
		session: &setup.Session{R: runner, Log: setupCommandLog(ssh, false), Token: "test-admin-token-shop-prod", TokenLive: true, TokenEnv: "KEDGR_SHOP_PROD_TOKEN", Opts: setup.Options{Project: "shop", Env: "prod", ListenIP: net.ParseIP(u.Hostname()), ListenPort: port}},
	}
}

func cliConfigAgentURL(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Projects map[string]struct {
			Environments map[string]struct {
				URL string `json:"url"`
			} `json:"environments"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Projects["shop"].Environments["prod"].URL
}

func (f *setupCloudflareReportFixture) run() (int, string, string) {
	var out, errs bytes.Buffer
	code := writeSetupReport(context.Background(), f.flags, f.from, f.report, f.session, &out, &errs)
	return code, out.String(), errs.String()
}

// Setup succeeds without a configuration location (cli_config is skipped). It cannot offer the sign-in then, and asks for
// the token at the hidden prompt.
func TestSetupCloudflareWithoutAConfigLocationAsksAtThePrompt(t *testing.T) {
	f := newSetupCloudflareReportFixture(t, false)
	manual := cftest.New("manual-token", "acct-shop")
	manual.AddZone("example.com")
	srv := httptest.NewServer(manual.Handler())
	t.Cleanup(srv.Close)
	t.Setenv(cloudflareURLEnv, srv.URL+"/client/v4")
	reads := fakeTerminalLines(t, "manual-token")
	f.flags.config = ""
	for _, name := range []string{agentclient.ConfigEnv, "APPDATA", "XDG_CONFIG_HOME", "HOME"} {
		t.Setenv(name, "")
	}
	code, out, errs := f.run()
	f.guide.agent.mu.Lock()
	defer f.guide.agent.mu.Unlock()
	if code != 0 || reads.Load() != 1 || len(f.guide.agent.secretPosts) != 1 || !strings.Contains(out, "stored CF_TOKEN") || strings.Contains(out+errs, "Sign in with Cloudflare") {
		t.Fatalf("exit %d reads %d posts %d: %s%s", code, reads.Load(), len(f.guide.agent.secretPosts), out, errs)
	}
}

func TestSetupCloudflareUsesActivatedTarget(t *testing.T) {
	for _, saved := range []bool{false, true} {
		t.Run(strconv.FormatBool(saved), func(t *testing.T) {
			f := newSetupCloudflareReportFixture(t, saved)
			var wrong atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { wrong.Add(1); w.WriteHeader(403) }))
			t.Cleanup(other.Close)
			data := `{"projects":{"shop":{"environments":{"prod":{"url":"` + other.URL + `","token_env":"WRONG_SETUP_TOKEN"}}}}}`
			if err := os.WriteFile(f.guide.cfg, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("WRONG_SETUP_TOKEN", "wrong-target-admin")
			reads := fakeTerminalLines(t, "1")
			f.guide.afterInventory = func() {
				if err := os.WriteFile(filepath.Join(f.guide.dir, "kedgr.yml"), []byte("invalid: manifest\n"), 0600); err != nil {
					t.Error(err)
				}
			}
			code, out, errs := f.run()
			f.guide.agent.mu.Lock()
			installed := f.guide.agent.credential.Current != nil && f.guide.agent.credential.Current.AccountID == "acct-shop" && f.guide.agent.credential.SecretName == "CF_TOKEN"
			f.guide.agent.mu.Unlock()
			wantBrowsers := int32(1)
			if saved {
				wantBrowsers = 0
			}
			if code != 0 || !installed || wrong.Load() != 0 || reads.Load() != 1 || f.guide.browsers.Load() != wantBrowsers || !strings.Contains(out, "Cloudflare connected.") || strings.Contains(out, "set the secrets the manifest names:") || strings.Contains(out, "set the secrets still missing") {
				t.Fatalf("activated target not used: exit %d installed %v wrong %d reads %d browsers %d: %s%s", code, installed, wrong.Load(), reads.Load(), f.guide.browsers.Load(), out, errs)
			}
		})
	}
}

func TestSetupCloudflareLaterAndHeldNextSteps(t *testing.T) {
	for _, mode := range []string{"later", "held", "uncertain"} {
		t.Run(mode, func(t *testing.T) {
			f := newSetupCloudflareReportFixture(t, true)
			choice := "1"
			if mode == "later" {
				choice = "3"
			}
			reads := fakeTerminalLines(t, choice, "must-not-be-read")
			if mode == "held" {
				f.guide.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
					plan, _ := json.Marshal(api.SecretPlan{Name: *req.Name, Cloudflare: &api.CloudflareSecretPlan{Action: "install", AttemptID: req.Cloudflare.AttemptID, Candidate: req.Cloudflare.Candidate}})
					data, _ := json.Marshal(api.ApprovalHeld{ID: "0123456789abcdef0123456789abcdef", Expires: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Plan: plan})
					return 202, data
				}
			}
			if mode == "uncertain" {
				f.guide.agent.installErr = true
			}
			code, out, errs := f.run()
			if code != 0 || reads.Load() != 1 || !strings.Contains(out, "setup of shop/prod on ops@fixture: done") {
				t.Fatalf("optional guide changed activation success: %d reads %d: %s%s", code, reads.Load(), out, errs)
			}
			if mode == "later" {
				if !strings.Contains(out, "set the secrets still missing (CF_TOKEN):") {
					t.Fatal("later lost missing-token next step: " + out + errs)
				}
			} else {
				want := "held for approval:"
				if mode == "uncertain" {
					want = "uncertain"
				}
				if !strings.Contains(out+errs, want) || !strings.Contains(out, "kedgr cloudflare connect --context shop/prod --config "+shellDoubleQuote(f.guide.cfg)+" --resume") || !strings.Contains(out, "finish Cloudflare credential configuration:") || strings.Contains(out, "set the secrets the manifest names:") {
					t.Fatal("recovery lost or replaced by ordinary secret instructions: " + out + errs)
				}
			}
		})
	}
}

func testSetupCloudflareReportNoninteractiveCompatibility(t *testing.T) {
	for _, mode := range []string{"ci", "scripted", "redirected", "redirected-errors", "json", "dry-run", "remove", "failed-activation"} {
		t.Run(mode, func(t *testing.T) {
			f := newSetupCloudflareReportFixture(t, false)
			reads := fakeTerminalLines(t, "must-not-be-read")
			var out, errs bytes.Buffer
			switch mode {
			case "redirected-errors":
				cloudflareIsTTY = func(v any) bool { return v != &errs }
			case "ci":
				t.Setenv("CI", "true")
			case "scripted":
				hiddenInput = func() (func(context.Context) ([]byte, error), bool) { return nil, false }
			case "redirected":
				cloudflareIsTTY = func(v any) bool { return v != &out }
			case "json":
				f.flags.asJSON = true
			case "dry-run":
				f.flags.dry = true
				f.report.DryRun = true
			case "remove":
				f.flags.remove = true
				f.report.Remove = true
			case "failed-activation":
				f.report.OK = false
				f.report.Steps[0].Status = setup.StatusFailed
			}
			provider := cloudflareRuntimeProvider
			var runtimeCalls atomic.Int32
			cloudflareRuntimeProvider = func() (cloudflareRuntime, error) { runtimeCalls.Add(1); return provider() }
			before := len(f.guide.fake.Calls())
			code := writeSetupReport(context.Background(), f.flags, f.from, f.report, f.session, &out, &errs)
			want := 0
			if mode == "failed-activation" {
				want = 1
			}
			if code != want || reads.Load() != 0 || runtimeCalls.Load() != 0 || f.guide.browsers.Load() != 0 || len(f.guide.fake.Calls()) != before || strings.Contains(out.String()+errs.String(), "Sign in with Cloudflare") {
				t.Fatalf("automation prompted or authorized: %d reads %d runtime %d: %s%s", code, reads.Load(), runtimeCalls.Load(), out.String(), errs.String())
			}
		})
	}
}

func TestSetupCloudflareCredentialsNeverReachSetupDiagnostics(t *testing.T) {
	for _, mode := range []string{"provider", "candidate"} {
		t.Run(mode, func(t *testing.T) {
			f := newSetupCloudflareReportFixture(t, true)
			fakeTerminalLines(t, "1")
			const providerSentinel = "provider-credential-sentinel"
			var candidate string
			if mode == "provider" {
				cloudflareRuntimeProvider = func() (cloudflareRuntime, error) { return cloudflareRuntime{}, errors.New(providerSentinel) }
			} else {
				f.guide.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
					if req.Value != nil {
						candidate = *req.Value
					}
					b, _ := json.Marshal(api.Error{Code: "conflict", Message: "provider refused " + candidate})
					return 409, b
				}
			}
			code, out, errs := f.run()
			diagnostic, _ := json.Marshal(f.report)
			all := out + errs + string(diagnostic) + f.ssh.String()
			if len(f.runner.scripts) != 0 || len(f.runner.stdins) != 0 || f.ssh.Len() != 0 {
				t.Fatal("Cloudflare configuration ran SSH after activation")
			}
			if code != 0 || !strings.Contains(out, "setup of shop/prod on ops@fixture: done") || !strings.Contains(out, "admin token for shop/prod") || !strings.Contains(out+errs, "Sign in with Cloudflare") {
				t.Fatalf("setup success or admin-token reporting contract lost: exit %d", code)
			}
			if mode == "candidate" && candidate == "" {
				t.Fatal("candidate installation was not exercised")
			}
			if strings.Contains(all, providerSentinel) || candidate != "" && strings.Contains(all, candidate) {
				t.Fatal("Cloudflare credential reached setup diagnostics")
			}
			if strings.Contains(all, "fake-access-") || strings.Contains(all, "fake-refresh-") || strings.Contains(all, "fake-code-") {
				t.Fatal("OAuth credential reached setup diagnostics")
			}
		})
	}
}
