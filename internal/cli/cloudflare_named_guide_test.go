package cli

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare/cftest"
)

func TestCloudflareNamedSecretInputCompatibility(t *testing.T) {
	for _, mode := range []string{"lf", "crlf", "script", "multiline", "hidden-other-name", "existing", "redirected-output", "ci", "json", "dry-run", "registry", "no-manifest", "managed", "registry-password", "other-conflict", "redirected-errors", "inventory-failure", "inventory-incomplete", "later", "manual-choice", "sign-in"} {
		t.Run(mode, func(t *testing.T) {
			f := newCloudflareGuideFixture(t, false)
			manual := cftest.New("manual-token", "acct-shop")
			manual.AddZone("example.com")
			srv := httptest.NewServer(manual.Handler())
			t.Cleanup(srv.Close)
			t.Setenv(cloudflareURLEnv, srv.URL+"/client/v4")
			name := "CF_TOKEN"
			lines := []string{"manual-token"}
			var flags []string
			var pipe string
			wantCode, wantPosts, wantReads, wantInventory := 0, int32(1), int32(1), int32(1)
			wantChoice := false
			var out, errs bytes.Buffer
			switch mode {
			case "lf":
				pipe = "manual-token\n"
			case "crlf":
				pipe = "manual-token\r\n"
			case "script":
				pipe = "manual-token"
			case "multiline":
				pipe = "manual-token\nsecond\n"
				wantCode, wantPosts = 1, 0
			case "hidden-other-name":
				name = "OTHER_TOKEN"
			case "existing", "managed", "registry-password", "other-conflict":
				f.inventory = `[{"name":"CF_TOKEN"}]`
			case "redirected-output":
				cloudflareIsTTY = func(v any) bool { return v != &out }
			case "redirected-errors":
				cloudflareIsTTY = func(v any) bool { return v != &errs }
			case "ci":
				t.Setenv("CI", "true")
			case "json":
				flags = []string{"--json"}
			case "dry-run":
				flags = []string{"--dry-run"}
			case "registry":
				flags = []string{"--registry", "registry.example.com"}
			case "no-manifest":
				f.dir = t.TempDir()
			case "inventory-failure":
				f.inventoryStatus = 503
				wantCode, wantPosts, wantReads = 1, 0, 0
			case "inventory-incomplete":
				f.inventory = `[{"registry":""}]`
				wantCode, wantPosts, wantReads = 1, 0, 0
			case "later":
				lines = []string{"3"}
				wantChoice = true
				wantCode, wantPosts = 1, 0
			case "manual-choice":
				lines = []string{"2", "manual-token"}
				wantChoice = true
				wantReads = 2
			case "sign-in":
				lines = []string{"1"}
				wantChoice = true
				wantPosts = 0
			}
			refusal := map[string]string{
				"managed":           "secret is a managed Cloudflare credential",
				"registry-password": "secret is a registry password",
				"other-conflict":    "environment or request conflict",
			}[mode]
			if refusal != "" {
				wantCode = 1
			}
			reads := fakeTerminalLines(t, lines...)
			if pipe != "" {
				withStdin(t, pipe)
				old := hiddenInput
				t.Cleanup(func() { hiddenInput = old })
				hiddenInput = func() (func(context.Context) ([]byte, error), bool) { return nil, false }
				cloudflareIsTTY = func(any) bool { return false }
				wantReads, wantInventory = 0, 0
			}
			var posts, inventory, runtimeCalls atomic.Int32
			var invalid atomic.Bool
			f.afterInventory = func() { inventory.Add(1) }
			f.manualHook = func(req api.SecretRequest) (int, string) {
				posts.Add(1)
				if req.Name == nil || *req.Name != name || req.Value == nil || *req.Value != "manual-token" {
					invalid.Store(true)
				}
				if refusal != "" {
					return 409, `{"code":"conflict","message":"` + refusal + `"}`
				}
				if mode == "registry" {
					if req.Registry == nil || *req.Registry != "registry.example.com" {
						invalid.Store(true)
					}
					return 200, `{"ok":true,"registry":"registry.example.com","services":[]}`
				}
				if mode == "dry-run" {
					if req.DryRun == nil || !*req.DryRun {
						invalid.Store(true)
					}
					return 200, `{"action":"secret set","name":"CF_TOKEN","exists":false,"registry":""}`
				}
				return 200, `{"ok":true}`
			}
			provider := cloudflareRuntimeProvider
			cloudflareRuntimeProvider = func() (cloudflareRuntime, error) { runtimeCalls.Add(1); return provider() }
			before := len(f.fake.Calls())
			args := append([]string{"secret", "set", name, "-e", "prod", "--project", "shop", "--config", f.cfg, "--manifest-dir", f.dir}, flags...)
			code := Run(args, &out, &errs)
			text := out.String() + errs.String()
			if code != wantCode || posts.Load() != wantPosts || reads.Load() != wantReads || inventory.Load() != wantInventory || invalid.Load() {
				t.Fatalf("named flow changed: exit %d want %d, posts %d want %d, reads %d want %d, inventory %d want %d, invalid %v: %s", code, wantCode, posts.Load(), wantPosts, reads.Load(), wantReads, inventory.Load(), wantInventory, invalid.Load(), text)
			}
			for _, choice := range []string{"Sign in with Cloudflare", "Enter an existing API token", "Configure later"} {
				if strings.Contains(text, choice) != wantChoice {
					t.Fatalf("choice %q present = %v, want %v: %s", choice, !wantChoice, wantChoice, text)
				}
			}
			if mode == "sign-in" {
				f.agent.mu.Lock()
				installed := f.agent.credential.Current != nil && f.agent.credential.Current.AccountID == "acct-shop" && f.agent.credential.SecretName == name
				f.agent.mu.Unlock()
				if f.browsers.Load() != 1 || !installed {
					t.Fatal("named sign-in did not install the managed credential")
				}
			} else if f.browsers.Load() != 0 || len(f.fake.Calls()) != before || runtimeCalls.Load() != 0 {
				t.Fatal("legacy or deferred input accessed OAuth")
			}
			if refusal != "" {
				if !strings.Contains(text, refusal) {
					t.Fatalf("refusal %q not shown: %s", refusal, text)
				}
				for _, hint := range []string{
					"Use kedgr cloudflare rotate to replace it.",
					"To use a token of your own instead, use kedgr cloudflare use-manual: ingress stays up.",
				} {
					if strings.Contains(text, hint) != (mode == "managed") {
						t.Fatalf("hint %q present = %v after %q: %s", hint, mode != "managed", refusal, text)
					}
				}
			}
			assertNotPrinted(t, "manual-token", out.String(), errs.String())
		})
	}
}
