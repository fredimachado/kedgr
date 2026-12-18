package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
	"kedgr/internal/scope"
)

type cloudflareGuideFixture struct {
	agent           *fakeConnectAgent
	fake            *cftest.OAuthFake
	mem             *discoveryMemory
	cfg, dir        string
	inventory       string
	inventoryStatus int
	afterInventory  func()
	manualHook      func(api.SecretRequest) (int, string)
	browsers        atomic.Int32
}

func newCloudflareGuideFixture(t *testing.T, saved bool) *cloudflareGuideFixture {
	t.Helper()
	isolatedUserConfig(t)
	t.Setenv("CI", "")
	t.Setenv("KEDGR_ENV", "")
	f := &cloudflareGuideFixture{agent: newFakeConnectAgent(t, "shop", "prod"), inventory: "[]", inventoryStatus: 200}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := (scope.ID{Project: f.agent.project, Environment: f.agent.env}).APIPath()
		if !strings.HasPrefix(r.URL.Path, prefix) || r.Header.Get("Authorization") != "Bearer test-admin-token-"+f.agent.project+"-"+f.agent.env {
			t.Error("guide requested another agent target")
			w.WriteHeader(403)
			return
		}
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/secrets") {
			w.WriteHeader(f.inventoryStatus)
			fmt.Fprint(w, f.inventory)
			if f.afterInventory != nil {
				f.afterInventory()
			}
			return
		}
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/secrets") {
			var req api.SecretRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error("decode fixture request")
				w.WriteHeader(400)
				return
			}
			if req.Cloudflare == nil {
				status, reply := http.StatusOK, `{"ok":true}`
				if f.manualHook != nil {
					status, reply = f.manualHook(req)
				}
				req.Value = nil
				f.agent.mu.Lock()
				f.agent.secretPosts = append(f.agent.secretPosts, req)
				f.agent.mu.Unlock()
				w.WriteHeader(status)
				fmt.Fprint(w, reply)
				return
			}
			data, _ := json.Marshal(req)
			r.Body = io.NopCloser(bytes.NewReader(data))
		}
		f.agent.server.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	f.cfg = writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": proxy.URL}})
	f.dir = secretManifestDir(t, connectBaseManifest)
	scopes, _ := cfoauth.ProfileScopes("dns")
	var initial []string
	if saved {
		initial = scopes
	}
	f.fake, f.mem = setupCloudflareOAuthFixture(t, initial, []string{"acct-shop"}, func(fake *cftest.OAuthFake) {
		fake.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	runtime, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(cloudflareURLEnv, runtime.APIBase)
	oldTTY, oldConfirm, oldChoice := cloudflareIsTTY, cloudflareConfirmFunc, cloudflareGuideReadChoice
	t.Cleanup(func() {
		cloudflareIsTTY, cloudflareConfirmFunc, cloudflareGuideReadChoice = oldTTY, oldConfirm, oldChoice
	})
	cloudflareIsTTY = func(any) bool { return true }
	cloudflareGuideReadChoice = func(ctx context.Context, _ *os.File, out io.Writer, prompt string) (string, error) {
		fmt.Fprint(out, prompt)
		read, _ := hiddenInput()
		line, err := read(ctx)
		return string(line), err
	}
	cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) { return true, nil }
	cloudflareBrowserOpener = func(_ context.Context, link string) error {
		f.browsers.Add(1)
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			return err
		}
		if err := completeFakeStartURL(link, f.fake, rt.ClientID, scopes); err != nil {
			return err
		}
		u, err := url.Parse(link)
		if err != nil {
			return err
		}
		f.fake.Configure(cftest.OAuthConfig{ClientID: rt.ClientID, GrantID: "grant-cli", RedirectURI: "http://" + u.Host + "/oauth/callback", Scopes: scopes, Accounts: []string{"acct-shop"}})
		return nil
	}
	return f
}

func (f *cloudflareGuideFixture) run(flags ...string) (int, string, string) {
	var out, errs bytes.Buffer
	args := append([]string{"secret", "set", "-e", "prod", "--config", f.cfg, "--manifest-dir", f.dir}, flags...)
	code := Run(args, &out, &errs)
	return code, out.String(), errs.String()
}

func TestCloudflareGuideOffersThreeChoices(t *testing.T) {
	for _, choice := range []string{"1", "1-session-only", "1-store-unavailable", "2", "3"} {
		t.Run(choice, func(t *testing.T) {
			f := newCloudflareGuideFixture(t, false)
			manual := cftest.New("manual-token", "acct-shop")
			manual.AddZone("example.com")
			srv := httptest.NewServer(manual.Handler())
			t.Cleanup(srv.Close)
			t.Setenv(cloudflareURLEnv, srv.URL+"/client/v4")
			answer := strings.Split(choice, "-")[0]
			if choice == "1-session-only" {
				provider := cloudflareRuntimeProvider
				cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
					rt, err := provider()
					rt.SessionStore = func(string) (credstore.Store, error) { return credstore.None(), nil }
					return rt, err
				}
			}
			if choice == "1-store-unavailable" {
				provider := cloudflareRuntimeProvider
				cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
					rt, err := provider()
					rt.SessionStore = func(string) (credstore.Store, error) { return unavailableTestStore{}, nil }
					return rt, err
				}
			}
			reads := fakeTerminalLines(t, answer, "manual-token")
			code, out, errs := f.run()
			if strings.HasPrefix(choice, "1-") && strings.Count(errs, "discarded when this command exits") != 1 {
				t.Fatalf("session-only login notice missing: %s%s", out, errs)
			}
			for _, text := range []string{"Sign in with Cloudflare", "Enter an existing API token", "Configure later"} {
				if !strings.Contains(out+errs, text) {
					t.Fatalf("missing choice %q: exit %d, %s%s", text, code, out, errs)
				}
			}
			f.agent.mu.Lock()
			posts := append([]api.SecretRequest(nil), f.agent.secretPosts...)
			f.agent.mu.Unlock()
			switch answer {
			case "1":
				if code != 0 || f.browsers.Load() != 1 || len(posts) != 1 || posts[0].Cloudflare == nil || posts[0].Cloudflare.Candidate.AccountID != "acct-shop" {
					t.Fatalf("sign-in did not install managed credential: exit %d, %s%s", code, out, errs)
				}
			case "2":
				if code != 0 || reads.Load() != 2 || f.browsers.Load() != 0 || len(posts) != 1 || posts[0].Cloudflare != nil {
					t.Fatalf("manual path changed: exit %d, %s%s", code, out, errs)
				}
			case "3":
				if code != 1 || reads.Load() != 1 || f.browsers.Load() != 0 || len(posts) != 0 || !strings.Contains(out, "skipped CF_TOKEN") {
					t.Fatalf("later did not retain unmet need: exit %d, %s%s", code, out, errs)
				}
			}
			assertNotPrinted(t, "manual-token", out, errs)
		})
	}
}

func TestCloudflareGuideLoginFailures(t *testing.T) {
	for _, tc := range []struct{ name, message string }{
		{"denied", "Cloudflare authorization was denied"},
		{"timeout", "Cloudflare login timed out"},
		{"callback-busy", "Cloudflare login callback port is already in use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(t *testing.T) {
				f := newCloudflareGuideFixture(t, false)
				fakeTerminalLines(t, "1")
				switch tc.name {
				case "denied":
					cloudflareBrowserOpener = func(_ context.Context, link string) error {
						f.browsers.Add(1)
						client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
						res, err := client.Get(link)
						if err != nil {
							t.Fatal("could not open local start link")
						}
						res.Body.Close()
						authorize, err := url.Parse(res.Header.Get("Location"))
						if err != nil {
							t.Fatal("could not parse authorization redirect")
						}
						callback, err := url.Parse(authorize.Query().Get("redirect_uri"))
						if err != nil {
							t.Fatal("could not parse callback")
						}
						callback.RawQuery = url.Values{"state": {authorize.Query().Get("state")}, "error": {"access_denied"}}.Encode()
						res, err = client.Get(callback.String())
						if err != nil {
							t.Fatal("could not deny local authorization")
						}
						res.Body.Close()
						return nil
					}
				case "timeout":
					previous := cloudflareLoginTimeout
					t.Cleanup(func() { cloudflareLoginTimeout = previous })
					cloudflareLoginTimeout = 0
				case "callback-busy":
					listener, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { listener.Close() })
					provider := cloudflareRuntimeProvider
					cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
						rt, err := provider()
						rt.CallbackURL = "http://" + listener.Addr().String() + "/oauth/callback"
						return rt, err
					}
				}
				code, out, errs := f.run()
				if code != 1 || !strings.Contains(errs, tc.message) || strings.Contains(errs, "renewal") {
					t.Fatalf("wrong login failure: exit %d, %s%s", code, out, errs)
				}
				f.agent.mu.Lock()
				posts := len(f.agent.secretPosts)
				f.agent.mu.Unlock()
				wantBrowsers := int32(0)
				if tc.name == "denied" {
					wantBrowsers = 1
				}
				if posts != 0 || f.browsers.Load() != wantBrowsers || len(f.fake.Calls()) != 0 {
					t.Fatal("failed login provisioned or made unexpected OAuth calls")
				}
			}
			if tc.name == "timeout" {
				synctest.Test(t, run)
			} else {
				run(t)
			}
		})
	}
}

func TestCloudflareGuideReusesSessionAndHealthyCredential(t *testing.T) {
	f := newCloudflareGuideFixture(t, true)
	reads := fakeTerminalLines(t, "1")
	f.inventory = `[{"name":"CF_TOKEN"}]`
	code, out, errs := f.run()
	if code != 0 || reads.Load() != 0 || strings.Contains(out+errs, "Sign in with Cloudflare") {
		t.Fatalf("inventory was not read before the choice: exit %d reads %d, %s%s", code, reads.Load(), out, errs)
	}
	f.inventory = "[]"
	code, out, errs = f.run()
	if code != 0 || f.browsers.Load() != 0 || !strings.Contains(out+errs, "Sign in with Cloudflare") {
		t.Fatalf("saved session not reused: exit %d, %s%s", code, out, errs)
	}
	f.inventory = `[{"name":"CF_TOKEN"}]`
	code, out, errs = f.run()
	if code != 0 || reads.Load() != 1 || f.browsers.Load() != 0 || strings.Contains(out+errs, "Sign in with Cloudflare") || !strings.Contains(out, "every secret") {
		t.Fatalf("healthy credential prompted: exit %d, %s%s", code, out, errs)
	}
}

func TestCloudflareGuidePreservesFirstAccessFailure(t *testing.T) {
	for _, failure := range []string{"outage", "persistence"} {
		t.Run(failure, func(t *testing.T) {
			f := newCloudflareGuideFixture(t, true)
			f.mem.expire(t)
			t.Cleanup(f.mem.Wait)
			rt, err := cloudflareRuntimeProvider()
			if err != nil {
				t.Fatal(err)
			}
			wantMessage := "Cloudflare renewed the session but could not save it; run kedgr cloudflare login."
			if failure == "outage" {
				f.fake.SetFault(cftest.OAuthFault{Operation: "refresh", ClientID: rt.ClientID, GrantID: "grant-cli", Phase: "before", Mode: "status", Status: 503})
				wantMessage = "Cloudflare session renewal is unavailable; try again later or run kedgr cloudflare login."
			} else {
				f.mem.SetErr = credstore.ErrUnavailable
			}
			before := len(f.fake.Calls())
			fakeTerminalLines(t, "1")
			code, out, errs := f.run()
			refreshes := 0
			for _, call := range f.fake.Calls()[before:] {
				if call.Operation == "refresh" {
					refreshes++
					if failure == "outage" && refreshes == 1 && call.Status != 503 {
						t.Fatal("refresh did not hit the selected client and grant outage")
					}
				}
				if call.Operation == "tokens_create" {
					t.Error("failed access issued a credential")
				}
			}
			if refreshes != 1 {
				t.Errorf("refresh exchanges = %d, want 1", refreshes)
			}
			f.agent.mu.Lock()
			posts := len(f.agent.secretPosts)
			f.agent.mu.Unlock()
			if code != 1 || f.browsers.Load() != 0 || posts != 0 || !strings.Contains(errs, wantMessage) {
				t.Fatalf("first access failure was lost: exit %d browsers %d posts %d, %s%s", code, f.browsers.Load(), posts, out, errs)
			}
		})
	}
}

func TestCloudflareGuidePreservesHeldAndFailedInventory(t *testing.T) {
	for _, inventory := range []string{"held", "failure", "incomplete", "registry", "conflict", "declared"} {
		t.Run(inventory, func(t *testing.T) {
			f := newCloudflareGuideFixture(t, true)
			reads := fakeTerminalLines(t, "1", "must-not-be-read")
			if inventory == "failure" {
				f.inventoryStatus = 503
			}
			if inventory == "incomplete" {
				f.inventory = `[{"name":"OTHER"},{"registry":""}]`
			}
			if inventory == "registry" {
				f.inventory = `[{"name":"CF_TOKEN","registry":"registry.example.com"}]`
			}
			if inventory == "conflict" {
				text := "registries:\n  registry.example.com:\n    username: fixture\n    password_secret: CF_TOKEN\n" + connectBaseManifest
				if err := os.WriteFile(filepath.Join(f.dir, "kedgr.yml"), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if inventory == "declared" {
				text := "secrets:\n  CF_TOKEN:\n    generate:\n      format: hex\n" + strings.Replace(connectBaseManifest, "    roles:", "    env:\n      secret: [CF_TOKEN]\n    roles:", 1)
				if err := os.WriteFile(filepath.Join(f.dir, "kedgr.yml"), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if inventory == "held" {
				text := strings.Replace(connectBaseManifest, "    roles:", "    env:\n      secret: [Z_AFTER]\n    roles:", 1)
				if err := os.WriteFile(filepath.Join(f.dir, "kedgr.yml"), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
				f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
					plan, _ := json.Marshal(api.SecretPlan{Name: *req.Name, Cloudflare: &api.CloudflareSecretPlan{Action: "install", AttemptID: req.Cloudflare.AttemptID, Candidate: req.Cloudflare.Candidate}})
					data, _ := json.Marshal(api.ApprovalHeld{ID: "0123456789abcdef0123456789abcdef", Expires: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Plan: plan})
					return 202, data
				}
			}
			provider := cloudflareRuntimeProvider
			var runtimeCalls int
			cloudflareRuntimeProvider = func() (cloudflareRuntime, error) { runtimeCalls++; return provider() }
			code, out, errs := f.run()
			if inventory == "held" {
				if code != exitHeld || reads.Load() != 1 {
					t.Fatalf("guide did not stop at held: exit %d reads %d, %s%s", code, reads.Load(), out, errs)
				}
			} else if code != 1 || reads.Load() != 0 || runtimeCalls != 0 || f.browsers.Load() != 0 || strings.Contains(out+errs, "Sign in with Cloudflare") {
				t.Fatalf("invalid inventory prompted: exit %d reads %d, %s%s", code, reads.Load(), out, errs)
			}
		})
	}
}

func TestCloudflareGuideUsesCapturedTargetAndManifest(t *testing.T) {
	f := newCloudflareGuideFixture(t, true)
	fakeTerminalLines(t, "1")
	f.afterInventory = func() {
		if err := os.WriteFile(filepath.Join(f.dir, "kedgr.yml"), []byte("project: other\n"), 0600); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(f.cfg, []byte(`{"projects":{}}`), 0600); err != nil {
			t.Error(err)
		}
	}
	code, out, errs := f.run()
	if code != 0 {
		t.Fatalf("guide resolved the target or manifest again: exit %d, %s%s", code, out, errs)
	}
	f.agent.mu.Lock()
	defer f.agent.mu.Unlock()
	if f.agent.credential.Project != "shop" || f.agent.credential.Environment != "prod" || f.agent.credential.Current == nil || f.agent.credential.Current.AccountID != "acct-shop" {
		t.Fatal("guide installed to another target")
	}
}

func TestConnectWithoutGuideSessionGetsOwnManager(t *testing.T) {
	f := newCloudflareGuideFixture(t, true)
	provider := cloudflareSessionProvider
	var calls int
	cloudflareSessionProvider = func() (*cfoauth.Manager, error) { calls++; return provider() }
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"-e", "prod", "--project", "shop", "--config", f.cfg, "--manifest-dir", f.dir, "--confirm", "shop/prod"}, &out, &errs)
	if code != 0 || calls != 2 {
		t.Fatalf("ordinary connect did not obtain its own managers: exit %d calls %d, %s%s", code, calls, out.String(), errs.String())
	}
}

func TestCloudflareGuideNoBrowserInAutomation(t *testing.T) {
	for _, mode := range []string{"ci", "stdin", "stdout", "json", "dry-run"} {
		t.Run(mode, func(t *testing.T) {
			f := newCloudflareGuideFixture(t, false)
			reads := fakeTerminalLines(t, "")
			var flags []string
			switch mode {
			case "ci":
				t.Setenv("CI", "true")
			case "stdin":
				cloudflareIsTTY = func(v any) bool { return v != os.Stdin }
				hiddenInput = func() (func(context.Context) ([]byte, error), bool) { return nil, false }
			case "stdout":
				cloudflareIsTTY = func(v any) bool { return v == os.Stdin }
			case "json":
				flags = []string{"--json"}
			case "dry-run":
				flags = []string{"--dry-run"}
			}
			_, out, errs := f.run(flags...)
			wantReads := int32(0)
			if mode == "ci" || mode == "stdout" {
				wantReads = 1
				if !strings.Contains(errs, "Value of CF_TOKEN (hidden, Enter skips):") || !strings.Contains(out, "skipped CF_TOKEN") {
					t.Fatalf("legacy hidden prompt was skipped: %s%s", out, errs)
				}
			}
			if reads.Load() != wantReads || f.browsers.Load() != 0 || len(f.fake.Calls()) != 0 || strings.Contains(out+errs, "Sign in with Cloudflare") {
				t.Fatalf("automation prompted: reads %d browsers %d, %s%s", reads.Load(), f.browsers.Load(), out, errs)
			}
		})
	}
}
