package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/version"
)

type fakeCloudflareAgent struct {
	mu               sync.Mutex
	project          string
	env              string
	version          string
	protected        bool
	scope            string
	callerIsAgent    bool
	credentialStatus int
	credential       api.CloudflareCredentialStatus
	requests         []string
	mutations        []string
	server           *httptest.Server
}

func newFakeCloudflareAgent(t *testing.T, project, env string) *fakeCloudflareAgent {
	t.Helper()
	fa := &fakeCloudflareAgent{
		project:          project,
		env:              env,
		version:          "v1.0.0",
		scope:            "admin",
		callerIsAgent:    true,
		credentialStatus: http.StatusOK,
		credential: api.CloudflareCredentialStatus{
			Project:     project,
			Environment: env,
			Mode:        "missing",
			Revision:    0,
		},
	}
	fa.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fa.mu.Lock()
		fa.requests = append(fa.requests, r.Method+" "+r.URL.Path)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fa.mutations = append(fa.mutations, r.Method+" "+r.URL.Path)
		}
		info := api.AgentInfo{
			Project:     fa.project,
			Environment: fa.env,
			Version:     fa.version,
			Protected:   fa.protected,
		}
		caller := api.CallerInfo{
			Scope: fa.scope,
			Agent: fa.callerIsAgent,
		}
		credStatus := fa.credentialStatus
		cred := fa.credential
		fa.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/agent"):
			_ = json.NewEncoder(w).Encode(info)
		case strings.HasSuffix(r.URL.Path, "/whoami"):
			_ = json.NewEncoder(w).Encode(caller)
		case strings.HasSuffix(r.URL.Path, "/cloudflare/credential"):
			if credStatus != http.StatusOK {
				w.WriteHeader(credStatus)
				_ = json.NewEncoder(w).Encode(api.Error{Code: "not_found", Message: "not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(cred)
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(api.Error{Code: "not_found", Message: "not found"})
		}
	}))
	t.Cleanup(fa.server.Close)
	return fa
}

func (fa *fakeCloudflareAgent) requestCount() int {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	return len(fa.requests)
}

func (fa *fakeCloudflareAgent) mutationCount() int {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	return len(fa.mutations)
}

func writeCLIConfigEntries(t *testing.T, entries map[string]map[string]string) string {
	t.Helper()
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	projects := make(map[string]map[string]map[string]map[string]string, len(entries))
	for proj, envs := range entries {
		envMap := make(map[string]map[string]string, len(envs))
		for env, rawURL := range envs {
			tokenEnv := "KEDGR_TEST_TOKEN_" + strings.ToUpper(strings.ReplaceAll(proj+"_"+env, "-", "_"))
			t.Setenv(tokenEnv, "test-admin-token-"+proj+"-"+env)
			envMap[env] = map[string]string{
				"url":       rawURL,
				"token_env": tokenEnv,
			}
		}
		projects[proj] = map[string]map[string]map[string]string{"environments": envMap}
	}
	b, err := json.Marshal(map[string]any{"projects": projects})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeManifestFixture(t *testing.T, dir, baseYAML string, overlays map[string]string) string {
	t.Helper()
	kedgrDir := filepath.Join(dir, ".kedgr")
	if err := os.MkdirAll(kedgrDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kedgrDir, "kedgr.yml"), []byte(baseYAML), 0600); err != nil {
		t.Fatal(err)
	}
	for env, content := range overlays {
		if err := os.WriteFile(filepath.Join(kedgrDir, "kedgr."+env+".yml"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return kedgrDir
}

func setupCloudflareOAuthFixture(t *testing.T, scopes []string, accounts []string, configure func(*cftest.OAuthFake)) (*cftest.OAuthFake, *discoveryMemory) {
	t.Helper()
	fake := cftest.NewOAuthFake()
	if configure != nil {
		configure(fake)
	}
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	mem := &discoveryMemory{Memory: credtest.NewMemory()}
	stateDir := t.TempDir()
	const clientID = "000000000000000000000000000000b5"

	oldRT, oldSession, oldBrowser := cloudflareRuntimeProvider, cloudflareSessionProvider, cloudflareBrowserOpener
	t.Cleanup(func() {
		cloudflareRuntimeProvider = oldRT
		cloudflareSessionProvider = oldSession
		cloudflareBrowserOpener = oldBrowser
	})
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		return cloudflareRuntime{
			ClientID:     clientID,
			Namespace:    "kedgr-b5b-test",
			AuthorizeURL: srv.URL + "/oauth2/auth",
			TokenURL:     srv.URL + "/oauth2/token",
			RevokeURL:    srv.URL + "/oauth2/revoke",
			CallbackURL:  "http://127.0.0.1:0/oauth/callback",
			APIBase:      srv.URL + "/client/v4",
			StateDir:     stateDir,
			SessionStore: func(string) (credstore.Store, error) { return mem, nil },
		}, nil
	}
	cloudflareSessionProvider = cloudflareSession
	cloudflareBrowserOpener = func(context.Context, string) error {
		t.Error("unexpected browser open during cloudflare command")
		return errors.New("unexpected browser")
	}

	if len(scopes) > 0 {
		mgr, err := cloudflareSession()
		if err != nil {
			t.Fatal(err)
		}
		_, err = mgr.Login(context.Background(), cfoauth.Authorization{
			Scopes: scopes,
			Start: func(link string) error {
				if err := completeFakeStartURL(link, fake, clientID, scopes); err != nil {
					return err
				}
				u, err := url.Parse(link)
				if err != nil {
					return err
				}
				fake.Configure(cftest.OAuthConfig{
					ClientID:    clientID,
					GrantID:     "grant-cli",
					RedirectURI: "http://" + u.Host + "/oauth/callback",
					Scopes:      scopes,
					Accounts:    accounts,
				})
				return nil
			},
		})
		if err != nil {
			t.Fatalf("fixture login failed: %v", err)
		}
	}
	return fake, mem
}

func TestCloudflareUsesSharedContextSelection(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	shopAgent := newFakeCloudflareAgent(t, "shop", "prod")
	blogAgent := newFakeCloudflareAgent(t, "blog", "prod")
	cfgA := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": shopAgent.server.URL},
		"blog": {"prod": blogAgent.server.URL},
	})
	cfgB := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": shopAgent.server.URL},
	})

	shopDir := writeManifestFixture(t, t.TempDir(), "project: shop\n", nil)
	shopDirB := writeManifestFixture(t, t.TempDir(), "project: shop\n", nil)
	blogDir := writeManifestFixture(t, t.TempDir(), "project: blog\n", nil)
	emptyDir := t.TempDir()

	if err := agentclient.WriteProjectLinks(cfgA, agentclient.ProjectLinks{"shop": shopDir, "blog": blogDir}); err != nil {
		t.Fatal(err)
	}
	if err := agentclient.WriteProjectLinks(cfgB, agentclient.ProjectLinks{"shop": shopDirB}); err != nil {
		t.Fatal(err)
	}

	// Empty directory and foreign directory both follow linked manifest for cloudflare connect,
	// and never fall back to current directory (.kedgr).
	for _, wd := range []string{emptyDir, filepath.Dir(blogDir)} {
		t.Chdir(wd)
		got, err := resolveSelection("cloudflare connect", selectionInput{
			contexts: []string{"shop/prod"},
			config:   cfgA,
		})
		if err != nil {
			t.Fatalf("wd %s: resolveSelection(cloudflare connect) error = %v", wd, err)
		}
		if got.selector.Project != "shop" || got.selector.Environment != "prod" || got.selector.ManifestDir != shopDir || !got.linked {
			t.Fatalf("wd %s: got %+v, want shop/prod dir=%s linked=true", wd, got, shopDir)
		}
	}

	// Second profile config uses its own profile-scoped link.
	t.Chdir(emptyDir)
	gotB, err := resolveSelection("cloudflare connect", selectionInput{
		contexts: []string{"shop/prod"},
		config:   cfgB,
	})
	if err != nil || gotB.selector.ManifestDir != shopDirB || !gotB.linked {
		t.Fatalf("profile B link: got %+v err %v, want dir=%s linked=true", gotB, err, shopDirB)
	}

	// Explicit --manifest-dir overrides saved link for one invocation without modifying config.links.json.
	overrideDir := writeManifestFixture(t, t.TempDir(), "project: shop\n", nil)
	gotOverride, err := resolveSelection("cloudflare connect", selectionInput{
		contexts: []string{"shop/prod"},
		config:   cfgA,
		dir:      overrideDir,
		dirGiven: true,
	})
	if err != nil || gotOverride.selector.ManifestDir != overrideDir || gotOverride.linked {
		t.Fatalf("override: got %+v err %v, want dir=%s linked=false", gotOverride, err, overrideDir)
	}
	linksAfter, err := agentclient.ReadProjectLinks(cfgA)
	if err != nil || linksAfter["shop"] != shopDir {
		t.Fatalf("saved link changed: got %+v err %v, want %s", linksAfter, err, shopDir)
	}

	// Remote Cloudflare commands allow --context without requiring or opening links.
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfgA), "config.links.json"), []byte("not-json"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"cloudflare status", "cloudflare rotate", "cloudflare disconnect"} {
		got, err := resolveSelection(cmd, selectionInput{
			contexts: []string{"shop/prod"},
			config:   cfgA,
		})
		if err != nil {
			t.Fatalf("%s with broken links should succeed remotely: %v", cmd, err)
		}
		if got.selector.Project != "shop" || got.selector.Environment != "prod" || got.selector.ManifestDir != "" {
			t.Fatalf("%s got %+v, want empty ManifestDir", cmd, got)
		}
	}

	// Selector conflicts follow #655.
	for _, in := range []selectionInput{
		{contexts: []string{"shop/prod"}, env: "prod", envGiven: true, config: cfgA},
		{contexts: []string{"shop/prod"}, project: "shop", projectGiven: true, config: cfgA},
		{contexts: []string{"shop/prod", "shop/prod"}, config: cfgA},
		{contexts: []string{"bad"}, config: cfgA},
	} {
		if _, err := resolveSelection("cloudflare connect", in); err == nil {
			t.Errorf("expected selector conflict error for %+v", in)
		}
	}
}

func TestCloudflareSelectionFailureHasNoProviderMutation(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	shopAgent := newFakeCloudflareAgent(t, "shop", "prod")
	cfg := writeCLIConfigEntries(t, map[string]map[string]string{
		"shop": {"prod": shopAgent.server.URL},
	})
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("shop.example.com")
	})
	beforeCalls := len(fake.Calls())

	wrongManifest := writeManifestFixture(t, t.TempDir(), `project: blog
network: blog
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    tunnel: shop-prod
    image: cloudflare/cloudflared:2025.4.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
`, nil)
	staleDir := filepath.Join(t.TempDir(), "removed-checkout")

	cases := []struct {
		name  string
		setup func()
		flags cloudflareFlags
		want  string
	}{
		{
			name: "missing link",
			setup: func() {
				_ = agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{})
			},
			flags: cloudflareFlags{selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg}},
			want:  "no manifest directory is linked",
		},
		{
			name: "stale link",
			setup: func() {
				_ = agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": staleDir})
			},
			flags: cloudflareFlags{selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg}},
			want:  "linked manifest directory",
		},
		{
			name: "malformed links file",
			setup: func() {
				_ = os.WriteFile(filepath.Join(filepath.Dir(cfg), "config.links.json"), []byte("{bad"), 0600)
			},
			flags: cloudflareFlags{selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg}},
			want:  "invalid project links",
		},
		{
			name: "mismatched manifest project",
			setup: func() {
				_ = agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": wrongManifest})
			},
			flags: cloudflareFlags{selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg}},
			want:  "blog",
		},
		{
			name: "mismatched ordinary explicit project",
			setup: func() {
				_ = agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{})
			},
			flags: cloudflareFlags{selection: selectionInput{
				project: "shop", projectGiven: true,
				env: "prod", envGiven: true,
				dir: wrongManifest, dirGiven: true,
				config: cfg,
			}},
			want: "blog",
		},
		{
			name: "conflicting selectors",
			setup: func() {
				_ = agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{})
			},
			flags: cloudflareFlags{selection: selectionInput{
				contexts: []string{"shop/prod"},
				env:      "prod", envGiven: true,
				config: cfg,
			}},
			want: "combined",
		},
	}

	t.Chdir(t.TempDir())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", tc.flags)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("resolveCloudflareTarget error = %v, want substring %q", err, tc.want)
			}
			if got := len(fake.Calls()) - beforeCalls; got != 0 {
				t.Fatalf("provider received %d calls on selection failure", got)
			}
		})
	}
}

func TestCloudflarePlanChecksTargetBeforeMutation(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("shop.example.com")
	})
	beforeCalls := len(fake.Calls())

	manifestYAML := `project: shop
network: shop
min_version: 0.9.0
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    tunnel: shop-prod
    image: cloudflare/cloudflared:2025.4.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - shop.example.com
`
	manifestDir := writeManifestFixture(t, t.TempDir(), manifestYAML, nil)

	t.Run("wrong agent echo rejected even on dev build with compatible version", func(t *testing.T) {
		oldVersion := version.Version
		version.Version = "dev"
		t.Cleanup(func() { version.Version = oldVersion })

		wrongAgent := newFakeCloudflareAgent(t, "blog", "prod")
		wrongAgent.version = "v1.0.0" // compatible version, wrong project identity on GET /agent
		wrongAgent.credential.Project = "shop"
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": wrongAgent.server.URL},
		})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err == nil || !errors.Is(err, agentclient.ErrInvalidResponse) {
			t.Fatalf("expected agent identity ErrInvalidResponse, got %v", err)
		}
		if wrongAgent.requestCount() != 1 {
			t.Fatalf("expected stop after GET /agent, got %d requests", wrongAgent.requestCount())
		}
		if len(fake.Calls()) != beforeCalls {
			t.Fatalf("provider called before target check: %d calls", len(fake.Calls())-beforeCalls)
		}
	})

	t.Run("missing admin scope rejected", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		agent.scope = "deploy"
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "admin") {
			t.Fatalf("expected admin scope refusal, got %v", err)
		}
		if len(fake.Calls()) != beforeCalls {
			t.Fatalf("provider called before admin check")
		}
	})

	t.Run("old agent missing cloudflare credential route rejected even on dev build", func(t *testing.T) {
		oldVersion := version.Version
		version.Version = "dev"
		t.Cleanup(func() { version.Version = oldVersion })

		agent := newFakeCloudflareAgent(t, "shop", "prod")
		agent.credentialStatus = http.StatusNotFound
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if !errors.Is(err, agentclient.ErrCloudflareCredentialUnsupported) {
			t.Fatalf("expected ErrCloudflareCredentialUnsupported, got %v", err)
		}
		if len(fake.Calls()) != beforeCalls {
			t.Fatalf("provider called on unsupported agent")
		}
	})

	t.Run("old agent version rejected on release build", func(t *testing.T) {
		oldVersion := version.Version
		version.Version = "v1.0.0"
		t.Cleanup(func() { version.Version = oldVersion })

		agent := newFakeCloudflareAgent(t, "shop", "prod")
		agent.version = "v0.8.0"
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err == nil || !strings.Contains(err.Error(), "0.9.0") {
			t.Fatalf("expected version refusal, got %v", err)
		}
		if len(fake.Calls()) != beforeCalls {
			t.Fatalf("provider called on old release agent")
		}
	})

	t.Run("wrong applied account rejected before provider writes", func(t *testing.T) {
		agent := newFakeCloudflareAgent(t, "shop", "prod")
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   "att-1",
			Current: &api.CloudflareTokenMetadata{
				ID:        "tok-existing",
				Name:      "kedgr-shop-prod-1",
				AccountID: "acct-other",
				ClientID:  "client-1",
				Policy: cloudflare.CredentialPolicy{
					AccountID: "acct-other",
					Policies: []cloudflare.Policy{
						{Resource: "com.cloudflare.api.account.acct-other", GroupIDs: []string{cftest.TunnelWriteGroupID}},
					},
				},
				CreatedAt: time.Now().UTC(),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: "tok-existing", State: "ok"},
				{Kind: "tunnel", ResourceID: "acct-other", State: "ok"},
			},
		}
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{
			"shop": {"prod": agent.server.URL},
		})
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
			t.Fatal(err)
		}
		_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		})
		if err == nil || !strings.Contains(err.Error(), "acct-other") {
			t.Fatalf("expected applied account mismatch refusal, got %v", err)
		}
		if len(fake.Calls()) != beforeCalls {
			t.Fatalf("provider called on applied account mismatch")
		}
	})
}

func TestCloudflareTargetRefusesAppliedManualSecretMismatch(t *testing.T) {
	t.Setenv("KEDGR_ENV", "")
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})
	beforeCalls := len(fake.Calls())

	manifestYAML := `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: NEW_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
`
	manifestDir := writeManifestFixture(t, t.TempDir(), manifestYAML, nil)

	for _, mode := range []string{"manual", "missing"} {
		t.Run(mode, func(t *testing.T) {
			agent := newFakeCloudflareAgent(t, "shop", "prod")
			agent.credential = api.CloudflareCredentialStatus{
				Project:      "shop",
				Environment:  "prod",
				Mode:         mode,
				SecretName:   "OLD_TOKEN",
				Revision:     0,
				Dependencies: []string{"ingress"},
			}
			cfg := writeCLIConfigEntries(t, map[string]map[string]string{
				"shop": {"prod": agent.server.URL},
			})
			if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": manifestDir}); err != nil {
				t.Fatal(err)
			}
			_, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
				selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			})
			if err == nil || !strings.Contains(err.Error(), "OLD_TOKEN") || !strings.Contains(err.Error(), "NEW_TOKEN") {
				t.Fatalf("mode %s: expected secret-name mismatch refusal naming OLD_TOKEN and NEW_TOKEN, got %v", mode, err)
			}
			if len(fake.Calls()) != beforeCalls {
				t.Fatalf("mode %s: provider called before secret-name refusal (%d calls)", mode, len(fake.Calls())-beforeCalls)
			}
		})
	}
}
