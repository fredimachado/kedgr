package cli

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/manifest"
)

// withoutAccountID is manifestYAML without its ingress.cloudflare.account_id line.
func withoutAccountID(t *testing.T, manifestYAML string) string {
	t.Helper()
	omitted := strings.Replace(manifestYAML, "    account_id: acct-shop\n", "", 1)
	if omitted == manifestYAML {
		t.Fatal("the manifest names no account to omit")
	}
	return omitted
}

// noAccountTarget checks shop/prod for a manifest that omits the Cloudflare account, as cloudflare connect does.
func noAccountTarget(t *testing.T, cfg, manifestYAML string) (cloudflareTarget, error) {
	t.Helper()
	ctx := context.Background()
	sel, err := resolveSelection("cloudflare connect", selectionInput{contexts: []string{"shop/prod"}, config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	agentTarget, err := sel.target(ctx)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := manifest.LoadDetailed(writeAccessManifestFixture(t, t.TempDir(), withoutAccountID(t, manifestYAML)), "prod")
	if err != nil {
		t.Fatal(err)
	}
	return checkCloudflareConnectionTarget(ctx, sel, agentTarget, loaded, nil, loaded.Manifest.Ingress.Cloudflare.APITokenSecret, "")
}

// twoAccountFixture signs in to two accounts that both hold the manifest's zone. acct-first sorts before acct-shop.
func twoAccountFixture(t *testing.T, agent *fakeConnectAgent) (cfg string, fake *cftest.OAuthFake) {
	t.Helper()
	t.Setenv("KEDGR_ENV", "")
	cfg = writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	dir := writeManifestFixture(t, t.TempDir(), connectBaseManifest, nil)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
		t.Fatal(err)
	}
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-first", "acct-shop", "acct-bare"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-first", "First").AddZone("example.com")
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		f.AddAccount("acct-bare", "Bare").AddZone("other.test")
		f.AddAccount("acct-hidden", "Hidden").AddZone("example.com")
	})
	t.Chdir(t.TempDir())
	return cfg, fake
}

func manualAppliedStatus(account string) api.CloudflareCredentialStatus {
	return api.CloudflareCredentialStatus{
		Project: "shop", Environment: "prod", Mode: "manual", SecretName: "CF_TOKEN",
		AppliedAccountID: account, Dependencies: []string{"ingress"},
	}
}

func assertNoCredentialIssued(t *testing.T, agent *fakeConnectAgent, calls []cftest.APICall) {
	t.Helper()
	if n := countFakeOp(calls, "tokens_create"); n != 0 {
		t.Errorf("created %d Cloudflare tokens, want none", n)
	}
	agent.mu.Lock()
	defer agent.mu.Unlock()
	if n := len(agent.secretPosts); n != 0 {
		t.Errorf("sent %d installation requests, want none", n)
	}
}

func TestConnectAppliedAccountConstrainsDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, applied, want string
	}{
		{"selects the applied account", "acct-shop", ""},
		{"refuses an inaccessible applied account", "acct-hidden", "Cloudflare account acct-hidden is not accessible to the current Cloudflare session"},
		{"refuses an ineligible applied account", "acct-bare", "not acct-bare"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			agent.credential = manualAppliedStatus(tc.applied)
			cfg, fake := twoAccountFixture(t, agent)
			before := len(fake.Calls())
			target, err := noAccountTarget(t, cfg, connectBaseManifest)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := planCloudflareConnection(context.Background(), target, cloudflareFlags{})
			switch {
			case tc.want == "" && (err != nil || plan.Account.ID != tc.applied || plan.Action != "migrate"):
				t.Fatalf("account %q action %q error %v, want a migration in %s", plan.Account.ID, plan.Action, err, tc.applied)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("account %q error %v, want %q", plan.Account.ID, err, tc.want)
			}
			assertNoCredentialIssued(t, agent, fake.Calls()[before:])
		})
	}
}

func TestConnectRecordedAccountsDisagree(t *testing.T) {
	token := func(account string) *api.CloudflareTokenMetadata {
		return &api.CloudflareTokenMetadata{ID: "00000000000000000000000000000001", AccountID: account}
	}
	loaded := &manifest.Loaded{Manifest: &manifest.Manifest{Project: "shop", Ingress: &manifest.Ingress{Cloudflare: &manifest.Cloudflare{APITokenSecret: "CF_TOKEN"}}}}
	for _, tc := range []struct {
		name              string
		mode              string
		current, previous *api.CloudflareTokenMetadata
	}{
		{"current and applied", "managed", token("acct-first"), nil},
		{"previous and applied", "pending", nil, token("acct-first")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := api.CloudflareCredentialStatus{Mode: tc.mode, SecretName: "CF_TOKEN", AppliedAccountID: "acct-shop", Current: tc.current, Previous: tc.previous}
			err := checkCloudflareTargetConsistency(loaded, nil, status, "")
			if err == nil || !strings.Contains(err.Error(), "acct-first") || !strings.Contains(err.Error(), "acct-shop") {
				t.Fatalf("error %v, want a refusal that names both recorded accounts", err)
			}
			if err := checkCloudflareTargetConsistency(nil, nil, status, ""); err != nil {
				t.Fatalf("a command without a manifest was refused: %v", err)
			}
			err = checkCloudflareTargetConsistency(loaded, nil, status, "acct-shop")
			if err == nil || err.Error() != "--account-id acct-shop conflicts with installed credential account acct-first" {
				t.Fatalf("error %v, want the existing --account-id conflict", err)
			}
			status.AppliedAccountID = "acct-first"
			if err := checkCloudflareTargetConsistency(loaded, nil, status, ""); err != nil {
				t.Fatalf("agreeing records were refused: %v", err)
			}
		})
	}
}

func TestConnectAppliedAccountChangedAfterConfirmation(t *testing.T) {
	for _, tc := range []struct{ name, before, after string }{
		{"changed", "acct-shop", "acct-first"},
		{"added", "", "acct-shop"},
		{"removed", "acct-shop", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			agent.credential = manualAppliedStatus(tc.before)
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			target, err := noAccountTarget(t, cfg, connectBaseManifest)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			plan, err := planCloudflareConnection(ctx, target, cloudflareFlags{})
			if err != nil {
				t.Fatal(err)
			}
			oldConfirm := cloudflareConfirmFunc
			t.Cleanup(func() { cloudflareConfirmFunc = oldConfirm })
			cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) {
				agent.mu.Lock()
				agent.credential.AppliedAccountID = tc.after
				agent.mu.Unlock()
				return true, nil
			}
			before := len(fake.Calls())
			var out, errs bytes.Buffer
			outcome, err := connectCloudflare(ctx, target, plan, cloudflareFlags{}, &out, &errs)
			if err == nil || !strings.Contains(err.Error(), "changed after confirmation") || outcome.State != "refused" {
				t.Errorf("outcome %+v error %v, want a refusal after confirmation", outcome, err)
			}
			assertNoCredentialIssued(t, agent, fake.Calls()[before:])
		})
	}
}

// accountChangeFixture signs in to acct-shop. The authorization for more permissions then grants acct-first instead.
func accountChangeFixture(t *testing.T, agent *fakeConnectAgent) (cfg string, fake *cftest.OAuthFake) {
	t.Helper()
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("CI", "")
	cfg = writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
	dir := writeAccessManifestFixture(t, t.TempDir(), withoutAccountID(t, accessProtectedManifest))
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
		t.Fatal(err)
	}
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, _ = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		f.AddAccount("acct-first", "First").AddZone("example.com")
	})
	t.Chdir(t.TempDir())
	upgraded := append(slices.Clone(scopes), cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite)
	cloudflareBrowserOpener = func(_ context.Context, link string) error {
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			return err
		}
		return completeFakeStartURL(link, fake, rt.ClientID, upgraded, "acct-first")
	}
	oldTTY, oldConfirm := cloudflareIsTTY, cloudflareConfirmFunc
	t.Cleanup(func() { cloudflareIsTTY, cloudflareConfirmFunc = oldTTY, oldConfirm })
	cloudflareIsTTY = func(any) bool { return true }
	cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) { return true, nil }
	return cfg, fake
}

func TestConnectAccountChangedDuringAuthorization(t *testing.T) {
	const want = "Cloudflare account changed during authorization. Review and run kedgr cloudflare connect again."
	t.Run("after planning", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake := accountChangeFixture(t, agent)
		target, err := noAccountTarget(t, cfg, accessProtectedManifest)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		flags := cloudflareFlags{confirm: "shop/prod"}
		plan, err := planCloudflareConnection(ctx, target, flags)
		if err != nil || plan.Account.ID != "acct-shop" || !plan.additionalConsent {
			t.Fatalf("plan account %q consent %v error %v, want acct-shop and additional consent", plan.Account.ID, plan.additionalConsent, err)
		}
		before := len(fake.Calls())
		var out, errs bytes.Buffer
		outcome, err := connectCloudflare(ctx, target, plan, flags, &out, &errs)
		if err == nil || err.Error() != want || outcome.State != "refused" {
			t.Errorf("outcome %+v error %v, want a refusal with %q", outcome, err, want)
		}
		assertNoCredentialIssued(t, agent, fake.Calls()[before:])
	})

	t.Run("complete command", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake := accountChangeFixture(t, agent)
		before := len(fake.Calls())
		var out, errs bytes.Buffer
		if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs); code == 0 || !strings.Contains(errs.String(), want) {
			t.Errorf("exit %d, want a refusal with %q\nstdout: %s\nstderr: %s", code, want, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), "Shop (acct-shop)") {
			t.Errorf("the plan before the authorization does not name acct-shop: %s", out.String())
		}
		assertNoCredentialIssued(t, agent, fake.Calls()[before:])
	})
}

func TestManualCloudflareTokenWithoutAccount(t *testing.T) {
	const note = "not checked: the manifest omits ingress.cloudflare.account_id. For a first apply, set it or run kedgr cloudflare connect."
	_, requests := fakeCloudflare(t, "right-token", "example.com")
	loaded, err := manifest.LoadDetailed(secretManifestDir(t, ingressKedgrYML), "dev")
	if err != nil {
		t.Fatal(err)
	}
	withAccount := guideText(guideFor(loaded.Manifest, "dev", "CF_TOKEN", ""))
	loaded, err = manifest.LoadDetailed(secretManifestDir(t, strings.Replace(ingressKedgrYML, "    account_id: acct\n", "", 1)), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Manifest.Ingress.Cloudflare.AccountID; got != "" {
		t.Fatalf("the manifest names account %q", got)
	}
	g := guideFor(loaded.Manifest, "dev", "CF_TOKEN", "")
	if got := guideText(g); got != withAccount || !strings.Contains(got, "/:account/api-tokens") {
		t.Errorf("guide %q, want the same link and permissions as with an account %q", got, withAccount)
	}
	var errout bytes.Buffer
	value, result := askSecret(context.Background(), g, "Value: ", func() ([]byte, error) { return []byte("typed-token"), nil }, &errout, false, "bearer")
	if value != "typed-token" || result != askGot {
		t.Errorf("value accepted %v result %v, want the typed value accepted", value != "", result)
	}
	if strings.Count(errout.String(), note) != 1 {
		t.Errorf("stderr %q, want one note %q", errout.String(), note)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("Cloudflare received %d requests without an account, want none", n)
	}
}
