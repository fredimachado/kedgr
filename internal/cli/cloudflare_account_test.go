package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	return checkCloudflareConnectionTarget(ctx, sel, agentTarget, loaded, loaded.Manifest.Ingress.Cloudflare.APITokenSecret, "")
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
			err := checkCloudflareTargetConsistency(loaded, status, "", "")
			if err == nil || !strings.Contains(err.Error(), "acct-first") || !strings.Contains(err.Error(), "acct-shop") {
				t.Fatalf("error %v, want a refusal that names both recorded accounts", err)
			}
			if err := checkCloudflareTargetConsistency(nil, status, "", ""); err != nil {
				t.Fatalf("a command without a manifest was refused: %v", err)
			}
			err = checkCloudflareTargetConsistency(loaded, status, "acct-shop", "")
			if err == nil || err.Error() != "--account-id acct-shop conflicts with installed credential account acct-first" {
				t.Fatalf("error %v, want the existing --account-id conflict", err)
			}
			status.AppliedAccountID = "acct-first"
			if err := checkCloudflareTargetConsistency(loaded, status, "", ""); err != nil {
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
	want := func(cfg string) string {
		return `Cloudflare account changed during authorization. Review and run kedgr cloudflare connect --context shop/prod --config "` + cfg + `" again.`
	}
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
		if err == nil || err.Error() != want(cfg) || outcome.State != "refused" {
			t.Errorf("outcome %+v error %v, want a refusal with %q", outcome, err, want(cfg))
		}
		assertNoCredentialIssued(t, agent, fake.Calls()[before:])
	})

	t.Run("complete command", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake := accountChangeFixture(t, agent)
		before := len(fake.Calls())
		var out, errs bytes.Buffer
		if code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs); code == 0 || !strings.Contains(errs.String(), want(cfg)) {
			t.Errorf("exit %d, want a refusal with %q\nstdout: %s\nstderr: %s", code, want(cfg), out.String(), errs.String())
		}
		if !strings.Contains(out.String(), "Shop (acct-shop)") {
			t.Errorf("the plan before the authorization does not name acct-shop: %s", out.String())
		}
		assertNoCredentialIssued(t, agent, fake.Calls()[before:])
	})
}

// A recorded account is not chosen again after the authorization, so an identity without it cannot read what the
// new credential needs.
func TestRecordedAccountNotGrantedDuringAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(args []string, out, errout io.Writer) int
		want string
	}{
		{"connect", runCloudflareConnect, "Cloudflare account acct-shop is not accessible to the current Cloudflare session"},
		{"rotate", runCloudflareRotate, "Cloudflare permission-group lookup failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEDGR_ENV", "")
			t.Setenv("CI", "")
			scopes, _ := cfoauth.ProfileScopes("dns")
			agent, cfg, fake, installed := managedAccessFixture(t, scopes)
			fake.AddAccount("acct-first", "First").AddZone("example.com")
			if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": writeAccessManifestFixture(t, t.TempDir(), accessProtectedManifest)}); err != nil {
				t.Fatal(err)
			}
			browsers := 0
			upgraded := append(slices.Clone(scopes), cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite)
			cloudflareBrowserOpener = func(_ context.Context, link string) error {
				browsers++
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

			before := len(fake.Calls())
			var out, errs bytes.Buffer
			if code := tc.run([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs); code != 1 || !strings.Contains(errs.String(), tc.want) {
				t.Errorf("exit %d, want 1 with %q\nstdout: %s\nstderr: %s", code, tc.want, out.String(), errs.String())
			}
			if browsers != 1 {
				t.Errorf("opened the browser %d times, want once", browsers)
			}
			assertNoCredentialIssued(t, agent, fake.Calls()[before:])
			if deleted := deletedTokenIDs(fake.Calls()[before:]); len(deleted) != 0 || agent.credential.Current.ID != installed {
				t.Errorf("deleted tokens %v and left %s installed, want no deletion and %s", deleted, agent.credential.Current.ID, installed)
			}
		})
	}
}

// ingressKedgrYMLWithoutAccount is ingressKedgrYML without its Cloudflare account.
var ingressKedgrYMLWithoutAccount = strings.Replace(ingressKedgrYML, "    account_id: acct\n", "", 1)

func TestManualCloudflareTokenWithoutAccount(t *testing.T) {
	var guides []string
	for _, text := range []string{ingressKedgrYML, ingressKedgrYMLWithoutAccount} {
		loaded, err := manifest.LoadDetailed(secretManifestDir(t, text), "dev")
		if err != nil {
			t.Fatal(err)
		}
		if got := loaded.Manifest.Ingress.Cloudflare.AccountID; (got == "") != (len(guides) == 1) {
			t.Fatalf("manifest %d names account %q", len(guides), got)
		}
		guides = append(guides, guideText(guideFor(loaded.Manifest, "dev", "CF_TOKEN", "", nil)))
	}
	if guides[0] != guides[1] || !strings.Contains(guides[1], "/:account/api-tokens") {
		t.Errorf("guide %q, want the same link and permissions as with an account %q", guides[1], guides[0])
	}
}

const (
	noAppliedAccountNote = "not checked: the manifest omits ingress.cloudflare.account_id. For a first apply, set it or run kedgr cloudflare connect."
	unknownAppliedNote   = "not checked: the agent could not say which Cloudflare account applied ingress uses. Set ingress.cloudflare.account_id to check the token."
	acceptedNote         = "checked: Cloudflare accepts the token, and it can read tunnels in account acct"
)

// appliedStatus is the agent's credential status for demo/dev with a manual token and account as that of applied ingress.
func appliedStatus(t *testing.T, account string) string {
	t.Helper()
	data, err := json.Marshal(api.CloudflareCredentialStatus{Project: "demo", Environment: "dev", Mode: "manual", SecretName: "CF_TOKEN", AppliedAccountID: account})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// typedTokenAgent is the agent of demo/dev for a typed Cloudflare token.
type typedTokenAgent struct {
	held       string // answer to GET secrets
	status     int    // of GET cloudflare/credential; 0 cuts the connection without an answer
	credential string // body of that answer

	reads *atomic.Int32 // how many values were typed; nil for a pipe

	mu             sync.Mutex
	statusRequests []string // each credential status request as it was sent
	stores         []string // body of each POST secrets
}

// recorded returns copies of the credential status requests and secret store bodies.
func (a *typedTokenAgent) recorded() (statusRequests, stores []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.statusRequests), slices.Clone(a.stores)
}

func (a *typedTokenAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/cloudflare/credential"):
		sent, _ := httputil.DumpRequest(r, true)
		if a.reads == nil || a.reads.Load() == 0 {
			sent = append([]byte("before a value was typed: "), sent...)
		}
		a.mu.Lock()
		a.statusRequests = append(a.statusRequests, string(sent))
		a.mu.Unlock()
		if a.status == 0 {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(a.status)
		fmt.Fprint(w, a.credential)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/secrets"):
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.stores = append(a.stores, string(body))
		a.mu.Unlock()
		fmt.Fprint(w, `{"ok":true}`)
	default:
		fmt.Fprint(w, a.held)
	}
}

// setToken runs secret set with the manifest and args. The terminal answers each prompt with the next of typed; without
// typed, standard input is what the test made it.
func (a *typedTokenAgent) setToken(t *testing.T, manifestText string, typed []string, args ...string) (int, string, string) {
	t.Helper()
	if typed != nil {
		a.reads = fakeTerminalLines(t, typed...)
	}
	server := httptest.NewServer(a)
	defer server.Close()
	cfg := ingressCLIConfig(t, server.URL)
	var out, errout bytes.Buffer
	args = append([]string{"secret", "set", "-e", "dev", "--config", cfg, "--manifest-dir", secretManifestDir(t, manifestText)}, args...)
	code := Run(args, &out, &errout)
	statusRequests, _ := a.recorded()
	for _, value := range typed {
		assertNotPrinted(t, value, out.String(), errout.String())
		for _, sent := range statusRequests {
			if strings.Contains(sent, value) || strings.HasPrefix(sent, "before") {
				t.Errorf("credential status request %q, want one after the prompt that does not carry the value", sent)
			}
		}
	}
	return code, out.String(), errout.String()
}

// typedTokenCallers are the arguments of the two commands that ask for the ingress token.
var typedTokenCallers = map[string][]string{"named": {"CF_TOKEN"}, "guide": nil}

func TestTypedTokenRefusedForTheAppliedAccountIsNotStored(t *testing.T) {
	fakeCloudflare(t, "right-token", "example.com")
	a := &typedTokenAgent{held: `[{"name":"CF_TOKEN"}]`, status: http.StatusOK, credential: appliedStatus(t, "acct")}
	code, _, errout := a.setToken(t, ingressKedgrYMLWithoutAccount, []string{"mistyped-token"}, "CF_TOKEN")
	if code != 1 || !strings.Contains(errout, "not stored: Cloudflare does not accept this token") {
		t.Errorf("exit %d stderr %q, want exit 1 with the refusal", code, errout)
	}
	statusRequests, stores := a.recorded()
	if len(stores) != 0 || len(statusRequests) != 1 {
		t.Errorf("%d stores and %d status requests, want no store and one status request", len(stores), len(statusRequests))
	}
}

func TestTypedTokenAcceptedForTheAppliedAccountIsStored(t *testing.T) {
	for caller, args := range typedTokenCallers {
		t.Run(caller, func(t *testing.T) {
			fakeCloudflare(t, "right-token", "example.com")
			a := &typedTokenAgent{held: `[]`, status: http.StatusOK, credential: appliedStatus(t, "acct")}
			code, _, errout := a.setToken(t, ingressKedgrYMLWithoutAccount, []string{"right-token"}, args...)
			if code != 0 || !strings.Contains(errout, acceptedNote) || !strings.Contains(errout, "checked: the token sees the zone of api.example.com") {
				t.Errorf("exit %d stderr %q, want exit 0 with the checks of account acct", code, errout)
			}
			statusRequests, stores := a.recorded()
			if len(stores) != 1 || !strings.Contains(stores[0], `"value":"right-token"`) || len(statusRequests) != 1 {
				t.Errorf("stores %q and %d status requests, want the value stored once and one status request", stores, len(statusRequests))
			}
		})
	}
}

// Each value typed in the guide is a check of its own.
func TestGuideAsksForTheAppliedAccountAgainAfterARefusal(t *testing.T) {
	fakeCloudflare(t, "right-token", "example.com")
	a := &typedTokenAgent{held: `[]`, status: http.StatusOK, credential: appliedStatus(t, "acct")}
	code, _, errout := a.setToken(t, ingressKedgrYMLWithoutAccount, []string{"mistyped-token", "right-token"})
	if code != 0 || !strings.Contains(errout, "not stored: Cloudflare does not accept this token") || !strings.Contains(errout, acceptedNote) {
		t.Errorf("exit %d stderr %q, want a refusal and then the checks of account acct", code, errout)
	}
	statusRequests, stores := a.recorded()
	if len(stores) != 1 || !strings.Contains(stores[0], `"value":"right-token"`) || len(statusRequests) != 2 {
		t.Errorf("stores %q and %d status requests, want the second value stored and two status requests", stores, len(statusRequests))
	}
}

func TestTypedTokenIsStoredWhenTheAppliedAccountIsNotKnown(t *testing.T) {
	const marker = "agent-marker-51"
	for _, tc := range []struct {
		name, credential string
		status           int
		note             string
	}{
		{"no applied account", appliedStatus(t, ""), http.StatusOK, noAppliedAccountNote},
		{"no such route", `{"code":"not_found","message":"` + marker + ` test-token"}`, http.StatusNotFound, unknownAppliedNote},
		{"server error", `{"code":"operation_failed","message":"` + marker + ` test-token"}`, http.StatusInternalServerError, unknownAppliedNote},
		{"status of another project", strings.Replace(appliedStatus(t, "acct"), `"demo"`, `"`+marker+`"`, 1), http.StatusOK, unknownAppliedNote},
		{"not a status", marker + " test-token", http.StatusOK, unknownAppliedNote},
		{"no answer", "", 0, unknownAppliedNote},
	} {
		for caller, args := range typedTokenCallers {
			t.Run(tc.name+"/"+caller, func(t *testing.T) {
				_, requests := fakeCloudflare(t, "right-token", "example.com")
				a := &typedTokenAgent{held: `[]`, status: tc.status, credential: tc.credential}
				code, out, errout := a.setToken(t, ingressKedgrYMLWithoutAccount, []string{"typed-value"}, args...)
				if code != 0 || strings.Count(errout, "checked:") != 1 || strings.Count(errout, tc.note+"\n") != 1 {
					t.Errorf("exit %d stderr %q, want exit 0 and only the note %q", code, errout, tc.note)
				}
				for _, private := range []string{marker, "test-token"} {
					assertNotPrinted(t, private, out, errout)
				}
				statusRequests, stores := a.recorded()
				if len(stores) != 1 || !strings.Contains(stores[0], `"value":"typed-value"`) || len(statusRequests) == 0 {
					t.Errorf("stores %q and %d status requests, want the value stored after a status request", stores, len(statusRequests))
				}
				if n := requests.Load(); n != 0 {
					t.Errorf("Cloudflare received %d requests, want none", n)
				}
			})
		}
	}
}

func TestAppliedAccountIsNotAskedForWithoutNeed(t *testing.T) {
	// Applied ingress uses another account here, so using it would refuse the token that the manifest's account accepts.
	other := appliedStatus(t, "acct-other")
	for caller, args := range typedTokenCallers {
		t.Run("account in the manifest/"+caller, func(t *testing.T) {
			fakeCloudflare(t, "right-token", "example.com")
			a := &typedTokenAgent{held: `[]`, status: http.StatusOK, credential: other}
			code, _, errout := a.setToken(t, ingressKedgrYML, []string{"right-token"}, args...)
			statusRequests, stores := a.recorded()
			if code != 0 || !strings.Contains(errout, acceptedNote+"\n") || len(stores) != 1 || len(statusRequests) != 0 {
				t.Errorf("exit %d stderr %q, %d stores, status requests %q: want the manifest's account checked and no status request", code, errout, len(stores), statusRequests)
			}
		})
	}
	t.Run("piped value", func(t *testing.T) {
		_, requests := fakeCloudflare(t, "right-token", "example.com")
		withStdin(t, "piped-value\n")
		a := &typedTokenAgent{held: `[]`, status: http.StatusOK, credential: other}
		code, _, errout := a.setToken(t, ingressKedgrYMLWithoutAccount, nil, "CF_TOKEN")
		statusRequests, stores := a.recorded()
		if code != 0 || errout != "" || len(stores) != 1 || len(statusRequests) != 0 || requests.Load() != 0 {
			t.Errorf("exit %d stderr %q, %d stores, status requests %q, %d Cloudflare requests: want the value stored without a check", code, errout, len(stores), statusRequests, requests.Load())
		}
	})
}

// The status command without selectors reports the local session, not this environment.
func TestRecordedAccountsDisagreeNamesTheEnvironmentStatus(t *testing.T) {
	for _, explicitConfig := range []bool{true, false} {
		name := "KEDGR_CONFIG"
		if explicitConfig {
			name = "--config"
		}
		t.Run(name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, _, _, _, _, _ := rotateFixture(t, agent)
			agent.credential.AppliedAccountID = "acct-other"
			t.Setenv("KEDGR_CONFIG", cfg)
			selection := selectionInput{contexts: []string{"shop/prod"}}
			selected := " --context shop/prod"
			if explicitConfig {
				selection.config = cfg
				selected += ` --config "` + cfg + `"`
			}
			sel, err := resolveSelection("cloudflare status", selection)
			if err != nil {
				t.Fatal(err)
			}
			agentTarget, err := sel.target(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := manifest.LoadDetailed(writeAccessManifestFixture(t, t.TempDir(), withoutAccountID(t, connectBaseManifest)), "prod")
			if err != nil {
				t.Fatal(err)
			}
			_, err = checkCloudflareConnectionTarget(context.Background(), sel, agentTarget, loaded, "CF_TOKEN", "")
			want := "review kedgr cloudflare status" + selected + " and kedgr ingress status"
			if err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Fatalf("error %v, want it to end with %q", err, want)
			}
		})
	}
}
