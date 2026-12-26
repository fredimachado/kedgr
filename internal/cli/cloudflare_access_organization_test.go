package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

func accessSessionScopes() []string {
	scopes, _ := cfoauth.ProfileScopes("dns")
	return append(scopes, cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite)
}

// organizationFixture is shop/prod with manifestYAML linked, signed in with scopes, in an account whose Zero Trust
// organization is gone. installed says whether an Access-capable credential is on the agent.
func organizationFixture(t *testing.T, manifestYAML string, scopes []string, installed bool) (*fakeConnectAgent, string, *cftest.OAuthFake) {
	t.Helper()
	t.Setenv("KEDGR_ENV", "")
	t.Setenv("CI", "")
	agent, cfg, fake, tokenID := managedAccessFixture(t, scopes)
	fake.AddAccount("acct-shop", "Shop").SetOrganization("", "")
	if installed {
		agent.credential.Checks = []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: tokenID, State: "ok"},
			{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
			{Kind: "zone", ResourceID: agent.credential.RequiredZoneIDs[0], State: "ok"},
			{Kind: "access_organizations", ResourceID: "acct-shop", State: "missing"},
			{Kind: "access_apps", ResourceID: "acct-shop", State: "unchecked"},
		}
	} else {
		agent.credential = newFakeConnectAgent(t, "shop", "prod").credential
	}
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": writeAccessManifestFixture(t, t.TempDir(), manifestYAML)}); err != nil {
		t.Fatal(err)
	}
	oldTTY, oldConfirm := cloudflareIsTTY, cloudflareConfirmFunc
	t.Cleanup(func() { cloudflareIsTTY, cloudflareConfirmFunc = oldTTY, oldConfirm })
	cloudflareIsTTY = func(any) bool { return true }
	cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) { return true, nil }
	return agent, cfg, fake
}

// assertNothingWritten checks that neither Cloudflare nor the agent saw a write in calls.
func assertNothingWritten(t *testing.T, agent *fakeConnectAgent, calls []cftest.APICall) {
	t.Helper()
	assertNoCredentialIssued(t, agent, calls)
	if deleted := deletedTokenIDs(calls); len(deleted) != 0 {
		t.Errorf("deleted Cloudflare tokens %v, want none", deleted)
	}
	if n := len(agent.recordedSecretDeletes()); n != 0 {
		t.Errorf("sent %d secret deletions, want none", n)
	}
}

func TestMissingAccessOrganizationStopsBeforeTokenCreation(t *testing.T) {
	const missing = "Cloudflare Zero Trust organization not found for this account"
	for _, state := range []struct {
		name, command string
		installed     bool
		run           func(args []string, out, errout io.Writer) int
		modes         [][]string
	}{
		{"first connect", "connect", false, runCloudflareConnect, [][]string{{"--dry-run"}, {"--dry-run", "--json"}, {"--confirm", "shop/prod"}, {"--confirm", "shop/prod", "--json"}, nil}},
		{"reconnect", "connect", true, runCloudflareConnect, [][]string{{"--dry-run"}, {"--dry-run", "--json"}, {"--confirm", "shop/prod"}, {"--confirm", "shop/prod", "--json"}, nil}},
		{"rotate", "rotate", true, runCloudflareRotate, [][]string{nil, {"--confirm", "shop/prod"}, {"--confirm", "shop/prod", "--json"}}},
	} {
		for _, mode := range state.modes {
			t.Run(strings.TrimSpace(state.name+" "+strings.Join(mode, " ")), func(t *testing.T) {
				agent, cfg, fake := organizationFixture(t, accessProtectedManifest, accessSessionScopes(), state.installed)
				cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
					t.Errorf("asked %q for a credential that cannot work", prompt)
					return true, nil
				}
				next := "set up a Cloudflare Zero Trust organization for account acct-shop, then re-run kedgr cloudflare " + state.command + ` --context shop/prod --config "` + cfg + `"`
				installed := agent.credential.Current
				before := len(fake.Calls())
				var out, errs bytes.Buffer
				code := state.run(append([]string{"--context", "shop/prod", "--config", cfg}, mode...), &out, &errs)
				assertNothingWritten(t, agent, fake.Calls()[before:])
				if agent.credential.Current != installed {
					t.Errorf("the installed credential changed to %+v", agent.credential.Current)
				}
				if code != 1 {
					t.Errorf("exit %d, want 1", code)
				}

				dryRun, asJSON := slices.Contains(mode, "--dry-run"), slices.Contains(mode, "--json")
				message := errs.String()
				if dryRun {
					message = out.String()
				}
				want := missing + "; " + next
				if dryRun && asJSON {
					want = inJSON(want)
				}
				if !strings.Contains(message, want) {
					t.Errorf("no reason and next step\nstdout: %s\nstderr: %s", out.String(), errs.String())
				}
				if !asJSON {
					return
				}
				if dryRun {
					var doc cloudflareConnectPreview
					if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
						t.Fatalf("decode preview: %v\n%s", err, out.String())
					}
					if !doc.Incomplete || doc.PlannedAction != "incomplete" || doc.IncompleteReason != missing+"; "+next || doc.AdditionalConsent {
						t.Errorf("preview %+v, want an incomplete plan for the missing organization", doc)
					}
					return
				}
				var doc cloudflareConnectOutcomeJSON
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("decode outcome: %v\n%s", err, out.String())
				}
				if doc.RecoveryGuidance != next || doc.CredentialInstalled != state.installed || doc.CredentialConfirmed || doc.RetirementPending {
					t.Errorf("outcome %+v, want the next step and credential_installed %v", doc, state.installed)
				}
			})
		}
	}
}

// The organization can only be read once the Access scopes are granted. Finding it missing then takes no second consent.
func TestMissingAccessOrganizationAfterAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name, account string
		run           func(args []string, out, errout io.Writer) int
		installed     bool
		want          string
	}{
		{"connect", "acct-shop", runCloudflareConnect, false, "set up a Cloudflare Zero Trust organization for account acct-shop, then re-run kedgr cloudflare connect"},
		{"rotate", "acct-shop", runCloudflareRotate, true, "set up a Cloudflare Zero Trust organization for account acct-shop, then re-run kedgr cloudflare rotate"},
		{"connect as an identity of another account", "acct-first", runCloudflareConnect, false, "Cloudflare account changed during authorization."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scopes, _ := cfoauth.ProfileScopes("dns")
			agent, cfg, fake := organizationFixture(t, withoutAccountID(t, accessProtectedManifest), scopes, tc.installed)
			first := fake.AddAccount("acct-first", "First")
			first.AddZone("example.com")
			first.SetOrganization("", "")
			browsers := 0
			cloudflareBrowserOpener = func(_ context.Context, link string) error {
				browsers++
				rt, err := cloudflareRuntimeProvider()
				if err != nil {
					return err
				}
				return completeFakeStartURL(link, fake, rt.ClientID, accessSessionScopes(), tc.account)
			}
			var prompts []string
			cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
				prompts = append(prompts, prompt)
				return true, nil
			}
			before := len(fake.Calls())
			var out, errs bytes.Buffer
			if code := tc.run([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs); code != 1 || !strings.Contains(errs.String(), tc.want) {
				t.Errorf("exit %d, want 1 with %q\nstdout: %s\nstderr: %s", code, tc.want, out.String(), errs.String())
			}
			if browsers != 1 || !slices.Equal(prompts, []string{"Authorize additional Cloudflare permissions? [y/N] "}) {
				t.Errorf("opened the browser %d times and asked %q, want one authorization", browsers, prompts)
			}
			assertNothingWritten(t, agent, fake.Calls()[before:])
		})
	}
}

func TestCloudflareGuideReportsMissingAccessOrganization(t *testing.T) {
	f := newCloudflareGuideFixture(t, false)
	f.dir = secretManifestDir(t, strings.Replace(accessProtectedDNSOffManifest, "    dns: false\n", "    dns: true\n", 1))
	f.fake.AddAccount("acct-shop", "Shop").SetOrganization("", "")
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Login(context.Background(), cfoauth.Authorization{Scopes: accessSessionScopes(), Start: func(link string) error {
		return completeFakeStartURL(link, f.fake, rt.ClientID, accessSessionScopes(), "acct-shop")
	}}); err != nil {
		t.Fatal(err)
	}
	fakeTerminalLines(t, "1")
	before := len(f.fake.Calls())
	code, out, errs := f.run()
	if want := "Cloudflare Zero Trust organization not found for this account"; code != 1 || !strings.Contains(errs, want) {
		t.Errorf("exit %d, want 1 with %q\nstdout: %s\nstderr: %s", code, want, out, errs)
	}
	if n := f.browsers.Load(); n != 0 {
		t.Errorf("opened the browser %d times, want none", n)
	}
	assertNothingWritten(t, f.agent, f.fake.Calls()[before:])
}

// Only Cloudflare's own answer that the organization does not exist stops the command. The fault takes the first read,
// the one with the operator's session, so the candidate's read then finds the organization.
func TestUnreadableAccessOrganizationGoesOn(t *testing.T) {
	for _, fault := range []cftest.OAuthFault{
		{Mode: "status", Status: http.StatusForbidden},
		{Mode: "status", Status: http.StatusServiceUnavailable},
		{Mode: "malformed"},
	} {
		for _, tc := range []struct {
			name      string
			installed bool
			run       func(args []string, out, errout io.Writer) int
		}{
			{"first connect", false, runCloudflareConnect},
			{"rotate", true, runCloudflareRotate},
		} {
			t.Run(fmt.Sprintf("%s %s %d", tc.name, fault.Mode, fault.Status), func(t *testing.T) {
				_, cfg, fake := organizationFixture(t, accessProtectedManifest, accessSessionScopes(), tc.installed)
				fake.AddAccount("acct-shop", "Shop").SetOrganization("fixture.cloudflareaccess.com", "24h")
				fault.Operation, fault.AccountID, fault.Phase = "access_organizations", "acct-shop", "before"
				fake.SetFault(fault)
				before := len(fake.Calls())
				var out, errs bytes.Buffer
				if code := tc.run([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs); code != 0 {
					t.Errorf("exit %d, want 0\nstdout: %s\nstderr: %s", code, out.String(), errs.String())
				}
				calls := fake.Calls()[before:]
				read := slices.IndexFunc(calls, func(c cftest.APICall) bool { return c.Operation == "access_organizations" })
				created := slices.IndexFunc(calls, func(c cftest.APICall) bool { return c.Operation == "tokens_create" })
				if read < 0 || created < read || countFakeOp(calls, "tokens_create") != 1 {
					t.Errorf("first organization read at call %d and creation at %d, want one creation after the failed read", read, created)
				}
			})
		}
	}
}

func TestCredentialWithoutAccessNeverReadsTheOrganization(t *testing.T) {
	for _, tc := range []struct {
		name string
		// reduce starts from an installed Access-capable credential that nothing on the agent needs any more.
		reduce bool
		mode   []string
	}{
		{"preview", false, []string{"--dry-run"}},
		{"first connect", false, []string{"--confirm", "shop/prod"}},
		{"connect that drops Access", true, []string{"--confirm", "shop/prod"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent, cfg, fake := organizationFixture(t, connectBaseManifest, accessSessionScopes(), tc.reduce)
			agent.credential.AccessOutstanding = false
			before := len(fake.Calls())
			var out, errs bytes.Buffer
			if code := runCloudflareConnect(append([]string{"--context", "shop/prod", "--config", cfg}, tc.mode...), &out, &errs); code != 0 {
				t.Errorf("exit %d, want 0\nstdout: %s\nstderr: %s", code, out.String(), errs.String())
			}
			if n := countFakeOp(fake.Calls()[before:], "access_organizations"); n != 0 {
				t.Errorf("read the organization %d times, want none", n)
			}
			if text := out.String() + errs.String(); strings.Contains(text, "Zero Trust") {
				t.Errorf("mentions Zero Trust: %s", text)
			}
		})
	}
}

func TestRotateWithoutAccessNeverReadsTheOrganization(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, accountID, _, _, _ := rotateFixture(t, agent)
	fake.AddAccount(accountID, "").SetOrganization("", "")
	before := len(fake.Calls())
	var out, errs bytes.Buffer
	if code := runCloudflareRotate([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs); code != 0 {
		t.Errorf("exit %d, want 0\nstdout: %s\nstderr: %s", code, out.String(), errs.String())
	}
	if n := countFakeOp(fake.Calls()[before:], "access_organizations"); n != 0 {
		t.Errorf("read the organization %d times, want none", n)
	}
}
