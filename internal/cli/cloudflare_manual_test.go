package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cloudflare/cftest"
)

const (
	manualValue    = "supplied-cli-token-0123456789"
	manualApproval = "abababababababababababababababab"
	manualResume   = "kedgr cloudflare disconnect --context shop/prod --resume"
)

type manualFixture struct {
	t                      *testing.T
	agent                  *fakeConnectAgent
	fake                   *cftest.OAuthFake
	cfg, account, zone, id string // id is the managed token's
}

// newManualFixture is an environment that publishes on a managed credential, with standard input a pipe holding stdin.
func newManualFixture(t *testing.T, stdin string) *manualFixture {
	t.Helper()
	f := &manualFixture{t: t, agent: newFakeConnectAgent(t, "shop", "prod")}
	f.cfg, f.fake, f.account, f.zone, f.id, _ = rotateFixture(t, f.agent)
	withStdin(t, stdin)
	old := hiddenInput
	hiddenInput = func() (func(context.Context) ([]byte, error), bool) { return nil, false }
	t.Cleanup(func() { hiddenInput = old })
	return f
}

// run runs a cloudflare subcommand on shop/prod and fails when the supplied value is printed or saved on this machine.
func (f *manualFixture) run(sub string, args ...string) (int, string, string) {
	f.t.Helper()
	code, out, errs := runCLI(append([]string{"cloudflare", sub, "--context", "shop/prod"}, args...)...)
	assertNotPrinted(f.t, manualValue, out, errs)
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		f.t.Fatal(err)
	}
	for _, dir := range []string{rt.StateDir, filepath.Dir(f.cfg)} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if bytes.Contains(data, []byte(manualValue)) {
				f.t.Errorf("%s holds the supplied token", path)
			}
			return err
		})
		if err != nil {
			f.t.Fatal(err)
		}
	}
	return code, out, errs
}

func (f *manualFixture) posts() []api.SecretRequest {
	f.agent.mu.Lock()
	defer f.agent.mu.Unlock()
	return slices.Clone(f.agent.secretPosts)
}

func (f *manualFixture) status() api.CloudflareCredentialStatus {
	f.agent.mu.Lock()
	defer f.agent.mu.Unlock()
	return f.agent.credential
}

func requireTexts(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

func TestCloudflareUseManual(t *testing.T) {
	t.Run("piped value", func(t *testing.T) {
		f := newManualFixture(t, manualValue+"\r\n")
		code, out, errs := f.run("use-manual", "--confirm", "shop/prod")
		if code != 0 || errs != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
		}
		requireTexts(t, out,
			"Replace the managed Cloudflare credential of shop/prod with a token you supply:\n",
			"kedgr-shop-prod-old ("+f.id+")", "DNS Write and Zone Read on zones "+f.zone,
			"CF_TOKEN is an ordinary secret: secret commands can change it and apps that name it can read it.",
			"The agent checked the supplied token, stored it under CF_TOKEN and uses it from now on. Published resources were unchanged.\n",
			"  Kedgr leaves the managed token at Cloudflare until "+manualResume+" retires it.\n",
			"Kedgr did not delete the previous managed token at Cloudflare. To retire it, run:\n  "+manualResume+"\n")
		if strings.Count(out, cloudflareManualLimit) != 2 {
			t.Errorf("the limit of the check is not stated before and after: %s", out)
		}
		posts := f.posts()
		if len(posts) != 1 || *posts[0].Value != manualValue || *posts[0].Name != "CF_TOKEN" || posts[0].DryRun != nil ||
			posts[0].Cloudflare.Action != "replace_manual" || *posts[0].Cloudflare.ExpectedRevision != 1 || !validCloudflareAttemptID(posts[0].Cloudflare.AttemptID) {
			t.Fatalf("sent %+v", posts)
		}
		if len(deletedTokenIDs(f.fake.Calls())) != 0 {
			t.Fatal("the replacement deleted a token")
		}
	})

	t.Run("JSON", func(t *testing.T) {
		f := newManualFixture(t, manualValue)
		code, out, errs := f.run("use-manual", "--confirm", "shop/prod", "--json")
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 0 {
			t.Fatalf("exit %d, %v: %s%s", code, err, out, errs)
		}
		if doc.OutcomeState != "manual" || doc.OutcomeAction != "replace_manual" || !doc.CredentialInstalled || !doc.CredentialConfirmed ||
			!doc.RetirementPending || doc.TargetSecret != "CF_TOKEN" || doc.ExternalTokenLeftAlone {
			t.Fatalf("document %s", out)
		}
		requireTexts(t, doc.RecoveryGuidance, manualResume, cloudflareManualLimit)
		requireTexts(t, errs, cloudflareManualLimit)
	})

	t.Run("terminal confirms before it reads", func(t *testing.T) {
		f := newManualFixture(t, "")
		reads := fakeTerminal(t, manualValue)
		old := cloudflareConfirmFunc
		t.Cleanup(func() { cloudflareConfirmFunc = old })
		answer := false
		cloudflareConfirmFunc = func(_ context.Context, _ io.Writer, prompt, _ string) (bool, error) {
			if reads.Load() != 0 {
				t.Error("the value was read before the confirmation")
			}
			requireTexts(t, prompt, f.id, "shop/prod")
			return answer, nil
		}
		if code, _, _ := f.run("use-manual"); code != 1 || reads.Load() != 0 || len(f.posts()) != 0 {
			t.Fatalf("declined: exit %d, %d reads, %d requests", code, reads.Load(), len(f.posts()))
		}
		answer = true
		code, out, errs := f.run("use-manual")
		if code != 0 || reads.Load() != 1 || len(f.posts()) != 1 {
			t.Fatalf("exit %d, %d reads, %d requests: %s%s", code, reads.Load(), len(f.posts()), out, errs)
		}
		requireTexts(t, errs, "New Cloudflare token for CF_TOKEN (hidden): ")
	})

	t.Run("held", func(t *testing.T) {
		f := newManualFixture(t, manualValue)
		f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			return http.StatusAccepted, f.heldReply(req, nil)
		}
		before := f.status()
		code, out, errs := f.run("use-manual", "--confirm", "shop/prod")
		if code != exitHeld || errs != "" {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		requireTexts(t, out, "held for approval: "+manualApproval+"\n", "Nothing has changed yet",
			"approve "+manualApproval+", check kedgr cloudflare status --context shop/prod, then run "+manualResume)
		if strings.Contains(out, "uses it from now on") || f.status().Revision != before.Revision {
			t.Fatalf("a held request reads as done: %s", out)
		}
	})

	t.Run("usage errors never repeat an argument", func(t *testing.T) {
		f := newManualFixture(t, manualValue)
		for _, args := range [][]string{
			{manualValue}, {"--", manualValue}, {"--token", manualValue}, {"--" + manualValue}, {"--json=" + manualValue},
			{"--help", manualValue}, {"--resume"}, {"--dry-run"}, {"--confirm", " "}, {"-e", "prod"},
		} {
			code, out, errs := f.run("use-manual", args...)
			if code != 2 || out != "" || !strings.Contains(errs, "usage: kedgr cloudflare use-manual ") {
				t.Errorf("%d arguments: exit %d, stdout %q, stderr %q", len(args), code, out, errs)
			}
		}
		if len(f.agent.requests) != 0 {
			t.Fatalf("a usage error reached the agent: %v", f.agent.requests)
		}
	})

	t.Run("refused before the value is read", func(t *testing.T) {
		const stdin = "y\n" + manualValue + "\n"
		for name, tc := range map[string]struct {
			prepare func(f *manualFixture)
			args    []string
			want    string
		}{
			"no confirmation":  {args: []string{}, want: "requires --confirm shop/prod"},
			"JSON unconfirmed": {args: []string{"--json"}, want: "requires --confirm shop/prod"},
			"another target":   {args: []string{"--confirm", "shop/lab"}, want: "--confirm does not match selected target shop/prod"},
			"deploy token":     {prepare: func(f *manualFixture) { f.agent.scope = "deploy" }, want: "requires an admin token"},
			"manual already":   {prepare: func(f *manualFixture) { f.agent.credential.Mode, f.agent.credential.Current = "manual", nil }, want: "replace it with kedgr secret set CF_TOKEN"},
			"no credential":    {prepare: func(f *manualFixture) { f.agent.credential.Mode, f.agent.credential.Current = "missing", nil }, want: "store a manual token with kedgr secret set CF_TOKEN --project shop -e prod"},
			"no credential and no name": {prepare: func(f *manualFixture) {
				f.agent.credential.Mode, f.agent.credential.Current, f.agent.credential.SecretName = "missing", nil, ""
			}, want: "store a manual token under the name in ingress.cloudflare.api_token_secret with kedgr secret set --project shop -e prod"},
			"detached": {prepare: func(f *manualFixture) {
				f.agent.storeManual(api.SecretRequest{Cloudflare: &api.CloudflareSecretChange{AttemptID: "33333333333333333333333333333333"}})
			}, want: "run " + manualResume},
			"rotation unretired": {prepare: func(f *manualFixture) {
				older := *f.agent.credential.Current
				older.ID = "tok-older"
				f.agent.credential.Previous, f.agent.credential.ActionRequired = &older, "retire_previous"
			}, want: "run kedgr cloudflare rotate --context shop/prod --resume"},
			"pending approval": {prepare: func(f *manualFixture) {
				f.agent.approvals = []api.ApprovalInfo{{ID: manualApproval, Status: "pending"}}
			}, want: "resolve pending approval " + manualApproval},
			"unknown approval":     {prepare: func(f *manualFixture) { f.agent.approvals = []api.ApprovalInfo{{ID: manualApproval, Status: "odd"}} }, want: "unrecognized approval status"},
			"approvals unreadable": {prepare: func(f *manualFixture) { f.agent.approvalsErr = true }, want: "approval inventory could not be read"},
			"unfinished attempt":   {prepare: func(f *manualFixture) { f.saveAttempt() }, want: "run kedgr cloudflare rotate --context shop/prod --resume"},
		} {
			t.Run(name, func(t *testing.T) {
				f := newManualFixture(t, stdin)
				if tc.prepare != nil {
					tc.prepare(f)
				}
				if tc.args == nil {
					tc.args = []string{"--confirm", "shop/prod"}
				}
				code, out, errs := f.run("use-manual", tc.args...)
				if code != 1 || len(f.posts()) != 0 {
					t.Fatalf("exit %d, %d requests", code, len(f.posts()))
				}
				requireTexts(t, out+errs, tc.want)
				if left, err := io.ReadAll(os.Stdin); err != nil || string(left) != stdin {
					t.Fatalf("standard input was read: %d bytes left, %v", len(left), err)
				}
			})
		}
	})

	t.Run("refused values are not sent", func(t *testing.T) {
		for name, value := range map[string]string{
			"empty": "", "two lines": manualValue + "\n" + manualValue, "space": manualValue + " x", "control": manualValue + "\x1b",
			"quote": `alpha"bravo`, "slash": "alpha/bravo", "invalid UTF-8": manualValue + "\xff",
			"account": "acct-shop", "secret name": "CF_TOKEN",
		} {
			f := newManualFixture(t, value)
			if code, out, errs := f.run("use-manual", "--confirm", "shop/prod"); code != 1 || errs == "" || len(f.posts()) != 0 {
				t.Errorf("%s: exit %d, %d requests: %s%s", name, code, len(f.posts()), out, errs)
			}
		}
	})

	t.Run("a change after the preview stops the request", func(t *testing.T) {
		for name, change := range map[string]func(c *api.CloudflareCredentialStatus){
			"revision":    func(c *api.CloudflareCredentialStatus) { c.Revision++ },
			"token":       func(c *api.CloudflareCredentialStatus) { cur := *c.Current; cur.ID = "tok-other"; c.Current = &cur },
			"zones":       func(c *api.CloudflareCredentialStatus) { c.RequiredZoneIDs = append(c.RequiredZoneIDs, "zone-new") },
			"Access":      func(c *api.CloudflareCredentialStatus) { c.AccessOutstanding = true },
			"approval":    nil,
			"other scope": nil,
		} {
			t.Run(name, func(t *testing.T) {
				f := newManualFixture(t, manualValue)
				fakeTerminal(t, manualValue)
				old := cloudflareConfirmFunc
				t.Cleanup(func() { cloudflareConfirmFunc = old })
				cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) {
					f.agent.mu.Lock()
					defer f.agent.mu.Unlock()
					switch {
					case change != nil:
						change(&f.agent.credential)
					case name == "approval":
						f.agent.approvals = []api.ApprovalInfo{{ID: manualApproval, Status: "pending"}}
					default:
						f.agent.scope = "deploy"
					}
					return true, nil
				}
				if code, out, errs := f.run("use-manual"); code != 1 || errs == "" || len(f.posts()) != 0 {
					t.Fatalf("exit %d, %d requests: %s%s", code, len(f.posts()), out, errs)
				}
			})
		}
	})
}

// saveAttempt leaves an unfinished rotation on this machine.
func (f *manualFixture) saveAttempt() {
	f.t.Helper()
	target, err := resolveCloudflareTarget(f.t.Context(), "cloudflare rotate", cloudflareFlags{selection: selectionInput{contexts: []string{"shop/prod"}, config: f.cfg}})
	if err != nil {
		f.t.Fatal(err)
	}
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		f.t.Fatal(err)
	}
	key := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	if err := writeCloudflareAttempt(cloudflareAttemptDir(rt.StateDir, key), cloudflareAttempt{
		Version: cloudflareAttemptVersion, ID: "11111111111111111111111111111111", Action: "rotate", Phase: cloudflareAttemptPhaseInit, ClientID: rt.ClientID,
		TargetKey: key, Project: "shop", Environment: "prod", SecretName: "CF_TOKEN", Name: "kedgr-shop-prod-new", AccountID: f.account,
		PreviousTokenID: f.id, ExpectedRevision: 1, StartedAt: time.Now().UTC(),
	}); err != nil {
		f.t.Fatal(err)
	}
}

// heldReply is the agent's answer when it holds req, with spoil applied to the plan.
func (f *manualFixture) heldReply(req api.SecretRequest, spoil func(p *api.SecretPlan)) []byte {
	st := f.status()
	p := api.SecretPlan{Action: "secret set", Exists: true, Name: "CF_TOKEN", Cloudflare: &api.CloudflareSecretPlan{
		Action: "replace_manual", ExpectedRevision: 1, AccountID: f.account, AttemptID: req.Cloudflare.AttemptID, Current: st.Current,
		Dependencies: st.Dependencies, RequiredZoneIDs: st.RequiredZoneIDs,
	}}
	if spoil != nil {
		spoil(&p)
	}
	raw, _ := json.Marshal(p)
	reply, _ := json.Marshal(api.ApprovalHeld{ID: manualApproval, Expires: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Plan: raw})
	return reply
}

func TestCloudflareUseManualRecovery(t *testing.T) {
	fail := func(status int, code api.ErrorCode, message string) (int, []byte) {
		raw, _ := json.Marshal(api.Error{Code: code, Message: message})
		return status, raw
	}
	// Each case is one answer to the only request. stored says whether the agent had committed the token.
	for _, tc := range []struct {
		name   string
		stored bool
		alter  func(c *api.CloudflareCredentialStatus)
		answer func(f *manualFixture, req api.SecretRequest, receipt api.SecretSetResult) (int, []byte)
		code   int
		state  string
		want   string
	}{
		{name: "stored, answer unreadable", stored: true, state: "manual", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return 200, []byte(`{"ok":`)
		}},
		{name: "stored, gateway error", stored: true, state: "manual", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return 502, []byte("bad gateway")
		}},
		{name: "stored, agent state error", stored: true, state: "manual", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return fail(500, "state_unavailable", "state unavailable")
		}},
		{name: "stored, receipt with registry results", stored: true, state: "manual", answer: func(_ *manualFixture, _ api.SecretRequest, r api.SecretSetResult) (int, []byte) {
			r.Registry = "ghcr.io"
			raw, _ := json.Marshal(r)
			return 200, raw
		}},
		{name: "another attempt stored", stored: true, code: 1, state: "uncertain", want: "does not confirm", alter: func(c *api.CloudflareCredentialStatus) { c.AttemptID = "ffffffffffffffffffffffffffffffff" }},
		{name: "old revision", stored: true, code: 1, state: "uncertain", want: "does not confirm", alter: func(c *api.CloudflareCredentialStatus) { c.Revision-- }},
		{name: "later revision", stored: true, code: 1, state: "uncertain", want: "does not confirm", alter: func(c *api.CloudflareCredentialStatus) { c.Revision++ }},
		{name: "another previous token", stored: true, code: 1, state: "uncertain", want: "does not confirm", alter: func(c *api.CloudflareCredentialStatus) {
			other := *c.Previous
			other.ID = "tok-other"
			c.Previous = &other
		}},
		{name: "another secret", stored: true, code: 1, state: "uncertain", want: "does not confirm", alter: func(c *api.CloudflareCredentialStatus) { c.SecretName = "OTHER_TOKEN" }},
		{name: "nothing stored, answer lost", code: 1, state: "uncertain", want: "does not confirm"},
		{name: "stored, receipt with a service error", stored: true, state: "manual", answer: func(_ *manualFixture, _ api.SecretRequest, r api.SecretSetResult) (int, []byte) {
			r.ServicesError = "services could not be read"
			raw, _ := json.Marshal(r)
			return 200, raw
		}},
		{name: "receipt with a service error, nothing stored", code: 1, state: "uncertain", want: "does not confirm", answer: func(f *manualFixture, req api.SecretRequest, _ api.SecretSetResult) (int, []byte) {
			raw, _ := json.Marshal(api.SecretSetResult{OK: true, ServicesError: "services could not be read", Cloudflare: &api.CloudflareReceipt{Revision: 2, AttemptID: req.Cloudflare.AttemptID, TokenID: f.id}})
			return 200, raw
		}},
		{name: "receipt without a commit", code: 1, state: "uncertain", want: "does not confirm", answer: func(_ *manualFixture, req api.SecretRequest, _ api.SecretSetResult) (int, []byte) {
			raw, _ := json.Marshal(api.SecretSetResult{OK: true, Cloudflare: &api.CloudflareReceipt{Revision: 1, AttemptID: req.Cloudflare.AttemptID, TokenID: "tok-other"}})
			return 200, raw
		}},
		{name: "receipt of another attempt", code: 1, state: "uncertain", want: "does not confirm", answer: func(f *manualFixture, _ api.SecretRequest, _ api.SecretSetResult) (int, []byte) {
			raw, _ := json.Marshal(api.SecretSetResult{OK: true, Cloudflare: &api.CloudflareReceipt{Revision: 2, AttemptID: strings.Repeat("2", 32), TokenID: f.id}})
			return 200, raw
		}},
		{name: "receipt for another token", code: 1, state: "uncertain", want: "does not confirm", answer: func(_ *manualFixture, req api.SecretRequest, _ api.SecretSetResult) (int, []byte) {
			raw, _ := json.Marshal(api.SecretSetResult{OK: true, Cloudflare: &api.CloudflareReceipt{Revision: 2, AttemptID: req.Cloudflare.AttemptID, TokenID: "tok-other"}})
			return 200, raw
		}},
		{name: "readback failed", stored: true, code: 1, state: "verification_failed", want: "could not confirm it", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return fail(502, "cloudflare_readback_failed", "stored, but")
		}},
		{name: "token refused", code: 1, state: "refused", want: "lacks required permissions", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return fail(400, "cloudflare_permission_refused", "candidate Cloudflare token lacks required permissions "+manualValue)
		}},
		{name: "Cloudflare unavailable", code: 1, state: "refused", want: "could not verify", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return fail(503, "cloudflare_unavailable", "Cloudflare could not verify the candidate token")
		}},
		{name: "older agent", code: 1, state: "refused", want: "invalid request", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return fail(400, "bad_request", "invalid request")
		}},
		{name: "no route", code: 1, state: "refused", want: "HTTP 404", answer: func(*manualFixture, api.SecretRequest, api.SecretSetResult) (int, []byte) {
			return fail(404, "not_found", "not found")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManualFixture(t, manualValue)
			f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
				var receipt api.SecretSetResult
				if tc.stored {
					receipt = f.agent.storeManual(req)
				}
				f.agent.mu.Lock()
				if tc.alter != nil {
					tc.alter(&f.agent.credential)
				}
				f.agent.requests = nil
				f.agent.mu.Unlock()
				if tc.answer == nil {
					panic(http.ErrAbortHandler)
				}
				return tc.answer(f, req, receipt)
			}
			code, out, errs := f.run("use-manual", "--confirm", "shop/prod", "--json")
			var doc cloudflareConnectOutcomeJSON
			if err := json.Unmarshal([]byte(out), &doc); err != nil || code != tc.code || doc.OutcomeState != tc.state || doc.CredentialConfirmed != (tc.code == 0) {
				t.Fatalf("exit %d, %v: %s%s", code, err, out, errs)
			}
			requireTexts(t, errs, tc.want)
			if len(f.posts()) != 1 {
				t.Fatalf("the token was sent %d times", len(f.posts()))
			}
			reads := 0
			for _, r := range f.agent.requests {
				if strings.HasSuffix(r, "/cloudflare/credential") {
					reads++
				} else if !strings.HasPrefix(r, http.MethodGet) {
					t.Errorf("sent %s after the answer", r)
				}
			}
			if want := map[bool]int{true: 1}[tc.state == "manual" || tc.state == "uncertain"]; reads != want {
				t.Errorf("status read %d times after the answer, want %d", reads, want)
			}
		})
	}

	t.Run("an echo of the token is redacted in every escaped form", func(t *testing.T) {
		for _, echo := range []string{"alpha_bravo", `alpha\u005fbravo`, `alpha\u005Fbravo`, `alpha\x5fbravo`, `\u0061lpha_brav\u006f`} {
			for _, args := range [][]string{nil, {"--json"}} {
				f := newManualFixture(t, "alpha_bravo")
				f.agent.installHook = func(api.SecretRequest, []byte) (int, []byte) {
					return fail(400, "bad_request", "invalid value "+echo+" of test-admin-token-shop-prod")
				}
				code, out, errs := f.run("use-manual", append(args, "--confirm", "shop/prod")...)
				if text := out + errs; code != 1 || strings.Contains(text, "lpha") || strings.Contains(text, "brav") || !strings.Contains(errs, "invalid value [redacted] of [redacted]") {
					t.Errorf("%s %v: exit %d: %s", echo, args, code, text)
				}
			}
		}
		// A supplied token holds no slash, but the other secrets can.
		for _, echo := range []string{"alpha/bravo", `alpha\/bravo`, "alpha%2Fbravo", `alpha\u002fbravo`} {
			if got := redactCloudflareText("invalid value "+echo, "", "alpha/bravo"); got != "invalid value [redacted]" {
				t.Errorf("%s: %s", echo, got)
			}
		}
	})

	t.Run("held plan must be this decision", func(t *testing.T) {
		for name, spoil := range map[string]func(p *api.SecretPlan){
			"name":      func(p *api.SecretPlan) { p.Name = "OTHER_TOKEN" },
			"kind":      func(p *api.SecretPlan) { p.Action = "secret delete" },
			"existence": func(p *api.SecretPlan) { p.Exists = false },
			"action":    func(p *api.SecretPlan) { p.Cloudflare.Action = "install" },
			"revision":  func(p *api.SecretPlan) { p.Cloudflare.ExpectedRevision = 2 },
			"attempt":   func(p *api.SecretPlan) { p.Cloudflare.AttemptID = "ffffffffffffffffffffffffffffffff" },
			"account":   func(p *api.SecretPlan) { p.Cloudflare.AccountID = "acct-other" },
			"token": func(p *api.SecretPlan) {
				p.Cloudflare.Current = &api.CloudflareTokenMetadata{ID: "tok-other", AccountID: "acct-shop"}
			},
			"only the token's ID": func(p *api.SecretPlan) {
				p.Cloudflare.Current = &api.CloudflareTokenMetadata{ID: p.Cloudflare.Current.ID, AccountID: p.Cloudflare.Current.AccountID}
			},
			"token name": func(p *api.SecretPlan) {
				renamed := *p.Cloudflare.Current
				renamed.Name = "kedgr-other"
				p.Cloudflare.Current = &renamed
			},
			"services":      func(p *api.SecretPlan) { p.Services = &[]string{"shop-prod-web"} },
			"service error": func(p *api.SecretPlan) { p.ServicesError = "services could not be read" },
			"no token":      func(p *api.SecretPlan) { p.Cloudflare.Current = nil },
			"candidate":     func(p *api.SecretPlan) { p.Cloudflare.Candidate = p.Cloudflare.Current },
			"dependencies":  func(p *api.SecretPlan) { p.Cloudflare.Dependencies = nil },
			"zones":         func(p *api.SecretPlan) { p.Cloudflare.RequiredZoneIDs = []string{"zone-other"} },
		} {
			f := newManualFixture(t, manualValue)
			f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
				return http.StatusAccepted, f.heldReply(req, spoil)
			}
			if code, out, errs := f.run("use-manual", "--confirm", "shop/prod"); code != 1 || strings.Contains(out, manualApproval) {
				t.Errorf("%s: exit %d: %s%s", name, code, out, errs)
			}
		}
	})

	t.Run("an approval ID holding the token is refused", func(t *testing.T) {
		f := newManualFixture(t, manualApproval)
		f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			return http.StatusAccepted, f.heldReply(req, nil)
		}
		code, out, errs := f.run("use-manual", "--confirm", "shop/prod")
		assertNotPrinted(t, manualApproval, out, errs)
		if code != 1 {
			t.Fatalf("exit %d", code)
		}
	})

	t.Run("interrupted after sending", func(t *testing.T) {
		f := newManualFixture(t, manualValue)
		old := cloudflareCommandContext
		t.Cleanup(func() { cloudflareCommandContext = old })
		var interrupt atomic.Value
		cloudflareCommandContext = func() (context.Context, func() bool) {
			ctx, cancel := context.WithCancelCause(context.Background())
			interrupt.Store(cancel)
			return ctx, func() bool { return true }
		}
		f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			f.agent.storeManual(req)
			interrupt.Load().(context.CancelCauseFunc)(commandSignal{os.Interrupt.(syscall.Signal)})
			panic(http.ErrAbortHandler)
		}
		code, out, errs := f.run("use-manual", "--confirm", "shop/prod")
		if code != 130 || strings.Contains(out, "uses it from now on") {
			t.Fatalf("exit %d: %s%s", code, out, errs)
		}
		requireTexts(t, errs, "interrupted\n", "Recovery: run kedgr cloudflare status --context shop/prod")
	})
}

// Two configurations name shop/prod at two agents. KEDGR_CONFIG selects the first and the operator gives the second.
func TestCloudflareUseManualNamesItsConfig(t *testing.T) {
	setup := func(t *testing.T) (first, second *manualFixture, args []string) {
		t.Helper()
		first = newManualFixture(t, manualValue)
		copied := *first
		second = &copied
		second.agent = newFakeConnectAgent(t, "shop", "prod")
		second.agent.credential = first.status()
		first.agent.storeManual(api.SecretRequest{Cloudflare: &api.CloudflareSecretChange{AttemptID: strings.Repeat("3", 32)}})
		data, err := os.ReadFile(writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": second.agent.server.URL}}))
		if err != nil {
			t.Fatal(err)
		}
		second.cfg = filepath.Join(t.TempDir(), "other config.json") // The space needs quotes in a shell.
		if err := os.WriteFile(second.cfg, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return first, second, []string{"--config", second.cfg, "--confirm", "shop/prod"}
	}
	// requireConfig fails when a printed kedgr command does not name the second configuration.
	requireConfig := func(t *testing.T, f *manualFixture, text string) {
		t.Helper()
		commands := strings.Count(text, "kedgr cloudflare ") + strings.Count(text, "kedgr secret ")
		if named := strings.Count(text, ` --config "`+f.cfg+`"`); commands == 0 || named != commands {
			t.Errorf("%d of %d commands name the configuration:\n%s", named, commands, text)
		}
	}

	t.Run("the printed retirement reaches the same agent", func(t *testing.T) {
		first, second, args := setup(t)
		code, out, errs := second.run("use-manual", args...)
		if code != 0 {
			t.Fatalf("exit %d: %s%s", code, out, errs)
		}
		requireConfig(t, second, out)
		_, command, _ := strings.Cut(out, "To retire it, run:\n  kedgr ")
		var words []string
		for i, part := range strings.Split(strings.TrimSpace(command), `"`) {
			if i%2 == 1 {
				words = append(words, part)
			} else {
				words = append(words, strings.Fields(part)...)
			}
		}
		if code, out, errs := runCLI(words...); code != 0 {
			t.Fatalf("%q: exit %d: %s%s", words, code, out, errs)
		}
		if first.status().Mode != "pending" || second.status().Mode != "manual" {
			t.Fatalf("after the printed command the first agent is %s and the second %s", first.status().Mode, second.status().Mode)
		}
	})

	for name, tc := range map[string]struct {
		prepare func(f *manualFixture)
		answer  func(f *manualFixture, req api.SecretRequest) (int, []byte)
		code    int
	}{
		"held": {code: exitHeld, answer: func(f *manualFixture, req api.SecretRequest) (int, []byte) {
			return http.StatusAccepted, f.heldReply(req, nil)
		}},
		"lost answer": {code: 1, answer: func(*manualFixture, api.SecretRequest) (int, []byte) { panic(http.ErrAbortHandler) }},
		"readback failed": {code: 1, answer: func(*manualFixture, api.SecretRequest) (int, []byte) {
			return 502, []byte(`{"code":"cloudflare_readback_failed","message":"stored, but"}`)
		}},
		"manual already": {code: 1, prepare: func(f *manualFixture) { f.agent.credential.Mode, f.agent.credential.Current = "manual", nil }},
		"no credential":  {code: 1, prepare: func(f *manualFixture) { f.agent.credential.Mode, f.agent.credential.Current = "missing", nil }},
		"detached": {code: 1, prepare: func(f *manualFixture) {
			f.agent.storeManual(api.SecretRequest{Cloudflare: &api.CloudflareSecretChange{AttemptID: strings.Repeat("3", 32)}})
		}},
		"rotation unretired": {code: 1, prepare: func(f *manualFixture) {
			older := *f.agent.credential.Current
			older.ID = "tok-older"
			f.agent.credential.Previous = &older
		}},
		"unfinished attempt": {code: 1, prepare: func(f *manualFixture) { f.saveAttempt() }},
		"changed after the preview": {code: 1, prepare: func(f *manualFixture) {
			reads := 0
			f.agent.onRequest = func(_, path string) {
				if strings.HasSuffix(path, "/cloudflare/credential") {
					if reads++; reads == 2 {
						f.agent.mu.Lock()
						f.agent.credential.Revision++
						f.agent.mu.Unlock()
					}
				}
			}
		}},
	} {
		for _, asJSON := range []bool{false, true} {
			t.Run(name+map[bool]string{true: " JSON"}[asJSON], func(t *testing.T) {
				_, f, args := setup(t)
				if tc.prepare != nil {
					tc.prepare(f)
				}
				if tc.answer != nil {
					f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) { return tc.answer(f, req) }
				}
				if asJSON {
					args = append(args, "--json")
				}
				code, out, errs := f.run("use-manual", args...)
				if code != tc.code {
					t.Fatalf("exit %d: %s%s", code, out, errs)
				}
				if asJSON {
					var doc cloudflareConnectOutcomeJSON
					if err := json.Unmarshal([]byte(out), &doc); err != nil {
						t.Fatal(err)
					}
					out = doc.RecoveryGuidance
				}
				requireConfig(t, f, out+"\n"+errs)
			})
		}
	}
}

func TestGivenConfigIsLiteralInEveryShell(t *testing.T) {
	if got := givenConfig(agentclient.ChoiceValue{Value: "config.json", From: "KEDGR_CONFIG"}); got != "" {
		t.Fatalf("a configuration the operator did not give is named: %q", got)
	}
	given := func(path string) string {
		return givenConfig(agentclient.ChoiceValue{Value: path, From: "--config"})
	}
	for _, path := range []string{
		"$HOME/config.json", "D:\\work\\a`xc\\config.json", `configs\$slot.json`, `a"b.json`, "%APPDATA%/config.json", "a!b.json",
		`\\server\share\config.json`, `configs\`, "a\nb.json", "a\tb.json", "a&b.json", "a;b.json", "a*b.json", "\u201ca\u201d.json", "a\xff.json",
	} {
		if got, want := given(path), ` --config "<the file you gave with --config>"`; got != want {
			t.Errorf("%q: got %s, want %s", path, got, want)
		}
	}
	paths := []string{
		"config.json", "other dir/config.json", "O'Brien/config.json", "~/config.json", `C:\Users\O'Brien\new config.json`,
		"\u00e9t\u00e9/\u8a2d\u5b9a.json", `aZ09 _./~:-'(),+=@\x`,
	}
	for _, path := range paths {
		if got, want := given(path), ` --config "`+path+`"`; got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, path := range paths {
		cmd := exec.CommandContext(t.Context(), sh)
		cmd.Stdin = strings.NewReader(`printf '%s\n'` + given(path) + "\n")
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "--config\n"+path+"\n" {
			t.Errorf("sh reads %q as %q: %v", path, out, err)
		}
	}
}

// Without applied ingress the managed credential holds the only record of the account.
func TestCloudflareUseManualNamesTheAccount(t *testing.T) {
	const hint = "Set ingress.cloudflare.account_id to acct-shop in the manifest before the next ingress apply, because Kedgr no longer records it."
	for _, applied := range []bool{false, true} {
		for _, result := range []string{"stored", "held", "readback failed"} {
			t.Run(fmt.Sprintf("applied %t, %s", applied, result), func(t *testing.T) {
				run := func(args ...string) (string, string) {
					f := newManualFixture(t, manualValue)
					if !applied {
						f.agent.credential.AppliedAccountID, f.agent.credential.Dependencies, f.agent.credential.RequiredZoneIDs = "", nil, nil
					}
					wantCode := 0
					switch result {
					case "held":
						wantCode = exitHeld
						f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
							return http.StatusAccepted, f.heldReply(req, nil)
						}
					case "readback failed":
						wantCode = 1
						f.agent.installHook = func(api.SecretRequest, []byte) (int, []byte) {
							return http.StatusBadGateway, []byte(`{"code":"cloudflare_readback_failed","message":"stored, but"}`)
						}
					}
					code, out, errs := f.run("use-manual", append(args, "--confirm", "shop/prod")...)
					if code != wantCode {
						t.Fatalf("exit %d: %s%s", code, out, errs)
					}
					return out, errs
				}
				want := map[bool]int{false: 1}[applied]
				out, _ := run()
				if got := strings.Count(out, hint); got != 2*want {
					t.Errorf("the text names the account %d times, want %d: %s", got, 2*want, out)
				}
				out, preview := run("--json")
				var doc cloudflareConnectOutcomeJSON
				if err := json.Unmarshal([]byte(out), &doc); err != nil {
					t.Fatal(err)
				}
				if strings.Count(preview, hint) != want || strings.Count(doc.RecoveryGuidance, hint) != want {
					t.Errorf("want the account named %d times in the preview and in the document:\n%s\n%s", want, preview, doc.RecoveryGuidance)
				}
			})
		}
	}
}

func TestCloudflareManualPendingRetirement(t *testing.T) {
	// converted has swapped the managed token for a supplied one while ingress is live.
	converted := func(t *testing.T) *manualFixture {
		t.Helper()
		f := newManualFixture(t, manualValue)
		if code, out, errs := f.run("use-manual", "--confirm", "shop/prod"); code != 0 {
			t.Fatalf("use-manual: exit %d: %s%s", code, out, errs)
		}
		return f
	}

	t.Run("status", func(t *testing.T) {
		f := converted(t)
		code, out, errs := f.run("status")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errs)
		}
		requireTexts(t, out, "Authentication pending_retirement\n", "Secret         CF_TOKEN (of the detached token)\n",
			"Account        acct-shop (of the detached token)\n", "Ingress uses   account acct-shop\n", "Previous       "+f.id+"\n", manualResume)
	})

	t.Run("rotate and connect leave it alone", func(t *testing.T) {
		f := converted(t)
		before := f.status()
		for _, args := range [][]string{{"rotate", "--confirm", "shop/prod"}, {"rotate", "--resume", "--confirm", "shop/prod"}} {
			if code, _, _ := f.run(args[0], args[1:]...); code != 1 {
				t.Errorf("%v: exit %d, want 1", args, code)
			}
		}
		if len(deletedTokenIDs(f.fake.Calls())) != 0 || f.status().Revision != before.Revision {
			t.Fatal("rotate changed the pending retirement")
		}
	})

	t.Run("retired directly", func(t *testing.T) {
		f := converted(t)
		code, out, errs := f.run("disconnect", "--resume", "--confirm", "shop/prod")
		if code != 0 || out != "Disconnected managed Cloudflare credential for shop/prod.\n" {
			t.Fatalf("exit %d: %q %q", code, out, errs)
		}
		if ids := deletedTokenIDs(f.fake.Calls()); !slices.Equal(ids, []string{f.id}) || f.status().Mode != "manual" {
			t.Fatalf("deleted %v, mode %s", ids, f.status().Mode)
		}
		if len(f.agent.recordedSecretDeletes()) != 0 || f.agent.ingressMutations != 0 {
			t.Fatal("the retirement touched the secret or ingress")
		}
	})

	for _, asJSON := range []bool{false, true} {
		t.Run("retired after approval"+map[bool]string{true: " JSON"}[asJSON], func(t *testing.T) {
			f := converted(t)
			f.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
				raw, _ := json.Marshal(api.ApprovalHeld{ID: manualApproval, Expires: time.Now().Add(time.Hour),
					Plan: makeRetireApprovalPlanJSON(t, "CF_TOKEN", f.account, req.Cloudflare.RetireID, *req.Cloudflare.ExpectedRevision, false)})
				return http.StatusAccepted, raw
			}
			if code, out, errs := f.run("disconnect", "--resume", "--confirm", "shop/prod"); code != exitHeld {
				t.Fatalf("held: exit %d: %s%s", code, out, errs)
			}
			// The approval executes at the agent.
			f.agent.mu.Lock()
			f.agent.credential.Mode, f.agent.credential.Previous, f.agent.credential.ActionRequired = "manual", nil, ""
			f.agent.credential.Revision++
			f.agent.mu.Unlock()

			args := []string{"--resume", "--confirm", "shop/prod"}
			if asJSON {
				args = append(args, "--json")
			}
			code, out, errs := f.run("disconnect", args...)
			if code != 0 || errs != "" || len(deletedTokenIDs(f.fake.Calls())) != 1 {
				t.Fatalf("exit %d, deleted %v: %s", code, deletedTokenIDs(f.fake.Calls()), errs)
			}
			if asJSON {
				requireTexts(t, out, `"outcome_state": "manual"`, `"outcome_action": "retire"`, `"retirement_pending": false`, `"target_secret": "CF_TOKEN"`)
			} else if out != "The previous managed Cloudflare token of shop/prod was retired.\nThe manual token in CF_TOKEN stays in use.\n" {
				t.Fatalf("text %q", out)
			}

			// Without a retirement to finish, the text speaks only of the manual token.
			code, out, _ = f.run("disconnect", args...)
			if asJSON {
				requireTexts(t, out, `"outcome_state": "manual"`, `"outcome_action": "disconnect"`)
			} else if code != 0 || out != "No managed Cloudflare credential is attached to shop/prod (environment uses a manual token).\nThe manual token and the secret that holds it were left unchanged.\n" {
				t.Fatalf("exit %d, text %q", code, out)
			}
		})
	}

	t.Run("status of a held replacement", func(t *testing.T) {
		f := newManualFixture(t, "")
		var held api.ApprovalHeld
		if err := json.Unmarshal(f.heldReply(api.SecretRequest{Cloudflare: &api.CloudflareSecretChange{AttemptID: "22222222222222222222222222222222"}}, nil), &held); err != nil {
			t.Fatal(err)
		}
		f.agent.approvals = []api.ApprovalInfo{{ID: held.ID, Kind: "secret set", Status: "pending", Plan: held.Plan}}
		code, out, errs := f.run("status")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errs)
		}
		requireTexts(t, out, "approve "+manualApproval+", check kedgr cloudflare status --context shop/prod, then run "+manualResume)
		if strings.Contains(out, "cloudflare connect --context") || strings.Contains(out, "cloudflare rotate --context") {
			t.Fatalf("a held replacement is resumed by another command: %s", out)
		}
	})
}
