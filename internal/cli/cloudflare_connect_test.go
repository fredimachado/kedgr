package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
)

type fakeConnectAgent struct {
	mu               sync.Mutex
	project          string
	env              string
	version          string
	scope            string
	credential       api.CloudflareCredentialStatus
	credentialErr    bool
	credentialHook   func(r *http.Request) (status int, body []byte, handled bool)
	approvals        []api.ApprovalInfo
	approvalsStatus  int
	approvalsBody    []byte
	approvalsErr     bool
	ingress          *api.IngressStatus
	ingressStatus    int
	ingressBody      []byte
	ingressErr       bool
	installStatus    int
	installBody      []byte
	installErr       bool
	installHook      func(req api.SecretRequest, raw []byte) (status int, body []byte)
	manualSecret     bool // a replace_manual was stored, so clearing Previous leaves mode manual
	detachErr        bool
	detachHook       func(secretName string, req api.SecretRequest, raw []byte) (status int, body []byte)
	onRequest        func(method, path string)
	requests         []string
	secretPosts      []api.SecretRequest
	secretDeletes    []api.SecretRequest
	ingressMutations int
	server           *httptest.Server
}

// recordedSecretDeletes returns a copy of each secret DELETE body the fake recorded.
func (fa *fakeConnectAgent) recordedSecretDeletes() []api.SecretRequest {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	return slices.Clone(fa.secretDeletes)
}

// storeManual records a replace_manual as the agent commits it and returns its receipt.
func (fa *fakeConnectAgent) storeManual(req api.SecretRequest) api.SecretSetResult {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	c := &fa.credential
	c.Previous, c.Current, c.Checks = c.Current, nil, nil
	c.Mode, c.ActionRequired, c.AttemptID = "pending", "retire_previous", req.Cloudflare.AttemptID
	c.Revision++
	fa.manualSecret = true
	return api.SecretSetResult{OK: true, Cloudflare: &api.CloudflareReceipt{Revision: c.Revision, AttemptID: c.AttemptID, TokenID: c.Previous.ID}}
}

func newFakeConnectAgent(t *testing.T, project, env string) *fakeConnectAgent {
	t.Helper()
	fa := &fakeConnectAgent{
		project: project,
		env:     env,
		version: "v1.0.0",
		scope:   "admin",
		credential: api.CloudflareCredentialStatus{
			Project:     project,
			Environment: env,
			Mode:        "missing",
			Revision:    0,
		},
		installStatus: http.StatusOK,
	}
	fa.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fa.mu.Lock()
		fa.requests = append(fa.requests, r.Method+" "+r.URL.Path)
		onReq := fa.onRequest
		if strings.Contains(r.URL.Path, "/ingress") && r.Method != http.MethodGet {
			fa.ingressMutations++
		}
		info := api.AgentInfo{Project: fa.project, Environment: fa.env, Version: fa.version}
		caller := api.CallerInfo{Scope: fa.scope, Agent: true}
		cred := fa.credential
		credErr := fa.credentialErr
		credHook := fa.credentialHook
		approvals := slices.Clone(fa.approvals)
		approvalsStatus := fa.approvalsStatus
		approvalsBody := fa.approvalsBody
		approvalsErr := fa.approvalsErr
		ingress := fa.ingress
		ingressStatus := fa.ingressStatus
		ingressBody := fa.ingressBody
		ingressErr := fa.ingressErr
		hook := fa.installHook
		installStatus := fa.installStatus
		installBody := fa.installBody
		installErr := fa.installErr
		dHook := fa.detachHook
		dErr := fa.detachErr
		fa.mu.Unlock()
		if onReq != nil {
			onReq(r.Method, r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/agent"):
			_ = json.NewEncoder(w).Encode(info)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/whoami"):
			_ = json.NewEncoder(w).Encode(caller)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/cloudflare/credential"):
			if credErr {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(api.Error{Code: "state_unavailable", Message: "state unavailable"})
				return
			}
			if credHook != nil {
				if st, b, handled := credHook(r); handled {
					w.WriteHeader(st)
					_, _ = w.Write(b)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(cred)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/approvals"):
			if approvalsErr {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(api.Error{Code: "state_unavailable", Message: "state unavailable"})
				return
			}
			if approvalsBody != nil {
				st := approvalsStatus
				if st == 0 {
					st = http.StatusOK
				}
				w.WriteHeader(st)
				_, _ = w.Write(approvalsBody)
				return
			}
			if approvals == nil {
				approvals = []api.ApprovalInfo{}
			}
			_ = json.NewEncoder(w).Encode(approvals)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/ingress/status"):
			if ingressErr {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if ingressBody != nil {
				st := ingressStatus
				if st == 0 {
					st = http.StatusOK
				}
				w.WriteHeader(st)
				_, _ = w.Write(ingressBody)
				return
			}
			if ingressStatus != 0 && ingressStatus != http.StatusOK {
				w.WriteHeader(ingressStatus)
				_ = json.NewEncoder(w).Encode(api.Error{Code: "unavailable", Message: "ingress status unavailable"})
				return
			}
			if ingress != nil {
				_ = json.NewEncoder(w).Encode(*ingress)
				return
			}
			_ = json.NewEncoder(w).Encode(api.IngressStatus{Configured: false})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/secrets"):
			var raw bytes.Buffer
			_, _ = raw.ReadFrom(r.Body)
			var req api.SecretRequest
			_ = json.Unmarshal(raw.Bytes(), &req)
			fa.mu.Lock()
			fa.secretPosts = append(fa.secretPosts, req)
			fa.mu.Unlock()
			if installErr {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if hook != nil {
				st, b := hook(req, raw.Bytes())
				w.WriteHeader(st)
				_, _ = w.Write(b)
				return
			}
			if installBody != nil {
				w.WriteHeader(installStatus)
				_, _ = w.Write(installBody)
				return
			}
			// Default: accept install (preserving previous on rotation) or finish_retirement.
			if req.Cloudflare != nil && req.Cloudflare.Action == "finish_retirement" && req.Name != nil {
				fa.mu.Lock()
				prev := fa.credential.Previous
				rev := fa.credential.Revision
				if prev == nil || prev.ID != req.Cloudflare.RetireID || req.Cloudflare.ExpectedRevision == nil || *req.Cloudflare.ExpectedRevision != rev {
					fa.mu.Unlock()
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(api.Error{Code: "conflict", Message: "stale Cloudflare credential retirement state"})
					return
				}
				newRev := rev + 1
				fa.credential.Revision = newRev
				fa.credential.Previous = nil
				fa.credential.ActionRequired = ""
				if fa.credential.Current == nil {
					fa.credential.Mode = "missing"
					if fa.manualSecret {
						fa.credential.Mode = "manual"
					}
				}
				fa.mu.Unlock()
				_ = json.NewEncoder(w).Encode(api.SecretSetResult{
					OK: true,
					Cloudflare: &api.CloudflareReceipt{
						Revision: newRev,
						TokenID:  req.Cloudflare.RetireID,
					},
				})
				return
			}
			if req.Cloudflare != nil && req.Cloudflare.Action == "replace_manual" {
				_ = json.NewEncoder(w).Encode(fa.storeManual(req))
				return
			}
			if req.Cloudflare != nil && req.Cloudflare.Candidate != nil && req.Name != nil {
				cand := req.Cloudflare.Candidate
				checks := []cloudflare.CapabilityCheck{
					{Kind: "verify", ResourceID: cand.ID, State: "ok"},
					{Kind: "tunnel", ResourceID: cand.AccountID, State: "ok"},
				}
				for _, z := range cand.ZoneIDs {
					checks = append(checks, cloudflare.CapabilityCheck{Kind: "zone", ResourceID: z, State: "ok"})
				}
				if cand.AccessPermissions {
					checks = append(checks,
						cloudflare.CapabilityCheck{Kind: "access_organizations", ResourceID: cand.AccountID, State: "ok"},
						cloudflare.CapabilityCheck{Kind: "access_apps", ResourceID: cand.AccountID, State: "ok"},
					)
				}
				fa.mu.Lock()
				newRev := fa.credential.Revision + 1
				if fa.credential.Current != nil {
					prevCopy := *fa.credential.Current
					fa.credential.Previous = &prevCopy
					fa.credential.ActionRequired = "retire_previous"
				}
				fa.credential.Mode = "managed"
				fa.credential.SecretName = *req.Name
				fa.credential.Revision = newRev
				fa.credential.AttemptID = req.Cloudflare.AttemptID
				fa.credential.Current = cand
				fa.credential.Checks = checks
				fa.mu.Unlock()
				_ = json.NewEncoder(w).Encode(api.SecretSetResult{
					OK: true,
					Cloudflare: &api.CloudflareReceipt{
						Revision:  newRev,
						AttemptID: req.Cloudflare.AttemptID,
						TokenID:   cand.ID,
						Checks:    checks,
					},
				})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/secrets/"):
			secretName := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			var raw bytes.Buffer
			_, _ = raw.ReadFrom(r.Body)
			var req api.SecretRequest
			_ = json.Unmarshal(raw.Bytes(), &req)
			fa.mu.Lock()
			fa.secretDeletes = append(fa.secretDeletes, req)
			fa.mu.Unlock()
			if dErr {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if dHook != nil {
				st, b := dHook(secretName, req, raw.Bytes())
				w.WriteHeader(st)
				_, _ = w.Write(b)
				return
			}
			fa.mu.Lock()
			if req.Cloudflare == nil || req.Cloudflare.Action != "detach" ||
				fa.credential.Current == nil || fa.credential.Previous != nil ||
				fa.credential.SecretName != secretName ||
				req.Cloudflare.ExpectedRevision == nil || *req.Cloudflare.ExpectedRevision != fa.credential.Revision {
				fa.mu.Unlock()
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(api.Error{Code: "conflict", Message: "stale or invalid detach state"})
				return
			}
			if len(fa.credential.Dependencies) > 0 {
				fa.mu.Unlock()
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(api.Error{Code: "conflict", Message: "managed Cloudflare credential is still in use"})
				return
			}
			prevCopy := *fa.credential.Current
			fa.credential.Previous = &prevCopy
			fa.credential.Current = nil
			fa.credential.Mode = "pending"
			fa.credential.Revision++
			fa.credential.AttemptID = req.Cloudflare.AttemptID
			fa.credential.Checks = nil
			fa.credential.ActionRequired = "retire_previous"
			rev := fa.credential.Revision
			fa.mu.Unlock()
			_ = json.NewEncoder(w).Encode(api.SecretSetResult{
				OK: true,
				Cloudflare: &api.CloudflareReceipt{
					Revision:  rev,
					AttemptID: req.Cloudflare.AttemptID,
					TokenID:   prevCopy.ID,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(api.Error{Code: "not_found", Message: "not found"})
		}
	}))
	t.Cleanup(fa.server.Close)
	return fa
}

func connectFixture(t *testing.T, agent *fakeConnectAgent, manifestYAML string, configureFake func(*cftest.OAuthFake)) (cfg string, fake *cftest.OAuthFake, mem *discoveryMemory) {
	t.Helper()
	t.Setenv("KEDGR_ENV", "")
	cfg = writeCLIConfigEntries(t, map[string]map[string]string{
		agent.project: {agent.env: agent.server.URL},
	})
	dir := writeManifestFixture(t, t.TempDir(), manifestYAML, nil)
	if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{agent.project: dir}); err != nil {
		t.Fatal(err)
	}
	scopes, _ := cfoauth.ProfileScopes("dns")
	fake, mem = setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, configureFake)
	t.Chdir(t.TempDir())
	return cfg, fake, mem
}

const connectBaseManifest = `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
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

func TestConnectRecordsAttemptBeforeCreate(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	// 1. Storage failure before POST must prevent any token creation POST.
	oldWrite := cloudflareWriteAttempt
	t.Cleanup(func() { cloudflareWriteAttempt = oldWrite })
	cloudflareWriteAttempt = func(string, cloudflareAttempt) error {
		return errors.New("disk full")
	}
	beforeCalls := len(fake.Calls())
	flags := cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
		confirm:   "shop/prod",
	}
	target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
	if err != nil {
		t.Fatalf("resolveCloudflareTarget: %v", err)
	}
	plan, err := planCloudflareConnection(context.Background(), target, flags)
	if err != nil {
		t.Fatalf("planCloudflareConnection: %v", err)
	}
	var out, errs bytes.Buffer
	outcome, err := connectCloudflare(context.Background(), target, plan, flags, &out, &errs)
	if err == nil || outcome.Installed || outcome.Confirmed {
		t.Fatalf("expected storage failure to abort before create, got outcome=%+v err=%v", outcome, err)
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" {
			t.Fatalf("tokens_create POST was sent despite attempt storage failure")
		}
	}

	// 2. Normal flow records the attempt BEFORE tokens_create, and the saved record contains no credentials.
	var sawPreCreateAttempt bool
	var capturedRaw []byte
	cloudflareWriteAttempt = func(dir string, attempt cloudflareAttempt) error {
		if err := writeCloudflareAttempt(dir, attempt); err != nil {
			return err
		}
		if attempt.Phase == cloudflareAttemptPhaseInit {
			// Verify no tokens_create call has occurred yet!
			for _, call := range fake.Calls()[beforeCalls:] {
				if call.Operation == "tokens_create" {
					t.Errorf("attempt was written AFTER tokens_create POST")
				}
			}
			sawPreCreateAttempt = true
		}
		raw, rerr := os.ReadFile(filepath.Join(dir, attempt.ID+".json"))
		if rerr == nil {
			capturedRaw = raw
		}
		return nil
	}

	out.Reset()
	errs.Reset()
	outcome, err = connectCloudflare(context.Background(), target, plan, flags, &out, &errs)
	if err != nil || !outcome.Installed || !outcome.Confirmed {
		t.Fatalf("connectCloudflare failed: outcome=%+v err=%v", outcome, err)
	}
	if !sawPreCreateAttempt {
		t.Fatal("attempt record was not written before tokens_create")
	}
	for _, forbidden := range []string{"fake-access-", "fake-refresh-", "fake-child-", "test-admin-token-"} {
		if strings.Contains(string(capturedRaw), forbidden) {
			t.Fatalf("attempt record leaked credential marker %q:\n%s", forbidden, string(capturedRaw))
		}
	}
	// Completed attempt must be cleaned up after authoritative confirmation.
	rt, _ := cloudflareRuntimeProvider()
	tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	remaining, err := readCloudflareAttempts(cloudflareAttemptDir(rt.StateDir, tKey), tKey)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected completed attempt removed, got %+v err=%v", remaining, err)
	}
}

func TestConnectAmbiguousCreateNeverRetries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault cftest.OAuthFault
	}{
		{
			name: "cut after provider commit",
			fault: cftest.OAuthFault{
				Operation: "tokens_create",
				AccountID: "acct-shop",
				Phase:     "after",
				Mode:      "cut",
			},
		},
		{
			name: "malformed success after commit",
			fault: cftest.OAuthFault{
				Operation: "tokens_create",
				AccountID: "acct-shop",
				Phase:     "after",
				Mode:      "malformed",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
				f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			})
			fake.SetFault(tc.fault)
			flags := cloudflareFlags{
				selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
				confirm:   "shop/prod",
			}
			target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := planCloudflareConnection(context.Background(), target, flags)
			if err != nil {
				t.Fatal(err)
			}
			beforeCalls := len(fake.Calls())
			var out, errs bytes.Buffer
			outcome, err := connectCloudflare(context.Background(), target, plan, flags, &out, &errs)
			if err == nil {
				t.Fatalf("expected uncertain error on %s, got nil (outcome=%+v)", tc.name, outcome)
			}
			if outcome.State != "uncertain" || outcome.Installed || outcome.Confirmed {
				t.Fatalf("expected uncertain outcome, got %+v", outcome)
			}
			createPosts := 0
			for _, call := range fake.Calls()[beforeCalls:] {
				if call.Operation == "tokens_create" {
					createPosts++
				}
			}
			if createPosts != 1 {
				t.Fatalf("expected exactly 1 tokens_create POST (never retry), got %d", createPosts)
			}
			// Attempt record MUST remain on disk for reconciliation.
			rt, _ := cloudflareRuntimeProvider()
			tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
			attempts, rerr := readCloudflareAttempts(cloudflareAttemptDir(rt.StateDir, tKey), tKey)
			if rerr != nil || len(attempts) != 1 {
				t.Fatalf("expected 1 recoverable attempt record, got %+v err=%v", attempts, rerr)
			}
		})
	}
}

func TestConnectManualMigrationPreservesIngress(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	agent.credential = api.CloudflareCredentialStatus{
		Project:      "shop",
		Environment:  "prod",
		Mode:         "manual",
		SecretName:   "CF_TOKEN",
		Revision:     0,
		Dependencies: []string{"ingress", "routes", "connector"},
	}
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	// 1. Without confirmation (non-TTY, no --confirm), migration must not run or create any token.
	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
	if code != 1 {
		t.Fatalf("unconfirmed migration exit=%d, want 1", code)
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
			t.Fatalf("unconfirmed migration mutated provider: %+v", call)
		}
	}

	// 2. Confirmed migration replaces secret CF_TOKEN with a managed credential, leaves external token untouched,
	//    performs zero DELETEs at Cloudflare, and performs zero ingress mutations.
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
	if code != 0 {
		t.Fatalf("confirmed migration exit=%d out=%q err=%q", code, out.String(), errs.String())
	}
	if !strings.Contains(strings.ToLower(out.String()), "external") && !strings.Contains(strings.ToLower(out.String()), "manual") {
		t.Fatalf("migration output must state external token was left alone:\n%s", out.String())
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_delete" {
			t.Fatalf("manual migration must never delete an external provider token: %+v", call)
		}
	}
	agent.mu.Lock()
	ingressMut := agent.ingressMutations
	posts := len(agent.secretPosts)
	secretName := ""
	if posts > 0 && agent.secretPosts[0].Name != nil {
		secretName = *agent.secretPosts[0].Name
	}
	agent.mu.Unlock()
	if ingressMut != 0 {
		t.Fatalf("manual migration mutated ingress %d times", ingressMut)
	}
	if posts != 1 || secretName != "CF_TOKEN" {
		t.Fatalf("expected 1 secret install for CF_TOKEN, got posts=%d name=%q", posts, secretName)
	}
}

func TestConnectEquivalentConfigurationIsNoOp(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	// First connection creates and installs one credential.
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
	if code != 0 {
		t.Fatalf("first connect exit=%d out=%q err=%q", code, out.String(), errs.String())
	}

	// Second identical connection must be a no-op with zero token POSTs or agent mutations.
	beforeCalls := len(fake.Calls())
	agent.mu.Lock()
	beforePosts := len(agent.secretPosts)
	agent.mu.Unlock()

	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
	if code != 0 {
		t.Fatalf("second identical connect exit=%d out=%q err=%q", code, out.String(), errs.String())
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
			t.Fatalf("equivalent connect mutated provider: %+v", call)
		}
	}
	agent.mu.Lock()
	afterPosts := len(agent.secretPosts)
	agent.mu.Unlock()
	if afterPosts != beforePosts {
		t.Fatalf("equivalent connect sent %d secret POSTs", afterPosts-beforePosts)
	}

	// Unknown provider verification must stay unknown and create no token.
	agent.mu.Lock()
	tokID := agent.credential.Current.ID
	agent.mu.Unlock()
	fake.SetFault(cftest.OAuthFault{
		Operation: "tokens_get",
		AccountID: "acct-shop",
		TokenID:   tokID,
		Phase:     "before",
		Mode:      "status",
		Status:    http.StatusServiceUnavailable,
	})
	beforeCalls = len(fake.Calls())
	out.Reset()
	errs.Reset()
	code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
	if code != 1 {
		t.Fatalf("unknown verification connect exit=%d, want 1", code)
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
			t.Fatalf("unknown verification minted or deleted token: %+v", call)
		}
	}
}

func TestCloudflareOutcomeFailureDoesNotInheritSuccess(t *testing.T) {
	sticky := cloudflareOutcome{
		State:             "connected",
		Action:            "create",
		Recovery:          "none",
		Installed:         true,
		Confirmed:         true,
		RetirementPending: true,
		ApprovalID:        "ap-previous",
	}

	// Unestablished failure clears every sticky flag.
	failed := cloudflareFailureOutcome(sticky, "create", "failed", "retry later", cloudflareOutcome{})
	if failed.Installed || failed.Confirmed || failed.RetirementPending || failed.ApprovalID != "" {
		t.Fatalf("failure outcome inherited sticky flags: %+v", failed)
	}
	if failed.State != "failed" || failed.Action != "create" || failed.Recovery != "retry later" {
		t.Fatalf("unexpected failure metadata: %+v", failed)
	}

	// Only explicitly established facts survive; Confirmed is always false on failure.
	partial := cloudflareFailureOutcome(sticky, "create", "uncertain", "run --resume", cloudflareOutcome{
		Installed:  true,
		ApprovalID: "ap-real",
	})
	if !partial.Installed || partial.ApprovalID != "ap-real" || partial.Confirmed || partial.RetirementPending {
		t.Fatalf("partial failure did not preserve exact established facts: %+v", partial)
	}
}

func TestConnectRedactsAgentAndProviderFailures(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	// Capture the child value and admin token sent to the agent and echo raw + wire-escaped forms in a 500 body.
	var capturedChild string
	agent.installHook = func(req api.SecretRequest, raw []byte) (int, []byte) {
		if req.Value != nil {
			capturedChild = *req.Value
		}
		escaped := wireSecret(capturedChild)
		body, _ := json.Marshal(api.Error{
			Code:    "internal",
			Message: "failed installing " + capturedChild + " wire=" + escaped + " admin=test-admin-token-shop-prod",
		})
		return http.StatusInternalServerError, body
	}

	// Capture the OAuth access token too for sentinel checking.
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := mgr.Access(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oauthAccess := grant.AccessToken

	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
	if code != 1 {
		t.Fatalf("expected failure exit 1, got %d", code)
	}
	if capturedChild == "" {
		t.Fatal("agent never received child secret")
	}
	combined := out.String() + "\n" + errs.String()
	for _, sentinel := range []string{
		oauthAccess,
		wireSecret(oauthAccess),
		capturedChild,
		wireSecret(capturedChild),
		"test-admin-token-shop-prod",
	} {
		if sentinel != "" && strings.Contains(combined, sentinel) {
			t.Fatalf("connect output leaked sentinel %q:\n%s", sentinel, combined)
		}
	}
	_ = fake
}

func TestConnectHeldRecordsApprovalAndReturnsExitHeld(t *testing.T) {
	const heldID = "0123456789abcdef0123456789abcdef"
	agent := newFakeConnectAgent(t, "shop", "prod")
	agent.installHook = func(req api.SecretRequest, raw []byte) (int, []byte) {
		planRaw, _ := json.Marshal(api.SecretPlan{
			Action: "set",
			Name:   *req.Name,
			Exists: false,
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           "install",
				ExpectedRevision: *req.Cloudflare.ExpectedRevision,
				AccountID:        req.Cloudflare.Candidate.AccountID,
				AttemptID:        req.Cloudflare.AttemptID,
				Candidate:        req.Cloudflare.Candidate,
			},
		})
		b, _ := json.Marshal(api.ApprovalHeld{
			ID:      heldID,
			Expires: time.Now().UTC().Add(time.Hour),
			Plan:    planRaw,
		})
		return http.StatusAccepted, b
	}
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
	if code != exitHeld {
		t.Fatalf("held connect exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
	}
	if !strings.Contains(out.String(), heldID) {
		t.Fatalf("held connect output missing approval ID:\n%s", out.String())
	}
	// No provider deletion or second create POST may occur after hold.
	creates := 0
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" {
			creates++
		}
		if call.Operation == "tokens_delete" {
			t.Fatalf("held connect deleted provider token: %+v", call)
		}
	}
	if creates != 1 {
		t.Fatalf("expected exactly 1 tokens_create, got %d", creates)
	}
	// Saved attempt record must carry ApprovalID = heldID.
	rt, _ := cloudflareRuntimeProvider()
	target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
		selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
	})
	if err != nil {
		t.Fatal(err)
	}
	tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
	attempts, err := readCloudflareAttempts(cloudflareAttemptDir(rt.StateDir, tKey), tKey)
	if err != nil || len(attempts) != 1 || attempts[0].ApprovalID != heldID || attempts[0].Phase != cloudflareAttemptPhaseHeld {
		t.Fatalf("expected held attempt with approval ID %s, got %+v err=%v", heldID, attempts, err)
	}
}

func TestConnectRejectsMismatchedConfirmBeforePost(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	const secretConfirm = "test-admin-token-shop-prod-sentinel"
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", secretConfirm}, &out, &errs)
	if code != 1 || !strings.Contains(errs.String(), "does not match") || !strings.Contains(errs.String(), "shop/prod") {
		t.Fatalf("mismatched --confirm exit=%d err=%q, want exit 1 naming expected target shop/prod", code, errs.String())
	}
	if strings.Contains(out.String()+errs.String(), secretConfirm) {
		t.Fatalf("mismatched --confirm echoed supplied credential sentinel %q:\n%s%s", secretConfirm, out.String(), errs.String())
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
			t.Fatalf("mismatched --confirm mutated provider: %+v", call)
		}
	}
	agent.mu.Lock()
	posts := len(agent.secretPosts)
	agent.mu.Unlock()
	if posts != 0 {
		t.Fatalf("mismatched --confirm sent %d secret POSTs", posts)
	}
}

func TestCloudflareConnectReplacePolicyAndRetire(t *testing.T) {
	const twoZoneManifest = `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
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
          - extra.example.org
`

	seedManagedOneZone := func(t *testing.T, agent *fakeConnectAgent, fake *cftest.OAuthFake, zOld string) string {
		t.Helper()
		rt, err := cloudflareRuntimeProvider()
		if err != nil {
			t.Fatal(err)
		}
		oldPolicy := cloudflare.CredentialPolicy{
			AccountID: "acct-shop",
			Policies: []cloudflare.Policy{
				{Resource: "com.cloudflare.api.account.acct-shop", GroupIDs: []string{cftest.TunnelWriteGroupID}},
				{Resource: "com.cloudflare.api.account.zone." + zOld, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
			},
		}
		oldID, _ := fake.SeedAccountToken(cftest.SeedTokenFixture{
			AccountID:     "acct-shop",
			Name:          "kedgr-shop-prod-old",
			ProvisionerID: rt.ClientID,
			Policies: []cftest.TokenPolicy{
				{Effect: "allow", Resources: map[string]string{"com.cloudflare.api.account.acct-shop": "*"}, PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID}}},
				{Effect: "allow", Resources: map[string]string{"com.cloudflare.api.account.zone." + zOld: "*"}, PermissionGroups: []cftest.PermissionGroup{{ID: cftest.DNSWriteGroupID}, {ID: cftest.ZoneReadGroupID}}},
			},
		})
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   "01010101010101010101010101010101",
			Current: &api.CloudflareTokenMetadata{
				ID:        oldID,
				Name:      "kedgr-shop-prod-old",
				AccountID: "acct-shop",
				ClientID:  rt.ClientID,
				ZoneIDs:   []string{zOld},
				Policy:    oldPolicy,
				CreatedAt: time.Now().UTC().Add(-time.Hour),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: oldID, State: "ok"},
				{Kind: "tunnel", ResourceID: "acct-shop", State: "ok"},
				{Kind: "zone", ResourceID: zOld, State: "ok"},
			},
		}
		return oldID
	}

	t.Run("replace adds a zone, previews diff and expiry, and retires previous token only after agent checks", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		var zA, zB string
		cfg, fake, _ := connectFixture(t, agent, twoZoneManifest, func(f *cftest.OAuthFake) {
			a := f.AddAccount("acct-shop", "Shop")
			zA = a.AddZone("example.com")
			zB = a.AddZone("example.org")
		})
		oldID := seedManagedOneZone(t, agent, fake, zA)

		// Interactive preview shows additions and No scheduled expiry, and cancelling mutates nothing.
		origConfirm := cloudflareConfirmFunc
		t.Cleanup(func() { cloudflareConfirmFunc = origConfirm })
		var previewText string
		cloudflareConfirmFunc = func(_ context.Context, out io.Writer, prompt, want string) (bool, error) {
			if want != "shop/prod" || !strings.Contains(prompt, oldID) {
				t.Errorf("unexpected replace prompt %q (want %q, oldID %s)", prompt, want, oldID)
			}
			return false, nil
		}
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
		previewText = out.String()
		if code != 1 {
			t.Fatalf("cancelled replace exit=%d, want 1 (out=%q err=%q)", code, previewText, errs.String())
		}
		for _, want := range []string{"Added permissions:", "example.org", "No scheduled expiry"} {
			if !strings.Contains(previewText, want) {
				t.Errorf("replace preview missing %q:\n%s", want, previewText)
			}
		}
		if len(agent.secretPosts) != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("cancelled replace mutated provider or agent")
		}

		// Confirmed replace installs new two-zone token and retires previous token after agent checks.
		beforeCalls = len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("confirmed replace exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		var doc cloudflareConnectOutcomeJSON
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out.String())
		}
		if doc.OutcomeState != "connected" || !doc.CredentialInstalled || !doc.CredentialConfirmed || doc.RetirementPending {
			t.Fatalf("unexpected replace outcome: %+v", doc)
		}
		if agent.credential.Current == nil || agent.credential.Current.ID == oldID || agent.credential.Previous != nil {
			t.Fatalf("expected replaced current token and cleared previous, got %+v", agent.credential)
		}
		if !slices.Contains(agent.credential.Current.ZoneIDs, zA) || !slices.Contains(agent.credential.Current.ZoneIDs, zB) {
			t.Fatalf("replacement missing both zones (%s, %s): %v", zA, zB, agent.credential.Current.ZoneIDs)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 1 {
			t.Fatalf("expected 1 tokens_create, got %d", countFakeOp(fake.Calls()[beforeCalls:], "tokens_create"))
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldID {
			t.Fatalf("expected 1 DELETE of %s, got %v", oldID, deletes)
		}
	})

	t.Run("held replace install then held retirement acknowledgement uses exactly two approvals", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		var zA string
		cfg, fake, _ := connectFixture(t, agent, twoZoneManifest, func(f *cftest.OAuthFake) {
			a := f.AddAccount("acct-shop", "Shop")
			zA = a.AddZone("example.com")
			a.AddZone("example.org")
		})
		oldID := seedManagedOneZone(t, agent, fake, zA)

		const instApID = "71717171717171717171717171717171"
		const retApID = "72727272727272727272727272727272"
		var heldInstReq *api.SecretRequest
		agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
			if req.Cloudflare == nil {
				return http.StatusBadRequest, nil
			}
			switch req.Cloudflare.Action {
			case "install":
				cp := req
				heldInstReq = &cp
				planBytes, _ := json.Marshal(api.SecretPlan{
					Action: "secret set", Exists: true, Name: *req.Name,
					Cloudflare: &api.CloudflareSecretPlan{
						Action: "install", ExpectedRevision: *req.Cloudflare.ExpectedRevision,
						AccountID: "acct-shop", AttemptID: req.Cloudflare.AttemptID, Candidate: req.Cloudflare.Candidate,
					},
				})
				agent.mu.Lock()
				agent.approvals = append(agent.approvals, api.ApprovalInfo{
					ID: instApID, Kind: "secret set", Status: "pending", Plan: planBytes,
				})
				agent.mu.Unlock()
				b, _ := json.Marshal(api.ApprovalHeld{ID: instApID, Expires: time.Now().UTC().Add(time.Hour), Plan: planBytes})
				return http.StatusAccepted, b
			case "finish_retirement":
				mark := req.Cloudflare.MarkRetired
				planBytes, _ := json.Marshal(api.SecretPlan{
					Action: "secret set", Exists: true, Name: *req.Name,
					Cloudflare: &api.CloudflareSecretPlan{
						Action: "finish_retirement", ExpectedRevision: *req.Cloudflare.ExpectedRevision,
						AccountID: "acct-shop", RetireID: req.Cloudflare.RetireID, MarkRetired: &mark, Previous: agent.credential.Previous,
					},
				})
				agent.mu.Lock()
				agent.approvals = append(agent.approvals, api.ApprovalInfo{
					ID: retApID, Kind: "secret set", Status: "pending", Plan: planBytes,
				})
				agent.mu.Unlock()
				b, _ := json.Marshal(api.ApprovalHeld{ID: retApID, Expires: time.Now().UTC().Add(time.Hour), Plan: planBytes})
				return http.StatusAccepted, b
			}
			return http.StatusBadRequest, nil
		}

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("held replace install exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), inJSON(`kedgr cloudflare connect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("held replace install guidance must name connect --resume, got:\n%s", out.String())
		}
		if len(deletedTokenIDs(fake.Calls()[beforeCalls:])) != 0 {
			t.Fatalf("held replace install deleted previous token prematurely")
		}

		// Approve #1: install replacement, retaining Previous = oldID.
		cand := heldInstReq.Cloudflare.Candidate
		checks := []cloudflare.CapabilityCheck{
			{Kind: "verify", ResourceID: cand.ID, State: "ok"},
			{Kind: "tunnel", ResourceID: cand.AccountID, State: "ok"},
		}
		for _, z := range cand.ZoneIDs {
			checks = append(checks, cloudflare.CapabilityCheck{Kind: "zone", ResourceID: z, State: "ok"})
		}
		agent.mu.Lock()
		prevCopy := *agent.credential.Current
		agent.credential.Previous = &prevCopy
		agent.credential.Current = cand
		agent.credential.Revision = 2
		agent.credential.AttemptID = heldInstReq.Cloudflare.AttemptID
		agent.credential.Checks = checks
		agent.credential.ActionRequired = "retire_previous"
		agent.approvals[0].Status = "approved"
		agent.mu.Unlock()

		// First connect --resume: verifies replacement, deletes oldID once, holds finish_retirement (#2).
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != exitHeld {
			t.Fatalf("resume after install approval exit=%d, want %d (out=%q err=%q)", code, exitHeld, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), inJSON(`kedgr cloudflare connect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("held replace retirement guidance must name connect --resume, got:\n%s", out.String())
		}

		// Approve #2: clear Previous.
		agent.mu.Lock()
		agent.credential.Previous = nil
		agent.credential.Revision = 3
		agent.credential.ActionRequired = ""
		agent.approvals[1].Status = "approved"
		agent.mu.Unlock()

		// Final connect --resume: completes cleanly with exactly 2 approvals, 1 POST, 1 DELETE.
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("final connect --resume exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if len(agent.approvals) != 2 {
			t.Fatalf("expected exactly 2 approvals, got %d", len(agent.approvals))
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 1 {
			t.Fatalf("expected 1 tokens_create, got %d", countFakeOp(fake.Calls()[beforeCalls:], "tokens_create"))
		}
		if deletes := deletedTokenIDs(fake.Calls()[beforeCalls:]); len(deletes) != 1 || deletes[0] != oldID {
			t.Fatalf("expected 1 DELETE of %s, got %v", oldID, deletes)
		}
	})

	t.Run("refused deletion during connect replace resumes without a new token POST", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		var zA string
		cfg, fake, _ := connectFixture(t, agent, twoZoneManifest, func(f *cftest.OAuthFake) {
			a := f.AddAccount("acct-shop", "Shop")
			zA = a.AddZone("example.com")
			a.AddZone("example.org")
		})
		oldID := seedManagedOneZone(t, agent, fake, zA)

		fake.SetFault(cftest.OAuthFault{
			Operation: "tokens_delete",
			AccountID: "acct-shop",
			Phase:     "before",
			Mode:      "status",
			Status:    http.StatusForbidden,
		})
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod", "--json"}, &out, &errs)
		if code != 1 {
			t.Fatalf("replace with delete refusal exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		if !strings.Contains(out.String(), inJSON(`kedgr cloudflare connect --context shop/prod --config "`+cfg+`" --resume`)) {
			t.Fatalf("delete refusal guidance must name connect --resume, got:\n%s", out.String())
		}
		if agent.credential.Previous == nil || agent.credential.Previous.ID != oldID {
			t.Fatalf("expected Previous=%s preserved on delete refusal, got %+v", oldID, agent.credential)
		}

		// Clear fault and resume: retires oldID with zero new tokens_create.
		fake.SetFault(cftest.OAuthFault{})
		callsBeforeResume := len(fake.Calls())
		out.Reset()
		errs.Reset()
		code = runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--resume", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("connect --resume after delete refusal exit=%d err=%q out=%q", code, errs.String(), out.String())
		}
		if countFakeOp(fake.Calls()[callsBeforeResume:], "tokens_create") != 0 {
			t.Fatalf("resume after delete refusal created another token")
		}
		if deletes := deletedTokenIDs(fake.Calls()[callsBeforeResume:]); len(deletes) != 1 || deletes[0] != oldID {
			t.Fatalf("expected 1 DELETE of %s on resume, got %v", oldID, deletes)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 1 || agent.credential.Previous != nil {
			t.Fatalf("expected 1 total create and cleared Previous, got creates=%d prev=%+v",
				countFakeOp(fake.Calls()[beforeCalls:], "tokens_create"), agent.credential.Previous)
		}
	})
}

func TestConnectRefusesManagedReplacementAndLostAnswerRecovers(t *testing.T) {
	t.Run("managed replacement across different accounts is refused", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		var zOld string
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			a := f.AddAccount("acct-shop", "Shop")
			a.AddZone("example.com")
			other := f.AddAccount("acct-other", "Other")
			zOld = other.AddZone("old.example.com")
		})
		agent.credential = api.CloudflareCredentialStatus{
			Project:     "shop",
			Environment: "prod",
			Mode:        "managed",
			SecretName:  "CF_TOKEN",
			Revision:    1,
			AttemptID:   "01010101010101010101010101010101",
			Current: &api.CloudflareTokenMetadata{
				ID:        "tok-prev",
				Name:      "kedgr-shop-prod-prev",
				AccountID: "acct-other",
				ClientID:  "000000000000000000000000000000b5",
				ZoneIDs:   []string{zOld},
				Policy: cloudflare.CredentialPolicy{
					AccountID: "acct-other",
					Policies: []cloudflare.Policy{
						{Resource: "com.cloudflare.api.account.acct-other", GroupIDs: []string{cftest.TunnelWriteGroupID}},
						{Resource: "com.cloudflare.api.account.zone." + zOld, GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID}},
					},
				},
				CreatedAt: time.Now().UTC(),
			},
			Checks: []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: "tok-prev", State: "ok"},
				{Kind: "tunnel", ResourceID: "acct-other", State: "ok"},
				{Kind: "zone", ResourceID: zOld, State: "ok"},
			},
		}
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
		if code != 1 {
			t.Fatalf("cross-account replacement exit=%d err=%q, want 1", code, errs.String())
		}
		for _, call := range fake.Calls()[beforeCalls:] {
			if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
				t.Fatalf("cross-account replacement mutated provider: %+v", call)
			}
		}
	})

	t.Run("lost agent answer settles via fresh status when committed", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		// Commit state on the agent, then cut the HTTP response to simulate a lost receipt.
		agent.installHook = func(req api.SecretRequest, raw []byte) (int, []byte) {
			cand := req.Cloudflare.Candidate
			checks := []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: cand.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: cand.AccountID, State: "ok"},
			}
			for _, z := range cand.ZoneIDs {
				checks = append(checks, cloudflare.CapabilityCheck{Kind: "zone", ResourceID: z, State: "ok"})
			}
			agent.mu.Lock()
			agent.credential.Mode = "managed"
			agent.credential.SecretName = *req.Name
			agent.credential.Revision = 1
			agent.credential.AttemptID = req.Cloudflare.AttemptID
			agent.credential.Current = cand
			agent.credential.Checks = checks
			agent.mu.Unlock()
			// Return malformed 200 to trigger settleLostCloudflareInstall via fresh status GET.
			return http.StatusOK, []byte(`{"ok":true}`)
		}
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
		if code != 0 {
			t.Fatalf("lost-answer confirmed via status exit=%d out=%q err=%q", code, out.String(), errs.String())
		}
	})
}

func TestWriteCloudflareAttemptSyncsDirectoryAndBlocksCreate(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	// 1. Directory sync failure during pre-POST attempt save must prevent any tokens_create POST.
	oldSync := cloudflareSyncDir
	t.Cleanup(func() { cloudflareSyncDir = oldSync })
	var synced []string
	cloudflareSyncDir = func(dir string) error {
		synced = append(synced, dir)
		return errors.New("dir sync failed")
	}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}, &out, &errs)
	if code != 1 {
		t.Fatalf("dir sync failure exit=%d, want 1", code)
	}
	if len(synced) == 0 {
		t.Fatal("writeCloudflareAttempt never synced the attempt directory")
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" {
			t.Fatal("tokens_create POST was sent despite attempt directory sync failure")
		}
	}

	// 2. Successful attempt write syncs both newly created parent and the containing directory after rename.
	synced = nil
	cloudflareSyncDir = func(dir string) error {
		synced = append(synced, dir)
		return nil
	}
	root := t.TempDir()
	attemptDir := filepath.Join(root, "attempts", "target-key-1")
	err := writeCloudflareAttempt(attemptDir, cloudflareAttempt{
		Version:     cloudflareAttemptVersion,
		ID:          "0123456789abcdef0123456789abcdef",
		Action:      "create",
		Phase:       cloudflareAttemptPhaseInit,
		TargetKey:   "target-key-1",
		Project:     "shop",
		Environment: "prod",
	})
	if err != nil {
		t.Fatalf("writeCloudflareAttempt: %v", err)
	}
	if len(synced) < 2 || synced[len(synced)-1] != attemptDir {
		t.Fatalf("expected parent and attempt directory synced, got %v", synced)
	}
}

func TestConnectRefusesDependencyDriftAfterConfirmation(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	oldConfirm := cloudflareConfirmFunc
	t.Cleanup(func() { cloudflareConfirmFunc = oldConfirm })
	cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) {
		// Change ONLY Dependencies while waiting for confirmation; mode, revision, and zones stay identical.
		agent.mu.Lock()
		agent.credential.Dependencies = []string{"connector"}
		agent.mu.Unlock()
		return true, nil
	}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
	if code != 1 || !strings.Contains(errs.String(), "changed after confirmation") {
		t.Fatalf("dependency drift exit=%d err=%q, want exit 1 with drift refusal", code, errs.String())
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
			t.Fatalf("dependency drift mutated provider: %+v", call)
		}
	}
	agent.mu.Lock()
	posts := len(agent.secretPosts)
	agent.mu.Unlock()
	if posts != 0 {
		t.Fatalf("dependency drift sent %d secret POSTs", posts)
	}
}

func TestConnectRefusesManualSecretNameMismatchBeforeConfirmation(t *testing.T) {
	agent := newFakeConnectAgent(t, "shop", "prod")
	agent.credential = api.CloudflareCredentialStatus{
		Project:      "shop",
		Environment:  "prod",
		Mode:         "manual",
		SecretName:   "OLD_TOKEN",
		Revision:     0,
		Dependencies: []string{"ingress"},
	}
	manifestYAML := strings.Replace(connectBaseManifest, "api_token_secret: CF_TOKEN", "api_token_secret: NEW_TOKEN", 1)
	cfg, fake, _ := connectFixture(t, agent, manifestYAML, func(f *cftest.OAuthFake) {
		f.AddAccount("acct-shop", "Shop").AddZone("example.com")
	})

	oldConfirm := cloudflareConfirmFunc
	t.Cleanup(func() { cloudflareConfirmFunc = oldConfirm })
	confirmCalled := false
	cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) {
		confirmCalled = true
		return true, nil
	}

	beforeCalls := len(fake.Calls())
	var out, errs bytes.Buffer
	code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg}, &out, &errs)
	if code != 1 || !strings.Contains(errs.String(), "OLD_TOKEN") || !strings.Contains(errs.String(), "NEW_TOKEN") {
		t.Fatalf("manual secret mismatch exit=%d err=%q, want refusal naming OLD_TOKEN and NEW_TOKEN", code, errs.String())
	}
	if confirmCalled {
		t.Fatal("manual secret mismatch prompted for confirmation")
	}
	for _, call := range fake.Calls()[beforeCalls:] {
		if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
			t.Fatalf("manual secret mismatch mutated provider: %+v", call)
		}
	}
	agent.mu.Lock()
	posts := len(agent.secretPosts)
	agent.mu.Unlock()
	if posts != 0 {
		t.Fatalf("manual secret mismatch sent %d secret POSTs", posts)
	}
}

func TestConnectRejectsMalformedOrSecretEchoApprovalResponse(t *testing.T) {
	const (
		validApprovalID    = "0123456789abcdef0123456789abcdef"
		hexAdminCredential = "abcdef0123456789abcdef0123456789"
	)
	validPlan := func(t *testing.T, req api.SecretRequest) json.RawMessage {
		t.Helper()
		planRaw, err := json.Marshal(api.SecretPlan{
			Action: "set",
			Name:   *req.Name,
			Exists: false,
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           "install",
				ExpectedRevision: *req.Cloudflare.ExpectedRevision,
				AccountID:        req.Cloudflare.Candidate.AccountID,
				AttemptID:        req.Cloudflare.AttemptID,
				Candidate:        req.Cloudflare.Candidate,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return planRaw
	}

	cases := []struct {
		name       string
		adminToken string
		build      func(t *testing.T, req api.SecretRequest) []byte
	}{
		{
			name: "approval ID echoes child credential",
			build: func(t *testing.T, req api.SecretRequest) []byte {
				b, _ := json.Marshal(api.ApprovalHeld{
					ID:      *req.Value,
					Expires: time.Now().UTC().Add(time.Hour),
					Plan:    validPlan(t, req),
				})
				return b
			},
		},
		{
			name:       "approval ID echoes 32-hex credential",
			adminToken: hexAdminCredential,
			build: func(t *testing.T, req api.SecretRequest) []byte {
				b, _ := json.Marshal(api.ApprovalHeld{
					ID:      hexAdminCredential,
					Expires: time.Now().UTC().Add(time.Hour),
					Plan:    validPlan(t, req),
				})
				return b
			},
		},
		{
			name: "approval ID is secret-bearing URL",
			build: func(t *testing.T, req api.SecretRequest) []byte {
				b, _ := json.Marshal(api.ApprovalHeld{
					ID:      "https://evil.example/cb?token=secret-url-sentinel",
					Expires: time.Now().UTC().Add(time.Hour),
					Plan:    validPlan(t, req),
				})
				return b
			},
		},
		{
			name: "missing expires",
			build: func(t *testing.T, req api.SecretRequest) []byte {
				b, _ := json.Marshal(struct {
					ID   string          `json:"approval_id"`
					Plan json.RawMessage `json:"plan"`
				}{
					ID:   validApprovalID,
					Plan: validPlan(t, req),
				})
				return b
			},
		},
		{
			name: "missing plan",
			build: func(t *testing.T, req api.SecretRequest) []byte {
				b, _ := json.Marshal(struct {
					ID      string    `json:"approval_id"`
					Expires time.Time `json:"expires"`
				}{
					ID:      validApprovalID,
					Expires: time.Now().UTC().Add(time.Hour),
				})
				return b
			},
		},
	}

	for _, tc := range cases {
		for _, asJSON := range []bool{false, true} {
			mode := "text"
			if asJSON {
				mode = "json"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				agent := newFakeConnectAgent(t, "shop", "prod")
				var childVal string
				agent.installHook = func(req api.SecretRequest, raw []byte) (int, []byte) {
					if req.Value != nil {
						childVal = *req.Value
					}
					return http.StatusAccepted, tc.build(t, req)
				}
				cfg, _, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
					f.AddAccount("acct-shop", "Shop").AddZone("example.com")
				})
				if tc.adminToken != "" {
					t.Setenv("KEDGR_TEST_TOKEN_SHOP_PROD", tc.adminToken)
				}
				args := []string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}
				if asJSON {
					args = append(args, "--json")
				}
				var out, errs bytes.Buffer
				code := runCloudflareConnect(args, &out, &errs)
				if code != 1 {
					t.Fatalf("expected exit 1 (uncertain) for %s, got %d (out=%q err=%q)", tc.name, code, out.String(), errs.String())
				}
				combined := out.String() + "\n" + errs.String()
				if !strings.Contains(errs.String(), "invalid agent approval response") {
					t.Fatalf("expected fixed diagnostic, got err=%q", errs.String())
				}
				for _, secret := range []string{childVal, tc.adminToken, "secret-url-sentinel", "evil.example"} {
					if secret != "" && strings.Contains(combined, secret) {
						t.Fatalf("output leaked %q:\n%s", secret, combined)
					}
				}
				// Retained attempt record must keep empty ApprovalID and never contain any echoed value.
				rt, _ := cloudflareRuntimeProvider()
				target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", cloudflareFlags{
					selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
				})
				if err != nil {
					t.Fatal(err)
				}
				tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
				dir := cloudflareAttemptDir(rt.StateDir, tKey)
				attempts, err := readCloudflareAttempts(dir, tKey)
				if err != nil || len(attempts) != 1 {
					t.Fatalf("expected 1 retained attempt, got %+v err=%v", attempts, err)
				}
				if attempts[0].ApprovalID != "" {
					t.Fatalf("malformed approval ID persisted into attempt record: %q", attempts[0].ApprovalID)
				}
				rawAttempt, err := os.ReadFile(filepath.Join(dir, attempts[0].ID+".json"))
				if err != nil {
					t.Fatal(err)
				}
				for _, secret := range []string{childVal, tc.adminToken, "secret-url-sentinel", "evil.example"} {
					if secret != "" && strings.Contains(string(rawAttempt), secret) {
						t.Fatalf("attempt file leaked %q:\n%s", secret, string(rawAttempt))
					}
				}
			})
		}
	}
}

func TestConnectLostAnswerAndFailureRequireSecretNameAndRevision(t *testing.T) {
	t.Run("lost answer with wrong secret name stays uncertain and retains attempt", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		agent.installHook = func(req api.SecretRequest, raw []byte) (int, []byte) {
			cand := req.Cloudflare.Candidate
			checks := []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: cand.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: cand.AccountID, State: "ok"},
			}
			for _, z := range cand.ZoneIDs {
				checks = append(checks, cloudflare.CapabilityCheck{Kind: "zone", ResourceID: z, State: "ok"})
			}
			agent.mu.Lock()
			agent.credential.Mode = "managed"
			agent.credential.SecretName = "OTHER_SECRET" // mismatched!
			agent.credential.Revision = 1
			agent.credential.AttemptID = req.Cloudflare.AttemptID
			agent.credential.Current = cand
			agent.credential.Checks = checks
			agent.mu.Unlock()
			return http.StatusOK, []byte(`{"ok":true}`)
		}
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			confirm:   "shop/prod",
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		outcome, err := connectCloudflare(context.Background(), target, plan, flags, &out, &errs)
		if err == nil || outcome.Confirmed || outcome.Installed || outcome.State != "uncertain" {
			t.Fatalf("expected uncertain uninstalled outcome on wrong secret name, got outcome=%+v err=%v", outcome, err)
		}
		rt, _ := cloudflareRuntimeProvider()
		tKey := cloudflareAttemptTargetKey(rt.Namespace, target.selection.location.Value, target.agent.Base.String(), target.agent.Prefix)
		attempts, rerr := readCloudflareAttempts(cloudflareAttemptDir(rt.StateDir, tKey), tKey)
		if rerr != nil || len(attempts) != 1 {
			t.Fatalf("expected attempt retained on mismatched secret name, got %+v err=%v", attempts, rerr)
		}
	})

	t.Run("HTTP 500 failure path with mismatched secret name sets Installed false", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, _, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		agent.installHook = func(req api.SecretRequest, raw []byte) (int, []byte) {
			cand := req.Cloudflare.Candidate
			checks := []cloudflare.CapabilityCheck{
				{Kind: "verify", ResourceID: cand.ID, State: "ok"},
				{Kind: "tunnel", ResourceID: cand.AccountID, State: "ok"},
			}
			for _, z := range cand.ZoneIDs {
				checks = append(checks, cloudflare.CapabilityCheck{Kind: "zone", ResourceID: z, State: "ok"})
			}
			agent.mu.Lock()
			agent.credential.Mode = "managed"
			agent.credential.SecretName = "OTHER_SECRET" // mismatched!
			agent.credential.Revision = 1
			agent.credential.AttemptID = req.Cloudflare.AttemptID
			agent.credential.Current = cand
			agent.credential.Checks = checks
			agent.mu.Unlock()
			b, _ := json.Marshal(api.Error{Code: "internal", Message: "readback failed"})
			return http.StatusInternalServerError, b
		}
		flags := cloudflareFlags{
			selection: selectionInput{contexts: []string{"shop/prod"}, config: cfg},
			confirm:   "shop/prod",
		}
		target, err := resolveCloudflareTarget(context.Background(), "cloudflare connect", flags)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planCloudflareConnection(context.Background(), target, flags)
		if err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		outcome, err := connectCloudflare(context.Background(), target, plan, flags, &out, &errs)
		if err == nil || outcome.Installed || outcome.Confirmed {
			t.Fatalf("expected Installed=false on wrong secret name after 500, got outcome=%+v err=%v", outcome, err)
		}
	})
}

func TestCloudflareConnectRefusesAccessManifestAndState(t *testing.T) {
	const accessManifest = `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
    access:
      login: [onetimepin]
      policies:
        team:
          emails: [ops@example.com]
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
        access: team
`
	const accessNoAccountManifest = `project: shop
network: shop
ingress:
  cloudflare:
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
    access:
      login: [onetimepin]
      policies:
        team:
          emails: [ops@example.com]
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
        access: team
`

	t.Run("manifest with ingress.cloudflare.access previews upgrade and requires additional consent", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, accessManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("dry-run with Access manifest exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
		}
		var preview cloudflareConnectPreview
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatalf("decode preview JSON: %v\n%s", err, out.String())
		}
		if !preview.CloudflareAccess || !preview.AdditionalConsent || !preview.Incomplete || preview.CredentialPolicy != nil ||
			!slices.Contains(preview.MissingScopes, "access.write") || !slices.Contains(preview.MissingScopes, "access-acct.write") ||
			!slices.Contains(preview.AddedPermissions, "Access: Apps and Policies Write (account)") ||
			!slices.Contains(preview.AddedPermissions, "Access: Organizations, Identity Providers, and Groups Write (account)") {
			t.Fatalf("expected Access-capable incomplete preview requiring additional consent, got %+v", preview)
		}
		if len(agent.secretPosts) != 0 || countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 {
			t.Fatalf("dry-run mutated agent or Cloudflare tokens")
		}
	})

	t.Run("manifest with ingress.cloudflare.access and omitted account_id previews the discovered account", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, accessNoAccountManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("Access dry-run without account_id exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
		}
		var preview cloudflareConnectPreview
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatalf("decode preview JSON: %v\n%s", err, out.String())
		}
		if preview.PlannedAction != "create" || preview.CloudflareAccount == nil || preview.CloudflareAccount.ID != "acct-shop" || !preview.AdditionalConsent {
			t.Fatalf("expected an Access preview in acct-shop, got %+v", preview)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("Access dry-run mutated provider or agent")
		}
	})

	t.Run("environment with outstanding access dependency retains Access permissions in connect preview", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
		})
		agent.credential.Mode = "manual"
		agent.credential.SecretName = "CF_TOKEN"
		agent.credential.AppliedAccountID = "acct-shop"
		agent.credential.Dependencies = []string{"access", "ingress"}
		agent.credential.AccessOutstanding = true

		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run", "--json"}, &out, &errs)
		if code != 0 || errs.Len() != 0 {
			t.Fatalf("dry-run with access dependency exit=%d, want 0 (out=%q err=%q)", code, out.String(), errs.String())
		}
		var preview cloudflareConnectPreview
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatalf("decode preview JSON: %v\n%s", err, out.String())
		}
		if !preview.CloudflareAccess || !preview.AdditionalConsent || !preview.Incomplete || preview.CredentialPolicy != nil ||
			!slices.Contains(preview.AddedPermissions, "Access: Apps and Policies Write (account)") ||
			!slices.Contains(preview.AddedPermissions, "Access: Organizations, Identity Providers, and Groups Write (account)") {
			t.Fatalf("outstanding access dependency must retain both Access permissions in connect preview, got %+v", preview)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("dry-run mutated provider or agent")
		}
	})
}

func TestCloudflareConnectPermissionGroupRefusals(t *testing.T) {
	const accessManifest = `project: shop
network: shop
ingress:
  cloudflare:
    account_id: acct-shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: shop-prod
    image: cloudflare/cloudflared:2026.11.0
    access:
      login: [onetimepin]
      policies:
        team:
          emails: [ops@example.com]
apps:
  web:
    kind: image
    image: ghcr.io/example/web
    roles:
      main:
        port: 8080
        hostnames:
          - app.example.com
        access: team
`
	boolPtr := func(v bool) *bool { return &v }

	t.Run("missing_required_group_refuses_dry_run_and_real_connect_without_creating_token", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		t.Setenv("KEDGR_ENV", "")
		cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
		dir := writeManifestFixture(t, t.TempDir(), accessManifest, nil)
		if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
			t.Fatal(err)
		}
		scopes, _ := cfoauth.ProfileScopes("dns")
		scopes = append(scopes, cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite)
		fake, _ := setupCloudflareOAuthFixture(t, scopes, []string{"acct-shop"}, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			f.SetPermissionGroups("acct-shop", []cftest.PermissionGroup{
				{ID: cftest.TunnelWriteGroupID, Name: "Cloudflare Tunnel Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(true)},
				{ID: cftest.DNSWriteGroupID, Name: "DNS Write", Scopes: []string{"com.cloudflare.api.account.zone"}, Category: "Zone", IsSelectable: boolPtr(true)},
				{ID: cftest.ZoneReadGroupID, Name: "Zone Read", Scopes: []string{"com.cloudflare.api.account.zone"}, Category: "Zone", IsSelectable: boolPtr(true)},
				{ID: cftest.AccessAccountWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(false)},
				{ID: cftest.AccessZoneWriteGroupID, Name: "Access: Apps and Policies Write", Scopes: []string{"com.cloudflare.api.account.zone"}, Category: "Zone", IsSelectable: boolPtr(true)},
				{ID: cftest.AccessOrganizationsWriteGroupID, Name: "Access: Organizations, Identity Providers, and Groups Write", Scopes: []string{"com.cloudflare.api.account"}, Category: "Account", IsSelectable: boolPtr(true)},
			})
		})
		t.Chdir(t.TempDir())
		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "dry_run", args: []string{"--context", "shop/prod", "--config", cfg, "--dry-run"}},
			{name: "real_connect", args: []string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				beforeCalls := len(fake.Calls())
				var out, errs bytes.Buffer
				code := runCloudflareConnect(tc.args, &out, &errs)
				if code != 1 {
					t.Fatalf("%s exit=%d, want 1 (out=%q err=%q)", tc.name, code, out.String(), errs.String())
				}
				errText := errs.String()
				if !strings.Contains(errText, "Cloudflare policy calculation failed:") ||
					!strings.Contains(errText, "Access: Apps and Policies Write") ||
					!strings.Contains(errText, "5 usable groups") {
					t.Fatalf("%s stderr = %q, want missing permission name and usable group count", tc.name, errText)
				}
				if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
					t.Fatalf("%s created token or posted secret on missing permission group", tc.name)
				}
			})
		}
	})

	t.Run("catalog_refusal_prints_named_check_without_leaking_values", func(t *testing.T) {
		agent := newFakeConnectAgent(t, "shop", "prod")
		cfg, fake, _ := connectFixture(t, agent, connectBaseManifest, func(f *cftest.OAuthFake) {
			f.AddAccount("acct-shop", "Shop").AddZone("example.com")
			f.SetPermissionGroups("acct-shop", []cftest.PermissionGroup{
				{ID: "not-32-hex-id", Name: "SensitiveProviderName", Scopes: []string{"com.cloudflare.api.account"}},
			})
		})
		beforeCalls := len(fake.Calls())
		var out, errs bytes.Buffer
		code := runCloudflareConnect([]string{"--context", "shop/prod", "--config", cfg, "--dry-run"}, &out, &errs)
		if code != 1 {
			t.Fatalf("dry-run exit=%d, want 1 (out=%q err=%q)", code, out.String(), errs.String())
		}
		errText := errs.String()
		if !strings.Contains(errText, "Cloudflare permission-group discovery failed: permission-group response: row 0: invalid id") {
			t.Fatalf("stderr = %q, want named permission-group check", errText)
		}
		if strings.Contains(errText, "not-32-hex-id") || strings.Contains(errText, "SensitiveProviderName") {
			t.Fatalf("stderr leaked provider data: %q", errText)
		}
		if countFakeOp(fake.Calls()[beforeCalls:], "tokens_create") != 0 || len(agent.secretPosts) != 0 {
			t.Fatalf("dry-run mutated provider or agent")
		}
	})
}

// TestConnectImageOnly runs cloudflare connect for a manifest whose Cloudflare block holds only the image.
func TestConnectImageOnly(t *testing.T) {
	const imageOnly = `project: shop
network: shop
ingress:
  cloudflare:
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
	customSecret := strings.Replace(imageOnly, "    image: cloudflare", "    api_token_secret: EDGE_TOKEN\n    image: cloudflare", 1)
	protected := strings.Replace(imageOnly, "apps:\n", "    access:\n      login: [onetimepin]\n      policies:\n        team:\n          emails: [ops@example.com]\napps:\n", 1) + "        access: team\n"
	noHostnames := strings.Replace(imageOnly, "        hostnames:\n          - app.example.com\n", "", 1)
	// Each account holds one zone. Only example.com holds the manifest's hostname.
	one := map[string]string{"acct-shop": "example.com"}
	two := map[string]string{"acct-shop": "example.com", "acct-first": "example.com"}
	oneEligible := map[string]string{"acct-shop": "example.com", "acct-bare": "other.test"}
	for _, tc := range []struct {
		name, manifest string
		accounts       map[string]string
		accountFlag    string
		wantSecret     string
		wantRefusal    string // empty means connected in acct-shop
	}{
		{"first installation", imageOnly, one, "", "CLOUDFLARE_API_TOKEN", ""},
		{"the only eligible account", imageOnly, oneEligible, "", "CLOUDFLARE_API_TOKEN", ""},
		{"compatible account flag", imageOnly, two, "acct-shop", "CLOUDFLARE_API_TOKEN", ""},
		{"incompatible account flag", imageOnly, oneEligible, "acct-bare", "", "not acct-bare"},
		{"two eligible accounts", imageOnly, two, "", "", "multiple Cloudflare accounts are eligible (acct-first, acct-shop): specify --account-id"},
		{"no eligible account", imageOnly, map[string]string{"acct-bare": "other.test"}, "", "", "no accessible Cloudflare zone matches hostname app.example.com"},
		{"empty account inventory", noHostnames, nil, "", "", "no accessible Cloudflare account is eligible for this environment"},
		{"Access consent", protected, one, "", "CLOUDFLARE_API_TOKEN", ""},
		{"custom secret name", customSecret, one, "", "EDGE_TOKEN", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEDGR_ENV", "")
			t.Setenv("CI", "")
			agent := newFakeConnectAgent(t, "shop", "prod")
			cfg := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": agent.server.URL}})
			dir := writeManifestFixture(t, t.TempDir(), tc.manifest, nil)
			if err := agentclient.WriteProjectLinks(cfg, agentclient.ProjectLinks{"shop": dir}); err != nil {
				t.Fatal(err)
			}
			scopes, _ := cfoauth.ProfileScopes("dns")
			ids := slices.Sorted(maps.Keys(tc.accounts))
			fake, _ := setupCloudflareOAuthFixture(t, scopes, ids, func(f *cftest.OAuthFake) {
				for _, id := range ids {
					f.AddAccount(id, id).AddZone(tc.accounts[id])
				}
			})
			t.Chdir(t.TempDir())
			// Only a manifest with Access asks for more permissions, which needs a terminal and a browser.
			var consents int
			oldTTY, oldConfirm := cloudflareIsTTY, cloudflareConfirmFunc
			t.Cleanup(func() { cloudflareIsTTY, cloudflareConfirmFunc = oldTTY, oldConfirm })
			cloudflareIsTTY = func(any) bool { return true }
			cloudflareConfirmFunc = func(context.Context, io.Writer, string, string) (bool, error) {
				consents++
				return true, nil
			}
			cloudflareBrowserOpener = func(_ context.Context, link string) error {
				rt, err := cloudflareRuntimeProvider()
				if err != nil {
					return err
				}
				return completeFakeStartURL(link, fake, rt.ClientID, append(slices.Clone(scopes), cfoauth.ScopeAccessWrite, cfoauth.ScopeAccessAcctWrite), ids...)
			}
			args := []string{"--context", "shop/prod", "--config", cfg, "--confirm", "shop/prod"}
			if tc.accountFlag != "" {
				args = append(args, "--account-id", tc.accountFlag)
			}
			before := len(fake.Calls())
			var out, errs bytes.Buffer
			code := runCloudflareConnect(args, &out, &errs)

			if got, err := os.ReadFile(filepath.Join(dir, "kedgr.yml")); err != nil || string(got) != tc.manifest {
				t.Errorf("connect changed the manifest: %v\n%s", err, got)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Errorf("connect changed the manifest directory: %v %v", entries, err)
			}
			if tc.wantRefusal != "" {
				if code != 1 || !strings.Contains(errs.String(), tc.wantRefusal) {
					t.Errorf("exit %d, stderr %q, want %q", code, errs.String(), tc.wantRefusal)
				}
				assertNoCredentialIssued(t, agent, fake.Calls()[before:])
				return
			}
			if code != 0 || !strings.Contains(out.String(), "Cloudflare connected.") {
				t.Errorf("exit %d, want a connected credential\nstdout: %s\nstderr: %s", code, out.String(), errs.String())
			}
			if wantConsents := strings.Count(tc.manifest, "  access:\n"); consents != wantConsents {
				t.Errorf("asked for consent %d times, want %d", consents, wantConsents)
			}
			if n := countFakeOp(fake.Calls()[before:], "tokens_create"); n != 1 {
				t.Errorf("created %d tokens, want 1", n)
			}
			agent.mu.Lock()
			defer agent.mu.Unlock()
			if len(agent.secretPosts) != 1 || agent.secretPosts[0].Name == nil || *agent.secretPosts[0].Name != tc.wantSecret ||
				agent.secretPosts[0].Cloudflare == nil || agent.secretPosts[0].Cloudflare.Candidate.AccountID != "acct-shop" {
				t.Errorf("installation requests %+v, want one that stores %s in acct-shop", agent.secretPosts, tc.wantSecret)
			}
		})
	}
}
