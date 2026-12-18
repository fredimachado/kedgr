package agent

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/logs"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func installManagedCloudflareSecret(t *testing.T, s *state.Store, secretName, accountID string, zoneIDs []string, value string) {
	t.Helper()
	policies := []cloudflare.Policy{
		{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{cftest.TunnelWriteGroupID}},
	}
	for _, z := range zoneIDs {
		policies = append(policies, cloudflare.Policy{
			Resource: "com.cloudflare.api.account.zone." + z,
			GroupIDs: []string{cftest.DNSWriteGroupID, cftest.ZoneReadGroupID},
		})
	}
	policy := cloudflare.CredentialPolicy{AccountID: accountID, Policies: policies}
	tok := state.CloudflareToken{
		ID:             "tok-managed-1",
		Name:           "kedgr-demo-lab-1",
		AccountID:      accountID,
		ClientID:       "client-test-1",
		CreatedByKedgr: true,
		ZoneIDs:        slices.Clone(zoneIDs),
		Policy:         policy,
		PolicyHash:     policy.Hash(),
		CreatedAt:      time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}
	if err := s.InstallCloudflareCredential(t.Context(), state.Actor{ID: "admin", Name: "Alice"}, state.CloudflareChange{
		SecretName:       secretName,
		ExpectedRevision: 0,
		AttemptID:        "att-managed-1",
		Candidate:        tok,
	}, []byte(value)); err != nil {
		t.Fatalf("install managed cloudflare credential: %v", err)
	}
}

func TestCloudflareManagedSecretCannotReachWorkload(t *testing.T) {
	ctx := t.Context()
	const (
		secretName = "CF_MANAGED_TOKEN"
		sentinel   = "cf-managed-secret-do-not-expose"
		pinnedRef  = "alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)

	t.Run("app env and template", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			env  string
		}{
			{"env.secret", `"secret":["` + secretName + `"]`},
			{"env.template", `"template":{"CONN":"https://u:${` + secretName + `}@host"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := openIngressStore(t)
				installManagedCloudflareSecret(t, s, secretName, "acct-1", []string{"zone-1"}, sentinel)
				// Seed sticky prior state (protected environment + applied release + settings) to verify failure outcomes (#654).
				seedM, err := manifest.DecodeJSON([]byte(`{"project":"demo","network":"demo","protected":true,"apps":{"api":{"kind":"image","image":"alpine","roles":{"web":{}}}}}`))
				if err != nil {
					t.Fatal(err)
				}
				seedRaw, _ := json.Marshal(seedM)
				seedSettings, err := state.NewSettings(*seedM, "seed-commit", false)
				if err != nil {
					t.Fatal(err)
				}
				seedOp, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-sticky", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Finish(ctx, seedOp.ID, state.Outcome{
					State:     "succeeded",
					Protected: true,
					Release:   &state.Release{App: "api", Digest: pinnedRef, Commit: "seed-commit", Manifest: seedRaw},
					Settings:  seedSettings,
				}); err != nil {
					t.Fatal(err)
				}

				eng := planEngine{}
				ctrl := &deploy.Controller{Engine: eng, Hosts: hostOf(eng), Store: s, Project: "demo", Environment: "lab"}
				badM, err := manifest.DecodeJSON([]byte(`{"project":"demo","network":"demo","protected":true,"apps":{"api":{"kind":"image","image":"alpine","roles":{"web":{}},"env":{` + tc.env + `}}}}`))
				if err != nil {
					t.Fatal(err)
				}
				req := deploy.Request{DeployRequest: api.DeployRequest{
					RequestID: "use-managed-" + tc.name,
					App:       "api",
					Version:   pinnedRef,
					Manifest:  *badM,
					Kind:      "deploy",
				}}
				_, planErr := ctrl.Plan(ctx, deploy.Actor{ID: "admin", Admin: true}, req)
				if planErr == nil {
					t.Fatalf("Plan accepted managed Cloudflare secret in %s", tc.name)
				}
				if strings.Contains(planErr.Error(), sentinel) {
					t.Fatalf("Plan error leaked managed secret: %v", planErr)
				}
				wantRefusal := "secret " + secretName + " is a managed Cloudflare credential, not a workload secret"
				if planErr.Error() != wantRefusal || !deploy.PublicMessage(planErr.Error()) {
					t.Fatalf("Plan error = %q (public=%v), want %q", planErr.Error(), deploy.PublicMessage(planErr.Error()), wantRefusal)
				}
				started, _, err := ctrl.Admit(ctx, deploy.Actor{ID: "admin", Admin: true}, req)
				if err != nil {
					t.Fatalf("Admit: %v", err)
				}
				if err := ctrl.Drain(ctx); err != nil {
					t.Fatal(err)
				}
				done, err := s.Operation(ctx, started.ID)
				if err != nil {
					t.Fatal(err)
				}
				if done.State != "failed" || done.Err != wantRefusal || strings.Contains(done.Err, sentinel) {
					t.Fatalf("deploy outcome = state %q err %q, want failed %q", done.State, done.Err, wantRefusal)
				}
				// Sticky invariants after failed deploy: lock released, protected preserved, prior release preserved.
				if _, err := s.Lock(ctx); err != sql.ErrNoRows {
					t.Fatalf("lock after failed deploy = %v, want sql.ErrNoRows", err)
				}
				if prot, err := s.Protected(ctx); err != nil || !prot {
					t.Fatalf("Protected = %v, %v; want true", prot, err)
				}
				if rel, err := s.Applied(ctx, "api"); err != nil || rel.Commit != "seed-commit" {
					t.Fatalf("Applied release changed after failed deploy: %+v %v", rel, err)
				}
			})
		}
	})

	t.Run("registry backup alerts and telemetry", func(t *testing.T) {
		s := openIngressStore(t)
		installManagedCloudflareSecret(t, s, secretName, "acct-1", []string{"zone-1"}, sentinel)

		// Registry: both deploy.Controller.Plan and agent askRegistry refuse the managed secret.
		reg := newCredentialRegistry(t, sentinel)
		regHost := reg.host()
		regM, err := manifest.DecodeJSON([]byte(`{"project":"demo","network":"demo","registries":{"` + regHost + `":{"username":"puller","password_secret":"` + secretName + `"}},"apps":{"api":{"kind":"image","image":"` + regHost + `/acme/api","roles":{"web":{}}}}}`))
		if err != nil {
			t.Fatal(err)
		}
		eng := planEngine{}
		ctrl := &deploy.Controller{Engine: eng, Hosts: hostOf(eng), Store: s, Project: "demo", Environment: "lab"}
		if _, err := ctrl.Plan(ctx, deploy.Actor{ID: "admin", Admin: true}, deploy.Request{DeployRequest: api.DeployRequest{
			App: "api", Version: regHost + "/acme/api@sha256:" + strings.Repeat("a", 64), Manifest: *regM, Kind: "deploy",
		}}); err == nil || strings.Contains(err.Error(), sentinel) {
			t.Fatalf("registry Plan with managed secret = %v, want refusal without secret", err)
		}
		ans := askRegistry(ctx, Config{Project: "demo", Environment: "lab"}, s, regHost, manifest.Registry{Username: "puller", PasswordSecret: secretName}, []string{"acme/api"})
		if ans.verdict == credentialAccepted || strings.Contains(ans.reason, sentinel) {
			t.Fatalf("askRegistry accepted managed secret: %+v", ans)
		}

		// Backup destination credentials.
		b := &Backups{store: s}
		if a, sec, ok := b.credentials(ctx, manifest.Destination{AccessKeySecret: secretName, SecretKeySecret: secretName}); ok || a != "" || sec != "" {
			t.Fatalf("backup credentials accepted managed secret: ok=%v", ok)
		}

		// Alerts (telegram, webhook url, plainSecret).
		if raw, ok := plainSecret(ctx, s, secretName); ok || len(raw) != 0 {
			t.Fatalf("alerts plainSecret accepted managed secret: ok=%v", ok)
		}
		if u, err := urlSecret(ctx, s, "webhook", secretName); err == nil || u != "" || strings.Contains(err.Error(), sentinel) {
			t.Fatalf("alerts urlSecret accepted managed secret: %q %v", u, err)
		}
		if _, err := telegramOf(ctx, Config{Project: "demo", Environment: "lab"}, s, manifest.Telegram{BotTokenSecret: secretName, ChatID: "1"}); err == nil || strings.Contains(err.Error(), sentinel) {
			t.Fatalf("alerts telegramOf accepted managed secret: %v", err)
		}

		// Telemetry headers_secret.
		telStore := telemetryStore(t, `,"telemetry":{"otlp_endpoint":"http://10.0.0.5:4318","headers_secret":"`+secretName+`"}`)
		installManagedCloudflareSecret(t, telStore, secretName, "acct-1", []string{"zone-1"}, "authorization=Bearer "+sentinel)
		if cfg, err := telemetryConfig(ctx, telStore); err == nil || cfg != nil || strings.Contains(err.Error(), sentinel) {
			t.Fatalf("telemetryConfig accepted managed secret: %+v %v", cfg, err)
		}
	})
}

func TestCloudflareBothRedactionCollectorsReadManagedSecrets(t *testing.T) {
	ctx := t.Context()
	const (
		cfSecret   = "CF_MANAGED_TOKEN"
		cfSentinel = "cf-managed-redaction-sentinel-9876"
		dbSentinel = "manual-db-password-sentinel-4321"
	)

	s := openIngressStore(t)
	if err := s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "DB_PW"}, []byte(dbSentinel)); err != nil {
		t.Fatal(err)
	}
	// Seed an older release that historically referenced both DB_PW (in a template) and CF_MANAGED_TOKEN (before migration to managed).
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "hist-release", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	relManifest := []byte(`{"project":"demo","network":"demo","apps":{"api":{"kind":"image","image":"alpine","roles":{"web":{}},"env":{"secret":["` + cfSecret + `"],"template":{"DSN":"postgres://u:${DB_PW}@db/app"}}}}}`)
	if err := s.Finish(ctx, op.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App:      "api",
			Manifest: relManifest,
			Bindings: []state.Binding{{App: "api", Role: "web", Name: "demo-api-web", ServiceID: "svc-1"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Now install CF_MANAGED_TOKEN as a managed Cloudflare credential.
	installManagedCloudflareSecret(t, s, cfSecret, "acct-1", []string{"zone-1"}, cfSentinel)

	// 1. Deployment redactor (internal/deploy/workload_secrets.go:59) must read managed + manual secrets and preserve template redaction.
	ctrl := &deploy.Controller{Store: s, Project: "demo", Environment: "lab"}
	redact, ok := ctrl.Redactor(ctx)
	if !ok {
		t.Fatal("deploy.Controller.Redactor failed when a managed Cloudflare secret is stored")
	}
	sample := "cf=" + cfSentinel + " dsn=postgres://u:" + dbSentinel + "@db/app raw=" + dbSentinel
	gotDeploy := redact(sample)
	if strings.Contains(gotDeploy, cfSentinel) || strings.Contains(gotDeploy, dbSentinel) {
		t.Fatalf("deploy redactor leaked secrets: %q", gotDeploy)
	}
	if !strings.Contains(gotDeploy, "dsn=[redacted]") {
		t.Fatalf("deploy redactor lost filled-template redaction: %q", gotDeploy)
	}

	// 2. Agent log redactor (internal/agent/log_redaction.go:138) must also read the managed secret without error and redact it.
	app := api.App{Ref: api.AppRef{Kind: "swarm", Name: "demo-api-web"}}
	source := fakeManagedLogs{
		service: engine.ServiceSnapshot{ID: "svc-1", Spec: []byte(`{}`)},
		env:     []string{"DSN=postgres://u:" + dbSentinel + "@db/app"},
	}
	secrets, err := managedLogSecrets(ctx, ctrl, source, source, app, []logs.Identity{{ContainerID: "c1"}})
	if err != nil {
		t.Fatalf("managedLogSecrets failed with managed Cloudflare secret: %v", err)
	}
	redacted := redactRecords([]logs.Record{{Message: "tok=" + cfSentinel + " dsn=postgres://u:" + dbSentinel + "@db/app"}}, secrets, nil)
	if strings.Contains(redacted[0].Message, cfSentinel) || strings.Contains(redacted[0].Message, dbSentinel) {
		t.Fatalf("agent log redactor leaked secrets: %q", redacted[0].Message)
	}
}

func TestCloudflareManagedCredentialUsesValidatedAgentEndpoint(t *testing.T) {
	ctx := t.Context()
	const (
		secretName = "CF_API_TOKEN"
		accountID  = "acct"
		tokenValue = "cf-managed-endpoint-sentinel"
	)

	// 1. Validated loopback fake origin works for managed credentials in both agent monitor and deploy ingress client.
	fake := cftest.New(tokenValue, accountID)
	zoneID := fake.AddZone("example.com")
	tunnelID := fake.AddTunnel("demo-lab", true)
	fake.SetTunnelStatus(tunnelID, "healthy", 1)
	fakeSrv := httptest.NewServer(fake.Handler())
	t.Cleanup(fakeSrv.Close)

	s := openIngressStore(t)
	installManagedCloudflareSecret(t, s, secretName, accountID, []string{zoneID}, tokenValue)
	op, _, err := s.Admit(ctx, state.Admission{RequestID: "seed-ing", ActorID: "admin", Kind: "ingress", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIngress(ctx, op.ID, state.IngressState{
		AccountID: accountID, APITokenSecret: secretName, TunnelID: tunnelID, TunnelName: "demo-lab", DNS: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	validCfg := Config{
		Project:          "demo",
		Environment:      "lab",
		Listen:           "127.0.0.1:9999",
		CloudflareAPIURL: fakeSrv.URL + "/client/v4",
		Tokens:           []Token{{Digest: Digest("bty.demo.lab." + strings.Repeat("a", 64)), Scope: "read"}},
	}
	if err := validCfg.Validate(); err != nil {
		t.Fatalf("Validate loopback fake origin: %v", err)
	}
	ingState, err := s.Ingress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ans := askCloudflare(ctx, validCfg, s, ingState); ans.verdict != credentialAccepted {
		t.Fatalf("askCloudflare on validated fake origin with managed credential = %+v, want accepted", ans)
	}
	ctrl := &deploy.Controller{Store: s, Project: "demo", Environment: "lab", CloudflareURL: validCfg.CloudflareAPIURL}
	if configured, health := ctrl.TunnelHealth(ctx); !configured || health != "healthy" {
		t.Fatalf("TunnelHealth with managed credential = (%v, %q), want (true, healthy)", configured, health)
	}

	// 2. Invalid endpoint configuration is rejected by Config.Validate.
	invalidCfg := validCfg
	invalidCfg.CloudflareAPIURL = "http://example.com/client/v4"
	if err := invalidCfg.Validate(); err == nil {
		t.Fatal("Config.Validate accepted non-loopback plain HTTP cloudflare_api_url")
	}

	// 3. Credential-bearing redirects (302/307/308) must be refused and never forward the bearer token to a second server.
	var leaked atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(sink.Close)

	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, sink.URL+"/steal", status)
		}))
		t.Cleanup(redirectSrv.Close)

		redirCfg := validCfg
		redirCfg.CloudflareAPIURL = redirectSrv.URL + "/client/v4"
		if ans := askCloudflare(ctx, redirCfg, s, ingState); ans.verdict == credentialAccepted {
			t.Fatalf("askCloudflare accepted %d redirect: %+v", status, ans)
		}
		redirCtrl := &deploy.Controller{Store: s, Project: "demo", Environment: "lab", CloudflareURL: redirCfg.CloudflareAPIURL}
		if _, health := redirCtrl.TunnelHealth(ctx); health == "healthy" {
			t.Fatalf("deploy TunnelHealth followed %d redirect", status)
		}
	}
	if got := leaked.Load(); got != 0 {
		t.Fatalf("redirect target received %d credential-bearing requests, want 0", got)
	}
}
