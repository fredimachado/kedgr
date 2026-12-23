package deploy

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// withoutAccount is m with no ingress account, and its own copy of the ingress block.
func withoutAccount(m manifest.Manifest) manifest.Manifest {
	cf := *m.Ingress.Cloudflare
	cf.AccountID = ""
	m.Ingress = &manifest.Ingress{Cloudflare: &cf}
	return m
}

// recordIngress stores applied ingress of account, authenticated by secret, without running an apply.
func recordIngress(t *testing.T, s *state.Store, account, secret string) {
	t.Helper()
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "record-ingress", ActorID: "admin", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetIngress(t.Context(), op.ID, state.IngressState{AccountID: account, APITokenSecret: secret, TunnelID: "tunnel-1", TunnelName: ingressTunnel, DNS: true}); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
}

// countingTransport counts the requests that reach Cloudflare, reads included.
type countingTransport struct{ requests atomic.Int32 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.requests.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}

// TestIngressTargetAccount checks where an ingress run gets its account, and that a run without one never reaches
// Cloudflare.
func TestIngressTargetAccount(t *testing.T) {
	const (
		unknown  = "Cloudflare account unknown. Set ingress.cloudflare.account_id or run kedgr cloudflare connect."
		conflict = "The managed Cloudflare credential and applied ingress use different accounts. Review kedgr cloudflare status and kedgr ingress status."
	)
	explicit := func(t *testing.T) manifest.Manifest { return ingressManifest(t, "") }
	omitted := func(t *testing.T) manifest.Manifest { return withoutAccount(ingressManifest(t, "")) }
	credential := func(secret, account string) func(*testing.T, *ingressFixture) {
		return func(t *testing.T, f *ingressFixture) {
			installManagedCloudflare(t, f.store, secret, account, []string{f.zone}, ingressToken)
		}
	}
	applied := func(account, secret string) func(*testing.T, *ingressFixture) {
		return func(t *testing.T, f *ingressFixture) { recordIngress(t, f.store, account, secret) }
	}
	for _, tc := range []struct {
		name     string
		manifest func(*testing.T) manifest.Manifest
		setup    []func(*testing.T, *ingressFixture)
		corrupt  string // a statement run on the state database after setup
		source   string
		secret   string // the secret the target uses; ingressSecret when empty
		refusal  string
	}{
		{name: "manifest", manifest: explicit, source: "manifest"},
		{name: "manifest and applied ingress", manifest: explicit, setup: []func(*testing.T, *ingressFixture){applied("other", ingressSecret)}, source: "manifest"},
		{name: "manifest differs from the credential", manifest: explicit, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, "other")}, refusal: errCloudflareReconnect.Text()},
		{name: "credential", manifest: omitted, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, ingressAccount)}, source: "credential"},
		{name: "applied ingress", manifest: omitted, setup: []func(*testing.T, *ingressFixture){applied(ingressAccount, ingressSecret)}, source: "applied_ingress"},
		{name: "applied ingress of another secret", manifest: omitted, setup: []func(*testing.T, *ingressFixture){applied(ingressAccount, "OLD_TOKEN")}, source: "applied_ingress"},
		{name: "equal records", manifest: omitted, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, ingressAccount), applied(ingressAccount, ingressSecret)}, source: "credential"},
		{name: "default secret", manifest: func(t *testing.T) manifest.Manifest {
			m := omitted(t)
			m.Ingress.Cloudflare.APITokenSecret = ""
			return m
		}, setup: []func(*testing.T, *ingressFixture){credential("CLOUDFLARE_API_TOKEN", ingressAccount)}, source: "credential", secret: "CLOUDFLARE_API_TOKEN"},
		{name: "removal", manifest: plainManifest, setup: []func(*testing.T, *ingressFixture){applied(ingressAccount, ingressSecret)}, source: "applied_ingress"},
		{name: "removal differs from the credential", manifest: plainManifest, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, "other"), applied(ingressAccount, ingressSecret)}, refusal: errCloudflareReconnect.Text()},
		{name: "records disagree", manifest: omitted, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, "other"), applied(ingressAccount, ingressSecret)}, refusal: conflict},
		{name: "no record", manifest: omitted, refusal: unknown},
		{name: "credential of another secret", manifest: omitted, setup: []func(*testing.T, *ingressFixture){credential("OTHER_TOKEN", ingressAccount)}, refusal: unknown},
		{name: "previous credential only", manifest: omitted, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, ingressAccount), func(t *testing.T, f *ingressFixture) {
			cred, err := f.store.CloudflareCredential(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err = f.store.DetachCloudflareCredential(t.Context(), state.Actor{ID: "admin", Name: "Alice"}, cred.Revision, "detach"); err != nil {
				t.Fatal(err)
			}
		}}, refusal: unknown},
		{name: "applied ingress unreadable", manifest: omitted, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, ingressAccount)}, corrupt: "ALTER TABLE ingress RENAME TO ingress_hidden", refusal: errIngressState.Text()},
		{name: "applied ingress without an account", manifest: omitted, setup: []func(*testing.T, *ingressFixture){applied(ingressAccount, ingressSecret)}, corrupt: "UPDATE ingress SET account_id=''", refusal: errIngressState.Text()},
		{name: "credential corrupt", manifest: omitted, setup: []func(*testing.T, *ingressFixture){credential(ingressSecret, ingressAccount)}, corrupt: "UPDATE cloudflare_credentials SET current_metadata='{}'", refusal: errIngressState.Text()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
			for _, setup := range tc.setup {
				setup(t, f)
			}
			if tc.corrupt != "" {
				db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = db.ExecContext(t.Context(), tc.corrupt); err != nil {
					t.Fatal(err)
				}
				if err = db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			cloudflare := &countingTransport{}
			f.ctrl.CloudflareHTTP = &http.Client{Transport: cloudflare}

			got, err := f.ctrl.ingressTargetFor(t.Context(), tc.manifest(t))
			if tc.refusal != "" {
				if err == nil || err.Error() != tc.refusal {
					t.Errorf("error %v, want %q", err, tc.refusal)
				}
				if n := cloudflare.requests.Load(); n != 0 {
					t.Errorf("%d requests to Cloudflare, want none", n)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			secret := tc.secret
			if secret == "" {
				secret = ingressSecret
			}
			if got.account != ingressAccount || got.accountSource != tc.source || got.secret != secret {
				t.Errorf("account %q from %q with %q, want %q from %q with %q", got.account, got.accountSource, got.secret, ingressAccount, tc.source, secret)
			}
		})
	}
}

// placedConnectorRelease is the connector release that Kedgr stored for the manifest of
// TestImplicitAccountDoesNotRestartPlacedConnector while a manifest still had to name its account.
const placedConnectorRelease = `{"project":"demo","network":"overlay","protected":false,"servers":{"test":{}},"apps":{"ingress":{"kind":"image","image":"docker.io/cloudflare/cloudflared","roles":{"connector":{"command":["tunnel","--no-autoupdate","--metrics","0.0.0.0:20241","run"],"replicas":1,"health":{"test":["CMD","cloudflared","tunnel","--metrics","127.0.0.1:20241","ready"],"interval":"10s","timeout":"5s","start_period":"30s","retries":3}}},"env":{"secret":["TUNNEL_TOKEN"]},"deploy":{"deploy_timeout":"180s","drain_timeout":"30s","retain":3,"start_attempts":3},"hooks":{}}},"ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","placement":{"server":"test"}}}}`

// A placed connector's release carries the account. Neither an upgrade of the agent nor removing account_id from an
// applied manifest may change those bytes, because a changed release restarts the connector.
func TestImplicitAccountDoesNotRestartPlacedConnector(t *testing.T) {
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	m := placedIngressManifest(t, `{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5"}}`, `,"placement":{"server":"test"}`)
	f.applyIngress("apply", m)
	rel, err := f.store.Applied(t.Context(), manifest.ConnectorAppName)
	if err != nil {
		t.Fatal(err)
	}
	if string(rel.Manifest) != placedConnectorRelease {
		t.Fatalf("connector release changed:\ngot:  %s\nwant: %s", rel.Manifest, placedConnectorRelease)
	}
	service, releases := f.connectorService(), f.connectorReleases()

	for name, again := range map[string]manifest.Manifest{"explicit": m, "implicit": withoutAccount(m)} {
		f.calls.reset()
		if plan := f.planOf(api.DeployRequest{Kind: "ingress", Manifest: again}); plan.Ingress == nil || !plan.Ingress.ConnectorUnchanged {
			t.Errorf("%s: the dry run plans a connector change: %+v", name, plan.Ingress)
		}
		f.applyIngress("apply-"+name, again)
		if got := f.connectorService(); got.ID != service.ID || got.Version != service.Version || !bytes.Equal(got.Spec, service.Spec) {
			t.Errorf("%s: connector service changed: %+v, was %+v", name, got, service)
		}
		if n := f.connectorReleases(); n != releases {
			t.Errorf("%s: connector releases %d, want %d", name, n, releases)
		}
		if n := f.calls.count("service "); n != 0 {
			t.Errorf("%s: connector touched: %v", name, f.calls.all())
		}
	}
}

// TestIngressPlanNamesAccount checks the account of an ingress plan: on a first apply, when nothing changes and on removal.
func TestIngressPlanNamesAccount(t *testing.T) {
	f := newIngressFixture(t)
	seedDeployed(t, f.store, "api", apiBinding())
	check := func(name string, m manifest.Manifest, source string) {
		t.Helper()
		ip := f.planOf(api.DeployRequest{Kind: "ingress", Manifest: m}).Ingress
		if ip == nil || ip.AccountID != ingressAccount || ip.AccountSource != source {
			t.Errorf("%s: plan %+v, want account %s from %s", name, ip, ingressAccount, source)
		}
	}
	m := ingressManifest(t, "")
	check("first apply", m, "manifest")
	f.applyIngress("apply", m)
	check("unchanged", m, "manifest")
	check("unchanged without an account", withoutAccount(m), "applied_ingress")
	check("removal", plainManifest(t), "applied_ingress")
	installManagedCloudflare(t, f.store, ingressSecret, ingressAccount, []string{f.zone}, ingressToken)
	check("managed credential", withoutAccount(m), "credential")
}

func TestPublishWithoutManifestAccount(t *testing.T) {
	t.Run("uses the applied account", func(t *testing.T) {
		f := newIngressFixture(t)
		m := withoutAccount(ingressManifest(t, ""))
		f.applyIngress("apply", ingressManifest(t, ""))
		if op := f.deploy("deploy", "api", apiFirst, m); op.State != "succeeded" {
			t.Fatalf("deploy %s: %s", op.State, op.Err)
		}
		if got := describeRules(f.tunnelConfig(f.tunnel().ID)); !slices.Equal(got, []string{"api.example.com||" + apiTarget, "||http_status:404"}) {
			t.Fatalf("tunnel rules %v", got)
		}
	})

	t.Run("refuses a credential of another account", func(t *testing.T) {
		f := newIngressFixture(t)
		installManagedCloudflare(t, f.store, ingressSecret, "other", []string{f.zone}, ingressToken)
		recordIngress(t, f.store, ingressAccount, ingressSecret)
		seedDeployed(t, f.store, manifest.ConnectorAppName)
		op := f.deploy("deploy", "api", apiFirst, withoutAccount(ingressManifest(t, "")))
		if op.State != "failed" || op.Err != errCloudflareReconnect.Text() {
			t.Fatalf("state %s: %s", op.State, op.Err)
		}
		if calls := f.calls.all(); len(calls) != 0 {
			t.Fatalf("a refused deploy wrote: %v", calls)
		}
	})
}

// Released CLIs accept only the members they know in the ingress part of a deploy plan, so it never names the account.
func TestPublishPlanOmitsIngressAccount(t *testing.T) {
	f := newIngressFixture(t)
	m := ingressManifest(t, "")
	f.applyIngress("apply", m)
	plan := f.planOf(api.DeployRequest{App: "api", Version: apiFirst, Manifest: m})
	raw, err := json.Marshal(plan.Ingress)
	if err != nil || plan.Ingress == nil {
		t.Fatalf("plan %+v: %v", plan, err)
	}
	var members map[string]json.RawMessage
	if err = json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"AccountID", "AccountSource"} {
		if _, ok := members[api.JSONField[api.IngressPlan](field)]; ok {
			t.Errorf("a deploy plan carries %s: %s", field, raw)
		}
	}
	if got := members[api.JSONField[api.IngressPlan]("TunnelID")]; !strings.Contains(string(got), f.tunnel().ID) {
		t.Errorf("the plan is not that of a publication: %s", raw)
	}
}
