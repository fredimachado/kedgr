package agent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
)

type cfTestEnv struct {
	t           *testing.T
	f           *approvalFixture
	fake        *cftest.OAuthFake
	srv         *httptest.Server
	oauthClient *cloudflare.Client
	accountID   string
	zoneID      string
	zone2ID     string
	clientID    string
	policy      cloudflare.CredentialPolicy
}

func newCFTestEnv(t *testing.T, protected bool) *cfTestEnv {
	t.Helper()
	fake := cftest.NewOAuthFake()
	accountID := "acct-0000000000000000000000000001"
	resources := fake.AddAccount(accountID, "Primary Account")
	z1 := resources.AddZone("example.com")
	z2 := resources.AddZone("other.example")
	clientID := "client-test-1"
	fake.Configure(cftest.OAuthConfig{
		ClientID:    clientID,
		RedirectURI: "http://127.0.0.1:43210/callback",
		GrantID:     "grant-1",
		Scopes: []string{
			"account-settings.read",
			"zone.read",
			"account-api-tokens.write",
			"argotunnel.write",
			"dns.write",
			"offline_access",
		},
		Accounts: []string{accountID},
	})
	mux := http.NewServeMux()
	fake.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	oauthClient := authorizeFakeOAuth(t, srv, clientID, "http://127.0.0.1:43210/callback", []string{
		"account-settings.read",
		"zone.read",
		"account-api-tokens.write",
		"argotunnel.write",
		"dns.write",
		"offline_access",
	})
	groups, err := oauthClient.PermissionGroups(context.Background(), accountID)
	if err != nil {
		t.Fatalf("permission groups: %v", err)
	}
	policy, err := cloudflare.ResolvePolicy(accountID, cloudflare.Requirements{
		DNS:     true,
		ZoneIDs: []string{z1},
	}, groups)
	if err != nil {
		t.Fatalf("resolve policy: %v", err)
	}

	f := newApprovalFixtureWithOpener(t, protected, nil, state.Open)
	f.cfg.CloudflareAPIURL = srv.URL + "/client/v4"
	f.ctrl.CloudflareURL = f.cfg.CloudflareAPIURL
	f.h = NewDeploymentHandler(f.cfg, nil, nil, f.ctrl)
	t.Cleanup(func() { drainApprovalController(t, f.ctrl) })

	return &cfTestEnv{
		t:           t,
		f:           f,
		fake:        fake,
		srv:         srv,
		oauthClient: oauthClient,
		accountID:   accountID,
		zoneID:      z1,
		zone2ID:     z2,
		clientID:    clientID,
		policy:      policy,
	}
}

func authorizeFakeOAuth(t *testing.T, srv *httptest.Server, clientID, redirectURI string, scopes []string) *cloudflare.Client {
	t.Helper()
	verifier := strings.Repeat("agent-cf-verifier-", 4)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {clientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {"agent-cf-state"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	hc := *srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(srv.URL + "/oauth2/auth?" + q.Encode())
	if err != nil {
		t.Fatalf("oauth authorize: %v", err)
	}
	resp.Body.Close()
	cb, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("oauth callback: status %d loc %q err %v", resp.StatusCode, resp.Header.Get("Location"), err)
	}
	resp, err = hc.PostForm(srv.URL+"/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"code":          {cb.Query().Get("code")},
		"code_verifier": {verifier},
	})
	if err != nil {
		t.Fatalf("oauth token: %v", err)
	}
	defer resp.Body.Close()
	var sess struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sess); err != nil || sess.AccessToken == "" {
		t.Fatalf("decode oauth session: %v", err)
	}
	return &cloudflare.Client{BaseURL: srv.URL + "/client/v4", Token: sess.AccessToken, HTTP: &hc}
}

func (e *cfTestEnv) issueChild(name string, policy cloudflare.CredentialPolicy, expiresAt *time.Time) (cloudflare.IssuedToken, *api.CloudflareTokenMetadata) {
	e.t.Helper()
	issued, err := e.oauthClient.CreateAccountToken(context.Background(), cloudflare.TokenSpec{
		Name:      name,
		Policy:    policy,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		e.t.Fatalf("create child token: %v", err)
	}
	zones, err := issued.Token.Policy.Zones()
	if err != nil {
		e.t.Fatalf("policy zones: %v", err)
	}
	meta := &api.CloudflareTokenMetadata{
		ID:        issued.Token.ID,
		Name:      issued.Token.Name,
		AccountID: policy.AccountID,
		ClientID:  e.clientID,
		ZoneIDs:   zones,
		Policy:    issued.Token.Policy,
		ExpiresAt: issued.Token.ExpiresAt,
		CreatedAt: issued.Token.IssuedAt,
	}
	return issued, meta
}

func (e *cfTestEnv) installBody(secretName, value string, rev int64, attemptID string, meta *api.CloudflareTokenMetadata, dryRun bool) string {
	e.t.Helper()
	r := rev
	req := api.SecretRequest{
		Name:  &secretName,
		Value: &value,
		Cloudflare: &api.CloudflareSecretChange{
			Action:           "install",
			ExpectedRevision: &r,
			AttemptID:        attemptID,
			Candidate:        meta,
		},
	}
	if dryRun {
		d := true
		req.DryRun = &d
	}
	raw, err := json.Marshal(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(raw)
}

func (e *cfTestEnv) retireBody(secretName string, rev int64, retireID string, markRetired, dryRun bool) string {
	e.t.Helper()
	r := rev
	req := api.SecretRequest{
		Name: &secretName,
		Cloudflare: &api.CloudflareSecretChange{
			Action:           "finish_retirement",
			ExpectedRevision: &r,
			RetireID:         retireID,
			MarkRetired:      markRetired,
		},
	}
	if dryRun {
		d := true
		req.DryRun = &d
	}
	raw, err := json.Marshal(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(raw)
}

func (e *cfTestEnv) detachBody(rev int64, attemptID string, dryRun bool) string {
	e.t.Helper()
	r := rev
	req := api.SecretRequest{
		Cloudflare: &api.CloudflareSecretChange{
			Action:           "detach",
			ExpectedRevision: &r,
			AttemptID:        attemptID,
		},
	}
	if dryRun {
		d := true
		req.DryRun = &d
	}
	raw, err := json.Marshal(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(raw)
}

func TestCloudflareCredentialStatusAdminAndNoValues(t *testing.T) {
	e := newCFTestEnv(t, false)
	const manualSecret = "manual-cf-secret-do-not-leak-0001"
	if err := e.f.s.PutSecret(context.Background(), state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(manualSecret)); err != nil {
		t.Fatal(err)
	}

	// Read and deploy tokens cannot access GET cloudflare/credential.
	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{"unauthenticated", "", http.StatusUnauthorized},
		{"read scope", apReadToken, http.StatusForbidden},
		{"deploy scope", apDeployToken, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := e.f.call("GET", "/cloudflare/credential?name=CF_TOKEN", tc.token, "")
			if w.Code != tc.want {
				t.Fatalf("status = %d %s, want %d", w.Code, w.Body.String(), tc.want)
			}
			if strings.Contains(w.Body.String(), manualSecret) {
				t.Fatalf("response leaked manual secret")
			}
		})
	}

	// Invalid query parameters are rejected with 400.
	for _, q := range []string{"?name=TUNNEL_TOKEN", "?name=1bad", "?other=1", "?name=", "?name=A&name=B", "?"} {
		w := e.f.call("GET", "/cloudflare/credential"+q, apAdminToken, "")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("query %q: status = %d %s, want 400", q, w.Code, w.Body.String())
		}
	}

	// Admin token sees manual mode before managed install, with no secret values.
	w := e.f.call("GET", "/cloudflare/credential?name=CF_TOKEN", apAdminToken, "")
	if w.Code != http.StatusOK {
		t.Fatalf("admin status: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), manualSecret) {
		t.Fatalf("status leaked manual secret")
	}
	var st api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v (%s)", err, w.Body.String())
	}
	if st.Project != "demo" || st.Environment != "lab" || st.Mode != "manual" || st.SecretName != "CF_TOKEN" || st.Revision != 0 || st.Current != nil || st.Previous != nil {
		t.Fatalf("manual status = %+v", st)
	}
	var rawNoIngress map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &rawNoIngress); err != nil {
		t.Fatal(err)
	}
	if _, hasApplied := rawNoIngress["applied_account_id"]; hasApplied {
		t.Fatalf("expected no applied_account_id without applied ingress, got %v", rawNoIngress["applied_account_id"])
	}

	// With applied ingress, manual status exposes applied_account_id without guessing or leaking secrets.
	opIng, _, err := e.f.s.Admit(context.Background(), state.Admission{
		RequestID:     "seed-manual-ingress",
		ActorID:       "human",
		Kind:          "ingress",
		PublicRequest: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.f.s.SetIngress(context.Background(), opIng.ID, state.IngressState{
		AccountID:      e.accountID,
		APITokenSecret: "CF_TOKEN",
		TunnelID:       "tun-manual-1",
		TunnelName:     "kedgr-demo-lab",
		DNS:            true,
	}); err != nil {
		t.Fatal(err)
	}
	wManualIng := e.f.call("GET", "/cloudflare/credential?name=CF_TOKEN", apAdminToken, "")
	if wManualIng.Code != http.StatusOK {
		t.Fatalf("manual status with ingress: %d %s", wManualIng.Code, wManualIng.Body.String())
	}
	var rawWithIngress map[string]any
	if err := json.Unmarshal(wManualIng.Body.Bytes(), &rawWithIngress); err != nil {
		t.Fatal(err)
	}
	if rawWithIngress["applied_account_id"] != e.accountID {
		t.Fatalf("manual status with ingress applied_account_id = %v, want %q", rawWithIngress["applied_account_id"], e.accountID)
	}
	if err := e.f.s.ClearIngress(context.Background(), opIng.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.f.s.Finish(context.Background(), opIng.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	// Missing secret name reports missing mode.
	wMissing := e.f.call("GET", "/cloudflare/credential?name=NO_SUCH_SECRET", apAdminToken, "")
	if wMissing.Code != http.StatusOK {
		t.Fatalf("missing status: %d %s", wMissing.Code, wMissing.Body.String())
	}
	var stMissing api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wMissing.Body.Bytes(), &stMissing); err != nil {
		t.Fatalf("decode missing status: %v", err)
	}
	if stMissing.Mode != "missing" || stMissing.SecretName != "NO_SUCH_SECRET" {
		t.Fatalf("missing status = %+v", stMissing)
	}

	// Install managed token and verify status reports managed mode with fresh checks and zero secret values.
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	issued, meta := e.issueChild("kedgr-demo-lab-1", e.policy, &exp)
	wInst := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", issued.Value, 0, "att-status-1", meta, false))
	if wInst.Code != http.StatusOK {
		t.Fatalf("install: %d %s", wInst.Code, wInst.Body.String())
	}

	wManaged := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wManaged.Code != http.StatusOK {
		t.Fatalf("managed status: %d %s", wManaged.Code, wManaged.Body.String())
	}
	if strings.Contains(wManaged.Body.String(), issued.Value) || strings.Contains(wManaged.Body.String(), manualSecret) {
		t.Fatalf("managed status leaked secret value")
	}
	var stManaged api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wManaged.Body.Bytes(), &stManaged); err != nil {
		t.Fatalf("decode managed status: %v", err)
	}
	if stManaged.Mode != "managed" || stManaged.SecretName != "CF_TOKEN" || stManaged.Revision != 1 || stManaged.AttemptID != "att-status-1" || stManaged.Current == nil || stManaged.Current.ID != issued.Token.ID {
		t.Fatalf("managed status = %+v", stManaged)
	}
	if len(stManaged.Checks) < 3 {
		t.Fatalf("expected verify + tunnel + zone checks, got %+v", stManaged.Checks)
	}
	for _, ch := range stManaged.Checks {
		if ch.State != "ok" {
			t.Fatalf("check %+v not ok", ch)
		}
	}
}

func TestCloudflareSecretRequestBoundary(t *testing.T) {
	e := newCFTestEnv(t, false)
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	issued, meta := e.issueChild("kedgr-boundary-1", e.policy, &exp)
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}

	oversized := strings.Repeat("a", 300)
	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"null cloudflare object", "POST", "/secrets", `{"name":"CF_TOKEN","value":"v","cloudflare":null}`},
		{"duplicate action key", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","action":"install","expected_revision":0,"attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"unknown field created_by_kedgr", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","created_by_kedgr":true,"candidate":` + string(metaJSON) + `}}`},
		{"unknown field previous", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","previous":` + string(metaJSON) + `,"candidate":` + string(metaJSON) + `}}`},
		{"null expected_revision", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":null,"attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"omitted expected_revision", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"null candidate", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","candidate":null}}`},
		{"mixed registry and managed", "POST", "/secrets", `{"name":"CF_TOKEN","registry":"ghcr.io","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"empty registry key with managed", "POST", "/secrets", `{"name":"CF_TOKEN","registry":"","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"reserved connector secret name", "POST", "/secrets", `{"name":"TUNNEL_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"unknown action", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"rotate","expected_revision":0,"attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"detach on POST", "POST", "/secrets", `{"name":"CF_TOKEN","cloudflare":{"action":"detach","expected_revision":1,"attempt_id":"a1"}}`},
		{"install on DELETE", "DELETE", "/secrets/CF_TOKEN", `{"value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","candidate":` + string(metaJSON) + `}}`},
		{"finish_retirement on DELETE", "DELETE", "/secrets/CF_TOKEN", `{"cloudflare":{"action":"finish_retirement","expected_revision":1,"retire_id":"tok-1"}}`},
		{"value on finish_retirement", "POST", "/secrets", `{"name":"CF_TOKEN","value":"nope","cloudflare":{"action":"finish_retirement","expected_revision":1,"retire_id":"tok-1"}}`},
		{"value on detach", "DELETE", "/secrets/CF_TOKEN", `{"value":"nope","cloudflare":{"action":"detach","expected_revision":1,"attempt_id":"a1"}}`},
		{"name in DELETE body", "DELETE", "/secrets/CF_TOKEN", `{"name":"CF_TOKEN","cloudflare":{"action":"detach","expected_revision":1,"attempt_id":"a1"}}`},
		{"mark_retired on install", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","mark_retired":true,"candidate":` + string(metaJSON) + `}}`},
		{"retire_id on install", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","retire_id":"tok-1","candidate":` + string(metaJSON) + `}}`},
		{"attempt_id on finish_retirement", "POST", "/secrets", `{"name":"CF_TOKEN","cloudflare":{"action":"finish_retirement","expected_revision":1,"attempt_id":"a1","retire_id":"tok-1"}}`},
		{"revision 0 on finish_retirement", "POST", "/secrets", `{"name":"CF_TOKEN","cloudflare":{"action":"finish_retirement","expected_revision":0,"retire_id":"tok-1"}}`},
		{"revision 0 on detach", "DELETE", "/secrets/CF_TOKEN", `{"cloudflare":{"action":"detach","expected_revision":0,"attempt_id":"a1"}}`},
		{"malformed retire_id", "POST", "/secrets", `{"name":"CF_TOKEN","cloudflare":{"action":"finish_retirement","expected_revision":1,"retire_id":"bad/id.."}}`},
		{"oversized attempt_id", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"` + oversized + `","candidate":` + string(metaJSON) + `}}`},
		{"malformed candidate ID", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","candidate":{"id":"bad/id","name":"n","account_id":"` + e.accountID + `","client_id":"c1","policy":{"account_id":"` + e.accountID + `","policies":[{"resource":"com.cloudflare.api.account.` + e.accountID + `","group_ids":["` + cftest.TunnelWriteGroupID + `"]}]},"created_at":"2026-12-18T12:00:00Z"}}}`},
		{"wildcard policy resource", "POST", "/secrets", `{"name":"CF_TOKEN","value":"` + issued.Value + `","cloudflare":{"action":"install","expected_revision":0,"attempt_id":"a1","candidate":{"id":"tok-1","name":"n","account_id":"` + e.accountID + `","client_id":"c1","policy":{"account_id":"` + e.accountID + `","policies":[{"resource":"com.cloudflare.api.account.*","group_ids":["` + cftest.TunnelWriteGroupID + `"]}]},"created_at":"2026-12-18T12:00:00Z"}}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := e.f.call(tc.method, tc.path, apAdminToken, tc.body)
			if w.Code != http.StatusBadRequest {
				t.Errorf("%s %s: got %d %s, want 400", tc.method, tc.path, w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), issued.Value) {
				t.Errorf("error response leaked candidate secret value")
			}
		})
	}

	// Verify zero writes happened.
	cred, err := e.f.s.CloudflareCredential(context.Background())
	if err != nil || cred.Revision != 0 || cred.Current != nil {
		t.Fatalf("unexpected state after boundary refusals: %+v %v", cred, err)
	}
}

func TestCloudflareProtectedSecretApprovalReplay(t *testing.T) {
	e := newCFTestEnv(t, true)
	const oldManual = "old-manual-token-before-approval"
	if err := e.f.s.PutSecret(context.Background(), state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(oldManual)); err != nil {
		t.Fatal(err)
	}

	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	issued, meta := e.issueChild("kedgr-protected-1", e.policy, &exp)
	body := e.installBody("CF_TOKEN", issued.Value, 0, "att-prot-1", meta, false)

	// Agent token on protected environment gets one 202 held approval and leaves state unchanged.
	held := e.f.hold("POST", "/secrets", apAgentAdmin, body)
	if strings.Contains(string(held.Plan), issued.Value) || strings.Contains(string(held.Plan), oldManual) {
		t.Fatalf("held plan leaked secret value: %s", held.Plan)
	}
	var plan api.SecretPlan
	if err := strictjson.Unmarshal(held.Plan, &plan); err != nil {
		t.Fatalf("decode held plan: %v (%s)", err, held.Plan)
	}
	if plan.Action != "secret set" || plan.Name != "CF_TOKEN" || !plan.Exists || plan.Cloudflare == nil {
		t.Fatalf("unexpected held plan: %+v", plan)
	}
	if plan.Cloudflare.Action != "install" || plan.Cloudflare.ExpectedRevision != 0 || plan.Cloudflare.Candidate == nil || plan.Cloudflare.Candidate.ID != issued.Token.ID {
		t.Fatalf("unexpected cloudflare plan: %+v", plan.Cloudflare)
	}

	// Active credential is still the old manual value and zero provider DELETEs happened.
	_, curVal, err := e.f.s.Secret(context.Background(), "CF_TOKEN")
	if err != nil || string(curVal) != oldManual {
		t.Fatalf("secret changed while held: %q %v", string(curVal), err)
	}
	for _, call := range e.fake.Calls() {
		if call.Method == http.MethodDelete {
			t.Fatalf("unexpected provider DELETE while held: %+v", call)
		}
	}

	// Approving executes the ENTIRE installation and readback in one approval (no second hold).
	wApprove := e.f.call("POST", "/approvals/"+held.ID+"/approve", apAdminToken, "")
	if wApprove.Code != http.StatusOK {
		t.Fatalf("approve failed: %d %s", wApprove.Code, wApprove.Body.String())
	}
	if strings.Contains(wApprove.Body.String(), issued.Value) {
		t.Fatalf("approve response leaked secret value")
	}
	var result api.SecretSetResult
	if err := strictjson.Unmarshal(wApprove.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode approve result: %v (%s)", err, wApprove.Body.String())
	}
	if !result.OK || result.Cloudflare == nil || result.Cloudflare.Revision != 1 || result.Cloudflare.AttemptID != "att-prot-1" || result.Cloudflare.TokenID != issued.Token.ID {
		t.Fatalf("unexpected receipt: %+v", result)
	}
	if len(result.Cloudflare.Checks) < 3 {
		t.Fatalf("expected verify + tunnel + zone readback checks in receipt, got %+v", result.Cloudflare.Checks)
	}

	// Verify no second pending approval was created.
	pending, err := e.f.s.Approvals(context.Background(), "pending", time.Now().UTC())
	if err != nil || len(pending) != 0 {
		t.Fatalf("expected zero pending approvals after single approve, got %d %v", len(pending), err)
	}

	// Verify stored value via trusted reader and metadata via CloudflareCredential.
	_, storedVal, err := e.f.s.CloudflareSecret(context.Background(), "CF_TOKEN")
	if err != nil || string(storedVal) != issued.Value {
		t.Fatalf("stored value mismatch: err=%v", err)
	}
	cred, err := e.f.s.CloudflareCredential(context.Background())
	if err != nil || cred.Revision != 1 || cred.Current == nil || cred.Current.ID != issued.Token.ID || !cred.Current.CreatedByKedgr {
		t.Fatalf("stored metadata = %+v %v", cred, err)
	}

	// Verify pre-install AND post-commit readback both ran against Cloudflare (at least 2 verify calls for the child).
	verifyCalls := 0
	for _, call := range e.fake.Calls() {
		if call.Operation == "tokens_verify" && call.AccountID == e.accountID && call.TokenID == issued.Token.ID {
			verifyCalls++
		}
		if call.Method == http.MethodDelete {
			t.Fatalf("unexpected provider DELETE during install: %+v", call)
		}
	}
	if verifyCalls < 2 {
		t.Fatalf("expected pre-install and post-commit tokens_verify calls (>=2), got %d", verifyCalls)
	}
}

func TestCloudflareApprovalPreservesDecisionFields(t *testing.T) {
	e := newCFTestEnv(t, true)
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	// First install a managed token (rev 1) directly as admin so we can test rotation & retirement approval plans.
	first, firstMeta := e.issueChild("kedgr-dec-1", e.policy, &exp)
	if w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", first.Value, 0, "att-dec-1", firstMeta, false)); w.Code != http.StatusOK {
		t.Fatalf("seed install: %d %s", w.Code, w.Body.String())
	}

	// Build a second candidate with an additional zone so PolicyDiff shows the change.
	groups, err := e.oauthClient.PermissionGroups(context.Background(), e.accountID)
	if err != nil {
		t.Fatal(err)
	}
	twoZonePolicy, err := cloudflare.ResolvePolicy(e.accountID, cloudflare.Requirements{
		DNS:     true,
		ZoneIDs: []string{e.zoneID, e.zone2ID},
	}, groups)
	if err != nil {
		t.Fatal(err)
	}
	second, secondMeta := e.issueChild("kedgr-dec-2", twoZonePolicy, &exp)

	// Hold a rotation installation via agent token and list pending approvals through deploy.Controller.Redactor.
	held := e.f.hold("POST", "/secrets", apAgentAdmin, e.installBody("CF_TOKEN", second.Value, 1, "att-dec-2", secondMeta, false))
	wList := e.f.call("GET", "/approvals?status=pending", apAdminToken, "")
	if wList.Code != http.StatusOK {
		t.Fatalf("list pending approvals after managed install: %d %s", wList.Code, wList.Body.String())
	}
	if strings.Contains(wList.Body.String(), first.Value) || strings.Contains(wList.Body.String(), second.Value) {
		t.Fatalf("approval listing leaked managed Cloudflare secret")
	}
	var listed []api.ApprovalInfo
	if err := json.Unmarshal(wList.Body.Bytes(), &listed); err != nil || len(listed) != 1 || listed[0].ID != held.ID || len(listed[0].Plan) == 0 {
		t.Fatalf("unexpected pending approval listing: %s (%v)", wList.Body.String(), err)
	}
	var heldPlan api.SecretPlan
	if err := strictjson.Unmarshal(held.Plan, &heldPlan); err != nil {
		t.Fatalf("decode held plan: %v", err)
	}
	if heldPlan.Cloudflare == nil || heldPlan.Cloudflare.PolicyDiff == nil || !heldPlan.Cloudflare.PolicyDiff.Changed {
		t.Fatalf("held plan missing PolicyDiff: %s", held.Plan)
	}
	if !slices.Contains(heldPlan.Cloudflare.PolicyDiff.AddedZones, e.zone2ID) {
		t.Fatalf("PolicyDiff.AddedZones = %v, want %s", heldPlan.Cloudflare.PolicyDiff.AddedZones, e.zone2ID)
	}
	if heldPlan.Cloudflare.Candidate == nil || !heldPlan.Cloudflare.Candidate.Policy.Equal(twoZonePolicy) {
		t.Fatalf("held plan did not preserve candidate policy: %+v", heldPlan.Cloudflare.Candidate)
	}
	if heldPlan.Cloudflare.Current == nil || heldPlan.Cloudflare.Current.ID != first.Token.ID {
		t.Fatalf("held plan missing previous proven current identity: %+v", heldPlan.Cloudflare.Current)
	}
	if heldPlan.Cloudflare.AccountID != e.accountID || heldPlan.Cloudflare.ExpectedRevision != 1 {
		t.Fatalf("held plan missing account/revision: %+v", heldPlan.Cloudflare)
	}

	// Verify re-planning with a different policy produces a different canonical plan (policy decision is not redacted away).
	sameZoneSecond, sameZoneMeta := e.issueChild("kedgr-dec-2-same", e.policy, &exp)
	dryDiffPolicy := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", sameZoneSecond.Value, 1, "att-dec-2", sameZoneMeta, true))
	if dryDiffPolicy.Code != http.StatusOK {
		t.Fatalf("dry run different policy: %d %s", dryDiffPolicy.Code, dryDiffPolicy.Body.String())
	}
	var diffPolicyPlan api.SecretPlan
	if err := strictjson.Unmarshal(dryDiffPolicy.Body.Bytes(), &diffPolicyPlan); err != nil {
		t.Fatal(err)
	}
	if diffPolicyPlan.Cloudflare == nil || diffPolicyPlan.Cloudflare.PolicyDiff == nil || diffPolicyPlan.Cloudflare.PolicyDiff.Changed {
		t.Fatalf("same-policy dry run should report PolicyDiff.Changed=false, got %+v", diffPolicyPlan.Cloudflare)
	}
	if string(held.Plan) == strings.TrimSpace(dryDiffPolicy.Body.String()) {
		t.Fatalf("different policies produced identical plans")
	}

	// Mutating the stored approval plan's policy/account/revision in DB or advancing state invalidates approval.
	// 1. Advance revision in state -> held approval (rev 1) must fail on replay.
	wRot := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", sameZoneSecond.Value, 1, "att-dec-admin", sameZoneMeta, false))
	if wRot.Code != http.StatusOK {
		t.Fatalf("admin rotation: %d %s", wRot.Code, wRot.Body.String())
	}
	wStale := e.f.call("POST", "/approvals/"+held.ID+"/approve", apAdminToken, "")
	if wStale.Code != http.StatusConflict {
		t.Fatalf("stale revision approval: got %d %s, want 409", wStale.Code, wStale.Body.String())
	}

	// 2. Now Previous = first.Token.ID at revision 2. Verify acknowledgement mode (mark_retired) and retire_id appear in the plan and differ.
	dryNormalRetire := e.f.call("POST", "/secrets", apAdminToken, e.retireBody("CF_TOKEN", 2, first.Token.ID, false, true))
	dryAckRetire := e.f.call("POST", "/secrets", apAdminToken, e.retireBody("CF_TOKEN", 2, first.Token.ID, true, true))
	if dryNormalRetire.Code != http.StatusOK || dryAckRetire.Code != http.StatusOK {
		t.Fatalf("retire dry runs: normal=%d %s ack=%d %s", dryNormalRetire.Code, dryNormalRetire.Body.String(), dryAckRetire.Code, dryAckRetire.Body.String())
	}
	if dryNormalRetire.Body.String() == dryAckRetire.Body.String() {
		t.Fatalf("mark_retired false vs true produced identical plans: %s", dryNormalRetire.Body.String())
	}
	var ackPlan api.SecretPlan
	if err := strictjson.Unmarshal(dryAckRetire.Body.Bytes(), &ackPlan); err != nil {
		t.Fatal(err)
	}
	if ackPlan.Cloudflare == nil || ackPlan.Cloudflare.MarkRetired == nil || !*ackPlan.Cloudflare.MarkRetired || ackPlan.Cloudflare.RetireID != first.Token.ID {
		t.Fatalf("ack plan missing mark_retired/retire_id: %+v", ackPlan.Cloudflare)
	}

	// Hold finish_retirement with mark_retired=true and verify approval fails if retirement was already completed (wrong state / different ID).
	heldRetire := e.f.hold("POST", "/secrets", apAgentAdmin, e.retireBody("CF_TOKEN", 2, first.Token.ID, true, false))
	if !strings.Contains(string(heldRetire.Plan), `"mark_retired":true`) || !strings.Contains(string(heldRetire.Plan), first.Token.ID) {
		t.Fatalf("held retire plan missing decision fields: %s", heldRetire.Plan)
	}
	// Approve it cleanly: should succeed and make zero provider DELETEs.
	wRetireApprove := e.f.call("POST", "/approvals/"+heldRetire.ID+"/approve", apAdminToken, "")
	if wRetireApprove.Code != http.StatusOK {
		t.Fatalf("approve retire failed: %d %s", wRetireApprove.Code, wRetireApprove.Body.String())
	}
	for _, call := range e.fake.Calls() {
		if call.Method == http.MethodDelete {
			t.Fatalf("finish_retirement with mark_retired must not call provider DELETE: %+v", call)
		}
	}

	// 3. Direct tamper checks: altering account, policy, revision, acknowledgement mode or retire_id
	// in a held plan invalidates approval on replay and performs no write.
	third, thirdMeta := e.issueChild("kedgr-dec-3", twoZonePolicy, &exp)
	installReqBody := e.installBody("CF_TOKEN", third.Value, 3, "att-dec-3", thirdMeta, false)
	validHeld := e.f.hold("POST", "/secrets", apAgentAdmin, installReqBody)
	var basePlan api.SecretPlan
	if err := strictjson.Unmarshal(validHeld.Plan, &basePlan); err != nil {
		t.Fatal(err)
	}
	validRow, err := e.f.s.Approval(context.Background(), validHeld.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Reject the baseline hold so we stay under pending limits and test tampered copies against live state.
	if w := e.f.call("POST", "/approvals/"+validHeld.ID+"/reject", apAdminToken, `{}`); w.Code != http.StatusOK {
		t.Fatalf("reject baseline: %d %s", w.Code, w.Body.String())
	}

	tamperAndApprove := func(name string, reqBody string, mutate func(*api.SecretPlan)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			rawCopy, err := json.Marshal(basePlan)
			if err != nil {
				t.Fatal(err)
			}
			var tampered api.SecretPlan
			if err := json.Unmarshal(rawCopy, &tampered); err != nil {
				t.Fatal(err)
			}
			mutate(&tampered)
			planBytes, err := json.Marshal(tampered)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Millisecond)
			row, err := e.f.s.CreateApproval(context.Background(), state.Approval{
				ActorID: validRow.ActorID, ActorName: validRow.ActorName, Remote: validRow.Remote,
				Method: "POST", Path: "/secrets", Summary: "cloudflare credential " + name,
				Plan: planBytes, Created: now, Expires: now.Add(15 * time.Minute),
			}, []byte(reqBody))
			if err != nil {
				t.Fatal(err)
			}
			w := e.f.call("POST", "/approvals/"+row.ID+"/approve", apAdminToken, "")
			if w.Code != http.StatusConflict {
				t.Fatalf("%s: approve = %d %s, want 409", name, w.Code, w.Body.String())
			}
		})
	}

	tamperAndApprove("changed account", installReqBody, func(p *api.SecretPlan) {
		p.Cloudflare.AccountID = "acct-0000000000000000000000000099"
	})
	tamperAndApprove("changed policy", installReqBody, func(p *api.SecretPlan) {
		p.Cloudflare.Candidate.Policy = e.policy
		p.Cloudflare.Candidate.ZoneIDs = []string{e.zoneID}
		p.Cloudflare.PolicyDiff.Changed = false
		p.Cloudflare.PolicyDiff.AddedZones = nil
		p.Cloudflare.PolicyDiff.AddedPolicies = nil
		p.Cloudflare.PolicyDiff.CandidateHash = e.policy.Hash()
	})
	tamperAndApprove("changed revision", installReqBody, func(p *api.SecretPlan) {
		p.Cloudflare.ExpectedRevision = 99
	})

	// Hold a detach and verify approval replay succeeds cleanly, then test tampered retirement ID and mark_retired.
	heldDetach := e.f.hold("DELETE", "/secrets/CF_TOKEN", apAgentAdmin, e.detachBody(3, "att-detach-1", false))
	if w := e.f.call("POST", "/approvals/"+heldDetach.ID+"/approve", apAdminToken, ""); w.Code != http.StatusOK {
		t.Fatalf("approve detach failed: %d %s", w.Code, w.Body.String())
	}
	// Now at rev 4 with Previous = sameZoneSecond.Token.ID and Current = nil (mode pending).
	retireReqBody := e.retireBody("CF_TOKEN", 4, sameZoneSecond.Token.ID, true, false)
	heldRetire2 := e.f.hold("POST", "/secrets", apAgentAdmin, retireReqBody)
	if err := strictjson.Unmarshal(heldRetire2.Plan, &basePlan); err != nil {
		t.Fatal(err)
	}
	if w := e.f.call("POST", "/approvals/"+heldRetire2.ID+"/reject", apAdminToken, `{}`); w.Code != http.StatusOK {
		t.Fatalf("reject baseline retire: %d %s", w.Code, w.Body.String())
	}
	tamperAndApprove("changed acknowledgement mode", retireReqBody, func(p *api.SecretPlan) {
		f := false
		p.Cloudflare.MarkRetired = &f
	})
	tamperAndApprove("changed retirement ID", retireReqBody, func(p *api.SecretPlan) {
		p.Cloudflare.RetireID = "tok-other-000000000000000000000001"
	})
}

func TestCloudflareAgentChecksBeforeAndAfterInstall(t *testing.T) {
	e := newCFTestEnv(t, false)
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	// Seed an initial managed credential (rev 1).
	first, firstMeta := e.issueChild("kedgr-check-1", e.policy, &exp)
	if w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", first.Value, 0, "att-c1", firstMeta, false)); w.Code != http.StatusOK {
		t.Fatalf("initial install: %d %s", w.Code, w.Body.String())
	}

	// 1. Pre-install wrong identity (metadata claims another token ID than the bearer value) keeps old value and revision 1.
	second, secondMeta := e.issueChild("kedgr-check-2", e.policy, &exp)
	wrongIDMeta := *secondMeta
	wrongIDMeta.ID = "wrong-token-id-000000000000000001"
	wWrong := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", second.Value, 1, "att-wrong-id", &wrongIDMeta, false))
	if wWrong.Code == http.StatusOK {
		t.Fatalf("wrong identity succeeded unexpectedly: %s", wWrong.Body.String())
	}
	if strings.Contains(wWrong.Body.String(), second.Value) {
		t.Fatalf("error leaked candidate value")
	}
	cred, err := e.f.s.CloudflareCredential(context.Background())
	if err != nil || cred.Revision != 1 || cred.Current == nil || cred.Current.ID != first.Token.ID || cred.Previous != nil {
		t.Fatalf("state changed after wrong-identity preflight: %+v %v", cred, err)
	}
	_, storedVal, err := e.f.s.CloudflareSecret(context.Background(), "CF_TOKEN")
	if err != nil || string(storedVal) != first.Value {
		t.Fatalf("stored secret changed after wrong-identity preflight")
	}

	// 2. Pre-install denied capability (metadata claims zone2 that the token does not actually have) keeps old value.
	groups, err := e.oauthClient.PermissionGroups(context.Background(), e.accountID)
	if err != nil {
		t.Fatal(err)
	}
	twoZonePolicy, err := cloudflare.ResolvePolicy(e.accountID, cloudflare.Requirements{
		DNS:     true,
		ZoneIDs: []string{e.zoneID, e.zone2ID},
	}, groups)
	if err != nil {
		t.Fatal(err)
	}
	overclaimedMeta := *secondMeta
	overclaimedMeta.Policy = twoZonePolicy
	overclaimedMeta.ZoneIDs = []string{e.zoneID, e.zone2ID}
	wDenied := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", second.Value, 1, "att-denied", &overclaimedMeta, false))
	if wDenied.Code == http.StatusOK {
		t.Fatalf("overclaimed capability succeeded unexpectedly: %s", wDenied.Body.String())
	}
	cred, err = e.f.s.CloudflareCredential(context.Background())
	if err != nil || cred.Revision != 1 || cred.Current == nil || cred.Current.ID != first.Token.ID || cred.Previous != nil {
		t.Fatalf("state changed after denied preflight: %+v %v", cred, err)
	}

	// 3. Post-commit readback failure: pre-install verify+tunnels+zones succeed, commit writes rev 2 (Current=second, Previous=first),
	// then post-commit readback fails via a one-shot fault on the second verify_token call.
	// Use a proxy around the fake to fail ONLY the 2nd verify_token call for second.Token.ID.
	verifySeen := 0
	var baseMux http.ServeMux
	e.fake.Register(&baseMux)
	faultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify") && r.Header.Get("Authorization") == "Bearer "+second.Value {
			verifySeen++
			if verifySeen == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":503,"message":"transient readback failure"}]}`))
				return
			}
		}
		baseMux.ServeHTTP(w, r)
	}))
	t.Cleanup(faultSrv.Close)
	e.f.cfg.CloudflareAPIURL = faultSrv.URL + "/client/v4"
	e.f.ctrl.CloudflareURL = e.f.cfg.CloudflareAPIURL
	e.f.h = NewDeploymentHandler(e.f.cfg, nil, nil, e.f.ctrl)

	wPostFail := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", second.Value, 1, "att-post-fail", secondMeta, false))
	if wPostFail.Code == http.StatusOK {
		t.Fatalf("post-commit readback failure must not return 200 OK: %s", wPostFail.Body.String())
	}
	if !strings.Contains(wPostFail.Body.String(), "cloudflare_readback_failed") {
		t.Fatalf("expected fixed partial-outcome error code, got %d %s", wPostFail.Code, wPostFail.Body.String())
	}
	if strings.Contains(wPostFail.Body.String(), second.Value) || strings.Contains(wPostFail.Body.String(), first.Value) {
		t.Fatalf("partial-outcome error leaked secret value")
	}

	// Both Current (second) and Previous (first) are retained in state!
	cred, err = e.f.s.CloudflareCredential(context.Background())
	if err != nil || cred.Revision != 2 || cred.AttemptID != "att-post-fail" || cred.Current == nil || cred.Current.ID != second.Token.ID || cred.Previous == nil || cred.Previous.ID != first.Token.ID {
		t.Fatalf("post-commit state must keep both Current and Previous: %+v %v", cred, err)
	}

	// Subsequent GET cloudflare/credential verifies the replacement cleanly and reports action_required=retire_previous without advancing revision.
	wStatus := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wStatus.Code != http.StatusOK {
		t.Fatalf("status after partial outcome: %d %s", wStatus.Code, wStatus.Body.String())
	}
	var st api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wStatus.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Revision != 2 || st.AttemptID != "att-post-fail" || st.Current == nil || st.Current.ID != second.Token.ID || st.Previous == nil || st.Previous.ID != first.Token.ID || st.ActionRequired != "retire_previous" {
		t.Fatalf("unexpected recovery status: %+v", st)
	}
	for _, ch := range st.Checks {
		if ch.State != "ok" {
			t.Fatalf("expected fresh recovery check ok, got %+v", ch)
		}
	}
}

func TestCloudflareApprovalRejectsDeletedCandidate(t *testing.T) {
	e := newCFTestEnv(t, true)
	const existingVal = "existing-manual-token-keep-intact"
	if err := e.f.s.PutSecret(context.Background(), state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(existingVal)); err != nil {
		t.Fatal(err)
	}

	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	issued, meta := e.issueChild("kedgr-deleted-cand", e.policy, &exp)

	// Hold the installation while the candidate is alive.
	held := e.f.hold("POST", "/secrets", apAgentAdmin, e.installBody("CF_TOKEN", issued.Value, 0, "att-del-1", meta, false))

	// Delete the candidate at Cloudflare BEFORE approval.
	if err := e.oauthClient.DeleteAccountToken(context.Background(), e.accountID, issued.Token.ID); err != nil {
		t.Fatalf("delete candidate at fake: %v", err)
	}

	// Approving must run pre-install verification on replay, reject the deleted candidate, and perform NO state write.
	wApprove := e.f.call("POST", "/approvals/"+held.ID+"/approve", apAdminToken, "")
	if wApprove.Code == http.StatusOK {
		t.Fatalf("approve of deleted candidate succeeded unexpectedly: %s", wApprove.Body.String())
	}
	if strings.Contains(wApprove.Body.String(), issued.Value) {
		t.Fatalf("approve error leaked deleted candidate secret")
	}

	// State must be untouched: revision 0, no managed metadata, original secret intact.
	cred, err := e.f.s.CloudflareCredential(context.Background())
	if err != nil || cred.Revision != 0 || cred.Current != nil || cred.Previous != nil {
		t.Fatalf("deleted candidate mutated cloudflare_credentials: %+v %v", cred, err)
	}
	_, curVal, err := e.f.s.Secret(context.Background(), "CF_TOKEN")
	if err != nil || string(curVal) != existingVal {
		t.Fatalf("deleted candidate overwrote existing secret: %q %v", string(curVal), err)
	}
}

// TestCloudflareFailurePreservesStickyState verifies (#654) that failed managed
// operations preserve every sticky field in cloudflare_credentials, secrets,
// ingress and kept-tunnel state.
func TestCloudflareFailurePreservesStickyState(t *testing.T) {
	e := newCFTestEnv(t, false)
	ctx := context.Background()
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	first, firstMeta := e.issueChild("kedgr-sticky-1", e.policy, &exp)
	if w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", first.Value, 0, "att-sticky-1", firstMeta, false)); w.Code != http.StatusOK {
		t.Fatalf("seed install 1: %d %s", w.Code, w.Body.String())
	}
	second, secondMeta := e.issueChild("kedgr-sticky-2", e.policy, &exp)
	if w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", second.Value, 1, "att-sticky-2", secondMeta, false)); w.Code != http.StatusOK {
		t.Fatalf("seed install 2: %d %s", w.Code, w.Body.String())
	}
	// Seed sticky ingress + kept tunnel + route records.
	op, _, err := e.f.s.Admit(ctx, state.Admission{RequestID: "seed-ingress", ActorID: "human", Kind: "ingress", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.f.s.SetIngress(ctx, op.ID, state.IngressState{
		AccountID:      e.accountID,
		APITokenSecret: "CF_TOKEN",
		TunnelID:       "tun-sticky-1",
		TunnelName:     "kedgr-demo-lab",
		DNS:            true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.f.s.SetIngressRoute(ctx, op.ID, state.IngressRoute{
		Hostname:    "app.example.com",
		App:         "api",
		Role:        "web",
		Service:     "http://api:8080",
		ZoneID:      e.zoneID,
		DNSRecordID: "dns-rec-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	// Attempt failed operations:
	// 1. Install while Previous is pending retirement -> 409
	third, thirdMeta := e.issueChild("kedgr-sticky-3", e.policy, &exp)
	if w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", third.Value, 2, "att-sticky-3", thirdMeta, false)); w.Code != http.StatusConflict {
		t.Fatalf("install with pending retirement: %d %s, want 409", w.Code, w.Body.String())
	}
	// 2. Finish retirement with wrong ID -> 409
	if w := e.f.call("POST", "/secrets", apAdminToken, e.retireBody("CF_TOKEN", 2, "wrong-retire-id", false, false)); w.Code != http.StatusConflict {
		t.Fatalf("retire wrong ID: %d %s, want 409", w.Code, w.Body.String())
	}
	// 3. Detach while ingress + routes + pending retirement exist -> 409
	if w := e.f.call("DELETE", "/secrets/CF_TOKEN", apAdminToken, e.detachBody(2, "att-detach-fail", false)); w.Code != http.StatusConflict {
		t.Fatalf("detach with live deps: %d %s, want 409", w.Code, w.Body.String())
	}
	// 4. Ordinary secret overwrite, delete and import -> 409
	if w := e.f.call("POST", "/secrets", apAdminToken, `{"name":"CF_TOKEN","value":"overwrite"}`); w.Code != http.StatusConflict {
		t.Fatalf("ordinary secret set on managed name: %d %s, want 409", w.Code, w.Body.String())
	}
	if w := e.f.call("DELETE", "/secrets/CF_TOKEN", apAdminToken, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("ordinary secret delete on managed name: %d %s, want 409", w.Code, w.Body.String())
	}
	if w := e.f.call("POST", "/secrets/import", apAdminToken, `{"secrets":[{"name":"CF_TOKEN","value":"overwrite"}]}`); w.Code != http.StatusConflict {
		t.Fatalf("ordinary secret import on managed name: %d %s, want 409", w.Code, w.Body.String())
	}

	// Assert EVERY sticky field is intact after all failed operations.
	cred, err := e.f.s.CloudflareCredential(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cred.SecretName != "CF_TOKEN" || cred.Revision != 2 || cred.AttemptID != "att-sticky-2" {
		t.Fatalf("sticky credential header changed: %+v", cred)
	}
	if cred.Current == nil || cred.Current.ID != second.Token.ID || !cred.Current.CreatedByKedgr || cred.Current.PolicyHash != second.Token.Policy.Hash() {
		t.Fatalf("sticky Current changed: %+v", cred.Current)
	}
	if cred.Previous == nil || cred.Previous.ID != first.Token.ID || !cred.Previous.CreatedByKedgr || cred.Previous.PolicyHash != first.Token.Policy.Hash() {
		t.Fatalf("sticky Previous changed: %+v", cred.Previous)
	}
	_, val, err := e.f.s.CloudflareSecret(ctx, "CF_TOKEN")
	if err != nil || string(val) != second.Value {
		t.Fatalf("sticky secret value changed: err=%v", err)
	}
	ing, err := e.f.s.Ingress(ctx)
	if err != nil || ing.TunnelID != "tun-sticky-1" || ing.AccountID != e.accountID || ing.APITokenSecret != "CF_TOKEN" {
		t.Fatalf("sticky ingress changed: %+v %v", ing, err)
	}
	routes, err := e.f.s.IngressRoutes(ctx, "")
	if err != nil || len(routes) != 1 || routes[0].ZoneID != e.zoneID || routes[0].DNSRecordID != "dns-rec-1" {
		t.Fatalf("sticky routes changed: %+v %v", routes, err)
	}
}

func TestCloudflareStatusWithholdsRetirementWhenReplacementUnverified(t *testing.T) {
	e := newCFTestEnv(t, false)
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	first, firstMeta := e.issueChild("kedgr-f3-1", e.policy, &exp)
	if w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", first.Value, 0, "att-f3-1", firstMeta, false)); w.Code != http.StatusOK {
		t.Fatalf("initial install: %d %s", w.Code, w.Body.String())
	}

	second, secondMeta := e.issueChild("kedgr-f3-2", e.policy, &exp)

	var mode string // "", "fail-2nd-verify", "unavailable", "refused"
	verifySeen := 0
	var baseMux http.ServeMux
	e.fake.Register(&baseMux)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify") && r.Header.Get("Authorization") == "Bearer "+second.Value {
			switch mode {
			case "fail-2nd-verify":
				verifySeen++
				if verifySeen == 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":503,"message":"readback unavailable"}]}`))
					return
				}
			case "unavailable":
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":503,"message":"provider unavailable"}]}`))
				return
			case "refused":
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"invalid token"}]}`))
				return
			}
		}
		baseMux.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	e.f.cfg.CloudflareAPIURL = proxy.URL + "/client/v4"
	e.f.ctrl.CloudflareURL = e.f.cfg.CloudflareAPIURL
	e.f.h = NewDeploymentHandler(e.f.cfg, nil, nil, e.f.ctrl)

	// Commit replacement whose post-commit readback fails, leaving Current=second and Previous=first.
	mode = "fail-2nd-verify"
	wInst := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", second.Value, 1, "att-f3-2", secondMeta, false))
	if wInst.Code != http.StatusBadGateway {
		t.Fatalf("install with readback failure: got %d %s, want 502", wInst.Code, wInst.Body.String())
	}

	// 1. Replacement fails fresh verification (401 refused) while Previous is pending:
	// must NOT instruct retire_previous or reinstall (install is refused while Previous != nil).
	mode = "refused"
	wRefused := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wRefused.Code != http.StatusOK {
		t.Fatalf("status when refused: %d %s", wRefused.Code, wRefused.Body.String())
	}
	var stRefused api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wRefused.Body.Bytes(), &stRefused); err != nil {
		t.Fatal(err)
	}
	if stRefused.ActionRequired != "verify_replacement" {
		t.Fatalf("action_required when replacement refused with pending previous = %q, want verify_replacement", stRefused.ActionRequired)
	}
	// Confirm the agent indeed refuses install while Previous is pending, and accepts GET status for verify_replacement.
	third, thirdMeta := e.issueChild("kedgr-f5-3", e.policy, &exp)
	if wBlocked := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", third.Value, 2, "att-f5-blocked", thirdMeta, true)); wBlocked.Code != http.StatusConflict {
		t.Fatalf("install dry run while Previous pending = %d %s, want 409", wBlocked.Code, wBlocked.Body.String())
	}

	// 2. Provider unavailable (503) while Previous is pending: must return verify_replacement (never retire_previous).
	mode = "unavailable"
	wUnavail := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wUnavail.Code != http.StatusOK {
		t.Fatalf("status when unavailable: %d %s", wUnavail.Code, wUnavail.Body.String())
	}
	var stUnavail api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wUnavail.Body.Bytes(), &stUnavail); err != nil {
		t.Fatal(err)
	}
	if stUnavail.ActionRequired != "verify_replacement" {
		t.Fatalf("action_required when provider unavailable = %q, want verify_replacement (never retire_previous)", stUnavail.ActionRequired)
	}

	// 3. Once every fresh check succeeds, status recommends retire_previous, and finish_retirement is accepted.
	mode = ""
	wOK := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wOK.Code != http.StatusOK {
		t.Fatalf("status when healthy: %d %s", wOK.Code, wOK.Body.String())
	}
	var stOK api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wOK.Body.Bytes(), &stOK); err != nil {
		t.Fatal(err)
	}
	if stOK.ActionRequired != "retire_previous" {
		t.Fatalf("action_required when all checks ok = %q, want retire_previous", stOK.ActionRequired)
	}
	if wRetire := e.f.call("POST", "/secrets", apAdminToken, e.retireBody("CF_TOKEN", 2, first.Token.ID, true, false)); wRetire.Code != http.StatusOK {
		t.Fatalf("finish_retirement when status recommends retire_previous: %d %s", wRetire.Code, wRetire.Body.String())
	}

	// 4. Now Previous is cleared (rev 3). If the active credential fails fresh verification (401),
	// status recommends reinstall, and install is accepted in that state.
	mode = "refused"
	wReinstall := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wReinstall.Code != http.StatusOK {
		t.Fatalf("status when active credential refused without pending previous: %d %s", wReinstall.Code, wReinstall.Body.String())
	}
	var stReinstall api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wReinstall.Body.Bytes(), &stReinstall); err != nil {
		t.Fatal(err)
	}
	if stReinstall.ActionRequired != "reinstall" {
		t.Fatalf("action_required when refused without pending previous = %q, want reinstall", stReinstall.ActionRequired)
	}
	if wInst3 := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", third.Value, 3, "att-f5-reinstall", thirdMeta, false)); wInst3.Code != http.StatusOK {
		t.Fatalf("install when status recommends reinstall: %d %s", wInst3.Code, wInst3.Body.String())
	}
}

func TestCloudflareCredentialStatusKeptTunnel(t *testing.T) {
	e := newCFTestEnv(t, false)
	ctx := context.Background()

	// Absent kept tunnel: kept_tunnel is omitted from status JSON.
	wAbsent := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wAbsent.Code != http.StatusOK {
		t.Fatalf("GET cloudflare/credential without kept tunnel: %d %s", wAbsent.Code, wAbsent.Body.String())
	}
	if strings.Contains(wAbsent.Body.String(), `"kept_tunnel"`) {
		t.Fatalf("expected kept_tunnel to be omitted when absent, got %s", wAbsent.Body.String())
	}
	var stAbsent api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wAbsent.Body.Bytes(), &stAbsent); err != nil {
		t.Fatal(err)
	}
	if stAbsent.KeptTunnel != nil {
		t.Fatalf("KeptTunnel = %+v, want nil", stAbsent.KeptTunnel)
	}

	// Present kept tunnel: exposed on status while Dependencies remains empty (does not block detach).
	op, _, err := e.f.s.Admit(ctx, state.Admission{
		RequestID:     "req-kept-tunnel-status",
		ActorID:       "human",
		ActorName:     "human",
		Kind:          "destroy",
		PublicRequest: []byte(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.f.s.SetKeptTunnel(ctx, op.ID, state.IngressState{
		AccountID:      e.accountID,
		APITokenSecret: "CF_TOKEN",
		TunnelID:       "tun-kept-1234",
		TunnelName:     "demo-lab-kept",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	wPresent := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wPresent.Code != http.StatusOK {
		t.Fatalf("GET cloudflare/credential with kept tunnel: %d %s", wPresent.Code, wPresent.Body.String())
	}
	var stPresent api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wPresent.Body.Bytes(), &stPresent); err != nil {
		t.Fatal(err)
	}
	if stPresent.KeptTunnel == nil || stPresent.KeptTunnel.ID != "tun-kept-1234" || stPresent.KeptTunnel.Name != "demo-lab-kept" {
		t.Fatalf("KeptTunnel = %+v, want tun-kept-1234 / demo-lab-kept", stPresent.KeptTunnel)
	}
	if len(stPresent.Dependencies) != 0 {
		t.Fatalf("Dependencies = %v, want empty when only kept_tunnel is present", stPresent.Dependencies)
	}
}

func TestCloudflareCredentialReportsAccessDependency(t *testing.T) {
	e := newCFTestEnv(t, false)
	ctx := context.Background()

	op, _, err := e.f.s.Admit(ctx, state.Admission{
		RequestID:     "access-dep-test",
		ActorID:       "admin",
		ActorName:     "human",
		Kind:          "ingress",
		PublicRequest: []byte(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Public (empty-policy) intent alone does not count as an Access dependency.
	if err := e.f.s.SetAccessIntents(ctx, op.ID, []state.AccessIntent{
		{Hostname: "public.example.com", App: "web", Role: "main", Policy: ""},
	}); err != nil {
		t.Fatal(err)
	}
	wPublic := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wPublic.Code != http.StatusOK {
		t.Fatalf("GET cloudflare/credential: %d %s", wPublic.Code, wPublic.Body.String())
	}
	var stPublic api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wPublic.Body.Bytes(), &stPublic); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(stPublic.Dependencies, "access") {
		t.Fatalf("empty public Access intent must not report access dependency: %v", stPublic.Dependencies)
	}

	// Protected Access intent reports "access" dependency.
	if err := e.f.s.SetAccessIntents(ctx, op.ID, []state.AccessIntent{
		{Hostname: "priv.example.com", App: "web", Role: "main", Policy: "team"},
	}); err != nil {
		t.Fatal(err)
	}
	wProtected := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
	if wProtected.Code != http.StatusOK {
		t.Fatalf("GET cloudflare/credential: %d %s", wProtected.Code, wProtected.Body.String())
	}
	var stProtected api.CloudflareCredentialStatus
	if err := strictjson.Unmarshal(wProtected.Body.Bytes(), &stProtected); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(stProtected.Dependencies, "access") {
		t.Fatalf("protected Access intent must report access dependency, got %v", stProtected.Dependencies)
	}
}

func TestCloudflareInstallRefusesAccessState(t *testing.T) {
	const wantMsg = "this environment uses Cloudflare Access, which managed credentials do not cover yet"
	const manualVal = "manual-access-capable-token-secret"

	cases := []struct {
		name string
		seed func(t *testing.T, ctx context.Context, s *state.Store, opID, acct string)
	}{
		{
			name: "protected intent only",
			seed: func(t *testing.T, ctx context.Context, s *state.Store, opID, _ string) {
				if err := s.SetAccessIntents(ctx, opID, []state.AccessIntent{
					{Hostname: "priv.example.com", App: "web", Role: "main", Policy: "team"},
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "application only",
			seed: func(t *testing.T, ctx context.Context, s *state.Store, opID, acct string) {
				if err := s.SetAccessApplication(ctx, opID, state.AccessApplication{
					Hostname: "priv.example.com", App: "web", Role: "main",
					AccountID: acct, AppID: "app-1", Policy: "team", PolicyID: "pol-1",
					Audience: "aud-1", TeamName: "acme", Session: "24h", Created: true,
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "policy only",
			seed: func(t *testing.T, ctx context.Context, s *state.Store, opID, acct string) {
				if err := s.SetAccessPolicy(ctx, opID, state.AccessPolicy{
					AccountID: acct, Name: "team", PolicyID: "pol-1", Created: true,
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newCFTestEnv(t, false)
			ctx := context.Background()

			// Store an existing manual Access-capable credential.
			if err := e.f.s.PutSecret(ctx, state.Actor{ID: "admin", Name: "human"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(manualVal)); err != nil {
				t.Fatal(err)
			}
			op, _, err := e.f.s.Admit(ctx, state.Admission{
				RequestID: "seed-access-" + tc.name, ActorID: "admin", ActorName: "human",
				Kind: "ingress", PublicRequest: []byte(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			tc.seed(t, ctx, e.f.s, op.ID, e.accountID)
			if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}

			exp := time.Now().UTC().Add(time.Hour)
			cand, candMeta := e.issueChild("kedgr-access-blocked", e.policy, &exp)
			beforeCalls := len(e.fake.Calls())

			for _, dryRun := range []bool{true, false} {
				w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", cand.Value, 0, "att-access-blocked", candMeta, dryRun))
				if w.Code != http.StatusConflict {
					t.Fatalf("dryRun=%v: got HTTP %d %s, want 409", dryRun, w.Code, w.Body.String())
				}
				if !strings.Contains(w.Body.String(), wantMsg) {
					t.Fatalf("dryRun=%v: body %q missing %q", dryRun, w.Body.String(), wantMsg)
				}
			}

			// Zero Cloudflare provider verification calls occurred.
			if got := len(e.fake.Calls()) - beforeCalls; got != 0 {
				t.Fatalf("expected 0 provider calls on Access refusal, got %d: %+v", got, e.fake.Calls()[beforeCalls:])
			}
			// Original manual credential and empty managed metadata remained intact.
			if _, val, err := e.f.s.Secret(ctx, "CF_TOKEN"); err != nil || string(val) != manualVal {
				t.Fatalf("manual credential changed: val=%q err=%v", string(val), err)
			}
			if cred, err := e.f.s.CloudflareCredential(ctx); err != nil || cred.Revision != 0 || cred.Current != nil {
				t.Fatalf("cloudflare_credentials mutated: %+v err=%v", cred, err)
			}
		})
	}

	t.Run("committed replay still answers after Access state is later recorded", func(t *testing.T) {
		e := newCFTestEnv(t, false)
		ctx := context.Background()
		exp := time.Now().UTC().Add(time.Hour)
		cand, candMeta := e.issueChild("kedgr-replay-ok", e.policy, &exp)

		// First install with no Access state succeeds.
		body := e.installBody("CF_TOKEN", cand.Value, 0, "att-replay-1", candMeta, false)
		w1 := e.f.call("POST", "/secrets", apAdminToken, body)
		if w1.Code != http.StatusOK {
			t.Fatalf("initial install without Access = %d %s, want 200", w1.Code, w1.Body.String())
		}

		// Record Access state afterward, then replay the exact committed attempt.
		op, _, err := e.f.s.Admit(ctx, state.Admission{
			RequestID: "post-install-access", ActorID: "admin", ActorName: "human",
			Kind: "ingress", PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.SetAccessPolicy(ctx, op.ID, state.AccessPolicy{
			AccountID: e.accountID, Name: "team", PolicyID: "pol-1", Created: true,
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}

		wReplay := e.f.call("POST", "/secrets", apAdminToken, body)
		if wReplay.Code != http.StatusOK {
			t.Fatalf("committed replay after Access recorded = %d %s, want 200", wReplay.Code, wReplay.Body.String())
		}

		// A new replacement install while Access exists is refused with zero provider calls.
		cand2, cand2Meta := e.issueChild("kedgr-replace-blocked", e.policy, &exp)
		beforeCalls := len(e.fake.Calls())
		wReplace := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", cand2.Value, 1, "att-replace-blocked", cand2Meta, false))
		if wReplace.Code != http.StatusConflict || !strings.Contains(wReplace.Body.String(), wantMsg) {
			t.Fatalf("replacement install while Access exists = %d %s, want 409 %q", wReplace.Code, wReplace.Body.String(), wantMsg)
		}
		if got := len(e.fake.Calls()) - beforeCalls; got != 0 {
			t.Fatalf("expected 0 provider calls on blocked replacement, got %d", got)
		}
	})
}

func TestCloudflareInstallRejectsSecretInMetadataFields(t *testing.T) {
	e := newCFTestEnv(t, true)
	ctx := context.Background()
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	issued, baseMeta := e.issueChild("kedgr-secret-guard", e.policy, &exp)

	cloneMeta := func() api.CloudflareTokenMetadata {
		cp := *baseMeta
		cp.ZoneIDs = slices.Clone(baseMeta.ZoneIDs)
		cp.Policy = cloudflare.CredentialPolicy{
			AccountID: baseMeta.Policy.AccountID,
			Policies:  make([]cloudflare.Policy, len(baseMeta.Policy.Policies)),
		}
		for i, p := range baseMeta.Policy.Policies {
			cp.Policy.Policies[i] = cloudflare.Policy{
				Resource: p.Resource,
				GroupIDs: slices.Clone(p.GroupIDs),
			}
		}
		return cp
	}

	const sentinel = "cf_secret_val_9a8b7c6d"
	const embedded = "pre_" + sentinel + "_post"

	cases := []struct {
		name       string
		secretName string
		build      func() (value, attemptID string, meta api.CloudflareTokenMetadata)
	}{
		{
			name:       "secret name equal to value",
			secretName: "CF_SECRET_VAL_9A8B7C6D",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				return "CF_SECRET_VAL_9A8B7C6D", "att-1", cloneMeta()
			},
		},
		{
			name:       "secret name contains value",
			secretName: "PRE_CF_SECRET_VAL_9A8B7C6D_POST",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				return "CF_SECRET_VAL_9A8B7C6D", "att-1", cloneMeta()
			},
		},
		{
			name: "attempt_id equal to value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				return sentinel, sentinel, cloneMeta()
			},
		},
		{
			name: "attempt_id contains value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				return sentinel, embedded, cloneMeta()
			},
		},
		{
			name: "value contains attempt_id",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				return "tok-" + "att-embed-target" + "-end", "att-embed-target", cloneMeta()
			},
		},
		{
			name: "candidate id equal to value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.ID = sentinel
				return sentinel, "att-1", m
			},
		},
		{
			name: "candidate id contains value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.ID = embedded
				return sentinel, "att-1", m
			},
		},
		{
			name: "value contains candidate id",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				return "tok-" + m.ID + "-end", "att-1", m
			},
		},
		{
			name: "candidate name equal to value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.Name = sentinel
				return sentinel, "att-1", m
			},
		},
		{
			name: "candidate name contains value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.Name = "kedgr " + sentinel + " prod"
				return sentinel, "att-1", m
			},
		},
		{
			name: "value contains candidate name",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				return "tok-" + m.Name + "-end", "att-1", m
			},
		},
		{
			name: "account_id equal to value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.AccountID = sentinel
				m.Policy.AccountID = sentinel
				m.Policy.Policies[0].Resource = "com.cloudflare.api.account." + sentinel
				return sentinel, "att-1", m
			},
		},
		{
			name: "account_id contains value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.AccountID = embedded
				m.Policy.AccountID = embedded
				m.Policy.Policies[0].Resource = "com.cloudflare.api.account." + embedded
				return sentinel, "att-1", m
			},
		},
		{
			name: "value contains account_id",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				return "tok-" + m.AccountID + "-end", "att-1", m
			},
		},
		{
			name: "client_id equal to value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.ClientID = sentinel
				return sentinel, "att-1", m
			},
		},
		{
			name: "client_id contains value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.ClientID = embedded
				return sentinel, "att-1", m
			},
		},
		{
			name: "value contains client_id",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				return "tok-" + m.ClientID + "-end", "att-1", m
			},
		},
		{
			name: "permission group_id equal to value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.Policy.Policies[0].GroupIDs[0] = sentinel
				return sentinel, "att-1", m
			},
		},
		{
			name: "permission group_id contains value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.Policy.Policies[0].GroupIDs[0] = embedded
				return sentinel, "att-1", m
			},
		},
		{
			name: "value contains permission group_id",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				return "tok-" + m.Policy.Policies[0].GroupIDs[0] + "-end", "att-1", m
			},
		},
		{
			name: "zone_id equal to value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.ZoneIDs = []string{sentinel}
				m.Policy.Policies[1].Resource = "com.cloudflare.api.account.zone." + sentinel
				return sentinel, "att-1", m
			},
		},
		{
			name: "zone_id contains value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.ZoneIDs = []string{embedded}
				m.Policy.Policies[1].Resource = "com.cloudflare.api.account.zone." + embedded
				return sentinel, "att-1", m
			},
		},
		{
			name: "value contains zone_id",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				return "tok-" + m.ZoneIDs[0] + "-end", "att-1", m
			},
		},
		{
			name: "other policy resource embeds value",
			build: func() (string, string, api.CloudflareTokenMetadata) {
				m := cloneMeta()
				m.Policy.Policies = append(m.Policy.Policies, cloudflare.Policy{
					Resource: "com.cloudflare.api.account.other." + embedded,
					GroupIDs: []string{cftest.TunnelWriteGroupID},
				})
				return sentinel, "att-1", m
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			val, attID, meta := tc.build()
			beforeCalls := len(e.fake.Calls())

			secretName := tc.secretName
			if secretName == "" {
				secretName = "CF_TOKEN"
			}
			for _, reqCase := range []struct {
				label  string
				token  string
				dryRun bool
			}{
				{"dry_run", apAdminToken, true},
				{"protected_agent", apAgentAdmin, false},
				{"direct_admin", apAdminToken, false},
			} {
				body := e.installBody(secretName, val, 0, attID, &meta, reqCase.dryRun)
				w := e.f.call("POST", "/secrets", reqCase.token, body)
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s: status=%d body=%s, want 400", reqCase.label, w.Code, w.Body.String())
				}
				var apiErr api.Error
				if err := strictjson.Unmarshal(w.Body.Bytes(), &apiErr); err != nil {
					t.Fatalf("%s: decode error: %v (%s)", reqCase.label, err, w.Body.String())
				}
				if apiErr.Code != "bad_request" || apiErr.Message != "invalid request" {
					t.Fatalf("%s: error=%+v, want fixed bad_request/invalid request", reqCase.label, apiErr)
				}
				if strings.Contains(w.Body.String(), val) || strings.Contains(w.Body.String(), sentinel) {
					t.Fatalf("%s: error response leaked secret", reqCase.label)
				}
			}

			if got := len(e.fake.Calls()) - beforeCalls; got != 0 {
				t.Fatalf("expected 0 provider calls, got %d", got)
			}
			approvals, err := e.f.s.Approvals(ctx, "", e.f.now)
			if err != nil || len(approvals) != 0 {
				t.Fatalf("expected 0 held approvals, got %+v err=%v", approvals, err)
			}
			cred, err := e.f.s.CloudflareCredential(ctx)
			if err != nil || cred.Revision != 0 || cred.Current != nil {
				t.Fatalf("expected unchanged credential state, got %+v err=%v", cred, err)
			}
		})
	}

	// A random token value that happens to contain a short secret name (such as CF_TOKEN) must still be accepted.
	t.Run("value containing short secret name is accepted", func(t *testing.T) {
		valWithName := "abcCF_TOKENxyz987654321"
		wDry := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", valWithName, 0, "att-contains-name", baseMeta, true))
		if wDry.Code != http.StatusOK {
			t.Fatalf("dry_run with value containing secret name failed: %d %s", wDry.Code, wDry.Body.String())
		}
		if strings.Contains(wDry.Body.String(), valWithName) {
			t.Fatalf("dry_run plan leaked submitted value")
		}
	})

	// Normal install still passes (direct admin install succeeds and stores credential).
	wOK := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", issued.Value, 0, "att-normal-ok", baseMeta, false))
	if wOK.Code != http.StatusOK {
		t.Fatalf("normal install failed: %d %s", wOK.Code, wOK.Body.String())
	}
}

func TestCloudflareAgentAccessProjectionAndInstallGuard(t *testing.T) {
	newAccessEnv := func(t *testing.T) (*cfTestEnv, cloudflare.CredentialPolicy) {
		t.Helper()
		e := newCFTestEnv(t, false)
		scopes := []string{
			"account-settings.read", "zone.read", "account-api-tokens.write",
			"argotunnel.write", "dns.write", "access.write", "access-acct.write", "offline_access",
		}
		e.fake.Configure(cftest.OAuthConfig{
			ClientID:    e.clientID,
			RedirectURI: "http://127.0.0.1:43210/callback",
			GrantID:     "grant-access",
			Scopes:      scopes,
			Accounts:    []string{e.accountID},
		})
		e.oauthClient = authorizeFakeOAuth(t, e.srv, e.clientID, "http://127.0.0.1:43210/callback", scopes)
		groups, err := e.oauthClient.PermissionGroups(context.Background(), e.accountID)
		if err != nil {
			t.Fatalf("permission groups: %v", err)
		}
		accessPolicy, err := cloudflare.ResolvePolicy(e.accountID, cloudflare.Requirements{
			DNS:     true,
			Access:  true,
			ZoneIDs: []string{e.zoneID},
		}, groups)
		if err != nil {
			t.Fatalf("resolve access policy: %v", err)
		}
		return e, accessPolicy
	}

	t.Run("status projects access_required and access_outstanding accurately", func(t *testing.T) {
		e, _ := newAccessEnv(t)
		ctx := context.Background()

		getStatus := func() api.CloudflareCredentialStatus {
			t.Helper()
			w := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
			if w.Code != http.StatusOK {
				t.Fatalf("GET status = %d %s", w.Code, w.Body.String())
			}
			var st api.CloudflareCredentialStatus
			if err := strictjson.Unmarshal(w.Body.Bytes(), &st); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			return st
		}

		if st := getStatus(); st.AccessRequired || st.AccessOutstanding {
			t.Fatalf("empty env should report access_required=false access_outstanding=false, got %+v", st)
		}

		// Empty public intent must not mark Access outstanding.
		op, _, err := e.f.s.Admit(ctx, state.Admission{
			RequestID: "pub-intent", ActorID: "admin", ActorName: "human", Kind: "ingress", PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.SetAccessIntents(ctx, op.ID, []state.AccessIntent{
			{Hostname: "pub.example.com", App: "web", Role: "main", Policy: ""},
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		if st := getStatus(); st.AccessRequired || st.AccessOutstanding {
			t.Fatalf("empty public intent should not report Access outstanding, got %+v", st)
		}

		// Protected intent marks both access_required and access_outstanding true.
		op2, _, err := e.f.s.Admit(ctx, state.Admission{
			RequestID: "prot-intent", ActorID: "admin", ActorName: "human", Kind: "ingress", PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.SetAccessIntents(ctx, op2.ID, []state.AccessIntent{
			{Hostname: "priv.example.com", App: "web", Role: "main", Policy: "team"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.Finish(ctx, op2.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		if st := getStatus(); !st.AccessRequired || !st.AccessOutstanding {
			t.Fatalf("protected intent must set access_required and access_outstanding true, got %+v", st)
		}
	})

	t.Run("Access-capable candidate installs cleanly while Access state exists", func(t *testing.T) {
		e, accessPolicy := newAccessEnv(t)
		ctx := context.Background()

		op, _, err := e.f.s.Admit(ctx, state.Admission{
			RequestID: "seed-access-ok", ActorID: "admin", ActorName: "human", Kind: "ingress", PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.SetAccessIntents(ctx, op.ID, []state.AccessIntent{
			{Hostname: "priv.example.com", App: "web", Role: "main", Policy: "team"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}

		exp := time.Now().UTC().Add(time.Hour)
		cand, candMeta := e.issueChild("kedgr-access-allowed", accessPolicy, &exp)

		// Negative guard test: even with 3 account groups in policy, omitting access_permissions is refused.
		candMetaWithoutBit := candMeta
		candMetaWithoutBit.AccessPermissions = false
		wNoBit := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", cand.Value, 0, "att-access-no-bit", candMetaWithoutBit, false))
		if wNoBit.Code != http.StatusConflict {
			t.Fatalf("candidate without access_permissions bit = %d %s, want 409", wNoBit.Code, wNoBit.Body.String())
		}

		candMeta.AccessPermissions = true
		w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", cand.Value, 0, "att-access-ok", candMeta, false))
		if w.Code != http.StatusOK {
			t.Fatalf("Access-capable install with Access state = %d %s, want 200", w.Code, w.Body.String())
		}
		var res api.SecretSetResult
		if err := strictjson.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode install receipt: %v", err)
		}
		if !res.OK || res.Cloudflare == nil || res.Cloudflare.TokenID != cand.Token.ID {
			t.Fatalf("unexpected receipt: %+v", res)
		}
		gotKinds := make(map[string]string, len(res.Cloudflare.Checks))
		for _, ch := range res.Cloudflare.Checks {
			gotKinds[ch.Kind] = ch.State
		}
		if gotKinds["access_organizations"] != "ok" || gotKinds["access_apps"] != "ok" {
			t.Fatalf("receipt missing Access readback checks: %+v", res.Cloudflare.Checks)
		}

		// Missing Zero Trust organization during subsequent status probe must not recommend reinstall.
		e.fake.AddAccount(e.accountID, "Primary Account").SetOrganization("", "")
		wMissingOrg := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
		if wMissingOrg.Code != http.StatusOK {
			t.Fatalf("GET status with missing Zero Trust org = %d %s", wMissingOrg.Code, wMissingOrg.Body.String())
		}
		var stMissingOrg api.CloudflareCredentialStatus
		if err := strictjson.Unmarshal(wMissingOrg.Body.Bytes(), &stMissingOrg); err != nil {
			t.Fatalf("decode missing-org status: %v", err)
		}
		if stMissingOrg.ActionRequired != "" {
			t.Fatalf("missing Zero Trust org ActionRequired = %q, want empty", stMissingOrg.ActionRequired)
		}
		orgKinds := make(map[string]string, len(stMissingOrg.Checks))
		for _, ch := range stMissingOrg.Checks {
			orgKinds[ch.Kind] = ch.State
		}
		if orgKinds["verify"] != "ok" || orgKinds["access_organizations"] != "missing" {
			t.Fatalf("unexpected checks for missing Zero Trust org: %+v", stMissingOrg.Checks)
		}
	})

	t.Run("Access inventory failures block install with distinct fixed error codes", func(t *testing.T) {
		cases := []struct {
			name     string
			fault    func(e *cfTestEnv)
			wantHTTP int
			wantCode string
		}{
			{
				name: "missing Zero Trust organization",
				fault: func(e *cfTestEnv) {
					e.fake.AddAccount(e.accountID, "Primary Account").SetOrganization("", "")
				},
				wantHTTP: http.StatusConflict,
				wantCode: "cloudflare_access_organization_missing",
			},
			{
				name: "refused identity provider read",
				fault: func(e *cfTestEnv) {
					e.fake.SetFault(cftest.OAuthFault{
						Operation: "access_identity_providers",
						AccountID: e.accountID,
						Phase:     "before",
						Mode:      "status",
						Status:    http.StatusForbidden,
					})
				},
				wantHTTP: http.StatusBadRequest,
				wantCode: "cloudflare_access_organizations_refused",
			},
			{
				name: "refused Access apps read",
				fault: func(e *cfTestEnv) {
					e.fake.SetFault(cftest.OAuthFault{
						Operation: "access_apps",
						AccountID: e.accountID,
						Phase:     "before",
						Mode:      "status",
						Status:    http.StatusForbidden,
					})
				},
				wantHTTP: http.StatusBadRequest,
				wantCode: "cloudflare_access_apps_refused",
			},
			{
				name: "unavailable Access API",
				fault: func(e *cfTestEnv) {
					e.fake.SetFault(cftest.OAuthFault{
						Operation: "access_policies",
						AccountID: e.accountID,
						Phase:     "before",
						Mode:      "status",
						Status:    http.StatusServiceUnavailable,
					})
				},
				wantHTTP: http.StatusServiceUnavailable,
				wantCode: "cloudflare_access_unavailable",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, accessPolicy := newAccessEnv(t)
				exp := time.Now().UTC().Add(time.Hour)
				cand, candMeta := e.issueChild("kedgr-access-inv-fail", accessPolicy, &exp)
				candMeta.AccessPermissions = true
				tc.fault(e)

				w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", cand.Value, 0, "att-inv-fail", candMeta, false))
				if w.Code != tc.wantHTTP {
					t.Fatalf("status = %d body=%s, want %d", w.Code, w.Body.String(), tc.wantHTTP)
				}
				var apiErr api.Error
				if err := strictjson.Unmarshal(w.Body.Bytes(), &apiErr); err != nil {
					t.Fatalf("decode error: %v (%s)", err, w.Body.String())
				}
				if string(apiErr.Code) != tc.wantCode {
					t.Fatalf("error code = %q, want %q (body=%s)", apiErr.Code, tc.wantCode, w.Body.String())
				}
				if strings.Contains(w.Body.String(), cand.Value) {
					t.Fatalf("error leaked candidate secret")
				}
				if cred, err := e.f.s.CloudflareCredential(context.Background()); err != nil || cred.Revision != 0 || cred.Current != nil {
					t.Fatalf("inventory failure mutated credential state: %+v err=%v", cred, err)
				}
			})
		}
	})
}

func TestCloudflareAccessCleanupRetainsPermissions(t *testing.T) {
	ctx := context.Background()

	newInstalledAccessEnv := func(t *testing.T) (*cfTestEnv, cloudflare.CredentialPolicy) {
		t.Helper()
		e := newCFTestEnv(t, false)
		scopes := []string{
			"account-settings.read", "zone.read", "account-api-tokens.write",
			"argotunnel.write", "dns.write", "access.write", "access-acct.write", "offline_access",
		}
		e.fake.Configure(cftest.OAuthConfig{
			ClientID:    e.clientID,
			RedirectURI: "http://127.0.0.1:43210/callback",
			GrantID:     "grant-cleanup-access",
			Scopes:      scopes,
			Accounts:    []string{e.accountID},
		})
		e.oauthClient = authorizeFakeOAuth(t, e.srv, e.clientID, "http://127.0.0.1:43210/callback", scopes)
		groups, err := e.oauthClient.PermissionGroups(ctx, e.accountID)
		if err != nil {
			t.Fatalf("PermissionGroups: %v", err)
		}
		accessPolicy, err := cloudflare.ResolvePolicy(e.accountID, cloudflare.Requirements{
			DNS:     true,
			Access:  true,
			ZoneIDs: []string{e.zoneID},
		}, groups)
		if err != nil {
			t.Fatalf("ResolvePolicy(Access): %v", err)
		}
		exp := time.Now().UTC().Add(time.Hour)
		cand, candMeta := e.issueChild("kedgr-access-cur", accessPolicy, &exp)
		candMeta.AccessPermissions = true
		w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", cand.Value, 0, "att-init-access", candMeta, false))
		if w.Code != http.StatusOK {
			t.Fatalf("initial Access install = %d %s", w.Code, w.Body.String())
		}
		return e, accessPolicy
	}

	cases := []struct {
		name     string
		seed     func(t *testing.T, e *cfTestEnv, opID string)
		wantPart string
		forbid   string
	}{
		{
			name: "protected intent without committed routes blocks permission reduction and detach",
			seed: func(t *testing.T, e *cfTestEnv, opID string) {
				if err := e.f.s.SetAccessIntents(ctx, opID, []state.AccessIntent{
					{Hostname: "priv-only.example.com", App: "web", Role: "main", Policy: "ops-team"},
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantPart: "1 protected Access intent",
			forbid:   "priv-only.example.com",
		},
		{
			name: "owned application without committed routes blocks permission reduction and detach",
			seed: func(t *testing.T, e *cfTestEnv, opID string) {
				if err := e.f.s.SetAccessApplication(ctx, opID, state.AccessApplication{
					Hostname: "priv-app.example.com", App: "web", Role: "main",
					AccountID: e.accountID, AppID: "app-owned-1", Policy: "ops-team", PolicyID: "pol-owned-1",
					Audience: "aud-owned-1", TeamName: "acme", Session: "24h", Created: true,
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantPart: "1 Access application",
			forbid:   "priv-app.example.com",
		},
		{
			name: "owned policy alone blocks permission reduction and detach",
			seed: func(t *testing.T, e *cfTestEnv, opID string) {
				if err := e.f.s.SetAccessPolicy(ctx, opID, state.AccessPolicy{
					AccountID: e.accountID, Name: "ops-policy-only", PolicyID: "pol-only-1", Created: true,
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantPart: "1 Access policy",
			forbid:   "ops-policy-only",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newInstalledAccessEnv(t)
			op, _, err := e.f.s.Admit(ctx, state.Admission{
				RequestID: "seed-cleanup-" + tc.name, ActorID: "admin", ActorName: "human",
				Kind: "ingress", PublicRequest: []byte(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			tc.seed(t, e, op.ID)
			if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}

			// Attempt permission reduction to Tunnel+DNS-only token (AccessPermissions: false).
			exp := time.Now().UTC().Add(time.Hour)
			smaller, smallerMeta := e.issueChild("kedgr-reduced-blocked", e.policy, &exp)
			smallerMeta.AccessPermissions = false
			beforeCalls := len(e.fake.Calls())

			wRed := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", smaller.Value, 1, "att-reduce-blocked", smallerMeta, false))
			if wRed.Code != http.StatusConflict {
				t.Fatalf("permission reduction = %d %s, want 409", wRed.Code, wRed.Body.String())
			}
			if !strings.Contains(wRed.Body.String(), tc.wantPart) {
				t.Fatalf("reduction refusal %q missing %q", wRed.Body.String(), tc.wantPart)
			}
			if strings.Contains(wRed.Body.String(), tc.forbid) {
				t.Fatalf("reduction refusal %q leaked provider/hostname value %q", wRed.Body.String(), tc.forbid)
			}
			if got := len(e.fake.Calls()) - beforeCalls; got != 0 {
				t.Fatalf("blocked reduction made %d provider calls, want 0", got)
			}

			// Detach must also refuse with fixed text naming outstanding counts/kinds.
			rev := int64(1)
			detachPayload, _ := json.Marshal(api.SecretRequest{
				Cloudflare: &api.CloudflareSecretChange{
					Action:           "detach",
					ExpectedRevision: &rev,
					AttemptID:        "att-detach-blocked",
				},
			})
			wDet := e.f.call("DELETE", "/secrets/CF_TOKEN", apAdminToken, string(detachPayload))
			if wDet.Code != http.StatusConflict {
				t.Fatalf("detach = %d %s, want 409", wDet.Code, wDet.Body.String())
			}
			if !strings.Contains(wDet.Body.String(), tc.wantPart) {
				t.Fatalf("detach refusal %q missing %q", wDet.Body.String(), tc.wantPart)
			}
			if strings.Contains(wDet.Body.String(), tc.forbid) {
				t.Fatalf("detach refusal %q leaked provider/hostname value %q", wDet.Body.String(), tc.forbid)
			}
		})
	}

	t.Run("empty public intent alone does not block permission reduction", func(t *testing.T) {
		e, _ := newInstalledAccessEnv(t)
		op, _, err := e.f.s.Admit(ctx, state.Admission{
			RequestID: "seed-empty-public", ActorID: "admin", ActorName: "human",
			Kind: "ingress", PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.SetAccessIntents(ctx, op.ID, []state.AccessIntent{
			{Hostname: "public.example.com", App: "web", Role: "main", Policy: ""},
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}

		exp := time.Now().UTC().Add(time.Hour)
		smaller, smallerMeta := e.issueChild("kedgr-reduced-ok", e.policy, &exp)
		smallerMeta.AccessPermissions = false
		wRed := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", smaller.Value, 1, "att-reduce-ok", smallerMeta, false))
		if wRed.Code != http.StatusOK {
			t.Fatalf("permission reduction with empty public intent = %d %s, want 200", wRed.Code, wRed.Body.String())
		}
	})
}
