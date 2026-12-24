package agent

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
)

const (
	suppliedToken   = "supplied-token-value-0123456789"
	suppliedTokenID = "40000000000000000000000000000001"
)

// manualCFEnv is an environment with applied ingress on a managed credential at revision 1, a recorded DNS zone,
// outstanding Access work, and a token the operator made at Cloudflare that can read all of it.
type manualCFEnv struct {
	*cfTestEnv
	resources *cftest.Fake
	managed   cloudflare.IssuedToken
}

func newManualCFEnv(t *testing.T, protected bool) *manualCFEnv {
	t.Helper()
	ctx := t.Context()
	e := &manualCFEnv{cfTestEnv: newCFTestEnv(t, protected)}
	e.resources = e.fake.AddAccount(e.accountID, "")
	e.resources.SetOrganization("acme.cloudflareaccess.com", "24h")
	issued, meta := e.issueChild("kedgr-managed-1", e.policy, nil)
	e.managed = issued
	if w := e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", issued.Value, 0, "att-install", meta, false)); w.Code != http.StatusOK {
		t.Fatalf("install: %d %s", w.Code, w.Body.String())
	}
	e.inOperation("seed", func(opID string) error {
		return errors.Join(
			e.f.s.SetIngress(ctx, opID, state.IngressState{AccountID: e.accountID, APITokenSecret: "CF_TOKEN", TunnelID: "tun-1", TunnelName: "demo-lab", DNS: true}),
			e.f.s.SetIngressRoute(ctx, opID, state.IngressRoute{Hostname: "app.example.com", App: "api", Role: "web", Service: "http://api:80", ZoneID: e.zoneID, DNSRecordID: "dns-1"}),
			e.f.s.SetAccessPolicy(ctx, opID, state.AccessPolicy{AccountID: e.accountID, Name: "team", PolicyID: "pol-1", Created: true}),
		)
	})
	e.seedSupplied(cftest.TunnelWriteGroupID, cftest.AccessOrganizationsWriteGroupID, cftest.AccessAccountWriteGroupID)
	return e
}

func (e *manualCFEnv) inOperation(requestID string, change func(opID string) error) {
	e.t.Helper()
	op, _, err := e.f.s.Admit(e.t.Context(), state.Admission{RequestID: requestID, ActorID: "human", Kind: "ingress", PublicRequest: json.RawMessage(`{}`)})
	if err == nil {
		err = change(op.ID)
	}
	if err == nil {
		err = e.f.s.Finish(e.t.Context(), op.ID, state.Outcome{State: "succeeded"})
	}
	if err != nil {
		e.t.Fatal(err)
	}
}

// seedSupplied makes the operator's token at Cloudflare with these account permissions and DNS on the recorded zone.
func (e *manualCFEnv) seedSupplied(accountGroups ...string) {
	e.t.Helper()
	groups := make([]cftest.PermissionGroup, len(accountGroups))
	for i, id := range accountGroups {
		groups[i] = cftest.PermissionGroup{ID: id}
	}
	if _, ok := e.fake.SeedAccountToken(cftest.SeedTokenFixture{
		AccountID: e.accountID, ID: suppliedTokenID, Name: "operator token", Value: suppliedToken,
		Policies: []cftest.TokenPolicy{
			{PermissionGroups: groups, Resources: map[string]string{"com.cloudflare.api.account." + e.accountID: "*"}},
			{PermissionGroups: []cftest.PermissionGroup{{ID: cftest.DNSWriteGroupID}, {ID: cftest.ZoneReadGroupID}},
				Resources: map[string]string{"com.cloudflare.api.account.zone." + e.zoneID: "*"}},
		},
	}); !ok {
		e.t.Fatal("seed supplied token")
	}
}

func manualBody(name, value string, rev int64, attemptID string, dryRun bool) string {
	raw, _ := json.Marshal(api.SecretRequest{Name: &name, Value: &value, DryRun: &dryRun, Cloudflare: &api.CloudflareSecretChange{
		Action: "replace_manual", ExpectedRevision: &rev, AttemptID: attemptID,
	}})
	return string(raw)
}

// managedTuple is what a refused replacement must leave as it was.
type managedTuple struct {
	revision                     int64
	attempt, name, current, prev string
	value                        string
}

func (e *manualCFEnv) tuple() managedTuple {
	e.t.Helper()
	cred, err := e.f.s.CloudflareCredential(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	got := managedTuple{revision: cred.Revision, attempt: cred.AttemptID, name: cred.SecretName}
	if cred.Current != nil {
		got.current = cred.Current.ID
	}
	if cred.Previous != nil {
		got.prev = cred.Previous.ID
	}
	_, value, err := e.f.s.CloudflareSecret(e.t.Context(), "CF_TOKEN")
	if err != nil {
		e.t.Fatal(err)
	}
	got.value = string(value)
	return got
}

func (e *manualCFEnv) exec(statement string) {
	e.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(e.f.dir, "state.db"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(e.t.Context(), statement); err != nil {
		e.t.Fatal(err)
	}
}

// requireNoToken fails when text or the state database holds the supplied value.
func (e *manualCFEnv) requireNoToken(texts ...string) {
	e.t.Helper()
	for _, text := range append(texts, strings.Join(e.f.audit(), "\n")) {
		if strings.Contains(text, suppliedToken) {
			e.t.Fatalf("the supplied token is shown in %q", text)
		}
	}
	err := filepath.WalkDir(e.f.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != "state.db" && d.Name() != "state.db-wal" {
			return err
		}
		data, err := os.ReadFile(path)
		if bytes.Contains(data, []byte(suppliedToken)) {
			e.t.Errorf("%s holds the supplied token in the clear", d.Name())
		}
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func requireRefusal(t *testing.T, w *httptest.ResponseRecorder, status int, code api.ErrorCode, message string) {
	t.Helper()
	var got api.Error
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != status || got.Code != code || !strings.Contains(got.Message, message) {
		t.Fatalf("got %d %s, want %d %s %q", w.Code, w.Body.String(), status, code, message)
	}
	if strings.Contains(w.Body.String(), suppliedToken) {
		t.Fatalf("refusal shows the supplied token: %s", w.Body.String())
	}
}

func TestCloudflareManualRequest(t *testing.T) {
	t.Run("invalid wire", func(t *testing.T) {
		e := newManualCFEnv(t, false)
		before := e.tuple()
		calls := len(e.fake.Calls())
		change := func(members string) string {
			return `{"name":"CF_TOKEN","value":"` + suppliedToken + `","cloudflare":{"action":"replace_manual"` + members + `}}`
		}
		const good = `,"expected_revision":1,"attempt_id":"att-1"`
		for name, body := range map[string]string{
			"no revision":          change(`,"attempt_id":"att-1"`),
			"null revision":        change(`,"expected_revision":null,"attempt_id":"att-1"`),
			"zero revision":        change(`,"expected_revision":0,"attempt_id":"att-1"`),
			"text revision":        change(`,"expected_revision":"1","attempt_id":"att-1"`),
			"no attempt":           change(`,"expected_revision":1`),
			"invalid attempt":      change(`,"expected_revision":1,"attempt_id":"a/b"`),
			"repeated attempt":     change(good + `,"attempt_id":"att-1"`),
			"mis-cased revision":   change(`,"Expected_Revision":1,"attempt_id":"att-1"`),
			"unknown member":       change(good + `,"force":true`),
			"retire ID":            change(good + `,"retire_id":"tok-1"`),
			"acknowledgement":      change(good + `,"mark_retired":true`),
			"candidate":            change(good + `,"candidate":{"id":"tok-1"}`),
			"null cloudflare":      `{"name":"CF_TOKEN","value":"` + suppliedToken + `","cloudflare":null}`,
			"no name":              strings.Replace(change(good), `"name":"CF_TOKEN",`, "", 1),
			"no value":             strings.Replace(change(good), `"value":"`+suppliedToken+`",`, "", 1),
			"registry":             strings.Replace(change(good), `"name"`, `"registry":"ghcr.io","name"`, 1),
			"reserved name":        strings.Replace(change(good), "CF_TOKEN", "TUNNEL_TOKEN", 1),
			"long name":            strings.Replace(change(good), "CF_TOKEN", strings.Repeat("A", 257), 1),
			"empty value":          manualBody("CF_TOKEN", "", 1, "att-1", false),
			"long value":           manualBody("CF_TOKEN", strings.Repeat("a", api.MaxSecretValue+1), 1, "att-1", false),
			"space in value":       manualBody("CF_TOKEN", suppliedToken+" x", 1, "att-1", false),
			"line end in value":    manualBody("CF_TOKEN", suppliedToken+"\n", 1, "att-1", false),
			"control in value":     manualBody("CF_TOKEN", suppliedToken+"\x1b", 1, "att-1", false),
			"value in name":        manualBody("CF_TOKEN", "TOKEN", 1, "att-1", false),
			"value holds account":  manualBody("CF_TOKEN", "x"+e.accountID, 1, "att-1", false),
			"value holds token ID": manualBody("CF_TOKEN", "x"+e.managed.Token.ID, 1, "att-1", false),
			"value holds zone":     manualBody("CF_TOKEN", "x"+e.zoneID, 1, "att-1", false),
			"value holds attempt":  manualBody("CF_TOKEN", "x-att-1", 1, "att-1", false),
		} {
			w := e.f.call("POST", "/secrets", apAdminToken, body)
			if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), suppliedToken) {
				t.Errorf("%s: %d %s, want 400", name, w.Code, w.Body.String())
			}
		}
		if w := e.f.call("DELETE", "/secrets/CF_TOKEN", apAdminToken, `{"cloudflare":{"action":"replace_manual","expected_revision":1,"attempt_id":"att-1"}}`); w.Code != http.StatusBadRequest {
			t.Errorf("DELETE: %d %s, want 400", w.Code, w.Body.String())
		}
		if w := e.f.call("POST", "/secrets", apDeployToken, manualBody("CF_TOKEN", suppliedToken, 1, "att-1", false)); w.Code != http.StatusForbidden {
			t.Errorf("deploy token: %d %s, want 403", w.Code, w.Body.String())
		}
		if got := e.tuple(); got != before || len(e.fake.Calls()) != calls {
			t.Fatalf("a refused request changed %+v to %+v, or asked Cloudflare", before, got)
		}
	})

	t.Run("only bearer token characters", func(t *testing.T) {
		e := newManualCFEnv(t, true)
		before := e.tuple()
		calls := len(e.fake.Calls())
		for name, value := range map[string]string{
			"invalid UTF-8": suppliedToken + "\xff", "replacement character": suppliedToken + "\ufffd", "quote": suppliedToken + `\"x`,
			"backslash": suppliedToken + `\\x`, "not ASCII": suppliedToken + "\u00e9", "comma": suppliedToken + ",x",
			"slash": suppliedToken + `\/x`, "plus": suppliedToken + "+x", "equals sign": suppliedToken + "=",
		} {
			for _, dryRun := range []string{"true", "false"} {
				body := `{"name":"CF_TOKEN","value":"` + value + `","dry_run":` + dryRun + `,"cloudflare":{"action":"replace_manual","expected_revision":1,"attempt_id":"att-1"}}`
				w := e.f.call("POST", "/secrets", apAgentAdmin, body)
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "may hold only letters, digits and the characters - . _ ~\"") {
					t.Errorf("%s, dry_run=%s: %d %s, want 400", name, dryRun, w.Code, w.Body.String())
				}
			}
		}
		if list := e.f.call("GET", "/approvals", apAdminToken, ""); strings.Contains(list.Body.String(), "replace_manual") {
			t.Errorf("a refused value was held: %s", list.Body.String())
		}
		if got := e.tuple(); got != before || len(e.fake.Calls()) != calls {
			t.Fatalf("a refused value changed %+v to %+v, or asked Cloudflare", before, got)
		}
		if err := CheckManualCloudflareToken("aZ09-._~", "CF_TOKEN", "att-1", api.CloudflareTokenMetadata{}, nil); err != nil {
			t.Errorf("allowed characters: %v", err)
		}
	})

	t.Run("each conflict names its condition", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			prepare func(e *manualCFEnv)
			secret  string
			rev     int64
			want    string
		}{
			{name: "stale revision", secret: "CF_TOKEN", rev: 2, want: "stale Cloudflare credential revision"},
			{name: "other name", secret: "OTHER_TOKEN", rev: 1, want: "secret name mismatch"},
			{name: "rotation retirement pending", secret: "CF_TOKEN", rev: 1, want: "retirement is pending", prepare: func(e *manualCFEnv) {
				e.exec(`UPDATE cloudflare_credentials SET previous_metadata=replace(current_metadata, '` + e.managed.Token.ID + `', '50000000000000000000000000000001')`)
			}},
			{name: "no managed credential", secret: "CF_TOKEN", rev: 1, want: "no active managed Cloudflare credential", prepare: func(e *manualCFEnv) {
				e.exec(`UPDATE cloudflare_credentials SET current_metadata=NULL`)
			}},
			{name: "no stored value", secret: "CF_TOKEN", rev: 1, want: "has no stored value", prepare: func(e *manualCFEnv) {
				e.exec(`DELETE FROM secrets WHERE name='CF_TOKEN'`)
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newManualCFEnv(t, false)
				if tc.prepare != nil {
					tc.prepare(e)
				}
				calls := len(e.fake.Calls())
				for _, dryRun := range []bool{true, false} {
					requireRefusal(t, e.f.call("POST", "/secrets", apAdminToken, manualBody(tc.secret, suppliedToken, tc.rev, "att-manual", dryRun)), http.StatusConflict, "conflict", tc.want)
				}
				if len(e.fake.Calls()) != calls {
					t.Fatal("a refused request asked Cloudflare")
				}
			})
		}
	})

	t.Run("ordinary mutations follow the active credential", func(t *testing.T) {
		e := newManualCFEnv(t, false)
		mutations := func(value string) map[string][3]string {
			return map[string][3]string{
				"set":      {"POST", "/secrets", `{"name":"CF_TOKEN","value":"` + value + `","dry_run":DRY}`},
				"import":   {"POST", "/secrets/import", `{"secrets":[{"name":"CF_TOKEN","value":"` + value + `"}],"dry_run":DRY}`},
				"generate": {"POST", "/secrets/generate", `{"name":"CF_TOKEN","replace":true,"dry_run":DRY}`},
				"delete":   {"DELETE", "/secrets/CF_TOKEN", `{"dry_run":DRY}`},
			}
		}
		before := e.tuple()
		for name, m := range mutations("ordinary-value") {
			for _, dry := range []string{"true", "false"} {
				if w := e.f.call(m[0], m[1], apAdminToken, strings.Replace(m[2], "DRY", dry, 1)); w.Code != http.StatusConflict {
					t.Errorf("managed %s dry_run=%s: %d %s, want 409", name, dry, w.Code, w.Body.String())
				}
			}
		}
		if got := e.tuple(); got != before {
			t.Fatalf("ordinary mutations changed %+v to %+v", before, got)
		}
		if w := e.f.call("POST", "/secrets", apAdminToken, manualBody("CF_TOKEN", suppliedToken, 1, "att-manual", false)); w.Code != http.StatusOK {
			t.Fatalf("replace: %d %s", w.Code, w.Body.String())
		}
		for _, name := range []string{"set", "import", "generate", "delete"} {
			m := mutations("ordinary-" + name)[name]
			for _, dry := range []string{"true", "false"} {
				if w := e.f.call(m[0], m[1], apAdminToken, strings.Replace(m[2], "DRY", dry, 1)); w.Code != http.StatusOK {
					t.Errorf("converted %s dry_run=%s: %d %s, want 200", name, dry, w.Code, w.Body.String())
				}
			}
		}
		cred, err := e.f.s.CloudflareCredential(t.Context())
		if err != nil || cred.Previous == nil || cred.Previous.ID != e.managed.Token.ID {
			t.Fatalf("ordinary mutations changed the pending retirement: %+v %v", cred, err)
		}
	})
}

func TestCloudflareManualReplacementChecks(t *testing.T) {
	t.Run("a verified token replaces the managed one", func(t *testing.T) {
		e := newManualCFEnv(t, false)
		calls := len(e.fake.Calls())
		w := e.f.call("POST", "/secrets", apAdminToken, manualBody("CF_TOKEN", suppliedToken, 1, "att-manual", false))
		var got api.SecretSetResult
		if err := strictjson.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
			t.Fatalf("replace: %d %s %v", w.Code, w.Body.String(), err)
		}
		if !got.OK || got.Registry != "" || got.Services != nil || got.Cloudflare == nil || got.Cloudflare.Revision != 2 ||
			got.Cloudflare.AttemptID != "att-manual" || got.Cloudflare.TokenID != e.managed.Token.ID || got.Cloudflare.Checks != nil {
			t.Fatalf("receipt %s", w.Body.String())
		}
		if strings.Contains(w.Body.String(), suppliedTokenID) {
			t.Fatal("the receipt names the supplied token's ID")
		}
		if after, want := e.tuple(), (managedTuple{revision: 2, attempt: "att-manual", name: "CF_TOKEN", prev: e.managed.Token.ID, value: suppliedToken}); after != want {
			t.Fatalf("stored %+v, want %+v", after, want)
		}
		var operations []string
		for _, call := range e.fake.Calls()[calls:] {
			if call.Method != http.MethodGet {
				t.Errorf("the check sent %s %s", call.Method, call.Operation)
			}
			operations = append(operations, call.Operation)
		}
		for _, want := range []string{"tunnels", "zones_list", "dns_records", "access_organizations", "access_identity_providers", "access_policies", "access_apps"} {
			if n := len(slices.DeleteFunc(slices.Clone(operations), func(op string) bool { return op != want })); n != 1 {
				t.Errorf("%s was read %d times, want once: %v", want, n, operations)
			}
		}
		e.requireNoToken(w.Body.String())

		// The same request again is stale: it changes nothing and asks Cloudflare nothing.
		calls = len(e.fake.Calls())
		requireRefusal(t, e.f.call("POST", "/secrets", apAdminToken, manualBody("CF_TOKEN", suppliedToken, 1, "att-manual", false)), http.StatusConflict, "conflict", "stale Cloudflare credential revision")
		if after := e.tuple(); after.revision != 2 || len(e.fake.Calls()) != calls {
			t.Fatalf("a repeated request changed the state to %+v or asked Cloudflare", after)
		}

		status := e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
		var st api.CloudflareCredentialStatus
		if err := strictjson.Unmarshal(status.Body.Bytes(), &st); err != nil || st.Mode != "pending" || st.ActionRequired != "retire_previous" ||
			st.AttemptID != "att-manual" || st.Previous == nil || st.Previous.ID != e.managed.Token.ID || !slices.Contains(st.Dependencies, "ingress") {
			t.Fatalf("status %s %v", status.Body.String(), err)
		}
		if w := e.f.call("POST", "/secrets", apAdminToken, e.retireBody("CF_TOKEN", 2, e.managed.Token.ID, false, false)); w.Code != http.StatusOK {
			t.Fatalf("retire with live ingress: %d %s", w.Code, w.Body.String())
		}
		status = e.f.call("GET", "/cloudflare/credential", apAdminToken, "")
		st = api.CloudflareCredentialStatus{}
		if err := strictjson.Unmarshal(status.Body.Bytes(), &st); err != nil || st.Mode != "manual" || e.tuple().value != suppliedToken {
			t.Fatalf("after retirement: %s %v", status.Body.String(), err)
		}
	})

	for _, tc := range []struct {
		name    string
		prepare func(e *manualCFEnv)
		status  int
		// retiring supplies the managed token's own value
		retiring bool
		code     api.ErrorCode
		want     string
	}{
		{name: "rejected token", status: 400, code: "cloudflare_token_rejected", want: "rejected", prepare: func(e *manualCFEnv) {
			for range 2 { // the user endpoint, then the account endpoint
				e.fake.SetFault(cftest.OAuthFault{Operation: "tokens_verify", Phase: "before", Mode: "status", Status: http.StatusUnauthorized})
			}
		}},
		{name: "malformed token", status: 400, code: "cloudflare_token_rejected", want: "rejected", prepare: func(e *manualCFEnv) {
			for range 2 {
				e.fake.SetFault(cftest.OAuthFault{Operation: "tokens_verify", Phase: "before", Mode: "status", Status: http.StatusBadRequest})
			}
		}},
		{name: "retiring token", retiring: true, status: 400, code: "cloudflare_token_retiring", want: "create a separate token"},
		{name: "retiring bytes under another ID", retiring: true, status: 400, code: "cloudflare_token_retiring", want: "create a separate token", prepare: func(e *manualCFEnv) {
			e.seedSupplied(cftest.TunnelWriteGroupID, cftest.AccessOrganizationsWriteGroupID, cftest.AccessAccountWriteGroupID)
			if _, ok := e.fake.SeedAccountToken(cftest.SeedTokenFixture{AccountID: e.accountID, ID: suppliedTokenID, Name: "same bytes", Value: e.managed.Value, Policies: []cftest.TokenPolicy{
				{PermissionGroups: []cftest.PermissionGroup{{ID: cftest.TunnelWriteGroupID}, {ID: cftest.AccessOrganizationsWriteGroupID}, {ID: cftest.AccessAccountWriteGroupID}},
					Resources: map[string]string{"com.cloudflare.api.account." + e.accountID: "*"}},
				{PermissionGroups: []cftest.PermissionGroup{{ID: cftest.DNSWriteGroupID}, {ID: cftest.ZoneReadGroupID}},
					Resources: map[string]string{"com.cloudflare.api.account.zone." + e.zoneID: "*"}},
			}}); !ok {
				e.t.Fatal("seed")
			}
		}},
		{name: "no tunnel read", status: 400, code: "cloudflare_permission_refused", want: "lacks required permissions", prepare: func(e *manualCFEnv) {
			e.seedSupplied(cftest.AccessOrganizationsWriteGroupID, cftest.AccessAccountWriteGroupID)
		}},
		{name: "no Access organization read", status: 400, code: "cloudflare_access_organizations_refused", want: "Access organization", prepare: func(e *manualCFEnv) {
			e.seedSupplied(cftest.TunnelWriteGroupID, cftest.AccessAccountWriteGroupID)
		}},
		{name: "no Access application read", status: 400, code: "cloudflare_access_apps_refused", want: "Access policy or application", prepare: func(e *manualCFEnv) {
			e.seedSupplied(cftest.TunnelWriteGroupID, cftest.AccessOrganizationsWriteGroupID)
		}},
		{name: "recorded zone outside the token", status: 400, code: "cloudflare_permission_refused", want: "lacks required permissions", prepare: func(e *manualCFEnv) {
			e.inOperation("zone-2", func(opID string) error {
				return e.f.s.SetIngressRoute(e.t.Context(), opID, state.IngressRoute{Hostname: "app.other.example", App: "api", Role: "web", Service: "http://api:80", ZoneID: e.zone2ID, DNSRecordID: "dns-2"})
			})
		}},
		{name: "Cloudflare unavailable", status: 503, code: "cloudflare_unavailable", want: "could not verify", prepare: func(e *manualCFEnv) {
			e.fake.SetFault(cftest.OAuthFault{Operation: "dns_records", AccountID: e.accountID, Phase: "before", Mode: "status", Status: http.StatusInternalServerError})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newManualCFEnv(t, false)
			if tc.prepare != nil {
				tc.prepare(e)
			}
			before := e.tuple()
			value := suppliedToken
			if tc.retiring {
				value = e.managed.Value
			}
			w := e.f.call("POST", "/secrets", apAdminToken, manualBody("CF_TOKEN", value, 1, "att-manual", false))
			requireRefusal(t, w, tc.status, tc.code, tc.want)
			for _, private := range []string{value, e.managed.Token.ID, suppliedTokenID} {
				if strings.Contains(w.Body.String(), private) {
					t.Fatalf("the refusal shows %q: %s", private, w.Body.String())
				}
			}
			if got := e.tuple(); got != before {
				t.Fatalf("a refused token changed %+v to %+v", before, got)
			}
		})
	}

	t.Run("an install keeps its answer to HTTP 400", func(t *testing.T) {
		e := newCFTestEnv(t, false)
		issued, meta := e.issueChild("kedgr-managed-1", e.policy, nil)
		for range 2 {
			e.fake.SetFault(cftest.OAuthFault{Operation: "tokens_verify", Phase: "before", Mode: "status", Status: http.StatusBadRequest})
		}
		requireRefusal(t, e.f.call("POST", "/secrets", apAdminToken, e.installBody("CF_TOKEN", issued.Value, 0, "att-install", meta, false)),
			http.StatusServiceUnavailable, "cloudflare_unavailable", "could not verify")
	})

	// The triggers damage the committed row, which only a readback after the commit can see.
	for name, damage := range map[string]string{
		"attempt": `UPDATE cloudflare_credentials SET attempt_id='another'`,
		"value":   `UPDATE secrets SET sealed=(SELECT sealed FROM secrets WHERE name='TWIN') WHERE name='CF_TOKEN'`,
		"missing": `DELETE FROM secrets WHERE name='CF_TOKEN'`,
	} {
		t.Run("readback "+name, func(t *testing.T) {
			e := newManualCFEnv(t, false)
			if w := e.f.call("POST", "/secrets", apAdminToken, `{"name":"TWIN","value":"twin"}`); w.Code != http.StatusOK {
				t.Fatalf("twin: %d", w.Code)
			}
			e.exec(`CREATE TRIGGER damage AFTER UPDATE ON cloudflare_credentials BEGIN ` + damage + `; END`)
			requireRefusal(t, e.f.call("POST", "/secrets", apAdminToken, manualBody("CF_TOKEN", suppliedToken, 1, "att-manual", false)),
				http.StatusBadGateway, "cloudflare_readback_failed", "was stored, but")
		})
	}
}

func TestCloudflareManualApproval(t *testing.T) {
	t.Run("held, shown and executed once", func(t *testing.T) {
		e := newManualCFEnv(t, true)
		before := e.tuple()
		calls := len(e.fake.Calls())
		held := e.f.hold("POST", "/secrets", apAgentAdmin, manualBody("CF_TOKEN", suppliedToken, 1, "att-manual", false))
		var plan api.SecretPlan
		if err := strictjson.Unmarshal(held.Plan, &plan); err != nil || plan.Cloudflare == nil || plan.Cloudflare.Current == nil {
			t.Fatalf("held plan %s: %v", held.Plan, err)
		}
		cf := plan.Cloudflare
		if plan.Action != "secret set" || !plan.Exists || plan.Name != "CF_TOKEN" || cf.Action != "replace_manual" || cf.ExpectedRevision != 1 ||
			cf.AccountID != e.accountID || cf.AttemptID != "att-manual" || cf.Current.ID != e.managed.Token.ID || cf.Previous != nil || cf.Candidate != nil ||
			!slices.Equal(cf.Dependencies, []string{"access", "ingress", "routes"}) || !slices.Equal(cf.RequiredZoneIDs, []string{e.zoneID}) {
			t.Fatalf("held plan %s", held.Plan)
		}
		list := e.f.call("GET", "/approvals", apAdminToken, "")
		if got := e.tuple(); got != before || len(e.fake.Calls()) != calls {
			t.Fatalf("holding changed %+v to %+v, or asked Cloudflare", before, got)
		}
		e.requireNoToken(string(held.Plan), list.Body.String())

		w := e.f.call("POST", "/approvals/"+held.ID+"/approve", apAdminToken, "")
		if w.Code != http.StatusOK || e.tuple().value != suppliedToken || e.tuple().prev != e.managed.Token.ID {
			t.Fatalf("approve: %d %s, state %+v", w.Code, w.Body.String(), e.tuple().prev)
		}
		e.requireNoToken(w.Body.String(), e.f.call("GET", "/approvals", apAdminToken, "").Body.String())
	})

	for _, tc := range []struct {
		name   string
		change func(e *manualCFEnv)
		want   string
	}{
		{"another recorded zone", func(e *manualCFEnv) {
			e.inOperation("zone-2", func(opID string) error {
				return e.f.s.SetIngressRoute(e.t.Context(), opID, state.IngressRoute{Hostname: "app.other.example", App: "api", Role: "web", Service: "http://api:80", ZoneID: e.zone2ID, DNSRecordID: "dns-2"})
			})
		}, "the plan changed"},
		{"another managed token at the same revision", func(e *manualCFEnv) {
			e.exec(`UPDATE cloudflare_credentials SET current_metadata=replace(current_metadata, '` + e.managed.Token.ID + `', '50000000000000000000000000000001')`)
		}, "the plan changed"},
		{"another revision", func(e *manualCFEnv) {
			e.exec(`UPDATE cloudflare_credentials SET revision=5`)
		}, "stale Cloudflare credential revision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newManualCFEnv(t, true)
			held := e.f.hold("POST", "/secrets", apAgentAdmin, manualBody("CF_TOKEN", suppliedToken, 1, "att-manual", false))
			tc.change(e)
			before := e.tuple()
			calls := len(e.fake.Calls())
			requireRefusal(t, e.f.call("POST", "/approvals/"+held.ID+"/approve", apAdminToken, ""), http.StatusConflict, "approval_failed", tc.want)
			if got := e.tuple(); got != before || len(e.fake.Calls()) != calls {
				t.Fatalf("a changed decision was executed: %+v to %+v", before, got)
			}
		})
	}

	t.Run("malformed plans", func(t *testing.T) {
		e := newManualCFEnv(t, false)
		w := e.f.call("POST", "/secrets", apAdminToken, manualBody("CF_TOKEN", suppliedToken, 1, "att-manual", true))
		if w.Code != http.StatusOK {
			t.Fatalf("dry run: %d %s", w.Code, w.Body.String())
		}
		if _, err := redactCloudflareSecretPlan("secret set", w.Body.Bytes(), unchanged); err != nil {
			t.Fatalf("own plan: %v", err)
		}
		no := false
		for i, spoil := range []func(p *api.SecretPlan){
			func(p *api.SecretPlan) { p.Exists = false },
			func(p *api.SecretPlan) { p.Cloudflare.ExpectedRevision = 0 },
			func(p *api.SecretPlan) { p.Cloudflare.Current = nil },
			func(p *api.SecretPlan) { p.Cloudflare.AccountID = "another" },
			func(p *api.SecretPlan) { p.Cloudflare.AttemptID = "" },
			func(p *api.SecretPlan) { p.Cloudflare.Previous = p.Cloudflare.Current },
			func(p *api.SecretPlan) { p.Cloudflare.Candidate = p.Cloudflare.Current },
			func(p *api.SecretPlan) { p.Cloudflare.PolicyDiff = &api.CloudflarePolicyDiff{} },
			func(p *api.SecretPlan) { p.Cloudflare.ExpiresAt = &p.Cloudflare.Current.CreatedAt },
			func(p *api.SecretPlan) { p.Cloudflare.RetireID = "tok-1" },
			func(p *api.SecretPlan) { p.Cloudflare.MarkRetired = &no },
		} {
			var p api.SecretPlan
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
			spoil(&p)
			raw, _ := json.Marshal(p)
			if _, err := redactCloudflareSecretPlan("secret set", raw, unchanged); err == nil {
				t.Error("accepted malformed plan " + strconv.Itoa(i))
			}
		}
		if _, err := redactCloudflareSecretPlan("secret set", w.Body.Bytes(), func(s string) string { return strings.ReplaceAll(s, e.zoneID, "[redacted]") }); err == nil {
			t.Error("accepted a plan whose decision redaction changes")
		}
	})
}
