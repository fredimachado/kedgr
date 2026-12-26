package state

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/reason"
)

func protectedApp(host, app, policy string) AccessApplication {
	return AccessApplication{Hostname: host, App: app, Role: "web", AccountID: "acct", AppID: "app-" + host, Policy: policy,
		PolicyID: "policy-" + policy, Audience: "aud-" + host, TeamName: "team", Session: "168h", Created: true}
}

// accessRows reads every Access row of the store's environment.
func accessRows(t *testing.T, s *Store) ([]AccessIntent, []AccessApplication, []AccessPolicy) {
	t.Helper()
	intents, err := s.AccessIntents(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	apps, err := s.AccessApplications(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	policies, err := s.AccessPolicies(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return intents, apps, policies
}

func wantAccessRows(t *testing.T, s *Store, intents []AccessIntent, apps []AccessApplication, policies []AccessPolicy) {
	t.Helper()
	gotIntents, gotApps, gotPolicies := accessRows(t, s)
	if !reflect.DeepEqual(gotIntents, intents) {
		t.Errorf("intents = %+v, want %+v", gotIntents, intents)
	}
	if !reflect.DeepEqual(gotApps, apps) {
		t.Errorf("applications = %+v, want %+v", gotApps, apps)
	}
	if !reflect.DeepEqual(gotPolicies, policies) {
		t.Errorf("policies = %+v, want %+v", gotPolicies, policies)
	}
}

// A v33 store with managed ingress, one owned and one adopted route, upgrades with every value intact, no Access
// configured, and no Access inventory or intent.
func TestSchema34PreservesManagedIngress(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v33.sql")
	ctx := t.Context()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if err = db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err == nil && version != 33 {
		err = fmt.Errorf("fixture schema %d, want 33", version)
	}
	if err == nil {
		_, err = db.ExecContext(ctx, `INSERT INTO ingress VALUES('test','acct','CF_API_TOKEN','tunnel-1','demo-test',1,5000),('other','acct','CF_API_TOKEN','tunnel-2','demo-other',0,6000)`)
	}
	if err == nil {
		_, err = db.ExecContext(ctx, `INSERT INTO ingress_routes VALUES
			('test','api.example.com','api','web','http://demo-test-api-web:8080','zone-1','record-1',1,1,''),
			('test','docs.example.com','docs','web','http://demo-test-docs-web:80','zone-1','record-2',0,0,'the team''s record')`)
	}
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.SchemaVersion(ctx); err != nil || got != schemaVersion {
		t.Fatalf("schema = %d, error %v, want %d", got, err, schemaVersion)
	}
	want := IngressState{AccountID: "acct", APITokenSecret: "CF_API_TOKEN", TunnelID: "tunnel-1", TunnelName: "demo-test", DNS: true, Updated: time.UnixMilli(5000).UTC()}
	if got, err := s.Ingress(ctx); err != nil || got != want {
		t.Fatalf("ingress after the upgrade = %+v, error %v, want %+v", got, err, want)
	}
	wantRoutes := []IngressRoute{
		{Hostname: "api.example.com", App: "api", Role: "web", Service: "http://demo-test-api-web:8080", ZoneID: "zone-1", DNSRecordID: "record-1", RouteCreated: true, DNSCreated: true},
		{Hostname: "docs.example.com", App: "docs", Role: "web", Service: "http://demo-test-docs-web:80", ZoneID: "zone-1", DNSRecordID: "record-2", DNSPriorComment: "the team's record"},
	}
	if routes, err := s.IngressRoutes(ctx, ""); err != nil || !reflect.DeepEqual(routes, wantRoutes) {
		t.Fatalf("routes after the upgrade = %+v, error %v, want %+v", routes, err, wantRoutes)
	}
	wantAccessRows(t, s, nil, nil, nil)
	fresh, _, _ := testStoreWithSchema(t, "test", true)
	for _, table := range []string{"ingress", "ingress_access_intents", "ingress_access_apps", "ingress_access_policies"} {
		upgraded, created := columnInfo(t, s.db, table), columnInfo(t, fresh.db, table)
		if len(upgraded) == 0 || !slices.Equal(upgraded, created) {
			t.Errorf("%s columns: upgraded %q, fresh %q", table, upgraded, created)
		}
	}
	if got := columnInfo(t, s.db, "ingress"); len(got) == 0 || got[len(got)-1] != "access_session,TEXT,1,'',0" {
		t.Errorf("ingress columns %q, want access_session TEXT NOT NULL DEFAULT '' last", got)
	}
}

func TestAccessStateRequiresOperationLock(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	finished := openIngressOp(t, s, "earlier")
	if err := s.Finish(ctx, finished.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	op := openIngressOp(t, s, "apply")
	intent := AccessIntent{Hostname: "api.example.com", App: "api", Role: "web", Policy: "family"}
	app := protectedApp("api.example.com", "api", "family")
	policy := AccessPolicy{AccountID: "acct", Name: "family", PolicyID: "policy-family", Created: true}
	writes := []struct {
		name  string
		write func(opID string) error
	}{
		{"SetAccessIntents", func(id string) error { return s.SetAccessIntents(ctx, id, []AccessIntent{intent}) }},
		{"SetAccessIntents with no wants", func(id string) error { return s.SetAccessIntents(ctx, id, nil) }},
		{"SetAccessApplication", func(id string) error { return s.SetAccessApplication(ctx, id, app) }},
		{"SetAccessPolicy", func(id string) error { return s.SetAccessPolicy(ctx, id, policy) }},
		{"DeleteAccessIntent", func(id string) error { return s.DeleteAccessIntent(ctx, id, intent.Hostname) }},
		{"DeleteAccessApplication", func(id string) error { return s.DeleteAccessApplication(ctx, id, app.Hostname) }},
		{"DeleteAccessPolicy", func(id string) error { return s.DeleteAccessPolicy(ctx, id, policy.Name) }},
	}
	refused := func() {
		t.Helper()
		for _, w := range writes {
			for _, id := range []string{"", "missing", finished.ID} {
				if err := w.write(id); !errors.Is(err, ErrConflict) {
					t.Errorf("%s by operation %q: error %v, want ErrConflict", w.name, id, err)
				}
			}
		}
	}
	refused()
	wantAccessRows(t, s, nil, nil, nil)

	for _, w := range writes[:4] {
		if err := w.write(op.ID); err != nil {
			t.Fatalf("%s by the lock holder: %v", w.name, err)
		}
	}
	all := func() {
		t.Helper()
		wantAccessRows(t, s, []AccessIntent{intent}, []AccessApplication{app}, []AccessPolicy{policy})
	}
	all()
	refused()
	all()
	for _, w := range writes[4:] {
		if err := w.write(op.ID); err != nil {
			t.Fatalf("%s by the lock holder: %v", w.name, err)
		}
	}
	wantAccessRows(t, s, nil, nil, nil)
}

func TestAccessStateRefusesIncompleteRows(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	op := openIngressOp(t, s, "apply")
	valid := AccessIntent{Hostname: "api.example.com", App: "api", Role: "web", Policy: "family"}
	for _, bad := range []AccessIntent{
		{App: "api", Role: "web", Policy: "family"},
		{Hostname: "api.example.com", Role: "web"},
		{Hostname: "api.example.com", App: "api"},
	} {
		// The batch is written together or not at all.
		if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{valid, bad}); err == nil {
			t.Errorf("intent %+v accepted", bad)
		}
	}
	if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{valid, {Hostname: valid.Hostname, App: "api", Role: "web"}}); err == nil {
		t.Error("two intents for one hostname accepted")
	}
	complete := protectedApp("api.example.com", "api", "family")
	for _, blank := range []func(*AccessApplication){
		func(a *AccessApplication) { a.Hostname = "" }, func(a *AccessApplication) { a.App = "" },
		func(a *AccessApplication) { a.Role = "" }, func(a *AccessApplication) { a.AccountID = "" },
		func(a *AccessApplication) { a.AppID = "" }, func(a *AccessApplication) { a.Policy = "" },
		func(a *AccessApplication) { a.PolicyID = "" }, func(a *AccessApplication) { a.Audience = "" },
		func(a *AccessApplication) { a.TeamName = "" }, func(a *AccessApplication) { a.Session = "" },
	} {
		a := complete
		blank(&a)
		if err := s.SetAccessApplication(ctx, op.ID, a); err == nil {
			t.Errorf("application %+v accepted", a)
		}
	}
	for _, p := range []AccessPolicy{{Name: "family", PolicyID: "p"}, {AccountID: "acct", PolicyID: "p"}, {AccountID: "acct", Name: "family"}} {
		if err := s.SetAccessPolicy(ctx, op.ID, p); err == nil {
			t.Errorf("policy %+v accepted", p)
		}
	}
	wantAccessRows(t, s, nil, nil, nil)
}

// Two environments in one state file each keep their own Access rows for the same hostname and policy name. One store
// holds the state directory at a time, so the test switches between them.
func TestAccessStateSeparatesEnvironments(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := t.Context()
	reopen := func(env string) *Store {
		t.Helper()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		next, err := Open(dir, key, env)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { next.Close() })
		return next
	}
	host := "api.example.com"
	ownIntent := AccessIntent{Hostname: host, App: "api", Role: "web", Policy: "family"}
	ownApp := protectedApp(host, "api", "family")
	ownPolicy := AccessPolicy{AccountID: "acct", Name: "family", PolicyID: "policy-test", Created: true}
	otherIntent := AccessIntent{Hostname: host, App: "site", Role: "front", Policy: "family"}
	otherApp := AccessApplication{Hostname: host, App: "site", Role: "front", AccountID: "acct-2", AppID: "app-other", Policy: "family",
		PolicyID: "policy-other", Audience: "aud-other", TeamName: "other-team", Session: "24h"}
	otherPolicy := AccessPolicy{AccountID: "acct-2", Name: "family", PolicyID: "policy-other"}
	write := func(opID string, st IngressState, intent AccessIntent, app AccessApplication, policy AccessPolicy) {
		t.Helper()
		if err := s.SetIngress(ctx, opID, st); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAccessIntents(ctx, opID, []AccessIntent{intent}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAccessPolicy(ctx, opID, policy); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAccessApplication(ctx, opID, app); err != nil {
			t.Fatal(err)
		}
	}
	ours := func() {
		t.Helper()
		wantAccessRows(t, s, []AccessIntent{ownIntent}, []AccessApplication{ownApp}, []AccessPolicy{ownPolicy})
		if st, err := s.Ingress(ctx); err != nil || st.AccessSession != "168h" {
			t.Errorf("ingress %+v, error %v, want session 168h", st, err)
		}
	}
	op := openIngressOp(t, s, "apply")
	write(op.ID, IngressState{AccountID: "acct", APITokenSecret: "CF", TunnelID: "t1", TunnelName: "demo-test", AccessSession: "168h"}, ownIntent, ownApp, ownPolicy)
	ours()

	s = reopen("other")
	wantAccessRows(t, s, nil, nil, nil)
	// This environment's operation holds no lock in the other one.
	if err := s.SetAccessApplication(ctx, op.ID, otherApp); !errors.Is(err, ErrConflict) {
		t.Fatalf("a write under another environment's operation: error %v, want ErrConflict", err)
	}
	otherOp := openIngressOp(t, s, "apply")
	write(otherOp.ID, IngressState{AccountID: "acct-2", APITokenSecret: "CF", TunnelID: "t2", TunnelName: "demo-other", AccessSession: "24h"}, otherIntent, otherApp, otherPolicy)
	wantAccessRows(t, s, []AccessIntent{otherIntent}, []AccessApplication{otherApp}, []AccessPolicy{otherPolicy})
	if st, err := s.Ingress(ctx); err != nil || st.AccessSession != "24h" {
		t.Errorf("other ingress %+v, error %v, want session 24h", st, err)
	}
	// The other environment cleans up and clears its ingress while the first keeps outstanding Access work.
	if err := s.DeleteAccessApplication(ctx, otherOp.ID, host); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAccessPolicy(ctx, otherOp.ID, "family"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAccessIntent(ctx, otherOp.ID, host); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearIngress(ctx, otherOp.ID); err != nil {
		t.Fatalf("clearing the other environment: %v", err)
	}
	wantAccessRows(t, s, nil, nil, nil)

	s = reopen("test")
	ours()
	if err := s.ClearIngress(ctx, op.ID); err == nil {
		t.Fatal("this environment's ingress cleared with outstanding Access work")
	}
	ours()
}

// TestAccessRevocationState checks that owed revocations are recorded together by the lock holder only, once however often
// they are asked for, forgotten by their exact key, and still there after a restart and in a snapshot.
func TestAccessRevocationState(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := t.Context()
	want := func(rows ...AccessRevocation) {
		t.Helper()
		if got, err := s.AccessRevocations(ctx); err != nil || !slices.Equal(got, rows) {
			t.Fatalf("revocations = %+v, error %v, want %+v", got, err, rows)
		}
	}
	a, b, elsewhere := AccessRevocation{"acct", "app-a"}, AccessRevocation{"acct", "app-b"}, AccessRevocation{"acct-2", "app-a"}
	if err := s.RequireAccessRevocations(ctx, "missing", []AccessRevocation{a}); !errors.Is(err, ErrConflict) {
		t.Errorf("recording without the lock: error %v, want ErrConflict", err)
	}
	op := openIngressOp(t, s, "apply")
	for _, bad := range []AccessRevocation{{"", "app-a"}, {"acct", ""}, {"acct", "app/a"}, {"acct", "app\x00a"}, {"acct", strings.Repeat("a", 65)}} {
		if err := s.RequireAccessRevocations(ctx, op.ID, []AccessRevocation{a, bad}); err == nil {
			t.Errorf("revocation %q accepted", bad)
		}
	}
	want()
	for range 2 {
		if err := s.RequireAccessRevocations(ctx, op.ID, []AccessRevocation{elsewhere, b, a}); err != nil {
			t.Fatal(err)
		}
	}
	want(a, b, elsewhere)
	if err := s.CompleteAccessRevocation(ctx, "missing", a); !errors.Is(err, ErrConflict) {
		t.Errorf("completing without the lock: error %v, want ErrConflict", err)
	}
	for range 2 {
		if err := s.CompleteAccessRevocation(ctx, op.ID, a); err != nil {
			t.Fatal(err)
		}
	}
	want(b, elsewhere)
	if err := s.SetAccessGuard(ctx, op.ID, AccessGuard{"acct", "tunnel-1", "api.example.com", "fixture", "aud-1"}); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "snapshot.db")
	if _, err := s.Snapshot(ctx, copied); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", copied)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n, guards int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM ingress_access_revocations WHERE environment='test'), (SELECT count(*) FROM ingress_access_guards WHERE environment='test' AND audience='aud-1')`).Scan(&n, &guards); err != nil || n != 2 || guards != 1 {
		t.Errorf("snapshot holds %d revocations and %d guards, error %v, want 2 and 1", n, guards, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"other", "test"} {
		if s, err = Open(dir, key, env); err != nil {
			t.Fatal(err)
		}
		if env == "other" {
			want()
		} else {
			want(b, elsewhere)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAccessGuardState checks that a remembered guard needs the lock, replaces its whole pair, belongs to exactly one
// environment, account and tunnel, and survives clearing the ingress without counting as outstanding work.
func TestAccessGuardState(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := t.Context()
	want := func(tunnel string, guards ...AccessGuard) {
		t.Helper()
		if got, err := s.AccessGuards(ctx, "acct", tunnel); err != nil || !slices.Equal(got, guards) {
			t.Fatalf("guards of %s = %+v, error %v, want %+v", tunnel, got, err, guards)
		}
	}
	api := AccessGuard{"acct", "tunnel-1", "api.example.com", "fixture", "aud-1"}
	if err := s.SetAccessGuard(ctx, "missing", api); !errors.Is(err, ErrConflict) {
		t.Errorf("recording without the lock: error %v, want ErrConflict", err)
	}
	op := openIngressOp(t, s, "apply")
	if err := s.SetIngress(ctx, op.ID, IngressState{AccountID: "acct", APITokenSecret: "CF", TunnelID: "tunnel-1", TunnelName: "demo-test"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []AccessGuard{
		{"", "tunnel-1", "api.example.com", "fixture", "aud-1"}, {"acct", "", "api.example.com", "fixture", "aud-1"}, {"acct", "tunnel-1", "", "fixture", "aud-1"},
		{"acct", "tunnel-1", "api.example.com", "", "aud-1"}, {"acct", "tunnel-1", "api.example.com", "fixture", ""}, {"acct", "tunnel-1", "api.example.com", "fixture", "aud 1"},
	} {
		if err := s.SetAccessGuard(ctx, op.ID, bad); err == nil {
			t.Errorf("guard %q accepted", bad)
		}
	}
	want("tunnel-1")
	replaced, web, elsewhere := api, api, api
	replaced.TeamName, replaced.Audience = "renamed", "aud-2"
	web.Hostname, elsewhere.TunnelID = "web.example.com", "tunnel-2"
	for _, g := range []AccessGuard{web, api, elsewhere, replaced} {
		if err := s.SetAccessGuard(ctx, op.ID, g); err != nil {
			t.Fatal(err)
		}
	}
	want("tunnel-1", replaced, web)
	want("tunnel-2", elsewhere)
	if got, err := s.CloudflareAccessOutstanding(ctx); err != nil || got {
		t.Errorf("outstanding with only guards = %v, error %v", got, err)
	}
	if err := s.ClearIngress(ctx, op.ID); err != nil {
		t.Errorf("clearing the ingress with only guards: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"other", "test"} {
		var err error
		if s, err = Open(dir, key, env); err != nil {
			t.Fatal(err)
		}
		if env == "other" {
			want("tunnel-1")
		} else {
			want("tunnel-1", replaced, web)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A publication that turns a public hostname protected records the protected intent before its Access writes. When it
// fails before any application exists, the intent outlives the operation and a restart even though the previous public
// route row still stands.
func TestAccessIntentSurvivesFailedPublication(t *testing.T) {
	s, dir, key := testStore(t)
	ctx := t.Context()
	route := IngressRoute{Hostname: "api.example.com", App: "api", Role: "web", Service: "http://demo-test-api-web:8080", ZoneID: "zone-1", DNSRecordID: "record-1", RouteCreated: true, DNSCreated: true}
	public := openIngressOp(t, s, "public")
	if err := s.SetIngress(ctx, public.ID, IngressState{AccountID: "acct", APITokenSecret: "CF", TunnelID: "t", TunnelName: "demo-test", DNS: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAccessIntents(ctx, public.ID, []AccessIntent{{Hostname: route.Hostname, App: "api", Role: "web"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIngressRoute(ctx, public.ID, route); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, public.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	protect, _, err := s.Admit(ctx, Admission{RequestID: "protect", ActorID: "admin", ActorName: "ops", Remote: "192.0.2.7", Kind: "deploy", App: "api", PublicRequest: []byte(`{"app":"api"}`)})
	if err != nil {
		t.Fatal(err)
	}
	protected := AccessIntent{Hostname: route.Hostname, App: "api", Role: "web", Policy: "family"}
	if err = s.SetAccessIntents(ctx, protect.ID, []AccessIntent{protected}); err != nil {
		t.Fatal(err)
	}
	// The application create failed: the release stays, the environment stays protected, and no Access row was written.
	if err = s.Finish(ctx, protect.ID, Outcome{State: "failed", Protected: true, Public: reason.RecordOf(reason.Fixed(reason.AccessUpdateFailed), reason.Fixed(reason.IngressAccess)),
		Release: &Release{App: "api", Manifest: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	wantAccessRows(t, reopened, []AccessIntent{protected}, nil, nil)
	if routes, err := reopened.IngressRoutes(ctx, ""); err != nil || !reflect.DeepEqual(routes, []IngressRoute{route}) {
		t.Errorf("routes = %+v, error %v, want the previous public route", routes, err)
	}
	if p, err := reopened.Protected(ctx); err != nil || !p {
		t.Errorf("protected = %v, error %v, want the failed release's protection kept", p, err)
	}
	if r, err := reopened.Applied(ctx, "api"); err != nil || r.OperationID != protect.ID {
		t.Errorf("applied release %+v, error %v, want the failed operation's release", r, err)
	}
}

func TestAccessIntentChangesOnlyPlannedHosts(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	op := openIngressOp(t, s, "apply")
	a := AccessIntent{Hostname: "a.example.com", App: "api", Role: "web", Policy: "family"}
	b := AccessIntent{Hostname: "b.example.com", App: "api", Role: "web", Policy: "friends"}
	c := AccessIntent{Hostname: "c.example.com", App: "admin", Role: "web", Policy: "family"}
	if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{c, a, b}); err != nil {
		t.Fatal(err)
	}
	// A deployment of api that makes a public plans only a.
	publicA := AccessIntent{Hostname: a.Hostname, App: a.App, Role: a.Role}
	if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{publicA}); err != nil {
		t.Fatal(err)
	}
	wantAccessRows(t, s, []AccessIntent{publicA, b, c}, nil, nil)
	if got, err := s.AccessIntents(ctx, "api"); err != nil || !reflect.DeepEqual(got, []AccessIntent{publicA, b}) {
		t.Errorf("api intents = %+v, error %v", got, err)
	}
	if got, err := s.AccessIntents(ctx, "admin"); err != nil || !reflect.DeepEqual(got, []AccessIntent{c}) {
		t.Errorf("admin intents = %+v, error %v", got, err)
	}
	// Omission removes nothing. Removing a hostname takes its own deletion, which touches no other hostname.
	if err := s.SetAccessIntents(ctx, op.ID, nil); err != nil {
		t.Fatal(err)
	}
	wantAccessRows(t, s, []AccessIntent{publicA, b, c}, nil, nil)
	for range 2 {
		if err := s.DeleteAccessIntent(ctx, op.ID, b.Hostname); err != nil {
			t.Fatal(err)
		}
		wantAccessRows(t, s, []AccessIntent{publicA, c}, nil, nil)
	}
}

// Deleting route rows leaves the Access rows that cleanup still needs. ClearIngress refuses to drop outstanding Access
// work and, once cleanup is done, clears the remaining public intents with the ingress.
func TestAccessStateSurvivesRouteRemoval(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	op := openIngressOp(t, s, "apply")
	if err := s.SetIngress(ctx, op.ID, IngressState{AccountID: "acct", APITokenSecret: "CF", TunnelID: "t", TunnelName: "demo-test", AccessSession: "168h"}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []IngressRoute{
		{Hostname: "api.example.com", App: "api", Role: "web", Service: "http://svc:8080", ZoneID: "z", RouteCreated: true},
		{Hostname: "admin.example.com", App: "admin", Role: "web", Service: "http://svc:9000", ZoneID: "z", RouteCreated: true},
		{Hostname: "public.example.com", App: "api", Role: "web", Service: "http://svc:8080", ZoneID: "z", RouteCreated: true},
	} {
		if err := s.SetIngressRoute(ctx, op.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	policy := AccessPolicy{AccountID: "acct", Name: "family", PolicyID: "policy-family", Created: true}
	apiApp, adminApp := protectedApp("api.example.com", "api", "family"), protectedApp("admin.example.com", "admin", "family")
	apiIntent := AccessIntent{Hostname: "api.example.com", App: "api", Role: "web", Policy: "family"}
	adminIntent := AccessIntent{Hostname: "admin.example.com", App: "admin", Role: "web", Policy: "family"}
	publicIntent := AccessIntent{Hostname: "public.example.com", App: "api", Role: "web"}
	if err := s.SetAccessPolicy(ctx, op.ID, policy); err != nil {
		t.Fatal(err)
	}
	for _, a := range []AccessApplication{apiApp, adminApp} {
		if err := s.SetAccessApplication(ctx, op.ID, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{apiIntent, adminIntent, publicIntent}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteIngressRoute(ctx, op.ID, "api.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.ForgetIngressRoutes(ctx, op.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	intents := []AccessIntent{adminIntent, apiIntent, publicIntent}
	wantAccessRows(t, s, intents, []AccessApplication{adminApp, apiApp}, []AccessPolicy{policy})

	refuses := func(step string) {
		t.Helper()
		if err := s.ClearIngress(ctx, op.ID); err == nil {
			t.Fatalf("%s: ClearIngress accepted outstanding Access work", step)
		}
		if st, err := s.Ingress(ctx); err != nil || st.AccessSession != "168h" {
			t.Fatalf("%s: ingress after a refused clear %+v, error %v", step, st, err)
		}
	}
	refuses("two applications, a policy and two protected intents")
	wantAccessRows(t, s, intents, []AccessApplication{adminApp, apiApp}, []AccessPolicy{policy})
	for _, step := range []struct {
		name   string
		delete func() error
	}{
		{"api application deleted", func() error { return s.DeleteAccessApplication(ctx, op.ID, apiApp.Hostname) }},
		{"admin application deleted", func() error { return s.DeleteAccessApplication(ctx, op.ID, adminApp.Hostname) }},
		{"policy deleted", func() error { return s.DeleteAccessPolicy(ctx, op.ID, policy.Name) }},
		{"api intent settled", func() error { return s.DeleteAccessIntent(ctx, op.ID, apiIntent.Hostname) }},
	} {
		if err := step.delete(); err != nil {
			t.Fatal(err)
		}
		refuses(step.name)
	}
	if err := s.DeleteAccessIntent(ctx, op.ID, adminIntent.Hostname); err != nil {
		t.Fatal(err)
	}
	wantAccessRows(t, s, []AccessIntent{publicIntent}, nil, nil)
	// With no protected intent left, an application or a policy alone still blocks the clear.
	strayApp := protectedApp("gone.example.com", "api", "family")
	if err := s.SetAccessApplication(ctx, op.ID, strayApp); err != nil {
		t.Fatal(err)
	}
	refuses("only an application, with public intents")
	wantAccessRows(t, s, []AccessIntent{publicIntent}, []AccessApplication{strayApp}, nil)
	if err := s.DeleteAccessApplication(ctx, op.ID, strayApp.Hostname); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAccessPolicy(ctx, op.ID, policy); err != nil {
		t.Fatal(err)
	}
	refuses("only a policy, with public intents")
	wantAccessRows(t, s, []AccessIntent{publicIntent}, nil, []AccessPolicy{policy})
	if err := s.DeleteAccessPolicy(ctx, op.ID, policy.Name); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearIngress(ctx, op.ID); err != nil {
		t.Fatalf("clear after cleanup: %v", err)
	}
	if _, err := s.Ingress(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ingress after clear: %v", err)
	}
	wantAccessRows(t, s, nil, nil, nil)
}

// Access rows written to an upgraded store replace earlier rows for the same keys, survive reopening, and writing them
// again changes nothing. A failed upgrade leaves the v33 state as it was, and a later open completes it.
func TestAccessStateSurvivesReopenAndRetry(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v33.sql")
	ctx := t.Context()
	raw := func(q string) {
		t.Helper()
		db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.ExecContext(ctx, q)
		if closeErr := db.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	inspect := func() (version int, schema []string) {
		t.Helper()
		db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err = db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
			t.Fatal(err)
		}
		rows, err := db.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var q string
			if err = rows.Scan(&q); err != nil {
				t.Fatal(err)
			}
			schema = append(schema, q)
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		return version, schema
	}
	raw(`INSERT INTO ingress_routes VALUES('test','api.example.com','api','web','http://svc:8080','z','r',1,1,'')`)
	// SQLite cannot add a column to a view, so step 34 fails on this ingress after bootstrap and the earlier steps ran.
	raw(`DROP TABLE ingress; CREATE VIEW ingress AS SELECT 'test' AS environment`)
	beforeVersion, beforeSchema := inspect()
	if s, err := Open(dir, keyFile, "test"); err == nil {
		s.Close()
		t.Fatal("the upgrade succeeded over an ingress view")
	}
	if version, schema := inspect(); version != 33 || !slices.Equal(schema, beforeSchema) || beforeVersion != 33 {
		t.Fatalf("after a failed upgrade: schema %d and objects changed %v, want the v33 state untouched", version, !slices.Equal(schema, beforeSchema))
	}
	raw(`DROP VIEW ingress; CREATE TABLE ingress (environment TEXT PRIMARY KEY, account_id TEXT NOT NULL, api_token_secret TEXT NOT NULL, tunnel_id TEXT NOT NULL, tunnel_name TEXT NOT NULL, dns INTEGER NOT NULL, updated INTEGER NOT NULL);
		INSERT INTO ingress VALUES('test','acct','CF','t','demo-test',1,5000)`)

	s, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatalf("retrying the upgrade: %v", err)
	}
	op := openIngressOp(t, s, "apply")
	st := IngressState{AccountID: "acct", APITokenSecret: "CF", TunnelID: "t", TunnelName: "demo-test", DNS: true, AccessSession: "0s", Updated: time.UnixMilli(7000).UTC()}
	policy := AccessPolicy{AccountID: "acct", Name: "family", PolicyID: "policy-family", Created: true}
	adopted := AccessPolicy{AccountID: "acct", Name: "team", PolicyID: "policy-team"}
	app := protectedApp("api.example.com", "api", "family")
	intents := []AccessIntent{{Hostname: "api.example.com", App: "api", Role: "web", Policy: "family"}, {Hostname: "www.example.com", App: "site", Role: "web"}}
	// The same keys first hold an adopted application and an earlier policy; the writes below replace every value.
	earlierApp := app
	earlierApp.AppID, earlierApp.Audience, earlierApp.Created = "app-adopted", "aud-adopted", false
	earlierPolicy := AccessPolicy{AccountID: "acct", Name: "family", PolicyID: "policy-earlier"}
	if err = s.SetAccessApplication(ctx, op.ID, earlierApp); err != nil {
		t.Fatal(err)
	}
	if err = s.SetAccessPolicy(ctx, op.ID, earlierPolicy); err != nil {
		t.Fatal(err)
	}
	wantAccessRows(t, s, nil, []AccessApplication{earlierApp}, []AccessPolicy{earlierPolicy})
	for range 2 {
		if err = s.SetIngress(ctx, op.ID, st); err != nil {
			t.Fatal(err)
		}
		for _, p := range []AccessPolicy{policy, adopted} {
			if err = s.SetAccessPolicy(ctx, op.ID, p); err != nil {
				t.Fatal(err)
			}
		}
		if err = s.SetAccessApplication(ctx, op.ID, app); err != nil {
			t.Fatal(err)
		}
		if err = s.SetAccessIntents(ctx, op.ID, intents); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	upgradedVersion, upgradedSchema := inspect()
	if upgradedVersion != schemaVersion {
		t.Fatalf("upgraded schema %d, want %d", upgradedVersion, schemaVersion)
	}
	reopened, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if version, schema := inspect(); version != upgradedVersion || !slices.Equal(schema, upgradedSchema) {
		t.Errorf("reopening changed the schema: version %d, objects changed %v", version, !slices.Equal(schema, upgradedSchema))
	}
	wantAccessRows(t, reopened, intents, []AccessApplication{app}, []AccessPolicy{policy, adopted})
	if got, err := reopened.Ingress(ctx); err != nil || got != st {
		t.Errorf("ingress = %+v, error %v, want %+v", got, err, st)
	}
	if routes, err := reopened.IngressRoutes(ctx, ""); err != nil || len(routes) != 1 || routes[0].Hostname != "api.example.com" {
		t.Errorf("routes = %+v, error %v, want the route from before the failed upgrade", routes, err)
	}
	// An identical retry after the restart keeps the replacement values.
	retry := openIngressOp(t, reopened, "retry")
	if err = reopened.SetAccessApplication(ctx, retry.ID, app); err != nil {
		t.Fatal(err)
	}
	if err = reopened.SetAccessPolicy(ctx, retry.ID, policy); err != nil {
		t.Fatal(err)
	}
	wantAccessRows(t, reopened, intents, []AccessApplication{app}, []AccessPolicy{policy, adopted})
}

func TestCloudflareAccessOutstanding(t *testing.T) {
	ctx := t.Context()
	s, dir, key := testStore(t)

	want := func(label string, store *Store, exp bool) {
		t.Helper()
		got, err := store.CloudflareAccessOutstanding(ctx)
		if err != nil {
			t.Fatalf("%s: CloudflareAccessOutstanding: %v", label, err)
		}
		if got != exp {
			t.Fatalf("%s: CloudflareAccessOutstanding = %v, want %v", label, got, exp)
		}
	}

	want("empty store", s, false)

	op := openIngressOp(t, s, "public-intent")
	if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{{Hostname: "pub.example.com", App: "web", Role: "web", Policy: ""}}); err != nil {
		t.Fatal(err)
	}
	want("empty public intent alone", s, false)

	if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{{Hostname: "priv.example.com", App: "web", Role: "web", Policy: "family"}}); err != nil {
		t.Fatal(err)
	}
	want("protected intent", s, true)

	// Reopen the same database for a different environment to confirm isolation.
	if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := Open(dir, key, "other")
	if err != nil {
		t.Fatal(err)
	}
	want("other env isolated from protected intent", other, false)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(dir, key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	op2 := openIngressOp(t, s, "cleanup-and-rows")

	if err := s.DeleteAccessIntent(ctx, op2.ID, "priv.example.com"); err != nil {
		t.Fatal(err)
	}
	want("cleared protected intent", s, false)

	if err := s.SetAccessApplication(ctx, op2.ID, protectedApp("priv.example.com", "web", "family")); err != nil {
		t.Fatal(err)
	}
	want("application row", s, true)
	if err := s.DeleteAccessApplication(ctx, op2.ID, "priv.example.com"); err != nil {
		t.Fatal(err)
	}
	want("cleared application row", s, false)

	if err := s.SetAccessPolicy(ctx, op2.ID, AccessPolicy{AccountID: "acct", Name: "family", PolicyID: "pol-1", Created: true}); err != nil {
		t.Fatal(err)
	}
	want("policy row", s, true)
	if err := s.DeleteAccessPolicy(ctx, op2.ID, "family"); err != nil {
		t.Fatal(err)
	}
	want("cleared policy row", s, false)
}

func TestCloudflareAccessDisconnectProtectsOutstandingState(t *testing.T) {
	ctx := t.Context()

	installAccessToken := func(t *testing.T, s *Store) {
		t.Helper()
		pol := cloudflare.CredentialPolicy{
			AccountID: "acct-1",
			Policies: []cloudflare.Policy{{
				Resource: "com.cloudflare.api.account.acct-1",
				GroupIDs: []string{"10000000000000000000000000000001", "10000000000000000000000000000004", "10000000000000000000000000000006"},
			}},
		}
		if err := s.InstallCloudflareCredential(ctx, Actor{ID: "admin", Name: "Alice"}, CloudflareChange{
			SecretName:       "CF_TOKEN",
			ExpectedRevision: 0,
			AttemptID:        "att-install-access-1",
			Candidate: CloudflareToken{
				ID:                "tok-access-1",
				Name:              "kedgr-test-access",
				AccountID:         "acct-1",
				ClientID:          "client-1",
				CreatedByKedgr:    true,
				AccessPermissions: true,
				Policy:            pol,
				PolicyHash:        pol.Hash(),
				CreatedAt:         time.Now().UTC(),
			},
		}, []byte("secret-access-token")); err != nil {
			t.Fatalf("InstallCloudflareCredential: %v", err)
		}
	}

	cases := []struct {
		name     string
		seed     func(t *testing.T, s *Store, opID string)
		wantPart string
		forbid   string
	}{
		{
			name: "prepublication protected intent blocks detach without committed routes",
			seed: func(t *testing.T, s *Store, opID string) {
				if err := s.SetAccessIntents(ctx, opID, []AccessIntent{
					{Hostname: "secret-admin.example.com", App: "web", Role: "main", Policy: "secret-team"},
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantPart: "1 protected Access intent",
			forbid:   "secret-admin.example.com",
		},
		{
			name: "owned Access application blocks detach",
			seed: func(t *testing.T, s *Store, opID string) {
				if err := s.SetAccessApplication(ctx, opID, protectedApp("secret-app.example.com", "web", "secret-team")); err != nil {
					t.Fatal(err)
				}
			},
			wantPart: "1 Access application",
			forbid:   "secret-app.example.com",
		},
		{
			name: "owned Access policy blocks detach",
			seed: func(t *testing.T, s *Store, opID string) {
				if err := s.SetAccessPolicy(ctx, opID, AccessPolicy{AccountID: "acct-1", Name: "secret-policy", PolicyID: "pol-secret-1", Created: true}); err != nil {
					t.Fatal(err)
				}
			},
			wantPart: "1 Access policy",
			forbid:   "secret-policy",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := testStore(t)
			installAccessToken(t, s)
			op := openIngressOp(t, s, "seed-"+tc.name)
			tc.seed(t, s, op.ID)
			if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}

			err := s.DetachCloudflareCredential(ctx, Actor{ID: "admin", Name: "Alice"}, 1, "att-detach-blocked-1")
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("DetachCloudflareCredential = %v, want ErrConflict", err)
			}
			if !strings.Contains(err.Error(), tc.wantPart) {
				t.Fatalf("detach error %q missing %q", err.Error(), tc.wantPart)
			}
			if strings.Contains(err.Error(), tc.forbid) {
				t.Fatalf("detach error %q leaked provider/hostname value %q", err.Error(), tc.forbid)
			}
			// Credential and secret value stay intact.
			cred, cErr := s.CloudflareCredential(ctx)
			if cErr != nil || cred.Current == nil || cred.Current.ID != "tok-access-1" || cred.Previous != nil {
				t.Fatalf("blocked detach mutated credential state: %+v err=%v", cred, cErr)
			}
		})
	}

	t.Run("empty public intent alone does not block detach", func(t *testing.T) {
		s, _, _ := testStore(t)
		installAccessToken(t, s)
		op := openIngressOp(t, s, "seed-public-only")
		if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{
			{Hostname: "public.example.com", App: "web", Role: "main", Policy: ""},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}

		if err := s.DetachCloudflareCredential(ctx, Actor{ID: "admin", Name: "Alice"}, 1, "att-detach-public-ok"); err != nil {
			t.Fatalf("DetachCloudflareCredential with empty public intent = %v, want nil", err)
		}
		cred, err := s.CloudflareCredential(ctx)
		if err != nil || cred.Current != nil || cred.Previous == nil || cred.Previous.ID != "tok-access-1" {
			t.Fatalf("unexpected credential state after detach: %+v err=%v", cred, err)
		}
	})
}

func TestAccessOutstandingSharedAcrossClearIngressInstallDetachAndStatus(t *testing.T) {
	ctx := t.Context()

	cases := []struct {
		name      string
		seed      func(t *testing.T, s *Store, opID string)
		wantBlock bool
		wantSum   string
	}{
		{
			name: "empty public intent only allows all operations",
			seed: func(t *testing.T, s *Store, opID string) {
				_ = s.SetAccessIntents(ctx, opID, []AccessIntent{{Hostname: "pub.example.com", App: "web", Role: "web", Policy: ""}})
			},
			wantBlock: false,
			wantSum:   "",
		},
		{
			name: "protected intent blocks all operations consistently",
			seed: func(t *testing.T, s *Store, opID string) {
				_ = s.SetAccessIntents(ctx, opID, []AccessIntent{{Hostname: "priv.example.com", App: "web", Role: "web", Policy: "team"}})
			},
			wantBlock: true,
			wantSum:   "1 protected Access intent",
		},
		{
			name: "owned app and policy block all operations consistently",
			seed: func(t *testing.T, s *Store, opID string) {
				_ = s.SetAccessApplication(ctx, opID, protectedApp("priv.example.com", "web", "team"))
				_ = s.SetAccessPolicy(ctx, opID, AccessPolicy{AccountID: "acct-1", Name: "team", PolicyID: "pol-1", Created: true})
			},
			wantBlock: true,
			wantSum:   "1 Access application, 1 Access policy",
		},
		{
			name: "owed token revocations alone block all operations consistently",
			seed: func(t *testing.T, s *Store, opID string) {
				if err := s.RequireAccessRevocations(ctx, opID, []AccessRevocation{{"acct-1", "app-1"}, {"acct-1", "app-2"}}); err != nil {
					t.Fatal(err)
				}
			},
			wantBlock: true,
			wantSum:   "2 Access token revocations",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := testStore(t)
			pol := cloudflare.CredentialPolicy{
				AccountID: "acct-1",
				Policies:  []cloudflare.Policy{{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"10000000000000000000000000000001"}}},
			}
			if err := s.InstallCloudflareCredential(ctx, Actor{ID: "admin", Name: "Alice"}, CloudflareChange{
				SecretName: "CF_TOKEN", ExpectedRevision: 0, AttemptID: "att-shared-init",
				Candidate: CloudflareToken{ID: "tok-1", Name: "kedgr-1", AccountID: "acct-1", ClientID: "c1", CreatedByKedgr: true, AccessPermissions: true, Policy: pol, PolicyHash: pol.Hash(), CreatedAt: time.Now().UTC()},
			}, []byte("secret-1")); err != nil {
				t.Fatal(err)
			}

			op := openIngressOp(t, s, "seed-shared")
			if err := s.SetIngress(ctx, op.ID, IngressState{AccountID: "acct-1", APITokenSecret: "CF_TOKEN", TunnelID: "tun-1", TunnelName: "demo"}); err != nil {
				t.Fatal(err)
			}
			tc.seed(t, s, op.ID)

			// 1. ClearIngress uses accessOutstanding -> same decision.
			clearErr := s.ClearIngress(ctx, op.ID)
			if tc.wantBlock && !errors.Is(clearErr, errAccessOutstanding) {
				t.Fatalf("ClearIngress = %v, want errAccessOutstanding", clearErr)
			}
			if !tc.wantBlock && clearErr != nil {
				t.Fatalf("ClearIngress = %v, want nil", clearErr)
			}
			if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}

			// 2. Status helpers agree.
			outBool, err := s.CloudflareAccessOutstanding(ctx)
			if err != nil || outBool != tc.wantBlock {
				t.Fatalf("CloudflareAccessOutstanding = %v (%v), want %v", outBool, err, tc.wantBlock)
			}
			outSum, err := s.CloudflareAccessOutstandingSummary(ctx)
			if err != nil || outSum != tc.wantSum {
				t.Fatalf("CloudflareAccessOutstandingSummary = %q (%v), want %q", outSum, err, tc.wantSum)
			}

			// 3. Permission reduction agrees.
			redErr := s.InstallCloudflareCredential(ctx, Actor{ID: "admin", Name: "Alice"}, CloudflareChange{
				SecretName: "CF_TOKEN", ExpectedRevision: 1, AttemptID: "att-shared-red",
				Candidate: CloudflareToken{ID: "tok-2", Name: "kedgr-2", AccountID: "acct-1", ClientID: "c1", CreatedByKedgr: true, AccessPermissions: false, Policy: pol, PolicyHash: pol.Hash(), CreatedAt: time.Now().UTC()},
			}, []byte("secret-2"))
			if tc.wantBlock && (!errors.Is(redErr, ErrCloudflareAccessPermissionsMissing) || !strings.Contains(redErr.Error(), tc.wantSum)) {
				t.Fatalf("reduction = %v, want ErrCloudflareAccessPermissionsMissing with %q", redErr, tc.wantSum)
			}
			if !tc.wantBlock && redErr != nil {
				t.Fatalf("reduction = %v, want nil", redErr)
			}
		})
	}
}
