package deploy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// owedIDs is the applications the environment still owes a revocation, which must all be in the fixture's account.
func owedIDs(t *testing.T, s *state.Store) []string {
	t.Helper()
	rows, err := s.AccessRevocations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		if r.AccountID != ingressAccount {
			t.Errorf("revocation owed in account %s", r.AccountID)
		}
		out = append(out, r.AppID)
	}
	return out
}

// statusProblems is the problems ingress status reports.
func statusProblems(t *testing.T, f *ingressFixture) []string {
	t.Helper()
	st, err := f.ctrl.IngressStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return st.Problems
}

// refuseRevocation makes Cloudflare refuse to revoke the tokens of application id.
func refuseRevocation(f *ingressFixture, id string) {
	f.cf.FailRequests("POST", "/accounts/"+ingressAccount+"/access/apps/"+id+"/revoke_tokens", http.StatusInternalServerError)
}

// threeApps is api, other and web behind one family policy with the given members, JSON strings.
func threeApps(t *testing.T, emails string) manifest.Manifest {
	return protectedManifest(t, accessDecl(`{"family":{"emails":[`+emails+`]}}`, ""),
		imageApp("api", "family", accessHost), imageApp("other", "family", accessUnrelated), imageApp("web", "family", accessSibling))
}

// owedRevocation narrows the policy three applications share while Cloudflare refuses the revocation of the middle one.
func owedRevocation(t *testing.T) (*ingressFixture, map[string]cloudflare.AccessApp) {
	t.Helper()
	f := newIngressFixture(t)
	seedApps(t, f.store, "api", "other", "web")
	f.applyIngress("apply", threeApps(t, `"a@example.com","b@example.com"`))
	apps := liveApps(t, f)
	refuseRevocation(f, apps[accessUnrelated].ID)
	config := f.cf.Config(f.tunnel().ID)
	n := writeCount(f)
	if op := applyAccess(f, "narrow", threeApps(t, `"a@example.com"`), false); op.State != "failed" || op.Err != errAccessRevoke.Text() {
		t.Fatalf("narrowing %s: %s, want the revocation refusal", op.State, op.Err)
	}
	want := []string{"policy_update:" + livePolicy(t, f, "family").ID, "revoke_tokens:" + apps[accessHost].ID, "injected_failure:HTTP 500", "revoke_tokens:" + apps[accessSibling].ID}
	if got := writeLog(f, n); !slices.Equal(got, want) {
		t.Errorf("narrowing wrote %q, want %q", got, want)
	}
	if got := f.cf.Config(f.tunnel().ID); !bytes.Equal(got, config) {
		t.Errorf("a failed revocation published routes: %s", got)
	}
	return f, apps
}

// TestAccessOwedRevocationIsRetried checks that the one application whose revocation failed is revoked by the next run
// that publishes, after a restart and with the policy already matching, and by no run after that.
func TestAccessOwedRevocationIsRetried(t *testing.T) {
	for name, run := range map[string]func(f *ingressFixture, id string, m manifest.Manifest){
		"ingress apply": func(f *ingressFixture, id string, m manifest.Manifest) { f.applyIngress(id, m) },
		"deploy":        func(f *ingressFixture, id string, m manifest.Manifest) { f.deployed(id, "api", apiFirst, m) },
	} {
		t.Run(name, func(t *testing.T) {
			f, apps := owedRevocation(t)
			narrowed := threeApps(t, `"a@example.com"`)
			f.restart()
			const problem = "1 Access application has sessions still to revoke after an access policy change; run ingress apply"
			if got := statusProblems(t, f); !slices.Contains(got, problem) {
				t.Errorf("status problems %q, want %q", got, problem)
			}
			if op := applyAccess(f, "still-refused", narrowed, false); op.State != "failed" || op.Err != errAccessRevoke.Text() {
				t.Errorf("a run Cloudflare still refuses %s: %s", op.State, op.Err)
			}
			f.cf.ClearFailures()
			n := writeCount(f)
			run(f, "retry", narrowed)
			if got, want := revocationsOf(writeLog(f, n)), []string{"revoke_tokens:" + apps[accessUnrelated].ID}; !slices.Equal(got, want) {
				t.Errorf("retry revoked %q, want %q", got, want)
			}
			if got := statusProblems(t, f); slices.Contains(got, problem) {
				t.Errorf("status problems after the retry %q", got)
			}
			n = writeCount(f)
			run(f, "again", narrowed)
			if got := writeLog(f, n); len(got) != 0 {
				t.Errorf("a run with nothing owed wrote %q", got)
			}
		})
	}
}

// TestAccessRefusedRevocationHoldsBackNoOther checks that an owed revocation Cloudflare still refuses does not keep a
// member removed from another policy, or that policy's sessions.
func TestAccessRefusedRevocationHoldsBackNoOther(t *testing.T) {
	f := newIngressFixture(t)
	seedApps(t, f.store, "api", "web")
	declare := func(family, ops string) manifest.Manifest {
		return protectedManifest(t, accessDecl(`{"family":{"emails":[`+family+`]},"ops":{"emails":[`+ops+`]}}`, ""),
			imageApp("api", "family", accessHost), imageApp("web", "ops", accessSibling))
	}
	f.applyIngress("apply", declare(`"a@example.com","b@example.com"`, `"c@example.com","d@example.com"`))
	apps, ops := liveApps(t, f), livePolicy(t, f, "ops")
	refuseRevocation(f, apps[accessHost].ID)
	if op := applyAccess(f, "narrow family", declare(`"a@example.com"`, `"c@example.com","d@example.com"`), false); op.State != "failed" || op.Err != errAccessRevoke.Text() {
		t.Fatalf("narrowing family %s: %s", op.State, op.Err)
	}
	n := writeCount(f)
	if op := applyAccess(f, "narrow ops", declare(`"a@example.com"`, `"c@example.com"`), false); op.State != "failed" || op.Err != errAccessRevoke.Text() {
		t.Fatalf("narrowing ops %s: %s", op.State, op.Err)
	}
	want := []string{"injected_failure:HTTP 500", "policy_update:" + ops.ID, "revoke_tokens:" + apps[accessSibling].ID}
	if got := writeLog(f, n); !slices.Equal(got, want) {
		t.Errorf("narrowing ops wrote %q, want %q", got, want)
	}
	if got := owedIDs(t, f.store); !slices.Equal(got, []string{apps[accessHost].ID}) {
		t.Errorf("still owed %q, want only %s", got, apps[accessHost].ID)
	}
}

// TestAccessRevocationIsRecordedBeforeTheWrite checks that the applications a narrowing or rebind reaches are recorded
// when the write leaves, and that a run which ends after Cloudflare accepted it, before any revocation, still owes them.
func TestAccessRevocationIsRecordedBeforeTheWrite(t *testing.T) {
	const both = `"a@example.com","b@example.com"`
	declare := func(t *testing.T, apiPolicy, family string) manifest.Manifest {
		return protectedManifest(t, accessDecl(`{"family":{"emails":[`+family+`]},"ops":{"emails":["a@example.com"]}}`, ""),
			imageApp("api", apiPolicy, accessHost), imageApp("web", "family", accessSibling))
	}
	for _, tc := range []struct {
		name           string
		policy, family string // of the run that takes access away
		kind           string // the item the write updates
		hosts          []string
	}{
		{"narrowed policy", "family", `"a@example.com"`, "policies", []string{accessHost, accessSibling}},
		{"rebound application", "ops", both, "apps", []string{accessHost}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			seedApps(t, f.store, "api", "web")
			f.applyIngress("apply", declare(t, "family", both))
			apps := liveApps(t, f)
			target := map[string]string{"policies": livePolicy(t, f, "family").ID, "apps": apps[accessHost].ID}[tc.kind]
			path := "/accounts/" + ingressAccount + "/access/" + tc.kind + "/" + target
			var want, revoked []string
			for _, h := range tc.hosts {
				want, revoked = append(want, apps[h].ID), append(revoked, "revoke_tokens:"+apps[h].ID)
			}
			var atWrite []state.AccessRevocation
			f.calls.watch(func(entry string) {
				if entry == "cloudflare PUT "+path {
					atWrite, _ = f.store.AccessRevocations(context.Background()) //nolint:errcheck // A failed read leaves the list empty, which fails the check below.
				}
			})
			// An answer for another object ends the run where a lost connection would: accepted, but not known to be.
			editAnswer(f, "PUT", path, func(r map[string]json.RawMessage) { r["id"] = json.RawMessage(`"another-object"`) })
			m := declare(t, tc.policy, tc.family)
			n := writeCount(f)
			if op := applyAccess(f, "cut short", m, false); op.State != "failed" || op.Err != errAccessUpdate.Text() {
				t.Fatalf("cut short run %s: %s", op.State, op.Err)
			}
			f.calls.watch(nil)
			f.calls.rewrite(nil)
			if got := revocationsOf(writeLog(f, n)); len(got) != 0 {
				t.Fatalf("the run cut short revoked %q", got)
			}
			var ids []string
			for _, r := range atWrite {
				ids = append(ids, r.AppID)
			}
			if !slices.Equal(ids, want) {
				t.Errorf("recorded when the write left %q, want %q", ids, want)
			}
			f.restart()
			n = writeCount(f)
			f.applyIngress("retry", m)
			if got := revocationsOf(writeLog(f, n)); !slices.Equal(got, revoked) {
				t.Errorf("retry revoked %q, want %q", got, revoked)
			}
			if got := owedIDs(t, f.store); len(got) != 0 {
				t.Errorf("still owed %q", got)
			}
		})
	}
}

// refuseInserts makes every later insert into table of the state in dir fail.
func refuseInserts(t *testing.T, dir, table string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), `CREATE TRIGGER refuse_`+table+` BEFORE INSERT ON `+table+` BEGIN SELECT RAISE(ABORT,'private write failure'); END`)
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
}

// TestAccessUnrecordedRevocationStopsTheNarrowing checks that a policy keeps its members when the revocations its
// narrowing needs cannot be recorded.
func TestAccessUnrecordedRevocationStopsTheNarrowing(t *testing.T) {
	dir := t.TempDir()
	f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
	seedApps(t, f.store, "api", "other", "web")
	f.applyIngress("apply", threeApps(t, `"a@example.com","b@example.com"`))
	refuseInserts(t, dir, "ingress_access_revocations")
	n := writeCount(f)
	if op := applyAccess(f, "narrow", threeApps(t, `"a@example.com"`), false); op.State != "failed" || op.Err != errIngressState.Text() {
		t.Fatalf("narrowing %s: %s, want the state refusal", op.State, op.Err)
	}
	if got := writeLog(f, n); len(got) != 0 {
		t.Errorf("the refused run wrote %q", got)
	}
}

// TestAccessOwedRevocationEndsWithItsApplication checks that an owed application is forgotten without a revocation only
// when a complete inventory no longer has it.
func TestAccessOwedRevocationEndsWithItsApplication(t *testing.T) {
	f, apps := owedRevocation(t)
	narrowed := threeApps(t, `"a@example.com"`)
	gone := apps[accessUnrelated].ID
	if err := f.api.DeleteAccessApp(t.Context(), ingressAccount, gone); err != nil {
		t.Fatal(err)
	}
	f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/access/apps", http.StatusInternalServerError)
	if op := applyAccess(f, "unreadable", narrowed, false); op.State != "failed" || op.Err != errAccessUnavailable.Text() {
		t.Fatalf("apply without an inventory %s: %s", op.State, op.Err)
	}
	if got := owedIDs(t, f.store); !slices.Equal(got, []string{gone}) {
		t.Errorf("owed after a failed inventory %q, want %s", got, gone)
	}
	f.cf.ClearFailures()
	n := writeCount(f)
	f.applyIngress("complete", narrowed)
	if got := revocationsOf(writeLog(f, n)); len(got) != 0 {
		t.Errorf("revoked %q", got)
	}
	if got := owedIDs(t, f.store); len(got) != 0 {
		t.Errorf("still owed %q", got)
	}
}

// TestAccessOwedRevocationDoesNotBlockRemoval checks that apps, managed ingress and the whole environment can be removed
// while Cloudflare refuses every revocation: deleting an application settles what it owed, and removing one app leaves
// what the others owe.
func TestAccessOwedRevocationDoesNotBlockRemoval(t *testing.T) {
	setup := func(t *testing.T) (*ingressFixture, map[string]cloudflare.AccessApp) {
		f := newIngressFixture(t)
		docker := &destroyDocker{volumeDocker: &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}, bound: f.bound}
		f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
		f.applyIngress("ingress", ingressManifest(t, ""))
		wide := sharedManifest(t, `"a@example.com","b@example.com"`, "")
		f.deployed("api", "api", apiFirst, wide)
		f.deployed("web", "web", apiFirst, wide)
		f.cf.FailRequests("POST", "/accounts/"+ingressAccount+"/access/apps", http.StatusInternalServerError)
		if op := applyAccess(f, "narrow", sharedManifest(t, `"a@example.com"`, ""), false); op.State != "failed" || op.Err != errAccessRevoke.Text() {
			t.Fatalf("narrowing %s: %s", op.State, op.Err)
		}
		apps := liveApps(t, f)
		if got := owedIDs(t, f.store); !slices.Equal(got, []string{apps[accessHost].ID, apps[accessSibling].ID}) {
			t.Fatalf("owed %q, want both applications", got)
		}
		return f, apps
	}
	settled := func(t *testing.T, f *ingressFixture) {
		t.Helper()
		if got := owedIDs(t, f.store); len(got) != 0 {
			t.Errorf("still owed %q", got)
		}
		if ids := liveAppIDs(t, f); len(ids) != 0 {
			t.Errorf("applications left: %q", ids)
		}
	}
	t.Run("one app, then managed ingress", func(t *testing.T) {
		f, apps := setup(t)
		f.cf.FailRequests("DELETE", "/accounts/"+ingressAccount+"/access/apps", http.StatusInternalServerError)
		if op := f.removeApp("refused", "api"); op.State != "failed" || op.Err != errAccessUpdate.Text() {
			t.Fatalf("removal with a refused deletion %s: %s", op.State, op.Err)
		}
		if got := owedIDs(t, f.store); len(got) != 2 {
			t.Errorf("owed after a refused deletion %q, want both", got)
		}
		f.cf.FailRequests("DELETE", "/accounts/"+ingressAccount+"/access/apps", 0)
		if op := f.removeApp("remove", "api"); op.State != "succeeded" {
			t.Fatalf("removal %s: %s", op.State, op.Err)
		}
		if got := owedIDs(t, f.store); !slices.Equal(got, []string{apps[accessSibling].ID}) {
			t.Errorf("owed after the removal %q, want web's", got)
		}
		if op := applyAccess(f, "remove-ingress", plainManifest(t), false); op.State != "succeeded" {
			t.Fatalf("ingress removal %s: %s", op.State, op.Err)
		}
		settled(t, f)
	})
	t.Run("destroy", func(t *testing.T) {
		f, _ := setup(t)
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "destroy", Kind: "destroy", Confirm: f.ctrl.id().String()}}); op.State != "succeeded" {
			t.Fatalf("destroy %s: %s", op.State, op.Err)
		}
		settled(t, f)
	})
}

// owe records exactly ids as the applications an earlier operation still owed a revocation.
func (w *accessWorld) owe(ids ...string) {
	w.t.Helper()
	ctx := w.t.Context()
	w.seeds++
	op, _, err := w.f.store.Admit(ctx, state.Admission{RequestID: "owe-" + strings.Repeat("x", w.seeds), ActorID: "admin", Kind: "ingress", App: "ingress", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		w.t.Fatal(err)
	}
	old, err := w.f.store.AccessRevocations(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, r := range old {
		if err = w.f.store.CompleteAccessRevocation(ctx, op.ID, r); err != nil {
			w.t.Fatal(err)
		}
	}
	var rows []state.AccessRevocation
	for _, id := range ids {
		rows = append(rows, state.AccessRevocation{AccountID: ingressAccount, AppID: id})
	}
	if err = w.f.store.RequireAccessRevocations(ctx, op.ID, rows); err != nil {
		w.t.Fatal(err)
	}
	if err = w.f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		w.t.Fatal(err)
	}
}

// TestAccessOwedRevocationShowsInPlans checks what a preview says of an owed revocation and that its digest, which a held
// approval compares, tells one owed application from another under the same hostname.
func TestAccessOwedRevocationShowsInPlans(t *testing.T) {
	const retried = ": users will log in again; an earlier run did not finish revoking their sessions"
	const fresh = ": users will log in again after the access policy changes"
	const forgotten = "an Access application with sessions still to revoke is no longer in Cloudflare; Kedgr forgets the revocation"
	w, family, apiA, webA, _ := sharedFamily(t, emailRule("a@example.com"), emailRule("b@example.com"))
	below := w.app(cloudflare.AccessName(ingressID, "app", accessSibling), accessSibling+"/admin", "168h", family.ID)
	other := manifest.AccessPolicy{Emails: []string{"x@example.com"}}
	kept := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com", "b@example.com"}}, "other": other})
	narrowed := accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}, "other": other})
	wants := []RouteWant{protectedWant(accessHost, "api", "family"), protectedWant(accessSibling, "web", "family"), protectedWant(accessUnrelated, "other", "other")}
	digests := map[string]string{}
	for _, tc := range []struct {
		name   string
		access *manifest.CloudflareAccess
		owed   []string
		notes  []string
	}{
		{"nothing owed", kept, nil, nil},
		{"one owed", kept, []string{webA.ID}, []string{accessSibling + retried}},
		{"another under the same hostname", kept, []string{below.ID}, []string{accessSibling + retried}},
		{"no longer in Cloudflare", kept, []string{"gone"}, []string{forgotten}},
		{"also narrowed now", narrowed, []string{apiA.ID}, []string{"access policy family changes for every hostname that uses it", accessHost + fresh, accessSibling + fresh}},
	} {
		w.owe(tc.owed...)
		work := w.plan(tc.access, wants, false, false)
		if !slices.Equal(work.Plan.Notes, tc.notes) || len(work.Plan.Conflicts) != 0 {
			t.Errorf("%s: notes %q, conflicts %q, want notes %q", tc.name, work.Plan.Notes, work.Plan.Conflicts, tc.notes)
		}
		if again := w.plan(tc.access, wants, false, false); again.Plan.AccessDigest != work.Plan.AccessDigest {
			t.Errorf("%s: a second plan has another digest", tc.name)
		}
		if same, ok := digests[work.Plan.AccessDigest]; ok {
			t.Errorf("%s has the digest of %s", tc.name, same)
		}
		digests[work.Plan.AccessDigest] = tc.name
		if got := owedIDs(t, w.f.store); !slices.Equal(got, tc.owed) {
			t.Errorf("%s: planning left %q owed", tc.name, got)
		}
	}
}
