package deploy

import (
	"database/sql"
	"net/http"
	"path/filepath"
	"slices"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

const (
	sessionPolicies = `{"family":{"emails":["a@example.com"]}}`
	// sessionNewHost is a hostname no run published yet, so publishing it needs a DNS record.
	sessionNewHost = "new.example.com"
)

// checkSession fails unless want is the stored Access session and the one ingress status reports.
func checkSession(t *testing.T, f *ingressFixture, when, want string) {
	t.Helper()
	st, err := f.store.Ingress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	status, err := f.ctrl.IngressStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.AccessSession != want || status.AccessSession != want {
		t.Errorf("%s: stored session %q, status session %q, want %q", when, st.AccessSession, status.AccessSession, want)
	}
}

// deployed runs a deploy of app and fails the test unless it succeeds.
func (f *ingressFixture) deployed(requestID, app, version string, m manifest.Manifest) {
	f.t.Helper()
	if op := f.deploy(requestID, app, version, m); op.State != "succeeded" {
		f.t.Fatalf("deploy %s: %s: %s", requestID, op.State, op.Err)
	}
}

// rollbackSession rolls app back and fails the test unless the application of host then has the session want.
func rollbackSession(t *testing.T, f *ingressFixture, app, host, want string) {
	t.Helper()
	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "rollback", Kind: "rollback", App: app}}); op.State != "succeeded" {
		t.Fatalf("rollback %s: %s", op.State, op.Err)
	}
	checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), host, "family", want)
}

// protectedReleases applies ingress and deploys two releases of web, protected with a 24h session.
func protectedReleases(t *testing.T, f *ingressFixture) {
	t.Helper()
	m := protectedManifest(t, accessDecl(sessionPolicies, "24h"), imageApp("web", "family", accessSibling))
	f.applyIngress("ingress", m)
	f.deployed("web-1", "web", apiFirst, m)
	f.deployed("web-2", "web", apiSecond, m)
	checkSession(t, f, "after the protected releases", "24h")
}

// TestAccessSessionStaysWhileAHostnameIsProtected runs passes whose manifest has no Access block. The session stays while
// web's application does, whichever app the pass covers, and goes with it.
func TestAccessSessionStaysWhileAHostnameIsProtected(t *testing.T) {
	unblocked := func(t *testing.T) manifest.Manifest { return protectedManifest(t, "", imageApp("api", "", accessHost)) }
	retained := func(t *testing.T) *ingressFixture {
		f := newIngressFixture(t)
		protectedReleases(t, f)
		f.applyIngress("unblocked", unblocked(t))
		checkSession(t, f, "after an apply without the block", "24h")
		f.deployed("api", "api", apiFirst, unblocked(t))
		checkSession(t, f, "after a deploy of a public app without the block", "24h")
		return f
	}
	t.Run("rollback", func(t *testing.T) { rollbackSession(t, retained(t), "web", accessSibling, "24h") })
	t.Run("removal of the last protected app", func(t *testing.T) {
		f := retained(t)
		if op := f.removeApp("remove", "web"); op.State != "succeeded" {
			t.Fatalf("remove %s: %s", op.State, op.Err)
		}
		checkSession(t, f, "after the removal", "")
	})
	t.Run("ingress apply drops the last protected hostname", func(t *testing.T) {
		f := retained(t)
		dropped := protectedManifest(t, "", unpublishedApp("web"))
		f.cf.FailRequests("DELETE", "/zones/", http.StatusInternalServerError)
		if op := applyAccess(f, "drop", dropped, false); op.State != "failed" || op.Err != errIngressPublish.Text() {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		if _, ok := liveApps(t, f)[accessSibling]; !ok {
			t.Fatal("the failed apply deleted the application")
		}
		checkSession(t, f, "after the apply failed at DNS", "24h")
		f.cf.ClearFailures()
		f.applyIngress("retry", dropped)
		checkSession(t, f, "after the retry", "")
	})
}

// TestRollbackAfterTheLastProtectedHostname rolls back to a protected release once no session is stored: it takes the
// session of the environment's settings.
func TestRollbackAfterTheLastProtectedHostname(t *testing.T) {
	f := newIngressFixture(t)
	f.applyIngress("ingress", ingressManifest(t, ""))
	f.deployed("api-1", "api", apiFirst, protectedManifest(t, accessDecl(sessionPolicies, "24h"), imageApp("api", "family", accessHost)))
	f.deployed("api-2", "api", apiSecond, protectedManifest(t, accessDecl(sessionPolicies, "2h"), imageApp("api", "", accessHost)))
	f.applyIngress("unblocked", protectedManifest(t, "", imageApp("api", "", accessHost)))
	checkSession(t, f, "without a protected hostname", "")
	rollbackSession(t, f, "api", accessHost, "2h")
}

// TestAccessSessionFollowsApplicationsPastADNSFailure changes the session in a run that then fails to create a DNS
// record: the application already has the new session, so that is the stored one.
func TestAccessSessionFollowsApplicationsPastADNSFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(f *ingressFixture, m manifest.Manifest) state.Operation
	}{
		{"ingress apply", func(f *ingressFixture, m manifest.Manifest) state.Operation {
			return applyAccess(f, "change", m, false)
		}},
		{"deploy", func(f *ingressFixture, m manifest.Manifest) state.Operation {
			return f.deploy("change", "web", apiFirst, m)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			protectedReleases(t, f)
			f.cf.FailRequests("POST", "/zones/", http.StatusInternalServerError)
			op := tc.run(f, protectedManifest(t, accessDecl(sessionPolicies, "1h"), imageApp("web", "family", accessSibling, sessionNewHost)))
			if op.State != "failed" || op.Err != errIngressPublish.Text() {
				t.Fatalf("run %s: %s", op.State, op.Err)
			}
			f.cf.ClearFailures()
			checkProtected(t, f, f.tunnelConfig(f.tunnel().ID), accessSibling, "family", "1h")
			checkSession(t, f, "after the DNS failure", "1h")
			rollbackSession(t, f, "web", accessSibling, "1h")
			checkSession(t, f, "after the rollback to a 24h release", "1h")
		})
	}
}

// TestAccessSessionIgnoresAPublicAppsManifest deploys a public app whose manifest names another session. No application
// gets it, so the stored session stays the one web's application has, until a deploy of web changes it.
func TestAccessSessionIgnoresAPublicAppsManifest(t *testing.T) {
	f := newIngressFixture(t)
	protectedReleases(t, f)
	public := protectedManifest(t, accessDecl(sessionPolicies, "1h"), imageApp("api", "", accessHost))
	f.cf.FailRequests("POST", "/zones/", http.StatusInternalServerError)
	if op := f.deploy("api-1", "api", apiFirst, public); op.State != "failed" || op.Err != errIngressPublish.Text() {
		t.Fatalf("deploy %s: %s", op.State, op.Err)
	}
	f.cf.ClearFailures()
	checkSession(t, f, "after the public deploy failed at DNS", "24h")
	f.deployed("api-2", "api", apiSecond, public)
	checkSession(t, f, "after the public deploy", "24h")
	rollbackSession(t, f, "web", accessSibling, "24h")
	f.deployed("web-3", "web", apiFirst, protectedManifest(t, accessDecl(sessionPolicies, "1h"), imageApp("web", "family", accessSibling)))
	checkSession(t, f, "after the deploy of the protected app", "1h")
}

// TestRollbackKeepsTheStoredSession rolls web back to a release whose manifest names the session api's application still
// has. The rollback gives web the stored session, so that one stays stored.
func TestRollbackKeepsTheStoredSession(t *testing.T) {
	f := newIngressFixture(t)
	protectedReleases(t, f)
	f.deployed("api", "api", apiFirst, protectedManifest(t, accessDecl(sessionPolicies, "24h"), imageApp("api", "family", accessHost)))
	f.deployed("web-3", "web", apiFirst, protectedManifest(t, accessDecl(sessionPolicies, "1h"), imageApp("web", "family", accessSibling)))
	checkSession(t, f, "after the deploy with a new session", "1h")
	rollbackSession(t, f, "web", accessSibling, "1h")
	checkSession(t, f, "after the rollback", "1h")
}

// TestAccessSessionSpelling asks for a session of the same length in other words. The application is left alone and only
// the row of a hostname the pass publishes takes the new spelling, so the stored session is one an application row has.
func TestAccessSessionSpelling(t *testing.T) {
	// Decoding a manifest settles the spelling, but the agent takes the one a client sends.
	respelled := func(app string) manifest.Manifest {
		m := protectedManifest(t, accessDecl(sessionPolicies, ""), app)
		session := "1440m"
		m.Ingress.Cloudflare.Access.Session = &session
		return m
	}
	f := newIngressFixture(t)
	protectedReleases(t, f)
	f.deployed("api", "api", apiFirst, respelled(imageApp("api", "", accessHost)))
	checkSession(t, f, "after the public deploy", "24h")
	n := writeCount(f)
	f.deployed("web-3", "web", apiFirst, respelled(imageApp("web", "family", accessSibling)))
	if got := kindsOf(writeLog(f, n), "app_create", "app_update"); len(got) != 0 {
		t.Errorf("the same session in other words wrote %q", got)
	}
	checkSession(t, f, "after the deploy of the protected app", "1440m")
}

func TestAppliedSession(t *testing.T) {
	block := func(session string) *manifest.CloudflareAccess { return &manifest.CloudflareAccess{Session: &session} }
	for _, tc := range []struct {
		name   string
		stored string
		rows   []string // the sessions of the recorded applications
		access *manifest.CloudflareAccess
		want   string
	}{
		{"an application has the block's session", "24h", []string{"1h"}, block("1h"), "1h"},
		{"one of several has it", "24h", []string{"24h", "1h"}, block("1h"), "1h"},
		{"an application has the default session", "24h", []string{"168h"}, &manifest.CloudflareAccess{}, "168h"},
		{"no application has it", "24h", []string{"24h"}, block("1h"), "24h"},
		{"no application has it and none is stored", "", []string{"24h"}, block("1h"), ""},
		{"an application has it in other words", "1h", []string{"24h"}, block("1440m"), "24h"},
		{"zero", "24h", []string{"0s"}, block("0s"), "0s"},
		{"no block", "24h", []string{"24h", "1h"}, nil, "24h"},
		{"no application", "24h", nil, block("1h"), "1h"},
		{"no application and no block", "24h", nil, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var apps []state.AccessApplication
			for _, s := range tc.rows {
				apps = append(apps, state.AccessApplication{Session: s})
			}
			if got := appliedSession(tc.stored, apps, tc.access); got != tc.want {
				t.Errorf("session %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAccessSessionStaysWhenApplyFailsBeforeAccess changes the session in an ingress apply that cannot read the tunnel
// token: the application keeps the old session, and so does the environment.
func TestAccessSessionStaysWhenApplyFailsBeforeAccess(t *testing.T) {
	f := newIngressFixture(t)
	protectedReleases(t, f)
	f.cf.FailRequests("GET", "/accounts/"+ingressAccount+"/cfd_tunnel/"+f.tunnel().ID+"/token", http.StatusInternalServerError)
	m := protectedManifest(t, accessDecl(sessionPolicies, "1h"), imageApp("web", "family", accessSibling))
	if op := applyAccess(f, "change", m, false); op.State != "failed" || op.Err != errTunnelToken.Text() {
		t.Fatalf("apply %s: %s", op.State, op.Err)
	}
	f.cf.ClearFailures()
	checkSession(t, f, "after the failed apply", "24h")
	rollbackSession(t, f, "web", accessSibling, "24h")
}

// TestUnchangedDeployLeavesTheIngressRow counts the updates of the stored ingress: a deploy that changes no session makes
// none, with the Access block and without it. Removing managed ingress makes one, once the last application is gone.
func TestUnchangedDeployLeavesTheIngressRow(t *testing.T) {
	dir := t.TempDir()
	f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
	protectedReleases(t, f)
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err = db.ExecContext(t.Context(), `CREATE TABLE ingress_updates(session TEXT);
		CREATE TRIGGER count_ingress_updates AFTER UPDATE ON ingress BEGIN INSERT INTO ingress_updates VALUES(new.access_session); END`); err != nil {
		t.Fatal(err)
	}
	updates := func() []string {
		t.Helper()
		var out []string
		rows, err := db.QueryContext(t.Context(), `SELECT session FROM ingress_updates`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	web := imageApp("web", "family", accessSibling)
	f.deployed("web-3", "web", apiFirst, protectedManifest(t, accessDecl(sessionPolicies, "24h"), web))
	f.deployed("api", "api", apiFirst, protectedManifest(t, "", imageApp("api", "", accessHost)))
	if got := updates(); len(got) != 0 {
		t.Errorf("unchanged deploys updated the ingress row: %q", got)
	}
	f.deployed("web-4", "web", apiSecond, protectedManifest(t, accessDecl(sessionPolicies, "1h"), web))
	if got := updates(); !slices.Equal(got, []string{"1h"}) {
		t.Errorf("updates of a changed session %q, want one", got)
	}
	f.applyIngress("remove", plainManifest(t))
	if got := updates(); !slices.Equal(got, []string{"1h", ""}) {
		t.Errorf("updates after the removal %q, want one more", got)
	}
}
