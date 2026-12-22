package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

const acceptPublicPortsPath = "cluster/checks/public_ports/accept"

type acceptPortsFixture struct {
	h       *Host
	f       File
	ids     [2]scope.ID
	readers [2]string
	daemon  *acceptanceHost
}

func newAcceptPortsFixture(t *testing.T, protected bool) *acceptPortsFixture {
	t.Helper()
	sh, f, ids, readers := clusterRouteFile(t)
	f.Environments[0].Protected = protected
	for i, tc := range []struct {
		scope string
		agent bool
	}{{"deploy", false}, {"read", true}, {"deploy", true}, {"admin", true}} {
		f.Environments[0].Tokens = append(f.Environments[0].Tokens, Token{Name: fmt.Sprintf("extra-%d", i), Scope: tc.scope, Agent: tc.agent, Digest: Digest(hostToken(ids[0], string(rune('b'+i))))})
	}
	daemon := &acceptanceHost{read: make(chan struct{}, 16)}
	sh.Engine = acceptanceEngine(t, daemon)
	return &acceptPortsFixture{h: openClusterRouteHost(t, sh, f), f: f, ids: ids, readers: readers, daemon: daemon}
}

func (f *acceptPortsFixture) post(index int, token, body string) *httptest.ResponseRecorder {
	return serve(f.h, "POST", f.ids[index].APIPath()+acceptPublicPortsPath, token, body)
}

func wantAcceptedBindings(t *testing.T, c *Cluster, keys ...string) {
	t.Helper()
	want := map[string]bool{}
	for _, key := range keys {
		want[key] = true
	}
	got, err := c.store.AcceptedPublicPorts(t.Context())
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("accepted keys = %v, %v; want %v", got, err, want)
	}
}

func acceptPortsDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func wantNoAcceptOperations(t *testing.T, f *acceptPortsFixture) {
	t.Helper()
	for _, dir := range []string{f.f.Cluster.StateDir, f.f.Environments[0].StateDir, f.f.Environments[1].StateDir} {
		var count int
		if err := acceptPortsDB(t, dir).QueryRowContext(t.Context(), "SELECT COUNT(*) FROM operations").Scan(&count); err != nil || count != 0 {
			t.Fatalf("operation count = %d, %v", count, err)
		}
	}
}

func TestAcceptPublicPortsNeedsHumanAdmin(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
	for _, protected := range []bool{false, true} {
		t.Run(fmt.Sprint(protected), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newAcceptPortsFixture(t, protected)
				acceptBindings(t, f.h.cluster, "0.0.0.0:6501")
				for _, tc := range []struct {
					token   string
					status  int
					message string
				}{
					{"", 401, "unauthorized"}, {hostToken(f.ids[0], "f"), 401, "unauthorized"},
					{f.readers[0], 403, "forbidden"}, {hostToken(f.ids[0], "b"), 403, "forbidden"},
					{hostToken(f.ids[0], "c"), 403, "an agent token cannot accept public ports"},
					{hostToken(f.ids[0], "d"), 403, "an agent token cannot accept public ports"},
					{hostToken(f.ids[0], "e"), 403, "an agent token cannot accept public ports"},
				} {
					w := f.post(0, tc.token, `{}`)
					var got api.Error
					if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Message != tc.message {
						t.Errorf("token refusal: %d %s; want %d %q", w.Code, w.Body.String(), tc.status, tc.message)
					}
					wantAcceptedBindings(t, f.h.cluster, "0.0.0.0:6501")
				}
				if len(f.daemon.read) != 0 {
					t.Fatal("refused token inspected Docker")
				}
				if rows, err := f.h.order[0].deployment.Store.Approvals(t.Context(), "", time.Time{}); err != nil || len(rows) != 0 {
					t.Fatalf("approvals: %v %v", rows, err)
				}
				if w := serve(f.h, "GET", f.ids[0].APIPath()+"cluster/checks", hostToken(f.ids[0], "c"), ""); w.Code != 200 {
					t.Fatalf("agent read: %d %s", w.Code, w.Body.String())
				}
				if w := f.post(0, adminOf(f.f, 0), `{}`); w.Code != 200 {
					t.Fatalf("human admin: %d %s", w.Code, w.Body.String())
				}
				wantAcceptedBindings(t, f.h.cluster, "0.0.0.0:5432")
				wantNoAcceptOperations(t, f)

			})
		})
	}
	t.Run("handoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newAcceptPortsFixture(t, false)
			acceptBindings(t, f.h.cluster, "0.0.0.0:6501")
			setHandoffRow(t, f.h.order[0].deployment.Store, state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget})
			wantMoving(t, "accept public ports", f.post(0, adminOf(f.f, 0), `{}`), state.ErrArriving.Error())
			wantAcceptedBindings(t, f.h.cluster, "0.0.0.0:6501")
			if len(f.daemon.read) != 0 {
				t.Fatal("handoff refusal inspected Docker")
			}

		})
	})
}

func TestAcceptPublicPortsReadsCurrentInventory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
		f := newAcceptPortsFixture(t, false)
		if err := f.h.cluster.store.PutCheck(t.Context(), state.CheckState{Name: "public_ports", State: monitor.Warning, Detail: "stale 6501"}); err != nil {
			t.Fatal(err)
		}
		f.daemon.ports = []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: "postgres"}, {IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: "postgres"}, {IP: "::", PublicPort: 22, Type: "tcp"}}
		for step := 0; step < 4; step++ {
			wantKeys := []string{"0.0.0.0:5432", "[::]:22"}
			wantLines := []string{"22 SSH on :: (published by a container)", "5432 PostgreSQL on 0.0.0.0 (published by container test-db from image postgres)"}
			if step >= 2 {
				f.daemon.ports = nil
				wantKeys = []string{"0.0.0.0:5432"}
				wantLines = []string{"5432 PostgreSQL on 0.0.0.0"}
			}
			if step == 3 {
				setHostFiles(t, map[string]string{"proc/net/tcp": ""})
				wantKeys = nil
				wantLines = []string{}
			}
			w := f.post(0, adminOf(f.f, 0), `{}`)
			var got api.AcceptedPublicPorts
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Server != f.h.cluster.hostname || !reflect.DeepEqual(got.Accepted, wantLines) {
				t.Fatalf("step %d: %d %s", step, w.Code, w.Body.String())
			}
			wantAcceptedBindings(t, f.h.cluster, wantKeys...)
		}
		wantNoAcceptOperations(t, f)
	})
}

func TestAcceptPublicPortsRefusesIncompleteInventory(t *testing.T) {
	for _, source := range []string{"Docker", "malformed Docker", "missing protocol", "malformed later row", "rows with an error", "late answer", "host sockets", "state write"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
				f := newAcceptPortsFixture(t, false)
				acceptBindings(t, f.h.cluster, "0.0.0.0:6501")
				code, message := "public_ports_unavailable", "cannot read all public ports; acceptance unchanged"
				switch source {
				case "Docker":
					f.daemon.err = fmt.Errorf("private Docker diagnostic")
				case "malformed Docker":
					f.daemon.ports = []engine.PublishedPort{{IP: "private-invalid-address", PublicPort: 5432, Type: "tcp"}}
				case "missing protocol":
					f.daemon.ports = []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 5432}}
				case "malformed later row":
					f.daemon.ports = []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp"}, {IP: "0.0.0.0", PublicPort: 5433, Type: "TCP"}}
				case "rows with an error":
					f.daemon.ports, f.daemon.err = []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp"}}, fmt.Errorf("private Docker diagnostic")
				case "late answer":
					f.daemon.ports, f.daemon.late = []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp"}}, true
				case "host sockets":
					setHostFiles(t, map[string]string{})
				case "state write":
					code, message = "state_unavailable", "cannot save accepted public ports"
					if _, err := acceptPortsDB(t, f.f.Cluster.StateDir).ExecContext(t.Context(), `CREATE TRIGGER refuse_accept BEFORE INSERT ON accepted_public_ports BEGIN SELECT RAISE(ABORT,'private driver diagnostic'); END`); err != nil {
						t.Fatal(err)
					}
				}
				w := f.post(0, adminOf(f.f, 0), `{}`)
				var got api.Error
				if w.Code != 503 || json.Unmarshal(w.Body.Bytes(), &got) != nil || string(got.Code) != code || got.Message != message {
					t.Fatalf("%s: %d %s", source, w.Code, w.Body.String())
				}
				wantAcceptedBindings(t, f.h.cluster, "0.0.0.0:6501")
				wantNoAcceptOperations(t, f)
			})
		})
	}
	t.Run("callback unavailable", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newApprovalFixture(t, false, nil)
			w := f.call("POST", "/"+acceptPublicPortsPath, apAdminToken, `{}`)
			if w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"code":"state_unavailable","message":"state unavailable"}` {
				t.Fatalf("unavailable callback: %d %s", w.Code, w.Body.String())
			}

		})
	})
}

func TestAcceptPublicPortsUsesSelectedEnvironment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
		f := newAcceptPortsFixture(t, false)
		other := newAcceptPortsFixture(t, false)
		for i := range f.ids {
			if w := f.post(i, adminOf(f.f, 1-i), `{}`); w.Code != 401 {
				t.Fatalf("cross-project token: %d %s", w.Code, w.Body.String())
			}
		}
		if w := f.post(1, adminOf(f.f, 1), `{}`); w.Code != 200 {
			t.Fatalf("second hosted admin: %d %s", w.Code, w.Body.String())
		}
		wantAcceptedBindings(t, f.h.cluster, "0.0.0.0:5432")
		wantAcceptedBindings(t, other.h.cluster)
		for i := range f.ids {
			w := serve(f.h, "GET", f.ids[i].APIPath()+"doctor", f.readers[i], "")
			var got api.DoctorReport
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
				t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
			}
			if check, found := findCheck(got.Checks, "public_ports"); !found || !check.OK || !strings.Contains(check.Detail, " (accepted)") {
				t.Fatalf("hosted doctor: %+v", check)
			}
		}
	})
}

func TestAcceptPublicPortsKicksRecovery(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
	synctest.Test(t, func(t *testing.T) {
		f := newAcceptPortsFixture(t, false)
		c := f.h.cluster
		c.alerts = &ClusterAlerts{Reminder: "0s", Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
		deliveries := make(chan clusterDelivery, 16)
		c.alertConfig.dial = clusterTestDial(deliveries)
		if err := c.store.PutSecret(t.Context(), state.Actor{ID: "fixture"}, state.SecretInfo{Name: "HOOK"}, []byte("http://fixture.example.test/hook")); err != nil {
			t.Fatal(err)
		}
		c.Start(t.Context())
		synctest.Wait()
		if row := cutoverCheck(t, c, "public_ports"); row.State != monitor.Warning || row.NotifiedState != monitor.Warning {
			t.Fatalf("initial delivered warning: %+v", row)
		}
		messages := cutoverMessages(deliveries)
		if len(messages) != 1 || !strings.Contains(messages[0].text, "public_ports") {
			t.Fatalf("initial deliveries: %+v", messages)
		}
		db := acceptPortsDB(t, f.f.Cluster.StateDir)
		if _, err := db.ExecContext(t.Context(), `CREATE TRIGGER refuse_accept BEFORE INSERT ON accepted_public_ports BEGIN SELECT RAISE(ABORT,'private write failure'); END`); err != nil {
			t.Fatal(err)
		}
		f.daemon.read = make(chan struct{}, 16)
		if w := f.post(0, adminOf(f.f, 0), `{}`); w.Code != 503 {
			t.Fatalf("refused write: %d %s", w.Code, w.Body.String())
		}
		synctest.Wait()
		if count := len(f.daemon.read); count != 1 {
			t.Fatalf("failed write caused monitor evaluation: %d reads, want acceptance read only", count)
		}
		if _, err := db.ExecContext(t.Context(), `DROP TRIGGER refuse_accept`); err != nil {
			t.Fatal(err)
		}
		f.daemon.read = make(chan struct{}, 16)
		started := time.Now()
		if w := f.post(0, adminOf(f.f, 0), `{}`); w.Code != 200 {
			t.Fatalf("accept: %d %s", w.Code, w.Body.String())
		}
		synctest.Wait()
		if row := cutoverCheck(t, c, "public_ports"); row.State != monitor.OK || row.NotifiedState != monitor.OK {
			t.Fatalf("recovery was not kicked: %+v", row)
		}
		if time.Since(started) != 0 || len(f.daemon.read) != 2 {
			t.Fatalf("acceptance did not wake monitor immediately: %s, %d reads", time.Since(started), len(f.daemon.read))
		}
		messages = cutoverMessages(deliveries)
		if len(messages) != 1 || !strings.Contains(messages[0].text, "public_ports") || !strings.HasSuffix(messages[0].text, "public_ports recovered") {
			t.Fatalf("recovery deliveries: %+v", messages)
		}
		wantNoAcceptOperations(t, f)
		c.Close()
		reopened := openCutoverCluster(t, Shared{}, f.f, nil)
		defer reopened.Close()
		wantAcceptedBindings(t, reopened, "0.0.0.0:5432")
	})
}

func TestAcceptPublicPortsAuditsCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
		f := newAcceptPortsFixture(t, false)
		for _, outcome := range []string{"succeeded", "failed"} {
			if outcome == "failed" {
				f.daemon.err = fmt.Errorf("private Docker diagnostic")
			}
			w := f.post(1, adminOf(f.f, 1), `{}`)
			wantStatus := 200
			if outcome == "failed" {
				wantStatus = 503
			}
			if w.Code != wantStatus {
				t.Fatalf("%s: %d %s", outcome, w.Code, w.Body.String())
			}
			rows, err := f.h.order[1].deployment.Store.AuditLog(t.Context(), 100)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, row := range rows {
				if row.Action != "checks_accept_public_ports" || row.Outcome != outcome {
					continue
				}
				found = true
				if row.ActorID != tokenID(sha256.Sum256([]byte(adminOf(f.f, 1)))) || row.ActorName != "admin" || row.Remote != "192.0.2.1:1234" || row.OperationID != "" {
					t.Fatalf("audit actor: %+v", row)
				}
			}
			if !found {
				t.Fatalf("missing %s acceptance audit: %+v", outcome, rows)
			}
		}
		rows, err := f.h.order[0].deployment.Store.AuditLog(t.Context(), 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Action == "checks_accept_public_ports" {
				t.Fatalf("audit crossed environments: %+v", row)
			}
		}
	})
}

func clusterRouteFile(t *testing.T) (Shared, File, [2]scope.ID, [2]string) {
	t.Helper()
	ids := [2]scope.ID{{Project: "demo", Environment: "lab"}, {Project: "shop", Environment: "lab"}}
	sh, f := hostedFile(t, ids[:]...)
	var readers [2]string
	for i, id := range ids {
		readers[i] = hostToken(id, "a")
		f.Environments[i].Tokens = append(f.Environments[i].Tokens, Token{Name: "reader", Scope: "read", Digest: Digest(readers[i])})
	}
	return sh, f, ids, readers
}

func openClusterRouteHost(t *testing.T, sh Shared, f File) *Host {
	t.Helper()
	// The handlers are wired by Open. Leave the workers stopped so the checks are only the ones each test seeds.
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h
}

func TestClusterChecksAuthenticateUnderTheSelectedEnvironment(t *testing.T) {
	sh, f, ids, readers := clusterRouteFile(t)
	h := openClusterRouteHost(t, sh, f)
	for i, id := range ids {
		path := id.APIPath() + "cluster/checks"
		for _, tc := range []struct {
			method, token string
			status        int
			body          string
		}{
			{"GET", readers[i], 200, `[]`},
			{"GET", "", 401, `{"code":"unauthorized","message":"unauthorized"}`},
			{"GET", readers[1-i], 401, `{"code":"unauthorized","message":"unauthorized"}`},
			{"POST", readers[i], 405, `{"code":"method_not_allowed","message":"method not allowed"}`},
			{"HEAD", readers[i], 405, `{"code":"method_not_allowed","message":"method not allowed"}`},
		} {
			w := serve(h, tc.method, path, tc.token, "")
			if w.Code != tc.status || strings.TrimSpace(w.Body.String()) != tc.body {
				t.Errorf("%s %s: %d %s, want %d %s", tc.method, path, w.Code, w.Body.String(), tc.status, tc.body)
			}
		}
	}
	h.cluster.Close()
	w := serve(h, "GET", ids[0].APIPath()+"cluster/checks", readers[0], "")
	if w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"code":"state_unavailable","message":"state unavailable"}` {
		t.Errorf("closed store: %d %s", w.Code, w.Body.String())
	}
}

func TestClusterCheckRowsDistinguishHostAndChannel(t *testing.T) {
	sh, f, ids, readers := clusterRouteFile(t)
	h := openClusterRouteHost(t, sh, f)
	ctx := context.Background()
	since := time.Date(2026, 11, 28, 6, 0, 0, 0, time.UTC)
	for _, row := range []state.CheckState{
		{Name: "webhook", State: "warning", Detail: "url missing", Since: since},
		{Name: "telegram", State: "ok", Detail: "token present", Since: since},
		{Name: "public_ports", State: "warning", Detail: "published port", Since: since, NotifiedState: "warning", Notified: since},
	} {
		if err := h.cluster.store.PutCheck(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.runtimes[ids[0]].deployment.Store.PutCheck(ctx, state.CheckState{Name: "probe:env", State: "critical"}); err != nil {
		t.Fatal(err)
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		t.Fatalf("hostname unavailable: %v", err)
	}
	want := []map[string]any{
		{"server": hostname, "name": "public_ports", "state": "warning", "detail": "published port", "since": "2026-11-28T06:00:00Z"},
		{"server": "", "name": "telegram", "state": "ok", "detail": "token present", "since": "2026-11-28T06:00:00Z"},
		{"server": "", "name": "webhook", "state": "warning", "detail": "url missing", "since": "2026-11-28T06:00:00Z"},
	}
	for i, id := range ids {
		w := serve(h, "GET", id.APIPath()+"cluster/checks", readers[i], "")
		var got []map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s cluster rows: %d %s, want %v", id, w.Code, w.Body.String(), want)
		}
	}
	w := serve(h, "GET", ids[0].APIPath()+"checks", readers[0], "")
	var ordinary []map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &ordinary) != nil || len(ordinary) != 1 || ordinary[0]["name"] != "probe:env" {
		t.Errorf("environment checks: %d %s", w.Code, w.Body.String())
	}
}

func TestClusterReadPathsHideMalformedCredentialNames(t *testing.T) {
	const urlName, headersName = "SERVER_PRIVATE_URL", "SERVER_PRIVATE_HEADERS"
	for _, tc := range []struct {
		name, url, headers, detail string
	}{
		{"url", "bad-fixture-url", "X-Test=value", "webhook url secret is not an http or https URL"},
		{"headers", "http://fixture.example.test", "bad-fixture-headers", "webhook headers secret is malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, f, ids, readers := clusterRouteFile(t)
				f.Cluster.Alerts = &ClusterAlerts{Webhook: &manifest.Webhook{URLSecret: urlName, HeadersSecret: headersName}}
				h := openClusterRouteHost(t, Shared{}, f)
				ctx := context.Background()
				for name, value := range map[string]string{urlName: tc.url, headersName: tc.headers} {
					if err := h.cluster.store.PutSecret(ctx, state.Actor{ID: "setup"}, state.SecretInfo{Name: name}, []byte(value)); err != nil {
						t.Fatal(err)
					}
				}
				h.cluster.Start(ctx)
				synctest.Wait()
				for i, id := range ids {
					doctor := serve(h, "GET", id.APIPath()+"doctor", readers[i], "")
					var diagnosis struct{ Checks []api.Check }
					if doctor.Code != 200 || json.Unmarshal(doctor.Body.Bytes(), &diagnosis) != nil {
						t.Fatalf("doctor: %d %s", doctor.Code, doctor.Body.String())
					}
					check, found := findCheck(diagnosis.Checks, "cluster_webhook")
					if !found || check.OK || check.Critical || check.Detail != tc.detail {
						t.Errorf("doctor webhook = %+v, want noncritical %q", check, tc.detail)
					}
					reply := serve(h, "GET", id.APIPath()+"cluster/checks", readers[i], "")
					var rows []clusterCheckRow
					if reply.Code != 200 || json.Unmarshal(reply.Body.Bytes(), &rows) != nil {
						t.Fatalf("cluster checks: %d %s", reply.Code, reply.Body.String())
					}
					var webhook clusterCheckRow
					for _, row := range rows {
						if row.Name == "webhook" {
							webhook = row
						}
					}
					if webhook.State != monitor.Warning || webhook.Detail != tc.detail {
						t.Errorf("persisted webhook = %+v, want warning %q", webhook, tc.detail)
					}
				}
			})
		})
	}
}

func TestNoTokenCanManageOrTestClusterAlerts(t *testing.T) {
	var sends atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sends.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fake.Close()
	sh, f, ids, readers := clusterRouteFile(t)
	ctx := context.Background()
	f.Cluster.Alerts = &ClusterAlerts{Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
	f.Environments[0].Protected = true
	agentToken := hostToken(ids[0], "b")
	f.Environments[0].Tokens = append(f.Environments[0].Tokens, Token{Name: "agent", Scope: "admin", Digest: Digest(agentToken), Agent: true})
	h := openClusterRouteHost(t, sh, f)
	env := h.runtimes[ids[0]].deployment.Store
	for _, s := range []*state.Store{h.cluster.store, env} {
		if err := s.PutSecret(ctx, state.Actor{ID: "fixture"}, state.SecretInfo{Name: "HOOK"}, []byte(fake.URL)); err != nil {
			t.Fatal(err)
		}
	}
	recordRelease(t, env, "environment-alert", monitoredManifest(`,"alerts":{"webhook":{"url_secret":"HOOK"}}`))
	before, found, err := env.Settings(ctx)
	if err != nil || !found {
		t.Fatalf("environment settings unavailable: %v", err)
	}
	for _, token := range []string{adminOf(f, 0), agentToken} {
		for _, prefix := range []string{ids[0].APIPath() + "cluster/", "/v1/cluster/", "/cluster/"} {
			for _, req := range []struct{ method, path, body string }{
				{"GET", "secrets", ""}, {"POST", "secrets", `{"name":"HOOK","value":"mutated"}`}, {"DELETE", "secrets/HOOK", `{}`},
				{"POST", "apply", `{"alerts":{}}`}, {"PUT", "settings", `{"alerts":{}}`}, {"POST", "alerts/test", ""},
			} {
				w := serve(h, req.method, prefix+req.path, token, req.body)
				if w.Code != http.StatusNotFound {
					t.Errorf("%s %s: %d %s", req.method, prefix+req.path, w.Code, w.Body.String())
				}
			}
		}
	}
	if sends.Load() != 0 {
		t.Error("a refused request sent a notification")
	}
	if after, found, err := env.Settings(ctx); err != nil || !found || !reflect.DeepEqual(before, after) {
		t.Fatalf("environment settings changed: %v", err)
	}
	if _, found, err := h.cluster.store.Settings(ctx); err != nil || found {
		t.Fatalf("a refused request stored cluster settings: %v", err)
	}
	for _, s := range []*state.Store{h.cluster.store, env} {
		secrets, err := s.Secrets(ctx)
		if err != nil || len(secrets) != 1 || secrets[0].Name != "HOOK" {
			t.Fatalf("secrets changed: %v %v", secrets, err)
		}
		if _, value, err := s.Secret(ctx, "HOOK"); err != nil || string(value) != fake.URL {
			t.Fatalf("webhook credential changed: %v", err)
		}
		if rows, err := s.Approvals(ctx, "", time.Time{}); err != nil || len(rows) != 0 {
			t.Fatalf("approval records: %v %v", rows, err)
		}
	}
	if w := serve(h, "POST", ids[0].APIPath()+"alerts/test", adminOf(f, 0), ""); w.Code != 200 || sends.Load() != 1 {
		t.Errorf("ordinary test alert: %d %s, calls %d", w.Code, w.Body.String(), sends.Load())
	}
	if w := serve(h, "GET", ids[0].APIPath()+"cluster/checks", readers[0], ""); w.Code != 200 {
		t.Errorf("cluster read: %d %s", w.Code, w.Body.String())
	}
}

func TestDoctorReportsClusterChannelsWithoutChangingHostChecks(t *testing.T) {
	files := updateNotifierFiles(procNetTCP)
	files["var/run/reboot-required"] = ""
	files["var/run/reboot-required.pkgs"] = "libc6\n"
	setHostFiles(t, files)
	sh, f, ids, readers := clusterRouteFile(t)
	f.Cluster.Alerts = &ClusterAlerts{Telegram: &manifest.Telegram{BotTokenSecret: "TG", ChatID: "1"}, Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
	h := openClusterRouteHost(t, sh, f)
	if err := h.cluster.store.PutCheck(context.Background(), state.CheckState{Name: "reboot_required", State: "ok"}); err != nil {
		t.Fatal(err)
	}
	readDoctors := func(want ...api.Check) [2][]string {
		t.Helper()
		var critical [2][]string
		for i, id := range ids {
			w := serve(h, "GET", id.APIPath()+"doctor", readers[i], "")
			var body struct{ Checks []api.Check }
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
				t.Fatalf("doctor for %s: %d %s", id, w.Code, w.Body.String())
			}
			var channelChecks []api.Check
			for _, check := range body.Checks {
				if check.Critical {
					critical[i] = append(critical[i], fmt.Sprintf("%s:%t", check.Name, check.OK))
				}
				if strings.HasPrefix(check.Name, "cluster_") {
					channelChecks = append(channelChecks, check)
				}
			}
			if !reflect.DeepEqual(channelChecks, want) {
				t.Errorf("%s cluster checks: %+v, want %+v", id, channelChecks, want)
			}
			if check, found := findCheck(body.Checks, "public_ports"); !found || check.Critical {
				t.Errorf("%s public ports: %+v", id, check)
			}
			if check, found := findCheck(body.Checks, "reboot_required"); !found || check.Critical || check.OK || check.Detail != "reboot required for libc6" {
				t.Errorf("%s live reboot check: %+v", id, check)
			}
		}
		return critical
	}
	missing := readDoctors(api.Check{Name: "cluster_telegram", Detail: "telegram bot token secret missing"}, api.Check{Name: "cluster_webhook", Detail: "webhook url secret missing"})
	for name, value := range map[string]string{"TG": "123:test-token", "HOOK": "https://example.test/hooks"} {
		if err := h.cluster.store.PutSecret(context.Background(), state.Actor{ID: "fixture"}, state.SecretInfo{Name: name}, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	ready := readDoctors(api.Check{Name: "cluster_telegram", OK: true, Detail: "bot token secret present"}, api.Check{Name: "cluster_webhook", OK: true, Detail: "url secret present"})
	h.cluster.alerts = nil
	clear := readDoctors(api.Check{Name: "cluster_alerts", Detail: "no cluster alert channel: host problems alert nobody; run kedgr setup --cluster-alerts FILE"})
	if !reflect.DeepEqual(missing, ready) || !reflect.DeepEqual(missing, clear) {
		t.Errorf("cluster readiness changed critical checks: %v, %v, %v", missing, ready, clear)
	}
}
