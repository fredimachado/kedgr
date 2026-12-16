package tui

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/api"

	"charm.land/lipgloss/v2"
)

func TestDetailShowsOnlySelectedWorkloadFindings(t *testing.T) {
	for _, kind := range []string{"image", "compose"} {
		for _, size := range sizes {
			t.Run(kind+"/"+size.name, func(t *testing.T) {
				m := newTestModel(t, size.w, size.h)
				app := api.App{Ref: api.AppRef{Kind: kind, Name: "custom-project"}, Managed: boolp(true), AppKey: "api", DockerName: "custom-project", Roles: []api.Role{{Name: "web"}}}
				send(m, appsMsg{apps: []api.App{app}})
				keys(m, "enter")
				rows := []api.CheckState{
					{Name: "vulnerabilities:api/web", State: "critical", Detail: "\x1b[31mCVE-2026-0001 openssl fix 1.1.2\x1b[0m " + strings.Repeat("x", 500) + "\n\x1b]0;UNSAFE_TITLE\x07"},
					{Name: "vulnerabilities:api-admin/web", State: "critical", Detail: "OTHER_APP"},
					{Name: "vulnerabilities:api/web-admin", State: "critical", Detail: "OTHER_ROLE"},
					{Name: "vulnerabilities:custom-project/web", State: "critical", Detail: "DOCKER_NAME"},
					{Name: "probe:api/web", State: "critical", Detail: "OTHER_CHECK"},
				}
				send(m, checksMsg{rows: rows, target: m.detail, gen: m.detail.checksGen})
				screen := plain(m)
				borderIntact(t, "vulnerabilities", screen, size.w, size.h)
				lines := m.detail.vulnerabilityLines(m.st, size.w-4)
				text := stripANSIForTest(strings.Join(lines, "\n"))
				for _, want := range []string{"Checks", "CVE-2026-0001", "fix 1.1.2", "critical"} {
					if !strings.Contains(text, want) {
						t.Fatalf("missing %q: %s", want, text)
					}
				}
				for _, bad := range []string{"OTHER_APP", "OTHER_ROLE", "DOCKER_NAME", "OTHER_CHECK", "UNSAFE_TITLE", "\x1b"} {
					if strings.Contains(text, bad) {
						t.Fatalf("unsafe or unrelated text %q: %s", bad, text)
					}
				}
				for _, line := range lines {
					if lipgloss.Width(line) > size.w-4 {
						t.Fatalf("check line too wide: %q", line)
					}
				}
				if !strings.Contains(screen, "Checks") || !strings.Contains(screen, "CVE-2026-0001") {
					t.Fatalf("findings absent from detail screen:\n%s", screen)
				}
				// The same app can be closed and reopened while its old request is in flight.
				old := m.detail
				keys(m, "esc", "enter")
				send(m, checksMsg{rows: rows, target: m.detail, gen: m.detail.checksGen})
				send(m, checksMsg{rows: []api.CheckState{}, target: old, gen: old.checksGen})
				if len(m.detail.checks) != len(rows) {
					t.Fatal("obsolete response cleared current findings")
				}
				send(m, checksMsg{target: old, gen: old.checksGen, err: "old failure"})
				if m.detail.checksErr != "" {
					t.Fatal("obsolete failure applied to current detail")
				}
				send(m, checksMsg{target: m.detail, gen: m.detail.checksGen, err: "unavailable"})
				text = stripANSIForTest(strings.Join(m.detail.vulnerabilityLines(m.st, size.w-4), "\n"))
				if !strings.Contains(text, "unavailable") || !strings.Contains(text, "CVE-2026-0001") {
					t.Fatalf("failed fetch cleared findings: %s", text)
				}
				send(m, checksMsg{target: m.detail, gen: m.detail.checksGen, rows: []api.CheckState{}})
				if m.detail.checksErr != "" {
					t.Fatal("successful fetch kept old failure")
				}
				m.detail.app.Managed = boolp(false)
				if lines := m.detail.vulnerabilityLines(m.st, size.w-4); len(lines) != 0 {
					t.Fatalf("unmanaged app shows checks: %v", lines)
				}
			})
		}
	}
}

func TestVulnerabilityCheckReadWire(t *testing.T) {
	var calls atomic.Int32
	row := api.CheckState{Name: "vulnerabilities:api/web", State: "critical", Detail: "CVE-2026-0001 " + testToken, Since: testNow}
	body, err := json.Marshal([]api.CheckState{row})
	if err != nil {
		t.Fatal(err)
	}
	var payload atomic.Value
	payload.Store(string(body))
	c, _ := agentServer(t, map[string]http.HandlerFunc{
		"/v1/projects/demo/environments/prod/checks":      func(w http.ResponseWriter, r *http.Request) { calls.Add(1); jsonReply(payload.Load().(string))(w, r) },
		"/v1/projects/demo/environments/prod/apps":        jsonReply(`[]`),
		"/v1/projects/demo/environments/prod/history/api": jsonReply(`[]`),
		"/v1/projects/demo/environments/prod/lock":        jsonReply(`{"locked":false}`),
		"/v1/projects/demo/environments/prod/approvals":   jsonReply(`[]`),
		"/v1/projects/demo/environments/prod/agent":       jsonReply(`{}`),
	})
	msg, ok := c.fetchChecks()().(checksMsg)
	if !ok || len(msg.rows) != 1 || msg.rows[0].Name != row.Name || !msg.rows[0].Since.Equal(testNow) || strings.Contains(msg.rows[0].Detail, testToken) {
		t.Fatalf("checks wire: %+v", msg)
	}
	m := loadedModel(t, 120, 40)
	m.c = c
	m.status.spinning = true
	watchdog := time.NewTimer(time.Minute)
	defer watchdog.Stop()
	_, cmd := m.Update(keypress("enter"))
	send(m, expand(t, cmd, watchdog.C)...)
	if calls.Load() != 2 || len(m.detail.checks) != 1 {
		t.Fatalf("open did not fetch checks: calls %d, detail %+v", calls.Load(), m.detail)
	}
	_, cmd = m.Update(keypress("r"))
	send(m, expand(t, cmd, watchdog.C)...)
	if calls.Load() != 3 {
		t.Fatalf("explicit refresh calls = %d", calls.Load())
	}
	send(m, expand(t, m.poll(testNow.Add(historyEvery+time.Second)), watchdog.C)...)
	if calls.Load() != 4 {
		t.Fatalf("periodic refresh calls = %d", calls.Load())
	}
	for _, invalid := range []string{`{"checks":[]}`, `[{"since":"not-a-time"}]`} {
		payload.Store(invalid)
		if got, ok := c.fetchChecks()().(errMsg); !ok || got.text != "invalid agent response" {
			t.Fatalf("invalid wire accepted: %+v", got)
		}
	}
}

func checksOrderModel(t *testing.T) (*Model, *atomic.Value, <-chan time.Time) {
	t.Helper()
	payload := &atomic.Value{}
	payload.Store(`[{"name":"vulnerabilities:api/web","state":"critical","detail":"CVE-2026-9000 previous finding"}]`)
	c, _ := agentServer(t, map[string]http.HandlerFunc{
		"/v1/projects/demo/environments/prod/checks":      func(w http.ResponseWriter, r *http.Request) { jsonReply(payload.Load().(string))(w, r) },
		"/v1/projects/demo/environments/prod/apps":        jsonReply(`[]`),
		"/v1/projects/demo/environments/prod/history/api": jsonReply(`[]`),
		"/v1/projects/demo/environments/prod/lock":        jsonReply(`{"locked":false}`),
		"/v1/projects/demo/environments/prod/approvals":   jsonReply(`[]`),
		"/v1/projects/demo/environments/prod/agent":       jsonReply(`{}`),
	})
	m := loadedModel(t, 120, 40)
	m.c = c
	m.status.spinning = true
	watchdog := time.NewTimer(time.Minute)
	t.Cleanup(func() { watchdog.Stop() })
	_, cmd := m.Update(keypress("enter"))
	send(m, expand(t, cmd, watchdog.C)...)
	assertOrderedChecks(t, m, "CVE-2026-9000", false)
	return m, payload, watchdog.C
}

func assertOrderedChecks(t *testing.T, m *Model, advisory string, unavailable bool) {
	t.Helper()
	screen := plain(m)
	t.Logf("captured detail after update: %s", strings.Join(m.detail.vulnerabilityLines(m.st, 116), "\n"))
	if len(m.detail.checks) != 1 || !strings.Contains(m.detail.checks[0].Detail, advisory) || !strings.Contains(screen, advisory) {
		t.Errorf("current finding %s lost: rows %+v; screen:\n%s", advisory, m.detail.checks, screen)
	}
	if (m.detail.checksErr != "") != unavailable || strings.Contains(screen, "unavailable") != unavailable {
		t.Errorf("unavailable = %q, want %t; screen:\n%s", m.detail.checksErr, unavailable, screen)
	}
}

func TestDetailChecksNewestRequestWins(t *testing.T) {
	m, payload, watchdog := checksOrderModel(t)
	older, newer := m.detailChecks(), m.detailChecks()
	payload.Store(`[]`)
	oldResult := expand(t, older, watchdog)
	payload.Store(`[{"name":"vulnerabilities:api/web","state":"critical","detail":"CVE-2026-9001 newer finding"}]`)
	newResult := expand(t, newer, watchdog)
	send(m, newResult...)
	assertOrderedChecks(t, m, "CVE-2026-9001", false)
	send(m, oldResult...)
	assertOrderedChecks(t, m, "CVE-2026-9001", false)
}

func TestDetailChecksObsoleteErrorCannotFinishRefresh(t *testing.T) {
	m, payload, watchdog := checksOrderModel(t)
	older, newer := m.detailChecks(), m.detailChecks()
	payload.Store(`{"checks":[]}`)
	oldResult := expand(t, older, watchdog)
	send(m, oldResult...)
	assertOrderedChecks(t, m, "CVE-2026-9000", false)
	if !m.status.inflight["checks"] {
		t.Error("obsolete error finished the newer refresh")
	}
	payload.Store(`[{"name":"vulnerabilities:api/web","state":"critical","detail":"CVE-2026-9001 newer finding"}]`)
	send(m, expand(t, newer, watchdog)...)
	assertOrderedChecks(t, m, "CVE-2026-9001", false)
	if m.status.inflight["checks"] {
		t.Error("newest response left refresh in flight")
	}
}

func TestDetailChecksLateErrorCannotReplaceNewSuccess(t *testing.T) {
	m, payload, watchdog := checksOrderModel(t)
	older, newer := m.detailChecks(), m.detailChecks()
	payload.Store(`{"checks":[]}`)
	oldResult := expand(t, older, watchdog)
	payload.Store(`[{"name":"vulnerabilities:api/web","state":"critical","detail":"CVE-2026-9001 newer finding"}]`)
	newResult := expand(t, newer, watchdog)
	send(m, newResult...)
	assertOrderedChecks(t, m, "CVE-2026-9001", false)
	send(m, oldResult...)
	assertOrderedChecks(t, m, "CVE-2026-9001", false)
}

func TestDetailChecksNewestErrorPreservesRows(t *testing.T) {
	m, payload, watchdog := checksOrderModel(t)
	older, newer := m.detailChecks(), m.detailChecks()
	payload.Store(`[]`)
	oldResult := expand(t, older, watchdog)
	payload.Store(`{"checks":[]}`)
	newResult := expand(t, newer, watchdog)
	send(m, newResult...)
	assertOrderedChecks(t, m, "CVE-2026-9000", true)
	send(m, oldResult...)
	assertOrderedChecks(t, m, "CVE-2026-9000", true)
}
