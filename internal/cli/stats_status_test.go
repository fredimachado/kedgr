package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const statsInventoryNote = "note: the app inventory could not be read; uptime, health and restarts show \"-\"\n"

func setReplicaClock(t *testing.T, fn func() time.Time) {
	t.Helper()
	prev := replicaNow
	replicaNow = fn
	t.Cleanup(func() { replicaNow = prev })
}

func containerBlocks(out string) map[string]string {
	blocks := map[string]string{}
	for _, para := range strings.Split(out, "\n\n") {
		for _, line := range strings.Split(para, "\n") {
			if id, ok := strings.CutPrefix(line, "  id: "); ok {
				blocks[strings.TrimSpace(id)] = para
			}
		}
	}
	return blocks
}

func TestStatsShowsEachContainersUptimeHealthAndRestarts(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	setReplicaClock(t, func() time.Time { return now })

	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.RequestURI())
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			io.WriteString(w, `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[`+ //nolint:errcheck // test fixture
				`{"id":"blogweb111111111","cpu_percent":25},`+
				`{"id":"blogweb222222222","cpu_percent":10},`+
				`{"id":"apiweb3333333333","cpu_percent":5},`+
				`{"id":"blogdb4444444444ffff","cpu_percent":1}`+
				`],"containers_fresh":true}`)
		case "/v1/projects/demo/environments/dev/apps":
			io.WriteString(w, `[`+ //nolint:errcheck // test fixture
				`{"managed":true,"app_key":"blog","ref":{"kind":"compose","name":"blog"},"roles":[`+
				`{"name":"web","running":2,"replicas":[`+
				`{"container_id":"blogweb111111111","image":"web:v1","state":"running","health":"unhealthy","restart_count":3,"started_at":"2026-12-12T09:59:15Z"},`+
				`{"container_id":"blogweb222222222","image":"web:v1","state":"running","health":"healthy","restart_count":0,"started_at":"2026-12-06T10:00:00Z"}`+
				`]},`+
				`{"name":"db","running":1,"replicas":[`+
				`{"container_id":"blogdb4444444444","image":"db:1","state":"running","health":"none","restart_count":0,"started_at":"2026-12-06T10:00:00Z"}`+
				`]}]},`+
				`{"managed":true,"app_key":"api","ref":{"kind":"image","name":"api"},"roles":[`+
				`{"name":"web","desired":1,"running":1,"replicas":[`+
				`{"task_id":"T1","container_id":"apiweb3333333333","image":"api:v1","state":"running","health":"healthy","restart_count":2,"started_at":"2026-12-12T07:00:00Z"}`+
				`]}]}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"stats", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errs.String())
	}
	if errs.Len() != 0 {
		t.Errorf("stderr = %q, want empty", errs.String())
	}
	wantPaths := []string{
		"/v1/projects/demo/environments/dev/stats",
		"/v1/projects/demo/environments/dev/apps",
	}
	if len(paths) != len(wantPaths) || paths[0] != wantPaths[0] || paths[1] != wantPaths[1] {
		t.Fatalf("requests = %v, want %v", paths, wantPaths)
	}

	blocks := containerBlocks(out.String())
	checks := map[string][]string{
		"blogweb111111111":     {"  health: unhealthy", "  restarts: 3", "  uptime: 45s"},
		"blogweb222222222":     {"  health: healthy", "  restarts: 0", "  uptime: 6d"},
		"apiweb3333333333":     {"  health: healthy", "  restarts: -", "  uptime: 3h"},
		"blogdb4444444444ffff": {"  health: no check", "  restarts: 0", "  uptime: 6d"},
	}
	for id, wants := range checks {
		block, ok := blocks[id]
		if !ok {
			t.Fatalf("missing container block for %s in:\n%s", id, out.String())
		}
		for _, want := range wants {
			if !strings.Contains(block, want) {
				t.Errorf("%s block missing %q:\n%s", id, want, block)
			}
		}
	}
}

func TestStatsShowsNoValuesForWhatTheEnvironmentDoesNotManage(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	setReplicaClock(t, func() time.Time { return now })

	appsBody := `[{"managed":false,"ref":{"kind":"compose","name":"ext"},"roles":[{"name":"web","running":1,"replicas":[{"container_id":"ext2222222222222","image":"ext:1","state":"running","health":"healthy","restart_count":2,"started_at":"2026-12-12T07:00:00Z"}]}]}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			io.WriteString(w, `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[{"id":"ffffffffffff9999","cpu_percent":1},{"id":"ext2222222222222","cpu_percent":2}],"containers_fresh":true}`) //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			io.WriteString(w, appsBody) //nolint:errcheck // test fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"stats", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("managed:false run: exit %d, stderr=%q", code, errs.String())
	}
	blocks := containerBlocks(out.String())
	for _, id := range []string{"ffffffffffff9999", "ext2222222222222"} {
		for _, want := range []string{"  health: -", "  restarts: -", "  uptime: -"} {
			if !strings.Contains(blocks[id], want) {
				t.Errorf("%s missing %q:\n%s", id, want, blocks[id])
			}
		}
	}

	// Second run: inventory has no managed key on any app (older agent).
	appsBody = `[{"ref":{"kind":"compose","name":"ext"},"roles":[{"name":"web","running":1,"replicas":[{"container_id":"ext2222222222222","image":"ext:1","state":"running","health":"healthy","restart_count":2,"started_at":"2026-12-12T07:00:00Z"}]}]}]`
	out.Reset()
	errs.Reset()
	if code := Run([]string{"stats", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("no-managed run: exit %d, stderr=%q", code, errs.String())
	}
	blocks = containerBlocks(out.String())
	for _, want := range []string{"  health: healthy", "  restarts: 2", "  uptime: 3h"} {
		if !strings.Contains(blocks["ext2222222222222"], want) {
			t.Errorf("older-agent ext missing %q:\n%s", want, blocks["ext2222222222222"])
		}
	}
}

func TestStatsWatchRereadsTheInventoryForEachSample(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clockCalls := 0
	setReplicaClock(t, func() time.Time {
		clockCalls++
		if clockCalls == 1 {
			return base
		}
		return base.Add(10 * time.Second)
	})

	appsCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			w.Header().Set("Content-Type", "text/event-stream")
			sample := `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[{"id":"c11111111111","cpu_percent":10}],"containers_fresh":true}`
			io.WriteString(w, "event: stats\ndata: "+sample+"\n\nevent: stats\ndata: "+sample+"\n\nevent: done\ndata: {\"complete\":true}\n\n") //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			appsCalls++
			if appsCalls == 1 {
				io.WriteString(w, `[{"managed":true,"ref":{"kind":"compose","name":"blog"},"roles":[{"name":"web","running":1,"replicas":[{"container_id":"c11111111111","state":"running","health":"healthy","restart_count":1,"started_at":"2026-12-12T09:59:15Z"}]}]}]`) //nolint:errcheck // test fixture
			} else {
				io.WriteString(w, `[{"managed":true,"ref":{"kind":"compose","name":"blog"},"roles":[{"name":"web","running":1,"replicas":[{"container_id":"c11111111111","state":"running","health":"unhealthy","restart_count":2,"started_at":"2026-12-12T09:59:15Z"}]}]}]`) //nolint:errcheck // test fixture
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"stats", "--watch", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errs.String())
	}
	if appsCalls != 2 {
		t.Errorf("/apps called %d times, want 2", appsCalls)
	}
	got := out.String()
	i1 := strings.Index(got, "  restarts: 1")
	i2 := strings.Index(got, "  restarts: 2")
	if i1 < 0 || i2 < 0 || i1 >= i2 {
		t.Fatalf("expected restarts 1 then restarts 2:\n%s", got)
	}
	first, second := got[:i2], got[i2:]
	if !strings.Contains(first, "  uptime: 45s") {
		t.Errorf("first sample missing uptime 45s:\n%s", first)
	}
	if !strings.Contains(second, "  uptime: 55s") || !strings.Contains(got, "  health: unhealthy") {
		t.Errorf("second sample missing unhealthy / uptime 55s:\n%s", got)
	}
}

func TestStatsWatchWithSinceIsTheLiveStream(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	setReplicaClock(t, func() time.Time { return now })

	sample := `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[{"id":"c11111111111","cpu_percent":10}],"containers_fresh":true}`
	var lastQuery string
	appsCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			lastQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: stats\ndata: "+sample+"\n\nevent: done\ndata: {\"complete\":true}\n\n") //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			appsCalls++
			io.WriteString(w, `[{"managed":true,"ref":{"kind":"compose","name":"blog"},"roles":[{"name":"web","running":1,"replicas":[{"container_id":"c11111111111","state":"running","health":"healthy","restart_count":1,"started_at":"2026-12-12T09:59:15Z"}]}]}]`) //nolint:errcheck // test fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"stats", "--watch", "--since", "5m", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("text: exit %d, stderr=%q", code, errs.String())
	}
	if !strings.Contains(lastQuery, "watch=1") || !strings.Contains(lastQuery, "since=5m") {
		t.Errorf("query = %q, want watch=1 and since=5m", lastQuery)
	}
	if appsCalls != 1 {
		t.Errorf("text /apps calls = %d, want 1", appsCalls)
	}
	for _, want := range []string{"  health: healthy", "  restarts: 1", "  uptime: 45s"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text output missing %q:\n%s", want, out.String())
		}
	}

	// JSON mode: compact sample line unchanged, no /apps call.
	appsCalls = 0
	out.Reset()
	errs.Reset()
	if code := Run([]string{"stats", "--watch", "--since", "5m", "--json", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("json: exit %d, stderr=%q", code, errs.String())
	}
	if appsCalls != 0 {
		t.Errorf("json /apps calls = %d, want 0", appsCalls)
	}
	if out.String() != sample+"\n" {
		t.Errorf("json output = %q, want %q", out.String(), sample+"\n")
	}
	if strings.Contains(out.String(), "uptime") || strings.Contains(out.String(), "restarts") {
		t.Errorf("json output leaked uptime/restarts: %q", out.String())
	}
}

func TestStatsSinceLeavesTheReplicaValuesOut(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	appsCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			io.WriteString(w, `[{"time":"2026-12-12T09:55:00Z","host":{},"containers":[{"id":"c11111111111","cpu_percent":10}]},{"time":"2026-12-12T09:56:00Z","host":{},"containers":[{"id":"c11111111111","cpu_percent":12}]}]`) //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			appsCalls++
			io.WriteString(w, `[]`) //nolint:errcheck // test fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"stats", "--since", "5m", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errs.String())
	}
	if appsCalls != 0 {
		t.Errorf("/apps called %d times for --since, want 0", appsCalls)
	}
	for _, bad := range []string{"uptime:", "health:", "restarts:"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("--since output unexpectedly contains %q:\n%s", bad, out.String())
		}
	}
}

func TestStatsJSONIsTheSampleAsBefore(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	body := `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[{"id":"c11111111111","cpu_percent":10}],"containers_fresh":true}`
	appsCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			if r.URL.Query().Get("watch") == "1" {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "event: stats\ndata: "+body+"\n\nevent: stats\ndata: "+body+"\n\nevent: done\ndata: {\"complete\":true}\n\n") //nolint:errcheck // test fixture
				return
			}
			io.WriteString(w, body) //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			appsCalls++
			io.WriteString(w, `[]`) //nolint:errcheck // test fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"stats", "--json", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("--json: exit %d, stderr=%q", code, errs.String())
	}
	var wantPretty bytes.Buffer
	if err := json.Indent(&wantPretty, []byte(body), "", "  "); err != nil {
		t.Fatal(err)
	}
	if out.String() != wantPretty.String()+"\n" {
		t.Errorf("--json output = %q, want %q", out.String(), wantPretty.String()+"\n")
	}

	out.Reset()
	errs.Reset()
	if code := Run([]string{"stats", "--watch", "--json", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("--watch --json: exit %d, stderr=%q", code, errs.String())
	}
	if want := body + "\n" + body + "\n"; out.String() != want {
		t.Errorf("--watch --json output = %q, want %q", out.String(), want)
	}
	if appsCalls != 0 {
		t.Errorf("/apps called %d times for JSON modes, want 0", appsCalls)
	}
}

func TestStatsPrintsMetricsWhenTheInventoryCannotBeRead(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	sample := `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[{"id":"c11111111111","cpu_percent":12.5}],"containers_fresh":true}`
	appsStatus := http.StatusInternalServerError
	appsBody := `{"error":"boom"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			if r.URL.Query().Get("watch") == "1" {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "event: stats\ndata: "+sample+"\n\nevent: stats\ndata: "+sample+"\n\nevent: done\ndata: {\"complete\":true}\n\n") //nolint:errcheck // test fixture
				return
			}
			io.WriteString(w, sample) //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			w.WriteHeader(appsStatus)
			io.WriteString(w, appsBody) //nolint:errcheck // test fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	for _, tc := range []struct {
		name   string
		status int
		body   string
		args   []string
	}{
		{"500 response", http.StatusInternalServerError, `{"error":"boom"}`, []string{"stats", "-e", "dev", "--config", cfg}},
		{"invalid JSON", http.StatusOK, `not-json`, []string{"stats", "-e", "dev", "--config", cfg}},
		{"watch prints note once", http.StatusInternalServerError, `{"error":"boom"}`, []string{"stats", "--watch", "-e", "dev", "--config", cfg}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appsStatus, appsBody = tc.status, tc.body
			var out, errs bytes.Buffer
			if code := Run(tc.args, &out, &errs); code != 0 {
				t.Fatalf("exit %d, want 0; stderr=%q", code, errs.String())
			}
			if errs.String() != statsInventoryNote {
				t.Errorf("stderr = %q, want %q", errs.String(), statsInventoryNote)
			}
			for _, want := range []string{"  cpu_percent: 12.5", "  health: -", "  restarts: -", "  uptime: -"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("stdout missing %q:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestStatsWithoutContainersReadsNoInventory(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	appsCalls := 0
	body := `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[],"containers_fresh":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			io.WriteString(w, body) //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			appsCalls++
			io.WriteString(w, `[]`) //nolint:errcheck // test fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty containers", `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[],"containers_fresh":true}`},
		{"object containers", `{"time":"2026-12-12T10:00:00Z","host":{},"containers":{"error":"bad"},"containers_fresh":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body = tc.body
			var out, errs bytes.Buffer
			if code := Run([]string{"stats", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
				t.Fatalf("exit %d, stderr=%q", code, errs.String())
			}
			if appsCalls != 0 {
				t.Errorf("/apps called %d times, want 0", appsCalls)
			}
		})
	}
}

func TestStatsAgainstAnAgentWithoutStartedAt(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	setReplicaClock(t, func() time.Time { return now })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/demo/environments/dev/stats":
			io.WriteString(w, `{"time":"2026-12-12T10:00:00Z","host":{},"containers":[{"id":"c11111111111","cpu_percent":10}],"containers_fresh":true}`) //nolint:errcheck // test fixture
		case "/v1/projects/demo/environments/dev/apps":
			io.WriteString(w, `[{"managed":true,"ref":{"kind":"compose","name":"blog"},"roles":[{"name":"web","running":1,"replicas":[{"container_id":"c11111111111","state":"running","health":"healthy","restart_count":2}]}]}]`) //nolint:errcheck // test fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"stats", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errs.String())
	}
	for _, want := range []string{"  health: healthy", "  restarts: 2", "  uptime: -"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout missing %q:\n%s", want, out.String())
		}
	}
}
