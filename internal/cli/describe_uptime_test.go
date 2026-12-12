package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDescribeShowsEachReplicasUptime(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	setReplicaClock(t, func() time.Time { return now })

	body := `{"ref":{"kind":"image","name":"api"},"roles":[{"name":"web","desired":3,"running":3,"replicas":[` +
		`{"container_id":"aaa111111111","image":"api:v1","state":"running","health":"healthy","started_at":"2026-12-12T06:48:00Z"},` +
		`{"container_id":"bbb222222222","image":"api:v1","state":"running","health":"healthy","started_at":"2026-12-12T10:00:30Z"},` +
		`{"container_id":"ccc333333333","image":"api:v1","state":"running","health":"healthy"}` +
		`]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body) //nolint:errcheck // test fixture
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"describe", "api", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errs.String())
	}

	blocks := map[string]string{}
	for _, para := range strings.Split(out.String(), "\n\n") {
		for _, id := range []string{"aaa111111111", "bbb222222222", "ccc333333333"} {
			if strings.Contains(para, "container_id: "+id) {
				blocks[id] = para
			}
		}
	}
	if len(blocks) != 3 {
		t.Fatalf("expected 3 replica blocks, got %d:\n%s", len(blocks), out.String())
	}
	for _, want := range []string{"started_at: 2026-12-12T06:48:00Z", "uptime: 3h"} {
		if !strings.Contains(blocks["aaa111111111"], want) {
			t.Errorf("replica 1 block missing %q:\n%s", want, blocks["aaa111111111"])
		}
	}
	if !strings.Contains(blocks["bbb222222222"], "uptime: 0s") {
		t.Errorf("replica 2 block missing uptime: 0s:\n%s", blocks["bbb222222222"])
	}
	if strings.Contains(blocks["ccc333333333"], "uptime:") {
		t.Errorf("replica 3 block unexpectedly has uptime:\n%s", blocks["ccc333333333"])
	}
}

func TestDescribeJSONCarriesStartedAtUnchanged(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	setReplicaClock(t, func() time.Time { return now })

	body := `{"ref":{"kind":"image","name":"api"},"roles":[{"name":"web","desired":1,"running":1,"replicas":[{"container_id":"aaa111111111","image":"api:v1","state":"running","health":"healthy","started_at":"2026-12-12T06:48:00Z"}]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body) //nolint:errcheck // test fixture
	}))
	defer srv.Close()

	cfg := ingressCLIConfig(t, srv.URL)
	var out, errs bytes.Buffer
	if code := Run([]string{"describe", "api", "--json", "-e", "dev", "--config", cfg}, &out, &errs); code != 0 || errs.Len() != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errs.String())
	}

	var want bytes.Buffer
	if err := json.Indent(&want, []byte(body), "", "  "); err != nil {
		t.Fatal(err)
	}
	if out.String() != want.String()+"\n" {
		t.Errorf("describe --json = %q, want %q", out.String(), want.String()+"\n")
	}
	if !strings.Contains(out.String(), `"started_at": "2026-12-12T06:48:00Z"`) {
		t.Errorf("describe --json missing started_at:\n%s", out.String())
	}
	if strings.Contains(out.String(), `"uptime"`) {
		t.Errorf("describe --json leaked uptime key:\n%s", out.String())
	}
}
