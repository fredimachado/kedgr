package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDescribeShowsTaskRestarts(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	body := `{"ref":{"kind":"swarm","name":"api"},"roles":[{"name":"web","desired":3,"running":3,"replicas":[` +
		`{"task_id":"aaa","image":"api:v1","state":"running","health":"healthy","restart_count":0,"task_restarts":{"count":4,"at_least":true}},` +
		`{"task_id":"bbb","image":"api:v1","state":"running","health":"healthy","restart_count":0,"task_restarts":{"count":0}},` +
		`{"task_id":"ccc","image":"api:v1","state":"running","health":"healthy","restart_count":0}` +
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
		for _, id := range []string{"aaa", "bbb", "ccc"} {
			if strings.Contains(para, "task_id: "+id) {
				blocks[id] = para
			}
		}
	}
	if len(blocks) != 3 {
		t.Fatalf("expected 3 replica blocks, got %d:\n%s", len(blocks), out.String())
	}
	if !strings.Contains(blocks["aaa"], "task_restarts: 4+") {
		t.Errorf("replica 1 block missing task_restarts: 4+:\n%s", blocks["aaa"])
	}
	for _, id := range []string{"bbb", "ccc"} {
		if strings.Contains(blocks[id], "task_restarts") {
			t.Errorf("replica %s block shows task_restarts:\n%s", id, blocks[id])
		}
	}
}
