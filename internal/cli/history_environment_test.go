package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
)

// historyAgent answers the history of the environment with rows, or with no route for it when rows is empty, as an agent
// of an earlier release does. Every other path has no route.
func historyAgent(t *testing.T, rows string) (run func(args ...string) (int, string, string), paths *[]string) {
	t.Helper()
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/projects/demo/environments/dev/")
		if !strings.HasPrefix(path, "/v1/environments/") { // the probe for an agent from before projects
			asked = append(asked, path)
		}
		if path == "history" && rows != "" {
			fmt.Fprint(w, rows)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"code":"not_found","message":"not found"}`)
	}))
	t.Cleanup(server.Close)
	config := diagnosticsConfig(t, server.URL)
	return func(args ...string) (int, string, string) {
		var out, errs bytes.Buffer
		code := Run(append(args, "-e", "dev", "--config", config), &out, &errs)
		return code, out.String(), errs.String()
	}, &asked
}

func TestHistoryWithoutAnAppShowsTheOperationsOfNoApp(t *testing.T) {
	run, paths := historyAgent(t, `[{"app":"","commit":"","created":"2026-11-18T10:00:00Z","kind":"destroy","operation_id":"op2","reason":"destroy failed","state":"failed"},`+
		`{"app":"","commit":"","created":"2026-11-17T10:00:00Z","kind":"prune","operation_id":"op1","state":"succeeded"}]`)

	code, out, errs := run("history")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, line := range []string{"kind: destroy\n", "operation_id: op2\n", "reason: destroy failed\n", "state: failed\n", "kind: prune\n", "state: succeeded\n"} {
		if !strings.Contains(out, line) {
			t.Fatalf("text history lacks %q:\n%s", line, out)
		}
	}
	code, out, errs = run("history", "--json")
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); code != 0 || err != nil || len(rows) != 2 || rows[0]["operation_id"] != "op2" || rows[0]["app"] != "" {
		t.Fatalf("history --json: exit %d, %v, %s\n%s", code, err, errs, out)
	}
	if strings.Join(*paths, " ") != "history history" {
		t.Fatalf("asked %q", *paths)
	}
}

func TestHistoryWithoutAnAppPrintsAnEmptyListAsAnAppDoes(t *testing.T) {
	run, _ := historyAgent(t, "[]")
	if code, out, errs := run("history"); code != 0 || out != "" || errs != "" {
		t.Fatalf("text: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	if code, out, errs := run("history", "--json"); code != 0 || out != "[]\n" || errs != "" {
		t.Fatalf("json: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestHistoryWithoutAnAppOnAnOlderAgentSaysToUpgradeIt(t *testing.T) {
	run, _ := historyAgent(t, "")
	want := "agent returned HTTP 404: " + agentclient.OlderAgentMessage + "\n"
	for _, args := range [][]string{{"history"}, {"history", "--json"}} {
		if code, out, errs := run(args...); code != 1 || out != "" || errs != want {
			t.Fatalf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}

// An app's history, also of the empty name, is another route: its 404 is the agent's own.
func TestHistoryOfAnAppKeepsTheAgentsNotFound(t *testing.T) {
	run, paths := historyAgent(t, "[]")
	for _, app := range []string{"api", ""} {
		if code, out, errs := run("history", app); code != 1 || out != "" || errs != "agent returned HTTP 404: not found\n" {
			t.Fatalf("app %q: exit %d, stdout %q, stderr %q", app, code, out, errs)
		}
	}
	if strings.Join(*paths, " ") != "history/api history/" {
		t.Fatalf("asked %q", *paths)
	}
}

func TestWaitAndHistoryDiffStillNeedAnApp(t *testing.T) {
	run, paths := historyAgent(t, "[]")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"wait"}, "command requires an app"},
		{[]string{"history", "--diff", "2"}, historyDiffUsage},
		{[]string{"history", "--diff", ""}, "command requires an app"},
	} {
		if code, out, errs := run(tc.args...); code != 2 || out != "" || !strings.Contains(errs, tc.want) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", tc.args, code, out, errs)
		}
	}
	if len(*paths) != 0 {
		t.Fatalf("asked %q", *paths)
	}
}
