package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
)

// readCommand is one command that the read-only parser in Run serves, with the positional arguments it takes.
type readCommand struct {
	name string
	args []string
}

var readCommands = []readCommand{
	{"ps", nil},
	{"describe", []string{"api"}},
	{"logs", []string{"api"}},
	{"stats", nil},
	{"df", nil},
	{"doctor", nil},
	{"checks", nil},
	{"jobs", nil},
	{"agent-info", nil},
}

func TestReadCommandsRejectAnUnknownFlagBeforeCallingTheAgent(t *testing.T) {
	for _, flag := range [][]string{{"--manifest-dir", "x"}, {"-x"}, {"--tail=5"}} {
		for _, rc := range readCommands {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			args := append([]string{rc.name}, rc.args...)
			args = append(args, "-e", "dev", "--config", ingressCLIConfig(t, server.URL))
			args = append(args, flag...)
			var out, errout bytes.Buffer
			code := Run(args, &out, &errout)
			server.Close()
			name, _, attached := strings.Cut(flag[0], "=")
			if attached {
				name += "=..." // What is attached to the name is left out.
			}
			if want := "unknown flag " + name + "\n"; code != 2 || !strings.Contains(errout.String(), want) {
				t.Errorf("%s %v: exit %d stderr %q, want exit 2 with %q", rc.name, flag, code, errout.String(), want)
			}
			if calls.Load() != 0 {
				t.Errorf("%s %v: the agent was called %d times", rc.name, flag, calls.Load())
			}
		}
	}
}

// --tail exists, so the refusal of --tail=5 has to show that the = is what is not read.
func TestAnAttachedValueIsShownAsLeftOut(t *testing.T) {
	code, out, errs := runCLI("logs", "api", "--tail=5")
	if want := "unknown flag --tail=...\nusage: kedgr logs APP [flags]\n"; code != 2 || out != "" || errs != want {
		t.Errorf("exit %d, stdout %q, stderr %q, want exit 2 and %q", code, out, errs, want)
	}
}

func TestReadCommandsKeepEveryFlagTheyAccept(t *testing.T) {
	const streamDone = "event: done\ndata: {\"complete\":true}\n\n"
	for name, tc := range map[string]struct {
		cmd   string
		args  []string
		flags []string
		body  string
		query url.Values // what the request must carry
	}{
		"ps json":       {"ps", nil, []string{"--json"}, `[]`, nil},
		"describe json": {"describe", []string{"api"}, []string{"--json"}, `{}`, nil},
		"logs filters": {"logs", []string{"api"}, []string{"--tail", "5", "--grep", "x", "--since", "1h", "--role", "web", "--replica", "2"}, `[]`,
			url.Values{"tail": {"5"}, "grep": {"x"}, "since": {"1h"}, "role": {"web"}, "replica": {"2"}}},
		"logs follow": {"logs", []string{"api"}, []string{"-f"}, streamDone, url.Values{"follow": {"1"}}},
		"stats since": {"stats", nil, []string{"--since", "5m"}, `{}`, url.Values{"since": {"5m"}}},
		"stats watch": {"stats", nil, []string{"--watch"}, streamDone, url.Values{"watch": {"1"}}},
		"df":          {"df", nil, nil, `{}`, nil},
		"doctor json": {"doctor", nil, []string{"--json"}, `{"checks":[]}`, nil},
		"checks json": {"checks", nil, []string{"--json"}, `[]`, nil},
		"jobs json":   {"jobs", nil, []string{"--json"}, `[]`, nil},
		"agent-info":  {"agent-info", nil, nil, `{}`, nil},
	} {
		var query string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			if strings.HasPrefix(tc.body, "event:") {
				w.Header().Set("Content-Type", "text/event-stream")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(tc.body))
		}))
		args := append([]string{tc.cmd}, tc.args...)
		args = append(args, "-e", "dev", "--config", ingressCLIConfig(t, server.URL))
		args = append(args, tc.flags...)
		var out, errout bytes.Buffer
		code := Run(args, &out, &errout)
		server.Close()
		if code != 0 || strings.Contains(errout.String(), "unknown flag") {
			t.Errorf("%s: exit %d stderr %q", name, code, errout.String())
			continue
		}
		got, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		for key, want := range tc.query {
			if got.Get(key) != want[0] {
				t.Errorf("%s: request %s=%q, want %q (query %q)", name, key, got.Get(key), want[0], query)
			}
		}
	}
}

func TestReadCommandsRefuseDashDashWithUsage(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	missingCfg := filepath.Join(t.TempDir(), "missing.json")
	validCfg := ingressCLIConfig(t, server.URL)
	t.Setenv(agentclient.ConfigEnv, missingCfg)

	commands := []struct {
		cmd  string
		base []string
		want string
	}{
		{"ps", nil, "usage: kedgr ps [flags]"},
		{"describe", []string{"api"}, "usage: kedgr describe APP [flags]"},
		{"stats", nil, "usage: kedgr stats [flags]"},
		{"logs", []string{"api"}, "usage: kedgr logs APP [flags]"},
		{"df", nil, "usage: kedgr df [flags]"},
		{"doctor", nil, "usage: kedgr doctor [flags]"},
		{"checks", nil, "usage: kedgr checks [--cluster | accept public_ports] [flags]"},
		{"jobs", nil, "usage: kedgr jobs [flags]"},
		{"server", []string{"list"}, "usage: kedgr server <list|drain|activate|remove> [NAME] -e ENV [--project P] [--manifest-dir DIR] [--timeout 10m] [--dry-run] [--json]"},
		{"agent-info", nil, "usage: kedgr agent-info [flags]"},
		{"agent", nil, "usage: kedgr agent [flags]"},
	}

	check := func(t *testing.T, args []string, want string) {
		t.Helper()
		for _, suffix := range [][]string{nil, {"-e", "dev", "--config", validCfg}} {
			argv := append(slices.Clone(args), suffix...)
			var out, errs bytes.Buffer
			code := Run(argv, &out, &errs)
			if code != 2 || out.Len() != 0 || errs.String() != want+"\n" {
				t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 2, empty stdout, stderr %q",
					argv, code, out.String(), errs.String(), want+"\n")
			}
		}
	}

	for _, tc := range commands {
		t.Run(tc.cmd, func(t *testing.T) {
			prefix := append([]string{tc.cmd}, tc.base...)
			check(t, append(slices.Clone(prefix), "--", "--help"), tc.want)
			check(t, append(slices.Clone(prefix), "-e", "--", "--help"), tc.want)
			check(t, append(slices.Clone(prefix), "--help", "--", "x"), tc.want)
		})
	}

	t.Run("ps extra value flags and json", func(t *testing.T) {
		want := "usage: kedgr ps [flags]"
		check(t, []string{"ps", "--project", "--", "--help"}, want)
		check(t, []string{"ps", "--config", "--", "--help"}, want)
		check(t, []string{"ps", "--json", "--", "--help"}, want)
	})

	t.Run("agent config value flag", func(t *testing.T) {
		check(t, []string{"agent", "--config", "--", "--help"}, "usage: kedgr agent [flags]")
	})

	if n := calls.Load(); n != 0 {
		t.Fatalf("refused commands sent %d HTTP requests", n)
	}
}
