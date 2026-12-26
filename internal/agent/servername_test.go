package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// A server that is not a key of the manifest's servers is refused with a fixed error that does not repeat it, so a
// hand-edited name never reaches the checks, the stats or the server list. Parsing refuses it, for a caller such as setup
// recovery that reads agent.json without validating it, and so does Validate. Without the key the hostname still names
// the server.
func TestAgentFileRefusesAMalformedServer(t *testing.T) {
	const want = "server must be a name of the manifest's servers: lowercase letters, digits, - and _"
	parse := map[string]func([]byte) error{
		"ParseFile": func(b []byte) error { _, err := ParseFile(b); return err },
		"ParseFileWithClusterPresence": func(b []byte) error {
			_, _, err := ParseFileWithClusterPresence(b)
			return err
		},
	}
	for _, name := range []string{"edge 1", "edge\n", "Edge", "-edge", "edge.example", strings.Repeat("a", 254), strings.Repeat("a", 64)} {
		f := testFile(testHosted("shop", "prod", "shop-prod"))
		f.Server = name
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		for parser, read := range parse {
			if err := read(b); err == nil || err.Error() != "agent.json: "+want {
				t.Errorf("%s(%q): %v, want %q", parser, name, err, "agent.json: "+want)
			}
		}
		if err := f.Validate(); err == nil || err.Error() != want {
			t.Errorf("Validate(%q): %v, want %q", name, err, want)
		}
	}
	for _, name := range []string{"", "edge", "api-1", "db_2", strings.Repeat("a", 63)} {
		f := testFile(testHosted("shop", "prod", "shop-prod"))
		f.Server = name
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		for parser, read := range parse {
			if err := read(b); err != nil {
				t.Errorf("%s(%q): %v", parser, name, err)
			}
		}
		if err := f.Validate(); err != nil {
			t.Errorf("Validate(%q): %v", name, err)
		}
	}
}

// The agent's server is named by agent.json's server, which setup writes from the manifest's servers, or else by the
// hostname. The cluster checks name the same server as the engine.
func TestAgentServerNameFromFile(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		t.Fatalf("hostname unavailable: %v", err)
	}
	base, err := json.Marshal(testFile(testHosted("shop", "prod", "shop-prod")))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, key, want string }{
		{"set", `,"server":"edge"`, "edge"},
		{"absent", "", hostname},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := ParseFile([]byte(string(base[:len(base)-1]) + tc.key + "}"))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := f.ServerName(); err != nil || got != tc.want {
				t.Errorf("server name %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	sh, f, _, _ := clusterRouteFile(t)
	f.Server = "edge"
	h := openClusterRouteHost(t, sh, f)
	ctx := context.Background()
	if err := h.cluster.store.PutCheck(ctx, state.CheckState{Name: "public_ports", State: "warning"}); err != nil {
		t.Fatal(err)
	}
	rows, err := h.cluster.CheckRows(ctx)
	if err != nil || len(rows) != 1 || rows[0].Server != "edge" {
		t.Errorf("cluster check rows %+v, %v; want the server edge", rows, err)
	}
}

// keptVolumeFile is hostedFile for the agent named desktop-1 on the machine Desktop-1, each environment with one volume
// kept while the agent went by the hostname.
func keptVolumeFile(t *testing.T, ids ...scope.ID) (Shared, File) {
	t.Helper()
	sh, f := hostedFile(t, ids...)
	f.Server = "desktop-1"
	sh.Engine = engine.New(filepath.Join(t.TempDir(), "missing.sock"), "desktop-1", nil)
	sh.Hostname = func() (string, error) { return "Desktop-1", nil }
	for _, c := range f.Configs() {
		s, err := state.Open(c.StateDir, c.KeyFile, c.Environment)
		if err != nil {
			t.Fatal(err)
		}
		op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "rm", ActorID: "admin", Kind: "remove", App: "web", PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ForgetAppRetaining(t.Context(), op.ID, "web", []state.RetainedData{{App: "web", Volume: "web_data", Server: "Desktop-1", Kind: "image"}}, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return sh, f
}

func keptServers(t *testing.T, h *Host, id scope.ID) string {
	t.Helper()
	rows, err := h.runtimes[id].deployment.Store.RetainedData(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	var servers []string
	for _, r := range rows {
		servers = append(servers, r.Server)
	}
	return strings.Join(servers, ",")
}

// Open renames the volumes kept under the hostname in every environment, before Start recovers or a request is served.
func TestOpenRenamesVolumesKeptUnderTheHostname(t *testing.T) {
	a, b := scope.ID{Project: "one", Environment: "prod"}, scope.ID{Project: "two", Environment: "prod"}
	sh, f := keptVolumeFile(t, a, b)
	for _, start := range []string{"first", "second"} {
		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		gotA, gotB := keptServers(t, h, a), keptServers(t, h, b)
		h.Close()
		if gotA != "desktop-1" || gotB != "desktop-1" {
			t.Fatalf("%s start: volumes kept on %q and %q, want desktop-1", start, gotA, gotB)
		}
	}
}

// Only an agent without a server name needs the machine's hostname: a named one starts without it and leaves the kept
// volumes' records as they are.
func TestOnlyAnUnnamedAgentNeedsTheHostname(t *testing.T) {
	id := scope.ID{Project: "one", Environment: "prod"}
	sh, f := keptVolumeFile(t, id)
	sh.Hostname = func() (string, error) { return "", errors.New("no hostname") }
	h, err := Open(sh, f)
	if err != nil {
		t.Fatalf("named agent: %v", err)
	}
	failed, kept := h.failed[id], keptServers(t, h, id)
	h.Close()
	if failed != "" || kept != "Desktop-1" {
		t.Fatalf("named agent: environment failure %q, volume kept on %q; want none and Desktop-1", failed, kept)
	}

	f.Server = ""
	h, err = Open(sh, f)
	if h != nil {
		h.Close()
	}
	if err == nil || !strings.HasPrefix(err.Error(), "cannot read server hostname") {
		t.Fatalf("unnamed agent: %v, want the hostname failure", err)
	}
}

// An environment whose kept volumes cannot be renamed does not start, with a fixed reason, and the others do.
func TestOpenFailsTheEnvironmentWhoseKeptVolumesStay(t *testing.T) {
	a, b := scope.ID{Project: "one", Environment: "prod"}, scope.ID{Project: "two", Environment: "prod"}
	sh, f := keptVolumeFile(t, a, b)
	db, err := sql.Open("sqlite", filepath.Join(f.Environments[0].StateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER fail_rename BEFORE UPDATE ON retained_data BEGIN SELECT RAISE(ABORT,'private-driver-text'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	sh.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const want = "cannot rename the server of kept volumes"
	if h.failed[a] != want || h.failed[b] != "" {
		t.Fatalf("failed environments %v, want only %s: %s", h.failed, a, want)
	}
	if out := logs.String(); !strings.Contains(out, "one/prod: "+want) || strings.Contains(out, "private-driver-text") {
		t.Fatalf("log %s, want the fixed text only", out)
	}
	if got := keptServers(t, h, b); got != "desktop-1" {
		t.Fatalf("the other environment's volume is kept on %q, want desktop-1", got)
	}
}
