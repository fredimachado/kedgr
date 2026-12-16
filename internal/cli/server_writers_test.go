package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/nodeproto"
	"kedgr/internal/state"
)

const testNodeID = "abcdefghijklmnopqrstuvwxy"

// clusterState makes a stopped, claimed cluster store in a temp directory and returns its configuration.
func clusterState(t *testing.T) agent.ClusterConfig {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cluster")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(dir, key, state.ClusterEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Claim(context.Background(), state.ClusterProject)
	if closeErr := s.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	return agent.ClusterConfig{StateDir: dir, KeyFile: key}
}

// serverToken reads the token the cluster store holds for nodeID.
func serverToken(t *testing.T, c agent.ClusterConfig, nodeID string) []byte {
	t.Helper()
	s, err := state.Open(c.StateDir, c.KeyFile, state.ClusterEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() //nolint:errcheck // the token read determines the result
	token, err := s.ServerToken(context.Background(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// anotherNode is the agent's own Swarm node in a test whose registrations name testNodeID.
func anotherNode(context.Context) (string, error) { return "zyxwvutsrqponmlkjihgfedcb", nil }

// server-register refuses the agent's own node, which needs no kedgr node, with a fixed text and no change to the store;
// a Swarm node it cannot read is refused the same way, since it cannot tell.
func TestServerRegisterRefusesTheAgentsOwnNode(t *testing.T) {
	ctx := context.Background()
	c := clusterState(t)
	address := netip.MustParseAddrPort("10.0.0.5:7711")
	for _, tc := range []struct {
		name string
		self func(context.Context) (string, error)
		want string
	}{
		{"own node", func(context.Context) (string, error) { return testNodeID, nil }, "server-register: this is the agent's own node; it needs no kedgr node\n"},
		{"unreadable", func(context.Context) (string, error) { return "", errors.New("docker down") }, "server-register: cannot read the agent's Swarm node\n"},
	} {
		var out, errs bytes.Buffer
		if code := registerServer(ctx, c, testNodeID, address, tc.self, &out, &errs); code != 1 || out.Len() != 0 || errs.String() != tc.want {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", tc.name, code, out.String(), errs.String())
		}
	}
	s, err := state.Open(c.StateDir, c.KeyFile, state.ClusterEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() //nolint:errcheck // the listing determines the result
	if servers, err := s.Servers(ctx); err != nil || len(servers) != 0 {
		t.Fatalf("servers %v, %v; want none", servers, err)
	}
}

// server-register prints exactly one digest line and never the token, which the store holds; a second registration
// rotates the token; server-unregister removes it, and succeeds again when it is absent.
func TestServerRegisterWritesOnlyTheDigest(t *testing.T) {
	ctx := context.Background()
	c := clusterState(t)
	address := netip.MustParseAddrPort("10.0.0.5:7711")
	digestLine := regexp.MustCompile(`\Asha256:[0-9a-f]{64}\n\z`)
	var tokens [][]byte
	for range 2 {
		var out, errs bytes.Buffer
		if code := registerServer(ctx, c, testNodeID, address, anotherNode, &out, &errs); code != 0 || !digestLine.MatchString(out.String()) || errs.Len() != 0 {
			t.Fatalf("server-register: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
		}
		token := serverToken(t, c, testNodeID)
		if len(token) != 32 || out.String() != "sha256:"+nodeproto.TokenDigest(token)+"\n" {
			t.Fatalf("stored token of %d bytes, printed %q", len(token), out.String())
		}
		for _, leak := range [][]byte{token, []byte(hex.EncodeToString(token)), []byte(base64.RawURLEncoding.EncodeToString(token)), []byte(base64.StdEncoding.EncodeToString(token))} {
			if bytes.Contains(out.Bytes(), leak) || bytes.Contains(errs.Bytes(), leak) {
				t.Fatalf("the output holds the token: stdout %q, stderr %q", out.String(), errs.String())
			}
		}
		tokens = append(tokens, token)
	}
	if bytes.Equal(tokens[0], tokens[1]) {
		t.Fatal("a second registration kept the token")
	}
	for range 2 {
		var out, errs bytes.Buffer
		if code := unregisterServer(ctx, c, testNodeID, &out, &errs); code != 0 || out.Len() != 0 || errs.Len() != 0 {
			t.Fatalf("server-unregister: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
		}
	}
	var out, errs bytes.Buffer
	if code := registerServer(ctx, agent.ClusterConfig{StateDir: filepath.Join(t.TempDir(), "none"), KeyFile: c.KeyFile}, testNodeID, address, anotherNode, &out, &errs); code != 1 ||
		out.Len() != 0 || errs.String() != "server-register: cannot store the server\n" {
		t.Fatalf("server-register without a cluster state: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
}

// Each server command refuses a malformed line with its usage line and exit 2 before it looks at the user, the
// configuration or any state: on a system other than Linux the next check would answer exit 1.
func TestServerWritersRefuseUsageFirst(t *testing.T) {
	if _, _, ok := serverCommandArgs("server-ids", nil); !ok {
		t.Error("server-ids must accept zero arguments")
	}
	const (
		register   = "server-register: expected a Swarm node ID and a private ADDRESS:PORT\n"
		unregister = "server-unregister: expected a Swarm node ID\n"
		digest     = "server-digest: expected a Swarm node ID\n"
	)
	for _, c := range []struct {
		args  []string
		usage string
	}{
		{[]string{"server-ids", testNodeID}, "server-ids: expected no arguments\n"},
		{[]string{"server-ids", "--", "x"}, "server-ids: expected no arguments\n"},
		{[]string{"server-register"}, register},
		{[]string{"server-register", testNodeID}, register},
		{[]string{"server-register", strings.ToUpper(testNodeID), "10.0.0.5:7711"}, register},
		{[]string{"server-register", testNodeID[:24], "10.0.0.5:7711"}, register},
		{[]string{"server-register", testNodeID, "0.0.0.0:7711"}, register},
		{[]string{"server-register", testNodeID, "203.0.113.5:7711"}, register},
		{[]string{"server-register", testNodeID, "10.0.0.5"}, register},
		{[]string{"server-register", testNodeID, "10.0.0.5:0"}, register},
		{[]string{"server-register", testNodeID, "10.0.0.5:7711", "--", "x"}, register},
		{[]string{"server-register", "--", "x"}, register},
		{[]string{"server-unregister"}, unregister},
		{[]string{"server-unregister", "node"}, unregister},
		{[]string{"server-unregister", testNodeID, "--", "x"}, unregister},
		{[]string{"server-unregister", "--", "x"}, unregister},
		{[]string{"server-digest"}, digest},
		{[]string{"server-digest", testNodeID + "a"}, digest},
		{[]string{"server-digest", testNodeID, "--", "x"}, digest},
		{[]string{"server-digest", "--", "x"}, digest},
	} {
		code, out, errs := runCLI(append([]string{"agent"}, c.args...)...)
		if code != 2 || out != "" || errs != c.usage {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", c.args, code, out, errs)
		}
	}
}

func TestServerIDsPrintsOnlyCompleteRegistrationIDs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the probe runs on the Linux server")
	}
	ctx := t.Context()
	c := clusterState(t)
	var out, errs bytes.Buffer
	if code := printServerIDs(ctx, c.StateDir, &out, &errs); code != 0 || out.String() != "[]\n" || errs.Len() != 0 {
		t.Errorf("empty IDs: exit %d stdout %q stderr %q", code, out.String(), errs.String())
	}
	for _, id := range []string{"zyxwvutsrqponmlkjihgfedcb", testNodeID} {
		if err := agent.RegisterServer(ctx, c, id, netip.MustParseAddrPort("10.0.0.5:7711"), []byte("private registration token")); err != nil {
			t.Fatal(err)
		}
	}
	s, err := state.Open(c.StateDir, c.KeyFile, state.ClusterEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() //nolint:errcheck // The helper assertions determine the result; close releases ownership.
	out.Reset()
	errs.Reset()
	if code := printServerIDs(ctx, c.StateDir, &out, &errs); code != 0 || out.String() != "[\"abcdefghijklmnopqrstuvwxy\",\"zyxwvutsrqponmlkjihgfedcb\"]\n" || errs.Len() != 0 {
		t.Errorf("owned IDs: exit %d stdout %q stderr %q", code, out.String(), errs.String())
	}
	out.Reset()
	errs.Reset()
	if code := printServerIDs(ctx, filepath.Join(t.TempDir(), "absent"), &out, &errs); code != 1 || out.Len() != 0 || errs.String() != "server-ids: cannot read the cluster state\n" {
		t.Errorf("failed IDs: exit %d stdout %q stderr %q", code, out.String(), errs.String())
	}
	errs.Reset()
	if code := printServerIDs(ctx, c.StateDir, failingWriter{}, &errs); code != 1 || errs.String() != "server-ids: cannot write the answer\n" {
		t.Errorf("write failure: exit %d stderr %q", code, errs.String())
	}
}

// server-digest prints the registered digest, or none.
func TestServerDigestPrintsTheDigestOrNone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the probe runs on the Linux server")
	}
	ctx := context.Background()
	c := clusterState(t)
	var out, errs bytes.Buffer
	if code := printServerDigest(ctx, c.StateDir, testNodeID, &out, &errs); code != 0 || out.String() != "none\n" || errs.Len() != 0 {
		t.Fatalf("absent: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
	out.Reset()
	if code := registerServer(ctx, c, testNodeID, netip.MustParseAddrPort("10.0.0.5:7711"), anotherNode, &out, &errs); code != 0 {
		t.Fatalf("server-register: exit %d, stderr %q", code, errs.String())
	}
	registered := out.String()
	out.Reset()
	if code := printServerDigest(ctx, c.StateDir, testNodeID, &out, &errs); code != 0 || out.String() != registered || errs.Len() != 0 {
		t.Fatalf("registered: exit %d, stdout %q, want %q, stderr %q", code, out.String(), registered, errs.String())
	}
	out.Reset()
	if code := printServerDigest(ctx, filepath.Join(t.TempDir(), "none"), testNodeID, &out, &errs); code != 1 || out.Len() != 0 ||
		errs.String() != "server-digest: cannot read the cluster state\n" {
		t.Fatalf("no state: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
}
