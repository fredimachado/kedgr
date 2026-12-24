package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/deploy/systemd"
	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/dialtest"
	"kedgr/internal/keywrap"
	"kedgr/internal/manifest"
	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/setuptest"
)

var probedNetwork = regexp.MustCompile(`docker network inspect -f '[^']*' '([^']+)'`)

const requestedNetwork = "__requested_network__"

// setupServer is a Runner for a server that is already set up, or lacks Docker or the agent.
type setupServer struct {
	serverIDsResult *setup.Result
	serverIDsErr    error
	key             []byte
	keyAnswer       func(context.Context, []byte) (setup.Result, error)
	labelAnswer     func(context.Context, []byte) (setup.Result, error)
	probe           string
	config          string // what reading the agent's configuration returns
	onConfig        func()
	handoffState    []byte // the installed moved state
	stagedConfig    string // written to agent.json.new, promoted on activation
	nodeConfig      string // what reading /etc/kedgr/node.json returns
	nodeInstalled   bool
	nodes           []string
	scripts         []string
	stdins          [][]byte
	target          string
	waits           []int // exit codes of the restart-and-wait scripts
	pendingRotate   map[string]bool
	// probes, when set, are the probe's answers in turn: the server changes as setup changes it. The last one repeats.
	probes     []string
	probeReads int
}

func (s *setupServer) Target() string { return s.target }

// nextProbe is the probe's answer: the next of probes, or probe when there are none.
func (s *setupServer) nextProbe() string {
	if len(s.probes) == 0 {
		return s.probe
	}
	i := min(s.probeReads, len(s.probes)-1)
	s.probeReads++
	return s.probes[i]
}

func (s *setupServer) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	s.scripts = append(s.scripts, script)
	var in []byte
	if stdin != nil {
		in, _ = io.ReadAll(stdin)
	}
	s.stdins = append(s.stdins, in)
	switch {
	case strings.Contains(script, " agent server-ids"):
		if s.serverIDsResult != nil {
			return *s.serverIDsResult, s.serverIDsErr
		}
		return setup.Result{Stdout: []byte("[]\n")}, s.serverIDsErr
	case strings.Contains(script, "# record pending join token rotation"):
		if s.pendingRotate == nil {
			s.pendingRotate = map[string]bool{}
		}
		if strings.Contains(script, "join-token-rotate-manager.pending") {
			s.pendingRotate["manager"] = true
		} else if strings.Contains(script, "join-token-rotate-worker.pending") {
			s.pendingRotate["worker"] = true
		}
		return setup.Result{}, nil
	case strings.Contains(script, "# list pending join token rotations"):
		var out []string
		for _, role := range []string{"manager", "worker"} {
			if s.pendingRotate[role] {
				out = append(out, role)
			}
		}
		if len(out) == 0 {
			return setup.Result{Stdout: []byte("none\n")}, nil
		}
		return setup.Result{Stdout: []byte(strings.Join(out, "\n") + "\n")}, nil
	case strings.Contains(script, "# clear pending join token rotation"):
		if strings.Contains(script, "join-token-rotate-manager.pending") {
			delete(s.pendingRotate, "manager")
		} else if strings.Contains(script, "join-token-rotate-worker.pending") {
			delete(s.pendingRotate, "worker")
		}
		return setup.Result{}, nil
	case strings.Contains(script, "# setup listen port"):
		return setup.Result{Stdout: []byte("free\n")}, nil
	case strings.Contains(script, "# key copy"):
		if s.keyAnswer != nil {
			return s.keyAnswer(ctx, in)
		}
		answer, err := keywrap.Wrap(in, s.key)
		return setup.Result{Stdout: answer}, err
	case strings.Contains(script, " agent node-label"):
		if s.labelAnswer != nil {
			return s.labelAnswer(ctx, in)
		}
		return defaultLabelAnswer(in, s.config == ""), nil
	case strings.Contains(script, "uid=$(id -u)"):
		return setup.Result{Stdout: []byte("0\nroot\n")}, nil
	case setuptest.IsResolveScript(script):
		return setup.Result{Stdout: setuptest.RealpathAnswer(script, nil)}, nil
	case strings.Contains(script, "# hosted path probe"):
		if strings.Contains(script, "s='/var/lib/kedgr/cluster/state'") {
			if s.config == "" {
				return setup.Result{}, nil
			}
			return setup.Result{Stdout: []byte("state_dir_stat=kedgr:kedgr 700\nstate_db=yes\nkey_stat=32 kedgr:kedgr 600\nparent_0=kedgr:kedgr 700\n")}, nil
		}
		out := s.nextProbe()
		if strings.Contains(out, "state_dir_stat=") && !strings.Contains(out, "parent_0=") {
			out += "\nparent_0=root:kedgr 750\nparent_1=root:kedgr 750\nparent_2=kedgr:kedgr 700\n"
		}
		return setup.Result{Stdout: []byte(out)}, nil
	case strings.Contains(script, "uname -s"):
		out := s.nextProbe()
		if match := probedNetwork.FindStringSubmatch(script); len(match) == 2 {
			out = strings.ReplaceAll(out, requestedNetwork, match[1])
		}
		return setup.Result{Stdout: []byte(out)}, nil
	case strings.Contains(script, "agent setup-probe doctor"):
		return setup.Result{Stdout: []byte(`{"checks":[{"name":"agent","ok":true,"critical":true,"detail":"v0.0.1-test"}]}`)}, nil
	case strings.Contains(script, "agent setup-probe servers"):
		return setup.Result{Stdout: []byte(`[{"name":"pg","role":"manager","agent":true,"state":"ready","availability":"active","node":"agent"},{"name":"api1","role":"worker","state":"ready","availability":"active","node":"current"},{"name":"api2","role":"worker","state":"ready","availability":"active","node":"current"}]`)}, nil
	case strings.Contains(script, " agent node-protocol"):
		return setup.Result{Stdout: []byte(fmt.Sprintf("%d\n", nodeproto.Protocol))}, nil
	case strings.Contains(script, " agent server-digest "):
		return setup.Result{Stdout: []byte("sha256:" + testNodeDigest + "\n")}, nil
	case strings.Contains(script, " agent server-register "):
		return setup.Result{Stdout: []byte("sha256:" + testNodeDigest + "\n")}, nil
	case strings.HasPrefix(script, "# probe kedgr-node"):
		if s.nodeInstalled {
			return setup.Result{Stdout: []byte("node_unit_sha=" + nodeUnitSHA() + "\nnode_active=active\nnode_enabled=enabled\nnode_config=yes\nnode_config_stat=root:kedgr 640\n")}, nil
		}
		return setup.Result{Stdout: []byte("node_unit_sha=\nnode_active=inactive\nnode_enabled=disabled\nnode_config=\nnode_config_stat=\n")}, nil
	case script == "cat /etc/kedgr/node.json":
		if s.nodeConfig == "" {
			return setup.Result{Code: 1, Stderr: []byte("No such file\n")}, nil
		}
		return setup.Result{Stdout: []byte(s.nodeConfig)}, nil
	case strings.Contains(script, "mv -f /usr/local/bin/kedgr.new /usr/local/bin/kedgr"):
		return setup.Result{Stdout: []byte("prev_bin=no\n")}, nil
	case strings.HasPrefix(script, "# read handoff state\n"):
		return setup.Result{Stdout: s.handoffState}, nil
	case script == "cat /etc/kedgr/agent.json":
		return setup.Result{Stdout: []byte(s.config)}, nil
	case strings.Contains(script, "cat > /etc/kedgr/agent.json.new"):
		s.stagedConfig = string(in)
		if s.onConfig != nil {
			s.onConfig()
		}
		return setup.Result{}, nil
	case strings.Contains(script, "mv -f /etc/kedgr/agent.json.new /etc/kedgr/agent.json"):
		if s.stagedConfig != "" {
			s.config = s.stagedConfig
			s.probe = strings.ReplaceAll(s.probe, "agent_config=\n", "agent_config=yes\n")
			s.probe = strings.ReplaceAll(s.probe, "service_active=\n", "service_active=active\n")
		}
		return setup.Result{}, nil
	case strings.Contains(script, " agent reach "):
		return setup.Result{Code: 0}, nil
	case strings.Contains(script, " agent overlay-check listen "):
		return setup.Result{Stdout: []byte("10.0.1.9\n")}, nil
	case strings.Contains(script, " agent overlay-check dial "):
		return setup.Result{Code: 0}, nil
	case strings.Contains(script, " agent overlay-check stop"):
		return setup.Result{Code: 0}, nil
	case strings.Contains(script, "docker node inspect -f '{{.Spec.Availability}}'"):
		return setup.Result{Stdout: []byte("active\n")}, nil
	case strings.Contains(script, " agent host-mtu "):
		return setup.Result{Stdout: []byte("1500\n")}, nil
	case strings.Contains(script, "com.docker.network.driver.mtu"):
		return setup.Result{Stdout: []byte("1450\n")}, nil
	case strings.Contains(script, " agent has-applied-apps "):
		return setup.Result{Stdout: []byte("empty\n")}, nil
	case strings.Contains(script, " agent applied-placements "):
		return setup.Result{Stdout: []byte("{\"apps\":[]}\n")}, nil
	case strings.Contains(script, "docker info --format '{{.Swarm.NodeID}}'"):
		return setup.Result{Stdout: []byte(fakeNodeID(s.target) + "\n")}, nil
	case strings.Contains(script, "docker node ls --format '{{.ID}}'"):
		nodes := s.nodes
		if len(nodes) == 0 {
			nodes = []string{fakeNodeID(s.target)}
		}
		return setup.Result{Stdout: []byte(strings.Join(nodes, "\n") + "\n")}, nil
	case strings.Contains(script, "cat > /usr/local/bin/kedgr.new"):
		sum := sha256.Sum256(in)
		return setup.Result{Stdout: []byte(hex.EncodeToString(sum[:]) + "  /usr/local/bin/kedgr.new\n")}, nil
	case strings.Contains(script, "sha256sum ") && strings.Contains(script, "/key"):
		// The upload script installs the key without the end marker setup sends after it.
		sum := sha256.Sum256(bytes.TrimSuffix(in, []byte("kedgr-key-complete\n")))
		return setup.Result{Stdout: []byte(hex.EncodeToString(sum[:]) + "  /var/lib/kedgr/key\n")}, nil
	case strings.Contains(script, "systemctl restart kedgr"):
		if s.stagedConfig != "" {
			s.config = s.stagedConfig
			s.probe = strings.ReplaceAll(s.probe, "agent_config=\n", "agent_config=yes\n")
			s.probe = strings.ReplaceAll(s.probe, "service_active=\n", "service_active=active\n")
		}
		code := 0
		if len(s.waits) > 0 {
			code, s.waits = s.waits[0], s.waits[1:]
		}
		return setup.Result{Code: code}, nil
	case strings.HasPrefix(script, "# prepare setup probe"), strings.Contains(script, "agent setup-probe health"):
		return setup.Result{}, nil
	case strings.HasPrefix(script, "# read move volumes\n"):
		return setup.Result{Stdout: noHeldVolumes(script)}, nil
	case strings.HasPrefix(script, "# read server hostname\n"):
		return setup.Result{Stdout: []byte("target-host\n")}, nil
	case strings.HasPrefix(script, "# read node labels\n"):
		return setup.Result{Stdout: []byte("{}\n")}, nil
	}
	return setup.Result{}, nil
}

// noHeldVolumes is the answer of kedgr migrate's volume check on a server whose Docker holds none of the names it asks
// about: the helper's line for the quoted names after its socket.
func noHeldVolumes(script string) []byte {
	_, call, _ := strings.Cut(script, " agent handoff-volumes ")
	words := strings.Fields(strings.TrimSpace(call))
	var vs []setup.HeldVolume
	for _, w := range words[min(1, len(words)):] {
		vs = append(vs, setup.HeldVolume{Name: strings.Trim(w, "'")})
	}
	line, err := setup.EncodeHeldVolumes(vs)
	if err != nil {
		return nil // the check refuses an empty answer
	}
	return line
}

func (s *setupServer) ran(marker string) bool {
	for _, sc := range s.scripts {
		if strings.Contains(sc, marker) {
			return true
		}
	}
	return false
}

func renderProbe(p setuptest.ProbeFacts) string { return strings.Join(p.Lines(), "\n") + "\n" }

func freshProbe() string {
	return renderProbe(setuptest.NewProbeFacts(requestedNetwork).NoDocker())
}

// elfBinary writes the header of an executable ELF file for x86-64 and returns its path.
func elfBinary(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	for _, v := range []any{uint16(2), uint16(62), uint32(1), uint64(0x400000), uint64(0), uint64(0), uint32(0),
		uint16(64), uint16(56), uint16(0), uint16(64), uint16(0), uint16(0)} {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	b.WriteString("agent")
	path := filepath.Join(t.TempDir(), "kedgr")
	if err := os.WriteFile(path, b.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func sha(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

// fakeNodeID returns a deterministic valid 25-character Swarm node ID for a test target.
func fakeNodeID(target string) string {
	sum := sha256.Sum256([]byte("node:" + target))
	return hex.EncodeToString(sum[:])[:25]
}

// withSetupBuild makes setup see a Linux amd64 CLI that is the executable at exe.
func withSetupBuild(t *testing.T, exe string) {
	t.Helper()
	saved, savedDoctor, savedServers, savedClock := setupBuild, setupDoctor, setupServers, keyCopyNow
	t.Cleanup(func() {
		setupBuild, setupDoctor, setupServers, keyCopyNow = saved, savedDoctor, savedServers, savedClock
	})
	keyCopyNow = func() time.Time { return time.Date(2026, 11, 22, 15, 30, 12, 0, time.UTC) }
	setupBuild = func() setup.Build {
		return setup.Build{OS: "linux", Arch: "amd64", Path: exe, Version: "v0.0.1-test"}
	}
	setupDoctor = func(context.Context, string, string, string, string) ([]api.Check, error) {
		return []api.Check{{Name: "agent", OK: true, Critical: true, Detail: "v0.0.1-test"}}, nil
	}
	setupServers = func(context.Context, string, string, string, string) ([]api.Server, error) {
		return nil, setup.ErrUnreachable
	}
	t.Setenv("KEDGR_SHOP_P5_TOKEN", "")
	t.Setenv("KEDGR_RELEASE_URL", "")
}

// installedServer is a server whose agent is set up with the CLI of withSetupBuild.
func installedServer(t *testing.T, target string) *setupServer {
	t.Helper()
	exe := elfBinary(t)
	withSetupBuild(t, exe)
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := json.MarshalIndent(agent.File{
		Listen: "172.31.250.10:7710", DockerSocket: "/var/run/docker.sock",
		Cluster:      agent.ClusterConfig{StateDir: "/var/lib/kedgr/cluster/state", KeyFile: "/var/lib/kedgr/cluster/key"},
		Environments: []agent.Hosted{{Project: "shop", Environment: "p5", StateDir: "/var/lib/kedgr/environments/shop/p5/state", KeyFile: "/var/lib/kedgr/environments/shop/p5/key", Network: "p5net", Tokens: []agent.Token{{Name: "admin", Digest: strings.Repeat("a", 64), Scope: "admin"}}}},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	p := setuptest.NewProbeFacts(requestedNetwork).Installed(sha(b), sha(bytes.ReplaceAll(systemd.Unit, []byte("\r\n"), []byte("\n"))))
	probe := renderProbe(p)
	return &setupServer{probe: probe, config: string(cfg) + "\n", target: target}
}

// freshServer is a server that has Docker, Swarm and the network but no agent, with this CLI as the one to install.
func freshServer(t *testing.T, target string) *setupServer {
	t.Helper()
	withSetupBuild(t, elfBinary(t))
	return &setupServer{probe: renderProbe(setuptest.NewProbeFacts(requestedNetwork)), target: target}
}

// withSetupRunner makes setup use server and returns the arguments the runner was made with.
func withSetupRunner(t *testing.T, server *setupServer) *[2]any {
	t.Helper()
	// Setup writes the CLI configuration when it is not told where, so each test gets a user configuration directory of its own.
	isolatedUserConfig(t)
	saved, savedHidden := newSetupRunner, hiddenInput
	hiddenInput = func() (func(context.Context) ([]byte, error), bool) { return nil, false }
	t.Cleanup(func() { newSetupRunner, hiddenInput = saved, savedHidden })
	made := &[2]any{}
	newSetupRunner = func(host string, local bool) (setup.Runner, error) {
		made[0], made[1] = host, local
		return server, nil
	}
	return made
}

func runSetupCmd(args ...string) (int, string, string) {
	var out, errout bytes.Buffer
	code := Run(append([]string{"setup"}, args...), &out, &errout)
	return code, out.String(), errout.String()
}

func TestSetupUsageErrors(t *testing.T) {
	t.Setenv(agentclient.EnvironmentEnv, "")
	made := withSetupRunner(t, &setupServer{})
	empty := t.TempDir()
	tests := map[string][]string{
		"empty binary":                {"-e", "p5", "--project", "shop", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--binary", ""},
		"empty first binary":          {"-e", "p5", "--project", "shop", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--binary", "", "--binary", "valid"},
		"repeated binary with remove": {"-e", "p5", "--remove", "--binary", "one", "--binary", "two"},
		"repeated binary with leave":  {"-e", "p5", "--leave", "--binary", "one", "--binary", "two"},
		"repeated binary with secret": {"-e", "p5", "--cluster-secret", "HOOK", "--binary", "one", "--binary", "two"},
		"no environment":              {"--host", "ops@s1", "--listen", "10.0.0.1:7710", "--network", "n"},
		"bad environment":             {"-e", "Prod", "--host", "ops@s1", "--listen", "10.0.0.1:7710", "--network", "n"},
		"neither host nor local":      {"-e", "p5", "--listen", "10.0.0.1:7710", "--network", "n"},
		"both host and local":         {"-e", "p5", "--host", "ops@s1", "--local", "--listen", "10.0.0.1:7710", "--network", "n"},
		"host as an option":           {"-e", "p5", "--host", "-oProxyCommand=x", "--listen", "10.0.0.1:7710", "--network", "n"},
		"host with a space":           {"-e", "p5", "--host", "ops@s1 id", "--listen", "10.0.0.1:7710", "--network", "n"},
		"wildcard listen":             {"-e", "p5", "--host", "ops@s1", "--listen", "0.0.0.0:7710", "--network", "n"},
		"listen without port":         {"-e", "p5", "--host", "ops@s1", "--listen", "10.0.0.1", "--network", "n"},
		"no network":                  {"-e", "p5", "--host", "ops@s1", "--listen", "10.0.0.1:7710"},
		"bad network":                 {"-e", "p5", "--project", "shop", "--host", "ops@s1", "--listen", "10.0.0.1:7710", "--network", "Bad Net"},
		"unknown flag":                {"-e", "p5", "--host", "ops@s1", "--listen", "10.0.0.1:7710", "--network", "n", "--force"},
		"positional":                  {"-e", "p5", "--host", "ops@s1", "--listen", "10.0.0.1:7710", "--network", "n", "extra"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			code, out, errout := runSetupCmd(append([]string{"--manifest-dir", empty}, args...)...)
			if code != 2 || out != "" || errout == "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errout)
			}
			if name == "both host and local" && !strings.Contains(errout, setupUsage) {
				t.Fatalf("usage missing from stderr: %q", errout)
			}
		})
	}
	if made[0] != nil {
		t.Fatalf("a runner was made for a command that did not validate")
	}
}

// projectDir is a manifest directory of the project shop on the network p5net, the project that setup writes the CLI
// configuration under.
func projectDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	text := "project: shop\nnetwork: p5net\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeManifest(t *testing.T, dir, network string) {
	t.Helper()
	text := "project: demo\nnetwork: " + network + "\nprotected: true\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSetupReadsTheNetworkFromTheManifest(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "demo")
	server := installedServer(t, "ops@s1")
	server.config = strings.ReplaceAll(strings.ReplaceAll(server.config, "p5net", "demo"), `"project": "shop"`, `"project": "demo"`)
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", dir, "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errout)
	}
	if !strings.Contains(out, "demo (attachable overlay)") {
		t.Fatalf("the manifest's network was not used:\n%s", out)
	}
	// The manifest says protected: the configuration is rewritten with it.
	if !strings.Contains(out, `"config"`) || !server.ran("cat > /etc/kedgr/agent.json.new") {
		t.Fatalf("the configuration was not updated:\n%s", out)
	}
	var written []byte
	for i, sc := range server.scripts {
		if strings.Contains(sc, "cat > /etc/kedgr/agent.json.new") {
			written = server.stdins[i]
		}
	}
	if !bytes.Contains(written, []byte(`"protected": true`)) || !bytes.Contains(written, []byte(`"network": "demo"`)) {
		t.Fatalf("configuration = %s", written)
	}
	// The same network by flag is accepted; another one is a usage error.
	code, _, _ = runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", dir, "--network", "demo")
	if code != 0 {
		t.Fatalf("a flag equal to the manifest: exit %d", code)
	}
	code, out, errout = runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", dir, "--network", "other")
	if code != 2 || !strings.Contains(errout, "differs") || out != "" {
		t.Fatalf("exit %d, %q, %q", code, out, errout)
	}
}

func TestSetupResolvesTheHostFromTheEnvironmentManifest(t *testing.T) {
	dir := projectDir(t)
	base := filepath.Join(dir, "kedgr.yml")
	data, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, "servers:\n  pg:\n    ssh: ops@base\n"...)
	if err := os.WriteFile(base, data, 0o600); err != nil {
		t.Fatal(err)
	}
	baseOnly := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseOnly, "kedgr.yml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	multi := t.TempDir()
	if err := os.WriteFile(filepath.Join(multi, "kedgr.yml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(multi, "kedgr.p5.yml"), []byte("servers:\n  api1:\n    ssh: ops@api1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cluster := t.TempDir()
	if err := os.WriteFile(filepath.Join(cluster, "kedgr.yml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cluster, "kedgr.p5.yml"), []byte("servers:\n  pg:\n    address: 172.31.250.10\n    agent: true\n  db:\n    ssh: ops@db\n    address: 172.31.250.11\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for file, contents := range map[string]string{
		"kedgr.p5.yml":      "servers:\n  pg:\n    ssh: ops@p5\n",
		"kedgr.cleared.yml": "servers:\n  pg: null\n",
		"kedgr.invalid.yml": "servers:\n  pg:\n    ssh: -oProxyCommand=x\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(agentclient.EnvironmentEnv, "p5")
	server := installedServer(t, "fixture")
	made := withSetupRunner(t, server)
	for _, tc := range []struct {
		name     string
		args     []string
		host     string
		server   string // the manifest's key of the target, which setup writes to agent.json
		local    bool
		problem  string
		exit     int
		exactErr bool
	}{
		{name: "environment overlay", host: "ops@p5", server: "pg"},
		{name: "base", args: []string{"--manifest-dir", baseOnly}, host: "ops@base", server: "pg"},
		{name: "matching host", args: []string{"--host", "ops@p5"}, host: "ops@p5", server: "pg"},
		{name: "override", args: []string{"--host", "ops@replacement"}, host: "ops@replacement"},
		{name: "local", args: []string{"--local"}, local: true},
		{name: "explicitly empty host", args: []string{"--host="}, problem: "invalid --host"},
		{name: "cleared", args: []string{"-e", "cleared"}, problem: "a server in the manifest, or --local"},
		{name: "invalid", args: []string{"-e", "invalid"}, problem: "servers.pg.ssh", exit: 1},
		{name: "multiple without agent", args: []string{"--manifest-dir", multi}, problem: "exactly one server sets agent: true in a cluster of several servers", exit: 1},
		{name: "cluster agent", args: []string{"--manifest-dir", cluster, "--server", "pg"}, host: "ops@base", server: "pg"},
		{name: "named base", args: []string{"--manifest-dir", cluster, "--server", "pg"}, host: "ops@base", server: "pg"},
		{name: "unknown name", args: []string{"--manifest-dir", cluster, "--server", "api1"}, problem: "has no server \"api1\": use one of db, pg"},
		{name: "no servers named", args: []string{"-e", "cleared", "--server", "pg"}, problem: "lists no servers"},
		{name: "server and host", args: []string{"--server", "pg", "--host", "ops@x"}, problem: "only one of --host, --server and --local"},
		{name: "server and local", args: []string{"--server", "pg", "--local"}, problem: "only one of --host, --server and --local"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*made = [2]any{}
			code, out, errout := runSetupCmd(append([]string{"--manifest-dir", dir, "--dry-run", "--json"}, tc.args...)...)
			if tc.problem != "" {
				want := 2
				if tc.exit != 0 {
					want = tc.exit
				}
				badErr := !strings.Contains(errout, tc.problem)
				if tc.exactErr {
					badErr = out != "" || errout != tc.problem+"\n"
				}
				if code != want || badErr || made[0] != nil {
					t.Fatalf("exit %d, output %q, error %q, runner %v", code, out, errout, made)
				}
				return
			}
			if code != 0 || made[0] != tc.host || made[1] != tc.local {
				t.Fatalf("exit %d, output %q, error %q, runner %v", code, out, errout, made)
			}
			var cliFlags setupCLIFlags
			fset := setupFlagSet(&cliFlags, io.Discard)
			f, _, code := parseSetupFlags(append([]string{"--manifest-dir", dir, "--dry-run", "--json"}, tc.args...), io.Discard, fset, &cliFlags)
			if code != 0 || f.agentServer != tc.server {
				t.Errorf("exit %d, agent server %q, want %q", code, f.agentServer, tc.server)
			}
		})
	}
	t.Run("worker server joins via node path", func(t *testing.T) {
		pg := installedManagerBox(t, "ops@base", "172.31.250.10")
		db := freshServerAt(t, "ops@db", "172.31.250.11")
		order := withMultiSetupRunners(t, map[string]*setupServer{"ops@base": pg, "ops@db": db})
		code, out, errout := runSetupCmd("--manifest-dir", cluster, "--host", "ops@db", "--dry-run", "--json")
		if code != 0 || errout != "" {
			t.Fatalf("exit %d, stderr %q\nstdout:\n%s", code, errout, out)
		}
		if len(*order) == 0 || (*order)[0] != "ops@db" {
			t.Fatalf("run order = %v, want ops@db first", *order)
		}
		var report struct {
			Server string             `json:"server"`
			Steps  []setup.StepResult `json:"steps"`
			OK     bool               `json:"ok"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("decode report: %v\n%s", err, out)
		}
		if !report.OK || report.Server != "db" {
			t.Fatalf("report = %+v", report)
		}
		var names []string
		for _, st := range report.Steps {
			names = append(names, st.Step)
		}
		want := []string{"connect", "check", "docker", "user", "binary", "cluster", "preflight", "placement", "swarm", "network", "label", "rotate", "trivy", "node", "verify"}
		if !slices.Equal(names, want) {
			t.Fatalf("worker steps = %v, want %v", names, want)
		}
	})
}

func TestSetupRefusesAnInvalidManifest(t *testing.T) {
	dir := t.TempDir()
	// projectDir shape with bogus_knob on line 3, after network: and before apps:.
	text := "project: shop\nnetwork: p5net\nbogus_knob: true\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	made := withSetupRunner(t, &setupServer{})
	code, out, errout := runSetupCmd("--local", "--dry-run", "-e", "scratch", "--manifest-dir", dir)
	wantErr := "kedgr.yml:3:1: bogus_knob: unknown field \"bogus_knob\"\n1 problem\n"
	if code != 1 || out != "" || errout != wantErr || made[0] != nil {
		t.Fatalf("exit %d, stdout %q, stderr %q, runner %v", code, out, errout, made)
	}
}

func TestSetupTextOutputOfASetUpServer(t *testing.T) {
	server := installedServer(t, "ops@s1")
	made := withSetupRunner(t, server)
	dir := projectDir(t)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", dir)
	if code != 0 || errout != "" {
		t.Fatalf("exit %d: %s", code, errout)
	}
	if made[0] != "ops@s1" || made[1] != false {
		t.Fatalf("runner made with %v", made)
	}
	want := "✓ connect     ops@s1\n" +
		"✓ check       linux amd64, systemd, 172.31.250.10 assigned\n" +
		"✓ docker      Docker 29.9.3, running, enabled\n" +
		"✓ swarm       manager\n" +
		"✓ network     p5net (attachable overlay)\n" +
		"✓ user        kedgr, in the docker group\n" +
		"✓ binary      this CLI (v0.0.1-test) is installed\n" +
		"✓ trivy       scans are off\n" +
		"✓ key         the key and the state directory are in place\n" +
		"✓ token       the tokens of /etc/kedgr/agent.json are kept\n" +
		"✓ config      /etc/kedgr/agent.json (listen 172.31.250.10:7710, 1 environment)\n" +
		"✓ service     kedgr.service is running and enabled\n" +
		"✓ cli_config  wrote p5 at http://172.31.250.10:7710 to config.json (token in $KEDGR_SHOP_P5_TOKEN)\n" +
		"– cli_token   no admin token on this machine: set $KEDGR_SHOP_P5_TOKEN, or run setup with --new-token\n" +
		"✓ verify      the agent answers; run kedgr doctor with an admin token to check it fully\n" +
		"– cli_key     not saved: this machine has no home folder; run setup again once that is fixed\n" +
		"setup of shop/p5 on ops@s1: done\n" +
		"\nnext steps:\n" +
		"  1. " + setupNextSteps(nextSteps{id: scope.ID{Project: "shop", Environment: "p5"}, config: "", local: false, tokenEnv: "KEDGR_SHOP_P5_TOKEN", storeToken: false, ingress: false, manifestDir: dir})[0] + "\n" +
		"  2. set the secrets the manifest names: kedgr secret set NAME -e p5 --manifest-dir " + shellWord(dir) + "\n" +
		"  3. deploy every app in depends_on order, with --version APP=REF for each image app: kedgr deploy -e p5 --manifest-dir " + shellWord(dir) + " --version APP=REF (or one app: kedgr deploy APP -e p5 --manifest-dir " + shellWord(dir) + " --version REF)\n" +
		"  4. host problems alert nobody yet: run setup again with --cluster-alerts FILE\n"
	if out != want {
		t.Fatalf("output:\n%s\nwant:\n%s", out, want)
	}
	for _, sc := range server.scripts {
		command := strings.Replace(sc, "marker=$(mktemp)", "", 1)
		if strings.Contains(command, "mktemp") || strings.Contains(command, "systemctl restart") || strings.Contains(command, "chown") {
			t.Errorf("a set-up server was changed: %q", sc)
		}
	}
}

func TestSetupWithoutAStorePrintsTheTokenAsBefore(t *testing.T) {
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	cfgPath := filepath.Join(t.TempDir(), "cli.json")
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t), "--config", cfgPath)
	if code != 0 || errout != "" {
		t.Fatalf("exit %d: %s\n%s", code, errout, out)
	}
	var token string
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "admin token for shop/p5 (shown once, store it now): "); ok {
			token = rest
		}
	}
	if !strings.HasPrefix(token, "bty.shop.p5.") || len(token) != len("bty.shop.p5.")+64 || strings.Count(out, token) != 1 {
		t.Fatalf("token = %q, output:\n%s", token, out)
	}
	for _, want := range []string{"✓ user        created the kedgr user, added it to the docker group", "✓ token       created an admin token named admin",
		"✓ service     installed, enabled and started kedgr.service", "✓ cli_config  wrote p5 at http://172.31.250.10:7710 to cli.json (token in $KEDGR_SHOP_P5_TOKEN)",
		"– cli_token   no credential store on this machine: the token is shown below; set it in $KEDGR_SHOP_P5_TOKEN",
		"2. store the admin token above, and set it in $KEDGR_SHOP_P5_TOKEN when you run kedgr",
		"3. set the secrets the manifest names: kedgr secret set NAME -e p5 --config " + shellWord(cfgPath),
		"4. deploy every app in depends_on order, with --version APP=REF for each image app: kedgr deploy -e p5 --config " + shellWord(cfgPath)} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// The token reached no script and no stdin; the configuration holds its digest.
	for i, sc := range server.scripts {
		if strings.Contains(sc, token) || bytes.Contains(server.stdins[i], []byte(token)) {
			t.Errorf("script %d holds the token", i)
		}
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil || bytes.Contains(data, []byte(token)) || !bytes.Contains(data, []byte(`"token_env": "KEDGR_SHOP_P5_TOKEN"`)) {
		t.Fatalf("CLI config %s: %v", data, err)
	}
	found := false
	for _, in := range server.stdins {
		if bytes.Contains(in, []byte(agent.Digest(token))) {
			found = true
		}
	}
	if !found {
		t.Errorf("the digest was not sent")
	}
}

func TestSetupWritesTheDefaultConfigWhenNotTold(t *testing.T) {
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 0 || errout != "" {
		t.Fatalf("exit %d: %s\n%s", code, errout, out)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "kedgr", "config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the default CLI configuration was not written: %v\n%s", err, out)
	}
	c, err := agentclient.ParseConfig(data)
	if err != nil || c.Projects["shop"].Environments["p5"] != (agentclient.Environment{URL: "http://172.31.250.10:7710", TokenEnv: "KEDGR_SHOP_P5_TOKEN"}) {
		t.Fatalf("configuration %s: %v", data, err)
	}
	if strings.Contains(out, "--config") {
		t.Errorf("the next steps name --config although it was not given:\n%s", out)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("directory of the configuration: %v %v", st, err)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("configuration file: %v %v", st, err)
		}
	}
}

func TestSetupSkipsTheConfigWhenThereIsNoDefaultLocation(t *testing.T) {
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("AppData", "")
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 0 || errout != "" || !strings.Contains(out, "– cli_config  add {") || !strings.Contains(out, "give --config or set KEDGR_CONFIG") {
		t.Fatalf("exit %d: %s\n%s", code, errout, out)
	}
}

func TestSetupJSONHasTheTokenAndTheNextSteps(t *testing.T) {
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t), "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d: %s\n%s", code, errout, out)
	}
	var got setupReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	if !got.OK || !strings.HasPrefix(got.Token, "bty.shop.p5.") || strings.Count(out, got.Token) != 1 || len(got.NextSteps) != 5 || len(got.Steps) != 16 {
		t.Fatalf("report = %+v", got)
	}
	if !strings.Contains(got.NextSteps[0], "run the same kedgr setup command again") {
		t.Errorf("next step = %q", got.NextSteps[0])
	}
	steps := strings.Join(got.NextSteps, "\n")
	if !strings.Contains(steps, "kedgr secret set NAME -e p5") || !strings.Contains(steps, "kedgr deploy APP -e p5 --manifest-dir") || strings.Contains(steps, " --project ") {
		t.Errorf("next steps = %q", got.NextSteps)
	}
	if strings.Contains(steps, "--config") {
		t.Errorf("next steps name --config although it was not given: %q", got.NextSteps)
	}
	for _, step := range got.NextSteps {
		if strings.Contains(step, got.Token) {
			t.Errorf("a next step holds the token")
		}
	}
	// A second run reports no token.
	second := installedServer(t, "ops@s1")
	withSetupRunner(t, second)
	_, out, _ = runSetupCmd("-e", "p5", "--host", "ops@s1", "--network", "p5net", "--manifest-dir", projectDir(t), "--json")
	if strings.Contains(out, `"token":`) || !strings.Contains(out, `"next_steps"`) {
		t.Fatalf("second report:\n%s", out)
	}
}

func TestSetupNextStepsMentionTheIngressOnlyWhenTheManifestHasOne(t *testing.T) {
	steps := setupNextSteps(nextSteps{id: scope.ID{Project: "shop", Environment: "prod"}, config: "", local: false, tokenEnv: "KEDGR_PROD_TOKEN", storeToken: true, ingress: true, manifestDir: ""})
	if len(steps) != 5 || !strings.Contains(steps[3], "kedgr ingress apply -e prod") || strings.Contains(steps[3], "--config") {
		t.Fatalf("steps = %q", steps)
	}
	local := setupNextSteps(nextSteps{id: scope.ID{Project: "shop", Environment: "prod"}, config: "", local: true, tokenEnv: "X", storeToken: false, ingress: false, manifestDir: ""})
	if len(local) != 3 || !strings.Contains(local[0], "interrupted key rotation") {
		t.Fatalf("local steps = %q", local)
	}
}

func TestSetupNextStepsNameTheConfigGivenToSetup(t *testing.T) {
	steps := setupNextSteps(nextSteps{id: scope.ID{Project: "shop", Environment: "prod"}, config: "/etc/kedgr/cli.json", local: false, tokenEnv: "KEDGR_PROD_TOKEN", storeToken: false, ingress: false, manifestDir: ""})
	want := []string{
		"kedgr secret set NAME -e prod --project shop --config /etc/kedgr/cli.json",
		"kedgr deploy APP -e prod --project shop --config /etc/kedgr/cli.json",
	}
	if len(steps) != 3 || !strings.Contains(steps[1], want[0]) || !strings.Contains(steps[2], want[1]) {
		t.Fatalf("steps = %q", steps)
	}
	for _, step := range steps {
		if strings.Contains(step, "CONFIG") {
			t.Errorf("a step names the placeholder CONFIG although the config was given: %q", step)
		}
	}
}

func TestSetupNextStepsQuoteTheConfigWhenItNeedsIt(t *testing.T) {
	tests := map[string]string{
		"/etc/kedgr/cli.json":  "/etc/kedgr/cli.json",
		"~/kedgr/cli.json":     "~/kedgr/cli.json",
		"my cli.json":          "'my cli.json'",
		"/tmp/my dir/cli.json": "'/tmp/my dir/cli.json'",
		`C:\Users\me\cli.json`: `'C:\Users\me\cli.json'`,
		"it's.json":            `'it'\''s.json'`,
		"$HOME/cli.json":       "'$HOME/cli.json'",
	}
	for cfg, want := range tests {
		// The ingress step is among the steps: it takes the config too.
		steps := setupNextSteps(nextSteps{id: scope.ID{Project: "shop", Environment: "prod"}, config: cfg, local: false, tokenEnv: "KEDGR_PROD_TOKEN", storeToken: false, ingress: true, manifestDir: ""})
		if len(steps) != 4 {
			t.Fatalf("steps = %q", steps)
		}
		for _, step := range steps[1:] {
			if !strings.Contains(step, " --config "+want) {
				t.Errorf("config %q: step %q does not name --config %s", cfg, step, want)
			}
		}
	}
}

func TestSetupListenIsOptionalWhenTheServerHasAConfiguration(t *testing.T) {
	server := installedServer(t, "ops@s1")
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 0 || !strings.Contains(out, "172.31.250.10 assigned") {
		t.Fatalf("exit %d: %s\n%s", code, errout, out)
	}
	// On a first run it is needed, and the step that finds out says so.
	fresh := freshServer(t, "ops@s1")
	withSetupRunner(t, fresh)
	code, out, _ = runSetupCmd("-e", "p5", "--host", "ops@s1", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 1 || !strings.Contains(out, "✖ check") || !strings.Contains(out, "--listen ADDRESS:PORT is needed") || !strings.HasSuffix(out, "failed at check\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// Another address than the agent's is refused.
	other := installedServer(t, "ops@s1")
	other.probe += "addr=172.31.250.11\n"
	withSetupRunner(t, other)
	code, out, _ = runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.11:7710", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 1 || !strings.Contains(out, "the agent listens on 172.31.250.10:7710; setup does not move it") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// The first run moves the agent for the whole server. The other environment's entry and token follow in its own run, which
// needs no --listen.
func TestSetupMovesAnAgentWhoseAddressIsGone(t *testing.T) {
	const oldURL, newURL = "http://172.31.250.10:7710", "http://172.31.250.11:7710"
	server := installedServer(t, "ops@s1")
	server.probe = strings.Replace(server.probe, "addr=172.31.250.10/24", "addr=172.31.250.11/24", 1)
	var file agent.File
	if err := json.Unmarshal([]byte(server.config), &file); err != nil {
		t.Fatal(err)
	}
	peer := file.Environments[0]
	peer.Project, peer.Network, peer.Protected = "demo", "demo", true
	peer.StateDir, peer.KeyFile = "/var/lib/kedgr/environments/demo/p5/state", "/var/lib/kedgr/environments/demo/p5/key"
	file.Environments = append(file.Environments, peer)

	store := credtest.NewMemory()
	savedStore := agentclient.TokenStore
	agentclient.TokenStore = store
	t.Cleanup(func() { agentclient.TokenStore = savedStore })
	dirs := map[string]string{"shop": projectDir(t), "demo": t.TempDir()}
	writeManifest(t, dirs["demo"], "demo")
	entry := func(project, url string) agentclient.Environment {
		return agentclient.Environment{URL: url, TokenEnv: setup.DefaultTokenEnv(project, "p5")}
	}
	t.Setenv(setup.DefaultTokenEnv("demo", "p5"), "")
	var local agentclient.Config
	for i, project := range []string{"shop", "demo"} {
		token := "bty." + project + ".p5.saved"
		file.Environments[i].Tokens = []agent.Token{{Name: "admin", Digest: agent.Digest(token), Scope: "admin"}}
		if _, err := local.Put(project, "p5", entry(project, oldURL)); err != nil {
			t.Fatal(err)
		}
		if err := store.Set(agentclient.StoreKey(project, "p5", entry(project, oldURL)), token); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(t.TempDir(), "cli.json")
	if err := agentclient.WriteConfig(cfg, local); err != nil {
		t.Fatal(err)
	}
	installed, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	server.config = string(installed)
	withSetupRunner(t, server)

	at := func(project, url string) {
		t.Helper()
		c, err := agentclient.ReadConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Projects[project].Environments["p5"]; got != entry(project, url) {
			t.Errorf("%s entry = %+v, want the agent at %s", project, got, url)
		}
		for _, u := range []string{oldURL, newURL} {
			token, err := store.Get(agentclient.StoreKey(project, "p5", entry(project, u)))
			if u == url && (err != nil || token != "bty."+project+".p5.saved") {
				t.Errorf("%s: no saved token for %s: %v", project, u, err)
			}
			if u != url && !errors.Is(err, credstore.ErrNotFound) {
				t.Errorf("%s: saved token for %s: %v, want ErrNotFound", project, u, err)
			}
		}
	}
	setupOf := func(project string, more ...string) {
		t.Helper()
		code, out, errout := runSetupCmd(append([]string{"-e", "p5", "--host", "ops@s1", "--config", cfg, "--manifest-dir", dirs[project]}, more...)...)
		if code != 0 {
			t.Fatalf("setup of %s: exit %d: %s\n%s", project, code, errout, out)
		}
	}

	setupOf("shop", "--listen", "172.31.250.11:7710")
	var moved agent.File
	if err := json.Unmarshal([]byte(server.config), &moved); err != nil {
		t.Fatal(err)
	}
	file.Listen = "172.31.250.11:7710"
	if !reflect.DeepEqual(moved, file) {
		t.Errorf("agent configuration = %+v\nwant %+v", moved, file)
	}
	at("shop", newURL)
	at("demo", oldURL)

	server.stagedConfig = ""
	setupOf("demo")
	if server.stagedConfig != "" {
		t.Errorf("the second environment's run changed the agent: %s", server.stagedConfig)
	}
	at("shop", newURL)
	at("demo", newURL)
}

func TestSetupDefaultsListenFromTheManifestAddress(t *testing.T) {
	dir := projectDir(t)
	if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte("servers:\n  pg:\n    ssh: ops@s1\n    address: 172.31.250.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errout, out)
	}
	var got setupReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	var check setup.StepResult
	for _, s := range got.Steps {
		if s.Step == "check" {
			check = s
		}
	}
	if check.Status != "ok" || !strings.Contains(check.Detail, "172.31.250.10 assigned") {
		t.Fatalf("check = %+v\nreport = %s", check, out)
	}
	// An unlisted --host and --local still need --listen on a first install.
	needListen := "--listen ADDRESS:PORT is needed: this server has no agent configuration yet and the manifest gives no address for it"
	withSetupRunner(t, freshServer(t, "ops@s1"))
	code, out, _ = runSetupCmd("-e", "p5", "--host", "ops@unlisted", "--manifest-dir", dir, "--dry-run", "--json")
	if code != 1 || !strings.Contains(out, needListen) {
		t.Fatalf("--host: exit %d:\n%s", code, out)
	}
	withSetupRunner(t, freshServer(t, "this server"))
	code, out, _ = runSetupCmd("-e", "p5", "--local", "--manifest-dir", dir, "--dry-run", "--json")
	if code != 1 || !strings.Contains(out, needListen) {
		t.Fatalf("--local: exit %d:\n%s", code, out)
	}
}

func TestSetupPassesItsFlagsToTheSteps(t *testing.T) {
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	key := filepath.Join(t.TempDir(), "saved.key")
	if err := os.WriteFile(key, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	other := elfBinary(t)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t),
		"--binary", other, "--key-file", key, "--new-token", "--protected")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d: %s\n%s", code, errout, out)
	}
	if !strings.Contains(out, "uploaded --binary kedgr") || !strings.Contains(out, "installed the key from --key-file") {
		t.Errorf("output:\n%s", out)
	}
	var cfg []byte
	for i, sc := range server.scripts {
		if strings.Contains(sc, "cat > /etc/kedgr/agent.json.new") {
			cfg = server.stdins[i]
		}
		if bytes.Contains([]byte(sc), bytes.Repeat([]byte{7}, 32)) {
			t.Errorf("the key is in a script")
		}
	}
	if !bytes.Contains(cfg, []byte(`"protected": true`)) {
		t.Errorf("configuration = %s", cfg)
	}
	// --new-token on a server with no configuration is the same as the first token.
	if strings.Contains(out, "another admin token") {
		t.Errorf("output:\n%s", out)
	}
}

// TestSetupPrintsTheBannerBeforeTheFirstStep: on a terminal, setup prints the banner on stderr before connect on stdout,
// and the runner has run no script yet when that line appears. Under --json the banner is alone on stderr and stdout is
// one report with no extra bytes.
func TestSetupPrintsTheBannerBeforeTheFirstStep(t *testing.T) {
	server := installedServer(t, "ops@s1")
	withSetupRunner(t, server)
	forceStderrTerminal(t, true)
	var out, errout bytes.Buffer
	var order []string
	scriptsAtBanner := -1
	outW := writeCatch{Writer: &out, onWrite: func(p []byte) {
		if strings.Contains(string(p), "connect") {
			order = append(order, "connect")
		}
	}}
	errW := writeCatch{Writer: &errout, onWrite: func(p []byte) {
		if strings.Contains(string(p), "kedgr: shop/p5 on ops@s1") {
			order = append(order, "banner")
			scriptsAtBanner = len(server.scripts)
		}
	}}
	code := Run([]string{"setup", "-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net",
		"--manifest-dir", projectDir(t), "--dry-run"}, outW, errW)
	if code != 0 {
		t.Fatalf("exit %d: out=%q err=%q", code, out.String(), errout.String())
	}
	if errout.String() != "kedgr: shop/p5 on ops@s1\n" {
		t.Fatalf("stderr %q", errout.String())
	}
	if !strings.Contains(out.String(), "connect") {
		t.Fatalf("stdout lacks connect:\n%s", out.String())
	}
	if len(order) < 2 || order[0] != "banner" || order[1] != "connect" {
		t.Fatalf("write order %v, want banner then connect", order)
	}
	if scriptsAtBanner != 0 {
		t.Fatalf("runner had run %d scripts when the banner printed", scriptsAtBanner)
	}

	server = installedServer(t, "ops@s1")
	withSetupRunner(t, server)
	forceStderrTerminal(t, true)
	out.Reset()
	errout.Reset()
	code = Run([]string{"setup", "-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net",
		"--manifest-dir", projectDir(t), "--dry-run", "--json"}, &out, &errout)
	if code != 0 {
		t.Fatalf("json exit %d: %s", code, errout.String())
	}
	if errout.String() != "kedgr: shop/p5 on ops@s1\n" {
		t.Fatalf("json stderr %q", errout.String())
	}
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	var got setupReport
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("stdout JSON: %v (%q)", err, out.String())
	}
	if trailing := bytes.TrimSpace(out.Bytes()[dec.InputOffset():]); len(trailing) != 0 {
		t.Fatalf("extra bytes after JSON report: %q", trailing)
	}
	if !got.OK || !got.DryRun || got.Project != "shop" || got.Environment != "p5" || got.Target != "ops@s1" {
		t.Fatalf("report = %+v", got)
	}
}

// TestSetupPrintsNoBannerWhenStderrIsNotATerminal: redirected stderr gets no banner from setup.
func TestSetupPrintsNoBannerWhenStderrIsNotATerminal(t *testing.T) {
	withSetupRunner(t, installedServer(t, "ops@s1"))
	forceStderrTerminal(t, false)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net",
		"--manifest-dir", projectDir(t), "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errout)
	}
	if strings.Contains(errout, "kedgr:") || strings.Contains(out, "kedgr:") {
		t.Fatalf("banner appeared without a terminal: out=%q err=%q", out, errout)
	}
}

func TestSetupDryRunOutput(t *testing.T) {
	server := freshServer(t, "ops@s1")
	server.probe = freshProbe()
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t), "--dry-run")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d: %s", code, errout)
	}
	for _, want := range []string{"· docker      would install Docker with the official script", "· swarm       would turn on Swarm advertising 172.31.250.10",
		"· network     would create network p5net", "· token       would create an admin token", "· cli_config  would write p5 to config.json", "– verify      would check the agent"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "dry run, 11 steps would change\n") || strings.Contains(out, "next steps") || strings.Contains(out, "bty.") {
		t.Errorf("output:\n%s", out)
	}
	for _, s := range server.scripts {
		if strings.Contains(s, "get.docker.com") || strings.Contains(s, "swarm init") || strings.Contains(s, "network create") || strings.Contains(s, "useradd") || strings.Contains(s, "mktemp") {
			t.Errorf("a dry run sent %q", s)
		}
	}
}

func TestSetupDryRunOfASetUpServer(t *testing.T) {
	withSetupRunner(t, installedServer(t, "ops@s1"))
	code, out, _ := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t), "--dry-run")
	// The agent is set up, but this machine has no CLI configuration yet, so the local step would change.
	if code != 0 || !strings.Contains(out, "· cli_config  would write p5 to config.json\n") || !strings.HasSuffix(out, "setup of shop/p5 on ops@s1: dry run, 1 step would change\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupFailureNamesTheStep(t *testing.T) {
	server := installedServer(t, "ops@s1")
	server.probe = strings.Replace(server.probe, "systemd=yes", "systemd=", 1)
	withSetupRunner(t, server)
	code, out, _ := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	want := "✓ connect     ops@s1\n✖ check       systemd is not running on this server\nsetup of shop/p5 on ops@s1: failed at check\n"
	if out != want {
		t.Fatalf("output:\n%s", out)
	}
}

func TestSetupAFailedFirstInstallStillShowsTheToken(t *testing.T) {
	server := freshServer(t, "ops@s1")
	server.waits = []int{1}
	withSetupRunner(t, server)
	code, out, _ := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 1 || !strings.Contains(out, "✖ service") || !strings.Contains(out, "failed at service") || !strings.Contains(out, "admin token for shop/p5 (shown once, store it now): bty.shop.p5.") || strings.Contains(out, "next steps") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupJSON(t *testing.T) {
	server := freshServer(t, "ops@s1")
	server.probe = freshProbe()
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t), "--dry-run", "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d: %s", code, errout)
	}
	var got struct {
		Environment string `json:"environment"`
		Target      string `json:"target"`
		DryRun      bool   `json:"dry_run"`
		OK          bool   `json:"ok"`
		Steps       []struct {
			Step   string `json:"step"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"steps"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	if got.Environment != "p5" || got.Target != "ops@s1" || !got.DryRun || !got.OK || len(got.Steps) != 16 || got.Token != "" {
		t.Fatalf("report = %+v", got)
	}
	if s := got.Steps[2]; s.Step != "docker" || s.Status != "would_change" || s.Detail == "" {
		t.Fatalf("docker step = %+v", s)
	}
	if s := got.Steps[14]; s.Step != "verify" || s.Status != "skipped" {
		t.Fatalf("verify step = %+v", s)
	}
}

func TestSetupJSONOfAFailure(t *testing.T) {
	withSetupRunner(t, &setupServer{probe: "os=Darwin\n", target: "ops@s1"})
	code, out, _ := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t), "--json")
	var got setupReport
	if code != 1 || json.Unmarshal([]byte(out), &got) != nil || got.OK || got.Steps[len(got.Steps)-1].Status != "failed" || got.Steps[len(got.Steps)-1].Step != "check" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "setup of") {
		t.Fatalf("the summary line is in the JSON output:\n%s", out)
	}
}

func TestSetupWithoutARunnerFailsTheConnectStep(t *testing.T) {
	isolatedUserConfig(t)
	saved := newSetupRunner
	t.Cleanup(func() { newSetupRunner = saved })
	newSetupRunner = func(string, bool) (setup.Runner, error) { return nil, errors.New("ssh was not found on PATH") }
	code, out, _ := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t))
	want := "✖ connect     ssh was not found on PATH\nsetup of shop/p5 on ops@s1: failed at connect\n"
	if code != 1 || out != want {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupLocalTargetsThisServer(t *testing.T) {
	made := withSetupRunner(t, installedServer(t, "this server"))
	code, out, _ := runSetupCmd("-e", "p5", "--local", "--listen", "172.31.250.10:7710", "--network", "p5net", "--manifest-dir", projectDir(t))
	if code != 0 || made[1] != true || !strings.Contains(out, "✓ connect     this server\n") || !strings.Contains(out, "setup of shop/p5 on this server: done\n") ||
		!strings.Contains(out, "interrupted key rotation") || strings.Contains(out, "sudo cat") {
		t.Fatalf("exit %d, made %v:\n%s", code, made, out)
	}
}

func TestSetupJSONContainsNoRawKeyCommand(t *testing.T) {
	withSetupRunner(t, installedServer(t, "ops@s1"))
	_, out, _ := runSetupCmd("-e", "p5", "--host", "ops@s1", "--network", "p5net", "--manifest-dir", projectDir(t), "--json")
	if strings.Contains(out, "sudo cat") || !strings.Contains(out, "run the same kedgr setup command again") {
		t.Fatal("incorrect fallback")
	}
}

func TestSetupRefusesAPairOverTheLengthBoundBeforeAnyServerStep(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(longPairManifest), 0o600)
	made := withSetupRunner(t, &setupServer{})
	code, out, errout := runSetupCmd("-e", strings.Repeat("e", 30), "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", dir)
	if code != 1 || out != "" || !strings.Contains(errout, longPairMessage) || made[0] != nil {
		t.Fatalf("exit %d, runner made %v: %q %q", code, made[0] != nil, out, errout)
	}
}

func TestSetupWithAManifestWithoutANetworkUsesTheDefault(t *testing.T) {
	dir := projectDir(t)
	p := filepath.Join(dir, "kedgr.yml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "network: p5net\n", "", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load(dir, "prod")
	if err != nil {
		t.Fatal(err)
	}
	got, err := setupSettings(dir, "prod", "", "", false, m)
	if err != nil || got.network != "shop-prod" {
		t.Fatalf("settings %+v: %v", got, err)
	}
	server := installedServer(t, "ops@s1")
	server.config = strings.ReplaceAll(server.config, "p5net", "shop-p5")
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", dir, "--json")
	if code != 0 || !strings.Contains(out, "shop-p5 (attachable overlay)") {
		t.Fatalf("exit %d: %s %s", code, out, errout)
	}
	if _, err := setupSettings(dir, "prod", "", "other", false, m); err == nil {
		t.Fatal("accepted a different network flag")
	}
}

func TestSetupWithoutAManifestNeedsAProject(t *testing.T) {
	dir := t.TempDir()
	_, err := setupSettings(dir, "prod", "", "", false, nil)
	if err == nil || err.Error() != "there is no kedgr.yml in "+dir+": pass --project NAME" {
		t.Fatalf("error: %v", err)
	}
}

func TestSetupNeedsAProjectWithoutAManifest(t *testing.T) {
	made := withSetupRunner(t, &setupServer{})
	code, _, errout := runSetupCmd("-e", "prod", "--host", "ops@s1", "--manifest-dir", t.TempDir(), "--network", "test")
	if code != 2 || !strings.Contains(errout, "--project") || made[0] != nil {
		t.Fatalf("exit %d, runner %v, stderr %q", code, made[0], errout)
	}
}

func TestSetupProjectMustAgreeWithTheManifest(t *testing.T) {
	made := withSetupRunner(t, &setupServer{})
	code, _, errout := runSetupCmd("-e", "prod", "--project", "other", "--host", "ops@s1", "--manifest-dir", projectDir(t))
	if code != 2 || !strings.Contains(errout, "--project other differs from the project shop") || made[0] != nil {
		t.Fatalf("exit %d, runner %v, stderr %q", code, made[0], errout)
	}
}

func TestSetupRefusesALongPairWithoutAManifestBeforeAnyServerStep(t *testing.T) {
	made := withSetupRunner(t, &setupServer{})
	code, _, errout := runSetupCmd("-e", strings.Repeat("e", 30), "--project", strings.Repeat("p", 30), "--host", "ops@s1", "--manifest-dir", t.TempDir())
	if code != 2 || !strings.Contains(errout, longPairMessage) || made[0] != nil {
		t.Fatalf("exit %d, runner %v, stderr %q", code, made[0], errout)
	}
}

func TestSetupWithoutAManifestDefaultsTheNetwork(t *testing.T) {
	server := &setupServer{target: "ops@s1"}
	withSetupRunner(t, server)
	runSetupCmd("-e", "prod", "--project", "shop", "--host", "ops@s1", "--manifest-dir", t.TempDir())
	if !server.ran("shop-prod") {
		t.Fatalf("network not probed: %v", server.scripts)
	}
}

func TestSetupNextStepsDoNotOfferRawKey(t *testing.T) {
	steps := setupNextSteps(nextSteps{id: scope.ID{Project: "shop", Environment: "prod"}})
	if strings.Contains(strings.Join(steps, "\n"), "sudo cat") {
		t.Fatal("raw copy offered")
	}
}

func TestTheKeyCopyNamesAFileNoOtherEnvironmentCanShare(t *testing.T) {
	ids := []scope.ID{{Project: "cardiotennis", Environment: "prod"}, {Project: "sliceup", Environment: "prod"}, {Project: "shop", Environment: "prod-eu"}, {Project: "shop-prod", Environment: "eu"}}
	seen := map[string]bool{}
	for _, id := range ids {
		name := id.Slug() + ".key"
		if seen[name] {
			t.Fatalf("duplicate name %s", name)
		}
		seen[name] = true
		var out, errout bytes.Buffer
		if printKeyRotation(&out, &errout, []byte(`{"old_key_id":"old","new_key_id":"new","key_file":"/key"}`), id) != 0 || !strings.Contains(out.String(), "> ~/"+name+".") {
			t.Errorf("rotation for %v: %s %s", id, out.String(), errout.String())
		}
	}
}

func TestSetupReportNamesTheProject(t *testing.T) {
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	code, out, errout := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", projectDir(t))
	if code != 0 || !strings.Contains(out, "setup of shop/p5 on ops@s1: done") || !strings.Contains(out, "admin token for shop/p5") {
		t.Fatalf("exit %d: %s %s", code, out, errout)
	}
	withSetupRunner(t, freshServer(t, "ops@s1"))
	code, out, errout = runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", projectDir(t), "--json")
	if code != 0 || !strings.Contains(out, `"project":"shop"`) {
		t.Fatalf("exit %d: %s %s", code, out, errout)
	}
}

func TestSetupNextStepsDoNotRevealExistingKeyPath(t *testing.T) {
	server := installedServer(t, "ops@s1")
	server.config = strings.Replace(server.config, "/var/lib/kedgr/environments/shop/p5/key", "/srv/keys/my key", 1)
	withSetupRunner(t, server)
	code, out, _ := runSetupCmd("-e", "p5", "--host", "ops@s1", "--manifest-dir", projectDir(t))
	if code != 0 || strings.Contains(out, "/srv/keys/my key") || strings.Contains(out, "sudo cat") {
		t.Fatal("unsafe fallback")
	}
}

func TestSetupRefusesTokenVariableUsedByAnotherProjectBeforeChanges(t *testing.T) {
	server := freshServer(t, "ops@s1")
	withSetupRunner(t, server)
	cfg := filepath.Join(t.TempDir(), "cli.json")
	original := `{"projects":{"my-shop":{"environments":{"prod":{"url":"http://127.0.0.1:7710","token_env":"KEDGR_MY_SHOP_PROD_TOKEN"}}}}}`
	if err := os.WriteFile(cfg, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errout := runSetupCmd("-e", "prod", "--project", "my_shop", "--host", "ops@s1", "--listen", "172.31.250.10:7710", "--manifest-dir", t.TempDir(), "--config", cfg)
	if code == 0 || !strings.Contains(out+errout, "my-shop/prod") || !strings.Contains(out+errout, "my_shop/prod") || !strings.Contains(out+errout, "--token-env") {
		t.Fatalf("exit %d: %s %s", code, out, errout)
	}
	for _, script := range server.scripts {
		if strings.Contains(script, "install -d") || strings.Contains(script, "useradd") || strings.Contains(script, "cat >") || strings.Contains(script, "network create") {
			t.Fatalf("server changed: %s", script)
		}
	}
	b, _ := os.ReadFile(cfg)
	if string(b) != original {
		t.Fatal("CLI config changed")
	}
}

func TestSetupPreflightFailuresAreReportedAsJSONWithoutRunner(t *testing.T) {
	for _, tc := range []struct{ name, content, want string }{
		{"collision", `{"projects":{"my-shop":{"environments":{"prod":{"url":"http://127.0.0.1:7710","token_env":"KEDGR_MY_SHOP_PROD_TOKEN"}}}}}`, "my-shop/prod"},
		{"earlier layout", `{"environments":{"prod":{"url":"http://127.0.0.1:7710","token_env":"OLD"}}}`, "move it aside, or give --config with a new file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := freshServer(t, "ops@s1")
			made := withSetupRunner(t, server)
			cfg := filepath.Join(t.TempDir(), "cli.json")
			if err := os.WriteFile(cfg, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			code, out, errout := runSetupCmd("-e", "prod", "--project", "my_shop", "--host", "ops@s1", "--manifest-dir", t.TempDir(), "--config", cfg, "--json")
			var report setupReport
			err := json.Unmarshal([]byte(out), &report)
			if code != 1 || err != nil || report.OK || len(report.Steps) != 1 || report.Steps[0].Status != setup.StatusFailed || !strings.Contains(report.Steps[0].Detail, tc.want) || made[0] != nil || errout != "" {
				t.Fatalf("code %d report %+v runner %v stdout %q stderr %q parse %v", code, report, made[0], out, errout, err)
			}
		})
	}
}

type setupTokenOutput struct {
	bytes.Buffer
	seen atomic.Bool
}

func (w *setupTokenOutput) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("admin token for ")) {
		w.seen.Store(true)
	}
	return w.Buffer.Write(p)
}

func TestSetupAtATerminalRunsTheSecretsGuide(t *testing.T) {
	server := freshServer(t, "ops@s1")
	server.probe = strings.ReplaceAll(server.probe, "172.31.250.10", "127.0.0.1")
	withSetupRunner(t, server)
	reads := fakeTerminal(t, "private")
	var paths []string
	var output setupTokenOutput
	var requestBeforeToken atomic.Bool
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !output.seen.Load() {
			requestBeforeToken.Store(true)
		}
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch {
		case strings.HasSuffix(r.URL.Path, "/secrets/generate-declared"):
			fmt.Fprint(w, declaredReply)
		case r.Method == "GET":
			fmt.Fprint(w, `[{"name":"DB_PASS"},{"name":"GEN_PASS"}]`)
		default:
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	defer agent.Close()
	dir := declaredManifestDir(t)
	b, err := os.ReadFile(filepath.Join(dir, "kedgr.yml"))
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("project: demo"), []byte("project: shop"))
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), b, 0600); err != nil {
		t.Fatal(err)
	}
	code := Run([]string{"setup", "-e", "p5", "--host", "ops@s1", "--listen", strings.TrimPrefix(agent.URL, "http://"), "--manifest-dir", dir, "--config", filepath.Join(t.TempDir(), "config.json")}, &output, &output)
	text := output.String()
	token, guide, prompt := strings.Index(text, "admin token for"), strings.Index(text, "secrets:"), strings.Index(text, "Value of OTHER")
	if code != 0 || reads.Load() != 1 || len(paths) != 3 || requestBeforeToken.Load() || token < 0 || guide <= token || prompt <= guide || !strings.Contains(text, "generated GEN_PASS") || !strings.Contains(text, "stored OTHER") {
		t.Fatalf("exit %d reads %d paths %v output %q", code, reads.Load(), paths, text)
	}
	for _, step := range []string{"set the secrets the manifest names:", "set the secrets still missing (", "generate the secrets the manifest declares:"} {
		if strings.Contains(text, step) {
			t.Errorf("unexpected secret step %q in output %q", step, text)
		}
	}
}

func TestSetupDryRunAtATerminalDoesNotRunTheSecretsGuide(t *testing.T) {
	var requests atomic.Int32
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected request", http.StatusBadRequest)
	}))
	defer agent.Close()
	addr := strings.TrimPrefix(agent.URL, "http://")
	server := installedServer(t, "ops@s1")
	server.probe = strings.ReplaceAll(server.probe, "172.31.250.10", "127.0.0.1")
	server.config = strings.ReplaceAll(server.config, "172.31.250.10:7710", addr)
	withSetupRunner(t, server)
	t.Setenv("KEDGR_TOKEN_STORE", "none")
	t.Setenv("KEDGR_SHOP_P5_TOKEN", "synthetic-admin-token")
	reads := fakeTerminal(t, "unused")
	dir := declaredManifestDir(t)
	path := filepath.Join(dir, "kedgr.yml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("project: demo"), []byte("project: shop"))
	b = bytes.ReplaceAll(b, []byte("network: overlay"), []byte("network: p5net"))
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", addr, "--manifest-dir", dir, "--config", filepath.Join(t.TempDir(), "config.json"), "--dry-run")
	if code != 0 || requests.Load() != 0 || reads.Load() != 0 || !strings.Contains(out, "the admin token is in $KEDGR_SHOP_P5_TOKEN") || strings.Contains(out, "\nsecrets:") {
		t.Fatalf("exit %d requests %d reads %d stdout %q stderr %q", code, requests.Load(), reads.Load(), out, stderr)
	}
}

func TestSetupGuideOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name              string
		terminal, json    bool
		status            int
		body, input, want string
		reads, calls      int
	}{
		{"skipped", true, false, 200, "", "", "set the secrets still missing (OTHER):", 1, 2},
		{"failed", true, false, 400, `{"message":"refused"}`, "", "generate the secrets the manifest declares:", 0, 1},
		{"held", true, false, 202, `{"approval_id":"ap1","expires":"2030-01-01T00:00:00Z","plan":{"action":"secret generate declared"}}`, "", "generate the secrets the manifest declares:", 0, 1},
		{"no terminal", false, false, 200, "", "", "generate the secrets the manifest declares:", 0, 0},
		{"json", true, true, 200, "", "", "generate the secrets the manifest declares:", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := freshServer(t, "ops@s1")
			server.probe = strings.ReplaceAll(server.probe, "172.31.250.10", "127.0.0.1")
			withSetupRunner(t, server)
			reads := fakeTerminal(t, tc.input)
			if !tc.terminal {
				hiddenInput = func() (func(context.Context) ([]byte, error), bool) { return nil, false }
			}
			calls := 0
			agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if tc.status != 200 {
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
					return
				}
				if r.Method == "GET" {
					fmt.Fprint(w, `[{"name":"DB_PASS"},{"name":"GEN_PASS"}]`)
				} else {
					fmt.Fprint(w, declaredReply)
				}
			}))
			defer agent.Close()
			dir := declaredManifestDir(t)
			path := filepath.Join(dir, "kedgr.yml")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, bytes.ReplaceAll(b, []byte("project: demo"), []byte("project: shop")), 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-e", "p5", "--host", "ops@s1", "--listen", strings.TrimPrefix(agent.URL, "http://"), "--manifest-dir", dir, "--config", filepath.Join(t.TempDir(), "config.json")}
			if tc.json {
				args = append(args, "--json")
			}
			code, out, stderr := runSetupCmd(args...)
			if code != 0 || reads.Load() != int32(tc.reads) || calls != tc.calls || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d reads %d calls %d stdout %q stderr %q", code, reads.Load(), calls, out, stderr)
			}
			if tc.name == "failed" || tc.name == "held" {
				if !strings.Contains(out, "set the secrets the manifest names:") {
					t.Fatal(out)
				}
			}
		})
	}
}

func TestSetupThatCannotReachTheAgentKeepsTheOldNextSteps(t *testing.T) {
	addr := strings.TrimPrefix(dialtest.HangUp(t), "http://")
	server := freshServer(t, "ops@s1")
	server.probe = strings.ReplaceAll(server.probe, "172.31.250.10", "127.0.0.1")
	withSetupRunner(t, server)
	reads := fakeTerminal(t, "unused")
	code, out, stderr := runSetupCmd("-e", "p5", "--host", "ops@s1", "--listen", addr, "--manifest-dir", projectDir(t), "--config", filepath.Join(t.TempDir(), "config.json"))
	if code != 0 || reads.Load() != 0 || strings.Count(stderr, "agent connection failed at "+addr+": connection failed") != 1 || !strings.Contains(out, "set the secrets the manifest names:") {
		t.Fatalf("exit %d reads %d stderr %q", code, reads.Load(), stderr)
	}
}

func TestAgentServerFromTheAgentEntry(t *testing.T) {
	readWrittenConfig := func(t *testing.T, server *setupServer) agent.File {
		t.Helper()
		var raw []byte
		for i, sc := range server.scripts {
			if strings.Contains(sc, "cat > /etc/kedgr/agent.json.new") {
				raw = server.stdins[i]
			}
		}
		if len(raw) == 0 {
			t.Fatal("setup did not write /etc/kedgr/agent.json.new")
		}
		var cfg agent.File
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("decode written agent.json: %v\n%s", err, raw)
		}
		return cfg
	}

	t.Run("two servers pick the agent entry", func(t *testing.T) {
		dir := projectDir(t)
		overlay := "servers:\n  api1:\n    ssh: ops@api1\n    address: 172.31.250.11\n  pg:\n    ssh: ops@pg\n    address: 172.31.250.10\n    agent: true\n"
		if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte(overlay), 0o600); err != nil {
			t.Fatal(err)
		}
		pg := freshServerAt(t, "ops@pg", "172.31.250.10")
		api1 := freshServerAt(t, "ops@api1", "172.31.250.11")
		order := withMultiSetupRunners(t, map[string]*setupServer{"ops@pg": pg, "ops@api1": api1})
		code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir)
		if code != 0 || errout != "" {
			t.Fatalf("exit %d: %s\n%s", code, errout, out)
		}
		if got := firstSeenOrder(*order); len(got) != 2 || got[0] != "ops@pg" || got[1] != "ops@api1" {
			t.Fatalf("runner order = %v (first seen %v), want [ops@pg ops@api1]", *order, got)
		}
		cfg := readWrittenConfig(t, pg)
		if cfg.Server != "pg" {
			t.Fatalf("agent.json server = %q, want %q", cfg.Server, "pg")
		}
		if cfg.Listen != "172.31.250.10:7710" {
			t.Fatalf("agent.json listen = %q, want %q", cfg.Listen, "172.31.250.10:7710")
		}
	})

	t.Run("one server takes that server", func(t *testing.T) {
		dir := projectDir(t)
		overlay := "servers:\n  pg:\n    ssh: ops@pg\n    address: 172.31.250.10\n"
		if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte(overlay), 0o600); err != nil {
			t.Fatal(err)
		}
		server := freshServer(t, "ops@pg")
		made := withSetupRunner(t, server)
		code, out, errout := runSetupCmd("-e", "p5", "--manifest-dir", dir)
		if code != 0 || errout != "" {
			t.Fatalf("exit %d: %s\n%s", code, errout, out)
		}
		if made[0] != "ops@pg" || made[1] != false {
			t.Fatalf("runner made with %v, want ops@pg", made)
		}
		cfg := readWrittenConfig(t, server)
		if cfg.Server != "pg" {
			t.Fatalf("agent.json server = %q, want %q", cfg.Server, "pg")
		}
	})
}
