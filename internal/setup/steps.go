package setup

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/credstore"
	"kedgr/internal/engine"
	"kedgr/internal/keywrap"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

// Statuses of a step.
const (
	StatusOK          = "ok"           // nothing to change
	StatusChanged     = "changed"      // the step changed the server
	StatusWouldChange = "would_change" // a dry run: the step would change the server
	StatusSkipped     = "skipped"      // the step did not run
	StatusFailed      = "failed"
)

// MinDockerMajor is the oldest Docker Engine setup accepts.
const MinDockerMajor = 25

// Build describes this CLI: what it can upload to the server and which release it matches.
type Build struct {
	OS, Arch string // GOOS and GOARCH
	Path     string // the running executable
	Version  string // the version it reports, such as v1.2.0 or "dev (8649d6e)"
	Release  bool   // a release build: the server can download the same version
}

// DefaultListenPort is the port a first install uses with DefaultListenIP when --listen is not given.
const DefaultListenPort = 7710

// Options are the choices of one run.
type Options struct {
	StepStarted func(name string)
	Local       bool                             // --local: this machine is the server and keeps no copy
	KeyHome     string                           // this machine's home, or empty when unavailable
	NewWrapKey  func() (*keywrap.Private, error) // nil uses keywrap.Generate
	Env         string
	Project     string // the project of the manifest the CLI read; empty when the directory has none
	Network     string // the shared overlay network
	ListenIP    net.IP // the address the agent listens on; nil to keep the one the server's agent has
	ListenPort  int
	// DefaultListenIP is the manifest's Kedgr address for the server being set up: kedgr_address, else address.
	DefaultListenIP net.IP
	// SwarmIP is the manifest's address when the server also sets a different kedgr_address: what Swarm advertises and
	// listens on. Nil means Swarm uses the address it used before the key existed.
	SwarmIP net.IP
	// AllowListenMove lets --listen move an installed agent whose address the server no longer has. Only an ordinary setup
	// sets it: a move between servers never changes where the destination's agent listens.
	AllowListenMove bool
	// Server is the manifest's servers key of the server being set up when the target came from the manifest's servers,
	// and empty otherwise. The config step writes it to agent.json's server.
	Server string
	// Labels are the manifest's servers.<name>.labels for the server being set up.
	Labels map[string]string
	// Manager is true when a non-agent server joins the Swarm as a manager (servers.<name>.manager).
	Manager bool
	// AgentServer and AgentAddress name the cluster's agent: true server for a non-agent server's join steps.
	AgentServer  string
	AgentAddress string
	// NewAgentRunner opens a second Runner to the cluster's agent server for a non-agent server's join steps.
	NewAgentRunner func() (Runner, error)
	// NodeRunners opens each selected worker for read-only custom-build coverage at check.
	NodeRunners []func() (Runner, error)
	// CheckAgentProtocol enforces that the agent's server speaks at least this CLI's nodeproto.Protocol before
	// mutating a joining box (used by --server <node>).
	CheckAgentProtocol  bool
	Protected           bool
	NoInstallDocker     bool
	ClusterAlertsGiven  bool
	ClusterAlerts       *agent.ClusterAlerts
	Trivy               TrivyChoice
	TrivyFromAgent      *trivy.Config
	TrivyFromAgentGiven bool

	Binary  BinarySet // --binary: the Linux build of Kedgr to install instead of this CLI or the release
	KeyFile string    // --key-file: the saved encryption key to install
	// State is a moved environment's state.db, read from the source, to install in place of a new one. It is never logged,
	// and Run clears it when it ends, as it clears the supplied key. StateAttempt is the move it belongs to, StateSHA256
	// its SHA-256 in hex, and StateKeyID the id of the key that seals it.
	State          []byte
	StateAttempt   string
	StateSHA256    string
	StateKeyID     string
	NewToken       bool   // --new-token: add another admin token
	CLIConfig      string // --config: the CLI configuration to write the environment into; empty means the one the CLI finds
	CLIConfigGiven bool   // whether --config was explicitly provided on the command line
	Build          Build
	ReleaseURL     string // KEDGR_RELEASE_URL: where releases are downloaded from; empty means GitHub

	// HealthTimeout overrides the wait of one minute per hosted environment plus 30 seconds.
	HealthTimeout time.Duration
	// Now is the clock of token names. Nil means the system clock.
	Now func() time.Time
	// Getenv reads an environment variable. Nil means os.Getenv.
	Getenv func(string) string
	// Doctor asks the agent for its doctor from this machine. Nil means an HTTP request.
	Doctor DoctorFunc
	// Servers asks the agent for GET servers from this machine. Nil means an HTTP request.
	Servers ServersFunc
	// AdminToken carries an admin token already obtained by the agent server's run in the same invocation.
	AdminToken string
	// Tokens is the credential store of this machine, already bounded by the run's context. Nil means none.
	Tokens credstore.Store
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

func (o Options) getenv(name string) string {
	if o.Getenv != nil {
		return o.Getenv(name)
	}
	return os.Getenv(name)
}

func (o Options) healthTimeout(hostedCount int) time.Duration {
	if o.HealthTimeout > 0 {
		return o.HealthTimeout
	}
	return time.Duration(max(1, hostedCount))*time.Minute + 30*time.Second
}

// listen is the address the agent listens on, as ADDRESS:PORT, or empty when it is not known yet.
func (o Options) listen() string {
	if o.ListenIP == nil {
		return ""
	}
	return net.JoinHostPort(o.ListenIP.String(), strconv.Itoa(o.ListenPort))
}

// Session is the state of one run, shared by its steps.
type Session struct {
	binary         binaryPlan
	binaryErr      error
	releaseKeys    []ed25519.PublicKey // verify a downloaded release; nil means releasesig.Keys
	suppliedKey    []byte
	suppliedKeyErr error
	KeyCopyPath    string // verified copy on this machine
	KeyUnsettled   bool   // the server refused a copy during an unfinished rotation
	R              Runner
	F              *Facts
	Opts           Options
	DryRun         bool

	// Login is who setup runs as, found by the connect step.
	Login Login

	// Token is the admin token this run made. It lives only here: the steps never put it in a detail, an error or a script.
	// TokenLive is true once the agent's configuration with its digest is in place on the server.
	Token     string
	TokenLive bool
	// TokenUncertain means activation could have installed this run's token, but did not confirm it.
	TokenUncertain bool
	// TokenStored is true once this run saved its token and the store confirmed it.
	TokenStored bool
	// TokenEnv is the environment variable the CLI configuration names for the token, once the cli_config step knows it.
	TokenEnv         string
	cliEntry         agentclient.Environment
	cliConfigKnown   bool
	credentialRead   bool
	credential       string
	credentialSource agentclient.TokenSource
	credentialErr    error

	// Log records what the run sends, for --verbose. Nil when the run is not verbose.
	Log *CommandLog

	// dryToken is set in a dry run when the run would make an admin token: a real run then checks with that token.
	dryToken bool
	// freshDocker is set in a dry run when Docker is missing: later steps then assume the Docker the install would leave.
	freshDocker bool
	// dockerStopped is set in a dry run when Docker is installed but stopped: the Swarm and the network cannot be read until
	// it runs.
	dockerStopped bool

	existing         *agent.File // the server's agent configuration, when there is one
	existingRaw      []byte
	clusterAdded     bool
	configRead       bool
	newToken         *agent.Token
	movedTokens      []agent.Token // a move's install: exactly the file tokens of the moved state (tokenStep)
	origin           removalOrigin // the command whose removal steps run: RemovalSteps or MovedRemovalSteps
	hostedCount      int           // environments in the desired configuration
	staged           Staged        // what this run staged for the service step
	removal          *removal
	decommission     *decommission // DecommissionSteps: the record the destructive steps re-check
	removalCandidate []byte        // nil when the removal's candidate is already live
	removalNetwork   *removalNetwork
	unitChanged      bool
	serverVer        *string // the version the agent binary on the server reports; "" when it says none
	// listenFromManifest is set when resolveListen took DefaultListenIP because there was no --listen and no agent config.
	listenFromManifest bool
	// moveListen is set when resolveListen accepted --listen in place of an installed address the server no longer has.
	moveListen bool

	agentR               Runner      // second Runner to the agent's server, opened by nodeCheckStep or nodeClusterStep
	agentLogin           Login       // SSH login established on the agent's server
	agentFacts           *Facts      // cached Probe facts of the agent's server
	agentCfg             *agent.File // decoded /etc/kedgr/agent.json on the agent's server
	serversAccessChecked bool        // true once GET servers succeeded before mutating a non-agent server
	joinedNodeID         string      // this server's Swarm node ID, recorded by nodeSwarmStep or leaveClusterStep
	joinedSwarm          bool        // true when nodeSwarmStep joined the Swarm in this run
	swarmRotatedRole     string      // non-empty when nodeSwarmStep already rotated and cleared this role's join token
	swarmRotateFailed    bool        // true when nodeSwarmStep joined but could not immediately rotate the join token
	leaveWorkerActive    bool        // true when the leaving server is still active in this Swarm
	// buildMismatch holds both Docker builds when this run's preflight saw that this server and the agent's server differ.
	buildMismatch *struct{ own, agent DockerBuild }

	trivyResolved bool
	trivyConfig   *trivy.Config
}

// StepResult is what a step reported.
type StepResult struct {
	Step   string `json:"step"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Commands are the scripts the step sent, in order, each exactly as it was sent; in a dry run they are also the scripts a real
	// run would send. The verbose log prints each one without its final newline. Nil, so that the report has no commands key,
	// unless the run is verbose; a verbose step with no scripts has an empty list.
	Commands *[]string `json:"commands,omitempty"`
}

// Step checks the facts, says what it would change, and changes it unless it is a dry run. It returns the status and a
// detail for the output; an error is a failed step.
type Step struct {
	Name string
	Run  func(ctx context.Context, s *Session) (status, detail string, err error)
}

// Steps is every step of setup, in order: the server is prepared, the environment installed, the CLI configured, and the
// agent verified before the key copy is offered.
func Steps() []Step {
	return slices.Concat(PrepareSteps(), []Step{{"trivy", trivyStep}}, InstallSteps(),
		[]Step{{"cli_config", cliConfigStep}, {"cli_token", tokenStoreStep}, VerifyStep(), {"cli_key", keyCopyStep}})
}

// AgentSteps is Steps with the Swarm node label step placed after binary (once Swarm is active and the helper binary is
// staged, and before install steps mutate state or config).
func AgentSteps() []Step {
	return slices.Concat(PrepareSteps(), []Step{LabelStep(), {"trivy", trivyStep}}, InstallSteps(),
		[]Step{{"cli_config", cliConfigStep}, {"cli_token", tokenStoreStep}, VerifyStep(), {"cli_key", keyCopyStep}})
}

// NodeSteps are the steps of a server other than the agent's in a cluster.
func NodeSteps() []Step {
	return []Step{
		{"connect", connectStep},
		{"check", nodeCheckStep},
		{"docker", dockerStep},
		{"user", userStep},
		{"binary", binaryStep},
		{"cluster", nodeClusterStep},
		{"preflight", nodePreflightStep},
		{"placement", nodePlacementStep},
		{"swarm", nodeSwarmStep},
		{"network", nodeNetworkStep},
		{"label", nodeLabelStep},
		{"rotate", nodeRotateStep},
		{"trivy", trivyStep},
		{"node", nodeStep},
		{"verify", nodeVerifyStep},
	}
}

// ProbeSteps connect and read what the server holds. A move sets Opts.Network before them, since check is the first step
// that reads the facts and the session keeps them (plan-39 R6-4).
func ProbeSteps() []Step {
	return []Step{{"connect", connectStep}, {"check", checkStep}}
}

// ProvisionSteps make the server ready for any environment: Docker, Swarm, the network, the agent user and the binary.
func ProvisionSteps() []Step {
	return []Step{{"docker", dockerStep}, {"swarm", swarmStep}, {"network", networkStep}, {"user", userStep}, {"binary", binaryStep}}
}

// PrepareSteps are ProbeSteps then ProvisionSteps.
func PrepareSteps() []Step {
	return slices.Concat(ProbeSteps(), ProvisionSteps())
}

// InstallSteps put the environment on the server: its key, its tokens, its agent configuration and its service.
func InstallSteps() []Step {
	return []Step{{"key", keyStep}, {"token", tokenStep}, {"config", configStep}, {"service", serviceStep}}
}

// VerifyStep checks that the installed agent answers.
func VerifyStep() Step {
	return Step{"verify", verifyStep}
}

// Run runs steps in order and reports each result as it happens. It stops at the first step that fails and returns false.
func Run(ctx context.Context, s *Session, steps []Step, report func(StepResult)) bool {
	defer func() {
		clear(s.suppliedKey)
		s.suppliedKey = nil
		clear(s.Opts.State)
		s.Opts.State = nil
	}()
	for _, step := range steps {
		s.Log.begin(step.Name)
		if s.Opts.StepStarted != nil {
			s.Opts.StepStarted(step.Name)
		}
		status, detail, err := step.Run(ctx, s)
		if err != nil {
			status, detail = StatusFailed, clean(err.Error())
		}
		report(StepResult{Step: step.Name, Status: status, Detail: detail, Commands: s.Log.end()})
		if err != nil {
			return false
		}
	}
	return true
}

// facts probes the server once and keeps the answer.
func (s *Session) facts(ctx context.Context) (*Facts, error) {
	if s.F == nil {
		f, err := Probe(ctx, s.R, s.Opts.Network)
		if err != nil {
			return nil, err
		}
		s.F = f
	}
	return s.F, nil
}

// reprobe reads the facts again after a change.
func (s *Session) reprobe(ctx context.Context) error {
	s.F = nil
	_, err := s.facts(ctx)
	return err
}

// change runs a script that changes the server. what names it in the error when it fails.
func (s *Session) change(ctx context.Context, what, script string) (Result, error) {
	return s.runChange(ctx, what, script, failureText)
}

// changeMerged is change for a script that sends its errors to stdout with 2>&1 (failureOutput).
func (s *Session) changeMerged(ctx context.Context, what, script string) (Result, error) {
	return s.runChange(ctx, what, script, failureOutput)
}

func (s *Session) runChange(ctx context.Context, what, script string, failure func(Result) string) (Result, error) {
	res, err := s.R.Run(ctx, script, nil)
	if err != nil {
		return res, fmt.Errorf("%s: %w", what, err)
	}
	if res.Code != 0 {
		return res, fmt.Errorf("%s: %s", what, failure(res))
	}
	return res, nil
}

// ConnectStep is the step that logs in once and finds whether scripts need sudo.
func ConnectStep() Step { return Step{"connect", connectStep} }

func connectStep(ctx context.Context, s *Session) (string, string, error) {
	login, err := Connect(ctx, s.R)
	if err != nil {
		return "", "", err
	}
	s.Login = login
	target := s.R.Target()
	if !strings.Contains(target, "@") && target != "this server" {
		target = login.User + "@" + target
	}
	if login.Sudo {
		target += " (sudo)"
	}
	return StatusOK, target, nil
}

// goArch is the architecture name Kedgr's releases use for uname -m's.
func goArch(uname string) string {
	arch := uname
	switch uname {
	case "x86_64":
		arch = "amd64"
	case "aarch64":
		arch = "arm64"
	}
	if manifest.Admit(manifest.SupportedCPU{}, manifest.ServerFacts{Arch: arch}) != nil {
		return ""
	}
	return arch
}

func checkStep(ctx context.Context, s *Session) (string, string, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	if f.OS != "Linux" {
		return "", "", fmt.Errorf("this server runs %s, not Linux", orUnknown(clean(f.OS)))
	}
	if !f.Systemd {
		return "", "", errors.New("systemd is not running on this server")
	}
	arch := goArch(f.Arch)
	if arch == "" {
		return "", "", fmt.Errorf("unsupported CPU architecture %s: Kedgr supports x86_64 and aarch64", orUnknown(clean(f.Arch)))
	}
	if err := s.resolveListen(ctx, f); err != nil {
		return "", "", err
	}
	if _, err := s.resolveTrivy(ctx); err != nil {
		return "", "", err
	}
	cfg, err := s.desiredFile(f)
	if err != nil {
		return "", "", err
	}
	// Before any step writes on the server: the key step prepares this environment's paths, which a symlink can alias. A
	// token or the listen address does not change the paths later steps write, so this one check covers the run.
	if err := s.checkResolvedPaths(ctx, cfg); err != nil {
		return "", "", err
	}
	if err := checkAssignedAddresses(f, s.Opts.ListenIP, s.Opts.SwarmIP, s.listenFromManifest); err != nil {
		return "", "", err
	}
	s.binary, s.binaryErr = s.prepareBinary(ctx, f, arch)
	if s.binaryErr != nil && (!s.DryRun || s.Opts.Binary.load != nil) {
		return "", "", s.binaryErr
	}
	if s.Opts.KeyFile != "" {
		s.suppliedKey, s.suppliedKeyErr = readKeyFile(s.Opts.KeyFile)
		if s.suppliedKeyErr != nil && !s.DryRun {
			return "", "", s.suppliedKeyErr
		}
	}
	if !s.DryRun || (s.binaryErr == nil && s.suppliedKeyErr == nil && (s.binary.installed || s.binary.script != "")) {
		if err := s.checkListenPort(ctx, f); err != nil {
			return "", "", err
		}
	}
	if err := s.checkNodeTargets(ctx); err != nil {
		return "", "", err
	}
	assigned := s.Opts.ListenIP.String()
	if s.Opts.SwarmIP != nil {
		assigned += " and " + s.Opts.SwarmIP.String()
	}
	return StatusOK, fmt.Sprintf("linux %s, systemd, %s assigned", arch, assigned), nil
}

func (s *Session) checkNodeTargets(ctx context.Context) error {
	var remaining map[string]struct{}
	explicit := s.Opts.Trivy.Enable || s.Opts.Trivy.Disable
	// An agent without a cluster section has no registrations.
	if (s.moveListen || explicit && s.existing != nil) && !s.clusterAdded {
		var err error
		remaining, err = readRegisteredNodeIDs(ctx, s.R)
		switch {
		case s.moveListen && err != nil:
			return preserveTransport(err, "setup could not verify that no other server is registered, so it did not move the agent: give the server its old address back and upgrade the agent, or see \"The server's address changed\" in the user guide")
		case err != nil:
			return err
		case s.moveListen && len(remaining) != 0:
			return errors.New("setup cannot move an agent with other registered servers")
		}
	}
	custom := s.Opts.Binary.load != nil
	for _, open := range s.Opts.NodeRunners {
		if !custom && len(remaining) == 0 {
			break
		}
		r, err := open()
		if err != nil {
			return err
		}
		if s.Log != nil {
			r = Recording(r, s.Log)
		}
		if _, err := Connect(ctx, r); err != nil {
			return err
		}
		f, err := Probe(ctx, r, s.Opts.Network)
		if err != nil {
			return err
		}
		if custom {
			arch := goArch(f.Arch)
			if arch == "" {
				return fmt.Errorf("unsupported CPU architecture %s: Kedgr supports x86_64 and aarch64", orUnknown(clean(f.Arch)))
			}
			if _, err := s.Opts.Binary.selectFor(arch); err != nil {
				return err
			}
		}
		if len(remaining) != 0 && f.SwarmState == "active" {
			id, err := readSwarmNodeID(ctx, r)
			if err != nil {
				return preserveTransport(err, trivyTargetUnavailable)
			}
			if !state.ValidNodeID(id) {
				return errors.New(trivyTargetUnavailable)
			}
			delete(remaining, id)
		}
	}
	if len(remaining) != 0 {
		return errors.New(trivyCoverageUnavailable)
	}
	return nil
}

// checkAssignedAddresses checks the API address before the Swarm address, naming the source of a missing API address.
func checkAssignedAddresses(f *Facts, apiIP, swarmIP net.IP, apiFromManifest bool) error {
	if !addressAssigned(f, apiIP) {
		if apiFromManifest {
			if swarmIP != nil {
				return fmt.Errorf("%s is not assigned to this server: the manifest's kedgr_address for it must be one of its addresses", apiIP)
			}
			return fmt.Errorf("%s is not assigned to this server: the manifest's address for it must be one of its addresses", apiIP)
		}
		return fmt.Errorf("%s is not assigned to this server: --listen needs one of its addresses", apiIP)
	}
	if swarmIP != nil && !addressAssigned(f, swarmIP) {
		return fmt.Errorf("%s is not assigned to this server: the manifest's address for it must be one of its addresses", swarmIP)
	}
	return nil
}

// addressAssigned reports whether ip is one of the server's addresses.
func addressAssigned(f *Facts, ip net.IP) bool {
	for _, a := range f.Addrs {
		if parsed := net.ParseIP(a); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown system"
	}
	return s
}

// dockerMajor is the major number of a Docker version such as "29.9.3" or "24.0.7-ce".
func dockerMajor(v string) (int, bool) {
	major, _, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(major)
	return n, err == nil && n >= 0
}

// installScript downloads Docker's official install script to a temporary file, runs it and removes the file. fetch is the
// download command. Everything the installer prints goes to the script's standard output.
func installScript(fetch string) string {
	return "set -e\n" +
		"export DEBIAN_FRONTEND=noninteractive\n" +
		"tmp=$(mktemp)\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		fetch + "\n" +
		"sh \"$tmp\" 2>&1\n" +
		"systemctl enable --now docker 2>&1\n"
}

const (
	curlFetch = `curl -fsSL https://get.docker.com -o "$tmp"`
	wgetFetch = `wget -qO "$tmp" https://get.docker.com`
)

func dockerStep(ctx context.Context, s *Session) (string, string, error) {
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	if !f.Docker {
		return installDocker(ctx, s, f)
	}
	version := f.DockerVersion
	if version == "" {
		version = f.DockerClientVersion
	}
	major, ok := dockerMajor(version)
	if !ok {
		return "", "", errors.New("could not read the version of Docker")
	}
	if major < MinDockerMajor {
		return "", "", fmt.Errorf("Docker %s is older than the minimum %d", clean(version), MinDockerMajor) //nolint:staticcheck // Docker and Swarm are proper names in setup output.
	}
	var todo []string
	if !f.DockerActive {
		todo = append(todo, "start")
	}
	if !f.DockerEnabled {
		todo = append(todo, "enable")
	}
	if len(todo) == 0 {
		return StatusOK, fmt.Sprintf("Docker %s, running, enabled", clean(version)), nil
	}
	if !f.DockerActive {
		s.dockerStopped = true
	}
	scripts := make([]string, len(todo))
	for i, verb := range todo {
		scripts[i] = "systemctl " + verb + " docker"
	}
	if s.DryRun {
		for _, sc := range scripts {
			s.Log.Would(sc)
		}
		return StatusWouldChange, "would " + strings.Join(todo, " and ") + " Docker", nil
	}
	for i, verb := range todo {
		if _, err := s.change(ctx, verb+" Docker", scripts[i]); err != nil {
			return "", "", err
		}
	}
	if err := s.reprobe(ctx); err != nil {
		return "", "", err
	}
	if !s.F.DockerActive {
		return "", "", errors.New("Docker did not start") //nolint:staticcheck // Docker and Swarm are proper names in setup output.
	}
	if major, ok := dockerMajor(s.F.DockerVersion); !ok || major < MinDockerMajor {
		return "", "", fmt.Errorf("Docker %s is older than the minimum %d", clean(s.F.DockerVersion), MinDockerMajor) //nolint:staticcheck // Docker and Swarm are proper names in setup output.
	}
	done := make([]string, len(todo))
	for i, verb := range todo {
		done[i] = pastTense[verb]
	}
	return StatusChanged, fmt.Sprintf("%s Docker %s", strings.Join(done, " and "), clean(s.F.DockerVersion)), nil
}

var pastTense = map[string]string{"start": "started", "enable": "enabled"}

func installDocker(ctx context.Context, s *Session, f *Facts) (string, string, error) {
	if s.Opts.NoInstallDocker {
		return "", "", errors.New("Docker is not installed (--no-install-docker)") //nolint:staticcheck // Docker and Swarm are proper names in setup output.
	}
	var fetch string
	switch {
	case f.Curl:
		fetch = curlFetch
	case f.Wget:
		fetch = wgetFetch
	default:
		return "", "", errors.New("Docker is not installed, and neither curl nor wget is available to download its install script") //nolint:staticcheck // Docker and Swarm are proper names in setup output.
	}
	script := installScript(fetch)
	if s.DryRun {
		s.freshDocker = true
		s.Log.Would(script)
		return StatusWouldChange, "would install Docker with the official script", nil
	}
	res, err := s.R.Run(ctx, script, nil)
	if err != nil {
		return "", "", fmt.Errorf("installing Docker: %w", err)
	}
	if res.Code != 0 {
		return "", "", fmt.Errorf("installing Docker failed (exit code %d): %s", res.Code, lastLines(res, 20))
	}
	if err := s.reprobe(ctx); err != nil {
		return "", "", err
	}
	nf := s.F
	if !nf.Docker || !nf.DockerActive {
		return "", "", errors.New("Docker was installed but is not running") //nolint:staticcheck // Docker and Swarm are proper names in setup output.
	}
	if major, ok := dockerMajor(nf.DockerVersion); !ok || major < MinDockerMajor {
		return "", "", fmt.Errorf("Docker %s is older than the minimum %d", clean(nf.DockerVersion), MinDockerMajor) //nolint:staticcheck // Docker and Swarm are proper names in setup output.
	}
	return StatusChanged, fmt.Sprintf("installed %s with the official script", clean(nf.DockerVersion)), nil
}

// lastLines is the last n non-empty lines of what a script printed, joined for one line of output.
func lastLines(res Result, n int) string {
	lines := nonEmptyLines(append(append([]byte(nil), res.Stdout...), append([]byte("\n"), res.Stderr...)...))
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for i := range lines {
		lines[i] = clean(lines[i])
	}
	return strings.Join(lines, " | ")
}

var swarmTokenPattern = regexp.MustCompile(`SWMTKN-[^\s'"\\]+`)

func redactSwarmTokens(s string) string {
	return swarmTokenPattern.ReplaceAllString(s, "<token>")
}

// swarmInitScript turns on Swarm, advertising ip. The management port listens on the private address only, not on every address
// of the server. Stdout is discarded so Docker's initial join command and token never reach sudo-io or SSH stdout; stderr is kept.
func swarmInitScript(ip string) string {
	listen := net.JoinHostPort(ip, "2377")
	return "docker swarm init --advertise-addr " + shellQuote(ip) + " --listen-addr " + shellQuote(listen) + " >/dev/null"
}

const swarmWildcardDetail = "manager. Swarm was created without a listen address, so ports 2377 and 7946 listen on every address. Block them with a firewall or re-create the Swarm with --listen-addr."

func swarmStep(ctx context.Context, s *Session) (string, string, error) {
	ip := s.swarmAddr()
	advertise := fmt.Sprintf("would turn on Swarm advertising %s", ip)
	script := swarmInitScript(ip)
	if s.freshDocker {
		s.Log.Would(script)
		return StatusWouldChange, advertise, nil
	}
	if s.dockerStopped && s.DryRun {
		return StatusSkipped, "Docker is not running yet: the Swarm is checked after it starts", nil
	}
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	switch f.SwarmState {
	case "active":
		if f.SwarmManager {
			if f.SwarmWildcard {
				return StatusOK, swarmWildcardDetail, nil
			}
			return StatusOK, "manager", nil
		}
		return "", "", errors.New("this server is a worker in another Swarm")
	case "inactive":
		if s.DryRun {
			s.Log.Would(script)
			return StatusWouldChange, advertise, nil
		}
		res, err := s.R.Run(ctx, script, nil)
		clear(res.Stdout)
		if err != nil {
			return "", "", fmt.Errorf("turning on Swarm: %w", err)
		}
		if res.Code != 0 {
			safeStderr := []byte(redactSwarmTokens(string(res.Stderr)))
			return "", "", fmt.Errorf("turning on Swarm: %s", failureText(Result{Stderr: safeStderr, Code: res.Code}))
		}
		if err := s.reprobe(ctx); err != nil {
			return "", "", err
		}
		if s.F.SwarmState != "active" || !s.F.SwarmManager {
			return "", "", errors.New("Swarm did not turn on as a manager") //nolint:staticcheck // Docker and Swarm are proper names in setup output.
		}
		return StatusChanged, "turned on Swarm advertising " + ip, nil
	case "error":
		return "", "", errors.New("the Swarm state is error; see \"The server's address changed\" in the user guide")
	case "":
		return "", "", errors.New("could not read the Swarm state")
	}
	return "", "", fmt.Errorf("the Swarm state is %s", clean(f.SwarmState))
}

// networkCreateScript creates the shared network: an overlay network that containers of the apps can attach to.
func networkCreateScript(name string) string {
	return "docker network create --driver overlay --attachable --opt encrypted " + shellQuote(name) + " 2>&1"
}

func networkStep(ctx context.Context, s *Session) (string, string, error) {
	name := s.Opts.Network
	create := "would create network " + name
	script := networkCreateScript(name)
	if s.freshDocker {
		s.Log.Would(script)
		return StatusWouldChange, create, nil
	}
	if s.dockerStopped && s.DryRun {
		return StatusSkipped, "Docker is not running yet: the network is checked after it starts", nil
	}
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	if f.NetworkError != "" {
		return "", "", fmt.Errorf("could not inspect network %s: %s", name, clean(f.NetworkError))
	}
	if f.SwarmState == "active" && f.SwarmManager {
		if f.IngressError != "" {
			return "", "", fmt.Errorf("could not inspect network ingress: %s", clean(f.IngressError))
		}
		if err := checkOverlaySubnets("ingress", f.IngressSubnets, f.HostPrefixes); err != nil {
			return "", "", err
		}
	}
	if f.NetworkFound {
		if err := checkSharedNetwork(name, f); err != nil {
			return "", "", err
		}
		if f.NetworkEncryption() == engine.NotEncrypted {
			return StatusOK, name + " (attachable overlay, not encrypted)", nil
		}
		return StatusOK, name + " (attachable overlay)", nil
	}
	if s.DryRun {
		s.Log.Would(script)
		return StatusWouldChange, create, nil
	}
	if _, err := s.changeMerged(ctx, "creating network "+name, script); err != nil {
		return "", "", err
	}
	if err := s.reprobe(ctx); err != nil {
		return "", "", err
	}
	f = s.F
	if f.NetworkError != "" {
		return "", "", fmt.Errorf("could not inspect network %s: %s", name, clean(f.NetworkError))
	}
	if !f.NetworkFound {
		return "", "", fmt.Errorf("network %s was created but could not be found", name)
	}
	if err := checkSharedNetwork(name, f); err != nil {
		return "", "", err
	}
	if f.NetworkEncryption() != engine.Encrypted {
		return "", "", fmt.Errorf("network %s was created but is not encrypted", name)
	}
	return StatusChanged, "created network " + name, nil
}

func checkSharedNetwork(name string, f *Facts) error {
	if f.NetworkDriver != "overlay" || f.NetworkScope != "swarm" || !f.NetworkAttachable {
		return fmt.Errorf("network %s exists but is not an attachable overlay", name)
	}
	return checkOverlaySubnets(name, f.NetworkSubnets, f.HostPrefixes)
}

func checkOverlaySubnets(name string, subnets, hostPrefixes []netip.Prefix) error {
	if len(subnets) == 0 {
		return fmt.Errorf("could not determine the subnet of network %s", name)
	}
	if len(hostPrefixes) == 0 {
		return errors.New("could not determine host network prefixes")
	}
	for _, subnet := range subnets {
		for _, host := range hostPrefixes {
			if subnet.Overlaps(host) {
				return fmt.Errorf("network %s subnet %s overlaps host network %s", name, subnet, host)
			}
		}
	}
	return nil
}
