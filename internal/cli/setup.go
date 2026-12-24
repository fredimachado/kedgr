package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/keywrap"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/sshhost"
	"kedgr/internal/trivy"
	"kedgr/internal/version"
)

const setupUsage = "usage: kedgr setup -e ENV [--host USER@SERVER | --server NAME | --local] [--project NAME] [--listen ADDRESS:PORT] [--network NAME] [--protected]\n" +
	"                    [--manifest-dir DIR] [--binary PATH]... [--key-file PATH] [--new-token] [--show-token] [--config PATH]\n" +
	"                    [--no-install-docker] [--cluster-alerts FILE|none] [--enable-trivy [--trivy-hour H] | --disable-trivy]\n" +
	"                    [--dry-run] [--json] [--verbose]\n" +
	"       kedgr setup --cluster-secret NAME -e ENV [--host USER@SERVER | --server NAME | --local]\n" +
	"                    [--project NAME] [--manifest-dir DIR] [--dry-run] [--json] [--verbose]\n" +
	"       kedgr setup --remove -e ENV [--host USER@SERVER | --server NAME | --local] [--project NAME]\n" +
	"                    [--manifest-dir DIR] [--config PATH] [--purge [--retire-agent]] [--dry-run] [--json] [--verbose]\n" +
	"       kedgr setup --leave -e ENV (--server NAME | --host USER@SERVER) [--project NAME] [--manifest-dir DIR]\n" +
	"                    [--dry-run] [--json] [--verbose]"

// newSetupRunner makes the runner that reaches the server: ssh to host, or this server for local. Tests replace it.
var newSetupRunner = func(host string, local bool) (setup.Runner, error) {
	if local {
		return setup.NewLocal()
	}
	return setup.NewSSH(host)
}

// setupBuild describes this CLI for the steps that install the agent. Tests replace it.
var setupBuild = func() setup.Build {
	path, _ := os.Executable() //nolint:errcheck // An empty path makes binary selection use the release or require --binary.
	return setup.Build{OS: runtime.GOOS, Arch: runtime.GOARCH, Path: path, Version: version.String(), Release: version.Release()}
}

// setupDoctor asks the new agent for its doctor from this machine. Nil sends an HTTP request; tests replace it.
var setupDoctor setup.DoctorFunc

// setupServers asks the agent for GET servers from this machine. Nil sends an HTTP request; tests replace it.
var setupServers setup.ServersFunc

var errNoKeyHome = errors.New("no home folder")

// KeyHome finds the home for key copies; only the executable enables it.
var KeyHome = func() (string, error) { return "", errNoKeyHome }
var setupNewWrapKey func() (*keywrap.Private, error)

var keyCopyNow = time.Now

// setupReport is the --json output of setup.
type setupReport struct {
	Project     string             `json:"project"`
	Environment string             `json:"environment"`
	Server      string             `json:"server,omitempty"`
	Target      string             `json:"target"`
	DryRun      bool               `json:"dry_run"`
	Remove      bool               `json:"remove,omitempty"`
	Leave       bool               `json:"leave,omitempty"`
	Steps       []setup.StepResult `json:"steps"`
	OK          bool               `json:"ok"`
	// Token is the admin token this run made when the output rule requires it.
	Token         string   `json:"token,omitempty"`
	TokenStored   bool     `json:"token_stored,omitempty"`
	KeyCopy       string   `json:"key_copy,omitempty"`
	NextSteps     []string `json:"next_steps,omitempty"`
	clusterSecret bool
}

// setupTarget is one server in a setup run.
type setupTarget struct {
	server          string
	host            string
	local           bool
	defaultListenIP net.IP // the Kedgr address
	swarmIP         net.IP // nil unless kedgr_address differs from address
	labels          map[string]string
	isNode          bool // a server other than the agent's in a multi-server cluster
	manager         bool
	agentServer     string
	agentHost       string
	agentAddress    string // the agent server's Swarm address
}

// serverAddrs are a manifest server's two addresses: kedgr is KedgrAPIAddress(); swarm is address when a different
// kedgr_address is set, else nil.
func serverAddrs(srv manifest.Server) (kedgr, swarm net.IP) {
	kedgr = net.ParseIP(srv.KedgrAPIAddress())
	address := net.ParseIP(srv.Address)
	if srv.KedgrAddress != "" && !kedgr.Equal(address) {
		swarm = address
	}
	return kedgr, swarm
}

// clusterAgentServer returns the manifest key of the agent: true entry in a multi-server cluster (two or more servers),
// or "" otherwise.
func clusterAgentServer(m *manifest.Manifest) string {
	if m == nil || len(m.Servers) < 2 {
		return ""
	}
	var found string
	for _, n := range slices.Sorted(maps.Keys(m.Servers)) {
		if m.Servers[n].Agent {
			if found != "" {
				return ""
			}
			found = n
		}
	}
	return found
}

// setupTargets returns the ordered servers this setup invocation runs against: the agent's server first and then the
// remaining servers in name order in a multi-server cluster with no target flag; otherwise one server.
func setupTargets(f setupFlags, m *manifest.Manifest) []setupTarget {
	serverLabels := func(name string) map[string]string {
		if m == nil || name == "" {
			return nil
		}
		return m.Servers[name].Labels
	}
	if f.local || f.hostGiven || f.remove || f.clusterSecretGiven {
		return []setupTarget{{server: f.agentServer, host: f.host, local: f.local, defaultListenIP: f.defaultListenIP, swarmIP: f.swarmIP, labels: serverLabels(f.agentServer)}}
	}
	agentName := clusterAgentServer(m)
	if f.serverGiven {
		isNode := agentName != "" && f.agentServer != agentName
		t := setupTarget{server: f.agentServer, host: f.host, defaultListenIP: f.defaultListenIP, swarmIP: f.swarmIP, labels: serverLabels(f.agentServer), isNode: isNode}
		if isNode {
			agentSrv := m.Servers[agentName]
			t.manager = m.Servers[f.agentServer].Manager
			t.agentServer = agentName
			t.agentHost = agentSrv.SSH
			t.agentAddress = agentSrv.Address
		}
		return []setupTarget{t}
	}
	if agentName != "" {
		agentSrv := m.Servers[agentName]
		kedgr, swarm := serverAddrs(agentSrv)
		targets := []setupTarget{{
			server:          agentName,
			host:            agentSrv.SSH,
			defaultListenIP: kedgr,
			swarmIP:         swarm,
			labels:          agentSrv.Labels,
		}}
		for _, n := range slices.Sorted(maps.Keys(m.Servers)) {
			if n == agentName {
				continue
			}
			srv := m.Servers[n]
			kedgr, swarm := serverAddrs(srv)
			targets = append(targets, setupTarget{
				server:          n,
				host:            srv.SSH,
				defaultListenIP: kedgr,
				swarmIP:         swarm,
				labels:          srv.Labels,
				isNode:          true,
				manager:         srv.Manager,
				agentServer:     agentName,
				agentHost:       agentSrv.SSH,
				agentAddress:    agentSrv.Address,
			})
		}
		return targets
	}
	return []setupTarget{{server: f.agentServer, host: f.host, defaultListenIP: f.defaultListenIP, swarmIP: f.swarmIP, labels: serverLabels(f.agentServer)}}
}

// runSetup runs "setup": it connects to a server over ssh, or runs on it, and gets it ready for the agent. Exit 0 means every
// step is ok or changed (or would change, in a dry run), 1 that a step failed or the manifest could not be loaded (before
// setup starts), 2 that the command line is wrong (usage is printed).
func runSetup(args []string, out, errout io.Writer) (code int) {
	ctx, stop := commandContext()
	defer finishInterrupt(ctx, stop, &code)
	return runSetupWithContext(ctx, args, out, errout)
}

func runSetupWithContext(ctx context.Context, args []string, out, errout io.Writer) int {
	var cliFlags setupCLIFlags
	fset := setupFlagSet(&cliFlags, errout)
	if code, ok := flagSetHelp(fset, args, out, setupUsage); ok {
		return code
	}
	f, from, status := parseSetupFlags(args, errout, fset, &cliFlags)
	if status != 0 {
		return status
	}
	if f.clusterSecretGiven {
		return runSetupClusterSecret(ctx, f, from, os.Stdin, out, errout)
	}
	targets := setupTargets(f, from.manifest)
	for _, target := range targets {
		if target.isNode {
			f.nodeTargets = append(f.nodeTargets, target)
		}
	}
	where := "on " + targets[0].host
	if targets[0].local {
		where = "on this server"
	} else if len(targets) > 1 {
		names := make([]string, len(targets))
		for i, t := range targets {
			names[i] = t.server
		}
		where = "on " + strings.Join(names, ", ")
	}
	printBanner(errout, scope.ID{Project: from.project, Environment: f.env}, where, f.envFromVariable, !f.asJSON)

	progress := newProgressLine(errout, !f.asJSON && !f.verbose && stderrTerminal(errout))
	words := !f.verbose && stderrTerminal(out)

	var agentSession *setup.Session
	var agentReport, lastReport setupReport
	serverNames := make([]string, 0, len(targets))
	multiServer := from.manifest != nil && len(from.manifest.Servers) >= 2
	for _, target := range targets {
		if target.server != "" {
			serverNames = append(serverNames, target.server)
		}
		indent := ""
		if !f.asJSON && multiServer && target.server != "" {
			fmt.Fprintln(out, terminalSafe(target.server))
			indent = "  "
		}
		report, session := runSetupTarget(ctx, f, from, target, agentSession, progress, indent, words, out, errout)
		lastReport = report
		if !target.isNode {
			agentSession, agentReport = session, report
		}
		if f.asJSON {
			if code := writeSetupJSONLine(f, from, report, session, target.isNode, out, errout); code != 0 {
				progress.Close()
				return code
			}
			if !report.OK {
				progress.Close()
				return 1
			}
			continue
		}
		if !report.OK {
			progress.Close()
			if target.isNode {
				fmt.Fprintln(out, setupSummary(report, styleFor(out, true)))
				if agentSession != nil && agentSession.Token != "" && (agentSession.TokenLive && (!agentSession.TokenStored || f.showToken)) {
					fmt.Fprintf(out, "\nadmin token for %s (%s): %s\n", terminalSafe(from.project+"/"+f.env), styleFor(out, true).paint(toneWarning, "shown once, store it now"), agentSession.Token)
				}
				return 1
			}
			return writeSetupReport(ctx, f, from, report, session, out, errout)
		}
	}
	progress.Close()
	if f.asJSON {
		return 0
	}
	if len(targets) == 1 && targets[0].isNode {
		fmt.Fprintln(out, setupSummary(lastReport, styleFor(out, true)))
		return 0
	}
	summary := agentReport
	if len(targets) > 1 {
		summary.Target = strings.Join(serverNames, ", ")
	}
	return writeSetupReport(ctx, f, from, summary, agentSession, out, errout)
}

func runSetupTarget(ctx context.Context, f setupFlags, from setupFrom, target setupTarget, agentSession *setup.Session, progress *progressLine, indent string, words bool, out, errout io.Writer) (setupReport, *setup.Session) {
	var preflightErr error
	var steps []setup.Step
	opts := setup.Options{Local: target.local, Env: f.env, Project: from.project, CLIConfig: f.config, CLIConfigGiven: f.configGiven, SwarmIP: target.swarmIP}
	switch {
	case f.retireAgent:
		steps = setup.DecommissionSteps(setup.MovedCopy{Kind: setup.HostedCopy})
	case f.remove:
		steps = setup.RemovalSteps(f.purge)
	case f.leave:
		steps = setup.LeaveSteps()
		opts.Network = from.network
		opts.Server = target.server
		opts.AgentServer = target.agentServer
		opts.AgentAddress = target.agentAddress
		opts.NewAgentRunner = func() (setup.Runner, error) {
			return newSetupRunner(target.agentHost, false)
		}
		opts.DefaultListenIP = target.defaultListenIP
	case target.isNode:
		steps = setup.NodeSteps()
		opts.Network = from.network
		opts.Server = target.server
		opts.Labels = target.labels
		opts.Manager = target.manager
		opts.AgentServer = target.agentServer
		opts.AgentAddress = target.agentAddress
		opts.NewAgentRunner = func() (setup.Runner, error) {
			return newSetupRunner(target.agentHost, false)
		}
		opts.CheckAgentProtocol = f.serverGiven
		opts.Servers = setupServers
		opts.Tokens = agentclient.Tokens(ctx)
		if agentSession != nil {
			opts.AdminToken = agentSession.AdminToken()
			opts.TrivyFromAgent = agentSession.TrivyConfig()
			opts.TrivyFromAgentGiven = true
		}
		opts.DefaultListenIP = target.defaultListenIP
		opts.Binary, opts.NoInstallDocker = f.binary, f.noInstall
		opts.Build, opts.ReleaseURL = setupBuild(), os.Getenv("KEDGR_RELEASE_URL")
	default:
		if target.server != "" {
			steps = setup.AgentSteps()
		} else {
			steps = setup.Steps()
		}
		preflightErr = checkSetupTokenEnv(from.project, f.env, f.config, f.configGiven)
		if !target.local {
			if h, err := KeyHome(); err == nil && filepath.IsAbs(h) {
				opts.KeyHome = h
			}
		}
		opts.NewWrapKey = setupNewWrapKey
		opts.Network, opts.Protected = from.network, from.protected
		opts.ClusterAlertsGiven, opts.ClusterAlerts = f.clusterAlertsGiven, f.clusterAlerts
		opts.Trivy = f.trivy
		opts.ListenIP, opts.ListenPort, opts.DefaultListenIP = f.listenIP, f.listenPort, target.defaultListenIP
		opts.AllowListenMove = true
		opts.Server = target.server
		opts.Labels = target.labels
		opts.Binary, opts.KeyFile, opts.NewToken, opts.NoInstallDocker = f.binary, f.keyFile, f.newToken, f.noInstall
		opts.Build, opts.ReleaseURL, opts.Doctor = setupBuild(), os.Getenv("KEDGR_RELEASE_URL"), setupDoctor
		opts.Tokens = agentclient.Tokens(ctx)
		for _, node := range f.nodeTargets {
			opts.NodeRunners = append(opts.NodeRunners, func() (setup.Runner, error) { return newSetupRunner(node.host, node.local) })
		}
	}

	report := setupReport{Project: from.project, Environment: f.env, Server: target.server, Target: target.host, DryRun: f.dry, Remove: f.remove, Leave: f.leave, Steps: []setup.StepResult{}}
	if target.local {
		report.Target = "this server"
	}
	opts.StepStarted = progress.Start
	show := func(r setup.StepResult) {
		report.Steps = append(report.Steps, r)
		if !f.asJSON {
			progress.FinishIndented(out, indent, r, words)
		}
	}
	var session *setup.Session
	if preflightErr != nil {
		show(setup.StepResult{Step: "check", Status: setup.StatusFailed, Detail: terminalSafe(preflightErr.Error())})
	} else if runner, err := newSetupRunner(target.host, target.local); err != nil {
		show(setup.StepResult{Step: "connect", Status: setup.StatusFailed, Detail: terminalSafe(err.Error())})
	} else {
		report.Target = runner.Target()
		session = &setup.Session{R: runner, Opts: opts, DryRun: f.dry}
		if f.verbose {
			session.Log = setupCommandLog(errout, f.asJSON)
			session.R = setup.Recording(runner, session.Log)
		}
		report.OK = setup.Run(ctx, session, steps, show)
	}
	return report, session
}

func writeSetupJSONLine(f setupFlags, from setupFrom, report setupReport, session *setup.Session, isNode bool, out, errout io.Writer) int {
	if !isNode {
		populateSetupReportOutcome(f, from, &report, session, secretsStep{declared: !f.remove && from.manifest != nil && len(from.manifest.Secrets) > 0})
	}
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(errout, "could not write the report")
		return 1
	}
	return 0
}

func populateSetupReportOutcome(f setupFlags, from setupFrom, report *setupReport, session *setup.Session, secretStep secretsStep) {
	// A failed run also shows an uncertain token because the server may have kept its configuration.
	if !f.remove && session != nil && session.Token != "" && (session.TokenLive && (!session.TokenStored || f.showToken) || !report.OK && session.TokenUncertain) {
		report.Token = session.Token
	}
	if !f.remove && session != nil {
		report.TokenStored = session.TokenStored
		if report.OK && !f.dry {
			report.KeyCopy = session.KeyCopyPath
		}
	}
	manifestDir := ""
	if !f.remove && report.OK && !f.dry && f.dirGiven {
		manifestDir = f.dir
	}
	if !f.remove && session != nil && report.OK && !f.dry {
		report.NextSteps = setupNextSteps(nextSteps{id: scope.ID{Project: from.project, Environment: f.env}, keyCopy: report.KeyCopy, keyUnsettled: session.KeyUnsettled, keyFileGiven: f.keyFileGiven, envFromVariable: f.envFromVariable, newToken: f.newToken, config: f.config, local: f.local, tokenEnv: session.TokenEnv, storeToken: report.Token != "" && !session.TokenStored, ingress: from.ingress, manifestDir: manifestDir, secrets: secretStep, inferProject: from.manifest != nil,
			clusterSetup: f.clusterSetupCommand(from.project), clusterSecrets: session.ClusterAlertSecretNames()})
	}
}

func setupCommandLog(errout io.Writer, json bool) *setup.CommandLog {
	s := styleFor(errout, !json)
	return setup.NewStyledCommandLog(errout, setup.CommandLogStyle{
		Prompt: func(v string) string { return s.paint(toneAccent, v) },
		Exit: func(code int, v string) string {
			if code == 0 {
				return s.paint(toneOK, v)
			}
			return s.paint(toneError, v)
		},
	})
}

const retirementKeeps = `
Retiring the agent deletes the state directory with everything in it. It is also Kedgr's only record of a managed Cloudflare credential (kedgr cloudflare disconnect retires that first), a kept tunnel and kept volumes.
These stay on the server: kedgr.service and any drop-ins, the binaries in /usr/local/bin, /etc/kedgr with the retired agent.json, what is left in /var/lib/kedgr, the kedgr user and group, Docker, the Swarm, and all volumes, networks and images.
`
const retirementCommands = `
To take Kedgr's files out of use, review them, check that /etc/kedgr.retired and /var/lib/kedgr.retired do not exist, then run on the server:
  sudo rm -- /etc/systemd/system/kedgr.service
  sudo systemctl daemon-reload
  sudo rm -- /usr/local/bin/kedgr /usr/local/bin/kedgr.setup-probe
  sudo mv -nT -- /etc/kedgr /etc/kedgr.retired
  sudo mv -nT -- /var/lib/kedgr /var/lib/kedgr.retired
`

func writeSetupReport(ctx context.Context, f setupFlags, from setupFrom, report setupReport, session *setup.Session, out, errout io.Writer) int {
	// A failed run also shows an uncertain token because the server may have kept its configuration.
	if !f.remove && session != nil && session.Token != "" && (session.TokenLive && (!session.TokenStored || f.showToken) || !report.OK && session.TokenUncertain) {
		report.Token = session.Token
	}
	if !f.remove && session != nil {
		report.TokenStored = session.TokenStored
		if report.OK && !f.dry {
			report.KeyCopy = session.KeyCopyPath
		}
	}
	manifestDir := ""
	if !f.remove && report.OK && !f.dry && f.dirGiven {
		manifestDir = f.dir
	}
	var secretStep secretsStep
	cloudflareIngress := from.manifest != nil && from.manifest.Ingress != nil && from.manifest.Ingress.Cloudflare != nil
	if !f.remove && from.manifest != nil {
		secretStep.declared = len(from.manifest.Secrets) > 0
	}
	if !f.asJSON {
		fmt.Fprintln(out, setupSummary(report, styleFor(out, true)))
		if report.Token != "" {
			fmt.Fprintf(out, "\nadmin token for %s (%s): %s\n", terminalSafe(from.project+"/"+f.env), styleFor(out, true).paint(toneWarning, "shown once, store it now"), report.Token)
		}
		if f.retireAgent && report.OK {
			fmt.Fprint(out, retirementKeeps)
			if !f.dry {
				fmt.Fprint(out, retirementCommands)
			}
		}
		if !f.remove && session != nil && report.OK && !f.dry && ctx.Err() == nil && from.manifest != nil && (!cloudflareIngress || cloudflareGuideInteractive(out, errout)) && session.AdminToken() != "" {
			if read, ok := hiddenInput(); ok {
				id := scope.ID{Project: from.project, Environment: f.env}
				base, _ := url.Parse(session.AgentURL()) //nolint:errcheck // AgentURL builds an HTTP URL from a parsed IP and numeric port.
				target := &agentclient.Target{Project: id.Project, Env: id.Environment, Base: base, Prefix: id.APIPath(), Token: session.AdminToken()}
				var outcome cloudflareOutcome
				guideCtx := ctx
				// Without a configuration location the guide offers no sign-in: it asks at the hidden prompt for the Cloudflare token
				// as for any other missing value.
				if location, err := agentclient.ConfigLocation(f.config, f.configGiven); err == nil {
					guideCtx = context.WithValue(ctx, cloudflareGuideContextKey{}, cloudflareGuideContext{loaded: &manifest.Loaded{Manifest: from.manifest}, location: location, outcome: &outcome})
				}
				fmt.Fprintln(out, "\nsecrets:")
				unmet, result := guideSecrets(guideCtx, agentclient.NewHTTPClient(), target, from.manifest, f.dir, f.env, func() ([]byte, error) { return read(ctx) }, out, errout)
				secretStep.guided = result == guideDone
				for _, need := range unmet {
					if outcome.Recovery != "" && cloudflareIngress && need.Name == from.manifest.Ingress.Cloudflare.APITokenSecret {
						continue
					}
					secretStep.unmet = append(secretStep.unmet, need.Name)
				}
				secretStep.recovery = outcome.Recovery
				if outcome.State == "held" || outcome.State == "uncertain" {
					fmt.Fprintf(out, "Setup succeeded; Cloudflare credential installation is %s.\n", outcome.State)
				}
			}
		}
	}
	if !f.remove && session != nil && report.OK && !f.dry {
		report.NextSteps = setupNextSteps(nextSteps{id: scope.ID{Project: from.project, Environment: f.env}, keyCopy: report.KeyCopy, keyUnsettled: session.KeyUnsettled, keyFileGiven: f.keyFileGiven, envFromVariable: f.envFromVariable, newToken: f.newToken, config: f.config, local: f.local, tokenEnv: session.TokenEnv, storeToken: report.Token != "" && !session.TokenStored, ingress: from.ingress, manifestDir: manifestDir, secrets: secretStep, inferProject: from.manifest != nil,
			clusterSetup: f.clusterSetupCommand(from.project), clusterSecrets: session.ClusterAlertSecretNames()})
	}
	if f.asJSON {
		// Keep characters in next steps readable; emit one JSON object per line (JSON Lines).
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(errout, "could not write the report")
			return 1
		}
	} else {
		if len(report.NextSteps) > 0 {
			fmt.Fprintln(out, "\n"+styleFor(out, true).paint(toneInfo, "next steps:"))
			for i, step := range report.NextSteps {
				fmt.Fprintf(out, "  %d. %s\n", i+1, terminalSafe(step))
			}
		}
	}
	if !report.OK {
		return 1
	}
	return 0
}

type setupFlags struct {
	env, host, dir, keyFile, config                             string
	local, newToken, showToken, noInstall, dry, asJSON, verbose bool
	remove, purge, retireAgent, leave                           bool
	envFromVariable, keyFileGiven, dirGiven, configGiven        bool
	hostGiven, serverGiven                                      bool
	listenIP, defaultListenIP, swarmIP                          net.IP
	listenPort                                                  int
	server, clusterSecret                                       string
	agentServer                                                 string // the manifest's key of the target, from setupDestination
	clusterAlertsGiven, clusterSecretGiven                      bool
	clusterAlerts                                               *agent.ClusterAlerts
	trivy                                                       setup.TrivyChoice
	binary                                                      setup.BinarySet
	nodeTargets                                                 []setupTarget
}

type trivyHourFlag struct {
	raw   string
	count int
}

func (f *trivyHourFlag) String() string { return f.raw }

func (f *trivyHourFlag) Set(value string) error {
	f.count++
	f.raw = value
	return nil
}

type setupCLIFlags struct {
	setupFlags
	project, clusterAlertsFile, listen, network string
	protected                                   bool
	enableTrivy, disableTrivy                   bool
	trivyHour                                   trivyHourFlag
	binaryPaths                                 []string
}

func setupFlagSet(opts *setupCLIFlags, errout io.Writer) *flag.FlagSet {
	fset := flag.NewFlagSet("setup", flag.ContinueOnError)
	fset.SetOutput(errout)
	fset.Usage = func() { fmt.Fprintln(errout, setupUsage) }
	fset.StringVar(&opts.env, "e", "", "")
	fset.BoolVar(&opts.remove, "remove", false, "")
	fset.BoolVar(&opts.purge, "purge", false, "")
	fset.BoolVar(&opts.retireAgent, "retire-agent", false, "")
	fset.BoolVar(&opts.leave, "leave", false, "")
	fset.StringVar(&opts.project, "project", "", "")
	fset.StringVar(&opts.host, "host", "", "")
	fset.StringVar(&opts.server, "server", "", "")
	fset.StringVar(&opts.clusterAlertsFile, "cluster-alerts", "", "")
	fset.StringVar(&opts.clusterSecret, "cluster-secret", "", "")
	fset.BoolVar(&opts.local, "local", false, "")
	fset.StringVar(&opts.listen, "listen", "", "")
	fset.StringVar(&opts.network, "network", "", "")
	fset.BoolVar(&opts.protected, "protected", false, "")
	fset.StringVar(&opts.dir, "manifest-dir", manifest.DefaultDir(), "")
	fset.Func("binary", "", func(value string) error {
		opts.binaryPaths = append(opts.binaryPaths, value)
		return nil
	})
	fset.StringVar(&opts.keyFile, "key-file", "", "")
	fset.BoolVar(&opts.newToken, "new-token", false, "")
	fset.BoolVar(&opts.showToken, "show-token", false, "")
	fset.StringVar(&opts.config, "config", "", "")
	fset.BoolVar(&opts.noInstall, "no-install-docker", false, "")
	fset.BoolVar(&opts.enableTrivy, "enable-trivy", false, "")
	fset.BoolVar(&opts.disableTrivy, "disable-trivy", false, "")
	fset.Var(&opts.trivyHour, "trivy-hour", "")
	fset.BoolVar(&opts.dry, "dry-run", false, "")
	fset.BoolVar(&opts.asJSON, "json", false, "")
	fset.BoolVar(&opts.verbose, "verbose", false, "")
	return fset
}

func parseSetupFlags(args []string, errout io.Writer, fset *flag.FlagSet, opts *setupCLIFlags) (setupFlags, setupFrom, int) {
	f := &opts.setupFlags
	if err := parseFlagSet(fset, args); err != nil {
		return setupFlags{}, setupFrom{}, 2
	}
	var envGiven, hostGiven, serverGiven, purgeGiven, retireGiven, configGiven bool
	var installOnly, agentOnly string
	fset.Visit(func(present *flag.Flag) {
		switch present.Name {
		case "e":
			envGiven = true
		case "key-file":
			f.keyFileGiven = true
		case "manifest-dir":
			f.dirGiven = true
		case "host":
			hostGiven = true
		case "server":
			serverGiven = true
		case "purge":
			purgeGiven = true
		case "retire-agent":
			retireGiven = true
		case "config":
			configGiven = true
		case "cluster-alerts":
			f.clusterAlertsGiven = true
		case "cluster-secret":
			f.clusterSecretGiven = true
		}
		switch present.Name {
		case "listen", "network", "protected", "binary", "key-file", "new-token", "show-token", "no-install-docker", "enable-trivy", "disable-trivy", "trivy-hour":
			if installOnly == "" {
				installOnly = present.Name
			}
		}
		switch present.Name {
		case "listen", "network", "protected", "key-file", "new-token", "show-token", "cluster-alerts":
			if agentOnly == "" {
				agentOnly = present.Name
			}
		}
	})
	f.env, f.envFromVariable = agentclient.EnvironmentName(f.env, envGiven)
	usage := func(format string, a ...any) (setupFlags, setupFrom, int) {
		return setupFlags{}, setupFrom{}, refuseUsage(errout, fmt.Sprintf(format, a...), setupUsage, !f.asJSON)
	}
	chosen := 0
	if hostGiven {
		chosen++
	}
	if serverGiven {
		chosen++
	}
	if f.local {
		chosen++
	}
	switch {
	case fset.NArg() != 0:
		return usage("setup takes no arguments")
	case purgeGiven && !f.remove:
		return usage("--purge requires --remove")
	case retireGiven && (!f.remove || !f.purge):
		return usage("--retire-agent requires --remove and --purge")
	case f.remove && installOnly != "":
		return usage("--%s cannot be used with --remove", installOnly)
	case f.remove && f.clusterAlertsGiven:
		return usage("--cluster-alerts cannot be used with --remove")
	case f.clusterSecretGiven && (f.remove || f.clusterAlertsGiven || configGiven):
		return usage("--cluster-secret cannot be used with --remove, --cluster-alerts or --config")
	case f.clusterSecretGiven && installOnly != "":
		return usage("--%s cannot be used with --cluster-secret", installOnly)
	case f.leave && (f.remove || f.clusterSecretGiven || f.clusterAlertsGiven || configGiven):
		return usage("--leave cannot be used with --remove, --cluster-secret, --cluster-alerts or --config")
	case f.leave && installOnly != "":
		return usage("--%s cannot be used with --leave", installOnly)
	case f.leave && !serverGiven && !hostGiven:
		return usage("--leave requires --server NAME or --host matching a listed server")
	case f.env == "":
		return usage("setup needs -e ENV: lowercase letters, digits and dashes")
	case !scope.ValidEnvironment(f.env):
		if f.envFromVariable {
			return usage("KEDGR_ENV is not a valid environment")
		}
		return usage("setup needs -e ENV: lowercase letters, digits and dashes")
	case chosen > 1:
		return usage("use only one of --host, --server and --local")
	case hostGiven && !sshhost.Valid(f.host):
		return usage("invalid --host %q: use USER@SERVER or SERVER", f.host)
	}
	f.configGiven = configGiven
	if configGiven {
		if _, err := agentclient.ConfigLocation(f.config, true); err != nil {
			return usage("%v", err)
		}
	}
	for _, path := range opts.binaryPaths {
		if path == "" {
			return usage("--binary requires a non-empty path")
		}
	}
	if f.clusterSecretGiven {
		if err := api.CheckSecretName(f.clusterSecret); err != nil {
			return usage("--cluster-secret: %v", err)
		}
	}
	if f.clusterAlertsGiven && opts.clusterAlertsFile != "none" {
		var err error
		f.clusterAlerts, err = readClusterAlerts(opts.clusterAlertsFile)
		if err != nil {
			return usage("%v", err)
		}
	}
	// The agent's address is needed on a first run only; the server's own configuration has it afterwards.
	if opts.listen != "" {
		var err error
		if f.listenIP, f.listenPort, err = setup.ParseListen(opts.listen); err != nil {
			return usage("%v", err)
		}
	}
	switch {
	case opts.trivyHour.count > 1:
		return usage("--trivy-hour may be passed only once")
	case opts.enableTrivy && opts.disableTrivy:
		return usage("cannot combine --enable-trivy and --disable-trivy")
	case opts.trivyHour.count > 0 && !opts.enableTrivy:
		return usage("--trivy-hour requires --enable-trivy")
	}
	f.trivy = setup.TrivyChoice{Enable: opts.enableTrivy, Disable: opts.disableTrivy}
	if opts.trivyHour.count == 1 {
		h, err := trivy.ParseHour(opts.trivyHour.raw)
		if err != nil {
			return usage("invalid --trivy-hour: %v", err)
		}
		f.trivy.Hour = &h
	}
	if opts.project != "" && !scope.ValidProject(opts.project) {
		return usage("invalid --project %q", opts.project)
	}
	m, err := manifest.Load(f.dir, f.env)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		m = nil
	case err != nil:
		var problems manifest.Problems
		if errors.As(err, &problems) {
			printProblems(errout, problems, !f.asJSON)
			return setupFlags{}, setupFrom{}, 1
		}
		printRefusal(errout, err.Error(), !f.asJSON)
		return setupFlags{}, setupFrom{}, 1
	}
	from, err := setupSettings(f.dir, f.env, opts.project, opts.network, opts.protected, m)
	if err != nil {
		return usage("%v", err)
	}
	if hostGiven {
		name, err := setupHostServer(from.manifest, f.host)
		if err != nil {
			return usage("%v", err)
		}
		if name != "" {
			f.server, hostGiven, serverGiven = name, false, true
		}
	}
	if f.leave && !serverGiven {
		return usage("--leave requires --server NAME or --host matching a listed server")
	}
	if !f.local && !hostGiven {
		name, dest, err := setupDestination(from.manifest, f.env, f.server, serverGiven)
		if err != nil {
			return usage("%v", err)
		}
		f.host, f.agentServer = dest.SSH, name
		f.defaultListenIP, f.swarmIP = serverAddrs(dest)
	}
	if f.leave {
		agentName := clusterAgentServer(from.manifest)
		if agentName == "" || f.agentServer == agentName {
			return usage("--leave cannot be used on the agent's server")
		}
	}
	if serverGiven && !f.remove && !f.clusterSecretGiven && !f.leave && agentOnly != "" {
		if agentName := clusterAgentServer(from.manifest); agentName != "" && f.agentServer != agentName {
			return usage("--%s applies only to the agent's server", agentOnly)
		}
	}
	if (f.trivy.Enable || f.trivy.Disable) && !f.remove && !f.clusterSecretGiven && !f.leave {
		if clusterAgentServer(from.manifest) != "" && (f.local || hostGiven || serverGiven) {
			return usage("--enable-trivy and --disable-trivy are cluster settings: run setup without --server, --host or --local")
		}
	}
	f.binary = setup.LocalBinaries(opts.binaryPaths...)
	f.hostGiven, f.serverGiven = hostGiven, serverGiven
	return *f, from, 0
}

func checkSetupTokenEnv(project, env, config string, configGiven bool) error {
	path, err := agentclient.ConfigPath(config, configGiven)
	if err != nil {
		return nil
	}
	c, err := setup.ReadCLIConfig(path)
	if err != nil {
		return err
	}
	tokenEnv := c.Projects[project].Environments[env].TokenEnv
	if tokenEnv == "" {
		tokenEnv = setup.DefaultTokenEnv(project, env)
	}
	_, err = c.Put(project, env, agentclient.Environment{URL: "http://127.0.0.1:1", TokenEnv: tokenEnv})
	return err
}

// setupFrom is what setup takes from the manifest, or from the flags when the directory has none.
type setupFrom struct {
	manifest  *manifest.Manifest
	project   string // empty when the directory has no manifest
	network   string
	protected bool
	ingress   bool // the manifest declares managed ingress
}

// setupSettings finds the network and protected setting: from a loaded manifest when m is set, from the flags otherwise.
// A flag that disagrees with the manifest is an error. A nil m is the no-manifest path. The caller has already refused an
// invalid --project.
func setupSettings(dir, env, project, network string, protected bool, m *manifest.Manifest) (setupFrom, error) {
	if m != nil {
		if project != "" && project != m.Project {
			return setupFrom{}, fmt.Errorf("--project %s differs from the project %s in the manifest", project, m.Project)
		}
		name := m.NetworkName(env)
		if network != "" && network != name {
			return setupFrom{}, fmt.Errorf("--network %s differs from the network %s in the manifest of %s", network, name, env)
		}
		return setupFrom{manifest: m, project: m.Project, network: name, protected: m.Protected || protected, ingress: m.Ingress != nil}, nil
	}
	if project == "" {
		return setupFrom{}, fmt.Errorf("there is no kedgr.yml in %s: pass --project NAME", dir)
	}
	if err := (scope.ID{Project: project, Environment: env}).CheckLength(); err != nil {
		return setupFrom{}, err
	}
	if network == "" {
		network = (&manifest.Manifest{Project: project}).NetworkName(env)
	}
	if !manifest.ValidNetwork(network) {
		return setupFrom{}, fmt.Errorf("invalid --network %q: lowercase letters, digits, - and _", network)
	}
	return setupFrom{project: project, network: network, protected: protected}, nil
}

// setupHostServer matches the SSH destination exactly, without resolving aliases or normalizing users or hosts.
func setupHostServer(m *manifest.Manifest, host string) (string, error) {
	if m == nil {
		return "", nil
	}
	var names []string
	for name, server := range m.Servers {
		if server.SSH == host {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	switch len(names) {
	case 0:
		return "", nil
	case 1:
		return names[0], nil
	default:
		return "", fmt.Errorf("--host matches multiple servers: %s; use --server", strings.Join(names, ", "))
	}
}

// setupDestination selects the server entry from the manifest's servers, and its key: the one named by --server, the only
// server, or the agent: true entry in a cluster of several servers. m is nil when the directory has no manifest.
func setupDestination(m *manifest.Manifest, env, name string, named bool) (string, manifest.Server, error) {
	var servers map[string]manifest.Server
	if m != nil {
		servers = m.Servers
	}
	names := slices.Sorted(maps.Keys(servers))
	joined := strings.Join(names, ", ")
	if named {
		if len(servers) == 0 {
			return "", manifest.Server{}, fmt.Errorf("the manifest of %s lists no servers", env)
		}
		server, ok := servers[name]
		if !ok {
			return "", manifest.Server{}, fmt.Errorf("the manifest of %s has no server %q: use one of %s", env, name, joined)
		}
		return name, server, nil
	}
	switch len(servers) {
	case 0:
		return "", manifest.Server{}, fmt.Errorf("setup needs --host USER@SERVER, a server in the manifest, or --local")
	case 1:
		return names[0], servers[names[0]], nil
	}
	if agentName := clusterAgentServer(m); agentName != "" {
		return agentName, servers[agentName], nil
	}
	return "", manifest.Server{}, fmt.Errorf("servers: exactly one server sets agent: true in a cluster of several servers")
}

// secretsStep describes the secrets still needing attention after setup.
type secretsStep struct {
	guided   bool
	unmet    []string
	declared bool
	recovery string
}

// nextSteps is what setup needs to describe what follows a successful run.
type nextSteps struct {
	secrets         secretsStep
	id              scope.ID
	keyCopy         string
	keyUnsettled    bool
	keyFileGiven    bool
	envFromVariable bool
	newToken        bool
	config          string
	manifestDir     string
	local           bool
	tokenEnv        string
	storeToken      bool
	ingress         bool
	inferProject    bool // setup loaded a manifest, so the follow-up commands read the project from it
	clusterSetup    string
	clusterSecrets  []string
}

// setupNextSteps describes what follows a successful setup.
func setupNextSteps(n nextSteps) []string {
	env := n.id.Environment
	config := ""
	if !n.inferProject {
		config = " --project " + shellWord(n.id.Project)
	}
	if n.config != "" {
		config += " --config " + shellWord(n.config)
	}
	if n.manifestDir != "" {
		config += " --manifest-dir " + shellWord(n.manifestDir)
	}
	retry := "run the same kedgr setup command again, from this same directory and with the same environment"
	if n.envFromVariable {
		retry += " (KEDGR_ENV=" + env + ")"
	}
	if n.newToken {
		retry += "; leave out --new-token, because this run already added that admin token"
	}
	var first string
	switch {
	case n.keyCopy != "":
		first = "keep the copy of the encryption key that setup saved in " + n.keyCopy + ", and store another in a password manager or vault: without the key, the secrets of a lost server are gone"
	case n.keyUnsettled:
		first = "a key rotation on the server did not finish, so setup copied no key. On the server, find and fix what kept the agent from putting its key files in place (for example a leftover <key>.prev.tmp it cannot remove, a full disk, or wrong ownership). Do not restart the agent before that: it finishes the rotation when it starts, and it cannot start while the cause remains. Then restart it and " + retry
		if n.keyFileGiven {
			first += "; leave out --key-file, because the saved key may be older than the key the agent puts in place"
		}
	case n.local:
		first = "setup kept no copy of the encryption key of " + n.id.Project + "/" + env + ", because it ran on the server itself. To save one, run kedgr setup for that same project and environment over SSH from your own machine, with --project " + n.id.Project + " and the same build that is installed on this server: the same released version of the CLI, or the same custom Linux binary given with --binary. First resolve any interrupted key rotation on this server. If you are not sure about the build or the rotation, check before you copy"
		if n.inferProject {
			first += "; run it from the directory of the " + n.id.Project + " manifest"
		} else {
			first += "; give the same --network and --protected settings as this run"
		}
	default:
		first = "setup saved no copy of the encryption key (cli_key above says why): fix that, then " + retry
	}
	steps := []string{first}
	if n.storeToken {
		steps = append(steps, fmt.Sprintf("store the admin token above, and set it in $%s when you run kedgr", n.tokenEnv))
	}
	if n.secrets.recovery != "" {
		steps = append(steps, "finish Cloudflare credential configuration: "+n.secrets.recovery)
	}
	if n.secrets.recovery == "" && !n.secrets.guided {
		if n.secrets.declared {
			steps = append(steps, fmt.Sprintf("generate the secrets the manifest declares: kedgr secret generate -e %s%s", env, config))
		}
		steps = append(steps, fmt.Sprintf("set the secrets the manifest names: kedgr secret set NAME -e %s%s", env, config))
	} else if len(n.secrets.unmet) > 0 {
		steps = append(steps, fmt.Sprintf("set the secrets still missing (%s): kedgr secret set -e %s%s", strings.Join(n.secrets.unmet, ", "), env, config))
	}
	if n.ingress {
		steps = append(steps, fmt.Sprintf("apply the managed ingress: kedgr ingress apply -e %s%s", env, config))
	}
	steps = append(steps, fmt.Sprintf("deploy every app in depends_on order, with --version APP=REF for each image app: kedgr deploy -e %s%s --version APP=REF (or one app: kedgr deploy APP -e %s%s --version REF)", env, config, env, config))
	if n.clusterSetup != "" {
		if len(n.clusterSecrets) == 0 {
			steps = append(steps, "host problems alert nobody yet: run setup again with --cluster-alerts FILE")
		}
		for _, name := range n.clusterSecrets {
			steps = append(steps, n.clusterSetup+" --cluster-secret "+shellWord(name))
		}
	}
	return steps
}

// keyFileName names the manual rotation copy for the environment.
func keyFileName(id scope.ID) string { return id.Slug() + ".key" }

// keyCopyCommand is the manual rotation command; read prints the key into a new file in the server's home folder.
func keyCopyCommand(read string, id scope.ID) string {
	name := keyFileName(id) + "." + keyCopyNow().UTC().Format("20060102T150405Z")
	return "(umask 077; set -C; " + read + " > ~/" + shellWord(name) + ")"
}

// shellWord is s as one word of a POSIX shell command: unchanged when it has only letters, digits and _ . / ~ : -, and in
// single quotes otherwise, with each single quote written as '\”.
func shellWord(s string) string {
	plain := true
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("_./~:-", r) {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellDoubleQuote is s as one double-quoted word for a command the person pastes into cmd.exe, PowerShell or a POSIX
// shell. It escapes ", $ and backtick.
func shellDoubleQuote(s string) string {
	return `"` + strings.NewReplacer(`"`, `\"`, `$`, `\$`, "`", "\\`").Replace(s) + `"`
}

var setupGlyphs = map[string]string{
	setup.StatusOK:          "✓",
	setup.StatusChanged:     "✓",
	setup.StatusWouldChange: "·",
	setup.StatusSkipped:     "–",
	setup.StatusFailed:      "✖",
}

// setupSummary is the last line of the text output.
func setupSummary(r setupReport, s cliStyle) string {
	action := "setup"
	if r.Remove {
		action = "removal"
	} else if r.Leave {
		action = "leave"
	}
	prefix := fmt.Sprintf("%s of %s on %s: ", action, terminalSafe(r.Project+"/"+r.Environment), terminalSafe(r.Target))
	if r.clusterSecret {
		prefix = fmt.Sprintf("cluster credential on %s: ", terminalSafe(r.Target))
	}
	if !r.OK {
		failed := "connect"
		for _, s := range r.Steps {
			if s.Status == setup.StatusFailed {
				failed = s.Step
			}
		}
		return prefix + s.paint(toneError, "failed at") + " " + terminalSafe(failed)
	}
	if !r.DryRun {
		return prefix + s.paint(toneOK, "done")
	}
	n := 0
	for _, s := range r.Steps {
		if s.Status == setup.StatusWouldChange {
			n++
		}
	}
	switch n {
	case 0:
		return prefix + "dry run, nothing would change"
	case 1:
		return prefix + "dry run, 1 step would change"
	}
	return fmt.Sprintf("%sdry run, %d steps would change", prefix, n)
}
