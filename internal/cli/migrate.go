package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/credstore"
	"kedgr/internal/keycopy"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/session"
	"kedgr/internal/setup"
	"kedgr/internal/sshhost"
)

const migrateUsage = "usage: kedgr migrate -e ENV (--host USER@SERVER | --server NAME) [--project NAME] [--listen ADDRESS:PORT]\n" +
	"                     [--manifest-dir DIR] [--binary PATH] [--no-install-docker] [--config PATH] [--dry-run] [--json] [--verbose]\n" +
	"       kedgr migrate --abort -e ENV (--host USER@SERVER | --server NAME) [--project NAME] [--manifest-dir DIR] [--config PATH] [--json] [--verbose]\n" +
	"       kedgr migrate --cleanup -e ENV (--host USER@SERVER | --server NAME) [--project NAME] [--manifest-dir DIR] [--config PATH] [--dry-run] [--json] [--verbose]"

type migrateFlags struct {
	env, host, server, project, listen, dir, binary, config string
	abort, cleanup, noInstall, dry, asJSON, verbose         bool
	configGiven                                             bool
}

func migrateFlagSet(f *migrateFlags, errout io.Writer) *flag.FlagSet {
	fset := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fset.SetOutput(errout)
	fset.Usage = func() { fmt.Fprintln(errout, migrateUsage) }
	fset.StringVar(&f.env, "e", "", "")
	fset.StringVar(&f.host, "host", "", "")
	fset.StringVar(&f.server, "server", "", "")
	fset.StringVar(&f.project, "project", "", "")
	fset.StringVar(&f.listen, "listen", "", "")
	fset.StringVar(&f.dir, "manifest-dir", manifest.DefaultDir(), "")
	fset.StringVar(&f.binary, "binary", "", "")
	fset.BoolVar(&f.noInstall, "no-install-docker", false, "")
	fset.StringVar(&f.config, "config", "", "")
	fset.BoolVar(&f.abort, "abort", false, "")
	fset.BoolVar(&f.cleanup, "cleanup", false, "")
	fset.BoolVar(&f.dry, "dry-run", false, "")
	fset.BoolVar(&f.asJSON, "json", false, "")
	fset.BoolVar(&f.verbose, "verbose", false, "")
	return fset
}

// migrateCommand is a kedgr migrate command line once it is checked. A --server is resolved while the command line is
// checked; a missing selector is refused only once a run needs a destination, so a run that needs none, such as row 0, is
// not stopped by it (A8-23, review S8-F2, review r2 F8).
type migrateCommand struct {
	f               migrateFlags
	envFromVariable bool
	selector        string // the destination flag given, "--host" or "--server", or ""
	host            string // the selected server's SSH destination, once resolved
	manifest        *manifest.Manifest
	listenIP        net.IP
	listenPort      int
	defaultListenIP net.IP
	swarmIP         net.IP
	agentServer     string // the selected server's key in the manifest, which setup writes to agent.json
	manifestProject bool   // the project may come from the manifest in --manifest-dir
}

// errNoDestination is a run that needs the selected server without --host or --server.
var errNoDestination = &migrateUsageError{text: "migrate needs --host USER@SERVER or --server NAME"}

// destination resolves an explicit selector. A missing selector is refused only when a run needs a destination.
func (c *migrateCommand) destination() error {
	name := c.f.server
	switch c.selector {
	case "--host":
		var err error
		name, err = setupHostServer(c.manifest, c.f.host)
		if err != nil {
			return &migrateUsageError{text: err.Error()}
		}
		if name == "" {
			return nil
		}
	case "--server":
	default:
		return errNoDestination
	}
	name, dest, err := setupDestination(c.manifest, c.f.env, name, true)
	if err != nil {
		return &migrateUsageError{text: err.Error()}
	}
	c.host, c.agentServer = dest.SSH, name
	c.defaultListenIP, c.swarmIP = serverAddrs(dest)
	return nil
}

// parseMigrate checks the command line and the manifest, before any configuration, credential or request (AGENTS.md). It
// returns the exit code when the run ends here.
func parseMigrate(args []string, errout io.Writer) (migrateCommand, int) {
	var c migrateCommand
	f := &c.f
	fset := migrateFlagSet(f, errout)
	if err := parseFlagSet(fset, args); err != nil {
		return c, 2
	}
	var envGiven, hostGiven, serverGiven bool
	var moveOnly, installOnly string
	fset.Visit(func(present *flag.Flag) {
		switch present.Name {
		case "e":
			envGiven = true
		case "host":
			hostGiven = true
		case "server":
			serverGiven = true
		case "config":
			f.configGiven = true
		case "listen", "binary", "no-install-docker", "dry-run":
			if moveOnly == "" {
				moveOnly = present.Name
			}
			if installOnly == "" && present.Name != "dry-run" {
				installOnly = present.Name
			}
		}
	})
	f.env, c.envFromVariable = agentclient.EnvironmentName(f.env, envGiven)
	usage := func(format string, a ...any) (migrateCommand, int) {
		return migrateCommand{}, refuseUsage(errout, terminalSafe(fmt.Sprintf(format, a...)), migrateUsage, !f.asJSON)
	}
	switch {
	case fset.NArg() != 0:
		return usage("migrate takes no arguments")
	case f.env == "" || !scope.ValidEnvironment(f.env):
		if c.envFromVariable {
			return usage("KEDGR_ENV is not a valid environment")
		}
		return usage("migrate needs -e ENV: lowercase letters, digits and dashes")
	case hostGiven && serverGiven:
		return usage("use only one of --host and --server")
	case hostGiven && !sshhost.Valid(f.host):
		return usage("invalid --host %q: use USER@SERVER or SERVER", f.host)
	case f.abort && f.cleanup:
		return usage("use only one of --abort and --cleanup")
	case f.abort && moveOnly != "":
		return usage("--%s cannot be used with --abort", moveOnly)
	case f.abort && !hostGiven && !serverGiven:
		return usage("migrate --abort needs --host USER@SERVER or --server NAME")
	case f.cleanup && installOnly != "":
		return usage("--%s cannot be used with --cleanup", installOnly)
	case f.cleanup && !hostGiven && !serverGiven:
		return usage("migrate --cleanup needs --host USER@SERVER or --server NAME")
	case f.project != "" && !scope.ValidProject(f.project):
		return usage("invalid --project %q", f.project)
	}
	if f.configGiven {
		if _, err := agentclient.ConfigLocation(f.config, true); err != nil {
			return usage("%v", err)
		}
	}
	if f.listen != "" {
		var err error
		if c.listenIP, c.listenPort, err = setup.ParseListen(f.listen); err != nil {
			return usage("%v", err)
		}
	}
	m, err := manifest.Load(f.dir, f.env)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		m = nil
	case err != nil:
		var problems manifest.Problems
		if errors.As(err, &problems) {
			printProblems(errout, problems, !f.asJSON)
			return migrateCommand{}, 1
		}
		printRefusal(errout, terminalSafe(err.Error()), !f.asJSON)
		return migrateCommand{}, 1
	}
	c.manifestProject, c.manifest = m != nil, m
	switch {
	case hostGiven:
		c.selector, c.host = "--host", f.host
	case serverGiven:
		c.selector = "--server"
	}
	if c.selector != "" {
		if err := c.destination(); err != nil {
			return usage("%s", err.Error())
		}
	}
	return c, 0
}

// migrateReport is the --json output of kedgr migrate.
type migrateReport struct {
	Project     string             `json:"project"`
	Environment string             `json:"environment"`
	DryRun      bool               `json:"dry_run"`
	Abort       bool               `json:"abort,omitempty"`
	Cleanup     bool               `json:"cleanup,omitempty"`
	Steps       []setup.StepResult `json:"steps"`
	OK          bool               `json:"ok"`
	StoppedAt   string             `json:"stopped_at,omitempty"`
	// Volumes is a dry run's volume section; absent when the run planned no move.
	Volumes  *migrateVolumeReport `json:"volumes,omitempty"`
	Messages []string             `json:"messages,omitempty"`
}

// migrateVolumeReport is the volume section of a dry run of a move: the volumes it would copy, those the selected server
// already holds, and those that stay on the old server with the reason the source gives (A9-1, review S8-F3).
type migrateVolumeReport struct {
	Copy   []string            `json:"copy"`
	Copied []string            `json:"copied"`
	Stay   []migrateVolumeStay `json:"stay"`
}

// migrateVolumeStay is a volume that stays on the old server.
type migrateVolumeStay struct {
	Name   string `json:"name"`
	Reason string `json:"reason,omitempty"`
}

// text is the section as the text output shows it.
func (r *migrateVolumeReport) text() []string {
	list := func(names []string) string {
		if len(names) == 0 {
			return "none"
		}
		return strings.Join(names, ", ")
	}
	out := []string{"volumes to copy: " + list(r.Copy), "volumes already copied: " + list(r.Copied)}
	for _, v := range r.Stay {
		line := "volume " + v.Name + " stays on the old server"
		if v.Reason != "" {
			line += ": " + v.Reason
		}
		out = append(out, line)
	}
	return out
}

// runMigrate runs "migrate": it moves an environment from the server its CLI entry names to the selected one, finishes a
// move that stopped, or with --abort gives one up before its fence (plan-39 slice 8). Exit 0 means the run did what it
// set out to do, 1 that a step failed or was refused, 2 that the command line is wrong.
func runMigrate(args []string, out, errout io.Writer) (code int) {
	ctx, stop := commandContext()
	defer finishInterrupt(ctx, stop, &code)
	return runMigrateWithContext(ctx, args, out, errout)
}

func runMigrateWithContext(ctx context.Context, args []string, out, errout io.Writer) int {
	var probe migrateFlags
	if code, ok := flagSetHelp(migrateFlagSet(&probe, errout), args, out, migrateUsage); ok {
		return code
	}
	cmd, code := parseMigrate(args, errout)
	if code != 0 {
		return code
	}
	f := cmd.f
	sel := agentclient.Selector{Project: f.project, Environment: f.env}
	if cmd.manifestProject {
		sel.ManifestDir = f.dir
	}
	if f.cleanup {
		// Cleanup resolves the configuration's location only when it needs the configuration (review S9-F3 r2).
		return runCleanup(ctx, cmd, sel, out, errout)
	}
	path, err := agentclient.ConfigPath(f.config, f.configGiven)
	if err != nil {
		var usageErr agentclient.UsageError
		if errors.As(err, &usageErr) {
			return refuseUsage(errout, terminalSafe(err.Error()), migrateUsage, !f.asJSON)
		}
		printRefusal(errout, terminalSafe(err.Error()), !f.asJSON)
		return 1
	}
	src, err := migrateSource(ctx, path, sel)
	if err != nil {
		printRefusal(errout, terminalSafe(err.Error()), !f.asJSON)
		return 1
	}
	id := scope.ID{Project: src.target.Project, Environment: src.target.Env}
	printBanner(errout, id, "from "+src.target.Base.Host, cmd.envFromVariable, !f.asJSON)

	report := migrateReport{Project: id.Project, Environment: id.Environment, DryRun: f.dry, Abort: f.abort, Steps: []setup.StepResult{}}
	progress := migrateProgressLine(errout, f)
	words := !f.verbose && stderrTerminal(out)
	// Every step's detail is redacted here, before it is stored or rendered: an agent can echo the token in any field
	// (review S8-F6).
	show := func(r setup.StepResult) {
		r.Detail = redactSecretText(r.Detail, src.target.Token)
		report.Steps = append(report.Steps, r)
		if !f.asJSON {
			progress.Finish(out, r, words)
		}
	}
	m := &migrateRun{
		id: id, source: handoffAgent{c: agentclient.NewHTTPClient(), t: src.target}, srcAddr: src.addr, selector: cmd.selector,
		abort: f.abort, dry: f.dry,
		progress:    progress,
		keyCopy:     func(keyID string) (string, bool, error) { return migrateKeyCopy(id, keyID) },
		destination: cmd.destination,
		server: func(c api.HandoffStatus, keyFile string) (migrateServer, error) {
			runner, err := newSetupRunner(cmd.host, false)
			if err != nil {
				return nil, err
			}
			opts := migrateSessionOptions(cmd, id, src, c, keyFile)
			opts.StepStarted = func(step string) {
				// The move's probe starts connect before it constructs this runner. Abort arrives on discard.
				if step == "connect" && progress.step == step {
					return
				}
				progress.Start(step)
			}
			s := &setup.Session{R: runner, Opts: opts, DryRun: f.dry}
			if f.verbose {
				s.Log = setupCommandLog(errout, f.asJSON)
				s.R = setup.Recording(runner, s.Log)
			}
			return &sessionServer{s: s, show: show}, nil
		},
		dial: func(addr string) handoffAgent {
			t := *src.target
			t.Base, t.Prefix = &url.URL{Scheme: "http", Host: addr}, id.APIPath()
			return handoffAgent{c: agentclient.NewHTTPClient(), t: &t}
		},
		download: downloadMovedState,
		copyVol:  copyVolume,
		config: func(_ context.Context, addr string, dry bool) (string, string, string, error) {
			return switchMigrateConfig(path, id, src, addr, dry)
		},
		newID: agentclient.NewRequestID,
		show:  show,
	}
	report.OK = m.run(ctx)
	progress.Close()
	if m.usage != nil {
		return refuseUsage(errout, terminalSafe(m.usage.text), migrateUsage, !f.asJSON)
	}
	report.StoppedAt = m.stoppedAt
	report.Volumes = m.volumeReport
	for _, line := range m.lines {
		report.Messages = append(report.Messages, terminalSafe(line))
	}
	return finishMigrateReport(out, errout, report, f.asJSON, cmd.selector, src.target.Token)
}

func migrateProgressLine(errout io.Writer, f migrateFlags) *progressLine {
	return newProgressLine(errout, !f.asJSON && !f.verbose && stderrTerminal(errout))
}

// finishMigrateReport redacts and writes the report, and returns the exit code.
func finishMigrateReport(out, errout io.Writer, report migrateReport, asJSON bool, selector, token string) int {
	// The one boundary before either renderer: every string of the public report, nested ones included, is redacted here
	// (review S8-F13). Step details were redacted already as each step was shown.
	redactStrings(reflect.ValueOf(&report), token)
	if err := writeMigrateReport(out, report, asJSON, selector); err != nil {
		fmt.Fprintln(errout, "could not write the report")
		return 1
	}
	if !report.OK {
		return 1
	}
	return 0
}

// writeMigrateReport renders the redacted report: as JSON, or as the summary line, the volume section and the messages.
func writeMigrateReport(out io.Writer, report migrateReport, asJSON bool, selector string) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Fprintln(out, migrateSummary(report, selector, styleFor(out, true)))
	if report.Volumes != nil {
		for _, line := range report.Volumes.text() {
			fmt.Fprintln(out, terminalSafe(line))
		}
	}
	for _, line := range report.Messages {
		fmt.Fprintln(out, line)
	}
	return nil
}

// redactStrings replaces each of values in every string v reaches through pointers, structs, slices and arrays. A string
// it cannot set, such as an unexported field's, is left as it is; TestMigrateReportRedactsEveryString finds one.
func redactStrings(v reflect.Value, values ...string) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			redactStrings(v.Elem(), values...)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			redactStrings(v.Field(i), values...)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			redactStrings(v.Index(i), values...)
		}
	case reflect.String:
		if v.CanSet() {
			v.SetString(redactSecretText(v.String(), values...))
		}
	}
}

// migrateSummary is the last line of the text output, before the run's messages.
func migrateSummary(r migrateReport, selector string, s cliStyle) string {
	action := "move"
	switch {
	case r.Abort:
		action = "abort"
	case r.Cleanup:
		action = "cleanup"
	}
	prefix := fmt.Sprintf("%s of %s: ", action, terminalSafe(r.Project+"/"+r.Environment))
	switch {
	case !r.OK:
		failed := r.StoppedAt
		if failed == "" {
			failed = "source"
		}
		return prefix + s.paint(toneError, "stopped at") + " " + terminalSafe(failed)
	case r.DryRun:
		return prefix + "dry run"
	}
	return prefix + s.paint(toneOK, "done")
}

// migrateSessionOptions are the selected server's setup options: the environment's network, protected flag and key copy,
// set before the probe so that check judges the source's network (R6-4), and the command's install flags.
func migrateSessionOptions(cmd migrateCommand, id scope.ID, src migrateSourceEntry, c api.HandoffStatus, keyFile string) setup.Options {
	binaries := setup.BinarySet{}
	if cmd.f.binary != "" {
		binaries = setup.LocalBinaries(cmd.f.binary)
	}
	opts := setup.Options{Env: id.Environment, Project: id.Project, CLIConfig: cmd.f.config, CLIConfigGiven: cmd.f.configGiven, Network: c.Network, Protected: c.Protected,
		KeyFile: keyFile, ListenIP: cmd.listenIP, ListenPort: cmd.listenPort, DefaultListenIP: cmd.defaultListenIP, SwarmIP: cmd.swarmIP, Server: cmd.agentServer, Binary: binaries,
		NoInstallDocker: cmd.f.noInstall, Build: setupBuild(), ReleaseURL: os.Getenv("KEDGR_RELEASE_URL"), Doctor: setupDoctor,
		Tokens: src.store}
	if cmd.f.abort {
		// Discard reads the installed agent, which may have used an explicit --listen during the move.
		opts.DefaultListenIP, opts.SwarmIP = nil, nil
	}
	return opts
}

// migrateSourceEntry is the configured agent as the CLI entry names it, with the token and where it came from.
type migrateSourceEntry struct {
	target *agentclient.Target
	entry  agentclient.Environment
	addr   string // the agent's ADDRESS:PORT when the entry names it by an IP literal, else ""
	source agentclient.TokenSource
	store  credstore.Store // the credential store when the entry can use it, else nil
}

// migrateSource reads the CLI entry of the environment the selector means and finds its token once.
func migrateSource(ctx context.Context, path string, sel agentclient.Selector) (migrateSourceEntry, error) {
	details, err := agentclient.InspectTarget(agentclient.ChoiceValue{Value: path}, sel, "")
	if err != nil {
		return migrateSourceEntry{}, err
	}
	project, env := details.Project.Value, details.Environment.Value
	c, err := setup.ReadCLIConfig(path)
	if err != nil {
		return migrateSourceEntry{}, err
	}
	entry := c.Projects[project].Environments[env]
	u, err := agentclient.ParseAgentURL(entry.URL)
	if err != nil {
		return migrateSourceEntry{}, err
	}
	var store credstore.Store
	if agentclient.StoreUsable(project, env, entry) {
		store = agentclient.Tokens(ctx)
	}
	token, source, err := agentclient.FindToken(os.Getenv, store, project, env, entry)
	if err != nil {
		return migrateSourceEntry{}, err
	}
	id := scope.ID{Project: project, Environment: env}
	t := &agentclient.Target{Project: project, Env: env, Base: u, Prefix: strings.TrimRight(u.Path, "/") + id.APIPath(), Token: token}
	return migrateSourceEntry{target: t, entry: entry, addr: entryAgentAddr(u), source: source, store: store}, nil
}

// entryAgentAddr is the ADDRESS:PORT of an agent URL that names an IP literal, port 80 by default, written as a move
// records it; "" for a host name or anything a move cannot record.
func entryAgentAddr(u *url.URL) string {
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return ""
	}
	port := uint64(80)
	if p := u.Port(); p != "" {
		if port, err = strconv.ParseUint(p, 10, 16); err != nil {
			return ""
		}
	}
	addr := netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
	if !api.ValidAgentAddr(addr) {
		return ""
	}
	return addr
}

// migrateKeyCopy is the path of this machine's copy of the environment's key keyID, and whether it is there.
func migrateKeyCopy(id scope.ID, keyID string) (string, bool, error) {
	home, err := KeyHome()
	if err != nil {
		return "", false, err
	}
	ok, err := keycopy.Present(home, id, keyID)
	if err != nil || !ok {
		return "", false, err
	}
	return filepath.Join(home, ".kedgr", "keys", keycopy.FileName(id, keyID)), true, nil
}

// switchMigrateConfig is step 15: the CLI entry names the new server, a stored token moves with it, and a credential
// stored for the old address is removed (C39-5).
func switchMigrateConfig(path string, id scope.ID, src migrateSourceEntry, addr string, dry bool) (string, string, string, error) {
	if src.addr == addr {
		return setup.StatusOK, "the CLI configuration names the new server", "", nil
	}
	if dry {
		return setup.StatusWouldChange, "would point the CLI configuration at the new server", "", nil
	}
	next := src.entry
	next.URL = "http://" + addr
	oldKey, newKey := agentclient.StoreKey(id.Project, id.Environment, src.entry), agentclient.StoreKey(id.Project, id.Environment, next)
	stored := src.source == agentclient.TokenFromStore && src.store != nil
	if stored {
		if err := src.store.Set(newKey, src.target.Token); err != nil {
			return "", "", "", errors.New("the token could not be saved for the new server's address in the " + src.store.Name())
		}
	}
	c, err := setup.ReadCLIConfig(path)
	if err != nil {
		return "", "", "", err
	}
	if _, err := c.Put(id.Project, id.Environment, next); err != nil {
		return "", "", "", err
	}
	if err := agentclient.WriteConfig(path, c); err != nil {
		return "", "", "", fmt.Errorf("writing the CLI configuration: %w", err)
	}
	// The old address's credential is stale once the configuration names the new server, wherever this run's token came
	// from: a token from the variable can hide one stored earlier (review S8-F7). A store turned off holds none to remove
	// (review S8-F11).
	warning := ""
	if src.store != nil && !credstore.Disabled(src.store) && oldKey != newKey {
		if _, err := src.store.Delete(oldKey); err != nil {
			warning = migrateTokenLeft
		}
	}
	return setup.StatusChanged, "the CLI configuration points at the new server", warning, nil
}

// sessionServer is the selected server's setup session, kept from the probe to the install (R6-4).
type sessionServer struct {
	s    *setup.Session
	show func(setup.StepResult)
}

func (v *sessionServer) probe(ctx context.Context) (string, setup.TargetCopy, bool) {
	if !setup.Run(ctx, v.s, setup.ProbeSteps(), v.show) {
		return "", setup.TargetCopy{}, false
	}
	if v.s.Opts.StepStarted != nil {
		v.s.Opts.StepStarted("destination")
	}
	held, err := setup.ProbeTarget(ctx, v.s)
	if err != nil {
		v.show(setup.StepResult{Step: "destination", Status: setup.StatusFailed, Detail: terminalSafe(err.Error())})
		return "", setup.TargetCopy{}, false
	}
	return strings.TrimPrefix(v.s.AgentURL(), "http://"), held, true
}

func (v *sessionServer) serverName(ctx context.Context) (string, error) {
	return setup.ProbeServerName(ctx, v.s)
}

func (v *sessionServer) nodeLabels(ctx context.Context) (map[string]string, error) {
	return setup.ProbeNodeLabels(ctx, v.s)
}

func (v *sessionServer) heldVolumes(ctx context.Context, names []string) (map[string]string, error) {
	return setup.ProbeVolumes(ctx, v.s, names)
}

func (v *sessionServer) provision(ctx context.Context) bool {
	return setup.Run(ctx, v.s, setup.ProvisionSteps(), v.show)
}

// install puts the moved state on the server with the key copy, then checks the agent with the operator's token, which the
// moved state holds (C39-13).
func (v *sessionServer) install(ctx context.Context, moved movedState, token string) bool {
	v.s.Opts.State, v.s.Opts.StateAttempt, v.s.Opts.StateSHA256, v.s.Opts.StateKeyID = moved.body, moved.attempt, moved.sha, moved.keyID
	if !setup.Run(ctx, v.s, slices.Concat([]setup.Step{setup.LoadKeyStep()}, setup.InstallSteps()), v.show) {
		return false
	}
	v.s.Token, v.s.TokenLive = token, true
	return setup.Run(ctx, v.s, []setup.Step{setup.VerifyStep()}, v.show)
}

// errImportBroke is a volume import that ended without the agent's answer.
var errImportBroke = errors.New("the volume import ended without an answer")

// errArchiveBroke is a source volume archive stream that failed before EOF.
var errArchiveBroke = errors.New("the old server's archive of the volume broke off")

// copyVolume is step 9 for one volume: the source's archive, streamed into the target's import, which keeps the volume only
// when the size and SHA-256 the CLI sends at the end match what it received. Both connections close when ctx ends (C39-11).
func copyVolume(ctx context.Context, src, dst handoffAgent, volume, attempt string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	archive, err := agentclient.OpenHandoffArchive(ctx, src.t, volume)
	if err != nil {
		return errors.New(safeSecretText(err.Error(), src.t.Token))
	}
	defer archive.Close()
	conn, in, err := agentclient.OpenHandoffImport(ctx, dst.t, volume, attempt)
	if err != nil {
		return errors.New(safeSecretText(err.Error(), dst.t.Token))
	}
	defer conn.Close()
	return streamVolume(ctx, cancel, conn, in, archive, dst.t.Token)
}

// streamVolume sends archive into the upgraded import connection conn while reading the target's last frame from in. A
// write error to conn leaves conn open for up to agentclient.StreamIdle so importResult can still read any Failure frame
// the target already sent without hanging on a silent peer. A real source-archive read error closes conn so the target
// does not wait for its idle deadline, and is reported instead of errImportBroke unless the target already answered.
func streamVolume(ctx context.Context, cancel context.CancelFunc, conn net.Conn, in *bufio.Reader, archive io.ReadCloser, dstToken string) error {
	stop := context.AfterFunc(ctx, func() { conn.Close(); archive.Close() }) //nolint:errcheck // Closing ends both streams; the result is the import's answer.
	defer stop()
	sent := make(chan error, 1)
	go func() {
		err := sendArchive(ctx, conn, archive)
		switch {
		case err == nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			// Done, or cancelled by streamVolume/caller (AfterFunc already closes conn).
		case errors.Is(err, errImportBroke):
			// Leave conn open so importResult can still read a Failure frame already sent,
			// but bound the wait in case the target never answers or closes.
			_ = conn.SetReadDeadline(time.Now().Add(agentclient.StreamIdle)) //nolint:errcheck // A closed connection already unblocks importResult.
		default:
			// The source broke off (or marshaling failed) while the target still waits for frames; close conn to wake it.
			conn.Close() //nolint:errcheck // Closing wakes importResult; err decides the returned error below.
		}
		sent <- err
	}()
	result := importResult(in, dstToken)
	cancel() // the answer is in; the sender stops if it still runs
	sendErr := <-sent
	switch {
	case errors.Is(result, errImportBroke) && errors.Is(sendErr, errArchiveBroke):
		return sendErr
	case result != nil:
		return result
	case sendErr != nil:
		return sendErr
	default:
		return nil
	}
}

// sendArchive sends archive as Stdin frames, then its size and SHA-256 in the CloseStdin frame. A read interrupted by ctx
// cancellation returns ctx.Err() rather than errArchiveBroke so streamVolume does not mistake its own cancel() for a
// source failure.
func sendArchive(ctx context.Context, w io.Writer, archive io.Reader) error {
	sum := sha256.New()
	var size int64
	buf := make([]byte, session.MaxPayload)
	for {
		n, err := archive.Read(buf)
		if n > 0 {
			sum.Write(buf[:n]) //nolint:errcheck // hash.Hash never returns an error.
			size += int64(n)
			if werr := session.WriteFrame(w, session.Stdin, buf[:n]); werr != nil {
				return errImportBroke
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errArchiveBroke
		}
	}
	end, err := json.Marshal(api.HandoffImportEnd{Size: size, SHA256: hex.EncodeToString(sum.Sum(nil))})
	if err != nil {
		return err
	}
	if session.WriteFrame(w, session.CloseStdin, end) != nil {
		return errImportBroke
	}
	return nil
}

// importResult reads the import's frames until its last one: Exit 0 keeps the volume, a Failure is the agent's public
// message.
func importResult(in *bufio.Reader, token string) error {
	for {
		kind, payload, err := session.ReadFrame(in)
		if err != nil {
			return errImportBroke
		}
		switch kind {
		case session.Exit:
			// Only an explicit numeric 0 is success; a missing or null code is not (AGENTS.md, review S8-F9).
			if code, ok := session.DecodeExitStatus(payload); !ok || code != 0 {
				return errors.New("the new server did not keep the volume")
			}
			return nil
		case session.Failure:
			return &handoffRefusal{status: 409, text: safeSecretText(string(payload), token)}
		}
	}
}
