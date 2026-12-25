package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/keycopy"
	"kedgr/internal/logctx"
	"kedgr/internal/logs"
	"kedgr/internal/manifest"
	"kedgr/internal/mcp"
	"kedgr/internal/metrics"
	"kedgr/internal/monitor"
	"kedgr/internal/probehelper"
	"kedgr/internal/scope"
	"kedgr/internal/strictjson"
	"kedgr/internal/telemetry"
	"kedgr/internal/tui"
	"kedgr/internal/version"
	"kedgr/internal/volarchive"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func Run(args []string, out, errout io.Writer) int {
	// Only the typed line: an alias expands, and help reaches its command, through runIn.
	warnHiddenAlias(errout, args)
	return runIn(args, out, errout, ".", nil)
}

func topLevelUsage() string {
	return fmt.Sprintf("usage: kedgr <%s>", strings.Join(publicCommands, "|"))
}

// runIn is Run for a command line that may have come from an alias. Expanded commands inherit the alias's manifest directory.
// intent is non-nil only for an expanded alias: the dispatcher checks the real parsers against it before resolving a target.
func runIn(args []string, out, errout io.Writer, dir string, intent *aliasIntent) (code int) {
	if len(args) == 0 {
		return refuseUsage(errout, "", topLevelUsage(), false)
	}
	cmd := args[0]
	args = args[1:]
	switch cmd {
	case "help", "-h", "--help":
		if cmd == "help" && len(args) != 0 {
			if len(args) == 1 && isHelpFlag(args[0]) {
				fmt.Fprintln(out, commandHelpUsage)
				printHelpFlags(out, "help", nil, nil)
				return 0
			}
			return runNamedHelp(args, out, errout, dir)
		}
		if len(args) != 0 {
			fmt.Fprintln(errout, "usage: kedgr help")
			return 2
		}
		fmt.Fprintln(out, "usage: kedgr <command> [arguments]")
		for _, name := range publicCommands {
			fmt.Fprintf(out, "  %-13s  %s\n", name, commandSummaries[name])
		}
		fmt.Fprintln(out, "Use kedgr help <command> for command help and kedgr docs for manifest keys.")
		return 0
	}
	if strings.HasPrefix(cmd, "-") {
		name := strings.TrimSuffix(shownFlagName(cmd), "=...") // The example may not suggest the = form.
		example := "kedgr COMMAND " + name
		if name == "--context" {
			example = "kedgr ps --context PROJECT/ENVIRONMENT"
		}
		return refuseUsage(errout, name+" goes after the command: "+example, topLevelUsage(), false)
	}
	if !slices.Contains(builtinCommands, cmd) {
		// An alias is expanded before any flag is checked. expandAlias returns no error only for an alias, so the expanded
		// line starts with a built-in command and is not expanded again.
		expanded, aliasDir, aliasSel, isAlias, err := expandAlias(cmd, args)
		if err != nil {
			if isAlias {
				fmt.Fprintln(errout, err)
				return 1
			}
			return refuseUsage(errout, err.Error(), topLevelUsage(), false)
		}
		return runIn(expanded, out, errout, aliasDir, aliasSel)
	}
	if cmd == "update" {
		return runUpdate(args, out, errout)
	}
	if cmd == "version" {
		// Local: it prints this build's version and needs no agent or config.
		return runVersion(args, out, errout)
	}
	if cmd == "docs" {
		// Local: it prints the manifest reference built into this binary and needs no agent, manifest or config.
		return runDocs(args, out, errout)
	}
	if cmd == "completion" {
		return runCompletion(args, out, errout)
	}
	if cmd == "__complete" {
		// Not in the usage: the completion scripts run it.
		return runComplete(args, out)
	}
	if cmd == "skill" {
		return runSkill(args, out, errout)
	}
	if cmd == "config" && len(args) > 0 && args[0] == configSchemaSubcommand {
		// Local too, and the same for every environment, so it takes no -e.
		return runConfigSchema(args[1:], out, errout)
	}
	if cmd == "key" && intent == nil && len(args) > 0 {
		// Local too. An alias for `key` with `id` or `save` typed after it goes on to the agent commands, which refuse it.
		if run := localKeyCommand(args[0]); run != nil {
			return run(args[1:], out, errout)
		}
	}
	if cmd == "probe-helper" {
		// Not in the usage: only the overlay helper container runs it.
		return runProbeHelper(errout)
	}
	switch cmd {
	case "volume-archive":
		// Not in the usage either: only the backup container runs it, with the volume mounted at /source.
		return runVolumeArchive(volarchive.SourceDir, out, errout)
	case "volume-extract":
		// Only the restore container runs it, with the new volume at /target and the archive on stdin.
		return runVolumeExtract(os.Stdin, volarchive.TargetDir, errout)
	}
	if cmd == "mcp" || cmd == "ui" {
		flags := tui.ValueFlags()
		if cmd == "mcp" {
			flags = mcp.ValueFlags()
		}
		if code, ok := manualHelp(args, out, errout, cmd, " [flags]", nil, flags); ok {
			return code
		}
		ctx, stop := commandContextFor(os.Interrupt, syscall.SIGTERM)
		defer finishInterrupt(ctx, stop, &code)
		if cmd == "mcp" {
			return mcp.Run(ctx, args, os.Stdin, out, errout)
		}
		return tui.Run(ctx, args, os.Stdin, out, errout)
	}
	if cmd == "setup" {
		// Local to the operator: it reaches a server over ssh, or runs on it, and needs no agent or config.
		return runSetup(args, out, errout)
	}
	if cmd == "context" {
		// Context commands inspect or edit local configuration; list --check also contacts each agent.
		return runContext(args, out, errout)
	}
	if cmd == "cloudflare" {
		return runCloudflare(args, out, errout)
	}
	if cmd == "migrate" {
		// Local to the operator: it reaches the configured agent and, over ssh, the new server.
		return runMigrate(args, out, errout)
	}
	if cmd == "state-restore" {
		// Local: it reads a snapshot from object storage and needs no agent, so it runs when the server is gone.
		return runStateRestore(args, out, errout)
	}
	if isDeploymentCommand(cmd) {
		return runDeployment(cmd, args, out, errout, dir, intent)
	}
	if cmd == "node" {
		// Local: it serves this server's Docker to the control agent from node.json.
		return runNode(args, out, errout)
	}
	if cmd == "agent" && len(args) > 0 && swarmJoinUsage[args[0]] != "" {
		return runSwarmJoinCommand(args[0], args[1:], os.Stdin, out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "key-wrap" {
		return runKeyWrap(args[1:], os.Stdin, out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "setup-probe" {
		return runSetupProbe(args[1:], os.Stdin, out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "setup-cluster-secret" {
		return runSetupClusterSecretWriter(args[1:], os.Stdin, errout)
	}
	if cmd == "agent" && len(args) > 0 && slices.Contains(serverCommands, args[0]) {
		return runServerCommand(args[0], args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "server-op" {
		return runServerOp(args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "has-applied-apps" {
		return runHasAppliedApps(args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "applied-placements" {
		return runAppliedPlacements(args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "node-resolve" {
		return runNodeResolve(args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == "overlay-check" {
		return runOverlayCheck(args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && slices.Contains([]string{handoffStateCommand, handoffAdoptCommand, handoffSwapCommand, handoffPublishCommand, handoffKeyIDCommand}, args[0]) {
		return runHandoffHelper(args[0], args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == handoffVolumesCommand {
		return runHandoffVolumes(args[1:], out, errout)
	}
	if cmd == "agent" && len(args) > 0 && args[0] == agentTokenSubcommand {
		return runAgentToken(args[1:], out, errout)
	}
	if cmd == "server" {
		sub, hasDashDash := serverSubcommand(args)
		if hasDashDash || (sub != "" && sub != "list" && !isServerMutationAction(sub)) {
			printRefusal(errout, serverUsage, !slices.Contains(args, "--json"))
			return 2
		}
		if isServerMutationAction(sub) {
			return runServerMutation(args, out, errout, intent)
		}
	}
	var config, env, project string
	var contexts []string
	var parsedFlags []string
	var jsonOutput, watch, projectGiven, configGiven, envGiven, serverGiven bool
	var since, tail, grep, role, replica, server string
	var follow, cluster, all bool
	var positional []string
	var help bool
	var swallowed string
	for i := 0; i < len(args); i++ {
		name := args[i]
		if isHelpFlag(name) && slices.Contains(publicCommands, cmd) {
			help = true
			continue
		}
		if name == "--" {
			// None of these commands run a command after --, so -- and anything after it is a usage mistake, help included.
			printRefusal(errout, readUsage(cmd), !jsonOutput)
			return 2
		}
		option, known := readFlags[name]
		// Other read commands tolerate shared flags they ignore; server and checks accept only their own.
		if !known || (!option.appliesTo(cmd) && (!option.shared || cmd == "server" || cmd == "checks")) {
			if strings.HasPrefix(name, "-") {
				return refuseUsage(errout, fmt.Sprintf("unknown flag %s", shownFlagName(name)), readUsage(cmd), false)
			}
			positional = append(positional, name)
			continue
		}
		parsedFlags = append(parsedFlags, name)
		var value string
		if option.takesValue {
			if i+1 == len(args) {
				msg := "missing flag value"
				if name == "--since" {
					msg = "missing since duration"
				}
				return refuseUsage(errout, msg, readUsage(cmd), false)
			}
			i++
			value = args[i]
			if swallowed == "" {
				swallowed = agentclient.FlagValueRefusal(name, value)
			}
			if value == "--" || (cmd == "checks" && strings.HasPrefix(value, "-")) {
				// -- ends the arguments wherever it stands, so it is never a flag's value.
				return refuseUsage(errout, cmp.Or(swallowed, readUsage(cmd)), readUsage(cmd), !jsonOutput)
			}
		}
		switch name {
		case "--context":
			contexts = append(contexts, value)
		case "--config":
			config, configGiven = value, true
		case "--project":
			project, projectGiven = value, true
		case "-e":
			env, envGiven = value, true
		case "--tail":
			tail = value
		case "--grep":
			grep = value
		case "--role":
			role = value
		case "--replica":
			replica = value
		case "--since":
			since = value
		case "--follow", "-f":
			follow = true
		case "--watch":
			watch = true
		case "--json":
			jsonOutput = true
		case "--all":
			all = true
		case "--cluster":
			cluster = true
		case "--server":
			server, serverGiven = value, true
		}
	}
	if len(contexts) != 0 {
		for _, name := range parsedFlags {
			if name != "--context" && !readFlags[name].appliesTo(cmd) {
				return refuseUsage(errout, fmt.Sprintf("unknown flag %s", name), readUsage(cmd), !jsonOutput)
			}
		}
	}
	if help {
		printReadHelp(out, cmd)
		return 0
	}
	if swallowed != "" {
		return refuseUsage(errout, swallowed, readUsage(cmd), !jsonOutput)
	}
	accept := cmd == "checks" && slices.Equal(positional, []string{"accept", "public_ports"})
	if cmd == "checks" && ((len(positional) != 0 && !accept) || (accept && cluster)) {
		printRefusal(errout, readUsage(cmd), !jsonOutput)
		return 2
	}
	if serverGiven && server == "" {
		return refuseUsage(errout, "--server requires a server name", readUsage(cmd), !jsonOutput)
	}
	if cmd == "server" && (len(positional) != 1 || positional[0] != "list") {
		printRefusal(errout, serverUsage, !jsonOutput)
		return 2
	}
	invalidReadPositionals := (cmd == "ps" && len(positional) != 0) || ((cmd == "logs" || cmd == "describe") && (len(positional) != 1 || positional[0] == ""))
	refuseReadPositionals := func() int {
		if cmd == "describe" {
			return refuseUsage(errout, "describe requires an app", readUsage(cmd), !jsonOutput)
		}
		printRefusal(errout, readUsage(cmd), !jsonOutput)
		return 2
	}
	if len(contexts) != 0 && invalidReadPositionals {
		return refuseReadPositionals()
	}
	if cmd == "agent" {
		if runtime.GOOS != "linux" {
			fmt.Fprintln(errout, "agent requires Linux")
			return 1
		}
		if config == "" {
			return refuseUsage(errout, "agent requires --config", readUsage(cmd), false)
		}
		f, err := agent.LoadFile(config)
		if err == nil {
			err = f.ValidateResolved(agent.ResolveLocal)
		}
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		logger := f.NewLogger(errout)
		serverName, err := f.ServerName()
		if err != nil {
			logger.Info("cannot read server hostname")
			return 1
		}
		// The registered servers are read before the agent listens: an agent that cannot read them does not serve without
		// them.
		eng, err := agentEngine(context.Background(), f, serverName, agent.ReadServers)
		if err != nil {
			logger.Error("cannot read registered servers")
			return 1
		}
		ln, err := net.Listen("tcp", f.Listen)
		if err != nil {
			logger.Error(listenFailure(f.Listen, err))
			return 1
		}
		defer ln.Close() //nolint:errcheck // The startup or Serve result determines the exit code.
		log := func(msg string) { logger.Info(msg) }
		telemetry.InstallSDKLogging(log)
		ctx, cancel := commandContext()
		defer finishInterrupt(ctx, cancel, &code)
		ctx = logctx.With(ctx, logger)
		// The one reader of Docker's event feed. It wakes the monitor and the rollouts early; their own reads still decide.
		events := engine.NewEventHub(eng)
		eventsDone := make(chan struct{})
		go func() {
			defer close(eventsDone)
			events.Run(ctx)
		}()
		defer func() { cancel(); <-eventsDone }()
		hosts := eng.Hosts()
		agentDocker, err := hosts.Host(ctx, hosts.AgentServer())
		if err != nil {
			log(err.Error())
			return 1
		}
		collector := metrics.New(metrics.NewHostReader(), agentDocker)
		// Each registered server has a collector of its own, which reads it through its node.
		collectors := map[string]*metrics.Collector{}
		for nodeID, m := range hosts.RemoteMetrics() {
			collectors[nodeID] = metrics.New(m.Host, m.Docker)
		}
		// Connections wait in the listener backlog until the startup result for every hosted environment is settled.
		host, err := agent.Open(agent.Shared{Engine: eng, Collector: collector, Collectors: collectors, Log: logger}, f)
		if err != nil {
			log(err.Error())
			return 1
		}
		defer func() { cancel(); host.Close() }()
		// The agent's node carries its server name before any deploy, the label an OnServer placement matches.
		agent.LabelOwnNode(ctx, eng.Cluster(), serverName)
		go collector.Run(ctx)
		for _, c := range collectors {
			go c.Run(ctx)
		}
		if err = host.Start(ctx); err != nil {
			log(err.Error())
			return 1
		}
		if path := os.Getenv("KEDGR_STARTUP_RESULT"); path != "" {
			if err := publishStartupResult(host, path, os.Getenv("INVOCATION_ID")); err != nil {
				log("publishing startup result: " + err.Error())
				return 1
			}
		}
		server := http.Server{
			Addr:              f.Listen,
			Handler:           host,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       90 * time.Second,
		}
		shutdown := make(chan struct{})
		go func() {
			defer close(shutdown)
			<-ctx.Done()
			shutdownCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer done()
			// http.Server.Shutdown does not track a connection a handler took over, so close sessions and force-remove their run
			// containers before the agent exits.
			host.CloseSessions(shutdownCtx)
			_ = server.Shutdown(shutdownCtx) //nolint:errcheck // Serve determines the agent's exit; the shutdown deadline bounds handler cleanup.
		}()
		log(fmt.Sprintf("kedgr agent %s listening on %s", version.String(), f.Listen))
		if err = server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log(err.Error())
			return 1
		}
		<-shutdown
		return 0
	}
	var selected commandSelection
	if len(contexts) != 0 {
		key := cmd
		if cmd == "server" {
			key = "server list"
		}
		var err error
		selected, err = resolveSelection(key, selectionInput{contexts: contexts, project: project, env: env, config: config,
			projectGiven: projectGiven, envGiven: envGiven, configGiven: configGiven, aliasDir: dir, intent: intent})
		if err != nil {
			var usage agentclient.UsageError
			if errors.As(err, &usage) {
				return refuseUsage(errout, terminalSafe(err.Error()), readUsage(cmd), !jsonOutput)
			}
			fmt.Fprintln(errout, terminalSafe(err.Error()))
			return 1
		}
	} else {
		if intent == nil {
			dir = manifest.DefaultDir()
		}
		env, envFromVariable := agentclient.EnvironmentName(env, envGiven)
		if env == "" {
			return refuseUsage(errout, "remote commands require -e", readUsage(cmd), !jsonOutput)
		}
		if !scope.ValidEnvironment(env) {
			if envFromVariable {
				return refuseUsage(errout, "KEDGR_ENV is not a valid environment", readUsage(cmd), !jsonOutput)
			}
			return refuseUsage(errout, "valid -e environment required", readUsage(cmd), !jsonOutput)
		}
		if projectGiven && !scope.ValidProject(project) {
			return refuseUsage(errout, "valid --project required", readUsage(cmd), !jsonOutput)
		}
		if invalidReadPositionals {
			return refuseReadPositionals()
		}
		if code := checkAliasIntent(errout, intent, env, project, config, dir, projectGiven, configGiven, false); code != 0 {
			return code
		}
		path, err := agentclient.ConfigPath(config, configGiven)
		if err != nil {
			var usage agentclient.UsageError
			if errors.As(err, &usage) {
				return refuseUsage(errout, err.Error(), readUsage(cmd), !jsonOutput)
			}
			fmt.Fprintln(errout, err)
			return 1
		}
		selected = commandSelection{location: agentclient.ChoiceValue{Value: path}, selector: agentclient.Selector{Project: project, Environment: env, ManifestDir: dir}}
	}
	ctx, stop := commandContext()
	defer finishInterrupt(ctx, stop, &code)
	target, err := selected.target(ctx)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	if accept {
		return runChecksAccept(ctx, target, jsonOutput, out, errout)
	}
	u, token := *target.Base, target.Token
	var endpoint string
	switch cmd {
	case "ps":
		endpoint = "apps"
	case "describe":
		endpoint = "apps/" + url.PathEscape(positional[0])
	case "stats":
		endpoint = "stats"
	case "logs":
		endpoint = "apps/" + url.PathEscape(positional[0]) + "/logs"
	case "df", "doctor":
		endpoint = cmd
	case "checks":
		endpoint = "checks"
		if cluster {
			endpoint = "cluster/checks"
		}
	case "jobs":
		endpoint = cmd
	case "server":
		endpoint = "servers"
	case "agent-info":
		endpoint = "agent"
	default:
		return refuseUsage(errout, "unknown command", topLevelUsage(), !jsonOutput)
	}
	u.Path = target.Prefix + endpoint
	if cmd == "stats" {
		q := u.Query()
		if watch {
			q.Set("watch", "1")
		}
		if since != "" {
			q.Set("since", since)
		}
		if serverGiven {
			q.Set("server", server)
		}
		u.RawQuery = q.Encode()
	}
	if cmd == "df" && serverGiven {
		q := u.Query()
		q.Set("server", server)
		u.RawQuery = q.Encode()
	}
	if cmd == "logs" {
		q := u.Query()
		if follow {
			q.Set("follow", "1")
		}
		if tail != "" {
			q.Set("tail", tail)
		}
		if since != "" {
			q.Set("since", since)
		}
		if grep != "" {
			q.Set("grep", grep)
		}
		if role != "" {
			q.Set("role", role)
		}
		if replica != "" {
			q.Set("replica", replica)
		}
		u.RawQuery = q.Encode()
	}
	return runReadRequest(ctx, newReadClient(cmd, watch || follow), &u, token, cmd, scope.ID{Project: target.Project, Environment: target.Env}, watch || follow, jsonOutput, cluster, all, out, errout)
}

// agentEngine builds the agent's engine with the servers read finds registered. Each remote host keeps its own copy of its
// node token, so the tokens read are cleared before agentEngine returns, whatever it returns.
func agentEngine(ctx context.Context, f agent.File, server string, read func(context.Context, agent.ClusterConfig) ([]engine.Remote, error)) (*engine.Engine, error) {
	remotes, err := read(ctx, f.Cluster)
	defer func() {
		for _, r := range remotes {
			clear(r.Token)
		}
	}()
	if err != nil {
		return nil, err
	}
	return engine.New(f.DockerSocket, server, remotes), nil
}

func listenFailure(addr string, err error) string {
	msg := "cannot listen on " + addr
	switch {
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return msg + `: this server does not have that address; if its address changed, give it back (see "The server's address changed" in the user guide)`
	case errors.Is(err, syscall.EADDRINUSE):
		return msg + ": another process is using it"
	default:
		return msg
	}
}

// newReadClient is the HTTP client for a read command. Doctor uses the agent's check budget; streaming reads keep headers
// bounded with no total limit; other reads keep a 10-second total and a 20-second wait for headers.
func newReadClient(cmd string, stream bool) *http.Client {
	client := agentclient.NewHTTPClient()
	if cmd == "doctor" {
		return agentclient.WithTimeout(client, agent.DoctorRequestTimeout)
	}
	client.Timeout = 10 * time.Second
	if stream {
		client.Timeout = 0
	}
	return client
}

func runReadRequest(ctx context.Context, client *http.Client, u *url.URL, token, cmd string, id scope.ID, stream, jsonOutput, cluster, all bool, out, errout io.Writer) int {
	progress := startWait(errout, !jsonOutput && !stream, "reading "+cmd)
	resp, err := agentclient.Send(ctx, client, "GET", u.String(), token, nil)
	if err != nil {
		progress.Close()
		if isInterrupt(ctx) {
			return 130
		}
		printAgentRequestError(out, errout, agentclient.Target{Base: u, Token: token}, err, jsonOutput)
		return 1
	}
	defer resp.Body.Close()
	var status *containerStatus
	if cmd == "stats" && !jsonOutput {
		status = newContainerStatus(u, token, errout)
	}
	if stream && resp.StatusCode == 200 {
		progress.Close()
		return readStreamWith(ctx, resp.Body, out, errout, jsonOutput, status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	progress.Close()
	if isInterrupt(ctx) {
		return 130
	}
	if err != nil {
		fmt.Fprintln(errout, "agent response could not be read")
		return 1
	}
	if resp.StatusCode != 200 {
		printAgentRefusal(errout, safeSecretText(agentclient.Message(resp.StatusCode, body), token), !jsonOutput, agentclient.IsOlderAgent(resp))
		return 1
	}
	if cmd == "ps" {
		return printPS(out, errout, body, jsonOutput, all)
	}
	if cmd == "checks" {
		return printChecks(out, errout, body, jsonOutput, cluster)
	}
	if cmd == "jobs" {
		return printJobs(out, errout, body, jsonOutput)
	}
	if cmd == "server" {
		return printServers(out, errout, body, jsonOutput)
	}
	if cmd == "logs" && !jsonOutput {
		return printLogLines(out, errout, body)
	}
	var report api.DoctorReport
	if cmd == "doctor" {
		var members map[string]json.RawMessage
		if strictjson.Unmarshal(body, &members) != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
		if raw, ok := members[api.JSONField[api.DoctorReport]("Checks")]; ok {
			if json.Unmarshal(raw, &report.Checks) != nil {
				fmt.Fprintln(errout, "invalid agent response")
				return 1
			}
		}
		if raw, ok := members[api.JSONField[api.DoctorReport]("KeyID")]; ok {
			var keyID *string
			if json.Unmarshal(raw, &keyID) != nil || keyID == nil || !validDoctorKeyID(*keyID) {
				fmt.Fprintln(errout, "invalid agent response")
				return 1
			}
			report.KeyID = *keyID
		}
	}
	if jsonOutput {
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "", "  ") != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
		fmt.Fprintln(out, pretty.String())
	} else {
		var v any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if dec.Decode(&v) != nil || dec.Decode(&struct{}{}) != io.EOF {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
		if cmd == "doctor" {
			agentVersion, known := doctorAgentVersion(report.Checks)
			if !known {
				agentVersion = "unknown"
			}
			fmt.Fprintf(out, "cli: %s\nagent: %s\n", version.String(), agentVersion)
		}
		shape := shapeGeneric
		switch cmd {
		case "doctor":
			shape = shapeDoctor
		case "describe":
			shape = shapeApp
			describeReplicas(v, replicaNow())
		case "df":
			shape = shapeDF
		case "stats":
			shape = shapeStats
			if u.Query().Get("since") != "" {
				shape = shapeStatsSamples
			} else {
				status.decorate(ctx, v)
				if isInterrupt(ctx) {
					return 130
				}
			}
		}
		printStyledText(out, v, "", styleFor(out, true), shape)
	}

	if cmd == "doctor" {
		agentVersion, _ := doctorAgentVersion(report.Checks)
		if note := versionNote(agentVersion); note != "" {
			// stdout stays one JSON document under --json, so the note goes to stderr then.
			noteOut := out
			if jsonOutput {
				noteOut = errout
			}
			fmt.Fprintln(noteOut, styleFor(noteOut, !jsonOutput).paint(toneInfo, "note:")+strings.TrimPrefix(note, "note:"))
		}
		if report.KeyID != "" {
			if home, err := KeyHome(); err == nil && filepath.IsAbs(home) {
				if present, err := keycopy.Present(home, id, report.KeyID); err == nil && !present {
					warningOut := out
					if jsonOutput {
						warningOut = errout
					}
					fmt.Fprintf(warningOut, "warning: this machine has no saved copy of the current state key %s. Run remote kedgr setup for %s/%s from this machine without --key-file to save a copy.\n", report.KeyID, id.Project, id.Environment)
				}
			}
		}
		for _, ch := range report.Checks {
			if ch.Critical && !ch.OK {
				return 1
			}
		}
	}
	return 0
}

func validDoctorKeyID(id string) bool {
	if id == "" {
		return true
	}
	if len(id) != 16 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// runProbeHelper serves the overlay helper's probes until it is stopped. Its token comes from the environment, and the
// process never prints it.
func runProbeHelper(errout io.Writer) (code int) {
	ctx, stop := commandContext()
	defer finishInterrupt(ctx, stop, &code)
	if err := probehelper.Serve(ctx, net.JoinHostPort("0.0.0.0", strconv.Itoa(monitor.HelperPort)), os.Getenv(monitor.HelperTokenEnv)); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	return 0
}

type textShape uint8

const (
	shapeGeneric textShape = iota
	shapeOperation
	shapeDoctor
	shapeChecks
	shapeCheck
	shapeApp
	shapeRoles
	shapeRole
	shapeReplicas
	shapeReplica
	shapeDF
	shapeWait
	shapeAudit
	shapeAuditRow
	shapeHistory
	shapeHistoryRow
	shapeLock
	shapeSecrets
	shapeSecretRow
	shapeIngress
	shapeTunnel
	shapeStats
	shapeStatsSamples
	shapeContainers
	shapeContainer
)

func printText(w io.Writer, v any, indent string) {
	printStyledText(w, v, indent, styleFor(w, true), shapeGeneric)
}

func printStyledText(w io.Writer, v any, indent string, s cliStyle, shape textShape) {
	switch x := v.(type) {
	case map[string]any:
		switch shape {
		case shapeAudit, shapeStatsSamples, shapeHistory, shapeSecrets, shapeChecks, shapeRoles, shapeReplicas, shapeContainers:
			shape = shapeGeneric
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := x[k]
			fmt.Fprintf(w, "%s%s: ", indent, s.paint(toneMuted, terminalSafe(k)))
			child := shapeGeneric
			switch {
			case shape == shapeIngress && k == api.JSONField[api.IngressStatus]("Tunnel"):
				child = shapeTunnel
			case shape == shapeStats && k == api.JSONField[api.StatsSample]("Containers"):
				child = shapeContainers
			case shape == shapeDoctor && k == api.JSONField[api.DoctorReport]("Checks"):
				if _, ok := v.([]any); ok {
					child = shapeChecks
				}
			case shape == shapeApp && k == api.JSONField[api.App]("Roles"):
				child = shapeRoles
			case shape == shapeRole && k == api.JSONField[api.Role]("Replicas"):
				child = shapeReplicas
			}
			if shape == shapeLock && k == api.JSONField[api.LockStatus]("Run") {
				if run, ok := lockRun(v); ok {
					fmt.Fprintln(w, runProgress(run))
					continue
				}
			}
			switch v.(type) {
			case map[string]any, []any:
				fmt.Fprintln(w)
				printStyledText(w, v, indent+"  ", s, child)
			default:
				value := terminalSafe(fmt.Sprint(v))
				tone := tonePlain
				switch {
				case shape == shapeHistoryRow && k == api.JSONField[api.HistoryEntry]("State"),
					shape == shapeOperation && k == api.JSONField[api.Operation]("State"),
					shape == shapeWait && k == api.JSONField[api.WaitResult]("Status"),
					shape == shapeReplica && (k == api.JSONField[api.Replica]("State") || k == api.JSONField[api.Replica]("Health")),
					shape == shapeDF && (k == api.JSONField[api.DiskUsage]("HostStatus") || k == api.JSONField[api.DiskUsage]("DockerStatus")),
					shape == shapeAuditRow && k == api.JSONField[api.AuditEntry]("Outcome"),
					shape == shapeIngress && k == api.JSONField[api.IngressStatus]("Cloudflare"),
					shape == shapeTunnel && k == api.JSONField[api.TunnelStatus]("Status"):
					tone = statusTone(fmt.Sprint(v))
				case shape == shapeHistoryRow && k == api.JSONField[api.HistoryEntry]("Reason") && value != "":
					tone = toneError
				case shape == shapeSecretRow && k == api.JSONField[api.SecretInfo]("Name"):
					if _, ok := v.(string); ok {
						tone = toneAccent
					}
				case shape == shapeLock && k == api.JSONField[api.LockStatus]("Locked"):
					if locked, ok := v.(bool); ok {
						if locked {
							tone = toneWarning
						} else {
							tone = toneOK
						}
					}
				case (shape == shapeStats && k == api.JSONField[api.StatsSample]("DockerError") || shape == shapeContainer && k == api.JSONField[api.StatsContainer]("Error")) && value != "":
					tone = toneError
				case shape == shapeOperation && (k == api.JSONField[api.Operation]("Error") || k == api.JSONField[api.Operation]("Reason")) && value != "":
					tone = toneError
				case shape == shapeCheck && (k == api.JSONField[api.Check]("Name") || k == api.JSONField[api.Check]("OK")):
					ok, valid := x[api.JSONField[api.Check]("OK")].(bool)
					critical, validCritical := x[api.JSONField[api.Check]("Critical")].(bool)
					if valid && validCritical {
						if ok {
							tone = toneOK
						} else if critical {
							tone = toneError
						} else {
							tone = toneWarning
						}
					}
				}
				fmt.Fprintln(w, s.paint(tone, value))
			}
		}
	case []any:
		child := shapeGeneric
		switch shape {
		case shapeAudit:
			child = shapeAuditRow
		case shapeStatsSamples:
			child = shapeStats
		case shapeHistory:
			child = shapeHistoryRow
		case shapeSecrets:
			child = shapeSecretRow
		case shapeChecks:
			child = shapeCheck
		case shapeRoles:
			child = shapeRole
		case shapeReplicas:
			child = shapeReplica
		case shapeContainers:
			child = shapeContainer
		}
		for _, v := range x {
			switch v.(type) {
			case map[string]any:
				rowShape := child
				row := v.(map[string]any)
				switch child {
				case shapeHistoryRow:
					_, app := row[api.JSONField[api.HistoryEntry]("App")].(string)
					_, kind := row[api.JSONField[api.HistoryEntry]("Kind")].(string)
					_, id := row[api.JSONField[api.HistoryEntry]("OperationID")].(string)
					_, state := row[api.JSONField[api.HistoryEntry]("State")].(string)
					if !app || !kind || !id || !state {
						rowShape = shapeGeneric
					}
				case shapeSecretRow:
					_, name := row[api.JSONField[api.SecretInfo]("Name")].(string)
					_, registry := row[api.JSONField[api.SecretInfo]("Registry")].(string)
					if !name || !registry {
						rowShape = shapeGeneric
					}
				}
				printStyledText(w, v, indent, s, rowShape)
				fmt.Fprintln(w)
			case []any:
				printStyledText(w, v, indent, s, shapeGeneric)
				fmt.Fprintln(w)
			default:
				fmt.Fprintf(w, "%s- %s\n", indent, terminalSafe(fmt.Sprint(v)))
			}
		}
	default:
		fmt.Fprintln(w, terminalSafe(fmt.Sprint(x)))
	}
}

// shortIDLength is how many characters of a container id a log line shows: the ones docker ps shows.
const shortIDLength = 12

// logLine is one log record as a line: time, source and message. The source is the role and the container's short id
// (the 12 characters docker ps and the container's host name show), so a line can be matched to the replica that answered.
// A stderr line is marked. Control characters in the message are made safe as everywhere else in the CLI (terminalSafe).
func logLine(r logs.Record, s cliStyle) string {
	source := logSource(r)
	h := fnv.New32a()
	_, _ = h.Write([]byte(source))
	palette := [...]string{"31", "32", "33", "34", "35", "36", "91", "92", "93", "94", "95", "96"}
	if s.color && source != "" {
		source = "\x1b[" + palette[h.Sum32()%uint32(len(palette))] + "m" + source + "\x1b[0m"
	}
	line := s.paint(toneMuted, r.Timestamp.UTC().Format(time.RFC3339)) + " " + source + " "
	if r.Stream == "stderr" {
		line += s.paint(toneError, "[stderr]") + " "
	}
	return line + terminalSafe(r.Message)
}

// logSource is the role and the short container id of a record, or of its task id when no container id is known. A record
// with no role is from the app itself.
func logSource(r logs.Record) string {
	role := r.Role
	if role == "" {
		role = "app"
	}
	id := r.ContainerID
	if id == "" {
		id = r.Replica
	}
	if len(id) > shortIDLength {
		id = id[:shortIDLength]
	}
	if id == "" {
		return terminalSafe(role)
	}
	return terminalSafe(role + "." + id)
}

// printLogLines prints the records of a logs response, one line each.
func printLogLines(out, errout io.Writer, body []byte) int {
	var rows []logs.Record
	if json.Unmarshal(body, &rows) != nil {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	s := styleFor(out, true)
	for _, r := range rows {
		fmt.Fprintln(out, logLine(r, s))
	}
	return 0
}

func readStream(ctx context.Context, r io.Reader, out, errout io.Writer, jsonOutput bool) int {
	return readStreamWith(ctx, r, out, errout, jsonOutput, nil)
}

func readStreamWith(ctx context.Context, r io.Reader, out, errout io.Writer, jsonOutput bool, status *containerStatus) int {
	failed := false
	printedStats := false
	s := styleFor(out, !jsonOutput)
	err := agentclient.ReadEvents(ctx, r, func(event, payload string) error {
		switch event {
		case "done":
			var v api.LogDone
			if json.Unmarshal([]byte(payload), &v) != nil || !v.Complete {
				return agentclient.ErrInvalidEvent
			}
			return agentclient.ErrStopEvents
		case "error":
			failed = true
			return errors.New("agent stream failed")
		case "log":
			var v logs.Record
			if json.Unmarshal([]byte(payload), &v) != nil {
				return agentclient.ErrInvalidEvent
			}
			if !jsonOutput {
				fmt.Fprintln(out, logLine(v, s))
				return nil
			}
		case "stats":
			var v metrics.Sample
			if json.Unmarshal([]byte(payload), &v) != nil {
				return agentclient.ErrInvalidEvent
			}
		default:
			return agentclient.ErrInvalidEvent
		}
		var v any
		dec := json.NewDecoder(strings.NewReader(payload))
		dec.UseNumber()
		if dec.Decode(&v) != nil {
			return agentclient.ErrInvalidEvent
		}
		if jsonOutput {
			var compact bytes.Buffer
			if json.Compact(&compact, []byte(payload)) != nil {
				return agentclient.ErrInvalidEvent
			}
			fmt.Fprintln(out, compact.String())
		} else {
			if event == "stats" {
				status.decorate(ctx, v)
				if isInterrupt(ctx) {
					return ctx.Err()
				}
			}
			if printedStats {
				fmt.Fprintln(out)
			}
			printStyledText(out, v, "", s, shapeStats)
			printedStats = true
		}
		return nil
	})
	switch {
	case isInterrupt(ctx):
		return 130
	case err == nil:
		return 0
	case ctx.Err() != nil:
		return 0
	case failed:
		fmt.Fprintln(errout, "agent stream failed")
	case errors.Is(err, agentclient.ErrInvalidEvent):
		fmt.Fprintln(errout, "invalid stream event")
	case errors.Is(err, agentclient.ErrStreamRead):
		fmt.Fprintln(errout, "agent stream could not be read")
	default:
		fmt.Fprintln(errout, "agent stream ended unexpectedly")
	}
	return 1
}

// printChecks prints the stored check states as a table, or as indented JSON when asJSON is set.
func printChecks(out, errout io.Writer, body []byte, asJSON, cluster bool) int {
	if asJSON {
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "", "  ") != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
		fmt.Fprintln(out, pretty.String())
		return 0
	}
	var rows []api.ClusterCheckState
	if cluster {
		if json.Unmarshal(body, &rows) != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
	} else {
		var checks []api.CheckState
		if json.Unmarshal(body, &checks) != nil {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
		rows = make([]api.ClusterCheckState, len(checks))
		for i, c := range checks {
			rows[i] = api.ClusterCheckState{Name: c.Name, State: c.State, Detail: c.Detail, Since: c.Since}
		}
	}
	if len(rows) == 0 {
		fmt.Fprintln(out, "no checks yet")
		return 0
	}
	s := styleFor(out, true)
	var table cliTable
	header := []string{"NAME", "STATE", "SINCE", "DETAIL"}
	if cluster {
		header = append([]string{"SERVER"}, header...)
	}
	table.header(s, header...)
	for _, r := range rows {
		cells := []string{terminalSafe(r.Name), s.Status(r.State), s.paint(toneMuted, r.Since.UTC().Format(time.RFC3339)), terminalSafe(r.Detail)}
		if cluster {
			cells = append([]string{terminalSafe(r.Server)}, cells...)
		}
		table.row(cells...)
	}
	if err := table.write(out, s); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	return 0
}
