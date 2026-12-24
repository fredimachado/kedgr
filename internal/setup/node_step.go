package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"kedgr/deploy/systemd"
	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
	"kedgr/internal/trivy"
)

const (
	nodeConfigPath       = "/etc/kedgr/node.json"
	nodeUnitPath         = "/etc/systemd/system/kedgr-node.service"
	nodeUnitName         = "kedgr-node"
	nodeDefaultPort      = 7711
	nodeConfirmTimeout   = 60 * time.Second
	nodeConfirmInterval  = 1 * time.Second
	nodeRecoveryTimeout  = 15 * time.Second
	wantNodeConfigStat   = "root:kedgr 640"
	olderProtocolRefusal = "the agent runs an older node protocol; set up the agent's server first"
)

func nodeUnitContent() []byte {
	return bytes.ReplaceAll(systemd.NodeUnit, []byte("\r\n"), []byte("\n"))
}

const probeNodeBoxScript = `# probe kedgr-node
set -f
u=` + nodeUnitPath + `
[ -f "$u" ] && echo "node_unit_sha=$(sha256sum "$u" 2>/dev/null | cut -d' ' -f1)" || echo "node_unit_sha="
echo "node_active=$(systemctl is-active ` + nodeUnitName + ` 2>/dev/null)"
echo "node_enabled=$(systemctl is-enabled ` + nodeUnitName + ` 2>/dev/null)"
c=` + nodeConfigPath + `
if [ -f "$c" ]; then
  echo "node_config=yes"
  echo "node_config_stat=$(stat -c '%U:%G %a' "$c" 2>/dev/null)"
elif [ ! -e "$c" ]; then
  echo "node_config="
  echo "node_config_stat="
else
  echo "node_config=unknown"
fi
# An empty timestamp is checked first: date -d "" answers midnight today. Change time, because a rename keeps the old mtime.
started=$(LC_ALL=C TZ=UTC systemctl show -p ExecMainStartTimestamp ` + nodeUnitName + ` 2>/dev/null)
started=${started#*=}
if [ -n "$started" ] && started=$(date -d "$started" +%s 2>/dev/null); then
  for f in ` + binPath + ` "$c" "$u"; do
    [ "$(stat -c %Z "$f" 2>/dev/null || echo 0)" -gt "$started" ] && echo node_stale=yes && break
  done
fi
exit 0
`

type nodeBoxState struct {
	unitSHA    string
	active     bool
	stale      bool // active, and a file it runs from changed after it started
	enabled    bool
	hasConfig  bool
	configStat string
	configRaw  []byte
	cfg        *node.File
}

func probeNodeBox(ctx context.Context, r Runner) (nodeBoxState, error) {
	res, err := r.Run(ctx, probeNodeBoxScript, nil)
	if err != nil {
		return nodeBoxState{}, err
	}
	if res.Code != 0 || len(res.Stderr) != 0 || len(res.Stdout) >= maxCaptured || !bytes.HasSuffix(res.Stdout, []byte("\n")) {
		return nodeBoxState{}, errors.New("could not read the state of kedgr-node")
	}
	var st nodeBoxState
	configKnown := false
	for _, line := range nonEmptyLines(res.Stdout) {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "node_unit_sha":
			st.unitSHA = strings.TrimSpace(v)
		case "node_active":
			st.active = strings.TrimSpace(v) == "active"
		case "node_enabled":
			st.enabled = strings.TrimSpace(v) == "enabled"
		case "node_config":
			value := strings.TrimSpace(v)
			configKnown = value == "yes" || value == ""
			st.hasConfig = value == "yes"
		case "node_config_stat":
			st.configStat = strings.TrimSpace(v)
		case "node_stale":
			st.stale = strings.TrimSpace(v) == "yes"
		}
	}
	// A stopped unit keeps the timestamp of its last start.
	st.stale = st.stale && st.active
	if !configKnown {
		return nodeBoxState{}, errors.New("could not read the state of kedgr-node")
	}
	if st.hasConfig {
		cfgRes, err := r.Run(ctx, "cat "+nodeConfigPath, nil)
		if err != nil {
			return nodeBoxState{}, err
		}
		if cfgRes.Code == 0 && len(cfgRes.Stderr) == 0 && len(cfgRes.Stdout) < maxCaptured {
			st.configRaw = bytes.Clone(cfgRes.Stdout)
			if parsed, err := node.ParseFile(cfgRes.Stdout); err == nil {
				st.cfg = &parsed
			}
		}
	}
	return st, nil
}

func readServerDigest(ctx context.Context, r Runner, nodeID string) (string, error) {
	script := "# check server digest\nexec setpriv --reuid=kedgr --regid=kedgr --clear-groups " + binPath + " agent server-digest " + shellQuote(nodeID)
	res, err := r.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return "", err
	}
	if err != nil || res.Code != 0 {
		return "", errors.New("could not read the server's registration digest on the agent's server")
	}
	if string(res.Stdout) == "none\n" {
		return "", nil
	}
	digest, ok := digestLine(res.Stdout)
	if !ok {
		return "", errors.New("could not read the server's registration digest on the agent's server")
	}
	return digest, nil
}

// checkAgentProtocol verifies before any script mutates a joining box that the agent's server speaks a
// node protocol at least as new as this CLI's nodeproto.Protocol. When the agent's server is not set up
// yet, it defers to nodeClusterStep so setup reports the unset-up refusal there.
func checkAgentProtocol(ctx context.Context, s *Session) error {
	if !s.Opts.CheckAgentProtocol || s.Opts.NewAgentRunner == nil {
		return nil
	}
	ar, af, err := s.ensureAgentProbe(ctx)
	if err != nil {
		return err
	}
	if !af.AgentConfig || !af.ServiceActive || af.SwarmState != "active" || !af.SwarmManager {
		return nil
	}
	res, err := runVersionProbe(ctx, ar, "agent node-protocol")
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return err
	}
	if err != nil {
		return fmt.Errorf("reading the agent's node protocol: %w", err)
	}
	if res.Code != 0 {
		return errors.New(olderProtocolRefusal)
	}
	proto, err := strconv.Atoi(strings.TrimSpace(string(res.Stdout)))
	if err != nil || proto < nodeproto.Protocol {
		return errors.New(olderProtocolRefusal)
	}
	return nil
}

// checkNodeServersAccess verifies read access to GET servers before any step mutates a non-agent server.
// When the agent's server is not set up yet, it defers to nodeClusterStep so setup reports the unset-up refusal there.
func checkNodeServersAccess(ctx context.Context, s *Session) error {
	if s.DryRun || s.Opts.NewAgentRunner == nil || s.Opts.AgentServer == "" || s.Opts.AgentAddress == "" {
		return nil
	}
	ar, af, err := s.ensureAgentProbe(ctx)
	if err != nil {
		return err
	}
	if !af.AgentConfig || !af.ServiceActive || af.SwarmState != "active" || !af.SwarmManager {
		return nil
	}
	if s.agentCfg == nil {
		res, err := ar.Run(ctx, "cat "+configPath, nil)
		if err != nil {
			return err
		}
		if res.Code != 0 {
			return nil
		}
		cfg, _, err := decodeAgentConfig(res.Stdout, false)
		if err != nil {
			return nil
		}
		hosted := false
		for _, env := range cfg.Environments {
			if env.Project == s.Opts.Project && env.Environment == s.Opts.Env {
				hosted = true
				break
			}
		}
		if !hosted {
			return nil
		}
		s.agentCfg = &cfg
	}
	token, err := s.nodeAdminToken()
	if err != nil {
		return err
	}
	if _, err := s.listAgentServers(ctx, token); err != nil {
		return redactServersErr(err, token)
	}
	s.serversAccessChecked = true
	return nil
}

func redactServersErr(err error, token string) error {
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return &SSHTransportError{Target: redactDoctor(transport.Target, token), reason: redactDoctor(transport.reason, token)}
	}
	return errors.New(redactDoctor(err.Error(), token))
}

func isServersAuthError(err error) bool {
	if errors.Is(err, ErrServersUnauthorized) {
		return true
	}
	var missing *agentclient.MissingTokenError
	if errors.As(err, &missing) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "HTTP 401") || strings.Contains(msg, "HTTP 403")
}

func nodeActivateScript() string {
	return "set -e\n" +
		"prev_bin=no\n" +
		"if [ -e " + binPath + " ]; then\n" +
		"  mv -f " + binPath + " " + binPath + ".prev\n" +
		"  prev_bin=yes\n" +
		"else\n" +
		"  rm -f " + binPath + ".prev\n" +
		"fi\n" +
		"mv -f " + binPath + ".new " + binPath + "\n" +
		"echo \"prev_bin=$prev_bin\"\n"
}

// nodeServiceCommand reloads first: a run that stopped after replacing the unit left systemd with the old one.
func nodeServiceCommand(verb string) string {
	return "systemctl daemon-reload && systemctl " + verb + " " + nodeUnitName + " 2>&1"
}

func nodeRollbackScript(configBytes int) string {
	script := "set -e\n"
	if configBytes != 0 {
		script += nodeConfigWriteScript(configBytes)
	}
	return script +
		"mv -f " + binPath + ".prev " + binPath + "\n" +
		"systemctl restart " + nodeUnitName + " 2>&1\n"
}

func nodeConfigWriteScript(expectedBytes int) string {
	script := "set -e\n" +
		"install -d -o root -g kedgr -m 0750 /etc/kedgr\n" +
		"umask 027\n" +
		"tmp=$(mktemp " + nodeConfigPath + ".XXXXXX)\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"cat > \"$tmp\"\n"
	return script +
		stdinLengthCheck(`"$tmp"`, expectedBytes) +
		"chown root:kedgr \"$tmp\"\n" +
		"chmod 0640 \"$tmp\"\n" +
		"mv -f \"$tmp\" " + nodeConfigPath + "\n"
}

func nodeUnitWriteScript(expectedBytes int) string {
	return "set -e\numask 022\n" +
		"tmp=$(mktemp " + nodeUnitPath + ".XXXXXX)\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"cat > \"$tmp\"\n" +
		stdinLengthCheck(`"$tmp"`, expectedBytes) +
		"chmod 0644 \"$tmp\"\n" +
		"mv -f \"$tmp\" " + nodeUnitPath + "\n" +
		"systemctl daemon-reload\n"
}

func buildNodeConfig(addr netip.AddrPort, digest string, existing *node.File, server string, trivyCfg *trivy.Config) ([]byte, error) {
	cfg := node.File{
		Listen:       addr.String(),
		DockerSocket: node.DefaultDockerSocket,
		TokenDigest:  digest,
		Server:       server,
		Trivy:        cloneTrivyConfig(trivyCfg),
	}
	if existing != nil {
		if existing.DockerSocket != "" {
			cfg.DockerSocket = existing.DockerSocket
		}
		if len(existing.ComposeCommand) > 0 {
			cfg.ComposeCommand = existing.ComposeCommand
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, errors.New("could not encode node.json")
	}
	return append(raw, '\n'), nil
}

// nodeAdminToken finds the environment's admin token for GET servers: first the token carried from the
// agent server's run in this invocation, else from the CLI config / environment / credential store.
func (s *Session) nodeAdminToken() (string, error) {
	if s.Opts.AdminToken != "" {
		return s.Opts.AdminToken, nil
	}
	project, env := s.Opts.Project, s.Opts.Env
	var entry agentclient.Environment
	store := s.Opts.Tokens
	if path, err := agentclient.ConfigPath(s.Opts.CLIConfig, s.Opts.CLIConfigGiven); err == nil {
		if c, err := ReadCLIConfig(path); err == nil {
			entry = c.Projects[project].Environments[env]
		}
	}
	if entry.TokenEnv == "" {
		entry.TokenEnv = DefaultTokenEnv(project, env)
	}
	if !agentclient.StoreUsable(project, env, entry) {
		store = nil
	}
	token, _, err := agentclient.FindToken(s.Opts.getenv, store, project, env, entry)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Session) listAgentServers(ctx context.Context, token string) ([]api.Server, error) {
	listen := ""
	if s.agentCfg != nil {
		listen = s.agentCfg.Listen
	}
	if listen == "" && s.Opts.AgentAddress != "" {
		listen = fmt.Sprintf("%s:%d", s.Opts.AgentAddress, DefaultListenPort)
	}
	base := agentURL(listen)
	fn := s.Opts.Servers
	if fn == nil {
		fn = httpServers
	}
	rows, err := fn(ctx, base, s.Opts.Project, s.Opts.Env, token)
	if err == nil {
		return rows, nil
	}
	if !errors.Is(err, ErrUnreachable) || s.agentR == nil {
		return nil, err
	}
	return s.serversOnAgent(ctx, listen, token)
}

func (s *Session) serversOnAgent(ctx context.Context, listen, token string) ([]api.Server, error) {
	if err := s.ensureFramedProbe(ctx, s.agentR, s.agentFacts); err != nil {
		return nil, err
	}
	id := scope.ID{Project: s.Opts.Project, Environment: s.Opts.Env}
	script := selectFramedProbeScript() + "exec " + probeAsAgent + "\"$probe_bin\" agent setup-probe servers --listen " +
		shellQuote(listen) + " --scope " + shellQuote(id.String())
	res, err := s.agentR.Run(ctx, script, strings.NewReader(token+"\n"+ClusterSecretEnd))
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		msg := failureText(Result{Stderr: []byte(redactDoctor(string(res.Stderr), token)), Code: res.Code})
		if res.Code == 2 || strings.Contains(msg, "HTTP 401") || strings.Contains(msg, "HTTP 403") {
			return nil, &serversAuthError{msg: msg}
		}
		return nil, errors.New(msg)
	}
	return parseServers(res.Stdout)
}

func findServerRow(rows []api.Server, name string) (api.Server, bool) {
	for _, r := range rows {
		if r.Name == name {
			return r, true
		}
	}
	return api.Server{}, false
}

type nodeConfirmation uint8

const (
	nodeConfirmationUnknown nodeConfirmation = iota
	nodeConfirmationNotCurrent
	nodeConfirmationUp
)

func confirmNodeUp(ctx context.Context, s *Session, token string) (nodeConfirmation, error) {
	deadline := time.Now().Add(nodeConfirmTimeout)
	for {
		rows, err := s.listAgentServers(ctx, token)
		outcome := nodeConfirmationUnknown
		if err == nil {
			outcome = nodeConfirmationNotCurrent
			if row, ok := findServerRow(rows, s.Opts.Server); ok && (row.Node == "current" || row.Node == "behind") {
				return nodeConfirmationUp, nil
			}
		} else if isServersAuthError(err) {
			return nodeConfirmationUnknown, redactServersErr(err, token)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return outcome, nil
		}
		wait := min(nodeConfirmInterval, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nodeConfirmationUnknown, nil
		case <-timer.C:
		}
	}
}

// Diagnose before recovery changes the process or binary being checked. Give recovery its own budget afterwards.
func nodeFailureMessage(ctx context.Context, s *Session, wantAddr netip.AddrPort, confirmation nodeConfirmation) (string, bool) {
	if ctx.Err() != nil || s.agentR == nil {
		return "", false
	}
	recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), nodeRecoveryTimeout)
	defer cancel()
	res, err := s.R.Run(recoveryCtx, "systemctl is-active --quiet "+nodeUnitName, nil)
	if err != nil || res.Code != 0 {
		return "", false
	}
	reach := shellQuote(binPath) + " agent reach " + shellQuote(wantAddr.String())
	res, err = s.R.Run(recoveryCtx, reach, nil)
	if err != nil || res.Code != 0 {
		return "", false
	}
	res, err = s.agentR.Run(recoveryCtx, reach, nil)
	if err != nil {
		return "", false
	}
	switch res.Code {
	case 1:
		if string(res.Stderr) != "reach: not reachable\n" || len(res.Stdout) != 0 {
			return "", false
		}
		return fmt.Sprintf("kedgr-node runs and listens on %s, but %s cannot reach it: allow %d/tcp from %s to %s", wantAddr, s.Opts.AgentServer, wantAddr.Port(), s.Opts.AgentServer, wantAddr.Addr()), true
	case 0:
		if confirmation != nodeConfirmationNotCurrent {
			return "", false
		}
		return fmt.Sprintf("kedgr-node runs and %s reaches %s, but the agent does not list this server as current", s.Opts.AgentServer, wantAddr), true
	default:
		return "", false
	}
}

func nodeStep(ctx context.Context, s *Session) (string, string, error) {
	addr, err := netip.ParseAddr(s.nodeAPIAddr())
	if err != nil {
		return "", "", errors.New("this server has no valid address in the manifest")
	}
	wantAddr := netip.AddrPortFrom(addr.Unmap(), nodeDefaultPort)
	box, err := probeNodeBox(ctx, s.R)
	if err != nil {
		return "", "", err
	}
	nodeID := s.joinedNodeID
	if nodeID == "" && !s.DryRun {
		nodeID, err = readSwarmNodeID(ctx, s.R)
		if err != nil {
			return "", "", err
		}
	}
	var regDigest string
	if nodeID != "" {
		regDigest, err = readServerDigest(ctx, s.agentR, nodeID)
		if err != nil {
			return "", "", err
		}
	}
	wantTrivy, err := s.resolveTrivy(ctx)
	if err != nil {
		return "", "", err
	}
	wantServer := s.Opts.Server
	unit := nodeUnitContent()
	needRegister := regDigest == "" || box.cfg == nil || box.cfg.TokenDigest != regDigest || box.cfg.Listen != wantAddr.String()
	nodeSettingsChanged := box.cfg != nil && (box.cfg.Server != wantServer || !trivyConfigEqual(box.cfg.Trivy, wantTrivy))
	nodeConfigChanged := needRegister || box.cfg == nil || box.cfg.Listen != wantAddr.String() || box.cfg.TokenDigest != regDigest || box.configStat != wantNodeConfigStat || nodeSettingsChanged
	unitChanged := box.unitSHA != sha256Hex(unit)
	needEnable := !box.enabled || unitChanged
	binaryChanged := s.staged.Binary
	if binaryChanged && nodeConfigChanged && box.hasConfig && len(box.configRaw) == 0 {
		return "", "", errors.New("cannot upgrade kedgr-node without a complete, nonempty copy of the existing node.json")
	}

	if !binaryChanged && !needRegister && !nodeConfigChanged && !unitChanged && !needEnable && box.active && !box.stale {
		if s.DryRun {
			return StatusOK, "kedgr-node is current", nil
		}
		token, err := s.nodeAdminToken()
		if err != nil {
			return "", "", err
		}
		rows, err := s.listAgentServers(ctx, token)
		if err == nil {
			if row, ok := findServerRow(rows, s.Opts.Server); ok && row.Node == "current" {
				return StatusOK, "kedgr-node is current", nil
			}
		} else if isServersAuthError(err) {
			return "", "", redactServersErr(err, token)
		}
		confirmation, err := confirmNodeUp(ctx, s, token)
		if err != nil {
			return "", "", err
		}
		if confirmation == nodeConfirmationUp {
			return StatusOK, "kedgr-node is current", nil
		}
		message, diagnosed := nodeFailureMessage(ctx, s, wantAddr, confirmation)
		if !diagnosed {
			message = "kedgr-node did not come up"
		}
		return "", "", errors.New(message)
	}

	if s.DryRun {
		var configBytes int
		if nodeConfigChanged {
			digest := regDigest
			if needRegister {
				// Registration makes the digest. Only its length counts here, and every digest has the same.
				digest = nodeproto.TokenDigest(nil)
			}
			cfgBytes, err := buildNodeConfig(wantAddr, digest, box.cfg, wantServer, wantTrivy)
			if err != nil {
				return "", "", err
			}
			configBytes = len(cfgBytes)
		}
		return nodeStepDryRun(s, configBytes, binaryChanged, needRegister, nodeConfigChanged, unitChanged, needEnable, box.active, box.stale)
	}

	token, err := s.nodeAdminToken()
	if err != nil {
		return "", "", err
	}
	if !s.serversAccessChecked {
		if _, err := s.listAgentServers(ctx, token); err != nil {
			return "", "", redactServersErr(err, token)
		}
		s.serversAccessChecked = true
	}

	// 1. Activate staged binary (kedgr -> kedgr.prev, kedgr.new -> kedgr) in one script.
	hadPrevBinary := s.F != nil && s.F.BinSHA != ""
	if binaryChanged {
		res, err := s.change(ctx, "activating "+binPath, nodeActivateScript())
		if err != nil {
			return "", "", err
		}
		hadPrevBinary = strings.Contains(string(res.Stdout), "prev_bin=yes")
		s.staged.Binary = false
	}

	// 2. Register on the agent's server when needed.
	digest := regDigest
	if needRegister {
		digest, err = RegisterServer(ctx, s.agentR, nodeID, wantAddr)
		if err != nil {
			return "", "", err
		}
	}

	// 3. Write /etc/kedgr/node.json and kedgr-node.service when changed.
	if nodeConfigChanged {
		cfgBytes, err := buildNodeConfig(wantAddr, digest, box.cfg, wantServer, wantTrivy)
		if err != nil {
			return "", "", err
		}
		res, err := s.R.Run(ctx, nodeConfigWriteScript(len(cfgBytes)), bytes.NewReader(cfgBytes))
		if err != nil {
			return "", "", fmt.Errorf("writing %s: %w", nodeConfigPath, err)
		}
		if res.Code != 0 {
			return "", "", fmt.Errorf("writing %s: %s", nodeConfigPath, failureText(res))
		}
	}
	if unitChanged {
		res, err := s.R.Run(ctx, nodeUnitWriteScript(len(unit)), bytes.NewReader(unit))
		if err != nil {
			return "", "", fmt.Errorf("installing %s: %w", nodeUnitPath, err)
		}
		if res.Code != 0 {
			return "", "", fmt.Errorf("installing %s: %s", nodeUnitPath, failureText(res))
		}
	}

	// 4. Enable, then start (when not active) or restart (when the binary, node.json or unit changed, in this run or
	// since the process started).
	if needEnable {
		if _, err := s.changeMerged(ctx, "enabling "+nodeUnitName, "systemctl enable "+nodeUnitName+" 2>&1"); err != nil {
			return "", "", err
		}
	}
	if !box.active {
		if _, err := s.changeMerged(ctx, "starting "+nodeUnitName, nodeServiceCommand("start")); err != nil {
			return "", "", err
		}
	} else if binaryChanged || nodeConfigChanged || unitChanged || box.stale {
		if _, err := s.changeMerged(ctx, "restarting "+nodeUnitName, nodeServiceCommand("restart")); err != nil {
			return "", "", err
		}
	}

	// 5. Confirm within 60 s that the agent sees this server as current or behind.
	confirmation, err := confirmNodeUp(ctx, s, token)
	if err != nil {
		return "", "", err
	}
	if confirmation != nodeConfirmationUp {
		message, diagnosed := nodeFailureMessage(ctx, s, wantAddr, confirmation)
		if !diagnosed {
			message = "kedgr-node did not come up"
		}
		// 6. Rollback after a binary upgrade, or stop unit on first install (keeping registration).
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), nodeRecoveryTimeout)
		defer cancel()
		if binaryChanged && hadPrevBinary {
			if !diagnosed {
				message = "the new kedgr node did not come up"
			}
			var previous []byte
			if nodeConfigChanged && box.hasConfig {
				previous = box.configRaw
			}
			var input io.Reader
			if len(previous) != 0 {
				input = bytes.NewReader(previous)
			}
			res, err := s.R.Run(recoveryCtx, nodeRollbackScript(len(previous)), input)
			if err != nil || res.Code != 0 {
				return "", "", errors.New(message + "; restoring and restarting the previous one could not be confirmed")
			}
			if diagnosed {
				return "", "", errors.New(message + "; the previous kedgr node was put back")
			}
			return "", "", errors.New(message + "; the previous one was put back")
		}
		if !hadPrevBinary {
			res, err := s.R.Run(recoveryCtx, "systemctl stop "+nodeUnitName+" 2>&1", nil)
			if err != nil || res.Code != 0 {
				return "", "", errors.New(message + "; stopping it could not be confirmed")
			}
			if diagnosed {
				message += "; kedgr-node was stopped"
			}
		}
		return "", "", errors.New(message)
	}

	switch {
	case needRegister:
		return StatusChanged, "registered and started kedgr-node", nil
	case binaryChanged:
		return StatusChanged, "upgraded kedgr-node", nil
	case !box.active:
		return StatusChanged, "started kedgr-node", nil
	default:
		return StatusChanged, "restarted kedgr-node", nil
	}
}

func nodeStepDryRun(s *Session, configBytes int, binaryChanged, needRegister, nodeConfigChanged, unitChanged, needEnable, active, stale bool) (string, string, error) {
	if binaryChanged {
		s.Log.Would(nodeActivateScript())
	}
	if nodeConfigChanged {
		s.Log.Would(nodeConfigWriteScript(configBytes))
	}
	if unitChanged {
		s.Log.Would(nodeUnitWriteScript(len(nodeUnitContent())))
	}
	if needEnable {
		s.Log.Would("systemctl enable " + nodeUnitName + " 2>&1")
	}
	if !active {
		s.Log.Would(nodeServiceCommand("start"))
	} else if binaryChanged || nodeConfigChanged || unitChanged || stale {
		s.Log.Would(nodeServiceCommand("restart"))
	}
	switch {
	case needRegister:
		return StatusWouldChange, "would register and start kedgr-node", nil
	case binaryChanged:
		return StatusWouldChange, "would upgrade kedgr-node", nil
	case stale:
		return StatusWouldChange, "would restart kedgr-node", nil
	default:
		return StatusWouldChange, "would update kedgr-node", nil
	}
}

func nodeVerifyStep(ctx context.Context, s *Session) (string, string, error) {
	if s.DryRun {
		return StatusSkipped, "would check that the agent sees " + s.Opts.Server, nil
	}
	token, err := s.nodeAdminToken()
	if err != nil {
		return "", "", err
	}
	rows, err := s.listAgentServers(ctx, token)
	if err != nil {
		return "", "", errors.New(redactDoctor(err.Error(), token))
	}
	row, ok := findServerRow(rows, s.Opts.Server)
	if !ok {
		return "", "", fmt.Errorf("the agent does not see %s", s.Opts.Server)
	}
	if row.State != "ready" {
		return "", "", fmt.Errorf("the agent sees %s as %s", s.Opts.Server, redactDoctor(orUnknown(clean(row.State)), token))
	}
	if row.Node != "current" {
		return "", "", fmt.Errorf("the agent sees %s with node %s", s.Opts.Server, redactDoctor(clean(row.Node), token))
	}
	detail := fmt.Sprintf("the agent sees %s: %s, %s, node %s", s.Opts.Server, clean(row.State), clean(row.Availability), clean(row.Node))
	return StatusOK, redactDoctor(detail, token), nil
}
