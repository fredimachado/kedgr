package setup

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"kedgr/internal/agent"
	"kedgr/internal/engine"
	"kedgr/internal/keywrap"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
	"kedgr/internal/swarmjoin"
)

const (
	agentNotSetUpError    = "the agent's server is not set up; run setup for it first"
	defaultOverlayMTU     = 1450
	overlayMTUHeadroom    = 50
	secretWrapReplyPrefix = "kedgr-secret-wrap/1 ok "
	pendingRotationSuffix = "; a join token rotation is pending"
)

// dockerUnderlayBudget is the packet size Docker sizes an overlay for when its MTU option is absent.
const dockerUnderlayBudget = 1500

// swarmAddr is the address Swarm advertises for this server: SwarmIP, else ListenIP, else DefaultListenIP; "" when none.
func (s *Session) swarmAddr() string {
	ip := s.Opts.SwarmIP
	if ip == nil {
		ip = s.Opts.ListenIP
	}
	if ip == nil {
		ip = s.Opts.DefaultListenIP
	}
	if ip == nil {
		return ""
	}
	return ip.String()
}

// nodeAPIAddr is the address this server's Kedgr API uses: DefaultListenIP, else ListenIP; "" when none.
func (s *Session) nodeAPIAddr() string {
	ip := s.Opts.DefaultListenIP
	if ip == nil {
		ip = s.Opts.ListenIP
	}
	if ip == nil {
		return ""
	}
	return ip.String()
}

func (s *Session) joinRole() string {
	if s.Opts.Manager {
		return "manager"
	}
	return "worker"
}

// ensureAgentProbe opens, connects and probes the second Runner to the agent's server once per Session.
func (s *Session) ensureAgentProbe(ctx context.Context) (Runner, *Facts, error) {
	if s.agentR != nil && s.agentFacts != nil {
		return s.agentR, s.agentFacts, nil
	}
	ar, err := s.Opts.NewAgentRunner()
	if err != nil {
		return nil, nil, err
	}
	if s.Log != nil {
		ar = Recording(ar, s.Log)
	}
	login, err := Connect(ctx, ar)
	if err != nil {
		return nil, nil, err
	}
	af, err := Probe(ctx, ar, s.Opts.Network)
	if err != nil {
		return nil, nil, err
	}
	s.agentR = ar
	s.agentLogin = login
	s.agentFacts = af
	return ar, af, nil
}

// nodeClusterStep verifies on the agent's server (through a second Runner) that it is a Swarm manager
// running the agent for this project/environment, and caches that Runner and /etc/kedgr/agent.json for
// the remaining join steps.
func nodeClusterStep(ctx context.Context, s *Session) (string, string, error) {
	if s.Opts.NewAgentRunner == nil || s.Opts.AgentServer == "" || s.Opts.AgentAddress == "" {
		return "", "", errors.New(agentNotSetUpError)
	}
	ar, af, err := s.ensureAgentProbe(ctx)
	if err != nil {
		return "", "", err
	}
	if !af.AgentConfig || !af.ServiceActive || af.SwarmState != "active" || !af.SwarmManager {
		return "", "", errors.New(agentNotSetUpError)
	}
	res, err := ar.Run(ctx, "cat "+configPath, nil)
	if err != nil {
		return "", "", err
	}
	if res.Code != 0 {
		return "", "", errors.New(agentNotSetUpError)
	}
	cfg, _, err := decodeAgentConfig(res.Stdout, false)
	if err != nil {
		return "", "", errors.New(agentNotSetUpError)
	}
	hosted := false
	for _, env := range cfg.Environments {
		if env.Project == s.Opts.Project && env.Environment == s.Opts.Env {
			hosted = true
			if s.Opts.Network == "" && env.Network != "" {
				s.Opts.Network = env.Network
			}
			break
		}
	}
	if !hosted {
		return "", "", errors.New(agentNotSetUpError)
	}
	s.agentR = ar
	s.agentCfg = &cfg
	return StatusOK, fmt.Sprintf("%s is a manager running the agent of %s/%s", s.Opts.AgentServer, s.Opts.Project, s.Opts.Env), nil
}

// nodePreflightStep verifies TCP reachability from the joining server to the agent server's Swarm ports
// (2377 and 7946) and checks the underlay MTU against the shared network's budget.
func nodePreflightStep(ctx context.Context, s *Session) (string, string, error) {
	note, err := s.checkSameDockerBuild(ctx)
	if err != nil {
		return "", "", err
	}
	if s.DryRun && !s.binary.installed {
		return StatusSkipped, "would check reachability and MTU once the binary is installed" + note, nil
	}
	agentAddr := s.Opts.AgentAddress
	helper := shellQuote(s.helperBin())
	for _, port := range []string{"2377", "7946"} {
		hp := net.JoinHostPort(agentAddr, port)
		res, err := s.R.Run(ctx, helper+" agent reach "+shellQuote(hp), nil)
		if err != nil {
			return "", "", err
		}
		if res.Code != 0 {
			return "", "", fmt.Errorf("%s is not reachable from this server", hp)
		}
	}

	encryption := s.agentFacts.NetworkEncryption()
	var budget int
	switch encryption {
	case engine.Encrypted:
		budget, err = encryptedUnderlayBudget(s.agentFacts.NetworkOptions)
	case engine.NotEncrypted:
		budget, err = readOverlayMTU(ctx, s.agentR, s.Opts.Network)
	case engine.EncryptionUnknown:
		return "", "", fmt.Errorf("could not tell whether network %s is encrypted", s.Opts.Network)
	}
	if err != nil {
		return "", "", err
	}
	underlayMTU, err := readUnderlayMTU(ctx, s.R, s.helperBin(), s.swarmAddr())
	if err != nil {
		return "", "", err
	}
	if encryption == engine.NotEncrypted {
		if underlayMTU < budget+overlayMTUHeadroom {
			return "", "", fmt.Errorf("the underlay MTU %d is below the overlay's %d + %d", underlayMTU, budget, overlayMTUHeadroom)
		}
		note = fmt.Sprintf("; network %s is not encrypted", s.Opts.Network) + note
	} else if underlayMTU < budget {
		return "", "", fmt.Errorf("the underlay MTU %d is below the %d bytes the encrypted network %s is sized for", underlayMTU, budget, s.Opts.Network)
	}

	return StatusOK, fmt.Sprintf("%s and %s reachable; MTU OK", net.JoinHostPort(agentAddr, "2377"), net.JoinHostPort(agentAddr, "7946")) + note, nil
}

// checkSameDockerBuild refuses a different or unreadable build before a join.
// Members keep receiving node upgrades and report the difference in their step detail.
func (s *Session) checkSameDockerBuild(ctx context.Context) (note string, err error) {
	s.buildMismatch = nil
	f, err := s.facts(ctx)
	if err != nil {
		return "", err
	}
	if s.DryRun && (!f.Docker || !f.DockerActive) {
		return "", nil
	}
	_, af, err := s.ensureAgentProbe(ctx)
	if err != nil {
		return "", err
	}
	member := f.SwarmState == "active"
	own, _ := f.DockerBuild()
	theirs, _ := af.DockerBuild()
	switch manifest.Admit(
		manifest.SameDocker{Agent: manifest.DockerBuild(theirs)},
		manifest.ServerFacts{Docker: manifest.DockerBuild(own)},
	) {
	case nil:
		return "", nil
	case manifest.DockerUnreadable:
		if member {
			return "; this server's Docker build could not be read", nil
		}
		return "", errors.New("could not read this server's Docker build")
	case manifest.AgentDockerUnreadable:
		if member {
			return "; the Docker build of " + s.Opts.AgentServer + " could not be read", nil
		}
		return "", fmt.Errorf("could not read the Docker build of %s", s.Opts.AgentServer)
	default:
		if member {
			s.buildMismatch = &struct{ own, agent DockerBuild }{own: own, agent: theirs}
			return fmt.Sprintf("; Docker differs from %s's (%s here, %s there)", s.Opts.AgentServer, own, theirs), nil
		}
		return "", fmt.Errorf("this server runs Docker %s and %s runs Docker %s: install the same Docker build on both, then run setup again", own, s.Opts.AgentServer, theirs)
	}
}

func readOverlayMTU(ctx context.Context, r Runner, network string) (int, error) {
	if network == "" {
		return defaultOverlayMTU, nil
	}
	script := `docker network inspect -f '{{index .Options "com.docker.network.driver.mtu"}}' ` + shellQuote(network)
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return 0, err
	}
	if res.Code != 0 {
		return 0, errors.New("could not read the overlay network's MTU")
	}
	raw := strings.TrimSpace(string(res.Stdout))
	if raw == "" || raw == "<no value>" {
		return defaultOverlayMTU, nil
	}
	mtu, err := strconv.Atoi(raw)
	if err != nil || mtu <= 0 {
		return 0, errors.New("could not read the overlay network's MTU")
	}
	return mtu, nil
}

func readUnderlayMTU(ctx context.Context, r Runner, bin, addr string) (int, error) {
	res, err := r.Run(ctx, shellQuote(bin)+" agent host-mtu "+shellQuote(addr), nil)
	if err != nil {
		return 0, err
	}
	if res.Code != 0 {
		return 0, errors.New("could not read the server's underlay MTU")
	}
	mtu, err := strconv.Atoi(strings.TrimSpace(string(res.Stdout)))
	if err != nil || mtu <= 0 {
		return 0, errors.New("could not read the server's underlay MTU")
	}
	return mtu, nil
}

// nodePlacementStep checks every environment hosted by the agent on its server: every applied app with
// data must resolve to an OnServer placement before another server joins the Swarm.
func nodePlacementStep(ctx context.Context, s *Session) (string, string, error) {
	envs := slices.Clone(s.agentCfg.Environments)
	slices.SortFunc(envs, func(a, b agent.Hosted) int {
		if c := cmp.Compare(a.Project, b.Project); c != 0 {
			return c
		}
		return cmp.Compare(a.Environment, b.Environment)
	})
	for _, env := range envs {
		id := scope.ID{Project: env.Project, Environment: env.Environment}
		apps, err := appliedApps(ctx, s.agentR, id, env.StateDir)
		if err != nil {
			return "", "", err
		}
		if apps == appsEmpty {
			continue
		}
		placements, err := readAppliedPlacements(ctx, s.agentR, id, env.StateDir)
		if err != nil {
			return "", "", err
		}
		if len(placements.Apps) == 0 {
			return "", "", fmt.Errorf("could not verify applied placements for %s", id)
		}
		for _, app := range placements.Apps {
			want := manifest.DataPlacement{
				HasData: app.HasData,
				Pinned:  app.Pinned,
			}
			if manifest.Admit(want, manifest.ServerFacts{Several: true}) != nil {
				return "", "", fmt.Errorf("app %s/%s/%s has data and names no server; set placement.server before adding a server", env.Project, env.Environment, app.App)
			}
		}
	}
	return StatusOK, "every app with data names its server", nil
}

func decodeAppliedPlacements(raw []byte) (state.AppliedPlacementsReply, error) {
	invalid := errors.New("invalid applied placements reply")
	type wireApp struct {
		App         *string                      `json:"app"`
		Kind        string                       `json:"kind,omitempty"`
		HasData     *bool                        `json:"has_data"`
		Pinned      *bool                        `json:"pinned"`
		Servers     []string                     `json:"servers,omitempty"`
		DataServers []string                     `json:"data_servers,omitempty"`
		Roles       []state.AppliedRolePlacement `json:"roles,omitempty"`
	}
	var wire struct {
		Apps     *[]wireApp           `json:"apps"`
		Retained []state.RetainedData `json:"retained,omitempty"`
	}
	if err := strictjson.Unmarshal(raw, &wire); err != nil || wire.Apps == nil {
		return state.AppliedPlacementsReply{}, invalid
	}
	apps := make([]state.AppliedPlacement, len(*wire.Apps))
	for i, a := range *wire.Apps {
		if a.App == nil || *a.App == "" || a.HasData == nil || a.Pinned == nil {
			return state.AppliedPlacementsReply{}, invalid
		}
		apps[i] = state.AppliedPlacement{
			App:         *a.App,
			Kind:        a.Kind,
			HasData:     *a.HasData,
			Pinned:      *a.Pinned,
			Servers:     a.Servers,
			DataServers: a.DataServers,
			Roles:       a.Roles,
		}
	}
	return state.AppliedPlacementsReply{Apps: apps, Retained: wire.Retained}, nil
}

func readAppliedPlacements(ctx context.Context, r Runner, id scope.ID, stateDir string) (state.AppliedPlacementsReply, error) {
	script := "# check applied placements\nexec setpriv --reuid=kedgr --regid=kedgr --clear-groups " + binPath + " agent applied-placements " +
		shellQuote(id.Project) + " " + shellQuote(id.Environment) + " " + shellQuote(stateDir)
	res, err := r.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return state.AppliedPlacementsReply{}, err
	}
	if err == nil && ctx.Err() == nil && res.Code == 0 {
		if reply, err := decodeAppliedPlacements(bytes.TrimSpace(res.Stdout)); err == nil {
			return reply, nil
		}
	}
	return state.AppliedPlacementsReply{}, fmt.Errorf("could not verify applied placements for %s", id)
}

// nodeSwarmStep joins the server to the cluster's Swarm, relaying only an RSA-OAEP-wrapped join token
// between the agent server's join-token helper and the joining server's swarm-join helper.
func nodeSwarmStep(ctx context.Context, s *Session) (string, string, error) {
	advertise := s.swarmAddr()
	role := s.joinRole()
	if s.freshDocker {
		s.Log.Would(shellQuote(s.helperBin()) + " agent join-key")
		s.Log.Would(shellQuote(s.helperBin()) + " agent swarm-join " + shellQuote(advertise) + " " + shellQuote(s.Opts.AgentAddress))
		return StatusWouldChange, fmt.Sprintf("would join as %s advertising %s", role, advertise), nil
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
		nodeID, err := readSwarmNodeID(ctx, s.R)
		if err != nil {
			return "", "", preserveTransport(err, "could not read this server's Swarm node ID")
		}
		inCluster, err := managerHasNode(ctx, s.agentR, nodeID)
		if err != nil {
			return "", "", err
		}
		if !inCluster {
			return "", "", errors.New("this server is in another Swarm")
		}
		s.joinedNodeID = nodeID
		s.joinedSwarm = false
		s.swarmRotatedRole = ""
		s.swarmRotateFailed = false
		curRole := "worker"
		if f.SwarmManager {
			curRole = "manager"
		}
		return StatusOK, curRole + " in this cluster", nil
	case "inactive":
		if s.DryRun {
			s.Log.Would(shellQuote(s.helperBin()) + " agent join-key")
			s.Log.Would(shellQuote(s.helperBin()) + " agent swarm-join " + shellQuote(advertise) + " " + shellQuote(s.Opts.AgentAddress))
			return StatusWouldChange, fmt.Sprintf("would join as %s advertising %s", role, advertise), nil
		}
		rotated, err := runWrappedSwarmJoin(ctx, s, role, advertise)
		if err != nil {
			return "", "", err
		}
		if rotated {
			s.swarmRotatedRole = role
			s.swarmRotateFailed = false
		} else {
			s.swarmRotatedRole = ""
			s.swarmRotateFailed = true
		}
		nodeID, err := readSwarmNodeID(ctx, s.R)
		if err != nil {
			idErr := preserveTransport(err, "could not join the Swarm")
			if s.swarmRotateFailed {
				return "", "", fmt.Errorf("%w"+pendingRotationSuffix, idErr)
			}
			return "", "", idErr
		}
		s.joinedNodeID = nodeID
		s.joinedSwarm = true
		return StatusChanged, fmt.Sprintf("joined as %s advertising %s", role, advertise), nil
	case "":
		return "", "", errors.New("could not read the Swarm state")
	}
	return "", "", fmt.Errorf("the Swarm state is %s", clean(f.SwarmState))
}

func joinRotatePendingPath(role string) string {
	return agentConfigDir + "/join-token-rotate-" + role + ".pending"
}

func recordPendingJoinRotation(ctx context.Context, r Runner, role string) error {
	path := shellQuote(joinRotatePendingPath(role))
	script := "# record pending join token rotation\nset -e\ninstall -d -o root -g kedgr -m 0750 " + agentConfigDir + "\numask 077\n: > " + path + "\n"
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return errors.New("could not record pending join token rotation")
	}
	return nil
}

func pendingJoinRotations(ctx context.Context, r Runner) ([]string, error) {
	script := "# list pending join token rotations\n" +
		"found=0\n" +
		"for p in " + agentConfigDir + "/join-token-rotate-*.pending; do\n" +
		"  [ -e \"$p\" ] || continue\n" +
		"  base=${p##*/}\n" +
		"  role=${base#join-token-rotate-}\n" +
		"  role=${role%.pending}\n" +
		"  printf '%s\\n' \"$role\"\n" +
		"  found=1\n" +
		"done\n" +
		"if [ \"$found\" -eq 0 ]; then echo none; fi\n"
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, errors.New("could not check pending join token rotation")
	}
	lines := nonEmptyLines(res.Stdout)
	if len(lines) == 0 {
		return nil, errors.New("could not check pending join token rotation")
	}
	if len(lines) == 1 && strings.TrimSpace(lines[0]) == "none" {
		return nil, nil
	}
	var roles []string
	for _, line := range lines {
		role := strings.TrimSpace(line)
		if role != "worker" && role != "manager" {
			return nil, errors.New("could not check pending join token rotation")
		}
		if !slices.Contains(roles, role) {
			roles = append(roles, role)
		}
	}
	slices.Sort(roles)
	return roles, nil
}

func clearPendingJoinRotation(ctx context.Context, r Runner, role string) error {
	path := shellQuote(joinRotatePendingPath(role))
	script := "# clear pending join token rotation\nrm -f " + path + "\n"
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return errors.New("could not clear pending join token rotation")
	}
	return nil
}

func preserveTransport(err error, fallback string) error {
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return err
	}
	return errors.New(fallback)
}

func rotateAndClearJoinToken(ctx context.Context, r Runner, role string) error {
	script := "exec setpriv --reuid=kedgr --regid=kedgr --init-groups " + shellQuote(binPath) + " agent join-token-rotate " + role
	res, err := r.Run(ctx, script, nil)
	if err != nil || res.Code != 0 {
		return preserveTransport(err, "could not rotate the join token; rotate it with docker swarm join-token --rotate")
	}
	return clearPendingJoinRotation(ctx, r, role)
}

func tryRotateJoinToken(ctx context.Context, r Runner, role string) bool {
	rotCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), nodeRecoveryTimeout)
	defer cancel()
	return rotateAndClearJoinToken(rotCtx, r, role) == nil
}

func runWrappedSwarmJoin(ctx context.Context, s *Session, role, advertise string) (bool, error) {
	helper := shellQuote(s.helperBin())
	keyRes, err := s.R.Run(ctx, helper+" agent join-key", nil)
	if err != nil || keyRes.Code != 0 {
		return false, preserveTransport(err, "could not join the Swarm")
	}
	pub := bytes.TrimRight(keyRes.Stdout, "\r\n")
	if _, err := keywrap.ParsePublicLine(pub); err != nil {
		return false, errors.New("could not join the Swarm")
	}
	if err := recordPendingJoinRotation(ctx, s.agentR, role); err != nil {
		return false, err
	}
	failWithRotation := func(joinErr error) (bool, error) {
		if !tryRotateJoinToken(ctx, s.agentR, role) {
			return false, fmt.Errorf("%w"+pendingRotationSuffix, joinErr)
		}
		return false, joinErr
	}
	tokenIn := make([]byte, 0, len(pub)+1+len(ClusterSecretEnd))
	tokenIn = append(tokenIn, pub...)
	tokenIn = append(tokenIn, '\n')
	tokenIn = append(tokenIn, ClusterSecretEnd...)
	tokenScript := "exec setpriv --reuid=kedgr --regid=kedgr --init-groups " + shellQuote(binPath) + " agent join-token " + role
	tokRes, err := s.agentR.Run(ctx, tokenScript, bytes.NewReader(tokenIn))
	if err != nil || tokRes.Code != 0 {
		return failWithRotation(preserveTransport(err, "could not join the Swarm"))
	}
	wrapped := bytes.TrimRight(tokRes.Stdout, "\r\n")
	if !bytes.HasPrefix(wrapped, []byte(secretWrapReplyPrefix)) {
		return failWithRotation(errors.New("could not join the Swarm"))
	}
	joinIn := make([]byte, 0, len(wrapped)+1+len(ClusterSecretEnd))
	joinIn = append(joinIn, wrapped...)
	joinIn = append(joinIn, '\n')
	joinIn = append(joinIn, ClusterSecretEnd...)
	joinScript := helper + " agent swarm-join " + shellQuote(advertise) + " " + shellQuote(s.Opts.AgentAddress)
	joinRes, err := s.R.Run(ctx, joinScript, bytes.NewReader(joinIn))
	if err != nil || joinRes.Code != 0 {
		return failWithRotation(preserveTransport(err, "could not join the Swarm"))
	}
	return tryRotateJoinToken(ctx, s.agentR, role), nil
}

func readSwarmNodeID(ctx context.Context, r Runner) (string, error) {
	res, err := r.Run(ctx, "docker info --format '{{.Swarm.NodeID}}'", nil)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(res.Stdout))
	if res.Code != 0 || id == "" {
		return "", errors.New("could not read this server's Swarm node ID")
	}
	return id, nil
}

func managerHasNode(ctx context.Context, r Runner, nodeID string) (bool, error) {
	res, err := r.Run(ctx, "docker node ls --format '{{.ID}}'", nil)
	if err != nil {
		return false, err
	}
	if res.Code != 0 {
		return false, errors.New("could not list the Swarm's nodes on the agent's server")
	}
	for _, line := range nonEmptyLines(res.Stdout) {
		if strings.TrimSpace(line) == nodeID {
			return true, nil
		}
	}
	return false, nil
}

// nodeLabelStep labels the joined node on the agent's server with kedgr.server=<name> and servers.<name>.labels.
func nodeLabelStep(ctx context.Context, s *Session) (string, string, error) {
	if s.Opts.Server == "" {
		return StatusSkipped, "no manifest server name", nil
	}
	addr := s.swarmAddr()
	if addr == "" {
		return "", "", errors.New("could not determine the server address for node labeling")
	}
	desired := swarmjoin.FormatLabels(s.Opts.Server, s.Opts.Labels)
	if s.DryRun && s.joinedNodeID == "" {
		s.Log.Would(binPath + " agent node-label")
		return StatusWouldChange, "would set " + strings.Join(desired, " "), nil
	}
	req := swarmjoin.LabelRequest{
		NodeID:  s.joinedNodeID,
		Server:  s.Opts.Server,
		Address: addr,
		Labels:  s.Opts.Labels,
		DryRun:  s.DryRun,
	}
	wrapLabelErr := func(err error) error {
		if s.swarmRotateFailed {
			return fmt.Errorf("%w"+pendingRotationSuffix, err)
		}
		return err
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return "", "", wrapLabelErr(errors.New("could not encode the node label request"))
	}
	payload = append(payload, '\n')
	script := shellQuote(binPath) + " agent node-label"
	res, err := s.agentR.Run(ctx, script, bytes.NewReader(payload))
	if err != nil {
		return "", "", wrapLabelErr(fmt.Errorf("labeling the Swarm node: %w", err))
	}
	if res.Code != 0 {
		msg := strings.TrimPrefix(failureText(res), "node-label: ")
		if msg == "" {
			msg = "could not label the Swarm node"
		}
		return "", "", wrapLabelErr(errors.New(msg))
	}
	var out swarmjoin.LabelResult
	if err := json.Unmarshal(bytes.TrimSpace(res.Stdout), &out); err != nil || len(out.Labels) == 0 {
		return "", "", wrapLabelErr(errors.New("could not read the node label result"))
	}
	detail := strings.Join(out.Labels, " ")
	if out.Changed {
		if s.DryRun {
			return StatusWouldChange, "would set " + detail, nil
		}
		return StatusChanged, detail, nil
	}
	return StatusOK, detail, nil
}

// nodeRotateStep rotates any Swarm join token left pending on the agent's server (regardless of
// the current manifest role) and reports the join token rotation already performed by nodeSwarmStep.
func nodeRotateStep(ctx context.Context, s *Session) (string, string, error) {
	var pending []string
	if s.agentR != nil {
		var err error
		pending, err = pendingJoinRotations(ctx, s.agentR)
		if err != nil {
			return "", "", err
		}
	}
	if s.joinedSwarm && s.swarmRotatedRole == "" {
		role := s.joinRole()
		if !slices.Contains(pending, role) {
			pending = append(pending, role)
		}
	}
	if s.DryRun {
		roles := slices.Clone(pending)
		if s.freshDocker || s.dockerStopped || (s.F != nil && s.F.SwarmState != "active") {
			role := s.joinRole()
			if !slices.Contains(roles, role) {
				roles = append(roles, role)
			}
		}
		slices.Sort(roles)
		if len(roles) == 0 {
			return StatusOK, "no join token was used", nil
		}
		return StatusWouldChange, formatRotateDetail("would rotate", roles), nil
	}
	slices.Sort(pending)
	for _, role := range pending {
		if err := rotateAndClearJoinToken(ctx, s.agentR, role); err != nil {
			return "", "", err
		}
	}
	reported := slices.Clone(pending)
	if s.swarmRotatedRole != "" && !slices.Contains(reported, s.swarmRotatedRole) {
		reported = append(reported, s.swarmRotatedRole)
	}
	slices.Sort(reported)
	if len(reported) == 0 {
		return StatusOK, "no join token was used", nil
	}
	return StatusChanged, formatRotateDetail("rotated", reported), nil
}

func formatRotateDetail(verb string, roles []string) string {
	if len(roles) == 1 {
		return verb + " the " + roles[0] + " join token"
	}
	return verb + " the " + strings.Join(roles, " and ") + " join tokens"
}

// encryptedUnderlayBudget is the largest underlay packet Docker sizes the overlay for.
func encryptedUnderlayBudget(options map[string]string) (int, error) {
	raw, set := options["com.docker.network.driver.mtu"]
	if !set {
		return dockerUnderlayBudget, nil
	}
	mtu, err := strconv.Atoi(raw)
	if err != nil || mtu <= 0 {
		return 0, errors.New("could not read the overlay network's MTU")
	}
	return mtu, nil
}
