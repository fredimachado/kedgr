package setup

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/scope"
	"kedgr/internal/strictjson"
	"kedgr/internal/swarmjoin"
)

const (
	leaveDownTimeout  = 30 * time.Second
	leaveDownInterval = 1 * time.Second
)

// resolveLeaveNode asks the agent's server for this server's node, matching a registration made under its Kedgr
// address or, when that differs, its Swarm address.
func (s *Session) resolveLeaveNode(ctx context.Context) (swarmjoin.NodeResolveReply, error) {
	reply, err := resolveManagerNode(ctx, s.agentR, s.Opts.Server, s.nodeAPIAddr())
	if err != nil {
		return swarmjoin.NodeResolveReply{}, err
	}
	if s.swarmAddr() == s.nodeAPIAddr() {
		return reply, nil
	}
	other, err := resolveManagerNode(ctx, s.agentR, s.Opts.Server, s.swarmAddr())
	if err != nil {
		return swarmjoin.NodeResolveReply{}, err
	}
	return mergeNodeResolve(reply, other), nil
}

// mergeNodeResolve is the union of two replies by node ID: Registered and InSwarm are or-ed; the result is ambiguous
// when either is, or when it holds more than one match.
func mergeNodeResolve(a, b swarmjoin.NodeResolveReply) swarmjoin.NodeResolveReply {
	out := swarmjoin.NodeResolveReply{Matches: []swarmjoin.NodeResolveMatch{}, Ambiguous: a.Ambiguous || b.Ambiguous}
	seen := make(map[string]int)
	for _, reply := range []swarmjoin.NodeResolveReply{a, b} {
		for _, match := range reply.Matches {
			if i, ok := seen[match.NodeID]; ok {
				prev := out.Matches[i]
				if !prev.InSwarm && match.InSwarm {
					out.Matches[i] = match
				}
				out.Matches[i].InSwarm = prev.InSwarm || match.InSwarm
				out.Matches[i].Registered = prev.Registered || match.Registered
				out.Matches[i].Agent = prev.Agent || match.Agent
				continue
			}
			seen[match.NodeID] = len(out.Matches)
			out.Matches = append(out.Matches, match)
		}
	}
	out.Ambiguous = out.Ambiguous || len(out.Matches) > 1
	return out
}

// LeaveSteps are the steps of kedgr setup -e ENV --server NAME --leave for a non-agent server.
func LeaveSteps() []Step {
	return []Step{
		{"connect", connectStep},
		{"cluster", leaveClusterStep},
		{"placement", leavePlacementStep},
		{"drain", leaveDrainStep},
		{"swarm", leaveSwarmStep},
		{"node", leaveNodeStep},
		{"unregister", leaveUnregisterStep},
		{"remove", leaveRemoveStep},
	}
}

func resolveManagerNode(ctx context.Context, r Runner, server, address string) (swarmjoin.NodeResolveReply, error) {
	cmd := shellQuote(binPath) + " agent node-resolve " + shellQuote(server)
	if address != "" {
		cmd += " " + shellQuote(address)
	}
	script := "# resolve server node\nexec setpriv --reuid=kedgr --regid=kedgr --init-groups " + cmd + " </dev/null\n"
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return swarmjoin.NodeResolveReply{}, preserveTransport(err, "could not resolve server "+server+" on the agent's server")
	}
	if res.Code != 0 {
		return swarmjoin.NodeResolveReply{}, errors.New("could not resolve server " + server + " on the agent's server")
	}
	var wire struct {
		Matches   *[]swarmjoin.NodeResolveMatch `json:"matches"`
		Ambiguous bool                          `json:"ambiguous,omitempty"`
	}
	if err := strictjson.Unmarshal(bytes.TrimSpace(res.Stdout), &wire); err != nil || wire.Matches == nil {
		return swarmjoin.NodeResolveReply{}, errors.New("could not resolve server " + server + " on the agent's server")
	}
	return swarmjoin.NodeResolveReply{Matches: *wire.Matches, Ambiguous: wire.Ambiguous}, nil
}

func leaveClusterStep(ctx context.Context, s *Session) (string, string, error) {
	status, detail, err := nodeClusterStep(ctx, s)
	if err != nil {
		return "", "", err
	}
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	switch f.SwarmState {
	case "active":
		sshNodeID, err := readSwarmNodeID(ctx, s.R)
		if err != nil {
			return "", "", preserveTransport(err, "could not read this server's Swarm node ID")
		}
		reply, err := s.resolveLeaveNode(ctx)
		if err != nil {
			return "", "", err
		}
		var swarmMatches []swarmjoin.NodeResolveMatch
		for _, m := range reply.Matches {
			if m.InSwarm {
				swarmMatches = append(swarmMatches, m)
			}
		}
		if reply.Ambiguous || len(swarmMatches) > 1 {
			return "", "", fmt.Errorf("server %s matches more than one Swarm node; resolve the name conflict before leaving", s.Opts.Server)
		}
		if len(swarmMatches) == 0 {
			return "", "", fmt.Errorf("server %s was not found on the agent's server", s.Opts.Server)
		}
		m := swarmMatches[0]
		if m.Agent {
			return "", "", fmt.Errorf("%s is the agent's server", s.Opts.Server)
		}
		if m.NodeID != sshNodeID {
			return "", "", fmt.Errorf("SSH host does not match Swarm node for %s; check servers.%s.ssh before leaving", s.Opts.Server, s.Opts.Server)
		}
		if m.Role == "manager" || f.SwarmManager {
			return "", "", fmt.Errorf("%s is a Swarm manager; demote it with docker node demote before leaving", s.Opts.Server)
		}
		s.joinedNodeID = m.NodeID
		s.leaveWorkerActive = true
		return status, detail, nil

	case "inactive":
		reply, err := s.resolveLeaveNode(ctx)
		if err != nil {
			return "", "", err
		}
		if reply.Ambiguous || len(reply.Matches) > 1 {
			return "", "", fmt.Errorf("server %s matches more than one Swarm node or registration; resolve the conflict before retrying leave", s.Opts.Server)
		}
		if len(reply.Matches) == 0 {
			return "", "", fmt.Errorf("server %s was not found in the Swarm or registration store; cannot verify leave cleanup", s.Opts.Server)
		}
		m := reply.Matches[0]
		if m.Agent {
			return "", "", fmt.Errorf("%s is the agent's server", s.Opts.Server)
		}
		if m.Role == "manager" {
			return "", "", fmt.Errorf("%s is a Swarm manager; demote it with docker node demote before leaving", s.Opts.Server)
		}
		if m.InSwarm && m.State != "down" {
			s.joinedNodeID = m.NodeID
			stillUpMsg := fmt.Sprintf("%s is still up in the Swarm but its SSH host is in no Swarm; check servers.%s.ssh", s.Opts.Server, s.Opts.Server)
			if _, err := waitForVerifiedNodeDownWithMessage(ctx, s, stillUpMsg); err != nil {
				s.joinedNodeID = ""
				return "", "", err
			}
		}
		s.joinedNodeID = m.NodeID
		s.leaveWorkerActive = false
		return status, detail, nil

	case "":
		if !f.Docker {
			return "", "", errors.New("cannot read this server's Swarm state; Docker is not installed")
		}
		if !f.DockerActive {
			return "", "", errors.New("cannot read this server's Swarm state; Docker is not running")
		}
		return "", "", errors.New("cannot read this server's Swarm state")

	case "pending", "locked", "error":
		return "", "", fmt.Errorf("cannot leave while this server's Swarm state is %s", f.SwarmState)

	default:
		return "", "", errors.New("cannot read this server's Swarm state")
	}
}

func leavePlacementStep(ctx context.Context, s *Session) (string, string, error) {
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
		placements, err := readAppliedPlacements(ctx, s.agentR, id, env.StateDir)
		if err != nil {
			return "", "", err
		}
		if apps != appsEmpty && len(placements.Apps) == 0 {
			return "", "", fmt.Errorf("could not verify applied placements for %s", id)
		}
		for _, r := range placements.Retained {
			if r.Server == s.Opts.Server {
				return "", "", fmt.Errorf("app %s/%s/%s kept its data on %s; remove its volumes or deploy it there first", env.Project, env.Environment, r.App, s.Opts.Server)
			}
		}
		for _, app := range placements.Apps {
			if app.HasData && !app.Pinned {
				return "", "", fmt.Errorf("app %s/%s/%s has data and names no server; set placement.server before draining a server", env.Project, env.Environment, app.App)
			}
			if slices.Contains(app.Servers, s.Opts.Server) {
				return "", "", fmt.Errorf("app %s/%s/%s is placed on %s; move it first", env.Project, env.Environment, app.App, s.Opts.Server)
			}
		}
	}
	return StatusOK, fmt.Sprintf("no app is placed on %s", s.Opts.Server), nil
}

func leaveDrainStep(ctx context.Context, s *Session) (string, string, error) {
	if !s.leaveWorkerActive {
		return StatusOK, "already left the Swarm", nil
	}
	login := s.agentLogin.User
	if !ValidLogin(login) {
		return "", "", errors.New("could not determine the SSH login for draining this server")
	}
	baseCmd := shellQuote(binPath) + " agent server-op drain " + shellQuote(s.Opts.Server) + " " + shellQuote(login)
	realScript := "# server drain\nexec setpriv --reuid=kedgr --regid=kedgr --init-groups " + baseCmd + " </dev/null\n"
	if s.DryRun {
		s.Log.Would(realScript)
		dryScript := "# server drain\nexec setpriv --reuid=kedgr --regid=kedgr --init-groups " + baseCmd + " --dry-run </dev/null\n"
		res, err := s.agentR.Run(ctx, dryScript, nil)
		if err != nil {
			return "", "", err
		}
		if res.Code != 0 {
			return "", "", errors.New(failureText(res))
		}
		detail := strings.TrimSpace(string(res.Stdout))
		if detail == "" {
			detail = "would drain " + s.Opts.Server
		}
		return StatusWouldChange, detail, nil
	}
	res, err := s.agentR.Run(ctx, realScript, nil)
	if err != nil {
		return "", "", err
	}
	if res.Code != 0 {
		return "", "", errors.New(failureText(res))
	}
	detail := strings.TrimSpace(string(res.Stdout))
	if detail == "" {
		detail = "drained " + s.Opts.Server
	}
	return StatusChanged, detail, nil
}

func leaveSwarmStep(ctx context.Context, s *Session) (string, string, error) {
	if !s.leaveWorkerActive {
		return StatusOK, "not in a Swarm", nil
	}
	script := shellQuote(binPath) + " agent swarm-leave"
	if s.DryRun {
		s.Log.Would(script)
		return StatusWouldChange, "would leave the Swarm", nil
	}
	res, err := s.R.Run(ctx, script, nil)
	if err != nil || res.Code != 0 {
		return "", "", preserveTransport(err, "could not leave the Swarm")
	}
	return StatusChanged, "left the Swarm", nil
}

func leaveNodeStep(ctx context.Context, s *Session) (string, string, error) {
	box, err := probeNodeBox(ctx, s.R)
	if err != nil {
		return "", "", err
	}
	if !box.active && !box.enabled {
		return StatusOK, "kedgr-node is stopped and disabled", nil
	}
	script := "systemctl disable --now " + nodeUnitName + " 2>&1"
	if s.DryRun {
		s.Log.Would(script)
		return StatusWouldChange, "would disable and stop kedgr-node", nil
	}
	if _, err := s.changeMerged(ctx, "stopping "+nodeUnitName, script); err != nil {
		return "", "", err
	}
	return StatusChanged, "disabled and stopped kedgr-node", nil
}

func leaveUnregisterStep(ctx context.Context, s *Session) (string, string, error) {
	if s.joinedNodeID == "" {
		return StatusOK, "not registered", nil
	}
	regDigest, err := readServerDigest(ctx, s.agentR, s.joinedNodeID)
	if err != nil {
		return "", "", err
	}
	if regDigest == "" {
		return StatusOK, "not registered", nil
	}
	if s.DryRun {
		return StatusWouldChange, "would unregister " + s.Opts.Server, nil
	}
	if err := UnregisterServer(ctx, s.agentR, s.joinedNodeID); err != nil {
		return "", "", err
	}
	return StatusChanged, "unregistered " + s.Opts.Server, nil
}

func leaveRemoveStep(ctx context.Context, s *Session) (string, string, error) {
	if s.joinedNodeID == "" {
		return StatusOK, s.Opts.Server + " is already removed from the Swarm", nil
	}
	present, err := managerHasNode(ctx, s.agentR, s.joinedNodeID)
	if err != nil {
		return "", "", err
	}
	if !present {
		return StatusOK, s.Opts.Server + " is already removed from the Swarm", nil
	}
	login := s.agentLogin.User
	if !ValidLogin(login) {
		return "", "", errors.New("could not determine the SSH login for removing this server")
	}
	cmd := shellQuote(binPath) + " agent server-op remove " + shellQuote(s.Opts.Server) + " " + shellQuote(login)
	script := "# server remove\nexec setpriv --reuid=kedgr --regid=kedgr --init-groups " + cmd + " </dev/null\n"
	if s.DryRun {
		s.Log.Would(script)
		return StatusWouldChange, "would remove " + s.Opts.Server + " from the Swarm", nil
	}
	// Re-verify before calling server-op remove that NAME still resolves uniquely to the verified node ID,
	// waiting briefly for the manager to mark the departed worker down after swarm-leave.
	present, err = waitForVerifiedNodeDown(ctx, s)
	if err != nil {
		return "", "", err
	}
	if !present {
		return StatusOK, s.Opts.Server + " is already removed from the Swarm", nil
	}
	res, err := s.agentR.Run(ctx, script, nil)
	if err != nil {
		return "", "", err
	}
	if res.Code != 0 {
		return "", "", errors.New(failureText(res))
	}
	if line := strings.TrimSpace(string(res.Stdout)); strings.HasPrefix(line, "removed "+s.Opts.Server+" node ") {
		removedID := strings.TrimPrefix(line, "removed "+s.Opts.Server+" node ")
		if removedID != s.joinedNodeID {
			return "", "", fmt.Errorf("server %s resolved to an unexpected Swarm node during removal", s.Opts.Server)
		}
	}
	return StatusChanged, "removed " + s.Opts.Server + " from the Swarm", nil
}

func waitForVerifiedNodeDown(ctx context.Context, s *Session) (bool, error) {
	timeoutMsg := fmt.Sprintf("the Swarm manager did not mark %s down after leaving; retry setup --leave once it marks it down", s.Opts.Server)
	return waitForVerifiedNodeDownWithMessage(ctx, s, timeoutMsg)
}

func waitForVerifiedNodeDownWithMessage(ctx context.Context, s *Session, timeoutMsg string) (bool, error) {
	deadline := time.Now().Add(leaveDownTimeout)
	for {
		reply, err := s.resolveLeaveNode(ctx)
		if err != nil {
			return false, err
		}
		var swarmMatches []swarmjoin.NodeResolveMatch
		for _, m := range reply.Matches {
			if m.InSwarm {
				swarmMatches = append(swarmMatches, m)
			}
		}
		if !reply.Ambiguous && len(swarmMatches) == 0 {
			return false, nil
		}
		if reply.Ambiguous || len(swarmMatches) != 1 || swarmMatches[0].NodeID != s.joinedNodeID {
			return false, fmt.Errorf("server %s no longer resolves to its verified Swarm node", s.Opts.Server)
		}
		if swarmMatches[0].State == "down" {
			return true, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false, errors.New(timeoutMsg)
		}
		wait := min(remaining, leaveDownInterval)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, ctx.Err()
		case <-timer.C:
		}
	}
}
