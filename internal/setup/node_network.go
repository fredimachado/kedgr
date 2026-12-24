package setup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"kedgr/internal/engine"
)

const (
	overlayCheckInterval = time.Second
	overlayCheckTimeout  = 30 * time.Second
	// overlayCheckLock makes dials on the agent's server take turns: setup runs that join different servers all dial
	// from there under one container name, and a dial first removes the container of that name.
	overlayCheckLock = "/run/kedgr-overlay-check.lock"
)

// nodeNetworkStep proves that one TCP connection crosses the shared overlay network between this server and the agent's
// server. It runs right after swarm and before label, skipping servers whose Swarm availability is drain or pause.
func nodeNetworkStep(ctx context.Context, s *Session) (status, detail string, err error) {
	defer func() {
		if err != nil && s.swarmRotateFailed {
			err = fmt.Errorf("%w"+pendingRotationSuffix, err)
		}
	}()
	if s.DryRun && s.joinedNodeID == "" {
		return StatusSkipped, fmt.Sprintf("would check that %s carries traffic to %s", s.Opts.Network, s.Opts.AgentServer), nil
	}
	avail, err := readNodeAvailability(ctx, s.agentR, s.joinedNodeID, s.Opts.AgentServer)
	if err != nil {
		return "", "", err
	}
	switch avail {
	case "drain":
		return StatusSkipped, "this server is drained, so no traffic check can run on it: activate it with kedgr server activate, then run setup again", nil
	case "pause":
		return StatusSkipped, "this server is paused, so no traffic check can run on it: Kedgr does not pause servers, so set it active again with Docker on a manager, then run setup again", nil
	case "active":
	default:
		return "", "", fmt.Errorf("could not read this server's availability on %s", s.Opts.AgentServer)
	}
	if s.DryRun {
		return StatusSkipped, fmt.Sprintf("would check that %s carries traffic to %s", s.Opts.Network, s.Opts.AgentServer), nil
	}

	helper := shellQuote(s.helperBin())
	stopScript := helper + " agent overlay-check stop"
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), nodeRecoveryTimeout)
		defer cancel()
		res, stopErr := s.R.Run(stopCtx, stopScript, nil)
		if err == nil && (stopErr != nil || res.Code != 0) {
			status, detail = "", ""
			err = preserveTransport(stopErr, "could not remove the traffic check's container on this server")
		}
	}()

	listenRes, err := s.R.Run(ctx, helper+" agent overlay-check listen "+shellQuote(s.Opts.Network), nil)
	if err != nil {
		return "", "", preserveTransport(err, "could not start the traffic check on this server")
	}
	if listenRes.Code != 0 {
		return "", "", errors.New("could not start the traffic check on this server")
	}
	addr, ok := parseOverlayCheckAddr(listenRes.Stdout)
	if !ok {
		return "", "", errors.New("could not read the traffic check's address on this server")
	}

	// The shell holds the lock, not `flock FILE COMMAND`, which exits 69 instead of 127 for a missing binary. The dial
	// inherits the descriptor, so the lock lasts until the dial ends even when the SSH connection drops first.
	dialScript := "exec 9>" + overlayCheckLock + "\nflock 9 || exit 3\n" +
		shellQuote(binPath) + " agent overlay-check dial " + shellQuote(s.Opts.Network) + " " + shellQuote(addr.String())
	dialCtx, cancelDial := context.WithTimeout(ctx, overlayCheckTimeout)
	defer cancelDial()
	deadline, _ := dialCtx.Deadline()
	var sawNoAnswer bool
	timeoutErr := func() error {
		if sawNoAnswer {
			return overlayNoTrafficError(s)
		}
		return fmt.Errorf("could not run the traffic check on %s", s.Opts.AgentServer)
	}
	for {
		if dialCtx.Err() != nil {
			if ctx.Err() != nil {
				return "", "", ctx.Err()
			}
			return "", "", timeoutErr()
		}
		res, dialErr := s.agentR.Run(dialCtx, dialScript, nil)
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if dialCtx.Err() != nil {
			return "", "", timeoutErr()
		}
		if dialErr != nil {
			return "", "", preserveTransport(dialErr, fmt.Sprintf("could not run the traffic check on %s", s.Opts.AgentServer))
		}
		switch res.Code {
		case 0:
			okDetail := fmt.Sprintf("%s carries traffic to %s", s.Opts.Network, s.Opts.AgentServer)
			if s.agentFacts != nil && s.agentFacts.NetworkEncryption() == engine.Encrypted {
				okDetail += " (encrypted)"
			}
			return StatusOK, okDetail, nil
		case 1:
			sawNoAnswer = true
		case 2, 127:
			return "", "", errors.New("the agent's server runs a kedgr without the traffic check; set up the agent's server first")
		default:
			return "", "", fmt.Errorf("could not run the traffic check on %s", s.Opts.AgentServer)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return "", "", timeoutErr()
		}
		wait := min(overlayCheckInterval, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-dialCtx.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return "", "", ctx.Err()
			}
			return "", "", timeoutErr()
		case <-timer.C:
		}
	}
}

func readNodeAvailability(ctx context.Context, r Runner, nodeID, agentServer string) (string, error) {
	if nodeID == "" {
		return "", fmt.Errorf("could not read this server's availability on %s", agentServer)
	}
	res, err := r.Run(ctx, "docker node inspect -f '{{.Spec.Availability}}' "+shellQuote(nodeID), nil)
	if err != nil {
		return "", preserveTransport(err, fmt.Sprintf("could not read this server's availability on %s", agentServer))
	}
	if res.Code != 0 {
		return "", fmt.Errorf("could not read this server's availability on %s", agentServer)
	}
	avail := strings.TrimSpace(string(res.Stdout))
	if avail != "active" && avail != "drain" && avail != "pause" {
		return "", fmt.Errorf("could not read this server's availability on %s", agentServer)
	}
	return avail, nil
}

func parseOverlayCheckAddr(stdout []byte) (netip.Addr, bool) {
	raw := strings.TrimSuffix(string(stdout), "\n")
	raw = strings.TrimSuffix(raw, "\r")
	if strings.ContainsAny(raw, "\r\n") {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" || !addr.Is4() || addr.IsUnspecified() {
		return netip.Addr{}, false
	}
	return addr, true
}

func overlayNoTrafficError(s *Session) error {
	var b strings.Builder
	fmt.Fprintf(&b, "no traffic crosses %s between this server and %s: ", s.Opts.Network, s.Opts.AgentServer)
	if s.buildMismatch != nil {
		fmt.Fprintf(&b, "this server runs Docker %s and %s runs Docker %s, so run the same Docker build on both servers; also ",
			s.buildMismatch.own, s.Opts.AgentServer, s.buildMismatch.agent)
	}
	if s.agentFacts != nil && s.agentFacts.NetworkEncryption() == engine.Encrypted {
		b.WriteString("allow ESP (IP protocol 50) and 4789/udp between the servers")
	} else {
		b.WriteString("allow 4789/udp between the servers")
	}
	if s.joinedSwarm {
		b.WriteString("; the server joined the Swarm but has no labels yet, so only roles without a server or labels can be placed on it")
	}
	return errors.New(b.String())
}
