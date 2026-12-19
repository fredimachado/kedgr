package agent

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

const (
	readTimeout           = 5 * time.Second  // shared read context for legacy read routes
	doctorIngressTimeout  = 10 * time.Second // TunnelHealth during doctor
	doctorComposeTimeout  = 5 * time.Second  // Compose version during doctor
	doctorPeerTimeout     = 5 * time.Second  // one peer probe during doctor
	doctorLogTimeout      = 10 * time.Second // compose log check during doctor
	doctorServersTimeout  = 5 * time.Second  // cluster servers check during doctor
	doctorVersionsTimeout = 5 * time.Second  // docker_versions check during doctor (own deadline after servers)
	doctorResponseMargin  = 5 * time.Second  // connection and report delivery

	// DoctorRequestTimeout is the CLI's HTTP budget for doctor: the agent's check budgets plus time to deliver the report.
	DoctorRequestTimeout = readTimeout +
		max(doctorIngressTimeout+doctorComposeTimeout, credentialDoctorTimeout) +
		doctorPeerTimeout + driftTimeout + doctorLogTimeout +
		hostDoctorTimeout + doctorServersTimeout + doctorVersionsTimeout + doctorResponseMargin
)

// doctorNetwork returns the shared network the doctor checks: the configured one, else the network of the environment's
// settings. It returns false when neither is known, as on a fresh agent before its first deploy.
func doctorNetwork(ctx context.Context, c Config, deployment *deploy.Controller) (string, bool) {
	if c.Network != "" {
		return c.Network, true
	}
	if deployment == nil || deployment.Store == nil {
		return "", false
	}
	m, err := settingsManifest(ctx, deployment.Store)
	if err != nil {
		return "", false
	}
	return m.NetworkName(c.Environment), true
}

// networkCheck reports whether the shared network exists as an attachable overlay of the swarm scope, which is the kind the
// apps join. Its detail is the name, and what is wrong with the network when it is not OK. An attachable overlay that is
// not encrypted warns on a cluster of more than one server (or when the node list cannot be read); one that the options
// do not classify warns on any cluster.
func networkCheck(ctx context.Context, e *engine.Engine, name string) api.Check {
	c := api.Check{Name: "network", Critical: true, Detail: name}
	if e == nil {
		c.Detail = name + ": unavailable"
		return c
	}
	n, err := e.Cluster().InspectNetwork(ctx, name)
	var status *engine.StatusError
	switch {
	case errors.As(err, &status) && status.Code == http.StatusNotFound:
		c.Detail = name + ": missing"
	case err != nil:
		c.Detail = name + ": unavailable"
	case n.Driver != "overlay" || n.Scope != "swarm" || !n.Attachable:
		c.Detail = name + ": not an attachable overlay"
	default:
		switch engine.OverlayEncryption(n.Options) {
		case engine.Encrypted:
			c.OK = true
		case engine.NotEncrypted:
			nodes, nerr := e.Cluster().Nodes(ctx)
			if nerr == nil && len(nodes) == 1 {
				c.OK = true
				break
			}
			c.Critical = false
			c.Detail = name + ": not encrypted; traffic between servers is readable on their network (user guide: Encrypt an existing shared network)"
		default: // EncryptionUnknown
			c.Critical = false
			c.Detail = name + ": could not tell whether it is encrypted"
		}
	}
	return c
}

// stateKeyCheck reports that a state key from before the last rotation is still on the server. It is not a failure: the key goes
// when the next state snapshot succeeds. There is no check for a state that holds only its one key.
func stateKeyCheck(s *state.Store) (api.Check, bool) {
	if !s.HasPreviousKey() {
		return api.Check{}, false
	}
	return api.Check{Name: "state_key", OK: true, Detail: "previous key kept until the next state snapshot succeeds"}, true
}

// memoryLimitCheck warns when Docker reports that it cannot limit memory, as on a Raspberry Pi whose firmware starts
// the kernel with cgroup_disable=memory: resources.memory is then not enforced. Docker always sends MemoryLimit, so
// an answer without it (nil) proves nothing and adds no row.
func memoryLimitCheck(limit *bool) (api.Check, bool) {
	if limit == nil || *limit {
		return api.Check{}, false
	}
	return api.Check{Name: "memory_limit", Detail: "Docker cannot limit memory on this server, so resources.memory is not enforced; turn on the kernel's memory cgroup (Step 1 of the user guide shows how on a Raspberry Pi)"}, true
}

// lockCheck reports the deploy lock: free, or held by its holder for its age, with the reason it was taken. A held lock is a
// state, not a failure, so the check is never critical. It never shows a token.
func lockCheck(ctx context.Context, s *state.Store, now time.Time) api.Check {
	c := api.Check{Name: "lock", OK: true, Detail: "free"}
	l, err := s.Lock(ctx)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		c.Detail = "unavailable"
	default:
		c.Detail = "held by " + l.Holder + " for " + api.HumanAge(now.Sub(l.Acquired))
		if l.Reason != "" {
			c.Detail += ": " + l.Reason
		}
	}
	return c
}

// ingressDoctorChecks returns the tunnel check while managed ingress is configured, and the ingress_access check while a
// hostname is meant to be protected. They run at once, each within doctorIngressTimeout, so Access adds nothing to the
// doctor's budget. The Access goroutine snapshots stored monitor check state before reading Cloudflare so a timeout
// still preserves an unresolved critical Access finding.
func ingressDoctorChecks(ctx context.Context, d *deploy.Controller) []api.Check {
	var access chan api.Check
	if accessExpected(ctx, d.Store) {
		access = make(chan api.Check, 1)
		go func() {
			actx, cancel := context.WithTimeout(ctx, doctorIngressTimeout)
			defer cancel()
			stored, err := d.Store.Checks(actx)
			if err != nil {
				stored = nil
			}
			access <- accessDoctorCheck(accessResult(d.AccessHealth(actx)), stored)
		}()
	}
	var out []api.Check
	tctx, cancel := context.WithTimeout(ctx, doctorIngressTimeout)
	configured, status := d.TunnelHealth(tctx)
	cancel()
	if configured {
		out = append(out, api.Check{Name: "ingress_tunnel", OK: status == "healthy", Detail: status})
	}
	if access != nil {
		out = append(out, <-access)
	}
	return out
}

// accessDoctorCheck is the doctor's form of the ingress_access result. A fresh confirmed result wins. When the doctor
// cannot check Access (unknown), an unresolved critical ingress_access finding or incident from stored monitor state
// keeps the check critical so doctor fails; otherwise an unknown result warns.
func accessDoctorCheck(r monitor.Result, stored []state.CheckState) api.Check {
	check := api.Check{Name: accessCheckName, OK: r.State == monitor.OK, Critical: r.State != monitor.Unknown, Detail: r.Detail}
	if r.State != monitor.Unknown {
		return check
	}
	for _, prior := range stored {
		if prior.Name != accessCheckName {
			continue
		}
		switch {
		case prior.State == monitor.Critical && prior.Detail != "":
			check.Critical = true
			check.Detail = r.Detail + ". Last confirmed Access failure: " + prior.Detail
		case prior.State == monitor.Critical ||
			prior.State == monitor.Unknown && prior.Incident.State == monitor.Critical:
			check.Critical = true
			check.Detail = r.Detail + ". The monitor has an unresolved critical Access incident. Earlier details are unavailable."
		}
		break
	}
	return check
}
