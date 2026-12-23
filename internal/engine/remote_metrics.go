package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"kedgr/internal/metrics"
	"kedgr/internal/nodeproto"
)

// ServerMetrics is what a metrics.Collector of one registered server reads: its host sample and its containers.
type ServerMetrics struct {
	Host   metrics.HostReader
	Docker metrics.DockerReader
}

// RemoteMetrics is the metrics sources of each registered server, by Swarm node ID. Each sample asks the node for its
// hello first, as Host does: a node that does not answer, refuses the token, or answers as another node gives the zero
// host sample and a Docker error, and is read again at the next sample.
func (hs *Hosts) RemoteMetrics() map[string]ServerMetrics {
	out := make(map[string]ServerMetrics, len(hs.remotes))
	for nodeID, d := range hs.remotes {
		m := remoteMetrics{hs: hs, nodeID: nodeID, d: d}
		out[nodeID] = ServerMetrics{Host: remoteHostReader{m}, Docker: m}
	}
	return out
}

// errServerUnavailable is a registered server's Docker read that its node's hello refused.
var errServerUnavailable = errors.New("registered server unavailable")

// remoteMetrics reads one registered server's containers and their stats through its node.
type remoteMetrics struct {
	hs     *Hosts
	nodeID string
	d      *daemon
}

func (m remoteMetrics) Containers(ctx context.Context) ([]metrics.ContainerRef, error) {
	if _, fault := m.hs.Resolver().hello(ctx, m.nodeID, m.d); fault != 0 {
		return nil, errServerUnavailable
	}
	return m.d.Containers(ctx)
}

// Stats follows Containers within one sample, which already asked for the hello.
func (m remoteMetrics) Stats(ctx context.Context, id string) (metrics.RawContainer, error) {
	return m.d.Stats(ctx, id)
}

// remoteHostReader reads a registered server's host sample from its node's HostPath. A failed read is the zero
// metrics.Host, as the agent's own reader answers when it cannot read.
type remoteHostReader struct{ remoteMetrics }

func (r remoteHostReader) Read(ctx context.Context) metrics.Host {
	if _, fault := r.hs.Resolver().hello(ctx, r.nodeID, r.d); fault != 0 {
		return metrics.Host{}
	}
	resp, _, err := r.d.sendRequest(ctx, nodeproto.HostPath[1:], http.MethodGet, "", nil, nil, clientDeadline)
	if err != nil {
		return metrics.Host{}
	}
	defer resp.Body.Close() //nolint:errcheck // The decode determines the result.
	var h metrics.Host
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, maxDockerResponse)).Decode(&h) != nil {
		return metrics.Host{}
	}
	return h
}
