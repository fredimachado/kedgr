package agent

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/metrics"
	"kedgr/internal/monitor"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

// The cluster store's owner, as the state package defines it.
const (
	ClusterProject     = state.ClusterProject
	ClusterEnvironment = state.ClusterEnvironment
)

// Cluster owns the agent's server state and alert configuration.
type Cluster struct {
	store         *state.Store
	alerts        *ClusterAlerts
	alertConfig   Config
	hostname      string
	hosted        []string // project/environment of each hosted environment, sorted
	shared        Shared
	samples       monitor.Samples
	faults        *hostFaults
	root          string
	mu            sync.Mutex
	remoteRoots   map[string]string
	mon           *monitor.Monitor
	trivySnapshot func() trivy.Checkpoint
	cancel        context.CancelFunc
	done          chan struct{}
}

// OpenCluster opens and claims the server state of a validated file.
func OpenCluster(sh Shared, f File) (*Cluster, error) {
	hostname, err := f.serverName(sh.hostname)
	if err != nil {
		return nil, startupError{public: "cannot read server hostname", cause: err}
	}
	s, err := state.Open(f.Cluster.StateDir, f.Cluster.KeyFile, ClusterEnvironment)
	if err != nil {
		return nil, startupError{public: "cannot open cluster state", cause: err}
	}
	cluster := &Cluster{
		store: s, alerts: f.Cluster.Alerts, alertConfig: Config{TelegramAPIURL: f.TelegramAPIURL, Listen: f.Listen}, hostname: hostname, hosted: hostedNames(f.Environments), shared: sh, faults: newHostFaults(hostFiles),
	}
	if sh.Collector != nil {
		cluster.samples = sh.Collector.Latest
	}
	if err := s.Claim(context.Background(), ClusterProject); err != nil {
		cluster.Close()
		return nil, startupError{public: "cannot claim cluster state", cause: err}
	}
	return cluster, nil
}

// ChannelChecks reports whether the server can use each configured alert channel.
func (c *Cluster) ChannelChecks(ctx context.Context) []api.Check {
	if c.alerts == nil || c.alerts.Telegram == nil && c.alerts.Webhook == nil {
		return []api.Check{{Name: "cluster_alerts", Detail: "no cluster alert channel: host problems alert nobody; run kedgr setup --cluster-alerts FILE"}}
	}
	checks := make([]api.Check, 0, 2)
	for _, channel := range c.publicAlertChannels(ctx) {
		detail := channel.okDetail
		if channel.err != nil {
			detail = channel.err.Error()
		}
		checks = append(checks, api.Check{Name: "cluster_" + channel.name, OK: channel.err == nil, Detail: detail})
	}
	return checks
}

// publicAlertChannels keeps server credential names out of the environment's read API and monitor detail.
func (c *Cluster) publicAlertChannels(ctx context.Context) []alertChannel {
	channels := alertChannels(ctx, c.alertConfig, c.store, c.alerts.manifestAlerts())
	for i := range channels {
		var named namedAlertCredentialError
		if errors.As(channels[i].err, &named) {
			channels[i].err = errors.New(named.public)
		}
	}
	return channels
}

type clusterCheckRow = api.ClusterCheckState

// CheckRows returns the persisted cluster checks, in name order.
func (c *Cluster) CheckRows(ctx context.Context) ([]clusterCheckRow, error) {
	rows, err := c.store.Checks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]clusterCheckRow, 0, len(rows))
	for _, row := range rows {
		server := clusterCheckServer(row.Name, c.hostname)
		out = append(out, clusterCheckRow{Server: server, Name: row.Name, State: row.State, Detail: row.Detail, Since: row.Since})
	}
	return out, nil
}

// Start runs the server monitor until the host shuts down.
func (c *Cluster) Start(ctx context.Context) {
	if c == nil || c.done != nil {
		return
	}
	ctx, c.cancel = context.WithCancel(logctx.With(ctx, c.shared.Log))
	c.done = make(chan struct{})
	c.mon = &monitor.Monitor{
		Server:    c.hostname,
		ServerFor: func(name string) string { return clusterCheckServer(name, c.hostname) },
		Hosted:    c.hosted,
		Store:     c.store,
		CheckSet:  c.checkSet,
		Notifier:  c.notifier,
		Log:       infoSink(c.shared.Log),
	}
	go func() {
		defer close(c.done)
		var voltage sync.WaitGroup
		defer voltage.Wait()
		if c.faults != nil && c.faults.alarm != "" {
			voltage.Go(func() { c.faults.watchVoltage(ctx, hostFiles, c.faults.alarm) })
		}
		c.mon.Run(ctx)
	}()
}

func (c *Cluster) checks(ctx context.Context) []monitor.Check {
	out, _ := c.checkSet(ctx)
	return out
}

func (c *Cluster) checkSet(ctx context.Context) ([]monitor.Check, bool) {
	samples := c.samples
	if samples == nil {
		samples = func() (metrics.Sample, bool) { return metrics.Sample{}, false }
	}
	sample, ok := samples()
	if !ok && c.samples != nil {
		return nil, false // The monitor retries once the collector can name the disks.
	}
	var mounts []string
	for _, mount := range sample.Host.Mounts {
		mounts = append(mounts, mount.Path)
	}
	root := c.dockerDataRoot(ctx)
	holder := monitor.MountFor(root, mounts)
	var out []monitor.Check
	for _, path := range monitor.DiskMounts(sample.Host.Mounts, root) {
		out = append(out, monitor.DiskCheck(samples, path, path == holder))
	}
	// Once Docker reports its data root, its mount's disk check carries the Docker label.
	if root == "" {
		out = append(out, monitor.DockerDiskCheck(samples, ""))
	}
	out = append(out, monitor.MemoryCheck(samples))
	var accepted acceptedPortsReader
	if c.store != nil {
		accepted = c.store.AcceptedPublicPorts
	}
	out = append(out, hostChecks(c.shared.Engine, c.alertConfig.Listen, accepted, c.faults)...)
	multi, complete := c.clusterMultiServerChecks(ctx)
	out = append(out, multi...)
	trivyChecks, trivyComplete := c.trivyChecks()
	out = append(out, trivyChecks...)
	complete = complete && trivyComplete
	if c.alerts != nil {
		for _, channel := range c.publicAlertChannels(ctx) {
			out = append(out, monitor.AlertSecretCheck(channel.name, func(ctx context.Context) (bool, string) {
				return alertChannelStatus(c.publicAlertChannels(ctx), channel.name)
			}))
		}
	}
	return out, complete
}

// ReadServers reads the servers registered in the cluster store, for engine.New: each one's Swarm node ID, address and
// node token. It reads the store without opening it as its owner, before OpenCluster does. A cluster store that does not
// exist yet, on the agent's first start, or that nobody has claimed, has none.
func ReadServers(ctx context.Context, c ClusterConfig) ([]engine.Remote, error) {
	if _, err := os.Stat(filepath.Join(c.StateDir, "state.db")); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	key, err := state.ReadSettledKey(c.KeyFile)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	servers, err := state.ReadRegisteredServers(ctx, c.StateDir, key)
	if errors.Is(err, state.ErrNoOwner) {
		// Only the cluster's owner registers servers, so a store nobody claimed yet has none; OpenCluster claims it next.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	remotes := make([]engine.Remote, len(servers))
	for i, s := range servers {
		remotes[i] = engine.Remote{NodeID: s.NodeID, Address: s.Address, Token: s.Token}
	}
	return remotes, nil
}

// WriteClusterSecret is the setup credential writer. The service must be stopped to release the store.
func WriteClusterSecret(ctx context.Context, c ClusterConfig, name string, value []byte) error {
	if _, err := os.Stat(filepath.Join(c.StateDir, "state.db")); err != nil {
		return err
	}
	s, err := state.Open(c.StateDir, c.KeyFile, ClusterEnvironment)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck // The secret write or owner check determines the result; close releases the owner lock.
	if err := s.CheckOwner(ctx, ClusterProject); err != nil {
		return err
	}
	return s.PutSecret(ctx, state.Actor{ID: "setup", Name: "setup"}, state.SecretInfo{Name: name}, value)
}

// RegisterServer is the server-register writer: it registers the server with its node token in the cluster store. The
// service must be stopped to release the store.
func RegisterServer(ctx context.Context, c ClusterConfig, nodeID string, address netip.AddrPort, token []byte) error {
	return withClusterStore(ctx, c, func(s *state.Store) error { return s.PutServer(ctx, nodeID, address, token) })
}

// UnregisterServer is the server-unregister writer: it removes the server's registration, and succeeds when there is
// none. The service must be stopped to release the store.
func UnregisterServer(ctx context.Context, c ClusterConfig, nodeID string) error {
	return withClusterStore(ctx, c, func(s *state.Store) error {
		if err := s.DeleteServer(ctx, nodeID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return nil
	})
}

// withClusterStore runs write on the cluster store of a stopped agent, once the store is the cluster's.
func withClusterStore(ctx context.Context, c ClusterConfig, write func(*state.Store) error) error {
	if _, err := os.Stat(filepath.Join(c.StateDir, "state.db")); err != nil {
		return err
	}
	s, err := state.Open(c.StateDir, c.KeyFile, ClusterEnvironment)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck // The write or owner check determines the result; close releases the owner lock.
	if err := s.CheckOwner(ctx, ClusterProject); err != nil {
		return err
	}
	return write(s)
}

func (c *Cluster) dockerDataRoot(ctx context.Context) string {
	if c.root != "" || c.shared.Engine == nil {
		return c.root
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := agentHost(c.shared.Engine)
	if err != nil {
		return c.root
	}
	if info, err := h.Info(dctx); err == nil {
		c.root = info.DockerRootDir
	}
	return c.root
}

func (c *Cluster) notifier(ctx context.Context) (monitor.Notifier, time.Duration, error) {
	if c.alerts == nil {
		return nil, 0, nil
	}
	alerts := c.alerts.manifestAlerts()
	notifiers := alertNotifiers(ctx, c.alertConfig, c.store, alerts)
	if len(notifiers) == 0 {
		return nil, 0, nil
	}
	return notifiers, alerts.ReminderInterval(), nil
}

func (c *Cluster) kickTrivy() {
	if c == nil || c.mon == nil {
		return
	}
	c.mon.Kick("trivy:")
}

func (c *Cluster) acceptPublicPorts(ctx context.Context) (api.AcceptedPublicPorts, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ports, missing := readPublicPorts(ctx, c.shared.Engine).exposed()
	if len(missing) > 0 || ctx.Err() != nil {
		return api.AcceptedPublicPorts{}, api.NewError(503, "public_ports_unavailable", "cannot read all public ports; acceptance unchanged", ctx.Err())
	}
	result := api.AcceptedPublicPorts{Server: c.hostname, Accepted: make([]string, 0, len(ports))}
	keys := make([]string, 0, len(ports))
	for _, port := range ports {
		keys = append(keys, port.key())
		result.Accepted = append(result.Accepted, portLine(port, agentPortOf(c.alertConfig.Listen)))
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	if err := c.store.ReplaceAcceptedPublicPorts(ctx, keys); err != nil {
		return api.AcceptedPublicPorts{}, api.NewError(503, "state_unavailable", "cannot save accepted public ports", err)
	}
	if c.mon != nil {
		c.mon.Kick("public_ports")
	}
	return result, nil
}

// Close stops the monitor before releasing its store.
func (c *Cluster) Close() {
	if c != nil {
		if c.done != nil {
			c.cancel()
			<-c.done
		}
		_ = c.store.Close() //nolint:errcheck // Shutdown has joined the worker and no caller can use the store.
	}
}

// hostedNames returns project/environment of each hosted environment, sorted by
// Project then Environment (not by the joined string).
func hostedNames(envs []Hosted) []string {
	ids := make([]scope.ID, 0, len(envs))
	for _, h := range envs {
		ids = append(ids, scope.ID{Project: h.Project, Environment: h.Environment})
	}
	slices.SortFunc(ids, func(a, b scope.ID) int {
		if n := strings.Compare(a.Project, b.Project); n != 0 {
			return n
		}
		return strings.Compare(a.Environment, b.Environment)
	})
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}
