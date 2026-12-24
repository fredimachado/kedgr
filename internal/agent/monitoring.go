package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/observation"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

type jobScheduleSighting struct {
	expression string
	timezone   string
	firstSeen  time.Time
}

// Monitoring runs the agent's health checks. The checks come from the running manifest and from the built-in
// conditions, and their states are stored in the agent's state. Monitoring needs state, so NewMonitoring returns nil
// without it.
type Monitoring struct {
	cfg    Config
	store  *state.Store
	engine *engine.Engine
	deploy *deploy.Controller
	watch  *monitor.RestartWatch
	down   *monitor.DownWatch
	mon    *monitor.Monitor
	// helper runs the service probes from the overlay network. It is never nil.
	helper *helperManager
	// composeContainers lists every container of a Compose app's project on the app's server, stopped ones included.
	composeContainers func(ctx context.Context, m manifest.Manifest, app string) ([]engine.ComposeContainer, error)
	// lastApp holds the restart and down checks of the last successful inventory, kept while Docker cannot be asked.
	lastApp []monitor.Check
	// downResumed is whether the down watch was given the stored incidents. That happens once per agent start: later, a role the
	// watch no longer has was removed on purpose, and its stored check may still be there.
	downResumed bool
	// read is the last inventory read, which the restart and down watches are shown again at each rebuild until the next read
	// is due. Only the monitor's goroutine uses it. readNow asks for the next rebuild to read the inventory: an event set it,
	// or the last read failed.
	read    *inventoryRead
	readNow atomic.Bool
	// seen is when each backup was first in the manifest, and now is the clock of the backup checks. stateSeen is the same for
	// the state backup.
	seen         backupSeen
	stateSeen    backupSeen
	jobSightings map[string]jobScheduleSighting
	now          func() time.Time
	// beat sends the heartbeat pings, and remembers when one was last accepted across the monitor's rebuilds of its checks.
	beat          *monitor.Heartbeat
	trivySnapshot func() trivy.Checkpoint
}

// NewMonitoring returns the monitoring of an agent with state, or nil for an agent without state. log receives
// operational messages, which never contain secrets.
func NewMonitoring(c Config, e *engine.Engine, d *deploy.Controller, log func(string)) *Monitoring {
	if d == nil || d.Store == nil {
		return nil
	}
	w := &Monitoring{cfg: c, store: d.Store, engine: e, deploy: d, watch: monitor.NewRestartWatch(nil), down: monitor.NewDownWatch(nil), helper: newHelperManager(c.ID(), e, log)}
	w.composeContainers = d.AppComposeContainers
	w.beat = &monitor.Heartbeat{Alive: w.dockerAnswers, Client: c.outboundHTTP()}
	w.mon = &monitor.Monitor{Project: c.Project, Env: c.Environment, Store: d.Store, Checks: w.checks, Notifier: w.notifier, Log: log}
	return w
}

// clock is the time of the backup checks.
func (w *Monitoring) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// dropHelper removes the overlay probe helper for a park. An environment without a helper has nothing to remove.
func (w *Monitoring) dropHelper(ctx context.Context) error {
	if w == nil || w.helper == nil || w.helper.host == nil {
		return nil
	}
	return w.helper.removeForHandoff(ctx)
}

// HelperImage returns the helper image of the agent's binary, importing it when Docker lacks it. The backup containers run
// from it, and it shares the import with the overlay helper.
func (w *Monitoring) HelperImage(ctx context.Context, host helperImageHost) (string, error) {
	if w == nil || w.helper == nil || w.helper.host == nil {
		return "", errors.New("helper image unavailable")
	}
	return w.helper.ImageOn(ctx, host)
}

// Reach is the deploy's check that a role's port answers on the shared network, which the overlay helper makes. It starts the
// helper when no service probe has.
func (w *Monitoring) Reach(ctx context.Context, network, host string, port int) error {
	return w.helper.Reach(ctx, network, host, port)
}

// Get is the deploy's HTTP readiness check of a role on the shared network, which the overlay helper makes.
func (w *Monitoring) Get(ctx context.Context, network, host string, port int, path string, status int) error {
	return w.helper.Get(ctx, network, host, port, path, status)
}

// Running reports whether the overlay helper runs already, for a deploy whose readiness check could not start one.
func (w *Monitoring) Running(ctx context.Context, network string) bool {
	return w.helper.Running(ctx, network)
}

// Run runs the monitor until ctx ends, and follows Docker's events to wake it early. It does nothing on a nil Monitoring.
func (w *Monitoring) Run(ctx context.Context) {
	if w == nil {
		return
	}
	// Subscribed before the monitor starts, so no event of its first rebuild is missed.
	events, stop := w.engine.Watch(func(engine.Event) bool { return true })
	defer stop()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		w.followEvents(ctx, events)
	}()
	defer wg.Wait()
	w.mon.Run(ctx)
}

// followEvents wakes the checks that an event of Docker concerns. An event only asks for an early read: the checks decide
// as before, and the periodic read stays the safety net for an event that never comes.
func (w *Monitoring) followEvents(ctx context.Context, events <-chan engine.Event) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if prefixes := eventPrefixes(ev); prefixes != nil {
				w.wakeChecks(prefixes...)
			}
		}
	}
}

func (w *Monitoring) wakeChecks(prefixes ...string) {
	w.readNow.Store(true)
	w.mon.Kick(prefixes...)
}

func (w *Monitoring) kickTrivy() {
	if w == nil || w.mon == nil {
		return
	}
	w.mon.Kick("vulnerabilities:")
}

// eventPrefixes names the checks an event wakes, by the start of their names, or nil when the event wakes none. A container
// that starts, restarts, dies, is killed for memory or changes health concerns its restart and down checks. A service that is updated or removed
// may also be a change made outside Kedgr, which the drift check reports. The resync, sent when the feed returns after a
// gap, wakes all of them.
func eventPrefixes(ev engine.Event) []string {
	switch {
	case ev.Resync():
		return []string{"restarts:", "down:", "drift:"}
	case ev.Type == "container" && (ev.Action == "start" || ev.Action == "restart" || ev.Action == "die" || ev.Action == "oom" || ev.Action == "health_status"):
		return []string{"restarts:", "down:"}
	case ev.Type == "service" && (ev.Action == "update" || ev.Action == "remove"):
		return []string{"restarts:", "down:", "drift:"}
	}
	return nil
}

// checks returns the checks that should run now. A nil result keeps the current checks
// while state or the manifest cannot be read.
func (w *Monitoring) checks(ctx context.Context) []monitor.Check {
	m, manifestErr := runningManifest(ctx, w.store)
	if manifestErr != nil && !errors.Is(manifestErr, sql.ErrNoRows) {
		return nil
	}
	st, ingressErr := w.store.Ingress(ctx)
	if ingressErr != nil && !errors.Is(ingressErr, sql.ErrNoRows) {
		return nil
	}
	var mp *manifest.Manifest
	if manifestErr == nil {
		mp = &m
	}
	var ingress *state.IngressState
	if ingressErr == nil {
		ingress = &st
	}
	w.maintainHelper(ctx, mp)
	out, builtinErr := w.builtins(ctx, ingressErr == nil, mp)
	if builtinErr != nil {
		return nil
	}
	out = append(out, w.credentialChecks(mp, ingress)...)
	driftChecks, driftErr := w.driftChecks(ctx)
	if driftErr != nil {
		return nil
	}
	out = append(out, driftChecks...)
	tokenChecks, tokenErr := w.tokenChecks(ctx)
	if tokenErr != nil {
		return nil
	}
	out = append(out, tokenChecks...)
	vulnerabilities, vulnerabilityErr := w.vulnerabilityChecks(ctx)
	if vulnerabilityErr != nil {
		return nil
	}
	out = append(out, vulnerabilities...)
	if mp != nil {
		checks, err := w.manifestChecks(ctx, *mp)
		if err != nil {
			return nil
		}
		out = append(out, checks...)
	}
	return out
}

// maintainHelper creates or repairs the overlay helper while the running manifest has a service probe, and removes it
// otherwise. The probes report the outcome, so nothing is returned.
func (w *Monitoring) maintainHelper(ctx context.Context, m *manifest.Manifest) {
	if m != nil && hasServiceProbe(m.Probes) {
		_ = w.helper.ensure(ctx, m.NetworkName(w.cfg.Environment)) //nolint:errcheck // Service probes report helper availability.
		return
	}
	_ = w.helper.remove(ctx) //nolint:errcheck // A later maintenance pass retries removal.
}

// hasServiceProbe reports whether any probe runs against a service name.
func hasServiceProbe(probes map[string]manifest.Probe) bool {
	for _, p := range probes {
		if p.Service != nil {
			return true
		}
	}
	return false
}

// builtins returns the environment's app, startup and managed tunnel checks, and the Access check while a hostname is meant
// to be protected. It returns the error of appChecks.
func (w *Monitoring) builtins(ctx context.Context, managed bool, m *manifest.Manifest) ([]monitor.Check, error) {
	app, err := w.appChecks(ctx, m)
	if err != nil {
		return nil, err
	}
	out := append([]monitor.Check{}, app...)
	if w.cfg.startupChecks != nil {
		for _, check := range w.cfg.startupChecks() {
			result := monitor.Result{State: monitor.OK, Detail: check.Detail}
			if !check.OK {
				result.State = monitor.Critical
			}
			out = append(out, monitor.NewFunc(check.Name, hostCheckInterval, 1, func(context.Context) monitor.Result {
				return result
			}))
		}
	}
	if managed {
		out = append(out, monitor.TunnelCheck(w.tunnelStatus))
	}
	if w.deploy != nil && accessExpected(ctx, w.store) {
		out = append(out, monitor.NewFunc(accessCheckName, accessCheckInterval, 1, w.accessStatus))
	}
	return out, nil
}

// manifestChecks returns the probes, the peer checks, and the alert configuration of the running manifest.
func (w *Monitoring) manifestChecks(ctx context.Context, m manifest.Manifest) ([]monitor.Check, error) {
	var out []monitor.Check
	sightings := make(map[string]jobScheduleSighting)
	jobChecks := make([]monitor.Check, 0, len(m.Jobs))
	for _, name := range slices.Sorted(maps.Keys(m.Jobs)) {
		expression := m.Jobs[name].Schedule
		if expression == "" {
			continue
		}
		sched, err := m.ParseSchedule(expression)
		if err != nil {
			return nil, err
		}
		zone := m.Location().String()
		sighting, ok := w.jobSightings[name]
		if !ok || sighting.expression != expression || sighting.timezone != zone {
			sighting = jobScheduleSighting{expression: expression, timezone: zone, firstSeen: w.clock()}
		}
		sightings[name] = sighting
		jobChecks = append(jobChecks, jobCheck(w.store, name, sched, sighting.firstSeen, w.clock))
	}
	for _, name := range slices.Sorted(maps.Keys(m.Probes)) {
		p := m.Probes[name]
		interval, timeout := p.Durations()
		failures := p.FailureLimit()
		switch {
		case p.HTTP != "":
			out = append(out, monitor.HTTPProbe("probe:"+name, p.HTTP, p.ExpectStatus, interval, timeout, failures, w.cfg.dial))
		case p.TCP != "":
			out = append(out, monitor.TCPProbe("probe:"+name, p.TCP, interval, timeout, failures, w.cfg.dial))
		default:
			out = append(out, w.serviceCheck(ctx, "probe:"+name, m, p, interval, timeout, failures))
		}
	}
	out = append(out, jobChecks...)
	for _, name := range slices.Sorted(maps.Keys(m.Backups)) {
		out = append(out, backupCheck(w.store, name, m.Backups[name], m.Location(), &w.seen, w.clock))
	}
	// The state backup is environment-wide, so the block is read whatever apps are deployed.
	if m.StateBackup != nil {
		out = append(out, stateBackupCheck(w.store, *m.StateBackup, m.Location(), &w.stateSeen, w.clock))
	}
	for _, name := range slices.Sorted(maps.Keys(m.Peers)) {
		out = append(out, monitor.PeerCheck("peer:"+name, m.Peers[name], w.cfg.dial))
	}
	if m.Alerts != nil {
		alerts := *m.Alerts
		for _, ch := range alertChannels(ctx, w.cfg, w.store, alerts) {
			out = append(out, monitor.AlertSecretCheck(ch.name, func(ctx context.Context) (bool, string) {
				return alertChannelStatus(alertChannels(ctx, w.cfg, w.store, alerts), ch.name)
			}))
		}
	}
	if m.Alerts != nil && m.Alerts.Heartbeat != nil {
		hb := *m.Alerts.Heartbeat
		out = append(out, w.beat.Check(hb.Every(), func(ctx context.Context) (string, error) {
			return urlSecret(ctx, w.store, "heartbeat", hb.URLSecret)
		}))
	}
	w.jobSightings = sightings
	return out, nil
}

// dockerAnswers reports whether Docker answers now. The heartbeat is sent only while it does.
func (w *Monitoring) dockerAnswers(ctx context.Context) bool {
	h, err := agentHost(w.engine)
	if err != nil {
		return false
	}
	dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err = h.Version(dctx)
	return err == nil
}

// serviceCheck returns the check of a probe against a service name. The name is resolved now; when it cannot be, the check
// reports unknown with the reason. Otherwise the probe runs in the overlay helper, as HTTP when the probe has a path.
func (w *Monitoring) serviceCheck(ctx context.Context, name string, m manifest.Manifest, p manifest.Probe, interval, timeout time.Duration, failures int) monitor.Check {
	s := *p.Service
	target, err := w.serviceTarget(ctx, m, s)
	if err != nil {
		detail := err.Error()
		return monitor.NewFunc(name, interval, failures, func(context.Context) monitor.Result {
			return monitor.Result{State: monitor.Unknown, Detail: detail}
		})
	}
	req := monitor.HelperProbe{Kind: monitor.KindTCP, Target: target + ":" + strconv.Itoa(s.Port), TimeoutMS: int(timeout / time.Millisecond)}
	if s.Path != "" {
		req.Kind, req.Path, req.Expect = monitor.KindHTTP, s.Path, p.ExpectStatus
	}
	return monitor.ServiceProbe(name, interval, failures, w.helper, req)
}

// serviceTarget returns the Swarm service of an image app's role, or a running Compose service container on the app's server,
// by its container name (<project>-<environment>-<app>-<service>-<n> by default, or container_name).
// An unreadable Compose container list makes the probe unknown.
func (w *Monitoring) serviceTarget(ctx context.Context, m manifest.Manifest, s manifest.ServiceProbe) (string, error) {
	app, ok := m.Apps[s.App]
	if !ok {
		return "", errors.New("probe target unknown: app not in the manifest")
	}
	switch app.Kind {
	case "image":
		role := s.Role
		if role == "" && len(app.Roles) == 1 {
			for r := range app.Roles {
				role = r
			}
		}
		if role == "" {
			return "", errors.New("probe target unknown: role not named")
		}
		if m.RoleUnits(s.App, role) > 1 {
			return s.App + "-" + role, nil
		}
		bindings, err := w.store.Bindings(ctx, s.App)
		if err != nil {
			return "", errors.New("probe target unknown: bindings unavailable")
		}
		for _, b := range bindings {
			if b.Role == role && b.Unit == 1 {
				return b.Name, nil
			}
		}
		// Not deployed yet (or unit 1 unbound): the name the deploy gives unit 1's Swarm service.
		return m.ServiceName(w.cfg.Environment, s.App, role), nil
	case "compose":
		project := m.ComposeProject(w.cfg.Environment, s.App)
		containers, err := w.composeContainers(ctx, m, s.App)
		if err != nil {
			return "", errors.New("probe target unknown: Compose services unavailable")
		}
		service := s.Role
		if service == "" {
			services := composeServiceNames(containers)
			if len(services) != 1 {
				return "", errors.New("probe target unknown: name the Compose service as role")
			}
			service = services[0]
		}
		if target, ok := deploy.ComposeTarget(containers, service); ok {
			return target.Name, nil
		}
		// Not deployed yet: the name Compose gives replica 1 by default.
		return deploy.ComposeDefaultTarget(project, service), nil
	}
	return "", errors.New("probe target unknown")
}

// composeServiceNames returns the sorted, distinct services that have a container in containers, one-off runs excepted.
func composeServiceNames(containers []engine.ComposeContainer) []string {
	names := map[string]bool{}
	for _, c := range containers {
		if !c.OneOff && c.Service != "" {
			names[c.Service] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// appChecks returns the restart check of every role of the apps Kedgr manages, and their down checks. Both are fed by the
// one inventory read here. While the inventory, the task list or the operation state cannot be read, the checks of the last
// good read keep running, and their results turn unknown as they age. While only the server of a Compose app cannot be read,
// the checks of that app stay, unknown, and the others are judged. An error means that neither a good read of this run nor the
// stored checks can say which app checks exist: a list without them would delete the stored ones with their open incidents.
func (w *Monitoring) appChecks(ctx context.Context, m *manifest.Manifest) ([]monitor.Check, error) {
	now := w.clock()
	if w.readDue(now) {
		read, err := w.readInventory(ctx, now)
		if err != nil {
			// Tried again at the next rebuild, not after the whole interval.
			w.readNow.Store(true)
			return w.previousAppChecks(ctx)
		}
		w.read = read
	}
	quiet, err := w.quietApps(ctx, m, now)
	if err != nil {
		return w.previousAppChecks(ctx)
	}
	downUnread, err := w.waitingApps(ctx, m)
	if err != nil {
		return w.previousAppChecks(ctx)
	}
	// The watches are shown the read again at each rebuild, with the read's own time: what changes between reads is the
	// manifest and which apps are quiet, and the age of the read is what makes the checks unknown once it is too old.
	managed := managedRestartApps(w.read.apps, m, w.cfg.Environment)
	unread := w.unreadComposeProjects(m)
	maps.Copy(downUnread, unread) // Of an app that is both, the server's reason is given.
	if !w.downResumed {
		stored, err := w.store.Checks(ctx)
		if err != nil {
			return w.previousAppChecks(ctx)
		}
		ended, err := w.store.LatestEvents(ctx, downQuietKinds, time.Time{})
		if err != nil {
			return w.previousAppChecks(ctx)
		}
		w.resumeDownIncidents(stored, ended, m)
		w.downResumed = true
	}
	w.watch.ObserveWithGaps(w.read.at, managed, w.read.failures, unread)
	w.down.ObserveWithGaps(w.read.at, downApps(managed, m, w.cfg.Environment), quiet, downUnread)
	out := append(w.watch.Checks(), w.down.Checks()...)
	if len(downUnread) > 0 {
		stored, err := w.store.Checks(ctx)
		if err != nil {
			return w.previousAppChecks(ctx)
		}
		out = append(out, unreadAppChecks(stored, out, unread, downUnread)...)
	}
	w.lastApp = out
	return out, nil
}

// resumeDownIncidents gives the down watch every Compose service of the manifest whose down check is stored with an open
// incident. After a restart of the agent no inventory names a service whose containers are gone, and its check would be deleted
// with the incident. The roles of an image app come from its bindings at every read, so one that is missing was removed on
// purpose. A project that has the name of an app of another kind, or of the ingress connector, which no manifest lists, is left
// out, because the stored name does not tell whose it is. ended has, by app, the last event of the operations of downQuietKinds.
// An incident that started before it is left out too: the running watch forgets a vanished service while its app is quiet.
func (w *Monitoring) resumeDownIncidents(stored []state.CheckState, ended map[string]time.Time, m *manifest.Manifest) {
	if m == nil {
		return
	}
	for name, app := range m.Apps {
		if app.Kind != "compose" {
			continue
		}
		ref := api.AppRef{Kind: "compose", Name: m.ComposeProject(w.cfg.Environment, name)}
		if other, ok := m.Apps[ref.Name]; ok && other.Kind != "compose" || ref.Name == manifest.ConnectorAppName {
			continue
		}
		for _, s := range stored {
			// An incident stays open while its check is unknown, so the state does not tell.
			if service, ok := strings.CutPrefix(s.Name, monitor.DownCheckName(ref, "")); ok && s.Incident.State != "" && !s.Incident.Started.Before(ended[name]) {
				w.down.Resume(ref, service)
			}
		}
	}
}

// unreadComposeProjects returns the Compose projects of the manifest whose server the last inventory read could not read, each
// with the reason. A Compose app runs on the one server its placement names, or on the agent's server without one.
func (w *Monitoring) unreadComposeProjects(m *manifest.Manifest) map[api.AppRef]string {
	unread := map[api.AppRef]string{}
	if m == nil {
		return unread
	}
	unavailable := func() string { return engine.ComposeInventoryUnavailable }
	for name, app := range m.Apps {
		if app.Kind != "compose" {
			continue
		}
		server := w.engine.Hosts().AgentServer()
		if on, ok := m.RoleWhere(name, "").(manifest.OnServer); ok {
			server = on.Server
		}
		reason := observation.Fold(w.read.coverage[server], func(struct{}) string { return "" }, unavailable, func(string) string { return unavailable() })
		if reason != "" {
			unread[api.AppRef{Kind: "compose", Name: m.ComposeProject(w.cfg.Environment, name)}] = reason
		}
	}
	return unread
}

// unreadAppChecks returns placeholders for the stored checks that live does not have: the restart checks of the apps in unread and
// the down checks of those in downUnread. After a restart of the agent the watches do not know the roles of an app that cannot be
// read, and a check left out would lose its stored state and its open incident.
func unreadAppChecks(stored []state.CheckState, live []monitor.Check, unread, downUnread map[api.AppRef]string) []monitor.Check {
	reasons := map[string]string{} // by the start of the names of an app's checks
	for ref, reason := range unread {
		reasons[monitor.RestartCheckName(ref, "")] = reason
	}
	for ref, reason := range downUnread {
		reasons[monitor.DownCheckName(ref, "")] = reason
	}
	have := map[string]bool{}
	for _, c := range live {
		have[c.Name()] = true
	}
	var out []monitor.Check
	for _, s := range stored {
		if have[s.Name] {
			continue
		}
		for prefix, reason := range reasons {
			if strings.HasPrefix(s.Name, prefix) {
				out = append(out, unknownAppCheck(s.Name, reason))
			}
		}
	}
	return out
}

// unknownAppCheck keeps the stored check name in place with an unknown result.
func unknownAppCheck(name, detail string) monitor.Check {
	return monitor.NewFunc(name, time.Minute, 1, func(context.Context) monitor.Result {
		return monitor.Result{State: monitor.Unknown, Detail: detail}
	})
}

// inventoryRead is one read of Docker for the restart and down checks: the apps, which servers they were read from, and the
// failed tasks of each role, at a time.
type inventoryRead struct {
	at       time.Time
	apps     []api.App
	coverage map[string]observation.Observation[struct{}] // by server name, as engine.WithAppCoverage records it
	failures map[string]int
}

// readDue reports whether the inventory is to be read at this rebuild: it has never been, an event or a failed read asked for
// it, or the last read is older than the cadence. The cadence is slow while Docker's events are flowing, because an event
// reads it sooner, and a minute while they are not.
func (w *Monitoring) readDue(now time.Time) bool {
	wanted := w.readNow.Swap(false)
	if w.read == nil || wanted {
		return true
	}
	every := monitor.InventoryFallbackEvery
	if w.engine.EventsLive() {
		every = monitor.InventoryEvery
	}
	return now.Sub(w.read.at) >= every
}

// readInventory reads the inventory and the task failures at now.
func (w *Monitoring) readInventory(ctx context.Context, now time.Time) (*inventoryRead, error) {
	coverage := map[string]observation.Observation[struct{}]{}
	apps, err := w.inventory(ctx, engine.WithAppCoverage(coverage))
	if err != nil {
		return nil, err
	}
	failures, err := w.taskFailures(ctx, now)
	if err != nil {
		return nil, err
	}
	return &inventoryRead{at: now, apps: apps, coverage: coverage, failures: failures}, nil
}

// previousAppChecks are the checks to keep while the inventory cannot be read: those of the last good read, or, after a
// restart of the agent, placeholders for the stored restart and down checks that report unknown.
func (w *Monitoring) previousAppChecks(ctx context.Context) ([]monitor.Check, error) {
	if len(w.lastApp) > 0 {
		return w.lastApp, nil
	}
	return w.staleAppChecks(ctx)
}

// managedRestartApps keeps the apps Kedgr manages: image apps, which appear in the inventory only through their bindings
// (the ingress connector among them), and Compose apps of the running manifest, matched by project name. Unmanaged
// Swarm services and Compose projects that no manifest names are left out.
func managedRestartApps(apps []api.App, m *manifest.Manifest, environment string) []api.App {
	projects := map[string]bool{}
	if m != nil {
		for name, a := range m.Apps {
			if a.Kind == "compose" {
				projects[m.ComposeProject(environment, name)] = true
			}
		}
	}
	var out []api.App
	for _, app := range apps {
		switch app.Ref.Kind {
		case "image":
			out = append(out, app)
		case "compose":
			if projects[app.Ref.Name] {
				out = append(out, app)
			}
		}
	}
	return out
}

// taskFailures counts, for every role bound to a Swarm service, the tasks that failed inside the restart window ending
// at now. The keys are monitor.RoleKey values.
func (w *Monitoring) taskFailures(ctx context.Context, now time.Time) (map[string]int, error) {
	bindings, err := w.store.Bindings(ctx, "")
	if err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	since := now.Add(-monitor.RestartWindow)
	out := make(map[string]int, len(bindings))
	for _, b := range bindings {
		tasks, err := w.engine.Cluster().ServiceTasks(tctx, b.ServiceID)
		if notFound(err) {
			// Docker lists no tasks of a service that is gone. Its down check reports that; the other roles are judged.
			continue
		}
		if err != nil {
			return nil, err
		}
		out[monitor.RoleKey(api.AppRef{Kind: "image", Name: b.App}, b.Role)] += engine.FailedTasksSince(tasks, since)
	}
	return out, nil
}

// staleAppChecks keeps the stored restart and down checks of an earlier run in place, unknown, when no inventory has been
// read since the agent started. Their stored states survive, so a restart does not send their alerts again.
func (w *Monitoring) staleAppChecks(ctx context.Context) ([]monitor.Check, error) {
	stored, err := w.store.Checks(ctx)
	if err != nil {
		return nil, err
	}
	var out []monitor.Check
	for _, s := range stored {
		if strings.HasPrefix(s.Name, "restarts:") || strings.HasPrefix(s.Name, "down:") {
			out = append(out, unknownAppCheck(s.Name, "Docker inventory unavailable"))
		}
	}
	return out, nil
}

// inventory returns the apps and their replicas, as the API shows them.
func (w *Monitoring) inventory(ctx context.Context, opts ...engine.AppsOption) ([]api.App, error) {
	if w.engine == nil {
		return nil, errors.New("Docker unavailable") //nolint:staticcheck // Docker is a proper name and the public wording is shared.
	}
	ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return appInventory(ictx, w.engine, w.deploy, opts...)
}

// tunnelStatus returns the managed tunnel's status as Cloudflare reports it.
func (w *Monitoring) tunnelStatus(ctx context.Context) string {
	if w.deploy == nil {
		return "unavailable"
	}
	_, status := w.deploy.TunnelHealth(ctx)
	return status
}

// accessCheckName is the check of the hostnames meant to be protected, in the doctor and the monitor. The monitor runs it
// as often as the tunnel check, and one confirmed failure alerts.
const (
	accessCheckName     = "ingress_access"
	accessCheckInterval = 2 * time.Minute
)

// accessExpected reports whether a persisted protection intent names an Access policy. The intent, not an application
// row, decides: a failed first protection leaves no application. State that cannot be read keeps the check, which then
// reports it as unknown.
func accessExpected(ctx context.Context, s *state.Store) bool {
	if s == nil {
		return false
	}
	intents, err := s.AccessIntents(ctx, "")
	return err != nil || slices.ContainsFunc(intents, func(i state.AccessIntent) bool { return i.Policy != "" })
}

// accessResult is the ingress_access result of AccessHealth's answer, shared by the doctor and the monitor. Confirmed
// missing protection is critical, even when the rest could not be checked, and names each hostname with its problems. A
// check that could not finish is unknown, so it never counts as a recovery.
func accessResult(rows []deploy.AccessHealth, err error) monitor.Result {
	if len(rows) == 0 {
		if err != nil {
			return monitor.Result{State: monitor.Unknown, Detail: err.Error()}
		}
		return monitor.Result{State: monitor.OK, Detail: "every published protected hostname has its Access application, policy and connector guard"}
	}
	var hosts []string
	problems := map[string][]string{}
	for _, r := range rows {
		if _, seen := problems[r.Hostname]; !seen {
			hosts = append(hosts, r.Hostname)
		}
		problems[r.Hostname] = append(problems[r.Hostname], r.Problem)
	}
	parts := make([]string, len(hosts))
	for i, h := range hosts {
		parts[i] = h + ": " + strings.Join(problems[h], ", ")
	}
	return monitor.Result{State: monitor.Critical, Detail: strings.Join(parts, "; ")}
}

// accessStatus checks the hostnames meant to be protected.
func (w *Monitoring) accessStatus(ctx context.Context) monitor.Result {
	return accessResult(w.deploy.AccessHealth(ctx))
}

// notifier is the monitor's alert sender. It returns nil when no alert channel is configured.
func (w *Monitoring) notifier(ctx context.Context) (monitor.Notifier, time.Duration, error) {
	m, err := settingsManifest(ctx, w.store)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, errAlertConfig
	}
	if m.Alerts == nil {
		return nil, 0, nil
	}
	notifiers := alertNotifiers(ctx, w.cfg, w.store, *m.Alerts)
	if len(notifiers) == 0 {
		return nil, 0, nil
	}
	return notifiers, m.Alerts.ReminderInterval(), nil
}

// monitoringChecks returns the doctor's non-critical checks of the running manifest: one per peer, one per alert channel for the
// secrets it needs, and the overlay helper when a service probe needs it. A peer's stored state is used when
// the monitor has one; otherwise the peer is asked now.
func monitoringChecks(ctx context.Context, c Config, s *state.Store, e *engine.Engine, environment string) []api.Check {
	m, err := runningManifest(ctx, s)
	if err != nil {
		return nil
	}
	stored, checksErr := s.Checks(ctx)
	if checksErr != nil {
		stored = nil
	}
	states := make(map[string]state.CheckState, len(stored))
	for _, c := range stored {
		states[c.Name] = c
	}
	peers := slices.Sorted(maps.Keys(m.Peers))
	out := make([]api.Check, len(peers))
	var wg sync.WaitGroup
	for i, name := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = peerDoctorCheck(ctx, name, m.Peers[name], states, c.dial)
		}()
	}
	wg.Wait()
	if m.Alerts != nil {
		for _, ch := range alertChannels(ctx, c, s, *m.Alerts) {
			ok, detail := alertChannelStatus(alertChannels(ctx, c, s, *m.Alerts), ch.name)
			out = append(out, api.Check{Name: ch.name, OK: ok, Detail: detail})
		}
	}
	// A backup's doctor check mirrors the state of its monitor check, so the doctor and the alerts always agree. It is never
	// critical for the doctor's exit code: a failed backup is an alert, and the agent itself is healthy.
	for _, name := range slices.Sorted(maps.Keys(m.Backups)) {
		c := api.Check{Name: "backup:" + name, OK: true, Detail: "not checked yet"}
		if checksErr != nil {
			c.OK, c.Detail = false, "state unavailable"
		} else if st, ok := states["backup:"+name]; ok && st.State != "" {
			c.OK = st.State == monitor.OK || st.State == monitor.Unknown
			c.Detail = st.State + ": " + st.Detail
		}
		out = append(out, c)
	}
	if m.Alerts != nil && m.Alerts.Heartbeat != nil {
		heartbeat := heartbeatDoctorCheck(ctx, s, *m.Alerts.Heartbeat, states)
		if checksErr != nil && heartbeat.OK {
			heartbeat.OK, heartbeat.Detail = false, "state unavailable"
		}
		out = append(out, heartbeat)
	}
	if hasServiceProbe(m.Probes) {
		ok, detail := newHelperManager(scope.ID{Project: c.Project, Environment: environment}, e, nil).status(ctx, m.NetworkName(environment))
		out = append(out, api.Check{Name: "probe_helper", OK: ok, Detail: detail})
	}
	if check, ok := orphanAppsCheck(ctx, s); ok {
		out = append(out, check)
	}
	return out
}

// heartbeatDoctorCheck reports the heartbeat for the doctor: a secret that cannot be used is a failure, and otherwise the monitor's
// stored state, which says when the last ping was accepted. It mirrors that state, so the doctor and `kedgr checks` agree, and
// it is never critical: an unknown heartbeat is no failure of the agent.
func heartbeatDoctorCheck(ctx context.Context, s *state.Store, h manifest.Heartbeat, states map[string]state.CheckState) api.Check {
	c := api.Check{Name: "heartbeat", OK: true, Detail: "not checked yet"}
	if _, err := urlSecret(ctx, s, "heartbeat", h.URLSecret); err != nil {
		c.OK, c.Detail = false, err.Error()
		return c
	}
	if st, ok := states["heartbeat"]; ok && st.State != "" {
		c.Detail = st.State + ": " + st.Detail
	}
	return c
}

// peerDoctorCheck reports one peer for the doctor.
func peerDoctorCheck(ctx context.Context, name, base string, states map[string]state.CheckState, dial monitor.DialFunc) api.Check {
	c := api.Check{Name: "peer:" + name}
	if st, ok := states["peer:"+name]; ok && st.State != monitor.Unknown && st.State != "" {
		c.OK = st.State == monitor.OK
		c.Detail = st.Detail
		return c
	}
	pctx, cancel := context.WithTimeout(ctx, doctorPeerTimeout)
	defer cancel()
	res := monitor.ProbePeer(pctx, base, 3*time.Second, dial)
	c.OK = res.State == monitor.OK
	c.Detail = res.Detail
	return c
}

// serveHealth answers /healthz, which peer agents ask without a token. It says nothing about the environment. It reports
// whether it handled the request.
func serveHealth(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/healthz" {
		return false
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return true
	}
	w.WriteHeader(http.StatusOK)
	body, _ := json.Marshal(api.OK{OK: true}) //nolint:errcheck // A boolean-only response always marshals.
	_, _ = w.Write(body)                      //nolint:errcheck // The response has no remaining error-reporting channel.
	return true
}
