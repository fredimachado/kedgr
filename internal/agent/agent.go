package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/listenaddr"
	"kedgr/internal/manifest"
	"kedgr/internal/metrics"
	"kedgr/internal/monitor"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/telemetry"
	"kedgr/internal/version"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

type Token struct {
	Name   string `json:"name,omitempty"`
	Digest string `json:"digest"`
	Scope  string `json:"scope"`
	// Agent marks the token of an AI agent. On a protected environment the agent does not carry out its changes: each one is
	// held as a pending approval until a person approves it.
	Agent bool `json:"agent,omitempty"`
}
type Config struct {
	Project      string `json:"-"`
	Environment  string `json:"environment"`
	Listen       string `json:"listen"`
	DockerSocket string `json:"docker_socket"`
	StateDir     string `json:"state_dir,omitempty"`
	KeyFile      string `json:"key_file,omitempty"`
	Protected    bool   `json:"protected,omitempty"`
	// Network is the shared overlay network the apps join; kedgr setup writes it. When it is empty, the network of the
	// running manifest is used, and with neither, the network check is left out.
	Network string `json:"network,omitempty"`
	// CloudflareAPIURL overrides the Cloudflare API base URL. https is required, except for a loopback host, which tests use.
	CloudflareAPIURL string `json:"cloudflare_api_url,omitempty"`
	// TelegramAPIURL overrides the Telegram Bot API base URL that alerts use. The same rule applies: https, or http on a loopback host.
	TelegramAPIURL string `json:"telegram_api_url,omitempty"`
	// ComposeCommand runs the Compose CLI for Compose apps. It defaults to docker compose.
	ComposeCommand []string `json:"compose_command,omitempty"`
	// ApprovalTTL is how long a held request waits for a person before it expires, as a Go duration of at least a minute. It
	// defaults to 15 minutes. Tests of expiry shorten it.
	ApprovalTTL string  `json:"approval_ttl,omitempty"`
	Tokens      []Token `json:"tokens"`
	// clock is the time source of the approvals. Tests set it; nil means the system clock.
	clock func() time.Time
	// dial opens the agent's connections to other services: Cloudflare, registries, Telegram, webhooks, the heartbeat URL,
	// peers and probes. Nil means a net.Dialer and each client's default. Tests set it to refuse a connection without a
	// closed port.
	dial monitor.DialFunc
	// startupChecks reads the host's startup result. A standalone environment has no host result.
	startupChecks func() []api.Check
	// Hosted environments get read access to the cluster's readiness and persisted checks.
	acceptedPublicPorts acceptedPortsReader
	acceptPublicPorts   func(context.Context) (api.AcceptedPublicPorts, error)
	clusterChecks       func(context.Context) []api.Check
	clusterCheckRows    func(context.Context) ([]clusterCheckRow, error)
	hostedNames         []string
}

// outboundHTTP returns the HTTP client for those services: nil, which is each package's default, unless a test set dial.
func (c Config) outboundHTTP() *http.Client {
	if c.dial == nil {
		return nil
	}
	return &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: c.dial}}
}

const defaultApprovalTTL = 15 * time.Minute

// approvalTTL is how long a held request lives. Validate has checked the configured value.
func (c Config) approvalTTL() time.Duration {
	if d, err := time.ParseDuration(c.ApprovalTTL); err == nil && d >= time.Minute {
		return d
	}
	return defaultApprovalTTL
}

// now is the current time for approvals.
func (c Config) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

// composeCommand is the Compose CLI command the agent runs, or the default.
func (c Config) composeCommand() []string {
	if len(c.ComposeCommand) == 0 {
		return []string{"docker", "compose"}
	}
	return c.ComposeCommand
}

// ID is the hosted environment this configuration is for.
func (c Config) ID() scope.ID {
	return scope.ID{Project: c.Project, Environment: c.Environment}
}

// dockerHost is the DOCKER_HOST that points a child process at the agent's Docker socket.
func dockerHost(socket string) string {
	if socket == "" {
		socket = "/var/run/docker.sock"
	}
	return "unix://" + socket
}

// tokenPattern matches a bearer token issued for id: bty.<project>.<environment>.<64 hex>.
func tokenPattern(id scope.ID) *regexp.Regexp {
	return regexp.MustCompile(`^` + id.TokenExpression() + `$`)
}

func Digest(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }

// NewToken makes a bearer token for id, bty.<project>.<environment>.<64 hex>, from 32 random bytes, and returns it with its
// digest. The agent's configuration holds only the digest.
func NewToken(id scope.ID) (token, digest string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	token = "bty." + id.Project + "." + id.Environment + "." + hex.EncodeToString(b)
	return token, Digest(token), nil
}

func (c Config) Validate() error {
	if c.Project != "" && !scope.ValidProject(c.Project) {
		return fmt.Errorf("invalid project")
	}
	if !scope.ValidEnvironment(c.Environment) {
		return fmt.Errorf("invalid environment")
	}
	if err := (scope.ID{Project: c.Project, Environment: c.Environment}).CheckLength(); err != nil {
		return err
	}
	if err := listenaddr.Check(c.Listen); err != nil {
		return err
	}
	if len(c.Tokens) == 0 {
		return fmt.Errorf("at least one token is required")
	}
	if (c.StateDir == "") != (c.KeyFile == "") {
		return fmt.Errorf("state_dir and key_file must be configured together")
	}
	if c.ApprovalTTL != "" {
		if d, err := time.ParseDuration(c.ApprovalTTL); err != nil || d < time.Minute {
			return fmt.Errorf("approval_ttl must be a duration of at least 1m")
		}
	}
	if c.Network != "" && !manifest.ValidNetwork(c.Network) {
		return fmt.Errorf("invalid network")
	}
	if c.CloudflareAPIURL != "" {
		if err := ValidateAPIURL("cloudflare_api_url", c.CloudflareAPIURL); err != nil {
			return err
		}
	}
	if c.TelegramAPIURL != "" {
		if err := ValidateAPIURL("telegram_api_url", c.TelegramAPIURL); err != nil {
			return err
		}
	}
	for _, arg := range c.ComposeCommand {
		if arg == "" || strings.ContainsRune(arg, 0) {
			return fmt.Errorf("invalid compose_command")
		}
	}
	seen := map[string]bool{}
	names := map[string]bool{}
	for _, t := range c.Tokens {
		if t.Name != "" {
			if !ValidTokenName(t.Name) {
				return fmt.Errorf("invalid token name")
			}
			if names[t.Name] {
				return fmt.Errorf("duplicate token name")
			}
			names[t.Name] = true
		}
		digestKey := strings.ToLower(t.Digest)
		if seen[digestKey] {
			return fmt.Errorf("duplicate token digest")
		}
		seen[digestKey] = true
		b, e := hex.DecodeString(t.Digest)
		if e != nil || len(b) != 32 || (t.Scope != "read" && t.Scope != "deploy" && t.Scope != "admin") {
			return fmt.Errorf("invalid token digest or scope")
		}
	}
	return nil
}

// ValidateAPIURL accepts an https base URL, or http for a loopback host, which the in-memory fakes use. It rejects
// userinfo, queries and fragments, so a token is never sent to an address with credentials in it. name is the config
// key the error names.
func ValidateAPIURL(name, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || strings.ContainsAny(raw, "?#") {
		return fmt.Errorf("invalid %s", name)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "127.0.0.1", "localhost", "::1":
			return nil
		}
	}
	return fmt.Errorf("%s must use https, or http on a loopback host", name)
}

func Handler(c Config, e *engine.Engine) http.Handler {
	return HandlerWithMetrics(c, e, nil)
}
func HandlerWithMetrics(c Config, e *engine.Engine, collector *metrics.Collector) http.Handler {
	return serveAPI(c, handlerWithState(c, e, collector, nil, nil))
}
func handlerWithState(c Config, e *engine.Engine, collector *metrics.Collector, deployment *deploy.Controller, tel *telemetry.Exporter) http.Handler {
	return handlerWithTokens(c, e, collector, deployment, tel, newTokenSource(c, storeOf(deployment)), newLimits(), nil)
}

// snapshotKeep is one claims snapshot for a stats response or stream emission. A nil keep leaves every container.
func snapshotKeep(keep func() func(map[string]string) bool) func(map[string]string) bool {
	if keep == nil {
		return nil
	}
	return keep()
}

// storeOf is the state of a controller, or nil for an agent without state.
func storeOf(d *deploy.Controller) *state.Store {
	if d == nil {
		return nil
	}
	return d.Store
}

// handlerWithTokens is handlerWithState with the tokens the agent authenticates against, which the deployment routes share.
// The handler sees the path after the environment, as mount gives it.
func handlerWithTokens(c Config, e *engine.Engine, collector *metrics.Collector, deployment *deploy.Controller, tel *telemetry.Exporter, tokens *tokenSource, lim *limits, keep func() func(map[string]string) bool) http.Handler {
	rt := &routeRuntime{c: c, e: e, collector: collector, d: deployment, tel: tel, tokens: tokens, lim: lim, keep: keep}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := restOf(r.URL.Path)
		rt.serveRead(routeCall{w: w, r: r, rest: rest, row: findEnvRoute(rest, r.Method, false)})
	})
}

func (rt *routeRuntime) serveRead(call routeCall) {
	isReadRoute := call.row != nil && call.row.lane == legacyReadRoute
	required := "read"
	if isReadRoute {
		required = call.row.scope
	}
	authorize(rt.tokens, required, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isReadRoute {
			writeError(w, 404, "not_found", "not found")
			return
		}
		if r.Method != call.row.method {
			writeError(w, 405, "method_not_allowed", "method not allowed")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), readTimeout)
		defer cancel()
		call.readCtx = ctx
		call.row.handle(rt, call)
	})).ServeHTTP(call.w, call.r)
}

func (rt *routeRuntime) handleAgent(call routeCall) {
	c, deployment := rt.c, rt.d
	host, _ := os.Hostname() //nolint:errcheck // An unavailable hostname is represented by the empty name.
	var effective *bool
	if c.Protected || (deployment != nil && deployment.Protected) {
		value := true
		effective = &value
	} else if deployment != nil && deployment.Store != nil {
		if value, err := deployment.EffectiveProtected(call.readCtx); err == nil {
			effective = &value
		}
	}
	writeReadResult(call.w, api.AgentInfo{Project: c.Project, Environment: c.Environment, Hostname: host,
		Protected: c.Protected, Version: version.String(), EffectiveProtected: effective}, nil)
}

func (rt *routeRuntime) handleHostedEnvironments(call routeCall) {
	names := rt.c.hostedNames
	if names == nil {
		names = []string{rt.c.ID().String()}
	}
	writeReadResult(call.w, names, nil)
}

func (rt *routeRuntime) handleApps(call routeCall) {
	if rt.e == nil {
		writeReadResult(call.w, nil, fmt.Errorf("Docker unavailable")) //nolint:staticcheck // Docker is a proper name and the public wording is shared.
		return
	}
	apps, err := appInventory(call.readCtx, rt.e, rt.d)
	// ps shows how old each app's backups are.
	for i := range apps {
		apps[i].Backups = appBackups(call.readCtx, rt.d, apps[i], time.Now())
	}
	writeReadResult(call.w, apps, err)
}

func (rt *routeRuntime) handleApp(call routeCall) {
	w, ctx, name := call.w, call.readCtx, call.rest[1]
	if rt.e == nil {
		writeReadResult(w, nil, fmt.Errorf("Docker unavailable")) //nolint:staticcheck // Docker is a proper name and the public wording is shared.
		return
	}
	apps, err := appInventory(ctx, rt.e, rt.d)
	if err != nil {
		writeReadResult(w, nil, err)
		return
	}
	app, code := api.Select(apps, name)
	if code != 200 {
		message := http.StatusText(code)
		if code == 409 {
			message = ambiguousAppHint
			if engine.ValidName(name) {
				message = "ambiguous app; use image:" + name + ", swarm:" + name + " or compose:" + name
			}
		}
		writeError(w, code, strings.ToLower(strings.ReplaceAll(http.StatusText(code), " ", "_")), message)
		return
	}
	app.Jobs = appJobs(ctx, rt.d, app, time.Now())
	app.Backups = appBackups(ctx, rt.d, app, time.Now())
	app.Drift, app.Scaled = appDrift(ctx, rt.d, app)
	writeReadResult(w, app, nil)
}

func (rt *routeRuntime) handleAppLogs(call routeCall) {
	serveLogs(call.w, call.r, rt.e, call.rest[1], rt.d, rt.lim)
}

func (rt *routeRuntime) handleStats(call routeCall) {
	w, r := call.w, call.r
	q, serverName, hasServer, errMsg := parseServerQuery(r.URL.RawQuery)
	if errMsg != "" {
		writeError(w, 400, "bad_request", errMsg)
		return
	}
	var sinceDur time.Duration
	sinceRaw := q.Get("since")
	if sinceRaw != "" && q.Get("watch") != "1" {
		d, parseErr := time.ParseDuration(sinceRaw)
		if parseErr != nil || d <= 0 || d > time.Hour {
			writeError(w, 400, "bad_request", "invalid since duration")
			return
		}
		sinceDur = d
	}
	col := rt.collector
	merge := rt.withServers
	if hasServer {
		var err error
		col, merge, err = rt.resolveServerCollector(call.readCtx, serverName)
		if err != nil {
			writeAPIError(w, err)
			return
		}
	}
	if q.Get("watch") == "1" && col != nil {
		streamStats(w, r, col, merge, rt.lim, rt.keep)
		return
	}
	if col == nil {
		writeError(w, 503, "sample_not_ready", "sample not ready")
		return
	}
	var result any
	if sinceRaw != "" {
		samples := col.Since(sinceDur)
		filter := snapshotKeep(rt.keep)
		for i := range samples {
			if hasServer {
				samples[i] = merge(call.readCtx, samples[i]).Only(filter)
			} else {
				samples[i] = rt.agentServer(samples[i]).Only(filter)
			}
		}
		result = samples
	} else {
		sample, ready := col.Latest()
		if !ready {
			writeError(w, 503, "sample_not_ready", "sample not ready")
			return
		}
		result = merge(call.readCtx, sample).Only(snapshotKeep(rt.keep))
	}
	writeReadResult(w, result, nil)
}

var serverQueryHostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// parseServerQuery parses RawQuery strictly (unlike URL.Query, which silently drops malformed pairs such as
// ?server=%ZZ) and validates any ?server= selector against the server-name grammar.
func parseServerQuery(rawQuery string) (url.Values, string, bool, string) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, "", false, "invalid query"
	}
	vals, ok := q["server"]
	if !ok {
		return q, "", false, ""
	}
	if len(vals) != 1 || !validServerQuery(vals[0]) {
		return nil, "", false, "invalid server name"
	}
	return q, vals[0], true, ""
}

// validServerQuery validates the ?server= query parameter against the server-name grammar (a manifest identifier or
// a valid node hostname without "..") before any cluster or Docker lookup.
func validServerQuery(name string) bool {
	if name == "" || strings.Contains(name, "..") {
		return false
	}
	return manifest.ValidServerName(name) || serverQueryHostname.MatchString(name)
}

func tagSampleServer(server string) func(context.Context, metrics.Sample) metrics.Sample {
	return func(_ context.Context, s metrics.Sample) metrics.Sample {
		for i := range s.Containers {
			s.Containers[i].Server = server
		}
		return s
	}
}

func (rt *routeRuntime) resolveServerCollector(ctx context.Context, server string) (*metrics.Collector, func(context.Context, metrics.Sample) metrics.Sample, error) {
	if rt.e == nil || rt.e.Hosts() == nil {
		return nil, nil, api.NewError(http.StatusNotFound, "not_found", "unknown server", nil)
	}
	hs := rt.e.Hosts()
	if server == hs.AgentServer() {
		return rt.collector, tagSampleServer(server), nil
	}
	nodeID, err := hs.NodeIDOf(ctx, server)
	if err != nil {
		var unknown *engine.UnknownServerError
		if errors.As(err, &unknown) {
			return nil, nil, api.NewError(http.StatusNotFound, "not_found", "unknown server", nil)
		}
		return nil, nil, dockerReadError(err)
	}
	return rt.remote[nodeID], tagSampleServer(server), nil
}

// agentServer is s, a sample of the agent's collector, with the agent's server named on each of its containers.
func (rt *routeRuntime) agentServer(s metrics.Sample) metrics.Sample {
	if rt.e == nil || rt.e.Hosts() == nil {
		return s
	}
	for i := range s.Containers {
		s.Containers[i].Server = rt.e.Hosts().AgentServer()
	}
	return s
}

// withServers is agentServer(s) followed by the containers of each registered server's latest sample, each with its
// server. A registered server with no sample yet, or whose node the cluster no longer lists, adds no rows. The host
// section stays the agent's. The result is fresh only when every sample in it is: a server whose listing or one of whose
// rows failed makes it not fresh. Sample.Only then decides freshness again from the rows it keeps, so a failed row of
// another environment does not count.
func (rt *routeRuntime) withServers(ctx context.Context, s metrics.Sample) metrics.Sample {
	s = rt.agentServer(s)
	if len(rt.remote) == 0 || rt.e == nil || rt.e.Hosts() == nil {
		return s
	}
	// The watch stream's own context lasts as long as its reader.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	names := rt.e.Hosts().Resolver()
	for _, nodeID := range slices.Sorted(maps.Keys(rt.remote)) {
		remote, ok := rt.remote[nodeID].Latest()
		if !ok {
			continue
		}
		server, err := names.ServerOf(ctx, nodeID)
		if err != nil {
			continue
		}
		s.ContainersFresh = s.ContainersFresh && remote.ContainersFresh
		s.ListingFailed = s.ListingFailed || remote.ListingFailed
		for _, c := range remote.Containers {
			c.Server = server
			s.Containers = append(s.Containers, c)
		}
	}
	return s
}

func (rt *routeRuntime) handleDF(call routeCall) {
	ctx, e := call.readCtx, rt.e
	_, server, hasServer, errMsg := parseServerQuery(call.r.URL.RawQuery)
	if errMsg != "" {
		writeError(call.w, 400, "bad_request", errMsg)
		return
	}
	if hasServer {
		if e == nil || e.Hosts() == nil {
			writeError(call.w, 404, "not_found", "unknown server")
			return
		}
		if server != e.Hosts().AgentServer() {
			rt.handleRemoteDF(call, server)
			return
		}
	}
	disk, diskErr := hostDisk()
	var d dockerDisk
	h, dockerErr := agentHost(e)
	if dockerErr == nil {
		d, dockerErr = h.DiskUsage(ctx)
	}
	status := "available"
	if dockerErr != nil {
		status = "unavailable"
	}
	hostStatus := diskStatus(disk, diskErr)
	result := api.DiskUsage{Host: disk, HostStatus: hostStatus, Docker: d, DockerStatus: status}
	if diskErr != nil {
		result.HostError = diskErr.Error()
	}
	writeReadResult(call.w, result, nil)
}

func (rt *routeRuntime) handleRemoteDF(call routeCall, server string) {
	ctx := call.readCtx
	hs := rt.e.Hosts()
	nodeID, err := hs.NodeIDOf(ctx, server)
	if err != nil {
		var unknown *engine.UnknownServerError
		if errors.As(err, &unknown) {
			writeError(call.w, 404, "not_found", "unknown server")
			return
		}
		writeAPIError(call.w, dockerReadError(err))
		return
	}
	var disk []metrics.Mount
	var diskErr error
	if col := rt.remote[nodeID]; col != nil {
		if sample, ok := col.Latest(); ok && len(sample.Host.Mounts) > 0 {
			disk = sample.Host.Mounts
		} else {
			diskErr = errors.New("host disk sample unavailable")
		}
	} else {
		diskErr = errors.New("host disk sample unavailable")
	}
	var d dockerDisk
	h, dockerErr := hs.Host(ctx, server)
	if dockerErr != nil {
		var unknown *engine.UnknownServerError
		if errors.As(dockerErr, &unknown) {
			writeError(call.w, 404, "not_found", "unknown server")
			return
		}
	} else {
		d, dockerErr = h.DiskUsage(ctx)
	}
	status := "available"
	if dockerErr != nil {
		status = "unavailable"
	}
	hostStatus := diskStatus(disk, diskErr)
	result := api.DiskUsage{Host: disk, HostStatus: hostStatus, Docker: d, DockerStatus: status}
	if diskErr != nil {
		result.HostError = diskErr.Error()
	}
	writeReadResult(call.w, result, nil)
}

func (rt *routeRuntime) handleDoctor(call routeCall) {
	w, r, ctx := call.w, call.r, call.readCtx
	c, e, deployment, tel := rt.c, rt.e, rt.d, rt.tel
	var err error
	host, _ := os.Hostname() //nolint:errcheck // An unavailable hostname is represented by the empty name.
	checks := []api.Check{{Name: "agent", OK: true, Critical: true, Detail: version.String()}, {Name: "host", OK: host != "", Critical: true, Detail: host}}
	var keyID string
	mounts, _ := hostDisk() //nolint:errcheck // rootDiskCheck reports a missing root mount as unavailable.
	checks = append(checks, rootDiskCheck(mounts))
	var dockerVersion engine.DaemonVersion
	var swarmControl bool
	var h engine.Host
	if h, err = agentHost(e); err == nil {
		dockerVersion, err = h.Version(ctx)
	}
	if err != nil {
		checks = append(checks, api.Check{Name: "docker", Critical: true, Detail: "unavailable"})
	} else {
		checks = append(checks, api.Check{Name: "docker", OK: true, Critical: true, Detail: "available"})
		minVersion, minOK := engine.CompareAPIVersion(dockerVersion.MinAPIVersion, "1.44")
		maxVersion, maxOK := engine.CompareAPIVersion(dockerVersion.APIVersion, "1.44")
		compatible := minOK && maxOK && minVersion <= 0 && maxVersion >= 0
		checks = append(checks, api.Check{Name: "docker_api", OK: compatible, Critical: true, Detail: dockerVersion.MinAPIVersion + " - " + dockerVersion.APIVersion})
		if compatible {
			if info, infoErr := h.Info(ctx); infoErr != nil {
				checks = append(checks, api.Check{Name: "swarm_manager", Critical: true, Detail: "unavailable"})
			} else {
				swarmControl = info.Swarm.ControlAvailable
				checks = append(checks, api.Check{Name: "swarm_manager", OK: info.Swarm.ControlAvailable, Critical: true, Detail: info.Swarm.LocalNodeState})
				if check, ok := memoryLimitCheck(info.MemoryLimit); ok {
					checks = append(checks, check)
				}
			}
		}
	}
	if netName, ok := doctorNetwork(ctx, c, deployment); ok {
		checks = append(checks, networkCheck(ctx, e, netName))
	}
	// The credential questions run while the tunnel and Compose checks do, so the doctor takes no longer for them.
	var credentials chan []api.Check
	if deployment != nil && deployment.Store != nil {
		credentials = make(chan []api.Check, 1)
		go func() { credentials <- credentialDoctorChecks(r.Context(), c, deployment.Store, time.Now()) }()
	}
	if deployment != nil {
		checks = append(checks, ingressDoctorChecks(r.Context(), deployment)...)
		composeCtx, cancelCompose := context.WithTimeout(r.Context(), doctorComposeTimeout)
		composeVersion, composeErr := engine.Compose{Command: c.composeCommand(), Host: dockerHost(c.DockerSocket)}.Version(composeCtx, c.StateDir)
		cancelCompose()
		if composeErr != nil {
			checks = append(checks, api.Check{Name: "compose", Detail: "unavailable"})
		} else {
			checks = append(checks, api.Check{Name: "compose", OK: true, Detail: composeVersion})
		}
	}
	if credentials != nil {
		checks = append(checks, <-credentials...)
	}
	if deployment != nil && deployment.Store != nil {
		keyID = deployment.Store.KeyID()
		checks = append(checks, lockCheck(ctx, deployment.Store, time.Now()))
		if check, ok := handoffDoctorCheck(ctx, deployment.Store); ok {
			checks = append(checks, check)
		}
		if check, ok := stateKeyCheck(deployment.Store); ok {
			checks = append(checks, check)
		}
		checks = append(checks, monitoringChecks(r.Context(), c, deployment.Store, e, c.Environment)...)
		checks = append(checks, driftDoctorChecks(r.Context(), deployment)...)
		if m, mErr := runningManifest(r.Context(), deployment.Store); mErr == nil {
			logCtx, cancelLog := context.WithTimeout(r.Context(), doctorLogTimeout)
			if check, ok := composeLogCheck(logCtx, deployment, m); ok {
				checks = append(checks, check)
			}
			cancelLog()
		}
	}
	if tel != nil {
		if check, ok := telemetryDoctorCheck(tel, time.Now()); ok {
			checks = append(checks, check)
		}
	}
	checks = append(checks, hostDoctorChecks(r.Context(), e, c.Listen, c.acceptedPublicPorts)...)
	if swarmControl {
		serversCtx, cancelServers := context.WithTimeout(r.Context(), doctorServersTimeout)
		if check, ok := serversDoctorCheck(serversCtx, e); ok {
			checks = append(checks, check)
		}
		cancelServers()
		// Own deadline: a stalled kedgr-node hello can consume the servers budget; the version
		// check only needs the manager's local node list.
		versionsCtx, cancelVersions := context.WithTimeout(r.Context(), doctorVersionsTimeout)
		if check, ok := dockerVersionsDoctorCheck(versionsCtx, e); ok {
			checks = append(checks, check)
		}
		cancelVersions()
	}
	if c.clusterChecks != nil {
		checks = append(checks, c.clusterChecks(r.Context())...)
	}
	if c.startupChecks != nil {
		for _, check := range c.startupChecks() {
			if !check.OK {
				checks = append(checks, check)
			}
		}
	}
	writeReadResult(w, api.DoctorReport{Checks: checks, KeyID: keyID}, nil)
}

func writeReadResult(w http.ResponseWriter, result any, err error) {
	if err != nil {
		writeAPIError(w, dockerReadError(err))
		return
	}
	_ = json.NewEncoder(w).Encode(result) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

type dockerDisk = api.DockerDisk

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeAPIError(w, api.NewError(status, api.ErrorCode(code), message, nil))
}

func writeAPIError(w http.ResponseWriter, err error) {
	var public *api.Error
	if !errors.As(err, &public) {
		if refusal, ok := handoffRefusal(err); ok {
			public = refusal
		} else {
			public = api.OperationFailure("operation unavailable or invalid", err)
		}
	}
	w.WriteHeader(public.Status)
	_ = json.NewEncoder(w).Encode(public) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

// streamStats sends each new sample of the agent's collector c, with the rows merge adds, as an event.
func streamStats(w http.ResponseWriter, r *http.Request, c *metrics.Collector, merge func(context.Context, metrics.Sample) metrics.Sample, lim *limits, keep func() func(map[string]string) bool) {
	select {
	case lim.followers <- struct{}{}:
		defer func() { <-lim.followers }()
	default:
		writeError(w, 503, "too_many_followers", "too many followers")
		return
	}
	f, ok := w.(http.Flusher)
	if !ok {
		writeError(w, 500, "stream_unavailable", "stream unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch, stop := c.Subscribe()
	defer stop()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	var last time.Time
	send := func() bool {
		s, ok := c.Latest()
		if !ok || !shouldEmitSample(s.Time, last) {
			return true
		}
		b, err := json.Marshal(merge(r.Context(), s).Only(snapshotKeep(keep)))
		if err != nil {
			return false
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err = fmt.Fprintf(w, "event: stats\ndata: %s\n\n", b); err != nil {
			return false
		}
		f.Flush()
		last = s.Time
		http.NewResponseController(w).SetWriteDeadline(time.Time{})
		return true
	}
	if !send() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ch:
			if !send() {
				return
			}
		case <-ticker.C:
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			f.Flush()
			http.NewResponseController(w).SetWriteDeadline(time.Time{})
		}
	}
}

func authorize(tokens *tokenSource, required string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		token, status := tokens.identify(r)
		if status != http.StatusOK {
			refuseToken(w, status)
			return
		}
		if !scopeAllows(token.Scope, required) {
			writeError(w, 403, "forbidden", "forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refuseToken answers a request whose token tokenSource.identify did not accept.
func refuseToken(w http.ResponseWriter, status int) {
	if status == http.StatusServiceUnavailable {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	writeError(w, 401, "unauthorized", "unauthorized")
}

func diskStatus(mounts []metrics.Mount, err error) string {
	if len(mounts) == 0 {
		return "unavailable"
	}
	if err != nil {
		return "partial"
	}
	return "available"
}
func rootDiskCheck(mounts []metrics.Mount) api.Check {
	c := api.Check{Name: "disk", Critical: true, Detail: "root mount unavailable"}
	for _, m := range mounts {
		if m.Path == "/" && m.Total > 0 {
			c.OK = float64(m.Available)/float64(m.Total) > 0.1
			c.Detail = fmt.Sprintf("root %.1f%% available", 100*float64(m.Available)/float64(m.Total))
			break
		}
	}
	return c
}

func dockerReadError(err error) *api.Error {
	var public *api.Error
	if errors.As(err, &public) && public.Code == api.CodeSwarmManagerUnavailable {
		return public
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return api.NewError(http.StatusServiceUnavailable, api.CodeDockerDeadline, "docker deadline", err)
	}
	return api.NewError(http.StatusServiceUnavailable, api.CodeDockerUnavailable, "docker unavailable", err)
}
func shouldEmitSample(current, last time.Time) bool { return last.IsZero() || current.After(last) }
