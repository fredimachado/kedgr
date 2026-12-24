package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strconv"
	"sync"

	"kedgr/internal/api"
	"kedgr/internal/backup"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/nodeproto"
	"kedgr/internal/objectstore"
	"kedgr/internal/reason"
	"kedgr/internal/state"
	"kedgr/internal/statebackup"
)

// Backups is the agent's backups of volumes and of the output of commands: the runner, the credentials and volume resolution it needs, and the runs started
// through the API, which continue after their request ends. Configuration comes from the running manifest restricted to
// the apps that are deployed.
type Backups struct {
	Runner *backup.Runner
	// Scheduler runs the backups that have a schedule, from Start on.
	Scheduler *backup.Scheduler
	// State takes the snapshots of the state backup, and StateScheduler runs them on its schedule, from Start on.
	State          *statebackup.Runner
	StateScheduler *statebackup.Scheduler

	store *state.Store
	d     *deploy.Controller
	// agent is the Archiver of the agent's own server: the template of every server's Archiver (archiverOn), and the
	// handoff's once SoleHost found the agent's server the cluster's only one (§2.7).
	agent *backup.Archiver
	// imageOn imports the helper image on a server's Docker and returns its reference. Nil keeps agent's Image, as tests do.
	imageOn func(ctx context.Context, host helperImageHost) (string, error)
	// arch is the agent's CPU architecture as otherArch compares it: runtime.GOARCH, unless a test sets it.
	arch string
	log  func(string)
	// newStore builds an object store client. It is objectstore.New except in tests.
	newStore func(objectstore.Config) (objectstore.Store, error)

	mu   sync.Mutex
	base context.Context // Start's context, which started runs end with
	wg   sync.WaitGroup  // the runs in progress
	// schedRunning is true from the Start that started the schedulers until the Wait that joined them; sched joins them.
	schedRunning bool
	sched        sync.WaitGroup
}

// NewBackups returns the backups of an agent with state and Docker, or nil for an agent without either. sched runs a backup's
// before job and may be nil. image imports the helper image of the archive and restore containers on a server's Docker,
// the server whose volume a run reads or fills. It also gives the controller the means to restore, so the restore
// operation is available. log receives operational messages, which never contain secrets.
func NewBackups(c Config, e *engine.Engine, d *deploy.Controller, sched *jobs.Scheduler, image func(context.Context, helperImageHost) (string, error), log *slog.Logger) *Backups {
	if e == nil || d == nil || d.Store == nil {
		return nil
	}
	host, err := agentHost(e)
	if err != nil {
		return nil
	}
	var holder backup.JobHolder
	if sched != nil {
		holder = sched
	}
	arch := &backup.Archiver{Engine: host, Project: c.Project, Env: c.Environment, Log: log}
	if image != nil {
		arch.Image = func(ctx context.Context) (string, error) { return image(ctx, host) }
	}
	b := newBackups(c.Environment, d, arch, holder, log)
	b.imageOn = image
	return b
}

// newBackups is NewBackups with arch, the agent's own server's Archiver, which every server's Archiver copies.
func newBackups(env string, d *deploy.Controller, arch *backup.Archiver, holder backup.JobHolder, log *slog.Logger) *Backups {
	sink := infoSink(log)
	b := &Backups{store: d.Store, d: d, agent: arch, log: sink, newStore: objectstore.New}
	b.Runner = &backup.Runner{
		Store:       d.Store,
		ArchiverFor: b.archiverFor,
		Objects:     b.objects,
		Jobs:        holder,
		Commands:    d,
		Resolve: func(ctx context.Context, m manifest.Manifest, bk manifest.Backup) (string, error) {
			return resolveVolume(ctx, d, m, bk)
		},
		Project: d.Project,
		Env:     env,
		Log:     log,
	}
	d.Restorer = restorer{b: b, store: d.Store}
	d.Backups = b
	b.Scheduler = &backup.Scheduler{
		Env:    env,
		Store:  d.Store,
		Runner: b.Runner,
		Manifest: func(ctx context.Context) (manifest.Manifest, error) {
			m, err := runningManifest(ctx, d.Store)
			return m, err
		},
		Log: sink,
	}
	b.State = &statebackup.Runner{Store: d.Store, Project: d.Project, Env: env, Dir: d.StateDir, Objects: b.stateObjects, Log: sink}
	b.StateScheduler = &statebackup.Scheduler{
		Env:      env,
		Store:    d.Store,
		Runner:   b.State,
		Manifest: func(ctx context.Context) (manifest.Manifest, error) { return recordedManifest(ctx, d.Store) },
		Log:      sink,
	}
	return b
}

// errArchiveHost is a server whose Host cannot run the archiver's containers.
var errArchiveHost = errors.New("volume server cannot archive")

// archiverFor is the Archiver of the server that holds the volume backup bk names in m (4d, S35-11): the Compose app's
// server, or the server of the image app's role that mounts the volume. A failed lookup is returned as it is. The helper
// image holds the agent's binary, so another server of another CPU architecture runs its own installed one instead.
func (b *Backups) archiverFor(ctx context.Context, m manifest.Manifest, bk manifest.Backup) (*backup.Archiver, error) {
	h, remote, err := b.d.BackupHost(ctx, m, bk)
	if err != nil {
		return nil, err
	}
	host, ok := h.(backup.ArchiverEngine)
	if !ok {
		return nil, errArchiveHost
	}
	a := b.archiverOn(host)
	if remote == "" {
		return a, nil
	}
	other, err := b.otherArch(ctx, h, remote)
	if err != nil {
		return nil, err
	}
	if other {
		a.Engine, a.Binary = otherArchEngine{host, remote}, nodeproto.InstalledBinary
	}
	return a, nil
}

// otherArchEngine is the Docker of server, where a helper container mounts the server's own binary. A kedgr node of an
// earlier release refuses that mount with its scope fault. The archiver found or made the container's volume through the
// same node before, so the fault is about the mount.
type otherArchEngine struct {
	backup.ArchiverEngine
	server string
}

func (e otherArchEngine) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	id, err := e.ArchiverEngine.CreateContainer(ctx, name, spec)
	var status *engine.StatusError
	if errors.As(err, &status) && status.NotKedgrs {
		return "", reason.ServerArchMismatch(e.server)
	}
	return id, err
}

// versionHost is a server's Host that reads its daemon's /version.
type versionHost interface {
	Version(ctx context.Context) (engine.DaemonVersion, error)
}

// otherArch reports whether the Docker of server, another server than the agent's, runs on another CPU architecture than
// the agent. A read that got no answer is the server's refusal; any other failed read, or none reported, is refused with
// its fixed text, before any helper image, volume or container there.
func (b *Backups) otherArch(ctx context.Context, h deploy.Host, server string) (bool, error) {
	var v engine.DaemonVersion
	err := errors.New("version unavailable")
	if vh, ok := h.(versionHost); ok {
		v, err = vh.Version(ctx)
	}
	switch {
	case errors.Is(err, engine.ErrTransport):
		return false, &engine.ServerError{Server: server, Fault: engine.ServerUnreachable}
	case err != nil || v.Arch == "":
		return false, reason.ServerArchUnknown(server)
	}
	return v.Arch != b.agentArch(), nil
}

// agentArch is the CPU architecture the agent's binary was built for.
func (b *Backups) agentArch() string {
	if b.arch != "" {
		return b.arch
	}
	return runtime.GOARCH
}

// archiverOn is the Archiver of a server's Docker: the agent's own, with host's Docker and the helper image imported there.
func (b *Backups) archiverOn(host backup.ArchiverEngine) *backup.Archiver {
	a := *b.agent
	a.Engine = host
	if b.imageOn != nil {
		a.Image = func(ctx context.Context) (string, error) {
			h, ok := host.(helperImageHost)
			if !ok {
				return "", errors.New("helper image unavailable")
			}
			return b.imageOn(ctx, h)
		}
	}
	return &a
}

// objects builds the client of a destination from its credentials in the secret store. A secret that is missing, belongs to
// a registry or is empty makes the credentials unavailable.
func (b *Backups) objects(ctx context.Context, dest manifest.Destination) (objectstore.Store, error) {
	access, secret, ok := b.credentials(ctx, dest)
	if !ok {
		return nil, backup.ErrCredentials
	}
	return b.newStore(objectstore.Config{Endpoint: dest.Endpoint, Region: dest.Region, Bucket: dest.Bucket, AccessKey: access, SecretKey: secret})
}

// stateObjects is objects for the state backup, which words its refusals its own way.
func (b *Backups) stateObjects(ctx context.Context, dest manifest.Destination) (objectstore.Store, error) {
	access, secret, ok := b.credentials(ctx, dest)
	if !ok {
		return nil, statebackup.ErrCredentials
	}
	store, err := b.newStore(objectstore.Config{Endpoint: dest.Endpoint, Region: dest.Region, Bucket: dest.Bucket, AccessKey: access, SecretKey: secret})
	if err != nil {
		return nil, statebackup.ErrStorage
	}
	return store, nil
}

// credentials reads the access key and the secret key of a destination. ok is false when either is missing, belongs to a
// registry or is empty.
func (b *Backups) credentials(ctx context.Context, dest manifest.Destination) (access, secret string, ok bool) {
	read := func(name string) (string, bool) {
		info, value, err := b.store.Secret(ctx, name)
		if err != nil || info.Registry != "" || len(value) == 0 {
			return "", false
		}
		return string(value), true
	}
	if access, ok = read(dest.AccessKeySecret); !ok {
		return "", "", false
	}
	secret, ok = read(dest.SecretKeySecret)
	return access, secret, ok
}

// resolveVolume returns the Docker name of the volume a backup names. For an image app it is the source of a named-volume
// mount of one of its roles. For a Compose app it is the volume's key in the Compose file, resolved by Compose from the
// project's stored files. A volume the app does not mount is backup.ErrNotMounted.
func resolveVolume(ctx context.Context, d *deploy.Controller, m manifest.Manifest, b manifest.Backup) (string, error) {
	app, ok := m.Apps[b.App]
	if !ok {
		return "", backup.ErrNotMounted
	}
	switch app.Kind {
	case "image":
		for _, role := range app.Roles {
			for _, v := range role.Volumes {
				if mount, err := manifest.ParseMount(v); err == nil && mount.Source == b.Volume {
					return m.VolumeName(d.Environment, mount.Source), nil
				}
			}
		}
	case "compose":
		names, err := d.ComposeVolumeNames(ctx, m, b.App)
		if err != nil {
			if r, ok := reason.From(err); ok {
				return "", r
			}
			return "", err
		}
		if name, ok := names[b.Volume]; ok {
			return name, nil
		}
	}
	return "", backup.ErrNotMounted
}

// Start makes ctx the life of the runs that API requests start: they end when it ends. It first records the runs a previous
// process left running as failed, and removes the helper containers it left, so it must return before the agent takes requests. It does nothing on a nil Backups.
func (b *Backups) Start(ctx context.Context) {
	b.cleanup(ctx)
	b.startSchedules(ctx)
}

// cleanup records the runs a previous process left running as failed, and removes the snapshots and helper containers it
// left. It does nothing on a nil Backups.
func (b *Backups) cleanup(ctx context.Context) {
	if b == nil {
		return
	}
	if n, err := b.State.RemoveLeftovers(); err != nil {
		b.logf("state backup: cannot remove leftover snapshots: %v", err)
	} else if n > 0 {
		b.logf("state backup: %d leftover snapshot(s) removed", n)
	}
	if n, err := b.store.AbandonRunningStateBackups(ctx); err != nil {
		b.logf("state backup: cannot fail interrupted snapshots")
	} else if n > 0 {
		b.logf("state backup: %d snapshot(s) were interrupted by an agent restart and are recorded as failed", n)
	}
	if n, err := b.store.AbandonRunningBackups(ctx); err != nil {
		b.logf("backups: cannot fail interrupted runs")
	} else if n > 0 {
		b.logf("backups: %d run(s) were interrupted by an agent restart and are recorded as failed", n)
	}
	// A killed agent leaves its archive or restore container running, on the server of the volume it read or filled. No
	// run of this process has started one yet.
	b.sweepHelpers(ctx)
}

// sweepHelpers removes the leftover helper containers on every server (4d, S35-11). A server whose Host cannot be looked
// up keeps them until a later start; it gets one fixed log line, and the others are still swept.
func (b *Backups) sweepHelpers(ctx context.Context) {
	hosts, unreachable, err := b.d.EveryServerHost(ctx)
	if err != nil {
		b.logf("backups: cannot list the servers to remove leftover helper containers")
		return
	}
	for _, server := range unreachable {
		b.logf("backups: server %s is unreachable; its leftover helper containers stay", server)
	}
	for _, h := range hosts {
		host, ok := h.Host.(backup.ArchiverEngine)
		if !ok {
			continue
		}
		if _, err := b.archiverOn(host).RemoveLeftovers(ctx); err != nil {
			b.logf("backups: cannot remove leftover helper containers on server %s", h.Server)
		}
	}
}

// startSchedules makes ctx the life of the runs that API requests start, and starts the schedules under it. It does
// nothing on a nil Backups.
func (b *Backups) startSchedules(ctx context.Context) {
	if b == nil {
		return
	}
	b.bindRuns(ctx)
	// The schedules run from now on, until Wait joins them: a second Start before that only changes the context of the runs
	// that requests start.
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.schedRunning {
		return
	}
	b.schedRunning = true
	b.sched.Add(2)
	go func() {
		defer b.sched.Done()
		b.Scheduler.Run(ctx)
	}()
	go func() {
		defer b.sched.Done()
		b.StateScheduler.Run(ctx)
	}()
}

// bindRuns makes ctx the life of the runs that API requests start from now on.
func (b *Backups) bindRuns(ctx context.Context) {
	b.mu.Lock()
	b.base = ctx
	b.mu.Unlock()
}

// RunBackup runs the backup of a deploy hook and waits for it, on the manifest that is being deployed, as the deploy controller
// asks. It makes no scheduled run of its own: the run has the trigger "hook".
func (b *Backups) RunBackup(ctx context.Context, m manifest.Manifest, name string) (deploy.BackupResult, error) {
	res, err := b.Runner.Run(ctx, m, name, "hook")
	if err != nil {
		return deploy.BackupResult{}, err
	}
	return deploy.BackupResult{RunID: res.Run.ID, Status: res.Run.Status, Detail: res.Run.Detail, Category: res.Category}, nil
}

var _ deploy.BackupRunner = (*Backups)(nil)

// Wait returns once the runs in progress have recorded their outcome and the schedulers have ended. Cancel the context
// given to Start first, or it waits for them to end by themselves. A later Start starts the schedulers again.
func (b *Backups) Wait() {
	if b == nil {
		return
	}
	b.wg.Wait()
	b.sched.Wait()
	b.mu.Lock()
	b.schedRunning = false
	b.mu.Unlock()
}

func (b *Backups) logf(format string, args ...any) {
	if b.log != nil {
		b.log(fmt.Sprintf(format, args...))
	}
}

// start continues an admitted run in the background, on a context that ends with the agent and not with the request. The
// start and the outcome are audited as the actor that asked. The run does not wait for the request, so a slow audit write
// cannot keep a recorded run from running, or from recording that the agent stopped.
func (b *Backups) start(p *backup.Pending, actor state.Actor, name string) {
	b.mu.Lock()
	base := b.base
	b.mu.Unlock()
	if base == nil {
		base = context.Background()
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.audit(base, actor, name, "started")
		res := p.Execute(base)
		b.audit(base, actor, name, res.Run.Status)
	}()
}

// audit records one step of a manual run in the audit log, as the actor that asked for it.
func (b *Backups) audit(ctx context.Context, actor state.Actor, name, outcome string) {
	if err := b.store.RecordAudit(context.WithoutCancel(ctx), actor, "backup_run:"+name, outcome); err != nil {
		b.logf("backups: cannot audit the run of %s", name)
	}
}

// restorer is the controller's way to restore: it reads the manifest of the deployed apps and uses the runner.
type restorer struct {
	b     *Backups
	store *state.Store
}

var _ deploy.VolumeRestorer = restorer{}

func (r restorer) manifest(ctx context.Context) (manifest.Manifest, error) {
	return recordedManifest(ctx, r.store)
}

func (r restorer) CheckRestore(ctx context.Context, key, into string) (deploy.RestorePlan, error) {
	m, err := r.manifest(ctx)
	if err != nil {
		return deploy.RestorePlan{}, err
	}
	sc, err := r.b.Runner.Check(ctx, m, key, into)
	if err != nil {
		return deploy.RestorePlan{}, err
	}
	return deploy.RestorePlan{Key: key, Backup: sc.Backup, App: sc.App, Volume: sc.Volume, Into: into, Size: sc.Size, SHA256: sc.SHA256, Finished: sc.Finished}, nil
}

func (r restorer) CheckRestoreCommand(ctx context.Context, key string) (deploy.RestorePlan, error) {
	m, err := r.manifest(ctx)
	if err != nil {
		return deploy.RestorePlan{}, err
	}
	sc, err := r.b.Runner.CheckCommand(ctx, m, key)
	if err != nil {
		return deploy.RestorePlan{}, err
	}
	return deploy.RestorePlan{Key: key, Backup: sc.Backup, App: sc.App, Size: sc.Size, SHA256: sc.SHA256, Finished: sc.Finished}, nil
}

func (r restorer) RestoreCommand(ctx context.Context, operationID, key string, job manifest.Job) (jobs.Outcome, error) {
	m, err := r.manifest(ctx)
	if err != nil {
		return jobs.Outcome{}, err
	}
	return r.b.Runner.RestoreCommand(ctx, m, key, job, operationID)
}

func (r restorer) Restore(ctx context.Context, operationID, key, into string) error {
	m, err := r.manifest(ctx)
	if err != nil {
		return err
	}
	return r.b.Runner.Restore(ctx, m, key, into, operationID)
}

// backupError answers a request that the runner refused. A refusal's text names no secret, so it is shown as it is.
func backupError(w http.ResponseWriter, err error) {
	var refusal backup.Refusal
	moving, isMoving := handoffRefusal(err)
	switch {
	case isMoving:
		writeAPIError(w, moving)
	case errors.Is(err, backup.ErrUnknownBackup):
		writeError(w, 404, "not_found", "not found")
	case errors.Is(err, backup.ErrBackupRunning):
		writeError(w, 409, "conflict", string(backup.ErrBackupRunning))
	case errors.As(err, &refusal):
		writeError(w, 400, "operation_failed", string(refusal))
	default:
		writeError(w, 503, "state_unavailable", "state unavailable")
	}
}

func (rt *routeRuntime) requireBackups(w http.ResponseWriter) bool {
	if rt.backups == nil {
		writeError(w, 503, "backups_unavailable", "backups unavailable")
		return false
	}
	return true
}

func (rt *routeRuntime) handleBackups(call routeCall) {
	w, r := call.w, call.r
	if !rt.requireBackups(w) {
		return
	}
	ctx, d, b := r.Context(), rt.d, rt.backups
	recorded, err := recordedManifest(ctx, d.Store)
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	entries, err := b.Runner.List(ctx, recorded, r.URL.Query().Get("backup"))
	if err != nil {
		backupError(w, err)
		return
	}
	json.NewEncoder(w).Encode(entries) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) backupManifest(call routeCall) (manifest.Manifest, bool) {
	if !rt.requireBackups(call.w) {
		return manifest.Manifest{}, false
	}
	m, err := runningManifest(call.r.Context(), rt.d.Store)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(call.w, 503, "state_unavailable", "state unavailable")
		return manifest.Manifest{}, false
	}
	return m, true
}

func (rt *routeRuntime) handleBackupRuns(call routeCall) {
	w, r, rest := call.w, call.r, call.rest
	m, ok := rt.backupManifest(call)
	if !ok {
		return
	}
	ctx, d := r.Context(), rt.d
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			writeError(w, 400, "bad_request", "invalid limit")
			return
		}
		limit = n
	}
	runs, err := d.Store.BackupRuns(ctx, rest[1], limit)
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	if _, known := m.Backups[rest[1]]; len(runs) == 0 && !known {
		writeError(w, 404, "not_found", "not found")
		return
	}
	out := make([]api.BackupRun, 0, len(runs))
	for _, run := range runs {
		out = append(out, backupRunStatus(run))
	}
	json.NewEncoder(w).Encode(out) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func (rt *routeRuntime) handleBackupRun(call routeCall) {
	w, ctx, rest := call.w, call.r.Context(), call.rest
	if refusedByHandoff(w, rt.d.Store.Gate(ctx)) {
		return
	}
	m, ok := rt.backupManifest(call)
	if !ok {
		return
	}
	b, actor := rt.backups, call.stateActor()
	p, err := b.Runner.Begin(ctx, m, rest[1], "manual")
	if err != nil {
		backupError(w, err)
		return
	}
	b.start(p, actor, rest[1])
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(api.BackupStarted{RunID: p.ID()}) //nolint:errcheck // This final HTTP response has no remaining error-reporting channel.
}

func backupRunStatus(r state.BackupRun) api.BackupRun {
	out := api.BackupRun{ID: r.ID, Backup: r.Backup, App: r.App, Volume: r.Volume, Destination: r.Destination, Key: r.ObjectKey, Trigger: r.Trigger,
		Started: r.Started, Status: r.Status, Size: r.Size, SHA256: r.SHA256}
	if r.Status != "succeeded" || backup.IsSuccessDetail(r.Detail) {
		out.Detail = r.Detail
	}
	if !r.Finished.IsZero() {
		t := r.Finished
		out.Finished = &t
	}
	if !r.Scheduled.IsZero() {
		t := r.Scheduled
		out.Scheduled = &t
	}
	return out
}
