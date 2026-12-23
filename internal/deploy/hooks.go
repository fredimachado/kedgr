package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

type oneOffEngine interface {
	CreateContainer(context.Context, string, json.RawMessage) (string, error)
	StartContainer(context.Context, string) error
	WaitContainer(context.Context, string) (int, error)
	ContainerLogs(context.Context, string) ([]byte, error)
	InspectContainer(context.Context, string) (engine.ContainerSnapshot, error)
	StopContainer(context.Context, string, int) error
}

var ErrOneOffUncertain = errors.New("one-off outcome uncertain")

var errPreHookCreateUnconfirmed = fmt.Errorf("pre-deploy container create unconfirmed: %w", ErrOneOffUncertain)

// oneOffRetryDelay is the wait between an attempt that exited non-zero and the next one.
var oneOffRetryDelay = 5 * time.Second

// Journal ordinals of an operation's steps. Every attempt of a command has its own one-off container and intent, so a
// command owns a block of attemptsPerCommand ordinals and attempt a (0 to 5) uses the block's first ordinal plus a.
//
//	0..n          services of the rollout (n roles)
//	9000          migration source; 9001, 9002 Compose source and run; 9999 verification barrier
//	10000 + 10*i  pre-deploy command i (0-based), i < maxHooksPerList
//	15000         schema state before; 15010 migration apply; 15020 schema state after
//	20000 + 10*i  post-deploy command i, i < maxHooksPerList
//	30000..30002  schema revert steps, never retried (an exec of its own operation also uses 30000)
const (
	preHookOrdinal        = 10000
	schemaBeforeOrdinal   = 15000
	migrationApplyOrdinal = 15010
	schemaAfterOrdinal    = 15020
	postHookOrdinal       = 20000
	attemptsPerCommand    = 10
	maxHooksPerList       = 500
)

func (c *Controller) runPre(ctx context.Context, opID string, p preparedPlan) (string, string, error) {
	app := p.Request.Manifest.Apps[p.Request.App]
	if len(app.Hooks.PreDeploy) > maxHooksPerList {
		return "", "", errors.New("too many pre-deploy commands")
	}
	for i, h := range app.Hooks.PreDeploy {
		if h.Backup != "" {
			if err := c.runBackupHook(ctx, opID, p, "pre_hook", i+1, h.Backup); err != nil {
				return "", "", err
			}
			continue
		}
		if _, err := c.runRetrying(ctx, opID, p, oneOff{Ordinal: preHookOrdinal + attemptsPerCommand*i, Kind: "pre_hook", Argv: h.Run, Timeout: h.TimeoutDuration()}, h.RetryCount()); err != nil {
			return "", "", err
		}
	}
	m := app.Migrations
	if m == nil {
		return "", "", nil
	}
	// The migration cannot be stopped without leaving the schema half changed, so a cancel is refused until it is over.
	leave, err := c.enter(ctx, reasonMigration)
	if err != nil {
		return "", "", err
	}
	defer leave()
	timeout := m.TimeoutDuration()
	before, err := c.runOneOff(ctx, opID, p, oneOff{Ordinal: schemaBeforeOrdinal, Kind: "schema_before", Argv: m.Version, Version: true, Timeout: timeout})
	if err != nil {
		return "", "", err
	}
	// Only apply is retried: version only reads, and a half-applied migration is re-run only when the manifest says its
	// command is safe to run again.
	_, applyErr := c.runRetrying(ctx, opID, p, oneOff{Ordinal: migrationApplyOrdinal, Kind: "migration_apply", Argv: m.Apply, Timeout: timeout}, m.RetryCount())
	if errors.Is(applyErr, ErrOneOffUncertain) {
		return before, "", applyErr
	}
	after, afterErr := c.runOneOff(ctx, opID, p, oneOff{Ordinal: schemaAfterOrdinal, Kind: "schema_after", Argv: m.Version, Version: true, Timeout: timeout})
	if applyErr != nil {
		return before, after, applyErr
	}
	if afterErr != nil {
		return before, "", afterErr
	}
	return before, after, nil
}
func (c *Controller) runPost(ctx context.Context, opID string, p preparedPlan) error {
	hooks := p.Request.Manifest.Apps[p.Request.App].Hooks.PostDeploy
	if len(hooks) > maxHooksPerList {
		return errors.New("too many post-deploy commands")
	}
	for i, h := range hooks {
		if h.Backup != "" {
			if err := c.runBackupHook(ctx, opID, p, "post_hook", i+1, h.Backup); err != nil {
				return err
			}
			continue
		}
		if _, err := c.runRetrying(ctx, opID, p, oneOff{Ordinal: postHookOrdinal + attemptsPerCommand*i, Kind: "post_hook", Argv: h.Run, Timeout: h.TimeoutDuration()}, h.RetryCount()); err != nil {
			return err
		}
	}
	return nil
}

// runRetrying runs a command, and runs it again in a new one-off container after a non-zero exit, up to retries more
// times with oneOffRetryDelay between attempts. An attempt that timed out or whose outcome is otherwise uncertain is never
// retried: the command may still be running. The error of the last attempt is returned, with the number of attempts in its
// diagnostic. o.Ordinal is the journal ordinal of the first attempt.
func (c *Controller) runRetrying(parent context.Context, opID string, p preparedPlan, o oneOff, retries int) (string, error) {
	first, kind := o.Ordinal, o.Kind
	for attempt := 0; ; attempt++ {
		o.Ordinal, o.retried = first+attempt, attempt > 0
		v, err := c.runOneOff(parent, opID, p, o)
		var failure *oneOffFailure
		if err == nil || !errors.As(err, &failure) {
			return v, err
		}
		if attempt > 0 {
			failure.diagnostic.Attempts = attempt + 1
			if failure.diagnostic.Kind == "oneoff" {
				failure.public = oneOffReason(failure.diagnostic, failure.timedOut)
			}
		}
		if errors.Is(err, ErrOneOffUncertain) || attempt >= retries {
			return v, err
		}
		c.reportStep(parent, opID, fmt.Sprintf("%s failed; retrying (attempt %d of %d)", oneOffLabel(kind, commandIndex(kind, first)), attempt+2, retries+1))
		// A cancel ends the wait too: the next attempt then stops at once with the *Cancelled.
		waitCtx, stop := interruptible(parent)
		select {
		case <-waitCtx.Done():
		case <-time.After(oneOffRetryDelay):
		}
		stop()
		if parent.Err() != nil {
			return v, err
		}
	}
}

// reportStep tells whoever follows the operation what it does now. A step that cannot be recorded changes nothing.
func (c *Controller) reportStep(ctx context.Context, opID, text string) {
	data, _ := json.Marshal(api.StepEvent{Step: text})                        //nolint:errcheck // A string-only event always marshals.
	_ = c.Store.AppendEvent(ctx, opID, state.Event{Kind: "step", Data: data}) //nolint:errcheck // The command determines the outcome; this event only reports progress.
}

// oneOff is one command run in a new container of the prepared image.
type oneOff struct {
	Ordinal int
	// Kind is the kedgr.oneoff label and the intent's role: pre_hook, post_hook, schema_before, migration_apply, schema_after,
	// the schema revert steps, or run.
	Kind string
	// Role is the role whose environment the container takes. It is empty for a hook or a migration, which belong to the app.
	Role    string
	Argv    []string
	Version bool // the command prints a schema version, which is read from its output
	retried bool // an earlier attempt failed, and the retry notice already named the command
	Timeout time.Duration
	// Resources are the limits of the container. Nil means none.
	Resources *manifest.Resources
	// Volumes are the named volumes of the container, as the role writes them. Empty means none.
	Volumes []string
	// host is the Host of the server the container runs on, and server its name. runOneOff finds both with oneOffHost
	// when host is nil. A server other than the agent's, "" included, gets its diagnosis checked as a remote one's.
	host   Host
	server string
}

// runOneOff runs a command in a new container and waits for it. A cancel of the operation stops the container and ends the
// command with the *Cancelled, whether the cancel came before the command began or while it ran.
func (c *Controller) runOneOff(parent context.Context, opID string, p preparedPlan, o oneOff) (string, error) {
	if err := cancelledBy(parent); err != nil {
		return "", err
	}
	if o.host == nil {
		h, server, err := c.oneOffHost(parent, p, o.Role, o.Volumes)
		if err != nil {
			return "", err
		}
		o.host, o.server = h, server
	}
	v, err := c.runOneOffUntilDone(parent, opID, p, o)
	if err != nil {
		if cancel := cancelledBy(parent); cancel != nil {
			return "", c.settleCancelled(parent, o.host, opID, o.Ordinal, cancel, errors.Is(err, errPreHookCreateUnconfirmed))
		}
	}
	return v, err
}

// oneOffHost is the Host a one-off of the role runs on, roleHost's, with the volumes it mounts created there first when
// that is a registered server. It is refused on a server whose availability keeps it off the environment's network
// (canAttach). A one-off that mounts volumes first passes the deploy's data rules for its role (F2). A hook or a migration
// has no role, so it runs where the app's placement says.
func (c *Controller) oneOffHost(ctx context.Context, p preparedPlan, role string, mounts []string) (Host, string, error) {
	m, app := p.Request.Manifest, p.Request.App
	volumes := make([]string, 0, len(mounts))
	for _, raw := range mounts {
		mount, err := manifest.ParseMount(raw)
		if err != nil {
			return nil, "", err
		}
		volumes = append(volumes, mount.Source)
	}
	if err := c.dataStays(ctx, m, app, m.RoleWhere(app, role), volumes); err != nil {
		return nil, "", err
	}
	h, server, err := c.roleHost(ctx, m, app, role)
	if err != nil {
		return nil, "", err
	}
	if err := c.canAttach(ctx, server); err != nil {
		return nil, "", err
	}
	if err := c.ensureVolumes(ctx, h, server, m, app, volumes); err != nil {
		return nil, "", err
	}
	return h, server, nil
}

// settleCancelled stops the interrupted command, removes a pre-deploy hook's container, and journals the step as finished.
// It returns the *Cancelled once cleanup is journaled, or ErrOneOffUncertain when cleanup or its journal write cannot be confirmed.
func (c *Controller) settleCancelled(ctx context.Context, host Host, opID string, ordinal int, cancel error, createUnconfirmed bool) error {
	steps, err := c.Store.Intents(ctx, opID)
	if err != nil {
		return ErrOneOffUncertain
	}
	var step *state.Intent
	for i := range steps {
		if steps[i].Kind == "oneoff" && steps[i].Ordinal == ordinal {
			step = &steps[i]
		}
	}
	if step == nil {
		return cancel
	}
	var receipt struct {
		ID string `json:"id"`
	}
	if len(step.Receipt) > 0 && json.Unmarshal(step.Receipt, &receipt) != nil {
		return ErrOneOffUncertain
	}
	container := receipt.ID
	if container == "" {
		// Without a receipt, address the container by the name reserved in this step's intent.
		container = step.Name
	}
	e, ok := host.(oneOffEngine)
	if !ok {
		return ErrOneOffUncertain
	}
	stopCtx, done := captureContext(ctx)
	defer done()
	err = e.StopContainer(stopCtx, container, runStopGrace)
	if step.Role == "pre_hook" && (err == nil || statusIs(err, http.StatusNotModified)) {
		// Remove even a stopped container: Docker can report 304 before handling an interrupted start.
		remover, ok := e.(runEngine)
		if !ok {
			return ErrOneOffUncertain
		}
		err = remover.RemoveContainer(stopCtx, container)
	}
	// After a lost create reply, Docker can return 404 while it is still creating the container.
	if err != nil && (createUnconfirmed || !statusIs(err, http.StatusNotFound)) {
		return ErrOneOffUncertain
	}
	if step.Phase != "finished" {
		finished, _ := json.Marshal(struct { //nolint:errcheck // The receipt contains only a string and an integer.
			ID   string `json:"id"`
			Exit int    `json:"exit"`
		}{receipt.ID, -1})
		if err = c.Store.MarkStep(stopCtx, opID, ordinal, "finished", finished); err != nil {
			return ErrOneOffUncertain
		}
	}
	return cancel
}

// reserveOneOffMounts leases the resolved Docker volumes before any one-off container is created.
func (c *Controller) reserveOneOffMounts(ctx context.Context, p preparedPlan, volumes []string) (reservation, error) {
	if c.Reserve == nil {
		return reservation{}, nil
	}
	var claims []state.Claim
	for _, raw := range volumes {
		mount, err := manifest.ParseMount(raw)
		if err != nil {
			return reservation{}, err
		}
		claim := state.Claim{Kind: state.ClaimVolume, Name: p.Request.Manifest.VolumeName(p.Identity.Environment, mount.Source)}
		if !slices.Contains(claims, claim) {
			claims = append(claims, claim)
		}
	}
	return c.reserveClaims(ctx, claims)
}

func (c *Controller) runOneOffUntilDone(parent context.Context, opID string, p preparedPlan, o oneOff) (string, error) {
	ordinal, kind, argv, version, timeout := o.Ordinal, o.Kind, o.Argv, o.Version, o.Timeout
	if c.Store == nil || len(argv) == 0 || argv[0] == "" {
		return "", errors.New("invalid one-off command")
	}
	e, ok := o.host.(oneOffEngine)
	if !ok {
		return "", errors.New("one-off containers unavailable")
	}
	waitCtx, stop := interruptible(parent)
	defer stop()
	ctx, cancel := context.WithTimeout(waitCtx, timeout)
	defer cancel()
	name := fmt.Sprintf("kedgr-%s-%s-%s-%d", kind, c.id().Slug(), opID, ordinal)
	labels := c.id().Labels()
	labels["kedgr.operation"], labels["kedgr.oneoff"] = opID, kind
	spec, err := p.oneOffSpec(argv, o.Role, o.Resources, o.Volumes, labels, nil)
	if err != nil {
		return "", errors.New("one-off preparation failed")
	}
	if err = c.Store.RecordIntent(ctx, opID, state.Intent{Ordinal: ordinal, Kind: "oneoff", Role: kind, Name: name, Desired: spec}); err != nil {
		return "", errors.New("one-off journal failed")
	}
	createCtx, endCreate := ctx, func() {}
	if kind == "pre_hook" {
		if err = cancelledBy(parent); err != nil {
			return "", err
		}
		// Closing the create request on cancel can leave Docker creating the container after cleanup sees a 404.
		// Keep the hook deadline, but let the worker get the create reply before it settles an accepted cancel.
		deadline, _ := ctx.Deadline()
		createCtx, endCreate = context.WithDeadline(parent, deadline)
	}
	// The person who starts a run knows what runs.
	if kind != "run" && !o.retried {
		c.reportStep(parent, opID, "running "+oneOffLabel(kind, commandIndex(kind, ordinal)))
	}
	id, err := e.CreateContainer(createCtx, name, spec)
	endCreate()
	if err != nil || id == "" {
		var refusal *engine.StatusError
		if kind == "pre_hook" && !errors.As(err, &refusal) {
			return "", errPreHookCreateUnconfirmed
		}
		return "", ErrOneOffUncertain
	}
	receipt, _ := json.Marshal(struct { //nolint:errcheck // The receipt contains only a container ID string.
		ID string `json:"id"`
	}{id})
	if err = c.Store.MarkStep(ctx, opID, ordinal, "created", receipt); err != nil {
		return "", ErrOneOffUncertain
	}
	if err = c.Store.MarkStep(ctx, opID, ordinal, "start_pending", receipt); err != nil {
		return "", ErrOneOffUncertain
	}
	if err = e.StartContainer(ctx, id); err != nil {
		return "", c.uncertainOneOff(parent, ctx, o.host, o.server, err, id, kind, ordinal, timeout)
	}
	if err = c.Store.MarkStep(ctx, opID, ordinal, "started", receipt); err != nil {
		return "", ErrOneOffUncertain
	}
	exit, err := e.WaitContainer(ctx, id)
	if err != nil {
		return "", c.uncertainOneOff(parent, ctx, o.host, o.server, err, id, kind, ordinal, timeout)
	}
	receipt, _ = json.Marshal(struct { //nolint:errcheck // The receipt contains only strings and an integer.
		ID   string `json:"id"`
		Exit int    `json:"exit"`
	}{id, exit})
	if err = c.Store.MarkStep(ctx, opID, ordinal, "finished", receipt); err != nil {
		return "", ErrOneOffUncertain
	}
	if exit != 0 {
		// The evidence is read now: nothing removes the container, but the next steps of the operation may.
		capCtx, cancelCapture := captureContext(parent)
		d, logRead := c.captureOneOff(capCtx, o.host, o.server, id, kind)
		cancelCapture()
		d.Index = commandIndex(kind, ordinal)
		if d.ExitCode == nil {
			d.ExitCode = &exit
		}
		return "", &oneOffFailure{
			err:        fmt.Errorf("%s failed with exit code %d", kind, exit),
			diagnostic: d,
			public:     oneOffReason(d, false),
			host:       o.host,
			ordinal:    ordinal,
			logRead:    logRead,
		}
	}
	if !version {
		return "", nil
	}
	output, err := e.ContainerLogs(ctx, id)
	if err != nil {
		return "", errors.New("schema version unavailable")
	}
	v, err := safeVersion(output, p)
	if err != nil {
		// The container stays: nothing else holds what the command printed.
		return "", err
	}
	// Journal the version so recovery keeps the schema state even if this process never returns it.
	receipt, _ = json.Marshal(struct { //nolint:errcheck // The receipt contains only strings and an integer.
		ID      string `json:"id"`
		Exit    int    `json:"exit"`
		Version string `json:"version"`
	}{id, exit, v})
	if err = c.Store.MarkStep(ctx, opID, ordinal, "finished", receipt); err != nil {
		return "", ErrOneOffUncertain
	}
	if outputKept(receipt) {
		c.removeOneOff(parent, o.host, id)
	}
	return v, nil
}

// printsVersion says whether the journaled role is a schema version command, one with oneOff.Version set.
func printsVersion(role string) bool {
	switch role {
	case "schema_before", "schema_after", "revert_before", "revert_after":
		return true
	}
	return false
}

// outputKept says whether a step's journal receipt shows that nothing is lost with its container: it holds the version the
// command printed, or says that the command's log is stored with the operation. Only a version command's receipt does.
func outputKept(receipt json.RawMessage) bool {
	var r struct {
		Version  string `json:"version"`
		Evidence bool   `json:"evidence_stored"`
	}
	return json.Unmarshal(receipt, &r) == nil && (r.Version != "" || r.Evidence)
}

// keepEvidence journals that a failed version command's log is stored, and removes its container once the command has
// finished. One that may still run keeps its phase, so that recovery stops it first. A journal that cannot be written keeps
// the container for a prune.
func (c *Controller) keepEvidence(ctx context.Context, opID string, f *oneOffFailure) {
	ctx, cancel := captureContext(ctx)
	defer cancel()
	steps, err := c.Store.Intents(ctx, opID)
	if err != nil {
		return
	}
	for _, step := range steps {
		if step.Kind != "oneoff" || step.Ordinal != f.ordinal {
			continue
		}
		var fields map[string]any
		if json.Unmarshal(step.Receipt, &fields) != nil || fields == nil {
			return
		}
		fields["evidence_stored"] = true
		receipt, err := json.Marshal(fields)
		if err != nil || c.Store.MarkStep(ctx, opID, f.ordinal, step.Phase, receipt) != nil {
			return
		}
		if step.Phase == "finished" && outputKept(receipt) {
			c.removeOneOff(ctx, f.host, f.diagnostic.Container)
		}
		return
	}
}

// removeOneOff removes a command container that has nothing left to tell. A failure changes nothing: a prune still finds it.
func (c *Controller) removeOneOff(ctx context.Context, host any, container string) {
	e, ok := host.(hookPruner)
	if !ok {
		return
	}
	ctx, cancel := captureContext(ctx)
	defer cancel()
	_ = e.RemoveContainer(ctx, container) //nolint:errcheck // The container only stays until the next prune.
}

// terminal says how a one-off container serves a person: its standard input stays open and is attached, and a terminal is
// allocated when TTY is set. A batch one-off has none.
// terminal is how an attached one-off container is made: with a terminal or without, and with or without a log. NoLog is for a
// command whose output is the product, such as a database dump, which Docker would otherwise copy to a log on the server's disk.
type terminal struct{ TTY, NoLog bool }

// oneOffSpec is the Docker spec of a one-off container of the prepared image: the command as entrypoint and arguments, the
// environment of role, the labels, the limits, the named volumes of the role, and the shared network. Every kind of one-off is
// built here, so a hook, a run, a job and an interactive session differ only in the labels and in term, which is nil for a
// batch one. A hook belongs to the app and has no role, so it has no limits and no volumes.
func (p preparedPlan) oneOffSpec(argv []string, role string, limits *manifest.Resources, volumes []string, labels map[string]string, term *terminal) (json.RawMessage, error) {
	nano, memory, err := resourceLimits(limits)
	if err != nil {
		return nil, err
	}
	mounts, err := volumeMounts(volumes, func(v string) string { return p.Request.Manifest.VolumeName(p.Identity.Environment, v) })
	if err != nil {
		return nil, err
	}
	var host *hostConfig
	if nano != 0 || memory != 0 || len(mounts) > 0 || term != nil && term.NoLog {
		host = &hostConfig{NanoCPUs: nano, Memory: memory, Mounts: mounts}
		if term != nil && term.NoLog {
			host.LogConfig = &logConfig{Type: "none"}
		}
	}
	spec := struct {
		Image            string            `json:"Image"`
		Entrypoint       []string          `json:"Entrypoint"`
		Cmd              []string          `json:"Cmd"`
		Env              []string          `json:"Env,omitempty"`
		Labels           map[string]string `json:"Labels"`
		HostConfig       *hostConfig       `json:"HostConfig,omitempty"`
		NetworkingConfig any               `json:"NetworkingConfig"`
		Tty              bool              `json:"Tty,omitempty"`
		OpenStdin        bool              `json:"OpenStdin,omitempty"`
		StdinOnce        bool              `json:"StdinOnce,omitempty"`
		AttachStdin      bool              `json:"AttachStdin,omitempty"`
		AttachStdout     bool              `json:"AttachStdout,omitempty"`
		AttachStderr     bool              `json:"AttachStderr,omitempty"`
	}{Image: p.Image, Entrypoint: argv[:1], Cmd: argv[1:], Env: p.containerEnv(role), Labels: labels, HostConfig: host,
		NetworkingConfig: map[string]any{"EndpointsConfig": map[string]any{p.NetworkID: map[string]any{}}}}
	if term != nil {
		spec.Tty, spec.OpenStdin, spec.StdinOnce, spec.AttachStdin, spec.AttachStdout, spec.AttachStderr = term.TTY, true, true, true, true, true
	}
	return json.Marshal(spec)
}

// uncertainOneOff is the error of a one-off whose outcome is unknown, such as one that ran past its time limit. It carries
// what the container shows so far and leaves the container alone: recovery stops it.
func (c *Controller) uncertainOneOff(parent, ctx context.Context, host Host, server string, cause error, id, kind string, ordinal int, timeout time.Duration) error {
	capCtx, cancel := captureContext(parent)
	defer cancel()
	d, logRead := c.captureOneOff(capCtx, host, server, id, kind)
	d.Index = commandIndex(kind, ordinal)
	timedOut := errors.Is(cause, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
	if timedOut {
		addNote(&d, errTimedOut+" after "+timeout.String())
	}
	return &oneOffFailure{
		err:        ErrOneOffUncertain,
		diagnostic: d,
		public:     oneOffReason(d, timedOut),
		timedOut:   timedOut,
		host:       host,
		ordinal:    ordinal,
		logRead:    logRead,
	}
}

// commandIndex is the 1-based position of a pre or post-deploy command among the manifest's, or 0 for any other one-off.
func commandIndex(kind string, ordinal int) int {
	switch {
	case kind == "pre_hook" && ordinal >= preHookOrdinal:
		return (ordinal-preHookOrdinal)/attemptsPerCommand + 1
	case kind == "post_hook" && ordinal >= postHookOrdinal:
		return (ordinal-postHookOrdinal)/attemptsPerCommand + 1
	}
	return 0
}
func safeVersion(output []byte, p preparedPlan) (string, error) {
	if len(output) > 1024 || !utf8.Valid(output) {
		return "", errors.New("invalid schema version")
	}
	s := strings.TrimSuffix(string(output), "\n")
	s = strings.TrimSuffix(s, "\r")
	if s == "" || strings.ContainsAny(s, "\r\n") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", errors.New("invalid schema version")
	}
	private := map[string]bool{}
	for _, name := range p.Request.Manifest.Apps[p.Request.App].Env.SensitiveVars() {
		private[name] = true
	}
	for _, entry := range p.Env {
		key, value, ok := strings.Cut(entry, "=")
		if ok && private[key] && value != "" && strings.Contains(s, value) {
			return "", errors.New("invalid schema version")
		}
	}
	if p.Auth != nil && p.Auth.Password != "" && strings.Contains(s, p.Auth.Password) {
		return "", errors.New("invalid schema version")
	}
	return s, nil
}

// recoverHooks never restarts a potentially executed command. A one-off's container may be on any server, so every
// server is asked for it by its unique name; a server that cannot answer leaves the recovery unfinished.
func (c *Controller) recoverHooks(ctx context.Context, opID string) error {
	hosts, err := c.oneOffServers(ctx)
	if err != nil {
		return errors.New("one-off recovery unavailable")
	}
	steps, err := c.Store.Intents(ctx, opID)
	if err != nil {
		return err
	}
	for _, step := range steps {
		if step.Kind != "oneoff" {
			continue
		}
		for _, e := range hosts {
			if err := c.recoverOneOff(ctx, e, opID, step); err != nil {
				return err
			}
		}
	}
	return nil
}

// oneOffServers is the one-off engine of every server a one-off may have run on, which is every server but one with no kedgr
// node. Any other fault is an error: that server's one-offs cannot be seen.
func (c *Controller) oneOffServers(ctx context.Context) ([]oneOffEngine, error) {
	hs := c.hosts()
	if hs == nil {
		return nil, errHostsUnavailable
	}
	servers, err := hs.Servers(ctx)
	if err != nil {
		return nil, err
	}
	var engines []oneOffEngine
	for _, s := range servers {
		h, err := hs.Host(ctx, s)
		var fault *engine.ServerError
		if errors.As(err, &fault) && fault.Fault == engine.ServerUnregistered {
			continue
		}
		if err != nil {
			return nil, err
		}
		e, ok := h.(oneOffEngine)
		if !ok {
			return nil, errors.New("one-off containers unavailable")
		}
		engines = append(engines, e)
	}
	return engines, nil
}

// recoverOneOff stops the step's container on one server, if that server holds it, and then removes it when the journal
// shows that its output is kept. After an agent that died mid-command it does not, and the container stays.
func (c *Controller) recoverOneOff(ctx context.Context, e oneOffEngine, opID string, step state.Intent) error {
	live, err := e.InspectContainer(ctx, step.Name)
	if err != nil {
		var status *engine.StatusError
		if errors.As(err, &status) && status.Code == 404 {
			return nil
		}
		return errors.New("one-off recovery inspection failed")
	}
	if !c.id().Owns(live.Labels) || live.Labels["kedgr.operation"] != opID || live.Labels["kedgr.oneoff"] != step.Role {
		return errors.New("one-off recovery ownership mismatch")
	}
	if live.Running {
		if err = e.StopContainer(ctx, live.ID, 10); err != nil {
			return errors.New("one-off recovery stop failed")
		}
		live, err = e.InspectContainer(ctx, live.ID)
		if err != nil || live.Running {
			return errors.New("one-off recovery stop unconfirmed")
		}
	}
	if outputKept(step.Receipt) {
		c.removeOneOff(ctx, e, live.ID)
	}
	return nil
}
