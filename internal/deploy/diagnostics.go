package deploy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

const (
	diagnosticTasksPerRole = 5
	diagnosticCallTimeout  = 5 * time.Second
	diagnosticCaptureLimit = time.Minute
	diagnosticStoreTimeout = 10 * time.Second
	diagnosticLogLines     = 200
	diagnosticLogBytes     = 64 << 10
	diagnosticTotalBytes   = 1 << 20
	maxReasonBytes         = 300
	maxSwarmErrorBytes     = 100

	// errTimedOut is the Error of a one-off that did not finish within its time limit.
	errTimedOut = "timed out"
	// errLogsUnavailable marks output that could not be read or safely kept.
	errLogsUnavailable = "logs unavailable"
)

// Diagnostic is evidence about one failed piece of an operation.
type Diagnostic = api.Diagnostic

// rolloutDiagnostic keeps capture notes out of the task error used to explain a rollout failure,
// and carries the private reviewed TaskExcerpt separately from sealed Diagnostic JSON.
type rolloutDiagnostic struct {
	Diagnostic
	notes          []string
	excerpt        reason.TaskExcerpt
	timedOut       bool
	backupCategory reason.BackupCategory
}

// diagnosticEngine is what capture needs from Docker beyond the rollout. An engine without it records the Swarm view only.
type diagnosticEngine interface {
	DiagnoseContainer(context.Context, string) (engine.ContainerDiagnosis, error)
	LogTail(context.Context, string, int, int) (string, bool, error)
}

// oneOffFailure carries the evidence of a failed one-off up to the operation that ran it.
type oneOffFailure struct {
	err        error
	diagnostic Diagnostic
	public     reason.Reason
	timedOut   bool
}

func (f *oneOffFailure) Error() string { return f.err.Error() }
func (f *oneOffFailure) Unwrap() error { return f.err }

// failureDiagnostics returns the evidence a failed hook or migration carried, or nil.
func failureDiagnostics(err error) []Diagnostic {
	var f *oneOffFailure
	if errors.As(err, &f) {
		return []Diagnostic{f.diagnostic}
	}
	return nil
}

// captureContext outlives the context of the operation that failed, whose deadline has usually passed by now.
func captureContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), diagnosticCaptureLimit)
}

// Redactor is redactor for callers outside the package: a function that replaces every managed secret value in its argument,
// or false when the secrets cannot be read.
func (c *Controller) Redactor(ctx context.Context) (func(string) string, bool) {
	return c.redactor(ctx)
}

// inventoryRedactors acquires the complete managed secret inventory once and builds both
// redactors from the same matcher: the unbounded reason.Redactor for typed excerpts and
// the 64 KiB-bounded diagnostic output redactor. When the secrets cannot be read, it
// returns a zero reason.Redactor and a diagnostic redactor that discards all text.
func (c *Controller) inventoryRedactors(ctx context.Context) (reason.Redactor, func(string) string) {
	if c.inventoryStore() == nil {
		return reason.Redactor{}, func(string) string { return "" }
	}
	secrets, err := c.redactionValues(ctx)
	if err != nil {
		return reason.Redactor{}, func(string) string { return "" }
	}
	matcher := newSecretMatcher(secrets)
	return reason.NewRedactor(func(s string) string { return matcher.redactAll([]byte(s)) }),
		func(s string) string { return matcher.redactOutput([]byte(s)) }
}

// redactor returns a function that replaces every managed secret value in its argument and bounds the result to
// 64 KiB. It reports false when the secrets cannot be read: nothing that might hold one is stored then.
func (c *Controller) redactor(ctx context.Context) (func(string) string, bool) {
	ex, diag := c.inventoryRedactors(ctx)
	if !ex.Ready() {
		return nil, false
	}
	return diag, true
}

// unboundedRedactor returns a Redactor that replaces every managed secret value (literal, JSON-escaped, or
// Go-escaped) without prefix truncation, so capture adapters can drop leading partial lines and apply their
// own tail or excerpt bound. It returns a zero Redactor when the secrets cannot be read.
func (c *Controller) unboundedRedactor(ctx context.Context) reason.Redactor {
	ex, _ := c.inventoryRedactors(ctx)
	return ex
}

func addNote(d *Diagnostic, note string) {
	if note == "" {
		return
	}
	if d.Error == "" {
		d.Error = note
	} else if !strings.Contains(d.Error, note) {
		d.Error += "; " + note
	}
}

// dockerHealth is Docker's closed set of health states, with the empty state of a container that has no health check.
var dockerHealth = map[string]bool{"": true, "starting": true, "healthy": true, "unhealthy": true, "none": true}

// dockerStates is Docker's closed set of container states, with the empty state of an inspect that gives none.
var dockerStates = map[string]bool{"": true, "created": true, "running": true, "paused": true, "restarting": true, "removing": true, "exited": true, "dead": true}

// errContainerHidden is the note for a registered server's untrusted remote container error.
const errContainerHidden = "container error not shown"

// remoteDiagnosis reads a container on a registered server, through its node. The node's answer is checked like any
// input from outside the agent: a container state or health state outside Docker's set becomes "unknown", and any
// nonempty container error becomes a fixed note.
type remoteDiagnosis struct{ diagnosticEngine }

func (r remoteDiagnosis) DiagnoseContainer(ctx context.Context, id string) (engine.ContainerDiagnosis, error) {
	d, err := r.diagnosticEngine.DiagnoseContainer(ctx, id)
	if err != nil {
		return d, err
	}
	if !dockerStates[d.State] {
		d.State = "unknown"
	}
	if !dockerHealth[d.Health] {
		d.Health = "unknown"
	}
	if d.Error != "" {
		d.Error = errContainerHidden
	}
	return d, nil
}

// errServerTimedOut refuses a read of a server that has already timed out in the same capture. Its text is the note.
var errServerTimedOut = errors.New("server timed out")

// stallGuard is one server's diagnosticEngine for one capture. Once a read of the server times out, it sends the server no
// further read in that capture, so one stalled server cannot spend the capture's budget on each task it ran. A capture
// reads its tasks one at a time.
type stallGuard struct {
	de       diagnosticEngine
	timedOut bool
}

func (g *stallGuard) DiagnoseContainer(ctx context.Context, id string) (engine.ContainerDiagnosis, error) {
	if g.timedOut {
		return engine.ContainerDiagnosis{}, errServerTimedOut
	}
	d, err := g.de.DiagnoseContainer(ctx, id)
	g.timedOut = readTimedOut(ctx, err)
	return d, err
}

func (g *stallGuard) LogTail(ctx context.Context, id string, lines, maxBytes int) (string, bool, error) {
	if g.timedOut {
		return "", false, errServerTimedOut
	}
	text, truncated, err := g.de.LogTail(ctx, id, lines, maxBytes)
	g.timedOut = readTimedOut(ctx, err)
	return text, truncated, err
}

func readTimedOut(ctx context.Context, err error) bool {
	return err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded))
}

func diagnosticReadNote(ctx context.Context, err error, timedOut, unavailable string) string {
	var status *engine.StatusError
	switch {
	case errors.Is(err, errServerTimedOut):
		return errServerTimedOut.Error()
	case errors.As(err, &status) && status.Code == 404:
		return "container not found"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		return timedOut
	default:
		return unavailable
	}
}

// inspectInto adds the container evidence and reports whether the same inspect showed a running, healthy container.
func inspectInto(ctx context.Context, de diagnosticEngine, d *Diagnostic, redact func(string) string) (healthy bool, note string) {
	callCtx, cancel := context.WithTimeout(ctx, diagnosticCallTimeout)
	defer cancel()
	diag, err := de.DiagnoseContainer(callCtx, d.Container)
	if err != nil {
		return false, diagnosticReadNote(callCtx, err, "container inspect timed out", "container unavailable")
	}
	if diag.OOMKilled {
		d.OOMKilled = true
	}
	if diag.Error != "" {
		note = redact(diag.Error)
	}
	if d.State == "" {
		d.State = diag.State
	}
	switch diag.State {
	case "exited", "dead":
		if d.State == "running" || d.State == "starting" {
			d.State = diag.State
		}
		code := diag.ExitCode
		d.ExitCode = &code
	}
	d.Health = diag.Health
	for _, probe := range diag.HealthLog {
		probe.Output = redact(probe.Output)
		d.HealthLog = append(d.HealthLog, probe)
	}
	return diag.Running && diag.Health == "healthy", note
}

// logsInto adds the container's redacted last lines or returns a note when it cannot keep them.
func logsInto(ctx context.Context, de diagnosticEngine, d *Diagnostic, redact func(string) string, redactable bool) string {
	if !redactable {
		return errLogsUnavailable
	}
	callCtx, cancel := context.WithTimeout(ctx, diagnosticCallTimeout)
	defer cancel()
	text, truncated, err := de.LogTail(callCtx, d.Container, diagnosticLogLines, diagnosticLogBytes)
	if err != nil {
		return diagnosticReadNote(callCtx, err, "logs timed out", errLogsUnavailable)
	}
	d.Logs = redact(text)
	d.Truncated = truncated
	return ""
}

// taskExcerptCapturer holds one capture pass's acquired secret redactor so captureRollout
// does not re-read the secret inventory per task.
type taskExcerptCapturer struct {
	redactor reason.Redactor
}

func (c *Controller) newTaskExcerptCapturer(ctx context.Context) taskExcerptCapturer {
	return taskExcerptCapturer{redactor: c.unboundedRedactor(ctx)}
}

func (cap taskExcerptCapturer) capture(task engine.ServiceTask) reason.TaskExcerpt {
	if !cap.redactor.Ready() {
		return reason.TaskExcerpt{}
	}
	raw := task.Err
	if raw == "" && (task.State == "rejected" || task.State == "failed") {
		raw = task.Message
	}
	if raw == "" {
		return reason.TaskExcerpt{}
	}
	return reason.CaptureTaskExcerpt(cap.redactor.Redact(raw))
}

// captureTaskExcerpt is the reviewed deploy adapter that reads only a Swarm task's Err
// (or Message for a rejected or failed task), redacts it against the complete managed
// secret inventory, and returns a bounded TaskExcerpt. When the secret inventory cannot
// be read, it returns a zero TaskExcerpt.
func (c *Controller) captureTaskExcerpt(ctx context.Context, task engine.ServiceTask) reason.TaskExcerpt {
	return c.newTaskExcerptCapturer(ctx).capture(task)
}

// captureRollout collects evidence for every task of the operation's generation of every role in the rollout, before
// compensation removes anything: newest tasks first, at most five per role, including failed, shut down and rejected ones.
// A task that runs healthy needs none. Each Docker call has a short timeout, and a piece that cannot be read is recorded
// as a capture note. The role set records uptime roles with full replica coverage at capture time.
func (c *Controller) captureRollout(ctx context.Context, opID string, work []roleWork) ([]rolloutDiagnostic, map[string]bool) {
	redactor, redact := c.inventoryRedactors(ctx)
	capturer := taskExcerptCapturer{redactor: redactor}
	hostOf := c.taskDiagnosticHosts()
	var out []rolloutDiagnostic
	ready := make(map[string]bool)
	uncovered := make(map[string]bool)
	for _, w := range work {
		evidence, covered := c.captureRole(ctx, opID, w.intent, hostOf, capturer, redact)
		out = append(out, evidence...)
		if covered {
			if !uncovered[w.intent.Role] {
				ready[w.intent.Role] = true
			}
		} else {
			uncovered[w.intent.Role] = true
			delete(ready, w.intent.Role)
		}
	}
	return out, ready
}

// taskDiagnosticHost answers the server of a task, the host that reads its evidence there, or the note that says why
// there is none. A task without a container has no evidence to read: it gets its server only.
type taskDiagnosticHost func(ctx context.Context, t engine.ServiceTask) (server string, de diagnosticEngine, note string)

// taskDiagnosticHosts reads each task's evidence on the server that runs it. It looks each server's host up once for one
// capture, and reads it through a stallGuard; a registered server's inspect is checked by remoteDiagnosis. A server whose
// host fails gets its public ServerError text as the note, so it names the server; any other failure the note
// "container unavailable".
func (c *Controller) taskDiagnosticHosts() taskDiagnosticHost {
	type found struct {
		de   diagnosticEngine
		note string
	}
	servers := map[string]found{}
	return func(ctx context.Context, t engine.ServiceTask) (string, diagnosticEngine, string) {
		hs := c.hosts()
		if hs == nil {
			return "", nil, ""
		}
		server, err := hs.ServerOf(ctx, t.NodeID)
		if err != nil {
			return "", nil, "container unavailable"
		}
		if t.ContainerID == "" {
			return server, nil, ""
		}
		f, ok := servers[server]
		if !ok {
			h, err := hs.Host(ctx, server)
			var serverErr *engine.ServerError
			switch {
			case errors.As(err, &serverErr):
				f.note = serverErr.Error()
			case err != nil:
				f.note = "container unavailable"
			default:
				if de, ok := h.(diagnosticEngine); ok {
					if server != hs.AgentServer() {
						de = remoteDiagnosis{de}
					}
					f.de = &stallGuard{de: de}
				}
			}
			servers[server] = f
		}
		return server, f.de, f.note
	}
}

func (c *Controller) captureRole(ctx context.Context, opID string, intent state.Intent, hostOf taskDiagnosticHost, capturer taskExcerptCapturer, redact func(string) string) ([]rolloutDiagnostic, bool) {
	role, name, serviceID, uptime := intent.Role, intent.Name, intent.ServiceID, intent.Uptime
	unavailable := func(note string) []rolloutDiagnostic {
		d := Diagnostic{Kind: "task", Name: name, Role: role, Captured: time.Now().UTC()}
		return []rolloutDiagnostic{{Diagnostic: d, notes: []string{note}}}
	}
	callCtx, cancel := context.WithTimeout(ctx, diagnosticCallTimeout)
	defer cancel()
	if serviceID == "" {
		live, err := c.engine().InspectService(callCtx, name)
		if err != nil {
			var status *engine.StatusError
			if errors.As(err, &status) && status.Code == 404 {
				return nil, false // the role was never created
			}
			return unavailable("service unavailable"), false
		}
		serviceID = live.ID
	}
	tasks, err := c.engine().ServiceTasks(callCtx, serviceID)
	if err != nil {
		return unavailable("tasks unavailable"), false
	}
	var mine []engine.ServiceTask
	global := isGlobalSpec(intent.Desired)
	readySlots := make(map[uint64]bool)
	readyNodes := make(map[string]bool)
	now := time.Now()
	for _, t := range tasks {
		if t.ServiceID != serviceID || t.Labels["kedgr.operation"] != opID {
			continue
		}
		if uptime > 0 {
			if qualifies, _ := taskReady(ctx, c.rollout(), t, global, uptime, now); qualifies {
				if global {
					readyNodes[t.NodeID] = true
				} else {
					readySlots[t.Slot] = true
				}
				continue
			}
		}
		mine = append(mine, t)
	}
	readyCount := len(readySlots)
	var desired int
	var desiredErr error
	if global {
		readyCount = len(readyNodes)
		live, inspectErr := c.engine().InspectService(callCtx, name)
		if inspectErr != nil {
			desiredErr = inspectErr
		} else {
			desired, desiredErr = snapshotDesiredTasks(live)
		}
	} else {
		desired, desiredErr = replicatedDesiredTasks(intent.Desired)
	}
	covered := readyCount > 0 && desiredErr == nil && desired > 0 && readyCount >= desired
	sort.SliceStable(mine, func(i, j int) bool {
		if !mine[i].Timestamp.Equal(mine[j].Timestamp) {
			return mine[i].Timestamp.After(mine[j].Timestamp)
		}
		return mine[i].Version > mine[j].Version
	})
	var out []rolloutDiagnostic
	for _, t := range mine {
		if len(out) == diagnosticTasksPerRole {
			break
		}
		d := Diagnostic{Kind: "task", Name: name, Role: role, TaskID: t.ID, Container: t.ContainerID, State: t.State, Captured: time.Now().UTC()}
		excerpt := capturer.capture(t)
		if t.Err != "" {
			d.Error = redact(t.Err)
		} else if t.State == "rejected" || t.State == "failed" {
			d.Error = redact(t.Message)
		}
		if t.ExitCode != nil {
			code := *t.ExitCode
			d.ExitCode = &code
		}
		var notes []string
		// Every placed task names its server, even one rejected before it had a container; only a container is read.
		if t.NodeID != "" || t.ContainerID != "" {
			server, de, note := hostOf(ctx, t)
			d.Server = server
			switch {
			case t.ContainerID == "":
			case de != nil:
				healthy, inspectNote := inspectInto(ctx, de, &d, redact)
				if uptime == 0 && t.State == "running" && healthy {
					continue
				}
				notes = []string{inspectNote, logsInto(ctx, de, &d, redact, capturer.redactor.Ready())}
			default:
				notes = []string{note}
			}
		}
		out = append(out, rolloutDiagnostic{Diagnostic: d, notes: notes, excerpt: excerpt})
	}
	return out, covered
}

// captureOneOff collects evidence for a failed or timed-out one-off container on server's host: its state, exit code,
// error and last lines of output. Any server but the agent's is read through remoteDiagnosis, as a task there is.
func (c *Controller) captureOneOff(ctx context.Context, host Host, server, containerID, role string) Diagnostic {
	d := Diagnostic{Kind: "oneoff", Name: role, Container: containerID, Captured: time.Now().UTC()}
	de, ok := host.(diagnosticEngine)
	if !ok || containerID == "" {
		return d
	}
	if hs := c.hosts(); hs == nil || server != hs.AgentServer() {
		de = remoteDiagnosis{de}
	}
	redact, redactable := c.redactor(ctx)
	if !redactable {
		redact = func(string) string { return "" }
	}
	_, note := inspectInto(ctx, de, &d, redact)
	addNote(&d, note)
	addNote(&d, logsInto(ctx, de, &d, redact, redactable))
	return d
}

// capDiagnostics keeps the stored size of the diagnostics within diagnosticTotalBytes. It drops the logs of the oldest
// diagnostics, which come last, first, and marks each one Truncated.
func capDiagnostics(d []Diagnostic) []Diagnostic {
	sizes := make([]int, len(d))
	total := 0
	for i := range d {
		b, _ := json.Marshal(d[i]) //nolint:errcheck // Diagnostic fields are strings, numbers and valid captured or decoded timestamps.
		sizes[i] = len(b)
		total += len(b)
	}
	for i := len(d) - 1; i >= 0 && total > diagnosticTotalBytes; i-- {
		if d[i].Logs == "" {
			continue
		}
		total -= len(d[i].Logs)
		d[i].Logs = ""
		d[i].Truncated = true
	}
	return d
}

// storeDiagnostics keeps the evidence with the operation. A failure to store it must not hide the failure it explains.
// Storing has its own short bound, apart from ctx: a capture that used up its budget still keeps what it read.
func (c *Controller) storeDiagnostics(ctx context.Context, opID string, d []Diagnostic) {
	if len(d) > 0 && c.Store != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), diagnosticStoreTimeout)
		defer cancel()
		items := make([]json.RawMessage, 0, len(d))
		unencodable := 0
		for _, item := range d {
			if b, err := json.Marshal(item); err == nil {
				items = append(items, b)
			} else {
				unencodable++
			}
		}
		err := c.Store.PutDiagnostics(ctx, opID, items)
		if err == nil && unencodable == 0 {
			return
		}
		category := "state_write_failed"
		switch {
		case err == nil:
			category = "encoding_failed"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			category = "deadline_exceeded"
		}
		// The logger in ctx names the operation. The error's text stays out: it can hold a path.
		logctx.From(ctx, c.Log).WarnContext(ctx, "diagnostics not stored", "error_category", category, "unencodable_items", unencodable)
	}
}

// recordRolloutFailure captures and stores the evidence of a failed rollout and returns the public reason. It runs before
// anything is cleaned up. The fallback applies when the evidence names no failing role.
func (c *Controller) recordRolloutFailure(ctx context.Context, opID string, work []roleWork, fallback reason.Reason, gaveUp *errStartAttempts) reason.Reason {
	capCtx, cancel := captureContext(ctx)
	defer cancel()
	captured, ready := c.captureRollout(capCtx, opID, work)
	if gaveUp != nil {
		// Attempt exhaustion takes precedence over ready coverage in the convergence watch.
		delete(ready, gaveUp.Role)
	}
	evidence := make([]Diagnostic, 0, len(captured))
	var failed []rolloutDiagnostic
	for _, item := range captured {
		d := item.Diagnostic
		if gaveUp != nil && d.Role == gaveUp.Role {
			d.GaveUpAfter = gaveUp.Limit
		}
		if !ready[d.Role] {
			failed = append(failed, rolloutDiagnostic{Diagnostic: d, excerpt: item.excerpt})
		}
		for _, note := range item.notes {
			addNote(&d, note)
		}
		evidence = append(evidence, d)
	}
	c.storeDiagnostics(capCtx, opID, capDiagnostics(evidence))
	return summarizeEvidence(failed, fallback)
}

// recordComposeUpFailure stores what a failed up, upErr, left to show. On the agent's server that is the tail of its
// stderr, with every secret value the agent knows redacted (composeSecretValues). On another server Compose reads files
// the agent never sees, such as one an extends.file names, and the configuration it prints no longer names them, so
// nothing the agent holds can account for what stderr may echo: the diagnostic is always the fixed errLogsUnavailable,
// with up's exit status when it has one (4d review F1).
func (c *Controller) recordComposeUpFailure(ctx context.Context, opID string, req Request, site composeSite, upErr error, stderr []byte) {
	if site.remote {
		capCtx, cancel := captureContext(ctx)
		defer cancel()
		d := Diagnostic{Kind: "compose", Name: "up", Server: site.server, Error: errLogsUnavailable, Captured: time.Now().UTC()}
		var exit *engine.ComposeExitError
		if errors.As(upErr, &exit) {
			code := exit.Code
			d.ExitCode = &code
		}
		c.storeDiagnostics(capCtx, opID, capDiagnostics([]Diagnostic{d}))
		return
	}
	if len(stderr) == 0 {
		return
	}
	capCtx, cancel := captureContext(ctx)
	defer cancel()
	d := Diagnostic{Kind: "compose", Name: "up", Captured: time.Now().UTC()}
	values, err := c.composeSecretValues(capCtx, req)
	if err != nil {
		d.Error = errLogsUnavailable
	} else {
		id := scope.ID{Project: req.Manifest.Project, Environment: c.Environment}
		d.Logs, d.Truncated = composeDiagnosticTail(stderr, values, id)
	}
	c.storeDiagnostics(capCtx, opID, capDiagnostics([]Diagnostic{d}))
}

// composeSecretValues are the secret values Compose may show about req's app: the stored secrets, each sensitive variable
// as it is and as .env spells it, and the registry auth. It fails when any of the secrets cannot be read.
func (c *Controller) composeSecretValues(ctx context.Context, req Request) ([][]byte, error) {
	stored, err := c.redactionValues(ctx)
	if err != nil {
		return nil, err
	}
	return c.withComposeAppSecrets(ctx, req, stored)
}

// withComposeAppSecrets is composeSecretValues for a caller that already has stored, the redactionValues. Only what it adds
// depends on the app.
func (c *Controller) withComposeAppSecrets(ctx context.Context, req Request, stored [][]byte) ([][]byte, error) {
	vars, err := c.resolveEnv(ctx, req.Manifest.Apps[req.App].Env)
	if err != nil {
		return nil, err
	}
	values := slices.Clone(stored)
	for _, v := range vars {
		if v.Sensitive {
			values = append(values, []byte(v.Value))
			// .env double-quotes a value with a single quote and escapes \, " and $ in it (composeEnvValue).
			if escaped := composeEnvEscaper.Replace(v.Value); escaped != v.Value {
				values = append(values, []byte(escaped))
			}
		}
	}
	// The registry auth up runs with is base64 of user:password, which the password alone does not match (R-S2).
	for _, host := range sortedKeys(req.Manifest.Registries) {
		reg := req.Manifest.Registries[host]
		if _, value, err := c.Store.Secret(ctx, reg.PasswordSecret); err == nil {
			values = append(values, []byte(base64.StdEncoding.EncodeToString([]byte(reg.Username+":"+string(value)))))
		}
	}
	return values, nil
}

// composeSecrets finds an app's secrets in the values Compose filled in. The zero value finds none.
type composeSecrets struct {
	values [][]byte
	unread bool // the secrets could not be read, so every value counts as holding one
}

func (c *Controller) composeSecretsOf(ctx context.Context, req Request) composeSecrets {
	values, err := c.composeSecretValues(ctx, req)
	return composeSecrets{values: values, unread: err != nil}
}

// in reports whether part, cut at a colon from whole, holds a secret or a piece of one.
func (s composeSecrets) in(part, whole string) bool {
	return s.unread || holdsComposeSecret(part, whole, s.values)
}

// isPort reports whether published, a port or a range, or one end of it is a secret. A port that only contains one is
// not: a secret 80 must not hide 8080. Compose (v5.5.1) drops a leading zero in the short syntax and keeps it in the long one.
func (s composeSecrets) isPort(published string) bool {
	if s.unread {
		return true
	}
	low, high, _ := strings.Cut(published, "-")
	for _, secret := range s.values {
		value := strings.TrimLeft(string(secret), "0")
		for _, port := range []string{published, low, high} {
			if value != "" && strings.TrimLeft(port, "0") == value {
				return true
			}
		}
	}
	return false
}

// holdsComposeSecret reports whether part, cut at a colon from whole, a value `compose config` printed, holds one of
// secrets as it is or as Compose (v5.5.1) leaves it in a path. Compose prints each $ as $$, replaces a leading ~ with the
// home directory, and joins a relative path to the project directory, which cleans it and lets a leading .. climb out of
// what precedes it. A secret with a colon may itself have been cut, so it is looked for in whole.
func holdsComposeSecret(part, whole string, secrets [][]byte) bool {
	part, whole = strings.ReplaceAll(part, "$$", "$"), strings.ReplaceAll(whole, "$$", "$")
	for _, secret := range secrets {
		value := string(secret)
		for _, form := range []string{value, cleanedComposePath(value)} {
			if form != "" && (strings.Contains(part, form) || strings.Contains(form, ":") && strings.Contains(whole, form)) {
				return true
			}
		}
		for _, mount := range composeMountForms(value) {
			if strings.HasSuffix(whole, mount) {
				return true
			}
		}
	}
	return false
}

// cleanedComposePath is what is sure to be left of value, a path or the end of one, once Compose has joined and cleaned it.
func cleanedComposePath(value string) string {
	return strings.Trim(path.Clean("/"+strings.TrimPrefix(value, "~")), "/")
}

// composeMountForms are the ways "source:target" can end when value ends a mount in the short syntax. Compose (v5.5.1)
// takes the mode after a second colon away, unknown words included, always cleans the target, and cleans a relative
// source. The source alone is no form: a URL's scheme would then hide every path that ends in the same word.
func composeMountForms(value string) []string {
	parts := strings.Split(value, ":")
	if len(parts) > 2 {
		parts = parts[:len(parts)-1]
	}
	last := len(parts) - 1
	if last == 0 {
		return nil
	}
	source, target := strings.Join(parts[:last], ":"), path.Clean(parts[last])
	var forms []string
	for _, source := range []string{source, cleanedComposePath(source)} {
		if source != "" {
			forms = append(forms, source+":"+target)
		}
	}
	return forms
}

func composeDiagnosticTail(stderr []byte, secrets [][]byte, id scope.ID) (logs string, truncated bool) {
	stderr = stderr[max(0, len(stderr)-engine.MaxComposeOutput-1):]
	window := max(0, len(stderr)-engine.MaxComposeOutput)
	tokens := regexp.MustCompile(id.TokenExpression())
	matcher := newSecretMatcher(secrets)
	ends := composeCredentialEnds(stderr, secrets, matcher, id, tokens, window > 0)
	if !utf8.Valid(stderr) {
		// Repair can join bytes that form a credential. Map those matches back so they merge with raw matches.
		repaired, offsets := composeUTF8Offsets(stderr)
		for i, end := range composeCredentialEnds(repaired, secrets, matcher, id, tokens, window > 0) {
			if end > 0 {
				start := offsets[i]
				ends[start] = max(ends[start], offsets[end-1]+1)
			}
		}
	}

	var redacted strings.Builder
	clearFrom := window
	for i := 0; i < len(ends); {
		start, end := i, ends[i]
		i++
		if end == 0 {
			continue
		}
		for i < end {
			end = max(end, ends[i])
			i++
		}
		if end > clearFrom {
			redacted.Write(stderr[clearFrom:max(clearFrom, start)])
			redacted.WriteString("[redacted]")
			clearFrom = end
		}
	}
	redacted.Write(stderr[clearFrom:])
	logs = strings.ToValidUTF8(redacted.String(), "")
	start := max(0, len(logs)-diagnosticLogBytes)
	last := len(strings.TrimSuffix(logs, "\n"))
	lines := 0
	for i := last - 1; i >= start; i-- {
		if logs[i] == '\n' {
			lines++
			if lines == diagnosticLogLines {
				start = i + 1
				break
			}
		}
	}
	for start < len(logs) && !utf8.RuneStart(logs[start]) {
		start++
	}
	return logs[start:], window > 0 || start > 0
}

func composeUTF8Offsets(data []byte) (repaired []byte, offsets []int) {
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r != utf8.RuneError || size > 1 {
			repaired = append(repaired, data[i:i+size]...)
			for j := range size {
				offsets = append(offsets, i+j)
			}
		}
		i += size
	}
	return repaired, offsets
}

// For each credential start, keep the furthest end of any match.
func composeCredentialEnds(data []byte, secrets [][]byte, matcher *secretMatcher, id scope.ID, tokens *regexp.Regexp, cut bool) []int {
	ends := make([]int, len(data))
	if len(data) == 0 {
		return ends
	}
	for _, sp := range matcher.findSpans(data) {
		ends[sp.start] = max(ends[sp.start], sp.end)
	}
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		markComposeLiteralMatches(data, secret, ends)
		if cut {
			overlap, _ := composeLiteralSuffixOverlap(data, secret)
			ends[0] = max(ends[0], overlap)
		}
	}
	for offset := 0; offset < len(data); {
		match := tokens.FindIndex(data[offset:])
		if match == nil {
			break
		}
		start, end := offset+match[0], offset+match[1]
		ends[start] = max(ends[start], end)
		// A token ending in b can share that byte with the start of the next token.
		offset = start + 1
	}
	if cut {
		ends[0] = max(ends[0], composeEscapedSuffixOverlap(data, secrets), id.TokenSuffixOverlap(data))
	}
	return ends
}

func markComposeLiteralMatches(data, value []byte, ends []int) {
	first := bytes.Index(data, value)
	if first < 0 {
		return
	}
	end := first + len(value)
	ends[first] = max(ends[first], end)
	fallback := composePrefixTable(value)
	matched := fallback[len(value)-1]
	for i := end; i < len(data); i++ {
		matched = composeMatchByte(value, fallback, matched, data[i])
		if matched == len(value) {
			start := i + 1 - len(value)
			ends[start] = max(ends[start], i+1)
			matched = fallback[matched-1]
		}
	}
}

// composeLiteralSuffixOverlap returns the length of the longest proper suffix of value that data starts with. For a suffix of
// n bytes, shorter[n-1] is the length of the next shorter one.
func composeLiteralSuffixOverlap(data, value []byte) (longest int, shorter []int) {
	n := min(len(data), len(value)-1)
	suffix := value[len(value)-n:]
	if n == 0 || bytes.IndexByte(suffix, data[0]) < 0 {
		return 0, nil
	}
	pattern := data[:n]
	fallback := composePrefixTable(pattern)
	matched := 0
	for _, b := range suffix {
		matched = composeMatchByte(pattern, fallback, matched, b)
	}
	return matched, fallback
}

// maxEscapeBytes is the length of the longest escape of one rune, a surrogate pair.
const maxEscapeBytes = len(`\ud83d\ude00`)

// composeEscapedSuffixOverlap returns the end of the longest rest of a secret that data starts with, in any escaped form. The
// cut can fall inside an escape, so the rest of one can come before the first whole one.
func composeEscapedSuffixOverlap(data []byte, secrets [][]byte) int {
	size := 0
	for _, secret := range secrets {
		size = max(size, len(secret))
	}
	furthest := 0
	for start := range min(len(data), maxEscapeBytes-1) + 1 {
		decoded, ends := decodeEscapes(data[start:], size-1)
		for _, secret := range secrets {
			if len(secret) == 0 {
				continue
			}
			if n, ok := composeSuffixAfterCut(data[:start], decoded, secret); ok {
				furthest = max(furthest, start+ends[n])
			}
		}
	}
	return furthest
}

// composeSuffixAfterCut returns the length of the longest proper suffix of value that decoded starts with and that comes
// after a rune whose cut escape is rest. That suffix can be empty.
func composeSuffixAfterCut(rest, decoded, value []byte) (int, bool) {
	n, shorter := composeLiteralSuffixOverlap(decoded, value)
	var refused []byte
	for {
		before := value[:len(value)-n]
		_, size := utf8.DecodeLastRune(before)
		char := before[len(before)-size:]
		// In a periodic value such as "aaaa" every suffix comes after the same rune. Checking it once keeps this linear.
		if !bytes.Equal(char, refused) && isCutEscape(char, rest) {
			return n, true
		}
		if n == 0 {
			return 0, false
		}
		refused, n = char, shorter[n-1]
	}
}

// The fallback table preserves overlapping matches without comparing the same run of bytes repeatedly.
func composePrefixTable(pattern []byte) []int {
	table := make([]int, len(pattern))
	for i := 1; i < len(pattern); i++ {
		table[i] = composeMatchByte(pattern, table, table[i-1], pattern[i])
	}
	return table
}

func composeMatchByte(pattern []byte, fallback []int, matched int, b byte) int {
	for matched > 0 && pattern[matched] != b {
		matched = fallback[matched-1]
	}
	if pattern[matched] == b {
		matched++
	}
	return matched
}

// captureInterrupted keeps the evidence of an interrupted rollout before recovery compensates it, unless the operation
// already has some. It returns the public reason the evidence adds up to, or zero.
func (c *Controller) captureInterrupted(ctx context.Context, opID string, intents []state.Intent) reason.Reason {
	if existing, err := c.Store.Diagnostics(ctx, opID); err != nil || len(existing) > 0 {
		return reason.Reason{}
	}
	var work []roleWork
	for _, i := range intents {
		if i.Kind == "create" || i.Kind == "update" {
			work = append(work, roleWork{intent: i})
		}
	}
	if len(work) == 0 {
		return reason.Reason{}
	}
	return c.recordRolloutFailure(ctx, opID, work, reason.Reason{}, nil)
}

// recordOneOffFailure stores the evidence a failed hook or migration carried and returns the public reason, or zero when the
// failure carried none.
func (c *Controller) recordOneOffFailure(ctx context.Context, opID string, err error) reason.Reason {
	capCtx, cancel := captureContext(ctx)
	defer cancel()
	d := failureDiagnostics(err)
	c.storeDiagnostics(capCtx, opID, d)
	var f *oneOffFailure
	if errors.As(err, &f) && !f.public.IsZero() {
		return f.public
	}
	return failureReason(d, reason.Reason{})
}

// rolloutFallback is the public reason when no task left evidence, chosen from the rollout's own error.
func rolloutFallback(cause error) reason.Reason {
	var notReady *readinessFailure
	if errors.As(cause, &notReady) {
		return notReady.Reason()
	}
	var final finalRolloutFailure
	if errors.As(cause, &final) {
		return final.Reason()
	}
	var gaveUp *errStartAttempts
	if errors.As(cause, &gaveUp) {
		return reason.RolloutGaveUp(gaveUp.Role, gaveUp.Limit)
	}
	switch {
	case errors.Is(cause, errServiceInspectBeforeUpdate):
		return reason.Fixed(reason.RolloutServiceInspectBeforeUpdate)
	case errors.Is(cause, errServiceChangedBeforeUpdate):
		return reason.Fixed(reason.RolloutServiceChangedBeforeUpdate)
	case errors.Is(cause, errPreviousUpdateUnsettled):
		return reason.Fixed(reason.RolloutPreviousUpdateUnsettled)
	case errors.Is(cause, errServiceUpdateUncertain):
		return reason.Fixed(reason.RolloutServiceUpdateUncertain)
	case errors.Is(cause, errServiceStatusUnavailable):
		return reason.Fixed(reason.RolloutServiceStatusUnavailable)
	case errors.Is(cause, errServiceIdentityChanged):
		return reason.Fixed(reason.RolloutServiceIdentityChanged)
	case errors.Is(cause, errVerifiedServiceChanged):
		return reason.Fixed(reason.RolloutVerifiedServiceChanged)
	case errors.Is(cause, errServiceHealthDeadline):
		return reason.Fixed(reason.RolloutHealthDeadline)
	case errors.Is(cause, errUpdateDeadline):
		return reason.Fixed(reason.RolloutUpdateDeadline)
	case errors.Is(cause, errNativeUpdateIncomplete):
		return reason.Fixed(reason.RolloutUpdateIncomplete)
	case errors.Is(cause, errUpdatedServiceInspect):
		return reason.Fixed(reason.RolloutUpdatedInspectFailed)
	case errors.Is(cause, errUpdateStatus):
		return reason.Fixed(reason.RolloutUpdateStatusUnavailable)
	}
	return reason.Fixed(reason.RolloutFailed)
}

func stoppedFirstRoles(app manifest.App, work []roleWork) []string {
	var roles []string
	seen := map[string]bool{}
	for _, w := range work {
		if w.intent.Kind != "update" || seen[w.intent.Role] {
			continue
		}
		if order, _ := app.UpdateOrder(w.intent.Role); order == manifest.StopFirst {
			seen[w.intent.Role] = true
			roles = append(roles, w.intent.Role)
		}
	}
	return roles
}

// addStoppedFirst adds to the reason of a failed rollout that each role updated stop-first was down until its previous version
// came back. work is the roles the rollout reached, so a role it never got to is not named. The reason stays within
// maxReasonBytes; the cause is cut to make room for the clause, not the clause.
func addStoppedFirst(r reason.Reason, app manifest.App, work []roleWork) reason.Reason {
	return reason.WithStoppedFirst(r, stoppedFirstRoles(app, work))
}

// summarizeEvidence builds a typed public evidence reason from captured rollout diagnostics,
// feeding reviewed task excerpts through rolloutDiagnostic.excerpt while never reading Diagnostic.Error.
func summarizeEvidence(items []rolloutDiagnostic, fallback reason.Reason) reason.Reason {
	var parts []reason.Reason
	seen := map[string]bool{}
	for _, item := range items {
		switch item.Kind {
		case "task":
			if seen[item.Role] {
				continue
			}
			seen[item.Role] = true
			var tasks []rolloutDiagnostic
			for _, t := range items {
				if t.Kind == "task" && t.Role == item.Role {
					tasks = append(tasks, t)
				}
			}
			if r := taskEvidenceReason(item.Role, tasks); !r.IsZero() {
				parts = append(parts, r)
			}
		case "oneoff":
			parts = append(parts, oneOffReason(item.Diagnostic, item.timedOut))
		case "backup":
			parts = append(parts, reason.BackupHookStage(item.Role == "post_hook", item.Name, item.backupCategory))
		}
	}
	if combined := reason.JoinEvidence(parts); !combined.IsZero() {
		return combined
	}
	return fallback
}

// failureReason summarizes diagnostics into one typed public evidence reason from fixed and numeric facts only.
// It never promotes Diagnostic.Error, logs, or health-check text into public prose; reviewed task excerpts enter
// through summarizeEvidence instead.
func failureReason(d []Diagnostic, fallback reason.Reason) reason.Reason {
	items := make([]rolloutDiagnostic, len(d))
	for i, item := range d {
		items[i] = rolloutDiagnostic{Diagnostic: item}
	}
	return summarizeEvidence(items, fallback)
}

// taskEvidenceReason selects what went wrong with one role's tasks, newest first, preserving
// OOM -> health -> exit -> reviewed excerpt -> failed count -> deadline precedence.
func taskEvidenceReason(role string, tasks []rolloutDiagnostic) reason.Reason {
	failed := 0
	for _, t := range tasks {
		if t.State == "failed" || t.State == "rejected" {
			failed++
		}
	}
	var base reason.Reason
	if anyRolloutTask(tasks, func(t rolloutDiagnostic) bool { return t.OOMKilled }) != nil {
		base = reason.TaskOOM(role)
	} else if t := anyRolloutTask(tasks, func(t rolloutDiagnostic) bool { return neverHealthy(t.Diagnostic) }); t != nil {
		var lastExit *int
		if n := len(t.HealthLog); n > 0 {
			code := t.HealthLog[n-1].ExitCode
			lastExit = &code
		}
		base = reason.TaskUnhealthy(role, lastExit)
	} else if t := anyRolloutTask(tasks, func(t rolloutDiagnostic) bool { return exitedOnItsOwn(t.Diagnostic) }); t != nil {
		base = reason.TaskExit(role, *t.ExitCode)
	} else if t := anyRolloutTask(tasks, func(t rolloutDiagnostic) bool { return !t.excerpt.IsZero() && t.State != "running" }); t != nil {
		base = reason.TaskRejected(role, t.excerpt)
	} else if failed > 0 {
		base = reason.TaskRejected(role, reason.TaskExcerpt{})
	} else if anyRolloutTask(tasks, func(t rolloutDiagnostic) bool { return t.State != "" || t.TaskID != "" }) != nil {
		base = reason.TaskDeadline(role)
	}
	if base.IsZero() {
		return reason.Reason{}
	}
	gaveUpAfter := 0
	if t := anyRolloutTask(tasks, func(t rolloutDiagnostic) bool { return t.GaveUpAfter > 0 }); t != nil {
		gaveUpAfter = t.GaveUpAfter
	}
	return reason.WithTaskAttempts(base, gaveUpAfter, failed)
}

func anyRolloutTask(tasks []rolloutDiagnostic, match func(rolloutDiagnostic) bool) *rolloutDiagnostic {
	for i := range tasks {
		if match(tasks[i]) {
			return &tasks[i]
		}
	}
	return nil
}

// neverHealthy: the health checks ran and the last one failed, or Docker marked a container unhealthy that is still there.
// A container that crashed before any check ran is not one: Docker calls it unhealthy too, but its exit code says more.
func neverHealthy(t Diagnostic) bool {
	if n := len(t.HealthLog); n > 0 {
		return t.HealthLog[n-1].ExitCode != 0
	}
	return t.Health == "unhealthy" && t.ExitCode == nil
}

// exitedOnItsOwn: the task's container ended and reported an exit code.
func exitedOnItsOwn(t Diagnostic) bool {
	return t.ExitCode != nil && t.State != "running" && t.State != "starting"
}

// oneOffLabel names a one-off for people: "pre-deploy command 2", "migration apply". index is the 1-based position of a hook.
func oneOffLabel(kind string, index int) string {
	switch kind {
	case "pre_hook":
		return fmt.Sprintf("pre-deploy command %d", max(index, 1))
	case "post_hook":
		return fmt.Sprintf("post-deploy command %d", max(index, 1))
	case "migration_apply":
		return "migration apply"
	case "schema_before", "schema_after", "revert_before", "revert_after":
		return "schema version command"
	case "migration_revert":
		return "migration revert"
	}
	return "one-off command " + printable(kind, 64)
}

func oneOffReason(d Diagnostic, timedOut bool) reason.Reason {
	switch {
	case d.OOMKilled:
		return reason.OneOffOOM(d.Name, d.Index, d.Attempts)
	case timedOut:
		return reason.OneOffTimeout(d.Name, d.Index, d.Attempts)
	case d.ExitCode != nil:
		return reason.OneOffExit(d.Name, d.Index, *d.ExitCode, d.Attempts)
	default:
		return reason.OneOffUncertain(d.Name, d.Index, d.Attempts)
	}
}

// printable keeps the printable ASCII of s, replacing anything else with '?', and cuts it to limit bytes.
func printable(s string, limit int) string {
	var b bytes.Buffer
	for _, r := range s {
		if b.Len() >= limit {
			break
		}
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}
