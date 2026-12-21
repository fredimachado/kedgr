package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
)

// composeJobEngine is what a command of a Compose app needs of Docker: the containers of its project, and an exec that keeps
// the tail of its output, or streams it.
type composeJobEngine interface {
	ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error)
	ExecStream(ctx context.Context, containerID string, command []string, stdin io.Reader, stdout io.Writer, tailMax int) (exit int, tail string, execID string, err error)
}

// The controller finds this interface by a type assertion, which a changed method of the engine would fail only at run time.
var _ composeJobEngine = engine.Host(nil)

// streamEngine is what a streamed command of an image app needs of Docker: the one-off container calls, and the attach that
// carries its input and output.
type streamEngine interface {
	runEngine
	AttachStream(ctx context.Context, id string, stdin io.Reader, stdout io.Writer, tailMax int, start func() error) (tail string, inErr, err error)
}

// commandKinds are the kinds of command the agent runs in a container of its own, which name the container and the label
// kedgr.oneoff that finds it again: a job, a backup that takes the output of a command, and a restore that feeds one.
var commandKinds = map[string]bool{"job": true, "backup": true, "restore": true}

// RunJob runs the command of a job and says how it ended; it is the jobs.Runner of the agent.
func (c *Controller) RunJob(ctx context.Context, m manifest.Manifest, name string, job manifest.Job, runID int64) (jobs.Outcome, error) {
	return c.RunCommand(ctx, m, "job", name, strconv.FormatInt(runID, 10), job, jobs.Streams{})
}

// RunCommand runs the command of a job, a backup or a restore and says how it ended. kind is "job", "backup" or "restore", name
// the job's or backup's name, and id tells the run from others of its kind. A command of an image app runs in a container of its
// own, the way kedgr run does; a command of a Compose app runs as an exec in its service's container. Neither takes the deploy
// lock, so a deploy never waits for a command and a command never holds a deploy back. With streams the output goes to
// streams.Stdout as it is written and the input comes from streams.Stdin; the outcome's Output is then the last lines of the
// standard error of a failed or timed-out run, redacted.
func (c *Controller) RunCommand(ctx context.Context, m manifest.Manifest, kind, name, id string, job manifest.Job, st jobs.Streams) (jobs.Outcome, error) {
	app, ok := m.Apps[job.App]
	if !ok {
		return commandRefusal(jobs.Outcome{}, reason.Fixed(reason.CommandAppNotInManifest)), nil
	}
	if app.Kind == "compose" {
		return c.runComposeCommand(ctx, m, job, st)
	}
	return c.runImageCommand(ctx, kind, name, id, job, st)
}

// runImageCommand runs the command in a new container of the selected release, with the role's environment, limits and named
// volumes, on the shared network. The container is stopped when the run is over before the command is, and removed in every case,
// once the last lines of a run that failed have been read. It needs no running replica.
func (c *Controller) runImageCommand(ctx context.Context, kind, name, id string, job manifest.Job, st jobs.Streams) (jobs.Outcome, error) {
	ctx = withHostScope(ctx)
	streamed := st != jobs.Streams{}
	t, p, reserved, err := c.prepareRun(ctx, Request{DeployRequest: api.DeployRequest{App: job.App, Role: job.Role, Command: job.Command, Timeout: job.Timeout}})
	if err != nil {
		return refusedRun(jobs.Outcome{}, err)
	}
	// Jobs have no operation journal; a crash can leave a reserved claim behind (issue #46).
	defer func() {
		capCtx, done := captureContext(ctx)
		defer done()
		c.dropReservation(capCtx, reserved)
	}()
	h, _, err := c.oneOffHost(ctx, p, t.Role, t.Volumes)
	if err != nil {
		return refusedRun(jobs.Outcome{}, err)
	}
	var e runEngine
	var se streamEngine
	var ok bool
	if streamed {
		se, ok = h.(streamEngine)
		e = se
	} else {
		e, ok = h.(runEngine)
	}
	if !ok {
		return jobs.Outcome{}, errors.New("one-off containers unavailable")
	}
	labels := c.id().Labels()
	labels["kedgr."+kind], labels["kedgr.oneoff"] = name, kind
	var term *terminal
	if streamed {
		term = &terminal{NoLog: true}
	}
	spec, err := p.oneOffSpec(job.Command, t.Role, t.Limits, t.Volumes, labels, term)
	if err != nil {
		return jobs.Outcome{}, err
	}
	cid, err := e.CreateContainer(ctx, fmt.Sprintf("kedgr-%s-%s-%s", kind, c.id().Slug(), id), spec)
	if err != nil || cid == "" {
		return jobs.Outcome{}, errors.New("job container unavailable")
	}
	out := jobs.Outcome{Container: cid}
	defer func() {
		rmCtx, cancel := captureContext(ctx)
		defer cancel()
		_ = e.RemoveContainer(rmCtx, cid) //nolint:errcheck // The command exit, stream error or timeout determines the job result.
	}()
	var tail string
	var inErr error
	if streamed {
		// The attach comes before the start, so the first output is not lost. It ends when the container's output does.
		tail, inErr, err = se.AttachStream(ctx, cid, st.Stdin, st.Stdout, diagnosticLogBytes, func() error { return e.StartContainer(ctx, cid) })
		if err != nil {
			// The run ended before the command did, or its output could not be taken. A container that stops takes the command
			// with it, which is why the command runs in one.
			capCtx, cancel := captureContext(ctx)
			defer cancel()
			_ = e.StopContainer(capCtx, cid, runStopGrace) //nolint:errcheck // The stream or wait error determines the result; deferred removal also attempts to stop the container.
			if cancelledJob(ctx) {
				out.Output, out.Excerpt = c.lastLines(capCtx, tail)
				return out, err
			}
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return out, err
			}
			out.TimedOut = true
			out.Output, out.Excerpt = c.lastLines(capCtx, tail)
			return out, nil
		}
	} else if err = e.StartContainer(ctx, cid); err != nil {
		return out, err
	}
	exit, err := e.WaitContainer(ctx, cid)
	// What follows outlives ctx, which has usually ended by now.
	capCtx, cancel := captureContext(ctx)
	defer cancel()
	if err != nil {
		_ = e.StopContainer(capCtx, cid, runStopGrace) //nolint:errcheck // The stream or wait error determines the result; deferred removal also attempts to stop the container.
		if cancelledJob(ctx) {
			// A cancel stopped it: the last lines it wrote are kept, as for a run that failed.
			out.Output, out.Excerpt = c.jobOutput(capCtx, h, cid, streamed, tail)
			return out, err
		}
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return out, err
		}
		out.TimedOut = true
		out.Output, out.Excerpt = c.jobOutput(capCtx, h, cid, streamed, tail)
		return out, nil
	}
	out.Exit = &exit
	if exit != 0 {
		out.Output, out.Excerpt = c.jobOutput(capCtx, h, cid, streamed, tail)
	} else if inErr != nil {
		// The command ended well without taking all of its input.
		return out, inErr
	}
	return out, nil
}

// cancelledJob reports whether a person or an agent cancelled the run whose context this is.
func cancelledJob(ctx context.Context) bool {
	var by *jobs.Cancelled
	return errors.As(context.Cause(ctx), &by)
}

// jobOutput is the last lines of a container's output, with every managed secret value replaced, plus the reviewed
// command excerpt for streamed runs. It is empty when they cannot be read or redacted: output that might hold a secret
// is never kept. A streamed run has its stderr tail already, and the container holds no log to read.
func (c *Controller) jobOutput(ctx context.Context, host Host, container string, streamed bool, tail string) (string, reason.CommandExcerpt) {
	if streamed {
		return c.lastLines(ctx, tail)
	}
	de, ok := host.(diagnosticEngine)
	if !ok {
		return "", reason.CommandExcerpt{}
	}
	redact, redactable := c.redactor(ctx)
	d := Diagnostic{Container: container}
	logsInto(ctx, de, &d, redact, redactable)
	return d.Logs, reason.CommandExcerpt{}
}

// runComposeCommand runs the command as an exec in the running container of the job's service, on the app's server
// (dockerSite). Docker cannot stop an exec, so a command that runs past its time limit is recorded as timed out and may go
// on, as may one whose run is cancelled: the outcome's Exec names it. A command that is streamed ends with its stream. A
// lookup, list or exec that gets no answer from the app's server records that server's text.
func (c *Controller) runComposeCommand(ctx context.Context, m manifest.Manifest, job manifest.Job, st jobs.Streams) (jobs.Outcome, error) {
	site, err := c.dockerSite(ctx, m, job.App)
	if err != nil {
		return refusedRun(jobs.Outcome{}, err)
	}
	e, ok := site.host.(composeJobEngine)
	if !ok {
		return jobs.Outcome{}, errors.New("exec unavailable")
	}
	containers, err := e.ComposeContainers(ctx, m.ComposeProject(c.Environment, job.App))
	if err != nil {
		return refusedRun(jobs.Outcome{}, site.failure(err, err))
	}
	id, err := jobs.PickComposeContainer(containers, job.Service)
	switch {
	case errors.Is(err, jobs.ErrNoRunningContainer):
		return commandRefusal(jobs.Outcome{}, noRunningContainer(job.App, job.Service)), nil
	case errors.Is(err, jobs.ErrSeveralServices):
		return commandRefusal(jobs.Outcome{}, reason.Fixed(reason.ComposeServiceRequired)), nil
	case err != nil:
		return jobs.Outcome{}, err
	}
	out := jobs.Outcome{Container: id}
	exit, tail, execID, err := e.ExecStream(ctx, id, job.Command, st.Stdin, st.Stdout, diagnosticLogBytes)
	capCtx, cancel := captureContext(ctx)
	defer cancel()
	if err != nil && ctx.Err() != nil && execID != "" {
		out.Exec = &jobs.LingeringExec{Container: id, ID: execID}
	}
	switch {
	case err == nil:
		out.Exit = &exit
		if exit != 0 {
			out.Output, out.Excerpt = c.lastLines(capCtx, tail)
		}
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		out.TimedOut = true
		out.Output, out.Excerpt = c.lastLines(capCtx, tail)
	default:
		return refusedRun(out, site.failure(err, err))
	}
	return out, nil
}

// commandRefusal records a typed refusal on out and derives the compatibility Detail text from it.
func commandRefusal(out jobs.Outcome, r reason.Reason) jobs.Outcome {
	out.Refusal = r
	out.Detail = r.Text()
	return out
}

// refusedRun records a typed refusal on out for a command that a refusal kept from running or ending, such as its
// server's fault; any other error is returned as it is.
func refusedRun(out jobs.Outcome, err error) (jobs.Outcome, error) {
	if r, ok := reason.From(err); ok {
		return commandRefusal(out, r), nil
	}
	if r, ok := runRefusalReason(err); ok {
		return commandRefusal(out, r), nil
	}
	return out, err
}

// Transitional mapping for unmigrated fixed run.go sentinel Refusals until slice 7 turns Refusal into reason.Reason.
func runRefusalReason(err error) (reason.Reason, bool) {
	switch {
	case errors.Is(err, errRunCommand):
		return reason.Fixed(reason.RunCommandRequired), true
	case errors.Is(err, errRunTimeout):
		return reason.Fixed(reason.RunTimeoutInvalid), true
	case errors.Is(err, errRunCompose):
		return reason.Fixed(reason.RunImageAppOnly), true
	case errors.Is(err, errRunRoles):
		return reason.Fixed(reason.RunRoleRequired), true
	case errors.Is(err, errRunRoleUnknown):
		return reason.Fixed(reason.RunRoleUnknown), true
	case errors.Is(err, errRunNotDeployed):
		return reason.Fixed(reason.AppNotDeployed), true
	case errors.Is(err, errRunPrepare):
		return reason.Fixed(reason.RunPreflightFailed), true
	default:
		return reason.Reason{}, false
	}
}

// lastLines delegates to captureCommandTail for the redacted tail and reviewed command excerpt.
func (c *Controller) lastLines(ctx context.Context, tail string) (string, reason.CommandExcerpt) {
	return c.captureCommandTail(ctx, tail)
}

// captureCommandTail redacts tail against the complete managed secret inventory (without prefix truncation) before
// dropping any leading partial line, keeping the last diagnosticLogLines lines within diagnosticLogBytes from the
// end, and capturing the last non-empty line as a CommandExcerpt. When the secret inventory cannot be read, both
// outputs are empty.
func (c *Controller) captureCommandTail(ctx context.Context, tail string) (string, reason.CommandExcerpt) {
	redact, ok := c.unboundedRedactor(ctx)
	if !ok {
		return "", reason.CommandExcerpt{}
	}
	full := len(tail) >= diagnosticLogBytes
	redacted := redact(tail)
	if full {
		if _, rest, found := strings.Cut(redacted, "\n"); found {
			redacted = rest
		}
	}
	lines := strings.SplitAfter(redacted, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > diagnosticLogLines {
		lines = lines[len(lines)-diagnosticLogLines:]
	}
	kept := strings.Join(lines, "")
	if len(kept) > diagnosticLogBytes {
		start := len(kept) - diagnosticLogBytes
		for start < len(kept) && !utf8.RuneStart(kept[start]) {
			start++
		}
		kept = kept[start:]
	}
	var excerpt reason.CommandExcerpt
	if last := lastOutputLines(kept, 1); len(last) == 1 {
		excerpt = reason.CaptureCommandExcerpt(last[0])
	}
	return kept, excerpt
}
