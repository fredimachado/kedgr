package deploy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/reason"
	"kedgr/internal/session"
)

// maxSessions is the most interactive sessions an agent holds at once.
const maxSessions = 16

// sessionStopGrace is the seconds the container of a run session gets to stop on SIGTERM when its session is closed: the
// person has left, so there is no point in waiting as long as a run that timed out.
const sessionStopGrace = 3

// ErrTooManySessions is the refusal of a session while maxSessions are open.
var ErrTooManySessions = errors.New("too many interactive sessions")

// errSessionTarget is the refusal of an exec session whose container cannot be chosen, as the exec operation's own.
var errSessionTarget = reason.Fixed(reason.SessionTargetUnavailable)

// errSessionAdmin is the refusal of a session for a person who is not an administrator.
var errSessionAdmin = reason.Fixed(reason.AdminRequired)

// errSessionsStopped is the refusal of a session once the agent has begun to stop.
var errSessionsStopped = reason.Fixed(reason.AgentStopping)

// errSessionEnded is the refusal of a session whose open was ended, by its request or by a park, before it was wholly open.
var errSessionEnded = reason.Fixed(reason.SessionEndedOpening)

func checkSessionRequest(r session.Request) (reason.Reason, bool) {
	if r.Kind != "exec" && r.Kind != "run" {
		return reason.Fixed(reason.SessionKindInvalid), true
	}
	if r.App == "" {
		return reason.Fixed(reason.SessionAppRequired), true
	}
	if len(r.Command) == 0 || r.Command[0] == "" {
		return reason.Fixed(reason.SessionCommandRequired), true
	}
	for _, a := range r.Command {
		if strings.ContainsRune(a, 0) {
			return reason.Fixed(reason.SessionCommandNUL), true
		}
	}
	if r.Size != nil {
		if !r.TTY {
			return reason.Fixed(reason.SessionSizeNeedsTTY), true
		}
		if r.Size.Rows < 1 || r.Size.Rows > 1000 || r.Size.Cols < 1 || r.Size.Cols > 1000 {
			return reason.SessionTerminalSize(r.Size.Rows, r.Size.Cols), true
		}
	}
	if r.Role != "" && r.Service != "" {
		return reason.Fixed(reason.SessionRoleOrService), true
	}
	if r.Service != "" && r.Kind != "exec" {
		return reason.Fixed(reason.SessionServiceExecOnly), true
	}
	if r.Timeout != "" && r.Kind != "run" {
		return reason.Fixed(reason.SessionTimeoutRunOnly), true
	}
	return reason.Reason{}, false
}

// execSessionEngine is what an exec session needs of Docker beyond choosing the container.
type execSessionEngine interface {
	StartExecSession(ctx context.Context, containerID string, command []string, tty bool) (*engine.Stream, string, error)
	ResizeExec(ctx context.Context, execID string, rows, cols uint16) error
	ExecExitCode(ctx context.Context, execID string) (int, error)
}

// runSessionEngine is what a run session needs of Docker: the one-off container calls, and the attach and resize.
type runSessionEngine interface {
	runEngine
	AttachSession(ctx context.Context, containerID string) (*engine.Stream, error)
	ResizeContainer(ctx context.Context, containerID string, rows, cols uint16) error
}

// orphanEngine is what removing the containers of earlier run sessions needs of Docker.
type orphanEngine interface {
	InventoryContainers(context.Context) ([]engine.InventoryContainer, error)
	RemoveContainer(context.Context, string) error
}

// sessionSet counts the sessions that are being opened or are open, and lists the open ones. Its zero value is ready. A session
// is listed only once it is wholly open, so closing the listed ones never meets one that is half made. A session being opened
// is kept apart, so the agent's stopping can end its open without closing what is half made.
type sessionSet struct {
	mu      sync.Mutex
	used    int // slots taken: sessions being opened and sessions open
	opening map[*Session]struct{}
	open    map[*Session]struct{}
	stopped bool // the agent is stopping: no session is admitted any more
	holds   int  // handlers that have not yet finished with their session, the record of its end included
}

// hold counts a handler that is serving a session request, and returns the function that says it is done.
func (set *sessionSet) hold() func() {
	set.mu.Lock()
	set.holds++
	set.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			set.mu.Lock()
			set.holds--
			set.mu.Unlock()
		})
	}
}

func (set *sessionSet) held() int {
	set.mu.Lock()
	defer set.mu.Unlock()
	return set.holds
}

// reserve takes a slot for s, a session that is about to be opened.
func (set *sessionSet) reserve(s *Session) error {
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.stopped {
		return errSessionsStopped
	}
	if set.used >= maxSessions {
		return ErrTooManySessions
	}
	set.used++
	if set.opening == nil {
		set.opening = map[*Session]struct{}{}
	}
	set.opening[s] = struct{}{}
	return nil
}

// unreserve gives back the slot of s, a session that could not be opened.
func (set *sessionSet) unreserve(s *Session) {
	set.mu.Lock()
	defer set.mu.Unlock()
	delete(set.opening, s)
	set.used--
}

// publish lists a session that is wholly open. It refuses once the agent is stopping, which closes every session it lists,
// and a session whose open was ended meanwhile.
func (set *sessionSet) publish(s *Session) error {
	set.mu.Lock()
	defer set.mu.Unlock()
	delete(set.opening, s)
	if set.stopped {
		s.shutdown.Store(true)
		return errSessionsStopped
	}
	if s.ctx.Err() != nil {
		return errSessionEnded
	}
	if set.open == nil {
		set.open = map[*Session]struct{}{}
	}
	set.open[s] = struct{}{}
	return nil
}

// remove gives back the slot of a session that has been closed.
func (set *sessionSet) remove(s *Session) {
	set.mu.Lock()
	defer set.mu.Unlock()
	delete(set.opening, s)
	delete(set.open, s)
	set.used--
}

// endOpening ends the open of every session being opened: its start, which may wait on a server, fails, and its slot comes
// back once OpenSession returns.
func (set *sessionSet) endOpening() {
	set.mu.Lock()
	defer set.mu.Unlock()
	for s := range set.opening {
		s.cancel()
	}
}

func (set *sessionSet) all() []*Session {
	set.mu.Lock()
	defer set.mu.Unlock()
	out := make([]*Session, 0, len(set.open))
	for s := range set.open {
		out = append(out, s)
	}
	return out
}

// Session is an interactive command the agent runs for a person: an exec in a running container, or a run in a new
// container of the applied release. It is not an operation: it takes no lock and is not journaled.
type Session struct {
	Kind, App string
	// Target is where the command runs, as in ExecPlan: the Swarm service, the Compose project and service, or the image of a run.
	Target string
	TTY    bool

	c      *Controller
	ctx    context.Context // outlives the request that opened the session
	cancel context.CancelFunc
	stream *engine.Stream
	// resize, wait and release are the parts of a session that differ between an exec and a run.
	resize  func(context.Context, session.Size) error
	wait    func(context.Context) (int, error)
	release func(context.Context) error

	closeOnce sync.Once
	closeErr  error
	shutdown  atomic.Bool
}

// OpenSession checks the request and starts the command, so a refusal is known before the connection is taken over. The
// caller closes the session.
func (c *Controller) OpenSession(ctx context.Context, actor Actor, req session.Request) (*Session, error) {
	if !actor.Admin {
		return nil, errSessionAdmin
	}
	if r, refused := checkSessionRequest(req); refused {
		return nil, r
	}
	// An interactive exec or run is refused while a handoff holds the environment, as the exec and run operations are.
	if c.Store != nil {
		if err := c.Store.AdmissionGate(ctx, req.Kind); err != nil {
			return nil, err
		}
	}
	s := &Session{Kind: req.Kind, App: req.App, TTY: req.TTY, c: c}
	s.ctx, s.cancel = context.WithCancel(context.WithoutCancel(ctx))
	if err := c.sessions.reserve(s); err != nil {
		s.cancel()
		return nil, err
	}
	// The session outlives the request once it is open. While it opens, the request ending ends it, and so does the agent's
	// stopping (endOpening): a start that waits on a server that never answers gives its slot back.
	stopOpen := context.AfterFunc(ctx, s.cancel)
	var err error
	if req.Kind == "exec" {
		err = c.openExecSession(ctx, s, req)
	} else {
		err = c.openRunSession(ctx, s, req)
	}
	stopOpen()
	if err != nil {
		s.cancel()
		c.sessions.unreserve(s)
		return nil, err
	}
	published := false
	defer func() {
		if !published {
			closeCtx, cancel := captureContext(ctx)
			defer cancel()
			_ = s.Close(closeCtx) //nolint:errcheck // The failed session publication determines the refusal.
		}
	}()
	s.setSize(ctx, req)
	if err = c.sessions.publish(s); err != nil {
		return nil, err
	}
	published = true
	return s, nil
}

func (c *Controller) openExecSession(ctx context.Context, s *Session, req session.Request) error {
	target, err := c.execTarget(ctx, Request{DeployRequest: api.DeployRequest{App: req.App, Role: req.Role, Service: req.Service, Command: req.Command}})
	if err != nil {
		if r, ok := reason.From(err); ok {
			return r
		}
		return errSessionTarget
	}
	e, ok := target.host.(execSessionEngine)
	if !ok {
		return errors.New("interactive sessions unavailable")
	}
	stream, execID, err := e.StartExecSession(s.ctx, target.container, req.Command, req.TTY)
	if err != nil {
		return errors.New("interactive session unavailable")
	}
	s.Target, s.stream = target.name, stream
	s.resize = func(ctx context.Context, size session.Size) error {
		return e.ResizeExec(ctx, execID, size.Rows, size.Cols)
	}
	s.wait = func(ctx context.Context) (int, error) {
		// Docker records the exit code a moment after the output ends.
		for range 50 {
			code, err := e.ExecExitCode(ctx, execID)
			if err == nil {
				return code, nil
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		return 0, errors.New("exit status unavailable")
	}
	s.release = func(context.Context) error { return nil }
	return nil
}

// setSize gives the terminal its first size. A terminal that cannot be sized still works at Docker's default size, so a
// failure here ends nothing.
func (s *Session) setSize(ctx context.Context, req session.Request) {
	if req.TTY && req.Size != nil {
		_ = s.resize(ctx, *req.Size) //nolint:errcheck // Docker's default terminal size remains usable if the initial resize fails.
	}
}

func (c *Controller) openRunSession(ctx context.Context, s *Session, req session.Request) error {
	ctx = withHostScope(ctx)
	t, p, reserved, err := c.prepareRun(ctx, Request{DeployRequest: api.DeployRequest{App: req.App, Role: req.Role, Command: req.Command, Timeout: req.Timeout}})
	if err != nil {
		if r, ok := reason.From(err); ok {
			return r
		}
		return errRunPrepare
	}
	// Sessions have no operation journal; a crash can leave a reserved claim behind (issue #46).
	transferred := false
	defer func() {
		if !transferred {
			capCtx, done := captureContext(ctx)
			defer done()
			c.dropReservation(capCtx, reserved)
		}
	}()
	h, _, err := c.oneOffHost(ctx, p, t.Role, t.Volumes)
	if err != nil {
		if r, ok := reason.From(err); ok {
			return r
		}
		return errRunPrepare
	}
	e, ok := h.(runSessionEngine)
	if !ok {
		return errors.New("interactive sessions unavailable")
	}
	limit := t.Timeout
	if req.Timeout == "" {
		limit = 0 // runTarget gives the default hour; an interactive run ends when the person leaves
	}
	var random [12]byte
	if _, err = rand.Read(random[:]); err != nil {
		return errRunPrepare
	}
	id := hex.EncodeToString(random[:])
	labels := c.id().Labels()
	labels["kedgr.session"], labels["kedgr.oneoff"] = id, "session"
	spec, err := p.oneOffSpec(req.Command, t.Role, t.Limits, t.Volumes, labels, &terminal{TTY: req.TTY})
	if err != nil {
		return errRunPrepare
	}
	container, err := e.CreateContainer(ctx, "kedgr-session-"+c.id().Slug()+"-"+id, spec)
	if err != nil || container == "" {
		return errors.New("interactive session unavailable")
	}
	var exited atomic.Bool
	remove := func(ctx context.Context) error {
		if !exited.Load() && !s.shutdown.Load() {
			// The person left while the command ran. It may ignore SIGTERM, so Docker kills it after the grace; a failure to
			// stop is not final, because the removal below kills it as well.
			_ = e.StopContainer(ctx, container, sessionStopGrace) //nolint:errcheck // Container removal below also stops the process and determines cleanup success.
		}
		err := e.RemoveContainer(ctx, container)
		var status *engine.StatusError
		if errors.As(err, &status) && status.Code == 404 {
			return nil
		}
		return err
	}
	fail := func(err error) error {
		rmCtx, cancel := captureContext(ctx)
		defer cancel()
		_ = e.RemoveContainer(rmCtx, container) //nolint:errcheck // The failed attach or start determines the session refusal.
		return err
	}
	// The attach comes before the start, so the first output is not lost.
	stream, err := e.AttachSession(s.ctx, container)
	if err != nil {
		return fail(errors.New("interactive session unavailable"))
	}
	if err = e.StartContainer(ctx, container); err != nil {
		stream.Close() //nolint:errcheck // The failed container start determines the session refusal.
		return fail(errors.New("interactive session unavailable"))
	}
	s.Target, s.stream = t.Release.Digest, stream
	s.resize = func(ctx context.Context, size session.Size) error {
		return e.ResizeContainer(ctx, container, size.Rows, size.Cols)
	}
	var timedOut atomic.Bool
	var timer *time.Timer
	if limit > 0 {
		timer = time.AfterFunc(limit, func() {
			timedOut.Store(true)
			stopCtx, cancel := captureContext(s.ctx)
			defer cancel()
			if err := e.StopContainer(stopCtx, container, runStopGrace); err != nil {
				logctx.From(stopCtx, c.Log).ErrorContext(stopCtx, "session timeout stop failed")
			}
		})
	}
	s.wait = func(ctx context.Context) (int, error) {
		code, err := e.WaitContainer(ctx, container)
		if err != nil {
			return 0, err
		}
		exited.Store(true)
		if timedOut.Load() {
			return 0, reason.RunTimeout(limit)
		}
		return code, nil
	}
	s.release = func(ctx context.Context) error {
		if timer != nil {
			timer.Stop()
		}
		defer func() {
			capCtx, done := captureContext(ctx)
			defer done()
			c.dropReservation(capCtx, reserved)
		}()
		return remove(ctx)
	}
	transferred = true
	return nil
}

// Stream is the command's two-way stream: raw with a terminal, Docker-framed without one (use engine.Demux).
func (s *Session) Stream() *engine.Stream { return s.stream }

// Closed reports whether the session has been closed, by its owner or by the agent stopping.
func (s *Session) Closed() bool { return s.ctx.Err() != nil }

// Resize gives the command's terminal a new size. A session without a terminal has none to resize.
func (s *Session) Resize(ctx context.Context, size session.Size) error {
	if !s.TTY {
		return nil
	}
	return s.resize(ctx, size)
}

// Wait returns the command's exit code once its output has ended. A run past its timeout is stopped and reported as a
// refusal that says so.
func (s *Session) Wait(ctx context.Context) (int, error) { return s.wait(ctx) }

// Close ends the session: it drops the stream, and for a run it removes the container. An exec's command may keep
// running in its container, as with docker exec. It is idempotent.
func (s *Session) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.cancel()
		streamErr := s.stream.Close()
		s.closeErr = s.release(ctx)
		if s.closeErr == nil {
			s.closeErr = streamErr
		}
		s.c.sessions.remove(s)
	})
	return s.closeErr
}

// TrackSession is called by whoever serves a session request, before it opens the session, and the function it returns once
// it has nothing left to do for it, such as recording its end. CloseSessions waits for every such handler, so the end of a session
// that the agent's stopping closed is recorded before the agent exits.
func (c *Controller) TrackSession() (done func()) { return c.sessions.hold() }

// CloseSessions closes every open session for the agent's shutdown and admits no more. It force-removes run session containers
// without waiting for the stop grace, within the deadline set by ctx.
func (c *Controller) CloseSessions(ctx context.Context) { c.closeOpenSessions(ctx, true) }

// ParkSessions closes every open session as CloseSessions does, for a park. Sessions are still admitted afterwards, so one
// opens again once the environment resumes.
func (c *Controller) ParkSessions(ctx context.Context) { c.closeOpenSessions(ctx, false) }

// closeOpenSessions closes every open session and waits for the handlers that track them. stopAdmission refuses every later
// session.
func (c *Controller) closeOpenSessions(ctx context.Context, stopAdmission bool) {
	if stopAdmission {
		c.sessions.mu.Lock()
		c.sessions.stopped = true
		c.sessions.mu.Unlock()
	}
	c.sessions.endOpening()
	var wg sync.WaitGroup
	for _, s := range c.sessions.all() {
		s.shutdown.Store(true)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Close(ctx) //nolint:errcheck // Shutdown cannot return a session cleanup result to a disconnected client.
		}()
	}
	wg.Wait()
	for c.sessions.held() > 0 && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
}

// RemoveOrphanSessions removes the containers of run sessions and of job, backup and restore runs an earlier agent process left behind: a running
// agent owns neither of an earlier process, whatever state its container is in. Containers of other environments are left alone.
// Every server is cleaned: one that cannot answer is skipped with a fixed log line, and one with no kedgr node runs none.
func (c *Controller) RemoveOrphanSessions(ctx context.Context) error {
	hs := c.hosts()
	if hs == nil {
		return errors.New("session cleanup unavailable")
	}
	servers, err := hs.Servers(ctx)
	if err != nil {
		return errors.New("session cleanup unavailable")
	}
	var failed error
	for _, s := range servers {
		// A server's fault is logged with fixed text, and with the server's name only when it has a server name's form.
		log := logctx.From(ctx, c.Log)
		if resolvedServer.MatchString(s) {
			log = log.With("server", s)
		}
		h, err := hs.Host(ctx, s)
		var fault *engine.ServerError
		switch {
		case errors.As(err, &fault) && fault.Fault == engine.ServerUnregistered:
			continue
		case err != nil:
			log.WarnContext(ctx, "session cleanup skipped a server that cannot answer")
			continue
		}
		if err := c.removeOrphans(ctx, h, log); err != nil {
			failed = err
		}
	}
	return failed
}

// removeOrphans removes this environment's session and command containers on one server. A container list that fails
// is logged on log, the server's.
func (c *Controller) removeOrphans(ctx context.Context, h Host, log *slog.Logger) error {
	e, ok := h.(orphanEngine)
	if !ok {
		return errors.New("session cleanup unavailable")
	}
	containers, err := e.InventoryContainers(ctx)
	if err != nil {
		log.WarnContext(ctx, "session cleanup could not list a server's containers")
		return errors.New("session cleanup unavailable")
	}
	var failed error
	for _, ct := range containers {
		_, session := ct.Labels["kedgr.session"]
		if !session && !commandKinds[ct.Labels["kedgr.oneoff"]] || !c.id().Owns(ct.Labels) {
			continue
		}
		if err = e.RemoveContainer(ctx, ct.ID); err != nil {
			failed = errors.New("session container removal failed")
		}
	}
	return failed
}
