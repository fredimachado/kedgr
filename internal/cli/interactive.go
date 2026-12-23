package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/charmbracelet/x/term"

	"kedgr/internal/agentclient"
	"kedgr/internal/session"
)

// exitProcess ends the process. It is a variable so a test can stand in for it.
var exitProcess = os.Exit

// openSession is a variable so a test can stand in a connection.
var openSession = agentclient.OpenSession

// stdinChunk is how much of standard input one Stdin frame carries.
const stdinChunk = 32 << 10

// sessionLastFrameWait is how long the CLI reads on after a failed write, because the agent's last frame may already be on
// its way. The wait is fixed: a terminal in raw mode has no working Ctrl-C until the session ends.
const sessionLastFrameWait = 10 * time.Second

// terminalSize is the size of the terminal on fd, or nil when it has none the agent would accept.
func terminalSize(fd uintptr) *session.Size {
	cols, rows, err := term.GetSize(fd)
	if err != nil || rows < 1 || rows > 1000 || cols < 1 || cols > 1000 {
		return nil
	}
	return &session.Size{Rows: uint16(rows), Cols: uint16(cols)}
}

// runInteractive runs an exec or run session: it allocates a terminal when stdin and out are both terminals, putting the
// terminal in raw mode (and always restoring it), sends its size and every change of it, copies stdin into Stdin frames
// (CloseStdin at its end), writes Stdout and Stderr frames to out and errout, and returns the remote exit code. A Failure or a
// lost connection is a message on errout and 1.
func runInteractive(ctx context.Context, t *agentclient.Target, req session.Request, stdin io.Reader, out, errout io.Writer) int {
	in, _ := stdin.(*os.File)
	screen, _ := out.(*os.File)
	if in != nil && screen != nil && term.IsTerminal(in.Fd()) && term.IsTerminal(screen.Fd()) {
		req.TTY = true
		req.Size = terminalSize(screen.Fd())
	}
	conn, br, err := openSession(ctx, t, req)
	if err != nil {
		if ctx.Err() != nil {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		fmt.Fprintln(errout, err)
		return 1
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		if _, signaled := context.Cause(ctx).(commandSignal); !req.TTY || !signaled {
			conn.Close() //nolint:errcheck // Cancellation already determines the interrupted result; close unblocks the frame reader.
		}
	})
	defer stop()
	w := session.NewWriter(&sessionWriter{conn: conn})
	if req.TTY {
		state, err := term.MakeRaw(in.Fd())
		if err != nil {
			fmt.Fprintln(errout, "cannot put the terminal in raw mode")
			return 1
		}
		restore := func() { _ = term.Restore(in.Fd(), state) } //nolint:errcheck // The remote exit or interruption determines the session result.
		// Remote output can block the frame loop even after the connection closes.
		finish := restoreOnCommandSignal(ctx, restore, func() { _ = conn.Close() }) //nolint:errcheck // The signal determines the exit; close unblocks the frame reader.
		defer finish()
		go func() {
			for range terminalResizes(ctx, screen.Fd()) {
				if size := terminalSize(screen.Fd()); size != nil {
					if !sendSessionResize(w, size) {
						return
					}
				}
			}
		}()
	}
	// A read of the terminal cannot be cancelled, so this goroutine may outlive the session; the process exits with it.
	go forwardSessionStdin(stdin, w)
	for {
		kind, payload, err := session.ReadFrame(br)
		if err != nil {
			if ctx.Err() != nil {
				fmt.Fprintln(errout, "interrupted")
				return 130
			}
			fmt.Fprintln(errout, "the session ended unexpectedly")
			return 1
		}
		switch kind {
		case session.Stdout:
			if _, err := out.Write(payload); err != nil {
				fmt.Fprintln(errout, "cannot write session output")
				return 1
			}
		case session.Stderr:
			if _, err := errout.Write(payload); err != nil {
				fmt.Fprintln(errout, "cannot write session output")
				return 1
			}
		case session.Exit:
			var status session.ExitStatus
			if json.Unmarshal(payload, &status) != nil || status.Code < 0 {
				fmt.Fprintln(errout, "the session ended unexpectedly")
				return 1
			}
			return status.Code
		case session.Failure:
			fmt.Fprintln(errout, string(payload))
			return 1
		}
	}
}

func sendSessionResize(w *session.Writer, size *session.Size) bool {
	return w.Frame(session.Resize, size.Encode()) == nil
}

// errSessionWrite refuses every write after a failed one, which may have cut a frame short.
var errSessionWrite = errors.New("an earlier write to the session failed")

// sessionWriter takes the CLI's frames to the agent. A failed write does not end the session, because the agent's last
// frame may already be on its way: the reader ends it, within sessionLastFrameWait. session.Writer serializes the calls.
type sessionWriter struct {
	conn   net.Conn
	failed bool
}

func (w *sessionWriter) Write(p []byte) (int, error) {
	if w.failed {
		return 0, errSessionWrite
	}
	n, err := w.conn.Write(p)
	if err != nil {
		w.failed = true
		_ = w.conn.SetReadDeadline(time.Now().Add(sessionLastFrameWait)) //nolint:errcheck // A closed connection already unblocks the reader.
	}
	return n, err
}

func forwardSessionStdin(stdin io.Reader, w *session.Writer) {
	buf := make([]byte, stdinChunk)
	for {
		n, err := stdin.Read(buf)
		if n > 0 && w.Frame(session.Stdin, buf[:n]) != nil {
			return
		}
		if err != nil {
			w.Frame(session.CloseStdin, nil) //nolint:errcheck // The reader ends a session whose write failed.
			return
		}
	}
}
