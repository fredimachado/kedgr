package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/session"
)

func TestInteractiveReportsOutputFailure(t *testing.T) {
	a := newSessionAgent(t, play(frame(session.Stdout, "private payload"), frame(session.Exit, `{"code":0}`)))
	cfg := ingressCLIConfig(t, a.URL)
	var stderr bytes.Buffer
	code := Run([]string{"exec", "web", "-i", "-e", "dev", "--config", cfg, "--", "true"}, confirmationWriter{errors.New("private payload")}, &stderr)
	if code != 1 || stderr.Len() == 0 || strings.Contains(stderr.String(), "private payload") {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}

func TestInteractiveReportsStderrOutputFailure(t *testing.T) {
	a := newSessionAgent(t, play(frame(session.Stderr, "private payload"), frame(session.Exit, `{"code":0}`)))
	cfg := ingressCLIConfig(t, a.URL)
	var stdout bytes.Buffer
	stderr := &failFirstSessionWrite{}
	code := Run([]string{"exec", "web", "-i", "-e", "dev", "--config", cfg, "--", "true"}, &stdout, stderr)
	if code != 1 || stderr.String() != "cannot write session output\n" || strings.Contains(stdout.String(), "private payload") || strings.Contains(stderr.String(), "private payload") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

type failFirstSessionWrite struct {
	bytes.Buffer
	failed bool
}

func (w *failFirstSessionWrite) Write(p []byte) (int, error) {
	if !w.failed {
		w.failed = true
		return 0, errors.New("private payload")
	}
	return w.Buffer.Write(p)
}

// failingSessionConn refuses every write and counts what reached it.
type failingSessionConn struct {
	net.Conn
	writes, closes int
}

func (c *failingSessionConn) Write([]byte) (int, error) {
	c.writes++
	return 0, errors.New("write failed")
}

func (c *failingSessionConn) Close() error                    { c.closes++; return nil }
func (c *failingSessionConn) SetReadDeadline(time.Time) error { return nil }

// A failed write may have cut a frame short, so nothing more goes to the agent. The connection stays open for the reader.
func TestInteractiveWritesNothingAfterAFailedWrite(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input io.Reader
	}{
		{"close-stdin", strings.NewReader("")},
		{"final-data", iotest.DataErrReader(strings.NewReader("last bytes"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &failingSessionConn{}
			w := session.NewWriter(&sessionWriter{conn: conn})
			forwardSessionStdin(tc.input, w)
			if sendSessionResize(w, &session.Size{Rows: 24, Cols: 80}) || conn.writes != 1 || conn.closes != 0 {
				t.Fatalf("after a failed write: writes=%d closes=%d, want 1 and 0", conn.writes, conn.closes)
			}
		})
	}
}

// runSessionOn runs an interactive session with some input over conn in place of a dialed connection.
func runSessionOn(t *testing.T, conn net.Conn) (code int, out, errout string) {
	t.Helper()
	saved := openSession
	openSession = func(context.Context, *agentclient.Target, session.Request) (net.Conn, *bufio.Reader, error) {
		return conn, bufio.NewReader(conn), nil
	}
	t.Cleanup(func() { openSession = saved })
	var stdout, stderr bytes.Buffer
	code = runInteractive(context.Background(), nil, session.Request{}, strings.NewReader("typed\n"), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// The agent's last frame can already be on its way when a write fails, so the reader still ends the session.
func TestInteractiveReadsWhatTheAgentSentAfterAFailedWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frames []func(io.Writer)
		code   int
		errout string
	}{
		{"exit", []func(io.Writer){frame(session.Stdout, "last output\n"), frame(session.Exit, `{"code":7}`)}, 7, ""},
		{"failure", []func(io.Writer){frame(session.Stdout, "last output\n"), frame(session.Failure, "the agent is stopping")}, 1, "the agent is stopping\n"},
		{"no last frame", []func(io.Writer){frame(session.Stdout, "last output\n")}, 1, "the session ended unexpectedly\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reply bytes.Buffer
			play(tc.frames...)(&reply)
			synctest.Test(t, func(t *testing.T) {
				conn := &writeFailThenReadConn{writeFailed: make(chan struct{}), waitSettled: synctest.Wait, reply: bytes.NewReader(reply.Bytes())}
				code, out, errout := runSessionOn(t, conn)
				if code != tc.code || out != "last output\n" || errout != tc.errout {
					t.Fatalf("exit %d out %q err %q", code, out, errout)
				}
			})
		})
	}
}

func TestInteractiveEndsOnASilentAgentAfterAFailedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		start := time.Now()
		code, out, errout := runSessionOn(t, &writeFailConn{Conn: client})
		if code != 1 || out != "" || errout != "the session ended unexpectedly\n" {
			t.Fatalf("exit %d out %q err %q", code, out, errout)
		}
		if elapsed := time.Since(start); elapsed != sessionLastFrameWait {
			t.Fatalf("the session ended after %v, want %v", elapsed, sessionLastFrameWait)
		}
	})
}

// The bound counts from the failed write, so an agent that keeps sending cannot hold the session.
func TestInteractiveEndsOnAnActiveAgentAfterAFailedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		sent := make(chan struct{})
		defer func() { <-sent }()
		go func() {
			defer close(sent)
			// Six frames, three of them inside the bound, then an Exit that only an unbounded session reads.
			for range 6 {
				<-time.After(sessionLastFrameWait * 3 / 10)
				if session.WriteFrame(server, session.Stdout, []byte(".")) != nil {
					return
				}
			}
			frame(session.Exit, `{"code":0}`)(server)
		}()
		start := time.Now()
		code, out, errout := runSessionOn(t, &writeFailConn{Conn: client})
		if code != 1 || out != "..." || errout != "the session ended unexpectedly\n" {
			t.Fatalf("exit %d out %q err %q", code, out, errout)
		}
		if elapsed := time.Since(start); elapsed != sessionLastFrameWait {
			t.Fatalf("the session ended after %v, want %v", elapsed, sessionLastFrameWait)
		}
	})
}

// sessionAgent is an agent that serves one interactive session: it records the request and
// plays script on the connection.
type sessionAgent struct {
	*httptest.Server
	mu      sync.Mutex
	request session.Request
	script  func(conn io.Writer)
	status  int // a refusal's status instead of a session
	body    string
	calls   map[string]int
}

func newSessionAgent(t *testing.T, script func(conn io.Writer)) *sessionAgent {
	t.Helper()
	a := &sessionAgent{script: script, calls: map[string]int{}}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.calls[r.URL.Path]++
		a.mu.Unlock()
		if r.URL.Path != "/v1/projects/demo/environments/dev/sessions" {
			w.Write([]byte(`{"app":"web","image":"x","roles":["main"]}`))
			return
		}
		if a.status != 0 {
			w.WriteHeader(a.status)
			w.Write([]byte(a.body))
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&a.request); err != nil {
			t.Errorf("session request: %v", err)
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + session.Upgrade + "\r\n\r\n"))
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				if _, _, err := session.ReadFrame(brw.Reader); err != nil {
					return
				}
			}
		}()
		a.script(conn)
		// session.End is how the real agent ends a session, so the fake cannot drift from it.
		session.End(conn, done)
	}))
	t.Cleanup(a.Close)
	return a
}

func frame(k session.Kind, payload string) func(io.Writer) {
	return func(w io.Writer) { session.WriteFrame(w, k, []byte(payload)) }
}

func play(steps ...func(io.Writer)) func(io.Writer) {
	return func(w io.Writer) {
		for _, s := range steps {
			s(w)
		}
	}
}

func TestInteractiveExitNeedsAnExplicitCode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		code    int
		errout  string
	}{
		{"missing", `{}`, 1, "the session ended unexpectedly\n"},
		{"null", `{"code":null}`, 1, "the session ended unexpectedly\n"},
		{"negative", `{"code":-1}`, 1, "the session ended unexpectedly\n"},
		{"zero", `{"code":0}`, 0, ""},
		{"three", `{"code":3}`, 3, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go func() {
				defer server.Close()
				frame(session.Exit, tc.payload)(server)
			}()
			code, out, errout := runSessionOn(t, client)
			if code != tc.code || out != "" || errout != tc.errout {
				t.Fatalf("exit %d out %q err %q", code, out, errout)
			}
		})
	}
}

func TestExecInteractiveSendsASessionRequestAndExitsWithTheCommandsCode(t *testing.T) {
	a := newSessionAgent(t, play(frame(session.Stdout, "hello\n"), frame(session.Stderr, "warn\n"), frame(session.Exit, `{"code":7}`)))
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	code := Run([]string{"exec", "web", "-i", "--role", "main", "-e", "dev", "--config", cfg, "--", "sh", "-c", "exit 7"}, &out, &errout)
	if code != 7 || out.String() != "hello\n" || errout.String() != "warn\n" {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errout.String())
	}
	r := a.request
	if r.Kind != "exec" || r.App != "web" || r.Role != "main" || strings.Join(r.Command, " ") != "sh -c exit 7" || r.TTY || r.Size != nil || r.Timeout != "" {
		t.Fatalf("request %+v", r)
	}
	if a.calls["/v1/projects/demo/environments/dev/exec"] != 0 {
		t.Error("an operation was asked for")
	}
}

func TestRunInteractiveSendsTheTimeoutAndTheLongFlag(t *testing.T) {
	a := newSessionAgent(t, frame(session.Exit, `{"code":0}`))
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	code := Run([]string{"run", "web", "--interactive", "--timeout", "30m", "-e", "dev", "--config", cfg, "--", "rails", "console"}, &out, &errout)
	if code != 0 {
		t.Fatalf("exit %d err %q", code, errout.String())
	}
	r := a.request
	if r.Kind != "run" || r.App != "web" || r.Timeout != "30m" || strings.Join(r.Command, " ") != "rails console" || r.Service != "" {
		t.Fatalf("request %+v", r)
	}
}

func TestExecInteractiveSendsTheService(t *testing.T) {
	a := newSessionAgent(t, frame(session.Exit, `{"code":0}`))
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	if code := Run([]string{"exec", "db", "--service", "postgres", "-i", "-e", "dev", "--config", cfg, "--", "psql"}, &out, &errout); code != 0 {
		t.Fatalf("exit %d err %q", code, errout.String())
	}
	if a.request.Service != "postgres" || a.request.App != "db" {
		t.Fatalf("request %+v", a.request)
	}
}

func TestInteractiveFailureFrameIsPrintedAndExitsOne(t *testing.T) {
	a := newSessionAgent(t, frame(session.Failure, "run timed out after 1s"))
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	if code := Run([]string{"run", "web", "-i", "-e", "dev", "--config", cfg, "--", "sleep", "9"}, &out, &errout); code != 1 || out.Len() != 0 || strings.TrimSpace(errout.String()) != "run timed out after 1s" {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errout.String())
	}
}

func TestInteractiveLostConnectionIsReported(t *testing.T) {
	a := newSessionAgent(t, frame(session.Stdout, "partial"))
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	if code := Run([]string{"exec", "web", "-i", "-e", "dev", "--config", cfg, "--", "sh"}, &out, &errout); code != 1 || out.String() != "partial" || strings.TrimSpace(errout.String()) != "the session ended unexpectedly" {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errout.String())
	}
}

func TestInteractiveRefusalShowsTheAgentsMessage(t *testing.T) {
	a := newSessionAgent(t, nil)
	a.status, a.body = 403, `{"code":"forbidden","message":"an interactive session cannot be held for approval; use a person's token"}`
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	if code := Run([]string{"exec", "web", "-i", "-e", "dev", "--config", cfg, "--", "sh"}, &out, &errout); code != 1 || strings.TrimSpace(errout.String()) != "agent returned HTTP 403: an interactive session cannot be held for approval; use a person's token" {
		t.Fatalf("exit %d err %q", code, errout.String())
	}
}

func TestInteractiveDryRunIsTheOrdinaryPlan(t *testing.T) {
	a := newSessionAgent(t, nil)
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	code := Run([]string{"exec", "web", "-i", "--dry-run", "-e", "dev", "--config", cfg, "--", "sh"}, &out, &errout)
	if code != 0 || a.calls["/v1/projects/demo/environments/dev/exec"] != 1 || a.calls["/v1/projects/demo/environments/dev/sessions"] != 0 {
		t.Fatalf("exit %d err %q calls %v", code, errout.String(), a.calls)
	}
}

func TestInteractiveFlagBelongsToExecAndRunOnly(t *testing.T) {
	a := newSessionAgent(t, nil)
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	if code := Run([]string{"restart", "web", "-i", "-e", "dev", "--config", cfg}, &out, &errout); code != 2 || !strings.Contains(errout.String(), "-i") {
		t.Fatalf("exit %d err %q", code, errout.String())
	}
	if len(a.calls) != 0 {
		t.Errorf("the agent was called: %v", a.calls)
	}
}

func TestInteractiveStillNeedsACommand(t *testing.T) {
	a := newSessionAgent(t, nil)
	cfg := ingressCLIConfig(t, a.URL)
	var out, errout bytes.Buffer
	if code := Run([]string{"exec", "web", "-i", "-e", "dev", "--config", cfg}, &out, &errout); code != 2 || strings.TrimSpace(errout.String()) != "exec requires a command after --\nusage: kedgr exec APP [flags] -- COMMAND..." {
		t.Fatalf("exit %d err %q", code, errout.String())
	}
}

func TestRunInteractiveForwardsStandardInputAndEndsItAtEOF(t *testing.T) {
	var wire bytes.Buffer
	forwardSessionStdin(strings.NewReader("a dump\nof data\n"), session.NewWriter(&wire))
	kind, payload, err := session.ReadFrame(&wire)
	if err != nil || kind != session.Stdin || string(payload) != "a dump\nof data\n" {
		t.Fatalf("stdin: kind=%v payload=%q err=%v", kind, payload, err)
	}
	kind, payload, err = session.ReadFrame(&wire)
	if err != nil || kind != session.CloseStdin || len(payload) != 0 {
		t.Fatalf("close stdin: kind=%v payload=%q err=%v", kind, payload, err)
	}
	if _, _, err := session.ReadFrame(&wire); err != io.EOF {
		t.Fatalf("after close stdin: %v, want EOF", err)
	}
}

func TestForwardSessionStdinSendsFinalReadBeforeError(t *testing.T) {
	var wire bytes.Buffer
	forwardSessionStdin(iotest.DataErrReader(strings.NewReader("last bytes")), session.NewWriter(&wire))
	kind, payload, err := session.ReadFrame(&wire)
	if err != nil || kind != session.Stdin || string(payload) != "last bytes" {
		t.Fatalf("stdin: kind=%v payload=%q err=%v", kind, payload, err)
	}
	kind, payload, err = session.ReadFrame(&wire)
	if err != nil || kind != session.CloseStdin || len(payload) != 0 {
		t.Fatalf("close stdin: kind=%v payload=%q err=%v", kind, payload, err)
	}
	if _, _, err = session.ReadFrame(&wire); err != io.EOF {
		t.Fatalf("after close stdin: %v", err)
	}
}
