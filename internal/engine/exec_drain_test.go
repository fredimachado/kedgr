package engine_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
)

// runningExec is allowDocker with a command that prints a line to each of its streams every second, says nothing for an hour,
// prints once more and ends. ended gets the error of the write that found the output connection closed, or nil for a command
// whose whole output was taken. pause waits on the test's clock.
type runningExec struct {
	allowDocker
	lines int
	pause func(time.Duration)
	ended chan error
}

func (d *runningExec) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1.44/exec/"+allowExecID+"/start" {
		d.allowDocker.ServeHTTP(w, r)
		return
	}
	io.Copy(io.Discard, r.Body) //nolint:errcheck // The writes below determine the result.
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		d.ended <- err
		return
	}
	defer conn.Close() //nolint:errcheck // The command and its output end here.
	d.ended <- d.print(conn)
}

func (d *runningExec) print(conn net.Conn) error {
	// Docker ends this answer by closing the connection.
	if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n"); err != nil {
		return err
	}
	const both = "\x01\x00\x00\x00\x00\x00\x00\x04out\n" + "\x02\x00\x00\x00\x00\x00\x00\x04err\n"
	for range d.lines {
		if _, err := io.WriteString(conn, both); err != nil {
			return err
		}
		d.pause(time.Second)
	}
	d.pause(time.Hour)
	_, err := io.WriteString(conn, both)
	return err
}

// drainHosts are the ways a command's output reaches the agent: from its own Docker, and through a server's node.
var drainHosts = map[string]func(t *testing.T, docker http.Handler) engine.Host{
	"the agent's server": func(t *testing.T, docker http.Handler) engine.Host {
		return engine.NewOwnHostForTest(t, engine.ServePipeForTest(t, docker))
	},
	"a registered server": func(t *testing.T, docker http.Handler) engine.Host {
		allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
		if err != nil {
			t.Fatal(err)
		}
		token := []byte("drain node token")
		f := node.File{Listen: "127.0.0.1:7711", DockerSocket: node.DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(token)}
		handler, err := node.Handler(f, allow, engine.ServePipeForTest(t, docker), allowHostSample{}, engine.Compose{}, t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return engine.NewRemoteHostForTest(engine.Remote{NodeID: "n1", Token: token}, engine.ServePipeForTest(t, handler))
	},
}

// Docker calls an exec ended when a write to its output connection fails, also while its command runs. So a job's run whose
// time is up returns at once, and the connection takes the rest of the output. A connection that stays open once the command
// has ended leaves its goroutines in the bubble, which fails the test.
func TestExecStreamKeepsTheOutputConnectionUntilTheCommandEnds(t *testing.T) {
	for name, host := range drainHosts {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				docker := &runningExec{lines: 30, pause: func(d time.Duration) { <-time.After(d) }, ended: make(chan error, 1)}
				h := host(t, docker)
				const limit = 10*time.Second + 500*time.Millisecond
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				started := time.Now()
				_, tail, execID, err := h.ExecStream(ctx, allowContainer, []string{"noisy"}, nil, nil, 1024)
				if !errors.Is(err, context.DeadlineExceeded) || execID != allowExecID {
					t.Errorf("exec %q, %v; want the exec's id and the time limit", execID, err)
				}
				if elapsed := time.Since(started); elapsed != limit {
					t.Errorf("returned after %v, want %v", elapsed, limit)
				}
				if want := strings.Repeat("out\nerr\n", 11); tail != want {
					t.Errorf("tail %q, want %q", tail, want)
				}
				if err := <-docker.ended; err != nil {
					t.Errorf("the command lost its output connection: %v", err)
				}
			})
		})
	}
}

// Nobody asks about the exec of a run with a stdout, a backup's, so its output is not carried on after its time limit.
func TestExecStreamWithAStdoutClosesTheOutputConnectionAtTheTimeLimit(t *testing.T) {
	for name, host := range drainHosts {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				docker := &runningExec{lines: 30, pause: func(d time.Duration) { <-time.After(d) }, ended: make(chan error, 1)}
				h := host(t, docker)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second+500*time.Millisecond)
				defer cancel()
				var stdout strings.Builder
				_, tail, _, err := h.ExecStream(ctx, allowContainer, []string{"dump"}, nil, &stdout, 1024)
				if err == nil || stdout.String() != strings.Repeat("out\n", 11) || tail != strings.Repeat("err\n", 11) {
					t.Errorf("stdout %q, tail %q, %v; want 11 lines of each and an error", stdout.String(), tail, err)
				}
				if err := <-docker.ended; err == nil {
					t.Error("the output was read to the command's end")
				}
			})
		})
	}
}
