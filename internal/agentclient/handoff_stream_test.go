package agentclient

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// slowAgent answers each request the client dials with a chunked body: one chunk right away, then one every gap, chunks in
// all. With stall it sends the first chunk and then nothing, until the client closes the connection.
type slowAgent struct {
	gap    time.Duration
	chunks int
	stall  bool
	paths  chan string
	served sync.WaitGroup
	ended  chan error
}

func newSlowAgent() *slowAgent {
	return &slowAgent{gap: 25 * time.Second, chunks: 9, paths: make(chan string, 1), ended: make(chan error, 4)}
}

func (a *slowAgent) dial(context.Context, string, string) (net.Conn, error) {
	c, peer := net.Pipe()
	a.served.Add(1)
	go func() {
		defer a.served.Done()
		a.ended <- a.serve(peer)
	}()
	return c, nil
}

// join waits for every connection the agent served, also after a failed download, and reports how each ended unless it is
// want. A connection the client gave up on ends at the agent's next write.
func (a *slowAgent) join(t *testing.T, want error) {
	a.served.Wait()
	close(a.ended)
	for err := range a.ended {
		if err != want {
			t.Errorf("the agent's connection ended with %v, want %v", err, want)
		}
	}
}

func (a *slowAgent) payload() string { return strings.Repeat("0123456789", a.chunks) }

func (a *slowAgent) serve(peer net.Conn) error {
	defer peer.Close()
	req, err := http.ReadRequest(bufio.NewReader(peer))
	if err != nil {
		return err
	}
	a.paths <- req.URL.Path
	sum := sha256.Sum256([]byte(a.payload()))
	head := "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n" +
		"Kedgr-Key-Id: k1\r\nKedgr-Sha256: " + hex.EncodeToString(sum[:]) + "\r\n\r\n"
	if _, err = io.WriteString(peer, head); err != nil {
		return err
	}
	for i := range a.chunks {
		if i > 0 && a.stall {
			// Wait for the client to give up: its close is what ends this read.
			_, err = peer.Read(make([]byte, 1))
			return err
		}
		if i > 0 {
			<-time.After(a.gap)
		}
		if _, err = fmt.Fprintf(peer, "a\r\n0123456789\r\n"); err != nil {
			return err
		}
	}
	_, err = io.WriteString(peer, "0\r\n\r\n")
	return err
}

func streamTestClient(a *slowAgent) *http.Client {
	c := NewStreamClient()
	c.Transport.(*idleTransport).base.DialContext = a.dial
	return c
}

// A state or archive download takes as long as the agent keeps sending: one chunk every 25 s for more than 3 min outlives
// the 30 s limit of an ordinary request. A body that sends nothing for streamIdle is cut.
func TestStreamDownloadsOutliveClientTimeout(t *testing.T) {
	target := &Target{Env: "lab", Base: &url.URL{Scheme: "http", Host: "agent.invalid"}, Prefix: "/v1/projects/demo/environments/lab/", Token: "tok"}
	t.Run("state", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := newSlowAgent()
			c := streamTestClient(a)
			defer a.join(t, nil)
			defer c.CloseIdleConnections()
			start := time.Now()
			body, keyID, sha, err := downloadHandoffState(t.Context(), c, target, 1<<20)
			if err != nil {
				t.Fatalf("download after %v: %v", time.Since(start), err)
			}
			sum := sha256.Sum256(body)
			if string(body) != a.payload() || keyID != "k1" || sha != hex.EncodeToString(sum[:]) {
				t.Fatalf("got %q key %q sha %q", body, keyID, sha)
			}
			if elapsed := time.Since(start); elapsed != 200*time.Second {
				t.Fatalf("the download took %v, want 200s", elapsed)
			}
			if path := <-a.paths; path != "/v1/projects/demo/environments/lab/handoff/state" {
				t.Fatalf("path %s", path)
			}
		})
	})
	t.Run("archive", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := newSlowAgent()
			c := streamTestClient(a)
			defer a.join(t, nil)
			defer c.CloseIdleConnections()
			start := time.Now()
			r, err := openHandoffArchive(t.Context(), c, target, "demo-lab_data")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(r)
			r.Close()
			if err != nil || string(body) != a.payload() {
				t.Fatalf("after %v: %q, %v", time.Since(start), body, err)
			}
			if elapsed := time.Since(start); elapsed != 200*time.Second {
				t.Fatalf("the download took %v, want 200s", elapsed)
			}
			if path := <-a.paths; path != "/v1/projects/demo/environments/lab/handoff/volumes/demo-lab_data/archive" {
				t.Fatalf("path %s", path)
			}
		})
	})
	t.Run("stall", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := newSlowAgent()
			a.stall = true
			c := streamTestClient(a)
			defer a.join(t, io.EOF)
			defer c.CloseIdleConnections()
			start := time.Now()
			r, err := openHandoffArchive(t.Context(), c, target, "demo-lab_data")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(r)
			r.Close()
			if err == nil || err.Error() != "the download stalled" || string(body) != "0123456789" {
				t.Fatalf("got %q, %v; want the first chunk and the download stalled", body, err)
			}
			if elapsed := time.Since(start); elapsed != StreamIdle {
				t.Fatalf("cut after %v, want %v", elapsed, StreamIdle)
			}
			<-a.paths
		})
	})
}

// A download the agent refuses carries the agent's message, and a state snapshot that does not match the checksum sent
// with it is refused.
func TestHandoffDownloadsRefuse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/archive") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"message":"this agent is not the parked source of a move"}`) //nolint:errcheck // The client's read decides the result.
			return
		}
		w.Header().Set("Kedgr-Key-Id", "k1")
		w.Header().Set("Kedgr-Sha256", strings.Repeat("0", 64))
		_, _ = io.WriteString(w, "snapshot") //nolint:errcheck // The client's read decides the result.
	}))
	defer srv.Close()
	target := sessionTarget(t, srv)
	_, err := OpenHandoffArchive(t.Context(), target, "demo-lab_data")
	if err == nil || err.Error() != "agent returned HTTP 409: this agent is not the parked source of a move" {
		t.Fatalf("archive: %v", err)
	}
	_, _, _, err = DownloadHandoffState(t.Context(), target, 1<<20)
	if err == nil || err.Error() != "the state snapshot does not match the checksum the agent sent" {
		t.Fatalf("state: %v", err)
	}
}
