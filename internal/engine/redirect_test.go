package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/logs"
	"kedgr/internal/nodeproto"
)

// A remote client follows no redirect, on its own client or on the clients derived from it for a stream or a caller's
// deadline: a node that answers 307 gets its status back, the hello is unreachable, and the redirect target, which answers
// a valid hello, receives no request.
func TestRemoteClientsFollowNoRedirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newPipeListener()
		var followed atomic.Int32
		serveOn(t, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/target":
				followed.Add(1)
				fmt.Fprintf(w, `{"protocol":%d,"node_id":"n2"}`, nodeproto.Protocol) //nolint:errcheck // The client's decode determines the result.
			case "/v1.44/containers/c1/json":
				io.WriteString(w, `{"Config":{"Tty":false}}`) //nolint:errcheck // The client's decode determines the result.
			default:
				http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
			}
		}))
		h := newRemoteHost(Remote{NodeID: "n2", Token: nodeToken}, l.connect)
		t.Cleanup(h.http.CloseIdleConnections)
		ctx := t.Context()
		if _, fault, _ := h.hello(ctx, "n2"); fault != ServerUnreachable {
			t.Errorf("hello = %v, want ServerUnreachable", fault)
		}
		if _, err := h.Info(ctx); err == nil {
			t.Error("Info followed the redirect")
		}
		if _, _, err := h.LastContainerExitCode(ctx, "c1", time.Unix(1, 0), time.Unix(2, 0)); err == nil {
			t.Error("finite events followed the redirect")
		}
		if live, err := h.Events(ctx, time.Time{}, EventFilter{}); err == nil {
			live.Close() //nolint:errcheck // The open already failed the test.
			t.Error("live events followed the redirect")
		}
		if rc, _, err := h.Open(ctx, "c1", logs.OpenOptions{Follow: true}); err == nil {
			rc.Close() //nolint:errcheck // The open already failed the test.
			t.Error("Open followed the redirect")
		}
		deadline, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if _, err := h.request(deadline, http.MethodGet, "/info", nil, nil, streamDeadline); err == nil {
			t.Error("a request with the caller's deadline followed the redirect")
		}
		if n := followed.Load(); n != 0 {
			t.Fatalf("the redirect target received %d requests, want none", n)
		}
	})
}
