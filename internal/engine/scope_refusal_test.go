package engine_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
)

// A kedgr node refuses to show the health of a container without Kedgr's labels, and the agent's client says that this is
// why. The client and the node's handler are the real ones.
func TestHealthOfAContainerThatIsNotKedgrsIsAScopeRefusal(t *testing.T) {
	_, h := newRecordingNode(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"Id":"c1","Config":{"Labels":{}},"State":{"Running":true,"Health":{"Status":"healthy"}}}`) //nolint:errcheck // The node's decode determines the result.
	}), nodeproto.Routes)
	health, err := h.InspectContainerHealth(t.Context(), "c1")
	var status *engine.StatusError
	if health != "" || !errors.As(err, &status) || status.Code != http.StatusForbidden || !status.NotKedgrs {
		t.Fatalf("health = %q, err = %v (%+v), want the node's scope refusal", health, err, status)
	}
}

// Any other 403 a node sends is a failed read: it says nothing about whose the container is.
func TestOtherForbiddenAnswersAreNotScopeRefusals(t *testing.T) {
	for name, body := range map[string]string{
		"another fault": `{"fault":"route"}`,
		"not JSON":      `<html>forbidden</html>`,
		"too long":      `{"fault":"` + string(nodeproto.FaultScope) + `"}` + strings.Repeat(" ", 4096),
		"empty":         ``,
	} {
		t.Run(name, func(t *testing.T) { wantPlainForbidden(t, body, len(body)) })
	}
	t.Run("cut short", func(t *testing.T) {
		body := `{"fault":"` + string(nodeproto.FaultScope) + `"}`
		wantPlainForbidden(t, body, len(body)+1)
	})
}

// wantPlainForbidden reads a container's health from a server that answers 403 with body and announces length bytes.
func wantPlainForbidden(t *testing.T, body string, length int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(length))
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, body) //nolint:errcheck // The client's read determines the result.
	}))
	defer srv.Close()
	h := engine.NewRemoteHostForTest(engine.Remote{NodeID: "n1", Token: []byte("node token")}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	_, err := h.InspectContainerHealth(t.Context(), "c1")
	var status *engine.StatusError
	if !errors.As(err, &status) || status.Code != http.StatusForbidden || status.NotKedgrs {
		t.Fatalf("err = %v (%+v), want a plain 403", err, status)
	}
}
