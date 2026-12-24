package engine

import (
	"context"
	"net"
	"net/http"
	"testing"
)

// NewRemoteHostForTest is newRemoteHost for the tests in engine_test: the Host of the registered server r, reached
// through dial, or over TCP to r.Address when dial is nil. TestEngineHandsOutHostsOnlyByName does not load test files, so
// this hand-out stays out of the engine's API.
func NewRemoteHostForTest(r Remote, dial func(context.Context) (net.Conn, error)) Host {
	return newRemoteHost(r, dial)
}

// NewOwnHostForTest is the Host of the agent's own Docker, reached through dial, for the tests in engine_test.
func NewOwnHostForTest(t *testing.T, dial func(context.Context) (net.Conn, error)) Host {
	e := newTestEngine(dial)
	t.Cleanup(e.client.http.CloseIdleConnections)
	return e.localDaemon
}

// ServePipeForTest serves h until the test ends on connections that work in a synctest bubble, and returns their dialer.
func ServePipeForTest(t *testing.T, h http.Handler) func(context.Context) (net.Conn, error) {
	l := newPipeListener()
	serveOn(t, l, h)
	return l.connect
}
