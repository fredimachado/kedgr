package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"kedgr/internal/nodeproto"
	"kedgr/internal/strictjson"
)

// Remote is one registered server the agent reaches through kedgr node: its Swarm node ID, the private address its node
// listens on, and the node token.
type Remote struct {
	NodeID  string
	Address netip.AddrPort
	Token   []byte
}

// ServerFault is why a server's Host cannot be used, or, for ServerBehind, why it cannot run Compose. The set is closed.
type ServerFault int

const (
	ServerUnreachable  ServerFault = iota + 1 // no answer, or not a valid hello
	ServerRefused                             // the node refused the token (401)
	ServerMismatch                            // the hello names another Swarm node
	ServerUnsupported                         // protocol outside {nodeproto.Protocol-1, nodeproto.Protocol}
	ServerUnregistered                        // a Swarm node with no row in the servers table
	ServerBehind                              // historical protocol-1 Compose refusal, retained for error compatibility
)

// ServerError is a server whose Host cannot be used, and why. Its Fault is closed and Server comes from ServerNames,
// so deploy.serverRefusal maps it into a typed reason.Reason without inspecting error text.
type ServerError struct {
	Server string
	Fault  ServerFault
}

func (e *ServerError) Error() string {
	switch e.Fault {
	case ServerRefused:
		return "server " + e.Server + " refused the agent's node token"
	case ServerMismatch:
		return "server " + e.Server + " answers as another node"
	case ServerUnsupported:
		return "server " + e.Server + " runs a node this agent does not support"
	case ServerUnregistered:
		return "server " + e.Server + " has no kedgr node"
	case ServerBehind:
		return "server " + e.Server + " runs an older kedgr node that cannot run Compose; upgrade it with kedgr setup"
	}
	return "server " + e.Server + " is unreachable"
}

// maxHello bounds the hello the agent reads from a node.
const maxHello = 4096

// hello asks the node for its hello and answers the protocol it names, or the fault when the node refuses the token or
// the hello does not name nodeID and a protocol this agent speaks: nodeproto.Protocol, or the one before it.
func (e *daemon) hello(ctx context.Context, nodeID string) (int, ServerFault, bool) {
	resp, _, err := e.sendRequest(ctx, nodeproto.HelloPath[1:], http.MethodGet, "", nil, nil, clientDeadline)
	if err != nil {
		var requestErr *RequestError
		return 0, ServerUnreachable, errors.As(err, &requestErr)
	}
	defer resp.Body.Close() //nolint:errcheck // The hello read determines the result.
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return 0, ServerRefused, false
	default:
		return 0, ServerUnreachable, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHello+1))
	// Both fields are required: a hello without one, or with null, is not a hello, so a zero value cannot pass for a
	// protocol or a node ID the node never sent.
	var h struct {
		Protocol *int    `json:"protocol"`
		NodeID   *string `json:"node_id"`
	}
	if err != nil || len(body) > maxHello || strictjson.Unmarshal(body, &h) != nil || h.Protocol == nil || h.NodeID == nil {
		return 0, ServerUnreachable, false
	}
	p := *h.Protocol
	if p < 1 || p != nodeproto.Protocol && p != nodeproto.Protocol-1 {
		return 0, ServerUnsupported, false
	}
	if *h.NodeID != nodeID {
		return 0, ServerMismatch, false
	}
	return p, 0, false
}

// remoteConnectTimeout bounds each connect to a registered server's node, so a dead node fails at once and never holds the
// deploy lock without bound.
const remoteConnectTimeout = 5 * time.Second

// remoteHeaderTimeout bounds the wait for a registered server's node to answer a request that nothing else bounds: a log
// stream or a live event feed, whose context may last as long as its reader, and the handshake of an exec or attach stream,
// whose context outlives the request that opened it. Once the node answers, the stream lasts as long as its context. Every
// other remote request is bounded already: by the client's timeout, or by the deadline a stream request must carry.
const remoteHeaderTimeout = 30 * time.Second

// errNoAnswer is a registered server's node that took a request and did not answer it within remoteHeaderTimeout.
var errNoAnswer = errors.New("the server's node did not answer in time")

// noAnswer reports whether err is a remote client's wait for an answer that ran out, rather than ctx ending.
func (e *client) noAnswer(ctx context.Context, err error) bool {
	var timeout interface{ Timeout() bool }
	return e.token != nil && ctx.Err() == nil && errors.As(err, &timeout) && timeout.Timeout()
}

// newRemoteHost is the Host of the registered server r, reached through its kedgr node with its node token on every
// request. Its connections come from dial, or over TCP to r.Address when dial is nil, each within remoteConnectTimeout.
// The HTTP client keeps the agent's own client's timeout, and every request its deadline rule.
func newRemoteHost(r Remote, dial dialFunc) *daemon {
	if dial == nil {
		address := r.Address.String()
		dial = func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}
	}
	connect := func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, remoteConnectTimeout)
		defer cancel()
		return dial(ctx)
	}
	token := slices.Clone(r.Token)
	base := dialTransport(connect)
	// A connection kept for another request is read while idle, and net/http logs what a peer sends then through the
	// standard logger. A remote client keeps none, so nothing a node sends reaches that log.
	base.DisableKeepAlives = true
	streams := base.Clone()
	streams.ResponseHeaderTimeout = remoteHeaderTimeout
	return &daemon{client: &client{
		http: &http.Client{Transport: authTransport{base: base, token: token}, Timeout: 5 * time.Second,
			CheckRedirect: noRedirect},
		streams: &http.Client{Transport: authTransport{base: streams, token: token}, CheckRedirect: noRedirect},
		dial:    connect,
		token:   token,
	}}
}

// errInvalidResponse is a remote response body that could not be read or decoded.
var errInvalidResponse = errors.New("invalid Docker response")

// remoteError is a remote request's failure in fixed text: net/http quotes a malformed response, and what a node sends
// never reaches an error or a log. It unwraps to the cause a caller classifies: the context's error, a deadline, or
// ErrTransport or errInvalidResponse.
type remoteError struct {
	message string
	cause   error
}

func (e *remoteError) Error() string { return e.message }
func (e *remoteError) Unwrap() error { return e.cause }

// transportError is the error of a request that got no response. The agent's own client keeps the cause in its text for
// diagnostics; a remote client, the one with a node token, has fixed text.
func (e *client) transportError(ctx context.Context, err error) error {
	if e.token == nil {
		return fmt.Errorf("%w: %w", ErrTransport, err)
	}
	return &remoteError{message: ErrTransport.Error(), cause: remoteCause(ctx, err, ErrTransport)}
}

// parseError is the one boundary for a response body that could not be read or decoded: every decode error of what
// Docker sends that reaches a caller goes through it, and a decode that answers with fixed text of its own, such as
// PullImage's, drops the error. The agent's own client keeps the error as it is. A remote client keeps the end of a body,
// io.EOF, a cut body, io.ErrUnexpectedEOF, and a remoteBody's read error, none of which holds what the node sent; any
// other error, such as encoding/json quoting a number it could not decode, becomes errInvalidResponse in text,
// unwrapping to the request's canceled context or deadline when that is the cause.
func (e *client) parseError(ctx context.Context, err error) error {
	var fixed *remoteError
	if e.token == nil || err == io.EOF || err == io.ErrUnexpectedEOF || errors.As(err, &fixed) {
		return err
	}
	return &remoteError{message: errInvalidResponse.Error(), cause: remoteCause(ctx, err, errInvalidResponse)}
}

// remoteCause is what a remote failure unwraps to: the context's own error, a deadline the client ran into, or fallback.
func remoteCause(ctx context.Context, err, fallback error) error {
	if cause := ctx.Err(); cause != nil {
		return cause
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return fallback
}

// noRedirect makes a remote client answer a redirect with the redirect itself: the node token goes to the node, never to
// a target the node names.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// authTransport sends the node token on every request of a remote client, and gives each response a remoteBody, so every
// read of what a node sends fails with fixed text.
type authTransport struct {
	base  *http.Transport
	token []byte
}

func (t authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", bearer(t.token))
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = remoteBody{ReadCloser: resp.Body, ctx: r.Context()}
	return resp, nil
}

// remoteBody is a remote response body. net/http quotes a malformed body, such as a bad chunked trailer, in its read
// error, so a read error other than the body's end becomes fixed text: io.EOF stays the end, a cut body stays
// io.ErrUnexpectedEOF, and anything else is errInvalidResponse in text, unwrapping to the request's canceled context or
// deadline when that is the cause.
type remoteBody struct {
	io.ReadCloser
	ctx context.Context
}

func (b remoteBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	switch {
	case err == nil || err == io.EOF:
		return n, err
	case errors.Is(err, io.ErrUnexpectedEOF):
		return n, io.ErrUnexpectedEOF
	}
	return n, &remoteError{message: errInvalidResponse.Error(), cause: remoteCause(b.ctx, err, errInvalidResponse)}
}

// CloseIdleConnections closes the base transport's idle connections, for http.Client.CloseIdleConnections.
func (t authTransport) CloseIdleConnections() { t.base.CloseIdleConnections() }

// bearer is the Authorization value of a node token: "Bearer " and the token in unpadded base64url, as kedgr node reads it.
func bearer(token []byte) string { return "Bearer " + base64.RawURLEncoding.EncodeToString(token) }
