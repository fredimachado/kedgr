package agentclient

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"kedgr/internal/api"
)

// StreamIdle is how long a handoff stream read may wait for its next byte before it is cut.
const StreamIdle = 2 * time.Minute

// errStalled ends a download whose body sent no byte for StreamIdle.
var errStalled = errors.New("the download stalled")

// NewStreamClient is NewHTTPClient's transport with no total Timeout: a state or archive download can take longer than
// 30 s. Header and dial limits are kept. A body read that waits StreamIdle for a byte is cut with "the download stalled".
func NewStreamClient() *http.Client {
	c := NewHTTPClient()
	c.Timeout = 0
	c.Transport = &idleTransport{base: c.Transport.(*http.Transport)}
	return c
}

// idleTransport gives each response body a context of its own, which idleBody ends when the body stalls.
type idleTransport struct{ base *http.Transport }

func (t *idleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel(nil)
		return nil, err
	}
	resp.Body = &idleBody{body: resp.Body, ctx: ctx, cancel: cancel}
	return resp, nil
}

// idleBody cuts a read that waits StreamIdle for a byte. Only time spent inside Read counts, so a caller that is slow to
// pass the bytes on is not mistaken for a stalled agent.
type idleBody struct {
	body   io.ReadCloser
	ctx    context.Context
	cancel context.CancelCauseFunc
}

func (b *idleBody) Read(p []byte) (int, error) {
	stall := time.AfterFunc(StreamIdle, func() { b.cancel(errStalled) })
	n, err := b.body.Read(p)
	stall.Stop()
	if err != nil && context.Cause(b.ctx) == errStalled {
		return n, errStalled
	}
	return n, err
}

func (b *idleBody) Close() error {
	err := b.body.Close()
	b.cancel(nil)
	return err
}

// DownloadHandoffState reads the parked source's state snapshot, at most max bytes, with the key id and SHA-256 the agent
// sent with it. A body that does not match that SHA-256 is refused.
func DownloadHandoffState(ctx context.Context, t *Target, max int64) (body []byte, keyID, sha string, err error) {
	return downloadHandoffState(ctx, NewStreamClient(), t, max)
}

func downloadHandoffState(ctx context.Context, c *http.Client, t *Target, max int64) ([]byte, string, string, error) {
	resp, err := openStream(ctx, c, t, "handoff/state")
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, "", "", err
	}
	if int64(len(body)) > max {
		return nil, "", "", errors.New("the state snapshot is larger than this CLI accepts")
	}
	sum := sha256.Sum256(body)
	sha := resp.Header.Get(api.HandoffSHA256Header)
	if hex.EncodeToString(sum[:]) != sha {
		return nil, "", "", errors.New("the state snapshot does not match the checksum the agent sent")
	}
	return body, resp.Header.Get(api.HandoffKeyIDHeader), sha, nil
}

// OpenHandoffArchive opens the archive of a recorded volume on the parked source. The caller reads it and closes it; ctx
// must last until then.
func OpenHandoffArchive(ctx context.Context, t *Target, volume string) (io.ReadCloser, error) {
	return openHandoffArchive(ctx, NewStreamClient(), t, volume)
}

func openHandoffArchive(ctx context.Context, c *http.Client, t *Target, volume string) (io.ReadCloser, error) {
	resp, err := openStream(ctx, c, t, "handoff/volumes/"+url.PathEscape(volume)+"/archive")
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// openStream sends GET path and returns a 200 response, or the agent's refusal as an error carrying Message(status, body).
func openStream(ctx context.Context, c *http.Client, t *Target, path string) (*http.Response, error) {
	u := *t.Base
	u.Path = t.Prefix + path
	resp, err := Send(ctx, c, http.MethodGet, u.String(), t.Token, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return resp, nil
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		data = nil
	}
	return nil, errors.New(Message(resp.StatusCode, data))
}

// OpenHandoffImport asks the target agent of t to fill the recorded volume from an archive the caller streams over the session
// protocol, and returns the connection once the agent switches protocols, with the reader that holds whatever followed the
// answer. attempt is the caller's verified attempt of the move, the one the target answered; the request carries nothing
// else. The connection closes when ctx ends. A refusal is returned as an error carrying Message(status, body).
func OpenHandoffImport(ctx context.Context, t *Target, volume, attempt string) (net.Conn, *bufio.Reader, error) {
	body, err := json.Marshal(api.HandoffImportStart{Attempt: attempt})
	if err != nil {
		return nil, nil, err
	}
	return openUpgrade(ctx, t, "handoff/volumes/"+url.PathEscape(volume)+"/import", body, true)
}
