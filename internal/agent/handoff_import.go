package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/backup"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/session"
	"kedgr/internal/state"
	"kedgr/internal/strictjson"
)

// importIdle is how long a volume import waits for the next frame of its client before it gives up, and how long it waits for
// the client to take a frame it writes.
const importIdle = 2 * time.Minute

// The fixed answers of the import and discard routes.
const (
	notParkedTarget    = "the environment is not waiting for a move on this server"
	otherAttempt       = "the request is not for the move this server is waiting for"
	importNeedsUpgrade = "volume import requires an upgrade"
	alreadyImported    = "the volume is already imported"
	foreignVolume      = "a volume of that name exists that this move did not create: remove it by hand if it holds nothing you need"
	dockerUnavailable  = "Docker could not be read"
	importFailed       = "the volume import failed"
	importMismatch     = "the volume received does not match the size and SHA-256 that were sent"
	importStalled      = "the volume import stalled"
	importCut          = "the volume import ended before its last frame"
	importNotRecorded  = "the imported volume could not be recorded"
)

// errImportMismatch is the verification failure of an import whose bytes differ from the end the client declared.
var errImportMismatch = errors.New("import size or SHA-256 mismatch")

// volumeAdmin is what the import and discard routes need of Docker beyond the archiver: a volume's labels, and its removal.
// The controller's engine has both.
type volumeAdmin interface {
	InspectVolume(context.Context, string) (engine.VolumeInfo, error)
	RemoveVolume(context.Context, string) error
}

// parkedTarget reads the environment's move and answers with a refusal unless it is parked on this, its target, server for
// the attempt the request names.
func (rt *routeRuntime) parkedTarget(call routeCall, attempt string) (state.Handoff, bool) {
	h, ok, err := rt.d.Store.Handoff(call.r.Context())
	if err != nil {
		writeError(call.w, 503, "state_unavailable", "state unavailable")
		return state.Handoff{}, false
	}
	if !ok || h.Phase != state.HandoffParked || h.Side != state.HandoffTarget {
		writeError(call.w, 409, "conflict", notParkedTarget)
		return state.Handoff{}, false
	}
	if attempt != h.Attempt {
		writeError(call.w, 409, "conflict", otherAttempt)
		return state.Handoff{}, false
	}
	return h, true
}

// volumeAdmin is sole, the Host SoleHost returned, for the volume reads of a move, or nil when it cannot do them.
func volumeAdminOf(sole deploy.Host) volumeAdmin {
	v, _ := sole.(volumeAdmin) //nolint:errcheck // A missing capability is the nil the callers refuse.
	return v
}

// clearOwnVolume makes way for an import or a discard of a recorded volume. A volume of that name that this attempt's import
// created, by its label, is removed and confirmed gone. One without that label is never touched: it is foreign. An absent
// volume needs nothing. It reports whether the name is now free.
func clearOwnVolume(ctx context.Context, docker volumeAdmin, name, attempt string) (free bool, err error) {
	live, err := docker.InspectVolume(ctx, name)
	if statusIs(err, http.StatusNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if live.Labels[state.HandoffVolumeLabel] != attempt {
		return false, nil
	}
	if err = docker.RemoveVolume(ctx, name); err != nil && !statusIs(err, http.StatusNotFound) {
		return false, err
	}
	if _, err = docker.InspectVolume(ctx, name); !statusIs(err, http.StatusNotFound) {
		return false, errors.Join(err, errors.New("volume still present"))
	}
	return true, nil
}

// serveHandoffImport is POST handoff/volumes/{name}/import on a parked target: the client streams a recorded volume's archive
// over the session protocol, and the agent fills a new volume from it. The request is checked whole before the connection is
// taken over: the upgrade, a strict body naming this move's attempt, a recorded volume not imported yet, and a name that no
// foreign volume holds. The volume is created with the recorded labels and the move's own label, so a discard or a retry
// removes only what this move created. The agent ends with one Exit frame, code 0, once the volume is recorded as imported,
// or one Failure frame with fixed text.
func (rt *routeRuntime) serveHandoffImport(call routeCall, read readRouteBody[api.HandoffImportStart]) {
	w, r, d := call.w, call.r, rt.d
	ctx, name := r.Context(), call.rest[2]
	if !strings.EqualFold(r.Header.Get("Upgrade"), session.Upgrade) || !headerHasToken(r.Header, "Connection", "upgrade") {
		writeError(w, 400, "bad_request", importNeedsUpgrade)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSessionRequest) //nolint:forbidigo // Upgrade requests use a smaller bound before shared decoding.
	req, err := read()
	if err != nil || req.Attempt == "" {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	sole, ok := rt.soleHost(call)
	if !ok {
		return
	}
	h, ok := rt.parkedTarget(call, req.Attempt)
	if !ok {
		return
	}
	vol, ok := rt.recordedVolume(call, name)
	if !ok {
		return
	}
	archiver, docker := rt.archiver(sole), volumeAdminOf(sole)
	if archiver == nil || docker == nil {
		writeError(w, 503, "unavailable", archivesDisabled)
		return
	}
	if vol.Status == state.VolumeDone {
		writeError(w, 409, "conflict", alreadyImported)
		return
	}
	// The transfer is the runtime's before anything changes, so a shutdown waits for every cleanup below (review S3-F1).
	t, err := rt.transfers.reserve()
	if err != nil {
		writeError(w, 503, "unavailable", errAgentStopping)
		return
	}
	defer t.done()
	free, err := clearOwnVolume(ctx, docker, name, h.Attempt)
	switch {
	case err != nil:
		writeError(w, 503, "unavailable", dockerUnavailable)
		return
	case !free:
		writeError(w, 409, "conflict", foreignVolume)
		return
	}
	// A claim that a failed import left is forgotten once its volume is proven gone.
	if vol.Status != "" {
		if err = d.Store.ResetImport(ctx, h.Attempt, name); err != nil {
			writeHandoffStepError(w, err)
			return
		}
	}
	if err = d.Store.BeginImport(ctx, h.Attempt, name); err != nil {
		writeHandoffStepError(w, err)
		return
	}
	// From here the claim is this request's: every path that does not import the volume forgets it.
	release := func() {
		_ = d.Store.ResetImport(context.WithoutCancel(ctx), h.Attempt, name) //nolint:errcheck // The volume was never created; a later import resets a claim left behind.
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		release()
		writeError(w, 500, "internal", importFailed)
		return
	}
	if err = t.attach(conn); err != nil {
		release()
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") //nolint:errcheck // The agent is stopping; the connection closes next.
		_ = conn.Close()                                                                                                  //nolint:errcheck // The refusal is written; nothing is left to report.
		return
	}
	_ = conn.SetDeadline(time.Time{}) //nolint:errcheck // A closed connection is handled by the upgrade write that follows.
	if _, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+session.Upgrade+"\r\n\r\n"); err != nil {
		release()
		return
	}
	rt.runImport(t, brw.Reader, h.Attempt, vol, archiver)
}

// importPipe is the write end of the pipe into the restore, an *io.PipeWriter.
type importPipe interface {
	io.Writer
	Close() error
	CloseWithError(error) error
}

// importStream reads the frames of an import's client: archive bytes into the restore, then the declared end.
type importStream struct {
	conn net.Conn
	in   *bufio.Reader
	out  importPipe

	mu       sync.Mutex
	end      api.HandoffImportEnd
	ended    bool
	cause    error
	terminal bool          // the restore's end set the read deadline; nothing changes it again
	received chan struct{} // closed once the client's frames are no longer read
}

// setReadDeadline is the only way an import sets its connection's read deadline. The frame reader renews it before each
// frame and clears it at the declared end; the restore's end sets the terminal deadline, after which neither can clear or
// extend it, whichever goroutine runs last. So a client that keeps its connection open after the agent's last frame is
// cut at the terminal deadline (review FX-F1).
func (s *importStream) setReadDeadline(t time.Time, terminal bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal {
		return
	}
	s.terminal = terminal
	_ = s.conn.SetReadDeadline(t) //nolint:errcheck // A closed connection fails the read that follows.
}

// read feeds the restore until the client's CloseStdin, which ends its input, and keeps reading until the client leaves, so
// the agent's last frame is not lost to a reset. Each frame must come within importIdle. A stream that ends before the
// declared end, between frames or inside one, ends the restore with io.ErrUnexpectedEOF: a partial archive is never taken
// for a whole one.
func (s *importStream) read() {
	defer close(s.received)
	for {
		s.setReadDeadline(time.Now().Add(importIdle), false)
		kind, payload, err := session.ReadFrame(s.in)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			s.fail(err)
			return
		}
		switch kind {
		case session.Stdin:
			// An empty frame carries no archive byte: written to the pipe it would hand the restore a read of no byte and no
			// error, and it would renew the frame deadline with no data (review S3-F4).
			if len(payload) == 0 {
				s.failAndDrain(errors.New("empty import frame"))
				return
			}
			if _, err = s.out.Write(payload); err != nil {
				s.failAndDrain(err)
				return
			}
		case session.CloseStdin:
			var end api.HandoffImportEnd
			if err = strictjson.Unmarshal(payload, &end); err != nil || end.Size < 0 || len(end.SHA256) != sha256.Size*2 {
				s.failAndDrain(errImportMismatch)
				return
			}
			s.mu.Lock()
			s.end, s.ended = end, true
			s.mu.Unlock()
			// The frame deadline is cleared before the pipe closes, which lets the restore end (review S3-F2); once the
			// restore's end set the terminal deadline, the clear changes nothing (review FX-F1).
			s.setReadDeadline(time.Time{}, false)
			_ = s.out.Close() //nolint:errcheck // Closing a pipe writer always succeeds.
			s.drain()
			return
		default:
			s.failAndDrain(errors.New("unexpected import frame"))
			return
		}
	}
}

// failAndDrain ends the restore with err, clears the frame deadline, and keeps reading until the client closes or the
// terminal deadline elapses, so the agent's last frame is not lost to a reset.
func (s *importStream) failAndDrain(err error) {
	s.setReadDeadline(time.Time{}, false)
	s.fail(err)
	s.drain()
}

// drain reads the client until it closes, once its input is complete. The restore and the agent's last frame bound it: the
// terminal deadline the restore's end sets cuts a client that keeps its connection open.
func (s *importStream) drain() {
	_, _ = io.Copy(io.Discard, s.in) //nolint:errcheck // The client closing, or the agent ending the transfer, ends the drain.
}

func (s *importStream) fail(err error) {
	s.mu.Lock()
	if s.cause == nil {
		s.cause = err
	}
	s.mu.Unlock()
	_ = s.out.CloseWithError(err) //nolint:errcheck // Closing a pipe writer always succeeds.
}

// declared is the end the client declared, if it sent one.
func (s *importStream) declared() (api.HandoffImportEnd, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end, s.ended
}

// runImport fills the recorded volume from the client's frames and records the outcome. The restore creates the volume with
// the recorded labels and the move's label, and removes it on any failure; a volume that it confirmed gone is forgotten, so
// the import can run again. A volume it could not remove stays claimed as importing, for a discard or a retry to remove by
// its label.
func (rt *routeRuntime) runImport(t *transfer, in *bufio.Reader, attempt string, vol state.HandoffVolume, archiver *backup.Archiver) {
	d := rt.d
	ctx := t.ctx
	pr, pw := io.Pipe()
	stream := &importStream{conn: t.conn, in: in, out: pw, received: make(chan struct{})}
	go stream.read()
	sum := sha256.New()
	counted := &countingWriter{w: sum}
	labels := maps.Clone(vol.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	labels[state.HandoffVolumeLabel] = attempt
	verify := func() error {
		end, ok := stream.declared()
		if !ok || end.Size != counted.n || end.SHA256 != hex.EncodeToString(sum.Sum(nil)) {
			return errImportMismatch
		}
		return nil
	}
	err := archiver.Restore(ctx, vol.Name, io.TeeReader(pr, counted), labels, verify)
	// The restore read what it needed; a reader still feeding it ends here.
	_ = pr.CloseWithError(errors.New("the restore ended")) //nolint:errcheck // Closing a pipe reader always succeeds.
	out := session.NewWriter(t.conn)
	finish := func(kind session.Kind, payload []byte) {
		_ = t.conn.SetWriteDeadline(time.Now().Add(importIdle)) //nolint:errcheck // A closed connection fails the write that follows.
		_ = out.Frame(kind, payload)                            //nolint:errcheck // This terminal frame has no later frame to report a write failure.
		if c, ok := t.conn.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite() //nolint:errcheck // The client closing or the terminal read deadline ends the transfer.
		}
		// The client closes once it has read the last frame; the terminal deadline ends the drain otherwise.
		stream.setReadDeadline(time.Now().Add(importIdle), true)
		<-stream.received
	}
	if err == nil {
		if err = d.Store.FinishImport(context.WithoutCancel(ctx), attempt, vol.Name, counted.n, hex.EncodeToString(sum.Sum(nil))); err != nil {
			finish(session.Failure, []byte(importNotRecorded))
			return
		}
		status, _ := json.Marshal(session.ExitStatus{Code: 0}) //nolint:errcheck // ExitStatus contains only an integer.
		finish(session.Exit, status)
		return
	}
	if errors.Is(err, backup.ErrRestoreVolumeRemoved) {
		_ = d.Store.ResetImport(context.WithoutCancel(ctx), attempt, vol.Name) //nolint:errcheck // The volume is gone; a later import resets a claim left behind.
	}
	finish(session.Failure, []byte(importFailure(err, rt.transfers.stopping())))
}

// importFailure is the fixed text of a failed import, by its cause.
func importFailure(err error, stopping bool) string {
	switch {
	case stopping:
		return errAgentStopping
	case errors.Is(err, errImportMismatch):
		return importMismatch
	case errors.Is(err, os.ErrDeadlineExceeded):
		return importStalled
	case errors.Is(err, io.ErrUnexpectedEOF):
		return importCut
	}
	return importFailed
}

// handleDiscard is POST handoff/discard on a parked target: it removes what this move's imports created, so the move can be
// given up or the volumes imported again. Each recorded volume claimed as importing or imported is cleared by the ownership
// rule: a volume with this attempt's label is removed and confirmed gone, and an absent one needs nothing; either way its
// claim is forgotten. A volume of that name without the label is never removed: its claim stays, and the route answers 409
// with the fixed text once it has cleared the rest.
func (rt *routeRuntime) handleDiscard(call routeCall, read readRouteBody[api.HandoffAttempt]) {
	w, ctx, d := call.w, call.r.Context(), rt.d
	body, err := read()
	if err != nil {
		writeError(w, 400, "bad_request", "invalid request")
		return
	}
	sole, ok := rt.soleHost(call)
	if !ok {
		return
	}
	h, ok := rt.parkedTarget(call, body.Attempt)
	if !ok {
		return
	}
	docker := volumeAdminOf(sole)
	if docker == nil {
		writeError(w, 503, "unavailable", dockerUnavailable)
		return
	}
	vols, err := d.Store.HandoffVolumes(ctx)
	if err != nil {
		writeError(w, 503, "state_unavailable", "state unavailable")
		return
	}
	foreign := false
	for _, v := range vols {
		if v.Status != state.VolumeImporting && v.Status != state.VolumeDone {
			continue
		}
		free, err := clearOwnVolume(ctx, docker, v.Name, h.Attempt)
		if err != nil {
			writeError(w, 503, "unavailable", dockerUnavailable)
			return
		}
		if !free {
			foreign = true
			continue
		}
		if err = d.Store.ResetImport(ctx, h.Attempt, v.Name); err != nil {
			writeHandoffStepError(w, err)
			return
		}
	}
	if foreign {
		writeError(w, 409, "conflict", foreignVolume)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
