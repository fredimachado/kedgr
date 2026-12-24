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
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/backup"
	"kedgr/internal/engine"
	"kedgr/internal/scope"
	"kedgr/internal/session"
	"kedgr/internal/state"
)

// hijackWriter serves an upgrade over an in-memory pipe: Hijack hands the handler the agent's end and closes took. onHijack,
// when set, runs inside Hijack, before the handler has the connection.
type hijackWriter struct {
	*httptest.ResponseRecorder
	conn     net.Conn
	hijacked atomic.Bool
	took     chan struct{}
	onHijack func()
}

func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if !w.hijacked.Swap(true) {
		close(w.took)
	}
	if w.onHijack != nil {
		w.onHijack()
	}
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

// bodyProbe is a request body that records whether the handler read it.
type bodyProbe struct {
	r    io.Reader
	read atomic.Bool
}

func (b *bodyProbe) Read(p []byte) (int, error) {
	b.read.Store(true)
	return b.r.Read(p)
}

// importCall is one import request served over a pipe: the handler runs until served is closed, and the test is the client
// at peer.
type importCall struct {
	w      *hijackWriter
	body   *bodyProbe
	peer   net.Conn
	in     *bufio.Reader
	served chan struct{}
}

const importPath = "/v1/projects/demo/environments/lab/handoff/volumes/"

// startImport sends an import request for name with body to h, with the admin token. upgrade sets the upgrade headers.
func startImport(t *testing.T, h http.Handler, name, body string, upgrade bool) *importCall {
	t.Helper()
	return startImportAs(t, h, apAdminToken, name, body, upgrade)
}

func startImportAs(t *testing.T, h http.Handler, token, name, body string, upgrade bool) *importCall {
	t.Helper()
	return startImportHooked(t, h, token, name, body, upgrade, nil)
}

// startImportHooked is startImportAs with onHijack run inside the handler's Hijack.
func startImportHooked(t *testing.T, h http.Handler, token, name, body string, upgrade bool, onHijack func()) *importCall {
	t.Helper()
	agentEnd, peer := net.Pipe()
	probe := &bodyProbe{r: strings.NewReader(body)}
	r := httptest.NewRequest("POST", importPath+name+"/import", probe)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	if upgrade {
		r.Header.Set("Upgrade", session.Upgrade)
		r.Header.Set("Connection", "Upgrade")
	}
	c := &importCall{w: &hijackWriter{ResponseRecorder: httptest.NewRecorder(), conn: agentEnd, took: make(chan struct{}), onHijack: onHijack}, body: probe, peer: peer,
		in: bufio.NewReader(peer), served: make(chan struct{})}
	go func() {
		defer close(c.served)
		h.ServeHTTP(c.w, r)
	}()
	t.Cleanup(func() {
		_ = peer.Close()     //nolint:errcheck // The test is over; closing ends the agent's side too.
		_ = agentEnd.Close() //nolint:errcheck // As above.
	})
	return c
}

// refused waits for a refusal: the handler answered without taking the connection over. A handler that takes it over
// instead is released by closing the client's end, which cuts its import, and the test fails.
func (c *importCall) refused(t *testing.T, name string, status int, message string) {
	t.Helper()
	select {
	case <-c.served:
	case <-c.w.took:
		_ = c.peer.Close() //nolint:errcheck // Releasing a handler that should have refused; the check below fails the test.
		<-c.served
	}
	var got struct{ Code, Message string }
	if c.w.hijacked.Load() || json.Unmarshal(c.w.Body.Bytes(), &got) != nil || c.w.Code != status || got.Message != message {
		t.Fatalf("%s = %d %s (hijacked %v), want %d %q", name, c.w.Code, c.w.Body, c.w.hijacked.Load(), status, message)
	}
}

// upgraded reads the agent's 101 and sets a failure-only watchdog on the client's end: a test that waits for a frame the
// agent never sends fails at the deadline instead of hanging.
func (c *importCall) upgraded(t *testing.T) {
	t.Helper()
	_ = c.peer.SetDeadline(time.Now().Add(time.Hour)) //nolint:errcheck // A pipe accepts deadlines.
	resp, err := http.ReadResponse(c.in, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %v, %v, want 101", resp, err)
	}
}

func (c *importCall) send(t *testing.T, kind session.Kind, payload []byte) {
	t.Helper()
	if err := session.WriteFrame(c.peer, kind, payload); err != nil {
		t.Fatalf("frame %d: %v", kind, err)
	}
}

// sendArchive sends payload as Stdin frames and its declared end.
func (c *importCall) sendArchive(t *testing.T, payload string, end api.HandoffImportEnd) {
	t.Helper()
	c.send(t, session.Stdin, []byte(payload[:len(payload)/2]))
	c.send(t, session.Stdin, []byte(payload[len(payload)/2:]))
	raw, err := json.Marshal(end)
	if err != nil {
		t.Fatal(err)
	}
	c.send(t, session.CloseStdin, raw)
}

// last reads the agent's last frame, closes the client's end as a client does, and waits for the handler.
func (c *importCall) last(t *testing.T) (session.Kind, string) {
	t.Helper()
	kind, payload, err := session.ReadFrame(c.in)
	if err != nil {
		t.Fatalf("last frame: %v", err)
	}
	_ = c.peer.Close() //nolint:errcheck // The client leaves once it has the last frame.
	<-c.served
	return kind, string(payload)
}

func endOf(payload string) api.HandoffImportEnd {
	sum := sha256.Sum256([]byte(payload))
	return api.HandoffImportEnd{Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}
}

// importedRow is the recorded volume of the move.
func importedRow(t *testing.T, s *state.Store) state.HandoffVolume {
	t.Helper()
	vols, err := s.HandoffVolumes(t.Context())
	if err != nil || len(vols) != 1 {
		t.Fatalf("recorded volumes %+v, %v, want one", vols, err)
	}
	return vols[0]
}

const importedPayload = "the archive the source streamed"

// The import's request is checked whole before the connection is taken over: the upgrade first, before the body is read,
// then a strict body naming the move's attempt. The client sends exactly the attempt it was given, with the upgrade headers.
func TestImportUpgradeBodyContract(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	noUpgrade := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, false)
	noUpgrade.refused(t, "an import without the upgrade", http.StatusBadRequest, importNeedsUpgrade)
	if noUpgrade.body.read.Load() {
		t.Fatal("the body of a request without the upgrade was read")
	}
	for _, body := range []string{``, `{}`, `{"attempt":""}`, `[]`, `{"attempt":"` + f.attempt + `","volume":"x"}`,
		`{"attempt":"` + f.attempt + `","attempt":"` + f.attempt + `"}`, `{"Attempt":"` + f.attempt + `"}`} {
		startImport(t, f.h, movedVolume, body, true).refused(t, "body "+body, http.StatusBadRequest, "invalid request")
	}
	startImport(t, f.h, movedVolume, `{"attempt":"ffeeddccbbaa9988"}`, true).refused(t, "another attempt", http.StatusConflict, otherAttempt)
	if row := importedRow(t, f.s); row.Status != "" {
		t.Fatalf("row %+v after the refusals, want it unclaimed", row)
	}

	// The client: the body is the attempt it was given and nothing else.
	var got struct {
		body                         string
		upgrade, connection, content string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body) //nolint:errcheck // A short body fails the comparison below.
		got.body, got.upgrade, got.connection, got.content = string(b), r.Header.Get("Upgrade"), r.Header.Get("Connection"), r.Header.Get("Content-Type")
		writeError(w, 409, "conflict", otherAttempt)
	}))
	defer srv.Close()
	target := clientTarget(t, srv.URL)
	if _, _, err := agentclient.OpenHandoffImport(t.Context(), target, movedVolume, f.attempt); err == nil || !strings.Contains(err.Error(), otherAttempt) {
		t.Fatalf("OpenHandoffImport = %v, want the refusal", err)
	}
	if got.body != `{"attempt":"`+f.attempt+`"}` || got.upgrade != session.Upgrade || got.connection != "Upgrade" || got.content != "application/json" {
		t.Fatalf("client sent %+v", got)
	}
}

// clientTarget is the agentclient target of the environment at a test server.
func clientTarget(t *testing.T, base string) *agentclient.Target {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	return &agentclient.Target{Project: "demo", Env: "lab", Base: u, Prefix: "/v1/projects/demo/environments/lab/", Token: apAdminToken}
}

// testImportBodyAccepted sends the body OpenHandoffImport sends to the real route and expects the upgrade. A client that
// leaves at once cuts the import, which removes the volume it created and forgets the claim.
func testImportBodyAccepted(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	conn, in, err := agentclient.OpenHandoffImport(t.Context(), clientTarget(t, f.srv.URL), movedVolume, f.attempt)
	if err != nil {
		t.Fatalf("OpenHandoffImport = %v, want the upgrade", err)
	}
	_ = conn.Close() //nolint:errcheck // Leaving at once is the case under test.
	_ = in
	f.waitTransfers()
	if row := importedRow(t, f.s); row.Status != "" {
		t.Fatalf("row %+v after a cut import, want it unclaimed", row)
	}
}

// A volume of the recorded name that this move did not create is never claimed or touched: the import is refused before the
// connection is taken over, with the fixed text, whether the volume has no move label or another move's.
func TestImportNeverClaimsExistingVolume(t *testing.T) {
	for _, labels := range []map[string]string{nil, {state.HandoffVolumeLabel: "ffeeddccbbaa9988"}} {
		f := newTransferFixture(t, state.HandoffTarget)
		f.docker.put(movedVolume, "someone's data", labels)
		startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true).refused(t, "import over a foreign volume", http.StatusConflict, foreignVolume)
		if v, ok := f.docker.volume(movedVolume); !ok || v.payload != "someone's data" || !maps.Equal(v.labels, labels) && len(labels) != 0 {
			t.Fatalf("volume %+v %v, want it untouched", v, ok)
		}
		if row := importedRow(t, f.s); row.Status != "" {
			t.Fatalf("row %+v, want it unclaimed", row)
		}
	}
}

// A volume an earlier import of this move left behind carries the move's label: the next import removes it, confirms it gone,
// and fills a new volume with the recorded labels and the move's label. The row ends done with what was received.
func TestImportLeftoverWithOurLabelReplaced(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	if err := f.s.BeginImport(t.Context(), f.attempt, movedVolume); err != nil {
		t.Fatal(err)
	}
	f.docker.put(movedVolume, "half an archive", map[string]string{state.HandoffVolumeLabel: f.attempt})
	synctest.Test(t, func(t *testing.T) {
		c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
		c.upgraded(t)
		c.sendArchive(t, importedPayload, endOf(importedPayload))
		if kind, payload := c.last(t); kind != session.Exit || payload != `{"code":0}` {
			t.Fatalf("last frame %d %q, want exit 0", kind, payload)
		}
	})
	want := maps.Clone(movedLabels)
	want[state.HandoffVolumeLabel] = f.attempt
	if v, ok := f.docker.volume(movedVolume); !ok || v.payload != importedPayload || !maps.Equal(v.labels, want) {
		t.Fatalf("volume %+v %v, want the import with labels %v", v, ok, want)
	}
	end := endOf(importedPayload)
	if row := importedRow(t, f.s); row.Status != state.VolumeDone || row.Size != end.Size || row.SHA256 != end.SHA256 {
		t.Fatalf("row %+v, want done with %+v", row, end)
	}
	if drivers := f.docker.drivers(); len(drivers) != 1 || drivers[0] != "none" {
		t.Fatalf("restore helper log drivers %v, want none", drivers)
	}
	// Imported is final for the attempt: a second import is refused.
	startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true).refused(t, "a second import", http.StatusConflict, alreadyImported)
}

// wantUndone checks that a failed import left no volume and no claim, so it can run again.
func wantUndone(t *testing.T, f *transferFixture) {
	t.Helper()
	if v, ok := f.docker.volume(movedVolume); ok {
		t.Fatalf("volume %+v left after a failed import", v)
	}
	if row := importedRow(t, f.s); row.Status != "" {
		t.Fatalf("row %+v after a failed import, want it unclaimed", row)
	}
}

// A client that stops sending is given up after importIdle: the agent tells it so, removes the volume it created, and
// forgets the claim.
func TestImportStalledPeer(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	synctest.Test(t, func(t *testing.T) {
		c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
		c.upgraded(t)
		c.send(t, session.Stdin, []byte("the first bytes"))
		stalled := time.Now()
		kind, payload := c.last(t)
		if kind != session.Failure || payload != importStalled {
			t.Fatalf("last frame %d %q, want the stall", kind, payload)
		}
		if waited := time.Since(stalled); waited < importIdle || waited > importIdle+time.Second {
			t.Fatalf("the stall was reported after %v, want %v", waited, importIdle)
		}
	})
	wantUndone(t, f)
}

// A client that leaves before its declared end, between frames or inside one, cuts the import: a partial archive is never
// kept as a whole one.
func TestImportCleanDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name string
		cut  func(c *importCall, t *testing.T)
	}{
		{"between frames", func(c *importCall, t *testing.T) {}},
		{"inside a frame", func(c *importCall, t *testing.T) {
			// A frame header that promises 100 bytes, then 10 of them.
			if _, err := c.peer.Write(append([]byte{byte(session.Stdin), 0, 0, 0, 100}, "ten bytes!"...)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTransferFixture(t, state.HandoffTarget)
			synctest.Test(t, func(t *testing.T) {
				c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
				c.upgraded(t)
				c.send(t, session.Stdin, []byte(importedPayload))
				tc.cut(c, t)
				_ = c.peer.Close() //nolint:errcheck // Leaving is the case under test.
				<-c.served
			})
			wantUndone(t, f)
		})
	}
}

// An end that does not match what was received, or that is not the strict JSON of the end, fails the import with fixed text:
// the volume is removed and the claim forgotten.
func TestImportRejectsAMismatchedEnd(t *testing.T) {
	wrong := endOf(importedPayload)
	wrong.Size++
	other := endOf("another archive")
	for _, end := range []string{string(mustJSON(t, wrong)), string(mustJSON(t, other)), `{"size":31,"sha256":"` + endOf(importedPayload).SHA256 + `","extra":1}`, `{}`} {
		f := newTransferFixture(t, state.HandoffTarget)
		synctest.Test(t, func(t *testing.T) {
			c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
			c.upgraded(t)
			c.send(t, session.Stdin, []byte(importedPayload))
			c.send(t, session.CloseStdin, []byte(end))
			if kind, payload := c.last(t); kind != session.Failure || payload != importMismatch {
				t.Fatalf("end %s: last frame %d %q, want the mismatch", end, kind, payload)
			}
		})
		wantUndone(t, f)
	}
}

// waitTransfers waits for every handler the fixture's server started to return. A hijacked connection is not tracked by
// the server, so the fixture counts its handlers itself.
func (f *transferFixture) waitTransfers() {
	f.inflight.Wait()
}

// hostTransferEngine is a hosted runtime's Docker host in a transfer test: the real engine's host of the agent's server, with
// the volume reads of handoffDocker.
type hostTransferEngine struct {
	engine.Host
	docker *handoffDocker
}

func (e hostTransferEngine) InspectVolume(ctx context.Context, name string) (engine.VolumeInfo, error) {
	return e.docker.InspectVolume(ctx, name)
}

func (e hostTransferEngine) RemoveVolume(ctx context.Context, name string) error {
	return e.docker.RemoveVolume(ctx, name)
}

// The helper's containers and new volumes are the fake's too, so the move's Archiver on this Host runs there.
func (e hostTransferEngine) CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error) {
	return e.docker.CreateContainer(ctx, name, spec)
}

func (e hostTransferEngine) Attach(ctx context.Context, id string, stdin bool) (io.ReadCloser, io.WriteCloser, *engine.BoundedBuffer, error) {
	return e.docker.Attach(ctx, id, stdin)
}

func (e hostTransferEngine) StartContainer(ctx context.Context, id string) error {
	return e.docker.StartContainer(ctx, id)
}

func (e hostTransferEngine) WaitContainer(ctx context.Context, id string) (int, error) {
	return e.docker.WaitContainer(ctx, id)
}

func (e hostTransferEngine) RemoveContainer(ctx context.Context, id string) error {
	return e.docker.RemoveContainer(ctx, id)
}

func (e hostTransferEngine) InventoryContainers(ctx context.Context) ([]engine.InventoryContainer, error) {
	return e.docker.InventoryContainers(ctx)
}

func (e hostTransferEngine) VolumeExists(ctx context.Context, name string) (bool, error) {
	return e.docker.VolumeExists(ctx, name)
}

func (e hostTransferEngine) CreateVolume(ctx context.Context, name string, labels map[string]string) error {
	return e.docker.CreateVolume(ctx, name, labels)
}

// Closing the host closes a transfer in flight and joins it, the goroutine that reads its client included, before any store
// closes: the transfer's last write, which forgets the claim of the volume it removed, lands in an open store. The removal
// takes time, so a store closed without the join would refuse that write.
// targetHost is a real Host of one parked target environment, started, with a fake Docker for its volumes.
type targetHost struct {
	host    *Host
	r       *Runtime
	docker  *handoffDocker
	attempt string
	token   string
	reopen  func() *state.Store // opens the environment's store again once the host is closed
}

// newTargetHost opens and starts a host whose environment is a parked target of a move recording movedVolume. It runs inside
// a synctest bubble.
func newTargetHost(t *testing.T) *targetHost {
	t.Helper()
	id := scope.ID{Project: "demo", Environment: "lab"}
	ctx := context.Background()
	sh, file := hostedFile(t, id)
	env := file.Environments[0]
	s, err := state.OpenForTest(env.StateDir, env.KeyFile, id.Environment)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.BeginPark(ctx, state.Actor{ID: "admin"}, "10.0.0.1:7443", "10.0.0.2:7443", nil, nil)
	if err == nil {
		err = s.FinishPark(ctx, h.Attempt, []state.HandoffVolume{{Name: movedVolume, Labels: movedLabels, Created: "2026-12-01T10:00:00Z"}})
	}
	if err == nil {
		h.Phase, h.Side = state.HandoffParked, state.HandoffTarget
		err = s.SetHandoffForTest(ctx, h)
	}
	if err == nil {
		err = s.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := Open(sh, file)
	if err != nil {
		t.Fatal(err)
	}
	r := host.runtimes[id]
	docker := newHandoffDocker()
	hs := sh.Engine.Hosts()
	agentHost, err := hs.Host(t.Context(), hs.AgentServer())
	if err != nil {
		t.Fatal(err)
	}
	r.deployment.Hosts = hostOf(hostTransferEngine{Host: agentHost, docker: docker})
	// A move asks the Cluster how many servers it has: one, the agent's, whose Docker the fake stands for.
	r.deployment.Engine = listedNodes{Engine: r.deployment.Engine, n: 1}
	r.backups.agent = &backup.Archiver{Engine: docker, Image: func(context.Context) (string, error) { return "kedgr-helper:test", nil }, Project: id.Project, Env: id.Environment}
	// The move's Archiver keeps that image rather than importing the agent's binary into the Host's Docker.
	r.backups.imageOn = nil
	if err = host.Start(ctx); err != nil {
		host.Close()
		t.Fatal(err)
	}
	reopen := func() *state.Store {
		t.Helper()
		s, err := state.OpenForTest(env.StateDir, env.KeyFile, id.Environment)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() }) //nolint:errcheck // The test has read what it needs.
		return s
	}
	return &targetHost{host: host, r: r, docker: docker, attempt: h.Attempt, token: adminOf(file, 0), reopen: reopen}
}

// A shutdown that begins while an import's handler takes its connection over still waits for that handler: the claim it
// made is forgotten in an open store, and the client is told the agent is stopping (review S3-F1).
func TestHostCloseAtHandoverForgetsTheClaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		th := newTargetHost(t)
		closeHost := sync.OnceFunc(th.host.Close)
		defer closeHost()
		closed := make(chan struct{})
		c := startImportHooked(t, th.r.Handler, th.token, movedVolume, `{"attempt":"`+th.attempt+`"}`, true, func() {
			go func() {
				closeHost()
				close(closed)
			}()
			// Hold the handover until the shutdown has done all it can without this handler.
			synctest.Wait()
		})
		// A refused import never reaches the hijack, so no answer would come down the pipe.
		select {
		case <-c.w.took:
		case <-c.served:
		}
		if !c.w.hijacked.Load() {
			t.Fatalf("import refused before the handover: %d %s", c.w.Code, c.w.Body)
		}
		resp, err := http.ReadResponse(c.in, nil)
		if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("answer %v, %v, want 503", resp, err)
		}
		<-closed
		<-c.served
		if row := importedRow(t, th.reopen()); row.Status != "" {
			t.Fatalf("row %+v after the shutdown, want the claim forgotten", row)
		}
	})
}

func TestHostCloseJoinsTransfers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		th := newTargetHost(t)
		host, docker := th.host, th.docker
		docker.removeDelay = 20 * time.Second
		c := startImportAs(t, th.r.Handler, th.token, movedVolume, `{"attempt":"`+th.attempt+`"}`, true)
		// The test's wrapper around the handler returns after the transfer's done; teardown joins it on its own (review
		// S3-F7). A transfer the close did not join still ends, once its removal is done in fake time.
		defer func() { <-c.served }()
		c.upgraded(t)
		c.send(t, session.Stdin, []byte("the first bytes"))
		// The transfer now waits for its client's next frame.
		synctest.Wait()
		host.Close()
		// The close returned: the transfer's removal and its last write are done, in a store that was still open.
		if v, ok := docker.volume(movedVolume); ok {
			t.Fatalf("volume %+v left when the host closed", v)
		}
		if row := importedRow(t, th.reopen()); row.Status != "" {
			t.Fatalf("row %+v after the shutdown, want the claim forgotten before the store closed", row)
		}
		if _, _, err := session.ReadFrame(c.in); err == nil {
			t.Fatal("the client read a frame after the host closed, want the connection closed")
		}
	})
}

// discard asks the parked target to discard what the move imported.
func (f *transferFixture) discard(attempt string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.call("POST", "/handoff/discard", apAdminToken, `{"attempt":"`+attempt+`"}`)
}

// Discard removes only what this move's imports created, by the move's label. A volume that took the imported one's name
// without the label keeps its bytes and its place, the claim stays, and the answer is the fixed text.
func TestDiscardSkipsSameNameVolumeWithoutLabel(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	end := endOf(importedPayload)
	if err := f.s.BeginImport(t.Context(), f.attempt, movedVolume); err != nil {
		t.Fatal(err)
	}
	if err := f.s.FinishImport(t.Context(), f.attempt, movedVolume, end.Size, end.SHA256); err != nil {
		t.Fatal(err)
	}
	// Someone replaced the imported volume with one of their own.
	f.docker.put(movedVolume, "someone's data", nil)
	var got struct{ Code, Message string }
	if w := f.discard(f.attempt); json.Unmarshal(w.Body.Bytes(), &got) != nil || w.Code != http.StatusConflict || got.Message != foreignVolume {
		t.Fatalf("discard = %d %s, want 409 %q", w.Code, w.Body, foreignVolume)
	}
	if v, ok := f.docker.volume(movedVolume); !ok || v.payload != "someone's data" {
		t.Fatalf("volume %+v %v, want it and its bytes in place", v, ok)
	}
	if row := importedRow(t, f.s); row.Status != state.VolumeDone {
		t.Fatalf("row %+v, want it kept", row)
	}

	// The volume this move imported is removed and its claim forgotten.
	f.docker.put(movedVolume, importedPayload, map[string]string{state.HandoffVolumeLabel: f.attempt})
	if w := f.discard(f.attempt); w.Code != http.StatusNoContent {
		t.Fatalf("discard = %d %s, want 204", w.Code, w.Body)
	}
	wantUndone(t, f)

	// A claim whose volume is already gone is forgotten; a discard of another attempt changes nothing.
	if err := f.s.BeginImport(t.Context(), f.attempt, movedVolume); err != nil {
		t.Fatal(err)
	}
	if w := f.discard("ffeeddccbbaa9988"); w.Code != http.StatusConflict {
		t.Fatalf("discard of another attempt = %d %s, want 409", w.Code, w.Body)
	}
	if row := importedRow(t, f.s); row.Status != state.VolumeImporting {
		t.Fatalf("row %+v after a refused discard, want it claimed", row)
	}
	if w := f.discard(f.attempt); w.Code != http.StatusNoContent {
		t.Fatalf("discard = %d %s, want 204", w.Code, w.Body)
	}
	wantUndone(t, f)
}

// eventLog records, in order, what an import stream does to its connection and its pipe.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	l.events = append(l.events, e)
	l.mu.Unlock()
}

func (l *eventLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// deadlineConn logs each read deadline set on the connection: "clear" for none, "set" otherwise.
type deadlineConn struct {
	net.Conn
	log *eventLog
}

func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.log.add("clear")
	} else {
		c.log.add("set")
	}
	return c.Conn.SetReadDeadline(t)
}

// loggedPipe logs the close of the pipe into the restore.
type loggedPipe struct {
	*io.PipeWriter
	log *eventLog
}

func (p *loggedPipe) Close() error {
	p.log.add("close")
	return p.PipeWriter.Close()
}

// Once the client's declared end arrives, the stream clears its frame deadline before it closes the pipe that ends the
// restore. The restore's end sets the terminal deadline, so it is always the last one set: a client that reads the last
// frame and keeps its connection open is cut at that deadline (review S3-F2).
func TestImportEndClearsTheFrameDeadlineBeforeTheRestoreEnds(t *testing.T) {
	agentEnd, peer := net.Pipe()
	defer peer.Close()
	var log eventLog
	conn := &deadlineConn{Conn: agentEnd, log: &log}
	pr, pw := io.Pipe()
	s := &importStream{conn: conn, in: bufio.NewReader(conn), out: &loggedPipe{PipeWriter: pw, log: &log}, received: make(chan struct{})}
	go s.read()
	restored := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(pr) //nolint:errcheck // A closed pipe ends the read; the bytes are compared below.
		restored <- b
	}()
	end, err := json.Marshal(endOf("abc"))
	if err == nil {
		err = session.WriteFrame(peer, session.Stdin, []byte("abc"))
	}
	if err == nil {
		err = session.WriteFrame(peer, session.CloseStdin, end)
	}
	if err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-restored:
		if string(b) != "abc" {
			t.Fatalf("restore read %q", b)
		}
	case <-time.After(time.Minute): // a failure-only watchdog: the declared end must close the pipe
		_ = pw.CloseWithError(errors.New("watchdog")) //nolint:errcheck // Releasing the restore's reader; the test has failed.
		_ = peer.Close()                              //nolint:errcheck // Releasing the frame reader, as below.
		<-restored
		<-s.received
		t.Fatalf("the restore's input did not end after the declared end: events %v", log.list())
	}
	_ = peer.Close() //nolint:errcheck // The client leaves; the drain ends.
	<-s.received
	if got, want := log.list(), []string{"set", "set", "clear", "close"}; !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v: nothing may change the read deadline once the pipe is closed", got, want)
	}
}

// A client that reads the agent's last frame and keeps its connection open does not hold the handler: the terminal deadline
// ends it importIdle after the last frame, and the import stays recorded.
func TestImportCutsAPeerThatStaysAfterTheLastFrame(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	synctest.Test(t, func(t *testing.T) {
		c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
		c.upgraded(t)
		c.sendArchive(t, importedPayload, endOf(importedPayload))
		kind, payload, err := session.ReadFrame(c.in)
		if err != nil || kind != session.Exit || string(payload) != `{"code":0}` {
			t.Fatalf("last frame %d %q %v, want exit 0", kind, payload, err)
		}
		last := time.Now()
		<-c.served
		if waited := time.Since(last); waited != importIdle {
			t.Fatalf("the handler ended %v after its last frame, want %v", waited, importIdle)
		}
	})
	if row := importedRow(t, f.s); row.Status != state.VolumeDone {
		t.Fatalf("row %+v, want done", row)
	}
}

// When Docker rejects the helper, the restore ends before it reads a byte, and the agent sends its failure and sets the
// terminal deadline while the frame reader still waits. A client that then declares its end and keeps its connection open
// is cut at that deadline: nothing the frame reader does after it clears or extends it (review FX-F1).
func TestImportFailureDeadlineOutlastsALateEnd(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	f.docker.mu.Lock()
	f.docker.failStart = true
	f.docker.mu.Unlock()
	synctest.Test(t, func(t *testing.T) {
		c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
		c.upgraded(t)
		kind, payload, err := session.ReadFrame(c.in)
		if err != nil || kind != session.Failure {
			t.Fatalf("last frame %d %q %v, want a failure", kind, payload, err)
		}
		last := time.Now()
		// The agent has set its terminal deadline and the frame reader waits for the next frame.
		synctest.Wait()
		end, err := json.Marshal(endOf(""))
		if err != nil {
			t.Fatal(err)
		}
		c.send(t, session.CloseStdin, end)
		select {
		case <-c.served:
		case <-time.After(10 * importIdle): // a failure-only watchdog, in fake time
			t.Error("the handler outlived its terminal deadline")
			_ = c.peer.Close() //nolint:errcheck // Releasing the handler; the test has failed.
			<-c.served
		}
		if waited := time.Since(last); waited != importIdle {
			t.Fatalf("the handler ended %v after its last frame, want %v", waited, importIdle)
		}
	})
}

// An empty Stdin frame carries no archive byte, so it is refused before the pipe: the restore's reader never sees a read
// that returns no byte and no error, and an empty frame cannot keep a stalled import alive (review S3-F4).
func TestImportRefusesAnEmptyFrame(t *testing.T) {
	agentEnd, peer := net.Pipe()
	defer peer.Close()
	pr, pw := io.Pipe()
	s := &importStream{conn: agentEnd, in: bufio.NewReader(agentEnd), out: pw, received: make(chan struct{})}
	go s.read()
	sent := make(chan error, 1)
	go func() { sent <- session.WriteFrame(peer, session.Stdin, nil) }()
	n, err := pr.Read(make([]byte, 8))
	if n != 0 || err == nil {
		t.Fatalf("the restore read %d bytes, %v after an empty frame; want an error", n, err)
	}
	if err = <-sent; err != nil {
		t.Fatal(err)
	}
	_ = peer.Close() //nolint:errcheck // The client leaves; the stream ends.
	<-s.received

	f := newTransferFixture(t, state.HandoffTarget)
	synctest.Test(t, func(t *testing.T) {
		c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
		c.upgraded(t)
		c.send(t, session.Stdin, nil)
		if kind, payload := c.last(t); kind != session.Failure || payload != importFailed {
			t.Fatalf("last frame %d %q, want the failure %q", kind, payload, importFailed)
		}
	})
	wantUndone(t, f)
}

// A client that leaves before its declared end, between frames or inside one, ends the restore's input with
// io.ErrUnexpectedEOF, never a clean end: the restore can tell a cut archive from a whole one by its reader alone, before
// any checksum (review S3-F6).
func TestImportCutReachesTheRestoreAsUnexpectedEOF(t *testing.T) {
	for _, tc := range []struct {
		name string
		tail []byte // what the client sends after its first frame, before it leaves
	}{
		{"between frames", nil},
		{"inside a frame", append([]byte{byte(session.Stdin), 0, 0, 0, 100}, "ten bytes!"...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agentEnd, peer := net.Pipe()
			pr, pw := io.Pipe()
			s := &importStream{conn: agentEnd, in: bufio.NewReader(agentEnd), out: pw, received: make(chan struct{})}
			go s.read()
			sent := make(chan error, 1)
			go func() {
				err := session.WriteFrame(peer, session.Stdin, []byte("abc"))
				if err == nil && tc.tail != nil {
					_, err = peer.Write(tc.tail)
				}
				_ = peer.Close() //nolint:errcheck // Leaving is the case under test.
				sent <- err
			}()
			b, err := io.ReadAll(pr)
			if string(b) != "abc" || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("the restore read %q, %v; want the first frame and io.ErrUnexpectedEOF", b, err)
			}
			if err = <-sent; err != nil {
				t.Fatal(err)
			}
			<-s.received
		})
	}
}

// When the restore fails early while the client is still streaming Stdin frames, the handler clears the frame deadline
// and keeps draining until the client closes (or the terminal deadline elapses), so the Failure frame is not lost to a
// TCP reset.
func TestImportFailureDrainsClientStillSendingStdin(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	f.docker.mu.Lock()
	f.docker.failStart = true
	f.docker.mu.Unlock()
	synctest.Test(t, func(t *testing.T) {
		c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
		defer func() {
			_ = c.peer.Close() //nolint:errcheck // Closing releases the handler before the bubble exits.
			<-c.served
		}()
		c.upgraded(t)
		stopSend := make(chan struct{})
		sendDone := make(chan struct{})
		go func() {
			defer close(sendDone)
			for {
				select {
				case <-stopSend:
					return
				default:
				}
				if session.WriteFrame(c.peer, session.Stdin, []byte("archive bytes")) != nil {
					return
				}
			}
		}()
		defer func() {
			_ = c.peer.Close() //nolint:errcheck // Closing stops the sender before the bubble exits.
			<-sendDone
		}()
		kind, payload, err := session.ReadFrame(c.in)
		if err != nil || kind != session.Failure || string(payload) != importFailed {
			t.Fatalf("last frame %d %q %v, want failure %q", kind, payload, err, importFailed)
		}
		close(stopSend)
		<-sendDone
		synctest.Wait()
		select {
		case <-c.served:
			t.Fatal("the handler closed the connection and returned before the client closed it")
		default:
		}
	})
}

// A client that keeps sending Stdin frames after an early Failure and never closes is still cut at the terminal
// importIdle deadline: draining discards the frames without extending that deadline.
func TestImportFailureCutsAPeerThatKeepsSending(t *testing.T) {
	f := newTransferFixture(t, state.HandoffTarget)
	f.docker.mu.Lock()
	f.docker.failStart = true
	f.docker.mu.Unlock()
	synctest.Test(t, func(t *testing.T) {
		c := startImport(t, f.h, movedVolume, `{"attempt":"`+f.attempt+`"}`, true)
		defer func() {
			_ = c.peer.Close() //nolint:errcheck // Closing releases the handler before the bubble exits.
			<-c.served
		}()
		c.upgraded(t)
		// Send one Stdin frame so importStream.read hits the closed pipe and enters failAndDrain.
		sentFirst := make(chan error, 1)
		go func() { sentFirst <- session.WriteFrame(c.peer, session.Stdin, []byte("archive bytes")) }()
		kind, payload, err := session.ReadFrame(c.in)
		if err != nil || kind != session.Failure || string(payload) != importFailed {
			t.Fatalf("last frame %d %q %v, want failure %q", kind, payload, err, importFailed)
		}
		if err := <-sentFirst; err != nil {
			t.Fatalf("first Stdin frame: %v", err)
		}
		last := time.Now()
		// Keep sending Stdin frames periodically in virtual time without closing; the drain accepts them until importIdle.
		sentAfter := make(chan int, 1)
		go func() {
			count := 0
			tick := time.NewTicker(importIdle / 4)
			defer tick.Stop()
			for range tick.C {
				if session.WriteFrame(c.peer, session.Stdin, []byte("more archive bytes")) != nil {
					sentAfter <- count
					return
				}
				count++
			}
		}()
		select {
		case <-c.served:
		case <-time.After(10 * importIdle): // a failure-only watchdog, in fake time
			t.Error("the handler outlived its terminal deadline")
			_ = c.peer.Close() //nolint:errcheck // Releasing the handler; the test has failed.
			<-c.served
		}
		if waited := time.Since(last); waited != importIdle {
			t.Fatalf("the handler ended %v after its last frame, want %v", waited, importIdle)
		}
		if n := <-sentAfter; n == 0 {
			t.Fatal("the drain did not accept any Stdin frame after Failure")
		}
	})
}
