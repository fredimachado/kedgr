package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/metrics"
	"kedgr/internal/nodeproto"
	"kedgr/internal/strictjson"
)

var testToken = []byte("node token")

func bearer(token []byte) string { return "Bearer " + base64.RawURLEncoding.EncodeToString(token) }

// recorded is one request the fake Docker received.
type recorded struct {
	Method, URI string
	Header      http.Header
	Body        []byte
}

// fakeDocker is a Docker daemon on a loopback listener that records every request. It answers /v1.44/info with info,
// status and, when infoLocation is set, that Location header; an inspect of a container, exec or volume from objects
// (500 for one in broken, Docker's 404 for any other); and anything else with 200 and an empty object.
type fakeDocker struct {
	srv          *httptest.Server
	mu           sync.Mutex
	got          []recorded
	infoStatus   int
	info         string
	infoLocation string
	objects      map[string]fakeObject // "containers/NAME", "exec/NAME" or "volumes/NAME", for every name Docker resolves
	broken       map[string]bool       // the same keys, whose inspect answers 500
	malformed    map[string]bool       // the same keys, whose inspect answers 200 with a body that is not one JSON value
	volumesRaw   string                // when non-empty, GET /v1.44/volumes answers 200 with this raw body
	attach       http.HandlerFunc      // when set, it serves every request that asks to upgrade
}

// setAttach makes attach serve every request that asks to upgrade.
func (d *fakeDocker) setAttach(attach http.HandlerFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.attach = attach
}

// fakeObject is one object the fake Docker inspects: its full ID (a volume's is its name), its labels, and an exec's
// container.
type fakeObject struct {
	id        string
	labels    map[string]string
	container string
	cluster   bool // a volume that is a Swarm cluster volume
}

// addContainer adds a container with its full ID, found by that ID and by names.
func (d *fakeDocker) addContainer(id string, labels map[string]string, names ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, name := range append(names, id) {
		d.objects["containers/"+name] = fakeObject{id: id, labels: labels}
	}
}

// addExec adds an exec of container, found by its full ID and by names.
func (d *fakeDocker) addExec(id, container string, names ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, name := range append(names, id) {
		d.objects["exec/"+name] = fakeObject{id: id, container: container}
	}
}

func (d *fakeDocker) addVolume(name string, labels map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.objects["volumes/"+name] = fakeObject{id: name, labels: labels}
}

// createVolume answers a volume create as Docker does: 201 with the volume, and for a name that exists, the existing
// volume unchanged.
func (d *fakeDocker) createVolume(w http.ResponseWriter, body []byte) {
	var req struct {
		Name   string
		Labels map[string]string
	}
	if err := json.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.mu.Lock()
	if req.Name == "" {
		req.Name = fmt.Sprintf("anonymous%d", len(d.objects))
	}
	o, ok := d.objects["volumes/"+req.Name]
	if !ok {
		o = fakeObject{id: req.Name, labels: req.Labels}
		d.objects["volumes/"+req.Name] = o
	}
	d.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"Name": o.id, "Driver": "local", "Labels": o.labels}) // a string map always marshals
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(b) // the test reads what the node made of it
}

// addVolumeAnswer makes the inspect of the volume requested as key answer a volume named name, which may be a cluster
// volume: what a Swarm manager can answer.
func (d *fakeDocker) addVolumeAnswer(key, name string, labels map[string]string, cluster bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.objects["volumes/"+key] = fakeObject{id: name, labels: labels, cluster: cluster}
}

// listVolumes answers GET /v1.44/volumes[?filters=...] from d.objects["volumes/..."], honouring label=k=v filters.
func (d *fakeDocker) listVolumes(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	broken := d.broken["volumes"]
	rawBody := d.volumesRaw
	objects := make([]fakeObject, 0, len(d.objects))
	for k, o := range d.objects {
		if strings.HasPrefix(k, "volumes/") {
			objects = append(objects, o)
		}
	}
	d.mu.Unlock()
	if broken {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"message":"boom"}`)
		return
	}
	if rawBody != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, rawBody)
		return
	}
	var filters map[string][]string
	if raw := r.URL.Query().Get("filters"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &filters)
	}
	var out []map[string]any
	for _, o := range objects {
		match := true
		for _, lf := range filters["label"] {
			k, v, hasVal := strings.Cut(lf, "=")
			got, ok := o.labels[k]
			if !ok || (hasVal && got != v) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		item := map[string]any{"Name": o.id, "Driver": "local", "Labels": o.labels}
		if o.cluster {
			item["ClusterVolume"] = map[string]any{"ID": "cv" + o.id}
		}
		out = append(out, item)
	}
	b, _ := json.Marshal(map[string]any{"Volumes": out, "Warnings": nil})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

// addBroken makes the inspect of container name answer 500.
func (d *fakeDocker) addBroken(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.broken["containers/"+name] = true
}

// addMalformed makes the inspect at key, such as "volumes/NAME", answer 200 with a cut JSON body.
func (d *fakeDocker) addMalformed(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.malformed[key] = true
}

// inspect answers r when it inspects a container (GET /v1.44/containers/NAME/json), an exec (GET /v1.44/exec/NAME/json)
// or a volume (GET /v1.44/volumes/NAME), as Docker would, and reports whether it did.
func (d *fakeDocker) inspect(w http.ResponseWriter, r *http.Request) bool {
	segs := strings.Split(r.URL.Path, "/")
	if r.Method != http.MethodGet || len(segs) < 4 || segs[1] != "v1.44" {
		return false
	}
	kind, name := segs[2], segs[3]
	switch {
	case len(segs) == 5 && (kind == "containers" || kind == "exec") && segs[4] == "json":
	case len(segs) == 4 && kind == "volumes":
	default:
		return false
	}
	d.mu.Lock()
	o, ok := d.objects[kind+"/"+name]
	broken := d.broken[kind+"/"+name]
	malformed := d.malformed[kind+"/"+name]
	d.mu.Unlock()
	if malformed {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Id":`) // the test reads what the node made of it
		return true
	}
	var status int
	var answer any
	switch {
	case broken:
		status, answer = http.StatusInternalServerError, map[string]string{"message": "boom"}
	case !ok:
		missing := map[string]string{"containers": "No such container: " + name, "exec": "No such exec instance: " + name, "volumes": "get " + name + ": no such volume"}
		status, answer = http.StatusNotFound, map[string]string{"message": missing[kind]}
	case kind == "containers":
		status, answer = http.StatusOK, map[string]any{"Id": o.id, "Name": "/" + name, "Config": map[string]any{"Labels": o.labels}}
	case kind == "exec":
		status, answer = http.StatusOK, map[string]any{"ID": o.id, "ContainerID": o.container, "Running": false}
	case o.cluster:
		status, answer = http.StatusOK, map[string]any{"Name": o.id, "Driver": "csi", "Labels": o.labels, "Scope": "global",
			"ClusterVolume": map[string]any{"ID": "cv" + o.id, "Spec": map[string]any{"Group": "g"}}}
	default:
		status, answer = http.StatusOK, map[string]any{"Name": o.id, "Driver": "local", "Labels": o.labels}
	}
	b, _ := json.Marshal(answer) // maps of strings and string maps always marshal
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b) // the test reads what the node made of it
	return true
}

func newFakeDocker(t *testing.T) *fakeDocker {
	t.Helper()
	d := &fakeDocker{objects: map[string]fakeObject{}, broken: map[string]bool{}, malformed: map[string]bool{}, infoStatus: http.StatusOK, info: `{"Name":"host-1","Swarm":{"NodeID":"abcdefghijklmnopqrstuvwxy"}}
`}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body) // a cut body shows in the recorded bytes, which the tests compare
		d.mu.Lock()
		d.got = append(d.got, recorded{r.Method, r.RequestURI, r.Header.Clone(), body})
		status, info, location, attach := d.infoStatus, d.info, d.infoLocation, d.attach
		d.mu.Unlock()
		if attach != nil && r.Header.Get("Upgrade") != "" {
			attach(w, r)
			return
		}
		if r.URL.Path == "/v1.44/info" {
			if location != "" {
				w.Header().Set("Location", location)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, info) // the test reads what the node made of it
			return
		}
		if d.inspect(w, r) {
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1.44/volumes" {
			d.listVolumes(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1.44/volumes/create" {
			d.createVolume(w, body)
			return
		}
		_, _ = io.WriteString(w, "{}") // the test reads what the node made of it
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *fakeDocker) dial(ctx context.Context) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", d.srv.Listener.Addr().String())
}

func (d *fakeDocker) requests() []recorded {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]recorded(nil), d.got...)
}

func (d *fakeDocker) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.got = nil
}

// fakeHost is a metrics.HostReader with a fixed sample.
type fakeHost struct{ sample metrics.Host }

func (h fakeHost) Read(context.Context) metrics.Host { return h.sample }

func newTestHandler(t *testing.T, dial DialFunc, host metrics.HostReader) http.Handler {
	t.Helper()
	return newTestHandlerAt(t, dial, host, t.TempDir())
}

// newTestHandlerAt is a handler whose Compose root is root.
func newTestHandlerAt(t *testing.T, dial DialFunc, host metrics.HostReader, root string) http.Handler {
	t.Helper()
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	f := File{Listen: "127.0.0.1:7711", DockerSocket: DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(testToken)}
	h, err := Handler(f, allow, dial, host, engine.Compose{}, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// serve runs one request without a body through h and answers the recorded response.
func serve(h http.Handler, method, target string, header http.Header) *httptest.ResponseRecorder {
	return serveBody(h, method, target, header, nil)
}

// serveBody runs one request with body through h and answers the recorded response.
func serveBody(h http.Handler, method, target string, header http.Header, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	for k, vs := range header {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func authorized() http.Header { return http.Header{"Authorization": {bearer(testToken)}} }

// fault decodes a refusal body strictly and answers its fault.
func fault(t *testing.T, w *httptest.ResponseRecorder) nodeproto.Fault {
	t.Helper()
	var body nodeproto.ErrorBody
	if err := strictjson.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("refusal body %q: %v", w.Body.String(), err)
	}
	return body.Fault
}

func TestNodeRefusesOtherTokens(t *testing.T) {
	docker := newFakeDocker(t)
	h := newTestHandler(t, docker.dial, fakeHost{})
	encoded := base64.RawURLEncoding.EncodeToString(testToken)
	for name, c := range map[string]struct {
		target string
		header http.Header
	}{
		"no header":                 {"/v1.44/containers/json", nil},
		"a wrong token":             {"/v1.44/containers/json", http.Header{"Authorization": {bearer([]byte("other token"))}}},
		"a token in the query":      {"/v1.44/containers/json?token=" + encoded, nil},
		"the token without Bearer":  {"/v1.44/containers/json", http.Header{"Authorization": {encoded}}},
		"the token padded":          {"/v1.44/containers/json", http.Header{"Authorization": {"Bearer " + base64.URLEncoding.EncodeToString(testToken)}}},
		"two Authorization headers": {"/v1.44/containers/json", http.Header{"Authorization": {bearer(testToken), bearer(testToken)}}},
		"an empty token":            {"/v1.44/containers/json", http.Header{"Authorization": {"Bearer "}}},
		"the hello without a token": {nodeproto.HelloPath, nil},
		"the host without a token":  {nodeproto.HostPath, nil},
	} {
		w := serve(h, "GET", c.target, c.header)
		if w.Code != http.StatusUnauthorized || fault(t, w) != nodeproto.FaultToken {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if got := docker.requests(); len(got) != 0 {
		t.Fatalf("Docker received %+v", got)
	}

	w := serve(h, "GET", "/v1.44/containers/json?all=1", authorized())
	if w.Code != http.StatusOK || w.Body.String() != "{}" {
		t.Fatalf("the right token: %d %s", w.Code, w.Body)
	}
	got := docker.requests()
	if len(got) != 1 || got[0].Method != "GET" || got[0].URI != "/v1.44/containers/json?all=1" {
		t.Fatalf("Docker received %+v", got)
	}
	if v, ok := got[0].Header["Authorization"]; ok {
		t.Fatalf("Docker received Authorization %q", v)
	}
	if v, ok := got[0].Header["Accept-Encoding"]; ok {
		t.Fatalf("Docker received Accept-Encoding %q, which the request did not carry", v)
	}
}

func TestNodeMatchesEscapedSegments(t *testing.T) {
	docker := newFakeDocker(t)
	h := newTestHandler(t, docker.dial, fakeHost{})
	for _, c := range []struct {
		method, target string
		header         http.Header
	}{
		{"GET", "/v1.44/swarm", nil},
		{"POST", "/v1.44/nodes/x/update", nil},
		{"GET", "/v1.44/secrets", nil},
		{"GET", "/v1.44/containers/x/archive", nil},
		{"GET", "/v1.44/containers/json?size=1", nil},
		{"GET", "/v1.44/containers/json?all=1&all=1", nil},
		{"GET", "/v1.44//containers/json", nil},
		{"GET", "/v1.44/containers/json/", nil},
		{"GET", "/v1.44/../containers/json", nil},
		{"GET", "/v1.44/%2e%2e/containers/json", nil},
		{"GET", "/v1.44/containers%2Fjson", nil},
		{"GET", "/v1.44/containers/a%2F..%2Fb/json", nil},
		{"GET", "/v1.44/images/a%2F..%2F..%2Fcontainers%2Fx/json", nil},
		{"GET", "/v1.40/containers/json", nil},
		{"GET", "/v1.44/version", nil},
		{"POST", "/v1.44/images/create?fromSrc=http://x", nil},
		{"GET", "/v1.44/containers/json?\xff=1", nil},
		{"GET", "/v1.44/containers/json?%FF=1", nil},
		{"GET", "/v1.44/containers/web.1.abc/json", http.Header{"Upgrade": {"tcp"}, "Connection": {"Upgrade"}}},
		{"GET", "/v1.44/containers/web.1.abc/json", http.Header{"Upgrade": {"tcp"}}},
		{"GET", "/v1.44/containers/web.1.abc/json", http.Header{"Connection": {"keep-alive, upgrade"}}},
		{"GET", nodeproto.ComposePath, nil},
		{"POST", nodeproto.ComposePath + "?x=1", nil},
		{"POST", nodeproto.HelloPath, nil},
	} {
		header := authorized()
		for k, vs := range c.header {
			header[k] = vs
		}
		w := serve(h, c.method, c.target, header)
		if w.Code != http.StatusForbidden || fault(t, w) != nodeproto.FaultRoute {
			t.Errorf("%s %s %v: %d %s", c.method, c.target, c.header, w.Code, w.Body)
		}
	}
	if got := docker.requests(); len(got) != 0 {
		t.Fatalf("Docker received %+v", got)
	}

	image := "/v1.44/images/registry%2Fteam%2Fapp@sha256:" + strings.Repeat("0123456789abcdef", 4) + "/json"
	w := serve(h, "GET", image, authorized())
	if w.Code != http.StatusOK {
		t.Fatalf("image inspect: %d %s", w.Code, w.Body)
	}
	if got := docker.requests(); len(got) != 1 || got[0].URI != image {
		t.Fatalf("Docker received %+v, want %s", got, image)
	}
}

func TestNodeAnswers502WhenDockerIsUnreachable(t *testing.T) {
	h := newTestHandler(t, func(context.Context) (net.Conn, error) { return nil, errors.New("no socket") }, fakeHost{})
	if w := serve(h, "GET", "/v1.44/containers/json", authorized()); w.Code != http.StatusBadGateway || w.Body.Len() != 0 {
		t.Fatalf("Docker unreachable: %d %q", w.Code, w.Body)
	}
	// The scope check and a create's volume check cannot read Docker either: that is not a refusal.
	if w := serve(h, "POST", "/v1.44/containers/web/stop", authorized()); w.Code != http.StatusBadGateway || w.Body.Len() != 0 {
		t.Errorf("scope check: %d %q", w.Code, w.Body)
	}
	create := `{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod"},"HostConfig":{"Mounts":[{"Type":"volume","Source":"data"}]}}`
	if w := serveBody(h, "POST", "/v1.44/containers/create", authorized(), []byte(create)); w.Code != http.StatusBadGateway || w.Body.Len() != 0 {
		t.Errorf("create volume check: %d %q", w.Code, w.Body)
	}
}

type readChunk struct {
	data []byte
	err  error
}

// bufferedReadConn drains reads from Conn into a buffered channel and gates its own Read on allowRead, so a peer on a
// net.Pipe can finish writing a response and close its side before the caller reads it.
type bufferedReadConn struct {
	net.Conn
	allowRead <-chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
	chunks    chan readChunk
	cur       []byte
	eof       error
}

func newBufferedReadConn(conn net.Conn, allowRead <-chan struct{}) *bufferedReadConn {
	c := &bufferedReadConn{
		Conn:      conn,
		allowRead: allowRead,
		closed:    make(chan struct{}),
		chunks:    make(chan readChunk, 16),
	}
	go func() {
		defer close(c.chunks)
		var buf [4096]byte
		for {
			n, err := conn.Read(buf[:])
			if n > 0 {
				c.chunks <- readChunk{data: slices.Clone(buf[:n])}
			}
			if err != nil {
				c.chunks <- readChunk{err: err}
				return
			}
		}
	}()
	return c
}

func (c *bufferedReadConn) Read(p []byte) (int, error) {
	select {
	case <-c.allowRead:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	if len(c.cur) == 0 {
		if c.eof != nil {
			return 0, c.eof
		}
		ch, ok := <-c.chunks
		if !ok {
			return 0, io.EOF
		}
		c.cur, c.eof = ch.data, ch.err
		if len(c.cur) == 0 {
			return 0, c.eof
		}
	}
	n := copy(p, c.cur)
	c.cur = c.cur[n:]
	return n, nil
}

func (c *bufferedReadConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestNodeForwardsAnEarlyAnswerWithAnUnreadBody has Docker answer a POST without reading its request body, while the
// proxy is still writing that body and has not yet read the response. The node must forward Docker's answer rather than
// fail with 502 because Docker closed the connection early, and must still close Docker's connection once the answer is
// done so no idle connection stays open.
func TestNodeForwardsAnEarlyAnswerWithAnUnreadBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dockerLn := newPipeListener()
		dockerClosed := make(chan struct{}, 1)
		dockerSrv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"message":"bad changes"}`) // the test asserts the forwarded response
			}),
			ConnState: func(_ net.Conn, s http.ConnState) {
				if s == http.StateClosed {
					select {
					case dockerClosed <- struct{}{}:
					default:
					}
				}
			},
		}
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = dockerSrv.Serve(dockerLn) // closed in teardown
		}()

		allowRead := make(chan struct{})
		var releaseRead sync.Once
		unblockRead := func() { releaseRead.Do(func() { close(allowRead) }) }
		dialDocker := func(ctx context.Context) (net.Conn, error) {
			conn, err := dockerLn.connect(ctx)
			if err != nil {
				return nil, err
			}
			return newBufferedReadConn(conn, allowRead), nil
		}
		h := newTestHandler(t, dialDocker, fakeHost{})

		pr, pw := io.Pipe()
		r := httptest.NewRequest(http.MethodPost, "/v1.44/images/create?fromSrc=-&repo=app&tag=v1", pr)
		r.ContentLength = int64(len("archive"))
		r.Header.Set("Authorization", bearer(testToken))
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(w, r)
		}()
		var writers sync.WaitGroup
		defer func() {
			unblockRead()
			_ = pr.Close()        //nolint:errcheck // teardown: unblocks a body writer still blocked on the pipe
			_ = pw.Close()        //nolint:errcheck // teardown: unblocks any pending body read
			_ = dockerSrv.Close() //nolint:errcheck // teardown: stops Docker's listener and handlers
			<-done
			writers.Wait()
			<-serveDone
		}()

		// Wait until the proxy has flushed the headers and paused on the request body, and Docker has answered.
		synctest.Wait()
		wrote := make(chan error, 1)
		writers.Add(1)
		go func() {
			defer writers.Done()
			_, err := io.WriteString(pw, "archive")
			if closeErr := pw.Close(); err == nil {
				err = closeErr
			}
			wrote <- err
		}()
		writeTimer := time.NewTimer(watchdog)
		defer writeTimer.Stop()
		select {
		case err := <-wrote:
			if err != nil {
				t.Fatalf("write request body: %v", err)
			}
			synctest.Wait()
			unblockRead()
			doneTimer := time.NewTimer(watchdog)
			defer doneTimer.Stop()
			select {
			case <-done:
			case <-doneTimer.C:
				t.Fatal("handler did not finish after reading Docker's answer")
			}
		case <-done:
		case <-writeTimer.C:
			t.Fatal("request body write and handler both stalled")
		}

		if w.Code != http.StatusBadRequest || w.Body.String() != `{"message":"bad changes"}` {
			t.Fatalf("early answer: %d %q, want 400", w.Code, w.Body.String())
		}
		// Docker's connection must close once the answer is done, without waiting for server shutdown.
		synctest.Wait()
		select {
		case <-dockerClosed:
		default:
			t.Fatal("Docker's connection stayed open after the answer")
		}
	})
}
