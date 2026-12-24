package cli

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
)

// fakeMoveAgent is an agent's handoff routes over one environment's move row, with the gate texts and checks the real
// routes apply to what a test exercises. It records each request as "METHOD path" and serves concurrently.
type fakeMoveAgent struct {
	t       *testing.T
	mu      sync.Mutex
	row     api.HandoffStatus // Phase "" is no row
	running map[string]bool   // the app's workload runs
	recon   map[string]string // a handoff start that succeeded and has no done yet
	ops     map[string]api.Operation
	byReq   map[string]string // request id → operation id
	calls   []string

	onRequest func(key string) // runs under mu as each request is recorded
	// failStart makes the named app's handoff starts fail.
	failStart          map[string]bool
	refuseRunningReset map[string]bool
	// drop makes the next request "METHOD path" fail without an answer, after the route ran when after is set.
	drop      string
	dropAfter bool
	srv       *httptest.Server

	// The move routes.
	absent     bool                      // the agent does not host the environment: every request is refused 404
	images     api.HandoffImages         // GET handoff/images
	parkStops  []string                  // the apps a park stops; nil stops every app
	failPark   bool                      // a park stops parkStops, then fails and leaves the row stopping
	holdPark   bool                      // a park stops the apps and keeps running, holding the deploy lock, until releasePark
	parkLock   string                    // the park operation that holds the deploy lock
	state      []byte                    // GET handoff/state
	completion []byte                    // the target's stored seal
	failSeal   int                       // the next seals refused while the workloads run
	stateKey   string                    // the key ID GET handoff/state names; the row's when empty
	parkTo     string                    // a park records this destination instead of the one asked for
	parkFrom   string                    // a park records this origin instead of the one asked for
	failPull   bool                      // a pull's operation fails, with pullError as its public error
	foreign    map[string]bool           // a purge keeps these volumes, replaced after the move, and records them foreign
	onPurge    func()                    // runs, under the lock, when a purge clears the move
	purgeReads int                       // a purge answers 202 and ends at this read of purgeOperation; 0 answers 204 at once, as an older agent does
	purgeEnd   *api.Operation            // with purgeReads, how the purge ends instead of clearing the move
	purgeRaw   func(http.ResponseWriter) // POST handoff/purge answers so and changes nothing
	volumesAs  string                    // GET handoff leaves "volumes" out when "absent", or answers it null when "null"
	statusBody string                    // GET handoff answers 200 with this raw body instead of the row
	refused    map[string]int            // each request "METHOD path" named here is refused with its status and changes nothing
	discardAs  int                       // POST handoff/discard answers this status with a page and changes nothing
	pullError  string
	// downAfterDrop makes every request after the dropped one fail without an answer, as an agent that went away.
	downAfterDrop, down bool
	// interrupt runs, under the lock, at the fake's interruptAt-th request (from 1), which then fails without an answer:
	// before the route runs, or after it when interruptAfter is set. It runs once.
	interrupt      func()
	interruptAt    int
	interruptAfter bool
}

func newFakeMoveAgent(t *testing.T, row api.HandoffStatus) *fakeMoveAgent {
	f := &fakeMoveAgent{t: t, row: row, running: map[string]bool{}, recon: map[string]string{}, ops: map[string]api.Operation{},
		byReq: map[string]string{}, failStart: map[string]bool{}}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

// agent is a handoffAgent for f with the test token.
func (f *fakeMoveAgent) agent() handoffAgent {
	u, err := url.Parse(f.srv.URL)
	if err != nil {
		f.t.Fatal(err)
	}
	return handoffAgent{c: agentclient.NewHTTPClient(), t: &agentclient.Target{Project: "shop", Env: "dev", Base: u,
		Prefix: "/v1/projects/shop/environments/dev/", Token: "secret-token"}}
}

// addr is the fake's ADDRESS:PORT.
func (f *fakeMoveAgent) addr() string { return strings.TrimPrefix(f.srv.URL, "http://") }

// requests returns the recorded requests, each "METHOD path".
func (f *fakeMoveAgent) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// locked runs fn under the fake's lock. A handler that drops its answer writes nothing the client reads after its last
// change, so only the lock orders that change before a test's access to the fake.
func (f *fakeMoveAgent) locked(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeMoveAgent) app(name string) *api.HandoffAppStatus {
	for i := range f.row.Apps {
		if f.row.Apps[i].Name == name {
			return &f.row.Apps[i]
		}
	}
	return nil
}

func refuse(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(api.Error{Code: "conflict", Message: message}) //nolint:errcheck // The client reports a broken answer.
}

func (f *fakeMoveAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/v1/projects/shop/environments/dev/")
	key := r.Method + " " + path
	f.calls = append(f.calls, key)
	if f.onRequest != nil {
		f.onRequest(key)
	}
	if f.down {
		panic(http.ErrAbortHandler)
	}
	if r.Header.Get("Authorization") != "Bearer secret-token" {
		refuse(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	if f.drop == key && !f.dropAfter {
		f.drop, f.down = "", f.downAfterDrop
		panic(http.ErrAbortHandler)
	}
	cut := f.interrupt
	if cut == nil || len(f.calls) != f.interruptAt {
		cut = nil
	} else if f.interrupt = nil; !f.interruptAfter {
		cut()
		panic(http.ErrAbortHandler)
	}
	f.serve(w, r, key, body)
	if cut != nil {
		cut()
		panic(http.ErrAbortHandler)
	}
	if f.drop == key {
		f.drop, f.down = "", f.downAfterDrop
		panic(http.ErrAbortHandler)
	}
}

func (f *fakeMoveAgent) serve(w http.ResponseWriter, r *http.Request, key string, body []byte) {
	var attempt struct {
		Attempt    string `json:"attempt"`
		Operation  string `json:"operation"`
		ReleaseID  int64  `json:"release_id"`
		RequestID  string `json:"request_id"`
		From       string `json:"from"`
		To         string `json:"to"`
		Inventory  []byte `json:"inventory"`
		Receipt    []byte `json:"receipt"`
		Completion []byte `json:"completion"`
	}
	if len(body) != 0 && json.Unmarshal(body, &attempt) != nil {
		refuse(w, http.StatusBadRequest, "invalid request")
		return
	}
	if status := f.refused[key]; status != 0 {
		refuse(w, status, "refused")
		return
	}
	if f.absent {
		refuse(w, http.StatusNotFound, "no such environment")
		return
	}
	if f.moveRoute(w, key, attempt.Attempt, attempt.RequestID, attempt.From, attempt.To, attempt.Inventory, attempt.Receipt, attempt.Completion) {
		return
	}
	starting := f.row.Phase == "arrived" && f.row.Side == "target" || f.row.Phase == "restoring" && f.row.Side == "source"
	parts := strings.Split(strings.TrimPrefix(key, r.Method+" "), "/")
	switch {
	case key == "GET handoff" && f.statusBody != "":
		w.Write([]byte(f.statusBody)) //nolint:errcheck // The client reports a broken answer.
	case key == "GET handoff":
		out := f.row
		if out.Phase != "" && out.Since == nil {
			// The agent sends since with every row it holds.
			since := time.Unix(1, 0).UTC()
			out.Since = &since
		}
		out.Apps = append([]api.HandoffAppStatus{}, f.row.Apps...)
		if r.URL.RawQuery == "running=1" && starting {
			for i := range out.Apps {
				out.Apps[i].Running, out.Apps[i].Reconcile = f.running[out.Apps[i].Name], f.recon[out.Apps[i].Name]
			}
		}
		if f.volumesAs != "" {
			f.answerVolumesAs(w, out)
			return
		}
		json.NewEncoder(w).Encode(out) //nolint:errcheck // The client reports a broken answer.
	case r.Method == "GET" && len(parts) == 2 && parts[0] == "operations":
		if parts[1] == purgeOperation {
			f.readPurge()
		}
		op, ok := f.ops[parts[1]]
		if !ok {
			refuse(w, http.StatusNotFound, "no such operation")
			return
		}
		json.NewEncoder(w).Encode(op) //nolint:errcheck // The client reports a broken answer.
	case r.Method == "POST" && len(parts) == 4 && parts[0] == "handoff" && parts[1] == "apps":
		f.appRoute(w, parts[2], parts[3], attempt.Attempt, attempt.Operation, attempt.ReleaseID, attempt.RequestID, starting)
	default:
		f.t.Errorf("unexpected request %s", key)
		refuse(w, http.StatusNotFound, "not found")
	}
}

func (f *fakeMoveAgent) appRoute(w http.ResponseWriter, name, action, attempt, operation string, release int64, requestID string, starting bool) {
	a := f.app(name)
	switch {
	case attempt != f.row.Attempt:
		refuse(w, http.StatusConflict, "the move here is another one")
		return
	case a == nil:
		refuse(w, http.StatusConflict, "the app is not part of this move")
		return
	case !starting:
		refuse(w, http.StatusConflict, "the move here is not starting")
		return
	}
	switch action {
	case "start":
		if a.Done || release != a.Target {
			refuse(w, http.StatusConflict, "the app cannot start")
			return
		}
		if id, ok := f.byReq[requestID]; ok {
			json.NewEncoder(w).Encode(api.OperationAccepted{OperationID: id, EventsURL: "x"}) //nolint:errcheck // The client reports a broken answer.
			return
		}
		id := fmt.Sprintf("op%d", len(f.ops)+1)
		op := api.Operation{ID: id, Kind: "handoff_start", App: name, State: "succeeded"}
		if f.failStart[name] {
			op.State = "failed"
		} else {
			f.running[name], f.recon[name] = true, id
		}
		f.ops[id], f.byReq[requestID] = op, id
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(api.OperationAccepted{OperationID: id, EventsURL: "x"}) //nolint:errcheck // The client reports a broken answer.
	case "done":
		switch {
		case a.Done:
			refuse(w, http.StatusConflict, "the app is done already")
			return
		case operation == "" && !f.running[name]:
			refuse(w, http.StatusConflict, "the app does not run")
			return
		case operation != "" && (f.ops[operation].App != name || f.ops[operation].State != "succeeded"):
			refuse(w, http.StatusConflict, "the operation did not start this app")
			return
		}
		a.Done = true
		a.Restarted = a.Restarted || operation != ""
		delete(f.recon, name)
		if f.row.Side == "source" && f.allDone() {
			// The row is gone; GET handoff lists the apps and volumes a move would take, live.
			apps := f.row.Apps
			for i := range apps {
				apps[i] = api.HandoffAppStatus{Name: apps[i].Name, Release: apps[i].Release, Compose: apps[i].Compose,
					Stateful: apps[i].Stateful, Startable: true}
			}
			f.row = api.HandoffStatus{KeyID: f.row.KeyID, Network: f.row.Network, Caller: f.row.Caller, Apps: apps, Volumes: f.row.Volumes}
		}
		w.WriteHeader(http.StatusNoContent)
	case "reset":
		if f.refuseRunningReset[name] {
			refuse(w, http.StatusConflict, "the app is running")
			return
		}
		if f.row.Phase != "arrived" || f.row.Completed || !a.Done {
			refuse(w, http.StatusConflict, "the app cannot be reset")
			return
		}
		a.Done = false
		w.WriteHeader(http.StatusNoContent)
	default:
		refuse(w, http.StatusNotFound, "not found")
	}
}

func (f *fakeMoveAgent) allDone() bool {
	for _, a := range f.row.Apps {
		if !a.Done {
			return false
		}
	}
	return true
}

func encode(w http.ResponseWriter, v any) {
	json.NewEncoder(w).Encode(v) //nolint:errcheck // The client reports a broken answer.
}

// operation records a finished operation of kind and answers with it.
func (f *fakeMoveAgent) operation(w http.ResponseWriter, kind, app, requestID string, ok bool) string {
	if id, seen := f.byReq[requestID]; seen {
		encode(w, api.OperationAccepted{OperationID: id, EventsURL: "x"})
		return id
	}
	id := fmt.Sprintf("op%d", len(f.ops)+1)
	op := api.Operation{ID: id, Kind: kind, App: app, State: "succeeded"}
	if !ok {
		op.State = "failed"
	}
	f.ops[id], f.byReq[requestID] = op, id
	w.WriteHeader(http.StatusAccepted)
	encode(w, api.OperationAccepted{OperationID: id, EventsURL: "x"})
	return id
}

// The seals the fake agents issue: each names its attempt, and only the peer's matching one is accepted.
func inventorySeal(attempt string) []byte  { return []byte("inventory " + attempt) }
func receiptSeal(attempt string) []byte    { return []byte("receipt " + attempt) }
func completionSeal(attempt string) []byte { return []byte("completion " + attempt) }

// moveRoute serves the move's routes other than the app routes, and reports whether key was one of them.
func (f *fakeMoveAgent) moveRoute(w http.ResponseWriter, key, attempt, requestID, from, to string, inventory, receipt, completion []byte) bool {
	row := &f.row
	parkedTarget := row.Phase == "parked" && row.Side == "target"
	switch key {
	case "GET lock":
		lock := api.LockStatus{}
		if f.parkLock != "" {
			id := f.parkLock
			lock.Locked, lock.OperationID = true, &id
		}
		encode(w, lock)
	case "GET handoff/images":
		encode(w, f.images)
	case "POST handoff/park":
		f.park(w, from, to, requestID)
	case "GET handoff/state":
		if row.Phase != "parked" || row.Side != "source" {
			refuse(w, http.StatusConflict, "the environment is not parked")
			return true
		}
		sum := sha256.Sum256(f.state)
		w.Header().Set(api.HandoffKeyIDHeader, cmp.Or(f.stateKey, row.KeyID))
		w.Header().Set(api.HandoffSHA256Header, hex.EncodeToString(sum[:]))
		w.Write(f.state) //nolint:errcheck // The client reports a broken answer.
	case "POST handoff/images/pull":
		if !parkedTarget || attempt != row.Attempt {
			refuse(w, http.StatusConflict, "the move is not waiting for its images here")
			return true
		}
		if f.failPull {
			id := f.operation(w, "handoff_pull", "", requestID, false)
			op := f.ops[id]
			op.Error = f.pullError
			f.ops[id] = op
			return true
		}
		for i := range row.Apps {
			row.Apps[i].Pulled = true
		}
		f.operation(w, "handoff_pull", "", requestID, true)
	case "GET handoff/inventory":
		ready := parkedTarget
		for _, a := range row.Apps {
			ready = ready && a.Pulled
		}
		for _, v := range row.Volumes {
			ready = ready && (!v.Movable || v.Status == "done")
		}
		if !ready {
			refuse(w, http.StatusConflict, "the copy is not complete")
			return true
		}
		encode(w, api.HandoffSealed{Seal: inventorySeal(row.Attempt)})
	case "POST handoff/retire":
		if row.Phase != "parked" || row.Side != "source" || attempt != row.Attempt || string(inventory) != string(inventorySeal(attempt)) {
			refuse(w, http.StatusConflict, "the move cannot retire here")
			return true
		}
		row.Phase, row.Receipt = "moved", base64.StdEncoding.EncodeToString(receiptSeal(attempt))
		encode(w, api.HandoffSealed{Seal: receiptSeal(attempt)})
	case "POST handoff/activate":
		if !parkedTarget || attempt != row.Attempt || string(receipt) != string(receiptSeal(attempt)) {
			refuse(w, http.StatusConflict, "the copy cannot take over")
			return true
		}
		row.Phase = "arrived"
		for i := range row.Apps {
			row.Apps[i].Target = row.Apps[i].Release
		}
		w.WriteHeader(http.StatusNoContent)
	case "POST handoff/seal":
		f.seal(w, attempt)
	case "GET handoff/completion":
		if f.completion == nil {
			refuse(w, http.StatusNotFound, "no completion is stored")
			return true
		}
		encode(w, api.HandoffSealed{Seal: f.completion})
	case "POST handoff/complete":
		switch {
		case row.Phase != "moved" || row.Side != "source" || attempt != row.Attempt || string(completion) != string(completionSeal(attempt)):
			refuse(w, http.StatusConflict, "the completion is not this move's")
		default:
			row.Completed = true
			w.WriteHeader(http.StatusNoContent)
		}
	case "POST handoff/purge":
		if f.purgeRaw != nil {
			f.purgeRaw(w)
			return true
		}
		f.purge(w, attempt)
	case "POST handoff/resume":
		if op, held := f.ops[f.parkLock]; held && op.State == "running" {
			refuse(w, http.StatusConflict, "another operation holds the deploy lock")
			return true
		}
		if row.Side != "source" || !slices.Contains([]string{"stopping", "parked"}, row.Phase) || attempt != row.Attempt {
			refuse(w, http.StatusConflict, "the move cannot be given up here")
			return true
		}
		row.Phase, f.parkLock = "restoring", ""
		w.WriteHeader(http.StatusNoContent)
	case "POST handoff/discard":
		if f.discardAs != 0 {
			w.WriteHeader(f.discardAs)
			w.Write([]byte("<html>accepted</html>")) //nolint:errcheck // The client reports a broken answer.
			return true
		}
		f.discard(w, attempt)
	default:
		return false
	}
	return true
}

// park is the source's park: it records the apps and movable volumes, and stops the apps.
func (f *fakeMoveAgent) park(w http.ResponseWriter, from, to, requestID string) {
	row := &f.row
	if id, seen := f.byReq[requestID]; seen {
		encode(w, api.OperationAccepted{OperationID: id, EventsURL: "x"})
		return
	}
	if row.Phase == "stopping" && row.Side == "source" && row.From == from && row.To == to {
		// A re-run completes the park that stopped part way.
		for _, a := range row.Apps {
			f.running[a.Name] = false
		}
		row.Phase = "parked"
		f.operation(w, "park", "", requestID, true)
		return
	}
	if row.Phase != "" && (row.Phase != "arrived" || !row.Completed) {
		refuse(w, http.StatusConflict, "a move is under way")
		return
	}
	row.Phase, row.Side, row.Attempt, row.From, row.To, row.Completed, row.Receipt = "stopping", "source", fmt.Sprintf("%016x", 0xa0+len(f.ops)), cmp.Or(f.parkFrom, from), cmp.Or(f.parkTo, to), false, ""
	for i := range row.Apps {
		a := &row.Apps[i]
		a.Done, a.Restarted, a.Pulled, a.Target = false, false, false, a.Release
		if f.parkStops == nil || slices.Contains(f.parkStops, a.Name) {
			f.running[a.Name] = false
		}
	}
	if f.holdPark {
		id := f.operation(w, "park", "", requestID, true)
		op := f.ops[id]
		op.State = "running"
		f.ops[id], f.parkLock = op, id
		return
	}
	if !f.failPark {
		row.Phase = "parked"
	}
	f.operation(w, "park", "", requestID, !f.failPark)
}

// purge is the source's purge of a finished move: the moved volumes are removed, those replaced since are kept, and the
// move is cleared. A cleared source changes nothing.
func (f *fakeMoveAgent) purge(w http.ResponseWriter, attempt string) {
	row := &f.row
	if row.Side != "source" || attempt != row.Attempt || (row.Phase != "moved" || !row.Completed) && row.Phase != "cleared" {
		refuse(w, http.StatusConflict, "the move holds no completion here")
		return
	}
	if row.Phase == "moved" && f.purgeReads > 0 {
		f.ops[purgeOperation] = api.Operation{ID: purgeOperation, Kind: "handoff_purge", State: "running"}
		w.WriteHeader(http.StatusAccepted)
		encode(w, purgeAccepted)
		return
	}
	if row.Phase == "moved" {
		f.clearPurged()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeMoveAgent) clearPurged() {
	for i := range f.row.Volumes {
		v := &f.row.Volumes[i]
		switch {
		case !v.Movable:
		case f.foreign[v.Name]:
			v.Status = "foreign"
		default:
			v.Status = "purged"
		}
	}
	f.row.Phase = "cleared"
	if f.onPurge != nil {
		f.onPurge()
	}
}

// purgeOperation is the operation of a purge that answers 202, and purgeAccepted that answer.
const purgeOperation = "00112233445566778899aabbccddeeff"

var purgeAccepted = api.OperationAccepted{OperationID: purgeOperation, EventsURL: "/v1/projects/shop/environments/dev/operations/" + purgeOperation + "/events"}

// readPurge counts a read of the running purge and ends it at the last one: until then the move is not cleared.
func (f *fakeMoveAgent) readPurge() {
	op := f.ops[purgeOperation]
	if op.State != "running" {
		return
	}
	if f.purgeReads--; f.purgeReads > 0 {
		return
	}
	if f.purgeEnd != nil {
		f.ops[purgeOperation] = *f.purgeEnd
		return
	}
	f.clearPurged()
	op.State = "succeeded"
	f.ops[purgeOperation] = op
}

// discard is the target's discard, as the agent's handleDiscard: each claim of an importing or imported volume is cleared,
// one whose name is foreign stays and makes the answer a 409 once the rest are cleared, and the row stays parked.
func (f *fakeMoveAgent) discard(w http.ResponseWriter, attempt string) {
	row := &f.row
	switch {
	case row.Phase != "parked" || row.Side != "target":
		refuse(w, http.StatusConflict, "the environment is not waiting for a move on this server")
		return
	case attempt != row.Attempt:
		refuse(w, http.StatusConflict, "the request is not for the move this server is waiting for")
		return
	}
	foreign := false
	for i := range row.Volumes {
		v := &row.Volumes[i]
		switch {
		case v.Status != "importing" && v.Status != "done":
		case f.foreign[v.Name]:
			foreign = true
		default:
			v.Status = ""
		}
	}
	if foreign {
		refuse(w, http.StatusConflict, "a volume of that name exists that this move did not create: remove it by hand if it holds nothing you need")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// answerVolumesAs answers GET handoff with out, its "volumes" left out or null as volumesAs says.
func (f *fakeMoveAgent) answerVolumesAs(w http.ResponseWriter, out api.HandoffStatus) {
	raw, err := json.Marshal(out)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &fields) != nil {
		f.t.Errorf("encode the status: %v", err)
		return
	}
	switch f.volumesAs {
	case "absent":
		delete(fields, "volumes")
	case "null":
		fields["volumes"] = json.RawMessage("null")
	default:
		f.t.Errorf("volumesAs %q", f.volumesAs)
	}
	json.NewEncoder(w).Encode(fields) //nolint:errcheck // The client reports a broken answer.
}

// finishPark is the last state write of the park holdPark keeps running: the row is parked while the operation still runs
// and holds the lock, as the agent commits the phase before its worker releases the lock (review S8-F12, second round).
// The caller holds f's lock.
func (f *fakeMoveAgent) finishPark() { f.row.Phase = "parked" }

// releasePark ends the park holdPark keeps running: the row is parked, the operation succeeded and the lock is free. The
// caller holds f's lock.
func (f *fakeMoveAgent) releasePark() {
	op := f.ops[f.parkLock]
	op.State = "succeeded"
	f.ops[f.parkLock], f.parkLock, f.row.Phase = op, "", "parked"
}

// seal is the target's seal of its arrived copy.
func (f *fakeMoveAgent) seal(w http.ResponseWriter, attempt string) {
	row := &f.row
	if row.Phase != "arrived" || row.Side != "target" || attempt != row.Attempt {
		refuse(w, http.StatusConflict, "the move cannot be sealed here")
		return
	}
	if f.completion == nil {
		ready := f.failSeal == 0
		for _, a := range row.Apps {
			ready = ready && a.Done && f.running[a.Name]
		}
		if !ready {
			f.failSeal = max(f.failSeal-1, 0)
			refuse(w, http.StatusConflict, "an app of the move does not run")
			return
		}
		f.completion, row.Completed = completionSeal(attempt), true
	}
	encode(w, api.HandoffSealed{Seal: f.completion})
}

// adopt makes f the selected server's parked copy of src's move, as the install leaves it.
func (f *fakeMoveAgent) adopt(src *fakeMoveAgent) {
	src.mu.Lock()
	row := src.row
	row.Apps = append([]api.HandoffAppStatus(nil), src.row.Apps...)
	// The copy records the move's volumes; those that stay are read live on the source only, as the agent does (S2-F23).
	row.Volumes = nil
	for _, v := range src.row.Volumes {
		if v.Movable {
			row.Volumes = append(row.Volumes, v)
		}
	}
	src.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	row.Side, row.Phase, row.Receipt, row.Completed = "target", "parked", "", false
	for i := range row.Apps {
		row.Apps[i].Pulled, row.Apps[i].Done, row.Apps[i].Restarted = false, false, false
	}
	for i := range row.Volumes {
		row.Volumes[i].Status = ""
	}
	f.row, f.absent, f.completion = row, false, nil
	f.running = map[string]bool{}
}

// copyVolume marks volume imported on f, as a finished import leaves it.
func (f *fakeMoveAgent) copyVolume(volume, attempt string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.row.Phase != "parked" || f.row.Side != "target" || f.row.Attempt != attempt {
		return &handoffRefusal{status: http.StatusConflict, text: "the move is not importing here"}
	}
	for i := range f.row.Volumes {
		if f.row.Volumes[i].Name == volume {
			f.row.Volumes[i].Status = "done"
			return nil
		}
	}
	return &handoffRefusal{status: http.StatusConflict, text: "the volume is not part of this move"}
}
