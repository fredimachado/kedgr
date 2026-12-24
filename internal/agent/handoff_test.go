package agent

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

const parkBody = `{"from":"10.0.0.1:7443","to":"10.0.0.2:7443","request_id":"park-1"}`

func noHandoffRow(t *testing.T, s *state.Store) {
	t.Helper()
	if h, ok, err := s.Handoff(t.Context()); err != nil || ok {
		t.Fatalf("handoff row %+v %v %v, want none", h, ok, err)
	}
}

func TestHandoffRoutesRefuseAgentTokens(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	for _, tc := range []struct{ method, path, token, body string }{
		{"GET", "/handoff", apAgentRead, ""},
		{"GET", "/handoff", apAgentAdmin, ""},
		{"POST", "/handoff/park", apAgentAdmin, parkBody},
		{"POST", "/handoff/resume", apAgentAdmin, `{"attempt":"00112233445566ff"}`},
		{"GET", "/handoff/state", apAgentAdmin, ""},
		{"GET", "/handoff/volumes/demo-lab_data/archive", apAgentAdmin, ""},
		{"POST", "/handoff/volumes/demo-lab_data/import", apAgentAdmin, `{"attempt":"00112233445566ff"}`},
		{"POST", "/handoff/discard", apAgentAdmin, `{"attempt":"00112233445566ff"}`},
		{"GET", "/handoff/inventory", apAgentAdmin, ""},
		{"POST", "/handoff/retire", apAgentAdmin, `{"attempt":"00112233445566ff","inventory":"AAAA"}`},
		{"POST", "/handoff/activate", apAgentAdmin, `{"attempt":"00112233445566ff","receipt":"AAAA"}`},
		{"POST", "/handoff/purge", apAgentAdmin, `{"attempt":"00112233445566ff"}`},
		{"POST", "/handoff/seal", apAgentAdmin, `{"attempt":"00112233445566ff"}`},
		{"GET", "/handoff/completion", apAgentAdmin, ""},
		{"POST", "/handoff/complete", apAgentAdmin, `{"attempt":"00112233445566ff","completion":"AAAA"}`},
		{"POST", "/handoff/apps/web/done", apAgentAdmin, `{"attempt":"00112233445566ff","operation":""}`},
		{"POST", "/handoff/apps/web/reset", apAgentAdmin, `{"attempt":"00112233445566ff"}`},
		{"POST", "/handoff/apps/web/start", apAgentAdmin, `{"attempt":"00112233445566ff","release_id":1,"request_id":"start-1"}`},
	} {
		w := f.call(tc.method, tc.path, tc.token, tc.body)
		var got struct{ Code, Message string }
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusForbidden || got.Message != "an agent token cannot move the environment" {
			t.Errorf("%s %s = %d %s, want 403 with the fixed refusal", tc.method, tc.path, w.Code, w.Body)
		}
	}
	noHandoffRow(t, f.s)
	f.noOperation()
}

func TestParkRejectsMalformedAddress(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	for _, addr := range []string{"10.0.0.2", "server:7443", "10.0.0.2:0", "010.0.0.2:7443", "[fe80::1%eth0]:7443", " 10.0.0.2:7443", "10.0.0.2:7443\n"} {
		for _, body := range []api.HandoffPark{{From: "10.0.0.1:7443", To: addr, RequestID: "p"}, {From: addr, To: "10.0.0.2:7443", RequestID: "p"}} {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			w := f.call("POST", "/handoff/park", apAdminToken, string(raw))
			var got struct{ Code, Message string }
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusConflict || got.Message != "invalid move address" {
				t.Errorf("park %s = %d %s, want 409 invalid move address", raw, w.Code, w.Body)
			}
		}
	}
	noHandoffRow(t, f.s)
	f.noOperation()
}

func TestHandoffQueryRecordsNoTokenUse(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	before, err := f.s.TokenUse(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("GET", "/handoff", apAdminToken, "")
	var got api.HandoffStatus
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
		t.Fatalf("GET handoff = %d %s", w.Code, w.Body)
	}
	want := api.HandoffStatus{KeyID: f.s.KeyID(), PinsChecked: true, Caller: api.HandoffCaller{Scope: "admin", Origin: "config"}, Apps: []api.HandoffAppStatus{}, Volumes: []api.HandoffVolumeStatus{}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("status\n got %+v\nwant %+v", got, want)
	}
	w = f.call("GET", "/handoff/images", apAdminToken, "")
	var images api.HandoffImages
	if err := json.Unmarshal(w.Body.Bytes(), &images); err != nil || w.Code != http.StatusOK || images.Apps == nil || len(images.Apps) != 0 {
		t.Fatalf("GET handoff/images = %d %s", w.Code, w.Body)
	}
	after, err := f.s.TokenUse(t.Context())
	if err != nil || !reflect.DeepEqual(after, before) {
		t.Fatalf("token use before %v, after %v (%v)", before, after, err)
	}
}

// parkAndWait parks through the route and waits for the park operation to end.
func (f *approvalFixture) parkAndWait() state.Operation {
	f.t.Helper()
	w := f.call("POST", "/handoff/park", apAdminToken, parkBody)
	var accepted api.OperationAccepted
	if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != http.StatusAccepted {
		f.t.Fatalf("park = %d %s", w.Code, w.Body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := f.ctrl.Drain(ctx); err != nil {
		f.t.Fatal(err)
	}
	op, err := f.s.Operation(context.Background(), accepted.OperationID)
	if err != nil {
		f.t.Fatal(err)
	}
	return op
}

func TestResumeFromFailedPark(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	recordAppRelease(t, f.s, "r1", "api", monitoredManifest(""))
	// The fixture's Docker cannot list containers, so the park stops nothing and fails.
	if op := f.parkAndWait(); op.Kind != "park" || op.State != "failed" || op.Err != "containers of the environment are still running" {
		t.Fatalf("park %+v, want it to fail", op)
	}
	h, ok, err := f.s.Handoff(t.Context())
	if err != nil || !ok || h.Phase != state.HandoffStopping || h.To != "10.0.0.2:7443" {
		t.Fatalf("handoff %+v %v %v, want stopping", h, ok, err)
	}
	if w := f.call("POST", "/handoff/resume", apAdminToken, `{"attempt":"`+h.Attempt+`"}`); w.Code != http.StatusNoContent {
		t.Fatalf("resume = %d %s", w.Code, w.Body)
	}
	if h, ok, err = f.s.Handoff(t.Context()); err != nil || !ok || h.Phase != state.HandoffRestoring {
		t.Fatalf("handoff %+v %v %v, want restoring", h, ok, err)
	}
	wantMoving(t, "deploy", f.call("POST", "/deploys", apAdminToken, `{"request_id":"after-resume","app":"api"}`),
		"this environment is being restored after a move; finish it with kedgr migrate --abort")
	if _, created, err := f.s.Admit(t.Context(), state.Admission{RequestID: "start-api", ActorID: "admin", Kind: "handoff_start", App: "api", PublicRequest: json.RawMessage(`{}`)}); err != nil || !created {
		t.Fatalf("handoff start after resume: created %v, %v", created, err)
	}
}

// POST handoff/images/pull admits the move's pull on its parked target and answers at once with the operation; any other
// row is refused with fixed text, and only an admin token may ask.
func TestHandoffPullRoute(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	const attempt = "00112233445566ff"
	row := state.Handoff{Phase: state.HandoffParked, Side: state.HandoffSource, Attempt: attempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443"}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	body := `{"attempt":"` + attempt + `","request_id":"pull-1"}`
	if w := f.call("POST", "/handoff/images/pull", apAdminToken, body); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the move is not waiting for its images here") {
		t.Fatalf("pull on a source = %d %s", w.Code, w.Body)
	}
	row.Side = state.HandoffTarget
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	if w := f.call("POST", "/handoff/images/pull", apDeployToken, body); w.Code != http.StatusForbidden {
		t.Fatalf("pull with a deploy token = %d %s", w.Code, w.Body)
	}
	if w := f.call("POST", "/handoff/images/pull", apAdminToken, `{"attempt":"`+attempt+`","request_id":"pull-1","extra":1}`); w.Code != http.StatusBadRequest {
		t.Fatalf("pull with an unknown key = %d %s", w.Code, w.Body)
	}
	w := f.call("POST", "/handoff/images/pull", apAdminToken, body)
	var accepted api.OperationAccepted
	if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != http.StatusAccepted {
		t.Fatalf("pull = %d %s", w.Code, w.Body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := f.ctrl.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if op, err := f.s.Operation(ctx, accepted.OperationID); err != nil || op.Kind != "handoff_pull" || op.State != "succeeded" {
		t.Fatalf("pull operation %+v %v, want a succeeded handoff_pull", op, err)
	}
}

// A park closes the open sessions without stopping their admission: once the move is given up and the app is back, an
// interactive session opens again.
// pinnedWebDocker is the session Docker whose web container runs an image with a registry digest, so a park can pin it.
type pinnedWebDocker struct{ *sessionDocker }

func (pinnedWebDocker) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return []engine.ComposeContainer{{ID: "c1", Service: "web", State: "running", Number: 1, ImageID: "id-web"}}, nil
}

// ComposeContainerImages answers that every listed container is still there.
func (pinnedWebDocker) ComposeContainerImages(_ context.Context, cs []engine.ComposeContainer) ([]engine.ComposeContainer, error) {
	return cs, nil
}

func (pinnedWebDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	return engine.Image{ID: ref, RepoDigests: []string{"ghcr.io/acme/web@sha256:" + strings.Repeat("1", 64)}}, nil
}

// configOnlyCompose answers `compose config` with a web service and fails every other command.
type configOnlyCompose struct{}

func (configOnlyCompose) Run(_ context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	if r.Args()[0] == "config" {
		return []byte(`{"services":{"web":{"image":"ghcr.io/acme/web:1"}}}`), nil, nil
	}
	return nil, nil, errors.New("compose exited with status 1")
}

func TestExecAfterParkAndResume(t *testing.T) {
	f := newSessionFixture(t, false)
	// The park pins the app, but Compose cannot stop it, so the park fails.
	f.ctrl.Engine, f.ctrl.Compose = pinnedWebDocker{f.docker}, configOnlyCompose{}
	f.ctrl.Hosts = hostOf(f.ctrl.Engine)
	if op := f.parkAndWait(); op.State != "failed" {
		t.Fatalf("park %+v, want it to fail", op)
	}
	if _, _, resp := f.open(apAdminToken, nil, sessionBody); resp.StatusCode != http.StatusConflict {
		t.Fatalf("session while stopped = %d, want the move's refusal", resp.StatusCode)
	}
	h, ok, err := f.s.Handoff(t.Context())
	if err != nil || !ok {
		t.Fatalf("handoff %+v %v %v", h, ok, err)
	}
	if w := f.call("POST", "/handoff/resume", apAdminToken, `{"attempt":"`+h.Attempt+`"}`); w.Code != http.StatusNoContent {
		t.Fatalf("resume = %d %s", w.Code, w.Body)
	}
	if err := f.s.HandoffAppDone(t.Context(), state.Actor{ID: "admin"}, h.Attempt, "web", true); err != nil {
		t.Fatal(err)
	}
	noHandoffRow(t, f.s)
	if _, _, resp := f.open(apAdminToken, nil, sessionBody); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("session after the move was given up = %d, want it open", resp.StatusCode)
	}
}

func TestDoctorShowsHandoff(t *testing.T) {
	since := time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)
	completed := state.Handoff{Completion: []byte("sealed"), CompletionAttempt: "00112233445566ff", CompletionFrom: "10.0.0.1:7443", CompletionTo: "10.0.0.2:7443"}
	for _, tc := range []struct {
		name string
		row  state.Handoff
		apps []state.HandoffApp
		want string
	}{
		{"stopping", state.Handoff{Phase: state.HandoffStopping, Side: state.HandoffSource}, nil,
			"stopped for a move to 10.0.0.2:7443 since 2026-12-08T09:30:00Z: run kedgr migrate again, or kedgr migrate --abort"},
		{"parked source", state.Handoff{Phase: state.HandoffParked, Side: state.HandoffSource}, nil,
			"stopped for a move to 10.0.0.2:7443 since 2026-12-08T09:30:00Z: run kedgr migrate again, or kedgr migrate --abort"},
		{"moved", state.Handoff{Phase: state.HandoffMoved, Side: state.HandoffSource}, nil,
			"moved to 10.0.0.2:7443: run kedgr migrate again to finish the move on the new server"},
		{"moved with its completion", state.Handoff{Phase: state.HandoffMoved, Side: state.HandoffSource, Completion: completed.Completion,
			CompletionAttempt: completed.CompletionAttempt, CompletionFrom: completed.CompletionFrom, CompletionTo: completed.CompletionTo}, nil,
			"moved to 10.0.0.2:7443, which has taken over: remove this copy with kedgr migrate --cleanup"},
		{"cleared", state.Handoff{Phase: state.HandoffCleared, Side: state.HandoffSource}, nil,
			"moved to 10.0.0.2:7443; its volumes here were removed: run kedgr migrate --cleanup to finish removing it"},
		{"restoring", state.Handoff{Phase: state.HandoffRestoring, Side: state.HandoffSource}, nil,
			"restoring after a stopped move: run kedgr migrate --abort to finish starting the apps"},
		{"parked target", state.Handoff{Phase: state.HandoffParked, Side: state.HandoffTarget}, nil,
			"a copy arriving from 10.0.0.1:7443: run kedgr migrate again to finish the move"},
		{"arrived with an app to start", state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget},
			[]state.HandoffApp{{Name: "api", Done: true}, {Name: "web", Ordinal: 1}},
			"arrived from 10.0.0.1:7443; starting the apps: run kedgr migrate again to finish"},
		{"arrived with every app started", state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget},
			[]state.HandoffApp{{Name: "api", Done: true}}, ""},
		{"no move", state.Handoff{}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, false, nil)
			if tc.row.Phase != "" {
				tc.row.Attempt, tc.row.From, tc.row.To, tc.row.Since = "00112233445566ff", "10.0.0.1:7443", "10.0.0.2:7443", since
				if err := f.s.SetHandoffForTest(t.Context(), tc.row); err != nil {
					t.Fatal(err)
				}
			}
			for _, a := range tc.apps {
				if err := f.s.SetHandoffAppForTest(t.Context(), a); err != nil {
					t.Fatal(err)
				}
			}
			w := f.call("GET", "/doctor", apReadToken, "")
			var report api.DoctorReport
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil || w.Code != http.StatusOK {
				t.Fatalf("doctor = %d %s", w.Code, w.Body)
			}
			var rows []api.Check
			for _, c := range report.Checks {
				if c.Name == "handoff" {
					rows = append(rows, c)
				}
			}
			switch {
			case tc.want == "" && len(rows) != 0:
				t.Fatalf("handoff rows %+v, want none", rows)
			case tc.want != "" && (len(rows) != 1 || rows[0].Detail != tc.want || rows[0].OK || rows[0].Critical):
				t.Fatalf("handoff rows %+v, want one, not OK and not critical, reading %q", rows, tc.want)
			}
		})
	}
}

// TestWorkersRestartAfterResume parks and resumes a running environment in one process: the park stops the scheduler of
// the volume backups and the one of the state backups, and the resume starts both again. The resume's client goes away
// right after the transition commits; the workers start all the same, with no other request.
func TestWorkersRestartAfterResume(t *testing.T) {
	sh, c := runtimeConfig(t)
	c.Tokens = append(c.Tokens, Token{Name: "alice", Digest: Digest(apAdminToken), Scope: "admin"})
	r, err := OpenRuntime(sh, c)
	if err != nil {
		t.Fatal(err)
	}
	recordAppRelease(t, r.deployment.Store, "r1", "api", monitoredManifest(""))
	// A move asks the Cluster how many servers it has. The runtime's engine has no daemon, so the Cluster lists one node,
	// which the agent's server alone answers for.
	agentHost, err := r.deployment.Hosts.Host(t.Context(), r.deployment.Hosts.AgentServer())
	if err != nil {
		t.Fatal(err)
	}
	r.deployment.Engine, r.deployment.Hosts = listedNodes{Engine: r.deployment.Engine, n: 1}, hostOf(agentHost)
	// Each scheduler reads the manifest on every tick while it runs. The volume scheduler reads it again a second later when
	// nothing is deployed; the state scheduler reads it once a minute, so its clock moves a minute on every tick.
	looked := make(chan string, 64)
	look := func(name string) func(context.Context) (manifest.Manifest, error) {
		return func(context.Context) (manifest.Manifest, error) {
			select {
			case looked <- name:
			default:
			}
			return manifest.Manifest{}, sql.ErrNoRows
		}
	}
	r.backups.Scheduler.Manifest = look("volumes")
	r.backups.StateScheduler.Manifest = look("state")
	var minutes atomic.Int64
	r.backups.StateScheduler.Now = func() time.Time {
		return time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC).Add(time.Duration(minutes.Add(1)) * time.Minute)
	}
	if err := r.Start(context.Background()); err != nil {
		r.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { closedRuntime(t, r) })
	waitLooks := func(when string) {
		t.Helper()
		seen := map[string]bool{}
		watchdog := time.After(30 * time.Second)
		for !seen["volumes"] || !seen["state"] {
			select {
			case name := <-looked:
				seen[name] = true
			case <-watchdog:
				t.Fatalf("%s: schedulers seen %v, want both running", when, seen)
			}
		}
	}
	running := func() bool {
		r.service.mu.Lock()
		defer r.service.mu.Unlock()
		return r.service.cancel != nil
	}
	waitLooks("at start")
	changed := r.deployment.HandoffChanged
	call := func(method, path, body string) *http.Response {
		t.Helper()
		ctx, gone := context.WithCancel(context.Background())
		defer gone()
		r.deployment.HandoffChanged = changed
		if path == "/handoff/resume" {
			r.deployment.HandoffChanged = func(ctx context.Context) {
				gone() // the client disconnects once the transition has committed
				changed(ctx)
			}
		}
		req := httptest.NewRequestWithContext(ctx, method, "/v1/projects/demo/environments/lab"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+apAdminToken)
		w := httptest.NewRecorder()
		r.Handler.ServeHTTP(w, req)
		return w.Result()
	}
	if res := call("POST", "/handoff/park", parkBody); res.StatusCode != http.StatusAccepted {
		t.Fatalf("park = %d", res.StatusCode)
	}
	if running() {
		t.Fatal("the service workers still run after the park was admitted")
	}
	drained, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := r.deployment.Drain(drained); err != nil {
		t.Fatal(err)
	}
	for len(looked) > 0 {
		<-looked // what the schedulers read before they stopped
	}
	h, ok, err := r.deployment.Store.Handoff(t.Context())
	if err != nil || !ok {
		t.Fatalf("handoff %+v %v %v", h, ok, err)
	}
	if res := call("POST", "/handoff/resume", `{"attempt":"`+h.Attempt+`"}`); res.StatusCode != http.StatusNoContent {
		t.Fatalf("resume = %d", res.StatusCode)
	}
	if !running() {
		t.Fatal("the service workers do not run after the resume")
	}
	waitLooks("after the resume")
}

// Applied releases whose dependencies form a cycle cannot move: the status answers with the fixed refusal, not as if the
// apps could not be read.
func TestHandoffStatusRefusesADependencyCycle(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	// Each release was checked with the other app present; the store keeps only the applied app's own entry.
	for app, dep := range map[string]string{"a": "b", "b": "a"} {
		op, _, err := f.s.Admit(t.Context(), state.Admission{RequestID: "cycle-" + app, ActorID: "ci", Kind: "deploy", App: app, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		m := `{"project":"demo","apps":{"` + app + `":{"kind":"image","image":"ghcr.io/acme/` + app + `","depends_on":["` + dep + `"],"roles":{"web":{}}}}}`
		if err = f.s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: app, Manifest: []byte(m)}}); err != nil {
			t.Fatal(err)
		}
	}
	w := f.call("GET", "/handoff", apAdminToken, "")
	var got struct{ Code, Message string }
	want := "apps a, b cannot be ordered because of a dependency cycle; deploy them so their dependencies form no cycle, then run kedgr migrate again"
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusConflict || got.Message != want {
		t.Fatalf("GET handoff = %d %s, want 409 %q", w.Code, w.Body, want)
	}
}

// moveInventoryEngine is planEngine with the Docker reads of a move's inventory: it holds the named volumes and runs no container.
type moveInventoryEngine struct {
	planEngine
	volumes map[string]bool
	// info is what Docker answers for a volume it holds, when it is not a plain local volume without labels.
	info map[string]engine.VolumeInfo
}

func (e moveInventoryEngine) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
	if !e.volumes[name] {
		return engine.VolumeInfo{}, &engine.StatusError{Code: 404}
	}
	if v, ok := e.info[name]; ok {
		return v, nil
	}
	return engine.VolumeInfo{Driver: "local", CreatedAt: "2026-01-02T03:04:05Z"}, nil
}

func (e moveInventoryEngine) VolumeExists(_ context.Context, name string) (bool, error) {
	return e.volumes[name], nil
}

func (moveInventoryEngine) ProjectVolumes(context.Context, string) ([]string, error) { return nil, nil }

func (moveInventoryEngine) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return nil, nil
}

func (moveInventoryEngine) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	return nil, nil
}

func handoffStatus(t *testing.T, f *approvalFixture) api.HandoffStatus {
	t.Helper()
	w := f.call("GET", "/handoff", apAdminToken, "")
	var got api.HandoffStatus
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
		t.Fatalf("GET handoff = %d %s", w.Code, w.Body)
	}
	return got
}

func volumeManifest(volumes ...string) string {
	raw, _ := json.Marshal(volumes) //nolint:errcheck // A string slice always encodes.
	return `{"project":"demo","network":"demo","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"volumes":` + string(raw) + `}}}}}`
}

// Whenever a new move can begin, the status shows what it would take, read live: the applied releases and the volumes
// Docker holds for them. A sealed arrival keeps its completion facts, but not the earlier move's apps and volumes.
func TestHandoffStatusReadsTheInventoryOfANewMove(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	mie := moveInventoryEngine{volumes: map[string]bool{"demo-lab_data": true, "demo-lab_cache": true}}
	f.ctrl.Engine, f.ctrl.Hosts = mie, hostOf(mie)
	recordAppRelease(t, f.s, "r1", "api", volumeManifest("data:/data"))
	got := handoffStatus(t, f)
	if len(got.Apps) != 1 || got.Apps[0].Name != "api" || !reflect.DeepEqual(got.Volumes, []api.HandoffVolumeStatus{{Name: "demo-lab_data", Movable: true}}) {
		t.Fatalf("first move: apps %+v volumes %+v, want api with demo-lab_data", got.Apps, got.Volumes)
	}

	// The environment arrived here in an earlier move, which the target sealed, and changed since.
	const attempt = "00112233445566aa"
	sealed := state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: attempt, From: "10.0.0.9:7443", To: "10.0.0.1:7443",
		Since: time.Now(), Completion: []byte("sealed"), CompletionAttempt: attempt, CompletionFrom: "10.0.0.9:7443", CompletionTo: "10.0.0.1:7443"}
	if err := f.s.SetHandoffForTest(t.Context(), sealed); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: "legacy", Release: 999, Done: true}); err != nil {
		t.Fatal(err)
	}
	recordAppRelease(t, f.s, "r2", "api", volumeManifest("data:/data", "cache:/cache"))
	current, err := f.s.Applied(t.Context(), "api")
	if err != nil {
		t.Fatal(err)
	}
	got = handoffStatus(t, f)
	if got.Phase != string(state.HandoffArrived) || got.Side != string(state.HandoffTarget) || got.Attempt != attempt || !got.Completed {
		t.Fatalf("second move: row %+v, want the sealed arrival's facts", got)
	}
	if len(got.Apps) != 1 || got.Apps[0].Name != "api" || got.Apps[0].Release != current.ID {
		t.Fatalf("second move: apps %+v, want api at release %d", got.Apps, current.ID)
	}
	want := []api.HandoffVolumeStatus{{Name: "demo-lab_cache", Movable: true}, {Name: "demo-lab_data", Movable: true}}
	if !reflect.DeepEqual(got.Volumes, want) {
		t.Fatalf("second move: volumes %+v, want %+v", got.Volumes, want)
	}
}

// GET handoff lists every claimed volume Docker holds: those a park would record as movable, and those a move leaves where
// they are with their fixed reason (amendments A9-1, A9-2). The rule reads each volume, not the Compose files or the claims.
func TestHandoffStatusListsVolumesThatStay(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	mine := map[string]string{"kedgr.project": "demo", "kedgr.environment": "lab"}
	f.ctrl.Engine = moveInventoryEngine{
		volumes: map[string]bool{"demo-lab_data": true, "demo-lab_cache": true, "restored": true, "restored-bind": true, "team-shared": true},
		info: map[string]engine.VolumeInfo{
			// The image app's derived name, made by a Compose project: not the app's.
			"demo-lab_cache": {Driver: "local", Labels: map[string]string{"com.docker.compose.project": "demo-lab"}},
			"restored":       {Driver: "local", Labels: mine},
			"restored-bind":  {Driver: "local", Labels: mine, Options: map[string]string{"type": "none", "o": "bind", "device": "/srv/data"}},
		},
	}
	f.ctrl.Hosts = hostOf(f.ctrl.Engine)
	recordAppRelease(t, f.s, "r1", "api", volumeManifest("data:/data", "cache:/cache"))
	var claims []state.Claim
	for _, name := range []string{"restored", "restored-bind", "team-shared"} {
		claims = append(claims, state.Claim{Kind: state.ClaimVolume, Name: name})
	}
	if err := f.s.AddClaims(t.Context(), claims); err != nil {
		t.Fatal(err)
	}
	got := handoffStatus(t, f)
	want := []api.HandoffVolumeStatus{
		{Name: "demo-lab_cache", Reason: "created outside this environment"},
		{Name: "demo-lab_data", Movable: true},
		{Name: "restored", Movable: true},
		{Name: "restored-bind", Reason: "bind-backed"},
		{Name: "team-shared", Reason: "created outside this environment"},
	}
	if !reflect.DeepEqual(got.Volumes, want) {
		t.Fatalf("volumes\n got %+v\nwant %+v", got.Volumes, want)
	}
	// After the park the volumes that stay are still on this server, so they are still listed with their reasons, beside
	// the recorded ones (review S2-F23).
	if op := f.parkAndWait(); op.State != "succeeded" {
		t.Fatalf("park %+v, want it to succeed", op)
	}
	if got = handoffStatus(t, f); got.Phase != string(state.HandoffParked) || !reflect.DeepEqual(got.Volumes, want) {
		t.Fatalf("after the park: phase %s, volumes %+v, want %+v", got.Phase, got.Volumes, want)
	}
}

// A release deployed from a checkout with local changes while the environment was unprotected cannot start again once a
// clean deploy has protected the environment: a handoff start is a rollback to it, which Admit refuses through the
// local-changes rule. GET handoff says so before any park, with its fixed reason, so migrate refuses before it stops
// anything, and no move is recorded (council PB-F1). The ingress connector is recorded too, but kedgr deploy does not release
// it, so its reason names kedgr ingress apply.
func TestHandoffStatusRefusesALocalChangesReleaseOnAProtectedEnvironment(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	mie := moveInventoryEngine{}
	f.ctrl.Engine, f.ctrl.Hosts = mie, hostOf(mie)
	ctx := t.Context()
	record := func(id, app, manifestJSON string, modified, protected bool) {
		t.Helper()
		op, _, err := f.s.Admit(ctx, state.Admission{RequestID: id, ActorID: "ci", Kind: "deploy", App: app, Modified: modified, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		release := &state.Release{App: app, Modified: modified, Manifest: []byte(manifestJSON)}
		var settings *state.Settings
		if app != manifest.ConnectorAppName {
			settings = releaseSettings(t, manifestJSON)
		}
		if err = f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Protected: protected, Release: release, Settings: settings}); err != nil {
			t.Fatal(err)
		}
	}
	record("api-modified", "api", monitoredManifest(""), true, false)
	if got := handoffStatus(t, f); len(got.Apps) != 1 || !got.Apps[0].Startable {
		t.Fatalf("unprotected: apps %+v, want api startable", got.Apps)
	}
	record("ingress-modified", manifest.ConnectorAppName, `{"project":"demo","network":"demo","apps":{"ingress":{"kind":"image","image":"docker.io/cloudflare/cloudflared","roles":{"connector":{"replicas":1}},"env":{"secret":["TUNNEL_TOKEN"]}}}}`, true, false)
	record("worker-protected", "worker", `{"project":"demo","network":"demo","protected":true,"apps":{"worker":{"kind":"image","image":"ghcr.io/acme/worker","roles":{"web":{}}}}}`, false, true)
	got := handoffStatus(t, f)
	if len(got.Apps) != 3 {
		t.Fatalf("protected: apps %+v, want api, worker and the connector", got.Apps)
	}
	want := []api.HandoffAppStatus{
		{Name: "api", Release: got.Apps[0].Release, Reason: "the recorded release has local changes and the environment is protected: deploy the app from a clean checkout first"},
		{Name: "worker", Release: got.Apps[1].Release, Startable: true},
		{Name: manifest.ConnectorAppName, Release: got.Apps[2].Release, Reason: "the recorded ingress connector release has local changes and the environment is protected: run kedgr ingress apply from a clean checkout first"},
	}
	if got.Phase != "" || !reflect.DeepEqual(got.Apps, want) {
		t.Fatalf("protected: phase %q, apps\n got %+v\nwant %+v", got.Phase, got.Apps, want)
	}
	noHandoffRow(t, f.s)
	// The premise: what a start would admit, a rollback to that release, is refused for its local changes.
	rollback := deploy.Request{DeployRequest: api.DeployRequest{RequestID: "rollback-api", Kind: "rollback", App: "api", TargetRelease: got.Apps[0].Release}}
	if _, _, err := f.ctrl.Admit(ctx, deploy.Actor{ID: "admin", Admin: true}, rollback); err == nil || err.Error() != "the manifest has local changes: commit them first" {
		t.Fatalf("Admit of a rollback to the release with local changes: %v", err)
	}
}

// parkWith parks through the route under requestID and counts the phase changes the park reports to the runtime.
func (f *approvalFixture) parkWith(requestID string, changes *atomic.Int32) *httptest.ResponseRecorder {
	f.t.Helper()
	f.ctrl.HandoffChanged = func(context.Context) { changes.Add(1) }
	return f.call("POST", "/handoff/park", apAdminToken, `{"from":"10.0.0.1:7443","to":"10.0.0.2:7443","request_id":"`+requestID+`"}`)
}

// A request id that belongs to another operation is refused before the environment closes: no move is recorded and the
// workers are not stopped.
func TestParkRefusesAnotherRequestsID(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	recordAppRelease(t, f.s, "r1", "api", monitoredManifest(""))
	var changes atomic.Int32
	w := f.parkWith("r1-api", &changes)
	var got struct{ Code, Message string }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusConflict || got.Message != "the request id belongs to another request" {
		t.Fatalf("park = %d %s, want 409 for the deploy's request id", w.Code, w.Body)
	}
	noHandoffRow(t, f.s)
	if n := changes.Load(); n != 0 {
		t.Fatalf("the park reported %d phase changes, want none", n)
	}
}

// A park's request id is bound to its move. Resent during that move it answers the operation it admitted; resent after the
// move was given up, it is refused before a new move is recorded.
func TestParkRequestIDBelongsToItsMove(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	// The fixture's Docker cannot list containers, so the park fails and the move stays stopping.
	first := f.parkAndWait()
	var changes atomic.Int32
	w := f.parkWith("park-1", &changes)
	var accepted api.OperationAccepted
	if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != http.StatusAccepted || accepted.OperationID != first.ID {
		t.Fatalf("resent park = %d %s, want the first park %s", w.Code, w.Body, first.ID)
	}
	h, ok, err := f.s.Handoff(t.Context())
	if err != nil || !ok || h.Phase != state.HandoffStopping {
		t.Fatalf("handoff %+v %v %v, want stopping", h, ok, err)
	}
	// The environment has no app, so resuming ends the move.
	if w := f.call("POST", "/handoff/resume", apAdminToken, `{"attempt":"`+h.Attempt+`"}`); w.Code != http.StatusNoContent {
		t.Fatalf("resume = %d %s", w.Code, w.Body)
	}
	noHandoffRow(t, f.s)
	changes.Store(0)
	w = f.parkWith("park-1", &changes)
	var got struct{ Code, Message string }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusConflict || got.Message != "the request id belongs to another request" {
		t.Fatalf("park after the abort = %d %s, want 409 for the earlier move's request id", w.Code, w.Body)
	}
	noHandoffRow(t, f.s)
	if n := changes.Load(); n != 0 {
		t.Fatalf("the refused park reported %d phase changes, want none", n)
	}
	// Resent while a later move of the same addresses is stopping, it is not that move's park either.
	if w = f.parkWith("park-2", &changes); w.Code != http.StatusAccepted {
		t.Fatalf("second park = %d %s", w.Code, w.Body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := f.ctrl.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if w = f.parkWith("park-1", &changes); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the request id belongs to another request") {
		t.Fatalf("park-1 during the second move = %d %s, want 409", w.Code, w.Body)
	}
}

// A retry of a stopping move under a fresh request id names both of the move's addresses. One with another source is refused
// before anything is admitted, so no operation binds that source to the move (review F21).
func TestParkRetryWithAnotherSourceAdmitsNothing(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	// The fixture's Docker cannot list containers, so the park fails and the move stays stopping.
	f.parkAndWait()
	before, ok, err := f.s.Handoff(t.Context())
	if err != nil || !ok || before.Phase != state.HandoffStopping {
		t.Fatalf("handoff %+v %v %v, want stopping", before, ok, err)
	}
	w := f.call("POST", "/handoff/park", apAdminToken, `{"from":"10.0.0.3:7443","to":"10.0.0.2:7443","request_id":"park-2"}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("park from another source = %d %s, want 409", w.Code, w.Body)
	}
	if op, err := f.s.OperationForRequest(t.Context(), "park-2"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("operation for the refused park = %+v, %v, want none", op, err)
	}
	if after, ok, err := f.s.Handoff(t.Context()); err != nil || !ok || !reflect.DeepEqual(after, before) {
		t.Fatalf("handoff after the refusal = %+v %v %v, want %+v", after, ok, err, before)
	}
}

// A runtime that boots with its environment parked still cleans up after the process before it: it removes the backup
// helper container that process left and records its interrupted backup as failed. The service workers stay stopped.
func TestParkedBootCleansUpTheLastProcess(t *testing.T) {
	sh, c := runtimeConfig(t)
	r, err := OpenRuntime(sh, c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	s := r.deployment.Store
	// The backup started before the move: a parked environment admits none.
	if _, err := s.StartBackup(ctx, state.BackupRun{Backup: "nightly", App: "api", Volume: "data", Destination: "s3", ObjectKey: "nightly/1",
		Trigger: "manual", Started: time.Now()}); err != nil {
		r.Close()
		t.Fatal(err)
	}
	if err := s.SetHandoffForTest(ctx, state.Handoff{Phase: state.HandoffParked, Side: state.HandoffSource, Attempt: "00112233445566ff",
		From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}); err != nil {
		r.Close()
		t.Fatal(err)
	}
	docker := newFakeArchiveEngine()
	docker.inventory = []engine.InventoryContainer{
		{ID: "left-archive", State: "running", Labels: map[string]string{"kedgr.project": "demo", "kedgr.environment": "lab", "kedgr.helper": "archive"}},
	}
	r.backups.agent.Engine = docker
	useServers(r.deployment, map[string]*fakeArchiveEngine{"a": docker}, nil)
	if err := r.Start(context.Background()); err != nil {
		r.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { closedRuntime(t, r) })
	docker.mu.Lock()
	removed := slices.Clone(docker.removedC)
	docker.mu.Unlock()
	if !slices.Equal(removed, []string{"left-archive"}) {
		t.Fatalf("removed containers %v, want the leftover archive helper", removed)
	}
	runs, err := s.BackupRuns(ctx, "nightly", 10)
	if err != nil || len(runs) != 1 || runs[0].Status != "failed" || runs[0].Detail != state.AbandonedBackupDetail {
		t.Fatalf("backup runs %+v %v, want the interrupted run failed", runs, err)
	}
	r.service.mu.Lock()
	running := r.service.cancel != nil
	r.service.mu.Unlock()
	if running {
		t.Fatal("the service workers run while the environment is parked")
	}
}

// POST handoff/apps/{app}/start admits a handoff start of the app's target release and answers at once with the operation,
// which records the request id; a body without request_id, with an unknown key, or for another attempt is refused, and
// only an admin token may ask (plan-39 A6-6, A8-3, A8-11).
func TestHandoffStartRoute(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	const attempt = "00112233445566ff"
	recordAppRelease(t, f.s, "seed", "api", monitoredManifest(""))
	rel, err := f.s.Applied(t.Context(), "api")
	if err != nil {
		t.Fatal(err)
	}
	row := state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: attempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: "api", Release: rel.ID, Digest: rel.Digest, Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	body := func(attempt, id string) string {
		return `{"attempt":"` + attempt + `","release_id":` + strconv.FormatInt(rel.ID, 10) + `,"request_id":"` + id + `"}`
	}
	for _, tc := range []struct {
		name, token, body string
		status            int
		text              string
	}{
		{"no request id", apAdminToken, `{"attempt":"` + attempt + `","release_id":` + strconv.FormatInt(rel.ID, 10) + `}`, http.StatusBadRequest, "invalid request id"},
		{"an unknown key", apAdminToken, `{"attempt":"` + attempt + `","release_id":1,"request_id":"start-1","extra":1}`, http.StatusBadRequest, "invalid request"},
		{"a deploy token", apDeployToken, body(attempt, "start-1"), http.StatusForbidden, ""},
		{"another attempt", apAdminToken, body("ffeeddccbbaa9988", "start-1"), http.StatusConflict, "the move is not starting its apps here"},
	} {
		if w := f.call("POST", "/handoff/apps/api/start", tc.token, tc.body); w.Code != tc.status || !strings.Contains(w.Body.String(), tc.text) {
			t.Fatalf("%s = %d %s, want %d %q", tc.name, w.Code, w.Body, tc.status, tc.text)
		}
	}
	f.noOperation()
	w := f.call("POST", "/handoff/apps/api/start", apAdminToken, body(attempt, "start-1"))
	var accepted api.OperationAccepted
	if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != http.StatusAccepted {
		t.Fatalf("start = %d %s", w.Code, w.Body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := f.ctrl.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if op, err := f.s.Operation(ctx, accepted.OperationID); err != nil || op.Kind != "handoff_start" || op.RequestID != "start-1" || op.App != "api" {
		t.Fatalf("start operation %+v %v, want a handoff_start of api with its request id", op, err)
	}
}

// serviceListEngine is planEngine with the cluster's services, the one Docker read a reset of an unbound app makes. Any
// other call panics.
type serviceListEngine struct {
	planEngine
	services []engine.InventoryService
	err      error
	listed   func() // when set, runs after a listing is read
	lists    int
}

func (e *serviceListEngine) InventoryServices(context.Context) ([]engine.InventoryService, error) {
	e.lists++
	if e.listed != nil {
		e.listed()
	}
	return e.services, e.err
}

// labeledService is a service Kedgr created for app of project and environment.
func labeledService(project, environment, app string) engine.InventoryService {
	return engine.InventoryService{ID: "svc-" + project + "-" + environment + "-" + app,
		Spec: json.RawMessage(`{"Name":"web","Labels":{"kedgr.project":"` + project + `","kedgr.environment":"` + environment + `","kedgr.app":"` + app + `","kedgr.role":"web"}}`)}
}

// POST handoff/apps/{app}/done and .../reset answer the controller's refusals with 409 and its fixed text; a reset of a
// done app whose workload is proven gone succeeds, and only an admin token may ask (plan-39 R5-1, R5-2, #763).
func TestHandoffDoneAndResetRoutes(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	docker := &serviceListEngine{}
	f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
	const attempt = "00112233445566ff"
	recordAppRelease(t, f.s, "seed", "api", monitoredManifest(""))
	rel, err := f.s.Applied(t.Context(), "api")
	if err != nil {
		t.Fatal(err)
	}
	row := state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: attempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	app := state.HandoffApp{Name: "api", Release: rel.ID, Digest: rel.Digest, Since: time.Now().Add(-time.Hour)}
	if err := f.s.SetHandoffAppForTest(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	attemptBody := `{"attempt":"` + attempt + `"}`
	for _, tc := range []struct {
		name, path, token, body string
		status                  int
		text                    string
	}{
		{"confirm a stopped app", "/handoff/apps/api/done", apAdminToken, `{"attempt":"` + attempt + `","operation":""}`, http.StatusConflict, "an app of the environment is not running on this server"},
		{"done with another operation", "/handoff/apps/api/done", apAdminToken, `{"attempt":"` + attempt + `","operation":"00000000000000000000000000000000"}`, http.StatusConflict, "the operation did not start the app from its recorded release"},
		{"done with an unknown key", "/handoff/apps/api/done", apAdminToken, `{"attempt":"` + attempt + `","operation":"","extra":1}`, http.StatusBadRequest, "invalid request"},
		{"done with a deploy token", "/handoff/apps/api/done", apDeployToken, `{"attempt":"` + attempt + `","operation":""}`, http.StatusForbidden, ""},
		{"reset an app not done", "/handoff/apps/api/reset", apAdminToken, attemptBody, http.StatusConflict, "the app is not marked done"},
		{"reset for another attempt", "/handoff/apps/api/reset", apAdminToken, `{"attempt":"ffeeddccbbaa9988"}`, http.StatusConflict, "the move is not starting its apps here"},
	} {
		if w := f.call("POST", tc.path, tc.token, tc.body); w.Code != tc.status || !strings.Contains(w.Body.String(), tc.text) {
			t.Fatalf("%s = %d %s, want %d %q", tc.name, w.Code, w.Body, tc.status, tc.text)
		}
	}
	if docker.lists != 0 {
		t.Fatalf("%d service listings before any app was done, want none", docker.lists)
	}

	recorded := func(t *testing.T) state.HandoffApp {
		t.Helper()
		apps, err := f.s.HandoffApps(t.Context())
		if err != nil || len(apps) != 1 {
			t.Fatalf("apps %+v %v, want api", apps, err)
		}
		return apps[0]
	}
	// done marks api done again, as its own restart, and makes services and err the next answers of Docker.
	done := func(t *testing.T, services []engine.InventoryService, err error) state.HandoffApp {
		t.Helper()
		app.Done, app.Restarted = true, true
		if err := f.s.SetHandoffAppForTest(t.Context(), app); err != nil {
			t.Fatal(err)
		}
		docker.services, docker.err, docker.listed, docker.lists = services, err, nil, 0
		return recorded(t)
	}
	reset := func(ctx context.Context) *httptest.ResponseRecorder {
		return f.callWithContext(ctx, "POST", "/handoff/apps/api/reset", apAdminToken, attemptBody)
	}
	// api has no service bound. Its missing bindings prove nothing: only a complete list without its service does.
	for _, tc := range []struct {
		name     string
		services []engine.InventoryService
		err      error
	}{
		{"its service still exists", []engine.InventoryService{labeledService("demo", "lab", "api")}, nil},
		{"the service inventory fails", nil, errors.New("private service diagnostic")},
	} {
		t.Run("refused when "+tc.name, func(t *testing.T) {
			before := done(t, tc.services, tc.err)
			w := reset(t.Context())
			want := "the app isn't ready on the new server, or its state couldn't be read; fix the cause, or remove all services of an image app or all containers of a Compose app there, keep the volumes, then run kedgr migrate again"
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), want) || strings.Contains(w.Body.String(), "the app is running") || strings.Contains(w.Body.String(), "private") {
				t.Errorf("reset = %d %s, want 409 %q and no private text", w.Code, w.Body, want)
			}
			if docker.lists != 1 {
				t.Errorf("%d service listings, want 1", docker.lists)
			}
			if after := recorded(t); !reflect.DeepEqual(after, before) {
				t.Errorf("app %+v, want it unchanged: %+v", after, before)
			}
		})
	}
	for _, tc := range []struct {
		name     string
		services []engine.InventoryService
	}{
		{"no service", []engine.InventoryService{}},
		{"another project's service", []engine.InventoryService{labeledService("other", "lab", "api")}},
		{"another environment's service", []engine.InventoryService{labeledService("demo", "other", "api")}},
		{"another app's service", []engine.InventoryService{labeledService("demo", "lab", "other")}},
	} {
		t.Run("allowed with "+tc.name, func(t *testing.T) {
			before := done(t, tc.services, nil)
			if _, found, err := f.s.LatestOperation(t.Context(), "api", "deploy", before.StartMark); err != nil || !found {
				t.Fatalf("no operation after the first start mark (%v): the reset has nothing to advance past", err)
			}
			if w := reset(t.Context()); w.Code != http.StatusNoContent {
				t.Fatalf("reset = %d %s, want 204", w.Code, w.Body)
			}
			after := recorded(t)
			if after.Done || after.Restarted || !after.Since.After(before.Since) {
				t.Errorf("app %+v, want neither done nor restarted, since a later time than %v", after, before.Since)
			}
			if op, found, err := f.s.LatestOperation(t.Context(), "api", "deploy", after.StartMark); err != nil || found {
				t.Errorf("operation %+v %v is after the new start mark, want none", op, err)
			}
			if w := reset(t.Context()); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the app is not marked done") {
				t.Errorf("second reset = %d %s, want 409", w.Code, w.Body)
			}
			if docker.lists != 1 {
				t.Errorf("%d service listings, want 1: the second reset needs none", docker.lists)
			}
		})
	}
	t.Run("interrupted before it is recorded, then retried", func(t *testing.T) {
		before := done(t, []engine.InventoryService{}, nil)
		ctx, cancel := context.WithCancel(t.Context())
		docker.listed = cancel
		if w := reset(ctx); w.Code == http.StatusNoContent {
			t.Errorf("interrupted reset = %d, want a refusal", w.Code)
		}
		if after := recorded(t); !reflect.DeepEqual(after, before) {
			t.Errorf("app %+v, want it unchanged: %+v", after, before)
		}
		docker.listed = nil
		if w := reset(t.Context()); w.Code != http.StatusNoContent || recorded(t).Done {
			t.Errorf("retry = %d %s, want 204 and the mark cleared", w.Code, w.Body)
		}
	})
}

// countingCompose records each Compose command and fails it, as if the project were gone.
type countingCompose struct {
	mu   sync.Mutex
	runs []string
}

func (c *countingCompose) Run(_ context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runs = append(c.runs, r.Args()[0])
	return nil, nil, errors.New("compose exited with status 1")
}

func (c *countingCompose) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.runs)
}

// composeListing is the plan engine with a Compose project that has no container.
type composeListing struct{ planEngine }

func (composeListing) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	return nil, nil
}

// A plain GET handoff on an arrived target runs no Compose command: Running stays false and Reconcile empty, while Target
// names the release a start runs. ?running=1 checks the workloads, running Compose; any other query answers 400 (plan-39
// n1, A6-5).
func TestHandoffStatusComputesRunningOnlyWhenAsked(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	compose := &countingCompose{}
	f.ctrl.Engine, f.ctrl.Hosts, f.ctrl.Compose = composeListing{}, hostOf(composeListing{}), compose
	const raw = `{"project":"demo","network":"demo","apps":{"db":{"kind":"compose","file":"compose.yaml"}}}`
	recordAppRelease(t, f.s, "seed", "db", raw)
	rel, err := f.s.Applied(t.Context(), "db")
	if err != nil {
		t.Fatal(err)
	}
	row := state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: "00112233445566ff", From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	pins := map[string]string{"database": "ghcr.io/acme/db@sha256:" + strings.Repeat("1", 64)}
	if err := f.s.SetHandoffAppForTest(t.Context(), state.HandoffApp{Name: "db", Release: rel.ID, Digest: rel.Digest, Compose: true, Pins: pins, Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	got := handoffStatus(t, f)
	if len(got.Apps) != 1 || got.Apps[0].Running || got.Apps[0].Reconcile != "" || got.Apps[0].Target != rel.ID {
		t.Fatalf("plain GET apps %+v, want db with target %d and nothing computed", got.Apps, rel.ID)
	}
	if n := compose.count(); n != 0 {
		t.Fatalf("a plain GET handoff ran %d Compose commands", n)
	}
	w := f.call("GET", "/handoff?running=1", apAdminToken, "")
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || len(got.Apps) != 1 || got.Apps[0].Running {
		t.Fatalf("GET handoff?running=1 = %d %s, want db not running", w.Code, w.Body)
	}
	if compose.count() == 0 {
		t.Fatal("GET handoff?running=1 checked no workload")
	}
	for _, q := range []string{"running=0", "running=1&running=1", "other=1", "running=1&other=1", "running", "running=1&extra=%zz", "running=1&%zz", "running=%zz", "running=1;x=1"} {
		if w := f.call("GET", "/handoff?"+q, apAdminToken, ""); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid request") {
			t.Fatalf("GET handoff?%s = %d %s, want 400", q, w.Code, w.Body)
		}
	}
}

// POST handoff/seal stores an arrived target's seal once its apps are done and running, GET handoff/completion returns
// only what is stored, and POST handoff/complete stores that seal on the source of the same attempt (plan-39 A6-6, A8-6,
// A8-12, N39-7). One store plays both sides here: it holds the key both would share.
func TestSealCompletionAndCompleteRoutes(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	const attempt = "00112233445566ff"
	row := state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: attempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	body := `{"attempt":"` + attempt + `"}`
	if w := f.call("GET", "/handoff/completion", apAdminToken, ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the move holds no seal here") {
		t.Fatalf("completion before the seal = %d %s", w.Code, w.Body)
	}
	if w := f.call("POST", "/handoff/seal", apDeployToken, body); w.Code != http.StatusForbidden {
		t.Fatalf("seal with a deploy token = %d %s", w.Code, w.Body)
	}
	// The move records no app here, so every app is done.
	w := f.call("POST", "/handoff/seal", apAdminToken, body)
	var sealed api.HandoffSealed
	if err := json.Unmarshal(w.Body.Bytes(), &sealed); err != nil || w.Code != http.StatusOK || len(sealed.Seal) == 0 {
		t.Fatalf("seal = %d %s", w.Code, w.Body)
	}
	w = f.call("GET", "/handoff/completion", apAdminToken, "")
	var stored api.HandoffSealed
	if err := json.Unmarshal(w.Body.Bytes(), &stored); err != nil || w.Code != http.StatusOK || string(stored.Seal) != string(sealed.Seal) {
		t.Fatalf("completion = %d %s, want the stored seal", w.Code, w.Body)
	}
	if got := handoffStatus(t, f); !got.Completed {
		t.Fatal("GET handoff does not report the stored seal")
	}

	source := row
	source.Side, source.Phase = state.HandoffSource, state.HandoffMoved
	if err := f.s.SetHandoffForTest(t.Context(), source); err != nil {
		t.Fatal(err)
	}
	complete := `{"attempt":"` + attempt + `","completion":"` + base64.StdEncoding.EncodeToString(sealed.Seal) + `"}`
	if w := f.call("POST", "/handoff/complete", apAdminToken, `{"attempt":"`+attempt+`","completion":"AAAA"}`); w.Code != http.StatusConflict {
		t.Fatalf("complete with a forged seal = %d %s", w.Code, w.Body)
	}
	if w := f.call("POST", "/handoff/complete", apAdminToken, complete); w.Code != http.StatusNoContent {
		t.Fatalf("complete = %d %s", w.Code, w.Body)
	}
	if h, _, err := f.s.Handoff(t.Context()); err != nil || !h.Completed() {
		t.Fatalf("source row %+v %v, want the completion stored", h, err)
	}
}

// The fence through the routes, with one store playing both sides: GET handoff/inventory seals what a parked target holds,
// POST handoff/retire turns it into the source's receipt, and POST handoff/activate lets the target take over with it.
// A retire without a valid inventory, or on a target, and an activate with anything but the source's receipt are refused,
// and a refused retire leaves the source parked, so the move can still be given up (plan-39 C39-1, N39-4).
func TestFenceRoutes(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	const attempt = "00112233445566ff"
	sha := strings.Repeat("a", 64)
	target := state.Handoff{Phase: state.HandoffParked, Side: state.HandoffTarget, Attempt: attempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now(), SnapshotSHA256: sha}
	source := target
	source.Side, source.SnapshotSHA256 = state.HandoffSource, ""
	setRow := func(h state.Handoff) {
		t.Helper()
		if err := f.s.SetHandoffForTest(t.Context(), h); err != nil {
			t.Fatal(err)
		}
	}
	sealedBody := func(w *httptest.ResponseRecorder) []byte {
		t.Helper()
		var got api.HandoffSealed
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || len(got.Seal) == 0 {
			t.Fatalf("= %d %s, want a seal", w.Code, w.Body)
		}
		return got.Seal
	}
	fenceBody := func(key string, seal []byte) string {
		return `{"attempt":"` + attempt + `","` + key + `":"` + base64.StdEncoding.EncodeToString(seal) + `"}`
	}

	setRow(source)
	if w := f.call("GET", "/handoff/inventory", apAdminToken, ""); w.Code != http.StatusConflict {
		t.Fatalf("inventory on a source = %d %s", w.Code, w.Body)
	}
	if w := f.call("POST", "/handoff/retire", apAdminToken, fenceBody("inventory", []byte("forged"))); w.Code != http.StatusConflict {
		t.Fatalf("retire with a forged inventory = %d %s", w.Code, w.Body)
	}
	if h, _, err := f.s.Handoff(t.Context()); err != nil || h.Phase != state.HandoffParked {
		t.Fatalf("source %+v %v, want it still parked", h, err)
	}

	setRow(target)
	// What an install that replaced a parked copy of an earlier attempt keeps beside state.db (handoff-swap), the part a cut
	// copy leaves, and a next-* upload an abandoned attempt left: only an activation removes them (council PB-F4).
	discarded := []string{"state.db.discarded-00112233445566aa", "state.db.discarded-00112233445566bb.part"}
	nextBase := "state.db.next-00112233445566cc"
	next := []string{nextBase, nextBase + "-wal", nextBase + "-shm", nextBase + "-journal"}
	for _, name := range append(discarded, next...) {
		if err := os.WriteFile(filepath.Join(f.dir, name), []byte("an earlier attempt's state"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"state.db", "state.db-wal", "key"} {
		if _, err := os.Lstat(filepath.Join(f.dir, name)); err != nil {
			t.Fatalf("before activation %s: %v", name, err)
		}
	}
	inventory := sealedBody(f.call("GET", "/handoff/inventory", apAdminToken, ""))
	if w := f.call("POST", "/handoff/retire", apAdminToken, fenceBody("inventory", inventory)); w.Code != http.StatusConflict {
		t.Fatalf("retire on a target = %d %s", w.Code, w.Body)
	}
	if w := f.call("POST", "/handoff/activate", apAdminToken, fenceBody("receipt", inventory)); w.Code != http.StatusConflict {
		t.Fatalf("activate with the target's own inventory = %d %s", w.Code, w.Body)
	}
	for _, name := range append(discarded, next...) {
		if _, err := os.Lstat(filepath.Join(f.dir, name)); err != nil {
			t.Fatalf("a refused activation removed %s: %v", name, err)
		}
	}

	setRow(source)
	if err := f.s.RecordExport(t.Context(), attempt, state.HandoffExport{Kind: "state", SHA256: sha, Size: 1}); err != nil {
		t.Fatal(err)
	}
	receipt := sealedBody(f.call("POST", "/handoff/retire", apAdminToken, fenceBody("inventory", inventory)))
	if h, _, err := f.s.Handoff(t.Context()); err != nil || h.Phase != state.HandoffMoved {
		t.Fatalf("source %+v %v, want it moved", h, err)
	}

	setRow(target)
	if w := f.call("POST", "/handoff/activate", apAdminToken, fenceBody("receipt", receipt)); w.Code != http.StatusNoContent {
		t.Fatalf("activate = %d %s", w.Code, w.Body)
	}
	if h, _, err := f.s.Handoff(t.Context()); err != nil || h.Phase != state.HandoffArrived {
		t.Fatalf("target %+v %v, want it arrived", h, err)
	}
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	keptLive := slices.Contains(left, "state.db") && slices.Contains(left, "state.db-wal") && slices.Contains(left, "key")
	removed := !slices.ContainsFunc(left, func(n string) bool {
		return strings.HasPrefix(n, "state.db.discarded-") || strings.HasPrefix(n, "state.db.next-")
	})
	if !keptLive || !removed {
		t.Fatalf("state directory after the activation: %q, want state.db, state.db-wal and key kept and no discarded or next copy", left)
	}
}

// A retire refused for want of an inventory leaves the source parked, and the move can be given up (plan-39 N39-4).
func TestDirectRetireBeforeTargetReady(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	const attempt = "00112233445566ff"
	row := state.Handoff{Phase: state.HandoffParked, Side: state.HandoffSource, Attempt: attempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	if w := f.call("POST", "/handoff/retire", apAdminToken, `{"attempt":"`+attempt+`"}`); w.Code != http.StatusConflict {
		t.Fatalf("retire without an inventory = %d %s", w.Code, w.Body)
	}
	if w := f.call("POST", "/handoff/resume", apAdminToken, `{"attempt":"`+attempt+`"}`); w.Code != http.StatusNoContent {
		t.Fatalf("resume = %d %s", w.Code, w.Body)
	}
}

// POST handoff/purge refuses a source that holds no completion with its fixed text, and clears one that does once its
// volumes are dealt with: here it recorded none (plan-39 N39-7).
func TestPurgeRoute(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	const attempt = "00112233445566ff"
	row := state.Handoff{Phase: state.HandoffMoved, Side: state.HandoffSource, Attempt: attempt, From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now()}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	body := `{"attempt":"` + attempt + `"}`
	if w := f.call("POST", "/handoff/purge", apAdminToken, body); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the move holds no completion here") {
		t.Fatalf("purge without a completion = %d %s", w.Code, w.Body)
	}
	row.Completion, row.CompletionAttempt, row.CompletionFrom, row.CompletionTo = []byte("sealed"), row.Attempt, row.From, row.To
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	f.ctrl.Engine = moveInventoryEngine{}
	if w := f.call("POST", "/handoff/purge", apAdminToken, body); w.Code != http.StatusNoContent {
		t.Fatalf("purge = %d %s", w.Code, w.Body)
	}
	if h, _, err := f.s.Handoff(t.Context()); err != nil || h.Phase != state.HandoffCleared {
		t.Fatalf("source %+v %v, want it cleared", h, err)
	}
}

// purgeVolumes is the Docker of a moved source. Its remove and inspect, when set, run before the call they name, and their
// error is the call's answer.
type purgeVolumes struct {
	transferEngine
	remove, inspect func(context.Context) error
}

func (e *purgeVolumes) RemoveVolume(ctx context.Context, name string) error {
	if e.remove != nil {
		if err := e.remove(ctx); err != nil {
			return err
		}
	}
	return e.transferEngine.RemoveVolume(ctx, name)
}

func (e *purgeVolumes) InspectVolume(ctx context.Context, name string) (engine.VolumeInfo, error) {
	if e.inspect != nil {
		if err := e.inspect(ctx); err != nil {
			return engine.VolumeInfo{}, err
		}
	}
	return e.transferEngine.InspectVolume(ctx, name)
}

func (e *purgeVolumes) ProjectVolumes(ctx context.Context, project string) ([]string, error) {
	return moveInventoryEngine{}.ProjectVolumes(ctx, project)
}

func (e *purgeVolumes) ComposeContainers(ctx context.Context, project string) ([]engine.ComposeContainer, error) {
	return moveInventoryEngine{}.ComposeContainers(ctx, project)
}

const purgeBody = `{"attempt":"00112233445566ff"}`

// newPurgeRoute is a moved source that holds the new server's completion and the one volume the move copied.
func newPurgeRoute(t *testing.T) (*approvalFixture, *purgeVolumes) {
	t.Helper()
	f := newApprovalFixture(t, false, nil)
	if err := f.s.AddClaims(t.Context(), []state.Claim{{Kind: state.ClaimVolume, Name: movedVolume}}); err != nil {
		t.Fatal(err)
	}
	row := state.Handoff{Phase: state.HandoffMoved, Side: state.HandoffSource, Attempt: "00112233445566ff", From: "10.0.0.1:7443", To: "10.0.0.2:7443", Since: time.Now(),
		Completion: []byte("sealed"), CompletionAttempt: "00112233445566ff", CompletionFrom: "10.0.0.1:7443", CompletionTo: "10.0.0.2:7443"}
	if err := f.s.SetHandoffForTest(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetHandoffVolumeForTest(t.Context(), state.HandoffVolume{Name: movedVolume, Labels: movedLabels, Created: movedCreated}); err != nil {
		t.Fatal(err)
	}
	docker := newHandoffDocker()
	docker.put(movedVolume, movedPayload, movedLabels)
	e := &purgeVolumes{transferEngine: transferEngine{docker: docker}}
	f.ctrl.Engine, f.ctrl.Hosts = e, hostOf(e)
	return f, e
}

// purgeEnded waits for the worker of the purge id and checks that it succeeded, removed the volume and cleared the move.
func (f *approvalFixture) purgeEnded(id string, docker *handoffDocker) {
	f.t.Helper()
	if err := f.ctrl.Drain(context.Background()); err != nil {
		f.t.Fatal(err)
	}
	if op, err := f.s.Operation(context.Background(), id); err != nil || op.Kind != "handoff_purge" || op.State != "succeeded" {
		f.t.Fatalf("operation %+v %v, want a succeeded handoff_purge", op, err)
	}
	if _, held := docker.volume(movedVolume); held {
		f.t.Fatal("the purge left the volume")
	}
	if h, _, err := f.s.Handoff(context.Background()); err != nil || h.Phase != state.HandoffCleared {
		f.t.Fatalf("source %+v %v, want it cleared", h, err)
	}
}

// POST handoff/purge waits ten seconds for its operation: a purge that ends by then answers as it always did, 204 or its
// refusal, and a longer one answers 202 with the operation, which goes on when the request ends (#462).
func TestPurgeRouteAnswersForItsOperation(t *testing.T) {
	t.Run("ends in time", func(t *testing.T) {
		f, e := newPurgeRoute(t)
		e.docker.removeDelay = 9 * time.Second
		synctest.Test(t, func(t *testing.T) {
			if w := f.call("POST", "/handoff/purge", apAdminToken, purgeBody); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
				t.Fatalf("purge = %d %s, want 204", w.Code, w.Body)
			}
			ops, err := f.s.EnvironmentHistory(t.Context())
			if err != nil || len(ops) != 1 {
				t.Fatalf("operations %+v %v, want the purge", ops, err)
			}
			f.purgeEnded(ops[0].OperationID, e.docker)
		})
	})
	t.Run("fails in time", func(t *testing.T) {
		f, e := newPurgeRoute(t)
		e.remove = func(context.Context) error { return errors.New("private docker detail") }
		synctest.Test(t, func(t *testing.T) {
			w := f.call("POST", "/handoff/purge", apAdminToken, purgeBody)
			var got struct{ Code, Message string }
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusBadRequest || got.Code != string(api.CodeOperationFailed) ||
				got.Message != "a volume of the moved copy could not be removed: run kedgr migrate --cleanup again" {
				t.Fatalf("purge = %d %s, want the volume's refusal", w.Code, w.Body)
			}
			ops, err := f.s.EnvironmentHistory(t.Context())
			if err != nil || len(ops) != 1 || ops[0].Kind != "handoff_purge" || ops[0].State != "failed" {
				t.Fatalf("operations %+v %v, want one failed handoff_purge", ops, err)
			}
		})
	})
	for _, tc := range []struct {
		name     string
		leaves   time.Duration // when the client goes away
		answered time.Duration
	}{
		{"takes longer", time.Hour, 10 * time.Second},
		{"the client goes away", 3 * time.Second, 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, e := newPurgeRoute(t)
			e.docker.removeDelay = 90 * time.Second
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), tc.leaves)
				defer cancel()
				start := time.Now()
				w := f.callWithContext(ctx, "POST", "/handoff/purge", apAdminToken, purgeBody)
				var accepted api.OperationAccepted
				if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != http.StatusAccepted || time.Since(start) != tc.answered {
					t.Fatalf("purge = %d %s after %v, want 202 after %v", w.Code, w.Body, time.Since(start), tc.answered)
				}
				active, err := f.s.Active(t.Context())
				if err != nil || active.ID != accepted.OperationID || accepted.EventsURL != "/v1/projects/demo/environments/lab/operations/"+active.ID+"/events" {
					t.Fatalf("accepted %+v, active %+v %v", accepted, active, err)
				}
				f.purgeEnded(active.ID, e.docker)
			})
		})
	}
	t.Run("the operation cannot be read", func(t *testing.T) {
		f, e := newPurgeRoute(t)
		e.remove = func(context.Context) error { return f.s.Close() }
		synctest.Test(t, func(t *testing.T) {
			if w := f.call("POST", "/handoff/purge", apAdminToken, purgeBody); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "state unavailable") {
				t.Fatalf("purge = %d %s, want 503", w.Code, w.Body)
			}
			if err := f.ctrl.Drain(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	})
}

// Docker keeps an inspect of a volume waiting while it deletes that volume. GET handoff, which a cleanup run again reads
// first, then says that the purge still runs. A volume that cannot be read for any other reason keeps its own answer.
func TestHandoffStatusNamesARunningPurge(t *testing.T) {
	const running = "an earlier purge of the moved volumes is still running: run kedgr migrate --cleanup again when it has finished"
	f, e := newPurgeRoute(t)
	status := func(t *testing.T) (int, string) {
		t.Helper()
		w := f.call("GET", "/handoff", apAdminToken, "")
		var got struct{ Message string }
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("GET handoff = %d %s", w.Code, w.Body)
		}
		return w.Code, got.Message
	}
	synctest.Test(t, func(t *testing.T) {
		name := make(chan struct{}, 1) // Docker's lock on the volume's name
		e.remove = func(ctx context.Context) error {
			name <- struct{}{}
			defer func() { <-name }()
			<-time.After(90 * time.Second)
			return nil
		}
		blocked := func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			select {
			case name <- struct{}{}:
				<-name
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		var reads atomic.Bool
		e.inspect = func(ctx context.Context) error {
			if reads.Load() {
				return nil
			}
			return blocked(ctx)
		}
		w := f.call("POST", "/handoff/purge", apAdminToken, purgeBody)
		var accepted api.OperationAccepted
		if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != http.StatusAccepted {
			t.Fatalf("purge = %d %s", w.Code, w.Body)
		}
		start := time.Now()
		if code, message := status(t); code != http.StatusConflict || message != running || time.Since(start) != 5*time.Second {
			t.Fatalf("GET handoff during the removal = %d %q after %v, want 409 %q once the inspect gives up", code, message, time.Since(start), running)
		}
		if w := f.call("POST", "/handoff/purge", apAdminToken, purgeBody); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), running) {
			t.Fatalf("a second purge = %d %s, want 409 %q", w.Code, w.Body, running)
		}
		// An inspect that Docker answers leaves the status as it is.
		reads.Store(true)
		if code, message := status(t); code != http.StatusOK {
			t.Fatalf("GET handoff with a readable volume = %d %q", code, message)
		}
		reads.Store(false)
		f.purgeEnded(accepted.OperationID, e.docker)
	})
	e.inspect = func(context.Context) error { return context.DeadlineExceeded }
	if code, message := status(t); code != http.StatusServiceUnavailable || message != "the volumes could not be read" {
		t.Fatalf("GET handoff with no purge = %d %q", code, message)
	}
	if _, _, err := f.s.Admit(t.Context(), state.Admission{RequestID: "park", ActorID: "admin", Kind: "park", PublicRequest: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if code, message := status(t); code != http.StatusServiceUnavailable || message != "the volumes could not be read" {
		t.Fatalf("GET handoff during another operation = %d %q", code, message)
	}
}

// GET handoff reports PinsChecked and, for each app whose target release pins placement.server or placement.labels,
// the pinned server names and per-role label requirements.
func TestHandoffStatusReportsPlacementServers(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	mie := moveInventoryEngine{}
	f.ctrl.Engine, f.ctrl.Hosts = mie, hostOf(mie)
	recordAppRelease(t, f.s, "r1", "pinned", `{"project":"demo","network":"demo","servers":{"raspberrypi":{"ssh":"ops@raspberrypi","address":"10.0.0.1"}},"apps":{"pinned":{"kind":"image","image":"ghcr.io/acme/pinned","placement":{"server":"raspberrypi"},"roles":{"web":{}}}}}`)
	recordAppRelease(t, f.s, "r2", "labelled", `{"project":"demo","network":"demo","apps":{"labelled":{"kind":"image","image":"ghcr.io/acme/labelled","roles":{"api":{"placement":{"labels":{"tier":"api"}}}}}}}`)
	recordAppRelease(t, f.s, "r3", "plain", `{"project":"demo","network":"demo","apps":{"plain":{"kind":"image","image":"ghcr.io/acme/plain","roles":{"web":{}}}}}`)
	got := handoffStatus(t, f)
	if !got.PinsChecked {
		t.Fatalf("PinsChecked = false, want true")
	}
	byName := map[string]api.HandoffAppStatus{}
	for _, a := range got.Apps {
		byName[a.Name] = a
	}
	if !slices.Equal(byName["pinned"].Servers, []string{"raspberrypi"}) || len(byName["plain"].Servers) != 0 || len(byName["plain"].Labels) != 0 {
		t.Fatalf("apps = %+v", byName)
	}
	wantLabels := []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
	if !reflect.DeepEqual(byName["labelled"].Labels, wantLabels) {
		t.Fatalf("labelled.Labels = %+v, want %+v", byName["labelled"].Labels, wantLabels)
	}
}
