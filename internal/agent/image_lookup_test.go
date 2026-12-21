package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/registrycheck"
	"kedgr/internal/state"
)

func TestImageLookupRequiresHumanAdminBeforeOutbound(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"name":"acme/api","tags":["v1"]}`))
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	public := strings.Replace(apManifestSource, "ghcr.io/acme/api", host+"/acme/api", 1)
	private := strings.Replace(public, `"network":"overlay"`, `"network":"overlay","registries":{"`+host+`":{"username":"user","password_secret":"REGISTRY_PASSWORD"}}`, 1)
	for _, policy := range []string{"unprotected", "configured", "sticky"} {
		t.Run(policy, func(t *testing.T) {
			f := newApprovalFixtureWithOpener(t, policy == "configured", nil, state.Open)
			if policy == "sticky" {
				m, err := manifest.DecodeJSON([]byte(apManifestSource))
				if err != nil {
					t.Fatal(err)
				}
				op, _, err := f.s.Admit(context.Background(), state.Admission{RequestID: "sticky", ActorID: "ci", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				if err = f.s.Finish(context.Background(), op.ID, state.Outcome{State: "succeeded", Protected: true, Release: &state.Release{App: "api", Digest: apDigest, Manifest: mustJSON(t, m)}}); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.s.PutSecret(context.Background(), state.Actor{ID: "test", Name: "test"}, state.SecretInfo{Name: "REGISTRY_PASSWORD", Registry: host}, []byte("test-value")); err != nil {
				t.Fatal(err)
			}
			e := &lookupEngine{}
			f.ctrl.Engine = e
			f.ctrl.Hosts = hostOf(e)
			for _, path := range []string{"/images/resolve", "/images/tags"} {
				for _, m := range []string{public, private} {
					body := `{"manifest":` + m + `,"app":"api"`
					if path == "/images/resolve" {
						body += `,"tag":"v1"`
					}
					body += `}`
					for _, token := range []string{apReadToken, apDeployToken, apAgentRead, apAgentDeploy, apAgentAdmin} {
						if w := f.call(http.MethodPost, path, token, body); w.Code != http.StatusForbidden {
							t.Errorf("%s: denied token got %d", path, w.Code)
						}
					}
					for _, token := range []string{"", "bty.demo.other." + strings.Repeat("1", 64)} {
						if w := f.call(http.MethodPost, path, token, body); w.Code != http.StatusUnauthorized {
							t.Errorf("%s: authentication got %d", path, w.Code)
						}
					}
				}
			}
			if e.calls != 0 || requests.Load() != 0 {
				t.Fatalf("outbound calls: docker=%d HTTP=%d", e.calls, requests.Load())
			}
			f.noOperation()
			if _, err := f.s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock: %v", err)
			}
			approvals, err := f.s.Approvals(context.Background(), "pending", f.now)
			if err != nil || len(approvals) != 0 {
				t.Fatalf("approvals: %d, %v", len(approvals), err)
			}
		})
	}
}

func TestAgentInfoDistinguishesUnavailableEffectivePolicy(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	w := f.call(http.MethodGet, "/agent", apReadToken, "")
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["protected"] != true || body["effective_protected"] != true {
		t.Fatalf("agent info: %v", body)
	}
	f2 := newApprovalFixture(t, false, nil)
	w = f2.call(http.MethodGet, "/agent", apReadToken, "")
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["protected"] != false || body["effective_protected"] != false {
		t.Fatalf("unprotected agent info: %v, %v", body, err)
	}
	store := f2.ctrl.Store
	f2.ctrl.Store = nil
	w = f2.call(http.MethodGet, "/agent", apReadToken, "")
	f2.ctrl.Store = store
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["effective_protected"] != nil {
		t.Fatalf("missing state agent info: %v, %v", body, err)
	}
	if err := f2.s.Close(); err != nil {
		t.Fatal(err)
	}
	w = f2.call(http.MethodGet, "/agent", apReadToken, "")
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if value, ok := body["effective_protected"]; !ok || value != nil {
		t.Fatalf("unavailable agent info: %v", body)
	}
}

func TestFirstProtectedManifestHoldsPinnedDigest(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	body := strings.Replace(deployBody(t, false), `"protected":false`, `"protected":true`, 1)
	f.hold(http.MethodPost, "/deploys", apAgentDeploy, body)
	f.noOperation()
}

func TestDeployRejectsAmbiguousFields(t *testing.T) {
	for _, protected := range []bool{false, true} {
		f := newApprovalFixture(t, protected, nil)
		body := strings.Replace(deployBody(t, false), `"dry_run":false`, `"dry_run":false,"DRY_RUN":true`, 1)
		// dry_run is omitted when false; inject both variants at the root.
		body = strings.Replace(body, `{`, `{"dry_run":false,"DRY_RUN":true,`, 1)
		w := f.call(http.MethodPost, "/deploys", apAgentDeploy, body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("protected=%v: got %d", protected, w.Code)
		}
		f.noOperation()
	}
}

type lookupEngine struct {
	deployEngineHost
	calls int
}

type failedImagePlanEngine struct {
	planEngine
	digest string
	err    error
}

func (e failedImagePlanEngine) ResolveImage(context.Context, string, *engine.RegistryAuth) (string, error) {
	return e.digest, e.err
}

type decodedDiagnostics struct {
	OperationID string              `json:"operation_id"`
	Reason      string              `json:"reason"`
	Diagnostics []deploy.Diagnostic `json:"diagnostics"`
}

func readTerminalOperationEvent(t *testing.T, body *httptest.ResponseRecorder) api.TerminalEvent {
	t.Helper()
	if body.Code != http.StatusOK || body.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("events = %d %v %s", body.Code, body.Header(), body.Body.String())
	}
	var terminal api.TerminalEvent
	var found bool
	err := agentclient.ReadEvents(t.Context(), body.Body, func(event, data string) error {
		if event != "terminal" {
			return nil
		}
		if err := json.Unmarshal([]byte(data), &terminal); err != nil {
			return err
		}
		found = true
		return agentclient.ErrStopEvents
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("no terminal event in stream")
	}
	return terminal
}

func TestWrappedRegistryDenialAcrossPlanningAndExecution(t *testing.T) {
	const canary = "private-registry-canary"
	const wantText = "image resolution failed: registry refused the credentials"
	const wantCat = "registry refused the credentials"

	wrappedErr := errors.Join(
		fmt.Errorf("upstream %s: %w", canary, registrycheck.ErrDenied),
		sql.ErrNoRows,
	)

	f := newApprovalFixture(t, false, nil)
	e := failedImagePlanEngine{err: wrappedErr}
	f.ctrl.Engine, f.ctrl.Hosts = e, hostOf(e)
	t.Cleanup(func() {
		if err := f.ctrl.Drain(context.Background()); err != nil {
			t.Error(err)
		}
	})

	deployBodyFor := func(reqID string, dryRun bool) string {
		b := strings.Replace(deployBody(t, dryRun), apDigest, "v1", 1)
		return strings.Replace(b, `"req-1"`, `"`+reqID+`"`, 1)
	}

	// Dry run: HTTP 400 operation_failed, no operation created.
	dryReq := httptest.NewRequest(http.MethodPost, "/v1/projects/demo/environments/lab/deploys", strings.NewReader(deployBodyFor("req-dry", true)))
	dryReq.Header.Set("Authorization", "Bearer "+apAdminToken)
	dryW := httptest.NewRecorder()
	f.h.ServeHTTP(dryW, dryReq)
	assertErrorResponse(t, dryW, http.StatusBadRequest, "operation_failed", wantText)
	if strings.Contains(dryW.Body.String(), canary) {
		t.Fatalf("dry run leaked private cause: %s", dryW.Body.String())
	}
	if op, err := f.s.OperationForRequest(t.Context(), "req-dry"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("dry run recorded operation %+v: %v", op, err)
	}

	// Approval planning via real asPlan route: HTTP 400 operation_failed, no operation created.
	planReq := httptest.NewRequest(http.MethodPost, "/v1/projects/demo/environments/lab/deploys", strings.NewReader(deployBodyFor("req-plan", false)))
	planReq.Header.Set("Authorization", "Bearer "+apAdminToken)
	planReq = asPlan(planReq)
	planW := httptest.NewRecorder()
	f.h.ServeHTTP(planW, planReq)
	assertErrorResponse(t, planW, http.StatusBadRequest, "operation_failed", wantText)
	if strings.Contains(planW.Body.String(), canary) {
		t.Fatalf("approval plan leaked private cause: %s", planW.Body.String())
	}
	if op, err := f.s.OperationForRequest(t.Context(), "req-plan"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("approval plan recorded operation %+v: %v", op, err)
	}

	// Admitted deployment: HTTP 202, terminal failed operation, matching error/reason, one fixed diagnostic, no private cause, no remaining lock.
	admitW := f.call(http.MethodPost, "/deploys", apAdminToken, deployBodyFor("req-admit", false))
	var admitted api.OperationAccepted
	if admitW.Code != http.StatusAccepted || json.Unmarshal(admitW.Body.Bytes(), &admitted) != nil || admitted.OperationID == "" {
		t.Fatalf("admission = %d %s", admitW.Code, admitW.Body.String())
	}
	if err := f.ctrl.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}

	stored, err := f.s.Operation(t.Context(), admitted.OperationID)
	if err != nil || stored.State != "failed" || stored.Err != wantText || stored.Reason != wantText {
		t.Fatalf("stored operation = %+v: %v", stored, err)
	}
	if stored.Public.Category().Code() != reason.ImageResolutionDenied || stored.Public.Reason().Code() != reason.ImageResolutionDenied {
		t.Fatalf("stored Public = (%+v, %+v), want %q", stored.Public.Category(), stored.Public.Reason(), reason.ImageResolutionDenied)
	}

	opW := f.call(http.MethodGet, "/operations/"+admitted.OperationID, apReadToken, "")
	var shown api.Operation
	if opW.Code != http.StatusOK || json.Unmarshal(opW.Body.Bytes(), &shown) != nil || shown.State != "failed" || shown.Error != wantText || shown.Reason != wantText {
		t.Fatalf("operation GET = %d %s", opW.Code, opW.Body.String())
	}
	if strings.Contains(opW.Body.String(), canary) {
		t.Fatalf("operation GET leaked private cause: %s", opW.Body.String())
	}

	diagW := f.call(http.MethodGet, "/operations/"+admitted.OperationID+"/diagnostics", apDeployToken, "")
	var diag decodedDiagnostics
	if diagW.Code != http.StatusOK || json.Unmarshal(diagW.Body.Bytes(), &diag) != nil {
		t.Fatalf("diagnostics GET = %d %s", diagW.Code, diagW.Body.String())
	}
	if diag.Reason != wantText || len(diag.Diagnostics) != 1 || diag.Diagnostics[0].Kind != "preflight" || diag.Diagnostics[0].Name != "deployment image resolution" || diag.Diagnostics[0].Error != wantCat {
		t.Fatalf("diagnostics = %+v", diag)
	}
	if strings.Contains(diagW.Body.String(), canary) {
		t.Fatalf("diagnostics leaked private cause: %s", diagW.Body.String())
	}

	eventsW := f.call(http.MethodGet, "/operations/"+admitted.OperationID+"/events", apReadToken, "")
	if strings.Contains(eventsW.Body.String(), canary) {
		t.Fatalf("events leaked private cause: %s", eventsW.Body.String())
	}
	terminal := readTerminalOperationEvent(t, eventsW)
	if terminal.Status != "failed" || terminal.Operation.Error != wantText || terminal.Operation.Reason != wantText {
		t.Fatalf("terminal event = %+v", terminal)
	}

	if lock, err := f.s.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("lock remained after failed deploy: %+v (%v)", lock, err)
	}
}

func TestTypedRegistryFailureSurvivesStorageAndProjection(t *testing.T) {
	const canary = "reopen-private-canary"
	const deniedText = "image resolution failed: registry refused the credentials"
	const failedText = "image resolution failed: check failed"

	runAndReopen := func(t *testing.T, eng failedImagePlanEngine) (string, *state.Store, http.Handler) {
		t.Helper()
		f := newApprovalFixture(t, false, nil)
		f.ctrl.Engine, f.ctrl.Hosts = eng, hostOf(eng)
		body := strings.Replace(deployBody(t, false), apDigest, "v1", 1)
		w := f.call(http.MethodPost, "/deploys", apAdminToken, body)
		var admitted api.OperationAccepted
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.OperationID == "" {
			t.Fatalf("admission = %d %s", w.Code, w.Body.String())
		}
		if err := f.ctrl.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := state.OpenForTest(f.dir, filepath.Join(f.dir, "key"), "lab")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reopened.Close() })
		h := NewDeploymentHandler(f.cfg, nil, nil, &deploy.Controller{Store: reopened, Environment: "lab", Project: "demo"})
		return admitted.OperationID, reopened, h
	}

	callReopened := func(h http.Handler, path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/projects/demo/environments/lab"+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	t.Run("typed registry denial survives reopen across all projections", func(t *testing.T) {
		opID, reopened, h := runAndReopen(t, failedImagePlanEngine{err: fmt.Errorf("registry %s: %w", canary, registrycheck.ErrDenied)})

		op, err := reopened.Operation(t.Context(), opID)
		if err != nil || op.State != "failed" || op.Err != deniedText || op.Reason != deniedText {
			t.Fatalf("reopened operation = %+v: %v", op, err)
		}
		if op.Public.Category().Code() != reason.ImageResolutionDenied || op.Public.Reason().Code() != reason.ImageResolutionDenied {
			t.Fatalf("reopened Public = (%+v, %+v), want %q", op.Public.Category(), op.Public.Reason(), reason.ImageResolutionDenied)
		}

		histRows, err := reopened.DeployHistory(t.Context(), "api")
		if err != nil || len(histRows) != 1 {
			t.Fatalf("reopened DeployHistory = %+v: %v", histRows, err)
		}
		if histRows[0].OperationID != opID || histRows[0].Err != deniedText || histRows[0].Reason != deniedText ||
			histRows[0].Public.Category().Code() != reason.ImageResolutionDenied || histRows[0].Public.Reason().Code() != reason.ImageResolutionDenied {
			t.Fatalf("reopened history row = %+v", histRows[0])
		}

		opW := callReopened(h, "/operations/"+opID, apReadToken)
		var shown api.Operation
		if opW.Code != http.StatusOK || json.Unmarshal(opW.Body.Bytes(), &shown) != nil || shown.State != "failed" || shown.Error != deniedText || shown.Reason != deniedText || strings.Contains(opW.Body.String(), canary) {
			t.Fatalf("reopened GET operation = %d %s", opW.Code, opW.Body.String())
		}

		diagW := callReopened(h, "/operations/"+opID+"/diagnostics", apDeployToken)
		var diag decodedDiagnostics
		if diagW.Code != http.StatusOK || json.Unmarshal(diagW.Body.Bytes(), &diag) != nil || strings.Contains(diagW.Body.String(), canary) {
			t.Fatalf("reopened diagnostics = %d %s", diagW.Code, diagW.Body.String())
		}
		if diag.Reason != deniedText || len(diag.Diagnostics) != 1 || diag.Diagnostics[0].Name != "deployment image resolution" || diag.Diagnostics[0].Error != "registry refused the credentials" {
			t.Fatalf("reopened diagnostics payload = %+v", diag)
		}

		eventsW := callReopened(h, "/operations/"+opID+"/events", apReadToken)
		if strings.Contains(eventsW.Body.String(), canary) {
			t.Fatalf("reopened events leaked canary: %s", eventsW.Body.String())
		}
		terminal := readTerminalOperationEvent(t, eventsW)
		if terminal.Status != "failed" || terminal.Operation.Error != deniedText || terminal.Operation.Reason != deniedText {
			t.Fatalf("reopened terminal event = %+v", terminal)
		}

		histW := callReopened(h, "/history/api", apReadToken)
		var entries []api.HistoryEntry
		if histW.Code != http.StatusOK || json.Unmarshal(histW.Body.Bytes(), &entries) != nil || strings.Contains(histW.Body.String(), canary) {
			t.Fatalf("reopened history = %d %s", histW.Code, histW.Body.String())
		}
		if len(entries) != 1 || entries[0].OperationID != opID || entries[0].State != "failed" || entries[0].Reason != deniedText {
			t.Fatalf("reopened history entries = %+v", entries)
		}
	})

	t.Run("plain error lookalike from resolution comes out generic", func(t *testing.T) {
		opID, reopened, h := runAndReopen(t, failedImagePlanEngine{err: errors.New(deniedText)})

		op, err := reopened.Operation(t.Context(), opID)
		if err != nil || op.State != "failed" || op.Err != failedText || op.Reason != failedText {
			t.Fatalf("lookalike operation = %+v: %v", op, err)
		}
		if op.Public.Category().Code() != reason.ImageResolutionFailed || op.Public.Reason().Code() != reason.ImageResolutionFailed {
			t.Fatalf("lookalike Public = (%+v, %+v), want %q", op.Public.Category(), op.Public.Reason(), reason.ImageResolutionFailed)
		}

		diagW := callReopened(h, "/operations/"+opID+"/diagnostics", apDeployToken)
		var diag decodedDiagnostics
		if diagW.Code != http.StatusOK || json.Unmarshal(diagW.Body.Bytes(), &diag) != nil {
			t.Fatalf("lookalike diagnostics = %d %s", diagW.Code, diagW.Body.String())
		}
		if diag.Reason != failedText || len(diag.Diagnostics) != 1 || diag.Diagnostics[0].Name != "deployment image resolution" || diag.Diagnostics[0].Error != "check failed" {
			t.Fatalf("lookalike diagnostics payload = %+v", diag)
		}

		terminal := readTerminalOperationEvent(t, callReopened(h, "/operations/"+opID+"/events", apReadToken))
		if terminal.Status != "failed" || terminal.Operation.Error != failedText || terminal.Operation.Reason != failedText {
			t.Fatalf("lookalike terminal event = %+v", terminal)
		}

		histW := callReopened(h, "/history/api", apReadToken)
		var entries []api.HistoryEntry
		if histW.Code != http.StatusOK || json.Unmarshal(histW.Body.Bytes(), &entries) != nil {
			t.Fatalf("lookalike history = %d %s", histW.Code, histW.Body.String())
		}
		if len(entries) != 1 || entries[0].OperationID != opID || entries[0].Reason != failedText {
			t.Fatalf("lookalike history entries = %+v", entries)
		}
	})

	t.Run("untyped image resolution check failure stays generic preflight", func(t *testing.T) {
		// Returning a non-digest string fails inside check="deployment image resolution" with an untyped error.
		opID, reopened, h := runAndReopen(t, failedImagePlanEngine{digest: "not-a-digest"})

		op, err := reopened.Operation(t.Context(), opID)
		if err != nil || op.State != "failed" || op.Err != "deployment preflight failed" || op.Reason != "deploy failed before the rollout: deployment plan" {
			t.Fatalf("untyped resolution operation = %+v: %v", op, err)
		}
		opW := callReopened(h, "/operations/"+opID, apReadToken)
		var shown api.Operation
		if opW.Code != http.StatusOK || json.Unmarshal(opW.Body.Bytes(), &shown) != nil || shown.Error != "deployment preflight failed" || shown.Reason != "deploy failed before the rollout: deployment plan" {
			t.Fatalf("untyped resolution GET = %d %s", opW.Code, opW.Body.String())
		}
	})
}

func TestImageResolutionPlanningReturnsPublicReasonWithoutAdmission(t *testing.T) {
	const canary = "private-canary"
	cases := []struct {
		name     string
		err      error
		category string
		code     reason.Code
	}{
		{"denied", fmt.Errorf("upstream %s: %w", canary, registrycheck.ErrDenied), "registry refused the credentials", reason.ImageResolutionDenied},
		{"missing", fmt.Errorf("upstream %s: %w", canary, registrycheck.ErrNotFound), "image tag not found", reason.ImageResolutionMissing},
		{"timeout", fmt.Errorf("upstream %s: %w", canary, context.DeadlineExceeded), "timeout", reason.ImageResolutionTimeout},
		{"check_failed", errors.New(canary), "check failed", reason.ImageResolutionFailed},
	}

	for _, mode := range []string{"dry run", "approval plan"} {
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				f := newApprovalFixture(t, false, nil)
				e := failedImagePlanEngine{err: tc.err}
				f.ctrl.Engine, f.ctrl.Hosts = e, hostOf(e)
				body := strings.Replace(deployBody(t, mode == "dry run"), apDigest, "v1", 1)
				r := httptest.NewRequest(http.MethodPost, "/v1/projects/demo/environments/lab/deploys", strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+apAdminToken)
				if mode == "approval plan" {
					r = asPlan(r)
				}
				w := httptest.NewRecorder()
				f.h.ServeHTTP(w, r)
				assertErrorResponse(t, w, http.StatusBadRequest, "operation_failed", "image resolution failed: "+tc.category)
				if strings.Contains(w.Body.String(), canary) {
					t.Fatalf("%s leaked canary: %s", mode, w.Body.String())
				}
				if op, err := f.s.OperationForRequest(t.Context(), "req-1"); !errors.Is(err, sql.ErrNoRows) {
					t.Fatalf("planning recorded operation %+v: %v", op, err)
				}
			})
		}
	}

	for _, tc := range cases {
		t.Run("admitted/"+tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, false, nil)
			e := failedImagePlanEngine{err: tc.err}
			f.ctrl.Engine, f.ctrl.Hosts = e, hostOf(e)
			t.Cleanup(func() {
				if err := f.ctrl.Drain(context.Background()); err != nil {
					t.Error(err)
				}
			})
			body := strings.Replace(deployBody(t, false), apDigest, "v1", 1)
			w := f.call(http.MethodPost, "/deploys", apAdminToken, body)
			var admitted api.OperationAccepted
			if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.OperationID == "" {
				t.Fatalf("admission = %d %s", w.Code, w.Body.String())
			}
			if err := f.ctrl.Drain(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := "image resolution failed: " + tc.category
			op, err := f.s.Operation(t.Context(), admitted.OperationID)
			if err != nil || op.State != "failed" || op.Err != want || op.Reason != want {
				t.Fatalf("operation = %+v: %v", op, err)
			}
			if op.Public.Category().Code() != tc.code || op.Public.Reason().Code() != tc.code {
				t.Fatalf("operation Public = (%+v, %+v), want %q", op.Public.Category(), op.Public.Reason(), tc.code)
			}
			diagW := f.call(http.MethodGet, "/operations/"+admitted.OperationID+"/diagnostics", apDeployToken, "")
			var diag decodedDiagnostics
			if diagW.Code != http.StatusOK || json.Unmarshal(diagW.Body.Bytes(), &diag) != nil || strings.Contains(diagW.Body.String(), canary) {
				t.Fatalf("diagnostics = %d %s", diagW.Code, diagW.Body.String())
			}
			if len(diag.Diagnostics) != 1 || diag.Diagnostics[0].Name != "deployment image resolution" || diag.Diagnostics[0].Error != tc.category {
				t.Fatalf("diagnostics = %+v", diag)
			}
			if lock, err := f.s.Lock(t.Context()); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("lock remained: %+v (%v)", lock, err)
			}
		})
	}
}

func TestLookupReturnsRegistryFailureCategory(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		category string
	}{
		{"401", 401, "registry refused the credentials"},
		{"403", 403, "registry refused the credentials"},
		{"404", 404, "image tag not found"},
		{"500", 500, "check failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("WWW-Authenticate", `Basic realm="private-canary"`)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("private-canary"))
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "http://")
			m := strings.Replace(apManifestSource, "ghcr.io/acme/api", host+"/acme/api", 1)
			f := newApprovalFixture(t, false, nil)
			w := f.call(http.MethodPost, "/images/resolve", apAdminToken, `{"manifest":`+m+`,"app":"api","tag":"v1"}`)
			var got struct{ Code, Message string }
			if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Code != "lookup_failed" || got.Message != "image resolution failed: "+tc.category || strings.Contains(w.Body.String(), "private-canary") {
				t.Fatalf("lookup = %d %s", w.Code, w.Body)
			}
			f.noOperation()
		})
	}

	t.Run("timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m := strings.Replace(apManifestSource, "ghcr.io/acme/api", "127.0.0.1:1/acme/api", 1)
			f := newApprovalFixture(t, false, nil)
			ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer cancel()
			w := f.callWithContext(ctx, http.MethodPost, "/images/resolve", apAdminToken, `{"manifest":`+m+`,"app":"api","tag":"v1"}`)
			var got struct{ Code, Message string }
			if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Code != "lookup_failed" || got.Message != "image resolution failed: timeout" {
				t.Fatalf("lookup = %d %s", w.Code, w.Body)
			}
			f.noOperation()
		})
	})

	t.Run("untyped lookalike falls back to image lookup failed", func(t *testing.T) {
		for _, text := range []string{
			"image resolution failed: registry refused the credentials",
			"image resolution failed: image tag not found",
			"image resolution failed: timeout",
			"image resolution failed: check failed",
			"secret LATE_DB is not set",
		} {
			if got := imageResolveFailure(errors.New(text)); got != "image lookup failed" {
				t.Fatalf("imageResolveFailure(errors.New(%q)) = %q, want %q", text, got, "image lookup failed")
			}
		}
		if got := imageResolveFailure(reason.Fixed(reason.ImageResolutionDenied)); got != "image resolution failed: registry refused the credentials" {
			t.Fatalf("imageResolveFailure(typed) = %q", got)
		}
	})
}

func (e *lookupEngine) ResolveImage(_ context.Context, _ string, _ *engine.RegistryAuth) (string, error) {
	e.calls++
	return apDigest, nil
}

func TestLookupHumanAndBoundCredential(t *testing.T) {
	var calls, authenticated atomic.Int32
	var private atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodHead || r.URL.Path != "/v2/acme/api/manifests/v1" {
			t.Error("unexpected registry request")
		}
		if private.Load() {
			if user, password, ok := r.BasicAuth(); !ok || user != "user" || password != "test-value" {
				w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			authenticated.Add(1)
		} else if r.Header.Get("Authorization") != "" {
			t.Error("public request included credentials")
		}
		w.Header().Set("Docker-Content-Digest", apDigest)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	public := strings.Replace(apManifestSource, "ghcr.io/acme/api", host+"/acme/api", 1)
	privateManifest := strings.Replace(public, `"network":"overlay"`, `"network":"overlay","registries":{"`+host+`":{"username":"user","password_secret":"REGISTRY_PASSWORD"}}`, 1)
	body := func(m string) string { return `{"manifest":` + m + `,"app":"api","tag":"v1"}` }
	f := newApprovalFixture(t, false, nil)
	f.ctrl.Engine = nil
	f.ctrl.Hosts = nil
	w := f.call(http.MethodPost, "/images/resolve", apAdminToken, body(public))
	var result struct{ Image, Tag string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Image != host+"/acme/api@"+apDigest || result.Tag != "v1" || calls.Load() != 1 {
		t.Fatalf("public resolution: status=%d calls=%d", w.Code, calls.Load())
	}
	e := &lookupEngine{}
	f.ctrl.Engine = e
	f.ctrl.Hosts = hostOf(e)
	private.Store(true)
	for _, token := range []string{apReadToken, apDeployToken, apAgentRead, apAgentDeploy, apAgentAdmin} {
		if w = f.call(http.MethodPost, "/images/resolve", token, body(privateManifest)); w.Code != http.StatusForbidden {
			t.Fatalf("scope status=%d", w.Code)
		}
	}
	if calls.Load() != 1 || e.calls != 0 {
		t.Fatal("denied lookup made an outbound call")
	}
	w = f.call(http.MethodPost, "/images/resolve", apAdminToken, body(privateManifest))
	if w.Code == http.StatusOK || calls.Load() != 1 || e.calls != 0 {
		t.Fatal("unbound secret reached outbound work")
	}
	if err := f.s.PutSecret(context.Background(), state.Actor{ID: "test", Name: "test"}, state.SecretInfo{Name: "REGISTRY_PASSWORD", Registry: "other.example"}, []byte("test-value")); err != nil {
		t.Fatal(err)
	}
	w = f.call(http.MethodPost, "/images/resolve", apAdminToken, body(privateManifest))
	if w.Code == http.StatusOK || calls.Load() != 1 || e.calls != 0 {
		t.Fatal("wrong-host secret reached outbound work")
	}
	if err := f.s.PutSecret(context.Background(), state.Actor{ID: "test", Name: "test"}, state.SecretInfo{Name: "REGISTRY_PASSWORD", Registry: host}, []byte("test-value")); err != nil {
		t.Fatal(err)
	}
	w = f.call(http.MethodPost, "/images/resolve", apAdminToken, body(privateManifest))
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Image != host+"/acme/api@"+apDigest || result.Tag != "v1" || calls.Load() != 3 || authenticated.Load() != 1 || e.calls != 0 {
		t.Fatalf("private resolution: status=%d calls=%d docker=%d", w.Code, calls.Load(), e.calls)
	}
	f.noOperation()
}

func TestHeldPinReplansWithoutResolving(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	e := &lookupEngine{deployEngineHost: planEngine{}}
	f.ctrl.Engine = e
	f.ctrl.Hosts = hostOf(e)
	body := strings.Replace(deployBody(t, false), `"request_id":`, `"version_tag":"v1","request_id":`, 1)
	h := f.hold(http.MethodPost, "/deploys", apAgentDeploy, body)
	if e.calls != 0 || !strings.Contains(string(h.Plan), apDigest) || !strings.Contains(string(h.Plan), `"tag":"v1"`) {
		t.Fatalf("plan=%s calls=%d", h.Plan, e.calls)
	}
	w := f.call(http.MethodGet, "/approvals", apAdminToken, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), apDigest) {
		t.Fatalf("approval list status=%d", w.Code)
	}
	f.noOperation()
}

func TestDeployRejectsAmbiguousManifestFields(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	body := strings.Replace(deployBody(t, false), `"protected":false`, `"protected":false,"PROTECTED":true`, 1)
	w := f.call(http.MethodPost, "/deploys", apAgentDeploy, body)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("got %d", w.Code)
	}
	f.noOperation()
}

func TestAgentLookupDeniedWhenStateUnavailable(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	f.ctrl.Store = nil
	for _, path := range []string{"/images/resolve", "/images/tags"} {
		body := `{"manifest":` + apManifestSource + `,"app":"api"`
		if path == "/images/resolve" {
			body += `,"tag":"v1"`
		}
		w := f.call(http.MethodPost, path, apAgentAdmin, body+`}`)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s status %d", path, w.Code)
		}
	}
}

func TestImageTagsRejectsPresentTagBeforeOutbound(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"name":"acme/api","tags":[]}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	m := strings.Replace(apManifestSource, "ghcr.io/acme/api", host+"/acme/api", 1)
	f := newApprovalFixture(t, false, nil)
	for _, field := range []string{`"tag":""`, `"tag":null`, `"TAG":""`, `"tag":"v1"`} {
		w := f.call("POST", "/images/tags", apAdminToken, `{"manifest":`+m+`,"app":"api",`+field+`}`)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", field, w.Code)
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("outbound requests: %d", requests.Load())
	}
	w := f.call("POST", "/images/tags", apAdminToken, `{"manifest":`+m+`,"app":"api"}`)
	if w.Code != http.StatusOK || requests.Load() != 1 {
		t.Fatalf("valid listing: status=%d calls=%d", w.Code, requests.Load())
	}
	f.noOperation()
}
