package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/registrycheck"
	"kedgr/internal/state"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
	err error
}

func (e failedImagePlanEngine) ResolveImage(context.Context, string, *engine.RegistryAuth) (string, error) {
	return "", e.err
}

func TestImageResolutionPlanningReturnsPublicReasonWithoutAdmission(t *testing.T) {
	for _, mode := range []string{"dry run", "approval plan"} {
		for _, tc := range []struct {
			err      error
			category string
		}{
			{registrycheck.ErrDenied, "registry refused the credentials"},
			{registrycheck.ErrNotFound, "image tag not found"},
			{context.DeadlineExceeded, "timeout"},
			{errors.New("private-canary"), "check failed"},
		} {
			t.Run(mode+"/"+tc.category, func(t *testing.T) {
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
				if op, err := f.s.OperationForRequest(t.Context(), "req-1"); !errors.Is(err, sql.ErrNoRows) {
					t.Fatalf("planning recorded operation %+v: %v", op, err)
				}
			})
		}
	}
}

func TestLookupReturnsRegistryFailureCategory(t *testing.T) {
	for _, tc := range []struct {
		status   int
		category string
	}{
		{401, "registry refused the credentials"},
		{403, "registry refused the credentials"},
		{404, "image tag not found"},
		{500, "check failed"},
	} {
		t.Run(tc.category, func(t *testing.T) {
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
		})
	}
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
