package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// The tokens of the approval tests, by role.
var (
	apReadToken      = "bty.demo.lab." + strings.Repeat("1", 64)
	apDeployToken    = "bty.demo.lab." + strings.Repeat("2", 64)
	apAdminToken     = "bty.demo.lab." + strings.Repeat("3", 64)
	apAgentRead      = "bty.demo.lab." + strings.Repeat("4", 64)
	apAgentDeploy    = "bty.demo.lab." + strings.Repeat("5", 64)
	apAgentAdmin     = "bty.demo.lab." + strings.Repeat("6", 64)
	apAgentAdminTwo  = "bty.demo.lab." + strings.Repeat("7", 64)
	apStartTime      = time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	apDigest         = "sha256:" + strings.Repeat("a", 64)
	apManifestSource = `{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}}`
)

// approvalFixture is an agent for environment lab with a state store, a clock the test moves, and tokens of every scope, some
// of them agent tokens.
type approvalFixture struct {
	t         *testing.T
	s         *state.Store
	dir       string
	h         http.Handler
	now       time.Time
	cfg       Config
	ctrl      *deploy.Controller
	approvals func() []state.Approval
	ended     approvalTerminalEvents
}

func newApprovalFixture(t *testing.T, protected bool, mutate func(*Config)) *approvalFixture {
	t.Helper()
	return newApprovalFixtureWithOpener(t, protected, mutate, state.OpenForTest)
}

func newApprovalFixtureWithOpener(t *testing.T, protected bool, mutate func(*Config), open func(string, string, string) (*state.Store, error)) *approvalFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := open(dir, key, "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f := &approvalFixture{t: t, s: s, dir: dir, now: apStartTime}
	f.cfg = Config{Project: "demo", Environment: "lab", Protected: protected, clock: func() time.Time { return f.now }, Tokens: []Token{
		{Name: "reader", Digest: Digest(apReadToken), Scope: "read"},
		{Name: "ci", Digest: Digest(apDeployToken), Scope: "deploy"},
		{Name: "alice", Digest: Digest(apAdminToken), Scope: "admin"},
		{Name: "agent-read", Digest: Digest(apAgentRead), Scope: "read", Agent: true},
		{Name: "claude", Digest: Digest(apAgentDeploy), Scope: "deploy", Agent: true},
		{Name: "claude-admin", Digest: Digest(apAgentAdmin), Scope: "admin", Agent: true},
		{Name: "claude-two", Digest: Digest(apAgentAdminTwo), Scope: "admin", Agent: true},
	}}
	if mutate != nil {
		mutate(&f.cfg)
	}
	engine1 := planEngine{}
	f.ctrl = &deploy.Controller{Engine: engine1, Hosts: hostOf(engine1), Store: s, Environment: "lab", Project: "demo", Protected: protected}
	f.h = NewDeploymentHandler(f.cfg, nil, nil, f.ctrl)
	return f
}

func (f *approvalFixture) call(method, path, token, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.callWithContext(context.Background(), method, path, token, body)
}

func (f *approvalFixture) callWithContext(ctx context.Context, method, path, token, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequestWithContext(ctx, method, "/v1/projects/demo/environments/lab"+path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

type approvalTerminalEvents chan string

func (approvalTerminalEvents) OperationStarted(context.Context, deploy.OperationEvent) {}

func (ends approvalTerminalEvents) OperationEnded(_ context.Context, event deploy.OperationEvent) {
	// Each fixture expects one end. The worker must be able to exit even if the test has already failed.
	select {
	case ends <- event.OperationID:
	default:
	}
}

func (f *approvalFixture) observeTerminal() {
	f.ended = make(approvalTerminalEvents, 1)
	f.ctrl.Observer = f.ended
}

func (f *approvalFixture) waitTerminal(id string) *httptest.ResponseRecorder {
	f.t.Helper()
	watchdog, stop := context.WithTimeout(f.t.Context(), 30*time.Second)
	defer stop()
	select {
	case ended := <-f.ended:
		if ended != id {
			f.t.Fatalf("terminal event for operation %s, want %s", ended, id)
		}
	case <-watchdog.Done():
		f.t.Fatalf("no terminal event for operation %s: %v", id, watchdog.Err())
	}
	w := f.callWithContext(watchdog, "GET", "/operations/"+id+"/events", apReadToken, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "event: terminal\n") {
		f.t.Fatalf("terminal stream for operation %s: %d %s", id, w.Code, w.Body.String())
	}
	return w
}

func drainApprovalController(t *testing.T, ctrl *deploy.Controller) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ctrl.Drain(ctx); err != nil {
		t.Errorf("drain controller during cleanup: %v", err)
	}
}

// held is the answer to a request that an agent token made on a protected environment.
type held struct {
	ID      string          `json:"approval_id"`
	Expires time.Time       `json:"expires"`
	Plan    json.RawMessage `json:"plan"`
}

// hold sends a request that must be held, and returns what the agent was told.
func (f *approvalFixture) hold(method, path, token, body string) held {
	f.t.Helper()
	w := f.call(method, path, token, body)
	var h held
	if w.Code != http.StatusAccepted || w.Header().Get("Kedgr-Approval") != "pending" || json.Unmarshal(w.Body.Bytes(), &h) != nil || h.ID == "" {
		f.t.Fatalf("not held: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	return h
}

func (f *approvalFixture) audit() []string {
	f.t.Helper()
	rows, err := f.s.AuditLog(context.Background(), 100)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for i := len(rows) - 1; i >= 0; i-- {
		out = append(out, rows[i].ActorName+" "+rows[i].Action+" "+rows[i].Outcome)
	}
	return out
}

func (f *approvalFixture) noOperation() {
	f.t.Helper()
	if _, err := f.s.Active(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		f.t.Fatalf("an operation was admitted: %v", err)
	}
}

func TestApprovalKeepsRollbackTargetWhileHistoryCleanupIsPending(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	ctx := t.Context()
	t.Cleanup(func() {
		if err := f.ctrl.Drain(context.Background()); err != nil {
			t.Error(err)
		}
	})
	engine2 := gateEngine{service: true}
	f.ctrl.Engine = engine2
	f.ctrl.Hosts = hostOf(engine2)
	seedGateRelease(t, f.s, "target", apRunDigest)
	target, err := f.s.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	seedGateRelease(t, f.s, "current", apRunDigest)
	db, err := sql.Open("sqlite", filepath.Join(f.dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_retention BEFORE DELETE ON releases BEGIN SELECT RAISE(ABORT,'fixture cleanup error'); END`); err != nil {
		t.Fatal(err)
	}
	later, _, err := f.s.Admit(ctx, state.Admission{RequestID: "lower-retain", ActorID: "seed", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(apManifestSource, `"roles":`, `"deploy":{"retain":1},"roles":`, 1)
	if err := f.s.Finish(ctx, later.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: apRunDigest, Manifest: json.RawMessage(raw)}}); !errors.As(err, new(*state.CommittedMaintenanceError)) {
		t.Fatalf("lowering retention did not leave cleanup pending: %v", err)
	}
	h := f.hold("POST", "/rollback", apAgentDeploy, fmt.Sprintf(`{"app":"api","target_release":%d,"request_id":"pending-rollback"}`, target.ID))
	if _, err := db.Exec(`DROP TRIGGER fail_retention`); err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("approval = %d %s", w.Code, w.Body.String())
	}
	var accepted struct {
		ID string `json:"operation_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || accepted.ID == "" {
		t.Fatalf("approval response = %s, error %v", w.Body.String(), err)
	}
	if err := f.ctrl.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	// The gate engine fails image inspection. Reaching it proves the worker could still resolve the approved release.
	if op, err := f.s.Operation(ctx, accepted.ID); err != nil || op.Err != "image inspection failed" {
		t.Fatalf("rollback outcome = %q, error %v, want worker to reach image inspection", op.Err, err)
	}
}

func TestApprovalFailsWhenRollbackTargetAgesOut(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	ctx := t.Context()
	t.Cleanup(func() {
		if err := f.ctrl.Drain(context.Background()); err != nil {
			t.Error(err)
		}
	})
	engine3 := gateEngine{service: true}
	f.ctrl.Engine = engine3
	f.ctrl.Hosts = hostOf(engine3)
	seedGateRelease(t, f.s, "target", apRunDigest)
	target, err := f.s.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	seedGateRelease(t, f.s, "current", apRunDigest)
	const request = "held-rollback"
	h := f.hold("POST", "/rollback", apAgentDeploy, fmt.Sprintf(`{"app":"api","target_release":%d,"request_id":%q}`, target.ID, request))
	for i := range 4 {
		seedGateRelease(t, f.s, fmt.Sprintf("later-%d", i), apRunDigest)
	}
	current, err := f.s.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the plan can no longer be computed (rollback release is outside retained history; choose a release from kedgr history)") {
		t.Errorf("approval = %d %s", w.Code, w.Body.String())
	}
	if a, err := f.s.Approval(ctx, h.ID); err != nil || a.Status != "failed" || a.Result != "the plan can no longer be computed" {
		t.Errorf("stored approval = %s %q, error %v", a.Status, a.Result, err)
	}
	if err := f.ctrl.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AdmissionForRequest(ctx, request, "", [32]byte{}); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("rollback admission lookup = %v, want no rows", err)
	}
	if applied, err := f.s.Applied(ctx, "api"); err != nil || applied.ID != current.ID {
		t.Fatalf("applied release = %d, want %d, error %v", applied.ID, current.ID, err)
	}
}

func (f *approvalFixture) status(id string) string {
	f.t.Helper()
	a, err := f.s.Approval(context.Background(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return a.Status
}

func deployBody(t *testing.T, dry bool) string {
	t.Helper()
	m, err := manifest.DecodeJSON([]byte(apManifestSource))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(api.DeployRequest{App: "api", Version: apDigest, Manifest: *m, RequestID: "req-1", DryRun: dry})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		t.Fatalf("not JSON: %s | %s", a, b)
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return bytes.Equal(ax, by)
}

func TestAuthenticateCarriesTheAgentMark(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	for token, want := range map[string]bool{apAdminToken: false, apDeployToken: false, apAgentDeploy: true, apAgentAdmin: true} {
		r := httptest.NewRequest("GET", "/v1/projects/demo/environments/lab/audit", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		actor, _, status := authenticate(newTokenSource(f.cfg, f.s), r)
		if status != http.StatusOK || actor.Agent != want {
			t.Errorf("%s: agent=%v status=%d", token[:12], actor.Agent, status)
		}
	}
}

func TestApprovalTTLIsValidated(t *testing.T) {
	base := Config{Project: "demo", Environment: "lab", Listen: "127.0.0.1:9999", Tokens: []Token{{Digest: Digest(apAdminToken), Scope: "admin"}}}
	for ttl, ok := range map[string]bool{"": true, "15m": true, "1m": true, "2h": true, "59s": false, "0s": false, "-5m": false, "soon": false} {
		c := base
		c.ApprovalTTL = ttl
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("approval_ttl %q: %v", ttl, err)
		}
	}
	if (Config{}).approvalTTL() != 15*time.Minute || (Config{ApprovalTTL: "3m"}).approvalTTL() != 3*time.Minute {
		t.Fatal("the default or the configured expiry is wrong")
	}
}

func TestAgentDeployOnProtectedEnvironmentIsHeldAndNothingRuns(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	dry := f.call("POST", "/deploys", apAgentDeploy, deployBody(t, true))
	if dry.Code != http.StatusOK || dry.Header().Get("Kedgr-Approval") != "" {
		t.Fatalf("an agent dry run is served as it is: %d %s", dry.Code, dry.Body.String())
	}
	if list := f.call("GET", "/approvals", apReadToken, ""); strings.TrimSpace(list.Body.String()) != "[]" {
		t.Fatalf("a dry run created an approval: %s", list.Body.String())
	}
	h := f.hold("POST", "/deploys", apAgentDeploy, deployBody(t, false))
	if !sameJSON(t, h.Plan, dry.Body.Bytes()) {
		t.Fatalf("the held plan is not the dry-run plan:\n%s\n%s", h.Plan, dry.Body.String())
	}
	if !h.Expires.Equal(apStartTime.Add(15 * time.Minute)) {
		t.Fatalf("expires %v", h.Expires)
	}
	f.noOperation()
	if history := f.call("GET", "/history/api", apReadToken, ""); strings.TrimSpace(history.Body.String()) != "[]" {
		t.Fatalf("history: %s", history.Body.String())
	}
	var list []struct {
		ID, Actor, Summary, Kind, Status string
		Plan                             json.RawMessage
		Expires                          time.Time
	}
	w := f.call("GET", "/approvals?status=pending", apDeployToken, "")
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) != 1 {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if got := list[0]; got.ID != h.ID || got.Actor != "claude" || got.Summary != "deploy api sha256:aaaaaaaaaaaa" || got.Kind != "deploy" || got.Status != "pending" || !sameJSON(t, got.Plan, h.Plan) {
		t.Fatalf("listed: %+v", got)
	}
	if audit := f.audit(); len(audit) != 1 || audit[0] != "claude approval_request:deploy api sha256:aaaaaaaaaaaa held "+h.ID {
		t.Fatalf("audit: %v", audit)
	}
}

func TestAgentTokensActLikeAnyTokenOnAnUnprotectedEnvironment(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	w := f.call("POST", "/lock/acquire", apAgentDeploy, `{"message":"freeze"}`)
	if w.Code != http.StatusOK || w.Header().Get("Kedgr-Approval") != "" {
		t.Fatalf("lock on an unprotected environment: %d %s", w.Code, w.Body.String())
	}
	if l, err := f.s.Lock(context.Background()); err != nil || l.Holder != "claude" {
		t.Fatalf("lock: %+v %v", l, err)
	}
}

func TestAProtectedDeployMakesTheEnvironmentProtectedForAgentTokensToo(t *testing.T) {
	// The agent config is not marked protected, but a protected deploy marked the state.
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	m, err := manifest.DecodeJSON([]byte(`{"project":"demo","network":"overlay","protected":true,"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := f.s.Admit(context.Background(), state.Admission{RequestID: "p", ActorID: "ci", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.s.Finish(context.Background(), op.ID, state.Outcome{State: "succeeded", Protected: true, Release: &state.Release{App: "api", Digest: apDigest, Manifest: mustJSON(t, m)}}); err != nil {
		t.Fatal(err)
	}
	f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"freeze"}`)
	if _, err = f.s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("lock taken: %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPeopleAndCITokensAreNeverHeld(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	if w := f.call("POST", "/secrets", apAdminToken, `{"name":"A","value":"v"}`); w.Code != http.StatusOK {
		t.Fatalf("admin token: %d %s", w.Code, w.Body.String())
	}
	if w := f.call("POST", "/lock/acquire", apDeployToken, `{"message":"freeze"}`); w.Code != http.StatusOK {
		t.Fatalf("deploy token: %d %s", w.Code, w.Body.String())
	}
}

func TestAgentReadTokenStillCannotWrite(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	for path, body := range map[string]string{"/deploys": deployBody(t, false), "/lock/acquire": `{"message":"x"}`, "/secrets": `{"name":"A","value":"v"}`} {
		if w := f.call("POST", path, apAgentRead, body); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	if got, _ := f.s.Approvals(context.Background(), "", f.now); len(got) != 0 {
		t.Fatalf("a refused request was held: %+v", got)
	}
}

func TestAgentSecretSetIsHeldAndTheValueIsNeverStoredInTheClear(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	const value = "postgres://user:hunter2-canary@db/prod"
	h := f.hold("POST", "/secrets", apAgentAdmin, `{"name":"DATABASE_URL","value":"`+value+`"}`)
	if strings.Contains(string(h.Plan), "canary") {
		t.Fatalf("the plan shows the value: %s", h.Plan)
	}
	if _, _, err := f.s.Secret(context.Background(), "DATABASE_URL"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the secret was written: %v", err)
	}
	list := f.call("GET", "/approvals", apReadToken, "")
	if !strings.Contains(list.Body.String(), `"summary":"secret set DATABASE_URL"`) || strings.Contains(list.Body.String(), "canary") {
		t.Fatalf("list: %s", list.Body.String())
	}
	for _, name := range []string{"state.db", "state.db-wal"} {
		raw, err := os.ReadFile(filepath.Join(f.dir, name))
		if err == nil && bytes.Contains(raw, []byte("hunter2-canary")) {
			t.Fatalf("the secret value is in %s", name)
		}
	}
	// A person approves it, and only then does the secret exist.
	if w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if _, v, err := f.s.Secret(context.Background(), "DATABASE_URL"); err != nil || string(v) != value {
		t.Fatalf("approved secret: %q %v", v, err)
	}
}

func TestApproveExecutesTheStoredRequestAsTheAgentAndAuditsTheApprover(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"freeze for review"}`)
	f.now = f.now.Add(2 * time.Minute)
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if l, err := f.s.Lock(context.Background()); err != nil || l.Reason != "freeze for review" {
		t.Fatalf("the stored request did not run: %+v %v", l, err)
	}
	audit := f.audit()
	want := []string{
		"claude approval_request:lock acquire held " + h.ID,
		"alice approval_approve approved " + h.ID,
		"claude (approved by alice) lock_acquire succeeded",
	}
	if strings.Join(audit, "|") != strings.Join(want, "|") {
		t.Fatalf("audit:\n%s\nwant:\n%s", strings.Join(audit, "\n"), strings.Join(want, "\n"))
	}
	a, _ := f.s.Approval(context.Background(), h.ID)
	if a.Status != "approved" || a.DecidedBy != "alice" || a.Result == "" {
		t.Fatalf("approval: %+v", a)
	}
	if again := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); again.Code != http.StatusConflict {
		t.Fatalf("second approve: %d %s", again.Code, again.Body.String())
	}
}

func TestApprovedOperationReportsItsOperationAndRunsAsTheAgent(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	// api was deployed and then removed, so removing it again is a plan that needs no Docker.
	recordAppRelease(t, f.s, "api", "api", apManifestSource)
	forgetApp(t, f.s, "api")
	body := `{"app":"api","request_id":"rm-1"}`
	h := f.hold("POST", "/remove", apAgentAdmin, body)
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	var accepted struct {
		OperationID string `json:"operation_id"`
		EventsURL   string `json:"events_url"`
	}
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &accepted) != nil || accepted.OperationID == "" || w.Header().Get("Location") != accepted.EventsURL {
		t.Fatalf("approve: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	drainCtx, cancelDrain := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancelDrain()
	if err := f.ctrl.Drain(drainCtx); err != nil {
		t.Fatal(err)
	}
	op, err := f.s.Operation(context.Background(), accepted.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if op.ActorName != "claude-admin (approved by alice)" || op.ActorID == "" {
		t.Fatalf("the operation did not run as the agent: %q", op.ActorName)
	}
	if op.State == "running" {
		t.Fatal("operation did not finish")
	}
	if a, _ := f.s.Approval(context.Background(), h.ID); a.Result != "operation "+accepted.OperationID {
		t.Fatalf("result %q", a.Result)
	}
}

func TestAgentTokensCannotApproveOrReject(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"x"}`)
	for _, token := range []string{apAgentAdmin, apAgentAdminTwo, apAgentRead, apAgentDeploy, apReadToken, apDeployToken} {
		for _, verb := range []string{"approve", "reject"} {
			if w := f.call("POST", "/approvals/"+h.ID+"/"+verb, token, ""); w.Code != http.StatusForbidden {
				t.Errorf("%s with %s: %d %s", verb, token[:12], w.Code, w.Body.String())
			}
		}
	}
	if f.status(h.ID) != "pending" {
		t.Fatal("the approval was decided")
	}
	if _, err := f.s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the request ran: %v", err)
	}
	if w := f.call("POST", "/approvals/"+h.ID+"/approve", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}
}

func TestExpiredApprovalCannotRunAndIsMarkedExpired(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"x"}`)
	f.now = f.now.Add(15*time.Minute + time.Second)
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "approval expired") {
		t.Fatalf("approve after expiry: %d %s", w.Code, w.Body.String())
	}
	if f.status(h.ID) != "expired" {
		t.Fatalf("status %q", f.status(h.ID))
	}
	if _, err := f.s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("an expired request ran: %v", err)
	}
	if audit := f.audit(); audit[len(audit)-1] != "alice approval_expired expired "+h.ID {
		t.Fatalf("audit: %v", audit)
	}
	if w = f.call("POST", "/approvals/"+h.ID+"/reject", apAdminToken, ""); w.Code != http.StatusConflict {
		t.Fatalf("reject after expiry: %d", w.Code)
	}
}

func TestListingExpiresStaleRequestsAndHonoursTheConfiguredLifetime(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, func(c *Config) { c.ApprovalTTL = "2m" }, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"x"}`)
	if !h.Expires.Equal(apStartTime.Add(2 * time.Minute)) {
		t.Fatalf("expires %v", h.Expires)
	}
	f.now = f.now.Add(2 * time.Minute)
	w := f.call("GET", "/approvals?status=pending", apReadToken, "")
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("pending: %s", w.Body.String())
	}
	w = f.call("GET", "/approvals", apReadToken, "")
	if !strings.Contains(w.Body.String(), `"status":"expired"`) {
		t.Fatalf("all: %s", w.Body.String())
	}
	if w = f.call("GET", "/approvals?status=bogus", apReadToken, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad status: %d", w.Code)
	}
}

func TestApproveRefusesWhenThePlanChangedSinceTheRequest(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	recordAppRelease(t, f.s, "api", "api", apManifestSource)
	h := f.hold("POST", "/remove", apAgentAdmin, `{"app":"api","request_id":"rm-1"}`)
	// Someone removed the app after the request: what approving would do is no longer what was reviewed.
	forgetApp(t, f.s, "api")
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the plan changed since it was requested; ask for a new request") {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	a, _ := f.s.Approval(context.Background(), h.ID)
	if a.Status != "failed" || !strings.Contains(a.Result, "plan changed") {
		t.Fatalf("approval: %+v", a)
	}
	f.noOperation()
	if ops := f.call("GET", "/history/api", apReadToken, ""); strings.Contains(ops.Body.String(), `"kind":"remove"`) {
		t.Fatalf("an operation ran: %s", ops.Body.String())
	}
}

func TestScaleHeldDuringAnUpdateIsApprovedAfterIt(t *testing.T) {
	row := gateRows(t, true)["scale"]
	f := row.fixture(t)
	row.setup(f)
	updating := func(status string) {
		e := gateEngine{service: true, update: status}
		f.ctrl.Engine, f.ctrl.Hosts = e, hostOf(e)
	}
	updating("updating")
	dry := f.call(row.method, row.path, apAgentAdmin, strings.Replace(row.sample, `{`, `{"dry_run":true,`, 1))
	if dry.Code != http.StatusOK || !strings.Contains(dry.Body.String(), "the scale waits for it to end") {
		t.Fatalf("dry run: %d %s", dry.Code, dry.Body.String())
	}
	h := f.hold(row.method, row.path, apAgentAdmin, row.sample)
	updating("completed")
	if w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); w.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
}

// countedEngine is gateEngine whose service is configured for replicas.
type countedEngine struct {
	gateEngine
	replicas int
}

func (e countedEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	live, err := e.gateEngine.InspectService(ctx, name)
	live.Spec = json.RawMessage(strings.Replace(string(live.Spec), `"Replicas":1`, fmt.Sprintf(`"Replicas":%d`, e.replicas), 1))
	return live, err
}

func TestHeldScaleKeepsItsExpectedCount(t *testing.T) {
	const refusal = "role web has 6 replicas, not 2; nothing was changed"
	body := `{"app":"api","role":"web","replicas":3,"current_replicas":2,"request_id":"r"}`
	fixture := func(t *testing.T) (*approvalFixture, func(int)) {
		row := gateRows(t, true)["scale"]
		f := row.fixture(t)
		row.setup(f)
		configured := func(replicas int) {
			e := countedEngine{gateEngine{service: true}, replicas}
			f.ctrl.Engine, f.ctrl.Hosts = e, hostOf(e)
		}
		configured(2)
		return f, configured
	}
	t.Run("unchanged", func(t *testing.T) {
		f, _ := fixture(t)
		h := f.hold("POST", "/scale", apAgentDeploy, body)
		if a, err := f.s.Approval(t.Context(), h.ID); err != nil || a.Summary != "scale api/web from 2 to 3" {
			t.Fatalf("approval = %+v, %v", a, err)
		}
		if w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); w.Code != http.StatusAccepted {
			t.Fatalf("approve: %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("changed before the approval", func(t *testing.T) {
		f, configured := fixture(t)
		h := f.hold("POST", "/scale", apAgentDeploy, body)
		configured(6)
		w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), refusal) {
			t.Fatalf("approve: %d %s", w.Code, w.Body.String())
		}
		if got := f.status(h.ID); got != "failed" {
			t.Fatalf("approval status = %s, want failed", got)
		}
		f.noOperation()
		if _, err := f.s.OperationForRequest(t.Context(), "r"); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("operation of the held request: %v, want none", err)
		}
	})
	t.Run("changed before the request", func(t *testing.T) {
		f, configured := fixture(t)
		configured(6)
		w := f.call("POST", "/scale", apAgentDeploy, body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), refusal) {
			t.Fatalf("scale: %d %s", w.Code, w.Body.String())
		}
	})
}

func TestApproveRefusesWhenTheRequestingTokenIsGone(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"x"}`)
	// The agent restarts with the token removed from its configuration.
	cfg := f.cfg
	cfg.Tokens = append([]Token(nil), cfg.Tokens...)
	for i := range cfg.Tokens {
		if cfg.Tokens[i].Name == "claude" {
			cfg.Tokens = append(cfg.Tokens[:i], cfg.Tokens[i+1:]...)
			break
		}
	}
	f.h = NewDeploymentHandler(cfg, nil, nil, f.ctrl)
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "requesting token") {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if _, err := f.s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the request ran: %v", err)
	}
}

func TestRejectRecordsTheReasonAndStopsTheRequest(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"x"}`)
	if w := f.call("POST", "/approvals/"+h.ID+"/reject", apAdminToken, `{"reason":"not during the sale"}`); w.Code != http.StatusOK {
		t.Fatalf("reject: %d %s", w.Code, w.Body.String())
	}
	a, _ := f.s.Approval(context.Background(), h.ID)
	if a.Status != "rejected" || a.DecidedBy != "alice" || a.Result != "not during the sale" {
		t.Fatalf("approval: %+v", a)
	}
	if audit := f.audit(); audit[len(audit)-1] != "alice approval_reject rejected "+h.ID {
		t.Fatalf("audit: %v", audit)
	}
	if w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); w.Code != http.StatusConflict {
		t.Fatalf("approve after reject: %d", w.Code)
	}
	if w := f.call("POST", "/approvals/"+h.ID+"/reject", apAdminToken, ""); w.Code != http.StatusConflict {
		t.Fatalf("second reject: %d", w.Code)
	}
	if w := f.call("POST", "/approvals/nope/reject", apAdminToken, ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown id: %d", w.Code)
	}
	other := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"y"}`)
	if w := f.call("POST", "/approvals/"+other.ID+"/reject", apAdminToken, ""); w.Code != http.StatusOK {
		t.Fatalf("reject without a reason: %d %s", w.Code, w.Body.String())
	}
	third := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"z"}`)
	if w := f.call("POST", "/approvals/"+third.ID+"/reject", apAdminToken, `{"reason":"`+strings.Repeat("x", 201)+`"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("a long reason: %d", w.Code)
	}
	if _, err := f.s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("a rejected request ran: %v", err)
	}
}

func TestHeldRequestsWithoutADryRunGetADescriptionPlan(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	for _, tc := range []struct{ method, path, body, summary, plan string }{
		{"POST", "/backups/main-db/run", "", "backup run main-db", `{"action":"backup run","target":"main-db"}`},
		{"POST", "/jobs/nightly/run", "", "job run nightly", `{"action":"job run","target":"nightly"}`},
		{"POST", "/state-backup", "", "state backup run", `{"action":"state backup run"}`},
		{"POST", "/alerts/test", "", "alerts test", `{"action":"alerts test"}`},
	} {
		h := f.hold(tc.method, tc.path, apAgentAdmin, tc.body)
		a, err := f.s.Approval(context.Background(), h.ID)
		if err != nil || a.Summary != tc.summary || !sameJSON(t, h.Plan, []byte(tc.plan)) {
			t.Errorf("%s: %+v %s %v", tc.path, a, h.Plan, err)
		}
	}
}

func TestHeldRequestThatCannotBePlannedIsRefusedNotHeld(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	// An agent with a deploy token cannot ask for what only an administrator may do; it is told so at once.
	m, _ := manifest.DecodeJSON([]byte(apManifestSource))
	body := mustJSON(t, api.DeployRequest{App: "api", Version: apDigest, Manifest: *m, RequestID: "x", Adopt: true})
	if w := f.call("POST", "/deploys", apAgentDeploy, string(body)); w.Code != http.StatusForbidden {
		t.Fatalf("adopt: %d %s", w.Code, w.Body.String())
	}
	if w := f.call("POST", "/deploys", apAgentDeploy, "not json"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad body: %d %s", w.Code, w.Body.String())
	}
	if w := f.call("POST", "/secrets", apAgentAdmin, `{"name":"TUNNEL_TOKEN","value":"v"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("reserved secret: %d %s", w.Code, w.Body.String())
	}
	if w := f.call("POST", "/remove", apAgentAdmin, `{"app":"ghost","request_id":"r"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("remove of an unknown app: %d %s", w.Code, w.Body.String())
	}
	if got, _ := f.s.Approvals(context.Background(), "", f.now); len(got) != 0 {
		t.Fatalf("a request that has no plan was held: %+v", got)
	}
}

func TestEverySummaryIsOneShortPrintableLine(t *testing.T) {
	for _, tc := range []struct {
		rest       []string
		body, want string
	}{
		{[]string{"deploys"}, `{"app":"api","version":"1.4.2"}`, "deploy api 1.4.2"},
		{[]string{"deploys"}, `{"app":"api","version":"sha256:` + strings.Repeat("b", 64) + `"}`, "deploy api sha256:bbbbbbbbbbbb"},
		{[]string{"deploys"}, `{"app":"api","keep_version":true}`, "deploy api (keeps the current version)"},
		{[]string{"deploys"}, `{"app":"api","keep_version":true,"keep_digest":"example/api@sha256:` + strings.Repeat("c", 64) + `"}`, "deploy api (keeps sha256:cccccccccccc)"},
		{[]string{"deploys"}, `{"app":"api","keep_version":true,"keep_digest":"sha256:` + strings.Repeat("c", 64) + `"}`, "deploy api (keeps sha256:cccccccccccc)"},
		{[]string{"deploys"}, `{"app":"shop"}`, "deploy shop"},
		{[]string{"rollback"}, `{"app":"api"}`, "rollback api"},
		{[]string{"rollback"}, `{"app":"api","target_release":7}`, "rollback api to release 7"},
		{[]string{"restart"}, `{"app":"api","role":"web"}`, "restart api/web"},
		{[]string{"restart"}, `{"app":"api"}`, "restart api"},
		{[]string{"scale"}, `{"app":"api","role":"web","replicas":3}`, "scale api/web to 3"},
		{[]string{"scale"}, `{"app":"api","role":"web","replicas":0}`, "scale api/web to 0"},
		{[]string{"scale"}, `{"app":"api","role":"web","replicas":3,"current_replicas":2}`, "scale api/web from 2 to 3"},
		{[]string{"scale"}, `{"app":"api","replicas":3,"current_replicas":0}`, "scale api from 0 to 3"},
		{[]string{"exec"}, `{"app":"api","command":["rm","-rf","/"]}`, "exec api"},
		{[]string{"exec"}, `{"app":"db","service":"postgres","command":["psql"]}`, "exec db/postgres"},
		{[]string{"run"}, `{"app":"api","role":"web","command":["rake"]}`, "run api/web"},
		{[]string{"run"}, `{"app":"api","command":["rake"]}`, "run api"},
		{[]string{"prune"}, `{}`, "prune"},
		{[]string{"remove"}, `{"app":"api","volumes":true}`, "remove api and its volumes"},
		{[]string{"destroy"}, `{}`, "destroy the environment"},
		{[]string{"restore"}, `{"key":"files/a.tar.gz","into":"data2"}`, "restore files/a.tar.gz into data2"},
		{[]string{"restore"}, `{"key":"db/command/d/a.gz","app":"db","service":"postgres","command":["pg_restore","-d","prod"]}`, "restore db/command/d/a.gz into a command on db/postgres"},
		{[]string{"restore"}, `{"key":"db/command/d/a.gz","app":"web","role":"main","command":["load"]}`, "restore db/command/d/a.gz into a command on web/main"},
		{[]string{"ingress", "apply"}, `{}`, "ingress apply"},
		{[]string{"secrets"}, `{"name":"DATABASE_URL","value":"v"}`, "secret set DATABASE_URL"},
		{[]string{"secrets", "OLD"}, `{}`, "secret delete OLD"},
		{[]string{"lock", "release"}, `{}`, "lock release"},
		{[]string{"operations", "op1", "resolve"}, `{"reason":"gone"}`, "recovery resolve op1"},
		{[]string{"deploys"}, "{\"app\":\"api\\u001b[31m\\nevil\",\"version\":\"1\"}", "deploy api?[31m?evil 1"},
	} {
		// Every row but the deletes is a POST. A delete of a secret named import is covered by its own test.
		if got := summarize(tc.rest, "POST", []byte(tc.body), unchanged); got != tc.want {
			t.Errorf("%v %s: %q, want %q", tc.rest, tc.body, got, tc.want)
		}
	}
	long := summarize([]string{"deploys"}, "POST", []byte(`{"app":"`+strings.Repeat("x", 500)+`","version":"1"}`), unchanged)
	if len(long) > 120 {
		t.Errorf("summary of %d bytes", len(long))
	}
}

func TestOnlyDeployScopeSeesThePlansInTheListing(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"freeze"}`)
	type row struct {
		ID, Summary, Status string
		Plan                json.RawMessage
	}
	list := func(token string) []row {
		t.Helper()
		var rows []row
		w := f.call("GET", "/approvals", token, "")
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 1 {
			t.Fatalf("list: %d %s", w.Code, w.Body.String())
		}
		return rows
	}
	if got := list(apReadToken)[0]; got.ID != h.ID || got.Summary != "lock acquire" || got.Status != "pending" || got.Plan != nil {
		t.Fatalf("read scope: %+v", got)
	}
	if strings.Contains(f.call("GET", "/approvals", apAgentRead, "").Body.String(), `"plan"`) {
		t.Fatal("a read-scope agent token sees a plan")
	}
	for _, token := range []string{apDeployToken, apAdminToken} {
		if got := list(token)[0]; !sameJSON(t, got.Plan, []byte(`{"action":"lock acquire","message":"freeze","currently_locked":false}`)) {
			t.Fatalf("deploy or admin scope: %s", got.Plan)
		}
	}
}

func TestAManagedSecretValueInAPlanIsStoredAndListedRedacted(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	const value = "s3cret-canary-value"
	if err := f.s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "API_KEY"}, []byte(value)); err != nil {
		t.Fatal(err)
	}
	// A lock message stands for any text of a plan, such as an exec command line.
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"curl -H token:`+value+` x"}`)
	if strings.Contains(string(h.Plan), value) || !strings.Contains(string(h.Plan), "[redacted]") {
		t.Fatalf("the answer to the agent shows the value: %s", h.Plan)
	}
	a, err := f.s.Approval(context.Background(), h.ID)
	if err != nil || strings.Contains(string(a.Plan), value) || !strings.Contains(string(a.Plan), "[redacted]") {
		t.Fatalf("the stored plan: %s %v", a.Plan, err)
	}
	if w := f.call("GET", "/approvals", apAdminToken, ""); strings.Contains(w.Body.String(), value) || !strings.Contains(w.Body.String(), "[redacted]") {
		t.Fatalf("listing: %s", w.Body.String())
	}
	// The approver still runs the request as it was made, and the unchanged redacted plan matches.
	if w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if l, err := f.s.Lock(context.Background()); err != nil || !strings.Contains(l.Reason, value) {
		t.Fatalf("the approved request was altered: %+v %v", l, err)
	}
}

// A plan hides every stored secret behind the same text, so the approval must see a change that the plan cannot show.
func TestApproveRefusesWhenAHiddenValueOfThePlanChanged(t *testing.T) {
	const before, after = "canary-key-before", "canary-key-after"
	release := func(key string) string {
		return strings.Replace(apManifestSource, `"web":{}`, `"web":{"command":["serve","--key","`+key+`"]}`, 1)
	}
	for _, tc := range []struct {
		name string
		key  string // the key of the release recorded while the request is held
		want int
	}{
		{"unchanged", before, http.StatusAccepted},
		{"changed", after, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, true, nil)
			f.ctrl.Engine, f.ctrl.Hosts = gateEngine{}, hostOf(gateEngine{})
			t.Cleanup(func() { drainApprovalController(t, f.ctrl) })
			for name, value := range map[string]string{"KEY_BEFORE": before, "KEY_AFTER": after} {
				if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: name}, []byte(value)); err != nil {
					t.Fatal(err)
				}
			}
			recordAppRelease(t, f.s, "first", "api", release(before))
			body := deployBody(t, false)
			h := f.hold("POST", "/deploys", apAgentDeploy, body)
			if !strings.Contains(string(h.Plan), "[redacted]") {
				t.Fatalf("the held plan does not hide the key: %s", h.Plan)
			}
			recordAppRelease(t, f.s, "second", "api", release(tc.key))
			if again := f.hold("POST", "/deploys", apAgentDeploy, strings.Replace(body, "req-1", "req-2", 1)); !sameJSON(t, h.Plan, again.Plan) {
				t.Fatalf("the shown plans differ:\n%s\n%s", h.Plan, again.Plan)
			}
			w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
			if w.Code != tc.want {
				t.Fatalf("approve: %d %s, want %d", w.Code, w.Body.String(), tc.want)
			}
			if tc.want == http.StatusAccepted {
				return
			}
			a, err := f.s.Approval(t.Context(), h.ID)
			if err != nil || a.Status != "failed" || a.Result != "the plan changed since it was requested" || !strings.Contains(w.Body.String(), "the plan changed since it was requested; ask for a new request") {
				t.Fatalf("approve: %s, stored approval %s %q, error %v", w.Body.String(), a.Status, a.Result, err)
			}
			if _, err := f.s.OperationForRequest(t.Context(), "req-1"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("the refused request ran: %v", err)
			}
		})
	}
}

func TestApproveWithAnAbsentOrDamagedDecision(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		want         int
		status       string
	}{
		// An agent from before the decision was kept held the request.
		{"absent", `UPDATE approvals SET decision_sealed=NULL WHERE id=?`, http.StatusOK, "approved"},
		{"damaged", `UPDATE approvals SET decision_sealed=CAST(substr(decision_sealed,1,length(decision_sealed)-4)||x'00000000' AS BLOB) WHERE id=?`, http.StatusServiceUnavailable, "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, true, nil)
			h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"freeze"}`)
			db, err := sql.Open("sqlite", filepath.Join(f.dir, "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = db.ExecContext(t.Context(), tc.change, h.ID)
			if closeErr := db.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			if w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); w.Code != tc.want || f.status(h.ID) != tc.status {
				t.Fatalf("approve: %d %s, status %s; want %d and %s", w.Code, w.Body.String(), f.status(h.ID), tc.want, tc.status)
			}
			if _, err := f.s.Lock(t.Context()); (err == nil) != (tc.want == http.StatusOK) {
				t.Fatalf("lock after the approval: %v", err)
			}
		})
	}
}

func TestAnApprovalHeldBeforeAKeyRotationIsApprovedAfterIt(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	h := f.hold("POST", "/lock/acquire", apAgentDeploy, `{"message":"freeze"}`)
	// The store still opens values of the previous key, so only a second rotation proves the first one sealed them again.
	for range 2 {
		if w := f.call("POST", "/key/rotate", apAdminToken, `{}`); w.Code != http.StatusOK {
			t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
		}
	}
	if w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, ""); w.Code != http.StatusOK || f.status(h.ID) != "approved" {
		t.Fatalf("approve: %d %s, status %s", w.Code, w.Body.String(), f.status(h.ID))
	}
}

func TestSecretAndLockDryRunsReturnARealPlan(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	plan := func(path, token, body string) string {
		t.Helper()
		w := f.call("POST", path, token, body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return strings.TrimSpace(w.Body.String())
	}
	check := func(got, want string) {
		t.Helper()
		if !sameJSON(t, []byte(got), []byte(want)) {
			t.Fatalf("plan %s, want %s", got, want)
		}
	}
	const value = "dry-run-canary"
	check(plan("/secrets", apAdminToken, `{"name":"DATABASE_URL","value":"`+value+`","registry":"ghcr.io","dry_run":true}`),
		`{"action":"secret set","name":"DATABASE_URL","registry":"ghcr.io","exists":false,"services":[]}`)
	del := func() string {
		t.Helper()
		r := httptest.NewRequest("DELETE", "/v1/projects/demo/environments/lab/secrets/DATABASE_URL", strings.NewReader(`{"dry_run":true}`))
		r.Header.Set("Authorization", "Bearer "+apAdminToken)
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w.Body.String()
	}
	check(del(), `{"action":"secret delete","name":"DATABASE_URL","exists":false}`)
	if _, _, err := f.s.Secret(context.Background(), "DATABASE_URL"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("a dry run wrote: %v", err)
	}
	if w := f.call("POST", "/secrets", apAdminToken, `{"name":"DATABASE_URL","value":"`+value+`"}`); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	got := plan("/secrets", apAdminToken, `{"name":"DATABASE_URL","value":"other","dry_run":true}`)
	check(got, `{"action":"secret set","name":"DATABASE_URL","registry":"","exists":true}`)
	if strings.Contains(got, value) || strings.Contains(got, "other") {
		t.Fatal("the plan shows a value")
	}
	check(del(), `{"action":"secret delete","name":"DATABASE_URL","exists":true}`)
	if _, _, err := f.s.Secret(context.Background(), "DATABASE_URL"); err != nil {
		t.Fatalf("a dry run deleted: %v", err)
	}
	check(plan("/lock/acquire", apDeployToken, `{"message":"freeze","dry_run":true}`), `{"action":"lock acquire","message":"freeze","currently_locked":false}`)
	check(plan("/lock/release", apDeployToken, `{"dry_run":true}`), `{"action":"lock release","currently_locked":false}`)
	if w := f.call("POST", "/lock/acquire", apDeployToken, `{"message":"freeze"}`); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	check(plan("/lock/release", apDeployToken, `{"dry_run":true}`), `{"action":"lock release","currently_locked":true}`)
	check(plan("/lock/acquire", apDeployToken, `{"message":"again","dry_run":true}`), `{"action":"lock acquire","message":"again","currently_locked":true}`)
}

func TestHeldSecretSetIsRefusedWhenTheSecretAppearedSinceTheRequest(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	h := f.hold("POST", "/secrets", apAgentAdmin, `{"name":"DATABASE_URL","value":"v1"}`)
	if !sameJSON(t, h.Plan, []byte(`{"action":"secret set","name":"DATABASE_URL","registry":"","exists":false}`)) {
		t.Fatalf("plan: %s", h.Plan)
	}
	if err := f.s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "DATABASE_URL"}, []byte("someone-else")); err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the plan changed") {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if _, v, _ := f.s.Secret(context.Background(), "DATABASE_URL"); string(v) != "someone-else" {
		t.Fatalf("the secret was overwritten: %q", v)
	}
}

func TestAnApprovalStoresThePathRelativeToItsEnvironment(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	f.hold("POST", "/deploys", apAgentDeploy, deployBody(t, false))
	rows, err := f.s.Approvals(context.Background(), "pending", f.now)
	if err != nil || len(rows) != 1 {
		t.Fatalf("approvals: %v %v", rows, err)
	}
	if rows[0].Path != "deploys" {
		t.Fatalf("stored path %q, want the path after the environment", rows[0].Path)
	}
}

func TestGenerationPlanRedactionPreservesDecisions(t *testing.T) {
	mask := func(string) string { return "[redacted]" }
	var keep, generate json.RawMessage
	for _, tc := range []struct{ name, route, plan, want string }{
		{"declared keep", "generate-declared", `{"action":"secret generate declared","secrets":[{"name":"secret-name","outcome":"keep","bytes":32,"format":"hex","app":"reader","volume":"volume"}]}`, `{"action":"secret generate declared","secrets":[{"name":"[redacted]","outcome":"keep","bytes":32,"format":"hex","app":"[redacted]","volume":"[redacted]"}]}`},
		{"declared generate", "generate-declared", `{"action":"secret generate declared","secrets":[{"name":"secret-name","outcome":"generate","bytes":32,"format":"hex","app":"reader","volume":"volume"}]}`, `{"action":"secret generate declared","secrets":[{"name":"[redacted]","outcome":"generate","bytes":32,"format":"hex","app":"[redacted]","volume":"[redacted]"}]}`},
		{"declared refuse", "generate-declared", `{"action":"secret generate declared","secrets":[{"name":"secret-name","outcome":"refuse","bytes":32,"format":"hex","app":"reader","volume":"volume"}]}`, `{"action":"secret generate declared","secrets":[{"name":"[redacted]","outcome":"refuse","bytes":32,"format":"hex","app":"[redacted]","volume":"[redacted]"}]}`},
		{"named", "generate", `{"action":"secret generate","name":"secret-name","exists":false,"bytes":20,"format":"alnum","app":"reader","volume":"volume"}`, `{"action":"secret generate","name":"[redacted]","exists":false,"bytes":20,"format":"alnum","app":"[redacted]","volume":"[redacted]"}`},
		{"named exists", "generate", `{"action":"secret generate","name":"secret-name","exists":true,"bytes":32,"format":"hex"}`, `{"action":"secret generate","name":"[redacted]","exists":true,"bytes":32,"format":"hex"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := redactApprovalPlan([]string{"secrets", tc.route}, "POST", []byte(tc.plan), mask)
			if err != nil || !sameJSON(t, got, []byte(tc.want)) {
				t.Fatalf("redacted plan %s, error %v", got, err)
			}
			canonical, err := canonicalJSON(got)
			if err != nil || !bytes.Equal(got, canonical) {
				t.Fatal("plan is not canonical")
			}
			switch tc.name {
			case "declared keep":
				keep = got
			case "declared generate":
				generate = got
			}
		})
	}
	if bytes.Equal(keep, generate) {
		t.Fatal("keep and generate plans became indistinguishable")
	}
}

func TestGenerationPlanRedactionRejectsUnknownProtocolStrings(t *testing.T) {
	for _, tc := range []struct{ name, route, plan string }{
		{"named action", "generate", `{"action":"other","name":"X","exists":false,"bytes":32,"format":"hex"}`},
		{"named format", "generate", `{"action":"secret generate","name":"X","exists":false,"bytes":32,"format":"custom"}`},
		{"declared action", "generate-declared", `{"action":"other","secrets":[]}`},
		{"declared outcome", "generate-declared", `{"action":"secret generate declared","secrets":[{"name":"X","outcome":"other","bytes":32,"format":"hex"}]}`},
		{"declared format", "generate-declared", `{"action":"secret generate declared","secrets":[{"name":"X","outcome":"keep","bytes":32,"format":"custom"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := redactApprovalPlan([]string{"secrets", tc.route}, "POST", []byte(tc.plan), func(s string) string { return s }); err == nil {
				t.Fatal("unknown protocol value accepted")
			}
		})
	}
}

func TestDeclaredApprovalListRedactsMetadataButKeepsOutcome(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	engine4 := generateEngine{}
	f.ctrl.Engine = engine4
	f.ctrl.Hosts = hostOf(engine4)
	body := `{"manifest":{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}},"env":{"secret":["A_PASS"]}}},"secrets":{"A_PASS":{"generate":{"format":"hex"}}}}}`
	h := f.hold("POST", "/secrets/generate-declared", apAgentAdmin, body)
	if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "MASK"}, []byte("A_PASS")); err != nil {
		t.Fatal(err)
	}
	w := f.call("GET", "/approvals", apAdminToken, "")
	var list []struct {
		ID   string `json:"id"`
		Plan struct {
			Action  string                                   `json:"action"`
			Secrets []struct{ Name, Outcome, Format string } `json:"secrets"`
		} `json:"plan"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) != 1 || list[0].ID != h.ID || list[0].Plan.Action != "secret generate declared" || len(list[0].Plan.Secrets) != 1 || list[0].Plan.Secrets[0].Name != "[redacted]" || list[0].Plan.Secrets[0].Outcome != "generate" || list[0].Plan.Secrets[0].Format != "hex" {
		t.Fatalf("unexpected list status or plan: %d %+v", w.Code, list)
	}
}

func TestHeldDeclaredGenerateRejectsChangedState(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	engine5 := generateEngine{}
	f.ctrl.Engine = engine5
	f.ctrl.Hosts = hostOf(engine5)
	body := `{"manifest":{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}},"env":{"secret":["A_PASS"]}}},"secrets":{"A_PASS":{"generate":{"format":"hex"}}}}}`
	h := f.hold("POST", "/secrets/generate-declared", apAgentAdmin, body)
	if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "A_PASS"}, []byte("existing-value")); err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != 409 || !strings.Contains(w.Body.String(), "the plan changed") || f.status(h.ID) != "failed" {
		t.Fatalf("approval status %d", w.Code)
	}
	value, ok := storedValue(t, f, "A_PASS")
	if !ok || value != "existing-value" {
		t.Fatal("approval changed the stored value")
	}
	for _, row := range f.audit() {
		if strings.Contains(row, "secret_generate:") {
			t.Fatal("approval generated a secret after the plan changed")
		}
	}
}

func TestInvalidStoredGenerationPlanIsHiddenAndRefused(t *testing.T) {
	for _, tc := range []struct{ name, plan string }{
		{"invalid format", `{"action":"secret generate","name":"GEN_PASS","exists":false,"bytes":32,"format":"not-a-format"}`},
		{"missing exists", `{"action":"secret generate","name":"GEN_PASS","bytes":32,"format":"hex"}`},
		{"null exists", `{"action":"secret generate","name":"GEN_PASS","exists":null,"bytes":32,"format":"hex"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, true, nil)
			held := f.hold("POST", "/secrets/generate", apAgentAdmin, `{"name":"GEN_PASS"}`)
			old, err := f.s.Approval(t.Context(), held.ID)
			if err != nil {
				t.Fatal(err)
			}
			old.Plan = []byte(tc.plan)
			invalid, err := f.s.CreateApproval(t.Context(), old, []byte(`{"name":"GEN_PASS"}`))
			if err != nil {
				t.Fatal(err)
			}
			w := f.call("GET", "/approvals", apAdminToken, "")
			var entries []struct {
				ID   string          `json:"id"`
				Plan json.RawMessage `json:"plan"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &entries) != nil {
				t.Fatalf("list status %d", w.Code)
			}
			found := false
			for _, entry := range entries {
				if entry.ID == invalid.ID {
					found = true
					if len(entry.Plan) != 0 {
						t.Fatal("invalid plan was listed")
					}
				}
			}
			if !found {
				t.Fatal("approval absent from list")
			}
			w = f.call("POST", "/approvals/"+invalid.ID+"/approve", apAdminToken, "")
			if w.Code != 409 || f.status(invalid.ID) != "failed" {
				t.Fatalf("approval status %d", w.Code)
			}
			if _, ok := storedValue(t, f, "GEN_PASS"); ok {
				t.Fatal("invalid plan stored a secret")
			}
		})
	}
}

func TestHeldNamedGenerationComparesOriginalStoredPlanShape(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "GEN_PASS"}, []byte("existing-value")); err != nil {
		t.Fatal(err)
	}
	held := f.hold("POST", "/secrets/generate", apAgentAdmin, `{"name":"GEN_PASS"}`)
	old, err := f.s.Approval(t.Context(), held.ID)
	if err != nil {
		t.Fatal(err)
	}
	old.Plan = []byte(`{"action":"secret generate","name":"GEN_PASS","exists":true,"bytes":32,"format":"hex","app":null}`)
	changed, err := f.s.CreateApproval(t.Context(), old, []byte(`{"name":"GEN_PASS"}`))
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+changed.ID+"/approve", apAdminToken, "")
	if w.Code != 409 || !strings.Contains(w.Body.String(), "the plan changed") || f.status(changed.ID) != "failed" {
		t.Fatalf("status %d, expected changed plan %t", w.Code, strings.Contains(w.Body.String(), "the plan changed"))
	}
	if value, ok := storedValue(t, f, "GEN_PASS"); !ok || value != "existing-value" {
		t.Fatal("stored value changed")
	}
}

func TestDeployPlanRedactsMetadataButProtectsSelection(t *testing.T) {
	mask := func(s string) string { return strings.ReplaceAll(s, "secret", "[redacted]") }
	plan := []byte(`{"image":"repo@sha256:abc","tag":"v1","diff":{"changes":[{"area":"roles","change":"replicas secret"}]}}`)
	got, err := redactApprovalPlan([]string{"deploys"}, "POST", plan, mask)
	if err != nil || !strings.Contains(string(got), "[redacted]") {
		t.Fatalf("metadata: %s %v", got, err)
	}
	for _, p := range []string{`{"image":"repo-secret","tag":"v1"}`, `{"image":"repo","tag":"secret"}`} {
		if _, err := redactApprovalPlan([]string{"deploys"}, "POST", []byte(p), mask); err == nil {
			t.Fatal("redacted selection was accepted")
		}
	}
}

func TestApprovalPlanRedactionIsStableAcrossActors(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	gate := &approvalGate{c: f.cfg, d: f.ctrl}
	gate.serve = func(w http.ResponseWriter, r *http.Request, _ deploy.Actor, _ []string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"image": "repo@sha256:abc", "notes": []string{"value " + apAgentDeploy}})
	}
	var plans [][]byte
	for _, token := range []string{apAgentDeploy, apAdminToken} {
		r := httptest.NewRequest("POST", "/v1/projects/demo/environments/lab/deploys", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		plan, refused := gate.plan(r, deploy.Actor{}, []string{"deploys"}, "POST", r.URL.Path, []byte(`{}`))
		if refused != nil {
			t.Fatal("plan refused")
		}
		plans = append(plans, plan.shown)
	}
	if !bytes.Equal(plans[0], plans[1]) || bytes.Contains(plans[0], []byte(apAgentDeploy)) || !bytes.Contains(plans[0], []byte("[redacted]")) {
		t.Fatal("redacted plan differs between requester and approver or exposes token")
	}
	gate.serve = func(w http.ResponseWriter, r *http.Request, _ deploy.Actor, _ []string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"image": "repo@sha256:abc", "tag": apAgentDeploy})
	}
	r := httptest.NewRequest("POST", "/v1/projects/demo/environments/lab/deploys", nil)
	if _, refused := gate.plan(r, deploy.Actor{}, []string{"deploys"}, "POST", r.URL.Path, []byte(`{}`)); refused == nil {
		t.Fatal("plan with token-shaped image label was accepted")
	}
}

func TestLegacyAmbiguousDeployApprovalIsRefusedBeforeReplan(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	body := deployBody(t, false)
	held := f.hold("POST", "/deploys", apAgentDeploy, body)
	old, err := f.s.Approval(t.Context(), held.ID)
	if err != nil {
		t.Fatal(err)
	}
	other := "sha256:" + strings.Repeat("b", 64)
	ambiguous := strings.Replace(body, `"version":"`+apDigest+`"`, `"version":"`+other+`","VERSION":"`+apDigest+`"`, 1)
	legacy, err := f.s.CreateApproval(t.Context(), old, []byte(ambiguous))
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+legacy.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the plan can no longer be computed") || f.status(legacy.ID) != "failed" {
		t.Fatalf("status=%d body=%s state=%s", w.Code, w.Body.String(), f.status(legacy.ID))
	}
	f.noOperation()
}

// A deploy held by a release that accepted an app named ingress is planned again when it is approved, as a new submission.
func TestApproveRefusesAHeldDeployWithAnAppNamedIngress(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	body := deployBody(t, false)
	old, err := f.s.Approval(t.Context(), f.hold("POST", "/deploys", apAgentDeploy, body).ID)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := f.s.CreateApproval(t.Context(), old, []byte(strings.Replace(body, `"apps":{`, `"apps":{"ingress":{"kind":"image","image":"ghcr.io/acme/proxy","roles":{"web":{}}},`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+legacy.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the plan can no longer be computed") || f.status(legacy.ID) != "failed" {
		t.Fatalf("status=%d body=%s state=%s", w.Code, w.Body.String(), f.status(legacy.ID))
	}
	f.noOperation()
}

func TestTheGateAsksForThePlanOutOfBandAndNeverRewritesTheBody(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	gate := &approvalGate{c: f.cfg, d: f.ctrl, tokens: newTokenSource(f.cfg, f.s)}
	type call struct {
		plan bool
		body string
	}
	var calls []call
	gate.serve = func(w http.ResponseWriter, r *http.Request, _ deploy.Actor, _ []string) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{planning(r), string(b)})
		_, _ = w.Write([]byte(`{"action":"lock acquire"}`))
	}
	body := `{ "message" : "m" }`
	r := httptest.NewRequest("POST", "/lock/acquire", strings.NewReader(body))
	r.URL.Path = "lock/acquire"
	r.Header.Set("Authorization", "Bearer "+apAgentDeploy)
	actor, _, status := authenticate(gate.tokens, r)
	if status != 200 {
		t.Fatal(status)
	}
	w := httptest.NewRecorder()
	if !gate.hold(w, r, actor, []string{"lock", "acquire"}) {
		t.Fatal("not held")
	}
	var held held
	if json.Unmarshal(w.Body.Bytes(), &held) != nil || held.ID == "" {
		t.Fatalf("hold: %d %s", w.Code, w.Body.String())
	}
	a, err := f.s.Approval(t.Context(), held.ID)
	if err != nil {
		t.Fatal(err)
	}
	approved := httptest.NewRecorder()
	gate.approve(approved, r, state.Actor{ID: "human", Name: "human"}, a)
	if approved.Code != 200 {
		t.Fatalf("approve: %d %s", approved.Code, approved.Body.String())
	}
	if !reflect.DeepEqual(calls, []call{{true, body}, {true, body}, {false, body}}) {
		t.Fatalf("calls: %+v", calls)
	}
	calls = nil
	dry := `{"message":"m","dry_run":true}`
	r = httptest.NewRequest("POST", "/lock/acquire", strings.NewReader(dry))
	w = httptest.NewRecorder()
	if !gate.hold(w, r, actor, []string{"lock", "acquire"}) || !reflect.DeepEqual(calls, []call{{true, dry}}) {
		t.Fatalf("dry run: %d calls=%+v", w.Code, calls)
	}
	rows, err := f.s.Approvals(t.Context(), "pending", f.now)
	if err != nil || len(rows) != 0 {
		t.Fatalf("dry run created an approval: %+v %v", rows, err)
	}
}

func TestSupportsDryRunMatchesTheRoutesThatHaveOne(t *testing.T) {
	for _, path := range []string{"deploys", "apply", "rollback", "restart", "scale", "exec", "run", "prune", "remove", "destroy", "restore", "ingress/apply", "secrets", "secrets/x", "secrets/import", "secrets/generate", "secrets/generate-declared", "lock/acquire", "lock/release", "operations/x/resolve", "operations/x/cancel"} {
		method := "POST"
		if path == "secrets/x" {
			method = "DELETE"
		}
		if !supportsDryRun(restOf(path), method) {
			t.Errorf("%s has a dry run", path)
		}
	}
	for _, path := range []string{"images/resolve", "images/tags", "jobs/x/run", "jobs/x/cancel", "backups/x/run", "state-backup", "alerts/test", "key/rotate", "cluster/checks/public_ports/accept", "tokens", "tokens/x", "sessions", "approvals/x/approve", "approvals/x/reject"} {
		if supportsDryRun(restOf(path), "POST") {
			t.Errorf("%s has no dry run", path)
		}
	}
}

func TestDeployPlanKeepsFixedKeysWhenSecretsMatch(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	for i, value := range []string{"tag", "image"} {
		if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: fmt.Sprintf("SECRET_%d", i)}, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	gate := &approvalGate{c: f.cfg, d: f.ctrl}
	gate.serve = func(w http.ResponseWriter, r *http.Request, _ deploy.Actor, _ []string) {
		_, _ = w.Write([]byte(`{"image":"repo@sha256:abc","tag":"v1","ingress":{"connector":{"image":"other@sha256:abc","tag":"v2"}},"diff":{"changes":[{"area":"env","change":"tag and image"}]},"compose":{"project":"image","services":[{"name":"tag","action":"keep"}],"volumes":[]}}`))
	}
	r := httptest.NewRequest("POST", "/v1/projects/demo/environments/lab/deploys", nil)
	a, err := gate.plan(r, deploy.Actor{}, []string{"deploys"}, "POST", r.URL.Path, []byte(`{}`))
	if err != nil {
		t.Fatal("first plan refused")
	}
	b, err := gate.plan(r, deploy.Actor{}, []string{"deploys"}, "POST", r.URL.Path, []byte(`{}`))
	if err != nil || !bytes.Equal(a.shown, b.shown) || a.decision != b.decision {
		t.Fatal("plan not stable")
	}
	var plan struct {
		Image   string `json:"image"`
		Tag     string `json:"tag"`
		Ingress struct {
			Connector struct {
				Image string `json:"image"`
				Tag   string `json:"tag"`
			} `json:"connector"`
		} `json:"ingress"`
		Diff struct {
			Changes []struct {
				Area   string `json:"area"`
				Change string `json:"change"`
			} `json:"changes"`
		} `json:"diff"`
		Compose struct {
			Project  string `json:"project"`
			Services []struct {
				Name   string `json:"name"`
				Action string `json:"action"`
			} `json:"services"`
		} `json:"compose"`
	}
	if json.Unmarshal(a.shown, &plan) != nil || plan.Image != "repo@sha256:abc" || plan.Tag != "v1" || plan.Ingress.Connector.Image != "other@sha256:abc" || plan.Ingress.Connector.Tag != "v2" || len(plan.Diff.Changes) != 1 || plan.Diff.Changes[0].Area != "env" || plan.Diff.Changes[0].Change != "[redacted] and [redacted]" || plan.Compose.Project != "[redacted]" || len(plan.Compose.Services) != 1 || plan.Compose.Services[0].Name != "[redacted]" || plan.Compose.Services[0].Action != "keep" {
		t.Fatalf("invalid redacted deploy plan: %s", a.shown)
	}
}

func TestSuccessfulHistoryCarriesOperationID(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	m, err := manifest.DecodeJSON([]byte(apManifestSource))
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := f.s.Admit(t.Context(), state.Admission{RequestID: "history", ActorID: "ci", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.s.Finish(t.Context(), op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: apDigest, Tag: "v1", Manifest: mustJSON(t, m)}}); err != nil {
		t.Fatal(err)
	}
	w := f.call("GET", "/history/api", apReadToken, "")
	var rows []struct {
		OperationID string `json:"operation_id"`
		Tag         string `json:"tag"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].OperationID != op.ID || rows[0].Tag != "v1" {
		t.Fatalf("history response %d: %s", w.Code, w.Body.String())
	}
	if publicRelease(state.Release{App: "api"}).OperationID != "" {
		t.Fatal("legacy history exposed an empty operation ID")
	}
}

func TestGenerationPlanReadsProducerExists(t *testing.T) {
	for _, exists := range []bool{false, true} {
		plan := api.SecretGeneratePlan{Action: "secret generate", Name: "PRIVATE", Format: "hex", Bytes: 32, Exists: exists}
		var wire bytes.Buffer
		if err := json.NewEncoder(&wire).Encode(plan); err != nil {
			t.Fatal(err)
		}
		got, err := redactApprovalPlan([]string{"secrets", "generate"}, "POST", wire.Bytes(), func(string) string { return "[redacted]" })
		plan.Name = "[redacted]"
		var redacted api.SecretGeneratePlan
		if err != nil || json.Unmarshal(got, &redacted) != nil || redacted != plan {
			t.Fatalf("redacted generation plan %s: %v", got, err)
		}
	}
}

func TestGenerationPlanKeepsExistsValidation(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		valid        bool
	}{
		{"absent", "", false},
		{"null", `,"exists":null`, false},
		{"false", `,"exists":false`, true},
		{"wrong type before valid", `,"exists":"yes","EXISTS":true`, false},
		{"null last", `,"exists":true,"EXISTS":null`, false},
		{"false last", `,"exists":true,"EXISTS":false`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := []byte(`{"action":"secret generate","name":"SECRET","format":"hex","bytes":32` + tc.fields + "}")
			got, err := redactApprovalPlan([]string{"secrets", "generate"}, "POST", wire, func(s string) string { return s })
			if (err == nil) != tc.valid {
				t.Fatalf("plan %s, error %v", got, err)
			}
			if tc.valid {
				var plan api.SecretGeneratePlan
				if json.Unmarshal(got, &plan) != nil || plan.Exists {
					t.Fatalf("expected last false decision: %s", got)
				}
			}
		})
	}
}

// hostnameCompose is the Docker and Compose of a Compose app db whose web service runs as containers. Its up fails, so an
// approved deploy ends at once: these tests judge the approval, not the rollout.
type hostnameCompose struct {
	generateComposeEngine
	mu         sync.Mutex
	containers []engine.ComposeContainer
	config     string // answers `config`; "" is a web service with no container name
	up         int
}

func (e *hostnameCompose) ComposeContainers(context.Context, string) ([]engine.ComposeContainer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.containers), nil
}

func (e *hostnameCompose) reverse() {
	e.mu.Lock()
	defer e.mu.Unlock()
	slices.Reverse(e.containers)
}

func (e *hostnameCompose) Run(_ context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	switch strings.Join(r.Args(), " ") {
	case "config --format json --no-env-resolution":
		if e.config != "" {
			return []byte(e.config), nil, nil
		}
		return []byte(`{"services":{"web":{"image":"alpine:3.20","networks":{"env":null}}},"networks":{"env":{"name":"overlay","external":true}}}`), nil, nil
	case "config --hash *":
		return []byte("web hash-web\n"), nil, nil
	}
	if r.Args()[0] == "up" {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.up++
	}
	return nil, nil, fmt.Errorf("unexpected Compose arguments: %v", r.Args())
}

func TestComposeApprovalReplansIdentically(t *testing.T) {
	const manifestJSON = `{"project":"demo","network":"overlay","ingress":{"cloudflare":{"account_id":"acct","api_token_secret":"CF_TOKEN","image":"cloudflare/cloudflared@sha256:` + "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" + `"}},"apps":{"db":{"kind":"compose","file":"compose.yaml","hostnames":[{"hostname":"web.example.com","service":"web","port":80},{"hostname":"a.example.com","service":"web","port":81}]}}}`
	replica := func(n int) engine.ComposeContainer {
		return engine.ComposeContainer{ID: fmt.Sprintf("web-%d", n), Name: fmt.Sprintf("demo-lab-db-web-%d", n), Service: "web", State: "running", Number: n, ConfigHash: "hash-web", Networks: []string{"net"}}
	}
	for _, tc := range []struct {
		name    string
		applied bool
		change  func(e *hostnameCompose, fake *cftest.Fake, zone string)
		want    int
	}{
		{"unchanged target", true, func(*hostnameCompose, *cftest.Fake, string) {}, http.StatusAccepted},
		{"held before apply", false, func(*hostnameCompose, *cftest.Fake, string) {}, http.StatusAccepted},
		{"changed target", true, func(e *hostnameCompose, _ *cftest.Fake, _ string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.containers = slices.DeleteFunc(e.containers, func(c engine.ComposeContainer) bool { return c.Number == 2 })
		}, http.StatusConflict},
		{"new conflict", true, func(_ *hostnameCompose, fake *cftest.Fake, zone string) {
			fake.AddRecord(zone, cloudflare.DNSRecord{Type: "A", Name: "web.example.com", Content: "203.0.113.7"})
		}, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
			f.ctrl.StateDir = f.dir
			compose := &hostnameCompose{containers: []engine.ComposeContainer{replica(3), replica(2)}}
			f.ctrl.Engine, f.ctrl.Compose = compose, compose
			f.ctrl.Hosts = hostOf(compose)
			t.Cleanup(func() { drainApprovalController(t, f.ctrl) })
			ctx := context.Background()
			if err := f.s.PutSecret(ctx, state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(ingressTestCFToken)); err != nil {
				t.Fatal(err)
			}
			fake := cftest.New(ingressTestCFToken, "acct")
			zone := fake.AddZone("example.com")
			srv := httptest.NewServer(fake.Handler())
			t.Cleanup(srv.Close)
			f.ctrl.CloudflareURL = srv.URL + "/client/v4"
			if tc.applied {
				op, _, err := f.s.Admit(ctx, state.Admission{RequestID: "seed-tunnel", ActorID: "human", Kind: "ingress", App: manifest.ConnectorAppName, PublicRequest: []byte(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				if err = f.s.SetIngress(ctx, op.ID, state.IngressState{AccountID: "acct", APITokenSecret: "CF_TOKEN", TunnelID: fake.AddTunnel("demo-lab", true), TunnelName: "demo-lab", DNS: true}); err != nil {
					t.Fatal(err)
				}
				if err = f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
					t.Fatal(err)
				}
				recordAppRelease(t, f.s, "seed", manifest.ConnectorAppName, `{"project":"demo","network":"overlay","apps":{"ingress":{"kind":"image","image":"cloudflare/cloudflared","roles":{"connector":{}}}}}`)
			}
			body := `{"app":"db","request_id":"deploy-db","compose_file":"services:\n  web:\n    image: alpine:3.20\n","manifest":` + manifestJSON + `}`
			dry := f.call(http.MethodPost, "/deploys", apAdminToken, strings.Replace(body, `{"app"`, `{"dry_run":true,"app"`, 1))
			h := f.hold(http.MethodPost, "/deploys", apAgentDeploy, body)
			if dry.Code != http.StatusOK || !sameJSON(t, h.Plan, dry.Body.Bytes()) {
				t.Fatalf("held plan differs from the dry run: %d\n%s\n%s", dry.Code, h.Plan, dry.Body.String())
			}
			var plan api.DeployPlan
			if err := json.Unmarshal(h.Plan, &plan); err != nil {
				t.Fatal(err)
			}
			if tc.applied && (plan.Ingress == nil || len(plan.Ingress.Changes) != 2 || plan.Ingress.Changes[1].Target != "http://demo-lab-db-web-2:80") {
				t.Fatalf("held plan has no Compose ingress decision: %s", h.Plan)
			}
			if !tc.applied && (plan.Ingress != nil || !slices.Contains(plan.Notes, "hostname web.example.com: service web, target http://demo-lab-db-web-2:80")) {
				t.Fatalf("held plan does not name the held hostnames: %s", h.Plan)
			}
			// Docker lists the same containers in another order: the decision cannot depend on it.
			compose.reverse()
			again := f.call(http.MethodPost, "/deploys", apAdminToken, strings.Replace(body, `{"app"`, `{"dry_run":true,"app"`, 1))
			if !bytes.Equal(again.Body.Bytes(), dry.Body.Bytes()) {
				t.Fatalf("reversed inventory changed the plan:\n%s\n%s", dry.Body.String(), again.Body.String())
			}
			tc.change(compose, fake, zone)
			w := f.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, "")
			if w.Code != tc.want {
				t.Fatalf("approval %d %s, want %d", w.Code, w.Body.String(), tc.want)
			}
			if tc.want == http.StatusConflict && f.status(h.ID) != "failed" {
				t.Fatalf("approval status %s, want failed", f.status(h.ID))
			}
		})
	}
}

func (e *hostnameCompose) InspectVolume(_ context.Context, name string) (engine.VolumeInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.volumes[name] {
		return engine.VolumeInfo{}, &engine.StatusError{Code: http.StatusNotFound}
	}
	return engine.VolumeInfo{Driver: "local"}, nil
}

// TestComposeApprovalWithAHiddenVolumeName: the held plan names the volume by its key, the approval compares equal and
// runs, and a volume that came to exist meanwhile still refuses it.
func TestComposeApprovalWithAHiddenVolumeName(t *testing.T) {
	const secret = "S3cr3t"
	for _, tc := range []struct {
		name    string
		appears bool
		want    int
	}{{"unchanged", false, http.StatusAccepted}, {"the volume appeared", true, http.StatusConflict}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
			f.ctrl.StateDir = f.dir
			compose := &hostnameCompose{config: `{"services":{"web":{"image":"alpine:3.20"}},"volumes":{"a":{"name":"a-` + secret + `"},"b":{"name":"b-` + secret + `"}}}`}
			compose.volumes = map[string]bool{}
			f.ctrl.Engine, f.ctrl.Compose, f.ctrl.Hosts = compose, compose, hostOf(compose)
			t.Cleanup(func() { drainApprovalController(t, f.ctrl) })
			ctx := context.Background()
			if err := f.s.PutSecret(ctx, state.Actor{ID: "human", Name: "human"}, state.SecretInfo{Name: "TOKEN"}, []byte(secret)); err != nil {
				t.Fatal(err)
			}
			h := f.hold(http.MethodPost, "/deploys", apAgentDeploy, `{"app":"db","request_id":"deploy-db","compose_file":"services:\n  web:\n    image: alpine:3.20\n","manifest":{"project":"demo","network":"overlay","apps":{"db":{"kind":"compose","file":"compose.yaml","env":{"secret":["TOKEN"]}}}}}`)
			var plan api.DeployPlan
			if err := json.Unmarshal(h.Plan, &plan); err != nil {
				t.Fatal(err)
			}
			if want := []api.ComposeVolume{{Name: "a (name not shown)", Action: "create"}, {Name: "b (name not shown)", Action: "create"}}; plan.Compose == nil || !slices.Equal(plan.Compose.Volumes, want) {
				t.Fatalf("held plan %s, want volumes %+v", h.Plan, want)
			}
			compose.mu.Lock()
			compose.volumes["a-"+secret] = tc.appears
			compose.mu.Unlock()
			w := f.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, "")
			if w.Code != tc.want {
				t.Fatalf("approval %d %s, want %d", w.Code, w.Body.String(), tc.want)
			}
			drainApprovalController(t, f.ctrl)
			compose.mu.Lock()
			defer compose.mu.Unlock()
			if ran := compose.up > 0; ran != (tc.want == http.StatusAccepted) {
				t.Fatalf("up ran %d times", compose.up)
			}
		})
	}
}
