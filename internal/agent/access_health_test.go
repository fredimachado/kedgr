package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/cloudflare/cftest"
	"kedgr/internal/deploy"
	"kedgr/internal/monitor"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// handlerTransport serves requests in memory with h, so a test in a synctest bubble can make them. before, when set, runs
// first and can refuse the request; after, when set, can change the body of the answer.
type handlerTransport struct {
	h      http.Handler
	before func(*http.Request) error
	after  func(*http.Request, []byte) []byte
}

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.before != nil {
		if err := t.before(r); err != nil {
			return nil, err
		}
	}
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	if t.after != nil {
		rec.Body = bytes.NewBuffer(t.after(r, rec.Body.Bytes()))
	}
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

const accessTestAccount = "acct"

var accessTestScope = scope.ID{Project: "demo", Environment: "lab"}

const (
	accessHealthy     = "every published protected hostname has its Access application, policy and connector guard"
	accessUnavailable = "Cloudflare Access unavailable"
)

// accessFixture is the lab environment of demo with managed ingress, an Access family policy and a protected application
// and connector guard for each protected hostname, in a fake Cloudflare account the agent reaches in memory. The account
// also holds an unmarked application of other.example.com, created first, which the environment does not manage.
// accessRequests counts the agent's Access requests; block, when set, runs before each of them. edit, when set,
// changes one of Cloudflare's successful answers.
type accessFixture struct {
	t              *testing.T
	s              *state.Store
	dir            string // the state directory
	cf             *cftest.Fake
	api            *cloudflare.Client
	ctrl           *deploy.Controller
	tunnel         string
	provider       string
	family         cloudflare.AccessPolicy
	apps           map[string]cloudflare.AccessApp
	accessRequests atomic.Int32
	accessMu       sync.Mutex
	accessPaths    []string
	block          func(*http.Request) error
	edit           answerEdit
	requests       int
}

// answerEdit changes one member of the answer to a GET of the path ending in path, as an incomplete Cloudflare answer
// would. member is the member's path from the top of the answer, such as "result.policies", and value its new JSON, or
// empty to leave the member out.
type answerEdit struct{ path, member, value string }

func newAccessFixture(t *testing.T, protected ...string) *accessFixture {
	t.Helper()
	ctx := context.Background()
	f := &accessFixture{t: t, cf: cftest.New(ingressTestCFToken, accessTestAccount), apps: map[string]cloudflare.AccessApp{}}
	f.s = openIngressStoreWithOpener(t, func(dir, key, environment string) (*state.Store, error) {
		f.dir = dir
		return state.OpenForTest(dir, key, environment)
	})
	if err := f.s.PutSecret(ctx, state.Actor{ID: "admin"}, state.SecretInfo{Name: "CF_TOKEN"}, []byte(ingressTestCFToken)); err != nil {
		t.Fatal(err)
	}
	const base = "http://cloudflare.test/client/v4"
	f.api = &cloudflare.Client{BaseURL: base, Token: ingressTestCFToken, HTTP: &http.Client{Transport: handlerTransport{h: f.cf.Handler()}}}
	agentHTTP := &http.Client{Transport: handlerTransport{h: f.cf.Handler(), before: func(r *http.Request) error {
		if !strings.Contains(r.URL.Path, "/access/") {
			return nil
		}
		f.accessRequests.Add(1)
		f.accessMu.Lock()
		f.accessPaths = append(f.accessPaths, r.Method+" "+r.URL.Path)
		f.accessMu.Unlock()
		if f.block != nil {
			return f.block(r)
		}
		return nil
	}, after: f.answer}}
	f.ctrl = &deploy.Controller{Store: f.s, Project: "demo", Environment: "lab", CloudflareURL: base, CloudflareHTTP: agentHTTP}
	f.tunnel = f.cf.AddTunnel("demo-lab", true)
	f.cf.SetTunnelStatus(f.tunnel, "healthy", 1)
	idp, err := f.api.CreateOneTimePIN(ctx, accessTestAccount)
	if err != nil {
		t.Fatal(err)
	}
	f.provider = idp.ID
	manual := f.policy("manual")
	f.app("other.example.com", "manual-app", manual.ID)
	f.family = f.policy(cloudflare.AccessName(accessTestScope, "policy", "family"))
	intents := []state.AccessIntent{{Hostname: "pub.example.com", App: "pub", Role: "web"}}
	for _, host := range protected {
		intents = append(intents, state.AccessIntent{Hostname: host, App: strings.TrimSuffix(host, ".example.com"), Role: "web", Policy: "family"})
	}
	f.locked(func(opID string) error {
		if err := f.s.SetIngress(ctx, opID, state.IngressState{AccountID: accessTestAccount, APITokenSecret: "CF_TOKEN", TunnelID: f.tunnel, TunnelName: "demo-lab", DNS: true, AccessSession: "168h"}); err != nil {
			return err
		}
		if err := f.s.SetAccessIntents(ctx, opID, intents); err != nil {
			return err
		}
		if err := f.route(opID, "pub.example.com"); err != nil {
			return err
		}
		if len(protected) == 0 {
			return nil
		}
		return f.s.SetAccessPolicy(ctx, opID, state.AccessPolicy{AccountID: accessTestAccount, Name: "family", PolicyID: f.family.ID, Created: true})
	})
	for _, host := range protected {
		f.protect(host)
	}
	f.writeGuards()
	return f
}

// answer applies the fixture's edit to the answer it names and leaves every other answer alone.
func (f *accessFixture) answer(r *http.Request, body []byte) []byte {
	if f.edit.path == "" || r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, f.edit.path) {
		return body
	}
	out, err := editMember(body, strings.Split(f.edit.member, "."), f.edit.value)
	if err != nil {
		f.t.Errorf("edit %+v of %s: %v", f.edit, body, err)
		return body
	}
	return out
}

// editMember sets the member at path in the object raw to value, or removes it when value is empty. A member that is not
// there is an error, because then the edit would test nothing.
func editMember(raw json.RawMessage, path []string, value string) (json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, err
	}
	member, ok := object[path[0]]
	if !ok {
		return nil, errors.New("no member " + path[0])
	}
	switch {
	case len(path) > 1:
		inner, err := editMember(member, path[1:], value)
		if err != nil {
			return nil, err
		}
		object[path[0]] = inner
	case value == "":
		delete(object, path[0])
	default:
		object[path[0]] = json.RawMessage(value)
	}
	return json.Marshal(object)
}

// withoutReusable leaves the reusable flag out of the family policy's detail.
func (f *accessFixture) withoutReusable() answerEdit {
	return answerEdit{path: "/access/policies/" + f.family.ID, member: "result.reusable"}
}

// appEdit changes a member of the detail of host's application, and configEdit one of the tunnel configuration's answer.
func (f *accessFixture) appEdit(host, member, value string) answerEdit {
	return answerEdit{"/access/apps/" + f.apps[host].ID, member, value}
}

func (f *accessFixture) configEdit(member, value string) answerEdit {
	return answerEdit{"/cfd_tunnel/" + f.tunnel + "/configurations", member, value}
}

// locked runs fn under an operation's environment lock, as the deploy that records Access state does.
func (f *accessFixture) locked(fn func(opID string) error) {
	f.t.Helper()
	ctx := context.Background()
	f.requests++
	op, _, err := f.s.Admit(ctx, state.Admission{RequestID: "access-" + string(rune('a'+f.requests)), ActorID: "admin", Kind: "ingress", App: "ingress", PublicRequest: []byte(`{}`)})
	if err != nil {
		f.t.Fatal(err)
	}
	if err = fn(op.ID); err != nil {
		f.t.Fatal(err)
	}
	if err = f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *accessFixture) policy(name string) cloudflare.AccessPolicy {
	f.t.Helper()
	p, err := f.api.CreateAccessPolicy(context.Background(), accessTestAccount, cloudflare.AccessPolicySpec{Name: name, Decision: "allow",
		Include: []cloudflare.AccessRule{{Email: &cloudflare.AccessEmail{Email: "a@example.com"}}}})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *accessFixture) appSpec(host, name, policyID string) cloudflare.AccessAppSpec {
	return cloudflare.AccessAppSpec{Name: name, Type: "self_hosted", Destinations: []cloudflare.AccessDestination{{Type: "public", URI: host}},
		AllowedIDPs: []string{f.provider}, AutoRedirectToIdentity: true, SessionDuration: "168h", Policies: []cloudflare.AccessPolicyLink{{ID: policyID, Precedence: 1}}}
}

func (f *accessFixture) app(host, name, policyID string) cloudflare.AccessApp {
	f.t.Helper()
	a, err := f.api.CreateAccessApp(context.Background(), accessTestAccount, f.appSpec(host, name, policyID))
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

// route records host's route, as the publication of its rule does.
func (f *accessFixture) route(opID, host string) error {
	return f.s.SetIngressRoute(context.Background(), opID, state.IngressRoute{Hostname: host, App: strings.TrimSuffix(host, ".example.com"), Role: "web", Service: "http://demo-lab-web:8080", RouteCreated: true})
}

// intend records that hosts are meant to be protected by the family policy, as a run does before it publishes them.
func (f *accessFixture) intend(hosts ...string) {
	f.t.Helper()
	var intents []state.AccessIntent
	for _, host := range hosts {
		intents = append(intents, state.AccessIntent{Hostname: host, App: strings.TrimSuffix(host, ".example.com"), Role: "web", Policy: "family"})
	}
	f.locked(func(opID string) error { return f.s.SetAccessIntents(context.Background(), opID, intents) })
}

// protect creates host's application under the family policy and records it and the route, as a publication does.
func (f *accessFixture) protect(host string) {
	f.t.Helper()
	a := f.app(host, cloudflare.AccessName(accessTestScope, "app", host), f.family.ID)
	f.apps[host] = a
	f.locked(func(opID string) error {
		if err := f.s.SetAccessApplication(context.Background(), opID, state.AccessApplication{Hostname: host, App: strings.TrimSuffix(host, ".example.com"), Role: "web",
			AccountID: accessTestAccount, AppID: a.ID, Policy: "family", PolicyID: f.family.ID, Audience: a.AUD, TeamName: "fixture", Session: "168h", Created: true}); err != nil {
			return err
		}
		return f.route(opID, host)
	})
}

// writeGuards sets the tunnel configuration: a rule for pub.example.com and one guarded by its application for each
// protected hostname.
func (f *accessFixture) writeGuards() {
	f.t.Helper()
	rules := []map[string]any{{"hostname": "pub.example.com", "service": "http://demo-lab-pub-web:8080"}}
	for _, host := range slices.Sorted(maps.Keys(f.apps)) {
		rules = append(rules, map[string]any{"hostname": host, "service": "http://demo-lab-web:8080",
			"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "fixture", "audTag": []string{f.apps[host].AUD}}}})
	}
	f.setRules(rules)
}

func (f *accessFixture) setRules(rules []map[string]any) {
	f.t.Helper()
	raw, err := json.Marshal(map[string]any{"ingress": append(rules, map[string]any{"service": "http_status:404"})})
	if err != nil {
		f.t.Fatal(err)
	}
	f.cf.SetConfig(f.tunnel, raw)
}

// accessConfig uses the package's refused Cloudflare default; the Access check reaches the fake through the controller.
func accessConfig() Config {
	return monitoringConfig("")
}

// doctorCheck runs the doctor of a newly started agent on the fixture's state and returns its ingress_access check, if any.
func (f *accessFixture) doctorCheck() (api.Check, bool) {
	f.t.Helper()
	h := NewDeploymentHandler(accessConfig(), nil, nil, f.ctrl)
	w := serveRequest(f.t, h, http.MethodGet, "/v1/projects/demo/environments/lab/doctor", monitoringToken("a"))
	if w.Code != http.StatusOK {
		f.t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
	}
	var report api.DoctorReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		f.t.Fatal(err)
	}
	for _, c := range report.Checks {
		if c.Name == "ingress_access" {
			return c, true
		}
	}
	return api.Check{}, false
}

// accessChecks are the ingress_access checks of a monitor of the fixture's environment.
func accessChecks(w *Monitoring) func(context.Context) []monitor.Check {
	return func(ctx context.Context) []monitor.Check {
		return slices.DeleteFunc(w.checks(ctx), func(c monitor.Check) bool { return c.Name() != "ingress_access" })
	}
}

// evaluate starts a monitor on the fixture's state, as an agent start does, lets its first round of checks finish and
// returns the alerts it sent. Call it in a synctest bubble.
func (f *accessFixture) evaluate() []monitor.Alert {
	w := NewMonitoring(accessConfig(), nil, f.ctrl, func(string) {})
	recorder := &hostedAlertRecorder{}
	w.mon.Checks = accessChecks(w)
	w.mon.Notifier = func(context.Context) (monitor.Notifier, time.Duration, error) { return recorder, 0, nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.mon.Run(ctx)
	}()
	synctest.Wait()
	cancel()
	<-done
	return recorder.alerts
}

// storedAccess is the monitor's stored ingress_access state, and whether there is one.
func (f *accessFixture) storedAccess() (state.CheckState, bool) {
	f.t.Helper()
	checks, err := f.s.Checks(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	for _, c := range checks {
		if c.Name == "ingress_access" {
			return c, true
		}
	}
	return state.CheckState{}, false
}

func TestDoctorAccessProtection(t *testing.T) {
	critical := func(detail string) api.Check {
		return api.Check{Name: "ingress_access", Critical: true, Detail: detail}
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		alter func(f *accessFixture)
		want  api.Check
		check func(t *testing.T, f *accessFixture)
	}{
		{"healthy", func(*accessFixture) {}, api.Check{Name: "ingress_access", OK: true, Critical: true, Detail: accessHealthy}, nil},
		{"application deleted", func(f *accessFixture) { f.cf.DeleteAccessApp(f.apps["api.example.com"].ID) }, critical("api.example.com: no Access application"), func(t *testing.T, f *accessFixture) {
			f.accessMu.Lock()
			paths := slices.Clone(f.accessPaths)
			f.accessMu.Unlock()
			wantPath := "GET /client/v4/accounts/" + accessTestAccount + "/access/apps/" + f.apps["api.example.com"].ID
			if !slices.Contains(paths, wantPath) {
				t.Errorf("Access requests %v did not include missing app detail %s", paths, wantPath)
			}
			for _, p := range paths {
				if strings.HasSuffix(p, "/access/apps") || strings.HasSuffix(p, "/access/policies") || strings.HasSuffix(p, "/access/identity_providers") {
					t.Errorf("unexpected collection Access request %s in %v", p, paths)
				}
			}
		}},
		{"destination changed", func(f *accessFixture) {
			spec := f.appSpec("api2.example.com", cloudflare.AccessName(accessTestScope, "app", "api.example.com"), f.family.ID)
			if _, err := f.api.UpdateAccessApp(ctx, accessTestAccount, f.apps["api.example.com"].ID, spec); err != nil {
				t.Fatal(err)
			}
		}, critical("api.example.com: Access application does not protect it"), nil},
		{"policy detached", func(f *accessFixture) {
			other := f.policy("other")
			spec := f.appSpec("api.example.com", cloudflare.AccessName(accessTestScope, "app", "api.example.com"), other.ID)
			if _, err := f.api.UpdateAccessApp(ctx, accessTestAccount, f.apps["api.example.com"].ID, spec); err != nil {
				t.Fatal(err)
			}
		}, critical("api.example.com: Access policy not attached"), nil},
		{"guard removed", func(f *accessFixture) {
			f.setRules([]map[string]any{{"hostname": "api.example.com", "service": "http://demo-lab-web:8080"},
				{"hostname": "web.example.com", "service": "http://demo-lab-web:8080",
					"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "fixture", "audTag": []string{f.apps["web.example.com"].AUD}}}}})
		}, critical("api.example.com: no connector guard"), nil},
		{"guard requires another audience", func(f *accessFixture) {
			f.setRules([]map[string]any{
				{"hostname": "api.example.com", "service": "http://demo-lab-web:8080",
					"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "fixture", "audTag": []string{f.apps["web.example.com"].AUD}}}},
				{"hostname": "web.example.com", "service": "http://demo-lab-web:8080",
					"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "fixture", "audTag": []string{f.apps["web.example.com"].AUD}}}}})
		}, critical("api.example.com: connector guard does not match"), nil},
		{"stale recorded audience", func(f *accessFixture) {
			rows, err := f.s.AccessApplications(ctx, "api")
			if err != nil || len(rows) != 1 || rows[0].Hostname != "api.example.com" {
				t.Fatalf("recorded applications for api: %+v (%v)", rows, err)
			}
			row := rows[0]
			row.Audience = "stale-audience"
			if row.Audience == f.apps["api.example.com"].AUD {
				t.Fatalf("stale audience unexpectedly matched live audience %q", row.Audience)
			}
			f.locked(func(opID string) error {
				return f.s.SetAccessApplication(ctx, opID, row)
			})
		}, api.Check{Name: "ingress_access", OK: true, Critical: true, Detail: accessHealthy}, nil},
		{"guard of another team", func(f *accessFixture) {
			f.setRules([]map[string]any{
				{"hostname": "api.example.com", "service": "http://demo-lab-web:8080",
					"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "other", "audTag": []string{f.apps["api.example.com"].AUD}}}},
				{"hostname": "web.example.com", "service": "http://demo-lab-web:8080",
					"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "fixture", "audTag": []string{f.apps["web.example.com"].AUD}}}}})
		}, critical("api.example.com: connector guard does not match"), nil},
		{"policy deleted", func(f *accessFixture) {
			// Cloudflare deletes no policy an application uses, so both applications move to another first.
			other := f.policy("other")
			for _, host := range []string{"api.example.com", "web.example.com"} {
				spec := f.appSpec(host, cloudflare.AccessName(accessTestScope, "app", host), other.ID)
				if _, err := f.api.UpdateAccessApp(ctx, accessTestAccount, f.apps[host].ID, spec); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.api.DeleteAccessPolicy(ctx, accessTestAccount, f.family.ID); err != nil {
				t.Fatal(err)
			}
		}, critical("api.example.com: Access policy not attached, Access policy missing; web.example.com: Access policy not attached, Access policy missing"), func(t *testing.T, f *accessFixture) {
			f.accessMu.Lock()
			paths := slices.Clone(f.accessPaths)
			f.accessMu.Unlock()
			wantPath := "GET /client/v4/accounts/" + accessTestAccount + "/access/policies/" + f.family.ID
			if !slices.Contains(paths, wantPath) {
				t.Errorf("Access requests %v did not include missing policy detail %s", paths, wantPath)
			}
			for _, p := range paths {
				if strings.HasSuffix(p, "/access/apps") || strings.HasSuffix(p, "/access/policies") || strings.HasSuffix(p, "/access/identity_providers") {
					t.Errorf("unexpected collection Access request %s in %v", p, paths)
				}
			}
		}},
		{"Access API unavailable", func(f *accessFixture) {
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/apps", http.StatusInternalServerError)
		}, api.Check{Name: "ingress_access", Detail: "Cloudflare Access unavailable"}, nil},
		{"policy detail incomplete", func(f *accessFixture) { f.edit = f.withoutReusable() }, api.Check{Name: "ingress_access", Detail: "incomplete Access policy detail"}, nil},
		{"tunnel configuration unavailable", func(f *accessFixture) {
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/cfd_tunnel/"+f.tunnel+"/configurations", http.StatusInternalServerError)
		}, api.Check{Name: "ingress_access", Detail: "Cloudflare Access unavailable"}, nil},
		{"route without its rule beside an unpublished hostname", func(f *accessFixture) {
			f.intend("new.example.com")
			f.setRules([]map[string]any{{"hostname": "web.example.com", "service": "http://demo-lab-web:8080",
				"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "fixture", "audTag": []string{f.apps["web.example.com"].AUD}}}}})
		}, critical("api.example.com: no connector guard"), nil},
		{"rule without a guard or a route", func(f *accessFixture) {
			f.locked(func(opID string) error { return f.s.DeleteIngressRoute(ctx, opID, "api.example.com") })
			f.setRules([]map[string]any{{"hostname": "api.example.com", "service": "http://demo-lab-web:8080"},
				{"hostname": "web.example.com", "service": "http://demo-lab-web:8080",
					"originRequest": map[string]any{"access": map[string]any{"required": true, "teamName": "fixture", "audTag": []string{f.apps["web.example.com"].AUD}}}}})
		}, critical("api.example.com: no connector guard"), nil},
		{"unpublished hostname", func(f *accessFixture) { f.intend("new.example.com") },
			api.Check{Name: "ingress_access", OK: true, Critical: true, Detail: accessHealthy}, nil},
		{"unpublished hostname while the API is unavailable", func(f *accessFixture) {
			f.intend("new.example.com")
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/", http.StatusInternalServerError)
		}, api.Check{Name: "ingress_access", Detail: accessUnavailable}, nil},
		{"application deleted beside an unproven hostname", func(f *accessFixture) {
			f.intend("new.example.com")
			f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
			f.edit = f.configEdit("result.config.ingress", "")
		}, critical("api.example.com: no Access application"), nil},
		{"published hostname without an application while Cloudflare is unavailable", func(f *accessFixture) {
			f.intend("new.example.com", "unpublished.example.com")
			f.locked(func(opID string) error { return f.route(opID, "new.example.com") })
			f.cf.FailRequests("GET", "/", http.StatusInternalServerError)
		}, critical("new.example.com: no Access application"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccessFixture(t, "api.example.com", "web.example.com")
			tc.alter(f)
			got, ok := f.doctorCheck()
			if !ok || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ingress_access %+v (present %v), want %+v", got, ok, tc.want)
			}
			if tc.check != nil {
				tc.check(t, f)
			}
		})
	}
}

// TestDoctorAccessIncompleteDetails leaves a list out of an otherwise successful Cloudflare answer. That proves nothing
// about the hostname, so the check is unknown; the same list answered empty is a confirmed problem.
func TestDoctorAccessIncompleteDetails(t *testing.T) {
	const host = "api.example.com"
	unknown := api.Check{Name: "ingress_access", Detail: "Cloudflare Access unavailable"}
	critical := func(problem string) api.Check {
		return api.Check{Name: "ingress_access", Critical: true, Detail: host + ": " + problem}
	}
	app := func(member, value string) func(*accessFixture) answerEdit {
		return func(f *accessFixture) answerEdit { return f.appEdit(host, member, value) }
	}
	config := func(member, value string) func(*accessFixture) answerEdit {
		return func(f *accessFixture) answerEdit { return f.configEdit(member, value) }
	}
	for _, tc := range []struct {
		name string
		edit func(*accessFixture) answerEdit
		want api.Check
	}{
		{"policies absent", app("result.policies", ""), unknown},
		{"policies null", app("result.policies", "null"), unknown},
		{"policies empty", app("result.policies", "[]"), critical("Access policy not attached")},
		{"destinations absent", app("result.destinations", ""), unknown},
		{"destinations null", app("result.destinations", "null"), unknown},
		{"destinations empty", app("result.destinations", "[]"), critical("Access application does not protect it")},
		{"configuration result empty", config("result", "{}"), unknown},
		{"config absent", config("result.config", ""), unknown},
		{"config null", config("result.config", "null"), unknown},
		{"ingress absent", config("result.config.ingress", ""), unknown},
		{"ingress null", config("result.config.ingress", "null"), unknown},
		{"ingress empty", config("result.config.ingress", "[]"), critical("no connector guard")},
		{"rule without a guard", config("result.config.ingress", `[{"hostname":"`+host+`","service":"http://demo-lab-web:8080"},{"service":"http_status:404"}]`), critical("no connector guard")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccessFixture(t, host)
			f.edit = tc.edit(f)
			if got, ok := f.doctorCheck(); !ok || got != tc.want {
				t.Fatalf("ingress_access %+v (present %v), want %+v", got, ok, tc.want)
			}
		})
	}
}

func TestAccessHealthReadsRecordedObjectsOnly(t *testing.T) {
	const accountPrefix = "/client/v4/accounts/" + accessTestAccount
	addUnrelated := func(f *accessFixture) (cloudflare.AccessPolicy, cloudflare.AccessApp) {
		p1 := f.policy("extra-policy-1")
		a1 := f.app("extra1.example.com", "extra-app-1", p1.ID)
		p2 := f.policy("extra-policy-2")
		f.app("extra2.example.com", "extra-app-2", p2.ID)
		return p1, a1
	}
	recordRequests := func(f *accessFixture) func() []string {
		var mu sync.Mutex
		var requests []string
		f.ctrl.CloudflareHTTP = &http.Client{Transport: handlerTransport{
			h: f.cf.Handler(),
			before: func(r *http.Request) error {
				mu.Lock()
				requests = append(requests, r.Method+" "+r.URL.Path)
				mu.Unlock()
				return nil
			},
		}}
		return func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(requests)
		}
	}
	assertRequests := func(t *testing.T, got, want []string) {
		t.Helper()
		t.Logf("observed %d Cloudflare requests: %v", len(got), got)
		gotSorted := slices.Clone(got)
		wantSorted := slices.Clone(want)
		slices.Sort(gotSorted)
		slices.Sort(wantSorted)
		if !slices.Equal(gotSorted, wantSorted) {
			t.Errorf("Cloudflare requests (%d):\n got  %v\n want %v", len(got), gotSorted, wantSorted)
		}
	}

	t.Run("one host", func(t *testing.T) {
		f := newAccessFixture(t, "api.example.com")
		addUnrelated(f)
		recorded := recordRequests(f)

		rows, err := f.ctrl.AccessHealth(t.Context())
		want := []string{
			"GET " + accountPrefix + "/access/organizations",
			"GET " + accountPrefix + "/access/apps/" + f.apps["api.example.com"].ID,
			"GET " + accountPrefix + "/access/policies/" + f.family.ID,
			"GET " + accountPrefix + "/cfd_tunnel/" + f.tunnel + "/configurations",
		}
		assertRequests(t, recorded(), want)
		if err != nil || len(rows) != 0 {
			t.Fatalf("health = %+v (%v), want healthy", rows, err)
		}
	})

	t.Run("two hosts sharing family", func(t *testing.T) {
		f := newAccessFixture(t, "api.example.com", "web.example.com")
		addUnrelated(f)
		recorded := recordRequests(f)

		rows, err := f.ctrl.AccessHealth(t.Context())
		want := []string{
			"GET " + accountPrefix + "/access/organizations",
			"GET " + accountPrefix + "/access/apps/" + f.apps["api.example.com"].ID,
			"GET " + accountPrefix + "/access/apps/" + f.apps["web.example.com"].ID,
			"GET " + accountPrefix + "/access/policies/" + f.family.ID,
			"GET " + accountPrefix + "/cfd_tunnel/" + f.tunnel + "/configurations",
		}
		assertRequests(t, recorded(), want)
		if err != nil || len(rows) != 0 {
			t.Fatalf("health = %+v (%v), want healthy", rows, err)
		}
	})

	t.Run("unpublished host", func(t *testing.T) {
		f := newAccessFixture(t)
		f.intend("new.example.com", "new2.example.com")
		recorded := recordRequests(f)

		rows, err := f.ctrl.AccessHealth(t.Context())
		assertRequests(t, recorded(), []string{"GET " + accountPrefix + "/cfd_tunnel/" + f.tunnel + "/configurations"})
		if err != nil || len(rows) != 0 {
			t.Fatalf("health = %+v (%v), want healthy", rows, err)
		}
	})

	t.Run("published and unpublished host", func(t *testing.T) {
		f := newAccessFixture(t, "api.example.com")
		f.intend("new.example.com")
		recorded := recordRequests(f)

		rows, err := f.ctrl.AccessHealth(t.Context())
		want := []string{
			"GET " + accountPrefix + "/access/organizations",
			"GET " + accountPrefix + "/access/apps/" + f.apps["api.example.com"].ID,
			"GET " + accountPrefix + "/access/policies/" + f.family.ID,
			"GET " + accountPrefix + "/cfd_tunnel/" + f.tunnel + "/configurations",
		}
		assertRequests(t, recorded(), want)
		if err != nil || len(rows) != 0 {
			t.Fatalf("health = %+v (%v), want healthy", rows, err)
		}
	})

	t.Run("published host without an application", func(t *testing.T) {
		f := newAccessFixture(t)
		f.intend("pub.example.com")
		recorded := recordRequests(f)

		rows, err := f.ctrl.AccessHealth(t.Context())
		assertRequests(t, recorded(), nil)
		if want := []deploy.AccessHealth{{Hostname: "pub.example.com", Problem: "no Access application"}}; err != nil || !reflect.DeepEqual(rows, want) {
			t.Fatalf("health = %+v (%v), want %+v", rows, err, want)
		}
	})

	t.Run("shared missing policy", func(t *testing.T) {
		ctx := t.Context()
		f := newAccessFixture(t, "api.example.com", "web.example.com")
		addUnrelated(f)
		other := f.policy("other")
		for _, host := range []string{"api.example.com", "web.example.com"} {
			spec := f.appSpec(host, cloudflare.AccessName(accessTestScope, "app", host), other.ID)
			if _, err := f.api.UpdateAccessApp(ctx, accessTestAccount, f.apps[host].ID, spec); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.api.DeleteAccessPolicy(ctx, accessTestAccount, f.family.ID); err != nil {
			t.Fatal(err)
		}
		recorded := recordRequests(f)

		rows, err := f.ctrl.AccessHealth(ctx)
		wantReq := []string{
			"GET " + accountPrefix + "/access/organizations",
			"GET " + accountPrefix + "/access/apps/" + f.apps["api.example.com"].ID,
			"GET " + accountPrefix + "/access/apps/" + f.apps["web.example.com"].ID,
			"GET " + accountPrefix + "/access/policies/" + f.family.ID,
			"GET " + accountPrefix + "/cfd_tunnel/" + f.tunnel + "/configurations",
		}
		assertRequests(t, recorded(), wantReq)
		wantRows := []deploy.AccessHealth{
			{Hostname: "api.example.com", Problem: "Access policy not attached"},
			{Hostname: "api.example.com", Problem: "Access policy missing"},
			{Hostname: "web.example.com", Problem: "Access policy not attached"},
			{Hostname: "web.example.com", Problem: "Access policy missing"},
		}
		if err != nil || !reflect.DeepEqual(rows, wantRows) {
			t.Fatalf("health = %+v (%v), want %+v", rows, err, wantRows)
		}
	})

	for _, tc := range []struct {
		name string
		fail func(f *accessFixture, extraPolicy cloudflare.AccessPolicy, extraApp cloudflare.AccessApp)
	}{
		{"unrelated identity providers refused", func(f *accessFixture, _ cloudflare.AccessPolicy, _ cloudflare.AccessApp) {
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/identity_providers", http.StatusForbidden)
		}},
		{"unrelated app refused", func(f *accessFixture, _ cloudflare.AccessPolicy, extraApp cloudflare.AccessApp) {
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/apps/"+extraApp.ID, http.StatusForbidden)
		}},
		{"unrelated policy refused", func(f *accessFixture, extraPolicy cloudflare.AccessPolicy, _ cloudflare.AccessApp) {
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/policies/"+extraPolicy.ID, http.StatusForbidden)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccessFixture(t, "api.example.com")
			extraPolicy, extraApp := addUnrelated(f)
			tc.fail(f, extraPolicy, extraApp)
			recorded := recordRequests(f)

			rows, err := f.ctrl.AccessHealth(t.Context())
			want := []string{
				"GET " + accountPrefix + "/access/organizations",
				"GET " + accountPrefix + "/access/apps/" + f.apps["api.example.com"].ID,
				"GET " + accountPrefix + "/access/policies/" + f.family.ID,
				"GET " + accountPrefix + "/cfd_tunnel/" + f.tunnel + "/configurations",
			}
			assertRequests(t, recorded(), want)
			if err != nil || len(rows) != 0 {
				t.Fatalf("health = %+v (%v), want healthy", rows, err)
			}
		})
	}
}

// TestDoctorAccessWithoutARoute checks a hostname meant to be protected that has no route row. Only a tunnel configuration
// that cannot serve it proves that nothing was published, and nothing else is judged while that is unknown.
func TestDoctorAccessWithoutARoute(t *testing.T) {
	const host, service = "new.example.com", "http://demo-lab-web:8080"
	ok := api.Check{Name: "ingress_access", OK: true, Critical: true, Detail: accessHealthy}
	critical := api.Check{Name: "ingress_access", Critical: true, Detail: host + ": no Access application"}
	unknown := api.Check{Name: "ingress_access", Detail: accessUnavailable}
	rules := func(rules string) func(*accessFixture) {
		return func(f *accessFixture) { f.cf.SetConfig(f.tunnel, json.RawMessage(`{"ingress":[`+rules+`]}`)) }
	}
	const refuse = `{"service":"http_status:404"}`
	for _, tc := range []struct {
		name  string
		alter func(*accessFixture)
		want  api.Check
	}{
		{"rules of other hostnames", func(*accessFixture) {}, ok},
		{"catch-all with another status", rules(`{"service":"http_status:503"}`), ok},
		{"rule of the hostname", rules(`{"hostname":"` + host + `","service":"` + service + `"},` + refuse), critical},
		{"rule of the hostname in capitals", rules(`{"hostname":"NEW.example.com","service":"` + service + `"},` + refuse), critical},
		{"rule of a path of the hostname", rules(`{"hostname":"` + host + `","path":"/admin","service":"` + service + `"},` + refuse), critical},
		{"wildcard rule", rules(`{"hostname":"*.example.com","service":"` + service + `"},` + refuse), critical},
		{"wildcard for every hostname", rules(`{"hostname":"*","service":"` + service + `"},` + refuse), critical},
		{"catch-all that serves", rules(`{"service":"` + service + `"}`), critical},
		{"path rule without a hostname", rules(`{"path":"/admin","service":"` + service + `"},` + refuse), critical},
		{"configuration unavailable", func(f *accessFixture) {
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/cfd_tunnel/"+f.tunnel+"/configurations", http.StatusInternalServerError)
		}, unknown},
		{"rule list missing", func(f *accessFixture) { f.edit = f.configEdit("result.config.ingress", "") }, unknown},
		{"configuration never written", func(f *accessFixture) { f.edit = f.configEdit("result.config", "null") }, unknown},
		{"rule list missing and the recorded application gone", func(f *accessFixture) {
			f.protect(host)
			f.locked(func(opID string) error { return f.s.DeleteIngressRoute(context.Background(), opID, host) })
			f.cf.DeleteAccessApp(f.apps[host].ID)
			f.edit = f.configEdit("result.config.ingress", "")
		}, unknown},
		{"token secret gone", func(f *accessFixture) {
			if err := f.s.DeleteSecret(context.Background(), state.Actor{ID: "admin"}, "CF_TOKEN"); err != nil {
				t.Fatal(err)
			}
		}, unknown},
		{"routes unreadable", func(f *accessFixture) {
			db, err := sql.Open("sqlite", filepath.Join(f.dir, "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.ExecContext(context.Background(), "DROP TABLE ingress_routes"); err != nil {
				t.Fatal(err)
			}
		}, api.Check{Name: "ingress_access", Detail: "state unavailable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccessFixture(t)
			f.intend(host)
			tc.alter(f)
			if got, present := f.doctorCheck(); !present || got != tc.want {
				t.Fatalf("ingress_access %+v (present %v), want %+v", got, present, tc.want)
			}
		})
	}
}

// TestFailedFirstProtectedApplyDoesNotAlert fails the first ingress apply that protects two hostnames after it recorded
// their intents. Nothing was published, so neither the doctor nor the monitor reports them, and the apply that succeeds
// afterwards is healthy. A tunnel that was never configured has no rule list, which proves nothing: that check is unknown.
func TestFailedFirstProtectedApplyDoesNotAlert(t *testing.T) {
	const tunnels = "/accounts/" + accessTestAccount + "/cfd_tunnel/"
	unpublished := api.Check{Name: "ingress_access", OK: true, Critical: true, Detail: accessHealthy}
	for _, tc := range []struct {
		name     string
		fail     func(f *accessFixture)
		rollout  bool // whether the connector rollout succeeds
		recorded int  // the applications the failed run recorded
		want     api.Check
	}{
		{"tunnel token", func(f *accessFixture) {
			f.cf.FailRequests("GET", tunnels+f.tunnel+"/token", http.StatusInternalServerError)
		}, true, 0, unpublished},
		{"connector rollout", func(*accessFixture) {}, false, 0, unpublished},
		{"tunnel configuration", func(f *accessFixture) { f.cf.FailRequests("PUT", tunnels, http.StatusInternalServerError) }, true, 2, unpublished},
		{"token of a new tunnel", func(f *accessFixture) {
			f.cf.DeleteTunnel(f.tunnel)
			f.cf.FailRequests("GET", tunnels, http.StatusInternalServerError)
		}, true, 0, api.Check{Name: "ingress_access", Detail: accessUnavailable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				f := newAccessFixture(t)
				f.cf.AddZone("example.com")
				m := accessApprovalManifest(t, `"a@example.com"`, "api.example.com")
				for _, app := range []string{"api", "web"} {
					recordAppRelease(t, f.s, "seed", app, `{"project":"demo","network":"overlay","apps":{"`+app+`":{"kind":"image","image":"ghcr.io/acme/`+app+`","roles":{"web":{"port":8080}}}}}`)
				}
				apply := func(id string, rollout bool) string {
					docker := &finalReasonEngine{store: f.s, steady: rollout}
					f.ctrl.Engine, f.ctrl.Hosts = docker, hostOf(docker)
					op, _, err := f.ctrl.Admit(ctx, deploy.Actor{ID: "admin", Admin: true}, deploy.Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "ingress", Manifest: m}})
					if err != nil {
						t.Fatal(err)
					}
					if err = f.ctrl.Drain(ctx); err != nil {
						t.Fatal(err)
					}
					if op, err = f.s.Operation(ctx, op.ID); err != nil {
						t.Fatal(err)
					}
					t.Logf("%s: %s %s", id, op.State, op.Err)
					return op.State
				}
				tc.fail(f)
				if got := apply("first", tc.rollout); got != "failed" {
					t.Fatalf("first apply %s, want failed", got)
				}
				f.cf.ClearFailures()
				intents, err := f.s.AccessIntents(ctx, "")
				if err != nil || !slices.ContainsFunc(intents, func(i state.AccessIntent) bool { return i.Hostname == "api.example.com" && i.Policy == "family" }) {
					t.Fatalf("intents after the failure %+v: %v", intents, err)
				}
				if apps, err := f.s.AccessApplications(ctx, ""); err != nil || len(apps) != tc.recorded {
					t.Fatalf("applications after the failure %+v: %v, want %d", apps, err, tc.recorded)
				}
				if got, ok := f.doctorCheck(); !ok || got != tc.want {
					t.Errorf("doctor after the failure %+v (present %v), want %+v", got, ok, tc.want)
				}
				if alerts := f.evaluate(); len(alerts) != 0 {
					t.Errorf("alerts after the failure %+v", alerts)
				}
				if got := apply("second", true); got != "succeeded" {
					t.Fatalf("second apply %s, want succeeded", got)
				}
				if got, ok := f.doctorCheck(); !ok || got != unpublished {
					t.Errorf("doctor after the repair %+v (present %v)", got, ok)
				}
				if alerts := f.evaluate(); len(alerts) != 0 {
					t.Errorf("alerts after the repair %+v", alerts)
				}
			})
		})
	}
}

// TestUnprovenPublicationKeepsTheIncident makes the tunnel configuration unavailable after a hostname without a route row
// was found published. The unknown answer must not close the incident; the proof that nothing serves the hostname does.
func TestUnprovenPublicationKeepsTheIncident(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAccessFixture(t)
		f.intend("new.example.com")
		f.setRules([]map[string]any{{"hostname": "new.example.com", "service": "http://demo-lab-web:8080"}})
		if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical || alerts[0].Detail != "new.example.com: no Access application" {
			t.Fatalf("alerts while the hostname is served %+v", alerts)
		}
		f.cf.FailRequests("GET", "/", http.StatusInternalServerError)
		if alerts := f.evaluate(); len(alerts) != 0 {
			t.Fatalf("alerts while Cloudflare is unavailable %+v", alerts)
		}
		if stored, ok := f.storedAccess(); !ok || stored.State != monitor.Unknown || stored.Incident.State != monitor.Critical {
			t.Fatalf("stored state while Cloudflare is unavailable %+v (present %v)", stored, ok)
		}
		f.cf.ClearFailures()
		f.setRules(nil)
		if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.OK {
			t.Fatalf("alerts after the rule is gone %+v", alerts)
		}
	})
}

// TestFailedPublicToProtectedTransitionStaysCritical starts an agent on the state a failed protection of a public hostname
// leaves: its intent names the policy, but no application, policy row or guard followed, and the old public rule stays.
// The deploy package's test of the same name proves that the failed deploy leaves this state.
func TestFailedPublicToProtectedTransitionStaysCritical(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAccessFixture(t)
		f.locked(func(opID string) error {
			return f.s.SetAccessIntents(context.Background(), opID, []state.AccessIntent{{Hostname: "pub.example.com", App: "pub", Role: "web", Policy: "family"}})
		})
		want := "pub.example.com: no Access application"
		if got, ok := f.doctorCheck(); !ok || got != (api.Check{Name: "ingress_access", Critical: true, Detail: want}) {
			t.Errorf("doctor ingress_access %+v (present %v)", got, ok)
		}
		alerts := f.evaluate()
		if len(alerts) != 1 || alerts[0].Name != "ingress_access" || alerts[0].State != monitor.Critical || alerts[0].Detail != want {
			t.Errorf("monitor alerts %+v", alerts)
		}
		if n := f.accessRequests.Load(); n != 0 {
			t.Errorf("%d Access requests for a hostname with no application", n)
		}
	})
}

// TestIngressApplyUnprotectionSurvivesRestart starts an agent after an ingress apply made a protected hostname public: its
// intent is public and its application gone, while its latest release still declares protection. The critical state the
// monitor stored before goes without an alert, and the doctor no longer checks Access.
func TestIngressApplyUnprotectionSurvivesRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f := newAccessFixture(t, "api.example.com")
		f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
		if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical {
			t.Fatalf("alerts before the unprotection %+v", alerts)
		}
		f.locked(func(opID string) error {
			if err := f.s.SetAccessIntents(ctx, opID, []state.AccessIntent{{Hostname: "api.example.com", App: "api", Role: "web"}}); err != nil {
				return err
			}
			if err := f.s.DeleteAccessApplication(ctx, opID, "api.example.com"); err != nil {
				return err
			}
			return f.s.DeleteAccessPolicy(ctx, opID, "family")
		})
		delete(f.apps, "api.example.com")
		f.writeGuards()
		requests := f.accessRequests.Load()
		if alerts := f.evaluate(); len(alerts) != 0 {
			t.Errorf("alerts after the unprotection %+v", alerts)
		}
		if stored, ok := f.storedAccess(); ok {
			t.Errorf("stored ingress_access %+v after the unprotection", stored)
		}
		if got, ok := f.doctorCheck(); ok {
			t.Errorf("doctor still checks Access: %+v", got)
		}
		if n := f.accessRequests.Load() - requests; n != 0 {
			t.Errorf("%d Access requests after the unprotection", n)
		}
	})
}

func TestAccessMonitorAlertsAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAccessFixture(t, "api.example.com", "web.example.com")
		w := NewMonitoring(accessConfig(), nil, f.ctrl, func(string) {})
		checks := accessChecks(w)(context.Background())
		if len(checks) != 1 || checks[0].Interval() != 2*time.Minute || checks[0].Failures() != 1 {
			t.Fatalf("ingress_access checks %+v", checks)
		}
		if alerts := f.evaluate(); len(alerts) != 0 {
			t.Fatalf("alerts while protected %+v", alerts)
		}

		f.edit = f.appEdit("api.example.com", "result.policies", "")
		if alerts := f.evaluate(); len(alerts) != 0 {
			t.Fatalf("alerts while an application detail is incomplete %+v", alerts)
		}
		if stored, ok := f.storedAccess(); !ok || stored.State != monitor.Unknown || stored.Incident.State != "" {
			t.Fatalf("stored state while an application detail is incomplete %+v (present %v)", stored, ok)
		}
		f.edit = answerEdit{}

		f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
		alerts := f.evaluate()
		if len(alerts) != 1 || alerts[0].Kind != "check" || alerts[0].Name != "ingress_access" || alerts[0].State != monitor.Critical ||
			alerts[0].Detail != "api.example.com: no Access application" {
			t.Fatalf("alerts after the deletion %+v", alerts)
		}
		beforeDoctor, ok := f.storedAccess()
		if !ok || beforeDoctor.State != monitor.Critical || beforeDoctor.Incident.State != monitor.Critical {
			t.Fatalf("stored state after deletion %+v (present %v)", beforeDoctor, ok)
		}
		if _, ok := f.doctorCheck(); !ok {
			t.Fatal("doctor omitted ingress_access after deletion")
		}
		if afterDoctor, ok := f.storedAccess(); !ok || !reflect.DeepEqual(afterDoctor, beforeDoctor) {
			t.Fatalf("doctor changed stored state from %+v to %+v", beforeDoctor, afterDoctor)
		}

		f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/", http.StatusInternalServerError)
		if alerts := f.evaluate(); len(alerts) != 0 {
			t.Fatalf("alerts while Cloudflare is unavailable %+v", alerts)
		}
		beforeDoctor, ok = f.storedAccess()
		if !ok || beforeDoctor.State != monitor.Unknown || beforeDoctor.Incident.State != monitor.Critical || beforeDoctor.NotifiedState != monitor.Critical {
			t.Fatalf("stored state while Cloudflare is unavailable %+v", beforeDoctor)
		}
		if _, ok := f.doctorCheck(); !ok {
			t.Fatal("doctor omitted ingress_access while Cloudflare is unavailable")
		}
		if afterDoctor, ok := f.storedAccess(); !ok || !reflect.DeepEqual(afterDoctor, beforeDoctor) {
			t.Fatalf("doctor changed stored state during outage from %+v to %+v", beforeDoctor, afterDoctor)
		}

		f.cf.ClearFailures()
		f.edit = f.withoutReusable()
		f.protect("api.example.com")
		f.writeGuards()
		if alerts := f.evaluate(); len(alerts) != 0 {
			t.Fatalf("alerts while the policy detail is incomplete %+v", alerts)
		}
		if stored, ok := f.storedAccess(); !ok || stored.State != monitor.Unknown || stored.Detail != "incomplete Access policy detail" ||
			stored.Incident.State != monitor.Critical || stored.NotifiedState != monitor.Critical {
			t.Fatalf("stored state while the policy detail is incomplete %+v", stored)
		}

		for _, edit := range []answerEdit{f.appEdit("api.example.com", "result.destinations", ""), f.configEdit("result", "{}")} {
			f.edit = edit
			if alerts := f.evaluate(); len(alerts) != 0 {
				t.Fatalf("alerts with the answer edit %+v: %+v", edit, alerts)
			}
			if stored, ok := f.storedAccess(); !ok || stored.State != monitor.Unknown || stored.Detail != "Cloudflare Access unavailable" ||
				stored.Incident.State != monitor.Critical || stored.NotifiedState != monitor.Critical {
				t.Fatalf("stored state with the answer edit %+v: %+v", edit, stored)
			}
		}

		f.edit = answerEdit{}
		alerts = f.evaluate()
		if len(alerts) != 1 || alerts[0].Name != "ingress_access" || alerts[0].State != monitor.OK {
			t.Fatalf("alerts after the repair %+v", alerts)
		}
		beforeDoctor, ok = f.storedAccess()
		if !ok || beforeDoctor.State != monitor.OK || beforeDoctor.Incident.State != "" {
			t.Fatalf("stored state after repair %+v (present %v)", beforeDoctor, ok)
		}
		if _, ok := f.doctorCheck(); !ok {
			t.Fatal("doctor omitted ingress_access after repair")
		}
		if afterDoctor, ok := f.storedAccess(); !ok || !reflect.DeepEqual(afterDoctor, beforeDoctor) {
			t.Fatalf("doctor changed stored state after repair from %+v to %+v", beforeDoctor, afterDoctor)
		}
	})
	t.Run("public only", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newAccessFixture(t)
			w := NewMonitoring(accessConfig(), nil, f.ctrl, func(string) {})
			if checks := accessChecks(w)(context.Background()); len(checks) != 0 {
				t.Errorf("ingress_access checks without a protected hostname %+v", checks)
			}
			f.evaluate()
			if _, ok := f.doctorCheck(); ok {
				t.Error("the doctor checks Access without a protected hostname")
			}
			if n := f.accessRequests.Load(); n != 0 {
				t.Errorf("%d Access requests without a protected hostname", n)
			}
		})
	})
}

// TestAccessDoctorTimeout blocks the Access inventory read. The doctor's ingress checks give up on it after their budget,
// report it unknown and still report the tunnel.
func TestAccessDoctorTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAccessFixture(t, "api.example.com")
		f.block = func(r *http.Request) error {
			<-r.Context().Done()
			return r.Context().Err()
		}
		start := time.Now()
		checks := ingressDoctorChecks(context.Background(), f.ctrl)
		if elapsed := time.Since(start); elapsed != doctorIngressTimeout {
			t.Errorf("the ingress checks took %s, want %s", elapsed, doctorIngressTimeout)
		}
		want := []api.Check{
			{Name: "ingress_tunnel", OK: true, Detail: "healthy"},
			{Name: "ingress_access", Detail: "Cloudflare Access unavailable"},
		}
		if !reflect.DeepEqual(checks, want) {
			t.Errorf("checks %+v, want %+v", checks, want)
		}
	})
}

// TestAccessHealthUnderLocks deletes a protected hostname's application while the environment is locked. A manual lock
// (kedgr lock acquire) can last for days, so the check still judges under it; only an operation's lock, held while it may
// be writing Access state, makes the result unknown. A prior confirmed critical finding stays critical during a running
// operation.
func TestAccessHealthUnderLocks(t *testing.T) {
	missing := "api.example.com: no Access application"
	for _, tc := range []struct {
		name   string
		setup  func(f *accessFixture)
		lock   func(f *accessFixture)
		doctor api.Check
		alerts []string
	}{
		{"manual lock", nil, func(f *accessFixture) {
			if err := f.s.AcquireManual(context.Background(), state.Actor{ID: "admin"}, "ops", "freeze"); err != nil {
				t.Fatal(err)
			}
		}, api.Check{Name: "ingress_access", Critical: true, Detail: missing}, []string{monitor.Critical + " " + missing}},
		{"operation running", nil, func(f *accessFixture) {
			if _, _, err := f.s.Admit(context.Background(), state.Admission{RequestID: "running", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)}); err != nil {
				t.Fatal(err)
			}
		}, api.Check{Name: "ingress_access", Detail: "an operation is running"}, nil},
		{"operation running after confirmed critical", func(f *accessFixture) {
			f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
			if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical {
				t.Fatalf("initial critical alerts %+v", alerts)
			}
		}, func(f *accessFixture) {
			if _, _, err := f.s.Admit(context.Background(), state.Admission{RequestID: "running", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)}); err != nil {
				t.Fatal(err)
			}
		}, api.Check{Name: "ingress_access", Critical: true, Detail: "an operation is running. Last confirmed Access failure: " + missing}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newAccessFixture(t, "api.example.com")
				if tc.setup != nil {
					tc.setup(f)
				}
				tc.lock(f)
				f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
				if got, ok := f.doctorCheck(); !ok || got != tc.doctor {
					t.Errorf("doctor ingress_access %+v (present %v), want %+v", got, ok, tc.doctor)
				}
				var alerts []string
				for _, a := range f.evaluate() {
					alerts = append(alerts, a.State+" "+a.Detail)
				}
				if !slices.Equal(alerts, tc.alerts) {
					t.Errorf("monitor alerts %q, want %q", alerts, tc.alerts)
				}
			})
		})
	}
}

func TestAccessDoctorKeepsMonitorFailure(t *testing.T) {
	const (
		missing    = "api.example.com: no Access application"
		unresolved = "Cloudflare Access unavailable. The monitor has an unresolved critical Access incident. Earlier details are unavailable."
	)
	t.Run("current stored critical", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newAccessFixture(t, "api.example.com", "web.example.com")
			f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
			if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical || alerts[0].Detail != missing {
				t.Fatalf("monitor alerts %+v", alerts)
			}
			if stored, ok := f.storedAccess(); !ok || stored.State != monitor.Critical || stored.Detail != missing {
				t.Fatalf("stored access %+v (present %v)", stored, ok)
			}
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/", http.StatusInternalServerError)
			got, ok := f.doctorCheck()
			want := api.Check{Name: "ingress_access", Critical: true, Detail: "Cloudflare Access unavailable. Last confirmed Access failure: " + missing}
			if !ok || got != want {
				t.Fatalf("doctor ingress_access %+v (present %v), want %+v", got, ok, want)
			}
		})
	})
	t.Run("monitor has observed unknown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newAccessFixture(t, "api.example.com", "web.example.com")
			f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
			if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical {
				t.Fatalf("initial critical alerts %+v", alerts)
			}
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/", http.StatusInternalServerError)
			if alerts := f.evaluate(); len(alerts) != 0 {
				t.Fatalf("alerts during outage %+v, want none", alerts)
			}
			if stored, ok := f.storedAccess(); !ok || stored.State != monitor.Unknown || stored.Incident.State != monitor.Critical {
				t.Fatalf("stored access during outage %+v (present %v)", stored, ok)
			}
			got, ok := f.doctorCheck()
			want := api.Check{Name: "ingress_access", Critical: true, Detail: unresolved}
			if !ok || got != want {
				t.Fatalf("doctor ingress_access %+v (present %v), want %+v", got, ok, want)
			}
		})
	})
	t.Run("incomplete detail after a repair", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newAccessFixture(t, "api.example.com", "web.example.com")
			f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
			if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical {
				t.Fatalf("initial critical alerts %+v", alerts)
			}
			f.protect("api.example.com")
			f.writeGuards()
			f.edit = f.configEdit("result.config.ingress", "")
			got, ok := f.doctorCheck()
			want := api.Check{Name: "ingress_access", Critical: true, Detail: "Cloudflare Access unavailable. Last confirmed Access failure: " + missing}
			if !ok || got != want {
				t.Fatalf("doctor before the monitor %+v (present %v), want %+v", got, ok, want)
			}
			if alerts := f.evaluate(); len(alerts) != 0 {
				t.Fatalf("alerts while the configuration is incomplete %+v, want none", alerts)
			}
			got, ok = f.doctorCheck()
			want.Detail = unresolved
			if !ok || got != want {
				t.Fatalf("doctor after the monitor %+v (present %v), want %+v", got, ok, want)
			}
		})
	})
	t.Run("no delivery", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newAccessFixture(t, "api.example.com")
			now := time.Now().UTC()
			if err := f.s.PutCheck(context.Background(), state.CheckState{
				Name:     accessCheckName,
				State:    monitor.Unknown,
				Detail:   "Cloudflare Access unavailable",
				Since:    now,
				Incident: state.CheckIncident{State: monitor.Critical, Started: now, Delivered: false},
			}); err != nil {
				t.Fatal(err)
			}
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/", http.StatusInternalServerError)
			got, ok := f.doctorCheck()
			want := api.Check{Name: "ingress_access", Critical: true, Detail: unresolved}
			if !ok || got != want {
				t.Fatalf("doctor ingress_access %+v (present %v), want %+v", got, ok, want)
			}
		})
	})
	t.Run("recovery", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newAccessFixture(t, "api.example.com")
			f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
			if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical {
				t.Fatalf("initial critical alerts %+v", alerts)
			}
			f.protect("api.example.com")
			f.writeGuards()
			got, ok := f.doctorCheck()
			wantOK := api.Check{Name: "ingress_access", OK: true, Critical: true, Detail: accessHealthy}
			if !ok || got != wantOK {
				t.Fatalf("doctor after repair before monitor %+v (present %v), want %+v", got, ok, wantOK)
			}
			if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.OK {
				t.Fatalf("recovery alerts %+v", alerts)
			}
			if stored, ok := f.storedAccess(); !ok || stored.State != monitor.OK || stored.Incident.State != "" {
				t.Fatalf("stored access after recovery %+v (present %v)", stored, ok)
			}
			f.cf.FailRequests("GET", "/accounts/"+accessTestAccount+"/access/", http.StatusInternalServerError)
			got, ok = f.doctorCheck()
			wantWarn := api.Check{Name: "ingress_access", Detail: "Cloudflare Access unavailable"}
			if !ok || got != wantWarn {
				t.Fatalf("doctor outage after recovery %+v (present %v), want %+v", got, ok, wantWarn)
			}
		})
	})
}

func TestAccessDoctorTimeoutKeepsMonitorFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAccessFixture(t, "api.example.com")
		f.cf.DeleteAccessApp(f.apps["api.example.com"].ID)
		if alerts := f.evaluate(); len(alerts) != 1 || alerts[0].State != monitor.Critical {
			t.Fatalf("initial critical alerts %+v", alerts)
		}
		overlap := make(chan struct{})
		var met atomic.Bool
		appPath := "/client/v4/accounts/" + accessTestAccount + "/access/apps/" + f.apps["api.example.com"].ID
		tunnelPath := "/client/v4/accounts/" + accessTestAccount + "/cfd_tunnel/" + f.tunnel
		f.ctrl.CloudflareHTTP = &http.Client{Transport: handlerTransport{
			h: f.cf.Handler(),
			before: func(r *http.Request) error {
				switch r.URL.Path {
				case appPath:
					select {
					case overlap <- struct{}{}:
					case <-r.Context().Done():
						return r.Context().Err()
					}
					<-r.Context().Done()
					return r.Context().Err()
				case tunnelPath:
					select {
					case <-overlap:
						met.Store(true)
						return nil
					case <-r.Context().Done():
						return r.Context().Err()
					}
				}
				return nil
			},
		}}
		start := time.Now()
		checks := ingressDoctorChecks(context.Background(), f.ctrl)
		if !met.Load() {
			t.Fatal("Access app GET and tunnel status GET did not overlap")
		}
		if elapsed := time.Since(start); elapsed != doctorIngressTimeout {
			t.Errorf("the ingress checks took %s, want %s", elapsed, doctorIngressTimeout)
		}
		want := []api.Check{
			{Name: "ingress_tunnel", OK: true, Detail: "healthy"},
			{Name: "ingress_access", Critical: true, Detail: "Cloudflare Access unavailable. Last confirmed Access failure: api.example.com: no Access application"},
		}
		if !reflect.DeepEqual(checks, want) {
			t.Errorf("checks %+v, want %+v", checks, want)
		}
	})
}

func TestAccessDoctorUsesOnlyUnresolvedAccessEvidence(t *testing.T) {
	const (
		unavailable = "Cloudflare Access unavailable"
		incomplete  = "incomplete Access policy detail"
		unresolved  = unavailable + ". The monitor has an unresolved critical Access incident. Earlier details are unavailable."
	)
	unknown := monitor.Result{State: monitor.Unknown, Detail: unavailable}
	for _, tc := range []struct {
		name   string
		result monitor.Result
		stored []state.CheckState
		want   api.Check
	}{
		{
			name:   "absent row",
			result: unknown,
			want:   api.Check{Name: accessCheckName, Detail: unavailable},
		},
		{
			name:   "unrelated critical row",
			result: unknown,
			stored: []state.CheckState{
				{Name: "ingress_tunnel", State: monitor.Critical, Detail: "down", Incident: state.CheckIncident{State: monitor.Critical}},
			},
			want: api.Check{Name: accessCheckName, Detail: unavailable},
		},
		{
			name:   "unrelated critical row before ok access row",
			result: unknown,
			stored: []state.CheckState{
				{Name: "backup:db", State: monitor.Critical, Detail: "failed", Incident: state.CheckIncident{State: monitor.Critical}},
				{Name: accessCheckName, State: monitor.OK, Detail: "ok"},
			},
			want: api.Check{Name: accessCheckName, Detail: unavailable},
		},
		{
			name:   "ok row",
			result: unknown,
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.OK, Detail: "healthy"}},
			want:   api.Check{Name: accessCheckName, Detail: unavailable},
		},
		{
			name:   "warning row",
			result: unknown,
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Warning, Detail: "degraded"}},
			want:   api.Check{Name: accessCheckName, Detail: unavailable},
		},
		{
			name:   "unknown without incident",
			result: unknown,
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Unknown, Detail: unavailable}},
			want:   api.Check{Name: accessCheckName, Detail: unavailable},
		},
		{
			name:   "stale critical NotifiedState without incident",
			result: unknown,
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Unknown, Detail: unavailable, NotifiedState: monitor.Critical}},
			want:   api.Check{Name: accessCheckName, Detail: unavailable},
		},
		{
			name:   "critical with empty detail",
			result: unknown,
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Critical}},
			want:   api.Check{Name: accessCheckName, Critical: true, Detail: unresolved},
		},
		{
			name:   "unknown with open critical incident",
			result: unknown,
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Unknown, Detail: "earlier unknown", Incident: state.CheckIncident{State: monitor.Critical}}},
			want:   api.Check{Name: accessCheckName, Critical: true, Detail: unresolved},
		},
		{
			name:   "fresh critical for different hostname wins",
			result: monitor.Result{State: monitor.Critical, Detail: "web.example.com: no connector guard"},
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Critical, Detail: "api.example.com: no Access application", Incident: state.CheckIncident{State: monitor.Critical}}},
			want:   api.Check{Name: accessCheckName, Critical: true, Detail: "web.example.com: no connector guard"},
		},
		{
			name:   "incomplete policy with earlier critical keeps both reasons",
			result: monitor.Result{State: monitor.Unknown, Detail: incomplete},
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Critical, Detail: "api.example.com: no Access application", Incident: state.CheckIncident{State: monitor.Critical}}},
			want:   api.Check{Name: accessCheckName, Critical: true, Detail: incomplete + ". Last confirmed Access failure: api.example.com: no Access application"},
		},
		{
			name:   "fresh ok wins over stored critical",
			result: monitor.Result{State: monitor.OK, Detail: "healthy"},
			stored: []state.CheckState{{Name: accessCheckName, State: monitor.Critical, Detail: "api.example.com: no Access application", Incident: state.CheckIncident{State: monitor.Critical}}},
			want:   api.Check{Name: accessCheckName, OK: true, Critical: true, Detail: "healthy"},
		},
		{
			name:   "nil history on state unavailable warns",
			result: monitor.Result{State: monitor.Unknown, Detail: "state unavailable"},
			want:   api.Check{Name: accessCheckName, Detail: "state unavailable"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := accessDoctorCheck(tc.result, tc.stored); got != tc.want {
				t.Errorf("accessDoctorCheck() = %+v, want %+v", got, tc.want)
			}
		})
	}

	t.Run("history unavailable on canceled context", func(t *testing.T) {
		f := newAccessFixture(t, "api.example.com")
		now := time.Now().UTC()
		if err := f.s.PutCheck(context.Background(), state.CheckState{
			Name:     accessCheckName,
			State:    monitor.Critical,
			Detail:   "api.example.com: no Access application",
			Since:    now,
			Incident: state.CheckIncident{State: monitor.Critical, Started: now},
		}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		checks := ingressDoctorChecks(ctx, f.ctrl)
		var access *api.Check
		for i := range checks {
			if checks[i].Name == accessCheckName {
				access = &checks[i]
			}
		}
		want := api.Check{Name: accessCheckName, Detail: "state unavailable"}
		if access == nil || *access != want {
			t.Fatalf("checks = %+v, want ingress_access %+v", checks, want)
		}
		lower := strings.ToLower(access.Detail)
		for _, leak := range []string{"sqlite", "sql", "canceled", "context"} {
			if strings.Contains(lower, leak) {
				t.Errorf("detail leaked %q: %q", leak, access.Detail)
			}
		}
	})
}
