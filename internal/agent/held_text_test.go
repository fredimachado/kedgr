package agent

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// textPlaces returns a builder for each place of typ that holds text. A builder makes a JSON value of typ with a text in that
// place only.
func textPlaces(typ reflect.Type) map[string]func(string) any {
	out := map[string]func(string) any{}
	switch typ.Kind() {
	case reflect.Pointer:
		return textPlaces(typ.Elem())
	case reflect.String:
		out[""] = func(s string) any { return s }
	case reflect.Map:
		out[""] = func(s string) any { return map[string]any{s: s} }
	case reflect.Slice:
		for name, build := range textPlaces(typ.Elem()) {
			out[name] = func(s string) any { return []any{build(s)} }
		}
	case reflect.Struct:
		// No summary reads the manifest, and the dry run of the route puts what it reads from it in the plan.
		if typ == reflect.TypeFor[manifest.Manifest]() {
			return nil
		}
		for i := range typ.NumField() {
			key, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			for name, build := range textPlaces(typ.Field(i).Type) {
				out[strings.TrimSuffix(key+"."+name, ".")] = func(s string) any { return map[string]any{key: build(s)} }
			}
		}
	}
	return out
}

// heldRequests returns a builder for each place a request of row takes text from: the parameters of its path, and the text of
// its body with every option left out and with every option set, because a summary can take a text only beside an option.
func heldRequests(t *testing.T, row envRoute) map[string]func(string) (rest []string, body []byte) {
	t.Helper()
	bases := map[string]map[string]any{"": {}}
	if row.pattern == "deploys" {
		// The gate checks the manifest of a deploy before anything else.
		var sample map[string]any
		if err := json.Unmarshal([]byte(deployBody(t, false)), &sample); err != nil {
			t.Fatal(err)
		}
		bases[""] = map[string]any{"manifest": sample["manifest"]}
	}
	if row.body != nil {
		set := maps.Clone(bases[""])
		for i := range row.body.NumField() {
			field := row.body.Field(i)
			key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			switch {
			case field.Type.Kind() == reflect.Bool && key != "dry_run":
				set[key] = true
			case field.Type == reflect.TypeFor[[]string]():
				set[key] = []string{"x"}
			}
		}
		bases[" with options"] = set
	}
	segments := strings.Split(row.pattern, "/")
	fill := func(at int, text string) []string {
		rest := slices.Clone(segments)
		for i, segment := range rest {
			if i == at {
				rest[i] = text
			} else if strings.HasPrefix(segment, "{") {
				rest[i] = "example"
			}
		}
		return rest
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	out := map[string]func(string) ([]string, []byte){}
	for i, segment := range segments {
		if strings.HasPrefix(segment, "{") {
			out[segment] = func(s string) ([]string, []byte) { return fill(i, s), encode(bases[""]) }
		}
	}
	if row.body == nil {
		return out
	}
	for variant, base := range bases {
		for place, build := range textPlaces(row.body) {
			out[place+variant] = func(s string) ([]string, []byte) {
				body := maps.Clone(base)
				maps.Copy(body, build(s).(map[string]any))
				return fill(-1, ""), encode(body)
			}
		}
	}
	return out
}

// repeatingPlan is a valid plan of kind that repeats text.
func repeatingPlan(t *testing.T, kind, text string) []byte {
	t.Helper()
	var plan any = map[string]any{"text": text}
	switch kind {
	case "deploy", "scale":
		plan = api.DeployPlan{Image: "repo@sha256:abc", Command: []string{text}}
	case "secret generate":
		plan = api.SecretGeneratePlan{Action: kind, Name: text, Bytes: 32, Format: "hex"}
	case "secret generate declared":
		plan = map[string]any{"action": kind, "secrets": []any{map[string]any{"name": text, "outcome": "keep", "bytes": 32, "format": "hex"}}}
	}
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// showsPartOf reports whether text holds secret, or a piece of 8 characters of it.
func showsPartOf(text, secret string) bool {
	if len(secret) <= 8 {
		return strings.Contains(text, secret)
	}
	for i := range len(secret) - 7 {
		if strings.Contains(text, secret[i:i+8]) {
			return true
		}
	}
	return false
}

// summarize hides secret values only in the string fields of summaryBody, so no field of another type may hold text.
func TestEveryTextOfASummaryBodyIsAStringField(t *testing.T) {
	safe := map[reflect.Type]string{
		reflect.TypeFor[string](): "summarize redacts it",
		reflect.TypeFor[bool]():   "an option holds no text",
		reflect.TypeFor[int]():    "a count holds no text",
		reflect.TypeFor[*int]():   "a replica count that can be left out holds no text",
		reflect.TypeFor[int64]():  "a release number holds no text",
	}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[summaryBody]()) {
		if safe[field.Type] == "" {
			t.Errorf("summaryBody.%s is a %s, which summarize does not redact: make it a string, or redact it in summarize and add its type here with the reason", field.Name, field.Type)
		}
	}
}

func TestNoHeldChangeShowsACredentialWhateverPlaceHoldsIt(t *testing.T) {
	// The output holds random hex IDs, and one can share 8 hex digits with a secret by chance. So this secret has the letters
	// g to v for the digits of its digests.
	long := "v0" + strings.Map(func(digit rune) rune {
		return 'g' + rune(strings.IndexRune("0123456789abcdef", digit))
	}, Digest("canary one")+Digest("canary two"))
	credentials := []struct{ name, text, secret string }{
		{"bearer token", apAgentAdmin, apAgentAdmin},
		{"bearer token in a sentence", "Bearer " + apAgentDeploy, apAgentDeploy},
		{"short secret", "k7q9", "k7q9"},
		{"long secret", "zebra-7-quartz-violin-42", "zebra-7-quartz-violin-42"},
		{"secret longer than every cut", long, long},
		{"secret with spaces", "correct horse 9 battery", "correct horse 9 battery"},
		{"secret with percents", "p%41ss%20w0rd-9", "p%41ss%20w0rd-9"},
	}
	actor := deploy.Actor{ID: "agent", Name: "claude", Agent: true, Admin: true}
	// hold holds a request of row whose dry run repeats text, and returns the answer and the stored summary and plan.
	hold := func(t *testing.T, f *approvalFixture, row envRoute, rest []string, body []byte, text string) (answer, summary, plan string) {
		t.Helper()
		// An older request has expired by now, so the limit of pending requests is never reached.
		f.now = f.now.Add(time.Hour)
		gate := &approvalGate{c: f.cfg, d: f.ctrl, serve: func(w http.ResponseWriter, _ *http.Request, _ deploy.Actor, _ []string) {
			_, _ = w.Write(repeatingPlan(t, row.kind, text))
		}}
		r := httptest.NewRequest(row.method, "/", strings.NewReader(string(body)))
		r.URL.Path = strings.Join(rest, "/")
		w := httptest.NewRecorder()
		var h held
		if !gate.hold(w, r, actor, rest) || w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &h) != nil {
			t.Fatalf("%v %s is not held: %d %s", rest, body, w.Code, w.Body.String())
		}
		a, err := f.s.Approval(t.Context(), h.ID)
		if err != nil {
			t.Fatal(err)
		}
		return w.Body.String(), a.Summary, string(a.Plan)
	}
	// A valid name as long as one can be, so that a summary which shows only some characters of a text still shows some of it.
	const harmless = "plain-name-abcdefghijklmnopqrstuvwxyz-0123456789-abcdefghijklmn"
	shown := map[string]bool{}
	for _, row := range envRoutes {
		if row.kind == "" {
			continue
		}
		t.Run(row.kind, func(t *testing.T) {
			f := newApprovalFixture(t, true, nil)
			for i, c := range credentials {
				if strings.HasPrefix(c.secret, "bty.") {
					continue
				}
				if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: fmt.Sprint("SECRET_", i)}, []byte(c.secret)); err != nil {
					t.Fatal(err)
				}
			}
			for place, build := range heldRequests(t, row) {
				rest, body := build("")
				_, emptySummary, emptyPlan := hold(t, f, row, rest, body, "")
				rest, body = build(harmless)
				_, summary, plan := hold(t, f, row, rest, body, "")
				// Any difference counts: a change that shows only a part of a text can show a part of a credential.
				if summary == emptySummary && plan == emptyPlan {
					continue
				}
				name, _, _ := strings.Cut(place, " ")
				shown[name] = true
				for _, c := range credentials {
					rest, body := build(c.text)
					answer, summary, plan := hold(t, f, row, rest, body, "")
					for where, text := range map[string]string{"answer": answer, "summary": summary, "plan": plan} {
						if showsPartOf(text, c.secret) {
							t.Errorf("%s in %s: the %s shows it: %s", c.name, place, where, text)
						}
					}
				}
			}
			rest, body := []string(nil), []byte(nil)
			for _, build := range heldRequests(t, row) {
				rest, body = build(harmless)
				break
			}
			if rest == nil {
				rest = strings.Split(row.pattern, "/")
			}
			for _, c := range credentials {
				if answer, _, plan := hold(t, f, row, rest, body, c.text); showsPartOf(answer+plan, c.secret) {
					t.Errorf("%s in the dry run: the plan shows it: %s", c.name, plan)
				}
			}
			// The listing expires the old requests, which adds rows to the audit log. The log is read first.
			audit := f.call("GET", "/audit", apReadToken, "")
			list := f.call("GET", "/approvals", apReadToken, "")
			if list.Code != http.StatusOK || audit.Code != http.StatusOK {
				t.Fatalf("list %d, audit %d", list.Code, audit.Code)
			}
			for _, c := range credentials {
				if showsPartOf(list.Body.String(), c.secret) {
					t.Errorf("%s: a token with the read scope sees it in the list of approvals", c.name)
				}
				if showsPartOf(audit.Body.String(), c.secret) {
					t.Errorf("%s: a token with the read scope sees it in the audit log", c.name)
				}
			}
		})
	}
	for _, place := range []string{"{name}", "{id}", "{app}", "app", "version", "keep_digest", "role", "service", "key", "into", "name", "cloudflare.action"} {
		if !shown[place] {
			t.Errorf("no route showed the text of %s, so this test did not check it", place)
		}
	}
}

func TestAHeldTargetThatNoManifestCanDeclareIsNotRepeated(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	for _, row := range envRoutes {
		if !row.describeTarget {
			continue
		}
		for _, target := range []string{"Not%20A%20Name", apAgentDeploy[:40], "aws_AKIA.example"} {
			h := f.hold(row.method, "/"+strings.Replace(row.pattern, "{name}", target, 1), apAgentAdmin, "")
			a, err := f.s.Approval(t.Context(), h.ID)
			if err != nil || a.Summary != row.kind+" [invalid name]" || string(a.Plan) != `{"action":"`+row.kind+`","target":"[invalid name]"}` {
				t.Errorf("%s: summary %q, plan %s, error %v", target, a.Summary, a.Plan, err)
			}
		}
	}
}

// Two targets can look the same once they are hidden, so only the decision ties an approval to one of them.
func TestAnApprovalRunsOnlyTheHiddenTargetItWasHeldFor(t *testing.T) {
	const first, second = "canary-job-one", "canary-job-two"
	f := newApprovalFixture(t, true, nil)
	recordAppRelease(t, f.s, "jobs", "api", monitoredManifest(`,"jobs":{"`+first+`":{"app":"api","schedule":"0 3 * * *","command":["true"]},"`+second+`":{"app":"api","schedule":"0 3 * * *","command":["true"]}}`))
	for name, value := range map[string]string{"ONE": first, "TWO": second} {
		if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: name}, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	sched := jobScheduler(f.s, &blockingExec{})
	t.Cleanup(sched.Wait)
	f.h = NewDeploymentHandlerWithJobs(f.cfg, nil, nil, f.ctrl, nil, sched)
	kept := f.hold("POST", "/jobs/"+first+"/run", apAgentDeploy, "")
	swapped := f.hold("POST", "/jobs/"+first+"/run", apAgentDeploy, "")
	if want := `{"action":"job run","target":"[redacted]"}`; string(kept.Plan) != want {
		t.Fatalf("plan %s, want %s", kept.Plan, want)
	}
	db, err := sql.Open("sqlite", filepath.Join(f.dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), `UPDATE approvals SET path=? WHERE id=?`, "jobs/"+second+"/run", swapped.ID); err != nil {
		t.Fatal(err)
	}
	if w := f.call("POST", "/approvals/"+swapped.ID+"/approve", apAdminToken, ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the plan changed since it was requested") {
		t.Fatalf("approve another target: %d %s", w.Code, w.Body.String())
	}
	if w := f.call("POST", "/approvals/"+kept.ID+"/approve", apAdminToken, ""); w.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	sched.Wait()
	for job, want := range map[string]int{first: 1, second: 0} {
		if runs, err := f.s.JobRuns(t.Context(), job, 5); err != nil || len(runs) != want {
			t.Errorf("%s: %d runs, want %d, error %v", job, len(runs), want, err)
		}
	}
}

func TestAChangeWithoutADryRunIsNotHeldWhenTheSecretsCannotBeRead(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	if err := f.s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "KEY"}, []byte("value")); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(f.dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), `UPDATE secrets SET sealed=x'00'`); err != nil {
		t.Fatal(err)
	}
	if w := f.call("POST", "/jobs/nightly/run", apAgentDeploy, ""); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "plan unavailable") {
		t.Errorf("job run: %d %s", w.Code, w.Body.String())
	}
	if rows, err := f.s.Approvals(t.Context(), "", f.now); err != nil || len(rows) != 0 {
		t.Errorf("held: %+v, error %v", rows, err)
	}
}
