package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
)

const followPrefix = "/v1/projects/demo/environments/dev/"

// followAgent is an agent at http://agent.invalid for environment dev that loses the answer to every admission. It admitted the
// first one as op1, which ends in state; requests/<the first admission's request id> finds it.
type followAgent struct {
	t        *testing.T
	state    string
	lookup   string // when set, the answer to every requests/ lookup, as "status body"
	previews int
	posts    []string
	requests []string
}

func (a *followAgent) client() *http.Client {
	return &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		a.requests = append(a.requests, r.Method+" "+r.URL.Path)
		if answerCapablePolicy(w, r) {
			return w.Result(), nil
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == followPrefix+"deploys":
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			var req api.DeployRequest
			if err := json.Unmarshal(b, &req); err != nil {
				a.t.Errorf("deploy body %q: %v", b, err)
			}
			if req.DryRun {
				a.previews++
				fmt.Fprint(w, fieldImagePlan("v1", changedFieldDiff, replicaFieldDiff))
				return w.Result(), nil
			}
			a.posts = append(a.posts, string(b))
			return nil, io.ErrUnexpectedEOF
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, followPrefix+"requests/"):
			if a.lookup != "" {
				status, body, _ := strings.Cut(a.lookup, " ")
				code := 0
				fmt.Sscan(status, &code) //nolint:errcheck // The fixture's own status text is always a number.
				w.WriteHeader(code)
				fmt.Fprint(w, body)
				return w.Result(), nil
			}
			var first api.DeployRequest
			if len(a.posts) == 0 || json.Unmarshal([]byte(a.posts[0]), &first) != nil || r.URL.Path != followPrefix+"requests/"+first.RequestID {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"code":"not_found","message":"operation not found"}`)
				return w.Result(), nil
			}
			fmt.Fprint(w, `{"id":"op1","kind":"deploy","state":"running","app":"api"}`)
		case r.Method == http.MethodGet && r.URL.Path == followPrefix+"operations/op1/events":
			fmt.Fprintf(w, "id: 1\nevent: %s\ndata: {}\n\nevent: terminal\ndata: {}\n\n", a.state)
		case r.Method == http.MethodGet && r.URL.Path == followPrefix+"operations/op1":
			fmt.Fprintf(w, `{"id":"op1","kind":"deploy","state":%q,"app":"api"}`, a.state)
		default:
			http.NotFound(w, r)
		}
		return w.Result(), nil
	})}
}

// install makes a the agent of every command Run sends, and returns the config that points dev at it.
func (a *followAgent) install(t *testing.T) string {
	old := newDeploymentHTTPClient
	t.Cleanup(func() { newDeploymentHTTPClient = old })
	newDeploymentHTTPClient = a.client
	return ingressCLIConfig(t, "http://agent.invalid")
}

func (a *followAgent) since(n int) []string {
	return slices.Clone(a.requests[n:])
}

var followedOp1 = []string{"GET " + followPrefix + "operations/op1/events", "GET " + followPrefix + "operations/op1"}

func TestFollowWatchesTheOperationOfARequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &followAgent{t: t, state: "failed", lookup: `200 {"id":"op1","kind":"deploy","state":"failed","app":"api"}`}
		cfg := a.install(t)
		var out, errs bytes.Buffer
		code := Run([]string{"follow", resendID, "-e", "dev", "--config", cfg, "--json"}, &out, &errs)
		checkFollowedFailedOp1(t, code, &out)
		want := append([]string{"GET " + followPrefix + "requests/" + resendID}, followedOp1...)
		if !slices.Equal(a.requests, want) {
			t.Fatalf("requests %q, want %q", a.requests, want)
		}
	})
}

func TestFollowRefusesBeforeTheAgent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		stderr string
	}{
		{"no request id", nil, "usage: follow REQUEST_ID -e ENV [--json]\n"},
		{"two request ids", []string{"a", "b"}, "usage: follow REQUEST_ID -e ENV [--json]\n"},
		{"space", []string{"a b"}, "invalid request id\nusage: follow REQUEST_ID -e ENV [--json]\n"},
		{"terminal escape", []string{"token\x1b[2J"}, "invalid request id\nusage: follow REQUEST_ID -e ENV [--json]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &followAgent{t: t, state: "succeeded"}
				cfg := a.install(t)
				var out, errs bytes.Buffer
				code := Run(append(append([]string{"follow"}, tc.args...), "-e", "dev", "--config", cfg), &out, &errs)
				if code != 2 || len(a.requests) != 0 || errs.String() != tc.stderr || out.Len() != 0 {
					t.Fatalf("exit=%d requests=%q stdout=%q stderr=%q, want 2, none and %q", code, a.requests, out.String(), errs.String(), tc.stderr)
				}
			})
		})
	}
}

func TestFollowReportsAnUnknownRequest(t *testing.T) {
	for _, tc := range []struct{ name, message, stderr string }{
		{"unknown", "operation not found", "agent returned HTTP 404: operation not found\n"},
		{"token in the answer", "operation not found for test-token", "agent returned HTTP 404: operation not found for [redacted]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &followAgent{t: t, state: "succeeded", lookup: `404 {"code":"not_found","message":"` + tc.message + `"}`}
				cfg := a.install(t)
				var out, errs bytes.Buffer
				code := Run([]string{"follow", resendID, "-e", "dev", "--config", cfg}, &out, &errs)
				if code != 1 || errs.String() != tc.stderr || slices.ContainsFunc(a.requests, func(r string) bool { return strings.Contains(r, "operations/") }) {
					t.Fatalf("exit=%d stderr=%q requests=%q, want 1 and %q", code, errs.String(), a.requests, tc.stderr)
				}
			})
		})
	}
}

// lostThenFollowed checks that every admission lost its answer, that stderr names the request id of the admission body with the
// follow guidance, and that kedgr follow with that id then follows op1 to success without admitting or previewing again.
func lostThenFollowed(t *testing.T, a *followAgent, cfg string, code int, errs *bytes.Buffer) {
	t.Helper()
	var sent api.DeployRequest
	if code != 1 || len(a.posts) != 3 || json.Unmarshal([]byte(a.posts[0]), &sent) != nil || len(sent.RequestID) != 32 {
		t.Fatalf("exit=%d admissions=%q stderr=%q, want 1 after three lost admissions", code, a.posts, errs.String())
	}
	if want := "request id: " + sent.RequestID + "\n" + followGuidance + "\n"; !strings.HasSuffix(errs.String(), want) {
		t.Fatalf("stderr %q, want it to end with %q", errs.String(), want)
	}
	posts, previews, before := len(a.posts), a.previews, len(a.requests)
	var out, ferrs bytes.Buffer
	if code := Run([]string{"follow", sent.RequestID, "-e", "dev", "--config", cfg, "--json"}, &out, &ferrs); code != 0 {
		t.Fatalf("follow: exit=%d stdout=%q stderr=%q", code, out.String(), ferrs.String())
	}
	var doc struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	want := append([]string{"GET " + followPrefix + "requests/" + sent.RequestID}, followedOp1...)
	if json.Unmarshal(out.Bytes(), &doc) != nil || doc.ID != "op1" || doc.State != "succeeded" || !slices.Equal(a.since(before), want) || len(a.posts) != posts || a.previews != previews {
		t.Fatalf("follow: stdout=%q requests=%q admissions=%d previews=%d, want op1 succeeded through %q only", out.String(), a.since(before), len(a.posts), a.previews, want)
	}
}

// A promotion cannot be rerun with --request-id (promote refuses it once the destination moved), so a lost promotion is followed.
// The terminal flow with its confirmation prompt is scenario 92's; this test starts at the admission promote sends after it.
func TestLostPromotionIsFollowedNotRerun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &followAgent{t: t, state: "succeeded"}
		cfg := a.install(t)
		expected := int64(17)
		req := api.DeployRequest{App: "api", Version: fieldDiffImage, VersionTag: "v1", ExpectedApplied: &expected, RequestID: resendID}
		base, _ := url.Parse("http://agent.invalid")
		var out, errs bytes.Buffer
		code := sendCommand(t.Context(), a.client(), base, followPrefix, "test-token", "POST", "deploys", req, commandFlags{env: "dev", project: "demo", redactToken: "source-token"}, "deploy", &out, &errs)
		lostThenFollowed(t, a, cfg, code, &errs)
	})
}

// A deploy --diff cannot be rerun with --request-id (its new preview changes ExpectedApplied, so the agent answers 409), so a
// lost one is followed.
func TestLostDiffDeployIsFollowedNotRerun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &followAgent{t: t, state: "succeeded"}
		cfg := a.install(t)
		var out, errs bytes.Buffer
		code := Run([]string{"deploy", "api", "--diff", "--version", "v1", "-e", "dev", "--config", cfg, "--manifest-dir", apiManifestDir(t)}, &out, &errs)
		if a.previews != 1 {
			t.Fatalf("previews=%d stderr=%q, want one preview before the admission", a.previews, errs.String())
		}
		lostThenFollowed(t, a, cfg, code, &errs)
	})
}

// An answer that does not name an operation and its kind cannot be followed.
func TestFollowRefusesAnIncompleteAnswer(t *testing.T) {
	for _, body := range []string{`{"kind":"deploy","state":"running"}`, `{"id":"op1","state":"running"}`, `[]`} {
		t.Run(body, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &followAgent{t: t, state: "succeeded", lookup: "200 " + body}
				cfg := a.install(t)
				var out, errs bytes.Buffer
				code := Run([]string{"follow", resendID, "-e", "dev", "--config", cfg}, &out, &errs)
				if code != 1 || errs.String() != "invalid agent response\n" || len(a.requests) != 1 {
					t.Fatalf("exit=%d stderr=%q requests=%q, want 1, invalid agent response and only the lookup", code, errs.String(), a.requests)
				}
			})
		})
	}
}
