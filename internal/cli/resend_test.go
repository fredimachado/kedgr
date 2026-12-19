package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/dialtest"
)

const (
	resendID         = "0123456789abcdef0123456789abcdef"
	resendDiagnostic = "agent connection failed at agent.invalid:80: connection failed"
	followGuidance   = "the agent may have admitted this change: run kedgr follow with this request id in the same environment to follow it instead of starting another"
	givenGuidance    = "the agent may have admitted this change under the --request-id you gave: run kedgr follow with that --request-id in the same environment to follow it instead of starting another"
)

// resendAgent is a fake agent for a change whose answers can be lost. Admission n is answered by answer(n); a lost answer is an
// error from the transport. op1 ends failed; the lock, when asked, is held by holder-op, which has ended.
type resendAgent struct {
	t        *testing.T
	start    time.Time
	answer   func(n int) (int, string, error)
	onPost   func(n int)
	posts    []string
	postedAt []time.Duration
	requests []string
}

func newResendAgent(t *testing.T, answer func(n int) (int, string, error)) *resendAgent {
	return &resendAgent{t: t, start: time.Now(), answer: answer}
}

func lostAnswer(int) (int, string, error) { return 0, "", io.ErrUnexpectedEOF }

func (a *resendAgent) client() *http.Client {
	return &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
		reply := func(status int, body string) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}
		a.requests = append(a.requests, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodPost:
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			a.posts = append(a.posts, string(b))
			a.postedAt = append(a.postedAt, time.Since(a.start))
			if a.onPost != nil {
				a.onPost(len(a.posts))
			}
			status, body, err := a.answer(len(a.posts))
			if err != nil {
				return nil, err
			}
			return reply(status, body)
		case r.URL.Path == "/v1/operations/op1/events":
			return reply(200, "id: 1\nevent: failed\ndata: {}\n\nevent: terminal\ndata: {}\n\n")
		case r.URL.Path == "/v1/operations/op1":
			return reply(200, `{"id":"op1","state":"failed","error":"rollout failed and was cleaned up"}`)
		case r.URL.Path == "/v1/lock":
			return reply(200, `{"locked":true,"holder":"alice","operation_id":"holder-op"}`)
		case r.URL.Path == "/v1/operations/holder-op/events":
			return reply(200, "event: terminal\ndata: {}\n\n")
		}
		a.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	})}
}

const accepted = `{"operation_id":"op1","events_url":"/v1/operations/op1/events"}`

func (a *resendAgent) send(ctx context.Context, f commandFlags, token string, body any, out, errout io.Writer) int {
	base, _ := url.Parse("http://agent.invalid")
	return sendCommand(ctx, a.client(), base, "/v1/", token, "POST", "restart", body, f, "restart", out, errout)
}

func (a *resendAgent) samePosts(t *testing.T, n int) {
	t.Helper()
	if len(a.posts) != n {
		t.Fatalf("%d admissions %q, want %d", len(a.posts), a.posts, n)
	}
	for _, p := range a.posts[1:] {
		if p != a.posts[0] {
			t.Fatalf("admissions differ: %q", a.posts)
		}
	}
}

func checkFollowedFailedOp1(t *testing.T, code int, out *bytes.Buffer) {
	t.Helper()
	var doc struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if code != 1 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.ID != "op1" || doc.State != "failed" {
		t.Fatalf("exit=%d out=%q, want 1 and the failed status of op1", code, out.String())
	}
}

// The answer to an admitted restart is lost once: the CLI sends the same bytes again, gets the operation and follows it to its end.
func TestLostAnswerIsResentAndTheOperationFollowed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newResendAgent(t, func(n int) (int, string, error) {
			if n == 1 {
				return 0, "", io.ErrUnexpectedEOF
			}
			return http.StatusAccepted, accepted, nil
		})
		var out, errs bytes.Buffer
		code := a.send(t.Context(), commandFlags{json: true}, "token", api.DeployRequest{App: "api", RequestID: resendID}, &out, &errs)
		checkFollowedFailedOp1(t, code, &out)
		a.samePosts(t, 2)
		want := []string{"POST /v1/restart", "POST /v1/restart", "GET /v1/operations/op1/events", "GET /v1/operations/op1"}
		if !slices.Equal(a.requests, want) || a.postedAt[1] != time.Second || strings.Contains(errs.String(), "agent connection failed") {
			t.Fatalf("requests %q at %v, stderr %q; want %q with the resend at 1s", a.requests, a.postedAt, errs.String(), want)
		}
	})
}

func TestEveryAnswerLostPrintsTheRequestID(t *testing.T) {
	for _, tc := range []struct {
		name, token, id string
		json            bool
		stdout, stderr  string
	}{
		{"generated-human", "token", resendID, false, "", resendDiagnostic + "\nrequest id: " + resendID + "\n" + followGuidance + "\n"},
		{"generated-json", "token", resendID, true, `{"code":"agent_connection_failed","reason":"` + resendDiagnostic + `","request_id":"` + resendID + `"}` + "\n", ""},
		{"given-human", "token-1", "token-1", false, "", resendDiagnostic + "\n" + givenGuidance + "\n"},
		{"given-json", "token-1", "token-1", true, `{"code":"agent_connection_failed","reason":"` + resendDiagnostic + `"}` + "\n", ""},
		{"invalid-human", "token", "bad\x1b[2J", false, "", resendDiagnostic + "\n" + givenGuidance + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := newResendAgent(t, lostAnswer)
				var out, errs bytes.Buffer
				code := a.send(t.Context(), commandFlags{json: tc.json}, tc.token, api.DeployRequest{App: "api", RequestID: tc.id}, &out, &errs)
				a.samePosts(t, 3)
				if want := []time.Duration{0, time.Second, 3 * time.Second}; code != 1 || !slices.Equal(a.postedAt, want) {
					t.Fatalf("exit=%d admissions at %v, want 1 and %v", code, a.postedAt, want)
				}
				if out.String() != tc.stdout || errs.String() != tc.stderr {
					t.Fatalf("stdout %q stderr %q, want %q %q", out.String(), errs.String(), tc.stdout, tc.stderr)
				}
			})
		})
	}
}

// Only a change the agent admits under a request id is sent again: a dry run, or a body without one, is sent once as before.
func TestRequestsWithoutAChangeIDAreSentOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		body any
	}{
		{"dry deploy", api.DeployRequest{App: "api", RequestID: resendID, DryRun: true}},
		{"dry restore", api.RestoreRequest{Key: "k", Into: "v", RequestID: resendID, DryRun: true}},
		{"dry-run request", api.DryRunRequest{}},
		{"no body", nil},
		{"no request id", api.DeployRequest{App: "api"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				for _, asJSON := range []bool{false, true} {
					a := newResendAgent(t, lostAnswer)
					var out, errs bytes.Buffer
					code := a.send(t.Context(), commandFlags{json: asJSON}, "token", tc.body, &out, &errs)
					stdout, stderr := "", resendDiagnostic+"\n"
					if asJSON {
						stdout, stderr = `{"code":"agent_connection_failed","reason":"`+resendDiagnostic+`"}`+"\n", ""
					}
					if code != 1 || len(a.posts) != 1 || out.String() != stdout || errs.String() != stderr {
						t.Fatalf("json=%t: exit=%d admissions=%d stdout %q stderr %q", asJSON, code, len(a.posts), out.String(), errs.String())
					}
				}
			})
		})
	}
}

func TestRestoreChangeIsResent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newResendAgent(t, lostAnswer)
		var out, errs bytes.Buffer
		code := a.send(t.Context(), commandFlags{}, "token", api.RestoreRequest{Key: "k", Into: "v", RequestID: "r2"}, &out, &errs)
		a.samePosts(t, 3)
		if code != 1 || !strings.Contains(errs.String(), "\nrequest id: r2\n"+followGuidance+"\n") {
			t.Fatalf("exit=%d stderr %q", code, errs.String())
		}
	})
}

// Ctrl-C during the first send stops at once: no resend, and no request id hint for an interrupted command.
func TestInterruptStopsResending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := newResendAgent(t, lostAnswer)
		a.onPost = func(int) { cancel() }
		var out, errs bytes.Buffer
		code := a.send(ctx, commandFlags{}, "token", api.DeployRequest{App: "api", RequestID: resendID}, &out, &errs)
		if code != 1 || len(a.posts) != 1 || time.Since(a.start) != 0 || strings.Contains(errs.String(), "request id") {
			t.Fatalf("exit=%d admissions=%d elapsed=%v stderr %q", code, len(a.posts), time.Since(a.start), errs.String())
		}
	})
}

// Ctrl-C while waiting to resend returns at once, without another send.
func TestInterruptDuringBackoffStopsResending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := newResendAgent(t, lostAnswer)
		var out, errs bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- a.send(ctx, commandFlags{}, "token", api.DeployRequest{App: "api", RequestID: resendID}, &out, &errs)
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case code := <-done:
			if code != 1 || len(a.posts) != 1 || time.Since(a.start) != 0 || strings.Contains(errs.String(), "request id") {
				t.Fatalf("exit=%d admissions=%d elapsed=%v stderr %q", code, len(a.posts), time.Since(a.start), errs.String())
			}
		default:
			t.Fatal("command still waiting after cancel")
		}
	})
}

// The admission that --lock-wait sends again once the lock is free is resent with the same bytes when its answer is lost.
func TestLockWaitRetryIsResentWithTheSameBytes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newResendAgent(t, func(n int) (int, string, error) {
			switch n {
			case 1:
				return http.StatusConflict, `{"code":"conflict","message":"environment or request conflict"}`, nil
			case 2:
				return 0, "", io.ErrUnexpectedEOF
			}
			return http.StatusAccepted, accepted, nil
		})
		var out, errs bytes.Buffer
		code := a.send(t.Context(), commandFlags{lockWait: "2m", json: true}, "token", api.DeployRequest{App: "api", RequestID: resendID}, &out, &errs)
		checkFollowedFailedOp1(t, code, &out)
		a.samePosts(t, 3)
		want := []string{"POST /v1/restart", "GET /v1/lock", "GET /v1/operations/holder-op/events", "POST /v1/restart", "POST /v1/restart", "GET /v1/operations/op1/events", "GET /v1/operations/op1"}
		if !slices.Equal(a.requests, want) {
			t.Fatalf("requests %q, want %q", a.requests, want)
		}
	})
}

func TestLockWaitLostRetryPrintsTheRequestID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newResendAgent(t, func(n int) (int, string, error) {
			if n == 1 {
				return http.StatusConflict, `{"code":"conflict","message":"environment or request conflict"}`, nil
			}
			return 0, "", io.ErrUnexpectedEOF
		})
		var out, errs bytes.Buffer
		code := a.send(t.Context(), commandFlags{lockWait: "2m"}, "token", api.DeployRequest{App: "api", RequestID: resendID}, &out, &errs)
		a.samePosts(t, 4)
		if code != 1 || !strings.HasSuffix(errs.String(), resendDiagnostic+"\nrequest id: "+resendID+"\n"+followGuidance+"\n") {
			t.Fatalf("exit=%d stderr %q", code, errs.String())
		}
	})
}

// Every --request-id the CLI accepts can be given to kedgr follow, and none reads as a flag.
func TestRequestIDFlagRefusesWhatFollowCannotTake(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Error(w, "unexpected", 500) }))
	defer server.Close()
	config := ingressCLIConfig(t, server.URL)
	for _, value := range []string{"release 42", "-release", "", strings.Repeat("a", 129), "a\x1b"} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			calls.Store(0)
			var out, errs bytes.Buffer
			code := Run([]string{"restart", "web", "-e", "dev", "--config", config, "--request-id", value}, &out, &errs)
			want := "invalid --request-id: use 1 to 128 letters, digits, '.', '_' or '-', starting with a letter or digit\nusage: kedgr restart APP [flags]\n"
			if code != 2 || errs.String() != want || calls.Load() != 0 {
				t.Fatalf("exit=%d requests=%d out=%q err=%q", code, calls.Load(), out.String(), errs.String())
			}
		})
	}
}

// An agent that refuses the connection never saw the change: it is tried once, and nothing says it may have been admitted.
func TestRefusedChangeIsNotResent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, dials := countingDialtestClient()
		base, _ := url.Parse("http://" + dialtest.Refused)
		start := time.Now()
		var out, errs bytes.Buffer
		code := sendCommand(t.Context(), client, base, "/v1/", "token", "POST", "prune", api.DeployRequest{RequestID: resendID}, commandFlags{}, "prune", &out, &errs)
		if want := "agent connection failed at " + dialtest.Refused + ": connection refused\n"; code != 1 || *dials != 1 || time.Since(start) != 0 || errs.String() != want || out.Len() != 0 {
			t.Fatalf("exit=%d dials=%d elapsed=%v stdout=%q stderr=%q, want one attempt and %q", code, *dials, time.Since(start), out.String(), errs.String(), want)
		}
	})
}

// countingDialtestClient is a dialtest client that counts its dials.
func countingDialtestClient() (*http.Client, *int) {
	dials := 0
	return &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		return dialtest.Dial(ctx, network, address)
	}}}, &dials
}

// A token with a line break is refused by the transport before it dials: nothing reached the agent, so the change is sent once
// and nothing says it may have been admitted.
func TestChangeTheTransportRefusesIsNotResent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, dials := countingDialtestClient()
		base, _ := url.Parse("http://agent.invalid")
		start := time.Now()
		var out, errs bytes.Buffer
		code := sendCommand(t.Context(), client, base, "/v1/", "token\n", "POST", "restart", api.DeployRequest{App: "web", RequestID: resendID}, commandFlags{}, "restart", &out, &errs)
		if code != 1 || *dials != 0 || time.Since(start) != 0 || errs.String() != resendDiagnostic+"\n" || out.Len() != 0 {
			t.Fatalf("exit=%d dials=%d elapsed=%v stdout=%q stderr=%q, want no dial, no wait and only %q", code, *dials, time.Since(start), out.String(), errs.String(), resendDiagnostic)
		}
	})
}
