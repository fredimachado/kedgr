package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestDeployProgressResumesAtCompleteEvent(t *testing.T) {
	for _, state := range []string{"succeeded", "failed", "interrupted", "recovery_required"} {
		for _, asJSON := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%v", state, asJSON), func(t *testing.T) {
				streams := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/operations/op/events":
						streams++
						if streams == 1 {
							fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {\"step\":\"cut")
						} else {
							if r.Header.Get("Last-Event-ID") != "1" {
								t.Errorf("cursor %q", r.Header.Get("Last-Event-ID"))
							}
							fmt.Fprintf(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {\"status\":\"warn\",\"step\":\"warning\"}\n\nid: 3\nevent: %s\ndata: {}\n\nevent: terminal\ndata: {}\n\n", state)
						}
					case "/v1/operations/op":
						fmt.Fprintf(w, `{"state":%q}`, state)
					default:
						t.Errorf("unexpected request %s", r.URL)
					}
				}))
				defer server.Close()
				base, _ := url.Parse(server.URL)
				var out, errs bytes.Buffer
				got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, asJSON, "deploy")
				want := 1
				if state == "succeeded" {
					want = 0
				}
				if got != want || streams != 2 || strings.Contains(out.String(), "cut") || strings.Count(out.String(), "warning") != 1 {
					t.Fatalf("exit=%d streams=%d out=%q err=%q", got, streams, out.String(), errs.String())
				}
				if asJSON {
					var doc struct {
						State  string            `json:"state"`
						Checks []json.RawMessage `json:"checks"`
					}
					if json.Unmarshal(out.Bytes(), &doc) != nil || doc.State != state || len(doc.Checks) != 1 {
						t.Fatalf("output %q", out.String())
					}
				} else if strings.Count(out.String(), "accepted\n") != 1 || strings.Count(out.String(), "terminal\n") != 1 {
					t.Fatalf("transcript %q", out.String())
				}
			})
		}
	}
}

func TestDeployProgressReplayFailureKeepsStatus(t *testing.T) {
	for _, state := range []string{"succeeded", "failed"} {
		t.Run(state, func(t *testing.T) {
			streams := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/events") {
					streams++
					if streams == 1 {
						fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {")
					} else {
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
					}
					return
				}
				fmt.Fprintf(w, `{"state":%q}`, state)
			}))
			defer server.Close()
			base, _ := url.Parse(server.URL)
			var out, errs bytes.Buffer
			got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, true, "deploy")
			want := 1
			if state == "succeeded" {
				want = 0
			}
			if got != want || streams != 2 || !json.Valid(out.Bytes()) || !strings.Contains(errs.String(), "op") || !strings.Contains(errs.String(), state) || !strings.Contains(errs.String(), "incomplete") {
				t.Fatalf("exit=%d streams=%d out=%q err=%q", got, streams, out.String(), errs.String())
			}
		})
	}
}

func TestDeployProgressMalformedStreamAndRedaction(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		t.Run(fmt.Sprint(asJSON), func(t *testing.T) {
			streams := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/events") {
					streams++
					if streams == 1 {
						fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {\n\n")
						return
					}
					if r.Header.Get("Last-Event-ID") != "1" {
						t.Errorf("cursor %q", r.Header.Get("Last-Event-ID"))
					}
					fmt.Fprint(w, "id: 2\nevent: verify\ndata: {\"step\":\"a secret\\u001b[31m\"}\n\nid: 3\nevent: succeeded\ndata: {}\n\n")
					return
				}
				fmt.Fprint(w, `{"state":"succeeded","reason":"secret\u001b[31m"}`)
			}))
			defer server.Close()
			base, _ := url.Parse(server.URL)
			var out, errs bytes.Buffer
			got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "secret", "/v1/"), "op", &out, &errs, asJSON, "deploy")
			if got != 0 || streams != 2 || strings.Contains(out.String()+errs.String(), "secret") || strings.Contains(out.String()+errs.String(), "\x1b") || !strings.Contains(out.String(), "[redacted]") {
				t.Fatalf("exit=%d streams=%d out=%q err=%q", got, streams, out.String(), errs.String())
			}
		})
	}
}

func TestDeployProgressCancellationNamesOperation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var out, errs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- watchOperation(ctx, server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, false, "deploy")
	}()
	<-started
	cancel()
	got := <-done
	if got != 1 || !strings.Contains(errs.String(), "op") || !strings.Contains(errs.String(), "kedgr diagnostics") || !strings.Contains(errs.String(), "kedgr cancel") || !strings.Contains(errs.String(), "may continue") {
		t.Fatalf("exit=%d out=%q err=%q", got, out.String(), errs.String())
	}
}

func TestWatchOperationTerminationStatus(t *testing.T) {
	type testCase struct {
		name    string
		cause   error
		code    int
		backoff bool
	}
	cases := []testCase{
		{"TERM", commandSignal{syscall.SIGTERM}, 143, false},
		{"INT", commandSignal{syscall.SIGINT}, 130, false},
		{"INT during backoff", commandSignal{syscall.SIGINT}, 130, true},
		{"plain cancellation", nil, 1, false},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases, testCase{"HUP", commandSignal{syscall.SIGHUP}, 129, false})
	}
	const wantHints = "watch interrupted; operation op may continue\n" +
		"follow: kedgr follow op -e dev --project demo --config 'selected config.json'\n" +
		"inspect: kedgr diagnostics op -e dev --project demo --config 'selected config.json'\n" +
		"cancel: kedgr cancel op -e dev --project demo --config 'selected config.json'\n"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forceStderrTerminal(t, false)
			synctest.Test(t, func(t *testing.T) {
				const events = "/v1/operations/op/events"
				arrived := make(chan struct{}, 1)
				ctx, cancel := context.WithCancelCause(t.Context())
				base, _ := url.Parse("http://agent.invalid")
				client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == events {
						return nil, io.ErrUnexpectedEOF
					}
					select {
					case arrived <- struct{}{}:
					default:
					}
					if tc.backoff {
						return nil, io.ErrUnexpectedEOF
					}
					<-r.Context().Done()
					return nil, r.Context().Err()
				})}
				var errs bytes.Buffer
				var code int
				done := make(chan struct{})
				go func() {
					defer close(done)
					code = watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), "op",
						io.Discard, &errs, false, "deploy", operationWatchOptions{config: "selected config.json"})
				}()
				defer func() { cancel(nil); <-done }()
				select {
				case <-arrived:
				case <-done:
					t.Fatalf("watch exited %d before requesting status", code)
				case <-time.After(5 * time.Minute):
					t.Fatal("watch did not request status")
				}
				synctest.Wait()
				cancel(tc.cause)
				select {
				case <-done:
				case <-time.After(5 * time.Minute):
					t.Fatal("watch did not stop after cancellation")
				}
				if code != tc.code || errs.String() != wantHints {
					t.Errorf("exit %d, want %d; stderr %q, want %q", code, tc.code, errs.String(), wantHints)
				}
			})
		})
	}
}

func TestDeployProgressTerminalMessages(t *testing.T) {
	forceStderrTerminal(t, true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/events") {
			if r.URL.RawQuery != "progress=1" {
				t.Errorf("query %q", r.URL.RawQuery)
			}
			fmt.Fprint(w, "id: 1\nevent: rollout\ndata: {\"role\":\"web\",\"status\":\"started\"}\n\nid: 2\nevent: rollout\ndata: {\"role\":\"web\",\"status\":\"ready\"}\n\nid: 3\nevent: step\ndata: {\"step\":\"retry hook\"}\n\nid: 4\nevent: verify\ndata: {\"step\":\"warning\"}\n\nid: 5\nevent: succeeded\ndata: {}\n\nevent: terminal\ndata: {}\n\n")
			return
		}
		fmt.Fprint(w, `{"state":"succeeded"}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var out, errs bytes.Buffer
	got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, false, "deploy")
	if got != 0 || strings.Count(out.String(), "retry hook") != 1 || strings.Count(out.String(), "warning") != 1 || strings.Contains(out.String(), "rollout\n") || strings.Contains(out.String(), "terminal\n") {
		t.Fatalf("exit=%d out=%q err=%q", got, out.String(), errs.String())
	}
}

func TestDeployProgressReplaysCleanStreamWithoutFinal(t *testing.T) {
	streams := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/events") {
			streams++
			if r.URL.RawQuery != "" {
				t.Errorf("unexpected query %q", r.URL.RawQuery)
			}
			if streams == 1 {
				fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nevent: terminal\ndata: {}\n\n")
				return
			}
			if r.Header.Get("Last-Event-ID") != "1" {
				t.Errorf("cursor %q", r.Header.Get("Last-Event-ID"))
			}
			fmt.Fprint(w, "id: 2\nevent: succeeded\ndata: {}\n\nevent: terminal\ndata: {}\n\n")
			return
		}
		fmt.Fprint(w, `{"state":"succeeded"}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var out, errs bytes.Buffer
	got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, false, "deploy")
	if got != 0 || streams != 2 || strings.Count(out.String(), "terminal\n") != 1 || errs.Len() != 0 {
		t.Fatalf("exit=%d streams=%d out=%q err=%q", got, streams, out.String(), errs.String())
	}
}

func TestDeployProgressDoesNotTrustStreamOutcome(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/events") {
			fmt.Fprint(w, "id: 1\nevent: succeeded\ndata: {}\n\nevent: terminal\ndata: {\"status\":\"succeeded\"}\n\n")
			return
		}
		cancel()
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var out, errs bytes.Buffer
	got := watchOperation(ctx, server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, true, "deploy")
	if got != 1 || out.Len() != 0 || !strings.Contains(errs.String(), "may continue") {
		t.Fatalf("exit=%d out=%q err=%q", got, out.String(), errs.String())
	}
}

func TestDeployProgressPreservesRunOutput(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		t.Run(fmt.Sprint(asJSON), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/operations/op/events":
					fmt.Fprint(w, "id: 1\nevent: succeeded\ndata: {}\n\n")
				case "/v1/operations/op":
					fmt.Fprint(w, `{"state":"succeeded"}`)
				case "/v1/operations/op/output":
					fmt.Fprint(w, `{"output":"run output\n","exit_code":3}`)
				default:
					t.Errorf("unexpected request %s", r.URL)
				}
			}))
			defer server.Close()
			base, _ := url.Parse(server.URL)
			var out, errs bytes.Buffer
			got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, asJSON, "run")
			if got != 1 || !strings.Contains(out.String(), "run output") || errs.Len() != 0 || (asJSON && !json.Valid(out.Bytes())) {
				t.Fatalf("exit=%d out=%q err=%q", got, out.String(), errs.String())
			}
		})
	}
}

func TestWatchRenderUsesFetchedOutputForNewCommand(t *testing.T) {
	var out, errs bytes.Buffer
	render := watchRender{cmd: "future-command", out: &out, errout: &errs}
	output := &watchOutput{Output: "command output\n", ExitCode: 3}
	got := render.finish("succeeded", []byte(`{"state":"succeeded"}`), output)
	if got != 1 || !strings.Contains(out.String(), output.Output) || errs.Len() != 0 {
		t.Fatalf("exit=%d out=%q err=%q", got, out.String(), errs.String())
	}
}

func TestDeployProgressCancelledReplayKeepsKnownStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	streams := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/events") {
			streams++
			if streams == 1 {
				fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {")
				return
			}
			cancel()
			return
		}
		fmt.Fprint(w, `{"state":"succeeded"}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var out, errs bytes.Buffer
	got := watchOperation(ctx, server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, true, "deploy")
	if got != 0 || streams != 2 || !json.Valid(out.Bytes()) || !strings.Contains(errs.String(), "incomplete") || !strings.Contains(errs.String(), "succeeded") {
		t.Fatalf("exit=%d streams=%d out=%q err=%q", got, streams, out.String(), errs.String())
	}
}

func TestDeployProgressStreamNotFound(t *testing.T) {
	for _, replay := range []bool{false, true} {
		t.Run(fmt.Sprint(replay), func(t *testing.T) {
			streams, statuses := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/events") {
					streams++
					if replay && streams == 1 {
						fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: verify\ndata: {")
						return
					}
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, `{"message":"missing se\u0063ret"}`)
					return
				}
				statuses++
				fmt.Fprint(w, `{"state":"succeeded"}`)
			}))
			defer server.Close()
			base, _ := url.Parse(server.URL)
			var out, errs bytes.Buffer
			got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "secret", "/v1/"), "op", &out, &errs, true, "deploy")
			if replay {
				if got != 0 || streams != 2 || statuses != 1 || !strings.Contains(errs.String(), "incomplete") || !json.Valid(out.Bytes()) {
					t.Fatalf("exit=%d streams=%d statuses=%d out=%q err=%q", got, streams, statuses, out.String(), errs.String())
				}
			} else if got != 4 || streams != 1 || statuses != 0 || out.Len() != 0 ||
				!strings.HasPrefix(errs.String(), "agent returned HTTP 404: missing [redacted]\nwatch lost; operation op may continue\n") {
				t.Fatalf("exit=%d streams=%d statuses=%d out=%q err=%q", got, streams, statuses, out.String(), errs.String())
			}
		})
	}
}

func TestDeployProgressJSONPreservesControls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/events") {
			fmt.Fprint(w, "id: 1\nevent: verify\ndata: {\"step\":\"a secret\\u001b\\u007f\\u0085\\n\"}\n\nid: 2\nevent: succeeded\ndata: {}\n\n")
			return
		}
		fmt.Fprint(w, `{"state":"succeeded","reason":"secret\u001b\u007f\u0085\n"}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var out, errs bytes.Buffer
	got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "secret", "/v1/"), "op", &out, &errs, true, "deploy")
	var doc struct {
		Reason string `json:"reason"`
		Checks []struct {
			Step string `json:"step"`
		} `json:"checks"`
	}
	if strings.ContainsAny(out.String(), "\u0085\u007f") || json.Unmarshal(out.Bytes(), &doc) != nil || got != 0 || doc.Reason != "[redacted]\x1b\x7f\u0085\n" || len(doc.Checks) != 1 || doc.Checks[0].Step != "a [redacted]\x1b\x7f\u0085\n" {
		t.Fatalf("exit=%d doc=%+v out=%q err=%q", got, doc, out.String(), errs.String())
	}
}

type progressRoundTrip func(*http.Request) (*http.Response, error)

func (f progressRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeployProgressCountsRealRoles(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	forceStderrTerminal(t, true)
	forceProgressVT(t)
	old := progressWidth
	progressWidth = func(io.Writer) (int, error) { return 100, nil }
	t.Cleanup(func() { progressWidth = old })
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		defer writer.Close()
		client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: reader, Header: make(http.Header), Request: r}, nil
		})}
		base, _ := url.Parse("http://agent.invalid")
		var out progressTestBuffer
		errs := newProgressEventBuffer()
		done := make(chan int, 1)
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			done <- watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), "op", &out, errs, false, "deploy")
		}()
		defer func() { cancel(); writer.Close(); <-finished }()
		write := func(id int, role, status string) {
			t.Helper()
			fmt.Fprintf(writer, "id: %d\nevent: rollout\ndata: {\"role\":%q,\"status\":%q}\n\n", id, role, status)
			synctest.Wait()
		}
		write(1, "web", "ready")
		observeAt(t, 249*time.Millisecond)
		synctest.Wait()
		if errs.Len() != 0 {
			t.Fatalf("short wait flashed: %q", errs.String())
		}
		waitProgressEvent(t, errs.frames, "first rollout frame")
		synctest.Wait()
		if !strings.Contains(errs.String(), "1 ready of 1 started (0.2s)") {
			t.Fatalf("ready first: %q", errs.String())
		}
		write(2, "web", "started")
		write(3, "web", "ready")
		write(4, "web", "unknown")
		waitProgressEvent(t, errs.frames, "following rollout frame")
		synctest.Wait()
		if !strings.Contains(errs.String(), "1 ready of 1 started (0.3s)") {
			t.Fatalf("duplicates reset timer: %q", errs.String())
		}
		write(5, "worker", "started")
		waitProgressEvent(t, errs.frames, "updated rollout frame")
		synctest.Wait()
		if !strings.Contains(errs.String(), "1 ready of 2 started") {
			t.Fatalf("distinct roles: %q", errs.String())
		}
		cancel()
		writer.Close()
		waitProgressResult(t, done)
		synctest.Wait()
		before := errs.String()
		observeAt(t, time.Second)
		synctest.Wait()
		if errs.String() != before {
			t.Fatal("write after close")
		}
		if !strings.Contains(errs.String(), "may continue") {
			t.Fatalf("cancellation: %q", errs.String())
		}
	})
}

func TestDeployProgressCompletedStreamMachineOutput(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		t.Run(fmt.Sprint(asJSON), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/events") {
					if r.URL.RawQuery != "" {
						t.Errorf("query %q", r.URL.RawQuery)
					}
					fmt.Fprint(w, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: succeeded\ndata: {}\n\nevent: terminal\ndata: {}\n\n")
					return
				}
				fmt.Fprint(w, `{"state":"succeeded"}`)
			}))
			defer server.Close()
			base, _ := url.Parse(server.URL)
			var out, errs bytes.Buffer
			got := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, asJSON, "deploy")
			want := "accepted\nsucceeded\nterminal\nstate: succeeded\n"
			if asJSON {
				want = "{\n  \"state\": \"succeeded\"\n}\n"
			}
			if got != 0 || out.String() != want || errs.Len() != 0 {
				t.Fatalf("exit=%d out=%q err=%q", got, out.String(), errs.String())
			}
		})
	}
}

func TestDeploySubmissionDelayedProgress(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	forceStderrTerminal(t, true)
	forceProgressVT(t)
	old := progressWidth
	progressWidth = func(io.Writer) (int, error) { return 100, nil }
	t.Cleanup(func() { progressWidth = old })
	synctest.Test(t, func(t *testing.T) {
		var out progressTestBuffer
		errs := newFrameWriter()
		release := make(chan struct{})
		done := make(chan int, 1)
		finished := make(chan struct{})
		entered := make(chan struct{}, 1)
		client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
			entered <- struct{}{}
			<-release
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(`{"message":"refused"}`)), Header: make(http.Header), Request: r}, nil
		})}
		base, _ := url.Parse("http://agent.invalid")
		go func() {
			defer close(finished)
			done <- sendCommand(context.Background(), client, base, "/v1/", "token", "POST", "deploys", nil, commandFlags{}, "deploy", &out, errs)
		}()
		defer func() { releaseWaitGate(release); <-finished }()
		waitProgressEvent(t, entered, "deploy request")
		observeAt(t, 249*time.Millisecond)
		synctest.Wait()
		if errs.Len() != 0 {
			t.Fatalf("early output %q", errs.String())
		}
		frameAt(t, errs, 250*time.Millisecond)
		synctest.Wait()
		if !strings.Contains(errs.String(), "deploying") {
			t.Fatalf("missing pending frame: %q", errs.String())
		}
		releaseWaitGate(release)
		waitProgressResult(t, done)
		synctest.Wait()
		if !strings.Contains(errs.String(), "refused") {
			t.Fatalf("diagnostic %q", errs.String())
		}
		before := errs.String()
		observeAt(t, time.Second)
		synctest.Wait()
		if errs.String() != before {
			t.Fatal("write after response")
		}
	})
}

func TestDeployOperationRedactsBothPromotionTokens(t *testing.T) {
	for _, tc := range []struct {
		name             string
		asJSON, terminal bool
	}{{"pipe", false, false}, {"terminal", false, true}, {"json", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			forceStderrTerminal(t, tc.terminal)
			var paths []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.Method+" "+r.URL.RequestURI())
				if r.Header.Get("Authorization") != "Bearer dest-secret" {
					t.Errorf("wrong authorization")
				}
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/deploys":
					w.WriteHeader(http.StatusAccepted)
					fmt.Fprint(w, `{"operation_id":"op-real","events_url":"/v1/operations/op-real/events"}`)
				case "GET /v1/operations/op-real/events":
					fmt.Fprint(w, "id: 1\nevent: verify\ndata: {\"step\":\"source\\u002dsecret dest\\u002dsecret\"}\n\nid: 2\nevent: succeeded\ndata: {}\n\n")
				case "GET /v1/operations/op-real":
					fmt.Fprint(w, `{"id":"op-real","state":"succeeded","commit":"before\rsource\u002dsecret dest\u002dsecret\u0085after"}`)
				default:
					t.Errorf("unexpected request %s", r.URL)
				}
			}))
			defer server.Close()
			base, _ := url.Parse(server.URL)
			var out, errs bytes.Buffer
			code := sendCommand(context.Background(), server.Client(), base, "/v1/", "dest-secret", "POST", "deploys", struct{}{}, commandFlags{redactToken: "source-secret", json: tc.asJSON}, "deploy", &out, &errs)
			expected := "POST /v1/deploys,GET /v1/operations/op-real/events"
			if tc.terminal {
				expected += "?progress=1"
			}
			expected += ",GET /v1/operations/op-real"
			if code != 0 || errs.Len() != 0 || strings.Join(paths, ",") != expected {
				t.Fatalf("exit=%d paths=%v err=%q", code, paths, errs.String())
			}
			if strings.Contains(out.String(), "source-secret") || strings.Contains(out.String(), "dest-secret") || strings.ContainsAny(out.String(), "\r\u0085") || !strings.Contains(out.String(), "[redacted]") {
				t.Fatalf("unsafe output %q", out.String())
			}
			if tc.asJSON {
				var result struct {
					ID, State, Commit string
					Checks            []struct{ Step string }
				}
				if json.Unmarshal(out.Bytes(), &result) != nil || result.ID != "op-real" || result.State != "succeeded" || result.Commit != "before\r[redacted] [redacted]\u0085after" || len(result.Checks) != 1 || result.Checks[0].Step != "[redacted] [redacted]" {
					t.Fatalf("incorrect decoded result: %+v", result)
				}
			}
		})
	}
}

func TestDeployOperationRedactsBothTokensInStreamError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/operations/op-real/events" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"message":"source\u002dsecret dest\u002dsecret"}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var out, errs bytes.Buffer
	code := watchOperation(context.Background(), server.Client(), watchTestTarget(base, "dest-secret", "/v1/"), "op-real", &out, &errs, false, "deploy", operationWatchOptions{extraTokens: []string{"source-secret"}})
	want := "agent returned HTTP 404: [redacted] [redacted]\nwatch lost; operation op-real may continue\n" +
		"follow: kedgr follow op-real -e dev --project demo\n" +
		"inspect: kedgr diagnostics op-real -e dev --project demo\ncancel: kedgr cancel op-real -e dev --project demo\n"
	if code != 4 || errs.String() != want || out.Len() != 0 {
		t.Fatalf("exit=%d out=%q err=%q", code, out.String(), errs.String())
	}
}

type cancelAtEOF struct {
	io.Reader
	cancel context.CancelFunc
}

func interruptAtEOF(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(t.Context())
	t.Cleanup(func() { cancel(nil) })
	return ctx, func() { cancel(commandSignal{syscall.SIGINT}) }
}

func (r cancelAtEOF) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.cancel()
	}
	return n, err
}

func TestDeployInterruptIncludesExplicitConfig(t *testing.T) {
	apostrophe := `--config '/tmp/person'\''s config.json'`
	if runtime.GOOS == "windows" {
		apostrophe = `--config '/tmp/person''s config.json'`
	}
	for _, tc := range []struct{ config, want string }{
		{"/tmp/private config.json", `--config '/tmp/private config.json'`},
		{"/tmp/person's config.json", apostrophe},
		{"", "--config"},
	} {
		t.Run(tc.config, func(t *testing.T) {
			ctx, cancel := interruptAtEOF(t)
			client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
				var body io.Reader = strings.NewReader(`{"operation_id":"op1","events_url":"/v1/operations/op1/events"}`)
				status := http.StatusAccepted
				if r.Method == "GET" {
					status = 200
					body = cancelAtEOF{strings.NewReader(": heartbeat\n\n"), cancel}
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(body), Header: make(http.Header), Request: r}, nil
			})}
			base, _ := url.Parse("http://agent.invalid")
			var out, errs bytes.Buffer
			got := sendCommand(ctx, client, base, "/v1/", "token", "POST", "deploys", nil, commandFlags{config: tc.config, env: "dev", project: "demo"}, "deploy", &out, &errs)
			wantCount := 3
			if tc.config == "" {
				wantCount = 0
			}
			if got != 130 || strings.Count(errs.String(), tc.want) != wantCount {
				t.Fatalf("exit=%d diagnostic=%q", got, errs.String())
			}
		})
	}
}

func TestDeployTerminalStatusSurvivesCancelAfterRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
		var body io.Reader = strings.NewReader("id: 1\nevent: succeeded\ndata: {}\n\n")
		if !strings.HasSuffix(r.URL.Path, "/events") {
			body = cancelAtEOF{strings.NewReader(`{"state":"succeeded"}`), cancel}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(body), Header: make(http.Header), Request: r}, nil
	})}
	base, _ := url.Parse("http://agent.invalid")
	var out, errs bytes.Buffer
	got := watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, true, "deploy")
	if got != 0 || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"succeeded"`) || strings.Contains(errs.String(), "may continue") {
		t.Fatalf("exit=%d out=%q err=%q", got, out.String(), errs.String())
	}
}

func TestApproveInterruptIncludesConfig(t *testing.T) {
	ctx, cancel := interruptAtEOF(t)
	client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(cancelAtEOF{strings.NewReader(": heartbeat\n\n"), cancel}), Header: make(http.Header), Request: r}, nil
	})}
	call := func(method, endpoint, query string, body []byte) ([]byte, int, error) {
		if method == "GET" {
			return []byte(`[{"id":"ap1","kind":"deploy","summary":"x","actor":"a","plan":{}}]`), 200, nil
		}
		return []byte(`{"operation_id":"op1","events_url":"/v1/operations/op1/events"}`), 202, nil
	}
	base, _ := url.Parse("http://agent.invalid")
	var out, errs bytes.Buffer
	got := runApprove(ctx, call, client, commandFlags{pos: []string{"ap1"}, config: "/tmp/private config.json", env: "dev", project: "demo"}, base, "/v1/", "token", &out, &errs)
	if got != 130 || strings.Count(errs.String(), `--config '/tmp/private config.json'`) != 3 {
		t.Fatalf("exit=%d diagnostic=%q", got, errs.String())
	}
}

func TestDeployInterruptQuotesWindowsConfigForPowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("PowerShell quoting is used on Windows")
	}
	for _, tc := range []struct{ name, mark string }{
		{"ascii", "'"}, {"left", "\u2018"}, {"right", "\u2019"}, {"low", "\u201a"}, {"reversed", "\u201b"},
		{"all", "'\u2018\u2019\u201a\u201b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := interruptAtEOF(t)
			client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(cancelAtEOF{strings.NewReader(": heartbeat\n\n"), cancel}), Header: make(http.Header), Request: r}, nil
			})}
			base, _ := url.Parse("http://agent.invalid")
			var out, errs bytes.Buffer
			config := `C:\Users\O` + tc.mark + `Brien\private ` + string(rune(0x60)) + `$config.json`
			got := watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, false, "deploy", operationWatchOptions{config: config})
			lines := strings.Split(errs.String(), "\n")
			if got != 130 || len(lines) < 3 {
				t.Fatalf("exit=%d diagnostic=%q", got, errs.String())
			}
			var prior string
			for _, line := range lines[1:3] {
				_, quoted, ok := strings.Cut(line, "--config ")
				if !ok || (prior != "" && quoted != prior) {
					t.Fatalf("different or missing config argument: %q", errs.String())
				}
				prior = quoted
				command := `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); & { param($value) [Console]::Out.Write($value) } ` + quoted
				actual, err := exec.Command("pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command).CombinedOutput()
				if err != nil || string(actual) != config {
					t.Fatalf("PowerShell received %q, err %v; argument %q", actual, err, quoted)
				}
			}
		})
	}
}

func TestSendCommandFollowsMountedOperation(t *testing.T) {
	const scoped = "/v1/projects/demo/environments/dev/"
	const events = "operations/op/events"
	for _, advertised := range []string{scoped + events, "/base" + scoped + events} {
		t.Run(advertised, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				prefix := "/base" + scoped
				var requests []string
				client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
					requests = append(requests, r.Method+" "+r.URL.RequestURI())
					if r.Header.Get("Authorization") != "Bearer test-token" {
						t.Error("request lacked the selected bearer")
					}
					status, body := http.StatusOK, `{"state":"succeeded"}`
					switch r.URL.Path {
					case prefix + "deploys":
						status = http.StatusAccepted
						body = fmt.Sprintf(`{"operation_id":"op","events_url":%q}`, advertised)
					case prefix + events:
						body = "id: 1\nevent: succeeded\ndata: {}\n\n"
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				base, _ := url.Parse("http://agent.invalid/base")
				var out, errs bytes.Buffer
				flags := commandFlags{env: "dev", project: "demo", json: true}
				code := sendCommand(t.Context(), client, base, prefix, "test-token", http.MethodPost, "deploys", nil, flags, "deploy", &out, &errs)
				want := []string{"POST " + prefix + "deploys", "GET " + prefix + events, "GET " + prefix + "operations/op"}
				if code != 0 || !slices.Equal(requests, want) {
					t.Fatalf("exit=%d requests=%q stderr=%q", code, requests, errs.String())
				}
			})
		})
	}
}

func TestDeployInterruptQuotesOperationID(t *testing.T) {
	forceStderrTerminal(t, true)
	ctx, cancel := interruptAtEOF(t)
	id := "op a';&\u2018"
	events := "/v1/operations/" + url.PathEscape(id) + "/events"
	statusPath := "/v1/operations/" + id
	var requests []string
	client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.URL.RequestURI())
		var body io.Reader = strings.NewReader("id: 1\nevent: accepted\ndata: {}\n\n")
		if r.URL.Path == statusPath {
			body = cancelAtEOF{strings.NewReader(`{"state":"running"}`), cancel}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(body), Header: make(http.Header), Request: r}, nil
	})}
	base, _ := url.Parse("http://agent.invalid")
	var out, errs bytes.Buffer
	got := watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), id, &out, &errs, false, "deploy", operationWatchOptions{config: "/tmp/private config.json"})
	if got != 130 || len(requests) != 2 || requests[0] != events+"?progress=1" || requests[1] != strings.TrimSuffix(events, "/events") {
		t.Fatalf("exit=%d requests=%q", got, requests)
	}
	lines := strings.Split(errs.String(), "\n")
	if len(lines) < 4 || !strings.Contains(lines[0], "operation "+id+" may continue") {
		t.Fatalf("diagnostic %q", errs.String())
	}
	for _, prefix := range []struct{ line, command string }{{lines[1], "follow: kedgr follow "}, {lines[2], "inspect: kedgr diagnostics "}, {lines[3], "cancel: kedgr cancel "}} {
		if !strings.HasPrefix(prefix.line, prefix.command) {
			t.Fatalf("command %q", prefix.line)
		}
		argument, _, ok := strings.Cut(strings.TrimPrefix(prefix.line, prefix.command), " -e dev --project demo --config ")
		if !ok {
			t.Fatalf("missing common suffix: %q", prefix.line)
		}
		var command *exec.Cmd
		if runtime.GOOS == "windows" {
			command = exec.Command("pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); & { param($value) [Console]::Out.Write($value) } `+argument)
		} else {
			command = exec.Command("sh", "-c", "printf '%s' "+argument)
		}
		actual, err := command.CombinedOutput()
		if err != nil || string(actual) != id {
			t.Fatalf("shell received %q, err %v, argument %q", actual, err, argument)
		}
	}
}

func TestDeployRolloutProgressWithRedirectedStdout(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	forceProgressVT(t)
	oldTerminal, oldWidth := stderrTerminal, progressWidth
	t.Cleanup(func() { stderrTerminal, progressWidth = oldTerminal, oldWidth })
	synctest.Test(t, func(t *testing.T) {
		var out progressTestBuffer
		errs := newProgressEventBuffer()
		stderrTerminal = func(w io.Writer) bool { return w == errs }
		progressWidth = func(w io.Writer) (int, error) {
			if w == errs {
				return 100, nil
			}
			return 0, fmt.Errorf("pipe")
		}
		reader, writer := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan int, 1)
		finished := make(chan struct{})
		query := make(chan string, 1)
		client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/events") {
				query <- r.URL.RawQuery
				return &http.Response{StatusCode: 200, Body: reader, Header: make(http.Header), Request: r}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"state":"succeeded"}`)), Header: make(http.Header), Request: r}, nil
		})}
		base, _ := url.Parse("http://agent.invalid")
		go func() {
			defer close(finished)
			done <- watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), "op", &out, errs, false, "deploy")
		}()
		defer func() { cancel(); writer.Close(); <-finished }()
		synctest.Wait()
		if got := <-query; got != "progress=1" {
			t.Fatalf("query = %q, want progress=1", got)
		}
		fmt.Fprint(writer, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\nevent: rollout\ndata: {\"role\":\"web\",\"status\":\"ready\"}\n\n")
		synctest.Wait()
		waitProgressEvent(t, errs.frames, "rollout frame")
		synctest.Wait()
		if got := errs.String(); got != "\r\x1b[2K| deploying 1 ready of 1 started (0.2s)" {
			t.Fatalf("frame = %q", got)
		}
		fmt.Fprint(writer, "id: 3\nevent: succeeded\ndata: {}\n\nevent: terminal\ndata: {}\n\n")
		writer.Close()
		waitProgressResult(t, done)
		synctest.Wait()
		if got := out.String(); got != "accepted\nsucceeded\nterminal\nstate: succeeded\n" {
			t.Fatalf("stdout = %q", got)
		}
		if got := errs.String(); got != "\r\x1b[2K| deploying 1 ready of 1 started (0.2s)\r\x1b[2K" {
			t.Fatalf("stderr = %q", got)
		}
	})
}
