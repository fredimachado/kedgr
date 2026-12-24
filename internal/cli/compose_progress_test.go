package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/setup"
)

const (
	composePulling = "event: step\ndata: {\"step\":\"pulling images and starting services\"}\n\n"
	composeWaiting = "event: step\ndata: {\"step\":\"waiting for services to be ready\"}\n\n"
)

func composeMilestone(service, status string) string {
	return fmt.Sprintf("event: rollout\ndata: {\"role\":%q,\"status\":%q}\n\n", service, status)
}

func TestComposeDeployProgressInATerminal(t *testing.T) {
	for cmd, verb := range map[string]string{"deploy": "deploying", "rollback": "rolling back"} {
		t.Run(cmd, func(t *testing.T) {
			t.Setenv("TERM", "xterm")
			t.Setenv("NO_COLOR", "1")
			forceStderrTerminal(t, true)
			forceProgressVT(t)
			old := progressWidth
			progressWidth = func(io.Writer) (int, error) { return 100, nil }
			t.Cleanup(func() { progressWidth = old })
			synctest.Test(t, func(t *testing.T) {
				reader, writer := io.Pipe()
				ctx, cancel := context.WithCancel(t.Context())
				client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
					if strings.HasSuffix(r.URL.Path, "/events") {
						return &http.Response{StatusCode: 200, Body: reader, Header: make(http.Header), Request: r}, nil
					}
					return watchResponse(r, 200, `{"state":"succeeded"}`)
				})}
				base, _ := url.Parse("http://agent.invalid")
				var out progressTestBuffer
				errs := newProgressEventBuffer()
				done := make(chan int, 1)
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					done <- watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), "op", &out, errs, false, cmd)
				}()
				defer func() { cancel(); writer.Close(); <-finished }()
				id := 0
				write := func(events ...string) {
					t.Helper()
					for _, event := range events {
						id++
						fmt.Fprintf(writer, "id: %d\n%s", id, event)
					}
					synctest.Wait()
				}
				write("event: accepted\ndata: {}\n\n", composePulling)
				if got := out.String(); got != "  pulling images and starting services\n" {
					t.Fatalf("stdout after the first step %q", got)
				}
				write(composeWaiting, composeMilestone("db", "started"), composeMilestone("job", "started"), composeMilestone("web", "started"), composeMilestone("job", "ready"))
				waitProgressEvent(t, errs.frames, "milestone frame")
				synctest.Wait()
				if got := errs.String(); !strings.HasSuffix(got, "| "+verb+" 1 ready of 3 started (0.2s)") {
					t.Fatalf("stderr %q", got)
				}
				write("event: succeeded\ndata: {}\n\n", "event: terminal\ndata: {}\n\n")
				writer.Close()
				waitProgressResult(t, done)
				if got, want := out.String(), "  pulling images and starting services\n  waiting for services to be ready\nstate: succeeded\n"; got != want {
					t.Fatalf("stdout %q, want %q", got, want)
				}
			})
		})
	}
}

// A follower with no terminal asks for no milestones: redirected output shows the steps, and --json stays one object.
func TestComposeDeployProgressRedirected(t *testing.T) {
	for _, tc := range []struct {
		name   string
		asJSON bool
		want   string
	}{
		{"text", false, "accepted\n  pulling images and starting services\n  waiting for services to be ready\nsucceeded\nterminal\nstate: succeeded\n"},
		{"json", true, "{\n  \"state\": \"succeeded\"\n}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forceStderrTerminal(t, false)
			client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(r.URL.Path, "/events") {
					return watchResponse(r, 200, `{"state":"succeeded"}`)
				}
				if r.URL.RawQuery != "" {
					t.Errorf("query %q asks for milestones", r.URL.RawQuery)
				}
				return watchResponse(r, 200, "id: 1\nevent: accepted\ndata: {}\n\nid: 2\n"+composePulling+"id: 3\n"+composeWaiting+
					"id: 6\nevent: succeeded\ndata: {}\n\nevent: terminal\ndata: {}\n\n")
			})}
			base, _ := url.Parse("http://agent.invalid")
			var out, errs progressTestBuffer
			got := watchOperation(t.Context(), client, watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, tc.asJSON, "deploy")
			if got != 0 || out.String() != tc.want || errs.Len() != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q, want stdout %q", got, out.String(), errs.String(), tc.want)
			}
		})
	}
}

// A move shows its own steps, whatever events its starts record: it reads no start's events. The start step is one line
// and has no label of its own.
func TestMigrateOutputLeavesOutTheEventsOfAStart(t *testing.T) {
	h := newMoveHarness(t)
	m := h.newRun(false, false)
	if !m.run(t.Context()) {
		t.Fatalf("run failed: %s %v", h.stepLine(), m.lines)
	}
	want := setup.StepResult{Step: "start", Status: setup.StatusChanged, Detail: "started the apps on the new server"}
	i := slices.IndexFunc(h.steps, func(r setup.StepResult) bool { return r.Step == "start" })
	if i < 0 || h.steps[i].Status != want.Status || h.steps[i].Detail != want.Detail {
		t.Fatalf("steps %+v, want %+v", h.steps, want)
	}
	events := h.recordedEvents()
	from, to := slices.Index(events, "start:start"), slices.Index(events, "show:start")
	if from < 0 || to < from {
		t.Fatalf("no start step in %q", events)
	}
	for _, event := range events[from+1 : to] {
		if !strings.HasPrefix(event, "work:POST handoff/apps/") {
			t.Errorf("the start step showed %q", event)
		}
	}
	requests := h.dst.requests()
	if !slices.Contains(requests, "GET operations/op2") {
		t.Fatalf("the move waited for no start in %q", requests)
	}
	for _, request := range requests {
		if strings.HasSuffix(request, "/events") {
			t.Errorf("the move read %s", request)
		}
	}
}
