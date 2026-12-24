package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/agentclient"
)

func watchTestTarget(base *url.URL, token, prefix string) *agentclient.Target {
	return &agentclient.Target{Base: base, Prefix: prefix, Token: token, Env: "dev", Project: "demo"}
}

func watchResponse(r *http.Request, status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestWatchRecoversAfterAgentOutage(t *testing.T) {
	for _, recovered := range []string{"running", "rolled_back"} {
		t.Run(recovered, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const events = "/v1/operations/op/events"
				const first = "id: 1\nevent: verify\ndata: {\"step\":\"first check\"}\n\n"
				const second = "id: 2\nevent: verify\ndata: {\"step\":\"second check\"}\n\n"
				start := time.Now()
				var reads []time.Duration
				var resumed string
				var out, errs bytes.Buffer
				streams := 0
				final := "succeeded"
				wantExit := 0
				if recovered == "rolled_back" {
					final, wantExit = recovered, 1
				}
				client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == events {
						streams++
						if streams == 1 {
							return watchResponse(r, 200, first+"id: 2\nevent: verify\ndata: {\"step\":\"partial payload\"}\n")
						}
						resumed = r.Header.Get("Last-Event-ID")
						return watchResponse(r, 200, first+second+fmt.Sprintf("id: 3\nevent: %s\ndata: {}\n\n", final))
					}
					reads = append(reads, time.Since(start))
					switch len(reads) {
					case 1, 2, 3, 4:
						return nil, io.ErrUnexpectedEOF
					case 5:
						return watchResponse(r, 200, fmt.Sprintf(`{"state":%q}`, recovered))
					default:
						if streams != 2 {
							return nil, io.ErrUnexpectedEOF
						}
						return watchResponse(r, 200, fmt.Sprintf(`{"state":%q}`, final))
					}
				})}
				base, _ := url.Parse("http://agent.invalid")
				got := watchOperation(t.Context(), client, watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, false, "deploy")
				wantReads := 5
				if recovered == "running" {
					wantReads++
				}
				wantRetries := []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second}
				if got != wantExit || len(reads) != wantReads || !slices.Equal(reads[:5], wantRetries) || streams != 2 || resumed != "1" {
					t.Fatalf("exit=%d reads=%v streams=%d resumed=%q stderr=%q", got, reads, streams, resumed, errs.String())
				}
				if shown := out.String(); strings.Count(shown, "first check") != 1 || strings.Count(shown, "second check") != 1 || strings.Contains(shown, "partial payload") || !strings.Contains(shown, "state: "+final) {
					t.Fatalf("stdout=%q", shown)
				}
			})
		})
	}
}

func TestWatchLosesUnreachableOperation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const events = "/v1/operations/op/events"
		started, release := make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		attempts := 0
		var first, ended time.Time
		client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == events {
				// The status budget starts after the initial stream drops.
				select {
				case <-time.After(7 * time.Second):
				case <-r.Context().Done():
				}
				return nil, io.ErrUnexpectedEOF
			}
			attempts++
			switch attempts {
			case 1:
				first = time.Now()
				close(started)
				select {
				case <-release:
				case <-r.Context().Done():
				}
			case 4:
				<-r.Context().Done()
			}
			return nil, io.ErrUnexpectedEOF
		})}
		base, _ := url.Parse("http://agent.invalid")
		var out, errs bytes.Buffer
		done := make(chan struct{})
		var code int
		go func() {
			defer close(done)
			code = watchOperation(ctx, client, watchTestTarget(base, "token", "/v1/"), "op", &out, &errs, true, "deploy", operationWatchOptions{config: "private config.json"})
			ended = time.Now()
		}()
		released := false
		defer func() {
			cancel()
			if !released {
				close(release)
			}
			<-done
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Minute):
			t.Fatal("watch did not start a status GET")
		}
		synctest.Wait()
		<-time.After(20 * time.Second)
		close(release)
		released = true
		select {
		case <-done:
		case <-time.After(5 * time.Minute):
			t.Fatal("watch did not end at its deadline")
		}
		if code != 4 || ended.Sub(first) != 2*time.Minute || attempts != 4 || out.Len() != 0 {
			t.Fatalf("exit=%d elapsed=%v reads=%d stdout=%q stderr=%q", code, ended.Sub(first), attempts, out.String(), errs.String())
		}
		want := "operation status unavailable\nwatch lost; operation op may continue\n" +
			"follow: kedgr follow op -e dev --project demo --config 'private config.json'\n" +
			"inspect: kedgr diagnostics op -e dev --project demo --config 'private config.json'\n" +
			"cancel: kedgr cancel op -e dev --project demo --config 'private config.json'\n"
		if errs.String() != want {
			t.Fatalf("stderr=%q want=%q", errs.String(), want)
		}
	})
}

func TestWatchStopsOnRefusedRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first bool
		code  int
		body  string
		want  string
	}{
		{"stream refusal", true, 403, `{"message":"use secret or promotion-value"}`, "agent returned HTTP 403: use [redacted] or [redacted]"},
		{"status refusal", false, 503, `{"message":"use secret or promotion-value"}`, "agent returned HTTP 503: use [redacted] or [redacted]"},
		{"invalid status", false, 200, `{"state":"succeeded"} null`, "invalid agent response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				client := &http.Client{Transport: progressRoundTrip(func(r *http.Request) (*http.Response, error) {
					calls++
					if !tc.first && strings.HasSuffix(r.URL.Path, "/events") {
						return nil, io.ErrUnexpectedEOF
					}
					return watchResponse(r, tc.code, tc.body)
				})}
				base, _ := url.Parse("http://agent.invalid")
				var out, errs bytes.Buffer
				got := watchOperation(t.Context(), client, watchTestTarget(base, "secret", "/v1/"), "op", &out, &errs, true, "deploy", operationWatchOptions{extraTokens: []string{"promotion-value"}})
				wantCalls := 2
				if tc.first {
					wantCalls = 1
				}
				want := tc.want + "\nwatch lost; operation op may continue\n" +
					"follow: kedgr follow op -e dev --project demo\n" +
					"inspect: kedgr diagnostics op -e dev --project demo\n" +
					"cancel: kedgr cancel op -e dev --project demo\n"
				if got != 4 || calls != wantCalls || out.Len() != 0 || errs.String() != want {
					t.Fatalf("exit=%d calls=%d stdout=%q stderr=%q", got, calls, out.String(), errs.String())
				}
			})
		})
	}
}
