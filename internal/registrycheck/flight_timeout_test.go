package registrycheck

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type flightTransport func(*http.Request) (*http.Response, error)

func (f flightTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type opaqueFlightTimeout struct{}

func (opaqueFlightTimeout) Error() string   { return "private-canary" }
func (opaqueFlightTimeout) Timeout() bool   { return true }
func (opaqueFlightTimeout) Temporary() bool { return true }

type stalledFlightBody struct {
	ctx context.Context
	err error
}

func (b stalledFlightBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.err }
func (stalledFlightBody) Close() error               { return nil }

func TestRegistryFlightNormalizesTimeouts(t *testing.T) {
	for _, path := range []string{"/token", "/v2/acme/api/manifests/v1"} {
		for _, tc := range []struct {
			name    string
			err     error
			stalled bool
		}{
			{"transport timeout", opaqueFlightTimeout{}, false},
			{"deadline body", context.DeadlineExceeded, true},
			{"opaque body timeout", opaqueFlightTimeout{}, true},
			{"cut body", io.ErrUnexpectedEOF, true},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					p := Probe{Host: "registry.example", HTTP: &http.Client{Transport: flightTransport(func(r *http.Request) (*http.Response, error) {
						if !tc.stalled {
							return nil, tc.err
						}
						return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: stalledFlightBody{ctx: ctx, err: tc.err}}, nil
					})}}
					origin, err := url.Parse("https://registry.example")
					if err != nil {
						t.Fatal(err)
					}
					target := *origin
					target.Path = path
					started := time.Now()
					_, _, _, err = newRegistryFlight(ctx, p, origin, "acme/api").request(http.MethodGet, &target, "", "")
					want := "timeout"
					if tc.name == "cut body" {
						want = "check failed"
					}
					if err == nil || ResolutionCategory(err) != want || strings.Contains(err.Error(), "private-canary") {
						t.Fatalf("request = %v, want %s without the diagnostic", err, want)
					}
					if want == "timeout" && !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("timeout cause = %v", err)
					}
					if tc.stalled && time.Since(started) != time.Second {
						t.Errorf("body wait = %v", time.Since(started))
					}
				})
			})
		}
	}
}
