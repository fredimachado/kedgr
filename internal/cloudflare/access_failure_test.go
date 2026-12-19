package cloudflare_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"kedgr/internal/cloudflare"
)

func TestClassifyFailure(t *testing.T) {
	bad := accessServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not JSON")) })
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closed.Close()
	transport := &cloudflare.Client{BaseURL: closed.URL}
	timeout := &cloudflare.Client{HTTP: &http.Client{Transport: accessTransport(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("external diagnostic: %w", context.DeadlineExceeded)
	})}}
	for _, tc := range []struct {
		name  string
		err   func() error
		want  cloudflare.Failure
		fixed bool
	}{
		{"status", func() error { return &cloudflare.APIError{Status: 500, Codes: []int{1000}} }, cloudflare.Failure{Class: "status", Status: 500, Codes: []int{1000}}, false},
		{"wrapped deadline", func() error { return fmt.Errorf("outer: %w", context.DeadlineExceeded) }, cloudflare.Failure{Class: "timeout"}, false},
		{"canceled", func() error { return context.Canceled }, cloudflare.Failure{Class: "canceled"}, false},
		{"timeout", func() error { _, err := timeout.Organization(t.Context(), "acct"); return err }, cloudflare.Failure{Class: "timeout"}, true},
		{"response", func() error { _, err := bad.Organization(t.Context(), "acct"); return err }, cloudflare.Failure{Class: "response"}, true},
		{"transport", func() error { _, err := transport.Organization(t.Context(), "acct"); return err }, cloudflare.Failure{Class: "transport"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err()
			if got := cloudflare.ClassifyFailure(err); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("classification %+v, want %+v", got, tc.want)
			}
			if tc.fixed && (err == nil || err.Error() != "cloudflare Access request failed") {
				t.Errorf("error text %v, want cloudflare Access request failed", err)
			}
		})
	}
}
