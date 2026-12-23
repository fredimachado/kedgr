package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/nodeproto"
)

func TestUpdateServiceClassifiesSwarmVersionConflict(t *testing.T) {
	const refusal = `{"message":"rpc error: code = Unknown desc = update out of sequence"}`
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		confirmed bool
	}{
		{"exact refusal", 500, refusal, true},
		{"other server error", 500, `{"message":"internal error"}`, false},
		{"different HTTP status", 503, refusal, false},
		{"extra detail", 500, `{"message":"rpc error: code = Unknown desc = update out of sequence: private detail"}`, false},
		{"duplicate message", 500, `{"message":"internal error","message":"rpc error: code = Unknown desc = update out of sequence"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEngine(func(*http.Request) (*http.Response, error) {
				return response(tc.status, tc.body), nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := e.UpdateService(ctx, "id", 9, []byte(`{"Name":"svc"}`), nil)
			if errors.Is(err, ErrServiceVersionConflict) != tc.confirmed {
				t.Fatalf("UpdateService error = %v, confirmed conflict want %t", err, tc.confirmed)
			}
			if !tc.confirmed {
				var status *StatusError
				if !errors.As(err, &status) || status.Code != tc.status {
					t.Fatalf("UpdateService error = %v, want HTTP status %d", err, tc.status)
				}
			}
		})
	}
}

// The local daemon has no scope rule: a 403 it sends is a plain refusal, even in the words of a kedgr node's.
func TestLocalForbiddenIsNotAScopeRefusal(t *testing.T) {
	e := fakeEngine(func(*http.Request) (*http.Response, error) {
		return response(http.StatusForbidden, `{"fault":"`+string(nodeproto.FaultScope)+`"}`), nil
	})
	_, err := e.InspectContainerHealth(t.Context(), "c1")
	var status *StatusError
	if !errors.As(err, &status) || status.Code != http.StatusForbidden || status.NotKedgrs {
		t.Fatalf("err = %v (%+v), want a plain 403", err, status)
	}
}

func TestInspectStoppedContainerAtRolloutConfirmation(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1.44/containers/c1/json" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		running := calls.Add(1) == 1
		fmt.Fprintf(w, `{"State":{"Running":%t,"Health":{"Status":"healthy"}}}`, running)
	}))
	defer s.Close()
	e := testEngine(&http.Client{Transport: rewriteTransport{base: s.URL}})
	if health, err := e.InspectContainerHealth(context.Background(), "c1"); err != nil || health != "healthy" {
		t.Fatalf("initial health = %q, %v", health, err)
	}
	if health, err := e.InspectContainerHealth(context.Background(), "c1"); err != nil || health == "healthy" {
		t.Fatalf("stopped container at confirmation = %q, %v", health, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("inspect calls = %d, want 2", calls.Load())
	}
}
