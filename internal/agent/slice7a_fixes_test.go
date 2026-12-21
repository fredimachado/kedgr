package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/manifest"
	"kedgr/internal/session"
	"kedgr/internal/version"
)

func TestMinVersionWithBuildMetadataOverHTTP(t *testing.T) {
	prev := version.Version
	version.Version = "v1.0.0+build.7"
	t.Cleanup(func() { version.Version = prev })

	g := newBackupRig(t)
	one := 1
	body, err := json.Marshal(api.DeployRequest{
		RequestID: "min-ver-build-meta",
		App:       "web",
		Manifest: manifest.Manifest{
			Project:    "demo",
			Network:    "demo-net",
			MinVersion: "2.0.0",
			Apps: map[string]manifest.App{
				"web": {
					Kind:  "image",
					Image: "example/web",
					Roles: map[string]manifest.Role{"main": {Replicas: &one}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	w := g.call("POST", "/v1/projects/demo/environments/lab/deploys", deployToken, string(body))
	const want = "this manifest needs Kedgr 2.0.0 or newer; this agent runs v1.0.0+build.7: upgrade it with kedgr setup"
	assertErrorResponse(t, w, http.StatusBadRequest, "operation_failed", want)
}

func TestSessionRequestValidationSharedBetweenHTTPAndController(t *testing.T) {
	g := newBackupRig(t)
	admin := deploy.Actor{ID: "admin", Admin: true}

	callSession := func(raw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/v1/projects/demo/environments/lab/sessions", strings.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+backupToken(adminToken))
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", session.Upgrade)
		w := httptest.NewRecorder()
		g.h.ServeHTTP(w, req)
		return w
	}

	// Invalid terminal sizes must produce the exact same out-of-range refusal at both HTTP and controller.
	for _, sz := range []session.Size{{Rows: 0, Cols: 80}, {Rows: 1001, Cols: 80}, {Rows: 24, Cols: 0}, {Rows: 24, Cols: 1001}} {
		name := fmt.Sprintf("invalid_%dx%d", sz.Rows, sz.Cols)
		t.Run(name, func(t *testing.T) {
			req := session.Request{
				Kind:    "exec",
				App:     "web",
				Command: []string{"sh"},
				TTY:     true,
				Size:    &sz,
			}
			raw, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("terminal size %dx%d is out of range", sz.Rows, sz.Cols)

			w := callSession(string(raw))
			assertErrorResponse(t, w, http.StatusBadRequest, "bad_request", want)

			_, ctrlErr := g.ctrl.OpenSession(context.Background(), admin, req)
			var refusal deploy.Refusal
			if !errors.As(ctrlErr, &refusal) || refusal.Text() != want {
				t.Fatalf("OpenSession(%dx%d) = %v, want Refusal %q", sz.Rows, sz.Cols, ctrlErr, want)
			}
		})
	}

	// Valid terminal sizes pass request validation at both HTTP and controller (reaching target lookup instead).
	for _, sz := range []session.Size{{Rows: 1, Cols: 1}, {Rows: 24, Cols: 80}, {Rows: 1000, Cols: 1000}} {
		name := fmt.Sprintf("valid_%dx%d", sz.Rows, sz.Cols)
		t.Run(name, func(t *testing.T) {
			req := session.Request{
				Kind:    "exec",
				App:     "web",
				Command: []string{"sh"},
				TTY:     true,
				Size:    &sz,
			}
			raw, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			w := callSession(string(raw))
			assertErrorResponse(t, w, http.StatusBadRequest, "operation_failed", "exec target unavailable")

			_, ctrlErr := g.ctrl.OpenSession(context.Background(), admin, req)
			var refusal deploy.Refusal
			if !errors.As(ctrlErr, &refusal) || refusal.Text() != "exec target unavailable" {
				t.Fatalf("OpenSession(%dx%d) = %v, want Refusal %q", sz.Rows, sz.Cols, ctrlErr, "exec target unavailable")
			}
		})
	}
}
