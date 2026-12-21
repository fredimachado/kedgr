package deploy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/reason"
	"kedgr/internal/registrycheck"
	"kedgr/internal/state"
)

type preflightNetworkFailure struct{ *positiveEngine }

func (f preflightNetworkFailure) InspectNetwork(context.Context, string) (engine.Network, error) {
	return engine.Network{}, errors.New("private docker error sentinel")
}

func TestAdoptionPreflightRecordsFailedCheck(t *testing.T) {
	s := openStore(t)
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "preflight", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	engine1 := preflightNetworkFailure{&positiveEngine{}}
	c := &Controller{Engine: engine1, Hosts: hostOf(engine1), Store: s, Environment: "test"}
	req := Request{DeployRequest: api.DeployRequest{App: "web", Adopt: true, Manifest: dockerManifest(nil)}}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, req)
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil || got.State != "failed" {
		t.Fatalf("operation %+v: %v", got, err)
	}
	d := storedDiagnostics(t, s, op.ID)
	if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != "adoption network" || d[0].Error != "check failed" {
		t.Fatalf("diagnostics %+v", d)
	}
}

func TestAdoptionPreflightRecordsUnhealthyService(t *testing.T) {
	s := openStore(t)
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "unhealthy", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	role := adoptionRole()
	engine2 := &positiveEngine{spec: adoptedService(t, role, "json-file"), unhealthy: true}
	c := &Controller{Engine: engine2, Hosts: hostOf(engine2), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, adoptionRequest(role))
	d := storedDiagnostics(t, s, op.ID)
	if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != "adoption health" || d[0].Error != "service not healthy" {
		t.Fatalf("diagnostics %+v", d)
	}
}

func TestAdoptionPreflightDistinguishesServiceAndImageChecks(t *testing.T) {
	role := adoptionRole()
	spec := adoptedService(t, role, "json-file")
	wrongImage := []byte(strings.Replace(string(spec), "example/web@", "example/other@", 1))
	if string(wrongImage) == string(spec) {
		t.Fatal("fixture image was not changed")
	}
	for _, tc := range []struct {
		name string
		spec []byte
		want string
	}{
		{"service inspection", nil, "adoption service inspection"},
		{"image mismatch", wrongImage, "adoption running image"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t)
			op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "adoption", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			engine3 := &positiveEngine{spec: tc.spec}
			c := &Controller{Engine: engine3, Hosts: hostOf(engine3), Store: s, Environment: "test"}
			c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, adoptionRequest(role))
			got, err := s.Operation(context.Background(), op.ID)
			if err != nil || got.State != "failed" {
				t.Fatalf("operation %+v: %v", got, err)
			}
			d := storedDiagnostics(t, s, op.ID)
			if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != tc.want || d[0].Error != "check failed" {
				t.Fatalf("diagnostics %+v; want %q", d, tc.want)
			}
		})
	}
}

type resolveTimeoutEngine struct{ *positiveEngine }

type resolveFailureEngine struct {
	*positiveEngine
	err error
}

func (e resolveFailureEngine) ResolveImage(context.Context, string, *engine.RegistryAuth) (string, error) {
	return "", e.err
}

type privateDiagnosticError struct {
	detail string
}

func (e *privateDiagnosticError) Error() string { return "private diagnostic: " + e.detail }

type resolveNetTimeout struct {
	msg string
}

func (e resolveNetTimeout) Error() string   { return e.msg }
func (e resolveNetTimeout) Timeout() bool   { return true }
func (e resolveNetTimeout) Temporary() bool { return true }

func TestResolutionFailureExposesOnlyItsPublicChain(t *testing.T) {
	const canary = "registry-secret-canary"
	const wantText = "image resolution failed: registry refused the credentials"

	t.Run("wrapped denial hides private cause and typed errors", func(t *testing.T) {
		privErr := &privateDiagnosticError{detail: canary}
		privateCause := errors.Join(
			fmt.Errorf("upstream body %s: %w", canary, registrycheck.ErrDenied),
			privErr,
			sql.ErrNoRows,
		)
		failure := resolutionFailure("deployment image resolution", privateCause)
		wrapped := preflightCheck("outer check", failure)

		gotReason, ok := reason.From(wrapped)
		if !ok || gotReason.Code() != reason.ImageResolutionDenied || gotReason.Text() != wantText {
			t.Fatalf("reason.From = (%+v, %v), want (%q, %q)", gotReason, ok, reason.ImageResolutionDenied, wantText)
		}

		var apiErr *api.Error
		if !errors.As(wrapped, &apiErr) {
			t.Fatalf("errors.As(*api.Error) = false, want true")
		}
		if apiErr.Status != http.StatusBadRequest || apiErr.Code != api.CodeOperationFailed || apiErr.Message != wantText {
			t.Fatalf("api.Error = %+v, want 400 %q %q", apiErr, api.CodeOperationFailed, wantText)
		}
		if fromAPI, ok := reason.From(apiErr); !ok || fromAPI != gotReason {
			t.Fatalf("reason.From(apiErr) = (%+v, %v), want %+v", fromAPI, ok, gotReason)
		}

		if wrapped.Error() != wantText || strings.Contains(wrapped.Error(), canary) {
			t.Fatalf("Error() = %q, want %q without canary", wrapped.Error(), wantText)
		}

		// Diagnostic owner can inspect the private original on the concrete failure.
		var owned *preflightFailure
		if !errors.As(wrapped, &owned) || owned.check != "deployment image resolution" || owned.category != "registry refused the credentials" {
			t.Fatalf("preflightFailure = %+v", owned)
		}
		if !errors.Is(owned.cause, registrycheck.ErrDenied) {
			t.Fatalf("owned.cause = %v, want registrycheck.ErrDenied", owned.cause)
		}
		var ownedPriv *privateDiagnosticError
		if !errors.As(owned.cause, &ownedPriv) || ownedPriv.detail != canary {
			t.Fatalf("owned.cause missing privateDiagnosticError: %v", owned.cause)
		}

		// Nothing private is reachable through the public error chain.
		if errors.Is(wrapped, registrycheck.ErrDenied) {
			t.Fatalf("public chain exposed registrycheck.ErrDenied")
		}
		if errors.Is(wrapped, sql.ErrNoRows) {
			t.Fatalf("public chain exposed sql.ErrNoRows")
		}
		var leakedPriv *privateDiagnosticError
		if errors.As(wrapped, &leakedPriv) {
			t.Fatalf("public chain exposed private typed error %+v", leakedPriv)
		}
		if errors.Unwrap(failure) != apiErr {
			t.Fatalf("Unwrap(failure) = %T, want *api.Error", errors.Unwrap(failure))
		}
		if errors.Unwrap(apiErr) != gotReason {
			t.Fatalf("Unwrap(apiErr) = %T, want reason.Reason", errors.Unwrap(apiErr))
		}
		if errors.Unwrap(errors.Unwrap(apiErr)) != nil {
			t.Fatalf("public chain did not terminate at reason.Reason")
		}
	})

	t.Run("plain lookalike is classified as check failed and stays private", func(t *testing.T) {
		lookalike := errors.New(wantText)
		failure := resolutionFailure("deployment image resolution", lookalike)
		gotReason, ok := reason.From(failure)
		if !ok || gotReason.Code() != reason.ImageResolutionFailed || gotReason.Text() != "image resolution failed: check failed" {
			t.Fatalf("reason.From = (%+v, %v), want %q", gotReason, ok, reason.ImageResolutionFailed)
		}
		if errors.Is(failure, lookalike) {
			t.Fatalf("public chain exposed lookalike cause")
		}
		if !errors.Is(failure.cause, lookalike) {
			t.Fatalf("failure.cause = %v, want lookalike", failure.cause)
		}
		plainPreflight := preflightCheck("deployment image resolution", lookalike)
		if got, ok := reason.From(plainPreflight); ok {
			t.Fatalf("plain preflight lookalike yielded reason %+v", got)
		}
	})
}

func TestImageResolutionPreflightCategory(t *testing.T) {
	const canary = "private-canary"
	for _, tc := range []struct {
		name     string
		err      error
		sentinel error
		category string
		code     reason.Code
	}{
		{
			name:     "denied",
			err:      fmt.Errorf("registry %s: %w", canary, registrycheck.ErrDenied),
			sentinel: registrycheck.ErrDenied,
			category: "registry refused the credentials",
			code:     reason.ImageResolutionDenied,
		},
		{
			name:     "missing",
			err:      fmt.Errorf("registry %s: %w", canary, registrycheck.ErrNotFound),
			sentinel: registrycheck.ErrNotFound,
			category: "image tag not found",
			code:     reason.ImageResolutionMissing,
		},
		{
			name:     "timeout_deadline",
			err:      fmt.Errorf("registry %s: %w", canary, context.DeadlineExceeded),
			sentinel: context.DeadlineExceeded,
			category: "timeout",
			code:     reason.ImageResolutionTimeout,
		},
		{
			name:     "timeout_net",
			err:      fmt.Errorf("registry %s: %w", canary, resolveNetTimeout{msg: canary}),
			category: "timeout",
			code:     reason.ImageResolutionTimeout,
		},
		{
			name:     "check_failed",
			err:      errors.New(canary),
			category: "check failed",
			code:     reason.ImageResolutionFailed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t)
			e := resolveFailureEngine{&positiveEngine{}, tc.err}
			c := &Controller{Engine: e, Hosts: hostOf(e), Store: s, Environment: "test"}
			req := Request{DeployRequest: api.DeployRequest{App: "web", Version: "v1", Manifest: dockerManifest(nil)}}
			_, err := c.plan(t.Context(), Actor{ID: "admin", Admin: true}, req)
			var failure *preflightFailure
			want := "image resolution failed: " + tc.category
			if !errors.As(err, &failure) || failure.check != "deployment image resolution" || failure.category != tc.category || failure.Error() != want || !PublicMessage(want) || PublicMessage(want+" "+canary) {
				t.Fatalf("plan error = %v, want public %q and category %q", err, want, tc.category)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("plan error %q leaked canary", err.Error())
			}
			gotReason, ok := reason.From(err)
			if !ok || gotReason.Code() != tc.code || gotReason.Text() != want {
				t.Fatalf("plan reason.From = (%+v, %v), want (%q, %q)", gotReason, ok, tc.code, want)
			}
			var apiErr *api.Error
			if !errors.As(err, &apiErr) || apiErr.Code != api.CodeOperationFailed || apiErr.Message != want {
				t.Fatalf("plan api.Error = %+v, want %q %q", apiErr, api.CodeOperationFailed, want)
			}
			if tc.sentinel != nil && errors.Is(err, tc.sentinel) {
				t.Fatalf("plan public chain exposed private sentinel %v", tc.sentinel)
			}
			if !errors.Is(failure.cause, tc.err) {
				t.Fatalf("failure.cause = %v, want original cause %v", failure.cause, tc.err)
			}

			op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "registry-" + tc.name, ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			c.execute(t.Context(), op, Actor{ID: "admin", Admin: true}, req)
			got, err := s.Operation(t.Context(), op.ID)
			if err != nil || got.State != "failed" || got.Err != want || got.Reason != want {
				t.Fatalf("operation %+v: %v", got, err)
			}
			if got.Public.Category().Code() != tc.code || got.Public.Reason().Code() != tc.code || got.Public.Category().Text() != want || got.Public.Reason().Text() != want {
				t.Fatalf("operation Public = (%+v, %+v), want code %q text %q", got.Public.Category(), got.Public.Reason(), tc.code, want)
			}
			d := storedDiagnostics(t, s, op.ID)
			if len(d) != 1 || d[0].Name != "deployment image resolution" || d[0].Error != tc.category || strings.Contains(d[0].Error, canary) {
				t.Fatalf("diagnostics %+v", d)
			}
		})
	}
}

func (resolveTimeoutEngine) ResolveImage(ctx context.Context, _ string, _ *engine.RegistryAuth) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestDeployPreflightDistinguishesNetworkAndImageResolution(t *testing.T) {
	for _, tc := range []struct {
		name, want, category string
		engine               Engine
	}{
		{"overlay network", "deployment overlay network", "check failed", preflightNetworkFailure{&positiveEngine{}}},
		{"image resolution", "deployment image resolution", "check failed", &positiveEngine{}},
		{"image resolution timeout", "deployment image resolution", "timeout", resolveTimeoutEngine{&positiveEngine{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := openStore(t)
				op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "deploy", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				c := &Controller{Engine: tc.engine, Hosts: hostOf(tc.engine), Store: s, Environment: "test"}
				req := Request{DeployRequest: api.DeployRequest{App: "web", Version: "v1", Manifest: dockerManifest(nil)}}
				c.execute(context.Background(), op, Actor{ID: "admin", Admin: true}, req)
				got, err := s.Operation(context.Background(), op.ID)
				wantErr := "deployment preflight failed"
				if tc.want == "deployment image resolution" {
					wantErr = "image resolution failed: " + tc.category
				}
				if err != nil || got.State != "failed" || got.Err != wantErr {
					t.Fatalf("operation %+v: %v", got, err)
				}
				d := storedDiagnostics(t, s, op.ID)
				if len(d) != 1 || d[0].Kind != "preflight" || d[0].Name != tc.want || d[0].Error != tc.category {
					t.Fatalf("diagnostics %+v; want check %q category %q", d, tc.want, tc.category)
				}
			})
		})
	}
}
