package registrycheck_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"kedgr/internal/reason"
	"kedgr/internal/registrycheck"
)

type stubNetError struct {
	msg     string
	timeout bool
}

func (e stubNetError) Error() string   { return e.msg }
func (e stubNetError) Timeout() bool   { return e.timeout }
func (e stubNetError) Temporary() bool { return e.timeout }

func TestResolutionReasonIsIndependentOfErrorSpelling(t *testing.T) {
	const canary = "secret-registry-token-canary"

	cases := []struct {
		name     string
		err      error
		wantRes  registrycheck.Resolution
		wantCode reason.Code
		wantText string
		wantCat  string
	}{
		{
			name:     "wrapped denial",
			err:      fmt.Errorf("upstream %s: %w", canary, registrycheck.ErrDenied),
			wantRes:  registrycheck.ResolutionDenied,
			wantCode: reason.ImageResolutionDenied,
			wantText: "image resolution failed: registry refused the credentials",
			wantCat:  "registry refused the credentials",
		},
		{
			name:     "wrapped missing",
			err:      fmt.Errorf("upstream %s: %w", canary, registrycheck.ErrNotFound),
			wantRes:  registrycheck.ResolutionMissing,
			wantCode: reason.ImageResolutionMissing,
			wantText: "image resolution failed: image tag not found",
			wantCat:  "image tag not found",
		},
		{
			name:     "wrapped context deadline exceeded",
			err:      fmt.Errorf("upstream %s: %w", canary, context.DeadlineExceeded),
			wantRes:  registrycheck.ResolutionTimeout,
			wantCode: reason.ImageResolutionTimeout,
			wantText: "image resolution failed: timeout",
			wantCat:  "timeout",
		},
		{
			name:     "wrapped net timeout error",
			err:      fmt.Errorf("dial %s: %w", canary, stubNetError{msg: "i/o timeout " + canary, timeout: true}),
			wantRes:  registrycheck.ResolutionTimeout,
			wantCode: reason.ImageResolutionTimeout,
			wantText: "image resolution failed: timeout",
			wantCat:  "timeout",
		},
		{
			name:     "timeout takes priority over denial",
			err:      errors.Join(context.DeadlineExceeded, registrycheck.ErrDenied),
			wantRes:  registrycheck.ResolutionTimeout,
			wantCode: reason.ImageResolutionTimeout,
			wantText: "image resolution failed: timeout",
			wantCat:  "timeout",
		},
		{
			name:     "denial takes priority over missing",
			err:      errors.Join(registrycheck.ErrDenied, registrycheck.ErrNotFound),
			wantRes:  registrycheck.ResolutionDenied,
			wantCode: reason.ImageResolutionDenied,
			wantText: "image resolution failed: registry refused the credentials",
			wantCat:  "registry refused the credentials",
		},
		{
			name:     "non-timeout net error is failed",
			err:      fmt.Errorf("dial %s: %w", canary, stubNetError{msg: "connection reset " + canary, timeout: false}),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "unknown error with credential canary",
			err:      errors.New("registry responded with " + canary),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling denied public text",
			err:      errors.New("image resolution failed: registry refused the credentials"),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling missing public text",
			err:      errors.New("image resolution failed: image tag not found"),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling timeout public text",
			err:      errors.New("image resolution failed: timeout"),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling check failed public text",
			err:      errors.New("image resolution failed: check failed"),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling denied category",
			err:      errors.New("registry refused the credentials"),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling missing category",
			err:      errors.New("image tag not found"),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling timeout category",
			err:      errors.New("timeout"),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
		{
			name:     "plain error spelling context deadline exceeded",
			err:      errors.New(context.DeadlineExceeded.Error()),
			wantRes:  registrycheck.ResolutionFailed,
			wantCode: reason.ImageResolutionFailed,
			wantText: "image resolution failed: check failed",
			wantCat:  "check failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := registrycheck.ClassifyResolution(tc.err)
			if got != tc.wantRes {
				t.Fatalf("ClassifyResolution(%v) = %v, want %v", tc.err, got, tc.wantRes)
			}
			gotReason := got.Reason()
			if gotReason.Code() != tc.wantCode || gotReason.Text() != tc.wantText {
				t.Fatalf("Reason() = (%q, %q), want (%q, %q)", gotReason.Code(), gotReason.Text(), tc.wantCode, tc.wantText)
			}
			if !gotReason.Actionable() || !gotReason.FitsExplanation() {
				t.Fatalf("Reason() actionable=%v fits=%v, want true/true", gotReason.Actionable(), gotReason.FitsExplanation())
			}
			if got.Category() != tc.wantCat {
				t.Fatalf("Category() = %q, want %q", got.Category(), tc.wantCat)
			}
			if proj := registrycheck.ResolutionCategory(tc.err); proj != tc.wantCat {
				t.Fatalf("ResolutionCategory(%v) = %q, want %q", tc.err, proj, tc.wantCat)
			}
			for _, s := range []string{gotReason.Text(), gotReason.Error(), got.Category(), registrycheck.ResolutionCategory(tc.err)} {
				if strings.Contains(s, canary) {
					t.Fatalf("public value %q leaked credential canary", s)
				}
			}
		})
	}

	t.Run("unknown resolution value defaults to check failed", func(t *testing.T) {
		unknown := registrycheck.Resolution(99)
		if unknown.Category() != "check failed" {
			t.Fatalf("Category() = %q, want %q", unknown.Category(), "check failed")
		}
		r := unknown.Reason()
		if r.Code() != reason.ImageResolutionFailed || r.Text() != "image resolution failed: check failed" {
			t.Fatalf("Reason() = (%q, %q), want (%q, %q)", r.Code(), r.Text(), reason.ImageResolutionFailed, "image resolution failed: check failed")
		}
	})
}
