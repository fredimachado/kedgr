package registrycheck

import (
	"context"
	"errors"
	"net"

	"kedgr/internal/reason"
)

// ErrNotFound means the registry could not find the requested manifest.
var ErrNotFound = errors.New("image tag not found")

// Resolution is the closed classification of a registry image resolution failure.
type Resolution uint8

const (
	ResolutionFailed Resolution = iota
	ResolutionDenied
	ResolutionMissing
	ResolutionTimeout
)

// ClassifyResolution maps a resolution error into the fixed public vocabulary using typed
// sentinels and timeouts only, never error text.
func ClassifyResolution(err error) Resolution {
	switch {
	case resolutionTimeout(err):
		return ResolutionTimeout
	case errors.Is(err, ErrDenied):
		return ResolutionDenied
	case errors.Is(err, ErrNotFound):
		return ResolutionMissing
	default:
		return ResolutionFailed
	}
}

// Reason returns the fixed public reason for r. Unknown values select check failed.
func (r Resolution) Reason() reason.Reason {
	switch r {
	case ResolutionDenied:
		return reason.Fixed(reason.ImageResolutionDenied)
	case ResolutionMissing:
		return reason.Fixed(reason.ImageResolutionMissing)
	case ResolutionTimeout:
		return reason.Fixed(reason.ImageResolutionTimeout)
	default:
		return reason.Fixed(reason.ImageResolutionFailed)
	}
}

// Category returns the short fixed diagnostic category for r. Unknown values select check failed.
func (r Resolution) Category() string {
	switch r {
	case ResolutionDenied:
		return "registry refused the credentials"
	case ResolutionMissing:
		return "image tag not found"
	case ResolutionTimeout:
		return "timeout"
	default:
		return "check failed"
	}
}

// ResolutionCategory returns only fixed public text, never a registry's diagnostic.
func ResolutionCategory(err error) string {
	return ClassifyResolution(err).Category()
}

func resolutionTimeout(err error) bool {
	var timeout net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()
}
