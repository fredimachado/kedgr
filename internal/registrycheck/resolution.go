package registrycheck

import (
	"context"
	"errors"
	"net"
)

// ErrNotFound means the registry could not find the requested manifest.
var ErrNotFound = errors.New("image tag not found")

// ResolutionCategory returns only fixed public text, never a registry's diagnostic.
func ResolutionCategory(err error) string {
	switch {
	case resolutionTimeout(err):
		return "timeout"
	case errors.Is(err, ErrDenied):
		return "registry refused the credentials"
	case errors.Is(err, ErrNotFound):
		return "image tag not found"
	default:
		return "check failed"
	}
}

func resolutionTimeout(err error) bool {
	var timeout net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()
}
