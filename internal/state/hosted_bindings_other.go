//go:build !linux

package state

import (
	"context"
	"errors"

	"kedgr/internal/scope"
)

// HostedBindings runs on the Linux server, where the SQLite probe has read-only WAL support.
func HostedBindings(context.Context, string, scope.ID) ([]Binding, error) {
	return nil, errors.New("reading hosted state requires Linux")
}
