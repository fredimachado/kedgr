//go:build !linux

package state

import "context"

// ServerDigest runs on the Linux server, where the SQLite probe has read-only WAL support.
func ServerDigest(context.Context, string, string) (string, bool, error) {
	return "", false, errHostedStateLinux
}

// ReadRegisteredServers runs on the Linux server, where the SQLite probe has read-only WAL support.
func ReadRegisteredServers(context.Context, string, []byte) ([]RegisteredServer, error) {
	return nil, errHostedStateLinux
}

// RegisteredNodeIDs runs on the Linux server, where the SQLite probe has read-only WAL support.
func RegisteredNodeIDs(context.Context, string) ([]string, error) { return nil, errHostedStateLinux }
