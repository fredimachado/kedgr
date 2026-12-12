package tui

import (
	"testing"

	"kedgr/internal/api"
)

func TestReplicaHealthTable(t *testing.T) {
	tests := []struct {
		name string
		r    api.Replica
		want health
	}{
		{"check healthy", api.Replica{Health: "healthy", State: "exited"}, healthOK},
		{"check starting", api.Replica{Health: "starting", State: "running"}, healthStarting},
		{"check unhealthy", api.Replica{Health: "unhealthy", State: "running"}, healthBad},
		{"running none", api.Replica{State: "running", Health: "none"}, healthNone},
		{"running unknown", api.Replica{State: "running", Health: "unknown"}, healthNone},
		{"running empty health", api.Replica{State: "running", Health: ""}, healthNone},
		{"empty state none", api.Replica{State: "", Health: "none"}, healthNone},
		{"empty state unknown", api.Replica{State: "", Health: "unknown"}, healthNone},
		{"empty state empty health", api.Replica{State: "", Health: ""}, healthNone},
		{"state starting", api.Replica{State: "starting", Health: "none"}, healthStarting},
		{"state preparing", api.Replica{State: "preparing", Health: "unknown"}, healthStarting},
		{"state assigned", api.Replica{State: "assigned"}, healthStarting},
		{"state accepted", api.Replica{State: "accepted"}, healthStarting},
		{"state pending", api.Replica{State: "pending"}, healthStarting},
		{"state new", api.Replica{State: "new"}, healthStarting},
		{"state allocated", api.Replica{State: "allocated"}, healthStarting},
		{"state ready", api.Replica{State: "ready"}, healthStarting},
		{"state created", api.Replica{State: "created"}, healthStarting},
		{"state restarting", api.Replica{State: "restarting", Health: "none"}, healthStarting},
		{"state exited", api.Replica{State: "exited", Health: "none"}, healthBad},
		{"state failed", api.Replica{State: "failed"}, healthBad},
		{"state dead", api.Replica{State: "dead"}, healthBad},
	}
	for _, tt := range tests {
		if got := replicaHealth(tt.r); got != tt.want {
			t.Errorf("%s: replicaHealth(%+v) = %v, want %v", tt.name, tt.r, got, tt.want)
		}
	}
}
