package deploy

import (
	"context"
	"slices"
	"testing"

	"kedgr/internal/engine"
)

// sweepHosts is a cluster of servers a, the agent's, and b, each with its own restore Docker, and c, a node with no kedgr
// registration. A server in down cannot be looked up.
type sweepHosts struct {
	by   map[string]*restoreDocker
	down map[string]bool
}

func (h sweepHosts) Host(_ context.Context, server string) (Host, error) {
	if h.down[server] {
		return nil, &engine.ServerError{Server: server, Fault: engine.ServerUnreachable}
	}
	if server == "c" {
		return nil, &engine.ServerError{Server: server, Fault: engine.ServerUnregistered}
	}
	if d, ok := h.by[server]; ok {
		return d, nil
	}
	return nil, &engine.UnknownServerError{Server: server}
}
func (sweepHosts) Servers(context.Context) ([]string, error)        { return []string{"a", "b", "c"}, nil }
func (sweepHosts) AgentServer() string                              { return "a" }
func (sweepHosts) ServerOf(context.Context, string) (string, error) { return "a", nil }

// A restore runs on the server that holds the backed-up volume, which its journal does not name, so its recovery sweeps
// every server: the environment's restore helper on b is removed, and the recovery says nothing is left only when every
// server answers that the new volume is absent. With b unreachable, or the new volume on a or b, it is not declared
// clean. c, with no kedgr node, cannot have run the restore and is skipped (4d).
func TestRestoreRecoverySweepsEveryServer(t *testing.T) {
	helper := func(id string) engine.InventoryContainer {
		return engine.InventoryContainer{ID: id, State: "running", Labels: map[string]string{"kedgr.environment": "test", "kedgr.helper": "restore"}}
	}
	for _, tc := range []struct {
		name     string
		down     bool   // b cannot be looked up
		volumeOn string // the server where the restore made its volume, if any
		want     string
		removedB []string
	}{
		{name: "b answers", want: errRestoreCleaned.Text(), removedB: []string{"helper-b"}},
		{name: "the volume is on b", volumeOn: "b", want: errRestoreInterrupted.Text(), removedB: []string{"helper-b"}},
		// a is swept first: a server found not clean does not stop the sweep of the others.
		{name: "the volume is on a", volumeOn: "a", want: errRestoreInterrupted.Text(), removedB: []string{"helper-b"}},
		{name: "b unreachable", down: true, want: errRestoreInterrupted.Text()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &restoreDocker{positiveEngine: &positiveEngine{}, volumes: map[string]map[string]string{}, containers: []engine.InventoryContainer{helper("helper-a")}}
			b := &restoreDocker{positiveEngine: &positiveEngine{}, volumes: map[string]map[string]string{}, containers: []engine.InventoryContainer{helper("helper-b")}}
			hosts := sweepHosts{by: map[string]*restoreDocker{"a": a, "b": b}, down: map[string]bool{"b": tc.down}}
			_, got := interruptedRestoreOn(t, a, hosts, func(opID string) {
				if d, ok := map[string]*restoreDocker{"a": a, "b": b}[tc.volumeOn]; ok {
					d.volumes["restored-1"] = map[string]string{"kedgr.restore-operation": opID}
				}
			})
			if got.State != "interrupted" || got.Err != tc.want {
				t.Errorf("recovered %s %q, want %q", got.State, got.Err, tc.want)
			}
			if !slices.Equal(a.removedC, []string{"helper-a"}) || !slices.Equal(b.removedC, tc.removedB) {
				t.Errorf("removed helpers a %v b %v, want a [helper-a] and b %v", a.removedC, b.removedC, tc.removedB)
			}
			if len(a.removedV) != 0 || len(b.removedV) != 0 {
				t.Errorf("recovery removed volumes a %v b %v", a.removedV, b.removedV)
			}
		})
	}
}
