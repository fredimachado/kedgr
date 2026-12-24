package deploy

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/state"
)

// severalNodes is the Cluster of a park fixture whose cluster has grown a second node: the same fake, listing two nodes.
type severalNodes struct{ *parkDocker }

func (*severalNodes) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{readyLabelled("n1", "test", map[string]string{"kedgr.server": "test"}),
		readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"})}, nil
}

// countedHosts counts the Host lookups of the servers: every Docker call on a server goes through one.
type countedHosts struct {
	Hosts
	lookups atomic.Int32
}

func (h *countedHosts) Host(ctx context.Context, server string) (Host, error) {
	h.lookups.Add(1)
	return h.Hosts.Host(ctx, server)
}

// severalServers gives the fixture a second node and forgets the calls made so far.
func (f *parkFixture) severalServers() *countedHosts {
	f.t.Helper()
	f.ctrl.Engine = &severalNodes{parkDocker: f.docker}
	hosts := &countedHosts{Hosts: f.ctrl.Hosts}
	f.ctrl.Hosts = hosts
	f.docker.calls.reset()
	f.runner.mu.Lock()
	f.runner.runs = nil
	f.runner.mu.Unlock()
	return hosts
}

// untouched asserts that no server was asked for anything since severalServers, and that the Cluster changed nothing.
func (f *parkFixture) untouched(hosts *countedHosts, helperDropped int) {
	f.t.Helper()
	f.runner.mu.Lock()
	runs := len(f.runner.runs)
	f.runner.mu.Unlock()
	if n := hosts.lookups.Load(); n != 0 || runs != 0 || f.helperDropped != helperDropped || len(f.docker.calls.all()) != 0 {
		f.t.Fatalf("a refused move used Docker: %d host lookups, %d Compose runs, helper dropped %d times, calls %v", n, runs,
			f.helperDropped-helperDropped, f.docker.calls.all())
	}
}

// kedgr migrate moves an environment whose cluster has one server. With two nodes every handoff entry refuses with the
// fixed text before it reads or writes the move's state or asks Docker for anything: a new move records nothing, and a
// move parked while the cluster had one server stays exactly as it was (plan section 2.7).
func TestMigrateRefusesAClusterOfSeveralServers(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	refused := func(t *testing.T, what string, err error) {
		t.Helper()
		if errText(err) != errMigrateOneServer.Text() {
			t.Fatalf("%s: %v, want %q", what, err, errMigrateOneServer)
		}
	}

	t.Run("a new move", func(t *testing.T) {
		f := newParkFixture(t)
		hosts := f.severalServers()
		closed := false
		_, err := f.ctrl.Park(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "park", RequestID: "park-1"}}, parkFrom, parkTo, nil,
			func() { closed = true })
		refused(t, "park", err)
		_, err = f.ctrl.BeginPark(ctx, parkActor, parkFrom, parkTo, nil)
		refused(t, "begin park", err)
		_, err = f.ctrl.SoleHost(ctx)
		refused(t, "sole host", err)
		if _, ok, err := f.store.Handoff(ctx); err != nil || ok {
			t.Fatalf("a refused park left a row: %v %v", ok, err)
		}
		if closed {
			t.Fatal("a refused park closed the workers")
		}
		f.untouched(hosts, 0)
	})

	t.Run("a move parked while the cluster had one server", func(t *testing.T) {
		f := newParkFixture(t)
		if op := f.park("park-1"); op.State != "succeeded" {
			t.Fatalf("park on one server %+v", op)
		}
		before, _, err := f.store.Handoff(ctx)
		if err != nil {
			t.Fatal(err)
		}
		apps, vols := f.recorded(), f.volumes()
		if len(apps) == 0 || len(vols) == 0 {
			t.Fatalf("the park recorded apps %v and volumes %v", apps, vols)
		}
		dropped := f.helperDropped
		hosts := f.severalServers()
		attempt := before.Attempt
		for _, step := range []struct {
			name string
			call func() error
		}{
			{"apps", func() error { _, err := f.ctrl.HandoffApps(ctx); return err }},
			{"images", func() error { _, err := f.ctrl.HandoffImages(ctx); return err }},
			{"inventory", func() error { _, _, _, err := f.ctrl.HandoffInventory(ctx); return err }},
			{"stays", func() error { _, err := f.ctrl.HandoffStays(ctx, apps, vols); return err }},
			{"begin park", func() error { _, err := f.ctrl.BeginPark(ctx, parkActor, parkFrom, parkTo, nil); return err }},
			{"park", func() error {
				_, err := f.ctrl.Park(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "park", RequestID: "park-1"}}, parkFrom, parkTo, nil,
					func() { t.Error("a refused park closed the workers") })
				return err
			}},
			{"pull", func() error {
				_, err := f.ctrl.HandoffPull(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "pull"}}, attempt)
				return err
			}},
			{"start", func() error {
				_, err := f.ctrl.HandoffStart(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "start", App: "db", TargetRelease: apps[0].Release}}, attempt)
				return err
			}},
			{"app done", func() error { return f.ctrl.HandoffAppDone(ctx, parkActor, attempt, "db", "") }},
			{"app reset", func() error { return f.ctrl.HandoffAppReset(ctx, parkActor, attempt, "db") }},
			{"seal", func() error { _, err := f.ctrl.SealHandoff(ctx, attempt); return err }},
			{"verify", func() error { return f.ctrl.VerifyWorkloads(ctx, apps[0]) }},
			{"volume intact", func() error { _, err := f.ctrl.HandoffVolumeIntact(ctx, vols[0]); return err }},
			{"purge", func() error { return f.ctrl.PurgeHandoff(ctx, parkActor, attempt) }},
			{"purge operation", func() error {
				_, err := f.ctrl.HandoffPurge(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "purge"}}, attempt)
				return err
			}},
			{"sole host", func() error { _, err := f.ctrl.SoleHost(ctx); return err }},
		} {
			refused(t, step.name, step.call())
		}
		after, ok, err := f.store.Handoff(ctx)
		if err != nil || !ok || !reflect.DeepEqual(after, before) {
			t.Fatalf("the move changed: %+v %v %v, want %+v", after, ok, err, before)
		}
		if got := f.recorded(); !sameApps(got, apps) {
			t.Fatalf("recorded apps %+v, want %+v", got, apps)
		}
		if got := f.volumes(); !reflect.DeepEqual(got, vols) {
			t.Fatalf("recorded volumes %+v, want %+v", got, vols)
		}
		f.untouched(hosts, dropped)
	})
}

// volumes is the stored volume list of the move.
func (f *parkFixture) volumes() []state.HandoffVolume {
	f.t.Helper()
	vols, err := f.store.HandoffVolumes(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return vols
}

// listedCluster is the park fixture's Docker in a cluster whose node list is nodes, or fails with err.
type listedCluster struct {
	*parkDocker
	nodes []engine.Node
	err   error
}

func (l *listedCluster) Nodes(context.Context) ([]engine.Node, error) { return l.nodes, l.err }

// unlistedCluster is the park fixture's Docker behind an Engine that cannot list the cluster's nodes.
type unlistedCluster struct{ Engine }

// namedNodes is a cluster's Hosts whose nodes are named by the servers in names; any other node is unknown.
type namedNodes struct {
	Hosts
	names map[string]string
}

func (h namedNodes) ServerOf(_ context.Context, node string) (string, error) {
	if s, ok := h.names[node]; ok {
		return s, nil
	}
	return "", &engine.UnknownNodeError{NodeID: node}
}

// A move needs a successful read of the node list that shows the agent's own node alone, as everyHost does (4c). A
// sole node of another server, a node without an ID, a node list that cannot be read and an engine without one are
// refused before anything is read or written: a park records no row and closes no worker.
func TestMigrateNeedsTheAgentsNodeAlone(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Admin: true}
	own := readyLabelled("n1", "test", map[string]string{"kedgr.server": "test"})
	for _, tc := range []struct {
		name   string
		engine func(*parkDocker) Engine
		want   string // the refusal, or "" for any error
	}{
		{"the agent's node", func(pd *parkDocker) Engine { return &listedCluster{parkDocker: pd, nodes: []engine.Node{own}} }, "ok"},
		{"another server's node alone", func(pd *parkDocker) Engine {
			return &listedCluster{parkDocker: pd, nodes: []engine.Node{readyLabelled("n2", "b", map[string]string{"kedgr.server": "b"})}}
		}, errPlacementCheck.Text()},
		{"a node without an ID", func(pd *parkDocker) Engine { return &listedCluster{parkDocker: pd, nodes: []engine.Node{{}}} },
			errPlacementCheck.Text()},
		{"a node list that cannot be read", func(pd *parkDocker) Engine {
			return &listedCluster{parkDocker: pd, err: errors.New("manager unavailable")}
		}, ""},
		{"no node list", func(pd *parkDocker) Engine { return unlistedCluster{pd} }, errPlacementCheck.Text()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newParkFixture(t)
			f.ctrl.Engine = tc.engine(f.docker)
			// Even a lookup that names a node without an ID as the agent's server does not make that node the agent's.
			f.ctrl.Hosts = namedNodes{Hosts: f.ctrl.Hosts, names: map[string]string{"n1": "test", "n2": "b", "": "test"}}
			_, soleErr := f.ctrl.SoleHost(ctx)
			_, beginErr := f.ctrl.BeginPark(ctx, parkActor, parkFrom, parkTo, nil)
			if tc.want == "ok" {
				if soleErr != nil || beginErr != nil {
					t.Fatalf("the agent's node alone: sole host %v, begin park %v", soleErr, beginErr)
				}
				return
			}
			closed := false
			_, parkErr := f.ctrl.Park(ctx, admin, Request{DeployRequest: api.DeployRequest{Kind: "park", RequestID: "park-1"}}, parkFrom, parkTo, nil,
				func() { closed = true })
			for what, err := range map[string]error{"sole host": soleErr, "begin park": beginErr, "park": parkErr} {
				if err == nil || tc.want != "" && errText(err) != tc.want {
					t.Errorf("%s: %v, want %q", what, err, tc.want)
				}
			}
			if _, ok, err := f.store.Handoff(ctx); err != nil || ok {
				t.Fatalf("a refused park left a row: %v %v", ok, err)
			}
			if closed {
				t.Fatal("a refused park closed the workers")
			}
		})
	}
}
