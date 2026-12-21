package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// A controller has Docker only as a cluster together with the hosts of its servers. With the cluster and no hosts, an
// operation refuses as Docker unavailable before it changes or waits on anything; it never reads the missing hosts as a
// cluster without tasks.

func TestRestartWithoutHostsRefusesBeforeAnyUpdate(t *testing.T) {
	c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
	c.Hosts = nil
	restart := admitSwarmRuntime(t, f, "restart")
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		out := c.runOperation(t.Context(), restart, Actor{}, Request{DeployRequest: api.DeployRequest{Kind: "restart", App: "app"}})
		if out.State != "failed" || out.Public.Category().Text() != "operation preflight failed" || f.updates != 0 {
			t.Fatalf("restart without hosts = %s: %s after %d service updates; want a refusal before any", out.State, out.Public.Category().Text(), f.updates)
		}
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("restart without hosts refused after %v; want at once", waited)
		}
	})
}

func TestWaitWithoutHostsRefusesAtOnce(t *testing.T) {
	c, f := runtimeSwarmFixtureWithStore(t, openDurableStore(t))
	// The role runs one task of the service's current generation, healthy on its host: only the missing hosts keep it from
	// being ready.
	f.op = "gen"
	f.spec = json.RawMessage(`{"Name":"app-web","TaskTemplate":{"ContainerSpec":{"Image":"example/app:tag","Labels":{"kedgr.operation":"gen"}}},"Mode":{"Replicated":{"Replicas":1}}}`)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := c.Wait(ctx, "app", ""); err != nil {
			t.Fatalf("wait with hosts: %v", err)
		}
		c.Hosts = nil
		start := time.Now()
		err := c.Wait(ctx, "app", "")
		if err == nil || err.Error() != "managed app unavailable" {
			t.Fatalf("wait without hosts = %v; want managed app unavailable", err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("wait without hosts refused after %v; want at once, not at the deadline", waited)
		}
	})
}

func TestIngressStatusWithoutHostsIsDockerUnavailable(t *testing.T) {
	f := newIngressFixture(t)
	ctx := context.Background()
	seedDeployed(t, f.store, "api", apiBinding())
	if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "apply", Kind: "ingress", Manifest: ingressManifest(t, "")}}); op.State != "succeeded" {
		t.Fatalf("apply %s: %s", op.State, op.Err)
	}
	f.ctrl.Hosts = nil
	status, err := f.ctrl.IngressStatus(ctx)
	if err == nil || err.Error() != "Docker unavailable" {
		t.Fatalf("ingress status without hosts = %+v, %v; want Docker unavailable", status, err)
	}
}

// halfDocker gives c only the parts of Docker a state names, from the full pair it had.
func halfDocker(c *Controller, cluster, hosts bool) {
	e, h := c.Engine, c.Hosts
	c.Engine, c.Hosts = nil, nil
	if cluster {
		c.Engine = e
	}
	if hosts {
		c.Hosts = h
	}
}

// halfStates are the two controllers with one part of Docker and not the other.
var halfStates = []struct {
	name           string
	cluster, hosts bool
}{{"cluster only", true, false}, {"hosts only", false, true}}

func TestDestroyInAHalfDockerStateActsAsWithoutDocker(t *testing.T) {
	type result struct {
		PlanErr, State, Err string
		Helpers, OneOffs    []string
		Containers          []string
	}
	run := func(t *testing.T, cluster, hosts bool) result {
		f := newDestroyFixture(t, true)
		// Without its apps, nothing else in the environment asks Docker before the containers do.
		for _, app := range []string{"db", "api"} {
			if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "remove-" + app, Kind: "remove", App: app, AllowRecreate: true}}); op.State != "succeeded" {
				t.Fatalf("remove %s %s: %s", app, op.State, op.Err)
			}
		}
		halfDocker(f.ctrl, cluster, hosts)
		var r result
		req := Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: f.ctrl.id().String(), AllowRecreate: true, DryRun: true}}
		if p, err := f.ctrl.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req); err != nil {
			r.PlanErr = err.Error()
		} else if p.Destroy != nil {
			r.Helpers, r.OneOffs = p.Destroy.Helpers, p.Destroy.OneOffs
		}
		op := f.destroy("destroy", nil)
		r.State, r.Err, r.Containers = op.State, op.Err, f.containerIDs()
		return r
	}
	want := run(t, false, false)
	for _, s := range halfStates {
		if got := run(t, s.cluster, s.hosts); !reflect.DeepEqual(got, want) {
			t.Errorf("destroy with the %s = %+v; want it as without Docker, %+v", s.name, got, want)
		}
	}
}

func TestComposeRestartInAHalfDockerStateActsAsWithoutDocker(t *testing.T) {
	run := func(t *testing.T, cluster, hosts bool) (string, int) {
		runner := &fakeCompose{config: configOne, hashes: hashOne}
		c, s := composeController(t, runner, newComposeDocker())
		ctx := context.Background()
		b, _ := json.Marshal(composeApp(false))
		seed, _, err := s.Admit(ctx, state.Admission{RequestID: "seed", ActorID: "ci", Kind: "deploy", App: "db", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Finish(ctx, seed.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "db", Digest: digestOf(composeFileOne), Manifest: b}}); err != nil {
			t.Fatal(err)
		}
		if err = os.MkdirAll(filepath.Join(c.StateDir, "compose", "shop-test-db"), 0700); err != nil {
			t.Fatal(err)
		}
		halfDocker(c, cluster, hosts)
		op, _, err := admit(t, c, ctx, Actor{ID: "ci"}, Request{DeployRequest: api.DeployRequest{RequestID: "restart", App: "db", Kind: "restart"}})
		if err != nil {
			return "refused: " + err.Error(), len(runner.runs)
		}
		got := waitOperation(t, c, op.ID)
		return got.State + ": " + got.Err, len(runner.runs)
	}
	want, runs := run(t, false, false)
	if runs != 0 {
		t.Fatalf("a restart without Docker ran Compose %d times", runs)
	}
	for _, s := range halfStates {
		if got, runs := run(t, s.cluster, s.hosts); got != want || runs != 0 {
			t.Errorf("restart with the %s = %q after %d Compose runs; want %q as without Docker, and no run", s.name, got, runs, want)
		}
	}
}

func TestComposeJobInAHalfDockerStateActsAsWithoutDocker(t *testing.T) {
	job := manifest.Job{App: "db", Service: "postgres", Command: []string{"pg_dump"}, Timeout: "1m"}
	run := func(t *testing.T, cluster, hosts bool) (string, string) {
		c, f := jobFixture(t)
		f.composeOf = []engine.ComposeContainer{{ID: "pg-1", Service: "postgres", State: "running", Number: 1}}
		halfDocker(c, cluster, hosts)
		out, err := c.RunJob(context.Background(), composeJobManifest(), "dump", job, 12)
		return fmt.Sprintf("%+v %v", out, err), f.callList()
	}
	want, calls := run(t, false, false)
	if calls != "" {
		t.Fatalf("a job without Docker called Docker: %s", calls)
	}
	for _, s := range halfStates {
		if got, calls := run(t, s.cluster, s.hosts); got != want || calls != "" {
			t.Errorf("job with the %s = %s after Docker calls %q; want %s as without Docker, and no call", s.name, got, calls, want)
		}
	}
}
