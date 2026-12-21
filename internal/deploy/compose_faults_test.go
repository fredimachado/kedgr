package deploy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/reason"
)

// faultyRuns answers every Compose run with err.
type faultyRuns struct{ err error }

func (f faultyRuns) RunCompose(context.Context, engine.ComposeRun) ([]byte, []byte, error) {
	return nil, nil, f.err
}

// A Compose command or Docker read on the app's server b that gets no answer carries b's text out of every step, never
// another step's fixed text, an incomplete observation, or a success (4d review F8): the plan's config and hash, the
// wait's container inspect, a restart, and the config a removal reads its claims with. A transient fault, one call that
// gets no answer before b answers again, fails the same way: the fault is not taken for incomplete state and retried.
func TestComposeTransportFaultsCarryTheServersText(t *testing.T) {
	const want = "server b is unreachable"
	for _, tc := range []struct {
		name  string
		op    string // deploy, restart or remove; the latter two after a deploy that succeeds
		fault string // the call on b that gets no answer
		times int    // how many times; 0 is every time
		runs  []string
	}{
		{name: "the plan's config", op: "deploy", fault: "b config"},
		{name: "the plan's config, once", op: "deploy", fault: "b config", times: 1},
		{name: "the plan's hash", op: "deploy", fault: "b hash"},
		{name: "the plan's hash, once", op: "deploy", fault: "b hash", times: 1},
		{name: "the wait's container inspect", op: "deploy", fault: "b InspectContainer"},
		{name: "the wait's container inspect, once", op: "deploy", fault: "b InspectContainer", times: 1},
		{name: "a restart", op: "restart", fault: "b restart", runs: []string{"b restart"}},
		{name: "a restart, once", op: "restart", fault: "b restart", times: 1, runs: []string{"b restart"}},
		{name: "a removal's config", op: "remove", fault: "b config", runs: []string{"b config"}},
		{name: "a removal's config, once", op: "remove", fault: "b config", times: 1, runs: []string{"b config"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: configOne, hashes: hashOne}
			c, calls, m := remoteComposeController(t, runner)
			hs := c.Hosts.(networkHosts)
			for _, server := range []string{"a", "b"} {
				h := hs.by[server].(networkHost)
				h.composeDocker = newComposeDocker()
				hs.by[server] = readsHost{h, calls}
			}
			req := composeReq("deploy", composeFileOne, m)
			if tc.op != "deploy" {
				if got := admitAndDrain(t, c, req); got.State != "succeeded" {
					t.Fatalf("deploy: %s %q", got.State, got.Err)
				}
				req = Request{DeployRequest: api.DeployRequest{RequestID: tc.op, Kind: tc.op, App: "db"}}
			}
			calls.mu.Lock()
			calls.runs = nil
			times := tc.times
			if times == 0 {
				times = 1 << 30
			}
			calls.faults = map[string]int{tc.fault: times}
			calls.mu.Unlock()
			op, _, err := admit(t, c, context.Background(), Actor{ID: "admin", Admin: true}, req)
			if err != nil {
				var r Refusal
				if !errors.As(err, &r) || string(r) != want {
					t.Fatalf("%s refused with %v, want %q", tc.op, err, want)
				}
			} else if got := waitOperation(t, c, op.ID); got.State != "failed" || got.Err != want {
				t.Fatalf("%s: %s %q, want failed with %q", tc.op, got.State, got.Err, want)
			}
			if tc.runs != nil {
				if runs := calls.taken(); !slices.Equal(runs, tc.runs) {
					t.Errorf("Compose runs %q, want %q", runs, tc.runs)
				}
			}
		})
	}
}

// The reference hashes of a plan on b are read with b's Compose: when that run gets no answer, the plan is refused with
// b's text instead of planning a recreate of every service with references (4d review F8). On the agent's own server,
// whose faults are not a server's, an unreadable hash still plans the recreate. A fault on one run does not outlast it.
func TestComposeRefHashesCarryTheServersFault(t *testing.T) {
	cfg := parseConfig(t, `{"services":{"database":{"image":"alpine:3.20"},"sidecar":{"image":"alpine:3.20","volumes_from":["database"]}}}`)
	containers := []engine.ComposeContainer{keptComposeContainer("c1", "database", "hash-0000000000000001")}
	c := &Controller{StateDir: t.TempDir()}
	lost := fmt.Errorf("no answer: %w", engine.ErrTransport)
	remote := composeSite{composeHost: faultyRuns{lost}, remote: true, server: "b"}
	hashes, err := c.composeRefHashes(context.Background(), remote, "shop-test-db", t.TempDir(), nil, cfg, containers)
	if r, ok := reason.From(err); hashes != nil || !ok || r.Code() != reason.ServerUnreachable || r.Text() != "server b is unreachable" {
		t.Fatalf("on b: %v %v, want b's refusal", hashes, err)
	}
	local := composeSite{composeHost: faultyRuns{lost}}
	if hashes, err := c.composeRefHashes(context.Background(), local, "shop-test-db", t.TempDir(), nil, cfg, containers); hashes != nil || err != nil {
		t.Fatalf("on the agent's server: %v %v, want no hashes and no error", hashes, err)
	}
	answered := composeSite{composeHost: agentCompose{&fakeCompose{config: "{}", refHashes: "sidecar " + sidecarResolved + "\n"}}, remote: true, server: "b"}
	if hashes, err := c.composeRefHashes(context.Background(), answered, "shop-test-db", t.TempDir(), nil, cfg, containers); err != nil || hashes["sidecar"] != sidecarResolved {
		t.Fatalf("b answering again: %v %v, want the resolved hash", hashes, err)
	}
}

// The names a Compose deploy on b claims, which admission checks against other projects' and reserves, are read with
// b's config: when it gets no answer, the check carries b's text, not "compose configuration invalid" (4d review F8).
func TestComposeClaimNamesCarryTheServersFault(t *testing.T) {
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	hs := c.Hosts.(networkHosts)
	for _, server := range []string{"a", "b"} {
		hs.by[server] = readsHost{hs.by[server].(networkHost), calls}
	}
	if _, err := c.effectiveNames(context.Background(), composeReq("names", composeFileOne, m)); err != nil {
		t.Fatalf("b answers: %v", err)
	}
	calls.mu.Lock()
	calls.faults = map[string]int{"b config": 1}
	calls.mu.Unlock()
	_, err := c.effectiveNames(context.Background(), composeReq("names", composeFileOne, m))
	if r, ok := reason.From(err); !ok || r.Code() != reason.ServerUnreachable || r.Text() != "server b is unreachable" {
		t.Fatalf("b's config gets no answer: %v, want b's refusal", err)
	}
}

// A guarded up on b reads its images again after up to check the guard: when that read gets no answer, the deploy fails
// with b's text, not "compose deploy failed" (4d review r2 F8). The fault is on that read alone: the plan's reads of the
// same images got their answers.
func TestComposeGuardedUpCarriesThePostUpImageFault(t *testing.T) {
	const want = "server b is unreachable"
	runner := &fakeCompose{config: configOne, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	hs := c.Hosts.(networkHosts)
	for _, server := range []string{"a", "b"} {
		h := hs.by[server].(networkHost)
		h.composeDocker = newComposeDocker()
		hs.by[server] = readsHost{h, calls}
	}
	app := m.Apps["db"]
	app.Stateful = true
	m.Apps["db"] = app
	calls.mu.Lock()
	calls.after = map[string]map[string]int{"b up": {"b InspectImageContent": 1}}
	calls.mu.Unlock()
	got := admitAndDrain(t, c, composeReq("guarded", composeFileOne, m))
	if got.State != "failed" || got.Err != want {
		t.Fatalf("deploy: %s %q, want failed with %q", got.State, got.Err, want)
	}
	calls.mu.Lock()
	defer calls.mu.Unlock()
	if !slices.Contains(calls.runs, "b up") || calls.faults["b InspectImageContent"] != 0 {
		t.Errorf("runs %q, faults left %v: want a guarded up on b and the post-up image read failed", calls.runs, calls.faults)
	}
	reads := 0
	for _, r := range calls.reads {
		if r == "b InspectImageContent" {
			reads++
		}
	}
	if reads < 2 {
		t.Errorf("reads %q, want the plan's image read on b and the one after up", calls.reads)
	}
}
