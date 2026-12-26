package deploy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/jobs"
	"kedgr/internal/manifest"
	"kedgr/internal/session"
	"kedgr/internal/state"
)

// drainedText and pausedText are what an operation says when its container could not join the environment's network.
func drainedText(server string) string {
	return "server " + server + " is drained, and Docker lets no container join the environment's network there; activate it with kedgr server activate " + server
}
func pausedText(server string) string {
	return "server " + server + " is paused, and Docker lets no container join the environment's network there. Kedgr does not pause servers, so set it active again with Docker on a manager"
}

// attachNodes is the node list of servers a, the agent's, and b, as one test case changes it.
type attachNodes struct {
	nodes []engine.Node
	err   error
}

func (n *attachNodes) Nodes(context.Context) ([]engine.Node, error) { return n.nodes, n.err }

func newAttachNodes() *attachNodes {
	return &attachNodes{nodes: []engine.Node{
		readyNode(netNodeA, "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode(netNodeB, "host-b", map[string]string{"kedgr.server": "b"}),
	}}
}

// availabilities are the states of the server an operation's container runs on. set changes server i's node, and want is
// the refusal, "" when the operation is not refused for it: a node Swarm does not list and a failed read refuse nothing.
var availabilities = []struct {
	name string
	set  func(n *attachNodes, i int)
	want func(server string) string
}{
	{"active", func(*attachNodes, int) {}, nil},
	{"drain", func(n *attachNodes, i int) { n.nodes[i].Availability = "drain" }, drainedText},
	{"pause", func(n *attachNodes, i int) { n.nodes[i].Availability = "pause" }, pausedText},
	{"node missing", func(n *attachNodes, i int) { n.nodes = slices.Delete(slices.Clone(n.nodes), i, i+1) }, nil},
	{"list unreadable", func(n *attachNodes, _ int) { n.err = errors.New("no node list") }, nil},
}

func wantText(want func(string) string, server string) string {
	if want == nil {
		return ""
	}
	return want(server)
}

// lockFree fails the test when an operation left the environment's lock held.
func lockFree(t *testing.T, s *state.Store) {
	t.Helper()
	if lock, err := s.Lock(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the lock is held: %+v %v", lock, err)
	}
}

// attachRun is a run fake over the cluster of attachNodes.
type attachRun struct {
	*runFake
	*attachNodes
}

// A kedgr run, a run session and a job of a role on the agent's server need the environment's network, so a drained or
// paused server refuses them before a container exists. A session has no operation; a job records the reason as its run's
// detail, once per run.
func TestOneOffsNeedAServerThatIsNotDrained(t *testing.T) {
	ctx := context.Background()
	for _, tc := range availabilities {
		t.Run(tc.name, func(t *testing.T) {
			m := runManifest("main")
			m.Jobs = map[string]manifest.Job{"nightly": {App: "web", Role: "main", Command: []string{"true"}}}
			c, _, s := runFixture(t, m)
			f, nodes := newRunSessionFake(), newAttachNodes()
			f.logs = []byte("done\n")
			c.Engine = attachRun{f.runFake, nodes}
			c.Hosts = namedServers{agent: "a", hosts: map[string]Host{"a": f, "b": newRunFake()}, nodes: map[string]string{netNodeA: "a", netNodeB: "b"}}
			tc.set(nodes, 0)
			want := wantText(tc.want, "a")
			if nodes.err != nil || tc.name == "node missing" {
				want = errPlacementCheck.Text() // the image pull needs the agent's node in the list, as before
			}

			op, _, err := admit(t, c, ctx, runAdmin, runRequest("r1", "true"))
			if err != nil {
				t.Fatal(err)
			}
			if got := waitOperation(t, c, op.ID); got.Err != want || (got.State == "succeeded") != (want == "") {
				t.Errorf("run %s %q, want %q", got.State, got.Err, want)
			}
			sched := &jobs.Scheduler{Env: "test", Store: s, Manifest: func(context.Context) (manifest.Manifest, error) { return m, nil }, Runner: jobs.RunnerFunc(c.RunJob)}
			for range 2 {
				run, err := sched.RunAndWait(ctx, "nightly", "manual")
				if err != nil || run.Detail != want || (run.Status == "succeeded") != (want == "") {
					t.Errorf("job run %+v %v, want detail %q", run, err, want)
				}
			}
			if runs, err := s.JobRuns(ctx, "nightly", 10); err != nil || len(runs) != 2 {
				t.Errorf("%d job runs recorded, %v, want one per run", len(runs), err)
			}
			ses, err := c.OpenSession(ctx, sessionAdmin, session.Request{Kind: "run", App: "web", Command: []string{"sh"}})
			if errText(err) != want {
				t.Errorf("session: %v, want %q", err, want)
			}
			if err == nil {
				if err = ses.Close(ctx); err != nil {
					t.Error(err)
				}
			}
			if calls := f.callList(); (calls == "") != (want != "") {
				t.Errorf("container calls %q", calls)
			}
			lockFree(t, s)
		})
	}
}

// Which server is drained counts: a role on b runs while the agent's server a is drained, and does not when b is.
func TestAOneOffNeedsItsOwnServerActive(t *testing.T) {
	for i, want := range []string{"", drainedText("b")} {
		m := runManifest("main")
		role := m.Apps["web"].Roles["main"]
		role.Placement = onServer("b")
		m.Apps["web"].Roles["main"] = role
		c, fa, _ := runFixture(t, m)
		fb, nodes := newRunFake(), newAttachNodes()
		nodes.nodes[i].Availability = "drain"
		c.Engine = attachRun{fa, nodes}
		c.Hosts = namedServers{agent: "a", hosts: map[string]Host{"a": fa, "b": fb}, nodes: map[string]string{netNodeA: "a", netNodeB: "b"}}
		op, _, err := admit(t, c, context.Background(), runAdmin, runRequest("r1", "true"))
		if err != nil {
			t.Fatal(err)
		}
		if got := waitOperation(t, c, op.ID); got.Err != want {
			t.Errorf("server %d drained: run %s %q, want %q", i, got.State, got.Err, want)
		}
		if ran := fb.callList() != ""; ran != (want == "") || fa.callList() != "" {
			t.Errorf("server %d drained: calls a %q, b %q", i, fa.callList(), fb.callList())
		}
	}
}

var offsite = map[string]manifest.Destination{"offsite": {Type: "s3", Endpoint: "https://s3.example", Bucket: "bkt", AccessKeySecret: "S3_ACCESS_KEY", SecretKeySecret: "S3_SECRET_KEY"}}

// attachPlacement is a placementEngine whose node list a case can make unreadable.
type attachPlacement struct {
	*placementEngine
	*attachNodes
}

func (e attachPlacement) Nodes(ctx context.Context) ([]engine.Node, error) {
	return e.attachNodes.Nodes(ctx)
}

// A deploy whose commands run on a drained or paused server is refused by the plan and by the deploy before any change:
// a pre-deploy hook, a migration, and a post-deploy hook or backup command, which would fail with the release live. The
// web role itself runs on the other servers. A deploy with no command, and a rollback, which runs none, go on.
func TestADeployWithCommandsNeedsTheirServerActive(t *testing.T) {
	dump := manifest.Backup{App: "web", Command: []string{"dump"}, Destination: "offsite"}
	for _, op := range []struct {
		name string
		add  func(m *manifest.Manifest, a *manifest.App)
		runs bool
	}{
		{"no command", func(*manifest.Manifest, *manifest.App) {}, false},
		{"a pre-deploy hook", func(_ *manifest.Manifest, a *manifest.App) {
			a.Hooks.PreDeploy = []manifest.Hook{{Run: []string{"true"}}}
		}, true},
		{"a post-deploy hook", func(_ *manifest.Manifest, a *manifest.App) {
			a.Hooks.PostDeploy = []manifest.Hook{{Run: []string{"true"}}}
		}, true},
		{"a migration", func(_ *manifest.Manifest, a *manifest.App) {
			a.Migrations = &manifest.Migrations{Version: []string{"version"}, Apply: []string{"apply"}}
		}, true},
		{"a post-deploy backup command", func(m *manifest.Manifest, a *manifest.App) {
			m.Backups, m.Destinations = map[string]manifest.Backup{"dump": dump}, offsite
			a.Hooks.PostDeploy = []manifest.Hook{{Backup: "dump"}}
		}, true},
	} {
		for _, tc := range availabilities {
			t.Run(op.name+"/"+tc.name, func(t *testing.T) {
				m := placedManifest(nil, true)
				app := m.Apps["web"]
				op.add(&m, &app)
				m.Apps["web"] = app
				c, e, _ := placementCluster(t)
				nodes := &attachNodes{nodes: e.nodes}
				c.Engine = attachPlacement{e, nodes}
				tc.set(nodes, 0)
				want := ""
				if op.runs {
					want = wantText(tc.want, "a")
				}
				if nodes.err != nil {
					want = errPlacementCheck.Text() // the placement check itself needs the list, as before
				}
				req := Request{DeployRequest: api.DeployRequest{RequestID: "deploy", App: "web", Version: digestOfLetter("b"), Manifest: m}}
				if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req); errText(err) != want {
					t.Errorf("plan: %v, want %q", err, want)
				}
				if want == "" {
					return // these fakes run no container; TestHooksRunOnTheRolesServer does
				}
				if got := runBound(t, c.Store, c, req); got.State != "failed" || got.Err != want {
					t.Errorf("deploy %s %q, want failed %q", got.State, got.Err, want)
				}
				if got := e.changes(); len(got) != 0 {
					t.Errorf("the refused deploy made changes: %q", got)
				}
				if _, err := c.Store.Applied(context.Background(), "web"); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("the refused deploy recorded a release: %v", err)
				}
				lockFree(t, c.Store)
			})
		}
	}
	t.Run("a rollback runs no command", func(t *testing.T) {
		m := placedManifest(nil, true)
		app := m.Apps["web"]
		app.Hooks.PostDeploy = []manifest.Hook{{Run: []string{"true"}}}
		m.Apps["web"] = app
		c, e, _ := placementCluster(t)
		e.nodes[0].Availability = "drain"
		seedManifestRelease(t, c.Store, "first", digestOfLetter("a"), m)
		seedManifestRelease(t, c.Store, "second", digestOfLetter("c"), m)
		if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{App: "web", Kind: "rollback"}}); err != nil {
			t.Errorf("rollback plan: %v", err)
		}
	})
}

// A readiness check asks through a helper container on the agent's server a, which must run already when a is drained or
// paused. A deploy and a rollback without one are refused, in the dry run and before any change. The web role itself runs
// on the other servers.
func TestAReadinessCheckNeedsAHelperOrTheAgentsServerActive(t *testing.T) {
	ctx, admin := context.Background(), Actor{ID: "admin", Admin: true}
	for _, readiness := range []bool{true, false} {
		for _, running := range []bool{false, true} {
			for _, kind := range []string{"deploy", "rollback"} {
				for _, tc := range availabilities {
					t.Run(fmt.Sprintf("readiness %t/helper %t/%s/%s", readiness, running, kind, tc.name), func(t *testing.T) {
						m := placedManifest(nil, true)
						if readiness {
							role := m.Apps["web"].Roles["web"]
							role.Port, role.Readiness = 8080, &manifest.Readiness{Path: "/healthz"}
							m.Apps["web"].Roles["web"] = role
						}
						c, e, _ := placementCluster(t)
						nodes := &attachNodes{nodes: e.nodes}
						c.Engine = attachPlacement{e, nodes}
						r := &fakeReacher{running: running}
						c.Reacher = r
						req := Request{DeployRequest: api.DeployRequest{RequestID: "op", App: "web", Version: digestOfLetter("b"), Manifest: m}}
						if kind == "rollback" {
							req = Request{DeployRequest: api.DeployRequest{RequestID: "op", App: "web", Kind: "rollback"}}
						}
						seedManifestRelease(t, c.Store, "first", digestOfLetter("a"), m)
						seedManifestRelease(t, c.Store, "second", digestOfLetter("c"), m)
						before, err := c.Store.Applied(ctx, "web")
						if err != nil {
							t.Fatal(err)
						}
						tc.set(nodes, 0)

						refusal := wantText(tc.want, "a")
						want := refusal
						if !readiness || running {
							want = ""
						}
						if nodes.err != nil {
							want = errPlacementCheck.Text() // the placement check itself needs the list, as before
						}
						dry := req
						dry.DryRun = true
						if _, err := c.Plan(ctx, admin, dry); errText(err) != want {
							t.Errorf("dry run: %v, want %q", err, want)
						}
						if tc.name == "node missing" {
							want = errPlacementCheck.Text() // the image pull needs the agent's node in the list, as before
						}
						got := runBound(t, c.Store, c, req)
						if got.Err != want || (got.State == "succeeded") != (want == "") {
							t.Errorf("%s %q, want %q", got.State, got.Err, want)
						}
						if want != "" {
							if changes := e.changes(); len(changes) != 0 {
								t.Errorf("the refused operation made changes: %q", changes)
							}
							if after, err := c.Store.Applied(ctx, "web"); err != nil || after.ID != before.ID {
								t.Errorf("applied release %d, was %d: %v", after.ID, before.ID, err)
							}
						}
						// The helper is asked about only when its answer decides.
						var asked []string
						if readiness && refusal != "" {
							asked = []string{"overlay"}
						}
						if !slices.Equal(slices.Compact(r.networks), asked) {
							t.Errorf("asked for a helper on %q, want %q", r.networks, asked)
						}
						lockFree(t, c.Store)
					})
				}
			}
		}
	}
}

// The check refuses for a role that readyDeployRoles waits for, and for nothing else. A manifest cannot ask for 0 replicas,
// so the condition is asked directly. An agent without a Reacher has no helper that an active server would bring back.
func TestOnlyARoleThatWaitsForReadinessNeedsTheHelper(t *testing.T) {
	zero, two := 0, 2
	ready := &manifest.Readiness{Path: "/healthz"}
	for _, tc := range []struct {
		name    string
		roles   map[string]manifest.Role
		reacher Reacher
		want    string
	}{
		{"replicas left out", map[string]manifest.Role{"web": {Readiness: ready}}, &fakeReacher{}, drainedText("a")},
		{"two replicas", map[string]manifest.Role{"web": {Readiness: ready, Replicas: &two}}, &fakeReacher{}, drainedText("a")},
		{"0 replicas", map[string]manifest.Role{"web": {Readiness: ready, Replicas: &zero}}, &fakeReacher{}, ""},
		{"0 replicas beside a role without readiness", map[string]manifest.Role{"web": {Readiness: ready, Replicas: &zero}, "worker": {Replicas: &two}}, &fakeReacher{}, ""},
		{"0 replicas beside a role that waits", map[string]manifest.Role{"web": {Readiness: ready, Replicas: &zero}, "worker": {Readiness: ready}}, &fakeReacher{}, drainedText("a")},
		{"no Reacher", map[string]manifest.Role{"web": {Readiness: ready}}, nil, ""},
	} {
		c, e, _ := placementCluster(t)
		c.Reacher = tc.reacher
		e.nodes[0].Availability = "drain"
		m := manifest.Manifest{Apps: map[string]manifest.App{"web": {Kind: "image", Roles: tc.roles}}}
		if err := c.checkReadinessHelper(context.Background(), m, "web"); errText(err) != tc.want {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// A post-deploy backup of another app runs its command from that app's applied release, on that release's server.
func TestADeployWithAnotherAppsBackupCommandNeedsThatAppsServer(t *testing.T) {
	for i, want := range []string{"", drainedText("b")} {
		c, e, _ := placementCluster(t)
		other := placedManifest(onServer("b"), true)
		seedManifestRelease(t, c.Store, "other", digestOfLetter("a"), other)
		m := placedManifest(onServer("d"), true)
		m.Apps["api"] = m.Apps["web"]
		m.Apps["web"] = placedManifest(onServer("a"), true).Apps["web"] // not what runs: the applied release decides
		m.Backups = map[string]manifest.Backup{"dump": {App: "web", Role: "web", Command: []string{"dump"}, Destination: "offsite"}}
		m.Destinations = offsite
		app := m.Apps["api"]
		app.Hooks.PostDeploy = []manifest.Hook{{Backup: "dump"}}
		m.Apps["api"] = app
		e.nodes[i].Availability = "drain"
		req := Request{DeployRequest: api.DeployRequest{App: "api", Version: digestOfLetter("b"), Manifest: m}}
		if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, req); errText(err) != want {
			t.Errorf("server %d drained: plan %v, want %q", i, err, want)
		}
	}
}

// A pre-deploy backup runs its command from the applied release, also for the app being deployed, so that release's server
// decides and not the one in the deploy's manifest. The agent's server a, where a role without a placement runs its
// commands, is drained. The refusal comes before the deploy creates its volume. An app that is not deployed has nothing
// to back up yet.
func TestAPreDeployBackupCommandNeedsTheAppliedReleasesServer(t *testing.T) {
	ctx := context.Background()
	var onA *manifest.Placement
	onB := onServer("b")
	for _, tc := range []struct {
		name       string
		app        string // the app deployed; the backup's is web
		deployed   bool   // web has an applied release, on applied
		applied    *manifest.Placement
		inManifest *manifest.Placement // web's placement in the deploy's manifest
		want       string
	}{
		{"another app applied on the drained server", "api", true, onA, onB, drainedText("a")},
		{"another app applied on an active server", "api", true, onB, onA, ""},
		{"another app that is not deployed", "api", false, nil, onA, ""},
		{"the app itself leaves the drained server", "web", true, onA, onB, drainedText("a")},
		{"the app itself moves to the drained server", "web", true, onB, onA, ""},
		{"the app's first deploy", "web", false, nil, onA, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e, _ := placementCluster(t)
			c.Backups = &fakeBackups{f: &hookEngine{}, result: BackupResult{Status: "succeeded"}}
			if tc.want != "" {
				c.Backups = realCommandBackup{c}
			}
			var before state.Release
			if tc.deployed {
				seedManifestRelease(t, c.Store, "applied", digestOfLetter("a"), placedManifest(tc.applied, true))
				var err error
				if before, err = c.Store.Applied(ctx, "web"); err != nil {
					t.Fatal(err)
				}
			}
			m := placedManifest(tc.inManifest, true)
			if tc.app == "api" {
				m.Apps["api"] = placedManifest(onServer("d"), true, "files:/files").Apps["web"]
			} else if tc.inManifest != nil {
				m = placedManifest(tc.inManifest, true, "files:/files")
			}
			app := m.Apps[tc.app]
			app.Hooks.PreDeploy = []manifest.Hook{{Backup: "dump"}}
			m.Apps[tc.app] = app
			m.Backups = map[string]manifest.Backup{"dump": {App: "web", Command: []string{"dump"}, Destination: "offsite"}}
			m.Destinations = offsite
			e.nodes[0].Availability = "drain"
			req := Request{DeployRequest: api.DeployRequest{RequestID: "deploy", App: tc.app, Version: digestOfLetter("b"), Manifest: m}}
			if _, err := c.Plan(ctx, Actor{ID: "admin", Admin: true}, req); errText(err) != tc.want {
				t.Errorf("plan: %v, want %q", err, tc.want)
			}
			got := runBound(t, c.Store, c, req)
			if got.Err != tc.want || (got.State == "succeeded") != (tc.want == "") {
				t.Errorf("deploy %s %q, want %q", got.State, got.Err, tc.want)
			}
			if tc.want != "" {
				if changes := e.changes(); len(changes) != 0 {
					t.Errorf("the refused deploy made changes: %q", changes)
				}
				if after, err := c.Store.Applied(ctx, "web"); err != nil || after.ID != before.ID {
					t.Errorf("applied release %d, was %d: %v", after.ID, before.ID, err)
				}
			}
			lockFree(t, c.Store)
		})
	}
}

// A schema revert runs its commands from the migration's release, so it is refused, in the plan and in the operation,
// before the image or the schema changes.
func TestASchemaRevertNeedsItsServerActive(t *testing.T) {
	admin := Actor{ID: "admin", Admin: true}
	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "app", RevertSchema: true}}
	for _, tc := range availabilities[1:3] {
		s := openStore(t)
		seedSchemaRevert(t, s, revertManifest(), revertManifest())
		f, nodes := newRevertFake(s, "", nil), newAttachNodes()
		tc.set(nodes, 0)
		cluster := struct {
			*revertFake
			*attachNodes
		}{f, nodes}
		c := &Controller{Engine: cluster, Hosts: namedServers{agent: "a", hosts: map[string]Host{"a": f, "b": f}, nodes: map[string]string{netNodeA: "a", netNodeB: "b"}}, Store: s, Environment: "test"}
		if _, err := c.Plan(context.Background(), admin, req); errText(err) != tc.want("a") {
			t.Errorf("%s: plan %v, want %q", tc.name, err, tc.want("a"))
		}
		if out := c.runSchemaRevert(context.Background(), state.Operation{}, admin, req); out.State != "failed" || out.Public.Category().Text() != tc.want("a") {
			t.Errorf("%s: revert %s %q, want failed %q", tc.name, out.State, out.Public.Category().Text(), tc.want("a"))
		}
		if len(f.calls) != 0 || f.spec != nil || len(f.specs) != 0 {
			t.Errorf("%s: the refused revert changed state: %v", tc.name, f.calls)
		}
	}
}

// configJoined is configOne with its service on the environment's network.
var configJoined = strings.Replace(strings.TrimSuffix(configOne, "}"), `"image":"alpine:3.20",`, `"image":"alpine:3.20","networks":{"env":null},`, 1) +
	`,"networks":{"env":{"name":"kedgr","external":true}}}`

// attachCompose is remoteComposeController with a release of app db applied on b, its container on the environment's
// network when config is configJoined, and the node list a case changes.
func attachCompose(t *testing.T, config string) (*Controller, *composeCalls, *attachNodes, manifest.Manifest) {
	t.Helper()
	runner := &fakeCompose{config: config, hashes: hashOne}
	c, calls, m := remoteComposeController(t, runner)
	container := keptComposeContainer("database", "database", "hash-0000000000000001")
	container.Networks = []string{"local"}
	if config == configJoined {
		container.Networks = append(container.Networks, "net")
	}
	c.Hosts.(networkHosts).by["b"].(networkHost).containers = []engine.ComposeContainer{container}
	nodes := newAttachNodes()
	c.Engine = struct {
		attachCluster
		*attachNodes
	}{attachCluster{c.Engine.(networkCluster)}, nodes}
	for _, id := range []string{"first", "second"} {
		if got := admitAndDrain(t, c, composeReq(id, composeFileOne, m)); got.State != "succeeded" {
			t.Fatalf("deploy: %s %q", got.State, got.Err)
		}
	}
	calls.mu.Lock()
	calls.runs = nil
	calls.mu.Unlock()
	return c, calls, nodes, m
}

// attachCluster puts networkCluster's own node list one level below attachNodes'.
type attachCluster struct{ networkCluster }

// composeChanges are the Compose commands that change a project.
func composeChanges(calls *composeCalls) []string {
	return slices.DeleteFunc(calls.taken(), func(r string) bool {
		return strings.HasSuffix(r, " config") || strings.HasSuffix(r, " hash") || strings.HasSuffix(r, " ps")
	})
}

// A deploy, a rollback and a restart of a Compose app whose containers join the environment's network are refused while
// its server b is drained or paused, in the plan too, before a container is stopped: what runs keeps running and the
// release stays. The agent's server a does not count. An app on its own networks alone is not refused.
func TestComposeNeedsItsServerActive(t *testing.T) {
	ctx, admin := context.Background(), Actor{ID: "admin", Admin: true}
	for _, app := range []struct{ name, config string }{{"on the environment's network", configJoined}, {"on its own network", configOne}} {
		for _, op := range []struct {
			name string
			req  func(m manifest.Manifest) Request
		}{
			{"deploy", func(m manifest.Manifest) Request { return composeReq("op", composeFileOne, m) }},
			{"rollback", func(m manifest.Manifest) Request {
				return Request{DeployRequest: api.DeployRequest{RequestID: "op", App: "db", Kind: "rollback", Manifest: m}}
			}},
			{"restart", func(manifest.Manifest) Request {
				return Request{DeployRequest: api.DeployRequest{RequestID: "op", App: "db", Kind: "restart"}}
			}},
		} {
			for _, tc := range availabilities {
				for server, name := range []string{"a", "b"} {
					t.Run(app.name+"/"+op.name+"/"+tc.name+" "+name, func(t *testing.T) {
						c, calls, nodes, m := attachCompose(t, app.config)
						before, err := c.Store.Applied(ctx, "db")
						if err != nil {
							t.Fatal(err)
						}
						tc.set(nodes, server)
						want := ""
						switch {
						case nodes.err != nil:
							want = errPlacementCheck.Text() // finding server b needs the list, as before
						case tc.name == "node missing" && name == "b":
							want = "app db: server b has not joined the cluster; set it up with kedgr setup"
						case name == "b" && app.config == configJoined:
							want = wantText(tc.want, "b")
						}
						req := op.req(m)
						if _, err := c.Plan(ctx, admin, req); errText(err) != want {
							t.Errorf("plan: %v, want %q", err, want)
						}
						got := admitAndDrain(t, c, req)
						if got.Err != want || (got.State == "succeeded") != (want == "") {
							t.Errorf("%s %q, want %q", got.State, got.Err, want)
						}
						if changes := composeChanges(calls); (len(changes) == 0) != (want != "") {
							t.Errorf("Compose changes %q", changes)
						}
						if after, err := c.Store.Applied(ctx, "db"); err != nil || want != "" && after.ID != before.ID {
							t.Errorf("applied release %d, was %d: %v", after.ID, before.ID, err)
						}
						lockFree(t, c.Store)
					})
				}
			}
		}
	}
}

// A restart on the agent's server, whose Host needs no node list, goes on when the list cannot be read.
func TestAComposeRestartGoesOnWithoutTheNodeList(t *testing.T) {
	for _, tc := range availabilities {
		runner := &fakeCompose{config: configJoined, hashes: hashOne}
		c, _, _ := networkController(t, configJoined, hashOne)
		calls := &composeCalls{deployed: map[string]bool{"a": true}}
		c.Compose = calls.on("a", runner)
		container := keptComposeContainer("database", "database", "hash-0000000000000001")
		container.Networks = []string{"net"}
		cluster := c.Engine.(networkCluster)
		cluster.containers = []engine.ComposeContainer{container}
		m := composeApp(false)
		nodes := &attachNodes{nodes: newAttachNodes().nodes[:1]}
		c.Engine = struct {
			attachCluster
			*attachNodes
		}{attachCluster{cluster}, nodes}
		if got := admitAndDrain(t, c, composeReq("deploy", composeFileOne, m)); got.State != "succeeded" {
			t.Fatalf("deploy: %s %q", got.State, got.Err)
		}
		tc.set(nodes, 0)
		want := wantText(tc.want, "a")
		got := admitAndDrain(t, c, Request{DeployRequest: api.DeployRequest{RequestID: "restart", App: "db", Kind: "restart"}})
		if got.Err != want || slices.Contains(calls.taken(), "a restart") != (want == "") {
			t.Errorf("%s: restart %s %q, Compose runs %q, want %q", tc.name, got.State, got.Err, calls.taken(), want)
		}
	}
}

// What starts no container on the environment's network is not refused on a drained server: an adoption, a drift check,
// and a handoff start of a project none of whose joined services had a container.
func TestComposeWorkThatStartsNothingIgnoresADrain(t *testing.T) {
	ctx, admin := context.Background(), Actor{ID: "admin", Admin: true}
	c, _, nodes, m := attachCompose(t, configJoined)
	nodes.nodes[1].Availability = "drain"
	adopt := composeReq("adopt", composeFileOne, m)
	adopt.Adopt = true
	if _, err := c.Plan(ctx, admin, adopt); err != nil {
		t.Errorf("adoption plan: %v", err)
	}
	if _, err := c.Drift(ctx, "db"); err != nil {
		t.Errorf("drift: %v", err)
	}
	for _, tc := range []struct {
		services []string
		want     string
	}{{[]string{}, ""}, {[]string{"database"}, drainedText("b")}} {
		_, err := c.composePlanIn(ctx, t.TempDir(), admin, composeReq("start", composeFileOne, m), false, nil, tc.services)
		if errText(err) != tc.want {
			t.Errorf("handoff start of %q: %v, want %q", tc.services, err, tc.want)
		}
	}
}
