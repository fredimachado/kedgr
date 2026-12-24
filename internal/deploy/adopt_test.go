package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// changedByHand is the service of role as adoptedService makes it, edited as a person would with docker service update.
func changedByHand(t *testing.T, role manifest.Role, edit func(spec, container, task map[string]any)) json.RawMessage {
	t.Helper()
	var spec map[string]any
	if err := json.Unmarshal(adoptedService(t, role, "json-file"), &spec); err != nil {
		t.Fatal(err)
	}
	task := spec["TaskTemplate"].(map[string]any)
	edit(spec, task["ContainerSpec"].(map[string]any), task)
	out, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func adoptionRole() manifest.Role {
	one := 1
	return manifest.Role{Service: "existing", Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}
}

func planChanges(t *testing.T, live json.RawMessage, role manifest.Role) ([]string, error) {
	t.Helper()
	engine1 := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
	c := Controller{Engine: engine1, Hosts: hostOf(engine1), Environment: "test"}
	p, _, err := c.planAdoption(context.Background(), adoptionRequest(role))
	return p.Changes, err
}

func TestAdoptionRequiresHealthyContainerAndRunningTask(t *testing.T) {
	role := adoptionRole()
	live := adoptedService(t, role, "json-file")
	task := ofService(runningTask("worker", "prior"), live)
	task.ServiceID = "id"
	task.State = "starting"
	e := &diagFake{
		positiveEngine: &positiveEngine{spec: live},
		tasksFor: func(_, _ string) []engine.ServiceTask {
			return []engine.ServiceTask{task}
		},
	}
	c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
	req := adoptionRequest(role)
	const want = "adoption service is not healthy"
	if _, _, err := c.planAdoption(context.Background(), req); err == nil || err.Error() != want {
		t.Fatalf("adoption with a healthy container and starting task: got %v, want %q", err, want)
	}
	task.State = "running"
	if _, _, err := c.planAdoption(context.Background(), req); err != nil {
		t.Fatalf("adoption with a healthy container and running task: %v", err)
	}
}

// During an unfinished update Swarm keeps healthy tasks of the older template beside the new ones. Only a task of the
// service's current template fills a replica, and what cannot be read of an older one is not why the service is refused.
func TestAdoptionCountsOnlyTasksOfTheCurrentSpec(t *testing.T) {
	role := adoptionRole()
	digest := "@sha256:" + strings.Repeat("a", 64)
	live := changedByHand(t, role, func(_, container, task map[string]any) {
		task["Runtime"] = "container"
		container["Image"] = "example/web:v1" + digest
	})
	template := func(edit func(container map[string]any)) json.RawMessage {
		return changedByHand(t, role, func(_, container, _ map[string]any) {
			container["Image"] = "example/web:v1" + digest
			edit(container)
		})
	}
	current := template(func(map[string]any) {})
	oldEnv := template(func(c map[string]any) { c["Env"] = []any{"MODE=old"} })
	oldImage := template(func(c map[string]any) { c["Image"] = "example/web:v1@sha256:" + strings.Repeat("b", 64) })
	const unhealthy = "adoption service is not healthy"
	for _, tc := range []struct {
		name    string
		old     json.RawMessage
		oldErr  error
		current string // the current task's health
	}{
		{"older template", oldEnv, nil, "unhealthy"},
		{"older image", oldImage, nil, "unhealthy"},
		{"older template without readable health", oldEnv, errors.New("container inspect failed"), "unhealthy"},
		{"current task healthy", oldEnv, nil, "healthy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			older, newer := ofService(runningTask("old", ""), tc.old), ofService(runningTask("new", ""), current)
			older.ServiceID, newer.ServiceID, older.NodeID = "id", "id", netNodeB
			e := &diagFake{
				positiveEngine: &positiveEngine{spec: live},
				tasksFor:       func(_, _ string) []engine.ServiceTask { return []engine.ServiceTask{older, newer} },
				diagnose:       map[string]engine.ContainerDiagnosis{newer.ContainerID: {Health: tc.current}},
			}
			hosts := networkHosts{by: map[string]Host{"a": e, "b": workerHost{e, healthHost{health: "healthy", err: tc.oldErr}}}}
			c := Controller{Engine: e, Hosts: hosts, Environment: "test"}
			_, _, err := c.planAdoption(t.Context(), adoptionRequest(role))
			if tc.current == "healthy" {
				if err != nil {
					t.Fatalf("adoption: %v", err)
				}
				return
			}
			var failure *preflightFailure
			if !errors.As(err, &failure) || err.Error() != unhealthy || failure.category != "service not healthy" {
				t.Fatalf("adoption: got %#v, want %q in category %q", failure, unhealthy, "service not healthy")
			}
		})
	}
}

// Swarm keeps a running task when only the service's placement changes and its server still meets the constraints, so the
// task's template goes on without the change. Such a service is healthy, with no update in progress.
func TestAdoptionCountsATaskKeptOverAPlacementChange(t *testing.T) {
	role := adoptionRole()
	live := changedByHand(t, role, func(_, _, task map[string]any) {
		task["Placement"] = map[string]any{"Constraints": []any{"node.role==manager"}, "MaxReplicas": 1}
	})
	kept := ofService(runningTask("kept", ""), adoptedService(t, role, "json-file"))
	kept.ServiceID = "id"
	e := &diagFake{
		positiveEngine: &positiveEngine{spec: live},
		tasksFor:       func(_, _ string) []engine.ServiceTask { return []engine.ServiceTask{kept} },
	}
	c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
	if _, _, err := c.planAdoption(t.Context(), adoptionRequest(role)); err != nil {
		t.Fatalf("adoption: %v", err)
	}
}

// workerTasks is an engine whose tasks run on server b.
type workerTasks struct{ *positiveEngine }

func (e workerTasks) ServiceTasks(ctx context.Context, id string) ([]engine.ServiceTask, error) {
	tasks, err := e.positiveEngine.ServiceTasks(ctx, id)
	if err != nil {
		return nil, err
	}
	for i := range tasks {
		tasks[i].NodeID = netNodeB
	}
	return tasks, nil
}

// Nodes lets a rollout wait read task health as it does on a real cluster, over one node list.
func (workerTasks) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{
		readyNode(netNodeA, "host-a", map[string]string{"kedgr.server": "a"}),
		readyNode(netNodeB, "host-b", map[string]string{"kedgr.server": "b"}),
	}, nil
}

// workerHost is server b, which reads health through health.
type workerHost struct {
	Host
	health interface {
		InspectContainerHealth(context.Context, string) (string, error)
	}
}

func (h workerHost) InspectContainerHealth(ctx context.Context, id string) (string, error) {
	return h.health.InspectContainerHealth(ctx, id)
}

// handmade is the live spec of a service made by hand for role: it has no Kedgr labels, and a health check only when
// checked.
func handmade(t *testing.T, role manifest.Role, checked bool) json.RawMessage {
	t.Helper()
	return changedByHand(t, role, func(spec, container, _ map[string]any) {
		delete(spec, "Labels")
		delete(container, "Labels")
		if !checked {
			delete(container, "Healthcheck")
		}
	})
}

// A service whose replica runs on another server than the agent's. The real node there refuses to show an unlabelled
// container, and the agent's real client reads that refusal.
func TestAdoptionOfAServiceOnAnotherServer(t *testing.T) {
	const generic = "adoption service is not healthy"
	worker := realNode(t)
	for _, tc := range []struct {
		name    string
		checked bool
		health  interface {
			InspectContainerHealth(context.Context, string) (string, error)
		}
		fault error
		want  string // the refusal; empty when it is adopted
		typed bool   // the refusal has a public reason
	}{
		{"with a health check", true, worker, nil, "", false},
		{"without a health check", false, worker, nil,
			"cannot tell whether the service is healthy on server b: it has no health check of its own; add one to the service", true},
		{"server is unreachable", true, nil, &engine.ServerError{Server: "b", Fault: engine.ServerUnreachable}, "server b is unreachable", true},
		{"server goes away during the read", true, healthHost{err: engine.ErrTransport}, nil, "server b is unreachable", true},
		{"Docker there fails", true, healthHost{err: &engine.StatusError{Code: 500}}, nil, generic, false},
		{"unhealthy there", true, healthHost{health: "unhealthy"}, nil, generic, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := adoptionRole()
			e := workerTasks{&positiveEngine{spec: handmade(t, role, tc.checked)}}
			hosts := networkHosts{by: map[string]Host{"a": e, "b": workerHost{e, tc.health}}, fault: map[string]error{"b": tc.fault}}
			c := Controller{Engine: e, Hosts: hosts, Environment: "test"}
			_, _, err := c.planAdoption(t.Context(), adoptionRequest(role))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("adoption: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("adoption: got %v, want %q", err, tc.want)
			}
			if r, ok := reason.From(err); ok != tc.typed || ok && r.Text() != tc.want {
				t.Fatalf("reason = %q, %t, want typed %t", r.Text(), ok, tc.typed)
			}
		})
	}
}

// A replica on the agent's server covers the service's only slot, so a second one that cannot be read does not matter.
func TestAdoptionNeedsEachSlotReadOnce(t *testing.T) {
	role := adoptionRole()
	live := handmade(t, role, false)
	here := ofService(runningTask("worker", ""), live)
	here.ServiceID = "id"
	there := here
	there.NodeID = netNodeB
	e := &diagFake{
		positiveEngine: &positiveEngine{spec: live},
		tasksFor:       func(_, _ string) []engine.ServiceTask { return []engine.ServiceTask{there, here} },
	}
	c := Controller{Engine: e, Hosts: networkHosts{by: map[string]Host{"a": e, "b": workerHost{e, realNode(t)}}}, Environment: "test"}
	if _, _, err := c.planAdoption(t.Context(), adoptionRequest(role)); err != nil {
		t.Fatalf("adoption: %v", err)
	}
}

func TestAdoptionPlanNamesInheritedFields(t *testing.T) {
	role := adoptionRole()
	live := changedByHand(t, role, func(_, container, task map[string]any) {
		container["User"] = "1000"
		container["Command"] = []any{"/entry", "--serve"}
		container["Hostname"] = "handmade"
		task["Placement"] = map[string]any{"Constraints": []any{"node.role==manager"}}
	})
	got, err := planChanges(t, live, role)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`role web: entrypoint ["/entry","--serve"] is not in the manifest; the first deploy drops it (set roles.web.entrypoint to keep it)`,
		`role web: hostname "handmade" is not in the manifest; the first deploy drops it`,
		`role web: user "1000" is not in the manifest; the first deploy drops it (set roles.web.user to keep it)`,
		`role web: placement {"Constraints":["node.role==manager"]} is not in the manifest; the first deploy drops it`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Adoption always warns that the first deploy drops a live placement, and says that roles.X.placement keeps it only when
// a manifest placement emits exactly those constraints: one kedgr.server equality, or equalities of node labels the
// manifest accepts, each key once, and nothing else in the placement.
func TestAdoptHintsPlacementOnlyWhenTheManifestCanKeepIt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		placement map[string]any
		hint      bool
	}{
		{"the node role", map[string]any{"Constraints": []any{"node.role==manager"}}, false},
		{"a server", map[string]any{"Constraints": []any{"node.labels.kedgr.server==api1"}}, true},
		{"node labels", map[string]any{"Constraints": []any{"node.labels.tier==db", "node.labels.zone==eu-1"}}, true},
		{"a server and a label", map[string]any{"Constraints": []any{"node.labels.kedgr.server==api1", "node.labels.tier==db"}}, false},
		{"a reserved label", map[string]any{"Constraints": []any{"node.labels.kedgr.zone==eu"}}, false},
		{"an inequality", map[string]any{"Constraints": []any{"node.labels.tier!=db"}}, false},
		{"one label twice", map[string]any{"Constraints": []any{"node.labels.tier==db", "node.labels.tier==web"}}, false},
		{"a value the manifest refuses", map[string]any{"Constraints": []any{"node.labels.tier==api@blue"}}, false},
		{"a server the manifest cannot name", map[string]any{"Constraints": []any{"node.labels.kedgr.server==API1"}}, false},
		{"a preference too", map[string]any{"Constraints": []any{"node.labels.tier==db"}, "Preferences": []any{map[string]any{"Spread": map[string]any{"SpreadDescriptor": "node.labels.zone"}}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := adoptionRole()
			live := changedByHand(t, role, func(_, _, task map[string]any) { task["Placement"] = tc.placement })
			got, err := planChanges(t, live, role)
			if err != nil {
				t.Fatal(err)
			}
			const hint = " (set roles.web.placement to keep it)"
			if len(got) != 1 || !strings.HasPrefix(got[0], "role web: placement ") || !strings.Contains(got[0], " is not in the manifest; the first deploy drops it") || strings.HasSuffix(got[0], hint) != tc.hint {
				t.Fatalf("changes %q, want one placement line with the hint %v", got, tc.hint)
			}
		})
	}
}

// Adoption shows a live placement as the manifest key that keeps it. A role whose placement names the same server makes
// the same constraint, so adoption has no line for it.
func TestAdoptShowsPlacementAsItsKey(t *testing.T) {
	role := adoptionRole()
	live := changedByHand(t, role, func(_, _, task map[string]any) {
		task["Placement"] = map[string]any{"Constraints": []any{"node.labels.kedgr.server==api1"}}
	})
	got, err := planChanges(t, live, role)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`role web: placement {"Constraints":["node.labels.kedgr.server==api1"]} is not in the manifest; the first deploy drops it (set roles.web.placement to keep it)`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	server := "api1"
	role.Placement = &manifest.Placement{Server: &server}
	engine1 := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
	c := Controller{Engine: namedNodeEngine{engine1, "api1"}, Hosts: OneServer("api1", engine1), Environment: "test"}
	req := adoptionRequest(role)
	req.Manifest.Servers = map[string]manifest.Server{"api1": {SSH: "ops@10.0.0.5"}}
	p, _, err := c.planAdoption(context.Background(), req)
	if err != nil || len(p.Changes) != 0 {
		t.Fatalf("changes %q: %v", p.Changes, err)
	}
}

type namedNodeEngine struct {
	Engine
	server string
}

func (e namedNodeEngine) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{{ID: "n1", Hostname: e.server, State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": e.server}}}, nil
}

func TestAdoptionPlanHasNoLineForAFieldTheManifestSets(t *testing.T) {
	role := adoptionRole()
	live := changedByHand(t, role, func(_, container, _ map[string]any) {
		container["User"] = "1000"
		container["Command"] = []any{"/entry"}
	})
	role.User, role.Entrypoint = "1000", []string{"/entry"}
	got, err := planChanges(t, live, role)
	if err != nil || len(got) != 0 {
		t.Fatalf("changes %q: %v", got, err)
	}
	// A manifest that sets another value changes it, and says so.
	role.User = "2000"
	got, err = planChanges(t, live, role)
	want := []string{`role web: user "2000" (now "1000"), applied by the next deploy`}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("changes %q, want %q: %v", got, want, err)
	}
}

func TestAdoptionStillRefusesUnsafeSettings(t *testing.T) {
	for name, edit := range map[string]func(spec, container, task map[string]any){
		"capabilities": func(_, c, _ map[string]any) { c["CapabilityAdd"] = []any{"SYS_ADMIN"} },
		"privileges": func(_, c, _ map[string]any) {
			c["Privileges"] = map[string]any{"NoNewPrivileges": false, "SELinuxContext": map[string]any{"Disable": true}}
		},
		"host mount": func(_, c, _ map[string]any) {
			c["Mounts"] = []any{map[string]any{"Type": "bind", "Source": "/", "Target": "/host"}}
		},
		"published port": func(spec, _, _ map[string]any) {
			spec["EndpointSpec"] = map[string]any{"Ports": []any{map[string]any{"TargetPort": 80, "PublishedPort": 8080}}}
		},
		"another network": func(_, _, task map[string]any) {
			task["Networks"] = []any{map[string]any{"Target": "other"}}
		},
		"two networks": func(_, _, task map[string]any) {
			task["Networks"] = []any{map[string]any{"Target": "net"}, map[string]any{"Target": "other"}}
		},
		"isolation": func(_, c, _ map[string]any) { c["Isolation"] = "hyperv" },
		"host DNS":  func(_, c, _ map[string]any) { c["DNSConfig"] = map[string]any{"Nameservers": []any{"1.1.1.1"}} },
		"global mode": func(spec, _, _ map[string]any) {
			spec["Mode"] = map[string]any{"Global": map[string]any{}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			role := adoptionRole()
			if _, err := planChanges(t, changedByHand(t, role, edit), role); err == nil {
				t.Fatal("adoption planned")
			}
		})
	}
	// The same service without the edit is adopted.
	role := adoptionRole()
	if _, err := planChanges(t, changedByHand(t, role, func(_, _, _ map[string]any) {}), role); err != nil {
		t.Fatal(err)
	}
}

func TestSpecChangesNeverShowsAnEnvValue(t *testing.T) {
	live := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"i","Env":["API_KEY=hunter2-live","PLAIN=1","SAME=x","KEDGR_VERSION=old"]}}}`)
	desired := json.RawMessage(`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"i","Env":["API_KEY=hunter2-new","SAME=x","NEW=y"]}}}`)
	got := specChanges("web", live, desired)
	want := []string{
		"role web: env PLAIN is not in the manifest; the first deploy drops it",
		"role web: env API_KEY changes value, applied by the next deploy",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changes %q, want %q", got, want)
	}
	if strings.Contains(strings.Join(got, "\n"), "hunter2") {
		t.Fatal("an environment value was shown")
	}
}

func TestSpecChangesSetsAsideWhatDockerAndKedgrAdd(t *testing.T) {
	live := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"old","team":"x"},"TaskTemplate":{"Runtime":"container","ForceUpdate":3,"ContainerSpec":{"Image":"i","Isolation":"default","Labels":{"kedgr.operation":"old"},"DNSConfig":{}}},"UpdateConfig":{"FailureAction":"rollback"},"EndpointSpec":{"Mode":"vip"}}`)
	desired := json.RawMessage(`{"Name":"svc","Labels":{"kedgr.operation":"new"},"TaskTemplate":{"ContainerSpec":{"Image":"i","Labels":{"kedgr.operation":"new"}}},"UpdateConfig":{"FailureAction":"pause"}}`)
	got := specChanges("web", live, desired)
	want := []string{"role web: service label team \"x\" is not in the manifest; the first deploy drops it"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changes %q, want %q", got, want)
	}
}

func TestSpecChangesShortensALongValue(t *testing.T) {
	long := strings.Repeat("a", 200)
	live := json.RawMessage(`{"TaskTemplate":{"ContainerSpec":{"Dir":"` + long + `"}}}`)
	got := specChanges("web", live, json.RawMessage(`{}`))
	if len(got) != 1 || strings.Contains(got[0], long) || !strings.Contains(got[0], "...") {
		t.Fatalf("changes %q", got)
	}
}

type multiServiceEngine struct {
	loggingPositive
	specs map[string]json.RawMessage
}

func (m multiServiceEngine) InspectService(_ context.Context, name string) (engine.ServiceSnapshot, error) {
	spec, ok := m.specs[name]
	if !ok {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return engine.ServiceSnapshot{ID: "id-" + name, Version: 1, Spec: spec}, nil
}

func (m multiServiceEngine) ServiceTasks(_ context.Context, id string) ([]engine.ServiceTask, error) {
	return []engine.ServiceTask{ofService(engine.ServiceTask{ServiceID: id, ContainerID: "c-" + id, State: "running", DesiredState: "running", Slot: 1}, m.specs[strings.TrimPrefix(id, "id-")])}, nil
}

type inspectErrorEngine struct {
	loggingPositive
	inspectErr error
}

func (e inspectErrorEngine) InspectService(context.Context, string) (engine.ServiceSnapshot, error) {
	return engine.ServiceSnapshot{}, e.inspectErr
}

type taskHealthErrorEngine struct {
	loggingPositive
	healthErr error
}

func (e taskHealthErrorEngine) InspectContainerHealth(context.Context, string) (string, error) {
	return "", e.healthErr
}

func TestAdoptionMatchesTaggedRunningDigest(t *testing.T) {
	digestA := "sha256:" + strings.Repeat("a", 64)

	for _, tc := range []struct {
		name      string
		appImage  string
		liveImage string
		wantImage string
	}{
		{
			name:      "docker hub default repo with tag",
			appImage:  "example/web",
			liveImage: "docker.io/example/web:v1@" + digestA,
			wantImage: "docker.io/example/web@" + digestA,
		},
		{
			name:      "private registry with port and tag",
			appImage:  "registry.example:5000/team/web",
			liveImage: "registry.example:5000/team/web:v1.2.3@" + digestA,
			wantImage: "registry.example:5000/team/web@" + digestA,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := adoptionRole()
			live := changedByHand(t, role, func(_, container, _ map[string]any) {
				container["Image"] = tc.liveImage
			})
			e := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
			c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
			req := adoptionRequest(role)
			req.Version = digestA
			app := req.Manifest.Apps["web"]
			app.Image = tc.appImage
			req.Manifest.Apps["web"] = app

			p, _, err := c.planAdoption(context.Background(), req)
			if err != nil {
				t.Fatalf("planAdoption failed for tagged running image %q: %v", tc.liveImage, err)
			}
			if p.Image != tc.wantImage || p.Tag != "" {
				t.Fatalf("plan image=%q tag=%q, want %q and empty tag", p.Image, p.Tag, tc.wantImage)
			}
			if len(p.Changes) != 0 {
				t.Fatalf("unexpected spec changes for tagged running image: %q", p.Changes)
			}
			// First deploy after adoption with the same digest shows no image difference and passes protected CheckImageDeploy.
			diff := ReleaseDiff("web", &ReleaseSide{Manifest: req.Manifest, Image: p.Image, Tag: p.Tag}, &ReleaseSide{Manifest: req.Manifest, Image: tc.wantImage})
			if !diff.Same {
				t.Fatalf("first deploy after adoption showed diff: %+v", diff.Changes)
			}
			if _, err := req.Manifest.CheckImageDeploy("web", p.Image, true); err != nil {
				t.Fatalf("adopted release digest %q rejected by protected CheckImageDeploy: %v", p.Image, err)
			}
		})
	}

	t.Run("multiple roles with different tags for same digest", func(t *testing.T) {
		one := 1
		roleA := manifest.Role{Service: "existing-a", Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}
		roleB := manifest.Role{Service: "existing-b", Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}
		specA := changedByHand(t, roleA, func(spec, container, _ map[string]any) {
			spec["Name"] = "existing-a"
			container["Image"] = "docker.io/example/web:v1@" + digestA
		})
		specB := changedByHand(t, roleB, func(spec, container, _ map[string]any) {
			spec["Name"] = "existing-b"
			container["Image"] = "docker.io/example/web:v2@" + digestA
		})
		e := multiServiceEngine{loggingPositive: loggingPositive{&positiveEngine{}, "json-file", nil}, specs: map[string]json.RawMessage{"existing-a": specA, "existing-b": specB}}
		c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
		req := Request{DeployRequest: api.DeployRequest{
			Adopt:   true,
			App:     "web",
			Version: digestA,
			Manifest: manifest.Manifest{
				Project: "proj",
				Network: "overlay",
				Apps: map[string]manifest.App{
					"web": {Kind: "image", Image: "example/web", Roles: map[string]manifest.Role{"a": roleA, "b": roleB}},
				},
			},
		}}
		p, _, err := c.planAdoption(context.Background(), req)
		if err != nil {
			t.Fatalf("multi-role adoption with same digest and different tags failed: %v", err)
		}
		if want := "docker.io/example/web@" + digestA; p.Image != want {
			t.Fatalf("plan image=%q, want %q", p.Image, want)
		}
	})
}

func TestAdoptionRefusesMismatchedDigestOrRepository(t *testing.T) {
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)

	t.Run("same tag different digest in selector", func(t *testing.T) {
		role := adoptionRole()
		live := changedByHand(t, role, func(_, container, _ map[string]any) {
			container["Image"] = "docker.io/example/web:v1@" + digestA
		})
		e := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
		c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
		req := adoptionRequest(role)
		req.Version = digestB
		_, _, err := c.planAdoption(context.Background(), req)
		const want = "adoption selector must match the running digest"
		if r, ok := reason.From(err); !ok || r != errAdoptSelector || r.Text() != want || !PublicMessage(r.Text()) {
			t.Fatalf("got err=%v (reason=%+v), want %q", err, r, want)
		}
	})

	t.Run("same digest different repository on running service", func(t *testing.T) {
		role := adoptionRole()
		live := changedByHand(t, role, func(_, container, _ map[string]any) {
			container["Image"] = "docker.io/example/other:v1@" + digestA
		})
		e := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
		c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
		req := adoptionRequest(role)
		req.Version = digestA
		_, _, err := c.planAdoption(context.Background(), req)
		const want = "running image must be a pinned digest from the configured repository"
		if r, ok := reason.From(err); !ok || r != errAdoptRunningImage || r.Text() != want || !PublicMessage(r.Text()) {
			t.Fatalf("got err=%v (reason=%+v), want %q", err, r, want)
		}
	})

	t.Run("same digest different repository in selector", func(t *testing.T) {
		role := adoptionRole()
		live := changedByHand(t, role, func(_, container, _ map[string]any) {
			container["Image"] = "docker.io/example/web:v1@" + digestA
		})
		e := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
		c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
		req := adoptionRequest(role)
		req.Version = "docker.io/example/other@" + digestA
		_, _, err := c.planAdoption(context.Background(), req)
		const want = "adoption selector must match the running digest"
		if r, ok := reason.From(err); !ok || r != errAdoptSelector || r.Text() != want || !PublicMessage(r.Text()) {
			t.Fatalf("got err=%v (reason=%+v), want %q", err, r, want)
		}
	})

	t.Run("two roles with same tag but different digests", func(t *testing.T) {
		one := 1
		roleA := manifest.Role{Service: "existing-a", Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}
		roleB := manifest.Role{Service: "existing-b", Replicas: &one, Health: &manifest.Health{Test: []string{"CMD", "true"}}}
		specA := changedByHand(t, roleA, func(spec, container, _ map[string]any) {
			spec["Name"] = "existing-a"
			container["Image"] = "docker.io/example/web:v1@" + digestA
		})
		specB := changedByHand(t, roleB, func(spec, container, _ map[string]any) {
			spec["Name"] = "existing-b"
			container["Image"] = "docker.io/example/web:v1@" + digestB
		})
		e := multiServiceEngine{loggingPositive: loggingPositive{&positiveEngine{}, "json-file", nil}, specs: map[string]json.RawMessage{"existing-a": specA, "existing-b": specB}}
		c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
		req := Request{DeployRequest: api.DeployRequest{
			Adopt: true,
			App:   "web",
			Manifest: manifest.Manifest{
				Project: "proj",
				Network: "overlay",
				Apps: map[string]manifest.App{
					"web": {Kind: "image", Image: "example/web", Roles: map[string]manifest.Role{"a": roleA, "b": roleB}},
				},
			},
		}}
		_, _, err := c.planAdoption(context.Background(), req)
		const want = "roles run different image digests"
		if r, ok := reason.From(err); !ok || r != errAdoptDifferentDigests || r.Text() != want || !PublicMessage(r.Text()) {
			t.Fatalf("got err=%v (reason=%+v), want %q", err, r, want)
		}
	})
}

func TestAdoptionRefusalsReturnExactFixedRefusalTexts(t *testing.T) {
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)

	for _, tc := range []struct {
		name    string
		role    func() manifest.Role
		edit    func(spec, container, task map[string]any)
		version string
		want    string
	}{
		{
			name: "missing health check on role and service spec",
			role: func() manifest.Role {
				r := adoptionRole()
				r.Health = nil
				return r
			},
			edit: func(_, container, _ map[string]any) {
				delete(container, "Healthcheck")
			},
			want: "adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)",
		},
		{
			name: "published port",
			role: adoptionRole,
			edit: func(spec, _, _ map[string]any) {
				spec["EndpointSpec"] = map[string]any{"Ports": []any{map[string]any{"TargetPort": 80, "PublishedPort": 8080}}}
			},
			want: "cannot adopt a service with published ports; remove its published ports before adopting",
		},
		{
			name: "host mount",
			role: adoptionRole,
			edit: func(_, container, _ map[string]any) {
				container["Mounts"] = []any{map[string]any{"Type": "bind", "Source": "/", "Target": "/host"}}
			},
			want: "cannot adopt a service with host or non-volume mounts; use named Docker volumes instead",
		},
		{
			name: "unsupported isolation",
			role: adoptionRole,
			edit: func(_, container, _ map[string]any) {
				container["Isolation"] = "hyperv"
			},
			want: "cannot adopt a service with an unsupported runtime or container isolation",
		},
		{
			name: "unsupported runtime",
			role: adoptionRole,
			edit: func(_, _, task map[string]any) {
				task["Runtime"] = "plugin"
			},
			want: "cannot adopt a service with an unsupported runtime or container isolation",
		},
		{
			name: "unsafe container settings",
			role: adoptionRole,
			edit: func(_, container, _ map[string]any) {
				container["CapabilityAdd"] = []any{"SYS_ADMIN"}
			},
			want: "cannot adopt a service with unsafe or unsupported container settings",
		},
		{
			name: "second network",
			role: adoptionRole,
			edit: func(_, _, task map[string]any) {
				task["Networks"] = []any{map[string]any{"Target": "net"}, map[string]any{"Target": "other"}}
			},
			want: "cannot adopt a service unless it is attached only to the environment overlay network",
		},
		{
			name: "global service",
			role: adoptionRole,
			edit: func(spec, _, _ map[string]any) {
				spec["Mode"] = map[string]any{"Global": map[string]any{}}
			},
			want: "cannot adopt a global service; adopt a replicated service",
		},
		{
			name: "scaled to zero",
			role: adoptionRole,
			edit: func(spec, _, _ map[string]any) {
				spec["Mode"] = map[string]any{"Replicated": map[string]any{"Replicas": 0}}
			},
			want: "cannot adopt a service scaled to zero; scale it up before adopting",
		},
		{
			name:    "selector mismatch",
			role:    adoptionRole,
			edit:    func(_, _, _ map[string]any) {},
			version: digestB,
			want:    "adoption selector must match the running digest",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseRole := adoptionRole()
			live := changedByHand(t, baseRole, tc.edit)
			e := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
			c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
			req := adoptionRequest(tc.role())
			req.Version = tc.version
			_, _, err := c.planAdoption(context.Background(), req)
			r, ok := reason.From(err)
			if !ok {
				t.Fatalf("got non-reason error %T (%v), want typed reason %q", err, err, tc.want)
			}
			if r.Text() != tc.want {
				t.Fatalf("reason = %q, want %q", r.Text(), tc.want)
			}
			if !PublicMessage(r.Text()) {
				t.Fatalf("PublicMessage(%q) = false, want true", r.Text())
			}
			for _, forbidden := range []string{"existing", "example/web", digestA, digestB} {
				if strings.Contains(r.Text(), forbidden) {
					t.Errorf("reason %q leaked %q", r.Text(), forbidden)
				}
			}
		})
	}

	t.Run("docker inspection error stays a plain error", func(t *testing.T) {
		role := adoptionRole()
		e := inspectErrorEngine{loggingPositive: loggingPositive{&positiveEngine{}, "json-file", nil}, inspectErr: errors.New("daemon socket /var/run/docker.sock refused")}
		c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
		_, _, err := c.planAdoption(context.Background(), adoptionRequest(role))
		if err == nil {
			t.Fatal("expected error")
		}
		if r, ok := reason.From(err); ok {
			t.Fatalf("Docker inspect error became typed reason %+v", r)
		}
		var r Refusal
		if errors.As(err, &r) {
			t.Fatalf("Docker inspect error became Refusal %q", r)
		}
		if PublicMessage(err.Error()) {
			t.Fatalf("Docker inspect error %q unexpectedly accepted by PublicMessage", err.Error())
		}
	})

	t.Run("container health inspection error stays a plain error", func(t *testing.T) {
		role := adoptionRole()
		live := adoptedService(t, role, "json-file")
		e := taskHealthErrorEngine{loggingPositive: loggingPositive{&positiveEngine{spec: live}, "json-file", nil}, healthErr: errors.New("container inspect failed")}
		c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
		_, _, err := c.planAdoption(context.Background(), adoptionRequest(role))
		if err == nil {
			t.Fatal("expected error")
		}
		if r, ok := reason.From(err); ok {
			t.Fatalf("container health inspect error became typed reason %+v", r)
		}
		var r Refusal
		if errors.As(err, &r) {
			t.Fatalf("container health inspect error became Refusal %q", r)
		}
	})

	t.Run("malformed live spec stays a plain error", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			spec json.RawMessage
		}{
			{"invalid json", json.RawMessage(`{not-json`)},
			{"empty mode", changedByHand(t, adoptionRole(), func(spec, _, _ map[string]any) {
				spec["Mode"] = map[string]any{}
			})},
		} {
			t.Run(tc.name, func(t *testing.T) {
				role := adoptionRole()
				e := loggingPositive{&positiveEngine{spec: tc.spec}, "json-file", nil}
				c := Controller{Engine: e, Hosts: hostOf(e), Environment: "test"}
				_, _, err := c.planAdoption(context.Background(), adoptionRequest(role))
				if err == nil {
					t.Fatal("expected error")
				}
				if r, ok := reason.From(err); ok {
					t.Fatalf("malformed live spec (%s) became typed reason %+v", tc.name, r)
				}
				var r Refusal
				if errors.As(err, &r) {
					t.Fatalf("malformed live spec (%s) became Refusal %q", tc.name, r)
				}
			})
		}
	})
}

func TestAdoptionVolumeMismatchOperationKeepsRefusal(t *testing.T) {
	const want = "adoption would change volume legacy_data; align the manifest first"
	if !PublicMessage(want) {
		t.Fatalf("PublicMessage(%q) = false, want true", want)
	}
	if PublicMessage("adoption would change volume bad name; align the manifest first") {
		t.Fatal("PublicMessage accepted an unvalidated volume name")
	}

	role := adoptionRole()
	role.Volumes = []string{"data:/data"}
	live := changedByHand(t, role, func(_, container, _ map[string]any) {
		container["Mounts"] = []any{map[string]any{"Type": "volume", "Source": "legacy_data", "Target": "/data"}}
	})

	// Unvalidated volume names fall back to a fixed public refusal without leaking the raw name.
	badLive := changedByHand(t, role, func(_, container, _ map[string]any) {
		container["Mounts"] = []any{map[string]any{"Type": "volume", "Source": "../bad name", "Target": "/data"}}
	})
	if err := adoptionVolumeMismatch(badLive, adoptedService(t, role, "json-file")); err == nil {
		t.Fatal("expected error for invalid volume name")
	} else {
		const wantFixed = "adoption would change a volume; align the manifest first"
		if r, ok := reason.From(err); !ok || r != errAdoptVolumeMismatch || r.Text() != wantFixed || !PublicMessage(r.Text()) || strings.Contains(r.Text(), "bad name") {
			t.Fatalf("invalid volume mismatch err=%v (reason=%+v), want fixed reason %q", err, r, wantFixed)
		}
	}

	s := openStore(t)
	e := loggingPositive{&positiveEngine{spec: live}, "json-file", nil}
	c := &Controller{Engine: e, Hosts: hostOf(e), Store: s, Environment: "test"}
	req := adoptionRequest(role)
	req.RequestID = "adopt-vol-mismatch"
	op, created, err := c.Admit(context.Background(), Actor{ID: "admin", Admin: true}, req)
	if err != nil || !created {
		t.Fatalf("admit created=%v: %v", created, err)
	}
	if err := c.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := s.Operation(context.Background(), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "failed" || got.Err != want || got.Reason != want {
		t.Fatalf("operation state=%s err=%q reason=%q, want failed with %q", got.State, got.Err, got.Reason, want)
	}
	if got.Public.Category().Code() != reason.AdoptVolumeChange || got.Public.Reason().Code() != reason.AdoptVolumeChange {
		t.Fatalf("operation Public = (%q, %q), want %q", got.Public.Category().Code(), got.Public.Reason().Code(), reason.AdoptVolumeChange)
	}

	// Also exercise runAdoption directly to pin its typed refusal propagation independently of runDeploy.
	direct := c.runAdoption(context.Background(), op, req, false)
	if direct.State != "failed" || direct.Public.Category().Text() != want || direct.Public.Reason().Text() != want {
		t.Fatalf("runAdoption direct state=%s err=%q reason=%q, want failed with %q", direct.State, direct.Public.Category().Text(), direct.Public.Reason().Text(), want)
	}
	if direct.Public.Category().Code() != reason.AdoptVolumeChange || direct.Public.Reason().Code() != reason.AdoptVolumeChange {
		t.Fatalf("runAdoption direct Public = (%q, %q), want %q", direct.Public.Category().Code(), direct.Public.Reason().Code(), reason.AdoptVolumeChange)
	}
}

// A rollback that adopts returns to a stored release, so an app named ingress beside the adopted one does not refuse it.
func TestRollbackAdoptsAStoredReleaseBesideAUsersOwnIngressApp(t *testing.T) {
	f := newIngressFixture(t)
	ctx := t.Context()
	m := adoptableIngressApp(t, f)
	m.Ingress = nil
	role := m.Apps["api"].Roles["web"]
	role.Hostnames = nil
	m.Apps["api"].Roles["web"] = role
	adopt := func(id string) state.Release {
		t.Helper()
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Adopt: true, App: "api", Manifest: m}}); op.State != "succeeded" {
			t.Fatalf("adoption %s: %s", op.State, op.Err)
		}
		rel, err := f.store.Applied(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		return rel
	}

	legacy := adopt("adopt-1")
	m.Apps["ingress"] = manifest.App{Kind: "image", Image: "ghcr.io/acme/proxy", Roles: map[string]manifest.Role{"web": {}}}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	delete(m.Apps, "ingress")
	legacy.Manifest = raw
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "legacy", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &legacy}); err != nil {
		t.Fatal(err)
	}
	target, err := f.store.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	adopt("adopt-2")

	back := f.run(Request{DeployRequest: api.DeployRequest{RequestID: "back", Kind: "rollback", App: "api", Adopt: true, TargetRelease: target.ID}})
	if back.State != "succeeded" {
		t.Fatalf("rollback %s: %s", back.State, back.Err)
	}
	if applied, err := f.store.Applied(ctx, "api"); err != nil || applied.OperationID != back.ID || !strings.Contains(string(applied.Manifest), "ghcr.io/acme/proxy") {
		t.Fatalf("applied %q %s: %v", applied.OperationID, applied.Manifest, err)
	}
}

// The dry run of an adopting rollback plans the stored release, which is what the rollback then adopts.
func TestAdoptingRollbackDryRunPlansTheStoredRelease(t *testing.T) {
	dir := t.TempDir()
	f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
	ctx := t.Context()
	admin := Actor{ID: "admin", Admin: true}
	f.applyIngress("apply", ingressManifest(t, ""))
	m := adoptableIngressApp(t, f)
	adopt := func(id string) state.Release {
		t.Helper()
		if op := f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Adopt: true, App: "api", Manifest: m}}); op.State != "succeeded" {
			t.Fatalf("adoption %s: %s", op.State, op.Err)
		}
		rel, err := f.store.Applied(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		return rel
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	operations := func() (n int) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM operations`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := operations()
	first, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{Adopt: true, DryRun: true, App: "api", Manifest: m}})
	if err != nil {
		t.Fatal(err)
	}
	target := adopt("adopt-1")
	role := m.Apps["api"].Roles["web"]
	role.Hostnames = []string{"new.example.com"}
	m.Apps["api"].Roles["web"] = role
	adopt("adopt-2")

	req := Request{DeployRequest: api.DeployRequest{Kind: "rollback", App: "api", Adopt: true, DryRun: true, TargetRelease: target.ID}}
	plan, err := f.ctrl.Plan(ctx, admin, req)
	if err != nil {
		t.Fatal(err)
	}
	if plan.RollbackRelease != target.ID || plan.Image != target.Digest || !reflect.DeepEqual(plan.Roles, first.Roles) || !reflect.DeepEqual(plan.Changes, first.Changes) || plan.Diff != nil {
		t.Fatalf("plan %+v, want the adoption of release %d as %+v", plan, target.ID, first)
	}
	var added []string
	if plan.Ingress != nil {
		for _, change := range plan.Ingress.Changes {
			if change.Route == "add" {
				added = append(added, change.Hostname)
			}
		}
	}
	if !reflect.DeepEqual(added, []string{"api.example.com"}) {
		t.Fatalf("planned ingress %+v, want the route of the stored release", plan.Ingress)
	}

	unknown := req
	unknown.TargetRelease = target.ID + 100
	if _, err := f.ctrl.Plan(ctx, admin, unknown); err == nil || err.Error() != "rollback release unavailable" {
		t.Errorf("unknown release: %v", err)
	}
	if _, err := f.ctrl.Plan(ctx, Actor{ID: "ci"}, unknown); err == nil || err.Error() != "adoption requires administrator access" {
		t.Errorf("not an administrator: %v", err)
	}

	req.DryRun, req.RequestID = false, "back"
	back := f.run(req)
	if back.State != "succeeded" {
		t.Fatalf("rollback %s: %s", back.State, back.Err)
	}
	if applied, err := f.store.Applied(ctx, "api"); err != nil || applied.OperationID != back.ID || applied.Digest != plan.Image {
		t.Fatalf("applied %+v: %v", applied, err)
	}
	if got := describeRules(f.tunnelConfig(f.tunnel().ID)); !reflect.DeepEqual(got, []string{"api.example.com||http://existing-api:8080", "||http_status:404"}) {
		t.Fatalf("tunnel rules %v", got)
	}
	// The two adoptions and the rollback: no dry run, planned or refused, recorded one.
	if got := operations() - before; got != 3 {
		t.Fatalf("%d operations recorded, want 3", got)
	}
}
