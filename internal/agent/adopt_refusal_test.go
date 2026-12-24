package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

type adoptPlanEngine struct {
	planEngine
	spec       json.RawMessage
	inspectErr error
}

func (adoptPlanEngine) InspectImage(context.Context, string) (engine.Image, error) {
	return engine.Image{ID: "image"}, nil
}

func (e adoptPlanEngine) InspectService(_ context.Context, _ string) (engine.ServiceSnapshot, error) {
	if e.inspectErr != nil {
		return engine.ServiceSnapshot{}, e.inspectErr
	}
	return engine.ServiceSnapshot{ID: "svc-id-1", Version: 1, Spec: e.spec}, nil
}

func (e adoptPlanEngine) ServiceTasks(_ context.Context, _ string) ([]engine.ServiceTask, error) {
	var spec struct{ TaskTemplate json.RawMessage }
	if err := json.Unmarshal(e.spec, &spec); err != nil {
		return nil, err
	}
	var template struct{ ContainerSpec struct{ Image string } }
	if err := json.Unmarshal(spec.TaskTemplate, &template); err != nil {
		return nil, err
	}
	return []engine.ServiceTask{{ID: "t1", ServiceID: "svc-id-1", ContainerID: "c1", State: "running", DesiredState: "running", Slot: 1, Image: template.ContainerSpec.Image, Spec: spec.TaskTemplate}}, nil
}

func (e adoptPlanEngine) InspectContainerHealth(_ context.Context, _ string) (string, error) {
	return "healthy", nil
}

func TestAdoptionDryRunAndOperationShowFixedRefusals(t *testing.T) {
	const (
		svcName = "existing-secret-svc"
		imgRepo = "ghcr.io/acme/api"
	)
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	runningImg := imgRepo + ":v1@" + digestA

	manifestFor := func(t *testing.T, withHealth bool) manifest.Manifest {
		t.Helper()
		health := ""
		if withHealth {
			health = `,"health":{"test":["CMD","true"]}`
		}
		raw := `{"project":"demo","network":"overlay","apps":{"api":{"kind":"image","image":"` + imgRepo + `","roles":{"web":{"service":"` + svcName + `","replicas":1` + health + `}}}}}`
		m, err := manifest.DecodeJSON([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return *m
	}

	baseSpec := func(t *testing.T, mutate func(spec, container, task map[string]any)) json.RawMessage {
		t.Helper()
		container := map[string]any{
			"Image":       runningImg,
			"Healthcheck": map[string]any{"Test": []any{"CMD", "true"}},
		}
		task := map[string]any{
			"ContainerSpec": container,
			"Networks":      []any{map[string]any{"Target": "net"}},
		}
		spec := map[string]any{
			"Name":         svcName,
			"Mode":         map[string]any{"Replicated": map[string]any{"Replicas": 1}},
			"TaskTemplate": task,
		}
		if mutate != nil {
			mutate(spec, container, task)
		}
		b, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	for _, tc := range []struct {
		name       string
		withHealth bool
		version    string
		mutate     func(spec, container, task map[string]any)
		want       string
	}{
		{
			name:       "missing health check",
			withHealth: false,
			version:    digestA,
			mutate:     func(_, c, _ map[string]any) { delete(c, "Healthcheck") },
			want:       "adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)",
		},
		{
			name:       "published port",
			withHealth: true,
			version:    digestA,
			mutate: func(s, _, _ map[string]any) {
				s["EndpointSpec"] = map[string]any{"Ports": []any{map[string]any{"TargetPort": 80, "PublishedPort": 8080}}}
			},
			want: "cannot adopt a service with published ports; remove its published ports before adopting",
		},
		{
			name:       "second network",
			withHealth: true,
			version:    digestA,
			mutate: func(_, _, task map[string]any) {
				task["Networks"] = []any{map[string]any{"Target": "net"}, map[string]any{"Target": "other"}}
			},
			want: "cannot adopt a service unless it is attached only to the environment overlay network",
		},
		{
			name:       "selector mismatch",
			withHealth: true,
			version:    digestB,
			want:       "adoption selector must match the running digest",
		},
	} {
		t.Run("dry-run "+tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, false, nil)
			eng := adoptPlanEngine{spec: baseSpec(t, tc.mutate)}
			f.ctrl.Engine = eng
			f.ctrl.Hosts = hostOf(eng)

			req := api.DeployRequest{
				Kind:      "deploy",
				App:       "api",
				Version:   tc.version,
				Adopt:     true,
				DryRun:    true,
				RequestID: "adopt-dry-" + tc.name,
				Manifest:  manifestFor(t, tc.withHealth),
			}
			body, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			w := f.call(http.MethodPost, "/deploys", apAdminToken, string(body))
			assertErrorResponse(t, w, http.StatusBadRequest, "operation_failed", tc.want)
			for _, forbidden := range []string{svcName, imgRepo, digestA, digestB} {
				if strings.Contains(w.Body.String(), forbidden) {
					t.Errorf("dry-run refusal body %s leaked %q", w.Body.String(), forbidden)
				}
			}
			if history, err := f.s.History(t.Context(), "api"); err != nil || len(history) != 0 {
				t.Fatalf("dry run changed history: %+v (%v)", history, err)
			}
		})
	}

	t.Run("real adopt operation and diagnostics show refusal", func(t *testing.T) {
		f := newApprovalFixture(t, false, nil)
		eng := adoptPlanEngine{spec: baseSpec(t, func(s, _, _ map[string]any) {
			s["EndpointSpec"] = map[string]any{"Ports": []any{map[string]any{"TargetPort": 80, "PublishedPort": 8080}}}
		})}
		f.ctrl.Engine = eng
		f.ctrl.Hosts = hostOf(eng)
		t.Cleanup(func() {
			if err := f.ctrl.Drain(context.Background()); err != nil {
				t.Error(err)
			}
		})

		req := api.DeployRequest{
			Kind:      "deploy",
			App:       "api",
			Version:   digestA,
			Adopt:     true,
			DryRun:    false,
			RequestID: "adopt-real-port",
			Manifest:  manifestFor(t, true),
		}
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		w := f.call(http.MethodPost, "/deploys", apAdminToken, string(body))
		var admitted struct {
			ID string `json:"operation_id"`
		}
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.ID == "" {
			t.Fatalf("admit = %d %s", w.Code, w.Body.String())
		}
		if err := f.ctrl.Drain(context.Background()); err != nil {
			t.Fatal(err)
		}

		const want = "cannot adopt a service with published ports; remove its published ports before adopting"
		w = f.call(http.MethodGet, "/operations/"+admitted.ID, apReadToken, "")
		var got api.Operation
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("operation GET = %d %s", w.Code, w.Body.String())
		}
		if got.State != "failed" || got.Error != want || got.Reason != want {
			t.Fatalf("operation = %+v, want failed with error and reason %q", got, want)
		}
		if stored, err := f.s.Operation(t.Context(), admitted.ID); err != nil || stored.Public.Category().Code() != reason.AdoptPublishedPorts || stored.Public.Reason().Code() != reason.AdoptPublishedPorts {
			t.Fatalf("stored Public = (%+v, %v), want %q", stored.Public, err, reason.AdoptPublishedPorts)
		}

		w = f.call(http.MethodGet, "/operations/"+admitted.ID+"/diagnostics", apDeployToken, "")
		var diag api.Diagnostics
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &diag) != nil {
			t.Fatalf("diagnostics GET = %d %s", w.Code, w.Body.String())
		}
		if diag.Reason != want || len(diag.Diagnostics) != 1 {
			t.Fatalf("diagnostics = %+v, want reason %q and 1 preflight item", diag, want)
		}
	})

	t.Run("real adopt volume mismatch shows refusal in operation and diagnostics", func(t *testing.T) {
		f := newApprovalFixture(t, false, nil)
		eng := adoptPlanEngine{spec: baseSpec(t, func(_, c, _ map[string]any) {
			c["Mounts"] = []any{map[string]any{"Type": "volume", "Source": "legacy_data", "Target": "/data"}}
		})}
		f.ctrl.Engine = eng
		f.ctrl.Hosts = hostOf(eng)
		t.Cleanup(func() {
			if err := f.ctrl.Drain(context.Background()); err != nil {
				t.Error(err)
			}
		})

		m := manifestFor(t, true)
		app := m.Apps["api"]
		role := app.Roles["web"]
		role.Volumes = []string{"data:/data"}
		app.Roles["web"] = role
		m.Apps["api"] = app

		req := api.DeployRequest{
			Kind:      "deploy",
			App:       "api",
			Version:   digestA,
			Adopt:     true,
			DryRun:    false,
			RequestID: "adopt-real-vol",
			Manifest:  m,
		}
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		w := f.call(http.MethodPost, "/deploys", apAdminToken, string(body))
		var admitted struct {
			ID string `json:"operation_id"`
		}
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.ID == "" {
			t.Fatalf("admit = %d %s", w.Code, w.Body.String())
		}
		if err := f.ctrl.Drain(context.Background()); err != nil {
			t.Fatal(err)
		}

		const want = "adoption would change volume legacy_data; align the manifest first"
		w = f.call(http.MethodGet, "/operations/"+admitted.ID, apReadToken, "")
		var got api.Operation
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("operation GET = %d %s", w.Code, w.Body.String())
		}
		if got.State != "failed" || got.Error != want || got.Reason != want {
			t.Fatalf("operation = %+v, want failed with error and reason %q", got, want)
		}
		if stored, err := f.s.Operation(t.Context(), admitted.ID); err != nil || stored.Public.Category().Code() != reason.AdoptVolumeChange || stored.Public.Reason().Code() != reason.AdoptVolumeChange {
			t.Fatalf("stored Public = (%+v, %v), want %q", stored.Public, err, reason.AdoptVolumeChange)
		}

		w = f.call(http.MethodGet, "/operations/"+admitted.ID+"/diagnostics", apDeployToken, "")
		var diag api.Diagnostics
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &diag) != nil {
			t.Fatalf("diagnostics GET = %d %s", w.Code, w.Body.String())
		}
		if diag.Reason != want || len(diag.Diagnostics) != 1 {
			t.Fatalf("diagnostics = %+v, want reason %q and 1 preflight item", diag, want)
		}
	})

	t.Run("docker inspect failure stays generic in dry run", func(t *testing.T) {
		f := newApprovalFixture(t, false, nil)
		eng := adoptPlanEngine{inspectErr: errors.New("docker daemon socket error: secret-internal")}
		f.ctrl.Engine = eng
		f.ctrl.Hosts = hostOf(eng)

		req := api.DeployRequest{
			Kind:      "deploy",
			App:       "api",
			Version:   digestA,
			Adopt:     true,
			DryRun:    true,
			RequestID: "adopt-dry-internal",
			Manifest:  manifestFor(t, true),
		}
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		w := f.call(http.MethodPost, "/deploys", apAdminToken, string(body))
		assertErrorResponse(t, w, http.StatusBadRequest, "operation_failed", "operation unavailable or invalid")
		if strings.Contains(w.Body.String(), "secret-internal") {
			t.Fatalf("internal error leaked in body: %s", w.Body.String())
		}
	})

	// Sanity check: controller uses deploy.Refusal through PublicMessage.
	if !deploy.PublicMessage("adoption selector must match the running digest") {
		t.Fatal("PublicMessage rejected adoption selector refusal")
	}
}

// An agent's adopting rollback on a protected environment is held with its plan, and the approval carries it out.
func TestHeldAdoptingRollbackCanBeApproved(t *testing.T) {
	f := newApprovalFixture(t, true, nil)
	ctx := t.Context()
	image := "ghcr.io/acme/api@sha256:" + strings.Repeat("a", 64)
	spec, err := json.Marshal(map[string]any{
		"Name": "existing-api",
		"Mode": map[string]any{"Replicated": map[string]any{"Replicas": 1}},
		"TaskTemplate": map[string]any{
			"ContainerSpec": map[string]any{"Image": image, "Healthcheck": map[string]any{"Test": []any{"CMD", "true"}}},
			"Networks":      []any{map[string]any{"Target": "net"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := adoptPlanEngine{spec: spec}
	f.ctrl.Engine = eng
	f.ctrl.Hosts = hostOf(eng)
	t.Cleanup(func() { drainApprovalController(t, f.ctrl) })
	release := json.RawMessage(strings.Replace(apManifestSource, `"web":{}`, `"web":{"service":"existing-api","health":{"test":["CMD","true"]}}`, 1))
	for _, id := range []string{"target", "current"} {
		op, _, err := f.s.Admit(ctx, state.Admission{RequestID: id, ActorID: "seed", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: image, Manifest: release}}); err != nil {
			t.Fatal(err)
		}
	}
	history, err := f.s.History(ctx, "api")
	if err != nil || len(history) != 2 {
		t.Fatalf("history %+v: %v", history, err)
	}
	const body = `{"app":"api","adopt":true,"request_id":"adopting-rollback"}`
	if w := f.call(http.MethodPost, "/rollback", apAgentDeploy, body); w.Code != http.StatusForbidden {
		t.Fatalf("deploy token: %d %s", w.Code, w.Body.String())
	}
	h := f.hold(http.MethodPost, "/rollback", apAgentAdmin, body)
	var plan api.DeployPlan
	if err := json.Unmarshal(h.Plan, &plan); err != nil || plan.App != "api" || plan.Image != image || plan.RollbackRelease != history[1].ID {
		t.Fatalf("held plan %s: %v", h.Plan, err)
	}
	w := f.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, "")
	var accepted api.OperationAccepted
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &accepted) != nil || accepted.OperationID == "" {
		t.Fatalf("approval = %d %s", w.Code, w.Body.String())
	}
	drainApprovalController(t, f.ctrl)
	if op, err := f.s.Operation(ctx, accepted.OperationID); err != nil || op.State != "succeeded" {
		t.Fatalf("rollback %s: %q, error %v", op.State, op.Err, err)
	}
}

// A held rollback that names no release chooses it again at approval, so a release recorded in between moves the target.
// The plan names it, because the rest of the plan can read the same for both releases.
func TestHeldRollbackIsRefusedAfterItsTargetMoved(t *testing.T) {
	// A diff cuts a value after 60 characters, so two that differ later read the same.
	long := strings.Repeat("x", 60)
	env := func(last string) string {
		return strings.Replace(apManifestSource, `"roles":{"web":{}}`, `"env":{"plain":{"UPSTREAM":"`+long+last+`"}},"roles":{"web":{"service":"existing-api","health":{"test":["CMD","true"]}}}`, 1)
	}
	job := func(command string) string {
		m := strings.Replace(apManifestSource, `"web":{}`, `"web":{"service":"existing-api","health":{"test":["CMD","true"]}}`, 1)
		return strings.TrimSuffix(m, "}") + `,"jobs":{"nightly":{"app":"api","role":"web","schedule":"0 3 * * *","command":["` + command + `"]}}}`
	}
	for _, tc := range []struct {
		name, a, b, c string
		adopt         bool
	}{
		{"adopting, jobs, C like B", job("one"), job("two"), job("two"), true},
		{"adopting, jobs, C like A", job("one"), job("two"), job("one"), true},
		{"adopting, long env value, C like B", env("one"), env("two"), env("two"), true},
		{"adopting, long env value, C like A", env("one"), env("two"), env("one"), true},
		{"ordinary, long env value, C like A", env("one"), env("two"), env("one"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, true, nil)
			ctx := t.Context()
			image := "ghcr.io/acme/api@sha256:" + strings.Repeat("a", 64)
			spec, err := json.Marshal(map[string]any{
				"Name": "existing-api",
				"Mode": map[string]any{"Replicated": map[string]any{"Replicas": 1}},
				"TaskTemplate": map[string]any{
					"ContainerSpec": map[string]any{"Image": image, "Healthcheck": map[string]any{"Test": []any{"CMD", "true"}}},
					"Networks":      []any{map[string]any{"Target": "net"}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			eng := adoptPlanEngine{spec: spec}
			f.ctrl.Engine = eng
			f.ctrl.Hosts = hostOf(eng)
			t.Cleanup(func() { drainApprovalController(t, f.ctrl) })
			record := func(id, m string) int64 {
				t.Helper()
				op, _, err := f.s.Admit(ctx, state.Admission{RequestID: id, ActorID: "seed", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
				if err := f.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded", Release: &state.Release{App: "api", Digest: image, Manifest: json.RawMessage(m)}}); err != nil {
					t.Fatal(err)
				}
				release, err := f.s.Applied(ctx, "api")
				if err != nil {
					t.Fatal(err)
				}
				return release.ID
			}
			target := record("A", tc.a)
			record("B", tc.b)
			body, err := json.Marshal(api.DeployRequest{App: "api", Adopt: tc.adopt, RequestID: "held"})
			if err != nil {
				t.Fatal(err)
			}
			h := f.hold(http.MethodPost, "/rollback", apAgentAdmin, string(body))
			var plan api.DeployPlan
			if err := json.Unmarshal(h.Plan, &plan); err != nil || plan.RollbackRelease != target {
				t.Errorf("held plan %s: %v, want release %d", h.Plan, err, target)
			}
			record("C", tc.c)
			w := f.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, "")
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the plan changed since it was requested") {
				t.Errorf("approval = %d %s", w.Code, w.Body.String())
			}
			if _, err := f.s.OperationForRequest(ctx, "held"); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("refused approval admitted an operation: %v", err)
			}
		})
	}
}
