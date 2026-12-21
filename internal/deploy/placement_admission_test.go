package deploy

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// globalPlacementEngine wraps placementEngine so global EveryServer specs report a live ServiceStatus to deployPlaced.
type globalPlacementEngine struct {
	*placementEngine
}

func (e *globalPlacementEngine) InspectService(ctx context.Context, name string) (engine.ServiceSnapshot, error) {
	live, err := e.placementEngine.InspectService(ctx, name)
	if err != nil {
		return live, err
	}
	if isGlobalSpec(live.Spec) && live.ServiceStatus == nil {
		live.ServiceStatus = &engine.ServiceStatus{RunningTasks: 1, DesiredTasks: 1}
	}
	return live, nil
}

func extractSpecConstraints(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var spec struct {
		TaskTemplate struct {
			Placement *struct {
				Constraints []string
			}
		}
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("unmarshal service spec: %v", err)
	}
	if spec.TaskTemplate.Placement == nil {
		return nil
	}
	return spec.TaskTemplate.Placement.Constraints
}

func TestPlacementAdmissionAndServiceConstraintsAgree(t *testing.T) {
	literalVal := `prod:eu-1_a.b*c(d)?e+f[g]\h^i$j|k/l`
	every := func(labels map[string]string) *manifest.Placement {
		return &manifest.Placement{EveryServer: true, Labels: labels}
	}

	for _, tc := range []struct {
		name       string
		nodeLabels map[string]string
		place      *manifest.Placement
		refuse     string
	}{
		{
			name:       "labels with mixed-case values and reverse map order",
			nodeLabels: map[string]string{"kedgr.server": "b", "tier": "API", "zone": "EU"},
			place:      onLabels(map[string]string{"zone": "eu", "tier": "api"}),
		},
		{
			name:       "literal punctuation accepted by Swarm",
			nodeLabels: map[string]string{"kedgr.server": "b", "spec": literalVal},
			place:      onLabels(map[string]string{"spec": literalVal}),
		},
		{
			name:       "literal punctuation is not treated as regex",
			nodeLabels: map[string]string{"kedgr.server": "b", "pat": "c"},
			place:      onLabels(map[string]string{"pat": "a*b|c"}),
			refuse:     "app web role web: no ready, active server matches its placement",
		},
		{
			name:       "missing key is refused before any change",
			nodeLabels: map[string]string{"kedgr.server": "b", "tier": "api"},
			place:      onLabels(map[string]string{"tier": "api", "zone": "eu"}),
			refuse:     "app web role web: no ready, active server matches its placement",
		},
		{
			name:       "filtered every_server matches mixed case",
			nodeLabels: map[string]string{"kedgr.server": "b", "tier": "EDGE", "zone": "eu"},
			place:      every(map[string]string{"zone": "eu", "tier": "edge"}),
		},
		{
			name:       "filtered every_server with missing key is refused",
			nodeLabels: map[string]string{"kedgr.server": "b", "tier": "edge"},
			place:      every(map[string]string{"tier": "edge", "zone": "eu"}),
			refuse:     "app web role web: no ready, active server matches its placement",
		},
		{
			name:       "empty every_server admits with nil constraints",
			nodeLabels: map[string]string{"kedgr.server": "b"},
			place:      every(nil),
		},
		{
			name:       "invalid required label value is refused even against identical node label",
			nodeLabels: map[string]string{"kedgr.server": "b", "tier": "api "},
			place:      onLabels(map[string]string{"tier": "api "}),
			refuse:     string(errPlacementCheck),
		},
		{
			name:       "invalid required label value is refused against trimmed node label",
			nodeLabels: map[string]string{"kedgr.server": "b", "tier": "api"},
			place:      onLabels(map[string]string{"tier": "api "}),
			refuse:     string(errPlacementCheck),
		},
		{
			name:       "invalid every_server label value is refused",
			nodeLabels: map[string]string{"kedgr.server": "b", "tier": "api "},
			place:      every(map[string]string{"tier": "api "}),
			refuse:     string(errPlacementCheck),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e, _ := placementCluster(t)
			c.Engine = &globalPlacementEngine{e}
			e.nodes[1].Labels = maps.Clone(tc.nodeLabels)

			m := placedManifest(tc.place, true)
			if tc.place != nil && tc.place.EveryServer {
				app := m.Apps["web"]
				role := app.Roles["web"]
				role.Replicas = nil
				app.Roles["web"] = role
				m.Apps["web"] = app
			}
			where := m.RoleWhere("web", "web")

			if tc.refuse == string(errPlacementCheck) {
				// Bypass manifest Validate to exercise checkPlacement / placementView.check directly on invalid selectors.
				err := c.checkPlacement(context.Background(), m, []string{"web"}, true)
				if errText(err) != tc.refuse {
					t.Fatalf("checkPlacement = %v, want %q", err, tc.refuse)
				}
				if got := e.changes(); len(got) != 0 {
					t.Fatalf("refused check made changes: %q", got)
				}
				return
			}

			st, opErr, planErr := deployPlaced(t, c, "agree-"+tc.name, m)
			if tc.refuse != "" {
				if errText(planErr) != tc.refuse || st != "failed" || opErr != tc.refuse {
					t.Fatalf("plan=%v deploy=%s %q, want %q", planErr, st, opErr, tc.refuse)
				}
				if got := e.changes(); len(got) != 0 {
					t.Fatalf("refused deploy made changes: %q", got)
				}
				return
			}
			if planErr != nil || st != "succeeded" {
				t.Fatalf("plan=%v deploy=%s %q, want succeeded", planErr, st, opErr)
			}
			gotConstraints := extractSpecConstraints(t, e.spec)
			wantConstraints := manifest.Constraints(where)
			if !slices.Equal(gotConstraints, wantConstraints) || (gotConstraints == nil) != (wantConstraints == nil) {
				t.Fatalf("service constraints = %#v, want manifest.Constraints = %#v", gotConstraints, wantConstraints)
			}
		})
	}
}

func TestPlacementAdmissionDoesNotChangeHostSelection(t *testing.T) {
	ctx := context.Background()

	t.Run("every_server prefers agent server over earlier sorted server", func(t *testing.T) {
		cluster := &countedCluster{nodes: []engine.Node{
			readyLabelled("n0", "0a", map[string]string{"kedgr.server": "0a", "tier": "api"}),
			readyLabelled("n1", "a", map[string]string{"kedgr.server": "a", "tier": "api"}),
			readyLabelled("n2", "b", map[string]string{"kedgr.server": "b", "tier": "api"}),
		}}
		c, _ := productionPlacement(t, cluster)
		m := placedManifest(&manifest.Placement{EveryServer: true, Labels: map[string]string{"tier": "api"}}, true)
		_, srv, err := c.roleHost(ctx, m, "web", "web")
		if err != nil || srv != "a" {
			t.Fatalf("roleHost = %q, %v; want agent server a", srv, err)
		}
	})

	t.Run("every_server falls back to sorted order when agent does not match", func(t *testing.T) {
		cluster := hostWorkCluster()
		c, _ := productionPlacement(t, cluster)
		m := placedManifest(&manifest.Placement{EveryServer: true, Labels: map[string]string{"tier": "api"}}, true)
		_, srv, err := c.roleHost(ctx, m, "web", "web")
		if err != nil || srv != "b" {
			t.Fatalf("roleHost = %q, %v; want sorted fallback b", srv, err)
		}
	})

	t.Run("unusable matching host falls back to next sorted host then refuses when all fail", func(t *testing.T) {
		cluster := hostWorkCluster()
		cluster.down = map[string]bool{"n2": true}
		c, _ := productionPlacement(t, cluster)
		m := placedManifest(onLabels(map[string]string{"tier": "api"}), true)
		_, srv, err := c.roleHost(ctx, m, "web", "web")
		if err != nil || srv != "c" {
			t.Fatalf("roleHost with n2 down = %q, %v; want c", srv, err)
		}

		clusterAllDown := hostWorkCluster()
		clusterAllDown.down = map[string]bool{"n2": true, "n3": true}
		cAllDown, _ := productionPlacement(t, clusterAllDown)
		_, _, err = cAllDown.roleHost(ctx, m, "web", "web")
		if errText(err) != "server b is unreachable" {
			t.Fatalf("roleHost with all matching hosts down = %v, want server b is unreachable", err)
		}
	})

	t.Run("unrestricted anywhere skips unregistered nodes while labels refuse them", func(t *testing.T) {
		cluster := hostWorkCluster()
		cluster.nodes[4].Labels["tier"] = "api"
		c, _ := productionPlacement(t, cluster)

		anyHosts, err := c.matchingHosts(ctx, manifest.Anywhere{})
		if err != nil {
			t.Fatalf("matchingHosts(Anywhere): %v", err)
		}
		if got := slices.Sorted(maps.Keys(anyHosts)); !slices.Equal(got, []string{"a", "b", "c"}) {
			t.Fatalf("matchingHosts(Anywhere) = %v, want [a b c]", got)
		}

		_, err = c.matchingHosts(ctx, manifest.OnLabels{Labels: manifest.LabelsFromMap(map[string]string{"tier": "api"})})
		if errText(err) != "server e has no kedgr node" {
			t.Fatalf("matchingHosts(OnLabels with unregistered match) = %v, want server e has no kedgr node", err)
		}
	})

	t.Run("cached pinned image read still reaches an inactive server", func(t *testing.T) {
		cluster := hostWorkCluster()
		// Remove kedgr.server label from drained node d to confirm readImage uses resolved identity, not fresh admission.
		delete(cluster.nodes[3].Labels, "kedgr.server")
		c, nodes := productionPlacement(t, cluster, map[string]map[string]nodeAnswer{
			"n4": {"marker-d": {status: 200, body: `{"Name":"marker-d"}`}},
		})
		var visited int
		err := c.readImage(ctx, []manifest.Where{manifest.OnServer{Server: "d"}}, func(h Host) bool {
			visited++
			if _, isAgent := h.(agentNodeHost); isAgent {
				t.Errorf("readImage visited agent host a instead of drained pinned server d")
				return false
			}
			v, ok := h.(interface {
				VolumeExists(context.Context, string) (bool, error)
			})
			if !ok {
				t.Errorf("readImage passed host %T without VolumeExists", h)
				return false
			}
			exists, verr := v.VolumeExists(ctx, "marker-d")
			if verr != nil || !exists {
				t.Errorf("readImage passed wrong host (marker-d exists=%v, err=%v); want server d's host", exists, verr)
				return false
			}
			return true
		})
		if err != nil || visited != 1 {
			t.Fatalf("readImage on drained pinned server d = %v (visited=%d), want nil (visited=1)", err, visited)
		}
		if got := nodes["n4"].answered(); got != 1 {
			t.Errorf("drained server d (n4) answered %d hellos, want 1", got)
		}
		for _, id := range []string{"n2", "n3"} {
			if got := nodes[id].answered(); got != 0 {
				t.Errorf("non-matching server %s answered %d hellos, want 0", id, got)
			}
		}
	})
}

func TestHandoffPlacementUsesResolvedSelections(t *testing.T) {
	decode := func(t *testing.T, raw string, connector bool) manifest.Manifest {
		t.Helper()
		m, err := manifest.DecodeRelease([]byte(raw), connector)
		if err != nil {
			t.Fatalf("DecodeRelease: %v", err)
		}
		return *m
	}

	t.Run("inherited labels, overridden pins, duplicate pins and mixed selectors", func(t *testing.T) {
		m := decode(t, `{
			"project": "demo",
			"servers": {
				"srv-a": {"ssh": "ops@10.0.0.1", "address": "10.0.0.1", "agent": true},
				"srv-z": {"ssh": "ops@10.0.0.2", "address": "10.0.0.2"},
				"db1":   {"ssh": "ops@10.0.0.3", "address": "10.0.0.3"}
			},
			"apps": {
				"mixed": {
					"kind": "image",
					"image": "ghcr.io/acme/mixed",
					"placement": {"labels": {"zone": "eu", "tier": "base"}},
					"roles": {
						"inherit": {},
						"pin_z": {"placement": {"server": "srv-z"}},
						"pin_a1": {"placement": {"server": "srv-a"}},
						"pin_a2": {"placement": {"server": "srv-a"}},
						"global_filtered": {"placement": {"every_server": true, "labels": {"tier": "edge"}}},
						"global_empty": {"placement": {"every_server": true}}
					}
				},
				"plain": {
					"kind": "image",
					"image": "ghcr.io/acme/plain",
					"roles": {"web": {}}
				},
				"db": {
					"kind": "compose",
					"file": "db.yml",
					"placement": {"server": "db1"}
				}
			}
		}`, false)

		servers, labels := handoffPlacement(m, "mixed")
		wantServers := []string{"srv-a", "srv-z"}
		wantLabels := []api.HandoffPlacementLabels{
			{Role: "global_filtered", Labels: map[string]string{"tier": "edge"}},
			{Role: "inherit", Labels: map[string]string{"tier": "base", "zone": "eu"}},
		}
		if !slices.Equal(servers, wantServers) || !reflect.DeepEqual(labels, wantLabels) {
			t.Fatalf("handoffPlacement(mixed) = (%v, %+v), want (%v, %+v)", servers, labels, wantServers, wantLabels)
		}

		// Cross-check against RoleWhere.NodeLabels().
		for _, rl := range labels {
			gotPairs := manifest.LabelsFromMap(rl.Labels).Pairs()
			wantPairs := m.RoleWhere("mixed", rl.Role).NodeLabels().Pairs()
			if !slices.Equal(gotPairs, wantPairs) {
				t.Errorf("role %s pairs = %v, want RoleWhere.NodeLabels = %v", rl.Role, gotPairs, wantPairs)
			}
		}

		if s, l := handoffPlacement(m, "plain"); s != nil || l != nil {
			t.Fatalf("handoffPlacement(plain) = (%v, %v), want (nil, nil)", s, l)
		}
		if s, l := handoffPlacement(m, "db"); !slices.Equal(s, []string{"db1"}) || l != nil {
			t.Fatalf("handoffPlacement(db) = (%v, %v), want ([db1], nil)", s, l)
		}
	})

	t.Run("managed connector forms", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			placement   string
			wantServers []string
			wantLabels  []api.HandoffPlacementLabels
		}{
			{
				name:        "on server",
				placement:   `{"server":"edge"}`,
				wantServers: []string{"edge"},
			},
			{
				name:       "on labels",
				placement:  `{"labels":{"zone":"eu","tier":"edge"}}`,
				wantLabels: []api.HandoffPlacementLabels{{Labels: map[string]string{"tier": "edge", "zone": "eu"}}},
			},
			{
				name:       "every_server with labels",
				placement:  `{"every_server":true,"labels":{"tier":"edge"}}`,
				wantLabels: []api.HandoffPlacementLabels{{Labels: map[string]string{"tier": "edge"}}},
			},
			{
				name:      "every_server without labels",
				placement: `{"every_server":true}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := `{"project":"demo","servers":{"edge":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true}},"ingress":{"cloudflare":{"account_id":"abc","api_token_secret":"CF_TOKEN","image":"docker.io/cloudflare/cloudflared:2026.11.0","placement":` + tc.placement + `}},"apps":{"ingress":{"kind":"image","image":"docker.io/cloudflare/cloudflared","roles":{"connector":{"replicas":1}}}}}`
				m := decode(t, raw, true)
				servers, labels := handoffPlacement(m, manifest.ConnectorAppName)
				if !slices.Equal(servers, tc.wantServers) || !reflect.DeepEqual(labels, tc.wantLabels) {
					t.Fatalf("handoffPlacement(connector) = (%v, %+v), want (%v, %+v)", servers, labels, tc.wantServers, tc.wantLabels)
				}
			})
		}
	})

	t.Run("ordinary user app named ingress preserves role names", func(t *testing.T) {
		raw := `{"project":"demo","servers":{"srv1":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true}},"apps":{"ingress":{"kind":"image","image":"ghcr.io/acme/ingress","roles":{"proxy":{"placement":{"labels":{"tier":"edge"}}},"worker":{"placement":{"server":"srv1"}}}}}}`
		m := decode(t, raw, false)
		servers, labels := handoffPlacement(m, manifest.ConnectorAppName)
		wantServers := []string{"srv1"}
		wantLabels := []api.HandoffPlacementLabels{{Role: "proxy", Labels: map[string]string{"tier": "edge"}}}
		if !slices.Equal(servers, wantServers) || !reflect.DeepEqual(labels, wantLabels) {
			t.Fatalf("handoffPlacement(user ingress) = (%v, %+v), want (%v, %+v)", servers, labels, wantServers, wantLabels)
		}
	})
}

func TestDataLocationAdmissionAcrossBackends(t *testing.T) {
	ctx := context.Background()
	wantWebMove := "app web keeps its data on server a; moving it to b is not supported. Back up its volumes, remove the app with its volumes, then deploy it on b and restore"
	wantDBMove := "app db keeps its data on server a; moving it to b is not supported. Back up its volumes, remove the app with its volumes, then deploy it on b and restore"

	t.Run("image live volume", func(t *testing.T) {
		c, e, hs := placementCluster(t)
		hs.volumes = map[string]map[string]string{"a": {"proj-test_data": "yes"}}

		st, opErr, planErr := deployPlaced(t, c, "img-move", placedManifest(onServer("b"), true, "data:/data"))
		if errText(planErr) != wantWebMove || st != "failed" || opErr != wantWebMove {
			t.Fatalf("move: plan=%v deploy=%s %q, want %q", planErr, st, opErr, wantWebMove)
		}
		if got := e.changes(); len(got) != 0 {
			t.Fatalf("refused image move made changes: %q", got)
		}

		st, opErr, planErr = deployPlaced(t, c, "img-same", placedManifest(onServer("a"), true, "data:/data"))
		if planErr != nil || st != "succeeded" {
			t.Fatalf("same server: plan=%v deploy=%s %q, want succeeded", planErr, st, opErr)
		}
	})

	t.Run("applied compose placement", func(t *testing.T) {
		c, e, _ := placementCluster(t)
		seedComposeRelease(t, c.Store, placedCompose(onServer("a")))

		if err := c.checkPlacement(ctx, placedCompose(onServer("b")), []string{"db"}, true); errText(err) != wantDBMove {
			t.Fatalf("move compose: %v, want %q", err, wantDBMove)
		}
		if got := e.changes(); len(got) != 0 {
			t.Fatalf("refused compose move made changes: %q", got)
		}
		if err := c.checkPlacement(ctx, placedCompose(onServer("a")), []string{"db"}, true); err != nil {
			t.Fatalf("same compose server: %v", err)
		}
	})

	seedRetained := func(t *testing.T, c *Controller, app string, keep []state.RetainedData) {
		t.Helper()
		op, _, err := c.Store.Admit(ctx, state.Admission{RequestID: "rm-" + app, ActorID: "admin", Kind: "remove", App: app, PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Store.ForgetAppRetaining(ctx, op.ID, app, keep, nil); err != nil {
			t.Fatal(err)
		}
		if err := c.Store.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("retained compose project rows", func(t *testing.T) {
		c, e, _ := placementCluster(t)
		m := placedCompose(onServer("b"))
		project := m.ComposeProject(c.Environment, "db")
		// Record the retained project under another app name so only RetainedDataByProject catches it.
		seedRetained(t, c, "other", []state.RetainedData{{App: "other", Volume: project + "_data", Server: "a", Kind: "compose", Project: project}})

		if err := c.checkPlacement(ctx, m, []string{"db"}, true); errText(err) != wantDBMove {
			t.Fatalf("retained project move: %v, want %q", err, wantDBMove)
		}
		if got := e.changes(); len(got) != 0 {
			t.Fatalf("refused retained project move made changes: %q", got)
		}
		if err := c.checkPlacement(ctx, placedCompose(onServer("a")), []string{"db"}, true); err != nil {
			t.Fatalf("retained project same server: %v", err)
		}
	})

	t.Run("retained compose app rows", func(t *testing.T) {
		c, e, _ := placementCluster(t)
		// Use a distinct project name so only RetainedData(app) catches it.
		seedRetained(t, c, "db", []state.RetainedData{{App: "db", Volume: "old-proj_data", Server: "a", Kind: "compose", Project: "old-proj"}})

		if err := c.checkPlacement(ctx, placedCompose(onServer("b")), []string{"db"}, true); errText(err) != wantDBMove {
			t.Fatalf("retained app move: %v, want %q", err, wantDBMove)
		}
		if got := e.changes(); len(got) != 0 {
			t.Fatalf("refused retained app move made changes: %q", got)
		}
		if err := c.checkPlacement(ctx, placedCompose(onServer("a")), []string{"db"}, true); err != nil {
			t.Fatalf("retained app same server: %v", err)
		}
	})

	t.Run("retained image volume rows", func(t *testing.T) {
		c, e, _ := placementCluster(t)
		seedRetained(t, c, "web", []state.RetainedData{{App: "web", Volume: "proj-test_data", Server: "a", Kind: "image"}})

		st, opErr, planErr := deployPlaced(t, c, "ret-img-move", placedManifest(onServer("b"), true, "data:/data"))
		if errText(planErr) != wantWebMove || st != "failed" || opErr != wantWebMove {
			t.Fatalf("retained image move: plan=%v deploy=%s %q, want %q", planErr, st, opErr, wantWebMove)
		}
		if got := e.changes(); len(got) != 0 {
			t.Fatalf("refused retained image move made changes: %q", got)
		}
		st, opErr, planErr = deployPlaced(t, c, "ret-img-same", placedManifest(onServer("a"), true, "data:/data"))
		if planErr != nil || st != "succeeded" {
			t.Fatalf("retained image same server: plan=%v deploy=%s %q, want succeeded", planErr, st, opErr)
		}
	})

	t.Run("resolved compose volume names", func(t *testing.T) {
		c, _, _ := placementCluster(t)
		seedRetained(t, c, "legacy", []state.RetainedData{{App: "legacy", Volume: "shared_data", Server: "a", Kind: "image"}})
		cfg := composeConfigFile{
			Volumes: map[string]composeConfigVolume{"data": {Name: "shared_data"}},
		}

		if err := c.checkComposeRetainedVolumes(ctx, "db", "b", cfg); errText(err) != wantDBMove {
			t.Fatalf("resolved compose volume move: %v, want %q", err, wantDBMove)
		}
		if err := c.checkComposeRetainedVolumes(ctx, "db", "a", cfg); err != nil {
			t.Fatalf("resolved compose volume same server: %v", err)
		}
	})
}
