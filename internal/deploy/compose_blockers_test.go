package deploy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/nodeproto"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestComposeBlockersKeepTypedFirstCause(t *testing.T) {
	t.Run("every config blocker family keeps typed codes and rendered order", func(t *testing.T) {
		one := 1
		cfg := composeConfigFile{
			Services: map[string]composeConfigService{
				"app": {
					Image:       "alpine:3.20",
					Build:       json.RawMessage(`{"context":"."}`),
					Ports:       []composeConfigPort{{Published: "8080", HostIP: "0.0.0.0"}},
					Volumes:     []composeConfigMount{{Type: "bind", Source: "./rel", Target: "/rel"}, {Type: "bind", Source: "/etc/\x1bsecret", Target: "/sec"}},
					Privileged:  true,
					NetworkMode: "host",
					Pid:         "host",
					Ipc:         "host",
					Uts:         "host",
					UsernsMode:  "host",
					Cgroup:      "host",
					VolumesFrom: []string{"container:other-ctr:ro"},
					CapAdd:      []string{"NET_ADMIN"},
					Devices:     json.RawMessage(`["/dev/null:/dev/null"]`),
					SecurityOpt: []string{"seccomp:unconfined"},
					EnvFile:     json.RawMessage(`["host.env"]`),
					Secrets:     []composeServiceRef{{Source: "tok"}},
					Configs:     []composeServiceRef{{Source: "cfg"}},
					Scale:       &one,
				},
			},
			Volumes: map[string]composeConfigVolume{
				"data": {
					Name:       "shop-test-db_data",
					Driver:     "nfs",
					DriverOpts: map[string]string{"o": "bind", "device": "./inside"},
					Labels:     map[string]string{"tier": "gold"},
				},
			},
			Secrets: map[string]composeTopFile{"tok": {File: "/run/tok"}},
			Configs: map[string]composeTopFile{"cfg": {File: "/run/cfg"}},
		}
		in := composeInputs{
			Project:      "shop-test-db",
			App:          "db",
			Root:         "/srv/compose",
			Stateful:     true,
			Admin:        false,
			Config:       cfg,
			Hashes:       map[string]string{"app": "new-hash"},
			Containers:   []engine.ComposeContainer{{ID: "c1", Service: "app", ConfigHash: "old-hash"}, {ID: "c2", Service: "app", ConfigHash: "old-hash"}, {ID: "o1", Service: "retired", ConfigHash: "old-hash"}},
			VolumeExists: map[string]bool{"shop-test-db_data": true},
			Volumes: map[string]engine.VolumeInfo{
				"shop-test-db_data": {Driver: "local", Labels: composeOwned(map[string]string{"tier": "silver"})},
			},
			ProjectVolumes: map[string]engine.VolumeInfo{
				"shop-test-db_legacy": {Driver: "local", Options: map[string]string{"o": "bind", "device": "/srv/compose/legacy"}},
			},
		}
		plan, typed := checkedComposePlan(in)
		wantCodes := []reason.Code{
			reason.ComposeBuildRefused,
			reason.ComposePublicPort,
			reason.ComposeBindRoot,
			reason.ComposeVolumeBindRoot,
			reason.ComposeVolumeConfig,
			reason.ComposeExistingVolumeBindRoot,
			reason.ComposeHostVolume,
			reason.ComposeHostPrivileged,
			reason.ComposeHostNet,
			reason.ComposeHostPid,
			reason.ComposeHostIpc,
			reason.ComposeHostUts,
			reason.ComposeHostUserNS,
			reason.ComposeHostCgroupNS,
			reason.ComposeHostSharedContainer,
			reason.ComposeHostCapabilities,
			reason.ComposeHostDeviceMap,
			reason.ComposeHostSecurityOpt,
			reason.ComposeHostBindPath,
			reason.ComposeHostBindPath,
			reason.ComposeHostEnvFile,
			reason.ComposeHostSecret,
			reason.ComposeHostConfig,
			reason.ComposeStatefulRecreate,
			reason.ComposeStatefulRemove,
			reason.ComposeStatefulScaleDown,
		}
		gotCodes := make([]reason.Code, len(typed))
		for i, r := range typed {
			gotCodes[i] = r.Code()
		}
		if !slices.Equal(gotCodes, wantCodes) {
			t.Fatalf("typed codes = %v\nwant          %v", gotCodes, wantCodes)
		}
		if !slices.Equal(plan.Blockers, blockerTexts(typed)) {
			t.Fatalf("plan.Blockers != blockerTexts(typed):\ngot  %q\nwant %q", plan.Blockers, blockerTexts(typed))
		}
		if proj := buildComposePlan(in); !slices.Equal(proj.Blockers, plan.Blockers) {
			t.Fatalf("buildComposePlan blockers diverged from checkedComposePlan")
		}
		if bad := statefulBlocker("db", "app", "drop"); bad != reason.Fixed(reason.ComposePlanFailed) {
			t.Fatalf("statefulBlocker unknown action = %+v, want ComposePlanFailed", bad)
		}
	})

	t.Run("leading-punctuation Compose resource keys preserve specific blockers", func(t *testing.T) {
		one := 1
		cfg := composeConfigFile{
			Services: map[string]composeConfigService{
				"worker": {
					Image:      "alpine:3.20",
					Build:      json.RawMessage(`{"context":"."}`),
					Ports:      []composeConfigPort{{Published: "8080", HostIP: "0.0.0.0"}},
					Volumes:    []composeConfigMount{{Type: "bind", Source: "./rel", Target: "/rel"}},
					Privileged: true,
					Secrets:    []composeServiceRef{{Source: "_tok"}},
					Configs:    []composeServiceRef{{Source: "-cfg"}},
					Scale:      &one,
				},
			},
			Volumes: map[string]composeConfigVolume{
				"_data": {
					Name:   "shop-test-db__data",
					Driver: "nfs",
				},
			},
			Secrets: map[string]composeTopFile{"_tok": {File: "/run/tok"}},
			Configs: map[string]composeTopFile{"-cfg": {File: "/run/cfg"}},
		}
		in := composeInputs{
			Project:    "shop-test-db",
			App:        "db",
			Root:       "/srv/compose",
			Stateful:   true,
			Admin:      false,
			Config:     cfg,
			Hashes:     map[string]string{"worker": "new-hash"},
			Containers: []engine.ComposeContainer{{ID: "c1", Service: "worker", ConfigHash: "old-hash"}, {ID: "c2", Service: "worker", ConfigHash: "old-hash"}, {ID: "o1", Service: "retired", ConfigHash: "old-hash"}},
		}
		plan, typed := checkedComposePlan(in)
		wantTexts := []string{
			"service worker builds an image; Compose apps deploy images only",
			"service worker publishes port 8080 on all interfaces; bind it to a private address",
			"service worker binds a path inside the server's Compose directory; use a named volume or a path outside it",
			"volume _data uses a host-access driver; deploy it with an admin token",
			"service worker runs privileged; deploy it with an admin token",
			"service worker mounts host path ./rel; deploy it with an admin token",
			"service worker reads a host file through secret _tok; deploy it with an admin token",
			"service worker reads a host file through config -cfg; deploy it with an admin token",
			"stateful app db would recreate worker; deploy with --allow-recreate and an admin token",
			"stateful app db would remove retired; deploy with --allow-recreate and an admin token",
			"stateful app db would scale worker down from 2 to 1 containers; deploy with --allow-recreate and an admin token",
		}
		if !slices.Equal(plan.Blockers, wantTexts) {
			t.Fatalf("plan.Blockers =\n%q\nwant\n%q", plan.Blockers, wantTexts)
		}
		for i, r := range typed {
			if r == reason.Fixed(reason.ComposePlanFailed) {
				t.Fatalf("blocker[%d] fell back to ComposePlanFailed: %q", i, r.Text())
			}
		}
	})

	t.Run("invalid leading-punctuation service names fall back to fixed Compose reasons", func(t *testing.T) {
		ctx := t.Context()
		wantUp := reason.Fixed(reason.ComposeUpFailed)
		if r := composeRestartFailure(ctx, nil, "-worker", "c1", engine.ContainerSnapshot{}, time.Time{}, time.Time{}); r != wantUp {
			t.Fatalf("composeRestartFailure(-worker) = %+v, want %+v", r, wantUp)
		}
		if r := composeExitFailure("-worker", 1); r != wantUp {
			t.Fatalf("composeExitFailure(-worker) = %+v, want %+v", r, wantUp)
		}
		if r := composeContainerFailure("-worker", api.Replica{State: "running", Health: "unhealthy"}); r != wantUp {
			t.Fatalf("composeContainerFailure(-worker) = %+v, want %+v", r, wantUp)
		}
		if _, _, r := composeVerdict(map[string][]composeObservation{
			"-worker": {{replica: api.Replica{State: "running", Health: "unhealthy"}, failure: composeContainerFailure("-worker", api.Replica{State: "running", Health: "unhealthy"})}},
		}); r != wantUp {
			t.Fatalf("composeVerdict(-worker) = %+v, want %+v", r, wantUp)
		}

		wantPlan := reason.Fixed(reason.ComposePlanFailed)
		if r := (composeInputs{}).firstDifference(ComposePlan{Services: []api.ComposeService{{Name: "-worker", Action: "recreate"}}}); r != wantPlan {
			t.Fatalf("firstDifference(-worker) = %+v, want %+v", r, wantPlan)
		}
		if r := noRunningContainer("db", "-worker"); r != reason.Fixed(reason.OperationFailed) {
			t.Fatalf("noRunningContainer(db, -worker) = %+v, want OperationFailed", r)
		}

		cfg := composeConfigFile{
			Services: map[string]composeConfigService{
				"-worker": {
					Image:      "alpine:3.20",
					Build:      json.RawMessage(`{"context":"."}`),
					Ports:      []composeConfigPort{{Published: "8080", HostIP: "0.0.0.0"}},
					Privileged: true,
				},
			},
		}
		_, typed := checkedComposePlan(composeInputs{Project: "shop-test-db", App: "db", Root: "/srv/compose", Config: cfg})
		if len(typed) == 0 {
			t.Fatal("expected blockers for invalid service -worker")
		}
		for i, r := range typed {
			if r != wantPlan {
				t.Fatalf("checkedComposePlan(-worker) blocker[%d] = %+v, want %+v", i, r, wantPlan)
			}
		}

		// Pin engine.CommandOfWire's composeService grammar to reason's bounded service-name grammar.
		for _, tc := range []struct {
			name string
			want bool
		}{
			{"a", true},
			{"worker", true},
			{"a.b-c_1", true},
			{strings.Repeat("a", 128), true},
			{"", false},
			{"_worker", false},
			{"-worker", false},
			{".worker", false},
			{"bad service", false},
			{"a/b", false},
		} {
			_, engineOK := engine.CommandOfWire(nodeproto.ComposeCommand{Kind: nodeproto.ComposeKindHash, Services: []string{tc.name}})
			reasonOK := reason.ComposeServiceRestarted(tc.name) != wantUp
			if engineOK != tc.want || reasonOK != tc.want {
				t.Fatalf("service %q: engineOK=%v reasonOK=%v, want %v", tc.name, engineOK, reasonOK, tc.want)
			}
		}
		// Reason additionally enforces the 128-byte cap.
		if reason.ComposeServiceRestarted(strings.Repeat("a", 129)) != wantUp {
			t.Fatal("129-byte service name must fall back to ComposeUpFailed")
		}
	})

	t.Run("competing port and privileged blockers keep port first across plan, events, and operation", func(t *testing.T) {
		const competingConfig = `{"services":{"web":{"image":"alpine:3.20","privileged":true,"ports":[{"published":"8080","host_ip":"0.0.0.0"}]}}}`
		const competingHash = "web hash-0000000000000001\n"
		runner := &fakeCompose{config: competingConfig, hashes: competingHash}
		c, s := composeController(t, runner, newComposeDocker())

		req := composeReq("competing", composeFileOne, composeApp(false))
		wantPort := reason.ComposePort("web", "8080")
		wantPriv := reason.ComposePrivileged("web")
		wantBlockers := []string{wantPort.Text(), wantPriv.Text()}

		// Dry run previews exact blocker order and admits no operation.
		dry := req
		dry.DryRun = true
		plan, err := c.Plan(t.Context(), Actor{ID: "ci"}, dry)
		if err != nil || plan.Compose == nil || !slices.Equal(plan.Compose.Blockers, wantBlockers) {
			t.Fatalf("dry run plan = %+v, err = %v; want blockers %q", plan.Compose, err, wantBlockers)
		}
		if hist, err := s.DeployHistory(t.Context(), "db"); err != nil || len(hist) != 0 {
			t.Fatalf("dry run recorded history: %+v, %v", hist, err)
		}

		// Real deploy through Controller emits both blocked events in order and fails with typed first blocker.
		op, _, err := c.Admit(t.Context(), Actor{ID: "ci"}, req)
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}
		if err := c.Drain(t.Context()); err != nil {
			t.Fatalf("Drain: %v", err)
		}
		if runner.upRuns() != 0 {
			t.Fatalf("blocked plan ran compose up %d times", runner.upRuns())
		}
		got, err := s.Operation(t.Context(), op.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		if got.State != "failed" || got.Err != wantPort.Text() || got.Reason != wantPort.Text() {
			t.Fatalf("operation = state:%q err:%q reason:%q, want failed %q", got.State, got.Err, got.Reason, wantPort.Text())
		}
		if got.Public.Category().Code() != reason.ComposePublicPort || got.Public.Reason().Code() != reason.ComposePublicPort {
			t.Fatalf("operation Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.ComposePublicPort, reason.ComposePublicPort)
		}

		events, err := s.EventsAfter(t.Context(), op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		if !slices.Equal(blocked, wantBlockers) {
			t.Fatalf("blocked events = %q, want %q", blocked, wantBlockers)
		}
	})

	t.Run("duplicate nested removal blockers deduplicate across destroy", func(t *testing.T) {
		f := newDestroyFixture(t, false)
		// Deploy a second bound image app so two distinct nested removals each contribute BoundServiceOwnershipChanged.
		webManifest := withIngress(t, `"apps":{"web":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"health":{"test":["CMD","true"]}}}}}`)
		if op := f.deploy("deploy-web", "web", apiFirst, webManifest); op.State != "succeeded" {
			t.Fatalf("deploy web %s: %s", op.State, op.Err)
		}
		f.docker.bound.mu.Lock()
		for i, svc := range f.docker.bound.services {
			svc.ID = "replaced-" + svc.ID
			f.docker.bound.services[i] = svc
		}
		f.docker.bound.mu.Unlock()

		ctx := t.Context()
		req := Request{DeployRequest: api.DeployRequest{Kind: "destroy", Confirm: f.ctrl.id().String(), AllowRecreate: true}}
		d, err := f.ctrl.destroyFor(ctx, Actor{ID: "admin", Admin: true}, req)
		if err != nil {
			t.Fatalf("destroyFor: %v", err)
		}
		wantReason := reason.Fixed(reason.BoundServiceOwnershipChanged)
		wantEntry := planBlocker{typed: wantReason}
		nestedHits := 0
		for _, a := range d.apps {
			if slices.Contains(a.rm.plan.Blockers, wantReason.Text()) && slices.Contains(a.rm.blockers, wantEntry) {
				nestedHits++
			}
		}
		if nestedHits < 2 {
			t.Fatalf("expected at least 2 distinct nested removals with %q, got %d", wantReason.Text(), nestedHits)
		}
		if !slices.Equal(d.blockers, []planBlocker{wantEntry}) {
			t.Fatalf("d.blockers = %v, want [%v]", d.blockers, wantEntry)
		}
		if !slices.Equal(d.plan.Blockers, []string{wantReason.Text()}) {
			t.Fatalf("d.plan.Blockers = %q, want [%q]", d.plan.Blockers, wantReason.Text())
		}

		op := f.destroy("dup-nested", nil)
		wantStep := reason.Fixed(reason.DestroyBlockers)
		if op.State != "failed" || op.Err != wantReason.Text() || op.Reason != wantStep.Text() {
			t.Fatalf("destroy = state:%q err:%q reason:%q, want failed %q / %q", op.State, op.Err, op.Reason, wantReason.Text(), wantStep.Text())
		}
		if op.Public.Category().Code() != reason.BoundServiceOwnershipChanged || op.Public.Reason().Code() != reason.DestroyBlockers {
			t.Fatalf("destroy Public = (%q, %q), want (%q, %q)", op.Public.Category().Code(), op.Public.Reason().Code(), reason.BoundServiceOwnershipChanged, reason.DestroyBlockers)
		}

		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		if !slices.Equal(blocked, []string{wantReason.Text()}) {
			t.Fatalf("blocked events = %q, want [%q]", blocked, wantReason.Text())
		}
	})

	t.Run("removal compactBlockers preserves non-adjacent repeated blockers", func(t *testing.T) {
		blockerA := reason.StatefulRemovalNeedsFlag("a")
		blockerB := reason.StatefulRemovalNeedsFlag("b")
		blockerX := reason.Fixed(reason.CloudflareTokenCheckFailed)
		rm := &removal{plan: RemovePlan{App: "a"}}
		for _, b := range []reason.Reason{blockerA, blockerX, blockerB, blockerX, blockerX} {
			rm.addBlocker(b)
		}
		rm.compactBlockers()
		wantSeq := []planBlocker{{typed: blockerA}, {typed: blockerX}, {typed: blockerB}, {typed: blockerX}}
		wantTexts := []string{blockerA.Text(), blockerX.Text(), blockerB.Text(), blockerX.Text()}
		if !slices.Equal(rm.blockers, wantSeq) {
			t.Fatalf("removal.blockers = %v, want %v", rm.blockers, wantSeq)
		}
		if !slices.Equal(rm.plan.Blockers, wantTexts) {
			t.Fatalf("removal.plan.Blockers = %q, want %q", rm.plan.Blockers, wantTexts)
		}
	})

	t.Run("interleaved repeated blockers stay in adjacent-compacted order on destroy", func(t *testing.T) {
		blockerA := reason.StatefulRemovalNeedsFlag("a")
		blockerB := reason.StatefulRemovalNeedsFlag("b")
		blockerX := reason.Fixed(reason.CloudflareTokenCheckFailed)
		wantTexts := []string{blockerA.Text(), blockerX.Text(), blockerB.Text(), blockerX.Text()}

		// End-to-end destroy with two stateful Compose apps a and b, each with stored ingress
		// routes, without AllowRecreate, while Cloudflare token verification fails:
		// a contributes [A, X], b contributes [B, X], outer destroy contributes [X];
		// adjacent compaction produces [A, X, B, X] (never [A, X, B]).
		f := newIngressFixture(t)
		f.ctrl.Project = "demo"
		vd := &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}
		d := &destroyDocker{volumeDocker: vd, bound: f.bound}
		runner := &fakeCompose{config: configOne, hashes: hashOne}
		f.ctrl.Engine, f.ctrl.Compose, f.ctrl.StateDir = d, runner, t.TempDir()
		f.ctrl.Hosts = hostOf(d)

		ingressM := withIngress(t, removeApps("api.example.com", "b.example.com"))
		f.applyIngress("apply", ingressM)
		tunnelID := f.tunnel().ID

		deployStatefulCompose := func(appName, host string) {
			t.Helper()
			base := composeApp(true)
			m := manifest.Manifest{
				Project: ingressM.Project,
				Apps:    map[string]manifest.App{appName: base.Apps["db"]},
			}
			req := Request{DeployRequest: api.DeployRequest{
				RequestID:   "deploy-" + appName,
				App:         appName,
				ComposeFile: composeFileOne,
				Manifest:    m,
			}}
			if op := f.runInFakeTime(req); op.State != "succeeded" {
				t.Fatalf("deploy %s %s: %s", appName, op.State, op.Err)
			}
			seedOwnedRoute(t, f, state.IngressRoute{
				Hostname:     host,
				App:          appName,
				Role:         "database",
				Service:      "http://demo-test-" + appName + "-database-1:80",
				RouteCreated: true,
				DNSCreated:   true,
				ZoneID:       f.zone,
				DNSRecordID:  "rec-" + appName,
			})
		}
		deployStatefulCompose("a", "a.example.com")
		deployStatefulCompose("b", "b.example.com")
		_ = tunnelID

		failVerify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/tokens/verify") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"invalid token"}]}`))
				return
			}
			f.cf.Handler().ServeHTTP(w, r)
		}))
		t.Cleanup(failVerify.Close)
		f.ctrl.CloudflareURL = failVerify.URL + "/client/v4"

		ctx := t.Context()
		actor := Actor{ID: "admin", Admin: true}
		dryReq := Request{DeployRequest: api.DeployRequest{
			RequestID: "dry-interleaved",
			Kind:      "destroy",
			Confirm:   f.ctrl.id().String(),
			DryRun:    true,
		}}
		plan, err := f.ctrl.Plan(ctx, actor, dryReq)
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if plan.Destroy == nil || !slices.Equal(plan.Destroy.Blockers, wantTexts) {
			t.Fatalf("dry-run plan.Destroy.Blockers = %q, want %q", plan.Destroy.Blockers, wantTexts)
		}
		rawPlan, err := json.Marshal(plan.Destroy)
		if err != nil {
			t.Fatalf("marshal DestroyPlan: %v", err)
		}
		var roundTripped DestroyPlan
		if err := json.Unmarshal(rawPlan, &roundTripped); err != nil {
			t.Fatalf("unmarshal DestroyPlan: %v", err)
		}
		if !slices.Equal(roundTripped.Blockers, wantTexts) {
			t.Fatalf("dry-run JSON blockers = %q, want %q", roundTripped.Blockers, wantTexts)
		}

		execReq := Request{DeployRequest: api.DeployRequest{
			RequestID: "exec-interleaved",
			Kind:      "destroy",
			Confirm:   f.ctrl.id().String(),
		}}
		admitted, _, err := admit(t, f.ctrl, ctx, actor, execReq)
		if err != nil {
			t.Fatalf("admit destroy: %v", err)
		}
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatalf("Drain: %v", err)
		}
		op, err := f.store.Operation(ctx, admitted.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		if op.State != "failed" || op.Err != blockerA.Text() || op.Reason != blockerA.Text() {
			t.Fatalf("destroy op = state:%q err:%q reason:%q, want failed %q / %q", op.State, op.Err, op.Reason, blockerA.Text(), blockerA.Text())
		}
		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		if !slices.Equal(blocked, wantTexts) {
			t.Fatalf("blocked events = %q, want %q", blocked, wantTexts)
		}
	})
}

func TestCompactEqualTextTypedAndPreviewBlockers(t *testing.T) {
	typed := reason.Fixed(reason.BoundServiceOwnershipChanged)
	same := typed.Text()
	other := "route api.example.com belongs to app other"
	wantTyped := []planBlocker{{typed: typed}}
	wantTexts := []string{same}

	t.Run("remove typed then preview keeps typed once", func(t *testing.T) {
		rm := &removal{plan: RemovePlan{App: "api"}}
		rm.addBlocker(typed)
		rm.addPreviewConflicts([]string{same})
		rm.compactBlockers()
		if !slices.Equal(rm.blockers, wantTyped) {
			t.Fatalf("removal.blockers = %v, want %v", rm.blockers, wantTyped)
		}
		if !slices.Equal(rm.plan.Blockers, wantTexts) {
			t.Fatalf("removal.plan.Blockers = %q, want %q", rm.plan.Blockers, wantTexts)
		}
	})

	t.Run("remove preview then typed keeps typed once", func(t *testing.T) {
		rm := &removal{plan: RemovePlan{App: "api"}}
		rm.addPreviewConflicts([]string{same})
		rm.addBlocker(typed)
		rm.compactBlockers()
		if !slices.Equal(rm.blockers, wantTyped) {
			t.Fatalf("removal.blockers = %v, want %v", rm.blockers, wantTyped)
		}
		if !slices.Equal(rm.plan.Blockers, wantTexts) {
			t.Fatalf("removal.plan.Blockers = %q, want %q", rm.plan.Blockers, wantTexts)
		}
	})

	t.Run("destroy typed then preview keeps typed once", func(t *testing.T) {
		d := &destruction{}
		d.addBlocker(typed)
		d.addPreviewConflicts([]string{same})
		d.compactBlockers()
		if !slices.Equal(d.blockers, wantTyped) {
			t.Fatalf("destruction.blockers = %v, want %v", d.blockers, wantTyped)
		}
		if !slices.Equal(d.plan.Blockers, wantTexts) {
			t.Fatalf("destruction.plan.Blockers = %q, want %q", d.plan.Blockers, wantTexts)
		}
	})

	t.Run("destroy preview then typed keeps typed once", func(t *testing.T) {
		d := &destruction{}
		d.addPreviewConflicts([]string{same})
		d.addBlocker(typed)
		d.compactBlockers()
		if !slices.Equal(d.blockers, wantTyped) {
			t.Fatalf("destruction.blockers = %v, want %v", d.blockers, wantTyped)
		}
		if !slices.Equal(d.plan.Blockers, wantTexts) {
			t.Fatalf("destruction.plan.Blockers = %q, want %q", d.plan.Blockers, wantTexts)
		}
	})

	t.Run("remove non-adjacent equal texts both stay", func(t *testing.T) {
		rm := &removal{plan: RemovePlan{App: "api"}}
		rm.addBlocker(typed)
		rm.addPreviewConflicts([]string{other, same})
		rm.compactBlockers()
		wantSeq := []planBlocker{{typed: typed}, {preview: other}, {preview: same}}
		wantPlan := []string{same, other, same}
		if !slices.Equal(rm.blockers, wantSeq) {
			t.Fatalf("removal.blockers = %v, want %v", rm.blockers, wantSeq)
		}
		if !slices.Equal(rm.plan.Blockers, wantPlan) {
			t.Fatalf("removal.plan.Blockers = %q, want %q", rm.plan.Blockers, wantPlan)
		}
	})

	t.Run("destroy equal text across apps becomes one typed", func(t *testing.T) {
		// Last blocker of one nested removal and first of the next share display text.
		first := &removal{plan: RemovePlan{App: "a"}}
		first.addPreviewConflicts([]string{same})
		first.compactBlockers()
		second := &removal{plan: RemovePlan{App: "b"}}
		second.addBlocker(typed)
		second.compactBlockers()
		d := &destruction{}
		d.blockers = append(d.blockers, first.blockers...)
		d.blockers = append(d.blockers, second.blockers...)
		d.compactBlockers()
		if !slices.Equal(d.blockers, wantTyped) {
			t.Fatalf("destruction.blockers = %v, want %v", d.blockers, wantTyped)
		}
		if !slices.Equal(d.plan.Blockers, wantTexts) {
			t.Fatalf("destruction.plan.Blockers = %q, want %q", d.plan.Blockers, wantTexts)
		}
	})
}

func TestRemovalAndDestroyDoNotReparseBlockerText(t *testing.T) {
	t.Run("preview ingress conflicts stay in preview and never become terminal reason on remove or destroy", func(t *testing.T) {
		s := openStore(t)
		c := &Controller{Store: s, Environment: "test"}
		ctx := t.Context()

		const secretLookalike = "secret LATE_DB is not set"
		const statefulLookalike = "removing stateful app db needs --allow-recreate"
		const routeConflict = "route api.example.com belongs to app other"

		// Removal with preview-only conflicts spelling a public refusal keeps them in plan.Blockers
		// and emits them as preview entries, but fails terminally with RemovePreflightFailed and
		// never acquires the lookalike reason.
		rm := &removal{plan: RemovePlan{App: "api"}}
		rm.addPreviewConflicts([]string{secretLookalike, routeConflict})
		rm.compactBlockers()
		if !slices.Equal(rm.plan.Blockers, []string{secretLookalike, routeConflict}) {
			t.Fatalf("rm.plan.Blockers = %q, want preview conflicts preserved", rm.plan.Blockers)
		}
		if !slices.Equal(rm.blockers, []planBlocker{{preview: secretLookalike}, {preview: routeConflict}}) {
			t.Fatalf("preview conflicts unexpectedly typed in removal blockers: blockers=%v", rm.blockers)
		}
		rmOut, blocked := c.blockedOutcome(ctx, "op-rm-preview", stepRemoveBlockers, rm.blockers, errRemovePreflight)
		if !blocked {
			t.Fatal("expected blocked=true for removal preview conflict")
		}
		if rmOut.State != "failed" || rmOut.Public.Category().Text() != "remove preflight failed" || rmOut.Public.Reason().Text() != reason.Fixed(reason.RemoveBlockers).Text() {
			t.Fatalf("remove outcome = state:%q err:%q reason:%q, want remove preflight failed / %q", rmOut.State, rmOut.Public.Category().Text(), rmOut.Public.Reason().Text(), reason.Fixed(reason.RemoveBlockers).Text())
		}
		if rmOut.Public.Category().Code() != reason.RemovePreflightFailed || rmOut.Public.Reason().Code() != reason.RemoveBlockers {
			t.Fatalf("remove Public = (%q, %q), want (%q, %q)", rmOut.Public.Category().Code(), rmOut.Public.Reason().Code(), reason.RemovePreflightFailed, reason.RemoveBlockers)
		}

		// Destroy inheriting nested preview conflicts plus outer ingress conflicts stays on DestroyPreflightFailed.
		nested := &removal{plan: RemovePlan{App: "db"}}
		nested.addPreviewConflicts([]string{statefulLookalike})
		nested.compactBlockers()
		d := &destruction{}
		d.blockers = append(d.blockers, nested.blockers...)
		d.addPreviewConflicts([]string{secretLookalike})
		d.compactBlockers()
		if !slices.Equal(d.plan.Blockers, []string{statefulLookalike, secretLookalike}) {
			t.Fatalf("d.plan.Blockers = %q, want preview conflicts preserved", d.plan.Blockers)
		}
		if !slices.Equal(d.blockers, []planBlocker{{preview: statefulLookalike}, {preview: secretLookalike}}) {
			t.Fatalf("preview conflicts unexpectedly typed in destroy blockers: blockers=%v", d.blockers)
		}
		dsOut, blocked := c.blockedOutcome(ctx, "op-ds-preview", stepDestroyBlockers, d.blockers, errDestroyPreflight)
		if !blocked {
			t.Fatal("expected blocked=true for destroy preview conflict")
		}
		if dsOut.State != "failed" || dsOut.Public.Category().Text() != "destroy preflight failed" || dsOut.Public.Reason().Text() != reason.Fixed(reason.DestroyBlockers).Text() {
			t.Fatalf("destroy outcome = state:%q err:%q reason:%q, want destroy preflight failed / %q", dsOut.State, dsOut.Public.Category().Text(), dsOut.Public.Reason().Text(), reason.Fixed(reason.DestroyBlockers).Text())
		}
		if dsOut.Public.Category().Code() != reason.DestroyPreflightFailed || dsOut.Public.Reason().Code() != reason.DestroyBlockers {
			t.Fatalf("destroy Public = (%q, %q), want (%q, %q)", dsOut.Public.Category().Code(), dsOut.Public.Reason().Code(), reason.DestroyPreflightFailed, reason.DestroyBlockers)
		}
	})

	t.Run("real removal ownership refusal carries typed code without reparsing", func(t *testing.T) {
		f := newDestroyFixture(t, false)
		f.docker.bound.mu.Lock()
		for i, svc := range f.docker.bound.services {
			svc.ID = "replaced-" + svc.ID
			f.docker.bound.services[i] = svc
		}
		f.docker.bound.mu.Unlock()

		ctx := t.Context()
		admin := Actor{ID: "admin", Admin: true}
		op, _, err := admit(t, f.ctrl, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "rm-owner", Kind: "remove", App: "api"}})
		if err != nil {
			t.Fatalf("admit remove: %v", err)
		}
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatalf("drain remove: %v", err)
		}
		got, err := f.store.Operation(ctx, op.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		if got.State != "failed" || got.Err != "bound service ownership changed" || got.Reason != reason.Fixed(reason.RemoveBlockers).Text() {
			t.Fatalf("remove = state:%q err:%q reason:%q", got.State, got.Err, got.Reason)
		}
		if got.Public.Category().Code() != reason.BoundServiceOwnershipChanged || got.Public.Reason().Code() != reason.RemoveBlockers {
			t.Fatalf("remove Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.BoundServiceOwnershipChanged, reason.RemoveBlockers)
		}
	})

	t.Run("mixed Cloudflare and stateful destroy keeps Cloudflare first and emits both blocked events", func(t *testing.T) {
		f := newDestroyFixture(t, false)
		f.cf.FailRequests("GET", "/accounts/", http.StatusInternalServerError)

		ctx := t.Context()
		wantStateful := reason.StatefulRemovalNeedsFlag("db")
		// api contributes Cloudflare unavailable, db contributes the stateful refusal,
		// and the outer destroy ingress check contributes Cloudflare unavailable again;
		// adjacent-only compaction preserves the interleaved sequence from base 4671ff4c.
		wantBlockers := []string{errCloudflareUnavailable.Text(), wantStateful.Text(), errCloudflareUnavailable.Text()}

		plan := f.plan(func(r *Request) { r.AllowRecreate = false })
		if !slices.Equal(plan.Blockers, wantBlockers) {
			t.Fatalf("destroy plan blockers = %q, want %q", plan.Blockers, wantBlockers)
		}

		op := f.destroy("mixed-cf-stateful", func(r *Request) { r.AllowRecreate = false })
		wantStep := reason.Fixed(reason.DestroyBlockers)
		if op.State != "failed" || op.Err != errCloudflareUnavailable.Text() || op.Reason != wantStep.Text() {
			t.Fatalf("destroy = state:%q err:%q reason:%q, want failed %q / %q", op.State, op.Err, op.Reason, errCloudflareUnavailable, wantStep.Text())
		}
		if op.Public.Category().Code() != reason.CloudflareUnavailable || op.Public.Reason().Code() != wantStep.Code() {
			t.Fatalf("typed Cloudflare refusal recorded Public = %+v, want (%s, %s)", op.Public, reason.CloudflareUnavailable, wantStep.Code())
		}

		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		if !slices.Equal(blocked, wantBlockers) {
			t.Fatalf("blocked events = %q, want %q", blocked, wantBlockers)
		}
		if applied, err := f.store.AppliedApps(ctx); err != nil || !slices.Equal(applied, []string{"api", "db", "ingress"}) {
			t.Fatalf("applied apps changed after blocked destroy: %v, %v", applied, err)
		}
	})

	t.Run("Cloudflare-only removal emits blocked event and preserves Cloudflare refusal", func(t *testing.T) {
		f := newDestroyFixture(t, false)
		f.cf.FailRequests("GET", "/accounts/", http.StatusInternalServerError)

		ctx := t.Context()
		admin := Actor{ID: "admin", Admin: true}
		op, _, err := admit(t, f.ctrl, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "rm-cf-only", Kind: "remove", App: "api"}})
		if err != nil {
			t.Fatalf("admit remove: %v", err)
		}
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatalf("drain remove: %v", err)
		}
		got, err := f.store.Operation(ctx, op.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		wantStep := reason.Fixed(reason.RemoveBlockers)
		if got.State != "failed" || got.Err != errCloudflareUnavailable.Text() || got.Reason != wantStep.Text() {
			t.Fatalf("remove = state:%q err:%q reason:%q, want failed %q / %q", got.State, got.Err, got.Reason, errCloudflareUnavailable, wantStep.Text())
		}
		if got.Public.Category().Code() != reason.CloudflareUnavailable || got.Public.Reason().Code() != wantStep.Code() {
			t.Fatalf("typed Cloudflare refusal recorded Public = %+v, want (%s, %s)", got.Public, reason.CloudflareUnavailable, wantStep.Code())
		}

		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		if !slices.Equal(blocked, []string{errCloudflareUnavailable.Text()}) {
			t.Fatalf("blocked events = %q, want [%q]", blocked, errCloudflareUnavailable)
		}
		if applied, err := f.store.AppliedApps(ctx); err != nil || !slices.Equal(applied, []string{"api", "db", "ingress"}) {
			t.Fatalf("applied apps changed after blocked remove: %v, %v", applied, err)
		}
	})

	t.Run("mixed typed ownership and Cloudflare removal keeps typed code first and emits both blocked events", func(t *testing.T) {
		f := newDestroyFixture(t, false)
		f.docker.bound.mu.Lock()
		for i, svc := range f.docker.bound.services {
			svc.ID = "replaced-" + svc.ID
			f.docker.bound.services[i] = svc
		}
		f.docker.bound.mu.Unlock()
		f.cf.FailRequests("GET", "/accounts/", http.StatusInternalServerError)

		ctx := t.Context()
		admin := Actor{ID: "admin", Admin: true}
		op, _, err := admit(t, f.ctrl, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "rm-owner-cf", Kind: "remove", App: "api"}})
		if err != nil {
			t.Fatalf("admit remove: %v", err)
		}
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatalf("drain remove: %v", err)
		}
		got, err := f.store.Operation(ctx, op.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		wantOwner := reason.Fixed(reason.BoundServiceOwnershipChanged)
		wantStep := reason.Fixed(reason.RemoveBlockers)
		if got.State != "failed" || got.Err != wantOwner.Text() || got.Reason != wantStep.Text() {
			t.Fatalf("remove = state:%q err:%q reason:%q, want failed %q / %q", got.State, got.Err, got.Reason, wantOwner.Text(), wantStep.Text())
		}
		if got.Public.Category().Code() != reason.BoundServiceOwnershipChanged || got.Public.Reason().Code() != reason.RemoveBlockers {
			t.Fatalf("remove Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.BoundServiceOwnershipChanged, reason.RemoveBlockers)
		}

		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		wantBlockers := []string{wantOwner.Text(), errCloudflareUnavailable.Text()}
		if !slices.Equal(blocked, wantBlockers) {
			t.Fatalf("blocked events = %q, want %q", blocked, wantBlockers)
		}
	})

	t.Run("real remove with Access preview conflict emits blocked event and keeps fallback terminal reason", func(t *testing.T) {
		dir := t.TempDir()
		f := newDestroyFixtureWithStore(t, false, openStoreAt(t, dir))
		ctx := t.Context()
		admin := Actor{ID: "admin", Admin: true}

		seedOp := openIngressPlan(t, f.store)
		if err := f.store.SetAccessIntents(ctx, seedOp.ID, []state.AccessIntent{{Hostname: "api.example.com", App: "api", Role: "web", Policy: "team"}}); err != nil {
			t.Fatalf("SetAccessIntents: %v", err)
		}
		if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatalf("Finish seedOp: %v", err)
		}

		const wantConflict = "Cloudflare Access protection is managed in the current account and tunnel; remove it before changing them"
		var armed atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/tokens/verify") && armed.CompareAndSwap(true, false) {
				failureProbeSQL(t, dir, `UPDATE ingress SET tunnel_name = 'moved-tunnel'`)
			}
			f.cf.Handler().ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		f.ctrl.CloudflareURL = srv.URL + "/client/v4"

		// Dry-run remove observes the preview conflict in plan.Remove.Blockers.
		armed.Store(true)
		plan, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "dry-rm-access", Kind: "remove", App: "api", DryRun: true}})
		if err != nil {
			t.Fatalf("Plan remove: %v", err)
		}
		if plan.Remove == nil || !slices.Equal(plan.Remove.Blockers, []string{wantConflict}) {
			t.Fatalf("dry-run plan.Remove.Blockers = %q, want [%q]", plan.Remove.Blockers, wantConflict)
		}

		// Reset tunnel_name and run a real remove: it must emit the blocked event for the preview conflict
		// while failing terminally with RemovePreflightFailed / RemoveBlockers (never promoting preview text).
		failureProbeSQL(t, dir, `UPDATE ingress SET tunnel_name = '`+ingressTunnel+`'`)
		armed.Store(true)
		op, _, err := admit(t, f.ctrl, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "exec-rm-access", Kind: "remove", App: "api"}})
		if err != nil {
			t.Fatalf("admit remove: %v", err)
		}
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatalf("Drain remove: %v", err)
		}
		got, err := f.store.Operation(ctx, op.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		wantStep := reason.Fixed(reason.RemoveBlockers)
		if got.State != "failed" || got.Err != errRemovePreflight.Text() || got.Reason != wantStep.Text() {
			t.Fatalf("remove = state:%q err:%q reason:%q, want failed %q / %q", got.State, got.Err, got.Reason, errRemovePreflight.Text(), wantStep.Text())
		}
		if got.Public.Category().Code() != reason.RemovePreflightFailed || got.Public.Reason().Code() != reason.RemoveBlockers {
			t.Fatalf("remove Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.RemovePreflightFailed, reason.RemoveBlockers)
		}
		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		if !slices.Equal(blocked, []string{wantConflict}) {
			t.Fatalf("blocked events = %q, want [%q]", blocked, wantConflict)
		}
	})

	t.Run("real mixed destroy with ownership and Access preview conflict preserves all three blocked events", func(t *testing.T) {
		dir := t.TempDir()
		f := newIngressFixtureWithStore(t, openStoreAt(t, dir))
		f.ctrl.Project = "demo"
		vd := &volumeDocker{loggedEngine: f.docker, volumes: map[string]string{}}
		d := &destroyDocker{volumeDocker: vd, bound: f.bound}
		f.ctrl.Engine, f.ctrl.Hosts = d, hostOf(d)

		m := withIngress(t, removeApps("api.example.com", "b.example.com"))
		f.applyIngress("apply", m)
		if op := f.deploy("deploy-api", "api", apiFirst, m); op.State != "succeeded" {
			t.Fatalf("deploy api %s: %s", op.State, op.Err)
		}
		webManifest := withIngress(t, `"apps":{"web":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"health":{"test":["CMD","true"]}}}}}`)
		if op := f.deploy("deploy-web", "web", apiFirst, webManifest); op.State != "succeeded" {
			t.Fatalf("deploy web %s: %s", op.State, op.Err)
		}

		ctx := t.Context()
		admin := Actor{ID: "admin", Admin: true}
		seedOp := openIngressPlan(t, f.store)
		if err := f.store.SetAccessIntents(ctx, seedOp.ID, []state.AccessIntent{{Hostname: "api.example.com", App: "api", Role: "web", Policy: "team"}}); err != nil {
			t.Fatalf("SetAccessIntents: %v", err)
		}
		if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{State: "succeeded"}); err != nil {
			t.Fatalf("Finish seedOp: %v", err)
		}

		// Replace both bound service IDs so api yields [ownership, conflictX] and web yields [ownership].
		f.bound.mu.Lock()
		for i, svc := range f.bound.services {
			svc.ID = "replaced-" + svc.ID
			f.bound.services[i] = svc
		}
		f.bound.mu.Unlock()

		const wantConflict = "Cloudflare Access protection is managed in the current account and tunnel; remove it before changing them"
		wantOwner := reason.Fixed(reason.BoundServiceOwnershipChanged)
		wantSeq := []string{wantOwner.Text(), wantConflict, wantOwner.Text()}

		var armed atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/tokens/verify") && armed.CompareAndSwap(true, false) {
				failureProbeSQL(t, dir, `UPDATE ingress SET tunnel_name = 'moved-tunnel'`)
			}
			f.cf.Handler().ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		f.ctrl.CloudflareURL = srv.URL + "/client/v4"

		armed.Store(true)
		plan, err := f.ctrl.Plan(ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "dry-ds-mixed", Kind: "destroy", Confirm: f.ctrl.id().String(), DryRun: true}})
		if err != nil {
			t.Fatalf("Plan destroy: %v", err)
		}
		if plan.Destroy == nil || !slices.Equal(plan.Destroy.Blockers, wantSeq) {
			t.Fatalf("dry-run plan.Destroy.Blockers = %q, want %q", plan.Destroy.Blockers, wantSeq)
		}

		failureProbeSQL(t, dir, `UPDATE ingress SET tunnel_name = '`+ingressTunnel+`'`)
		armed.Store(true)
		op, _, err := admit(t, f.ctrl, ctx, admin, Request{DeployRequest: api.DeployRequest{RequestID: "exec-ds-mixed", Kind: "destroy", Confirm: f.ctrl.id().String()}})
		if err != nil {
			t.Fatalf("admit destroy: %v", err)
		}
		if err := f.ctrl.Drain(ctx); err != nil {
			t.Fatalf("Drain destroy: %v", err)
		}
		got, err := f.store.Operation(ctx, op.ID)
		if err != nil {
			t.Fatalf("Operation: %v", err)
		}
		wantStep := reason.Fixed(reason.DestroyBlockers)
		if got.State != "failed" || got.Err != wantOwner.Text() || got.Reason != wantStep.Text() {
			t.Fatalf("destroy = state:%q err:%q reason:%q, want failed %q / %q", got.State, got.Err, got.Reason, wantOwner.Text(), wantStep.Text())
		}
		if got.Public.Category().Code() != reason.BoundServiceOwnershipChanged || got.Public.Reason().Code() != reason.DestroyBlockers {
			t.Fatalf("destroy Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.BoundServiceOwnershipChanged, reason.DestroyBlockers)
		}
		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatalf("EventsAfter: %v", err)
		}
		var blocked []string
		for _, ev := range events {
			if ev.Kind == "blocked" {
				var re api.ReasonEvent
				if err := json.Unmarshal(ev.Data, &re); err != nil {
					t.Fatalf("unmarshal blocked event: %v", err)
				}
				blocked = append(blocked, re.Reason)
			}
		}
		if !slices.Equal(blocked, wantSeq) {
			t.Fatalf("blocked events = %q, want %q", blocked, wantSeq)
		}
	})
}
