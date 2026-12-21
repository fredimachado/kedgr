package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/setup"
)

func TestMigrateAdmissionReportsAllPlacementReasons(t *testing.T) {
	h := newMoveHarness(t)
	h.src.row.PinsChecked = true
	h.src.row.Apps = []api.HandoffAppStatus{
		{
			Name:      "web",
			Release:   3,
			Startable: true,
			Servers:   []string{"b", "old1", "old2"},
			Labels: []api.HandoffPlacementLabels{
				{Role: "api", Labels: map[string]string{"zone": "eu", "tier": "api", "env": "prod"}},
			},
		},
		{
			Name:      "db",
			Release:   4,
			Startable: true,
			Servers:   []string{"b"},
			Labels: []api.HandoffPlacementLabels{
				{Role: "worker", Labels: map[string]string{"rack": "r1", "tier": "db"}},
			},
		},
		{
			Name:      manifest.ConnectorAppName,
			Release:   7,
			Startable: true,
			Servers:   []string{"old-edge"},
			Labels: []api.HandoffPlacementLabels{
				{Labels: map[string]string{"tier": "edge"}},
			},
		},
	}
	h.srv.server = "b"
	h.srv.labels = map[string]string{"env": "PROD", "rack": "r1"}

	m := h.newRun(false, false)
	if m.run(context.Background()) {
		t.Fatal("run succeeded despite multiple placement mismatches")
	}
	last := h.steps[len(h.steps)-1]
	if last.Step != "decide" || last.Detail != migratePlacementMismatch || m.stoppedAt != "decide" {
		t.Fatalf("steps = %+v, stoppedAt = %q, want decide / %q", h.steps, m.stoppedAt, migratePlacementMismatch)
	}

	wantLines := []string{
		"app web: its placement names servers old1, old2, but the new server's agent is named b: deploy the app without placement.server before the move",
		"app web role api: its placement needs labels tier=api, zone=eu, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move",
		"app db role worker: its placement needs labels tier=db, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move",
		"app ingress: its placement names server old-edge, but the new server's agent is named b: remove ingress.cloudflare.placement.server and run kedgr ingress apply before the move",
		"app ingress: its placement needs labels tier=edge, which the new server's node lacks: label the new server's node with docker node update --label-add, or remove ingress.cloudflare.placement.labels and run kedgr ingress apply, before the move",
	}
	if !slices.Equal(m.lines, wantLines) {
		t.Fatalf("lines =\n%s\nwant:\n%s", strings.Join(m.lines, "\n"), strings.Join(wantLines, "\n"))
	}
	if slices.Contains(h.srv.calls, "volumes") {
		t.Fatalf("calls = %q, must not probe volumes after placement refusal", h.srv.calls)
	}
	if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 || !h.src.running["web"] || !h.src.running["db"] {
		t.Fatalf("requests src=%q dst=%q, source running=%v", posts(h.src), posts(h.dst), h.src.running)
	}
}

func TestMigrateAdmissionKeepsProbeOrder(t *testing.T) {
	t.Run("no requirements skips name and label probes", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.srv.serverErr = errors.New("must not probe server name")
		h.srv.labelsErr = errors.New("must not probe labels")
		m := h.newRun(false, true)
		if !m.run(context.Background()) {
			t.Fatalf("dry run failed: %s %v", h.stepLine(), m.lines)
		}
		if slices.Contains(h.srv.calls, "server_name") || slices.Contains(h.srv.calls, "node_labels") {
			t.Fatalf("calls = %q, must not probe server_name or node_labels", h.srv.calls)
		}
	})

	t.Run("pins only probes server name but not node labels", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Servers = []string{"b"}
		h.srv.server = "b"
		h.srv.labelsErr = errors.New("must not probe labels")
		m := h.newRun(false, true)
		if !m.run(context.Background()) {
			t.Fatalf("dry run failed: %s %v", h.stepLine(), m.lines)
		}
		if !slices.Contains(h.srv.calls, "server_name") || slices.Contains(h.srv.calls, "node_labels") {
			t.Fatalf("calls = %q, want server_name without node_labels", h.srv.calls)
		}
	})

	t.Run("labels only probes name then labels and keeps probed map immutable", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api", "kedgr.server": "b"}}}
		h.srv.server = "b"
		h.srv.labels = map[string]string{"tier": "API", "kedgr.server": "stale-from-node"}
		before := maps.Clone(h.srv.labels)

		m := h.newRun(false, true)
		if !m.run(context.Background()) {
			t.Fatalf("dry run failed: %s %v", h.stepLine(), m.lines)
		}
		nameIdx := slices.Index(h.srv.calls, "server_name")
		lblIdx := slices.Index(h.srv.calls, "node_labels")
		volIdx := slices.Index(h.srv.calls, "volumes")
		if nameIdx < 0 || lblIdx < 0 || volIdx < 0 || nameIdx >= lblIdx || lblIdx >= volIdx {
			t.Fatalf("call order = %q, want server_name < node_labels < volumes", h.srv.calls)
		}
		if !maps.Equal(h.srv.labels, before) {
			t.Fatalf("probed labels map mutated: got %v, want %v", h.srv.labels, before)
		}
	})

	t.Run("both pins and labels pass in order and skip volume probe on failure", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Servers = []string{"b"}
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.server = "b"
		h.srv.labels = map[string]string{"tier": "wrong"}
		h.srv.volumesErr = errors.New("must not probe volumes")
		m := h.newRun(false, false)
		if m.run(context.Background()) {
			t.Fatal("run succeeded despite label mismatch")
		}
		if m.stoppedAt != "decide" || slices.Contains(h.srv.calls, "volumes") {
			t.Fatalf("stoppedAt=%q calls=%q, must stop at decide before volumes", m.stoppedAt, h.srv.calls)
		}
	})

	t.Run("stopped daemon on dry run notes unchecked labels and checks pins", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Servers = []string{"b"}
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.server = "b"
		h.srv.labelsErr = setup.ErrLabelsDockerStopped
		m := h.newRun(false, true)
		if !m.run(context.Background()) {
			t.Fatalf("dry run failed: %s %v", h.stepLine(), m.lines)
		}
		want := setup.ErrLabelsDockerStopped.Error() + migrateVolumesLater
		if !slices.Contains(m.lines, want) {
			t.Fatalf("lines = %q, want %q", m.lines, want)
		}
	})

	t.Run("failed name probe stops before labels and volumes", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.serverErr = errors.New("hostname read failed")
		m := h.newRun(false, false)
		if m.run(context.Background()) {
			t.Fatal("run succeeded despite name probe error")
		}
		if m.stoppedAt != "decide" || slices.Contains(h.srv.calls, "node_labels") || slices.Contains(h.srv.calls, "volumes") {
			t.Fatalf("stoppedAt=%q calls=%q", m.stoppedAt, h.srv.calls)
		}
	})

	t.Run("failed label probe stops before volumes", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.PinsChecked = true
		h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
		h.srv.server = "b"
		h.srv.labelsErr = errors.New("label probe failed")
		m := h.newRun(false, false)
		if m.run(context.Background()) {
			t.Fatal("run succeeded despite label probe error")
		}
		if m.stoppedAt != "decide" || slices.Contains(h.srv.calls, "volumes") {
			t.Fatalf("stoppedAt=%q calls=%q", m.stoppedAt, h.srv.calls)
		}
	})
}

func TestMigrateAdmissionChecksOnlyDiscardedVolumes(t *testing.T) {
	t.Run("parked target with mixed claimed, relabelled, unclaimed and unlabelled volumes", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.Volumes = []api.HandoffVolumeStatus{
			{Name: "absent", Movable: true},
			{Name: "claimed", Movable: true},
			{Name: "unclaimed", Movable: true},
			{Name: "relabelled", Movable: true},
			{Name: "unlabelled", Movable: true},
		}
		h.dst.absent = false
		h.dst.row = api.HandoffStatus{
			Phase: "parked", Side: "target", Attempt: otherAttempt, From: h.src.addr(), To: h.dst.addr(),
			Volumes: []api.HandoffVolumeStatus{
				{Name: "claimed", Movable: true, Status: "done"},
				{Name: "relabelled", Movable: true, Status: "done"},
				{Name: "unlabelled", Movable: true, Status: "importing"},
			},
		}
		h.srv.held = map[string]string{
			"claimed":    otherAttempt,
			"unclaimed":  otherAttempt,
			"relabelled": moveAttempt,
			"unlabelled": "",
		}
		m := h.newRun(false, false)
		if m.run(context.Background()) {
			t.Fatal("run succeeded despite blocked destination volumes")
		}
		if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != migrateVolumeInTheWay || m.stoppedAt != "decide" {
			t.Fatalf("steps = %+v, stoppedAt = %q", h.steps, m.stoppedAt)
		}
		wantLines := []string{
			"volume unclaimed" + migrateForeignVolume,
			"volume relabelled" + migrateForeignVolume,
			"volume unlabelled" + migrateForeignVolume,
		}
		if !slices.Equal(m.lines, wantLines) {
			t.Fatalf("lines = %q, want %q", m.lines, wantLines)
		}
		if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 {
			t.Fatalf("requests src=%q dst=%q, must neither discard nor park", posts(h.src), posts(h.dst))
		}
	})

	t.Run("unlabelled held volume without any discard claim is refused", func(t *testing.T) {
		h := newMoveHarness(t)
		h.src.row.Volumes = []api.HandoffVolumeStatus{
			{Name: "v1", Movable: true},
			{Name: "v2", Movable: true},
		}
		h.srv.held = map[string]string{"v1": "", "v2": ""}
		m := h.newRun(false, true)
		if m.run(context.Background()) {
			t.Fatal("dry run succeeded despite unlabelled held volumes")
		}
		wantLines := []string{
			"volume v1" + migrateForeignVolume,
			"volume v2" + migrateForeignVolume,
		}
		if m.stoppedAt != "decide" || !slices.Equal(m.lines, wantLines) {
			t.Fatalf("stoppedAt=%q lines=%q, want %q", m.stoppedAt, m.lines, wantLines)
		}
	})
}

func TestMigrateAdmissionRejectsInvalidLabels(t *testing.T) {
	v129 := strings.Repeat("a", 129)
	const (
		wantRoleLine = "app web role api: its placement needs labels that the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move"
		wantConnLine = "app ingress: its placement needs labels that the new server's node lacks: label the new server's node with docker node update --label-add, or remove ingress.cloudflare.placement.labels and run kedgr ingress apply, before the move"
	)

	for _, tc := range []struct {
		name      string
		connector bool
		req       map[string]string
		have      map[string]string
		forbidden string
	}{
		{
			name:      "leading whitespace against trimmed observed value",
			req:       map[string]string{"tier": " api"},
			have:      map[string]string{"tier": "api"},
			forbidden: "tier=",
		},
		{
			name:      "leading whitespace against identical observed value",
			req:       map[string]string{"tier": " api"},
			have:      map[string]string{"tier": " api"},
			forbidden: "tier=",
		},
		{
			name:      "trailing whitespace against trimmed observed value",
			req:       map[string]string{"tier": "api "},
			have:      map[string]string{"tier": "api"},
			forbidden: "api ",
		},
		{
			name:      "trailing whitespace against identical observed value",
			req:       map[string]string{"tier": "api "},
			have:      map[string]string{"tier": "api "},
			forbidden: "api ",
		},
		{
			name:      "zero-length required value against identical observed value",
			req:       map[string]string{"tier": ""},
			have:      map[string]string{"tier": ""},
			forbidden: "tier=",
		},
		{
			name:      "129-char required value against identical observed value",
			req:       map[string]string{"tier": v129},
			have:      map[string]string{"tier": v129},
			forbidden: v129,
		},
		{
			name:      "connector invalid trailing whitespace against identical observed value",
			connector: true,
			req:       map[string]string{"tier": "edge "},
			have:      map[string]string{"tier": "edge "},
			forbidden: "edge ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMoveHarness(t)
			h.src.row.PinsChecked = true
			wantLine := wantRoleLine
			if tc.connector {
				h.src.row.Apps = []api.HandoffAppStatus{{
					Name:      manifest.ConnectorAppName,
					Release:   7,
					Startable: true,
					Labels:    []api.HandoffPlacementLabels{{Labels: tc.req}},
				}}
				wantLine = wantConnLine
			} else {
				h.src.row.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: tc.req}}
			}
			h.srv.server = "b"
			h.srv.labels = maps.Clone(tc.have)

			m := h.newRun(false, false)
			if m.run(context.Background()) {
				t.Fatalf("run unexpectedly admitted invalid label requirement %v against %v", tc.req, tc.have)
			}
			if last := h.steps[len(h.steps)-1]; last.Step != "decide" || last.Detail != migratePlacementMismatch || m.stoppedAt != "decide" {
				t.Fatalf("steps = %+v, stoppedAt = %q", h.steps, m.stoppedAt)
			}
			if !slices.Equal(m.lines, []string{wantLine}) {
				t.Fatalf("lines = %q, want %q", m.lines, []string{wantLine})
			}
			if tc.forbidden != "" && strings.Contains(m.lines[0], tc.forbidden) {
				t.Fatalf("line leaked rejected value %q: %q", tc.forbidden, m.lines[0])
			}
			if len(posts(h.src)) != 0 || len(posts(h.dst)) != 0 {
				t.Fatalf("requests src=%q dst=%q", posts(h.src), posts(h.dst))
			}
		})
	}
}

type migrateProbeServer struct {
	*setupServer
	labelsStdout string
	labelsCode   int
	heldVolumes  map[string]string
}

func (s *migrateProbeServer) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	if strings.HasPrefix(script, "# read node labels\n") && (s.labelsStdout != "" || s.labelsCode != 0) {
		s.scripts = append(s.scripts, script)
		return setup.Result{Stdout: []byte(s.labelsStdout), Code: s.labelsCode}, nil
	}
	if strings.HasPrefix(script, "# read move volumes\n") && len(s.heldVolumes) > 0 {
		s.scripts = append(s.scripts, script)
		_, call, _ := strings.Cut(script, " agent handoff-volumes ")
		words := strings.Fields(strings.TrimSpace(call))
		var vs []setup.HeldVolume
		for _, w := range words[min(1, len(words)):] {
			name := strings.Trim(w, "'")
			if att, ok := s.heldVolumes[name]; ok {
				vs = append(vs, setup.HeldVolume{Name: name, Held: true, Attempt: att})
			} else {
				vs = append(vs, setup.HeldVolume{Name: name})
			}
		}
		line, err := setup.EncodeHeldVolumes(vs)
		if err != nil {
			return setup.Result{Code: 1}, nil
		}
		return setup.Result{Stdout: line}, nil
	}
	return s.setupServer.Run(ctx, script, stdin)
}

func TestMigrateCommandPlacementOutput(t *testing.T) {
	provisionMarkers := []string{"cat > /usr/local/bin/kedgr.new", "docker swarm init", "docker network create", "useradd"}
	installMarkers := []string{"# key copy", "systemctl restart", "systemctl enable"}

	for _, tc := range []struct {
		name         string
		mutateRow    func(*api.HandoffStatus)
		labelsStdout string
		labelsCode   int
		heldVolumes  map[string]string
		wantDetail   string
		wantDryMsgs  []string
		wantRealMsgs []string
		forbidInOut  []string
		wantDryCode  int
	}{
		{
			name: "mismatched pin",
			mutateRow: func(r *api.HandoffStatus) {
				r.PinsChecked = true
				r.Apps[0].Servers = []string{"old-box"}
			},
			wantDetail: migratePlacementMismatch,
			wantDryMsgs: []string{
				"app web: its placement names server old-box, but the new server's agent is named target-host: deploy the app without placement.server before the move",
			},
			wantRealMsgs: []string{
				"app web: its placement names server old-box, but the new server's agent is named target-host: deploy the app without placement.server before the move",
			},
			wantDryCode: 1,
		},
		{
			name: "missing labels",
			mutateRow: func(r *api.HandoffStatus) {
				r.PinsChecked = true
				r.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api", "zone": "eu"}}}
			},
			labelsStdout: "{}\n",
			wantDetail:   migratePlacementMismatch,
			wantDryMsgs: []string{
				"app web role api: its placement needs labels tier=api, zone=eu, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move",
			},
			wantRealMsgs: []string{
				"app web role api: its placement needs labels tier=api, zone=eu, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move",
			},
			wantDryCode: 1,
		},
		{
			name: "unsupported label value fallback",
			mutateRow: func(r *api.HandoffStatus) {
				r.PinsChecked = true
				r.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api "}}}
			},
			labelsStdout: `{"tier":"api"}` + "\n",
			wantDetail:   migratePlacementMismatch,
			wantDryMsgs: []string{
				"app web role api: its placement needs labels that the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move",
			},
			wantRealMsgs: []string{
				"app web role api: its placement needs labels that the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move",
			},
			forbidInOut: []string{"api ", "tier="},
			wantDryCode: 1,
		},
		{
			name: "foreign volume",
			mutateRow: func(r *api.HandoffStatus) {
				r.PinsChecked = true
			},
			heldVolumes:  map[string]string{"shop-dev-data": ""},
			wantDetail:   migrateVolumeInTheWay,
			wantDryMsgs:  []string{"volume shop-dev-data" + migrateForeignVolume},
			wantRealMsgs: []string{"volume shop-dev-data" + migrateForeignVolume},
			wantDryCode:  1,
		},
		{
			name: "unavailable label probe",
			mutateRow: func(r *api.HandoffStatus) {
				r.PinsChecked = true
				r.Apps[0].Labels = []api.HandoffPlacementLabels{{Role: "api", Labels: map[string]string{"tier": "api"}}}
			},
			labelsStdout: "docker-stopped\n",
			wantDetail:   setup.ErrLabelsDockerStopped.Error(),
			wantDryMsgs:  []string{setup.ErrLabelsDockerStopped.Error() + migrateVolumesLater},
			wantRealMsgs: nil,
			wantDryCode:  0,
		},
	} {
		for _, dry := range []bool{true, false} {
			for _, asJSON := range []bool{false, true} {
				mode := map[bool]string{true: "dry", false: "real"}[dry] + "-" + map[bool]string{true: "json", false: "text"}[asJSON]
				t.Run(tc.name+"/"+mode, func(t *testing.T) {
					row := movingRow()
					tc.mutateRow(&row)
					src, baseSrv, cfg := migrateCommandFixture(t, row)
					src.running = map[string]bool{"web": true, "db": true}
					binBytes, err := os.ReadFile(setupBuild().Path)
					if err != nil {
						t.Fatalf("read test CLI binary: %v", err)
					}
					binSum := sha256.Sum256(binBytes)
					binHash12 := hex.EncodeToString(binSum[:])[:12]
					wrapped := &migrateProbeServer{
						setupServer:  baseSrv,
						labelsStdout: tc.labelsStdout,
						labelsCode:   tc.labelsCode,
						heldVolumes:  tc.heldVolumes,
					}
					savedRunner := newSetupRunner
					newSetupRunner = func(host string, local bool) (setup.Runner, error) {
						if host != "op@c" || local {
							t.Errorf("newSetupRunner(%q, local=%v), want host %q in remote mode", host, local, "op@c")
							return nil, fmt.Errorf("unexpected runner selection %q (local=%v)", host, local)
						}
						return wrapped, nil
					}
					t.Cleanup(func() { newSetupRunner = savedRunner })

					args := []string{"-e", "dev", "--host", "op@c", "--listen", "172.31.250.10:7710", "--config", cfg, "--manifest-dir", t.TempDir()}
					if dry {
						args = append(args, "--dry-run")
					}
					if asJSON {
						args = append(args, "--json")
					}
					code, out, errs := runMigrateCmd(args...)

					// Secret canary and forbidden invalid label values must never appear in stdout or stderr.
					if strings.Contains(out, "secret-token") || strings.Contains(errs, "secret-token") {
						t.Fatalf("secret canary leaked in stdout=%q stderr=%q", out, errs)
					}
					for _, bad := range tc.forbidInOut {
						if strings.Contains(out, bad) || strings.Contains(errs, bad) {
							t.Fatalf("rejected value %q leaked in stdout=%q stderr=%q", bad, out, errs)
						}
					}

					wantCode := 1
					wantMsgs := tc.wantRealMsgs
					if dry {
						wantCode = tc.wantDryCode
						wantMsgs = tc.wantDryMsgs
					}
					if code != wantCode {
						t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, wantCode, out, errs)
					}

					if asJSON {
						var report migrateReport
						if err := json.Unmarshal([]byte(out), &report); err != nil {
							t.Fatalf("unmarshal json: %v\nstdout:\n%s", err, out)
						}
						if wantCode == 1 {
							last := report.Steps[len(report.Steps)-1]
							if last.Step != "decide" || last.Detail != tc.wantDetail || report.StoppedAt != "decide" || report.OK {
								t.Fatalf("json report steps=%+v stopped_at=%q ok=%v, want decide/%q/false", report.Steps, report.StoppedAt, report.OK, tc.wantDetail)
							}
						} else if !report.OK || report.StoppedAt != "" {
							t.Fatalf("json report ok=%v stopped_at=%q, want true/empty", report.OK, report.StoppedAt)
						}
						if !slices.Equal(report.Messages, wantMsgs) {
							t.Fatalf("json messages = %q, want exact %q", report.Messages, wantMsgs)
						}
					} else {
						wantText := expectedMigrateText(dry, wantCode, tc.wantDetail, wantMsgs, binHash12)
						if out != wantText {
							t.Fatalf("text stdout =\n%s\nwant exact:\n%s", out, wantText)
						}
					}

					// In dry mode, no provisioning or install writes may run.
					// In real mode, provisioning is permitted before decide, but install/discard/park must never run on refusal.
					for _, sc := range baseSrv.scripts {
						if dry {
							for _, marker := range provisionMarkers {
								if strings.Contains(sc, marker) {
									t.Fatalf("dry run sent provisioning write %q:\n%s", marker, sc)
								}
							}
						}
						for _, marker := range installMarkers {
							if strings.Contains(sc, marker) {
								t.Fatalf("refused run sent install write %q:\n%s", marker, sc)
							}
						}
					}
					if len(posts(src)) != 0 || !src.running["web"] || !src.running["db"] {
						t.Fatalf("source mutated: posts=%q running=%v", posts(src), src.running)
					}
				})
			}
		}
	}
}

func expectedMigrateText(dry bool, wantCode int, wantDetail string, wantMsgs []string, binHash12 string) string {
	lines := []string{
		"✓ source      no move under way",
		"✓ key_copy    the key copy is on this machine",
		"✓ connect     op@c",
		"✓ check       linux amd64, systemd, 172.31.250.10 assigned",
		"✓ destination  the agent at 172.31.250.10:7710",
		"✓ docker      Docker 29.9.3, running, enabled",
		"✓ swarm       manager",
		"✓ network     custom-x (attachable overlay)",
	}
	if dry {
		lines = append(lines,
			"· user        would create the kedgr user, add it to the docker group",
			"· binary      would install this CLI (v0.0.1-test)",
		)
	} else {
		lines = append(lines,
			"✓ user        created the kedgr user, added it to the docker group",
			"✓ binary      uploaded this CLI (v0.0.1-test), sha256 "+binHash12,
		)
	}
	if wantCode == 1 {
		lines = append(lines,
			"✖ decide      "+wantDetail,
			"move of shop/dev: stopped at decide",
		)
	} else {
		lines = append(lines,
			"✓ decide      next: park",
			"· park        would run",
			"· state       would run",
			"· install     would run",
			"· pull        would run",
			"· volumes     would copy shop-dev-data",
			"· inventory   would run",
			"· retire      would run",
			"· activate    would run",
			"· start       would run",
			"· complete    would run",
			"· cli_config  would run",
			"move of shop/dev: dry run",
			"volumes to copy: shop-dev-data",
			"volumes already copied: none",
			"volume shared stays on the old server: created outside this environment",
		)
	}
	lines = append(lines, wantMsgs...)
	return strings.Join(lines, "\n") + "\n"
}
