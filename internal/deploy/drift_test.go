package deploy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"kedgr/internal/manifest"
)

const driftImage = "docker.io/example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// driftDesired is the spec of a role at a release: two replicas, two variables.
func driftDesired(t *testing.T, role manifest.Role) json.RawMessage {
	t.Helper()
	spec, err := serviceSpec("test", "proj", "api", "web", (&manifest.Manifest{Project: "proj"}).ServiceName("test", "api", "web"), "op-deploy", "net", driftImage, func(v string) string { return (&manifest.Manifest{Project: "proj"}).VolumeName("test", v) }, []string{"DATABASE_URL=postgres://secret", "MODE=fast"}, role, manifest.Anywhere{}, "start-first", "10s", nil, "json-file")
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func driftRole() manifest.Role {
	two := 2
	return manifest.Role{Replicas: &two, Health: &manifest.Health{Test: []string{"CMD", "true"}}}
}

// edited is the service as a person changed it with Docker: edit gets the decoded spec and its container spec.
func edited(t *testing.T, spec json.RawMessage, edit func(spec, container map[string]any)) json.RawMessage {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(spec, &v); err != nil {
		t.Fatal(err)
	}
	task := v["TaskTemplate"].(map[string]any)
	edit(v, task["ContainerSpec"].(map[string]any))
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRoleDriftIsEmptyForTheSpecTheReleaseProduces(t *testing.T) {
	want := driftDesired(t, driftRole())
	// Docker stores the spec with its own defaults, and every restart sets another operation label and the counter.
	live := withDockerDefaults(storedAsDocker(edited(t, want, func(spec, container map[string]any) {
		spec["Labels"].(map[string]any)["kedgr.operation"] = "op-restart"
		container["Labels"].(map[string]any)["kedgr.operation"] = "op-restart"
		spec["TaskTemplate"].(map[string]any)["ForceUpdate"] = 3
	})))
	lines, scaled := roleDrift("api/web", live, want, false)
	if len(lines) != 0 || scaled != "" {
		t.Fatalf("lines %q scaled %q", lines, scaled)
	}
}

func TestRoleDriftOfTheUpdateConfig(t *testing.T) {
	want := driftDesired(t, driftRole())
	t.Run("failure action ignored", func(t *testing.T) {
		live := edited(t, want, func(spec, _ map[string]any) {
			uc := spec["UpdateConfig"].(map[string]any)
			if uc["FailureAction"] == "pause" {
				uc["FailureAction"] = "continue"
			} else {
				uc["FailureAction"] = "pause"
			}
		})
		lines, scaled := roleDrift("api/web", live, want, false)
		if len(lines) != 0 || scaled != "" {
			t.Fatalf("lines %q scaled %q", lines, scaled)
		}
	})
	withDelay := func(d time.Duration) json.RawMessage {
		return edited(t, want, func(spec, _ map[string]any) { spec["UpdateConfig"].(map[string]any)["Delay"] = d })
	}
	t.Run("a service released before Kedgr sent a delay", func(t *testing.T) {
		if lines, _ := roleDrift("api/web", want, withDelay(time.Second), false); len(lines) != 0 {
			t.Fatalf("lines %q, want none", lines)
		}
	})
	t.Run("a delay set by hand", func(t *testing.T) {
		for _, release := range []json.RawMessage{want, withDelay(time.Second)} {
			if lines, _ := roleDrift("api/web", withDelay(time.Minute), release, false); len(lines) != 1 || !strings.Contains(lines[0], "UpdateConfig.Delay") {
				t.Errorf("lines %q, want one UpdateConfig.Delay line", lines)
			}
		}
	})
	t.Run("other update config fields stay compared", func(t *testing.T) {
		parallel := edited(t, want, func(spec, _ map[string]any) {
			spec["UpdateConfig"].(map[string]any)["Parallelism"] = 2
		})
		lines, scaled := roleDrift("api/web", parallel, want, false)
		if len(lines) != 1 || !strings.Contains(lines[0], "UpdateConfig.Parallelism") || scaled != "" {
			t.Fatalf("lines %q scaled %q, want one UpdateConfig.Parallelism line", lines, scaled)
		}
	})
}

func TestRoleDriftNamesAReplicaCountChangedByHand(t *testing.T) {
	want := driftDesired(t, driftRole())
	live := edited(t, want, func(spec, _ map[string]any) {
		spec["Mode"] = map[string]any{"Replicated": map[string]any{"Replicas": 3}}
	})
	lines, scaled := roleDrift("api/web", live, want, false)
	if !reflect.DeepEqual(lines, []string{"api/web: replicas 3, release says 2"}) || scaled != "" {
		t.Fatalf("lines %q scaled %q", lines, scaled)
	}
}

func TestRoleDriftNamesAnEnvironmentVariableWithoutItsValue(t *testing.T) {
	want := driftDesired(t, driftRole())
	live := edited(t, want, func(_, container map[string]any) {
		container["Env"] = []any{"DATABASE_URL=postgres://other-secret", "MODE=fast", "EXTRA=hand-value"}
	})
	lines, _ := roleDrift("api/web", live, want, false)
	got := strings.Join(lines, "\n")
	if got != "api/web: env DATABASE_URL, EXTRA differ" {
		t.Fatalf("lines %q", lines)
	}
	for _, secret := range []string{"secret", "hand-value", "fast"} {
		if strings.Contains(got, secret) {
			t.Fatalf("a value is shown: %q", lines)
		}
	}
}

func TestRoleDriftNamesAUserAddedByHandAndOneTheReleaseSets(t *testing.T) {
	want := driftDesired(t, driftRole())
	live := edited(t, want, func(_, container map[string]any) { container["User"] = "1000" })
	lines, _ := roleDrift("api/web", live, want, false)
	if !reflect.DeepEqual(lines, []string{`api/web: user "1000", release says none`}) {
		t.Fatalf("lines %q", lines)
	}
	role := driftRole()
	role.User = "1000"
	lines, _ = roleDrift("api/web", want, driftDesired(t, role), false)
	if !reflect.DeepEqual(lines, []string{`api/web: user none, release says "1000"`}) {
		t.Fatalf("lines %q", lines)
	}
}

func TestRoleDriftShowsAnImageByItsDigest(t *testing.T) {
	want := driftDesired(t, driftRole())
	live := edited(t, want, func(_, container map[string]any) {
		container["Image"] = "docker.io/example/web:v2@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	})
	lines, _ := roleDrift("api/web", live, want, false)
	line := "api/web: image docker.io/example/web:v2@sha256:bbbbbbbbbbbb…, release says docker.io/example/web@sha256:aaaaaaaaaaaa…"
	if !reflect.DeepEqual(lines, []string{line}) {
		t.Fatalf("lines %q", lines)
	}
}

func TestRoleDriftReportsAScaledRoleAsScaled(t *testing.T) {
	want := driftDesired(t, driftRole())
	live := edited(t, want, func(spec, _ map[string]any) {
		spec["Mode"] = map[string]any{"Replicated": map[string]any{"Replicas": 3}}
	})
	lines, scaled := roleDrift("api/web", live, want, true)
	if len(lines) != 0 || scaled != "api/web: scaled to 3 with kedgr scale" {
		t.Fatalf("lines %q scaled %q", lines, scaled)
	}
	// Scaling explains the replica count only. A change of anything else is still drift.
	live = edited(t, live, func(_, container map[string]any) { container["User"] = "1000" })
	lines, scaled = roleDrift("api/web", live, want, true)
	if !reflect.DeepEqual(lines, []string{`api/web: user "1000", release says none`}) || scaled == "" {
		t.Fatalf("lines %q scaled %q", lines, scaled)
	}
}

func TestRoleDriftIgnoresAScaleThatLeftTheReleaseCount(t *testing.T) {
	want := driftDesired(t, driftRole())
	lines, scaled := roleDrift("api/web", want, want, true)
	if len(lines) != 0 || scaled != "" {
		t.Fatalf("lines %q scaled %q", lines, scaled)
	}
}

func TestRoleDriftComparesPinnedImagesByRepositoryAndDigest(t *testing.T) {
	want := driftDesired(t, driftRole())
	for _, tc := range []struct {
		name      string
		liveImage string
		wantDrift bool
	}{
		{
			name:      "tagged live matches tagless release",
			liveImage: "docker.io/example/web:v1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			wantDrift: false,
		},
		{
			name:      "short repo with tag matches normalized release",
			liveImage: "example/web:v1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			wantDrift: false,
		},
		{
			name:      "different digest reports drift",
			liveImage: "docker.io/example/web:v1@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			wantDrift: true,
		},
		{
			name:      "same digest different repository reports drift",
			liveImage: "docker.io/example/other:v1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			wantDrift: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := edited(t, want, func(_, container map[string]any) {
				container["Image"] = tc.liveImage
			})
			lines, scaled := roleDrift("api/web", live, want, false)
			if scaled != "" {
				t.Fatalf("unexpected scaled %q", scaled)
			}
			if tc.wantDrift {
				if len(lines) != 1 || !strings.HasPrefix(lines[0], "api/web: image ") {
					t.Fatalf("lines %q, want one image drift line", lines)
				}
			} else if len(lines) != 0 {
				t.Fatalf("lines %q, want no drift for %q", lines, tc.liveImage)
			}
		})
	}
}
