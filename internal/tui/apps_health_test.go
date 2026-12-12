package tui

import (
	"strings"
	"testing"

	"kedgr/internal/api"
)

func TestReplicaHealthTable(t *testing.T) {
	tests := []struct {
		name string
		r    api.Replica
		want health
	}{
		{"check healthy", api.Replica{Health: "healthy", State: "exited"}, healthOK},
		{"check starting", api.Replica{Health: "starting", State: "running"}, healthStarting},
		{"check unhealthy", api.Replica{Health: "unhealthy", State: "running"}, healthBad},
		{"running none", api.Replica{State: "running", Health: "none"}, healthNone},
		{"running unknown", api.Replica{State: "running", Health: "unknown"}, healthNone},
		{"running empty health", api.Replica{State: "running", Health: ""}, healthNone},
		{"empty state none", api.Replica{State: "", Health: "none"}, healthNone},
		{"empty state unknown", api.Replica{State: "", Health: "unknown"}, healthNone},
		{"empty state empty health", api.Replica{State: "", Health: ""}, healthNone},
		{"state starting", api.Replica{State: "starting", Health: "none"}, healthStarting},
		{"state preparing", api.Replica{State: "preparing", Health: "unknown"}, healthStarting},
		{"state assigned", api.Replica{State: "assigned"}, healthStarting},
		{"state accepted", api.Replica{State: "accepted"}, healthStarting},
		{"state pending", api.Replica{State: "pending"}, healthStarting},
		{"state new", api.Replica{State: "new"}, healthStarting},
		{"state allocated", api.Replica{State: "allocated"}, healthStarting},
		{"state ready", api.Replica{State: "ready"}, healthStarting},
		{"state created", api.Replica{State: "created"}, healthStarting},
		{"state restarting", api.Replica{State: "restarting", Health: "none"}, healthStarting},
		{"state exited", api.Replica{State: "exited", Health: "none"}, healthBad},
		{"state failed", api.Replica{State: "failed"}, healthBad},
		{"state dead", api.Replica{State: "dead"}, healthBad},
	}
	for _, tt := range tests {
		if got := replicaHealth(tt.r); got != tt.want {
			t.Errorf("%s: replicaHealth(%+v) = %v, want %v", tt.name, tt.r, got, tt.want)
		}
	}
}

func makeReplicas(healths ...string) []api.Replica {
	out := make([]api.Replica, len(healths))
	for i, h := range healths {
		out[i] = api.Replica{State: "running", Health: h}
	}
	return out
}

func TestHealthTextCountsReplicasInTheWorstState(t *testing.T) {
	twelve := make([]api.Replica, 0, 12)
	for range 10 {
		twelve = append(twelve, api.Replica{State: "running", Health: "unhealthy"})
	}
	for range 2 {
		twelve = append(twelve, api.Replica{State: "running", Health: "healthy"})
	}

	tests := []struct {
		name string
		app  api.App
		want string
	}{
		{
			name: "3 healthy",
			app:  api.App{Roles: []api.Role{{Name: "web", Desired: u64(3), Running: 3, Replicas: makeReplicas("healthy", "healthy", "healthy")}}},
			want: "● 3/3 healthy",
		},
		{
			name: "one role with one healthy and one unhealthy",
			app:  api.App{Roles: []api.Role{{Name: "web", Running: 2, Replicas: makeReplicas("healthy", "unhealthy")}}},
			want: "✖ 1/2 unhealthy",
		},
		{
			name: "2 healthy and 1 unhealthy",
			app:  api.App{Roles: []api.Role{{Name: "web", Desired: u64(3), Running: 3, Replicas: makeReplicas("healthy", "healthy", "unhealthy")}}},
			want: "✖ 1/3 unhealthy",
		},
		{
			name: "1 healthy",
			app:  api.App{Roles: []api.Role{{Name: "web", Desired: u64(1), Running: 1, Replicas: makeReplicas("healthy")}}},
			want: "● healthy",
		},
		{
			name: "2 with no check",
			app:  api.App{Roles: []api.Role{{Name: "db", Running: 2, Replicas: makeReplicas("none", "none")}}},
			want: "○ none",
		},
		{
			name: "2 healthy and 1 with no check",
			app:  api.App{Roles: []api.Role{{Name: "web", Running: 3, Replicas: makeReplicas("healthy", "healthy", "none")}}},
			want: "● 2/3 healthy",
		},
		{
			name: "desired 3 running 0 no replicas",
			app:  api.App{Roles: []api.Role{{Name: "web", Desired: u64(3), Running: 0}}},
			want: "✖ unhealthy",
		},
		{
			name: "desired 3 running 2 both healthy",
			app:  api.App{Roles: []api.Role{{Name: "web", Desired: u64(3), Running: 2, Replicas: makeReplicas("healthy", "healthy")}}},
			want: "◐ starting",
		},
		{
			name: "two roles 2 healthy 1 starting",
			app: api.App{Roles: []api.Role{
				{Name: "web", Desired: u64(2), Running: 2, Replicas: makeReplicas("healthy", "healthy")},
				{Name: "worker", Desired: u64(1), Running: 1, Replicas: makeReplicas("starting")},
			}},
			want: "◐ 1/3 starting",
		},
		{
			name: "12 replicas with 10 unhealthy",
			app:  api.App{Roles: []api.Role{{Name: "web", Desired: u64(12), Running: 12, Replicas: twelve}}},
			want: "✖ 10/12 unhealthy",
		},
	}
	for _, tt := range tests {
		if got := summarize(tt.app, testNow).healthText(); got != tt.want {
			t.Errorf("%s: healthText() = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func appWithTenOfTwelveUnhealthy(key string) api.App {
	reps := make([]api.Replica, 0, 12)
	for range 10 {
		reps = append(reps, api.Replica{State: "running", Health: "unhealthy", Image: "web:v1"})
	}
	for range 2 {
		reps = append(reps, api.Replica{State: "running", Health: "healthy", Image: "web:v1"})
	}
	return api.App{
		Managed:    boolp(true),
		AppKey:     key,
		DockerName: "demo-prod-" + key + "-web",
		Ref:        api.AppRef{Kind: "image", Name: key},
		Roles:      []api.Role{{Name: "web", Desired: u64(12), Running: 12, Replicas: reps}},
	}
}

func TestAppsHealthCellFitsTheReplicaCount(t *testing.T) {
	app := appWithTenOfTwelveUnhealthy("api")
	for _, sz := range []struct{ w, h int }{{120, 40}, {80, 24}} {
		m := newTestModel(t, sz.w, sz.h)
		send(m, appsMsg{apps: []api.App{app}})
		screen := plain(m)
		if !strings.Contains(screen, "✖ 10/12 unhealthy") {
			t.Errorf("%dx%d: health count truncated:\n%s", sz.w, sz.h, screen)
		}
		borderIntact(t, "apps health count", screen, sz.w, sz.h)
	}
}

func TestAppsKeyKeepsItsCellsBesideAReplicaCount(t *testing.T) {
	const key = "newly-refreshed-managed-app"
	app := appWithTenOfTwelveUnhealthy(key)
	m := newTestModel(t, 120, 40)
	send(m, appsMsg{apps: []api.App{app}})
	screen := plain(m)
	if !strings.Contains(screen, key) {
		t.Errorf("27-character key was cut:\n%s", screen)
	}
	if !strings.Contains(screen, "✖ 10/12 ") {
		t.Errorf("health count missing:\n%s", screen)
	}
	borderIntact(t, "long key beside count", screen, 120, 40)
}

func TestLogsPickerShowsTheReplicaCount(t *testing.T) {
	m := loadedModel(t, 120, 40)
	keys(m, "2")
	screen := plain(m)
	for _, want := range []string{
		"image · 2/2 · ● 2/2 healthy",
		"compose · 2/2 · ✖ 1/2 unhealthy",
	} {
		if !strings.Contains(screen, want) {
			t.Errorf("logs picker missing %q:\n%s", want, screen)
		}
	}
}
