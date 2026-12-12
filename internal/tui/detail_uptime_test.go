package tui

import (
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
)

func TestDetailShowsEachReplicasUptime(t *testing.T) {
	app := api.App{
		Managed: boolp(true),
		AppKey:  "api",
		Ref:     api.AppRef{Kind: "image", Name: "api"},
		Roles: []api.Role{{
			Name:    "web",
			Desired: u64(3),
			Running: 3,
			Replicas: []api.Replica{
				{
					ContainerID:  "aaa111111111",
					Image:        "web:v1",
					State:        "running",
					Health:       "healthy",
					RestartCount: intp(2),
					StartedAt:    tptr(testNow.Add(-(3*time.Hour + 12*time.Minute))),
				},
				{
					ContainerID:  "bbb222222222",
					Image:        "web:v1",
					State:        "running",
					Health:       "healthy",
					RestartCount: intp(0),
					StartedAt:    tptr(testNow.Add(30 * time.Second)),
				},
				{
					ContainerID:  "ccc333333333",
					Image:        "web:v1",
					State:        "running",
					Health:       "healthy",
					RestartCount: intp(0),
				},
			},
		}},
	}

	m := newTestModel(t, 120, 40)
	send(m, appsMsg{apps: []api.App{app}})
	keys(m, "enter")
	if m.detail == nil {
		t.Fatal("detail not opened")
	}
	screen := plain(m)
	var line1, line2, line3 string
	for _, line := range strings.Split(screen, "\n") {
		switch {
		case strings.Contains(line, "aaa111111111"):
			line1 = line
		case strings.Contains(line, "bbb222222222"):
			line2 = line
		case strings.Contains(line, "ccc333333333"):
			line3 = line
		}
	}
	if !strings.Contains(line1, "healthy · up 3h · restarts") {
		t.Errorf("replica 1 line = %q, want healthy · up 3h · restarts", line1)
	}
	if !strings.Contains(line2, "up 0s") {
		t.Errorf("replica 2 line = %q, want up 0s", line2)
	}
	if line3 == "" || strings.Contains(line3, "up ") {
		t.Errorf("replica 3 line = %q, want present without 'up '", line3)
	}

	m80 := newTestModel(t, 80, 24)
	send(m80, appsMsg{apps: []api.App{app}})
	keys(m80, "enter")
	borderIntact(t, "detail 80x24", plain(m80), 80, 24)
}

func TestDetail80x24ShowsCompleteShortIDsAndUptime(t *testing.T) {
	m := loadedModel(t, 80, 24)
	keys(m, "enter")
	if m.detail == nil || m.detail.app.Ref.Name != "api" {
		t.Fatal("api detail not opened")
	}
	send(m, historyMsg{app: "api", rows: fixtureHistory()})
	screen := plain(m)
	borderIntact(t, "detail 80x24", screen, 80, 24)
	for _, want := range []string{"aaaaaaaaaaaa", "bbbbbbbbbbbb", "up 3h", "up 12m"} {
		if !strings.Contains(screen, want) {
			t.Errorf("detail at 80x24 lacks %q:\n%s", want, screen)
		}
	}
}
