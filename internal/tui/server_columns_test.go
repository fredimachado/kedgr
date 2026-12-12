package tui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/metrics"

	tea "charm.land/bubbletea/v2"
)

func serverModelWithSample(t *testing.T, w, h int, apps []api.App, sample metrics.Sample) *Model {
	t.Helper()
	m := newTestModel(t, w, h)
	t.Cleanup(m.shutdown)
	if apps != nil {
		send(m, appsMsg{apps: apps})
	}
	keys(m, "3")
	gen := m.server.gen
	send(m, serversMsg{}, dfMsg{dfInfo: fixtureDF(), gen: gen},
		batchMsg{kind: "stats", gen: gen, closed: true, msgs: []tea.Msg{
			streamStateMsg{gen: gen, kind: "stats", state: streamLive},
			statsMsg{gen: gen, sample: sample},
		}},
	)
	return m
}

func basicSample(containers ...metrics.Container) metrics.Sample {
	return metrics.Sample{
		Time: testNow,
		Host: metrics.Host{
			CPUPercent: f64(25), MemoryTotal: u64(4 << 30), MemoryAvailable: u64(2 << 30),
			CPUCount: u64(4), UptimeSeconds: u64(3600),
		},
		Containers:      containers,
		ContainersFresh: true,
	}
}

func countLineMatches(text string, re *regexp.Regexp) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if re.MatchString(line) {
			n++
		}
	}
	return n
}

func TestServerTabShowsUptimeHealthAndRestarts(t *testing.T) {
	apps := []api.App{
		{
			Managed: boolp(true),
			AppKey:  "blog",
			Ref:     api.AppRef{Kind: "compose", Name: "blog"},
			Roles: []api.Role{
				{
					Name:    "web",
					Running: 2,
					Replicas: []api.Replica{
						{ContainerID: "blogweb111111111", State: "running", Health: "unhealthy", RestartCount: intp(3), StartedAt: tptr(testNow.Add(-45 * time.Second))},
						{ContainerID: "blogweb222222222", State: "running", Health: "healthy", RestartCount: intp(0), StartedAt: tptr(testNow.Add(-6 * 24 * time.Hour))},
					},
				},
				{
					Name:    "db",
					Running: 1,
					Replicas: []api.Replica{
						{ContainerID: "blogdb3333333333", State: "running", Health: "none", RestartCount: intp(0), StartedAt: tptr(testNow.Add(-6 * 24 * time.Hour))},
					},
				},
				{
					Name:    "skew",
					Running: 1,
					Replicas: []api.Replica{
						{ContainerID: "blogskew44444444", State: "running", Health: "healthy", RestartCount: intp(0), StartedAt: tptr(testNow.Add(30 * time.Second))},
					},
				},
				{
					Name:    "old",
					Running: 1,
					Replicas: []api.Replica{
						{ContainerID: "blogold555555555", State: "running", Health: "healthy", RestartCount: intp(1)},
					},
				},
			},
		},
		{
			Managed: boolp(true),
			AppKey:  "api",
			Ref:     api.AppRef{Kind: "image", Name: "api"},
			Roles: []api.Role{
				{
					Name:    "web",
					Desired: u64(1),
					Running: 1,
					Replicas: []api.Replica{
						{TaskID: "T1", ContainerID: "apiweb6666666666", State: "running", Health: "healthy", RestartCount: intp(0), StartedAt: tptr(testNow.Add(-3 * time.Hour))},
					},
				},
			},
		},
	}
	sample := basicSample(
		metrics.Container{ID: "blogweb111111111aaaa", CPUPercent: f64(50)},
		metrics.Container{ID: "blogweb222222222aaaa", CPUPercent: f64(40)},
		metrics.Container{ID: "apiweb6666666666aaaa", CPUPercent: f64(30)},
		metrics.Container{ID: "blogdb3333333333aaaa", CPUPercent: f64(20)},
		metrics.Container{ID: "blogskew44444444aaaa", CPUPercent: f64(10)},
		metrics.Container{ID: "blogold555555555aaaa", CPUPercent: f64(5)},
	)
	m := serverModelWithSample(t, 120, 40, apps, sample)
	screen := plain(m)

	wantRows := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"blog/web unhealthy", regexp.MustCompile(`blog/web\s+45s\s+✖ unhealthy\s+3\s`)},
		{"blog/web healthy", regexp.MustCompile(`blog/web\s+6d\s+● healthy\s+0\s`)},
		{"api/web swarm", regexp.MustCompile(`api/web\s+3h\s+● healthy\s+-\s`)},
		{"blog/db no check", regexp.MustCompile(`blog/db\s+6d\s+○ no check\s+0\s`)},
		{"blog/skew future start", regexp.MustCompile(`blog/skew\s+0s\s+● healthy\s+0\s`)},
		{"blog/old no start", regexp.MustCompile(`blog/old\s+-\s+● healthy\s+1\s`)},
	}
	for _, tc := range wantRows {
		if n := countLineMatches(screen, tc.re); n != 1 {
			t.Errorf("%s: matched %d lines, want 1 (%s)\n%s", tc.name, n, tc.re, screen)
		}
	}
}

func TestServerTabShowsNoValuesForWhatTheEnvironmentDoesNotManage(t *testing.T) {
	apps := []api.App{
		{
			Managed: boolp(true),
			AppKey:  "ours",
			Ref:     api.AppRef{Kind: "compose", Name: "ours"},
			Roles: []api.Role{{
				Name:    "web",
				Running: 1,
				Replicas: []api.Replica{
					{ContainerID: "ours111111111111", State: "running", Health: "healthy", RestartCount: intp(1), StartedAt: tptr(testNow.Add(-2 * time.Hour))},
				},
			}},
		},
		{
			Managed: boolp(false),
			Ref:     api.AppRef{Kind: "compose", Name: "ext"},
			Roles: []api.Role{{
				Name:    "web",
				Running: 1,
				Replicas: []api.Replica{
					{ContainerID: "ext2222222222222", State: "running", Health: "healthy", RestartCount: intp(2), StartedAt: tptr(testNow.Add(-3 * time.Hour))},
				},
			}},
		},
	}
	sample := basicSample(
		metrics.Container{ID: "ours111111111111", CPUPercent: f64(30)},
		metrics.Container{ID: "ext2222222222222", CPUPercent: f64(20)},
		metrics.Container{ID: "ffffffffffff9999", CPUPercent: f64(10)},
	)
	m := serverModelWithSample(t, 120, 40, apps, sample)
	screen := plain(m)

	if n := countLineMatches(screen, regexp.MustCompile(`ffffffffffff\s+-\s+-\s+-\s`)); n != 1 {
		t.Errorf("unmatched container row missing:\n%s", screen)
	}
	if n := countLineMatches(screen, regexp.MustCompile(`ext/web\s+-\s+-\s+-\s`)); n != 1 {
		t.Errorf("unmanaged container row missing:\n%s", screen)
	}
	for _, line := range strings.Split(screen, "\n") {
		if strings.Contains(line, "ext/web") && strings.Contains(line, "● healthy") {
			t.Errorf("unmanaged row leaked health: %q", line)
		}
	}

	// Second model: inventory without ownership metadata (older agent).
	oldApps := []api.App{
		{
			Managed: nil,
			Ref:     api.AppRef{Kind: "compose", Name: "old"},
			Roles: []api.Role{{
				Name:    "web",
				Running: 1,
				Replicas: []api.Replica{
					{ContainerID: "old3333333333333", State: "running", Health: "healthy", RestartCount: intp(2), StartedAt: tptr(testNow.Add(-3 * time.Hour))},
				},
			}},
		},
	}
	oldSample := basicSample(metrics.Container{ID: "old3333333333333", CPUPercent: f64(20)})
	mOld := serverModelWithSample(t, 120, 40, oldApps, oldSample)
	oldScreen := plain(mOld)
	if n := countLineMatches(oldScreen, regexp.MustCompile(`old/web\s+3h\s+● healthy\s+2\s`)); n != 1 {
		t.Errorf("older-agent row missing values:\n%s", oldScreen)
	}
}

func TestServerRestartsAboveZeroUseTheWarningStyle(t *testing.T) {
	st := newStyles(newPalette(true))
	if st.warn.Render("3") == st.muted.Render("3") || st.warn.Render("0") == st.muted.Render("0") {
		t.Fatalf("warn and muted styles render indistinguishably: %q vs %q", st.warn.Render("3"), st.muted.Render("3"))
	}
	apps := []api.App{{
		Managed: boolp(true),
		AppKey:  "blog",
		Ref:     api.AppRef{Kind: "compose", Name: "blog"},
		Roles: []api.Role{{
			Name:    "web",
			Running: 2,
			Replicas: []api.Replica{
				{ContainerID: "c11111111111", State: "running", Health: "healthy", RestartCount: intp(3), StartedAt: tptr(testNow.Add(-45 * time.Second))},
				{ContainerID: "c22222222222", State: "running", Health: "healthy", RestartCount: intp(0), StartedAt: tptr(testNow.Add(-3 * time.Hour))},
			},
		}},
	}}
	sample := basicSample(
		metrics.Container{ID: "c11111111111", CPUPercent: f64(50)},
		metrics.Container{ID: "c22222222222", CPUPercent: f64(10)},
	)
	m := serverModelWithSample(t, 120, 40, apps, sample)
	rows := m.server.containerRows(st, testNow, 9)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	if rows[0][4] != st.warn.Render("3") {
		t.Errorf("restarts 3 cell = %q, want %q", rows[0][4], st.warn.Render("3"))
	}
	if rows[1][4] != st.muted.Render("0") {
		t.Errorf("restarts 0 cell = %q, want %q", rows[1][4], st.muted.Render("0"))
	}
}

func TestServerContainersDropColumnsFromTheRight(t *testing.T) {
	apps := []api.App{{
		Managed: boolp(true),
		AppKey:  "blog",
		Ref:     api.AppRef{Kind: "compose", Name: "blog"},
		Roles: []api.Role{{
			Name:    "web",
			Running: 1,
			Replicas: []api.Replica{
				{ContainerID: "c11111111111", State: "running", Health: "healthy", RestartCount: intp(7), StartedAt: tptr(testNow.Add(-3 * time.Hour))},
			},
		}},
	}}
	sample := basicSample(metrics.Container{
		ID:              "c11111111111",
		CPUPercent:      f64(12.5),
		MemoryUsage:     120 << 20,
		MemoryLimit:     512 << 20,
		NetworkRXBytes:  1 << 20,
		NetworkTXBytes:  2 << 20,
		BlockReadBytes:  4096,
		BlockWriteBytes: 8192,
	})

	cases := []struct {
		w, h       int
		wantRight  *regexp.Regexp
		wantTitles []string
		dropTitles []string
		dropValues []string
	}{
		{
			w: 120, h: 40,
			wantRight:  regexp.MustCompile(`r4\.0K w8\.0K\s*│$`),
			wantTitles: []string{"Container", "Uptime", "Health", "Restarts", "CPU", "Memory", "Net rx/tx", "Block r/w"},
		},
		{
			w: 100, h: 40,
			wantRight:  regexp.MustCompile(`↓1\.0M ↑2\.0M\s*│$`),
			wantTitles: []string{"Container", "Uptime", "Health", "Restarts", "CPU", "Memory", "Net rx/tx"},
			dropTitles: []string{"Block r/w"},
			dropValues: []string{"r4.0K"},
		},
		{
			w: 80, h: 24,
			wantRight:  regexp.MustCompile(`120M/512M\s*│$`),
			wantTitles: []string{"Container", "Uptime", "Health", "Restarts", "CPU", "Memory"},
			dropTitles: []string{"Net rx/tx", "Block r/w"},
			dropValues: []string{"↓1.0M", "r4.0K"},
		},
		{
			w: 60, h: 30,
			wantRight:  regexp.MustCompile(`12\.5%\s*│$`),
			wantTitles: []string{"Container", "Uptime", "Health", "Restarts", "CPU"},
			dropTitles: []string{"Memory", "Net rx/tx", "Block r/w"},
			dropValues: []string{"120M/512M", "↓1.0M", "r4.0K"},
		},
	}

	st := newStyles(newPalette(true))
	for _, tc := range cases {
		m := serverModelWithSample(t, tc.w, tc.h, apps, sample)
		screen := plain(m)
		checkExactSize(t, screen, tc.w, tc.h)

		cols := containerColumns(tc.w - 2)
		rows := m.server.containerRows(st, testNow, len(cols))
		if len(rows) != 1 || len(rows[0]) != len(cols) {
			t.Errorf("%dx%d: row cell count = %d, want %d", tc.w, tc.h, len(rows[0]), len(cols))
		}

		var headerLine, rowLine string
		for _, line := range strings.Split(screen, "\n") {
			if strings.Contains(line, "Container") && strings.Contains(line, "Uptime") {
				headerLine = line
			}
			if strings.Contains(line, "blog/web") {
				rowLine = line
			}
		}
		if headerLine == "" {
			t.Fatalf("%dx%d: container header line not found:\n%s", tc.w, tc.h, screen)
		}
		if rowLine == "" {
			t.Fatalf("%dx%d: blog/web row not found:\n%s", tc.w, tc.h, screen)
		}
		for _, title := range tc.wantTitles {
			if !strings.Contains(headerLine, title) {
				t.Errorf("%dx%d: header missing %q: %q", tc.w, tc.h, title, headerLine)
			}
		}
		for _, title := range tc.dropTitles {
			if strings.Contains(headerLine, title) {
				t.Errorf("%dx%d: header should drop %q: %q", tc.w, tc.h, title, headerLine)
			}
		}
		if !tc.wantRight.MatchString(rowLine) {
			t.Errorf("%dx%d: rightmost kept value not whole before border: %q (want %s)", tc.w, tc.h, rowLine, tc.wantRight)
		}
		for _, val := range []string{"3h", "● healthy", "7"} {
			if !strings.Contains(rowLine, val) {
				t.Errorf("%dx%d: row missing %q: %q", tc.w, tc.h, val, rowLine)
			}
		}
		for _, val := range tc.dropValues {
			if strings.Contains(rowLine, val) {
				t.Errorf("%dx%d: row should drop %q: %q", tc.w, tc.h, val, rowLine)
			}
		}
	}
}

func TestServerUptimeFollowsTheClock(t *testing.T) {
	now := testNow
	apps := []api.App{{
		Managed: boolp(true),
		AppKey:  "blog",
		Ref:     api.AppRef{Kind: "compose", Name: "blog"},
		Roles: []api.Role{{
			Name:    "web",
			Running: 1,
			Replicas: []api.Replica{
				{ContainerID: "c11111111111", State: "running", Health: "healthy", RestartCount: intp(0), StartedAt: tptr(testNow.Add(-45 * time.Second))},
			},
		}},
	}}
	sample := basicSample(metrics.Container{ID: "c11111111111", CPUPercent: f64(10)})
	m := serverModelWithSample(t, 120, 40, apps, sample)
	m.now = func() time.Time { return now }

	if screen := plain(m); countLineMatches(screen, regexp.MustCompile(`blog/web\s+45s\s`)) != 1 {
		t.Fatalf("at t=0 want 45s:\n%s", screen)
	}
	now = now.Add(15 * time.Second)
	if screen := plain(m); countLineMatches(screen, regexp.MustCompile(`blog/web\s+1m\s`)) != 1 {
		t.Fatalf("at t+15s want 1m:\n%s", screen)
	}
}

func TestServerTabBeforeTheInventoryLoads(t *testing.T) {
	sample := basicSample(
		metrics.Container{ID: "aaaa111122223333", CPUPercent: f64(20)},
		metrics.Container{ID: "bbbb444455556666", CPUPercent: f64(10)},
	)
	m := serverModelWithSample(t, 120, 40, nil, sample)
	screen := plain(m)
	for _, short := range []string{"aaaa11112222", "bbbb44445555"} {
		re := regexp.MustCompile(short + `\s+-\s+-\s+-\s`)
		if n := countLineMatches(screen, re); n != 1 {
			t.Errorf("row for %s missing dashes before inventory load:\n%s", short, screen)
		}
	}
}
