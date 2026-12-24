package api

import (
	"testing"
	"time"
)

func TestReplicaHealthLabel(t *testing.T) {
	tests := []struct {
		name string
		r    Replica
		want string
	}{
		{"check healthy", Replica{Health: "healthy", State: "exited"}, HealthHealthy},
		{"check starting", Replica{Health: "starting", State: "running"}, HealthStarting},
		{"check unhealthy", Replica{Health: "unhealthy", State: "running"}, HealthUnhealthy},
		{"running none", Replica{State: "running", Health: "none"}, HealthNone},
		{"running unknown", Replica{State: "running", Health: "unknown"}, HealthNone},
		{"running empty health", Replica{State: "running", Health: ""}, HealthNone},
		{"empty state none", Replica{State: "", Health: "none"}, HealthNone},
		{"empty state unknown", Replica{State: "", Health: "unknown"}, HealthNone},
		{"empty state empty health", Replica{State: "", Health: ""}, HealthNone},
		{"state starting", Replica{State: "starting", Health: "none"}, HealthStarting},
		{"state preparing", Replica{State: "preparing", Health: "unknown"}, HealthStarting},
		{"state assigned", Replica{State: "assigned"}, HealthStarting},
		{"state accepted", Replica{State: "accepted"}, HealthStarting},
		{"state pending", Replica{State: "pending"}, HealthStarting},
		{"state new", Replica{State: "new"}, HealthStarting},
		{"state allocated", Replica{State: "allocated"}, HealthStarting},
		{"state ready", Replica{State: "ready"}, HealthStarting},
		{"state created", Replica{State: "created"}, HealthStarting},
		{"state restarting", Replica{State: "restarting", Health: "none"}, HealthStarting},
		{"state exited", Replica{State: "exited", Health: "none"}, HealthUnhealthy},
		{"state failed", Replica{State: "failed"}, HealthUnhealthy},
		{"state dead", Replica{State: "dead"}, HealthUnhealthy},
	}
	for _, tt := range tests {
		if got := tt.r.HealthLabel(); got != tt.want {
			t.Errorf("%s: HealthLabel() = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestReplicaUptime(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	if d, ok := (Replica{}).Uptime(now); ok || d != 0 {
		t.Errorf("nil start: Uptime() = (%v, %v), want (0, false)", d, ok)
	}

	past := now.Add(-(3*time.Hour + 12*time.Minute))
	if d, ok := (Replica{StartedAt: &past}).Uptime(now); !ok || d != 3*time.Hour+12*time.Minute {
		t.Errorf("3h12m ago: Uptime() = (%v, %v), want (%v, true)", d, ok, 3*time.Hour+12*time.Minute)
	}

	future := now.Add(30 * time.Second)
	if d, ok := (Replica{StartedAt: &future}).Uptime(now); !ok || d != 0 {
		t.Errorf("30s in future: Uptime() = (%v, %v), want (0, true)", d, ok)
	}
}

func TestContainerReplicaCells(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	intp := func(n int) *int { return &n }
	timep := func(ts time.Time) *time.Time { return &ts }

	first := Replica{
		State:        "running",
		Health:       "healthy",
		RestartCount: intp(2),
		StartedAt:    timep(now.Add(-45 * time.Second)),
	}
	tests := []struct {
		name string
		cr   ContainerReplica
		want ContainerCells
	}{
		{
			name: "compose healthy with restarts",
			cr:   ContainerReplica{Replica: first},
			want: ContainerCells{Uptime: "45s", Health: "healthy", Restarts: "2", Restarted: true},
		},
		{
			name: "compose no health check",
			cr: ContainerReplica{Replica: Replica{
				State:        "running",
				Health:       "none",
				RestartCount: intp(0),
				StartedAt:    timep(now.Add(-6 * 24 * time.Hour)),
			}},
			want: ContainerCells{Uptime: "6d", Health: "no check", Restarts: "0", Restarted: false},
		},
		{
			name: "swarm replica from an older agent, count 0",
			cr: ContainerReplica{Replica: Replica{
				TaskID:       "T1",
				State:        "running",
				Health:       "healthy",
				RestartCount: intp(0),
				StartedAt:    timep(now.Add(-3 * time.Hour)),
			}},
			want: ContainerCells{Uptime: "3h", Health: "healthy", Restarts: "-", Restarted: false},
		},
		{
			name: "swarm replica from an older agent, count 4",
			cr: ContainerReplica{Replica: Replica{
				TaskID:       "T2",
				State:        "running",
				Health:       "healthy",
				RestartCount: intp(4),
				StartedAt:    timep(now.Add(-3 * time.Hour)),
			}},
			want: ContainerCells{Uptime: "3h", Health: "healthy", Restarts: "-", Restarted: false},
		},
		{
			name: "swarm replica with no task restart",
			cr:   ContainerReplica{Replica: Replica{TaskID: "T3", RestartCount: intp(7), TaskRestarts: &TaskRestarts{}}},
			want: ContainerCells{Uptime: "-", Health: "-", Restarts: "0", Restarted: false},
		},
		{
			name: "swarm replica with 3 task restarts",
			cr:   ContainerReplica{Replica: Replica{TaskID: "T4", RestartCount: intp(0), TaskRestarts: &TaskRestarts{Count: 3}}},
			want: ContainerCells{Uptime: "-", Health: "-", Restarts: "3", Restarted: true},
		},
		{
			name: "swarm replica at the history ceiling",
			cr:   ContainerReplica{Replica: Replica{TaskID: "T5", TaskRestarts: &TaskRestarts{Count: 4, AtLeast: true}}},
			want: ContainerCells{Uptime: "-", Health: "-", Restarts: "4+", Restarted: true},
		},
		{
			name: "unmanaged swarm replica with task restarts",
			cr:   ContainerReplica{Unmanaged: true, Replica: Replica{TaskID: "T6", TaskRestarts: &TaskRestarts{Count: 2}}},
			want: NoContainerCells(),
		},
		{
			name: "unknown health nil count no start",
			cr: ContainerReplica{Replica: Replica{
				State:  "running",
				Health: "unknown",
			}},
			want: ContainerCells{Uptime: "-", Health: "-", Restarts: "-", Restarted: false},
		},
		{
			name: "compose restarting with health none",
			cr: ContainerReplica{Replica: Replica{
				State:        "restarting",
				Health:       "none",
				RestartCount: intp(1),
			}},
			want: ContainerCells{Uptime: "-", Health: "starting", Restarts: "1", Restarted: true},
		},
		{
			name: "older agent without StartedAt",
			cr: ContainerReplica{Replica: Replica{
				State:        "running",
				Health:       "healthy",
				RestartCount: intp(2),
			}},
			want: ContainerCells{Uptime: "-", Health: "healthy", Restarts: "2", Restarted: true},
		},
		{
			name: "unmanaged replica",
			cr:   ContainerReplica{Unmanaged: true, Replica: first},
			want: NoContainerCells(),
		},
	}
	for _, tt := range tests {
		if got := tt.cr.Cells(now); got != tt.want {
			t.Errorf("%s: Cells() = %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestIndexReplicasFindsAContainersReplica(t *testing.T) {
	intp := func(n int) *int { return &n }
	apps := []App{
		{
			Ref: AppRef{Kind: "compose", Name: "blog"},
			Roles: []Role{
				{
					Name: "web",
					Replicas: []Replica{
						{ContainerID: "abcdef123456", State: "running", Health: "unhealthy", RestartCount: intp(3)},
						{ContainerID: "fedcba654321", State: "running", Health: "healthy", RestartCount: intp(0)},
					},
				},
			},
		},
		{
			Ref: AppRef{Kind: "image", Name: "api"},
			Roles: []Role{
				{
					Name: "main",
					Replicas: []Replica{
						{TaskID: "T-pending", State: "pending"},
						{ContainerID: "abcdef1234567890", State: "running", Health: "healthy", RestartCount: intp(0)},
						{ContainerID: "1122334455667788", State: "running", Health: "healthy", RestartCount: intp(0)},
					},
				},
			},
		},
	}

	idx := IndexReplicas(apps)

	// Exact ID, and first match in apps' order wins over api's abcdef1234567890.
	got, ok := idx.Container("abcdef123456")
	if !ok || got.App != "blog" || got.Role != "web" || got.Replica.Health != "unhealthy" || got.Replica.RestartCount == nil || *got.Replica.RestartCount != 3 {
		t.Errorf("exact/first-wins = (%+v, %v), want blog/web unhealthy restarts 3", got, ok)
	}

	// Second replica of the same role has its own values.
	got, ok = idx.Container("fedcba654321")
	if !ok || got.App != "blog" || got.Role != "web" || got.Replica.Health != "healthy" || got.Replica.RestartCount == nil || *got.Replica.RestartCount != 0 {
		t.Errorf("second replica = (%+v, %v), want blog/web healthy restarts 0", got, ok)
	}

	// Sample ID longer than the replica's ID (and first match still wins).
	got, ok = idx.Container("abcdef1234567890deadbeef")
	if !ok || got.App != "blog" || got.Role != "web" {
		t.Errorf("longer sample ID = (%+v, %v), want blog/web", got, ok)
	}

	// Replica ID longer than the sample's ID.
	got, ok = idx.Container("112233445566")
	if !ok || got.App != "api" || got.Role != "main" || got.Replica.ContainerID != "1122334455667788" {
		t.Errorf("shorter sample ID = (%+v, %v), want api/main", got, ok)
	}

	// Unknown ID.
	if got, ok := idx.Container("ffffffffffff"); ok {
		t.Errorf("unknown ID = (%+v, true), want false", got)
	}

	// Empty ID must match nothing, even with a pending replica that has no container.
	if got, ok := idx.Container(""); ok {
		t.Errorf("empty ID = (%+v, true), want false", got)
	}
}

func TestIndexReplicasMarksAnUnmanagedApp(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	boolp := func(b bool) *bool { return &b }
	intp := func(n int) *int { return &n }
	start := now.Add(-3 * time.Hour)

	apps := []App{
		{
			Managed: boolp(false),
			Ref:     AppRef{Kind: "compose", Name: "ext"},
			Roles: []Role{{
				Name:     "web",
				Replicas: []Replica{{ContainerID: "ext111111111", State: "running", Health: "healthy", RestartCount: intp(2), StartedAt: &start}},
			}},
		},
		{
			Managed: boolp(true),
			Ref:     AppRef{Kind: "compose", Name: "ours"},
			Roles: []Role{{
				Name:     "web",
				Replicas: []Replica{{ContainerID: "our222222222", State: "running", Health: "healthy", RestartCount: intp(2), StartedAt: &start}},
			}},
		},
		{
			Managed: nil,
			Ref:     AppRef{Kind: "compose", Name: "old"},
			Roles: []Role{{
				Name:     "web",
				Replicas: []Replica{{ContainerID: "old333333333", State: "running", Health: "healthy", RestartCount: intp(2), StartedAt: &start}},
			}},
		},
	}

	idx := IndexReplicas(apps)

	ext, ok := idx.Container("ext111111111")
	if !ok || ext.App != "ext" || ext.Role != "web" || !ext.Unmanaged || ext.Cells(now) != NoContainerCells() {
		t.Errorf("unmanaged = (%+v, %v), cells=%+v; want ext/web Unmanaged=true and dashes", ext, ok, ext.Cells(now))
	}

	wantCells := ContainerCells{Uptime: "3h", Health: "healthy", Restarts: "2", Restarted: true}
	ours, ok := idx.Container("our222222222")
	if !ok || ours.Unmanaged || ours.Cells(now) != wantCells {
		t.Errorf("managed = (%+v, %v), cells=%+v; want Unmanaged=false and %+v", ours, ok, ours.Cells(now), wantCells)
	}

	old, ok := idx.Container("old333333333")
	if !ok || old.Unmanaged || old.Cells(now) != wantCells {
		t.Errorf("nil Managed = (%+v, %v), cells=%+v; want Unmanaged=false and %+v", old, ok, old.Cells(now), wantCells)
	}
}
