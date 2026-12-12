package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFinishedOneShot(t *testing.T) {
	zero, three := 0, 3
	tests := []struct {
		name string
		r    Replica
		want bool
	}{
		{"exited with 0", Replica{State: "exited", ExitCode: &zero}, true},
		{"exited with 3", Replica{State: "exited", ExitCode: &three}, false},
		{"exited without a code", Replica{State: "exited"}, false},
		{"running", Replica{State: "running"}, false},
		{"dead with 0", Replica{State: "dead", ExitCode: &zero}, false},
	}
	for _, tt := range tests {
		if got := tt.r.FinishedOneShot(); got != tt.want {
			t.Errorf("%s: FinishedOneShot() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestReplicaStartedAtWire(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 123456789, time.UTC)
	b, err := json.Marshal(Replica{StartedAt: &start})
	if err != nil {
		t.Fatal(err)
	}
	if want := `"started_at":"2026-12-01T10:00:00.123456789Z"`; !strings.Contains(string(b), want) {
		t.Errorf("marshal with StartedAt = %s, want %s", b, want)
	}

	b, err = json.Marshal(Replica{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "started_at") {
		t.Errorf("marshal with nil StartedAt = %s, want no started_at key", b)
	}

	var decoded Replica
	if err := json.Unmarshal([]byte(`{"image":"web:v1","state":"running","health":"healthy"}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.StartedAt != nil {
		t.Errorf("unmarshal without started_at = %v, want nil", decoded.StartedAt)
	}
}
