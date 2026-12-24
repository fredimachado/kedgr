package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"kedgr/internal/api"
)

func TestReplicaLineShowsTaskRestarts(t *testing.T) {
	st := newStyles(newPalette(true))
	zero := 0
	line := func(n *api.TaskRestarts) string {
		return ansi.Strip(replicaLine(st, api.Replica{TaskID: "T1", Image: "web:v1", State: "running", RestartCount: &zero, TaskRestarts: n}, testNow, 120))
	}
	if got := line(&api.TaskRestarts{Count: 4, AtLeast: true}); !strings.Contains(got, "restarts 0 · task restarts 4+ · ") {
		t.Errorf("line = %q, want task restarts 4+ beside Docker's count", got)
	}
	for _, n := range []*api.TaskRestarts{nil, {}} {
		if got := line(n); strings.Contains(got, "task restarts") {
			t.Errorf("line for %+v = %q, want no task restarts", n, got)
		}
	}
}
