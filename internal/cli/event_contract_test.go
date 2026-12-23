package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
)

func TestEventReaderUsesRolloutAndStepContracts(t *testing.T) {
	var out bytes.Buffer
	progress := &progressLine{out: &out, enabled: true}
	r := watchRender{cmd: "deploy", out: &out, errout: &out, progress: progress, started: map[string]bool{}, ready: map[string]bool{}, finals: map[string]bool{}}
	r.accept(agentclient.OperationEvent{ID: 1, Kind: "rollout", Data: json.RawMessage(`{"role":"web","status":"ready"}`)})
	if r.progress.label != "deploying 1 ready of 1 started" {
		t.Fatalf("rollout progress: %q", r.progress.label)
	}
	r.cmd = "remove"
	r.accept(agentclient.OperationEvent{ID: 2, Kind: "step", Data: json.RawMessage(`{"step":"removed service"}`)})
	if !strings.Contains(out.String(), "removed service") {
		t.Fatalf("step: %q", out.String())
	}
}

func TestPipedOutputPrintsTheTextOfEveryStep(t *testing.T) {
	for _, cmd := range []string{"deploy", "rollback"} {
		var out bytes.Buffer
		r := watchRender{cmd: cmd, out: &out, errout: &out, progress: &progressLine{out: &out}, started: map[string]bool{}, ready: map[string]bool{}, finals: map[string]bool{}}
		for i, step := range []string{"running schema version command", "migration apply failed; retrying (attempt 2 of 2)", "connector unchanged"} {
			data, err := json.Marshal(map[string]string{"step": step})
			if err != nil {
				t.Fatal(err)
			}
			r.accept(agentclient.OperationEvent{ID: uint64(i + 1), Kind: "step", Data: data})
		}
		want := "  running schema version command\n  migration apply failed; retrying (attempt 2 of 2)\n  connector unchanged\n"
		if out.String() != want {
			t.Errorf("%s printed %q, want %q", cmd, out.String(), want)
		}
	}
}
