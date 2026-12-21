package deploy

import (
	"encoding/json"
	"testing"
	"testing/synctest"

	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestEventDataWire(t *testing.T) {
	if got := string(rolloutMilestone("web", "ready").Data); got != `{"role":"web","status":"ready"}` {
		t.Fatalf("rollout: %s", got)
	}
	if got := string(reasonEvent(reason.ComposeBuild("web"))); got != `{"reason":"service web builds an image; Compose apps deploy images only"}` {
		t.Fatalf("reason: %s", got)
	}
	s := openDurableStore(t)
	op, _, err := s.Admit(t.Context(), state.Admission{RequestID: "wire", ActorID: "ci", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	c := Controller{Store: s}
	c.verifyEvent(t.Context(), op.ID, "web", "network", "ok", "ready")
	events, err := s.EventsAfter(t.Context(), op.ID, 0, 100)
	if err != nil || len(events) != 2 {
		t.Fatalf("events: %+v %v", events, err)
	}
	if got := string(events[1].Data); got != `{"check":"network","role":"web","status":"ok","step":"ready"}` {
		t.Fatalf("verify: %s", got)
	}
	synctest.Test(t, func(t *testing.T) {
		if err := c.recordRunOutput(t.Context(), newRunFake(), op.ID, []string{"echo"}, "container", 3, func(s string) string { return s }); err != nil {
			t.Fatal(err)
		}
	})
	intents, err := s.Intents(t.Context(), op.ID)
	if err != nil || len(intents) != 1 || string(intents[0].Receipt) != `{"output":"","exit_code":3}` {
		t.Fatalf("output receipt: %+v %v", intents, err)
	}
	if err := s.Finish(t.Context(), op.ID, failedAt(stepDeployPlan, reason.Fixed(reason.DeployPreflightFailed))); err != nil {
		t.Fatal(err)
	}
	events, err = s.EventsAfter(t.Context(), op.ID, 0, 100)
	if err != nil || len(events) != 4 {
		t.Fatalf("events: %+v %v", events, err)
	}
	if got := string(events[0].Data); got != `{}` {
		t.Fatalf("accepted: %s", got)
	}
	if got := string(events[2].Data); got != `{"exit_code":3}` {
		t.Fatalf("exit code: %s", got)
	}
	if got := string(events[3].Data); got != `{"reason":"deploy failed before the rollout: deployment plan","state":"failed"}` {
		t.Fatalf("outcome: %s", got)
	}
}

func TestStepEventWire(t *testing.T) {
	c, _, _, id, plan := backupHookRig(t, BackupResult{})
	if err := c.runBackupHook(t.Context(), id, plan, "pre_hook", 1, "main-db"); err != nil {
		t.Fatal(err)
	}
	events, err := c.Store.EventsAfter(t.Context(), id, 0, 100)
	if err != nil || len(events) != 2 {
		t.Fatalf("events: %+v %v", events, err)
	}
	if got := string(events[1].Data); got != `{"step":"backup main-db skipped: app db is not deployed"}` {
		t.Fatalf("step: %s", got)
	}
}
