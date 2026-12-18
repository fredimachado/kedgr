package tui

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
)

func encodeSweepResponse(t *testing.T, v any) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := json.NewEncoder(&out).Encode(v); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestSharedTUIPlanDisplay(t *testing.T) {
	wire := encodeSweepResponse(t, api.DeployPlan{
		App: "app-name", Image: "repo@sha256:123456789012345678901234567890",
		Roles: []string{}, Command: []string{"echo", "hello"}, Diff: &api.Diff{New: true},
		Blockers: []string{"blocked"},
	})
	lines, rest := splitDiff(wire)
	if !slices.Equal(lines, []string{"new app"}) || bytes.Contains(rest, []byte(api.JSONField[api.DeployPlan]("Diff"))) {
		t.Errorf("diff %v rest %s", lines, rest)
	}
	facts := planFacts(wire)
	var values []string
	for _, fact := range facts {
		values = append(values, fact.md)
	}
	if want := []string{"`app-name`", "`repo`", "`sha256:123456789012345678901234567890`", "*the whole app*", "`echo` `hello`", "`blocked`"}; !slices.Equal(values, want) {
		t.Errorf("plan facts %q, want %q", values, want)
	}
	registry := "registry.example"
	markRetired := true
	for _, tc := range []struct {
		plan any
		want []string
	}{
		{api.SecretPlan{Action: "secret set", Name: "NAME", Registry: &registry}, []string{"`NAME`", "`registry.example`", "false"}},
		{api.SecretPlan{
			Action: "secret set",
			Name:   "CF_TOKEN",
			Exists: true,
			Cloudflare: &api.CloudflareSecretPlan{
				Action:           "finish_retirement",
				ExpectedRevision: 2,
				AccountID:        "acct-1",
				RetireID:         "tok-old",
				MarkRetired:      &markRetired,
			},
		}, []string{"`CF_TOKEN`", "true", "`finish_retirement`", "`2`", "`acct-1`", "`tok-old`", "true"}},
		{api.ActionPlan{Action: "job run", Target: "job-name"}, []string{"`job-name`"}},
		{struct {
			api.LegacyPlan
			api.DeployPlan
		}{api.LegacyPlan{Version: "v1"}, api.DeployPlan{Image: "repo"}}, []string{"`v1`", "`repo`"}},
	} {
		facts := planFacts(encodeSweepResponse(t, tc.plan))
		values := make([]string, 0, len(facts))
		for _, fact := range facts {
			if fact.md != "" {
				values = append(values, fact.md)
			}
		}
		if !slices.Equal(values, tc.want) {
			t.Errorf("%T: plan facts %q, want %q", tc.plan, values, tc.want)
		}
	}
}

func TestSharedTUIEventFallback(t *testing.T) {
	for _, tc := range []struct {
		event any
		want  string
	}{
		{api.StepEvent{Step: "step-title"}, "step-title"},
		{api.RolloutEvent{Role: "worker"}, "legacy event worker"},
		{api.OutcomeEvent{Reason: "legacy-reason"}, "legacy-reason"},
		{api.OutcomeEvent{State: "failed"}, "legacy event failed"},
		{api.LegacyEvent{Message: "message-text"}, "message-text"},
		{api.LegacyEvent{Detail: "detail-text"}, "detail-text"},
		{api.LegacyEvent{Name: "named"}, "legacy event named"},
	} {
		wire := encodeSweepResponse(t, tc.event)
		if got := eventText("legacy_event", strings.TrimSpace(string(wire))); got != tc.want {
			t.Errorf("event %s yielded %q, want %q", wire, got, tc.want)
		}
	}
}
