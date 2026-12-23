package agent

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func TestHistoryWithoutAnAppListsEnvironmentOperations(t *testing.T) {
	readTok := "bty.demo.lab." + strings.Repeat("a", 64)
	cfg := Config{Project: "demo", Environment: "lab", Tokens: []Token{{Digest: Digest(readTok), Scope: "read"}}}
	s, dir := openProjectionStore(t)
	h := NewDeploymentHandler(cfg, nil, nil, &deploy.Controller{Store: s})
	const path = labPrefix + "history"

	if w := serve(h, "GET", path, readTok, ""); w.Code != http.StatusOK || w.Body.String() != "[]\n" {
		t.Fatalf("empty history: %d %q", w.Code, w.Body.String())
	}

	finish := func(request, kind, app string, out state.Outcome) string {
		t.Helper()
		op, _, err := s.Admit(t.Context(), state.Admission{RequestID: request, ActorID: "ci", Kind: kind, App: app, PublicRequest: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(t.Context(), op.ID, out); err != nil {
			t.Fatal(err)
		}
		return op.ID
	}
	explained := reason.RecordOf(reason.Fixed(reason.OperationOwnershipUnavailable), reason.Fixed(reason.DeployPlan))
	finish("app", "deploy", "web", state.Outcome{State: "failed", Public: explained})
	old := finish("old", "prune", "", state.Outcome{State: "failed", Public: explained})
	const private = "Error response from daemon: private-marker"
	setLegacyColumns(t, dir, old, private, "")
	succeeded := finish("good", "prune", "", state.Outcome{State: "succeeded"})
	failed := finish("bad", "destroy", "", state.Outcome{State: "failed", Public: explained})

	rows := getJSON[[]api.HistoryEntry](t, h, readTok, "/history")
	var got []string
	for _, r := range rows {
		got = append(got, r.OperationID+"|"+r.Kind+"|"+r.App+"|"+r.State+"|"+r.Reason)
	}
	want := []string{
		failed + "|destroy||failed|deploy failed before the rollout: deployment plan",
		succeeded + "|prune||succeeded|",
		old + "|prune||failed|operation failed",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("history:\ngot  %q\nwant %q", got, want)
	}
	w := serve(h, "GET", path, readTok, "")
	if strings.Contains(w.Body.String(), "private-marker") {
		t.Fatalf("history carries the stored error: %s", w.Body.String())
	}

	for _, tc := range []struct {
		name, method, path, token string
		status                    int
	}{
		{"no token", "GET", path, "", http.StatusUnauthorized},
		{"token of another environment", "GET", path, "bty.demo.lab." + strings.Repeat("b", 64), http.StatusUnauthorized},
		{"another method", "POST", path, readTok, http.StatusMethodNotAllowed},
		// The path of an app with an empty name is not this view.
		{"trailing slash", "GET", path + "/", readTok, http.StatusNotFound},
	} {
		if w := serve(h, tc.method, tc.path, tc.token, ""); w.Code != tc.status || strings.Contains(w.Body.String(), "operation_id") {
			t.Errorf("%s: %d %q, want %d and no rows", tc.name, w.Code, w.Body.String(), tc.status)
		}
	}
}
