package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/state"
)

// A person approving a seeded approval for a route with no kind must not run that route.
func TestApproveRefusesARouteWithoutAKind(t *testing.T) {
	var accepted bool
	f := newApprovalFixture(t, true, func(c *Config) {
		c.acceptPublicPorts = func(context.Context) (api.AcceptedPublicPorts, error) {
			accepted = true
			return api.AcceptedPublicPorts{Server: "box", Accepted: []string{"0.0.0.0:80"}}, nil
		}
	})
	now := f.now
	a, err := f.s.CreateApproval(t.Context(), state.Approval{
		ActorID: tokenID(sha256.Sum256([]byte(apAgentAdmin))), ActorName: "claude-admin",
		Method: "POST", Path: "cluster/checks/public_ports/accept", Summary: "change",
		Plan: json.RawMessage(`{"action":""}`), Created: now, Expires: now.Add(15 * time.Minute),
	}, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	w := f.call("POST", "/approvals/"+a.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), `"unavailable"`) || !strings.Contains(w.Body.String(), "operation unavailable") {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if accepted {
		t.Fatal("acceptance ran")
	}
	if f.status(a.ID) != "failed" {
		t.Fatalf("approval status %q, want failed", f.status(a.ID))
	}
}

func TestApproveRefusesOtherRoutesWithoutAKind(t *testing.T) {
	for _, path := range []string{
		"key/rotate",
		"tokens",
		"images/resolve",
	} {
		t.Run(path, func(t *testing.T) {
			f := newApprovalFixture(t, true, nil)
			now := f.now
			a, err := f.s.CreateApproval(t.Context(), state.Approval{
				ActorID: tokenID(sha256.Sum256([]byte(apAgentAdmin))), ActorName: "claude-admin",
				Method: "POST", Path: path, Summary: "change",
				Plan: json.RawMessage(`{"action":""}`), Created: now, Expires: now.Add(15 * time.Minute),
			}, []byte(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			w := f.call("POST", "/approvals/"+a.ID+"/approve", apAdminToken, "")
			if w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), `"unavailable"`) {
				t.Fatalf("approve: %d %s", w.Code, w.Body.String())
			}
			if f.status(a.ID) != "failed" {
				t.Fatalf("approval status %q, want failed", f.status(a.ID))
			}
		})
	}
}

// An acceptance that commits must leave an audit row even when the client's context has ended.
func TestAcceptPublicPortsAuditsAfterClientGone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := newApprovalFixture(t, false, func(c *Config) {
		c.acceptPublicPorts = func(context.Context) (api.AcceptedPublicPorts, error) {
			cancel()
			return api.AcceptedPublicPorts{Server: "box", Accepted: []string{"0.0.0.0:80"}}, nil
		}
	})
	w := f.callWithContext(ctx, "POST", "/cluster/checks/public_ports/accept", apAdminToken, `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("accept: %d %s", w.Code, w.Body.String())
	}
	rows, err := f.s.AuditLog(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Action == "checks_accept_public_ports" && row.Outcome == "succeeded" {
			return
		}
	}
	t.Fatalf("missing succeeded acceptance audit: %+v", rows)
}
