package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/cloudflare"
	"kedgr/internal/state"
)

// TestAccessRemovalApprovalDetectsAttachmentChanges checks that a held removal is refused when the applications using a
// policy it leaves in Cloudflare change before approval, although its decisions and notes read the same.
func TestAccessRemovalApprovalDetectsAttachmentChanges(t *testing.T) {
	r := newAccessApprovalRig(t)
	ctx := context.Background()
	// web's application stays in Cloudflare but this environment no longer records it, so removing api leaves the family
	// policy to the application that still uses it.
	op := r.admitSeed()
	if err := r.s.DeleteAccessApplication(ctx, op.ID, "web.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := r.s.Finish(ctx, op.ID, state.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	const body = `{"app":"api","request_id":"access-remove"}`
	dry := r.call(http.MethodPost, "/remove", apAdminToken, `{"dry_run":true,"app":"api","request_id":"access-remove"}`)
	h := r.hold(http.MethodPost, "/remove", apAgentAdmin, body)
	if dry.Code != http.StatusOK || !sameJSON(t, h.Plan, dry.Body.Bytes()) {
		t.Fatalf("held plan differs from the dry run: %d\n%s\n%s", dry.Code, h.Plan, dry.Body.String())
	}
	var plan api.DeployPlan
	if err := json.Unmarshal(h.Plan, &plan); err != nil || plan.Remove == nil {
		t.Fatalf("held plan without a removal: %s", h.Plan)
	}
	if !slices.Contains(plan.Remove.Notes, "access policy family stays in Cloudflare: an Access application Kedgr does not delete still uses it") {
		t.Errorf("held removal notes %q", plan.Remove.Notes)
	}
	// Another application starts using the policy: the notes read the same, but the plan rests on other attachments.
	r.app(cloudflare.AccessName(accessApprovalScope, "app", "other.example.com"), "other.example.com", "168h", r.family.ID)
	w := r.call(http.MethodPost, "/approvals/"+h.ID+"/approve", apAdminToken, "")
	if w.Code != http.StatusConflict {
		t.Fatalf("approval %d %s, want 409", w.Code, w.Body.String())
	}
	if r.status(h.ID) != "failed" {
		t.Fatalf("approval status %s, want failed", r.status(h.ID))
	}
}
