package tui

import (
	"strings"
	"testing"
)

// accessRemovePlan is a removal an agent asked for after a cut-short one: its route is gone, so its Access work is only
// in its notes.
const accessRemovePlan = `{"app":"api","image":"","roles":[],"remove":{"app":"api","kind":"image","services":["demo-dev-api-web"],` +
	`"notes":["access policy family: Kedgr deletes it after its last application","api.example.com: Kedgr stops publishing it, then deletes its Access application"],` +
	`"access_digest":"sha256:5d41402abc4b2a76b9719d911017c592ae9c4f1e5d41402abc4b2a76b9719d91"}}`

func TestApprovalDetailShowsRemovalNotes(t *testing.T) {
	m := loadedModel(t, 160, 40)
	keys(m, "4")
	rows := fixtureApprovals()
	rows[0].Plan = []byte(accessRemovePlan)
	send(m, approvalsMsg{rows: rows})
	keys(m, "enter")
	if m.approvals.detail == nil {
		t.Fatal("detail not opened")
	}
	screen := plain(m)
	_, below, ok := strings.Cut(screen, "What changes")
	if !ok {
		t.Fatalf("the detail has no changes:\n%s", screen)
	}
	at := 0
	for _, w := range []string{"ingress  access policy family: Kedgr deletes it after its last application",
		"ingress  api.example.com: Kedgr stops publishing it, then deletes its Access application"} {
		i := strings.Index(below[at:], w)
		if i < 0 {
			t.Fatalf("the changes lack %q after the earlier lines:\n%s", w, screen)
		}
		at += i + len(w)
	}
	if strings.Contains(screen, "sha256:5d41402abc") || strings.Contains(screen, "access_digest") {
		t.Errorf("the detail shows the digest:\n%s", screen)
	}
}
