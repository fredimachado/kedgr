package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
)

// The removal notes below are what the agent's planner says for an application a cut-short removal left once its route
// is gone, and for the policy its removal leaves unused (TestAccessRemovalPreviewsCarryNotes in internal/deploy).
const (
	removalAppNote    = "api.example.com: Kedgr stops publishing it, then deletes its Access application"
	removalPolicyNote = "access policy family: Kedgr deletes it after its last application"
	removalDecision   = "web.example.com: Kedgr stops publishing it, then deletes its Access application"
)

// removalPlans are a removal of api whose only Access work is in its notes, and a destroy whose app removal and outer
// cleanup each carry notes, both with their digests.
func removalPlans(t *testing.T) (remove, destroy []byte) {
	t.Helper()
	var err error
	remove, err = json.Marshal(api.DeployPlan{App: "api", Roles: []string{}, Remove: &api.RemovePlan{App: "api", Kind: "image", Services: []string{"demo-dev-api-web"},
		Notes: []string{removalPolicyNote, removalAppNote}, AccessDigest: accessDigest}})
	if err != nil {
		t.Fatal(err)
	}
	destroy, err = json.Marshal(api.DeployPlan{Roles: []string{}, Destroy: &api.DestroyPlan{RemoveConnector: true,
		Apps: []api.RemovePlan{{App: "web", Kind: "image", Services: []string{"demo-dev-web-web"}, AccessDigest: accessDigest,
			Ingress: []api.IngressChange{{Hostname: "web.example.com", App: "web", Role: "web", Route: "remove", DNS: "remove", Access: removalDecision}}, Notes: []string{removalAppNote}}},
		Notes: []string{removalPolicyNote}, AccessDigest: accessDigest}})
	if err != nil {
		t.Fatal(err)
	}
	return remove, destroy
}

func TestRemovalPreviewsShowAccessNotes(t *testing.T) {
	remove, destroy := removalPlans(t)
	t.Run("remove", func(t *testing.T) {
		var out, errs bytes.Buffer
		if code := printRemovePlan(&out, &errs, remove); code != 0 || !strings.Contains(out.String(), "\nnotes:\n  "+removalPolicyNote+"\n  "+removalAppNote+"\n") {
			t.Errorf("exit %d stderr %q, the preview lacks the notes:\n%s", code, errs.String(), out.String())
		}
		if strings.Contains(out.String(), accessDigest) {
			t.Errorf("the preview shows the digest:\n%s", out.String())
		}
	})
	t.Run("destroy", func(t *testing.T) {
		var out, errs bytes.Buffer
		code := printDestroyPlan(&out, &errs, destroy, "dev")
		for _, want := range []string{"\n  web.example.com: route remove, DNS remove; " + removalDecision + "\n", "\n  note: " + removalAppNote + "\n", "\n  note: " + removalPolicyNote + "\n"} {
			if code != 0 || !strings.Contains(out.String(), want) {
				t.Errorf("exit %d stderr %q, the preview lacks %q:\n%s", code, errs.String(), want, out.String())
			}
		}
		if strings.Contains(out.String(), accessDigest) {
			t.Errorf("the preview shows the digest:\n%s", out.String())
		}
	})
	t.Run("malformed", func(t *testing.T) {
		for name, plan := range map[string]string{
			"remove digest":  strings.Replace(string(remove), accessDigest, "sha256:abc", 1),
			"remove notes":   strings.Replace(string(remove), `"notes":["`+removalPolicyNote+`",`, `"notes":[7,`, 1),
			"destroy digest": strings.Replace(string(destroy), `"access_digest":"`+accessDigest+`"}}`, `"access_digest":"md5:x"}}`, 1),
			"app digest":     strings.Replace(string(destroy), accessDigest, "", 1),
		} {
			var out, errs bytes.Buffer
			print := printRemovePlan
			if strings.HasPrefix(name, "destroy") || strings.HasPrefix(name, "app") {
				print = func(out, errout io.Writer, data []byte) int { return printDestroyPlan(out, errout, data, "dev") }
			}
			if plan == string(remove) || plan == string(destroy) {
				t.Fatalf("%s: the plan did not change", name)
			}
			if code := print(&out, &errs, []byte(plan)); code == 0 || errs.String() != "invalid agent response\n" {
				t.Errorf("%s accepted: exit %d stdout %q stderr %q", name, code, out.String(), errs.String())
			}
		}
	})
}

func TestHeldRemovalShowsAccessNotes(t *testing.T) {
	remove, destroy := removalPlans(t)
	for name, plan := range map[string][]byte{"remove": remove, "destroy": destroy} {
		t.Run(name+" held answer", func(t *testing.T) {
			held, err := json.Marshal(api.ApprovalHeld{ID: "ap1", Expires: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC), Plan: plan})
			if err != nil {
				t.Fatal(err)
			}
			var out, errs bytes.Buffer
			if _, ok := reportHeldPlan(held, &out, &errs, false, nil, func(s string) string { return s }, nil); !ok || !strings.Contains(out.String(), removalPolicyNote) {
				t.Errorf("the held answer lacks the notes:\n%s", out.String())
			}
			if strings.Contains(out.String(), accessDigest) || strings.Contains(out.String(), "access_digest") {
				t.Errorf("the held answer shows the digest:\n%s", out.String())
			}
		})
	}
	t.Run("approvals", func(t *testing.T) {
		created := time.Date(2026, 11, 16, 11, 58, 30, 0, time.UTC)
		rows, err := json.Marshal([]api.ApprovalInfo{
			{ID: "ap1", Actor: "claude", Kind: "remove", Summary: "remove api", Plan: remove, Created: created, Expires: created.Add(15 * time.Minute), Status: "pending"},
			{ID: "ap2", Actor: "claude", Kind: "destroy", Summary: "destroy", Plan: destroy, Created: created, Expires: created.Add(15 * time.Minute), Status: "pending"},
		})
		if err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		if code := printApprovals(&out, &errs, rows, false, false); code != 0 {
			t.Fatalf("exit %d: %s", code, errs.String())
		}
		want := "\nap1: changes of api\n" +
			"  ingress  " + removalPolicyNote + "\n" +
			"  ingress  " + removalAppNote + "\n" +
			"\nap2: changes of \n" +
			"  access   " + removalDecision + "\n" +
			"  ingress  " + removalAppNote + "\n" +
			"  ingress  " + removalPolicyNote + "\n"
		if !strings.HasSuffix(out.String(), want) {
			t.Errorf("approvals lack the removal notes; want the suffix\n%s\ngot\n%s", want, out.String())
		}
		if strings.Contains(out.String(), accessDigest) {
			t.Errorf("approvals show the digest:\n%s", out.String())
		}
	})
}

// TestRemovalPreviewsRefuseAmbiguousAccessMembers checks that a removal or destroy preview whose Access members come in
// another case, or twice, is refused rather than read by whichever copy a decoder keeps.
func TestRemovalPreviewsRefuseAmbiguousAccessMembers(t *testing.T) {
	remove, destroy := removalPlans(t)
	digest := `"access_digest":"` + accessDigest + `"`
	// The destroy plan's own digest closes it; the app's comes first.
	outer := digest + `}}`
	for name, tc := range map[string]struct {
		plan    string
		destroy bool
	}{
		"remove case variant":         {strings.Replace(string(remove), digest, digest+`,"ACCESS_DIGEST":"invalid"`, 1), false},
		"remove duplicate":            {strings.Replace(string(remove), digest, `"access_digest":"invalid",`+digest, 1), false},
		"remove notes case variant":   {strings.Replace(string(remove), digest, digest+`,"Notes":[7]`, 1), false},
		"remove member case variant":  {strings.Replace(string(remove), `"remove":{`, `"Remove":{"access_digest":"invalid"},"remove":{`, 1), false},
		"destroy case variant":        {strings.Replace(string(destroy), outer, digest+`,"Access_Digest":"invalid"}}`, 1), true},
		"destroy duplicate":           {strings.Replace(string(destroy), outer, `"access_digest":"invalid",`+outer, 1), true},
		"destroy app case variant":    {strings.Replace(string(destroy), digest, digest+`,"ACCESS_DIGEST":"invalid"`, 1), true},
		"destroy app duplicate":       {strings.Replace(string(destroy), digest, `"access_digest":"invalid",`+digest, 1), true},
		"destroy apps case variant":   {strings.Replace(string(destroy), `"destroy":{`, `"destroy":{"APPS":[{"access_digest":"invalid"}],`, 1), true},
		"destroy member case variant": {strings.Replace(string(destroy), `"destroy":{`, `"DESTROY":{"access_digest":"invalid"},"destroy":{`, 1), true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.plan == string(remove) || tc.plan == string(destroy) {
				t.Fatal("the plan did not change")
			}
			var out, errs bytes.Buffer
			code := 0
			if tc.destroy {
				code = printDestroyPlan(&out, &errs, []byte(tc.plan), "dev")
			} else {
				code = printRemovePlan(&out, &errs, []byte(tc.plan))
			}
			if code == 0 || errs.String() != "invalid agent response\n" {
				t.Errorf("accepted: exit %d stdout %q stderr %q", code, out.String(), errs.String())
			}
		})
	}
}
