package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
)

// The decision and notes below are what the agent's planner says for a hostname losing its protection and for the users
// of a narrowed policy (TestAccessDryRunExplainsLiveChanges in internal/deploy).
const (
	accessPublic  = "api.example.com becomes public; Kedgr removes the route's Access guard, then deletes its Access application"
	accessUpdated = "access policy family changes for every hostname that uses it"
	accessRelogin = "web.example.com: users will log in again after the access policy changes"
	// accessDigest is the form of the plan's Access digest: "sha256:" and 64 lowercase hex digits.
	accessDigest = "sha256:5d41402abc4b2a76b9719d911017c592ae9c4f1e5d41402abc4b2a76b9719d91"
)

// accessIngress is the ingress decision of a deploy plan for app whose change of api.example.com carries the JSON value
// access, with the shared policy and re-login notes.
func accessIngress(app, access string) string {
	return `{"tunnel":"demo-dev","tunnel_id":"t1","dns":true,"changes":[{"hostname":"api.example.com","app":"` + app + `","role":"web","route":"change","dns":"keep","target":"http://demo-dev-api-web:8080","previous":"http://demo-dev-api-web:8080","access":` + access +
		`}],"notes":["` + accessUpdated + `","` + accessRelogin + `"],"access_digest":"` + accessDigest + `"}`
}

func TestAccessDecisionSurvivesCLIValidation(t *testing.T) {
	decision, _ := json.Marshal(accessPublic) //nolint:errcheck // A string always marshals.
	malformed := map[string]string{"null": `null`, "boolean": `true`, "number": `7`, "object": `{"text":"x"}`}
	imagePlanWith := func(access string) string {
		return fmt.Sprintf(`{"app":"api","image":%q,"tag":"stable","roles":["web"],"ingress":%s,"diff":{"changes":[{"area":"ingress","change":"~ api.example.com becomes public"}]}}`, fieldDiffImage, accessIngress("api", access))
	}
	// A protected environment checks the plan before showing it, as an unprotected one does before deploying.
	protected := func(plan string) *selectionAgent {
		return &selectionAgent{policy: `{"project":"demo","environment":"dev","protected":true,"effective_protected":true}`, resolved: fmt.Sprintf(`{"image":%q,"tag":"stable"}`, fieldDiffImage), plan: plan}
	}
	const protectedManifest = "protected: true\n" + versionsManifest

	t.Run("single tag text", func(t *testing.T) {
		code, out, errs := runSelection(t, protected(imagePlanWith(string(decision))), protectedManifest, "--version", "stable", "--dry-run")
		if code != 0 || !strings.Contains(out, "\n    access: "+accessPublic+"\n") || !strings.Contains(out, "\n    - "+accessUpdated+"\n    - "+accessRelogin+"\n") {
			t.Errorf("exit %d stderr %q, text preview lost the decision:\n%s", code, errs, out)
		}
	})

	t.Run("single tag JSON", func(t *testing.T) {
		code, out, errs := runSelection(t, protected(imagePlanWith(string(decision))), protectedManifest, "--version", "stable", "--dry-run", "--json")
		var plan api.DeployPlan
		if code != 0 || json.Unmarshal([]byte(out), &plan) != nil || plan.Ingress == nil || len(plan.Ingress.Changes) != 1 ||
			plan.Ingress.Changes[0].Access != accessPublic || !slices.Equal(plan.Ingress.Notes, []string{accessUpdated, accessRelogin}) {
			t.Errorf("exit %d stderr %q, JSON preview lost the decision:\n%s", code, errs, out)
		}
	})

	t.Run("detailed diff", func(t *testing.T) {
		removed := `{"base":17,"fields":[{"path":["ingress","api.example.com","access"],"before":"family"},{"path":["ingress","api.example.com","access"],"note":"api.example.com becomes public"}]}`
		cfg, _ := planDiffAgent(t, strings.TrimSuffix(fieldImagePlan("v1", `{"changes":[{"area":"ingress","change":"~ api.example.com becomes public"}]}`, removed), "}")+`,"ingress":`+accessIngress("api", string(decision))+`}`)
		var out, errs bytes.Buffer
		code := Run([]string{"deploy", "api", "--version", "v1", "--dry-run", "--diff", "-e", "dev", "--config", cfg, "--manifest-dir", apiManifestDir(t)}, &out, &errs)
		block := fieldHeading + "  ingress:\n    api.example.com:\n      - access: family\n      access: api.example.com becomes public\n"
		if got := fieldOutputBlock(out.String()); code != 0 || got != block || !strings.Contains(out.String(), "\n    access: "+accessPublic+"\n") || !strings.Contains(out.String(), "\n    - "+accessRelogin+"\n") {
			t.Errorf("exit %d stderr %q, field block %q, output:\n%s", code, errs.String(), got, out.String())
		}
		// The note row of a public transition carries no values.
		both := strings.Replace(removed, `"note":`, `"before":"family","note":`, 1)
		cfg, _ = planDiffAgent(t, strings.TrimSuffix(fieldImagePlan("v1", `{"changes":[{"area":"ingress","change":"~ api.example.com becomes public"}]}`, both), "}")+`,"ingress":`+accessIngress("api", string(decision))+`}`)
		out.Reset()
		errs.Reset()
		if code := Run([]string{"deploy", "api", "--version", "v1", "--dry-run", "--diff", "-e", "dev", "--config", cfg, "--manifest-dir", apiManifestDir(t)}, &out, &errs); code == 0 || !strings.Contains(errs.String(), "invalid agent deploy plan") {
			t.Errorf("note row with a value accepted: exit %d stdout %q stderr %q", code, out.String(), errs.String())
		}
	})

	t.Run("compose batch", func(t *testing.T) {
		m := &manifest.Manifest{Project: "demo", Network: "demo", Apps: map[string]manifest.App{"zstack": {Kind: "compose", File: "compose.yml", Hostnames: []manifest.ComposeHostname{{Hostname: "api.example.com", Service: "web", Port: 80}}}}}
		req := api.DeployRequest{App: "zstack", DryRun: true}
		data := func(access string) []byte {
			return []byte(`{"app":"zstack","image":"","roles":[],"blockers":[],"compose":{"project":"demo-dev-zstack","services":[{"name":"web","action":"keep"}],"volumes":[]},"ingress":` + accessIngress("zstack", access) + `}`)
		}
		if err := batchPlan(data(string(decision)), m, "dev", req, "", "", "", false); err != nil {
			t.Errorf("batch refused a valid decision: %v", err)
		}
		for name, value := range malformed {
			if err := batchPlan(data(value), m, "dev", req, "", "", "", false); err == nil || err.Error() != "invalid agent deploy plan" {
				t.Errorf("batch accepted a %s decision: %v", name, err)
			}
		}
	})

	t.Run("single tag refuses malformed decisions", func(t *testing.T) {
		for name, value := range malformed {
			code, out, _ := runSelection(t, protected(imagePlanWith(value)), protectedManifest, "--version", "stable", "--dry-run")
			if code == 0 || strings.Contains(out, "api.example.com") {
				t.Errorf("%s decision accepted: exit %d\n%s", name, code, out)
			}
		}
	})

	t.Run("single tag refuses malformed digests", func(t *testing.T) {
		for name, value := range map[string]string{"null": `null`, "number": `7`, "empty": `""`, "short": `"sha256:abc"`, "other hash": `"md5:5d41402abc4b2a76b9719d911017c592"`} {
			plan := strings.Replace(imagePlanWith(string(decision)), `"access_digest":"`+accessDigest+`"`, `"access_digest":`+value, 1)
			code, out, _ := runSelection(t, protected(plan), protectedManifest, "--version", "stable", "--dry-run")
			if code == 0 || strings.Contains(out, "api.example.com") {
				t.Errorf("%s digest accepted: exit %d\n%s", name, code, out)
			}
		}
	})

	t.Run("removal", func(t *testing.T) {
		const removal = "api.example.com: Kedgr deletes its Access application after the route is removed"
		data := []byte(`{"app":"api","image":"","roles":[],"remove":{"app":"api","kind":"image","services":["demo-dev-api-web"],"ingress":[{"hostname":"api.example.com","app":"api","role":"web","route":"remove","dns":"remove","access":"` + removal + `"}]}}`)
		var out, errs bytes.Buffer
		if code := printRemovePlan(&out, &errs, data); code != 0 || !strings.Contains(out.String(), "\n  api.example.com: route remove, DNS remove; "+removal+"\n") {
			t.Errorf("exit %d stderr %q, removal preview lost the decision:\n%s", code, errs.String(), out.String())
		}
	})
}
