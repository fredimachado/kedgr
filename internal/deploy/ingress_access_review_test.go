package deploy

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// applyAccess runs an ingress apply of m and returns the operation.
func applyAccess(f *ingressFixture, id string, m manifest.Manifest, replace bool) state.Operation {
	return f.run(Request{DeployRequest: api.DeployRequest{RequestID: id, Kind: "ingress", Manifest: m, ReplaceExisting: replace}})
}

func revocationsOf(log []string) []string {
	var out []string
	for _, w := range log {
		if strings.HasPrefix(w, "revoke_tokens:") {
			out = append(out, w)
		}
	}
	return out
}

// TestAccessRevocationFollowsEachWrite checks that the users of a narrowed policy, and of a rebound application, lose
// their sessions right after that write. A later failure in the same run must not lose the revocation: the retry no
// longer sees the narrowing or the rebind.
func TestAccessRevocationFollowsEachWrite(t *testing.T) {
	t.Run("narrowed policy, then a failed policy update", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api", "web")
		declare := func(family, ops string) manifest.Manifest {
			return protectedManifest(t, accessDecl(`{"family":{"emails":[`+family+`]},"ops":{"emails":[`+ops+`]}}`, ""),
				imageApp("api", "family", accessHost), imageApp("web", "ops", accessSibling))
		}
		f.applyIngress("apply", declare(`"a@example.com","b@example.com"`, `"c@example.com","d@example.com"`))
		apps, family, ops := liveApps(t, f), livePolicy(t, f, "family"), livePolicy(t, f, "ops")
		narrowed := declare(`"a@example.com"`, `"c@example.com"`)
		n := writeCount(f)
		f.cf.FailRequests("PUT", "/accounts/"+ingressAccount+"/access/policies/"+ops.ID, http.StatusInternalServerError)
		if op := applyAccess(f, "fail", narrowed, false); op.State != "failed" || op.Err != string(errAccessUpdate) {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		want := []string{"policy_update:" + family.ID, "revoke_tokens:" + apps[accessHost].ID, "injected_failure:HTTP 500"}
		if got := writeLog(f, n); !slices.Equal(got, want) {
			t.Errorf("failed run wrote %q, want %q", got, want)
		}
		f.cf.ClearFailures()
		m := writeCount(f)
		f.applyIngress("retry", narrowed)
		want = []string{"policy_update:" + ops.ID, "revoke_tokens:" + apps[accessSibling].ID}
		if got := writeLog(f, m); !slices.Equal(got, want) {
			t.Errorf("retry wrote %q, want %q", got, want)
		}
		all := revocationsOf(writeLog(f, n))
		if !slices.Equal(all, []string{"revoke_tokens:" + apps[accessHost].ID, "revoke_tokens:" + apps[accessSibling].ID}) {
			t.Errorf("revocations over both runs %q, want each application once", all)
		}
	})
	t.Run("rebound application, then a failed application update", func(t *testing.T) {
		f := newIngressFixture(t)
		seedApps(t, f.store, "api", "web")
		declare := func(apiPolicy, session string) manifest.Manifest {
			return protectedManifest(t, accessDecl(`{"family":{"emails":["a@example.com","b@example.com"]},"ops":{"emails":["a@example.com"]}}`, session),
				imageApp("api", apiPolicy, accessHost), imageApp("web", "family", accessSibling))
		}
		f.applyIngress("apply", declare("family", ""))
		apps := liveApps(t, f)
		rebound := declare("ops", "24h")
		n := writeCount(f)
		f.cf.FailRequests("PUT", "/accounts/"+ingressAccount+"/access/apps/"+apps[accessSibling].ID, http.StatusInternalServerError)
		if op := applyAccess(f, "fail", rebound, false); op.State != "failed" || op.Err != string(errAccessUpdate) {
			t.Fatalf("apply %s: %s", op.State, op.Err)
		}
		ops := livePolicy(t, f, "ops")
		want := []string{"policy_create:" + ops.ID, "app_update:" + apps[accessHost].ID, "revoke_tokens:" + apps[accessHost].ID, "injected_failure:HTTP 500"}
		if got := writeLog(f, n); !slices.Equal(got, want) {
			t.Errorf("failed run wrote %q, want %q", got, want)
		}
		f.cf.ClearFailures()
		m := writeCount(f)
		f.applyIngress("retry", rebound)
		if got := writeLog(f, m); !slices.Equal(got, []string{"app_update:" + apps[accessSibling].ID}) {
			t.Errorf("retry wrote %q", got)
		}
		if all := revocationsOf(writeLog(f, n)); !slices.Equal(all, []string{"revoke_tokens:" + apps[accessHost].ID}) {
			t.Errorf("revocations over both runs %q, want the rebound application once", all)
		}
	})
}
