package deploy

import (
	"strings"
	"testing"
)

func TestLegacyReasonVocabularyIsFrozen(t *testing.T) {
	// Ensure the three frozen legacy sets have no duplicate entries across sets.
	for s := range legacyPublicCategories {
		if _, dup := legacyPublicRefusals[s]; dup {
			t.Errorf("duplicate legacy entry %q in categories and refusals", s)
		}
		if _, dup := legacySafeOperationErrors[s]; dup {
			t.Errorf("duplicate legacy entry %q in categories and safeOperationErrors", s)
		}
	}
	for s := range legacyPublicRefusals {
		if _, dup := legacySafeOperationErrors[s]; dup {
			t.Errorf("duplicate legacy entry %q in refusals and safeOperationErrors", s)
		}
	}

	positivePublic := []string{
		"image resolution failed: registry refused the credentials",
		"image resolution failed: image tag not found",
		"image resolution failed: timeout",
		"image resolution failed: check failed",
		"secret LATE_DB is not set",
		"secret REG_PASS is a registry password, not a workload secret",
		"secret CF_TOK is a managed Cloudflare credential, not a workload secret",
		"role web/worker has no health check; set health on the role or add a HEALTHCHECK to its image",
		"rollback release is outside retained history; choose a release from kedgr history",
		"server b runs an older kedgr node that cannot run Compose; upgrade it with kedgr setup",
		"server worker1 is unreachable",
		"server worker1 runs a different CPU architecture; backups there are not supported yet",
		"run timed out after 1s",
		"adoption selector must match the running digest",
		"adoption would change volume data; align the manifest first",
		"backup key unavailable",
		"target volume already exists; choose an unused name",
		"operation cancelled",
		"compose up failed",
		"pre-deploy backup failed",
		"post-deploy backup failed",
		"Cloudflare API token secret unavailable",
		"managed Cloudflare credential does not cover the required account or zones; run kedgr cloudflare connect",
		"image pull failed",
		"bound service unavailable",
		"app web changed since its version was read: it runs sha256:0123456789ab now, not sha256:fedcba987654; deploy it again",
		"app web role main: no ready, active server matches its placement",
		"app web: server b has not joined the cluster",
		"app web: server b has not joined the cluster; set it up with kedgr setup",
		"app web: server c has no kedgr.server label; set it up with kedgr setup",
		"app web keeps its data on server node1; moving it to node2 is not supported. Back up its volumes, remove the app with its volumes, then deploy it on node2 and restore",
		"retained volume data remains on server node1 and could not be reached",
		"volume data on node1 is in use; stop what uses it and run the removal again",
		"service db exited with code 1",
		"no running container for db/postgres",
		"network name shared is shared by roles web/main and api/main",
		"name proj-env-web-main is taken by another project or environment on this server",
	}
	for _, s := range positivePublic {
		if !PublicMessage(s) {
			t.Errorf("PublicMessage(%q) = false, want true", s)
		}
		if got := LegacyOperationError(s); got != s {
			t.Errorf("LegacyOperationError(%q) = %q, want %q", s, got, s)
		}
	}

	// Historical fixed safeOperationError categories remain outside PublicMessage where existing tests require it,
	// while LegacyOperationError accepts them.
	safeOnly := []string{
		"Docker unavailable",
		"deployment preflight failed",
		"recovery resolved by admin",
		"image inspection failed",
		"service recovery required",
		"invalid bound service",
	}
	for _, s := range safeOnly {
		if PublicMessage(s) {
			t.Errorf("PublicMessage(%q) = true, want false (safe-operation-error only)", s)
		}
		if got := LegacyOperationError(s); got != s {
			t.Errorf("LegacyOperationError(%q) = %q, want %q", s, got, s)
		}
	}

	negative := []string{
		"",
		"private Docker or SQLite detail",
		"applied release unavailable",
		"secret BAD NAME is not set",
		"secret LATE_DB is not set\ninjected",
		"server bad host is unreachable",
		"role web/worker has no health check; set health on the role or add a HEALTHCHECK to its image\nextra",
		"adoption would change volume bad name; align the manifest first",
	}
	for _, s := range negative {
		if PublicMessage(s) {
			t.Errorf("PublicMessage(%q) = true, want false", s)
		}
		wantErr := "operation failed"
		if s == "" {
			wantErr = ""
		}
		if got := LegacyOperationError(s); got != wantErr {
			t.Errorf("LegacyOperationError(%q) = %q, want %q", s, got, wantErr)
		}
	}

	// Legacy reason projection: printable ASCII <= 300 bytes kept; failed falls back to recognised error then "operation failed".
	for _, tc := range []struct {
		name, state, errText, reasonText, want string
	}{
		{"failed keeps safe reason", "failed", "rollout failed", "role web: task exited with code 1", "role web: task exited with code 1"},
		{"failed falls back to recognised error", "failed", "secret LATE_DB is not set", "", "secret LATE_DB is not set"},
		{"failed drops non-printable reason and falls back", "failed", "private detail", "bad\nline", "operation failed"},
		{"failed drops >300-byte reason and falls back", "failed", "deployment preflight failed", strings.Repeat("a", 301), "deployment preflight failed"},
		{"succeeded with empty reason stays empty", "succeeded", "", "", ""},
		{"recovery_required with unsafe reason stays empty", "recovery_required", "service recovery required", "bad\nline", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := LegacyOperationReason(tc.state, tc.errText, tc.reasonText); got != tc.want {
				t.Errorf("LegacyOperationReason(%q, %q, %q) = %q, want %q", tc.state, tc.errText, tc.reasonText, got, tc.want)
			}
		})
	}
}
