//go:build !kedgr_e2e

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/credstore"
)

func TestCloudflareRuntimeIgnoresEveryHarnessOverride(t *testing.T) {
	config := isolatedUserConfig(t)
	stateDir := filepath.Join(t.TempDir(), "must-not-open")
	for key, value := range map[string]string{
		"AUTHORIZE_URL": "http://127.0.0.1:18787/oauth2/auth",
		"TOKEN_URL":     "http://127.0.0.1:18787/oauth2/token",
		"REVOKE_URL":    "http://127.0.0.1:18787/oauth2/revoke",
		"API_BASE":      "http://127.0.0.1:18787/client/v4",
		"CALLBACK_URL":  "http://127.0.0.1:0/oauth/callback",
		"STATE_DIR":     stateDir,
		"STORE":         "files",
	} {
		t.Setenv("KEDGR_E2E_CLOUDFLARE_"+key, value)
	}
	t.Setenv(credstore.StoreEnv, "none")
	runtime, err := cloudflareRuntimeForCLI()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.AuthorizeURL != "https://dash.cloudflare.com/oauth2/auth" || runtime.TokenURL != "https://dash.cloudflare.com/oauth2/token" || runtime.RevokeURL != "https://dash.cloudflare.com/oauth2/revoke" || runtime.CallbackURL != "http://127.0.0.1:18763/oauth/callback" || runtime.APIBase != cloudflare.DefaultBaseURL {
		t.Fatal("ordinary runtime selected a test endpoint")
	}
	if runtime.StateDir != filepath.Join(config, "kedgr", "cloudflare") || runtime.ClientID != "4d57d89324b4ae9ba33877926986badf" || runtime.Namespace != "kedgr-cloudflare-dev-4d57d89324b4ae9ba33877926986badf" {
		t.Fatalf("ordinary runtime selected unexpected state path or identity: dir=%q client=%q namespace=%q", runtime.StateDir, runtime.ClientID, runtime.Namespace)
	}
	if runtime.SessionStore == nil {
		t.Fatal("ordinary runtime missing store factory")
	}
	store, err := runtime.SessionStore("synthetic-test-service")
	if err != nil || !credstore.Disabled(store) {
		t.Fatal("ordinary runtime ignored disabled storage")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatal("ordinary runtime opened harness storage")
	}
	t.Setenv(credstore.StoreEnv, "invalid-secret-sentinel")
	if _, err := cloudflareRuntimeForCLI(); err == nil {
		t.Fatal("invalid store selection accepted")
	}
	t.Setenv(credstore.StoreEnv, "")
	enabled, err := cloudflareRuntimeForCLI()
	if err != nil {
		t.Fatal(err)
	}
	// Constructing the wrapper and reading Name do not call the OS backend.
	store, err = enabled.SessionStore("synthetic-test-service")
	if err != nil || store.Name() != credstore.OS("synthetic-test-service").Name() {
		t.Fatal("ordinary runtime did not select the OS store wrapper")
	}
}
