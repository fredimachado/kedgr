//go:build !kedgr_e2e

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/credstore"
	"kedgr/internal/version"
)

func TestCloudflareRuntimeIgnoresEveryHarnessOverride(t *testing.T) {
	prevVersion := version.Version
	t.Cleanup(func() { version.Version = prevVersion })
	version.Version = "dev"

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
		"CLIENT_ID":     "override-client-id",
		"NAMESPACE":     "override-namespace",
	} {
		t.Setenv("KEDGR_E2E_CLOUDFLARE_"+key, value)
	}
	t.Setenv("KEDGR_CLOUDFLARE_CLIENT_ID", "override-client-id")
	t.Setenv("KEDGR_CLOUDFLARE_NAMESPACE", "override-namespace")
	t.Setenv(credstore.StoreEnv, "none")
	runtime, err := cloudflareRuntimeForCLI()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.AuthorizeURL != "https://dash.cloudflare.com/oauth2/auth" || runtime.TokenURL != "https://dash.cloudflare.com/oauth2/token" || runtime.RevokeURL != "https://dash.cloudflare.com/oauth2/revoke" || runtime.CallbackURL != "http://127.0.0.1:18763/oauth/callback" || runtime.APIBase != cloudflare.DefaultBaseURL {
		t.Fatal("ordinary runtime selected a test endpoint")
	}
	wantDev := cfoauth.BuildIdentity()
	if runtime.StateDir != filepath.Join(config, "kedgr", "cloudflare") || runtime.ClientID != cfoauth.DevelopmentClientID || runtime.ClientID != wantDev.ClientID || runtime.Namespace != wantDev.Service {
		t.Fatalf("ordinary runtime selected unexpected state path or dev identity: dir=%q client=%q namespace=%q want=%+v", runtime.StateDir, runtime.ClientID, runtime.Namespace, wantDev)
	}
	for _, releaseVer := range []string{"v1.2.3", "v1.2.3-rc.1"} {
		version.Version = releaseVer
		prodRuntime, err := cloudflareRuntimeForCLI()
		if err != nil {
			t.Fatalf("cloudflareRuntimeForCLI(%s): %v", releaseVer, err)
		}
		wantProd := cfoauth.BuildIdentity()
		if prodRuntime.ClientID != cfoauth.ProductionClientID || prodRuntime.ClientID != wantProd.ClientID || prodRuntime.Namespace != wantProd.Service {
			t.Fatalf("release runtime (%s) selected unexpected identity: client=%q namespace=%q want=%+v", releaseVer, prodRuntime.ClientID, prodRuntime.Namespace, wantProd)
		}
	}
	version.Version = "dev"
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
