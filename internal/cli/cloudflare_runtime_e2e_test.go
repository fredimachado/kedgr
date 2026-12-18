//go:build kedgr_e2e

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"kedgr/internal/cfoauth"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/version"
)

func cloudflareHarnessEnvironment(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"KEDGR_E2E_CLOUDFLARE_AUTHORIZE_URL": "http://127.0.0.1:18787/oauth2/auth",
		"KEDGR_E2E_CLOUDFLARE_TOKEN_URL":     "http://127.0.0.1:18787/oauth2/token",
		"KEDGR_E2E_CLOUDFLARE_REVOKE_URL":    "http://127.0.0.1:18787/oauth2/revoke",
		"KEDGR_E2E_CLOUDFLARE_API_BASE":      "http://127.0.0.1:18787/client/v4",
		"KEDGR_E2E_CLOUDFLARE_CALLBACK_URL":  "http://127.0.0.1:0/oauth/callback",
		"KEDGR_E2E_CLOUDFLARE_STATE_DIR":     filepath.Join(t.TempDir(), "oauth-session"),
		"KEDGR_E2E_CLOUDFLARE_STORE":         "files",
	}
}

func TestCloudflareHarnessStorageFailureReturnsNoStore(t *testing.T) {
	env := cloudflareHarnessEnvironment(t)
	for key, value := range env {
		t.Setenv(key, value)
	}
	path := filepath.Join(t.TempDir(), "private-path-sentinel")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEDGR_E2E_CLOUDFLARE_STATE_DIR", path)
	runtime, err := cloudflareRuntimeForCLI()
	if err != nil {
		t.Fatal(err)
	}
	store, err := runtime.SessionStore(runtime.Namespace)
	if err == nil || store != nil || !errors.Is(err, credstore.ErrUnavailable) {
		t.Fatal("failed fixture storage returned a store")
	}
	if strings.Contains(err.Error(), path) {
		t.Fatal("fixture error leaked path")
	}
}

func TestCloudflareHarnessResolutionIsLazy(t *testing.T) {
	isolatedUserConfig(t)
	for key := range cloudflareHarnessEnvironment(t) {
		t.Setenv(key, "")
	}
	var out, errout bytes.Buffer
	if code := Run([]string{"version"}, &out, &errout); code != 0 {
		t.Fatal("version resolved incomplete OAuth runtime")
	}
	if code := Run([]string{"version", "unexpected"}, &out, &errout); code != 2 {
		t.Fatal("invalid arguments did not fail before runtime resolution")
	}
}

func TestCloudflareHarnessCannotReachRealStore(t *testing.T) {
	env := cloudflareHarnessEnvironment(t)
	t.Setenv(credstore.StoreEnv, "none")
	for key, value := range env {
		t.Setenv(key, value)
	}
	assertRefused := func(t *testing.T) {
		t.Helper()
		got, err := cloudflareRuntimeForCLI()
		if err == nil || !reflect.DeepEqual(got, cloudflareRuntime{}) {
			t.Fatal("incomplete or unsafe runtime was accepted")
		}
		if strings.Contains(err.Error(), "secret-sentinel") {
			t.Fatal("runtime error leaked input")
		}
		if _, err := os.Stat(env["KEDGR_E2E_CLOUDFLARE_STATE_DIR"]); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused runtime opened fixture storage")
		}
	}
	for key := range env {
		t.Run("missing_"+key, func(t *testing.T) { t.Setenv(key, ""); assertRefused(t) })
	}
	for _, tc := range []struct{ key, value string }{
		{"AUTHORIZE_URL", "https://dash.cloudflare.com/oauth2/auth"},
		{"TOKEN_URL", "http://192.0.2.1:18787/oauth2/token"},
		{"REVOKE_URL", "http://localhost.invalid:18787/oauth2/revoke"},
		{"API_BASE", "http://secret-sentinel@127.0.0.1:18787/client/v4"},
		{"TOKEN_URL", "http://127.0.0.1:18787/oauth2/token?secret-sentinel"},
		{"TOKEN_URL", "http://127.0.0.1:18787/oauth2/token#secret-sentinel"},
		{"AUTHORIZE_URL", "http://127.0.0.1:0/oauth2/auth"},
		{"API_BASE", "http://127.0.0.1:65536/client/v4"},
		{"CALLBACK_URL", "http://127.0.0.1:0/wrong"},
		{"CALLBACK_URL", "https://127.0.0.1:18763/oauth/callback"},
		{"CALLBACK_URL", "http://192.0.2.1:0/oauth/callback"},
		{"STATE_DIR", "relative/secret-sentinel"},
		{"STORE", "os"},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) { t.Setenv("KEDGR_E2E_CLOUDFLARE_"+tc.key, tc.value); assertRefused(t) })
	}
	prevVersion := version.Version
	t.Cleanup(func() { version.Version = prevVersion })
	for _, buildVer := range []string{"dev", "v1.2.3", "v1.2.3-rc.1"} {
		version.Version = buildVer
		rt, err := cloudflareRuntimeForCLI()
		if err != nil {
			t.Fatalf("cloudflareRuntimeForCLI(%s): %v", buildVer, err)
		}
		if rt.ClientID != cloudflareTestClientID || rt.Namespace != cloudflareTestNamespace || !strings.HasPrefix(rt.Namespace, "kedgr-cloudflare-e2e-") {
			t.Fatalf("harness (%s) selected a real client or namespace: client=%q namespace=%q", buildVer, rt.ClientID, rt.Namespace)
		}
		if rt.ClientID == cfoauth.ProductionClientID || rt.ClientID == cfoauth.DevelopmentClientID {
			t.Fatalf("harness (%s) selected a real OAuth client: %q", buildVer, rt.ClientID)
		}
	}
	version.Version = prevVersion

	runtime, err := cloudflareRuntimeForCLI()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.CallbackURL != env["KEDGR_E2E_CLOUDFLARE_CALLBACK_URL"] || runtime.StateDir != env["KEDGR_E2E_CLOUDFLARE_STATE_DIR"] {
		t.Fatal("runtime ignored test callback or isolated state")
	}
	if runtime.SessionStore == nil {
		t.Fatal("runtime missing fixture store factory")
	}
	for _, namespace := range []string{
		"",
		credstore.Service,
		cloudflareTestNamespace + "-other",
		cfoauth.ServiceName("prod", cfoauth.ProductionClientID),
		cfoauth.ServiceName("dev", cfoauth.DevelopmentClientID),
	} {
		store, err := runtime.SessionStore(namespace)
		if err == nil || store != nil {
			t.Fatal("harness accepted a real credential namespace")
		}
	}
	store, err := runtime.SessionStore(runtime.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.(*credtest.Files); !ok {
		t.Fatal("harness did not select the isolated file store")
	}
	key := credstore.Key{Variable: "oauth-session"}
	if err := store.Set(key, "synthetic-session"); err != nil {
		t.Fatal(err)
	}
	second, err := runtime.SessionStore(runtime.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := second.Get(key); err != nil || got != "synthetic-session" {
		t.Fatal("harness did not share isolated store")
	}
	t.Setenv("KEDGR_E2E_CLOUDFLARE_STORE", "none")
	disabled, err := cloudflareRuntimeForCLI()
	if err != nil {
		t.Fatal(err)
	}
	none, err := disabled.SessionStore(disabled.Namespace)
	if err != nil || !credstore.Disabled(none) {
		t.Fatal("explicit disabled OAuth mode ignored")
	}
	t.Setenv("KEDGR_E2E_CLOUDFLARE_STATE_DIR", "")
	if _, err := cloudflareRuntimeForCLI(); err == nil {
		t.Fatal("disabled store bypassed storage isolation")
	}
}
