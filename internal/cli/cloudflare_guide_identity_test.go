//go:build !kedgr_e2e

package cli

import (
	"strings"
	"testing"

	"kedgr/internal/cfoauth"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/version"
)

func TestCloudflareGuideUsesBuildIdentity(t *testing.T) {
	f := newCloudflareGuideFixture(t, false)
	oldVersion := version.Version
	t.Cleanup(func() { version.Version = oldVersion })
	runtime, err := cloudflareRuntimeProvider()
	if err != nil {
		t.Fatal(err)
	}
	stores := map[string]*credtest.Memory{}
	var services []string
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		// Keep production identity selection, with every endpoint and store isolated.
		build, err := cloudflareRuntimeForCLI()
		if err != nil {
			return cloudflareRuntime{}, err
		}
		rt := runtime
		rt.ClientID, rt.Namespace = build.ClientID, build.Namespace
		rt.SessionStore = func(service string) (credstore.Store, error) {
			services = append(services, service)
			if stores[service] == nil {
				stores[service] = credtest.NewMemory()
			}
			return stores[service], nil
		}
		return rt, nil
	}
	for i, build := range []string{"dev", "v1.2.3", "dev"} {
		version.Version = build
		f.agent.mu.Lock()
		f.agent.credential.Current = nil
		f.agent.credential.Mode = "missing"
		f.agent.credential.SecretName = ""
		f.agent.credential.Checks = nil
		f.agent.mu.Unlock()
		fakeTerminalLines(t, "1")
		code, out, errs := f.run()
		if code != 0 || !strings.Contains(out+errs, "Sign in with Cloudflare") {
			t.Fatalf("%s sign-in failed: exit %d, %s%s", build, code, out, errs)
		}
		want := cfoauth.BuildIdentity().Service
		if len(services) == 0 || services[len(services)-1] != want {
			t.Fatalf("%s used the wrong credential namespace", build)
		}
		wantBrowsers := int32(i + 1)
		if i == 2 {
			wantBrowsers = 2
		}
		if f.browsers.Load() != wantBrowsers {
			t.Fatalf("%s reused the wrong namespace: browser count %d, want %d", build, f.browsers.Load(), wantBrowsers)
		}
	}
	if len(stores) != 2 {
		t.Fatalf("credential namespaces = %d, want 2", len(stores))
	}
}
