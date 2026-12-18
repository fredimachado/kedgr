package cfoauth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
	"kedgr/internal/version"
)

func setVersionForTest(t *testing.T, v string) {
	t.Helper()
	prev := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = prev })
}

func TestCloudflareBuildIdentity(t *testing.T) {
	const (
		wantProdID      = "a9dab8c40f80a026dbd6e85ae4af999f"
		wantDevID       = "4d57d89324b4ae9ba33877926986badf"
		wantProdService = "kedgr-cloudflare-prod-" + wantProdID
		wantDevService  = "kedgr-cloudflare-dev-" + wantDevID
	)

	if ProductionClientID != wantProdID {
		t.Fatalf("ProductionClientID = %q, want %q", ProductionClientID, wantProdID)
	}
	if DevelopmentClientID != wantDevID {
		t.Fatalf("DevelopmentClientID = %q, want %q", DevelopmentClientID, wantDevID)
	}

	// Environment variables must never override the build-selected OAuth identity.
	for _, env := range []string{
		"KEDGR_CLOUDFLARE_CLIENT_ID",
		"KEDGR_CLOUDFLARE_NAMESPACE",
		"KEDGR_CLOUDFLARE_ENV",
		"KEDGR_E2E_CLOUDFLARE_CLIENT_ID",
		"KEDGR_E2E_CLOUDFLARE_NAMESPACE",
	} {
		t.Setenv(env, "override-sentinel")
	}

	cases := []struct {
		name        string
		buildVer    string
		wantID      string
		wantService string
	}{
		{
			name:        "development-default",
			buildVer:    "dev",
			wantID:      wantDevID,
			wantService: wantDevService,
		},
		{
			name:        "development-vcs",
			buildVer:    "dev (abc1234)",
			wantID:      wantDevID,
			wantService: wantDevService,
		},
		{
			name:        "development-empty",
			buildVer:    "",
			wantID:      wantDevID,
			wantService: wantDevService,
		},
		{
			name:        "release-stable",
			buildVer:    "v1.2.3",
			wantID:      wantProdID,
			wantService: wantProdService,
		},
		{
			name:        "release-candidate",
			buildVer:    "v1.2.3-rc.1",
			wantID:      wantProdID,
			wantService: wantProdService,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setVersionForTest(t, tc.buildVer)
			got := BuildIdentity()
			if got.ClientID != tc.wantID || got.Service != tc.wantService {
				t.Fatalf("BuildIdentity() for %q = %+v, want {ClientID:%q Service:%q}", tc.buildVer, got, tc.wantID, tc.wantService)
			}
			if got.Service == credstore.Service {
				t.Fatalf("BuildIdentity() reused agent credential service %q", got.Service)
			}
		})
	}

	t.Run("namespace-isolation", func(t *testing.T) {
		setVersionForTest(t, "dev")
		devID := BuildIdentity()
		setVersionForTest(t, "v1.0.0")
		prodID := BuildIdentity()

		if devID.ClientID == prodID.ClientID || devID.Service == prodID.Service {
			t.Fatalf("dev and prod identities must be distinct: dev=%+v prod=%+v", devID, prodID)
		}

		// Simulate one OS credential backend partitioned by service name.
		services := map[string]*credtest.Memory{}
		storeFor := func(service string) *credtest.Memory {
			s, ok := services[service]
			if !ok {
				s = credtest.NewMemory()
				services[service] = s
			}
			return s
		}

		fake, srv := newTestFakeServer(t)
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		scopes := []string{ScopeAccountSettingsRead, ScopeZoneRead, ScopeOfflineAccess}
		lockDir := t.TempDir()

		devClient := newTestClient(t, srv.URL, devID.ClientID)
		devClient.now = func() time.Time { return now }
		devMgr, err := NewManager(devClient, storeFor(devID.Service), lockDir)
		if err != nil {
			t.Fatal(err)
		}
		devMgr.now = func() time.Time { return now }

		prodClient := newTestClient(t, srv.URL, prodID.ClientID)
		prodClient.now = func() time.Time { return now }
		prodMgr, err := NewManager(prodClient, storeFor(prodID.Service), lockDir)
		if err != nil {
			t.Fatal(err)
		}
		prodMgr.now = func() time.Time { return now }

		// Save a session in the development namespace: invisible in production and agent namespaces.
		info := loginThroughFake(t, devMgr, fake, devID.ClientID, "grant-dev", scopes, 3600)
		if info.State != StateSignedIn || !info.Persistent {
			t.Fatalf("dev login info = %+v, want signed_in + persistent", info)
		}
		prodInfo, err := prodMgr.Inspect(context.Background())
		if err != nil {
			t.Fatalf("prod Inspect: %v", err)
		}
		if prodInfo.State != StateSignedOut || prodInfo.Persistent {
			t.Fatalf("prod saw dev session: %+v", prodInfo)
		}
		if storeFor(credstore.Service).Len() != 0 {
			t.Fatalf("agent service %q unexpectedly populated", credstore.Service)
		}

		// Even if a dev payload is copied into the prod service, prod rejects the mismatched client ID.
		devRaw, err := storeFor(devID.Service).Get(sessionKey)
		if err != nil {
			t.Fatalf("dev store Get: %v", err)
		}
		if err := storeFor(prodID.Service).Set(sessionKey, devRaw); err != nil {
			t.Fatalf("prod store Set: %v", err)
		}
		if _, err := prodMgr.Inspect(context.Background()); !errors.Is(err, ErrCorruptSession) {
			t.Fatalf("prod Inspect of dev payload err = %v, want ErrCorruptSession", err)
		}
		if _, err := storeFor(prodID.Service).Delete(sessionKey); err != nil {
			t.Fatalf("prod store Delete: %v", err)
		}

		// Save a session in the production namespace: invisible to a fresh dev logout.
		prodLogin := loginThroughFake(t, prodMgr, fake, prodID.ClientID, "grant-prod", scopes, 3600)
		if prodLogin.State != StateSignedIn || !prodLogin.Persistent {
			t.Fatalf("prod login info = %+v, want signed_in + persistent", prodLogin)
		}
		if _, err := devMgr.Logout(context.Background(), false); err != nil {
			t.Fatalf("dev Logout: %v", err)
		}
		afterDevLogout, err := prodMgr.Inspect(context.Background())
		if err != nil || afterDevLogout.State != StateSignedIn || !afterDevLogout.Persistent {
			t.Fatalf("dev logout disturbed prod session: info=%+v err=%v", afterDevLogout, err)
		}
		devAfterLogout, err := devMgr.Inspect(context.Background())
		if err != nil || devAfterLogout.State != StateSignedOut {
			t.Fatalf("dev Inspect after logout = %+v err=%v, want signed_out", devAfterLogout, err)
		}
		if !strings.HasPrefix(devID.Service, "kedgr-cloudflare-dev-") || !strings.HasPrefix(prodID.Service, "kedgr-cloudflare-prod-") {
			t.Fatalf("unexpected service prefixes: dev=%q prod=%q", devID.Service, prodID.Service)
		}
	})
}
