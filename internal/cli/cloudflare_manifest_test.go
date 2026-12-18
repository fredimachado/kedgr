package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/manifest"
)

func TestCloudflareSnippetNamesExactFileAndFields(t *testing.T) {
	const base = "project: demo\nnetwork: demo\ningress:\n  cloudflare:\n    image: cloudflare/cloudflared:2026.11.0\napps:\n  api:\n    kind: image\n    image: nginx\n    roles:\n      web: {}\n"
	for _, tc := range []struct {
		name, fields    string
		account, secret bool
	}{
		{"both", "", true, true},
		{"account", "    api_token_secret: EXISTING_TOKEN\n", true, false},
		{"secret", "    account_id: acct\n", false, true},
		{"complete", "    account_id: acct\n    api_token_secret: EXISTING_TOKEN\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			overlay := "ingress:\n  cloudflare:\n    dns: false\n" + tc.fields
			for name, content := range map[string]string{"kedgr.yml": base, "kedgr.prod.yml": overlay} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			prep, err := manifest.PrepareCloudflare(dir, "prod")
			if err != nil {
				t.Fatal(err)
			}
			got, err := cloudflareManifestSnippet(prep, "acct")
			if err != nil {
				t.Fatal(err)
			}
			if tc.account || tc.secret {
				want := "Cloudflare configuration is incomplete.\nAdd the following fields under the ingress.cloudflare mapping in kedgr.prod.yml and run connect again.\n\ningress:\n  cloudflare:\n"
				if tc.account {
					want += "    account_id: acct\n"
				}
				if tc.secret {
					want += "    api_token_secret: CLOUDFLARE_API_TOKEN\n"
				}
				if got != want {
					t.Fatalf("snippet = %q; want %q", got, want)
				}
			} else if got != "" {
				t.Fatalf("complete manifest got guidance %q", got)
			}
			if !tc.account {
				if _, err := cloudflareManifestSnippet(prep, "other"); err == nil {
					t.Fatal("conflicting account accepted")
				}
			}
			if tc.account {
				got, err = cloudflareManifestSnippet(prep, "")
				if err != nil || !strings.Contains(got, "<YOUR_CLOUDFLARE_ACCOUNT_ID>") || !strings.Contains(got, "Replace <YOUR_CLOUDFLARE_ACCOUNT_ID>") {
					t.Fatalf("missing visible placeholder: %q, %v", got, err)
				}
			}
			for name, content := range map[string]string{"kedgr.yml": base, "kedgr.prod.yml": overlay} {
				got, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || !bytes.Equal(got, []byte(content)) {
					t.Fatalf("%s changed", name)
				}
			}
		})
	}
}
