package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/manifest"
)

func setupCloudflareFixture(t *testing.T, fields, image string) string {
	t.Helper()
	made := withSetupRunner(t, &setupServer{})
	// Exercise the absent config directory macOS gets in an empty home.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "not-created"))
	input, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = input
	t.Cleanup(func() { os.Stdin = oldStdin; input.Close() })
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if made[0] != nil {
			t.Error("setup started SSH or activation")
		}
		entries, err := os.ReadDir(configDir)
		if (err != nil && !errors.Is(err, fs.ErrNotExist)) || len(entries) != 0 {
			t.Errorf("setup wrote user configuration: %v", err)
		}
	})
	oldRuntime, oldHidden := cloudflareRuntimeProvider, hiddenInput
	t.Cleanup(func() { cloudflareRuntimeProvider, hiddenInput = oldRuntime, oldHidden })
	cloudflareRuntimeProvider = func() (cloudflareRuntime, error) {
		t.Fatal("setup accessed Cloudflare or the credential store during manifest loading")
		return cloudflareRuntime{}, nil
	}
	hiddenInput = func() (func(context.Context) ([]byte, error), bool) {
		t.Fatal("setup prompted during manifest loading")
		return nil, false
	}
	dir := t.TempDir()
	files := map[string]string{
		"kedgr.yml":      "project: demo\napps:\n  api:\n    kind: image\n    image: nginx\n    roles:\n      web: {}\n",
		"kedgr.prod.yml": "ingress:\n  cloudflare:\n" + image + fields,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != len(files) {
			t.Errorf("manifest directory changed: %v", err)
		}
		for name, content := range files {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != content {
				t.Errorf("%s changed: %v", name, err)
			}
		}
	})
	return dir
}

func TestSetupCloudflareMissingFieldsOnlyPrintGuidance(t *testing.T) {
	for _, tc := range []struct {
		name, fields    string
		account, secret bool
	}{
		{"both", "", true, true},
		{"account", "    api_token_secret: EXISTING_TOKEN\n", true, false},
		{"secret", "    account_id: acct\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := setupCloudflareFixture(t, tc.fields, "    image: cloudflare/cloudflared:2026.11.0\n")
			code, out, errout := runSetupCmd("-e", "prod", "--host", "ops@s1", "--manifest-dir", dir)
			if code != 1 || out != "" {
				t.Fatalf("exit %d, stdout %q", code, out)
			}
			want := "Cloudflare configuration is incomplete.\nAdd the following fields under the ingress.cloudflare mapping in kedgr.prod.yml.\n"
			if tc.account {
				want += "Replace <YOUR_CLOUDFLARE_ACCOUNT_ID> with your Cloudflare account ID.\n"
			}
			want += "\ningress:\n  cloudflare:\n"
			if tc.account {
				want += "    account_id: <YOUR_CLOUDFLARE_ACCOUNT_ID>\n"
			}
			if tc.secret {
				want += "    api_token_secret: CLOUDFLARE_API_TOKEN\n"
			}
			if !strings.Contains(errout, want) {
				t.Fatalf("missing exact file and snippet:\n%s", errout)
			}
			if strings.Contains(errout, "run connect again") || !strings.Contains(errout, "After editing the manifest, run kedgr setup again.") {
				t.Fatalf("wrong setup follow-up: %s", errout)
			}
			if tc.account && (!strings.Contains(errout, "kedgr cloudflare login") || !strings.Contains(errout, "kedgr cloudflare accounts")) {
				t.Fatalf("missing account discovery guidance: %s", errout)
			}
		})
	}
}

func TestSetupCloudflareNoninteractiveCompatibility(t *testing.T) {
	t.Run("activated paths", testSetupCloudflareReportNoninteractiveCompatibility)
	var ordinaryGuidance string
	for _, flags := range [][]string{nil, {"--json"}, {"--dry-run"}, {"--json", "--dry-run"}} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			for _, image := range []string{"    image: cloudflare/cloudflared:2026.11.0\n", "", "    image: cloudflare/cloudflared\n"} {
				dir := setupCloudflareFixture(t, "    api_token_secret: EXISTING_TOKEN\n", image)
				args := append([]string{"-e", "prod", "--host", "ops@s1", "--manifest-dir", dir}, flags...)
				code, out, errout := runSetupCmd(args...)
				if code != 1 || out != "" {
					t.Fatalf("exit %d, stdout %q", code, out)
				}
				if image == "    image: cloudflare/cloudflared:2026.11.0\n" {
					if !strings.Contains(errout, "account_id: <YOUR_CLOUDFLARE_ACCOUNT_ID>") {
						t.Fatalf("missing guidance: %s", errout)
					}
					if ordinaryGuidance == "" {
						ordinaryGuidance = errout
					} else if errout != ordinaryGuidance {
						t.Fatalf("noninteractive guidance differs: %q; want %q", errout, ordinaryGuidance)
					}
				} else {
					_, err := manifest.Load(dir, "prod")
					problems, ok := err.(manifest.Problems)
					if !ok {
						t.Fatalf("expected validation problems: %v", err)
					}
					var want strings.Builder
					printProblems(&want, problems, !slices.Contains(flags, "--json"))
					if errout != want.String() {
						t.Fatalf("ordinary validation changed: %q; want %q", errout, want.String())
					}
				}
			}
		})
	}
}
