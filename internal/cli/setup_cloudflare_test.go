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

// setupCloudflareFixture writes a manifest whose Cloudflare block holds image and fields. starts says whether setup gets
// past the manifest and connects to the server.
func setupCloudflareFixture(t *testing.T, fields, image string, starts bool) string {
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
		if started := made[0] != nil; started != starts {
			t.Errorf("setup started SSH or activation: %v, want %v", started, starts)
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

func TestSetupCloudflareAcceptsOmittedFields(t *testing.T) {
	for name, fields := range map[string]string{
		"both":    "",
		"account": "    api_token_secret: EXISTING_TOKEN\n",
		"secret":  "    account_id: acct\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := setupCloudflareFixture(t, fields, "    image: cloudflare/cloudflared:2026.11.0\n", true)
			// The fixture's server is no Linux machine, so setup stops at its first check, after the manifest.
			code, out, errout := runSetupCmd("-e", "prod", "--host", "ops@s1", "--manifest-dir", dir)
			if code != 1 || !strings.Contains(out, "failed at check") {
				t.Fatalf("exit %d, stdout %q, stderr %q, want the server check to fail", code, out, errout)
			}
			if strings.Contains(errout, "Cloudflare configuration is incomplete") {
				t.Fatalf("setup asks for optional fields:\n%s", errout)
			}
		})
	}
}

func TestSetupCloudflareNoninteractiveCompatibility(t *testing.T) {
	t.Run("activated paths", testSetupCloudflareReportNoninteractiveCompatibility)
	for _, flags := range [][]string{nil, {"--json"}, {"--dry-run"}, {"--json", "--dry-run"}} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			for _, tc := range []struct{ name, fields, image, want string }{
				{"bad secret name", "    api_token_secret: bad/name\n", "    image: cloudflare/cloudflared:2026.11.0\n",
					"ingress.cloudflare.api_token_secret: invalid Cloudflare ingress"},
				{"missing image", "    account_id: acct\n", "", "ingress.cloudflare.image: invalid Cloudflare ingress"},
				{"unpinned image", "", "    image: cloudflare/cloudflared\n",
					"ingress.cloudflare.image: invalid Cloudflare image: a tag or digest is required"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					dir := setupCloudflareFixture(t, tc.fields, tc.image, false)
					args := append([]string{"-e", "prod", "--host", "ops@s1", "--manifest-dir", dir}, flags...)
					code, out, errout := runSetupCmd(args...)
					if code != 1 || out != "" {
						t.Fatalf("exit %d, stdout %q", code, out)
					}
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
					if len(problems) != 1 || !strings.Contains(errout, tc.want) {
						t.Fatalf("stderr %q, want only the problem %q", errout, tc.want)
					}
				})
			}
		})
	}
}
