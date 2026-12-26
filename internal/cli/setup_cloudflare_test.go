package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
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

// TestSetupOptionalCloudflareFields runs setup for a manifest whose Cloudflare block holds only the image.
func TestSetupOptionalCloudflareFields(t *testing.T) {
	imageOnly := strings.NewReplacer("    account_id: acct-shop\n", "", "    api_token_secret: CF_TOKEN\n", "", "    dns: true\n", "", "    tunnel: shop-prod\n", "").Replace(connectBaseManifest)
	// activated is a setup that has just activated the agent, over an image-only manifest.
	activated := func(t *testing.T) *setupCloudflareReportFixture {
		t.Helper()
		f := newSetupCloudflareReportFixture(t, true)
		path := filepath.Join(f.guide.dir, "kedgr.yml")
		if err := os.WriteFile(path, []byte(imageOnly), 0600); err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Load(f.guide.dir, "prod")
		if err != nil {
			t.Fatal(err)
		}
		f.from, err = setupSettings(f.guide.dir, "prod", "", "", false, m)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if got, err := os.ReadFile(path); err != nil || string(got) != imageOnly {
				t.Errorf("setup changed the manifest: %v\n%s", err, got)
			}
		})
		return f
	}

	t.Run("activation", func(t *testing.T) {
		f := activated(t)
		reads := fakeTerminalLines(t, "1", "must-not-be-read")
		code, out, errs := f.run()
		f.guide.agent.mu.Lock()
		defer f.guide.agent.mu.Unlock()
		cred := f.guide.agent.credential
		if code != 0 || reads.Load() != 1 || cred.SecretName != "CLOUDFLARE_API_TOKEN" || cred.Current == nil || cred.Current.AccountID != "acct-shop" {
			t.Fatalf("exit %d reads %d credential %+v: %s%s", code, reads.Load(), cred, out, errs)
		}
		if !strings.Contains(out, "Cloudflare connected.") || strings.Contains(out, "set the secrets") || !strings.Contains(out, "apply the managed ingress:") {
			t.Fatalf("next steps after a connected credential:\n%s", out)
		}
	})

	t.Run("redirected output", func(t *testing.T) {
		f := activated(t)
		var outBuf, errBuf bytes.Buffer
		cloudflareIsTTY = func(v any) bool { return v != &outBuf }
		reads := fakeTerminalLines(t, "must-not-be-read")
		before := len(f.guide.fake.Calls())
		code := writeSetupReport(context.Background(), f.flags, f.from, f.report, f.session, &outBuf, &errBuf)
		out, errs := outBuf.String(), errBuf.String()
		if code != 0 || reads.Load() != 0 || len(f.guide.fake.Calls()) != before || strings.Contains(out+errs, "Sign in with Cloudflare") {
			t.Fatalf("exit %d reads %d, want no prompt and no Cloudflare call: %s%s", code, reads.Load(), out, errs)
		}
		if !strings.Contains(out, "set the secrets the manifest names: kedgr secret set NAME -e prod") || !strings.Contains(out, "apply the managed ingress:") {
			t.Fatalf("next steps:\n%s", out)
		}
	})

	t.Run("recovery", func(t *testing.T) {
		f := activated(t)
		var pending atomic.Bool
		setupCloudflarePendingInstall(f, false, &pending)
		reads := fakeTerminalLines(t, "1", "must-not-be-read")
		code, out, errs := f.run()
		if code != 0 || reads.Load() != 1 || !pending.Load() {
			t.Fatalf("exit %d reads %d pending %v: %s%s", code, reads.Load(), pending.Load(), out, errs)
		}
		if !strings.Contains(out, "finish Cloudflare credential configuration: ") || !strings.Contains(out, "kedgr cloudflare connect --context shop/prod --config "+shellDoubleQuote(f.guide.cfg)+" --resume") ||
			strings.Contains(out, "still missing") || strings.Contains(out, "set the secrets") {
			t.Fatalf("next steps after a held credential:\n%s", out)
		}
	})

	t.Run("invalid input", func(t *testing.T) {
		const image = "    image: cloudflare/cloudflared:2026.11.0\n"
		for _, tc := range []struct{ name, fields, image, want string }{
			{"secret name", "    api_token_secret: bad/name\n", image, "ingress.cloudflare.api_token_secret: invalid Cloudflare ingress"},
			{"reserved secret name", "    api_token_secret: TUNNEL_TOKEN\n", image, "TUNNEL_TOKEN is reserved for managed ingress"},
			{"no image", "    dns: false\n", "", "ingress.cloudflare.image: invalid Cloudflare ingress"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// The fixture fails the test if setup reaches SSH or changes a file.
				dir := setupCloudflareFixture(t, tc.fields, tc.image, false)
				code, out, errout := runSetupCmd("-e", "prod", "--host", "ops@s1", "--manifest-dir", dir)
				if code != 1 || out != "" || !strings.Contains(errout, tc.want) {
					t.Fatalf("exit %d, stdout %q, stderr %q, want %q", code, out, errout, tc.want)
				}
			})
		}
	})
}
