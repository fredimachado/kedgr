package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/api"
)

var updateGolden = flag.Bool("update", false, "rewrite CLI output golden files")

func checkGolden(t *testing.T, path, got string, update bool) {
	t.Helper()
	got = strings.ReplaceAll(got, "\r\n", "\n")
	if update {
		if err := os.WriteFile(path, []byte(got), 0644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	want := strings.ReplaceAll(string(data), "\r\n", "\n")
	if want == got {
		return
	}
	wantLines, gotLines := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wantLines) || i < len(gotLines); i++ {
		if i >= len(wantLines) {
			t.Errorf("%s:%d: unexpected line %q", path, i+1, gotLines[i])
			return
		}
		if i >= len(gotLines) {
			t.Errorf("%s:%d: missing line %q", path, i+1, wantLines[i])
			return
		}
		if wantLines[i] != gotLines[i] {
			t.Errorf("%s:%d: got %q, want %q", path, i+1, gotLines[i], wantLines[i])
			return
		}
	}
}

// goldenPS is the output of ps for an agent that lists these apps.
func goldenPS(t *testing.T, apps []api.App) string {
	t.Setenv("NO_COLOR", "1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/demo/environments/dev/apps" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewEncoder(w).Encode(apps); err != nil {
			t.Errorf("encode apps: %v", err)
		}
	}))
	defer server.Close()
	code, out, errs := runCLI("ps", "-e", "dev", "--config", ingressCLIConfig(t, server.URL))
	if code != 0 || errs != "" {
		t.Fatalf("ps exit %d, stderr %q", code, errs)
	}
	return out
}

// appsOnTwoServers are two managed image apps: api with one replica on desktop, and web with one on desktop and one on
// worker-1.
func appsOnTwoServers() []api.App {
	managed := true
	one, two := uint64(1), uint64(2)
	replica := func(image, server string) api.Replica {
		return api.Replica{State: "running", Health: "healthy", Image: image, Server: server}
	}
	return []api.App{
		{Ref: api.AppRef{Kind: "image", Name: "api"}, Managed: &managed, AppKey: "api", DockerName: "demo-dev-api-web", Roles: []api.Role{
			{Name: "web", Desired: &one, Running: 1, Replicas: []api.Replica{replica("reg/api:v1", "desktop")}}}},
		{Ref: api.AppRef{Kind: "image", Name: "web"}, Managed: &managed, AppKey: "web", DockerName: "demo-dev-web-main", Roles: []api.Role{
			{Name: "main", Desired: &two, Running: 2, Replicas: []api.Replica{replica("reg/web:v1", "worker-1"), replica("reg/web:v1", "desktop")}}}},
	}
}

func TestCLIOutput(t *testing.T) {
	cases := map[string]func(*testing.T) string{
		"setup-trivy-coverage.golden": func(t *testing.T) string { return goldenTrivyRefusal(t, "coverage") },
		"setup-trivy-upgrade.golden":  func(t *testing.T) string { return goldenTrivyRefusal(t, "upgrade") },
		"setup-trivy-identity.golden": func(t *testing.T) string { return goldenTrivyRefusal(t, "identity") },
		"setup-trivy.golden":          goldenTrivySetup,
		"help-setup.golden":           goldenSetupHelp,
		"help-secret-set.golden": func(t *testing.T) string {
			t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			code, out, errs := runCLI("secret", "set", "--help")
			if code != 0 || errs != "" {
				t.Fatalf("secret set help exit %d, stderr %q", code, errs)
			}
			return out
		},
		"setup-summary.golden":          goldenSetup,
		"setup-servers.golden":          goldenSetupServers,
		"doctor.golden":                 goldenDoctor,
		"checks-accept.golden":          goldenChecksAccept,
		"held-deploy.golden":            goldenHeldDeploy,
		"skill-install.golden":          func(t *testing.T) string { return goldenSkillInstall(t, false) },
		"skill-install-refusal.golden":  func(t *testing.T) string { return goldenSkillInstall(t, true) },
		"compose-version.golden":        func(t *testing.T) string { return goldenVersionRefusal(t, true) },
		"image-version-required.golden": func(t *testing.T) string { return goldenVersionRefusal(t, false) },
		"server-list.golden":            goldenServerList,
		"help.golden": func(t *testing.T) string {
			t.Setenv("KEDGR_ENV", "dev")
			t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			code, out, errs := runCLI("--help")
			if code != 0 || errs != "" {
				t.Fatalf("--help exit %d, stderr %q", code, errs)
			}
			return out
		},
		"help-deploy.golden": func(t *testing.T) string {
			t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			code, out, errs := runCLI("help", "deploy")
			if code != 0 || errs != "" {
				t.Fatalf("help deploy exit %d, stderr %q", code, errs)
			}
			return out
		},
		"help-context.golden": func(t *testing.T) string {
			t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			code, out, errs := runCLI("help", "context")
			if code != 0 || errs != "" {
				t.Fatalf("context help exit %d, stderr %q", code, errs)
			}
			return out
		},
		"help-cloudflare.golden": func(t *testing.T) string {
			t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			code, out, errs := runCLI("help", "cloudflare")
			if code != 0 || errs != "" {
				t.Fatalf("cloudflare help exit %d, stderr %q", code, errs)
			}
			return out
		},
		"backup-list.golden": func(t *testing.T) string {
			var out, errs bytes.Buffer
			if code := printBackups(&out, &errs, []byte(backupEntries), false); code != 0 || errs.Len() != 0 {
				t.Fatalf("backup list exit %d, stderr %q", code, errs.String())
			}
			return out.String()
		},
		"backup-run.golden": func(t *testing.T) string {
			code, out, errs := runBackup(t, &backupAgent{finishAt: 1, final: changedBackup})
			if code != 0 || errs != "" {
				t.Fatalf("backup run exit %d, stderr %q", code, errs)
			}
			return out
		},
		"ps.golden": func(t *testing.T) string {
			zero := uint64(0)
			managed := true
			return goldenPS(t, []api.App{{Ref: api.AppRef{Kind: "image", Name: "web"}, Managed: &managed, AppKey: "web", DockerName: "demo-dev-web-main", Roles: []api.Role{{Name: "main", Desired: &zero, Replicas: []api.Replica{}}}}})
		},
		"ps-servers.golden": func(t *testing.T) string { return goldenPS(t, appsOnTwoServers()) },
	}
	guide, err := os.ReadFile("../../docs/user-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	samples, err := readGuideSamples(string(guide))
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string][]guideSample)
	for _, sample := range samples {
		if _, ok := cases[sample.name]; !ok {
			t.Errorf("docs/user-guide.md:%d: unknown golden %s", sample.line-2, sample.name)
			continue
		}
		byName[sample.name] = append(byName[sample.name], sample)
	}
	for name, capture := range cases {
		t.Run(strings.TrimSuffix(name, ".golden"), func(t *testing.T) {
			got := capture(t)
			t.Run("golden", func(t *testing.T) { checkGolden(t, filepath.Join("testdata", name), got, *updateGolden) })
			t.Run("guide", func(t *testing.T) {
				if len(byName[name]) == 0 {
					t.Errorf("docs/user-guide.md: no sample for %s", name)
				}
				for _, sample := range byName[name] {
					checkGuideSample(t, sample, got)
				}
			})
		})
	}
}
