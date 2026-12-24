package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/releasesig"
	"kedgr/internal/selfupdate"
	"kedgr/internal/selfupdate/selfupdatetest"
	"kedgr/internal/setup"
	"kedgr/internal/version"
)

func init() { selfupdatetest.HelperMain() }

func updateFixture(t *testing.T) (selfupdate.Config, *selfupdatetest.Site, []byte) {
	t.Helper()
	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "kedgr.exe")
	if err := os.WriteFile(target, previousUpdateBinary(binary), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := selfupdate.Config{Current: "v2.0.0", OS: runtime.GOOS, Arch: runtime.GOARCH, Executable: target, Base: site.Server.URL + "/dl", LatestURL: site.Server.URL + "/latest", Keys: selfupdatetest.Keys(), Client: site.Server.Client()}
	original := updateConfig
	updateConfig = func() (selfupdate.Config, error) { return cfg, nil }
	t.Cleanup(func() { updateConfig = original })
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
	site.Publish("v2.1.0", selfupdate.AssetName(cfg.OS, cfg.Arch), binary)
	return cfg, site, binary
}

// Keep a real helper executable while making the installed copy distinguishable from the release.
func previousUpdateBinary(binary []byte) []byte {
	return append(bytes.Clone(binary), []byte("previous release")...)
}

func TestUpdateUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"extra"}, "usage: kedgr update [--check] [--version VERSION] [--json]"},
		{[]string{"--"}, "usage: kedgr update [--check] [--version VERSION] [--json]"},
		{[]string{"--", "x"}, "usage: kedgr update [--check] [--version VERSION] [--json]"},
		{[]string{"--nope"}, "unknown flag --nope\n" + updateUsage},
		{[]string{"--version"}, "usage: kedgr update [--check] [--version VERSION] [--json]"},
		{[]string{"--check", "--version"}, "usage: kedgr update [--check] [--version VERSION] [--json]"},
		{[]string{"--version", "2.1.0"}, "--version must be a release version such as v2.1.0\n" + updateUsage},
		{[]string{"--version", "dev"}, "--version must be a release version such as v2.1.0\n" + updateUsage},
		{[]string{"--version", "--check", "--version", "v2.1.0"}, "--version requires a value, but the next word is the flag --check\n" + updateUsage},
		{[]string{"--version", "--json"}, "--version requires a value, but the next word is the flag --json\n" + updateUsage},
		{[]string{"--version", "v2.1.0", "--version", "dev"}, "--version must be a release version such as v2.1.0\n" + updateUsage},
		{[]string{"--json", "--version", "dev"}, "--version must be a release version such as v2.1.0\n" + updateUsage},
		{[]string{"--version", ""}, "--version must be a release version such as v2.1.0\n" + updateUsage},
		{[]string{"--version", "--"}, "usage: kedgr update [--check] [--version VERSION] [--json]"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			original := updateConfig
			t.Cleanup(func() { updateConfig = original })
			updateConfig = func() (selfupdate.Config, error) {
				t.Error("updateConfig called for invalid usage")
				return selfupdate.Config{}, nil
			}
			code, out, errs := runCLI(append([]string{"update"}, tc.args...)...)
			if code != 2 || out != "" || errs != tc.want+"\n" {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %q", code, out, errs, tc.want)
			}
		})
	}
}

func TestUpdateCommandUpdates(t *testing.T) {
	cfg, _, binary := updateFixture(t)
	code, out, errs := runCLI("update")
	want := "updated kedgr v2.0.0 to v2.1.0\nthe previous binary is at " + cfg.Executable + ".old\nagents keep their version: run kedgr setup to upgrade one\n"
	if code != 0 || errs != "" || out != want {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	got, err := os.ReadFile(cfg.Executable)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatal("target was not replaced")
	}
	old, err := os.ReadFile(cfg.Executable + ".old")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(old, previousUpdateBinary(binary)) {
		t.Fatal("previous binary bytes changed")
	}
}

func TestUpdateJSON(t *testing.T) {
	for _, refusal := range []bool{false, true} {
		t.Run(map[bool]string{false: "updated", true: "refusal"}[refusal], func(t *testing.T) {
			cfg, _, _ := updateFixture(t)
			if refusal {
				cfg.Current = "dev"
				updateConfig = func() (selfupdate.Config, error) { return cfg, nil }
			}
			code, out, errs := runCLI("update", "--json")
			var got map[string]any
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatalf("stdout %q: %v", out, err)
			}
			want := map[string]any{"ok": true, "status": "updated", "current": "v2.0.0", "version": "v2.1.0", "path": cfg.Executable, "previous": cfg.Executable + ".old"}
			if refusal {
				want = map[string]any{"ok": false, "error": "this CLI is a development build: kedgr update replaces a release only"}
				if code != 1 || errs != want["error"].(string)+"\n" {
					t.Fatalf("exit %d, stderr %q", code, errs)
				}
			} else if code != 0 || errs != "" {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("JSON = %#v, want %#v", got, want)
			}
		})
	}
}

func TestUpdateCheckAndCurrentOutput(t *testing.T) {
	for _, tc := range []struct {
		name, current string
		args          []string
		want          string
		wantReqs      []string
	}{
		{"available", "v2.0.0", []string{"--check"}, "kedgr v2.1.0 is available; this CLI is v2.0.0\n", []string{"/latest", "/dl/v2.1.0/checksums.txt", "/dl/v2.1.0/checksums.txt.sig"}},
		{"current latest", "v2.1.0", nil, "kedgr v2.1.0 is the latest release\n", []string{"/latest"}},
		{"current pinned", "v2.1.0", []string{"--version", "v2.1.0"}, "kedgr v2.1.0 is already installed\n", nil},
		{"newer", "v2.2.0", nil, "kedgr v2.2.0 is newer than the latest release v2.1.0\n", []string{"/latest"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, site, binary := updateFixture(t)
			cfg.Current = tc.current
			updateConfig = func() (selfupdate.Config, error) { return cfg, nil }
			code, out, errs := runCLI(append([]string{"update"}, tc.args...)...)
			if code != 0 || errs != "" || out != tc.want {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
			}
			got, err := os.ReadFile(cfg.Executable)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, previousUpdateBinary(binary)) {
				t.Fatal("target changed")
			}
			if gotReqs := site.Requests(); !slices.Equal(gotReqs, tc.wantReqs) {
				t.Fatalf("requests %v, want %v", gotReqs, tc.wantReqs)
			}
		})
	}
}

func TestUpdateRefusalExitCode(t *testing.T) {
	cfg, site, _ := updateFixture(t)
	cfg.Current = "dev"
	updateConfig = func() (selfupdate.Config, error) { return cfg, nil }
	code, out, errs := runCLI("update")
	if code != 1 || out != "" || errs != "this CLI is a development build: kedgr update replaces a release only\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	if len(site.Requests()) != 0 {
		t.Fatalf("requests %v", site.Requests())
	}
}

func TestUpdateConfig(t *testing.T) {
	for _, tc := range []struct {
		raw, base, latest string
		bad               bool
	}{
		{"", setup.DefaultReleaseURL, "https://github.com/fredimachado/kedgr/releases/latest", false},
		{"http://127.0.0.1:9/x", "http://127.0.0.1:9/x", "", false},
		{"http://example.com", "", "", true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			t.Setenv("KEDGR_RELEASE_URL", tc.raw)
			cfg, err := updateConfig()
			if tc.bad {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Base != tc.base || cfg.LatestURL != tc.latest {
				t.Fatalf("base %q, latest %q", cfg.Base, cfg.LatestURL)
			}
			var markers []string
			if runtime.GOOS == "linux" {
				markers = setup.AgentMarkers()
			}
			if !reflect.DeepEqual(cfg.AgentMarkers, markers) {
				t.Fatalf("markers %v, want %v", cfg.AgentMarkers, markers)
			}
			if !reflect.DeepEqual(cfg.Keys, releasesig.Keys) {
				t.Fatal("wrong signing keys")
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Current != version.Version || cfg.OS != runtime.GOOS || cfg.Arch != runtime.GOARCH || cfg.Executable != exe {
				t.Fatalf("config %#v", cfg)
			}
		})
	}
}
