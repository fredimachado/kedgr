package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/setup"
)

func goldenSetupHelp(t *testing.T) string {
	t.Helper()
	t.Setenv("KEDGR_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	code, out, errs := runCLI("help", "setup")
	if code != 0 || errs != "" {
		t.Fatalf("help setup exit %d, stderr %q", code, errs)
	}
	return out
}

func goldenTrivySetup(t *testing.T) string {
	t.Helper()
	t.Setenv("NO_COLOR", "1")
	dir, _, _, _ := twoServerTrivyFixture(t, nil, nil)
	code, out, errs := runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--enable-trivy")
	if code != 0 || errs != "" {
		t.Fatalf("setup Trivy exit %d, stderr %q\n%s", code, errs, out)
	}
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "trivy v") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("expected two server scanner steps, got %q", out)
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestTrivySetupHelpAndGuide(t *testing.T) {
	help := goldenSetupHelp(t)
	if !strings.Contains(help, "[--binary PATH]...") {
		t.Error("setup help must show repeatable --binary")
	}
	for _, flag := range []string{"--enable-trivy", "--trivy-hour", "--disable-trivy"} {
		if !strings.Contains(help, flag) {
			t.Errorf("setup help missing %s", flag)
		}
	}
	guide, err := os.ReadFile("../../docs/user-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	samples, err := readGuideSamples(string(guide))
	if err != nil {
		t.Fatal(err)
	}
	captures := map[string]string{
		"setup-trivy-coverage.golden": goldenTrivyRefusal(t, "coverage"),
		"setup-trivy-upgrade.golden":  goldenTrivyRefusal(t, "upgrade"),
		"setup-trivy-identity.golden": goldenTrivyRefusal(t, "identity"),
		"help-setup.golden":           help,
		"setup-servers.golden":        goldenSetupServers(t),
		"setup-trivy.golden":          goldenTrivySetup(t),
	}
	for name, capture := range captures {
		checkGolden(t, filepath.Join("testdata", name), capture, *updateGolden)
		found := false
		for _, sample := range samples {
			if sample.name == name {
				found = true
				checkGuideSample(t, sample, capture)
			}
		}
		if !found {
			t.Errorf("docs/user-guide.md: no sample for %s", name)
		}
	}
}

func goldenTrivyRefusal(t *testing.T, kind string) string {
	t.Helper()
	t.Setenv("NO_COLOR", "1")
	dir, mgr, box, _ := twoServerTrivyFixture(t, nil, nil)
	want := coverageRefusal
	switch kind {
	case "coverage":
		agentOnlyTrivyManifest(t, dir)
	case "upgrade":
		mgr.base.serverIDsResult = &setup.Result{Code: 2, Stderr: []byte("agent requires --config\n")}
		want = inventoryRefusal
	case "identity":
		box.nodeID = ""
		want = identityRefusal
	}
	code, out, errs := runSetupCtx(t.Context(), "-e", "p5", "--manifest-dir", dir, "--disable-trivy")
	if code != 1 || errs != "" {
		t.Fatalf("Trivy refusal exit=%d stderr=%q output=%s", code, errs, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, want) {
			return strings.TrimSpace(line) + "\n"
		}
	}
	t.Fatalf("missing Trivy refusal %q in %s", want, out)
	return ""
}
