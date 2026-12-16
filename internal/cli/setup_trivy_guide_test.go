package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		"help-setup.golden":    help,
		"setup-servers.golden": goldenSetupServers(t),
		"setup-trivy.golden":   goldenTrivySetup(t),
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
