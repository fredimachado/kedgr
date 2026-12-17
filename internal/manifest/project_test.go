package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLinkFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDiscoverLinkSelectsTheExactManifestDirectory(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"root", map[string]string{"kedgr.yml": "project: root\n"}, "."},
		{"hidden", map[string]string{".kedgr/kedgr.yml": "project: hidden\n"}, ".kedgr"},
		{"both", map[string]string{"kedgr.yml": "project: root\n", ".kedgr/kedgr.yml": "project: hidden\n"}, "."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeLinkFiles(t, tc.files)
			t.Chdir(dir)
			got, err := DiscoverLink(".")
			wantProject := tc.name
			if tc.name == "both" {
				wantProject = "root"
			}
			if err != nil || got.Dir != filepath.Join(dir, tc.want) || got.Project != wantProject {
				t.Fatalf("DiscoverLink = %+v, %v", got, err)
			}
			child := filepath.Join(dir, "child")
			if err := os.Mkdir(child, 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := DiscoverLink(child); err == nil {
				t.Fatal("searched parent")
			}
		})
	}
}

func TestDiscoverLinkStopsAtAnInvalidRoot(t *testing.T) {
	for _, body := range []string{"project: [", "project: demo\n---\nproject: demo\n", "project: demo\nproject: other\n", "project: demo\napps: nonsense\n", "project: Not Valid\n", "Project: demo\n", "project: 123\n"} {
		dir := writeLinkFiles(t, map[string]string{"kedgr.yml": body, ".kedgr/kedgr.yml": "project: hidden\n"})
		if got, err := DiscoverLink(dir); err == nil {
			t.Fatalf("accepted %q: %+v", body, got)
		}
	}
	dir := writeLinkFiles(t, map[string]string{".kedgr/kedgr.yml": "project: hidden\n"})
	if err := os.Mkdir(filepath.Join(dir, "kedgr.yml"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverLink(dir); err == nil {
		t.Fatal("accepted directory manifest")
	}
}

func TestDiscoverLinkNamesBothMissingFiles(t *testing.T) {
	dir := t.TempDir()
	_, err := DiscoverLink(dir)
	if err == nil {
		t.Fatal("accepted missing manifests")
	}
	for _, p := range []string{filepath.Join(dir, "kedgr.yml"), filepath.Join(dir, ".kedgr", "kedgr.yml")} {
		if !strings.Contains(err.Error(), p) {
			t.Fatalf("%v omits %s", err, p)
		}
	}
}

func TestProjectNameReadsTheBaseFileOnly(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"kedgr.yml":      "project: demo\nnetwork: demo\napps: nonsense\n",
		"kedgr.prod.yml": "project: other\n",
	})
	name, ok, err := ProjectName(dir)
	if name != "demo" || !ok || err != nil {
		t.Fatalf("ProjectName = %q, %v, %v", name, ok, err)
	}
}

func TestProjectNameIsAbsentWithoutAManifest(t *testing.T) {
	name, ok, err := ProjectName(t.TempDir())
	if name != "" || ok || err != nil {
		t.Fatalf("ProjectName = %q, %v, %v", name, ok, err)
	}
	name, ok, err = ProjectName(filepath.Join(t.TempDir(), "missing"))
	if name != "" || ok || err != nil {
		t.Fatalf("a missing directory: ProjectName = %q, %v, %v", name, ok, err)
	}
}

func TestProjectNameRefusesAnInvalidProject(t *testing.T) {
	for name, body := range map[string]string{
		"missing":    "network: demo\n",
		"invalid":    "project: Not Valid\n",
		"not text":   "project: [a]\n",
		"unreadable": "project: [\n",
	} {
		dir := writeLinkFiles(t, map[string]string{"kedgr.yml": body})
		got, ok, err := ProjectName(dir)
		if err == nil || !ok || got != "" {
			t.Errorf("%s: ProjectName = %q, %v, %v", name, got, ok, err)
		}
	}
}
