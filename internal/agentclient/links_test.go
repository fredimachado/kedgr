package agentclient

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestProjectLinksFollowTheSelectedConfig(t *testing.T) {
	dir := t.TempDir()
	profiles := []struct{ config, file, project string }{
		{"config.json", "config.links.json", "shop"},
		{"work.json", "work.links.json", "blog"},
		{"team.conf", "team.conf.links.json", "team"},
		{"UPPER.JSON", "UPPER.links.json", "upper"},
		{"plain", "plain.links.json", "plain"},
	}
	for _, p := range profiles {
		config := filepath.Join(dir, p.config)
		if got := linksPath(config); got != filepath.Join(dir, p.file) {
			t.Fatalf("linksPath(%q) = %q, want %q", config, got, p.file)
		}
		if err := WriteProjectLinks(config, ProjectLinks{p.project: dir}); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range profiles {
		got, err := ReadProjectLinks(filepath.Join(dir, p.config))
		if err != nil || !reflect.DeepEqual(got, ProjectLinks{p.project: dir}) {
			t.Fatalf("profile %s = %v, %v", p.config, got, err)
		}
		data, err := os.ReadFile(filepath.Join(dir, p.file))
		want, marshalErr := json.MarshalIndent(ProjectLinks{p.project: dir}, "", "  ")
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if err != nil || string(data) != string(want)+"\n" {
			t.Fatalf("file %s = %q, %v", p.file, data, err)
		}
	}
}

func TestMissingProjectLinksAreEmpty(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "missing", "config.json")
	got, err := ReadProjectLinks(config)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("missing links = %v, %v; want non-nil empty map", got, err)
	}
	if _, err := os.Stat(filepath.Dir(config)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read created parent: %v", err)
	}
	if err := WriteProjectLinks(config, ProjectLinks{"shop": dir}); err != nil {
		t.Fatal(err)
	}
	if err := WriteProjectLinks(config, ProjectLinks{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(linksPath(config))
	if err != nil || string(data) != "{}\n" {
		t.Fatalf("last link removal = %q, %v", data, err)
	}
}

func TestProjectLinksContainOnlyProjectsAndAbsoluteDirectories(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	valid := ProjectLinks{"shop": filepath.Join(dir, "space here", "日本語", ".kedgr"), "blog": dir}
	if err := WriteProjectLinks(config, valid); err != nil {
		t.Fatal(err)
	}
	got, err := ReadProjectLinks(config)
	if err != nil || !reflect.DeepEqual(got, valid) {
		t.Fatalf("round trip = %v, %v", got, err)
	}
	for _, links := range []ProjectLinks{
		{"Bad": dir}, {"": dir}, {"shop/prod": dir}, {strings.Repeat("a", 64): dir},
		{"shop": "relative/path"}, {"shop": ""}, {"shop": dir + "\x00tail"},
	} {
		data, err := json.Marshal(links)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(string(data), func(t *testing.T) {
			before, err := os.ReadFile(linksPath(config))
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteProjectLinks(config, links); err == nil {
				t.Fatal("invalid links accepted for writing")
			}
			after, err := os.ReadFile(linksPath(config))
			if err != nil || string(before) != string(after) {
				t.Fatalf("invalid write changed file: %v", err)
			}
			if err := os.WriteFile(linksPath(config), data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadProjectLinks(config); err == nil {
				t.Fatal("invalid links accepted for reading")
			}
		})
	}
}

func TestBrokenProjectLinksAreNeverReplaced(t *testing.T) {
	absolute, err := json.Marshal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{
		`{broken-secret`, `null`, `[]`, `{"shop":null}`, `{"shop":12}`,
		`{"shop":` + string(absolute) + `,"shop":` + string(absolute) + `}`,
		`{} {}`, `{"shop":{"url":"secret-url","token_env":"SECRET"}}`,
	} {
		t.Run(data, func(t *testing.T) {
			config := filepath.Join(t.TempDir(), "config.json")
			path := linksPath(config)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := ReadProjectLinks(config)
			if err == nil || err.Error() != "invalid project links: "+TerminalSafe(path) {
				t.Fatalf("read error = %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || string(after) != data {
				t.Fatalf("broken file changed: %q, %v", after, err)
			}
		})
	}
	t.Run("directory", func(t *testing.T) {
		config := filepath.Join(t.TempDir(), "config.json")
		path := linksPath(config)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadProjectLinks(config); err == nil || err.Error() != "unreadable project links: "+TerminalSafe(path) {
			t.Fatalf("directory read error = %v", err)
		}
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			t.Fatalf("directory replaced: %v", err)
		}
	})
	t.Run("terminal safe filename", func(t *testing.T) {
		config := filepath.Join(t.TempDir(), "bad\x1b.json")
		if _, err := ReadProjectLinks(config); err != nil && strings.ContainsRune(err.Error(), '\x1b') {
			t.Fatalf("unsafe error: %q", err)
		}
		if err := WriteProjectLinks(config, ProjectLinks{"shop": "relative"}); err == nil || err.Error() != "invalid project links: "+TerminalSafe(linksPath(config)) {
			t.Fatalf("invalid write error = %v", err)
		}
	})
}

func TestProjectLinksLeaveConfigReadable(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	const original = `{"projects":{"shop":{"environments":{"prod":{"url":"http://127.0.0.1:7710","token_env":"SHOP_PROD"}}}}}`
	if err := os.WriteFile(config, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := ReadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, links := range []ProjectLinks{{"shop": dir}, {"blog": filepath.Join(dir, ".kedgr")}, {}} {
		if err := WriteProjectLinks(config, links); err != nil {
			t.Fatal(err)
		}
		after, err := ReadConfig(config)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatalf("config changed: %v, %v", after, err)
		}
		data, err := os.ReadFile(config)
		if err != nil || string(data) != original {
			t.Fatalf("config bytes changed: %q, %v", data, err)
		}
		data, err = os.ReadFile(linksPath(config))
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]string
		if err := json.Unmarshal(data, &object); err != nil || !reflect.DeepEqual(object, map[string]string(links)) {
			t.Fatalf("links contain unexpected data: %q, %v", data, err)
		}
	}
}
