package agentclient

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"kedgr/internal/dirtest"
)

func TestPutAddsAnEntryAndKeepsTheOthers(t *testing.T) {
	c := mustParseConfig(t, twoProjects)
	changed, err := c.Put("sliceup", "staging", Environment{URL: "http://10.0.0.4:7710", TokenEnv: "SU_STAGING"})
	if err != nil || !changed {
		t.Fatalf("Put: changed=%v err=%v", changed, err)
	}
	if c.Projects["sliceup"].Environments["staging"] != (Environment{URL: "http://10.0.0.4:7710", TokenEnv: "SU_STAGING"}) {
		t.Fatalf("new entry: %+v", c.Projects["sliceup"].Environments["staging"])
	}
	if c.Projects["sliceup"].Environments["prod"] != (Environment{URL: "http://10.0.0.2:7710", TokenEnv: "SU_TOKEN"}) ||
		c.Projects["sliceup"].Environments["dev"] != (Environment{URL: "http://10.0.0.3:7710", TokenEnv: "SU_DEV_TOKEN"}) ||
		c.Projects["cardiotennis"].Environments["prod"] != (Environment{URL: "http://10.0.0.1:7710", TokenEnv: "CT_TOKEN"}) {
		t.Fatalf("other entries: %+v", c)
	}
}

func TestPutRefuses(t *testing.T) {
	good := Environment{URL: "http://127.0.0.1:9000", TokenEnv: "KEDGR_TEST_TOKEN"}
	longHost := strings.Repeat("a", 64)
	const spacedHost, escapeHost = "bad label", "rack\x1b"
	const hostLabelRefusal = "invalid host label: a label is a name for the server, 1 to 63 ASCII letters and digits, '.', '_' or '-', starting with a letter or digit; it is not USER@SERVER"
	for _, tc := range []struct {
		name, project, env string
		e                  Environment
		want               string
	}{
		{"invalid project", "Bad Project", "dev", good, ""},
		{"invalid environment", "demo", "Prod", good, ""},
		{"project and environment too long together", strings.Repeat("p", 30), strings.Repeat("e", 30), good, ""},
		{"URL with a user", "demo", "dev", Environment{URL: "http://user:pw@127.0.0.1:9000", TokenEnv: "KEDGR_TEST_TOKEN"}, ""},
		{"URL with a query", "demo", "dev", Environment{URL: "http://127.0.0.1:9000?x=1", TokenEnv: "KEDGR_TEST_TOKEN"}, ""},
		{"https", "demo", "dev", Environment{URL: "https://127.0.0.1:9000", TokenEnv: "KEDGR_TEST_TOKEN"}, ""},
		{"URL without a host", "demo", "dev", Environment{URL: "http://", TokenEnv: "KEDGR_TEST_TOKEN"}, ""},
		{"variable with a dash", "demo", "dev", Environment{URL: "http://127.0.0.1:9000", TokenEnv: "KEDGR-TEST"}, ""},
		{"variable with a leading digit", "demo", "dev", Environment{URL: "http://127.0.0.1:9000", TokenEnv: "1TOKEN"}, ""},
		{"host with a space", "demo", "dev", Environment{URL: good.URL, TokenEnv: good.TokenEnv, Host: spacedHost}, hostLabelRefusal},
		{"host too long", "demo", "dev", Environment{URL: good.URL, TokenEnv: good.TokenEnv, Host: longHost}, hostLabelRefusal},
		{"host with an escape", "demo", "dev", Environment{URL: good.URL, TokenEnv: good.TokenEnv, Host: escapeHost}, hostLabelRefusal},
		{"host looks like USER@SERVER", "demo", "dev", Environment{URL: good.URL, TokenEnv: good.TokenEnv, Host: "ops@192.0.2.10"}, hostLabelRefusal},
		{"host with a non-ASCII letter", "demo", "dev", Environment{URL: good.URL, TokenEnv: good.TokenEnv, Host: "café"}, hostLabelRefusal},
	} {
		c := Config{}
		changed, err := c.Put(tc.project, tc.env, tc.e)
		if err == nil || changed {
			t.Errorf("%s: changed=%v err=%v", tc.name, changed, err)
			continue
		}
		if tc.want != "" && err.Error() != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, err, tc.want)
		}
		for _, leaked := range []string{"user:pw", "pw", "https://", "?x=1", "KEDGR-TEST", "1TOKEN", "Bad Project", spacedHost, longHost, escapeHost, "\x1b", "ops@192.0.2.10", "café"} {
			if strings.Contains(err.Error(), leaked) {
				t.Errorf("%s: the refusal repeats %q: %v", tc.name, leaked, err)
			}
		}
		if len(c.Projects) != 0 {
			t.Errorf("%s: wrote an entry: %+v", tc.name, c)
		}
	}
}

func TestWriteConfigOmitsAnUnsetHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	var c Config
	entry := Environment{URL: "http://127.0.0.1:9000", TokenEnv: "KEDGR_TEST_TOKEN"}
	if _, err := c.Put("demo", "dev", entry); err != nil {
		t.Fatal(err)
	}
	if err := WriteConfig(path, c); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"host"`) {
		t.Fatalf("config contains an unset host: %s", b)
	}

	entry.Host = "rack-1"
	if _, err := c.Put("demo", "dev", entry); err != nil {
		t.Fatal(err)
	}
	if err := WriteConfig(path, c); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if e := got.Projects["demo"].Environments["dev"]; e != entry {
		t.Fatalf("entry after round trip = %+v, want %+v", e, entry)
	}
}

func TestPutOfTheSameEntryChangesNothing(t *testing.T) {
	c := Config{}
	e := Environment{URL: "http://127.0.0.1:9000", TokenEnv: "KEDGR_TEST_TOKEN"}
	if _, err := c.Put("demo", "dev", e); err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := c.Put("demo", "dev", e)
	if err != nil || changed {
		t.Fatalf("second Put: changed=%v err=%v", changed, err)
	}
	after, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("the config changed: %s -> %s", before, after)
	}
}

func TestRemoveDropsAProjectWithNoEnvironmentLeft(t *testing.T) {
	c := mustParseConfig(t, twoProjects)
	if !c.Remove("sliceup", "dev") {
		t.Fatal("Remove of an entry that is there returned false")
	}
	if _, ok := c.Projects["sliceup"].Environments["dev"]; ok {
		t.Fatal("dev is still there")
	}
	if _, ok := c.Projects["sliceup"].Environments["prod"]; !ok {
		t.Fatal("prod of sliceup was dropped")
	}
	if !c.Remove("sliceup", "prod") {
		t.Fatal("Remove of the last environment returned false")
	}
	if _, ok := c.Projects["sliceup"]; ok {
		t.Fatalf("sliceup is still there: %+v", c.Projects["sliceup"])
	}
	if _, ok := c.Projects["cardiotennis"]; !ok {
		t.Fatal("cardiotennis was dropped")
	}
	if c.Remove("sliceup", "prod") {
		t.Fatal("Remove of a missing entry returned true")
	}
}

func TestReadConfigOfAMissingFileIsEmpty(t *testing.T) {
	c, err := ReadConfig(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || len(c.Projects) != 0 {
		t.Fatalf("ReadConfig of a missing file: %+v %v", c, err)
	}
}

// symlinkOrSkip creates a symlink; on Windows it skips when creating one is not permitted.
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need developer mode on Windows")
		}
		t.Fatal(err)
	}
}

func shopConfig() Config {
	return Config{Projects: map[string]Project{"shop": {Environments: map[string]Environment{
		"prod": {URL: "http://10.0.0.5:7710", TokenEnv: "SHOP_TOKEN"},
	}}}}
}

func TestWriteConfigFollowsASymlink(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "managed")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(other, "config.json")
	if err := os.WriteFile(target, []byte(`{"projects":{}}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "config.json")
	symlinkOrSkip(t, target, link)
	next := shopConfig()
	if err := WriteConfig(link, next); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("link after write: mode=%v err=%v", info, err)
	}
	if got, err := os.Readlink(link); err != nil || got != target {
		t.Fatalf("Readlink = %q, %v; want %q", got, err, target)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !fileModeIs(st, 0o640) {
		t.Errorf("target mode = %v, want 0640", st.Mode())
	}
	got, err := ReadConfig(link)
	if err != nil || got.Projects["shop"].Environments["prod"] != next.Projects["shop"].Environments["prod"] {
		t.Fatalf("read through link: %+v %v", got, err)
	}
}

func TestWriteConfigFollowsADanglingSymlink(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "managed")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(other, "config.json")
	link := filepath.Join(root, "config.json")
	symlinkOrSkip(t, target, link)
	c := shopConfig()
	if err := WriteConfig(link, c); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("link after write: mode=%v err=%v", info, err)
	}
	got, err := ReadConfig(target)
	if err != nil || got.Projects["shop"].Environments["prod"] != c.Projects["shop"].Environments["prod"] {
		t.Fatalf("target: %+v %v", got, err)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !fileModeIs(st, 0o600) {
		t.Errorf("new target mode = %v, want 0600", st.Mode())
	}
}

func TestWriteConfigRefusesADanglingSymlinkWhoseDirectoryIsMissing(t *testing.T) {
	root := t.TempDir()
	missingDir := filepath.Join(root, "nosuch")
	target := filepath.Join(missingDir, "config.json")
	link := filepath.Join(root, "config.json")
	symlinkOrSkip(t, target, link)
	if err := WriteConfig(link, shopConfig()); err == nil {
		t.Fatal("WriteConfig succeeded")
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("link after write: mode=%v err=%v", info, err)
	}
	if _, err := os.Lstat(missingDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing directory path exists after write: %v", err)
	}
	if _, err := os.Stat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("target exists after write: %v", err)
	}
}

func TestWriteConfigFollowsAChainOfSymlinks(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "managed")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(other, "config.json")
	if err := os.WriteFile(target, []byte(`{"projects":{}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	mid := filepath.Join(root, "mid.json")
	link := filepath.Join(root, "config.json")
	symlinkOrSkip(t, target, mid)
	symlinkOrSkip(t, mid, link)
	c := shopConfig()
	if err := WriteConfig(link, c); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, mid} {
		if info, err := os.Lstat(path); err != nil || info.Mode()&fs.ModeSymlink == 0 {
			t.Fatalf("%s after write: mode=%v err=%v", path, info, err)
		}
	}
	got, err := ReadConfig(target)
	if err != nil || got.Projects["shop"].Environments["prod"] != c.Projects["shop"].Environments["prod"] {
		t.Fatalf("target: %+v %v", got, err)
	}
}

func TestWriteConfigFollowsARelativeSymlink(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "managed")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(other, "config.json")
	if err := os.WriteFile(target, []byte(`{"projects":{}}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "config.json")
	symlinkOrSkip(t, filepath.Join("managed", "config.json"), link)
	c := shopConfig()
	if err := WriteConfig(link, c); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("link after write: mode=%v err=%v", info, err)
	}
	got, err := ReadConfig(target)
	if err != nil || got.Projects["shop"].Environments["prod"] != c.Projects["shop"].Environments["prod"] {
		t.Fatalf("target: %+v %v", got, err)
	}
}

// writeMarkerConfig writes a one-project config used to tell which file ReadConfig opened.
func writeMarkerConfig(t *testing.T, path, project string) {
	t.Helper()
	c := Config{Projects: map[string]Project{project: {Environments: map[string]Environment{
		"dev": {URL: "http://10.0.0.5:7710", TokenEnv: "TOK"},
	}}}}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

// dotDotTree builds root/deep/actual and a portal symlink when portalTarget is set.
func dotDotTree(t *testing.T, portalTarget string) (root, deep string) {
	t.Helper()
	root = t.TempDir()
	deep = filepath.Join(root, "deep")
	if err := os.MkdirAll(filepath.Join(deep, "actual"), 0o700); err != nil {
		t.Fatal(err)
	}
	if portalTarget != "" {
		symlinkOrSkip(t, portalTarget, filepath.Join(root, "portal"))
	}
	return root, deep
}

func TestWriteConfigMatchesWhatReadConfigOpens(t *testing.T) {
	// WriteConfig(path) replaces exactly the file ReadConfig(path) opens; every other candidate is unchanged.
	sep := string(os.PathSeparator)
	for _, tc := range []struct {
		name string
		abs  bool
		kind string // caller | linkText | belowLinkedDir | callerAndLinkText
	}{
		{"caller/relative", false, "caller"},
		{"caller/absolute", true, "caller"},
		{"linkText/relative", false, "linkText"},
		{"linkText/absolute", true, "linkText"},
		{"belowLinkedDir/relative", false, "belowLinkedDir"},
		{"belowLinkedDir/absolute", true, "belowLinkedDir"},
		{"callerAndLinkText/relative", false, "callerAndLinkText"},
		{"callerAndLinkText/absolute", true, "callerAndLinkText"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, deep := dotDotTree(t, filepath.Join("deep", "actual"))
			portal := filepath.Join(root, "portal")
			deepManaged := filepath.Join(deep, "managed.json")
			rootManaged := filepath.Join(root, "managed.json")
			deepConfig := filepath.Join(deep, "config.json")
			rootConfig := filepath.Join(root, "config.json")
			writeMarkerConfig(t, deepManaged, "deepman")
			writeMarkerConfig(t, rootManaged, "rootman")
			writeMarkerConfig(t, deepConfig, "deepcfg")
			writeMarkerConfig(t, rootConfig, "rootcfg")

			var path string
			candidates := []string{deepManaged, rootManaged, deepConfig, rootConfig}
			switch tc.kind {
			case "caller":
				path = "portal" + sep + ".." + sep + "config.json"
			case "linkText":
				target := "portal" + sep + ".." + sep + "managed.json"
				if tc.abs {
					target = portal + sep + ".." + sep + "managed.json"
				}
				if err := os.Remove(rootConfig); err != nil {
					t.Fatal(err)
				}
				symlinkOrSkip(t, target, rootConfig)
				if stored, err := os.Readlink(rootConfig); err != nil {
					t.Fatal(err)
				} else if tc.abs && !strings.Contains(filepath.ToSlash(stored), "portal/..") {
					t.Skip("OS stored a cleaned symlink target; unclean absolute link text is unavailable")
				}
				path = rootConfig
				candidates = []string{deepManaged, rootManaged, deepConfig}
			case "belowLinkedDir":
				if err := os.Remove(deepConfig); err != nil {
					t.Fatal(err)
				}
				writeMarkerConfig(t, deepConfig, "deepcfg")
				link := filepath.Join(portal, "link.json")
				symlinkOrSkip(t, ".."+sep+"config.json", link)
				path = link
				candidates = []string{deepManaged, rootManaged, deepConfig, rootConfig}
			case "callerAndLinkText":
				// Caller path cleans portal\.. as text to root\config.json; EvalSymlinks(dir) would follow portal to deep.
				if err := os.Remove(rootConfig); err != nil {
					t.Fatal(err)
				}
				symlinkOrSkip(t, "portal"+sep+".."+sep+"managed.json", rootConfig)
				path = "portal" + sep + ".." + sep + "config.json"
				candidates = []string{deepManaged, rootManaged, deepConfig}
			}
			if tc.abs && tc.kind != "linkText" {
				if tc.kind == "caller" || tc.kind == "callerAndLinkText" {
					path = root + sep + path
				} else {
					path = filepath.Join(portal, "link.json")
				}
			}
			if !tc.abs && (tc.kind == "caller" || tc.kind == "callerAndLinkText") {
				t.Chdir(root)
			}
			if !tc.abs && tc.kind == "belowLinkedDir" {
				t.Chdir(root)
				path = "portal" + sep + "link.json"
			}

			opened, err := ReadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			var openedProject string
			for name := range opened.Projects {
				openedProject = name
			}
			if openedProject == "" {
				t.Fatalf("ReadConfig(%q) opened an empty config", path)
			}
			before := map[string][]byte{}
			for _, c := range candidates {
				body, err := os.ReadFile(c)
				if err != nil {
					t.Fatal(err)
				}
				before[c] = body
			}
			next := shopConfig()
			if err := WriteConfig(path, next); err != nil {
				t.Fatal(err)
			}
			got, err := ReadConfig(path)
			if err != nil || got.Projects["shop"].Environments["prod"] != next.Projects["shop"].Environments["prod"] {
				t.Fatalf("ReadConfig after write: %+v %v", got, err)
			}
			matched := false
			for _, c := range candidates {
				body, err := os.ReadFile(c)
				if err != nil {
					t.Fatal(err)
				}
				marker, err := ParseConfig(before[c])
				if err != nil {
					t.Fatal(err)
				}
				var markerProject string
				for name := range marker.Projects {
					markerProject = name
				}
				if markerProject == openedProject {
					matched = true
					after, err := ParseConfig(body)
					if err != nil || after.Projects["shop"].Environments["prod"] != next.Projects["shop"].Environments["prod"] {
						t.Fatalf("opened file %s after write: %+v %v", c, after, err)
					}
					continue
				}
				if string(body) != string(before[c]) {
					t.Fatalf("unrelated file %s changed", c)
				}
			}
			if !matched {
				t.Fatalf("could not match opened project %q", openedProject)
			}
			for _, dir := range []string{root, deep} {
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					if strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), ".json.") {
						t.Fatalf("temporary file left in %s: %s", dir, e.Name())
					}
				}
			}
		})
	}
}

func TestWriteConfigUnderADirectoryJunction(t *testing.T) {
	for _, tc := range []struct {
		name  string
		below string // the folder between the junction and config.json
		link  string // empty: plain config.json; else symlink target text
		opens string // the marker that reading config.json opens; empty: config.json itself
	}{
		{name: "plain"},
		{name: "link", link: "managed.json", opens: "nest/real/managed.json"},
		{name: "link with ..", link: `..\other\x.json`, opens: "other/x.json"},
		{name: "link with .. in a folder below the junction", below: "kedgr", link: `..\managed.json`, opens: "nest/real/managed.json"},
		// Windows takes ".." from the path as written, so this leads beside the junction, not beside the folder it leads to.
		{name: "link with .. above the junction", below: "kedgr", link: `..\..\other\x.json`, opens: "other/x.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			// Target one level deeper so .. from the junction and from the real dir are different places.
			realDir := filepath.Join(root, "nest", "real")
			if err := os.MkdirAll(filepath.Join(realDir, tc.below), 0o700); err != nil {
				t.Fatal(err)
			}
			markers := []string{"nest/real/managed.json", "other/x.json", "nest/other/x.json"}
			before := map[string]string{}
			for _, name := range markers {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				writeMarkerConfig(t, path, strings.ReplaceAll(strings.TrimSuffix(name, ".json"), "/", "-"))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				before[name] = string(data)
			}
			junc := filepath.Join(root, "junc")
			dirtest.Junction(t, junc, realDir)

			cfg := filepath.Join(junc, tc.below, "config.json")
			if tc.link == "" {
				writeMarkerConfig(t, cfg, "plain")
			} else {
				symlinkOrSkip(t, tc.link, cfg)
			}
			if err := WriteConfig(cfg, shopConfig()); err != nil {
				t.Fatal(err)
			}
			got, err := ReadConfig(cfg)
			if err != nil || got.Projects["shop"].Environments["prod"].TokenEnv != "SHOP_TOKEN" {
				t.Fatalf("ReadConfig: %+v %v", got, err)
			}
			for _, name := range markers {
				data, err := os.ReadFile(filepath.Join(root, name))
				if err != nil {
					t.Fatal(err)
				}
				if wrote := string(data) != before[name]; wrote != (name == tc.opens) {
					t.Errorf("%s written = %v, want %v", name, wrote, name == tc.opens)
				}
			}
			if tc.link == "" {
				return
			}
			if info, err := os.Lstat(cfg); err != nil || info.Mode()&fs.ModeSymlink == 0 {
				t.Fatalf("link after write: mode=%v err=%v", info, err)
			}
		})
	}
}

// Windows removes ".." as text before it follows links. filepath.EvalSymlinks does not, and can name another file than
// the one that is read.
func TestWriteConfigWritesTheFileThatWindowsOpens(t *testing.T) {
	for _, tc := range []struct {
		name string
		from string // the folder the command runs in, below root; empty: path is below root
		path string
	}{
		{name: "a .. behind a folder link in the path", path: "portal/../junc/kedgr/config.json"},
		{name: "a relative path in a folder link that leads below the junction", from: "here/portal", path: "config.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			// opened is the file that reading either path opens. Each decoy is where one of the paths leads when links
			// are followed before "..".
			const opened = "real/managed.json"
			markers := []string{opened, "deep/junc/kedgr/config.json", "here/managed.json"}
			for _, name := range append([]string{"real/kedgr/x", "deep/actual/x"}, markers...) {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			before := map[string]string{}
			for _, name := range markers {
				path := filepath.Join(root, name)
				writeMarkerConfig(t, path, strings.ReplaceAll(strings.TrimSuffix(name, ".json"), "/", "-"))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				before[name] = string(data)
			}
			junc := filepath.Join(root, "junc")
			dirtest.Junction(t, junc, filepath.Join(root, "real"))
			link := filepath.Join(root, "real", "kedgr", "config.json")
			symlinkOrSkip(t, filepath.FromSlash("../managed.json"), link)
			symlinkOrSkip(t, filepath.Join(root, "deep", "actual"), filepath.Join(root, "portal"))
			symlinkOrSkip(t, filepath.Join(junc, "kedgr"), filepath.Join(root, "here", "portal"))

			path := filepath.FromSlash(tc.path)
			if tc.from != "" {
				t.Chdir(filepath.Join(root, tc.from))
			} else {
				path = root + string(os.PathSeparator) + path // Join would remove the ".."
			}
			if got, err := ReadConfig(path); err != nil || got.Projects["real-managed"].Environments == nil {
				t.Fatalf("Windows opens another file: %+v %v", got, err)
			}
			if err := WriteConfig(path, shopConfig()); err != nil {
				t.Fatal(err)
			}
			for _, name := range markers {
				data, err := os.ReadFile(filepath.Join(root, name))
				if err != nil {
					t.Fatal(err)
				}
				if wrote := string(data) != before[name]; wrote != (name == opened) {
					t.Errorf("%s written = %v, want %v", name, wrote, name == opened)
				}
			}
			if info, err := os.Lstat(link); err != nil || info.Mode()&fs.ModeSymlink == 0 {
				t.Fatalf("link after write: mode=%v err=%v", info, err)
			}
		})
	}
}

func TestWriteConfigRefusesADanglingPortalDotDot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows removes .. as text before following links; dangling portal is a Unix case")
	}
	root, deep := dotDotTree(t, "missing")
	t.Chdir(root)
	path := "portal" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "config.json"
	if err := WriteConfig(path, shopConfig()); err == nil {
		t.Fatal("WriteConfig succeeded")
	}
	for dir, want := range map[string]map[string]bool{
		root:                          {"portal": true, "deep": true},
		deep:                          {"actual": true},
		filepath.Join(deep, "actual"): {},
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != len(want) {
			t.Fatalf("%s entries %v, want %d names", dir, namesOf(entries), len(want))
		}
		for _, e := range entries {
			if !want[e.Name()] || strings.HasPrefix(e.Name(), ".") {
				t.Fatalf("%s has unexpected entry %q", dir, e.Name())
			}
		}
	}
}

func TestWriteConfigRefusesASymlinkLoop(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a.json")
	b := filepath.Join(root, "b.json")
	symlinkOrSkip(t, b, a)
	symlinkOrSkip(t, a, b)
	if err := WriteConfig(a, shopConfig()); err == nil || !strings.Contains(err.Error(), "too many links") {
		t.Fatalf("WriteConfig = %v, want too many links", err)
	}
	for _, path := range []string{a, b} {
		if info, err := os.Lstat(path); err != nil || info.Mode()&fs.ModeSymlink == 0 {
			t.Fatalf("%s after write: mode=%v err=%v", path, info, err)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("directory after write: %v", namesOf(entries))
	}
}

func TestWriteConfigCreatesAPrivateFileAndReplacesAnExistingOne(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := Config{Projects: map[string]Project{"demo": {Environments: map[string]Environment{
		"dev": {URL: "http://127.0.0.1:9000", TokenEnv: "KEDGR_TEST_TOKEN"},
	}}}}
	if err := WriteConfig(path, c); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fileModeIs(st, 0o600) {
		t.Errorf("new file mode = %v", st.Mode())
	}
	got, err := ReadConfig(path)
	if err != nil || got.Projects["demo"].Environments["dev"] != c.Projects["demo"].Environments["dev"] {
		t.Fatalf("read back: %+v %v", got, err)
	}

	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"projects":{}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	next := Config{Projects: map[string]Project{"shop": {Environments: map[string]Environment{
		"prod": {URL: "http://10.0.0.5:7710", TokenEnv: "SHOP_TOKEN"},
	}}}}
	if err := WriteConfig(path, next); err != nil {
		t.Fatal(err)
	}
	st, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fileModeIs(st, 0o640) {
		t.Errorf("existing file mode = %v", st.Mode())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "demo") || !strings.Contains(string(body), "shop") {
		t.Fatalf("old content still there: %s", body)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		t.Fatalf("directory after write: %v", namesOf(entries))
	}
}

func TestResolveAndPutShareTheURLRule(t *testing.T) {
	t.Setenv("KEDGR_TEST_TOKEN", "secret-token")
	good := []string{"http://127.0.0.1:9000", "http://127.0.0.1:9000/base/", "http://localhost", "http://[::1]:7710"}
	for _, raw := range good {
		c := Config{}
		if _, err := c.Put("demo", "dev", Environment{URL: raw, TokenEnv: "KEDGR_TEST_TOKEN"}); err != nil {
			t.Errorf("Put accepted no %s: %v", raw, err)
			continue
		}
		path := writeConfig(t, mustJSON(t, c))
		if _, err := Resolve(path, Selector{Project: "demo", Environment: "dev"}); err != nil {
			t.Errorf("Resolve refused a URL Put accepted (%s): %v", raw, err)
		}
	}
	bad := []string{
		"https://127.0.0.1:9000",
		"http://user:pw@127.0.0.1:9000",
		"http://127.0.0.1:9000?x=1",
		"http://127.0.0.1:9000#frag",
		"http://127.0.0.1:9000/#",
		"http://",
		"ftp://127.0.0.1:9000",
	}
	for _, raw := range bad {
		c := Config{}
		if _, err := c.Put("demo", "dev", Environment{URL: raw, TokenEnv: "KEDGR_TEST_TOKEN"}); err == nil {
			t.Errorf("Put accepted %s", raw)
		}
		path := writeConfig(t, `{"projects":{"demo":{"environments":{"dev":{"url":`+mustJSON(t, raw)+`,"token_env":"KEDGR_TEST_TOKEN"}}}}}`)
		if _, err := Resolve(path, Selector{Project: "demo", Environment: "dev"}); err == nil || !strings.Contains(err.Error(), "invalid agent URL") {
			t.Errorf("Resolve of a URL Put refuses (%s): %v", raw, err)
		}
	}
}

func mustParseConfig(t *testing.T, body string) Config {
	t.Helper()
	c, err := ParseConfig([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func namesOf(entries []fs.DirEntry) []string {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}

// fileModeIs reports whether st has the permission bits want. Windows has no such bits, so it always does there.
func fileModeIs(st os.FileInfo, want fs.FileMode) bool {
	return runtime.GOOS == "windows" || st.Mode().Perm() == want
}
