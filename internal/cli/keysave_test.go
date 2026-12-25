package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
	"kedgr/internal/keycopy"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

var keySaveScope = scope.ID{Project: "shop", Environment: "prod"}

// newKeyHome gives the commands an empty home folder for key copies.
func newKeyHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := KeyHome
	KeyHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { KeyHome = old })
	return home
}

// downloadedKey writes content the way a browser does, open to others, under the key copy name of keyCanary.
func downloadedKey(t *testing.T, content string) string {
	t.Helper()
	keyID, err := state.KeyIDOfBytes([]byte(keyCanary))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), keycopy.FileName(keySaveScope, keyID))
	writeKeyFile(t, path, content)
	return path
}

func writeKeyFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func savedKeyPath(home, file string) string {
	return filepath.Join(home, ".kedgr", "keys", filepath.Base(file))
}

func folderNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestKeySaveKeepsAPrivateCopy(t *testing.T) {
	// No manifest, no configuration file and no environment.
	t.Chdir(t.TempDir())
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv(agentclient.EnvironmentEnv, "Not An Environment")
	home := newKeyHome(t)
	file := downloadedKey(t, keyCanary)
	saved := savedKeyPath(home, file)

	code, out, errs := runCLI("key", "save", file)
	if want := "saved " + saved + "\n" + file + " is still there and can be deleted\n"; code != 0 || out != want || errs != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q, want exit 0 and %q", code, out, errs, want)
	}
	if path, ok := keycopy.Kept(home, keySaveScope, []byte(keyCanary)); !ok || path != saved {
		t.Errorf("kept = %q, %v, want %q", path, ok, saved)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != keyCanary {
		t.Errorf("FILE changed: %v", err)
	}
	// The second FILE is the private copy itself.
	for _, again := range []string{file, saved} {
		code, out, errs = runCLI("key", "save", again)
		if want := "already saved " + saved + "\n"; code != 0 || out != want || errs != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want exit 0 and %q", again, code, out, errs, want)
		}
	}
}

func TestKeySaveJSON(t *testing.T) {
	home := newKeyHome(t)
	file := downloadedKey(t, keyCanary)
	for _, status := range []string{"saved", "already_saved"} {
		// The flag may come before FILE.
		code, out, errs := runCLI("key", "save", "--json", file)
		var got map[string]string
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("exit %d, stdout %q, stderr %q: %v", code, out, errs, err)
		}
		if code != 0 || errs != "" || len(got) != 2 || got["status"] != status || got["path"] != savedKeyPath(home, file) {
			t.Errorf("exit %d, answer %v, stderr %q, want exit 0 and %s", code, got, errs, status)
		}
	}
}

func TestKeySaveRefusesAFileThatIsNotTheKeyItNames(t *testing.T) {
	keyID, err := state.KeyIDOfBytes([]byte(keyCanary))
	if err != nil {
		t.Fatal(err)
	}
	other := "other-canary-key-material-012345"
	otherID, err := state.KeyIDOfBytes([]byte(other))
	if err != nil {
		t.Fatal(err)
	}
	renamed := func(name string) func(*testing.T) string {
		return func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), name)
			writeKeyFile(t, path, keyCanary)
			return path
		}
	}
	content := func(content string) func(*testing.T) string {
		return func(t *testing.T) string { return downloadedKey(t, content) }
	}
	const badName = " is not named kedgr.<project>.<environment>.<key ID>.key"
	const badSize = " is not a usable key file: key must contain exactly 32 bytes"
	const notRegular = " is not a usable key file: key must be a regular file"
	for _, tc := range []struct {
		name string
		file func(*testing.T) string
		want string // follows the path of FILE
	}{
		{"wrong ID", content(other), " holds key " + otherID + ", not key " + keyID + " of its name"},
		{"31 bytes", content(keyCanary[:31]), badSize},
		{"33 bytes", content(keyCanary + "c"), badSize},
		{"no key copy name", renamed("key"), badName},
		{"numbered download", renamed("kedgr.shop.prod." + keyID + " (1).key"), badName},
		{"key ID in capitals", renamed("kedgr.shop.prod." + strings.ToUpper(keyID) + ".key"), badName},
		{"invalid environment", renamed("kedgr.shop.pr_od." + keyID + ".key"), badName},
		{"folder", func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), keycopy.FileName(keySaveScope, keyID))
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			return path
		}, notRegular},
		{"link", func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), keycopy.FileName(keySaveScope, keyID))
			if err := os.Symlink(downloadedKey(t, keyCanary), path); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("file symlinks unavailable: %v", err)
				}
				t.Fatal(err)
			}
			return path
		}, notRegular},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := newKeyHome(t)
			file := tc.file(t)
			for _, args := range [][]string{{"key", "save", file}, {"key", "save", file, "--json"}} {
				code, out, errs := runCLI(args...)
				if code != 1 || out != "" || errs != file+tc.want+"\n" {
					t.Errorf("exit %d, stdout %q, stderr %q, want exit 1 and %q", code, out, errs, file+tc.want)
				}
			}
			if names := folderNames(t, home); len(names) != 0 {
				t.Errorf("the home folder holds %v", names)
			}
		})
	}

	newKeyHome(t)
	absent := filepath.Join(t.TempDir(), "a\x1b[2Jb", keycopy.FileName(keySaveScope, keyID))
	code, out, errs := runCLI("key", "save", absent)
	if want := "key file " + strings.ReplaceAll(absent, "\x1b", `\x1b`) + " does not exist\n"; runtime.GOOS != "windows" && errs != want ||
		code != 1 || out != "" || strings.Contains(errs, "\x1b") {
		t.Errorf("missing file: exit %d, stdout %q, stderr %q, want exit 1 and %q", code, out, errs, want)
	}
	absent = filepath.Join(t.TempDir(), keycopy.FileName(keySaveScope, keyID))
	if code, out, errs := runCLI("key", "save", absent); code != 1 || out != "" || errs != "key file "+absent+" does not exist\n" {
		t.Errorf("missing file: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestKeySaveChangesNothingThatIsThere(t *testing.T) {
	t.Run("different file", func(t *testing.T) {
		home := newKeyHome(t)
		file := downloadedKey(t, keyCanary)
		if code, _, errs := runCLI("key", "save", file); code != 0 {
			t.Fatal(errs)
		}
		saved := savedKeyPath(home, file)
		const there = "canary of a different file there"
		if err := os.WriteFile(saved, []byte(there), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runCLI("key", "save", file)
		if code != 1 || out != "" || errs != saved+" is there and is not this key\n" {
			t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
		}
		if got, err := os.ReadFile(saved); err != nil || string(got) != there {
			t.Errorf("the file that was there changed: %v", err)
		}
		if names := folderNames(t, filepath.Dir(saved)); !slices.Equal(names, []string{filepath.Base(saved)}) {
			t.Errorf("the key folder holds %v", names)
		}
	})
	t.Run("folder that is not private", func(t *testing.T) {
		home := newKeyHome(t)
		file := downloadedKey(t, keyCanary)
		// On Windows the new folder inherits an access list, which is not private either.
		dir := filepath.Join(home, ".kedgr")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runCLI("key", "save", file)
		if code != 1 || out != "" || errs != dir+" is not a private folder of yours\n" {
			t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
		}
		if names := folderNames(t, dir); len(names) != 0 {
			t.Errorf("the folder holds %v", names)
		}
	})
	t.Run("no home folder", func(t *testing.T) {
		code, out, errs := runCLI("key", "save", downloadedKey(t, keyCanary))
		if code != 1 || out != "" || errs != "cannot save the key: this machine has no home folder\n" {
			t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
		}
	})
}

func TestKeySaveTakesOneFileAndJSON(t *testing.T) {
	// The files do not exist, so exit 2 shows that none was read.
	absent := filepath.Join(t.TempDir(), "absent")
	const usage = "usage: kedgr key save FILE [--json]\n"
	for _, tc := range []struct {
		args    []string
		refusal string
	}{
		{[]string{"key", "save"}, "key save takes one FILE\n" + usage},
		{[]string{"key", "save", "--json"}, "key save takes one FILE\n" + usage},
		{[]string{"key", "save", absent, absent}, "key save takes one FILE\n" + usage},
		{[]string{"key", "save", absent, "-e", "prod"}, "-e is not a flag of key save\n" + usage},
		{[]string{"key", "save", "--context", "demo/prod", absent}, "--context is not a flag of key save\n" + usage},
		{[]string{"key", "save", "--", absent}, "-- is not a flag of key save\n" + usage},
		{[]string{"key", "-e", "prod", "save", absent}, "usage: key rotate -e ENV [--dry-run] [--json]\n"},
	} {
		code, out, errs := runCLI(tc.args...)
		if code != 2 || out != "" || errs != tc.refusal {
			t.Errorf("%v: exit %d, stdout %q, stderr %q, want exit 2 and %q", tc.args, code, out, errs, tc.refusal)
		}
	}
}

func TestKeyHelpListsKeySave(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, args := range [][]string{{"help", "key"}, {"key", "--help"}, {"help", "key", "save"}, {"key", "save", "--help"}} {
		code, out, errs := runCLI(args...)
		if code != 0 || errs != "" || !strings.Contains(out, "usage: kedgr key save FILE [--json]\nFlags:\n  --json ") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}

func TestKeySaveNeverShowsAValueAttachedToAFlag(t *testing.T) {
	const canary = "CANARY"
	absent := filepath.Join(t.TempDir(), "absent")
	const usage = "\nusage: kedgr key save FILE [--json]\n"
	for _, flag := range []string{"--session", "--session=" + canary, "--session " + canary, "--session\t" + canary} {
		shown := "--session"
		if strings.Contains(flag, "=") {
			shown += "=..."
		}
		for _, tc := range []struct {
			args    []string
			refusal string
		}{
			{[]string{"key", "save", absent, flag}, shown + " is not a flag of key save" + usage},
			{[]string{"key", "save", absent, flag, "--help"}, "unknown flag " + shown + usage},
		} {
			code, out, errs := runCLI(tc.args...)
			if strings.Contains(out+errs, canary) {
				t.Errorf("%q shows the attached value: stdout %q, stderr %q", tc.args[3:], out, errs)
			}
			if code != 2 || out != "" || errs != tc.refusal {
				t.Errorf("%q: exit %d, stdout %q, stderr %q, want exit 2 and %q", tc.args[3:], code, out, errs, tc.refusal)
			}
		}
	}
}
