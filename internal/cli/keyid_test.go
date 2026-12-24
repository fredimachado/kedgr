package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"kedgr/internal/agentclient"
)

// keyCanary is a key that would be seen if a command printed any part of a file.
const keyCanary = "canary-key-material-0123456789ab"

func TestKeyIDPrintsTheIDOfAKeyFileAndNothingElse(t *testing.T) {
	// No manifest, no configuration file and no environment.
	t.Chdir(t.TempDir())
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv(agentclient.EnvironmentEnv, "Not An Environment")
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte(keyCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// The ID as the spec defines it.
	sum := sha256.Sum256([]byte("berthy-state-key-id\x00" + keyCanary))

	code, out, errs := runCLI("key", "id", path)
	if want := hex.EncodeToString(sum[:8]) + "\n"; code != 0 || out != want || errs != "" {
		t.Errorf("exit %d, stdout %q, stderr %q, want exit 0 and %q", code, out, errs, want)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Errorf("the key folder changed: %v, %v then %v", entries, before.ModTime(), after.ModTime())
	}
}

func TestKeyIDNamesWhyAFileGivesNoIDWithoutQuotingIt(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	short := write("short", keyCanary[:31])
	long := write("long", keyCanary+"c")
	absent := filepath.Join(dir, "absent")
	for _, tc := range []struct{ name, path, want string }{
		{"missing", absent, "key file " + absent + " does not exist\n"},
		{"one byte short", short, short + " is not a usable key file: key must contain exactly 32 bytes\n"},
		{"one byte long", long, long + " is not a usable key file: key must contain exactly 32 bytes\n"},
		{"a folder", dir, "must be a regular file\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := runCLI("key", "id", tc.path)
			if code != 1 || out != "" || !strings.HasSuffix(errs, tc.want) || !strings.Contains(errs, tc.path) {
				t.Errorf("exit %d, stdout %q, stderr %q, want exit 1 and %q", code, out, errs, tc.want)
			}
			if strings.Contains(out+errs, "canary") {
				t.Errorf("the output quotes the file: %q", out+errs)
			}
		})
	}

	// A path is shown with its control characters escaped.
	code, _, errs := runCLI("key", "id", filepath.Join(dir, "a\x1b[2Jb"))
	if code != 1 || strings.Contains(errs, "\x1b") || !strings.Contains(errs, `a\x1b[2Jb`) {
		t.Errorf("exit %d, stderr %q, want the path escaped", code, errs)
	}
}

func TestKeyFileRefusalTellsAnUnreadableFileFromABadOne(t *testing.T) {
	want := "cannot read key file k: " + syscall.EACCES.Error()
	// Windows reports a path error and Linux's reader a bare errno.
	for _, err := range []error{&fs.PathError{Op: "open", Path: "k", Err: syscall.EACCES}, syscall.EACCES} {
		if got := keyFileRefusal("k", err); got != want {
			t.Errorf("keyFileRefusal(%#v) = %q, want %q", err, got, want)
		}
	}
}

func TestKeyIDTakesOneFileAndNoFlag(t *testing.T) {
	// The files do not exist, so exit 2 shows that none was read.
	absent := filepath.Join(t.TempDir(), "absent")
	const usage = "usage: kedgr key id FILE\n"
	for _, tc := range []struct {
		args    []string
		refusal string
	}{
		{[]string{"key", "id"}, "key id takes one FILE\n" + usage},
		{[]string{"key", "id", absent, absent}, "key id takes one FILE\n" + usage},
		{[]string{"key", "id", absent, "-e", "prod"}, "-e is not a flag of key id\n" + usage},
		{[]string{"key", "id", "--context", "demo/prod", absent}, "--context is not a flag of key id\n" + usage},
		{[]string{"key", "id", "--config", absent, absent}, "--config is not a flag of key id\n" + usage},
		{[]string{"key", "id", "--", absent}, "-- is not a flag of key id\n" + usage},
		// A flag before the subcommand is the command line of a server command, which has no id.
		{[]string{"key", "-e", "prod", "id", absent}, "usage: key rotate -e ENV [--dry-run] [--json]\n"},
	} {
		code, out, errs := runCLI(tc.args...)
		if code != 2 || out != "" || errs != tc.refusal {
			t.Errorf("%v: exit %d, stdout %q, stderr %q, want exit 2 and %q", tc.args, code, out, errs, tc.refusal)
		}
	}
}

func TestKeyHelpListsKeyID(t *testing.T) {
	t.Setenv(agentclient.ConfigEnv, filepath.Join(t.TempDir(), "missing.json"))
	for _, args := range [][]string{{"help", "key"}, {"key", "--help"}, {"help", "key", "id"}, {"key", "id", "--help"}} {
		code, out, errs := runCLI(args...)
		if code != 0 || errs != "" || !strings.Contains(out, "usage: kedgr key id FILE\n") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}
