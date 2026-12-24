package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/gitcheck/gittest"
	"kedgr/internal/releasesig"
)

func TestPreviousReleaseKeys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release script runs on Unix")
	}
	for _, tool := range []string{"bash", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not on PATH")
		}
	}
	tool, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../../../scripts/release/previous-release-keys.sh")
	if err != nil {
		t.Fatal(err)
	}
	realFile, err := os.ReadFile("../../releasesig.go")
	if err != nil {
		t.Fatal(err)
	}
	var realKeys string
	for _, key := range releasesig.Keys {
		realKeys += releasesig.EncodePublicKey(key) + "\n"
	}
	k1 := releasesig.EncodePublicKey(testPublic(testSeed))
	k2 := releasesig.EncodePublicKey(testPublic(bytes.Repeat([]byte{8}, len(testSeed))))
	keysFile := func(keys ...string) string {
		return "package releasesig\nvar Keys = mustKeys(parseKeys(\n\t\"" + strings.Join(keys, "\",\n\t\"") + "\",\n))\n"
	}
	type revision struct{ tag, file string }
	runFixtures := func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			revisions []revision
			wantTag   string
			wantKeys  string
			keysCode  int
			noTool    bool
		}{
			{"ignore prerelease", []revision{{"v1.0.0", keysFile(k1)}, {"v1.1.0-rc.1", keysFile(k2)}, {}}, "v1.0.0\n", k1 + "\n", 0, false},
			{"multiple keys", []revision{{"v1.0.0", keysFile(k1)}, {"v1.1.0", keysFile(k1, k2)}, {}}, "v1.1.0\n", k1 + "\n" + k2 + "\n", 0, false},
			{"exclude HEAD", []revision{{"v1.0.0", keysFile(k1)}, {"v1.1.0", keysFile(k2)}}, "v1.0.0\n", k1 + "\n", 0, false},
			{"no file", []revision{{"v1.0.0", ""}, {}}, "v1.0.0\n", "", 0, false},
			{"no Keys declaration", []revision{{"v1.0.0", "package releasesig\n"}, {}}, "v1.0.0\n", "", 1, false},
			{"grouped Keys declaration", []revision{{"v1.0.0", "package releasesig\nvar (\nKeys = mustKeys(parseKeys(\"" + k1 + "\"))\n)\n"}, {}}, "v1.0.0\n", k1 + "\n", 0, false},
			{"commented former declaration", []revision{{"v1.0.0", "package releasesig\n/*\nvar Keys = mustKeys(parseKeys(\n\"" + k1 + "\",\n))\n*/\nvar (\nKeys = mustKeys(parseKeys(\"" + k2 + "\"))\n)\n"}, {}}, "v1.0.0\n", k2 + "\n", 0, false},
			{"non-key argument", []revision{{"v1.0.0", keysFile("not a key")}, {}}, "v1.0.0\n", "", 1, false},
			{"short key", []revision{{"v1.0.0", keysFile("pub:short")}, {}}, "v1.0.0\n", "", 1, false},
			{"missing padding", []revision{{"v1.0.0", keysFile("pub:" + strings.Repeat("A", 44))}, {}}, "v1.0.0\n", "", 1, false},
			{"extra padding", []revision{{"v1.0.0", keysFile("pub:" + strings.Repeat("A", 42) + "==")}, {}}, "v1.0.0\n", "", 1, false},
			{"noncanonical padding bits", []revision{{"v1.0.0", keysFile("pub:" + strings.Repeat("A", 42) + "B=")}, {}}, "v1.0.0\n", "pub:" + strings.Repeat("A", 43) + "=\n", 0, false},
			{"no tags", []revision{{}, {}}, "", "", 0, false},
			{"real file", []revision{{"v3.0.0", string(realFile)}, {}}, "v3.0.0\n", realKeys, 0, false},
			{"missing RELEASESIGN", []revision{{"v1.0.0", keysFile(k1)}, {}}, "v1.0.0\n", "", 1, true},
			{"highest version", []revision{{"v1.10.0", keysFile(k1)}, {"v1.9.0", keysFile(k2)}, {"v2.0.0+build", keysFile(k2)}, {}}, "v1.10.0\n", k1 + "\n", 0, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				env := slices.DeleteFunc(gittest.Env(t), func(entry string) bool { return strings.HasPrefix(entry, "RELEASESIGN=") })
				if !tc.noTool {
					env = append(env, "RELEASESIGN="+tool, "RELEASESIGN_TEST_HELPER=1")
				}
				git := func(args ...string) {
					t.Helper()
					gittest.Run(t, dir, args...)
				}
				git("init")
				for _, rev := range tc.revisions {
					if rev.file != "" {
						path := filepath.Join(dir, "internal", "releasesig", "releasesig.go")
						if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path, []byte(rev.file), 0o644); err != nil {
							t.Fatal(err)
						}
						git("add", ".")
					}
					git("-c", "user.name=Release Test", "-c", "user.email=release@example.invalid", "commit", "--allow-empty", "-m", "Release fixture")
					if rev.tag != "" {
						git("tag", rev.tag)
					}
				}
				dist := filepath.Join(dir, "dist")
				if err := os.Mkdir(dist, 0o755); err != nil {
					t.Fatal(err)
				}
				for _, check := range []struct {
					args []string
					want string
					code int
				}{
					{[]string{"tag"}, tc.wantTag, 0},
					{[]string{"keys"}, tc.wantKeys, tc.keysCode},
					{[]string{"other"}, "", 2},
					{nil, "", 2},
					{[]string{"tag", "extra"}, "", 2},
				} {
					cmd := exec.Command("bash", append([]string{script}, check.args...)...)
					cmd.Dir = dist
					cmd.Env = env
					var stdout, stderr bytes.Buffer
					cmd.Stdout, cmd.Stderr = &stdout, &stderr
					code := 0
					if err := cmd.Run(); err != nil {
						var exit *exec.ExitError
						if !errors.As(err, &exit) {
							t.Fatal(err)
						}
						code = exit.ExitCode()
					}
					if code != check.code || stdout.String() != check.want {
						t.Errorf("%v = %d %q %q, want %d %q", check.args, code, stdout.String(), stderr.String(), check.code, check.want)
					}
					if check.code != 0 && stderr.Len() == 0 {
						t.Errorf("%v: missing diagnostic", check.args)
					}
					if check.code == 2 && !strings.HasPrefix(stderr.String(), "usage: previous-release-keys.sh") {
						t.Errorf("%v: missing usage: %q", check.args, stderr.String())
					}
				}
			})
		}
	}
	runFixtures(t)
	t.Run("inherited repository", func(t *testing.T) {
		other := t.TempDir()
		gittest.Run(t, other, "init")
		t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
		t.Setenv("GIT_WORK_TREE", other)
		runFixtures(t)
		out, err := gittest.Command(t, other, "rev-parse", "--verify", "--quiet", "HEAD").CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 {
			t.Errorf("inherited repository HEAD = %q, %v; want no commit", out, err)
		}
		if tags := gittest.Run(t, other, "tag"); tags != "" {
			t.Errorf("inherited repository tags = %q; want none", tags)
		}
	})
}
