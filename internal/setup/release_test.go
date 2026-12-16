package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/releasesig"
)

// testReleaseSeed signs the releases of the fake server. It exists only in tests: a release CLI trusts releasesig.Keys.
var testReleaseSeed = bytes.Repeat([]byte{7}, ed25519.SeedSize)

func testReleaseKeys() []ed25519.PublicKey {
	return []ed25519.PublicKey{ed25519.NewKeyFromSeed(testReleaseSeed).Public().(ed25519.PublicKey)}
}

// fakeRelease is the release site as the fake server reaches it.
type fakeRelease struct {
	served      []byte // what a download gets; nil means releaseBinary
	sums        []byte // checksums.txt the CLI reads; nil means checksums of releaseBinary
	sig         []byte // checksums.txt.sig; nil means a signature of sums by testReleaseSeed for signVersion
	signVersion string // the version the default signature names; empty means the version asked for
	missing     string // a file that answers 404
}

var releaseBinary = []byte("\x7fELF the released agent")

func releaseSums(bin []byte) []byte {
	return []byte(sha256Hex(bin) + "  kedgr-linux-amd64\n" + strings.Repeat("5", 64) + "  kedgr-linux-arm64\n")
}

func (r *fakeRelease) checksums() []byte {
	if r.sums != nil {
		return r.sums
	}
	return releaseSums(releaseBinary)
}

var (
	releaseURL    = regexp.MustCompile(`'(https?://[^']+)'`)
	scriptDigest  = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	releaseScript = regexp.MustCompile(`curl -fsSLI|--spider|# release file|\.kedgr-download\.`)
)

// answer serves one release script: an existence probe, a file the CLI reads, or the download.
func (r *fakeRelease) answer(script string) Result {
	m := releaseURL.FindAllStringSubmatch(script, -1)
	if len(m) == 0 {
		return Result{Code: 2, Stderr: []byte("no URL")}
	}
	u := m[0][1]
	name, version := path.Base(u), path.Base(path.Dir(u))
	if name == r.missing {
		return Result{Code: 22, Stderr: []byte("404")}
	}
	switch {
	case strings.Contains(script, "# release file"):
		switch name {
		case "checksums.txt":
			return Result{Stdout: r.checksums()}
		case "checksums.txt.sig":
			if r.sig != nil {
				return Result{Stdout: r.sig}
			}
			v := version
			if r.signVersion != "" {
				v = r.signVersion
			}
			return Result{Stdout: releasesig.Sign(testReleaseSeed, v, r.checksums())}
		}
		return Result{Code: 22, Stderr: []byte("404")}
	case strings.Contains(script, ".kedgr-download."):
		served := releaseBinary
		if r.served != nil {
			served = r.served
		}
		// The server compares the download with the digest the script names, or else with the checksums.txt it fetches
		// itself, which the release site now serves for what it serves.
		want := scriptDigest.FindString(script)
		if want == "" && strings.Contains(script, "checksums.txt") {
			want = scriptDigest.FindString(string(releaseSums(served)))
		}
		if want != sha256Hex(served) {
			return Result{Code: 1, Stderr: []byte("checksum mismatch\n")}
		}
	}
	return Result{}
}

func (f *agentFake) release() *fakeRelease {
	if f.rel == nil {
		f.rel = &fakeRelease{}
	}
	return f.rel
}

func releaseRun(t *testing.T, f *agentFake, dry bool, mod func(*Session)) (*Session, []StepResult) {
	t.Helper()
	f.probe = without(f.probe, "bin_sha=")
	s := agentSession(t, f, elfFile(t, emX86), dry, func(o *Options) {
		o.Build = Build{OS: "windows", Arch: "amd64", Version: "v1.2.3", Release: true}
	})
	if mod != nil {
		mod(s)
	}
	var got []StepResult
	Run(context.Background(), s, []Step{{"connect", connectStep}, {"check", checkStep}, {"binary", binaryStep}}, func(r StepResult) { got = append(got, r) })
	return s, got
}

func TestReleaseDownloadUsesTheDigestTheCLIVerified(t *testing.T) {
	f := setUpAgent(t, elfFile(t, emX86))
	s, got := releaseRun(t, f, false, nil)
	if r := stepOf(t, got, "binary"); r.Status != StatusChanged || r.Detail != "downloaded v1.2.3 and verified its checksum" || !s.staged.Binary {
		t.Fatalf("binary = %+v, staged %v", r, s.staged.Binary)
	}
	for _, name := range []string{"checksums.txt", "checksums.txt.sig"} {
		if !slices.ContainsFunc(f.scripts(), func(sc string) bool {
			return strings.HasPrefix(sc, "# release file\n") && strings.HasSuffix(sc, "/v1.2.3/"+name+"'")
		}) {
			t.Errorf("the CLI did not read %s", name)
		}
	}
	c, ok := f.find(".kedgr-download.")
	if !ok {
		t.Fatal("no download")
	}
	if !strings.Contains(c.script, "'"+sha256Hex(releaseBinary)+"'") || strings.Contains(c.script, "checksums.txt") {
		t.Errorf("the download does not check the verified digest alone:\n%s", c.script)
	}
	// Helpers run before activation check the staged download against the same digest (review S6-F1).
	if pick := s.helperBinary(); !strings.Contains(pick, "= '"+sha256Hex(releaseBinary)+"' ]; then h="+binPath+".new") {
		t.Errorf("the helpers do not pick the verified download:\n%s", pick)
	}
}

func TestReleaseDownloadAcceptsABinaryModeEntry(t *testing.T) {
	f := setUpAgent(t, elfFile(t, emX86))
	f.release().sums = []byte(sha256Hex(releaseBinary) + " *kedgr-linux-amd64\n")
	s, got := releaseRun(t, f, false, nil)
	if r := stepOf(t, got, "binary"); r.Status != StatusChanged || !s.staged.Binary {
		t.Fatalf("binary = %+v", r)
	}
}

func TestReleaseDownloadRefusals(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(nil)
	sums := releaseSums(releaseBinary)
	changed := append(bytes.Clone(sums), []byte(strings.Repeat("6", 64)+"  extra\n")...)
	for _, tc := range []struct {
		name    string
		release fakeRelease
		session func(*Session)
		step    string
		detail  string
	}{
		{"a binary swapped after the check", fakeRelease{served: []byte("\x7fELF another agent")}, nil, "binary", "downloading v1.2.3: checksum mismatch"},
		{"a missing signature", fakeRelease{missing: "checksums.txt.sig"}, nil, "check", "cannot fetch release v1.2.3 asset checksums.txt.sig"},
		{"a missing checksums.txt", fakeRelease{missing: "checksums.txt"}, nil, "check", "cannot fetch release v1.2.3 asset checksums.txt"},
		{"a signature for another version", fakeRelease{signVersion: "v1.2.2"}, nil, "check", "checksums.txt of release v1.2.3 is not signed by a Kedgr release key"},
		{"a changed checksums.txt", fakeRelease{sums: changed, sig: releasesig.Sign(testReleaseSeed, "v1.2.3", sums)}, nil, "check", "checksums.txt of release v1.2.3 is not signed by a Kedgr release key"},
		{"a signature by another key", fakeRelease{sig: releasesig.Sign(otherKey.Seed(), "v1.2.3", sums)}, nil, "check", "checksums.txt of release v1.2.3 is not signed by a Kedgr release key"},
		{"a malformed signature", fakeRelease{sig: []byte("not a signature\n")}, nil, "check", "checksums.txt.sig of release v1.2.3 is not a signature"},
		{"no entry for the asset", fakeRelease{sums: []byte(strings.Repeat("5", 64) + "  kedgr-linux-arm64\n")}, nil, "check", "the signed checksums.txt of release v1.2.3 has no entry for kedgr-linux-amd64"},
		{"two entries for the asset", fakeRelease{sums: append(bytes.Clone(sums), sums...)}, nil, "check", "the signed checksums.txt of release v1.2.3 has more than one entry for kedgr-linux-amd64"},
		{"a CLI with no release key", fakeRelease{}, func(s *Session) { s.releaseKeys = []ed25519.PublicKey{} }, "check", "this CLI has no release signing key to verify release v1.2.3: pass --binary with a Linux amd64 build of Kedgr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setUpAgent(t, elfFile(t, emX86))
			*f.release() = tc.release
			s, got := releaseRun(t, f, false, tc.session)
			r := stepOf(t, got, tc.step)
			if r.Status != StatusFailed || r.Detail != tc.detail {
				t.Fatalf("%s = %+v", tc.step, r)
			}
			if s.staged.Binary {
				t.Error("the binary was staged")
			}
			if tc.step == "check" {
				for _, sc := range f.scripts() {
					if agentChange(sc) {
						t.Errorf("a change was sent: %q", sc)
					}
				}
			}
		})
	}
}

func TestBinaryFlagSkipsTheReleaseSignature(t *testing.T) {
	x86 := elfFile(t, emX86)
	f := setUpAgent(t, x86)
	f.release().missing = "checksums.txt.sig"
	f.probe = without(f.probe, "bin_sha=")
	s := agentSession(t, f, x86, false, func(o *Options) {
		o.Binary = LocalBinaries(x86)
		o.Build = Build{OS: "windows", Arch: "amd64", Version: "v1.2.3", Release: true}
	})
	s.releaseKeys = []ed25519.PublicKey{}
	var got []StepResult
	Run(context.Background(), s, []Step{{"connect", connectStep}, {"check", checkStep}, {"binary", binaryStep}}, func(r StepResult) { got = append(got, r) })
	if r := stepOf(t, got, "binary"); r.Status != StatusChanged || !strings.HasPrefix(r.Detail, "uploaded --binary kedgr, sha256 ") {
		t.Fatalf("binary = %+v", r)
	}
	for _, sc := range f.scripts() {
		if releaseScript.MatchString(sc) {
			t.Errorf("--binary reached the release site: %q", sc)
		}
	}
}

// A dry run reads nothing from the release site, so it verifies nothing: it shows the download it would make.
func TestReleaseDryRunSendsNoReleaseRequest(t *testing.T) {
	f := setUpAgent(t, elfFile(t, emX86))
	s, got := releaseRun(t, f, true, nil)
	if r := stepOf(t, got, "binary"); r.Status != StatusWouldChange || r.Detail != "would install v1.2.3" {
		t.Fatalf("binary = %+v", r)
	}
	if s.binary.script == "" {
		t.Error("a dry run has no download to show")
	}
	for _, sc := range f.scripts() {
		if releaseScript.MatchString(sc) {
			t.Errorf("a dry run sent %q", sc)
		}
	}
}

// A CLI with no release key can verify nothing, so it says so before it asks the release site for anything: what the site
// answers cannot replace the --binary guidance.
func TestReleaseWithNoKeyRefusesBeforeAnyReleaseRequest(t *testing.T) {
	f := setUpAgent(t, elfFile(t, emX86))
	f.release().missing = "checksums.txt.sig"
	s, got := releaseRun(t, f, false, func(s *Session) { s.releaseKeys = []ed25519.PublicKey{} })
	r := stepOf(t, got, "check")
	if r.Status != StatusFailed || r.Detail != "this CLI has no release signing key to verify release v1.2.3: pass --binary with a Linux amd64 build of Kedgr" {
		t.Fatalf("check = %+v", r)
	}
	if s.staged.Binary {
		t.Error("staged.Binary = true")
	}
	for _, sc := range f.scripts() {
		if releaseScript.MatchString(sc) {
			t.Errorf("a release request was sent: %q", sc)
		}
	}
}

// The download script itself, run by sh on this machine: the fake server above only models it. The release is served as a
// file:// URL, which curl reads like any other, and the script's fixed agent path is moved into a temporary directory; the
// rest of the script runs as setup sends it.
func TestDownloadScriptStagesOnlyTheVerifiedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the download script runs on the Linux server; Windows has no POSIX sh with sha256sum to run it")
	}
	for _, tool := range []string{"sh", "sha256sum", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed here, and the download script needs it", tool)
		}
	}
	root := t.TempDir()
	release := filepath.Join(root, "release", "v1.2.3")
	bin := filepath.Join(root, "bin", "kedgr")
	for _, dir := range []string{release, filepath.Dir(bin)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write(filepath.Join(release, "kedgr-linux-amd64"), releaseBinary)
	live := []byte("the live agent")
	write(bin, live)
	download := func(digest string) (string, error) {
		t.Helper()
		script := downloadScript("file://"+release, "kedgr-linux-amd64", "curl", digest)
		if strings.Count(script, binPath) < 2 {
			t.Fatalf("the script no longer names %s twice:\n%s", binPath, script)
		}
		cmd := exec.CommandContext(t.Context(), "sh", "-c", strings.ReplaceAll(script, binPath, bin))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		return stderr.String(), err
	}
	leftovers := func() {
		t.Helper()
		if m, _ := filepath.Glob(filepath.Join(filepath.Dir(bin), ".kedgr-download.*")); len(m) != 0 {
			t.Errorf("the download left %v", m)
		}
	}

	staged := []byte("a binary staged earlier")
	write(bin+".new", staged)
	stderr, err := download(sha256Hex([]byte("\x7fELF another agent")))
	if err == nil || !strings.Contains(stderr, "checksum mismatch") {
		t.Fatalf("a mismatch ran with %v: %q", err, stderr)
	}
	if !bytes.Equal(read(bin), live) || !bytes.Equal(read(bin+".new"), staged) {
		t.Fatal("a mismatched download changed the live or the staged binary")
	}
	leftovers()

	if stderr, err := download(sha256Hex(releaseBinary)); err != nil {
		t.Fatalf("a matching download failed: %v: %s", err, stderr)
	}
	if !bytes.Equal(read(bin+".new"), releaseBinary) || !bytes.Equal(read(bin), live) {
		t.Fatal("a matching download did not stage exactly the release, or touched the live binary")
	}
	leftovers()
}
