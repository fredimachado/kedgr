package setup

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"kedgr/internal/releasesig"
	"kedgr/internal/version"
)

// DefaultReleaseURL is where releases are downloaded from. A release has kedgr-linux-amd64, kedgr-linux-arm64,
// checksums.txt (in sha256sum format) and checksums.txt.sig (see internal/releasesig) under <base>/<version>/.
const DefaultReleaseURL = "https://github.com/fredimachado/kedgr/releases/download"

var versionTag = regexp.MustCompile(`^v[0-9][0-9A-Za-z.+_-]*$`)

// ReleaseBase checks the base URL of releases: raw is KEDGR_RELEASE_URL, or empty for the default. It accepts https, and http
// only on a loopback or private address, so a checksum file is never fetched in the clear from the internet. The error never
// repeats the value.
func ReleaseBase(raw string) (string, error) {
	if raw == "" {
		return DefaultReleaseURL, nil
	}
	bad := errors.New("KEDGR_RELEASE_URL must be an https URL, or an http URL on a loopback or private address")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", bad
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || (!ip.IsLoopback() && !ip.IsPrivate())) {
			return "", bad
		}
	default:
		return "", bad
	}
	return strings.TrimRight(raw, "/"), nil
}

// binarySource is where the agent binary comes from.
type binarySource struct {
	local   string // the file to upload; empty for a release the server downloads
	sha     string // the SHA-256 of local
	version string // the release to download, or the version of this CLI when it uploads itself
	desc    string // for the output: "v1.2.0", "this CLI (dev)", "--binary agent-linux"
	url     string // the release's directory
}

// BinarySet holds the custom Linux builds supplied to one setup invocation.
type BinarySet struct {
	load func() (map[string]binarySource, error)
}

// LocalBinaries defers inspection until setup knows the target architecture.
func LocalBinaries(paths ...string) BinarySet {
	if len(paths) == 0 {
		return BinarySet{}
	}
	paths = slices.Clone(paths)
	return BinarySet{load: sync.OnceValues(func() (map[string]binarySource, error) {
		sources := make(map[string]binarySource, len(paths))
		for _, path := range paths {
			arch, sha, err := checkELF(path)
			if err != nil {
				return nil, err
			}
			if _, exists := sources[arch]; exists {
				return nil, fmt.Errorf("more than one --binary build for Linux %s: supply one build per architecture", arch)
			}
			sources[arch] = binarySource{local: path, sha: sha, desc: "--binary " + filepath.Base(path)}
		}
		return sources, nil
	})}
}

func (b BinarySet) selectFor(arch string) (*binarySource, error) {
	sources, err := b.load()
	if err != nil {
		return nil, err
	}
	if src, ok := sources[arch]; ok {
		return &src, nil
	}
	if len(sources) == 1 {
		for built, src := range sources {
			return nil, fmt.Errorf("%s is built for %s, but the server is %s", filepath.Base(src.local), built, arch)
		}
	}
	return nil, fmt.Errorf("no --binary build for Linux %s: supply a build for every target architecture", arch)
}

// checkELF identifies an executable's machine and hashes the same opened file.
func checkELF(path string) (arch string, sha string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", errors.New("cannot read --binary")
	}
	defer f.Close()
	e, err := elf.NewFile(f)
	if err != nil {
		return "", "", fmt.Errorf("%s is not a Linux executable", filepath.Base(path))
	}
	defer e.Close()
	if e.Type != elf.ET_EXEC && e.Type != elf.ET_DYN {
		return "", "", fmt.Errorf("%s is not a Linux executable", filepath.Base(path))
	}
	switch e.Machine {
	case elf.EM_X86_64:
		arch = "amd64"
	case elf.EM_AARCH64:
		arch = "arm64"
	default:
		return "", "", errors.New("--binary has an unsupported ELF architecture")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", "", errors.New("cannot read --binary")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "", errors.New("cannot read --binary")
	}
	return arch, hex.EncodeToString(h.Sum(nil)), nil
}

func fileSHA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// source picks the binary to install, in this order: --binary, this CLI when it is a Linux build of the server's
// architecture, the release of this CLI's version, and otherwise nothing.
func (s *Session) source(arch string) (*binarySource, error) {
	o := s.Opts
	switch {
	case o.Binary.load != nil:
		return o.Binary.selectFor(arch)
	case o.Build.OS == "linux" && o.Build.Arch == arch && o.Build.Path != "":
		sha, err := fileSHA(o.Build.Path)
		if err != nil {
			return nil, fmt.Errorf("cannot read this CLI to upload it: %w", err)
		}
		return &binarySource{local: o.Build.Path, sha: sha, version: o.Build.Version, desc: "this CLI (" + o.Build.Version + ")"}, nil
	case o.Build.Release:
		if !versionTag.MatchString(o.Build.Version) {
			return nil, errors.New("this CLI has no usable release version: pass --binary with a Linux " + arch + " build of Kedgr")
		}
		base, err := ReleaseBase(o.ReleaseURL)
		if err != nil {
			return nil, err
		}
		return &binarySource{version: o.Build.Version, desc: o.Build.Version, url: base + "/" + o.Build.Version}, nil
	}
	return nil, fmt.Errorf("this CLI is a development build for %s/%s: pass --binary with a Linux %s build of Kedgr",
		orUnknown(o.Build.OS), orUnknown(o.Build.Arch), arch)
}

// Exit codes of versionProbeScript that say nothing about the binary, both timeout's own.
const (
	versionProbeExpired   = 124 // the binary did not end in time
	versionProbeUnlimited = 125 // timeout is missing or cannot set the limit
)

const versionProbeSeconds = 10

// versionProbeScript runs the installed binary with args, which only print a version, and kills it when it does not end.
// It tries timeout alone first, because the exit code of a missing timeout is also that of a binary that cannot run. After
// timeout had to kill, its exit code is 137.
func versionProbeScript(args string) string {
	limited := fmt.Sprintf("timeout --kill-after=1s %ds ", versionProbeSeconds)
	return "# read installed version\n" +
		limited + "true || exit " + strconv.Itoa(versionProbeUnlimited) + "\n" +
		limited + binPath + " " + args + " </dev/null 2>/dev/null\n" +
		"code=$?\n" +
		"[ \"$code\" -ne 137 ] || code=" + strconv.Itoa(versionProbeExpired) + "\n" +
		"exit \"$code\"\n"
}

// runVersionProbe runs versionProbeScript. A nil error means that the binary ended by itself; its exit code is in the result.
func runVersionProbe(ctx context.Context, r Runner, args string) (Result, error) {
	res, err := r.Run(ctx, versionProbeScript(args), nil)
	if err != nil {
		return res, err
	}
	switch res.Code {
	case versionProbeExpired:
		return res, fmt.Errorf("the installed agent did not answer within %d seconds", versionProbeSeconds)
	case versionProbeUnlimited:
		return res, fmt.Errorf("the timeout command does not work on the server: %s", failureText(res))
	}
	return res, nil
}

// serverVersion returns the reported agent version, or an empty string when a completed probe reports none.
// A failed probe is not cached and is not "no version", so setup cannot replace a newer agent that it could not ask.
func (s *Session) serverVersion(ctx context.Context) (string, error) {
	if s.serverVer != nil {
		return *s.serverVer, nil
	}
	res, err := runVersionProbe(ctx, s.R, "version")
	if err != nil {
		return "", fmt.Errorf("reading the agent version: %w", err)
	}
	v := ""
	if res.Code == 0 {
		// "kedgr v1.2.0 linux/amd64"
		if fields := strings.Fields(string(res.Stdout)); len(fields) >= 2 && fields[0] == "kedgr" {
			v = clean(fields[1])
		}
	}
	s.serverVer = &v
	return v, nil
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// sha256Digest is a SHA-256 this run verified: the upload's own, or the digest the release's signed checksums.txt names.
// Its zero value is no digest; display text such as dryRunDigest cannot become one (review S6-F10).
type sha256Digest struct{ hex string }

// verifiedDigest is s as a digest when it is 64 lowercase hex digits, and no digest otherwise.
func verifiedDigest(s string) sha256Digest {
	if !stateSHA256.MatchString(s) {
		return sha256Digest{}
	}
	return sha256Digest{s}
}

type binaryPlan struct {
	src       *binarySource
	installed bool
	script    string
	digest    sha256Digest // what the staged kedgr.new must hash to; absent when the run verified none
}

func (s *Session) prepareBinary(ctx context.Context, f *Facts, arch string) (binaryPlan, error) {
	src, err := s.source(arch)
	if err != nil {
		return binaryPlan{}, err
	}
	plan := binaryPlan{src: src, digest: verifiedDigest(src.sha)}
	if f.BinSHA != "" {
		same := false
		if src.local != "" {
			same = f.BinSHA == src.sha
		} else {
			server, err := s.serverVersion(ctx)
			if err != nil {
				return plan, err
			}
			same = server == src.version
		}
		if same {
			plan.installed = true
			return plan, nil
		}
		if src.version != "" {
			server, err := s.serverVersion(ctx)
			if err != nil {
				return plan, err
			}
			if c, ok := version.Compare(server, src.version); ok && c > 0 {
				return plan, fmt.Errorf("the server runs kedgr %s, newer than this CLI (%s): upgrade this CLI, or pass --binary to install another build", server, src.version)
			}
		}
	}
	if src.local != "" {
		plan.script = uploadScript()
		return plan, nil
	}
	fetch, err := fetchTool(f)
	if err != nil {
		if s.DryRun {
			return plan, nil
		}
		return plan, err
	}
	asset := "kedgr-linux-" + arch
	digest, err := s.checkRelease(ctx, src, arch, asset, fetch)
	if err != nil {
		return plan, err
	}
	plan.script, plan.digest = downloadScript(src.url, asset, fetch, digest), verifiedDigest(digest)
	return plan, nil
}

// dryRunDigest stands for the digest in the download a dry run shows: a dry run reads nothing from the release site.
const dryRunDigest = "<SHA-256 from the signed checksums.txt>"

// checkRelease makes sure the server can fetch asset, and returns the SHA-256 that the release's signed checksums.txt names
// for it. The server reads checksums.txt and checksums.txt.sig from the release site, as it will read the release, and this
// CLI verifies them with its release keys: whoever can replace a release's files cannot make setup install another binary.
func (s *Session) checkRelease(ctx context.Context, src *binarySource, arch, asset, fetch string) (string, error) {
	return s.checkReleaseOn(ctx, s.R, src, arch, asset, fetch)
}

func (s *Session) checkReleaseOn(ctx context.Context, r Runner, src *binarySource, arch, asset, fetch string) (string, error) {
	keys := s.releaseKeys
	if keys == nil {
		keys = releasesig.Keys
	}
	// Before any request: no answer from the release site could make it verifiable.
	if len(keys) == 0 && !s.DryRun {
		return "", fmt.Errorf("this CLI has no release signing key to verify release %s: pass --binary with a Linux %s build of Kedgr", src.version, arch)
	}
	quoted := func(name string) string { return shellQuote(src.url + "/" + name) }
	probe := "curl -fsSLI " + quoted(asset) + " >/dev/null 2>&1"
	read := func(name string) string { return "# release file\ncurl -fsSL " + quoted(name) }
	if fetch == "wget" {
		probe = "wget --no-hsts -q --spider " + quoted(asset) + " >/dev/null 2>&1"
		read = func(name string) string { return "# release file\nwget --no-hsts -qO- " + quoted(name) }
	}
	files := []struct{ name, script string }{
		{asset, probe}, {"checksums.txt", read("checksums.txt")}, {"checksums.txt.sig", read("checksums.txt.sig")},
	}
	got := make([][]byte, len(files))
	for i, file := range files {
		if s.DryRun {
			s.Log.Would(file.script)
			continue
		}
		res, err := r.Run(ctx, file.script, nil)
		if err != nil {
			return "", fmt.Errorf("checking release %s asset %s: %w", src.version, file.name, err)
		}
		if res.Code != 0 {
			return "", fmt.Errorf("cannot fetch release %s asset %s", src.version, file.name)
		}
		got[i] = res.Stdout
	}
	if s.DryRun {
		return dryRunDigest, nil
	}
	digest, err := releasesig.Digest(keys, src.version, got[1], got[2], asset)
	switch {
	case err == nil:
		return digest, nil
	case errors.Is(err, releasesig.ErrMalformed):
		return "", fmt.Errorf("checksums.txt.sig of release %s is not a signature", src.version)
	case errors.Is(err, releasesig.ErrNoEntry):
		return "", fmt.Errorf("the signed checksums.txt of release %s has no entry for %s", src.version, asset)
	case errors.Is(err, releasesig.ErrManyEntries):
		return "", fmt.Errorf("the signed checksums.txt of release %s has more than one entry for %s", src.version, asset)
	default:
		return "", fmt.Errorf("checksums.txt of release %s is not signed by a Kedgr release key", src.version)
	}
}

// binaryStep stages the prepared binary for activation.
func binaryStep(ctx context.Context, s *Session) (string, string, error) {
	if s.binaryErr != nil {
		return "", "", s.binaryErr
	}
	f, err := s.facts(ctx)
	if err != nil {
		return "", "", err
	}
	plan := s.binary
	src := plan.src
	if plan.installed {
		return StatusOK, installedText(src), nil
	}
	verb := "install"
	if f.BinSHA != "" {
		verb = "replace the agent binary with"
	}
	if s.DryRun {
		s.staged.Binary = true
		if plan.script != "" {
			s.Log.Would(plan.script)
		}
		return StatusWouldChange, "would " + verb + " " + src.desc, nil
	}
	var detail string
	if src.local != "" {
		if err := uploadBinary(ctx, s, src, plan.script); err != nil {
			return "", "", err
		}
		detail = "uploaded " + src.desc + ", sha256 " + shortSHA(src.sha)
	} else {
		if err := downloadBinary(ctx, s, src, plan.script); err != nil {
			return "", "", err
		}
		detail = "downloaded " + src.desc + " and verified its checksum"
	}
	s.staged.Binary = true
	return StatusChanged, detail, nil
}

func installedText(src *binarySource) string {
	if src.local != "" && src.version == "" {
		return src.desc + ", sha256 " + shortSHA(src.sha)
	}
	return src.desc + " is installed"
}

// uploadScript installs the binary that arrives on the script's standard input as kedgr.new, and prints its SHA-256.
func uploadScript() string {
	return "set -e\numask 022\n" +
		"cat > " + binPath + ".new\n" +
		"chmod 0755 " + binPath + ".new\n" +
		"sha256sum " + binPath + ".new\n"
}

// fetchTool is the command the server downloads a release with: curl, or else wget.
func fetchTool(f *Facts) (string, error) {
	switch {
	case f.Curl:
		return "curl", nil
	case f.Wget:
		return "wget", nil
	}
	return "", errors.New("neither curl nor wget is available on the server to download the release: pass --binary")
}

// uploadBinary streams the local file through the runner's standard input into kedgr.new, and compares its SHA-256 with the
// local one.
func uploadBinary(ctx context.Context, s *Session, src *binarySource, script string) error {
	file, err := os.Open(src.local)
	if err != nil {
		return errors.New("cannot read the binary to upload")
	}
	defer file.Close()
	res, err := s.R.Run(ctx, script, file)
	if err != nil {
		return fmt.Errorf("uploading the binary: %w", err)
	}
	if res.Code != 0 {
		return fmt.Errorf("uploading the binary: %s", failureText(res))
	}
	if firstField(res.Stdout) != src.sha {
		_, cleanupErr := s.R.Run(ctx, "rm -f "+binPath+".new", nil)
		var transport *SSHTransportError
		if errors.As(cleanupErr, &transport) {
			return fmt.Errorf("the uploaded binary does not match the local file (SHA-256 differs); cleanup could not be confirmed: %w", cleanupErr)
		}
		return errors.New("the uploaded binary does not match the local file (SHA-256 differs)")
	}
	return nil
}

// downloadScript downloads a release next to the live binary, checks it against digest, the SHA-256 this CLI took from the
// release's signed checksums.txt, and leaves it as kedgr.new. The download goes to a directory of /usr/local/bin, so the
// final move is a rename on one filesystem. The server never compares it with a checksums.txt it fetches itself: the release
// site can replace that file, and the binary with it, after the CLI verified the signed one.
func downloadScript(base, asset, fetch, digest string) string {
	get := func(u, dest string) string {
		if fetch == "wget" {
			return "wget -qO " + dest + " " + shellQuote(u)
		}
		return "curl -fsSL " + shellQuote(u) + " -o " + dest
	}
	return "set -e\numask 022\n" +
		"dir=$(dirname " + binPath + ")\n" +
		"tmp=$(mktemp -d \"$dir/.kedgr-download.XXXXXX\")\n" +
		"trap 'rm -rf \"$tmp\"' EXIT\n" +
		get(base+"/"+asset, "\"$tmp/"+asset+"\"") + "\n" +
		"cd \"$tmp\"\n" +
		"printf '%s  %s\\n' " + shellQuote(digest) + " " + asset + " | sha256sum -c - >/dev/null 2>&1 || { echo 'checksum mismatch' >&2; exit 1; }\n" +
		"chmod 0755 " + asset + "\n" +
		"mv -f " + asset + " " + binPath + ".new\n"
}

func downloadBinary(ctx context.Context, s *Session, src *binarySource, script string) error {
	res, err := s.R.Run(ctx, script, nil)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", src.version, err)
	}
	if res.Code != 0 {
		return fmt.Errorf("downloading %s: %s", src.version, failureText(res))
	}
	return nil
}

// installFramedProbe installs the current binary as guardProbePath on r without replacing the live agent binary.
func (s *Session) installFramedProbe(ctx context.Context, r Runner, f *Facts) error {
	if f == nil || goArch(f.Arch) == "" {
		return errors.New("server architecture is unknown")
	}
	arch := goArch(f.Arch)
	src, err := s.source(arch)
	if err != nil {
		return err
	}
	if src.local != "" {
		return uploadFramedProbe(ctx, r, src)
	}
	fetch, err := fetchTool(f)
	if err != nil {
		return err
	}
	asset := "kedgr-linux-" + arch
	digest, err := s.checkReleaseOn(ctx, r, src, arch, asset, fetch)
	if err != nil {
		return err
	}
	script := downloadFramedProbeScript(src.url, asset, fetch, digest)
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("downloading %s: %s", src.version, failureText(res))
	}
	return nil
}

func uploadFramedProbe(ctx context.Context, r Runner, src *binarySource) error {
	file, err := os.Open(src.local)
	if err != nil {
		return errors.New("cannot read the binary to upload")
	}
	defer file.Close()
	script := "# install setup probe\nset -e\numask 022\n" +
		"dir=$(dirname " + shellQuote(guardProbePath) + ")\n" +
		"tmp=$(mktemp \"$dir/.kedgr-probe.XXXXXX\")\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"cat > \"$tmp\"\n" +
		"chmod 0755 \"$tmp\"\n" +
		"sha=$(sha256sum \"$tmp\" | cut -d' ' -f1)\n" +
		"[ \"$sha\" = " + shellQuote(src.sha) + " ] || { echo 'checksum mismatch' >&2; exit 1; }\n" +
		"mv -fT -- \"$tmp\" " + shellQuote(guardProbePath) + "\n"
	res, err := r.Run(ctx, script, file)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("installing setup probe: %s", failureText(res))
	}
	return nil
}

func downloadFramedProbeScript(base, asset, fetch, digest string) string {
	get := func(u, dest string) string {
		if fetch == "wget" {
			return "wget -qO " + dest + " " + shellQuote(u)
		}
		return "curl -fsSL " + shellQuote(u) + " -o " + dest
	}
	return "# install setup probe\nset -e\numask 022\n" +
		"dir=$(dirname " + shellQuote(guardProbePath) + ")\n" +
		"tmp=$(mktemp -d \"$dir/.kedgr-probe.XXXXXX\")\n" +
		"trap 'rm -rf \"$tmp\"' EXIT\n" +
		get(base+"/"+asset, "\"$tmp/"+asset+"\"") + "\n" +
		"cd \"$tmp\"\n" +
		"printf '%s  %s\\n' " + shellQuote(digest) + " " + asset + " | sha256sum -c - >/dev/null 2>&1 || { echo 'checksum mismatch' >&2; exit 1; }\n" +
		"chmod 0755 " + asset + "\n" +
		"mv -fT -- " + asset + " " + shellQuote(guardProbePath) + "\n"
}
