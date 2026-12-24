// Package selfupdate resolves, verifies, downloads, self-tests, and swaps a Kedgr CLI binary.
package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"kedgr/internal/fsretry"
	"kedgr/internal/realpath"
	"kedgr/internal/releasesig"
	"kedgr/internal/version"
)

// Config is everything an update needs from outside. The command fills it; tests fill it with fakes.
type Config struct {
	Current      string              // this CLI's version, a release version ("v2.1.0")
	OS, Arch     string              // runtime.GOOS, runtime.GOARCH
	Executable   string              // os.Executable() of the running CLI
	Base         string              // release download base: <Base>/<version>/<file>
	LatestURL    string              // answers with a redirect to .../releases/tag/<version>; "" when Base is a mirror
	Keys         []ed25519.PublicKey // release signing keys
	AgentMarkers []string            // paths that show an installed agent; nil off Linux
	Client       *http.Client        // nil means NewClient()
}

// Request describes what update action to take.
type Request struct {
	Version string // "" means the latest release; otherwise a release version, already validated by ParseVersion
	Check   bool   // resolve, compare, and verify signed checksums and asset entry; create no file and download no binary
}

// Status is the outcome of a successful update or check.
type Status string

const (
	StatusUpdated   Status = "updated"   // the binary was replaced
	StatusCurrent   Status = "current"   // already this version
	StatusNewer     Status = "newer"     // this CLI is newer than the latest release; nothing to do
	StatusAvailable Status = "available" // Check: a different version would be installed
)

// Result is returned by Run on success.
type Result struct {
	Status   Status
	Current  string // Config.Current
	Version  string // the release resolved: latest, or the pinned one
	Path     string // the binary that was or would be replaced, links resolved; "" when Status is not updated
	Previous string // where the previous binary was kept; "" when Status is not updated
}

// Refusal is a failure with fixed text that is safe to show: a refusal before any change, or a verification failure.
type Refusal struct{ Text string }

func (r *Refusal) Error() string { return r.Text }

const (
	maxChecksumsBytes int64 = 1 << 20 // 1 MiB
	maxSignatureBytes int64 = 4 << 10 // 4 KiB
)

var (
	// rename is called by swap; tests replace it to simulate a rename failure.
	rename = fsretry.Rename
	// maxDownloadBytes bounds the downloaded release binary; tests lower it to exercise the limit.
	maxDownloadBytes int64 = 512 << 20
	// stagingWriter wraps the staging file for download writes; tests replace it to simulate a write failure.
	stagingWriter = func(f *os.File) io.Writer { return f }
)

// ParseVersion returns s and true when s starts with "v" and is a valid semantic release version.
func ParseVersion(s string) (string, bool) {
	if !strings.HasPrefix(s, "v") {
		return "", false
	}
	if _, ok := version.Compare(s, s); !ok {
		return "", false
	}
	return s, true
}

// AssetName returns the release asset file name for goos and goarch.
func AssetName(goos, goarch string) string {
	name := "kedgr-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// NewClient returns an HTTP client for release downloads. It clones http.DefaultTransport to keep proxy
// settings, sets ResponseHeaderTimeout without capping total download time, refuses https-to-other-scheme
// redirects, and stops after 10 redirects.
func NewClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return errors.New("redirect from https to another scheme is not allowed")
				}
			}
			return nil
		},
	}
}

// Run resolves, verifies, downloads, self-tests, and replaces the running CLI binary.
func Run(ctx context.Context, cfg Config, req Request) (Result, error) {
	// 1. Refuse before anything else when a Kedgr agent is installed or cannot be checked.
	if err := refuseAgent(cfg.AgentMarkers); err != nil {
		return Result{}, err
	}
	// 2. Refuse development builds.
	if _, ok := ParseVersion(cfg.Current); !ok {
		return Result{}, &Refusal{Text: "this CLI is a development build: kedgr update replaces a release only"}
	}
	// 3. Refuse a mirror without an explicit version pin.
	if cfg.LatestURL == "" && req.Version == "" {
		return Result{}, &Refusal{Text: "KEDGR_RELEASE_URL is set, and a mirror has no latest release: pass --version"}
	}
	// 4. Resolve the executable target and verify .old is not a non-regular obstacle.
	target, targetMode, old, err := resolveTarget(cfg.Executable)
	if err != nil {
		return Result{}, err
	}

	client := cfg.Client
	if client == nil {
		client = NewClient()
	}

	// 5. Resolve the target release version.
	resolved := req.Version
	if resolved == "" {
		resolved, err = latest(ctx, client, cfg.LatestURL)
		if err != nil {
			return Result{}, err
		}
	}

	// 6. Decide whether there is anything to install.
	if req.Version != "" {
		if req.Version == cfg.Current {
			return Result{Status: StatusCurrent, Current: cfg.Current, Version: resolved}, nil
		}
	} else {
		cmp, _ := version.Compare(resolved, cfg.Current)
		switch {
		case cmp == 0:
			return Result{Status: StatusCurrent, Current: cfg.Current, Version: resolved}, nil
		case cmp < 0:
			return Result{Status: StatusNewer, Current: cfg.Current, Version: resolved}, nil
		}
	}

	// 7. Fetch and verify signed checksums for this platform's asset.
	asset := AssetName(cfg.OS, cfg.Arch)
	wantDigest, err := verifiedAssetDigest(ctx, client, cfg, resolved, asset)
	if err != nil {
		return Result{}, err
	}

	// 8. Check-only mode stops after verifying signed checksums, without creating any file or downloading the binary.
	if req.Check {
		return Result{Status: StatusAvailable, Current: cfg.Current, Version: resolved}, nil
	}

	// 9. Create the staging temp file in the target's directory before downloading the binary.
	tempFile, err := createStagingFile(filepath.Dir(target))
	if err != nil {
		return Result{}, err
	}
	tempPath := tempFile.Name()
	fClosed := false
	tempSwapped := false
	defer func() {
		if !fClosed {
			_ = tempFile.Close() //nolint:errcheck // The download or verification error already determines the outcome.
		}
		if !tempSwapped {
			_ = fsretry.Remove(tempPath) //nolint:errcheck // The update error or swap result already determines the outcome.
		}
	}()

	// 10. Download the binary through SHA-256, verify digest, sync, close, and apply target mode.
	if err := downloadAsset(ctx, client, cfg.Base, resolved, asset, wantDigest, stagingWriter(tempFile)); err != nil {
		return Result{}, err
	}
	if err := tempFile.Sync(); err != nil {
		return Result{}, err
	}
	fClosed = true
	if err := tempFile.Close(); err != nil {
		return Result{}, err
	}
	if err := os.Chmod(tempPath, targetMode); err != nil {
		return Result{}, err
	}

	// 11. Self-test the downloaded binary.
	if err := selfTest(ctx, tempPath, asset, resolved); err != nil {
		return Result{}, err
	}

	// 12. Swap the verified binary into place.
	if err := swap(target, tempPath, old, targetMode); err != nil {
		return Result{}, err
	}
	tempSwapped = true
	return Result{
		Status:   StatusUpdated,
		Current:  cfg.Current,
		Version:  resolved,
		Path:     target,
		Previous: old,
	}, nil
}

func refuseAgent(markers []string) error {
	for _, path := range markers {
		_, err := os.Lstat(path)
		if err == nil {
			return &Refusal{Text: fmt.Sprintf("a Kedgr agent is installed on this machine (%s exists): kedgr update does not replace an agent's binary; run kedgr setup with a newer CLI to upgrade it", path)}
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return &Refusal{Text: fmt.Sprintf("cannot tell whether a Kedgr agent is installed on this machine (%s could not be checked): kedgr update does not replace an agent's binary; run kedgr setup with a newer CLI to upgrade it", path)}
		}
	}
	return nil
}

func resolveTarget(executable string) (target string, mode fs.FileMode, old string, err error) {
	target, err = realpath.Resolve(executable)
	if err != nil {
		return "", 0, "", &Refusal{Text: fmt.Sprintf("cannot update %s: it is not a regular file", executable)}
	}
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() {
		return "", 0, "", &Refusal{Text: fmt.Sprintf("cannot update %s: it is not a regular file", target)}
	}
	old = target + ".old"
	oldInfo, err := os.Lstat(old)
	if err == nil && !oldInfo.Mode().IsRegular() || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", 0, "", &Refusal{Text: fmt.Sprintf("%s is in the way and is not a file kedgr update keeps there: move it and run kedgr update again", old)}
	}
	return target, info.Mode().Perm(), old, nil
}

func verifiedAssetDigest(ctx context.Context, client *http.Client, cfg Config, ver, asset string) (string, error) {
	base := strings.TrimRight(cfg.Base, "/") + "/" + ver + "/"
	sums, err := fetchLimited(ctx, client, base+"checksums.txt", "checksums.txt", ver, maxChecksumsBytes, false)
	if err != nil {
		return "", err
	}
	sig, err := fetchLimited(ctx, client, base+"checksums.txt.sig", "checksums.txt.sig", ver, maxSignatureBytes, true)
	if err != nil {
		return "", err
	}
	digest, err := releasesig.Digest(cfg.Keys, ver, sums, sig, asset)
	switch {
	case err == nil:
		return digest, nil
	case errors.Is(err, releasesig.ErrNoKeys):
		return "", &Refusal{Text: fmt.Sprintf("this CLI has no release signing key to verify release %s", ver)}
	case errors.Is(err, releasesig.ErrMalformed):
		return "", &Refusal{Text: fmt.Sprintf("checksums.txt.sig of release %s is not a signature", ver)}
	case errors.Is(err, releasesig.ErrNoEntry):
		return "", &Refusal{Text: fmt.Sprintf("release %s has no file for %s/%s", ver, cfg.OS, cfg.Arch)}
	case errors.Is(err, releasesig.ErrManyEntries):
		return "", &Refusal{Text: fmt.Sprintf("the signed checksums.txt of release %s has more than one entry for %s", ver, asset)}
	default:
		return "", &Refusal{Text: fmt.Sprintf("checksums.txt of release %s is not signed by a release key this CLI knows: update to an earlier release first with --version, or install the release by hand", ver)}
	}
}

var (
	errDNSFailed       = errors.New("the host name could not be resolved")
	errRequestTimedOut = errors.New("the request timed out")
	errCertVerify      = errors.New("the server's certificate could not be verified")
	errConnFailed      = errors.New("the connection failed")
	errUnusableResp    = errors.New("the response could not be used")
)

// httpErrorCause turns a failed HTTP request or body read into a fixed cause so nothing the site sent
// and no URL ever reaches an error message. unusable is true for the catch-all response cause.
func httpErrorCause(ctx context.Context, err error) (cause error, unusable bool) {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err(), false
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled, false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded, false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return errDNSFailed, false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errRequestTimedOut, false
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		tlsVerify   *tls.CertificateVerificationError
	)
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) || errors.As(err, &tlsVerify) {
		return errCertVerify, false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return errConnFailed, false
	}
	return errUnusableResp, true
}

type responseBodyReader struct {
	ctx  context.Context
	r    io.Reader
	file string
	ver  string
}

func (b responseBodyReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == nil || errors.Is(err, io.EOF) {
		return n, err
	}
	cause, _ := httpErrorCause(b.ctx, err)
	return n, fmt.Errorf("downloading %s of release %s: %w", b.file, b.ver, cause)
}

func fetchLimited(ctx context.Context, client *http.Client, rawURL, file, ver string, limit int64, isSig bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		cause, _ := httpErrorCause(ctx, err)
		return nil, fmt.Errorf("downloading %s of release %s: %w", file, ver, cause)
	}
	resp, err := client.Do(req)
	if err != nil {
		cause, _ := httpErrorCause(ctx, err)
		return nil, fmt.Errorf("downloading %s of release %s: %w", file, ver, cause)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if isSig && resp.StatusCode == http.StatusNotFound {
			return nil, &Refusal{Text: fmt.Sprintf("release %s has no checksums.txt.sig, so it cannot be verified", ver)}
		}
		return nil, fmt.Errorf("downloading %s of release %s: HTTP %d", file, ver, resp.StatusCode)
	}
	body := responseBodyReader{ctx: ctx, r: resp.Body, file: file, ver: ver}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		if isSig {
			return nil, &Refusal{Text: fmt.Sprintf("checksums.txt.sig of release %s is not a signature", ver)}
		}
		return nil, fmt.Errorf("downloading %s of release %s: response exceeds size limit", file, ver)
	}
	return data, nil
}

func createStagingFile(dir string) (*os.File, error) {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	f, err := os.CreateTemp(dir, ".kedgr-update-*"+ext)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, &Refusal{Text: fmt.Sprintf("cannot write to %s: run kedgr update with the rights to change that folder", dir)}
		}
		return nil, err
	}
	return f, nil
}

func downloadAsset(ctx context.Context, client *http.Client, base, ver, asset, wantDigest string, dst io.Writer) error {
	rawURL := strings.TrimRight(base, "/") + "/" + ver + "/" + asset
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		cause, _ := httpErrorCause(ctx, err)
		return fmt.Errorf("downloading %s of release %s: %w", asset, ver, cause)
	}
	resp, err := client.Do(req)
	if err != nil {
		cause, _ := httpErrorCause(ctx, err)
		return fmt.Errorf("downloading %s of release %s: %w", asset, ver, cause)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s of release %s: HTTP %d", asset, ver, resp.StatusCode)
	}
	h := sha256.New()
	body := responseBodyReader{ctx: ctx, r: resp.Body, file: asset, ver: ver}
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(body, maxDownloadBytes+1))
	if err != nil {
		return err
	}
	if n > maxDownloadBytes || hex.EncodeToString(h.Sum(nil)) != wantDigest {
		return &Refusal{Text: fmt.Sprintf("the downloaded %s does not match the signed checksum of release %s", asset, ver)}
	}
	return nil
}

func selfTest(ctx context.Context, binaryPath, asset, ver string) error {
	cmd := exec.CommandContext(ctx, binaryPath, "version", "--json")
	out, err := cmd.Output()
	if err != nil {
		return &Refusal{Text: fmt.Sprintf("the downloaded %s does not report release %s when run", asset, ver)}
	}
	var report struct {
		Version string `json:"version"`
		Release bool   `json:"release"`
	}
	if err := json.Unmarshal(out, &report); err != nil || report.Version != ver || !report.Release {
		return &Refusal{Text: fmt.Sprintf("the downloaded %s does not report release %s when run", asset, ver)}
	}
	return nil
}

func removeStale(old string) error {
	info, err := os.Lstat(old)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return &Refusal{Text: fmt.Sprintf("%s is in the way and is not a file kedgr update keeps there: move it and run kedgr update again", old)}
	}
	if err := fsretry.Remove(old); err != nil {
		return &Refusal{Text: fmt.Sprintf("the previous binary %s could not be removed: stop any running kedgr (for example kedgr mcp or kedgr ui) and run kedgr update again", old)}
	}
	return nil
}

var latestTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// latest fetches rawURL without following redirects and extracts the stable release tag from its Location path.
func latest(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	host := "the release site"
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		host = u.Host
	}
	r13 := &Refusal{Text: "could not read the latest release from " + host}

	if client == nil {
		client = NewClient()
	}
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", r13
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		cause, unusable := httpErrorCause(ctx, err)
		if unusable {
			return "", r13
		}
		return "", fmt.Errorf("reading the latest release from %s: %w", host, cause)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return "", r13
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", r13
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		return "", r13
	}
	_, tag, ok := strings.Cut(locURL.EscapedPath(), "/releases/tag/")
	if !ok || !latestTag.MatchString(tag) {
		return "", r13
	}
	return tag, nil
}
