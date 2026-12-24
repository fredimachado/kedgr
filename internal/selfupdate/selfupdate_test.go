package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"kedgr/internal/dirtest"
	"kedgr/internal/releasesig"
	"kedgr/internal/selfupdate/selfupdatetest"
)

func init() { selfupdatetest.HelperMain() }

func TestAssetName(t *testing.T) {
	for _, tc := range []struct {
		goos, goarch string
		want         string
	}{
		{"linux", "amd64", "kedgr-linux-amd64"},
		{"linux", "arm64", "kedgr-linux-arm64"},
		{"darwin", "amd64", "kedgr-darwin-amd64"},
		{"darwin", "arm64", "kedgr-darwin-arm64"},
		{"windows", "amd64", "kedgr-windows-amd64.exe"},
	} {
		t.Run(tc.goos+"/"+tc.goarch, func(t *testing.T) {
			if got := AssetName(tc.goos, tc.goarch); got != tc.want {
				t.Fatalf("AssetName(%q, %q) = %q, want %q", tc.goos, tc.goarch, got, tc.want)
			}
		})
	}
}

func TestParseVersion(t *testing.T) {
	for _, tc := range []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"v2.1.0", "v2.1.0", true},
		{"v2.2.0-rc.1", "v2.2.0-rc.1", true},
		{"2.1.0", "", false},
		{"dev", "", false},
		{"v2", "", false},
		{"v2.1.0/x", "", false},
		{"", "", false},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, ok := ParseVersion(tc.in)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("ParseVersion(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestHTTPSIsNotDowngraded(t *testing.T) {
	client := NewClient()
	if client.Timeout != 0 {
		t.Fatalf("Timeout = %v, want 0", client.Timeout)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("Transport = %T (ResponseHeaderTimeout=%v), want *http.Transport with 30s", client.Transport, tr.ResponseHeaderTimeout)
	}
	if client.CheckRedirect == nil {
		t.Fatal("CheckRedirect is nil")
	}

	req := func(raw string) *http.Request {
		t.Helper()
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	httpsReq := req("https://example.com/a")
	httpsNext := req("https://cdn.example.com/b")
	httpNext := req("http://cdn.example.com/b")

	if err := client.CheckRedirect(httpNext, []*http.Request{httpsReq}); err == nil {
		t.Fatal("CheckRedirect allowed https -> http downgrade")
	}
	if err := client.CheckRedirect(httpsNext, []*http.Request{httpsReq}); err != nil {
		t.Fatalf("CheckRedirect refused https -> https: %v", err)
	}
	via := make([]*http.Request, 11)
	for i := range via {
		via[i] = httpsReq
	}
	if err := client.CheckRedirect(httpsNext, via); err == nil {
		t.Fatal("CheckRedirect allowed more than 10 hops")
	}
}

func TestLatestRedirect(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		location string
		want     string
		wantR13  bool
	}{
		{"valid 302", http.StatusFound, "/owner/repo/releases/tag/v2.1.0", "v2.1.0", false},
		{"200 response", http.StatusOK, "", "", true},
		{"prerelease tag", http.StatusFound, "/owner/repo/releases/tag/v2.1.0-rc.1", "", true},
		{"latest tag", http.StatusFound, "/owner/repo/releases/tag/latest", "", true},
		{"traversal tag", http.StatusFound, "/owner/repo/releases/tag/../v1", "", true},
		{"empty location", http.StatusFound, "", "", true},
		{"unparseable location", http.StatusFound, "/releases/tag/%", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests = append(requests, r.URL.Path)
				mu.Unlock()
				if r.URL.Path == "/latest" {
					if tc.location != "" {
						w.Header().Set("Location", tc.location)
					}
					w.WriteHeader(tc.status)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}

			got, err := latest(context.Background(), srv.Client(), srv.URL+"/latest")
			mu.Lock()
			gotReqs := slices.Clone(requests)
			mu.Unlock()

			if !slices.Equal(gotReqs, []string{"/latest"}) {
				t.Fatalf("requests = %v, want [/latest] (redirect must not be followed)", gotReqs)
			}
			if tc.wantR13 {
				var refusal *Refusal
				wantText := "could not read the latest release from " + u.Host
				if !errors.As(err, &refusal) || refusal.Text != wantText || got != "" {
					t.Fatalf("latest = (%q, %v), want refusal %q", got, err, wantText)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("latest = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}

	t.Run("selfupdatetest site", func(t *testing.T) {
		site := selfupdatetest.NewSite(t)
		site.Latest = "v2.1.0"
		got, err := latest(context.Background(), site.Server.Client(), site.Server.URL+"/latest")
		if err != nil || got != "v2.1.0" {
			t.Fatalf("latest = (%q, %v), want (\"v2.1.0\", nil)", got, err)
		}
		if gotReqs := site.Requests(); !slices.Equal(gotReqs, []string{"/latest"}) {
			t.Fatalf("Requests() = %v, want [/latest]", gotReqs)
		}
	})

	t.Run("client timeout applies", func(t *testing.T) {
		var hasDeadline bool
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				_, hasDeadline = req.Context().Deadline()
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"/releases/tag/v2.1.0"}},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}),
		}
		got, err := latest(context.Background(), client, "https://example.com/latest")
		if err != nil || got != "v2.1.0" {
			t.Fatalf("latest = (%q, %v), want (\"v2.1.0\", nil)", got, err)
		}
		if !hasDeadline {
			t.Fatal("Client.Timeout did not set a request context deadline")
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

func TestHTTPErrorCause(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	expiredCtx, expire := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer expire()

	t.Run("context canceled", func(t *testing.T) {
		cause, unusable := httpErrorCause(canceledCtx, &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: context.Canceled})
		if unusable || !errors.Is(cause, context.Canceled) {
			t.Fatalf("httpErrorCause = (%v, %v), want (context.Canceled, false)", cause, unusable)
		}
		cause, unusable = httpErrorCause(context.Background(), &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: context.Canceled})
		if unusable || !errors.Is(cause, context.Canceled) {
			t.Fatalf("httpErrorCause = (%v, %v), want (context.Canceled, false)", cause, unusable)
		}
	})

	t.Run("context deadline exceeded", func(t *testing.T) {
		cause, unusable := httpErrorCause(expiredCtx, &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: context.DeadlineExceeded})
		if unusable || !errors.Is(cause, context.DeadlineExceeded) {
			t.Fatalf("httpErrorCause = (%v, %v), want (context.DeadlineExceeded, false)", cause, unusable)
		}
		cause, unusable = httpErrorCause(context.Background(), &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: context.DeadlineExceeded})
		if unusable || !errors.Is(cause, context.DeadlineExceeded) {
			t.Fatalf("httpErrorCause = (%v, %v), want (context.DeadlineExceeded, false)", cause, unusable)
		}
	})

	for _, tc := range []struct {
		name         string
		err          error
		want         string
		wantUnusable bool
	}{
		{
			name: "DNS error",
			err:  &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: &net.OpError{Op: "dial", Err: &net.DNSError{Name: "secret.example", Err: "no such host"}}},
			want: "the host name could not be resolved",
		},
		{
			name: "timeout error",
			err:  &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: timeoutNetError{}},
			want: "the request timed out",
		},
		{
			name: "unknown authority",
			err:  &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: x509.UnknownAuthorityError{}},
			want: "the server's certificate could not be verified",
		},
		{
			name: "certificate invalid",
			err:  &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: x509.CertificateInvalidError{}},
			want: "the server's certificate could not be verified",
		},
		{
			name: "hostname error",
			err:  &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: x509.HostnameError{Host: "secret.example"}},
			want: "the server's certificate could not be verified",
		},
		{
			name: "tls certificate verification error",
			err:  &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: &tls.CertificateVerificationError{Err: errors.New("secret")}},
			want: "the server's certificate could not be verified",
		},
		{
			name: "connection error",
			err:  &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}},
			want: "the connection failed",
		},
		{
			name:         "unparseable redirect",
			err:          &url.Error{Op: "Get", URL: "https://secret.example/?k=1", Err: errors.New(`failed to parse Location header "/%?sig=SENTINEL"`)},
			want:         "the response could not be used",
			wantUnusable: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause, unusable := httpErrorCause(context.Background(), tc.err)
			if cause == nil || cause.Error() != tc.want || unusable != tc.wantUnusable {
				t.Fatalf("httpErrorCause = (%v, %v), want (%q, %v)", cause, unusable, tc.want, tc.wantUnusable)
			}
		})
	}
}

func testBinaryBytes(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read test executable: %v", err)
	}
	return b
}

func bytesSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return bytesSHA256(b)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func formatDirEntries(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatalf("Info %s: %v", e.Name(), err)
		}
		parts = append(parts, fmt.Sprintf("%s size=%d mode=%s", e.Name(), info.Size(), info.Mode()))
	}
	return strings.Join(parts, ", ")
}

func testTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks(TempDir): %v", err)
	}
	return dir
}

func installTestTarget(t *testing.T, dir, name string, data []byte, mode fs.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatalf("write target %s: %v", p, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod target %s: %v", p, err)
	}
	return p
}

func baseConfig(site *selfupdatetest.Site, target, current string) Config {
	return Config{
		Current:    current,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		Executable: target,
		Base:       site.Server.URL + "/dl",
		LatestURL:  site.Server.URL + "/latest",
		Keys:       selfupdatetest.Keys(),
		Client:     site.Server.Client(),
	}
}

func targetName() string {
	if runtime.GOOS == "windows" {
		return "kedgr.exe"
	}
	return "kedgr"
}

func TestUpdateReplacesTheBinary(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}

	dir := testTempDir(t)
	target := installTestTarget(t, dir, targetName(), prev, 0o751)
	t.Logf("before: %s", formatDirEntries(t, dir))

	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	site.Publish("v2.1.0", AssetName(runtime.GOOS, runtime.GOARCH), served)
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

	res, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), Request{})
	if err != nil {
		t.Fatalf("Run = %v", err)
	}
	t.Logf("after: %s", formatDirEntries(t, dir))
	wantOld := target + ".old"
	if res.Status != StatusUpdated || res.Current != "v2.0.0" || res.Version != "v2.1.0" || res.Path != target || res.Previous != wantOld {
		t.Fatalf("Result = %+v", res)
	}
	gotTarget, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(gotTarget, served) {
		t.Fatalf("target sha256 = %s, want %s", bytesSHA256(gotTarget), bytesSHA256(served))
	}
	gotOld, err := os.ReadFile(wantOld)
	if err != nil {
		t.Fatalf("read .old: %v", err)
	}
	if !bytes.Equal(gotOld, prev) {
		t.Fatalf(".old bytes = %q, want %q", gotOld, prev)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o751 {
			t.Fatalf("target mode = %o, want 751", info.Mode().Perm())
		}
	}
	for _, name := range dirNames(t, dir) {
		if strings.HasPrefix(name, ".kedgr-update-") || strings.HasPrefix(name, ".kedgr-old-") {
			t.Fatalf("leftover temp file %q in %s", name, dir)
		}
	}
}

func TestCheckChangesNothing(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}
	asset := AssetName(runtime.GOOS, runtime.GOARCH)

	for _, tc := range []struct {
		name     string
		req      Request
		wantReqs []string
	}{
		{"latest", Request{Check: true}, []string{"/latest", "/dl/v2.1.0/checksums.txt", "/dl/v2.1.0/checksums.txt.sig"}},
		{"pinned", Request{Version: "v2.1.0", Check: true}, []string{"/dl/v2.1.0/checksums.txt", "/dl/v2.1.0/checksums.txt.sig"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testTempDir(t)
			target := installTestTarget(t, dir, targetName(), prev, 0o755)
			beforeNames := dirNames(t, dir)
			beforeHash := fileSHA256(t, target)

			site := selfupdatetest.NewSite(t)
			site.Latest = "v2.1.0"
			site.Publish("v2.1.0", asset, served)
			t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

			res, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), tc.req)
			if err != nil {
				t.Fatalf("Run = %v", err)
			}
			if res.Status != StatusAvailable || res.Current != "v2.0.0" || res.Version != "v2.1.0" || res.Path != "" || res.Previous != "" {
				t.Fatalf("Result = %+v", res)
			}
			if got := dirNames(t, dir); !slices.Equal(got, beforeNames) {
				t.Fatalf("dir entries = %v, want %v", got, beforeNames)
			}
			if got := fileSHA256(t, target); got != beforeHash {
				t.Fatalf("target hash changed: %s != %s", got, beforeHash)
			}
			if got := site.Requests(); !slices.Equal(got, tc.wantReqs) {
				t.Fatalf("Requests() = %v, want %v", got, tc.wantReqs)
			}
			if slices.Contains(site.Requests(), "/dl/v2.1.0/"+asset) {
				t.Fatalf("check downloaded asset: %v", site.Requests())
			}
		})
	}
}

func TestCheckVerifiesRelease(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	asset := AssetName(runtime.GOOS, runtime.GOARCH)

	t.Run("pinned missing release", func(t *testing.T) {
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), prev, 0o755)
		beforeNames := dirNames(t, dir)
		beforeHash := fileSHA256(t, target)

		site := selfupdatetest.NewSite(t)
		_, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), Request{Version: "v9.9.9", Check: true})
		want := "downloading checksums.txt of release v9.9.9: HTTP 404"
		if err == nil || err.Error() != want {
			t.Fatalf("err = %v, want %q", err, want)
		}
		if got := dirNames(t, dir); !slices.Equal(got, beforeNames) {
			t.Fatalf("dir entries = %v, want %v", got, beforeNames)
		}
		if got := fileSHA256(t, target); got != beforeHash {
			t.Fatalf("target hash changed")
		}
	})

	for _, tc := range []struct {
		name    string
		prepare func(site *selfupdatetest.Site)
		want    string
	}{
		{
			name: "missing signature",
			prepare: func(site *selfupdatetest.Site) {
				site.Publish("v2.1.0", asset, served)
				delete(site.Files["v2.1.0"], "checksums.txt.sig")
			},
			want: "release v2.1.0 has no checksums.txt.sig, so it cannot be verified",
		},
		{
			name: "bad signature",
			prepare: func(site *selfupdatetest.Site) {
				site.Publish("v2.1.0", asset, served)
				site.Files["v2.1.0"]["checksums.txt"] = append(bytes.Clone(site.Files["v2.1.0"]["checksums.txt"]), []byte(strings.Repeat("a", 64)+"  extra\n")...)
			},
			want: "checksums.txt of release v2.1.0 is not signed by a release key this CLI knows: update to an earlier release first with --version, or install the release by hand",
		},
		{
			name: "no entry for asset",
			prepare: func(site *selfupdatetest.Site) {
				site.Publish("v2.1.0", "kedgr-other-arch", served)
			},
			want: "release v2.1.0 has no file for " + runtime.GOOS + "/" + runtime.GOARCH,
		},
	} {
		for _, pinned := range []bool{false, true} {
			mode := "latest"
			req := Request{Check: true}
			if pinned {
				mode = "pinned"
				req.Version = "v2.1.0"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				dir := testTempDir(t)
				target := installTestTarget(t, dir, targetName(), prev, 0o755)
				beforeNames := dirNames(t, dir)
				beforeHash := fileSHA256(t, target)

				site := selfupdatetest.NewSite(t)
				site.Latest = "v2.1.0"
				tc.prepare(site)

				_, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), req)
				assertRefusal(t, err, tc.want)
				if got := dirNames(t, dir); !slices.Equal(got, beforeNames) {
					t.Fatalf("dir entries = %v, want %v", got, beforeNames)
				}
				if got := fileSHA256(t, target); got != beforeHash {
					t.Fatalf("target hash changed")
				}
			})
		}
	}
}

func TestAlreadyCurrentAndNewer(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}

	for _, tc := range []struct {
		name       string
		current    string
		latest     string
		wantStatus Status
	}{
		{"current", "v2.1.0", "v2.1.0", StatusCurrent},
		{"newer", "v2.2.0", "v2.1.0", StatusNewer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testTempDir(t)
			target := installTestTarget(t, dir, targetName(), prev, 0o755)
			beforeNames := dirNames(t, dir)
			beforeHash := fileSHA256(t, target)

			site := selfupdatetest.NewSite(t)
			site.Latest = tc.latest
			site.Publish(tc.latest, AssetName(runtime.GOOS, runtime.GOARCH), served)
			t.Setenv("KEDGR_SELFUPDATE_HELPER", tc.latest)

			res, err := Run(context.Background(), baseConfig(site, target, tc.current), Request{})
			if err != nil {
				t.Fatalf("Run = %v", err)
			}
			if res.Status != tc.wantStatus || res.Current != tc.current || res.Version != tc.latest || res.Path != "" || res.Previous != "" {
				t.Fatalf("Result = %+v, want status %s", res, tc.wantStatus)
			}
			if got := dirNames(t, dir); !slices.Equal(got, beforeNames) {
				t.Fatalf("dir entries = %v, want %v", got, beforeNames)
			}
			if got := fileSHA256(t, target); got != beforeHash {
				t.Fatalf("target hash changed")
			}
			if got := site.Requests(); !slices.Equal(got, []string{"/latest"}) {
				t.Fatalf("Requests() = %v, want [/latest]", got)
			}
		})
	}
}

func TestPinInstallsThatVersion(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}
	asset := AssetName(runtime.GOOS, runtime.GOARCH)

	for _, tc := range []struct {
		name       string
		current    string
		pin        string
		wantStatus Status
	}{
		{"older prerelease", "v2.1.0", "v1.0.0-rc.1", StatusUpdated},
		{"different build metadata", "v2.1.0+build.1", "v2.1.0+build.2", StatusUpdated},
		{"equal to current", "v2.1.0", "v2.1.0", StatusCurrent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testTempDir(t)
			target := installTestTarget(t, dir, targetName(), prev, 0o755)
			beforeHash := fileSHA256(t, target)

			site := selfupdatetest.NewSite(t)
			site.Latest = "v9.9.9"
			site.Publish(tc.pin, asset, served)
			t.Setenv("KEDGR_SELFUPDATE_HELPER", tc.pin)

			res, err := Run(context.Background(), baseConfig(site, target, tc.current), Request{Version: tc.pin})
			if err != nil {
				t.Fatalf("Run = %v", err)
			}
			if res.Status != tc.wantStatus || res.Version != tc.pin {
				t.Fatalf("Result = %+v, want status %s version %s", res, tc.wantStatus, tc.pin)
			}
			if slices.Contains(site.Requests(), "/latest") {
				t.Fatalf("pin requested /latest: %v", site.Requests())
			}
			if tc.wantStatus == StatusCurrent {
				if len(site.Requests()) != 0 {
					t.Fatalf("equal pin sent requests: %v", site.Requests())
				}
				if got := fileSHA256(t, target); got != beforeHash {
					t.Fatalf("target hash changed on equal pin")
				}
				return
			}
			if got := fileSHA256(t, target); got != bytesSHA256(served) {
				t.Fatalf("target hash = %s, want %s", got, bytesSHA256(served))
			}
			gotOld, err := os.ReadFile(res.Previous)
			if err != nil || !bytes.Equal(gotOld, prev) {
				t.Fatalf(".old = (%q, %v), want %q", gotOld, err, prev)
			}
		})
	}
}

func TestRefusalsBeforeAnyRequest(t *testing.T) {
	t.Run("agent marker exists", func(t *testing.T) {
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), []byte("prev"), 0o755)
		marker := filepath.Join(dir, "kedgr.service")
		if err := os.WriteFile(marker, []byte("unit"), 0o600); err != nil {
			t.Fatal(err)
		}
		site := selfupdatetest.NewSite(t)
		cfg := baseConfig(site, target, "v2.0.0")
		cfg.AgentMarkers = []string{marker}

		_, err := Run(context.Background(), cfg, Request{})
		want := "a Kedgr agent is installed on this machine (" + marker + " exists): kedgr update does not replace an agent's binary; run kedgr setup with a newer CLI to upgrade it"
		assertRefusal(t, err, want)
		if got := site.Requests(); len(got) != 0 {
			t.Fatalf("Requests() = %v, want none", got)
		}
	})

	t.Run("agent marker unreadable", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 000 does not block Lstat on Windows or as root")
		}
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), []byte("prev"), 0o755)
		locked := filepath.Join(dir, "locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(locked, "kedgr.service")
		if err := os.Chmod(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

		site := selfupdatetest.NewSite(t)
		cfg := baseConfig(site, target, "v2.0.0")
		cfg.AgentMarkers = []string{marker}

		_, err := Run(context.Background(), cfg, Request{})
		want := "cannot tell whether a Kedgr agent is installed on this machine (" + marker + " could not be checked): kedgr update does not replace an agent's binary; run kedgr setup with a newer CLI to upgrade it"
		assertRefusal(t, err, want)
		if got := site.Requests(); len(got) != 0 {
			t.Fatalf("Requests() = %v, want none", got)
		}
	})

	t.Run("development build", func(t *testing.T) {
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), []byte("prev"), 0o755)
		site := selfupdatetest.NewSite(t)

		_, err := Run(context.Background(), baseConfig(site, target, "dev"), Request{})
		assertRefusal(t, err, "this CLI is a development build: kedgr update replaces a release only")
		if got := site.Requests(); len(got) != 0 {
			t.Fatalf("Requests() = %v, want none", got)
		}
	})

	t.Run("agent marker precedes dev build", func(t *testing.T) {
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), []byte("prev"), 0o755)
		marker := filepath.Join(dir, "kedgr.service")
		if err := os.WriteFile(marker, []byte("unit"), 0o600); err != nil {
			t.Fatal(err)
		}
		site := selfupdatetest.NewSite(t)
		cfg := baseConfig(site, target, "dev")
		cfg.AgentMarkers = []string{marker}

		_, err := Run(context.Background(), cfg, Request{})
		want := "a Kedgr agent is installed on this machine (" + marker + " exists): kedgr update does not replace an agent's binary; run kedgr setup with a newer CLI to upgrade it"
		assertRefusal(t, err, want)
		if got := site.Requests(); len(got) != 0 {
			t.Fatalf("Requests() = %v, want none", got)
		}
	})

	t.Run("mirror without pin", func(t *testing.T) {
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), []byte("prev"), 0o755)
		site := selfupdatetest.NewSite(t)
		cfg := baseConfig(site, target, "v2.0.0")
		cfg.LatestURL = ""

		_, err := Run(context.Background(), cfg, Request{})
		assertRefusal(t, err, "KEDGR_RELEASE_URL is set, and a mirror has no latest release: pass --version")
		if got := site.Requests(); len(got) != 0 {
			t.Fatalf("Requests() = %v, want none", got)
		}
	})

	t.Run("target is a directory", func(t *testing.T) {
		dir := testTempDir(t)
		site := selfupdatetest.NewSite(t)

		_, err := Run(context.Background(), baseConfig(site, dir, "v2.0.0"), Request{})
		assertRefusal(t, err, "cannot update "+dir+": it is not a regular file")
		if got := site.Requests(); len(got) != 0 {
			t.Fatalf("Requests() = %v, want none", got)
		}
	})
}

func assertRefusal(t *testing.T, err error, want string) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) || r.Text != want {
		t.Fatalf("err = %v, want *Refusal{%q}", err, want)
	}
}

func TestSymlinkKeepsTheLink(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous symlink target binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}

	dir := testTempDir(t)
	realDir := filepath.Join(dir, "real")
	linkDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realTarget := installTestTarget(t, realDir, targetName(), prev, 0o755)
	linkPath := filepath.Join(linkDir, targetName())
	if err := os.Symlink(realTarget, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks require privileges on Windows: %v", err)
		}
		t.Fatal(err)
	}

	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	site.Publish("v2.1.0", AssetName(runtime.GOOS, runtime.GOARCH), served)
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

	res, err := Run(context.Background(), baseConfig(site, linkPath, "v2.0.0"), Request{})
	if err != nil {
		t.Fatalf("Run = %v", err)
	}
	wantOld := realTarget + ".old"
	if res.Status != StatusUpdated || res.Path != realTarget || res.Previous != wantOld {
		t.Fatalf("Result = %+v, want Path=%s Previous=%s", res, realTarget, wantOld)
	}
	linkInfo, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if linkInfo.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("%s is no longer a symlink (mode %v)", linkPath, linkInfo.Mode())
	}
	gotLinkDest, err := os.Readlink(linkPath)
	if err != nil || gotLinkDest != realTarget {
		t.Fatalf("Readlink = (%q, %v), want %q", gotLinkDest, err, realTarget)
	}
	if got := fileSHA256(t, realTarget); got != bytesSHA256(served) {
		t.Fatalf("target hash = %s, want %s", got, bytesSHA256(served))
	}
	gotOld, err := os.ReadFile(wantOld)
	if err != nil || !bytes.Equal(gotOld, prev) {
		t.Fatalf(".old = (%q, %v), want %q", gotOld, err, prev)
	}
	if _, err := os.Lstat(linkPath + ".old"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected %s.old beside symlink: %v", linkPath, err)
	}
}

// Package managers reach the installed version through such a junction.
func TestUpdateBelowADirectoryJunctionReplacesTheRealFile(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous binary behind a junction")
	dir := testTempDir(t)
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := installTestTarget(t, realDir, targetName(), prev, 0o755)
	junc := filepath.Join(dir, "current")
	dirtest.Junction(t, junc, realDir)

	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	site.Publish("v2.1.0", AssetName(runtime.GOOS, runtime.GOARCH), served)
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

	res, err := Run(context.Background(), baseConfig(site, filepath.Join(junc, targetName()), "v2.0.0"), Request{})
	if err != nil {
		t.Fatalf("Run = %v", err)
	}
	if res.Status != StatusUpdated || res.Path != target || res.Previous != target+".old" {
		t.Fatalf("Result = %+v, want Path=%s", res, target)
	}
	if info, err := os.Lstat(junc); err != nil || info.Mode()&fs.ModeIrregular == 0 {
		t.Fatalf("junction after the update: %v, %v", info, err)
	}
	if got := fileSHA256(t, target); got != bytesSHA256(served) {
		t.Fatalf("target hash = %s, want %s", got, bytesSHA256(served))
	}
	if got, err := os.ReadFile(target + ".old"); err != nil || !bytes.Equal(got, prev) {
		t.Fatalf(".old = (%q, %v), want %q", got, err, prev)
	}
}

func assertNoUpdateLeftovers(t *testing.T, dir, target string) {
	t.Helper()
	if _, err := os.Lstat(target + ".old"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected .old file %s.old: %v", target, err)
	}
	for _, name := range dirNames(t, dir) {
		if strings.HasPrefix(name, ".kedgr-update-") || strings.HasPrefix(name, ".kedgr-old-") {
			t.Fatalf("leftover temp file %q in %s", name, dir)
		}
	}
}

func TestVerificationFailuresLeaveTheBinary(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}
	asset := AssetName(runtime.GOOS, runtime.GOARCH)
	altSeed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	altPub := ed25519.NewKeyFromSeed(altSeed).Public().(ed25519.PublicKey)

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, site *selfupdatetest.Site, cfg *Config)
		want    string
	}{
		{
			name: "tampered binary",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", asset, served)
				site.Files["v2.1.0"][asset] = append(bytes.Clone(served), 'X')
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
			},
			want: "the downloaded " + asset + " does not match the signed checksum of release v2.1.0",
		},
		{
			name: "tampered checksums.txt",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", asset, served)
				site.Files["v2.1.0"]["checksums.txt"] = append(bytes.Clone(site.Files["v2.1.0"]["checksums.txt"]), []byte(strings.Repeat("a", 64)+"  extra\n")...)
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
			},
			want: "checksums.txt of release v2.1.0 is not signed by a release key this CLI knows: update to an earlier release first with --version, or install the release by hand",
		},
		{
			name: "signature for another version",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.0.9", asset, served)
				site.Publish("v2.1.0", asset, served)
				site.Files["v2.1.0"]["checksums.txt.sig"] = bytes.Clone(site.Files["v2.0.9"]["checksums.txt.sig"])
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
			},
			want: "checksums.txt of release v2.1.0 is not signed by a release key this CLI knows: update to an earlier release first with --version, or install the release by hand",
		},
		{
			name: "checksums.txt.sig 404",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", asset, served)
				delete(site.Files["v2.1.0"], "checksums.txt.sig")
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
			},
			want: "release v2.1.0 has no checksums.txt.sig, so it cannot be verified",
		},
		{
			name: "no entry for the asset",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", "kedgr-other-arch", served)
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
			},
			want: "release v2.1.0 has no file for " + runtime.GOOS + "/" + runtime.GOARCH,
		},
		{
			name: "two entries for the asset",
			prepare: func(t *testing.T, site *selfupdatetest.Site, cfg *Config) {
				line := bytesSHA256(served) + "  " + asset + "\n"
				dup := []byte(line + line)
				site.Files["v2.1.0"] = map[string][]byte{
					"checksums.txt":     dup,
					"checksums.txt.sig": releasesig.Sign(altSeed, "v2.1.0", dup),
					asset:               bytes.Clone(served),
				}
				cfg.Keys = []ed25519.PublicKey{altPub}
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
			},
			want: "the signed checksums.txt of release v2.1.0 has more than one entry for " + asset,
		},
		{
			name: "helper reports another version",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", asset, served)
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.0.9")
			},
			want: "the downloaded " + asset + " does not report release v2.1.0 when run",
		},
		{
			name: "helper release false",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", asset, served)
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
				t.Setenv("KEDGR_SELFUPDATE_HELPER_RELEASE", "false")
			},
			want: "the downloaded " + asset + " does not report release v2.1.0 when run",
		},
		{
			name: "helper exits 3",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", asset, served)
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
				t.Setenv("KEDGR_SELFUPDATE_HELPER_EXIT", "3")
			},
			want: "the downloaded " + asset + " does not report release v2.1.0 when run",
		},
		{
			name: "asset larger than limit",
			prepare: func(t *testing.T, site *selfupdatetest.Site, _ *Config) {
				site.Publish("v2.1.0", asset, served)
				origLimit := maxDownloadBytes
				maxDownloadBytes = int64(len(served) - 1)
				t.Cleanup(func() { maxDownloadBytes = origLimit })
				t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")
			},
			want: "the downloaded " + asset + " does not match the signed checksum of release v2.1.0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testTempDir(t)
			target := installTestTarget(t, dir, targetName(), prev, 0o755)
			beforeHash := fileSHA256(t, target)

			site := selfupdatetest.NewSite(t)
			site.Latest = "v2.1.0"
			cfg := baseConfig(site, target, "v2.0.0")
			tc.prepare(t, site, &cfg)

			_, err := Run(context.Background(), cfg, Request{})
			assertRefusal(t, err, tc.want)
			if got := fileSHA256(t, target); got != beforeHash {
				t.Fatalf("target hash changed: %s != %s", got, beforeHash)
			}
			assertNoUpdateLeftovers(t, dir, target)
		})
	}
}

func TestStaleOldIsReplaced(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	stale := []byte("stale older kedgr binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}

	dir := testTempDir(t)
	target := installTestTarget(t, dir, targetName(), prev, 0o755)
	oldPath := target + ".old"
	if err := os.WriteFile(oldPath, stale, 0o755); err != nil {
		t.Fatal(err)
	}

	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	site.Publish("v2.1.0", AssetName(runtime.GOOS, runtime.GOARCH), served)
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

	res, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), Request{})
	if err != nil {
		t.Fatalf("Run = %v", err)
	}
	if res.Status != StatusUpdated {
		t.Fatalf("Status = %s, want updated", res.Status)
	}
	if got := fileSHA256(t, target); got != bytesSHA256(served) {
		t.Fatalf("target hash = %s, want %s", got, bytesSHA256(served))
	}
	gotOld, err := os.ReadFile(oldPath)
	if err != nil || !bytes.Equal(gotOld, prev) {
		t.Fatalf(".old = (%q, %v), want %q", gotOld, err, prev)
	}
}

func TestOldThatIsNotAFileSurvives(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")

	dir := testTempDir(t)
	target := installTestTarget(t, dir, targetName(), prev, 0o755)
	beforeHash := fileSHA256(t, target)

	oldDir := target + ".old"
	if err := os.Mkdir(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keepFile := filepath.Join(oldDir, "keep.txt")
	if err := os.WriteFile(keepFile, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	site.Publish("v2.1.0", AssetName(runtime.GOOS, runtime.GOARCH), served)
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

	_, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), Request{})
	want := oldDir + " is in the way and is not a file kedgr update keeps there: move it and run kedgr update again"
	assertRefusal(t, err, want)
	if got := site.Requests(); len(got) != 0 {
		t.Fatalf("Requests() = %v, want none", got)
	}
	if got := fileSHA256(t, target); got != beforeHash {
		t.Fatalf("target hash changed")
	}
	if got, err := os.ReadFile(keepFile); err != nil || string(got) != "keep me" {
		t.Fatalf("keepFile = (%q, %v), want (\"keep me\", nil)", got, err)
	}
}

func TestSwapFailureKeepsTheBinary(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	if bytesSHA256(prev) == bytesSHA256(served) {
		t.Fatal("test fixture error: installed and served hashes match")
	}

	dir := testTempDir(t)
	target := installTestTarget(t, dir, targetName(), prev, 0o755)

	origRename := rename
	calls := 0
	rename = func(oldpath, newpath string) error {
		calls++
		if calls == 2 {
			return errors.New("simulated second rename failure")
		}
		return origRename(oldpath, newpath)
	}
	t.Cleanup(func() { rename = origRename })

	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	site.Publish("v2.1.0", AssetName(runtime.GOOS, runtime.GOARCH), served)
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

	if _, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), Request{}); err == nil {
		t.Fatal("Run succeeded despite simulated rename failure")
	}
	gotTarget, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(gotTarget, prev) {
		t.Fatalf("target after swap failure = (%q, %v), want %q", gotTarget, err, prev)
	}
	assertNoUpdateLeftovers(t, dir, target)
}

func TestUnwritableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0555 does not block file creation on Windows or as root")
	}
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	asset := AssetName(runtime.GOOS, runtime.GOARCH)

	dir := testTempDir(t)
	target := installTestTarget(t, dir, targetName(), prev, 0o755)
	beforeHash := fileSHA256(t, target)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	site := selfupdatetest.NewSite(t)
	site.Latest = "v2.1.0"
	site.Publish("v2.1.0", asset, served)
	t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

	_, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), Request{})
	want := "cannot write to " + dir + ": run kedgr update with the rights to change that folder"
	assertRefusal(t, err, want)
	if slices.Contains(site.Requests(), "/dl/v2.1.0/"+asset) {
		t.Fatalf("asset was downloaded despite unwritable directory: %v", site.Requests())
	}
	if got := fileSHA256(t, target); got != beforeHash {
		t.Fatalf("target hash changed")
	}
}

func TestDownloadErrorOmitsRedirectURL(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	asset := AssetName(runtime.GOOS, runtime.GOARCH)

	t.Run("redirected asset aborted connection", func(t *testing.T) {
		var reached atomic.Bool
		dest := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			reached.Store(true)
			panic(http.ErrAbortHandler)
		}))
		defer dest.Close()

		site := selfupdatetest.NewSite(t)
		site.Publish("v2.1.0", asset, served)
		sums := bytes.Clone(site.Files["v2.1.0"]["checksums.txt"])
		sig := bytes.Clone(site.Files["v2.1.0"]["checksums.txt.sig"])

		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/latest":
				w.Header().Set("Location", "/releases/tag/v2.1.0")
				w.WriteHeader(http.StatusFound)
			case "/dl/v2.1.0/checksums.txt":
				_, _ = w.Write(sums)
			case "/dl/v2.1.0/checksums.txt.sig":
				_, _ = w.Write(sig)
			case "/dl/v2.1.0/" + asset:
				w.Header().Set("Location", dest.URL+"/blob?sig=SENTINEL")
				w.WriteHeader(http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer front.Close()

		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), prev, 0o755)
		beforeHash := fileSHA256(t, target)

		cfg := Config{
			Current:    "v2.0.0",
			OS:         runtime.GOOS,
			Arch:       runtime.GOARCH,
			Executable: target,
			Base:       front.URL + "/dl",
			LatestURL:  front.URL + "/latest",
			Keys:       selfupdatetest.Keys(),
			Client:     front.Client(),
		}

		_, err := Run(context.Background(), cfg, Request{})
		if !reached.Load() {
			t.Fatal("request never reached destination server")
		}
		if err == nil {
			t.Fatal("Run succeeded despite aborted redirect target")
		}
		if strings.Contains(err.Error(), "SENTINEL") || strings.Contains(err.Error(), "?") {
			t.Fatalf("error leaked redirect URL/query: %q", err.Error())
		}
		if !strings.Contains(err.Error(), asset) || !strings.Contains(err.Error(), "v2.1.0") {
			t.Fatalf("error missing asset or version: %q", err.Error())
		}
		if got := fileSHA256(t, target); got != beforeHash {
			t.Fatalf("target hash changed")
		}
		assertNoUpdateLeftovers(t, dir, target)
	})

	for _, tc := range []struct {
		name     string
		badPath  string
		wantFile string
	}{
		{"unparseable redirect for checksums.txt", "/dl/v2.1.0/checksums.txt", "checksums.txt"},
		{"unparseable redirect for asset", "/dl/v2.1.0/" + asset, asset},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := selfupdatetest.NewSite(t)
			site.Publish("v2.1.0", asset, served)
			sums := bytes.Clone(site.Files["v2.1.0"]["checksums.txt"])
			sig := bytes.Clone(site.Files["v2.1.0"]["checksums.txt.sig"])

			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.badPath {
					w.Header().Set("Location", "/%?sig=SENTINEL")
					w.WriteHeader(http.StatusFound)
					return
				}
				switch r.URL.Path {
				case "/latest":
					w.Header().Set("Location", "/releases/tag/v2.1.0")
					w.WriteHeader(http.StatusFound)
				case "/dl/v2.1.0/checksums.txt":
					_, _ = w.Write(sums)
				case "/dl/v2.1.0/checksums.txt.sig":
					_, _ = w.Write(sig)
				default:
					http.NotFound(w, r)
				}
			}))
			defer front.Close()

			dir := testTempDir(t)
			target := installTestTarget(t, dir, targetName(), prev, 0o755)
			beforeHash := fileSHA256(t, target)

			cfg := Config{
				Current:    "v2.0.0",
				OS:         runtime.GOOS,
				Arch:       runtime.GOARCH,
				Executable: target,
				Base:       front.URL + "/dl",
				LatestURL:  front.URL + "/latest",
				Keys:       selfupdatetest.Keys(),
				Client:     front.Client(),
			}

			_, err := Run(context.Background(), cfg, Request{})
			if err == nil {
				t.Fatal("Run succeeded despite unparseable redirect")
			}
			if strings.Contains(err.Error(), "SENTINEL") || strings.Contains(err.Error(), "?") {
				t.Fatalf("error leaked Location header: %q", err.Error())
			}
			if !strings.Contains(err.Error(), tc.wantFile) || !strings.Contains(err.Error(), "v2.1.0") {
				t.Fatalf("error missing file or version: %q", err.Error())
			}
			if got := fileSHA256(t, target); got != beforeHash {
				t.Fatalf("target hash changed")
			}
			assertNoUpdateLeftovers(t, dir, target)
		})
	}

	t.Run("context canceled propagates", func(t *testing.T) {
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), prev, 0o755)
		site := selfupdatetest.NewSite(t)
		site.Latest = "v2.1.0"
		site.Publish("v2.1.0", asset, served)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := Run(ctx, baseConfig(site, target, "v2.0.0"), Request{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("latest with canceled ctx = %v, want context.Canceled", err)
		}
		if _, err := Run(ctx, baseConfig(site, target, "v2.0.0"), Request{Version: "v2.1.0"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("fetchLimited with canceled ctx = %v, want context.Canceled", err)
		}
	})
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestDownloadWriteErrorKeepsLocalCause(t *testing.T) {
	served := testBinaryBytes(t)
	prev := []byte("previous kedgr binary")
	asset := AssetName(runtime.GOOS, runtime.GOARCH)

	t.Run("disk full keeps local write error", func(t *testing.T) {
		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), prev, 0o755)
		beforeHash := fileSHA256(t, target)

		site := selfupdatetest.NewSite(t)
		site.Latest = "v2.1.0"
		site.Publish("v2.1.0", asset, served)
		t.Setenv("KEDGR_SELFUPDATE_HELPER", "v2.1.0")

		origWriter := stagingWriter
		var stagedPath string
		stagingWriter = func(f *os.File) io.Writer {
			stagedPath = f.Name()
			return failingWriter{err: &os.PathError{Op: "write", Path: f.Name(), Err: syscall.ENOSPC}}
		}
		t.Cleanup(func() { stagingWriter = origWriter })

		_, err := Run(context.Background(), baseConfig(site, target, "v2.0.0"), Request{})
		if err == nil {
			t.Fatal("Run succeeded despite ENOSPC write failure")
		}
		if !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("err = %q, want syscall.ENOSPC wrapped", err)
		}
		if !strings.Contains(err.Error(), stagedPath) || !strings.Contains(err.Error(), syscall.ENOSPC.Error()) {
			t.Fatalf("err = %q, want staging path %q and %q", err, stagedPath, syscall.ENOSPC.Error())
		}
		if strings.Contains(err.Error(), "the response could not be used") {
			t.Fatalf("err blamed site for local write error: %q", err)
		}
		if got := fileSHA256(t, target); got != beforeHash {
			t.Fatalf("target hash changed")
		}
		assertNoUpdateLeftovers(t, dir, target)
	})

	t.Run("cut response body reports fixed cause", func(t *testing.T) {
		site := selfupdatetest.NewSite(t)
		site.Publish("v2.1.0", asset, served)
		sums := bytes.Clone(site.Files["v2.1.0"]["checksums.txt"])
		sig := bytes.Clone(site.Files["v2.1.0"]["checksums.txt.sig"])

		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/latest":
				w.Header().Set("Location", "/releases/tag/v2.1.0")
				w.WriteHeader(http.StatusFound)
			case "/dl/v2.1.0/checksums.txt":
				_, _ = w.Write(sums)
			case "/dl/v2.1.0/checksums.txt.sig":
				_, _ = w.Write(sig)
			case "/dl/v2.1.0/" + asset:
				w.Header().Set("Content-Length", strconv.Itoa(len(served)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(served[:min(1024, len(served)/2)])
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				panic(http.ErrAbortHandler)
			default:
				http.NotFound(w, r)
			}
		}))
		defer front.Close()

		dir := testTempDir(t)
		target := installTestTarget(t, dir, targetName(), prev, 0o755)
		beforeHash := fileSHA256(t, target)

		cfg := Config{
			Current:    "v2.0.0",
			OS:         runtime.GOOS,
			Arch:       runtime.GOARCH,
			Executable: target,
			Base:       front.URL + "/dl",
			LatestURL:  front.URL + "/latest",
			Keys:       selfupdatetest.Keys(),
			Client:     front.Client(),
		}

		_, err := Run(context.Background(), cfg, Request{})
		if err == nil {
			t.Fatal("Run succeeded despite aborted response body")
		}
		prefix := "downloading " + asset + " of release v2.1.0: "
		cause, ok := strings.CutPrefix(err.Error(), prefix)
		if !ok {
			t.Fatalf("err = %q, want prefix %q", err, prefix)
		}
		if cause != "the response could not be used" && cause != "the connection failed" {
			t.Fatalf("err = %q, want fixed cause after prefix", err)
		}
		if got := fileSHA256(t, target); got != beforeHash {
			t.Fatalf("target hash changed")
		}
		assertNoUpdateLeftovers(t, dir, target)
	})
}
