//go:build linux

package trivy

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRealTrivySmoke(t *testing.T) {
	bin := os.Getenv("KEDGR_TEST_TRIVY_BIN")
	socket := os.Getenv("KEDGR_DOCKER_SOCKET")
	if os.Getenv("KEDGR_TEST_REAL_TRIVY") != "1" || !filepath.IsAbs(bin) || !validUnixSocketURI(socket) {
		t.Skip("set KEDGR_TEST_REAL_TRIVY=1, KEDGR_TEST_TRIVY_BIN to an absolute pinned v0.77.0 binary path, and KEDGR_DOCKER_SOCKET to a unix:// socket")
	}
	asset, err := PinnedAsset(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, f)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatalf("hash binary: read=%v close=%v", copyErr, closeErr)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != asset.BinarySHA256 {
		t.Fatalf("binary SHA-256 = %s, want %s; refusing to execute", got, asset.BinarySHA256)
	}

	client := realTrivyClient(t, socket)
	owner := fmt.Sprintf("kedgr-trivy-smoke-%d", time.Now().UnixNano())
	before := realTrivyImageIDs(t, client)
	t.Cleanup(func() {
		after := realTrivyImageIDs(t, client)
		if !slices.Equal(before, after) {
			t.Errorf("image inventory changed: before=%v after=%v", before, after)
		}
		t.Logf("pre-existing image IDs preserved: before=%d after=%d equal=%t", len(before), len(after), slices.Equal(before, after))
	})
	id, replacement := realTrivyImages(t, client, owner)
	realTrivyRequireOwner(t, client, id, owner)
	realTrivyRequireOwner(t, client, replacement, owner)
	var requestMu sync.Mutex
	var requests []string
	proxyPath := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", proxyPath)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Director: func(req *http.Request) {
		requestMu.Lock()
		requests = append(requests, req.Method+" "+req.URL.Path)
		requestMu.Unlock()
		req.URL.Scheme, req.URL.Host = "http", "docker"
	}, Transport: client.Transport}
	server := &http.Server{Handler: proxy}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Docker recorder: %v", err)
		}
	})
	r := Runner{
		Socket:   "unix://" + proxyPath,
		Dir:      filepath.Join(t.TempDir(), "scanner"),
		extraEnv: []string{"KEDGR_TEST_TRIVY_BIN=" + bin, "KEDGR_TEST_REAL_TRIVY=1"},
	}
	r.runProc = func(ctx context.Context, spec procSpec) procResult {
		ctx, cancel := context.WithCancel(ctx)
		started := time.Now()
		done := make(chan struct{})
		var result procResult
		go func() { result = runOSProcess(ctx, spec); close(done) }()
		defer func() { cancel(); <-done }()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		var peak int64
		priorities := map[string]bool{}
		for {
			select {
			case <-done:
				for priority := range priorities {
					if priority != "nice=19,io_class=3" {
						t.Errorf("real scanner priority: %s", priority)
					}
				}
				t.Logf("invocation elapsed=%s exit=%d peak_temp_bytes=%d observed_priorities=%v", time.Since(started), result.exitCode, peak, priorities)
				return result
			case <-ticker.C:
				if size := realTrivyBytes(t, spec.dir); size > peak {
					peak = size
				}
				realTrivyPriorities(bin, priorities)
			}
		}
	}
	t.Cleanup(func() {
		entries, err := os.ReadDir(filepath.Join(r.Dir, "tmp"))
		if err != nil || len(entries) != 0 {
			t.Errorf("private tmp root: entries=%v error=%v, want empty", entries, err)
		}
	})
	ctx := t.Context()
	started := time.Now()
	err = r.Update(ctx)
	t.Logf("DB update duration: %s", time.Since(started))
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	started = time.Now()
	findings, err := r.Scan(ctx, id)
	t.Logf("scan duration: %s", time.Since(started))
	if err != nil {
		t.Fatalf("Scan(%s): %v", id, err)
	}
	// Scan calls ParseImage with id; success proves the report's identity matched.
	if findings == nil {
		t.Fatal("Scan returned no accepted report")
	}
	t.Logf("accepted report for %s: %d findings", id, len(findings))
	t.Logf("version=%s severity_counts=%v", Version, realTrivyCounts(findings))

	// The only changing tag is private to this test; shared source tags stay intact.
	tag := fmt.Sprintf("kedgr-trivy-smoke-%d:source", time.Now().UnixNano())
	tagImage := func(image string) {
		t.Helper()
		realTrivyRequest(t, client, http.MethodPost, "/images/"+url.PathEscape(image)+"/tag?repo="+url.QueryEscape(strings.Split(tag, ":")[0])+"&tag=source", http.StatusCreated)
	}
	realTrivyRequest(t, client, http.MethodGet, "/images/"+url.PathEscape(tag)+"/json", http.StatusNotFound)
	tagImage(id)
	t.Cleanup(func() { realTrivyRequest(t, client, http.MethodDelete, "/images/"+url.PathEscape(tag), http.StatusOK) })
	tagImage(replacement)
	started = time.Now()
	warm, err := r.Scan(ctx, id)
	if err != nil || !slices.Equal(warm, findings) {
		t.Fatalf("warm scan after tag move: findings=%v error=%v", warm, err)
	}
	t.Logf("tag moved to %s; warm immutable scan duration=%s findings=%d", replacement, time.Since(started), len(warm))
	requestMu.Lock()
	requests = nil
	requestMu.Unlock()
	missing := "sha256:" + strings.Repeat("0", 64)
	realTrivyRequest(t, client, http.MethodGet, "/images/"+missing+"/json", http.StatusNotFound)
	var externalRequests atomic.Int64
	networkTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		externalRequests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	missingRunner := r
	missingRunner.extraEnv = append(slices.Clone(r.extraEnv), "HTTP_PROXY="+networkTrap.URL, "HTTPS_PROXY="+networkTrap.URL, "NO_PROXY=")
	got, err := missingRunner.Scan(ctx, missing)
	networkTrap.Close()
	if err == nil || got != nil {
		t.Fatalf("absent immutable image accepted: %v %v", got, err)
	}
	if got := externalRequests.Load(); got != 0 {
		t.Fatalf("missing image attempted %d external HTTP requests", got)
	}
	requestMu.Lock()
	missingRequests := slices.Clone(requests)
	requestMu.Unlock()
	if err := realTrivyMissingImageEvidence(missingRequests, missing); err != nil {
		t.Fatal(err)
	}
	t.Logf("absent ID refused: %v; external HTTP requests=%d; Docker requests=%v", err, externalRequests.Load(), missingRequests)

	dbPath := filepath.Join(r.Dir, "cache", "db", "trivy.db")
	previousDB := realTrivyHash(t, dbPath)
	metadataPath := filepath.Join(r.Dir, "cache", "db", "metadata.json")
	metadata, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var expired map[string]any
	if err := json.Unmarshal(metadata, &expired); err != nil {
		t.Fatal(err)
	}
	expired["NextUpdate"] = "2000-01-01T00:00:00Z"
	expired["DownloadedAt"] = "2000-01-01T00:00:00Z"
	metadata, err = json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metadataPath, metadata, 0o600); err != nil {
		t.Fatal(err)
	}
	failedRepository := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer failedRepository.Close()
	failed := r
	failed.extraEnv = append(slices.Clone(r.extraEnv), "TRIVY_DB_REPOSITORY="+strings.TrimPrefix(failedRepository.URL, "http://")+"/missing:2", "TRIVY_INSECURE=true")
	started = time.Now()
	if err := failed.Update(ctx); !errors.Is(err, ErrDatabase) {
		t.Fatalf("failed DB refresh: %v, want ErrDatabase", err)
	}
	if got := realTrivyHash(t, dbPath); got != previousDB {
		t.Fatalf("failed update replaced prior successful DB: %s != %s", got, previousDB)
	}
	afterFailure, err := r.Scan(ctx, id)
	if err != nil || !slices.Equal(afterFailure, findings) {
		t.Fatalf("prior success unavailable after failed update: findings=%v error=%v", afterFailure, err)
	}
	t.Logf("failed DB refresh and retained-success rescan duration=%s; previous DB hash retained; findings=%d", time.Since(started), len(afterFailure))
	var cacheBytes int64
	err = filepath.WalkDir(filepath.Join(r.Dir, "cache"), func(_ string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			cacheBytes += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("measure cache: %v", err)
	}
	t.Logf("cache size: %d bytes", cacheBytes)
}

func realTrivyClient(t *testing.T, socket string) *http.Client {
	t.Helper()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", strings.TrimPrefix(socket, "unix://"))
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

func realTrivyMissingImageEvidence(requests []string, missing string) error {
	if len(requests) == 0 {
		return errors.New("missing image never reached Docker")
	}
	inspected := false
	for _, request := range requests {
		if !strings.HasPrefix(request, "GET ") && !strings.HasPrefix(request, "HEAD ") || strings.Contains(request, "/images/create") || strings.Contains(request, "/distribution/") {
			return fmt.Errorf("missing image attempted pull or remote resolution: %s", request)
		}
		if strings.Contains(request, "/images/") && !strings.Contains(request, missing) {
			return fmt.Errorf("missing image resolved another image: %s", request)
		}
		if strings.HasPrefix(request, "GET ") && strings.HasSuffix(request, "/images/"+missing+"/json") {
			inspected = true
		}
	}
	if !inspected {
		return errors.New("missing image ID was never inspected by Docker")
	}
	return nil
}

func TestRealTrivyMissingImageEvidence(t *testing.T) {
	missing := "sha256:" + strings.Repeat("0", 64)
	for _, tc := range []struct {
		name     string
		requests []string
		valid    bool
	}{
		{"ping_only", []string{"HEAD /_ping"}, false},
		{"exact_image", []string{"HEAD /_ping", "GET /v1.55/images/" + missing + "/json"}, true},
		{"different_image", []string{"GET /images/sha256:" + strings.Repeat("1", 64) + "/json"}, false},
		{"pull", []string{"POST /images/create?fromImage=" + missing}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := realTrivyMissingImageEvidence(tc.requests, missing); (err == nil) != tc.valid {
				t.Fatalf("Docker evidence accepted=%t, want %t: %v", err == nil, tc.valid, err)
			}
		})
	}
}

func realTrivyImageIDs(t *testing.T, client *http.Client) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/images/json?all=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("list local images: %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("close image listing: %v", err)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list local images: HTTP %d", resp.StatusCode)
	}
	var images []struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&images); err != nil {
		t.Fatalf("decode local images: %v", err)
	}
	var ids []string
	for _, image := range images {
		if imageDigest.MatchString(image.ID) {
			ids = append(ids, image.ID)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func realTrivyImages(t *testing.T, client *http.Client, owner string) (string, string) {
	t.Helper()
	// Inspect the local base before building; FROM uses its full ID and cannot pull.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://docker/images/ubuntu:24.04/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var base struct{ ID string }
	decodeErr := json.NewDecoder(resp.Body).Decode(&base)
	closeErr := resp.Body.Close()
	if resp.StatusCode != http.StatusOK || decodeErr != nil || closeErr != nil || !imageDigest.MatchString(base.ID) {
		t.Fatalf("smoke needs a local ubuntu:24.04 base: HTTP=%d decode=%v close=%v", resp.StatusCode, decodeErr, closeErr)
	}
	var ids []string
	for variant := range 2 {
		tag := fmt.Sprintf("%s:fixture-%d", owner, variant)
		realTrivyRequest(t, client, http.MethodGet, "/images/"+tag+"/json", http.StatusNotFound)
		dockerfile := fmt.Sprintf("FROM %s\nLABEL kedgr.trivy.smoke=%q kedgr.trivy.variant=%q\n", base.ID, owner, strconv.Itoa(variant))
		var archive bytes.Buffer
		writer := tar.NewWriter(&archive)
		if err := writer.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o600, Size: int64(len(dockerfile))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, dockerfile); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://docker/build?pull=false&rm=true&forcerm=true&t="+url.QueryEscape(tag), &archive)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-tar")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(resp.Body)
		closeErr := resp.Body.Close()
		if resp.StatusCode != http.StatusOK || readErr != nil || closeErr != nil {
			t.Fatalf("build owned image: HTTP=%d read=%v close=%v output=%s", resp.StatusCode, readErr, closeErr, body)
		}
		id := realTrivyRequireOwner(t, client, tag, owner)
		t.Cleanup(func() {
			realTrivyRequireOwner(t, client, id, owner)
			realTrivyRequest(t, client, http.MethodDelete, "/images/"+id, http.StatusOK)
		})
		ids = append(ids, id)
	}
	if ids[0] == ids[1] {
		t.Fatal("owned fixture images are identical")
	}
	return ids[0], ids[1]
}

func realTrivyRequest(t *testing.T, client *http.Client, method, path string, status int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		t.Fatalf("Docker %s %s: HTTP %d", method, path, response.StatusCode)
	}
}

func realTrivyRequireOwner(t *testing.T, client *http.Client, id, owner string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/images/"+id+"/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var image struct {
		ID     string
		Config struct{ Labels map[string]string }
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("inspect owned image: HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&image); err != nil {
		t.Fatal(err)
	}
	if image.Config.Labels["kedgr.trivy.smoke"] != owner {
		t.Fatalf("image %s is not owned by smoke %s", id, owner)
	}
	return image.ID
}

func realTrivyHash(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func realTrivyBytes(t *testing.T, root string) int64 {
	t.Helper()
	var bytes int64
	if err := filepath.WalkDir(root, func(_ string, entry fs.DirEntry, err error) error {
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			if info, err := entry.Info(); err == nil {
				bytes += info.Size()
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return bytes
}

func realTrivyCounts(findings []Finding) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.Severity]++
	}
	return counts
}

func realTrivyPriorities(bin string, observed map[string]bool) {
	exes, _ := filepath.Glob("/proc/[0-9]*/exe")
	for _, exe := range exes {
		if target, err := os.Readlink(exe); err != nil || target != bin {
			continue
		}
		pid, err := strconv.Atoi(filepath.Base(filepath.Dir(exe)))
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "stat"))
		if err != nil {
			continue
		}
		end := strings.LastIndexByte(string(data), ')')
		if end < 0 {
			continue
		}
		fields := strings.Fields(string(data[end+1:]))
		if len(fields) <= 16 {
			continue
		}
		ioValue, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, 1, uintptr(pid), 0)
		if errno != 0 {
			continue
		}
		observed[fmt.Sprintf("nice=%s,io_class=%d", fields[16], ioValue>>13)] = true
	}
}
