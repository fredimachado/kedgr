package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"kedgr/internal/trivy"
)

type trivyInstallFixture struct {
	root, tools, lib, dest, served string
	asset                          trivy.Asset
}

func newTrivyInstallFixture(t *testing.T) trivyInstallFixture {
	t.Helper()
	root, tools := shellFixture(t)
	f := trivyInstallFixture{root: root, tools: tools, lib: filepath.Join(root, "lib"), served: filepath.Join(root, "served")}
	f.dest = filepath.Join(f.lib, "trivy")
	if err := os.Mkdir(f.lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.dest, []byte("previous-trivy"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\nexit 99\n")
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "trivy", Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.served, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	f.asset = trivy.Asset{URL: "https://fixture.invalid/trivy.tar.gz", ArchiveSHA256: sha256Hex(archive.Bytes()), BinarySHA256: sha256Hex(body)}
	shellTool(t, tools, "install", `mkdir -p "$7"`)
	shellTool(t, tools, "chown", `exit 0`)
	shellTool(t, tools, "tar", `echo extracted > `+shellQuote(filepath.Join(root, "extracted"))+`; exec /usr/bin/tar "$@"`)
	// GNU timeout can kill its own process group. Reap its orphaned downloader in this fixture's supervisor.
	supervisor := `import ctypes, os, pathlib, signal, subprocess, sys
if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0: raise OSError(ctypes.get_errno())
def descendants(pid):
 try: children = pathlib.Path('/proc/%d/task/%d/children' % (pid, pid)).read_text().split()
 except FileNotFoundError: return []
 result = []
 for value in children:
  child = int(value)
  result += descendants(child) + [child]
 return result
def cutoff(signum, frame):
 for pid in descendants(os.getpid()):
  try: os.kill(pid, signal.SIGKILL)
  except ProcessLookupError: pass
signal.signal(signal.SIGALRM, cutoff)
signal.setitimer(signal.ITIMER_REAL, 15)
child = subprocess.Popen(sys.argv[1:])
code = child.wait()
while True:
 try: os.waitpid(-1, 0)
 except ChildProcessError: break
signal.setitimer(signal.ITIMER_REAL, 0)
sys.exit(code)
`
	if err := os.WriteFile(filepath.Join(root, "supervisor.py"), []byte(supervisor), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f trivyInstallFixture) run(t *testing.T, script string) (string, error) {
	t.Helper()
	script = strings.ReplaceAll(script, trivyLibDir, f.lib)
	// The outer process is a failure-only escape for a bypassed production wrapper.
	cmd := exec.Command("/usr/bin/timeout", "--signal=KILL", "45", "python3", filepath.Join(f.root, "supervisor.py"), "sh", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+f.tools+":"+os.Getenv("PATH"), "WGETRC="+filepath.Join(f.root, "wgetrc"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f trivyInstallFixture) unchanged(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(f.dest)
	if err != nil || string(got) != "previous-trivy" {
		t.Errorf("previous installation changed: %d bytes, %v", len(got), err)
	}
	if _, err := os.Stat(filepath.Join(f.root, "extracted")); !os.IsNotExist(err) {
		t.Errorf("failed download reached extraction: %v", err)
	}
	left, err := filepath.Glob(filepath.Join(f.lib, ".kedgr-trivy.*"))
	if err != nil || len(left) != 0 {
		t.Errorf("download left temporary directories: %v, %v", left, err)
	}
}

func TestTrivyWgetWallClockLimit(t *testing.T) {
	f := newTrivyInstallFixture(t)
	fifo := filepath.Join(f.root, "progress")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	contract := filepath.Join(f.root, "contract")
	shellTool(t, f.tools, "wget", `out=; while [ $# -gt 0 ]; do if [ "$1" = -qO ]; then out=$2; shift 2; else shift; fi; done
cp `+shellQuote(f.served)+` "$out"
echo progressing > `+shellQuote(filepath.Join(f.root, "started"))+`
printf 'progress\n' > `+shellQuote(fifo)+`
read -r value < `+shellQuote(fifo))
	shellTool(t, f.tools, "timeout", `[ "$1" = --signal=KILL ] && [ "$2" = 300 ] || exit 90
echo 'KILL 300' > `+shellQuote(contract)+`
shift 2
"$@" & child=$!
read -r progress < `+shellQuote(fifo)+`
[ "$progress" = progress ] || exit 91
kill -KILL "$child"
wait "$child" 2>/dev/null || :
exit 124`)
	out, err := f.run(t, trivyInstallScript(f.asset, "wget"))
	got, readErr := os.ReadFile(contract)
	if readErr != nil || string(got) != "KILL 300\n" {
		t.Errorf("production command did not enforce KILL 300: %q, %v", got, readErr)
	}
	if err == nil || !strings.Contains(out, "trivy download failed") {
		t.Errorf("limit failure not refused: %v, %q", err, out)
	}
	if _, err := os.Stat(filepath.Join(f.root, "started")); err != nil {
		t.Errorf("downloader never progressed: %v", err)
	}
	f.unchanged(t)
}

func TestTrivyWgetArchiveLimit(t *testing.T) {
	for _, overflow := range []bool{false, true} {
		t.Run(fmt.Sprint(overflow), func(t *testing.T) {
			f := newTrivyInstallFixture(t)
			writer := filepath.Join(f.root, "writer.py")
			high := filepath.Join(f.root, "high-water")
			program := `import os, signal, sys
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
with open(sys.argv[1], 'wb', buffering=0) as out:
 out.seek(134217727)
 out.write(b'x')
 with open(sys.argv[2], 'w') as high: high.write(str(os.fstat(out.fileno()).st_size))
 if sys.argv[3] == 'true':
  try: out.write(b'x')
  except OSError: sys.exit(23)
  with open(sys.argv[2], 'w') as high: high.write(str(os.fstat(out.fileno()).st_size))
  sys.exit(24)
`
			if err := os.WriteFile(writer, []byte(program), 0o600); err != nil {
				t.Fatal(err)
			}
			shellTool(t, f.tools, "wget", `out=; while [ $# -gt 0 ]; do if [ "$1" = -qO ]; then out=$2; shift 2; else shift; fi; done; exec python3 `+shellQuote(writer)+` "$out" `+shellQuote(high)+` `+strconv.FormatBool(overflow))
			out, err := f.run(t, trivyInstallScript(f.asset, "wget"))
			got, readErr := os.ReadFile(high)
			if readErr != nil || string(got) != "134217728" {
				t.Errorf("archive high-water = %q, %v; want 134217728", got, readErr)
			}
			if err == nil {
				t.Error("sparse fixture unexpectedly installed")
			}
			if !overflow && !strings.Contains(out, "archive checksum mismatch") {
				t.Errorf("boundary write did not reach checksum verification: %q", out)
			}
			f.unchanged(t)
		})
	}
}

func TestTrivyWgetRealWallClockLimit(t *testing.T) {
	f := newTrivyInstallFixture(t)
	served, err := os.ReadFile(f.served)
	if err != nil {
		t.Fatal(err)
	}
	var progress atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/success" {
			if _, err := w.Write(served); err != nil {
				return
			}
			return
		}
		for r.Context().Err() == nil {
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			progress.Add(1)
		}
	}))
	defer server.Close()
	defer server.CloseClientConnections()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caPath := filepath.Join(f.root, "ca.pem")
	if err := os.WriteFile(caPath, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "wgetrc"), []byte("ca_certificate = "+caPath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(f.root, "wget.pid")
	shellTool(t, f.tools, "wget", `echo $$ > `+shellQuote(pidPath)+`; exec /usr/bin/wget "$@"`)
	f.asset.URL = server.URL + "/archive"
	production := trivyInstallScript(f.asset, "wget")
	short := strings.Replace(production, "--signal=KILL 300 ", "--signal=KILL 3 ", 1)
	if short == production {
		t.Error("generated command has no replaceable production deadline")
	}
	if strings.Replace(short, "--signal=KILL 3 ", "--signal=KILL 300 ", 1) != production {
		t.Fatal("fixture changed more than the duration")
	}
	out, err := f.run(t, short)
	if err == nil || !strings.Contains(out, "trivy download failed") || progress.Load() < 2 {
		t.Errorf("real timeout: err=%v progress=%d output=%q", err, progress.Load(), out)
	}
	pidRaw, readErr := os.ReadFile(pidPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidRaw)))
	if err != nil {
		t.Fatal(err)
	}
	pidErr := syscall.Kill(pid, 0)
	if pidErr != syscall.ESRCH {
		t.Errorf("wget survived termination: pid=%d error=%v", pid, pidErr)
	}
	t.Logf("real wget progress writes=%d; downloader PID check=%v", progress.Load(), pidErr)
	f.unchanged(t)
	f.asset.URL = server.URL + "/success"
	if out, err := f.run(t, trivyInstallScript(f.asset, "wget")); err != nil {
		t.Fatalf("real wget success control: %v, %q", err, out)
	}
	installed, err := os.ReadFile(f.dest)
	if err != nil || sha256Hex(installed) != f.asset.BinarySHA256 {
		t.Fatalf("real wget success control bytes=%q, %v", installed, err)
	}
	left, err := filepath.Glob(filepath.Join(f.lib, ".kedgr-trivy.*"))
	if err != nil || len(left) != 0 {
		t.Errorf("real wget success left temporary directories: %v, %v", left, err)
	}
	t.Log("real wget success control installed the verified archive")
}
