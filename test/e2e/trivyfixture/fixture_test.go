package trivyfixture_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFixtureBuildDoesNotChangeOrdinaryBinary(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var requests atomic.Int64
	fixtureTime := "2090-01-02T01:00:00Z"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, fixtureTime)
	}))
	t.Cleanup(server.Close)
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("go.mod", "module kedgr/fixtureprobe\n\ngo 1.25.8\n\nrequire kedgr v0.0.0\nreplace kedgr => "+strconv.Quote(filepath.ToSlash(root))+"\n")
	write("main.go", `package main
import ("encoding/json"; "os"; "kedgr/internal/trivy")
func main() { a, e := trivy.PinnedAsset("amd64"); if e != nil { panic(e) }; if e := json.NewEncoder(os.Stdout).Encode(struct{Now string; Asset trivy.Asset}{trivy.Now().UTC().Format("2006-01-02T15:04:05Z"), a}); e != nil { panic(e) } }
`)
	replace := map[string]string{}
	for _, name := range []string{"clock.go", "pin.go"} {
		body, err := os.ReadFile(name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		text := strings.NewReplacer("@CLOCK_URL@", server.URL, "@ASSET_URL@", server.URL+"/trivy.tar.gz", "@ARCHIVE_SHA@", strings.Repeat("a", 64), "@BINARY_SHA@", strings.Repeat("b", 64)).Replace(string(body))
		replace[filepath.Join(root, "internal", "trivy", name)] = write(name+".overlay", text)
	}
	data, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		t.Fatal(err)
	}
	overlay := write("overlay.json", string(data))
	type observation struct {
		Now   string
		Asset struct{ URL, ArchiveSHA256, BinarySHA256 string }
	}
	for _, fixture := range []bool{false, true, false} {
		label := fmt.Sprintf("fixture-%t", fixture)
		bin := filepath.Join(dir, label+".exe")
		args := []string{"build", "-race=false", "-mod=mod", "-buildvcs=false", "-o", bin}
		if fixture {
			args = append(args, "-overlay", overlay)
		}
		args = append(args, ".")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, buildErr := cmd.CombinedOutput()
		cancel()
		if buildErr != nil {
			t.Fatalf("%s build: %v\n%s", label, buildErr, out)
		}
		before := requests.Load()
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil {
			t.Fatalf("%s run: %v\n%s", label, err, out)
		}
		var got observation
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		if fixture {
			if got.Now != fixtureTime || got.Asset.URL != server.URL+"/trivy.tar.gz" || got.Asset.ArchiveSHA256 != strings.Repeat("a", 64) || got.Asset.BinarySHA256 != strings.Repeat("b", 64) || requests.Load() <= before {
				t.Fatalf("fixture did not use controlled clock and assets: %s", out)
			}
		} else if got.Now == fixtureTime || !strings.HasPrefix(got.Asset.URL, "https://github.com/aquasecurity/trivy/") || requests.Load() != before {
			t.Fatalf("ordinary build accessed fixture: %s", out)
		}
	}
}

func TestFixtureBuildAppliesOptionalOverlayOnce(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the fixture builder runs in the Linux e2e harness")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []bool{false, true} {
		t.Run(fmt.Sprintf("extra-%t", extra), func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.CommandContext(t.Context(), "bash", "-c", `
set -euo pipefail
REPO=$1
private=$2
SRC=$private/src
LOG=$private/log
mkdir -p "$SRC" "$LOG"
. "$REPO/test/e2e/trivy.sh"
trap 'if [ -n "${TRIVY_CONTROLLER_PID:-}" ]; then wait "$TRIVY_CONTROLLER_PID"; fi' EXIT
d() { printf '127.0.0.1\n'; }
openssl() { :; }
mkfifo() { printf '{"clock":"http://127.0.0.1/clock","asset":"https://127.0.0.1/asset","block":"127.0.0.1:1"}' >"$1"; }
PYTHON=$(command -v python3)
python3() {
  if [[ "$1" = */controller.py ]]; then return 0; fi
  "$PYTHON" "$@"
}
record_build() {
  local output= overlay= target=${!#}
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -o) output=$2; shift ;;
      -overlay) overlay=$2; shift ;;
    esac
    shift
  done
  printf 'fixture binary\n' >"$output"
  if [ "$target" = ./cmd/kedgr ]; then
    printf 'kedgr\n' >>"$private/builds"
    cp "$overlay" "$private/built-overlay.json"
  fi
}
GO=record_build
extra_overlay() {
  printf 'extra\n' >>"$private/hooks"
  python3 - "$1" "$2" <<'PY'
import json, sys
from pathlib import Path
src, dest = map(Path, sys.argv[1:])
path = dest / "overlay.json"
overlay = json.loads(path.read_text())
overlay["Replace"][str(src / "extra.go")] = str(dest / "extra.go")
path.write_text(json.dumps(overlay))
PY
}
if [ "$3" = true ]; then build_trivy_fixture extra_overlay; else build_trivy_fixture; fi
`, "fixture-build", root, dir, strconv.FormatBool(extra))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("fixture build: %v\n%s", err, out)
			}
			builds, err := os.ReadFile(filepath.Join(dir, "builds"))
			if err != nil || string(builds) != "kedgr\n" {
				t.Fatalf("native Kedgr builds = %q, %v; want exactly one", builds, err)
			}
			data, err := os.ReadFile(filepath.Join(dir, "built-overlay.json"))
			if err != nil {
				t.Fatal(err)
			}
			var overlay struct{ Replace map[string]string }
			if err := json.Unmarshal(data, &overlay); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"pin.go", "clock.go"} {
				source := filepath.Join(dir, "src", "internal", "trivy", name)
				if got := overlay.Replace[source]; got != filepath.Join(dir, "trivy", name) {
					t.Fatalf("base overlay %s = %q", name, got)
				}
			}
			want := 2
			if extra {
				want++
				hooks, err := os.ReadFile(filepath.Join(dir, "hooks"))
				if err != nil || string(hooks) != "extra\n" {
					t.Fatalf("extra overlay calls = %q, %v; want exactly one", hooks, err)
				}
			} else if _, err := os.Stat(filepath.Join(dir, "hooks")); !os.IsNotExist(err) {
				t.Fatalf("default fixture invoked an extra overlay: %v", err)
			}
			if len(overlay.Replace) != want {
				t.Fatalf("overlay replacements at build = %d, want %d", len(overlay.Replace), want)
			}
		})
	}
}
