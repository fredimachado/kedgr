package setup

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"go/build"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"

	"kedgr/internal/setuptest"
	"kedgr/internal/trivy"
)

func ptrHour(h trivy.Hour) *trivy.Hour { return &h }

func TestResolveTrivy(t *testing.T) {
	tests := []struct {
		name     string
		previous *trivy.Config
		choice   TrivyChoice
		want     *trivy.Config
		wantErr  bool
	}{
		{name: "no flags disabled", previous: nil, choice: TrivyChoice{}, want: nil},
		{name: "no flags preserves saved hour", previous: &trivy.Config{Hour: 5}, choice: TrivyChoice{}, want: &trivy.Config{Hour: 5}},
		{name: "no flags preserves midnight", previous: &trivy.Config{Hour: 0}, choice: TrivyChoice{}, want: &trivy.Config{Hour: 0}},
		{name: "first enable defaults to 2", previous: nil, choice: TrivyChoice{Enable: true}, want: &trivy.Config{Hour: 2}},
		{name: "enable preserves saved hour", previous: &trivy.Config{Hour: 7}, choice: TrivyChoice{Enable: true}, want: &trivy.Config{Hour: 7}},
		{name: "enable preserves saved midnight", previous: &trivy.Config{Hour: 0}, choice: TrivyChoice{Enable: true}, want: &trivy.Config{Hour: 0}},
		{name: "enable with explicit hour 0", previous: nil, choice: TrivyChoice{Enable: true, Hour: ptrHour(0)}, want: &trivy.Config{Hour: 0}},
		{name: "enable with explicit hour 23", previous: &trivy.Config{Hour: 2}, choice: TrivyChoice{Enable: true, Hour: ptrHour(23)}, want: &trivy.Config{Hour: 23}},
		{name: "disable clears saved config", previous: &trivy.Config{Hour: 2}, choice: TrivyChoice{Disable: true}, want: nil},
		{name: "disable when already disabled", previous: nil, choice: TrivyChoice{Disable: true}, want: nil},
		{name: "enable and disable conflict", choice: TrivyChoice{Enable: true, Disable: true}, wantErr: true},
		{name: "hour without enable", choice: TrivyChoice{Hour: ptrHour(2)}, wantErr: true},
		{name: "hour with disable", choice: TrivyChoice{Disable: true, Hour: ptrHour(2)}, wantErr: true},
		{name: "invalid hour in choice", choice: TrivyChoice{Enable: true, Hour: ptrHour(24)}, wantErr: true},
		{name: "invalid hour in previous", previous: &trivy.Config{Hour: 24}, choice: TrivyChoice{}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveTrivy(tc.previous, tc.choice)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %+v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.want == nil {
				if got != nil {
					t.Fatalf("got %+v, want nil", got)
				}
				return
			}
			if got == nil || got.Hour != tc.want.Hour {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if tc.previous != nil && got == tc.previous {
				t.Fatal("returned alias of previous config")
			}
		})
	}
}

func TestProbeFactsTrivyAndZone(t *testing.T) {
	out := strings.Join([]string{
		"clock=1797296400 +1000 AEST",
		"zone_name=Australia/Brisbane",
		"trivy_sha=" + strings.Repeat("a", 64),
		"trivy_dir_stat=kedgr:kedgr 700",
		"node_trivy_dir_stat=kedgr:kedgr 700",
	}, "\n")
	f := ParseFacts(out)
	if f.ZoneName != "Australia/Brisbane" || f.ZoneOffset != "+1000" || f.ZoneAbbr != "AEST" {
		t.Fatalf("zone = %q %q %q", f.ZoneName, f.ZoneOffset, f.ZoneAbbr)
	}
	if !f.ServerTime.Equal(time.Unix(1797296400, 0).UTC()) {
		t.Fatalf("server time = %v", f.ServerTime)
	}
	if f.TrivySHA != strings.Repeat("a", 64) || f.TrivyDirStat != "kedgr:kedgr 700" || f.NodeTrivyDirStat != "kedgr:kedgr 700" {
		t.Fatalf("trivy facts = %q %q %q", f.TrivySHA, f.TrivyDirStat, f.NodeTrivyDirStat)
	}
	if got := ParseFacts("zone_name=posix/America/New_York").ZoneName; got != "America/New_York" {
		t.Fatalf("posix prefix: got %q", got)
	}
	for _, bad := range []string{"zone_name=../etc/passwd", "zone_name=/UTC", "zone_name=UTC\x1b[31m", "clock=notanumber +0000 UTC", "clock=1797296400 +2500 UTC"} {
		bf := ParseFacts(bad)
		if bf.ZoneName != "" || !bf.ServerTime.IsZero() || bf.ZoneOffset != "" {
			t.Errorf("accepted malformed %q: zone=%q time=%v off=%q", bad, bf.ZoneName, bf.ServerTime, bf.ZoneOffset)
		}
	}
}

func TestGoZoneTZifDoesNotRunGo(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, err := time.LoadLocationFromTZData("America/New_York", goZoneTZif(t, "America/New_York")); err != nil {
		t.Fatalf("zone fixture supplied invalid rules without the go command: %v", err)
	}
}

// goZoneTZif reads a zone's TZif bytes from the Go distribution's zone archive.
func goZoneTZif(t *testing.T, name string) []byte {
	t.Helper()
	zr, err := zip.OpenReader(filepath.Join(build.Default.GOROOT, "lib", "time", "zoneinfo.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	data, err := fs.ReadFile(zr, name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// tzifV1 is a version 1 TZif with no transitions and one zone type.
func tzifV1(abbr string, offset int32) []byte {
	var b bytes.Buffer
	b.WriteString("TZif")
	b.Write(make([]byte, 16))
	// isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt
	for _, n := range []uint32{0, 0, 0, 0, 1, uint32(len(abbr) + 1)} {
		b.Write(binary.BigEndian.AppendUint32(nil, n))
	}
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(offset)))
	b.Write([]byte{0, 0})
	b.WriteString(abbr)
	b.WriteByte(0)
	return b.Bytes()
}

func tzifFact(data []byte) string {
	return fmt.Sprintf("zone_tzif=%d %s", len(data), base64.StdEncoding.EncodeToString(data))
}

func TestCopiedZoneUsesNextOffset(t *testing.T) {
	newYork := goZoneTZif(t, "America/New_York")
	for _, tc := range []struct {
		name  string
		now   time.Time
		clock string // what date +%z %Z prints at now
		hour  trivy.Hour
		want  string
	}{
		{"spring forward", time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC), "-0500 EST", 2, "daily at 02:00 localtime (-0400), next 2026-03-09 02:00 -0400 EDT"},
		{"fall back", time.Date(2026, 11, 1, 5, 0, 0, 0, time.UTC), "-0400 EDT", 1, "daily at 01:00 localtime (-0500), next 2026-11-02 01:00 -0500 EST"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := ParseFacts(fmt.Sprintf("clock=%d %s\n%s\n", tc.now.Unix(), tc.clock, tzifFact(newYork)))
			got, err := trivyScheduleSummary(f, tc.hour)
			if err != nil || got != tc.want {
				t.Fatalf("summary = %q, %v; want %q", got, err, tc.want)
			}
			named := ParseFacts(fmt.Sprintf("clock=%d %s\nzone_name=America/New_York\n", tc.now.Unix(), tc.clock))
			fromName, err := trivyScheduleSummary(named, tc.hour)
			if err != nil || strings.Replace(fromName, "America/New_York", "localtime", 1) != got {
				t.Fatalf("named zone = %q, %v; copied = %q", fromName, err, got)
			}
		})
	}
}

func TestProbeRejectsInvalidCopiedZone(t *testing.T) {
	newYork := goZoneTZif(t, "America/New_York")
	valid := base64.StdEncoding.EncodeToString(newYork)
	const clock = "clock=1797296400 -0500 EST" // 2026-12-15T01:00:00Z
	const fallback = "daily at 04:00 unknown zone (EST -0500), next 2026-12-15 04:00 -0500 EST"
	padded := append(bytes.Clone(newYork), make([]byte, maxProbeTZifBytes)...)
	for _, tc := range []struct {
		name, fact, want string
	}{
		{"valid control", tzifFact(newYork), "daily at 04:00 localtime (-0500), next 2026-12-15 04:00 -0500 EST"},
		{"malformed base64", fmt.Sprintf("zone_tzif=%d %s!", len(newYork), valid[:len(valid)-4]), fallback},
		{"embedded line break", fmt.Sprintf("zone_tzif=%d %s\r%s", len(newYork), valid[:8], valid[8:]), fallback},
		{"short read", fmt.Sprintf("zone_tzif=%d %s", len(newYork)+3, valid), fallback},
		{"long read", fmt.Sprintf("zone_tzif=%d %s", len(newYork)-3, valid), fallback},
		{"missing size", "zone_tzif=" + valid, fallback},
		{"signed size", fmt.Sprintf("zone_tzif=+%d %s", len(newYork), valid), fallback},
		{"over the limit", tzifFact(padded), fallback},
		{"excessive encoded field", fmt.Sprintf("zone_tzif=%d %s", len(newYork), strings.Repeat("A", base64.StdEncoding.EncodedLen(maxProbeTZifBytes)+4)), fallback},
		{"not a zone", tzifFact([]byte("not a time zone file")), fallback},
		{"unsafe abbreviation", tzifFact(tzifV1("E\x1b[31mT", -5*3600)), "daily at 04:00 localtime (-0500), next 2026-12-15 04:00 -0500 UTC-0500"},
		{"spaced abbreviation", tzifFact(tzifV1("E T", -5*3600)), "daily at 04:00 localtime (-0500), next 2026-12-15 04:00 -0500 UTC-0500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := ParseFacts(clock + "\n" + tc.fact + "\nos=Linux\n")
			if f.OS != "Linux" || f.ZoneOffset != "-0500" || f.ZoneAbbr != "EST" {
				t.Fatalf("other facts lost: %+v", f)
			}
			got, err := trivyScheduleSummary(f, 4)
			if err != nil || got != tc.want {
				t.Fatalf("summary = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// trivyScriptRunner models the remote host during Trivy provisioning tests on all OSes.
type trivyScriptRunner struct {
	target        string
	installed     string // current bytes at /usr/local/lib/kedgr/trivy
	archiveHash   string // hash of the downloaded archive
	binaryHash    string // hash of the extracted trivy binary
	failExtract   bool
	failDownload  bool
	scripts       []string
	downloadCount int
	extractCount  int
	repairCount   int
	failRepair    bool
}

func (r *trivyScriptRunner) Target() string { return r.target }

func (r *trivyScriptRunner) Run(_ context.Context, script string, _ io.Reader) (Result, error) {
	r.scripts = append(r.scripts, script)
	if strings.Contains(script, "# repair trivy") {
		r.repairCount++
		if r.failRepair {
			return Result{Code: 1}, nil
		}
		return Result{}, nil
	}
	if strings.Contains(script, "# install trivy") {
		r.downloadCount++
		if r.failDownload {
			return Result{Code: 22, Stderr: []byte("download failed\n")}, nil
		}
		// Require the script to check the archive SHA-256 before tar extraction.
		tarIdx := strings.Index(script, "tar ")
		if tarIdx < 0 {
			return Result{Code: 1, Stderr: []byte("missing tar extraction\n")}, nil
		}
		beforeTar := script[:tarIdx]
		if archiveCheck := scriptDigest.FindString(beforeTar); archiveCheck != "" {
			if r.archiveHash != "" && archiveCheck != r.archiveHash {
				return Result{Code: 1, Stderr: []byte("archive checksum mismatch\n")}, nil
			}
		}
		r.extractCount++
		if r.failExtract {
			return Result{Code: 2, Stderr: []byte("tar: trivy: Not found in archive\n")}, nil
		}
		afterTar := script[tarIdx:]
		if binCheck := scriptDigest.FindString(afterTar); binCheck != "" {
			if r.binaryHash != "" && binCheck != r.binaryHash {
				return Result{Code: 1, Stderr: []byte("binary checksum mismatch\n")}, nil
			}
		}
		r.installed = "new:" + r.binaryHash
		return Result{}, nil
	}
	return Result{}, nil
}

func TestSetupTrivyVerifiesBothArchitectures(t *testing.T) {
	for _, tc := range []struct {
		uname, arch, fetch string
	}{
		{"x86_64", "amd64", "curl"},
		{"aarch64", "arm64", "wget"},
	} {
		t.Run(tc.arch+"_"+tc.fetch, func(t *testing.T) {
			asset, err := trivy.PinnedAsset(tc.arch)
			if err != nil {
				t.Fatal(err)
			}
			script := trivyInstallScript(asset, tc.fetch)
			for _, want := range []string{asset.URL, asset.ArchiveSHA256, asset.BinarySHA256, trivyBinPath, "trap ", "0755"} {
				if !strings.Contains(script, want) {
					t.Errorf("install script missing %q:\n%s", want, script)
				}
			}
			if tc.fetch == "curl" && (!strings.Contains(script, "--proto =https") || !strings.Contains(script, "--max-filesize")) {
				t.Errorf("curl script missing HTTPS-only or size bound:\n%s", script)
			}
			if tc.fetch == "wget" && !strings.Contains(script, "--https-only") {
				t.Errorf("wget script missing HTTPS-only:\n%s", script)
			}
			if strings.Contains(script, "--version") {
				t.Errorf("install script must never execute trivy:\n%s", script)
			}
			tarIdx := strings.Index(script, "tar ")
			archHashIdx := strings.Index(script, asset.ArchiveSHA256)
			binHashIdx := strings.Index(script, asset.BinarySHA256)
			if archHashIdx < 0 || tarIdx < 0 || binHashIdx < 0 || archHashIdx >= tarIdx || tarIdx >= binHashIdx {
				t.Fatalf("verification order wrong: archiveHash=%d tar=%d binHash=%d", archHashIdx, tarIdx, binHashIdx)
			}

			makeFacts := func() *Facts {
				return &Facts{
					OS:           "Linux",
					Arch:         tc.uname,
					Systemd:      true,
					Curl:         tc.fetch == "curl",
					Wget:         tc.fetch == "wget",
					ZoneName:     "UTC",
					ZoneOffset:   "+0000",
					ZoneAbbr:     "UTC",
					ServerTime:   time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC),
					TrivyLibStat: "absent",
					TrivyBinStat: "absent",
				}
			}

			// Good install succeeds.
			goodR := &trivyScriptRunner{target: "ops@s1", installed: "old-trivy", archiveHash: asset.ArchiveSHA256, binaryHash: asset.BinarySHA256}
			s := &Session{R: goodR, F: makeFacts(), Opts: Options{Trivy: TrivyChoice{Enable: true}}, configRead: true}
			status, detail, err := trivyStep(context.Background(), s)
			if err != nil || status != StatusChanged || !strings.Contains(detail, trivy.Version) {
				t.Fatalf("good install: status=%q detail=%q err=%v", status, detail, err)
			}
			if goodR.installed != "new:"+asset.BinarySHA256 {
				t.Fatalf("installed = %q", goodR.installed)
			}

			// Corrupt archive fails BEFORE extraction and preserves previous installation.
			corruptR := &trivyScriptRunner{target: "ops@s1", installed: "old-trivy", archiveHash: strings.Repeat("0", 64), binaryHash: asset.BinarySHA256}
			s = &Session{R: corruptR, F: makeFacts(), Opts: Options{Trivy: TrivyChoice{Enable: true}}, configRead: true}
			if _, _, err := trivyStep(context.Background(), s); err == nil {
				t.Fatal("corrupt archive succeeded")
			}
			if corruptR.extractCount != 0 || corruptR.installed != "old-trivy" {
				t.Fatalf("corrupt archive extracted=%d installed=%q", corruptR.extractCount, corruptR.installed)
			}

			// Wrong executable fails after extraction and preserves previous installation.
			wrongBinR := &trivyScriptRunner{target: "ops@s1", installed: "old-trivy", archiveHash: asset.ArchiveSHA256, binaryHash: strings.Repeat("f", 64)}
			s = &Session{R: wrongBinR, F: makeFacts(), Opts: Options{Trivy: TrivyChoice{Enable: true}}, configRead: true}
			if _, _, err := trivyStep(context.Background(), s); err == nil {
				t.Fatal("wrong binary succeeded")
			}
			if wrongBinR.installed != "old-trivy" {
				t.Fatalf("wrong binary overwrote previous: %q", wrongBinR.installed)
			}

			// Failed extraction preserves previous installation.
			extractFailR := &trivyScriptRunner{target: "ops@s1", installed: "old-trivy", archiveHash: asset.ArchiveSHA256, binaryHash: asset.BinarySHA256, failExtract: true}
			s = &Session{R: extractFailR, F: makeFacts(), Opts: Options{Trivy: TrivyChoice{Enable: true}}, configRead: true}
			if _, _, err := trivyStep(context.Background(), s); err == nil {
				t.Fatal("failed extraction succeeded")
			}
			if extractFailR.installed != "old-trivy" {
				t.Fatalf("failed extraction overwrote previous: %q", extractFailR.installed)
			}
		})
	}

	t.Run("unsupported_arch_and_missing_fetcher", func(t *testing.T) {
		r := &trivyScriptRunner{target: "ops@s1"}
		f := &Facts{OS: "Linux", Arch: "riscv64", Curl: true, ZoneName: "UTC", ServerTime: time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC), TrivyLibStat: "absent", TrivyBinStat: "absent"}
		s := &Session{R: r, F: f, Opts: Options{Trivy: TrivyChoice{Enable: true}}, configRead: true}
		if _, _, err := trivyStep(context.Background(), s); err == nil || len(r.scripts) != 0 {
			t.Fatalf("unsupported arch: err=%v scripts=%d", err, len(r.scripts))
		}
		f.Arch = "x86_64"
		f.Curl = false
		s = &Session{R: r, F: f, Opts: Options{Trivy: TrivyChoice{Enable: true}}, configRead: true}
		if _, _, err := trivyStep(context.Background(), s); err == nil || len(r.scripts) != 0 {
			t.Fatalf("no fetcher: err=%v scripts=%d", err, len(r.scripts))
		}
	})

	t.Run("real_sh", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("requires Linux service scripts and coreutils")
		}
		for _, tool := range []string{"sh", "tar", "sha256sum"} {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skipf("%s missing", tool)
			}
		}
		makeTarGz := func(entries []struct {
			name string
			body []byte
			link string
		}) []byte {
			t.Helper()
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			tw := tar.NewWriter(gw)
			for _, e := range entries {
				hdr := &tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
				if e.link != "" {
					hdr.Typeflag = tar.TypeSymlink
					hdr.Linkname = e.link
					hdr.Size = 0
				}
				if err := tw.WriteHeader(hdr); err != nil {
					t.Fatal(err)
				}
				if e.link == "" {
					if _, err := tw.Write(e.body); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gw.Close(); err != nil {
				t.Fatal(err)
			}
			return buf.Bytes()
		}

		root := t.TempDir()
		libDir := filepath.Join(root, "lib")
		dest := filepath.Join(libDir, "trivy")
		tools := filepath.Join(root, "tools")
		servedFile := filepath.Join(root, "served.tar.gz")
		for _, d := range []string{libDir, tools} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// Shim curl, wget, chown, and install so the real script runs without network or root.
		writeTool := func(name, body string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeTool("curl", `out=; while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi; done; cp `+shellQuote(servedFile)+` "$out"`)
		writeTool("wget", `out=; while [ $# -gt 0 ]; do if [ "$1" = "-qO" ]; then out="$2"; shift 2; else shift; fi; done; cp `+shellQuote(servedFile)+` "$out"`)
		writeTool("chown", `exit 0`)
		writeTool("install", `mkdir -p "$7"`)
		extracted := filepath.Join(root, "extracted")
		writeTool("tar", `echo extracted > `+shellQuote(extracted)+`; exec /usr/bin/tar "$@"`)

		var prelude string
		runReal := func(asset trivy.Asset, fetch string, archive []byte) (string, error) {
			t.Helper()
			if err := os.Remove(extracted); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.WriteFile(servedFile, archive, 0o600); err != nil {
				t.Fatal(err)
			}
			script := prelude + strings.ReplaceAll(trivyInstallScript(asset, fetch), trivyLibDir, libDir)
			cmd := exec.CommandContext(t.Context(), "sh", "-c", script)
			cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		assertNoTemp := func() {
			t.Helper()
			if m, _ := filepath.Glob(filepath.Join(libDir, ".kedgr-trivy.*")); len(m) != 0 {
				t.Errorf("leftover temp dirs: %v", m)
			}
		}

		prev := []byte("previous-trivy")
		if err := os.WriteFile(dest, prev, 0o755); err != nil {
			t.Fatal(err)
		}
		goodBin := []byte("#!/bin/sh\necho should-never-run >&2; exit 99\n")
		goodArchive := makeTarGz([]struct {
			name string
			body []byte
			link string
		}{{name: "trivy", body: goodBin}})
		goodAsset := trivy.Asset{
			Name:          "trivy.tar.gz",
			URL:           "https://example.invalid/trivy.tar.gz",
			ArchiveSHA256: sha256Hex(goodArchive),
			BinarySHA256:  sha256Hex(goodBin),
		}
		for _, missing := range []string{"timeout", "prlimit"} {
			prelude = "command() { [ \"$*\" != '-v " + missing + "' ]; }\n"
			if out, err := runReal(goodAsset, "wget", goodArchive); err == nil || !strings.Contains(out, "wget requires timeout and prlimit") {
				t.Errorf("missing %s: err=%v output=%q", missing, err, out)
			}
			if got, _ := os.ReadFile(dest); !bytes.Equal(got, prev) {
				t.Errorf("missing %s replaced previous binary", missing)
			}
			assertNoTemp()
			if _, err := os.Stat(extracted); !os.IsNotExist(err) {
				t.Errorf("missing %s reached extraction: %v", missing, err)
			}
			if err := os.WriteFile(dest, prev, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		prelude = ""
		writeTool("prlimit", "exit 78")
		if out, err := runReal(goodAsset, "wget", goodArchive); err == nil || !strings.Contains(out, "trivy download failed") {
			t.Errorf("unusable limiter: err=%v output=%q", err, out)
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, prev) {
			t.Error("unusable limiter replaced previous binary")
		}
		assertNoTemp()
		if _, err := os.Stat(extracted); !os.IsNotExist(err) {
			t.Errorf("unusable limiter reached extraction: %v", err)
		}
		if err := os.Remove(filepath.Join(tools, "prlimit")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, prev, 0o755); err != nil {
			t.Fatal(err)
		}

		// Corrupt archive must fail and keep previous binary.
		if out, err := runReal(goodAsset, "curl", []byte("corrupt")); err == nil || !strings.Contains(out, "archive checksum mismatch") {
			t.Fatalf("corrupt archive: err=%v out=%q", err, out)
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, prev) {
			t.Fatalf("corrupt archive changed dest: %q", got)
		}
		assertNoTemp()

		// Valid archive hash but wrong binary hash must fail and keep previous binary.
		wrongBinAsset := goodAsset
		wrongBinAsset.BinarySHA256 = strings.Repeat("1", 64)
		if out, err := runReal(wrongBinAsset, "curl", goodArchive); err == nil || !strings.Contains(out, "binary checksum mismatch") {
			t.Fatalf("wrong binary hash: err=%v out=%q", err, out)
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, prev) {
			t.Fatalf("wrong binary hash changed dest: %q", got)
		}
		assertNoTemp()

		// Archive missing trivy must fail extraction and keep previous binary.
		missingArchive := makeTarGz([]struct {
			name string
			body []byte
			link string
		}{{name: "other", body: goodBin}})
		missingAsset := goodAsset
		missingAsset.ArchiveSHA256 = sha256Hex(missingArchive)
		if _, err := runReal(missingAsset, "curl", missingArchive); err == nil {
			t.Fatal("missing member succeeded")
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, prev) {
			t.Fatalf("missing member changed dest: %q", got)
		}
		assertNoTemp()

		// Archive with symlink trivy must be refused.
		symArchive := makeTarGz([]struct {
			name string
			body []byte
			link string
		}{{name: "trivy", link: "/etc/passwd"}})
		symAsset := goodAsset
		symAsset.ArchiveSHA256 = sha256Hex(symArchive)
		if _, err := runReal(symAsset, "curl", symArchive); err == nil {
			t.Fatal("symlink member succeeded")
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, prev) {
			t.Fatalf("symlink member changed dest: %q", got)
		}
		assertNoTemp()

		// Good archive installs with mode 0755 using both curl and wget.
		for _, fetch := range []string{"curl", "wget"} {
			if out, err := runReal(goodAsset, fetch, goodArchive); err != nil {
				t.Fatalf("good %s install failed: %v\n%s", fetch, err, out)
			}
			if got, err := os.ReadFile(dest); err != nil || !bytes.Equal(got, goodBin) {
				t.Fatalf("good %s dest = %q, %v", fetch, got, err)
			}
			if fi, err := os.Stat(dest); err != nil || fi.Mode().Perm() != 0o755 {
				t.Fatalf("good %s mode = %v, %v", fetch, fi, err)
			}
			assertNoTemp()
		}

		t.Run("repair_metadata", func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("requires owned root Linux fixture")
			}
			for _, tool := range []string{"chown", "install"} {
				if err := os.Remove(filepath.Join(tools, tool)); err != nil {
					t.Fatal(err)
				}
			}
			downloaded := filepath.Join(root, "downloaded-during-repair")
			for _, tool := range []string{"curl", "wget"} {
				writeTool(tool, "echo downloaded > "+shellQuote(downloaded)+"; exit 1")
			}
			if err := os.Chown(libDir, 65534, 65534); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(libDir, 0o777|os.ModeSetgid|os.ModeSticky); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(dest, 65534, 65534); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dest, 0o644|os.ModeSetuid); err != nil {
				t.Fatal(err)
			}
			runRepair := func() (string, error) {
				script := strings.ReplaceAll(trivyRepairScript(goodAsset), trivyLibDir, libDir)
				cmd := exec.CommandContext(t.Context(), "sh", "-c", script)
				cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			if out, err := runRepair(); err != nil {
				t.Fatalf("repair metadata: %v, %q", err, out)
			}
			out, err := exec.Command("stat", "-c", "%u:%g %a", libDir, dest).CombinedOutput()
			if err != nil || string(out) != "0:0 755\n0:0 755\n" {
				t.Errorf("repaired metadata = %q, %v", out, err)
			}
			t.Logf("repaired metadata = %q; pinned bytes retained without download", out)
			if got, err := os.ReadFile(dest); err != nil || !bytes.Equal(got, goodBin) {
				t.Errorf("repair changed binary: %q, %v", got, err)
			}
			if _, err := os.Stat(downloaded); !os.IsNotExist(err) {
				t.Errorf("repair downloaded: %v", err)
			}
			assertNoTemp()
			if err := os.WriteFile(dest, []byte("changed after probe"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(libDir, 0o777); err != nil {
				t.Fatal(err)
			}
			if out, err := runRepair(); err == nil || !strings.Contains(out, "binary checksum mismatch") {
				t.Errorf("changed bytes accepted: %v, %q", err, out)
			}
			if got, _ := os.ReadFile(dest); string(got) != "changed after probe" {
				t.Errorf("refusal replaced changed source: %q", got)
			}
			if info, err := os.Stat(libDir); err != nil || info.Mode().Perm() != 0o777 {
				t.Errorf("hash refusal changed directory permissions: %v, %v", info, err)
			}
			assertNoTemp()
			if err := os.WriteFile(dest, goodBin, 0o755); err != nil {
				t.Fatal(err)
			}
			writeTool("cp", `/bin/cp "$@" || exit 1; for last do :; done; printf corrupted > "$last"`)
			if out, err := runRepair(); err == nil || !strings.Contains(out, "binary checksum mismatch") {
				t.Errorf("unchecked copy accepted: %v, %q", err, out)
			}
			if got, _ := os.ReadFile(dest); !bytes.Equal(got, goodBin) {
				t.Errorf("unchecked copy published: %q", got)
			}
			assertNoTemp()
		})

		realLib := libDir
		linkedLib := filepath.Join(root, "linked-lib")
		if err := os.Symlink(realLib, linkedLib); err != nil {
			t.Fatal(err)
		}
		libDir = linkedLib
		out, linkErr := runReal(goodAsset, "curl", goodArchive)
		libDir = realLib
		if linkErr == nil || !strings.Contains(out, "trivy install directory is not a regular directory") {
			t.Errorf("symlink directory accepted: %v, %q", linkErr, out)
		}
		assertNoTemp()

		// Symlink destination is refused.
		if err := os.Remove(dest); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "other"), dest); err != nil {
			t.Fatal(err)
		}
		if out, err := runReal(goodAsset, "curl", goodArchive); err == nil || !strings.Contains(out, "not a regular file") {
			t.Fatalf("symlink dest: err=%v out=%q", err, out)
		}
		assertNoTemp()
	})
}

func TestSetupTrivyDisabledDoesNoProvisioning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		dryRun bool
		choice TrivyChoice
		config string
	}{
		{name: "fresh disabled live", dryRun: false},
		{name: "fresh disabled dry run", dryRun: true},
		{name: "explicit disable over saved enabled", dryRun: false, choice: TrivyChoice{Disable: true}, config: `{"listen":"172.31.250.10:7710","docker_socket":"/var/run/docker.sock","cluster":{"state_dir":"/var/lib/kedgr/cluster/state","key_file":"/var/lib/kedgr/cluster/key","trivy":{"hour":2}},"environments":[{"project":"shop","environment":"p5","state_dir":"/var/lib/kedgr/environments/shop/p5/state","key_file":"/var/lib/kedgr/environments/shop/p5/key","tokens":[{"digest":"` + strings.Repeat("a", 64) + `","scope":"admin"}]}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &agentFake{
				probe:  without(setuptest.NewProbeFacts("p5net").Lines(), "curl=", "wget="),
				config: tc.config,
			}
			if tc.config != "" {
				f.probe = append(without(f.probe, "agent_config="), "agent_config=yes")
			}
			s := &Session{R: f, DryRun: tc.dryRun, Opts: Options{Network: "p5net", Trivy: tc.choice}}
			status, detail, err := trivyStep(context.Background(), s)
			if err != nil || status != StatusOK || detail != "scans are off" {
				t.Fatalf("trivyStep = %q %q %v, want ok / scans are off", status, detail, err)
			}
			if len(f.changes) != 0 {
				t.Fatalf("disabled trivyStep ran changing scripts: %v", f.changes)
			}
			for _, sc := range f.scripts() {
				if strings.Contains(sc, "curl") || strings.Contains(sc, "wget") || strings.Contains(sc, trivyBinPath) {
					if !strings.Contains(sc, "uname -s") {
						t.Errorf("unexpected trivy provisioning script: %q", sc)
					}
				}
			}
		})
	}
}

func TestNoFlagSetupRepairsEnabledScanner(t *testing.T) {
	asset, err := trivy.PinnedAsset("amd64")
	if err != nil {
		t.Fatal(err)
	}
	savedCfg := `{"listen":"172.31.250.10:7710","docker_socket":"/var/run/docker.sock","cluster":{"state_dir":"/var/lib/kedgr/cluster/state","key_file":"/var/lib/kedgr/cluster/key","trivy":{"hour":4}},"environments":[{"project":"shop","environment":"p5","state_dir":"/var/lib/kedgr/environments/shop/p5/state","key_file":"/var/lib/kedgr/environments/shop/p5/key","tokens":[{"digest":"` + strings.Repeat("a", 64) + `","scope":"admin"}]}]}`
	baseProbe := append(without(setuptest.NewProbeFacts("p5net").Lines(), "agent_config=", "clock=", "zone_name=", "trivy_sha=", "trivy_dir_stat="),
		"agent_config=yes",
		"clock=1797296400 +1000 AEST",
		"zone_name=Australia/Brisbane",
		"trivy_sha=",
		"trivy_dir_stat=",
	)
	f := &agentFake{probe: baseProbe, config: savedCfg}
	s := &Session{R: f, Opts: Options{Network: "p5net"}}

	status, detail, err := trivyStep(context.Background(), s)
	if err != nil || status != StatusChanged {
		t.Fatalf("repair: status=%q detail=%q err=%v", status, detail, err)
	}
	for _, want := range []string{trivy.Version, "04:00", "Australia/Brisbane", "+1000", "2026-12-16 04:00"} {
		if !strings.Contains(detail, want) {
			t.Errorf("repair detail %q missing %q", detail, want)
		}
	}
	if _, ok := f.find("# install trivy"); !ok {
		t.Fatal("no-flag repair did not install missing trivy binary")
	}
	if _, ok := f.find(trivyAgentDataDir); !ok {
		t.Fatal("no-flag repair did not prepare private trivy directory")
	}

	// Second run with matching binary SHA and private dir is idempotent and still reports schedule.
	f2 := &agentFake{
		probe: append(without(baseProbe, "trivy_sha=", "trivy_dir_stat="),
			"trivy_sha="+asset.BinarySHA256,
			"trivy_lib_stat=0:0 755",
			"trivy_bin_stat=0:0 755",
			"trivy_dir_stat=kedgr:kedgr 700",
		),
		config: savedCfg,
	}
	s2 := &Session{R: f2, Opts: Options{Network: "p5net"}}
	status, detail, err = trivyStep(context.Background(), s2)
	if err != nil || status != StatusOK {
		t.Fatalf("steady state: status=%q detail=%q err=%v", status, detail, err)
	}
	if len(f2.changes) != 0 {
		t.Fatalf("steady state ran changing commands: %v", f2.changes)
	}
	for _, want := range []string{trivy.Version, "04:00", "Australia/Brisbane", "+1000", "2026-12-16 04:00"} {
		if !strings.Contains(detail, want) {
			t.Errorf("steady detail %q missing %q", detail, want)
		}
	}
	metadataDrift := &agentFake{probe: append(slices.Clone(f2.probe), "trivy_bin_stat=0:0 644"), config: savedCfg}
	status, detail, err = trivyStep(t.Context(), &Session{R: metadataDrift, Opts: Options{Network: "p5net"}})
	if err != nil || status != StatusChanged || !strings.Contains(detail, "permissions") || !strings.Contains(detail, "04:00") {
		t.Errorf("unflagged metadata repair status=%q detail=%q err=%v", status, detail, err)
	}
	if _, ok := metadataDrift.find("# install trivy"); ok {
		t.Error("unflagged permission repair downloaded")
	}
	if _, ok := metadataDrift.find("# repair trivy"); !ok {
		t.Error("unflagged setup skipped permission repair")
	}

	// No readable zone rules: uses numeric offset and abbreviation from date and says zone name is unknown.
	f3 := &agentFake{
		probe: append(without(baseProbe, "zone_name=", "trivy_sha=", "trivy_dir_stat="),
			"trivy_sha="+asset.BinarySHA256,
			"trivy_lib_stat=0:0 755",
			"trivy_bin_stat=0:0 755",
			"trivy_dir_stat=kedgr:kedgr 700",
		),
		config: savedCfg,
	}
	s3 := &Session{R: f3, Opts: Options{Network: "p5net"}}
	status, detail, err = trivyStep(context.Background(), s3)
	if err != nil || status != StatusOK {
		t.Fatalf("unknown zone: status=%q detail=%q err=%v", status, detail, err)
	}
	for _, want := range []string{"unknown", "AEST", "+1000", "2026-12-16 04:00"} {
		if !strings.Contains(detail, want) {
			t.Errorf("unknown zone detail %q missing %q", detail, want)
		}
	}

	// Copied (non-symlink) /etc/localtime: the server's own rules, labelled without an IANA name.
	copied := &agentFake{
		probe: append(without(baseProbe, "clock=", "zone_name=", "trivy_sha=", "trivy_dir_stat="),
			fmt.Sprintf("clock=%d -0500 EST", time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC).Unix()),
			tzifFact(goZoneTZif(t, "America/New_York")),
			"trivy_sha="+asset.BinarySHA256,
			"trivy_lib_stat=0:0 755",
			"trivy_bin_stat=0:0 755",
			"trivy_dir_stat=kedgr:kedgr 700",
		),
		config: savedCfg,
	}
	status, detail, err = trivyStep(context.Background(), &Session{R: copied, Opts: Options{Network: "p5net"}})
	if want := "trivy v" + trivy.Version + ", daily at 04:00 localtime (-0400), next 2026-03-08 04:00 -0400 EDT"; err != nil || status != StatusOK || detail != want {
		t.Fatalf("copied zone: status=%q detail=%q err=%v; want %q", status, detail, err, want)
	}

	// Missing server clock is refused rather than substituting operator's workstation zone.
	f4 := &agentFake{
		probe: append(without(baseProbe, "clock=", "trivy_sha=", "trivy_dir_stat="),
			"trivy_sha="+asset.BinarySHA256,
			"trivy_lib_stat=0:0 755",
			"trivy_bin_stat=0:0 755",
			"trivy_dir_stat=kedgr:kedgr 700",
		),
		config: savedCfg,
	}
	s4 := &Session{R: f4, Opts: Options{Network: "p5net"}}
	if _, _, err := trivyStep(context.Background(), s4); err == nil {
		t.Fatal("missing server clock was accepted")
	} else if errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = fmt.Sprint(asset.Name)
}
