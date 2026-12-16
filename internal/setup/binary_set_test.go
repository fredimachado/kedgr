package setup

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCustomBinarySetSelectsByMachine(t *testing.T) {
	x86, arm := elfFile(t, emX86), elfFile(t, emArm)
	for _, reverse := range []bool{false, true} {
		for _, arch := range []string{"amd64", "arm64"} {
			t.Run(fmt.Sprintf("%s reversed=%v", arch, reverse), func(t *testing.T) {
				paths := []string{x86, arm}
				if reverse {
					slices.Reverse(paths)
				}
				set := LocalBinaries(paths...)
				want := x86
				if arch == "arm64" {
					want = arm
				}
				r := &agentFake{}
				s := &Session{R: r, F: &Facts{}, Opts: Options{Binary: set}}
				plan, err := s.prepareBinary(t.Context(), s.F, arch)
				if err != nil {
					t.Fatal(err)
				}
				s.binary = plan
				status, detail, err := binaryStep(t.Context(), s)
				if err != nil || status != StatusChanged || !strings.Contains(detail, fileHash(t, want)[:12]) {
					t.Fatalf("binary status=%s detail=%q err=%v", status, detail, err)
				}
				call, ok := r.find("cat > " + binPath + ".new")
				if !ok || !bytes.Equal(call.stdin, mustRead(t, want)) || plan.src.local != want || plan.src.sha != fileHash(t, want) {
					t.Fatal("selected or uploaded the wrong machine's bytes")
				}
				plan.src.local = "changed returned copy"
				r.calls = nil
				s.F.BinSHA = fileHash(t, want)
				plan, err = s.prepareBinary(t.Context(), s.F, arch)
				if err != nil || !plan.installed || plan.src.local != want {
					t.Fatalf("installed match plan=%+v err=%v", plan, err)
				}
				s.binary = plan
				status, _, err = binaryStep(t.Context(), s)
				if err != nil || status != StatusOK || len(r.calls) != 0 {
					t.Fatalf("installed match uploaded: status=%s err=%v calls=%d", status, err, len(r.calls))
				}
			})
		}
	}
	t.Run("caller slice is copied", func(t *testing.T) {
		paths := []string{x86, arm}
		set := LocalBinaries(paths...)
		paths[0] = "changed caller slice"
		src, err := set.selectFor("amd64")
		if err != nil || src.local != x86 {
			t.Fatalf("caller changed selection: %v", err)
		}
	})
	t.Run("changed local file is refused on upload", func(t *testing.T) {
		p := elfFile(t, emX86)
		s := &Session{R: &agentFake{}, F: &Facts{}, Opts: Options{Binary: LocalBinaries(p)}}
		plan, err := s.prepareBinary(t.Context(), s.F, "amd64")
		if err != nil {
			t.Fatal(err)
		}
		s.binary = plan
		if err := os.WriteFile(p, []byte("changed after inspection"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, _, err = binaryStep(t.Context(), s)
		if err == nil || !strings.Contains(err.Error(), "SHA-256 differs") || s.staged.Binary {
			t.Fatalf("changed upload accepted: staged=%v err=%v", s.staged.Binary, err)
		}
		// Selecting again must retain the inspected digest, not reread the changed path.
		src, err := s.source("amd64")
		if err != nil || src.sha != plan.src.sha {
			t.Fatalf("selection was not cached: %v", err)
		}
	})
}

func TestCustomBinarySetRejectsAmbiguity(t *testing.T) {
	x86, arm := elfFile(t, emX86), elfFile(t, emArm)
	bad := filepath.Join(t.TempDir(), "notelf")
	if err := os.WriteFile(bad, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		paths []string
		want  string
	}{
		{"same path twice", []string{x86, x86}, "more than one --binary build for Linux amd64"},
		{"duplicate machine", []string{x86, elfFile(t, emX86)}, "more than one --binary build for Linux amd64"},
		{"unsupported machine", []string{x86, elfFile(t, 3)}, "unsupported ELF architecture"},
		{"bad second", []string{x86, bad}, "not a Linux executable"},
		{"unreadable second", []string{x86, filepath.Join(t.TempDir(), "missing")}, "cannot read --binary"},
		{"missing architecture", []string{arm}, "kedgr is built for arm64, but the server is amd64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{R: &agentFake{}, Opts: Options{Binary: LocalBinaries(tc.paths...), Build: Build{OS: "linux", Arch: "amd64", Path: x86, Release: true, Version: "v1.2.3"}}}
			// Even a matching installed digest cannot bypass validation or enable fallback.
			_, err := s.prepareBinary(t.Context(), &Facts{BinSHA: fileHash(t, x86)}, "amd64")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("custom selection error=%v; want %q", err, tc.want)
			}
		})
	}
}
