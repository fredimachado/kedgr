package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/trivy"
)

func TestFakeTrivyDirectoryPrecedence(t *testing.T) {
	previous := defaultDir
	t.Cleanup(func() { defaultDir = previous })
	envDir, compiledDir := t.TempDir(), t.TempDir()
	writeResult(t, envDir, fixtureResult{Mode: "clean"}, 11)
	writeResult(t, compiledDir, fixtureResult{Mode: "clean"}, 22)
	args := []string{"image", "--download-db-only", "--cache-dir", compiledDir,
		"--docker-host", "unix://" + filepath.ToSlash(filepath.Join(compiledDir, "docker.sock")), "--config", "fixture.yaml",
		"--ignorefile", "fixture.ignore", "--parallel", "1", "--skip-version-check",
		"--disable-telemetry", "--timeout", "10m"}
	defaultDir = compiledDir
	t.Setenv(fixtureEnv, envDir)
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("environment directory: exit %d: %s", code, stderr.String())
	}
	if got := readInvocations(t, envDir); len(got) != 1 || got[0].Generation != 11 {
		t.Fatalf("environment did not win: %+v", got)
	}
	t.Setenv(fixtureEnv, "")
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("compiled directory: exit %d: %s", code, stderr.String())
	}
	if got := readInvocations(t, compiledDir); len(got) != 1 || got[0].Generation != 22 {
		t.Fatalf("compiled directory not used: %+v", got)
	}
	defaultDir = ""
	stderr.Reset()
	if code := run(args, &stdout, &stderr); code != 2 || stderr.String() != "FAKETRIVY_DIR is required\n" {
		t.Fatalf("missing directory: exit %d: %q", code, stderr.String())
	}
}

func TestFakeTrivyPerImageResult(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(fixtureEnv, dir)
	writeResult(t, dir, fixtureResult{Mode: "clean"}, 7)
	id := "sha256:" + strings.Repeat("a", 64)
	finding := trivy.Finding{Advisory: "CVE-2090-11701", Package: "musl", Installed: "1.0", Fixed: "1.1", Severity: "HIGH"}
	body, err := json.Marshal(fixtureResult{Mode: "vulnerable", Findings: []trivy.Finding{finding}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "image-"+strings.TrimPrefix(id, "sha256:")+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"image", "--image-src", "docker", "--scanners", "vuln", "--format", "json", "--exit-code", "0",
		"--skip-db-update", "--list-all-pkgs=false", "--cache-dir", dir,
		"--docker-host", "unix://" + filepath.ToSlash(filepath.Join(dir, "docker.sock")),
		"--config", "fixture.yaml", "--ignorefile", "fixture.ignore", "--parallel", "1", "--skip-version-check", "--disable-telemetry", "--timeout", "10m", id}
	for _, overridden := range []bool{true, false} {
		wantID := id
		if !overridden {
			wantID = "sha256:" + strings.Repeat("b", 64)
		}
		args[len(args)-1] = wantID
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("scan: exit %d: %s", code, stderr.String())
		}
		got, err := trivy.ParseImage(stdout.Bytes(), wantID)
		if err != nil {
			t.Fatal(err)
		}
		if overridden && (len(got) != 1 || got[0] != finding) {
			t.Fatalf("per-image findings ignored: %+v", got)
		}
		if !overridden && len(got) != 0 {
			t.Fatalf("override leaked to another image: %+v", got)
		}
	}
}

func TestFakeTrivyContract(t *testing.T) {
	bin := buildFake(t)
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	socket := "unix://" + filepath.ToSlash(filepath.Join(dir, "docker.sock"))
	config := filepath.Join(dir, "trivy.yaml")
	ignore := filepath.Join(dir, ".trivyignore")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{config, ignore} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	imageID := "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
	updateArgs := []string{
		"image", "--download-db-only",
		"--cache-dir", cache,
		"--docker-host", socket,
		"--config", config,
		"--ignorefile", ignore,
		"--parallel", "1",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", "10m",
	}
	scanArgs := []string{
		"image",
		"--image-src", "docker",
		"--scanners", "vuln",
		"--format", "json",
		"--exit-code", "0",
		"--skip-db-update",
		"--list-all-pkgs=false",
		"--cache-dir", cache,
		"--docker-host", socket,
		"--config", config,
		"--ignorefile", ignore,
		"--parallel", "1",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", "10m",
		imageID,
	}

	writeResult(t, dir, fixtureResult{Mode: "clean"}, 1)
	updateOut, updateErr := runFake(t, bin, dir, updateArgs...)
	if updateErr != nil || len(updateOut) != 0 {
		t.Fatalf("update: out=%q err=%v", updateOut, updateErr)
	}
	inv := readInvocations(t, dir)
	if len(inv) != 1 || inv[0].ImageID != "" || inv[0].Generation != 1 || !reflect.DeepEqual(inv[0].Args, updateArgs) {
		t.Fatalf("update invocation: %+v", inv)
	}

	findings := []trivy.Finding{{
		Advisory: "CVE-2026-107891", Package: "musl", Installed: "1.2.5-r3", Fixed: "1.2.5-r4", Severity: "HIGH",
	}}
	writeResult(t, dir, fixtureResult{Mode: "vulnerable", Findings: findings}, 1)
	scanOut, scanErr := runFake(t, bin, dir, scanArgs...)
	if scanErr != nil {
		t.Fatalf("vulnerable scan: %v", scanErr)
	}
	got, err := trivy.ParseImage(scanOut, imageID)
	if err != nil {
		t.Fatalf("ParseImage vulnerable: %v\nreport=%s", err, scanOut)
	}
	if !reflect.DeepEqual(got, findings) {
		t.Fatalf("vulnerable findings = %+v, want %+v", got, findings)
	}
	inv = readInvocations(t, dir)
	if len(inv) != 2 || inv[1].ImageID != imageID || inv[1].Generation != 1 || !reflect.DeepEqual(inv[1].Args, scanArgs) {
		t.Fatalf("vulnerable invocation: %+v", inv)
	}

	writeResult(t, dir, fixtureResult{Mode: "clean"}, 1)
	cleanOut, cleanErr := runFake(t, bin, dir, scanArgs...)
	if cleanErr != nil {
		t.Fatalf("clean scan: %v", cleanErr)
	}
	got, err = trivy.ParseImage(cleanOut, imageID)
	if err != nil {
		t.Fatalf("ParseImage clean: %v\nreport=%s", err, cleanOut)
	}
	if len(got) != 0 {
		t.Fatalf("clean findings = %+v, want none", got)
	}

	writeResult(t, dir, fixtureResult{Mode: "malformed"}, 1)
	malOut, malErr := runFake(t, bin, dir, scanArgs...)
	if malErr != nil {
		t.Fatalf("malformed should exit 0 with bad JSON: %v", malErr)
	}
	if _, err := trivy.ParseImage(malOut, imageID); err == nil {
		t.Fatalf("malformed report was accepted: %q", malOut)
	}

	writeResult(t, dir, fixtureResult{Mode: "failed"}, 1)
	failOut, failErr := runFake(t, bin, dir, scanArgs...)
	var exitErr *exec.ExitError
	if !errors.As(failErr, &exitErr) || exitErr.ExitCode() == 0 || len(failOut) != 0 {
		t.Fatalf("failed mode: out=%q err=%v", failOut, failErr)
	}

	writeResult(t, dir, fixtureResult{Mode: "oversized"}, 1)
	bigOut, bigErr := runFake(t, bin, dir, scanArgs...)
	if bigErr != nil {
		t.Fatalf("oversized: %v", bigErr)
	}
	if _, err := trivy.ParseImage(bigOut, imageID); err == nil {
		t.Fatalf("oversized report was accepted (%d bytes)", len(bigOut))
	}
	if len(bigOut) <= trivy.MaxStdoutBytes {
		t.Fatalf("oversized length = %d, want > %d", len(bigOut), trivy.MaxStdoutBytes)
	}

	writeResult(t, dir, fixtureResult{Mode: "clean"}, 2)
	if _, err := runFake(t, bin, dir, updateArgs...); err != nil {
		t.Fatal(err)
	}
	inv = readInvocations(t, dir)
	if len(inv) < 2 {
		t.Fatalf("expected prior invocations retained, got %d", len(inv))
	}
	last := inv[len(inv)-1]
	if last.Generation != 2 {
		t.Fatalf("generation separation: last=%+v", last)
	}
	var sawGen1 bool
	for _, item := range inv[:len(inv)-1] {
		if item.Generation == 1 {
			sawGen1 = true
			break
		}
	}
	if !sawGen1 {
		t.Fatalf("prior generation records missing: %+v", inv)
	}

	if out, err := runFake(t, bin, dir, "image", "--help"); err == nil {
		t.Fatalf("unexpected command accepted: %q", out)
	}
	if out, err := runFake(t, bin, dir, "fs", "/"); err == nil {
		t.Fatalf("fs command accepted: %q", out)
	}
	badScan := append([]string{}, scanArgs...)
	badScan[len(badScan)-1] = "alpine:3.20"
	if out, err := runFake(t, bin, dir, badScan...); err == nil {
		t.Fatalf("tag scan accepted: %q", out)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"update timeout", replaceFlag(updateArgs, "--timeout", "nonsense")},
		{"update docker-host", replaceFlag(updateArgs, "--docker-host", "tcp://remote:2375")},
		{"scan timeout", replaceFlag(scanArgs, "--timeout", "nonsense")},
		{"scan docker-host", replaceFlag(scanArgs, "--docker-host", "tcp://remote:2375")},
	} {
		if out, err := runFake(t, bin, dir, tc.args...); err == nil {
			t.Fatalf("%s accepted: %q", tc.name, out)
		}
	}

	conn, done := startBlocked(t, bin, dir, listenBlock(t, dir), scanArgs, 3)
	waitEntered(t, conn, done)
	select {
	case res := <-done:
		conn.Close()
		t.Fatalf("blocked invocation exited before release: out=%q err=%v", res.out, res.err)
	default:
	}
	if _, err := io.WriteString(conn, "release\n"); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("blocked after release: %v", res.err)
		}
		got, err := trivy.ParseImage(res.out, imageID)
		if err != nil || len(got) != 0 {
			t.Fatalf("blocked report: %+v err=%v", got, err)
		}
	case <-time.After(time.Minute):
		t.Fatal("blocked invocation did not exit after release")
	}
	inv = readInvocations(t, dir)
	if inv[len(inv)-1].Generation != 3 || inv[len(inv)-1].ImageID != imageID {
		t.Fatalf("blocked invocation record: %+v", inv[len(inv)-1])
	}

	cut, cutDone := startBlocked(t, bin, dir, listenBlock(t, dir), scanArgs, 4)
	waitEntered(t, cut, cutDone)
	if err := cut.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-cutDone:
		var ee *exec.ExitError
		if !errors.As(res.err, &ee) || ee.ExitCode() == 0 || len(res.out) != 0 {
			t.Fatalf("cut after acknowledgement: out=%q err=%v", res.out, res.err)
		}
	case <-time.After(time.Minute):
		t.Fatal("cut blocked invocation did not exit")
	}
}

type runResult struct {
	out []byte
	err error
}

func buildFake(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "faketrivy")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command("go", "build", "-race=false", "-buildvcs=false", "-o", out, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if body, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build faketrivy: %v\n%s", err, body)
	}
	return out
}

func writeResult(t *testing.T, dir string, result fixtureResult, generation int) {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "result.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "generation"), []byte(strconv.Itoa(generation)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readInvocations(t *testing.T, dir string) []invocation {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "invocations.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out []invocation
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("invocations: %v\n%s", err, data)
	}
	return out
}

func replaceFlag(args []string, name, value string) []string {
	out := append([]string{}, args...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] == name {
			out[i+1] = value
			return out
		}
	}
	panic("flag " + name + " missing")
}

func listenBlock(t *testing.T, dir string) <-chan net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.WriteFile(filepath.Join(dir, "block.addr"), []byte(ln.Addr().String()), 0o600); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- conn
	}()
	return accepted
}

func startBlocked(t *testing.T, bin, dir string, accepted <-chan net.Conn, args []string, generation int) (net.Conn, <-chan runResult) {
	t.Helper()
	writeResult(t, dir, fixtureResult{Mode: "blocked"}, generation)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), fixtureEnv+"="+dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan runResult, 1)
	joined := make(chan struct{})
	go func() {
		err := cmd.Wait()
		if err != nil && stderr.Len() > 0 {
			err = errors.Join(err, errors.New(strings.TrimSpace(stderr.String())))
		}
		done <- runResult{out: stdout.Bytes(), err: err}
		close(joined)
	}()
	var mu sync.Mutex
	var conn net.Conn
	t.Cleanup(func() {
		mu.Lock()
		c := conn
		mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		cancel()
		select {
		case <-joined:
		case <-time.After(time.Minute):
			_ = cmd.Process.Kill()
			<-joined
		}
	})
	select {
	case c := <-accepted:
		mu.Lock()
		conn = c
		mu.Unlock()
		return c, done
	case res := <-done:
		t.Fatalf("blocked invocation finished before acknowledgement: out=%q err=%v", res.out, res.err)
	case <-time.After(time.Minute):
		t.Fatal("blocked invocation never acknowledged entry")
	}
	panic("unreachable")
}

func waitEntered(t *testing.T, conn net.Conn, done <-chan runResult) {
	t.Helper()
	ack := make(chan string, 1)
	ackErr := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			ackErr <- err
			return
		}
		ack <- line
	}()
	select {
	case line := <-ack:
		if line != "entered\n" {
			t.Fatalf("acknowledgement = %q", line)
		}
	case err := <-ackErr:
		t.Fatalf("acknowledgement read failed: %v", err)
	case res := <-done:
		t.Fatalf("blocked invocation finished without acknowledgement: out=%q err=%v", res.out, res.err)
	case <-time.After(time.Minute):
		t.Fatal("blocked invocation never sent acknowledgement")
	}
}

func runFake(t *testing.T, bin, dir string, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), fixtureEnv+"="+dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil && stderr.Len() > 0 {
		err = errors.Join(err, errors.New(strings.TrimSpace(stderr.String())))
	}
	return stdout.Bytes(), err
}
