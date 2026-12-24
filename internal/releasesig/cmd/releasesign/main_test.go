package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/releasesig"
)

// testSeed is a test-only signing seed; no release trusts it.
var testSeed = bytes.Repeat([]byte{9}, ed25519.SeedSize)

func TestMain(m *testing.M) {
	if os.Getenv("RELEASESIGN_TEST_HELPER") == "1" {
		os.Exit(run(os.Args[1:], os.Stdin, os.Getenv, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func testPublic(seed []byte) []byte {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

func invoke(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(""), func(k string) string { return env[k] }, &out, &errOut)
	return code, out.String(), errOut.String()
}

// release writes a checksums.txt and returns the directory.
func release(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	sums := strings.Repeat("1", 64) + "  kedgr-linux-amd64\n" + strings.Repeat("2", 64) + "  kedgr-linux-arm64\n"
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writePublic(t *testing.T, dir string, seed []byte) string {
	t.Helper()
	p := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(p, []byte("pub:"+b64(testPublic(seed))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSignThenVerifyWithAPublicKeyFile(t *testing.T) {
	dir := release(t)
	sums, sig := filepath.Join(dir, "checksums.txt"), filepath.Join(dir, "checksums.txt.sig")
	code, _, stderr := invoke(t, map[string]string{"RELEASE_SIGNING_KEY": "seed:" + b64(testSeed)}, "sign", "v1.0.0", sums, sig)
	if code != 0 {
		t.Fatalf("sign = %d: %s", code, stderr)
	}
	content, err := os.ReadFile(sig)
	if err != nil {
		t.Fatal(err)
	}
	sumBytes, _ := os.ReadFile(sums)
	if err := releasesig.Verify([]ed25519.PublicKey{testPublic(testSeed)}, "v1.0.0", sumBytes, content); err != nil {
		t.Fatalf("the written signature does not verify: %v", err)
	}
	code, stdout, stderr := invoke(t, nil, "verify", "--public-key-file", writePublic(t, dir, testSeed), "v1.0.0", sums, sig)
	if code != 0 || stdout != "checksums.txt.sig verifies for v1.0.0\n" {
		t.Fatalf("verify = %d %q %q", code, stdout, stderr)
	}
}

func TestSignRefusesAMissingOrBadSeed(t *testing.T) {
	dir := release(t)
	sums := filepath.Join(dir, "checksums.txt")
	shape := "RELEASE_SIGNING_KEY is not seed:<base64 of a 32-byte Ed25519 seed>\n"
	for _, tc := range []struct{ name, value, want string }{
		{"missing", "", "RELEASE_SIGNING_KEY is not set\n"},
		{"a public key", "pub:" + b64(testPublic(testSeed)), "RELEASE_SIGNING_KEY holds a public key (pub:), not the seed (seed:)\n"},
		{"no label", b64(testSeed), shape},
		{"not base64", "seed:not base64!", shape},
		{"31 bytes", "seed:" + b64(testSeed[:31]), shape},
		{"a 64-byte private key", "seed:" + b64(ed25519.NewKeyFromSeed(testSeed)), shape},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig := filepath.Join(t.TempDir(), "checksums.txt.sig")
			code, stdout, stderr := invoke(t, map[string]string{"RELEASE_SIGNING_KEY": tc.value}, "sign", "v1.0.0", sums, sig)
			if code != 1 || stderr != tc.want || stdout != "" {
				t.Fatalf("sign = %d %q %q", code, stdout, stderr)
			}
			if tc.value != "" && strings.Contains(stderr, tc.value) {
				t.Fatal("the refusal repeats the secret")
			}
			if _, err := os.Stat(sig); !os.IsNotExist(err) {
				t.Fatalf("a signature was written: %v", err)
			}
		})
	}
}

func TestVerifyRefusals(t *testing.T) {
	dir := release(t)
	sums := filepath.Join(dir, "checksums.txt")
	sumBytes, _ := os.ReadFile(sums)
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.sig", releasesig.Sign(testSeed, "v1.0.0", sumBytes))
	other := bytes.Repeat([]byte{8}, ed25519.SeedSize)
	pub := writePublic(t, dir, testSeed)
	flipped := bytes.Clone(sumBytes)
	flipped[0] ^= 1
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"another version", []string{"verify", "--public-key-file", pub, "v1.0.1", sums, good}, "checksums.txt.sig does not sign this checksums.txt for v1.0.1 with the release key\n"},
		{"a changed byte", []string{"verify", "--public-key-file", pub, "v1.0.0", write("flipped.txt", flipped), good}, "checksums.txt.sig does not sign this checksums.txt for v1.0.0 with the release key\n"},
		{"another key", []string{"verify", "--public-key-file", writePublic(t, t.TempDir(), other), "v1.0.0", sums, good}, "checksums.txt.sig does not sign this checksums.txt for v1.0.0 with the release key\n"},
		{"a malformed signature", []string{"verify", "--public-key-file", pub, "v1.0.0", sums, write("bad.sig", []byte("nope\n"))}, "checksums.txt.sig is not a release signature\n"},
		{"a missing signature", []string{"verify", "--public-key-file", pub, "v1.0.0", sums, filepath.Join(dir, "none.sig")}, "cannot read the signature file\n"},
		{"a missing checksums.txt", []string{"verify", "--public-key-file", pub, "v1.0.0", filepath.Join(dir, "none.txt"), good}, "cannot read the checksums file\n"},
		{"a bad public key file", []string{"verify", "--public-key-file", write("bad.pub", []byte("pub:short\n")), "v1.0.0", sums, good}, "the public key file does not hold one line pub:<base64 of a 32-byte Ed25519 public key>\n"},
		{"an unlabelled public key file", []string{"verify", "--public-key-file", write("bare.pub", []byte(b64(testPublic(testSeed))+"\n")), "v1.0.0", sums, good}, "the public key file does not hold one line pub:<base64 of a 32-byte Ed25519 public key>\n"},
		{"a seed in the public key file", []string{"verify", "--public-key-file", write("seed.pub", []byte("seed:"+b64(testSeed)+"\n")), "v1.0.0", sums, good}, "the public key file holds a seed (seed:), not a public key (pub:): discard that key pair\n"},
		{"a missing public key file", []string{"verify", "--public-key-file", filepath.Join(dir, "none.pub"), "v1.0.0", sums, good}, "cannot read the public key file\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := invoke(t, nil, tc.args...)
			if code != 1 || stderr != tc.want || stdout != "" {
				t.Fatalf("verify = %d %q %q", code, stdout, stderr)
			}
		})
	}
}

// Without --public-key-file, verify trusts the keys compiled into the CLI, so a test key is never accepted.
func TestVerifyUsesTheEmbeddedKeys(t *testing.T) {
	dir := release(t)
	sums := filepath.Join(dir, "checksums.txt")
	sumBytes, _ := os.ReadFile(sums)
	sig := filepath.Join(dir, "checksums.txt.sig")
	if err := os.WriteFile(sig, releasesig.Sign(testSeed, "v1.0.0", sumBytes), 0o644); err != nil {
		t.Fatal(err)
	}
	want := "checksums.txt.sig does not sign this checksums.txt for v1.0.0 with the release key\n"
	if len(releasesig.Keys) == 0 {
		want = "internal/releasesig embeds no release signing key\n"
	}
	code, stdout, stderr := invoke(t, nil, "verify", "v1.0.0", sums, sig)
	if code != 1 || stderr != want || stdout != "" {
		t.Fatalf("verify = %d %q %q", code, stdout, stderr)
	}
}

func TestKeygenPrintsASeedAndItsPublicKey(t *testing.T) {
	code, stdout, stderr := invoke(t, nil, "keygen")
	if code != 0 {
		t.Fatalf("keygen = %d: %s", code, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	// The failures name the property only: keygen's output holds a seed, which never goes into a log.
	if len(lines) != 2 {
		t.Fatalf("keygen printed %d lines, want 2", len(lines))
	}
	if !strings.HasPrefix(lines[0], "seed:") {
		t.Fatal("keygen's first line does not start with seed:")
	}
	if !strings.HasPrefix(lines[1], "pub:") {
		t.Fatal("keygen's second line does not start with pub:")
	}
	seed, err1 := base64.StdEncoding.DecodeString(strings.TrimPrefix(lines[0], "seed:"))
	pub, err2 := base64.StdEncoding.DecodeString(strings.TrimPrefix(lines[1], "pub:"))
	switch {
	case err1 != nil || len(seed) != ed25519.SeedSize:
		t.Fatal("keygen's seed is not the base64 of a 32-byte seed")
	case err2 != nil:
		t.Fatal("keygen's public key is not base64")
	case !bytes.Equal(pub, testPublic(seed)):
		t.Fatal("keygen's public key is not the seed's")
	}
	_, again, _ := invoke(t, nil, "keygen")
	if again == stdout {
		t.Fatal("keygen repeated a key")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"sign"}, {"sign", "v1", "a"}, {"verify", "v1", "a"}, {"verify", "--public-key-file"}, {"keygen", "x"}, {"embedded-keys", "extra"}, {"other"}} {
		code, stdout, stderr := invoke(t, nil, args...)
		if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "usage: releasesign ") {
			t.Errorf("%q = %d, %d bytes on stdout, stderr %q", args, code, len(stdout), stderr)
		}
	}
}

func TestEmbeddedKeys(t *testing.T) {
	realFile, err := os.ReadFile("../../releasesig.go")
	if err != nil {
		t.Fatal(err)
	}
	var realKeys string
	for _, key := range releasesig.Keys {
		realKeys += releasesig.EncodePublicKey(key) + "\n"
	}
	k1 := releasesig.EncodePublicKey(testPublic(testSeed))
	k2 := releasesig.EncodePublicKey(testPublic(bytes.Repeat([]byte{8}, len(testSeed))))
	call := func(args string) string { return "mustKeys(parseKeys(" + args + "))" }
	declaration := func(args string) string { return "var Keys = " + call(args) + "\n" }
	grouped := "var (\nKeys = " + call("\""+k2+"\"") + "\n)\n"
	for _, tc := range []struct {
		name, source, want string
		code               int
	}{
		{"real file", string(realFile), realKeys, 0},
		{"grouped declaration", "package releasesig\n" + grouped, k2 + "\n", 0},
		{"two keys", "package releasesig\n" + declaration("\""+k1+"\", \""+k2+"\""), k1 + "\n" + k2 + "\n", 0},
		{"block comment", "package releasesig\n/*\n" + declaration("\""+k1+"\"") + "*/\n" + grouped, k2 + "\n", 0},
		{"line comment", "package releasesig\n// " + declaration("\""+k1+"\"") + grouped, k2 + "\n", 0},
		{"no Keys", "package releasesig\n", "", 1},
		{"no arguments", "package releasesig\n" + declaration(""), "", 1},
		{"nonliteral argument", "package releasesig\n" + declaration("someConst"), "", 1},
		{"another initializer", "package releasesig\nvar Keys = somethingElse(\"" + k1 + "\")", "", 1},
		{"short key", "package releasesig\n" + declaration("\"pub:short\""), "", 1},
		{"seed", "package releasesig\n" + declaration("\""+releasesig.EncodeSeed(testSeed)+"\""), "", 1},
		{"invalid source", "package releasesig\nvar (", "", 1},
		{"valid then invalid", "package releasesig\n" + declaration("\""+k1+"\", \"pub:short\""), "", 1},
		{"duplicate Keys", "package releasesig\n" + declaration("\""+k1+"\"") + declaration("\""+k2+"\""), "", 1},
		{"multiple names", "package releasesig\nvar Keys, Other = " + call("\""+k1+"\""), "", 1},
		{"multiple values", "package releasesig\nvar Keys = " + call("\""+k1+"\"") + ", other", "", 1},
		{"expanded arguments", "package releasesig\n" + declaration("\""+k1+"\"..."), "", 1},
		{"raw literal", "package releasesig\n" + declaration("`"+k1+"`"), k1 + "\n", 0},
		{"local Keys", "package releasesig\nfunc example() { " + declaration("\""+k1+"\"") + "}", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{"embedded-keys"}, strings.NewReader(tc.source), func(string) string { return "" }, &stdout, &stderr)
			wantErr := ""
			if tc.code != 0 {
				wantErr = "cannot read embedded release public keys\n"
			}
			if code != tc.code || stdout.String() != tc.want || stderr.String() != wantErr {
				t.Fatalf("embedded-keys = %d %q %q, want %d %q %q", code, stdout.String(), stderr.String(), tc.code, tc.want, wantErr)
			}
		})
	}
}
