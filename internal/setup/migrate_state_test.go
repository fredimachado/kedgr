package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

const (
	movedAttempt   = "00112233445566ff"
	earlierAttempt = "ffeeddccbbaa9988"
)

var movedBytes = []byte("the moved state.db")

func movedSHA() string { sum := sha256.Sum256(movedBytes); return hex.EncodeToString(sum[:]) }

// movedFake is the target of a moved install. It answers the path probe with stateDB, handoff-state with probe, and the
// upload script with uploadCode; it records each script and what the upload received. installed makes a successful upload
// of a fresh copy leave the state in place, as the real script does.
type movedFake struct {
	stateDB    bool
	probe      state.HandoffProbe
	probeCode  int
	edit       func(string) string // rewrites handoff-state's line, when set
	uploadCode int
	publishes  int    // runs of the publish script of an installed copy
	publishErr int    // its exit code
	staged     Result // the answer to the staged binary probe
	volumes    Result // the answer to the volume check
	hostname   Result // the answer to the server hostname probe
	nodeLabels Result // the answer to the node labels probe
	scripts    []string
	uploads    [][]byte
	onDisk     []bool
}

func (*movedFake) Target() string { return "ops@s1" }

func (f *movedFake) Run(_ context.Context, script string, stdin io.Reader) (Result, error) {
	f.scripts = append(f.scripts, script)
	switch {
	case strings.HasPrefix(script, "# hosted path probe"):
		out := "state_dir_stat=kedgr:kedgr 700\nkey_stat=32 kedgr:kedgr 600\n"
		if f.stateDB {
			out += "state_db=yes\n"
		}
		return Result{Stdout: []byte(out)}, nil
	case strings.HasPrefix(script, "# read handoff state"):
		line, err := EncodeHandoffState(f.probe)
		if f.edit != nil {
			line = []byte(f.edit(string(line)))
		}
		return Result{Code: f.probeCode, Stdout: line}, err
	case strings.HasPrefix(script, "# staged binary probe"):
		return f.staged, nil
	case strings.HasPrefix(script, "# read move volumes"):
		return f.volumes, nil
	case strings.HasPrefix(script, "# read server hostname"):
		return f.hostname, nil
	case strings.HasPrefix(script, "# read node labels"):
		return f.nodeLabels, nil
	case strings.HasPrefix(script, "# publish moved state"):
		f.publishes++
		return Result{Code: f.publishErr}, nil
	case strings.Contains(script, "handoff-adopt"):
		_, disk := stdin.(diskInput)
		in, err := io.ReadAll(stdin)
		f.uploads, f.onDisk = append(f.uploads, in), append(f.onDisk, disk)
		if err == nil && f.uploadCode == 0 && !strings.Contains(script, "handoff-swap") {
			// A fresh copy is now the parked target's state.
			f.stateDB = true
			f.probe = parkedCopy(movedAttempt, 0, 0)
		}
		return Result{Code: f.uploadCode}, err
	}
	return Result{}, nil // key and directory preparation
}

func parkedCopy(attempt string, importing, done int) state.HandoffProbe {
	return state.HandoffProbe{HasRow: true, Handoff: state.Handoff{Phase: state.HandoffParked, Side: state.HandoffTarget, Attempt: attempt},
		Importing: importing, Done: done, KeyID: "c42f09266aabacab",
		Tokens: []state.FileToken{{Name: "admin", Digest: strings.Repeat("d", 64), Scope: "admin"}, {Name: "claude", Digest: strings.Repeat("e", 64), Scope: "deploy", Agent: true}}}
}

func movedSession(f *movedFake) *Session {
	return &Session{R: f, Opts: Options{Project: "shop", Env: "p5", State: bytes.Clone(movedBytes), StateAttempt: movedAttempt, StateSHA256: movedSHA()}}
}

// The key step puts the moved state in place after the key and the directories, and only on a move; a refusal of the
// install fails the step (plan-39 slice 6, C39-7).
func TestKeyStepInstallsMovedStateAfterTheKey(t *testing.T) {
	ctx := context.Background()
	f := &movedFake{}
	s := movedSession(f)
	s.F = &Facts{}
	status, detail, err := keyStep(ctx, s)
	if err != nil || status != StatusChanged || !strings.HasSuffix(detail, "; installed the state from the source") || len(f.uploads) != 1 {
		t.Fatalf("key step = %q %q %v, %d uploads", status, detail, err, len(f.uploads))
	}
	if last := f.scripts[len(f.scripts)-1]; !strings.Contains(last, "handoff-adopt") {
		t.Fatalf("the last script is not the upload: %q", last)
	}

	dry := &movedFake{}
	s = movedSession(dry)
	s.F, s.DryRun = &Facts{}, true
	if status, detail, err := keyStep(ctx, s); err != nil || status != StatusWouldChange || !strings.HasSuffix(detail, "; would install the state from the source") || len(dry.uploads) != 0 {
		t.Fatalf("dry run = %q %q %v, %d uploads", status, detail, err, len(dry.uploads))
	}

	claimed := &movedFake{stateDB: true, probe: parkedCopy(earlierAttempt, 1, 0)}
	s = movedSession(claimed)
	s.F = &Facts{}
	if _, _, err := keyStep(ctx, s); err != errStateClaimed || len(claimed.uploads) != 0 {
		t.Fatalf("claimed copy: %v, %d uploads", err, len(claimed.uploads))
	}

	plain := &movedFake{stateDB: true}
	s = movedSession(plain)
	s.F, s.Opts.State = &Facts{}, nil
	if _, _, err := keyStep(ctx, s); err != nil || slices.ContainsFunc(plain.scripts, func(s string) bool { return strings.HasPrefix(s, "# read handoff state") }) {
		t.Fatalf("setup without a move: %v, scripts %q", err, plain.scripts)
	}
}

// The moved state goes in place by what the target holds (plan-39 slice 6, C39-1, C39-2, C39-6, C39-16).
func TestMovedStateCases(t *testing.T) {
	for _, tc := range []struct {
		name          string
		stateDB       bool
		probe         state.HandoffProbe
		changed       bool
		detail, err   string
		upload, swaps bool
	}{
		{"no state", false, state.HandoffProbe{}, true, "installed the state from the source", "", true, false},
		{"this attempt's copy", true, parkedCopy(movedAttempt, 0, 0), false, "the state from the source is already installed", "", false, false},
		{"an earlier attempt's copy", true, parkedCopy(earlierAttempt, 0, 0), true, "replaced a stopped copy of an earlier attempt", "", true, true},
		{"an earlier copy with imports", true, parkedCopy(earlierAttempt, 1, 0), false, "", errStateClaimed.Error(), false, false},
		{"an earlier copy with a done volume", true, parkedCopy(earlierAttempt, 0, 1), false, "", errStateClaimed.Error(), false, false},
		{"state of its own", true, state.HandoffProbe{KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}, false, "", errStateExists.Error(), false, false},
		{"a source copy", true, state.HandoffProbe{HasRow: true, Handoff: state.Handoff{Phase: state.HandoffParked, Side: state.HandoffSource, Attempt: movedAttempt}, KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}, false, "", errStateExists.Error(), false, false},
		{"an arrived copy", true, state.HandoffProbe{HasRow: true, Handoff: state.Handoff{Phase: state.HandoffArrived, Side: state.HandoffTarget, Attempt: earlierAttempt}, KeyID: "c42f09266aabacab", Tokens: []state.FileToken{}}, false, "", errStateExists.Error(), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &movedFake{stateDB: tc.stateDB, probe: tc.probe}
			changed, detail, err := movedSession(f).installMovedState(context.Background())
			if changed != tc.changed || detail != tc.detail || (err == nil) != (tc.err == "") || err != nil && err.Error() != tc.err {
				t.Fatalf("install = %t %q %v, want %t %q %q", changed, detail, err, tc.changed, tc.detail, tc.err)
			}
			if got := len(f.uploads) == 1; got != tc.upload {
				t.Fatalf("%d uploads, want upload %t", len(f.uploads), tc.upload)
			}
			if tc.upload && (!bytes.Equal(f.uploads[0], movedBytes) || !f.onDisk[0]) {
				t.Fatalf("upload %q on disk %t, want the state staged on disk", f.uploads[0], f.onDisk[0])
			}
			if swapped := slices.ContainsFunc(f.scripts, func(s string) bool { return strings.Contains(s, "handoff-swap") }); swapped != tc.swaps {
				t.Fatalf("swap %t, want %t", swapped, tc.swaps)
			}
		})
	}
}

// An install cut at any point is finished by a re-run: a failed upload of a fresh copy leaves no state and the re-run
// uploads again; once the copy is in place a re-run uploads nothing. A cut swap of an earlier attempt's copy re-uploads the
// .next copy over the leftover, adopts it and swaps again (slice 6 Q2).
func TestInstallInterruptedAtEachBoundary(t *testing.T) {
	ctx := context.Background()
	f := &movedFake{uploadCode: 1}
	if _, _, err := movedSession(f).installMovedState(ctx); err == nil || f.stateDB {
		t.Fatalf("a failed upload: %v, state %t", err, f.stateDB)
	}
	f.uploadCode = movedStateCut
	if _, _, err := movedSession(f).installMovedState(ctx); err != errStateUpload {
		t.Fatalf("a cut upload: %v, want %v", err, errStateUpload)
	}
	f.uploadCode = 0
	if changed, _, err := movedSession(f).installMovedState(ctx); err != nil || !changed || !f.stateDB {
		t.Fatalf("re-run: %t %v", changed, err)
	}
	if changed, detail, err := movedSession(f).installMovedState(ctx); err != nil || changed || detail != "the state from the source is already installed" || len(f.uploads) != 3 {
		t.Fatalf("after the install: %t %q %v, %d uploads", changed, detail, err, len(f.uploads))
	}

	// Before adopt, after adopt, or after the swap started: the earlier copy is still state.db, so the re-run starts over.
	stale := &movedFake{stateDB: true, probe: parkedCopy(earlierAttempt, 0, 0), uploadCode: 1}
	for range 3 {
		if _, _, err := movedSession(stale).installMovedState(ctx); err == nil {
			t.Fatal("a cut swap succeeded")
		}
	}
	stale.uploadCode = 0
	if changed, _, err := movedSession(stale).installMovedState(ctx); err != nil || !changed || len(stale.uploads) != 4 {
		t.Fatalf("re-run after cut swaps: %t %v, %d uploads", changed, err, len(stale.uploads))
	}
	for _, s := range stale.scripts {
		if strings.Contains(s, "handoff-adopt") && !strings.Contains(s, "rm -f \"$f\" \"$f-wal\" \"$f-shm\" \"$f-journal\"\ncat > \"$f\"") {
			t.Fatalf("a re-run does not upload over the leftover .next: %q", s)
		}
	}
	// Once the swap is done, the probe finds this attempt's copy.
	stale.probe = parkedCopy(movedAttempt, 0, 0)
	if changed, _, err := movedSession(stale).installMovedState(ctx); err != nil || changed || len(stale.uploads) != 4 {
		t.Fatalf("after the swap: %t %v", changed, err)
	}
}

// The moved state's script, run in sh with fakes for the server's commands: it uploads, checks the SHA-256 and adopts
// before anything else, renames a fresh copy into place, and for an earlier attempt's copy stops the agent only after the
// adopt and starts it again on every exit path, the swap's failure included.
func TestStaleCopySwapScriptOrder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script needs sh")
	}
	run := func(t *testing.T, earlier, failAt string, in []byte, existing bool) (string, int, string) {
		t.Helper()
		dir := t.TempDir()
		bin, stateDir := filepath.Join(dir, "bin"), filepath.Join(dir, "state")
		for _, d := range []string{bin, stateDir} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if existing {
			if err := os.WriteFile(filepath.Join(stateDir, "state.db"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		log := filepath.Join(dir, "log")
		fake := func(name, body string) {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		fake("chown", "exit 0\n")
		fake("systemctl", "echo \"systemctl $1\" >> \"$LOG\"\n[ \"$1\" = is-active ] && echo active\nexit 0\n")
		// The fake publish does what handoff-publish does: refuse with 4 beside a state.db, otherwise rename the copy.
		fake("setpriv", "shift 3\necho \"$3\" >> \"$LOG\"\n[ \"$3\" = \"$FAIL_AT\" ] && exit 1\n"+
			"if [ \"$3\" = handoff-publish ]; then [ ! -e \"$6/state.db\" ] || exit 4; mv \"$6/state.db.part\" \"$6/state.db\"; fi\nexit 0\n")
		script := strings.ReplaceAll(movedStateScript((&Session{}).helperBinary(), scope.ID{Project: "shop", Environment: "p5"}, stateDir, movedAttempt, movedSHA(), earlier), "/usr/local/bin/kedgr", "kedgr")
		cmd := exec.Command("sh", "-c", script)
		cmd.Stdin = bytes.NewReader(in)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "LOG="+log, "FAIL_AT="+failAt)
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(log) // An absent log means no fake ran, which the comparison reports.
		entries, err := os.ReadDir(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return strings.Join(strings.Fields(string(b)), ","), code, strings.Join(names, ",")
	}
	if got, code, files := run(t, "", "", movedBytes, false); got != "handoff-adopt,handoff-publish" || code != 0 || files != "state.db" {
		t.Fatalf("fresh copy: ran %q, exit %d, files %q", got, code, files)
	}
	// Only the publish helper, which syncs the directory before it succeeds, puts the copy in place (review S6-F4).
	if got, code, files := run(t, "", "handoff-publish", movedBytes, false); got != "handoff-adopt,handoff-publish" || code == 0 || files != "state.db.part" {
		t.Fatalf("a failed publish: ran %q, exit %d, files %q, want the copy left at its staged name", got, code, files)
	}
	if got, code, files := run(t, "", "", movedBytes[:4], false); got != "" || code != movedStateCut || files != "" {
		t.Fatalf("cut upload: ran %q, exit %d, files %q", got, code, files)
	}
	if got, code, _ := run(t, earlierAttempt, "", movedBytes, false); got != "handoff-adopt,systemctl,is-active,systemctl,stop,handoff-swap,systemctl,start" || code != 0 {
		t.Fatalf("earlier copy: ran %q, exit %d", got, code)
	}
	if got, code, _ := run(t, earlierAttempt, "handoff-swap", movedBytes, false); got != "handoff-adopt,systemctl,is-active,systemctl,stop,handoff-swap,systemctl,start" || code == 0 {
		t.Fatalf("a failed swap: ran %q, exit %d, want the agent started again", got, code)
	}
	if got, code, _ := run(t, earlierAttempt, "handoff-adopt", movedBytes, false); got != "handoff-adopt" || code == 0 {
		t.Fatalf("a failed adopt: ran %q, exit %d, want the agent left running", got, code)
	}
	if got, code, files := run(t, "", "", movedBytes, true); got != "handoff-adopt,handoff-publish" || code != movedStateExists || files != "state.db,state.db.part" {
		t.Fatalf("a state.db that appeared: ran %q, exit %d, files %q, want it kept", got, code, files)
	}
}

// A re-run that finds this attempt's copy already installed runs the publish helper again, which syncs the state
// directory, so a copy whose rename was not yet durable when the last run failed becomes durable before setup goes on
// (review S6-F4). A dry run changes nothing.
func TestInstalledCopyIsSyncedOnARerun(t *testing.T) {
	ctx := context.Background()
	f := &movedFake{stateDB: true, probe: parkedCopy(movedAttempt, 0, 0)}
	if changed, detail, err := movedSession(f).installMovedState(ctx); err != nil || changed || detail != "the state from the source is already installed" || f.publishes != 1 {
		t.Fatalf("re-run = %t %q %v, %d publishes", changed, detail, err, f.publishes)
	}
	if s := f.scripts[len(f.scripts)-1]; !strings.Contains(s, "handoff-publish 'shop' 'p5' '/var/lib/kedgr/environments/shop/p5/state'") {
		t.Fatalf("the publish script is %q", s)
	}
	f.publishErr = 1
	if _, _, err := movedSession(f).installMovedState(ctx); err == nil || f.publishes != 2 {
		t.Fatalf("a failed sync: %v, %d publishes", err, f.publishes)
	}
	dry := &movedFake{stateDB: true, probe: parkedCopy(movedAttempt, 0, 0)}
	s := movedSession(dry)
	s.DryRun = true
	if _, _, err := s.installMovedState(ctx); err != nil || dry.publishes != 0 {
		t.Fatalf("dry run: %v, %d publishes", err, dry.publishes)
	}
}

// An adoption interrupted while SQLite held the staged copy open leaves its WAL, SHM or journal sidecar beside it. A
// retry recreates the staged copy and its sidecars as a unit, so the adopt opens a clean copy, and it never touches the
// live state.db or its sidecars (review S6-F2).
func TestRetryRecreatesTheStagedCopyWithItsSidecars(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script needs sh")
	}
	for _, c := range []struct{ name, earlier, staged string }{
		{"fresh", "", "state.db.part"},
		{"earlier copy", earlierAttempt, "state.db.next-" + movedAttempt},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, stateDir := filepath.Join(dir, "bin"), filepath.Join(dir, "state")
			for _, d := range []string{bin, stateDir} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			left := []string{c.staged, c.staged + "-wal", c.staged + "-shm", c.staged + "-journal"}
			var live []string // the running agent's state, beside an earlier attempt's copy
			if c.earlier != "" {
				live = []string{"state.db", "state.db-wal", "state.db-shm"}
			}
			for _, name := range append(slices.Clone(left), live...) {
				if err := os.WriteFile(filepath.Join(stateDir, name), []byte("left "+name), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fake := func(name, body string) {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			fake("chown", "exit 0\n")
			fake("systemctl", "exit 0\n")
			// The fake adopt refuses a staged copy with a sidecar beside it, as state.AdoptCopy does.
			fake("setpriv", "shift 3\n[ \"$3\" = handoff-adopt ] || exit 0\n"+
				"for s in -wal -shm -journal; do [ ! -e \"$6$s\" ] || { echo \"sidecar $6$s\" >&2; exit 1; }; done\n")
			script := strings.ReplaceAll(movedStateScript((&Session{}).helperBinary(), scope.ID{Project: "shop", Environment: "p5"}, stateDir, movedAttempt, movedSHA(), c.earlier), "/usr/local/bin/kedgr", "kedgr")
			cmd := exec.Command("sh", "-c", script)
			cmd.Stdin = bytes.NewReader(movedBytes)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("the retry failed: %v: %s", err, out)
			}
			for _, name := range live {
				if b, err := os.ReadFile(filepath.Join(stateDir, name)); err != nil || string(b) != "left "+name {
					t.Errorf("the live %s became %q (%v)", name, b, err)
				}
			}
		})
	}
}

// The helpers of a run that plans a new binary run the staged kedgr.new while it is executable and has the planned
// SHA-256, and the live binary otherwise; a run with nothing to install always runs the live binary (review S6-F1).
func TestHelperBinaryIsTheVerifiedStagedOne(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script needs sh")
	}
	staged := []byte("the staged kedgr")
	sum := sha256.Sum256(staged)
	sha := hex.EncodeToString(sum[:])
	planned := binaryPlan{src: &binarySource{local: "kedgr", sha: sha}, digest: verifiedDigest(sha)}
	installed := planned
	installed.installed = true
	for _, c := range []struct {
		name string
		plan binaryPlan
		live bool
		next []byte
		mode os.FileMode
		want string
	}{
		{"no live binary, staged copy verified", planned, false, staged, 0o755, "kedgr.new"},
		{"live binary, staged copy verified", planned, true, staged, 0o755, "kedgr.new"},
		{"staged copy with another SHA-256", planned, false, []byte("another kedgr"), 0o755, "kedgr"},
		{"staged copy not executable", planned, true, staged, 0o644, "kedgr"},
		{"no staged copy", planned, true, nil, 0, "kedgr"},
		{"binary already installed", installed, true, staged, 0o755, "kedgr"},
		{"no binary plan", binaryPlan{}, true, staged, 0o755, "kedgr"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "kedgr")
			if c.live {
				if err := os.WriteFile(bin, []byte("the live kedgr"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if c.next != nil {
				if err := os.WriteFile(bin+".new", c.next, c.mode); err != nil {
					t.Fatal(err)
				}
			}
			script := strings.ReplaceAll((&Session{binary: c.plan}).helperBinary(), binPath, bin) + "echo \"$h\"\n"
			out, err := exec.Command("sh", "-c", script).Output()
			if want := filepath.Join(dir, c.want) + "\n"; err != nil || string(out) != want {
				t.Fatalf("helpers run %q (%v), want %q", out, err, want)
			}
		})
	}
}

// A move's token step gives the hosted entry exactly the file tokens of the installed state, and creates none.
func TestTokenStepInstallsSourceFileTokens(t *testing.T) {
	f := &movedFake{stateDB: true, probe: parkedCopy(movedAttempt, 0, 0)}
	s := movedSession(f)
	s.Opts.Network, s.Opts.ListenIP, s.Opts.ListenPort = "p5net", net.ParseIP("10.0.0.2"), 7710
	status, detail, err := tokenStep(context.Background(), s)
	if err != nil || status != StatusOK || detail != "kept the 2 tokens of the moved environment" || s.Token != "" || s.newToken != nil {
		t.Fatalf("token step = %q %q %v, token %q", status, detail, err, s.Token)
	}
	cfg, err := s.desiredFile(&Facts{})
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Environments[len(cfg.Environments)-1]
	if len(h.Tokens) != 2 || h.Tokens[0].Name != "admin" || h.Tokens[1].Name != "claude" || !h.Tokens[1].Agent || h.Tokens[1].Scope != "deploy" {
		t.Fatalf("hosted tokens %+v, want the moved state's", h.Tokens)
	}
}

// A handoff-state line whose volume count is missing, null or misspelled decides nothing: the earlier copy holds imported
// volumes, and reading the count as zero would replace it. Nothing is uploaded or swapped (review S6-F3).
func TestMalformedVolumeCountStopsInstall(t *testing.T) {
	for name, edit := range map[string]func(string) string{
		"null":       func(l string) string { return strings.Replace(l, `"importing":1`, `"importing":null`, 1) },
		"misspelled": func(l string) string { return strings.Replace(l, `"importing":1`, `"Importing":1`, 1) },
		"unknown":    func(l string) string { return strings.Replace(l, `"importing":1`, `"imported":1`, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			f := &movedFake{stateDB: true, probe: parkedCopy(earlierAttempt, 1, 0), edit: edit}
			if _, _, err := movedSession(f).installMovedState(context.Background()); err == nil || len(f.uploads) != 0 {
				t.Fatalf("install: %v, %d uploads, want a refusal and no upload", err, len(f.uploads))
			}
			if slices.ContainsFunc(f.scripts, func(s string) bool { return strings.Contains(s, "handoff-swap") }) {
				t.Fatal("a swap ran")
			}
		})
	}
}

// A server whose kedgr has no handoff-state helper answers exit 2 (an older binary) or 127 (no binary). ProbeTarget keeps
// that apart from a state it cannot read, so the caller can say to upgrade (review S6-F7).
func TestProbeTargetTellsAnOldHelperFromAReadFailure(t *testing.T) {
	const tooOld = "the server's kedgr is too old to report this environment: upgrade it with kedgr setup"
	for code, want := range map[int]string{2: tooOld, 127: tooOld, 1: errHandoffState.Error()} {
		f := &movedFake{stateDB: true, probe: parkedCopy(movedAttempt, 0, 0), probeCode: code}
		s := movedSession(f)
		s.F = &Facts{}
		if _, err := ProbeTarget(context.Background(), s); err == nil || err.Error() != want {
			t.Errorf("exit %d: %v, want %q", code, err, want)
		}
	}
	// Only a run that stages a binary it could not verify cannot tell: one whose binary is already installed, or one
	// that verified its digest, has nothing unchecked staged, and its old helper is still too old (review S6-F10).
	src := &binarySource{version: "v1.2.3"}
	for name, plan := range map[string]binaryPlan{
		"installed":  {src: src, installed: true},
		"verified":   {src: src, digest: verifiedDigest(movedSHA())},
		"unverified": {src: src},
	} {
		f := &movedFake{stateDB: true, probe: parkedCopy(movedAttempt, 0, 0), probeCode: 127, staged: Result{Stdout: []byte("staged\n")}}
		s := movedSession(f)
		s.F, s.binary = &Facts{}, plan
		want := ErrHelperTooOld
		if name == "unverified" {
			want = ErrHelperNeedsRealRun
		}
		if _, err := ProbeTarget(context.Background(), s); err != want {
			t.Errorf("%s plan: %v, want %v", name, err, want)
		}
	}
}

// The staged binary probe is read only by its printed answer, never by its exit code: sudo -n refusing the probe exits 1
// before the test runs, which must not read as "nothing staged". Any answer but exit 0 with exactly "staged" or "absent"
// is a state setup cannot read (review S6-F12).
func TestStagedBinaryProbeAcceptsOnlyAFixedAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		answer Result
		want   error
	}{
		"staged":                {Result{Stdout: []byte("staged\n")}, ErrHelperNeedsRealRun},
		"absent":                {Result{Stdout: []byte("absent\n")}, ErrHelperTooOld},
		"sudo refusal":          {Result{Code: 1}, errHandoffState},
		"exit 1 with an answer": {Result{Code: 1, Stdout: []byte("absent\n")}, errHandoffState},
		"no answer":             {Result{}, errHandoffState},
		"another answer":        {Result{Stdout: []byte("yes\n")}, errHandoffState},
		"absent and more":       {Result{Stdout: []byte("absent\nstaged\n")}, errHandoffState},
		"staged and more":       {Result{Stdout: []byte("staged\nabsent\n")}, errHandoffState},
	} {
		t.Run(name, func(t *testing.T) {
			f := &movedFake{stateDB: true, probe: parkedCopy(movedAttempt, 0, 0), probeCode: 127, staged: tc.answer}
			s := movedSession(f)
			s.F, s.binary = &Facts{}, binaryPlan{src: &binarySource{version: "v1.2.3"}}
			if _, err := ProbeTarget(context.Background(), s); err != tc.want {
				t.Fatalf("probe target = %v, want %v", err, tc.want)
			}
			if probes := slices.DeleteFunc(slices.Clone(f.scripts), func(s string) bool {
				return !strings.HasPrefix(s, "# staged binary probe")
			}); len(probes) != 1 || probes[0] != stagedBinaryScript {
				t.Fatalf("staged binary probes %q", probes)
			}
		})
	}
}

// ProbeVolumes reads the new server's volumes by the volume check's fixed answers: no Docker holds none, a stopped Docker
// or a kedgr without the helper leaves them unchecked, and anything else is the helper's line or a read failure whose text
// shows nothing the server printed (plan-471 A5 to A9, review F5).
func TestProbeVolumesAnswers(t *testing.T) {
	const attempt = "0123456789abcdef"
	line, err := EncodeHeldVolumes([]HeldVolume{{Name: "shop-dev-data", Held: true, Attempt: attempt}, {Name: "shop-dev-logs"}})
	if err != nil {
		t.Fatal(err)
	}
	unread := "could not read the volumes on ops@s1"
	for name, tc := range map[string]struct {
		answer Result
		held   map[string]string
		want   string
	}{
		"no Docker":         {Result{Stdout: []byte("no-docker\n")}, map[string]string{}, ""},
		"Docker stopped":    {Result{Stdout: []byte("docker-stopped\n")}, nil, ErrVolumesDockerStopped.Error()},
		"no helper":         {Result{Stdout: []byte("no-helper\n")}, nil, ErrVolumesNoHelper.Error()},
		"an older kedgr":    {Result{Code: 2, Stderr: []byte("agent requires --config\n")}, nil, ErrVolumesNoHelper.Error()},
		"no kedgr":          {Result{Code: 127}, nil, ErrVolumesNoHelper.Error()},
		"the helper's line": {Result{Stdout: line}, map[string]string{"shop-dev-data": attempt}, ""},
		"a failed read": {Result{Code: 1, Stdout: []byte(`{"Name":"a","Labels":{"secret":"SENTINEL"}}`), Stderr: []byte("SENTINEL")},
			nil, unread},
		"an unknown word": {Result{Stdout: []byte("SENTINEL\n")}, nil, unread},
		"no answer":       {Result{}, nil, unread},
	} {
		t.Run(name, func(t *testing.T) {
			f := &movedFake{volumes: tc.answer}
			s := movedSession(f)
			held, err := ProbeVolumes(context.Background(), s, []string{"shop-dev-data", "shop-dev-logs"})
			if got := fmt.Sprint(err); tc.want != "" && got != tc.want || tc.want == "" && err != nil {
				t.Fatalf("error %q, want %q", got, tc.want)
			}
			if !maps.Equal(held, tc.held) || (tc.held == nil) != (held == nil) {
				t.Fatalf("held %v, want %v", held, tc.held)
			}
			if len(f.scripts) != 1 || !strings.HasPrefix(f.scripts[0], "# read move volumes\n") ||
				!strings.Contains(f.scripts[0], " 'shop-dev-data' 'shop-dev-logs'\n") {
				t.Fatalf("scripts %q", f.scripts)
			}
		})
	}
	var unchecked *VolumesUnchecked
	if f := (&movedFake{volumes: Result{Stdout: []byte("docker-stopped\n")}}); !errors.As(func() error {
		_, err := ProbeVolumes(context.Background(), movedSession(f), []string{"a"})
		return err
	}(), &unchecked) {
		t.Fatal("a stopped Docker is not a VolumesUnchecked")
	}
}

// The check reads Docker's activity in its own script, never from the facts an earlier probe cached: Docker may have
// stopped since (review F2).
func TestProbeVolumesIgnoresCachedFacts(t *testing.T) {
	f := &movedFake{volumes: Result{Stdout: []byte("docker-stopped\n")}}
	s := movedSession(f)
	s.F = &Facts{Docker: true, DockerActive: true}
	if _, err := ProbeVolumes(context.Background(), s, []string{"a"}); err != ErrVolumesDockerStopped {
		t.Fatalf("error %v, want ErrVolumesDockerStopped", err)
	}
}

// The helper reads the Docker socket agent.json names, else Docker's default one.
func TestProbeVolumesSocket(t *testing.T) {
	for want, existing := range map[string]*agent.File{
		"'/run/other.sock'":      {DockerSocket: "/run/other.sock"},
		"'/var/run/docker.sock'": nil,
	} {
		f := &movedFake{volumes: Result{Stdout: []byte("no-docker\n")}}
		s := movedSession(f)
		s.existing = existing
		if _, err := ProbeVolumes(context.Background(), s, []string{"a"}); err != nil {
			t.Fatal(err)
		}
		if len(f.scripts) != 1 || !strings.Contains(f.scripts[0], " agent handoff-volumes "+want+" 'a'\n") {
			t.Fatalf("scripts %q, want the socket %s", f.scripts, want)
		}
	}
	f := &movedFake{volumes: Result{Stdout: []byte("no-docker\n")}}
	s := movedSession(f)
	s.existing = &agent.File{}
	if _, err := ProbeVolumes(context.Background(), s, []string{"a"}); err != nil || !strings.Contains(f.scripts[0], "'/var/run/docker.sock'") {
		t.Fatalf("an agent.json without a socket: %v, scripts %q", err, f.scripts)
	}
}

// A name that is not a Docker volume name is refused before any script runs.
func TestProbeVolumesRefusesANameDockerCannotHold(t *testing.T) {
	for _, name := range []string{"-rf", "a b"} {
		f := &movedFake{}
		if _, err := ProbeVolumes(context.Background(), movedSession(f), []string{"a", name}); err != errVolumeName || len(f.scripts) != 0 {
			t.Fatalf("%q: %v, scripts %q", name, err, f.scripts)
		}
	}
}

// ProbeServerName returns the name the new server's agent will have: existing agent.json server first (setup never
// renames it), then Opts.Server, else the kernel hostname read over the session's runner.
func TestProbeServerName(t *testing.T) {
	ctx := context.Background()
	t.Run("prefers agent.json server over Opts.Server and hostname", func(t *testing.T) {
		f := &movedFake{hostname: Result{Stdout: []byte("host-box\n")}}
		s := movedSession(f)
		s.existing = &agent.File{Server: "from-config"}
		s.Opts.Server = "from-opts"
		got, err := ProbeServerName(ctx, s)
		if err != nil || got != "from-config" || len(f.scripts) != 0 {
			t.Fatalf("ProbeServerName = %q, %v (scripts %q), want from-config with no script", got, err, f.scripts)
		}
	})
	t.Run("falls back to Opts.Server when agent.json has no server", func(t *testing.T) {
		for name, existing := range map[string]*agent.File{"no config": nil, "empty server": {}} {
			t.Run(name, func(t *testing.T) {
				f := &movedFake{hostname: Result{Stdout: []byte("host-box\n")}}
				s := movedSession(f)
				s.existing = existing
				s.Opts.Server = "from-opts"
				got, err := ProbeServerName(ctx, s)
				if err != nil || got != "from-opts" || len(f.scripts) != 0 {
					t.Fatalf("ProbeServerName = %q, %v (scripts %q), want from-opts with no script", got, err, f.scripts)
				}
			})
		}
	})
	t.Run("falls back to kernel hostname when neither is set", func(t *testing.T) {
		f := &movedFake{hostname: Result{Stdout: []byte("Dellon-01.local\n")}}
		s := movedSession(f)
		got, err := ProbeServerName(ctx, s)
		if err != nil || got != "Dellon-01.local" {
			t.Fatalf("ProbeServerName = %q, %v, want Dellon-01.local", got, err)
		}
		if len(f.scripts) != 1 || !strings.HasPrefix(f.scripts[0], "# read server hostname\n") {
			t.Fatalf("scripts = %q", f.scripts)
		}
	})
	t.Run("refuses failed or malformed hostname without echoing output", func(t *testing.T) {
		for name, ans := range map[string]Result{
			"non-zero exit": {Code: 1, Stdout: []byte("SENTINEL\n"), Stderr: []byte("SENTINEL\n")},
			"empty":         {Stdout: []byte("\n")},
			"multiline":     {Stdout: []byte("a\nb\n")},
			"whitespace":    {Stdout: []byte("bad host\n")},
			"control":       {Stdout: []byte("bad\x1bhost\n")},
		} {
			t.Run(name, func(t *testing.T) {
				f := &movedFake{hostname: ans}
				s := movedSession(f)
				got, err := ProbeServerName(ctx, s)
				if err == nil || got != "" || strings.Contains(err.Error(), "SENTINEL") {
					t.Fatalf("ProbeServerName = %q, %v, want fixed error", got, err)
				}
			})
		}
	})
}

// ProbeNodeLabels parses Swarm node labels JSON, treats empty objects, null and inactive Swarm as empty maps,
// uses agent.json's Docker socket when configured, and refuses failed or malformed output without echoing it.
func TestProbeNodeLabels(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		answer Result
		want   map[string]string
	}{
		"labels":         {Result{Stdout: []byte(`{"tier":"api","zone":"eu"}` + "\n")}, map[string]string{"tier": "api", "zone": "eu"}},
		"empty object":   {Result{Stdout: []byte("{}\n")}, map[string]string{}},
		"null":           {Result{Stdout: []byte("null\n")}, map[string]string{}},
		"inactive Swarm": {Result{Stdout: []byte("inactive\n")}, map[string]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			f := &movedFake{nodeLabels: tc.answer}
			s := movedSession(f)
			got, err := ProbeNodeLabels(ctx, s)
			if err != nil || !maps.Equal(got, tc.want) || got == nil {
				t.Fatalf("ProbeNodeLabels = %v, %v, want %v", got, err, tc.want)
			}
			if len(f.scripts) != 1 || !strings.HasPrefix(f.scripts[0], "# read node labels\n") {
				t.Fatalf("scripts = %q", f.scripts)
			}
		})
	}
	t.Run("Docker stopped returns ErrLabelsDockerStopped", func(t *testing.T) {
		f := &movedFake{nodeLabels: Result{Stdout: []byte("docker-stopped\n")}}
		got, err := ProbeNodeLabels(ctx, movedSession(f))
		var unchecked *LabelsUnchecked
		if got != nil || err != ErrLabelsDockerStopped || !errors.As(err, &unchecked) {
			t.Fatalf("ProbeNodeLabels = %v, %v, want nil, ErrLabelsDockerStopped", got, err)
		}
	})
	t.Run("uses configured Docker socket", func(t *testing.T) {
		for want, existing := range map[string]*agent.File{
			"'unix:///run/other.sock'":      {DockerSocket: "/run/other.sock"},
			"'unix:///var/run/docker.sock'": nil,
		} {
			f := &movedFake{nodeLabels: Result{Stdout: []byte("{}\n")}}
			s := movedSession(f)
			s.existing = existing
			if _, err := ProbeNodeLabels(ctx, s); err != nil {
				t.Fatal(err)
			}
			if len(f.scripts) != 1 || !strings.Contains(f.scripts[0], "--host "+want) {
				t.Fatalf("scripts = %q, want %s", f.scripts, want)
			}
		}
	})
	t.Run("refuses failed or malformed output without echoing it", func(t *testing.T) {
		for name, ans := range map[string]Result{
			"non-zero exit": {Code: 1, Stdout: []byte("SENTINEL\n"), Stderr: []byte("SENTINEL\n")},
			"empty":         {Stdout: []byte("\n")},
			"invalid json":  {Stdout: []byte("{SENTINEL\n")},
			"array":         {Stdout: []byte(`["SENTINEL"]` + "\n")},
			"null value":    {Stdout: []byte(`{"tier":null}` + "\n")},
			"number value":  {Stdout: []byte(`{"tier":1}` + "\n")},
			"duplicate key": {Stdout: []byte(`{"tier":"a","tier":"b"}` + "\n")},
			"trailing":      {Stdout: []byte("{}{}\n")},
		} {
			t.Run(name, func(t *testing.T) {
				f := &movedFake{nodeLabels: ans}
				s := movedSession(f)
				got, err := ProbeNodeLabels(ctx, s)
				if err == nil || got != nil || strings.Contains(err.Error(), "SENTINEL") {
					t.Fatalf("ProbeNodeLabels = %v, %v, want fixed error", got, err)
				}
			})
		}
	})
}
