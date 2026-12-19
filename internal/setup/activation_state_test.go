package setup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/fsretry"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

type stateActivationFixture struct {
	t                                  *testing.T
	dir, tools, bin, cfg, guard, calls string
	dirs                               []string
}

func newStateActivationFixture(t *testing.T) *stateActivationFixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux service scripts and coreutils")
	}
	dir, tools := shellFixture(t)
	f := &stateActivationFixture{t: t, dir: dir, tools: tools, bin: filepath.Join(dir, "kedgr"), cfg: filepath.Join(dir, "agent.json"), guard: filepath.Join(dir, "guard"), calls: filepath.Join(dir, "calls")}
	f.dirs = []string{filepath.Join(dir, "cluster"), filepath.Join(dir, "hosted one's state"), filepath.Join(dir, "other")}
	for _, d := range f.dirs {
		f.write(d+".key", strings.Repeat("\x00", 32))
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
		if err := state.CopyTestDatabase(d); err != nil {
			t.Fatal(err)
		}
		activationSQL(t, d, "CREATE TABLE fixture (value TEXT); INSERT INTO fixture VALUES ('original')")
	}
	f.write(f.bin, "old binary")
	f.write(f.cfg, "old config")
	f.write(f.cfg+".new", "candidate config")
	shellTool(t, dir, "kedgr.new", `
echo "candidate $*" >> "$CALLS"
if [ "$*" = "agent setup-probe version" ]; then printf 'kedgr-setup-probe/1\n'; fi
`)
	shellClock(t, tools)
	shellTool(t, tools, "timeout", `shift 2; exec "$@"`)
	shellTool(t, tools, "systemd-run", `echo armed >> "$CALLS"`)
	shellTool(t, tools, "systemctl", `
echo "systemctl $*" >> "$CALLS"
case "$*" in
  'stop kedgr') touch "$FIXTURE/stopped";;
  'start kedgr'|'restart kedgr')
    printf 'started %s / %s\n' "$(cat "$FIXTURE/kedgr")" "$(cat "$FIXTURE/agent.json")" >> "$CALLS"
    if [ -e "$FIXTURE/check-wal" ]; then
      d="$FIXTURE/hosted one's state"
      [ ! -e "$d/state.db-shm" ] && [ ! -e "$d/state.db-journal" ] &&
        cmp -s "$d/state.db-wal" "$FIXTURE/check-wal" || { echo candidate-sidecars >> "$CALLS"; exit 1; }
      echo restored-sidecars >> "$CALLS"
    fi;;
  'show --property=ActiveState --value kedgr') echo active;;
esac
`)
	shellTool(t, tools, "install", `
[ ! -e "$FIXTURE/fail-probe" ] || exit 1
shift 4
exec /usr/bin/install "$@"
`)
	shellTool(t, tools, "cp", `
for arg do
  case "$arg" in
    state.db|state.db.prev|*/state.db|*/state.db.prev)
      file=$(realpath -m -- "$arg")
      [ -e "$FIXTURE/stopped" ] || exit 91
      echo "copy $file" >> "$CALLS"
      if [ -f "$FIXTURE/fail-copy" ] && [ "$file" = "$(cat "$FIXTURE/fail-copy")" ]; then exit 42; fi
      break;;
  esac
done
exec /bin/cp "$@"
`)
	return f
}

func (f *stateActivationFixture) write(path, body string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *stateActivationFixture) read(path string) string {
	f.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (f *stateActivationFixture) Target() string { return "fixture" }

func (f *stateActivationFixture) relocate(script string) string {
	return strings.NewReplacer(binPath, f.bin, configPath, f.cfg, guardPath, f.guard,
		guardState, filepath.Join(f.dir, "guard-state"), guardLock, filepath.Join(f.dir, "guard-lock"),
		guardReason, filepath.Join(f.dir, "guard-reason")).Replace(script)
}

func (f *stateActivationFixture) Run(ctx context.Context, script string, input io.Reader) (Result, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", f.relocate(script))
	cmd.Env = append(os.Environ(), "PATH="+f.tools+":"+os.Getenv("PATH"), "CALLS="+f.calls,
		"FIXTURE="+f.dir, "CLOCK="+filepath.Join(f.dir, "clock"))
	var out, errout bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, &out, &errout
	res := Result{}
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		res.Code, err = exit.ExitCode(), nil
	}
	res.Stdout, res.Stderr = out.Bytes(), errout.Bytes()
	return res, err
}

func (f *stateActivationFixture) session() *Session {
	return &Session{
		R: f, F: &Facts{AgentConfig: true, UnitSHA: sha256Hex(unitContent()), ServiceActive: true, ServiceEnabled: true},
		existing: &agent.File{Cluster: agent.ClusterConfig{StateDir: f.dirs[0]},
			Environments: []agent.Hosted{{StateDir: f.dirs[1]}, {StateDir: f.dirs[2]}}},
		configRead: true, staged: Staged{Binary: true, Config: true},
		Token: "fixture-token", newToken: &agent.Token{}, Opts: Options{NewToken: true},
	}
}

func (f *stateActivationFixture) swap(s *Session) {
	f.t.Helper()
	r := &activationInventoryRunner{Runner: f, stopBeforeRestart: true}
	s.R = r
	_, _, err := serviceStep(context.Background(), s)
	if !errors.Is(err, errFixtureStopBeforeRestart) && err != nil {
		f.t.Fatal(err)
	}
	if s.staged.Binary || s.staged.Config {
		f.write(f.guard, f.relocate(f.read(f.guard)))
	}
}

func (f *stateActivationFixture) recover() Result {
	f.t.Helper()
	res, err := f.Run(context.Background(), "/bin/sh "+guardPath+" yes yes now", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

var errFixtureStopBeforeRestart = errors.New("fixture paused after swap")

type activationInventoryRunner struct {
	Runner
	scripts           []string
	guard             string
	stopBeforeRestart bool
}

func (r *activationInventoryRunner) Target() string { return "fixture" }
func (r *activationInventoryRunner) Run(ctx context.Context, script string, input io.Reader) (Result, error) {
	r.scripts = append(r.scripts, script)
	if strings.Contains(script, "systemd-run") {
		body, err := io.ReadAll(input)
		if err != nil {
			return Result{}, err
		}
		r.guard, input = string(body), bytes.NewReader(body)
	}
	if r.stopBeforeRestart && strings.Contains(script, "systemctl restart kedgr") {
		return Result{}, errFixtureStopBeforeRestart
	}
	if r.Runner == nil {
		return Result{}, nil
	}
	return r.Runner.Run(ctx, script, input)
}

func TestBinaryActivationUsesPreviousStateDirs(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, dry := range []bool{false, true} {
			t.Run(fmt.Sprintf("legacy=%v/dry=%v", legacy, dry), func(t *testing.T) {
				r := &activationInventoryRunner{}
				s := &Session{R: r, F: &Facts{AgentConfig: true, UnitSHA: sha256Hex(unitContent()), ServiceEnabled: true},
					DryRun: dry, configRead: true, clusterAdded: legacy, Log: NewCommandLog(io.Discard),
					existing: &agent.File{Cluster: agent.ClusterConfig{StateDir: "/cluster/state"},
						Environments: []agent.Hosted{{StateDir: "/custom one's state"}, {StateDir: "/second/state"}}},
					staged: Staged{Binary: true, Config: true, Added: &scope.ID{Project: "new", Environment: "pair"}}}
				_, _, err := serviceStep(context.Background(), s)
				if err != nil {
					t.Fatal(err)
				}
				scripts := r.scripts
				if dry {
					scripts = *s.Log.end()
					if len(r.scripts) != 0 {
						t.Fatal("dry run sent commands")
					}
				}
				if len(scripts) != 2 {
					t.Fatalf("want swap and restart only, got %d scripts", len(scripts))
				}
				swap := scripts[0]
				for _, script := range []string{swap, r.guard} {
					if script == "" && dry {
						continue
					}
					first := strings.Index(script, shellQuote("/custom one's state"))
					second := strings.Index(script, shellQuote("/second/state"))
					if first < 0 || second <= first || strings.Contains(script, "/environments/new/pair/state") ||
						strings.Contains(script, shellQuote("/cluster/state")) == legacy {
						t.Fatalf("incorrect previous inventory in %q", script)
					}
				}
				stop, probe, arm := strings.Index(swap, "systemctl stop kedgr"), strings.Index(swap, "# prepare setup probe"), strings.Index(swap, "systemd-run")
				if stop < 0 || probe <= stop || arm <= probe {
					t.Fatal("want stop and capture, then probe, then guard arming")
				}
			})
		}
	}
}

func assertPreviousActivation(t *testing.T, f *stateActivationFixture, s *Session, reason string) string {
	t.Helper()
	_, _, err := serviceStep(context.Background(), s)
	calls := f.read(f.calls)
	var ae *ActivateError
	if !errors.As(err, &ae) || ae.ConfigOutcome != ConfigPrevious || !strings.Contains(ae.Message, reason) ||
		strings.Contains(ae.Message, "may have armed") || s.TokenLive || s.TokenUncertain {
		t.Errorf("activation = %v, live=%t uncertain=%t, want confirmed previous after %s", err, s.TokenLive, s.TokenUncertain, reason)
	}
	if !strings.Contains(calls, "systemctl start kedgr\nstarted old binary / old config") || strings.Contains(calls, "armed") ||
		f.read(f.bin) != "old binary" || f.read(f.cfg) != "old config" {
		t.Errorf("previous service not restarted before publication: %s", calls)
	}
	return calls
}

func TestStateBackupFailureRestartsPreviousAgent(t *testing.T) {
	f := newStateActivationFixture(t)
	f.write(filepath.Join(f.dir, "fail-copy"), filepath.Join(f.dirs[1], "state.db"))
	calls := assertPreviousActivation(t, f, f.session(), "backing up agent state")
	if strings.Contains(calls, "candidate ") || !strings.Contains(calls, "copy "+filepath.Join(f.dirs[1], "state.db")) {
		t.Errorf("want copy failure before any candidate invocation: %s", calls)
	}
}

func TestProbePreparationFailureRestartsPreviousAgent(t *testing.T) {
	f := newStateActivationFixture(t)
	f.write(filepath.Join(f.dir, "fail-probe"), "")
	calls := assertPreviousActivation(t, f, f.session(), "cannot publish the setup probe")
	probe := strings.Index(calls, "candidate agent setup-probe version")
	for _, d := range f.dirs {
		copyAt := strings.Index(calls, "copy "+filepath.Join(d, "state.db"))
		if copyAt < 0 || probe <= copyAt {
			t.Errorf("want capture of %s before probe: %s", d, calls)
		}
	}
}

func activationSQL(t *testing.T, dir, stmt string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := db.Exec(stmt); err != nil {
		t.Fatal(err)
	}
}

func activationRows(t *testing.T, dbFile string, want ...string) {
	t.Helper()
	// The fixture closes its writer before reading a checkpointed database.
	// Immutable reads leave its directory free of test-created sidecars.
	db, err := sql.Open("sqlite", "file:"+dbFile+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	var got string
	if err := db.QueryRow("SELECT group_concat(value) FROM (SELECT value FROM fixture ORDER BY rowid)").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != strings.Join(want, ",") {
		t.Errorf("%s rows = %q, want %q", dbFile, got, want)
	}
}

func TestActivationSQLiteChild(t *testing.T) {
	dir := os.Getenv("KEDGR_TEST_ACTIVATION_WAL")
	if dir == "" {
		return
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; INSERT INTO fixture VALUES ('wal-only')"); err != nil {
		t.Fatal(err)
	}
	// Leaving SQLite open at process exit preserves the committed WAL.
	os.Exit(0)
}

func writeActivationWAL(t *testing.T, dir string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestActivationSQLiteChild$")
	cmd.Env = append(os.Environ(), "KEDGR_TEST_ACTIVATION_WAL="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("WAL writer: %v: %s", err, out)
	}
}

func TestActivationRestoresCommittedStateAfterSchemaUpgrade(t *testing.T) {
	f := newStateActivationFixture(t)
	quoted := f.dirs[1]
	writeActivationWAL(t, quoted)
	oldWAL := f.read(filepath.Join(quoted, "state.db-wal"))
	f.swap(f.session())
	saved, err := os.ReadFile(filepath.Join(quoted, "state.db-wal.prev"))
	if err != nil || string(saved) != oldWAL {
		t.Errorf("capture did not preserve the committed WAL: %v", err)
	}
	for _, d := range f.dirs {
		activationSQL(t, d, "PRAGMA user_version=999; INSERT INTO fixture VALUES ('candidate')")
		if s, err := state.Open(d, d+".key", "fixture"); err == nil {
			if err := s.Close(); err != nil {
				t.Error(err)
			}
			t.Fatal("previous binary accepted future schema")
		} else if err.Error() != "unsupported or uninitialized state schema" {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		f.write(filepath.Join(quoted, "state.db"+suffix), "candidate "+suffix)
	}
	f.write(filepath.Join(f.dir, "check-wal"), oldWAL)
	res := f.recover()
	calls := f.read(f.calls)
	if res.Code != 0 || !strings.Contains(string(res.Stdout), "guard=restored") || !strings.Contains(calls, "restored-sidecars") {
		t.Fatalf("restore = %d %q, calls:\n%s", res.Code, res.Stdout, calls)
	}
	for _, d := range f.dirs {
		s, err := state.Open(d, d+".key", "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		want := []string{"original"}
		if d == quoted {
			want = append(want, "wal-only")
		}
		activationRows(t, filepath.Join(d, "state.db"), want...)
	}
	if f.read(filepath.Join(quoted, "state.db-wal.prev")) != oldWAL {
		t.Fatal("restoration consumed the saved WAL")
	}
}

func TestStateRestoreFailureLeavesAgentStopped(t *testing.T) {
	f := newStateActivationFixture(t)
	f.swap(f.session())
	f.write(filepath.Join(f.dir, "fail-copy"), filepath.Join(f.dirs[1], "state.db.prev"))
	res := f.recover()
	calls := f.read(f.calls)
	stop := strings.LastIndex(calls, "systemctl stop kedgr\n")
	if res.Code == 0 || !strings.Contains(string(res.Stdout), "guard=restore-failed") ||
		stop < 0 || strings.Contains(calls, "started ") || f.read(f.cfg) != "candidate config" {
		t.Fatalf("want stopped service and candidate config after failed state restore: %d %q\n%s", res.Code, res.Stdout, calls)
	}
}

func TestStateRestoreRequiresSavedWAL(t *testing.T) {
	f := newStateActivationFixture(t)
	writeActivationWAL(t, f.dirs[1])
	f.swap(f.session())
	if err := os.Remove(filepath.Join(f.dirs[1], "state.db-wal.prev")); err != nil {
		t.Fatal(err)
	}
	res := f.recover()
	calls := f.read(f.calls)
	if res.Code == 0 || !strings.Contains(string(res.Stdout), "guard=restore-failed") ||
		strings.Contains(calls, "started ") || f.read(f.cfg) != "candidate config" {
		t.Fatalf("missing saved WAL should leave the service stopped: %d %q\n%s", res.Code, res.Stdout, calls)
	}
}

func TestStateRestoreRemovesDatabaseCreatedByCandidate(t *testing.T) {
	for _, directoryExists := range []bool{true, false} {
		t.Run(fmt.Sprintf("directory exists=%t", directoryExists), func(t *testing.T) {
			f := newStateActivationFixture(t)
			dir := f.dirs[1]
			db := filepath.Join(dir, "state.db")
			if directoryExists {
				if err := os.Remove(db); err != nil {
					t.Fatal(err)
				}
			} else if err := fsretry.Rename(dir, dir+".unused"); err != nil {
				t.Fatal(err)
			}
			f.swap(f.session())
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			activationSQL(t, dir, "CREATE TABLE candidate (value TEXT)")
			for _, suffix := range []string{"-wal", "-shm", "-journal"} {
				f.write(db+suffix, "candidate")
			}

			res := f.recover()
			if res.Code != 0 || !strings.Contains(string(res.Stdout), "guard=restored") {
				t.Fatalf("restore = %d %q", res.Code, res.Stdout)
			}
			for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
				if _, err := os.Lstat(db + suffix); !os.IsNotExist(err) {
					t.Errorf("candidate file %s survived rollback: %v", db+suffix, err)
				}
			}
		})
	}
}

func TestStateBackupBelongsToBinaryUpgrade(t *testing.T) {
	for _, kind := range []string{"replacement", "first install", "config only", "unstaged"} {
		t.Run(kind, func(t *testing.T) {
			f := newStateActivationFixture(t)
			s := f.session()
			switch kind {
			case "first install":
				if err := os.Remove(f.bin); err != nil {
					t.Fatal(err)
				}
				s.existing = nil
			case "config only", "unstaged":
				s.staged = Staged{Config: kind == "config only"}
				s.F.ServiceActive = false
				shellTool(t, f.dir, "kedgr.setup-probe", `case "$*" in 'agent setup-probe version') printf 'kedgr-setup-probe/1\n';; esac`)
			}
			if _, _, err := serviceStep(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			saved := filepath.Join(f.dirs[1], "state.db.prev")
			if kind != "replacement" {
				if strings.Contains(f.read(f.calls), "copy ") {
					t.Fatal("backed up state without replacing an installed binary")
				}
				return
			}
			if _, err := os.Stat(saved); err != nil {
				t.Fatalf("first replacement did not capture state: %v", err)
			}
			activationSQL(t, f.dirs[1], "INSERT INTO fixture VALUES ('first candidate')")
			activationRows(t, filepath.Join(f.dirs[1], "state.db"), "original", "first candidate")
			if _, err := os.Stat(filepath.Join(f.dirs[1], "state.db-wal")); !os.IsNotExist(err) {
				t.Fatalf("fixture did not checkpoint its live WAL: %v", err)
			}
			f.write(filepath.Join(f.dirs[1], "state.db-wal.prev"), "stale")
			shellTool(t, f.dir, "kedgr.new", `printf 'kedgr-setup-probe/1\n'`)
			f.write(f.cfg+".new", "next config")
			if _, _, err := serviceStep(context.Background(), f.session()); err != nil {
				t.Fatal(err)
			}
			activationRows(t, saved, "original", "first candidate")
			if _, err := os.Stat(filepath.Join(f.dirs[1], "state.db-wal.prev")); !os.IsNotExist(err) {
				t.Fatalf("stale WAL survived: %v", err)
			}
		})
	}
}
