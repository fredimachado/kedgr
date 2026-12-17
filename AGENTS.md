# Agent instructions

## Commit messages and pull requests

- The first line is a short summary of what the commit does, in a few words
  (aim for 50 characters, never more than 72), in the imperative mood:
  "Add kedgr key rotate", not a full explanation.
- Leave a blank line after it.
- Put the details in the body below: why the change was made, how it works,
  what proves it. The body can be as long as it needs to be.
- Use `.github/pull_request_template.md` even when opening a PR from the
  command line. Keep both release blocks as described in CONTRIBUTING.md.

## Before and after a push

- Require the `CI result` check in branch protection; it includes all selected CI jobs.
- CI runs the e2e smoke subset in two shards for relevant changes on ready
  (non-draft) pull requests and on every push to `main`.
- The full suite runs in seven shards nightly at 03:00 UTC on `main` and before
  a release. Add `full-e2e` to a ready pull request for a full run, or dispatch
  `ci.yml` with scope `full` (the default). Dispatch with `smoke` for smoke only.

- Before committing, run `go test ./...` for the whole module, not only the
  packages you touched; guard tests in one package check code in others (for
  example `TestAgentJSONMemberOwnership` in `internal/api`).
- CI runs the tests on Linux, macOS and Windows. Run `go test ./...` on Windows
  as well as Linux before pushing.
- Before pushing, run the blocking lint the way CI's "Check blocking lint rules"
  step does (`golangci-lint run --config .golangci.yml ./...` with GOOS/GOARCH
  set for linux/amd64, linux/arm64, windows/amd64 and darwin/arm64); `go test`
  catches neither ST1008 nor the funlen limit.
- `gofmt` covers `third_party/` too, because CI checks it.
- `gofmt -l` on a Windows checkout lists nearly every file, because of CRLF
  line endings. Check formatting in WSL or trust CI's check.
- After pushing, watch the CI run until it is green. A red `main` comes before
  any other work.
- Push only after reading the test and e2e results yourself. A command that
  prints the log and then pushes, such as `run.sh | tee log && git push`,
  pushes a failure. An e2e scenario that fails only sometimes is a finding,
  not noise.
- A push to `main` cancels the CI run still in progress, so the earlier
  commit is tested only by the later run. A push can also start no run at all;
  start one with `gh workflow run ci.yml --ref main`.

## Tests

- A test never writes a key copy under the real home folder: `cli.KeyHome` finds no folder unless `cmd/kedgr` sets it, and an e2e scenario that runs `kedgr setup` exports `HOME=$FS_HOME`.

- A test never touches the user's real Kedgr config or the real OS credential
  store. Pass `--config` or set `KEDGR_CONFIG` to a temp file.
  `agentclient.TokenStore` defaults to `credstore.None()`, the e2e harness
  exports `KEDGR_TOKEN_STORE=none`, and the one test that uses the real store
  runs only with `KEDGR_TEST_OS_STORE=1`, under a random service name it
  deletes.
- A test that starts an operation waits for it before closing the store. A
  goroutine that outlives a request belongs to the controller, which drains it
  on shutdown.
- Write the failing test first, and check that it fails without the change.
- Test Compose target selection with a fake Docker inventory. Give two
  projects the same service name and one a custom `container_name`. Assert
  which host and container the caller uses. Test any fallback separately.
- A dry-run test proves that no operation was recorded: no operation exists
  for its request ID, or the history is unchanged. Checking only that no
  operation is active misses a dry run that records a failed operation and
  releases the lock.
- A test never races the real clock or a tight deadline: no schedule that
  fires every minute, no deadline of a few seconds for work a loaded CI runner
  does, no sleep. Wait for the event itself. A sleep rewritten as an event wait
  keeps the old test's bounds: record the virtual time when the gate is released,
  then assert the event and its elapsed virtual time.
- Code that gives up after a timeout is tested inside `testing/synctest`: the
  timer is fake, and `synctest.Wait()` replaces waiting long enough. A 1 ms
  timer is still the real clock. A test that sets `deploy_timeout` and asserts
  another result still keeps that deadline off the real clock: remove the
  explicit timeout if possible, or control its clock and wait for the intended
  event. A real 200 ms timeout can beat a task-exit reason on a loaded runner.
- Clear a fake before the action, then wait for the event that action sends.
  Tie each notification to the asserted event: signal a phase from the fake that
  observes it, count deliveries only after a send finishes, and assert final
  counts after joining the worker. A pseudo-terminal test writes a marker from
  the peer and reads through it:
  echo can arrive in pieces, and a missing byte can block a fixed-size read.
  Wait for every child process before removing its temp directory, especially
  on Windows. Never start the `go` command with HOME or the user config
  directory in a temp directory: its telemetry child keeps writing there after
  `go` exits, and cleanup fails on macOS. Read `build.Default.GOROOT` instead of
  running `go env GOROOT` (`TestNewYorkTZifDoesNotRunGo`,
  `TestGoZoneTZifDoesNotRunGo`).
- A channel wait for success also has a generous failure-only watchdog. The
  event establishes success. If the watchdog fires, fail the test and release
  what the fixture holds unconditionally.
- A fixture's cleanup never waits for an event the code under test might skip.
  Release it unconditionally and assert the event in the test body; otherwise
  a regression hangs the package until the 10-minute `go test` timeout instead
  of failing. A fake signals only the events the test reads, for example with a
  non-blocking one-shot, so it cannot stall the worker or hang cleanup on a send.
- A goroutine a test starts never calls `t.Fatal` or a helper that does, such
  as `send(t, ...)`. It sends its result on a channel; teardown releases what
  it holds, closes, then joins it. Otherwise a failed request leaves the test
  spinning until the package timeout.
- Before a test closes a fake server, it cancels the context of any client
  request still running against it. An object-store client retries a cut
  request with backoff on the real clock, which hides a long wait in teardown.
- A flaky test is a bug until shown otherwise. Find the cause instead of
  rerunning it or adding a sleep; several flakes here were real bugs. Run the
  tests with `-race` in WSL, because some races only show there.
- A test that needs an empty state store copies the migrated template with
  `state.CopyTestDatabase`. Only schema, migration and opener tests initialise
  a fresh database. The `state.Open` test guard requires an explicit opt-in
  for a fresh database. Each package's race run stays under 300 s, half the CI
  timeout; profile before raising it.
- Register SQLite test hooks once per process and remove each fixture's
  subscriptions in cleanup. The pinned driver installs every registered
  function on each new connection; repeated registrations slow store opens.
- CI blocks test `time.Sleep` calls with forbidigo.
- CI blocks errcheck findings. Explain intentional error discards at the call.
  CI also blocks staticcheck findings.
- Decode JSON log records into a struct or `map[string]any`: slog attributes
  can be numbers or booleans. An errcheck `//nolint` reason names the step or
  earlier error that determines the result the caller sees.
- Windows and macOS file systems ignore case; Linux does not. A lookup that
  opens a file by a name the user typed, such as a time zone, can pass there
  and fail on Linux. Check the spelling against the canonical name instead.
- A test that runs a shell fragment meant for a Linux server, such as a setup
  probe or an installer script, runs only on Linux. Production runs them only
  there, and on macOS BSD `stat` has no `-c` and other GNU options differ, so
  the test fails misleadingly (`TestProbeCopiesBoundedLocaltime` skips).

## End-to-end harness (`test/e2e/`)

- `test/e2e/run.sh [--no-build] [--keep] [scenario...]` runs the scenarios
  against a real Swarm. A new user-facing feature gets a scenario. After editing
  a scenario, after a rebase, and before pushing, run
  `python3 test/e2e/tests/scenarios.py`: `scenario-sleeps.tsv` pins reviewed
  sleeps by line number, so added lines shift its entries, and a rebase without
  a conflict can still leave two lines for one scenario in `durations.txt`.
- Give a new scenario an ID (number and optional letter) that no scenario on
  `main` or on an open pull request branch uses. `scenarios.py` sees a duplicate
  ID only once both files are on one branch.
- Scenarios build names from `$PROJECT` and `$ENVN`, never a literal `e2e`, so
  two runs with their own names, registry and ports can share one daemon.
- Refuse existing Docker fixture names and clean up only resources the current
  run can prove it created, even when setup fails partway through. Use a per-run
  ownership marker when a resource name can collide. Scenario 41 checks its
  volume's label before removal.
- A scenario that watches `docker events` passes `--since` a timestamp taken
  before the action it watches, and reads attributes such as the image from
  the event itself. A watcher started in the background can miss a one-shot
  event, and a live `docker inspect` fails once the container is gone.
- `docker events --since` replays only the daemon's last 256 events, and
  health-check exec events can fill that within a minute. To prove an event
  did not happen, start a streaming watcher with `--since` before the action,
  start a marker container after it, wait for the marker in the watcher's
  output, then read the absence from that output. Scenario 112 does this.
- Select alerts, webhooks and Telegram messages by text or kind before counting
  them. Host checks such as `public_ports` can send unrelated messages in CI.
  A failing scenario that stopped the agent leaves it stopped, so a new process
  cannot overwrite `agent.pid` before teardown.
- In a scenario, prove absence from a successful listing (captured, exit
  checked, exact match), prove a refusal by its diagnostic text, and record the
  "before" value as exactly one ID before comparing it with "after".
- Never inspect a container Swarm replaced to prove it stopped: Docker may
  already have removed it, and the inspect fails with "no such object".
  Prove the old container is no longer running by its exact absence from a
  successful listing of running containers, and inspect only a container that
  listing shows (scenario 114).
- Do not rely on `set -e` in a scenario: many scenarios run without it, and
  `die` inside `$(...)` exits only the subshell. Write `x=$(...) || die ...`.
  When the comparison needs a value, such as a service ID, also refuse an
  empty one: two failed captures compare equal as empty strings.
- A TUI scenario waits for every text it will assert, then takes one snapshot
  of that screen and counts exactly on it. Several snapshots, or a toggle used
  as a frame barrier, can still combine two frames. `test/tuidriver` applies
  each synchronized-output frame whole; the program's first view is not
  bracketed yet (#553).
- An assertion about a check's health after a clock change or another event
  waits for a monitor evaluation that ran after the event: persisted check rows
  can still hold the earlier result. No API field says when a check last ran,
  so scenario 117 observes completed monitor runs through its fixture overlay.
- Size a TUI scenario's terminal from what it lists, with a floor and a cap.
  Other runs on a shared daemon add their containers to the Server tab, and a
  fixed height can push the scenario's own rows out of view.
- When one environment cannot open its state, assert HTTP 503 with
  `environment_failed` for that environment while the agent keeps serving.
  Setup fixtures use Docker supplied by the fakeserver image or installed
  through `install-docker`.
- `adm` injects `--config "$RUN/admin.json"`. Invoke `"$BIN"` directly for
  commands such as `config show` that refuse that flag. Read disk, memory,
  Docker storage, public ports and reboot checks with `kedgr checks --cluster`.
- Wait for the operation's terminal event before reading state its terminal
  write releases, including the deploy lock. CLI or TUI cancellation can return
  at acceptance. Stop the agent before preparing a filesystem or other fixture
  it samples, and finish preparing it before restarting the agent.
- The harness builds the working tree. To check committed work while someone
  else edits the checkout, run it from a clean clone of HEAD.

## Design rules

- On Windows an antivirus scan holds a just-written file for a moment.
  Rename, and replace a directory, through `internal/fsretry`; blocking
  forbidigo refuses `os.Rename` in production code.

- UI text gives fixed guidance, not a generated, copyable shell command. Shells
  quote differently, trailing text breaks a copy, and a generated command can
  replace a working entry.
- Blocking funlen limits functions to 580 counted lines.
- A rebase changes only what its conflicts require. Preserve both sides'
  behavior when resolving a conflict. Put a behavior change discovered during
  the rebase in its own commit with its own test and review.

- During automatic `cli_key` download, the encryption key crosses SSH and sudo
  only wrapped for a key pair that lives in one setup run (`internal/keywrap`).
  No script reads, hashes or prints it for transport. Keep secrets off a sudo
  command's standard input because `log_input` can record it. A credential
  transferred over stdin ends with a completion marker, and the writer commits
  only after receiving the complete value. What the `cli_key` hand-over prints
  never reaches `failureText` or a step detail.
- While `<key>.next` exists the key file may be stale. Code that takes a key off the server reads it with `state.ReadSettledKey`.
- A file that holds a secret on the operators machine is written through `internal/keycopy`: pinned directories, checks on the opened handle, never replaced.
- A repair copies a secret file aside with `O_EXCL` and syncs the copy before
  replacing the original atomically. The original stays in place until replacement.

- The CLI runs on Windows, macOS and Linux, and the agent runs on Linux.
  Anything passed between them, such as a manifest path, must mean the same on
  every OS: relative, forward slashes, no drive letter, no `..`.
- PowerShell ends a string it pipes to a native program with CRLF. Input read
  from standard input, such as a token or a secret, accepts one trailing LF or
  CRLF and refuses any other line break.
- A CLI command that does not run a command refuses arguments after `--` with
  its usage line and exit 2, before any request. A flag the operator typed is
  never silently dropped.
- Validate positional arguments and usage before resolving the target, config
  or credentials, so a usage mistake always gets the usage line and exit 2.
- Classify SSH exit 255 as a transport failure in one place. Decode exit codes
  as `*int` to distinguish absence from success. Merge redaction spans on the
  original bytes before truncation or UTF-8 repair.
- Collapse repeated identical Docker inspect entries before judging the
  result. Docker 28 can report the same published binding twice. When changing
  the agent restart policy, keep the activation guard deciding candidate health
  over its observation window. With `Restart=always` and no start limit,
  systemd may never reach a terminal state.
- `stat -c %a` prints mode 0000 as `0` and 0077 as `77`, so a parser of octal
  modes accepts one to four digits.
- Resolve a Compose app's host from its placement for both discovery and
  use. Test local and remote placement. If the remote host cannot be read,
  report the lookup failure instead of consulting the agent's daemon.
- For a live Compose target, reuse the host's `ComposeContainers` for the
  project's canonical names, replica numbers and states. `Names[0]` can be a
  link alias. Exclude one-offs and stopped containers, and select among
  running replicas deterministically even when Docker changes list order.
- Prefer Compose or Docker's own output when predicting what it will do.
  When a prediction is unsure, treat it as unchanged so an unchanged deploy
  can proceed. Put this rule in the design before the first review.
- Measure a claim about Swarm timing, such as when an update stops an old
  task, with Kedgr's own update and restart settings, a health interval and
  retry count that real apps use, and both an image that exits 0 on its stop
  signal and one that is killed. A 1 s check with one retry made a failed
  start-first release look as if it kept the old task (#563).
- A plan must come out byte-identical when it is re-planned at approval time.
  Name services and image digests, never container ids.
  The gate asks a route for its plan out of band (`asPlan`), never by rewriting
  the body, and `decodeBody` turns that into the body's `dry_run`; a route
  reads its body only through `decodeBody` or `decodeOptionalBody`. A route
  that takes a body decodes it with `internal/strictjson`: one JSON object,
  keys matched to fields only by their exact name, no key twice at any depth.
  Preserve decision fields when redacting metadata so approval comparison
  can detect a changed outcome.
  Blocking forbidigo checks request-body access and calls to `readBody` in
  agent production code; the shared decoder and approval gate have narrow
  exceptions.
- A number from a request that sizes a loop, such as `per_server`, is bounded
  by the accessor that reads it, so no caller depends on validation having run
  first. Name checks run before `validateManifest`, and an `agent` token can
  send any body, because the approval gate plans it before anyone approves.
- Each manifest key is defined once, in `internal/manifest/keys.go`. The guide
  reference, `kedgr docs` and the JSON Schema are generated from it with
  `go generate`, and a test fails if they drift.
- A Docker call that waits on the server, such as a stop with a grace period,
  needs a deadline longer than that wait, not the client's short default.
- Code that holds the deploy lock, or that a deploy waits on, fails at once
  with a fixed reason if it would wait without bound on a process Kedgr
  cannot stop, such as a Docker exec.
- Require a complete, valid response before treating a resource or secret as
  absent. A Docker volume list with warnings cannot establish absence. The
  secret guide needs one decision per declared secret and a valid inventory
  before it prompts.
- Read a mode or state from Docker only with positive evidence: each answer
  needs the field that proves it. A successful inspect that proves neither,
  such as `"Mode":{}`, is refused with a fixed reason before any reservation
  or pull, not taken as the default.
- `third_party/` holds vendored packages with patches (for example, `xid`
  reads the machine id lazily so startup never searches PATH). Don't replace
  them with upstream copies.
- A new field on `deploy.Request` needs a public visibility decision. The
  admission field tests check the request hash, public projection and state
  allowlist; the successful admission test checks persisted app and version.
- Every return path in `runDeploy` leaves an outcome that `state.Store.Finish`
  accepts: never `Settings` or `Protected` without a `Release`. Build a fresh
  outcome on a failure path rather than clearing fields of a successful one.
  `Finish` rejects the mix, the error is dropped, and the operation stays
  `running` with the lock held.
- The API shows an operation's error only when it is a fixed text or
  `deploy.PublicMessage` accepts it; anything else becomes "operation failed".
  A refusal with variable text, such as an app name or digest, needs a strict
  pattern there.
- For synchronous agent errors, use `api.Error` with a fixed public message
  or values checked against their domain grammar. Keep diagnostics in the
  wrapped cause. Match the typed error before matching wrapped causes such as
  `sql.ErrNoRows`.
- Agent connection diagnostics use fixed text for transport and parser
  failures. Validate a URL segment against its domain grammar before including
  it in a public message. Malformed input gets a fixed message.
- The agent journal, OTLP records and public API errors use fixed categories
  for external failures. Keep the action, scope and available numeric status.
  SQLite and Docker errors, helper stderr, collector responses and SDK logs can
  carry data. Configure both `otel.SetLogger` and `otel.SetErrorHandler`.
  Setup step results go to the operator running setup over their own SSH
  session. A failed `docker network inspect` may show Docker's diagnostic
  there so the operator can see why setup stopped. Secret-bearing output never
  reaches `failureText` or a step detail.
- Run history maintenance at the terminal write. Report maintenance failure
  independently so it cannot block admission or fail the operation.
- A new state column needs a numbered schema step that alters an existing
  database, not only the schema for a new one; otherwise an agent upgraded in
  place cannot open its state. The bootstrap schema declares the column too,
  so a fresh database does not replay the ALTER. Two branches that both bump
  the schema version renumber when one rebases onto the other.
- Swarm replica slots are not always 1..N: after a service is scaled by hand, a
  single replica can keep slot 2. Count healthy replicas, not slot numbers.
- A container counts as healthy only when one inspect shows
  `State.Running` and `State.Health.Status` "healthy". Docker keeps the last
  probe status on a stopped container.
- A reader never returns `(0, nil)` at the end of its input, which makes its
  caller loop forever. A stream cut inside a frame ends with
  `io.ErrUnexpectedEOF`.
  `TestAttachEndsCleanlyBetweenFrames` and
  `TestAttachReportsAStreamCutInsideAPayload` check those two endings.
- A helper container whose output holds backup data or secrets sets its log
  driver to `none`, so Docker does not keep a copy of that output on disk.
  The archive and restore tests check volume helper specs; the two streamed
  image command tests check backup and restore helper specs.
- Released CLIs and agents refuse unknown manifest keys. A new key can't
  appear in kedgr-examples or in instructions for released versions until a
  release ships it.
- A token the CLI finds in the OS credential store is the person's admin
  token. It is filed under the configuration entry's own `token_env`, and
  `kedgr mcp` never reads it: the agent's approval gate holds only tokens
  marked `agent`, so an MCP server or a script's entry that fell back to it
  would bypass approvals.
  Blocking depguard restricts direct keyring imports to `internal/credstore`.
- Redact the active bearer token and any entered secret before displaying
  agent or registry diagnostics, including preflight errors. Exercise
  version preflight with a release-stamped CLI because dev builds skip it.

## Docs

- Mark new manifest keys `Since: "unreleased"` in `internal/manifest/keys.go`. Before making a release, stamp them with its version and regenerate the reference.

- `docs/user-guide.md` repeats exact CLI output, such as the next steps that
  `kedgr setup` prints. When a message changes, search `docs/` for its old
  text. A marked guide fence quotes its named golden, including any selected
  lines. Change the fixture input, run `go test ./internal/cli -run
  'TestCLIOutput/NAME' -args -update`, review the golden diff, and update the
  guide fence to match.
- berthy-web builds its Docs pages from `docs/user-guide.md` and
  `docs/spec-v1.md` on `main` every day, one page per heading. Renaming or
  renumbering a `##` or `###` heading, or an anchor a link points to, breaks
  the site build until berthy-web's split map is updated.
- A run against real services goes in `docs/real-service-verification.md`,
  with its date and version. In the guide, "Not verified against real
  services" stays a short list of what has not run. Update that list, and
  add no dated run there.

## Releases

These steps make a stable release that becomes Latest; a version with a `-`
is published as a prerelease. The owner picks the version. Do each step only
after the one before it passed.

- Merge pull requests with a squash merge whose subject ends with ` (#N)`.
  `internal/relnotes` fetches pull request N's body for that commit and reads
  its blocks (see CONTRIBUTING.md, "Release notes"). A commit on `main`
  without the suffix, as a rebase merge usually leaves, lands under
  "Other changes" without a note.
- Preview the notes on an up-to-date `main` with tags fetched, before the
  prepare commit:
  `GITHUB_REPOSITORY=fredimachado/kedgr go run ./internal/relnotes/cmd/relnotes`.
  Every user-facing pull request should appear under Changes and nothing
  under "Other changes". A pull request lands there too when its body has no
  completed block.
- Prepare the release in one pull request, `Prepare Kedgr vX.Y.Z` on
  `chore/prepare-vX.Y.Z`, with the release note `NONE`:
  - Stamp manifest keys as the Docs section says.
  - In `README.md`, set the version in the release link, the `VERSION=` line
    and the `gh release download` line. Rewrite the first `## Status`
    paragraph: the latest release, what it adds, and what an operator must
    do when upgrading. Dated runs and records keep their versions.
  - `KEDGR_RELEASE_VERSION=vX.Y.Z go test ./internal/manifest -run '^TestReleaseKeyVersions$'`
    passes.
- After the merge, record the merge commit's full SHA and wait for `ci.yml`
  to succeed on it (see "Before and after a push"). The release gate refuses
  a commit without a successful CI run. `gh run list --commit` needs the
  full SHA.
- Dry run: `gh workflow run release.yml --ref main -f version=vX.Y.Z`. It
  builds the tip of `main`, signs with a key of its own, previews the release
  notes in its summary and publishes nothing. It skips the full e2e suite,
  which the tag run runs before Publish. Check that the run's `headSha`
  is the recorded SHA and that it succeeded.
- Do the pre-tag check in CONTRIBUTING.md, "Release signing key
  (maintainers)". Then tag the recorded SHA with a lightweight tag and push
  only the tag: `git tag vX.Y.Z <SHA>`, then
  `git push origin refs/tags/vX.Y.Z`.
- The tag starts the release workflow. Its Publish job waits for a reviewer
  of the `release` environment. An agent approves it only when the owner
  said so for this release. `gh api repos/fredimachado/kedgr/actions/runs/RUN/pending_deployments`
  gives the environment id; approve with
  `gh api -X POST repos/fredimachado/kedgr/actions/runs/RUN/pending_deployments -F 'environment_ids[]=ID' -f state=approved -f comment=TEXT`.
- After publishing, check the release: marked Latest, five binaries,
  `checksums.txt` and `checksums.txt.sig`. In WSL, run the README install
  commands in a temporary folder, without the move to `/usr/local/bin`: the
  checksum passes and `./kedgr-linux-amd64 version --json` shows the version
  with `release: true`. Then verify a downloaded binary FILE with
  `gh attestation verify FILE -R fredimachado/kedgr --signer-workflow fredimachado/kedgr/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z`.
- A published release's files are never replaced: a fix ships as a new patch
  version. Edit the notes with `gh release edit`.
