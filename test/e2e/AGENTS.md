# End-to-end scenarios

## Running and naming scenarios

- `test/e2e/run.sh [--no-build] [--keep] [scenario...]` runs the scenarios
  against a real Swarm. See the [harness README](README.md#run-it).
- Run the [scenario check](../../AGENTS.md#before-pushing) after edits,
  after rebasing and before pushing. `scenario-sleeps.tsv` pins reviewed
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
  Remove local fixture images by tag, never by image ID, because forcing
  removal by ID drops other tags on it, including images another run needs.
- The harness builds the working tree. To check committed work while someone
  else edits the checkout, run it from a clean clone of HEAD.
- Write the harness's Python, heredocs in scenarios included, for Python 3.8,
  which the WSL fixture has: `str.removesuffix` and other newer features fail
  there. Neither `scenarios.py` nor CI, which runs a newer Python, catches
  them (#904).
- When a command reads or refuses new input, or its output changes, search
  `test/e2e/scenarios/` for its callers and old matched text, update their
  fixtures and assertions, and run them; structural checks cannot prove the
  scenarios still exercise the command correctly.
- `TestScenarioText` in `internal/scenariotext` fails when a scenario's
  `grep`, `expect_*` or `[[ ]]` looks for a message that no Kedgr source
  holds, because a check that a text is absent then passes for ever. Correct
  the text, or list it in `tests/scenario-text.tsv` with the reason when it
  comes from elsewhere. The guard does not read variables, `[ ]`, `jq`, `awk`
  or terminal driver steps.
- A change to source that a fixture overlay rewrites runs the full e2e suite
  before merge, using the `full-e2e` label for CI. Search `test/e2e` for
  `read_text` and check replacement anchors, because smoke CI skips affected
  scenarios.

## Docker events and containers

- A scenario that watches `docker events` passes `--since` a timestamp taken
  before the action it watches, and reads attributes such as the image from
  the event itself. A watcher started in the background can miss a one-shot
  event, and a live `docker inspect` fails once the container is gone.
  In `--format`, read a container's ID as `{{.Actor.ID}}`, because Docker 29
  has no `{{.ID}}` for events (#899).
- A fixture that needs a memory kill starts many small processes, as scenario
  29 does, because one large allocation can swap for minutes before the
  kernel kills it (#913).
- `docker events --since` replays only the daemon's last 256 events, and
  health-check exec events can fill that within a minute. To prove an event
  did not happen, start a streaming watcher with `--since` before the action,
  start a marker container after it, wait for the marker in the watcher's
  output, then read the absence from that output. Scenario 112 does this.
- Compare what Kedgr reads about a service with the raw API
  (`curl --unix-socket`), not with `docker service inspect`, which fills in
  defaults that the API does not return.
- Never inspect a container Swarm replaced to prove it stopped. Docker may
  already have removed it, and the inspect fails with "no such object".
  Prove the old container is no longer running by its exact absence from a
  successful listing of running containers, and inspect only a container that
  listing shows (scenario 114).

## Assertions and failures

- Select alerts, webhooks and Telegram messages by text or kind before counting
  them. Host checks such as `public_ports` can send unrelated messages in CI.
  A failing scenario that stopped the agent leaves it stopped, so a new process
  cannot overwrite `agent.pid` before teardown.
- In a scenario, prove absence from a successful listing (captured, exit
  checked, exact match) with `expect_absent`, prove a refusal by its diagnostic
  text, and record the "before" value as exactly one ID before comparing it with
  "after".
  For packet-capture absence, require final tcpdump statistics showing no
  kernel drops and equal captured and received counts; a partial capture can
  hide traffic.
- Do not rely on `set -e` in a scenario. Many scenarios run without it, and
  `die` inside `$(...)` exits only the subshell. Write `x=$(...) || die ...`.
  When the comparison needs a value, such as a service ID, also refuse an
  empty one. Two failed captures compare equal as empty strings.
- An assertion about a check's health after a clock change or another event
  waits for a monitor evaluation that ran after the event. Persisted check rows
  can still hold the earlier result. No API field says when a check last ran,
  so scenario 117 observes completed monitor runs through its fixture overlay.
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
- After starting or restarting an agent, wait for `/healthz` before sending
  requests; `systemctl start` returns before a Type=simple service listens.

## Terminal snapshots

- A TUI scenario waits for every text it will assert, then takes one snapshot
  of that screen and counts exactly on it. Several snapshots, or a toggle used
  as a frame barrier, can still combine two frames. `test/tuidriver` applies
  each synchronized-output frame whole. The program's first view is not
  bracketed yet (#553).
- Size a TUI scenario's terminal from what it lists, with a floor and a cap.
  Other runs on a shared daemon add their containers to the Server tab, and a
  fixed height can push the scenario's own rows out of view.
- A change to an interactive prompt or menu, or to when or where a command
  prompts, runs every scenario that drives it through `test/tuidriver`, or
  adds the `full-e2e` label to the ready pull request. Without that label, CI
  on a ready pull request runs only the smoke scenarios and up to six that it
  adds or changes (more run the full suite), so a broken prompt step in one it
  does not touch can first fail in the nightly run (#915 broke scenario 129 on
  main).
  The driver drops an inherited `CI` from the program it starts, so a step
  behaves the same locally and in CI. A step that needs CI behaviour sets it
  with `--env CI=true`.
  `TestDriveChildDoesNotInheritCI` checks this.
