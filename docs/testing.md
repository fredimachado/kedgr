# Testing Kedgr

## Isolation and state

- Keep key copies out of the real home directory. `cli.KeyHome` finds no
  folder unless `cmd/kedgr` sets it. E2E scenarios running `kedgr setup`
  must export `HOME=$FS_HOME`.
- Pass `--config` or set `KEDGR_CONFIG` to a temporary file. Leave the user's
  config and OS credentials alone. `agentclient.TokenStore` defaults to
  `credstore.None()` and the e2e harness exports `KEDGR_TOKEN_STORE=none`.
  Only the dedicated store test may use the OS store, with
  `KEDGR_TEST_OS_STORE=1` and a random service name it deletes.
- A test that proves nothing was written to the user configuration directory
  accepts `fs.ErrNotExist` when it reads that directory. On macOS
  `os.UserConfigDir` is `$HOME/Library/Application Support`, which an empty
  test home lacks. Point `XDG_CONFIG_HOME` at a missing directory so Linux
  runs cover the same case, as `setupCloudflareFixture` does.
- Also run `./internal/cfoauth/...`, `./internal/cli/...` and
  `./internal/credstore/credtest/...` with `-tags kedgr_e2e` (and `-race` in
  WSL/Linux) to cover the isolated file store, subprocess refresh and e2e test
  runtime guards.
- Use `state.CopyTestDatabase` for an empty migrated store. Only schema,
  migration and opener tests opt into fresh databases through the `state.Open`
  guard. Keep each package's race run under 300 s, half the CI timeout.
  CI runs `internal/deploy` as two halves, so its budget is per half. One half is
  `go test -race -count=1 -timeout 600s -run '^Test[A-I]' ./internal/deploy`;
  the other takes `-skip` in place of `-run`. Profile before raising that limit.
- Give a local race check CI's `-timeout 600s` and list every package that
  took more than 300 s. A longer local limit hides a failure that CI then
  reports (#768).
- Before asking for more race time, measure the package on the base and on
  the branch. Many small tests can add up without a single slow one: #768
  added about 25% to `internal/deploy`, and its slowest test took 18 s.
- `internal/agent` is the next package near the race budget: it took between
  224 s and 324 s in three CI runs on 2026-12-22. If it grows, profile it or
  split it the way `internal/deploy` is split.
- The Windows and macOS test steps in CI use `-timeout 900s`, at least twice
  what the slowest package needs on a normal Windows runner:
  `internal/deploy`, 360 s and 383 s in two runs on 2026-12-23 (#840). When a
  package there passes 450 s, make its tests faster before raising the limit.
- On a Windows runner a disk flush takes 20 to 35 ms and a new process about
  60 ms, so count flushes and processes before blaming one test. A test in
  `internal/state` that writes hundreds of rows to pass a history limit uses
  `historyTestStore`, which skips the flushes. Tests of locks, receipts,
  retries or recovery keep a store opened with `state.Open`.
- Register SQLite hooks once per process and remove fixture subscriptions
  during cleanup. The pinned driver installs every registered function on
  every new connection, so repeated registrations slow store opens.
- Start `git` in a Go test only through `gittest`, which drops inherited
  `GIT_*` variables and the contributor's Git settings, so a run from a hook or
  `git rebase -x` changes only the fixture (`TestGitStartsOnlyInGittest`).
  Build fixture programs with `-buildvcs=false`, because `go build` runs `git`
  too. The e2e scenarios run `git` in the shell: clear `GIT_*` before you start
  them.
- Default agent tests' `CloudflareAPIURL` and other outside API bases to
  `https://` plus `dialtest.Refused`, using `dialtest.Dial`, unless the test
  explicitly supplies a local fake, so a doctor check cannot reach a real API.
  For validated configurations, use HTTP only where validation permits it,
  such as loopback fakes, so a refusal reaches the dialer.

## Fakes and fixtures

- Build fake agent rows through one helper that fills every field the writer
  always sets, because impossible rows cannot prove a consumer handles real
  answers. Send deliberately malformed answers as raw bytes and label them.
- A fake that embeds a nil interface must implement every method the tested
  code calls, because a recovered nil dereference passes the test and on
  Windows can corrupt the test binary's memory (golang/go#81238).
- To make a server fail, keep its listener open and let its handler fail,
  for example with `panic(http.ErrAbortHandler)`, then assert that the request
  arrived. Another server can get the port of a closed one, and the test then
  passes on that server's 404.
- A helper process that stands in for a program fails only in the way the
  test is about. One that must exit 3 first prints a valid report, because
  without it the test can pass through the "no valid output" branch.
- Key a fake's inventory and mutations by the target the call names, or
  assert its recorded call targets, so a call aimed at the wrong host or
  Compose project fails the test.

## Time and events

- A pause that waits for another program takes real time, in a bubble too,
  because that program does not run on the fake clock. `internal/fsretry`
  pauses in a system call for this, so a test that holds a file past the retry
  budget takes those 2 s for real.
- Do not add real-time waits outside an inline `testing/synctest.Test`
  callback. Use events for success, `testing/synctest` for timeout behavior
  and `synctest.Wait()` to let work settle; even a 1 ms real timer races the
  runner. Remove incidental `deploy_timeout` settings or control their clock
  so they cannot beat the intended result, such as a task exit. The existing
  `time.Sleep` lint in `.golangci.yml` remains in force alongside this guard.
- The Go test guard (`TestRealTimeWaits` in `internal/testtime/baseline_test.go`,
  scanner in `internal/testtime/scan_test.go`) checks all Go test files across
  platforms and build tags for unbubbled calls to:
  - `time.Sleep`, `time.After`, `time.AfterFunc`, `time.NewTimer`, `time.Tick`
    and `time.NewTicker`
  - `context.WithTimeout`, `context.WithTimeoutCause`, `context.WithDeadline`
    and `context.WithDeadlineCause`
  - `SetDeadline`, `SetReadDeadline` and `SetWriteDeadline` selector calls
    that construct a deadline from `time.Now()` or `time.Now().Add(...)`
  - `time.Now`, `time.Since` and `time.Until` inside a `for` condition subtree,
    including inline function literals called in that condition (reported as
    `time.Now (loop)`, `time.Since (loop)` or `time.Until (loop)`). Ordinary
    timestamp reads elsewhere (such as deadline assignments, `if` conditions,
    `for` initializers, post statements, loop bodies and `range` expressions)
    are allowed. Compare the real-clock loop at `test/tuidriver/driver_test.go:335-339`
    with the bubbled loop at `internal/agent/cluster_ops_test.go:650,703`.
- Only an inline function literal passed as the second argument of
  `testing/synctest.Test` (and goroutines or nested literals started inside it)
  is treated as bubbled. Separately declared helpers are checked conservatively
  because they can also have real-clock callers, and `synctest.Wait()` alone
  grants no exemption.
- Run `go test -count=1 ./internal/testtime` to verify against
  `internal/testtime/real_waits.golden`. Each row accounts for one occurrence
  of `(path, owner, api)`, so repeated rows represent multiple accepted
  occurrences. After removing a listed wait or moving it into a bubble, remove
  the obsolete row with
  `go test -count=1 -run '^TestRealTimeWaits$' ./internal/testtime -args -update`.
  `-update` creates the golden when it is missing and refuses any growth
  relative to an existing local golden; the pull-request CI check
  independently rejects any growth against the base's golden.
- When replacing a sleep, preserve the original bounds. Record virtual time
  when releasing the gate, then assert both the event and elapsed virtual time,
  as in `internal/jobs/jobs_test.go:443-462`.
- Reset the fake and configure all its responses before starting the flow
  that calls it; never reconfigure it from a helper goroutine after that flow
  starts, because the program can reach it first under CPU load (#722).
- Signal the phase from the fake that observes it, count deliveries only
  after sends finish and check final counts after joining the worker.
  Signal only events the test reads. A nonblocking one-shot avoids stalling
  a worker during teardown.
- A failure-only watchdog is still a real timer. Outside a `testing/synctest`
  bubble, add one only through a one-use entry in `waitExemptions`
  (`internal/testtime/baseline_test.go`), which must match exactly one
  occurrence. An exemption requires a specific external event that cannot
  advance on the fake clock, a failure-only bound, cleanup that releases
  resources and joins the worker, and a reviewed reason (see the Unix child
  signal helper at `internal/cli/command_signal_unix_test.go:18-35`). A long
  timeout or an existing baseline entry is not justification.
- For pseudo-terminals, write a marker from the peer and read through it.
  Echo can arrive in pieces and a missing byte can block a fixed-size read.
- Investigate flaky tests before rerunning them, and run
  `go test -race ./...` in WSL because some races only surface there.
  Stress suspicious helpers in WSL with
  `taskset -c 0 env GOMAXPROCS=8 go test -race -count=500 -run <test>`
  because single runs can miss scheduling races.
- Control a production deadline's clock or inject the deadline in tests;
  a slow subprocess on a loaded runner must not turn it into a test timeout.
- A UI test waits for the commands it started to finish, because a quiet
  grace period can end while a command is still in flight.
- Bound what a call allocates with `testalloc.Bytes`. `MemStats.TotalAlloc`
  counts the whole process, so a single measurement also counts other
  goroutines (#753), and a forced `runtime.GC()` can wait for a very long
  time on a loaded machine without changing the total (#658). Blocking lint
  refuses both in tests.

## Cleanup

- Wait for operations before closing their store. The controller owns
  goroutines that outlive requests and drains them at shutdown.
- Assert expected events in the test body. Cleanup must release fixtures
  even if an event never arrives, or a regression hangs the package.
- Test goroutines send results on a channel. Never call `t.Fatal` or a
  helper such as `send(t, ...)` that calls it from a worker. During teardown,
  release resources, close them and join the worker.
- Cancel outstanding client requests before closing a fake server. Otherwise
  an object-store client can retry a cut request with real backoff.
- Wait for every child process before removing its temporary directory,
  especially on Windows. Never start `go` with a temporary `HOME` or user
  config directory. Its telemetry child may still write after `go` exits,
  breaking cleanup on macOS. Use `build.Default.GOROOT` instead of
  `go env GOROOT` (see `TestNewYorkTZifDoesNotRunGo` and
  `TestGoZoneTZifDoesNotRunGo`).

## Assertions and platforms

- Test [Compose target selection](../internal/AGENTS.md#docker-and-compose)
  locally and remotely with a fake Docker inventory. Give two projects the
  same service name and one a custom `container_name`. Assert both host and
  container. Test any fallback separately.
- For dry runs, prove that no operation exists for the request ID or that
  history is unchanged. An active-operation check misses failures that were
  recorded and released the lock.
- Decode JSON logs into a struct or `map[string]any` because slog attributes
  can be numbers or booleans.
- A test normalizer erases only the one value that may differ, matched by the
  text around it, as `normalizeUploadLengths` does. One that replaces every
  number also hides a wrong number (#921).
- Resolve `t.TempDir()` with `filepath.EvalSymlinks` once, in the fixture,
  before comparing it with a path the code reports. It lies under a symlink
  on macOS and has an 8.3 short name on the Windows CI runner, so the test
  would fail only there.
- Check user input such as time zone spelling against the canonical name.
  Opening a file can succeed with the wrong case on Windows or macOS and
  fail on Linux.
- Run tests of Linux server shell fragments only on Linux. For example,
  macOS BSD `stat` lacks `-c`. See `TestProbeCopiesBoundedLocaltime`.
- Let a guard test check references and declarations, as
  `TestObservationProducerOwnership` does, and leave the rest to types and
  behavior tests. A guard that tries to prove by analysis that nothing can
  bypass it meets a new way around in every review round (#762).

## Shell and CI checks

- Run at most three heavy check suites at once on one machine, including
  race, full Windows and e2e runs, so resource contention does not cause
  subprocess timeouts or process kills.
- Under `pipefail`, capture a listing and match it with a here-string instead
  of piping it to an early-exiting command such as `grep -q` or `head`;
  the producer's SIGPIPE can turn a match into failure.
- Give CI and release module downloads a bounded retry for transport
  failures, so a transient proxy failure does not stop the build.
- Pin or record CI's ShellCheck version and use it locally, including with
  actionlint, so new diagnostics arrive through a deliberate tool upgrade.
