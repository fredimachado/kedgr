# Working on Kedgr

## Before editing

Read the guidance for your task, including when you start at the repository
root or change a caller in a different package. Paths in these guides are
relative to the repository root unless linked.

| When changing | Read |
| --- | --- |
| Go code, secrets, diagnostics, streams, Docker or Compose | [Shared implementation rules](internal/AGENTS.md) |
| API routes, request decoding, approval plans or public errors | [Agent](internal/agent/AGENTS.md) |
| CLI arguments or standard input | [CLI](internal/cli/AGENTS.md) |
| Setup, key transfer or service activation | [Setup](internal/setup/AGENTS.md) |
| Deploy planning, admission, locks or outcomes | [Deploy](internal/deploy/AGENTS.md) |
| History maintenance or schema migrations | [State](internal/state/AGENTS.md) |
| Tests, fixtures or timing | [Testing](docs/testing.md) |
| End-to-end scenarios or the harness | [E2E](test/e2e/AGENTS.md) |
| Production command input/output or the scenario overlay files | [E2E](test/e2e/AGENTS.md) |
| Docs, manifest keys, CLI output or real-service records | [Documentation](docs/AGENTS.md) |
| Preparing, tagging or publishing a release | [Release procedure](docs/releasing.md) |

## Safeguards

- Write the failing test first and check that it fails without the change.
  Add an end-to-end scenario for each new user-facing feature.
- Keep tests away from the real Kedgr config, OS credential store and home
  directory for key copies. Follow the [isolation rules](docs/testing.md#isolation-and-state).
- Wait for events, never sleeps. Use `testing/synctest` for timeouts.
  Investigate flakes, including intermittent e2e failures. Run race tests in WSL.
- Keep secrets out of logs, diagnostics and helper container logs. Redact
  tokens and entered secrets before displaying errors. Never let `kedgr mcp`
  fall back to the operator's admin token.
- The CLI runs on Windows, macOS and Linux. The agent runs on Linux.
  Shared paths such as manifest paths must be relative, with forward slashes,
  no drive letter and no `..`. Use `internal/fsretry` for renames and directory
  replacement because Windows antivirus can briefly hold new files.
- Preserve local patches in `third_party/` when updating vendored code.
- If a finding recurs in a new form after two review rounds, name and fix the
  shared failing assumption instead of patching each example, so the next
  variant cannot bypass the same invariant.

## Commits and pull requests

- Run `go test ./...` before every commit, including fixups and amends during
  a rebase, and read its exit status before committing only on success. Guard
  tests check across packages, including `TestAgentJSONMemberOwnership` in
  `internal/api`.
- Use a short imperative subject such as `Add kedgr key rotate`. Aim for
  50 characters and never exceed 72. Leave a blank line, then explain why
  the change was needed, how it works and what verifies it.
- Use the [PR template](.github/pull_request_template.md) even from the CLI.
  Keep both [release blocks](CONTRIBUTING.md#release-notes).
- During a rebase, change only what conflicts require and preserve both sides'
  behavior; give any separate behavior change its own test, review and commit.
  When both sides rewrote the same lines for the same purpose, keep one
  version, normally main's, to avoid duplicate assertions (#707).
  Inspect union-merged `.agent/corrections.md` and `test/e2e/durations.txt`
  against the base so the diff contains only this branch's entries, each
  whole and separated, because union merges can interleave them silently.

## Before pushing

- Repeat the full checks after every rebase, even without a text conflict,
  because a sibling change can break callers without editing the same lines.
  If you waited for a commit, first confirm the rebased branch holds it
  (`git merge-base --is-ancestor <sha> HEAD`), because a fetch right after a
  merge can still return the old `main` (#925).
- Run `go test ./...` on both Windows and Linux. Check formatting including
  `third_party/` on a Linux checkout or rely on CI for formatting. Windows
  CRLF line endings make `gofmt -l` misleading. Use `-count=1` for Windows
  checks to avoid stalls in the Go test cache check.
- Run [blocking lint](CONTRIBUTING.md#blocking-lint) for all four CI targets.
- Run `python3 test/e2e/tests/scenarios.py` before pushing, after editing
  scenarios and after a rebase. See the [harness README](test/e2e/README.md#run-it)
  for local runs, CI coverage and how to request a full suite.
- Read the test and e2e results yourself before pushing. Never chain a push
  to a command that prints a log.

## After pushing and merging

- Watch CI until green, using `gh run watch --interval 60` or polling no
  faster than once a minute, because the default 3 s interval can exhaust
  GitHub's rate limit when several watchers run.
- A red `main` takes priority; require `CI result` in branch protection
  because it covers all selected jobs.
- After a rebase over files changed on `main`, require green CI on the new
  branch head before merging, because the combined changes need checking;
  if `main` did not touch the branch's files, the branch's earlier green
  run suffices.
- For a known, tracked flake on `main`, confirm the failure is unrelated to
  the merged change, rerun only failed jobs and link the run in the flake's
  issue so the evidence stays with the tracked failure.
- A new push to `main` cancels an earlier run. If no run starts for the tip,
  dispatch `gh workflow run ci.yml --ref main`.
- Squash merge with a subject ending in ` (#N)` so release notes can find
  the PR body. The owner chooses the release version. Only approve publication
  with the owner's explicit authorization for that release.

## Maintaining these instructions

- Keep shared safeguards here. Put specific rules in the nearest applicable
  `AGENTS.md` and procedures in the linked guides. Update existing rules first.
- Prefer regression tests or lint checks for mistakes they can detect.
  State the rule and its reason here or in the relevant guide. Keep incident
  history and extended examples with the code or tests.
