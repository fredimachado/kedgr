# Kedgr end-to-end harness

The harness drives the real `kedgr` binary against a real agent and a real single-node Docker Swarm, the way a user
would. Each scenario is a script that deploys, inspects, or changes something through the CLI and asserts what the user
sees. Verification runs in WSL (distro `Ubuntu`) against the isolated daemon at `/var/tmp/berthy-phase2/docker.sock`.

## Run it

From Windows Git Bash:

    MSYS_NO_PATHCONV=1 wsl -d Ubuntu -- bash /mnt/d/code/berthy/test/e2e/run.sh 00-smoke

From inside WSL:

    bash /mnt/d/code/berthy/test/e2e/run.sh 00-smoke

CI runs the smoke scenarios in `smoke.txt` in two shards for relevant changes on ready (non-draft) pull requests and
on every push to `main`. A pull request also runs the scenarios it adds or changes with them, or the full suite when
it changes more than six. The full suite runs in seven shards nightly at 03:00 UTC on `main` and before a release.
Add the `full-e2e` label to a ready pull request to run the full suite, even for changes outside the usual e2e paths.
Dispatch `ci.yml` with scope `full` (the default) or `smoke` for an on-demand run. Nightly and dispatched runs run every CI job.
See the [release procedure](../../docs/releasing.md#verify-and-tag) for the checks on dry runs and tags.

Run one smoke shard locally against the configured fixture:

```bash
selected=$(bash test/e2e/shard.sh 1 2 smoke) &&
  test -n "$selected" &&
  mapfile -t scenarios <<< "$selected" &&
  bash test/e2e/run.sh "${scenarios[@]}"
```

Use a count of 7 and omit the scope to select a full shard.
`durations.txt` was last refreshed as a whole from Actions run 51498218409 at `4bab22bd`, except scenarios 55, 57, 60
and 61, which keep their earlier values. The measurements include fixture setup and run from each scenario's start to
the next scenario's start. The last scenario in a shard ends at its PASS line.
When a main-run measurement is unavailable, use a timed harness run including fixture setup, then replace it with a later
main-run measurement. The shard script retains a median fallback and assigns the longest scenarios to the lightest shard,
then runs each shard in name order.

With no scenario names, every `scenarios/*.sh` runs in name order. `--no-build` reuses the binaries already in
`$E2E_ROOT/bin`. `--keep` leaves the agent and the fakes running after the run; stop them with `stop.sh`. The exit code
is 0 when every scenario passes and 1 otherwise. From Git Bash, never inline a `$` expansion in `wsl -- bash -c '...'`:
put the logic in a script file and run that file by path.

The `27b-setup-token` scenario runs setup over SSH against the disposable systemd server in `test/fakeserver` and checks
that an unavailable credential store causes setup to show the token. Build the fakeserver image first with
`bash test/fakeserver/fakeserver.sh build`. It needs the fixture's isolated Docker daemon with privileged containers and
cgroup v2, network access for Docker's install script and images, and the SSH tools described in `test/fakeserver/README.md`.
Keep `$E2E_ROOT` on WSL's native filesystem so private file permissions and FIFOs work.
The normal harness also needs its configured Go and Docker binaries, `rsync`, `jq`, `curl`, `openssl`, and the
`127.0.0.1:15001/berthy-phase2/web:v1` and `:v2` source images on the isolated daemon.

## Scenario history

`run.sh` writes one line per planned scenario to `$E2E_ROOT/runs/results.jsonl`, with its outcome (`pass`, `fail`,
`setup_failed` or `not_run`) and the seconds of its setup and run. Every CI end-to-end job uploads that file as
`e2e-results-<part>-<attempt>`, kept for 90 days.

`history.py` reads those files through `gh` and prints one scenario's results, newest first, then the first failure of
the current streak and the last pass:

    python3 test/e2e/history.py 92-resend-lost-answer --limit 20

A scenario number such as `92` works when only one scenario has it. `--branch` reads another branch than `main`, and
`--json` prints JSON. It reads the runs of `ci.yml`, so it leaves out the full suite of a release. Besides the recorded
outcomes it shows `missing` (a job has no results, for example because it was cancelled before the harness started),
`expired` and `not_selected` (no job planned the scenario, as in most smoke runs). None of these counts as a pass.

## Layout

`129-cloudflare-access` exercises Access publication, failure, repair,
revocation, rollback, unprotection and cleanup through the real CLI and Swarm
with fake Cloudflare. Its ordered control-plane writes do not prove email
delivery, allowed/unlisted address admission, session expiry or connector JWT
enforcement. The owner verifies those with real Cloudflare and the intended
connector image; `test/fakecloudflared` does not proxy or validate tokens.

`$E2E_ROOT` is `~/berthy-e2e/harness` in WSL, unless `E2E_ROOT` is set.

- `src/`: a copy of the repo made by `build.sh`, with CR stripped from `*.go`, `go.mod` and `go.sum`.
- `bin/`: `kedgr`, `faketelegram`, `fakeotlp`, `fakewebhook`, `fakes3` and `tuidriver` (a program that runs a command in a pseudo-terminal and drives it with keys; see `test/tuidriver`).
- `run/`: the agent and CLI configs, `env.sh` (the tokens, mode 0600), the state key, the fake-server files, and pid files. `agent.json` is written from `run/environments.d/*.json`, one fragment per hosted environment.
- `manifest/`: `kedgr.yml`, the manifest that scenarios deploy from.
- `logs/`: the agent and fake logs of the current scenario. `setup.sh` clears them for each scenario.
- `runs/<scenario>/`: a copy of those logs, kept by `run.sh` after each scenario.
- `runs/results.jsonl`: the outcome of each planned scenario (see [scenario history](#scenario-history)).
- `docker-config/`: an empty Docker CLI config, so the Windows credential helper is never asked.

Loopback ports: agent `127.0.0.1:19501`, second agent `127.0.0.1:19502`, fake Telegram `127.0.0.1:18901`, fake OTLP
`127.0.0.1:18902`, fake webhook `127.0.0.1:18903`, fake S3 `127.0.0.1:18904`, and the throwaway registry `127.0.0.1:15021`.
A run that shares the daemon with others sets its own: `AGENT_LISTEN=127.0.0.1:1951<SLOT>`,
`AGENT2_LISTEN=127.0.0.1:1954<SLOT>`, `TG_LISTEN=127.0.0.1:1891<SLOT>`, `OTLP_LISTEN=127.0.0.1:1892<SLOT>`,
`HOOK_LISTEN=127.0.0.1:1895<SLOT>`, `S3_LISTEN=127.0.0.1:1897<SLOT>` and `REG=127.0.0.1:1503<SLOT>`.

The agent and the fakes do not start on an address that something already listens on. The start fails and names the process
when your user can read it. The harness leaves that process running: stop it yourself, or use other addresses.

The fake webhook (`test/fakewebhook`) takes the agent's webhook alerts and heartbeat pings. It records each request's method,
path, headers and body to `run/hook-requests.jsonl`; `hook_requests` and `hook_reset` in `lib.sh` read and clear the record,
`/_fake/fail` makes it answer an error status, and `stop_hook` and `start_hook` take it down and bring it back.

The fake S3 (`test/fakes3`) is the object storage of backups. It starts with the bucket `$S3_BUCKET` (`e2e-backups`), keeps its
data in memory, and accepts any access key, so a scenario that backs up sets the secrets `S3_ACCESS_KEY` and `S3_SECRET_KEY` to
any value and names `http://$S3_LISTEN` as the endpoint of a destination. `s3_objects PREFIX` in `lib.sh` lists what is stored
under PREFIX, as JSON, and a request to `/_fake/fail` makes the next one fail (see `test/fakes3`).

## Scripts

- `build.sh`: copies the repo, strips CR from Go sources, and builds the four binaries. Each is built to `*.new` and moved
  into place, so a failed build keeps the previous binary.
- `setup.sh`: builds a fresh fixture. It purges the previous e2e objects, makes the admin token (the only one in agent.json), a new state key and configs,
  starts an in-memory registry holding `e2e/web:v1` and `:v2` (pushed from the existing `127.0.0.1:15001` tags), validates
  the manifest, and starts the fakes and the agent, then makes the `ci` agent token through the API (`api_token` in lib.sh; `make_ciadmin` makes an agent admin token the same way). Running it twice ends in the same state.
- `stop.sh`: stops the agent and the fakes, and removes the e2e Swarm services, containers, volumes and registry. It leaves
  `$E2E_ROOT` in place.
- `run.sh`: builds (unless `--no-build`), then runs `setup.sh` and one scenario per name, each on a fresh fixture. It stops
  the fixture at the end unless `--keep`, prints a summary, and exits 1 when a scenario failed.
- `lib.sh`: settings, the `adm` and `ci` wrappers for the CLI, process helpers, `drive` (runs a command in a pseudo-terminal via `tuidriver`), and the assertions. `write_agent_config` joins the fragments of `run/environments.d` into `agent.json`, whose `server` is `fixture_server`: the daemon's name, the same for every fixture agent on that daemon, so none replaces another's `kedgr.server` label on the shared node; `add_environment PROJECT ENV` adds a hosted environment (state, key, admin token, fragment, manifest directory `$MAN-PROJECT-ENV`, CLI entry) and restarts the agent; `env_cmd PROJECT ENV CMD [ARGS]` runs kedgr as that environment's admin from its manifest directory. `start_agent` waits on `/healthz`, which answers once every hosted environment has started. `start_agent2` starts a second agent process on the same Docker daemon (`AGENT2_LISTEN`, `$RUN/agent2.json`, `$RUN/state2`) with one hosted environment (`$PROJECT`, `${ENVN}c`) and adds it to `admin.json`; `purge_fixture` stops it and removes its journaled network and workloads.
- `scenarios/`: one script per scenario. `00-smoke.sh` deploys v1, runs `exec`, lists the history, deploys v2 and rolls back.
  `38-two-agents.sh` starts a second agent and shows one project with an environment on each.
  `41-secret-generate-declared.sh` drives nameless `secret generate` for declared secrets, the deployed-reader and external-volume guards, and the named `--replace` escape hatch.
  `42-secret-guide.sh` drives the terminal secret guide, registry association replacement, and deploy.
  `43-guided-setup.sh` drives fresh and repeat setup over a disposable Debian SSH fixture; its first terminal snapshots are kept in a private temporary tmpfs directory and removed on exit.
  `44-setup-key-copy.sh` checks key copies, rotation, sudo recording and a rebuild using two disposable SSH fixtures.
  `100-deploy-before-ingress.sh` deploys an app with hostnames before ingress is configured, then checks that the first apply publishes them.

## Add a scenario

Follow the [scenario rules](AGENTS.md) for fixture ownership, assertions and cleanup.

A scenario that runs `kedgr setup` exports `HOME=$FS_HOME`, so the key copy lands in the fixture home. `run.sh` refuses to start otherwise. A snapshot or log that could hold a key or token is written to a private temporary directory first and archived only after it was checked.

Copy `scenarios/00-smoke.sh` to `scenarios/NN-name.sh` and keep its shape: source `../lib.sh`, drive `kedgr` through
`adm` (admin token) or `ci` (agent token), assert with `expect_eq`, `expect_contains`, `expect_not_contains` or
`expect_code`, and end with `finish`. A Swarm service is named `<project>-<environment>-<app>-<role>`, so the web role is
`$PROJECT-$ENVN-web-main`. `adm` and `ci` name only the environment, so they are right while one project has `$ENVN`; a scenario that adds a second project with the same environment name uses `env_cmd` from then on. To change the manifest, pipe a new one into `write_manifest`; `setup.sh` gives each scenario a fresh one.

## What it never touches

- The service `p2test-api-web`, the containers `berthy-phase2-proxy` and `berthy-phase2-registry`, and the overlay network
  `berthy-phase2-lab`, which the e2e services only attach to.
- Any Swarm object not labelled `kedgr.environment=e2e`, and any volume not named `e2e_*` or in a compose project `e2e*`.
- The source images `127.0.0.1:15001/berthy-phase2/web:*`. They are only tagged, and the e2e tags are removed again.
- Anything under `~/berthy-e2e/` outside `$E2E_ROOT`.

The harness exports `KEDGR_TOKEN_STORE=none` so no scenario accesses the OS credential store.

The harness never prints a token. Logs hold no tokens, and `grep -rF` over `logs/` is how to check that.
