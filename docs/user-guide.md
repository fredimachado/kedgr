# Kedgr user guide

Kedgr deploys and runs apps on Docker servers. This guide teaches it by doing: you deploy and manage one small app, a todo list, from an empty server to a rebuilt one.

Read it from top to bottom once. Every command, flag and manifest key appears at the point in the story where you need it. A complete reference follows the story, so you can come back and look things up.

The files the guide uses are in [`examples/todo/`](../examples/todo/). They pass `kedgr config validate` for both environments.

## Contents

1. [What Kedgr is](#1-what-kedgr-is)
2. [Words you will see](#2-words-you-will-see)
3. [The todo app](#3-the-todo-app)
4. [Step by step](#4-step-by-step)
   1. [Prepare a server and set it up](#step-1-prepare-a-server-and-set-it-up)
   2. [Write the manifest](#step-2-write-the-manifest)
   3. [Registry credentials and secrets](#step-3-registry-credentials-and-secrets)
   4. [The first deploy](#step-4-the-first-deploy)
   5. [Look at it](#step-5-look-at-it)
   6. [Ship a new version of the API](#step-6-ship-a-new-version-of-the-api)
   7. [Put it on the internet](#step-7-put-it-on-the-internet)
   8. [Keep it healthy](#step-8-keep-it-healthy)
   9. [Scheduled commands](#step-9-scheduled-commands)
   10. [Backups and restore](#step-10-backups-and-restore)
   11. [Protected environments and AI agents](#step-11-protected-environments-and-ai-agents)
   12. [The terminal UI](#step-12-the-terminal-ui)
   13. [Update the database or the cache](#step-13-update-the-database-or-the-cache)
   14. [Clean up](#step-14-clean-up)
   15. [Rebuild a server](#step-15-rebuild-a-server)
   - [Add a second server](#add-a-second-server)
5. [Reference](#5-reference)
6. [Limits and what is not there yet](#6-limits-and-what-is-not-there-yet)

## How to read the commands

- Run `kedgr help`, `kedgr -h`, or `kedgr --help` on its own to list the commands and see what each one does. These forms work without a manifest or CLI configuration and exit `0`.
- `prod` is the environment in the story, of the project `todo`. The server is `192.168.50.5`, and its agent listens on `192.168.50.5:7710`.
- Without `--context`, commands that target one environment need `-e prod`, which names the environment; `ui` can also choose a configured context at startup. Without `-e`, they read `KEDGR_ENV` from the shell (for example `export KEDGR_ENV=prod`). A given `-e` wins, including an empty one. `KEDGR_ENV` lives in the shell only; it is never written to the CLI configuration. `context current` also reads it to inspect the target offline. `context add`, `context list` and `context remove`, `agent token`, `state-restore` and `mcp` do not read it; only the warning about a [hidden alias](#aliases) does, for the `context` commands and `state-restore`. The project comes from `--project`, else the `project` of `kedgr.yml` in the directory you run from, else the only project that has that environment. They find the CLI configuration file on their own, from the first of these that is set:

  1. `--config <file>`
  2. the `KEDGR_CONFIG` environment variable
  3. `kedgr/config.json` in your user configuration directory: `~/.config/kedgr/config.json` on Linux (or `$XDG_CONFIG_HOME/kedgr/config.json` when that is set), `~/Library/Application Support/kedgr/config.json` on macOS, and `%AppData%\kedgr\config.json` on Windows

  The file maps each project and environment to its agent and names the variable that holds its token. It never holds a token. A path that is a symlink is followed when the CLI writes the file, so a managed (dotfiles) target stays the one in use. Commands use the variable first, then look in the OS credential store when it is empty. A stored token belongs to that agent, project, environment and token variable, so another entry with a different variable cannot use it. Set `KEDGR_TOKEN_STORE=none` to disable the store. When the store does not answer in time, the error says it may be locked; when there is no store, it says this machine has none. When none of the three is set, or the file is missing, the error names the path it looked for.

- `--context PROJECT/ENV` selects a configured pair on exactly `context current`, `config validate`, `deploy`, `apply`, `ps`, `logs`, `server list` and `cloudflare connect`, `status`, `rotate`, `disconnect` and `use-manual`. It wins over `KEDGR_ENV`, even an invalid value. Repeating it, combining it with `-e` or `--project`, or using an invalid pair exits 2 before configuration, credentials or agent access. Commands using the shared change-flag parser, such as `restart` and `config show`, refuse an unsupported selector with `--context is not a flag of KEY` and exit 2 before reading configuration or credentials. Other parsers also refuse it with exit 2, but the wording differs. The shared read parser reports `unknown flag --context` when the command does not support it, including `describe`, `stats`, `df` and `checks accept public_ports`. Every such refusal prints the command's usage line. Local commands can report `unknown flag --context`, `flag provided but not defined: -context`, or `unknown argument --context`, depending on the command. An alias cannot select a target with it.
- With `--context`, `config validate`, `deploy`, `apply` and `cloudflare connect` (without `--resume`) use the project's linked manifest directory. `--manifest-dir DIR` overrides the link for that invocation. The manifest must name that project. Missing, unreadable or mismatched files stop the command before its first request, with no fallback to the working directory. `config validate --config FILE` is allowed only with `--context`; ordinary validation stays offline and independent of CLI configuration.
- `context current --context` inspects the configured pair without a checkout, links or credentials. It refuses `--manifest-dir`. Ordinary `context current` keeps `--manifest-dir`; an explicitly empty `--manifest-dir ""` disables local discovery.
- An explicit-context deploy or apply prints one banner on stderr before its first request, even when stderr is redirected. It names the selected pair, full agent URL, absolute manifest directory, checkout revision when available and recorded `--commit` when given. Dry runs print it too. JSON stdout stays machine-readable. The terminal-only banner described below applies to invocations without `--context`.
- `<token>`, `<password>` and similar in angle brackets are placeholders. The guide never prints a real token or secret. A secret is typed at a hidden prompt or piped in, so it never appears in a command line or in your shell history.
- Flags can come in any order, before or after the app name. The one exception is `exec` and `run`: everything after `--` is the command to run.
- A flag that needs a value refuses another Kedgr flag in its place, even one of a different command. `kedgr deploy api -e --dry-run` exits 2 with `-e requires a value, but the next word is the flag --dry-run`, before it reads configuration or sends a request.
- The exit code matters. `0` means done. `1` means the command failed or the agent recorded an unsuccessful operation. `2` means invalid command-line usage. `3` means an AI agent's change is held for approval. `4` means the outcome of an admitted operation is unknown. `130` means you stopped the local command with Ctrl-C. Interactive `exec -i` and `run -i` forward the remote command's exit code.
- On a terminal, a changing remote command or `setup` prints one line to stderr before it does anything, dry runs included: `kedgr: todo/prod at http://192.168.50.5:7710` for a remote command, or `kedgr: todo/prod on ops@192.168.50.5` (or `on this server` with `--local`) for `setup`. When `KEDGR_ENV` chose the environment, the line ends with ` (environment from KEDGR_ENV)`. With stderr redirected, or under `--json` on stdout, nothing is added.
- If the agent cannot be reached, human mode prints the address and reason to stderr. With `--json`, a standalone command or a batch deploy preflight prints an object on stdout with code `agent_connection_failed` and the diagnostic in `reason`. For a failure while submitting an app in a batch deploy, the object is under that app’s `result`, for example `{"apps":[{"app":"api","exit":1,"result":{"code":"agent_connection_failed","reason":"agent connection failed at 192.168.50.5:7710: connection refused"}}]}`. Check `apps[i].result.code` for those failures. When the agent may have admitted a deploy, rollback, restart, restore or promotion whose every answer was lost, the object also has `request_id`, and human mode prints two more lines after the diagnostic: `request id: <id>` and `the agent may have admitted this change: run kedgr follow with this request id in the same environment to follow it instead of starting another`. If the id came from `--request-id` and contains the token, it is not printed; the second line then reads `the agent may have admitted this change under the --request-id you gave: run kedgr follow with that --request-id in the same environment to follow it instead of starting another`. See [When the answer is lost](#flags-of-deploy). The command exits `1`. Ctrl-C during a read such as `ps` exits `130` without a connection-failure diagnostic.
- In human-readable mode, longer waits show a delayed spinner on stderr. These include non-streaming reads, selected agent requests and preflights, setup and migrate steps, credential and secret operations, backups, job runs, cancellation, approvals and operation followers. Animation requires a supported terminal at least 30 columns wide. Short waits stay quiet. Results, steps, tables and records go to stdout, so `kedgr deploy ... > result.txt` shows progress while the file receives plain text. The CLI decides colour independently for each stream. An eligible terminal can show colour at any width. `NO_COLOR` turns colour off while the spinner still animates. Status words remain readable on dumb or unsupported terminals. A redirected stream keeps plain event text and never receives a progress frame. Only deploy and rollback followers with terminal stderr may request the rollout milestones of image roles and Compose services. `--json` prints exactly one JSON object for that command shape, without terminal controls. After an event stream drops, the CLI retries status transport failures for up to two minutes starting when the first status GET begins. The reads and the waits between them count toward this budget. If the operation is still running when the agent answers, the CLI resumes from the last complete event ID. An expired budget, a refused watch request, or an invalid status response leaves the outcome unknown and exits `4`. The CLI emits no operation record when the outcome is unknown. Ctrl-C stops the local follower and exits `130`. SIGTERM exits `143`, and SIGHUP on Unix exits `129`. The CLI prints the operation ID and scoped `follow`, `diagnostics` and `cancel` commands when it loses or interrupts an active watch. The operation may continue on the agent.

---

## 1. What Kedgr is

Kedgr is one program with four jobs. It runs on a server as the **agent**. On your laptop and in CI it is the **CLI**. It also has a full-screen **terminal UI** and an **MCP server** for AI agents.

The agent lives on the server, next to Docker. It deploys apps, checks their health, runs scheduled commands, backs up volumes, and sends alerts. The CLI, the UI and the MCP server only talk to the agent. There is no central server.

```text
   Your laptop                CI runner
   CLI, UI, MCP               CLI in the pipeline
        |                          |
        |   private network (VPN)  |        plain HTTP, scoped token
        +-------------+------------+
                      v
  +------------------ Server ------------------------------------------+
  |  Kedgr agent  (systemd service, API on a private address)         |
  |     |                                                              |
  |     +--> hosted environments (project/environment), each with      |
  |     |    its own state, key, tokens, network and Docker names      |
  |     +--> Docker Swarm: image apps (api)                            |
  |     +--> Docker Compose: postgres, redis, ...                      |
  +-----|-------------|---------------|---------------|----------------+
        |             |               |               |
        v             v               v               v
   Image registry  Object storage  Telegram       Cloudflare API
   (pulls)         (S3 backups)    (alerts)       (tunnel, DNS)
                                                      |
   OTLP backend  <--- metrics export                  v
                                         Public traffic via the tunnel
```

A few decisions shape everything else:

- **One agent per server.** That agent hosts any number of (project, environment) pairs. `todo/prod` and `shop/prod` can share a server; so can `todo/prod` and `todo/stage`. Each hosted environment has its own secrets and tokens.
- **Private network only.** The agent listens on one private address and speaks plain HTTP. The private network (a VPN such as WireGuard or Tailscale) encrypts it. Every request carries a token.
- **Swarm is always on.** Image apps run as Docker Swarm services, even on one server. That gives rolling updates and rollback.
- **Git is the source of truth.** What you want lives in a manifest in your repository. Every deploy sends the manifest of the commit you deploy. Nothing is configured by hand on the server.
- **Kedgr does not build images.** CI builds and pushes them. Kedgr deploys images that already exist.

## 2. Words you will see

| Word | Meaning |
| --- | --- |
| **Project** | One application and what supports it, described by one manifest (`kedgr.yml`, key `project`). Unrelated to every other project. |
| **Environment** | One named target of a project, such as `prod` or `dev`, with its overlay file. Select one with `-e`, `KEDGR_ENV`, or `--context PROJECT/ENV` on supported commands. There is no default. Two projects may both have `prod`. |
| **Hosted environment** | A (project, environment) pair as an agent runs it, written `project/environment`. It owns its state, key, tokens, network, Docker objects and claimed names. It is the unit of isolation, of the deploy lock, of the state backup and of `destroy`. |
| **Context** | One entry of the CLI configuration: a project's environment, the URL of its agent, and the variable that holds its token. `kedgr setup` writes it on the machine that runs it; `kedgr context add` writes it on any other. |
| **Link** | A machine-local association from a project to its absolute manifest directory, shared by its environments. It contains no agent address or token. |
| **App** | One thing Kedgr runs, named in the manifest: `api`, `postgres`, `redis`. |
| **Kind** | How an app runs. `image` apps are Swarm services made from a registry image. `compose` apps are `docker compose` projects made from a Compose file in your repository. |
| **Role** | A part of an image app that runs the same image with its own replica count, command, health check and resources. The API has one role, `web`. You could add a `worker` role later. |
| **Replica** | One running copy of a role. |
| **Release** | One recorded deploy of an app: the image digest (or Compose file), the commit, and the manifest at that time. Rollback goes back to a release. |
| **Operation** | One change run by the agent: a deploy, a rollback, a restart, a restore. It has an id, a state (`running`, `succeeded`, `failed`, `rolled_back`, `interrupted`, `recovery_required`), and events you can follow. |
| **Digest** | A `sha256:` hash that names one exact image. A tag such as `1.4.2` can move. A digest cannot. Kedgr pins every deploy to a digest. |
| **Stateful** | A Compose app marked `stateful: true`. It holds data, so Kedgr never recreates or removes it unless the command says so with `--allow-recreate`. Once a release with it is applied, the environment keeps the mark until an admin runs `kedgr stateful clear`. |
| **Protected** | An environment marked `protected: true`. The agent admits only an image digest, never a mutable tag. A human admin can still pick a tag in the CLI. The CLI resolves it and submits the digest. Changes that AI agents ask for are held until a person approves them. |
| **Token** | The secret a client sends to the agent. Each token has one hosted environment and one scope: `read`, `deploy` or `admin`. Setup makes the first `admin` token; every other token is made with `kedgr token create`, kept as a digest in that environment's state, and can expire. |
| **Agent token** | A token marked as belonging to an AI agent. On a protected environment its changes are held. It can never approve anything, and it can never make or revoke a token. |
| **Approval** | A change that an agent token asked for on a protected environment. It waits for a person to approve or reject it, and expires after 15 minutes. |
| **Lock** | The environment's deploy lock. A deploy takes it for its length, and a deploy of every app holds it for the whole run. You can also take it by hand to freeze deploys. |
| **Manifest** | The YAML that says what you want: `kedgr.yml` plus one overlay per environment. |
| **Overlay** | `kedgr.<environment>.yml`. It changes the base manifest for one environment. |
| **Secret** | A value the agent stores encrypted on the server, set with `kedgr secret set`. The manifest names it. It never holds the value. |
| **Agent state** | One hosted environment's SQLite file: secrets, releases, history, audit log, claimed Docker names. Secrets are sealed with that environment's key file on the server. |

**Token scopes** in one table (the full list is in the [reference](#token-scopes)):

| Scope | You can |
| --- | --- |
| `read` | Look: `ps`, `describe`, `logs`, `stats`, `df`, `history`, `doctor`, `audit`, `checks`, `jobs`, `server list`, `backup list`, `ingress status`, `approvals`. |
| `deploy` | Everything in `read`, plus deploy, promote, roll back, restart, scale, run jobs and backups, take the lock, apply ingress, read diagnostics. |
| `admin` | Everything in `deploy`, plus secrets, `versions`, `exec`, `run`, `prune`, `restore`, `remove`, `destroy`, recreating stateful apps, `stateful clear`, `approve`, `reject` and `token`. A human admin token may list and resolve registry tags. An agent token cannot. |

## 3. The todo app

The todo app has three parts. They run in one project, `todo`. Each environment has its own overlay network (`todo-dev`, `todo-prod` by default).

| App | Kind | What it is |
| --- | --- | --- |
| `api` | `image` | The web service. The image is `ghcr.io/acme/todo-api`, in a **private** registry. It runs as the `web` role: two replicas in prod, one in dev. |
| `postgres` | `compose`, `stateful: true` | The database. It has its own Compose file, a named volume for its data, and a second volume for database dumps. |
| `redis` | `compose` | The cache. It holds nothing worth keeping, so it is not stateful. |

Replace `acme` with your own registry user or organisation wherever you see it.

The API finds the database at the name `todo-db` and the cache at `todo-redis`. Those are **network aliases**: each Compose file gives its service an alias on the environment's network. Swarm and Compose containers on that network can reach each other by name.

### The repository

```text
todo/
├── kedgr.yml              # the base manifest
├── kedgr.dev.yml          # what changes in dev
├── kedgr.prod.yml         # what changes in prod
└── deploy/
    ├── postgres.yml        # the Compose file of the postgres app
    └── redis.yml           # the Compose file of the redis app
```

The finished files are in [`examples/todo/`](../examples/todo/). Your API source code, its Dockerfile and its CI workflow live in the same repository or another one. Kedgr does not care.

### Why three apps and not one Compose file

You could put all three in one Compose file. Kedgr keeps them apart on purpose:

- **`stateful` is per app.** The database is protected from being recreated. The cache and the API are not.
- **Each app has its own history and rollback.** A bad API deploy rolls back without touching the database.
- **Backups and restarts are scoped.** You can restart `redis` without touching `postgres`.
- **Image apps support start-first rollouts.** With a Docker health check, Swarm verifies the replacement before stopping the previous task; if a replacement fails, Swarm pauses the update so that slot and any slots Swarm had not reached keep their old replicas while Swarm tries again. Kedgr continues the update once a new attempt is healthy, or restores the previous version when `start_attempts` runs out (except when an unhealthy new container exits with code 0, where Swarm can stop that slot's old replica until the restore is healthy). With uptime health, Swarm can stop the previous task as soon as its replacement starts, before the uptime threshold passes. A failed update can interrupt traffic until Kedgr restores the previous release and verifies its workers.

### What each environment looks like

- **dev** has one replica, debug logs, no backups and no alerts. You can deploy any tag to it.
- **prod** is `protected`, has two replicas and resource limits, nightly backups, alerts, probes and a public hostname. The agent runs a digest there. At a terminal you pick a tag or give a digest.

---

## 4. Step by step

### Step 1. Prepare a server and set it up

`kedgr setup` takes a bare Linux server to a running agent in one command. It deploys nothing.

#### Before you run it

**Setup never types a password**, not for SSH and not for `sudo`. Your laptop must log in to the server with a key, and the account must be `root` or run `sudo` without a password. A fresh server, such as a Raspberry Pi where you log in with a password and `sudo` asks for it, has neither yet. [Log in with a key, and sudo without a password](#log-in-with-a-key-and-sudo-without-a-password) shows how to check and fix both.

You need:

- A Linux server with **systemd**, on a supported CPU architecture (amd64 or arm64). Docker Engine 25 or newer is fine; if Docker is missing, setup installs it.
- A **private address** on that server that stays the same. Use a static address or a DHCP reservation because the agent and Docker's Swarm both bind to it. This guide uses `192.168.50.5`. See [The server's address changed](#the-servers-address-changed) if the server loses that address. Setup does not create the server, its firewall or its VPN. If the host uses `10.0.0.0/8`, before setup initializes a new Swarm, run `docker swarm init --advertise-addr <private-ip> --listen-addr <private-ip>:2377 --default-addr-pool <CIDR>` on the server with a pool disjoint from its assigned networks; setup keeps an existing manager and does not change its pool.
- An account that is `root` or can run `sudo` **without a password prompt**. Setup runs `sudo -n` and never asks for a password.
- If that account is not `root`, a writable `/dev/shm` (tmpfs). Setup stages there what it sends to `sudo`, such as the agent binary and the encryption key.
- Over SSH, a working `ssh` on your laptop that **logs in with a key**. Setup uses the `ssh` on your `PATH`, so your keys, SSH agent, jump hosts and host-key checks apply as usual. Setup never stores a key. If ssh refuses an unknown or changed host key, setup adds a hint to connect once with `ssh ops@192.168.50.5` to check and accept the key. If the server refuses key login, or `sudo` asks for a password, setup names the section [Log in with a key, and sudo without a password](#log-in-with-a-key-and-sudo-without-a-password).
- The repository checked out, so setup can read `network`, `protected` and the server's SSH destination (`servers`) from the manifest. Run it from the repository root.

**On a Raspberry Pi**, the firmware starts the kernel with `cgroup_disable=memory`, so the kernel's memory cgroup is off. Docker then cannot enforce an app's `resources.memory`, and `kedgr doctor` (and setup's last step) warns `memory_limit`. Check on the server: `grep -w memory /sys/fs/cgroup/cgroup.controllers` prints the controllers line when memory is on and nothing when it is off. Keep a copy of `/boot/firmware/cmdline.txt`, append ` cgroup_enable=memory cgroup_memory=1` to its single line (it must stay one line), reboot, and check again. Checked on a Raspberry Pi 4 running Debian 13 (trixie), arm64:

```bash
f=/boot/firmware/cmdline.txt
if [ -e "$f.bak" ] || sudo cp "$f" "$f.bak"; then
  grep -qw cgroup_memory=1 "$f" || sudo sed -i '1 s/$/ cgroup_enable=memory cgroup_memory=1/' "$f"
fi
cat "$f"
```

The output must be a single line that contains both `cgroup_enable=memory` and `cgroup_memory=1`. Only then reboot with `sudo reboot` and run the `grep -w memory /sys/fs/cgroup/cgroup.controllers` check again.

#### Log in with a key, and sudo without a password

Check each requirement, and fix only what fails. The commands use the account `ops` on `192.168.50.5`; replace both with yours. Windows 10 and 11 include the OpenSSH client, so `ssh` and `ssh-keygen` work in PowerShell as they do in bash.

**1. SSH key login.** Setup cannot type the server's password, so your laptop must log in with a key. Check it (the same line works in bash and PowerShell):

```bash
ssh -o BatchMode=yes ops@192.168.50.5 "echo key login ok"
```

- It prints `key login ok`: key login works. Go on to `sudo`.
- It says `Permission denied (publickey,password)` or similar: the server does not know your key yet. Add it as below.
- It says `Host key verification failed`: your laptop has not seen this server before. Connect once with `ssh ops@192.168.50.5`, check the fingerprint, accept it, log out and check again.

If you have no key yet (no `id_ed25519.pub` in the `.ssh` folder of your home folder), make one. The same command works in bash and PowerShell:

```bash
ssh-keygen -t ed25519
```

The defaults are fine. If you give the key a passphrase, load it into your SSH agent with `ssh-add` before you run setup, because setup cannot type the passphrase either.

Copy the public key to the server. It asks for the server password once; that is expected.

In bash (Linux, macOS):

```bash
ssh-copy-id ops@192.168.50.5
```

In PowerShell (Windows), which has no `ssh-copy-id`:

```powershell
Get-Content "$env:USERPROFILE\.ssh\id_ed25519.pub" | ssh ops@192.168.50.5 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && tr -d '\r' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

If your key has another name, such as `id_rsa.pub`, use that name. PowerShell ends the line it pipes to `ssh` with CRLF; `tr -d '\r'` removes the CR so the server reads the key. Then run the check again.

**2. `sudo` without a password.** Skip this when the account is `root`. Check it (the same line works in bash and PowerShell):

```bash
ssh -o BatchMode=yes ops@192.168.50.5 "sudo -n true && echo sudo ok"
```

- It prints `sudo ok`: `sudo` is ready for setup.
- It says `sudo: a password is required`: allow the account to run `sudo` without one.

This command does that. It works in bash and PowerShell, and asks for the `sudo` password one last time. Replace `ops` in the rule with your account:

```bash
ssh -t ops@192.168.50.5 "echo 'ops ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/010-ops-nopasswd >/dev/null && sudo chmod 440 /etc/sudoers.d/010-ops-nopasswd && sudo visudo -cf /etc/sudoers.d/010-ops-nopasswd"
```

It puts the rule in its own file under `/etc/sudoers.d`, so the main `sudoers` file stays as it was. `sudo` ignores a file there whose name contains a dot, so keep the name without one. `visudo -c` checks the file's syntax and prints `parsed OK`. The trade-off: anyone who can log in as that account is root without typing anything, so guard the key. Then run the check again.

#### Look first with a dry run

```bash
kedgr setup -e prod --host ops@192.168.50.5 --listen 192.168.50.5:7710 --dry-run
```

`--dry-run` connects and reports the planned changes. It changes nothing on the server: no package, no service, no setting, no temporary file. A step that would change something reports `would_change`. The last line says how many steps would change.

To see the commands behind each step, add `--verbose`. Setup prints the commands it runs on standard error, each with its exit status, and in a dry run it also prints the commands a real run would send for each step that would change something, marked `not run: dry run`. The preview also lists the applicable release availability and listen address probes with that marker. The token and the encryption key never appear in that output.

#### Run it

```bash
kedgr setup -e prod --host ops@192.168.50.5 --listen 192.168.50.5:7710
```

Setup writes the CLI configuration for you and creates its folder when it is missing, so there is nothing to prepare on your laptop. To run setup on the server instead of over SSH, see [Run setup on the server itself](#run-setup-on-the-server-itself).

`--listen` is needed on the **first** run only. After that the server's own agent configuration has the address, and a run with a **different** `--listen` is refused (`the agent listens on …; setup does not move it`), unless the server no longer has the agent's address: see [The server's address changed](#the-servers-address-changed). On a first install the agent listens on `--listen` if given, else the server's `kedgr_address`, else its `address`, on port `7710`. A first run can leave `--listen` out only when setup picks the server from the manifest's `servers` and that entry has `address` (see [Setup is safe to run again](#setup-is-safe-to-run-again)).

The steps run in this order. Each one checks first and only acts when something is missing, and a failed step stops the run:

| Step | What it does |
| --- | --- |
| `connect` | Connects over SSH, or locally, and finds out whether it is root or can `sudo`. |
| `check` | Confirms Linux with systemd, a supported CPU and an assigned listen address, and checks the desired configuration for conflicts. Before provisioning, live setup also refuses an unusable binary source, an unavailable required release, an invalid supplied key or an occupied listen address. |
| `docker` | Confirms Docker Engine is installed (version 25 or newer), enabled at boot and running. Installs it with Docker's official script when it is missing (unless `--no-install-docker`), and starts it when it is stopped. A Docker you did not install is never upgraded or reconfigured. Before a server joins the cluster, `preflight` requires its Docker build to match the agent server's. |
| `swarm` | Turns on Swarm with your private address as the advertise address, with the management port on that address only. A server that already is a manager keeps its Swarm. If its TCP 2377 socket listens on every address, setup reports firewall or re-creation guidance and keeps the step OK. Setup never repairs that binding automatically; see the port guidance in [Add a second server](#add-a-second-server). A worker in another Swarm stops the run. |
| `network` | Creates the encrypted attachable overlay network for this hosted environment (`todo-prod` by default, or the name in the manifest), unless it exists. Existing unencrypted networks are kept. An existing network that is not an attachable overlay stops the run. Setup also checks the ingress and shared overlay subnets against the host's assigned network prefixes. |
| `user` | Creates the `kedgr` system user and adds it to the `docker` group. |
| `binary` | Installs the Kedgr binary as `/usr/local/bin/kedgr` (see "Where the binary comes from"). |
| `label` | When setup picks a server from the manifest's `servers`, sets `kedgr.server=<name>` on its Swarm node (refusing if the node already carries another server's name: `server at ADDRESS is named OTHER in the cluster; use that name`; a label that is not a valid server name, such as the hostname `Desktop-1`, is replaced) and applies `servers.<name>.labels`. |
| `trivy` | When daily vulnerability scans are enabled (`--enable-trivy`, or preserved from the agent's saved configuration), verifies and installs the pinned Trivy executable at `/usr/local/lib/kedgr/trivy`, prepares the private scanner directory, and reports the server's time zone and next local scan. When scans are disabled, reports `scans are off` and downloads nothing. |
| `key` | Prepares `/var/lib/kedgr/environments/todo/prod/state` and its encryption key at `/var/lib/kedgr/environments/todo/prod/key`. It also prepares `/var/lib/kedgr/cluster/state` and its independent key at `/var/lib/kedgr/cluster/key`. Setup preserves existing keys. |
| `token` | Creates the first `admin` token. The agent keeps only its digest. |
| `config` | Writes `/etc/kedgr/agent.json`. It sets the listen address, `docker_socket` (`/var/run/docker.sock`), the cluster paths, and the hosted environment's state directory, key file, `protected` setting, network and tokens. |
| `service` | Installs, enables and starts `kedgr.service`, and waits until the agent answers. |
| `cli_config` | Adds the environment to the CLI configuration file: the one `--config` names, or else the one the CLI finds (see [How to read the commands](#how-to-read-the-commands)). Without any location it is skipped, with a hint of the entry to add yourself. |
| `cli_token` | Saves the new admin token in this machine's credential store, or shows it when the save is unavailable or unconfirmed. |
| `verify` | Runs `doctor` on the new agent (see below). |
| `cli_key` | Saves a copy of the encryption key on this machine, in `~/.kedgr/keys` (see [Save three things](#save-three-things)). With `--local` it is skipped. |

If setup reports an overlap, the first CIDR in the detail belongs to the named Docker network and the second belongs to the host. Correct the conflicting network before rerunning setup. If setup cannot determine a network's subnet, run `docker network inspect NAME --format '{{json .IPAM.Config}}'` on the manager, replacing `NAME` with the network in the error. Retry once it reports a valid subnet disjoint from the host's networks. If the list stays empty or malformed, correct the named network's Docker IPAM configuration before retrying.

Every step ends with one status, shown as a glyph: `✓` for `ok` (nothing to change) and `changed`, `·` for `would_change` (dry run), `–` for `skipped` and `✖` for `failed`. This example shows a first run for `todo/prod` on `ops@192.168.50.5` with the network `todo-prod`. The server lacks an update notifier, and its only warning is that no server alert channel is configured.

```text
✓ connect     ops@192.168.50.5 (sudo)
✓ check       linux amd64, systemd, 192.168.50.5 assigned
✓ docker      installed 29.10.0 with the official script
✓ swarm       turned on Swarm advertising 192.168.50.5
✓ network     created network todo-prod
✓ user        created the kedgr user, added it to the docker group
✓ binary      uploaded this CLI (v0.1.0-me), sha256 58eb0c5853b3
✓ trivy       scans are off
✓ key         prepared /var/lib/kedgr, prepared /var/lib/kedgr/environments, prepared /var/lib/kedgr/environments/todo, prepared /var/lib/kedgr/environments/todo/prod, prepared /var/lib/kedgr/environments/todo/prod/state, generated an encryption key on the server, prepared the cluster state directory and key
✓ token       created an admin token named admin
✓ config      created /etc/kedgr/agent.json (listen 192.168.50.5:7710, 1 environment)
✓ service     installed, enabled and started kedgr.service
✓ cli_config  wrote prod at http://192.168.50.5:7710 to config.json (token in $KEDGR_TODO_PROD_TOKEN)
– cli_token   no credential store on this machine: the token is shown below; set it in $KEDGR_TODO_PROD_TOKEN
✓ verify      agent v0.1.0-me, 11 of 12 checks ok (not ok: cluster_alerts: no cluster alert channel: host problems alert nobody; run kedgr setup --cluster-alerts FILE)
✓ cli_key     saved a copy of the encryption key in /home/me/.kedgr/keys/kedgr.todo.prod.91c0aa11bb22cc33.key
```

The summary and next steps for this example are:

<!-- kedgr-output: setup-summary.golden -->
```text
setup of todo/prod on ops@192.168.50.5: done

admin token for todo/prod (shown once, store it now): <token>

next steps:
  1. keep the copy of the encryption key that setup saved in /home/me/.kedgr/keys/kedgr.todo.prod.91c0aa11bb22cc33.key, and store another in a password manager or vault: without the key, the secrets of a lost server are gone
  2. store the admin token above, and set it in $KEDGR_TODO_PROD_TOKEN when you run kedgr
  3. set the secrets the manifest names: kedgr secret set NAME -e prod
  4. apply the managed ingress: kedgr ingress apply -e prod
  5. deploy every app in depends_on order, with --version APP=REF for each image app: kedgr deploy -e prod --version APP=REF (or one app: kedgr deploy APP -e prod --version REF)
  6. host problems alert nobody yet: run setup again with --cluster-alerts FILE
```

This sample is a non-terminal run with no credential store, so the token comes **after** the step lines. When the store confirms the save, setup prints the token only if you pass `--show-token`. An unconfirmed save may still finish later, so setup shows the token to avoid losing it. Setup prints the next steps only after a successful run that is not a dry run. The ingress item appears only when the manifest declares managed ingress. The ingress step can also come after the deploys. A deploy with hostnames before that step warns that they are unpublished. `ingress apply` publishes them. (The sample above is from a run on a test server, shortened where its details differ.)

> **Good to know.** The next steps are written for the run you made. They name `--config` only when you gave it to setup; without it, the commands find the CLI configuration on their own. The secret, ingress and deploy commands name `--project` only when setup ran without a manifest. With one, each of those commands reads the project from `kedgr.yml` in the directory you run it from, or in `--manifest-dir`. Relative `--manifest-dir` and `--config` resolve from the directory where you ran setup, so return there before the other commands.

After a successful text-mode setup with a loaded manifest, terminal input and an available admin token, setup runs the secrets guide after the summary and any token, before printing next steps. It generates declared secrets and asks for the remaining values without echoing them; Enter skips a value. When the guide finishes, next steps name any secrets still missing. If it cannot finish, setup prints recovery instructions when available, otherwise manual secret commands. A pipe or `--json` skips the guide and prints those manual commands. A dry run also skips the guide. The guide does not change the setup exit status.

#### Cloudflare during setup

`ingress.cloudflare.account_id` and `api_token_secret` are optional, so setup accepts a manifest that omits them. [Step 7](#step-7-put-it-on-the-internet) says what the agent uses instead, and which releases accept the omission. A manifest that does not load, such as one without a connector image, stops setup before SSH.

After successful activation, the [Cloudflare choices](#cloudflare-choices-in-the-secrets-guide) use the newly activated server and the manifest captured by setup. They do not select another saved server or look up another admin credential. The Cloudflare guide requires terminal input, output and error output, and runs outside CI, JSON and dry-run modes. Without a location for the CLI configuration, setup asks at the hidden prompt for the values that are missing, the Cloudflare token included, and offers no sign-in. `--remove` and failed activation never run it.

Choosing Configure later leaves the missing-secret next steps. A held or uncertain installation also leaves setup successful, but prints its outcome and recovery command before the other outstanding secrets, ingress and deploy steps. Follow that recovery command first, then finish the named missing secrets, including any skipped or not yet visited. The guide stops writing secrets while installation is pending. Recovery retains `--config <config-file>` when explicitly supplied to setup; `cloudflare connect --resume` does not accept `--manifest-dir`. Setup's admin-token reporting is unchanged. Cloudflare session and API-token values never appear in setup reports, SSH commands or session diagnostics.

Other guide failures with recovery instructions, such as a failed candidate verification, also print recovery and outstanding ordinary-secret steps instead of generic manual secret commands. Failures without recovery instructions keep the manual next steps. Neither changes setup's successful exit status.

A **second run** keeps the existing token and shows no new token. With a stored token it reports:

```text
✓ binary      this CLI (v0.1.0-me) is installed
✓ token       the tokens of /etc/kedgr/agent.json are kept
✓ cli_token   the admin token is in the Secret Service
✓ verify      agent v0.1.0-me, 11 of 12 checks ok (not ok: cluster_alerts: no cluster alert channel: host problems alert nobody; run kedgr setup --cluster-alerts FILE)
✓ cli_key     the copy of the encryption key is in /home/me/.kedgr/keys/kedgr.todo.prod.91c0aa11bb22cc33.key
```

When the manifest declares a cluster of several servers (one entry sets `agent: true`) and you pass none of `--server`, `--host` and `--local`, `kedgr setup` runs the agent's server first and then the remaining servers in name order, stopping with exit 1 on the first failed server. Each server's name is printed as a heading line with its steps indented under it:

<!-- kedgr-output: setup-servers.golden -->
```text
pg
  ✓ connect     ops@192.168.50.5
  ✓ check       linux amd64, systemd, 192.168.50.5 assigned
  ✓ docker      Docker 29.9.3, running, enabled
  ✓ swarm       manager
  ✓ network     todo-prod (attachable overlay)
  ✓ user        kedgr, in the docker group
  ✓ binary      this CLI (v0.0.1-test) is installed
  ✓ label       kedgr.server=pg tier=db
  ✓ trivy       scans are off
  ✓ key         the key and the state directory are in place
  ✓ token       the tokens of /etc/kedgr/agent.json are kept
  ✓ config      updated /etc/kedgr/agent.json (listen 192.168.50.5:7710, 1 environment)
  ✓ service     restarted kedgr.service (configuration changed)
  ✓ cli_config  wrote prod at http://192.168.50.5:7710 to config.json (token in $KEDGR_TODO_PROD_TOKEN)
  ✓ cli_token   the admin token is in $KEDGR_TODO_PROD_TOKEN
  ✓ verify      agent v0.0.1-test, 1 of 1 checks ok
  – cli_key     not saved: this machine has no home folder; run setup again once that is fixed
api1
  ✓ connect     ops@192.168.50.6
  ✓ check       linux amd64, systemd, 192.168.50.6 assigned
  ✓ docker      Docker 29.9.3, running, enabled
  ✓ user        kedgr, in the docker group
  ✓ binary      this CLI (v0.0.1-test) is installed
  ✓ cluster     pg is a manager running the agent of todo/prod
  ✓ preflight   192.168.50.5:2377 and 192.168.50.5:7946 reachable; MTU OK
  ✓ placement   every app with data names its server
  ✓ swarm       worker in this cluster
  ✓ network     todo-prod carries traffic to pg (encrypted)
  ✓ label       kedgr.server=api1
  ✓ rotate      no join token was used
  ✓ trivy       scans are off
  ✓ node        kedgr-node is current
  ✓ verify      the agent sees api1: ready, active, node current
setup of todo/prod on pg, api1: done

next steps:
  1. setup saved no copy of the encryption key (cli_key above says why): fix that, then run the same kedgr setup command again, from this same directory and with the same environment
  2. set the secrets the manifest names: kedgr secret set NAME -e prod --manifest-dir <dir>
  3. deploy every app in depends_on order, with --version APP=REF for each image app: kedgr deploy -e prod --manifest-dir <dir> --version APP=REF (or one app: kedgr deploy APP -e prod --manifest-dir <dir> --version REF)
  4. host problems alert nobody yet: run setup again with --cluster-alerts FILE
```

If you want a machine-readable result, add `--json`. It prints one JSON object per line (JSON Lines), one for each server setup runs, with `"server"` naming the server when setup picked it from the manifest. With one server, the output is one line. An unstored token is in the agent server's object as `"token"`, and the next steps as `"next_steps"`. A confirmed save adds `"token_stored": true` and omits `token` unless `--show-token` was given. `key_copy` is the path of the key copy on this machine. It is absent when none was saved:

```json
{"project":"todo","environment":"prod","server":"pg","target":"ops@192.168.50.5","dry_run":false,"ok":true,"steps":[{"step":"docker","status":"ok","detail":"Docker 29.9.3, running, enabled"}],"token":"<token>","key_copy":"/home/me/.kedgr/keys/kedgr.todo.prod.91c0aa11bb22cc33.key","next_steps":["..."]}
```

Exit codes: `0` all steps fine, `1` a step failed (the output names it) or the manifest could not be loaded (before setup starts), `2` the command line is wrong (usage is printed). If a later step fails after the configuration holding the token went live, setup prints the token if the save was not confirmed or `--show-token` was given. If activation is interrupted while installing or rolling back the configuration and setup cannot tell which configuration remains, the failed run also shows the token in case the server kept it. The token is not saved or treated as live in that case. A key copy that could not be saved does not change the exit code.

#### Where the binary comes from

Setup installs the version of Kedgr that runs it. It picks the source in this order:

1. `--binary <path>`, repeatable with one Linux ELF executable per architecture. Setup selects each server's build by its ELF machine, regardless of file order or basename. Duplicate architectures and invalid files are refused. You vouch for the builds; setup does not authenticate them.
2. **This CLI**, when it is a Linux build for the server's architecture. It uploads itself.
3. **The release download.** During the `check` step, the server fetches `checksums.txt` and `checksums.txt.sig` for the CLI's version from the release site. The CLI checks that the signature covers that `checksums.txt` for exactly its own version, made with a Kedgr release key built into the CLI. A CLI with no release key, a missing file or a signature that does not verify stops the `check` step, which names the check, before setup changes anything on the server. Later, in the `binary` step, the server downloads `kedgr-linux-<arch>` and compares it with the SHA-256 that the signed file lists. A mismatch stops setup with `checksum mismatch` before it stages or activates the agent. By then the earlier steps may already have installed Docker, initialized the Swarm, created the network and added the `kedgr` user. The base URL is GitHub's releases unless `KEDGR_RELEASE_URL` says otherwise (`https`, or `http` on a loopback or private address).

A development build on macOS or Windows has no release to download, so give it `--binary`. For a mixed amd64/arm64 cluster, pass both builds in the same setup command. Every selected target needs a matching custom build, even if it already has that binary installed. Live runs and dry runs check the agent and all selected workers at the initial `check`, before provisioning changes. An invalid custom set never falls back to the CLI or a release. Automatic-source dry runs retain their existing deferred binary errors.

#### Verifying a release

Every signed release publishes, next to the five `kedgr-<os>-<arch>` files:

- `checksums.txt`, the SHA-256 of each file.
- `checksums.txt.sig`, a signature over the line `kedgr release <version>` followed by `checksums.txt`. The release workflow makes it with the project's release key. Setup checks it for you when it downloads the agent.
- A build provenance attestation for each binary. It ties the file's digest to this repository, the release workflow and the tag. To check a file you downloaded yourself, use the GitHub CLI. For example, `gh attestation verify kedgr-linux-amd64 --repo fredimachado/kedgr` checks that the attestation for that file came from a workflow of this repository. Add `--signer-workflow fredimachado/kedgr/.github/workflows/release.yml` and `--source-ref refs/tags/<version>` to require the release workflow and the tag you expect.

Releases published before signing began have no `checksums.txt.sig` and no attestation. A CLI of one of those versions still downloads its own release and checks only `checksums.txt`. When setup downloads a release, it downloads only the CLI's own version, which is signed. To install an unsigned release with a newer CLI, download and check the file yourself and pass it with `--binary`.

#### Updating the CLI

Run `kedgr update` on the machine where you use the CLI. It needs no agent, manifest or token. It finds the latest stable release and, when it is newer than this CLI:

1. Fetches `checksums.txt` and `checksums.txt.sig` and checks the signature for that release with the release keys built into this CLI.
2. Downloads the file for this CLI's platform and checks its SHA-256 against the signed checksum.
3. Runs the new file with `version --json` to check that it reports the expected version and a release build.
4. Swaps the checked file into place, keeping the previous binary beside it.

For example, updating a CLI installed at `/home/me/bin/kedgr` prints:

```text
updated kedgr v2.1.0 to v2.2.0
the previous binary is at /home/me/bin/kedgr.old
agents keep their version: run kedgr setup to upgrade one
```

If this CLI is already the latest release, or is newer than it, nothing is installed. An agent keeps its version: use the newer CLI to run `kedgr setup` again to upgrade an agent.

- `--check` reports whether a release is available and changes no file. It also verifies the release's signed checksums and checks that it has a file for this platform, without downloading the binary. For example, `kedgr update --check` can print `kedgr v2.2.0 is available; this CLI is v2.1.0`.
- `--version VERSION` chooses that release instead of the latest. Give the full version with its leading `v`, such as `v2.1.0`. It can choose an older release or a prerelease. If that exact version is already installed, nothing changes.
- `--json` prints one indented object on stdout. On success it has `ok: true`, `status` (`updated`, `current`, `newer` or `available`), `current` and `version`. An update also includes `path` and `previous`. On failure it has `ok: false` and `error`; the message is also printed on stderr. Usage errors exit `2` with the message on stderr and nothing on stdout, so they print no JSON object.

The usage line is `usage: kedgr update [--check] [--version VERSION] [--json]`. A missing `--version` value, a positional argument or `--` prints that line and exits `2`. An undeclared flag, such as `--nope`, prints `unknown flag --nope` and exits `2`. An invalid version prints `--version must be a release version such as v2.1.0` and exits `2`. A successful update, check or run with nothing to do exits `0`; a refusal or failure exits `1`.

The command refuses a development build and a Linux machine where a Kedgr agent is installed, or where it cannot check for one. `kedgr setup` upgrades an agent. It also refuses a release without a signature or one signed by a key this CLI does not know. If a signing key has changed, update first to an earlier signed release that this CLI can verify with `--version`, or verify and install the release by hand. If the binary's folder is not writable, the update fails and tells you to use the rights needed to change that folder. It does not ask for elevated rights or run `sudo` itself.

With `KEDGR_RELEASE_URL` set, the mirror has no latest release: `--version` is required, even with `--check`. The download base accepts `https`, or `http` on a loopback or private address, as setup does.

The previous binary stays beside the new one as `kedgr.old`, or `kedgr.exe.old` on Windows. Each successful update replaces this one previous copy. To go back, stop any running Kedgr CLI processes, move the current binary aside and rename the previous file to `kedgr` or `kedgr.exe`. On Windows, an interruption between the two renames can leave the current binary missing; rename `kedgr.exe.old` back in that case too.

#### The `verify` step

`verify` asks the new agent for its `doctor`. It sends the request **from your machine**, with the token this run made, or else the token in the variable the CLI configuration names (`KEDGR_TODO_PROD_TOKEN`), or the token saved for that entry in the credential store. If your machine cannot reach the private address, setup says so and runs a Kedgr probe **on the server**, passing the framed token on standard input. With no token, it uses the same probe to wait up to five seconds for `/healthz` and tells you to run `kedgr doctor` yourself. Both checks work without `curl` or `wget`. On the agent's server, any critical check of the agent's own server fails the step and makes setup exit `1`; the cluster-wide `servers` check is reported as a note there so setting up or upgrading the agent's server first can succeed while other servers are not yet joined, registered, or upgraded. An agent-only run (`--server <agent>`) therefore verifies only the agent's server. In a full manifest run (or a worker run with `--server <worker>`), each declared worker's `verify` step then queries `GET servers` and fails setup with exit `1` unless the agent sees that worker as `ready` in Swarm with `kedgr node` at `current`.

#### Save three things

1. **The first admin token.** Setup saves it in this machine's credential store when available. Pass `--show-token` to print it as well. If the save is unavailable or unconfirmed, setup prints it after the step lines. Save it privately and set it in your shell:

   ```bash
   export KEDGR_TODO_PROD_TOKEN=<token>
   ```

   Setup writes the token's digest into `/etc/kedgr/agent.json`. Every other token you make through the agent (step 6). Lost it? Run setup again with `--new-token`. It adds another `admin` token to the file and leaves the others alone.

2. **The encryption key.** It lives on the server at `/var/lib/kedgr/environments/todo/prod/key` (32 bytes). It seals every secret in the agent's state. The agent never uploads it. If the server dies and you do not have it, the secrets are gone.

   After a successful remote setup (`--host`), setup saves a copy as `~/.kedgr/keys/kedgr.todo.prod.91c0aa11bb22cc33.key`. On Windows that is `%USERPROFILE%\.kedgr\keys\`. Only your account can use the folder and the file. The last part of the name before `.key` is the key's ID. `kedgr key rotate` and `state-restore` name keys by that ID. Setup never replaces a copy. After a key rotation, the next setup run saves the new key beside the old one. Keep each copy as long as you keep a state snapshot made with that key. The copy is on one machine. Store another in a password manager or your provisioning tool's vault; [Copy the key to a Bitwarden vault](#copy-the-key-to-a-bitwarden-vault) does it for Bitwarden and Vaultwarden.

   With `--local`, setup saves none, and its first next step says how to save one from your own machine (see [Run setup on the server itself](#run-setup-on-the-server-itself)).

   If `cli_key` says `not saved`, do what the first next step says: fix the reason, then run the same `kedgr setup` command again, from this same directory and with the same environment; leave out `--new-token` if that run used it, because this run already added that admin token. If it says a folder is not private, look at it first with `ls -ld ~/.kedgr ~/.kedgr/keys` (Windows: `icacls`). Only when it is a real directory that you own, and not a link, make it private on POSIX with `chmod 700 <that directory>`, or move that owned folder aside and let setup create a new one. On macOS an extra access entry shows as `+` in `ls -le`.

   If `cli_key` says `the copy of the encryption key is in <path>, but <folder> is not a private folder of yours`, the copy is already saved and you do not need to run setup again. The `keys` folder and the file are private, but the `.kedgr` folder around them is not. Until you repair it, other users may be able to move the `keys` folder away, and setup saves no new copy there. Do not move or delete `.kedgr` or `keys`: your saved copies are in them. Change only the permissions of `.kedgr`. On Linux and macOS, run `chmod 700 ~/.kedgr`. On macOS, also run `chmod -N ~/.kedgr` when `ls -lde ~/.kedgr` lists an extra access entry. On Windows, run both commands in PowerShell. The first removes every entry someone added, and the second stops inheritance and gives only you full control:

   ```powershell
   icacls "$env:USERPROFILE\.kedgr" /reset
   icacls "$env:USERPROFILE\.kedgr" /inheritance:r /grant:r "$(whoami):(OI)(CI)F"
   ```

   If `cli_key` says the server did not hand over the key, no copy was saved. A server running an older `--binary` cannot hand it over. Upgrading that agent is an ordinary upgrade that you plan on its own, and only when no hosted environment on the server has an unresolved key rotation failure. If one is known, diagnose and fix it before any restart.

   If the copy leaks, or someone who had it leaves, replace the key with [`kedgr key rotate`](#rotate-the-encryption-key).

3. **The CLI configuration file.** The `cli_config` step writes it for you and creates its folder when it is missing. It writes the file `--config` names, or else the file `KEDGR_CONFIG` names, or else the default file (see [How to read the commands](#how-to-read-the-commands)). It maps each environment to an agent address and **the name of the environment variable that holds the token**. It never contains a token:

   ```json
   {
     "projects": {
       "todo": { "environments": {
         "prod": { "url": "http://192.168.50.5:7710", "token_env": "KEDGR_TODO_PROD_TOKEN" }
       } }
     }
   }
   ```

   The default variable name is `KEDGR_<PROJECT>_<ENVIRONMENT>_TOKEN`. An environment that already has a `token_env` keeps it, and other environments in the file are kept as they are. You can edit this file by hand: unknown keys are refused. The commands find this file on their own, so `--config` is only needed for another file.

   Local project directories belong in the adjacent links file, never in an environment entry. See [Link a local checkout](#link-a-local-checkout).

   An environment entry can also include a `"host": "rack-1"` display label for the startup picker. Use 1 to 63 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit. Setup preserves an existing label. Older CLIs refuse a configuration file that contains the `host` key.

#### Copying by hand

Setup never prints a command that copies the key file. When you still need one (for example after `key rotate`, or when you prefer a second off-machine copy), use a POSIX shell. Two things first: `<key>.next` must not exist beside the key on the server, and a sudo that records command output will record the key.

```bash
(umask 077; set -C; ssh 'ops@192.168.50.5' 'sudo cat /var/lib/kedgr/environments/todo/prod/key' > ~/todo.prod.key.20261122T153012Z)
chmod 600 ~/todo.prod.key.20261122T153012Z
```

Keep the file in a password manager or your provisioning tool's vault as well.

#### Copy the key to a Bitwarden vault

Get the scripts from the tag for your Kedgr release in [`scripts/vault/`](../scripts/vault/).

These requirements cover every command of the scripts, including the `secret` commands in [Keep secrets in a Bitwarden vault](#keep-secrets-in-a-bitwarden-vault).

- Log in with the Bitwarden CLI (`bw`), unlock your vault, and set `BW_SESSION`.
- Use PowerShell 7.4 or later, or use sh with `jq` 1.6 or later. For `secret new`, the sh script also needs `base64`: it hands the value to `jq` as base64, because `jq` 1.6 corrupts multi-byte characters in long raw input.
- `keys get` and the `secret` commands also need the Kedgr CLI, `kedgr`, on `PATH`. `keys get` needs one that has `kedgr key save`.
- With Vaultwarden, use `bw` 2026.8.0. Versions 2026.9.0 and later fail with `KeyIdBackfillError` against servers that lack the user key ID endpoint. See [Vaultwarden issue #7750](https://github.com/dani-garcia/vaultwarden/issues/7750).
- On bitwarden.com, attachments need Premium or membership in a paid organization. See [Bitwarden file attachments](https://bitwarden.com/help/attachments/).

On Windows, run `pwsh -File .\kedgr-vault.ps1 keys`. If Windows blocks the downloaded script, read it and then run `Unblock-File .\kedgr-vault.ps1` before running it. On Linux or macOS, run `sh kedgr-vault.sh keys`.

`keys` reads the copies setup saved in `~/.kedgr/keys`, or in `%USERPROFILE%\.kedgr\keys` on Windows. Use these options to select keys or choose where new notes go.

| Option | What it does |
|---|---|
| `--project PROJECT` | Copy keys for this project only. Use 1 to 63 lowercase ASCII letters, digits, underscores or hyphens, starting with a letter or digit. |
| `-e ENV` | Copy keys for this environment only. Use 1 to 63 lowercase ASCII letters, digits or hyphens, starting with a letter or digit. |
| `--folder NAME` | Put new notes in this folder. |
| `--no-folder` | Put new notes in no folder. Use this option on its own in place of `--folder NAME`. |

`-h`, `--help` and `help` print the usage and exit 0.

```text
usage: kedgr-vault keys [--project PROJECT] [-e ENV] [--folder NAME | --no-folder]
     kedgr-vault keys get [--project PROJECT] [-e ENV]
     kedgr-vault secret new NAME -e ENV [--paste | [--format hex|alnum] [--bytes N]] [--registry HOST] [--replace] [--folder NAME | --no-folder]
     kedgr-vault secret from-vault NAME -e ENV [--registry HOST]
```

| Part | Vault layout |
|---|---|
| Folder | The default is `Kedgr`. Use `--folder NAME` to choose another or `--no-folder` to leave a new note outside any folder. The script looks up the folder by exact name only when it needs to create a note and creates the folder if it is missing. An existing note stays where it is. |
| Key note | A personal Secure Note named `kedgr <project>/<env> key`, owned by your account. New notes have master password reprompt on. |
| Key note text | `Encryption key copies for the Kedgr environment <project>/<env>. Each attachment is one key; the part of its name before .key is the key ID. Keep every attachment: backups and state snapshots need the key they were made with. To rebuild a server, download the attachment and pass it to kedgr setup with --key-file.` |
| Attachments | One attachment per key file, with the same name as the file. |
| Secrets note | A personal Secure Note named `kedgr <project>/<env> secrets`, owned by your account, made by `secret new`. New notes have master password reprompt on. Each secret is one hidden custom field, named after the Kedgr secret. |
| Secrets note text | `Copies of the secrets of the Kedgr environment <project>/<env>, one hidden field per secret, named after the Kedgr secret. Change a value here first, then store it in Kedgr.` |

The script downloads each attachment and checks it against your local file. It prints per-file results in ordinal order by file name. A run error goes to stderr and can stop the script before it prints a line for every selected file.

```text
FILE: saved
FILE: already saved
FILE: not saved: REASON
```

Exit `0` means every selected key was saved or verified. Exit `1` means a key or the run failed. Exit `2` means a usage error, such as an unknown argument, a repeated flag or a missing value. For a usage error, the script prints `kedgr-vault: MSG` and then the usage line to stderr.

These run errors go to stderr and return exit `1`.

```text
kedgr-vault: no home folder
kedgr-vault: bw is not on PATH: install the Bitwarden CLI
kedgr-vault: jq is not on PATH: the sh script needs jq
kedgr-vault: bw is not logged in: log in and unlock with bw, set BW_SESSION, then run this again
kedgr-vault: the vault is locked: unlock it with bw, set BW_SESSION, then run this again
kedgr-vault: bw failed with KeyIdBackfillError: this bw calls an endpoint that Vaultwarden does not serve yet (dani-garcia/vaultwarden#7750).
kedgr-vault: use bw 2026.8.0 with Vaultwarden until it does.
kedgr-vault: bw could not STEP (exit N)
kedgr-vault: bw could not STEP (unexpected output)
kedgr-vault: no key copies to save in DIR
kedgr-vault: could not make a private temporary folder
kedgr-vault: could not remove the private temporary folder DIR: delete it by hand
```

For a status or sync error, `STEP` is `report its status` or `sync the vault`. The temporary folder removal error returns exit `1` even when every key was saved.

These errors appear on the line for the affected key.

```text
FILE: not saved: not 32 bytes
FILE: not saved: the vault has N items named "kedgr P/E key"
FILE: not saved: the vault item "kedgr P/E key" is not a personal Secure Note
FILE: not saved: the vault item "kedgr P/E key" is archived: unarchive it, then run this again
FILE: not saved: the vault has N folders named "FOLDER"
FILE: not saved: the note has N attachments named FILE
FILE: not saved: the vault's copy differs from this file: delete that attachment in the vault, then run this again
FILE: not saved: could not compare the vault's copy with this file
FILE: not saved: the vault needs Premium or an organization for attachments
FILE: not saved: bw could not STEP (exit N)
FILE: not saved: bw could not STEP (unexpected output)
FILE: not saved: bw could not STEP (bw.cmd cannot pass an argument safely: use the standalone bw.exe)
```

Here `P` and `E` are the project and environment. For a Bitwarden CLI error on a key, `STEP` is `list items`, `list folders`, `encode the request`, `create the folder`, `create the note`, `attach the file` or `download the vault's copy`. In an `exit N` message, `N` is the Bitwarden CLI exit code.

On Windows the npm `bw` runs through a `bw.cmd` shim, so use the standalone `bw.exe` for arguments the script refuses to pass to the shim because they contain `%`, `&`, `|`, `<`, `>`, `^`, `!` or `"`, such as a key folder path with `&`.

The script never replaces, edits or deletes anything in the vault. If it says the vault's copy differs, delete that attachment in the vault yourself, then run the script again.

If `bw could not download the vault's copy` keeps coming back for one key while the others download, open that note in the web vault and download the attachment there. If that fails too, the upload was cut short. Delete that attachment, then run the script again to upload the key from your local copy.

On the first run, the script saves the key.

<!-- kedgr-vault-output: keys-first-run -->
```text
kedgr.todo.prod.91c0aa11bb22cc33.key: saved
```

After a rotation, the script saves the new key and verifies the old copy.

<!-- kedgr-vault-output: keys-after-rotation -->
```text
kedgr.todo.prod.3f2a9c01e4b7d210.key: saved
kedgr.todo.prod.91c0aa11bb22cc33.key: already saved
```

##### Get the keys back on another machine

`keys get` brings the key copies from the vault back to `~/.kedgr/keys`, for example on a new computer. Run `sh kedgr-vault.sh keys get`, or `pwsh -File .\kedgr-vault.ps1 keys get` on Windows. `--project` and `-e` select keys as they do for `keys`; the folder options do not apply. It gets every key in the notes, also the ones from before a rotation.

<!-- kedgr-vault-output: keys-get -->
```text
kedgr.todo.prod.3f2a9c01e4b7d210.key: saved
kedgr.todo.prod.91c0aa11bb22cc33.key: saved
```

It looks in each active personal Secure Note named `kedgr <project>/<env> key` and takes the attachments that are named like a key of that environment. It ignores items with other names and other attachments. A login or an organization's note with exactly that name is not ignored when it has a key of that environment attached: each such key gets a `not saved` line, and the exit code is `1`. The same happens when two items have that name and one of them has such a key. The script only reads the vault.

The script hands each download to [`kedgr key save`](#rotate-the-encryption-key), which checks that the key is the one in the file name and never replaces a file. The lines and exit codes are those of `keys`; `already saved` means that this machine has the same private copy. These errors are added to the ones above.

```text
kedgr-vault: kedgr is not on PATH: install the Kedgr CLI
kedgr-vault: this kedgr has no key save: update it with kedgr update
kedgr-vault: the vault has no key copies for this selection: an archived note must be unarchived first
FILE: not saved: PATH is there and is not this key
FILE: not saved: PATH is there and is not a private file of yours
FILE: not saved: PATH is not a private folder of yours
FILE: not saved: PATH holds key ID, not key ID of its name
FILE: not saved: PATH is not a usable key file: key must contain exactly 32 bytes
FILE: not saved: kedgr key save failed (exit N)
```

The script repairs nothing. If a file or folder is not private, or a different file is there, move it aside yourself, then run the script again.

#### Setup is safe to run again

A second run against a working install repairs what is missing. It preserves the existing encryption key, tokens, and data. Any key copy on your machine stays in place, and apps keep running. Run one `kedgr setup` at a time against a server: two runs that add different environments can read the same `agent.json` and lose one entry. (A setup lock is planned: #53.)

Running it with a **newer CLI**, or with `--binary`, **upgrades the agent**. An older release CLI refuses to replace a newer agent. Upgrade the CLI with `kedgr update` or pass `--binary` to install another build. Only the agent restarts. Apps keep running.

> **Good to know.** Setup waits for the restarted agent to answer: one minute per hosted environment in the new configuration, plus 30 seconds per start. That is 90 seconds for one environment and 150 seconds for two. A failed or inactive service ends the wait early.

During an upgrade from the previous release to the next, either CLI can use `kedgr ps` and preview a deploy against either agent with a manifest both releases support. If `min_version` requires a newer release, run `kedgr update` to upgrade the CLI, or run `kedgr setup` with the newer CLI to upgrade the agent, as indicated by the refusal. `kedgr doctor` advises upgrading whichever side is older.

Before swapping the binary on an upgrade, setup stops the agent and saves its cluster and hosted databases, including their WAL files. Setup keeps one generation of the previous binary, configuration, and saved state. **If the new agent does not answer, setup restores the saved state and previous files** before restarting the previous agent. The error includes the agent's last log lines when available. If state restoration fails, the service stays stopped. On a first install setup stops the service and leaves it stopped. If the SSH connection is lost after the swap, setup reports the connection failure and leaves recovery to the server. A transient server-side timer checks the agent and performs the same recovery if it does not answer. Setup and the timer coordinate their recovery on the server, so setup can report the timer’s result if it finishes first. The timer does not survive a reboot.

Put the server name, its SSH destination and its private address in the environment's overlay. See [Manifest keys](#manifest-keys) for the minimum version that accepts `address`. For example, in `kedgr.prod.yml`:

```yaml
servers:
  pg:
    ssh: ops@192.168.50.5
    address: 192.168.50.5
```

From the project directory, with one server, run `kedgr setup -e prod` to set up, repair or upgrade the agent on it. With a cluster of several servers (where exactly one sets `agent: true` and every entry sets `address`), `kedgr setup -e prod` sets up the agent's server first and then joins and sets up the remaining servers in name order. On a first install the agent listens on `--listen` if given, else the server's `kedgr_address`, else its `address`, on port `7710`. In a cluster of several servers, `--server NAME` sets up one server of the cluster (the agent's server or a worker/extra manager). `--host` matching exactly one listed server's `ssh` uses that server's name and address defaults, just like `--server`. Matching is byte for byte, without alias, DNS or user normalization. If several entries have that `ssh`, setup refuses and asks for `--server`. An unmatched `--host` sets up any destination and needs `--listen` on a first install. The SSH destination can also be an alias from your SSH config. A later run refuses when the agent listens on another address than the manifest's. Only `--listen` moves an agent, and only when the server lost the agent's address: see [The server's address changed](#the-servers-address-changed).

The overlay merges `servers` by name. Define the entries in the overlay when each environment uses different servers. If the base manifest has a shared entry, the overlay can change its `ssh` value or remove the entry with `pg: null` under `servers`. `kedgr apply` and deploys store it with the environment settings; `apply` shows a change as `servers: + pg` or `servers: ~ pg`.

#### Run setup on the server itself

This is for provisioning tools and for images that already carry the binary, where setup runs on the server and not over SSH from your machine. If your machine can reach the server over SSH, use `--host` as in [Run it](#run-it) and skip this section.

```bash
sudo kedgr setup -e prod --project todo --protected --local --listen 192.168.50.5:7710
```

`--local` takes the place of `--host` and runs the same steps on the machine the command runs on, which must run Linux. A server usually has no copy of the manifest, so the flags say what the manifest would: `--project`, `--protected` for a protected environment, and `--network` when the manifest names one.

What you give up:

- **No key copy on your machine from this run.** `cli_key` is skipped. If you have no copy yet, setup's first next step tells you how to save one from your own machine, with a setup run over SSH. It asks you to run that from the directory of the manifest when this run read one, or else to give the same `--network` and `--protected` settings as this run. Follow it as printed: it also names the build to use and what to check first.
- **The CLI configuration and the admin token are on the server.** `cli_config` writes the configuration for the account that ran setup there. `cli_token` saves the admin token in that account's credential store, or shows it when there is no store or the save cannot be confirmed. Keep a shown token privately. Your own machine needs the token too, to add the environment as in [Another laptop](#another-laptop), so add `--show-token` to the first `--local` run: it prints the token even when the store saved it. Setup prints only a token that the same run creates; if that run is over, `--new-token --show-token` creates and prints another admin token.

#### The other setup options

| Option | Meaning |
| --- | --- |
| `-e <env>` | The environment to set up or remove. |
| `--host <user>@<server>` | Set up a remote server over SSH. An exact match to one listed server's `ssh` uses that server's name and address defaults. |
| `--server <name>` | Set up one server of that name from the manifest's `servers` (the agent's server, or a worker/extra manager in a cluster). |
| `--local` | Set up the server the command runs on (see [Run setup on the server itself](#run-setup-on-the-server-itself)). Use at most one of `--host`, `--server` and `--local`. |
| `--listen <address>:<port>` | The private address the agent's API listens on. Required on the first run unless setup picks the server from the manifest and that entry has `address` (an unmatched `--host` and `--local` still need it). A later run keeps the agent's own address. A different one is refused, unless the server no longer has the agent's address: then it moves the agent (see [The server's address changed](#the-servers-address-changed)). It must be one specific address of the server, not `0.0.0.0` or `::`. |
| `--config <file>` | The CLI configuration file to update. Without it, `cli_config` uses `KEDGR_CONFIG`, or else the default file. Setup creates the file and its folder when they are missing. |
| `--manifest-dir <dir>` | Read from this directory. By default, look for the base manifest in the current directory, then in its `.kedgr` subdirectory. |
| `--project <name>` | The project, required when the directory has no manifest. |
| `--network <name>` | The shared network, when the directory has no manifest. |
| `--protected` | Mark the environment as protected, when the directory has no manifest. |
| `--no-install-docker` | Stop if Docker is missing instead of installing it. |
| `--cluster-alerts FILE\|none` | Replace the server's alert destinations from YAML, or clear them with `none`. Omitting the flag keeps the saved settings. |
| `--enable-trivy` | Enable daily Trivy vulnerability scans (defaults to `02:00` local time on first enable, or preserves the saved hour). In a multi-server manifest, run setup without `--server`, `--host` or `--local` so every server updates together. Every registered node must be covered by the selected manifest. |
| `--trivy-hour H` | Set the local hour (`0`–`23`) for daily Trivy scans. Requires `--enable-trivy`. |
| `--disable-trivy` | Disable daily Trivy vulnerability scans while leaving the installed binary and cache inert. Omitting both `--enable-trivy` and `--disable-trivy` preserves the saved setting. Every registered node must be covered by the selected manifest. |
| `--cluster-secret NAME` | Write one server alert credential on an installed agent. This maintenance command uses the setup host selector and briefly stops and starts `kedgr.service`. |
| `--remove` | Remove one hosted environment after destroying its applied apps. The server must still host another environment, unless you add `--purge --retire-agent`. |
| `--leave` | Drain and remove a non-agent server from the cluster. Select it with `--server NAME` or a `--host` matching exactly one listed server's `ssh`. Unmatched hosts and the agent's own server are refused; multiple SSH matches require `--server`. |
| `--purge` | Delete the removed environment's state instead of archiving it. Requires `--remove`. |
| `--retire-agent` | Retire the agent with the server's last environment. Requires `--remove` and `--purge`. |
| `--dry-run` | Check and report what would change, without changing anything. |
| `--json` | Report as JSON. |
| `--verbose` | Print each command setup sends, and its exit status, on standard error. With `--dry-run`, also the commands a real run would send. Standard output does not change. |
| `--binary <path>` | Repeat with one Linux build per architecture instead of this CLI or the release. Setup matches ELF machines to all selected targets at `check`. |
| `--key-file <path>` | Install a saved encryption key (exactly 32 bytes) instead of generating one. Used when you [rebuild a server](#step-15-rebuild-a-server). It never replaces a different key that is already on the server. |
| `--new-token` | Add another `admin` token, when the first one is lost. |
| `--show-token` | Print the newly created admin token as well as saving it. |

If the directory has a manifest, setup reads the project, `network`, `protected` and the server's SSH destination (`servers`) from the merged manifest of the environment. A `--project` or `--network` flag that disagrees with the manifest is an error. With no `kedgr.yml` and no `--project`, setup stops and asks for `--project NAME`. Without a manifest or `--network`, the network defaults to `<project>-<environment>`.

Server alert destinations use a YAML file with the same reminder, Telegram and webhook fields as manifest alerts. The file holds secret names. Set each value separately through SSH or `--local` as an operator who can run setup with root privileges. An agent API token has no access to server alert credentials. A person's admin token can accept current public-port evidence with `kedgr checks accept public_ports`; that changes monitoring, not these credentials or destinations.

```yaml
reminder: 4h
telegram:
  bot_token_secret: SERVER_TELEGRAM_TOKEN
  chat_id: "-12345678"
webhook:
  url_secret: SERVER_WEBHOOK_URL
```

```sh
kedgr setup -e prod --project todo --host ops@10.0.0.5 --cluster-secret SERVER_TELEGRAM_TOKEN
kedgr setup -e prod --project todo --host ops@10.0.0.5 --cluster-secret SERVER_WEBHOOK_URL
kedgr setup -e prod --project todo --host ops@10.0.0.5 --cluster-alerts server-alerts.yml
```

Each `--cluster-secret` command reads one hidden or piped value and can preload or replace a credential. It starts the agent again and verifies startup. Hosted workloads keep running during the service interruption. Add `--dry-run` to preview the operation without reading a value. `--cluster-alerts none` clears the destinations and keeps the cluster state and key.

#### Daily vulnerability scans

Daily scans are opt-in. With a CLI and agent that include Trivy support, enable them for the selected environment's cluster:

```bash
kedgr setup -e prod --enable-trivy
kedgr setup -e prod --enable-trivy --trivy-hour 23
```

First enable defaults to 02:00 on each server's local clock. The hour accepts decimal integers from 0 through 23 and requires `--enable-trivy`. Setup reports each server's time zone, numeric offset and next local run, so check the output on UTC hosts. A copied `/etc/localtime` supplies its daylight-saving rules when readable and at most 64 KiB; setup labels it `localtime` and shows the next run's offset and abbreviation. If no usable zone rules are available, setup uses the observed numeric offset and labels the zone unknown. There is no cron expression or manifest key. `kedgr help setup` includes:

<!-- kedgr-output: help-setup.golden lines=1-4 -->
```text
usage: kedgr setup -e ENV [--host USER@SERVER | --server NAME | --local] [--project NAME] [--listen ADDRESS:PORT] [--network NAME] [--protected]
                    [--manifest-dir DIR] [--binary PATH]... [--key-file PATH] [--new-token] [--show-token] [--config PATH]
                    [--no-install-docker] [--cluster-alerts FILE|none] [--enable-trivy [--trivy-hour H] | --disable-trivy]
                    [--dry-run] [--json] [--verbose]
```

For two UTC servers, the scanner steps report the agent and node directories separately:

<!-- kedgr-output: setup-trivy.golden -->
```text
  ✓ trivy       installed trivy v0.77.0 and prepared /var/lib/kedgr/trivy (daily at 02:00 UTC (+0000), next 2026-12-15 02:00 +0000 UTC)
  ✓ trivy       installed trivy v0.77.0 and prepared /var/lib/kedgr-node/trivy (daily at 02:00 UTC (+0000), next 2026-12-15 02:00 +0000 UTC)
```

Ordinary setup reruns preserve the saved setting. While scanning remains enabled, rerunning setup with `--enable-trivy` keeps the hour unless you supply another. Disabling removes the saved scanner configuration; enabling after a disable defaults to 02:00 unless you give `--trivy-hour`. In a multi-server manifest, an explicit enable, hour change or disable requires full-cluster setup, without `--server`, `--host` or `--local`. Every explicit request, including a repeated enable or disable, checks the agent's authoritative registrations at `check`, in live runs and dry runs. The selected manifest must cover every registered node by its actual Swarm node ID, even if that node belongs to another hosted environment or is stopped. Names and addresses cannot establish coverage. An unlisted registration stops setup before configuration changes or scanner downloads. A stale registration may need the existing leave or removal workflow; setup never unregisters it automatically. A node-only setup without these flags inherits the agent's saved setting, including when adding a node. Upgrade the agent first, then nodes. Protocol 2 nodes still support Compose, but need an upgrade for scans; protocol 1 is unsupported.

If the installed agent lacks the registration reader, first run setup without Trivy flags to upgrade it while preserving the saved settings and scanner state. Upgrade the agent before the nodes, then retry the explicit setting with a manifest covering all registered nodes. An ordinary no-flag upgrade and node-only inheritance do not require the new reader.

An incomplete manifest is refused:

<!-- kedgr-output: setup-trivy-coverage.golden -->
```text
✖ check       the manifest does not cover every registered node; use a manifest that includes every registered node to change Trivy settings
```

An older or unreadable registration inventory requires an ordinary upgrade first:

<!-- kedgr-output: setup-trivy-upgrade.golden -->
```text
✖ check       could not verify all registered nodes; upgrade the agent with setup without Trivy flags and retry
```

A target whose Swarm identity cannot be verified is refused:

<!-- kedgr-output: setup-trivy-identity.golden -->
```text
✖ check       could not verify a setup target's Swarm node ID
```

To stop scanning:

```bash
kedgr setup -e prod --disable-trivy
```

Disable stops scheduled scans and collection, removes Trivy checks and reminders silently, and leaves the binary and private cache on disk. It sends no recovery notification. The disabled choice survives setup reruns. Re-enabling waits for a new successful assessment before treating coverage as complete. A fresh installation without these flags downloads nothing for Trivy and starts no scanner or collector.

A server scans only at its daily slot. Restarting skips missed slots rather than starting a daytime catch-up scan. A saved slot claim prevents duplicate runs across restarts, and runs never overlap. If daylight saving skips the selected hour, that day has no run; if the hour repeats, only its first occurrence runs.

Setup installs pinned Trivy v0.77.0 for Linux amd64 or arm64 at `/usr/local/lib/kedgr/trivy`, verifying the archive and executable against hashes compiled into Kedgr. The installation directory and executable must both be regular, non-symlink paths owned by root with mode 0755. Setup refuses unsafe or unreadable installation metadata. Matching pinned bytes with changed ownership or permissions are repaired without a download, including removal of special mode bits; the next run reports the scanner current. Downloads have a 300-second total limit and a 128 MiB archive cap. Wget-only hosts need GNU `timeout` and util-linux `prlimit`; setup refuses the download if either limit cannot be applied. When a server has running managed images, it updates its own advisory database and scans its local running managed Swarm tasks and Compose containers. With no running managed images, the daily run publishes an empty success without starting Trivy. Unrelated containers, stopped workloads, one-offs and temporary helpers are excluded. Replicas and owners sharing an immutable local image ID share one scan on that server. During a rolling update, both images are scanned while both run. A moved tag cannot change the scanned image, and scanning never pulls a replacement. A local tag that looks like a full image ID can make Trivy resolve a different image and fail the scan. Kedgr rejects that image's report and keeps the previous findings.

Scans run independently of deployment and monitoring, without the deploy lock. Every invocation, including database updates, verifies CPU niceness 19 and idle I/O priority, equivalent to `ionice -c 3`, in the scanner process tree. If either priority cannot be applied, scanning fails with a warning instead of falling back to normal priority. These settings reduce contention; they cannot guarantee zero impact. Linux I/O scheduler support varies, and Docker daemon work can run outside the scanner's priority settings.

Each server scans one image at a time with Trivy parallelism one. The daily run is limited to one hour, a database update to ten minutes and an individual image scan to fifteen minutes. Output is bounded. Shutdown cancels and reaps scanner processes.

Scanner data is private to `kedgr`, under `/var/lib/kedgr/trivy` on the agent and `/var/lib/kedgr-node/trivy` on nodes. `cache/` holds persistent database and scan data. Each invocation uses a private directory under `tmp/` for Docker image exports and temporary files, removed after success, failure or cancellation. Startup reclaims abandoned temporary files. There is no hard temporary-byte quota. Allow free space for the persistent database and the exported contents of the largest image, in addition to Docker's own storage. If storage fills, the attempt fails, coverage becomes incomplete and previous findings remain. The [real-service record](real-service-verification.md) gives observed cache and temporary-space use; sizes vary with images and advisory data.

#### What setup leaves on the server

| Item | Location and owner |
| --- | --- |
| Binary | `/usr/local/bin/kedgr` |
| Agent configuration | `/etc/kedgr/agent.json`, owner `kedgr:kedgr`, mode `0600`. The folder `/etc/kedgr` is `root:kedgr`, mode `0750`. |
| State of one hosted environment | `/var/lib/kedgr/environments/<project>/<environment>/state`, `kedgr:kedgr`, mode `0700` |
| Encryption key of one hosted environment | `/var/lib/kedgr/environments/<project>/<environment>/key`, `kedgr:kedgr`, mode `0600` |
| Service | `/etc/systemd/system/kedgr.service`, running as the `kedgr` user in the `docker` group, with `StateDirectoryMode=0700` |

The agent's configuration is plain JSON. Its keys are listed in the [reference](#agent-configuration).

> **Setup does not do these.** It does not create the server, its users, its firewall or your private network. It does not install the VPN. It does not change Docker's storage driver, its default log driver or its daemon options. Each role's log rotation is set on its service instead, in step 2. It does not write a manifest: that is step 2. It deploys nothing.

#### More than one project or environment on a server

`kedgr setup` on a server that already runs an agent adds another hosted environment with its own state, key, admin token and network. Setup rewrites `agent.json` and restarts the shared agent. It confirms the addition only when the new systemd invocation answers `/healthz` and reports that the new environment started. If the new environment fails, setup reports the reason and restores the previous configuration. It saves the new admin token for a confirmed entry, or prints it if the save is unavailable or unconfirmed.

```bash
# Another project on the same server (no kedgr.yml in this directory):
kedgr setup -e prod --project shop --host ops@192.168.50.5

# Or, from that project's repository (reads project and network from the manifest):
kedgr setup -e prod --host ops@192.168.50.5
```

`--listen` is only needed on the first run for that server. When setup picks the server from the manifest and that entry has `address`, it defaults to the server's `kedgr_address` when set, else its `address`, on port `7710`; an unmatched `--host` and `--local` still need `--listen`. Later runs keep the agent's address. To move an agent whose address the server lost, see [The server's address changed](#the-servers-address-changed).

**Network.** With a manifest, the network comes from it when set, otherwise from the environment's default `<project>-<environment>`. Without a manifest, `--network` is optional and defaults the same way. Two hosted environments cannot share one network name. The todo example leaves `network` unset, so `todo/dev` uses `todo-dev` and `todo/prod` uses `todo-prod`. A Compose app joins that network with `name: ${KEDGR_NETWORK}`; Kedgr writes the value into the Compose project's `.env`. To add another environment such as `stage` on the same agent:

```bash
kedgr setup -e stage --host ops@192.168.50.5
```

Two projects with the same environment name are fine: `todo/prod` and `shop/prod` both work on one agent. So do two environments of one project, such as `todo/prod` and `todo/stage`, once each has its own network. Docker names carry both project and environment (`todo-prod-api-web`, `shop-prod-api-web`), so they do not collide. The CLI picks the project with `--project`, or from the manifest directory you run in.

When an existing environment cannot open its state or complete recovery, the other environments keep serving. A token the agent can still verify for the failed environment gets HTTP 503 with the reason. The setup admin token in `agent.json` still works. The agent can verify state-issued tokens only while it can read the token records. Unverifiable tokens get the same HTTP 401 response as an unknown environment. Run `kedgr doctor` on a running environment to see the failed pair. After repairing the state or key, restart the agent to clear the finding. Operations that need ownership evidence from the unreadable state remain unavailable until it can be read.

**Remove a hosted environment.** Destroy its applied apps first. Removal checks the agent's state, so an applied release still blocks removal if someone deleted its Docker workload by hand. A fresh environment needs no destroy, and release history can stay.

```bash
kedgr destroy --project todo -e prod --confirm todo/prod --allow-recreate
kedgr setup --remove --project todo -e prod --host ops@192.168.50.5 --dry-run
kedgr setup --remove --project todo -e prod --host ops@192.168.50.5
```

Use `--config` consistently if you keep your CLI configuration in a separate file. The usual manifest and destination options also work with removal. The server's `agent.json` supplies the actual state path, key path and network. Setup refuses removal of the last hosted environment unless you retire the agent with it, as described below. It also refuses either copy a [move](#move-an-environment-to-another-server) leaves: the old server's copy, and the new server's stopped copy of a move that has not finished or was given up. Finish an open move with `kedgr migrate` first. Once the move has finished or was given up, `kedgr migrate --cleanup` removes the copy that is left, and retires the agent when it was the last environment.

Setup removes the selected entry from `agent.json` and briefly restarts the shared agent. If the restart fails, setup invokes the activation guard to restore the previous configuration and stops before cleanup. After confirmation, setup archives the state to `<state_dir>.removed-<UTC timestamp>` and prints the exact path. It removes the server key and its rotation files. Keep the matching saved key if you may need to recover encrypted values from the archive. Use `--purge` to delete this removal's state. With `--purge`, setup also removes the environment's now-empty directory under `/var/lib/kedgr/environments/<project>` and the project's directory when it is empty. Previous archives and saved key copies on your machine survive either choice.

An unused environment network is removed. A network still used by a container or service is reported as kept. If setup cannot establish that Docker is already running, it stops instead of opening the Docker socket. After server cleanup, setup removes a local context it can verify belongs to the selected server. If the address is ambiguous, such as a loopback URL through an SSH tunnel, setup keeps the entry and prints the explicit context removal command. If the local write fails, retry the same removal to finish the update.

If the live configuration changes before removal was activated and the pair is still hosted, setup checks the recorded resource identities before refreshing the removal record. If a resource was replaced, setup stops and names the record. On the server, verify the pair is still hosted and identify its files and network. If you intend to remove the current resources, move the record to a secure backup before retrying.

If the configuration changes after activation, setup names the pending record under `/etc/kedgr` and stops. Keep that record. Retry with the verified post-removal configuration if it is safe to restore, or use the recorded identities to finish cleanup manually before deleting the record.

To delete an OS-stored token too, run `kedgr context remove --project todo -e prod --delete-token` **after destroy and before setup removal**, while the context still identifies the stored credential. Include the same `--config` flag if you used one. Setup removal can finish when the local entry is already gone.

**Retire the agent with its last environment.** To stop using Kedgr on a server, or to start it fresh, destroy the apps of its last environment and run `kedgr setup --remove --purge --retire-agent --project todo -e prod --host ops@192.168.50.5`. `--dry-run` previews it. Before the real run:

- **Move your own files out of the state directory.** Setup deletes that directory with everything in it, such as a backup you put there.
- **Run `kedgr cloudflare disconnect`** if the environment has a managed Cloudflare credential. The state is Kedgr's only record of that credential, of a kept tunnel and of the volumes `destroy` kept. Retiring deletes the record and leaves those resources in place.
- **If the environment came here by a [move](#move-an-environment-to-another-server), run `kedgr migrate --cleanup` on the old server first.** That cleanup reads the local entry, and may need the state, that retiring removes. The `check` step reminds you.

Setup stops and disables `kedgr.service`, moves `/etc/kedgr/agent.json` aside as `agent.json.retired-<time>`, deletes the environment's state, key and empty directories, and removes the local context it can verify. Saved keys and tokens on your machine stay. It refuses, before it changes anything, while the server hosts another environment, an app is still applied, a move is unfinished, or the cluster has another server. Take each other server out with `kedgr setup --leave`, or with `kedgr server remove` when it is down. If a run is interrupted, run the same command again before you set the server up again. `kedgr migrate --cleanup` does not finish it, and this command does not finish a cleanup.

These stay on the server: the `kedgr.service` unit and any drop-ins, the binaries, `/etc/kedgr`, the rest of `/var/lib/kedgr`, the `kedgr` user and group, Docker, the Swarm, and all volumes, networks and images. You can run `kedgr setup` there again as it is. To take Kedgr's own files out of use, review them, check that `/etc/kedgr.retired` and `/var/lib/kedgr.retired` do not exist, then run on the server once the retirement has finished. The two moved folders still hold credentials, so keep them private.

```bash
sudo rm -- /etc/systemd/system/kedgr.service
sudo systemctl daemon-reload
sudo rm -- /usr/local/bin/kedgr /usr/local/bin/kedgr.setup-probe
sudo mv -nT -- /etc/kedgr /etc/kedgr.retired
sudo mv -nT -- /var/lib/kedgr /var/lib/kedgr.retired
```

#### Alerts about the server

One monitor per agent checks the server's disk, memory, Docker storage, public ports, reboot status, out-of-memory kills and, on a Raspberry Pi, under-voltage. The out-of-memory and under-voltage checks cover only the server that runs the agent. In a multi-server cluster it also checks each registered server's node (`server:<name>`, warning when one protocol behind and critical on any fault), Swarm manager quorum (`swarm_managers`, warning on an even count and critical when a manager is unreachable), whether ready Swarm nodes report the same Docker version (`docker_versions`, warning when they differ), and each remote server's disk mounts (`disk:<server>:<mount>`, while the agent's own server keeps `disk:<mount>`). Configure the server's channels using [setup](#the-other-setup-options). Read its stored checks with `kedgr checks --cluster -e prod` from any environment on the server. Public-port acceptance uses a person's admin token and applies across those hosted environments; managing the server's alert credentials still requires privileged setup. Each running environment still sends its own critical `hosted:<project>/<environment>` alert for an environment that failed to start, and a recovery after repair and restart.

#### Another laptop

`kedgr setup` writes the CLI configuration on the machine that runs it. On a second laptop, add the same hosted environment without SSH:

```bash
kedgr context add --project todo -e prod --url "http://192.168.50.5:7710" --token-env KEDGR_TODO_PROD_TOKEN --save-token
```

That prints `added todo/prod at http://192.168.50.5:7710 to … (token in $KEDGR_TODO_PROD_TOKEN)`. With `--save-token`, it reads the token (hidden at a terminal, or from a pipe) and, when the save succeeds, prints `saved the token of todo/prod in the …`. An unavailable or unconfirmed save keeps the entry, so you can set `$KEDGR_TODO_PROD_TOKEN` without adding it again. Without `--save-token`, set the variable to a token you saved privately. The first machine's credential store is local to it; use `--show-token` when making a new token if you also need a copy. `kedgr context list` shows each context, whether its variable is set (`yes` or `no`), and whether a token is `stored`, `not stored`, or `unknown` if the store is unavailable. Add `--check` to ask each configured agent whether it answers for that project and environment. It prints every row and exits 1 if any check fails. It never shows the token. `kedgr context remove --project todo -e prod` removes the entry and keeps any stored token. Add `--delete-token` to delete the stored token first. `kedgr agent token --project todo -e prod --config /etc/kedgr/agent.json` prints a `context add` line for another machine; without `--config` the URL is `http://ADDRESS:PORT` for you to fill in.

Add `--host LABEL` to set the context's display label. Omitting the flag keeps any existing label. Pass `--host ""` to clear it and remove the `host` key from the file.

#### Link a local checkout

`kedgr context link [--manifest-dir DIR] [--replace]` remembers the directory
containing a project's manifest. It searches `kedgr.yml` first, then
`.kedgr/kedgr.yml`, starting in the current directory or `DIR`. An unreadable,
malformed or invalid root manifest stops the search. If both are absent, the
error names both candidates. A failed link leaves the links file unchanged.
Linking the same directory again succeeds without rewriting it. Replacing a
different directory requires `--replace` and otherwise reports both paths.
A link can be saved before any context exists; it does not create a context.

The selected configuration has its own adjacent links file. `config.json` uses
`config.links.json`. Kedgr removes one final `.json` suffix without regard to
case, then adds `.links.json`: `work.json` uses `work.links.json`, while
`team.conf` uses `team.conf.links.json`. The entire file maps project names to
absolute native directories. It changes no configuration, token or agent format.
Different configuration files keep their links separate.

`kedgr context list --tree` groups contexts by full agent URL, including path
prefixes, and shows host labels and a directory or `unlinked` per pair. It makes
no agent requests. Orphaned links appear separately; remove one with
`kedgr context unlink --project NAME`. Add `--check` to verify configured pairs
with their own credentials and discover hosted names. A hosted name without a
local context at that URL is `unconfigured`, never checked with another
context's credential. A credential is read at most once per configured entry
in that listing. `--tree --json` is a usage error, exit 2. Flat text and JSON
keep their existing formats.

Unlink removes only the directory association. Contexts and tokens stay intact.
Repeating unlink succeeds and reports that the project is already unlinked.
A malformed links file stops commands that require it and leaves it intact.
It does not stop ordinary remote commands, explicit-context remote reads,
`context current`, flat listing or dashboard access. An unavailable checkout,
an unreachable agent and an unhealthy app have separate diagnostics.

##### Worked example

Suppose `/work/shop` contains this `kedgr.yml`:

```yaml
project: shop
apps:
  api:
    kind: image
    image: example.com/shop/api
    roles:
      web: {}
```

Use a separate configuration for the example. The commands below need no agent
or token. Paths are examples; use absolute directories on your machine.

```bash
export KEDGR_CONFIG=/tmp/shop-context/config.json
export KEDGR_TOKEN_STORE=none
kedgr context add --project shop -e prod --url http://prod.example.com/agent --token-env KEDGR_SHOP_PROD_TOKEN
kedgr context add --project shop -e staging --url http://staging.example.com/agent --token-env KEDGR_SHOP_STAGING_TOKEN
kedgr context link --manifest-dir /work/shop
kedgr context list --tree
kedgr config validate --context shop/prod
kedgr config validate --context shop/staging
```

The link command prints `linked shop to /work/shop`. Both environments use that
checkout. With neither token variable set and the credential store disabled,
the tree prints `unknown` for credential status:

```text
http://prod.example.com/agent
  shop/prod  /work/shop  unknown
http://staging.example.com/agent
  shop/staging  /work/shop  unknown
```

Each validation prints `manifest valid`. To validate a temporary copy with the
same `project: shop`, run:

```bash
kedgr config validate --context shop/prod --manifest-dir /work/shop-preview
```

The saved link stays `/work/shop`. With a token available, `kedgr ps --context shop/prod`,
`kedgr logs api --context shop/prod` and `kedgr server list --context shop/prod`
inspect that agent from any directory, even when the checkout is unavailable.
`kedgr context current --context shop/prod` is offline.

If the checkout moves, validation and deploy stop with the old path and relinking
guidance. Restore the checkout or link its new directory deliberately:

```bash
kedgr context link --manifest-dir /work/shop-moved --replace
kedgr context unlink --project shop
kedgr context unlink --project shop
```

These print `linked shop to /work/shop-moved`, `unlinked shop`, then
`shop is already unlinked`. Removing this mapping leaves both contexts and
tokens intact. After unlinking, file commands need a new link or an explicit
`--manifest-dir`; remote reads still use the configured pair.

#### A server set up before projects

An `agent.json` of a release before projects cannot be upgraded in place. Setup refuses it and prints the commands that move the old install aside. A CLI configuration of that earlier layout is also refused before setup connects. Do the steps in this order, while the old agent still answers where you need it:

1. **Optional:** remove the old apps with the old CLI's `destroy`, while the old agent and its CLI configuration are both still available.
2. **Move the old CLI configuration aside**, or pass `--config` with a new path for the rest of this procedure. The default file is `~/.config/kedgr/config.json` on Linux.
3. **On the server**, stop the agent and move the old install aside (these commands delete nothing):

```bash
sudo systemctl stop kedgr
sudo mv /etc/kedgr /etc/kedgr.pre-projects
sudo mv /var/lib/kedgr /var/lib/kedgr.pre-projects
sudo chmod 0700 /var/lib/kedgr.pre-projects
```

4. Run `kedgr setup` again (with the new CLI configuration path if you chose one). The old state and key stay in `/var/lib/kedgr.pre-projects`. If you skipped step 1, the old apps keep running under their old names; remove them by hand.

#### Check that it works

```bash
kedgr version
kedgr doctor -e prod
kedgr agent-info -e prod
```

`kedgr version` needs no agent. It prints the CLI's version and platform (`kedgr dev linux/amd64` for a development build). `--json` prints an object with `version`, `release`, `os` and `arch`.

`kedgr doctor` asks the agent to check itself, and prints the CLI's and the agent's versions first. If the agent is an older release, it adds a note that `kedgr setup` upgrades the agent; if the agent is newer, it says to upgrade this CLI. It exits `1` when a critical check fails. Run `kedgr update` to upgrade the CLI.

When this machine has no regular file at the current state key's expected setup filename under `~/.kedgr/keys`, doctor also prints, for example:

<!-- kedgr-output: doctor.golden lines=15-15 -->
```text
warning: this machine has no saved copy of the current state key 3f2a9c01e4b7d210. Run remote kedgr setup for todo/prod from this machine without --key-file to save a copy.
```

The warning does not change the exit code. With `--json`, the report goes to stdout and the warning to stderr. An older agent may omit the key ID, so the CLI cannot check for a local copy.

The agent's checks are:

| Check | What it looks at |
| --- | --- |
| `agent` | The agent runs, and its version. |
| `host` | The host name. |
| `disk` | The root disk has more than 10 percent free. |
| `docker`, `docker_api` | Docker answers, and its API version is compatible. |
| `swarm_manager` | This server is a Swarm manager. |
| `network` | The shared network exists and is an attachable overlay. It checks the network in the agent configuration, or else the one in the environment's settings. A plain network warns unless doctor can confirm the cluster has exactly one server. Warns without failing the exit code when doctor cannot tell whether the overlay is encrypted. |
| `ingress_tunnel` | The Cloudflare tunnel, once managed ingress is set up. |
| `compose` | The Compose plugin answers. |
| `registry:<host>` | The registry password of each registry that a deployed image app pulls from: whether the registry still accepts it. See [step 8](#step-8-keep-it-healthy). |
| `cloudflare_token` | The Cloudflare API token, once managed ingress is set up: whether Cloudflare still accepts it, and when it expires. See [step 8](#step-8-keep-it-healthy). |
| `lock` | The deploy lock (`free` or who holds it). |
| `peer:<name>`, `telegram`, `webhook`, `heartbeat`, `backup:<name>`, `probe_helper`, ... | One check each for the peers, the secrets of the Telegram and webhook channels, the heartbeat (when its last ping was accepted), every backup, and the probe helper, once the manifest uses them. |
| `orphan_apps` | Apps that are deployed but no longer in the manifest. |
| `drift:<app>` | A warning, not a failure: what an app runs differs from its applied release. See **Drift** in step 8. |
| `compose_log_limit` | A warning, not a failure: services of deployed Compose apps whose logs grow without a size limit. See **Log rotation** in step 2. |
| `memory_limit` | A warning, not a failure, shown only when Docker reports that it cannot limit memory: an app's `resources.memory` is then not enforced. See **On a Raspberry Pi** in [step 1](#step-1-prepare-a-server-and-set-it-up). |
| `public_ports` | A warning, not a failure: unaccepted TCP bindings on an address that is not loopback, private or VPN, including container publications. Docker publications identify the container and image repository when available. Each port says what it is where Kedgr knows it, such as `2375 Docker API without TLS` or `5432 PostgreSQL`. Ports 22, 80 and 443 are listed without a warning. Accepted bindings are included in the complete check detail with ` (accepted)` and do not warn. A listening port is not proof that it is reachable, because a firewall may sit in front. |
| `reboot_required` | A warning, not a failure: the host has a reboot pending, and the packages that asked for it when the host lists them. A host without the update notifier has no such check. |
| `oom_kills` | A warning, not a failure: the kernel killed processes because the server or a container ran out of memory. A container killed at its own `resources.memory` limit counts too. The detail gives the number of kills since the warning began and when the agent last saw the count go up, which can be up to a minute after the kill. It does not name the processes: run `journalctl -k` on the server for that. The check warns until an hour passes without a new kill. Counting begins with the agent's first reading when it starts, so earlier kills never warn and a restart of the agent clears the warning. |
| `undervoltage` | A warning, not a failure: the firmware of a Raspberry Pi reported that the supply voltage dropped too low. The usual cause is a weak power supply or a poor USB cable. The check warns until an hour passes without a new report, or the agent restarts. Only a server whose kernel has the Pi's voltage sensor (`rpi_volt`) when the agent starts has this check. |
| `servers` | Each server's `kedgr node` state in the cluster. Warns without failing the exit code when a node is `behind`, and fails critically on any fault (`unregistered`, `unreachable`, `refused`, `mismatch`, `unsupported`) or when the cluster's node list is unavailable. |
| `docker_versions` | Ready Swarm nodes report the same Docker version. Warns without failing the exit code when they differ, or when a ready node's version is missing. Never critical. |
| telemetry | The OTLP exporter, when configured. |

A backup, a credential, an alert or a host warning in trouble does not make `doctor` exit non-zero: that is an alert, not a fault of the agent. The host checks change nothing on the server. The firewall and the packages stay with your provisioning.

`doctor` evaluates public ports, reboot status and out-of-memory kills live, and shows the under-voltage that the agent has seen. It also checks whether the server's configured alert credentials are usable, or tells you to run `kedgr setup --cluster-alerts FILE` if the server has no destinations. `checks --cluster` shows the last stored results of the monitor.

A public binding's identity is its canonical address and TCP port. IPv4 and IPv6 wildcards are distinct; a changed address or port is a new binding. For a port published by a container, Kedgr shows the container name and image repository when Docker supplies usable values. It omits image tags and digests and shortens long container names and repositories with `…`. If neither value is available, the note reads ` (published by a container)`. A binding stays accepted when its publisher changes or Docker cannot supply the note. Unaccepted warning bindings appear first, then unaccepted ports 22, 80 and 443, then accepted bindings, with each group ordered by port and address. Quiet ports can also be accepted and marked. A missing source makes the reading unknown unless available evidence already warrants a warning; it never proves that a binding disappeared. If Docker cannot be read, or lists a published port without a usable protocol or address, Kedgr uses nothing from Docker's list and the detail ends with a `Not checked:` note that names `container ports`. A public port that the server's own sockets show is still listed, and still warns unless it is accepted or quiet. Acceptance requires both host sockets and Docker publications to be readable and replaces the whole accepted set. Stored check detail is cut at 512 bytes, and incident alerts and reminders carry that shortened detail. Trailing bindings and the reachability note may be cut off; accepted bindings come last. That note is kept whole. `kedgr doctor` shows the detail without this cut. A finding-only alert names only the new findings and is cut at 4000 bytes. `kedgr checks accept public_ports` prints the complete list.

`kedgr agent-info` prints the environment, the host name, whether the agent is protected, and its version. A capable agent also reports `effective_protected` (configured or sticky protection). A legacy agent omits that field.

#### The server's address changed

When the server comes back without its old private address, look for the bind error in `journalctl -u kedgr`.

```text
level=ERROR msg="cannot listen on 192.168.50.5:7710: this server does not have that address; if its address changed, give it back (see \"The server's address changed\" in the user guide)"
```

Systemd retries the agent every five seconds. Docker's Swarm manager also binds to the old address. If the manager cannot start after a reboot, the single-server Swarm cannot start services, so the apps' containers stay stopped.

**Give the old address back.** This is the simplest way, and nothing is lost. Restore the address with a static address or a DHCP reservation. Then restart Docker and the agent.

```bash
sudo systemctl restart docker kedgr
```

**Or move the agent to the new address.** `kedgr setup --listen NEW:PORT` moves an installed agent when the server no longer has the address the agent listens on. Without `--listen`, setup stops at `check`:

`the agent listens on <listen>, an address this server no longer has: give the address back, or run setup again with --listen NEW:PORT to move the agent; see "The server's address changed" in the user guide`

First make sure that the old address is really gone and does not come back. Setup goes by the addresses the server lists. If that list is incomplete, setup can move an agent whose address is still there. When the server lists no addresses at all, setup refuses.

Setup refuses the move while other servers are registered with the agent (`setup cannot move an agent with other registered servers`). Give the old address back in that case. It also refuses when it cannot read the registered servers, which happens with an older agent that does not know the question. Give the old address back, [upgrade the agent](#setup-is-safe-to-run-again), then move it.

In the steps below, `192.168.50.15` is the new address.

1. In the manifest of **every** environment this agent hosts, in every project, correct the server's `ssh`, `address` and `kedgr_address`. Setup then finds the server there, and refuses a manifest that disagrees with `--listen`. `--host` works too when it is exactly the manifest's `ssh`. Any other `--host` skips the manifest's labels and this check, so use it only when the manifest has no `servers` entry.
2. Change the firewall rules, port forwards and monitors that name the old address, so that your machine and CI reach the new one.
3. Restart Docker on the server. A Swarm that is bound to the old address runs until the next restart and fails then, so find out now. The restart also stops and starts the containers.

   ```bash
   sudo docker node inspect self --format '{{json .Spec.Labels}}'
   sudo systemctl restart docker
   sudo docker info --format '{{.Swarm.LocalNodeState}} {{.Swarm.Error}}'
   ```

   The first command prints the node's labels, unless the Swarm has already failed. Note the ones that are not in the manifest. The last command decides:

   - `active`: go to step 5.
   - `error`, with the old address and `cannot assign requested address`: go to step 4.
   - Anything else is another problem. Solve it first.
4. **Only for that error**, and only when this is the Swarm's only server, take the server out of its Swarm. Preview the move first:

   ```bash
   kedgr setup -e prod --listen 192.168.50.15:7710 --dry-run
   ```

   `check` must pass. `swarm` then fails with `the Swarm state is error; see "The server's address changed" in the user guide`, which is expected here. **If `check` fails, stop and do not leave the Swarm**: setup would not move this agent. Correct what `check` names, or give the old address back.

   > **The next command deletes every service, network and Swarm secret on the server**, those you made without Kedgr too. Volumes stay, and so does Kedgr's state with its releases and secrets. Back up what you cannot recreate first.

   ```bash
   sudo docker swarm leave --force
   ```

   Setup creates a new Swarm in the next step. If you made the old one or a shared network by hand with your own options, such as `--default-addr-pool`, make it again the same way first.
5. Move the agent with **one** environment:

   ```bash
   kedgr setup -e prod --listen 192.168.50.15:7710
   ```

   If the agent does not come up on the new address, setup puts the old configuration back and leaves your CLI configuration and the saved token alone. The agent stays down, because its old address is gone. Correct what the message names and run the same command again.
6. Run setup, now **without** `--listen`, for **every** other environment of this server, before you deploy anything. Each run creates that environment's network when it is missing.

   ```bash
   kedgr setup -e staging
   ```

   Each run in steps 5 and 6 also corrects that environment's CLI entry and moves its saved admin token. Read its `cli_config` and `cli_token` lines: a token does not move when the credential store cannot be read or the agent's configuration does not list it, and step 3 of [Move the agent API to kedgr_address](#move-the-agent-api-to-kedgr_address) says what to do then. Check with `kedgr doctor -e <env>` that your machine reaches the agent.
7. If you left the Swarm in step 4, put back the labels you noted, for example `tier=api`:

   ```bash
   sudo docker node update --label-add tier=api "$(sudo docker info --format '{{.Swarm.NodeID}}')"
   ```

   Then deploy every app of every environment again. A `stateful` Compose app needs `--allow-recreate` and an `admin` token, because its container still points at the deleted network. Last, run `kedgr ingress apply -e <env>` for each environment with managed ingress.

On another machine or a CI job, correct the entry as step 4 of [Move the agent API to kedgr_address](#move-the-agent-api-to-kedgr_address) says.

---

### Step 2. Write the manifest

The manifest is the YAML in your repository that says what you want. Kedgr looks for `./kedgr.yml` first, then `./.kedgr/kedgr.yml`. The selected base file determines the directory for its environment overlay and Compose files. Pass `--manifest-dir DIR` to select an exact directory. The search stays within the working directory and its `.kedgr` subdirectory.

- `kedgr.yml` holds what every environment shares.
- `kedgr.<environment>.yml` changes it for one environment. It is optional.

The agent never reads your repository. Instead, the CLI **reads the files from the commit you are deploying** and sends the merged manifest in the deploy request.

#### How the merge works

- A **map** is merged key by key. A key in the overlay replaces the same key in the base, and keys that only one file has are all kept.
- A **list** or a plain value in the overlay **replaces** the base's. If the overlay has `hooks.pre_deploy`, it replaces the whole base list. When the overlay's list leaves out an entry of the base list, `config validate` warns, for example `apps.api.env.secret replaces the base list and drops JWT_SIGNING_KEY`. The list is still replaced. A command line is the exception: a role's `command` or `entrypoint`, a health check's `test`, and a migration's `version`, `apply` and `revert` are replaced without a note, since their order is their meaning.
- In an overlay, **`null` removes the key**, so this environment does not have it. `LEGACY_MODE: null` under `env.plain` takes that variable out of the manifest of the environment, and the other environments keep it. A `null` for a key that the base does not set does nothing, and `config validate` warns about it. Write `null` or `~`: an empty value is refused, so a key is never removed by mistake.
- The file must be one YAML document. **Anchors and aliases are refused**, and so is `null` in `kedgr.yml` or in a list. So are duplicate keys, and keys Kedgr does not know (a typo is an error, not a silent no-op). A file is at most 1 MiB.
- **Quote numbers and booleans that you mean as text.** `DB_PORT: "5432"` is right. `DB_PORT: 5432` is refused, because environment values are strings.
- Names of apps, roles, jobs, backups and so on use lowercase letters, digits, `-` and `_` (up to 63 characters, starting with a letter or digit).
- Environment variable and secret names start with a letter or `_`. Secret names use letters, digits and `_`. An image app's variable names may also contain `-` and `.` after the first character, as in `discovery.type`. Such names need 1.0.1 or later: set `min_version` to at least 1.0.1. A Compose app's variable names use only letters, digits and `_` because its Compose file reads them as `${NAME}`.
- Durations are Go-style: `15s`, `2m`, `1h30m`. There is no `d` for days.

#### The top of `kedgr.yml`

```yaml
project: todo

registries:
  ghcr.io:
    username: acme
    password_secret: GHCR_TOKEN
```

| Key | Meaning |
| --- | --- |
| `project` | The project name. It prefixes Swarm service names and Compose project names. |
| `network` | Override the environment network to adopt an existing overlay network. Default `<project>-<environment>`. Setup creates it when it does not exist. |
| `protected` | `true` for a protected environment. Usually set in an overlay. Default `false`. |
| `registries.<host>` | A credential for a private registry. `username` is the user, `password_secret` names the secret that holds the token. A registry with no entry is pulled from anonymously. |
| `aliases` | Short names for command lines, for people at a terminal. See [Aliases](#aliases). |
| `min_version` | The oldest Kedgr release this manifest works with, such as `0.9.0`. Set it when the manifest uses a key that an older release does not know. See the paragraph below. Default: none. |
| `timezone` | The IANA time zone every `schedule` is read in, such as `Europe/Lisbon`. Default: `UTC`. See [the time zone of schedules](#the-time-zone-of-schedules). |

**`min_version`** makes an old release say so, instead of refusing the manifest with `invalid request`. Three checks use it:

- The CLI refuses to load a manifest whose `min_version` is above its own release: `this manifest needs Kedgr 0.9.0 or newer; this CLI is v0.8.2`. `config validate` makes this check too, without contacting a server.
- Before the CLI sends a manifest, it asks the agent for its version and refuses an older agent: `this manifest needs Kedgr 0.9.0 or newer; the agent of prod runs v0.8.2: upgrade it with kedgr setup`. Upgrade that environment's agent with `kedgr setup`.
- The agent refuses a request whose manifest needs a newer release than the agent's, so a request from another client is refused too. A rollback is not checked, since it runs the manifest the agent stored.

A development build of Kedgr has no release version, so it skips every check: a development CLI does not check itself or the agent, and a development agent is not checked. A release CLI does not check a development agent. When an agent refuses a request as invalid and runs an older release than the CLI, the CLI adds the line `the agent runs an older release than this CLI; upgrade it with kedgr setup`.

#### Aliases

An alias gives a short name to a command line. It is for people; the MCP server does not offer aliases.

```yaml
aliases:
  console: exec api --role web -- bin/console
  weblogs: logs api --role web --follow
```

`kedgr console -e prod` runs `kedgr exec api --role web -e prod -- bin/console`. The CLI expands the alias before it checks any flag, so the agent gets an ordinary request, and the scope, the approval and the audit log are those of the command it stands for. Anything else you type after the name is added at the end: `kedgr console -e prod ls` runs `bin/console ls`. The aliases are read for the environment you name with `-e`, or else `$KEDGR_ENV` when `-e` is omitted, so an overlay such as `kedgr.prod.yml` can hold them. A given `-e` wins. The `-e`, `--config` and `--manifest-dir` given with an alias are used to find it, and `--manifest-dir` is passed on only to commands that take it.

- The words are separated by spaces. Quotes are not interpreted, so a value with a quote is refused.
- An alias cannot select a target through `--context`. Words after `--` in an expanded alias reach the remote command unchanged, including literal `--context` text.
- `-e` and `--config` cannot be in an alias. You give the environment on the command line or with `$KEDGR_ENV`.
- An alias cannot take the name of a built-in command, such as `deploy`, `ps` or `update`. Its first word must be a command that talks to the agent, not another alias, `mcp`, `ui` or `setup`, and it cannot stand for `key id` or `key save`, which work on a file on your machine. If a manifest already has an alias named `update`, `kedgr update` runs the built-in command instead, and every alias in that manifest is refused with `alias update shadows the built-in command update` until that alias is renamed. A built-in command that runs where the manifest has an alias of its name says so on stderr, `warning: the built-in command update hides the manifest's alias update: rename the alias`, and keeps its own output and exit code; `agent`, `node` and `mcp`, which programs run, don't warn. `--context` does not choose the manifest of that warning: it is the one of `--manifest-dir` or the directory you run from, with the overlay of `-e` or `$KEDGR_ENV`.
- `kedgr config validate` checks the aliases and names the one that is wrong. A manifest holds at most 64.
- An overlay's alias replaces the base alias of the same name.

#### The API: an image app

```yaml
apps:
  api:
    kind: image
    image: ghcr.io/acme/todo-api
    depends_on: [postgres, redis]
    roles:
      web:
        replicas: 1
        port: 8080
        health:
          test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
          interval: 15s
          timeout: 5s
          start_period: 30s
          retries: 3
    env:
      plain:
        DB_HOST: todo-db
        DB_PORT: "5432"
        DB_NAME: todo
        DB_USER: todo
        REDIS_HOST: todo-redis
        LOG_LEVEL: info
      secret:
        - POSTGRES_PASSWORD
        - REDIS_PASSWORD
    deploy:
      deploy_timeout: 120s
      drain_timeout: 30s
      start_attempts: 3
      verify: true
      retain: 5
```

`image` is the repository only, with no tag and no digest. You choose the version at deploy time. `roles` is required for an image app.

`depends_on` names the apps that must be deployed before this one: the database and the cache here. It does one thing: it sets the order of `kedgr deploy` run without an app ([step 4](#all-the-apps-in-one-command)). Deploying the API on its own does not deploy or check them. `config validate` refuses a name that is not an app, an app that depends on itself, a name listed twice and a cycle (`depends_on cycle: api -> worker -> api`). An overlay that sets `depends_on` replaces the whole list.

**Roles.** Each role has:

| Key | Meaning | Default |
| --- | --- | --- |
| `replicas` | How many copies. At least 1. | `1` |
| `port` | The port the role serves on. Needed for public `hostnames`. | none |
| `command` | Replaces the image's command. A list. | the image's |
| `health` | The health check, below. | the image's own `HEALTHCHECK`, if any |
| `volumes` | Named volumes to mount, as `name:/path`, or `name:/path:ro`. | none |
| `resources.cpu` | CPU limit in cores, such as `"1.0"` or `"0.5"`. | no limit |
| `resources.memory` | Memory limit, such as `512M`, `1G`, `256MiB`. | no limit |
| `hostnames` | Public hostnames for managed ingress. See [step 7](#step-7-put-it-on-the-internet). | none |
| `service` | The name of an existing Swarm service to adopt. See [adoption](#adopting-an-app-that-already-runs). | `<project>-<environment>-<app>-<role>` |
| `logging` | The log driver and options of the role's containers. See **Log rotation** below. | `json-file` or `local` with `max-size: 10m`, `max-file: 3` |
| `placement` | Where the role's tasks run, in place of the app's `placement`: `server` or `labels`. See **Placement** below. | the app's, or any server |

Kedgr names the Swarm service `<project>-<environment>-<app>-<role>`. The API's web role is `todo-prod-api-web`. Other containers on the network can reach it at that name.

**Placement.** An image app, or any of its roles, may set a `placement` block with **exactly one** of `server` and `labels`, or `every_server: true` (with optional `labels` and `per_server`):

```yaml
    placement:
      labels:
        tier: api
    roles:
      web:
        placement:
          server: api1
```

- `placement.server` pins the app or role to one server, by its key in `servers`. Swarm places its tasks with `node.labels.kedgr.server==<name>`.
- `placement.labels` matches any server that carries all of the listed node labels (each pair becomes a `node.labels.<key>==<value>` constraint). Keys starting with `kedgr.` are reserved, and values hold 1 to 128 characters that Swarm constraints accept.
- `placement.every_server: true` (with optional `labels` and `per_server`) runs one replica (or `per_server` replicas, from 1 to 10) of the role on each matching server as Swarm global-mode services, so replicas stay spread across servers through deploys, restarts and rollbacks. Each replica above the first runs as its own Swarm service (`<service>-2`, `<service>-3`, …), and all of them answer to `<app>-<role>` on the network (`<project>-<environment>-<app>-<role>` reaches unit 1 only). It replaces `replicas`, refuses `server` and `volumes`, and applies to image apps only. See [Place apps and the ingress connector](#place-apps-and-the-ingress-connector).
- A role's `placement` overrides the app's. Without `placement`, Swarm places tasks on any server and one-off host work (hooks, migrations, image jobs and `run` sessions) runs on the agent's server. For `every_server`, one-off host work runs on an eligible matching server (the agent's server when it is eligible and matches, else the first matching server by name).
- When a manifest lists two or more `servers`, they form one cluster: exactly one entry must set `agent: true` (`servers: exactly one server sets agent: true in a cluster of several servers`), every entry must set `address` (`servers.<name>.address: required in a cluster of several servers`), and every image role that mounts `volumes` (and every Compose app) must resolve to `placement.server`; otherwise `config validate` and deploy admission refuse it with `an app with data must name its server in a cluster of several servers`. Every role across any image app that mounts the same volume name must also resolve to the same server (`volume <volume> is also mounted by apps.<app>.roles.<role>, which is placed elsewhere`).
- Before changing anything, a deploy checks placement against the live cluster: a pinned server must have joined with its `kedgr.server` label and a working `kedgr node`, and at least one ready, active server must match. See **Data that does not move** below for existing volumes.

**Log rotation.** Docker keeps a container's logs in files. Kedgr gives each role's containers a limit, so a chatty app cannot fill the disk: at most 3 files of 10 MB each. This applies when the role sets no `logging` and the server's default log driver is `json-file` or `local`. To choose the driver or the limits, set `logging`:

```yaml
        logging:
          driver: json-file
          options:
            max-size: 50m
            max-file: "5"
```

Quote the number in `max-file`, as the example does. A role with `logging` gets exactly those options, and no default is added to them. Any other driver, such as `journald`, gets nothing from Kedgr unless the role sets `logging`. Compose apps keep their own logging settings: set `logging` in the Compose file. Kedgr does not rewrite that file, so `doctor` warns (`compose_log_limit`) about each service of a deployed Compose app that logs as json-file with no `max-size`. When the service's driver is the server's default driver, the server's `log-opts` `max-size` counts too, even if the service sets other options.

**The health check** for a Swarm image role takes one of `test` and `uptime`. Omit `health` to inherit the image's check. A role with neither its own `health` nor a `HEALTHCHECK` in its image cannot deploy, and the deploy fails with `role api/web has no health check; set health on the role or add a HEALTHCHECK to its image`.

- Use `test` for a command that runs inside the container and returns exit 0 when healthy. Start the list with `CMD` or `CMD-SHELL`. The image must contain the command (`curl` here).
- Use `health: {uptime: 20s}` to require each worker's Swarm task to stay running for at least 20 seconds. Kedgr reads task state from outside the container and disables Docker's check for that role, including any check in the image. Set `uptime` alone to a positive duration shorter than `deploy.deploy_timeout` (120 seconds by default).

When switching from a command check in an overlay, set `test: null` and clear any inherited `interval`, `timeout`, `start_period`, `start_interval`, and `retries` with `null`. Run `kedgr docs roles` for the available fields and defaults.

Use a command check when you need evidence that the worker is making progress. A candidate that exits early spends a `deploy.start_attempts` attempt even when it exits with code 0. If the attempts run out during an update, Kedgr restores the previous release and verifies its workers.

A v0.8.0 agent refuses any database schema above 19, including databases upgraded to schema 21 or later. The database upgrade is independent of the role's health check.

**Environment.** `env.plain` values live in the manifest and are reviewed like code. `env.secret` lists secrets, and the values live in the agent. Each entry is either a secret's name, which is also the variable the container gets, or a one-key map from the variable to the secret's name:

```yaml
env:
  secret:
    - JWT_SIGNING_KEY                  # the variable JWT_SIGNING_KEY gets the secret JWT_SIGNING_KEY
    - DATABASE_URL: API_DATABASE_URL   # the variable DATABASE_URL gets the secret API_DATABASE_URL
```

So two apps of one environment can each have their own `DATABASE_URL`, each mapped to its own secret. A variable can be listed once, and it cannot also be in `plain`. Two variables may take the value of the same secret. Both kinds of app take the same `env` block. For a Compose app, Kedgr writes each variable and its value into the project's `.env` file, where the Compose file reads it as `${NAME}`.

**A value built from secrets.** `env.template` makes a variable out of text that refers to secrets by name, so an app that wants one `DATABASE_URL` does not need a second secret kept in step with the password:

```yaml
env:
  plain:
    LOG_LEVEL: info
  secret:
    - JWT_SIGNING_KEY
  template:
    DATABASE_URL: "postgres://todo:${POSTGRES_PASSWORD}@todo-db:5432/todo"
```

- A reference is `${NAME}`, where NAME is the name of a secret of the environment, written as a secret name is (letters, digits and `_`, not starting with a digit). `$$` writes one `$`. Any other `$` is an error. There are no defaults, no nesting and no references to other variables.
- The agent fills the template in when it deploys. The manifest and the release keep the template, and never the result.
- The filled value is a secret. `config show` prints the template, which holds no secret value. Plans, diagnostics and `exec` output show the filled value as `[redacted]` and logs show it as `[REDACTED]`, as they show any secret's value, and the secret inside it is redacted too.
- `config validate` refuses a malformed reference and names its file and line. `secret list --manifest-dir` lists a secret that only a template reads when it is not stored, and a deploy stops before it changes anything when one is missing: `secret POSTGRES_PASSWORD is not set`.
- A variable is in one of `plain`, `secret` and `template`.
- A reference cannot ask for URL encoding. A value from `kedgr secret generate`, which is hex unless you ask for another format, needs none. A password with `@`, `/` or `:` in it does, so do not use one in a URL template.
- Setting a secret again does not change the apps that read it. Deploy them again to pick up the new value.

Kedgr also sets these variables in every container of an image app, so the app can tag its error reports, traces and metrics:

| Variable | Value |
| --- | --- |
| `KEDGR_ENVIRONMENT` | The environment name. |
| `KEDGR_PROJECT` | The manifest's `project`. |
| `KEDGR_APP` | The app's name. |
| `KEDGR_ROLE` | The role's name. Empty in the containers of `run:` hooks and migrations, which belong to the app and not to a role. |
| `KEDGR_VERSION` | The tag the deploy asked for. Empty for a digest deploy. |
| `KEDGR_IMAGE_DIGEST` | The digest that runs, as `sha256:…`. |

They change only with the image, so a deploy that keeps the version gives its containers the same variables and replaces none of them for that reason. A rollback sets the tag and digest of the release it returns to. An app deployed before these variables existed gets them at its next deploy, which replaces its tasks once. The containers of a schema revert record no tag, so `KEDGR_VERSION` is empty in them.

A variable whose name starts with `KEDGR_` cannot be used in `env.plain`, `env.secret` or `env.template`. A Compose app does not get the role, version or digest. Kedgr writes `KEDGR_ENVIRONMENT`, `KEDGR_PROJECT`, `KEDGR_APP` and `KEDGR_NETWORK` into the project's `.env` file, so the Compose file can pass them on:

```yaml
services:
  web:
    environment:
      APP_ENVIRONMENT: ${KEDGR_ENVIRONMENT}
```

**Deploy settings.**

| Key | Meaning | Default |
| --- | --- | --- |
| `deploy_timeout` | How long an image rollout waits for the next gain in healthy replicas. A new high count and moving to the next role after verification each start a fresh window. | `120s` |
| `drain_timeout` | Swarm's stop grace period for requests in flight. After Kedgr confirms candidate health, it allows this duration plus 15 seconds for Swarm to complete the update and the old tasks to drain. | `30s` |
| `start_attempts` | How many failed task starts of a role end the rollout (1 to 10). A failed release takes up to this many tries before Kedgr restores the previous version. Set `1` to restore after the first failed start. | `3` |
| `retain` | How many recent releases and, separately, terminal operation journals to keep for the app. At least 1. The applied release is kept as well. | `5` |
| `verify` | Whether the deploy checks published hostnames from outside. Image apps also check each role's port on the shared network. Failed checks only warn. `false` does not disable role readiness, hostname preflight or the Compose readiness hold for deploys that run `up`. | `true` |

With the example values, Docker marks a container that never becomes healthy as unhealthy after about 75 to 90 seconds, within one 120-second progress window. Swarm then waits 5 seconds before the next attempt. A failed attempt does not renew the window, so with a slow health check `deploy_timeout` can end the release before `start_attempts` runs out.

> **Good to know.** [What an image deploy does](#what-an-image-deploy-does) shows how a rollout spends these windows: the five-second hold once every replica is healthy, and the separate drain window. The spec's [Timing settings](spec-v1.md#timing-settings) has the exact deadlines.

#### Hooks and migrations

```yaml
    migrations:
      version: ["/app/bin/migrate", "version"]
      apply: ["/app/bin/migrate", "up"]
      revert: ["/app/bin/migrate", "down-to", "{target}"]
      timeout: 5m
      retries: 0
    hooks:
      post_deploy:
        - run: ["/app/bin/warm-cache"]
          timeout: 2m
          retries: 2
```

These run during a deploy. [Step 6](#step-6-ship-a-new-version-of-the-api) explains them. In short:

- `migrations` runs your migration tool as its own deploy step, never at app start. `version` prints the schema state, `apply` upgrades, `revert` goes back to `{target}`. Kedgr knows nothing about your tool. These commands must run from the image.
- `hooks.pre_deploy` and `hooks.post_deploy` are lists of steps. A step is either `run: [command]` (run in a container of the new image, with the app's environment) or `backup: <name>` (run a volume backup and wait).
- `timeout` (from `1s` to `24h`, default `5m`) limits each attempt. `retries` (0 to 5, default `0`) runs a command that exited non-zero again. Only retry a command that is safe to run twice.

#### The database and the cache: Compose apps

```yaml
  postgres:
    kind: compose
    file: deploy/postgres.yml
    stateful: true
    env:
      plain:
        POSTGRES_DB: todo
        POSTGRES_USER: todo
      secret:
        - POSTGRES_PASSWORD

  redis:
    kind: compose
    file: deploy/redis.yml
    env:
      secret:
        - REDIS_PASSWORD
```

| Key | Meaning |
| --- | --- |
| `file` | The Compose file, relative to the manifest directory. It must be a regular file inside it, not larger than 512 KiB. The CLI reads it and sends it with the deploy. |
| `stateful` | `true` means a command that would recreate or remove this app is refused unless it carries `--allow-recreate` and an admin token. Once a release with `stateful: true` is applied, a deploy that drops it or changes the app's kind is refused until an admin runs `kedgr stateful clear <app>`. |
| `project_name` | The Compose project name. Default `<project>-<environment>-<app>`, so `todo-prod-postgres`. Compose names volumes after it, so **never change it** once the app holds data. Set it to the existing name when you adopt a running project. |
| `placement` | Where the Compose app runs. Only `placement.server` is accepted (`a Compose app runs on one server; use placement.server`). Without it, the app runs on the agent's server. |
| `hostnames` | Need Kedgr v3.2.0-rc.1 or later on the CLI and agent. Public routes with `hostname`, `service` and the service's container `port`. The published service must join the shared network and want at least one replica. |

**Publishing a Compose service.** The Compose hostname keys need Kedgr v3.2.0-rc.1 or later on the CLI and agent; older binaries refuse the manifest. With managed ingress configured as in [step 7](#step-7-put-it-on-the-internet), add the shared network to the service itself in `dashboard.compose.yml`:

```yaml
services:
  web:
    image: nginx:alpine
    networks: [env]

networks:
  env:
    external: true
    name: ${KEDGR_NETWORK}
```

Then declare the hostname in the existing manifest:

```yaml
apps:
  dashboard:
    kind: compose
    file: dashboard.compose.yml
    hostnames:
      - hostname: dashboard.example.com
        service: web
        port: 80
```

Each entry needs a hostname, a Compose service and its container port, from 1 to 65535. This does not require publishing a host port. Hostnames must be unique across image roles and Compose apps.

Before `up`, preflight checks the rendered configuration. The named service must exist, want at least one replica and join the shared network by its resolved name. Both `scale: 0` and `deploy.replicas: 0` are refused for a published service. A private service beside a sibling that joins the shared network is still private and is refused.

A route targets the service's canonical container name, normally `<project>-<service>-<n>`, or its explicit `container_name`. Here `<project>` is the Compose project name: `<project>-<environment>-<app>` by default, or the app's `project_name` override. Kedgr selects the lowest-numbered running replica on the app's placed server and confirms that it joins the shared network. It does not use the bare `web` alias, which can resolve to containers in several projects. A `container_name` that equals the service name in any letter case, has only digits and dots (`127.0.0.1`), is `localhost`, `ip6-localhost` or `ip6-loopback`, or ends in a dot is refused, because it can lead to another project's container, to the connector itself or nowhere. **One selected running replica serves the hostname. Compose scaling does not load-balance it.**

A Compose deploy that runs `up` publishes after the project's five-second readiness hold. `deploy --adopt` publishes an unchanged running project after its checks, without `up` or the hold. If publication fails, the project and its new applied release stay, but the operation fails. Fix the cause and redeploy or run `ingress apply`. Before managed ingress is applied, the deploy instead succeeds with a warning and keeps the hostname declarations for the next `ingress apply`.

Compose rules to remember:

- **Join the shared network yourself.** Kedgr does not add it. Each environment defaults to `<project>-<environment>`; set `network` in the manifest to adopt an existing network. Declare it as an external network with `name: ${KEDGR_NETWORK}` in the Compose file, and give each service the alias the API uses. Image roles have the alias `<app>-<role>` on the same network.
- **Do not publish ports** on all interfaces. A deploy that publishes one is refused with `service … publishes port … on all interfaces; bind it to a private address`. Here nothing is published.
- A `build:` section is refused. Compose apps deploy images only.
- Settings that reach into the host (for example, privileged mode, host namespaces, extra capabilities, devices, host bind mounts, `env_file`, secrets or configs read from host files, or sharing a container outside the project) need an `admin` token. The full list is in the [spec](spec-v1.md#compose-app-deploy).
- A bind mount or a volume's bind `device` (for example `driver_opts` with `o: bind` and a relative path such as `./data`) must not point inside the server's Compose directory, which each deploy replaces. Use a named volume or a host path outside that directory.
- Keep your own files out of the app's own directory inside that Compose directory. A deploy, adoption or rollback that finds any there is refused before it touches the containers, with `project directory … holds files Kedgr did not write; move them out, then deploy again`. A dry run checks only the agent's own server. Entries whose names start with a dot are not protected: the deploy replaces the directory and deletes them.
- A Compose deploy has no automatic rollback and takes no `--version`. The next deploy brings the project to its file.
- **Compose apps on another server.** When `placement.server` names a server other than the agent's, `kedgr node` runs every Compose command (`config`, `hash`, `up`, `restart`, `ps` and `down`) on that server:
  - Bind mounts, volume bind devices and `env_file` paths name paths on **that server**, not on the agent's server. Neither a bind mount nor a volume's bind `device` (such as `device: ./data` with `o: bind`) may point inside `/var/lib/kedgr-node/compose` on that server, which each deploy replaces.
  - `kedgr node` runs Compose there with `HOME` set to the project directory (and `/var/lib/kedgr-node/compose` for its version check), so only a system-wide Compose plugin works (for example under `/usr/libexec/docker/cli-plugins`), or a standalone Compose binary configured on the node.
  - When `docker compose up` fails on another server, the stored diagnostic is the fixed text `logs unavailable` (with `up`'s exit status when it exited non-zero), not Compose's output, because Compose there can read host files the agent never sees and cannot redact.
  - Protocol 2 nodes support Compose. Protocol 1 is outside the supported window and is refused with `server <name> runs a node this agent does not support`; upgrade the agent first, then nodes with `kedgr setup`.

`examples/todo/deploy/postgres.yml`:

```yaml
services:
  postgres:
    image: postgres:17.2-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB}
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    volumes:
      - pgdata:/var/lib/postgresql/data
      - db-dumps:/backups
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U $${POSTGRES_USER} -d $${POSTGRES_DB}"]
      interval: 10s
      timeout: 5s
      retries: 5
      start_period: 20s
    networks:
      todo:
        aliases:
          - todo-db

volumes:
  pgdata:
  db-dumps:

networks:
  todo:
    external: true
    name: ${KEDGR_NETWORK}
```

Three details matter:

- `networks.todo.external: true` with `name: ${KEDGR_NETWORK}` joins the environment network setup created. `aliases: [todo-db]` is the name the API's `DB_HOST` uses.
- `${POSTGRES_PASSWORD}` comes from the manifest's secrets. Postgres reads its password **only when it first initialises an empty data volume**. Changing the secret later does not change the database's password: you must also run `ALTER USER` (see [step 13](#step-13-update-the-database-or-the-cache)).
- The `db-dumps` volume is where the dump job writes. [Step 10](#step-10-backups-and-restore) backs it up. `$$` in a Compose file is a literal `$`.

`examples/todo/deploy/redis.yml` follows the same pattern, with the alias `todo-redis`, `--requirepass` set from `REDIS_PASSWORD`, and nothing saved to disk.

> **An app that wants one `DATABASE_URL`.** The todo API takes `DB_HOST`, `DB_NAME`, `DB_USER` and `POSTGRES_PASSWORD` separately and builds its connection string itself. If your app insists on a single `DATABASE_URL`, build it from the password with a template, and keep no second secret in step with it:
>
> ```yaml
> env:
>   template:
>     DATABASE_URL: "postgres://todo:${POSTGRES_PASSWORD}@todo-db:5432/todo"
> ```
>
> The agent fills in `${POSTGRES_PASSWORD}` when it deploys. See [Environment](#step-2-write-the-manifest) above.

#### Reach an image app on your own network

Kedgr does not publish an image role's `port` on the server. To open an app from other machines on your home or office network, for example to test it before it goes public, add a small Compose app that forwards one private address to it. For the `api` app of this guide, that is `api-lan.yml` beside the manifest:

```yaml
services:
  proxy:
    image: caddy:2-alpine
    command: caddy reverse-proxy --from :8080 --to api-web:8080
    ports:
      - "192.168.50.5:8080:8080"
    networks: [env]
    restart: unless-stopped

networks:
  env:
    external: true
    name: ${KEDGR_NETWORK}
```

Add the app to the overlay of the environment, here `kedgr.dev.yml`, because only one environment on a server can use the port:

```yaml
apps:
  api-lan:
    kind: compose
    file: api-lan.yml
```

Deploy it with `kedgr deploy api-lan -e dev`, then open `http://192.168.50.5:8080`.

- `--to` takes the role's name on the shared network, `<app>-<role>`, and the port the app listens on in its container. The first `8080` under `ports` is the port you open.
- The address must belong to the server that the Compose app runs on, which is the agent's server unless `placement.server` names another. The role itself can run on any server of the Swarm.
- The proxy keeps working when you deploy, scale or restart the app. While the app has no running replica, it answers `502`.
- This is plain HTTP, and anyone who can reach the address can open the app. For public traffic, use `hostnames` ([step 7](#step-7-put-it-on-the-internet)).
- `kedgr remove api-lan -e dev` closes the address again.

#### Data that does not move

An app's existing volumes stay on their server. In a cluster of two or more servers, a deploy checks where a Compose app's applied release ran and asks every server whether each image role's volumes exist before changing anything. Removing an app without `--volumes` also records which server kept its volumes, so a later deploy to another server stays refused even if that server has since left Swarm, until `kedgr remove <app> --volumes` confirms the volumes are gone or the app is deployed back on that server. A placement change that would move a data-bearing app to another server is refused with:

`app <app> keeps its data on server <from>; moving it to <to> is not supported. Back up its volumes, remove the app with its volumes, then deploy it on <to> and restore`

On a remote server, Kedgr creates missing image-role volumes with `kedgr.project` and `kedgr.environment` labels before mounting them so `kedgr node` recognises them as Kedgr's. If an unlabelled volume of the same name already exists on the target server, the deploy is refused with:

`app <app>: volume <volume> on server <server> was not created by Kedgr and may hold data; Kedgr will not mount it. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`

If an unlabelled volume of that name exists on a different server than the proposed target, Kedgr treats it as possible data rather than absent and refuses with:

`app <app>: volume <volume> on server <from> was not created by Kedgr and may hold this app's data; Kedgr will not place the app on <to>. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`

See [Copy an unlabelled volume into a Kedgr volume](#copy-an-unlabelled-volume-into-a-kedgr-volume).

#### The overlays

`kedgr.dev.yml`:

```yaml
apps:
  api:
    env:
      plain:
        LOG_LEVEL: debug
```

`kedgr.prod.yml` begins like this. The rest (hooks, backups, ingress, alerts) is added in later steps:

```yaml
protected: true

apps:
  api:
    roles:
      web:
        replicas: 2
        resources:
          cpu: "1.0"
          memory: 512M
```

#### Check it without a server

```bash
kedgr config validate -e prod
kedgr config validate -e dev
```

```text
manifest valid
```

Validation reads the files and checks the merged result. It checks that each Compose app's file can be sent to the agent and parses as YAML. For a single-document file, it reports builds and ports published on all interfaces when the file gives enough information. It skips both checks when a service's mapping or a field it checks uses a merge key, an alias or a named YAML tag such as `!reset` or `!override`. It warns when no network declaration matches the environment's network. A declaration with `external: true` and no `name` uses its key as its name. Validation skips the warning if a network's `name` contains `$` or the networks section uses a merge key, alias or named YAML tag. Validation needs no agent and no `--config`. Add `--manifest-dir <dir>` to read another directory. It exits `1` with the reason when something is wrong.

It reports every problem it can find, not only the first, and says where each one is: the file (`kedgr.yml` for the base manifest, `kedgr.prod.yml` for the overlay), the line and column, the path in the manifest, and what is wrong. Where an overlay sets a key, the problem is placed in the overlay.

```text
kedgr.yml:9:9: apps.api.roles.web.port: app api role web: invalid settings
kedgr.prod.yml:3:5: backups.data.destination: backup data: unknown destination
2 problems
```

A problem about something that is missing, such as a required key, is placed at the nearest key that exists. A value of the wrong type, such as `replicas: "two"`, is reported without checking the rest of the manifest, which cannot be trusted until it is fixed. Every other command that loads the manifest stops at the first problem and prints only its message.

To see the merged result, with secret values hidden (the manifest only holds secret names), run:

```bash
kedgr config show -e prod
kedgr config show -e prod --json
```

Defaults are filled in, so the output shows `deploy_timeout: 120s` for the image rollout progress window, `retain: 5` and so on.

To see where each value comes from, add `--origin`. It prints one line per value, with the file and line that set it, or `default` for a value that no file sets:

```bash
kedgr config show -e prod --origin
```

```text
apps.api.deploy.drain_timeout: 30s                            kedgr.yml:44
apps.api.deploy.retain: 5                                     kedgr.yml:46
apps.api.hooks.pre_deploy: [{"backup":"main-db"}]             kedgr.prod.yml:17
apps.api.roles.web.replicas: 2                                kedgr.prod.yml:9
apps.postgres.deploy.drain_timeout: 30s                       default
```

A list is one value, printed in one line. `--origin --json` prints the same as a list of `{path, value, file, line}` objects, where a default has no `file` and no `line`.

Run `config validate` in CI too. It is the cheapest check there is. It also prints warnings for a manifest that is valid but risky: a role that mounts a read-write volume with `deploy.order: start-first`, or with more than one replica, and an overlay list that drops entries of the base list. Each warning is a `warning:` line with its file and line, and the check still passes.

A role that mounts a read-write volume is updated stop-first by default, so each old replica stops before its replacement starts. This keeps two versions from writing the volume at once only when the role has one replica: with several, a new replica writes beside the old ones that are not replaced yet. The deploy plan says so: `role web: stop-first, because it mounts volume uploads`. Set `deploy.order` to override it for the app.

A stop-first role runs one replica short while each replica is replaced, and a role with one replica is down for that time. If a new replica fails to start, that time lasts until a new attempt is healthy, or until `start_attempts` or `deploy_timeout` ends the release and the previous version is back. With a Docker health check, the other replicas keep running meanwhile, and a normal release takes 1 second more per replica, so that Swarm can stop at a failure before it replaces the next one. With `health.uptime`, Swarm goes on to the next replica after a failed start, so a failing release can stop every old replica.

#### Look up a key, and check it in your editor

`kedgr docs` prints every manifest key with its type, default and meaning. A section's name, such as `apps`, prints the section; a path as you write it in the manifest, such as `apps.web.roles.api.replicas` or `apps.web.kind`, prints that key. It needs no agent and no manifest. An unknown name suggests nearby keys when the last part matches, or lists the sections.

`kedgr config schema` prints a JSON Schema (draft-07) of the manifest, and `kedgr config schema --overlay` one for an overlay such as `kedgr.prod.yml`, where no key is required and every key may be `null` to remove it. An editor with a YAML language server can use it to complete keys and flag a typo:

```bash
kedgr config schema > kedgr.schema.json
kedgr config schema --overlay > kedgr.overlay.schema.json
```

Point the editor at the files: with the Red Hat YAML extension for VS Code, put `# yaml-language-server: $schema=kedgr.schema.json` on the first line of `kedgr.yml`, and the overlay schema on the first line of each overlay. The schema checks the shape of each key. `config validate` is still the check that counts, because it also checks what a schema cannot, such as that a backup names a destination that exists.

#### The finished example

`examples/todo/kedgr.prod.yml` is the finished prod overlay: it has everything this guide adds, in one file. Each later step shows the part it adds. If you copy the finished file as it is, set every secret in the next step's table before you deploy.

---

### Step 3. Registry credentials and secrets

A **secret** is a value the agent keeps encrypted. You set it with the CLI, and the manifest refers to it by name. Values are write-only: you can set, list (names only) and remove them, but nothing ever prints a value.

Secrets belong to one environment. `secret` commands need an `admin` token.

#### Set the secrets the first deploy needs

Setup runs this guide at a terminal when it has an admin token. Run `kedgr secret set -e prod` at a terminal to generate the declared secrets and enter each remaining value in turn. Enter skips a value. A completed traversal exits 1 if anything remains unmet; a held request stops the guide with exit 3. Add `--manifest-dir DIR` to choose the manifest.

`kedgr secret set NAME` takes the value in one of two ways. Typed at a terminal, Kedgr asks for the value without showing it, and for some secrets checks it first. Piped, the value is read from standard input: one trailing LF or CRLF is stripped, any other line break is refused, and an empty value is refused with `no value entered`. Type the value yourself; pipe it in CI and scripts. A missing Cloudflare ingress token can first offer the choices below. [What Kedgr does at a terminal](#what-kedgr-does-at-a-terminal) describes the manual-input path.

```bash
# The registry token: a GitHub token that can read packages. You can leave out --registry when running with the manifest that names the secret.
kedgr secret set GHCR_TOKEN --registry ghcr.io -e prod

# Passwords you make up. They never appear on screen.
openssl rand -hex 24 | kedgr secret set POSTGRES_PASSWORD -e prod
openssl rand -hex 24 | kedgr secret set REDIS_PASSWORD -e prod
```

Two rules about `--registry`:

- When `--registry` is not given and NAME is not stored yet, `secret set NAME` uses the registry whose `password_secret` the manifest names as NAME (unless more than one registry or an app also names it). An explicit `--registry` wins. Without a manifest (or with a manifest of another project), a registry password needs `--registry <host>` (`ghcr.io` here) when it is first set. A deploy that finds it set without its registry, or for a different host, refuses to use it. Setting a stored secret again without `--registry` keeps its stored registry ([rotating a secret](#rotating-a-secret)).
- A secret listed in an app's `env.secret` **must not** have `--registry`. A secret is one or the other. To turn a registry password into a plain secret, remove it with `kedgr secret rm` first, then set it.

Secrets are limited to 64 KiB. For a Compose app, a value cannot contain a line break.

#### Cloudflare choices in the secrets guide

Both `kedgr secret set -e <env>` and `kedgr secret set <ingress-secret> -e <env>` offer three choices for the ingress token secret. `ingress.cloudflare.api_token_secret` names it, and it is `CLOUDFLARE_API_TOKEN` when the manifest omits that key:

- **Sign in with Cloudflare** uses the same preview, consent, candidate checks, installation and agent approval as [managed Cloudflare connect](#managed-cloudflare-credentials). A usable [saved session](#signing-in-to-cloudflare) skips browser authorization.
- **Enter an existing API token** keeps the existing token guidance and hidden prompt. Kedgr [checks the token](#what-kedgr-does-at-a-terminal) against the `account_id` of the manifest, or else the account of applied ingress. Without either, as before a first apply, it stores the token unchecked.
- **Configure later** leaves the secret missing. The nameless guide continues with other needs and exits 1 if traversal completes with unmet needs. A held request stops the guide with exit 3, even after an earlier Configure later choice. A named Configure later request exits 1 without storing a value.

The choices require terminal input, output and error output, a loaded manifest and an authenticated inventory proving that the ingress secret is missing. They do not appear in CI, with `--json` or `--dry-run`, with redirected output or error output, or with nonterminal input. An inventory failure stops before prompting or provisioning. Existing credentials, explicit values, other names, registry flags or conflicts, and incompatible declared-secret decisions retain their existing flow. The guide preserves declared-secret generation and stops at a held request.

For reference, the nameless command's help describes the choices:

<!-- kedgr-output: help-secret-set.golden lines=19-33 -->
```text
Without NAME, secret set guides you through the manifest's missing secrets.
For the missing ingress token secret (ingress.cloudflare.api_token_secret,
CLOUDFLARE_API_TOKEN by default), an interactive terminal offers Sign in with
Cloudflare, Enter an existing API token, or Configure later.
The same choices apply with NAME when it names that missing ingress secret.
A manifest and verified agent inventory are required; registry flags, conflicts
and incompatible declared-secret decisions keep their existing flow.
Sign-in uses cloudflare connect's preview, consent and approval. A usable saved
session skips the browser. Configure later leaves the secret missing.
With NAME, Configure later exits 1 without storing a value. Without NAME, the
guide continues and exits 1 if traversal completes with unmet needs.
A held request stops the guide with exit 3, even after Configure later.
An entered token is checked against ingress.cloudflare.account_id, or else the
account of applied ingress. Without either, as before a first apply, it is
stored unchecked.
```

A managed credential cannot be overwritten with ordinary `secret set NAME`. Use `kedgr cloudflare rotate` to replace it while keeping it managed. To use a token of your own instead, run `kedgr cloudflare use-manual`, which keeps ingress up. See [Managed Cloudflare credentials](#managed-cloudflare-credentials) before changing it.

#### Cloudflare credentials in unattended commands

CI, `--json`, `--dry-run`, redirected output and nonterminal input suppress the Cloudflare choices and browser authorization. Redirected error output also suppresses them in `secret set` and `setup`. A named write with terminal stdin still has its existing hidden token prompt. For unattended named writes, pipe a one-line token from your secret source into `kedgr secret set <ingress-secret> -e <env>`. One trailing LF or CRLF is accepted; multiline input is refused. Piping bypasses the interactive guidance and provider check.

Alternatively, use [kedgr cloudflare connect](#managed-cloudflare-credentials) with a saved login. Preview with `--dry-run`, review the plan, then supply `--confirm <project>/<env>` with the exact project and environment of the reviewed target. A script must not rely on the guide to start browser authorization. Setup leaves the manual next steps when its Cloudflare guide cannot run.

#### Generate a random secret

`kedgr secret generate` makes a random secret on the server, so the value never passes through your terminal or a shell:

```bash
kedgr secret generate POSTGRES_PASSWORD -e prod
# generated POSTGRES_PASSWORD (32 bytes, hex)
```

The agent makes the value from a cryptographic random source and stores it. It is never printed, logged, or shown in a plan or the audit log, and like every secret it cannot be read back. A deploy gives the app the value. A generated value has no copy anywhere, and it cannot be copied later, because Kedgr never gives it back. To keep a copy, make the value with [Keep secrets in a Bitwarden vault](#keep-secrets-in-a-bitwarden-vault) instead. For a secret that is already stored, that is a rotation: see [rotating a secret](#rotating-a-secret).

Declare secrets the manifest may generate under `secrets`, and set `min_version` to the release that ships that key so an older agent is refused before the request:

```yaml
secrets:
  POSTGRES_PASSWORD:
    generate:
      format: hex
  REDIS_PASSWORD:
    generate:
      format: alnum
      bytes: 20
```

Without a name, `kedgr secret generate -e ENV` generates every declared secret the agent will accept:

```bash
kedgr secret generate -e prod --manifest-dir .
# generated POSTGRES_PASSWORD (32 bytes, hex)
# generated REDIS_PASSWORD (20 characters, alnum)
```

A second run keeps what is already stored (`kept NAME: it is already stored`). Generation runs only for a secret that is not stored and whose apps were never deployed here and whose fixed-name volumes do not already exist; otherwise the line names the app or volume (`not generated NAME: app db was deployed here…`). `--dry-run` prints the same outcomes with `would`. With `--json` the command prints the agent's document (or `{"action":"secret generate declared","secrets":[]}` when nothing is declared), never the sentence.

- `--bytes N` sets the length of a **named** generate, from 16 to 256. The default is 32. A declared secret takes its length from the manifest.
- `--format` sets the characters of a **named** generate. `hex` is the default and is safe inside a URL. `base64` is URL-safe, without padding. `alnum` is letters and digits, and for `alnum` `--bytes` counts characters.
- A secret that is already stored is **refused** by the named form, because replacing a password that is in use breaks the app. Pass `--replace` to replace it on purpose. Then read [rotating a secret](#rotating-a-secret) first: a database keeps its old password until you change it there too.
- An unstored secret is also refused if an app that reads it was deployed here, or if a volume it may use already exists. Set the original value with `secret set`, or use `--replace` on the named form to generate a new one deliberately. From the manifest directory, the command checks its readers and Compose files as well as recorded releases; use `--manifest-dir` to choose that directory.
- A registry password cannot be generated. Set it with `secret set --registry`.
- `--dry-run` shows what would happen. For a named generate, it also says when a real run would be refused without `--replace`.

On a protected environment an AI agent's generate is held for approval, as a `secret set` is. Its plan names the secret and no value.

Check what is stored (names only):

```bash
kedgr secret list -e prod
```

Remove one with `kedgr secret rm <NAME> -e prod` (`delete` also works). Add `--dry-run` to `secret set NAME` or `secret rm NAME` to see the plan without changing anything. For a registry password, the plan also shows the registry that is kept and the running services that would get the new password ([rotating a secret](#rotating-a-secret)).

#### Set many secrets at once

`kedgr secret import` reads `NAME=value` lines from standard input and stores each line as a secret. Kedgr has no password-manager integration: anything that prints `NAME=value` lines can feed it, so one command sets twenty secrets as easily as one:

```bash
<a command that prints NAME=value lines> | kedgr secret import -e prod
```

Each line is `NAME=value`. The value is everything after the first `=`, so a value may contain `=`. A blank line, and a line that starts with `#`, is skipped.

The import is **all or nothing**. A line without `=`, a name that is not a secret name, an empty value, a value over 64 KiB, a name that appears twice, or a name the manifest cannot have (`TUNNEL_TOKEN`) stops the whole import before anything is stored. The error names the line, or the secret, and never its value.

Check an import with `--dry-run` first. It prints the names the import would create and the names it would replace, and it never prints a value:

```bash
<a command that prints NAME=value lines> | kedgr secret import -e prod --dry-run
# would create: API_KEY, DATABASE_URL
# would replace: REDIS_PASSWORD
```

- An empty value is refused (`line N: NAME has no value`).
- A registry password is not imported. A name that is stored as a registry password is refused, so set that one with `kedgr secret set NAME --registry HOST`.
- One import is one request of at most 1 MiB. A bigger file is refused before anything is sent: split it into two imports.
- On a protected environment an AI agent's import is held for approval, as a `secret set` is. The plan lists the names and no value.

To see what a deploy will need before you run it, list the secrets the manifest names and mark the ones with no value:

```bash
kedgr secret list -e prod --manifest-dir ./deploy/prod
# missing: DATABASE_URL (needed by app api)
```

Each `missing:` line identifies a secret the manifest needs that is absent or stored with the wrong registry association. Registry mismatches name the stored and needed registries. A `conflict:` line names registries that share a password secret, or a registry and plain readers that share a name; give them separate secret names. With `--json` the output is one object, with the stored secrets under `secrets` and the missing ones under `missing`.

#### What Kedgr does at a terminal

With no name, `kedgr secret set -e <env>` first generates declared secrets, then asks for each unmet secret with `Value of NAME (hidden, Enter skips):`, with the [Cloudflare choice](#cloudflare-choices-in-the-secrets-guide) for a missing ingress token. It checks registry passwords before storing them, and manually entered Cloudflare tokens when it knows the account (see **Check** below). A refused value is asked for again; an empty line prints `skipped NAME`. A held request stops the guide. If the agent redacted a required display field of a held secret store, the guide prints the approval ID and expiry with `plan details were redacted`; a held declared generation can still show a plan with masked values. A password stored for the wrong registry is replaced in one set; a registry password needed as a plain secret must first be removed.

The steps below describe named manual input, including Enter an existing API token. They do not describe the nameless traversal, setup activation, Sign in with Cloudflare or Configure later. A piped value skips the guide, the prompt and the check. Without `--registry`, if the manifest names NAME as one registry's `password_secret` (and no app reads it as a plain secret), a pipe still checks whether NAME is already stored so the manifest's registry applies only on the first set; otherwise it makes one request, and a stored secret always keeps its stored registry.

- **Agent.** First, Kedgr asks the agent which secrets it holds. If the agent cannot be reached (`agent connection failed at 192.168.50.5:7710: connection refused`) or refuses the agent token (for example `agent returned HTTP 401: unauthorized`), the command stops with exit code `1` before the prompt, so you never type a value for nothing.
- **Replaces.** If NAME is already stored, Kedgr says so before the guide. For a registry password it prints `NAME is stored as the password for ghcr.io. The new value replaces it.` For any other secret it prints `NAME is already stored. The new value replaces it.` When `--registry` is omitted, a stored secret keeps its stored registry for the guide and the check; when NAME is not stored yet, Kedgr uses the manifest's registry instead.
- **Manifest.** Kedgr reads the selected manifest to recognise the secret. `--manifest-dir DIR` reads another directory instead. With no manifest there, it still asks for the value. If `kedgr.yml` is there but does not load, Kedgr prints `manifest not loaded: <reason>`, still asks for the value, and skips the check, which needs the manifest.
- **Guide.** For `--registry ghcr.io`, Kedgr says the secret is the password it uses to pull images from ghcr.io, and prints a link to GitHub's form for a classic token with only `read:packages` selected and the note `kedgr-<project>-<env>`. GitHub's container registry accepts only classic tokens, not fine-grained ones. For any other `--registry HOST` it prints one line saying what the secret is, with no link. For the secret that `ingress.cloudflare.api_token_secret` names (`CLOUDFLARE_API_TOKEN` by default), it prints a link to Cloudflare's token form with the permissions filled in ([step 7](#step-7-put-it-on-the-internet)).
- **Hidden prompt.** It prints `Value of NAME (hidden):` and reads the value without showing it. The CLI restores the terminal before exiting on Ctrl-C, SIGTERM, or Unix SIGHUP. The exit codes are `130` for Ctrl-C, `143` for SIGTERM, and `129` for SIGHUP. The interrupted prompt stores nothing. An empty value is refused with `no value entered`.
- **Check.** Before it stores the value, Kedgr tries the value against the service, from your machine:
  - A registry password, for a registry the manifest lists under `registries`: for each image app that pulls from that host, Kedgr asks the registry whether the credential can read that app's repository. A line such as `checked: ghcr.io lets this credential pull acme/todo-api` says what it found.
  - The Cloudflare token: Kedgr checks that Cloudflare accepts it, that it can read tunnels in the account and, when DNS is on, that it sees the zone of each hostname in the manifest. The account is `ingress.cloudflare.account_id` in the manifest, or else that of applied ingress, which Kedgr asks the agent for. The lines look like `checked: Cloudflare accepts the token, and it can read tunnels in account …` and `checked: the token sees the zone of todo.example.com`. The check only reads, so it cannot prove the write rights. `ingress apply --dry-run` is still the next test. Without either account, as before a first apply, Kedgr prints `not checked: the manifest omits ingress.cloudflare.account_id. For a first apply, set it or run kedgr cloudflare connect.` and stores the value. When the agent cannot name the account, for example because it runs an older release that does not report it, Kedgr prints `not checked: the agent could not say which Cloudflare account applied ingress uses. Set ingress.cloudflare.account_id to check the token.` and stores the value.
  - If the service **refuses** the value, Kedgr prints `not stored: <reason>`, exits with status `1` and does not send the value to the agent.
  - If the service **cannot be reached** from this machine (a registry on a private network, or no internet), Kedgr prints a `not checked: …` line and stores the value anyway.
  - Other secrets, such as database passwords, are not checked.

Unless it refuses the value, Kedgr then stores it on the agent. Everything the prompt prints goes to standard error, so the command's result still goes to standard output. For the GHCR token, the terminal shows this:

```text
$ kedgr secret set GHCR_TOKEN --registry ghcr.io -e prod
GHCR_TOKEN is the password Kedgr uses to pull images from ghcr.io.
Create a GitHub token (classic) that can only read packages:
  https://github.com/settings/tokens/new?description=kedgr-todo-prod&scopes=read%3Apackages
Value of GHCR_TOKEN (hidden):
checked: ghcr.io lets this credential pull acme/todo-api
ok: true
```

On Windows the prompt needs a real console: PowerShell, Windows Terminal or cmd. Git Bash's default window (mintty) does not give standard input a console, so Kedgr reads the value as piped input there. Pipe the value in that window instead: `printf '%s' "$VALUE" | kedgr secret set NAME -e prod`.

#### Which secret is needed when

| Secret | Named by | Needed when |
| --- | --- | --- |
| `GHCR_TOKEN` | `registries.ghcr.io` | Every deploy of `api`, and **every Compose deploy** in an environment whose manifest lists a registry. |
| `POSTGRES_PASSWORD` | `api` and `postgres` `env.secret` | Deploying `api` and `postgres`. |
| `REDIS_PASSWORD` | `api` and `redis` `env.secret` | Deploying `api` and `redis`. |
| `S3_ACCESS_KEY`, `S3_SECRET_KEY` | `destinations.offsite` | A backup runs, including the pre-deploy backup hook ([step 10](#step-10-backups-and-restore)). |
| `CLOUDFLARE_API_TOKEN` | `ingress.cloudflare.api_token_secret`, which defaults to this name | `ingress apply`, and deploying an app that has `hostnames` ([step 7](#step-7-put-it-on-the-internet)). |
| `TELEGRAM_BOT_TOKEN` | `alerts.telegram.bot_token_secret` | Sending alerts to Telegram ([step 8](#step-8-keep-it-healthy)). |
| `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_HEADERS` | `alerts.webhook.url_secret`, `alerts.webhook.headers_secret` | Sending alerts to a webhook. The headers are optional. |
| `HEARTBEAT_URL` | `alerts.heartbeat.url_secret` | Pinging a dead man's switch service. |
| `OTLP_HEADERS` | `telemetry.headers_secret` | Exporting metrics and operation records to a backend that needs authorization. |

**A deploy stops before changing anything if a secret it lists has no value.** You find out at once, not halfway through a rollout.

The name `TUNNEL_TOKEN` is reserved for managed ingress. You cannot use it for your own secrets.

#### How the values reach the app

- For `api`, Kedgr passes plain and secret values as container environment variables, so `POSTGRES_PASSWORD` is an environment variable of the `web` containers.
- For `postgres` and `redis`, Kedgr writes them into the project's `.env` file (readable only by the agent). The Compose file reads them as `${POSTGRES_PASSWORD}` and passes them on in `environment:`.
- Secret values are replaced by `[REDACTED]` in logs the agent returns, and by `[redacted]` in deploy records, in diagnostics and in plans.

#### Rotating a secret

Rotate a secret by running `kedgr secret set` again with the new value. At a terminal, Kedgr first says that the new value replaces the stored one. What else happens depends on the kind of secret. For a secret you keep in a Bitwarden vault, rotate it with `secret new --replace` from [Keep secrets in a Bitwarden vault](#keep-secrets-in-a-bitwarden-vault), so the vault gets the new value first. The steps below still apply.

Kedgr tells you first when a credential is refused or about to expire. `kedgr doctor` and a Telegram alert name the check, such as `registry:ghcr.io` or `cloudflare_token`, and the command that replaces the value. The checks and their messages are explained in [step 8](#step-8-keep-it-healthy). After you run `secret set` with a working value, `doctor` shows `accepted` at once, and the recovery alert follows within 10 minutes. The failures below are what happens when a check is missed.

**A registry password.** If a tag deploy prints `error: image resolution failed: registry refused the credentials`, check the manifest's registry entry, repository spelling and pull permission first. This reason also covers an anonymous request, a valid credential without pull permission, or a Docker Hub repository you cannot see. If the password needs replacing, use `kedgr secret set`. Kedgr keeps the stored registry, so you can omit `--registry`. If the error instead says `image resolution failed: image tag not found`, push the missing image or correct the tag. For an admitted deployment, the `kedgr diagnostics` command it prints names `deployment image resolution` with `error: registry refused the credentials` or `error: image tag not found`. A protected tag lookup can fail before admission, with no operation or diagnostics command. Other resolution failures show `timeout` or `check failed`. If the service's tasks are rejected, the restart-loop check in `kedgr doctor` reports it.

```bash
kedgr secret set GHCR_TOKEN -e prod
```

At a terminal, the output looks like this:

```text
$ kedgr secret set GHCR_TOKEN -e prod
GHCR_TOKEN is stored as the password for ghcr.io. The new value replaces it.
GHCR_TOKEN is the password Kedgr uses to pull images from ghcr.io.
Create a GitHub token (classic) that can only read packages:
  https://github.com/settings/tokens/new?description=kedgr-todo-prod&scopes=read%3Apackages
Value of GHCR_TOKEN (hidden):
checked: ghcr.io lets this credential pull acme/todo-api
ok: true
todo-prod-api-web: now pulls from ghcr.io with the new password
```

Kedgr gives the new password to each running service that pulls from ghcr.io. Swarm keeps its own copy of the pull password with each service, and uses it whenever a server has to pull the image, for example when a second server starts a replica. Kedgr updates that copy and restarts nothing: the tasks keep running. A service whose tasks were failing to pull with the old password recovers by itself within seconds. Compose apps are not touched. Nothing runs with their copy of the password, so they get the new one at their next deploy.

The service lines say:

- `NAME: now pulls from ghcr.io with the new password`: the service has the new password.
- `NAME: not updated (REASON)`: the service still has the old one. The reason is `service update failed`, `bound service unavailable` or `registry credential unavailable`.
- `services not updated: REASON`: the agent could not look at the services at all.
- `no running service pulls from ghcr.io yet`: nothing is deployed from that registry yet, so there is nothing to update.

When a service is not updated, or the services could not be looked at, the last line reads `Run the command again to retry the services that were not updated.` The secret is stored in every case, and the command exits with `0`. Running the command again is safe. With `--json`, the command prints the agent's answer instead, such as `{"ok":true,"registry":"ghcr.io","services":[{"name":"todo-prod-api-web","updated":true}]}`.

**The Cloudflare API token.** Set the new token under the same name:

```bash
kedgr secret set CLOUDFLARE_API_TOKEN -e prod
```

Nothing else needs to change. The agent reads the token from its store on every Cloudflare call and keeps no copy, so `ingress apply`, a deploy of an app with `hostnames`, `ingress status` and the tunnel health check use the new token from their next call. At a terminal, Kedgr checks the new token with Cloudflare before it stores it. A token that Cloudflare refuses is not stored: `not stored: Cloudflare does not accept this token: it is wrong, expired or disabled`. If Cloudflare cannot be reached from your machine, Kedgr prints a `not checked: …` line and stores the token anyway. While ingress is applied, this check [does not need `account_id`](#what-kedgr-does-at-a-terminal) in the manifest. Replace the token when `kedgr doctor` or an alert reports `cloudflare_token` as refused, or as about to expire. If you miss that, `ingress apply` or a deploy of an app with `hostnames` fails with `Cloudflare token check failed`, or `ingress status` shows Cloudflare as `unavailable`.

The running connector is not affected. It runs with the tunnel's own token (`TUNNEL_TOKEN`), not the API token. To replace the tunnel's token, rotate it in Cloudflare's dashboard, then run `kedgr ingress apply` to pick up the new one.

**An app secret, such as `POSTGRES_PASSWORD`.** Set the new value with `kedgr secret set`, then redeploy the apps that use it so they pick it up. For `POSTGRES_PASSWORD` that is not enough: the database keeps its old password. You must change it in the database too, with `kedgr exec` into the Compose service:

```bash
kedgr secret set POSTGRES_PASSWORD -e prod
kedgr exec postgres -e prod --service postgres -- psql -U todo -d todo -c "ALTER USER todo PASSWORD '<new password>'"
kedgr deploy api -e prod --version <version>
```

Set the secret, change the password, then redeploy `api`, in a quiet moment: from the `ALTER USER` until `api` is redeployed, `api` cannot connect to the database.

#### Keep secrets in a Bitwarden vault

Kedgr never gives a secret back. To keep a copy, store the secret with the scripts from [Copy the key to a Bitwarden vault](#copy-the-key-to-a-bitwarden-vault). They save the value in your vault first, check it there, then pipe it to `kedgr secret set`. The value never appears on a command line, on screen or in a file. That section lists what each script needs, and its layout table shows the secrets note the scripts keep for each environment.

- `secret new NAME -e ENV` makes a random value for NAME, or reads one with `--paste`. It saves the value in the secrets note, then stores it in Kedgr.
- `secret from-vault NAME -e ENV` reads NAME from the secrets note and stores it in Kedgr again. Use it after `secret new` stopped at the Kedgr step, or to set the same value again.

A value that Kedgr already stores cannot be copied to the vault, because Kedgr never gives it back. For such a NAME, `secret new` makes a new value and replaces Kedgr's. That is a rotation, so it needs `--replace`, and the steps in [Rotating a secret](#rotating-a-secret) apply.

Run them from the project folder: the scripts ask `kedgr` which project the environment belongs to. On Windows, run `pwsh -File .\kedgr-vault.ps1 secret new POSTGRES_PASSWORD -e prod`. On Linux or macOS, run `sh kedgr-vault.sh secret new POSTGRES_PASSWORD -e prod`.

| Option | Command | What it does |
|---|---|---|
| `-e ENV` | both | Required. The environment, as for `kedgr`. |
| `--paste` | `secret new` | Read the value from standard input instead of making one. |
| `--format FORMAT` | `secret new` | The characters of a made value: `hex`, the default, or `alnum`. |
| `--bytes N` | `secret new` | The length of a made value, from 16 to 256. The default is 32. |
| `--registry HOST` | both | Passed on to `kedgr secret set`. On the first set, needed only when no matching manifest names the secret as a single registry's password; a stored secret keeps its registry unless `--registry` is given ([Set the secrets the first deploy needs](#set-the-secrets-the-first-deploy-needs)). |
| `--replace` | `secret new` | Rotate the secret: replace a value that the note holds or that Kedgr stores. Without it, `secret new` refuses a NAME that is in the note or stored in Kedgr. |
| `--folder NAME` | `secret new` | Put a new secrets note in this folder, as for `keys`. |
| `--no-folder` | `secret new` | Put a new secrets note in no folder. Use this option on its own in place of `--folder NAME`. |

A made value follows the rules of `kedgr secret generate`. `hex` is `--bytes` random bytes written as hex, and `alnum` is `--bytes` random letters and digits. The scripts have no `base64` format. `--paste` cannot be combined with `--format` or `--bytes`.

With `--paste`, a piped value loses one trailing LF or CRLF, as with `kedgr secret set`. At a terminal, the script prints `Value of NAME (hidden): ` and reads one line without showing it. The PowerShell prompt shows an asterisk for each character. A Linux terminal cuts a line at 4095 bytes, as it does for `kedgr secret set`, so pipe a value longer than 4 KB. On Linux and macOS, the PowerShell prompt drops a tab character, so pipe a value that holds a tab.

The script refuses a value that is empty, that is not valid UTF-8, that has a line break, or that is longer than 65536 bytes. NAME follows the rules for a Kedgr secret name and cannot be `TUNNEL_TOKEN`, which managed ingress reserves.

`secret new` works in this order:

1. It checks its arguments, `bw`, `kedgr`, the vault and the secrets note. Without `--replace`, it then runs `kedgr secret list` to check that Kedgr does not store NAME. All of this comes before it makes or reads the value, and a refusal at this step changes nothing.
2. It saves the value as a hidden field of the secrets note, and makes the note on first use. Then it compares the vault's copy with the value. If they differ, it stops before Kedgr.
3. It prints the line below and pipes the value to `kedgr secret set`. Kedgr's own output follows.

<!-- kedgr-vault-output: secret-new -->
```text
vault: saved POSTGRES_PASSWORD in "kedgr todo/prod secrets"
```

If `kedgr secret set` fails after that line, the vault holds the new value, and the script could not confirm what Kedgr holds. Kedgr may hold the old value, or the new one if only its reply was lost. The retry is the same either way, and the script names it: fix the cause, then run `secret from-vault` for the same NAME with the same `-e` and `--registry`.

Exit `0` means the vault and Kedgr both have the value. Exit `2` means a usage error, printed as for `keys`: `kedgr-vault: MSG`, then the usage line. Exit `1` means a run error. Besides the run errors listed for `keys`, these go to stderr:

```text
kedgr-vault: kedgr is not on PATH: install the Kedgr CLI
kedgr-vault: base64 is not on PATH: the sh script needs base64
kedgr-vault: kedgr could not choose the project for -e ENV: run this from the project folder
kedgr-vault: the vault has no item named "NOTE"
kedgr-vault: the vault has N items named "NOTE"
kedgr-vault: the vault item "NOTE" is not a personal Secure Note
kedgr-vault: the vault item "NOTE" is archived: unarchive it, then run this again
kedgr-vault: NAME is already in "NOTE": pass --replace to rotate it
kedgr-vault: NAME is already stored in Kedgr: pass --replace to rotate it
kedgr-vault: kedgr secret list failed with exit N
kedgr-vault: kedgr secret list gave unexpected output
kedgr-vault: NAME is not in "NOTE"
kedgr-vault: "NOTE" has N fields named NAME
kedgr-vault: no value entered
kedgr-vault: the value is not valid UTF-8
kedgr-vault: the value has a line break: a Compose app cannot take one
kedgr-vault: the value is longer than 65536 bytes
kedgr-vault: the vault did not keep the new value of NAME: Kedgr was not changed
kedgr-vault: kedgr secret set failed with exit N: the vault keeps the new value of NAME. Fix the cause, then run secret from-vault for NAME with the same -e and --registry.
kedgr-vault: kedgr secret set failed with exit N
```

Here `NOTE` is the secrets note's name. `secret from-vault` refuses a vault value that is empty, has a line break or is longer than 65536 bytes, with `the vault's value of NAME` in place of `the value`. The `bw could not STEP` errors from `keys` can appear too, with `update the note` as a further STEP. Kedgr's own errors pass through unchanged.

Three things the script does not do for you:

**Kedgr does not check a piped value.** The scripts pipe the value, so `kedgr secret set` skips the checks it runs at a terminal ([What Kedgr does at a terminal](#what-kedgr-does-at-a-terminal)). After you store a registry password or the Cloudflare token this way, run `kedgr doctor` and look for `accepted` on the `registry:<host>` or `cloudflare_token` check.

**Declared secrets are generated without a vault copy.** `kedgr setup`, `kedgr secret generate` and `kedgr secret set` without a NAME generate every declared `generate:` secret that is not stored yet. They make the value on the server, so the vault gets no copy. Store a secret you keep in the vault with `secret new` before you run them, or remove its `generate:` block from the manifest.

**A rotation needs more than a new value.** `secret new --replace` changes the value in the vault and in Kedgr. The apps that use it still need a redeploy, and a database password must change in the database too. See [Rotating a secret](#rotating-a-secret).

---
### Step 4. The first deploy

Deploy in this order: **redis, postgres, then the API.** The API reads from both, and its migrations need the database to exist. (The API's `depends_on` says the same, and [one command](#all-the-apps-in-one-command) can deploy all three.)

Every deploy starts the same way: look at the plan first.

```bash
kedgr deploy redis -e prod --dry-run
```

`--dry-run` prints the plan and acts on nothing. Many commands that change something accept it (the [reference](#commands) lists which). For a Compose app the plan lists the Compose project (`todo-prod-redis`), each service with its action (`create`, `keep`, `recreate` or `remove`) and each volume with `create` or `keep`.

Then run it for real:

```bash
kedgr deploy redis    -e prod
kedgr deploy postgres -e prod
```

A Compose app takes **no** `--version`: the version is whatever its Compose file says. For example, `kedgr deploy redis --version 7` is refused with:

<!-- kedgr-output: compose-version.golden -->
```text
--version does not apply to a compose app
```

The CLI reads the Compose file from the selected manifest directory, sends it with the deploy, and follows the operation until it ends. When stderr is a supported terminal at least 30 columns wide, a delayed spinner covers the wait. Results and steps go to stdout. On redirected stdout, the plain event names and the steps precede the operation record shown below.

```text
app: redis
commit:
id: <operation id>
kind: deploy
started: 2026-11-16T10:21:07Z
state: succeeded
```

`--json` prints the recorded result as one object. Exit `0` means `succeeded`. A recorded `failed`, `rolled_back`, `recovery_required`, or `interrupted` state exits `1`. If the CLI loses the watch before it learns the result, it exits `4`. A local Ctrl-C exits `130`. For exit `4` or an interrupted watch, the CLI gives the operation ID and scoped `follow`, `diagnostics` and `cancel` commands because the deploy may continue. `kedgr follow <operation id> -e <env>` watches it to its end from any terminal, with a token of `read` scope or more, and exits `0` for `succeeded` and `1` for any other final state. It admits nothing, and it never shows the output of an `exec` or `run`. A rollback script must check the exit code explicitly and confirm the recorded result before rolling back. Shell `||` runs for every nonzero exit, including `4` and `130`.

#### What a Compose deploy does

The steps below describe a deploy that runs `up`. `deploy --adopt` checks an unchanged running project and publishes without `up` or the five-second hold.

1. Takes the environment's deploy lock and checks the manifest.
2. Renders the Compose configuration, checks each published service exists, wants at least one replica and joins the shared network, then works out which services would be recreated and which volumes created, and prints that plan.
3. **Stops if a `stateful` app's service would be recreated** (because its configuration, image, networks or named volumes changed, or because a service whose volumes or namespace it shares through `volumes_from`, `network_mode`, `ipc` or `pid` is created, recreated or scaled), **removed or scaled down**, unless the command carries `--allow-recreate` (and an `admin` token), which lifts this for that one deploy. An existing service with references whose resolved configuration hash cannot be read (the extra `docker compose config --hash` run fails or answers anything but one SHA-256 digest per service) plans `recreate` too, in deploy previews and drift checks alike, so for a `stateful` app it counts as a planned recreate: the deploy stops unless it carries `--allow-recreate` with an `admin` token. A first deploy creates things, so it needs neither. Once a release with `stateful: true` is applied, a deploy that drops `stateful: true` or changes the app's kind is refused until an admin runs `kedgr stateful clear APP`, even after `remove` or `destroy`. While the app has an applied release, a deploy that moves it to another Compose project (`project_name`) is refused the same way. After `remove` or `destroy` the app has none, so it can return under another project name, with new, empty volumes beside the old ones.
4. Writes the Compose file and the `.env` file, then runs `docker compose up -d --remove-orphans`. For a `stateful` app without `--allow-recreate`, it runs `docker compose up -d --no-recreate --remove-orphans=false` instead, then checks that every container is still there and matches the file. If not, the deploy fails and records no release.
5. Waits for five seconds of ready observations, then confirms readiness with a fresh poll.
6. Keeps the release and publishes its hostnames to the selected running containers. A publication failure keeps the release, fails the operation and can be repaired by redeploying or running `ingress apply` after fixing the cause. Before ingress is applied, the deploy succeeds with a warning instead. Outside reachability checks follow successful publication when `deploy.verify` is enabled; they only warn. The operation then releases the lock.

Compose creates a named volume once and never changes it afterwards. If you change an existing volume's `labels`, `driver` or `driver_opts` in the Compose file but keep its name, Compose would leave the volume as it is, so the deploy stops at step 2, before anything changes, whatever the token:

```text
volume db-dumps keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; restore its driver, options and labels in the file, or give the volume a new name
```

Kedgr refuses the deploy rather than record a configuration that Docker does not hold. You have two choices:

- Put the volume's previous driver, options and labels back in the file. The volume and its data stay as they are.
- Give the volume a new name. Compose creates a new volume and does not copy the old one's data into it; the old volume stays in Docker, with its data, until you remove it. A new volume is not always empty: an NFS export, or a local volume the image fills on first mount, can already hold data, so check what the new mount holds before you copy anything into it.

Kedgr has no command that moves data into a volume with a new configuration, and `kedgr restore` cannot do it either: it refuses an existing volume, and a volume it creates carries Kedgr's labels, not the file's. Moving the data is a maintenance task for the app. Back the volume up first (`kedgr backup run`), keep everything that writes to it stopped until the new mount is in place, and check the copy before you switch. A new volume name changes the service's mounts, so for a `stateful` app that deploy needs `--allow-recreate` and an admin token. Only volumes Compose created for the app are compared; a volume that `kedgr restore` or you created by hand is not. A label or driver option the file sets with a variable, such as `${HOME}`, is not compared, because Compose fills it in differently for the plan and for the deploy.

A container is ready when it runs and is healthy if it has a health check, or when Kedgr observes it exit with code 0. The five-second hold and confirmation must fit within `deploy_timeout`, which starts before `up`. A service still waiting when the budget expires fails the deploy with `service web not ready after 120s`. If the project reads ready but the hold cannot finish within the budget, Kedgr reports `Compose project did not stay ready long enough`.

While it runs, a deploy or rollback of a Compose app prints `pulling images and starting services` before `up`, and `waiting for services to be ready` after it. The spinner then counts services, such as `deploying 1 ready of 3 started`. A service counts as started when Kedgr first sees one of its containers, and as ready when all of them are; it can still fail after that. Redirected output has the two steps without the count, and `--json` has neither.

The deploy fails as soon as Kedgr observes a container exit with a nonzero code, turn unhealthy, or restart during this deploy. The message names the service, for example `service worker exited with code 3` or `service web is unhealthy`. A confirmed restart fails even when its last exit code was 0. If Kedgr cannot recover that code from Docker, it reports `service worker restarted (last exit code unavailable)`.

A Compose file can have a one-shot service, such as a migration or a seed, that runs and exits. A standalone one-shot can still be running when the project passes the hold. To make the deploy wait for it to finish, make a service depend on it with `condition: service_completed_successfully`, which Compose waits for during `up`.

A failed `up` is reported. There is no automatic rollback for Compose apps: the next deploy brings the project to its file again.

#### The API: a digest, not a tag

The prod overlay says `protected: true`. The agent admits only a digest for that environment. A tag never reaches admission, even a unique one such as a git SHA, because a tag can move.

**At a terminal, with a human admin token,** list the tags the registry knows, then deploy one. The project still comes from `--project`, else `kedgr.yml` in the directory you run from, else the only project that has that environment. The CLI captures checkout identity before it reads deploy files. That capture compares the frozen identity, not a later working-tree status. A revision or worktree change during the capture is refused before any registry lookup or mutation. It freezes the checkout and Compose attribution, then asks the agent to resolve each protected mutable tag once, shows the destination, the tag, the full repository-qualified digest and the plan, and asks you to confirm. The default answer is no. Cancel, blank, EOF or interrupt admit nothing.

```bash
kedgr versions api -e prod
kedgr deploy api -e prod --version 1.4.2 --dry-run
kedgr deploy api -e prod --version 1.4.2
```

`versions` prints one tag per line. Add `--json` for one document with `repository` and `tags`. A denied lookup asks for a human admin token. The CLI never falls back to local Docker credentials. For a private registry the agent also needs the named password secret bound with `--registry` to that image host.

> **Good to know.** Listing and resolution talk to the registry over HTTPS, or loopback HTTP, with no redirects. They accept a token service (Bearer realm) only on that exact origin, except Docker Hub's own. The lookup does not hand credentials to Docker, and ordinary pulls stay on the deploy path. The spec's [Registries](spec-v1.md#registries) has the exact rules.

`--dry-run` and `--dry-run --json` return the pinned preview and admit nothing. The preview may already have called the agent for a plan. `--json` alone, a redirected preview or piped consent cannot authorize admission. After you confirm, moving the tag leaves the plan, the admitted request, Swarm and the applied release on the digest you saw.

**In CI and scripts,** give the digest yourself. Get it from the build step (`docker/build-push-action` outputs it as `digest`), or look it up:

```bash
docker buildx imagetools inspect ghcr.io/acme/todo-api:1.4.2
kedgr deploy api -e prod --dry-run \
  --version sha256:<64 hex characters>
```

Send a raw tag to the protected agent without that resolution and you still see:

```text
protected environment requires a digest
```

An **agent token** on a protected environment still submits a digest. A held request keeps that digest for approval. Tools and the raw deploy API take the same shape.

In **dev**, which is not protected, `--version 1.4.2` (a tag) works without confirmation or a new lookup when the capable agent reports the environment unprotected. A new CLI can still deploy an ordinary tag to a working v0.5.0 agent that way. A protected old agent stops before mutation and points at an upgrade or an explicit digest. An old CLI can still send a digest or a dev tag to a new agent. `--version` also accepts a full reference such as `ghcr.io/acme/todo-api:1.4.2` as long as the repository matches the app's `image`. An image app without `--version` is refused with:

<!-- kedgr-output: image-version-required.golden -->
```text
deploy requires --version
```

The same digest with a different label can change `KEDGR_VERSION` in the task spec. The image and `KEDGR_IMAGE_DIGEST` stay the digest. The plan shows that difference.

The dry run says what the deploy changes compared with the release the app runs now:

```text
api
  image    sha256:41ab1c2d3e4f… -> sha256:9f2c0d1e2f3a…   (v1.4.2 -> v1.4.3)
  web      replicas 2 -> 3
  web      health.start_period 30s -> 60s
  env      + FEATURE_X (plain)
  env      - LEGACY_MODE (plain)
  env      ~ DATABASE_URL now from secret API_DATABASE_URL
  hooks    + pre_deploy: backup main-db
  ingress  + api.example.com
```

Each line is one difference. What is compared is the image (digest and tag), each role's settings, the names of the variables and where each value comes from, the hooks, the migrations, the hostnames, and the app's jobs, backups and service probes. A first deploy says `new app`. A deploy that changes nothing says `no changes: the same release would be recorded`. A Compose app also lists the services the deploy would `create`, `recreate` or `remove`. Its hostname comparison maps `hostname: service:port`, so changing a service or its container port is an ingress change. Reordering the hostname entries alone changes nothing.

**A secret value is never in it.** A plain variable shows by name, and its value only when it changes. A variable from a secret shows by its name and the name of its secret. A template variable shows by name and its template text, which holds secret names and no value. A change of the value stored under a secret name is not a difference of the manifest, so the diff does not show it.

Add `--diff` to see the old and new field values under their app, role, and setting. A removed value starts with `-` and an added value starts with `+`. A replacement shows the old line directly above the new line. Terminals that support color use red and green. Redirected output and `NO_COLOR=1` keep the signs in plain text. Compose plans also show service actions and any blockers, with the planner's instructions for resolving them.

```sh
kedgr deploy api -e dev --version 1.4.2 --dry-run --diff
kedgr deploy api -e dev --version 1.4.2 --diff
kedgr deploy -e dev --version api=1.4.2 --diff
```

The first command previews a single app. The second prints the field comparison before rollout and then reports the deploy outcome. An unchanged comparison still deploys and records a release. The third deploys the project in dependency order and shows each app's field comparison when it reaches that app. Add `--dry-run` to preview every app. If execution fails or is held for approval, Kedgr stops and names the remaining apps.

For CI, add `--detailed-exitcode` to `--dry-run`. It requests the field comparison and exits `0` when every selected app has an applied release with no field changes, `5` when all comparisons succeed and at least one app is new or changed, and `1` when a comparison fails, is unavailable or invalid, or has blockers. A failure takes precedence over changes in another app. It cannot be used with `--adopt`. Ordinary previews keep their existing exit status. With `--json`, the preview keeps its existing plan shape; each successfully planned app in a project has `exit: 0`, even when the process exits `5`.

For example, with `IMAGE_DIGEST` set to the pipeline's image digest:

```sh
status=0
kedgr deploy api -e prod --version "$IMAGE_DIGEST" \
  --dry-run --detailed-exitcode || status=$?

case "$status" in
  0) echo "Already up to date" ;;
  5) kedgr deploy api -e prod --version "$IMAGE_DIGEST" ;;
  *) echo "Deploy comparison failed (exit $status)" >&2; exit "$status" ;;
esac
```

A protected project deploy using tags checks every app before asking for one confirmation. The confirmation shows the first app's field diff and a compact plan for the later apps, with their pinned digests or Compose service actions. If you accept, each later app gets its field diff when rollout reaches it. Execution uses the release and image checked in the preview. If the applied release changes before admission, the deploy stops with a conflict.

When an older agent returns only the compact plan, an ordinary `--diff` dry run shows that plan and says field detail is unavailable. A detailed preview fails because it cannot establish the comparison. To deploy with the field diff, upgrade the agent. You can also run the deploy without `--diff`. With `--json`, adding `--diff` preserves the existing JSON output. `--diff` cannot be combined with `--adopt`.

`kedgr rollback <app> --dry-run` shows the same lines for the release that runs now and the one it returns to. An `--adopt` dry run keeps its own list of differences. A rollback's plan names the release it returns to as `rollback_release` (with `--revert-schema`, as `schema_revert.rollback_release`, only when it rolls back the image).

The dry run for an image app prints the plan as JSON when you add `--json`. The diff is its `diff` key, as a list of `{"area", "change"}` entries:

```json
{
  "app": "api",
  "diff": {
    "changes": [
      {
        "area": "image",
        "change": "sha256:41ab1c2d3e4f… -> sha256:9f2c0d1e2f3a…   (v1.4.2 -> v1.4.3)"
      }
    ]
  },
  "image": "ghcr.io/acme/todo-api@sha256:<64 hex characters>",
  "roles": [
    "web"
  ]
}
```

The plan shows the image **pinned by digest**. A CI or scripted deploy names that digest with the commit:

```bash
kedgr deploy api -e prod \
  --version sha256:<64 hex characters> \
  --commit "$(git rev-parse HEAD)"
```

`--commit` is recorded with the release. It shows in `history`, and it is how you find which code a release was. Without `--commit`, the CLI records `HEAD` of the manifest directory's git checkout, so a deploy from a clean checkout needs no flag. A `--commit` that is not `HEAD` is kept, with a warning.

**Local changes.** When the manifest directory is inside a git work tree, the CLI asks git whether `kedgr.yml`, the overlay for the environment (`kedgr.prod.yml`) and the app's Compose file are modified, staged, deleted or untracked. Files that git ignores do not count. If one of them has changes, the CLI prints a warning that names it:

```text
warning: the manifest has local changes: kedgr.prod.yml
```

The release is recorded as not clean, and `history` shows it next to the commit: `commit: <sha> (modified)`. A **protected** environment refuses such a deploy before anything is sent, and names the files: `the manifest has local changes: commit them first: kedgr.prod.yml`. Commit the files and deploy again. `apply`, `ingress apply` and a deploy over `kedgr mcp` record local changes the same way, and a protected environment refuses them too. When the applied connector release is marked modified, the next `ingress apply` from a clean checkout rolls the connector out once, even if nothing else changed, and records a clean release. An edit counts even when `git status` hides it because the file is marked `assume-unchanged` or `skip-worktree`. A difference in line endings (CRLF or LF) that git does not report does not count. A committed symbolic link is followed as the commit has it, so a link that now leads to other content counts. A link that is absolute or leads outside the repository always counts, and so does a file in a submodule. Outside a git work tree, and where git is not installed, nothing changes.

#### All the apps in one command

Deploying app by app shows what each deploy does. Once the project is set up, one command deploys every app of the manifest, in the order `depends_on` gives: an app after the apps it depends on, and among the apps that are ready, the first by name. Here that is `postgres`, `redis`, then `api`. The todo manifest has one image app, so a plain `--version` names its version.

```bash
kedgr deploy -e prod --version 1.4.2 --dry-run
kedgr deploy -e prod --version sha256:<64 hex characters> --dry-run
kedgr deploy -e prod --version sha256:<64 hex characters> \
  --commit "$(git rev-parse HEAD)"
```

Each app is deployed exactly as `kedgr deploy <app>` would, and the output has a header before each one and a summary at the end:

```text
==> deploy postgres
...
==> deploy redis
...
==> deploy api (sha256:<64 hex characters>)
...
postgres  succeeded
redis  succeeded
api  succeeded
```

- **Everything is prepared first.** The CLI captures checkout identity, freezes the manifest and Compose bytes, and refuses a switched checkout before any registry lookup. Only protected mutable tags are resolved, and they come next. An interactive protected selection, including `--dry-run`, fetches and checks every plan before admission. `--dry-run` stops there; a live batch then asks once for the whole batch, and the default answer is no. A missing Compose file or a bad version for the last app leaves the first apps undeployed.
- **It stops at the first failure.** The command exits with that app's code, prints `deploy stopped at <app>; not run: <the apps after it>` and runs nothing more. With `--dry-run` it plans every app, goes on past a plan that fails, and exits `1` if any failed.
- **Versions.** Omitting `--version` keeps each image app's running version. An explicitly empty `--version ""` is refused with `--version requires a REF` and exit `2` before configuration, credentials or requests. A plain `--version REF` is for a manifest with exactly one image app. With several, name each one: `--version api=sha256:...`, once for each app. A plain version together with `app=version`, an `app=` that names an unknown app or a Compose app, and a repeated app are refused with exit `2` before anything is sent.
- **An image app given no version keeps the one it runs now.** Kedgr deploys the digest of its last release, and the tag it was deployed with, and applies the new manifest, migrations and hooks as in any deploy. This is how a change to the manifest alone reaches every app. An app that was never deployed has no version to keep: the command refuses it with `image app api is not deployed yet: give --version api=REF` and exit `2`, before anything is deployed. A first deploy names a version for every image app. The command reads each version before it deploys anything. On a plain or digest-only batch it sends that reading along as a keep, so a digest that changed since it was read is refused with `app api changed since its version was read: it runs sha256:… now, not sha256:…; deploy it again`, and that app is not deployed. On an interactive protected batch that also names a tag, a kept image is pinned to the release id, digest and tag already read. A change of that release id, including only the tag while the digest stays the same, conflicts at that app's preview or admission. Earlier apps in the batch may already have run.
- **Flags that need an app** (`--adopt`, `--replace-existing`, `--allow-recreate`, `--request-id`) are refused with exit `2`.
- **`--json`** prints one document, `{"apps": [...]}`, with an entry for each app in order: its `app`, its `exit` code and its `result`, which is what `kedgr deploy <app> --json` prints. An app that did not run has `"state": "not_run"`.

`depends_on` is a manifest key like the others: an agent that does not know it refuses the manifest. Upgrade the agent with `kedgr setup` before you deploy a manifest that uses it. Set `min_version` in the manifest too, to the release that added the key, so that an old agent is named instead of refusing the manifest with `invalid request` (see [the top of `kedgr.yml`](#the-top-of-kedgryml)).

#### What an image deploy does

A deploy verifies the new version before recording the switch. If a rollout fails before that point, the agent attempts to restore the previous version. If a replica of the previous version fails to start once during the restore, Swarm tries again and goes on with the other replicas, unless the service had no update settings or its failure action was `rollback`. If the agent cannot confirm the cleanup, the operation needs recovery and keeps the lock.

1. **Lock.** Takes the deploy lock. If someone holds it, the deploy stops and says who and why.
2. **Check.** Validates the manifest. Confirms every secret has a value. Pulls the image by digest. On a protected path the request already carries a digest. On an unprotected path the agent may still resolve a tag here.
3. **Pre-deploy hooks.** Runs them in order. A failure stops the deploy with nothing changed.
4. **Migrations.** Runs `version`, then `apply`, then `version` again (see step 6).
5. **Start new.** Starts the new version *beside* the old one, or after the old one has stopped for a role that mounts a read-write volume. With one replica, two versions then never write the volume at once. With several replicas, Swarm replaces one at a time, so a new replica writes beside the old ones that are not replaced yet. Each role starts with its own `deploy_timeout`. A new high count of healthy candidate replica slots renews the window. Full coverage starts the five-second hold. Lost coverage, an unreadable observation that prevents confirming coverage, or a newly observed failed start resets the hold. Docker's health-check `start_period` controls when failed probes count toward the container's unhealthy status. A clean exit of a new task counts as a failed start in every rollout, including during the hold. On an update of a role with a Docker health check that replaces running tasks, Swarm pauses at the first failed start so that any unreached slots keep their old replicas. The failed slot keeps its old replica too when the role starts first; with stop-first that replica has already stopped. A slot already updated before a later slot failed runs the new version until restored, and if an unhealthy new container of a start-first role exits with code 0, Swarm can still stop that slot's old replica. Swarm tries that slot again after 5 seconds, and Kedgr continues the update once the new attempt is healthy. Every rollout gives up once failed starts reach `start_attempts` (3 by default): Kedgr captures diagnostics, then restores the previous version.
6. **Switch and drain.** Swarm switches traffic and gives the old version a stop signal and `drain_timeout` to finish requests in flight. Once Kedgr confirms candidate health after the hold, it allows a separate `drain_timeout` plus 15 seconds for Swarm to complete the update, old tasks to drain, and the role to be recorded as verified. After the last role is verified, Kedgr checks the live services, health and drain again. Each role that sets `readiness` must then answer on the shared network (see "Reachability checks" below). Kedgr records the switch within a fresh `deploy_timeout` plus 15 seconds.
7. **Publish.** With managed ingress, updates the app's routes and DNS records. A failure here is reported and the command exits non-zero, but the new version stays running. Before managed ingress is applied, the deploy skips publishing and prints a warning.
8. **Post-deploy hooks.** Runs them in order. A failure is reported, but does not undo the deploy.
9. **Reachability.** For each role with a `port`, checks that the port answers on the shared network, and for each of its `hostnames` that the hostname answers from outside. A check that fails only warns. See "Reachability checks" below.
10. **Record and tidy.** Writes the release, trims the app's release and operation history to `retain`, and releases the lock. Use `prune` to remove eligible images and stopped hooks.

If the rollout or its final inspection, health, drain or readiness check fails before the switch is recorded, the agent attempts to **roll back to the previous digest**. A failed *first* deploy has nothing to roll back to, so the agent removes the service it created. If the agent cannot confirm ownership or cleanup, it records `recovery_required` and keeps the lock for inspection. Alerts follow the `alerts.deploys` setting.

Swarm's service defaults for an image app:

| Setting | Value |
| --- | --- |
| Update order | Start the new version first, one task at a time |
| Restart policy | Restart on any exit, after 5 seconds, without limit |
| Placement | No constraints |
| Resource limits | None unless set on the role |
| Stop grace period | `drain_timeout` (30 seconds) |

Thirty seconds lets a web framework finish its requests. Docker alone would stop the container after ten. The start-attempts limit applies only to a rollout: once a version serves, Swarm keeps restarting a crashing task without limit, so a service that dies at 3 a.m. comes back by itself.

#### Reachability checks

A role's health check runs inside its container, usually against `localhost`. It can pass while nothing else can reach the role: the app listens on `127.0.0.1` only, the `port` in the manifest is not the port the app listens on, or the public hostname does not lead to the app. So once the new version serves, the deploy makes two more checks. Both only warn. The new version is already running, so neither can fail the deploy or change its result.

- **On the shared network, for image apps.** For each role with a `port`, the overlay helper opens a TCP connection to `<service>:<port>`. If it answers, the deploy prints `role web: port 8080 answers on the network`. If not, it prints `role web: healthy, but port 8080 does not answer on the network; is the app listening on 127.0.0.1?`. If the helper cannot run (the agent is not a static Linux binary, or Docker does not answer), the line says the port could not be checked. A role scaled to zero is not checked.
- **From outside.** For each image-role or Compose-service hostname that managed ingress published, the agent makes one HTTPS request to `https://<hostname>/`, with up to four tries about five seconds apart while DNS and the route settle. A status below 500 counts as an answer, and the deploy prints it: `role web: https://app.example.com answers with status 200 from outside`. If the last try got a 5xx status or nothing at all, it prints a warning that says so.

A Compose deploy runs the outside check after publishing, grouped by Compose service. It has no additional per-role TCP check. For deploys that run `up`, Compose readiness uses the service's Docker health check when present and the five-second hold before publication. A running container without a health check can pass readiness while the declared port is not listening. `deploy --adopt` publishes after its checks, without `up` or the hold. A failed outside check only warns; a failed publication fails the operation while keeping the release.

The lines are events of the operation. `kedgr deploy` and `kedgr rollback` print them as they arrive, `--json` carries them as `checks` in its one document, the terminal UI shows them, and the MCP `execute_resource_command` result lists them as `checks`. The overlay helper that the network check starts stays for five minutes after the last check, and longer while a service probe needs it.

**Readiness before the release.** Those checks warn because the new version already serves. To fail a deploy whose role does not answer, give the role a `readiness` check:

```yaml
    roles:
      web:
        port: 8080
        readiness:
          path: /healthz
```

After the rollout is verified and before the deploy records the release, the overlay helper sends `GET /healthz` to `<service>:8080`, with a one-second pause after each attempt that fails, until it answers `status` (200 by default). Redirects are not followed, so a redirect counts as its own status. The wait lasts `timeout`, which is 30 seconds by default, or `deploy_timeout` when that is shorter. It never runs past the deploy deadline. A ready role prints `role web: ready: GET /healthz answered 200 on the network`.

A role that is not ready fails the deploy before the switch, and the previous version is restored as for any other rollout failure: an update ends `rolled_back`, a first deploy `failed`. The reason says why:

- `role web: not ready: HTTP 503, want 200`: the role answered with another status.
- `role web: not ready: port 8080 did not answer HTTP`: nothing answered on the port.
- `role web: readiness could not be checked on the network`: the helper could not run. A check that cannot run never counts as ready. When the agent's server is drained or paused and no helper runs there yet, the deploy or rollback is refused before any change instead, and the refusal names the server.

The plan and the dry run list the check, such as `role web: readiness GET /healthz wants 200 within 30s`. Plans and events show the path, so it must not hold a secret. See [Manifest keys](#manifest-keys) for the release status of `readiness`.

To turn the network and outside checks off for an app, set `deploy.verify: false`. It does not turn off role `readiness`, the preflight checks of published Compose services or the readiness hold for Compose deploys that run `up`.

#### Flags of `deploy`

| Flag | Meaning |
| --- | --- |
| `--version <ref>` | Image apps only. A tag, a digest (`sha256:...`) or a full reference. Required for image apps, refused for Compose apps. On a protected environment a human admin may give a tag. After checkout is frozen the CLI resolves that protected mutable tag before admission. Without an app, `--version <app>=<ref>` for each image app (repeatable), or a plain `<ref>` when the manifest has one image app. |
| `--commit <sha>` | The commit the manifest and the image come from. Recorded with the release. Default: `HEAD` of the manifest directory's git checkout, when there is one. |
| `--manifest-dir <dir>` | Where `kedgr.yml`, the overlay and the Compose files are. Defaults to manifest discovery. |
| `--dry-run` | Print the plan. Change nothing. |
| `--allow-recreate` | Allow recreating, removing or scaling down a `stateful` Compose app's containers. Needs an `admin` token. |
| `--adopt` | Take over a service or Compose project that already runs, instead of creating one. Needs an `admin` token. |
| `--replace-existing` | With managed ingress, take over a route or DNS record that Kedgr did not create. Needs an `admin` token. |
| `--request-id <id>` | A retry key: 1 to 128 letters, digits, `.`, `_` or `-`, starting with a letter or digit; any other value is refused with exit `2`. The CLI makes a random one. If every answer is lost, it prints the id; `kedgr follow <id>` then follows the operation it admitted instead of starting another. Passing the same id again also retries the same request safely. |
| `--json` | Print JSON. |

**When the answer is lost.** A change can reach the agent and still lose its answer, for example when the connection drops. The CLI then sends the same request again, at most twice, and the agent answers with the operation it already admitted instead of starting another. If every answer is lost, the CLI prints the connection error, then `request id: <id>` and how to follow it, and exits `1`; with `--json` the object gets a `request_id` member. Run `kedgr follow <id> -e <env>` with the same token to find that operation and follow it to its end. It admits nothing again, so it also recovers a promotion or a `deploy --diff`. Only a failure that may have come after the request reached the agent is resent: the connection closed or reset, or the answer timed out. A request that could not connect, or that failed before it was written, reached nothing: the CLI sends it once and prints only the connection error. A token that holds a line break or other control character is refused before any request is sent: the CLI prints `<VAR> holds a line break: remove it` (or `holds a control character`), or for a stored token `the token saved for <project>/<env> holds a line break: save it again with kedgr setup --new-token`.

#### Adopting an app that already runs

If a server already runs an app another tool deployed, Kedgr can take it over without recreating it. Name the Swarm service in the role (`service: <existing name>`), or for Compose set `project_name` to the name it already runs under. Then run `kedgr deploy <app> --adopt --dry-run`. Kedgr compares what runs with the manifest and prints the differences or a refusal before it changes anything. Adopt the least critical environment first.

An image service whose existing named volume differs from the manifest's scoped Docker name is refused: `adoption would change volume <name>; align the manifest first` (or `adoption would change a volume; align the manifest first` when the existing volume name is not a valid Docker identifier). For a mount `data:/data`, the scoped name is `<project>-<environment>_data`. Stop writes, back up the old volume with your existing backup tool, restore it into a new volume with the scoped name, and verify the data before deploying. To adopt the existing service, switch it to the scoped volume and confirm it is healthy first; alternatively, stop the old service and deploy a new one without the `service` override.

For a Swarm service, the first deploy replaces the service's settings with the ones the manifest describes. A setting the service has and the manifest does not produce, such as a user, an entrypoint, a hostname, a working directory or a placement constraint, is dropped, and the plan says so on one line each:

```
role web: user "1000" is not in the manifest; the first deploy drops it (set roles.web.user to keep it)
role web: hostname "handmade" is not in the manifest; the first deploy drops it
role web: env LEGACY_FLAG is not in the manifest; the first deploy drops it
```

Read these lines before you deploy. To keep a setting, put it in the manifest (`user`, `entrypoint` and `placement` are role keys). Environment variables are listed by name, never by value. The same is true of every later deploy: a change made by hand to a running service, such as `docker service update --user`, does not survive the next deploy. A `scale` before the first deploy keeps the running containers of an adopted Swarm service as they are and adds no Kedgr labels to them.

Kedgr cannot read the health of a container without its labels on a server other than the agent's. Until the labels are there, it uses Swarm's own state on those servers: a task that Swarm shows as running has passed the health check in the service's spec. A service that runs there therefore needs a health check in its own spec before it can be adopted.

On those servers, `ps` shows the health of such a container as unknown, `logs` leaves it out and `exec` cannot reach it. This lasts until the first deploy or restart of the app, and a `scale` does not change it. `kedgr restart` adds the labels without a new version, and it replaces the containers.

Both `--adopt --dry-run` and a failed `--adopt` operation print the reason when Kedgr refuses a Swarm service:

- **No health check** (`adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)`): adoption inspects the live service spec and deliberately ignores any `HEALTHCHECK` baked into the image. Declare `health` on the role in the manifest (or add a health check to the service spec).
- **Published ports** (`cannot adopt a service with published ports; remove its published ports before adopting`): remove published ports from the Swarm service before adopting, and expose the service through managed ingress instead.
- **Host or non-volume mounts** (`cannot adopt a service with host or non-volume mounts; use named Docker volumes instead`): switch the service to named Docker volumes before adopting.
- **Wrong or extra network** (`cannot adopt a service unless it is attached only to the environment overlay network`): attach the service only to the shared environment overlay network.
- **Unsupported runtime, isolation or container settings** (`cannot adopt a service with an unsupported runtime or container isolation`, `cannot adopt a service with unsafe or unsupported container settings`): remove added capabilities, privileges, secrets, configs, custom DNS, hosts, sysctls or non-default isolation/runtime.
- **Digest selector or running image** (`adoption selector must match the running digest`, `running image must be a pinned digest from the configured repository`, `roles run different image digests`): pass `--version sha256:<digest>` matching the running image's digest (even when Docker stored `<repo>:<tag>@sha256:<digest>`), and ensure every role runs the same pinned digest from the configured repository.
- **Global service** (`cannot adopt a global service; adopt a replicated service`): adoption takes over replicated Swarm services only; adopt a replicated service or deploy the workload fresh with `every_server: true`.
- **Scaled to zero** (`cannot adopt a service scaled to zero; scale it up before adopting`): scale the Swarm service up to at least one running, healthy replica before adopting.
- **Health not known** (`cannot tell whether the service is healthy on server <server>: it has no health check of its own; add one to the service`): the service runs on a server other than the agent's and its spec has no health check. Declaring `health` on the role is not enough there, because the running service does not have that check yet. Add one with `docker service update --health-cmd`.
- **Unhealthy service** (`adoption service is not healthy`): confirm every replica is running and healthy before adopting. A replica that still runs an older version of the service, as during an unfinished or paused update, does not count: let the update finish first.

The spec's [adoption checklist](spec-v1.md#adopting-an-existing-deployment) lists the steps.

#### If the deploy fails

Read [Step 6](#step-6-ship-a-new-version-of-the-api): `history` and `diagnostics` tell you why. The usual first-deploy causes are a missing secret (`workload secret unavailable`), a wrong registry credential (`registry credential unavailable for image host`), a missing shared network (`overlay network unavailable`), a health check command that is not in the image, and a role with neither its own `health` nor an image `HEALTHCHECK` (`role api/web has no health check; set health on the role or add a HEALTHCHECK to its image`).

---

### Step 5. Look at it

All of these are read-only, and work with a `read` token.

```bash
kedgr ps       -e prod
kedgr describe api -e prod
kedgr server list -e prod
```

`ps` lists the selected environment’s managed apps, including the ingress connector. `ps --all` includes other visible workloads. The App column shows the Kedgr app key for managed apps and the Docker name for unmanaged workloads. Docker name shows the service or Compose project; an image with multiple roles shows a service count, with each name in `describe`. The table also shows roles, running and desired replicas (for an image role or connector with `every_server: true`, shown as `2/2 (one per server)` or, when `per_server` is above 1, `4/4 (2 per server)`, where the desired count is Swarm's current desired count across matching servers), health, running images and backup ages. Older agents without ownership metadata show the full inventory. `describe <app>` shows one app in full: roles, tasks (including each running replica's `started_at` and, in text output, its `uptime`, computed with this machine's clock), the last deploys, the last job results, and what differs from the applied release, as the `drift` and `scaled` lines (see **Drift** in step 8). `describe` and `logs` accept an app key or a workload's reference name, such as `shop-prod-db` for a Compose project or `legacy-web` for an unmanaged Swarm service. For a managed image app such as `ingress`, use `ingress` even if the Docker name column shows `connector-svc`. If an app key and a reference name are the same, the bare name selects the managed app. Use `image:NAME`, `swarm:NAME` or `compose:NAME` to select a workload by kind and reference name when names collide.

For example, this table shows an image app named `web` scaled to zero:

<!-- kedgr-output: ps.golden -->
```text
App  Kind   Roles  Docker name        Replicas  Health  Running image  Backup age
web  image  main   demo-dev-web-main  0/0       -       -              -
```

When the replicas in the table run on more than one server, a Servers column after Replicas names the servers each app runs on:

<!-- kedgr-output: ps-servers.golden -->
```text
App  Kind   Roles  Docker name        Replicas  Servers            Health   Running image  Backup age
api  image  web    demo-dev-api-web   1/1       desktop            healthy  reg/api:v1     -
web  image  main   demo-dev-web-main  2/2       desktop, worker-1  healthy  reg/web:v1     -
```

In `ps --json` and `describe --json`, each replica has `server`, the name `server list` shows for the server that runs it. It is left out when no listed server runs the task, for example while Swarm has not placed it yet. Each replica also has `started_at`: when its running container started, in RFC 3339 UTC. It is left out when the container is not running or the agent could not inspect it. A Swarm replica also has `task_restarts`, the [ended earlier tasks](#server-and-docker-numbers) of its slot. A role running in Swarm global mode (`every_server: true`) also carries `every_server: true`, and `per_server` when `placement.per_server` is above 1.

Scripts that parsed the former `ps` key-value output can use `ps --json` for managed apps or `ps --all --json` for the former full scope. Other commands also accept `--json` for machine-readable output.

`server list` lists the servers of the Swarm cluster the agent runs in: each server's name, role, state, availability, node and address, how many of the selected environment's tasks run on it, and its labels. A service counts for the environment by its Kedgr labels, or because the environment has recorded it as its own, as it does when it adopts a service. The agent's own server shows `manager (agent)`. The agent's own server is always named by the agent's hostname. Any other server wants the first valid one of its `kedgr.server` label and its hostname, in that order: a label that is not a valid name falls through to the hostname. If neither is valid, if the wanted name is the agent's name, or if another server wants the same name (the agent's server included), the server is named by the first 12 characters of its node ID instead, or by its full node ID if those are taken too. A server that can get none of these names is not listed. `server list --json` prints the same rows as JSON objects with `name`, `role`, `agent`, `address`, `state`, `availability`, `tasks`, `labels` and `node`.

The node column says how the server's kedgr node answers the agent: `agent` for the agent's own server, which needs none; `current` when the node speaks the agent's protocol; `behind` when it speaks the protocol before it; `unregistered` when the server has no kedgr node; `unreachable` when the node does not answer; `refused` when it refuses the agent's node token; `mismatch` when it answers as another Swarm node; and `unsupported` when it speaks a protocol the agent does not support.

For example, this cluster has the agent's server and a drained worker whose node does not answer:

<!-- kedgr-output: server-list.golden -->
```text
Name      Role             State  Availability  Node         Address        Tasks  Labels
desktop   manager (agent)  ready  active        agent        172.21.112.66  3      -
worker-1  worker           down   drain         unreachable  10.0.0.5       0      kedgr.server=worker-1, zone=b
```

#### Drain, activate and remove a server

```bash
kedgr server drain api2 -e prod --timeout 10m
kedgr server activate api2 -e prod
kedgr server remove api2 -e prod
```

These commands act on the Swarm cluster over SSH to the manifest's `agent: true` server, where they run Kedgr's local helper as the `kedgr` user. Each accepts `--project`, `--manifest-dir`, `--dry-run` and `--json` (printing one JSON result object). `drain` also accepts `--timeout` (default `10m`).

- **`kedgr server drain NAME`** checks every hosted environment on that agent before changing the node. It refuses the agent's own server (`<name> is the agent's server`), any applied app with data on `NAME` (`app <project>/<env>/<app> has data on <name>`), any app removed without `--volumes` whose volumes were kept on `NAME` (`app <project>/<env>/<app> kept its data on <name>; remove its volumes or deploy it there first`), any applied app with data that names no server (`app <project>/<env>/<app> has data and names no server; set placement.server before draining a server`), and any role whose placement has no other ready, active server (`app <project>/<env>/<app> role <role>: no other ready, active server matches its placement`). Once the checks pass, it sets the node's availability to `drain` and waits up to `--timeout` until every moved task is confirmed ready elsewhere (`drained <name>; every moved task is ready elsewhere`). It waits for the services that carry Kedgr's labels and for those an environment has recorded as its own, such as an adopted service before its first deploy. While the containers of an adopted service have no Kedgr labels, Kedgr uses Swarm's own state for a replacement on a server other than the agent's: a running task has passed the service's own health check. Without such a check the drain cannot confirm that replacement and exits 1 naming the app; deploy or restart the app before you drain, which adds the labels. If a moved service is not confirmed ready in time (or a remote host faults during the wait), the command exits 1 with `drained <name>, but <project>/<env>/<app> role <role> is not confirmed ready elsewhere after <timeout>` (with the server fault appended after `; `) and leaves the node drained. On a drained or paused server, Docker lets no container that Swarm did not start join the environment's network, so until the server is active again Kedgr refuses, before any change, to deploy, roll back or restart a Compose app there that uses the network, or to run a `kedgr run`, job, hook, migration or `backup:` command there; what already runs keeps running.
- **`kedgr server activate NAME`** sets a drained node's availability back to `active` (`activated <name>`). If the node is not drained, it prints `<name> is not drained` and exits 0.
- **`kedgr server remove NAME`** removes a `down` or left node from Swarm and unregisters it from the agent (restarting `kedgr.service` once). It refuses the agent's own server, a ready node (`<name> is ready; drain it and stop it, or use setup --leave`), any applied app placed on `NAME` (`app <project>/<env>/<app> is placed on <name>; move it first`), any applied app with data that names no server, and any app whose kept volumes remain on `NAME` (`app <project>/<env>/<app> kept its data on <name>; remove its volumes or deploy it there first`). To remove a running server cleanly, drain it first, stop the server, and then run `kedgr server remove`.

#### Logs

```bash
kedgr logs api -e prod --follow
kedgr logs api -e prod --since 10m --grep 'ERROR|panic' --role web --tail 500
```

Each line is the time in UTC, the source and the message. The source is the role and the first 12 characters of the container's id, the ones `docker ps` shows, so you can tell replicas apart. A line from stderr is marked `[stderr]`:

```text
2026-11-17T02:07:50Z web.f77449eeec32 GET /version 200
2026-11-17T02:07:51Z web.f77449eeec32 [stderr] panic: something
```

`--json` prints the records as JSON instead. A line longer than 256 KiB is cut and ends with ` …[truncated]`; later lines still appear. The limit includes Docker's timestamp and its separating space. A Docker daemon error appears as a stderr record for its source; logs from other sources continue.

| Flag | Meaning |
| --- | --- |
| `--follow`, `-f` | Keep streaming new lines until you press Ctrl-C. |
| `--tail <n>` | Last `n` lines first. Default 100, at most 1000. |
| `--since <when>` | A duration (`10m`, `2h`) or an RFC 3339 time. |
| `--grep <regex>` | Only lines that match this regular expression. |
| `--role <name>` | Show logs for one image app role, Compose service, or Swarm service. |
| `--replica <id>` | Only one replica. Use the task id or the container id that `describe` shows, or a prefix of at least 6 characters of either, such as the 12 characters a log line shows. A prefix that matches more than one replica is refused: give more characters. |

Kedgr reads logs straight from Docker and stores none. A managed secret value is shown as `[REDACTED]`, also when the app wrote it with JSON or Go escapes. The first line read of a container's stdout or stderr can be the rest of a longer line, so its start is shown as `[REDACTED]` too when it matches at least the last 8 bytes of a secret. For history and search, send logs to a log backend from your apps.

#### Server and Docker numbers

```bash
kedgr stats -e prod                # one sample
kedgr stats -e prod --server api1  # one server's host and containers
kedgr stats -e prod --watch        # a live stream, Ctrl-C to stop
kedgr stats -e prod --since 5m     # the last 5 minutes (at most 1h)
kedgr df    -e prod
kedgr df    -e prod --server api1  # disk space and Docker usage on api1
```

`stats` shows CPU usage and temperature, the number of cores, uptime, memory, swap, load, network and disk I/O for the server, and CPU, memory against limit, block I/O and network I/O for each container. Servers without a CPU temperature sensor, including most virtual machines, show no temperature. The agent samples every 10 seconds and keeps the last hour in memory.

In text output, each container of a current sample also shows `uptime`, `health` and `restarts`, read from the app inventory. Uptime is computed with this machine's clock (a start time ahead of this clock shows `0s`). These values appear for replicas of the apps this environment manages, the same apps `ps` lists; any other container shows `-`, including a workload that only `ps --all` lists. Against an older agent without ownership metadata, they appear for every listed workload, as `ps` then lists everything. For a Compose replica, `restarts` is Docker's restart count of the container. Swarm does not restart a container: it replaces a failed task with a new one, whose own count is 0. So for a Swarm replica `restarts` counts the earlier tasks of its slot (for a role on every server, of its server) that Swarm still lists and that ended by themselves since the last deploy or restart that changed the service's tasks; tasks that Swarm stopped do not count. Swarm keeps few earlier tasks (5 per slot by default, counting the running one, set with `docker swarm update --task-history-limit`), so a count that reaches what Swarm keeps shows as `N+`, usually `4+`. A count without `+` can still be too low, for example after a scale down and up, because the stopped tasks take places in that history. It also shows `N+` if the agent cannot read that limit. A Swarm replica shows `-` against an agent that does not report the count. The detail view of `ui` and `describe` show Docker's count and, when above 0, the Swarm count as `task restarts 4+` and `task_restarts: 4+`. A replica with no health check shows `no check`. If the app inventory cannot be read, `stats` still prints the metrics with `-` in all three values and a note on standard error.

`--since` without `--watch` prints stored samples and leaves out `uptime`, `health` and `restarts`. When both `--watch` and `--since` are given, `--watch` wins and prints a live stream with the three values. `--json` prints the raw metrics samples without those three fields: a script can read `health`, `restart_count`, `task_restarts` and `started_at` from `ps --json` and match each replica's `container_id` to the sample's `id`. `restart_count` is Docker's count of the container. `task_restarts`, on Swarm replicas only, is the object `{"count": 4, "at_least": true}`; `at_least` is `true` when the text form shows `+`, and left out otherwise.

`df` shows disk space per mount and what Docker's images, containers, volumes and build cache use. Both commands accept `--server NAME` to read one server of the cluster (failing with `unknown server` when that name is not in the cluster) and include each mount's total and free inode counts as `inodes_total` and `inodes_free`, including zero values.

#### History

```bash
kedgr history api -e prod
```

`history` lists the app's releases newest first. Each row has an `id` (the release id you can roll back to), the digest, the commit and the time. A release deployed with `--version v1.0.2` also shows its `tag` (`tag: v1.0.2`), so you can tell which version it is without matching digests. A deploy by digest has no `tag` line, and a rollback shows the tag of the release it returns to. **Failed** deploys appear too, with their `operation_id`, `state` and a one-line `reason` such as `role web: container never became healthy (last check: exit 1)`. A release or a failed deploy from a checkout with local changes shows `(modified)` after its commit.

Each app keeps its newest `deploy.retain` release IDs (default 5) and its applied release if it falls outside that window. Deploys of the same digest count separately. Terminal operation journals have their own window of the same size. Only failures in that window appear in `history`. Operations without an app have an environment-wide window of 5. On an upgraded agent, a new operation completing for an app applies the limit to that app's existing history.

When a failed operation has no more detailed public cause, its reason names the step, for example `deploy failed before the rollout: image inspection`. For older failed records without a stored reason, history shows the public error category, or `operation failed` if that category cannot be shown. It cannot recover the step for those older records. Text and `--json` show the same reason.

Some operations belong to no app: `prune`, `destroy`, `restore --into`, and the steps of `kedgr migrate` that stop an environment (`park`), pull its images (`handoff_pull`) and, with `--cleanup`, remove the volumes it moved (`handoff_purge`). List them by leaving out the app:

```bash
kedgr history -e prod
```

The rows are newest first, at most 100, and have the fields of a failed deploy, with an empty `app`. Operations in every state are listed, also `succeeded` and `running`, because no release records them. Of the finished ones, the environment keeps the newest 5. A token with the `read` scope can list them. `--diff` needs an app.

To see what a release changed, compare it with another:

```bash
kedgr history api -e prod --diff <release id>
kedgr history api -e prod --diff <release id> <other release id>
```

The first form compares the release with the one before it. The app's first-ever release shows `new app`. The second form compares the two releases you choose, whichever is older. If either comparison needs an expired release, it reports `rollback release is outside retained history; choose a release from kedgr history`. The output uses the same lines as a dry run and shows no secret values. `--json` prints `{"changes": [{"area", "change"}]}`.

#### Wait for health

```bash
kedgr wait api --healthy -e prod --timeout 5m
```

It blocks until the app (or one `--role`) is healthy, or the timeout passes. The default is 2 minutes, the most is 10. Exit `0` means healthy. A role scaled to 0 counts as ready once no task remains active. A paused update or paused rollback is refused immediately with `service update did not complete`. CI uses it after a restart or a scale.

#### Who did what

```bash
kedgr audit -e prod
```

`audit` prints the last 100 entries: time, who (the token's name and the caller's address), the action, and the outcome. Scheduled jobs and backups appear with themselves as the caller (`job:cleanup`, `backup:main-db`).

#### Other reads

| Command | Shows |
| --- | --- |
| `kedgr checks` | The stored state of the selected environment's probes and conditions, and since when. |
| `kedgr jobs` | Every scheduled or on-demand job and its last run. |
| `kedgr lock status` | Whether the deploy lock is held, by whom and why, and, for a deploy of every app, its progress. |
| `kedgr backup list` | The backups in object storage. |
| `kedgr ingress status` | The tunnel, its connectors, hostnames and DNS records. |
| `kedgr approvals` | Changes waiting for a person. |
| `kedgr authorization deploy` | What the agent would decide for a deploy by this token (see "Ask before you deploy"). |
| `kedgr agent-info` | Environment, host, protected flag and version. |
| `kedgr checks --cluster` | Stored host checks for the server that hosts the selected environment. |
| `kedgr doctor` | Live diagnosis of the agent, server and selected environment. |

To accept the server's current public TCP bindings, first review them with `kedgr doctor -e prod` and `kedgr checks --cluster -e prod`. Check your firewall and Docker publications yourself. Then run:

```bash
kedgr checks accept public_ports -e prod
```

<!-- kedgr-output: checks-accept.golden -->
```text
accepted public ports on server vps-12345:
  2377 Swarm management on ::
  6501 on 0.0.0.0
  7946 Swarm gossip on ::
```

Run `kedgr doctor -e prod` again to verify the live result. Acceptance wakes the server monitor; `kedgr checks --cluster -e prod` shows its stored result after evaluation. Accepted bindings are included in the complete check detail with ` (accepted)` and do not warn. A delivered warning recovers through the ordinary monitor path when no unaccepted warning binding remains and both sources can be read.

The command needs a person's `admin` token for the selected environment. Every agent token is refused, even on an unprotected environment, without an approval. Use `--project PROJECT` and `--config FILE` to select the same agent as `checks --cluster`; `--json` returns `server` and the full `accepted` array. The server is the control agent's own server. Acceptance applies to every environment that agent hosts, and another agent keeps its own set. It grants no access to server alert credentials.

Each call takes a fresh reading and replaces the entire accepted set. Repeating it with unchanged bindings gives the same result. A complete empty reading clears it and prints `no public ports on server vps-12345; accepted set cleared` for the example server. If the server's sockets or Docker cannot be read, or Docker lists a published port without a usable protocol or address, the command fails with `cannot read all public ports; acceptance unchanged` and the accepted set stays as it was. There is no individual-port selection or dry run. An older agent without this endpoint is refused with `this agent does not support accepting public ports; upgrade it with kedgr setup`.

Acceptance changes monitoring only. It never checks or changes UFW, proves outside reachability, or changes Docker's publications.

---

### Step 6. Ship a new version of the API

This is the daily loop. CI builds the image, pushes it, and deploys a digest. At a terminal a human admin can list tags, deploy one with confirmation, or promote what another environment already runs.

```bash
kedgr versions api -e prod
kedgr deploy api -e prod --version 1.4.3
kedgr promote api --from dev -e prod
```

`promote` reads the same project's applied source release with the source token. That applied pointer can name a verified release even when a later source operation ended differently. It shows the release id and full digest, captures destination checkout identity the same way a protected tag deploy does, and after confirmation submits an ordinary destination deploy of that snapshot. Admission matches the destination's applied release id observed at preview. Each environment keeps its own URL, token and store. A later move of the source tag cannot retarget it. An incompatible repository, a Compose app, a missing source, an equal destination digest or a stale destination preview admits nothing. `--dry-run` and `--dry-run --json` preview without admission. Scripts can take the image from that JSON and deploy the digest under normal CI semantics.

#### A token for CI

CI needs a `deploy` token for `prod`. It can deploy, roll back and restart, but it cannot touch secrets, run `exec` or `run`, restore backups or approve anything.

Make it from your laptop, with your `admin` token. There is no shell on the server and no restart:

```bash
kedgr token create ci -e prod --scope deploy --expires 90d
```

```text
token ci (deploy, expires 2027-02-16), shown once, store it now: bty.<project>.prod.<64 hex characters>
```

- The token is the secret. It is printed once. Put it in your CI's secret store. The agent keeps only its digest, in its state, so a [state snapshot](#step-15-rebuild-a-server) carries it too.
- The token works at once. A token that is revoked or has expired is refused at its next request.
- `NAME` is a label shown in the audit log and in the list (letters, digits, `.`, `-`, `_`). It is unique in the environment.
- `--scope` is `read`, `deploy` or `admin` (default `read`). `--agent` marks an AI agent's token (step 11).
- `--expires` is optional: `90d` (days), `36h` (any Go duration) or a date such as `2027-02-16`, which is the start of that day in UTC. Without it the token never expires. A check named `token:<name>` warns 14 days before the expiry, so you can make a new token first. `--dry-run` shows what would be made and makes nothing. With `--json` the answer holds the token in its `token` field, for a script to read.

See who has access, and revoke a token you no longer want:

```bash
kedgr token list -e prod
kedgr token revoke ci -e prod
```

```text
NAME    SCOPE   AGENT  ORIGIN  CREATED     EXPIRES     LAST USED
admin   admin   no     config  -           never       2m ago
ci      deploy  no     api     2026-11-18  2027-02-16  1h ago
```

`ORIGIN` says where the token is defined. `api` tokens are the ones `kedgr token create` made. `config` tokens are in `/etc/kedgr/agent.json`: the first `admin` token that setup wrote. A `config` token cannot be revoked through the API; the agent says which file to edit. `LAST USED` is kept to the minute.

Rules that keep access safe:

- `create` and `revoke` need an `admin` token that is **not** an agent token. An agent token is refused at once, on any environment, and its request is never held for approval. `list` needs `admin`; an agent's admin token may list.
- Revoking the last `admin` token is refused. If every admin token is lost, `kedgr setup --new-token` is the way back.
- The audit log records `token_create:<name>` and `token_revoke:<name>` with the name of the token that asked.

`kedgr agent token` still exists. It makes a token offline and prints the object for the `tokens` list of `agent.json`, for a token you want written there by hand.

#### The CI script

`examples/ci/deploy.sh` is the deploy step. It checks that `IMAGE_DIGEST` is a `sha256:` digest, validates the manifest, and deploys:

```sh
commit=$(git rev-parse --verify HEAD)
"$KEDGR_BIN" config validate -e "$KEDGR_ENV" --manifest-dir "$PWD"
"$KEDGR_BIN" deploy "$APP" -e "$KEDGR_ENV" --config "$KEDGR_CONFIG" \
  --manifest-dir "$PWD" --version "$IMAGE_DIGEST" --commit "$commit"
```

A clean CI checkout needs no `--commit`: without one, the deploy records `HEAD` of the checkout, which the script passes anyway. If the checkout has local changes to the manifest or the app's Compose file (a generated file, say), the release is recorded as modified, and a protected environment refuses the deploy.

Its inputs are environment variables: `KEDGR_ENV` (`prod`), `KEDGR_CONFIG` (a CLI configuration file), `IMAGE_DIGEST`, `KEDGR_TOKEN`, and optionally `APP` (default `api`) and `KEDGR_BIN`. The script still passes `-e "$KEDGR_ENV"`; the CLI now reads the same variable when `-e` is omitted, so a shell that exports `KEDGR_ENV` can drop the flag. The CLI configuration in CI names the variable that holds the token:

```json
{ "projects": { "todo": { "environments": { "prod": { "url": "http://192.168.50.5:7710", "token_env": "KEDGR_TOKEN" } } } } }
```

The command waits for the result and exits non-zero if the deploy fails or rolls back. Steps after it, such as tagging a release, run only after a deploy that succeeded.

The agent is on a private network and a CI runner usually is not. The deploy job has to join the private network for its length, for example as a short-lived tagged node (with Tailscale, its official GitHub Action does this). Give that node access to the agent's port and nothing else, with a separate network credential per environment. The Kedgr token is still required: reaching the agent grants nothing by itself. In outline:

```yaml
# .github/workflows/deploy.yml (an outline, not run here)
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # 1. Build and push ghcr.io/acme/todo-api; keep the digest it prints.
      # 2. Join the private network (for example with the Tailscale GitHub Action).
      # 3. Install the kedgr binary on the runner.
      - run: sh examples/ci/deploy.sh
        env:
          KEDGR_ENV: prod
          KEDGR_CONFIG: ci-config.json
          IMAGE_DIGEST: ${{ steps.build.outputs.digest }}
          KEDGR_TOKEN: ${{ secrets.KEDGR_PROD_DEPLOY_TOKEN }}
```

CI deploys **only the API**, on every push. The database and the cache change rarely, and you deploy them by hand (step 13).

#### Migrations

Migrations run as their own deploy step, **not** when your app starts. An app that migrates at startup can leave the schema ahead of the running code after a failed deploy, with no defined way back.

One rule makes a failed deploy safe: **every migration must work with the previous version of the app.** A rolling deploy already runs old and new versions against the same database for a moment, so this is needed anyway. Then a failed deploy needs no schema rollback: the old version keeps running on the new schema. Add columns and tables in one release, and remove or rename them in a later one.

Kedgr does not know your migration tool. You give it three commands, which run in one-off containers of the image, with the app's environment:

| Command | What it does | Runs from |
| --- | --- | --- |
| `version` | Prints one line that identifies the schema state, such as the last migration's name. Kedgr stores it and never interprets it. | the new image |
| `apply` | Brings the schema to the latest state the image knows. | the new image |
| `revert` | Brings the schema back to the state passed as `{target}`. Optional. | the image you roll back **from** |

During a deploy: the pre-deploy hooks run, then `version` (the state before), then `apply`, then `version` (the state after). If `apply` fails, the deploy stops and the old version keeps running. If `apply` works but the new version fails its health check, the image rolls back and the schema stays where it is. `timeout` (default `5m`) limits each command. `retries` re-runs a failed `apply` only. Retry only a migration that is safe to run again.

The deploy says which command it is running, such as `running schema version command` or `running migration apply`. Each command is a second copy of your app with its production settings. Kedgr removes the `version` container once it has stored the version, or the log of its failure; after a timeout, the agent's recovery stops and removes it within seconds. The `apply`, `revert` and hook containers stay until [`kedgr prune`](#prune). So does a `version` container that exited 0 without printing a valid version: read what it printed with `docker logs` on the server, where `docker ps -a --filter label=kedgr.oneoff` lists it. A `version` container whose log Kedgr could not store stays too.

To undo a schema on purpose, with an `admin` token:

```bash
kedgr rollback api -e prod --revert-schema
```

It runs `revert` with `{target}` set to the state recorded before the failed deploy. It is never automatic, because reverting a migration can delete data.

#### Hooks

`run` hooks are one-off commands in a container of the new image with the app's environment. `backup` hooks run a named volume backup and wait. In the todo app:

- The prod overlay has `pre_deploy: - backup: main-db`: a fresh database dump is taken and uploaded before every API deploy. If it fails, the deploy stops before the migrations, and the old version keeps serving. (A backup whose app has no release yet, as on a first deploy, is skipped.)
- The base manifest has a `post_deploy` `run` hook that warms the cache, with `timeout: 2m` and `retries: 2`. A failure there is reported but does not undo the deploy.

`backup:` steps take neither `timeout` nor `retries`.

#### The deploy lock

A deploy takes the environment's lock automatically. You can also take it by hand to freeze deploys, for example during a database maintenance window:

```bash
kedgr lock acquire -m "postgres maintenance until 14:00" -e prod
kedgr lock status -e prod
kedgr lock release -e prod
```

`acquire` needs `-m` (a message). While the lock is held, every deploy, from CI or an AI agent, is refused with the holder and the message. `lock status` is a read; `acquire` and `release` need a `deploy` token.

`deploy` with no app holds one lock for the whole run, from its first app to its end, so no other deploy starts between two of its apps. `lock status` shows the run's progress, such as `run: deploy of 3 apps, 1 done`, and a deploy refused by the run says `deploy lock held by ci: deploy (deploy of 3 apps, 1 done)`. A dry run takes no lock. An older agent, which has no run leases, locks each app on its own.

- Between two apps, a run's lock is an idle run lease. It ends one minute after the run's last operation ended, when no new app starts. So if the CLI dies in the middle of a run, the lock frees itself a minute after the last app's operation ends.
- An operation that needs recovery keeps the lock until `kedgr recovery resolve`.
- If a run ends with `the deploy lock of this run could not be released; check it with kedgr lock status`, the run's lock may still be held. `kedgr lock status` shows whether it is and why.
- `lock release` ends a manual lock. Only an `admin` token's `lock release` also ends another run's idle lock; with a `deploy` token it is refused.

Use `--lock-wait 2m` on `deploy`, `rollback`, `restart`, `scale`, `ingress apply`, `remove`, or `restore` to wait for an operation or a deploy run holding the lock. The CLI follows that operation, or reads the lock again every second while a run is between two apps, and retries until admitted or the duration expires. A manual lock still refuses immediately. With `deploy` and no app, the wait is for the run's lock before its first app; a wait also covers the gap between two apps of another run. `--json` suppresses the waiting line.

If the agent crashes in the middle of an operation, the lock stays and the operation goes to `recovery_required`. The agent tries to finish it by itself at start. If it cannot, look first, then resolve it:

```bash
kedgr recovery resolve <operation id> -m "checked: nothing half-done" --dry-run -e prod
kedgr recovery resolve <operation id> -m "checked: nothing half-done" -e prod
```

`recovery resolve` needs an `admin` token. It ends the operation as failed and releases the lock; `--dry-run` shows the journaled steps first.

#### Cancel a running operation

A deploy with a slow pre-deploy command, or a new version that will never become healthy, holds the lock until its own time limit. `cancel` stops it sooner, while it can still be undone cleanly:

```bash
kedgr cancel <operation id> -e prod --dry-run
kedgr cancel <operation id> -e prod
```

The operation id of the one that holds the lock is in `kedgr lock status`. `cancel` needs a `deploy` token. It waits until the operation has ended, and prints how: `operation <id> ended: rolled_back (cancelled by ci)`. `--dry-run` says whether the cancel would be accepted, and if not why, and changes nothing.

| Where a deploy is | What a cancel does |
| --- | --- |
| Checking, pulling the image | Stops. Nothing was changed. The deploy ends `failed`. |
| Running a pre-deploy command | Stops the command's container, then stops. The deploy ends `failed`. |
| Running a migration | Refused: `a migration is running`. The schema may be half changed. Try again when the migration is over. |
| Waiting for the new version to become healthy | Puts the previous version back, as a failed rollout does. The deploy ends `rolled_back`. A migration that already ran stays applied. |
| Rolling back a connector between fixed replicas and `every_server`, after replacement begins | Refused: `the connector is being replaced`. The old service is being removed and recreated. |
| After traffic switched (publishing routes, post-deploy commands) | Refused: `the deploy already switched traffic`. The deploy is done in every way that matters. |

Every operation has one **point of no return**. Before it, a cancel wins; after it, the cancel is refused with the reason, and nothing changes. Kedgr records the point with the operation, so the answer never depends on timing: if a cancel and the point meet, one of them comes first and the other sees it.

- The operation ends as `failed` or `rolled_back`, with the reason `cancelled by <token name>`, and the lock is released. A cancelled deploy is alerted like a failed one.
- A Compose deploy can be cancelled until it starts changing the project (before `compose up`). Compose cannot take a change back, so after that the cancel is refused with `the Compose project is being changed`.
- `run` can be cancelled at any time before it ends: its container is stopped and removed, and the output so far is kept.
- `restore`, `remove`, `destroy`, `exec`, `restart`, `scale`, `prune` and `ingress apply` cannot be cancelled, and `rollback --revert-schema` is refused as a migration. The answer says so: `a restore cannot be cancelled`.
- On a protected environment, an AI agent's cancel is held until a person approves it, like any change, and the plan says whether it would be accepted. The cancel is audited as `cancel:<operation id>`, with the outcome `accepted` or `refused`.

A run of a job is not an operation, and a job has one run at a time, so `kedgr job cancel <name> -e prod` names it. It stops the job's container and records the run as failed with `cancelled by <token name>`; `kedgr job logs <name>` shows the last lines it wrote. The command of a Compose app's job runs as an exec, which Docker cannot stop, so the cancel only ends the wait there, as a time limit does. The run has then ended, so a second cancel says `job is not running`, but until the command ends `kedgr job run` is refused with `job is already running`. `job cancel` is for jobs only: a backup that takes the output of a command, and `restore --exec`, cannot be cancelled.

#### When a deploy fails

A new version can fail for reasons only its own output explains: a missing setting, a migration that did not apply, a health check that never passed. With uptime health, Swarm can stop the previous task when the replacement starts, before the uptime threshold passes. When an update fails and Kedgr reports `rolled_back`, it has restored the previous release and verified its workers. A service that never got the update was not changed, so Kedgr does not check its workers again. Kedgr keeps the evidence before cleaning up.

1. The deploy command prints a one-line reason and where to look:

   ```text
   ...
   state: rolled_back
   reason: role web: task exited with code 1 (gave up after 3 failed starts)
   diagnostics: kedgr diagnostics <operation id> -e prod --project <project>
   ```

   The count is `start_attempts` (3 by default). Other reasons read `role web: container never became healthy (last check: exit 1)`, `pre-deploy command 1 exited with code 3`, `migration apply exited with code 2 (after 3 attempts)` and `pre-deploy backup main-db failed: upload failed`. A reason never carries the app's output, so it is safe in history.

2. `history` shows the same reason next to the failed operation.

3. `diagnostics` shows the reason and any evidence:

   ```bash
   kedgr diagnostics <operation id> -e prod
   kedgr diagnostics <operation id> -e prod --json
   ```

   A failed operation without evidence still answers with its operation ID and reason and exits `0`; `--json` includes `"diagnostics": []`. This can happen when it failed before a container started, or its evidence expired. An unknown operation, or a successful operation without evidence, still answers HTTP 404 and the command exits `1`.

   For a failed `docker compose up`, look for `compose up` in the diagnostics to see the last lines of stderr with secrets redacted.

   Kedgr skips tasks that are ready when it captures diagnostics and keeps evidence of exited tasks. For each role of the new version, diagnostics show the newest tasks with evidence (at most 5 per role), including Swarm state and error, exit code, whether the container was killed for lack of memory, the health state and the last five health-check results, and the last 200 lines of its output. A failed hook or migration leaves the same for its container. Secret values are replaced by `[redacted]`. The evidence of the newest 50 operations is kept, at most 1 MiB each. It needs a `deploy` token, not `read`, because application output can hold personal data.

   If a container or its logs cannot be read, the diagnostic's error text includes a capture note. Docker 404 responses show as `container not found`. Read deadlines show as `container inspect timed out` or `logs timed out`. Other read errors show as `container unavailable` or `logs unavailable`.

   After an operation journal expires, its ID still answers status with a compact terminal record. Audit entries and request replay protection survive. Detailed steps and command output can expire with the journal. Diagnostics have their own limit, and an approved `exec` or `run` keeps its output while the approval result is available.

#### Roll back

```bash
kedgr rollback api -e prod --dry-run
kedgr rollback api -e prod
kedgr rollback api -e prod --to <release id>
```

`rollback` redeploys the previous digest with its saved manifest. Use a release ID from `history` with `--to`. With `retain: 1`, there is no previous release for an ordinary rollback. If the requested or previous release has expired, the command exits unsuccessfully with `rollback release is outside retained history; choose a release from kedgr history` and leaves the app running its current release. **Secrets stay at their current values.** Prune keeps the images of retained releases for apps that are still applied.

A rollback takes back the app, with its jobs, its backups and its service probes, and nothing else. The environment's settings (the alerts, the peers, the other probes, the destinations, telemetry and the rest, see [Apply environment settings](#apply-environment-settings)) stay as the last deploy or `apply` left them, and so does every other app.

`--revert-schema` also reverts the database (see above). Rollback takes the lock like a deploy and exits non-zero if it does not finish healthy.

Rollback works for Compose apps too: it redeploys the Compose file stored with the earlier release. If that would recreate a `stateful` app's service, it needs `--allow-recreate` and an `admin` token, like a deploy does.

#### Apply environment settings

Some settings belong to the environment, not to an app: `registries`, `destinations`, `state_backup`, `telemetry`, `peers`, `alerts`, and the probes that name no app. A deploy of any app applies them from its manifest. To change one without deploying an app, run:

```bash
kedgr apply -e prod --dry-run
kedgr apply -e prod
```

```text
changed the environment settings:
  probes: + public-site
  alerts: changed
```

`apply` reads the manifest in the selected directory and stores its environment settings. It deploys nothing and records no release, and the agent starts using the new settings within a minute. The dry run prints what would change in the same lines, and `no changes` when the settings are already what the manifest says. A secret shows by name, never by value. `--json` prints `{"changes": [...]}`.

What an app owns is not applied: its own `apps` entry, the `jobs` and `backups` that name it, and the probes whose `service` is that app change with its next deploy. A rollback of an app does not change the environment's settings, and it takes back only that app's own part.

`apply` needs the `deploy` scope and is refused while the deploy lock is held. On a protected environment an agent token's `apply` is held for approval like any change.

The project of a hosted environment is fixed when setup creates it. When the CLI has resolved a target and that project's name differs from the manifest, `deploy` and `apply` stop before they send anything, with `the manifest in <dir> is for project <have>, not <want>`. If `--project` names a project/environment that is not in the CLI configuration, resolution fails first with `no environment <env> for project <project> in the CLI configuration`. Without `--project`, the manifest selects the project. An overlay cannot set `project`. To run another project, set up another hosted environment.

#### Restart and scale

```bash
kedgr restart api -e prod
kedgr restart api -e prod --role web
kedgr scale api  -e prod --replicas 3 --role web
kedgr scale api -e prod --replicas 0 --role web
kedgr scale api -e prod --role web --current-replicas 2 --replicas 3
```

- `restart` restarts the tasks of an image app, one role at a time (pass `--role` when the app has several). It restarts a Compose app's containers without recreating them (`--role` does not apply to a Compose app).
- If a new container of a role with a Docker health check does not become healthy during a `restart`, the containers that are not replaced yet keep running while Swarm tries again. With `stop-first`, the container being replaced has already stopped. The restart goes on once a new container is healthy. If none becomes healthy in time (2 minutes plus one `deploy_timeout` for each replica), the restart ends as `recovery_required`, and Kedgr puts the previous state back by itself. With `health.uptime`, Swarm goes on after a failed start, so a failing restart can stop every old container. The same holds for an adopted service with its own update settings, until its next deploy. On a service without update settings, which an adopted one can be, the first failed start ends the restart.
- A `restart` of a role at zero is refused. Scale it up first, or deploy.
- `scale` changes only the replica count: replicas that already run keep running, scaling up adds replicas, and scaling down stops the surplus (Swarm picks which ones stop). It needs `--replicas`, which can be 0 or more, and works only on image apps. The command returns once Swarm's managers report the removed replicas stopped; a replica on a server the cluster has lost or removed may still run there. `--replicas 0` stops the role, and `scale --replicas N` or a `deploy` brings it back (one kind of adopted service needs the `deploy`, see below). A `deploy` applies the manifest's `replicas`, so the manifest stays the source of truth: change it too if the count should change for good. While a role is at zero, its health checks keep running and fail like any outage, and its alerts are not muted. `ps` shows it at 0 running and 0 desired, and `wait` succeeds at once.
- `--current-replicas N` (0 to 1000) makes a `scale` depend on the count it was prepared for. A CI job that saw two replicas passes `--current-replicas 2`, so it cannot undo a count that an operator chose in the meantime. The agent compares `N` with the replica count the service is configured for, not with how many replicas run or are healthy. If they differ, the scale is refused with `role web has 6 replicas, not 2; nothing was changed`. The dry run is refused with the same message. The agent checks again each time it reads the service before the update, also after it waited for an earlier update to end. A scale held for approval keeps its `N` and is checked again when a person approves it. An agent that does not know the option refuses the request with `invalid request` and scales nothing: upgrade it with `kedgr setup`.
- A `restart` or `scale` that ends before it changes the service, for example because Docker could not read the service, ends as `failed` and releases the deploy lock; there is nothing to recover. When a role runs as several services (`placement.per_server` above 1), the services restarted before the failure stay restarted.
- A `scale` of an adopted service before its first deploy or restart also keeps the running containers, and the replicas it adds have the same labels as they do. A service that another tool made has no Kedgr labels on its containers. On a server other than the agent's, `ps` therefore does not know their health, `logs` leaves them out and `exec` cannot reach them, as before the scale. `kedgr restart` adds the labels and replaces the containers.
- In a cluster of several servers, Kedgr cannot scale a service whose containers have no Kedgr labels to one or more replicas unless the service has a health check of its own. A check that only the image has does not count, because Swarm may start a replica on a server where Kedgr cannot read it. The scale is refused before any change with `Kedgr cannot read the health of this service's containers on other servers until they carry its labels; run kedgr restart first, which replaces them, or deploy the app if the role is stopped`. Scaling it to zero works, and then only a `deploy` brings it back, because a `restart` of a role at zero is refused. `health.uptime` in the manifest lifts the refusal only if the service already turns Docker's health check off (`--no-healthcheck`). Otherwise the uptime rule starts only with the first deploy.
- A `scale` is refused with `the service's last update is paused; deploy or restart the app before scaling` (or `the service's last rollback is paused; deploy or restart the app before scaling`) when a Swarm update of the service was left paused. A `deploy` or `restart` replaces the tasks and clears that state. An adopted service that Kedgr has neither deployed nor restarted since the adoption needs `kedgr restart`, because a `deploy` refuses it while it is paused. Only an update made by hand leaves such a service paused, and the restart keeps what that update changed. `scale --dry-run` is refused with the same message. While an update of the service is still in progress, a `scale` waits for it to end, and the dry run says so in `notes`.
- On an image role with `every_server: true`, `scale` is refused with `the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server`. On a managed ingress connector with `every_server: true`, `scale ingress` is refused with `the connector runs on every matching server; change its placement instead`. `restart` still restarts either in place.

Both need a `deploy` token and accept `--dry-run`.

#### Run a command in a container

```bash
kedgr exec api -e prod -- /app/bin/migrate version
kedgr exec api -e prod --role web -- sh -c 'echo "$LOG_LEVEL"'
```

Everything after `--` is the command. `exec` runs it in a running container, prints its output, and exits non-zero when the command did. It needs an **`admin`** token. On a protected environment, an AI agent's `exec` is held like any other change.

For a Compose app, name the service with `--service`. The command runs in one of that service's running containers. An app with one service does not need the name. A Compose app with a database, for example:

```bash
kedgr exec postgres -e prod --service postgres -- psql -U todo -d todo -c "select 1"
```

`--role` is for image apps, and `--service` is refused for them. `--dry-run` prints where the command would run, the Swarm service of the role or the Compose project and service, and runs nothing.

**An interactive command.** Add `-i` (`--interactive`) to connect standard input, so a prompt works from your laptop with no shell on the server: an application console, a database shell, a restore.

```bash
kedgr exec api -e prod -i -- /app/bin/console
kedgr exec postgres -e prod --service postgres -i -- psql -U todo -d todo
kedgr exec postgres -e prod --service postgres -i -- pg_restore -U todo -d todo --clean --if-exists --no-owner < latest.dump
```

- **With a terminal.** When your own standard input and standard output are both terminals, Kedgr gives the command a terminal too, puts yours in raw mode (and restores it when the command ends), and sends its size and every change of it. Ctrl-C and the other control keys reach the command.
- **Piped.** When either is not a terminal, there is no terminal: standard input streams to the command and ends when yours does, and the command's standard output and standard error arrive on yours, apart. `< latest.dump` and `| kedgr exec ... -i` are this case.
- **Exit code.** An `-i` command ends with the command's own exit code, so `exit 5` in the shell gives 5. (Without `-i`, `exec` exits 1 when the command failed.) If the agent cannot start the command, or the connection is lost, the message is on standard error and the exit code is 1.
- **Leaving.** The session ends when the command does. If your connection drops first, the session ends, but the command may keep running in the container, as it does with `docker exec`.
- **Not an operation.** A session takes no deploy lock and is not journaled, so it never blocks a deploy, and it can last as long as you need. It needs an **`admin`** token. The audit log records its start with the command, and its end with the exit code (`kedgr audit`); never what you typed or what it printed. The command is shortened to about 200 characters and managed secret values in it are replaced by `[redacted]`.
- **No approval.** A session cannot wait for a person, so on a protected environment an AI agent's token is refused one: `an interactive session cannot be held for approval; use a person's token`. On an unprotected environment an agent token with `admin` scope may open one. An agent has no interactive session through MCP.
- An agent holds at most 16 sessions at once; the 17th is refused with `too many interactive sessions`.
- `--dry-run` ignores `-i` and prints the plan of the command.

#### Run a one-off command

```bash
kedgr run api -e prod -- /app/bin/rake db:seed
kedgr run api -e prod --role worker --timeout 30m -- /app/bin/reindex
```

`exec` runs a command in a serving replica, so it shares that replica's memory. `run` is for a one-off task that should not: it starts a **new container** from the image of the app's applied release (by digest), runs the command in it, prints the output, and exits non-zero when the command did. It is what a `run:` hook or a migration does during a deploy, without a deploy around it.

The container gets the app's environment (`env.plain`, `env.secret` and `env.template`) and the `KEDGR_*` variables of the role, the shared overlay network, the role's `resources` limits (`cpu` and `memory`) and the role's named `volumes`. An app with several roles needs `--role`; an app with one does not. The output is redacted of managed secret values, as `exec`'s is, and is kept with the operation.

- `--timeout` is the time limit of the command, from `1s` to `24h`, `1h` by default. A command that runs past it is stopped and removed, and the run fails with `run timed out after <timeout>`.
- A run is an operation. It holds the environment's deploy lock while it runs, so no deploy starts under it, and it needs an **`admin`** token. On a protected environment, an AI agent's `run` is held until a person approves it, and the plan shows the command, the image digest and the role.
- The container is removed once its output is recorded, whatever the exit code. If the agent restarts in the middle of a run, recovery stops the container and `prune` removes what is left.
- `--dry-run` prints the image (digest) and role the command would run in, and runs nothing.
- `run` is for image apps. For a Compose app it is refused with `run is for image apps; use exec --service`.

**An interactive one-off.** `run -i` starts the same new container and connects standard input, with a terminal when yours is one, as `exec -i` does above:

```bash
kedgr run api -e prod -i -- /app/bin/rails console
kedgr run api -e prod --role worker -i -- sh
```

- A session is not an operation. It does not take the deploy lock, so a deploy can start while it is open, and it is not journaled. It needs an **`admin`** token, an agent token is refused on a protected environment, and the audit log records its start and end only ([see `exec -i`](#run-a-command-in-a-container)).
- With no `--timeout`, an interactive run has no time limit: it ends when the command does, or when you leave. With `--timeout`, a session past it is stopped and the run fails with `run timed out after <timeout>`.
- The CLI exits with the command's own exit code.
- When your connection drops, or the agent stops, the container is stopped and removed. So is it when the command ends. If the agent itself dies, the next agent removes the container at its start.
- The container is labelled `kedgr.session`, and not `kedgr.operation`, so `prune` and recovery do not touch it.

---

### Step 7. Put it on the internet

Without ingress the API is reachable only by name, from inside the Docker network. **Managed ingress** makes Kedgr own the whole path from a public hostname to the API, through a Cloudflare Tunnel: the tunnel, the connector that runs on the server, the hostname routes and the DNS records. It is optional, and it uses Cloudflare's API throughout.

Without it, publishing an app means creating a tunnel in a dashboard, copying a token command to the server, and pointing a hostname at a Docker service by hand. With it, the hostname is one line in the manifest.

#### What you need

- A Cloudflare account, with the domain (`example.com`) already in it. Kedgr finds the zone from the hostname and does not add domains.
- A Cloudflare **API token** with two permissions: *Cloudflare Tunnel: Write* on the account, and *DNS: Write* on the zones with your hostnames. An older token form calls Write "Edit". When you set the secret, Kedgr prints a link that opens Cloudflare's token form with both permissions filled in, in one permission policy. A policy has one resource scope, so keep the account permissions in a policy for the whole account, and put DNS in a second policy limited to those zones.
- The server must reach Cloudflare's API over HTTPS (outbound). The connector makes outbound connections to Cloudflare on port 7844, and publishes no port.

#### Configure it

In `kedgr.prod.yml`:

```yaml
ingress:
  cloudflare:
    account_id: 0123456789abcdef0123456789abcdef
    api_token_secret: CLOUDFLARE_API_TOKEN
    image: cloudflare/cloudflared:2026.11.0
    replicas: 1
    tunnel: todo-prod
    dns: true

apps:
  api:
    roles:
      web:
        hostnames:
          - todo.example.com
```

| Key | Meaning | Default |
| --- | --- | --- |
| `account_id` | The Cloudflare account that owns the tunnel. | the recorded account (see below) |
| `api_token_secret` | The name of the secret that holds the API token. | `CLOUDFLARE_API_TOKEN` |
| `image` | The connector image. It needs a tag or digest, and is pinned by digest at deploy like any image. | required |
| `replicas` | How many connectors. Two let an update start the new one before the old one stops. | `1` |
| `tunnel` | The tunnel's name in Cloudflare. | `<project>-<environment>` |
| `dns` | Whether Kedgr creates DNS records. | `true` |
| `placement` | Where the connectors run: `server`, `labels`, or `every_server` (with optional `labels`). `every_server: true` runs one connector on each matching server and replaces `replicas`. | any server |
| `hostnames` (on an image role) | Public hostnames that route to that role's `port`. The role needs a `port`. | none |
| `hostnames` (on a Compose app) | Need Kedgr v3.2.0-rc.1 or later on the CLI and agent. Entries with `hostname`, `service` and `port` route to a selected running container of that service. | none |

**Placing the connector.** `ingress.cloudflare.placement` controls which servers run the connector: `server` pins it to one named server, `labels` matches servers carrying all of those node labels, and `every_server: true` (with optional `labels`, replacing `replicas` and refusing `server`) deploys the connector in Swarm global mode so one connector runs on each eligible matching server. `kedgr ps` shows the running and desired count across matching servers (for example `2/2 (one per server)`, Swarm's current desired count). Because Swarm cannot switch a service between global and replicated mode in place, switching `ingress.cloudflare.placement` between `every_server: true` and a fixed replica count replaces the connector (removes the old service, waits for its tasks to stop, and creates the new one), which briefly interrupts the tunnel; the plan and dry run report `connector replaced: switching between every_server and a fixed replica count restarts it, so the tunnel is briefly down`. While `every_server: true` is active, `kedgr scale ingress` is refused with `the connector runs on every matching server; change its placement instead`.

**Leaving out the account and the secret name.** `account_id` and `api_token_secret` are optional. The secret name defaults to `CLOUDFLARE_API_TOKEN`, the name the commands below store, so an environment that uses another name keeps `api_token_secret` in the manifest.

Without `account_id`, the agent takes the account of the [managed credential](#managed-cloudflare-credentials) stored under the secret name, or else the account of applied ingress. `ingress apply` and its dry run refuse when neither record exists, and when the two disagree:

- `Cloudflare account unknown. Set ingress.cloudflare.account_id or run kedgr cloudflare connect.`
- `The managed Cloudflare credential and applied ingress use different accounts. Review kedgr cloudflare status and kedgr ingress status.`

`kedgr ingress apply --dry-run` shows the account as `account_id` and where it came from as `account_source`, which is `manifest`, `credential` or `applied_ingress`. For a held request, `kedgr approvals` prints `Cloudflare account <id> (<source>)`.

Set `account_id` when you enter a token by hand for a first apply, because nothing has recorded an account yet. Without it, Kedgr prints `not checked: the manifest omits ingress.cloudflare.account_id. For a first apply, set it or run kedgr cloudflare connect.` and stores the token. Once ingress is applied, Kedgr [checks](#what-kedgr-does-at-a-terminal) a typed replacement against the applied account.

Leaving out either field needs a CLI and agent of v3.4.0-rc.1 or later. Set [`min_version`](#the-top-of-kedgryml) to at least `3.4.0-rc.1`. v3.3.1 refuses a manifest that omits either field: its `ingress apply` prints `invalid Cloudflare ingress`, and its `config validate` names the line and key, as in `kedgr.yml:3:3: ingress.cloudflare.account_id: invalid Cloudflare ingress`.

Store the token, then apply:

```bash
kedgr secret set CLOUDFLARE_API_TOKEN -e prod
kedgr ingress apply -e prod --dry-run
kedgr ingress apply -e prod
kedgr ingress status -e prod
```

When you set the token, Kedgr prints a link to Cloudflare's form for an account-owned token, with both permissions filled in and the name `kedgr-<project>-<env>`, and reminds you to keep the account permissions in a policy for the whole account and to put DNS in a second policy limited to the zones with your hostnames. The form needs the Super Administrator role on the account; without that role, create a user token by hand with the same two permissions. With `account_id` in the manifest, or once ingress is applied, Kedgr checks before it stores the token that Cloudflare accepts it, that it can read tunnels in the account and, when `dns` is on, that it sees the zone of each hostname. That check and `ingress apply --dry-run` only read; missing write rights can be refused on the first required write during execution. To replace the token later, see [rotating a secret](#rotating-a-secret).

`ingress apply` creates or repairs the tunnel, deploys the connector, and reconciles routes and DNS records for deployed apps with the manifest. An app without an applied release contributes no routes. Run it once per environment, and again to change the connector's image, replicas or placement. It needs a `deploy` token. `ingress status` shows the tunnel's health as Cloudflare reports it, the connectors, and each hostname with its target and DNS record. For each connector role, `running` counts the replicas confirmed healthy. When a replica's health cannot be read, for example because its server is unreachable, the command still answers and `problems` lists `role <role>: the health of some connector replicas could not be checked`. Such a replica is not counted, but it may still be running.

**A Compose app that is down is skipped.** When a published service of a deployed Compose app has no running container on the shared network, `ingress apply` leaves that whole app as it is, with its routes, DNS records and Access protection, and applies the connector and the other apps. It exits 0, and the run and the dry run say `app <app> is skipped: service <service> has no running container on the shared network; its hostnames are not updated. Start it or deploy the app, then run kedgr ingress apply again`. An app whose applied release is not a Compose release, or is on another shared network, is skipped with `app <app> is skipped: its applied release does not match the manifest; its hostnames are not updated. Deploy the app, then run kedgr ingress apply again`. Manifest changes to a skipped app's hostnames wait for the next apply that can read its containers. When Docker or the app's server cannot be read, the apply fails instead.

After that, **a deploy keeps that app's routes in step**. Publication follows the image roles' rollout checks and any configured `readiness`, or the readiness hold for a Compose deploy that runs `up`. Compose `deploy --adopt` publishes after its checks, without `up` or the hold. Hostname reachability is checked afterwards when `deploy.verify` is on. Before changing the app, it checks that the API token works, each hostname's zone is in the account when DNS management is enabled, and no hostname is taken. Compose also checks the rendered service and shared-network attachment before `up`. If publication fails, the new version and its applied release stay, but the operation fails. Fix the cause and redeploy or run `ingress apply`.

**Deploying before `ingress apply`.** You can deploy an app with `hostnames` before managed ingress is applied, for example before Cloudflare is set up or when a pipeline applies ingress in its own step. For image and Compose apps alike, the deploy runs, records the release with its hostnames, publishes nothing, and warns that publication is held until managed ingress is applied. It exits 0, and `--dry-run` shows the warning under `notes`. A Compose preview also lists each hostname, its service and its predicted container target. Compose hostname preflight still runs before `up`. For each app with an applied release, the next `ingress apply` publishes the hostnames in the manifest it receives. Until then Kedgr has not published those hostname declarations.

#### What Kedgr creates

Access protection needs a CLI and agent of v3.2.0-rc.2 or later. Older
binaries refuse these keys. The following examples are complete manifests,
separate from the examples above.

<!-- access-example: image -->
```yaml
project: example
ingress:
  cloudflare:
    account_id: account-id
    api_token_secret: CF_API_TOKEN
    image: cloudflare/cloudflared:2026.11.0
    access:
      login: [onetimepin]
      session: 168h
      policies:
        family:
          emails: [a@example.com, b@example.com]
          email_domains: [example.org]
apps:
  app:
    kind: image
    image: registry.example.com/app
    roles:
      web:
        port: 8080
        hostnames: [app.example.com]
        access: family
```

An image role's policy protects all its hostnames. Compose selects a policy
per entry; this example deliberately leaves one hostname public:

<!-- access-example: compose -->
```yaml
project: example
ingress:
  cloudflare:
    account_id: account-id
    api_token_secret: CF_API_TOKEN
    image: cloudflare/cloudflared:2026.11.0
    access:
      login: [onetimepin]
      policies:
        family:
          emails: [a@example.com]
apps:
  app:
    kind: compose
    file: app.compose.yml
    hostnames:
      - hostname: app.example.com
        service: web
        port: 80
        access: family
      - hostname: public.example.com
        service: web
        port: 80
```

The Compose file must declare `web` on the environment's shared network as
described in Step 2. Omit `access` for public access. An empty reference,
an unknown policy or an image role with protection but no hostnames is invalid.
Each policy needs at least one email address or email domain. These lists
form a union: an address matching either is allowed. Use bare addresses and
domains, without display names, wildcards, URLs or an `@` domain prefix.
Domains ignore case; mailbox local parts retain case. Duplicates are refused.

`login` must be exactly `[onetimepin]`. Cloudflare's one-time PIN flow sends
an email code. Enable Zero Trust and configure a team domain first. Kedgr
reads that organization and finds or creates its OTP provider with empty
configuration. It never changes the organization or deletes the provider.
It creates a reusable allow policy on first use by a deployed protected
hostname, then a `self_hosted` application per hostname, with only that OTP
provider, automatic identity selection and the reusable policy attached.

`session` defaults to `168h`, with `0s` through `720h` inclusive accepted.
Use Go duration units, such as `1h30m`, not days. This sets each application's
session, without a policy duration override. The global login session covers
opening another protected app and can be shorter; Kedgr never changes it.
`ingress status` reads session data only while a protected intent exists.
Its top-level `access_session` and `global_session` describe the application
and global sessions; `global_session_shorter` appears only when true.
All three are empty and omitted from JSON with no protected intent.
`access_session` is one value for the whole environment. While an Access
application is recorded, a run changes it only to a session that one of the
applications has. Otherwise it stays as it was, or omitted when there was none.
A route includes `access` and `access_session` only when it has a recorded
Access application; public routes omit both.
Text output notes when the global login is shorter. Unavailable Cloudflare
data is reported as unavailable, not a guessed duration.

The API token additionally needs *Access: Apps and Policies: Write* and
*Access: Organizations, Identity Providers, and Groups: Write* on the account,
even with `dns: false`. Interactive `kedgr secret set CF_API_TOKEN -e <env>`
includes these permissions in its token-form link when Access is configured;
managed credentials provision them automatically through incremental consent
(see [Managed Cloudflare credentials](#managed-cloudflare-credentials)).
CLI and agent preflight use GET requests to check readability. They cannot
prove Write rights. A 401/403 while creating the identity provider or creating
or updating a policy or application stops Access preparation with a fixed
permission refusal before any tunnel configuration PUT or DNS mutation.
A refused cleanup delete during unprotection or removal leaves completed
rule and DNS changes in place. The application or policy stays recorded,
so the next run retries its deletion after the token is fixed.

Within a publication, Kedgr prepares all required Access resources before
writing tunnel configuration or DNS, including a mix of public and protected
hostnames. Each protected rule carries `originRequest.access` with
`required: true`, the team name and exactly the application's audience.
Unrelated rule fields survive. A failed Access preparation leaves the prior
routes and DNS intact; retry after fixing the cause. An unchanged Access
configuration requires no Access writes.

The publication boundary depends on the entry path:

| Entry path | When publication runs |
| --- | --- |
| Normal image deploy | After the verified release barrier, rollout checks and configured readiness checks. |
| Normal Compose deploy | After `up` and the readiness hold. Without a health check, this does not prove the service port answers. |
| Image or Compose `deploy --adopt` | After adoption checks and bindings, without an ordinary rollout or Compose readiness hold. |
| Deploy before ingress is applied | The release is recorded and a warning printed; no hostname is published. |
| `ingress apply` | Reconciles deployed apps from the supplied manifest and current targets, without redeploying the apps just to change Access. Protection intent survives restart independently of the app release. |
| `kedgr deploy` without an app | Deploys in dependency order, with each app's own publication boundary. There is no environment-wide atomic commit. |
| Held approval | Holding and re-planning write nothing, including no protection intent. Approved execution follows its underlying path. |
| Compose handoff start | Skips publication. Do not rely on handoff to reconcile Access. |
| Rollback | Reconciles the selected release's routes with current live policy membership. It never updates an existing policy. A missing policy uses the current settings definition. The session comes from stored environment ingress, falling back to current settings, then `168h`. |

Release field diffs show declared protection changes, such as a hostname
becoming public or changing policy. Dry-run and approval previews show those
changes plus takeover and re-login decisions from live planning.
Ingress, remove and destroy plans carry `notes` and an `access_digest`, used
to compare Access decisions. A held approval is refused
when its Access decisions change.

Removing an email, domain or live group include from a managed policy
revokes tokens for every application using it, including apps outside the
current deployment. Rebinding to a policy missing any previous include also
revokes that application's tokens. Preview lists the hostnames whose users
will log in again. Pure additions, reordering and unchanged membership cause
no revocation. There is no manifest syntax for defining groups.

If Cloudflare refuses one of those revocations, Kedgr still revokes the other
applications' tokens, and the run fails before it changes a tunnel rule or DNS
record. Kedgr records what it still has to revoke, even across an agent
restart. The next `kedgr ingress apply` or deploy that publishes a hostname
tries it again, even when the policy already matches, until Cloudflare accepts
it. Kedgr does not retry in the background, so until then people you removed
can keep the sessions they had. `kedgr ingress status` reports it:

```text
1 Access application has sessions still to revoke after an access policy change; run ingress apply
```

Previews and held approvals include these retries. Removing an app does not
wait for them. Deleting the application settles its revocation, whether Kedgr
deletes it because its hostname goes away or you delete it in the Cloudflare
dashboard. After a deletion in the dashboard, run `kedgr ingress apply`, which
also creates the application again if its hostname is still protected.

| Item | How |
| --- | --- |
| Tunnel | Found by name, or created as a remotely managed tunnel. |
| Connector | A Swarm service on the shared network, with the tunnel's token as a secret. It shows in `ps` as `ingress`, and `logs` and `restart` work on it. |
| Routes for image apps | One rule per hostname. The single-unit default target is `http://<project>-<environment>-<app>-<role>:<port>`. A single-unit role can keep an existing bound service name; multi-unit roles target the shared `http://<app>-<role>:<port>` alias instead. Swarm balances connections, not requests, across healthy replicas. The connector keeps its connections open and reuses them, so requests that come one after another keep reaching one replica. Requests that overlap open more connections, which reach the other replicas. Light traffic can therefore stay on one replica however many the role has, while concurrent traffic is spread over them. |
| Routes for Compose apps | One rule per hostname, targeting `http://<compose-project>-<service>-<n>:<port>` for the lowest-numbered running replica, or `http://<container_name>:<port>`. One selected container serves the hostname; Compose scaling does not load-balance it. |
| DNS | One proxied `CNAME` per hostname, pointing at the tunnel, unless `dns: false`. |

The name `ingress` is reserved: you cannot name an app that.

#### What Kedgr removes, and what it leaves alone

- **Kedgr only touches what it created.** It reads the tunnel's route document, changes its own rules, and writes it back with every other rule kept. It marks the DNS records it creates and never edits or deletes one without the mark.
- **A conflict stops the run.** If a hostname is already routed elsewhere, or its DNS name is used by a record Kedgr did not create, the run stops and reports it. `--replace-existing` takes it over (it needs an `admin` token). A route or record that already matches is **adopted** with no change. Kedgr remembers the old comment on an adopted record and puts it back when the route goes away.
- **Remove a hostname** from the manifest, and its owned route and DNS record are removed at the next `ingress apply` or deploy of that app. Adopted rules stay and adopted records regain their prior comments.
- **`remove` and `destroy` reconcile image and Compose routes.** They delete owned routes and DNS records before stopping the app, and release adopted ones. Unrelated manual rules and records stay. A matching manual rule or record is adopted only when its hostname is declared in the manifest; a conflicting one needs an explicit takeover.
- **An app dropped from the manifest keeps its routes** while it is still deployed. The plan says `app <name> is deployed but not in the manifest; run kedgr remove <name>`, and `doctor` lists it as `orphan_apps`.
- **Remove the `ingress` block** and `ingress apply` removes its routes and records and then deletes the connector. If Docker is unavailable, or the connector's service no longer carries Kedgr's labels, the run and the dry run fail with `ingress removal stopped before any change: Docker did not confirm the connector's services`, and the routes and records stay. A connector service that is already gone does not stop the removal. The tunnel stays; only `kedgr destroy --tunnel` deletes it (step 14).
- Edit managed hostnames in the manifest, **not** in the dashboard. A dashboard edit to a managed route is overwritten at the next apply, and the dry run shows it first.

#### Adopting a tunnel you already have

For Access, an exactly matching unmarked application and reusable policy
are adopted read-only. Later edits to an adopted policy conflict. A differing
unmarked application stops publication unless an admin uses
`--replace-existing`. Takeover updates the same application in place and
records it as owned, so later removal deletes it. An application covering
additional destinations cannot be taken over this way. Another environment's
mark always blocks replacement; unmarked reusable policies are never edited
or deleted.

When a hostname remains but loses `access`, Kedgr updates its rule before
deleting its owned Access application. A failed route update leaves the
application intact. An adopted application survives; the preview explains
whether it still protects the hostname. For a dropped hostname, `remove`,
`destroy` or removal of managed ingress, owned route and DNS work precedes
Access cleanup. Created and taken-over applications are deleted, followed
by unused owned policies. Adopted objects and the shared OTP provider survive.
Policies still used by retained or external applications survive, as do
routes for deployed apps omitted from the manifest and other environments'
resources. Failed cleanup remains recorded for retry even after routes are gone.

A tunnel rule Kedgr adopted stays when you drop its hostname, and it keeps the
Access guard Kedgr put on it. The connector then refuses requests to it,
because the application the guard names is deleted. Kedgr remembers that guard.
Declare the hostname again on the same tunnel and Kedgr replaces the guard if
the hostname is protected. If it is public, Kedgr removes only the guard, and
the preview says so:

```text
<hostname> becomes public; Kedgr removes the Access guard it left on the route
```

Neither needs `--replace-existing`. In the same way, the next run finishes a
repair that recreated a deleted application but could not update the tunnel.
A guard that matches neither that memory nor the hostname's current application
counts as yours. Examples are a guard for another team or audience, one with an
extra audience, and one an older version left on a rule it had already released.
Kedgr also does not remember the guard of an application it only adopted, so
that guard stays after a release. A protected hostname whose guard counts as
yours stops the run:

```text
route <hostname> has an Access guard Kedgr does not manage
```

A public one keeps the guard until you remove it in the Cloudflare dashboard.

Set `tunnel` to its name and run `kedgr ingress apply --dry-run`. Routes and records that already match the manifest are adopted as they are. Only a **remotely managed** tunnel (created in the dashboard and run with a token) can be adopted. A connector you started by hand keeps working beside Kedgr's. Remove it once `ingress status` shows at least one running replica of Kedgr's connector, `running` equal to `desired` and no problem about replicas that could not be checked, so traffic never drops.

To avoid granting DNS Write, create one wildcard record by hand that points at the tunnel, set `dns: false`, and Kedgr manages routes only.

For a zone using Cloudflare's full DNS setup, Universal SSL covers the zone apex and one level of subdomain, such as `dashboard.example.com`. A deeper name like `dashboard.dev.example.com` needs additional certificate coverage, such as an advanced certificate, which Kedgr does not order. The same certificate limits apply to image and Compose hostnames. Check [Cloudflare's hostname coverage rules](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/#hostname-coverage) for your zone's setup.

#### Signing in to Cloudflare

You can sign in to Cloudflare locally from the CLI to inspect accessible accounts and zones without a project checkout, manifest, `-e`, or agent configuration:

```bash
kedgr cloudflare login
kedgr cloudflare status
kedgr cloudflare accounts
kedgr cloudflare zones --account-id <account id>
kedgr cloudflare logout
```

Every `kedgr cloudflare` subcommand accepts `--json`.

- **Permission profiles.** `kedgr cloudflare login` uses PKCE S256 with a local loopback callback (`http://127.0.0.1:18763/oauth/callback`) and no client secret. Use `--permissions` to choose the consent profile:
  - `discovery`: account and zone read access (`account-settings.read`, `zone.read`, `offline_access`).
  - `tunnel`: adds account API token provisioning and Cloudflare Tunnel (`account-api-tokens.write`, `argotunnel.write`).
  - `dns` (default): adds DNS management (`dns.write`).
  Standalone login never requests Access scopes, `zone-access.write`, billing, or Registrar permissions. When an environment uses Cloudflare Access, `kedgr cloudflare connect` and `kedgr cloudflare rotate` request Access scopes incrementally once at an interactive terminal (see [Managed Cloudflare credentials](#managed-cloudflare-credentials)).
- **Browser and headless login.** At an interactive terminal, `login` opens the local sign-in link in your browser and falls back to printing the link if launch fails. Pass `--no-browser` to print the reusable local start link instead; `--no-browser` is required with `--json`, in CI, or without a terminal.
- **Session storage.** Release builds (including release candidates) use Kedgr's public production OAuth client and store the session under `kedgr-cloudflare-prod-<client-id>` in the OS credential store (macOS Keychain, Windows Credential Manager, or Linux Secret Service). Development builds use the public development client and `kedgr-cloudflare-dev-<client-id>`. Both namespaces are separate from Kedgr agent tokens. `kedgr cloudflare accounts` and `kedgr cloudflare zones` need a saved Cloudflare session (no project checkout or agent configuration is required). `kedgr cloudflare status` stays `signed_in` (`Signed in`) while a refresh token is saved and notes that a lapsed access token renews on next use; it reports `expired` (`Expired`) only when a lapsed session has no refresh token. With `KEDGR_TOKEN_STORE=none`, `login` lasts only for that process in memory and saves nothing to disk, so a subsequent CLI command sees no saved session. Kedgr never falls back to a plaintext file and never overwrites an unreadable saved session.
- **Logout and revocation.** `kedgr cloudflare logout` deletes the saved local session without contacting Cloudflare. `kedgr cloudflare logout --revoke` also asks Cloudflare to revoke the current refresh grant and reports local removal and provider revocation separately; local removal is still attempted if revocation fails. Neither removes environment API tokens stored on agents.
- **Where OAuth credentials go.** The OAuth session (access and refresh tokens) is stored only on the operator's machine and is sent only to Cloudflare; the authorization code and PKCE verifier go only to Cloudflare's token endpoint; none of them is ever sent to a Kedgr agent or server, written to a manifest, printed, logged, or available to `kedgr mcp`.

See [real-service verification](real-service-verification.md) for the owner's Cloudflare OAuth feasibility checks.

#### Managed Cloudflare credentials

Once signed in locally (`kedgr cloudflare login`), you can provision, inspect, rotate, and disconnect a dedicated, least-privilege Cloudflare account API token for each environment:

```bash
kedgr cloudflare connect --context shop/prod --dry-run
kedgr cloudflare connect --context shop/prod
kedgr cloudflare status --context shop/prod
kedgr cloudflare rotate --context shop/prod
kedgr cloudflare use-manual --context shop/prod
kedgr cloudflare disconnect --context shop/prod
```

`connect` needs neither `account_id` nor `api_token_secret`, so a first connection can start from this block ([step 7](#step-7-put-it-on-the-internet) says which releases accept it):

```yaml
ingress:
  cloudflare:
    image: cloudflare/cloudflared:2026.11.0
```

An account in the manifest, in `--account-id` or already recorded for the environment decides which account `connect` uses. With none of these, it takes the only eligible account without asking, and when several are eligible it stops with `multiple Cloudflare accounts are eligible (<ids>): specify --account-id`. `--confirm PROJECT/ENV` confirms the environment, not the account, so for an unattended `connect --confirm`, pass `--account-id` or set `account_id` to pin it.

- **Connecting an environment (`cloudflare connect`).** `connect` reads the selected environment's effective manifest (via `--context PROJECT/ENV`, linked checkout, or `--manifest-dir`), verifies the agent target and admin token, resolves the account and exact DNS zones needed for published hostnames, and creates one per-environment account API token scoped only to `Cloudflare Tunnel Write` on the exact account plus `DNS Write` and `Zone Read` on the exact configured zone IDs when `dns: true`, and both account-wide Access Write groups when Access is configured or outstanding (never wildcards, never `Account API Tokens Write`, and never `zone-access.write`). Run `--dry-run` first to preview the account, zone set and policy diff without creating tokens or modifying the agent. When the manifest's required policy changes on an already managed environment (for example adding a zone, enabling `dns: true`, or adding/removing Access protection), `connect` previews the permission additions and removals, creates and verifies the replacement token in the same account, installs it in one agent request, and retires the previous token only after fresh agent checks succeed. Repeating `connect` when the managed credential already matches and passes checks is a no-op.
- **Cloudflare Access with managed credentials.**
  - **When Access permissions are added.** Kedgr derives the Access requirement from the effective manifest (an `ingress.cloudflare.access` block or any protected image or Compose hostname) or any outstanding protected state on the agent. Both account-wide groups (*Access: Apps and Policies Write* and *Access: Organizations, Identity Providers, and Groups Write*, using OAuth scopes `access.write` and `access-acct.write`, never `zone-access.write`) are added whether `dns` is `true` or `false`; with `dns: false`, no unnecessary zone grants are added.
  - **One-time incremental consent and noninteractive runs.** Standalone `kedgr cloudflare login` stays on `discovery`, `tunnel`, or `dns`. Because Cloudflare's OAuth permission-group catalog only lists groups the current grant can confer, Kedgr checks required OAuth scopes before fetching the catalog and resolving a policy. When a saved session lacks `access.write` or `access-acct.write` on an Access-enabled environment, interactive `kedgr cloudflare connect --context <project>/<env>` (and the interactive `secret set` / `setup` Cloudflare offer when a saved session is already present) shows the planned Cloudflare permissions and missing sign-in scopes, asks `Authorize additional Cloudflare permissions? [y/N]` before opening the browser, then discovers the catalog and resolves the full policy before showing the resolved preview and asking the creation, migration, or update confirmation (`Create and install this credential? [y/N]`, `Migrate <secret> to a managed Cloudflare credential? [y/N]`, or `Update the managed credential? [y/N]`). Once the policy is resolved, a replacement's preview also lists every grant of the new token under `Policy:`, including those that do not change. With `--confirm`, a mutating run prints that preview only after an incremental authorization. Rotating an Access-enabled environment from a session lacking Access scopes checks the recorded policy's scopes first, asks `Authorize additional Cloudflare permissions? [y/N]` before opening the browser, then resolves the recorded policy from the renewed catalog and asks `Create replacement credential and retire <current-id> for <project>/<env>? [y/N]`. Once granted, later equivalent connections return `noop` without reauthorizing. `kedgr cloudflare connect --dry-run` is a browser-free preview that succeeds and reports an incomplete plan (`incomplete: true`, `missing_scopes`, `additional_consent`, and Kedgr's requested permission names, with exact groups resolved after authorization) without opening a browser (`rotate` has no `--dry-run`). When only authorization can tell whether the managed credential needs updating (`planned_action` is `incomplete` with `additional_consent`), `--json` lists those names in `unresolved_permissions`, not `added_permissions`; other previews omit the field. Noninteractive mutating runs (`--json`, `CI=true`, redirected output, or nonterminal stdin) that would need additional authorization never open a browser and refuse with fixed guidance telling you to run `kedgr cloudflare connect --context <project>/<env>` or `kedgr cloudflare rotate --context <project>/<env>` at an interactive terminal; `--confirm <project>/<env>` supplies target confirmation only and does not suppress browser authorization on an interactive terminal.
  - **Missing Zero Trust organization.** Before `connect` or `rotate` asks for confirmation to issue an Access-capable token, Kedgr reads the account's Zero Trust organization with your signed-in session. If Cloudflare answers that there is none, the command creates no token, leaves the installed credential in place and exits 1 with `Cloudflare Zero Trust organization not found for this account` and the command to run again once you have set one up. `connect --dry-run` makes the same check when the session holds the Access scopes, and reports it as an incomplete plan (`incomplete_reason` with `--json`). If the read fails for any other reason, Kedgr goes on and the check of the new token decides.
  - **Candidate Access read check.** Before installing or replacing an Access-capable managed credential, Kedgr runs read-only Access inventory checks alongside token verification, tunnel reads, and exact-zone reads. Distinct fixed refusals stop installation or migration without changing ingress when the candidate encounters a missing Zero Trust organization (HTTP 404), refused organization or identity-provider reads, refused application or policy reads, or an unavailable Cloudflare Access API (including invalid or missing team-domain organization data). Read checks cannot prove Write rights; the first real Access write during publication remains authoritative.
  - **Credential updates never publish routes.** `cloudflare connect` and `cloudflare rotate` update only the stored credential and never publish routes, create Access resources, or touch DNS. During Access preparation, any preview, `ingress apply`, or deploy whose managed credential lacks Access permissions or gets a 401/403 on an Access write keeps the safe refusal before any tunnel configuration `PUT` or DNS mutation (never falling back to an unprotected public route) and directs you to run `kedgr cloudflare connect --context <project>/<env>` to add the missing rights (`rotate` keeps the recorded policy unchanged). During unprotection or removal, Access cleanup runs after tunnel and DNS updates, so a refused Access application `DELETE` leaves those rule and DNS changes committed and keeps the application and policy recorded for retry.
  - **Cleanup before permission reduction or disconnect.** Inside the agent transaction, permission reduction (replacing an Access-capable credential with a smaller policy) and `cloudflare disconnect` refuse while any protected prepublication intent, owned Access application, owned Access policy, unfinished token revocation, or incomplete removal work remains, naming what is outstanding in fixed text (an empty public intent alone does not block). To reduce to a non-Access policy, remove both protected `access` references and the effective `ingress.cloudflare.access` block from the manifest and run `kedgr ingress apply` (or `remove` / `destroy`) to completion until `access_outstanding` is absent in `cloudflare status --context <project>/<env> --json` (outstanding cleanup independently retains both permissions until finished), then reduce the policy with `kedgr cloudflare connect` or disconnect once no live ingress dependencies remain. Cleanup, policy reduction, rotation, and disconnect never alter or delete unrelated external Access resources, read-only adopted Access objects, the shared one-time PIN provider, or unrelated DNS records (explicit admin `--replace-existing` takeover keeps the exception described under [Adopting a tunnel you already have](#adopting-a-tunnel-you-already-have)).
- **Migrating from a manual token.** When an environment already has an applied manual Cloudflare token secret, `connect` presents the migration explicitly, preserves the existing secret name, installs the new managed token without reading the old secret value or touching the tunnel, connector, or DNS records, and leaves your external provider token untouched for you to retire when ready. An environment whose secret has a name other than `CLOUDFLARE_API_TOKEN` keeps `api_token_secret` in the manifest, because a manifest without it means `CLOUDFLARE_API_TOKEN` and `connect` refuses the rename.
- **Inspecting an environment (`cloudflare status --context`).** Environment status needs no local checkout. The agent reports `access_outstanding` (omitted when false) for outstanding persisted Access state and `current.access_permissions` (omitted when false) for the active credential's recorded capability. When an effective manifest is available (via a linked checkout for `--context`, or the manifest directory for `-e`), CLI status derives `access_required` from the manifest plus `access_outstanding` (printing `Access         required` in text when true, and emitting `"access_required": true|false` in `--json`); when no manifest is available, `access_required` is omitted. When you are signed in to Cloudflare with token-management scope, Kedgr compares the live provider token policy (including both account-wide Access Write groups against Cloudflare's live permission catalog) against the agent's record; when logged out or missing scope, it reports live agent read checks separately from recorded write permissions and never labels unchecked write permissions as verified. For manual environments, `status` reports manual mode, applied account, and agent health without inventing a token name, expiry, or provider ID. If a destroyed environment has a retained tunnel record, `status` shows it as `Kept tunnel`.
- **Rotating a managed credential (`cloudflare rotate`).** `rotate` needs no checkout and keeps the recorded policy unchanged, including Access permissions when recorded (use `kedgr cloudflare connect` to add or remove permissions or zones). If you rotate an Access-enabled environment from another machine whose session lacks Access scopes, interactive `rotate` asks `Authorize additional Cloudflare permissions? [y/N]` before opening the browser, resolves the recorded policy from the renewed catalog, and then prompts with its replacement confirmation; noninteractive `rotate` refuses with the interactive command to run. It reproduces the recorded policy in the same account, creates and verifies a replacement token, installs it in one agent request, re-reads authoritative agent checks on the replacement, deletes only the proven managed previous token, persists a non-secret deletion receipt locally, and submits `finish_retirement` to clear the previous record.
- **Disconnecting an environment (`cloudflare disconnect`).** `disconnect` previews the active managed credential and its dependencies and refuses while applied ingress, managed routes, outstanding adopted DNS cleanup, outstanding Access state (protected intents, owned Access apps or policies, unfinished token revocations, or incomplete removal work), active connector bindings or releases, a tunnel token secret, or pending environment approvals remain — leaving Cloudflare and the agent unchanged. A kept tunnel with no active ingress dependency does not block disconnection: Kedgr explains the kept tunnel's name, ID, and consequence, preserves the kept-tunnel record, detaches the managed credential from the agent, deletes only the proven managed provider token, and submits `finish_retirement`. Manual environments report that no managed credential is attached and leave the external secret and provider token untouched. Repeating a completed `disconnect` is harmless. `disconnect` never invokes ingress apply, destroy, DNS record deletion, tunnel deletion, or Access removal.
- **Recovery (`--resume` and `--mark-retired`).** Every mutating command except `use-manual` saves a private non-secret local attempt record before calling Cloudflare or the agent and never retries an ambiguous create `POST`. Run `--resume` with `connect`, `rotate`, or `disconnect` to reconcile an uncertain creation, an interrupted transfer, a failed deletion, or a held/rejected/lost acknowledgement without issuing another token `POST`. Orphan cleanup after an uncertain creation requires unique proven ownership (matching account, name, time window, policy, and OAuth client provenance) plus explicit recovery confirmation and never claims to recover a lost token value. If Cloudflare no longer lists a previous token ID during `rotate --resume` or `disconnect --resume`, Kedgr refuses to clear the record automatically and instructs you to confirm retirement in Cloudflare and run `--resume --mark-retired <previous-id>` with explicit confirmation naming `PROJECT/ENV`. `--mark-retired` requires an exact match to `Previous`, revalidates the account and confirmed absence, makes zero provider `DELETE` calls, and works from another machine without the initiating machine's local attempt record.
- **Protected environments and approval counts.** On a protected environment using an AI agent token (`--agent`), first `connect` requires **1 approval** (`install`), `connect` replacing a managed credential for a policy change requires **2 approvals** (`install` and `finish_retirement`), `rotate` requires **2 approvals** (`install` and `finish_retirement`), `use-manual` requires **2 approvals** (`replace_manual`, when the agent checks the token, and `finish_retirement` for the later `disconnect --resume`), and eligible `disconnect` requires **2 approvals** (`detach` and `finish_retirement`). Held approvals exit with code `3`, display non-secret decision details (action, expected revision, account, token metadata, policy diff, dependencies, expiry, and `mark_retired` attestation) in `kedgr approve` and `kedgr ui`, and never expose token values.
- **Transport assumption, expiry trade-off, and offline independence.** Newly issued child tokens are delivered over the CLI's configured agent transport (HTTPS/TLS or a private loopback/VPN link) and are never placed in CLI arguments, environment variables, manifests, attempt files, or logs. Provisioned environment tokens default to no scheduled expiry so long-running ingress does not silently fail while no operator is signed in; when a managed token carries a finite expiry, `kedgr doctor` and the `cloudflare_token` monitor keep the existing 10-minute interval, 2-failure threshold, and 14-day expiry warning and recommend `kedgr cloudflare rotate --context PROJECT/ENV` (manual tokens keep `kedgr secret set` guidance). After `kedgr cloudflare logout`, the agent keeps deploying, reconciling ingress, and running health checks using only the stored child credential and tunnel token, with zero OAuth calls.
- **Retained-tunnel completion path.** A managed credential restricted to the environment's zones cannot inspect unrelated zones to prove that no other DNS record points at a tunnel, so `kedgr destroy --tunnel` keeps it. After checking the live identity and that no other hosted environment uses it, Kedgr can rename a tunnel it recorded creating for this environment to `<working-name>-<first 8 hex of the tunnel ID>-kept-by-kedgr`. Adopted tunnels, older records without creation evidence, and tunnels used by another hosted environment keep their names. `--dry-run --tunnel` shows the proposed name without changing Cloudflare or state. A failed rename only warns and does not fail destroy; it keeps the original record for the next `kedgr destroy --tunnel` to retry. A successful rename updates the name shown by status and disconnect; repeating destroy does not append another suffix.
  Plain `kedgr destroy` never renames the tunnel, so a later `kedgr ingress apply` reuses its working name and ID. After a successful rename, `ingress apply` creates a fresh tunnel under the working name if that name is free. The renamed tunnel stays in Cloudflare until deleted, but the new apply clears the environment's single kept-tunnel record.
  To complete cleanup before disconnecting:
  1. Review and delete the kept tunnel in Cloudflare when safe, using its renamed name when the rename succeeded.
  2. While the environment credential is still available, run `kedgr destroy --tunnel` again so Kedgr observes the absent tunnel and clears the kept-tunnel record.
  3. Run `kedgr cloudflare disconnect --context PROJECT/ENV` if desired.
  If you already disconnected first, you can still delete the tunnel in Cloudflare; clearing Kedgr's retained bookkeeping later requires an appropriate credential so `kedgr destroy --tunnel` can observe Cloudflare's absent-tunnel response.
- **Switching to a token of your own (`cloudflare use-manual`).** Kedgr blocks ordinary `secret set`, `secret delete`, `secret import`, and `secret generate` requests against a managed Cloudflare secret and prevents workload containers from reading it. `kedgr cloudflare use-manual --context PROJECT/ENV` replaces the managed credential with a token you made at Cloudflare, under the same secret name and while ingress stays up. It needs no checkout and no Cloudflare login, and changes no tunnel, DNS record or Access application.
  1. Create a separate token in the same account. It needs `Cloudflare Tunnel Write` on the account, `DNS Write` and `Zone Read` on each zone Kedgr has records in, and both Access Write permissions while Access is configured. The preview lists what applies.
  2. Run `kedgr cloudflare use-manual --context PROJECT/ENV` and enter the token at the hidden prompt after you confirm, or pipe one line with `--confirm PROJECT/ENV`. A piped value and `--json` always need `--confirm`. The token is never accepted as an argument.
  3. Check that publishing works, then run `kedgr cloudflare disconnect --context PROJECT/ENV --resume` to delete the previous managed token at Cloudflare. This step needs `kedgr cloudflare login`.

  Before it stores anything, the agent checks that the token is active, is not the managed one, and can read the tunnels, the zones and, while Access work is recorded, the Access configuration. If a check fails, the managed credential stays in use. Reads cannot prove write permissions, so a missing one shows up at the next ingress change. The check covers the zones Kedgr has records in, so a new hostname in another zone needs rights the check did not see. If no ingress is applied, the managed credential held the only record of the account, so set `ingress.cloudflare.account_id` in the manifest before the next `kedgr ingress apply`; the command prints the ID.

  From then on the secret is an ordinary one: secret commands can change it, and any app that names it can read it. `status` shows `pending_retirement` until the previous managed token is retired. Until then, never store that previous token again, not even with a new value from Cloudflare's **Roll**: retirement deletes the token by its ID, and ingress would lose it.

  The command sends the token once and saves nothing on your machine. If the agent's answer is lost, it reads the status once and reports success only when that status shows this exact change. Otherwise it exits 1 and tells you how to read `kedgr cloudflare status`.
- **Entry paths covered and how they differ.** Managed credential retrieval and zone-restriction safeguards cover `ingress apply` (including `--dry-run` and approval replay), `ingress status`, the ingress hooks inside `deploy`, `remove`, and `destroy` (including `destroy --tunnel`), `doctor`, and the `cloudflare_token` monitor. Entry paths differ where their scope differs:
  - `cloudflare connect` reads the manifest, handles policy additions and reductions, and checks required OAuth scopes before catalog discovery so interactive runs authorize missing Access scopes once before resolving the full policy and confirming token changes; `--dry-run` is a browser-free preview that succeeds and shows `incomplete`, `missing_scopes`, `additional_consent`, and Kedgr's requested permission names, while noninteractive mutating runs (`--json`, `CI=true`, or nonterminal I/O) that would need authorization never open a browser and refuse with fixed guidance (`--confirm` supplies target confirmation only and does not suppress browser authorization on an interactive terminal).
  - `cloudflare rotate` needs no checkout, keeps the recorded policy unchanged (including Access when recorded), and authorizes missing Access scopes interactively before resolving the recorded policy from the catalog; use `connect` to change policy.
  - `setup` and interactive `secret set` (nameless or naming the missing ingress secret) reuse `connect`'s preview, consent, candidate checks, and approval; CI, `--json`, `--dry-run`, and nonterminal I/O suppress them.
  - `cloudflare status --context` and `cloudflare disconnect` need no checkout; `status` is read-only, and `disconnect` only detaches and retires once no live ingress or Access dependencies remain, except that `disconnect --resume` after `use-manual` retires the previous managed token while they stay live. It never invokes ingress apply, destroy, DNS/tunnel deletion, or Access removal.
  - Publication entry paths (`ingress apply`, image deploy, Compose deploy, `deploy --adopt`, `rollback`, `remove`, `destroy`, and Compose handoff start) keep the boundaries listed under [What Kedgr creates](#what-kedgr-creates): pre-barrier Access permission refusals leave prior releases untouched, post-barrier 403 refusals on the first Access write keep the verified running release, sticky protection, settings, and protected intent without publishing an unprotected route or DNS record, and Compose handoff start skips publication and does not reconcile Access.

---

### Step 8. Keep it healthy

Kedgr checks three kinds of things.

| Kind | What it checks | What happens |
| --- | --- | --- |
| **Container health check** | The `health` of a role. | Gates deploys. Swarm replaces an unhealthy container. |
| **Probe** | An HTTP, TCP or service check the agent runs on a schedule. | Alert. |
| **Built-in condition** | Disk space, Docker disk, memory, restart loops, apps that are down, overdue backups, silent peers, an unhealthy tunnel, a credential that is refused or about to expire. | Alert. |

A check changes state after it fails the configured number of times in a row. Disk, Docker disk, and memory checks recover after ten consecutive passing checks, normally about five minutes. One success recovers other checks at once. Unknown results never alert.

#### Probes

In `kedgr.prod.yml`:

```yaml
probes:
  api-health:
    service:
      app: api
      role: web
      port: 8080
      path: /health
    interval: 30s
    timeout: 5s
    failures: 3
  public-site:
    http: https://todo.example.com/health
    expect_status: [200, 204]
```

A probe that names no app is an environment setting: a deploy of any app applies it, and so does [`kedgr apply`](#apply-environment-settings), which deploys nothing. A `service` probe belongs to its app and comes with that app's deploy.

Exactly one of `http`, `tcp` and `service` per probe:

| Key | Meaning | Default |
| --- | --- | --- |
| `http` | A URL (`http` or `https`, with a host). | |
| `tcp` | `host:port` (port 1 to 65535). | |
| `service` | A role or Compose service on the shared network: `app`, `role` (optional when the app has one role), `port`, `path` (starts with `/`). | |
| `expect_status` | The status codes that count as healthy (100 to 599). | any 200 to 399 |
| `interval` | Time between runs. At least `5s`. | `30s` |
| `timeout` | Longest one run may take. Shorter than `interval`. A `service` probe: 1s to 25s. | `5s` |
| `failures` | Failed runs in a row before the state changes. At least 1. | `3` |

The agent runs on the host, where Docker service names do not resolve. It runs `http` and `tcp` probes itself. A `service` probe runs in the **overlay helper**: one small container per environment, built by the agent from its own binary (no registry, no internet), attached to the shared network and published on `127.0.0.1` only. For an `image` app, the probe reaches the role's Swarm service name; for a `compose` app, it reaches a running container of the service on the app's server by its container name (`<project>-<environment>-<app>-<service>-<n>` by default, or its `container_name`). If the agent cannot list the app's containers, the probe is `unknown`. A Compose service must join the shared network to be probed. If the helper is not running, the probe's state is `unknown` with the reason, and `doctor` shows a `probe_helper` check.

#### Alerts

Alerts go to Telegram, to an HTTP webhook, or to both. Both channels follow the same rules, and `reminder` and `deploys` are set once, for every channel. Enabled vulnerability checks use these environment channels and the same reminder setting; per-server Trivy health uses the cluster channels. See [vulnerability findings and recovery](#vulnerabilities-in-running-images).

```yaml
alerts:
  reminder: 4h
  deploys: failed
  telegram:
    bot_token_secret: TELEGRAM_BOT_TOKEN
    chat_id: "-1001234567890"
  webhook:
    url_secret: ALERT_WEBHOOK_URL            # the URL is often the credential, so it is a secret
    headers_secret: ALERT_WEBHOOK_HEADERS    # optional: name=value,name=value
```

| Key | Meaning | Default |
| --- | --- | --- |
| `reminder` | How often to repeat while a check keeps failing. `0s` turns reminders off. | `4h` |
| `deploys` | Which deploys and rollbacks send a message when they end: `failed`, `all` or `none` (see below). | `failed` |
| `telegram.bot_token_secret` | The name of the secret that holds the bot token. | required |
| `telegram.chat_id` | A numeric chat id, or `@channel_name`. Quote it. | required |
| `webhook.url_secret` | The name of the secret that holds the URL, `http` or `https`. | required |
| `webhook.headers_secret` | The name of the secret that holds request headers, `name=value,name=value`. A value may be percent-encoded. | none |

```bash
kedgr secret set TELEGRAM_BOT_TOKEN -e prod
kedgr secret set ALERT_WEBHOOK_URL -e prod
kedgr alerts test -e prod
```

`alerts test` sends a test message to each of the selected environment's configured channels and prints one line for each, `telegram: ok` or `webhook: failed: webhook returned HTTP 502`. It exits 1 when any channel failed. It needs a `deploy` token and has no dry run: it refuses `--dry-run`. An alert goes out when a check **changes state**, and a delivered public-port incident also alerts on new findings as described below. Its first symbol says which way: a red circle for critical, an orange one for warning, a green check for recovered, and a repeat arrow for a reminder. Hosted alerts name the project and environment immediately after the symbol. For example, a reminder reads `🔁 todo/prod still failing: probe:site: HTTP 503`, and a test reads `🧪 todo/prod test alert from kedgr`.

If a check recovers before any configured channel receives its failure alert, the agent sends a recovery summary with the worst state and the start and end times, such as `✅ todo/prod probe:site was critical from 2026-11-16T10:00:01Z to 2026-11-16T10:00:31Z`. If more incidents end while the summary is waiting for delivery, it gives the number of incidents, their worst state, and the time from the first failure to the last recovery. The agent discards pending summaries when no alert channel is configured.

Manifest alerts cover this environment's probes, apps and other environment checks. The agent evaluates host checks once and delivers host warnings and recoveries through the server-level destinations set by setup. Host alert text for this agent's own server starts with the severity symbol and `server HOSTNAME (PROJECT/ENV, ...)`, naming each hosted environment in sorted order; a reminder starts `🔁 still failing: server HOSTNAME (PROJECT/ENV, ...)`. A server that hosts no environment, and checks for another server, keep the bare `server HOSTNAME`. Without a server destination, the agent still records host checks and `doctor` reports that host problems alert nobody.

Once a public-port warning has been delivered, a new unaccepted public binding other than the quiet ports 22, 80 and 443 sends one immediate alert through the same channels, even while the check stays warning and even with reminders disabled. It names only the new findings. One finding uses `🟠 new finding: SUBJECT CHECK: DETAIL`; several use `🟠 new findings: SUBJECT CHECK: DETAIL`. Critical findings use `🔴`. For example:

```text
🟠 new finding: server vps-12345 (<app>/<env>) public_ports: 32798 on 0.0.0.0 (published by container testcontainers-ryuk-01 from image testcontainers/ryuk)
```

Reminders keep their own cadence, set by `alerts.reminder`, or the server's setup alert file for host checks, with a default of `4h`. A finding alert does not move the next reminder deadline. Reminders still include the full stored detail. A binding that disappears from a complete reading and later returns alerts again. Delivered findings survive an agent restart; an incomplete reading, such as unavailable Docker or a published port that Docker lists without a protocol, keeps them. Recovery clears them. When upgrading an older agent that was already warning and had delivered its incident, the first check counts each outstanding warning binding as a new unaccepted public binding other than the quiet ports 22, 80 and 443 and sends one `🟠 new finding: ...` or `🟠 new findings: ...` alert containing those findings. Kedgr starts with an empty delivered-finding set and does not reconstruct keys from old alert text or silently mark current ports delivered, because that could hide a port that really is new. After that alert is delivered, the normal finding rules apply. Changes to a port's display note or container publication annotation do not create a new finding. These finding alerts apply to `public_ports`; vulnerability alerts keep their own rules below.

##### The webhook

The webhook gets one `POST` of a small JSON document for each alert, with `Content-Type: application/json` and the headers of `headers_secret`. Any status from 200 to 299 counts as delivered. Redirects are not followed.

```json
{
  "project": "todo",
  "environment": "prod",
  "kind": "check",
  "name": "probe:site",
  "state": "critical",
  "detail": "HTTP 503",
  "since": "2026-11-19T10:00:00Z",
  "text": "🔴 todo/prod probe:site: HTTP 503"
}
```

| Field | Meaning |
| --- | --- |
| `project` | The project of a hosted alert, deploy report or test alert. Omitted for a server alert. |
| `environment` | The selected environment for an environment alert, deploy report or test alert. Empty for a server alert. |
| `server` | The agent's hostname for a server alert. Omitted for environment alerts. |
| `kind` | `check` for a check, `deploy` for a deploy or rollback. A test alert says `test`. |
| `name` | The check, such as `probe:site`, or the app of a deploy. |
| `state` | The state of the check (`critical`, `warning`, `ok`), or how the deploy ended (`failed`, `rolled_back`, `interrupted`, `recovery_required`, `succeeded`). |
| `detail` | The detail of the check. For a deploy, the reason it did not succeed, or the version when it did. |
| `since` | When the state began. |
| `text` | The line Telegram would get, ready to show. |

None of them holds output of your application or the value of a secret. Delivery failures are logged without the URL. The monitor retries failed check alerts on later runs of the check. When a state change reaches one channel and not the other, it counts as delivered, so a channel that is down does not make the other one repeat itself. `doctor` shows a `telegram` and a `webhook` check, which fail while a secret of the channel is not stored or the headers cannot be read.

##### Heartbeat

A server that is completely down cannot report itself. The peer check covers that only when a second environment watches the first. With one server, an outage of the server, of the agent or of its network is silent until someone notices the application is gone. The heartbeat closes that gap: the agent pings a URL, and a dead man's switch service raises the alarm when the pings stop.

```yaml
alerts:
  heartbeat:
    url_secret: HEARTBEAT_URL
    interval: 1m        # default 1m, at least 10s
```

```bash
kedgr secret set HEARTBEAT_URL -e prod
```

- The agent sends one `GET` to the URL every `interval` while it runs and Docker answers. Nothing else decides it: the health of your apps has its own checks. When Docker does not answer, no ping is sent.
- A ping has a 5-second timeout and is never retried. A missed ping is simply missed, which is the signal. Any `2xx` answer counts as accepted. A redirect does not.
- `kedgr checks` and `kedgr doctor` show a `heartbeat` entry with the time of the last ping that was accepted, such as `last ping accepted at 2026-11-19T10:00:00Z`. It is `unknown` when the URL cannot be reached, with the reason (`ping failed: unreachable`, `ping failed: timeout`, `ping not accepted: HTTP 503`, or `Docker unavailable: no ping sent`) and when a ping was last accepted. It never alerts, because the channel it would use may be down for the same reason.
- The URL is a secret. It appears in no log line, check or error. `doctor` fails the `heartbeat` entry while the secret is not stored.
- A change of `interval` applies within a minute, with the next read of the manifest.

##### Deploy messages

A check is not the only thing that sends a message. Nobody hears about a deploy unless they ran it, so every channel hears about deploys and rollbacks too, as `deploys` says:

| `deploys` | A message when a deploy or rollback ends as |
| --- | --- |
| `failed` (default) | `failed`, `rolled_back`, `interrupted` or `recovery_required` |
| `all` | the same, and `succeeded` |
| `none` | never |

A message names the project and environment, the app, the tag (or the short digest), who asked (the name of the token) and how long it took. A failure also gives the reason Kedgr recorded, the same line `kedgr history` shows, and the command to run next. It never holds output of your application. A message goes out in the background, so a channel that is down never delays a deploy.

```
✅ todo/prod: api v1.4.2 deployed by ci in 48s

🔴 todo/prod: api v1.4.3 rolled back: role web: container never became healthy (last check: exit 1)
by ci in 48s
kedgr diagnostics 4f2c0a8e19b64d37a1c5e90b7d3f6a21 -e prod --project todo
```

`rolled back` here means the new version failed and the previous one runs again. A rollback you ask for reads `✅ todo/prod: api rolled back to v1.0.1 by ci in 12s`. Which manifest decides: for a deploy, the one you just sent, so the first deploy of an app can alert too; for a rollback and after an agent restart, the alert settings the environment stores, which a rollback never changes. Only deploys and rollbacks send these messages, once each. An operation that stopped as `recovery_required` and is closed later with `recovery resolve` is not sent again. If a channel cannot be reached, the agent logs it and the deploy is not affected.

#### Built-in conditions

The built-in `ingress_access` check is critical in `doctor` and raises a
monitor alert when an intended protected hostname lacks its matching Access
application, required policy attachment or connector guard. API or state
unavailability produces unknown where protection cannot be established.
A hostname that was never published, for example because the first
`kedgr ingress apply` failed, is not reported.
While the monitor still holds an unresolved critical `ingress_access`
finding, `doctor` keeps the check critical when it cannot read Cloudflare or
an operation is running, names the current reason and the last confirmed
failure, and exits 1. A running operation makes this check unknown; a manual
`kedgr lock acquire` does not suspend it.

If public-to-protected publication fails, the new release remains deployed
and the old public route may remain. Treat the critical result immediately:
fix the reported cause, then redeploy or run `kedgr ingress apply -e <env>`.
The intended protection persists across agent restart. Reconciliation repairs
a missing application and updates the guard to its new audience. Successful
unprotection through `ingress apply` clears the expectation across restart.
Outside reachability checks recognize a redirect to the expected HTTPS
Cloudflare Access team domain as protected, without following it or printing
its query. This is not proof that the connector validates tokens.

They always run:

- **Disk** and **Docker disk**: bytes warn from 80 percent used and become critical from 90 percent; inodes warn from 95 percent used and become critical when none remain free. The check reports the more severe result, using bytes when both have the same severity. A mount reporting zero total inodes is judged by bytes alone. They cover `/`, the mount that holds Docker's data, and every mount of at least 1 GiB. The agent's own server keeps `disk:<mount>`; remote servers in a cluster get `disk:<server>:<mount>`. View these server checks with `kedgr checks --cluster -e prod`; their alerts go to the server channels configured by `kedgr setup --cluster-alerts`, not the environment channels.
- **Memory**: warning below 10 percent available, critical below 5 percent.
- **Restart loops** of the apps Kedgr manages: three restarts of one replica, or three failed or rejected Swarm tasks, within 10 minutes, or an out-of-memory kill. Until the agent has read the Docker inventory again at least ten minutes after its first read, a role with no issue found is unknown (`watching restarts since agent start`), so an agent restart cannot send a false recovery for a service that is still looping. A role that already shows a loop, task failures or an out-of-memory kill warns at once. While the server of a Compose app cannot be read, the app's restart checks are unknown, as its down checks are. When the server can be read again, the counts of the last ten minutes still apply. If none are left, because the server was unread for longer or the agent restarted meanwhile, a role with no issue found is unknown until a read at least ten minutes later (`watching restarts since the server was read again`).
- **Down**: each role of an image app and each service of a Compose app, named `down:<app>/<role or service>`. It is critical when fewer replicas run and are healthy than the app should run, for two minutes. An image role should run the replicas its service is set to, so a scale to 0 is fine. A role whose service was deleted is down, also when that happened while the agent was stopped; its detail then says `no replicas running`. A Compose service should run the containers it has, so a container that is stopped by hand is down, and so is a service whose containers are gone. When the agent restarts while such a service has an open alert, and no deploy, rollback, restart, scale or remove of the app, or start of it for a move, has run since the alert started, the alert stays open: the check is unknown for two minutes and then critical again, without a second alert, and one recovery is sent when the service runs again. Its detail then says `no replicas running`, because the agent no longer knows how many containers the service had. A container that runs and is unhealthy is not healthy. The app is named as its restart checks name it: a Compose app by its Compose project. Nothing is judged while a deploy, rollback, restart, scale, remove or ingress change of that app runs, or for two minutes after it ends. While `kedgr migrate` starts the apps, one that is not started yet is unknown, with the detail `waiting for its start in kedgr migrate`, and its open alert stays open. The detail says what was seen, for example `0 of 2 replicas running for 2m`, `1 of 2 replicas healthy (1 unhealthy) for 2m` or `exited with code 137 for 2m`. The exit code is read from the status of an exited Compose container; when the status gives none, the detail says `container exited`. A Compose container that exited with code 0 is a finished job, the same notion a Compose deploy accepts a one-shot by: the service does not want it running, so it is neither wanted nor down. For the first two minutes of a shortfall the check is unknown, with `not yet confirmed` in its detail, so an alert is never undone by a short gap. A Compose service on a server that the agent cannot read is unknown, not down, with the detail `Compose server inventory unavailable`: its containers may still run. An open alert stays open, and the two minutes start again when the server can be read. The server itself has its own check, `server:<name>`, in `kedgr checks --cluster`.
- **Backups**: failed, overdue, suspiciously small or taken while files changed size or vanished (step 10), and jobs that fail (step 9).
- **The tunnel**, when managed ingress is set up.
- **Credentials**: the registry password of each registry that a deployed image app pulls from, and the Cloudflare API token when managed ingress is set up. `doctor` asks each time it runs, and the monitor asks every 10 minutes. A check changes state after two answers in a row that are not ok, so an alert comes 10 to 20 minutes after a credential stops working. A refused or missing credential is critical. The Cloudflare token warns when it expires within 14 days. A registry does not say when its password expires, so Kedgr finds an expired password only when the registry refuses it. A check that could not be asked is unknown and never alerts: an outage of the registry or of Cloudflare is not a refused credential.

A refused registry password, and a Cloudflare token that expires in five days, look like this in `kedgr doctor`:

```text
checks:
  ...
  critical: false
  detail: refused: ghcr.io does not let it pull acme/todo-api: run kedgr secret set GHCR_TOKEN --registry ghcr.io -e prod
  name: registry:ghcr.io
  ok: false

  critical: false
  detail: expires in 5d (2026-11-23): replace it with kedgr secret set CLOUDFLARE_API_TOKEN -e prod
  name: cloudflare_token
  ok: false
```

Telegram sends these alerts for them, and a recovery alert once the registry password is replaced:

```text
🔴 todo/prod registry:ghcr.io: refused: ghcr.io does not let it pull acme/todo-api: run kedgr secret set GHCR_TOKEN --registry ghcr.io -e prod
🟠 todo/prod cloudflare_token: expires in 5d (2026-11-23): replace it with kedgr secret set CLOUDFLARE_API_TOKEN -e prod
✅ todo/prod registry:ghcr.io recovered
```

`ingress_tunnel` in `doctor` says `unavailable`, and `ingress status` shows Cloudflare as `unavailable`, both when Cloudflare refuses the token and when Cloudflare cannot be reached. `cloudflare_token` tells the two apart: `refused: ...` means replace the token, and `could not be asked: ...` means Cloudflare could not be reached. For an environment using a managed Cloudflare credential, `doctor` and `cloudflare_token` alerts recommend `kedgr cloudflare rotate --context PROJECT/ENV` instead of `kedgr secret set`.

A token with an expiry has a check too, named `token:<name>` (`kedgr checks` lists it). It warns 14 days before the token expires, and keeps warning after it has expired, until you revoke it:

```text
🟠 todo/prod token:ci: token ci expires in 13d (2027-02-16): create a new one with kedgr token create
```

Make the new token, give it to CI, then `kedgr token revoke` the old one.

#### Vulnerabilities in running images

When scans are enabled, `kedgr checks -e prod` includes `vulnerabilities:<app>/<role>` for image apps and `vulnerabilities:<app>/<service>` for Compose apps. The TUI shows the selected managed app's findings in the Checks section of app details. Text and `--json` checks use the existing checks API. Findings stay within their owning project and environment.

Any critical finding makes the check critical, even without a fix. A high finding warns only when a fixed version is available. Critical takes precedence. A complete successful assessment with neither is OK. Details include actionable counts and a bounded sample of advisory IDs, packages, fixed versions and affected servers. Within a workload, Kedgr counts a finding once when its advisory, package, installed version and fixed version match, even across different image IDs. The finding lists all affected servers. On a server with running managed images, the database is refreshed at each daily run, so a new advisory can alert on an unchanged running image. A server with no running managed images publishes an empty success without starting Trivy.

Before assessment, a workload is unknown with incomplete coverage. Inventory, database, priority, timeout, invalid-report and storage failures retain previous findings, including across agent restarts. Healthy servers still contribute new findings when another server is unreachable. Partial results cannot clear or lower an existing failing incident. Collection runs every minute and after a local scan finishes. A single failed collection makes that collection incomplete; a valid return of the same current report and fresh inventory can restore coverage without another scan. If a server misses its slot while unreachable, or returns after a collection failure with a different report or identity, a newer successful scan is required. The missed-slot boundary uses collection time, without clock-skew allowance, and the slot and next run of the last valid report observed, including a running scan. An expected report becomes overdue after its next slot plus the one-hour run budget.

For an image app, each collection also asks Swarm where the service's tasks run. If Swarm's answer is missing or unclear, the detail says `coverage incomplete; task inventory unavailable`. If a task runs on a node that is not registered with Kedgr, it says `coverage incomplete; unregistered swarm node`. In both cases the check cannot become OK and an open incident stays open. A task that Swarm still lists for a server you removed does not have this effect.

When an app or service is no longer deployed, its check is retired only when every server's scan and inventory are current and a complete reading shows that nothing of it may still run: no task of its former Swarm service or, for a Compose service, no container other than exited or dead ones on the agent's server or any registered server. Until then the check stays with `coverage incomplete`. The reason `retirement unconfirmed` or `task inventory unavailable` follows when that reading is incomplete or finds something that may still run. A later collection that meets these conditions retires the check.

Every collection compares reports with fresh running image IDs. If a deploy replaces an assessed image, the replacement awaits its own assessment. Old findings are not shown as findings on the replacement; an unresolved incident identifies the previous image and pending replacement instead. A rescan in progress can keep using a still-current successful assessment. A revised scanner schedule updates the displayed next run without changing the previous scan or its findings. On enabled startup, an overdue saved schedule waits for the first bounded refresh before it can raise a new alert. Existing findings and failures remain visible, and an unsuccessful refresh ends that wait.

Only the agent sends alerts, through the existing environment Telegram and webhook settings. Transitions and configured reminders work as for other checks. Same-severity changes update details and appear in reminders without creating another transition alert. Recovery requires a complete successful assessment of the current images; a clean result from only one server cannot recover an incident during incomplete cluster coverage. Disabling retires checks without a recovery.

During an image/Compose migration, assessments with the same workload check name share one check. It keeps the highest established severity and separates each kind's findings and retained incident in its details. Recovery requires both kinds to be complete and clean, or the old kind to be retired.

Scanner health is separate from findings. `kedgr checks --cluster -e prod` includes `trivy:<server>` for the agent and each registered node, with last success and next run. It starts unknown and pending, shows scan activity, warns for failed, overdue or unavailable coverage, and is OK when coverage is complete. A healthy scanner can still find critical vulnerabilities. Scanner-health alerts use server channels configured by `--cluster-alerts`; workload findings use environment channels. Cluster details contain coverage information rather than workload findings. A newly registered node stays unknown and pending through unanswered requests until its first valid scanner reply, without a Trivy warning or recovery. A valid pending reply supplies its schedule and ends this grace period. Invalid or refused replies warn immediately, and a previously reporting node warns when disconnected. The separate server connectivity check remains active.

#### How fast an alert arrives

The agent follows Docker's event feed. A container of your apps that dies, runs out of memory or changes health, and a service that is updated or removed, wake the restart, down and drift checks at once, so their alerts arrive within seconds instead of at the next read. The checks decide as before: for example a down check still waits two minutes before it turns critical. While the feed is open, the agent reads Docker's inventory for these checks every three minutes, and every minute while it is not. If the feed drops, the agent reconnects by itself, from the time of the last event, and reads the inventory once when it is back. A deploy reacts to the same events and ends sooner, and a deploy never depends on them.

#### Drift

Kedgr knows what each app should run: its applied release. Every five minutes the check `drift:<app>` compares that with what Docker runs, and raises a warning when they differ. It only reports. `kedgr deploy` brings the app back, and nothing else changes it.

- **Image apps.** For each role, the live Swarm service is compared with the service a deploy of the applied release would send: the image, replicas, user, entrypoint and command, volumes, health check, limits, logging, labels and environment. One line says what differs, such as `api/web: replicas 3, release says 2` or `api/web: user "1000", release says none`. A variable is only named, as in `api/web: env DATABASE_URL differs`; a value is never shown.
- **Compose apps.** Kedgr runs the plan that a deploy of the stored Compose file runs, and reports the services it would recreate, create or remove, and the volumes it would create, such as `postgres: service postgres would be recreated` or `postgres: volume pgdata would be created`. When the hash Compose computes for a service with references cannot be read (the extra hash run fails or answers invalid output), an existing service with references is reported as `would be recreated`, as a deploy preview shows it.
- **Scaled roles are not drift.** A role that `kedgr scale` set to another count shows as `api/web: scaled to 3 with kedgr scale`, and the check stays ok. A deploy puts the count of the manifest back.
- **When it does not judge.** The check is unknown, and never alerts, while an operation runs on the app, and while Docker or the release cannot be read.

A change made by hand, such as `docker service update --replicas 3` on a service, shows in `kedgr checks`, in `kedgr doctor` (which compares when you ask) and in `kedgr describe <app>`:

```text
NAME         STATE    SINCE                 DETAIL
drift:api    warning  2026-11-19T10:21:50Z  api/web: replicas 3, release says 2; api/web: env FEATURE_X differs
```

The next deploy clears it. A warning sends the same alert as the other warnings, and a recovery alert follows once the app matches again.

#### Peers

```yaml
peers:
  dev: http://10.0.0.4:7710
```

Each peer is another agent's base URL (no path). Every 30 seconds the agent asks it for `/healthz` (a request that needs no token, answering `{"ok":true}` and nothing else), and raises an alert after three misses. This is how you notice a server that is completely down and cannot report itself. It does not cover all servers failing together or the private network being down: keep one external check on the app's public URL for that.

#### See the state

```bash
kedgr checks -e prod
```

Example output:

```text
NAME             STATE  SINCE                 DETAIL
api-health       ok     2026-11-16T10:21:50Z  ...
backup:main-db   ok     2026-11-16T10:30:00Z  last success 3h ago, 38 MiB
```

With scanning enabled, use `kedgr checks --cluster -e prod` for per-server Trivy coverage and `kedgr checks -e prod --json` for workload findings in JSON.

`doctor` (step 1) shows the same state for the agent itself.

#### Metrics and deploy events export

The agent shows live metrics and the last hour without any backend. For history, export them over OpenTelemetry:

```yaml
telemetry:
  otlp_endpoint: http://10.0.0.6:4318
  headers_secret: OTLP_HEADERS
```

Per mount, `kedgr.filesystem.inodes.total` and `kedgr.filesystem.inodes.free` report inode counts with unit `{inode}` and the `system.filesystem.mountpoint` attribute. Mounts reporting zero total inodes have no inode measurements; a counted mount with no free inodes reports zero free. Host metrics include `system.cpu.logical.count` (`{cpu}`), `system.uptime` (`s`), and, when the host has a CPU temperature reading, `hw.temperature` (`Cel`, with `hw.id` set to `cpu`).

`headers_secret` names a secret that holds request headers in the standard `OTEL_EXPORTER_OTLP_HEADERS` form (`name=value,name=value`), for backends that need authorization. The agent runs on the host, so the endpoint must be an address the host can reach, such as a port published on a private address. A Docker service name does not resolve there. `doctor` shows a `telemetry` check.

Metrics and logs both carry the resource attributes `service.name=kedgr-agent`, `kedgr.project`, `deployment.environment.name` (the bare environment name), and `host.name`.

With an endpoint, the agent also sends two log records for every operation, of every kind: one when it starts and one when it ends. They go to `<otlp_endpoint>/v1/logs` with the same headers. A record has the body `deploy started` or `deploy succeeded` (`<kind> <state>`), and the attributes `kedgr.project`, `kedgr.environment`, `kedgr.app`, `kedgr.operation.id`, `kedgr.operation.kind`, `kedgr.version`, `kedgr.image.digest`, `kedgr.operation.state` and `kedgr.actor`; the end record adds `kedgr.operation.duration_ms`. An end that is not a success has the severity WARN. A value that is not known, such as the version of a restart, is left out. Records never wait for the backend: they are queued, and dropped, with a line in the agent's log, when the backend does not answer. The endpoint is read from the environment's settings, so the deploy that first turns telemetry on sends its end record only.

---

### Step 9. Scheduled commands

A **job** is a named command that runs inside an app's container, on a schedule or on demand. The todo app has two, both in `kedgr.yml`:

```yaml
jobs:
  dump-db:
    app: postgres
    service: postgres
    timeout: 10m
    command:
      - sh
      - -ec
      - |
        umask 077
        tmp=$(mktemp /backups/.latest.XXXXXX)
        trap 'rm -f "$tmp"' EXIT
        PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -Fc --no-acl --no-owner \
          -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f "$tmp"
        mv -f "$tmp" /backups/latest.dump

  cleanup:
    app: api
    role: web
    schedule: "30 2 * * *"
    timeout: 15m
    command: ["/app/bin/cleanup", "--done-older-than", "30d"]
```

| Key | Meaning | Default |
| --- | --- | --- |
| `app` | The app to run in. | required |
| `role` | For an image app: which role. Optional when the app has one role. | |
| `service` | For a Compose app: which service. Optional when it has one. | |
| `schedule` | Five-field cron, read in the manifest's `timezone` (UTC by default). Leave it out for an on-demand job. | on demand |
| `command` | The command, as a list. It is not run through a shell, so write `sh -c` yourself if you need shell syntax. | required |
| `timeout` | Time limit of one run, from `1s` to `24h`. | `1h` |

#### The time zone of schedules

Every `schedule` is read in UTC unless the manifest sets a zone. One top-level key sets it for all of them: the jobs, the backups and the state backup.

```yaml
timezone: Europe/Lisbon   # an IANA name; the default is UTC
```

With that line, `schedule: "0 2 * * *"` runs at 02:00 in Lisbon, in winter and in summer. Its UTC time moves by an hour when the clocks change.

- A time that **does not exist** on a day, because the clocks go forward, is skipped that day. `30 1 * * *` does not run on the day Lisbon goes from 01:00 to 02:00.
- A time that **happens twice**, because the clocks go back, runs **once**, the first time.
- An occurrence is still recorded by its instant in UTC, so "at most once" does not change. Run records, logs and the audit log stay in UTC.
- `kedgr config validate` refuses a name that is not a zone, and names the file and line. Write the name as the IANA database does (`Europe/Lisbon`, not `europe/lisbon`); it is refused on every system, whatever the system does with case. The binary carries its own zone data, so the result does not depend on the server.
- A change of `timezone` takes effect within a minute of its `kedgr apply` or deploy, and `kedgr apply --dry-run` shows it as `timezone: UTC -> Europe/Lisbon`.

`kedgr jobs` shows the next occurrence in the zone and in UTC, and `kedgr describe` and `--json` give both `next` (UTC) and `next_local`, with the `timezone`.

How a job runs:

- The command runs **once** per occurrence. A job of an **image app** runs in a **new container of its own**, of the app's applied release, the way `kedgr run` does. The container has the role's environment, the shared network, the role's resource limits and the role's named volumes, so a job that reads files the replica wrote sees them. It is labelled with the job and removed when the command ends. A job of a **Compose app** runs as an exec in the service's container, and uses that container's environment and mounts. That is why `dump-db` can read `$POSTGRES_PASSWORD`: the Compose file passes it in. There is no way to make an image app's job run inside a replica.
- An image app's job needs no running replica, so it runs while the role is scaled to 0 or restarting. A deploy of the app does not touch it: the job finishes on the release it started with. A job that writes a volume that the role's replica writes shares it with the replica while it runs.
- The agent re-reads the manifest every minute, so a changed schedule takes effect within a minute of its deploy. An occurrence is recorded **before** it runs, so a restart in the same minute cannot run it twice. Occurrences that pass while the agent is down are **not** made up.
- A run that exceeds `timeout` fails with `timed out after <timeout>`. For an image app Kedgr stops the job's container and removes it, so nothing of the command is left running. Docker cannot stop an exec, so a Compose job's command may still be running. Until Docker on the app's server says it has ended, or that server has left the cluster or is no longer registered, the job counts as running: a scheduled occurrence is skipped with `previous run still running`, or with `previous run may still be running` when Docker cannot be asked, and `kedgr job run` is refused with `job is already running`. A backup whose `before` job is held this way does not wait: it fails at once, and `backup run` and the `backup:<name>` check say `preparation failed: previous run may still be running`. A deploy with a `backup:` hook for that backup fails with `pre-deploy backup <name> failed: preparation failed` (or `post-deploy`); `kedgr checks` shows the full reason. Run it again once the command has ended. The agent keeps this in memory, so after a restart such a command no longer holds the job.
- If a run is still going at the next scheduled time, that occurrence is skipped and recorded. A skip never alerts. A recorded skip counts as handled for the missed-run check.
- If a scheduled occurrence has no record, the `job:<name>` check warns after a grace period. The grace is the time until the next slot, capped at one hour. With one missed run it says `missed scheduled run at <time>`, with 2 to 100 `missed <n> scheduled runs, the latest at <time> (first at <time>)`, and with more `missed more than 100 scheduled runs since <time>`. Times are in UTC. The count grows while the job stays missed, which sends no new alert; a reminder has the current text. A later recorded scheduled occurrence clears the warning; manual and backup-triggered runs do not. A failed finished run remains critical. The check starts from the latest retained scheduled occurrence if it matches the current schedule and time zone. Otherwise it starts from when this agent first saw that schedule. Changing the schedule or time zone starts a new sighting. The agent does not run missed slots to catch up.
- The output of a run that **succeeds** is thrown away. The output of a run that **fails or times out** is kept: its last 200 lines (at most 64 KiB), with every secret value replaced by `[redacted]`, sealed in the agent's state. The record keeps the exit code and a fixed reason such as `exit status 3` or `timed out after 5s`. Read the output with `kedgr job logs <name>`.
- A non-zero exit, a missing container, a run that could not start or a timeout **fails the run and raises an alert** through the `job:<name>` check, which stays critical until a later run succeeds. When the run kept output, the alert ends with `kedgr job logs <name> shows its output`. A backup's `before` job works the same way.
- Jobs do not take the deploy lock, so they can run during a deploy. Every run is written to the audit log with `job:<name>` as the caller.

#### See and run them

```bash
kedgr jobs -e prod
kedgr job run dump-db -e prod
kedgr job logs dump-db -e prod
kedgr job cancel dump-db -e prod
```

Example output:

```text
NAME     TARGET            SCHEDULE   NEXT                           LAST       WHEN
cleanup  api/web           30 2 * * * 2026-11-17 02:30 WET (02:30Z)  succeeded  2026-11-16T02:30:01Z
dump-db  postgres/postgres on demand  -                              -          -
```

With the default zone, NEXT shows only the UTC time, as in `2026-11-17 02:30 UTC`. The example above has `timezone: Europe/Lisbon`.

`jobs` needs a `read` token. `job run <name>` starts the job now, waits until it finishes or its `timeout` plus 30 seconds pass, prints the status, exit code and reason, and **exits 0 only when the run succeeded**. It fails at once if a run of that job is already going. It needs a `deploy` token. `dump-db` has no schedule: it runs on demand, and as the `before` step of the volume backup (step 10).

`job logs <name>` prints the output kept of a failed or timed-out run: the newest run that kept any, or the one named by `--run <id>`. The run's line goes to stderr and the output to stdout, so you can pipe it. `--json` prints the run and its output as JSON. It needs a `deploy` token, because output can hold more than a `read` token should see. It says so when nothing was kept: a run that succeeded, or one that printed nothing, keeps no output.

---
### Step 10. Backups and restore

Kedgr backs up **named Docker volumes**, and the **output of a command**, to S3-compatible object storage. A backup of a volume is a compressed archive of it, and a backup of a command is the command's compressed standard output. Either comes with a small description file. Backups are opt-in: you declare each one.

The todo app backs up the database by dumping it and uploading the dump:

1. The `dump-db` job (step 9) writes a consistent dump to `/backups/latest.dump`, a file on the `db-dumps` volume.
2. The volume backup `main-db` uploads that volume.

Archiving the live `pgdata` volume would copy files while the database writes to them. A dump is safe. That is why `dump-db` writes to a dedicated volume.

A database does not need a dump volume. A backup can take the dump command's output instead of a volume, and send it to storage as it is written: see [Back up the output of a command](#back-up-the-output-of-a-command) below, which is the shorter way for PostgreSQL.

#### Configure

In `kedgr.prod.yml`:

```yaml
destinations:
  offsite:
    type: s3
    endpoint: https://s3.example.com
    region: eu-central-1
    bucket: acme-todo-backups
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY

backups:
  main-db:
    app: postgres
    volume: db-dumps
    schedule: "0 1 * * *"
    destination: offsite
    prefix: postgres/todo
    before: dump-db
    retention:
      keep: 14
```

| Key | Meaning | Default |
| --- | --- | --- |
| `destinations.<name>.type` | Only `s3`. | required |
| `endpoint` | `https://host[:port]`, with no path. `http://` is accepted only for localhost or a loopback address. Leave it out for AWS. | AWS |
| `region` | The bucket's region. | |
| `bucket` | The bucket name. | required |
| `access_key_secret`, `secret_key_secret` | Names of the secrets that hold the credentials. | required |
| `backups.<name>.app` | The app that mounts the volume, or that the command runs in. | required |
| `volume` | For a Compose app, the key in the Compose file's top-level `volumes` (here `db-dumps`; Kedgr works out the real Docker name). For an image app, the name of a volume one of its roles mounts (`volumes: ["uploads:/app/uploads"]`). A backup has exactly one of `volume` and `command`. | one of the two |
| `command`, `service`, `role`, `timeout` | A backup of a command's output instead of a volume: see [below](#back-up-the-output-of-a-command). | |
| `destination` | A key of `destinations`. | required |
| `schedule` | Five-field cron, read in the manifest's `timezone` (UTC by default). Leave it out to run only on demand or from a deploy hook. | on demand |
| `prefix` | Where the backup's objects sit in the bucket, under `<project>/<environment>/`. | `<app>/<volume>` |
| `before` | A job (step 9) to run first. If it fails, the backup fails and nothing is uploaded. | none |
| `retention.keep` | `all`, or a number: keep that many newest successful backups. | `all` |

Create a storage credential limited to the backup bucket, store it, and consider a retention lock on the bucket so a compromised server cannot delete the history:

```bash
kedgr secret set S3_ACCESS_KEY -e prod
kedgr secret set S3_SECRET_KEY -e prod
```

A backup of a volume the app does not mount is refused, and a backup of an app that is not deployed is not part of the configuration.

#### Back up the output of a command

A database is best backed up with its own dump tool, and the dump is the backup. Name the command instead of a volume:

```yaml
backups:
  main-db:
    app: postgres
    service: postgres
    command: ["sh", "-c", "pg_dump -Fc --no-acl --no-owner -U \"$POSTGRES_USER\" \"$POSTGRES_DB\""]
    schedule: "0 1 * * *"
    destination: offsite
    retention:
      keep: 14
```

There is no dump volume and no `before` job. The agent runs the command, compresses its standard output and sends it to storage as it is written, hashing it on the way. Nothing is written to the server's disk, however large the dump is.

- **Where it runs.** `service` names the Compose service whose running container runs the command, as for a job (it may be left out when the app has one service). For an image app, `role` names the role whose environment, limits and volumes the command takes, and the command runs in a new container of the app's applied release, which needs no running replica and is removed when the command ends. Docker keeps no log of that container's output. `service` and `role` cannot be combined, and neither belongs to a volume backup.
- **Time limit.** `timeout` limits the command, from `1s` to `24h`, `1h` unless you set it. A command past it is stopped, and for an image app its container goes with it.
- **Failure.** A command that exits non-zero, writes nothing, runs out of time, or whose upload fails ends the backup: the upload is aborted, no description file is written, and nothing of it is listed. The run keeps the last lines of the command's standard error, with every secret value in them replaced, so `backup run` and the `backup:<name>` check say why, for example `command failed: exited with code 3: pg_dump: error: ...`. An encrypted backup keeps none of that output, only how the command ended.
- **The rest is the same.** Schedules, `retention`, the `backup:<name>` check with its overdue and size rules, `backup run` and the pre-deploy `backup:` hook work as for a volume. Backups of one command backup run one at a time. A command backup has no `before` job.
- **Where the objects sit.** The key is `<project>/<environment>/<prefix>/<backup>/<time>-<run id>.gz`, with `<prefix>` the backup's `prefix` or `<app>/command`. `backup list` shows `command` where a volume backup shows its volume.

#### Run, list, watch

```bash
kedgr backup run main-db -e prod
kedgr backup list -e prod
kedgr backup list --backup main-db -e prod
```

`backup run` (a `deploy` token) runs the backup now, waits for it, prints the run and **exits 0 only when it succeeded**. Backups of the same volume run one at a time: a second is refused with `409`. `backup list` (a `read` token) shows what is in storage:

<!-- kedgr-output: backup-list.golden -->
```text
BACKUP   APP  VOLUME   SIZE     FINISHED              SHA256                                                            CHANGED  SKIPPED  KEY
uploads  api  uploads  1.5 KiB  2026-11-16T10:00:03Z  0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  2        3        api/uploads/uploads/20261116T100000Z-2.tar.gz
uploads  api  uploads  12 B     2026-11-15T10:00:01Z  0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef                    api/uploads/uploads/20261115T100000Z-1.tar.gz
```

The **key** is what `restore` takes. A backup is listed only when its description file (`<same name>.json`, with the checksum and size) exists. The agent writes it after the upload finishes, so a backup that is listed is complete. An interrupted upload leaves nothing that looks like a good backup.

How a run goes: the `before` job runs and must succeed (a run of it already in progress is waited for, but a Compose command that an earlier run left running is not: the backup fails with `preparation failed: previous run may still be running`); the agent reads the volume through a read-only mount and streams a gzip tar to storage while hashing it; only then it writes the description file, records the run and applies retention (`keep: N` deletes all but the `N` newest backups of this job; objects without a description file are never touched). A failed run is recorded with a detail that starts with its step: `preparation failed`, `archive failed`, `command failed`, `upload failed` or `sidecar failed`. A backup of a command runs the command in place of the first two steps.

Volume backups run on the server that holds the volume: the Compose app's server, or the server of the image role that mounts the volume. That server's CPU architecture can differ from the agent's, for example a Raspberry Pi beside an amd64 server: the archive helper there then runs the server's own `/usr/local/bin/kedgr` instead of the agent's binary. For this, both servers need this version of Kedgr or later. When the `kedgr node` of such a server is older, the run fails with a detail that ends in `server <name> runs a different CPU architecture; update Kedgr there with kedgr setup --server <name>, then try again`; run `kedgr setup -e <env> --server <name>` from the project directory (see [Add a second server](#add-a-second-server)). A server whose Docker does not report its CPU architecture, or refuses `/version`, is refused before any helper image, volume or container is created there, with `server <name> did not report its CPU architecture` (prefixed with `backup <backup>: ` on `backup run`).

A successful volume backup says in the run's `detail` what it did not keep as it was: files that changed size while the helper read them, files that vanished before it could read them (or were replaced by another one as it opened them), and special files (sockets, devices and FIFOs), which it never archives. `backup run` prints it, for example `detail: 1 file vanished while archiving; 2 special files skipped`. `backup list` shows the number of changed files under `CHANGED`, and the vanished and special files together under `SKIPPED`, painted as a warning when a file vanished. A directory that vanished counts once. With `--json`, `backup list` shows `changed_files`, `vanished_files` and `special_files` apart, and leaves out a count of zero. A column is blank when there is nothing to count, and for backups from a release that did not count it.

<!-- kedgr-output: backup-run.golden lines=7-7 -->
```text
detail: 2 files changed while archiving
```

The archive pads files that shrank with zeros and cuts files that grew to their original size. Those archived files may contain inconsistent data, and a vanished file is not in the archive at all. Stop writes during the backup, or use a `before` job to produce a consistent copy in the backed-up volume.

A scheduled run happens once per occurrence (read in the manifest's `timezone`, see step 9), even across an agent restart, and occurrences missed while the agent was down are not made up. If a backup of the volume is still running at an occurrence, that occurrence is skipped without an alert.

#### The pre-deploy backup

The prod overlay makes every API deploy take a fresh dump first:

```yaml
apps:
  api:
    hooks:
      pre_deploy:
        - backup: main-db
```

It runs the same code as `backup run`, `before` job included. A failed backup stops the deploy before the migrations, with the reason `pre-deploy backup main-db failed: ...`. Use it where the data warrants it. It is a hook you choose, not a universal rule.

#### Safety checks

Every backup of the deployed manifest has a check, `backup:<name>`, that runs every 60 seconds and alerts on its first non-ok result:

- **Failure:** the newest finished run failed (critical, with its detail).
- **Overdue:** a scheduled backup is late (critical). An hourly backup is overdue after two hours; a daily one an hour after it should have run.
- **Changed or vanished files:** files changed size or vanished while the newest successful volume backup was being archived (warning, with the run's detail). A later successful backup with neither clears this warning. Special files alone don't warn: a socket in a data folder is normal.
- **Size drop:** the newest backup is under half the size of the one before (warning).

The `ps` table summarizes backup ages. `describe` shows each backup’s `last_success`, `age`, `size` and `last_status`.

#### Restore into a new volume

```bash
kedgr restore todo/prod/postgres/todo/main-db/20261116T010000Z-7.tar.gz --into todo-restore \
  -e prod --dry-run
kedgr restore todo/prod/postgres/todo/main-db/20261116T010000Z-7.tar.gz --into todo-restore \
  -e prod
```

`restore` needs an **`admin`** token. It streams the archive from storage into a **new** Docker volume, preserving permissions and ownership, and compares the SHA-256 and size to the description file. A mismatch fails the operation with `backup checksum mismatch` and removes the volume. A volume that already exists is refused, and so is a key without a description file. `--dry-run` shows what it would restore: the key, the new volume, the backup, app and volume, when it was taken, its size and checksum.

Restore never overwrites a live volume. It always makes a new one, and you decide what to do with it. `backup list` and `restore` read the backups of every app that was ever deployed, even after `kedgr remove`, so backups stay restorable.

A volume restore runs on the server where the target volume belongs now, according to the currently recorded manifest's placement of that app or volume. As for backups, that server's CPU architecture can differ from the agent's when both servers run this version of Kedgr or later. With an older `kedgr node` there, the restore fails with `server <name> runs a different CPU architecture; update Kedgr there with kedgr setup --server <name>, then try again` and removes the volume it created. A server that does not report its CPU architecture is refused with `server <name> did not report its CPU architecture`.

If the agent stops during a restore, the operation ends `interrupted`, and at its next start the agent removes the half-built volume (it carries the label `kedgr.restore-operation=<operation id>`).

`restore --into` refuses a backup of a command, and `restore --exec` below refuses a backup of a volume, each with a message that names the other.

#### Restore into a command

A backup of a command is restored by giving its output to a command, in a running container, with no download and no recovery volume:

```bash
kedgr restore postgres/command/main-db/20261116T010000Z-7.gz -e prod --dry-run \
  --exec postgres --service postgres -- pg_restore -U todo -d todo_check --no-owner
kedgr restore postgres/command/main-db/20261116T010000Z-7.gz -e prod \
  --exec postgres --service postgres -- pg_restore -U todo -d todo_check --no-owner
```

`--exec APP` names the app, and `--service` or `--role` says where the command runs, as for `exec` and `run`: the running container of a Compose app's service, or a new container of an image app's applied release, which gets the role's environment and volumes. `--timeout` limits the command (`1h` unless you set it). The command follows `--`. The agent streams the backup, decompressed, into the command's standard input.

`restore --exec` needs an **`admin`** token, is an operation under the deploy lock and is audited, like `restore --into`. `--dry-run` shows the backup, where the command would run and the command, and runs nothing.

- **The checksum is checked first.** Before the command starts, the agent reads the whole backup once to check its size and SHA-256 against the description file. A backup that is not what was stored is refused with `backup checksum mismatch`, and the command never runs. Then it reads the backup a second time and streams it. The backup is read twice on purpose: a restore can change data, so it must not start from a backup that turns out to be damaged. The price is the bandwidth of one more read.
- **A failure shows its cause.** A command that exits non-zero fails the restore with `restore command failed`, the exit code, and the last lines of its output, with secret values replaced. For an encrypted backup it gives only how the command ended, because the output could echo the decrypted backup.
- **An interrupted restore.** If the agent stops during a restore, the operation ends `interrupted` and says the command may have loaded part of the backup, as it may also have when reading the backup from storage failed partway (`backup storage unavailable`). Look at the target before you run it again.

The command should load into a scratch database first. To load the real one, stop its writers as in the recipe below.

Because the command's output is the backup, `restore --exec` also takes the place of the download and extraction steps of the recipe below when the backup is a command backup.

#### Encrypted backups

Set `encrypt: true` on a backup, and the agent encrypts the volume's archive or the command's output on the server, before any of it leaves for the bucket. Whoever can read the bucket sees only ciphertext. See [Manifest keys](#manifest-keys) for the release status of `encrypt`.

```yaml
backups:
  main-db:
    app: postgres
    service: postgres
    command: ["sh", "-c", "pg_dump -Fc --no-owner -U todo todo"]
    destination: offsite
    encrypt: true
```

- **The key.** The agent encrypts with a key derived from the environment's state key. The object's key ends in `.enc` (`.tar.gz.enc` or `.gz.enc`), and its description file names the state key in `key_id`: the ID that `kedgr key rotate` prints and that the file name of your saved key copy carries. `backup list --json` shows it too.
- **Restore.** `restore --into` and `restore --exec` work as for any backup: the agent decrypts on the way, and the new volume or the command gets only data that passed the check. You cannot open a downloaded encrypted backup with `tar` or `gzip`; it restores only through the agent.
- **Keeping it restorable.** Your saved copy of the current state key and the latest state snapshot restore every encrypted backup. After `key rotate` the state keeps the backup key of the old state key, sealed with the new one, and state snapshots carry it, so run `kedgr state-backup` right after `key rotate`. A state lost with no snapshot can restore only the backups of the key you still hold.
- **Errors.** A backup whose description file names a key the state does not hold is refused before anything is read, `--dry-run` included, with `backup key unavailable`. A backup that was altered, cut short, or encrypted for another object fails with `backup could not be decrypted`: no partial volume is left, and the command never starts. A command that fails while it makes or restores an encrypted backup is reported only by how it ended, such as `exited with code N` or `timed out after ...`, and never with its output, which could hold the backup's data.

Backups taken before you set `encrypt` stay as they are and still restore.

#### The PostgreSQL recovery recipe

An encrypted backup (`encrypt: true`, a key ending in `.enc`) cannot be opened with `tar` or `gzip` after you download it: it restores only through the agent, with `restore --into` or `restore --exec`. For a database, back it up with a command and load it with `restore --exec` ([Restore into a command](#restore-into-a-command)), which needs no download.

The restored volume holds `latest.dump`. Load it into a **scratch** database first, and look at it, before you touch the real one. Everything below runs from your laptop, through the agent, with an `admin` token; none of it needs a shell on the server.

`restore` has checked the archive against its description file and made the volume, but the dump has to reach the machine you run `kedgr` on. Download the same archive from your bucket with your own tool, and take the dump out of it (this works only for an archive that is not encrypted):

```bash
aws s3 cp s3://acme-backups/todo/prod/postgres/todo/main-db/20261116T010000Z-7.tar.gz .
tar -xzf 20261116T010000Z-7.tar.gz latest.dump
```

Then load it into a scratch database of the running Postgres and look at it:

```bash
kedgr exec postgres -e prod --service postgres -i -- createdb -U todo todo_check
kedgr exec postgres -e prod --service postgres -i -- pg_restore -U todo -d todo_check --no-owner < latest.dump
kedgr exec postgres -e prod --service postgres -i -- psql -U todo -d todo_check -c '\dt'
kedgr exec postgres -e prod --service postgres -i -- dropdb -U todo todo_check
```

If it looks right, load it into the real database. Stop the writers first, with Kedgr:

```bash
kedgr scale api -e prod --replicas 0 --role web
kedgr exec postgres -e prod --service postgres -i -- \
  pg_restore -U todo -d todo --clean --if-exists --no-owner < latest.dump
kedgr scale api -e prod --replicas 2 --role web
```

The last command brings the API back once the restore has finished and you have checked it, and a `deploy` of the app brings it back to the manifest's count.

The dump streams from your laptop to `pg_restore`, and the command's exit code is `pg_restore`'s. If you lose the connection halfway, the session ends but `pg_restore` may keep running in the container: look at the database before you run it again.

Recovery starts from the backup's capture time. Anything written after the last dump is lost, and missed or failed runs make that window longer.

#### Back up the agent's state

The agent's SQLite file holds its releases, history, audit log, checks and **secrets**. The agent can upload a copy of it daily. That upload is a SQLite snapshot that contains sealed secret values, with a separate metadata sidecar. Secret values stay sealed, and the key file is not uploaded, but SQLite metadata such as operation actors and secret names can still be read without the key. `kedgr state-restore` needs the key copy whose ID matches the `key_id` in the snapshot's sidecar; after a key rotation that can be an older copy (see [Save three things](#save-three-things)). Add this to the prod overlay:

```yaml
state_backup:
  destination: offsite
  prefix: berthy-state
  schedule: "17 3 * * *"
  keep: 14
```

| Key | Meaning | Default |
| --- | --- | --- |
| `destination` | A key of `destinations`. | required |
| `prefix` | Object prefix under `<project>/<environment>/`. Each segment may hold letters, digits and `._@+=-`. The default retains the name Berthy because existing snapshots use it. | `berthy-state` |
| `schedule` | Cron, read in the `timezone`. | `17 3 * * *` |
| `keep` | Snapshots to keep, 1 to 1000. | `14` |

A snapshot is a consistent copy taken while the agent keeps running, stored as `<project>/<environment>/<prefix>/<UTC time>.db` with a description file. The block belongs to the environment, so it stays in force whatever apps are deployed. A `state_backup` check alerts on a failed or overdue snapshot, and shows in `kedgr checks`.

Take one now (an `admin` token). It waits and exits 0 only on success:

```bash
kedgr state-backup -e prod
```

```text
run: 3
status: succeeded
key: todo/prod/berthy-state/20261116T031700Z.db
size: 412000
sha256: <hash>
```

Restoring a snapshot needs neither the agent nor its server (step 15). The description file names the key the snapshot needs, by ID: after a [key rotation](#rotate-the-encryption-key), a snapshot taken before it needs the old key and one taken after it needs the new one.

#### Rotate the encryption key

Every sealed value in the state says which key sealed it, so the key can be replaced without losing anything. Run, with an `admin` token that is not an agent token:

```bash
kedgr key rotate -e prod
```

```text
rotated the state key: 12 values resealed, key 3f2a9c01e4b7d210 replaces 91c0aa11bb22cc33
the previous key is kept on the server until the next state snapshot succeeds
run kedgr setup for this environment again from your machine: it saves the new key in its key folder
or, on the server, in a POSIX shell, copy it by hand and then move the file to another machine: (umask 077; set -C; sudo cat /var/lib/kedgr/environments/todo/prod/key > ~/todo.prod.key.20261122T153012Z)
```

The agent makes a new key on the server, seals every secret, held request and diagnostic again in one transaction, and records `key_rotate` in the audit log with the token that asked. It never prints a key: the IDs only name keys. Then run `kedgr setup` again from your machine: it saves the new key in `~/.kedgr/keys`, beside the copy of the old one. The last line is the way to copy it by hand (see [Copying by hand](#copying-by-hand)). Keep the old copy as long as you keep a state snapshot from before the rotation, because that snapshot opens only with the old key.

Until a regular file with the new key's expected setup filename exists under `~/.kedgr/keys`, `kedgr doctor` prints, for example:

<!-- kedgr-output: doctor.golden lines=15-15 -->
```text
warning: this machine has no saved copy of the current state key 3f2a9c01e4b7d210. Run remote kedgr setup for todo/prod from this machine without --key-file to save a copy.
```

The warning clears when a regular file exists at that filename. Doctor cannot detect a manually named copy. Leave out `--key-file`: it supplies a key to setup, and the old copy will not match the rotated server's key.

The old key stays on the server as `/var/lib/kedgr/environments/todo/prod/key.prev` until the next state snapshot succeeds with the new key. Then the agent deletes it. Until then `kedgr doctor` shows a `state_key` check. Without a `state_backup` block no snapshot runs, so the previous key stays; delete it yourself when you no longer need it. Deleting it does not cost the [encrypted backups](#encrypted-backups) made with it: the state keeps their backup key, sealed with the new key.

`key_rotation_incomplete` means the agent could not settle its key files. Keep the key file and any `<key>.next` beside it as they are: either can hold the only copy of the key the state is sealed with. Run every command in these steps, the first `--dry-run` included, with the same `-e`, `--project` and `--config` as the rotation that failed; the examples use `-e prod`. Look on the server for `<key>.next`:

- **`<key>.next` exists, or the agent could not check whether it does.** A rotation committed, or may have committed, and the agent could not put its key files in place. Every `key rotate`, `--dry-run` included, is refused with the same answer and changes nothing until the files are settled, and setup saves no copy. Find and fix what kept the agent from putting its key files in place (for example a leftover `<key>.prev.tmp` it cannot remove, a full disk, or wrong ownership). Do not restart the agent before that: it settles the key files when it starts, and it cannot open this environment while the cause remains. Then restart it and run the same `kedgr setup` command again, from this same directory and with the same environment; leave out `--new-token` if that run used it, because this run already added that admin token. If that earlier command used `--key-file`, leave `--key-file` out of this retry only: after the agent settles the rotation the saved file can still hold the old key. If the commit itself reported an error, the agent cannot tell which of the two keys the state is sealed with. It still reads every value, but stores no new one. `kedgr secret set` is refused with this same answer. Requests that need an approval are refused. State snapshots and deploys fail. `kedgr migrate` stops before it parks the environment. The output of a failed job is not kept. The restart ends this state.
- **No `<key>.next`.** The agent could not write or sync its key's folder (for example a full disk or wrong ownership), or a file from an earlier rotation is in the way of the `<key>.displaced` file described below, or the key file is a directory, a symlink or a file the agent cannot open. The key file can hold the only copy of the key the state is sealed with, so keep it and do not restart the agent. Fix the cause; move a file that is in the way somewhere else, never delete it. Then rotate again as described below.

Never replace the key file of a running agent: rotate through the agent. Setup copies the key file, and cannot tell that it was swapped underneath a running agent.

If the key file was replaced or deleted under a running agent anyway, do not restart the agent: it cannot open the state without the key it uses. A copy that setup saves now holds only the key that is on disk. Write the key in use back with a rotation: run `kedgr key rotate -e prod --dry-run`, then `kedgr key rotate -e prod`. The rotation first puts the key the agent uses back in `<key>`, so a rotation that fails after that leaves key files the agent settles when it starts; once it succeeds, the key the agent used is in `<key>.prev` and the new key in `<key>`. Before it replaces a file it finds in the key's place, it copies that file to `<key>.displaced.<id>`, named by the ID of the key it holds, or to `<key>.displaced` when the agent could not read it as its key. Such a file may still hold a key, even the one in use (for example the right bytes with another owner or mode): keep it and protect it like a key. The rotation never deletes it. Then save a copy of the new key: run remote `kedgr setup` for this environment again from this machine, without `--key-file` and without `--new-token`, and check that its `cli_key` step says `saved a copy of the encryption key in` or `the copy of the encryption key is in`.

The rotation is refused with a conflict while an operation runs or the deploy lock is held. `--dry-run` checks the same and says how many values would be sealed again, and changes nothing. Once the rotation has written the key in use to `<key>`, a crash leaves a state that one of the two keys opens completely, and the agent settles the key files when it starts again. A crash before that leaves the key files as they were, plus any displaced copy: a key file that was replaced or deleted still keeps the agent from opening this environment, as it would have before the rotation. `kedgr setup --key-file` never replaces the key of a server: rotate through the agent.

`kedgr key id FILE` prints the ID of the key a file holds, and nothing else. It reads only that file, and needs no agent, manifest or configuration. On Linux and macOS it reads a file only when you own it and its mode is `0600`, as the agent does, so on the server run it as the `kedgr` user: `sudo -u kedgr kedgr key id FILE`.

`kedgr key save FILE` puts a key copy you downloaded, for example from a password manager, in this machine's key folder, where setup keeps its copies. FILE must still have the name of the copy, such as `kedgr.todo.prod.91c0aa11bb22cc33.key`, and must hold the key with that ID. The command prints `saved PATH`, or `already saved PATH` when the same private copy is there. Like setup, it never replaces a file, and it refuses a key folder or a file in it that others can use. It leaves FILE where it is. After `saved` or `already saved`, delete the separate file you downloaded, but never the file at the printed PATH: that is your saved copy.

If the agent restarted after the key file was replaced or deleted, it runs, but that environment does not open. A request with the setup admin token in `agent.json` answers HTTP 503 (`environment_failed`) with `todo/prod: the key does not open this state`, or `todo/prod: cannot open state` when the file is gone. A token made with `kedgr token create` gets HTTP 401 until the environment opens again, because the agent keeps those tokens in the state. Put the key back from a copy. The ID to look for is the new one that the last completed `key rotate` printed or, without a later rotation, the last `key_id` that `kedgr doctor` showed. Keep the file that is there, if any, under another name, because it may still hold a key. Then check your copy, since a file name proves nothing about what is in the file:

```bash
ssh 'ops@192.168.50.5' 'sudo mv -n /var/lib/kedgr/environments/todo/prod/key /var/lib/kedgr/environments/todo/prod/key.aside'
kedgr key id kedgr.todo.prod.3f2a9c01e4b7d210.key
```

Go on only if it prints that ID. Put the copy in place as a file of `kedgr` with mode `0600` (this refuses to overwrite a file), restart the agent, and check that `kedgr doctor` answers for the environment again:

```bash
ssh 'ops@192.168.50.5' "sudo -u kedgr sh -c 'umask 077; set -C; cat > /var/lib/kedgr/environments/todo/prod/key'" < kedgr.todo.prod.3f2a9c01e4b7d210.key
ssh 'ops@192.168.50.5' 'sudo systemctl restart kedgr'
kedgr doctor -e prod
```

A snapshot taken before the rotation needs the old key. `state-restore` names the key it needs before it downloads anything: `the snapshot needs key 91c0aa11bb22cc33; kedgr.todo.prod.3f2a9c01e4b7d210.key is key 3f2a9c01e4b7d210`.

---

### Step 11. Protected environments and AI agents

The agent can control Docker, which is as good as root on the server. You may want an AI agent to **look at** production, and even **ask for** changes, but not to make them unreviewed. A protected environment does that.

#### Install the Kedgr skill

Run `kedgr skill install` from your project root to give your AI agent the
Kedgr workflows that ship with your CLI.

<!-- kedgr-output: skill-install.golden -->
```text
Installed Kedgr skill at .agents/skills/kedgr/SKILL.md
For Claude Code, use --dir .claude/skills.
```

`--dir DIR` writes to `DIR/kedgr/SKILL.md`. `--user` writes to
`~/.agents/skills/kedgr/SKILL.md` on every platform. Use
`kedgr skill print` to read the same version-stamped skill on stdout.

Run install again after upgrading Kedgr to replace a stamped file. An
unstamped file stays in place and install exits 1.

<!-- kedgr-output: skill-install-refusal.golden -->
```text
refusing to replace .agents/skills/kedgr/SKILL.md because it was not written by kedgr skill install
```

#### What `protected: true` does

- It **admits only image digests.** A human admin can pick a tag in the CLI. The agent still receives the resolved digest (step 4).
- It **holds the changes an AI agent asks for** until a person approves them. An agent token cannot list tags or resolve them, and a held deploy still carries a digest.
- It **refuses a deploy from a checkout with local changes** to `kedgr.yml`, the overlay or the app's Compose file. The release would not record what was deployed. Commit the files first.

Set it in the overlay (`protected: true` in `kedgr.prod.yml`), or in the agent's configuration (`"protected": true`, which setup writes from the manifest). Once a deploy of a protected manifest has succeeded, the agent remembers the environment as protected, even if the line is later removed.

#### Make a token for an AI agent

```bash
kedgr token create claude -e prod --agent --scope deploy
```

The `--agent` flag marks it as an agent token. It works at once, as for any token (step 6). Give the token to the AI agent's tool through an environment variable; never write it into a file. An agent token cannot make or revoke tokens, so an AI agent cannot give itself, or anyone, more access.

- `--scope read` lets the AI agent only look. This is the safe default.
- `--scope deploy` lets it ask for deploys, rollbacks, restarts, backups and so on.
- The mark does not change what the scope allows, except for commands reserved for people. **On a protected environment its changes are held.** On an unprotected environment, an agent token is served like any other token of its scope, subject to those human-only restrictions.
- An agent token can **never approve or reject**, whatever its scope.

#### What is held, and what is not

The agent checks the token and its scope as usual, then **stores the request instead of carrying it out**. Nothing changes: no operation starts and the lock is not taken. The answer is `202` with an approval id.

Held: `deploy`, `apply`, `rollback`, `restart`, `scale`, `exec`, `run`, `prune`, `remove`, `destroy`, `restore`, `ingress apply`, `secret set`, both forms of `secret generate`, `secret import`, `secret rm`, `lock acquire` and `release`, `backup run`, `job run`, `job cancel`, `cancel`, `state-backup`, `recovery resolve`, `stateful clear` and `alerts test`.

`key rotate` is not held: an agent token is refused with `an agent token cannot rotate the state key`, whatever its scope, on every environment.

`checks accept public_ports` is also never held. Every agent token is refused with `an agent token cannot accept public ports`, on protected and unprotected environments alike. A person's `admin` token is required; `checks` and `checks --cluster` remain reads.

Not held: reads; `--dry-run` (it changes nothing, so an agent gets the plan at once); and permitted requests on an unprotected environment. A request the token has no right to make is refused at once, not held.

What an agent token's CLI sees:

```bash
KEDGR_TODO_PROD_TOKEN=<claude's token> \
  kedgr deploy api -e prod --version sha256:<digest>
```

The opening of a held plan looks like this:

<!-- kedgr-output: held-deploy.golden lines=1-5 -->
```text
held for approval: 5f1c0d2a1234567890abcdef12345678 (expires 2026-11-16T12:15:00Z)
plan:
  diff:
    image    sha256:41ab1c2d3e4f… -> sha256:9f2c0d1e2f3a…   (v1.4.2 -> v1.4.3)
    web      replicas 2 -> 3
```

A held deploy or rollback carries what it changes, so the person who approves it sees the difference and not only the target: a changed command, a removed health check or a new hostname looks different from a version bump. A held rollback also names the release it returns to (`rollback_release`; a schema revert in `schema_revert`, only when it rolls back the image), and the approval is refused if that release has changed since the request.

The exit code is **`3`**: not done, not failed. With `--json` it prints the answer as JSON.

#### Ask before you deploy

A pipeline or an AI agent can ask what the agent would do with a deploy before it sends one. This needs the release that ships it, on the CLI and on the agent:

```bash
kedgr authorization deploy -e prod --json
```

```json
{
  "decision": "requires_approval",
  "reason": "protected",
  "caller": {
    "scope": "deploy",
    "agent": true
  }
}
```

It sends the token's request with `--adopt`, `--replace-existing` and `--allow-recreate` as given, and `protected` from the manifest merged for the environment (`--manifest-dir`, as for a deploy). It covers a deploy with those three options; it does not cover `--revert-schema`, which is a rollback option. The decision is one of:

- `allowed` (reason `""`): the deploy would be admitted. Without `--json` the line is `allowed`.
- `requires_approval` (reason `protected`): an agent token, on a protected environment or with a manifest that declares `protected`. The deploy would be held for a person. The line is `requires approval: the environment is protected, so a person approves this agent token's deploy`.
- `denied` (reason `token`): the token's scope cannot deploy. The line is `denied: this token cannot deploy here`.
- `denied` (reason `admin_option`): `--adopt`, `--replace-existing` or `--allow-recreate` without an `admin` token. The line is `denied: --adopt, --replace-existing and --allow-recreate need an admin token`.

The exit code is `0` for every decision, `1` when there is none (the agent cannot be reached, refuses the question, answers something the CLI does not understand, or runs an older release without this question), and `2` for a usage error. The question grants nothing and reserves nothing: a lock, a changed plan or a failed rollout can still stop a deploy that was `allowed`, and the agent checks the deploy itself again when it is sent. Asking changes nothing: no operation, approval or audit row, and it is never held.

#### Review and decide

A person with an `admin` token (not an agent token) lists, reviews and decides:

```bash
kedgr approvals -e prod
kedgr approvals --all -e prod
kedgr approve 5f1c0d2a1234567890abcdef12345678 -e prod
kedgr reject  5f1c0d2a1234567890abcdef12345678 -m "not during the freeze" -e prod
```

`approvals` lists what is waiting: id, age, time left, who asked, and a one-line summary such as `deploy api sha256:...`, `restart api/web` or `secret set DATABASE_URL`. Under the table, each deploy or rollback that has a diff lists what it changes (`<id>: changes of <app>`, then the lines of a dry run). `--all` adds the decided and expired ones, with their status and who decided. A `read` token sees each request without its plan. The **plan**, which can repeat a command line, shows only to a `deploy` token or above.

The plan is the same object that `--dry-run` of the same request prints. Read it before you approve.

`approve` shows the plan, then runs the request **as the agent that asked**, and follows the operation it starts. If it cannot read the pending approvals or the id is not there, it refuses to send the approval. Before it runs, the agent plans the stored request again. If the plan is no longer the one that was stored (for example because a release was recorded in between, which changes the diff), nothing runs, the approval is marked `failed`, and you ask for a new request. The audit log shows the agent, with `(approved by <you>)` after its name.

`reject` refuses it; nothing runs. `-m` records a reason (up to 200 characters).

- An approval is decided **once**. Approving or rejecting a decided one is refused.
- A request nobody approves **expires after 15 minutes**. `approve` then refuses with `approval expired`. Change the lifetime with `approval_ttl` in the agent's configuration, for example `"approval_ttl": "30m"` (at least `1m`).
- At most 100 requests wait at once. The next is refused with `429`. The newest 500 decided approvals are kept.
- If the agent's token was removed or lost its scope since the request, `approve` runs nothing and marks it `failed`.
- A secret's value is **never** in a plan or a summary. Every managed secret value and every token of the environment is replaced by `[redacted]` in both before they are stored or shown. This covers the secrets that were stored when the request was held, and a request that an older agent held keeps the text it was stored with. A job or backup name that no manifest can declare is shown as `[invalid name]`. The request itself, which can hold a value, is stored sealed. `approve` also refuses when only a replaced value changed since the request, so two plans that look the same can still differ.

The audit log records `approval_request:<summary>` (by the agent), then `approval_approve` or `approval_reject` (by you) or `approval_expired` (by `kedgr`).

#### Connect an AI agent through MCP

`kedgr mcp` runs an MCP server over standard input and output. A client such as Claude Code or Claude Desktop starts it itself. It calls the agent API with the token it was given, so an AI agent sees what a person sees, with the same errors and the same holds.

Put this in the client's `.mcp.json` (adjust the paths):

```json
{
  "mcpServers": {
    "kedgr": {
      "command": "kedgr",
      "args": ["mcp", "-e", "prod", "--manifest-dir", "/home/me/todo"],
      "env": { "KEDGR_TODO_PROD_TOKEN": "${KEDGR_TODO_PROD_TOKEN}" }
    }
  }
}
```

The CLI configuration file is the same one as everywhere (`token_env` names the variable). The token comes only from the environment the client runs in; MCP never reads the credential store. Use an agent token made with `kedgr token create --agent` so changes can be held for approval. It is never printed and never in a tool result. `--manifest-dir` (otherwise discovered from the working directory) is where `deploy` reads the manifest and a Compose app's file. The AI agent's `version` for `api` on prod must be a digest.

At startup, the server lists `execute_resource_command` only when `GET whoami` describes an agent token with the `deploy` or `admin` scope. Otherwise the server offers eleven read-only tools and prints one line to stderr explaining why. For example, an older agent may produce this line.

```text
kedgr mcp offers read tools only: the agent cannot describe the token; it may run an older release (upgrade it with kedgr setup)
```

For example, the v0.8.0 agent still answers `list_resources` in this mode. Restart the MCP server after upgrading the agent or changing the token so it checks write access again.

The tools:

| Tool | Same as | Inputs |
| --- | --- | --- |
| `list_resources` | `ps --all` | none |
| `list_servers` | `server list` | none |
| `describe_resource` | `describe` | `resource_name` (app key or workload reference name, with `image:`, `swarm:` or `compose:` for the workload behind a shared name) |
| `list_console_logs` | `logs` (no follow) | `resource_name` (same name forms as `describe_resource`); `role`, `since`, `grep`, `tail` (default 200, at most 1000) |
| `get_stats` | `stats` and `df` | none |
| `list_deploys` | `history` | `resource_name` |
| `get_deploy_diagnostics` | `diagnostics` | `operation_id` (needs a `deploy` token) |
| `list_backups` | `backup list` | `backup_name` (optional) |
| `wait_for_resources` | `wait --healthy` | `resource_name`; `role`; `timeout` (at most 10m, default 2m) |
| `doctor` | `doctor` | none |
| `list_approvals` | `approvals --all` | none |
| `execute_resource_command` | `deploy`, `rollback`, `restart`, `backup run`, `restore` | see below |

`execute_resource_command` takes `command` (one of `deploy`, `rollback`, `restart`, `backup_run`, `restore`) and the fields that command needs: `resource_name`, `version`, `to` (a release id), `role`, `backup_name`, `backup_key`, `into_volume`, `dry_run`, `request_id`. A field that does not belong to the command, or a missing one, is a tool error before anything reaches the agent. The eleven read tools carry read-only MCP annotations. When offered, this tool carries a destructive annotation.

Its result is one of:

- **Done or failed.** For an admitted deploy, rollback, restart, or restore, the tool follows the operation for up to 10 minutes and returns `operation_id`, `state`, and any `reason`. A recorded unsuccessful state is a tool error. Failed deploys and rollbacks also point to `get_deploy_diagnostics`.
- **Still running.** If the 10-minute limit ends while waiting for the next healthy poll, the result reports `state: "running"`.
- **Outcome unknown.** The tool retries status transport failures for up to two minutes from the start of the first status GET, within the overall 10-minute limit. If the wait ends during an unresolved read, or the agent refuses a watch request or sends an invalid status response, the tool returns an error with the admitted `operation_id`, `state: "unknown"`, and scoped `follow`, `diagnostics` and `cancel` commands. The operation may continue. `kedgr follow` watches it to its end from a shell, and a token with the `read` scope is enough for it.
- **Held.** On a protected environment: `{"status": "held for approval", "approval_id", "expires", "plan"}`. It is not an error. The AI agent must tell the person to run `kedgr approve <id>`, and must not retry. The plan of a deploy or rollback has a `diff`, and the text of the answer lists its lines (`changes of <app>:` and one line each), as the text of a `dry_run` of a deploy or rollback does. `list_approvals` shows later whether it was approved, rejected or expired.
- **Plan.** With `dry_run`: `{"dry_run": true, "plan": ...}`. Never held.
- **Answer lost.** When the connection drops after a deploy, rollback, restart or restore was sent, the tool sends the same request again, at most twice, and the agent answers with the operation it already admitted. If every answer is lost, the result is an error with `state: "unknown"` and a `request_id`. The AI agent calls the tool again with the same arguments and that `request_id`, which follows the same operation instead of starting another. A `request_id` the AI agent gave that contains the token is not returned; it calls again with the one it gave.
- **Refused.** The wrong scope, a held deploy lock, an unknown app: a tool error with the agent's message.

Some commands have no MCP tool on purpose: `scale`, `exec`, `run`, `prune`, `remove`, `destroy`, `lock`, `ingress apply`, `job run`, `cancel`, `job cancel`, `alerts test`, `state-backup`, `key rotate`, `secret`, `recovery resolve`, `stateful clear`, `approve` and `reject`. When the write tool is available, an AI agent can deploy, roll back, restart, back up and restore within its token's scope.

The server also offers three prompts. A client lists them and a person or an agent picks one. Each is a fixed walk through the tools above, filled in with its argument. A prompt only reads.

| Prompt | Argument | What it walks through |
| --- | --- | --- |
| `explain_failed_deploy` | `resource_name` | `list_deploys`, the newest failed deploy, `get_deploy_diagnostics`; then the reason, the evidence and a suggested fix. It never redeploys. |
| `troubleshoot_resource` | `resource_name` | `describe_resource`, recent `list_console_logs`, `doctor`, `get_stats` |
| `health_report` | none | `list_resources`, `doctor`, `list_backups` and the pending approvals: one summary of the environment |

A prompt that suggests a fix names a separate `execute_resource_command` call when the tool is available, with its usual holds. In read-only mode it names the `kedgr` command a person can run. Each prompt says what to do when a tool answers 403: the token's scope is too low, and the person decides whether the token gets the scope. For example, `get_deploy_diagnostics` needs a `deploy` token, so a `read` token gets a 403 there. A prompt with an unknown name or a missing argument is refused with an `invalid params` error.

---

### Step 12. The terminal UI

```bash
kedgr ui -e prod
```

A full-screen live view, built for reading first. It needs a real terminal (it refuses to start without one), works at 80×24 and up, and follows your terminal's light or dark colours. `NO_COLOR=1` turns colours off; every state also has a glyph and a word, so nothing depends on colour. It uses the same configuration and token as every other command. A `read` token shows every view. The token is never drawn, logged or written.

Without `-e`, `kedgr ui` opens the only eligible configured context or offers a picker when there are several. `--project` and `KEDGR_ENV` filter the choices; when `KEDGR_ENV` is set, a project in the current manifest selects that project. The picker lists names not in the config with a suggestion to use `kedgr context add`. If a name is configured at another URL, the notice names that URL instead. Use Page Up and Page Down to scroll the notices. Configure a name before selecting it. An older agent without hosted listing leaves the configured choices available. An explicit `-e` opens its resolved context directly.

The picker groups configured contexts by their `host` label, or by their agent URL including its path prefix. Each row shows managed app health and the latest operation named in its audit history, including the outcome. An empty audit history shows `no operations`. A failed apps read shows `health unknown`, and an unavailable operation shows `last operation unavailable`. A context that cannot be checked shows `no token`, `invalid context`, `unreachable`, `HTTP <status>`, or `invalid agent response`.

The picker shows the highlighted context's linked directory or `unlinked`. An unavailable links file leaves contexts selectable. Press `c` on a dashboard to return to the picker in the same UI invocation, including after startup with `-e`. It shows all configured contexts in the selected configuration. Selecting again opens a fresh dashboard with that context's own credentials. The previous dashboard's streams and state are closed.

The picker checks up to four configured contexts at once, using each context's own URL and token. Names shown only in notices get no status reads. Outstanding reads are cancelled when the picker closes. Press `/` to filter by host or context name, and Esc to apply the filter. The filter stays applied as status updates arrive and the terminal resizes.

With daily scans enabled, managed app details include a wrapped Checks section for the selected app's roles or Compose services. A failed checks read shows an unavailable indication and preserves previous findings. See [vulnerability checks](#vulnerabilities-in-running-images).

The header shows the environment, a badge when it is protected, and the host. Four tabs:

| Tab | What it shows |
| --- | --- |
| **Apps** | Managed apps appear by default; `a` toggles all visible workloads. The scope is shared with the Logs picker, and the pane title shows it. App is the managed key or the Docker name for an unmanaged workload; the wide table also shows Docker name, kind, roles, replicas (running/desired), health (`●` healthy, `◐` starting, `✖` unhealthy, `○` none; when an app lists more than one replica, the displayed state is a known health rather than `none`, and at least one listed replica is in that state, it shows the count, such as `✖ 1/3 unhealthy`), version and backup age. `/` filters by app or Docker name. `enter` opens details with the full service names or Compose project, replicas (including each running replica's uptime, such as `up 3h`), jobs and backups. When the agent reports ownership, deploy history appears only for managed apps. When the agent marks a workload unmanaged, `R` and `b` show the status note `restart and roll back act only on apps Kedgr deploys`. Scroll to see long names at narrow widths. `l` follows logs. Older agents without ownership metadata show all workloads and use their Docker names for history and actions. |
| **Logs** | The picker shares the Apps scope, uses the same names as Apps and shows the same multi-replica health count. It shows the Compose project when it differs from the app label and accepts either name in its filter. `a` toggles managed apps and all visible workloads in the picker. Selecting an app follows its logs: the last 200 lines and what comes, with time, source (role and the first 6 characters of the container id, such as `web.f77449`) and stream (stderr is tinted). `f` pauses and resumes following. `p` shows one replica's lines, then the next one's, then all of them. The pane shows up to the first 2 KiB of each message's sanitized text, followed by `…[truncated]` if it cuts the text. `/` greps the full retained message with a regular expression (smart case) over the last 5,000 lines. To copy the full retained text, use `kedgr logs <app> --json`. A dropped stream reconnects by itself. |
| **Server** | In a cluster of two or more servers, a server list from `GET servers` (name, role, state, availability, node and tasks): move the cursor to select a server and view its meters from `stats?server=` and disk usage from `df?server=` (there is no drain action). Below it (or full-height on one server): meters for CPU, memory, swap and every mount, load, network and disk traffic, a CPU sparkline, Docker's disk usage, and containers sorted by CPU. Each container row shows uptime (from this machine's clock), health (`○ no check` when there is no health check) and restarts (for Swarm replicas, the [ended earlier tasks](#server-and-docker-numbers) of the slot) after the name for apps this environment manages; other containers show `-` (an older agent without ownership metadata shows values for every listed workload). On a narrow terminal the metrics columns drop from the right: block I/O first, then network, memory and CPU. |
| **Approvals** | The changes AI agents asked for, those that wait first, with who asked and the time left. `enter` shows the request and its plan, and a countdown. |

The status line shows the connection (`agent unreachable — retrying in 4s` when the agent cannot be reached, keeping the last data on screen), the deploy lock, the oldest successful backup, the pending approvals and the age of the data. `?` shows every key.

| Key | Action |
| --- | --- |
| `tab`, `shift+tab`, `1`-`4` | Switch tabs |
| `↑` `↓` `j` `k`, `pgup` `pgdn` (or `ctrl+u` `ctrl+d`), `g` `G` (or `home` `end`) | Move and scroll |
| `enter`, `esc` | Open, go back |
| `/` | Filter, grep |
| `f` | Follow logs on or off |
| `p` | In the logs, show one replica's lines, then the next, then all |
| `l` | Logs of the selected app |
| `c` | Return from the dashboard to the context picker |
| `R` | Restart the selected managed app (a role picker first when an image app has several roles) |
| `b` | Roll back the selected managed app (a picker of the earlier successful releases first) |
| `a`, `x` | Approve, reject the selected pending request on the Approvals tab |
| `r` | Refresh now |
| `?` | Help |
| `q` | Quit with exit `0` |
| `ctrl+c` | Interrupt and exit `130` |

If reading or resizing the terminal fails, the UI prints `ui stopped:` with the reason and exits `1`. A cancelled context still exits `130` with no message.

#### Actions

The views only read. A change goes through one overlay, and **nothing is sent until you confirm in it**:

1. **Plan.** A restart or rollback asks the agent for the same plan `--dry-run` prints. A rollback first asks which release, from the earlier successful ones.
2. **Confirm.** The plan is drawn in a scrolling pane: the facts (app, image and its whole digest, roles, what will happen) and the full plan. A confirmation follows, with **Cancel** as the default. On a **protected** environment, a rollback and an approval also ask you to **type the environment's name** (`prod`, exactly, case-sensitive) before the confirmation can be reached. A rejection asks for an optional reason.
3. **Run.** The real request is sent. The answer is an operation (followed live), a held request ("Held for approval <id>", with the command a person runs), a result, or a refusal with the agent's message and the scope it needs (`deploy` to restart and roll back, `admin` to approve and reject).
4. **Follow.** The operation's events stream in with a spinner and the time elapsed. It ends with the result ("Restarted api in 12s"), or for a failure, the reason and the command `kedgr diagnostics <operation> -e prod`. `esc` while it runs closes the overlay and leaves a note on the status line, `operation <id> continues on the agent`: closing the view does not cancel the operation. For a roll back, and for an approved deploy, rollback or run, `c` offers to cancel it: a confirmation asks "Cancel operation <id>?" and nothing is sent until you answer "Cancel it". The agent says whether it accepted (the operation then ends as `cancelled by <you>`), held it for approval, or refused it with the reason, such as `the deploy already switched traffic`; a refusal leaves the operation going.

`esc` cancels at any time before the confirmation and sends nothing.

---

### Step 13. Update the database or the cache

CI deploys only the API. The other two apps change when you decide, usually to take a security fix.

#### Redis: a cache can be recreated

A CVE is announced for Redis. Edit `deploy/redis.yml`, bump the tag (for example to `redis:7.4.2-alpine`), commit, and:

```bash
kedgr deploy redis -e prod --dry-run
kedgr deploy redis -e prod
kedgr ps -e prod
```

The dry run shows `redis` as `recreate`. That is fine: `redis` is not `stateful`, and a cache can start empty. The API reconnects when it is back. A `deploy` token is enough.

#### Postgres: back up first, then name the recreation

The same fix for Postgres is a deliberate act, because `postgres` is `stateful`. Edit `deploy/postgres.yml`, bump the **minor** tag (for example `postgres:17.2-alpine` to `postgres:17.4-alpine`), commit, and look:

```bash
kedgr deploy postgres -e prod --dry-run
```

The plan shows `postgres` as `recreate` and a **blocker** that says the stateful app would be recreated and needs `--allow-recreate` and an admin token. Kedgr refuses to go on without them. Take a backup first, then say you mean it:

```bash
kedgr backup run main-db -e prod
kedgr deploy postgres -e prod --allow-recreate     # needs an admin token
```

The container is replaced and starts on the same `pgdata` volume, so the data stays. A **major** version change (17 to 18) cannot start on the old data directory. Plan that as a dump and restore instead.

Only an `admin` token can pass `--allow-recreate`. On a protected environment an AI agent cannot even ask for it unreviewed: its deploy is held, and the plan carries the blocker.

Dropping `stateful: true` from `postgres`, or changing its kind, is refused too, and `--allow-recreate` does not lift that. The environment keeps the designation until an admin clears it:

```bash
kedgr stateful clear postgres -e prod --dry-run
kedgr stateful clear postgres -e prod     # needs an admin token
```

---

### Step 14. Clean up

#### Prune

```bash
kedgr prune -e prod
```

`prune` needs an `admin` token. It removes images Kedgr acquired when they are unused by containers and services and unneeded by any applied app's retained releases. A removed app keeps bounded history and protects no image. Prune also removes stopped, journaled hooks and migration containers, including ones whose operation journal has expired. It leaves volumes alone.

#### Remove one app

```bash
kedgr remove redis -e prod --dry-run
kedgr remove redis -e prod
```

`remove <app>` takes an app down and removes what Kedgr created for it. It needs an `admin` token, takes the deploy lock, and needs no manifest: it works from the app's recorded release. In order:

1. **Routes and DNS records** for the app are removed. Ones Kedgr *adopted* are released, not deleted.
2. **Services.** An image app's services are deleted one by one. A Compose app is brought down (`compose down --remove-orphans`) and its project directory deleted, with everything in it.
3. **Volumes, only with `--volumes`.** An image app's named volumes, or a Compose app's non-external named volumes and attached anonymous volumes. A volume another container still uses is kept and reported.
4. **State.** The app's bindings and release are forgotten.

It **keeps** volumes by default. It also keeps the release history, the audit log and job and backup history (so `history <app>` still works), and the tunnel. A `stateful` app such as `postgres` needs `--allow-recreate` too, and its stateful designation stays after `remove` and `destroy` alike, until an admin runs `kedgr stateful clear <app>`. Removing an app that is already gone succeeds and changes nothing. A removal that stops partway is finished by running it again. `--dry-run` lists what would be deleted and what kept. The ingress connector cannot be removed this way: remove the `ingress` block from the manifest and run `ingress apply`.

**An app of your own named `ingress`.** That name is reserved for the ingress connector. A manifest that uses it for an app is refused with `app name ingress is reserved for the managed ingress connector; rename the app`, even without managed ingress. An app deployed under that name by an earlier release keeps running. Before you deploy again, take it down with `kedgr remove ingress`, then rename it in the manifest and deploy it:

- Its release history stays under `ingress`, so you cannot roll the renamed app back to an earlier release.
- An image app's volumes are named after the project and environment. Without `--volumes` they are kept, and the renamed app mounts them again.
- A Compose app's volumes are kept too. Those named after its Compose project start empty under the renamed app, unless its `project_name` is the old project, `<project>-<env>-ingress` by default. External volumes and those with their own `name:` stay the same.
- Secrets belong to the environment and stay.

An app that you delete from the manifest keeps running. `doctor` lists it as `orphan_apps`, and `remove` is how you take it down.

#### Destroy an environment

```bash
kedgr destroy --project todo -e prod --confirm todo/prod --allow-recreate --dry-run
kedgr destroy --project todo -e prod --confirm todo/prod --allow-recreate
```

`destroy` removes everything Kedgr created in the environment, as one operation under the lock (an `admin` token). `--confirm` must name the project and the environment, as `project/environment`, or the CLI refuses before it sends anything. `--allow-recreate` is required when a `stateful` app such as `postgres` is among them; without it the dry run shows a blocker and the real destroy removes nothing. In order: every app (as `remove` does, with the same `--volumes` and `--allow-recreate` rules; if any app, or the connector, cannot be removed the whole destroy is refused up front and removes nothing); managed ingress (routes, DNS records, the connector); helper containers (not helper images: those belong to the agent); stopped one-off containers; and images this environment pulled that nothing else on the agent retains.

| Flag | Meaning |
| --- | --- |
| `--confirm <project/environment>` | Required. Must equal the hosted environment. |
| `--volumes` | Apply the [volume removal rules](#remove-one-app) to every app in the environment. |
| `--allow-recreate` | Required if a `stateful` app is among them. |
| `--tunnel` | Also delete the Cloudflare tunnel when Kedgr can establish that nothing else uses it. A managed credential restricted to the environment's zones keeps the tunnel and renames it only when Kedgr recorded creating it for this environment and no peer uses it. The result names each reason it was kept. |
| `--dry-run` | Print the whole plan. Change nothing. |

**What it keeps:** every secret (including the Cloudflare token), the state database and history, the shared network, Docker objects Kedgr did not create, routes and records that are not Kedgr's, and volumes by default. It does not remove the agent or Docker: stop and remove those yourself.

For tunnel renaming and cleanup, see the [retained-tunnel completion path under Managed Cloudflare credentials](#managed-cloudflare-credentials).

---

### Step 15. Rebuild a server

A server dies. Because Git holds the manifest, and object storage holds the volume backups and the agent's state snapshots, you can rebuild it. You need three things that never lived only on that server:

- the **encryption key** you saved in step 1,
- the **storage credentials** (an S3 access key and secret),
- the **repository**.

The order:

1. **Provision** a new server with the same private address (or a new one, and change `--listen` and the CLI configuration). Kedgr does not do this part: the server, its users, its firewall and its VPN are yours.

2. **Restore the agent's state.** It needs neither an agent nor the old server. Put the Kedgr binary and your saved key (`kedgr.todo.prod.91c0aa11bb22cc33.key`, from `~/.kedgr/keys` in step 1) on the new server, find a snapshot (`todo/prod/berthy-state/<time>.db` in the bucket), and run the commands below as root. The key must belong to the user who runs `state-restore` (root here); otherwise it stops with `key file must belong to the user running this command (uid 0); it belongs to uid <owner>`. If your own machine has no copy in `~/.kedgr/keys`, get it first: run [`kedgr-vault keys get`](#get-the-keys-back-on-another-machine) if you keep it in a Bitwarden vault, or download the copy you keep elsewhere and run `kedgr key save FILE`.

   ```bash
   install -d -m 0700 /var/lib/kedgr
   chown root:root kedgr.todo.prod.91c0aa11bb22cc33.key
   chmod 600 kedgr.todo.prod.91c0aa11bb22cc33.key
   KEDGR_S3_ACCESS_KEY=<access key> KEDGR_S3_SECRET_KEY=<secret key> \
     kedgr state-restore --project todo \
       --endpoint https://s3.example.com --bucket acme-todo-backups --region eu-central-1 \
       --object todo/prod/berthy-state/20261116T031700Z.db \
       --out /var/lib/kedgr/environments/todo/prod/state --key-file ./kedgr.todo.prod.91c0aa11bb22cc33.key
   ```

   | Flag | Meaning |
   | --- | --- |
   | `--project <name>` | The project the snapshot belongs to. May be omitted when the manifest in `--manifest-dir` (otherwise discovered from the working directory) names it, or when only one project in the bucket has the snapshot's environment. |
   | `--manifest-dir <dir>` | Directory of the manifest, used when `--project` is omitted. |
   | `--endpoint <url>` | The S3-compatible endpoint. |
   | `--bucket <name>` | The bucket. |
   | `--region <r>` | The bucket's region, when the storage needs one. |
   | `--object <key>` | The snapshot's key, ending in `.db`. |
   | `--out <dir>` | Where to write the state. Created (mode `0700`) when missing, otherwise it must be empty. |
   | `--key-file <path>` | Your saved key. |

   The credentials come from `KEDGR_S3_ACCESS_KEY` and `KEDGR_S3_SECRET_KEY`. **Flags never carry them**, so they stay out of your shell history and the process list. The command downloads the snapshot and its description file, checks the size and SHA-256, and opens the result with the key. It prints the environment, the schema version, and the **names** of the stored secrets, never their values. A key that is not the one the snapshot needs exits non-zero before the download, with `the snapshot needs key <ID>; <file> is key <ID>`, and leaves nothing behind.

3. **Set up the server with the saved key.**

   ```bash
   kedgr setup -e prod --host ops@192.168.50.5 --listen 192.168.50.5:7710 \
     --key-file ~/.kedgr/keys/kedgr.todo.prod.91c0aa11bb22cc33.key
   ```

   Automatic remote setup wraps the key for the `cli_key` download. This rebuild's `--key-file` path is different: setup sends the key bytes themselves over SSH. On the server your login user stages them in a private folder in the memory-backed `/dev/shm`, and setup removes the folder when the step ends. sudo never receives the key on its input, so a sudo that records input (`log_input`) does not record it.

   Setup makes the managed parent directories traversable by the `kedgr` user, installs your key instead of making one, gives the restored state to that user, installs the agent and starts it on that state. Secrets, history and the audit log are back. If a state directory exists but no key, setup stops and tells you to pass `--key-file`; it never replaces a key that is there.

   **The tokens you made with `kedgr token create` are part of the state.** The snapshot holds their digests, so your CI and AI agent tokens work again as soon as the restored agent starts, with the values you already gave them. Only the first `admin` token lives in the agent's configuration, so setup makes a new one. A confirmed credential-store save suppresses it by default. If the save is unavailable or unconfirmed, setup prints it; `--show-token` prints it as well. A token whose expiry has passed is still refused.

4. **Check:** `kedgr doctor -e prod`.

5. **Redeploy the apps.** The new server has no containers. Deploy `redis`, then `postgres`, then `api`, as in step 4. `api` needs a digest as before. The restored state already holds the manifest, so schedules, probes and backups resume as soon as the apps exist. If you use managed ingress, run `kedgr ingress apply` to bring the connector back.

6. **Restore the data.** The new `postgres` starts with an empty database. List the backups, restore the newest dump into a new volume, and load it, as in step 10:

   ```bash
   kedgr backup list -e prod
   kedgr restore <key> --into todo-restore -e prod
   ```

   Then follow the PostgreSQL recovery recipe, and run `kedgr wait api --healthy -e prod` once the API is back.

Volumes come back **separately** from the agent's state, with `kedgr restore`. Check that the apps recovered, deploys work, alerts reach you, and the next scheduled backup runs.

Practise this on a test server before you need it.

#### Move a Berthy server to Kedgr without a state snapshot

Use this procedure to move a Berthy v1.0.1 server to Kedgr when an environment has no `state_backup` snapshot. If the environment has a snapshot in object storage, follow the snapshot path in the [v2.0.0 release notes](https://github.com/fredimachado/kedgr/releases/tag/v2.0.0) and [step 15 above](#step-15-rebuild-a-server) instead.

**Before you start.** Find each hosted environment's saved 32-byte encryption key copy for `kedgr setup --key-file`. Berthy v1.0.1 saved remote copies in `~/.berthy/keys/` (`%USERPROFILE%\.berthy\keys\` on Windows) as `berthy.<project>.<environment>.<key-id>.key` and stored the server copy at `/var/lib/berthy/environments/<project>/<environment>/key`. Kedgr keeps the same 32-byte key format and key ID, stores the server copy at `/var/lib/kedgr/environments/<project>/<environment>/key`, and saves remote copies in `~/.kedgr/keys/` (`%USERPROFILE%\.kedgr\keys\` on Windows) as `kedgr.<project>.<environment>.<key-id>.key`. You can pass the saved `berthy.<project>.<environment>.<key-id>.key` file directly to `--key-file`. A successful setup does not guarantee a new copy under `~/.kedgr/keys/`: read the `cli_key` step result for the saved path, and keep the original Berthy key copy if `cli_key` reports `not saved`. Rename your repository's manifest files from `berthy.yml` / `berthy.<env>.yml` to `kedgr.yml` / `kedgr.<env>.yml` (and any other repository renames from the v2.0.0 release notes) before running setup.

1. **Stop and disable `berthy.service` on the server.**

   ```bash
   sudo systemctl disable --now berthy.service
   ```

   Berthy v1.0.1 installed `/etc/systemd/system/berthy.service`. Stopping the agent leaves running apps, volumes, the overlay network and the tunnel connector running. Stop `berthy.service` before copying any state file: the agent opens `state.db` in SQLite WAL mode (`PRAGMA journal_mode=WAL`), and copying an open database can leave an inconsistent copy.

2. **Copy each environment's `state.db`, and the cluster state and key, as `root`.**

   Each destination must be fresh so a retry never overwrites live Kedgr state or resets its ownership:

   ```bash
   sudo sh -eu -c '
     dst=/var/lib/kedgr/environments/<project>/<environment>/state
     if test -e "$dst"; then
       echo "destination $dst already exists; refusing to overwrite it" >&2
       exit 1
     fi
     install -d -o root -g root -m 0700 "$dst"
     install -o root -g root -m 0600 \
       /var/lib/berthy/environments/<project>/<environment>/state/state.db \
       "$dst/state.db"
   '
   ```

   Repeat for every environment hosted on the server that has not moved yet. If you are retrying after a partial run (for example, setup succeeded for the first environment and failed for the second), check which environments have already moved before copying anything: an already-moved environment already has its state directory under `/var/lib/kedgr/environments/<project>/<environment>/state` (check as root) and answers `kedgr doctor -e <env>`. Leave those environments alone and copy only the ones that have not moved.

   **Server-wide cluster state and key.** Berthy v1.0.1 also keeps server-wide cluster state and its own 32-byte key at `/var/lib/berthy/cluster/state/state.db` and `/var/lib/berthy/cluster/key` (holding server monitor check history and encrypted server alert credentials). Kedgr stores them at `/var/lib/kedgr/cluster/state/state.db` and `/var/lib/kedgr/cluster/key`. Before the first `kedgr setup`, if `/var/lib/berthy/cluster/state/state.db` and `/var/lib/berthy/cluster/key` exist, copy **both** into a fresh `/var/lib/kedgr/cluster` as root-owned mode `0600` files:

   ```bash
   sudo sh -eu -c '
     dst=/var/lib/kedgr/cluster
     if test -e "$dst"; then
       echo "destination $dst already exists; refusing to overwrite it" >&2
       exit 1
     fi
     install -d -o root -g root -m 0700 "$dst" "$dst/state"
     install -o root -g root -m 0600 /var/lib/berthy/cluster/key "$dst/key"
     install -o root -g root -m 0600 /var/lib/berthy/cluster/state/state.db "$dst/state/state.db"
   '
   ```

   During `kedgr setup`, `keyPreparation` checks that `/var/lib/kedgr/cluster/key` is 32 bytes (if `cluster/state/state.db` is present without `cluster/key`, setup stops with `/var/lib/kedgr/cluster/state has state but no key: restore the matching cluster key at /var/lib/kedgr/cluster/key`), keeps that key instead of generating a new one, and hands the root-owned cluster directories, `state.db` and `key` to `kedgr`.

   Every copied `state.db` **must** be owned by `root` and be a regular file with mode `0600` (one link; do not preserve the `berthy` owner with `cp -p` or `cp -a`, and do not hard-link or symlink it). During `kedgr setup`, `keyPreparation` repairs root-owned state directories and hands root-owned files inside them to the `kedgr` user, and leaves files owned by any other user alone — a copy that kept the `berthy` owner would stay unreadable to `kedgr`. When the agent starts, it also refuses any state file that is not a private `0600` regular file owned by `kedgr` with a single link.

   **SQLite WAL files.** After a clean stop of `berthy.service`, SQLite checkpoints the WAL and removes `state.db-wal` and `state.db-shm`, leaving `state.db` alone. Check both `/var/lib/berthy/environments/<project>/<environment>/state/` and `/var/lib/berthy/cluster/state/` after stopping `berthy.service`. If `state.db-wal` or `state.db-shm` is still there, do not leave them behind (dropping a non-empty WAL can lose committed writes): copy them beside `state.db` with the same `root:root` owner and `0600` mode, or stop and find out why `berthy.service` did not close cleanly. The end-to-end test harness rehearses copying `state.db`, `state.db-wal` and `state.db-shm` after a `SIGKILL` stop, though that case has not been run by hand on a live server.

3. **Run `kedgr setup` once per environment, and restore server alert destinations if configured.** From each environment's repository directory:

   ```bash
   kedgr setup -e <env> --key-file ~/.berthy/keys/berthy.<project>.<env>.<key-id>.key
   ```

   When the manifest has a `servers` block (one server, or a cluster with `agent: true`), setup reads the SSH target from `servers` and, on the first environment before `/etc/kedgr/agent.json` exists, uses `--listen` if given, else the server's `kedgr_address`, else its `address`, on port `7710`. If an environment's manifest has **no `servers` block**, pass `--host USER@SERVER` (and `--project <project>` if there is no `kedgr.yml` in the directory). On the **first** environment set up on the server (when `/etc/kedgr/agent.json` does not exist yet), if `--host` matches no listed server's `ssh` or the selected entry has no `address`, pass `--listen ADDRESS:PORT` too. Later environments on the same server reuse the `listen` address already in `/etc/kedgr/agent.json`, so only `--host` is needed when their manifest has no `servers` block.

   Setup installs the saved key, hands the root-owned environment and cluster state to `kedgr`, writes `/etc/kedgr/agent.json` (with a new first admin token, as in the snapshot path above), starts `kedgr.service` and tries to save a Kedgr key copy under `~/.kedgr/keys/`. Check the `cli_key` step output: on success it prints `saved a copy of the encryption key in <path>` (or `the copy of the encryption key is in <path>`); if it prints `not saved: <reason>; run setup again once that is fixed` (for example because `~/.kedgr/keys` failed privacy checks), keep the original Berthy key copy and follow setup's next step to fix it and rerun setup.

   **Server alert destinations in `/etc/berthy/agent.json`.** `kedgr setup` never reads `/etc/berthy/agent.json`, so any `cluster.alerts` block (`reminder`, `telegram` with `chat_id` and `bot_token_secret`, `webhook` with `url_secret` and optional `headers_secret`) is not carried into `/etc/kedgr/agent.json` automatically. If `/etc/berthy/agent.json` had a `cluster.alerts` block, write those same destination settings into a YAML file (see [The other setup options](#the-other-setup-options)) and apply them with `kedgr setup --cluster-alerts FILE` (on the first setup or a follow-up run). When you copied the cluster state and key in step 2, the secret values named by those channels are already in `/var/lib/kedgr/cluster/state/state.db`; you only need `kedgr setup --cluster-secret NAME` if you did not copy cluster state or want to replace a credential.

   Check each environment with `kedgr doctor -e <env>` and `kedgr ps -e <env>`: your apps, release history, secrets, audit log, API tokens from `token create`, scheduled jobs, backups and checks come back. Before you remove anything, list the channels in the `cluster.alerts` block of `/etc/berthy/agent.json` (`telegram`, `webhook`). For **each** of them, `kedgr doctor -e <env>` must show its check (`cluster_telegram`, `cluster_webhook`) as OK. A channel you left out of the new file has no check at all, so a missing row means it was not restored.

4. **Compare the current manifest with each applied release, then redeploy each app and run `kedgr ingress apply`.**

   **Expect `drift:<app>` warnings until each app is redeployed.** Services Berthy deployed keep their `berthy.*` service and container labels (`berthy.app`, `berthy.environment`, `berthy.operation`, `berthy.project`, `berthy.role`) until Kedgr redeploys them. Kedgr's drift check ignores only `kedgr.*` labels, so `drift:<app>` warns in `kedgr checks`, `kedgr doctor` and `kedgr describe <app>` for each `berthy.*` label until the app is redeployed:

   ```text
   <app>/<role>: service label berthy.<key> "<value>", release says none
   <app>/<role>: container label berthy.<key> "<value>", release says none
   ```

   Redeploying each app replaces those labels with `kedgr.*` and clears the warning.

   **Redeploying uses the current manifest.** `kedgr deploy` always sends the manifest in your current checkout, not the manifest stored with the applied release. If the manifest changed after the running release was deployed, distinguish two kinds of commands inside the image:

   - **Commands run during the deploy itself** (`migrations`, `hooks` under `pre_deploy` and `post_deploy`, and a job named in the `before` of a volume backup that a `pre_deploy` or `post_deploy` hook runs (see [The pre-deploy backup](#the-pre-deploy-backup))): redeploying the running digest runs those commands against the old image during the rollout. If that image does not implement the command (for example, it ignores the arguments and starts its web server instead), the deploy holds the deploy lock until the command times out (for example `schema version command timed out` or `migration apply timed out`).
   - **Jobs invoked only on a schedule or on demand** (`jobs` not called by a deploy backup hook): these do not run during the deploy itself, so an incompatible job command lets the deploy finish and then fails later when the schedule fires or someone runs `kedgr job run`.

   Compare your current manifest with each applied release before redeploying. `kedgr history <app>`, `kedgr describe <app>` and `kedgr config show` do not print the applied release's stored manifest (`history` shows release IDs, digests, tags, commits and schema versions; `describe` shows live roles, images, jobs, backups and drift; `config show` prints only the local checkout's merged manifest). Instead, run a dry-run field diff:

   ```bash
   kedgr deploy -e <env> --dry-run --diff
   ```

   Without an app name, `kedgr deploy` keeps each image app's running digest and compares the current manifest against the applied release field by field — including `migrations`, `hooks`, `jobs`, `backups`, `probes`, roles and environment. For a single image app, pass its running digest from `kedgr history <app> -e <env>`:

   ```bash
   kedgr deploy <app> -e <env> --version <digest> --dry-run --diff
   ```

   If the diff adds or changes `migrations`, `hooks`, `jobs` or other commands that the running image does not support, either deploy a newer image that supports them or recover the compatible manifest contents before redeploying. Do not simply check out the commit recorded in `kedgr history <app> -e <env>` and deploy: a Berthy-era commit restores the old `berthy.yml` / `berthy.<env>.yml` filenames, and a release marked `(modified)` cannot be reconstructed from its commit alone. Use that commit as a starting point to recover the compatible manifest contents, apply the Kedgr filename changes (`kedgr.yml` / `kedgr.<env>.yml`), and run `kedgr deploy ... --dry-run --diff` again before redeploying. Once each app is redeployed, run `kedgr ingress apply -e <env>` if the environment uses managed ingress.

**Afterwards.** Leave Berthy's files on the server — including `/etc/berthy` and `/var/lib/berthy` — until every hosted environment answers under Kedgr (`kedgr doctor` and `kedgr ps` pass), every app has been redeployed, jobs, backups and checks have resumed, and every channel listed in `/etc/berthy/agent.json`'s `cluster.alerts` block shows its own OK check in `kedgr doctor` as checked in step 3 (and `kedgr checks --cluster` answers). Never delete `/etc/berthy` or `/var/lib/berthy` before the move and every configured server alert channel are verified. Once everything runs under Kedgr, you can remove the old Berthy install on the server:

- `/usr/local/bin/berthy` (and `/usr/local/bin/berthy.prev` or `/usr/local/bin/berthy.setup-probe` if present),
- `/etc/systemd/system/berthy.service` (then run `sudo systemctl daemon-reload`),
- `/etc/berthy`,
- `/var/lib/berthy`,
- and, if nothing else uses it, the `berthy` system user (`sudo userdel berthy`).

**Rehearsal status.** The end-to-end test harness (`test/e2e/scenarios/98-pre-rename-data.sh`) rehearses the core environment copy steps against a real Berthy v1.0.1 agent and the current Kedgr agent: stopping v1.0.1 cleanly (`SIGTERM`, confirming `state.db-wal` and `state.db-shm` are absent), copying `state.db` alone as a fresh `0600` file, starting the current agent on it, and verifying the persisted read token, the deployed app, `berthy.*` label drift clearing on redeploy, refusal of the old config-only token, and secret deployment; and stopping v1.0.1 with `SIGKILL` (confirming a non-empty `state.db-wal` and `state.db-shm` stay), copying all three files as fresh `0600` files, starting the current agent against a Berthy-labelled workload, and verifying the recovered last writes, managed app, `berthy.*` label drift clearing on redeploy, old-token refusal, and secret deployment. Stopping and disabling `berthy.service`, the root-owned environment `state.db` copy (and `keyPreparation`'s `root`-to-`kedgr` hand-off), and running `kedgr setup` per environment were run once by hand on 2026-12-07 on a server hosting two environments (neither with `state_backup`), moving from Berthy v1.0.1 to Kedgr v2.0.0. Copying the cluster state and key, and restoring the server alert destinations, were checked against the code only; neither the end-to-end test harness nor the 2026-12-07 hand-run covered them.

#### Move an environment to another server

When the old server still runs, `kedgr migrate` moves an environment to another server in one command. A `--host` matching exactly one listed server's `ssh` uses that server's name, default listen address and Swarm address, just like `--server`. Matching is byte for byte, without alias, DNS or user normalization. Duplicate matches are refused with exit 2 and the matching keys; use `--server` to choose. Name matching and ambiguity checks also apply to `--abort` and `--cleanup`. Abort reads the installed agent's listen address for its discard probe, even when it differs from the manifest defaults. An unmatched `--host` keeps its usual behavior. Use the same `--host` or `--server` and `--listen` you would give `kedgr setup` for the new server:

```bash
kedgr migrate -e prod --host ops@192.168.50.6 --listen 192.168.50.6:7710 --dry-run
kedgr migrate -e prod --host ops@192.168.50.6 --listen 192.168.50.6:7710
```

The CLI configuration must name the old server's agent by IP address, and the command needs the environment's `admin` token and the saved key copy from step 1. Like `setup`, it uses your own `ssh` to prepare the new server.

It moves an environment whose cluster has one server. In a cluster of several servers, each step of a move is refused with `kedgr migrate moves an environment whose cluster has one server` before it changes anything. This holds for a move that began while the cluster had one server too.

**What moves.** The agent's state (history, releases, settings, secrets and the audit log), the encryption key, every token (the ones in the state and the ones in the old server's `agent.json`, with their scopes, expiry and revocation), and each volume the apps use that passes two checks on the volume itself. First, this environment created it, which one of three marks on the volume shows. Its Compose project label (`com.docker.compose.project`) names the Compose project of one of the environment's Compose apps. Or it has no Compose project label and its name is the one Kedgr derives for a volume an image app's release declares; a volume of that name that a Compose project outside the environment created stays. Or it carries the environment's own `kedgr.project` and `kedgr.environment` labels, as a restore writes them. Second, it holds its own data: the `local` driver, with no `device` option and no `o` option that contains `bind`, such as `bind` or `rbind`. What a Compose file declares does not decide it: a volume that one of the environment's Compose apps created and another uses as `external: true` passes, and moves once. The copies go through your machine. The new server pulls each image by the digest that ran on the old server, so it starts the same releases. A Compose service starts from the exact image it ran before, even if its tag has since moved. A service that had no container on the old server, such as a one-shot that exited and was pruned, or one scaled to 0, stays without one until the next deploy.

**What does not move.** A volume that fails either check stays on the old server, and `--cleanup` leaves it there too. Bind mounts, anything you set up on the server by hand (users, firewall, VPN, cron), and the backups in object storage stay where they are as well. Run `--dry-run` first: its `volumes to copy` line names each volume that moves, and a line `volume <name> stays on the old server: <reason>` names each one that does not, with its reason: `created outside this environment` when no mark shows the environment created it, `bind-backed` for a `device` option or a `bind` mount option, `driver <name>` for another driver, or `driver` alone when the driver's name is not one Docker gives a volume plugin. The dry run is how to check a particular volume. The new server starts without containers of its own and gets the apps' containers from the move.

**Downtime.** The apps are down from the moment the old server stops them until they are healthy on the new server. There is no read-only phase.

**The steps.** `migrate` probes and prepares the new server, stops the apps on the old one (`park`), copies the state and the volumes, pulls the images, and checks that the new server holds a complete, verified copy. Only then does the old server hand the environment over (`retire`). The new server takes over, starts the same releases, records that the move finished, and the CLI configuration is pointed at it. On a terminal, the progress line names the current step and shows the volume and its place in the list during copies (`volumes: copying <volume> (2 of 3)`), with the duration at the end of each finished step line. The output ends with the next steps; when the move restarted a stateful Compose app, it also prints `if kedgr doctor reports drift for a stateful Compose app after the move, deploy it once with --allow-recreate`.

**The fence is the retire.** A failure before it starts the apps on the old server again from its local images, removes the volumes the new server imported, and leaves the CLI configuration pointing at the old server: the output says `the move stopped; the environment runs on the old server again`. The new server keeps its stopped copy, which is the moved state, the environment's key and its running agent, so the next `kedgr migrate` can retry; the output then also says `the new server keeps this move's stopped copy and the environment's key for a retry; kedgr migrate --cleanup with the new server's --host or --server removes it`. If you will not retry against that server, run `kedgr migrate --cleanup` with its `--host` or `--server`; it first checks with the old server that the move was given up. After the retire the move only goes forward: run `kedgr migrate` again with the same flags to finish it. It picks up where it stopped. Never deploy to finish a move.

**`--dry-run`** shows where a move stands and what the next run would do, and changes nothing on either server. Before it stops the apps, a new move checks that no app's applied release pins `placement.server` to a server other than the name the new server's agent will have (the existing `/etc/kedgr/agent.json` `server` when set, else the manifest server key selected by `--server` or a matching `--host`, else the new server's host name, matched by exact name). If any app does, the dry run and the move both stop at `decide` and print `app <name>: its placement names server <pinned>, but the new server's agent is named <target>: deploy the app without placement.server before the move` (or `servers <list>` when roles of one app name several; for the managed `ingress` connector, `app ingress: its placement names server <pinned>, but the new server's agent is named <target>: remove ingress.cloudflare.placement.server and run kedgr ingress apply before the move`) for each one, and nothing is stopped; deploy each named app without `placement.server` (or remove `ingress.cloudflare.placement.server` and run `kedgr ingress apply`) before moving. It also checks every role (and the managed `ingress` connector) placed by `placement.labels` or `placement.every_server` with `labels` against the new server's Swarm node labels plus `kedgr.server=<target>` (key exact, value without case; on a dry run where Docker is not installed or Swarm is not active yet, the node has no other labels). If any required label is missing or has another value, the dry run and the move both stop at `decide` and print `app <name> role <role>: its placement needs labels <k=v, ...>, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move` (or for the managed `ingress` connector, `app ingress: its placement needs labels <k=v, ...>, which the new server's node lacks: label the new server's node with docker node update --label-add, or remove ingress.cloudflare.placement.labels and run kedgr ingress apply, before the move`) for each one, and nothing is stopped; add the labels to the new server's Swarm node with `docker node update --label-add`, or deploy the role without `placement.labels` (or remove `ingress.cloudflare.placement.labels` and run `kedgr ingress apply`), before moving. If Docker is installed on the new server but not running, the dry run does not refuse on labels and prints `Docker does not run on the new server, so its node labels could not be checked; the move checks them before it stops the apps`, while the move checks them once it has prepared the server. If the old server's agent is older than this release and does not report placement pins or labels, the move is not refused and the dry run prints `the agent on the old server cannot report placement pins or labels, so they could not be checked`. It also checks that the new server holds no volume with the name of one it would copy, other than a volume an earlier attempt of this move imported there and that the move discards first. If it does, the dry run and the move both stop at `decide` and print `volume <name> exists on the new server and was not created by this move: remove it by hand if it holds nothing you need` for each one, and nothing is stopped. A new server without Docker holds no volumes, so the check passes. If Docker is installed but not running, or the new server's `kedgr` is older than this release, the dry run says it could not check, and the move checks once it has prepared the server. A new move also checks, before it changes anything on either server, that a stopped copy an earlier attempt left on the new server is encrypted with the old server's current key. After `kedgr key rotate` it is not, and the dry run and the move both stop at `destination` with `the new server holds a stopped copy of an earlier attempt, encrypted with a different key: remove it with kedgr migrate --cleanup first`; run that with the new server's `--host` or `--server`, then move again. **`--abort`** starts the old server's apps again before the retire, and removes the volumes the new server imported, if it can reach it; the stopped copy stays there until `--cleanup` removes it. After the retire there is nothing to abort.

**Until the move finishes**, the new server refuses deploys, rollbacks, restarts, scaling, removal, adoption and secret changes with `this environment is arriving from another server; finish it with kedgr migrate`. `exec`, `run`, jobs, backups and key rotation wait as well, so scheduled jobs and backups on the new server fail until the move finishes. The old server refuses changes once it has handed over (`the environment moved to another server`). If an app cannot start on the new server after the retire, fix the cause outside the environment (host resources, a port held by something else, DNS) and run `kedgr migrate` again.

**If the run stops with `the app isn't ready on the new server, or its state couldn't be read`**, an app that `migrate` already started isn't healthy but still has services or containers there, or the agent could not read its state, so the move does not start it a second time. Fix the cause and run `kedgr migrate` again, or first remove what the app left on the new server, and the next run starts the app again: all services of an image app with `docker service rm`, or all containers of a Compose app with `docker rm -f`, and keep the volumes.

**A Compose service must start from its recorded image.** The start is refused before anything runs when a container that was created from the Compose file's own `image:` reference is still there, another replica of its service is missing, and that reference does not name the recorded image on that server. A container that an earlier attempt created directly from the recorded image does not cause this refusal: Kedgr creates the missing replica from the recorded image too. After the start, Kedgr checks that every container of the services it started runs its recorded image, and the start fails if one does not or if that cannot be read. Kedgr leaves the containers as they are, so one on another image keeps running with the app's volumes. In both cases, remove the containers the message asks for on that server and keep the volumes. Then run `kedgr migrate` again, or `kedgr migrate --abort` when the old server is restoring. The next start creates the containers from the recorded image, even if the local tag still points to another one.

**If the old server is lost after the retire**, point the environment's entry at the new server and run `migrate` again, without `--host`. The entry must name the new server by the address the move recorded for it, the `--listen` you gave the move, as an IP address:

```bash
kedgr context add --project todo -e prod --url "http://192.168.50.6:7710" --token-env KEDGR_TODO_PROD_TOKEN
kedgr migrate -e prod
```

The run needs the environment's `admin` token. The move carried the tokens, so the token you used with the old server works on the new one. The CLI reads the variable the entry names (`--token-env`) first. The credential store files a token under the entry's URL as well as its project, environment and variable, so a token saved for the old server's URL is not found under the new one. Set the variable to the token, or add `--save-token` to the `context add` above and give it the token when it asks.

What the run does depends on the copy the new server holds:

- **It has taken over and the move has not finished.** `migrate` asks the new server to take over (`activate`) right after the retire. The run starts the apps on the new server, finishes the move there, and says `the move finished on this server; the old server was not told, so its stopped copy stays there until you remove it by hand`. An entry that reaches the new server at another IP address or port is refused with `this copy was moved to a different server; select that server`. An entry that names it by host name is refused as well, because a host name cannot be compared with the recorded address. Use the recorded IP address and port, and do not change the new server's address before this run.
- **It has not taken over yet.** The run refuses with `the configured server holds a copy that has not taken over yet: finish the move from the old server`. The new server cannot finish this move alone, and it cannot be aborted: only the old server can finish it. Point the entry back at the old server and run `migrate` with the same flags once it is back.
- **The move has already finished there.** There is nothing left to finish. Without `--host` or `--server` the run stops with its usage error. With the new server's `--host` (or `--server`) and `--listen` it says `the environment is already on the new server`.

**If the old server comes back** after the new server finished the move alone, its stopped copy still waits for the new server's seal, and `--cleanup` refuses it until it has one. Point the entry back at the old server with `context add` and its old URL, and run `migrate` with the same `--host` (or `--server`) and `--listen` you used for the move. It delivers the seal the new server stored, without starting anything, and points the entry at the new server again. Deliver the seal before you start another move from the new server: that move discards the stored seal, and an old server still waiting for it keeps its stopped copy, which `--cleanup` refuses and you must remove by hand. Then run `migrate --cleanup` against the old server.

**If the new server is lost for good after the retire**, the old server cannot take the environment back. It still holds the stopped copy and the volumes, but no Kedgr command starts them again:

- `migrate` goes only to the server the move recorded. Another one is refused with `the environment moved to <address>: select that server to finish the move`. A replacement at the same address is refused with `the selected server does not hold this move's copy`.
- `migrate --abort` is refused with `the environment already moved to <address>: run kedgr migrate again to finish`.
- The old server refuses deploys, volume backups and state snapshots, and `kedgr setup --remove` refuses the copy.
- `migrate --cleanup` refuses the copy while the old server has no record that the move finished. **Once it has that record, cleanup works, even with the new server gone, and removes the volumes the move copied. Do not run it before you have your data back.**

The way back is to [rebuild the environment](#step-15-rebuild-a-server) from object storage, on a server that does not hold it yet. The old server does not qualify: `state-restore` refuses a state directory that is not empty. Use the newest state snapshot:

- **The move had not finished.** The newest snapshot and volume backups are from before the move, because neither server makes one while a move is under way. The snapshot knows nothing of the move, so the rebuilt agent accepts deploys.
- **The move had finished.** The new server's own snapshots and backups are in the same bucket, if any ran before it was lost. A rebuilt agent accepts deploys from one of those too.

What changed after the last backup is not in it. The old server's volumes hold the data as it was when the move stopped the apps, but `kedgr restore` reads only backups in object storage. To use those volumes, copy the data off the old server yourself, as root, with Docker. If the move had not finished, you also remove that copy by hand once you no longer need it.

So before you start a move, take a state snapshot and a backup of each volume you cannot lose, check that each one succeeded, and check that you have the saved key and the storage credentials:

```bash
kedgr state-backup -e prod
kedgr backup run main-db -e prod
```

Without a state snapshot there is nothing to rebuild from. You would set the environment up as a new one, enter its secrets again and deploy each app again.

Do not restore either server from a VM snapshot taken while a move was under way.

**The next deploy** of a Compose app keeps its containers unchanged when the move started each service under its own image reference (either already tagged at that digest or tagged from the pulled digest when the tag was absent locally). Only a service that fell back to a pins override — because the local tag already pointed to another image, the repository differed, the reference could not be retagged, or the environment was moved before this release — shows drift until the next deploy recreates it once; for a stateful Compose app that deploy needs `--allow-recreate` from an admin, once.

**Remove the old copy with `--cleanup`.** Once the new server has taken over and your CLI configuration points at it, run cleanup against the old server:

```bash
kedgr migrate --cleanup -e prod --host ops@192.168.50.5 --dry-run
kedgr migrate --cleanup -e prod --host ops@192.168.50.5
```

It refuses a copy whose move has not finished, and a server your CLI configuration still points at. It first removes the environment's stopped one-off containers. These are the hook, migration and command containers whose labels name this project and environment (`kedgr.project`, `kedgr.environment`) and mark them as one-off (`kedgr.oneoff`). A one-off container that is still running is kept and named. `--dry-run` names the containers it would remove. Cleanup removes only the volumes whose identity matches what the move recorded. A volume replaced since is kept and named with `kept: this volume was replaced after the move`. Then it removes the environment's state, key and now-empty directory under `/var/lib/kedgr/environments/<project>`. It removes the project's directory if it is also empty, with no other environments left in it. When that was the server's last environment, it stops and disables `kedgr.service` and moves `/etc/kedgr/agent.json` aside as `agent.json.retired-<time>`. The images the environment used, any container without the required labels, and the network of an environment whose agent is retired all stay on the old server. When other environments stay, cleanup removes the network if nothing uses it. An interrupted cleanup resumes from its record on the server when run again.

A purge of large volumes goes on when the command is interrupted or loses its connection. Run the same command again when it has finished. Until then the command stops with `an earlier purge of the moved volumes is still running: run kedgr migrate --cleanup again when it has finished`. A `kedgr` older than the old server's agent does not wait for a purge that takes more than 10 seconds: it stops without removing the state, and the same command finishes the cleanup once the purge has ended.

Cleanup asks the old server's agent with the token your CLI configuration finds for the environment. A cleanup that has not yet recorded the removal needs `kedgr.service` running there, even when the volumes are already purged. The old server knows only the tokens from before the move, so it refuses a token you made on the new server since, and cleanup stops with `the old server does not accept the token of the local CLI configuration`. For that one command, set the variable the entry names (`--token-env`) to an `admin` token from before the move. The CLI reads the variable before the credential store.

Run the same command against the new server to remove the stopped copy a move left there when it was given up. Cleanup asks the server your CLI configuration points at, which must be the old server the copy came from, whether it gave the move up, and refuses while it still holds that move: `the server this copy was moved from still holds the move: finish it with kedgr migrate, or give it up with kedgr migrate --abort, before cleanup removes this copy`. Cleanup asks both servers with the same token. If one of them refuses it, cleanup removes nothing and stops with `this server does not accept the token of the local CLI configuration`, or with the same text for `the server this copy was moved from`. For that one command, set the variable the entry names to an `admin` token that both servers accept. If the environment has moved on to a third server since, your configuration names that one, and cleanup refuses with `the local CLI configuration does not name the server this copy was moved from`. Write a second configuration file whose entry names the server the copy came from, by the IP address and port of that move, and pass it with `--config`. That server's agent must still answer, and the variable must hold such a token:

```bash
kedgr context add --project todo -e prod --url "http://192.168.50.5:7710" --token-env KEDGR_TODO_PROD_TOKEN --config first-server.json
kedgr migrate --cleanup -e prod --host ops@192.168.50.6 --config first-server.json
```

Cleanup of this copy removes no container. It removes only the volumes that move imported, then the state and key, and retires the agent when that was the server's last environment. `kedgr setup --remove` refuses this copy, as it refuses the old server's, and names `kedgr migrate --cleanup`. If the old server is gone for good, cleanup cannot confirm that the move was given up and refuses as well, so you remove the copy by hand.

### Add a second server

One Kedgr agent can manage a Docker Swarm cluster of several Linux servers. One server runs the control agent and is a Swarm manager (`agent: true`). Every other server runs `kedgr node`, a small service that gives the agent access only to Kedgr's own containers, volumes and Compose projects on that server.

#### Declare the cluster in the manifest

List every server under `servers` in the environment overlay (for example `kedgr.prod.yml`). As soon as `servers` has two or more entries, they form one cluster:

- Exactly one entry must set `agent: true` (`servers: exactly one server sets agent: true in a cluster of several servers`). That server runs the agent and is always a Swarm manager (`manager: true` cannot be combined with `agent: true`).
- Every entry must set `address` to its private or VPN IP address (`servers.<name>.address: required in a cluster of several servers`). Docker Swarm keeps using `address`.
- Optional `kedgr_address` is the private or VPN IP Kedgr's own API uses on that server when it differs from `address`. On a joining server, `kedgr node` listens on `<kedgr_address>:7711` and is registered there. On the agent's server, a first install listens on `<kedgr_address>:7710`. Setup does not move an agent whose address the server still has; see [Move the agent API to kedgr_address](#move-the-agent-api-to-kedgr_address).
- Set `manager: true` on any extra server that should join as a Swarm manager instead of a worker. Prefer an odd number of managers (1, 3 or 5); the `swarm_managers` check warns with `an even number of managers does not add fault tolerance` when the count is even, and goes critical if any manager is unreachable.
- Set `labels` on any server you want to target with `placement.labels` (keys starting with `kedgr.` are reserved; setup always manages `kedgr.server=<name>`).

```yaml
servers:
  pg:
    ssh: ops@192.168.50.5
    address: 192.168.50.5
    # kedgr_address: 100.64.0.5   # optional: Kedgr API when it differs from address
    agent: true
  api1:
    ssh: ops@192.168.50.6
    address: 192.168.50.6
    labels:
      tier: api
  api2:
    ssh: ops@192.168.50.7
    address: 192.168.50.7
    labels:
      tier: api
  redis:
    ssh: ops@192.168.50.8
    address: 192.168.50.8
```

Every server needs key-based SSH login to `root` or an account with passwordless `sudo`, and its private IP address already assigned on the host (see [step 1](#log-in-with-a-key-and-sudo-without-a-password)).

#### Firewall ports

Open these ports and allow ESP on the servers' **private addresses only** (never on a public interface). Setup creates an encrypted shared overlay for application traffic between servers. The agent API (`7710/tcp`) and `kedgr node` (`7711/tcp`) still speak plain HTTP on each server's Kedgr address (`kedgr_address` when set, else `address`); use a VPN (such as WireGuard or Tailscale) or an encrypted private network for those APIs.

| Port | Protocol | Between | Purpose |
| --- | --- | --- | --- |
| `2377` | TCP | Between managers (and from joining nodes to managers) | Docker Swarm cluster management |
| `7946` | TCP and UDP | Between all cluster servers | Docker Swarm node discovery and gossip |
| `4789` | UDP | Between all cluster servers | Docker Swarm overlay network (VXLAN) |
| No port | ESP (IP protocol 50) | Between all cluster servers | Encrypted overlay traffic |
| `7711` | TCP | From the agent's server to each other server only | `kedgr node` API, on whichever address the node API uses (`kedgr_address` when set, else `address`) |

For an existing manager whose TCP 2377 socket listens on `0.0.0.0` or `::`, setup keeps its Swarm and reports this exact OK detail:

```text
manager. Swarm was created without a listen address, so ports 2377 and 7946 listen on every address. Block them with a firewall or re-create the Swarm with --listen-addr.
```

Port 2377 handles cluster management; port 7946 handles node discovery and gossip. Restrict outside access while keeping the required cluster peers in the table able to communicate. Setup never leaves, re-creates or repairs an existing Swarm automatically. A manager bound to a specific address keeps the detail `manager`.

Keep `7710/tcp` open on whichever address the agent API uses on the agent's server (`kedgr_address` when set, else `address`) for your CLI and CI, as on a single server.

#### Encrypt an existing shared network

A cluster set up with this release gets an encrypted shared network. Setup keeps an existing unencrypted network; `kedgr doctor` warns about it on a cluster of more than one server. Docker cannot switch a network to encrypted in place, and Kedgr has no command for it. On one server, container traffic never leaves the machine, so overlay encryption does not matter there. To get an encrypted shared network on a cluster, set the cluster up again from scratch. For a one-server cluster with an unencrypted network, do this before a second server joins.

Containers on a default encrypted overlay have an interface MTU of 1424 bytes, instead of 1450 on a plain overlay, so a full-sized packet crosses a 1500-byte underlay as a 1500-byte ESP packet without fragmentation.

For jumbo frames, create the attachable overlay by hand before setup with `--opt encrypted --opt com.docker.network.driver.mtu=<underlay MTU>`. The option is the underlay budget: Docker gives containers that budget minus 76 bytes, rounded down to a multiple of 4 (8924 for a 9000-byte underlay). Setup adopts the network, and `preflight` requires every joining server's underlay MTU to be at least the option. No jumbo-frame throughput gain has been measured; Kedgr adds no jumbo-frame setting.

#### Move the agent API to kedgr_address

One agent has one listen address. It may host several environments and projects. Moving that listen address covers every hosted environment.

Setup does not move an agent whose address the server still has. If the server lost that address, see [The server's address changed](#the-servers-address-changed) instead. When the manifest sets `kedgr_address` and the agent still listens on another address, `check` fails with:

`the agent listens on <listen>, not on the manifest's kedgr_address <ip>: setup does not move the agent; see "Move the agent API to kedgr_address" in the user guide`

When the manifest gives only `address` and the agent listens elsewhere, `check` fails with:

`the agent listens on <listen>, not on the manifest's address <ip>: correct the server's address in the manifest, or set kedgr_address when the agent listens on another address than Docker Swarm uses`

To move the agent API by hand:

1. On the agent's server, change `listen` in `/etc/kedgr/agent.json` to `<kedgr_address>:7710` and restart `kedgr.service`.
2. In the manifest of every environment this agent hosts, in every project, set the same `kedgr_address` on that server. A manifest that still gives only `address` is refused with the second message above.
3. Run `kedgr setup -e <env>` once for each hosted environment, from the machine that set it up. Each run rewrites that environment's CLI entry. When the machine's credential store keeps an admin token and the agent's configuration lists that token for the environment, setup moves it to the new address. When the store cannot be read, or the agent does not list the token, setup writes the entry and says the token was not moved: set the token variable, or issue a new token with `--new-token`.
4. On any other machine or CI job, split by where the token lives. Editing the URL by hand first leaves a stored token under the old address, and a later setup will not move it. When the token is in a variable, change the entry's URL by hand. When the token is only in that machine's credential store, leave the URL alone and run `kedgr setup -e <env>` from that machine; setup writes the new URL and moves the token when the agent's configuration lists it. A machine that cannot run setup but has the token value adds the entry again under the new URL with `kedgr context add ... --save-token` (see [Another laptop](#another-laptop)).
5. Move the firewall rule for `7710` to the new address.

#### Set up the cluster

Before adding a second server to an environment that already has deployed apps, pin every Compose app and every image role with `volumes` to its server using `placement.server` and deploy it. Setup's `placement` step checks every environment hosted on the agent and refuses to join a new server while any applied data-bearing app names no server (`app <project>/<env>/<app> has data and names no server; set placement.server before adding a server`).

Run `kedgr setup` from the project directory:

```bash
kedgr setup -e prod --dry-run
kedgr setup -e prod
```

Setup runs the `agent: true` server first, then each remaining server in name order, stopping with exit 1 on the first failure. On each joining server, setup runs `connect`, `check`, `docker`, `user`, `binary`, `cluster`, `preflight`, `placement`, `swarm`, `network`, `label`, `rotate`, `node` and `verify`:

- `preflight` compares Docker's version, Git commit and platform name with the agent server's build before the Swarm join. A different build is refused with `this server runs Docker <own> and <agent server> runs Docker <theirs>: install the same Docker build on both, then run setup again`. An unreadable build is refused with `could not read this server's Docker build` or `could not read the Docker build of <agent server>`. A server already in the Swarm is not refused for a different or unreadable build; its step detail carries a note. It also checks that the joining server can reach `<agent address>:2377` and `<agent address>:7946` over TCP and that, for a plain network, its underlay MTU is at least the overlay network's MTU plus 50 bytes (`the underlay MTU <N> is below the overlay's <M> + 50`). For an encrypted network, the underlay must be at least `com.docker.network.driver.mtu`, or 1500 bytes when that option is absent, with no extra headroom (`the underlay MTU <N> is below the <budget> bytes the encrypted network <name> is sized for`). Docker gives containers that budget minus 76 bytes, rounded down to a multiple of 4, so ESP packets fit the budget. An unreadable encryption mode is refused with `could not tell whether network <name> is encrypted`; an invalid MTU option is refused with `could not read the overlay network's MTU`.
- `swarm` joins the server without ever printing or passing the Swarm join token in clear (it wraps the token for a one-run key pair on the joining server) and immediately rotates the Swarm join token right after the join attempt whether it succeeds or fails, keeping a pending rotation record if rotation fails.
- `network` proves that a TCP connection crosses the shared overlay network between this server and the agent's server (retried for up to 30 seconds before failing with the required ports, or both Docker builds when a member's build differs) and removes its check containers afterwards. It runs right after `swarm` and before `label`, so a failed check stops this run before it applies labels. On a drained or paused server, Docker cannot attach a standalone container to the overlay, so the step skips the check, says how to activate the server before running setup again, and lets setup continue.
- `label` applies `kedgr.server=<name>` and `servers.<name>.labels` on the manager.
- `rotate` confirms the join token rotation from `swarm` and finishes any pending rotation left by an earlier run.
- `node` registers the server with the agent, installs `/etc/kedgr/node.json` and `kedgr-node.service`, starts `kedgr-node` on port `7711`, and waits for the agent to see it. If one of those files or the `kedgr` binary changed after `kedgr-node` started, for example because an earlier run stopped before its restart, setup restarts it. If a binary that this run upgraded fails to come up, setup restores the exact previous node configuration before restoring the executable and restarting. An upgrade that would overwrite an existing empty or incompletely read configuration refuses before activation, registration or configuration writes, in both live and dry-run modes. An empty file reports `cannot upgrade kedgr-node without a complete, nonempty copy of the existing node.json`. Before stopping or rolling back an unconfirmed node, setup checks whether `kedgr-node` is active and whether the installed binary can reach its own listen address. If both checks pass but the agent's server cannot reach it, the step reports `kedgr-node runs and listens on <wantAddr>, but <agent server> cannot reach it: allow <port>/tcp from <agent server> to <address>`. If the agent's server reaches it and the last listing succeeded but showed this server as neither `current` nor `behind` (or absent), the step reports `kedgr-node runs and <agent server> reaches <wantAddr>, but the agent does not list this server as current`. Setup appends `; kedgr-node was stopped` after a successful first-install stop or `; the previous kedgr node was put back` after a successful upgrade rollback. An unconfirmed recovery appends `; stopping it could not be confirmed` or `; restoring and restarting the previous one could not be confirmed`. The no-change path leaves the node running and adds no recovery suffix. An exit 1 from the remote reach check confirms unreachability only with its exact `reach: not reachable` diagnostic on stderr and no other output; a sudo refusal or other inconclusive result keeps the existing failure text. Setup cancelled before diagnosis also keeps the existing text; cancellation during diagnosis does not cancel its bounded probes or recovery.
- `verify` confirms that the agent sees the server in Swarm `ready` state with node protocol `current`, and prints its Swarm state, availability and node status. It does not check availability (a drained server still passes setup), so check the `Availability` column of `kedgr server list -e prod` to confirm the server will accept tasks.

Pass `--server <name>` to set up or upgrade one server at a time. When targeting a non-agent server, setup refuses to put a node ahead of an older agent (`the agent runs an older node protocol; set up the agent's server first`), so upgrade the agent's server first when upgrading server by server. With `--json`, setup writes one JSON object per line (JSON Lines), each with `"server"` set to the manifest server name.

Upgrade Docker on all servers together in one maintenance window. Hold Docker's packages so automatic updates cannot upgrade one server alone. Setup installs the newest Docker on a server that has none, so install the cluster's build first when the cluster runs an older one. `doctor` compares version numbers only and cannot detect two different builds with the same version number.

Check the cluster once setup finishes:

```bash
kedgr server list -e prod
kedgr doctor -e prod
kedgr checks --cluster -e prod
kedgr stats --server api1 -e prod
kedgr df --server api1 -e prod
```

`kedgr doctor` includes the `servers` check (warning when a node is `behind`, critical on any node fault) and the `docker_versions` check (warning when ready nodes report different Docker versions). The cluster monitor checks `server:<name>` and `disk:<server>:<mount>` for each remote server plus `swarm_managers` and `docker_versions` every 30 seconds and alerts through the agent's cluster alert channels. In `kedgr ui`, the Server tab lists every server so you can switch meters between them; `kedgr mcp` exposes `list_servers`.

Daily vulnerability scans use each server's own local clock and Docker Engine. Enable or disable them with a manifest covering every registered node, across all hosted environments; ordinary node-only setup inherits the saved agent setting. Explicit changes require a complete registration read from the installed agent. Upgrade an older agent with setup without Trivy flags before retrying. Upgrade the agent before the nodes. A protocol 2 node can run Compose while its Trivy coverage warns until it is upgraded. The agent merges findings and sends one alert per affected workload, including remote-only Compose services. See [daily vulnerability scans](#daily-vulnerability-scans) and [coverage and findings](#vulnerabilities-in-running-images).

#### Place apps and the ingress connector

In a cluster of several servers:

- **Stateful apps and volumes (`placement.server`).** Every Compose app and every image role that mounts `volumes` must resolve to `placement.server` (`an app with data must name its server in a cluster of several servers`), and every role mounting the same volume name must resolve to the same server. When a Compose app is placed on a server other than the agent's, `kedgr node` runs Compose there: bind mounts and `env_file` paths refer to paths on that server, and Docker must have a system-wide Compose plugin installed.
- **Stateless image roles (`placement.labels` and `placement.every_server`).** Pin stateless services to a group of servers with `placement.labels` (for example `tier: api` across `api1` and `api2`), and Kedgr pulls the pinned digest on every matching server before updating the service. With a fixed `replicas` count, Swarm spreads replicas when it first places them, but a `start-first` update can stack them on one server and nothing moves them back. `deploy.order: stop-first` makes stacking less likely, because the old task is gone before the new one is placed, but Swarm gives no guarantee, and each swap runs the role one replica short, for longer when a new replica fails to start. With `health.uptime`, a failing `stop-first` release can stop every replica before Kedgr restores the previous version. With a Docker health check, an update that replaces running tasks pauses on Swarm at the first failed start, so that any slots Swarm had not reached keep their old replicas, and with `start-first` the failed slot does too (a slot already updated runs the new version until restored). Kedgr continues the update once Swarm's next attempt in that slot is healthy, and restores the previous version when `start_attempts` runs out. Exception for `start-first`: if the new container exits with code 0 when Docker stops it as unhealthy, Docker reports that task as started for a moment and Swarm can stop the old replica of that slot, leaving it down until the restored version is healthy (measured in about one failed release in five on Docker Engine 29.7). `placement.every_server: true` (with optional `labels`) is the guarantee: one replica on each matching server, as one Swarm global-mode service.

  **Using `placement.every_server` on an image app or role.**
  - *Multiple replicas per server (`placement.per_server`):* set `per_server` from `1` to `10` (default `1`) beside `every_server: true` to run that many replicas of the role on each matching server. Unit 1 keeps the role's usual Swarm service name (`<project>-<environment>-<app>-<role>`), and each unit above the first runs as its own Swarm global-mode service (`<service>-2`, `<service>-3`, …). All units join the environment network under the shared alias `<app>-<role>`: other services on the network should address the role as `<app>-<role>`, because `<project>-<environment>-<app>-<role>` reaches unit 1 only. A unit name that exceeds 63 characters or clashes with another role's service name or alias is refused before deploy.
  - *What it refuses:* setting `replicas` on the role (`every_server replaces replicas`), setting `server` beside `every_server` (`every_server takes labels, not server`), setting `per_server` without `every_server: true` (`per_server needs every_server: true`) or outside 1 to 10 (`must be from 1 to 10`), mounting any volume, read-write or read-only (`every_server is for a role without volumes`), or using it on a Compose app (`a Compose app runs on one server; use placement.server`). When the base manifest sets `replicas` and an overlay turns on `every_server`, the overlay removes it with `replicas: null` (see [How the merge works](#how-the-merge-works)).
  - *Update order, rollout time and health checks:* the update order is the app's own — `start-first` by default, and `deploy.order: stop-first` is honoured (which leaves each server without its replica during its swap). With a Docker health check (`health.test` or the image's `HEALTHCHECK`), Swarm updates one server at a time and pauses at the first failed start, so any servers Swarm had not reached keep their old replicas while Swarm tries again, and with `start-first` the failing server does too. Kedgr continues once a new attempt is healthy, or restores the previous version when `start_attempts` runs out (a server whose new replica already became healthy runs the new version until restored, and with `start-first`, if an unhealthy new container exits with code 0, Swarm can stop that server's old replica until the restore is healthy); with `health.uptime` Docker has no health check, Swarm does not pause, and with `start-first` it stops the old replica once the new one runs. When `per_server` is above 1, each unit rolls in turn (unit 1, then unit 2, …), and each unit gets its own `deploy_timeout` progress window (renewed while its healthy count rises) and its own `start_attempts`, followed by final verification.
  - *Raising and lowering `per_server`:* raising `per_server` updates existing units first and then creates the new units; lowering `per_server` updates the kept units first, passes the verification barrier and runs any post-deploy commands, and then removes the surplus services (highest unit first) before the deploy's final write. `kedgr deploy --dry-run` notes which services will be added or removed.
  - *Status and newly matching servers:* `kedgr ps` shows the count as `2/2 (one per server)` or, when `per_server` is above 1, `4/4 (2 per server)` (and `kedgr ui` shows `2/2 running, one per server` or `4/4 running, 2 per server`), where the desired count is the tasks Swarm currently wants across the role's units; a server that starts to match gets its replicas from Swarm shortly after, without a deploy.
  - *Scale and restart:* `kedgr scale` is refused with `the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server`; `kedgr restart` restarts every unit in place, one after another.
  - *Switching between `replicas` and `every_server`:* a role cannot switch between `every_server` and `replicas` in place. Deploy, rollback and `rollback --revert-schema` refuse with `a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again`. To switch, remove the app with `kedgr remove <app>` (see [Remove one app](#remove-one-app)) and then run `kedgr deploy` — the whole app is down between the two commands.
  - *Adoption:* adopting a service that runs a fixed replica count into an `every_server` role is refused with `the service to adopt runs a fixed replica count; set replicas in place of every_server to adopt it`; adopt it with `replicas` first.
- **Managed ingress (`ingress.cloudflare.placement`).** Set `every_server: true` with optional `labels` (for example `labels: {tier: api}`) instead of `replicas` to run one connector on every matching server in Swarm global mode with `start-first` updates. `kedgr ps` shows the live global count (such as `2/2 (one per server)`, Swarm's current desired count). `kedgr scale ingress` is refused with `the connector runs on every matching server; change its placement instead`; `kedgr restart ingress` restarts it in place. Switching between `every_server: true` and a fixed replica count replaces the connector with a brief tunnel outage; dry run and apply report `connector replaced: switching between every_server and a fixed replica count restarts it, so the tunnel is briefly down`.

#### Move data to another server

Deploying never moves an app's existing volumes to another server. If you change `placement.server` while volumes remain on the old server (including volumes kept after `kedgr remove` without `--volumes`), deploy refuses before changing anything with:

`app <app> keeps its data on server <from>; moving it to <to> is not supported. Back up its volumes, remove the app with its volumes, then deploy it on <to> and restore`

To move a data-bearing app to another server:

1. Take a fresh backup of the app's volumes with `kedgr backup run` (see [step 10](#step-10-backups-and-restore)).
2. Remove the app and its volumes from the old server with `kedgr remove <app> --volumes` (add `--allow-recreate` for a stateful Compose app).
3. Change `placement.server` in the manifest to the new server and deploy the app there.
4. Restore the backup into a fresh volume on the new server with `kedgr restore` (`restore --into` refuses an existing volume). Stop the app's writers (for example by scaling an image role to `0` or stopping the Compose service), copy or load the restored data into the app's volume, then start the app again and confirm it reads its data (see [step 10](#step-10-backups-and-restore)). Remove the temporary restore volume once verified.

`kedgr migrate` moves single-server environments only; in a cluster of several servers it is refused with `kedgr migrate moves an environment whose cluster has one server`.

#### Copy an unlabelled volume into a Kedgr volume

On a server other than the agent's, `kedgr node` accepts a volume only when it carries Kedgr's scope labels (or belongs to a committed or retained Compose project). If an unlabelled volume already exists on the target server (for example from a Swarm task created before placement was enabled), deploy refuses with:

`app <app>: volume <volume> on server <server> was not created by Kedgr and may hold data; Kedgr will not mount it. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`

If an unlabelled volume of the same name exists on a different server than the proposed target, deploy treats it as possible data and refuses with:

`app <app>: volume <volume> on server <from> was not created by Kedgr and may hold this app's data; Kedgr will not place the app on <to>. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`

Docker cannot add labels to an existing volume in place, and `kedgr node` refuses to mount an unlabelled volume (including for a Kedgr backup). To move the data into a Kedgr-labelled volume safely:

1. Give the app's volume a new name in the manifest and deploy, so Kedgr creates the new labelled volume on the target server.
2. Stop the role (for example by scaling it to `0`) so nothing writes while you copy.
3. On the server holding the old volume, copy its files into the new volume with a throwaway container that mounts the old volume read-only and the new volume read-write. If the two volumes are on different servers, stream an archive from the old volume on its server over SSH into the new volume on the target server.
4. Start the role again and check that the app reads its data. Keep the old volume until the copy is checked.

#### Server maintenance: drain, activate and remove

Use `kedgr server drain`, `activate` and `remove` for planned maintenance and decommissioning (see [step 5](#drain-activate-and-remove-a-server) for the full flag list and refusal texts). They connect over SSH to the manifest's `agent: true` server and run as the `kedgr` user:

- **`kedgr server drain <name> -e prod`** refuses the agent's server (`<name> is the agent's server`), any server holding pinned or kept volumes, or any role with no other eligible matching server. Otherwise it sets the node to `drain` and waits up to `--timeout` (default `10m`) until every moved task is confirmed healthy elsewhere (`drained <name>; every moved task is ready elsewhere`).
- **`kedgr server activate <name> -e prod`** returns a drained server to `active` (`activated <name>`, or `<name> is not drained` with exit 0 if it is already active).
- **`kedgr server remove <name> -e prod`** removes a `down` node from Swarm and unregisters it from the agent. Drain the server, move or clear any pinned or kept data, stop or shut down the server, and then run `kedgr server remove <name> -e prod` and delete its entry from `servers` in the manifest.

#### Recover a lost server in a cluster

**When a worker or extra server fails:**

1. Stateless apps placed with `placement.labels` reschedule onto surviving eligible servers. If managed ingress uses `every_server: true` across those servers, public traffic continues through the surviving connectors. The cluster monitor raises a critical `server:<name>` alert.
2. If the server comes back, `server:<name>` recovers automatically.
3. If the server is lost permanently:
   - Remove the down node from the cluster with `kedgr server remove <name> -e prod` (if an app's data was pinned to it, move or clear the app first as needed).
   - Provision a replacement server with the private network and firewall rules above, and update `servers.<name>` in the manifest if its SSH target or IP address changed.
   - Join and configure the replacement with `kedgr setup -e prod --server <name>`.
   - Redeploy any apps that were placed on `<name>` (`kedgr deploy -e prod`). For each lost volume, restore the backup into a fresh volume with `kedgr restore`, stop the app's writers, copy or load the restored data into the app's volume, start the app again, and confirm it reads its data.

**When the agent's server is lost (one manager plus workers):**

Running containers on surviving workers keep serving, but the control agent and the sole Swarm manager are gone. You need the three things from [step 15](#step-15-rebuild-a-server): the saved encryption key, the S3 credentials and the repository.

1. Provision a replacement manager server with the private network and firewall rules above, and point the manifest's `agent: true` entry at it.
2. Restore the agent's state from the latest snapshot in object storage using `kedgr state-restore`, then run `kedgr setup -e prod --server <agent> --key-file <saved key>` as in [step 15](#step-15-rebuild-a-server). This brings the control agent up on a fresh Swarm with your secrets, tokens and release history intact.
3. On each surviving worker, leave the old Swarm by hand with `docker swarm leave --force` (the old manager is gone, so the worker cannot rejoin the new Swarm until it leaves the dead one).
4. Run `kedgr setup -e prod` to join each surviving worker to the new Swarm, apply its labels, rotate the join tokens and register its `kedgr node` with the rebuilt agent.
5. Redeploy the apps (`kedgr deploy -e prod`) and confirm they are healthy (`kedgr ps -e prod`, `kedgr server list -e prod`).
6. For any volumes that lived on the lost manager server, restore each backup into a fresh volume on the rebuilt server with `kedgr restore` (`restore --into` refuses an existing volume), stop the app's writers, copy or load the restored data into the app's volume, start the app again, and confirm it reads its data (see [step 10](#step-10-backups-and-restore)). Remove the temporary restore volume once verified.

`kedgr prune` on the rebuilt cluster never removes images that were acquired before the restore or on the lost node: those `acquired_images` rows belong to the old node ID and are left alone until removed by hand.

If your cluster runs three or more managers and an extra manager fails, Swarm keeps quorum on the remaining managers. Once the lost manager is down, demote or remove it from Swarm, provision a replacement, and run `kedgr setup -e prod --server <name>` to restore an odd manager count.

---
## 5. Reference

### Commands

`kedgr help`, `kedgr -h`, and `kedgr --help` print the same command list without contacting the agent or reading credentials. The list starts like this.

<!-- kedgr-output: help.golden lines=1-4 -->
```text
usage: kedgr <command> [arguments]
  help           List commands and their summaries
  version        Print the CLI version and platform
  update         Replace this CLI with the latest release
```

Use `kedgr help <command> [subcommand]` to see its usage and flags without running it. `-h` and `--help` request help only in a Kedgr flag position before `--`. For example, `kedgr help run` shows help for `run`.

<!-- kedgr-output: help-context.golden -->
```text
usage: kedgr context <subcommand> [flags]
usage: kedgr context add --project PROJECT -e ENV --url URL --token-env VAR [--host LABEL] [--save-token] [--config FILE]
Flags:
  --config VALUE     Update this CLI configuration file
  -e VALUE           Environment of the context to add (required)
  --host VALUE       Display label for grouping this context in the UI
  --project VALUE    Select the project
  --save-token       Read the token and save it in the credential store
  --token-env VALUE  Name of the environment variable that holds the token
  --url VALUE        Agent URL for this context
  -h, --help         Show this help
usage: kedgr context current --context PROJECT/ENV [--config FILE] [--json]
       kedgr context current [-e ENV] [--project PROJECT] [--config FILE] [--manifest-dir DIR] [--json]
Flags:
  --config VALUE        Use this CLI configuration file
  --context VALUE       Select a configured project and environment as PROJECT/ENV
  -e VALUE              Select the environment (defaults to KEDGR_ENV)
  --json                Print output as JSON
  --manifest-dir VALUE  Read the manifest from this directory
  --project VALUE       Select the project
  -h, --help            Show this help
usage: kedgr context link [--manifest-dir DIR] [--replace] [--config FILE]
Flags:
  --config VALUE        Use this CLI configuration file
  --manifest-dir VALUE  Find kedgr.yml here or in this directory's .kedgr folder
  --replace             Replace the project's linked directory
  -h, --help            Show this help
usage: kedgr context list [--config FILE] [--check] [--tree | --json]
Flags:
  --check         Ask each agent to confirm its project and environment
  --config VALUE  Use this CLI configuration file
  --json          Print output as JSON
  --tree          Group contexts by agent URL and show linked directories
  -h, --help      Show this help
usage: kedgr context remove --project PROJECT -e ENV [--config FILE] [--delete-token]
Flags:
  --config VALUE   Update this CLI configuration file
  --delete-token   Delete the stored token before removing the context
  -e VALUE         Environment of the context to remove (required)
  --project VALUE  Select the project
  -h, --help       Show this help
usage: kedgr context unlink --project PROJECT [--config FILE]
Flags:
  --config VALUE   Use this CLI configuration file
  --project VALUE  Select the project
  -h, --help       Show this help
Links remember one manifest directory per project beside the selected configuration.
config.json uses config.links.json.
--tree lists contexts by agent URL; --check also discovers hosted names.
--tree --json is not supported.
```

<!-- kedgr-output: help-cloudflare.golden -->
```text
usage: kedgr cloudflare <subcommand> [flags]
usage: kedgr cloudflare accounts [--json]
Flags:
  --json      Print output as JSON
  -h, --help  Show this help
usage: kedgr cloudflare connect --context PROJECT/ENV [--config FILE] [--manifest-dir DIR] [--account-id ID] [--dry-run] [--confirm PROJECT/ENV] [--resume] [--json]
       kedgr cloudflare connect [-e ENV] [--project PROJECT] [--config FILE] [--manifest-dir DIR] [--account-id ID] [--dry-run] [--confirm PROJECT/ENV] [--resume] [--json]
Flags:
  --account-id VALUE    Select this accessible Cloudflare account
  --config VALUE        Use this CLI configuration file
  --confirm VALUE       Confirm the target as PROJECT/ENVIRONMENT
  --context VALUE       Select PROJECT/ENV and its linked manifest directory; --manifest-dir overrides it
  --dry-run             Preview what would happen without making changes
  -e VALUE              Select the environment (defaults to KEDGR_ENV)
  --json                Print output as JSON
  --manifest-dir VALUE  Read the manifest from this directory
  --project VALUE       Select the project
  --resume              Reconcile an existing Cloudflare credential operation
  -h, --help            Show this help
usage: kedgr cloudflare disconnect --context PROJECT/ENV [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]
       kedgr cloudflare disconnect [-e ENV] [--project PROJECT] [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]
Flags:
  --config VALUE        Use this CLI configuration file
  --confirm VALUE       Confirm the target as PROJECT/ENVIRONMENT
  --context VALUE       Select a configured project and environment as PROJECT/ENV
  -e VALUE              Select the environment (defaults to KEDGR_ENV)
  --json                Print output as JSON
  --mark-retired VALUE  Confirm that this absent previous Cloudflare token ID is already retired
  --project VALUE       Select the project
  --resume              Reconcile an existing Cloudflare credential operation
  -h, --help            Show this help
usage: kedgr cloudflare login [--permissions discovery|tunnel|dns] [--no-browser] [--json]
Flags:
  --json               Print output as JSON
  --no-browser         Print the sign-in link instead of opening a browser
  --permissions VALUE  Permission profile to request: discovery, tunnel, or dns (default dns)
  -h, --help           Show this help
usage: kedgr cloudflare logout [--revoke] [--json]
Flags:
  --json      Print output as JSON
  --revoke    Also ask Cloudflare to revoke the current refresh grant
  -h, --help  Show this help
usage: kedgr cloudflare rotate --context PROJECT/ENV [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]
       kedgr cloudflare rotate [-e ENV] [--project PROJECT] [--config FILE] [--confirm PROJECT/ENV] [--resume] [--mark-retired TOKEN_ID] [--json]
Flags:
  --config VALUE        Use this CLI configuration file
  --confirm VALUE       Confirm the target as PROJECT/ENVIRONMENT
  --context VALUE       Select a configured project and environment as PROJECT/ENV
  -e VALUE              Select the environment (defaults to KEDGR_ENV)
  --json                Print output as JSON
  --mark-retired VALUE  Confirm that this absent previous Cloudflare token ID is already retired
  --project VALUE       Select the project
  --resume              Reconcile an existing Cloudflare credential operation
  -h, --help            Show this help
usage: kedgr cloudflare status [--json]
       kedgr cloudflare status --context PROJECT/ENV [--config FILE] [--json]
       kedgr cloudflare status -e ENV [--project PROJECT] [--config FILE] [--json]
Flags:
  --config VALUE   Use this CLI configuration file
  --context VALUE  Select a configured project and environment as PROJECT/ENV
  -e VALUE         Select the environment for remote status (bare status stays local)
  --json           Print output as JSON
  --project VALUE  Select the project
  -h, --help       Show this help
usage: kedgr cloudflare use-manual --context PROJECT/ENV [--config FILE] [--confirm PROJECT/ENV] [--json]
       kedgr cloudflare use-manual [-e ENV] [--project PROJECT] [--config FILE] [--confirm PROJECT/ENV] [--json]
Flags:
  --config VALUE   Use this CLI configuration file
  --confirm VALUE  Confirm the target as PROJECT/ENVIRONMENT
  --context VALUE  Select a configured project and environment as PROJECT/ENV
  -e VALUE         Select the environment (defaults to KEDGR_ENV)
  --json           Print output as JSON
  --project VALUE  Select the project
  -h, --help       Show this help
usage: kedgr cloudflare zones [--account-id ID] [--json]
Flags:
  --account-id VALUE  List zones in this accessible Cloudflare account
  --json              Print output as JSON
  -h, --help          Show this help
Local commands: no project checkout or agent configuration is required.
Sessions stay in the OS credential store (KEDGR_TOKEN_STORE=none keeps login session-only).
```

<!-- kedgr-output: help-deploy.golden lines=1-8 -->
```text
usage: kedgr deploy [APP] [flags]
Flags:
  -e VALUE              Select the environment (defaults to KEDGR_ENV)
  --project VALUE       Select the project
  --config VALUE        Use this CLI configuration file
  --json                Print output as JSON
  --context VALUE       Select PROJECT/ENV and its linked manifest directory; --manifest-dir overrides it
  --lock-wait VALUE     Time to wait for a deploy lock held by an operation or run
```

The commands listed under [How to read the commands](#how-to-read-the-commands) also accept `--context PROJECT/ENV`. Without that selector, commands that target one environment need `-e <env>`, or else `$KEDGR_ENV` when `-e` is not given; `ui` can also choose a configured context at startup. A given `-e` wins. It picks the project with `--project`, else from the manifest directory, else the only project that has that environment. It reads the CLI configuration file that [How to read the commands](#how-to-read-the-commands) describes; `--config <file>` names another. The tables list only the other flags. Most commands take `--json`. `context current` uses the same environment and project selection offline. `context list --check` checks every configured entry with that entry's own URL and credential; it takes no environment selector.

A name from the manifest's `aliases` runs the command line it stands for; see [Aliases](#aliases). It is expanded before any flag is checked. Quotes are not interpreted, `-e` and `--config` are not allowed in it, the environment comes from `-e` or `$KEDGR_ENV` as for other agent commands, the arguments you give after the name are appended, and the MCP server does not offer it.

Scope is the least token that may run the command. `read` < `deploy` < `admin`.

Exactly these commands accept `--context PROJECT/ENV`. Every row requires a
configured pair. File commands use the link unless `--manifest-dir` overrides it.

| Command | Needs a checkout | Reads credentials |
| --- | --- | --- |
| `context current` | No | No |
| `config validate` | Yes | No |
| `deploy` | Yes | Yes |
| `apply` | Yes | Yes |
| `ps` | No | Yes |
| `logs` | No | Yes |
| `server list` | No | Yes |
| `cloudflare connect` | Yes, except with `--resume` | Yes |
| `cloudflare status` | No; reads the linked one if there is one | Yes |
| `cloudflare rotate` | No | Yes |
| `cloudflare disconnect` | No | Yes |
| `cloudflare use-manual` | No | Yes |

#### Read

| Command | Scope | Flags and arguments | What it does |
| --- | --- | --- | --- |
| `ps` | read | `--context`, `--all`, `--json` | Managed apps, roles, Docker names, replicas, health, running images and backup ages, and the servers when there are several. `--all` includes other visible workloads. |
| `describe <app>` | read | | One app in full: roles, tasks, last deploys, job results, and the drift from its applied release. |
| `logs <app>` | read | `--context`, `--follow`/`-f`, `--tail <n>`, `--since <duration or time>`, `--grep <regex>`, `--role <name>`, `--replica <id>` | Container logs, read from Docker. |
| `stats` | read | `--server <name>`, `--watch`, `--since <duration up to 1h>` | Server and container metrics (plus uptime, health and restarts per managed container in current text output). `--server` selects one server in a cluster; `--watch` takes precedence over `--since`. |
| `df` | read | `--server <name>` | Disk space and Docker disk usage. `--server` selects one server in a cluster. |
| `history [<app>]` | read | `--diff <release id> [<other release id>]` | Releases and failed deploys, with reasons and operation ids. With `--diff`, what a release changes compared with another. Without an app, the operations that belong to no app, such as `prune` and `destroy`, in every state. |
| `wait <app>` | read | `--healthy`, `--role <name>`, `--timeout <duration up to 10m>` | Block until the app is healthy and old tasks have retired. A stopped role is ready once no task remains active. A paused update or rollback is refused with `service update did not complete`. Exit 0 when ready. |
| `doctor` | read | | The agent's own checks. Exit 1 when a critical one fails. |
| `checks` | read | `--cluster`, `--json` | Stored checks for the selected environment. `--cluster` shows the server's stored checks and their hostname. |
| `jobs` | read | | Every job, its schedule, next occurrence and last run. |
| `audit` | read | | The last 100 changes: who, what, when, outcome. |
| `agent-info` | read | | Environment, host, protected flag, agent version. |
| `server list` | read | `--context`, `--json` | The servers of the agent's Swarm cluster: name, role, state, availability, address, the environment's running tasks and labels. |
| `lock status` | read | | Whether the deploy lock is held, by whom and why, and, for a deploy of every app, its progress. |
| `backup list` | read | `--backup <name>` | Backups in object storage, with their keys. |
| `ingress status` | read | | Tunnel health, connectors, hostnames and DNS records. |
| `approvals` | read | `--all` | Held changes (the plan column needs `deploy`). |
| `authorization deploy` | read | `--manifest-dir`, `--adopt`, `--replace-existing`, `--allow-recreate`, `--json` | What the agent would decide now for a deploy by this token; it deploys nothing. Asking about the three options needs no `admin` token ([Ask before you deploy](#ask-before-you-deploy)). |
| `versions <app>` | admin, not an agent token | `--manifest-dir`, `--json` | List the image app's registry tags through the agent. One tag per line, or one JSON document. |

#### Change

Every one of these also reads `-e` and `--config`. All accept `--json` except `secret set` with no name. **A change command refuses any other flag it does not read.** It exits `2` with `<flag> is not a flag of <command>` before anything is sent. So `kedgr approve <id> --dry-run` does not approve for real: it is refused. The last column is the flags each command reads, exactly.

| Command | Scope | Flags it reads | What it does |
| --- | --- | --- | --- |
| `checks accept public_ports` | admin, human only | `--json` | Replace the control server's accepted public TCP bindings for all hosted environments. Starts no operation and has no dry run. |
| `deploy <app>` | deploy | `--context`, `--dry-run`, `--lock-wait <duration>`, `--diff`, `--detailed-exitcode`, `--request-id`, `--manifest-dir`, `--version`, `--commit`, `--adopt`, `--replace-existing`, `--allow-recreate` | Deploy an image app or a Compose app. `--diff` shows a field comparison in a dry run or before rollout. On a protected environment a human admin may give a tag. After checkout is frozen the CLI resolves that tag, shows the pinned digest and plan, and asks before admission. CI and agent tokens still give a digest. |
| `deploy` (no app) | deploy | `--context`, `--dry-run`, `--lock-wait <duration>`, `--diff`, `--detailed-exitcode`, `--manifest-dir`, `--version` (repeatable, `<app>=<ref>`), `--commit` | Deploy every app of the manifest in `depends_on` order and stop at the first failure or hold. Holds one deploy lock for the whole run. Omitting `--version` keeps each image app's running version. An explicitly empty `--version ""` is refused with `--version requires a REF` and exit 2. `--diff` shows the field comparison for each app as it is reached. An interactive protected selection checks every plan before one confirmation. Refuses `--adopt`, `--replace-existing`, `--allow-recreate` and `--request-id`. |
| `promote <app>` | deploy | `--from` (required), `--dry-run`, `--request-id`, `--manifest-dir`, `--commit` | Deploy the applied release of the same app in `--from` to this environment after a pinned preview and confirmation. |
| `apply` | deploy | `--context`, `--dry-run`, `--manifest-dir`, `--commit` | Apply the environment settings of the manifest (probes, peers, alerts, destinations, telemetry and the rest) without deploying an app. Prints the changes, or `no changes`. Refused while the lock is held. |
| `rollback <app>` | deploy | `--dry-run`, `--lock-wait <duration>`, `--request-id`, `--to`, `--revert-schema`, `--adopt`, `--replace-existing`, `--allow-recreate` | Return to the previous release, or the one named by `--to`. The environment's settings stay as they are. |
| `restart <app>` | deploy | `--dry-run`, `--lock-wait <duration>`, `--request-id`, `--role` | Restart an app's tasks or containers. |
| `scale <app>` | deploy | `--dry-run`, `--lock-wait <duration>`, `--request-id`, `--role`, `--replicas` (required), `--current-replicas`, `--manifest-dir` | Change the replica count of an image app. With `--current-replicas N`, only if the role is configured for `N` replicas now. `--manifest-dir` is used for project selection when `--project` is omitted. |
| `diagnostics <operation id>` | deploy | none | The reason and any evidence of a failed operation. |
| `follow <operation id\|request id>` | read by operation id, deploy by request id | none | Follow an operation to its end. By operation id, any operation of the environment, without the output of an `exec` or `run`. By request id, the operation this token admitted under it, as the command that sent it would have. It admits nothing. |
| `lock acquire` | deploy | `--dry-run`, `-m`/`--message` (required) | Freeze deploys. |
| `lock release` | deploy | `--dry-run` | Let deploys run again. It refuses `-m`. It ends a manual lock; with an `admin` token it also ends an idle run lock. |
| `ingress apply` | deploy | `--dry-run`, `--lock-wait <duration>`, `--request-id`, `--manifest-dir`, `--commit`, `--replace-existing` | Create or repair the tunnel and connector, and sync routes and DNS. |
| `job run <name>` | deploy | none | Run a job now and wait. Exit 0 only on success. |
| `job logs <name>` | deploy | `--run` | Print the output kept of a failed or timed-out run of a job. `--run` names a run; without it, the newest run that kept output. |
| `job cancel <name>` | deploy | none | Stop the run of a job that is in progress. It records the run as failed with `cancelled by <token name>`. |
| `cancel <operation id>` | deploy | `--dry-run` | Stop a running operation while it can still be undone cleanly, wait for it to end and print how. Refused with the reason after its point of no return. |
| `backup run <name>` | deploy | none | Run a volume backup now and wait. Exit 0 only on success. |
| `alerts test` | deploy | none | Send a test message to every alert channel (Telegram, webhook) and report each. Exits 1 when a channel failed. |
| `exec <app> -- <command>` | admin | `--dry-run`, `--request-id`, `--role`, `--service`, `-i`/`--interactive` | Run a command in a running container: of an image app's role (`--role`), or of a Compose app's service (`--service`). |
| `run <app> -- <command>` | admin | `--dry-run`, `--request-id`, `--role`, `--timeout`, `-i`/`--interactive` | Run a command in a new container of the app's applied release, with its environment and the role's limits and named volumes, and remove the container afterwards. Image apps only. `--timeout` defaults to `1h` and runs from `1s` to `24h`. |
| `prune` | admin | `--dry-run`, `--request-id` | Remove old images and stopped containers now. |
| `remove <app>` | admin | `--dry-run`, `--lock-wait <duration>`, `--request-id`, `--volumes`, `--allow-recreate` | Take an app down and remove what Kedgr created for it. |
| `stateful clear <app>` | admin | `--dry-run` | Remove the app's stateful designation, so a deploy may drop `stateful: true` or change its kind. Audited as `stateful_clear:<app>`; `--dry-run` shows whether the app is designated. |
| `destroy` | admin | `--dry-run`, `--request-id`, `--confirm` (required), `--volumes`, `--allow-recreate`, `--tunnel` | Remove everything Kedgr created in the environment. |
| `secret set <NAME>` | admin | `--dry-run`, `--registry`, `--manifest-dir`; the value is typed at a hidden prompt or piped on standard input | Store a secret. Setting a registry password again keeps its registry and updates the running services. |
| `secret set` (no name) | admin | `--manifest-dir`; terminal input required | Generate declared secrets and ask for each unmet value. Takes no `--json` or `--dry-run`. |
| `secret generate <NAME>` | admin | `--dry-run`, `--replace`, `--bytes` (16 to 256, default 32), `--format` (`hex`, `base64` or `alnum`), `--manifest-dir` | Make a random secret on the server and store it. The value is never shown. A stored name is refused unless `--replace`. A registry password is refused. |
| `secret generate` (no name) | admin | `--dry-run`, `--manifest-dir` | Generate each secret declared under `secrets` that is not stored and whose apps were never deployed here. Prints one line per secret; `--json` prints the agent's document. |
| `secret import` | admin | `--dry-run`; standard input is `NAME=value` lines | Store every line of standard input as a secret, all or nothing. A registry password name is refused. |
| `secret list` | admin | `--manifest-dir` | List secret names (never values). With `--manifest-dir`, also the secrets the manifest needs that are missing or unusable, including registry association conflicts. |
| `secret rm <NAME>` (or `delete`) | admin | `--dry-run` | Remove a secret. |
| `restore <key>` | admin | `--dry-run`, `--lock-wait <duration>`, `--request-id`, and `--into` or `--exec` (one is required); with `--exec`: `--service` or `--role`, `--timeout`, and the command after `--` | Restore a backup into a new volume, or stream a command backup into a command. |
| `state-backup` | admin | none | Snapshot the agent's state now and wait. |
| `key rotate` | admin, not an agent token | `--dry-run` | Replace the encryption key of the agent's state, [as step 10 says](#rotate-the-encryption-key). |
| `recovery resolve <operation id>` | admin | `--dry-run`, `-m`/`--message` (required) | End an operation stuck in recovery as failed and release its lock. |
| `token create <name>` | admin, not an agent token | `--dry-run`, `--scope` (default `read`), `--agent`, `--expires` | Make a token. The value is printed once. It works at once. `--expires` is `90d`, a Go duration such as `36h`, or a date. |
| `token list` | admin | none | Every token: name, scope, agent mark, where it is defined (`config` or `api`), created, expires and last used. Never a token or digest. |
| `token revoke <name>` | admin, not an agent token | `--dry-run` | Remove an `api` token. A `config` token, and the last `admin` token, are refused. |
| `approve <id>` | admin, not an agent token | none | Run a held change as the agent that asked, and follow it. |
| `reject <id>` | admin, not an agent token | `-m`/`--message` | Refuse a held change. |

The read commands in the tables above (`wait`, `history`, `audit`, `lock status`, `ingress status`, `backup list`, `approvals`) are refused unknown flags in the same way.

Using `--allow-recreate`, `--adopt`, `--replace-existing` or `--revert-schema` also needs an `admin` token, whatever command carries it. The exception is `authorization deploy`, which only asks and needs `read`.

`--dry-run` prints the plan and changes nothing. It is available only where the table lists it. For `secret generate <NAME>`, a dry run also says when a real run would be refused without `--replace`. `backup run`, `job run`, `job cancel`, `state-backup`, `alerts test`, `approve` and `reject` have no dry run, so they refuse it. `--request-id` is for retries; the CLI makes a fresh one for each command.

#### Local (no agent)

| Command | Flags | What it does |
| --- | --- | --- |
| `setup` | `-e`, `--project`, `--host`, `--server`, `--local`, `--listen` (first run; optional when setup picks the server from the manifest and it has `address`; later only to move an agent whose address the server lost), `--config`, `--manifest-dir`, `--network`, `--protected`, `--no-install-docker`, `--dry-run`, `--json`, `--verbose`, `--binary PATH` (repeatable), `--key-file`, `--new-token`, `--show-token`, `--cluster-alerts FILE\|none`, `--enable-trivy`, `--trivy-hour H` (with `--enable-trivy`), `--disable-trivy`, `--cluster-secret NAME`, `--leave`, `--remove`, `--purge` (with `--remove`), `--retire-agent` (with `--remove --purge`) | Prepare a server, install or upgrade the agent, manage hosted environments, and configure server alerts over SSH or on the server. Exit 0 when setup succeeds, 1 when a step fails or the manifest could not be loaded before setup starts, 2 for invalid command-line usage, and 130 when interrupted with Ctrl-C. Run one setup at a time against a server. |
| `server drain`, `activate`, `remove` | `-e`, `--project`, `--manifest-dir`, `--timeout` (`drain` only, default `10m`), `--dry-run`, `--json` | Drain, activate or remove a cluster server over SSH to the manifest's `agent: true` server ([Drain, activate and remove a server](#drain-activate-and-remove-a-server)). |
| `migrate` | `-e`, `--project`, `--host`, `--server`, `--listen`, `--manifest-dir`, `--binary`, `--no-install-docker`, `--config`, `--dry-run`, `--abort`, `--cleanup`, `--json`, `--verbose` | Move a hosted environment to another server over SSH and through both agents ([Move an environment to another server](#move-an-environment-to-another-server)). `--abort` starts the old server again before the retire; `--cleanup` removes the old server's copy once the move has finished, or the new server's stopped copy once the move was given up. Exit 0 when the move, abort or cleanup succeeds or finds nothing to do, 1 when a step fails, 2 for invalid command-line usage. |
| `context add` | `--project`, `-e`, `--url`, `--token-env`, `--host`, `--save-token`, `--config` | Add or replace one environment of one project in the CLI configuration. Prints `added`, `updated`, or `already`. With `--host LABEL`, sets the display label. With `--save-token`, reads the token and saves it in the credential store. Needs no agent. |
| `context current` | `--context`, `-e`, `--project`, `--config`, `--manifest-dir`, `--json` | Show the effective target and where each choice came from, without contacting the agent or reading credentials. |
| `context list` | `--config`, `--check`, `--tree`, `--json` | Flat text prints one row per context: project, environment, URL, token variable, `yes` or `no` for whether the variable is set, and `stored`, `not stored`, or `unknown` for the stored token. Flat listing ignores links; with no contexts it prints `no contexts configured`, or `[]` with `--json`. Tree output groups pairs by full agent URL and shows linked directories or `unlinked`, credential status and any check result. Orphaned mappings appear under `Orphaned links`, even with no configured contexts. An empty tree prints `no contexts configured` only when there are neither contexts nor links. `--tree --json` exits 2. With `--check`, verify configured identities using each entry's own credential; exit 1 if any check fails. Checked trees also discover hosted names without local contexts at that URL. No output includes a token value. |
| `context link` | `--manifest-dir`, `--replace`, `--config` | Save a project's local manifest directory; see [Link a local checkout](#link-a-local-checkout). |
| `context unlink --project NAME` | `--project`, `--config` | Remove only that project's directory association. Repeating succeeds. |
| `context remove` | `--project`, `-e`, `--config`, `--delete-token` | Remove one context from the CLI configuration. `--delete-token` deletes its stored token first. |
| `cloudflare login` | `--permissions discovery\|tunnel\|dns`, `--no-browser`, `--json` | Authorize Kedgr with Cloudflare over local loopback PKCE OAuth and save the session in the OS credential store (`KEDGR_TOKEN_STORE=none` keeps the login in memory for that process only). |
| `cloudflare status` | `--context`, `-e`, `--project`, `--config`, `--json` | Without target flags, show local Cloudflare sign-in state without calling Cloudflare. With `--context` or `-e`, inspect the environment's Cloudflare credential mode, recorded Access capability, `access_outstanding` (and manifest-derived `access_required` when a manifest is available), agent read checks, optional OAuth policy verification, and any kept tunnel without needing a checkout. |
| `cloudflare accounts` | `--json` | List Cloudflare accounts accessible to a saved Cloudflare session (no project or agent config needed), renewing the session first if needed. |
| `cloudflare zones` | `--account-id ID`, `--json` | List Cloudflare zones accessible to a saved Cloudflare session (no project or agent config needed), or in one accessible account with `--account-id`. |
| `cloudflare connect` | `--context`, `-e`, `--project`, `--config`, `--manifest-dir`, `--account-id`, `--dry-run`, `--confirm`, `--resume`, `--json` | Preview (`--dry-run`), provision, migrate, or reconcile (`--resume`) a least-privilege managed Cloudflare account API token for one environment. |
| `cloudflare rotate` | `--context`, `-e`, `--project`, `--config`, `--confirm`, `--resume`, `--mark-retired`, `--json` | Rotate an environment's managed Cloudflare credential without a checkout, verify the replacement, retire the previous token, or reconcile with `--resume` / `--mark-retired`. |
| `cloudflare disconnect` | `--context`, `-e`, `--project`, `--config`, `--confirm`, `--resume`, `--mark-retired`, `--json` | Detach and retire a managed Cloudflare credential once no live ingress, route, Access, connector, tunnel-token, or pending approval dependency remains (a kept tunnel alone is preserved and explained). |
| `cloudflare use-manual` | `--context`, `-e`, `--project`, `--config`, `--confirm`, `--json` | Replace an environment's managed Cloudflare credential with a token you enter at a hidden prompt or pipe, while ingress stays up. `cloudflare disconnect --resume` then retires the previous managed token. |
| `cloudflare logout` | `--revoke`, `--json` | Remove the saved local Cloudflare session. `--revoke` also asks Cloudflare to revoke the refresh grant. Neither deletes environment API tokens. |
| `version` | `--json` | The CLI's version and platform. |
| `help` | an optional command and subcommand | List the commands, or print one command's usage and flags without running it. |
| `update` | `--check`, `--version`, `--json` | Replace this CLI with the latest release, or the one `--version` names. Exit 0 when updated or nothing to do, 1 on a refusal or failure, 2 for usage. |
| `config validate` | `--context`, `-e`, `--manifest-dir`, `--json`, `--config` with `--context` only | Check the merged manifest. On success, text prints `manifest valid` on stdout and any warnings on stderr. With `--json`, stdout is an object with a `warnings` array, empty when there are no warnings. |
| `config show` | `-e`, `--manifest-dir`, `--json`, `--origin` | Print the merged manifest. With `--origin`, one line per value with the file and line that set it, or `default`. |
| `config schema` | `--overlay` | Print a JSON Schema (draft-07) of the manifest, or with `--overlay` of an overlay, for an editor. Needs no `-e`. |
| `docs` | an optional section name | Print the manifest reference, or one section of it, such as `docs backups`. |
| `completion SHELL` | none | Print the script that completes Kedgr in `bash`, `zsh`, `fish` or `powershell`; see [Shell completion](#shell-completion). |
| `skill print`, `skill install` | `--dir DIR` or `--user` for install | Print the version-stamped Kedgr skill or install it under `.agents/skills` by default. |
| `agent token` | `--project`, `-e`, `--agent`, `--name`, `--scope read\|deploy\|admin`, `--config` | Make a token offline and print it once, with its digest and the object for the `tokens` list of `agent.json`, and a `context add` line for another machine. No agent, no network. To make a token on a running agent, use `token create`. |
| `key id FILE` | none | Print the ID of the key that a key file holds, and nothing else, for example to check a copy before you [put it back](#rotate-the-encryption-key). It reads only that file. |
| `key save FILE` | `--json` | Check a downloaded key copy and [put it in this machine's key folder](#rotate-the-encryption-key), without replacing a file there. With `--json`, stdout is an object with `status` (`saved` or `already_saved`) and `path`. |
| `state-restore` | `--project`, `--manifest-dir`, `--endpoint`, `--bucket`, `--region`, `--object`, `--out`, `--key-file` | Rebuild the agent's state from a snapshot. `--project` may be omitted when the manifest or the bucket names one project for the snapshot's environment. Credentials from `KEDGR_S3_ACCESS_KEY` and `KEDGR_S3_SECRET_KEY`. |
| `agent` | `--config <file>` | Run the agent (Linux only). `kedgr.service` runs this. |
| `node` | `--config <file>` (required) | Serve a server's Docker to the control agent, on each other server of a cluster (Linux only). `kedgr-node.service` runs this. |
| `ui` | `-e`, `--project`, `--config` | The terminal UI. Without `-e`, opens one eligible context or offers a picker. |
| `mcp` | `-e`, `--project`, `--config`, `--manifest-dir` | The MCP server on standard input and output. |

`setup`, `migrate` and `server drain|activate|remove` are the commands that use SSH. They use your own `ssh` with key login, need root or passwordless `sudo` on the server ([how to check and set up both](#log-in-with-a-key-and-sudo-without-a-password)), and are not available through the API or MCP. `setup` is not recorded in the agent's audit log (the server's SSH and `sudo` logs record it); `server drain`, `activate` and `remove` log to the agent server's journal under `kedgr-server`; the requests `migrate` makes to the agents are audited. `context` manages local configuration and links; only `context list --check` contacts agents. `cloudflare login`, `accounts`, `zones`, `logout`, and bare `cloudflare status` run locally without contacting agents or MCP; `cloudflare connect`, `cloudflare status --context`, `cloudflare rotate`, and `cloudflare disconnect` talk to both Cloudflare and the selected agent's admin API (never through MCP). Any other command that talks to an agent does so through the agent's API.

#### Shell completion

With completion loaded, Tab completes Kedgr's commands, subcommands and flags. Where Kedgr has nothing to offer, such as for an app name or a file name, the shell completes file names as usual. The script that `kedgr completion SHELL` prints runs the `kedgr` on your `PATH`, which reads no configuration, manifest or credential and contacts nothing. A manifest's aliases are not completed.

```sh
# bash
eval "$(kedgr completion bash)"                        # this shell
echo 'eval "$(kedgr completion bash)"' >> ~/.bashrc    # every new shell; a macOS login shell reads ~/.bash_profile instead

# zsh, after compinit
eval "$(kedgr completion zsh)"
echo 'eval "$(kedgr completion zsh)"' >> ~/.zshrc

# fish
kedgr completion fish | source
mkdir -p $__fish_config_dir/completions; and kedgr completion fish > $__fish_config_dir/completions/kedgr.fish
```

```powershell
# PowerShell, this session and then every new one
kedgr completion powershell | Out-String | Invoke-Expression
if (!(Test-Path $PROFILE)) { New-Item -ItemType File -Force $PROFILE }; Add-Content $PROFILE 'kedgr completion powershell | Out-String | Invoke-Expression'
```

PowerShell runs a profile only when its execution policy allows scripts. Windows PowerShell 5.1 offers nothing when the word being typed is only `-` or `--`: type one more letter of the flag.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Done. For `deploy`, `rollback`, `restart` and the like: the operation `succeeded`. For `job run`, `backup run`, `state-backup`: the run succeeded. For `doctor`: no critical check failed. For a detailed deploy preview: all selected apps are unchanged. |
| `1` | Failed: the operation `failed`, `rolled_back`, `interrupted` or needs `recovery_required`; the agent refused (the message says why); the agent could not be reached; the CLI configuration file could not be read (the message names it); a setup step failed; setup could not load the manifest (before any step runs); a detailed deploy comparison failed, was unavailable or invalid, or had blockers. |
| `2` | The command line is wrong: an unknown flag, a missing argument, a missing `-e`. Setup prints usage with the refusal. |
| `3` | Held for approval: an AI agent's token asked for a change on a protected environment. Not done, not failed. |
| `4` | The outcome of an admitted operation is unknown. |
| `5` | A detailed deploy preview succeeded and found a new or changed app. |

### Manifest keys

The manifest is `kedgr.yml` plus `kedgr.<env>.yml`. Unknown keys are errors. "Required" means the manifest is refused without the key, once the section that holds it is there. The tables below are generated from one definition, `internal/manifest/keys.go`: do not edit them here. `kedgr docs [section|key]` prints the same reference in a terminal, and `kedgr config schema` prints a JSON Schema of the manifest for your editor (see [Look up a key](#look-up-a-key-and-check-it-in-your-editor)).

<!-- BEGIN GENERATED: manifest reference. Edit internal/manifest/keys.go and run: go generate ./internal/manifest -->

#### Top level

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `project` | name | required | The project's name, which prefixes service and Compose project names. Lowercase letters, digits, `_` and `-`, at most 63 characters, starting with a letter or digit. |
| `network` | name | `<project>-<environment>` | Override the environment network to adopt an existing overlay network. `kedgr setup` creates it when it does not exist. |
| `servers` | map | none | Servers by name. Define them in the environment overlay when environments use different servers. Needs 0.7.0 or later: set `min_version` to at least 0.7.0. |
| `servers.<name>.ssh` | string | required | The SSH destination `kedgr setup` connects to, such as `ops@10.0.0.5` or an alias from your SSH config. Setup uses it when the manifest names only this server, when this entry sets `agent: true`, or with `--server <name>`. Needs 0.7.0 or later: set `min_version` to at least 0.7.0. |
| `servers.<name>.address` | string | none | The server's private or VPN IP address. Required on every server in a cluster of several servers. When setup uses this server from the manifest (including an exact `--host` match to its `ssh`), a first install listens on `<address>:7710` unless `kedgr_address` or `--listen` says otherwise; an unmatched `--host` and `--local` still need `--listen`. A later run refuses when the agent listens on another address; when the server lost that address, `--listen` moves the agent. Needs 0.8.0 or later: set `min_version` to at least 0.8.0. |
| `servers.<name>.kedgr_address` | string | none | The private or VPN IP address Kedgr's own API uses on this server when it differs from `address`. `kedgr node` listens on `<kedgr_address>:7711` and is registered there; on the agent's server a first install listens on `<kedgr_address>:7710`. Needs `address`, which Docker Swarm keeps using. Setup does not move an agent whose address the server still has. Needs 3.0.0-rc.2 or later: set `min_version` to at least 3.0.0-rc.2. |
| `servers.<name>.agent` | boolean | `false` | This server runs the control agent and is a manager. Required on exactly one server in a cluster of several servers (implied with one server). Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `servers.<name>.manager` | boolean | `false` | Join this server as an extra Swarm manager. Setup warns about an even number of managers. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `servers.<name>.labels` | map | none | Node labels setup applies at join and keeps in line on every run. Keys starting with `kedgr.` are reserved. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `servers.<name>.labels.<label>` | string | none | The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\^$/`: the characters a Swarm constraint accepts. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `protected` | boolean | `false` | Protect the environment: digest-only deploys, and changes that an AI agent's token asks for are held for approval. |
| `registries` | map | none | Registry credentials, by registry host. |
| `secrets` | map | none | Secrets Kedgr may generate, by name. Each must be read by an app. Needs 0.4.0 or later: set `min_version` to at least 0.4.0. |
| `apps` | map | required | The apps, by name. At least one. The name `ingress` is reserved for the managed ingress connector. |
| `jobs` | map | none | Scheduled or on-demand commands, by name. |
| `backups` | map | none | Volume backups, by name. |
| `destinations` | map | none | Object storage for backups and state backups, by name. |
| `state_backup` | map | none | Snapshots of the agent's own state. |
| `telemetry` | map | none | OpenTelemetry export of metrics and operation records. |
| `probes` | map | none | Scheduled checks, by name. |
| `peers` | map | none | Other agents to watch, by name. |
| `alerts` | map | none | Where alerts go. |
| `ingress` | map | none | Managed Cloudflare Tunnel. |
| `aliases` | map | none | Short names for command lines, for people at a terminal. At most 64. The MCP server does not offer them. See [Aliases](#aliases). Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `aliases.<alias>` | string | none | The command line the alias stands for: a command that talks to an agent, then its arguments, separated by spaces. Quotes are not interpreted, and `-e` and `--config` are not allowed. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `min_version` | version | none | The oldest Kedgr release the manifest works with, such as `0.9.0`. The CLI and the agent refuse a manifest that needs a newer release. See [the top of `kedgr.yml`](#the-top-of-kedgryml). Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `timezone` | string | `UTC` | The time zone every `schedule` is read in, as an IANA name such as `Europe/Lisbon`. A time that does not exist on a day, because the clocks go forward, is skipped. A time that happens twice, because they go back, runs once, the first time. See [Scheduled commands](#step-9-scheduled-commands). Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |

#### `registries.<host>`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `username` | string | required | The user name for the registry. |
| `password_secret` | secret name | required | The secret that holds the password. Store it with `kedgr secret set NAME --registry <host>`. |

#### `secrets.<SECRET>`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `generate` | map | required | Generated by `kedgr setup` at a terminal and by `kedgr secret generate` without a name, only while the secret is not stored and no app that reads it was ever deployed. Needs 0.4.0 or later: set `min_version` to at least 0.4.0. |
| `generate.format` | string | required | How the value is encoded: `hex`, URL-safe `base64` without padding, or `alnum`. Needs 0.4.0 or later: set `min_version` to at least 0.4.0. One of `hex`, `base64`, `alnum`. |
| `generate.bytes` | integer | `32` | How many random bytes (for hex and base64) or characters (for alnum), from 16 to 256. Needs 0.4.0 or later: set `min_version` to at least 0.4.0. |

#### `apps.<name>`

| Key | Applies to | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `hostnames[].access` | compose | name | none | A policy from `ingress.cloudflare.access.policies` protecting this Compose hostname. Omit for public access; an empty reference is invalid. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `kind` | both | string | required | The kind of app: an image app runs as Swarm services, a Compose app as a Docker Compose project. One of `image`, `compose`. |
| `image` | image | string | required | The image's repository, with no tag or digest. |
| `roles` | image | map | required | The app's roles, by name, at least one. A role is a set of containers that run the image with a command, replicas and health check of its own. |
| `file` | compose | string | required | The Compose file's path, relative to the manifest directory. No `..`. |
| `hostnames` | compose | list | none | Public hostnames of a Compose app. Each entry names the hostname, service and container port. Needs `ingress`. A hostname belongs to one app and service. Needs 3.2.0-rc.1 or later: set `min_version` to at least 3.2.0-rc.1. |
| `hostnames[].hostname` | both | string | required | The public hostname, unique across image roles and Compose apps. Needs 3.2.0-rc.1 or later: set `min_version` to at least 3.2.0-rc.1. |
| `hostnames[].service` | both | name | required | The Compose service to publish. It must join the environment's shared network and want at least one replica. Needs 3.2.0-rc.1 or later: set `min_version` to at least 3.2.0-rc.1. |
| `hostnames[].port` | both | integer | required | The service's container port, from 1 to 65535. Needs 3.2.0-rc.1 or later: set `min_version` to at least 3.2.0-rc.1. |
| `project_name` | compose | name | `<project>-<environment>-<app>` | The Compose project name. Never change it once the app holds data. |
| `stateful` | compose | boolean | `false` | Recreating, removing or scaling down the app's containers needs `--allow-recreate` and an `admin` token. Once a release with `stateful: true` is applied, a deploy, rollback or adoption that drops it or changes the app's kind is refused until an admin runs `kedgr stateful clear APP`. |
| `depends_on` | both | list | none | The apps that `kedgr deploy` without an app deploys before this one. Each must be another app of the manifest, listed once, with no cycle. It orders nothing else. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `env` | both | map | none | The environment of the app's containers. A variable's name starts with a letter or `_` and holds letters, digits and `_`. An image app's names may also hold hyphens and dots, as in `services__product-api__http__0` or `discovery.type`. A Compose app's may not, because its Compose file reads them as `${NAME}`. A secret's name holds only letters, digits and `_`. Hyphens and dots need 1.0.1 or later: set `min_version` to at least 1.0.1. |
| `env.plain` | both | map | none | Variables with a value written in the manifest, which is reviewed like code. Names that start with `KEDGR_` are reserved. |
| `env.plain.<VAR>` | both | string | none | The variable's value. |
| `env.secret` | both | list | none | Secrets whose values the containers get, kept in the agent. An entry is a secret's name, which is also the variable's name, or a one-key map from a variable to a secret's name, such as `DATABASE_URL: API_DATABASE_URL`. No variable twice, and none that is also in `plain`. |
| `env.template` | both | map | none | Variables whose value is built from secrets. The agent fills a template in when it deploys. The manifest and the release keep the template, and the filled value is a secret: it is redacted like one. A variable is in one of `plain`, `secret` and `template`. Names that start with `KEDGR_` are reserved. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `env.template.<VAR>` | both | string | none | The variable's template: text with `${NAME}` where the value of the secret NAME goes, such as `postgres://app:${DB_PASSWORD}@db:5432/app`. `$$` writes one `$`, and any other `$` is an error. There are no defaults, no nesting and no references to variables. A reference cannot ask for URL encoding: the hex value `kedgr secret generate` makes by default needs none, but a password with `@` or `/` does, so use one that has none. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `placement` | both | map | none | Where the app runs: exactly one of `server` and `labels`, or `every_server` for an image app. Without it, Swarm places an image app's tasks on any server, and a Compose app runs on the agent's server. In a cluster of several servers, a Compose app and an image role with `volumes` must name a server. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.server` | both | name | none | The one server the app runs on, by its key in `servers`. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.labels` | image | map | none | Node labels a server must all have to run the app's tasks. Keys starting with `kedgr.` are reserved. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.labels.<label>` | image | string | none | The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\^$/`: the characters a Swarm constraint accepts. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.every_server` | image | boolean | `false` | Run `per_server` replicas (one by default) of each role on each server that has all of `labels`, or on every server without `labels`. It replaces the roles' `replicas` and refuses `server`. A role with `volumes` cannot use it. Needs 3.0.0-rc.2 or later: set `min_version` to at least 3.0.0-rc.2. |
| `placement.per_server` | image | integer | `1` | How many replicas of each role run on each matching server, from 1 to 10. Needs `every_server: true`. Each one above the first is its own Swarm service, `<service>-2`, `<service>-3` and so on, and all answer to `<app>-<role>` on the network. Needs 3.0.0-rc.2 or later: set `min_version` to at least 3.0.0-rc.2. |
| `deploy` | image | map | none | How a rollout of a new version runs. |
| `deploy.deploy_timeout` | image | duration | `120s` | Maximum time an image rollout waits for another replica of the new version to become healthy. Each increase in healthy replicas and each verified role starts a fresh window. Only a new high count of distinct healthy replicas renews the current role's window. |
| `deploy.drain_timeout` | image | duration | `30s` | Time the old version gets to finish its requests. Once Kedgr confirms the new replicas are healthy, it allows this duration plus 15 seconds for Swarm to complete the update and the old tasks to drain. |
| `deploy.start_attempts` | image | integer | `3` | How many failed task starts end a rollout, from 1 to 10. Until then, Swarm keeps trying the failed replica. An update that runs out of attempts restores the previous version. `deploy_timeout` can end the rollout first. |
| `deploy.order` | image | string | none | How an update replaces each role's old version. `start-first` starts the new one beside the old one. `stop-first` stops each old replica before its replacement starts, so two versions of a role with one replica never write a volume at once. With several replicas, new ones write beside old ones until all are replaced. Empty: `stop-first` for a role that mounts a read-write volume, and `start-first` for any other role. `config validate` warns about `start-first` on a role with a read-write volume, and about more than one replica of one. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. One of `start-first`, `stop-first`. |
| `deploy.verify` | both | boolean | `true` | Whether a deploy checks, once the new version serves, that published hostnames answer from outside. Image apps also check that each role with a `port` answers on the shared network. A check that fails only warns: the deploy still succeeds. `false` turns these checks off. It does not turn off a role's `readiness`. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `deploy.retain` | both | integer | `5` | The number of recent releases and, separately, terminal operation journals kept per app, at least 1. The applied release is kept as well. A value of 1 leaves no previous release for an ordinary rollback. |
| `hooks` | image | map | none | Steps that run around a deploy. An overlay's list replaces the base manifest's. |
| `hooks.pre_deploy` | image | list | none | Steps that run in order before the new version starts. A failed step stops the deploy. |
| `hooks.post_deploy` | image | list | none | Steps that run in order after the new version is serving. |
| `migrations` | image | map | none | Database migrations, which run as a step of the deploy after the pre-deploy hooks. |

#### `apps.<name>.roles.<role>`

Roles belong to image apps.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `access` | name | none | A policy from `ingress.cloudflare.access.policies` protecting every hostname of this role. Requires role hostnames. Omit for public access; an empty reference is invalid. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `service` | name | `<project>-<environment>-<app>-<role>` | The name of the role's Swarm service. Set it to adopt an existing service. |
| `command` | list | the image's | The container's command, as a list. |
| `entrypoint` | list | the image's | The container's entrypoint, as a list. `command` is passed to it as arguments. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `user` | string | the image's | The user the container runs as: a name or a number, with a group after a colon, such as `1000:1000`. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `replicas` | integer | `1` | The number of replicas, at least 1. Not with `placement.every_server`. |
| `port` | integer | none | The port the role listens on, from 0 to 65535. Needed for `hostnames`. |
| `health` | map | the image's | Readiness for a Swarm image role. Set exactly one of `test` and `uptime`. |
| `health.test` | list | none | The command, as a list that starts with `CMD` or `CMD-SHELL`. Exit code 0 means healthy. The image must contain the command. |
| `health.uptime` | duration | none | How long each Swarm task must stay running before Kedgr counts it as ready. Use a positive duration shorter than `deploy.deploy_timeout`, such as `20s`. Set uptime alone. Kedgr disables Docker health checks for the role. Needs 0.9.0 or later: set `min_version` to at least 0.9.0. |
| `health.interval` | duration | 30s for test | Time between Docker command checks. |
| `health.timeout` | duration | 30s for test | The longest one Docker command check may take. |
| `health.start_period` | duration | 0s for test | Grace time after the container starts. Docker ignores command check failures during this time. |
| `health.start_interval` | duration | Docker's for test | Time between command checks during the start period. Confirm Swarm support in your Docker version. |
| `health.retries` | integer | 3 for test | Failed command checks in a row before Docker marks the container unhealthy, at least 1. |
| `readiness` | map | none | Opt-in readiness for a Swarm image role on the shared network. Before a deploy records the new release, the overlay helper sends `GET path` to the role's `port` until it answers `status`. A role that is not ready within `timeout`, or before the deploy deadline, fails the deploy, and the previous version is restored. Needs `port`. `deploy.verify: false` does not turn it off. Needs 1.0.0 or later: set `min_version` to at least 1.0.0. |
| `readiness.path` | string | required | The path to request. It starts with `/`, uses URL characters, and must not hold a secret: plans and events show it. Needs 1.0.0 or later: set `min_version` to at least 1.0.0. |
| `readiness.status` | integer | `200` | The status that counts as ready, from 100 to 599. Redirects are not followed. Needs 1.0.0 or later: set `min_version` to at least 1.0.0. |
| `readiness.timeout` | duration | `30s` | How long the deploy waits for the role to be ready, from `1s` to `deploy.deploy_timeout`. The deploy deadline also bounds it. Left out, it is 30s, or `deploy.deploy_timeout` when that is shorter. Needs 1.0.0 or later: set `min_version` to at least 1.0.0. |
| `volumes` | list | none | Named volumes to mount, each `name:/absolute/path`, with `:ro` or `:rw` at the end. A named volume, never a host path. |
| `resources` | map | none | Resource limits of each container. |
| `resources.cpu` | string | no limit | Cores, as a string such as `"0.5"`. |
| `resources.memory` | string | no limit | Memory, such as `512M`, `1G` or `256MiB`. |
| `placement` | map | none | Where the role's tasks run, in place of the app's `placement`: exactly one of `server` and `labels`, or `every_server`. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.server` | name | none | The one server the role's tasks run on, by its key in `servers`. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.labels` | map | none | Node labels a server must all have to run the role's tasks. Keys starting with `kedgr.` are reserved. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.labels.<label>` | string | none | The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\^$/`: the characters a Swarm constraint accepts. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `placement.every_server` | boolean | `false` | Run `per_server` replicas (one by default) of the role on each server that has all of `labels`, or on every server without `labels`. It replaces `replicas` and refuses `server`. A role with `volumes` cannot use it. Needs 3.0.0-rc.2 or later: set `min_version` to at least 3.0.0-rc.2. |
| `placement.per_server` | integer | `1` | How many replicas of the role run on each matching server, from 1 to 10. Needs `every_server: true`. Each one above the first is its own Swarm service, `<service>-2`, `<service>-3` and so on, and all answer to `<app>-<role>` on the network. Needs 3.0.0-rc.2 or later: set `min_version` to at least 3.0.0-rc.2. |
| `hostnames` | list | none | Public hostnames of the role. They need `ingress` and `port`. A hostname belongs to one role. |
| `logging` | map | none | The log driver and options of the role's containers. They replace Kedgr's default log rotation, which is `max-size: 10m` and `max-file: 3` on `json-file` or `local`; any other driver gets nothing from Kedgr unless the role sets `logging`. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `logging.driver` | string | required | The Docker log driver, such as `json-file`, `local` or `journald`, or a plugin image. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `logging.options` | map | none | Driver options, as strings, such as `max-size: 50m` and `max-file: "5"`. The role gets exactly these options. Quote a number. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `logging.options.<option>` | string | none | The option's value, at most 1024 bytes. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |

#### Hooks and migrations

Hooks and migrations belong to image apps. A step is either `backup` or `run`, never both.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `hooks.pre_deploy[].backup` | name | none | The step runs the backup of this name and waits for it. The name must be a key of `backups`. A `backup` step takes no other setting. |
| `hooks.pre_deploy[].run` | list | none | The step runs this command, as a list, in a container of the new image with the app's environment. |
| `hooks.pre_deploy[].timeout` | duration | `5m` | A `run` step: the time limit of each attempt, from `1s` to `24h`. A command that runs past it is never retried, because it may still be running. |
| `hooks.pre_deploy[].retries` | integer | `0` | A `run` step: how many more times the command runs after it exits non-zero, from 0 to 5. Set it only for a command that is safe to run again. |
| `hooks.post_deploy[].backup` | name | none | The step runs the backup of this name and waits for it. The name must be a key of `backups`. A `backup` step takes no other setting. |
| `hooks.post_deploy[].run` | list | none | The step runs this command, as a list, in a container of the new image with the app's environment. |
| `hooks.post_deploy[].timeout` | duration | `5m` | A `run` step: the time limit of each attempt, from `1s` to `24h`. A command that runs past it is never retried, because it may still be running. |
| `hooks.post_deploy[].retries` | integer | `0` | A `run` step: how many more times the command runs after it exits non-zero, from 0 to 5. Set it only for a command that is safe to run again. |
| `migrations.version` | list | required | The command that prints one line naming the current schema state. Kedgr stores the line and never interprets it. |
| `migrations.apply` | list | required | The command that brings the schema to the latest state the image knows. |
| `migrations.revert` | list | none | The command that brings the schema back to a given state, which `kedgr rollback --revert-schema` uses. Exactly one argument must be the standalone word `{target}`. |
| `migrations.timeout` | duration | `5m` | The time limit of each migration command, from `1s` to `24h`. |
| `migrations.retries` | integer | `0` | How many times a failed `apply` runs again, from 0 to 5. `version` and `revert` are never retried. |

#### `jobs.<name>`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `app` | name | required | The app the job runs in. |
| `role` | name | none | For an image app: the role whose environment, limits and named volumes the job container takes. Needed when the app has several roles. Not with `service`. |
| `service` | name | none | For a Compose app: the service that runs the command. Not with `role`. |
| `schedule` | string | on demand | A five-field cron expression, read in the manifest's `timezone`, UTC by default. Without it the job runs only on demand. |
| `command` | list | required | The command to run, as a list. An image app runs it in a new container of its applied release, and a Compose app in its service's container. |
| `timeout` | duration | `1h` | The time limit of a run, from `1s` to `24h`. A run past it is stopped; for an image app that stops its container. |

#### `backups.<name>`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `app` | name | required | The app that mounts the volume, or that the command runs in. |
| `volume` | string | none | What to back up: a volume, archived whole. For a Compose app, the key in the Compose file's top-level `volumes`; Kedgr works out the real Docker name. For an image app, the name of a volume one of its roles mounts. A backup has exactly one of `volume` and `command`. |
| `command` | list | none | What to back up instead of a volume: a command whose standard output is the backup, such as a database dump. The output is compressed and sent to the destination as it is produced, with nothing written to the server's disk. A command that exits non-zero, or writes nothing, fails the backup and nothing is kept. Restore it with `kedgr restore KEY --exec`. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `service` | name | none | For a command backup of a Compose app: the service whose running container runs the command. Not with `role`. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `role` | name | none | For a command backup of an image app: the role whose environment, limits and named volumes the command's new container takes. Needed when the app has several roles. Not with `service`. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `timeout` | duration | `1h` | For a command backup: the time limit of the command, from `1s` to `24h`. A command past it is stopped and the backup fails. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `schedule` | string | on demand | A five-field cron expression, read in the manifest's `timezone`, UTC by default. Without it the backup runs only on demand or from a deploy hook. |
| `destination` | name | required | A key of `destinations`. |
| `prefix` | string | `<app>/<volume>` | Where the backup's objects sit in the bucket, under `<project>/<environment>/`. A command backup has `<app>/command` in place of `<app>/<volume>`. |
| `encrypt` | boolean | `false` | Encrypt the backup, the volume archive or the command's output, on the server before it is uploaded, with a key derived from the environment's state key. Restoring the stored object needs that key. Needs 1.0.0 or later: set `min_version` to at least 1.0.0. |
| `before` | name | none | For a volume backup: a job to run first, such as one that dumps a database. If it fails, the backup fails and nothing is uploaded. A command backup needs no such job. |
| `retention` | map | none | How many backups to keep. |
| `retention.keep` | integer or all | `all` | `all`, or a whole number of at least 1: keep that many of the newest successful backups. |

#### `destinations.<name>`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `type` | string | required | The kind of storage: any S3-compatible object storage. One of `s3`. |
| `endpoint` | string | `AWS` | `https://host[:port]`, with no path. `http://` is accepted only for localhost or a loopback address. Leave it out for AWS. |
| `region` | string | none | The bucket's region, when the storage needs one. |
| `bucket` | string | required | The bucket's name: 3 to 63 characters of lowercase letters, digits, `.` and `-`, starting and ending with a letter or digit. |
| `access_key_secret` | secret name | required | The secret that holds the access key. |
| `secret_key_secret` | secret name | required | The secret that holds the secret key. |

#### `state_backup`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `destination` | name | required | A key of `destinations`. |
| `prefix` | string | `berthy-state` | The object prefix of the snapshots, under `<project>/<environment>/`. |
| `schedule` | string | 17 3 * * * | A five-field cron expression, read in the manifest's `timezone`, UTC by default. The default is daily at 03:17. |
| `keep` | integer | `14` | The number of snapshots kept, from 1 to 1000. |

#### `probes.<name>`

A probe has exactly one of `http`, `tcp` and `service`.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `http` | string | none | A URL, `http` or `https`, with a host. |
| `tcp` | string | none | `host:port`, with a port from 1 to 65535. |
| `service` | map | none | A role or Compose service on the shared network, reached by the overlay helper. A Compose service must join the shared network. |
| `service.app` | name | required | The app, which must be in the manifest. |
| `service.role` | name | none | The role, or for a Compose app the service. May be left out when the app has one role. |
| `service.port` | integer | required | The port, from 1 to 65535. |
| `service.path` | string | none | The path to request. It starts with `/`. |
| `expect_status` | list | any 200 to 399 | The status codes that count as healthy, each from 100 to 599. |
| `interval` | duration | `30s` | Time between runs. At least `5s`. |
| `timeout` | duration | `5s` | The longest one run may take. Shorter than `interval`. For a `service` probe, from `1s` to `25s`. |
| `failures` | integer | `3` | Failed runs in a row before the state changes, at least 1. |

#### `peers`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `<name>` | string | none | The base URL of another agent to watch: `http` or `https`, a host and a port, and no path, query or user. |

#### `alerts`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `reminder` | duration | `4h` | How often to repeat an alert while its check keeps failing, on every channel. `0s` turns reminders off. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `deploys` | string | `failed` | Which deploys and rollbacks send a message when they end, on every channel. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. One of `failed`, `all`, `none`. |
| `telegram` | map | none | Alerts to one Telegram chat. |
| `telegram.bot_token_secret` | secret name | required | The secret that holds the bot token. |
| `telegram.chat_id` | string | required | A numeric chat ID, or `@channel_name`. Quote it. |
| `webhook` | map | none | Alerts as an HTTP POST of a small JSON document: `project`, `environment`, `kind` (`check`, `deploy` or `test`), `name`, `state`, `detail`, `since` and `text`, the line Telegram would get. It holds no application output and no secret value. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `webhook.url_secret` | secret name | required | The secret that holds the URL, an `http` or `https` URL with a host. The URL is often the credential, so it is never in the manifest. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `heartbeat` | map | none | Dead man's switch: the agent sends one `GET` to a URL every `interval` while it runs and Docker answers, with a 5-second timeout and no retries. A service that watches for the pings raises the alarm when they stop. `kedgr checks` and `doctor` show a `heartbeat` entry with the time of the last accepted ping. It is `unknown` when the URL cannot be reached, and it never alerts. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `heartbeat.url_secret` | secret name | required | The secret that holds the URL, an `http` or `https` URL with a host. A 2xx answer counts as accepted. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `heartbeat.interval` | duration | `1m` | Time between pings. At least `10s`. A change applies within a minute. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |
| `webhook.headers_secret` | secret name | none | The secret that holds request headers, `name=value,name=value`, for example an `Authorization` header. Needs 0.2.0 or later: set `min_version` to at least 0.2.0. |

#### `telemetry`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `otlp_endpoint` | string | required | The collector's OTLP endpoint. The agent runs on the host, so it must be an address the host can reach; a Docker service name does not resolve there. |
| `headers_secret` | secret name | none | The secret that holds request headers in the `OTEL_EXPORTER_OTLP_HEADERS` form, `name=value,name=value`, for backends that need authorization. |

#### `ingress`

Image roles publish with `apps.<name>.roles.<role>.hostnames` and select a policy with `apps.<name>.roles.<role>.access`. Compose apps publish with `apps.<name>.hostnames`, whose entries specify `hostname`, `service`, `port` and optional `access`. Access keys need 3.2.0-rc.2 or later. Omission of `access` means public; removing it can make a hostname public. `cloudflare.account_id` and `cloudflare.api_token_secret` are optional. Leaving either out needs 3.4.0-rc.1 or later: set `min_version` to at least 3.4.0-rc.1. See the managed-ingress guide for adoption, takeover and cleanup.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `cloudflare.access` | map | none | Cloudflare Access protection for hostname policy references. Requires a Zero Trust account with one-time PIN login. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `cloudflare.access.login` | list | required | The login methods: exactly `[onetimepin]`. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `cloudflare.access.session` | duration | `168h` | Application session duration from `0s` through `720h`, inclusive. Uses Go duration units, including compound durations. Kedgr does not change the global session; ingress status reports when it is shorter. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `cloudflare.access.policies` | map | required | Named reusable allow policies, created on first use by a deployed protected hostname. At least one policy is required. Matching unmarked policies are adopted read-only. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `cloudflare.access.policies.<name>` | map | none | One allow policy. At least one email or email domain is required; the lists form a union. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `cloudflare.access.policies.<name>.emails` | list | none | Bare email addresses, without display names, comments or whitespace. Domains ignore case; mailbox local parts retain case. No duplicate addresses. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `cloudflare.access.policies.<name>.email_domains` | list | none | Email domains, without wildcards, URLs or an `@` prefix. Domains ignore case and must not repeat. Needs 3.2.0-rc.2 or later: set `min_version` to at least 3.2.0-rc.2. |
| `cloudflare` | map | required | Managed ingress: Kedgr owns the tunnel, the connector that runs on the server, the hostname routes and the DNS records. |
| `cloudflare.account_id` | string | none | The Cloudflare account that owns the tunnel. Optional: without it, the agent uses the account of the managed credential stored under `api_token_secret`, or else of applied ingress. |
| `cloudflare.api_token_secret` | secret name | `CLOUDFLARE_API_TOKEN` | The secret that holds the Cloudflare API token. Optional. |
| `cloudflare.image` | string | required | The connector's image, with a tag or a digest. |
| `cloudflare.replicas` | integer | `1` | The number of connectors, at least 1. |
| `cloudflare.tunnel` | name | `<project>-<environment>` | The tunnel's name in Cloudflare. |
| `cloudflare.placement` | map | none | Where the connectors run: exactly one of `server` and `labels`, or `every_server`. Without it, Swarm places them on any server. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `cloudflare.placement.server` | name | none | The one server the connectors run on, by its key in `servers`. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `cloudflare.placement.labels` | map | none | Node labels a server must all have to run a connector. Keys starting with `kedgr.` are reserved. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `cloudflare.placement.labels.<label>` | string | none | The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\^$/`: the characters a Swarm constraint accepts. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `cloudflare.placement.every_server` | boolean | `false` | Run one connector on each server that has all of `labels`, or on every server without `labels`. It replaces `replicas`. Needs 3.0.0-rc.1 or later: set `min_version` to at least 3.0.0-rc.1. |
| `cloudflare.dns` | boolean | `true` | Whether Kedgr creates the DNS records. |

<!-- END GENERATED: manifest reference -->

#### Limits and reserved names

- The manifest, and each overlay, are at most 1 MiB. YAML nesting at most 64 levels.
- A Compose file is at most 512 KiB, UTF-8, with no NUL.
- The secret name `TUNNEL_TOKEN` and the app name `ingress` are reserved for managed ingress, whether or not the manifest uses it. See [Remove one app](#remove-one-app) for an app that already has the name.
- Environment names that start with `KEDGR_` are reserved for the variables Kedgr sets (see Environment in step 2).
- A secret value is at most 64 KiB.

### Agent configuration

The agent reads one JSON file, `/etc/kedgr/agent.json`, which `kedgr setup` writes. It must not be readable by group or others (mode `0600`). Unknown keys are errors. You normally do not edit it: tokens are made with `kedgr token create`. An `agent.json` of a release before projects (one environment at the top level, no `environments` list) is refused: set the server up again with `kedgr setup` after [moving the old install aside](#a-server-set-up-before-projects).

| Key | Required | Meaning |
| --- | --- | --- |
| `server` | no | Name of the agent's server (lowercase letters, digits, `-` and `_`, matching a `servers` key). `kedgr setup` writes it when targeting a manifest server and never changes it once set (`the agent's server is named <old>; setup does not rename it`). Without it, the agent uses the host's hostname. At start the agent sets its Swarm node's `kedgr.server` label to this name. If this name is set and the hostname is not a valid server name, such as `Desktop-1`, the agent also records volumes kept from removed apps under that hostname as kept on this server. |
| `listen` | yes | `address:port`. The address must be a loopback, private or VPN (`100.64.0.0/10`) IP, never `0.0.0.0`. |
| `docker_socket` | no | Path to the Docker socket. Default `/var/run/docker.sock`. |
| `approval_ttl` | no | How long a held request waits, a Go duration of at least `1m`. Default `15m`. |
| `compose_command` | no | The Compose command as a list. Default `["docker", "compose"]`. The Compose plugin must be installed system-wide, or this must name a standalone Compose binary. |
| `log_format` | no | `text` (default) writes readable key-value records. `json` writes one JSON object per log line. |
| `log_level` | no | `info` (default) shows info and higher levels. `debug` also shows Docker API timing records. |
| `cloudflare_api_url` | no | Overrides the Cloudflare API base URL. `https`, or `http` on a loopback host. For tests. |
| `telegram_api_url` | no | Overrides the Telegram Bot API base URL. Same rule. For tests. |
| `cluster` | yes | The server's `state_dir` and `key_file` plus optional `alerts`. Setup uses `/var/lib/kedgr/cluster/state` and `/var/lib/kedgr/cluster/key`. These paths must be separate from all hosted state directories, keys and key rotation files. |
| `environments` | yes, at least one | List of hosted environments. Each entry is below. A (project, environment) pair, a `state_dir`, a `key_file` and a `network` each appear once in the file. |

Restart `kedgr.service` after changing `log_format` or `log_level`. Setup preserves explicit logging settings on subsequent runs.

Search the agent's journal for the `operation_id` printed by the CLI. The `operation started` and `operation ended` records include `project`, `environment`, `operation_id`, `operation_kind`, and `actor`. The end record includes the committed `state`.

At `debug` level, each `docker call` record includes `method`, an endpoint template such as `/images/{ref}/json`, the HTTP `status`, and `duration_ms`. Status `0` means the call failed before receiving an HTTP response. HTTP calls are timed through the close of their response body, including streamed pulls and the Docker event feed. Attach and exec upgrades are timed through the handshake.

Each entry of `environments`:

| Key | Required | Meaning |
| --- | --- | --- |
| `project` | yes | The project name. |
| `environment` | yes | The environment name, such as `prod`. |
| `state_dir` | yes | Directory of this environment's state (SQLite). Setup uses `/var/lib/kedgr/environments/<project>/<environment>/state`. |
| `key_file` | yes | The 32-byte encryption key for that state. Setup uses `/var/lib/kedgr/environments/<project>/<environment>/key`. Every hosted environment has state and a key. |
| `protected` | no | `true` marks the environment as protected from the first start. |
| `network` | no | The shared network of this hosted environment. `doctor` checks it. Setup writes it from the manifest, or defaults it to `<project>-<environment>`. |
| `tokens` | yes, at least one | List of `{"name": ..., "digest": <64 hex>, "scope": "read"\|"deploy"\|"admin", "agent": true\|false}`. `name` and `agent` are optional. Digests must be unique across the whole file, and so must names within one entry (letters, digits, `.`, `-`, `_`). Setup writes the first `admin` token here, and `--new-token` adds one. A token here never expires and cannot be revoked through the API: remove it from the file and restart the agent. Every token made with `kedgr token create` is in that environment's state instead, and the agent accepts both. A token name is unique across the two for that environment. |

Example (the digest is a placeholder):

```json
{
  "listen": "192.168.50.5:7710",
  "docker_socket": "/var/run/docker.sock",
  "approval_ttl": "15m",
  "cluster": {
    "state_dir": "/var/lib/kedgr/cluster/state",
    "key_file": "/var/lib/kedgr/cluster/key"
  },
  "environments": [
    {
      "project": "todo",
      "environment": "prod",
      "state_dir": "/var/lib/kedgr/environments/todo/prod/state",
      "key_file": "/var/lib/kedgr/environments/todo/prod/key",
      "protected": true,
      "network": "todo",
      "tokens": [
        { "name": "admin", "digest": "<64 hex characters>", "scope": "admin" },
        { "name": "claude", "digest": "<64 hex characters>", "scope": "deploy", "agent": true }
      ]
    }
  ]
}
```

The agent API is HTTP and JSON. Streams (logs, metrics, operation events) use server-sent events, so `curl` and AI agents can read them without a client library. Only `GET /healthz` needs no token. A token is `bty.<project>.<environment>.<64 hex characters>`, sent as `Authorization: Bearer <token>`. It works only for its own hosted environment.

### Token scopes

| Scope | Allows |
| --- | --- |
| `read` | `ps`, `describe`, `logs`, `stats`, `df`, `history`, `wait`, `doctor`, `audit`, `agent-info`, `checks`, `jobs`, `server list`, `lock status`, `backup list`, `ingress status`, `approvals` (without plans), following an operation's events. |
| `deploy` | Everything in `read`, plus `diagnostics`, `job logs`, `deploy`, `rollback`, `restart`, `scale`, `backup run`, `ingress apply`, `lock acquire`, `lock release`, `job run`, `job cancel`, `cancel`, `alerts test`, and the plans in `approvals`. |
| `admin` | Everything in `deploy`, plus `secret`, `exec`, `run`, `prune`, `restore`, `state-backup`, `key rotate` (not for an agent token), `remove`, `destroy`, `recovery resolve`, `stateful clear`, `approve`, `reject`, `token list`, `token create`, `token revoke` (the last two never for an agent token), and the flags `--allow-recreate`, `--adopt`, `--replace-existing`, `--revert-schema`. Compose settings that reach into the host. |

An `admin` token can authorize Compose settings that reach into the host, such as a writable bind mount of `/`. A deploy that uses them can act as root on that server, including on the other hosted environments and the agent's own configuration. On a protected environment, a deploy sent with a token marked `agent` still waits for a person's approval, and that token cannot approve or reject its own request. Give `admin` tokens only to people you would give root on the server; give CI and AI agents `deploy`.

A token marked `agent` has the scope it says. The mark only decides whether its changes are held on a protected environment, and that it can never approve or reject.

### MCP tools

See [step 11](#connect-an-ai-agent-through-mcp). The eleven read-only tools are `list_resources`, `list_servers`, `describe_resource`, `list_console_logs`, `get_stats`, `list_deploys`, `get_deploy_diagnostics`, `list_backups`, `wait_for_resources`, `doctor` and `list_approvals`. The write tool, `execute_resource_command` (`deploy`, `rollback`, `restart`, `backup_run`, `restore`), requires `GET whoami`, so the agent needs the release that ships it. It also requires an agent token with the `deploy` or `admin` scope. Step 11 also describes the three prompts, `explain_failed_deploy`, `troubleshoot_resource` and `health_report`.

### Terminal UI keys

See [step 12](#step-12-the-terminal-ui).

### Files Kedgr leaves on the server

| Path | What |
| --- | --- |
| `/usr/local/bin/kedgr` | The binary. |
| `/etc/kedgr/agent.json` | The agent's configuration. Owner `kedgr:kedgr`, mode `0600`. `/etc/kedgr` is `root:kedgr`, mode `0750`. |
| `/etc/systemd/system/kedgr.service` | The service. It runs `kedgr agent --config /etc/kedgr/agent.json` as the `kedgr` user in the `docker` group, with `StateDirectoryMode=0700`. |
| `/var/lib/kedgr/environments/<project>/<environment>/state/` | One hosted environment's state: `state.db` (SQLite), and `compose/<app>/` with each Compose app's stored files and `.env`. `state.db.creating` exists only while the agent's first start builds the database; the next start replaces one that an interrupted start left. The agent does not start with a new database when `state.db` is missing but `state.db-wal`, `state.db-shm` or `state.db-journal` is there. |
| `state.db.prev`, `state.db-wal.prev`, and `state.db.prev.manifest` in each previous state directory | Setup keeps one generation of the database and its WAL when present, along with a manifest of what existed. Owner `kedgr`, mode `0600`. The copies can hold encrypted secrets. |
| `/var/lib/kedgr/environments/<project>/<environment>/key` | That environment's encryption key. `kedgr:kedgr`, mode `0600`. Never uploaded. |
| `/var/lib/kedgr/environments/<project>/<environment>/key.prev` | The key from before the last rotation, kept until the next state snapshot succeeds. `key.next` exists only while a rotation runs. |
| `/etc/kedgr/node.json` | On non-agent cluster servers: `kedgr node` configuration (`listen`, `docker_socket`, `token_digest`). Owner `root:kedgr`, mode `0640`. |
| `/etc/systemd/system/kedgr-node.service` | On non-agent cluster servers: the `kedgr node` systemd service. |
| `/var/lib/kedgr-node/compose/` | On non-agent cluster servers: committed Compose project directories and retained-volume records owned by `kedgr` (mode `0700`). |

Besides these, Kedgr creates Docker objects: Swarm services named `<project>-<environment>-<app>-<role>`, Compose projects named `<project>-<environment>-<app>`, role volumes named `<project>-<environment>_<volume>`, one attachable overlay network per hosted environment (default `<project>-<environment>`), a probe helper container and image (`kedgr-helper:<hash>`) when a service probe needs it, and the connector service `<project>-<environment>-ingress-connector` when managed ingress is on. Objects it created carry `kedgr.project` and `kedgr.environment` labels.

---

## 6. Limits and what is not there yet

- **One agent per cluster, and data stays on its server.** One control agent on the `agent: true` manager handles the whole Swarm cluster, with `kedgr node` on each other server (see [Add a second server](#add-a-second-server)). Data-bearing apps do not move automatically between servers (back up, remove with `--volumes`, redeploy and restore), and `kedgr migrate` moves single-server environments only.
- **No upgrade in place from a release before projects.** Move the old configuration, state and key aside, then run setup again ([A server set up before projects](#a-server-set-up-before-projects)).
- **The agent needs at least one hosted environment.** After `destroy`, [use setup to remove a hosted environment](#more-than-one-project-or-environment-on-a-server) when the server still hosts another pair. For the final pair, add `--purge --retire-agent`, which retires the agent with it.
- **Host ports are shared** by everything on a server. Two hosted environments cannot both publish the same host port.
- **No finer grant than `admin` for host access through Compose.** A deploy that reaches the host with an `admin` token is root-equivalent on its server (see [Token scopes](#token-scopes)); on a protected environment, a token marked `agent` still waits for a person's approval and cannot approve its own deploy.
- **Plain HTTP over a private network.** The agent has no TLS. It relies on the private network for encryption and authenticates every request with a token. Do not expose its port to the internet.
- **No proxy and no certificates.** Kedgr ships no reverse proxy. Public traffic enters through Cloudflare Tunnel (managed) or an app you run yourself.
- **Limited secret interpolation.** A template (`env.template`) joins secrets into one value with `${NAME}` only: no defaults, no nesting, no URL encoding and no references to variables. Kedgr can make a random secret on the server with `kedgr secret generate`. See step 2 and [generating a random secret](#generate-a-random-secret).
- **Secrets live in the agent's store.** There is no external secret manager. Remote `kedgr setup` saves a copy of the encryption key under `~/.kedgr/keys`; store another in a password manager or vault.
- **`kedgr update` updates only the CLI.** Upgrade the agent by running `kedgr setup` again with the newer CLI.
- **No starter manifest.** There is no command that writes one. Start from `examples/todo` and check it with `kedgr config validate`.
- **No web UI, and no long-term logs or metrics.** Kedgr keeps the last hour of metrics in memory and stores no logs. Export metrics over OpenTelemetry and send logs to a backend of your choice.
- **Telegram and one HTTP webhook are the only alert channels.** Email, Slack and the others are reached through the webhook.
- **Images are not built.** CI builds and pushes them.
- **A Compose app has no automatic rollback, no `scale` and no `--version`.** `exec` works on a Compose app with `--service`. A Compose `build:` is refused.
- **Compose hostnames serve one selected running replica.** They need the service itself on the shared network and at least one desired replica. Scaling the service does not load-balance its public hostname. They need Kedgr v3.2.0-rc.1 or later on the CLI and agent.
- **Release downloads need a published release of that version.** The repository's release workflow publishes one when a version tag (`v*`) is pushed, with the `kedgr-<os>-<arch>` CLIs, `checksums.txt`, its signature `checksums.txt.sig` and a provenance attestation for each binary. A release publishes only a commit whose CI run succeeded, and the workflow can also be run by hand as a dry run that signs with a key made for that run and publishes nothing. A Linux CLI of the server's architecture uploads itself. A release CLI on another platform downloads its own version from the release site (`KEDGR_RELEASE_URL` overrides it) and installs it only when its signed checksum matches (see "Verifying a release"). A development build on another platform, or a version with no published release, uses `--binary <path>` instead. Setup accepts one build per architecture by repeating that flag; migration keeps its single-path option.
- **A move has downtime and moves only volumes the environment created that hold their own data.** `kedgr migrate` stops the apps for the copy; there is no read-only phase. A volume created outside the environment, a bind-backed volume and a volume of another driver stay on the old server; `--dry-run` lists them with the reason.
- **A scheduled restore drill is not built.** You verify restores by hand (steps 10 and 15).

#### Not verified against real services

- Cloudflare's answer for an account that never enabled Zero Trust has not
  been verified against real Cloudflare. The fake exercises the control plane;
  `test/fakecloudflared` neither proxies requests nor validates JWTs.

If you rely on any of these scenarios, test them in a non-production environment first.

- **Cloudflare** — Token scopes, API error codes, rate limits, `--replace-existing`, DNS conflicts, connector updates, the pinned image's readiness command on a running, ready connector, cross-account authorization, and the parts of the managed-credential lifecycle not yet run: `connect` with a changed policy, `--resume` after an interrupted `connect`, `rotate` or `disconnect`, and orphan cleanup.
- **Compose hostnames** — `deploy --all`, `destroy` and `deploy --adopt` with Compose hostnames, approval of a held Compose deploy, and a published service on a second server.
- **Contexts** — Links on macOS and Linux, and the UI picker's linked directories and its `c` key.
- **Clusters** — More than two servers, multiple managers, manager failure, `kedgr setup --leave`, `kedgr server drain`, cluster backups and restores, Docker upgrades on a running cluster and encrypted overlays on a network with a 1500-byte MTU.
- **Setup** — `sudo` with `log_input` enabled and the v3.0.0 diagnostic that names the address and port to allow when a firewall blocks access to `kedgr-node` on port 7711.
- **SSH and server addresses** — SSH through jump hosts, a reboot that preserves the server's address and the v1.0.0 agent's error message and recovery procedure after an address change (see "The server's address changed").
- **S3** — Providers other than Cloudflare R2, interruption by `kill -9` during a snapshot and large state databases.
- **Scheduled backups** — Automatic backups and state snapshots on a rebuilt server.
- **Public ports** — Finding alerts through Telegram (only a webhook was used), and setup's notice for an existing Swarm manager that listens on every address.
- **Trivy** — Scans on production servers and Trivy alerts delivered through Telegram.
- **OpenTelemetry** — Sending data to a collector over HTTPS, backend authorization and whether the agent meets its 30 MB memory target with telemetry enabled.
- **Approvals** — Expiry after the default 15 minutes and an agent restart while an approval is pending.
- **MCP** — Connections over standard input and output with clients such as Claude Code and Claude Desktop.
- **TUI** — Display in macOS Terminal and iTerm2, plus visual checks with light backgrounds and `NO_COLOR`.
