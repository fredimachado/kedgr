# Kedgr

Kedgr deploys and runs apps on your own Docker servers. One Go binary is the agent on the server, the CLI on your laptop and in CI, a terminal UI, and an MCP server for AI agents. You describe your apps in a manifest in your repository, CI builds and pushes the images, and Kedgr deploys them: zero-downtime image rollouts, automatic rollback, health checks and alerts, scheduled commands, volume backups, and approvals for changes that AI agents ask for.

It is for a small team that runs one or several web applications on its own servers. One agent hosts any number of (project, environment) pairs. It has no web dashboard and builds no images.

Kedgr was built to replace a Dokploy setup, and its author is moving all their own projects from Dokploy to Kedgr. [How it compares](#how-it-compares) with Dokploy, Kamal, Coolify, Dokku and CapRover is below, including when you should pick one of them instead.

## Kedgr is opinionated

Kedgr makes choices so that you do not have to. If you disagree with several of these, another tool in the comparison will suit you better.

- **One agent per cluster.** One agent on the manager hosts any number of (project, environment) pairs, of one or several projects; additional servers in a multi-server Swarm cluster run a small `kedgr node` service. Each hosted environment has its own secrets and tokens. There is no central control plane.
- **Swarm for stateless apps, Compose for stateful ones.** Image apps run as Docker Swarm services, even on one server, for rolling updates and rollback. Databases and caches are Docker Compose apps, and a `stateful` one is never recreated unless a command names it.
- **CI builds, Kedgr deploys.** Kedgr never builds an image. It deploys images that already exist in a registry, pinned by digest.
- **Protected environments pin by digest.** A tag can move. On a `protected` environment the agent admits only a `sha256:` digest. A human administrator can pick a tag in the CLI. After checkout is frozen the CLI resolves it once, shows the full digest and plan, and asks before admission.
- **The manifest lives in the app's repository.** YAML: a base file plus one overlay per environment. Every deploy sends the manifest of the commit it deploys. Nothing is configured by hand on the server.
- **A private agent API.** The agent listens on one private address (a VPN such as WireGuard or Tailscale) and every request carries a scoped token. It is never meant to be on the public internet.
- **Secrets stay in the agent.** They are encrypted on the server, write-only from the CLI, and the manifest names them without holding values.
- **No bundled proxy.** Public traffic enters through a Cloudflare Tunnel that Kedgr can manage for you (tunnel, connector, hostnames and DNS records), or through an ingress app you run yourself.
- **AI agents are first-class users.** They get their own tokens. On a protected environment, what an agent asks for is held until a person approves it.

## What you get

- Zero-downtime image deploys: the new version starts beside the old one, must pass its health check, then takes traffic. A failed rollout rolls back to the previous digest by itself.
- `kedgr deploy` with no app deploys every app of the manifest in `depends_on` order.
- Release history with the commit and the requested tag, and `kedgr rollback` to any recorded release.
- Migration and hook steps around a deploy, and a deploy lock.
- Live logs (with per-replica filtering), CPU, memory and disk metrics, and OpenTelemetry export.
- Health probes and alerts to Telegram.
- Opt-in daily Trivy scans of running managed images on each server, with vulnerability checks and existing Telegram and webhook alerts. See [setup and resource limits](docs/user-guide.md#daily-vulnerability-scans).
- Scheduled commands inside app containers.
- Volume backups to S3-compatible storage with restore, and snapshots of the agent's own state.
- `kedgr setup` installs Docker, Swarm, the agent, and `kedgr node` across a multi-server Swarm cluster over SSH.
- A terminal UI (`kedgr ui`) for apps, logs, server metrics and approvals, with restart, rollback and approve from the keyboard.
- An MCP server (`kedgr mcp`) that offers changes only to an agent token with the deploy or admin scope. Changes on a protected environment wait for a person's approval.

## Quick start

You need a Linux server with systemd (amd64 or arm64), a private address on it, and an account that is `root` or has passwordless `sudo`, and SSH key login to that account: setup never types a password ([how to set both up](docs/user-guide.md#log-in-with-a-key-and-sudo-without-a-password)). Setup does not create the server, its firewall or your VPN. Read the [user guide](docs/user-guide.md#step-1-prepare-a-server-and-set-it-up) before you point it at a server you care about.

**1. Install the CLI.** On Linux and macOS:

```bash
curl -fsSL https://kedgr.pages.dev/install.sh | sh
```

On Windows (PowerShell):

```powershell
irm https://kedgr.pages.dev/install.ps1 | iex
```

Each script downloads the release binary, checks it against `checksums.txt`, and installs it (on Windows, into `%LOCALAPPDATA%\Programs\kedgr`, added to the user `PATH`). Set `KEDGR_VERSION` to install a specific release instead of the latest.

Or download by hand from the [release](https://github.com/fredimachado/kedgr/releases/tag/v3.1.0). The files are named `kedgr-<os>-<arch>` for linux and darwin on amd64 and arm64, plus `kedgr-windows-amd64.exe`, `checksums.txt` and `checksums.txt.sig`:

```bash
VERSION=v3.1.0 OS=linux ARCH=amd64     # OS: linux or darwin. ARCH: amd64 or arm64.
curl -fsSLO https://github.com/fredimachado/kedgr/releases/download/$VERSION/kedgr-$OS-$ARCH
curl -fsSLO https://github.com/fredimachado/kedgr/releases/download/$VERSION/checksums.txt
sha256sum --ignore-missing -c checksums.txt    # on macOS, compare the hash with shasum -a 256
chmod +x kedgr-$OS-$ARCH && sudo mv kedgr-$OS-$ARCH /usr/local/bin/kedgr
kedgr version
```

On Windows, download `kedgr-windows-amd64.exe` and `checksums.txt`, check the hash with `Get-FileHash kedgr-windows-amd64.exe -Algorithm SHA256`, and put the renamed `kedgr.exe` on your `PATH`.

A CLI newer than v2.1.0 can install later releases with `kedgr update`.

With the GitHub CLI: `gh release download v3.1.0 -R fredimachado/kedgr -p 'kedgr-linux-amd64' -p checksums.txt`.

See [Verifying a release](docs/user-guide.md#verifying-a-release) for how setup checks the signature and how to verify a download yourself.

To try a development build instead, clone this repository and run `go build -o kedgr ./cmd/kedgr`. Pass `--binary` to setup when that CLI is not a Linux build of the server's architecture.

**2. Write a manifest** in your repository. `kedgr.yml`:

```yaml
project: hello
network: hello
min_version: 0.8.0

registries:                      # only for a private image
  ghcr.io:
    username: acme
    password_secret: GHCR_TOKEN

apps:
  web:
    kind: image
    image: ghcr.io/acme/hello    # the repository only; you pick the version at deploy time
    roles:
      web:
        replicas: 2
        port: 8080
        health:
          test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
          interval: 15s
          start_period: 30s
    env:
      plain:
        LOG_LEVEL: info
      secret:
        - DATABASE_URL
```

`kedgr.prod.yml`, the overlay for the `prod` environment:

```yaml
protected: true
servers:
  web1:
    ssh: ops@192.168.50.5
    address: 192.168.50.5
```

Check both without a server: `kedgr config validate -e prod`.

**3. Set up the server** from the directory that holds that manifest. Look first with `--dry-run`, which changes nothing, then run it for real. It saves the first admin token in your credential store, or prints it if saving is unavailable or unconfirmed. Use `--show-token` to print it as well. Setup writes the CLI configuration to your user configuration directory (`~/.config/kedgr/config.json` on Linux), which the other commands read by default. With no `kedgr.yml` in the directory, pass `--project hello` instead.

```bash
kedgr setup -e prod --dry-run
kedgr setup -e prod
```

Later runs are the same command. `--host ops@192.168.50.5 --listen 192.168.50.5:7710` still works without a `servers` entry. If setup prints the token because it could not confirm a save, keep it privately and set it in the named variable. The default token variable is `KEDGR_<PROJECT>_<ENVIRONMENT>_TOKEN` (here `hello` from the manifest). Run one `kedgr setup` at a time against a server.

Remote setup saves a private copy of the encryption key under `~/.kedgr/keys`. Check `cli_key` for the saved path. If it says `not saved`, follow the first instruction under `next steps`. Keep another copy in a password manager. You need the key to recover secrets if the server is lost. See the [key backup instructions](docs/user-guide.md#save-three-things).

**4. Set the secrets.** At a terminal, setup generates declared secrets and asks for the remaining values without showing them. Run the guide again with `kedgr secret set -e prod`, or set a value by name:

```bash
kedgr secret set GHCR_TOKEN --registry ghcr.io -e prod
kedgr secret set DATABASE_URL -e prod
```

For the registry token Kedgr prints a link that creates a GitHub token with only `read:packages`, and tries the token against `ghcr.io` before it stores it. In CI, pipe the value instead: `printf '%s' "$VALUE" | kedgr secret set NAME -e prod`. To replace a token later, run the same `secret set` command again: Kedgr keeps the registry, and running services get the new password without a restart.

**5. Deploy.** On protected `prod`, CI deploys an explicit digest. At a terminal a human admin can pick a tag instead. After checkout is frozen the CLI resolves it, shows the pinned digest and plan, and waits for confirmation (default no).

```bash
kedgr versions web -e prod
kedgr deploy web -e prod --version v1.0.7

kedgr deploy web -e prod --version sha256:<64 hex characters> --dry-run
kedgr deploy web -e prod --version sha256:<64 hex characters> --commit "$(git rev-parse HEAD)"
kedgr ps -e prod
kedgr ui -e prod
```

The [user guide](docs/user-guide.md) goes on from here with a todo app that has a database and a cache, CI deploys, public hostnames, alerts, backups, protected environments and AI agents. The finished files are in [`examples/todo/`](examples/todo/), and a runnable app with its CI is in [kedgr-examples](https://github.com/fredimachado/kedgr-examples).

## How it compares

Kedgr's author wrote this section, so read it with that in mind. Every cell below comes from the project's own documentation or repository, checked on 2026-11-17; the image vulnerability scans row was checked on 2026-12-16. "—" means the documentation checked does not say, so treat it as unknown, not as "no". Versions change; follow the links under the tables.

### What they are

| | Kedgr | Kamal | Dokploy | Coolify | Dokku | CapRover |
| --- | --- | --- | --- | --- | --- | --- |
| Interface | CLI, terminal UI, MCP | CLI | Web UI, CLI, API, MCP | Web UI, API, CLI, MCP | CLI over SSH. A web UI only in the paid Dokku Pro | Web UI, CLI, API |
| What runs on the server | Kedgr's own agent (systemd) on the manager, `kedgr node` on other cluster servers, plus Docker | Docker and a kamal-proxy container. Kamal itself runs on your machine and works over SSH | A control plane (web app, PostgreSQL, Traefik) | A Coolify instance, which reaches servers over SSH | Dokku on the host | CapRover, nginx and Docker Swarm |
| Where images are built | In your CI. Kedgr only deploys | On your machine or a remote builder, pushed to a registry | On the server or a build server (Nixpacks, Railpack, Dockerfile, buildpacks), or an existing image | On the server or a build server (Nixpacks, Railpack, Dockerfile, Compose), or an existing image | On the server (Dockerfile or buildpacks), or from an image | On the server from a `captain-definition`, or an existing image |
| Orchestration | Docker Swarm for image apps, Compose for stateful apps | Plain Docker over SSH | Docker Swarm, Compose or Stack | Docker and Compose. Swarm is deprecated | Plain Docker on one server. An optional k3s scheduler | Docker Swarm |
| Databases | Compose apps marked `stateful`, from your own Compose file | Accessories, managed separately from the app | Managed MySQL, PostgreSQL, MongoDB, MariaDB, libSQL, Redis | One-click databases | Plugins | Deployed as apps or one-click apps |
| Multi-server | Yes: Swarm clusters with one agent on the manager and `kedgr node` on workers and extra managers; `kedgr setup` joins and labels every server in the manifest, with per-app and per-role placement | Yes, a list of hosts | Remote servers, or Swarm nodes | Yes, standalone servers. Swarm is deprecated | One server, or the k3s scheduler | Yes, Swarm nodes |
| License | MIT | MIT | Apache-2.0, except a proprietary directory | Apache-2.0 | MIT | Apache-2.0 with an appendix |
| Written in | Go, one binary | Ruby | TypeScript | PHP | Shell | TypeScript |

### How they run things

| | Kedgr | Kamal | Dokploy | Coolify | Dokku | CapRover |
| --- | --- | --- | --- | --- | --- | --- |
| Zero-downtime deploys | New version starts first and must pass its health check | kamal-proxy switches traffic once the new container answers `GET /up` | With a health check you configure, via Swarm | Rolling update. Not for Compose apps, and no guarantee | Health checks, then traffic switches | Documented, with health checks and update settings |
| Rollback | Automatic when a rollout fails. `kedgr rollback` to any recorded release | `kamal rollback VERSION`, from old containers kept for 3 days by default | Swarm rollback on failed health checks, and manual to a stored image | Manual, to a retained image | — | Revert in Version History |
| Secrets | Encrypted in the agent, write-only | `.kamal/secrets`, with 1Password, LastPass and Bitwarden helpers | Environment variables, shared or per service, and external secret managers | Environment variables | Environment variables | Environment variables |
| Public ingress and TLS | No proxy. Optional Cloudflare Tunnel managed by Kedgr | kamal-proxy, with Let's Encrypt on a single server | Traefik. Cloudflare Tunnel by a manual guide | Traefik (default), Caddy, or your own. Cloudflare Tunnel by a manual guide | nginx by default. Caddy, HAProxy, OpenResty and Traefik also documented | nginx with Let's Encrypt |
| Backups | Volumes to S3-compatible storage on a schedule, restore, agent state snapshots | — | Database backups to S3 destinations, and volume backups | Scheduled database and volume backups to S3 and others | A documented manual procedure | Documented manual procedures |
| Health checks and alerts | Probes and built-in conditions. Alerts to Telegram and an HTTP webhook | — | Notifications of deploy results (Slack, Discord, Telegram, email) | Monitoring and notifications (email, Discord, Telegram, Slack, Pushover, webhook) | — | NetData monitoring, with optional alerts |
| Image vulnerability scans | Opt-in daily Trivy scan of the running images on every server, at the lowest CPU and I/O priority. Alerts to Telegram and an HTTP webhook | — | — | Opt-in per server: Syft and Grype at each deploy and daily on running images. Can block deploys. Email alerts by default | — | — |
| AI agent access | MCP server. Agent tokens, and changes held for approval on protected environments | — | MCP server, with the permissions of its API key | MCP server, with the permissions of its API token | — | — |

Main documentation and sources:

- Kamal: [kamal-deploy.org](https://kamal-deploy.org/docs/installation/), [repository](https://github.com/basecamp/kamal)
- Dokploy: [docs.dokploy.com](https://docs.dokploy.com/docs/core), [repository](https://github.com/Dokploy/dokploy)
- Coolify: [coolify.io/docs](https://coolify.io/docs), [repository](https://github.com/coollabsio/coolify), [image scanning](https://coolify.io/docs/core/security/image-scanning)
- Dokku: [dokku.com/docs](https://dokku.com/docs/getting-started/installation/), [repository](https://github.com/dokku/dokku)
- CapRover: [caprover.com/docs](https://caprover.com/docs/get-started), [repository](https://github.com/caprover/caprover)

### Which one to choose

- **Choose Kedgr when** CI already builds your images, you run your own servers behind a VPN (one agent can host several projects or environments), and you want digest-pinned, health-gated deploys, backups, scheduled jobs and AI-agent approvals driven from a CLI and a terminal UI, in one small binary. Kedgr has reached v1.0.0 and has seen limited use on real servers.
- **Do not choose Kedgr when** you want a web dashboard, builds on the server (buildpacks, Nixpacks, `git push`), users and roles for a team beyond token scopes, one-click templates, or an alert channel other than Telegram or an HTTP webhook. It also needs a private network to reach the agent.
- **Choose Kamal when** you want deploys over plain SSH with nothing but Docker on the servers, builds in your own pipeline, and several hosts in one config file. It runs from your machine over SSH, with no agent of its own on the server.
- **Choose Dokploy when** you want a web UI with builds on the server, managed databases with backups, templates, notifications, and Swarm or remote servers.
- **Choose Coolify when** you want the broadest self-hosted PaaS: web UI, teams, 300+ one-click services, databases with scheduled backups, monitoring and many notification channels.
- **Choose Dokku when** you want the smallest Heroku-style tool on one server: `git push` to deploy, buildpacks, a plugin for each datastore, and nothing else to run.
- **Choose CapRover when** you want a web dashboard on top of Docker Swarm with one-click apps and a simple multi-node cluster.

## Documentation

- [User guide](docs/user-guide.md): every command, flag and manifest key, taught by deploying and managing a todo app.
- [Todo example](examples/todo/): the manifest and Compose files the guide uses.
- [kedgr-examples](https://github.com/fredimachado/kedgr-examples): a small app with its code, manifests, CI and release pipeline.
- [v1 spec](docs/spec-v1.md): scope, architecture, deploy lifecycle, backups, guardrails and open questions.
- [Implementation plan](docs/implementation-plan-v1.md) and the verification records: [phase 1](docs/phase-1-verification.md), [2](docs/phase-2-verification.md), [2b](docs/phase-2b-verification.md), [3a](docs/phase-3a-verification.md), [3c](docs/phase-3c-verification.md), [4](docs/phase-4-verification.md), [5](docs/phase-5-verification.md). Each says what it did not cover.

## Status

The latest release is [v3.1.0](https://github.com/fredimachado/kedgr/releases/tag/v3.1.0). v3.1.0 adds opt-in daily Trivy CVE scans with `kedgr setup --enable-trivy`, per-workload `vulnerabilities:<workload>` and per-server `trivy:<server>` checks. Server alerts name the environments the server hosts, and `kedgr setup --binary` accepts one build per architecture for mixed amd64/arm64 clusters. `kedgr checks accept public_ports` accepts known public ports, new unaccepted public bindings other than ports 22, 80 and 443 alert immediately while `public_ports` is warning, and setup reports an existing Swarm manager listening on every address. Built and released: the agent and CLI, projects (one agent hosts any number of environments), image and Compose deploys, managed ingress, health checks, alerts, scheduled commands, backups, the terminal UI, the MCP server, approvals, and `kedgr setup`. Backups can be encrypted before upload, and setup verifies signed checksums when downloading the agent. Image deploys can check HTTP readiness before recording a release, and `--lock-wait` lets commands wait for the deploy lock. The MCP server offers its write tool only to agent tokens with deploy or admin scope, and the terminal UI shows each replica's uptime, health and restarts. `kedgr migrate` moves a hosted environment to another server with its state, key, tokens and volumes, and `kedgr update` replaces the CLI with the latest signed release. v3.0.0 runs a cluster of several servers: `kedgr setup -e ENV` sets up the agent's server, then joins every other server the manifest declares and runs `kedgr node` on it, `kedgr setup --server NAME --leave` takes one out, and `kedgr server drain|activate|remove` handles maintenance. Apps are placed on a server or by labels, or on every matching server with `placement.every_server` and `per_server`. Setup creates the shared network encrypted (IPsec ESP), checks that traffic crosses it after a join, and refuses a server whose Docker build differs from the agent's; `servers.<name>.kedgr_address` puts Kedgr's own APIs on a second address such as a VPN. `kedgr scale` keeps the replicas that already run, and a failing `start-first` update with a health check no longer takes the role down. To upgrade, run `kedgr update`, then `kedgr setup -e ENV` with the new CLI, which upgrades the agent. Before enabling Trivy scans on a cluster, run setup for every node to upgrade it. The first check after upgrading an older agent whose `public_ports` warning was already delivered sends one new-finding alert for its outstanding warning ports. When upgrading from a release before v3.0.0, also review the [v3.0.0 release notes](https://github.com/fredimachado/kedgr/releases/tag/v3.0.0) for that release's upgrade actions, and first make a manifest that lists several servers declare one cluster: `agent: true` on exactly one server, an `address` on every server, and `placement.server` on each app with data. A cluster needs ESP (IP protocol 50) open between its servers; an existing shared network stays unencrypted until you [encrypt it](docs/user-guide.md#encrypt-an-existing-shared-network). A Compose volume bound to a path inside the server's Compose directory is refused, so move its data out first. The [v3.1.0 release notes](https://github.com/fredimachado/kedgr/releases/tag/v3.1.0) list this release's upgrade actions. If you run v2.1.0 or earlier, install v3.1.0 by hand once, because those versions have no `kedgr update`. If a manifest has an alias named `update`, rename it before upgrading the CLI: the built-in command takes that name, and the manifest's aliases are refused until the alias is renamed. From v2.1.0 on, when an app key and another workload's name are the same, a bare name in `kedgr logs`, `kedgr describe` and the MCP tools means the managed app: write `swarm:NAME` or `compose:NAME` for the other workload. If you upgrade from Berthy, first follow the upgrade actions in the [v2.0.0 release notes](https://github.com/fredimachado/kedgr/releases/tag/v2.0.0), or [move a Berthy server to Kedgr without a state snapshot](docs/user-guide.md#move-a-berthy-server-to-kedgr-without-a-state-snapshot) if an environment has no state snapshot. If you still run v0.9.1, first run `berthy state-backup` with that version's CLI for each environment, because an older agent cannot read state that a v1.0 or later agent has opened, and review the upgrade actions in the [v1.0.0 release notes](https://github.com/fredimachado/kedgr/releases/tag/v1.0.0) as well.

Kedgr was called Berthy up to v1.0.1. The dated runs below and the verification records under docs/ use the name as it was then.

Kedgr's tests run against a real Docker Swarm, a real registry and fixtures. See the [real-service verification record](docs/real-service-verification.md) for manual runs and the [user guide](docs/user-guide.md#not-verified-against-real-services) for remaining gaps. Try a non-production environment first.

## License

MIT. See [LICENSE](LICENSE).
