# Kedgr

**Deploy and manage Docker applications across multiple servers from a single CLI.**

## Why I built Kedgr

I love [Dokploy](https://dokploy.com/). I used it everywhere. It's easy to use, has great templates and comes with a ton of features. But I only used a handful of them.

I wanted a simple, opinionated CLI that let me manage all my servers, mostly VPS instances, from one terminal. That's why I built Kedgr.

I use [Tailscale](https://tailscale.com/) to reach my servers. Kedgr's agent listens only on a private address. For my public apps, Kedgr creates and manages Cloudflare Tunnels so I can keep all inbound ports closed to the internet.

I describe my services and dependencies in YAML alongside my code. Kedgr deploys them in order, runs database migrations and rolls back failed image updates.

To see how everything is doing, I run `kedgr ui`.

![Kedgr's terminal UI showing server resource usage and container health in a demo environment](docs/kedgr-ui.png)

## What Kedgr does

- **Deployments.** Update a project or a single service with rolling deployments, health checks and manual rollback.
- **Private networking.** Choose which apps to publish. Kedgr manages their tunnels, hostnames and DNS records.
- **Multiple servers.** Spread replicas across Docker Swarm nodes. Kedgr sets up an encrypted overlay network.
- **Monitoring.** Follow live logs and track health, CPU, memory and disk usage.
- **Vulnerability scanning.** Enable [daily Trivy scans](docs/user-guide.md#daily-vulnerability-scans) of the images Kedgr runs on each server.
- **Notifications.** Get Telegram or webhook alerts for failed health checks and vulnerability findings.
- **Scheduled commands.** Run commands inside containers, like a nightly database dump to a volume.
- **Backups.** Schedule volume backups to S3-compatible storage and restore them when needed.
- **Server migration.** Move a single-server environment to another server with `kedgr migrate`, including its apps, secrets and managed volumes.
- **Terminal UI.** Inspect apps, read logs, restart services and roll back deployments from the keyboard.
- **AI agents.** Give agents scoped access through the built-in MCP server. Changes to protected environments require human approval.

## A few opinionated choices

- One Go binary for the CLI, agent, terminal UI and MCP server.
- Docker Swarm for stateless apps, even on one server. Docker Compose for stateful apps.
- Your CI builds the images. Kedgr deploys them.
- Configuration lives in Git. Secrets stay encrypted on the server.
- Bring your own VPN and, optionally, your own ingress.
- No web dashboard.

## Installation

**Linux and macOS**

```bash
curl -fsSL https://kedgr.pages.dev/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://kedgr.pages.dev/install.ps1 | iex
```

You can also download the [latest release](https://github.com/fredimachado/kedgr/releases/latest) and [install it manually](docs/installation.md#manual-installation).

## What it looks like

These commands use the [todo example](examples/todo/). Replace the SSH destination and image versions with your own.

```bash
# Set up the server and enter the requested secrets
kedgr setup -e prod --host ops@192.168.50.5 --listen 192.168.50.5:7710

# Deploy PostgreSQL and Redis before the API
kedgr deploy -e prod --version 1.4.2

# Update just the API
kedgr deploy api -e prod --version 1.4.3

# See what's running and follow the API logs
kedgr ps -e prod
kedgr logs api -e prod --follow

# Roll back the API
kedgr rollback api -e prod

# Open the terminal UI
kedgr ui
```

## Getting started

You'll need a Linux server with systemd and a private network. Set up SSH key access as `root` or a user with passwordless `sudo`. Kedgr can install Docker and configure Swarm for you.

- [User guide](docs/user-guide.md) — Set up your first server and deploy an app from scratch.
- [Example configuration](examples/todo/) — An API, PostgreSQL and Redis with migrations, backups and monitoring.
- [Example project](https://github.com/fredimachado/kedgr-examples) — A runnable app with CI and deployment workflows.
- [How Kedgr compares](docs/comparison.md) — Dokploy, Kamal, Coolify, Dokku and CapRover.
- [Releases](https://github.com/fredimachado/kedgr/releases) and [upgrade instructions](docs/installation.md#upgrading).

## License

[MIT](LICENSE)
