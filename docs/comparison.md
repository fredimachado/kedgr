# How Kedgr compares

Kedgr's author wrote this section, so read it with that in mind. Every cell below comes from the project's own documentation or repository, checked on 2026-11-17; the image vulnerability scans row was checked on 2026-12-16. "—" means the documentation checked does not say, so treat it as unknown, not as "no". Versions change; follow the links under the tables.

## What they are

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

## How they run things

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

## Which one to choose

- **Choose Kedgr when** CI already builds your images, you run your own servers behind a VPN (one agent can host several projects or environments), and you want digest-pinned, health-gated deploys, backups, scheduled jobs and AI-agent approvals driven from a CLI and a terminal UI, in one small binary. See the [real-service verification record](real-service-verification.md) for what has been tested.
- **Do not choose Kedgr when** you want a web dashboard, builds on the server (buildpacks, Nixpacks, `git push`), users and roles for a team beyond token scopes, one-click templates, or an alert channel other than Telegram or an HTTP webhook. It also needs a private network to reach the agent.
- **Choose Kamal when** you want deploys over plain SSH with nothing but Docker on the servers, builds in your own pipeline, and several hosts in one config file. It runs from your machine over SSH, with no agent of its own on the server.
- **Choose Dokploy when** you want a web UI with builds on the server, managed databases with backups, templates, notifications, and Swarm or remote servers.
- **Choose Coolify when** you want the broadest self-hosted PaaS: web UI, teams, 300+ one-click services, databases with scheduled backups, monitoring and many notification channels.
- **Choose Dokku when** you want the smallest Heroku-style tool on one server: `git push` to deploy, buildpacks, a plugin for each datastore, and nothing else to run.
- **Choose CapRover when** you want a web dashboard on top of Docker Swarm with one-click apps and a simple multi-node cluster.
