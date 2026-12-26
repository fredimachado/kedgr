# Kedgr v1 spec

Last updated: 2026-11-24

## Summary

Kedgr is a small deployment and operations agent for Docker servers. It deploys image and Compose apps, shows live logs and metrics, and runs health checks with alerts. It can run commands in app containers on a schedule and back up Docker volumes to object storage. People use the CLI or terminal UI. AI agents use the CLI or MCP server.

It is built for a small team that runs one or several web applications on its own servers. One agent hosts any number of (project, environment) pairs, on one server or across a multi-server Swarm cluster set up with `kedgr setup` (the control agent on the `agent: true` manager, and `kedgr node` on each other server).

v1 is done when an environment can be run entirely through Kedgr, with deploys, monitoring, alerts, scheduled jobs and backups all handled by it.

"Kedgr" is a working name.

## Scope

v1 is deliberately small. It covers what it takes to run a web application and its supporting services on your own servers, and nothing else.

**In scope**

- Deploy Docker image apps and Compose apps. One agent hosts any number of (project, environment) pairs on one server.
- Preparing a server with one command: `kedgr setup` checks or installs Docker, turns on Swarm mode and installs the agent, over SSH or on the server itself.
- Optional managed ingress through Cloudflare Tunnel: Kedgr creates the tunnel, runs its connector, and keeps public hostnames and DNS records in step with the manifest.
- Image deploys with no downtime: new version starts first, must pass its health check, and rolls back automatically if it does not.
- Live logs per app.
- Live metrics per server and per container: CPU, memory, disk space, Docker disk usage, block I/O and network I/O.
- Health checks with alerts to Telegram and to an HTTP webhook.
- Cron jobs that run commands inside image app or Compose service containers.
- Opt-in scheduled backups of app volumes to S3-compatible object storage, with a restore command.
- Every function available from the CLI with JSON output, and through MCP.
- A small footprint: one binary, no database server. The target is under 30 MB of resident memory for the agent, to be measured in phase 1.
- A deployment model that extends to a three-server cluster without redesign.
- Adopting apps that another deployment tool already runs, without recreating them.

**Out of scope for v1**

- A reverse proxy and certificates. Kedgr ships no proxy; public traffic enters through a tunnel connector or proxy that runs as an app. Kedgr can manage a Cloudflare Tunnel for this, and Cloudflare serves the certificates. Any other ingress is an ordinary app you configure yourself.
- Cloudflare settings beyond the tunnel, its hostnames, their DNS records and the Access protection described below, such as firewall rules.
- Building and pushing images. CI does both; Kedgr deploys only images that already exist in a registry.
- Database provisioning and Postgres high availability.
- Users, teams and roles beyond token scopes.
- Templates and preview environments.
- A web UI.
- Long-term storage of logs and metrics. Kedgr exports them over OpenTelemetry to a backend of your choice.
- Server provisioning and hardening beyond what `kedgr setup` does. Creating the server, its users, its firewall and its private network stays with your provisioning.

## Architecture

Kedgr is one static Go binary that runs in four modes, with an agent on each server and no central server between them.

```mermaid
flowchart LR
  subgraph private["On the private network"]
    laptop["Laptop<br/>CLI, TUI, MCP server"]
    ci["CI runner<br/>CLI in the pipeline"]
  end

  subgraph server["Server, one agent for any number of environments"]
    agent["Kedgr agent<br/>deploys, health checks, jobs, backups<br/>API on a private address"]
    subgraph docker["Docker"]
      image["Image apps<br/>web and worker roles, Swarm services"]
      compose["Compose apps<br/>databases and supporting services"]
      ingress["Ingress app<br/>tunnel connector or proxy"]
    end
  end

  registry["Image registry<br/>pulled at deploy"]
  storage["Object storage<br/>volume backups"]
  telegram["Telegram<br/>alerts"]
  cloudflare["Cloudflare API<br/>tunnel, hostnames, DNS"]
  public["Public traffic"]

  laptop --> agent
  laptop -. "setup, over SSH" .-> server
  ci --> agent
  agent -- manages --> docker
  agent --> registry
  agent --> storage
  agent --> telegram
  agent -. "managed ingress" .-> cloudflare
  public --> ingress
```

Clients reach the managed servers through the agent. It drives Docker and reaches the registry, object storage and Telegram itself; public traffic enters only through the ingress app.

The exceptions are `kedgr setup`, which reaches a server over SSH to install the agent, because there is no agent to talk to yet, `kedgr migrate`, which uses SSH to prepare the new server of a move and to clean up the old one, and `kedgr server drain`, `activate` and `remove`, which use SSH to the agent's server. See Server setup.

| Mode | Runs on | Job |
| --- | --- | --- |
| Agent | Each server, as a systemd service | Talks to Docker, runs deploys, health checks, scheduled jobs and backups, and serves the API |
| CLI | Laptops and the CI runner | Sends commands to an agent; prints text or JSON |
| TUI | Laptops | Live view of apps, logs and metrics |
| MCP server | Wherever an AI agent runs | Exposes the same operations as tools |

### Decisions

- **One agent per server, no gateway.** An agent hosts any number of (project, environment) pairs, of one or several projects. Each hosted environment has its own state, key, tokens, network and Docker-name claims. The CLI keeps one named context per hosted environment and talks to the right agent directly.
- **Swarm mode is always on, even with one node.** Image apps run as Swarm services, which gives rolling updates and rollback for free, and the same model extends to a cluster.
- **Private network only.** The agent listens on one configured address, which should belong to a private network such as a WireGuard-based VPN. It never listens on all interfaces.
- **No bundled proxy.** Ingress is an app on the shared Docker network that routes to other apps by service name. With managed ingress, Kedgr runs a Cloudflare Tunnel connector as that app and configures its routes; see Managed ingress with Cloudflare Tunnel.
- **A systemd service, not a container.** The agent keeps reporting when Docker itself is unhealthy. `kedgr setup` installs it.
- **SSH for setup, migrate and server maintenance only.** Installing the agent (`kedgr setup`), moving an environment to another server (`kedgr migrate`) and `kedgr server drain`, `activate` and `remove` are the only operations that use SSH, through the operator's own `ssh`. Any other command that talks to an agent does so through the agent's API, so Kedgr stores no SSH credentials and day-to-day access needs no shell on the server.
- **HTTP and JSON API.** Streams (logs, metrics, deploy progress) use server-sent events, so `curl` and AI agents can read them without a client library.
- **Go.** Docker's client library, the Compose tooling and the strongest terminal UI libraries are all written in it.

### Where state lives

| State | Lives in |
| --- | --- |
| Desired configuration, including apps, checks, jobs and backups | Git, as a manifest in the application's repository |
| What is running | Docker; labels mark what Kedgr manages |
| Secrets, deploy history, audit log, job status and backup records | One SQLite file on the server, secrets encrypted |
| Log and metric history | An OpenTelemetry backend, if one is configured |
| Volume backups | Object storage |
| Tunnel, public hostnames and DNS records, with managed ingress | Cloudflare; the manifest says what they should be |

The agent keeps what it runs from, so schedules and checks keep running between deploys. Git remains the source of truth. The next section says what it keeps.

### Two scopes of the manifest

The manifest has two scopes, and the agent stores each one on its own.

- **App scope.** `apps.<name>`, the `jobs` and `backups` that name the app, and the `probes` whose `service.app` is the app. A deploy of the app applies it. It is stored with the app's release, so a rollback of the app takes it back with the app and changes nothing of any other app.
- **Environment scope.** Everything else: `project`, `network`, `protected`, `servers`, `registries`, `secrets`, `destinations`, `state_backup`, `telemetry`, `peers`, `alerts`, the probes that name no app, `min_version`, `timezone`, `aliases` and `ingress`. The agent stores it as one record per environment, with the commit it came from and whether that checkout had local changes. Every deploy that records a release writes it, in the same transaction as the release: an image app, a Compose app and an adoption. `kedgr apply` writes it too, and deploys nothing. A rollback, the ingress connector's own deploy and a schema revert never write it. The `ingress` block is stored here like the rest; `ingress apply` still does the Cloudflare work.

The agent runs from the environment record plus, for each app that has an applied release, the app scope of that release. No release of any app decides for the others. So a rollback of one app changes that app's jobs, backups and probes and nothing else, and the alerts, peers, probes of the environment and the other settings stay as the last deploy or `apply` left them. A deploy of an app applies the environment scope of its manifest and the app scope of that app only: a changed job of another app takes effect with that app's next deploy. A deploy from an older commit applies that commit's environment scope, as any deploy does; `kedgr apply` from a newer checkout puts the settings right without a deploy.

**The project is fixed.** Setup writes the project into the hosted environment when it creates it. The environment record remembers that project. For commands that submit the manifest (`deploy`, `apply`), when the CLI has resolved a target and that project's name differs from the manifest, it refuses before it sends anything, with `the manifest in <dir> is for project <have>, not <want>`. If `--project` names a project/environment that is not in the CLI configuration, resolution fails first with `no environment <env> for project <project> in the CLI configuration`. Without `--project`, those commands take the project from the manifest. An explicit `--project` can still target another project's agent from any checkout for commands that do not submit the manifest, such as `ps` and `history`. If the submitted project name is valid but differs from the hosted project, the agent refuses the request with `environment <env> runs project <a>; this manifest is for project <b>`. For a malformed mismatched project in a deploy request, the agent returns HTTP 400 with code `operation_failed`. The message is `invalid manifest project` for a human token and `operation unavailable or invalid` for an agent token. An overlay cannot set `project`. Changing the project means creating another hosted environment.

## Application model

Kedgr manages two kinds of application: image apps for stateless services and Compose apps for everything that holds data or supports the stack.

|  | Image app | Compose app |
| --- | --- | --- |
| Source | An image reference in a container registry | A Compose file from the repository at a given commit |
| Runs as | A Swarm service | A `docker compose` project on one named server |
| Used for | Web services and background workers | Databases, caches, telemetry backends, the ingress app |
| Update | Rolling: new starts first, or the old stops first for a role that mounts a read-write volume; gated on its health check, automatic rollback | Only changed services are recreated |
| Replicas | One or more | One per service |
| Ports | None published; reached by service name on the shared network | May bind a port to a private address |

### Rules

- **Roles.** An image app can define several roles that run the same image with different commands, such as `web` and `worker`. Each role has its own replica count, resources and health check, so web replicas can scale without multiplying job workers. An app can start with one role and split later.
- **Stateful apps are separate.** Deploying an image app never touches a Compose app. Restarting or recreating a Compose app marked `stateful` always takes an explicit command that names it.
- **Dependencies.** An app can name, in `depends_on`, the apps that must be deployed before it. The list orders `kedgr deploy` without an app and nothing else: a deploy of one app does not deploy or check its dependencies. See Deploying every app.
- **Images are pinned by digest.** The agent records and runs a digest. Rollback uses that digest. A protected environment admits only a tagless same-repository SHA-256 digest on `/deploys`. A human admin resolves a mutable tag through `POST images/resolve` or the CLI before admission. An agent token cannot call the lookup routes. A release also records the tag the deploy asked for (`--version v1.0.2` records `v1.0.2` as `version_tag`), which `history` shows as `tag`. The tag is a label only. The digest is what runs. The same digest with another label can change the task's `KEDGR_VERSION` without changing the image. A digest deploy without a label, a Compose app and an adoption record no tag, and a rollback records the tag of the release it returns to.
- **Compose project names are explicit.** A Compose app runs under the project name `<project>-<environment>-<app>` unless `project_name` sets another. Compose names volumes after the project, so the name must not change once an app holds data.
- **Adoption.** Existing services and Compose projects can be adopted by name without being recreated. See Adopting an existing deployment.
- **Services deleted outside Kedgr.** If a role's service is gone under both its bound name and its recorded ID, the next deploy or rollback recreates it under that name and binds the new service to the role. A service that carries the bound name under a different ID, or that still exists under its ID after a rename, is refused before any service changes.
- **One shared network.** Each hosted environment has an attachable overlay network shared by its apps. Its name defaults to `<project>-<environment>`; set `network` to adopt an existing network. `kedgr setup` creates it encrypted with `--opt encrypted` when it does not exist. Image roles have the alias `<app>-<role>` on that network. A Compose app joins it as an external network with `name: ${KEDGR_NETWORK}`.

## Configuration

All desired configuration lives in the application's repository as one base manifest plus one overlay per environment.

- `kedgr.yml` holds what is common.
- `kedgr.<environment>.yml` overrides it per environment: replicas, resources, schedules.
- **Merge rules.** A map in an overlay is merged key by key. A list or a plain value in an overlay replaces the base's, and `config validate` warns when the list leaves out an entry of the base list (`<path> replaces the base list and drops <entries>`), except for a command line (`command`, `entrypoint`, a health check's `test`, and a migration's `version`, `apply` and `revert`), which is replaced without a note. A `null` in an overlay removes the key it is set on, and a `null` for a key the base does not set is a warning. The base file refuses `null`, and both files refuse anchors and aliases. Each value keeps the file and line that set it, for `config show --origin` and for the place of a problem.
- Every deploy carries the merged manifest from the commit being deployed. Nothing is configured by hand on the server. The commit is `HEAD` of the manifest directory's checkout unless `--commit` gives one, and a deploy whose manifest or Compose files have local changes is recorded as modified, which a protected environment refuses.
- A top-level `aliases` map in the manifest names command lines for people at a terminal, for example `console: exec api --role web -- bin/console`. The CLI expands them; see "CLI" below.
- The reference of every manifest key, with its type, default and meaning, is not written here. It is generated from one definition, `internal/manifest/keys.go`, and kept in step with the code by a test: `kedgr docs [section|key]` prints a section, one key path as written in a manifest (for example `apps.web.roles.api.replicas`), or the whole reference, the user guide's "Manifest keys" holds it, and `kedgr config schema` prints a JSON Schema (draft-07) of the manifest for editors. This spec describes the design.
- A top-level `min_version` (a release such as `0.9.0`) is the oldest Kedgr release the manifest works with. The CLI and the agent refuse a manifest that needs a newer release than theirs. `config validate` checks its format and the CLI's own release, without contacting a server.
- A top-level `timezone` (an IANA name such as `Europe/Lisbon`, default `UTC`) is the zone every `schedule` of the manifest is read in: jobs, backups and the state backup. `config validate` refuses a name the binary does not know, with the file and line. It is part of the environment scope. See "Scheduled container commands".
- A top-level `secrets` map declares secrets Kedgr may generate (`secrets.<SECRET>.generate`), each with a required `format` (`hex`, `base64` or `alnum`) and optional `bytes` (16 to 256, default 32). Each name must be a secret name other than `TUNNEL_TOKEN`, must be read by an app (`env.secret` or `env.template`), and must not be needed by a registry, destination, telemetry, alerts or ingress. An overlay merges the map; a `null` removes one secret. It is part of the environment scope. An agent refuses a key it does not know, so this key needs the release that ships it: upgrade the agent with `kedgr setup` before the first deploy of a manifest that uses it, and set `min_version` to that release.
- The app name `ingress` is reserved for the managed ingress connector. A submitted manifest that names an app `ingress`, or a job on it, is refused with or without an `ingress` block (`app name ingress is reserved for the managed ingress connector; rename the app`).
- A top-level `servers` map names the environment's servers (`servers.<name>.ssh`, `servers.<name>.address`, `servers.<name>.kedgr_address`, `servers.<name>.agent`, `servers.<name>.manager`, `servers.<name>.labels`). The name follows the same pattern as `project` and `network`. `ssh` is required: `USER@HOST` or `HOST` (an SSH config alias works), and never starts with `-`. `address`, when set, is one IP of the server (not `0.0.0.0` or `::`); Docker Swarm keeps using it. Optional `kedgr_address` is the private or VPN IP Kedgr's own API uses on that server when it differs from `address` (one private or VPN IP, never loopback, unspecified or a zone; needs `address`; must not equal another server's `address` or `kedgr_address`). When setup uses that server from the manifest (including an exact `--host` match to its `ssh`), a first install listens on `<kedgr_address>:7710` when set, else `<address>:7710`, unless `--listen` says otherwise (an unmatched `--host` and `--local` still need `--listen`); a later run refuses when the agent listens on another address and does not move it, except with an explicit `--listen` after the server lost the agent's address. On a joining server, `kedgr node` listens on `<kedgr_address>:7711` when set, else `<address>:7711`, and is registered there, while Swarm join advertise and underlay checks keep `address`. Two or more entries always form one cluster (with one server, `agent` is implied): in a submitted manifest with two or more servers, exactly one entry must set `agent: true` (`servers: exactly one server sets agent: true in a cluster of several servers`), every entry requires `address` (`servers.<name>.address: required in a cluster of several servers`), and setting `manager: true` together with `agent: true` is refused with `servers.<name>.manager: the agent's server is always a manager`. `labels` follow the same key/value grammar as placement labels (`kedgr.*` is reserved). An overlay merges the map by name; a `null` removes one entry. `kedgr setup` connects to the only server; in a cluster of several servers, it sets up the `agent: true` entry first and then joins and sets up the remaining servers in name order, or sets up one server of the cluster when `--server <name>` is given. `--host` matching exactly one listed server's `ssh` uses that server's name and address defaults, like `--server`; matching is byte for byte. Multiple matches are refused with exit 2 and the matching keys, asking for `--server`. An unmatched `--host` sets up any destination instead. It is part of the environment scope, so `apply` lists its changes. An agent refuses a key it does not know, so this key needs the release that ships it: upgrade the agent with `kedgr setup` before the first deploy of a manifest that uses it, and set `min_version` to that release (`ssh` shipped in `0.7.0`; `address` needs `0.8.0`; `kedgr_address` needs `3.0.0-rc.2`).

The examples in this spec use two environments named `dev` and `prod`. Names and values are placeholders.

```yaml
# kedgr.yml
project: myapp
network: myapp

registries:
  ghcr.io:
    username: <user>
    password_secret: REGISTRY_TOKEN

apps:
  api:
    kind: image
    image: ghcr.io/<org>/<image>
    depends_on: [postgres]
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
        LOG_LEVEL: info
      secret:
        - DATABASE_URL
        - JWT_SIGNING_KEY
    deploy:
      deploy_timeout: 120s
      drain_timeout: 30s
      start_attempts: 3
      verify: true
      retain: 5
    hooks:
      pre_deploy:
        - backup: main-db

  postgres:
    kind: compose
    file: deploy/postgres/docker-compose.yml
    stateful: true
    env:
      plain:
        POSTGRES_DB: myapp
      secret:
        - POSTGRES_PASSWORD
```

### Environments

An environment is one named target of a project, such as `dev` or `prod`, with its overlay, secrets and tokens. It is placed on exactly one agent as a **hosted environment** (`project/environment`). Two projects may both have `prod`; one project may have several environments on one agent. Each hosted environment owns its state, key, tokens, protected flag, network, every Docker object labelled with both names, and every Docker name it has claimed.

- **No default environment.** Without `--context` on the supported commands listed in the CLI section, every command that needs an environment takes `-e <name>`, or else `$KEDGR_ENV` from the shell when `-e` is not given. A given `-e` wins, including an empty one. `context add` and `context remove`, `agent token`, `state-restore` and `mcp` do not read `KEDGR_ENV`; only the warning about a hidden alias does, for the `context` commands and `state-restore` (see "CLI"). A command that needs an environment and has neither is rejected, except `ui`, which can choose a configured context at startup. The CLI picks the project with `--project`, else the `project` of `kedgr.yml` in the manifest directory, else the only project that has that environment; an environment several projects have is refused with a message that names them.
- **Protected environments.** An overlay can set `protected: true`, typically for production. A protected environment admits only an image digest on deploy, and holds changes requested by AI agents until a person approves them. The human admin CLI may resolve a tag first and submit that digest. It refuses a deploy from a checkout whose manifest or Compose files have local changes.

```yaml
# kedgr.prod.yml
protected: true
```

### Health checks

A Swarm image role selects exactly one health check form, `test` or `uptime`. An omitted `health` inherits the image's check. Compose apps use the health checks configured in Compose or the image.

The command check fields are `interval`, `timeout`, `start_period`, `start_interval` and `retries`. Write durations with units, such as `15s`. The generated reference (`kedgr docs roles`) lists the types and defaults.

- **Command.** `test` starts with `CMD` or `CMD-SHELL` and succeeds on exit 0. The command runs inside the container and must be present in the image. With the example values, Docker marks a container that never becomes healthy as unhealthy after about 75 to 90 seconds, within one 120-second `deploy_timeout` window. Confirm Swarm support in your Docker version before using `start_interval`.
- **Uptime.** Set `uptime` alone to a positive duration strictly shorter than `deploy.deploy_timeout`. Kedgr sets the service's Docker health check to `["NONE"]` and reads Swarm task state from outside the container. Each required replica slot needs a current-generation task that has been running continuously for the threshold, followed by the rollout confirmation hold and final verification. A replacement starts its own clock.

When switching from a command check in an overlay, clear `test` and any inherited command check options with `null`.

A v0.8.0 agent refuses any database schema above 19, including databases upgraded to schema 21 or later. The database upgrade is independent of the role's health check.

During a rollout, a candidate task marked `complete`, `failed`, or `rejected` spends one attempt, including clean exits during the confirmation hold. The rollout checks the candidate service and generation, and counts each task ID once.

### Environment variables

- **Names.** Variable and secret names start with a letter or `_`. Secret names use letters, digits and `_`. An image app's variable names may also contain `-` and `.` after the first character. A Compose app's variable names use only letters, digits and `_` because its Compose file reads them as `${NAME}`.
- **Plain** values are written in the manifest and reviewed like code.
- **Template** values are the variables of `env.template`: text that refers to secrets as `${NAME}`, where NAME is a secret name (letters, digits and `_`, not starting with a digit, and not `TUNNEL_TOKEN`). `$$` writes one `$`, and any other `$` is an error whose text names the offset of the reference. There are no defaults, no nesting, no references to variables and no URL encoding. A template is checked where the manifest is loaded (the error is placed at the template's line), and a variable is in one of `plain`, `secret` and `template`. The agent fills a template in when it deploys, for an image app's service spec and for a Compose app's `.env` file alike, with one function that builds the app's environment. The manifest and the stored release keep the template, never the filled value. The filled value is a secret: `config show` prints the template, the redaction of exec, run, diagnostics and logs replaces the filled value as a whole (and the secrets inside it), a migration version that prints it is refused, and an adoption plan takes the service's own value of the variable, as it does for a secret variable.
- **Secret** values are listed in the manifest by name only, as the entries of `env.secret`. An entry is a name, which is also the variable the container gets, or a one-key map from the variable to the secret: `- DATABASE_URL: API_DATABASE_URL` gives the container `DATABASE_URL` with the value of the secret `API_DATABASE_URL`. A variable is listed once, and two variables may take one secret. The values live in the agent's encrypted store and are set with `kedgr secret set NAME`, with `--registry HOST` for a registry password (see Registries). At a terminal the CLI asks for the value and does not echo it. A piped value is read from standard input: one trailing LF or CRLF is removed, and any other CR or LF is refused.
- At a terminal, the CLI first asks the agent which secrets it holds. If the agent cannot be reached or refuses the agent token, the command stops with exit status 1 before the prompt. If the secret is already stored, the CLI says the new value replaces it. A piped value makes one request and skips this.
- **Cloudflare secret choices.** With a loaded manifest and an authenticated inventory proving that the ingress token secret (`ingress.cloudflare.api_token_secret`, `CLOUDFLARE_API_TOKEN` by default) is missing, the nameless `kedgr secret set` guide and `kedgr secret set <ingress-secret>` offer Sign in with Cloudflare, Enter an existing API token and Configure later. Registry flags or conflicts, incompatible declared-secret decisions, existing values and other names retain their existing flow. Sign-in reuses connect's preview, consent, candidate checks, installation and approval against the selected target and captured manifest; a usable saved session skips browser authorization. Manual entry keeps the hidden prompt, and [checks the token](#credentials) against the `account_id` of the manifest, or else the account of applied ingress. Later leaves the need unmet. The nameless guide continues and exits 1 if traversal completes with unmet needs. A held request stops the guide with exit 3, even after an earlier Configure later choice. A named Configure later request exits 1 without storing a value. A failed inventory never prompts or provisions; a held request stops further mutations. See the [guide](user-guide.md#cloudflare-choices-in-the-secrets-guide) and the existing [Cloudflare lifecycle contract](user-guide.md#managed-cloudflare-credentials).
- **Unattended Cloudflare input.** CI, `--json`, `--dry-run`, redirected output and nonterminal input suppress the Cloudflare choices and browser authorization. Redirected error output also suppresses them in `secret set` and `setup`. Named writes keep the existing hidden prompt with terminal stdin. Unattended named writes pipe a one-line token, accepting a trailing LF or CRLF and refusing other line breaks, or use `kedgr cloudflare connect` with a saved login, a reviewed preview and `--confirm <project>/<env>` matching that preview's exact target. An ordinary named write cannot overwrite a managed credential. Rotate replaces it while keeping it managed; switching to manual entry requires removing ingress dependencies, disconnecting and then setting the secret. Disconnect refuses live ingress dependencies.
- `kedgr secret import -e ENV [--dry-run]` reads `NAME=value` lines from standard input (the value is everything after the first `=`, one trailing carriage return is removed, and blank lines and lines starting with `#` are skipped) and stores each as a secret. The CLI checks the lines, and the agent checks the same rules again: one to 500 entries, each name a valid secret name other than `TUNNEL_TOKEN` and appearing once, each value at most 64 KiB with no NUL. The import is all or nothing: the agent stores every entry in one transaction, or none when any entry is refused, and it refuses a name that is stored as a registry password. The request is one `POST secrets/import` with `{"secrets":[{"name","value"}],"dry_run"}`, and it must fit in one request body of 1 MiB; a larger import is refused by the CLI before it is sent. The answer is `{"created":[...],"replaced":[...]}`. A dry run answers `{"action":"secret import","create":[...],"replace":[...]}`, with names only, sorted. Each secret is audited as `secret_set:NAME`, as `secret set` audits it. On a protected environment an agent token's import is held, and its plan holds the names only.
- `kedgr secret generate NAME -e ENV [--bytes N] [--format FORMAT] [--replace] [--dry-run]` makes a random value on the agent and stores it, so the value never reaches the CLI or a shell. The agent draws the bytes from `crypto/rand`. `hex` (the default) is `N` bytes in hex, `base64` is `N` bytes in URL-safe base64 without padding, and `alnum` is `N` characters from letters and digits, each one equally likely. `N` defaults to 32 and must be from 16 to 256; a bad format or length is refused with 400. The request is `POST secrets/generate` with `{"name","bytes","format","replace","dry_run"}`, and the answer is `{"name","bytes","format","replaced"}`, which never holds the value. A name that is stored is refused with 409 unless `replace` is set, so a database password in use is not changed by accident. A registry password is refused with 400. The check and the write share one transaction, and the write is audited as `secret_generate:NAME`. A dry run answers `{"action":"secret generate","name","exists","bytes","format"}`. On a protected environment an agent token's generate is held, and its plan holds no value. The generate needs an admin token, as the other secret commands do.

  The request may also carry `manifest` and `compose_files` (a map from app name to Compose file text). Without `replace`, an unstored secret is refused if a reader in any recorded release was deployed, or if a submitted reader has a release, an admitted deploy, a container, service or Compose-labelled volume, or an existing fixed-name volume. Image readers' declared volumes are checked too. An unreadable state or Compose file, an included Compose file, an interpolated volume name, or an unavailable inventory refuses generation. Another environment's claimed Compose project is refused before its resources are inspected. The named route answers 409 naming the reader and, when applicable, the volume; its dry run includes `app` and optionally `volume`. `replace` skips this guard. The CLI supplies a matching manifest and its Compose readers' files when the named secret has a reader, using `--manifest-dir` when given.

- `POST secrets/generate-declared` needs admin scope and takes `{"manifest", "compose_files", "dry_run"}`. It returns `{"action":"secret generate declared","secrets":[...]}` with each secret's `name`, `outcome`, `bytes` and `format`, sorted by name. `keep` leaves a stored value unchanged; `refuse` names the reader as `app` and optionally its `volume`; `generate` creates the missing value, or would create it in a dry run. Neither the answer nor the plan holds a value. Each generated secret has its own `secret_generate:NAME` audit row. If a batch stops, a subsequent request keeps completed values and can finish the rest.
- `kedgr secret list -e ENV --manifest-dir DIR` lists the stored names, then the manifest's unmet secret needs (`env.secret`, the secrets `env.template` refers to, registry passwords, destination keys, telemetry headers, the Telegram bot token and the managed ingress token). A `missing:` line names an absent secret or one with an incompatible registry or plain-secret association. A `conflict:` line reports an impossible shared use, such as one password secret named by multiple registries or by a registry and a plain reader. With `--json`, the `missing` array contains all these needs. The manifest must load.
- A deploy stops before changing anything if a named secret has no value, in `env.secret` or in a template, and its error names the secret: `secret NAME is not set` (or `secret NAME is a registry password, not a workload secret`). A secret's name is not secret, so these two messages are public.
- Values that differ between environments go in the overlays.
- Both kinds of app take the same `env` block. For a Compose app, Kedgr writes each variable and its value into the project's environment file, where the Compose file reads the variable as `${NAME}`. Only the agent can read that file.
- **Identity.** Every container of an image app, the services of its roles and the one-off containers of its `run:` hooks and migrations, also gets `KEDGR_ENVIRONMENT` (the environment name), `KEDGR_PROJECT` (the manifest's `project`), `KEDGR_APP` (the app's name), `KEDGR_ROLE` (the role's name, empty in a one-off container, which belongs to the app), `KEDGR_VERSION` (the tag the deploy asked for, empty for an unlabeled digest deploy and for the containers of a schema revert, which record no tag) and `KEDGR_IMAGE_DIGEST` (the digest that runs, as `sha256:…`). `KEDGR_IMAGE_DIGEST` changes only with the image. `KEDGR_VERSION` follows the recorded label, so the same digest with another label updates the task without changing the image. A deploy that keeps the version gives its containers the same environment. A rollback sets the tag and digest of the release it returns to. A Compose app gets `KEDGR_ENVIRONMENT`, `KEDGR_PROJECT`, `KEDGR_APP` and the resolved `KEDGR_NETWORK` in its environment file and no role, version or digest. An `env.plain` name, an `env.secret` variable or an `env.template` variable that starts with `KEDGR_` is refused.
- Secrets are stored per environment. Other parts of the manifest refer to them by name as well: registries, backup destinations and telemetry.

### Registries

Image apps pull from any OCI registry. A private registry needs a credential, declared under `registries` with its password held as a secret.

```yaml
registries:
  ghcr.io:
    username: <user>
    password_secret: REGISTRY_TOKEN
```

- The credential should be read-only.
- Ordinary pulls use it when the agent pulls an image and hand it to Swarm with the service, so every server in a cluster can pull.
- Tag listing (`POST images/tags`) and tag resolution (`POST images/resolve`) need a human admin of the addressed project and environment. An agent token is refused even with admin scope. A public repository is authorized by that invocation. A private registry also needs `Store.Secret` to return the named password with its registry equal to the image host. Both lookups share one registry trust policy. They derive the API origin from the declared registry, require HTTPS except for the existing loopback HTTP case, and disable redirects on every request. On a Bearer challenge they accept an absolute realm on that exact origin, and for the standard Docker Hub hostnames they permit exactly `https://auth.docker.io/token` with Docker Hub's `registry.docker.io` service. Other issuers, userinfo, fragments, downgrades and alternate loopback ports are refused before any credential leaves. Resolution sends a HEAD to the tag's manifest path, accepts the OCI and Docker manifest and index media types, and requires exactly one canonical `Docker-Content-Digest` of form `sha256:` plus 64 hex digits. The scoped lookup uses that HTTP path only. It does not hand credentials to Docker.
- The password is set with `kedgr secret set NAME --registry HOST`, where HOST is the registry's key under `registries`. The agent uses that secret only for that host. An environment secret is set without `--registry`, and an app's environment refuses a secret that has one.
- At a terminal, `secret set` for a registry password checks it before storing it. For a registry the manifest lists under `registries`, the CLI asks the registry whether the credential can read the repository of each image app that pulls from that host. If the registry refuses the credential, the command stops with exit status 1 and sends nothing to the agent. If the registry cannot be reached from this machine, the CLI reports that the credential was not checked and stores the password. For `ghcr.io`, the CLI also prints a link that creates a classic token with `read:packages` only. A piped value is not checked.
- The agent checks each registry password as the check `registry:HOST`, one for each registry of the environment's settings that a deployed image app pulls from. The monitor asks every 10 minutes, and `doctor` asks when it runs. Each check asks the registry whether the stored username and password can read each repository those apps pull from that host, the same question as the terminal check above, and it only reads. It is ok when the registry accepts the password, critical when the registry refuses it or the secret is not stored, and unknown when the registry cannot be asked. A registry does not say when a password expires, so no registry check warns ahead of an expiry. Health checks gives the details and the alert rules.
- When `--registry` is omitted on the first set (NAME is not stored yet), the CLI takes HOST from the matching manifest when exactly one registry names NAME as `password_secret` and no app reads NAME as a plain secret; an explicit `--registry` wins. Setting a stored secret again without `--registry` keeps its stored registry. `--registry HOST` on an existing secret replaces the registry. To make a registry password a plain secret, remove it with `secret rm` first.
- Storing a registry password gives it to every running Swarm service of an image app that pulls from that registry, without restarting the tasks. Compose apps get it at their next deploy. The CLI prints one line per service. A service that could not be updated is printed as `not updated` with the reason, and running `secret set` again retries it.
- A registry password rotation leaves `secret_set:NAME` in the audit log and, when services were involved, `registry_auth_refresh:HOST`, with outcome `succeeded`, or `failed` when a service was not updated.
- Compose apps use the same credential for images from a listed registry. A Compose deploy needs the credential of every registry the manifest lists, not only of those its images come from, because the agent writes them all for the Compose CLI; a missing one stops the deploy.
- A registry with no entry is pulled from anonymously.

### Checking a manifest

- `kedgr config validate -e prod` checks the merged manifest without contacting a server. It reports every problem it finds, one per line as `<file>:<line>:<column>: <path>: <message>`, where the file is the base manifest (`kedgr.yml`) or the overlay (`kedgr.<env>.yml`) that sets the key, followed by a count such as `2 problems`, and exits 1. A part that is not known is left out of the line, and the path is left out when the message already says it. A value of the wrong type stops the check of the rest of the manifest. Other commands that load the manifest, and the agent, stop at the first problem and give its message. A valid manifest can still have warnings. Each one is a line `warning: <file>:<line>:<column>: <path>: <message>` on standard error, and the check still passes with `manifest valid`. `--json` prints the warnings as a `warnings` list instead, empty when there are none. Warnings name a `deploy.order: start-first` on a role that mounts a read-write volume, a role with more than one replica that mounts one, and an overlay list that drops entries of the base list.
- `kedgr config show -e prod` prints the merged result with secret values hidden. With `--origin` it prints one line per value, with the file and line that set it, or `default` for a value that no file sets. `--origin --json` prints `[{path, value, file, line}]`, where a default has no `file` and no `line`.

## Server setup

`kedgr setup` takes a Linux server from a bare operating system to a running agent in one command, and deploys nothing.

```sh
kedgr setup -e prod --host <user>@<server> --listen <private address>:<port>
```

Without `-e`, setup reads `$KEDGR_ENV` the same way other agent-facing commands do. A given `-e` wins.

It works in one of two ways.

| Where it runs | How | Used for |
| --- | --- | --- |
| From a laptop | `--host <user>@<server>` connects over SSH, or the destinations come from the manifest's `servers` (the only entry, the whole cluster in order with the `agent: true` entry first, or one server named with `--server <name>`) | Setting up a remote server or cluster by hand |
| On the server | `--local` runs the same steps directly | Provisioning tools and images that already carry the binary |

**Moving an environment.** `kedgr migrate` moves an environment between two servers while the old one still runs. It prepares the new server with the same steps as setup, then drives both agents through the `handoff` routes below, relaying the state and the volumes through the operator's machine. The old server stops the apps (`park`), the new one installs the copied state, imports the volumes and pulls each app's image by the digest that ran, and seals what it holds. The old server then hands over (`retire`), which is the fence: before it, a failure starts the apps on the old server again and discards what the new server imported; the new server keeps its stopped copy for a retry until `migrate --cleanup` removes it; after it, the move only goes forward, and running `migrate` again finishes it. The new server takes over (`activate`), starts the same releases, seals the completion, and the old server stores it. When starting a Compose app for a move (on the new server or when restoring the old one), the agent inspects each service's configured `image:` reference locally on its own Docker daemon: if it already carries the pin's normalized repository and digest, or if the local tag already resolves to the pin's image ID, it starts without a tag write or override; if the local tag is absent and the normalized repositories match, it makes the pinned digest present and tags it under that reference before `docker compose up --pull never`, so containers keep the plain configuration hash (leaving no drift on later plans or deploys). It never moves an existing tag that resolves to another image, and falls back to a temporary pins override only when the local tag is occupied by another image, the reference cannot be retagged safely (for example, a different repository, a different digest, an unparsable reference, or two services sharing one tag with different pins), or when retrying a container an earlier override created (including when the Compose file spells the same digest differently from the normalized pin). A container that survived with the Compose file's own reference keeps its service out of that override, so when the reference does not lead to the pin and the service has fewer containers than its scale, the start is refused before `up`, which would create the missing ones from that reference. After `up`, every container of the services the start names must run the image ID of its pin; one that does not, or a list or image that cannot be read, fails the start, and the containers stay as they are. Until the move finishes, the new server refuses changes to the environment, and the old one refuses them once it has handed over. `migrate --cleanup` removes the environment's stopped one-off containers, identified by the `kedgr.project`, `kedgr.environment` and `kedgr.oneoff` labels, and keeps running containers. It then purges the copied volumes on the old server, keeping any volume replaced since, waits until that operation has succeeded, and removes the environment's state, key and empty directory. It removes the project directory when the environment was the last of that project and the directory is empty. On the server's last environment it stops and disables the agent and moves `agent.json` aside. Run against the new server of a move the old server gave up, it removes that move's stopped copy: it confirms with the old server that it no longer holds the move, removes only the volumes the move imported through the agent's discard, removes no container, and then removes the state and key the same way. Images, containers without the required labels, and the environment's Docker network when the agent is retired stay on the old server. When other environments stay, cleanup removes the network if nothing uses it. Each route needs a person's `admin` token; an agent token is refused with `403` and `an agent token cannot move the environment`. A move needs an environment whose cluster has one server. In a cluster of several servers the move is refused with `400` and `kedgr migrate moves an environment whose cluster has one server`. `GET handoff` and `GET handoff/images` answer with it. So does every route that parks, resumes, pulls, starts, marks or resets an app, seals, purges, exports, imports or discards. Each answers before it reads or writes the move's state, closes a worker or touches Docker. A move that began while the cluster had one server stays as it was.

| Route | Where | What it does |
| --- | --- | --- |
| `GET handoff` | Either server | The environment's move, if any, and what a move would take: apps with their releases, and volumes. `?running=1` also reads the workloads of a starting copy |
| `GET handoff/images` | Old server | Whether a move can reproduce each applied app by digest |
| `POST handoff/park` | Old server | Stop the apps and record the move; answers with an operation |
| `GET handoff/state` | Parked old server | A snapshot of the state, recorded as exported, with the ID of the key it is sealed with |
| `GET handoff/volumes/{name}/archive` | Parked old server | A recorded volume's archive, streamed; recorded as exported only once complete |
| `POST handoff/volumes/{name}/import` | Parked new server | Stream a volume's archive into a new volume carrying the move's label |
| `POST handoff/images/pull` | Parked new server | Pull each app's image by digest; answers with an operation |
| `GET handoff/inventory` | Parked new server | The seal of what it holds, once every app is pulled and every volume imported |
| `POST handoff/retire` | Parked old server | The fence: check the inventory against what was exported, hand over and answer the receipt |
| `POST handoff/activate` | Parked new server | Take over with the receipt |
| `POST handoff/apps/{app}/start`, `POST handoff/apps/{app}/done`, `POST handoff/apps/{app}/reset` | New server, or an old server restoring | Start an app's recorded release, mark it started, or take the mark back when its workload is lost |
| `POST handoff/seal` | New server, every app started | Seal and store the completion |
| `GET handoff/completion` | New server | The stored completion |
| `POST handoff/complete` | Old server, handed over | Store the new server's completion |
| `POST handoff/purge` | Old server, with the completion | Remove the volumes the move copied, keep any replaced since, and clear the move. It runs as an operation that goes on when the request ends. One that ends within 10 seconds answers `204` or its refusal; a longer one answers `202` with the operation. While it runs, another purge is refused with `409`, and so is a `GET handoff` whose read of the volumes fails |
| `POST handoff/resume` | Old server, before the fence | Give the move up, which lets the old server restore. It starts no app itself: the client then sends `POST handoff/apps/{app}/start` for each app that does not run and `POST handoff/apps/{app}/done` for every app, as `migrate` does, and the last `done` clears the move |
| `POST handoff/discard` | Parked new server | Remove what the move imported |

### What it does

1. **Connect.** Over SSH, or locally. The account must be root or able to use `sudo` without a password prompt: setup runs `sudo -n` and never asks for one. Over SSH, setup runs the `ssh` found on `PATH`, so keys, the agent, jump hosts and host key checks are the ones the operator already uses. Setup never takes a password and never stores a key, so the SSH login must use a key. When the account is not root, a script that reads standard input (an upload, the encryption key, the admin token or a cluster credential) runs staged: the login user copies the input into a private folder (mode 0700) in the memory-backed `/dev/shm`, sudo runs with its standard input from `/dev/null`, and the root shell reads the staged file. sudo never relays the value, so its input log (`log_input`) cannot record it. The folder is removed when the script ends, and the script's exit code is the result. Without a writable `/dev/shm` the step fails with `setup could not stage its input in /dev/shm` and the script does not run; setup never falls back to another folder such as `/tmp`.
2. **Check the server.** Linux with systemd, a supported CPU architecture, and the `--listen` address already assigned to the server. A server that already runs an agent can receive another hosted environment: setup adds the entry and leaves the others alone.
3. **Docker.** Confirm Docker Engine is installed, at a supported version, enabled at boot and running. If Docker is missing, install it with Docker's official install script. If it is stopped, start it.
4. **Swarm.** Turn on Swarm mode with the private address as the advertise address, and the Swarm management port listening on that address only, unless the server is already a manager.

   For an already active manager, a TCP LISTEN socket for 2377 on `0.0.0.0` or `::` keeps the step `ok` with the fixed detail `manager. Swarm was created without a listen address, so ports 2377 and 7946 listen on every address. Block them with a firewall or re-create the Swarm with --listen-addr.` A manager bound to a specific address keeps `manager`. Setup never leaves or re-creates an existing Swarm. A Swarm in state `error`, as after the server lost the address it is bound to, fails the step with `the Swarm state is error; see "The server's address changed" in the user guide`. Port 2377 is cluster management and 7946 is node discovery and gossip; firewall restrictions must still allow the required cluster peers.

5. **Network.** Create the shared encrypted attachable overlay network for this hosted environment, unless it exists. Its name comes from the manifest, or defaults to `<project>-<environment>` when there is no manifest and `--network` is omitted. Two hosted environments cannot share one network name. Setup checks ingress and the shared overlay subnets against the host's assigned network prefixes.

   If setup reports an overlap, the first CIDR in the detail belongs to the named Docker network and the second belongs to the host. Correct the conflicting network before rerunning setup. If setup cannot determine a network's subnet, run `docker network inspect NAME --format '{{json .IPAM.Config}}'` on the manager, replacing `NAME` with the network in the error. Retry once it reports a valid subnet disjoint from the host's networks. If the list stays empty or malformed, correct the named network's Docker IPAM configuration before retrying.

6. **Agent.** Create the `kedgr` system user and add it to the `docker` group (`user`). Put the agent binary on the server (`binary`; see "Same version as the CLI" below). Create this environment's state directory and encryption key (`key`). Write the agent's configuration (`config`), then install the systemd unit, enable the service and start it, or restart it when the binary, the configuration or the unit changed (`service`). Adding or changing a hosted environment rewrites `agent.json` and restarts the shared agent for every hosted environment on the server. The new agent has to answer its health check; if it does not, setup puts the previous one back.
7. **First token and CLI configuration.** For a new hosted environment, create one `admin` token (`token`). Save it locally or show it (`cli_token`). When the entry already exists, keep its tokens unless `--new-token` adds another. Add the environment to the CLI's configuration with the agent's address (`cli_config`): the file `--config` names, else the one `KEDGR_CONFIG` names, else the default file.
8. **Verify.** Call the new agent's `doctor` (`verify`). If this machine cannot reach the private address, setup says so and sends the same request on the server instead.
9. **Key copy.** After a successful run that is not a dry run and not `--local`, save a copy of the environment's encryption key on the operator's machine (`cli_key`).

It ends by printing the next steps: keep the key copy setup saved and store another off this machine (or, when none was saved, the step that says what to do instead), set the token in the environment variable the CLI configuration names when a token is shown and was not saved, set the secrets, apply the managed ingress if the manifest declares one, and run the first deploy.

`kedgr setup --remove --project P -e ENV --host USER@SERVER` unhosts one pair. It uses the same project, environment, destination and CLI configuration selection as ordinary setup. Removal uses the live agent file for the listen address, state path, key path, and network. It refuses the last hosted pair unless `--purge --retire-agent` is given. It also refuses either copy a move leaves, and names `kedgr migrate --cleanup`: the old server's copy, and the new server's stopped copy of a move that has not finished or was given up. That check comes first, so the last hosted pair gets it too. If the state cannot be read, removal stops before it changes anything. Both preview and execution check that the selected state belongs to the pair and has zero applied releases. If it still has an applied release, run `kedgr destroy --project P -e ENV --confirm P/ENV --allow-recreate` first. Release history can remain.

Removal stages only the reduced agent configuration and preserves the exact bytes of every surviving hosted entry. It restarts the shared service under the activation guard and starts cleanup only after confirmation. A pending removal record ties recovery to the configuration digests and filesystem identities. Retry uses those identities and refuses a replacement directory or key.

If the live configuration changes while the record is still unactivated and still hosts the pair, removal refreshes the stale record only after preflight verifies the recorded paths and resource identities. A replacement blocks the retry. To retire the old record, verify the pair is still hosted and identify its current files and network, then move the record to a secure backup before retrying if you intend to remove those resources.

If the configuration changes after activation, setup refuses to proceed and names the pending record. Keep it until the verified post-removal configuration can be restored safely for a retry, or until manual cleanup using the recorded identities is complete.

By default, removal archives the closed state at `<state_dir>.removed-<UTC timestamp>` and reports the path. `--purge` deletes that removal's state and removes the managed environment directories when they are empty. The server key and its rotation files are removed in either case. Earlier archives and operator key copies are preserved. Recovering encrypted values from an archive requires the matching saved key. A configured overlay is removed by its verified ID only if unused. Removal reports a referenced network as kept and refuses to open a socket when it cannot verify that its Docker daemon is running.

`--remove --purge --retire-agent` retires the agent with the last hosted pair. It needs a pair with no applied releases and no move, or one that arrived by a move, no registered server, and a Swarm that is off or holds only this node. It writes a decommission record that names this command, stops and disables `kedgr.service`, moves `agent.json` aside, purges the state, key and empty directories, prunes the local CLI entry and deletes the record. A retry resumes from the record. `kedgr migrate --cleanup` refuses this record, and `--retire-agent` refuses one that cleanup wrote. The cluster check repeats on a retry only until the service is stopped and disabled. The unit, binaries, `/etc/kedgr`, the rest of `/var/lib/kedgr`, the `kedgr` user, Docker, the Swarm, volumes, networks and images stay.

After server cleanup, removal prunes a matching local CLI entry and its project if empty. An absent entry is already clean. Over SSH, the URL must use the server address of a connection from this machine. Loopback and unverifiable routes keep the entry, with a context-removal command that names the config file. To delete a stored token, run `kedgr context remove --project P -e ENV --delete-token` after destroy and before setup removal. Use the same `--config` if one was supplied. Removal itself makes no credential-store calls.

`--dry-run` reports the planned configuration, service, state, key, network, and context dispositions. `--json` adds `"remove": true` to the usual step report for removal mode. Removal emits no credentials or install next steps. `--listen`, `--network`, `--protected`, `--binary`, `--key-file`, `--new-token`, `--show-token`, and `--no-install-docker` are install options and are refused in removal mode.

### Rules

- **It deploys nothing.** Setup never builds, pushes, pulls or starts an app. The first deploy is a separate `kedgr deploy`, after the secrets are set.
- **Safe to run again.** Each step checks before it acts. A second run against a working install repairs what is missing and preserves the existing encryption key, tokens, and data. Apps keep running. Setup puts saved state back when it rolls back a failed binary upgrade, as described below.
- **It upgrades the agent.** Running setup with a newer CLI replaces the agent binary and restarts the service. An older release CLI refuses to replace a newer agent unless `--binary` is passed. Apps keep running while the agent restarts. The new binary is first placed next to the live one (`/usr/local/bin/kedgr.new`, checked against its SHA-256), then renamed over it with the previous one kept as `kedgr.prev`. A changed configuration is handled the same way (`agent.json.new`, with `agent.json.prev` kept). On a binary upgrade with previous state, setup installs any unit changes, stops the agent, and captures the previous cluster and hosted databases with their WAL files. It records which files existed, then checks the staged, installed, and retained binaries in that order for a working setup probe. Setup retains the probe before arming the guard and swapping the staged files. If capture or probe preparation fails, setup starts the installed agent again and reports the failure. For other starts and restarts, setup prepares the probe before changing the unit or swapping files. If no binary can supply a probe, setup refuses the restart. The retained probe asks for `GET /healthz` on the server, including after a rollback. Setup waits up to 60 seconds per hosted environment in the desired configuration, plus 30 seconds per start. One environment gets 90 seconds and two get 150. A failed or inactive unit ends the wait early. For an added environment, including a first install, setup and the timer also require the new systemd invocation to report that the exact pair started. They check that its main process owns the listener before and after the probe. A failed target or missing confirmation triggers rollback. On a binary upgrade with saved state, the guard stops the candidate and restores the captured databases and their matching WAL files. For a store that had no database, it removes the database and sidecars the candidate created. Setup then restores the previous binary and configuration as applicable and restarts the previous agent. A restore failure leaves the service stopped on the binary upgrade path. When rollback succeeds, the `service` step fails with `the new agent did not come up; the previous one was put back`. The step reports the captured target reason when available and otherwise uses the last 20 journal lines. On a failed first install setup leaves the service stopped. A transient server-side timer guards the swap. Its delay is twice the start budget plus 60 seconds. If the CLI loses its connection, the timer restarts and checks the agent, then performs the same recovery if it does not answer. The timer ends its candidate check early if the agent is still waiting to restart after five automatic restarts without a healthy response. Setup and the timer serialize their checks and recovery on the server and record the outcome, so setup can report a decision the timer already made. The timer does not survive a reboot. The `.prev` files are kept for one generation.
- **Existing Docker is left alone.** Setup does not upgrade or reconfigure a Docker installation it did not make. Docker older than the minimum supported version stops the run with a message. The minimum is Docker Engine 25.
- **Existing Swarm and network are kept.** A server that is already a manager keeps its Swarm, including its binding. Setup observes wildcard TCP 2377 listeners and reports the fixed OK guidance above without repairing them. An existing network with the right name is used as it is, including an unencrypted network; if it is not an attachable overlay, setup stops. Doctor warns about a plain network on a cluster of more than one server. Docker cannot enable encryption in place, and Kedgr has no command to do so; set the cluster up again from scratch to get an encrypted network, before adding a second server to a one-server cluster. A server that is a worker in another Swarm stops the run.
- **Same version as the CLI.** Setup installs the version of Kedgr that runs it, chosen in this order:
  1. `--binary <path>`: repeatable local ELF executables, with exactly one supplied build per architecture. Setup reads all supplied files once and selects by ELF machine (`x86_64` or `aarch64`), independent of order or basename. Invalid files, unsupported machines, duplicate architectures and a missing target build stop setup without automatic fallback. The operator vouches for the files. The initial agent `check` validates its own custom build and every selected worker's build before provisioning, in live runs and dry runs. Directly selected nodes apply the same custom-build refusal at `check`. Automatic-source dry runs keep their deferred binary-error behavior.
  2. A Linux CLI of the server's architecture uploads itself.
  3. A release CLI on any other platform installs the matching release from `<release URL>/<version>/`. In the `check` step, the server checks that `kedgr-linux-<arch>` (`amd64` or `arm64`) can be fetched, and fetches `checksums.txt` (`sha256sum` format, one line per artifact) and `checksums.txt.sig` with `curl` or `wget`. It returns both files over SSH. The CLI verifies the signature with the Ed25519 release keys built into it (`internal/releasesig`). The signature is one line of standard base64 over the bytes `kedgr release <version>\n` followed by `checksums.txt`, so it holds for that version only. The CLI then takes the artifact's SHA-256 from the verified file; the file must list the artifact exactly once. A missing file, a signature that is not one, a signature that does not match, an artifact missing from the file and a CLI with no release key each stop the `check` step with a fixed message, before any change to the server. A CLI with no release key stops before any request to the release site. In the `binary` step, the download script compares the downloaded file with that digest using `sha256sum -c`, and stops with `checksum mismatch` before it stages the file as `kedgr.new`; it never reads a `checksums.txt` of its own. The agent is then neither staged nor activated, but the earlier `docker`, `swarm`, `network` and `user` steps may already have changed the server. A dry run fetches nothing and verifies nothing. The release URL is `https://github.com/fredimachado/kedgr/releases/download`, or the value of `KEDGR_RELEASE_URL`, which exists for tests and mirrors and must be `https`, or `http` on a loopback or private address. Releases are published by `.github/workflows/release.yml` when a `v*` tag is pushed: it builds static (`CGO_ENABLED=0`) binaries stamped with the tag for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64, named `kedgr-<os>-<arch>` (`.exe` on Windows), writes `checksums.txt` over them, and signs it into `checksums.txt.sig` with the seed in `RELEASE_SIGNING_KEY`. That is a secret of the `release` environment, which only the publish job names, written `seed:<base64>`. The embedded public keys are written `pub:<base64>`, and each side refuses the other's label. The job fails when the secret is missing. The environment's required reviewers, its `v*`-only deployment rule and a tag ruleset are maintainer settings described in `CONTRIBUTING.md`. It then verifies the signature with the keys that the tag's own code embeds, attests the build provenance of the five binaries (`actions/attest-build-provenance`), and creates the GitHub release of the tag with the binaries, `checksums.txt` and `checksums.txt.sig`. A tag with a `-` is published as a prerelease, and a tag that does not match the release version pattern fails before anything is published. A release publishes only a commit whose CI run succeeded. The workflow can also be run by hand as a dry run. It checks and builds a commit, signs its `checksums.txt` with a key generated in the job, and verifies the signature with that key. It also checks that the embedded keys refuse that signature. It attests and publishes nothing. Releases published before signing began have no `checksums.txt.sig`. Only CLIs of those versions install them by download, with the server-side checksum check of their time.
  4. A development build on any other platform has nothing to install: setup stops and asks for `--binary`.

  An upload streams the file through the SSH session into `kedgr.new` and compares the SHA-256 the server computes with the local one. A server that already has that exact binary (by hash, or by version for a download) keeps it: the `binary` step is `ok`.
- **The encryption key is never replaced.** `--key-file` reads a saved key of exactly 32 bytes. If the server has a key, it must be the same one, or setup stops with `the server has a different encryption key; setup never replaces it`. If it has none, setup installs the saved key (mode 0600, owned by `kedgr`; no key byte appears in a command line or in the output). Without `--key-file`, an existing key is kept; with no key and no state, setup generates one on the server; with state but no key it stops with `/var/lib/kedgr/environments/<project>/<environment>/state has state but no key: pass --key-file with the saved key`. The `key` step never reads a key back: it compares hashes. Only remote setup's `cli_key` reads the configured key under the existing reader rules and saves a copy on the operator's machine (wrapped for that download). A rebuild with `--key-file` sends the key bytes themselves over SSH instead, staged as described under Connect, so sudo's input log never holds them.
- **The key copy.** After a successful remote run that is not a dry run, `cli_key` saves the configured key file under `<home>/.kedgr/keys/kedgr.<project>.<environment>.<key ID>.key` (one file per key ID, never replaced). The installed binary reads the key as the `kedgr` user with the checks of the agent's own reader, then hands it over wrapped: one RSA-OAEP (SHA-256, 3072-bit) ciphertext for a wrapping key that lives only in that setup run (`kedgr-key-wrap/1`). While `<key>.next` exists the hand-over returns unsettled and setup saves nothing; find and fix what kept the agent from putting its key files in place before any restart, then restart the agent and follow the CLI retry guidance: run the same setup again from the same working directory and with the same scope, omit a previously supplied `--key-file` because the old copy can mismatch the settled key, and leave out `--new-token` when that run already created the token. Only the SSH exchange is bounded (30 seconds, then a short pipe cleanup); wrapping-key generation runs before that timer, and local publication after it. The key folder, its parent `.kedgr` and the file are private to the current user before any key byte is written (POSIX: exact `0700` / `0600`; macOS: also no access-control entry; Windows: one protected full-control entry for that user). If setup refuses `.kedgr` as not private but a copy of this key is already there, in a private `keys` folder and a private file, the step is `ok`, `key_copy` names that copy and the detail adds the refusal after `but`; a `.kedgr` that is a link does not count. Any other problem, such as a failed write or sync, leaves the step `skipped` and the run exit 0, with no `key_copy`. `--local` saves no copy. The key never appears in a log, a step detail, an error or the report.
- **The configuration is merged, never overwritten.** Setup starts from the server's own `agent.json` and adds or updates one hosted environment in its `environments` list. It sets `listen` on the first run and when it moves the agent, `docker_socket` when empty, and for that entry `project`, `environment`, `state_dir` and `key_file` when empty, `network`, and `protected` (set from the manifest or `--protected`, never turned off). Other hosted environments, their tokens and every other field are kept. A different `--listen` than the agent's is refused (`the agent listens on <address>; setup does not move it`), and `--listen` may be left out once the server has a configuration. The exception is an agent whose IP address is missing from the server's non-empty address list: an explicit `--listen` with another assigned IP moves it through the same activation guard. The manifest must not name another address for the agent, and no other server may be registered (`setup cannot move an agent with other registered servers`); an unreadable registration list refuses the move, and an agent without a `cluster` section has none. Without a new `--listen`, that state is refused with `the agent listens on <address>, an address this server no longer has: give the address back, or run setup again with --listen NEW:PORT to move the agent; see "The server's address changed" in the user guide`. When the manifest gives another address than `--listen`, or still the old one, the refusal names that address and asks to correct the manifest first. A configuration that does not validate stops the run, without printing it. The file is written only when its content changes. An `agent.json` of an earlier release (one environment at the top level, no `environments` list) is refused: setup prints the commands that move the old configuration, state and key aside, and deletes nothing.
- **Hosted startup failures are isolated.** The agent binds its configured address before it opens state. A bind failure logs a fixed ERROR and exits. With valid shared configuration and a bound socket, the agent starts each environment independently. It publishes the systemd startup result before serving HTTP. It returns HTTP 200 with the exact body `{"ok":true}` from process health. A verified credential for a failed pair gets HTTP 503 with code `environment_failed`, the pair and its startup reason. Running environments report failed pairs as noncritical rows in doctor and as critical `hosted:<project>/<environment>` monitor checks. Repair and restart clear the doctor finding and allow the monitor to send recovery for the same check. New shared claims and destructive operations still require complete peer ownership evidence.
- **Optional Cloudflare fields.** Setup accepts a manifest that omits `ingress.cloudflare.account_id` or `api_token_secret` ([managed ingress](#managed-ingress-with-cloudflare-tunnel) says what stands in for them). A manifest that does not load, such as one with a missing or invalid connector image, stops setup before SSH.
- **Secrets after setup.** After successful setup at a terminal, when a manifest and admin token are available, setup prints its summary and any token, then runs the secrets guide. It uses the authenticated target from the activated setup session and the captured manifest, without resolving a saved target or looking up another credential. The guide generates declared secrets and asks for missing values, including the Cloudflare choices above. For a Cloudflare manifest it also requires terminal output and error output and runs outside CI. Without a location for the CLI configuration it asks at the hidden prompt for the values that are missing, the Cloudflare token included, and offers no sign-in. JSON, nonterminal input, dry runs, removal and failed activation skip the guide. Configure later retains missing-secret next steps. A held or uncertain Cloudflare install keeps setup successful and prints its outcome and recovery command, retaining an explicitly supplied `--config` and excluding `--manifest-dir` from resume. It stops further writes and separately lists skipped and unvisited ordinary secrets after the recovery line, before ingress and deployment. Guide failures that supply recovery instructions, including candidate verification failures, also print the recovery command followed by outstanding ordinary secrets instead of generic manual secret steps. Failures without recovery instructions retain manual next steps. Neither changes setup's exit status. The admin-token reporting contract is unchanged; OAuth sessions and Cloudflare API tokens never enter setup reports, SSH commands or session diagnostics. See [Cloudflare during setup](user-guide.md#cloudflare-during-setup).
- **One setup run at a time.** Run one `kedgr setup` at a time against a server. Two runs that add different environments can read the same `agent.json` and lose one entry. (A setup lock is planned: #53.)
- **The first token.** A new hosted environment gets one `admin` token named `admin`. The agent keeps its digest. Once live, setup saves the value under the CLI entry's URL, project, environment and token variable in the local credential store. It prints the value after the step lines and in `--json` if the save is unavailable or unconfirmed, or if `--show-token` is given. An unconfirmed save may still finish later. The token is never in a step detail, an error, a log, or a command or script sent to the server. `--new-token` adds another `admin` token named `admin-<UTC date and time>` and keeps the existing ones. A live token is shown if not confirmed saved even when a later step fails; a token rolled back with a failed upgrade is not shown. If an interrupted swap or rollback leaves its outcome unconfirmed, the failed run shows the token in case the server kept it. Setup neither saves that token nor treats it as live.
- **The CLI configuration.** With `--config <path>`, or else the file the CLI finds (see "CLI" below), setup adds or updates `projects.<project>.environments.<env>` with `url` (`http://<listen address>`) and `token_env` (the variable the entry already names, or `KEDGR_<PROJECT>_<ENV>_TOKEN`, with each name in upper case and other characters as `_`), keeps every other project and environment, and replaces the file atomically (following a symlink to the target; a new file has mode 0600). The file's directory is created with mode 0700 when it is missing, whether the path comes from `--config`, `KEDGR_CONFIG` or the default; an existing directory keeps its mode. The file never holds a token. CLI commands use the named variable first and otherwise look for the entry's token in the OS credential store, keyed by agent URL, project, environment and variable. `KEDGR_TOKEN_STORE=none` disables the store. When the entry's URL changes and the stored-credential account changes with it, `cli_config` moves a stored admin token to the new account only when the target agent's configuration already lists that token's digest with `admin` scope for the same project and environment and setup did not just create a new token; otherwise the token is left under the old account with a note and the configuration is still written. When it does apply, an unreadable store still writes the URL and notes that the token was not moved; two different tokens under the old and new accounts are both kept, and the step is refused while the token variable is empty. When no location is known (no home or configuration directory), the step is `skipped` and its detail says which entry to add and how to name the file. A CLI configuration of an earlier release (`environments.<env>` at the top level) is refused.
- **Verify.** With an admin token (the one just made, the one in the variable the CLI configuration names, or the stored token for that entry), setup calls `GET /v1/projects/<project>/environments/<env>/doctor` from this machine with a 5-second connect timeout and prints a one-line summary. If a critical check of the agent's own server fails, the step fails and the run exits 1; the cluster-wide `servers` check is reported as a note rather than failing the agent's `verify` step so agent-first bootstrap and upgrades can succeed while remote nodes are unregistered, behind, or down. An agent-only run therefore confirms the agent's server alone. In a full manifest run (or `--server <worker>`), each declared worker then runs its own `verify` step against `GET /v1/projects/<project>/environments/<env>/servers`, which requires Swarm state `ready` and node state `current` and exits 1 otherwise. If this machine cannot reach the agent, setup says so and sends the same request from the server using the installed or retained Kedgr probe. Setup passes the framed token to the probe on standard input. Without a token on the agent's server, setup uses the probe on the server to wait up to five seconds for `/healthz`.
- **Dry run.** `--dry-run` connects and prints what would change, without changing anything on the server: not a package, a service, a setting or a temporary file. A step that would change something reports `would_change`. Live setup checks required release availability and listen address occupancy before provisioning; a verbose dry run lists applicable probes as `not run: dry run`.
- **Scriptable.** `--json` prints one JSON object per line (JSON Lines) on standard output and nothing else: one line for a single-server run, or one line per server (with `"server"` set when picked from the manifest) in a multi-server run. A failed step exits 1 and names the step; a wrong command line exits 2.
- **Verbose.** `--verbose` prints each command or script setup sends on standard error: the script before it is sent, and its exit status after. Standard output keeps the step lines and, with `--json`, the report, and the report gains a `commands` list on each step. With `--dry-run` the log holds the reads the dry run runs, and for each step that would change something the scripts a real run would send, each marked `→ not run: dry run`. A dry run lists the health check that `verify` would send when there is no admin token to check with. It cannot list the doctor request that `verify` sends from the server when this machine cannot reach the agent, because only a real run finds out whether it can. The log shows what is sent as the script, never the stdin a script reads and never what it prints, so the token, join token and encryption key never appear in it. What `cli_key` sends and receives is not shown either, and the key crosses it only encrypted.

Each agent-server step has a name (`connect`, `check`, `docker`, `swarm`, `network`, `user`, `binary`, `label` when targeting a manifest server, `trivy`, `key`, `token`, `config`, `service`, `cli_config`, `cli_token`, `verify`, `cli_key`) and ends with one status: `ok` (nothing to change), `changed`, `would_change` (a dry run), `skipped` or `failed`. A failed step stops the run.

When the manifest declares a cluster of two or more `servers` (one sets `agent: true`), `kedgr setup -e ENV` sets up the agent's server first and then each remaining server in name order, stopping at the first failed server. `--server <name>` runs one server; when `<name>` is not the agent's server, setup first verifies that the agent's server speaks a node protocol at least as new as the CLI's (`the agent runs an older node protocol; set up the agent's server first`). Each non-agent server runs `connect`, `check`, `docker`, `user`, `binary`, `cluster`, `preflight`, `placement`, `swarm`, `network`, `label`, `rotate`, `trivy`, `node` and `verify`:

- `cluster` confirms over SSH to the agent's server that it is a Swarm manager running the agent for this `<project>/<environment>` (`the agent's server is not set up; run setup for it first`).
- `preflight` compares Docker's version, Git commit and platform name with the agent server's build before the Swarm join. A different build is refused with `this server runs Docker <own> and <agent server> runs Docker <theirs>: install the same Docker build on both, then run setup again`. An unreadable build is refused with `could not read this server's Docker build` or `could not read the Docker build of <agent server>`. A server already in the Swarm is not refused for a different or unreadable build; its step detail carries a note. It also checks TCP reachability from the joining box to the agent's address on ports `2377` and `7946` (`<address>:<port> is not reachable from this server`) and checks that, for a plain network, the joining server's underlay MTU is at least the overlay network's MTU plus 50 bytes (`the underlay MTU <N> is below the overlay's <M> + 50`). For an encrypted network, the underlay must be at least `com.docker.network.driver.mtu`, or 1500 bytes when that option is absent, with no extra headroom (`the underlay MTU <N> is below the <budget> bytes the encrypted network <name> is sized for`). Docker gives containers that budget minus 76 bytes, rounded down to a multiple of 4, so ESP packets fit the budget. An unreadable encryption mode is refused with `could not tell whether network <name> is encrypted`; an invalid MTU option is refused with `could not read the overlay network's MTU`.
- `placement` checks every hosted environment on the agent and refuses to join another server while any applied app with data names no server (`app <project>/<env>/<app> has data and names no server; set placement.server before adding a server`).
- `swarm` joins an inactive server as a `worker` or `manager` (`servers.<name>.manager: true`) using an ephemeral RSA-OAEP-wrapped join token (`kedgr agent join-key` on the joining server, `kedgr agent join-token <role>` on the agent's server, `kedgr agent swarm-join` on the joining server), so the join token never appears in clear on a command line, stdin or output. A server already active in another Swarm is refused with `this server is in another Swarm`.
- `network` proves that a TCP connection crosses the shared overlay network between this server and the agent's server (`kedgr agent overlay-check listen` on this server, `kedgr agent overlay-check dial` on the agent's server retried every 1 second for up to 30 seconds, one dial at a time under a lock there so that runs joining different servers take turns, and `kedgr agent overlay-check stop` on cleanup). It runs right after `swarm` and before `label`, so a failed check stops this run before it applies labels. It first checks the server's Swarm availability on the agent's server (`docker node inspect -f '{{.Spec.Availability}}'`): a `drain` or `pause` server skips the check with guidance on how to activate it before rerunning setup and lets setup continue, while an unreadable availability fails the step.
- `label` applies `kedgr.server=<name>` and `servers.<name>.labels` on the manager via `kedgr agent node-label`.
- `rotate` rotates the Swarm join token for the joined role on the agent's server (`kedgr agent join-token-rotate <role>`) whenever this run joined a node (`could not rotate the join token; rotate it with docker swarm join-token --rotate` on failure).
- `node` activates any staged binary (`kedgr.new` -> `kedgr`, keeping `kedgr.prev`), registers the node on the agent's server (`kedgr agent server-register`) when registration or listen address changed, writes `/etc/kedgr/node.json` (`root:kedgr`, mode `0640`) and `/etc/systemd/system/kedgr-node.service`, enables and starts or restarts `kedgr-node`, and waits up to 60 seconds for the agent's `GET servers` to report the node as `current` or `behind`. It also restarts a running `kedgr-node` when its binary, `node.json` or unit file changed after the process started (the change time against systemd's `ExecMainStartTimestamp`), so a run that stopped before its restart is finished by the next one. An upgrade that would overwrite an existing node configuration requires a complete, nonempty copy, including in a dry run. An existing empty file is refused with `cannot upgrade kedgr-node without a complete, nonempty copy of the existing node.json`. If a binary upgrade made by this run fails to come up, setup restores the exact prior `node.json` bytes before restoring `kedgr.prev` and restarting `kedgr-node` (`the new kedgr node did not come up; the previous one was put back`); on a failed first install, setup stops `kedgr-node` (`kedgr-node did not come up`). Before stopping or rolling back an unconfirmed node, setup checks whether `kedgr-node` is active and whether the installed binary can reach its own listen address. If both checks pass but the agent's server cannot reach it, the step reports `kedgr-node runs and listens on <wantAddr>, but <agent server> cannot reach it: allow <port>/tcp from <agent server> to <address>`. If the agent's server reaches it and the last listing succeeded but showed this server as neither `current` nor `behind` (or absent), the step reports `kedgr-node runs and <agent server> reaches <wantAddr>, but the agent does not list this server as current`. Setup appends `; kedgr-node was stopped` after a successful first-install stop or `; the previous kedgr node was put back` after a successful upgrade rollback. An unconfirmed recovery appends `; stopping it could not be confirmed` or `; restoring and restarting the previous one could not be confirmed`. The no-change path leaves the node running and adds no recovery suffix. An exit 1 from the remote reach check confirms unreachability only with its exact `reach: not reachable` diagnostic on stderr and no other output; a sudo refusal or other inconclusive result keeps the existing failure text. Setup cancelled before diagnosis also keeps the existing text; cancellation during diagnosis does not cancel its bounded probes or recovery.
- `verify` confirms through the agent's `GET servers` that the agent sees `<name>` with `node` equal to `current`.

Upgrade Docker on all servers together in one maintenance window. Hold Docker's packages so automatic updates cannot upgrade one server alone. Setup installs the newest Docker on a server that has none, so install the cluster's build first when the cluster runs an older one. `doctor` compares version numbers only and cannot detect two different builds with the same version number.

```json
{"project": "shop", "environment": "prod", "target": "ops@s1", "dry_run": false, "ok": true,
 "steps": [{"step": "docker", "status": "ok", "detail": "Docker 29.9.3, running, enabled"}],
 "token": "bty.shop.prod.…",
 "key_copy": "/home/me/.kedgr/keys/kedgr.shop.prod.91c0aa11bb22cc33.key",
 "next_steps": ["keep the copy of the encryption key that setup saved in /home/me/.kedgr/keys/kedgr.shop.prod.91c0aa11bb22cc33.key, and store another in a password manager or vault: without the key, the secrets of a lost server are gone"]}
```

`token` is present when this run made a live token and the save was unconfirmed or `--show-token` was given, or when a failed activation left the token's configuration outcome unconfirmed. `token_stored` is true when this run saved the token and the store confirmed it. `key_copy` is the path of the key copy on this machine. It is absent when none was saved. `next_steps` is present after a successful run that is not a dry run. `commands` is present on each step only with `--verbose`: the scripts the step sent, each as it was sent, and in a dry run also the scripts a real run would send. A dry run makes no token, writes no file and sends only reads to the server: the steps that would change something report `would_change`, and `verify` reports `skipped` with `would check the agent`.

Daily vulnerability scanning is a saved cluster setup choice, not a manifest key. `--enable-trivy` enables it at the saved hour, or 02:00 local time on first enable. `--trivy-hour H` requires enable and accepts decimal hours 0 through 23. `--disable-trivy` removes the schedule. No flags preserve the agent setting; selected nodes inherit it. Every explicit enable, disable or hour request, including an idempotent rerun, checks complete authoritative registration IDs at the initial agent `check`, in live runs and dry runs. Every registration must match the actual Swarm node ID of a selected target, across hosted environments. This also applies to one-server manifests, explicit hosts and local setup. The existing multi-server selector restriction remains. No configuration or scanner mutation follows incomplete inventory or coverage. Missing helper support requires an ordinary no-flag agent upgrade before retrying; that upgrade preserves the saved Trivy setting and scanner state. Fresh installations and recognized pre-cluster upgrades have no prior inventory to reconcile. Node-only inheritance does not require the cluster-wide read. Registrations are never removed automatically. Invalid combinations are usage errors before contacting servers. The `trivy` setup step verifies the pinned v0.77.0 archive and binary against compiled hashes, installs `/usr/local/lib/kedgr/trivy` for Linux amd64 or arm64, and reports the server's zone, offset and next local run. It prefers a usable named zone, then the bounded TZif rules of a regular `/etc/localtime` copy, then the observed numeric offset. Copied rules are limited to 64 KiB, labelled `localtime`, and use the next occurrence's offset and safe abbreviation. Missing or invalid rules retain the unknown-zone fallback. Before treating a matching hash as current, setup requires positive type evidence and numeric UID/GID/mode `0:0 755` for both the installation directory and executable. Unsafe types and symlinks are refused. Matching bytes with metadata drift are copied privately on the same filesystem, verified, given root ownership and mode 0755 without special bits, and published atomically without downloading. Metadata repair and private scanner-directory preparation are independent. Downloads are limited to 300 seconds and 134,217,728 archive bytes. The wget path requires GNU `timeout` and Linux `prlimit` and refuses missing or unusable limits before extraction or publication. Disabled setup downloads nothing for Trivy. Disable leaves the binary and private cache inert.

### What it reads from the manifest

Run from the application's repository, setup reads these values from the merged manifest for the environment.

| Value | Used for | Without a manifest |
| --- | --- | --- |
| `project` | The project of the hosted environment | `--project <name>` (required when there is no manifest) |
| `network` | The shared network to create; defaults to `<project>-<environment>` | `--network <name>` |
| `protected` | Marking the hosted environment as protected from its first start | `--protected` |
| `servers` | The SSH destinations to connect to: the only entry, the cluster starting with the `agent: true` entry, or one server named by `--server <name>` | `--host <user>@<server>` |
| `servers.<name>.address` | When setup picks this server from the manifest, Docker Swarm's advertise and listen address; also the agent listen address at a first install unless `kedgr_address` or `--listen` says otherwise | `--listen <address>:<port>` |
| `servers.<name>.kedgr_address` | When set and different from `address`, the address Kedgr's own API uses: agent first install on `<kedgr_address>:7710`, `kedgr node` on `<kedgr_address>:7711`; Swarm keeps `address` | `--listen <address>:<port>` |

### Options

| Option | Meaning |
| --- | --- |
| `--host <user>@<server>` | Set up a remote server over SSH. An exact match to one listed server's `ssh` uses its name and address defaults |
| `--server <name>` | Set up one server of that name from the manifest's `servers` (the agent's server or a joining node) |
| `--local` | Set up the server the command runs on. Use at most one of `--host`, `--server` and `--local` |
| `--listen <address>:<port>` | The private address the agent's API listens on. On an agent first install, required unless the selected manifest entry supplies an address, including when `--host` uniquely matches its `ssh`. Defaults to that entry's `kedgr_address`, else its `address`, on port `7710`. An unmatched `--host` and `--local` need it on first install; later agent runs keep the installed address, unless the server no longer has it and `--listen` names a new one. A joining node uses its manifest address on port `7711` and does not take `--listen`. It must be one specific address of the server, not `0.0.0.0` or `::`, and a loopback, private or VPN address. |
| `--project <name>` | The project, required when the directory has no manifest |
| `--network <name>` | The shared network, when the directory has no manifest |
| `--protected` | Mark the environment as protected, when the directory has no manifest |
| `--manifest-dir <dir>` | Read from this exact directory. By default, look for `./kedgr.yml` first, then `./.kedgr/kedgr.yml`. |
| `--no-install-docker` | Stop if Docker is missing instead of installing it |
| `--cluster-alerts FILE\|none` | Replace the server's Telegram and webhook settings from a YAML mapping of `reminder`, `telegram` and `webhook`, or clear them with `none`. Omitting the flag preserves them. |
| `--cluster-secret NAME` | Write one server alert credential through privileged setup. The value comes from hidden input or a pipe. Setup stops the agent, writes the credential, and starts and verifies the service again. |
| `--remove` | Unhost one pair after its applied apps have been destroyed |
| `--leave` | Drain and remove a non-agent server from the cluster. Select it with `--server NAME` or a `--host` matching exactly one listed server's `ssh`. Unmatched hosts and the agent's own server are refused; multiple SSH matches require `--server`. |
| `--purge` | Delete that removal's state directory instead of archiving it. Requires `--remove`. |
| `--retire-agent` | Retire the agent with the last hosted pair. Requires `--remove` and `--purge`. |
| `--dry-run`, `--json` | Report what would change without changing it; report as JSON |
| `--verbose` | Print each command setup sends, and its exit status, on standard error. With `--dry-run`, also the commands a real run would send. Never the token or the key. |
| `--binary <path>` | Repeat with one Linux build per architecture; setup selects by ELF machine and checks all selected targets before changes. Migration retains its single-path option. |
| `--key-file <path>` | Install a saved encryption key instead of generating one, when rebuilding a server |
| `--new-token` | Add another `admin` token, for when the first one is lost |
| `--show-token` | Print the newly created admin token as well as saving it |
| `--config <path>` | The CLI configuration to update. Without it, setup uses the file the CLI finds (`KEDGR_CONFIG`, else the default file). |

### What it leaves on the server

| Item | Location |
| --- | --- |
| Binary | `/usr/local/bin/kedgr`; the previous one as `kedgr.prev` after an upgrade |
| Agent configuration | `/etc/kedgr/agent.json`, owned by `kedgr`, mode 0600 (the agent refuses a configuration that group or others can access); the previous one as `agent.json.prev` after a change |
| State of one hosted environment | `/var/lib/kedgr/environments/<project>/<environment>/state`, owned by `kedgr`, mode 0700 |
| State from before a binary upgrade | `state.db.prev` when a database existed, `state.db-wal.prev` when a WAL existed, and `state.db.prev.manifest` in each previous state directory. All are owned by `kedgr`, mode 0600. Setup keeps one generation. The saved database and WAL can hold encrypted secrets, including secrets deleted after the upgrade. |
| Encryption key of one hosted environment | `/var/lib/kedgr/environments/<project>/<environment>/key`, 32 bytes, owned by `kedgr`, mode 0600 |
| Cluster state and independent key | `/var/lib/kedgr/cluster/state` (0700) and `/var/lib/kedgr/cluster/key` (0600), owned by `kedgr` |
| Service | `/etc/systemd/system/kedgr.service`, the file the repository ships as `deploy/systemd/kedgr.service`, running as the `kedgr` user in the `docker` group |
| Node configuration (other cluster servers) | `/etc/kedgr/node.json`, owned by `root:kedgr`, mode 0640 |
| Node service (other cluster servers) | `/etc/systemd/system/kedgr-node.service`, the file the repository ships as `deploy/systemd/kedgr-node.service`, running `kedgr node --config /etc/kedgr/node.json` as `kedgr` |
| Node Compose root (other cluster servers) | `/var/lib/kedgr-node/compose`, owned by `kedgr`, mode 0700 |

The agent's configuration names the optional `server` name, the listen address, the Docker socket, and an `environments` list. `server` follows the manifest `servers` key grammar (lowercase letters, digits, `-` and `_`); `kedgr setup` writes it when targeting a manifest server and refuses to change it once set (`the agent's server is named <old>; setup does not rename it`). Without `server`, the agent uses the host's hostname. At startup the agent sets its own Swarm node's `kedgr.server` label to this name (replacing a differing value and logging `agent server label corrected`, or logging `cannot label the agent's server` on failure without stopping). Each entry of `environments` is one hosted environment: `project`, `environment`, `state_dir`, `key_file`, `protected`, `tokens`, and `network` (the overlay network its apps join). Every hosted environment has state and a key. Setup writes `network` from the manifest, or defaults it to `<project>-<environment>`. `doctor` checks the network the entry names, and when it names none, the network of the environment's settings. With neither, the check is left out, as on a fresh hosted environment before its first deploy. The agent's version is in its `agent` check and in `GET /v1/projects/<project>/environments/<env>/agent`. A capable agent always includes `effective_protected` on that response. It is a JSON boolean when the effective policy is known, and explicit `null` when it cannot be determined. A legacy response omits the field. `protected` keeps its configured-only meaning.

`GET /v1/projects/<project>/environments/<env>/cluster/environments` authenticates a token for the environment in the URL and returns only the agent's hosted names as a JSON array, sorted by project and then environment, for example `["shop/prod","todo/prod"]`. Any valid environment token can read the names, including in protected environments; it cannot thereby read a peer environment's contents. Hosted names are also visible in the `hosted:<project>/<environment>` rows of scoped `GET checks`.

`POST /v1/projects/<project>/environments/<env>/cluster/checks/public_ports/accept` requires a person's `admin` token for that hosted environment. The request is exactly one strict empty JSON object `{}`, with no query, dry run, plan, approval or operation. An agent token of any scope is refused before approval with `403 forbidden`, `an agent token cannot accept public ports`, even on an unprotected environment. A human token without admin scope gets `403 forbidden`, `forbidden`. An invalid body or any query gets `400 bad_request`, `invalid request`. Existing handoff restrictions apply.

The endpoint reads the control agent's own host sockets and Docker publications afresh and atomically replaces the cluster's whole accepted set. All environments hosted by that agent share it; another agent has its own set. A complete empty reading clears it.

An incomplete reading returns `503 public_ports_unavailable`, `cannot read all public ports; acceptance unchanged`. A reading is incomplete when the host sockets or Docker's container list cannot be read, or when any published port in that list has a protocol other than exactly `tcp`, `udp` or `sctp`, or is a TCP port without a valid address. The accepted set then stays as it was. A failed store write returns `503 state_unavailable`, `cannot save accepted public ports`. An unavailable acceptance callback returns `503 state_unavailable`, `state unavailable`.

Success wakes the cluster monitor and returns HTTP 200 with `api.AcceptedPublicPorts`, `{ "server": "vps-12345", "accepted": ["2377 Swarm management on ::", "6501 on 0.0.0.0", "7946 Swarm gossip on ::"] }`. `server` is the configured server name or its hostname fallback; `accepted` is a non-null array of every accepted display line in exposure order, without an accepted suffix or the monitor's 512-byte truncation. The authenticated environment records audit action `checks_accept_public_ports` with outcome `succeeded` or `failed`. Acceptance changes monitoring only: it never checks or changes a firewall, proves reachability, changes a Docker publication, or exposes server alert credentials.

### What it does not do

- It does not create the server, its users, its firewall rules or its private network. The private address must exist before setup runs.
- It does not install or configure the VPN.
- It does not configure Docker's storage driver, its default log driver or its daemon options. The log rotation of each image app's services is set per service, not in the daemon (see [Logs](#logs)).
- It does not write a manifest. Start from the example in Configuration and check it with `kedgr config validate`.

## Managed ingress with Cloudflare Tunnel

Kedgr can own the whole path from a public hostname to an app: the tunnel, the connector that runs on the server, the hostname routes and the DNS records. It is optional, and it uses Cloudflare's API throughout.

Without it, publishing a new app means creating a tunnel in Cloudflare's dashboard, copying a command with a token to the server, then returning to the dashboard to point a hostname at the app's Docker service. With it, the hostname is one line in the manifest.

### Configuration

Cloudflare Access needs a CLI and agent of v3.2.0-rc.2 or later. The complete
image and Compose examples in the [guide](user-guide.md#what-kedgr-creates)
show its manifest contract.
`ingress.cloudflare.access` requires `login: [onetimepin]` and a nonempty
`policies` map. Each named policy needs `emails`, `email_domains` or both;
the selectors form a union. Addresses must be bare mailboxes; domains must
have no wildcard, URL or `@` prefix. Domain comparison ignores case while
mailbox local parts retain case, and duplicate selectors are refused.
An image role's `access: <policy>` protects all its `hostnames`. Each Compose
`hostnames` entry independently accepts `access: <policy>`. Omission means
public; an empty or unknown reference is invalid, as is protection on an
image role without hostnames. Overlay removal uses the existing overlay
semantics; direct JSON null cannot silently clear protection.

The application `session` defaults to `168h` and accepts Go durations from
`0s` through `720h` inclusive. There is no policy duration override. Kedgr
does not change the account's global login duration. Rollback uses the stored
environment ingress session, falling back to current settings, then `168h`.

The base manifest turns managed ingress on. Hostnames usually differ by environment, so they go in the overlays.

```yaml
# kedgr.yml
ingress:
  cloudflare:
    account_id: <account id>
    api_token_secret: CLOUDFLARE_API_TOKEN
    image: cloudflare/cloudflared:<version>
    replicas: 1
```

```yaml
# kedgr.prod.yml
ingress:
  cloudflare:
    tunnel: myapp-prod

apps:
  api:
    roles:
      web:
        hostnames:
          - api.example.com
```

The fields are `image` (required), `account_id` and `api_token_secret` (optional), and `replicas`, `tunnel`, `dns` and `placement` (`server`, `labels` or `every_server: true` with optional `labels`, replacing `replicas` and refusing `server`); a role's `hostnames` lists the public hostnames that route to its `port`. The connector image is pinned by digest at deploy like any image app. Each field's type and default is in the generated reference (`kedgr docs ingress`).

**Account and token secret.** `api_token_secret` defaults to `CLOUDFLARE_API_TOKEN`. Without `account_id`, `ingress apply` and its dry run use the account of the managed credential stored under the secret name, or else that of applied ingress. With neither record they refuse with `Cloudflare account unknown. Set ingress.cloudflare.account_id or run kedgr cloudflare connect.` When the two records disagree they refuse with `The managed Cloudflare credential and applied ingress use different accounts. Review kedgr cloudflare status and kedgr ingress status.`

The ingress plan carries `account_id` and `account_source` (`manifest`, `credential` or `applied_ingress`), and `approvals` shows both. Approving a held request after either one changed fails with `the plan changed since it was requested; ask for a new request`. `cloudflare connect` uses the account of the manifest, `--account-id` or the environment's records. With none of these it uses the only eligible account, and with several it asks for `--account-id`. A token typed for a manifest without `account_id` is [checked](#credentials) against the account of applied ingress. Before a first apply it is stored unchecked.

Omitting either field needs a CLI and agent of v3.4.0-rc.1 or later: set `min_version` to at least 3.4.0-rc.1.

- **One tunnel per environment.** Every published app in the environment shares it.
- **A hostname belongs to one role.** The same hostname on two roles fails validation.
- **The target is worked out for you.** A hostname routes to `http://<project>-<environment>-<app>-<role>:<port>`, the role's service name on the shared network. Swarm balances connections, not requests, across the role's healthy replicas. The connector keeps its connections open and reuses them, so requests that come one after another keep reaching one replica. Requests that overlap open more connections, which reach the other replicas. Light traffic can therefore stay on one replica however many the role has, while concurrent traffic is spread over them.
- **The domain must already be in the Cloudflare account.** Kedgr finds the zone from the hostname and does not add domains.

### What Kedgr manages

With Access configured, Kedgr reads the Zero Trust organization and derives
the team name from its authenticating domain. Missing setup stops publication
with fixed guidance. It finds or creates an `onetimepin` provider with empty
configuration, without changing the organization or deleting that provider.
A named reusable allow policy is created on first use by a deployed protected
hostname. Each protected hostname gets one `self_hosted` application with
its public destination, only that OTP provider, automatic identity selection,
the application session and the reusable policy attached. Unchanged effective
Access configuration needs no Access writes. Each protected tunnel rule has
`originRequest.access` requiring exactly the application's audience and team.
Unrelated configuration survives.

| Item | How |
| --- | --- |
| Tunnel | Found by name, or created as a remotely managed tunnel |
| Connector | Run as a Swarm service on the shared network, with the tunnel's token as a secret (`Mode.Replicated` for a fixed replica count, or `Mode.Global` with `every_server: true` so one connector runs on each matching server). It appears in `ps` as `ingress` with its running and desired count (from `ServiceStatus.DesiredTasks` in global mode, shown as `N/M (one per server)` with `every_server: true` in JSON), and `logs` and `restart` work on it. `scale ingress` on an `every_server` connector is refused with `the connector runs on every matching server; change its placement instead`. |
| Routes | One rule per hostname in the tunnel's configuration |
| DNS | One proxied `CNAME` record per hostname, pointing at the tunnel |

The connector publishes no port. It makes outbound connections to Cloudflare only, on port 7844.

### When changes are applied

Within each publication, all required Access preparation precedes any tunnel
configuration PUT or DNS mutation, including mixed public and protected
hostnames. An Access preparation failure leaves prior routes and DNS intact.
The boundary is per entry path: normal image deploy follows the verified
release barrier and applicable rollout/readiness checks; normal Compose
deploy follows `up` and its readiness hold, which without a health check
does not prove the port answers. Image and Compose adoption publish after
adoption checks and bindings, without an ordinary rollout or Compose hold.
Before ingress is applied, deploy records the release and warns but publishes
nothing. `ingress apply` reconciles deployed apps from its supplied manifest
and current targets without an app redeploy. All-app `kedgr deploy` follows
dependency order and each app's boundary, with no environment-wide atomic
commit. Holding or re-planning an approval writes nothing, including no
protection intent; approved execution follows the underlying path. Compose
handoff start skips publication and does not reconcile Access. Rollback
reconciles the selected release's routes but never updates an existing
reusable policy: it uses live membership, and current settings only to create
a missing policy.

An executing publication records protection intent before Access, tunnel
configuration or DNS mutations. A first `ingress apply` records it once its
tunnel exists and its ingress state is stored, so a run whose tunnel creation
fails records none. It survives restart independently of completed routes
and the app release, including after `ingress apply`. A failed
public-to-protected publication can leave the old public route serving
with the new release deployed. It needs immediate attention: fix the cause
and redeploy or apply ingress. Release field diffs show declared protection
changes, such as a
hostname becoming public or changing policy. Dry-run and approval previews
show those changes plus takeover and re-login decisions from live planning.
Ingress, remove and destroy plans retain `notes` and an `access_digest`;
changed Access decisions invalidate held approvals.

- **`kedgr ingress apply -e prod`** creates or repairs the tunnel, deploys the connector, and reconciles routes and DNS records for deployed apps with the manifest. An app without an applied release contributes no routes. Run it once per environment, and again to change the connector's image, replicas or placement. A connector that already matches is left running, unless its applied release came from a checkout with local changes and this apply does not: then it is rolled out once, so the recorded release is clean. Switching between `every_server: true` and a fixed replica count (in either direction) cannot update the Swarm service in place, so `ingress apply` replaces the connector (removes the old service, waits for its tasks to stop, forgets its binding and creates the new service), leaving the tunnel briefly down; the plan and dry run report `connector replaced: switching between every_server and a fixed replica count restarts it, so the tunnel is briefly down`.
- **`kedgr deploy <app>`** updates that app's routes and DNS records after the image roles pass their rollout checks and any configured `readiness`, or after the readiness hold for a Compose deploy that runs `up`. Compose `deploy --adopt` publishes after its checks, without `up` or the hold. Hostname reachability is checked after publication when `deploy.verify` is on; Compose readiness does not prove that the declared port is listening. Before `ingress apply` has run, or while the connector has no applied release, a deploy of an app with `hostnames` still runs and records its release, hostnames included. It publishes no route or DNS record and exits 0. Each image role or Compose service with hostnames gets one `verify` event with check `ingress` and status `warn`, saying that publication is held until managed ingress is applied. The plan and dry run carry the same warnings as notes. A Compose preview also names each hostname, its service and its predicted container target. For each app with an applied release, the next `ingress apply` publishes the hostnames in the manifest it receives. A manifest whose `account_id` differs from the applied one is still refused with `managed ingress changed; run ingress apply`, even while no connector runs. A manifest that omits `account_id` is not compared.
- **`kedgr ingress status -e prod`** shows the tunnel's health as Cloudflare reports it, the connectors, and each hostname with its target and DNS record. `running` counts a connector role's replicas confirmed healthy on the current generation. A replica whose health cannot be read is not counted, and `problems` names its role once: `role <role>: the health of some connector replicas could not be checked`. One request lists the cluster's nodes at most once and looks each server up once, so a node list that stalls or an unreachable server costs one timeout however many connectors it affects.
- **Removing a hostname** from the manifest removes its route and DNS record at the next apply or deploy of that app.
- **An app that is dropped from the manifest keeps its routes.** `ingress apply` removes the routes of an app only when the app has no applied release. An app that is still deployed but missing from the manifest keeps running, so its routes and records stay, and the plan and the dry run say so with `app <name> is deployed but not in the manifest; run kedgr remove <name>`. `kedgr doctor` lists such apps as `orphan_apps`. Run `kedgr remove <name>` to take the app and its routes down.
- **A Compose app without a usable container is skipped.** When a published service of a deployed Compose app has no running container on the shared network, or the app's applied release is not a Compose release on that network, `ingress apply` skips the whole app. Its tunnel rules, DNS records, stored routes, Access applications and protection intents stay, and so do hostnames the manifest dropped from it. A reusable Access policy it shares with an applied app still follows the manifest. An app that was never published gets no route. The connector and every other app are applied, and the command exits 0. The plan, the dry run and the run name the app, the service and what to do. Another app that asks for a skipped app's hostname is a conflict, as for any app, with two exceptions: the live tunnel rule already points at that other app's service, or an admin passes `--replace-existing`. The hostname then moves to that app. A failed read of Docker, a server or the state still fails the apply. A deploy of the app itself still fails when its published service has no usable container.
- **Checks run first.** When managed ingress is applied, the check step of a deploy confirms the API token works, each hostname's zone is in the account when DNS management is enabled, and no hostname is taken. For Compose hostnames, preflight also checks the rendered service, desired replica count and network attachment before `up`, even when publication is held. A missing service, zero desired replicas or a published service that does not join the shared network refuses the deploy before `up`.
- **Dry run.** `--dry-run` prints the routes and DNS records that would be added, changed or removed.

### Rules

Matching unmarked Access applications and reusable policies are adopted
read-only. A later membership change to an adopted policy conflicts. Admin
`--replace-existing` takes over a differing unmarked application in place,
marks it and records it as owned; it is then deleted on removal. A takeover
cannot discard additional destinations. Another environment's mark always
blocks replacement, and unmarked reusable policies are never edited or deleted.

Removing any existing email, domain or live group include from a managed
policy revokes every using application's tokens, including applications
outside the current deployment. A rebind revokes that application's tokens
when any old include is absent from the new policy. Previews name affected
hostnames and say their users will log in again. Pure additions, reordering
and unchanged membership do not revoke. Defining groups is not supported.

Kedgr records each revocation before the policy or application write that
makes it necessary, and forgets it when Cloudflare accepts it. One refused
revocation does not hold back the others or later Access writes, but the run
then fails before any tunnel configuration PUT, DNS change or cleanup. Each
later `ingress apply` or publishing deploy first retries what is recorded,
even when the live policy already matches. There is no background retry.
Previews and the Access digest include the retries, and `ingress status`
reports how many applications have sessions still to revoke. A recorded
revocation also ends when Kedgr deletes the application, or when a complete
inventory no longer lists it. An application the same run deletes is not
retried first; if its deletion fails, the revocation stays recorded. Removing
an app, also during `destroy`, does not retry revocations recorded for other
applications, so a refusal cannot block it. Removing managed ingress retries
those of applications it does not delete, such as adopted ones.

When a retained hostname loses `access`, its rule is updated before its owned
application is deleted. Failed route updates leave that application intact.
Adopted applications are released with an explanation of remaining protection.
For dropped hostnames, app removal, destroy and removing managed ingress,
owned route and DNS work precedes Access cleanup. Created and taken-over
applications are deleted, then unused owned policies. Adopted objects and the
shared OTP provider survive. Retained or external policy users, deployed apps
omitted from the manifest and other environments are preserved. Cleanup left
after a failed deletion remains retryable even when no route rows remain.

An adopted rule that is released keeps the guard Kedgr put on it, so it fails
closed. Before a run replaces or ends an application Kedgr created or took
over, it records the guard's team and audience for the account, tunnel ID and
hostname, provided the live rule requires exactly that pair. A later run treats
a guard as Kedgr's when it is required and has exactly the recorded team and
that single audience. A protected hostname then gets a new guard. A public one
loses only the guard, without Access API calls. The plan notes and the Access
digest carry that removal, and the rule stays adopted. This also lets a retry
finish after a recreated application was recorded but the tunnel PUT failed.
The guard of an adopted application is never recorded, so it stays after a
release. A guard that matches neither the record nor the hostname's current
application still conflicts with protection and stays on a public rule. The
record survives removal and `destroy`, is no outstanding work and appears in no
status.

- **Kedgr only touches what it created.** A tunnel's routes are stored as one document, so Kedgr reads it, changes its own rules and writes it back with every other rule kept. It marks the DNS records it creates and never edits or deletes one without that mark. A rule or record that already matched is adopted, not created: Kedgr marks an adopted record so it can tell it from others, but remembers its old comment, and when the route goes away it releases what it adopted instead of deleting it. The adopted rule stays in the tunnel, and the adopted record stays in the zone with its old comment back. A rule or record that `--replace-existing` took over counts as Kedgr's own, because Kedgr replaced it with one it wrote.
- **An existing route or record stops the run.** If a hostname is already routed to a different target, or its DNS name is already used by a record Kedgr did not create, the run stops and reports it. `--replace-existing` takes it over and needs an `admin` token. A route or record that already matches is adopted with no change.
- **A rule keeps its place.** A tunnel uses the first rule that matches a request. Kedgr puts the rule of a new hostname ahead of the other rules, and later runs leave it where it is, so a run that changes nothing writes nothing to the tunnel. A rule goes back to the front when an earlier one could take its requests: a wildcard that covers its hostname, or a rule with only a path. Rules Kedgr did not write keep their order, and the tunnel's final catch-all rule stays last.
- **One writer.** Edit a managed hostname in the manifest, not in the dashboard. A dashboard edit to a managed route is overwritten at the next apply and shown in the dry run first.
- **The tunnel stays.** Removing managed ingress from the manifest removes the routes and records Kedgr created, then deletes the connector, and leaves the tunnel. Kedgr reads the connector's services before it changes anything in Cloudflare. When Docker is unavailable, or a service no longer carries Kedgr's labels for this environment, the run and the dry run fail with `ingress removal stopped before any change: Docker did not confirm the connector's services`. A service that is already gone counts as deleted. Plain `destroy` never renames it, so a later `ingress apply` reuses it by its working name. Kedgr deletes a tunnel only with `kedgr destroy --tunnel`, and only when it can establish that it is clean. A restricted managed credential instead keeps it and can rename a tunnel Kedgr recorded creating for this environment for manual cleanup (see "Destroying an environment").
- **Image and Compose hostnames.** Image roles declare `roles.<role>.hostnames` and need a `port`. Compose apps declare `hostnames` entries with `hostname`, `service` and the service's container `port`. The Compose keys need Kedgr v3.2.0-rc.1 or later on the CLI and agent. The rendered service itself must join the shared network and want at least one replica. A sibling service's network attachment is not enough.
- **Compose targets one running container.** The target is `http://<project>-<service>-<n>:<port>`, using the lowest-numbered running replica, or the service's explicit `container_name`. Here `<project>` is the Compose project, which defaults to `<project>-<environment>-<app>` and can be overridden by `project_name`. Kedgr reads the canonical container name on the app's placed server and confirms the container is running on the shared network. It never routes to the bare service alias, which can resolve to another Compose project. It refuses a container name that, without regard to letter case, equals the service name, has only digits and dots, is `localhost`, `ip6-localhost` or `ip6-loopback`, or ends in a dot, because the connector can resolve it to another project's container, to itself or not at all. One selected running replica serves the hostname; scaling a Compose service does not load-balance this route.
- **Removal follows ownership.** `remove` and `destroy` delete the owned routes and DNS records of Compose apps as they do for image apps, before stopping the app. Adopted resources are released, and unrelated manual rules and records stay. With `dns: false`, Kedgr manages routes only; supply DNS that points at the tunnel yourself.

### Credentials

Access additionally requires account *Access: Apps and Policies Write* and
*Access: Organizations, Identity Providers, and Groups Write*, including with
`dns: false`. Interactive `secret set` adds both to the token-form link when
Access is configured. CLI and agent GET preflight prove readability, not Write
rights. A 401/403 while creating the identity provider or creating
or updating a policy or application stops Access preparation with a fixed
permission refusal before any tunnel configuration PUT or DNS mutation.
A refused cleanup delete during unprotection or removal leaves completed
rule and DNS changes in place. The application or policy stays recorded,
so the next run retries its deletion after the token is fixed.
Managed credentials can also provision both account-wide Access Write
permissions through one-time interactive incremental consent in `connect`
or `rotate` (standalone `cloudflare login` does not request Access scopes).

- The API token needs two permissions: Cloudflare Tunnel Write on the account, and DNS Write on the zones that hold the hostnames. Keep the account permissions in a policy for the whole account, and put DNS in a second policy limited to those zones.
- It is stored in the agent's secret store like any other secret, and set with `kedgr secret set CLOUDFLARE_API_TOKEN -e prod`.
- At a terminal, `secret set` for this token prints a link to Cloudflare's account token form with the permissions filled in: Cloudflare Tunnel Write, and DNS Write unless `dns: false`. The CLI checks before it stores the token that Cloudflare accepts it, that it can read tunnels in the account and, when DNS is on, that it sees the zone of each hostname. The check only reads. It uses the `account_id` of the manifest, or else the account of applied ingress, which the CLI reads from the agent after the value is typed. When there is no such account or the agent cannot name it, the CLI prints a `not checked:` line, asks Cloudflare nothing and stores the value.
- Replacing the API token is `kedgr secret set CLOUDFLARE_API_TOKEN -e prod` again. The agent reads the token from its store on every Cloudflare call and keeps no copy, so the next call uses the new one. The connector runs with the tunnel's own token, not this one; that token is rotated as described under Limits.
- The agent calls Cloudflare itself, so the server needs outbound HTTPS to Cloudflare's API.
- The tunnel's token is fetched from the API, stored as a secret, and passed to the connector in its environment. It is never printed.
- **DNS Write is the larger risk.** A token with it can repoint any record in those zones. To avoid granting it, create one wildcard record that points at the tunnel by hand and set `dns: false`; Kedgr then manages routes only.
- **Operator Cloudflare OAuth sign-in.** `kedgr cloudflare login`, `status`, `accounts`, `zones`, and `logout` run locally on the operator's machine without a project checkout, manifest, `-e`, or agent configuration (`accounts` and `zones` require a saved Cloudflare session). Sign-in uses PKCE S256 with a fixed loopback callback (`http://127.0.0.1:18763/oauth/callback`) and no client secret. Release builds (including release candidates) select the embedded public production client and OS credential store namespace `kedgr-cloudflare-prod-<client-id>`; development builds select the embedded public development client and `kedgr-cloudflare-dev-<client-id>`, with no environment override. Both namespaces are separate from agent tokens. With `KEDGR_TOKEN_STORE=none`, `login` lasts only for that process in memory without a plaintext file fallback. `logout` removes only the local session (`--revoke` also asks Cloudflare to revoke the refresh grant); neither removes environment API tokens. The OAuth session (access and refresh tokens) is stored only on the operator's machine and is sent only to Cloudflare; the authorization code and PKCE verifier go only to Cloudflare's token endpoint; none of them is ever sent to a Kedgr agent or server, written to a manifest, printed, logged, or available to `kedgr mcp`.
- **Managed per-environment Cloudflare credentials.** `kedgr cloudflare connect --context PROJECT/ENV` provisions one least-privilege Cloudflare account API token per environment, scoped strictly to `Cloudflare Tunnel Write` on the exact account, `DNS Write` and `Zone Read` on the exact configured zone IDs when `dns: true`, and both account-wide Access Write groups (`Access: Apps and Policies Write` and `Access: Organizations, Identity Providers, and Groups Write`, via `access.write` and `access-acct.write`) whenever effective Access configuration (`ingress.cloudflare.access` or protected hostnames) or outstanding protected state requires them, even when `dns: false` (never wildcards, never `Account API Tokens Write`, and never `zone-access.write`). Standalone `cloudflare login` never requests Access scopes; when an existing managed credential is gaining Access and the saved session lacks them, interactive `connect` previews the two additions and asks `Update the managed credential? [y/N]` before one-time incremental consent (initial creation and manual migration use their own prompts, an equivalent `connect` returns `noop` without requesting missing scopes, and `rotate` keeps the recorded policy and uses its replacement confirmation prompt before incremental consent). `connect --dry-run` is a browser-free preview that succeeds and reports `missing_scopes` and `additional_consent` (`rotate` has no `--dry-run`); noninteractive mutating runs (`--json`, `CI=true`, redirected output, or nonterminal stdin) that would need authorization never open a browser and refuse with fixed guidance naming the interactive command (`--confirm` supplies target confirmation only and does not suppress browser authorization at an interactive terminal). Before it asks for confirmation to issue an Access-capable token, `connect` or `rotate` reads the Zero Trust organization with the operator's session and stops without creating a token when Cloudflare answers HTTP 404; any other failure of that read leaves the decision to the candidate checks. Before installing or replacing an Access-capable candidate, the CLI runs read-only `AccessInventory` checks and refuses without touching ingress on distinct fixed categories (missing Zero Trust organization on HTTP 404, refused organization/provider reads, refused app/policy reads, or unavailable Access API including invalid or missing team-domain organization data); read checks cannot prove Write rights, so the first real Access write remains authoritative during publication. Credential updates never publish routes. During Access preparation, deployments or applies missing rights retain safe refusal before any tunnel configuration `PUT` or DNS write and direct operators to `kedgr cloudflare connect` to add missing rights (`rotate` keeps the recorded policy); during unprotection or removal, `finishAccess` runs after tunnel and DNS updates, so a refused Access application `DELETE` leaves those rule/DNS changes committed and keeps the application/policy recorded for retry. The token is delivered over the CLI's configured agent transport (HTTPS/TLS or private link) in one authorized `POST secrets` installation request (`action: "install"`) after child-side verification; the agent verifies the candidate and commits secret storage plus revision-checked metadata in `cloudflare_credentials` atomically, then re-verifies through `Store.CloudflareSecret`. Managed secrets are purpose-isolated: ordinary `secret set`, `secret delete`, `secret import`, `secret generate`, and workload secret injection refuse them, and both agent redaction collectors still hide their values.
- **Lifecycle, approvals, and recovery.** `kedgr cloudflare status --context PROJECT/ENV`, `rotate`, `disconnect`, and `use-manual` operate without a checkout. The agent reports `access_outstanding` (omitted when false) for outstanding persisted Access state and `current.access_permissions` (omitted when false) for the active credential's recorded capability; when a manifest is available (linked checkout for `--context`, or manifest directory for `-e`), CLI `status` derives `access_required` from the effective manifest plus `access_outstanding` (printing `Access         required` in text when true and emitting `"access_required": true|false` in JSON, omitting it when no manifest is available). `status` verifies both live account-wide Access Write groups against Cloudflare's permission catalog when OAuth token-management scope is available, and otherwise reports recorded Access capability separately from live agent reads without marking unchecked write permissions verified. `rotate` keeps the recorded policy unchanged (using its replacement confirmation prompt and offering interactive incremental Access consent when rotating an Access-enabled credential from a session without Access scopes), creates and verifies a replacement token, re-reads agent verification on the active replacement before deleting the proven managed previous token, persists a non-secret local deletion receipt synchronously, and acknowledges completion via `finish_retirement`. Both permission reduction (replacing an Access-capable credential with a non-Access policy) and `disconnect` refuse transactionally while protected prepublication intents, owned Access applications, owned Access policies, unfinished token revocations, or incomplete removal work remain (empty public intents alone do not block); to reduce to a non-Access policy, remove both protected `access` references and the effective `ingress.cloudflare.access` block from the manifest and finish cleanup through `ingress apply`, `remove`, or `destroy` until `access_outstanding` is absent in `status --json` (outstanding cleanup independently retains the permissions). `disconnect` also refuses live `ingress`, `routes` (including adopted DNS cleanup), `connector`, `tunnel_token`, and pending environment approvals; a kept tunnel alone does not block and is preserved with its name and ID reported on `GET cloudflare/credential`. Cleanup, policy reduction, rotation, and disconnect never modify or delete unrelated external Access objects, read-only adoptions, the shared OTP provider, or unrelated DNS records (explicit admin `--replace-existing` takeover keeps its own rules above). On protected environments using an agent-marked admin token (`--agent`), first `connect` costs 1 approval (`install`), `connect` replacing a managed credential or `rotate` costs 2 approvals (`install`, `finish_retirement`), and eligible `disconnect` costs 2 approvals (`detach`, `finish_retirement`); ordinary human admin tokens require no held approvals. `--resume` reconciles uncertain creation, orphan cleanup (requiring unique proven ownership and explicit confirmation), interrupted transfers, and rejected/lost acknowledgements without issuing another token `POST`. `--resume --mark-retired <previous-id>` clears an absent `Previous` record across machines after revalidating account absence and explicit confirmation, with zero provider `DELETE`.
- **Restricted-credential tunnel retention, entry-path differences, and managed-to-manual switch.** Because a zone-restricted managed token cannot enumerate records in unrelated zones, `destroy --tunnel` retains the tunnel while it exists. It renames only a tunnel Kedgr recorded creating for this environment, after the existing peer ownership check, to `<working-name>-<first 8 hex of the tunnel ID>-kept-by-kedgr`. Adopted tunnels and legacy records without creation evidence keep their names. Dry runs show the proposed name without writes; rename failure only warns and leaves the record for a later `destroy --tunnel` retry. Plain `destroy` never renames. After a rename, apply creates a fresh tunnel under the working name if free, leaves the renamed tunnel in Cloudflare, and clears the single kept record. The completion path is: (1) review and delete the kept tunnel in Cloudflare when safe, (2) rerun `kedgr destroy --tunnel` while the credential is available so Kedgr observes the absent tunnel and clears the kept record, and (3) run `kedgr cloudflare disconnect` if desired. Managed credential retrieval and zone-restriction safeguards cover `ingress apply` (including `--dry-run` and approval replay), `ingress status`, `deploy` / `remove` / `destroy` (and `destroy --tunnel`) ingress hooks, `doctor`, and the `cloudflare_token` monitor. Entry paths differ by scope: `connect` reads the manifest, handles policy changes, and offers interactive-only incremental Access consent; `rotate` runs without a checkout and preserves the recorded policy (with interactive incremental Access consent when needed); `setup` and interactive `secret set` reuse `connect`'s flow and are suppressed in CI/`--json`/`--dry-run`/nonterminal I/O; `status --context` is read-only without a checkout; `disconnect` never runs ingress apply, destroy, DNS/tunnel deletion, or Access removal; publication paths follow the Access publication boundaries above (pre-barrier permission refusals preserve prior state, post-barrier 403s keep the verified running release and sticky protection/settings/intent without publishing unprotected routes, and Compose handoff start skips publication). `kedgr cloudflare use-manual` replaces a managed credential with an operator-supplied token under the same secret name while ingress stays up, in one authorized `POST secrets` request (`action: "replace_manual"`). The agent refuses a token whose ID or bytes are those of the managed one, verifies the token's status and its tunnel, recorded-zone and (while Access state is outstanding) Access reads, then commits the value, ownership, revision and retirement record in one transaction and reads them back; read checks cannot prove Write rights. The credential is then `pending` retirement and its secret is ordinary: secret commands and workloads may use it. `kedgr cloudflare disconnect --resume` retires the previous managed token with ingress live. The CLI sends the value once, stores no attempt, settles a lost answer through one status read, and never falls back to `secret set`; a held request seals the value, shows a plan without it, and is verified when approved (2 approvals in all: `replace_manual`, `finish_retirement`). Provisioned tokens default to no scheduled expiry, and agents operate independently after `cloudflare logout` with zero OAuth traffic.

### Health

`ingress status` reads session data only while a protected intent exists.
Its top-level `access_session` and `global_session` describe the application
and global sessions; `global_session_shorter` appears only when true.
All three are empty and omitted from JSON with no protected intent.
`access_session` is one value for the whole environment. While an Access
application is recorded, a run changes it only to a session that one of the
applications has. Otherwise it stays as it was, or omitted when there was none.
A route includes `access` and `access_session` only when it has a recorded
Access application; public routes omit both. Text output notes a shorter global
login, which can require another login when opening a different app. Unavailable
Cloudflare data is reported as unavailable, without inventing a duration.

The built-in `ingress_access` doctor and monitor check is critical for a
missing matching application, required policy attachment or connector guard.
A hostname that was never published, with no recorded route and no tunnel rule
that may serve it, is not reported.
Unavailable evidence is unknown; a running operation also makes it unknown,
but a manual lock does not suspend evaluation. While the monitor holds an
unresolved critical `ingress_access` finding, `doctor` reports an unknown
result as critical with the current reason and the last confirmed finding.
The check reads only the Zero Trust organization, each recorded application
and policy by ID, and the tunnel configuration; a 404 for a recorded ID is a
missing object. Persisted intent detects a failed public-to-protected
transition across restart. Successful unprotection through `ingress apply`
clears that expectation. Reconciliation repairs a missing app and updates its
guard audience. The outside check recognizes an expected HTTPS Access
team-domain redirect as protected, without following the redirect or
printing its query.

- The connector's health check runs the connector's own readiness command, so its rolling update is gated like any other image app. Confirm the command against the pinned connector version.
- A second connector can run beside the first, so a connector update starts the new one before it stops the old one.
- `doctor` reports the tunnel's status as Cloudflare sees it. A tunnel that Cloudflare reports as degraded or down raises an alert.
- `doctor` (the `ingress_tunnel` check) and `ingress status` report `unavailable` both when Cloudflare refuses the API token and when Cloudflare cannot be reached. The tunnel's alert check is unknown in both cases, so it never alerts. The `cloudflare_token` check tells them apart: it is critical when the token is refused, and unknown when Cloudflare cannot be reached (see Health checks). Managed credentials keep the ten-minute interval, two-failure threshold, and fourteen-day expiry warning, and report `kedgr cloudflare rotate --context PROJECT/ENV` guidance while manual credentials keep `kedgr secret set` guidance.

### Adopting an existing tunnel

- Set `tunnel` to the existing tunnel's name. `ingress apply --dry-run` then shows what would change; existing routes and records that already match the manifest are adopted as they are.
- Only a remotely managed tunnel can be adopted: one created in the dashboard and run with a token. A tunnel configured by a file on the server has to be migrated in Cloudflare first.
- A connector started by hand keeps working next to Kedgr's. Remove it once `ingress status` shows at least one running replica of Kedgr's connector, `running` equal to `desired` and no problem about replicas that could not be checked, so traffic never drops.

### Limits

Kedgr's tests have not verified real Cloudflare email delivery, allowed-address
admission, unlisted-address rejection, session expiry or connector rejection
without a suitable Access token, including after application deletion. The
owner must verify these against real Cloudflare and the intended connector
image. The fake covers the control plane; `test/fakecloudflared` does not proxy
requests or validate JWTs. The configured guard is intended to keep connector
enforcement in place after an Access app is deleted; fake tests cannot prove
that runtime enforcement.

- Cloudflare's standard certificate covers one level of subdomain, such as `api.example.com`. A deeper name such as `api.dev.example.com` needs an advanced certificate, which Kedgr does not order.
- Rotating the tunnel's token is done in Cloudflare's dashboard, followed by `ingress apply` to pick up the new one.
- Cloudflare is the only provider in v1.

## Deploy lifecycle

An image deploy verifies the new version before recording the switch. A failure before that point attempts to restore the previous version. If ownership or cleanup cannot be confirmed, the operation needs recovery and retains the lock. Compose deploys follow the separate flow below.

### Image app deploy

1. **Lock.** Take the environment's deploy lock. If someone holds it, stop and report who and why.
2. **Check.** Validate the manifest, check placement against the live cluster and confirm existing data does not move (see [Placement rules and live check](#placement-rules-and-live-check)), confirm every named secret has a value, create any missing named volumes on remote target servers with Kedgr's labels before mounting them, and pull the image by the request's digest on every registered server that may run a task or one-off, recording each acquisition under that server's Swarm node ID. An ordinary unprotected request may still carry a tag for the agent to resolve. A protected request must already name a digest.
3. **Pre-deploy hooks.** Run them in order. A failure stops the deploy with nothing changed.
4. **Start new.** Start the new version beside the old one, or after the old one has stopped for a role that mounts a read-write volume (see "Stop first for a volume" below). Each role starts with its own `deploy_timeout`. A new high count of healthy candidate replica slots renews the window. Full coverage starts the five-second hold. Lost coverage, an unreadable observation that prevents confirming coverage, or a newly observed failed start resets the hold. Docker's health-check `start_period` controls when failed probes count toward the container's unhealthy status. Clean exits count as failed starts in every rollout, including during the hold. On an update of a role with a Docker health check that replaces running tasks, Swarm pauses at the first failed start so that any unreached slots keep their old replicas. The failed slot keeps its old replica too when the role starts first; with stop-first that replica has already stopped. A slot already updated before a later slot failed runs the new version until restored, and if an unhealthy new container of a start-first role exits with code 0, Swarm can still stop that slot's old replica. Kedgr continues the update once Swarm's next attempt in that slot is healthy (see "Start attempts" below). Every rollout ends the wait when failed starts reach `start_attempts` (3 by default).
5. **Switch and drain.** Swarm switches traffic and gives the old version a stop signal and `drain_timeout` to finish requests in flight. After Kedgr confirms candidate health, Swarm update completion, old-task drain, and the verified write share a separate `drain_timeout` plus 15 seconds. A task that Swarm rejects while its container runs, because its server stopped meeting a placement constraint, counts as running until its own grace period plus 5 seconds has passed since the rejection. That holds for every drain check, including after `restart`, `scale` and a restore. The next role gets a full startup window. After the last role is verified, the agent checks the live services, health and drain again and records the switch within a fresh `deploy_timeout` plus 15 seconds.
6. **Publish.** With managed ingress, update the app's routes and DNS records to match its `hostnames`. A failure is reported and the command exits non-zero, but the new version stays running. Before managed ingress is applied, the deploy skips publishing and prints a warning. See [Managed ingress with Cloudflare Tunnel](#managed-ingress-with-cloudflare-tunnel).
7. **Post-deploy hooks.** Run them in order. A failure is reported but does not undo the deploy.
8. **Reachability.** For each role with a `port`, open a TCP connection to `<service>:<port>` from the overlay helper, and for each hostname that the publish step served, make HTTPS requests to it from the agent (see "Reachability checks" below). A check that fails only warns.
9. **Record and tidy.** Write the deploy record, trim release and operation history, and release the lock. `prune` removes eligible images and stopped hooks.

If the rollout or a final inspection, health or drain check fails before the barrier, the agent attempts to restore the previous digest or remove services created by a first deploy. A restore that replaces tasks sends the previous spec of the service with the failure action `continue` where that spec has `pause`, so one failed start of the previous version does not leave other replicas on the new version. A `rollback` or a missing update configuration stays as it is. A service that got `continue` keeps it until the next deploy sends the release's own spec, or until a `restart` that pauses writes `pause` again. A restore that only changes the replica count back sends the previous spec as it was. The agent records a confirmed cleanup as failed or rolled back; unconfirmed ownership or cleanup leaves `recovery_required` and the lock held. Whether anyone is told depends on `alerts.deploys` (see Alerts): by default a failed deploy sends one message on every alert channel.

### When a deploy fails

A new version can fail to start for reasons only its own output explains: a missing setting, a migration that did not apply, a health check that never passed. With uptime health, Swarm can stop the previous task when the replacement starts, before the uptime threshold passes. When an update fails and Kedgr reports `rolled_back`, it has restored the previous release and verified its workers. A service that never got the update was not changed, so Kedgr does not check its workers again. Kedgr keeps the evidence before cleaning up, so the cause can still be found after it replaces a task or removes a service created by the deploy.

- **What is kept.** Before a failed rollout is rolled back or removed, the agent reads, for every role in the deploy, the newest tasks of the new version (at most five per role), including failed, rejected and shut-down ones. It skips tasks that are already ready. Per task it keeps the Swarm state and error, the exit code, whether the container was killed for lack of memory, the health state and the last five health-check results, and the last 200 lines (at most 64 KiB) of its output with standard output and error interleaved. A failed pre-deploy or post-deploy command, a migration step, or one that ran past its time limit leaves the same for its container: exit code, error and the last lines of output. A piece that cannot be read is marked in that entry, and the rest is kept. Together the evidence of one deploy is limited to 1 MiB; the oldest logs are dropped first and marked truncated.
- **A public reason.** The operation also records one line saying what happened, such as `role web: task exited with code 1 (gave up after 3 failed starts)`, `role web: container never became healthy (last check: exit 1)`, `pre-deploy command 1 exited with code 3` or `migration apply exited with code 2 (after 3 attempts)`. It carries no output of the app, so it is safe in history and in the event stream. `kedgr history` and the operation record show it; the deploy, rollback and ingress apply commands print it when they fail.
- **Step and legacy reasons.** Every failed controller outcome has a reason. When no richer public cause is available, it names the failed step, such as `deploy failed before the rollout: image inspection`. For an older failed row without a public reason, the operation endpoint and history project its public error category, or `operation failed` if the category is unavailable or private. They do not infer a step for an old row. History text and JSON carry the same reason.
- **Redaction and storage.** Every managed secret value is replaced by `[redacted]` in the output and health-check results before they are stored. The evidence is encrypted in the state file like the other private records. The evidence of the newest 50 operations that have any is kept; older evidence is deleted. Containers of finished migration steps and of commands that timed out stay until `kedgr prune` removes them, which is safe because the evidence already holds their output.
- When `docker compose up` fails on the agent's server, its diagnostic keeps the newest 200 lines of stderr, up to 64 KiB, with managed secrets, filled sensitive templates and bearer tokens for the environment redacted. When it fails on another server, the stored diagnostic is the fixed text `logs unavailable` (with `up`'s exit status when it exited non-zero), because Compose there can read host files the agent never sees and cannot redact.
- **Reading it.** `kedgr diagnostics <operation id> -e <env>` prints the reason and any evidence for a person, and `--json` prints them for an agent; the id is in the output of the failed command and in `kedgr history`. The API serves it at `GET /v1/projects/<project>/environments/<env>/operations/<id>/diagnostics`. It needs the `deploy` scope, not `read`: application output can hold personal data that a read-only token should not see. A failed operation without evidence answers HTTP 200 with `operation_id`, its public `reason` (including the legacy fallback above), and `diagnostics: []`; the CLI exits `0`. An unknown operation, or a successful operation without evidence, answers HTTP 404 and the CLI exits `1`.
- **After journal expiry.** The operation ID still returns a compact terminal status and matches idempotent retries. Audit attribution and decisions survive. Detailed events, service specs and command output can expire. Diagnostics keep their own window, and an approved `exec` or `run` keeps its output receipt while the approval result is available.
- **By request id.** `GET /v1/projects/<project>/environments/<env>/requests/<request id>` (`deploy`) answers the operation that the calling token admitted under that request id, in the same form as `operations/<id>`, before and after journal expiry. A request id is 1 to 128 letters, digits, `.`, `_` or `-`, and starts with a letter or digit; any other answers 400 `invalid request id`. An unknown id, or one that another token admitted, answers 404 `operation not found`. The read changes nothing, so an agent token's request is answered at once on a protected environment, not held for approval.

### Deploy lock

- One lock per environment, taken automatically for the length of a deploy.
- `kedgr lock acquire -e prod -m "reason"` freezes deploys until someone releases it. It holds back `kedgr apply` too.
- The lock records its holder, message and age. `kedgr lock status` shows them.
- A `kedgr run` holds it too, for as long as its command runs (at most its `--timeout`), because the command runs in a container of the applied release and a deploy must not replace that release under it.
- An interactive session (`exec -i`, `run -i`) does not take it and is not journaled: it can last an hour, and it must not block a deploy.
- An operation never waits for the lock: one that finds it held is refused at once, so there is nothing to cancel in that wait.
- **A deploy of every app holds one lock as a run lease.** Its first admission (`POST deploys?run=N`, N the number of apps) takes the lock and answers with `lease`, the id of the run's first operation; each next app is admitted with `?lease=<id>`. Between two apps the lease is idle: it ends 60 seconds after the run's last operation reached its terminal write, when no new app starts, so a CLI that dies frees the lock by itself. An operation that ends `recovery_required` keeps the lock until `recovery resolve`. A run whose lease has ended is refused with `410 lease_lost` (`the deploy run no longer holds the deploy lock`), and the CLI stops the run. At its end the CLI ends the lease with `POST lock/release {"lease":"<id>"}`, which only the run's own token can do; if that fails it says `the deploy lock of this run could not be released; check it with kedgr lock status`. A plain `lock release` ends a manual lock, and with an `admin` token also an idle run lease. `GET lock` adds `"run": {"apps": N, "done": M}` for a run, and `kedgr lock status` prints it as `run: deploy of N apps, M done`. A dry run takes no lock. An older agent ignores the query, answers with no `lease`, and the CLI then locks each app on its own.

### Cancelling an operation

`kedgr cancel <operation id> -e <env>` stops a running operation while it can still be undone cleanly, and refuses once it cannot. The agent decides by the operation's **point of no return**.

**One point of no return per operation, recorded with it.** An operation records its point of no return in the state, in the same transaction as the step that crosses it (the `no_return` column of the operation holds the reason a cancel is refused from then on, and is empty before). Before it, a cancel wins. After it, a cancel is refused with that reason. A cancel and the crossing of the point are decided under one lock of the operation inside the agent, so exactly one of them comes first: an operation that crossed is never ended as cancelled, and a cancel that was accepted is never followed by the crossing.

| Where a deploy or rollback is | Cancel |
| --- | --- |
| Checking, pulling the image | Accepted. Nothing was changed. The deploy ends `failed`. |
| Running a pre-deploy command (a `run` step or a `backup` step) | Accepted. The command's container is stopped, then the deploy ends `failed`. |
| Running a migration (its `version` and `apply` commands, and the `version` that follows) | Refused: `a migration is running`. The schema may be half changed. The refusal lasts for as long as the migration runs. It is not a point of no return: once the migration is over, a cancel is accepted again. |
| Waiting for the new version to become healthy, and the checks that follow it | Accepted. The previous version is restored as for a failed rollout. The deploy ends `rolled_back` when a service of the app was updated, and `failed` when the deploy only created services. A migration that already ran stays applied, as it does for a failed rollout, and its schema states stay recorded. |
| Connector mode replacement, from the removal intent recorded before deleting the old service | Refused: `the connector is being replaced`. The removal cannot be undone by restoring the old service. |
| After the new version is verified (the point of no return, recorded with the barrier step that records the release), while it publishes routes and runs post-deploy commands | Refused: `the deploy already switched traffic`. The deploy is done in every way that matters. |

Other kinds:

- **Compose deploy.** The point of no return is the first change to the project, the step that journals the Compose file just before its files replace the project's. Before it a deploy only checks, and a cancel is accepted. After it, `compose up` runs, Compose has no compensation, and a cancel is refused with `the Compose project is being changed`.
- **Rollback of a schema** (`rollback --revert-schema`) is a migration from start to end: refused with `a schema revert is running`.
- **`run`.** It has no point of no return. A cancel stops the command's container, as at a time limit: the output so far is recorded and the container is removed. The operation ends `failed` with `operation cancelled`. A run can be cancelled until it ends.
- **`restore`, `remove`, `destroy`, `exec`, `restart`, `scale`, `prune`, `ingress apply`** cannot be cancelled: the answer is `a restore cannot be cancelled` and so on.
- An operation that has ended, or that has begun to end, is refused with `the operation already ended: <state>` or `the operation is ending`.

**What a cancel does.** The agent answers at once; the operation then stops where it is, takes back what it changed, and ends as `failed` or `rolled_back` with the error `operation cancelled` and the reason `cancelled by <token name>` (for a request that a person approved, `cancelled by <agent token> (approved by <person>)`). The lock is released as for any ending, and the operation is alerted and reported to telemetry as a failure, with that reason. An operation in `recovery_required` is not a running one: it is resolved with `recovery resolve`.

**The request.** `POST /v1/projects/<project>/environments/<env>/operations/<id>/cancel` with `{"dry_run": false}` (an empty body is a cancel). The scope is `deploy`. A cancel answers `200` with `{"operation_id", "kind", "app", "accepted": true}`; a refusal is `409` with the code `cancel_refused` and the reason; an unknown operation is `404`. With `"dry_run": true` it answers `200` and changes nothing, with `accepted` true or false and the `reason` when it is false. `kedgr cancel <id> -e <env>` prints this, then waits for the operation to end and prints its state and reason; `--dry-run` prints whether the cancel would be accepted and exits 1 when it would not; `--json` prints the answer and does not wait. Every cancel that is not a dry run is audited as `cancel:<operation id>`, with the outcome `accepted` or `refused`.

**Agent tokens.** On a protected environment an AI agent's cancel is held like any other change. Its plan is the dry run above, so the person who reviews it sees whether it would be accepted. The approval of the hold carries the cancel out as the agent, and the summary reads `cancel <operation id>`.

**Job runs.** A run of a job is not an operation. A job has at most one run at a time, so `kedgr job cancel <name> -e <env>` (`POST /v1/projects/<project>/environments/<env>/jobs/<name>/cancel`, scope `deploy`, audited as `job_cancel:<name>`) names it. The container of an image app's job is stopped as at its time limit and removed; the run is recorded as `failed` with the detail `cancelled by <token name>`, and the last lines of its output are kept for `kedgr job logs`. The command of a Compose app's job runs as an exec, which Docker cannot stop: the cancel ends the wait and records the run, and the command may go on, as it may after a time limit. The recorded run has then ended, so a second `job cancel` answers `409` with `job is not running`; but until Docker says the surviving command has ended, it still blocks a new run, and `job run` answers `409` with `job is already running` (see Scheduled container commands). A job that is not running answers `409` with `job is not running`; one that ended on its own before the cancel took effect keeps the result it had. `job cancel` applies to jobs only: the command of a command backup, and the command that `restore --exec` feeds, are not job runs and are not stopped by it, and a restore is an operation that cannot be cancelled. A held `job cancel` has a description plan: `{"action":"job cancel","target":"<name>"}`.

### Hooks

Hooks are declared per app as `pre_deploy` and `post_deploy` lists. Two step types exist in v1.

| Step | What it does | Typical use |
| --- | --- | --- |
| `backup: <name>` | Runs the named volume backup, including its preparation job if set, and waits for it. The name is a key of `backups` | Archiving a fresh database dump before a deploy |
| `run: <command>` | Runs the command in a container of the new image, with the app's environment. Runs once unless `retries` is set | A one-off task before traffic switches |

A `run` hook takes two optional settings.

| Setting | Meaning | Default |
| --- | --- | --- |
| `timeout` | Time limit of each attempt, from `1s` to `24h` | `5m` |
| `retries` | How many more times the command runs after it exits non-zero, from 0 to 5 | `0` |

```yaml
    hooks:
      pre_deploy:
        - run: [bin/warm-cache]
          timeout: 2m
          retries: 2
```

- **Retries are off by default, and a command should only be retried when it is safe to run again.** A command that failed halfway may have changed something. Set `retries` only for a command that is idempotent, such as one that checks a dependency or warms a cache.
- Each attempt runs in its own container, five seconds after the previous one ended. The deploy keeps the output of the last attempt, and the failure reason says how many attempts ran, such as `pre-deploy command 1 exited with code 3 (after 3 attempts)`.
- **A command that runs past its `timeout` is never retried.** It may still be running, so starting it again could run it twice. The deploy stops and the operation needs recovery, as it always did for a timed-out command.
- `backup:` steps take neither setting.
- **A backup step runs in order with the `run` steps** of its list, and runs the backup through the same code as `backup run`, with the trigger `hook`. The manifest being deployed supplies the backup, its destination and its volume, and the backup's `before` job runs first as for any run. A `backup` that no `backups` key names is refused when the manifest is read.
- **A failed `pre_deploy` backup stops the deploy before the migration block.** Nothing after it in the list runs, the migration's version and apply commands do not run, and the old version keeps serving. The operation fails with `pre-deploy backup failed`, and its reason names the backup and the step that failed, such as `pre-deploy backup main-db failed: upload failed`. `kedgr diagnostics <operation>` (a `deploy` token) shows a diagnostic of kind `backup` with the run's own detail, such as `upload failed: access denied`, and no logs.
- **A failed `post_deploy` backup** is reported like a failed post-deploy command: the new version stays, and the operation fails with `post-deploy backup failed` and the same kind of reason.
- A backup whose app has no applied release has no volume to read yet, as on the first deploy of an app. The step is skipped, and the operation's events say so.
- A backup that cannot start, such as one of the same volume that is running, fails the step with its reason.

### Database migrations

Migrations run as their own deploy step, not at application startup, and the schema is never rolled back automatically when a deploy fails.

An app that applies migrations when it starts can leave the schema ahead of the running code after a failed deploy, with no defined way back.

**The rule that makes a failed deploy safe.** Every migration must work with the previous version of the app. A rolling deploy already runs the old and new versions against the same database for a short time, so this is required anyway. With it, a failed deploy needs no schema rollback: the old version keeps running on the new schema.

- Add columns and tables in one release; remove or rename them in a later one.
- A change that cannot be made compatible is split across two deploys.

**A generic contract.** Kedgr does not know which migration tool an app uses. An app declares three commands, and Kedgr runs each in a one-off container with the app's environment.

| Command | Contract | Runs from |
| --- | --- | --- |
| `version` | Prints one line that identifies the current schema state, such as the name of the last applied migration. Kedgr stores it and never interprets it. | The new image |
| `apply` | Brings the schema to the latest state the image knows. | The new image |
| `revert` | Brings the schema back to a given state, passed as `{target}`. | The image being rolled back from |

```yaml
    migrations:
      version: [<command>]
      apply: [<command>]
      revert: [<command>, "{target}"]
      timeout: 5m
      retries: 0
```

`timeout` limits every migration command (`version`, `apply` and `revert`), each attempt on its own, from `1s` to `24h`; it defaults to `5m`. `retries`, from 0 to 5 and `0` by default, runs a failed `apply` again.

**Retrying `apply` is only safe for an idempotent command.** A migration that failed halfway may have applied part of its changes, and running it again from the middle can fail or change the schema twice. Kedgr cannot know whether yours handles that, so `retries` is off. Turn it on for a migration tool that records each step in its own transaction and skips what it has applied, or for a failure that comes from outside the migration, such as a database that was still starting.

- `version` and `revert` are never retried.
- A migration command that runs past `timeout` is never retried, because it may still be running. The deploy stops with the outcome uncertain, and recovery stops the container.
- Each attempt of `apply` runs in its own container, five seconds after the previous one ended. The state after is recorded once, after the last attempt.

**How a deploy applies migrations.** The block runs after the pre-deploy hooks and before the new version starts.

1. The pre-deploy hooks have already run, including a `backup:` step if one is declared.
2. Kedgr runs `version` and stores the result in the deploy record as the state before.
3. Kedgr runs `apply`, once unless `retries` is set.
4. Kedgr runs `version` again and stores the state after. One deploy can apply several migrations; the two recorded states mark exactly where it started and ended.
5. If `apply` fails, the deploy stops and the old version keeps running. The state after is still recorded, because a failed `apply` may have applied some of its migrations.
6. If it succeeds but the new version fails its health check, the image rolls back and the schema stays where it is.

A deploy, a rollback and a schema revert report a step as each command container starts, such as `running schema version command` or `running pre-deploy command 2`. The container of a `version` command is removed once the operation keeps its version, or the log of its failure. One that timed out is removed by recovery, which the running agent retries, after it has stopped it. The containers of hooks, `apply` and `revert` stay until `prune`. So does that of a `version` command that exits 0 without printing a valid version, so that `docker logs` shows what it printed. So does one whose log the operation does not keep: it could not be read or stored, the agent stopped during the command, or it failed after a failed `apply` or `revert`.

**Reverting the schema on purpose.** `kedgr rollback <app> --revert-schema` runs `revert` with `{target}` set to the state recorded before the failed deploy. Every migration that deploy applied is undone, and nothing else.

- It runs from the newer image, because that image holds the revert code for the migrations it added.
- With `--to <release id>` (the `id` column of `kedgr history`), the target is the state recorded after that release's deploy.
- It takes an `admin` token and is never automatic, because reverting a migration can delete data.
- An app that declares no `revert` command cannot use it.

**Last resort.** Restore the pre-deploy backup to a new volume, then use the app's restore procedure. For a PostgreSQL dump, load it into a scratch database first. Recovery starts from the backup's capture time.

**What the app must provide.** The three commands must be runnable from the app's image. An app that migrates at startup stops doing so once Kedgr runs the migration step.

### Timing settings

| Setting | Meaning | Docker's default | Kedgr default |
| --- | --- | --- | --- |
| `deploy_timeout` | Maximum wait for a new high count of healthy candidate slots. Verification starts a fresh window for the next role. | No overall limit; bounded by the health check | 120s |
| `drain_timeout` | Swarm stop grace period. From health confirmation, this duration plus 15 seconds bounds native update completion and old-task drain. | 10s | 30s |
| `start_attempts` | How many failed task starts a rollout takes before it gives up, from 1 to 10 | Unlimited restarts | 3 |
| `verify` | Whether the deploy checks at its end that each role's port and hostnames answer (see "Reachability checks") | None | true |

Docker uses each command check's `start_period` to decide when failures begin to count. For uptime roles, Kedgr polls again when a running task can reach its threshold.

Each role's first `deploy_timeout` window starts before Kedgr records the intent and includes service mutation and receipt inspection. Only an increase in the highest observed count of distinct healthy candidate slots renews the window. Full coverage starts the five-second hold. Confirmation must begin at or after the end of the hold and finish by the last startup cutoff plus five seconds and 15 seconds of grace. A reset returns the role to the last startup cutoff. A created role records its verification by the confirmation deadline. An updated role gets a fresh `drain_timeout` plus 15 seconds from confirmation for native update completion, old-task drain, and the verified write. The next role gets its own full startup window after that write. The final inspection, health and drain checks and the switch record share a fresh `deploy_timeout` plus 15 seconds beginning after the last role is verified.

With a 60-second window, four candidate replicas first observed healthy at 40, 80, 120, and 160 seconds can finish the hold and confirm at 165 seconds. If the fourth replica never becomes healthy, the wait expires at 180 seconds, one window after the third observation, and Kedgr attempts to restore the previous release.

**Start attempts.** Swarm restarts a task that exits or is killed as unhealthy. During every rollout Kedgr counts distinct `failed`, `rejected` and clean-exit (`complete`) candidate tasks, including those observed during the five-second hold. On an update of a role with a Docker health check that replaces running tasks, Swarm pauses at the first failed start so that any unreached slots keep their old replicas, and so does the failed slot of a start-first role (a slot whose new replica already became healthy runs the new version until restored; exception for start-first: a new container that exits with code 0 when Docker stops it as unhealthy is reported as started for a moment, so Swarm can stop that slot's old replica until the restored version is healthy, measured in about one failed release in five on Docker Engine 29.7). Swarm tries the failed slot again 5 seconds later while the update stays paused. When every new task that runs is healthy and each failed slot has one, Kedgr sends the same service spec again at the version it judged, which makes Swarm continue without replacing the healthy new tasks. If nothing is left to replace, Swarm reports no update status, and equal current and previous specs show that the update is complete. A `restart` that sends `pause` (see the "On a failed update" row under "Service defaults") continues in the same way, but `start_attempts` does not limit it. It waits until its time is over, which is 2 minutes plus one `deploy_timeout` for each replica. It then ends as `recovery_required`, and the agent sends the previous spec again within about 10 seconds. Swarm keeps each old replica that still runs, because it matches that spec. A restore and a scale never continue a paused update.

In every rollout, a newly observed failed start below the limit resets the hold, reaching `start_attempts` ends the wait immediately, and a version that fails twice and starts on the third try can pass with the default of 3 after a full healthy hold. When the limit is reached, Kedgr captures diagnostics, attempts to restore the old version or remove a service the deploy created, and reports a reason such as `role web: task exited with code 1 (gave up after 3 failed starts)`. Set `start_attempts: 1` to end at the first failed start. Failed starts are counted for each Swarm service of a role, and neither a failed start nor a continued update renews the progress window, so a stalled role that stays below its limit fails when that window expires. With a slow health check that can come before the last attempt.

**Reachability checks.** A role can meet its health requirement while remaining unreachable from elsewhere: the app listens on `127.0.0.1`, `port` is not the port it listens on, or the hostname does not lead to it. After the post-deploy hooks of a successful deploy or rollback, and for each role with a `port` that has at least one replica, the agent makes two checks. Neither changes the operation's outcome, and `deploy.verify: false` turns both off. It does not turn off readiness, below.

- *Network.* The overlay helper opens a TCP connection to `<service>:<port>` within 3 seconds. The result is the event line `role web: port 8080 answers on the network`, or `role web: healthy, but port 8080 does not answer on the network; is the app listening on 127.0.0.1?`. When the helper cannot run, the line is `role web: port 8080 could not be checked on the network (<reason>)`. An agent with no Reacher (no state, no monitoring) makes no network check and prints no line. The helper is started for the check when no service probe needs it, kept for five minutes after the last check, and removed by the monitor after that.
- *Outside.* Only when the deploy published routes. For each hostname of the role the agent makes up to four HTTPS GET requests to `/`, five seconds apart, each limited to 5 seconds, redirects not followed, and stops at the first status below 500. The line is `role web: https://<hostname> answers with status <n> from outside`, with `; the route or the app is not ready` appended when the last status was 5xx, or `role web: nothing answers at https://<hostname> from outside; DNS or the route may still be settling` when nothing answered.

**Readiness.** A role can opt in to `readiness` with `path` (required), `status` (default 200) and `timeout`. It needs `port` and an image app. `config validate` refuses a path that does not start with `/` or uses other than URL characters (the overlay helper's own grammar), a status outside 100–599, and a timeout below 1s or above `deploy_timeout`. The effective timeout is the explicit one, or else the shorter of 30s and `deploy_timeout`. Validation, the plan and the deploy use that one value.

After the final verification of the rollout and before the barrier, the agent checks each role that sets readiness and has at least one replica, in rollout order. The overlay helper sends `GET <path>` to `<service>:<port>`, each attempt limited to 3 seconds and followed by a one-second pause when it fails, redirects not followed. It stops when the role answers `status`, when the timeout passes, or at the deploy deadline, whichever comes first. A result that arrives after the timeout never counts as ready. A ready role adds the event line `role <r>: ready: GET <path> answered <status> on the network`.

A role that is not ready takes the rollout back as a failed final verification does. No barrier and no release are recorded. An update ends `rolled_back` and a create `failed`, with the error `rollout failed and was cleaned up` and one of three reasons:

- `role <r>: not ready: HTTP <got>, want <status>`.
- `role <r>: not ready: port <port> did not answer HTTP`.
- `role <r>: readiness could not be checked on the network`. This is also the reason when the helper cannot run, or the agent has no Reacher.

Readiness records no intent, so a crash during it is compensated like any crash before the barrier. `deploy.verify: false` does not turn it off. The plan carries the note `role <r>: readiness GET <path> wants <status> within <timeout>`, built from the manifest alone, and the release diff shows `readiness.path`, `readiness.status` and `readiness.timeout`.

Each line is one operation event of kind `verify` with the data `role`, `check` (`network`, `outside`, `readiness` or `ingress`), `status` (`ok`, `warn` or `unknown`) and `step`, the line. The CLI prints `step`, `--json` adds the events to its document as `checks`, and the MCP command result lists them as `checks`.

**Stop first for a volume.** A role that mounts a named volume read-write is updated stop-first by default: each old replica stops before its replacement starts. With one replica, two versions therefore never write the same files at once. With several replicas that share the volume, a new replica writes beside the old ones that are not replaced yet. While a slot is replaced, the role runs one replica short, and a role with one replica is down. A failed start makes that time longer: with a Docker health check, Swarm pauses and tries the same slot again, and the other slots stay as they are until that slot is healthy or the release ends at `start_attempts` or `deploy_timeout` and the previous version is restored. Such a role also sets `UpdateConfig.Delay` to 1 second, because without a delay Swarm can stop the next old replica before it handles the failure. This adds 1 second per replica to a normal release. With `health.uptime`, Swarm does not pause, so a failing release can stop every old replica before the restore. A failed rollout ends with a reason that names the update order, such as `role web: container never became healthy (last check: exit 1); role web used stop-first updates, so capacity may have been reduced`. A read-only mount (`:ro`) does not change the default. `deploy.order` sets `start-first` or `stop-first` for every role of the app. The plan, and the dry run, list each stop-first role with its reason: `role web: stop-first, because it mounts volume uploads`, or `role web: stop-first, set by deploy.order`. A role that starts first gets no line.

The limit applies to a rollout only. Once a version is serving, Swarm keeps restarting a task that crashes, without limit, so a service that dies at 3 in the morning comes back by itself.

Hook and migration time limits and retries are set with the hooks and migrations; see Hooks and Database migrations.

### Service defaults

An image app that sets nothing else runs with these Swarm settings.

| Setting | Kedgr default |
| --- | --- |
| Update order | Start the new version first |
| Update parallelism | 1 at a time |
| On a failed update | Service `UpdateConfig.FailureAction`: `pause` for roles with a Docker health check (including first deploys and updates from 0 replicas), and `continue` for uptime roles. A stop-first role that pauses also gets `UpdateConfig.Delay` 1 second. `kedgr restart` of a role with a Docker health check does the same when the service has the update settings a Kedgr deploy writes: one task at a time (`Parallelism` 1), no `MaxFailureRatio`, and no `Delay` except Kedgr's own 1 second. An adopted service can have its own settings: more than one task at a time, its own delay or a failure ratio. Its restart writes `continue` and changes no other update setting, so Swarm goes on after a failed start until the next deploy of the app writes Kedgr's settings. A restart of an uptime role also writes `continue` into an update configuration the service has, and a restore that replaces tasks writes it in place of `pause`. A service without an update configuration, which an adopted one can be, keeps Swarm's default: it pauses. Kedgr does not continue that pause, so the first failed start ends a `restart` as `recovery_required`, and Kedgr then restores the previous spec. On an update that sends `pause` and replaces running tasks, Swarm pauses at a failed start so that any unreached slots keep their old replicas, and so does the failed slot of a start-first role (slots already updated run the new version until restored; an unhealthy exit-0 container can still lose its slot's old replica), and Kedgr continues it once a new attempt is healthy. After `start_attempts` (3) failed starts in a deploy, Kedgr captures diagnostics and restores or removes the service. A `restart` has no such limit (see "Start attempts") |
| Rollback order and parallelism | Start first, 1 at a time |
| Restart policy | Restart on any exit, after 5 seconds, without limit; set explicitly on every service |
| Placement | No constraints |
| Replicas | 1 |
| Resource limits | None unless set per role |
| Log rotation | `max-size` 10m and `max-file` 3 when the daemon's default log driver is `json-file` or `local` and the role sets no `logging`; see [Logs](#logs) |
| Stop grace period | `drain_timeout`, 30 seconds |

**The spec is a function of the release.** The Swarm spec of a role comes from the manifest, the image digest and the secret values, and from nothing else. A first deploy creates the service with it, and every later deploy updates the service with the same spec, so a service that was updated in place, one that was recreated and one that a rebuilt server creates are the same service. A deploy reads the live service only for its ID and version, to check that it is the service the role is bound to, and to restore it if the rollout fails. A setting that someone changed on the live service by hand, such as `docker service update --user`, is gone after the next deploy. `restart` and `scale` are not deploys: they change the live service in place and keep everything else in it, apart from the failure action and the delay in the "On a failed update" row above. A `scale` changes only the replica count and Kedgr's labels on the service, never the task template or the update configuration, so running tasks stay in place. It knows the service's own tasks by the `kedgr.operation` label of the task template or, on an adopted service before its first deploy or restart, by the adoption record, the adopted image and the task template; without either it is refused before writing. Containers without Kedgr's labels stay without them until a deploy or a restart. A `scale` to one or more replicas needs one of four things: an uptime rule that applies to the live service (the applied release sets `health.uptime` and the task template's health check is `["NONE"]`), valid `kedgr.project` and `kedgr.environment` labels in the task template, a health check in the task template, or a cluster of one server. Otherwise it is refused before writing with `Kedgr cannot read the health of this service's containers on other servers until they carry its labels; run kedgr restart first, which replaces them, or deploy the app if the role is stopped`, because `kedgr node` does not show containers without those labels, and a health check that only the image has is not in Swarm's task. A `scale` completes on manager-observed convergence (one task listing with the requested healthy replicas of the current task template and no surplus; a removed task on a lost or removed server counts as ended once Swarm marks it `orphaned`), and is refused before writing when the service's last update or rollback is paused (`the service's last update is paused; deploy or restart the app before scaling` or `the service's last rollback is paused; deploy or restart the app before scaling`). A `restart` or `scale` that ends before Docker is asked to update the service ends as `failed` and releases the lock, with nothing to recover; a unit of the role that was already restarted stays restarted. The dry run of a `scale` gives the same paused refusal, and names an update or rollback still in progress, which the `scale` waits for, in the plan's `notes`. A plan held for approval leaves that note out, because the approval compares the plan and the update ends by itself.

- Thirty seconds gives a web framework's graceful shutdown its full time to finish requests. Docker alone would stop the container after 10.
- With no memory limit, a leak in one app can starve a database on the same server. Set a limit per role once real usage is known.

### Rollback

`kedgr rollback <app> -e <env>` redeploys the previous digest with its saved manifest. `--to <release id>` selects an ID from `kedgr history`. With `retain: 1`, there is no previous release for an ordinary rollback. A requested or previous release that expired from the app's history is refused with `rollback release is outside retained history; choose a release from kedgr history`. The applied release and workload stay in place on refusal. Secrets stay at their current values. A successful rollback restores the app's roles, hooks, jobs, backups and service probes. Environment settings such as alerts, peers and other probes keep their current values. Stored releases are exempt from the two offline data-placement rules (*data names one server* and *one volume, one server*), so a rollback or schema revert can still read a release saved before placement existed. In a cluster of two or more servers, however, the live placement check still refuses rolling back a data-bearing app whose stored release names no server (`app <app> has data and must name its server in a cluster of several servers`).

### Applying environment settings

`kedgr apply -e <env>` applies the environment scope of the manifest in `--manifest-dir` without deploying an app: it is how a probe, a peer, the alert chat, a destination or the telemetry endpoint changes with no release (see Two scopes of the manifest). It is synchronous and starts no operation, like `lock acquire`.

- It validates the manifest as a deploy does, including `min_version` and the rule of one project per environment, and applies the local-changes rule of a protected environment.
- It is refused with `409` while the deploy lock is held, by an operation or by `lock acquire`. The write and the audit row `apply` happen in one transaction.
- It needs the `deploy` scope. An agent token on a protected environment is held for approval like any change, with the summary `apply the environment settings`, and the plan is the dry run.
- `--dry-run` prints what would change and writes nothing. The plan and the answer list one line per change, such as `alerts: changed`, `probes: + api-up`, `destinations: ~ offsite`, `registries: - ghcr.io` and `network: a -> b`; a secret appears by name only. With nothing to change the command prints `no changes`. `--json` prints `{"changes": [...]}`. The API is `POST /v1/projects/<project>/environments/<env>/apply` with `{manifest, commit, modified, dry_run}`.
- The apps, and the jobs, backups and service probes of the manifest, are not applied: they come with the deploy of their app.

### Retain and prune

- The agent keeps the newest `deploy.retain` release IDs per app (default 5) and the applied release if it falls outside that window. Multiple releases of the same digest count separately. A removed app keeps bounded release history and protects no image.
- Full terminal operation journals have a separate window of the same size. Terminal operations for an app with no release and operations without an app use 5. Running operations and recovery journals survive. The agent keeps specific evidence needed for retained Compose releases, the latest migration, diagnostics, approvals and operational lookups. `history` shows failures from the full operation window.
- `prune`, `destroy`, `restore --into`, and the `park`, `handoff_pull` and `handoff_purge` operations of a move belong to no app. `kedgr history -e <env>` without an app lists them through `GET /v1/projects/<project>/environments/<env>/history` (`read`): newest first, at most 100, in every state, `succeeded` included, with the fields and the public reason of an operation row of an app's history and an empty `app`. Operations that history maintenance retired are left out. An agent without the route answers 404, which the CLI reports as an older agent.
- The applied release sets the limit. For a removed app the newest release sets it. A terminal write applies the limits to that app's history, including records from before an agent upgrade.
- `prune` removes acquired images unused by containers and services and unneeded by retained releases of applied apps, per server. Acquired images are recorded per Swarm node ID (`(environment, node_id, ref)`), and `prune` checks each reachable registered server using only that node's rows; an unreachable server is skipped and logged. Images acquired before per-node tracking (before this release) carry `node_id = ''`, which `prune` never matches, so they are not pruned automatically and are never reassigned to another server. `prune` also removes stopped one-off containers with a matching journal identity. It leaves volumes alone.

### Compose app deploy

The steps below describe a deploy that runs `up`. `deploy --adopt` checks an unchanged running project and publishes without `up` or the five-second hold.

1. Take the lock and validate, as above. Render the Compose configuration and check every published service before `up`: it must be defined, have at least one desired replica and join the environment's shared network by its resolved network name. Both `scale: 0` and `deploy.replicas: 0` are refused for a published service.
2. Work out which services would be recreated and which volumes would be created, and print that plan. Compose never changes an existing volume, so an existing volume that Compose created for this project (it carries `com.docker.compose.config-hash` and this project's `com.docker.compose.project` label) and whose driver, driver options or labels other than `com.docker.compose.*` differ from the file stays `keep` in the plan and is a blocker, for every token and for adoption: `volume <key> keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; restore its driver, options and labels in the file, or give the volume a new name`. A label or driver-option value the Compose file writes with interpolation (a `$` that is not part of `$$`) is not compared, because Compose renders it in each run's own environment; a volume whose values the file does not show plainly (defined through `include` or a YAML merge key, a field name written as a YAML alias, or a list label with an interpolated name) compares no labels or options. A volume without those labels, such as one `kedgr restore` created, is not compared.
3. If a `stateful` app's service would be recreated (because its configuration, image, networks or named volumes changed, or because a service whose volumes or namespace it shares through `volumes_from`, `network_mode`, `ipc` or `pid` is created, recreated or scaled), removed or scaled down, stop unless the command carries `--allow-recreate` with an `admin` token, which lifts this for that one deploy. An existing service with references whose resolved configuration hash cannot be read (the extra `docker compose config --hash` run fails or answers anything but one SHA-256 digest per service) plans `recreate` too, in deploy previews and drift checks alike, so for a `stateful` app it counts as a planned recreate: the deploy stops unless it carries `--allow-recreate` with an `admin` token. A first deploy needs neither. Once a release with `stateful: true` is applied, dropping `stateful: true` or changing the app's kind is refused until an admin runs `kedgr stateful clear APP`, even after `remove` or `destroy`. While the app has an applied release, moving it to another Compose project (`project_name`) is refused the same way. After `remove` or `destroy` the app has none, so it can return under another project name, with new, empty volumes beside the old ones.
4. Write the Compose file and environment, then run `docker compose up -d --remove-orphans`. For a `stateful` app without `--allow-recreate`, run `docker compose up -d --no-recreate --remove-orphans=false` instead, then check that every container is still there and matches the file. If not, the deploy fails and records no release.
5. Observe the project ready for five seconds and confirm it with a fresh poll.
6. Keep the release and publish its hostnames using a fresh inventory of the running project. Before managed ingress is applied, keep the release with its declarations and warn that publication is held until `ingress apply`. If publication fails after readiness, the project and its new applied release stay, but the operation fails and the command exits non-zero. Fix the cause and redeploy, or run `ingress apply`, to repair the routes. Finish the operation and release the lock.

Kedgr runs `docker compose ps --all --no-trunc --format json` and inspects containers by ID before deciding readiness. A container is ready when it runs and is healthy if it has a health check, or when it has exited with an observed code 0. This lets a finished one-shot deploy successfully. A standalone one-shot can still be running when the project passes the hold. To make the deploy wait for it to finish, make a service depend on it with `condition: service_completed_successfully`, which Compose waits for during `up`.

The operation records its progress as events, for a rollback too. A `step` says `pulling images and starting services` right before `up`. A second one says `waiting for services to be ready` after `up` succeeds and, for a `stateful` app without `--allow-recreate`, after the check of step 4. A `rollout` event with the service name as `role` then says `started` when Kedgr first sees a container of the service, and `ready` when it first sees every container of the service ready. Each is sent at most once per service, and a service can still fail after its `ready`. A deploy that stops before `up`, and `deploy --adopt`, record none of them. The start of a Compose app in `kedgr migrate` pulls nothing during `up`, so its first step says `starting services`; `migrate` does not show these events. An event that cannot be recorded changes nothing.

When `deploy.verify` is enabled, a Compose deploy checks each published hostname over HTTPS from the agent after publication. These outside checks only warn; a failure does not undo the release or fail the operation. Compose has no additional per-role TCP reachability check. `deploy.verify: false` skips the outside checks, but not the readiness hold or hostname preflight.

The first complete ready observation starts the five-second hold. A pending or incomplete observation resets it. A container event of the project, such as `die` or `health_status`, wakes a poll at once. The polling fallback runs every 500 ms or every five seconds while the event feed is live and quiet. The confirmation poll must start at or after the end of the hold and complete within `deploy_timeout`, counted from before `up`. A pending service fails the deploy with `service web not ready after 120s`. A project that reads ready but cannot finish the hold in time fails with `Compose project did not stay ready long enough`.

A container that exits with a nonzero code or runs unhealthy fails the deploy at once, with a message such as `service worker exited with code 3` or `service web is unhealthy`. An observed `restarting` state or an automatic restart during this `up` also fails the deploy, even if the last exit code was 0. Kedgr uses the last exit code from inspect or Docker's exit event. If neither supplies it, the message is `service worker restarted (last exit code unavailable)`. Restart history from before this deploy does not by itself fail the deploy.

The CLI reads the Compose file named by the app's `file` and sends its content with the request. The agent keeps that copy with the release, so a rollback redeploys the same file. Only that one file is sent, so a `build:` section is refused. These settings need an admin token: `privileged`; host `network_mode`, `pid`, `ipc`, `uts`, `userns_mode`, or `cgroup`; `cap_add`; `devices` or `device_cgroup_rules`; relaxed `security_opt` entries (`unconfined`, `label:disable`, or `label=disable`); bind mounts of host paths; `env_file`; `secrets` or `configs` read from host files; sharing a container outside the project (`volumes_from` naming `container:…`, or `network_mode`, `pid`, `ipc`, or `userns_mode` naming `container:…`); and a named volume whose `driver` is not `local`, whose `driver_opts` is non-empty, or whose existing Docker volume has a driver other than `local` or non-empty driver options when a service mounts it by name. A deploy that an admin token authorizes with them can reach the whole server as root, including other hosted environments and the agent configuration under `/etc/kedgr`. On a protected environment, a deploy sent with a token marked `agent` still waits for a person's approval, and that token cannot approve or reject its own request. The agent runs the Compose CLI named by `compose_command` (`docker compose` by default) with an isolated home directory, so the Compose plugin must be installed system-wide, or `compose_command` must name a standalone Compose binary. When `placement.server` places a Compose app on another server, every Compose command (`config`, `hash`, `up`, `restart`, `ps`, `down`, and `install` on adoption) runs on that server through `kedgr node` (`POST /kedgr-node/v1/compose`) with `HOME` set to the project directory (system-wide Compose plugin or configured standalone binary required); bind mounts and `env_file` paths resolve on that server, and daemon-local network reads use that server's `LocalNetwork`. A bind mount or a volume's bind device (`driver_opts` with `o` containing `bind` or `rbind`) must not point inside the Compose directory on the server the app runs on, which each deploy replaces. A deploy, adoption or rollback is refused before it changes the containers or the project directory on the app's server when that directory, or the agent's copy of it, holds an entry other than `compose.yaml` whose name does not start with a dot; dot entries belong to Kedgr and to Compose, whose home the directory is, so dot-named files someone else put there are replaced without a refusal. `migrate` refuses such an app before it stops anything. A Compose deploy has no automatic rollback: a failed `up` is reported, and the next deploy brings the project to its file, since `up` is idempotent. Adoption records a release only when the plan would change nothing; otherwise it stops and names the first difference. Compose fills in variables before Kedgr reads the file, so a value from the file can hold a secret. Plans, refusals, hostname notes and drift lines then leave the value out, for an admin token too: a host path or a shared container is `(path not shown)`, a volume is `<key> (name not shown)` (or `(name not shown)` when the file no longer has it), a `container_name` is `(container name not shown)`, and a port that equals a secret is `(not shown)`. The names Compose makes itself, such as `<project>_<key>`, are always shown. If the agent cannot read the secrets, it leaves out every such value. `restart` restarts containers without recreating them, and `scale` refuses Compose apps. `exec` runs in a running container of a Compose service, named with `--service` (see the `exec` row of the command table). `--version` does not apply to a Compose deploy.

### Removing an app

`kedgr remove <app> -e <env> [--volumes] [--allow-recreate] [--dry-run]` takes an app down and removes what Kedgr created for it. It takes an `admin` token, runs as an operation under the deploy lock, and needs no manifest: it works from the app's applied release. The ingress connector app cannot be removed this way; remove managed ingress with `ingress apply` and a manifest without an `ingress` block. `kedgr remove ingress` is accepted only when the app's applied release, or its newest one once it is removed, is proved to be a user's own app that was deployed before the name was reserved: its stored manifest reads as a user's, names `ingress` under `apps` and has no managed ingress. A connector release never reads as a user's, because it uses the reserved `TUNNEL_TOKEN`. A manifest that cannot be read proves nothing, so the removal is refused.

What it does, in this order:

1. **Routes and DNS records.** It removes the routes and DNS records Kedgr created for the app. A route or record Kedgr adopted is released, not deleted: its rows are dropped, an adopted DNS record gets its old comment back, and an adopted rule stays in the tunnel. A record that has lost Kedgr's mark is left alone.
2. **Services.** An image app's services are deleted, one at a time, after each deletion is journaled. Each must still be the service the app is bound to (same name and ID), and any Kedgr label it carries must name this environment, app and role; a service adopted with `--adopt` that has no labels yet is accepted. Otherwise nothing is deleted and the removal is refused. A service that is already gone counts as removed. A Compose app is brought down with `compose down --remove-orphans` in its stored project directory, which is then deleted with everything in it. When the files are gone, Kedgr runs `compose -p <project> down` with no file, which Compose resolves by label and which removes the project's containers and network.
3. **Volumes, only with `--volumes`.** An image app's volumes are the named volumes its roles mount (`name:/path`); a Compose app's are the project's named, non-external volumes, removed by `down --volumes`. A volume another container still uses is kept and reported. Kedgr never removes an external volume or a volume the app does not name.
4. **State.** The app's bindings, applied release and route rows are forgotten. Releases, operations, job runs, backups and the audit log stay as history, so `history <app>` still works. The app is no longer monitored, scheduled or listed.

What it keeps: volumes unless `--volumes`, the release history, routes and records Kedgr adopted, and the tunnel. A `stateful` Compose app is removed only with `--allow-recreate`, as it is recreated only with it, and its stateful designation stays after `remove` and `destroy` alike, until an admin runs `kedgr stateful clear APP`. Removing an app again after it is gone changes nothing and succeeds. A removal that stops partway is finished by running it again; at start the agent also completes any service deletion it had journaled and records the operation as interrupted. `--dry-run` lists the services, volumes, routes and records, and the volumes that would be kept.

### Destroying an environment

`kedgr destroy -e <env> --confirm <project/environment> [--volumes] [--allow-recreate] [--tunnel] [--dry-run]` removes everything Kedgr created in the environment. It takes an `admin` token and runs as one operation under the deploy lock. `--confirm` must name the project and the environment, as `project/environment`, or the CLI refuses before it sends anything and the agent refuses the request. `--dry-run` prints the whole plan and changes nothing.

What it does, in this order:

1. **Every app** with an applied release, except the connector, is removed as `kedgr remove` removes it, with the same `--volumes` and `--allow-recreate` rules. If a `stateful` Compose app needs `--allow-recreate` and the flag is missing, or any other app cannot be removed, the whole destroy is refused up front, lists them, and removes nothing.
2. **Managed ingress** is removed: the routes and DNS records Kedgr created, the release of the ones it adopted, the connector, the tunnel token and the stored ingress state. A connector that cannot be deleted refuses the whole destroy up front, as an app does.
3. **Helper containers.** The overlay probe helper container, and any backup or restore helper container of this environment that has stopped. Helper images stay: they belong to the agent, which every hosted environment shares.
4. **One-off containers.** Hook and migration containers of this environment that are not running.
5. **Images.** Every image this hosted environment pulled that no container or service uses and that no other hosted environment on the agent retains for a rollback, now that no app of this environment has a release.

What it keeps: all secrets, including the Cloudflare API token, the state database and the release, operation, job and backup history, the shared network, Docker objects Kedgr did not create, routes and records that are not Kedgr's, and volumes unless `--volumes`. A running container is left and reported. Running the command again after it stopped partway finishes it; at start the agent also completes a service deletion it had journaled, and records the operation as interrupted.

**`--tunnel`** deletes the Cloudflare tunnel, but only when nothing else uses it. Kedgr remembers the tunnel when it removes managed ingress, so a later `destroy --tunnel` can still find it. The tunnel is deleted only if all of these hold after the connector is gone, and the result names each one that does not:

- its remotely managed configuration has no rule with a hostname, only catch-all rules (an adopted route stays in the tunnel, so it keeps the tunnel);
- no DNS record in any zone of the account points at `<tunnel id>.cfargotunnel.com`, which includes records Kedgr adopted and released;
- Cloudflare reports no active connections, checked for up to a minute after the connector is removed, so a connector started by hand elsewhere keeps the tunnel.

A tunnel that is kept stays remembered until confirmed absent, deleted, or superseded by a new ingress apply. With a managed credential restricted to the environment's zones, Kedgr cannot establish the account-wide DNS condition. It keeps the tunnel and, only with a matching creation receipt for this environment and no peer owner, renames it to `<working-name>-<first 8 hex of the tunnel ID>-kept-by-kedgr`. Adopted tunnels, legacy records without a receipt, and peer-owned tunnels are not renamed. `--dry-run --tunnel` includes the proposed target and performs no writes. Rename failure only warns and preserves the record for the next `destroy --tunnel` to retry; a confirmed target name is saved, and a retry does not PATCH it again. The operator deletes the kept tunnel in Cloudflare when safe and reruns `kedgr destroy --tunnel` while the credential is available to clear its record before disconnecting.

Plain `destroy` never renames a tunnel; reapply reuses its working name and ID. After a rename, `ingress apply` creates a fresh tunnel under the working name if that name is free. The renamed tunnel remains until manually deleted, while apply clears the environment's single kept-tunnel record. With an unrestricted credential, `destroy --tunnel` can delete a kept tunnel once the reasons are gone. With no managed tunnel the command says "no managed tunnel".

### Deploying every app

`kedgr deploy -e <env>` without an app deploys every app of the manifest, one after another, each exactly as `kedgr deploy <app>` would, and stops at the first app that does not succeed. It takes `--version`, `--commit`, `--dry-run`, `--json` and `--manifest-dir`; `--adopt`, `--replace-existing`, `--allow-recreate` and `--request-id` need an app and are refused with exit 2 (`--adopt needs an app: kedgr deploy APP --adopt`). Each app is its own operation with its own request ID.

```yaml
apps:
  api:
    kind: image
    image: ghcr.io/<org>/<image>
    depends_on: [postgres, redis]
```

- **Order.** An app's `depends_on` lists the apps deployed before it. `config validate` refuses a name that is not an app of the manifest, an app that depends on itself, a name listed twice and a cycle (`depends_on cycle: api -> worker -> api`). Among the apps whose dependencies are done, the next one is the first by name, so the example above deploys `postgres`, `redis`, `api`. An overlay replaces the whole list, as it replaces any list. `depends_on` is a manifest key, and an agent refuses a key it does not know, so upgrade the agent with `kedgr setup` before the first deploy of a manifest that uses it, and set `min_version` (see Configuration) to the release that added the key.
- **Versions.** `--version REF` is allowed only when the manifest has exactly one image app. Otherwise give `--version <app>=REF`, once for each app that needs one. A plain REF together with `<app>=REF`, an `<app>=` that names an unknown app or a Compose app, an empty REF and a repeated app are refused with exit 2 before any request is sent. A Compose app takes no version.
- **An app given no version keeps the one it runs.** Before anything is deployed, the CLI asks the agent for the applied release of every app that keeps its version, with `GET /v1/projects/<project>/environments/<env>/applied/<app>` (`read` scope; it answers `{"id", "digest", "tag"}`, `tag` only when the release has one, and 404 with code `not_deployed` when the app has no applied release). An app that was never deployed, or was removed, is refused with `image app <app> is not deployed yet: give --version <app>=REF` and exit 2, so a first deploy names a version for every image app. The new manifest is applied and the migrations and hooks run as in any deploy; only the image does not change. It is never resolved to `latest`. On a plain, digest-only or legacy batch the CLI sends `keep_version` and the digest it read as `keep_digest` (only with `keep_version`); the agent deploys that applied digest and records that release's tag. When the app's applied release has another digest by the time the agent resolves the version, at admission, at the dry run and again when the operation starts, the request is refused with `app <app> changed since its version was read: it runs <sha256:12 hex> now, not <sha256:12 hex>; deploy it again`, and nothing is deployed for that request. Without `keep_digest` the version is not checked. On an interactive protected batch that supplies a mutable tag, the CLI instead converts each kept image app into an ordinary immutable pin of the observed digest and tag with `expected_applied` set to that release's positive id, and clears `keep_version` and `keep_digest`. A later change of that applied id, including a tag-only change that keeps the same digest, conflicts at that app's preview or admission (`409`). Earlier apps in the batch may already have run.
- **Everything is prepared first.** The CLI captures checkout identity, freezes the manifest and Compose bytes, checks kept versions, and refuses a switched or protected dirty checkout before any registry lookup. That capture compares the frozen identity, not a later working-tree status. Only protected mutable tags are resolved. An interactive protected selection, including `--dry-run`, fetches and checks every plan before admission. A plain or digest batch submits in dependency order after that local and kept-version preflight. A bad Compose path or version for the last app leaves the first apps undeployed (exit 1).
- **Stops at the first failure.** Text output has one `==> deploy <app> (<version, or keeps <tag>>)` header for each app, followed by what `kedgr deploy <app>` prints, and at the end one line each, `<app>  succeeded`. When an app fails, the command exits with its code, prints `deploy stopped at <app>; not run: <the apps after it>` on standard error, and runs nothing more. A change held for approval counts as a stop, with exit 3.
- **Dry run.** `--dry-run` plans every app and does not stop at a plan that fails; it exits 1 when any failed, and its summary lines say `planned` or `failed`. An interactive protected batch may already have fetched every plan. It still uses one ordered preview and one default-no confirmation before any admission.
- **JSON.** `--json` prints one document, with what `kedgr deploy <app> --json` prints for each app as its `result`, in the order they ran; an app that did not run has `"state": "not_run"` and no result:

```json
{"apps": [
  {"app": "postgres", "exit": 0, "result": {}},
  {"app": "api", "exit": 1, "result": {}},
  {"app": "worker", "state": "not_run"}
]}
```

### Interactive sessions

`kedgr exec <app> -i -- <command>` and `kedgr run <app> -i -- <command>` connect the command's standard input: an application console, a database shell or a restore from a dump works from a laptop with no shell on the server.

- **What the CLI does.** When its own standard input and standard output are both terminals, the session has a terminal: the CLI puts its terminal in raw mode, restores it at the end, and sends the terminal's size when it starts and at every change (`SIGWINCH`; on Windows it polls the size every 250 ms). Otherwise there is no terminal: standard input streams to the command, ends with `CloseStdin` when it ends, and the command's standard output and standard error stay apart. The CLI exits with the command's own exit code. A `Failure` frame prints its message on standard error and exits 1, and a lost connection prints `the session ended unexpectedly` and exits 1. `--dry-run` ignores `-i` and prints the plan of the command.
- **What the agent does.** An `exec` session runs in the container `exec` would choose, and ends when the command does. When the client leaves, the session ends and the command may keep running in the container, as with `docker exec`. A `run` session creates a new container of the applied release, prepared as `run` prepares it (role environment, limits, the shared network), with its standard input open and attached, and a terminal when asked, labelled `kedgr.environment=<env>`, `kedgr.session=<id>` and `kedgr.oneoff=session`. It attaches before it starts, resizes to the first size, and removes the container when the command ends, when the client leaves (the container is stopped first) and when the agent shuts down. `--timeout` stops a `run` session past it (with the grace of `run`) and reports `run timed out after <timeout>`; without it a `run` session has no time limit.
- **Not an operation.** A session takes no deploy lock, starts no operation and is not journaled. It needs an `admin` token. It is not in the MCP server and not in the terminal UI.
- **Orphans.** At start, after recovery, the agent removes every container of its environment that has a `kedgr.session` label, in whatever state: a running agent owns no session of an earlier process. On shutdown the agent closes every open session and force-removes `run` session containers within the five-second shutdown deadline.
- **Limit.** An agent holds at most 16 open sessions. The 17th is refused with `429` and `too many interactive sessions`.
- **Protected environments.** A session cannot wait for a person, so an agent token is refused one on a protected environment with `403` and `an interactive session cannot be held for approval; use a person's token`: nothing is held, queued or recorded. An agent token with `admin` scope may open one on an unprotected environment.
- **Audit.** The audit log records the start, with the action `session exec <app>[/<role or service>]` or `session run <app>[/<role>]` and the outcome `started: <command>`, and the end with the outcome `ended: exit <code>`, `ended: client disconnected`, `ended: the agent is stopping`, or `ended: <the failure the client was told>`. The command is its words joined by spaces, with managed secret values replaced by `[redacted]` and cut to 200 characters. What was typed and what was printed are never recorded.

The API is `POST /v1/projects/<project>/environments/<env>/sessions` (`admin` scope). The request asks to switch protocols, `Connection: Upgrade` and `Upgrade: kedgr-session/1`, and its JSON body (at most 64 KiB, unknown fields and repeated keys refused) is:

```json
{"kind":"exec","app":"api","role":"web","service":"","command":["bin/console"],"tty":true,"size":{"Rows":40,"Cols":120},"timeout":"30m"}
```

`kind` is `exec` or `run`; `role` and `service` are exclusive, `service` is for `exec`, and `timeout` for `run`. `size` goes with `tty`, from 1 to 1000 rows and columns. A request that is refused is an ordinary error answer (400 for a request without the upgrade headers or an invalid one or a refusal such as `run is for image apps; use exec --service`, 403, 429). Otherwise the agent answers `101 Switching Protocols` and both sides exchange **frames** on the connection until the agent sends `Exit` or `Failure`. A frame is one byte for the kind, four bytes for the payload's length (big-endian, at most 64 KiB), and the payload:

| Kind | Byte | From | Payload |
| --- | --- | --- | --- |
| `Stdin` | 1 | client | bytes for the command's standard input |
| `Resize` | 2 | client | rows, then columns, 2 bytes each, big-endian; only with a terminal |
| `CloseStdin` | 3 | client | none: the input has ended |
| `Stdout` | 4 | agent | output; with a terminal, all of it |
| `Stderr` | 5 | agent | error output; only without a terminal |
| `Exit` | 6 | agent | `{"code":N}`; the last frame of a command that ended |
| `Failure` | 7 | agent | a short public message; the last frame of a session that could not start or broke |

**The ending.** After the last frame the agent half-closes the connection, keeps reading and discarding what the client sends, and closes only when the client has closed or 5 seconds have passed. The client closes as soon as it has read `Exit` or `Failure`. The agent does not close first because closing a socket that still holds unread input resets the connection, and the client, which may still be sending input, could then lose the last frame before it read it.

### Dry run

Every command that changes something accepts `--dry-run` and prints the plan without acting.

### Release diff

The plan of an image deploy, a Compose deploy and a rollback has a `diff`: what the request changes compared with the release the app runs now. It is made from the two stored manifests and the two images, so it holds names and settings and never a secret value. A rollback's plan also names the release it returns to in `rollback_release` (a schema revert in `schema_revert.rollback_release`, only when it rolls back the image), so an approval refuses a held rollback whose target has changed.

- **Shape.** `{"new": true}` for the first deploy of an app, `{"same": true}` when nothing differs, or `{"changes": [{"area", "change"}]}`. The changes come in a fixed order, so the same pair of releases always gives the same diff: the image, the app's own settings (`app`), the roles added or removed (`roles`), each role's settings by role name, `deploy`, `env`, `hooks`, `migrations`, `ingress`, `jobs`, `backups`, `probes` and, for a Compose app, `compose`.
- **What is compared.** Both manifests are compared after the defaults a stored manifest takes, and only the part that belongs to the app: `apps.<app>`, its jobs and backups, and the service probes aimed at it (see "Two scopes of the manifest"). The environment's settings are not in it. The image is its digest and the tag the deploy asked for. A role is compared by its service, command, entrypoint, user, replicas, port, health check, volumes, resources, log driver and options, and its hostnames, which are lines of `ingress`. The rollout settings of the app (`deploy.*`) are compared too. A Compose app shows the digest of its Compose file and the services its Compose plan would create, recreate or remove. Its hostname comparison maps `hostname: service:port`, so a service or container-port change is an ingress change; reordering the entries alone is not.
- **Variables.** A variable is plain, from a secret or a template. A plain variable that is added or removed shows as `+ NAME (plain)` or `- NAME (plain)`, and one whose value changes shows both values, cut at 60 characters. A secret variable shows its name and the name of its secret (`~ DATABASE_URL now from secret API_DATABASE_URL`), a template variable its name and its template text, which names secrets and holds no value. A change of the value stored under a secret name is not in the manifests, so it is not in the diff.
- **Lines.** `Lines()` of the diff is the text of the CLI, the TUI and the MCP server: the area, padded to 8 characters or the longest area, and the change. `new app` and `no changes: the same release would be recorded` stand for the first deploy and for no difference.
- **Approvals.** The diff is part of the plan, so a held request stores it and `approve` plans again and compares: a release recorded since the request changes the diff, and then nothing runs. What a person read is what runs.
- **Two releases.** `GET /v1/projects/<project>/environments/<env>/history/<app>/diff?release=<id>[&base=<id>]` (`read`) compares `release` against `base`, or against the release before it. For an expired release or baseline, the agent reports `rollback release is outside retained history; choose a release from kedgr history`. An unknown ID gives `release <id> is not a release of app <app>`. If the app had no predecessor, the diff is `new app`. `kedgr history <app> --diff <id> [<id>]` calls it.

## Interfaces

The CLI is the complete interface; the TUI and the MCP server are two other ways to call the same agent API.

### CLI

Without `--context` on the supported commands below, every command that targets one environment through a resolved CLI context needs `-e <env>`, or else `$KEDGR_ENV` when `-e` is not given, except that `ui` can choose a configured context at startup; most of those also take `--json`. A given `-e` wins, including an empty one. `setup` has its own flags and reads `KEDGR_ENV` the same way: it installs or upgrades the agent over SSH or on the server, creates or updates a CLI context, and contacts the agent to verify (`doctor` or `/healthz`). Other commands (`context`, `config schema`, `version`, `docs`, `agent token`, `state-restore`, `mcp`) each have their own flags; `context current` also reads `KEDGR_ENV` to inspect the selected target offline. `context list --check` instead checks every configured entry using its own URL and credential, and takes no environment selector. A command that talks to an agent reads the CLI configuration: the file `--config <file>` names, else the file `KEDGR_CONFIG` names, else `kedgr/config.json` in the user configuration directory (`os.UserConfigDir()`: `$XDG_CONFIG_HOME` or `~/.config` on Linux, `~/Library/Application Support` on macOS, `%AppData%` on Windows). The file is `projects.<project>.environments.<env>` with `url`, `token_env` and an optional display label, `host`. It never holds a token. A label starts with an ASCII letter or digit and has at most 63 characters. The remaining characters may also be dots, underscores or hyphens. Older CLIs refuse a file containing `host`. The project comes from `--project`, else the `project` of `kedgr.yml` in the manifest directory, else the only project that has the environment. An invalid `$KEDGR_ENV` is refused with `KEDGR_ENV is not a valid environment` and exit 2. A missing file fails a command that needs a context with exit 1 and says there is no context yet (`kedgr setup` writes one, or add it with `kedgr context add`). A file that exists but cannot be read fails with `cannot read config` and the path. Exit `0` indicates success. A command failure or a recorded `failed`, `rolled_back`, `interrupted`, or `recovery_required` operation exits `1`. Invalid usage exits `2`. An AI agent's change held for approval exits `3` (see "Approval for AI agents on protected environments"). An unknown outcome after admission exits `4`. A local Ctrl-C exits `130`. Interactive `exec -i` and `run -i` forward the remote command's exit code.

A `deploy --dry-run --detailed-exitcode` requests field comparisons for one app or the project. It cannot be combined with `--adopt`. Project previews continue after a comparison fails; failure takes precedence over changes. JSON retains the preview document shape, with `exit: 0` for each successfully planned app.

| Exit code | Meaning |
| --- | --- |
| `0` | Success; for a detailed deploy preview, every selected app has an applied release and no field changes. |
| `1` | Failure; for a detailed deploy preview, a comparison failed, was unavailable or invalid, or had blockers. |
| `2` | Invalid command-line usage. |
| `3` | Held for approval. |
| `4` | The outcome of an admitted operation is unknown. |
| `5` | A detailed deploy preview succeeded and found a new or changed app. |

#### Explicit context selection and local links

Exactly `context current`, `config validate`, `deploy`, `apply`, `ps`, `logs`,
`server list` and `cloudflare connect`, `status`, `rotate`, `disconnect` and
`use-manual` accept `--context PROJECT/ENV`. The pair must exist in the selected
configuration. It supplies both names and wins over `KEDGR_ENV`, even an invalid
value. Repeating it, mixing it with `-e` or `--project`, or giving an invalid pair
exits 2 before configuration, credentials or agent access. Commands using the
shared change-flag parser, such as `restart` and `config show`, report
`--context is not a flag of KEY` for an unsupported selector and exit 2 before
configuration or credentials. Other parsers also refuse it with exit 2, but the
wording differs. The shared read parser reports `unknown flag --context` when
the command does not support it, including `describe`, `stats`, `df` and
`checks accept public_ports`. Every such refusal prints the command's usage line. Local commands
can report `unknown flag --context`, `flag provided but not defined: -context`,
or `unknown argument --context`, depending on the command. Positional usage and
forbidden arguments after `--` are checked before target resolution. An alias
cannot select a target with `--context`.
Words after `--` in an expanded alias reach the remote command unchanged.

`kedgr context link [--manifest-dir DIR] [--replace]` searches `kedgr.yml`, then
`.kedgr/kedgr.yml`, starting in the current directory or `DIR`. A present root
manifest wins; an unreadable, malformed or invalid one stops the search. Two
absent candidates produce an error naming both. It saves the absolute native
directory containing the manifest, keyed by project. The same directory succeeds
without rewriting. A different directory requires `--replace`; refusal names
both paths. Every failed link preserves the previous file. A link can exist
before a context and never makes a target eligible.

The selected configuration determines the adjacent links file. Remove one final
`.json` suffix without regard to case, then append `.links.json`. Thus
`config.json` uses `config.links.json`, `work.json` uses `work.links.json`, and
`team.conf` uses `team.conf.links.json`. Its entire contents map project names to
absolute directories. Existing configuration, token, manifest and agent request
formats are unchanged. `context unlink --project NAME` removes only that link;
an absent link succeeds with an already-unlinked message. Contexts and tokens
remain. Orphaned links can be removed with this command.

`config validate`, `deploy`, `apply` and `cloudflare connect` (without `--resume`)
with `--context` use the linked directory even inside another checkout. An explicit `--manifest-dir DIR` overrides it for
that invocation only. Both sources require the selected manifest project.
Missing, unreadable or mismatched inputs stop before the first agent request.
There is no working-directory fallback. A stale link names the directory and
gives relinking guidance. `config validate --config FILE` is allowed only with
`--context`; ordinary validation remains independent of CLI configuration.

`context current --context` needs neither checkout nor credentials and refuses
`--manifest-dir`. Ordinary `context current` keeps that flag; an explicitly
empty `--manifest-dir ""` disables discovery. The three supported remote reads
need no checkout. A malformed or unreadable links file cannot break ordinary
remote commands, explicit-context remote reads, `context current`, flat listing
or dashboard access. Commands requiring links preserve a failed file.
An unavailable checkout, an unreachable agent and an unhealthy app have separate
diagnostics. Invalid usage exits 2; file or agent failures exit 1.

`context list --tree [--check]` groups contexts by complete agent URL, preserving
path prefixes, with host labels and a directory or `unlinked` per pair. Orphaned
links appear separately. Offline tree output sends no requests. With `--check`,
each configured entry uses its own credential for identity checks, read at most
once for the whole listing including hosted discovery. Hosted names without a
local context at that URL are `unconfigured`, never status-checked using another
context's credential. `--tree --json` exits 2. Existing flat text and JSON formats
are unchanged.

An explicit-context `deploy` or `apply` prints one banner on stderr before its
first request, even with redirected stderr. It identifies the selected pair,
full agent URL, absolute directory, checkout revision when available and recorded
`--commit` when given. Dry runs print it too. JSON stdout remains machine-readable.
Checkout warnings, protection, previews and confirmation keep their meanings.
Explicit-context forms include `kedgr deploy [APP] --context PROJECT/ENV
[--manifest-dir DIR] [flags]` and `kedgr apply --context PROJECT/ENV
[--manifest-dir DIR] [--commit COMMIT] [--dry-run] [--json]`.

On a terminal's stderr, a mutating remote command prints `kedgr: <project>/<environment> at <agent URL>` after the target is resolved and before any request, and `setup` prints `kedgr: <project>/<environment> on <host>` (or `on this server` with `--local`) after the command line and manifest are checked and before the first step. Dry runs print it too. When `$KEDGR_ENV` chose the environment, the line ends with ` (environment from KEDGR_ENV)`. Without an explicit `--context`, redirected stderr gets no banner; `--json` stdout is unchanged.

In human-readable mode, longer waits show a delayed spinner on stderr. These include non-streaming reads, selected agent requests and preflights, setup steps, credential and secret operations, backups, job runs, cancellation, approvals and operation followers. Animation requires a supported terminal at least 30 columns wide. Short waits stay quiet. Results, steps, tables and records go to stdout, so `kedgr deploy ... > result.txt` shows progress while the file receives plain text. The CLI decides colour independently for each stream. An eligible terminal can show colour at any width. `NO_COLOR` turns colour off while the spinner still animates. Status words stay readable on dumb or unsupported terminals. A redirected stream or a `--json` capture never receives a progress frame. Only deploy and rollback followers with terminal stderr may request `?progress=1` on the events URL for the rollout milestones of image roles and Compose services. Pipe output keeps its existing event names. `--json` retains exactly one object per command shape without terminal controls. The agent stream reads operation state before each event batch, drains committed numbered rows to exhaustion, then writes the synthetic terminal frame. After a stream drop, the CLI retries status transport errors for up to two minutes starting at the first status GET, including the time spent on requests and backoff. A `running` response resumes the stream with `Last-Event-ID` set to the last complete numbered frame. After a terminal status, the CLI performs one bounded replay if delivery is incomplete. The recorded status still controls the result if replay fails. An expired budget, a refusal, or an invalid status response before a known terminal state exits `4`. Ctrl-C exits `130` and stops the local follower. Both paths print the operation ID and scoped `follow`, `diagnostics` and `cancel` commands because the admitted operation may continue. Rollback scripts must inspect the exit code and confirm the recorded result. Shell `||` runs for every nonzero exit, including `4` and `130`.

**Aliases.** The CLI expands a name from the manifest's `aliases` before it checks any flag, so the agent gets an ordinary request, and the scope, the approval and the audit log are those of the command the alias stands for. `kedgr console -e prod` runs `kedgr exec api --role web -e prod -- bin/console`, and arguments given after the name are appended. The `-e`, `--config` and `--manifest-dir` given with an alias are used to find it, and `--manifest-dir` is passed on only to commands that take it. Without `-e`, `$KEDGR_ENV` selects the overlay the same way it does for other agent commands; a given `-e` wins. The words are split on spaces and never quoted, so a value with a quote is refused. `-e` and `--config` are refused inside an alias, so the environment comes from the command line or `$KEDGR_ENV`. An alias may not take the name of a built-in command, and its first word must be a command that talks to the agent. It may not stand for `key id` or `key save`, which work on a file on the operator's machine, and `id` or `save` typed after an alias for `key` does not run them either. `config validate` checks all of this and names the alias that is wrong. A typed built-in command whose name the manifest has as an alias, for the environment of `-e` or `$KEDGR_ENV`, runs as usual and warns on stderr; `agent`, `node` and `mcp` don't. `--context` does not choose the manifest of that warning, which is the one of `--manifest-dir` or the working directory. The agent accepts the key and ignores it. Aliases are not an MCP tool.

Flags are checked before anything is sent. A read command refuses an unknown flag with exit 2 and `unknown flag`, before it reads any configuration. A change command refuses a flag it does not read with exit 2 and `<flag> is not a flag of <command>`, so `approve <id> --dry-run` is refused rather than approving for real.

**Versions.** A manifest's `min_version` is checked three times: by the CLI when it loads the manifest (`config validate` too, with no server), by the CLI against the agent's version before it sends a request that carries the manifest, and by the agent. Each refuses a manifest that needs a newer release than the one doing the check. A development build on either side skips the check. A deploy or an ingress apply that an older agent refuses as invalid gets one more line when that agent runs an older release than the CLI: `the agent runs an older release than this CLI; upgrade it with kedgr setup`.

`setup` runs over SSH or on the server, `migrate` prepares and cleans up servers over SSH besides calling both agents' APIs, and `server drain`, `activate` and `remove` run over SSH; none of these has an MCP tool. Any other command that talks to an agent does so through the agent's API. Of the `context` commands, only `context list --check` contacts agents.

The scoped doctor response has `checks` and, when a store is available, an additive `key_id` naming its active state key. An older agent may omit the ID. For a valid ID, the CLI checks the expected local key-copy filename and warns if it is absent; it does not read the file. In text mode the warning goes to stdout. With `--json`, stdout remains the agent's report and the warning goes to stderr. The warning does not change the exit code.

| Command | Purpose | Changes things |
| --- | --- | --- |
| `ps [--context PROJECT/ENV]` | Apps, roles, replicas, health, running version | No |
| `server list [--context PROJECT/ENV]` | List the agent's cluster servers with the selected context's credential; needs no checkout | No |
| `describe <app>` | Full detail for one app, including its last deploys and job results, and how it differs from its applied release | No |
| `logs <app> [--context PROJECT/ENV]` | Tail or follow logs; `--tail N`, `--follow` (or `-f`), `--since`, `--grep`, `--role`, `--replica` | No |
| `stats` | Server and container metrics (with uptime, health and restarts per managed container in current text output, restarts counted as on the TUI's Server tab); `--server NAME` for one server of the cluster, `--watch` for live (takes precedence over `--since`), `--since DURATION` for the stored samples of that time (at most an hour) | No |
| `df` | Disk space and Docker disk usage; `--server NAME` for one server of the cluster | No |
| `history [<app>]` | Deploy records, with the reason of each failed deploy; a deploy from local changes is marked `(modified)` next to its commit. `--diff <release id> [<release id>]` prints what a release changes compared with another (see "Release diff"). Without an app, the operations that belong to no app, such as `prune` and `destroy`, in every state (see "Retain and prune") | No |
| `diagnostics <operation id>` | Evidence of a failed deploy: task and command state, exit codes, health checks and the last lines of output (needs the `deploy` scope) | No |
| `follow <operation id\|request id>` | Follow an admitted operation to its end; it admits nothing. An operation id (32 lower-case hex digits) needs the `read` scope and reads only the operation's status and events, never the output of an `exec` or `run`; it exits `0` for `succeeded` and `1` for any other final state. An id the agent knows no operation by is taken as a request id (`deploy` scope), and the operation this token admitted under it is followed as the command that sent it would have. An interrupted or lost watch prints the `follow` command with the operation id | No |
| `wait <app>` | Block until each service of the app, or of `--role`, has all its replicas running and healthy with no active older tasks, or until `--timeout` passes (default 2m, at most 10m; then it exits non-zero). `--healthy` is accepted and changes nothing. A stopped replicated role is ready once no task remains active. A paused update or paused rollback is refused immediately with `service update did not complete`. A Compose app has no bound services, so it is refused | No |
| `doctor` | Checks the agent and its version, the host, root disk, Docker and its API version, Swarm manager, the shared network, the managed tunnel when configured, Compose, each registry password that a deployed image app pulls with and the Cloudflare API token when managed ingress is set up (see Health checks), the deploy lock, each peer, the secrets of each alert channel (Telegram, webhook) when alerts need them, the heartbeat when it is configured, each backup, the overlay helper when a service probe needs it, apps that are deployed but no longer in the manifest, each deployed app's drift from its release (a warning), the Compose services whose logs have no size limit, telemetry when configured, whether Docker can enforce memory limits (`memory_limit`, shown only when it cannot), the TCP ports that listen on a public address and that containers publish (`public_ports`), a pending reboot (`reboot_required`), processes that the kernel killed for memory (`oom_kills`), a Raspberry Pi's low supply voltage (`undervoltage`), and each cluster server's `kedgr node` state (`servers`, warning on `behind` and critical on any fault). Drift, Compose log limits, `memory_limit`, `public_ports`, `reboot_required`, `oom_kills`, `undervoltage`, and a `behind` `servers` check only warn, and never make the doctor exit 1. It prints the CLI's version and the agent's, and a note when the agent runs a different release than the CLI | No |
| `version` | Prints the CLI's version and platform; `--json` for JSON. It needs no agent | No |
| `completion bash\|zsh\|fish\|powershell` | Print the script that completes commands, subcommands and flags in that shell. Built into the CLI: the script asks the `kedgr` on `PATH`, which reads no configuration, manifest or credential and contacts nothing | No |
| `audit` | Who changed what and when | No |
| `config show`, `config validate [--context PROJECT/ENV]` | Print or check the merged manifest | No |
| `config schema [--overlay]`, `docs [section\|key]` | Print the manifest's JSON Schema (draft-07; with `--overlay`, the schema of an overlay, where no key is required), or the reference of the manifest keys (one section, one key path as in the manifest, or the whole reference). Both are built into the CLI: they need no agent, no manifest and no `-e` | No |
| `backup list [--backup <name>]` | Backups in object storage: key, size, checksum and when each finished (`read` scope) | No |
| `ingress status` | Tunnel health, connectors, hostnames and DNS records, with managed ingress | No |
| `checks`, `checks --cluster` | Stored checks of the selected environment, or server checks shared by its control agent (`read` scope) | No |
| `checks accept public_ports -e ENV [--project PROJECT] [--config FILE] [--json]` | Replace the control server's accepted public TCP bindings (human `admin` only); starts no operation. JSON returns `server` and `accepted`. An older agent without the endpoint exits 1 with `this agent does not support accepting public ports; upgrade it with kedgr setup`. Usage errors exit 2 before target or credential lookup | No |
| `jobs` | Every job with its target, schedule, next occurrence and last run | No |
| `alerts test` | Send a test message to every alert channel and report each (exit 1 when one failed) | Yes |
| `job run <name>` | Run a job now, wait for it to finish and exit 0 only when it succeeded | Yes |
| `job logs <name> [--run <id>]` | The output kept of a failed or timed-out run of a job, redacted (`deploy` scope) | No |
| `ingress apply` | Create or repair the tunnel and connector, and sync every route and DNS record | Yes |
| `setup` | Prepare a server and install or upgrade the agent, over SSH or locally | Yes |
| `migrate (--host <user>@<server> \| --server <name>) [--listen <address>:<port>] [--dry-run]`, `migrate --abort`, `migrate --cleanup (--host \| --server) [--dry-run]` | Move an environment to another server: prepare the new server over SSH, stop the apps on the old one, copy the state, key, tokens and local volumes through this machine, and start the same releases on the new one. `--abort` gives a move up before the old server hands over; `--cleanup` removes the moved copy from the old server, or the new server's copy of a move given up, and retires its agent when it was the last environment (a person's `admin` token, never an agent token; see "Moving an environment") | Yes |
| `context add --project <project> -e <env> --url URL --token-env VAR [--host LABEL] [--save-token]` | Write one project's environment into the CLI configuration. `--host LABEL` sets the display label and `--host ""` removes it. Omit the flag to keep the label. With `--save-token`, save the token in the local credential store. Needs no agent. | Yes |
| `context current --context PROJECT/ENV [--config FILE] [--json]`, `context current [-e ENV] [--project PROJECT] [--config FILE] [--manifest-dir DIR] [--json]` | Show the effective target and sources offline, without credentials | No |
| `context list [--tree] [--check]` | Flat text lists project, environment, URL, token variable, whether that variable is set, and stored-token status; it ignores links. With no contexts, flat text prints `no contexts configured` and JSON prints `[]`. Tree output groups pairs by full agent URL and shows linked directories or `unlinked`, credential status and any check result. Orphaned mappings appear under `Orphaned links`, including when no contexts exist. An empty tree prints `no contexts configured` only when neither contexts nor links exist. `--tree --json` exits 2. With `--check`, verify each configured identity using its own credential and exit 1 if any fails; checked trees also discover hosted names without local contexts at that URL. Never print a token value | No |
| `context link [--manifest-dir DIR] [--replace]` | Save one local manifest directory per project beside the selected configuration | Yes |
| `context unlink --project NAME` | Remove only the project link, keeping contexts and tokens; repeating succeeds | Yes |
| `context remove --project <project> -e <env> [--delete-token]` | Remove one context from the CLI configuration; `--delete-token` deletes its stored token first | Yes |
| `versions <app>` | List the image app's registry tags through `POST images/tags` (human admin, never an agent token). One tag per line, or one JSON document | No |
| `deploy <app> --version <ref> [--context PROJECT/ENV]` | Deploy an image app; a Compose app takes no `--version`. `--dry-run --detailed-exitcode` reports the comparison status. On a protected environment the agent admits only a digest. A human admin may give a tag. Checkout identity is captured before deploy files are read. A switched checkout is refused before resolution or mutation. The CLI then resolves that tag, shows the pinned digest and plan, and asks before admission (default no). CI and agent tokens still give a digest | Yes |
| `deploy [--version <app>=<ref>]… [--context PROJECT/ENV]` | Deploy every app in `depends_on` order and stop at the first failure; `--dry-run --detailed-exitcode` compares every app and reports the aggregate status; an image app given no version keeps the one it runs, and a plain `--version` is for a manifest with one image app (see Deploying every app). Checkout identity is captured once. An interactive protected selection checks every plan before one confirmation. A plain or digest batch submits in order after preflight | Yes |
| `promote <app> --from <env>` | Read the same project's applied source release (the applied pointer, even when a later source operation ended differently), show its id and full digest, and after confirmation submit an ordinary destination deploy of that snapshot with the destination applied id matched at admission. Each environment uses its own token. `--dry-run` and `--dry-run --json` preview without admission | Yes |
| `apply [--context PROJECT/ENV]` | Apply the environment settings of the manifest, such as probes, peers, alerts, destinations and telemetry, without deploying an app; `--dry-run` lists the changes | Yes |
| `rollback <app>` | Return to a previous deploy | Yes |
| `restart <app>`, `scale <app>` | Restart or change replica count; `scale` is for image apps, and a Compose app is refused (`scale` on an `every_server` image role is refused with `the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server`; `scale ingress` on an `every_server` connector is refused with `the connector runs on every matching server; change its placement instead`). `scale --current-replicas N` (`current_replicas` in the request) is refused with `role <role> has <count> replicas, not <N>; nothing was changed` unless the live service is configured for `N` replicas, whatever number of tasks runs. The agent checks it in the plan and on every read of the service before the update, whose service version Swarm compares | Yes |
| `exec <app> [-i] -- <command>` | Run a command in a running container: the role's container for an image app (`--role`), or a service's container for a Compose app (`--service`, which may be left out when the app has one service); with `-i`, an interactive session (see "Interactive sessions"), and the exit code is the command's own | Yes |
| `run <app> [--role <name>] [--timeout <d>] [-i] -- <command>` | Run a command in a new container of the app's applied release, with the role's environment, the shared network, the role's resource limits and the role's named volumes, and remove the container after its output is recorded. Image apps only; `--timeout` defaults to `1h`, from `1s` to `24h`. An operation under the deploy lock, held while the command runs; with `-i`, an interactive session instead, which holds no lock, and with no `--timeout` has no limit | Yes |
| `secret set`, `secret generate`, `secret import`, `secret list`, `secret rm` | Manage secret values; values are never printed. At a terminal, `secret set` with no name generates declared secrets and asks for each unmet value. `secret generate NAME` makes a random value on the agent and stores it, refusing a stored name unless `--replace`. `secret generate` with no name generates each declared secret (`POST secrets/generate-declared`) that is not stored and whose apps were never deployed. `secret import` stores every `NAME=value` line of standard input, all or nothing; `secret list --manifest-dir` also names needs that are missing, have incompatible registry associations, or conflict; its JSON `missing` array contains those needs | Yes |
| `lock acquire`, `lock release`, `lock status` | Manage the deploy lock | Yes |
| `recovery resolve OPERATION_ID -m REASON` | Finish an operation stuck in recovery as failed and release its lock (admin; `--dry-run` shows the journaled steps) | Yes |
| `stateful clear APP` | Remove an app's stateful designation so a deploy may drop `stateful: true` or change the app's kind (admin; audited as `stateful_clear:APP`; `--dry-run` shows whether the app is designated) | Yes |
| `backup run <name>` | Run a backup of a volume or of a command's output now, wait for it to finish and exit 0 only when it succeeded (`deploy` scope) | Yes |
| `cancel OPERATION_ID`, `job cancel <name>` | Stop a running operation while it can still be undone cleanly, or the run of a job (`deploy` scope; see "Cancelling an operation"; `--dry-run` of `cancel` says whether it would be accepted) | Yes |
| `restore <key> --exec <app> [--service <name> \| --role <name>] [--timeout <d>] -- <command>` | Restore a command backup by streaming it, decompressed, into the input of a command in a running container or a new one (`admin` scope; the checksum is checked before the command starts; `--dry-run` shows where it would run) | Yes |
| `state-backup` | Take a snapshot of the agent's state now, wait for it to finish and exit 0 only when it succeeded (`admin` scope) | Yes |
| `key rotate [--dry-run]` | Replace the key the agent's state is sealed with (`admin` scope, never an agent token; see "Encryption key") | Yes |
| `key id FILE` | Print the ID of the key that FILE holds (see "Encryption key"). Built into the CLI: no agent, manifest or `-e`. A usage mistake exits 2 before the file is read; a file that is missing, unreadable or not a usable key exits 1 and names the path and the reason, never the content | No |
| `key save FILE [--json]` | Keep a downloaded key copy in the operator's key folder, `~/.kedgr/keys`. Built into the CLI like `key id`. FILE is a regular file of 32 bytes, of any owner and mode, named `kedgr.<project>.<environment>.<key ID>.key`, and must hold the key of that ID; it stays where it is. An existing file is never replaced: the same private copy is `already_saved`, and a different file, or a file or folder that is not private, is refused. A refusal exits 1 with one line on stderr, with `--json` too; a usage mistake exits 2 | No |
| `state-restore [--project PROJECT] [--manifest-dir DIR] --endpoint URL --bucket NAME --object KEY --out DIR --key-file PATH` | Rebuild the agent's state from a state snapshot with the saved key, without an agent; the project is the flag, else the manifest in `--manifest-dir` (otherwise discovered from the working directory), else the only project that has the snapshot's environment among the bucket's object keys; the storage credentials come from `KEDGR_S3_ACCESS_KEY` and `KEDGR_S3_SECRET_KEY` | No |
| `prune` | Remove old images and stopped containers now | Yes |
| `destroy --confirm <project/environment> [--volumes] [--allow-recreate] [--tunnel]` | Remove every app, managed ingress, helpers, one-off containers and acquired images of the environment; volumes only with `--volumes`, the tunnel only with `--tunnel` and when clean (admin) | Yes |
| `remove <app> [--volumes] [--allow-recreate]` | Delete an app's services or Compose project, its routes and DNS records, and its state; volumes only with `--volumes` (admin) | Yes |
| `approvals [--all]` | List the changes AI agents have asked for and that wait for a person: id, age, time left, who asked and what; `--all` also lists the decided and expired ones (`read` scope; the plan column needs `deploy`) | No |
| `approve <id>` | Show the plan of a change an AI agent asked for, carry it out as that agent and follow the operation it starts; it refuses to send the approval when it cannot show that plan; it asks nothing more, so the person has read the plan in `approvals` first (`admin` scope, never an agent token) | Yes |
| `reject <id> [-m <reason>]` | Refuse a change an AI agent asked for; nothing runs (`admin` scope, never an agent token) | Yes |
| `authorization deploy [--manifest-dir DIR] [--adopt] [--replace-existing] [--allow-recreate]` | Ask what the agent would decide now for a deploy by this token, with these options and the manifest's `protected` (any scope; needs the release that ships it). It prints one fixed line for the decision and reason (see the user guide, "Ask before you deploy"), or with `--json` the answer of `POST .../authorization`. Exit `0` for every decision, `1` when there is none (no connection, a refusal, an answer it does not understand, or `404` from an older agent: `agent returned HTTP 404: the agent runs an older release than this CLI; upgrade it with kedgr setup`), `2` for a usage error. It repeats only the fixed refusal texts of the route, and otherwise only the status | No |
| `token create <name> [--scope read\|deploy\|admin] [--agent] [--expires <90d\|36h\|date>] [--dry-run]` | Make a token through the agent and print it once; it works at once and the agent keeps only its digest, in its state (`admin` scope, never an agent token; see Tokens) | Yes |
| `token list` | List every token with its scope, agent mark, origin (`config` or `api`), created, expires and last used; never a token or a digest (`admin` scope) | No |
| `token revoke <name> [--dry-run]` | Remove a token made through the API; it is refused at its next request (`admin` scope, never an agent token) | Yes |
| `agent token --project <project> -e <env> [--agent] [--name <name>] [--scope read\|deploy\|admin] [--config <file>]` | Make a token offline and print it once, with its digest and the object to paste into the `tokens` list of the agent's configuration, and a `context add` line for another machine; it needs no agent and no network | No |

For `describe` and `logs`, a bare name matches a managed app key first, then a workload's reference name (`ref.name`). Examples include `shop-prod-db` for a Compose project and `legacy-web` for an unmanaged Swarm service. Use `image:NAME`, `swarm:NAME` or `compose:NAME` to select a workload by kind and reference name.

### TUI

`kedgr ui [-e <env>] [--project <project>] [--config <cli config>]` opens a full-screen live view built for reading first. It reads the same configuration and token as every other command, so a `read` token shows every view; the token is never drawn, logged or written. It needs a terminal on standard input and output and refuses to start without one. It is built with the Charm libraries (Bubble Tea, Bubbles, Lip Gloss, Huh for the confirmations and Glamour for the plans) and works at 80×24 and up; a smaller terminal gets a notice. Colours follow the terminal's light or dark background, and `NO_COLOR` turns them off: every state also has a glyph and a word, so nothing depends on colour.

Without `-e`, `ui` opens a single eligible configured context or offers a picker for multiple contexts. `--project` and `KEDGR_ENV` filter the choices. A manifest project selects the project when `KEDGR_ENV` supplies the environment. The picker lists names absent from the config with a suggestion to use `kedgr context add`; for a name configured at another URL, it names that URL instead. Page Up and Page Down scroll the notices; only configured entries can be selected. A missing hosted listing route leaves configured choices available. An explicit `-e` resolves directly without discovery.

Configured rows are grouped by the `host` label or the validated agent URL with its path prefix. A row shows managed app health and the most recent operation named in the bounded audit history. A failed inventory read shows `health unknown`. An empty audit shows `no operations`, and an audit or operation read that cannot identify the latest outcome shows `last operation unavailable`. Context and identity failures appear as `no token`, `invalid context`, `unreachable`, `HTTP <status>`, or `invalid agent response`.

The picker shows the highlighted context's linked directory or `unlinked`. A links-file failure leaves contexts selectable. Pressing `c` on a dashboard returns to the picker in the same UI invocation, with all contexts in the selected configuration, including after explicit-environment startup. The previous dashboard's requests and streams are cancelled. A newly selected dashboard starts with its own credentials and fresh state.

The picker reads up to four configured contexts concurrently, with each context's own scoped URL and token. Remote-only names receive no status reads. Closing the picker cancels outstanding reads. The `/` filter matches the host or context ID without regard to case. Esc applies the filter while editing, and the query survives status updates and resizes.

The header shows the environment, a badge when it is protected, and the host. Four tabs hold the views:

- **Apps.** A table of the apps with kind, roles, replicas (running/desired), health (`●` healthy, `◐` starting, `✖` unhealthy, `○` none; when an app lists more than one replica, the displayed state is a known health rather than `none`, and at least one listed replica is in that state, it shows the count, such as `✖ 1/3 unhealthy`), version (image tag or short digest) and the age of the oldest newest backup, red when the last run failed. `/` filters by name. `enter` opens the detail of the app: its roles and replicas (state, health, uptime such as `up 3h`, restarts, `task restarts N` for a Swarm replica when above 0, out-of-memory kills), its jobs and its backups. When the agent reports ownership, the last ten deploys and the reasons for failures appear only for managed apps. Older agents without ownership metadata use the workload name for history and actions. `l` follows its logs.
- **Logs.** The picker uses the same names as Apps, shows the same multi-replica health count and shows the Compose project when it differs from the app label. It filters by either name. Selecting an app follows its logs: the last 200 lines and what comes, with the time, the source (role and the first 6 characters of the container id, such as `web.f77449`) and the stream (stderr is tinted). `f` pauses and resumes following, which also pauses when you scroll up. `p` shows the lines of one source at a time: all, then each source in the order first seen, then all again. The pane sanitizes each message to remove escape and control sequences. It shows up to the first 2 KiB of sanitized text, followed by `…[truncated]` if it cuts the text. `/` greps the full retained message with a regular expression (smart case) across the newest 5 000 lines. A line must pass both the replica filter and the grep. `esc` clears both. `kedgr logs <app> --json` returns the full retained text for copying. A dropped stream reconnects with a growing wait and asks only for the lines it has not seen.
- **Server.** In a cluster of two or more servers, a server list from `GET servers` (name, role, state, availability, node and tasks) sits above the host view; selecting a server shows its meters from `stats?server=` and disk usage from `df?server=`, with no drain action. Below it (or full-height on one server): meters for CPU, memory, swap and every mount, the load, the network and disk traffic, a sparkline of the CPU of the last minutes, the Docker disk usage, and the containers sorted by CPU. After the container name, each row shows uptime (computed with this machine's clock), health (`○ no check` when there is no health check) and restarts (Docker's count for a Compose replica; for a Swarm replica the task restarts of its slot) for apps this environment manages, or `-` for other containers (older agents without ownership metadata show values for every listed workload), followed by CPU, memory, network and block I/O; on a narrow terminal the metrics columns drop from the right (block I/O, then network, memory and CPU). The task restarts of a slot (of a server, for a role on every server) are its earlier Swarm tasks, among those Swarm still lists, that are `failed`, `rejected` or `complete` and carry the same task spec as the listed task, so a deploy or a restart that changes that spec starts the count again. Swarm keeps few earlier tasks (`docker swarm update --task-history-limit`, 5 by default, the running one included), so a count of at least the limit less one, or any count above 0 when the limit cannot be read, shows as `N+`; `4+` is the usual ceiling. `ps --json` carries it as `task_restarts` (`count`, and `at_least` when true), separate from Docker's `restart_count`. A Swarm replica from an agent that does not report it shows `-`.
- **Approvals.** The changes AI agents have asked for, the ones that wait first, with who asked and the time left. `enter` shows the request and its plan, and a countdown while it waits; a token without the `deploy` scope sees that the plan is hidden.

The status line shows the connection (a spinner while a request is under way; `agent unreachable — retrying in 4s` when the agent cannot be reached, with the last data kept on the screen and the wait growing from 1 s to 30 s), the deploy lock, the oldest successful backup, the pending approvals and the age of the data. The footer shows the keys of the view; `?` shows them all.

| Key | Action |
| --- | --- |
| `tab`, `shift+tab`, `1`-`4` | Switch tabs |
| `↑` `↓` `j` `k`, `pgup` `pgdn`, `g` `G` | Move and scroll |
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

A terminal read or resize failure prints `ui stopped:` with the reason and exits `1`. A cancelled context exits `130` silently.

The views read the agent API: the apps every 3 seconds, the lock and the number of pending approvals every 5, the approvals every 5 while their tab is open, the history of an app when its detail opens and every 10 seconds after, `servers` every 5 seconds and `df` every 30 seconds on the Server tab (scoped with `?server=` when a server is selected), and two event streams (`logs?follow=1` and `stats?watch=1`, with `?server=` for the selected server) that run only while their tab is open. The views only read: a change is made only through an action, below.

**Actions.** `R` restarts the selected or open managed app, and `b` rolls it back. When the agent marks a workload unmanaged, both keys show `restart and roll back act only on apps Kedgr deploys` in the status line. On the Approvals tab `a` approves and `x` rejects the selected pending request. The footer lists the keys for the current view. Every action goes through one overlay and nothing is sent before the person confirms in it:

1. **Plan.** A restart or a roll back asks the agent for the same request with `dry_run` set, which is the plan `--dry-run` prints; an approval or a rejection reads the requests again and refuses at once when the request is no longer pending or has expired. A roll back first asks which release, in a list of the earlier successful releases from the app's history (id, tag when there is one, short digest, commit, age), the previous one chosen; a restart of an image app with several roles asks which role (the agent restarts one role at a time; a Compose app restarts as a whole).
2. **Confirm.** The plan is drawn as Markdown with Glamour in the colours of the interface, inside a scrolling pane: the facts (app, image and its whole digest, roles, what will happen), what the plan changes when it has a diff, and the full plan as JSON. The detail of an approval on the Approvals tab shows what changes as lines above the rest of the plan, coloured by their mark. Every string of the agent goes into the document inside a code span, so nothing in it can be formatting. For an approval the overlay also shows who asked, how long ago, and a live countdown to the expiry. A Huh confirmation follows, with Cancel as the default. On a protected environment a roll back and an approval also ask for the environment's name, typed exactly (it is case sensitive), in the same form: the confirmation cannot be reached before the name is right. A rejection asks for an optional reason of up to 200 characters. `esc` cancels at any time before the confirmation and sends nothing; the overlay takes every key while it is open.
3. **Run.** The real request is sent with a fresh `request_id`; after a network error `r` sends it again with the same one, so the agent recognizes a retry. The agent can answer with an operation, which is followed; with a held request (the token is an AI agent's on a protected environment), which the overlay reports as "Held for approval <id>" with the command a person runs to approve it; with a result (a rejection); or with a refusal, which is shown with the agent's message and, for a `403` of a token that is too weak, the scope it needs (`deploy` to restart and roll back, `admin` to approve and reject).
4. **Follow.** The events of the operation stream in as a live list with a spinner and the time elapsed, on the same events stream and with the same checks as the CLI; a dropped stream reconnects without showing an event twice. It ends with the result: "Restarted api in 12s", or for a failed, rolled back or recovery-required operation the reason, the command `kedgr diagnostics <operation> -e <env>`, and `d` to open the app. `esc` while it runs closes the overlay and leaves a note on the status line, "operation <id> continues on the agent": the operation is not cancelled. For an operation that can be cancelled (a roll back, and an approved deploy, rollback or run), `c` opens a confirmation, "Cancel operation <id>?" with "Cancel it" and "Keep going", and sends the cancel only when it is confirmed. The agent answers: accepted ("Cancel accepted: the operation is stopping", after which the operation ends as the agent says, "was cancelled · rolled back" with the reason), held for approval for an AI agent token on a protected environment, or refused with its reason ("the deploy already switched traffic"), which leaves the operation going and the key where it was. `esc` in the confirmation goes back.

When an action ends, the apps, the lock, the pending count, the approvals and the open app's history are read again at once. Only one action is open at a time; the views under the overlay go on updating.

### MCP server

`kedgr mcp -e <env> [--config <cli config>] [--manifest-dir <dir>]` runs a local MCP server over stdio that calls the agent API with the token it was given. The token comes only from the environment variable that the CLI configuration names for `<env>`, never from the credential store; use an agent token so its changes can be held for approval. It is never printed and never part of a tool result. Only protocol messages go to stdout; diagnostics go to stderr. `--manifest-dir` (otherwise discovered from the working directory) is where `deploy` reads the manifest, and a Compose app's file, from, exactly as `kedgr deploy` does. The server shares the CLI's HTTP client and request code, so an AI agent sees what a person sees, with the same errors.

At startup, the server lists `execute_resource_command` only when `GET whoami` describes an agent token with the `deploy` or `admin` scope. Otherwise it offers eleven read-only tools and prints one line to stderr explaining why. All three prompts are available in either mode. In read-only mode a direct call to `execute_resource_command` gets the JSON-RPC `invalid params` error for an unknown tool.

Tool names follow those of the Aspire MCP server, so an AI agent can ask a deployed environment the same questions it asks a local run. Each tool returns the agent's JSON as structured content (a list is wrapped in an object, `{"resources": [...]}`) and a short text: a summary line followed by the same JSON, or for `list_console_logs` the log lines. The eleven read tools carry read-only MCP annotations. When available, `execute_resource_command` carries a destructive annotation.

| Tool | Maps to | Inputs |
| --- | --- | --- |
| `list_resources` | `ps --all` | none |
| `list_servers` | `server list` | none |
| `describe_resource` | `describe` | `resource_name` (app key or workload reference name, with `image:`, `swarm:` or `compose:` for the workload behind a shared name) |
| `list_console_logs` | `logs`, without `--follow` | `resource_name` (same name forms as `describe_resource`); `role`, `since`, `grep`; `tail` (default 200, at most 1000) |
| `get_stats` | `stats` and `df` | none; the result has `stats` and `df` |
| `list_deploys` | `history` | `resource_name`; failed deploys carry their `operation_id` and reason |
| `get_deploy_diagnostics` | `diagnostics` | `operation_id` of a failed deploy (needs the `deploy` scope: a `read` token gets the agent's 403 as a tool error) |
| `list_backups` | `backup list` | `backup_name` (optional) |
| `wait_for_resources` | `wait` | `resource_name`; `role`; `timeout` (a duration, at most 10 minutes, default 2) |
| `doctor` | `doctor` | none |
| `list_approvals` | `approvals --all` | none: what became of the changes that were held |
| `execute_resource_command` | `deploy`, `rollback`, `restart`, `backup run`, `restore` | see below |

`execute_resource_command` takes `command`, one of `deploy`, `rollback`, `restart`, `backup_run` and `restore`, and the fields of that command; a field that does not belong to the command, or a missing one, is a tool error before anything reaches the agent.

| `command` | Fields | Scope the token needs |
| --- | --- | --- |
| `deploy` | `resource_name`, `version` (an image app; a Compose app takes none), `dry_run`, `request_id` | `deploy` |
| `rollback` | `resource_name`, `to` (a release id; default the previous one), `dry_run`, `request_id` | `deploy` |
| `restart` | `resource_name`, `role`, `dry_run`, `request_id` | `deploy` |
| `backup_run` | `backup_name` (no `dry_run`) | `deploy` |
| `restore` | `backup_key` (from `list_backups`), `into_volume`, `dry_run`, `request_id` | `admin` |

The result of `execute_resource_command` is one of:

- **Done or failed.** A started operation is followed until it ends, for at most 10 minutes: `{"operation_id", "state", "reason"}` (a backup run has `backup_run_id` and `key` instead). `state` is the agent's: `succeeded`, `failed`, `rolled_back`, `interrupted`, `recovery_required`, or `running` when the bound passed first. Any state but `succeeded` and `running` is marked as a tool error, and the text points to `get_deploy_diagnostics`.
- **Held.** On a protected environment an agent token's change is not carried out (see "Approval for AI agents on protected environments"). The result is `{"status": "held for approval", "approval_id", "expires", "plan"}`, it is not an error, and the text says `held for approval <id>: a person must run kedgr approve <id>`. The AI agent has to tell the person and not retry; `list_approvals` shows later whether it was approved, rejected or expired.
- **Plan.** With `dry_run`, `{"dry_run": true, "plan": ...}`: the plan that `--dry-run` prints. It is never held.
- **Answer lost.** A deploy, rollback, restart or restore carries a request id: a random one, or the `request_id` the call gives (1 to 128 letters, digits, `.`, `_` or `-`, starting with a letter or digit; an empty string, `null` and any use with a dry run or `backup_run` are refused before a request is sent). When the connection drops after the change was sent, the tool sends the same request again, after 1 s and then 2 s, and the agent answers with the operation it already admitted. If every answer is lost, the result is a tool error `{"state": "unknown", "request_id"}` whose text is the connection diagnostic followed by `request id <id>: the agent may have admitted this change; call execute_resource_command again with the same arguments and this request_id to follow it instead of starting another`. A given `request_id` that contains the token is not returned; the text then says to call again with the `request_id` the call gave. Only a failure that may have come after the request reached the agent is resent: the connection closed or reset, or the answer timed out. A request that could not connect, or that failed before it was written, reached nothing; it is sent once and its error names no request id, as are a dry run and a backup run.
- **Refused.** A 400, 403, 409 or other refusal of the agent (the wrong scope, a held deploy lock, an unknown app or a manifest that does not allow the image) is a tool error carrying the agent's message, never a protocol error.

The server offers three prompts over `prompts/list` and `prompts/get`, and advertises the `prompts` capability. The initialize result lists them in its instructions. Each prompt is a fixed recipe over the tools above, filled in with its argument. It only reads: it never calls `execute_resource_command`, and it never calls the agent itself.

- `explain_failed_deploy` (`resource_name`): `list_deploys`, then the newest record with a state of `failed`, `rolled_back` or `interrupted`, then `get_deploy_diagnostics` for its `operation_id`. The answer is the reason, the evidence and a suggested fix. It never redeploys.
- `troubleshoot_resource` (`resource_name`): `describe_resource` (with its drift lines), recent `list_console_logs`, `doctor` and `get_stats`.
- `health_report` (no argument): `list_resources`, `doctor`, `list_backups` and `list_approvals`, one summary of the environment.

Each recipe says what to do when a tool answers 403: the token's scope is too low for it, and the person decides whether to give the token that scope. A recipe that suggests a fix names a separate `execute_resource_command` call when the tool is available, with its usual holds. In read-only mode it names the `kedgr` command a person can run. A prompt name that is not offered, or a missing required argument, is a JSON-RPC `invalid params` error. The recipes are one table in `internal/mcp`, and a test checks that every tool a recipe names is registered.

A client such as Claude Code starts the server itself. With the token in the environment the client runs it in, the entry of a `.mcp.json` is:

```json
{
  "mcpServers": {
    "kedgr": {
      "command": "kedgr",
      "args": ["mcp", "-e", "prod", "--manifest-dir", "/home/me/shop"],
      "env": { "KEDGR_SHOP_PROD_TOKEN": "${KEDGR_SHOP_PROD_TOKEN}" }
    }
  }
}
```

The plan that a `dry_run` of a deploy or rollback returns, and the plan of a held one, carries the release diff (see "Release diff") in its `diff` key. The text of the result also lists it, one line per change under `changes of <app>:`, with control characters shown as `?`.

The configuration file is the CLI's: `{"projects": {"shop": {"environments": {"prod": {"url": "http://127.0.0.1:8443", "token_env": "KEDGR_SHOP_PROD_TOKEN"}}}}}`. Any other stdio MCP client takes the same command, arguments and environment. Make the token with `kedgr token create claude -e prod --agent --scope deploy` (or `--scope read` to let the AI agent only look), so that on a protected environment its changes are held for a person.

## Monitoring, logs and health checks

The agent shows what is happening now and raises alerts. History is kept by an OpenTelemetry backend, if one is configured.

### Metrics

| Scope | Metrics | Read from |
| --- | --- | --- |
| Server | CPU usage and temperature, core count, uptime, memory, swap, load, disk space and total and free inode counts per mount, disk I/O, network I/O | The kernel's `/proc` and `/sys`, and filesystem stats |
| Docker | Disk used by images, containers, volumes and build cache | The Docker API |
| Container | CPU, memory against its limit, block I/O, network I/O, restarts, out-of-memory kills | Control groups and the Docker API |

- Sampled every 10 seconds (proposed).
- The last hour is held in memory for `stats` and the TUI. Nothing is written to disk.
- Samples are exported over OpenTelemetry when the manifest names an endpoint. Without one, Kedgr still shows live metrics and the last hour.
- Operations are exported too, as log records (see below).

```yaml
telemetry:
  otlp_endpoint: http://<collector>:4318
  headers_secret: OTLP_HEADERS   # optional
```

- `headers_secret` names a secret that holds request headers in the standard `OTEL_EXPORTER_OTLP_HEADERS` form, `name=value,name=value`. Backends that require authorization need it.
- The agent runs on the host, so the endpoint must be an address the host can reach, such as a port published on a private address. A Docker service name does not resolve there.
- With an endpoint, the agent also sends **two log records for every operation, of every kind** (deploy, rollback, restart, scale, exec, run, remove and the rest): one when the operation is admitted and one when it ends. They go to the endpoint's `/v1/logs` as OTLP protobuf over HTTP, with the same headers and the same resource attributes as the metrics (`service.name=kedgr-agent`, `kedgr.project`, `deployment.environment.name` as the bare environment, `host.name`). The body reads `<kind> started` or `<kind> <state>`, such as `deploy started` and `deploy rolled back`. The severity is INFO, and WARN when the operation ended as `failed`, `rolled_back`, `interrupted` or `recovery_required`. The attributes are `kedgr.project`, `kedgr.environment`, `kedgr.app`, `kedgr.operation.id`, `kedgr.operation.kind`, `kedgr.version` (the tag, or the short digest), `kedgr.image.digest` (`sha256:` and the full digest), `kedgr.operation.state` (`running` at the start), `kedgr.actor` (the token's name), and, on the end record, `kedgr.operation.duration_ms`. An attribute whose value is not known is left out: a restart has no version or digest, and a deploy that failed before its image was resolved has no digest. A record never holds the operation's output or its reason.
- The records are queued, at most 256, and sent in the background: an operation never waits for the backend. When the queue is full, or the backend does not answer, the records are dropped and the agent logs why, without the headers. Which endpoint they go to is read from the environment's settings when each batch is sent, so the first deploy that turns telemetry on sends its end record and not its start record, and an operation that ends in the same moment the endpoint is removed sends nothing. An operation that ended as `recovery_required` and is later decided, by recovery or by `recovery resolve`, sends a second end record with the final state.

### Logs

- `logs` tails or follows container output straight from Docker, per app, role or replica.
- A text line is the time in UTC, the source and the message. The source is the role and the first 12 characters of the container id (`web.f77449eeec32`), the ones `docker ps` shows; a stderr line is marked `[stderr]`. `--json` prints the records instead.
- `--replica` names a replica by its task id, its container id, or a prefix of at least 6 characters. A shorter prefix matches only a whole id. A prefix that matches more than one replica of the app, on any node, is refused with `bad_request`.
- The agent stores no logs. History and search belong to a log backend the apps send to.
- Image apps get log rotation per service: `max-size: 10m` and `max-file: 3` when the server's default log driver is `json-file` or `local` and the role sets no `logging`. A role's `logging` (`driver` and `options`) replaces it, with any driver. Under any other default driver Kedgr sets nothing, so Docker's own settings apply. Compose apps keep their own logging settings; Kedgr does not rewrite their files. Instead, `doctor` warns (`compose_log_limit`, not critical) about each service of a deployed Compose app whose logs have no size limit: its driver is json-file and neither it sets a `max-size` nor, when its driver is the daemon's default driver, does the daemon's `log-opts` set one. Docker merges the daemon's `log-opts` into a service's logging when the drivers match, so a service that sets only `max-file` still gets the daemon's `max-size`.
- An adopted service's plan lists the logging change its next deploy applies, as a `changes` line.

### Health checks

| Kind | What it checks | Effect |
| --- | --- | --- |
| Container health check | The check declared for a role in the manifest | Gates deploys; an unhealthy container is replaced |
| Probe | An HTTP or TCP check the agent runs on a schedule, against a service name or a public URL | Alert |
| Built-in condition | Disk space, Docker disk usage, memory, restart loops, missing replicas (down), drift from the applied release, overdue backup, silent peer, unhealthy tunnel with managed ingress, a credential refused, missing or about to expire | Alert |

Disk and Docker disk checks warn at 80% of bytes used and become critical at 90%; inode use warns at 95% and becomes critical when no inodes remain free. The more severe result wins, with bytes winning ties. A mount with zero total inodes is judged by bytes alone. These are server checks, shown by `kedgr checks --cluster`; they alert through the server channels configured by `kedgr setup --cluster-alerts`.

**Where a probe runs.** The agent runs on the host, where Docker service names do not resolve and addresses on the shared overlay network cannot be reached.

- A probe against a public URL, or an address the host can reach, is run by the agent itself.
- A probe against a service name runs in the overlay helper: one container per environment on each server, built by the agent from its own static binary as `kedgr-helper:<hash>` (no registry and no internet), attached to the shared network and published on 127.0.0.1 only. The agent gives it probes over a bearer token that it keeps in memory, so a restart recreates the helper with a new token, and a Compose service must join the shared network to be probed.

#### Daily vulnerability assessments

Scanning is independent of deployment and monitor execution. One worker per host uses the server's local time zone and a persisted slot claim. Missed slots are skipped on restart; a skipped DST hour has no run and a repeated hour runs at its first occurrence only. Runs do not overlap. When running managed images are present, the daily run updates the database, then scans each distinct immutable local running managed image once, serially with parallelism one. With no running managed images, it publishes an empty success without starting Trivy. Shared images map back to every current owner. Both running images during rollout are included. Unrelated, stopped, one-off and helper containers are excluded. Trivy uses only local Docker images and vulnerability-only JSON; report identity must match the requested full image ID. Ownership is checked again before publication.

The scanner process tree applies and verifies CPU niceness 19 and idle I/O priority before every invocation, including database updates. Failure to set either refuses the invocation. Agent priority is unchanged. The run budget is one hour, with ten minutes per database update and fifteen minutes per image. Stdout is bounded to 32 MiB and stderr to 64 KiB. One image scan accepts up to 16,384 raw vulnerability records across all results, before filtering and combining. Shutdown cancels and reaps children. Scans never acquire the deploy lock.

Private scanner roots are `/var/lib/kedgr/trivy` and `/var/lib/kedgr-node/trivy`, mode 0700. Persistent `cache/` data remains on its server. Per-invocation `tmp/` directories contain temporary Docker image exports; they are cleaned after success, failure or cancellation, with abandoned files reclaimed at startup. There is no hard temporary-byte quota. Operators need free space for the database, cache and an image export in addition to Docker storage. Storage failures mark coverage incomplete and retain findings. Niceness and idle I/O priority reduce contention without guaranteeing zero impact: scheduler support varies and Docker daemon work can execute outside these priorities.

The agent collects immediately, every minute and on local completion, using fresh inventory independently of report age. Remote exchanges have a five-second deadline each, at most four in parallel, and a 30-second overall collection budget. It persists the reconciled cluster checkpoint before publishing monitor snapshots. Each contribution is bound to server, node identity, workload and immutable image ID. Coverage and replacement history retain separate image IDs. Within a workload, finding counts and samples group matching advisory, package, installed version and fixed version across image IDs, retaining every affected server. Different fixed versions remain distinct findings. Raw reports, image layers and caches stay local.

Environment checks are named `vulnerabilities:<app>/<role or service>`, evaluated every minute and on snapshot changes. Any critical finding is critical; otherwise a high finding with a fix is warning. Complete successful coverage with neither is OK; pending or incomplete coverage without an incident is unknown. Details contain actionable counts, at most three sample findings per kind, fixes and server names, bounded to 512 bytes. The existing CLI text/JSON checks endpoint and TUI app detail Checks section expose only that environment's findings.

Task evidence for image workloads comes from the Swarm manager and is seen, proven absent or unknown. A failed read, or one row without a matching service ID, a task ID, a needed node ID or a state that settles whether the task may still run, makes a service's whole list unknown. A task that Swarm marks `orphaned`, because its server was removed or lost, is seen: it may still run, so it blocks retirement, but it does not make the assessment incomplete. An unknown list leaves the assessment incomplete with the reason `task inventory unavailable`; a running task on an unregistered node leaves it incomplete with `unregistered swarm node`. The detail shows the reason after `coverage incomplete`. An incomplete assessment is never OK and never closes a previous incident.

A workload without a current owner is retired only when the evidence for its last recorded owners is complete and shows nothing that may still run. For an image role that is the task list of the recorded service ID, also after the service was deleted. For a Compose service it is the container list of the agent's server and every registered server. Retirement also needs healthy scanner coverage and a complete ownership read. Otherwise the assessment stays incomplete with `retirement unconfirmed`, or with `task inventory unavailable` when the task list is unknown, and a later complete collection can retire it. Recorded owners serve only as retirement evidence; they never select images to scan. Absence holds for the moment of the read: a service that still exists can start another task later.

Failed inventory, priority, database, timeout, output, report or storage attempts preserve successful contributions and failing monitor state across restarts. Partial collection cannot downgrade an incident or send recovery. A failed collection makes that observation incomplete. The same still-current report plus fresh inventory can restore coverage at the next valid collection without a scan. Missing a scheduled slot while unreachable, or returning after a failure with a changed report or identity, requires a newer successful report. The missed-slot boundary uses collection time, without clock-skew allowance, and the slot and next run of the last valid report observed, including a running scan. Inventory must be no more than two minutes old; a report becomes overdue after its next slot plus the one-hour run budget. A running rescan does not invalidate a still-current successful contribution. An authoritative `scheduled_next` overrides the original next occurrence without changing scan identity, findings or assessment time. On enabled startup, an overdue saved schedule waits for the first bounded refresh before it can create a new alert; established findings and failures remain visible, and a failed refresh ends that wait.

Fresh owner-image pairs prevent a replacement image from inheriting its predecessor's findings or clean assessment. A pending replacement keeps an unresolved previous-image incident explicitly separate from current findings. Recovery requires complete successful assessment of current images. Existing environment notification transitions, reminders and checkpoints apply; same-severity detail changes appear in reminders. Only the agent sends notifications. Disable stops workers and collection, clears the cluster checkpoint and silently retires checks without a recovery. Re-enable requires a fresh successful assessment.

During an image/Compose migration, assessments with the same workload check name share one check. It keeps the highest established severity and separates each kind's findings and retained incident in its details. Recovery requires both kinds to be complete and clean, or the old kind to be retired.

Cluster checks `trivy:<server>` show scanner coverage, last success and next expected run for the agent and registered nodes. Pending and running are unknown, complete coverage is OK, and failed, overdue, incompatible or malformed evidence warns using fixed reasons. They carry no workload findings and use cluster alert destinations rather than environment destinations. A newly registered node stays unknown and pending through unanswered requests until its first valid scanner reply, without a Trivy warning or recovery. A valid pending reply supplies its schedule and ends this grace period. Invalid or refused replies warn immediately, and a previously reporting node warns when disconnected. The separate server connectivity check remains active.

#### Drift

The check `drift:<app>` exists for every deployed app except the ingress connector. It runs every 5 minutes, changes state on its first non-ok result, and is a warning at most, never critical. It reports and never corrects: a deploy brings the app back.

- **The spec of a release.** A role's Swarm service is a function of the applied release: the same function builds the spec that a deploy sends and the spec the check compares with. Its inputs are the manifest stored with the release, the pinned image and tag of the release, the current values of the secrets the manifest reads, the image's own health check when the role sets none, and the daemon's default log driver. The check reads the image and pulls nothing.
- **Image apps.** Each role of the release is compared with the service bound to it. Both specs are compared as an adoption compares them: the service name, the `kedgr.*` labels, the force-update counter, `UpdateConfig.FailureAction` (Kedgr sets it itself, to `"pause"` or `"continue"`, as the "On a failed update" row under "Service defaults" says), a missing `UpdateConfig.Delay` (a stop-first service last deployed by an older agent has none until its next deploy or restart), and what Docker adds on its own are set aside. A field the live service has and the release does not produce, a field the release produces and the service lacks, and a field with another value each give one line, `<app>/<role>: <field> <live value>, release says <release value>`, where an absent value reads `none`. The environment is compared by name: `<app>/<role>: env A, B differ`, and no value is ever shown. A bound service that is missing gives `<app>/<role>: service <name> is gone`.
- **Compose apps.** The check stages the Compose file journaled with the applied release and the manifest's environment, and builds the plan a deploy builds (Compose's configuration hash against the label of each container, with a service's references to other services or containers resolved as Compose resolves them, and the volumes that exist). Each service the plan would recreate, create or remove gives `<app>: service <name> would be recreated`, `created` or `removed`, and each volume it would create gives `<app>: volume <name> would be created`. When the hash Compose computes for a service with references cannot be read (the extra hash run fails or answers invalid output), an existing service with references is reported as `would be recreated`, as a deploy preview shows it. The plan's blockers are not drift.
- **Scaled roles.** A role whose replica count differs and whose service label `kedgr.operation` names a `scale` or a `restart` operation (a restart keeps the scaled count) is reported as `<app>/<role>: scaled to N with kedgr scale`, apart from the drift lines. The check is ok when only such lines remain, and says so in its detail. Any other difference of that role is still drift.
- **States.** Warning with the lines joined by `; ` and cut at 400 characters; ok with `matches release <tag or short digest>`; unknown, which never alerts, while an operation holds the environment lock for the app (read before and after the comparison), and when Docker, the image, a secret or the release cannot be read.
- **Where it shows.** `kedgr checks` shows the stored state. `doctor` runs the comparison when it is asked, so it never shows an age. `describe <app>` and `GET apps/<name>` carry `drift` and `scaled` (lists of lines, left out when empty), computed on request and left out while an operation runs on the app.

#### Configuration

Probes, peers and alerts are part of the manifest, so they are reviewed like code. Monitoring uses the manifest the agent runs from (see Two scopes of the manifest): the environment's settings and the app scope of each deployed app's own release. A probe of the environment changes with a deploy of any app or with `kedgr apply`; a service probe changes with a deploy of its app, and goes back with that app on a rollback. A release or settings the agent cannot read keep the checks that are already running.

```yaml
probes:
  site:
    http: https://app.example.com/health    # or tcp: 10.0.0.5:5432, or service: {app: api, port: 8080, path: /health}
    expect_status: [200, 204]               # default: any status from 200 to 399
    interval: 30s                           # default 30s, at least 5s
    timeout: 5s                             # default 5s, and shorter than the interval
    failures: 3                             # failed runs in a row before the state changes; default 3
peers:
  prod: https://prod.example.com:8443       # the other agent's base URL, with no path
alerts:
  reminder: 4h                              # while a check keeps failing; 0s turns reminders off; every channel
  deploys: failed                           # which deploys and rollbacks send a message: failed (default), all or none; every channel
  telegram:
    bot_token_secret: TELEGRAM_BOT_TOKEN    # the name of a secret that holds the bot token
    chat_id: "-1001234567890"               # quote it; or "@channel_name"
  webhook:
    url_secret: ALERT_WEBHOOK_URL           # the name of a secret that holds the URL, which is often the credential
    headers_secret: ALERT_WEBHOOK_HEADERS   # optional: a secret that holds name=value,name=value
  heartbeat:
    url_secret: HEARTBEAT_URL               # the name of a secret that holds the URL the agent pings
    interval: 1m                            # default 1m, at least 10s
```

- A check changes state after it has failed the configured number of times in a row. Disk, Docker disk, and memory checks recover after ten consecutive passing checks, normally about five minutes. One success recovers other checks at once. Unknown results never alert.
- A service probe runs in the overlay helper. When the helper is not running, or the service cannot be named, the probe is unknown and its detail gives the reason. Its timeout is from 1s to 25s.
- Each peer is asked for `/healthz` every 30 seconds with a 5-second timeout, and is critical after three misses. `/healthz` needs no token and answers `{"ok":true}` and nothing else.
- Built-in conditions always run: disk and Docker disk (warning from 80%, critical from 90%), memory (warning below 10% available, critical below 5%), restart loops of the apps Kedgr manages (three restarts of one replica, or three Swarm tasks that failed or were rejected, within 10 minutes, or an out-of-memory kill; shutdowns, such as a rolling update's old tasks, do not count; unmanaged Swarm services and Compose projects are not checked), and the tunnel when managed ingress is set up.
- Down checks, `down:APP/ROLE` for each role of an image app and `down:PROJECT/SERVICE` for each service of a Compose app, are critical when fewer replicas run and are healthy than the app should run, for two minutes. A replica is healthy when it runs and is not unhealthy. An image role should run the replica count of its Swarm service, so zero is ok. A role whose services are all gone counts as zero of the count it had, and when they were gone before the agent started, as short with `no replicas running` in its detail. A Compose service should run the containers it has, and a service whose containers are gone counts as zero of the count it had. After a restart of the agent that count is not known, and only a service whose down check has an open incident is still expected, if its app is still in the running manifest: the check stays, with `no replicas running` in its detail, its two minutes start again, and the incident neither alerts again nor recovers until the service runs again. A deploy, rollback, restart, scale or remove of the app, or a start of it for a move, after the incident started ends that expectation, as it does without a restart. The checks read the inventory of the restart checks and make no Docker call of their own. No check is judged while a deploy, rollback, restart, scale, remove or ingress operation on its app runs, or for two minutes after it ends; while a destroy runs, no check is judged. Such a check is unknown and never alerts. While a move starts the apps one after another, on the new server or again on the old one, the down checks of an app that the move has not marked as started are unknown with the detail `waiting for its start in kedgr migrate`; an open incident stays open, and a shortfall starts its two minutes again once the app is marked. The exit code of an exited Compose container is read from the status the container list gives, with no extra call, and a container that exited with code 0 is a finished one-shot, the same notion a Compose deploy uses to accept one: it is neither wanted nor down. The detail says what was seen, such as `0 of 2 replicas running`, `1 of 2 replicas healthy (1 unhealthy)`, `exited with code 137`, or `container exited` when the status gives no code. While the first two minutes of a shortfall run, the check is unknown and its detail reads `not yet confirmed`; then it is critical, with ` for Nm` added. The check is also unknown while its app is quiet, and when the inventory is older than six minutes. While the server a Compose app runs on (the one its placement names, or the agent's server) cannot be read, at its node's hello, its container list or a container inspect, the down and restart checks of that app are unknown with the detail `Compose server inventory unavailable`: a shortfall starts its two minutes again at the first read that succeeds, with the replica counts seen before, and an open incident neither recovers nor alerts again. The restart counts of the last ten minutes still apply at that read. When none are left, because the gap was longer or the agent started during it, a role with no issue found is unknown until a read at least ten minutes later, with the detail `watching restarts since the server was read again`, and restarts during the gap are not counted; a loop or an out-of-memory kill seen from then on warns at once. A server that was read and holds no container of the app is a stopped app. The checks of apps on other servers are judged as always, and `server:<name>` reports the server. An unknown result never alerts, so a short gap never sends a recovered message.
- Docker events wake the checks, and the reads decide. The agent reads Docker's event feed (`GET /events`) on one goroutine and asks only for container `die`, `oom` and `health_status` events and service `update` and `remove` events; of the container events it keeps those of the environment's containers (the `kedgr.environment` label) and those of Compose projects. A container event wakes the restart and down checks, and a service event wakes those and the drift checks: the monitor reads the inventory at once and runs the woken checks at once, then once more five seconds later, because Swarm records a failed task a moment after its container dies. Events that come within five seconds of the last early read are merged into the next one. An event changes no decision: every check judges what the read shows, and a lost event costs time, never correctness. While the feed is open the inventory is read every three minutes; while it is not, every minute, as before. After a dropped feed the agent asks again from the time of the last event it saw, with a wait that doubles from one second to 30 seconds, and reads the inventory once when the feed is back. A rollout's waits (for healthy replicas, for the update to complete, for the old tasks to end) poll every 5 seconds while the feed is open and every 500 ms otherwise, and an event of their service wakes them at once and keeps them at 500 ms for three seconds, because Swarm can record a task's state a moment after the event that announces it. A rollout never depends on the feed: its outcome is the same without it.
- Credential checks run too: `registry:HOST` for each registry of the environment's settings that a deployed image app pulls from, and `cloudflare_token` when managed ingress is set up. The monitor asks each one every 10 minutes. `doctor` asks when it runs, all of them at once and for no more than 5 seconds. A check changes state after two answers in a row that are not ok, so a refused credential alerts 10 to 20 minutes after it stops working. One accepted answer recovers it at once. The states are:
  - ok: `accepted`, or `accepted, expires DATE` when the Cloudflare token expires more than 14 days away.
  - warning: `expires in N (DATE): replace it with kedgr secret set NAME -e ENV` when the Cloudflare token expires within 14 days. No registry check warns, because a registry does not say when its password expires.
  - critical: `refused: REASON: run kedgr secret set NAME -e ENV`, or `secret NAME is not stored: run kedgr secret set NAME -e ENV` when the secret is missing. For a registry password the command has `--registry HOST`. REASON is `HOST does not let it pull REPO` for a registry; for Cloudflare it is `Cloudflare does not accept the token: it is wrong, expired or disabled`, or `Cloudflare reports the token as expired` (or `disabled`), or `Cloudflare reports the token as not active` for a status Kedgr does not know.
  - unknown: `could not be asked: REASON`, where REASON is `timeout`, `connection refused`, `unreachable`, `secret unavailable` (the agent could not read the secret from its store), or the HTTP status the service answered, such as `ghcr.io answered HTTP 503 to the request for acme/todo-api`. Unknown never alerts, so an outage of the registry or of Cloudflare is never reported as a refused credential.

  In `doctor` the credential checks are never critical, so they do not make it exit non-zero. No detail, log line or alert holds a credential value.
- A token check, `token:NAME`, runs for each token made through the API that has an expiry, every hour. It is ok (`expires DATE`) until 14 days before the expiry, then a warning: `token NAME expires in N (DATE): create a new one with kedgr token create`. After the expiry it is still a warning, `token NAME expired on DATE: create a new one with kedgr token create`, until the token is revoked. It is not in `doctor`.
- Disk checks cover `/`, the mount that holds Docker's data, and every mount of at least 1 GiB; smaller mounts are skipped.
- Host checks change nothing on the host. `public_ports` and `reboot_required` run every 10 minutes, `oom_kills` and `undervoltage` every minute. `public_ports` lists the TCP ports that listen on an address that is not loopback, private (RFC 1918, ULA or link-local) or on the VPN range (100.64.0.0/10), and the TCP ports that containers publish on such an address. It reads the socket tables of the host and the published ports from Docker. It warns about each unaccepted binding except ports 22, 80 and 443, which it lists without a warning. Accepted bindings, including quiet ports, are included in the complete check detail with ` (accepted)` and do not warn. Each port carries its name where Kedgr knows it, and the agent's own listen port is named `kedgr agent`. The complete check detail says that a listening port is not proof that it is reachable. A source that cannot be read makes the check unknown, which never alerts, unless another port already warns. One published port without a usable protocol or address makes all of Docker's list count as unread; ports from the host sockets are still listed and judged. `reboot_required` warns when `/var/run/reboot-required` exists, and lists the packages in `/var/run/reboot-required.pkgs` when that file exists. A host without the update notifier's package directory does not get the check.
- `oom_kills` and `undervoltage` cover the server that runs the agent. Each warns, never critical, from the moment the agent sees the fault until one hour passes without a new one. The agent keeps both in memory, so they start again when it restarts, and `doctor` shows the same state as the monitor. A source that cannot be read makes the check unknown, which never alerts, unless a fault of the last hour still warns.
  - `oom_kills` reads the kernel's `oom_kill` counter in `/proc/vmstat`. The reading that the agent takes when it starts is the baseline, and a lower value is a new baseline. The counter covers the whole host, including a container killed at its own memory limit. The detail gives the number of kills since the warning began and when the agent last saw the counter rise (`last seen at`), up to a minute after the kill, because the counter has no times. It points to `journalctl -k`, since the counter names no process. A host without the counter does not get the check.
  - `undervoltage` reads `in0_lcrit_alarm` of the hwmon device `rpi_volt` once a second, because the Raspberry Pi's driver shows an under-voltage only until its next poll 2 seconds later. The detail names the power supply or its cable as the usual cause. A host without the device when the agent starts does not get the check.
- An alert is sent when a state changes, and an already delivered public-port incident also alerts on new findings as specified below: 🔴 for critical, 🟠 for warning, ✅ on recovery. Hosted text names `project/environment` immediately after the symbol; a reminder reads `🔁 todo/prod still failing: probe:site: HTTP 503`, and a test reads `🧪 todo/prod test alert from kedgr`. Server reminders for this agent's own host retain `🔁 still failing: server HOSTNAME (PROJECT/ENV, ...)`, naming hosted environments in sorted order; checks for another server keep the bare `server HOSTNAME`. `kedgr alerts test -e ENV` sends a test message to every channel and reports each one.

### Alerts

- Public-port identity is the canonical address and TCP port encoded with `net.JoinHostPort`; IPv4 and IPv6 wildcards are distinct. A changed address or port is a new identity. The port name and publisher annotation are display information only; changing the publisher never changes acceptance or a finding key. A listener without a Docker publication has no publisher annotation. A publication uses ` (published by container NAME from image IMAGE)`, ` (published by a container from image IMAGE)`, ` (published by container NAME)` or ` (published by a container)`, according to which validated fields are available. Docker container names and image repositories are validated independently. The image is the familiar repository name, without a tag or digest; full image IDs and abbreviated IDs matching Docker's resolved image ID are omitted. At display time only, container names longer than 32 bytes become their first 29 bytes plus `…`, and repositories longer than 48 bytes become `…` plus their last 45 bytes. These limits include the ellipsis; the validated identifiers are ASCII, so the cuts preserve UTF-8. Multiple publications on one canonical binding produce one annotation, selected by the lexicographically greatest full image repository and then container name, with both fields from the same publication. Monitoring and live doctor use the same accepted set from the cluster store. Unaccepted warning bindings appear first, then unaccepted quiet ports, then accepted bindings, preserving port/address order within each group. A complete reading with no unaccepted warning bindings is `ok`; a missing source gives `unknown` unless available evidence already warrants `warning`. An accepted binding still visible in host sockets stays accepted if Docker cannot supply its publication annotation. Stored check detail is cut at 512 bytes, and incident alerts and reminders carry that shortened detail. Trailing bindings and the reachability note may be cut off; accepted bindings come last. The final `Not checked: SOURCES.` note, which names each missing source (`host sockets`, `container ports`), is kept whole within the 512 bytes. Live doctor detail is not cut. A finding-only alert names only the new findings and is cut at 4000 bytes. `kedgr checks accept public_ports` prints the complete list.
- A check may supply generic findings as stable keys and display texts independently of detail. A nil inventory provides no inventory; a non-nil empty inventory establishes absence. An incomplete inventory retains absent delivered keys. Only `public_ports` supplies these findings in this change. Once a warning or critical incident has been delivered, a new unaccepted public binding other than the quiet ports 22, 80 and 443 supplies an undelivered key. The first evaluation with an undelivered key sends an immediate alert on the same channels containing only the new findings: `🟠 new finding: SUBJECT CHECK: DETAIL`, or `🟠 new findings: SUBJECT CHECK: DETAIL` for several findings; critical uses `🔴`. Subjects retain the existing server and sorted hosted-environment names. For example, `🟠 new finding: server vps-12345 (<app>/<env>) public_ports: 32798 on 0.0.0.0 (published by container testcontainers-ryuk-01 from image testcontainers/ryuk)`.
- Successful full-incident or finding-only delivery advances the delivered-key checkpoint, including the existing partial-channel-success case. Failed delivery remains eligible under the existing retry backoff. Reordering, renamed display text, publication annotations and unrelated detail changes never introduce a new key. A complete reading silently forgets disappeared findings; their return alerts again. Delivered keys survive agent restarts. Incomplete readings, including Docker unavailability, keep them. Recovery clears them. When upgrading an older agent that was already warning and had delivered its incident, the first check counts each outstanding warning binding as a new unaccepted public binding other than the quiet ports 22, 80 and 443 and sends one `🟠 new finding: ...` or `🟠 new findings: ...` alert containing those findings. Kedgr starts with an empty delivered-finding set and does not reconstruct keys from old alert text or silently mark current ports delivered, because that could hide a port that really is new. After that alert is delivered, the normal finding rules apply.
- Finding alerts work with reminders disabled and never move the reminder deadline. `alerts.reminder` defaults to `4h`; host checks use the server's alert settings. If a finding alert and reminder are both due, the finding alert goes first; the due reminder follows only if finding delivery succeeds. Reminders carry the full stored detail and do not overwrite delivered finding keys. Initial warnings, severity changes, recoveries and undelivered-incident summaries keep their existing forms. Same-severity vulnerability and reboot detail changes retain their existing behavior.
- Alerts go to Telegram, to an HTTP webhook, or to both. `reminder` and `deploys` are set once under `alerts`, for every channel.
- One monitor per agent evaluates disk, Docker disk, memory, public ports, reboot status, out-of-memory kills and under-voltage, and in a multi-server cluster also `server:<name>`, `swarm_managers`, `docker_versions` and each remote server's `disk:<server>:<mount>`. It records the results and delivers state changes and new public-port findings to the server's Telegram and webhook destinations. A token with `read` scope can use `kedgr checks --cluster` from any hosted environment to see the stored checks, where each row's `server` field names the check's server (or is empty for cluster-wide checks `swarm_managers`, `docker_versions`, `telegram` and `webhook`). Ordinary `checks` and `alerts test` use the selected environment. `doctor` checks live host conditions and server credential readiness. If no server destinations are configured, it warns that host problems alert nobody.
- An alert is sent when a check changes state, failing or recovering, and when an already delivered public-port incident gains a new finding, with independent reminders while it stays failing. A recovery that no channel has taken yet is sent before the alert of a newer failure; if that failure ends before either is sent, only its recovery summary goes out.
- A deploy or rollback also sends one message when it ends, as `alerts.deploys` says: `failed` (the default) sends one when it ends as `failed`, `rolled_back`, `interrupted` or `recovery_required`; `all` sends one for a success too; `none` sends none. Which settings decide: for a deploy, the manifest of the request, so a first deploy that fails still alerts; and for a rollback and for an operation that recovery ends after an agent restart, the alert settings the environment stores, which a rollback never changes. Other kinds of operation never send a message.
- The agent makes up to three delivery attempts for a deploy or rollback message. It retries only when every channel fails. It waits 2 seconds before the first retry and 4 seconds before the second. For HTTP 429, the longest valid integer `Retry-After` in seconds replaces that wait, capped at 30 seconds. An HTTP-date uses the default backoff.
- A message holds the project and environment, the app, the tag or short digest, who asked (the token's name, or `NAME (approved by NAME)` for an approved request) and how long it took. For a failure it adds the public reason of the operation, never output of the application, and the command that shows the evidence. For example `✅ todo/prod: api v1.4.2 deployed by ci in 48s`, and

  ```
  🔴 todo/prod: api v1.4.3 rolled back: role web: container never became healthy (last check: exit 1)
  by ci in 48s
  kedgr diagnostics <operation id> -e prod --project todo
  ```

  A rollback that succeeds reads `✅ todo/prod: api rolled back to v1.0.1 by ci in 12s`; a failed one `🔴 todo/prod: api rollback to v1.0.1 failed: ...`. An operation that stopped without finishing reads `interrupted`, and one that needs a person reads `needs recovery`.
- The heartbeat is a dead man's switch, not an alert channel. While the agent runs and Docker answers, it sends one `GET` to the URL of `alerts.heartbeat.url_secret` every `interval` (default 1m, at least 10s), with a 5-second timeout and no retries. Any 2xx answer is an accepted ping; a redirect is not. It is the check `heartbeat`, in `kedgr checks` and `doctor`: ok with `last ping accepted at TIME` after an accepted ping, and unknown, with the reason and when a ping was last accepted, when the URL cannot be reached, answers with another status, or Docker does not answer (no ping is sent then). It is never a warning or critical, so it never alerts: the channel it would use may be down for the same reason the pings stop. The URL is a secret and appears in no log line, detail or error. A new `interval` applies within a minute.
- An operation is alerted once. One that ended as `recovery_required` and is later finished by recovery or by `recovery resolve` sends no second message: the channel heard of the failure when it first ended.
- The message is sent in the background with a 15-second limit, to every channel at the same time. When a channel cannot be reached, or a secret of it is missing, the agent logs that the alert was not sent, naming the channel and never the URL or the token, and the deploy is unaffected. An alert that one channel took counts as delivered, so a channel that is down does not make the others repeat it.
- The webhook gets one `POST` per alert with `kind`, `name`, `state`, `detail`, `since`, `text` and the alert's subject. For a server alert `environment` is empty, the subject field is `server`, the agent's hostname, and the text names `server HOSTNAME (PROJECT/ENV, ...)` when the check is for this agent's own host with hosted environments (otherwise bare `server HOSTNAME`). Environment alerts, deploy reports and test alerts use the `project` and `environment` fields; server alerts omit `project`. `kind` is `check` or `deploy` (`test` for a test alert), `name` is the check or the app, `state` is the state of the check or how the deploy ended, `detail` is the detail of the check, or for a deploy the public reason or the version, `since` is when the state began, and `text` is the line Telegram gets. No field holds application output or a secret value. The URL (`alerts.webhook.url_secret`) and the optional headers (`alerts.webhook.headers_secret`, `name=value,name=value`) are secrets. Any 2xx counts as delivered, and redirects are refused. The monitor retries undelivered check alerts on later runs. Setup restarts the service after a credential write. The fresh monitor retries a pending host alert and preserves completed delivery and reminder history.

### Peer check

Agents in different environments can be named as peers. Each probes the others over the private network and alerts when one goes silent. This covers a server that is completely down, which cannot report itself.

It does not cover all servers failing together or an outage of the private network. Keep one external check on the application's public URL for that.

## Scheduled container commands

Declare a named command under `jobs` in the manifest. Each job can have its own five-field cron schedule, read in the manifest's `timezone` (UTC by default).

```yaml
jobs:
  cleanup:
    app: api
    role: web
    schedule: "30 2 * * *"
    command: ["/app/bin/cleanup"]
```

- Select the app with `app`. For a Compose app, use `service` to select the service. For an image app, use `role` to select the role. The selector can be omitted when the app has exactly one service or role.
- Jobs come from the manifest the agent runs from, which it re-reads every minute, so a changed schedule takes effect at the next minute after the deploy of the job's app. A rollback of the app brings back the schedule of the release it returns to; no other app is touched.
- At each scheduled time, Kedgr runs `command` once. For an image app it runs in a **new container of its own**, of the app's applied release, the way `kedgr run` does: it has the role's environment, the shared network, the role's resource limits and the role's named volumes (the same mounts the role's service has, so the job sees the files the replica writes), and the labels `kedgr.job=<name>` and `kedgr.oneoff=job`. The container is removed when the command ends. The job needs no running replica, so it runs while the role is scaled to 0 or restarting, and a deploy of the app does not touch it: it finishes on the release it started with. A job that writes a volume the role's replica writes shares it with the replica while it runs. For a Compose app the command runs as an exec in the lowest-numbered running container of the service; if the app has several services running and no `service` is named, the run fails and says so. It uses that container's environment and mounts. Include a shell explicitly if the command needs shell syntax. A job has no option to run inside a replica of an image app.
- `timeout` (default `1h`, from `1s` to `24h`) limits a run. A run that exceeds it fails with `timed out after <timeout>`. For an image app the job's container is stopped (SIGTERM, then SIGKILL after 10 seconds) and removed, so nothing of the command is left running. For a Compose app the wait ends but the command may still be running inside the container, because Docker has no way to stop one exec.
- Each scheduled occurrence runs at most once. The agent records the occurrence in its state before it runs, so restarting the agent in the same minute cannot run it twice. Occurrences that pass while the agent is down are not made up.
- Kedgr records each run's start, end, trigger, container, exit status and a short reason, and `describe <app>` and `kedgr jobs` show the last run. A nonzero exit, a missing running container, a run that could not start or a timeout fails the run and raises an alert through the `job:<name>` check, which stays critical until a later run succeeds. When the failed run kept output, the alert's detail ends with `: kedgr job logs <name> shows its output`; the failure of a backup's `before` job says the same. If the job is still running at its next scheduled time, Kedgr skips that occurrence and records the skip with `previous run still running`; a skip never raises an alert. A Compose job's command that outlived its run, at its time limit, by a cancel or by a broken connection to Docker, keeps the job running until Docker says its exec has ended (`GET /exec/{id}/json` says it is not running, or Docker no longer holds it). The agent asks the Docker of the server the command runs on. A command on a server that has left the cluster or is no longer registered counts as ended. While that server's Docker cannot be asked, the skip says `previous run may still be running`, and a manual run is refused with `409` `job is already running`. A backup whose `before` job such a command holds does not wait for it, because nothing bounds the command: the backup run is recorded as failed with `preparation failed: previous run may still be running`, which `backup run` prints and the `backup:<name>` check shows. A deploy whose `backup:` hook runs that backup fails with the hook's usual reason, such as `pre-deploy backup <name> failed: preparation failed`; the full detail is in the backup run. The agent checks at each occurrence or run request, and keeps this in memory only: after an agent restart the command no longer holds the job.
- The `job:<name>` check warns when the first unhandled scheduled slot is past its grace. Grace is the interval to the next slot, capped at one hour. A slot counts as missed once its own grace has passed. The detail is `missed scheduled run at <time>` for one, `missed <n> scheduled runs, the latest at <time> (first at <time>)` for 2 to 100, and `missed more than 100 scheduled runs since <time>` beyond that, with times in UTC. A change of the detail alone sends no alert. The baseline is the greatest retained scheduled occurrence, regardless of status, if it matches the current expression and time zone; a recorded skip handles its slot. Manual and backup-triggered runs do not advance it. If the latest occurrence is absent or incompatible, the baseline is when this agent first saw the current expression and time zone. A schedule or time zone change starts a new sighting. A latest finished failure remains critical. Missed slots are not run to catch up.
- The output of a run that **succeeds** is read and thrown away, so a job may print as much as it likes. The output of a run that **fails or times out** is kept: its last 200 lines, at most 64 KiB, with every managed secret value and every filled `env.template` value replaced by `[redacted]`, sealed in the state like a stored secret (and sealed again by `key rotate`). A job that prints nothing keeps nothing. `kedgr job logs <name> -e ENV` prints the output of the newest run that kept any, or of the run named by `--run <id>`; it takes a `deploy` token, as `diagnostics` does. The record holds the exit code and a fixed reason such as `exit status 3`, `timed out after 5s`, `no running container for db/postgres` or `run failed`. The `before` job of a volume backup runs the same way and keeps its output the same way.
- When the agent is stopped in an orderly way (a restart or an upgrade) while a job runs, the run is recorded as `interrupted` with `agent stopped during the run`. Like a skip, an interrupted run does not raise a failure alert and its scheduled occurrence counts as handled. A run still marked running when the agent starts again, because the agent crashed or was killed, is recorded as failed with `agent restarted during the run`. In both cases a Compose job's command may still be running in its container. The container of an image app's job is removed when the agent starts again.
- Every run is written to the audit log with the job as the caller (`job:<name>`, action `job_run:<name>`, outcome `succeeded`, `failed`, `skipped` or `interrupted`). Jobs do not take the deploy lock, so they can run during a deploy.
- A job with no `schedule` runs only on demand, as preparation for a volume backup or with `kedgr job run <name> -e ENV`. The command starts the run, waits until it finishes or its `timeout` plus 30 seconds passes, prints the status, exit code and reason, and exits 0 only when the run succeeded. It fails at once when a run of the job is already in progress. It takes a `deploy` token, and the audit log records which token asked (`job_start:<name>`).
- `kedgr jobs -e ENV` lists every job with its target, schedule, next occurrence and last run, and takes a `read` token. The next occurrence is shown on the clock of the manifest's `timezone` and in UTC, as in `2026-11-20 02:00 JST (2026-11-19 17:00Z)`. `describe` and `--json` give `next` (an instant in UTC), `next_local` (the same instant with the zone's offset) and `timezone`.
- **Time zone.** A manifest's `timezone` applies to every `schedule`: jobs, backups and the state backup. A wall-clock time that does not exist on a day, because the clocks go forward, is skipped that day. A wall-clock time that happens twice, because the clocks go back, runs once, at the first of its two instants. An occurrence is still identified by its instant, so each occurrence runs at most once as before, and run records, logs and the audit log stay in UTC. The binary embeds the zone database (`time/tzdata`), so the result does not depend on what the server has installed. The overdue checks of backups and of the state backup read their schedule in the same zone. `kedgr apply --dry-run` lists a change of zone as `timezone: UTC -> Europe/Lisbon`.

## Volume backups and restore

Any named Docker volume mounted by a managed app can have a backup, and so can the standard output of a command (see "Command backups"). Declare a backup for each volume to back up, with the source volume, an S3-compatible destination and, for automatic backups, a five-field cron schedule.

### Configuration

This example backs up the `uploads` volume mounted by a service in a Compose app named `files`.

```yaml
destinations:
  offsite:
    type: s3
    endpoint: https://<s3-endpoint>
    bucket: <bucket>
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY

backups:
  uploads:
    app: files
    volume: uploads
    schedule: "0 0 * * *"
    destination: offsite
    prefix: files/uploads
    retention:
      keep: all            # or a number of most recent backups
```

- For a Compose app, `volume` is the key in the Compose file's top-level `volumes` block. Kedgr resolves it using the app's Compose project name and any explicit volume name.
- For an image app, `volume` is the manifest volume name mounted by one of its roles. A role declares mounts under `volumes`, with entries such as `uploads:/app/uploads`.
- Omit `schedule` to run a backup only through `backup run` or a deploy hook.
- **Schedules.** A backup with a `schedule` runs once per cron occurrence (read in the manifest's `timezone`), with the trigger `schedule`. The agent reads the manifest of the deployed apps every minute, so a changed schedule takes effect at the next minute after its deploy. Each occurrence is recorded in the agent's state before it runs and at most once, so restarting the agent in the same minute, or a second process on the same state, cannot run it twice. Occurrences that pass while the agent is down are not made up. If a backup of the same Docker volume is still running at an occurrence, the occurrence is skipped: nothing is recorded, the agent logs `skipped: previous backup still running`, and nothing alerts. A scheduled run that cannot start, such as one whose credentials are gone, is recorded as a failed run so that the backup's check shows why. Every scheduled run is written to the audit log with the backup as the caller (`backup:<name>`, action `backup_run:<name>`, outcomes `started`, then `succeeded` or `failed`).
- `retention.keep` defaults to `all`. Set it to a number to retain that many successful backups for the job.

### How a backup runs

1. If the backup names a job under `before`, the agent runs that command and waits for it to succeed. This applies to scheduled backups, manual runs and deploy hooks. A run of that job already in progress is waited for first; it ends by its `timeout`. A preparation that fails fails the backup with `preparation failed: <reason of the job run>`, and no archive is started. A job that only a Compose command left running by an earlier run holds is not waited for: the backup fails at once with `preparation failed: previous run may still be running` (see "Scheduled container commands").
2. The agent reads the volume through a read-only mount and streams a compressed archive to object storage, hashing it on the way. A failed archive or upload is aborted and never listed as a successful backup.
3. Only after the archive is stored does the agent write its sidecar, then it records the source volume, object key, size, duration and checksum, and applies retention.

A backup of a command's output runs the command in place of steps 1 and 2; see "Command backups".

Backups of the same volume run one at a time: a second one is refused with `409` while one runs, and records nothing. If the preparation job has its own schedule, the backup waits for any active run to finish, then reserves the job until archiving finishes; a scheduled occurrence that arrives in between is skipped.

A failed run is recorded as `failed` with a detail that starts with the step that failed: `preparation failed`, `archive failed`, `command failed`, `upload failed` or `sidecar failed`. A run that the agent's stop cut short reads `agent stopped during the backup`, and one that a crash left running reads `agent restarted during the backup`.

A successful volume backup's detail is empty, or holds these clauses in this order, only those with a count above zero, joined with `; `: `N files changed while archiving`, `N files vanished while archiving`, `N special files skipped` (with `1 file` and `1 special file` in the singular). The counts come from the archive helper's summary. A summary that is missing, cut short or holds a negative count gives no counts and one line in the agent's journal, `volume archive summary unavailable`; the backup still succeeds.

**Which volume.** For an image app, `volume` must be the source of a named-volume mount of one of its roles, and its Docker volume is named `<project>-<environment>_<volume>`. For a Compose app, `volume` is a key of the Compose file's top-level `volumes`, and the agent asks Compose, with the project's stored files, for the Docker name (an external volume has the name it declares). A volume the app does not mount is refused: `backup <name>: volume <volume> is not mounted by app <app>`. A backup of an app that is not deployed is not part of the configuration. Volume backups run on the server that holds the volume (the Compose app's server, or the server of the image role that mounts the volume); on a remote server with a different CPU architecture from the agent's, the helper container runs that server's `/usr/local/bin/kedgr`, mounted read-only over the helper image's binary. A `kedgr node` from before this mount refuses the container, and the run fails with `server <name> runs a different CPU architecture; update Kedgr there with kedgr setup --server <name>, then try again`. A remote server that does not report its architecture is refused before any helper image, volume or container with `server <name> did not report its CPU architecture`.

**What storage holds.** Objects of a backup sit under `<project>/<environment>/<prefix>/<backup>/`, where `<prefix>` is the backup's `prefix` or `<app>/<volume>`:

- the archive `<UTC time>-<run id>.tar.gz`, as in `20261116T100000Z-7.tar.gz`;
- its sidecar `<same name>.json`: `{"format":"berthy-volume-tar-gzip-1","project","environment","backup","app","volume","docker_volume","size","sha256","started","finished","run_id","changed_files","vanished_files","special_files"}`. `changed_files` is the number of files that changed size during archiving. `vanished_files` is the number of entries that were removed between being listed and being read, or replaced by another one as they were opened; a directory that vanished counts once. `special_files` is the number of sockets, devices and FIFOs, which the archive never holds. Older sidecars omit them, and the agent reads an absent count as `0`. `backup list` shows `changed_files` under `CHANGED` and the sum of the other two under `SKIPPED`, painted as a warning when a file vanished; its JSON and the API carry the three apart and leave out a count of zero. The format says what the archive is, so a restore knows what an object holds; a command backup has `berthy-command-gzip-1` and no `volume` or `docker_volume` (see "Command backups"). A sealed backup has `berthy-volume-tar-gzip-sealed-1` or `berthy-command-gzip-sealed-1`, its object ends in `.tar.gz.enc` or `.gz.enc`, and its sidecar adds `key_id` (see "Sealed backups" below). A sealed object cannot be opened with `tar` or `gzip`; it restores only through the agent.

Stored format identifiers retain the name Berthy because existing state, snapshots, backups and DNS records carry those bytes.

The sidecar is written only after the archive was uploaded, so a backup that has one is complete. `backup list` reads sidecars: an archive without one is never listed and never restorable, and neither is a sidecar of another backup, environment or format. The destination's credentials are the secrets named by `access_key_secret` and `secret_key_secret`; without them a run is refused with `backup credentials unavailable`.

**Sealed backups.** With `encrypt: true` the agent seals the stream on the server, between the archive or gzip and the hash, so the sidecar's size and SHA-256 describe the stored ciphertext. The backup key is HKDF-SHA256 of the state key with the info `berthy-workload-backup-1`, named by the state key's 16-hex ID, which the sidecar records as `key_id` (present exactly when the format is sealed). The stored object is:

- a 48-byte header: `BERTHYE1`, the 8 raw bytes of the key ID, and a 32-byte random salt;
- the per-object key: HKDF-SHA256 of the backup key, with the header's salt and the info `berthy-backup-object-1`, 32 bytes, used with AES-256-GCM;
- chunks numbered from 0: chunk `i` seals 64 KiB of plaintext (the last chunk 0 to 64 KiB, and always present, so an empty stream still has one) as the ciphertext followed by its 16-byte tag. Its 12-byte nonce is `i` as an 11-byte big-endian integer followed by a flag byte, `0x01` for the last chunk and `0x00` otherwise;
- every chunk's additional data: the header, then the project, the environment, the backup's name and the object's own key, each as a 4-byte big-endian length followed by its UTF-8 bytes. A sealed object therefore opens as no other object, not even another run of the same backup.

The last chunk is sealed only after the source succeeded, so a failed run never uploads a complete stream. A restore decrypts as it reads and releases only authenticated chunks. A sidecar naming a key the state does not hold is refused, `--dry-run` included, with `backup key unavailable`; ciphertext that does not open (altered, cut, or sealed for another object or key) fails with `backup could not be decrypted`, removes the new volume, and never starts a restore command. A storage failure is never reported as a decryption failure. One while opening the backup fails with `backup storage unavailable` before anything is restored; a command restore cut later fails the same way. A cut during the extraction of a volume restore fails with `restore failed` and removes the new volume. `key rotate` keeps the retired backup key, sealed with the new state key, in the state's `backup_keys` table, which state snapshots carry, so the saved current key and the latest snapshot restore every sealed backup.

**Retention.** `keep: all` (the default) deletes nothing. `keep: N` deletes, after a successful run, all but the `N` newest backups that have a sidecar for this backup, the archive first and then its sidecar. Objects without a sidecar of this backup are never touched. A failed deletion is logged and does not fail the run.

A volume archive reads files as they are encountered. For apps that need a consistent set of files while writes continue, use a preparation job to write a consistent export to a dedicated volume.

### Command backups

A backup has exactly one of `volume` and `command`; `config validate` refuses both, and neither, with the file and line. With `command` it runs a command and keeps its standard output, which is how a database is backed up without a dump volume, a `before` job or disk space on the server.

```yaml
backups:
  main-db:
    app: postgres
    service: postgres          # a Compose app; an image app names role instead
    command: ["sh", "-c", "pg_dump -Fc --no-acl --no-owner -U \"$POSTGRES_USER\" \"$POSTGRES_DB\""]
    timeout: 1h                # default 1h; from 1s to 24h
    schedule: "0 0 * * *"
    destination: offsite
    retention:
      keep: 14
```

- **Where the command runs.** It runs as a job does. A Compose app's `service` names the service whose running container the command is executed in (it may be left out when the app has one service). An image app's `role` (which may be left out when the app has one role) names the role whose environment, limits and named volumes a new container of the app's applied release takes; the container is attached before it starts, is created without a log driver so Docker keeps no copy of the output, is stopped when the run ends before the command does, and is always removed. `role` and `service` cannot be combined, and they, `timeout` and `command` do not belong to a volume backup. `before` does not belong to a command backup.
- **The stream.** The command's standard output is compressed with gzip, hashed with SHA-256 and uploaded as it is written, through a pipe, so nothing is written to the server's disk. The object is `<project>/<environment>/<prefix>/<backup>/<UTC time>-<run id>.gz`, where `<prefix>` is the backup's `prefix` or `<app>/command`, and its sidecar `<same name>.json` has `format` `berthy-command-gzip-1`, with the size and SHA-256 of the stored object. A sealed command backup ends in `.gz.enc` and has `berthy-command-gzip-sealed-1`: the gzip stream is sealed as "Sealed backups" says. The command runs under its `timeout`, with 1 hour as the default; the upload has none beyond the agent's.
- **Failure.** A command that exits non-zero, writes no standard output, runs out of time or cannot run (a Compose app with no running container of the service), and an upload that fails, abort the upload: the multipart upload is aborted, no object is left, and no sidecar is written, so the backup is never listed. The run is `failed` with the detail `command failed: <how it ended>: <the end of its standard error>`, such as `command failed: exited with code 3: pg_dump: error: connection lost`. The standard error is the last 200 lines the command wrote, with every managed secret value replaced, cut to what fits the 512 bytes of a run's detail, and empty when the secrets cannot be read. The detail of an encrypted backup is `command failed: <how it ended>` alone: the command's output could hold the plaintext it was dumping. The backup's check shows it as for a volume.
- **The rest.** Schedules, retention, the `backup:<name>` check with its overdue and size rules, `backup run` and the `backup:` deploy hook work as for a volume. A command backup runs one at a time, and a second is refused with `409`.

### Safety checks

Each backup of the deployed manifest has a check named `backup:<name>`, run every 60 seconds, which alerts on its first non-ok result, like a job's check. A run that an agent stop or restart cut short does not count for it.

- **Failure.** The newest finished run failed: critical, with its detail (`preparation failed: exit status 3`, `upload failed: access denied`, `backup credentials unavailable`). A later success clears it.
- **Overdue backup.** For backups with a schedule: critical, `overdue: last success <time> (expected by <time>)`, when the time is later than the first occurrence after the newest success plus a grace. The grace is the interval between that occurrence and the next one, at most one hour: an hourly backup is overdue 2 hours after its last success, a daily one at 02:30 one hour after 02:30 the next day. A backup that never succeeded counts from when the agent first saw it, and until then reports unknown `not run yet`, which never alerts.
- **Changed or vanished files.** Warning, with the run's whole detail (for example `2 files changed while archiving; 3 special files skipped`), when files changed size or vanished during the newest successful volume backup. This warning takes precedence over a size anomaly. A later success with neither clears it. Special files alone are normal and don't warn.
- **Size anomaly.** Warning, `size dropped to N% of the previous backup`, when the newest success is under half the size of the one before it.
- Otherwise ok: `last success <age> ago, <size>`.

**Where ages show.** `describe <app>` and `ps` (in JSON) list the app's backups with `last_success`, `age`, `size`, `last_status` and, after a failure, its `detail`. `doctor` has one check per backup that shows the monitor's state and detail; a backup in trouble does not make the doctor exit non-zero, because it is an alert and not a fault of the agent.

### Restore

- `kedgr backup list -e prod` shows what is in object storage, with the key of each backup.
- `kedgr restore <key> --into <volume> -e prod` takes an `admin` token. It is an operation of kind `restore` under the deploy lock, with events like `remove` and `destroy`, and the audit log records it with the token that asked. It streams the archive from storage into a new Docker volume on the server where the target volume belongs now (according to the currently recorded manifest), preserving file permissions and ownership, and compares the SHA-256 and size it read with the sidecar's. On a remote server with a different CPU architecture the helper runs that server's own binary, as for a backup; an older `kedgr node` there fails the operation with `server <name> runs a different CPU architecture; update Kedgr there with kedgr setup --server <name>, then try again` and the new volume is removed. A remote server with an unreported CPU architecture is refused with `server <name> did not report its CPU architecture`. A mismatch fails the operation with `backup checksum mismatch` and removes the new volume. Choose an unused name: a volume that exists is refused, and so is a key whose sidecar is missing.
- `--dry-run` checks that the key names a backup with a valid sidecar and that the volume does not exist, and shows the backup it would restore.
- `backup list` and `restore` read the backups of the newest release of every app that was ever deployed, and the destinations of the environment's settings, whether or not the app is still deployed, so backups stay restorable after `kedgr remove` or `destroy`. Running a backup needs the app deployed.
- The volume a restore creates carries the label `kedgr.restore-operation=<operation id>`. If the agent stops or crashes during a restore, the operation ends `interrupted`, and the recovery at the next start removes the restore container the agent left and the volume that carries that operation's label, and no other volume. If it cannot remove the volume, the operation says so: remove it and run the restore again.
- When the agent starts it also removes the archive and restore containers that a killed agent left running in its environment. A multipart upload that a killed agent left in storage is not removed; a lifecycle rule on the bucket that aborts incomplete uploads does that.
- Inspect the restored volume before mounting it in an app. If it contains an export, use the app's own restore command to import it.

### Restore into a command

`kedgr restore <key> --exec <app> [--service <name> | --role <name>] [--timeout <d>] [--dry-run] -- <command>...` streams a command backup, decompressed, into the standard input of a command. It takes an `admin` token and is an operation of kind `restore` under the deploy lock, audited like `restore --into`.

- `--into` and `--exec` are exclusive. `restore --into` refuses a command backup with `this is a command backup; restore it with --exec`, and `--exec` refuses a volume backup with `this is a volume backup; restore it with --into`.
- The target is checked before the lock is taken, as a job's is: the app is deployed, `--service` is for a Compose app and `--role` for an image app, and a Compose app has a running container of the service. The command runs as a job does, in that container or in a new container of the applied release, with its input attached, and under the `--timeout`, `1h` by default.
- **The checksum comes first.** The agent reads the object from storage to its end, hashing it, and compares its size and SHA-256 with the sidecar's. A mismatch fails the operation with `backup checksum mismatch` before the command starts, so the command never sees bytes that are not what was stored. Only then does it read the object a second time and stream it, decompressed, into the command, and the second read is compared too. This costs a second read of the object and is chosen over loading data that may be damaged. Nothing is staged on the disk of the server.
- A command that exits non-zero, runs out of time or cannot run fails the operation with `restore command failed`, with a reason that says how the command ended and its last line of output, and one `step` event for each of its last 20 lines, with secret values replaced. A command fed an encrypted backup gets neither: its reason says only how it ended, because its output could echo the decrypted backup. If the agent stops during the restore, the operation ends `interrupted` with `restore interrupted; the command may have loaded part of the backup`, since what the command did with the part it received cannot be told.
- `--dry-run` shows the backup, where the command would run and the command, and starts nothing.

`restore --exec` is not an MCP command: `execute_resource_command` restores into a volume only.

### Example: PostgreSQL dump

The dump command is the backup. The example uses the `postgres` app of the base manifest, a Compose app whose `postgres` service has `POSTGRES_USER` and `POSTGRES_DB` in its environment, and the `offsite` destination above. Nothing else is needed: no dump volume, no job, no file on the server.

```yaml
backups:
  main-db:
    app: postgres
    service: postgres
    command:
      - sh
      - -c
      - pg_dump -Fc --no-acl --no-owner -U "$POSTGRES_USER" "$POSTGRES_DB"
    schedule: "0 0 * * *"
    destination: offsite
    prefix: postgres/myapp
    retention:
      keep: 14
```

The agent runs `pg_dump` in the running `postgres` container and sends its output to storage as it is written. If `pg_dump` fails halfway, nothing is kept and the backup's check goes critical with its error. The `backup: main-db` deploy hook takes a fresh dump before migrations in the same way. To recover, load the backup into a scratch database of the running container, and look at it:

```console
$ kedgr restore postgres/myapp/main-db/20261116T000000Z-7.gz -e prod --exec postgres --service postgres \
    -- pg_restore -U todo -d todo_check --no-owner
```

A volume that holds a consistent export still works for what a dump command cannot reach: a `before` job writes the export to a dedicated volume, and a volume backup uploads it.

### Credentials

- The storage credential is scoped to the backup bucket only and lives in the agent's secret store.
- Consider a retention lock on the bucket, so a compromised server cannot delete backup history.

### Agent state

The agent's SQLite file holds its operations, releases, audit log, checks and secrets. The agent uploads a copy of it to object storage daily. That upload is a SQLite snapshot that contains sealed secret values, with a separate metadata sidecar. Secret values stay sealed, and the key file is not uploaded, but SQLite metadata such as operation actors and secret names can still be read without the key. Remote `kedgr setup` (`cli_key`) reads the configured key under the existing reader rules and saves a copy on the operator's machine; keep another in a password manager or the provisioning tool's vault. Rebuild a server from its provisioning, `kedgr setup --key-file <saved key>`, the agent state and the volume backups.

**Encryption key.** Every sealed value says how and with which key it was sealed: one version byte (`1`: AES-256-GCM), an 8-byte key ID, the 12-byte nonce, then the ciphertext and tag. The key ID is the first 8 bytes of SHA-256 over `berthy-state-key-id`, a zero byte and the key, shown as 16 hex characters, so no key material is stored. `kedgr key id FILE` prints this ID for a key file, and nothing else: it works locally, without a manifest, configuration, credential store or agent, and reads the file as the agent does (on Linux and macOS a regular file of 32 bytes, owned by the user who runs the command, with mode `0600`). The version and the key ID are part of what the tag covers, so a header cannot be swapped. A value whose key ID the agent does not hold fails with `sealed with a key this agent does not have (key <ID>)`; a value of another version fails as an unknown format. Nothing is in production, so there is no reader for the format before this one: a state sealed the old way does not open. Sealed values are the secrets, the held requests and the digests of their plans, the journaled steps (before, desired and receipt), the diagnostics and the key check.

`kedgr key rotate -e ENV [--dry-run]` (`admin` scope, never an agent token, which is refused with `403` and `an agent token cannot rotate the state key` before approval is considered, on every environment) replaces the key:

1. It refuses with `409` while an operation runs or the deploy lock is held, and with `500` `key_rotation_incomplete` while `<key>.next` exists or its absence cannot be established: an earlier rotation is not settled, and the state may be sealed with the key in `<key>.next`, so a rotation never replaces or removes that file. What the key file holds never refuses a rotation, which is the only operation that writes the key in use back to disk. A key file that does not hold that key, as after it was replaced under the agent, is copied to `<key>.displaced.<id>` (the ID of the key it holds) or `<key>.displaced` (a file the agent could not read as its key, which may still hold a key, even the one in use, and is kept and protected like one) and never deleted; when that name is taken, or the key file is not a regular file (a directory or a symlink) or cannot be opened, the rotation refuses with `key_rotation_incomplete`. With `--dry-run` it stops there after counting the sealed values.
2. It copies such a key file to its displaced name (a new file, synced) and then writes the key in use to `<key>` through a temporary file renamed over it (mode 0600, synced), so at every instant `<key>` holds either what it held before the rotation or the key in use. Then it writes a new random key beside the key file as `<key>.next` (mode 0600, synced).
3. In one transaction it seals every sealed value again with the new key, each under its own record, seals the key check, and records `key_rotate` in the audit log with the token that asked. Nothing else seals or opens a value while this runs.
4. It copies the old key to `<key>.prev`, renames `<key>.next` to `<key>` and swaps its keys in memory. The agent opens a value with the key its header names, so the previous key opens anything still sealed with it.

Before the key in use written in step 2 is durable, a crash keeps the key files as they were before the rotation, plus any displaced copy: if `<key>` held another key or was missing, it still does, and `Open` cannot start until the operator acts, as before the rotation. After that write, the key check says which key the state is sealed with, so a crash leaves a state that `Open` settles from `<key>`, or from `<key>.next` once it is staged. When the check names the key file, a `<key>.next` is the leftover of a rotation that did not commit and is removed. When it names `<key>.next`, the rotation committed and the agent finishes the renames. From that write on, the key file exists at every step. A rotation removes its `<key>.next` only when it fails before it commits; a commit that reports an error may still have applied, so it leaves the file for `Open` to settle. Until then the running agent opens values with both keys and seals with neither: a request that stores a secret is refused with `key_rotation_incomplete`, a request that needs an approval is refused, a state snapshot fails, a move does not start, an operation that journals its steps fails, and a failed job is recorded without its output.

The previous key is deleted after a state snapshot made with the current key succeeds. The agent answers with the IDs of the old and the new key, how many values it sealed again and where the key file is, never a key. The CLI prints the command that copies the new key off the server. The next `kedgr setup` run saves the new key on the operator's machine and keeps the copy of the old one. The doctor shows a `state_key` check while a previous key is kept. `setup --key-file` never replaces a key on the server: a rotation happens only through the agent. The agent's user owns `/var/lib/kedgr`, where the key and its two companions live.

**Configuration.** The environment's settings may have one `state_backup` block, which a deploy or `kedgr apply` writes. It belongs to the environment, so it stays in force whatever apps are deployed:

```yaml
state_backup:
  destination: offsite        # a key of destinations, as for volume backups
  prefix: berthy-state        # optional; under <project>/<environment>/; the default is berthy-state
  schedule: "17 3 * * *"      # optional; cron in the manifest's timezone; the default is daily at 03:17
  keep: 14                    # optional; from 1 to 1000; the default is 14
```

The destination must exist, the schedule must parse, `keep` must be from 1 to 1000, and each segment of the prefix may hold only letters, digits and `._@+=-`, with no `.` or `..` segment. Removing the block stops the snapshots and removes the check.

**What storage holds.** A snapshot is a consistent copy taken with SQLite's `VACUUM INTO` while the agent keeps running. The agent writes it to a private temporary directory, uploads it and removes the directory. Each snapshot is an object `<project>/<environment>/<prefix>/<UTC time>.db`, as in `todo/prod/berthy-state/20261116T031700Z.db`, with a sidecar `<same name>.json`: `{"format":"berthy-state-sqlite-2","project","environment","schema_version","key_id","size","sha256","created"}`, where `key_id` names the key that opens the snapshot. The sidecar is written only after the snapshot was uploaded, so a snapshot that has one is complete. A failed snapshot, upload or sidecar is recorded as `failed` with a detail that starts with its step, and a failed upload leaves no sidecar.

**When it runs.** The schedule runs a snapshot once per occurrence, read in the manifest's `timezone`. Each occurrence is recorded in the agent's state, so a restart never takes it twice. Occurrences that pass while the agent is down are not made up. An occurrence that finds a snapshot still running is skipped and logged, and raises no alert. A scheduled run is audited as the actor `state-backup`.

**Retention.** After a successful run the agent deletes all but the `keep` newest snapshots that have a valid sidecar for this environment, the snapshot first and then its sidecar. Other objects under the prefix are never touched.

**Check.** While the block exists, a `state_backup` check runs every 60 seconds and alerts on its first non-ok result. It is critical when the newest run failed, with its detail, such as `upload failed: access denied`. It is also critical when the occurrence after the last success, plus two hours, has passed: `overdue: last snapshot <time> (expected by <time>)`. Before any success it is unknown, and it becomes critical once the first occurrence after the agent first saw the block, plus two hours, has passed. Otherwise it is ok: `last snapshot <age> ago, <size>`. The check appears in `kedgr checks`.

**On demand.** `kedgr state-backup -e ENV [--config CONFIG]` takes an `admin` token. It starts a snapshot, waits for it to finish, prints its key, size and checksum, and exits 0 only when it succeeded. The audit log records the token that asked. A request made while another snapshot runs is refused with `409`.

**Restore.** The procedure needs neither the agent nor its server:

1. On the new server, install the Kedgr binary (any build; setup replaces it later) and save the key to a file that only root can read (mode 0600). Do not run setup yet: it would start an agent with an empty state.
2. Set the storage credentials in the environment: `KEDGR_S3_ACCESS_KEY` and `KEDGR_S3_SECRET_KEY`. Flags never carry them.
3. Run `kedgr state-restore --project todo --endpoint <URL> --bucket <NAME> [--region <R>] --object todo/prod/berthy-state/<time>.db --out /var/lib/kedgr/environments/todo/prod/state --key-file ./kedgr.todo.prod.91c0aa11bb22cc33.key`. It downloads the snapshot and its sidecar, checks the size and SHA-256 against the sidecar, and opens the result with the key. It prints the environment, the schema version and the names of the stored secrets, never their values. It reads the sidecar first and compares the ID of the key file with its `key_id`: another key exits non-zero before the download, with `the snapshot needs key <ID>; <file> is key <ID>`, and leaves nothing behind. After a key rotation, a snapshot from before it needs the old key. The output directory is created with mode 0700 when it is missing, and must otherwise be empty.
4. From your own machine, run `kedgr setup -e prod --project todo --host <user>@<server> --listen <address>:<port> --key-file ~/.kedgr/keys/kedgr.todo.prod.91c0aa11bb22cc33.key`, with the key from where you keep it. Setup makes the managed parent directories traversable by the `kedgr` user, keeps the restored state in `/var/lib/kedgr/environments/todo/prod/state`, and gives it to that user, installs the saved key, writes the configuration and starts the agent, which opens the state. Secrets, deploy history, the audit log and the tokens made through the API are back, so a CI token or an AI agent's token still works. Only the first `admin` token lives in the agent's configuration, so setup makes a new one. A confirmed credential-store save suppresses it by default; if the save is unavailable or unconfirmed, setup prints it, and `--show-token` prints it as well. Volumes come back separately from the volume backups with `kedgr restore`.
5. A key that does not open the state shows up as the agent failing to start: setup fails at `service` with the agent's log lines, and the agent is left stopped.

### Limits

- Recovery starts from the latest successful backup or from the export it contains. Missed or failed runs increase the amount of data that may be lost.
- A snapshot whose upload a crash cut short before its sidecar was written is never listed and never removed. Delete such an object by hand after checking the bucket.
- Keep-all means storage grows without bound. A lifecycle rule on the bucket can cap it later.
- A scheduled restore drill into a throwaway container is planned after v1.

## Security and guardrails

The agent controls Docker, which is equivalent to root on the server, so its API is reachable only over the private network and every call carries a scoped token.

### Network

- The agent listens on one configured address and refuses to listen on all interfaces. That address is the server's `kedgr_address` when set, else its `address` (or an explicit `--listen`); Docker Swarm keeps advertising and joining on `address`.
- The API is plain HTTP in v1 and relies on the private network for encryption, as a WireGuard-based VPN provides.
- Compose apps that publish a port bind it to a private address, never to a public one.
- A registered server's `kedgr node` listens on the same Kedgr address rule (`kedgr_address` when set, else `address`), for the agent's server alone. Its token is root on that server; see "What a node token can do" under Registered servers and kedgr node.

### Tokens

Each token belongs to one environment and one scope.

| Scope | Allows |
| --- | --- |
| `read` | `ps`, `describe`, `logs`, `stats`, `df`, `history`, `wait`, `doctor`, `audit`, `backup list`, `ingress status`, `checks`, `checks --cluster`, `jobs` |
| `deploy` | Everything in `read`, plus `diagnostics`, `job logs`, `deploy`, `promote`, `rollback`, `restart`, `scale`, `backup run`, `ingress apply`, `lock acquire`, `lock release`, `job run`, `cancel`, `job cancel` and `alerts test` |
| `admin` | Everything in `deploy`, plus secrets, `versions` and image lookup (human only, never an agent token), `exec`, `run`, `prune`, `restore`, `key rotate` and `checks accept public_ports` (human only, never an agent token), `approve`, `recovery resolve`, `stateful clear`, `remove`, `destroy`, recreating stateful apps, taking over existing routes and DNS records, and token management |

- CI holds a `deploy` token for each environment it deploys to.
- AI agents get `read` tokens by default.
- A token can be marked as an **agent token** (`"agent": true` in the agent's configuration, `--agent` when it is made). The mark does not change the scope: an agent token with the `read` scope reads, and one with `deploy` or `admin` can ask for the changes of that scope. What changes is that on a protected environment its changes are held for a person (see below). An agent token can never approve, reject or accept public ports, whatever its scope. Public-port reads remain available with read scope; acceptance gives no access to server alert credentials.
- `approvals` needs the `read` scope, which lists each request without its plan; the plan, which can repeat a command line, is shown only to a token with the `deploy` scope or higher. `approve` and `reject` need the `admin` scope and a token that is not an agent token.
- `kedgr setup` creates the first `admin` token. The agent stores only its digest. Setup saves the value on this machine, or shows it if the save is unconfirmed or unavailable; `--show-token` also shows it.
- **Two sources.** A token is defined in the `tokens` list of a hosted environment's entry in `agent.json`, or in that environment's state. The list holds the tokens that `kedgr setup` writes (the first admin token and the ones `--new-token` adds) and tokens made by hand with `kedgr agent token`; they never expire and cannot be revoked through the API. Every token made through the API is in the state. The agent builds one set from both for that hosted environment, and authentication, authorization, the approvals and the revoke guard all use it. Every hosted environment has state and a key; the list is still the home of the tokens setup writes. Token names are unique across both sources, with the same rule as `kedgr agent token --name`: letters, digits, dots, dashes and underscores, at most 63 characters, starting with a letter or a digit.
- **State.** `tokens` holds the name, digest, scope, agent mark, creation time and optional expiry of each API token; `token_use` holds the time each token (of either source) was last used, by digest. The value is generated by the agent (`bty.<project>.<environment>.<64 hex>`), returned once in the answer to the create and never stored or logged. A state snapshot holds both tables, so a server rebuilt with `state-restore` keeps its tokens.
- **The API.** `GET /v1/projects/<project>/environments/<env>/tokens` lists `[{name, scope, agent, origin, created, expires, last_used}]`; the digest is never shown, and `created` is absent for a token of the file. `POST .../tokens` with `{name, scope, agent, expires, dry_run}` makes a token and answers `{name, scope, agent, expires, token}`; `expires` is an RFC 3339 time in the future, and the CLI turns `90d`, `36h` or a date into one (a date is the start of that day in UTC). `DELETE .../tokens/<name>` with an optional `{dry_run}` revokes one. A dry run answers the plan and changes nothing. `list` needs `admin`; `create` and `revoke` need `admin` and a token that is not an agent token. `GET .../whoami` accepts any valid token for the environment and returns only that token's `{scope, agent}` without requiring approval.
- **An agent token never manages tokens.** `create` and `revoke` by an agent token are refused with `403 an agent token cannot manage tokens`, before any approval is considered: the request is never held, on an unprotected environment either, so an AI agent cannot mint access. An agent token with `admin` scope may list.
- **Revoke.** A token of `agent.json` answers `409 token <name> is defined in /etc/kedgr/agent.json; remove it there`. A name that is not a token answers `404`. Revoking the last admin token is refused with `409`: the admin tokens that count are those that are not agent tokens and have not expired, in either source, and the check runs in the same transaction as the delete. `kedgr setup --new-token` stays the way back when every admin token is lost.
- **Effect.** A created token works at its next request, and a revoked one is refused with `401` at its next request, with no restart. A token that has expired is refused with `401` at its next request. An approval held by a token that has since been revoked or has expired can no longer be approved: approving it marks it `failed`. If the state cannot be read, a token of `agent.json` still works and any other token is answered `503`.
- **Last used.** The agent records the time a token was used, at most once a minute for each token (it remembers in memory when it last wrote). A token that was never used has no time.
- **Audit.** `token_create:<name>` and `token_revoke:<name>`, recorded in the same transaction as the change, with the name of the token that asked. No token value is ever in the audit log.
- **Expiry.** Optional. A check `token:<name>` of each token that expires warns 14 days before the expiry, `token <name> expires in <age> (<date>): create a new one with kedgr token create`, and still warns after the expiry until the token is revoked.
- The CLI configuration stores each agent's address and token variable name, never the token itself. The variable wins; when empty, CLI commands look for a token saved for the same agent, project, environment and variable in the OS credential store. `KEDGR_TOKEN_STORE=none` disables that lookup. MCP reads only the variable.

### Setup access

`kedgr setup` and `kedgr migrate` are the only commands that need a shell on a server, so what they do there is held to the server's own access controls instead of Kedgr's tokens.

- They use the operator's own SSH client and configuration. Keys, SSH agents, jump hosts and host key checks behave as they do for `ssh`.
- Kedgr never stores an SSH key, a password or a `sudo` credential.
- They need SSH key login and root or passwordless `sudo` on the server. No Kedgr token can run their server steps, and neither is available through the API or MCP. `migrate` also needs a person's `admin` token for the agents it moves the environment between.
- The agent's audit log does not record the server steps, because they run outside the agent; the server's SSH and `sudo` logs do. The agents' audit logs do record the changes `migrate` asks them for.
- The Docker install script and a downloaded Kedgr release are fetched over HTTPS from their publishers (a mirror named by `KEDGR_RELEASE_URL` may use plain HTTP on a loopback or private address only). Before a downloaded release is installed, the CLI verifies that `checksums.txt.sig` signs the release's `checksums.txt` for that version with a release key built into the CLI. The server then checks the binary against the digest the CLI took from that file. Someone who can replace release files cannot make setup install another binary without the release key. Each release binary also carries a GitHub build provenance attestation that operators can check with `gh attestation verify`. A `--binary` file is not checked beyond its format.

### Approval for AI agents on protected environments

An environment is protected when the agent's configuration says `"protected": true` or when a protected deploy has marked it.

1. An AI agent's token is marked as an agent token when it is made: `kedgr token create claude -e <env> --agent --scope deploy` makes it through the agent, and `kedgr agent token --project <project> -e <env> --agent --name claude --scope deploy` prints the token and the object `{"name":"claude","digest":"...","scope":"deploy","agent":true}` for the agent's `tokens` list. An agent token cannot make or revoke tokens (see Tokens).
2. On a protected environment an agent token's request that changes something is **held**: the agent checks the token and its scope as always, then stores the request instead of carrying it out and answers `202` with `{"approval_id", "expires", "plan"}` and the header `Kedgr-Approval: pending`. Nothing else changes: no operation starts, and the deploy lock is not taken. Every route that changes something is held: deploy, rollback, restart, scale, exec, run, prune, remove, destroy, restore, ingress apply, secret set, secret generate, declared secret generate, secret import and delete, lock acquire and release, backup run, job run, job cancel, cancel, state backup, recovery resolve, stateful clear and alerts test. `key rotate` and `checks accept public_ports` are exceptions: an agent token is refused for either at once, whatever its scope and on every environment, and neither is ever held.
3. What is not held: reads; a dry run, which an agent token gets as any token does, because it changes nothing; and requests of an agent token on an unprotected environment, subject to the human-only exceptions above, which are otherwise served like a request of any token with its scope. A request that cannot be planned, such as one that needs a right the token lacks, is refused at once as it would be for any token and is not held.
4. The **plan** of a held request is the object that `--dry-run` of the same request prints. The agent produces it by running the route's own dry-run path on the stored request, asked for out of band: the stored request is never rewritten, and a route asked for its plan cannot carry the change out, whatever the body says, so the CLI, the TUI and the MCP server show one plan. A route without a dry run (`backup run`, `job run`, `job cancel`, `state backup`, `alerts test`) has a description instead: `{"action":"backup run","target":"main-db"}`. A target that is not a name a manifest can declare is described as `[invalid name]`. An `exec` plan names the command and where it runs: the Swarm service of the role, or the Compose project and service. A `run` plan names the command, the image digest of the applied release and the role. A secret set or delete plan names the secret, the registry and whether it exists (`{"action":"secret set","name":"DATABASE_URL","registry":"","exists":true}`), a secret generate plan names the secret, whether it exists, and its length and format (`{"action":"secret generate","name":"POSTGRES_PASSWORD","exists":false,"bytes":32,"format":"hex"}`), a declared generate plan lists the outcomes for each secret, and a lock plan says whether the environment is locked now; a secret's value is never in a plan. Every managed secret value and every bearer token of the environment is replaced by `[redacted]` in a plan before it is stored, compared or shown, so a value typed into an exec command does not reach the state database in the clear.
5. The held request is stored in the state database with its plan and a one-line summary such as `deploy api 1.4.2`, `restart api/web` or `secret set DATABASE_URL`. The summary hides secret values, tokens and invalid targets as the plan does. This covers the secrets that were stored when the request was held, and a request that an older agent held keeps the text it was stored with. When the stored secrets cannot be read, the change is refused with `503` `plan unavailable` and nothing is held. The request itself can carry a secret value, so it is stored sealed with the state key, like a secret; listings show the summary and the plan, never the request. A SHA-256 of the plan before its secret values were replaced is kept beside it, sealed the same way, and is never shown, logged or returned by the API.
6. A person lists what waits with `kedgr approvals`, reviews the plan, and runs `kedgr approve <id>`, or rejects it with `kedgr reject <id> -m "reason"`; the TUI does the same later. `approve` and `reject` need an `admin` token that is not an agent token.
7. `approve` plans the stored request again with the same function. When that plan is not exactly the stored plan, for example because a release was recorded since the request, or when its digest before redaction differs, because one stored secret took the place of another behind `[redacted]`, nothing runs: the approval is marked `failed` and the person is told to ask for a new request. Otherwise the stored request runs through the ordinary route as the requesting agent: the operation, the lock and the audit rows name the agent token, with ` (approved by <approver>)` after its name. The result, the operation ID or a short outcome, is recorded with the approval. If the agent's token was removed from the configuration or lost its scope since the request, nothing runs and the approval is marked `failed`.
8. A request that nobody approves **expires** after 15 minutes. An expired request cannot run: `approve` refuses it with `approval expired` and marks it `expired`. The lifetime is the agent's `approval_ttl` setting, a Go duration of at least one minute, 15 minutes when it is not set. An approval is decided once; approving or rejecting a decided one is refused.
9. An approval has one of the statuses `pending`, `approved` (it ran, or is running), `rejected`, `expired` and `failed`. The newest 500 decided approvals of an environment are kept, and the oldest are deleted. At most 100 requests wait at once; the next is refused with `429`.
10. The audit log records `approval_request:<summary>` by the agent when it is held, and `approval_approve`, `approval_reject`, `approval_expired` or `approval_failed` by the person who decided; an expiry that nobody caused is recorded by `kedgr`. Expiry is recorded when the approval is next listed or decided.
11. The CLI exit code of a held command is **3**: not done, not failed. The command prints `held for approval: <id> (expires <time>)` and the plan, and with `--json` prints the answer as JSON. The plan of a held deploy or rollback has the release diff, which `kedgr approvals`, `kedgr approve`, the TUI and the MCP server show as lines (see "Release diff"). The plan of a held rollback also has `rollback_release`; a schema revert's is in `schema_revert`, only when it rolls back the image.

Interactive sessions are the exception to what an agent token's change does on a protected environment: they are refused, not held (see "Interactive sessions").

The approvals API: `GET /v1/projects/<project>/environments/<env>/approvals[?status=pending]` (`read`), which lists the approvals newest first with id, actor, kind, summary, plan (`deploy` scope or higher only), created, expires, status, decided_by, decided_at and result; `POST .../approvals/<id>/approve` and `POST .../approvals/<id>/reject` with an optional `{"reason"}` (`admin`, not an agent token).

The authorization query, which needs the release that ships it: `POST /v1/projects/<project>/environments/<env>/authorization` with `{"action":"deploy"}` and the optional booleans `adopt`, `replace_existing`, `allow_recreate` and `manifest_protected` (left out means `false`; `null` is refused) answers what admission would decide now for a deploy by the calling token. It covers a deploy with `adopt`, `replace_existing` and `allow_recreate`, and does not cover `revert_schema`, which is a rollback option. It needs a valid token of any scope and answers `200` with `{"decision","reason","caller":{"scope","agent"}}`: `allowed` with the reason `""`, `requires_approval` with `protected` (an agent token, on a protected environment or with a manifest that declares `protected`), or `denied` with `token` (the token's scope cannot deploy) or `admin_option` (`adopt`, `replace_existing` or `allow_recreate` without an `admin` token). It decides with the rules admission uses, in admission's order: the scope, then for an agent token the protection, then the options; when the protection cannot be read it answers `503` `state unavailable`, as the deploy would. Another action, or none, is refused with `400` `unsupported action`, and any other body with `400` `invalid request`. A query grants nothing and reserves nothing; admission checks the actual request again. It creates no operation, approval or audit row, does not record the token's use, never reads or takes the lock, makes no Docker call, and is never held.

### Other guardrails

- **Strict request bodies.** After checking the token, its scope and the method, the agent reads a body for a route that takes one as a JSON object whose keys are the exact field names (`app`, not `App`), with no key twice at any depth. For any token that reaches body decoding, any other body, `null` included, is refused with `400` and `invalid request`, and is never held for approval. The keys of a user's map, such as variable names, are kept as written. A cancel, a token revoke and a reject also accept an empty body (no bytes, or only spaces, tabs and line breaks). Routes that take no body ignore one: `approvals/<id>/approve`, `backups/<name>/run`, `jobs/<name>/run`, `jobs/<name>/cancel`, `state-backup` and `alerts/test`.
- **Explicit environment.** No command that changes something runs without `-e`.
- **Dry run everywhere.** The plan a person approves is the same plan `--dry-run` prints, and `approve` checks that it still is before it runs the request.
- **Deploy lock.** A manual lock freezes an environment for everyone, people and AI agents alike.
- **Stateful protection.** Recreating or removing a `stateful` Compose app needs `--allow-recreate` and an `admin` token. `kedgr remove` of a `stateful` Compose app needs the same. Once a release with `stateful: true` is applied, the environment keeps the app's designation: a deploy, rollback or adoption that drops `stateful: true` or changes the app's kind is refused, even with `--allow-recreate` and after `remove` or `destroy`, until an admin runs `kedgr stateful clear APP`, which is audited as `stateful_clear:APP`. While the app has an applied release, one that moves it to another Compose project is refused the same way.
- **Interactive sessions are not held.** An agent token is refused `exec -i` and `run -i` on a protected environment (see "Interactive sessions"), because a session cannot wait for approval and nothing may queue one. The audit log records a session's start and end, never its input or output.
- **Audit log.** Every change is recorded with time, command, target and outcome. API requests include the token name and caller's address. Scheduled runs identify the job as the caller.

### Secrets

- Encrypted at rest with a key file readable only by the agent's system user.
- Write-only through the API: values can be set and removed, and names can be listed, but values are never returned.
- Hidden in `config show`, deploy records and agent logs.

## CI integration

In v1, CI pushes deploys to the agent; the agent does not read the repository. Any CI system that can run the CLI and reach the agent works.

### The deploy step

- A deploy is one command: `kedgr deploy api -e dev --version <tag>`. On a protected environment CI gives the image's digest, `sha256:…`. A human admin at a terminal may give a tag. The CLI resolves it and confirms before it admits.
- The CLI reads the manifest and Compose files from the checkout and sends them with the commit SHA: `HEAD` unless `--commit` gives one (a `--commit` that differs from `HEAD` is kept, with a warning). Inside a git work tree the CLI asks git whether each file it reads (`kedgr.yml`, the overlay of the environment and the app's Compose file) is modified, staged, deleted or untracked. If one is, the request carries `modified`, the CLI warns with the file names, and the release and `history` record it. A protected environment refuses such a request with `the manifest has local changes: commit them first`. Ignored files do not count, and outside a git work tree nothing is checked.
- The command waits for the result and exits non-zero if the deploy fails or rolls back. Later steps, such as tagging a release, then run only after a deploy that succeeded.

### What stays in CI

- Building and pushing the image.
- Release policy: who may deploy where, manual triggers, and any checks on the image before a production deploy.

### Credentials

- The agent holds one read-only credential for pulling images from the container registry, declared under `registries` in the manifest.
- The agent holds no repository credentials in v1.
- CI holds a Kedgr `deploy` token per environment as a CI secret.
- The token for a protected environment is stored where only that environment's deploy job can read it.

### Reaching the agent

The agent is on a private network and a CI runner usually is not, so the deploy job joins the network for the length of the job.

- The runner joins as a short-lived, tagged node that is removed when the job ends. With Tailscale on GitHub Actions, the official [Tailscale GitHub Action](https://github.com/tailscale/github-action) does this with an OAuth client.
- Access rules let the CI node reach the agent's API port and nothing else on the network.
- Each environment uses its own network credential and tag.
- The Kedgr token is still required. Reaching the agent grants nothing by itself.
- A runner that is already on the private network needs none of this.

### After v1

A Git provider integration, starting with a GitHub App, that lets the agent read the repository and deploy on push without a pipeline step. It is not needed while CI does the pushing.

## Optional multi-node mode

One Kedgr agent can manage a multi-server Docker Swarm cluster. The `public_ports` check and its acceptance inventory remain local to the control agent's own server; they do not collect sockets or publications from remote nodes. One server (`servers.<name>.agent: true`) runs the control agent and is a Swarm manager; every other server in the cluster runs `kedgr node`, a small proxy that serves that server's Docker daemon and host metrics to the agent only. `kedgr setup -e ENV` sets up the agent's server first and then joins, labels, registers and verifies each other server in name order.

### What it takes

- **One control agent per cluster.** The agent on the `agent: true` manager hosts any number of `(project, environment)` pairs. Other servers in the cluster run `kedgr node`, never a second control agent for the same cluster.
- **Swarm for image apps, Compose on the target server for stateful apps.** Image apps run as Swarm services placed by `placement.server`, `placement.labels`, or `placement.every_server: true` (Swarm global mode); managed ingress connectors support the same placement modes. Compose apps pin to one server (`placement.server`) and `kedgr node` runs every Compose command on that server.
- **Extra managers.** Setting `servers.<name>.manager: true` joins a server as an extra Swarm manager for Raft quorum. An odd manager count (1, 3, 5) is recommended; the `swarm_managers` cluster check warns on an even count (`an even number of managers does not add fault tolerance`) and goes critical if any manager is unreachable.

### Known constraints

- **Cluster traffic over a VPN.** For a plain network, the overlay network's packet size must fit inside the underlay's MTU with at least 50 bytes of headroom for VXLAN encapsulation. `kedgr setup`'s `preflight` checks this before joining a server (`the underlay MTU <N> is below the overlay's <M> + 50`). For an encrypted network, the underlay must be at least `com.docker.network.driver.mtu`, or 1500 bytes when that option is absent, with no extra headroom (`the underlay MTU <N> is below the <budget> bytes the encrypted network <name> is sized for`). Docker gives containers that budget minus 76 bytes, rounded down to a multiple of 4, so ESP packets fit the budget. An unreadable encryption mode is refused with `could not tell whether network <name> is encrypted`; an invalid MTU option is refused with `could not read the overlay network's MTU`.
- **The database stays a single point of failure.** More web replicas survive a lost server and give rolling deploys. They do not make Postgres highly available, which is a separate project.
- **Pinned Compose apps are durable, not highly available.** A supporting service on a lost server is redeployed on another one and restored from backups in object storage.
- **One provider, one failure domain.** Servers at the same provider can fail together.
- **Background jobs.** Check for in-process timers before running more than one replica, or use roles to keep a single worker.

### Registered servers and kedgr node

The agent reads and acts on the Docker daemon of other servers in its Swarm cluster through `kedgr node`. `kedgr setup -e ENV` automates joining a server to the cluster, labelling it, rotating the Swarm join token, installing `kedgr-node` and registering it with the agent; the `kedgr agent server-register`, `server-unregister` and `server-digest` subcommands below are the agent-side primitives setup calls. A Swarm node the agent has not registered is listed as `unregistered` and is not read.

#### What kedgr node serves

- **The command.** `kedgr node --config PATH` runs on Linux, as a service on the server it serves. It refuses any other argument with its usage line and exit 2.
- **node.json.** The file, `/etc/kedgr/node.json` (keep it mode 0640, owner root, group kedgr), is read strictly: an unknown key or a key twice is refused. `listen` is the `ADDRESS:PORT` it listens on, under the agent's own rule: a loopback, private or VPN address, never all interfaces. Setup writes the server's Kedgr address (`kedgr_address` when set, else `address`) with port 7711. `docker_socket` is an absolute path and defaults to `/var/run/docker.sock`. `token_digest` is the SHA-256 of the node token as 64 lowercase hex digits. The node never holds the token itself.
- **The token.** Every request carries `Authorization: Bearer <token>`, the token in unpadded base64url, exactly once. Anything else is refused before the request is looked at.
- **Its own routes.** `GET /kedgr-node/v1/hello` answers `{"protocol": 3, "node_id": "<Swarm node ID>"}`, the protocol the node speaks and the node of the Docker it serves. `GET /kedgr-node/v1/host` answers one sample of the server's CPU, memory, load, disks and network, as the agent reads its own. `POST /kedgr-node/v1/compose` (protocol 2) runs one Compose command for a project on the node: it decodes `ComposeRequest` strictly (`project`, tagged `command` of kind `config`, `hash`, `up`, `restart`, `ps`, `down` or `install`, relative `/`-separated `files` and `extra` capped at 64 files and 4 MiB total, optional `docker_config`, and `no_files` only with `down` and no files), serialises requests per project under `/var/lib/kedgr-node/compose`, stages `config` and `hash` in `<project>.stage`, runs `up` and `install` through `<project>.next` and `<project>.prev` (or answers exit 1 with a fixed text, changing nothing, when `<project>` holds files Kedgr did not write or cannot be listed), removes `<project>` via `<project>.trash` after a successful `down --volumes` or a removal `down` (`forget: true`), recovers interrupted directory state at start and before each request, and runs Compose with `HOME` set to the working directory (and `/var/lib/kedgr-node/compose` for its pre-flight `version` check) so only a system-wide Compose plugin or configured standalone binary works.
- **Docker routes.** Every other request must be one of a fixed list: the Docker API requests the agent's code sends, each with its method, path, API version and the query keys it may carry (protocol 2 adds read-only `GET /v1.44/networks/{id}` for daemon-local network inspection and claim checks). A request with a form body is refused. Only an attach or an exec start may upgrade the connection, and only to `tcp`; a node that hears Docker switch to anything else closes the connection.
- **Ownership.** A request that names a container, an exec or a volume is forwarded only when that object is Kedgr's: it carries both `kedgr.project` and `kedgr.environment` labels, or it belongs to a Compose project whose directory under `/var/lib/kedgr-node/compose` is committed: a real directory, not a symlink, that holds the regular file `.kedgr-committed`. For a local volume belonging to a Compose project removed without `--volumes` (`down` with `forget: true`), the node records the exact retained Compose-labelled volume names atomically in the regular file `/var/lib/kedgr-node/compose/<project>.volumes` before renaming the project directory away, so a later redeploy or `remove --volumes` on that server still recognises those exact volumes as Kedgr's (the file is cleared on a subsequent committed `up`/`install` or `down --volumes`). The node writes and syncs `.kedgr-committed` via rename only after Compose `up` exits 0 in the directory, or after an `install`'s `config --quiet` validation passes; shipped file names whose first path component is `.kedgr-committed` or `.kedgr-committed.tmp` (in any case) are refused. A directory without the marker, such as an `up` still running or one a stopped node left, makes nothing Kedgr's, and the node removes it (restoring `<project>.prev` if committed) before serving or handling another request. Without a committed `<project>.prev`, a directory that holds files Kedgr did not write, or cannot be listed, stays, and `up` and `install` refuse it. A successful `down --volumes` or removal `down` (`forget: true`) renames the project directory to `<project>.trash` and deletes it, ending container ownership at once. An exec is Kedgr's when its container is. The node checks the object with one Docker inspect and forwards the request with the full ID that inspect answered, so it acts on the object it checked. Docker's 404 reaches the agent as Docker sent it. Images carry no owner and are not checked.
- **Creates.** A container create carries both labels, no binds and no volumes-from, and mounts only volumes that are already Kedgr's and, at most once, the server's `/usr/local/bin/kedgr` as a read-only bind on `/kedgr` without bind options, which a backup or a restore run by an agent of another CPU architecture needs. A volume create carries both labels and no cluster volume spec, and a name it gives is absent or Kedgr's own. The node reads a create body of at most 1 MiB whole, checks it, and forwards the same bytes.
- **Protocol.** The agent works with a node that speaks its own protocol or the one before it. The node checks nothing about the agent beyond the token.

#### Trivy ownership and report exchange

Protocol 3 adds authenticated `POST /kedgr-node/v1/trivy`, with no query parameters. Strict JSON accepts `server`, `node_id` and `owners`. Each owner identifies `workload` by `project`, `environment`, `app`, `role` and `kind`, plus its Swarm `service_id` and `service_name` or `compose_project`. The request is limited to 1 MiB and 4096 owners. Server and local Swarm identity must match. The node keeps accepted ownership only in memory; the first successful exchange after restart restores it. A scan slot without ownership fails rather than publishing an empty success.

The response contains the latest committed `report` and a fresh `inventory` computed against ownership accepted by that request. Report fields include version, server and node identity, slot, finish, next run, last success, status, fixed failure reason and per-image owners and findings. The optional `scheduled_next` supplies the authoritative next occurrence independently of the scan's original `next`; when absent, `next` applies. It must be a valid nonzero timestamp later than the attempted slot and, for a terminal report, its finish. Status is `pending`, `running`, `succeeded` or `failed`. Inventory contains server, node identity, observation time and workload-image pairs. Each raw JSON `report` value is limited to 4 MiB and each raw JSON `inventory` value to 2 MiB, including internal whitespace; the response is limited to 6 MiB plus 4 KiB. Limits include 512 images, 8192 image-owner associations per report, 8192 running pairs and 16384 findings. Failed inventory reads cannot become successful empty lists. The agent validates identity, bounds, complete JSON and freshness before merging.

An exchange cannot trigger a scan, choose an image, supply scanner options or transfer image layers. Protocol 2 remains the supported previous version for existing Docker, Compose and network operations, but cannot provide Trivy exchange; coverage warns until upgraded. Protocol 1 is unsupported. Upgrade the agent first, then nodes; an ordinary one-protocol-behind server warning remains separate from Trivy coverage.

#### Node faults

A request the node does not forward is answered with a fixed body, `{"fault": "<fault>"}`, and nothing of Docker's answer:

| Fault | Status | When |
| --- | --- | --- |
| `token` | 401 | No token, a wrong one, or one sent twice |
| `route` | 403 | Not a request in the list, a form body, or an upgrade to anything but `tcp` |
| `scope` | 403 | The node read the object and it is not Kedgr's, or a create would make or mount what is not Kedgr's |
| `body` | 400 | A create body larger than 1 MiB or invalid, or an invalid or oversized Compose request |
| `compose` | 503 | The node has no working Compose CLI, or the Compose run could not execute or was cancelled |
| `docker` | 502 | Docker failed the inspect that shows whom an object belongs to, or answered one the node cannot read |

When the node cannot reach Docker at all it answers 502 with an empty body. The node logs each refusal with its fault, method and route, never a header, body or Docker message.

#### What a node token can do

A node token is root on its server. Whoever holds it can create containers there, mount Kedgr's volumes into them, ship Compose files and run commands in Kedgr's containers, as the agent does. The node's checks are ownership checks: they keep a bug in the agent, or a stray request, away from containers, volumes and Docker settings that are not Kedgr's. They are not a sandbox and do not make a stolen token safe.

- **Managers vs workers.** Only the `agent: true` server holds the sealed node tokens (in its cluster store) and the hosted environments' secrets. Extra managers (`manager: true`) hold Swarm Raft state but no Kedgr agent state or node tokens; workers hold neither. Keep `2377/tcp` open between managers (and from joining nodes to managers), `7946/tcp+udp`, `4789/udp` and ESP (IP protocol 50) between cluster servers, and `7711/tcp` reachable only from the agent's server on whichever address the node API uses (`kedgr_address` when set, else `address`), all on private addresses only.
- **Encrypted app traffic, plain HTTP APIs.** New shared overlays encrypt application traffic between servers with IPsec ESP. The agent API and `kedgr node` speak plain HTTP on each server's Kedgr address (`kedgr_address` when set, else `address`) and rely on an encrypted private network or a VPN (such as WireGuard or Tailscale) for encryption. Treat each node token like the server's root password; re-registering a node replaces its token.
- **Join-token handling.** During `kedgr setup`, the joining box generates an ephemeral RSA-OAEP key pair (`kedgr agent join-key`), the agent's server wraps the Swarm join token to that public key (`kedgr agent join-token`), the joining box unwraps and joins in one helper (`kedgr agent swarm-join`), and setup immediately rotates the Swarm join token (`kedgr agent join-token-rotate`) inside the `swarm` step whether the join succeeds or fails. If that immediate rotation cannot run, setup keeps a pending rotation marker on the agent's server, appends `a join token rotation is pending` to the failure text, and retries the rotation on the next run. The join token never crosses SSH, sudo, CLI output or logs in clear.

#### Registering a server

Three subcommands of `kedgr agent` register servers. They run on the agent's server as the agent user.

| Command | What it does |
| --- | --- |
| `kedgr agent server-register NODE_ID ADDRESS:PORT` | Registers the Swarm node with the node's private address. It makes a new random token, stores it sealed in the agent's cluster state, and prints only `sha256:<digest>`, whose hex goes into that server's `token_digest`. Registering the same node again replaces the token. The agent's own node is refused with `server-register: this is the agent's own node; it needs no kedgr node`: the agent reads its own server directly. Needs the agent stopped. |
| `kedgr agent server-unregister NODE_ID` | Removes the registration. An absent one is success. Needs the agent stopped. |
| `kedgr agent server-digest NODE_ID` | Prints `sha256:<digest>` of the registered token, or `none`. Works while the agent runs. |

The agent reads the registrations when it starts. A hello naming the agent's own node, or another node than the one registered, is refused.

#### What the agent reports

- **`GET .../servers`** (`kedgr server list`) lists the nodes of the cluster. `tasks` counts the running tasks of the services that carry the environment's labels or whose service ID it has recorded as its own, such as an adopted service that has no labels yet; unreadable state answers 503 `state_unavailable`. Each row also has `node`, how that server's node answers. The values are a closed set:

  | `node` | Meaning |
  | --- | --- |
  | `agent` | The agent's own server, which needs no node |
  | `current` | The node answered with the agent's protocol |
  | `behind` | The node answered with the protocol before the agent's |
  | `unregistered` | A node of the cluster that is not registered |
  | `unreachable` | No answer, or not a valid hello |
  | `refused` | The node refused the agent's token |
  | `mismatch` | The node answered as another Swarm node |
  | `unsupported` | The node speaks a protocol this agent does not support |

  An operation that needs such a server fails with a fixed text, such as `server s2 has no kedgr node`, `server s2 is unreachable`, `server s2 refused the agent's node token`, `server s2 answers as another node`, or `server s2 runs a node this agent does not support` for a protocol 1 node.
- **Diagnostics.** Each task diagnostic of a failed deploy has `server`, the server its task was placed on, even when the task was rejected before it had a container. Its container is inspected and its logs are read on that server.
- **Stats and disk usage.** Each container row of `stats` has `server`, the server that runs it. The agent samples each registered server through its node, and only containers with Kedgr's scope labels: a container that is not Kedgr's costs that server nothing. The containers of a registered server whose listing failed make the environment's stats stale, as the agent's own would. Both `GET .../stats` and `GET .../df` accept `?server=NAME` (`kedgr stats --server NAME` and `kedgr df --server NAME`), validated against the server-name grammar before any lookup (`400` on an invalid name, `404 unknown server` when no cluster server has that name). For a remote server, `stats?server=` serves that server's collector (latest, `since`, or `watch=1`), and `df?server=` reads that server's mounts from its collector and its Docker disk usage through that Host's `DiskUsage`.
- **Cluster checks.** Public-port monitoring and acceptance cover only the control agent's own server, even with remote nodes. The cluster monitor runs `server:<name>` for each registered remote server every 30 seconds (2 failures to alert: `ok` for `current`, `warning` with `node one protocol behind; upgrade it with kedgr setup` for `behind`, and `critical` with the fixed `ServerError` text for any `ServerFault`), `swarm_managers` every 30 seconds (`ok` when every Swarm manager is `reachable` and their count is odd, `warning` with `an even number of managers does not add fault tolerance` when even, and `critical` when any manager is unreachable), `docker_versions` every 30 seconds (2 failures to alert: `ok` when every ready named node reports the same valid Docker version, `warning` when ready nodes differ, and `unknown` when a ready node's version is missing or the node list is unavailable), and per-remote-server disk checks named `disk:<server>:<mount>` while the agent's own server keeps `disk:<mount>`. `ClusterCheckState.Server` reports each check's server name (empty for `swarm_managers`, `docker_versions`, `telegram` and `webhook`), and alerts go through the existing cluster notifier.
- **Doctor, TUI and MCP.** `doctor` includes the `servers` check listing each server's `kedgr node` state (warning on `behind`, critical on any fault) and the `docker_versions` check (warning when ready nodes report different Docker versions; never critical). The TUI Server tab lists the cluster's servers from `GET servers` when there are two or more, and selecting one switches its meters to `stats?server=` and `df?server=` with no drain action. `kedgr mcp` exposes the read-only `list_servers` tool backed by `GET servers`.
- **Apps.** `ps` reads `GET /services?status=true` (so any global `every_server` service — image role or connector — shows its running and desired count from Docker's `ServiceStatus.DesiredTasks` rather than `/?`, sets `every_server: true` on the role in `ps --json` and `describe`, renders as `N/M (one per server)` in `ps` while keeping `N/M` as the fifth whitespace field, and renders as `N/M running, one per server` in the TUI detail pane) and reads each replica's details on its own server, including `started_at` (RFC 3339 in UTC) for each running container that is not waiting to restart (omitted when not running, zero, malformed or unreadable). For a multi-unit `per_server` role, `logicalInventory` merges the role's bound services in unit order into one logical `api.Role`: `running` sums across present units, `replicas` append in unit order, `docker_name` is unit 1's service name, `every_server` follows the first present unit, `per_server` holds the bound unit count when above 1, and `desired` sums each present unit's desired count while filling any missing unit (or present unit without a desired count) with the largest desired count among the role's present units (leaving `desired` nil when no unit has one) so losing a whole unit reads short to `ps`, the TUI and the down monitor; `ps` renders `N/M (K per server)` and the TUI detail pane renders `N/M running, K per server`. A container that the node will not show is not Kedgr's and has no details; a node that cannot answer leaves that server's replicas without details, and the agent logs `server unavailable for apps` with the server's name.

#### Placement rules and live check

- **Manifest placement.** `apps.<name>.placement` and `apps.<name>.roles.<role>.placement` take either `every_server: true` (with optional `labels` and `per_server`, for image apps only) or exactly one of `server` (a key in `servers`) and `labels` (node labels that a matching server must all carry; keys match `^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`, never start with `kedgr.`, and values hold 1 to 128 characters accepted by Swarm constraints). A role's placement overrides the app's; without placement, Swarm places tasks on any server and host work runs on the agent's server. A Compose app accepts `placement.server` only (`a Compose app runs on one server; use placement.server`). On an image app or role, `every_server: true` refuses `replicas` (`every_server replaces replicas`), `server` beside `every_server` (`every_server takes labels, not server`), any `volumes` (`every_server is for a role without volumes`), and an explicit null `every_server` or `per_server` in a direct agent request (`a placement selector is null; write it with a value or leave it out`). `placement.per_server` takes an integer from `1` to `10` (default `1`), requires `every_server: true` (`per_server needs every_server: true`), is refused on Compose apps and `ingress.cloudflare.placement`, and runs one Swarm global-mode service per unit (`<project>-<environment>-<app>-<role>` for unit 1, `<service>-2` .. `<service>-N` for units `2..N`), rejecting unit names longer than 63 characters or colliding with another role's service name or alias. Service bindings in `internal/state` are keyed by `(app, role, unit)` (schema step 31, keeping upgraded rows as unit 1). Managed ingress routes and probes target the shared `<app>-<role>` network alias when a role runs more than one unit (and unit 1's bound service name when it runs one unit). An `every_server` image role runs one task per unit per eligible matching server in Swarm global mode, rolls units one after another in unit order (updating existing units before creating new ones when raising `per_server`, and removing surplus units highest-first after the verification barrier and post-deploy commands, before the deploy's final write, when lowering `per_server`), honours `deploy.order` and `health.uptime`, checks per-node readiness against Docker's live `ServiceStatus.DesiredTasks`, keeps `Replicas` nil in `defaults()`, refuses `kedgr scale` with `the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server` (preserving missing/unknown `--role` diagnostics), checks `drift` per unit, and restarts every unit in place via `kedgr restart` after preflighting all units before any mutation. Switching a bound image role between `every_server` and `replicas` in place is refused before reservation, image pull or mutation at plan, dry run, deploy, rollback, and `rollback --revert-schema` with `a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again` (and a bound service whose live ID differs or cannot be confirmed absent is refused with `bound service unavailable`); adopting a replicated service into an `every_server` role is refused at preview and run with `the service to adopt runs a fixed replica count; set replicas in place of every_server to adopt it` (adopting a live global service is refused with `cannot adopt a global service; adopt a replicated service`). `ingress.cloudflare.placement` accepts `server`, `labels`, or `every_server: true` (with optional `labels`, replacing `replicas` and refusing `server`; it does not accept `per_server`). With `every_server: true`, the connector runs one task per eligible matching server in Swarm global mode with `start-first` updates and per-node readiness checked against Docker's live `ServiceStatus.DesiredTasks`; `kedgr scale ingress` is refused with `the connector runs on every matching server; change its placement instead`, while `kedgr restart ingress` restarts it in place. Switching between `every_server: true` and a fixed replica count replaces the connector with a brief tunnel outage; the plan and dry run report `connector replaced: switching between every_server and a fixed replica count restarts it, so the tunnel is briefly down`.
- **Offline data rules.** Two or more `servers` entries always form one cluster (with one server, `agent` is implied): in a submitted manifest with two or more servers, exactly one entry sets `agent: true` (`servers: exactly one server sets agent: true in a cluster of several servers`), every entry requires `address` (`servers.<name>.address: required in a cluster of several servers`), every Compose app and every image role with `volumes` must resolve to `placement.server` (`an app with data must name its server in a cluster of several servers`), and every image role across any app that mounts the same volume name must resolve to the same server (`volume <volume> is also mounted by apps.<app>.roles.<role>, which is placed elsewhere`).
- **Stored releases are exempt.** `DecodeRelease` and `ValidateStored` skip the offline multi-server rules (the two data rules and the cluster `address` and `agent: true` requirements), and the reserved app name `ingress` when the manifest has no managed ingress, so stored releases remain readable for monitoring, scheduling, app listings, rollbacks and schema reverts (including a schema revert's journaled source). In a cluster of two or more servers, a rollback to a legacy release whose data-bearing app names no server is still refused by the live check below before any change.
- **Service specs.** Without placement, a role's Swarm service spec has no `Placement` block and stays byte-identical to single-server specs. `placement.server` emits `node.labels.kedgr.server==<server>`; `placement.labels` emits sorted `node.labels.<key>==<value>` constraints so re-plans stay byte-identical; `every_server: true` (for an image role or the connector) emits `Mode.Global` with no `Replicated` block plus any sorted label constraints, honouring `deploy.order` and `health.uptime`. When `per_server` is above 1, units `2..N` use unit 1's spec renamed to `<service>-<unit>`, sharing the `<app>-<role>` network alias.
- **Live placement check.** Planning and deploy preflight both run `checkPlacement` before any change, reading Swarm `/nodes` once and looking up each server's Host at most once. A node is eligible when its Swarm state is `ready` and availability is `active`. Refusals are validated `PublicMessage` texts:
  - `app <app>: server <server> has not joined the cluster; set it up with kedgr setup`
  - `app <app>: server <server> has no kedgr.server label; set it up with kedgr setup`
  - `app <app>: a node other than server <server> carries its kedgr.server label; remove the label there`
  - `app <app> role <role>: no ready, active server matches its placement`
  - `app <app> has data and must name its server in a cluster of several servers`
  - plus the server's `ServerError` text when a required Host cannot be used (including `server <name> runs a node this agent does not support` for a protocol 1 node).
- **Drained and paused servers.** Docker attaches no container outside Swarm to an overlay while its node's availability is `drain` or `pause`, so Kedgr refuses such work with `server <name> is drained, and Docker lets no container join the environment's network there; activate it with kedgr server activate <name>` or `server <name> is paused, and Docker lets no container join the environment's network there. Kedgr does not pause servers, so set it active again with Docker on a manager`. The plan and the operation refuse a Compose deploy or rollback whose services join the network, a restart whose containers are on it, a deploy with a command hook, a migration or an image app's `backup:` command that would run there, and a schema revert, each before any change. They also refuse an image deploy or rollback with a role whose `readiness` would be checked while the agent's server is drained or paused, unless the overlay helper runs already: a helper that joined the network earlier keeps answering. A one-off (`kedgr run`, a job, a hook, a migration, a backup or restore command of an image app) is refused before its container is created, and a job records the text as its run's detail. An adoption, a drift check and a handoff start with no such service to start are not refused. A node that Swarm does not list, or a node list that cannot be read, is no reason for this refusal.

#### Data that does not move

In a cluster of two or more servers, a deploy refuses before any change to move an app's existing data to another server:

- **Compose apps** compare the proposed `placement.server` against the applied release's `placement.server` (or the agent's server when the applied release had no placement).
- **Image roles with volumes** ask every server's Host `VolumeExists` for each mounted volume; absence requires a complete answer from every listed node, and an unreachable server fails with its `ServerError` text.
- If the data is on another server, the deploy is refused with `app <app> keeps its data on server <from>; moving it to <to> is not supported. Back up its volumes, remove the app with its volumes, then deploy it on <to> and restore`.
- **Labelled remote volumes.** Before creating or updating a service or running a one-off that mounts named volumes on a remote server, Kedgr creates any missing volume there with `kedgr.project` and `kedgr.environment` labels so `kedgr node` recognises it as Kedgr's. On the agent's server, existing unlabelled volumes keep working unchanged.
- **Unlabelled remote volumes.** If a server's `kedgr node` answers `403` `scope` for a volume name, the volume exists unlabelled and is never treated as absent. On the target server, Kedgr refuses with `app <app>: volume <volume> on server <server> was not created by Kedgr and may hold data; Kedgr will not mount it. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`. On another server than the target, Kedgr refuses with `app <app>: volume <volume> on server <from> was not created by Kedgr and may hold this app's data; Kedgr will not place the app on <to>. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`.
- **Retained data (`retained_data`).** Schema step 30 adds `retained_data(environment, volume, server, kind, app, project)` (`kind` is `compose` or `image`, primary key on `(environment, volume, server)`; `project` is non-empty for `compose` and empty for `image`). When a removal keeps volumes (a Compose app with confirmed post-removal project volumes, or an image app with kept or 409 in-use volumes), `ForgetAppRetaining` writes one row per retained Docker volume in the same transaction that clears `applied` and `bindings`. A row is cleared only when that exact volume is confirmed absent on that server (including `remove --volumes` on an already-removed app, which targets the recorded server directly and refuses naming the volume and server if it cannot be reached) or in the same `Store.Finish` transaction that writes a release mounting that exact volume (or Compose project) on that server after its data check passes. `volumeStays` looks rows up by Docker volume name across every app in the environment and `composeDataStays` looks rows up by Compose project across every app, refusing a move away from a recorded server with the same data-move text whether or not that server is still a Swarm member. At start, before recovery, the agent renames the rows recorded under its machine's exact hostname to its own server name when that hostname is not a valid server name (`RenameHostnameData`); a volume with a row under both names keeps the one under the new name. Rows under any other name stay, and so do all rows when the hostname cannot be read.

#### Draining, activating and removing a server

- **CLI.** `kedgr server drain NAME -e ENV [--project P] [--manifest-dir DIR] [--timeout 10m] [--dry-run] [--json]`, and the same for `activate` and `remove` (without `--timeout`). Missing `NAME`, unknown subcommands, extra positional arguments, `--timeout` on `activate` or `remove`, and `--` anywhere exit 2 with `usage: kedgr server <list|drain|activate|remove> [NAME] -e ENV [--project P] [--manifest-dir DIR] [--timeout 10m] [--dry-run] [--json]` before loading a manifest, reading config or opening SSH. The CLI resolves the `agent: true` entry's `ssh` through `setupDestination`, connects via `newSetupRunner` and `setup.Connect` (classifying SSH exit 255 as `SSHTransportError` in `setup.SSHRunner`), and runs `kedgr agent server-op` over sudo `setpriv --reuid=kedgr --regid=kedgr --init-groups`. With `--json`, it prints one JSON object (`ok`, `action`, `server`, `environment`, `dry_run`, `detail`, `error`).
- **Agent helper (`kedgr agent server-op`).** `kedgr agent server-op <drain|activate|remove> NAME LOGIN [--timeout D] [--dry-run]` runs on the agent's server as the `kedgr` user, loads `/etc/kedgr/agent.json`, builds a read-only Engine with `state.ReadRegisteredServers` (key read via `state.ReadSettledKey`), resolves `NAME` via `engine.ServerNames` over `/nodes`, and reads every hosted environment's applied placements and `retained_data` via `state.AppliedPlacements`. `drain` also reads each environment's service bindings via `state.HostedBindings`. Each mutating action writes one journal line via `logger -t kedgr-server`: `server ACTION NAME node NODEID by LOGIN` (`LOGIN` checked against `setup.ValidLogin`).
- **Refusals and confirmation.**
  - `drain` refuses `<name> is the agent's server`, `app <p>/<e>/<app> kept its data on <name>; remove its volumes or deploy it there first`, `app <p>/<e>/<app> has data and names no server; set placement.server before draining a server`, `app <p>/<e>/<app> has data on <name>`, and `app <p>/<e>/<app> role <role>: no other ready, active server matches its placement`. Before updating availability to `drain`, it records every service with a running task on `NAME` that carries a Kedgr label or whose service ID is in an environment's bindings, such as an adopted service that has no labels yet (while it has none, `kedgr node` refuses to show its containers, so for a replacement on another server than the agent's a `running` task whose own spec has a health check counts as `healthy`, by Swarm's word; without one it stays unconfirmed and the drain exits 1 naming the app; a deploy or restart of the app adds the labels to the containers); if an environment's bindings cannot be read, it refuses with `server-op: cannot read service bindings for <p>/<e>` and changes nothing. After updating, it polls until each moved service reaches `deploy.ServiceDesiredTasks` ready tasks on other nodes by `deploy.TaskReady` (one `TaskHealth` inspect showing `healthy`, or the role's uptime contract). Success prints `drained <name>; every moved task is ready elsewhere`; timeout or Host fault leaves the node drained and exits 1 with `drained <name>, but <p>/<e>/<app> role <role> is not confirmed ready elsewhere after <timeout>` (plus `; <ServerError>` on a Host fault). While the node is drained, a container that would join the environment's network there is refused (see "Drained and paused servers" above).
  - `activate` reports `<name> is not drained` with exit 0 when the node is not drained, and otherwise sets availability to `active` (`activated <name>`).
  - `remove` refuses `<name> is the agent's server`, `<name> is ready; drain it and stop it, or use setup --leave` (or `<name> is not down; drain it and stop it, or use setup --leave` for other non-down states), `app <p>/<e>/<app> kept its data on <name>; remove its volumes or deploy it there first`, `app <p>/<e>/<app> has data and names no server; set placement.server before draining a server`, and `app <p>/<e>/<app> is placed on <name>; move it first`. It removes the Swarm node via non-force `DELETE /nodes/{id}` (`removed <name> node <nodeID>`), and the CLI validates `<nodeID>` with `state.ValidNodeID` and calls `setup.UnregisterServer` (reusing `RegisterServer`'s maintenance script for one `kedgr.service` restart). If Swarm deleted the node and `UnregisterServer` fails, the CLI exits 1 with fixed guidance (no generated command) matching the classified `setup.UnregisterOutcome`: for exit 23 (`UnregisterRestartFailed`), `removed <name> from Swarm and unregistered it from the agent, but kedgr.service did not come up. Check and restart kedgr.service on the agent's server`; for an unconfirmed run (`UnregisterUnconfirmed`), `removed <name> from Swarm, but could not confirm whether it was unregistered from the agent or whether kedgr.service came up. Check kedgr.service and the cluster state on the agent's server before cleaning up any stale registration`; and for a confirmed non-removal (`UnregisterNotRemoved`), `removed <name> from Swarm, but could not unregister it from the agent: <reason>. Check kedgr.service on the agent's server and remove the stale registration from the cluster state`.

#### Per-server host work, pulls and prunes

- **One-off host work.** Hooks, migrations, image jobs and `run` sessions run on a Host matching the role's (or app's) placement: the named server for `placement.server`, the first eligible matching server by name for `placement.labels`, the agent's server when eligible and matching else the first eligible matching server by name for `placement.every_server`, or the agent's server without placement. Orphaned one-off cleanup sweeps every registered server (skipping and logging unreachable ones).
- **Per-server image pulls.** Before changing services, Kedgr inspects and pulls the pinned image on every eligible registered server matching the placement (plus the agent's or pinned server for one-offs) and records each acquisition under that server's Swarm node ID. For a role with no placement, unregistered Swarm nodes are skipped so Swarm pulls there itself; any other Host fault of a matching server refuses the deploy before any change.
- **Per-server prunes and legacy images.** `acquired_images` is keyed by `(environment, node_id, ref)`. `prune` sweeps each reachable registered server independently, removing only unused images acquired under that node's ID and skipping unreachable servers with a warning. Rows from before this release carry `node_id = ''`, which `prune` never matches, so images acquired before this release are not pruned automatically.
- **Claim absence.** Volume and Compose-project claims are treated as absent only when every registered Host confirms absence; network claims also check the Cluster and every Host's `LocalNetwork`. Any Host fault keeps the claim.
- **Backups and restores.** Volume backups and restores run on the server holding the volume (restores following current placement in the recorded manifest), running that server's own binary when its CPU architecture differs from the agent's (an older `kedgr node` there refuses it: `server <name> runs a different CPU architecture; update Kedgr there with kedgr setup --server <name>, then try again`) and refusing a remote server whose CPU architecture is unreported (`server <name> did not report its CPU architecture`). Startup helper-container cleanup sweeps every registered server.
- **Migrate one-server limit.** `kedgr migrate` moves only an environment whose cluster has one server. Every handoff route checks `SoleHost` before reading or changing handoff state or touching Docker, and refuses a multi-server cluster with `400` and `kedgr migrate moves an environment whose cluster has one server` (see [Server setup](#server-setup)).

## Build plan

Kedgr is built one capability at a time, and each phase is proven on a non-production environment before the next one starts.

See the [v1 implementation plan](implementation-plan-v1.md) for dependencies and acceptance checks.

| Phase | Delivers | Done when |
| --- | --- | --- |
| 1. Read-only | Agent and CLI: `ps`, `describe`, `logs`, `stats`, `df`, `doctor`, JSON output, tokens | Numbers agree with `docker stats`; agent memory is measured |
| 2. Image deploys | Manifest validation, secrets, registry credentials, `deploy`, `rollback`, lock, command hooks, migrations, timing settings, retain and prune, history, audit, adoption of an existing service | An environment has deployed from CI for two weeks, including one forced failure that rolled back |
| 2b. Managed ingress | Cloudflare Tunnel: tunnel creation and adoption, connector, `hostnames`, routes, DNS records, `ingress apply`, `ingress status`. The unhealthy-tunnel alert follows with alerting in phase 3. | A new app was published on a new hostname by a manifest change and a deploy, with no visit to Cloudflare's dashboard |
| 3. Compose, checks, jobs, backups | Compose apps, probes, built-in conditions, alerts, peer check, scheduled commands, volume backups, backup hooks and restore | A cron job has run in its target container, a volume backup has been restored and verified, and a test failure raised an alert |
| 4. TUI and MCP | `kedgr ui`, `kedgr mcp`, agent tokens and approvals | An AI agent's request on a protected environment was held, reviewed and approved end to end |
| 5. Server setup | `kedgr setup` over SSH and locally: Docker check and install, Swarm, shared network, agent install and upgrade, first token | A fresh server has been brought to a passing `doctor` by `kedgr setup` alone, and a second run changed nothing |
| 6. Multi-node (optional) | Cluster helpers, placement settings, merged views | Not scheduled |

Until phase 5, the agent is installed by hand from the systemd unit in the repository.

## Adopting an existing deployment

Kedgr can take over servers that another deployment tool already runs, one app at a time, without recreating what is running.

### How adoption works

- An existing Swarm service or Compose project is adopted by name.
- For a Compose project, set `project_name` to the name it already runs under. Under any other name Compose creates new, empty volumes beside the existing ones, and the app starts without its data.
- Kedgr compares what is running with the manifest and prints the differences or a refusal before changing anything. A Compose volume that would be created shows in that plan.
- An image service is refused with `adoption would change volume <name>; align the manifest first` (or `adoption would change a volume; align the manifest first` if the existing volume name is not a valid Docker identifier) if an existing named volume differs from the scoped Docker name `<project>-<environment>_<volume>`. Stop writes, back up the old volume with the existing backup tool, restore it into a new volume under that scoped name, and verify the data before deploying. To adopt the service, switch it to the scoped volume and confirm it is healthy first; alternatively, stop the old service and deploy a new one without the `service` override.
- **An adopted service is settled once, at adoption.** The first deploy sends the release's spec, so it drops every setting of the live service that the manifest does not produce. The plan lists each one as a line of `changes`, such as `role web: user "1000" is not in the manifest; the first deploy drops it (set roles.web.user to keep it)`, and each setting the manifest produces differently, such as `role web: replicas 1 (now 3), applied by the next deploy`. A setting that must be kept needs a manifest key: `user`, `entrypoint` (the container's entrypoint; `command` stays its arguments) and `placement` exist for this. An environment variable is listed by name only, never by value. The first deploy sets the Kedgr labels and the `KEDGR_*` variables; they are not listed. A `scale` before a deploy or restart labels the service only: its task template stays as it is, and its running tasks stay in place.
- **Unsafe or incompatible services are refused at adoption.** A service with published ports (`cannot adopt a service with published ports; remove its published ports before adopting`), host or non-volume mounts (`cannot adopt a service with host or non-volume mounts; use named Docker volumes instead`), a non-default runtime or container isolation (`cannot adopt a service with an unsupported runtime or container isolation`), added capabilities, privileges, secrets or configs, custom DNS, hosts or sysctls (`cannot adopt a service with unsafe or unsupported container settings`), a network other than the shared overlay network (`cannot adopt a service unless it is attached only to the environment overlay network`), a global service (`cannot adopt a global service; adopt a replicated service`), or a replicated service scaled to zero (`cannot adopt a service scaled to zero; scale it up before adopting`) is not adopted. A role without `health` whose live service spec has no health check is refused with `adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)`. A replica on another server than the agent's counts as healthy by Swarm's word: `kedgr node` refuses to show an unlabelled container, and Swarm sets a task to `running` only once the health check in its spec has passed. The first deploy's check of the prior version, and a `scale` before it, read health the same way. When the task's spec has no health check, adoption is refused with `cannot tell whether the service is healthy on server <server>: it has no health check of its own; add one to the service`. Passing `--version` verifies the running repository and digest (ignoring any tag kept alongside the digest) and refuses a mismatch with `adoption selector must match the running digest`.
- The existing shared network keeps its name; set it as `network` in the manifest.
- `kedgr setup` is safe on a server that already runs apps. It leaves the existing Docker installation, Swarm and network as they are and only adds the agent.
- Adopt the least critical environment first.

### Rules during the transition

- **One writer per app.** Once Kedgr adopts an app, the old tool's automatic deploy for that app is switched off.
- **Backups overlap.** The old backups keep running until a Kedgr backup has been restored successfully.
- **The old tool stays installed but idle** until every environment has done a deploy, a backup and a restore test through Kedgr. It is the way back.

### Checklist

- [ ] Run `kedgr setup --dry-run` against the server and confirm it would change nothing but the agent.
- [ ] Read the existing Compose project names with `docker compose ls` and set each as `project_name`.
- [ ] Copy every environment variable from the old tool into the manifest or the secret store, for image apps and Compose apps.
- [ ] Declare a read-only registry credential if the images are private.
- [ ] Confirm the adopted service's settings with `docker service inspect` against the differences Kedgr printed.
- [ ] If the server uses a Cloudflare Tunnel, set `tunnel` to its name, review `kedgr ingress apply --dry-run`, and remove the hand-started connector once Kedgr's is healthy.
- [ ] Create a storage credential scoped to the backup bucket.
- [ ] Store the agent's encryption key off the server.
- [ ] Set up CI access to the private network for each environment.
- [ ] Move migrations out of application startup and make the migration commands runnable from the image.
- [ ] Restore a Kedgr backup to a new volume and verify the app can recover its data, then switch off the old backup schedules.
- [ ] Remove the old tool and update the server provisioning to run `kedgr setup --local` in its place.

## Open questions

The questions below are resolved, most of them in Phase 1; the corresponding
later-phase features still need implementation and verification.

### Resolved

| Question | Decision |
| --- | --- |
| Schema revert on failed deploy | Never automatic; an explicit revert requires admin authorization. Migrations must remain compatible with the previous app version. |
| TLS on the agent | v1 uses HTTP over an encrypted private network; the listen-address check cannot establish that encryption is present. |
| Backup before protected deploy | An explicit policy or hook, not a universal requirement. A pre-migration backup is recommended where the data warrants it. |
| Service-name probes | Container health checks gate Swarm rollouts. Overlay-path alerts run in a helper built from the agent's own static binary, with no registry, one per environment on each server; see Where a probe runs. |
| Is the CI runner on the private network? | Not assumed. The deploy job joins as a short-lived, tagged node with restricted access. |
| Backup retention | Keep all by default. |
| Migration rollback | Generic `version`, `apply` and `revert` commands, with the schema state recorded on every deploy. |
| Migrations at startup? | No. They run as their own deploy step; see Database migrations. |
| Shared network name | Set in the manifest, so an adopted deployment keeps its existing network. |
| Metrics format | OpenTelemetry. |
| Long-term logs and metrics | Not stored by Kedgr. Exported to a backend of the user's choice. |
| Alert channel | Telegram and an HTTP webhook. |
| Secret values | Kept in the agent's store for now. |
| Implementation language | Go. |
| How the agent gets onto a server | `kedgr setup`, over SSH or on the server. It installs Docker when missing, turns on Swarm mode, creates the shared network and installs the agent. |
| Does setup deploy anything? | No. Images are built and pushed by CI, and the first deploy is a separate command after the secrets are set. |
| First token | Created by setup and saved locally, or shown when saving is unavailable or unconfirmed. |
| Automating the Cloudflare Tunnel | Through Cloudflare's API, from the agent. The `cloudflared` command line creates tunnels configured by a file on the server and needs a browser login, so it is not used. |
| Which tunnels Kedgr can manage | Remotely managed ones only. Their routes can be read and written through the API. |
| Who owns a tunnel's routes | Kedgr owns the hostnames in the manifest and keeps every other rule and record. |
| A command that writes starter manifests | None in v1. The example manifest in this spec is the starting point, and `config validate` checks it without a server. |
