---
name: kedgr
description: Deploy and operate apps with Kedgr, a single-binary deploy tool that runs image apps on Docker Swarm and Compose apps on your own servers. Use this skill whenever the repository has a kedgr.yml (or a .kedgr directory), whenever the user mentions Kedgr, and whenever they ask to deploy, roll back, restart, read logs, check health, set secrets, back up, restore or set up a server in a project that uses it. Also use it before writing or editing kedgr.yml, an overlay such as kedgr.prod.yml, or a Compose file that Kedgr deploys. Kedgr is new and not in your training data, so read this before you guess a manifest key, a command or a flag.
---

# Kedgr

Kedgr is one binary. On a server it runs as the **agent**, next to Docker. On a
laptop or in CI it is the **CLI**, which talks to the agent over a private
network with a token. What should run is written in a **manifest** in the
repository: `kedgr.yml`, plus one overlay per environment such as
`kedgr.prod.yml`.

Three words come up in every command:

- A **project** is one manifest (`project: todo`).
- An **environment** is one target of it, such as `prod` or `dev`. Every command
  that talks to an agent selects one with `-e prod` or `KEDGR_ENV`, or uses
  `--context shop/prod` on supported commands. There is no default environment.
- An **app** is one thing Kedgr runs. `kind: image` is a Swarm service made from
  a registry image. `kind: compose` is a Compose project made from a Compose
  file in the repository.

Kedgr does not build images. CI builds and pushes them, and Kedgr deploys an
image that already exists.

## Look it up, never guess

The installed binary is the reference that matches the installed version. A
manifest key you remember from somewhere else is probably wrong, and Kedgr
refuses a manifest with an unknown key.

| To learn | Run |
| --- | --- |
| Every manifest key, with type, default and meaning | `kedgr docs` |
| One section of that | `kedgr docs roles` (sections: `top`, `registries`, `secrets`, `apps`, `roles`, `hooks`, `jobs`, `backups`, `destinations`, `state_backup`, `probes`, `peers`, `alerts`, `telemetry`, `ingress`) |
| One key, as written in the manifest | `kedgr docs apps.web.roles.api.replicas` or `kedgr docs apps.web.kind` |
| The manifest as a JSON Schema | `kedgr config schema`, or `kedgr config schema --overlay` for an overlay |
| Whether the manifest is valid | `kedgr config validate -e ENV` |
| The merged manifest, and which file set each value | `kedgr config show -e ENV --origin` |
| The CLI version | `kedgr version` |
| Update only the CLI to the latest release | `kedgr update` (`--check` reports availability; `--version VERSION` chooses a release) |
| Which environments this machine knows, and whether each token variable is set | `kedgr context list` |
| Local Cloudflare OAuth sign-in state without contacting Cloudflare | `kedgr cloudflare status` |
| Environment Cloudflare credential status (no checkout needed) | `kedgr cloudflare status --context PROJECT/ENV` |

None of these except `kedgr cloudflare status --context PROJECT/ENV` needs an
agent or an agent token (`config validate` and `config show` read the local
manifest; `kedgr cloudflare login`, `accounts`, `zones`, `logout`, and bare
`status` run locally with no project checkout or agent). To list accessible
Cloudflare accounts or zones (`kedgr cloudflare accounts`,
`kedgr cloudflare zones`), you need a saved Cloudflare session from
`kedgr cloudflare login`. Run `kedgr docs <section>` or `kedgr docs <key>` before
you write that part of a manifest.

Run `kedgr help` to list commands and `kedgr help <command>` to see a
command's usage and flags. A command also shows its help with `-h` or
`--help`.

When a command supports `--json`, parse its JSON result in the documented
shape.

## Rules

Each of these exists because the natural move does damage here.

**Keep secret values and tokens out of your hands.** Never put one on a command
line, in a file, in `echo`, or in your reply. Never print the variable that
holds a token. A value typed into a command lands in shell history and in this
conversation.

- For a password nobody needs to know, run `kedgr secret generate NAME -e ENV`.
  The server makes the value and nothing ever prints it.
- For a value the person holds, such as a registry token or an API key, ask them
  to run `kedgr secret set NAME -e ENV` in their own terminal. It asks at a
  hidden prompt.
- To see what is stored and what a deploy still needs, run
  `kedgr secret list -e ENV --manifest-dir DIR`, where `DIR` holds the
  manifest. It shows secret names and what needs them.
- The one exception is a token that `kedgr setup` prints. See "Setting up a
  server" below.
- For Cloudflare account and zone discovery, the person can sign in locally
  with `kedgr cloudflare login [--permissions discovery|tunnel|dns]` (add
  `--no-browser` when no terminal or browser is available). `login`, `accounts`,
  `zones`, `logout`, and bare `status` need no checkout, `-e`, or agent
  configuration, though `kedgr cloudflare accounts` and `kedgr cloudflare zones`
  require a saved Cloudflare session. With `KEDGR_TOKEN_STORE=none`, the login
  lasts only for that process and saves nothing for later commands. The OAuth
  session (access and refresh tokens) is stored only on the operator's machine
  and is sent only to Cloudflare; the authorization code and PKCE verifier go
  only to Cloudflare's token endpoint; none of them is ever sent to a Kedgr
  agent or server, written to a manifest, printed, logged, or available to
  `kedgr mcp`. `kedgr cloudflare logout` removes the local session (`--revoke`
  also revokes the refresh grant at Cloudflare) without deleting environment API
  tokens.
- For managed per-environment Cloudflare credentials, run
  `kedgr cloudflare connect --context PROJECT/ENV --dry-run` first, then
  `kedgr cloudflare connect --context PROJECT/ENV --confirm PROJECT/ENV`
  (or interactively). `connect` needs neither `ingress.cloudflare.account_id`
  nor `api_token_secret` in the manifest, but an environment whose secret is not
  named `CLOUDFLARE_API_TOKEN` keeps `api_token_secret`, or `connect` refuses
  the rename. With no account in the manifest,
  `--account-id` or the environment's records, it uses the only eligible account
  without asking, and asks for `--account-id` when several are eligible. Before
  an unattended `--confirm`, pin the account with `--account-id` or
  `account_id`. When the effective manifest (`ingress.cloudflare.access`
  or protected hostnames) or outstanding agent state requires Cloudflare Access,
  managed credentials add both account-wide Access Write groups (`access.write`
  and `access-acct.write`, never `zone-access.write`), even when `dns: false`.
  Standalone `kedgr cloudflare login` never requests Access scopes; when missing,
  interactive `kedgr cloudflare connect --context PROJECT/ENV` (when changing or
  creating a credential; equivalent `noop` does not reauthorize) or
  `kedgr cloudflare rotate --context PROJECT/ENV` offers one-time incremental
  consent at a terminal. `kedgr cloudflare connect --context PROJECT/ENV --dry-run`
  is a browser-free preview that succeeds and reports `missing_scopes` and
  `additional_consent` (`rotate` has no `--dry-run`); noninteractive mutating
  runs (`--json`, `CI=true`, or nonterminal I/O) that would need authorization
  never open a browser and refuse with fixed guidance (`--confirm` supplies
  target confirmation only). Candidate Access
  read checks refuse a missing Zero Trust organization (404), refused
  organization/provider reads, refused app/policy reads, or unavailable/invalid
  Access API responses without changing ingress. Credential updates never
  publish routes; during Access preparation, deployments missing Access rights
  keep their safe refusal before tunnel/DNS writes and point to
  `kedgr cloudflare connect` (during unprotection/removal, a refused delete
  leaves completed rule/DNS updates in place and keeps the object recorded for
  retry). Permission reduction and `disconnect` refuse while protected intents,
  owned Access apps/policies, or removal work remain (empty public intents do
  not block); to reduce to a non-Access policy, remove both protected `access`
  references and the effective `ingress.cloudflare.access` block, and finish
  cleanup with `kedgr ingress apply`, `kedgr remove`, or `kedgr destroy` until
  `access_outstanding` is absent in `kedgr cloudflare status --context PROJECT/ENV --json`
  before reducing or disconnecting. Unrelated external Access resources,
  read-only adoptions, the shared OTP provider, and unrelated DNS records are
  never touched (explicit admin `--replace-existing` takeover is the documented
  exception). Use `kedgr cloudflare status --context PROJECT/ENV` (the agent
  reports `access_outstanding` and `current.access_permissions`, both omitted
  when false; CLI status derives `access_required` from the effective manifest
  plus `access_outstanding` when a manifest is available and omits it otherwise),
  `kedgr cloudflare rotate --context PROJECT/ENV` (keeps the recorded policy), and
  `kedgr cloudflare disconnect --context PROJECT/ENV` without a checkout; rerun
  `kedgr cloudflare connect` to change the policy (for example adding a zone or
  adding/removing Access).
  Reconcile interrupted operations with `--resume` (never retries token
  creation) and clear an already-deleted previous ID with
  `--resume --mark-retired TOKEN_ID`. On protected environments using an
  agent-marked admin token (`--agent`), first `connect`
  costs 1 approval (`install`), `connect` replacing a managed credential or
  `rotate` costs 2 (`install`, `finish_retirement`), and eligible `disconnect`
  costs 2 (`detach`, `finish_retirement`); ordinary human admin tokens need no
  held approvals. A restricted managed token keeps the tunnel during
  `kedgr destroy --tunnel`: delete the tunnel in Cloudflare, rerun
  `kedgr destroy --tunnel` while the credential is available to clear the kept
  record, then run `kedgr cloudflare disconnect`. Managed secrets cannot be
  overwritten with `kedgr secret set`. To switch to a token the operator made,
  use `kedgr cloudflare use-manual --context PROJECT/ENV`: ingress stays up, and
  the operator enters the token at a hidden prompt or pipes it with
  `--confirm PROJECT/ENV`. The agent checks only what the token can read. Finish
  with `kedgr cloudflare disconnect --context PROJECT/ENV --resume`, which
  deletes the previous managed token. With an agent-marked admin token this
  costs 2 approvals (`replace_manual`, `finish_retirement`).

**Look before you change.** When the command supports `--dry-run`, run it
first, read the plan, and show the person what it will do. A dry run changes
nothing and is never held for approval. Add `--diff` to a `kedgr deploy` dry
run to compare the proposed deployment with the last applied release.

**Read the exit code.** This table covers Kedgr's own codes. Interactive
`kedgr exec` and `kedgr run` can return the remote program's code.

| Code | Meaning | What you do |
| --- | --- | --- |
| `0` | Done | Carry on. |
| `1` | Failed, refused, or reply lost | Read the message. For a failed deploy with an operation ID, use `kedgr diagnostics OPERATION_ID -e ENV`. |
| `2` | The command line is wrong | Fix the usage the CLI reports. |
| `3` | Held for approval | Stop. Give the person the approval id and tell them to run `kedgr approve <id> -e ENV`. Do not retry and do not look for another way to make the change. |
| `4` | The outcome is unknown | The operation may still be running. Do not run it again. Watch it to its end with `kedgr follow OPERATION_ID -e ENV`, or check with `kedgr history <app> -e ENV` and `kedgr describe <app> -e ENV`. |
| `5` | A `--dry-run --detailed-exitcode` preview found changes | Deploy if that is what was asked. |
| `130` | Interrupted locally | The operation may continue on the agent. Treat it like `4`. |

A lost reply can leave admission uncertain for live changes via `kedgr deploy`,
`kedgr promote` (text mode), `kedgr rollback`, `kedgr restart`, `kedgr scale`,
`kedgr prune`, `kedgr remove`, `kedgr destroy`, `kedgr restore`,
`kedgr ingress apply`, and noninteractive `kedgr exec` or `kedgr run`.
In text mode, look for "the agent may have admitted this change". In JSON,
look for `"code":"agent_connection_failed"` (in the app's `result` for a
project deploy). If admission is uncertain, run
`kedgr follow REQUEST_ID -e ENV` with the same environment and token before
retrying or rolling back. Use the printed ID or the JSON `request_id`. If
the output omits it, use the ID you supplied with `--request-id`.

**A held change is working as designed.** On a protected environment, a change
asked for with an agent token waits until a person approves it. Only a person
with an admin token can approve. You cannot, and trying other commands to get
the same effect defeats the review. Report it and wait. An approval expires
after 15 minutes by default, so say so.

**Protected environments require a digest for image apps at admission.** Agents
and CI give `--version sha256:<64 hex>` from the image build. A human
administrator can choose a tag interactively. The CLI resolves it to a digest,
previews the deploy, and asks for confirmation. Commit the manifest, overlay,
and app's Compose file before deploying.

**Do not reach for the flags that override a safety check.** `--allow-recreate`,
`--adopt`, `--replace-existing`, `--revert-schema` and `--volumes`, and the
commands `kedgr remove`, `kedgr destroy`, `kedgr prune`, `kedgr restore`
and `kedgr key rotate`, replace or delete data. Use one only when the person
asked for exactly that in this
conversation, and show the dry run first. When a deploy is refused because it
would recreate a stateful app, tell the person. Do not add the flag.

**Do not redeploy to see if it works this time.** A failed deploy leaves
evidence. Read it, then decide. See "When a deploy fails" below.

**Know which token you hold.** A human admin token bypasses the approval gate.
The CLI uses the configured token variable or falls back to the saved admin
token. `kedgr token create NAME -e ENV --agent --scope deploy` shows the new
token once. The person gives it to the agent process through the environment
entry's token variable shown by `kedgr context list`. `kedgr mcp` reads only
that variable. To request a deploy, use a `deploy`-scoped agent token. A
`read`-scoped token can only inspect.

## Selecting a context

A context holds a project, environment, agent URL and token variable. A link
remembers one local manifest directory for a project, shared by its environments.
Run `kedgr context link` in the checkout, or give `--manifest-dir DIR` to start
its search there. It reads `kedgr.yml`, else `.kedgr/kedgr.yml`, and saves the
absolute directory containing the manifest. A bad root manifest stops the search.
Repeat linking succeeds without rewriting; a different directory needs `--replace`.

The selected configuration owns the links file beside it. `config.json` uses
`config.links.json`; `work.json` uses `work.links.json`; `team.conf` uses
`team.conf.links.json`. It contains project names and directories, never tokens.
`kedgr context unlink --project shop` removes only that association. Contexts
and tokens remain. A link can exist before a context does.

Only `context current`, `config validate`, `deploy`, `apply`, `ps`, `logs` and `server list`,
plus the `cloudflare` commands `connect`, `status`, `rotate`, `disconnect` and
`use-manual`, accept `--context PROJECT/ENV`. It requires a configured pair and
overrides `KEDGR_ENV`. Do not combine it with `-e` or `--project`, or repeat it.
`config validate`, `deploy`, `apply` and `cloudflare connect` (without
`--resume`) use the linked manifest directory even inside another checkout.
`--manifest-dir DIR` overrides it for that invocation.
The manifest must name the selected project. A stale link stops the command;
relink from the right checkout with `--replace`. There is no local fallback.
`config validate --config FILE` is allowed only with `--context`.

`context current --context` needs no checkout or token and refuses `--manifest-dir`.
Ordinary `context current` keeps that flag; `--manifest-dir ""` disables discovery.
Remote reads need no checkout. A broken links file does not stop them.
An alias cannot select a target with `--context`. Words after `--` in an expanded
alias reach the remote command unchanged.

`kedgr context list --tree` groups contexts by complete agent URL and shows
linked directories or `unlinked`, plus orphaned links. It makes no requests.
Add `--check` for identity checks and hosted discovery. A hosted name without a
local context is `unconfigured`; it gets no status check with another credential.
`--tree --json` exits 2. Flat text and JSON keep their existing formats.

An explicit-context deploy or apply prints one banner on stderr before its first
request, including when redirected. It names the pair, full agent URL, directory,
checkout revision when available and recorded `--commit` when given. Read it
before continuing. JSON stdout stays machine-readable. The UI picker shows the
highlighted context's directory or `unlinked`; `c` on a dashboard returns to it.

## Writing the manifest

Cloudflare Access keys need a CLI and agent of v3.2.0-rc.2 or later; older
binaries refuse them. Define
`ingress.cloudflare.access` with `login: [onetimepin]`, optional `session`
and nonempty `policies`. Each policy's `emails` and `email_domains` are a
union, with at least one include. An image role's `access: <policy>` covers
all its hostnames; a Compose hostname entry selects its own policy. Omit the
reference for public access. Empty references are errors. Session defaults
to `168h`, accepts `0s` through `720h` and does not change the global session.
Use the guide's complete Access examples and `kedgr docs ingress`.
Zero Trust must already have a team domain. Both manual tokens entered with
`secret set` and managed credentials from `kedgr cloudflare connect` need both
account-wide Access Write permission groups even with `dns: false` (standalone
`kedgr cloudflare login` does not request Access scopes; interactive `connect`
and `rotate` request them incrementally once when needed). GET preflight checks
readability; only a required write can expose missing Write rights.

Kedgr reads `./kedgr.yml`, else `./.kedgr/kedgr.yml`, plus
`kedgr.<env>.yml` beside it. `--manifest-dir DIR` names another directory.

A small manifest with one image app and one Compose app:

```yaml
project: todo

registries:
  ghcr.io:
    username: acme
    password_secret: GHCR_TOKEN

apps:
  api:
    kind: image
    image: ghcr.io/acme/todo-api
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
        DB_HOST: todo-db
        DB_PORT: "5432"
      secret:
        - POSTGRES_PASSWORD

  postgres:
    kind: compose
    file: deploy/postgres.yml
    stateful: true
    env:
      plain:
        POSTGRES_USER: todo
      secret:
        - POSTGRES_PASSWORD
```

This shows the shape only. Take every other key from `kedgr docs`.

Slim and Alpine images often lack `curl` (for example, `node:22-alpine`), so
check what the image provides for `health.test`, which runs inside the
container, and use a command it has, such as `wget` or the runtime itself.

What trips people up:

- **Unknown keys, duplicate keys, YAML anchors and aliases are errors.** A typo
  is refused, not ignored.
- **Environment values are strings.** Write `DB_PORT: "5432"`. A bare `5432` is
  refused.
- **Durations are Go style**: `15s`, `2m`, `1h30m`. There is no `d`.
- **The manifest holds secret names, never values.** `env.secret` lists the
  names. `env.template` builds one value out of secrets, for example
  `DATABASE_URL: "postgres://todo:${POSTGRES_PASSWORD}@todo-db:5432/todo"`.
- **In an overlay, maps merge and lists replace.** An overlay list replaces the
  whole base list. `null` in an overlay removes the key for that environment.
  `null` is refused in `kedgr.yml`.
- **A registry password is its own kind of secret.** The secret named by
  `registries.<host>.password_secret` is first set with
  `kedgr secret set NAME --registry HOST -e ENV`. A secret listed under
  `env.secret` must not have `--registry`.
- **`protected: true` usually goes in the prod overlay.**
- Deploy the app to register its new entries under `jobs`. For an image app,
  supply the required version with `kedgr deploy APP -e ENV --version DIGEST`.
  An unprotected environment also accepts a tag. For a Compose app, run
  `kedgr deploy APP -e ENV`. `kedgr apply -e ENV` changes environment
  settings only.
- Kedgr does not publish a role's `port` on the host. For public traffic,
  an image role uses `hostnames` and `port`. To reach an image role on a
  private address of the server, deploy a Compose app that joins the shared
  network and forwards to `<app>-<role>:PORT`; see 'Reach an image app on
  your own network' in the user guide. A Compose app uses app-level
  `hostnames` entries with `hostname`, `service` and the container `port`;
  do not add a manual Cloudflare rule for a declared Compose hostname. The
  Compose keys need Kedgr v3.2.0-rc.1 or later on the CLI and agent. See
  `kedgr docs ingress` and run `kedgr ingress apply -e ENV` to set up the
  environment's connector.
- **A new key needs `min_version`.** When the manifest uses a key that only a
  recent release knows, set `min_version` so an older CLI or agent says so
  plainly.

For a Compose app's file:

- A protected environment accepts image tags in this file. The digest rule
  applies to an image app's `--version`.
- Join the environment network yourself. Declare it as external with
  `name: ${KEDGR_NETWORK}` and give the service the alias other apps use.
  Kedgr does not add it.
- For a published service, preflight checks the rendered service exists,
  wants at least one replica and joins the shared network before `up`. A
  sibling service on that network does not count.
- A hostname routes to the lowest-numbered running replica's canonical name,
  normally `<compose-project>-<service>-<n>`, or explicit `container_name`,
  on the app's placed server. The Compose project defaults to
  `<project>-<environment>-<app>` unless `project_name` overrides it. One
  selected running replica serves the hostname; scaling does not load-balance.
- Read manifest variables as `${NAME}`. Kedgr writes them to the project's
  `.env` file.
- Do not publish a port on all interfaces, and do not use `build:`. Both are
  refused.
- Mark an app that holds data `stateful: true`, and never change its
  `project_name` once it holds data, because Compose names the volumes after
  it.

After every edit, run `kedgr config validate -e ENV` for each environment and
fix what it reports. It lists every problem with file, line and path, and it
also warns about a valid manifest that is risky. It is not finished until it
prints `manifest valid`.

## Bringing Kedgr to a project

1. Run `kedgr version`. Read the project's Dockerfiles and Compose files to
   see what the apps are.
2. Write `kedgr.yml` and the overlays. Validate each environment.
3. Set up the server. See "Setting up a server" below.
4. Settle the secrets. `kedgr secret list -e ENV --manifest-dir DIR` shows
   unmet secret requirements for the manifest in `DIR`. It needs a context
   and an admin token, so run it after setup. Generate the ones declared under
   `secrets` with `kedgr secret generate -e ENV`. The person sets the rest.
5. Deploy. `kedgr deploy -e ENV --version api=REF --dry-run` plans every app in
   `depends_on` order, and the same command without `--dry-run` runs it. A
   Compose app takes no `--version`. Give a version for each image app on its
   first deploy. An already-deployed image app keeps its applied version if
   you omit its version.
6. Check the result with `kedgr wait APP --healthy -e ENV`, `kedgr ps -e ENV`
   and `kedgr doctor -e ENV`.
7. For CI, the person makes a deploy token with
   `kedgr token create ci -e ENV --scope deploy --expires 90d` and stores it in
   the CI secret store. The job joins the private network, runs
   `kedgr config validate -e ENV`, then
   `kedgr deploy APP -e ENV --version "$IMAGE_DIGEST" --commit "$(git rev-parse HEAD)"`.

## Setting up a server

`kedgr setup` takes a bare Linux server to a running agent. It deploys
nothing. You can run it from start to finish.

The server needs systemd, a private address, and an account that is root or
has sudo without a password prompt. Setup uses the `ssh` on this machine with
the person's keys, and never takes a password. Run it from the repository root
so it reads the project, the network and `protected` from the manifest. If SSH
needs a password or sudo asks for one, the person fixes that first: the user
guide's section "Log in with a key, and sudo without a password" shows how.

1. Preview it:
   `kedgr setup -e ENV --host USER@SERVER --listen PRIVATE_ADDRESS:7710 --dry-run`.
   Nothing changes on the server. Each step that would act reports
   `would_change`. Add `--verbose` to see the commands behind each step.
2. Run the same command without `--dry-run`. If the person asked you to set
   the server up, the clean preview is your check and you go on. If setup was
   your idea, show them the preview and ask first, because it installs Docker
   when it is missing, turns on Swarm and adds a service.
3. Read the step results even on exit `0`. Some steps can be skipped. If a
   step fails, fix the reported cause before running setup again. Run one
   setup at a time against a server.

`dev` and `prod` can share a server and agent port. Setup adds each hosted
environment with its own state, key, admin token and network.
`--listen` is needed only on the first run for that server. A later run with
a different address is refused, unless the server no longer has the address
the agent listens on. Then `--listen NEW:PORT` moves the agent. Follow the user
guide's section "The server's address changed" and show the person its plan
first: it can include deleting the Swarm with all its services.

With one server in the manifest (see `kedgr docs top`), `kedgr setup -e ENV`
uses its `servers.<name>.ssh` and defaults to `<address>:7710` on first
install when `servers.<name>.address` is set. Use
`kedgr setup -e ENV --server NAME` to pick one of several servers, and pass
`--listen` if you use `--host` on a first install.

`ingress.cloudflare.account_id` and `api_token_secret` are optional, and the
secret defaults to `CLOUDFLARE_API_TOKEN`. Without `account_id` the agent uses
the account of the managed credential under that name, else of applied ingress,
and refuses when it has neither or the two disagree. `ingress apply --dry-run`
and `approvals` show the account and its source (`manifest`, `credential` or
`applied_ingress`). Without `account_id`, a typed token is checked against the
account of applied ingress. Before a first apply it is stored unchecked, so set
`account_id` first.
Omitting either field needs a CLI and agent of v3.4.0-rc.1 or later
(v3.3.1 answers `invalid Cloudflare ingress`). Set `min_version: 3.4.0-rc.1`,
or keep both in a manifest for older versions.

After activation, setup's Cloudflare guide uses the newly activated server,
its authenticated setup session and the captured manifest. It does not look up
another saved target or admin credential. With terminal input and output,
outside CI, JSON and dry-run modes, it offers the same choices as the secret
guide below. Removal and failed activation never run it. Configure later keeps
missing-secret next steps. A held or uncertain Cloudflare installation keeps
setup successful but stops secret writes. Follow its recovery command first,
then finish the other missing secrets it names, including skipped and unvisited
ones. Other failures with recovery instructions, including failed candidate
verification, also print recovery and outstanding ordinary-secret steps instead
of generic manual secret commands. Failures without recovery instructions keep
manual next steps. Neither changes setup's successful exit status.
Keep any explicit `--config <config-file>` in recovery commands;
`cloudflare connect --resume` does not accept `--manifest-dir`. The admin-token
contract below is unchanged. Cloudflare credentials do not belong in reports,
SSH commands or session diagnostics.

The nameless `kedgr secret set -e <env>` guide and named
`kedgr secret set <ingress-secret> -e <env>` offer Sign in with Cloudflare,
Enter an existing API token and Configure later only for the manifest's missing
ingress token secret (`ingress.cloudflare.api_token_secret`, default
`CLOUDFLARE_API_TOKEN`), verified by authenticated inventory.
Registry flags or conflicts, incompatible declared-secret decisions, existing
values and other names keep their existing flow. Failed inventory never prompts
or provisions, and held requests stop the guide. Sign-in uses the same preview,
consent, candidate checks, installation and approval as `kedgr cloudflare connect`;
a usable saved session skips the browser. Ask the person to choose and consent
in their own terminal. Manual entry keeps the hidden prompt, and checks the
token against the manifest's `account_id`, or else the account of applied
ingress.
Configure later leaves the need unmet. The nameless guide continues and exits 1
if traversal completes with unmet needs. A held request stops it with exit 3,
even after an earlier Configure later choice. A named Configure later request
exits 1 without storing a value.
See the [secrets guide](../../docs/user-guide.md#cloudflare-choices-in-the-secrets-guide)
and the existing [Cloudflare lifecycle instructions](../../docs/user-guide.md#managed-cloudflare-credentials).

CI, `--json`, `--dry-run`, redirected output and nonterminal input suppress the
Cloudflare choices and browser authorization. A named write with terminal stdin
still has its existing hidden prompt. For unattended named writes, have the
person's secret source pipe a one-line token into the command, or use
`kedgr cloudflare connect` with a saved login and a reviewed preview. Supply
`--confirm <project>/<env>` matching that preview's exact target.
One trailing LF or CRLF is accepted; multiline input is refused. Do not collect
the value in chat. A managed credential needs `kedgr cloudflare rotate` to replace
it, or `kedgr cloudflare use-manual` to switch to a token the operator supplies
while ingress stays up.

What a first run leaves behind, and what you do about each:

- **The admin token.** Later CLI commands can use a token setup saved in
  this machine's credential store. Do not pass `--show-token`. When there is
  no store, or the save is not confirmed, setup prints the new token once.
  Give the person the token and the variable name once. Tell them to store
  it and set that variable. Do not write the token to a file. If it is lost,
  rerun the setup command that succeeded for the same environment and server,
  adding `--new-token`.
- **The encryption key.** If `cli_key` says `saved a copy of the encryption key in`
  or `the copy of the encryption key is in`, report that path, and the problem
  after `but` when the step names one. Ask the person to keep a second copy in
  a password manager. Do not open the copy.
  Otherwise, relay the step's recovery instruction, including any next steps
  it points to.
- **A context in the CLI configuration**, written by the `cli_config` step.
  Skip `kedgr context add` for a server setup will prepare. If that step
  reports `skipped`, do what its hint says.
- **Verification.** A failed critical doctor check fails the `verify` step.
  If the step only confirms reachability, relay its instruction to run
  `kedgr doctor -e ENV` with an admin token.
- **Next steps.** Setup prints them. Without a terminal it skips its secrets
  guide, so continue with the secrets step above.

Things that stop a run:

- ssh refuses an unknown or changed host key. The person connects once with
  `ssh USER@SERVER` to check and accept it. Do not turn host key checking off.
- A development build on macOS or Windows has no release for the server to
  download. Pass `--binary PATH` with a Linux build for the server's
  architecture.

## When a deploy fails

For Access, inspect `ingress status`, `doctor` and the `ingress_access`
monitor check. Status includes the application/global sessions and notes a
shorter global login. A missing matching app, required policy attachment or
connector guard is critical. A failed public-to-protected publication can
leave the old public route serving while the new release stays deployed.
Treat this immediately, fix the cause and redeploy or apply ingress.
Protection intent persists across restart, independently of the app release;
successful unprotection through `ingress apply` clears it. During a running
operation health is unknown; a manual lock does not suspend it.

Within a publication, Access preparation precedes tunnel configuration and
DNS writes. A 401/403 while creating the identity provider or creating
or updating a policy or application stops Access preparation with a fixed
permission refusal before any tunnel configuration PUT or DNS mutation.
A refused cleanup delete during unprotection or removal leaves completed
rule and DNS changes in place. The application or policy stays recorded,
so the next run retries its deletion after the token is fixed.
Normal image deploy publishes after its verified release barrier
and rollout/readiness checks. Normal Compose deploy publishes after `up`
and its readiness hold, which without a health check does not prove the port
answers. Image and Compose adoption publish after checks and bindings,
without ordinary rollout or the Compose hold. Before ingress is applied,
deploy records a release and warns but publishes nothing. `ingress apply`
reconciles deployed apps from the supplied manifest and current targets
without redeploying them. All-app `kedgr deploy` uses dependency order and
each app's boundary, with no environment-wide atomic commit. Held approvals
and re-plans write nothing, including no intent; execution uses its underlying
path. Compose handoff start skips publication and does not reconcile Access.
Rollback uses current live policy membership without updating an existing
policy. Missing policies use current settings. Its session comes from stored
environment ingress, then current settings, then `168h`.

Release field diffs show declared protection changes, such as a hostname
becoming public or changing policy. Dry-run and approval previews show those
changes plus takeover and re-login decisions from live planning.
Removing an include revokes all applications using that policy,
including outside the deployment; a rebind missing any old include revokes
that app. Pure additions and reordering do not revoke. Changed Access decisions
invalidate held approvals; plans carry an `access_digest` for that comparison.

Matching unmarked Access apps and reusable policies are adopted read-only.
Editing an adopted policy conflicts. Admin `--replace-existing` takes over a
differing unmarked application in place, making it owned and deletable; it
cannot discard additional destinations or override another environment's mark.
Unmarked reusable policies are never edited or deleted. Removing protection
updates the rule before deleting an owned app; a failed rule update leaves
the app intact.
Dropped hostnames, `remove`, `destroy` and removing managed ingress settle
owned route and DNS work before deleting owned apps, then unused owned policies.
Adopted objects, policies still used by retained or external apps, other
environments and the shared OTP provider survive. Failed cleanup is retryable.

Kedgr's tests do not verify real email delivery, admission/rejection, session
expiry or connector token enforcement, including after application deletion.
The owner checks those with real Cloudflare and the intended connector image.
An expected HTTPS Access team redirect is reported as protected without
following it or printing its query; it does not prove JWT enforcement.

1. `kedgr history APP -e ENV` lists releases and failed deploys with their
   reasons and operation ids. Without `APP` it lists `prune`, `destroy` and the
   other operations that belong to no app, in every state.
2. `kedgr diagnostics OPERATION_ID -e ENV` prints the evidence of a failed
   operation. It needs a `deploy` token.
3. `kedgr logs APP -e ENV --since 10m --tail 500` shows what the containers
   said. Add `--role NAME` or `--grep REGEX` to narrow it.
4. `kedgr describe APP -e ENV` shows tasks, the last deploys and any drift
   from the applied release.

When an image deploy ends `rolled_back`, Kedgr has put the previous release
back and checked it. A Compose deploy has no automatic rollback. Tell the person the
reason and the evidence, and propose the fix. To go back on purpose, use
`kedgr rollback APP -e ENV --dry-run`, then without `--dry-run`.

Compose deploys that run `up` publish hostnames after the readiness hold.
`deploy --adopt` publishes an unchanged running project after its checks,
without `up` or the hold. Before `ingress apply`, a deploy keeps its release
and warns that publication is held. If publication fails, the project and
its applied release stay, but the operation fails. Read the failure, fix its
cause, then redeploy or run `kedgr ingress apply -e ENV` to repair it. Outside
reachability checks only warn; `deploy.verify: false` skips them, not preflight
or the readiness hold for deploys that run `up`.

Managed ingress keeps unrelated manual rules and records. Matching declared
routes are adopted and released when removed. With `dns: false`, supply DNS
yourself. `remove` and `destroy` delete owned Compose routes and DNS before
bringing the project down, and release adopted resources.

A deploy refused because the lock is held names the holder and the reason.
Someone froze deploys on purpose. Report it and do not release the lock.

## MCP or CLI

MCP selection requires an explicit `-e ENV` and its own token variable.
MCP does not use project links or `--context`. Use `--manifest-dir DIR` for its
local files. It never falls back to a saved admin token and never opens or uses
the operator's local Cloudflare OAuth session. Keep these selection rules
separate from the CLI context and Cloudflare workflows.

Read tools such as `list_resources` and `describe_resource` identify the
Kedgr MCP server. Prefer them for inspecting an environment. If
`execute_resource_command` is listed, use it for the changes it supports.
Pass `dry_run` first for those commands except `backup_run`, which has no dry
run. For a result with `"status": "held for approval"`, report the
`approval_id` and stop.

Use `list_approvals` to check approval status. Approving or rejecting is for
the person with an admin token. Use the CLI for changes outside the MCP
tool's supported commands.

To connect it, the person adds this to the client's `.mcp.json`:

```json
{
  "mcpServers": {
    "kedgr": {
      "command": "kedgr",
      "args": ["mcp", "-e", "prod", "--manifest-dir", "/path/to/repo"],
      "env": { "KEDGR_TODO_PROD_TOKEN": "${KEDGR_TODO_PROD_TOKEN}" }
    }
  }
}
```

The variable name is the one `kedgr context list` shows for that environment.
