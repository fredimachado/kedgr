package manifest

import (
	"slices"
	"strings"
)

// Key documents one manifest key. Keys is the only place a key's meaning is written down: the user guide's reference,
// `kedgr docs` and the JSON Schema are generated from it, and a test keeps it in step with the Manifest type and with
// Validate. To add a manifest key, add its field to the type and its Key here, then run: go generate ./internal/manifest
type Key struct {
	Path        string   // dotted, with a placeholder for each map key: "apps.<name>.roles.<role>.logging.driver"; "[]" marks a list of objects
	Since       string   // first release that accepts the key, or "unreleased"
	Section     string   // the reference section it is listed under: the Name of one of Sections
	Type        string   // as a person reads it: "name", "string", "boolean", "integer", "duration", "list", "map", ...
	Default     string   // as shown in the reference; "" when there is none. A literal (false, 120s) is also the schema's default
	Required    bool     // the manifest is refused without it; for a key with Applies, without it in an app of that kind
	Applies     string   // for an app's keys: "" for both kinds of app, "image" or "compose"
	Enum        []string // the allowed values, when the key has a fixed set; the reference says them, so Description does not
	NamePattern string   // for a map: the regular expression each of its names must match
	Description string   // Markdown: code in backticks, links as [text](#anchor). Without a pipe, so it fits a table cell
}

// Section is one table of the reference.
type Section struct {
	Name   string // what `kedgr docs <name>` takes
	Title  string
	Prefix string // the part of a key's path that the table leaves out, so each key is shown relative to it
	Code   bool   // Title is a manifest path, which Markdown shows as code
	Note   string // a line under the title
}

// Sections are the tables of the reference, in order.
var Sections = []Section{
	{Name: "top", Title: "Top level"},
	{Name: "registries", Title: "registries.<host>", Prefix: "registries.<host>.", Code: true},
	{Name: "secrets", Title: "secrets.<SECRET>", Prefix: "secrets.<SECRET>.", Code: true},
	{Name: "apps", Title: "apps.<name>", Prefix: "apps.<name>.", Code: true},
	{Name: "roles", Title: "apps.<name>.roles.<role>", Prefix: "apps.<name>.roles.<role>.", Code: true, Note: "Roles belong to image apps."},
	{Name: "hooks", Title: "Hooks and migrations", Prefix: "apps.<name>.", Note: "Hooks and migrations belong to image apps. A step is either `backup` or `run`, never both."},
	{Name: "jobs", Title: "jobs.<name>", Prefix: "jobs.<name>.", Code: true},
	{Name: "backups", Title: "backups.<name>", Prefix: "backups.<name>.", Code: true},
	{Name: "destinations", Title: "destinations.<name>", Prefix: "destinations.<name>.", Code: true},
	{Name: "state_backup", Title: "state_backup", Prefix: "state_backup.", Code: true},
	{Name: "probes", Title: "probes.<name>", Prefix: "probes.<name>.", Code: true, Note: "A probe has exactly one of `http`, `tcp` and `service`."},
	{Name: "peers", Title: "peers", Prefix: "peers.", Code: true},
	{Name: "alerts", Title: "alerts", Prefix: "alerts.", Code: true},
	{Name: "telemetry", Title: "telemetry", Prefix: "telemetry.", Code: true},
	{Name: "ingress", Title: "ingress", Prefix: "ingress.", Code: true, Note: "Image roles publish with `apps.<name>.roles.<role>.hostnames` and select a policy with `apps.<name>.roles.<role>.access`. Compose apps publish with `apps.<name>.hostnames`, whose entries specify `hostname`, `service`, `port` and optional `access`. Access keys need 3.2.0-rc.2 or later. Omission of `access` means public; removing it can make a hostname public. `cloudflare.account_id` and `cloudflare.api_token_secret` are optional. Leaving either out is not in a release yet: `min_version` can name the release that ships it once it is out. See the managed-ingress guide for adoption, takeover and cleanup."},
}

// hookKeys are the keys of a list of hook steps, which pre_deploy and post_deploy share.
func hookKeys(list string) []Key {
	p := "apps.<name>.hooks." + list + "[]."
	return []Key{
		{Path: p + "backup", Since: "0.1.0", Section: "hooks", Type: "name", Description: "The step runs the backup of this name and waits for it. The name must be a key of `backups`. A `backup` step takes no other setting."},
		{Path: p + "run", Since: "0.1.0", Section: "hooks", Type: "list", Description: "The step runs this command, as a list, in a container of the new image with the app's environment."},
		{Path: p + "timeout", Since: "0.1.0", Section: "hooks", Type: "duration", Default: defaultCommandTimeout, Description: "A `run` step: the time limit of each attempt, from `1s` to `24h`. A command that runs past it is never retried, because it may still be running."},
		{Path: p + "retries", Since: "0.1.0", Section: "hooks", Type: "integer", Default: "0", Description: "A `run` step: how many more times the command runs after it exits non-zero, from 0 to 5. Set it only for a command that is safe to run again."},
	}
}

// Keys is every key of the manifest, in reference order.
//
//go:generate go run ./gendocs
var Keys = slices.Concat(
	[]Key{
		{Path: "ingress.cloudflare.access", Since: "3.2.0-rc.2", Section: "ingress", Type: "map", Description: "Cloudflare Access protection for hostname policy references. Requires a Zero Trust account with one-time PIN login."},
		{Path: "ingress.cloudflare.access.login", Since: "3.2.0-rc.2", Section: "ingress", Type: "list", Required: true, Description: "The login methods: exactly `[onetimepin]`."},
		{Path: "ingress.cloudflare.access.session", Since: "3.2.0-rc.2", Section: "ingress", Type: "duration", Default: DefaultAccessSession, Description: "Application session duration from `0s` through `720h`, inclusive. Uses Go duration units, including compound durations. Kedgr does not change the global session; ingress status reports when it is shorter."},
		{Path: "ingress.cloudflare.access.policies", Since: "3.2.0-rc.2", Section: "ingress", Type: "map", Required: true, NamePattern: identifier.String(), Description: "Named reusable allow policies, created on first use by a deployed protected hostname. At least one policy is required. Matching unmarked policies are adopted read-only."},
		{Path: "ingress.cloudflare.access.policies.<name>", Since: "3.2.0-rc.2", Section: "ingress", Type: "map", Description: "One allow policy. At least one email or email domain is required; the lists form a union."},
		{Path: "ingress.cloudflare.access.policies.<name>.emails", Since: "3.2.0-rc.2", Section: "ingress", Type: "list", Description: "Bare email addresses, without display names, comments or whitespace. Domains ignore case; mailbox local parts retain case. No duplicate addresses."},
		{Path: "ingress.cloudflare.access.policies.<name>.email_domains", Since: "3.2.0-rc.2", Section: "ingress", Type: "list", Description: "Email domains, without wildcards, URLs or an `@` prefix. Domains ignore case and must not repeat."},
		{Path: "apps.<name>.roles.<role>.access", Since: "3.2.0-rc.2", Section: "roles", Type: "name", Description: "A policy from `ingress.cloudflare.access.policies` protecting every hostname of this role. Requires role hostnames. Omit for public access; an empty reference is invalid."},
		{Path: "apps.<name>.hostnames[].access", Since: "3.2.0-rc.2", Section: "apps", Type: "name", Applies: "compose", Description: "A policy from `ingress.cloudflare.access.policies` protecting this Compose hostname. Omit for public access; an empty reference is invalid."},
		{Path: "project", Since: "0.1.0", Section: "top", Type: "name", Required: true, Description: "The project's name, which prefixes service and Compose project names. Lowercase letters, digits, `_` and `-`, at most 63 characters, starting with a letter or digit."},
		{Path: "network", Since: "0.1.0", Section: "top", Type: "name", Default: "<project>-<environment>", Description: "Override the environment network to adopt an existing overlay network. `kedgr setup` creates it when it does not exist."},
		{Path: "servers", Since: "0.7.0", Section: "top", Type: "map", NamePattern: identifier.String(), Description: "Servers by name. Define them in the environment overlay when environments use different servers."},
		{Path: "servers.<name>.ssh", Since: "0.7.0", Section: "top", Type: "string", Required: true, Description: "The SSH destination `kedgr setup` connects to, such as `ops@10.0.0.5` or an alias from your SSH config. Setup uses it when the manifest names only this server, when this entry sets `agent: true`, or with `--server <name>`."},
		{Path: "servers.<name>.address", Since: "0.8.0", Section: "top", Type: "string", Description: "The server's private or VPN IP address. Required on every server in a cluster of several servers. When setup uses this server from the manifest (including an exact `--host` match to its `ssh`), a first install listens on `<address>:7710` unless `kedgr_address` or `--listen` says otherwise; an unmatched `--host` and `--local` still need `--listen`. A later run refuses when the agent listens on another address; when the server lost that address, `--listen` moves the agent."},
		{Path: "servers.<name>.kedgr_address", Since: "3.0.0-rc.2", Section: "top", Type: "string", Description: "The private or VPN IP address Kedgr's own API uses on this server when it differs from `address`. `kedgr node` listens on `<kedgr_address>:7711` and is registered there; on the agent's server a first install listens on `<kedgr_address>:7710`. Needs `address`, which Docker Swarm keeps using. Setup does not move an agent whose address the server still has."},
		{Path: "servers.<name>.agent", Since: "3.0.0-rc.1", Section: "top", Type: "boolean", Default: "false", Description: "This server runs the control agent and is a manager. Required on exactly one server in a cluster of several servers (implied with one server)."},
		{Path: "servers.<name>.manager", Since: "3.0.0-rc.1", Section: "top", Type: "boolean", Default: "false", Description: "Join this server as an extra Swarm manager. Setup warns about an even number of managers."},
		{Path: "servers.<name>.labels", Since: "3.0.0-rc.1", Section: "top", Type: "map", NamePattern: labelKey.String(), Description: "Node labels setup applies at join and keeps in line on every run. Keys starting with `kedgr.` are reserved."},
		{Path: "servers.<name>.labels.<label>", Since: "3.0.0-rc.1", Section: "top", Type: "string", Description: "The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\\^$/`: the characters a Swarm constraint accepts."},
		{Path: "protected", Since: "0.1.0", Section: "top", Type: "boolean", Default: "false", Description: "Protect the environment: digest-only deploys, and changes that an AI agent's token asks for are held for approval."},
		{Path: "registries", Since: "0.1.0", Section: "top", Type: "map", Description: "Registry credentials, by registry host."},
		{Path: "secrets", Since: "0.4.0", Section: "top", Type: "map", NamePattern: envName.String(), Description: "Secrets Kedgr may generate, by name. Each must be read by an app."},
		{Path: "apps", Since: "0.1.0", Section: "top", Type: "map", Required: true, NamePattern: identifier.String(), Description: "The apps, by name. At least one. The name `ingress` is reserved for the managed ingress connector."},
		{Path: "jobs", Since: "0.1.0", Section: "top", Type: "map", NamePattern: identifier.String(), Description: "Scheduled or on-demand commands, by name."},
		{Path: "backups", Since: "0.1.0", Section: "top", Type: "map", NamePattern: identifier.String(), Description: "Volume backups, by name."},
		{Path: "destinations", Since: "0.1.0", Section: "top", Type: "map", NamePattern: identifier.String(), Description: "Object storage for backups and state backups, by name."},
		{Path: "state_backup", Since: "0.1.0", Section: "top", Type: "map", Description: "Snapshots of the agent's own state."},
		{Path: "telemetry", Since: "0.1.0", Section: "top", Type: "map", Description: "OpenTelemetry export of metrics and operation records."},
		{Path: "probes", Since: "0.1.0", Section: "top", Type: "map", NamePattern: identifier.String(), Description: "Scheduled checks, by name."},
		{Path: "peers", Since: "0.1.0", Section: "top", Type: "map", NamePattern: identifier.String(), Description: "Other agents to watch, by name."},
		{Path: "alerts", Since: "0.1.0", Section: "top", Type: "map", Description: "Where alerts go."},
		{Path: "ingress", Since: "0.1.0", Section: "top", Type: "map", Description: "Managed Cloudflare Tunnel."},
		{Path: "aliases", Since: "0.2.0", Section: "top", Type: "map", NamePattern: identifier.String(), Description: "Short names for command lines, for people at a terminal. At most 64. The MCP server does not offer them. See [Aliases](#aliases)."},
		{Path: "aliases.<alias>", Since: "0.2.0", Section: "top", Type: "string", Description: "The command line the alias stands for: a command that talks to an agent, then its arguments, separated by spaces. Quotes are not interpreted, and `-e` and `--config` are not allowed."},
		{Path: "min_version", Since: "0.2.0", Section: "top", Type: "version", Description: "The oldest Kedgr release the manifest works with, such as `0.9.0`. The CLI and the agent refuse a manifest that needs a newer release. See [the top of `kedgr.yml`](#the-top-of-kedgryml)."},

		{Path: "timezone", Since: "0.2.0", Section: "top", Type: "string", Default: "UTC", Description: "The time zone every `schedule` is read in, as an IANA name such as `Europe/Lisbon`. A time that does not exist on a day, because the clocks go forward, is skipped. A time that happens twice, because they go back, runs once, the first time. See [Scheduled commands](#step-9-scheduled-commands)."},

		{Path: "registries.<host>.username", Since: "0.1.0", Section: "registries", Type: "string", Required: true, Description: "The user name for the registry."},
		{Path: "registries.<host>.password_secret", Since: "0.1.0", Section: "registries", Type: "secret name", Required: true, Description: "The secret that holds the password. Store it with `kedgr secret set NAME --registry <host>`."},

		{Path: "secrets.<SECRET>.generate", Since: "0.4.0", Section: "secrets", Type: "map", Required: true, Description: "Generated by `kedgr setup` at a terminal and by `kedgr secret generate` without a name, only while the secret is not stored and no app that reads it was ever deployed."},
		{Path: "secrets.<SECRET>.generate.format", Since: "0.4.0", Section: "secrets", Type: "string", Required: true, Enum: GenerateFormats, Description: "How the value is encoded: `hex`, URL-safe `base64` without padding, or `alnum`."},
		{Path: "secrets.<SECRET>.generate.bytes", Since: "0.4.0", Section: "secrets", Type: "integer", Default: "32", Description: "How many random bytes (for hex and base64) or characters (for alnum), from 16 to 256."},

		{Path: "apps.<name>.kind", Since: "0.1.0", Section: "apps", Type: "string", Required: true, Enum: []string{"image", "compose"}, Description: "The kind of app: an image app runs as Swarm services, a Compose app as a Docker Compose project."},
		{Path: "apps.<name>.image", Since: "0.1.0", Section: "apps", Type: "string", Required: true, Applies: "image", Description: "The image's repository, with no tag or digest."},
		{Path: "apps.<name>.roles", Since: "0.1.0", Section: "apps", Type: "map", Required: true, Applies: "image", NamePattern: identifier.String(), Description: "The app's roles, by name, at least one. A role is a set of containers that run the image with a command, replicas and health check of its own."},
		{Path: "apps.<name>.file", Since: "0.1.0", Section: "apps", Type: "string", Required: true, Applies: "compose", Description: "The Compose file's path, relative to the manifest directory. No `..`."},

		{Path: "apps.<name>.hostnames", Since: "3.2.0-rc.1", Section: "apps", Type: "list", Applies: "compose", Description: "Public hostnames of a Compose app. Each entry names the hostname, service and container port. Needs `ingress`. A hostname belongs to one app and service."},
		{Path: "apps.<name>.hostnames[].hostname", Since: "3.2.0-rc.1", Section: "apps", Type: "string", Required: true, Description: "The public hostname, unique across image roles and Compose apps."},
		{Path: "apps.<name>.hostnames[].service", Since: "3.2.0-rc.1", Section: "apps", Type: "name", Required: true, Description: "The Compose service to publish. It must join the environment's shared network and want at least one replica."},
		{Path: "apps.<name>.hostnames[].port", Since: "3.2.0-rc.1", Section: "apps", Type: "integer", Required: true, Description: "The service's container port, from 1 to 65535."},
		{Path: "apps.<name>.project_name", Since: "0.1.0", Section: "apps", Type: "name", Default: "<project>-<environment>-<app>", Applies: "compose", Description: "The Compose project name. Never change it once the app holds data."},
		{Path: "apps.<name>.stateful", Since: "0.1.0", Section: "apps", Type: "boolean", Default: "false", Applies: "compose", Description: "Recreating, removing or scaling down the app's containers needs `--allow-recreate` and an `admin` token. Once a release with `stateful: true` is applied, a deploy, rollback or adoption that drops it or changes the app's kind is refused until an admin runs `kedgr stateful clear APP`."},
		{Path: "apps.<name>.depends_on", Since: "0.2.0", Section: "apps", Type: "list", Description: "The apps that `kedgr deploy` without an app deploys before this one. Each must be another app of the manifest, listed once, with no cycle. It orders nothing else."},
		{Path: "apps.<name>.env", Since: "0.1.0", Section: "apps", Type: "map", Description: "The environment of the app's containers. A variable's name starts with a letter or `_` and holds letters, digits and `_`. An image app's names may also hold hyphens and dots, as in `services__product-api__http__0` or `discovery.type`. A Compose app's may not, because its Compose file reads them as `${NAME}`. A secret's name holds only letters, digits and `_`. Hyphens and dots need 1.0.1 or later: set `min_version` to at least 1.0.1."},
		{Path: "apps.<name>.env.plain", Since: "0.1.0", Section: "apps", Type: "map", NamePattern: imageVarName.String(), Description: "Variables with a value written in the manifest, which is reviewed like code. Names that start with `KEDGR_` are reserved."},
		{Path: "apps.<name>.env.plain.<VAR>", Since: "0.1.0", Section: "apps", Type: "string", Description: "The variable's value."},
		{Path: "apps.<name>.env.secret", Since: "0.1.0", Section: "apps", Type: "list", Description: "Secrets whose values the containers get, kept in the agent. An entry is a secret's name, which is also the variable's name, or a one-key map from a variable to a secret's name, such as `DATABASE_URL: API_DATABASE_URL`. No variable twice, and none that is also in `plain`."},
		{Path: "apps.<name>.env.template", Since: "0.2.0", Section: "apps", Type: "map", NamePattern: imageVarName.String(), Description: "Variables whose value is built from secrets. The agent fills a template in when it deploys. The manifest and the release keep the template, and the filled value is a secret: it is redacted like one. A variable is in one of `plain`, `secret` and `template`. Names that start with `KEDGR_` are reserved."},
		{Path: "apps.<name>.env.template.<VAR>", Since: "0.2.0", Section: "apps", Type: "string", Description: "The variable's template: text with `${NAME}` where the value of the secret NAME goes, such as `postgres://app:${DB_PASSWORD}@db:5432/app`. `$$` writes one `$`, and any other `$` is an error. There are no defaults, no nesting and no references to variables. A reference cannot ask for URL encoding: the hex value `kedgr secret generate` makes by default needs none, but a password with `@` or `/` does, so use one that has none."},
		{Path: "apps.<name>.placement", Since: "3.0.0-rc.1", Section: "apps", Type: "map", Description: "Where the app runs: exactly one of `server` and `labels`, or `every_server` for an image app. Without it, Swarm places an image app's tasks on any server, and a Compose app runs on the agent's server. In a cluster of several servers, a Compose app and an image role with `volumes` must name a server."},
		{Path: "apps.<name>.placement.server", Since: "3.0.0-rc.1", Section: "apps", Type: "name", Description: "The one server the app runs on, by its key in `servers`."},
		{Path: "apps.<name>.placement.labels", Since: "3.0.0-rc.1", Section: "apps", Type: "map", Applies: "image", NamePattern: labelKey.String(), Description: "Node labels a server must all have to run the app's tasks. Keys starting with `kedgr.` are reserved."},
		{Path: "apps.<name>.placement.labels.<label>", Since: "3.0.0-rc.1", Section: "apps", Type: "string", Applies: "image", Description: "The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\\^$/`: the characters a Swarm constraint accepts."},
		{Path: "apps.<name>.placement.every_server", Since: "3.0.0-rc.2", Section: "apps", Type: "boolean", Default: "false", Applies: "image", Description: "Run `per_server` replicas (one by default) of each role on each server that has all of `labels`, or on every server without `labels`. It replaces the roles' `replicas` and refuses `server`. A role with `volumes` cannot use it."},
		{Path: "apps.<name>.placement.per_server", Since: "3.0.0-rc.2", Section: "apps", Type: "integer", Default: "1", Applies: "image", Description: "How many replicas of each role run on each matching server, from 1 to 10. Needs `every_server: true`. Each one above the first is its own Swarm service, `<service>-2`, `<service>-3` and so on, and all answer to `<app>-<role>` on the network."},
		{Path: "apps.<name>.deploy", Since: "0.1.0", Section: "apps", Type: "map", Applies: "image", Description: "How a rollout of a new version runs."},
		{Path: "apps.<name>.deploy.deploy_timeout", Since: "0.1.0", Section: "apps", Type: "duration", Default: defaultDeployTimeout, Applies: "image", Description: "Maximum time an image rollout waits for another replica of the new version to become healthy. Each increase in healthy replicas and each verified role starts a fresh window. Only a new high count of distinct healthy replicas renews the current role's window."},
		{Path: "apps.<name>.deploy.drain_timeout", Since: "0.1.0", Section: "apps", Type: "duration", Default: "30s", Applies: "image", Description: "Time the old version gets to finish its requests. Once Kedgr confirms the new replicas are healthy, it allows this duration plus 15 seconds for Swarm to complete the update and the old tasks to drain."},
		{Path: "apps.<name>.deploy.start_attempts", Since: "0.1.0", Section: "apps", Type: "integer", Default: "3", Applies: "image", Description: "How many failed task starts end a rollout, from 1 to 10. Until then, Swarm keeps trying the failed replica. An update that runs out of attempts restores the previous version. `deploy_timeout` can end the rollout first."},
		{Path: "apps.<name>.deploy.order", Since: "0.2.0", Section: "apps", Type: "string", Enum: []string{StartFirst, StopFirst}, Applies: "image", Description: "How an update replaces each role's old version. `start-first` starts the new one beside the old one. `stop-first` stops each old replica before its replacement starts, so two versions of a role with one replica never write a volume at once. With several replicas, new ones write beside old ones until all are replaced. Empty: `stop-first` for a role that mounts a read-write volume, and `start-first` for any other role. `config validate` warns about `start-first` on a role with a read-write volume, and about more than one replica of one."},
		{Path: "apps.<name>.deploy.verify", Since: "0.2.0", Section: "apps", Type: "boolean", Default: "true", Description: "Whether a deploy checks, once the new version serves, that published hostnames answer from outside. Image apps also check that each role with a `port` answers on the shared network. A check that fails only warns: the deploy still succeeds. `false` turns these checks off. It does not turn off a role's `readiness`."},
		{Path: "apps.<name>.deploy.retain", Since: "0.1.0", Section: "apps", Type: "integer", Default: "5", Description: "The number of recent releases and, separately, terminal operation journals kept per app, at least 1. The applied release is kept as well. A value of 1 leaves no previous release for an ordinary rollback."},
		{Path: "apps.<name>.hooks", Since: "0.1.0", Section: "apps", Type: "map", Applies: "image", Description: "Steps that run around a deploy. An overlay's list replaces the base manifest's."},
		{Path: "apps.<name>.hooks.pre_deploy", Since: "0.1.0", Section: "apps", Type: "list", Applies: "image", Description: "Steps that run in order before the new version starts. A failed step stops the deploy."},
		{Path: "apps.<name>.hooks.post_deploy", Since: "0.1.0", Section: "apps", Type: "list", Applies: "image", Description: "Steps that run in order after the new version is serving."},
		{Path: "apps.<name>.migrations", Since: "0.1.0", Section: "apps", Type: "map", Applies: "image", Description: "Database migrations, which run as a step of the deploy after the pre-deploy hooks."},

		{Path: "apps.<name>.roles.<role>.service", Since: "0.1.0", Section: "roles", Type: "name", Default: "<project>-<environment>-<app>-<role>", Description: "The name of the role's Swarm service. Set it to adopt an existing service."},
		{Path: "apps.<name>.roles.<role>.command", Since: "0.1.0", Section: "roles", Type: "list", Default: "the image's", Description: "The container's command, as a list."},
		{Path: "apps.<name>.roles.<role>.entrypoint", Since: "0.2.0", Section: "roles", Type: "list", Default: "the image's", Description: "The container's entrypoint, as a list. `command` is passed to it as arguments."},
		{Path: "apps.<name>.roles.<role>.user", Since: "0.2.0", Section: "roles", Type: "string", Default: "the image's", Description: "The user the container runs as: a name or a number, with a group after a colon, such as `1000:1000`."},
		{Path: "apps.<name>.roles.<role>.replicas", Since: "0.1.0", Section: "roles", Type: "integer", Default: "1", Description: "The number of replicas, at least 1. Not with `placement.every_server`."},
		{Path: "apps.<name>.roles.<role>.port", Since: "0.1.0", Section: "roles", Type: "integer", Description: "The port the role listens on, from 0 to 65535. Needed for `hostnames`."},
		{Path: "apps.<name>.roles.<role>.health", Since: "0.1.0", Section: "roles", Type: "map", Default: "the image's", Description: "Readiness for a Swarm image role. Set exactly one of `test` and `uptime`."},
		{Path: "apps.<name>.roles.<role>.health.test", Since: "0.1.0", Section: "roles", Type: "list", Description: "The command, as a list that starts with `CMD` or `CMD-SHELL`. Exit code 0 means healthy. The image must contain the command."},
		{Path: "apps.<name>.roles.<role>.health.uptime", Since: "0.9.0", Section: "roles", Type: "duration", Description: "How long each Swarm task must stay running before Kedgr counts it as ready. Use a positive duration shorter than `deploy.deploy_timeout`, such as `20s`. Set uptime alone. Kedgr disables Docker health checks for the role."},
		{Path: "apps.<name>.roles.<role>.health.interval", Since: "0.1.0", Section: "roles", Type: "duration", Default: "30s for test", Description: "Time between Docker command checks."},
		{Path: "apps.<name>.roles.<role>.health.timeout", Since: "0.1.0", Section: "roles", Type: "duration", Default: "30s for test", Description: "The longest one Docker command check may take."},
		{Path: "apps.<name>.roles.<role>.health.start_period", Since: "0.1.0", Section: "roles", Type: "duration", Default: "0s for test", Description: "Grace time after the container starts. Docker ignores command check failures during this time."},
		{Path: "apps.<name>.roles.<role>.health.start_interval", Since: "0.1.0", Section: "roles", Type: "duration", Default: "Docker's for test", Description: "Time between command checks during the start period. Confirm Swarm support in your Docker version."},
		{Path: "apps.<name>.roles.<role>.health.retries", Since: "0.1.0", Section: "roles", Type: "integer", Default: "3 for test", Description: "Failed command checks in a row before Docker marks the container unhealthy, at least 1."},
		{Path: "apps.<name>.roles.<role>.readiness", Since: "1.0.0", Section: "roles", Type: "map", Description: "Opt-in readiness for a Swarm image role on the shared network. Before a deploy records the new release, the overlay helper sends `GET path` to the role's `port` until it answers `status`. A role that is not ready within `timeout`, or before the deploy deadline, fails the deploy, and the previous version is restored. Needs `port`. `deploy.verify: false` does not turn it off."},
		{Path: "apps.<name>.roles.<role>.readiness.path", Since: "1.0.0", Section: "roles", Type: "string", Required: true, Description: "The path to request. It starts with `/`, uses URL characters, and must not hold a secret: plans and events show it."},
		{Path: "apps.<name>.roles.<role>.readiness.status", Since: "1.0.0", Section: "roles", Type: "integer", Default: "200", Description: "The status that counts as ready, from 100 to 599. Redirects are not followed."},
		{Path: "apps.<name>.roles.<role>.readiness.timeout", Since: "1.0.0", Section: "roles", Type: "duration", Default: "30s", Description: "How long the deploy waits for the role to be ready, from `1s` to `deploy.deploy_timeout`. The deploy deadline also bounds it. Left out, it is 30s, or `deploy.deploy_timeout` when that is shorter."},
		{Path: "apps.<name>.roles.<role>.volumes", Since: "0.1.0", Section: "roles", Type: "list", Description: "Named volumes to mount, each `name:/absolute/path`, with `:ro` or `:rw` at the end. A named volume, never a host path."},
		{Path: "apps.<name>.roles.<role>.resources", Since: "0.1.0", Section: "roles", Type: "map", Description: "Resource limits of each container."},
		{Path: "apps.<name>.roles.<role>.resources.cpu", Since: "0.1.0", Section: "roles", Type: "string", Default: "no limit", Description: "Cores, as a string such as `\"0.5\"`."},
		{Path: "apps.<name>.roles.<role>.resources.memory", Since: "0.1.0", Section: "roles", Type: "string", Default: "no limit", Description: "Memory, such as `512M`, `1G` or `256MiB`."},
		{Path: "apps.<name>.roles.<role>.placement", Since: "3.0.0-rc.1", Section: "roles", Type: "map", Description: "Where the role's tasks run, in place of the app's `placement`: exactly one of `server` and `labels`, or `every_server`."},
		{Path: "apps.<name>.roles.<role>.placement.server", Since: "3.0.0-rc.1", Section: "roles", Type: "name", Description: "The one server the role's tasks run on, by its key in `servers`."},
		{Path: "apps.<name>.roles.<role>.placement.labels", Since: "3.0.0-rc.1", Section: "roles", Type: "map", NamePattern: labelKey.String(), Description: "Node labels a server must all have to run the role's tasks. Keys starting with `kedgr.` are reserved."},
		{Path: "apps.<name>.roles.<role>.placement.labels.<label>", Since: "3.0.0-rc.1", Section: "roles", Type: "string", Description: "The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\\^$/`: the characters a Swarm constraint accepts."},
		{Path: "apps.<name>.roles.<role>.placement.every_server", Since: "3.0.0-rc.2", Section: "roles", Type: "boolean", Default: "false", Description: "Run `per_server` replicas (one by default) of the role on each server that has all of `labels`, or on every server without `labels`. It replaces `replicas` and refuses `server`. A role with `volumes` cannot use it."},
		{Path: "apps.<name>.roles.<role>.placement.per_server", Since: "3.0.0-rc.2", Section: "roles", Type: "integer", Default: "1", Description: "How many replicas of the role run on each matching server, from 1 to 10. Needs `every_server: true`. Each one above the first is its own Swarm service, `<service>-2`, `<service>-3` and so on, and all answer to `<app>-<role>` on the network."},
		{Path: "apps.<name>.roles.<role>.hostnames", Since: "0.1.0", Section: "roles", Type: "list", Description: "Public hostnames of the role. They need `ingress` and `port`. A hostname belongs to one role."},
		{Path: "apps.<name>.roles.<role>.logging", Since: "0.2.0", Section: "roles", Type: "map", Description: "The log driver and options of the role's containers. They replace Kedgr's default log rotation, which is `max-size: 10m` and `max-file: 3` on `json-file` or `local`; any other driver gets nothing from Kedgr unless the role sets `logging`."},
		{Path: "apps.<name>.roles.<role>.logging.driver", Since: "0.2.0", Section: "roles", Type: "string", Required: true, Description: "The Docker log driver, such as `json-file`, `local` or `journald`, or a plugin image."},
		{Path: "apps.<name>.roles.<role>.logging.options", Since: "0.2.0", Section: "roles", Type: "map", NamePattern: logOptionKey.String(), Description: "Driver options, as strings, such as `max-size: 50m` and `max-file: \"5\"`. The role gets exactly these options. Quote a number."},
		{Path: "apps.<name>.roles.<role>.logging.options.<option>", Since: "0.2.0", Section: "roles", Type: "string", Description: "The option's value, at most 1024 bytes."},
	},
	hookKeys("pre_deploy"),
	hookKeys("post_deploy"),
	[]Key{
		{Path: "apps.<name>.migrations.version", Since: "0.1.0", Section: "hooks", Type: "list", Required: true, Description: "The command that prints one line naming the current schema state. Kedgr stores the line and never interprets it."},
		{Path: "apps.<name>.migrations.apply", Since: "0.1.0", Section: "hooks", Type: "list", Required: true, Description: "The command that brings the schema to the latest state the image knows."},
		{Path: "apps.<name>.migrations.revert", Since: "0.1.0", Section: "hooks", Type: "list", Description: "The command that brings the schema back to a given state, which `kedgr rollback --revert-schema` uses. Exactly one argument must be the standalone word `{target}`."},
		{Path: "apps.<name>.migrations.timeout", Since: "0.1.0", Section: "hooks", Type: "duration", Default: defaultCommandTimeout, Description: "The time limit of each migration command, from `1s` to `24h`."},
		{Path: "apps.<name>.migrations.retries", Since: "0.1.0", Section: "hooks", Type: "integer", Default: "0", Description: "How many times a failed `apply` runs again, from 0 to 5. `version` and `revert` are never retried."},

		{Path: "jobs.<name>.app", Since: "0.1.0", Section: "jobs", Type: "name", Required: true, Description: "The app the job runs in."},
		{Path: "jobs.<name>.role", Since: "0.1.0", Section: "jobs", Type: "name", Description: "For an image app: the role whose environment, limits and named volumes the job container takes. Needed when the app has several roles. Not with `service`."},
		{Path: "jobs.<name>.service", Since: "0.1.0", Section: "jobs", Type: "name", Description: "For a Compose app: the service that runs the command. Not with `role`."},
		{Path: "jobs.<name>.schedule", Since: "0.1.0", Section: "jobs", Type: "string", Default: "on demand", Description: "A five-field cron expression, read in the manifest's `timezone`, UTC by default. Without it the job runs only on demand."},
		{Path: "jobs.<name>.command", Since: "0.1.0", Section: "jobs", Type: "list", Required: true, Description: "The command to run, as a list. An image app runs it in a new container of its applied release, and a Compose app in its service's container."},
		{Path: "jobs.<name>.timeout", Since: "0.1.0", Section: "jobs", Type: "duration", Default: defaultJobTimeout, Description: "The time limit of a run, from `1s` to `24h`. A run past it is stopped; for an image app that stops its container."},

		{Path: "backups.<name>.app", Since: "0.1.0", Section: "backups", Type: "name", Required: true, Description: "The app that mounts the volume, or that the command runs in."},
		{Path: "backups.<name>.volume", Since: "0.1.0", Section: "backups", Type: "string", Description: "What to back up: a volume, archived whole. For a Compose app, the key in the Compose file's top-level `volumes`; Kedgr works out the real Docker name. For an image app, the name of a volume one of its roles mounts. A backup has exactly one of `volume` and `command`."},
		{Path: "backups.<name>.command", Since: "0.2.0", Section: "backups", Type: "list", Description: "What to back up instead of a volume: a command whose standard output is the backup, such as a database dump. The output is compressed and sent to the destination as it is produced, with nothing written to the server's disk. A command that exits non-zero, or writes nothing, fails the backup and nothing is kept. Restore it with `kedgr restore KEY --exec`."},
		{Path: "backups.<name>.service", Since: "0.2.0", Section: "backups", Type: "name", Description: "For a command backup of a Compose app: the service whose running container runs the command. Not with `role`."},
		{Path: "backups.<name>.role", Since: "0.2.0", Section: "backups", Type: "name", Description: "For a command backup of an image app: the role whose environment, limits and named volumes the command's new container takes. Needed when the app has several roles. Not with `service`."},
		{Path: "backups.<name>.timeout", Since: "0.2.0", Section: "backups", Type: "duration", Default: defaultJobTimeout, Description: "For a command backup: the time limit of the command, from `1s` to `24h`. A command past it is stopped and the backup fails."},
		{Path: "backups.<name>.schedule", Since: "0.1.0", Section: "backups", Type: "string", Default: "on demand", Description: "A five-field cron expression, read in the manifest's `timezone`, UTC by default. Without it the backup runs only on demand or from a deploy hook."},
		{Path: "backups.<name>.destination", Since: "0.1.0", Section: "backups", Type: "name", Required: true, Description: "A key of `destinations`."},
		{Path: "backups.<name>.prefix", Since: "0.1.0", Section: "backups", Type: "string", Default: "<app>/<volume>", Description: "Where the backup's objects sit in the bucket, under `<project>/<environment>/`. A command backup has `<app>/command` in place of `<app>/<volume>`."},
		{Path: "backups.<name>.encrypt", Since: "1.0.0", Section: "backups", Type: "boolean", Default: "false", Description: "Encrypt the backup, the volume archive or the command's output, on the server before it is uploaded, with a key derived from the environment's state key. Restoring the stored object needs that key."},
		{Path: "backups.<name>.before", Since: "0.1.0", Section: "backups", Type: "name", Description: "For a volume backup: a job to run first, such as one that dumps a database. If it fails, the backup fails and nothing is uploaded. A command backup needs no such job."},
		{Path: "backups.<name>.retention", Since: "0.1.0", Section: "backups", Type: "map", Description: "How many backups to keep."},
		{Path: "backups.<name>.retention.keep", Since: "0.1.0", Section: "backups", Type: "integer or all", Default: "all", Description: "`all`, or a whole number of at least 1: keep that many of the newest successful backups."},

		{Path: "destinations.<name>.type", Since: "0.1.0", Section: "destinations", Type: "string", Required: true, Enum: []string{"s3"}, Description: "The kind of storage: any S3-compatible object storage."},
		{Path: "destinations.<name>.endpoint", Since: "0.1.0", Section: "destinations", Type: "string", Default: "AWS", Description: "`https://host[:port]`, with no path. `http://` is accepted only for localhost or a loopback address. Leave it out for AWS."},
		{Path: "destinations.<name>.region", Since: "0.1.0", Section: "destinations", Type: "string", Description: "The bucket's region, when the storage needs one."},
		{Path: "destinations.<name>.bucket", Since: "0.1.0", Section: "destinations", Type: "string", Required: true, Description: "The bucket's name: 3 to 63 characters of lowercase letters, digits, `.` and `-`, starting and ending with a letter or digit."},
		{Path: "destinations.<name>.access_key_secret", Since: "0.1.0", Section: "destinations", Type: "secret name", Required: true, Description: "The secret that holds the access key."},
		{Path: "destinations.<name>.secret_key_secret", Since: "0.1.0", Section: "destinations", Type: "secret name", Required: true, Description: "The secret that holds the secret key."},

		{Path: "state_backup.destination", Since: "0.1.0", Section: "state_backup", Type: "name", Required: true, Description: "A key of `destinations`."},
		// Stored format: the default snapshot prefix documented here is written to snapshot object keys and read back later, also by agents restored from a snapshot or backup
		// taken before the rename to Kedgr. Keep these bytes; TestStateBackupPrefixDefaultIsFrozen pins them.
		{Path: "state_backup.prefix", Since: "0.1.0", Section: "state_backup", Type: "string", Default: "berthy-state", Description: "The object prefix of the snapshots, under `<project>/<environment>/`."},
		{Path: "state_backup.schedule", Since: "0.1.0", Section: "state_backup", Type: "string", Default: DefaultStateBackupSchedule, Description: "A five-field cron expression, read in the manifest's `timezone`, UTC by default. The default is daily at 03:17."},
		{Path: "state_backup.keep", Since: "0.1.0", Section: "state_backup", Type: "integer", Default: "14", Description: "The number of snapshots kept, from 1 to 1000."},

		{Path: "probes.<name>.http", Since: "0.1.0", Section: "probes", Type: "string", Description: "A URL, `http` or `https`, with a host."},
		{Path: "probes.<name>.tcp", Since: "0.1.0", Section: "probes", Type: "string", Description: "`host:port`, with a port from 1 to 65535."},
		{Path: "probes.<name>.service", Since: "0.1.0", Section: "probes", Type: "map", Description: "A role or Compose service on the shared network, reached by the overlay helper. A Compose service must join the shared network."},
		{Path: "probes.<name>.service.app", Since: "0.1.0", Section: "probes", Type: "name", Required: true, Description: "The app, which must be in the manifest."},
		{Path: "probes.<name>.service.role", Since: "0.1.0", Section: "probes", Type: "name", Description: "The role, or for a Compose app the service. May be left out when the app has one role."},
		{Path: "probes.<name>.service.port", Since: "0.1.0", Section: "probes", Type: "integer", Required: true, Description: "The port, from 1 to 65535."},
		{Path: "probes.<name>.service.path", Since: "0.1.0", Section: "probes", Type: "string", Description: "The path to request. It starts with `/`."},
		{Path: "probes.<name>.expect_status", Since: "0.1.0", Section: "probes", Type: "list", Default: "any 200 to 399", Description: "The status codes that count as healthy, each from 100 to 599."},
		{Path: "probes.<name>.interval", Since: "0.1.0", Section: "probes", Type: "duration", Default: "30s", Description: "Time between runs. At least `5s`."},
		{Path: "probes.<name>.timeout", Since: "0.1.0", Section: "probes", Type: "duration", Default: "5s", Description: "The longest one run may take. Shorter than `interval`. For a `service` probe, from `1s` to `25s`."},
		{Path: "probes.<name>.failures", Since: "0.1.0", Section: "probes", Type: "integer", Default: "3", Description: "Failed runs in a row before the state changes, at least 1."},

		{Path: "peers.<name>", Since: "0.1.0", Section: "peers", Type: "string", Description: "The base URL of another agent to watch: `http` or `https`, a host and a port, and no path, query or user."},

		{Path: "alerts.reminder", Since: "0.2.0", Section: "alerts", Type: "duration", Default: "4h", Description: "How often to repeat an alert while its check keeps failing, on every channel. `0s` turns reminders off."},
		{Path: "alerts.deploys", Since: "0.2.0", Section: "alerts", Type: "string", Default: deploysFailed, Enum: []string{deploysFailed, deploysAll, deploysNone}, Description: "Which deploys and rollbacks send a message when they end, on every channel."},
		{Path: "alerts.telegram", Since: "0.1.0", Section: "alerts", Type: "map", Description: "Alerts to one Telegram chat."},
		{Path: "alerts.telegram.bot_token_secret", Since: "0.1.0", Section: "alerts", Type: "secret name", Required: true, Description: "The secret that holds the bot token."},
		{Path: "alerts.telegram.chat_id", Since: "0.1.0", Section: "alerts", Type: "string", Required: true, Description: "A numeric chat ID, or `@channel_name`. Quote it."},
		{Path: "alerts.webhook", Since: "0.2.0", Section: "alerts", Type: "map", Description: "Alerts as an HTTP POST of a small JSON document: `project`, `environment`, `kind` (`check`, `deploy` or `test`), `name`, `state`, `detail`, `since` and `text`, the line Telegram would get. It holds no application output and no secret value."},
		{Path: "alerts.webhook.url_secret", Since: "0.2.0", Section: "alerts", Type: "secret name", Required: true, Description: "The secret that holds the URL, an `http` or `https` URL with a host. The URL is often the credential, so it is never in the manifest."},
		{Path: "alerts.heartbeat", Since: "0.2.0", Section: "alerts", Type: "map", Description: "Dead man's switch: the agent sends one `GET` to a URL every `interval` while it runs and Docker answers, with a 5-second timeout and no retries. A service that watches for the pings raises the alarm when they stop. `kedgr checks` and `doctor` show a `heartbeat` entry with the time of the last accepted ping. It is `unknown` when the URL cannot be reached, and it never alerts."},
		{Path: "alerts.heartbeat.url_secret", Since: "0.2.0", Section: "alerts", Type: "secret name", Required: true, Description: "The secret that holds the URL, an `http` or `https` URL with a host. A 2xx answer counts as accepted."},
		{Path: "alerts.heartbeat.interval", Since: "0.2.0", Section: "alerts", Type: "duration", Default: "1m", Description: "Time between pings. At least `10s`. A change applies within a minute."},
		{Path: "alerts.webhook.headers_secret", Since: "0.2.0", Section: "alerts", Type: "secret name", Description: "The secret that holds request headers, `name=value,name=value`, for example an `Authorization` header."},

		{Path: "telemetry.otlp_endpoint", Since: "0.1.0", Section: "telemetry", Type: "string", Required: true, Description: "The collector's OTLP endpoint. The agent runs on the host, so it must be an address the host can reach; a Docker service name does not resolve there."},
		{Path: "telemetry.headers_secret", Since: "0.1.0", Section: "telemetry", Type: "secret name", Description: "The secret that holds request headers in the `OTEL_EXPORTER_OTLP_HEADERS` form, `name=value,name=value`, for backends that need authorization."},

		{Path: "ingress.cloudflare", Since: "0.1.0", Section: "ingress", Type: "map", Required: true, Description: "Managed ingress: Kedgr owns the tunnel, the connector that runs on the server, the hostname routes and the DNS records."},
		{Path: "ingress.cloudflare.account_id", Since: "0.1.0", Section: "ingress", Type: "string", Description: "The Cloudflare account that owns the tunnel. Optional: without it, the agent uses the account of the managed credential stored under `api_token_secret`, or else of applied ingress."},
		{Path: "ingress.cloudflare.api_token_secret", Since: "0.1.0", Section: "ingress", Type: "secret name", Default: (Cloudflare{}).TokenSecret(), Description: "The secret that holds the Cloudflare API token. Optional."},
		{Path: "ingress.cloudflare.image", Since: "0.1.0", Section: "ingress", Type: "string", Required: true, Description: "The connector's image, with a tag or a digest."},
		{Path: "ingress.cloudflare.replicas", Since: "0.1.0", Section: "ingress", Type: "integer", Default: "1", Description: "The number of connectors, at least 1."},
		{Path: "ingress.cloudflare.tunnel", Since: "0.1.0", Section: "ingress", Type: "name", Default: "<project>-<environment>", Description: "The tunnel's name in Cloudflare."},
		{Path: "ingress.cloudflare.placement", Since: "3.0.0-rc.1", Section: "ingress", Type: "map", Description: "Where the connectors run: exactly one of `server` and `labels`, or `every_server`. Without it, Swarm places them on any server."},
		{Path: "ingress.cloudflare.placement.server", Since: "3.0.0-rc.1", Section: "ingress", Type: "name", Description: "The one server the connectors run on, by its key in `servers`."},
		{Path: "ingress.cloudflare.placement.labels", Since: "3.0.0-rc.1", Section: "ingress", Type: "map", NamePattern: labelKey.String(), Description: "Node labels a server must all have to run a connector. Keys starting with `kedgr.` are reserved."},
		{Path: "ingress.cloudflare.placement.labels.<label>", Since: "3.0.0-rc.1", Section: "ingress", Type: "string", Description: "The label's value: 1 to 128 letters, digits, a vertical bar or `:-_.*()?+[]\\^$/`: the characters a Swarm constraint accepts."},
		{Path: "ingress.cloudflare.placement.every_server", Since: "3.0.0-rc.1", Section: "ingress", Type: "boolean", Default: "false", Description: "Run one connector on each server that has all of `labels`, or on every server without `labels`. It replaces `replicas`."},
		{Path: "ingress.cloudflare.dns", Since: "0.1.0", Section: "ingress", Type: "boolean", Default: "true", Description: "Whether Kedgr creates the DNS records."},
	},
)

// keyAt returns the key at path.
func keyAt(path string) (Key, bool) {
	for _, k := range Keys {
		if k.Path == path {
			return k, true
		}
	}
	return Key{}, false
}

// placeholder returns the placeholder, such as "<name>", that the keys under the map at path use for the map's own keys.
func placeholder(path string) (string, bool) {
	prefix := path + ".<"
	for _, k := range Keys {
		if rest, ok := strings.CutPrefix(k.Path, prefix); ok {
			if end := strings.Index(rest, ">"); end >= 0 {
				return "<" + rest[:end+1], true
			}
		}
	}
	return "", false
}
