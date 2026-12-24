#!/bin/bash
# 12a-docs-schema proves the generated manifest reference and the JSON Schema, the way a person and an editor use them.
# `kedgr docs` prints the reference with no agent, no manifest and no -e. `kedgr config schema` prints a draft-07 schema, and
# `--overlay` one for an overlay. With python3, jsonschema (draft 7) and pyyaml, the schema accepts the manifests the harness
# and the examples use, including Compose, aliases, logging, env.secret mapping, alerts with deploys and telemetry.
# It accepts image variable names with hyphens and dots. It rejects a typo, a value outside an enum, a Compose variable
# name with a dot and a secret name with a hyphen, as does `config validate`. An editor completing keys cannot be
# driven here: the schema check stands in for it.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

WORK=$RUN/12a
rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK" || exit 1

# --- docs: local, with no agent, no manifest and no -e.
out=$("$BIN" docs 2>&1); code=$?
expect_code "docs prints the reference" 0 "$code" "$out"
for key in project network protected apps.\<name\> retention.keep deploys min_version secrets; do
  expect_contains "docs mentions $key" "$out" "$key"
done

out=$("$BIN" docs apps 2>&1); code=$?
expect_code "docs apps prints the apps section" 0 "$code" "$out"
expect_contains "docs apps lists deploy.retain" "$out" "deploy.retain"
expect_contains "docs apps lists env.secret" "$out" "env.secret"
expect_not_contains "docs apps does not list a backups key" "$out" "retention.keep"

for key in hostnames 'hostnames[].hostname' 'hostnames[].service' 'hostnames[].port'; do
  expect_contains "docs apps lists Compose $key" "$out" "$key"
done
expect_contains 'Compose keys name their release' "$out" 'Needs 3.2.0-rc.1 or later'
out=$("$BIN" docs ingress 2>&1) || { fail 'read ingress reference' "$out"; finish; }
for key in 'apps.<name>.roles.<role>.hostnames' 'apps.<name>.hostnames' hostname service port; do
  expect_contains "docs ingress explains $key" "$out" "$key"
done

out=$("$BIN" docs secrets 2>&1); code=$?
expect_code "docs secrets prints the secrets section" 0 "$code" "$out"
expect_contains "docs secrets lists generate.format" "$out" "generate.format"
expect_contains "docs secrets lists generate.bytes" "$out" "generate.bytes"
expect_not_contains "docs secrets does not list an apps key" "$out" "deploy.retain"

out=$("$BIN" docs backups 2>&1); code=$?
expect_code "docs backups prints the backups section" 0 "$code" "$out"
expect_contains "docs backups lists retention.keep" "$out" "retention.keep"
expect_not_contains "docs backups does not list an apps key" "$out" "deploy.retain"

out=$("$BIN" docs nope 2>&1); code=$?
expect_code "docs refuses an unknown section" 2 "$code" "$out"
expect_contains "the error lists the sections" "$out" "backups"

out=$("$BIN" docs apps.web.roles.api.replicas 2>&1); code=$?
expect_code "docs prints one key" 0 "$code" "$out"
expect_contains "docs key names the path" "$out" "apps.<name>.roles.<role>.replicas"
expect_contains "docs key names the type" "$out" "integer"

out=$("$BIN" docs apps.web.nope 2>&1); code=$?
expect_code "docs refuses an unknown key" 2 "$code" "$out"
expect_contains "docs unknown key wording" "$out" 'unknown section or key "apps.web.nope"'

# --- the schema.
"$BIN" config schema > schema.json 2> schema.err; code=$?
expect_code "config schema needs no -e" 0 "$code" "$(cat schema.err)"
"$BIN" config schema > /dev/full 2> schema-full.err; code=$?
expect_code "config schema reports a failed output write" 1 "$code" "$(cat schema-full.err)"
expect_contains "schema write failure is reported" "$(cat schema-full.err)" "cannot write schema"
"$BIN" config schema --overlay > overlay.json 2> overlay.err; code=$?
expect_code "config schema --overlay" 0 "$code" "$(cat overlay.err)"
expect_contains "the schema is draft-07" "$(cat schema.json)" '"$schema": "http://json-schema.org/draft-07/schema#"'

# check FILE SCHEMA: exits 0 when the YAML file is valid by the schema, and 1 with the reasons when it is not.
cat > "$WORK/check.py" <<'PY'
import json, sys
import jsonschema, yaml
schema = json.load(open(sys.argv[2], encoding="utf-8"))
jsonschema.Draft7Validator.check_schema(schema)
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
errors = sorted(jsonschema.Draft7Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
for e in errors[:5]:
    print("/".join(str(p) for p in e.path) + ": " + e.message[:200])
sys.exit(1 if errors else 0)
PY
check() { python3 "$WORK/check.py" "$1" "$2" 2>&1; }

if ! python3 -c 'import jsonschema, yaml' 2>/dev/null; then
  fail "python3 with jsonschema and pyyaml" "not installed in this WSL distro"
  finish
fi

# validate_with NAME SCHEMA FILE: the schema accepts the file.
accepts() {
  local out code
  out=$(check "$3" "$2"); code=$?
  expect_code "$1" 0 "$code" "$out"
}
rejects() {
  local out code
  out=$(check "$3" "$2"); code=$?
  expect_code "$1" 1 "$code" "$out"
}

# Compose entry requirements are checked by the generated schema, not handwritten YAML checks.
cat > compose-hostnames.yml <<YML
project: $PROJECT
ingress:
  cloudflare:
    account_id: acct
    api_token_secret: CF_TOKEN
    image: cloudflare/cloudflared:2026.11.0
apps:
  shop:
    kind: compose
    file: compose.yml
    hostnames:
      - {hostname: shop.example.com, service: web, port: 80}
YML
accepts 'schema accepts Compose hostnames' schema.json compose-hostnames.yml
sed 's/, port: 80//' compose-hostnames.yml > compose-missing-port.yml
rejects 'schema requires a Compose hostname port' schema.json compose-missing-port.yml
sed 's/port: 80/port: "80"/' compose-hostnames.yml > compose-wrong-type.yml
rejects 'schema refuses a mistyped Compose hostname port' schema.json compose-wrong-type.yml
sed 's/port: 80/port: 80, access: true/' compose-hostnames.yml > compose-access.yml
rejects 'schema refuses unknown access' schema.json compose-access.yml
sed 's/kind: compose/kind: image\n    image: nginx\n    roles: {web: {}}/' compose-hostnames.yml > image-app-hostnames.yml
rejects 'schema refuses app-level hostnames on images' schema.json image-app-hostnames.yml
cat > compose-hostnames-overlay.yml <<'YML'
apps:
  shop:
    hostnames:
      - {port: 81}
YML
accepts 'overlay accepts partial Compose hostname entries' overlay.json compose-hostnames-overlay.yml

# The harness's own manifest.
base_manifest > base.yml
accepts "the harness manifest is valid by the schema" schema.json base.yml

# A manifest that sets one of everything the recent keys added.
cat > rich.yml <<YML
project: $PROJECT
network: $NETWORK
protected: true
min_version: 0.9.0
registries:
  ghcr.io:
    username: acme
    password_secret: GHCR_TOKEN
apps:
  web:
    kind: image
    image: $REG/e2e/web
    depends_on: [db]
    roles:
      main:
        service: $PROJECT-$ENVN-web-main
        command: ["serve"]
        replicas: 2
        port: 8080
        health:
          test: ["CMD", "true"]
          interval: 10s
          timeout: 5s
          start_period: 1s
          start_interval: 1s
          retries: 3
        volumes: ["uploads:/data:ro"]
        resources:
          cpu: "0.5"
          memory: 512M
        hostnames: [web.example.com]
        logging:
          driver: json-file
          options:
            max-size: 10m
            max-file: "3"
    env:
      plain:
        LOG_LEVEL: info
      secret:
        - API_KEY
        - DB_URL: DATABASE_URL
    deploy:
      deploy_timeout: 120s
      drain_timeout: 30s
      start_attempts: 3
      retain: 5
    hooks:
      pre_deploy:
        - backup: main
        - run: ["true"]
          timeout: 1m
          retries: 1
      post_deploy:
        - run: ["true"]
    migrations:
      version: ["migrate", "version"]
      apply: ["migrate", "up"]
      revert: ["migrate", "down-to", "{target}"]
      timeout: 5m
      retries: 1
  db:
    kind: compose
    file: deploy/db.yml
    project_name: $PROJECT-db
    stateful: true
    env:
      secret:
        - DB_PASSWORD
secrets:
  API_KEY:
    generate:
      format: hex
      bytes: 32
jobs:
  cleanup:
    app: web
    role: main
    schedule: "30 2 * * *"
    timeout: 15m
    command: ["clean"]
  dump:
    app: db
    service: postgres
    command: ["dump"]
backups:
  main:
    app: db
    volume: data
    schedule: "0 1 * * *"
    destination: offsite
    prefix: db/data
    before: dump
    retention:
      keep: 14
  weekly:
    app: db
    volume: data
    destination: offsite
    retention:
      keep: all
destinations:
  offsite:
    type: s3
    endpoint: https://s3.example.com
    region: eu-central-1
    bucket: acme-backups
    access_key_secret: S3_KEY
    secret_key_secret: S3_SECRET
state_backup:
  destination: offsite
  prefix: berthy-state/prod
  schedule: "17 3 * * *"
  keep: 14
telemetry:
  otlp_endpoint: http://10.0.0.6:4318
  headers_secret: OTLP_HEADERS
probes:
  site:
    http: https://web.example.com/health
    expect_status: [200, 204]
    interval: 30s
    timeout: 5s
    failures: 3
  database:
    tcp: 10.0.0.5:5432
  inner:
    service:
      app: web
      role: main
      port: 8080
      path: /health
peers:
  dev: http://10.0.0.4:7710
alerts:
  reminder: 4h
  deploys: all
  telegram:
    bot_token_secret: TG_TOKEN
    chat_id: "-1001"
  webhook:
    url_secret: HOOK_URL
    headers_secret: HOOK_HEADERS
  heartbeat:
    url_secret: BEAT_URL
    interval: 1m
ingress:
  cloudflare:
    account_id: abc123
    api_token_secret: CF_TOKEN
    image: cloudflare/cloudflared:2026.11.0
    replicas: 1
    tunnel: $PROJECT-prod
    dns: true
aliases:
  weblogs: logs web --follow
  shell: exec web -- sh
YML
accepts "a manifest with Compose, aliases, logging, secret mapping, alerts and telemetry is valid by the schema" schema.json rich.yml
mkdir -p "$WORK/rich/deploy"
cp rich.yml rich/kedgr.yml
cat > "$WORK/rich/deploy/db.yml" <<'YML'
services:
  postgres:
    image: postgres:17-alpine
    networks: [environment]
networks:
  environment:
    external: true
    name: ${KEDGR_NETWORK}
YML
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$WORK/rich" 2>&1); code=$?
expect_code "config validate accepts the same manifest" 0 "$code" "$out"

# Image app variable names can include hyphens and dots, including the variable side of a secret mapping.
{
  base_manifest
  cat <<'YML'
    env:
      plain:
        discovery.type: single-node
        services__web-api__http__0: http://web-api-main:8080
      secret:
        - services__web-api__key: API_KEY
YML
} > image-variable-names.yml
accepts "the schema accepts image variable names with hyphens and dots" schema.json image-variable-names.yml

# Compose uses the strict variable grammar in the schema and in config validate.
mkdir -p compose-variable-names
cat > compose-variable-names/kedgr.yml <<YML
project: $PROJECT
network: $NETWORK
apps:
  shop:
    kind: compose
    file: compose.yml
    env:
      plain:
        discovery.type: single-node
YML
cp rich/deploy/db.yml compose-variable-names/compose.yml
rejects "the schema refuses a Compose variable name with a dot" schema.json compose-variable-names/kedgr.yml
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$WORK/compose-variable-names" 2>&1); code=$?
expect_code "config validate refuses a Compose variable name with a dot" 1 "$code" "$out"
expect_contains "config validate points to discovery.type" "$out" 'apps.shop.env.plain.discovery.type'

# Secret-name keys use the envName pattern in the schema and in config validate.
mkdir -p secret-name
{
  cat base.yml
  cat <<YML
telemetry:
  otlp_endpoint: http://10.0.0.6:4318
  headers_secret: a-b
YML
} > secret-name/kedgr.yml
out=$(check secret-name/kedgr.yml schema.json); code=$?
expect_code "the schema refuses telemetry.headers_secret: a-b" 1 "$code" "$out"
expect_contains "the schema names telemetry/headers_secret" "$out" 'telemetry/headers_secret'
expect_contains "the schema says the value does not match" "$out" 'does not match'
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$WORK/secret-name" 2>&1); code=$?
expect_code "config validate refuses telemetry.headers_secret: a-b" 1 "$code" "$out"
expect_contains "config validate points to telemetry.headers_secret" "$out" 'telemetry.headers_secret'

# The examples. The overlays are partial manifests: they are valid by the overlay schema, and not by the manifest schema.
EX=$REPO/examples/todo
accepts "examples/todo/kedgr.yml is valid by the schema" schema.json "$EX/kedgr.yml"
for overlay in "$EX"/kedgr.*.yml; do
  accepts "$(basename "$overlay") is valid by the overlay schema" overlay.json "$overlay"
  rejects "$(basename "$overlay") is not a whole manifest" schema.json "$overlay"
done
for env in dev prod; do
  out=$("$BIN" config validate -e "$env" --manifest-dir "$EX" 2>&1); code=$?
  expect_code "config validate accepts the example for $env" 0 "$code" "$out"
done

# A typo of a key: apps.web.rolez.
mkdir -p typo
sed 's/^    roles:/    rolez:/' base.yml > typo/kedgr.yml
rejects "the schema refuses apps.web.rolez" schema.json typo/kedgr.yml
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$WORK/typo" 2>&1); code=$?
expect_code "config validate refuses apps.web.rolez" 1 "$code" "$out"

# A value outside an enum: alerts.deploys.
mkdir -p enum
{
  cat base.yml
  cat <<YML
alerts:
  deploys: sometimes
  telegram:
    bot_token_secret: TG_TOKEN
    chat_id: "1"
YML
} > enum/kedgr.yml
rejects "the schema refuses alerts.deploys: sometimes" schema.json enum/kedgr.yml
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$WORK/enum" 2>&1); code=$?
expect_code "config validate refuses alerts.deploys: sometimes" 1 "$code" "$out"
sed -i 's/sometimes/all/' enum/kedgr.yml
accepts "the schema accepts alerts.deploys: all" schema.json enum/kedgr.yml
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$WORK/enum" 2>&1); code=$?
expect_code "config validate accepts alerts.deploys: all" 0 "$code" "$out"

finish
