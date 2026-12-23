#!/bin/bash
# 04-identity-env proves the KEDGR_* variables on the real Swarm. A container of an image app carries its environment,
# project, app, role, tag and digest, so the app can tag what it reports. A digest deploy has an empty tag, a rollback gives
# the tag and digest of the release it returns to, and a deploy that keeps the version gives the service the same environment
# twice. A pre_deploy run hook's container has the app's identity and an empty role. That deploy also migrates: it names
# each command it runs and leaves no schema version container, and neither does recovery after a version command that timed
# out. The manifest refuses a KEDGR_ name. A Compose app gets the environment, project and app in its .env file, which its
# Compose file passes on.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

# expect_line NAME TEXT LINE: TEXT has LINE as one whole line.
expect_line() {
  if grep -qxF -- "$3" <<<"$2"; then
    pass "$1"
  else
    fail "$1" "no line '$3'"
    detail_block "$2"
  fi
}

# expect_identity NAME VERSION DIGEST: the environment of a running web container carries the identity of a release. VERSION
# is the tag, or "" for a digest deploy, so its line must be exactly KEDGR_VERSION=.
expect_identity() {
  local out code
  out=$(adm exec web -- env 2>&1); code=$?
  expect_code "$1: exec reads the environment" 0 "$code" "$out"
  expect_line "$1: KEDGR_ENVIRONMENT" "$out" "KEDGR_ENVIRONMENT=$ENVN"
  expect_line "$1: KEDGR_PROJECT" "$out" "KEDGR_PROJECT=$PROJECT"
  expect_line "$1: KEDGR_APP" "$out" "KEDGR_APP=web"
  expect_line "$1: KEDGR_ROLE" "$out" "KEDGR_ROLE=main"
  expect_line "$1: KEDGR_VERSION" "$out" "KEDGR_VERSION=$2"
  expect_line "$1: KEDGR_IMAGE_DIGEST" "$out" "KEDGR_IMAGE_DIGEST=$3"
}

# env_json: the Env list of the Swarm service $PROJECT-$ENVN-web-main, as JSON.
env_json() { service_spec "$PROJECT-$ENVN-web-main" | grep -o '"Env":\[[^]]*\]'; }

# hook_manifest: the base manifest with a pre_deploy run hook that prints the Kedgr variables of its container.
hook_manifest() {
  base_manifest
  cat <<'YML'
    hooks:
      pre_deploy:
        - run: ["sh", "-c", "env | grep ^KEDGR_"]
    migrations:
      version: ["echo", "v1"]
      apply: ["true"]
YML
}

# command_containers KIND: the command containers of that kind in this environment, running or not.
command_containers() {
  d ps -a -q --filter "label=kedgr.project=$PROJECT" --filter "label=kedgr.environment=$ENVN" --filter "label=kedgr.oneoff=$1"
}

# expect_no_version_container NAME: a successful listing holds no schema version container.
expect_no_version_container() {
  local kind left code
  for kind in schema_before schema_after; do
    left=$(command_containers "$kind" 2>&1); code=$?
    expect_code "$1: list the $kind containers" 0 "$code" "$left"
    expect_eq "$1: no $kind container" "" "$left"
  done
}

# A tag deploy: the containers carry the tag and the digest that runs.
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v1" 0 "$code" "$out"
expect_identity "tag deploy" v1 "$WEB_V1_DIGEST"

# A digest deploy: no tag is asked for, so KEDGR_VERSION is empty and the digest is the one deployed.
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 by digest" 0 "$code" "$out"
expect_identity "digest deploy" "" "$WEB_V2_DIGEST"

# A rollback returns to v1, so the tag and the digest of v1 come back with it.
out=$(adm rollback web 2>&1); code=$?
expect_code "rollback" 0 "$code" "$out"
expect_identity "rollback" v1 "$WEB_V1_DIGEST"

# A deploy that keeps the version, twice: the service's environment is the same both times.
out=$(adm deploy --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy keeping the version" 0 "$code" "$out"
first=$(env_json)
expect_contains "the kept version has its tag in the service environment" "$first" '"KEDGR_VERSION=v1"'
out=$(adm deploy --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy keeping the version again" 0 "$code" "$out"
expect_eq "a deploy that keeps the version gives the same environment" "$first" "$(env_json)"

# A pre_deploy run hook: its one-off container belongs to the app, so KEDGR_ROLE is set and empty.
hook_manifest | write_manifest
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy with a pre_deploy run hook" 0 "$code" "$out"
hook_id=$(d ps -a -q --filter label=kedgr.oneoff=pre_hook | sed -n '1p')
hook_logs=""
if [ -n "$hook_id" ]; then
  hook_logs=$(d logs "$hook_id" 2>&1)
fi
expect_line "the hook container has KEDGR_APP" "$hook_logs" "KEDGR_APP=web"
expect_line "the hook container has an empty KEDGR_ROLE" "$hook_logs" "KEDGR_ROLE="
expect_line "the hook container has KEDGR_VERSION" "$hook_logs" "KEDGR_VERSION=v1"
for step in "pre-deploy command 1" "schema version command" "migration apply"; do
  expect_line "the deploy names the $step" "$out" "  running $step"
done
expect_no_version_container "after the deploy"
if [ -n "$(command_containers migration_apply)" ]; then
  pass "the migration apply container stays"
else
  fail "the migration apply container stays" "none listed"
fi

# A version command that never ends, as when the image ignores the argument and starts its server.
{
  base_manifest
  cat <<'YML'
    migrations:
      version: ["sh", "-c", "trap 'exit 1' TERM; sleep 600 & wait"]
      apply: ["true"]
      timeout: 8s
YML
} | write_manifest
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy with a version command that never ends" 1 "$code" "$out"
expect_line "the deploy names the command that never ends" "$out" "  running schema version command"
expect_contains "the deploy says it timed out" "$out" "schema version command timed out"
# The running agent retries recovery, which stops the container, removes it and ends the deploy.
recovered() { adm history web --json 2>/dev/null | jq -e 'any(.[]; .state == "interrupted")' >/dev/null; }
for _ in $(seq 1 120); do
  recovered && break
  sleep 0.5
done
if recovered; then
  pass "recovery ends the deploy as interrupted"
else
  fail "recovery ends the deploy as interrupted" "$(adm history web --json 2>&1)"
fi
expect_no_version_container "after recovery"
hook_manifest | write_manifest
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "the next deploy gets the lock" 0 "$code" "$out"

# The manifest refuses a KEDGR_ name in env.plain.
reserved=$RUN/reserved-manifest
mkdir -p "$reserved"
cat > "$reserved/kedgr.yml" <<YML
project: $PROJECT
network: $NETWORK
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        health:
          test: ["CMD", "true"]
    env:
      plain:
        KEDGR_X: "1"
YML
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$reserved" 2>&1); code=$?
if [ "$code" -ne 0 ]; then
  pass "config validate exits non-zero on a KEDGR_ name (exit $code)"
else
  fail "config validate exits non-zero on a KEDGR_ name" "exit 0"
fi
expect_contains "config validate names the reserved prefix" "$out" "names starting with KEDGR_ are reserved for Kedgr"

# A Compose app: its .env file names the environment, project and app, and the Compose file passes the app on.
cat > "$MAN/compose.yml" <<YML
services:
  who:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: ["sleep", "3600"]
    environment: ["WHO=\${KEDGR_APP}"]
YML
write_manifest <<YML
project: $PROJECT
network: $NETWORK
apps:
  shop:
    kind: compose
    file: compose.yml
YML
out=$(adm deploy shop --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy the Compose app" 0 "$code" "$out"
env_file=$(cat "$RUN/state/compose/$PROJECT-$ENVN-shop/.env" 2>&1)
expect_line "the Compose .env names the environment" "$env_file" "KEDGR_ENVIRONMENT='$ENVN'"
expect_line "the Compose .env names the project" "$env_file" "KEDGR_PROJECT='$PROJECT'"
expect_line "the Compose .env names the app" "$env_file" "KEDGR_APP='shop'"
if grep -q '^KEDGR_\(ROLE\|VERSION\|IMAGE_DIGEST\)=' <<<"$env_file"; then
  fail "the Compose .env has no role, version or digest" "$env_file"
else
  pass "the Compose .env has no role, version or digest"
fi
cid=$(d ps -q --filter status=running --filter label=com.docker.compose.project=$PROJECT-$ENVN-shop --filter label=com.docker.compose.service=who | sed -n '1p')
who=""
if [ -n "$cid" ]; then
  who=$(d exec "$cid" env 2>&1)
fi
expect_line "the Compose service passes the app on: WHO" "$who" "WHO=shop"

finish
