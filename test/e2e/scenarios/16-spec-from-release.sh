#!/bin/bash
# 16-spec-from-release proves that a role's Swarm spec is a function of the release on the real Swarm. A deploy over a
# service sends the spec a create would send, so a setting someone changed by hand (`docker service update --user`,
# `--hostname`) is gone after the next deploy, and a deploy again succeeds. The role keys `user` and `entrypoint` put a
# setting in the release, and taking the key out takes it out of the service. An adoption plan lists what the first deploy
# drops from a service another tool made: its user, hostname, placement and environment variables by name, never by value.
# A `kedgr scale` before that first deploy keeps the adopted service's running container and its task template.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

svc="$PROJECT-$ENVN-web-main"

# 1. The web app is deployed at v1.
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v1" 0 "$code" "$out"
spec=$(service_spec "$svc")
expect_not_contains "a service made by Kedgr has no user" "$spec" '"User"'

# 2. Someone changes the running service by hand. The task it starts may not become healthy, so the update does not wait.
out=$(d service update --detach --user 0:0 --hostname handmade "$svc" 2>&1); code=$?
expect_code "docker service update by hand" 0 "$code" "$out"
spec=$(service_spec "$svc")
expect_contains "the hand-made user is in the live spec" "$spec" '"User":"0:0"'
expect_contains "the hand-made hostname is in the live spec" "$spec" '"Hostname":"handmade"'

# 3. A deploy sends the release's spec: both are gone.
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 over the hand-made changes" 0 "$code" "$out"
spec=$(service_spec "$svc")
expect_contains "the service runs the v2 digest" "$spec" "$WEB_V2_DIGEST"
expect_not_contains "the user changed by hand is gone" "$spec" '"User"'
expect_not_contains "the hostname changed by hand is gone" "$spec" '"Hostname"'

# 4. A deploy again succeeds: the spec of the update verifies against what Docker stores.
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 again" 0 "$code" "$out"

# 5. The role key `user` is part of the release, and the container runs as that user.
{ base_manifest; } | sed 's/^      main:$/      main:\n        user: "0:0"/' | write_manifest
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy with a user" 0 "$code" "$out"
spec=$(service_spec "$svc")
expect_contains "the manifest's user is in the service" "$spec" '"User":"0:0"'
out=$(adm exec web -- id -u 2>&1); code=$?
expect_code "exec in the container" 0 "$code" "$out"
expect_contains "the container runs as the manifest's user" "$out" "0"

# 6. Taking the key out of the manifest takes the user out of the service.
base_manifest | write_manifest
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy without the user" 0 "$code" "$out"
spec=$(service_spec "$svc")
expect_not_contains "the user is gone with the key" "$spec" '"User"'

# 7. The plan of an adoption lists what the first deploy drops from a service another tool made.
# It carries no Kedgr label, so the fixture does not remove it: the scenario removes it before it starts and when it ends.
legacy="$PROJECT-legacy"
# legacy_spec: the service's spec with its environment variables by name only, because a failed assertion prints it.
legacy_spec() {
  local spec
  spec=$(service_spec "$legacy") || return 1
  jq -ce '(.TaskTemplate.ContainerSpec.Env // empty) |= map(split("=")[0])' <<<"$spec"
}
d service rm "$legacy" >/dev/null 2>&1
trap 'd service rm "$legacy" >/dev/null 2>&1' EXIT
out=$(d service create --detach --name "$legacy" --network "$NETWORK" --user 0:0 --hostname handmade \
  --env LEGACY_FLAG=very-secret-value --constraint node.role==manager \
  --health-cmd true --health-interval 2s --health-timeout 2s --health-retries 3 \
  "$REG/e2e/web:v1" 2>&1); code=$?
expect_code "docker service create by hand" 0 "$code" "$out"
for _ in $(seq 1 60); do
  [ "$(d ps -q --filter label=com.docker.swarm.service.name="$legacy" --filter health=healthy | wc -l)" -ge 1 ] && break
  sleep 1
done
lspec=$(legacy_spec) || die "service_spec failed"
expect_contains "the hand-made service keeps its tag with its digest" "$lspec" ":v1@$WEB_V1_DIGEST"
{
  base_manifest
  cat <<YML
  legacy:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        service: $legacy
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          retries: 3
YML
} | write_manifest
out=$(adm deploy legacy --adopt --dry-run --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "adoption dry run refuses mismatched digest" 1 "$code" "$out"
expect_contains "the dry run prints the selector refusal" "$out" "adoption selector must match the running digest"

out=$(adm deploy legacy --adopt --dry-run --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "adoption dry run" 0 "$code" "$out"
expect_contains "the plan names the user" "$out" 'role main: user "0:0" is not in the manifest; the first deploy drops it (set roles.main.user to keep it)'
expect_contains "the plan names the hostname" "$out" 'role main: hostname "handmade" is not in the manifest; the first deploy drops it'
expect_contains "the plan names the placement" "$out" 'role main: placement '
expect_contains "the plan names the variable" "$out" 'role main: env LEGACY_FLAG is not in the manifest; the first deploy drops it'
expect_not_contains "the plan never shows an environment value" "$out" "very-secret-value"

# legacy_tasks: "TASK_ID SLOT CONTAINER_ID" of each task of the adopted service that Swarm wants running and that runs.
legacy_tasks() {
  local ids out
  local -a task_ids
  ids=$(d service ps --no-trunc --filter desired-state=running --format '{{.ID}}' "$legacy") || return 1
  [ -n "$ids" ] || return 0
  mapfile -t task_ids <<<"$ids"
  out=$(d inspect --type task --format '{{.ID}} {{.Slot}} {{.Status.ContainerStatus.ContainerID}} {{.Status.State}}' "${task_ids[@]}") || return 1
  awk '$4 == "running" { print $1, $2, $3 }' <<<"$out"
}
# legacy_template: what a scale must not change in the adopted service, as Docker's API returns it. It holds an environment
# value: never print it.
legacy_template() {
  local service
  service=$(curl --noproxy '*' --unix-socket "$SOCK" --fail --silent --show-error --max-time 30 "http://localhost/services/$legacy") || return 1
  jq -ceS '.Spec | select(.TaskTemplate.ContainerSpec.Image | type == "string") | {TaskTemplate, UpdateConfig}' <<<"$service"
}
# expect_same_template LABEL BEFORE AFTER: on a difference it names the settings that differ, without their values.
expect_same_template() {
  local names
  if [ "$2" = "$3" ]; then
    pass "$1"
    return
  fi
  names=$(jq -rs 'def settings: [paths(scalars, (arrays, objects | select(length == 0))) as $p | {key: ($p | map(tostring) | join(".")), value: getpath($p)}] | from_entries;
    (.[0] | settings) as $a | (.[1] | settings) as $b | [($a + $b | keys[]) | select($a[.] != $b[.])] | join(" ")' <<<"$2"$'\n'"$3" 2>/dev/null) ||
    names="(cannot name them)"
  fail "$1" "these settings differ: $names"
}
# expect_tasks_in LABEL TASKS LISTING: each line of TASKS, and at least one, is a line of LISTING.
expect_tasks_in() {
  local line
  while IFS= read -r line; do
    if [ -z "$line" ] || ! grep -Fxq -- "$line" <<<"$3"; then
      fail "$1" "'$line' is not a listed task"
      detail_block "$3"
      return
    fi
  done <<<"$2"
  pass "$1"
}

# 8. The adoption changes nothing, and a scale changes only the replica count. The first deploy drops what the plan listed,
# and keeps the service healthy.
out=$(adm deploy legacy --adopt --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "adopt the service" 0 "$code" "$out"
lspec=$(legacy_spec) || die "service_spec failed after the adoption"
expect_contains "adoption leaves the user in place" "$lspec" '"User":"0:0"'
out=$(adm wait legacy --timeout 30s 2>&1); code=$?
expect_code "wait finds the adopted replica by its tag and digest" 0 "$code" "$out"
out=$(adm exec legacy -- true 2>&1); code=$?
expect_code "exec runs in the adopted replica before the first deploy" 0 "$code" "$out"

original=$(legacy_tasks) || die "cannot list the adopted service's tasks"
[[ $original =~ ^[^[:space:]]+\ [0-9]+\ [0-9a-f]{64}$ ]] || die "want one running task of the adopted service, got: $original"
template=$(legacy_template) || die "cannot read the adopted service's task template"
out=$(adm scale legacy --replicas 2 2>&1); code=$?
expect_code "the first scale of the adopted service" 0 "$code" "$out"
two=$(legacy_tasks) || die "cannot list the adopted service's tasks after its first scale"
expect_eq "two tasks run after the first scale" 2 "$(wc -l <<<"$two")"
expect_tasks_in "the first scale keeps the running container" "$original" "$two"
scaled=$(legacy_template) || die "cannot read the adopted service's task template after its first scale"
expect_same_template "the first scale leaves the task template and the update settings" "$template" "$scaled"
out=$(adm scale legacy --replicas 3 2>&1); code=$?
expect_code "a second scale of the adopted service" 0 "$code" "$out"
three=$(legacy_tasks) || die "cannot list the adopted service's tasks after its second scale"
expect_eq "three tasks run after the second scale" 3 "$(wc -l <<<"$three")"
expect_tasks_in "the second scale keeps both running containers" "$two" "$three"
out=$(adm scale legacy --replicas 1 2>&1); code=$?
expect_code "scale the adopted service down" 0 "$code" "$out"
one=$(legacy_tasks) || die "cannot list the adopted service's tasks after scaling down"
expect_eq "one task runs after scaling down" 1 "$(wc -l <<<"$one")"
expect_tasks_in "scaling down keeps one of the three running containers" "$one" "$three"
out=$(adm wait legacy --timeout 30s 2>&1); code=$?
expect_code "wait finds the scaled replica" 0 "$code" "$out"
out=$(adm exec legacy -- true 2>&1); code=$?
expect_code "exec runs in the scaled replica" 0 "$code" "$out"

out=$(adm deploy legacy --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "the first deploy of the adopted service" 0 "$code" "$out"
lspec=$(legacy_spec) || die "service_spec failed after the first deploy"
expect_contains "the first deploy runs the v2 digest" "$lspec" "$WEB_V2_DIGEST"
expect_not_contains "the first deploy drops the user" "$lspec" '"User"'
expect_not_contains "the first deploy drops the hostname" "$lspec" '"Hostname"'
expect_not_contains "the first deploy drops the placement" "$lspec" '"Constraints"'
expect_not_contains "the first deploy drops the variable" "$lspec" 'LEGACY_FLAG'

# 9. Adoption dry runs print the exact fixed refusal text for missing health configuration and published ports.
legacy_pub="$PROJECT-legacy-pub"
d service rm "$legacy_pub" >/dev/null 2>&1
trap 'd service rm "$legacy" "$legacy_pub" >/dev/null 2>&1' EXIT
out=$(d service create --detach --name "$legacy_pub" --network "$NETWORK" --publish target=80 \
  "$REG/e2e/web:v1" 2>&1); code=$?
expect_code "docker service create with published port and no healthcheck" 0 "$code" "$out"
{
  base_manifest
  cat <<YML
  legacy-pub:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        service: $legacy_pub
YML
} | write_manifest
out=$(adm deploy legacy-pub --adopt --dry-run --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "adoption dry run refuses missing health check" 1 "$code" "$out"
expect_contains "the dry run prints the health refusal" "$out" "adoption requires a health check: declare health on the role (adoption ignores image HEALTHCHECK)"
{
  base_manifest
  cat <<YML
  legacy-pub:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        service: $legacy_pub
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          retries: 3
YML
} | write_manifest
out=$(adm deploy legacy-pub --adopt --dry-run --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "adoption dry run refuses published port" 1 "$code" "$out"
expect_contains "the dry run prints the published port refusal" "$out" "cannot adopt a service with published ports; remove its published ports before adopting"

finish
