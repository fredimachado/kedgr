#!/bin/bash
# 141-start-first-retry proves on a real Swarm that a start-first release of a role with a Docker health check goes on
# after a failed start. Part A: the first new container never becomes healthy and every later one does. The release
# succeeds, each old container runs until its slot has a healthy new one, and no healthy new container is replaced.
# Part B: no new container becomes healthy. The release gives up after the default 3 failed starts and rolls back, and no
# old container ever stops. Swarm can start the next slot before it has handled a failure, so no check expects an order
# between slots.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

svc="$PROJECT-$ENVN-web-main"
watcher=

die() { fail "$1" "${2:-}"; finish; }

stop_watcher() {
  [ -n "$watcher" ] || return 0
  kill "$watcher" 2>/dev/null
  wait "$watcher" 2>/dev/null
  watcher=
}
trap stop_watcher EXIT

# manifest ROUND FAILS: each container of a round takes the next free number, a directory in the shared volume. The
# numbers in FAILS, or "all", never become healthy. They exit 3 when they are stopped, so Swarm sees a failure.
manifest() {
  cat <<YML
project: $PROJECT
network: $NETWORK
apps:
  web:
    kind: image
    image: $REG/e2e/web
    deploy:
      order: start-first
    roles:
      main:
        replicas: 3
        volumes: ["tickets:/tickets"]
        entrypoint:
          - sh
          - -c
          - |
            trap 'exit 3' TERM QUIT
            mkdir -p /tickets/$1
            n=1
            while ! mkdir "/tickets/$1/\$n" 2>/dev/null; do n=\$((n + 1)); done
            case " $2 " in *" all "* | *" \$n "*) ;; *) touch /tmp/ok ;; esac
            tail -f /dev/null &
            wait
        health:
          test: ["CMD", "test", "-f", "/tmp/ok"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
}

# running_containers: "ID SLOT HEALTH STARTED" of each running container of the service, or a failure.
running_containers() {
  local ids
  ids=$(d ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$svc") || return 1
  [ -n "$ids" ] || return 0
  # shellcheck disable=SC2086
  d inspect --format '{{.Id}} {{index .Config.Labels "com.docker.swarm.task.name"}} {{.State.Health.Status}} {{.State.StartedAt}}' $ids |
    awk '{ n = split($2, name, "."); print $1, name[n - 1], $3, $4 }' | sort
}

# only_healthy_running: succeeds when exactly 3 containers run and all are healthy.
only_healthy_running() {
  local list
  list=$(running_containers) || return 1
  [ "$(awk '$3 == "healthy" { n++ } END { print NR, n + 0 }' <<<"$list")" = "3 3" ]
}

# watch_containers: streams "ID TASK ACTION" of the service's containers to a file, from before the next deploy. It runs
# docker without d, whose subshell would be the process that stop_watcher kills.
watch_containers() {
  local since
  since=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
  events="$LOG/141-partA.events"
  DOCKER_CONFIG=$E2E_ROOT/docker-config "$DOCKER_BIN" --host "unix://$SOCK" events --since "$since" --filter type=container --filter "label=com.docker.swarm.service.name=$svc" \
    --format '{{.Actor.ID}} {{index .Actor.Attributes "com.docker.swarm.task.name"}} {{.Action}}' >"$events" 2>"$events.err" </dev/null &
  watcher=$!
}

# event_line ID ACTION: the number of the first line with that action of the container, or nothing.
event_line() { awk -v id="$1" -v action="$2" '$1 == id { line = $0; sub(/^[^ ]+ [^ ]+ /, "", line); if (line == action && !found) found = NR } END { if (found) print found }' "$events"; }

# all_died IDS: succeeds when the watcher has read the die event of each container.
all_died() {
  local id
  for id in $1; do [ -n "$(event_line "$id" die)" ] || return 1; done
}

# started_containers: "ID SLOT" of each container of the service that started since the watcher began, in order.
started_containers() { awk '$3 == "start" && NF == 3 { n = split($2, name, "."); print $1, name[n - 1] }' "$events"; }

manifest first none | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/141-first.out"
expect_code "first release exits 0" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
old=$(running_containers) || die "list containers of the first release"
expect_eq "first release runs healthy in slots 1, 2 and 3" "1 healthy,2 healthy,3 healthy" "$(awk '{ print $2, $3 }' <<<"$old" | sort | paste -sd, -)"
old_ids=$(awk '{ print $1 }' <<<"$old")
[ "$(wc -w <<<"$old_ids")" -eq 3 ] || finish

# Part A: the first new container never becomes healthy, every later one does.
manifest second 1 | write_manifest
watch_containers
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/141-partA.out"
expect_code "part A: release with one failed start exits 0" 0 "$code" "$out"
expect_contains "part A: release succeeds" "$out" "state: succeeded"
if ! wait_for "part A: events show every old container stopped" all_died "$old_ids"; then
  die "part A: events show every old container stopped" "$(cat "$events" "$events.err")"
fi
stop_watcher
new=$(running_containers) || die "part A: list containers after the release"
printf '  info part A running after the release:\n%s\n' "$new"
expect_eq "part A: new release runs healthy in slots 1, 2 and 3" "1 healthy,2 healthy,3 healthy" "$(awk '{ print $2, $3 }' <<<"$new" | sort | paste -sd, -)"
started=$(started_containers)
printf '  info part A started, in order:\n%s\n' "$started"
expect_eq "part A: 4 new containers started" 4 "$(awk 'NF { n++ } END { print n + 0 }' <<<"$started")"
new_ids=$(awk '{ print $1 }' <<<"$new")
failed=$(grep -Fv -- "$new_ids" <<<"$started")
expect_eq "part A: one new container no longer runs" 1 "$(awk 'NF { n++ } END { print n + 0 }' <<<"$failed")"
read -r failed_id failed_slot <<<"$failed"
[ -n "$failed_id" ] && [ -n "$failed_slot" ] || die "part A: failed container is known"
expect_eq "part A: failed container was never healthy" "" "$(event_line "$failed_id" "health_status: healthy")"
expect_eq "part A: failed slot got 2 new containers and every other slot 1" \
  "$(awk -v slot="$failed_slot" '{ print $2, ($2 == slot ? 2 : 1) }' <<<"$new" | sort)" \
  "$(awk '{ n[$2]++ } END { for (slot in n) print slot, n[slot] }' <<<"$started" | sort)"
while read -r old_id slot _; do
  new_id=$(awk -v slot="$slot" '$2 == slot { print $1 }' <<<"$new")
  healthy=$(event_line "$new_id" "health_status: healthy")
  died=$(event_line "$old_id" die)
  if [ -n "$healthy" ] && [ -n "$died" ] && [ "$healthy" -lt "$died" ]; then
    pass "part A: old container of slot $slot ran until the new one was healthy"
  else
    fail "part A: old container of slot $slot ran until the new one was healthy" "healthy at event '$healthy', old one died at event '$died'"
  fi
done <<<"$old"

# Part B: no new container becomes healthy.
manifest third all | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/141-partB.out"
expect_code "part B: failing release exits 1" 1 "$code" "$out"
expect_contains "part B: failing release reports rolled_back" "$out" "state: rolled_back"
expect_contains "part B: failing release gives up after the default 3 failed starts" "$out" "gave up after 3 failed starts"
if wait_for "part B: only 3 healthy containers run" only_healthy_running; then
  pass "part B: only 3 healthy containers run"
else
  fail "part B: only 3 healthy containers run" "$(running_containers 2>&1)"
fi
after=$(running_containers) || die "part B: list containers after the rollback"
printf '  info part B running after the rollback:\n%s\n' "$after"
expect_eq "part B: every old container still runs and never stopped" "$new" "$after"
web_img=$(d service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$svc") || die "part B: inspect the service image"
expect_contains "part B: service has the image of the release before" "$web_img" "$WEB_V2_DIGEST"

finish
