#!/bin/bash
# 144-restart-keeps-old proves on a real Swarm that a restart of a start-first role with a Docker health check costs no
# running container while the new ones fail. Part A: no new container becomes healthy. The restart ends when its allowance
# is over, Kedgr puts the previous state back by itself, and no old container ever stops. Part B: the first new container
# never becomes healthy and every later one does. The restart succeeds, and no healthy new container is replaced. Swarm
# can start the next slot before it has handled a failure, so no check expects an order between slots.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

svc="$PROJECT-$ENVN-web-main"

die() { fail "$1" "${2:-}"; finish; }

trap stop_watcher EXIT

# A container never becomes healthy when the volume holds fail-all as it starts. With fail-first, that holds only for the
# container that makes the directory failed. Every container exits 3 when it is stopped, so Swarm sees a failure.
write_manifest <<YML
project: $PROJECT
network: $NETWORK
apps:
  web:
    kind: image
    image: $REG/e2e/web
    deploy:
      order: start-first
      deploy_timeout: 15s
    roles:
      main:
        replicas: 3
        volumes: ["marks:/marks"]
        entrypoint:
          - sh
          - -c
          - |
            trap 'exit 3' TERM QUIT
            if [ -f /marks/fail-first ]; then
              mkdir /marks/failed 2>/dev/null || touch /tmp/ok
            elif [ ! -f /marks/fail-all ]; then
              touch /tmp/ok
            fi
            tail -f /dev/null &
            wait
        health:
          test: ["CMD", "test", "-f", "/tmp/ok"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML

# mark NAME: creates the marker file NAME in the volume, through a container of the first release.
mark() { d exec "$old_id" touch "/marks/$1" || die "create the marker $1"; }

# slots_health LIST: "SLOT HEALTH" of each line of running_containers, by slot, on one line.
slots_health() { awk '{ print $2, $3 }' <<<"$1" | sort | paste -sd, -; }

lock_free() { adm lock status --json 2>/dev/null | grep >/dev/null '"locked": false'; }

# wait_recovered: waits up to a minute for the agent's own recovery, which starts at most 10 s after the restart ended.
wait_recovered() {
  local attempt
  for attempt in 1 2 3 4; do
    if wait_for "recovery of the restart" lock_free; then return 0; fi
  done
  return 1
}

all_healthy="1 healthy,2 healthy,3 healthy"

out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/144-deploy.out"
expect_code "release exits 0" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
old=$(running_containers) || die "list containers of the release"
expect_eq "release runs healthy in slots 1, 2 and 3" "$all_healthy" "$(slots_health "$old")"
old_ids=$(awk '{ print $1 }' <<<"$old")
[ "$(wc -w <<<"$old_ids")" -eq 3 ] || finish
read -r old_id _ <<<"$old"

# Part A: no new container becomes healthy.
mark fail-all
watch_containers "$LOG/144-partA.events"
out=$(adm restart web 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/144-partA.out"
expect_code "part A: failing restart exits 1" 1 "$code" "$out"
expect_contains "part A: failing restart needs recovery" "$out" "state: recovery_required"
if wait_recovered; then
  pass "part A: the agent recovers by itself and releases the lock"
else
  die "part A: the agent recovers by itself and releases the lock" "$(adm lock status --json 2>&1)"
fi
if wait_for "part A: only 3 healthy containers run" only_healthy_running; then
  pass "part A: only 3 healthy containers run"
else
  fail "part A: only 3 healthy containers run" "$(running_containers 2>&1)"
fi
stop_watcher
started=$(started_containers)
printf '  info part A started, in order:\n%s\n' "$started"
if [ "$(awk 'NF { n++ } END { print n + 0 }' <<<"$started")" -ge 2 ]; then
  pass "part A: Swarm tried again after the first failed start"
else
  fail "part A: Swarm tried again after the first failed start" "$(cat "$events" "$events.err")"
fi
after=$(running_containers) || die "part A: list containers after the recovery"
printf '  info part A running after the recovery:\n%s\n' "$after"
expect_eq "part A: every old container still runs and never stopped" "$old" "$after"

# Part B: the first new container never becomes healthy, every later one does.
mark fail-first
watch_containers "$LOG/144-partB.events"
out=$(adm restart web 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/144-partB.out"
expect_code "part B: restart with one failed start exits 0" 0 "$code" "$out"
expect_contains "part B: restart succeeds" "$out" "state: succeeded"
if ! wait_for "part B: events show every old container stopped" all_died "$old_ids"; then
  die "part B: events show every old container stopped" "$(cat "$events" "$events.err")"
fi
pass "part B: every old container was replaced"
stop_watcher
new=$(running_containers) || die "part B: list containers after the restart"
printf '  info part B running after the restart:\n%s\n' "$new"
expect_eq "part B: new containers run healthy in slots 1, 2 and 3" "$all_healthy" "$(slots_health "$new")"
started=$(started_containers)
printf '  info part B started, in order:\n%s\n' "$started"
expect_eq "part B: 4 new containers started, so no healthy one was replaced" 4 "$(awk 'NF { n++ } END { print n + 0 }' <<<"$started")"
while read -r id slot _; do
  new_id=$(awk -v slot="$slot" '$2 == slot { print $1 }' <<<"$new")
  healthy=$(event_line "$new_id" "health_status: healthy")
  died=$(event_line "$id" die)
  if [ -n "$healthy" ] && [ -n "$died" ] && [ "$healthy" -lt "$died" ]; then
    pass "part B: old container of slot $slot ran until the new one was healthy"
  else
    fail "part B: old container of slot $slot ran until the new one was healthy" "healthy at event '$healthy', old one died at event '$died'"
  fi
done <<<"$old"

finish
