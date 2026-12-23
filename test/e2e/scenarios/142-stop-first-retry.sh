#!/bin/bash
# 142-stop-first-retry proves on a real Swarm that a failed start of a stop-first role with a Docker health check costs
# one replica and not all of them. Part A: the first new container never becomes healthy and every later one does. The
# release succeeds, and in each slot the old container stops before a new one starts. Part B: no new container becomes
# healthy. The release gives up after the default 3 failed starts and rolls back, and at least 2 of the 3 old containers
# never stop. Part C: the first new container becomes healthy and every later one fails. The rollback puts the previous
# version back in the completed slot, and at least 1 of the 2 other old containers never stops. The next good release
# then succeeds. Swarm chooses the order of the slots, so no check expects one.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

svc="$PROJECT-$ENVN-web-main"

die() { fail "$1" "${2:-}"; finish; }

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
      order: stop-first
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

# slots_health LIST: "SLOT HEALTH" of each line of running_containers, by slot, on one line.
slots_health() { awk '{ print $2, $3 }' <<<"$1" | sort | paste -sd, -; }

# kept_of BEFORE AFTER: how many lines of running_containers are in both. A container that stopped and started again has
# another start time, so an equal line means that it never stopped.
kept_of() { comm -12 <(printf '%s\n' "$1") <(printf '%s\n' "$2") | awk 'NF { n++ } END { print n + 0 }'; }

all_healthy="1 healthy,2 healthy,3 healthy"

manifest first none | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/142-first.out"
expect_code "first release exits 0" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
spec=$(service_spec "$svc") || die "inspect the service of the first release"
upd=$(grep -o '"UpdateConfig":{[^}]*}' <<<"$spec")
expect_contains "update config is stop-first" "$upd" '"Order":"stop-first"'
expect_contains "update config pauses at a failure" "$upd" '"FailureAction":"pause"'
expect_contains "update config waits 1 s between slots" "$upd" '"Delay":1000000000'
old=$(running_containers) || die "list containers of the first release"
expect_eq "first release runs healthy in slots 1, 2 and 3" "$all_healthy" "$(slots_health "$old")"
old_ids=$(awk '{ print $1 }' <<<"$old")
[ "$(wc -w <<<"$old_ids")" -eq 3 ] || finish

# Part A: the first new container never becomes healthy, every later one does.
manifest second 1 | write_manifest
watch_containers "$LOG/142-partA.events"
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/142-partA.out"
expect_code "part A: release with one failed start exits 0" 0 "$code" "$out"
expect_contains "part A: release succeeds" "$out" "state: succeeded"
if ! wait_for "part A: events show every old container stopped" all_died "$old_ids"; then
  die "part A: events show every old container stopped" "$(cat "$events" "$events.err")"
fi
stop_watcher
new=$(running_containers) || die "part A: list containers after the release"
printf '  info part A running after the release:\n%s\n' "$new"
expect_eq "part A: new release runs healthy in slots 1, 2 and 3" "$all_healthy" "$(slots_health "$new")"
started=$(started_containers)
printf '  info part A started, in order:\n%s\n' "$started"
expect_eq "part A: 4 new containers started" 4 "$(awk 'NF { n++ } END { print n + 0 }' <<<"$started")"
while read -r old_id slot _; do
  first_id=$(awk -v slot="$slot" '$2 == slot && !found { found = $1 } END { print found }' <<<"$started")
  died=$(event_line "$old_id" die)
  start=$(event_line "$first_id" start)
  if [ -n "$died" ] && [ -n "$start" ] && [ "$died" -lt "$start" ]; then
    pass "part A: old container of slot $slot stopped before a new one started"
  else
    fail "part A: old container of slot $slot stopped before a new one started" "old one died at event '$died', new one started at event '$start'"
  fi
done <<<"$old"

# Part B: no new container becomes healthy.
manifest third all | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/142-partB.out"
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
kept=$(kept_of "$new" "$after")
if [ "$kept" -ge 2 ]; then
  pass "part B: at least 2 of the 3 old containers never stopped ($kept)"
else
  fail "part B: at least 2 of the 3 old containers never stopped" "$kept kept; before: $new; after: $after"
fi
web_img=$(d service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$svc") || die "part B: inspect the service image"
expect_contains "part B: service has the image of the release before" "$web_img" "$WEB_V2_DIGEST"

# Part C: the first new container becomes healthy, every later one fails. No release gets as far as number 9.
manifest fourth "2 3 4 5 6 7 8 9" | write_manifest
watch_containers "$LOG/142-partC.events"
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/142-partC.out"
expect_code "part C: failing release exits 1" 1 "$code" "$out"
expect_contains "part C: failing release reports rolled_back" "$out" "state: rolled_back"
expect_contains "part C: failing release gives up after the default 3 failed starts" "$out" "gave up after 3 failed starts"
if wait_for "part C: only 3 healthy containers run" only_healthy_running; then
  pass "part C: only 3 healthy containers run"
else
  fail "part C: only 3 healthy containers run" "$(running_containers 2>&1)"
fi
restored=$(running_containers) || die "part C: list containers after the rollback"
printf '  info part C running after the rollback:\n%s\n' "$restored"
expect_eq "part C: slots 1, 2 and 3 run healthy" "$all_healthy" "$(slots_health "$restored")"
# The update replaces one slot at a time, so the first container that started took number 1.
started=$(started_containers)
printf '  info part C started, in order:\n%s\n' "$started"
read -r done_id done_slot <<<"$started"
[ -n "$done_id" ] && [ -n "$done_slot" ] || die "part C: first new container is known" "$(cat "$events" "$events.err")"
if ! wait_for "part C: events show the first new container stopped" all_died "$done_id"; then
  die "part C: events show the first new container stopped" "$(cat "$events" "$events.err")"
fi
stop_watcher
healthy=$(event_line "$done_id" "health_status: healthy")
died=$(event_line "$done_id" die)
if [ -n "$healthy" ] && [ "$healthy" -lt "$died" ]; then
  pass "part C: first new container was healthy before the rollback stopped it"
else
  fail "part C: first new container was healthy before the rollback stopped it" "healthy at event '$healthy', died at event '$died'"
fi
while read -r id slot _; do
  img=$(d inspect --format '{{.Config.Image}}' "$id") || die "part C: inspect the container of slot $slot"
  expect_contains "part C: slot $slot runs the previous version" "$img" "$WEB_V2_DIGEST"
done <<<"$restored"
others=$(awk -v slot="$done_slot" '$2 != slot' <<<"$after")
expect_eq "part C: two old containers ran in the other slots" 2 "$(awk 'NF { n++ } END { print n + 0 }' <<<"$others")"
kept=$(kept_of "$others" "$restored")
if [ "$kept" -ge 1 ]; then
  pass "part C: at least 1 of the 2 other old containers never stopped ($kept)"
else
  fail "part C: at least 1 of the 2 other old containers never stopped" "before: $after; after: $restored"
fi
web_img=$(d service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$svc") || die "part C: inspect the service image"
expect_contains "part C: service has the image of the release before" "$web_img" "$WEB_V2_DIGEST"

# A good release still works after both rollbacks.
manifest fifth none | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/142-good.out"
expect_code "next good release exits 0" 0 "$code" "$out"
last=$(running_containers) || die "list containers after the good release"
expect_eq "next good release runs healthy in slots 1, 2 and 3" "$all_healthy" "$(slots_health "$last")"
web_img=$(d service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$svc") || die "inspect the service image after the good release"
expect_contains "service has the image of the good release" "$web_img" "$WEB_V1_DIGEST"

finish
