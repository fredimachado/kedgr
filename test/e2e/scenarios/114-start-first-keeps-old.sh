#!/bin/bash
# 114-start-first-keeps-old proves on a real Swarm that a failing start-first release of an image role with a Docker
# health check pauses Swarm so the old containers keep running (part A, non-zero exit), counts clean exits (part B,
# exit 0) as failed starts at once, restores the previous version cleanly, and raises no drift after a restart (part C).
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

web_svc="$PROJECT-$ENVN-web-main"
quiet_svc="$PROJECT-$ENVN-quiet-main"

die() { fail "$1" "${2:-}"; finish; }

# manifest WEB_HEALTH QUIET_HEALTH: writes web (2 replicas, exits 3 on TERM/QUIT) and quiet (1 replica, nginx default
# entrypoint exiting 0 when stopped), each with the given CMD health check ("true" passes, "false" fails).
manifest() {
  cat <<YML
project: $PROJECT
network: $NETWORK
apps:
  web:
    kind: image
    image: $REG/e2e/web
    deploy:
      deploy_timeout: 120s
    roles:
      main:
        replicas: 2
        entrypoint: ["sh", "-c", "trap 'exit 3' TERM QUIT; tail -f /dev/null & wait"]
        health:
          test: ["CMD", "$1"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
  quiet:
    kind: image
    image: $REG/e2e/web
    deploy:
      deploy_timeout: 120s
    roles:
      main:
        replicas: 1
        health:
          test: ["CMD", "$2"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
}

# running_ids SVC: prints sorted full IDs of running containers for SVC, failing if docker ps fails.
running_ids() {
  local out
  out=$(d ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$1") || return 1
  if [ -n "$out" ]; then
    printf '%s\n' "$out" | sort
  fi
}

# state_of ID: prints Running, Health.Status, StartedAt and FinishedAt from one docker inspect.
state_of() {
  d inspect --format '{{.State.Running}} {{.State.Health.Status}} {{.State.StartedAt}} {{.State.FinishedAt}}' "$1"
}

# failed_version_gone SVC: succeeds only when a complete listing has no running container holding $WEB_V2_DIGEST.
failed_version_gone() {
  local ids id img
  ids=$(running_ids "$1") || return 1
  for id in $ids; do
    img=$(d inspect --format '{{.Config.Image}}' "$id") || return 1
    case "$img" in
      *"$WEB_V2_DIGEST"*) return 1 ;;
    esac
  done
  return 0
}

# update_completed SVC: succeeds when the service's UpdateStatus.State is completed.
update_completed() {
  local st
  st=$(d service inspect --format '{{.UpdateStatus.State}}' "$1") || return 1
  [ "$st" = completed ]
}

# drift_entry APP: the doctor's drift:APP block, from its name line to the next blank line.
drift_entry() { adm doctor 2>&1 | awk -v n="name: drift:$1" 'BEGIN { RS = "" } index($0, n) { print }'; }

# Part A: non-zero exit keeps the exact recorded old container IDs running without ever stopping them.
manifest true true | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partA-v1.out"
expect_code "part A: deploy web v1 exits 0" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

old=$(running_ids "$web_svc") || die "part A: list running web containers before failing deploy"
[ -n "$old" ] || die "part A: empty web container list before failing deploy"
old_count=$(printf '%s\n' "$old" | wc -l)
expect_eq "part A: exactly 2 running web containers before failing deploy" "2" "$old_count"
[ "$old_count" -eq 2 ] || finish
declare -A old_state=()
for id in $old; do
  st=$(state_of "$id") || die "part A: inspect old web container $id"
  [ -n "$st" ] || die "part A: empty state for old web container $id"
  old_state[$id]=$st
  printf '  info part A old %s: %s\n' "$id" "$st"
done

action=$(d service inspect --format '{{.Spec.UpdateConfig.FailureAction}}' "$web_svc") || die "part A: inspect FailureAction"
expect_eq "part A: web UpdateConfig.FailureAction is pause" "pause" "$action"

manifest false true | write_manifest
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partA-v2-fail.out"
expect_code "part A: failing web deploy exits 1" 1 "$code" "$out"
expect_contains "part A: failing web deploy reports rolled_back" "$out" "state: rolled_back"
expect_contains "part A: failing web deploy reports container never became healthy" "$out" "container never became healthy"
expect_contains "part A: failing web deploy gives up after 1 failed starts" "$out" "gave up after 1 failed starts"

ps_web=$(d service ps --no-trunc "$web_svc" 2>&1) || die "part A: d service ps web"
printf '%s\n' "$ps_web" > "$LOG/114-partA-ps.txt"
expect_contains "part A: service ps contains non-zero exit (3)" "$ps_web" "non-zero exit (3)"

t_wait_start=$(date +%s.%N)
if wait_for "part A: no container of the failed version runs" failed_version_gone "$web_svc"; then
  t_wait_end=$(date +%s.%N)
  wait_sec=$(awk -v a="$t_wait_start" -v b="$t_wait_end" 'BEGIN { printf "%.2fs", b - a }')
  pass "part A: no container of the failed version runs ($wait_sec)"
else
  fail "part A: no container of the failed version runs" "timed out waiting for failed version to exit"
fi

after=$(running_ids "$web_svc") || die "part A: list running web containers after rollback"
[ -n "$after" ] || die "part A: empty web container list after rollback"
expect_eq "part A: running web IDs equal recorded old IDs" "$old" "$after"
for id in $old; do
  st_after=$(state_of "$id") || { fail "part A: inspect old web container $id after rollback" "inspect failed"; continue; }
  printf '  info part A after %s: %s\n' "$id" "$st_after"
  expect_eq "part A: container $id state equals recorded line" "${old_state[$id]}" "$st_after"
  expect_contains "part A: container $id is running and healthy" "$st_after" "true healthy "
  expect_contains "part A: container $id never stopped" "$st_after" " 0001-01-01T00:00:00Z"
done

web_img=$(d service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$web_svc") || die "part A: inspect web service image"
expect_contains "part A: web service image holds v1 digest" "$web_img" "$WEB_V1_DIGEST"
if wait_for "part A: web UpdateStatus.State is completed" update_completed "$web_svc"; then
  pass "part A: web UpdateStatus.State is completed"
else
  got_upd=$(d service inspect --format '{{.UpdateStatus.State}}' "$web_svc" 2>&1 || true)
  fail "part A: web UpdateStatus.State is completed" "got '$got_upd'"
fi

# Part B: exit 0 counts as a failed start at once and restores the previous version cleanly.
manifest true true | write_manifest
out=$(adm deploy quiet --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partB-v1.out"
expect_code "part B: deploy quiet v1 exits 0" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

quiet_old=$(running_ids "$quiet_svc") || die "part B: list running quiet container before failing deploy"
[ -n "$quiet_old" ] || die "part B: empty quiet container list before failing deploy"
quiet_count=$(printf '%s\n' "$quiet_old" | wc -l)
expect_eq "part B: exactly 1 running quiet container before failing deploy" "1" "$quiet_count"
[ "$quiet_count" -eq 1 ] || finish
quiet_old_state=$(state_of "$quiet_old") || die "part B: inspect old quiet container $quiet_old"
[ -n "$quiet_old_state" ] || die "part B: empty state for old quiet container $quiet_old"
printf '  info part B old %s: %s\n' "$quiet_old" "$quiet_old_state"

manifest true false | write_manifest
t_b_start=$(date +%s)
out=$(adm deploy quiet --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
t_b_end=$(date +%s)
printf '%s\n' "$out" > "$LOG/114-partB-v2-fail.out"
printf '  info part B failing deploy duration: %ds\n' "$((t_b_end - t_b_start))"
expect_code "part B: failing quiet deploy exits 1" 1 "$code" "$out"
expect_contains "part B: failing quiet deploy reports rolled_back" "$out" "state: rolled_back"
expect_contains "part B: failing quiet deploy gives up after 1 failed starts" "$out" "gave up after 1 failed starts"

ps_quiet=$(d service ps --no-trunc "$quiet_svc" 2>&1) || die "part B: d service ps quiet"
printf '%s\n' "$ps_quiet" > "$LOG/114-partB-ps.txt"
expect_contains "part B: service ps contains a Complete task" "$ps_quiet" "Complete"

t_wait_start=$(date +%s.%N)
if wait_for "part B: no container of the failed version runs" failed_version_gone "$quiet_svc"; then
  t_wait_end=$(date +%s.%N)
  wait_sec=$(awk -v a="$t_wait_start" -v b="$t_wait_end" 'BEGIN { printf "%.2fs", b - a }')
  pass "part B: no container of the failed version runs ($wait_sec)"
else
  fail "part B: no container of the failed version runs" "timed out waiting for failed version to exit"
fi

quiet_after=$(running_ids "$quiet_svc") || die "part B: list running quiet container after rollback"
[ -n "$quiet_after" ] || die "part B: empty quiet container list after rollback"
quiet_after_count=$(printf '%s\n' "$quiet_after" | wc -l)
expect_eq "part B: exactly 1 running quiet container after rollback" "1" "$quiet_after_count"
quiet_after_state=$(state_of "$quiet_after") || die "part B: inspect quiet container $quiet_after after rollback"
printf '  info part B after %s: %s\n' "$quiet_after" "$quiet_after_state"
expect_contains "part B: quiet container after rollback is running and healthy" "$quiet_after_state" "true healthy "
quiet_img=$(d service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$quiet_svc") || die "part B: inspect quiet service image"
expect_contains "part B: quiet service image holds v1 digest" "$quiet_img" "$WEB_V1_DIGEST"

if [ "$quiet_after" = "$quiet_old" ]; then
  printf '  info part B branch: kept-old-id (%s)\n' "$quiet_old" | tee "$LOG/114-partB-branch.txt"
  expect_eq "part B: kept quiet container state equals recorded line" "$quiet_old_state" "$quiet_after_state"
else
  printf '  info part B branch: replaced-old-id (old=%s new=%s)\n' "$quiet_old" "$quiet_after" | tee "$LOG/114-partB-branch.txt"
  if grep -Fxq -- "$quiet_old" <<<"$quiet_after"; then
    fail "part B: replaced old quiet container is absent from running listing" "still listed in '$quiet_after'"
  else
    pass "part B: replaced old quiet container is absent from running listing"
  fi
fi

# Part C: restart switches FailureAction to continue and raises no drift.
out=$(adm restart web 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partC-restart.out"
expect_code "part C: restart web exits 0" 0 "$code" "$out"

action_after=$(d service inspect --format '{{.Spec.UpdateConfig.FailureAction}}' "$web_svc") || die "part C: inspect FailureAction after restart"
expect_eq "part C: web UpdateConfig.FailureAction is continue after restart" "continue" "$action_after"

drift=$(drift_entry web)
printf '%s\n' "$drift" > "$LOG/114-partC-drift.txt"
printf '  info part C drift: %s\n' "$(printf '%s' "$drift" | tr '\n' ' ')"
expect_contains "part C: drift matches release after restart" "$drift" "matches release"
expect_not_contains "part C: drift does not mention FailureAction" "$drift" "FailureAction"

finish
