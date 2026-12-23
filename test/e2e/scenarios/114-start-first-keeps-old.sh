#!/bin/bash
# 114-start-first-keeps-old proves on a real Swarm that, with start_attempts: 1, a failing start-first release of an image
# role with a Docker health check pauses Swarm so the old containers keep running (part A, non-zero exit), counts clean
# exits (part B, exit 0) as failed starts at once, restores the previous version cleanly, and raises no drift after a
# restart (part C). A restore and a restart leave the failure action on continue, and the next deploy sets it back to
# pause (parts A and C).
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
      start_attempts: 1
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
      start_attempts: 1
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

. "$(dirname "$0")/../rollout-pause.sh"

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
action=$(d service inspect --format '{{.Spec.UpdateConfig.FailureAction}}' "$web_svc") || die "part A: inspect FailureAction after restore"
expect_eq "part A: web UpdateConfig.FailureAction is continue after restore" "continue" "$action"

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

# Part C: restart switches FailureAction to continue and raises no drift. The deploy first sets it back to pause, because
# the restore in part A left continue.
manifest true true | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partC-deploy.out"
expect_code "part C: deploy web v1 before restart exits 0" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

action_before=$(d service inspect --format '{{.Spec.UpdateConfig.FailureAction}}' "$web_svc") || die "part C: inspect FailureAction before restart"
expect_eq "part C: web UpdateConfig.FailureAction is pause after the next deploy" "pause" "$action_before"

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

# Part D: a paused start-first update that leaves the old healthy replicas running must not pass wait --healthy.
partd_svc_id=$(D_TIMEOUT=10 d service inspect --format '{{.ID}}' "$web_svc") || die "part D: inspect web service ID"
[ -n "$partd_svc_id" ] || die "part D: empty web service ID"
partd_gen=$(D_TIMEOUT=10 d service inspect --format '{{index .Spec.TaskTemplate.ContainerSpec.Labels "kedgr.operation"}}' "$web_svc") || die "part D: inspect web generation"
[ -n "$partd_gen" ] || die "part D: empty web generation"
printf '  info part D baseline service=%s generation=%s\n' "$partd_svc_id" "$partd_gen"

partd_old=$(D_TIMEOUT=10 running_ids "$web_svc") || die "part D: list running web containers before pause"
[ -n "$partd_old" ] || die "part D: empty web container list before pause"
partd_old_count=$(printf '%s\n' "$partd_old" | wc -l)
expect_eq "part D: exactly 2 running web containers before pause" "2" "$partd_old_count"
[ "$partd_old_count" -eq 2 ] || finish
declare -A partd_old_state=()
for id in $partd_old; do
  st=$(D_TIMEOUT=10 state_of "$id") || die "part D: inspect old web container $id before pause"
  [ -n "$st" ] || die "part D: empty state for old web container $id before pause"
  partd_old_state[$id]=$st
  printf '  info part D baseline %s: %s\n' "$id" "$st"
  expect_contains "part D: baseline container $id is running and healthy" "$st" "true healthy "
done

out=$(adm wait web --healthy --timeout 30s 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partD-baseline-wait.out"
expect_code "part D: baseline wait web --healthy exits 0" 0 "$code" "$out"

partd_ps_before=$(D_TIMEOUT=10 d service ps --no-trunc --format '{{.ID}} {{.DesiredState}} {{.CurrentState}}' "$web_svc") || die "part D: list service tasks before pause"
[ -n "$partd_ps_before" ] || die "part D: empty service task list before pause"
partd_tasks_before=$(awk '{ print $1 }' <<<"$partd_ps_before")
partd_running_tasks_before=$(awk '$2 == "Running" && $3 == "Running" { print $1 }' <<<"$partd_ps_before")
partd_running_tasks_before_count=$(awk 'NF { c++ } END { print c + 0 }' <<<"$partd_running_tasks_before")
expect_eq "part D: exactly 2 running web tasks before pause" "2" "$partd_running_tasks_before_count"
[ "$partd_running_tasks_before_count" -eq 2 ] || finish

out=$(pause_service_update "$web_svc" 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partD-service-update.out"
expect_code "part D: detached service update to failing health exits 0" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

if wait_until_paused "$web_svc"; then
  pass "part D: web UpdateStatus.State is paused"
else
  got_upd=$(D_TIMEOUT=10 d service inspect --format '{{.UpdateStatus.State}} {{.UpdateStatus.Message}}' "$web_svc" 2>&1 || true)
  die "part D: web UpdateStatus.State is paused" "got '$got_upd'"
fi

partd_svc_id_after=$(D_TIMEOUT=10 d service inspect --format '{{.ID}}' "$web_svc") || die "part D: inspect web service ID while paused"
[ -n "$partd_svc_id_after" ] || die "part D: empty web service ID while paused"
expect_eq "part D: service ID unchanged while paused" "$partd_svc_id" "$partd_svc_id_after"

partd_gen_after=$(D_TIMEOUT=10 d service inspect --format '{{index .Spec.TaskTemplate.ContainerSpec.Labels "kedgr.operation"}}' "$web_svc") || die "part D: inspect web generation while paused"
[ -n "$partd_gen_after" ] || die "part D: empty web generation while paused"
expect_eq "part D: task-template generation unchanged while paused" "$partd_gen" "$partd_gen_after"

partd_status=$(D_TIMEOUT=10 d service inspect --format '{{.UpdateStatus.State}} {{.UpdateStatus.Message}}' "$web_svc") || die "part D: inspect UpdateStatus while paused"
printf '  info part D paused status: %s\n' "$partd_status"
expect_contains "part D: UpdateStatus shows paused" "$partd_status" "paused"

partd_running=$(D_TIMEOUT=10 running_ids "$web_svc") || die "part D: list running web containers while paused"
[ -n "$partd_running" ] || die "part D: empty running web container list while paused"
# Swarm's restart policy can transiently start a failing candidate container alongside the retained old replicas, so
# verify exact membership of each recorded old ID before inspecting it rather than requiring an exact full-list match.
for id in $partd_old; do
  if ! grep -Fxq -- "$id" <<<"$partd_running"; then
    fail "part D: retained container $id is still listed as running while paused" "absent from running listing"
    continue
  fi
  pass "part D: retained container $id is still listed as running while paused"
  st_paused=$(D_TIMEOUT=10 state_of "$id") || die "part D: inspect retained web container $id while paused"
  printf '  info part D paused %s: %s\n' "$id" "$st_paused"
  expect_eq "part D: retained container $id state unchanged while paused" "${partd_old_state[$id]}" "$st_paused"
  expect_contains "part D: retained container $id is running and healthy while paused" "$st_paused" "true healthy "
done

partd_ps=$(D_TIMEOUT=10 d service ps --no-trunc --format '{{.ID}} {{.DesiredState}} {{.CurrentState}} {{.Error}}' "$web_svc") || die "part D: list service tasks while paused"
printf '%s\n' "$partd_ps" > "$LOG/114-partD-ps.txt"
printf '  info part D tasks while paused:\n%s\n' "$partd_ps"
retained_running_tasks=0
for tid in $partd_running_tasks_before; do
  if awk -v id="$tid" '$1 == id && $2 == "Running" && $3 == "Running" { found = 1 } END { exit !found }' <<<"$partd_ps"; then
    retained_running_tasks=$((retained_running_tasks + 1))
  fi
done
expect_eq "part D: both original web tasks remain desired=Running and observed=Running while paused" "2" "$retained_running_tasks"
new_failed_tasks=0
while read -r tid desired current _rest; do
  [ -n "$tid" ] || continue
  if grep -Fxq -- "$tid" <<<"$partd_tasks_before"; then
    continue
  fi
  if [ "$desired" = Shutdown ] && { [ "$current" = Failed ] || [ "$current" = Rejected ]; }; then
    new_failed_tasks=$((new_failed_tasks + 1))
  fi
done <<<"$partd_ps"
if [ "$new_failed_tasks" -ge 1 ]; then
  pass "part D: new failed candidate task is stopped while paused ($new_failed_tasks)"
else
  fail "part D: new failed candidate task is stopped while paused" "got $new_failed_tasks new failed tasks in: $partd_ps"
fi

out=$(adm wait web --healthy --timeout 30s 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partD-paused-wait.out"
printf '  info part D paused wait: exit=%d output=%s\n' "$code" "$(printf '%s' "$out" | tr '\n' ' ')"
if [ "$code" -ne 0 ]; then
  pass "part D: wait web --healthy refuses paused service (exit $code)"
else
  fail "part D: wait web --healthy refuses paused service" "exit 0, want nonzero"
  detail_block "$out"
fi
expect_contains "part D: paused wait reports service update did not complete" "$out" "service update did not complete"
expect_not_contains "part D: paused wait is not a generic timeout" "$out" "deadline exceeded"
expect_not_contains "part D: paused wait is not a transport error" "$out" "connection refused"

manifest true true | write_manifest
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partD-restore-deploy.out"
expect_code "part D: restore deploy web v1 exits 0" 0 "$code" "$out"

if D_TIMEOUT=10 wait_for "part D: web UpdateStatus.State is completed after restore" update_completed "$web_svc"; then
  pass "part D: web UpdateStatus.State is completed after restore"
else
  got_upd=$(D_TIMEOUT=10 d service inspect --format '{{.UpdateStatus.State}}' "$web_svc" 2>&1 || true)
  fail "part D: web UpdateStatus.State is completed after restore" "got '$got_upd'"
fi

out=$(adm wait web --healthy --timeout 30s 2>&1); code=$?
printf '%s\n' "$out" > "$LOG/114-partD-restored-wait.out"
expect_code "part D: wait web --healthy succeeds after restore" 0 "$code" "$out"

finish
