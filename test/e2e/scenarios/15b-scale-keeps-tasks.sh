#!/bin/bash
# 15b-scale-keeps-tasks proves `kedgr scale` changes only the replica count on a real Swarm.
# Scaling up 2 -> 3 keeps both original tasks (same task ID, slot, container ID, and template
# kedgr.operation label) with no ended-container event for either. Scaling down 3 -> 1 leaves
# one of the two originals running with no ended-container event for the survivor. Scaling
# back up 1 -> 2 keeps that survivor unchanged. `--current-replicas` lets a scale through while it
# names the configured count, and refuses it afterwards without writing the service.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

svc="$PROJECT-$ENVN-web-main"

# line_count TEXT: number of lines in TEXT (0 when empty).
line_count() {
  if [ -z "$1" ]; then
    printf '0\n'
  else
    printf '%s\n' "$1" | wc -l
  fi
}

# running_tasks: "TASK_ID SLOT CONTAINER_ID" per task Swarm wants running and that runs, by slot.
running_tasks() {
  local ids out
  local -a task_ids
  ids=$(d service ps --no-trunc --filter desired-state=running --format '{{.ID}}' "$svc") || return 1
  [ -n "$ids" ] || return 0
  mapfile -t task_ids <<<"$ids"
  out=$(d inspect --type task --format '{{.ID}} {{.Slot}} {{.Status.ContainerStatus.ContainerID}} {{.Status.State}}' "${task_ids[@]}") || return 1
  printf '%s\n' "$out" | awk '$4 == "running" { print $1, $2, $3 }' | sort -k2,2n
}

# running_containers: full IDs of running containers belonging to the service.
running_containers() {
  d ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$svc"
}

# template_generation: TaskTemplate.ContainerSpec.Labels["kedgr.operation"] of the service.
template_generation() {
  local spec
  spec=$(service_spec "$svc") || return 1
  jq -er '.TaskTemplate.ContainerSpec.Labels["kedgr.operation"] | select(type == "string" and length > 0)' <<<"$spec"
}

# service_state: "VERSION REPLICAS" of the service.
service_state() { d service inspect --format '{{.Version.Index}} {{.Spec.Mode.Replicated.Replicas}}' "$svc"; }

# ended_events SINCE UNTIL: "ACTION CONTAINER_ID" for each container of the service that was
# killed, died, stopped or destroyed.
ended_events() {
  D_TIMEOUT=30 d events --since "$1" --until "$2" --filter type=container \
    --filter "label=com.docker.swarm.service.name=$svc" \
    --filter event=kill --filter event=die --filter event=stop --filter event=destroy \
    --format '{{.Action}} {{.Actor.ID}}'
}

# assert_task_present LABEL TASKS LINE: exact-line check that LINE appears in TASKS.
assert_task_present() {
  local label=$1 tasks=$2 line=$3
  if [ -z "$line" ]; then
    fail "$label" "expected task line is empty"
    return
  fi
  if grep -Fxq -- "$line" <<<"$tasks"; then
    pass "$label"
  else
    fail "$label" "expected '$line' in running tasks"
    detail_block "$tasks"
  fi
}

# assert_no_ended_event LABEL EVENTS_CODE EVENTS CID: proves CID has no ended event from a
# successful listing.
assert_no_ended_event() {
  local label=$1 ev_code=$2 events=$3 cid=$4 matches
  if [ -z "$cid" ]; then
    fail "$label" "cannot prove absence: container ID is empty"
    return
  fi
  if [ "$ev_code" -ne 0 ]; then
    fail "$label" "cannot prove absence: ended-container events listing exited $ev_code"
    detail_block "$events"
    return
  fi
  matches=$(awk -v cid="$cid" '$2 == cid { print }' <<<"$events")
  if [ -z "$matches" ]; then
    pass "$label"
  else
    fail "$label" "container $cid had ended-container event(s)"
    detail_block "$matches"
  fi
}

# 1. Deploy web at v1 with replicas: 2 on role main and record the two running tasks.
{
  base_manifest
  printf '        replicas: 2\n'
} | write_manifest

out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy web v1 with 2 replicas" 0 "$code" "$out"

tasks_v1=$(running_tasks 2>&1); code=$?
expect_code "list running tasks after deploy v1" 0 "$code" "$tasks_v1"
expect_eq "two tasks run after deploy v1" "2" "$(line_count "$tasks_v1")"

gen_v1=$(template_generation 2>&1); code=$?
expect_code "read template kedgr.operation after deploy v1" 0 "$code" "$gen_v1"

if [ "$E2E_FAILS" -ne 0 ]; then
  finish
fi

orig_line_1=$(sed -n '1p' <<<"$tasks_v1")
orig_line_2=$(sed -n '2p' <<<"$tasks_v1")
orig_cid_1=$(awk '{ print $3 }' <<<"$orig_line_1")
orig_cid_2=$(awk '{ print $3 }' <<<"$orig_line_2")

# 2. Scale 2 -> 3: both original tasks keep running unchanged, template generation is unchanged,
# and neither original container has an ended-container event.
since=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
out=$(adm scale web --replicas 3 2>&1); code=$?
until=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
expect_code "scale 2->3 exits 0" 0 "$code" "$out"

tasks_s3=$(running_tasks 2>&1); code=$?
expect_code "list running tasks after scale 2->3" 0 "$code" "$tasks_s3"
expect_eq "three tasks run after scale 2->3" "3" "$(line_count "$tasks_s3")"
assert_task_present "scale 2->3 keeps original task 1 unchanged" "$tasks_s3" "$orig_line_1"
assert_task_present "scale 2->3 keeps original task 2 unchanged" "$tasks_s3" "$orig_line_2"

gen_s3=$(template_generation 2>&1); code=$?
expect_code "read template kedgr.operation after scale 2->3" 0 "$code" "$gen_s3"
expect_eq "scale 2->3 keeps template kedgr.operation unchanged" "$gen_v1" "$gen_s3"

events_s3=$(ended_events "$since" "$until" 2>&1); ev_code=$?
expect_code "list ended events during scale 2->3" 0 "$ev_code" "$events_s3"
assert_no_ended_event "scale 2->3 emits no ended event for original container 1" "$ev_code" "$events_s3" "$orig_cid_1"
assert_no_ended_event "scale 2->3 emits no ended event for original container 2" "$ev_code" "$events_s3" "$orig_cid_2"

# 3. Scale 3 -> 1: one original task survives, exactly one container runs, and the survivor has
# no ended-container event.
since=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
out=$(adm scale web --replicas 1 2>&1); code=$?
until=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
expect_code "scale 3->1 exits 0" 0 "$code" "$out"

tasks_s1=$(running_tasks 2>&1); code=$?
expect_code "list running tasks after scale 3->1" 0 "$code" "$tasks_s1"
expect_eq "one task runs after scale 3->1" "1" "$(line_count "$tasks_s1")"

survivor_line=
survivor_cid=
if [ "$code" -eq 0 ] && [ "$(line_count "$tasks_s1")" -eq 1 ]; then
  survivor_line=$tasks_s1
  survivor_cid=$(awk '{ print $3 }' <<<"$survivor_line")
fi
if [ -n "$survivor_line" ] && grep -Fxq -- "$survivor_line" <<<"$tasks_v1"; then
  pass "scale 3->1 leaves one of the two original tasks running"
else
  fail "scale 3->1 leaves one of the two original tasks running" "got '$survivor_line', originals were:"
  detail_block "$tasks_v1"
fi

containers_s1=$(running_containers 2>&1); code=$?
expect_code "list running containers after scale 3->1" 0 "$code" "$containers_s1"
if [ "$code" -eq 0 ]; then
  expect_eq "one container runs after scale 3->1" "1" "$(line_count "$containers_s1")"
fi

gen_s1=$(template_generation 2>&1); code=$?
expect_code "read template kedgr.operation after scale 3->1" 0 "$code" "$gen_s1"
expect_eq "scale 3->1 keeps template kedgr.operation unchanged" "$gen_v1" "$gen_s1"

events_s1=$(ended_events "$since" "$until" 2>&1); ev_code=$?
expect_code "list ended events during scale 3->1" 0 "$ev_code" "$events_s1"
if [ -n "$survivor_line" ] && grep -Fxq -- "$survivor_line" <<<"$tasks_s3"; then
  assert_no_ended_event "scale 3->1 emits no ended event for the survivor" "$ev_code" "$events_s1" "$survivor_cid"
else
  fail "scale 3->1 emits no ended event for the survivor" "no pre-scale task survived scale 3->1"
  detail_block "$events_s1"
fi

# 4. Scale 1 -> 2: the surviving task stays unchanged and two tasks run.
since=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
out=$(adm scale web --replicas 2 2>&1); code=$?
until=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
expect_code "scale 1->2 exits 0" 0 "$code" "$out"

tasks_s2=$(running_tasks 2>&1); code=$?
expect_code "list running tasks after scale 1->2" 0 "$code" "$tasks_s2"
expect_eq "two tasks run after scale 1->2" "2" "$(line_count "$tasks_s2")"
assert_task_present "scale 1->2 keeps the surviving task unchanged" "$tasks_s2" "$survivor_line"

gen_s2=$(template_generation 2>&1); code=$?
expect_code "read template kedgr.operation after scale 1->2" 0 "$code" "$gen_s2"
expect_eq "scale 1->2 keeps template kedgr.operation unchanged" "$gen_v1" "$gen_s2"

events_s2=$(ended_events "$since" "$until" 2>&1); ev_code=$?
expect_code "list ended events during scale 1->2" 0 "$ev_code" "$events_s2"
assert_no_ended_event "scale 1->2 emits no ended event for the survivor" "$ev_code" "$events_s2" "$survivor_cid"

# 5. A scale that expects the configured count works. The same expectation is then out of date: the
# next scale is refused and the service keeps its version.
out=$(adm scale web --role main --current-replicas 2 --replicas 3 2>&1); code=$?
expect_code "scale 2->3 that expects 2 exits 0" 0 "$code" "$out"

before=$(service_state 2>&1); code=$?
expect_code "read the service before the refused scale" 0 "$code" "$before"
expect_eq "the service is configured for 3 replicas" "3" "${before#* }"

out=$(adm scale web --role main --current-replicas 2 --replicas 1 2>&1); code=$?
expect_code "scale 3->1 that expects 2 exits 1" 1 "$code" "$out"
expect_contains "the refusal names both counts" "$out" "role main has 3 replicas, not 2; nothing was changed"

after=$(service_state 2>&1); code=$?
expect_code "read the service after the refused scale" 0 "$code" "$after"
expect_eq "the refused scale leaves the service version and count" "$before" "$after"

finish
