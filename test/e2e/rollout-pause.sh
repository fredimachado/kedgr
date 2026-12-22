#!/bin/bash
# The start-first failing-health procedure used by scenario 114. Callers may supply a remote Docker function.
pause_service_update() {
  local svc=$1
  D_TIMEOUT=30 "${PAUSE_DOCKER_CMD:-d}" service update --detach --health-cmd false --health-start-period 1s --update-order start-first --update-parallelism 1 --update-failure-action pause "$svc"
}
update_paused() {
  local state
  state=$(D_TIMEOUT=10 "${PAUSE_DOCKER_CMD:-d}" service inspect --format '{{.UpdateStatus.State}}' "$1") || return 1
  [ "$state" = paused ]
}
wait_until_paused() {
  local attempt
  for attempt in 1 2 3; do
    if wait_for "service UpdateStatus.State is paused" update_paused "$1"; then return 0; fi
  done
  return 1
}
