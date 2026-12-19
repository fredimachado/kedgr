#!/bin/bash
# Hold the first deploy until a second deploy reports that it is waiting for its lock.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

hook= first= second= event_pid= log_pid= wait_pid= released=
request_id="lock-wait-$(openssl rand -hex 16)"
fixture_operation() {
  python3 - "$RUN/state/state.db" "$ENVN" "$request_id" <<'PYCODE'
import sqlite3, sys
try:
    with sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True) as db:
        row = db.execute('SELECT id FROM operations WHERE environment=? AND request_id=?', sys.argv[2:]).fetchone()
        if row:
            print(row[0])
except sqlite3.Error:
    pass
PYCODE
}
release_hook() {
  [ -n "$hook" ] && [ -z "$released" ] || return 0
  if D_TIMEOUT=10 d exec "$hook" sh -c 'printf release > /tmp/kedgr-lock-wait'; then
    released=yes
    return 0
  fi
  return 1
}
cleanup() {
  local pid id
  for pid in "$event_pid" "$log_pid" "$wait_pid"; do
    [ -z "$pid" ] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
  done
  id=$(fixture_operation)
  if [ -z "$hook" ] && [ -n "$id" ]; then
    hook=$(D_TIMEOUT=10 d ps -q --filter "label=kedgr.project=$PROJECT" --filter "label=kedgr.environment=$ENVN" --filter "label=kedgr.operation=$id" --filter label=kedgr.oneoff=post_hook | sed -n '1p')
  fi
  release_hook || true
  if [ -n "$first" ] && [ -n "$id" ]; then
    timeout 30 "$BIN" cancel "$id" -e "$ENVN" --config "$RUN/admin.json" >/dev/null 2>&1 || true
  fi
  for pid in "$first" "$second"; do
    [ -z "$pid" ] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
  done
}
trap cleanup EXIT

manifest() {
  cat <<YML
project: $PROJECT
network: $NETWORK
apps:
  web:
    kind: image
    image: $REG/e2e/web
YML
  if [ "$1" = gated ]; then
    cat <<'YML'
    hooks:
      post_deploy:
        - run: ["sh", "-c", "mkfifo /tmp/kedgr-lock-wait; echo fixture-fifo-ready; cat /tmp/kedgr-lock-wait"]
          timeout: 10m
YML
  fi
  cat <<'YML'
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          retries: 3
YML
}

manifest gated | write_manifest
stamp=$(date +%s)
adm deploy web --version v1 --manifest-dir "$MAN" --request-id "$request_id" >"$LOG/lock-wait-first.out" 2>&1 &
first=$!
# Replay the scoped start event so a fast hook cannot be missed.
coproc EVENTS { exec timeout 180 "$DOCKER_BIN" --host "unix://$SOCK" events --since "$stamp" \
  --filter type=container --filter event=start --filter "label=kedgr.project=$PROJECT" \
  --filter "label=kedgr.environment=$ENVN" --filter label=kedgr.oneoff=post_hook --format '{{json .Actor}}'; }
event_pid=$EVENTS_PID
event=
read -r -t 180 event <&"${EVENTS[0]}" || true
kill "$event_pid" 2>/dev/null || true
wait "$event_pid" 2>/dev/null || true
event_pid=
hook=$(printf '%s' "$event" | jq -r '.ID // empty' 2>/dev/null)
operation=$(printf '%s' "$event" | jq -r '.Attributes["kedgr.operation"] // empty' 2>/dev/null)
if [[ ! $hook =~ ^[0-9a-f]{64}$ || ! $operation =~ ^[0-9a-f]{32}$ || $operation != "$(fixture_operation)" ]]; then
  hook=
  fail 'observe the first deploy hook' 'no scoped Docker start event'
  finish
fi
coproc HOOKLOG { exec timeout 180 "$DOCKER_BIN" --host "unix://$SOCK" logs --follow "$hook" 2>/dev/null; }
log_pid=$HOOKLOG_PID
marker=
read -r -t 180 marker <&"${HOOKLOG[0]}" || true
kill "$log_pid" 2>/dev/null || true
wait "$log_pid" 2>/dev/null || true
log_pid=
if [ "$marker" != fixture-fifo-ready ]; then
  fail 'first deploy reached its gate' 'hook did not announce the FIFO'
  finish
fi
pass 'first deploy reached its gate'

# The first request has captured its manifest. The second must not inherit the gate.
manifest plain | write_manifest
: > "$LOG/lock-wait-second.out"
adm deploy web --version v2 --manifest-dir "$MAN" --lock-wait 3m >"$LOG/lock-wait-second.out" 2>&1 &
second=$!
coproc WAITLOG { exec timeout 180 tail -n +1 -F "$LOG/lock-wait-second.out"; }
wait_pid=$WAITLOG_PID
waiting=
while IFS= read -r -t 180 line <&"${WAITLOG[0]}"; do
  if [[ $line == *'waiting for deploy lock held by'* ]]; then waiting=yes; break; fi
done
kill "$wait_pid" 2>/dev/null || true
wait "$wait_pid" 2>/dev/null || true
wait_pid=
if [ "$waiting" = yes ]; then
  pass 'second deploy waited for the lock'
else
  fail 'second deploy waited for the lock' "$(cat "$LOG/lock-wait-second.out")"
  finish
fi
if ! release_hook; then
  fail 'release the first deploy hook' 'could not signal the FIFO'
  finish
fi
wait "$first"; code=$?; first=
expect_code 'first deploy succeeds' 0 "$code" "$(cat "$LOG/lock-wait-first.out")"
wait "$second"; code=$?; second=
expect_code 'second deploy succeeds' 0 "$code" "$(cat "$LOG/lock-wait-second.out")"
finish
