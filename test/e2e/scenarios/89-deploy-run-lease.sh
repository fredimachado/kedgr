#!/bin/bash
# A deploy of every app holds one lock across its apps. While its first app runs, a deploy is refused naming the run, and a
# --lock-wait deploy follows the app's operation. The run's CLI dies between its two apps: the idle run lease keeps the lock
# until it ends by itself, and only then is the waiting deploy admitted. A whole run frees the lock at its end.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

# The agent's idle run lease (leaseIdle in internal/state), and the slack allowed between two clock reads of one admission.
idle_ms=60000 tolerance_ms=1000
waiter_request="$PROJECT-$ENVN-89-$(openssl rand -hex 8)"
hook='' run='' waiter='' event_pid='' log_pid='' tail_pid='' operation='' released=''

release_hook() {
  [ -n "$hook" ] && [ -z "$released" ] || return 0
  if D_TIMEOUT=10 d exec "$hook" sh -c 'printf release > /tmp/kedgr-run-lease'; then
    released=yes
    return 0
  fi
  return 1
}
lock_json() { adm lock status --json 2>&1; }
# fixture_value SQL ARGS...: the first column of the first row of a read-only query on the environment's state, or nothing.
fixture_value() {
  python3 - "$RUN/state/state.db" "$@" <<'PYCODE'
import sqlite3, sys
try:
    with sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True) as db:
        row = db.execute(sys.argv[2], sys.argv[3:]).fetchone()
        if row and row[0] is not None:
            print(row[0])
except sqlite3.Error:
    pass
PYCODE
}
# operation_ended ID: succeeds once the operation's event stream sent its terminal event. --max-time is a failure-only
# watchdog: the stream ends at the terminal event.
operation_ended() {
  printf 'Authorization: Bearer %s\n' "$KEDGR_ADMIN_TOKEN" |
    curl_local --max-time 180 --header @- "http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN/operations/$1/events" 2>/dev/null |
    grep '^event: terminal' >/dev/null
}
# cancel_and_join ID: cancels an operation (kedgr cancel waits for it to end) and requires its terminal event.
cancel_and_join() {
  timeout 120 "$BIN" cancel "$1" -e "$ENVN" --config "$RUN/admin.json" >/dev/null 2>&1 || true
  operation_ended "$1"
}
# stop_coproc PID: stops a coprocess's timeout wrapper with TERM, which it forwards to its child (KILL follows after its -k
# grace), and joins it.
stop_coproc() {
  [ -n "$1" ] || return 0
  kill -TERM "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}
# coproc_read VAR FD: reads one line from a coprocess into VAR. A pipe that is closed or gone is a failed read.
coproc_read() {
  [ -n "$2" ] || return 1
  IFS= read -r -t 180 "$1" <&"$2"
}

cleanup() {
  local pid lock id held='' ended=yes
  stop_coproc "$event_pid"
  stop_coproc "$log_pid"
  stop_coproc "$tail_pid"
  for pid in "$run" "$waiter"; do
    [ -z "$pid" ] || { kill -KILL "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
  done
  # A lock with a run is this scenario's: only its run takes a run lease in this environment. The operation holding it is
  # alpha's (also when the hook's start event was missed), or beta's if the run got that far.
  lock=$(timeout 30 "$BIN" lock status -e "$ENVN" --config "$RUN/admin.json" --json 2>/dev/null) || lock=''
  if jq -e '.run != null' >/dev/null 2>&1 <<<"$lock"; then
    id=$(jq -r '.operation_id // empty' <<<"$lock" 2>/dev/null)
    if [[ $id =~ ^[0-9a-f]{32}$ ]]; then
      if [ -z "$operation" ]; then operation=$id; elif [ "$id" != "$operation" ]; then held=$id; fi
    fi
  else
    lock=''
  fi
  # A missed start event leaves the hook unknown: find it by the fixture's labels, so the gate opens.
  if [ -z "$hook" ] && [[ $operation =~ ^[0-9a-f]{32}$ ]]; then
    hook=$(D_TIMEOUT=10 d ps -q --filter "label=kedgr.project=$PROJECT" --filter "label=kedgr.environment=$ENVN" \
      --filter "label=kedgr.operation=$operation" --filter label=kedgr.oneoff=post_hook | sed -n '1p')
  fi
  release_hook || true
  for id in "$operation" "$held"; do
    if [[ $id =~ ^[0-9a-f]{32}$ ]]; then
      cancel_and_join "$id" || ended=''
    fi
  done
  # A waiter already admitted runs its own operation under the lock.
  id=$(fixture_value 'SELECT id FROM operations WHERE environment=? AND request_id=? AND state=?' "$ENVN" "$waiter_request" running)
  if [[ $id =~ ^[0-9a-f]{32}$ ]]; then
    cancel_and_join "$id" || true
  fi
  # The idle lease is ended only after the run's operation sent its terminal event.
  if [ -n "$lock" ] && [ -n "$ended" ]; then
    timeout 30 "$BIN" lock release -e "$ENVN" --config "$RUN/admin.json" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

manifest() {
  cat <<YML
project: $PROJECT
network: $NETWORK
apps:
  alpha:
    kind: image
    image: $REG/e2e/web
YML
  if [ "$1" = gated ]; then
    cat <<'YML'
    hooks:
      post_deploy:
        - run: ["sh", "-c", "mkfifo /tmp/kedgr-run-lease; echo fixture-fifo-ready; cat /tmp/kedgr-run-lease"]
          timeout: 10m
YML
  fi
  cat <<YML
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          retries: 3
  beta:
    kind: image
    image: $REG/e2e/web
    depends_on: [alpha]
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
versions=(--version "alpha=$WEB_V1_DIGEST" --version "beta=$WEB_V1_DIGEST")
record_deploy "$PROJECT" "$ENVN" --manifest-dir "$MAN" "${versions[@]}" || exit 1
stamp=$(date +%s)
"$BIN" deploy -e "$ENVN" --config "$RUN/admin.json" --manifest-dir "$MAN" "${versions[@]}" >"$LOG/run-lease-first.out" 2>&1 &
run=$!
# Replay the scoped start event so a fast hook cannot be missed.
coproc EVENTS { exec timeout -k 5 180 "$DOCKER_BIN" --host "unix://$SOCK" events --since "$stamp" \
  --filter type=container --filter event=start --filter "label=kedgr.project=$PROJECT" \
  --filter "label=kedgr.environment=$ENVN" --filter label=kedgr.oneoff=post_hook --format '{{json .Actor}}'; }
event_pid=$EVENTS_PID
event=''
coproc_read event "${EVENTS[0]:-}" || event=''
stop_coproc "$event_pid"
event_pid=''
hook=$(printf '%s' "$event" | jq -r '.ID // empty' 2>/dev/null)
operation=$(printf '%s' "$event" | jq -r '.Attributes["kedgr.operation"] // empty' 2>/dev/null)
if [[ ! $hook =~ ^[0-9a-f]{64}$ || ! $operation =~ ^[0-9a-f]{32}$ ]]; then
  hook='' operation=''
  fail "observe alpha's hook" "no scoped Docker start event: $(cat "$LOG/run-lease-first.out")"
  finish
fi
coproc HOOKLOG { exec timeout -k 5 180 "$DOCKER_BIN" --host "unix://$SOCK" logs --follow "$hook" 2>/dev/null; }
log_pid=$HOOKLOG_PID
marker=''
coproc_read marker "${HOOKLOG[0]:-}" || marker=''
stop_coproc "$log_pid"
log_pid=''
if [ "$marker" != fixture-fifo-ready ]; then
  fail "alpha reached its gate" 'hook did not announce the FIFO'
  finish
fi
pass "alpha reached its gate"

lock=$(lock_json)
if jq -e --arg op "$operation" '.locked == true and .operation_id == $op and .run == {"apps": 2, "done": 0}' >/dev/null 2>&1 <<<"$lock"; then
  pass "the run's first app holds the lock"
else
  fail "the run's first app holds the lock" "$lock"
fi

# alpha's hook holds the gate, so the run holds the lock for as long as these steps take.
out=$(adm deploy beta --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "a deploy is refused while the run holds the lock" 1 "$code" "$out"
expect_contains "the refusal names the holder" "$out" "deploy lock held by"
expect_contains "the refusal names the run's progress" "$out" "deploy of 2 apps, 0 done"

record_deploy "$PROJECT" "$ENVN" beta --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" --request-id "$waiter_request" || exit 1
: > "$LOG/run-lease-waiter.out"
"$BIN" deploy beta -e "$ENVN" --config "$RUN/admin.json" --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" \
  --request-id "$waiter_request" --lock-wait 3m >"$LOG/run-lease-waiter.out" 2>&1 &
waiter=$!
coproc WAITLOG { exec timeout -k 5 300 tail -n +1 -F "$LOG/run-lease-waiter.out"; }
tail_pid=$WAITLOG_PID
following='' line=''
while coproc_read line "${WAITLOG[0]:-}"; do
  if [[ $line == *"waiting for deploy lock held by "*" (operation $operation, "* ]]; then following=yes; break; fi
done
stop_coproc "$tail_pid"
tail_pid=''
if [ "$following" = yes ]; then
  pass "the waiter follows the run's operation"
else
  fail "the waiter follows the run's operation" "$(cat "$LOG/run-lease-waiter.out")"
  finish
fi

# The CLI dies between the run's two apps: it never releases its lease.
kill -KILL "$run" 2>/dev/null
wait "$run" 2>/dev/null
run=''
if ! release_hook; then
  fail "release alpha's hook" 'could not signal the FIFO'
  finish
fi
wait "$waiter"; code=$?; waiter=''
expect_code "the waiter deploys beta" 0 "$code" "$(cat "$LOG/run-lease-waiter.out")"
lock=$(lock_json)
if jq -e '.locked == false' >/dev/null 2>&1 <<<"$lock"; then
  pass "no lock is left after beta"
else
  fail "no lock is left after beta" "$lock"
fi
# Both operations have ended. The stored times show the idle lease held the lock: beta was admitted no sooner than the idle
# window after alpha's terminal write, which is the write that left the lease idle. No lock release was sent.
alpha_end=$(fixture_value 'SELECT MAX(e.created) FROM events e JOIN operations o ON o.id = e.operation_id WHERE o.environment=? AND o.id=? AND o.state<>? AND e.kind = o.state' "$ENVN" "$operation" running)
beta_start=$(fixture_value 'SELECT started FROM operations WHERE environment=? AND request_id=?' "$ENVN" "$waiter_request")
if [[ $alpha_end =~ ^[0-9]+$ && $beta_start =~ ^[0-9]+$ ]] && (( beta_start >= alpha_end + idle_ms - tolerance_ms )); then
  pass "beta was admitted only after the idle lease ended"
else
  fail "beta was admitted only after the idle lease ended" "alpha ended at '$alpha_end' ms, beta started at '$beta_start' ms, want at least ${idle_ms} ms later"
fi

manifest plain | write_manifest
out=$(adm deploy --manifest-dir "$MAN" "${versions[@]}" 2>&1); code=$?
expect_code "a deploy of every app succeeds" 0 "$code" "$out"
lock=$(lock_json)
if jq -e '.locked == false' >/dev/null 2>&1 <<<"$lock"; then
  pass "a finished run releases its lock"
else
  fail "a finished run releases its lock" "$lock"
fi

finish
