#!/bin/bash
# 27-app-down proves the down check of a Compose service. The service's container is stopped by hand: its check
# down:<project>/<service> is unknown for the first two minutes and critical after them, one alert reaches the fake Telegram,
# and the alert gives the exit code (137, killed after the stop timeout). Starting the container again sends the recovery.
# Then the container is removed and the agent restarts while the check is critical: the check is unknown and critical again with
# no container left to name the service, the restart sends no message, and a deploy that creates the container sends one recovery.
# A deploy and a restart of an image app, which change its containers, send no down alert, and the image app's own check
# stays ok. A one-shot service of the deployed Compose file that finished with code 0 is not wanted, so its check reads ok and
# never alerts.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

proj="$PROJECT-$ENVN-db"
check="down:$proj/side"

# check_state NAME: the stored state of the check NAME, or nothing while the monitor does not list it.
check_state() { adm checks --json 2>/dev/null | jq -r --arg n "$1" '.[] | select(.name == $n) | .state' | sed -n '1p'; }

# wait_state NAME STATE SECONDS: waits up to SECONDS for the check NAME to read STATE. It returns 0 when it does.
wait_state() {
  local i
  for i in $(seq 1 "$3"); do
    [ "$(check_state "$1")" = "$2" ] && return 0
    sleep 1
  done
  return 1
}

# wait_row NAME STATE DETAIL SECONDS: waits up to SECONDS for a successful listing that holds the check NAME exactly once, in STATE
# and with a detail that starts with DETAIL. It returns 0 when it does.
wait_row() {
  local i rows
  for i in $(seq 1 "$4"); do
    if rows=$(adm checks --json 2>/dev/null) && jq -e --arg n "$1" --arg s "$2" --arg d "$3" \
      '[.[] | select(.name == $n)] | length == 1 and .[0].state == $s and (.[0].detail | startswith($d))' <<<"$rows" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# down_messages TEXT: how many messages the fake Telegram holds about a down check and contain TEXT.
down_messages() { tg_messages | jq -r --arg t "$1" '[.[] | select((.text | contains("down:")) and (.text | contains($t)))] | length'; }

# wait_messages TEXT N SECONDS: waits up to SECONDS for N down messages that contain TEXT, then prints the count.
wait_messages() {
  local i
  for i in $(seq 1 "$3"); do
    [ "$(down_messages "$1")" -ge "$2" ] && break
    sleep 1
  done
  down_messages "$1"
}

adm secret set TELEGRAM_BOT_TOKEN < "$RUN/tg-token" >/dev/null

# The manifest has alerts, the image app web, and the Compose app db with one service, side, that sleeps.
write_manifest <<YML
project: $PROJECT
network: $NETWORK
alerts:
  telegram:
    bot_token_secret: TELEGRAM_BOT_TOKEN
    chat_id: "1"
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
  db:
    kind: compose
    file: compose.yml
YML
cat > "$MAN/compose.yml" <<YML
services:
  side:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: ["sleep", "3600"]
  job:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: ["true"]
YML

out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy the Compose app db" 0 "$code" "$out"
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy the image app web at v1" 0 "$code" "$out"

# The check reads unknown for the two minutes after the deploy of db ends, so it reads ok only after that.
if wait_state "$check" ok 300; then pass "the service's down check reads ok while its container runs"; else fail "the service's down check reads ok while its container runs" "$(adm checks 2>&1)"; fi
cid=$(d ps -q --filter label=com.docker.compose.project="$proj" --filter label=com.docker.compose.service=side | sed -n '1p')
expect_eq "the service has one running container" "1" "$(printf '%s\n' "$cid" | grep -c .)"

# The one-shot is a service of the deployed file. It runs true and finishes with code 0: nothing is wanted of it, so its check
# never alerts.
jid=$(d ps -aq --filter label=com.docker.compose.project="$proj" --filter label=com.docker.compose.service=job | sed -n '1p')
for _ in $(seq 1 30); do
  [ "$(d inspect --format '{{.State.Status}}' "$jid" 2>/dev/null)" = exited ] && break
  sleep 1
done
expect_eq "the one-shot finished with code 0" "0" "$(d inspect --format '{{.State.ExitCode}}' "$jid" 2>/dev/null)"

# Stop the container by hand. Its service has no restart policy, so nothing starts it again.
tg_reset
start=$SECONDS
d stop -t 1 "$cid" >/dev/null 2>&1
if wait_state "$check" critical 300; then pass "the down check turns critical"; else fail "the down check turns critical" "$(adm checks 2>&1)"; fi
elapsed=$((SECONDS - start))
# The confirmation counts from the first monitor run that sees the stop, so the check cannot be critical before two minutes.
if [ "$elapsed" -ge 119 ]; then pass "the check turned critical after the two-minute confirmation (${elapsed}s)"; else fail "the check turned critical after the two-minute confirmation" "after ${elapsed}s"; fi

expect_eq "one critical alert reaches the chat" "1" "$(wait_messages "🔴" 1 30)"
text=$(tg_messages | jq -r --arg c "$check" '[.[] | select(.text | contains($c))][0].text // ""')
echo "  message: $(printf '%s' "$text" | tr '\n' '|')"
expect_contains "the alert names the environment and the check" "$text" "$PROJECT/$ENVN $check"
expect_contains "the alert gives the exit code of the stopped container" "$text" "exited with code 137 for "
expect_contains "the alert is critical" "$text" "🔴"

# Still stopped: no second alert, since reminders are every four hours by default.
sleep 30
expect_eq "no second alert while the service stays down" "1" "$(down_messages "")"

d start "$cid" >/dev/null 2>&1
if wait_state "$check" ok 150; then pass "the down check reads ok again once the container runs"; else fail "the down check reads ok again once the container runs" "$(adm checks 2>&1)"; fi
expect_eq "the recovery reaches the chat" "1" "$(wait_messages "recovered" 1 30)"
text=$(tg_messages | jq -r --arg c "$check" '[.[] | select(.text | contains($c) and contains("recovered"))][0].text // ""')
expect_contains "the recovery names the environment and the check" "$text" "✅ $PROJECT/$ENVN $check recovered"

# Remove the container: the service has none left, and the running agent still knows it had one.
d rm -f "$cid" >/dev/null 2>&1
if wait_row "$check" critical "0 of 1 replicas running for " 300; then pass "the down check of the removed container turns critical"; else fail "the down check of the removed container turns critical" "$(adm checks 2>&1)"; fi
expect_eq "the removed container sends a second critical alert" "2" "$(wait_messages "🔴" 2 30)"

# Restart the agent. Only the stored incident names the service now. The details differ from the ones before the restart, so each
# row was written by the new process.
stop_agent || fail "stop the agent" "it still runs"
left=$(d ps -aq --filter label=com.docker.compose.project="$proj" --filter label=com.docker.compose.service=side); code=$?
expect_eq "the service has no container while the agent is stopped" "0:" "$code:$left"
start_agent || fail "restart the agent" "the agent did not answer"
if wait_row "$check" unknown "no replicas running, not yet confirmed" 60; then pass "the check is still there after the restart, not yet confirmed"; else fail "the check is still there after the restart, not yet confirmed" "$(adm checks 2>&1)"; fi
if wait_row "$check" critical "no replicas running for " 300; then pass "the check is critical again after the restart"; else fail "the check is critical again after the restart" "$(adm checks 2>&1)"; fi
expect_eq "the restart sends no critical alert" "2" "$(down_messages "🔴")"
expect_eq "the restart sends no recovery" "1" "$(down_messages "recovered")"

# The deploy creates the container. Its recovery comes once the two quiet minutes after the deploy are over, so it is awaited after
# the image app's steps, which wait as long.
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy db to create the removed container" 0 "$code" "$out"

# A restart and a deploy of the image app change its containers: neither raises a down alert, and its own check stays ok.
out=$(adm restart web 2>&1); code=$?
expect_code "restart the image app" 0 "$code" "$out"
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 over the running app" 0 "$code" "$out"
# The check reads unknown for the two minutes after the deploy ends, so it reads ok only after that.
if wait_state "down:web/main" ok 300; then pass "the image app's down check reads ok after the restart and the deploy"; else fail "the image app's down check reads ok after the restart and the deploy" "$(adm checks 2>&1)"; fi
if wait_row "$check" ok "1 of 1 replicas running" 150; then pass "the service's down check reads ok after the deploy"; else fail "the service's down check reads ok after the deploy" "$(adm checks 2>&1)"; fi
expect_eq "the deploy sends the second recovery" "2" "$(wait_messages "recovered" 2 30)"
sleep 10
expect_eq "a restart and a deploy send no message about the image app's down check" "0" "$(down_messages "down:web/")"
expect_eq "no down alert was sent again" "2" "$(down_messages "🔴")"
expect_eq "no recovery was sent again" "2" "$(down_messages "recovered")"

# The finished one-shot is never judged down: its check reads ok and no message names it.
if wait_state "down:$proj/job" ok 300; then pass "the one-shot's down check reads ok, as nothing is wanted of it"; else fail "the one-shot's down check reads ok" "$(adm checks 2>&1)"; fi
expect_eq "the finished one-shot sends no down alert" "0" "$(down_messages "/job")"

finish
