#!/bin/bash
# 28-alert-webhook proves that alerts reach an HTTP webhook as well as Telegram, with the same rules, and that the URL, which is
# a secret, never shows.
#
# The manifest has alerts.telegram (the fake Bot API) and alerts.webhook (the fake webhook, its URL and one header in secrets).
# `alerts test` reports each channel and sends to both. A probe that fails is one POST and one Telegram message. A deploy that
# fails is one POST with kind deploy and one message; `alerts.deploys: all` also sends the success. A webhook that is down
# costs a deploy nothing and Telegram its message nothing; the agent logs the failure without the URL.
# A recovery the webhook refused, followed by a new failure of the same check, is delivered first and the failure second.
#
# The heartbeat (alerts.heartbeat, every 10 s) is a GET to the fake webhook about every interval, and `checks` and `doctor` show
# when the last one was accepted. While the endpoint is down the check is unknown and nobody is alerted. Stopping the agent
# stops the pings.
#
# The URLs, the header value and the bot token appear in no log line, no check and no `doctor` answer.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

hook_path=/hooks/s3cr3t-e2e-token
hook_header='Bearer e2e-hook-header-value'
beat_path=/beat/s3cr3t-e2e-beat-token

# alerts_manifest DEPLOYS HEALTH_CMD: the web app with a probe that always fails, and alerts to both channels. DEPLOYS is the
# value of alerts.deploys; HEALTH_CMD is the role's health command ("true" passes, "false" never does).
alerts_manifest() {
  cat <<YML
project: $PROJECT
network: $NETWORK
alerts:
  deploys: $1
  telegram:
    bot_token_secret: TELEGRAM_BOT_TOKEN
    chat_id: "1"
  webhook:
    url_secret: ALERT_WEBHOOK_URL
    headers_secret: ALERT_WEBHOOK_HEADERS
  heartbeat:
    url_secret: HEARTBEAT_URL
    interval: 10s
probes:
  broken:
    tcp: 127.0.0.1:1
    interval: 5s
    timeout: 2s
    failures: 1
apps:
  web:
    kind: image
    image: $REG/e2e/web
    deploy:
      deploy_timeout: 20s
    roles:
      main:
        health:
          test: ["CMD", "$2"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 2
YML
}

# posts KIND [NAME]: the JSON bodies of matching webhook POSTs, as a JSON array.
posts() { hook_requests | jq -c --arg k "$1" --arg n "${2:-}" '[.[] | select(.method == "POST") | .body | fromjson | select(.kind == $k and ($n == "" or .name == $n))]'; }

# beats: how many GETs of the heartbeat the fake webhook has recorded.
beats() { hook_requests | jq "[.[] | select(.method == \"GET\" and .path == \"$beat_path\")] | length"; }

# beat_state FIELD: a field of the heartbeat check in `checks`, as the agent stores it.
beat_state() { adm checks --json | jq -r --arg f "$1" '.[] | select(.name == "heartbeat") | .[$f]'; }

# wait_beat_state STATE SECONDS: waits up to SECONDS for the heartbeat check to be in STATE.
wait_beat_state() {
  local i
  for i in $(seq 1 $(($2 * 2))); do
    [ "$(beat_state state)" = "$1" ] && return 0
    sleep 0.5
  done
  return 1
}

# wait_posts KIND N SECONDS [NAME]: waits up to SECONDS for N matching posts, then prints the count.
wait_posts() {
  local i
  for i in $(seq 1 $(($3 * 4))); do
    [ "$(posts "$1" "${4:-}" | jq 'length')" -ge "$2" ] && break
    sleep 0.25
  done
  posts "$1" "${4:-}" | jq 'length'
}

# Count only the alert under test, but show all received texts when it fails.
tg_count() { tg_messages | jq --arg text "$1" '[.[] | select(.text | test($text))] | length'; }
message_received() { [ "$(tg_count "$1")" -ge 1 ]; }
probe_notified() {
  python3 -c 'import sqlite3, sys
with sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True) as db:
    row = db.execute("SELECT notified_state FROM checks WHERE environment = ? AND name = ?", (sys.argv[2], "probe:broken")).fetchone()
    sys.exit(0 if row and row[0] == "critical" else 1)' "$RUN/state/state.db" "$ENVN"
}
# finish_senders waits for the process to end, so that start_agent finds its port free.
finish_senders() {
  local pid
  owned "$RUN/agent.pid" "$BIN" || return 1
  pid=$(cat "$RUN/agent.pid") || return 1
  kill -TERM "$pid" || return 1
  wait_for "agent shutdown" ended "$pid" || return 1
  rm -f "$RUN/agent.pid"
}
expect_tg_count() {
  local messages count
  messages=$(tg_messages)
  count=$(printf '%s' "$messages" | jq --arg text "$3" '[.[] | select(.text | test($text))] | length')
  if [ "$count" = "$2" ]; then
    pass "$1"
  else
    fail "$1" "want '$2', got '$count'; received texts:"
    printf '%s\n' "$messages" | jq -r '.[].text'
  fi
}

out=$(adm secret set TELEGRAM_BOT_TOKEN < "$RUN/tg-token" 2>&1); code=$?
expect_code "secret TELEGRAM_BOT_TOKEN is set" 0 "$code" "$out"
out=$(printf '%s' "http://$HOOK_LISTEN$hook_path" | adm secret set ALERT_WEBHOOK_URL 2>&1); code=$?
expect_code "secret ALERT_WEBHOOK_URL is set" 0 "$code" "$out"
out=$(printf 'Authorization=%s' "$hook_header" | adm secret set ALERT_WEBHOOK_HEADERS 2>&1); code=$?
expect_code "secret ALERT_WEBHOOK_HEADERS is set" 0 "$code" "$out"
out=$(printf '%s' "http://$HOOK_LISTEN$beat_path" | adm secret set HEARTBEAT_URL 2>&1); code=$?
expect_code "secret HEARTBEAT_URL is set" 0 "$code" "$out"

tg_reset
hook_reset
alerts_manifest failed true | write_manifest
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v1" 0 "$code" "$out"

# 1. A failing probe is one POST and one Telegram message. The monitor reads the manifest every minute, so this takes a while.
wait_posts check 1 120 probe:broken >/dev/null
wait_for "probe Telegram alert" message_received "probe:broken" || fail "the probe Telegram alert arrives" "timed out"
wait_for "probe alert completion" probe_notified || fail "the probe alert completes" "timed out"
expect_eq "a failing probe is one POST" 1 "$(posts check probe:broken | jq 'length')"
body=$(posts check probe:broken | jq -c '.[0]')
echo "  probe alert: $body"
expect_eq "the POST names the project" "$PROJECT" "$(printf '%s' "$body" | jq -r '.project')"
case $(printf '%s' "$body" | jq -r '.text') in
  "🔴 $PROJECT/$ENVN probe:broken: "*) pass "the probe text names its identity" ;;
  *) fail "the probe text names its identity" "got $(printf '%s' "$body" | jq -r '.text')" ;;
esac
expect_eq "the POST names the environment" "$ENVN" "$(printf '%s' "$body" | jq -r '.environment')"
expect_eq "the POST names the check" probe:broken "$(printf '%s' "$body" | jq -r '.name')"
expect_eq "the POST gives the state" critical "$(printf '%s' "$body" | jq -r '.state')"
expect_contains "the POST gives the detail" "$(printf '%s' "$body" | jq -r '.detail')" "refused"
case $(printf '%s' "$body" | jq -r '.since') in
  20??-??-??T*Z) pass "the POST gives the time the state began" ;;
  *) fail "the POST gives the time the state began" "got $(printf '%s' "$body" | jq -r '.since')" ;;
esac
expect_tg_count "the probe is one Telegram message too" 1 "probe:broken"
expect_eq "the webhook text is the Telegram text" "$(tg_messages | jq -r '[.[] | select(.text | contains("probe:broken"))][0].text')" "$(printf '%s' "$body" | jq -r '.text')"
expect_contains "the text says which check failed" "$(printf '%s' "$body" | jq -r '.text')" "probe:broken"

# 2. alerts test sends to every channel and reports each.
tg_reset
hook_reset
out=$(adm alerts test 2>&1); code=$?
expect_code "alerts test succeeds when both channels do" 0 "$code" "$out"
expect_contains "alerts test reports Telegram" "$out" "telegram: ok"
expect_contains "alerts test reports the webhook" "$out" "webhook: ok"
requests=$(hook_requests | jq -c --arg path "$hook_path" '[.[] | select(.method == "POST" and .path == $path) | select((.body | fromjson? | .kind) == "test")]')
expect_eq "the test alert is one POST" 1 "$(printf '%s' "$requests" | jq 'length')"
req=$(printf '%s' "$requests" | jq -c '.[0]')
first_test=$(printf '%s' "$req" | jq -c '.body | fromjson')
expect_eq "the test alert names the project" "$PROJECT" "$(printf '%s' "$first_test" | jq -r '.project')"
expect_eq "the test alert names the environment" "$ENVN" "$(printf '%s' "$first_test" | jq -r '.environment')"
expect_eq "the test alert text names its identity" "🧪 $PROJECT/$ENVN test alert from kedgr" "$(printf '%s' "$first_test" | jq -r '.text')"
expect_eq "the test alert uses POST" POST "$(printf '%s' "$req" | jq -r '.method')"
expect_eq "the POST goes to the path of the URL secret" "$hook_path" "$(printf '%s' "$req" | jq -r '.path')"
expect_eq "the POST carries the header of the headers secret" "$hook_header" "$(printf '%s' "$req" | jq -r '.headers.Authorization[0]')"
expect_eq "the POST is JSON" application/json "$(printf '%s' "$req" | jq -r '.headers["Content-Type"][0]')"
expect_eq "the test alert says kind test" test "$(printf '%s' "$req" | jq -r '.body | fromjson | .kind')"
expect_eq "the test alert gives the same text as Telegram" "$(tg_messages | jq -r '[.[] | select(.text | contains("test alert from kedgr"))][0].text')" "$(printf '%s' "$req" | jq -r '.body | fromjson | .text')"
expect_tg_count "Telegram got one test alert" 1 "test alert from kedgr"

# 3. A deploy that fails is one POST of kind deploy and one Telegram message.
tg_reset
hook_reset
alerts_manifest failed false | write_manifest
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "the deploy with a failing health check fails" 1 "$code" "$out"
op_state=$(printf '%s' "$out" | sed -n 's/^state: //p' | tail -n 1)
op_error=$(printf '%s' "$out" | sed -n 's/^error: //p' | tail -n 1)
lock=$(adm lock status --json 2>&1)
if { [ "$op_state" = failed ] || [ "$op_state" = rolled_back ]; } && [ "$(printf '%s' "$lock" | jq -r '.locked')" = false ]; then
  pass "the failed deploy ended in a state that releases the lock"
else
  fail "the failed deploy ended in a state that releases the lock" "state $op_state error $op_error lock $lock"
fi
wait_posts deploy 1 20 >/dev/null
wait_for "failed deploy Telegram alert" message_received "web v2 (failed|rolled back):" || fail "the failed deploy Telegram alert arrives" "timed out"
finish_senders || { fail "the agent drains the failed deploy alert" "shutdown failed"; finish; }
expect_eq "a failed deploy is one POST of kind deploy" 1 "$(posts deploy | jq 'length')"
body=$(posts deploy | jq -c '.[0]')
echo "  deploy alert: $body"
expect_eq "the deploy POST names the app" web "$(printf '%s' "$body" | jq -r '.name')"
expect_eq "the deploy POST names the project" "$PROJECT" "$(printf '%s' "$body" | jq -r '.project')"
expect_eq "the deploy POST names the environment" "$ENVN" "$(printf '%s' "$body" | jq -r '.environment')"
case $(printf '%s' "$body" | jq -r '.state') in
  failed | rolled_back) pass "the deploy POST says the deploy did not succeed" ;;
  *) fail "the deploy POST says the deploy did not succeed" "got $(printf '%s' "$body" | jq -r '.state')" ;;
esac
expect_contains "the deploy POST gives the reason" "$(printf '%s' "$body" | jq -r '.detail')" "healthy"
expect_contains "the deploy text names the version" "$(printf '%s' "$body" | jq -r '.text')" "v2"
expect_tg_count "the failed deploy is one Telegram message" 1 "web v2 (failed|rolled back):"
expect_eq "the webhook text is the Telegram text of the deploy" "$(tg_messages | jq -r '[.[] | select(.text | test("web v2 (failed|rolled back):"))][0].text')" "$(printf '%s' "$body" | jq -r '.text')"

# 4. alerts.deploys: all sends the success to both channels too.
start_agent || fail "the agent restarts after the failed deploy" "it did not answer"
tg_reset
hook_reset
alerts_manifest all true | write_manifest
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 with deploys: all" 0 "$code" "$out"
wait_posts deploy 1 20 >/dev/null
wait_for "successful deploy Telegram alert" message_received "web v2 deployed" || fail "the successful deploy Telegram alert arrives" "timed out"
finish_senders || { fail "the agent drains the successful deploy alert" "shutdown failed"; finish; }
expect_eq "deploys: all sends the success as one POST" 1 "$(posts deploy | jq 'length')"
expect_tg_count "deploys: all sends the success as one Telegram message" 1 "web v2 deployed"
expect_eq "the success POST says succeeded" succeeded "$(posts deploy | jq -r '.[0].state')"
expect_eq "the success POST gives the version" v2 "$(posts deploy | jq -r '.[0].detail')"

# 4b. The heartbeat is a GET about every 10 seconds, and checks and doctor show when the last one was accepted. The monitor reads
# the manifest every minute, so the first ping can take a while.
start_agent || fail "the agent restarts after the successful deploy" "it did not answer"
if wait_beat_state ok 120; then pass "the heartbeat check turns ok once the agent has read the manifest"; else fail "the heartbeat check turns ok once the agent has read the manifest" "state $(beat_state state): $(beat_state detail)"; fi
hook_reset
sleep 28
count=$(beats)
echo "  heartbeat GETs in 28 s: $count"
if [ "$count" -ge 2 ] && [ "$count" -le 4 ]; then pass "the heartbeat pings about every 10 seconds"; else fail "the heartbeat pings about every 10 seconds" "got $count GETs in 28 s"; fi
first=$(hook_requests | jq -c '[.[] | select(.method == "GET")][0]')
expect_eq "the ping is a GET with no body" "" "$(printf '%s' "$first" | jq -r '.body')"
expect_eq "the ping goes to the path of the URL secret" "$beat_path" "$(printf '%s' "$first" | jq -r '.path')"
expect_eq "the heartbeat check is ok" ok "$(beat_state state)"
detail=$(beat_state detail)
echo "  heartbeat detail: $detail"
expect_contains "checks shows when the last ping was accepted" "$detail" "last ping accepted at 20"
doc=$(HOME="$RUN/doctor-no-copy" adm doctor --json 2>"$RUN/doctor-keycopy-stderr")
expect_contains "doctor sends the key copy warning to stderr" "$(cat "$RUN/doctor-keycopy-stderr")" "warning: this machine has no saved copy of the current state key"
expect_eq "doctor shows the heartbeat as ok" true "$(printf '%s' "$doc" | jq -r '.checks[] | select(.name == "heartbeat") | .ok')"
expect_contains "doctor shows when the last ping was accepted" "$(printf '%s' "$doc" | jq -r '.checks[] | select(.name == "heartbeat") | .detail')" "last ping accepted at 20"

# 4c. While the endpoint is down the heartbeat check is unknown, with the time of the last accepted ping, and nobody is alerted.
tg_reset
stop_hook
if wait_beat_state unknown 60; then pass "the heartbeat check turns unknown when the URL cannot be reached"; else fail "the heartbeat check turns unknown when the URL cannot be reached" "state $(beat_state state)"; fi
detail=$(beat_state detail)
echo "  heartbeat detail: $detail"
expect_contains "the detail says the ping failed" "$detail" "ping failed: unreachable"
expect_contains "the detail keeps the time of the last accepted ping" "$detail" "last ping accepted at 20"
sleep 30
expect_tg_count "an unknown heartbeat never alerts" 0 "heartbeat"
expect_eq "the heartbeat check is still unknown, not worse" unknown "$(beat_state state)"
start_hook || fail "the fake webhook restarts" "it did not answer"
if wait_beat_state ok 60; then pass "the heartbeat check recovers when the URL answers again"; else fail "the heartbeat check recovers when the URL answers again" "state $(beat_state state)"; fi
expect_tg_count "recovery sends no message either" 0 "heartbeat"

# 4d. Stopping the agent stops the pings.
stop_agent
sleep 3
hook_reset
sleep 25
expect_eq "a stopped agent sends no ping" 0 "$(beats)"
start_agent || fail "the agent restarts" "it did not answer"

# 5. A webhook that is down costs a deploy nothing and Telegram its message nothing, and the failure is logged without the URL.
stop_hook
tg_reset
alerts_manifest failed false | write_manifest
start=$SECONDS
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
elapsed=$((SECONDS - start))
expect_code "a failing deploy with the webhook down still ends the same way" 1 "$code" "$out"
if [ "$elapsed" -lt 60 ]; then pass "the deploy did not wait for the webhook (${elapsed}s)"; else fail "the deploy did not wait for the webhook" "took ${elapsed}s"; fi
failed_id=$(printf '%s\n' "$out" | grep -oE '\b[0-9a-f]{32}\b' | sed -n '1p')
if [ -z "$failed_id" ]; then
  fail "the failed deploy returns an operation ID" "no operation ID in the CLI result"
  finish
fi
failed_deploy_notice() {
  grep -F 'deploy alert not sent' "$LOG/agent.log" | grep -F " operation_id=$failed_id "
}
for i in $(seq 1 40); do
  [ "$(tg_count "web v1 (failed|rolled back):")" -ge 1 ] && failed_deploy_notice >/dev/null && break
  sleep 0.25
done
expect_tg_count "Telegram still gets the message" 1 "web v1 (failed|rolled back):"
line=$(failed_deploy_notice | tail -n 1)
expect_contains "the agent logs the webhook failure" "$line" "webhook: webhook unavailable"
expect_contains "the webhook failure carries the failed deploy's identity" "$line" " project=$PROJECT environment=$ENVN operation_id=$failed_id operation_kind=deploy actor=admin"
start_hook || fail "the fake webhook restarts" "it did not answer"

# 6. The doctor checks that the secrets of every channel are stored.
out=$(HOME="$RUN/doctor-no-copy" adm doctor --json 2>"$RUN/doctor-keycopy-stderr")
expect_eq "doctor shows the webhook check as ok" true "$(printf '%s' "$out" | jq -r '.checks[] | select(.name == "webhook") | .ok')"
expect_eq "doctor shows the Telegram check as ok" true "$(printf '%s' "$out" | jq -r '.checks[] | select(.name == "telegram") | .ok')"
rm_out=$(adm secret rm ALERT_WEBHOOK_HEADERS 2>&1); code=$?
expect_code "secret ALERT_WEBHOOK_HEADERS is removed" 0 "$code" "$rm_out"
out2=$(HOME="$RUN/doctor-no-copy" adm doctor --json 2>"$RUN/doctor-keycopy-stderr")
expect_eq "doctor shows the webhook check failing when a secret is gone" false "$(printf '%s' "$out2" | jq -r '.checks[] | select(.name == "webhook") | .ok')"
expect_contains "doctor says which secret" "$out2" "webhook headers secret missing"
out3=$(adm alerts test 2>&1); code=$?
expect_code "alerts test fails when a channel cannot send" 1 "$code" "$out3"
expect_contains "alerts test still sends to Telegram" "$out3" "telegram: ok"
expect_contains "alerts test says why the webhook cannot send" "$out3" "webhook: failed: webhook headers secret missing"

# 7. The URL, the header value and the bot token appear nowhere.
checks=$(adm checks 2>&1)
for secret in "s3cr3t-e2e-token" "s3cr3t-e2e-beat-token" "e2e-hook-header-value" "$(cat "$RUN/tg-token")"; do
  expect_not_contains "the logs hold no secret" "$(cat "$LOG"/agent.log "$LOG"/webhook.log)" "$secret"
  expect_not_contains "checks holds no secret" "$checks" "$secret"
  expect_not_contains "doctor holds no secret" "$out$out2$out3$doc" "$secret"
done

# Both projects send test alerts to the same destination with the same environment name.
peer="$PROJECT-two"
add_environment "$peer" "$ENVN" || exit 1
cat > "$(env_dir "$peer" "$ENVN")/kedgr.yml" <<YML
project: $peer
alerts:
  webhook:
    url_secret: ALERT_WEBHOOK_URL
probes:
  incident:
    tcp: $TG_LISTEN
    interval: 5s
    timeout: 2s
    failures: 1
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        health:
          test: ["CMD", "true"]
YML
out=$(printf '%s' "http://$HOOK_LISTEN$hook_path" | env_cmd "$peer" "$ENVN" secret set ALERT_WEBHOOK_URL 2>&1); code=$?
expect_code "set peer webhook URL" 0 "$code" "$out"
out=$(env_cmd "$peer" "$ENVN" apply --manifest-dir "$(env_dir "$peer" "$ENVN")" 2>&1); code=$?
expect_code "apply peer settings" 0 "$code" "$out"
hook_reset
out=$(env_cmd "$peer" "$ENVN" alerts test 2>&1); code=$?
expect_code "send peer test alert" 0 "$code" "$out"
peer_test=$(posts test | jq -c '.[0]')
expect_eq "first test names its project" "$PROJECT" "$(printf '%s' "$first_test" | jq -r '.project')"
expect_eq "peer test names its project" "$peer" "$(printf '%s' "$peer_test" | jq -r '.project')"
expect_eq "both tests name the same environment" "$(printf '%s' "$first_test" | jq -r '.environment')" "$(printf '%s' "$peer_test" | jq -r '.environment')"
expect_eq "peer test names the environment" "$ENVN" "$(printf '%s' "$peer_test" | jq -r '.environment')"

# A deploy report that reaches no channel is attempted three times while the agent is running.
hook_reset || { fail "clear the fake webhook" "reset failed"; finish; }
curl_local -fsS -X POST -d '{"status":503}' "http://$HOOK_LISTEN/_fake/fail" >/dev/null ||
  { fail "make the fake webhook refuse reports" "control request failed"; finish; }
alerts_manifest all true | sed -e '/^  telegram:/,+2d' -e '/^    headers_secret: ALERT_WEBHOOK_HEADERS$/d' | write_manifest
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "the deploy succeeds when its only alert channel refuses reports" 0 "$code" "$out"
wait_posts deploy 3 20 web >/dev/null || { fail "list deploy alert attempts" "listing failed"; finish; }
finish_senders || { fail "the agent drains the alert sender" "shutdown failed"; finish; }
requests=$(posts deploy web) || { fail "read deploy report attempts" "listing failed"; finish; }
count=$(printf '%s' "$requests" | jq '[.[] | select(.state == "succeeded" and .detail == "v1")] | length')
expect_eq "the failed webhook delivery is attempted three times" 3 "$count"

# A check recovers while the only alert channel still refuses delivery.
start_agent || { fail "restart the agent for the incident test" "agent unavailable"; finish; }
incident_probe_state() {
  env_cmd "$peer" "$ENVN" checks --json | jq -e --arg state "$1" '.[] | select(.name == "probe:incident" and .state == $state)'
}
wait_for "incident probe is healthy" incident_probe_state ok ||
  { fail "the incident probe starts healthy" "healthy state not observed"; finish; }
stop_proc "$RUN/tg.pid" "$TG_BIN"
count=$(wait_posts check 1 30 probe:incident) || { fail "list failed incident alerts" "listing failed"; finish; }
expect_eq "the failing check tries the webhook while it returns 503" 1 "$count"
spawn "$RUN/tg.pid" "$LOG/telegram.log" "$TG_BIN" -listen "$TG_LISTEN" -token-file "$RUN/tg-token" -messages "$RUN/tg-messages.json" ||
  { fail "restart the incident probe target" "start failed"; finish; }
wait_for "incident probe recovers" incident_probe_state ok ||
  { fail "the check recovers before the webhook returns to service" "recovery not observed"; finish; }
pass "the check recovers before the webhook returns to service"
curl_local -fsS -X POST "http://$HOOK_LISTEN/_fake/reset" >/dev/null ||
  { fail "restore the fake webhook" "reset failed"; finish; }
wait_posts check 1 45 probe:incident >/dev/null ||
  { fail "list delivered incident alerts" "listing failed"; finish; }
finish_senders || { fail "the agent drains the recovery alert" "shutdown failed"; finish; }
requests=$(posts check probe:incident) || { fail "read incident alerts" "listing failed"; finish; }
summaries=$(printf '%s' "$requests" | jq -c --arg text "✅ $peer/$ENVN probe:incident was critical from " \
  '[.[] | .text | select(startswith($text) and test("was critical from [0-9T:Z-]+ to [0-9T:Z-]+$"))]')
count=$(printf '%s' "$summaries" | jq 'length')
expect_eq "the recovered check delivers one incident summary" 1 "$count"
printf '%s\n' "$summaries" | jq -r '.[]'

# A recovery that the only channel refused goes out before the alert of a newer failure of the same check.
start_incident_target() {
  spawn "$RUN/tg.pid" "$LOG/telegram.log" "$TG_BIN" -listen "$TG_LISTEN" -token-file "$RUN/tg-token" -messages "$RUN/tg-messages.json" &&
    wait_for "faketelegram" curl_local -f -o /dev/null "http://$TG_LISTEN/_fake/messages"
}
incident_states() { posts check probe:incident | jq -r 'map(.state) | join(" ")'; }
hook_reset || { fail "clear the fake webhook" "reset failed"; finish; }
start_agent || { fail "restart the agent for the refused recovery" "agent unavailable"; finish; }
wait_for "incident probe is healthy" incident_probe_state ok ||
  { fail "the incident probe starts healthy again" "healthy state not observed"; finish; }
stop_proc "$RUN/tg.pid" "$TG_BIN"
wait_posts check 1 30 probe:incident >/dev/null || { fail "list the delivered failure" "listing failed"; finish; }
expect_eq "the accepting webhook gets one critical alert" critical "$(incident_states)"
curl_local -fsS -X POST -d '{"status":503}' "http://$HOOK_LISTEN/_fake/fail" >/dev/null ||
  { fail "make the fake webhook refuse the recovery" "control request failed"; finish; }
start_incident_target || { fail "restart the incident probe target" "start failed"; finish; }
wait_for "incident probe recovers" incident_probe_state ok ||
  { fail "the check recovers while the webhook refuses" "recovery not observed"; finish; }
wait_posts check 2 30 probe:incident >/dev/null || { fail "list the refused recovery" "listing failed"; finish; }
expect_eq "the webhook is asked to take the recovery it refuses" "critical ok" "$(incident_states)"
recovered_since=$(posts check probe:incident | jq -r '.[1].since')
stop_proc "$RUN/tg.pid" "$TG_BIN"
wait_for "incident probe fails again" incident_probe_state critical ||
  { fail "the check fails again before the recovery is delivered" "failure not observed"; finish; }
hook_reset || { fail "restore the fake webhook" "reset failed"; finish; }
wait_posts check 2 60 probe:incident >/dev/null || { fail "list the retried alerts" "listing failed"; finish; }
finish_senders || { fail "the agent drains the retried alerts" "shutdown failed"; finish; }
requests=$(posts check probe:incident) || { fail "read the retried alerts" "listing failed"; finish; }
expect_eq "the refused recovery goes out before the new failure, each once" "ok critical" "$(incident_states)"
expect_eq "the first retried alert is the recovery" "✅ $peer/$ENVN probe:incident recovered" "$(printf '%s' "$requests" | jq -r '.[0].text')"
expect_eq "the recovery gives the time the check recovered" "$recovered_since" "$(printf '%s' "$requests" | jq -r '.[0].since')"
case $(printf '%s' "$requests" | jq -r '.[1].text') in
  "🔴 $peer/$ENVN probe:incident: "*) pass "the second retried alert is the new failure" ;;
  *) fail "the second retried alert is the new failure" "got $(printf '%s' "$requests" | jq -r '.[1].text')" ;;
esac
start_incident_target || fail "the incident probe target restarts" "it did not answer"

finish
