#!/bin/bash
# 110-replica-uptime checks per-container uptime, health and restarts across the agent API, CLI (ps, describe, stats)
# and TUI (Apps tab and Server tab) for both Swarm and Compose replicas.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

ns() { date -u -d "$1" +%s%N; }

# Manifest: image app web (Swarm, 1 replica initially) and Compose app side (2 replicas under one role looper).
{
  base_manifest
  cat <<YML
  side:
    kind: compose
    file: compose.yml
YML
} | awk -v net="$NETWORK" '
  /^project:/ { print; print "network: " net; next }
  { print }
' | write_manifest

cat > "$MAN/compose.yml" <<YML
services:
  looper:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    restart: always
    deploy:
      replicas: 2
    entrypoint: ["sh", "-c", "touch /tmp/ok; trap 'exit 3' TERM; tail -f /dev/null & wait"]
    healthcheck:
      test: ["CMD", "test", "-f", "/tmp/ok"]
      interval: 2s
      timeout: 2s
      start_period: 1s
      retries: 2
YML

# 1. started_at moves forward after kedgr restart (Swarm).
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy web v1" 0 "$code" "$out"

obs_web_base=
web_baseline() {
  local raw
  raw=$(adm ps --all --json 2>/dev/null) || return 1
  jq -e '
    [.[] | select(.app_key == "web") | .roles[].replicas[]] as $r |
    ($r | length == 1) and
    ($r[0].container_id | type == "string" and length > 0) and
    ($r[0].started_at | type == "string" and length > 0)
  ' <<<"$raw" >/dev/null || return 1
  obs_web_base=$raw
}
if wait_for "web v1 baseline replica" web_baseline; then
  pass "web v1 reports one replica with container_id and started_at"
else
  fail "web v1 reports one replica with container_id and started_at" "$(adm ps --all --json 2>&1)"
  finish
fi
web_before_id=$(jq -er '.[] | select(.app_key == "web") | .roles[].replicas[0].container_id' <<<"$obs_web_base")
web_before_start=$(jq -er '.[] | select(.app_key == "web") | .roles[].replicas[0].started_at' <<<"$obs_web_base")
web_before_ns=$(ns "$web_before_start")

out=$(adm restart web 2>&1); code=$?
expect_code "restart web" 0 "$code" "$out"

obs_web_after=
web_restarted() {
  local raw ts tns
  raw=$(adm ps --all --json 2>/dev/null) || return 1
  ts=$(jq -er --arg old "$web_before_id" '
    [.[] | select(.app_key == "web") | .roles[].replicas[]] as $r |
    select(($r | length == 1) and ($r[0].container_id | type == "string" and length > 0) and ($r[0].container_id != $old)) |
    $r[0].started_at | select(type == "string" and length > 0)
  ' <<<"$raw") || return 1
  tns=$(ns "$ts" 2>/dev/null) || return 1
  [ "$tns" -gt "$web_before_ns" ] || return 1
  obs_web_after=$raw
}
if wait_for "web restart settles with later started_at" web_restarted || wait_for "web restart settles with later started_at" web_restarted; then
  web_after_id=$(jq -er '.[] | select(.app_key == "web") | .roles[].replicas[0].container_id' <<<"$obs_web_after")
  web_after_start=$(jq -er '.[] | select(.app_key == "web") | .roles[].replicas[0].started_at' <<<"$obs_web_after")
  web_after_ns=$(ns "$web_after_start")
  if [ "$web_after_id" != "$web_before_id" ] && [ "$web_after_ns" -gt "$web_before_ns" ]; then
    pass "web restart moves started_at forward on a new container"
  else
    fail "web restart moves started_at forward on a new container" "before=$web_before_id/$web_before_start after=$web_after_id/$web_after_start"
  fi
else
  fail "web restart moves started_at forward on a new container" "$(adm ps --all --json 2>&1)"
fi

# 2. Two Swarm replicas, each with its own start, and describe shows uptime for both.
out=$(adm scale web --replicas 2 2>&1); code=$?
expect_code "scale web to 2 replicas" 0 "$code" "$out"

obs_web_two=
web_two_healthy() {
  local raw
  raw=$(adm ps --all --json 2>/dev/null) || return 1
  jq -e '
    [.[] | select(.app_key == "web") | .roles[].replicas[]] as $r |
    ($r | length == 2) and
    ($r | all(
      .health == "healthy" and
      (.container_id | type == "string" and length > 0) and
      (.started_at | type == "string" and length > 0)
    )) and
    ($r[0].container_id != $r[1].container_id)
  ' <<<"$raw" >/dev/null || return 1
  obs_web_two=$raw
}
if wait_for "two healthy web replicas with distinct starts" web_two_healthy || wait_for "two healthy web replicas with distinct starts" web_two_healthy; then
  pass "web runs two healthy replicas with distinct container IDs and starts"
else
  fail "web runs two healthy replicas with distinct container IDs and starts" "$(adm ps --all --json 2>&1)"
  finish
fi
mapfile -t web_ids < <(jq -r '.[] | select(.app_key == "web") | .roles[].replicas[].container_id' <<<"$obs_web_two" | sort)
web_id1=${web_ids[0]}
web_id2=${web_ids[1]}

out=$(adm describe web 2>&1); code=$?
expect_code "describe web succeeds" 0 "$code" "$out"
uptime_lines=$(grep -Ec '^[[:space:]]*uptime: [0-9]+[smhd]$' <<<"$out" || true)
expect_eq "describe web prints two replica uptime lines" "2" "$uptime_lines"

# 3. Baseline of the Compose service: two containers, count 0.
out=$(adm deploy side --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy side" 0 "$code" "$out"

obs_side_base=
side_baseline() {
  local raw
  raw=$(adm ps --all --json 2>/dev/null) || return 1
  jq -e '
    [.[] | select(.app_key == "side")] as $apps |
    ($apps | length == 1) and
    ($apps[0].roles | length == 1) and
    ($apps[0].roles[0].name == "looper") and
    ($apps[0].roles[0].replicas | length == 2) and
    ($apps[0].roles[0].replicas | all(
      (.container_id | type == "string" and length > 0) and
      .health == "healthy" and
      .restart_count == 0 and
      (.started_at | type == "string" and length > 0)
    )) and
    ($apps[0].roles[0].replicas[0].container_id != $apps[0].roles[0].replicas[1].container_id)
  ' <<<"$raw" >/dev/null || return 1
  obs_side_base=$raw
}
if wait_for "side baseline (two healthy looper replicas, count 0)" side_baseline || wait_for "side baseline (two healthy looper replicas, count 0)" side_baseline; then
  pass "side deploys two healthy looper replicas with restart_count 0"
else
  fail "side deploys two healthy looper replicas with restart_count 0" "$(adm ps --all --json 2>&1)"
  finish
fi
mapfile -t side_ids < <(jq -r '.[] | select(.app_key == "side") | .roles[0].replicas[].container_id' <<<"$obs_side_base" | sort)
A=${side_ids[0]}
B=${side_ids[1]}
A_start=$(jq -er --arg id "$A" '.[] | select(.app_key == "side") | .roles[0].replicas[] | select(.container_id == $id) | .started_at' <<<"$obs_side_base")
B_start=$(jq -er --arg id "$B" '.[] | select(.app_key == "side") | .roles[0].replicas[] | select(.container_id == $id) | .started_at' <<<"$obs_side_base")
A_ns=$(ns "$A_start")

# 4. A Compose container's restart count and start (the measured restart).
out=$(d exec "$A" kill -TERM 1 2>&1); code=$?
expect_code "signal PID 1 in Compose container A" 0 "$code" "$out"

docker_restarted() {
  [ "$(d inspect --format '{{.RestartCount}} {{.State.Running}} {{.State.Restarting}}' "$1")" = "1 true false" ]
}
if wait_for "Docker restarted container A" docker_restarted "$A"; then
  pass "Docker restarted container A with RestartCount 1"
else
  fail "Docker restarted container A with RestartCount 1" "$(d inspect --format '{{json .State}} RestartCount={{.RestartCount}}' "$A" 2>&1)"
  finish
fi

obs_side_restarted=
side_restarted() {
  local raw ts tns
  raw=$(adm ps --all --json 2>/dev/null) || return 1
  ts=$(jq -er --arg id "$A" '
    .[] | select(.app_key == "side") | .roles[0].replicas[] |
    select(.container_id == $id and .restart_count == 1) |
    .started_at | select(type == "string" and length > 0)
  ' <<<"$raw") || return 1
  tns=$(ns "$ts" 2>/dev/null) || return 1
  [ "$tns" -gt "$A_ns" ] || return 1
  obs_side_restarted=$raw
}
if wait_for "agent reports container A restarted with later started_at" side_restarted || wait_for "agent reports container A restarted with later started_at" side_restarted; then
  pass "agent reports container A with restart_count 1 and later started_at"
  B_after_rc=$(jq -er --arg id "$B" '.[] | select(.app_key == "side") | .roles[0].replicas[] | select(.container_id == $id) | .restart_count' <<<"$obs_side_restarted")
  B_after_start=$(jq -er --arg id "$B" '.[] | select(.app_key == "side") | .roles[0].replicas[] | select(.container_id == $id) | .started_at' <<<"$obs_side_restarted")
  expect_eq "container B keeps restart_count 0" "0" "$B_after_rc"
  expect_eq "container B keeps its baseline started_at" "$B_start" "$B_after_start"
else
  fail "agent reports container A with restart_count 1 and later started_at" "$(adm ps --all --json 2>&1)"
  finish
fi

# 5. Different health in two replicas of one service.
out=$(d exec "$B" rm /tmp/ok 2>&1); code=$?
expect_code "remove health marker in container B" 0 "$code" "$out"

obs_side_split=
side_split() {
  local raw
  raw=$(adm ps --all --json 2>/dev/null) || return 1
  jq -e --arg a "$A" --arg b "$B" '
    [.[] | select(.app_key == "side") | .roles[] | select(.name == "looper") | .replicas[]] as $r |
    ([$r[].container_id] | sort == [$a, $b]) and
    ($r | any(.container_id == $a and .health == "healthy" and .restart_count == 1)) and
    ($r | any(.container_id == $b and .health == "unhealthy" and .restart_count == 0))
  ' <<<"$raw" >/dev/null || return 1
  obs_side_split=$raw
}
if wait_for "looper settles with A healthy (1 restart) and B unhealthy (0 restarts)" side_split || wait_for "looper settles with A healthy (1 restart) and B unhealthy (0 restarts)" side_split; then
  pass "looper keeps exact IDs A (healthy, 1 restart) and B (unhealthy, 0 restarts)"
else
  fail "looper keeps exact IDs A (healthy, 1 restart) and B (unhealthy, 0 restarts)" "$(adm ps --all --json 2>&1)"
  finish
fi

# 6. kedgr stats shows per-container uptime, health and restarts in text and leaves JSON unchanged.
stats_block_matches() {
  awk -v id="$1" -v want_restarts="$2" -v want_health="$3" -v need_uptime="$4" '
    BEGIN { RS = "" }
    {
      n = split($0, lines, "\n")
      has_id = 0; has_r = 0; has_h = 0; has_u = 0
      for (i = 1; i <= n; i++) {
        if (lines[i] == "  id: " id) has_id = 1
        if (lines[i] == "  restarts: " want_restarts) has_r = 1
        if (lines[i] == "  health: " want_health) has_h = 1
        if (lines[i] ~ /^  uptime: [0-9]+[smhd]$/) has_u = 1
      }
      if (has_id && has_r && has_h && (!need_uptime || has_u)) {
        found = 1
        exit 0
      }
    }
    END { exit !found }
  '
}

obs_stats_out=
obs_stats_err=
stats_out_file="$LOG/stats-110.out"
stats_err_file="$LOG/stats-110.err"
stats_split() {
  local raw
  adm stats >"$stats_out_file" 2>"$stats_err_file" || return 1
  raw=$(cat "$stats_out_file")
  stats_block_matches "$A" "1" "healthy" 0 <<<"$raw" || return 1
  stats_block_matches "$B" "0" "unhealthy" 0 <<<"$raw" || return 1
  if ! stats_block_matches "$web_id1" "-" "healthy" 0 <<<"$raw" && ! stats_block_matches "$web_id2" "-" "healthy" 0 <<<"$raw"; then
    return 1
  fi
  obs_stats_out=$raw
  obs_stats_err=$(cat "$stats_err_file")
}
if wait_for "stats reports split Compose containers and web" stats_split || wait_for "stats reports split Compose containers and web" stats_split || wait_for "stats reports split Compose containers and web" stats_split; then
  if stats_block_matches "$A" "1" "healthy" 1 <<<"$obs_stats_out"; then
    pass "stats shows container A healthy with 1 restart and uptime"
  else
    fail "stats shows container A healthy with 1 restart and uptime" "$obs_stats_out"
  fi
  if stats_block_matches "$B" "0" "unhealthy" 1 <<<"$obs_stats_out"; then
    pass "stats shows container B unhealthy with 0 restarts and uptime"
  else
    fail "stats shows container B unhealthy with 0 restarts and uptime" "$obs_stats_out"
  fi
  if stats_block_matches "$web_id1" "-" "healthy" 1 <<<"$obs_stats_out" || stats_block_matches "$web_id2" "-" "healthy" 1 <<<"$obs_stats_out"; then
    pass "stats shows a Swarm web container healthy with restarts -"
  else
    fail "stats shows a Swarm web container healthy with restarts -" "$obs_stats_out"
  fi
  expect_eq "stats stderr is empty" "" "$obs_stats_err"
else
  fail "stats reports split Compose containers and web" "$(adm stats 2>&1)"
fi

stats_json=$(adm stats --json 2>&1); code=$?
expect_code "stats --json succeeds" 0 "$code" "$stats_json"
if jq -e '.containers | all((has("uptime") or has("restarts")) | not)' <<<"$stats_json" >/dev/null; then
  pass "stats --json carries neither uptime nor restarts"
else
  fail "stats --json carries neither uptime nor restarts" "$stats_json"
fi

# 7. The TUI, driven by tuidriver against the same agent.
# Size the terminal from the observed container count plus headroom so other
# runs sharing the Docker daemon cannot push our rows out of the viewport.
# Take three snapshots per tab, each after toggling full help (?) and waiting
# for G/end on the bottom line to appear and disappear, and pass a tab only
# when one complete snapshot satisfies all of its exact counts together.
n_containers=$(jq -r '.containers | length' <<<"$stats_json")
tui_rows=$(( n_containers + 50 ))
if [ "$tui_rows" -lt 60 ]; then tui_rows=60; fi
if [ "$tui_rows" -gt 900 ]; then tui_rows=900; fi
tui_dir="$LOG/tui-replica-uptime"
rm -rf "$tui_dir"
mkdir -p "$tui_dir"
cat > "$tui_dir/script.json" <<'JSON'
[
  {"wait_text": "Apps ·", "timeout": "20s"},
  {"wait_text": "1/2 unhealthy", "timeout": "20s"},
  {"wait_text": "2/2 healthy", "timeout": "20s"},
  {"keys": ["?"]},
  {"wait_text": "G/end", "timeout": "20s"},
  {"keys": ["?"]},
  {"wait_gone": "G/end", "timeout": "20s"},
  {"snapshot": "apps-1"},
  {"keys": ["?"]},
  {"wait_text": "G/end", "timeout": "20s"},
  {"keys": ["?"]},
  {"wait_gone": "G/end", "timeout": "20s"},
  {"snapshot": "apps-2"},
  {"keys": ["?"]},
  {"wait_text": "G/end", "timeout": "20s"},
  {"keys": ["?"]},
  {"wait_gone": "G/end", "timeout": "20s"},
  {"snapshot": "apps-3"},
  {"keys": ["3"]},
  {"wait_text": "Restarts", "timeout": "20s"},
  {"wait_text": "✖ unhealthy", "timeout": "40s"},
  {"keys": ["?"]},
  {"wait_text": "G/end", "timeout": "20s"},
  {"keys": ["?"]},
  {"wait_gone": "G/end", "timeout": "20s"},
  {"snapshot": "server-1"},
  {"keys": ["?"]},
  {"wait_text": "G/end", "timeout": "20s"},
  {"keys": ["?"]},
  {"wait_gone": "G/end", "timeout": "20s"},
  {"snapshot": "server-2"},
  {"keys": ["?"]},
  {"wait_text": "G/end", "timeout": "20s"},
  {"keys": ["?"]},
  {"wait_gone": "G/end", "timeout": "20s"},
  {"snapshot": "server-3"},
  {"keys": ["q"]},
  {"expect_exit": 0}
]
JSON
out=$("$TUI_BIN" --command "\"$BIN\" ui -e \"$ENVN\" --project \"$PROJECT\" --config \"$RUN/admin.json\"" \
  --size "200x${tui_rows}" --script "$tui_dir/script.json" --out "$tui_dir/out" --timeout 90s --redact-env KEDGR_ADMIN_TOKEN 2>&1); code=$?
expect_code "TUI opens Apps and Server tabs cleanly" 0 "$code" "$out"
if [ "$code" -ne 0 ]; then finish; fi

apps_winner=
apps_diag=
for name in apps-1 apps-2 apps-3; do
  snap=$(cat "$tui_dir/out/${name}.txt" 2>/dev/null || true)
  c_apps_web=$(grep -Ec '│[[:space:]▌]+web[[:space:]].*● 2/2 healthy' <<<"$snap" || true)
  c_apps_side=$(grep -Ec '│[[:space:]▌]+side[[:space:]].*✖ 1/2 unhealthy' <<<"$snap" || true)
  apps_diag+="${name}: web=${c_apps_web} side=${c_apps_side}; "
  if [ "$c_apps_web" -eq 1 ] && [ "$c_apps_side" -eq 1 ]; then
    apps_winner=$name
    break
  fi
done
if [ -n "$apps_winner" ]; then
  pass "Apps tab shows web with ● 2/2 healthy (snapshot $apps_winner)"
  pass "Apps tab shows side with ✖ 1/2 unhealthy (snapshot $apps_winner)"
else
  fail "Apps tab shows web (● 2/2 healthy) and side (✖ 1/2 unhealthy) on one complete snapshot" "$apps_diag$(cat "$tui_dir/out/apps-3.txt" 2>/dev/null || true)"
fi

server_winner=
server_diag=
for name in server-1 server-2 server-3; do
  snap=$(cat "$tui_dir/out/${name}.txt" 2>/dev/null || true)
  c_side_ok=$(grep -Ec 'side/looper +[0-9]+[smhd] +● healthy +1 ' <<<"$snap" || true)
  c_side_bad=$(grep -Ec 'side/looper +[0-9]+[smhd] +✖ unhealthy +0 ' <<<"$snap" || true)
  c_web=$(grep -Ec 'web/main +[0-9]+[smhd] +● healthy +- ' <<<"$snap" || true)
  server_diag+="${name}: side_ok=${c_side_ok} side_bad=${c_side_bad} web=${c_web}; "
  if [ "$c_side_ok" -eq 1 ] && [ "$c_side_bad" -eq 1 ] && [ "$c_web" -eq 2 ]; then
    server_winner=$name
    break
  fi
done
if [ -n "$server_winner" ]; then
  pass "Server tab shows one healthy side/looper row with 1 restart (snapshot $server_winner)"
  pass "Server tab shows one unhealthy side/looper row with 0 restarts (snapshot $server_winner)"
  pass "Server tab shows two healthy web/main rows with restarts - (snapshot $server_winner)"
else
  fail "Server tab shows all four managed container rows on one complete snapshot" "$server_diag$(cat "$tui_dir/out/server-3.txt" 2>/dev/null || true)"
fi

finish
