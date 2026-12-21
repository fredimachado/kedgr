#!/bin/bash
# Accepting public bindings is shared by hosted environments and replaces the previous inventory.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077
scenario_started=$SECONDS
marker_owner="$FIXTURE_ID.$(openssl rand -hex 8)"
marker_name="$PROJECT-$ENVN-accept-a"
marker_b="$PROJECT-$ENVN-accept-b"
peer="$PROJECT-two"
hook_path="/public-ports-accept/$PROJECT/$ENVN"
marker_names='def names($line): startswith($line) or contains(": "+$line) or contains(", "+$line);'
declare -A marker_ids=()

cleanup() {
  local name evidence id label failed=0
  stop_agent || failed=1
  for name in "$marker_name" "$marker_b"; do
    evidence=$(d inspect --format '{{.Id}} {{index .Config.Labels "kedgr.e2e.fixture"}}' "$name" 2>/dev/null) || continue
    read -r id label <<< "$evidence"
    [ "$label" = "$marker_owner" ] || continue
    d rm -f "$id" >/dev/null || failed=1
  done
  return "$failed"
}
trap 'cleanup || { echo "could not clean owned acceptance markers" >&2; exit 1; }' EXIT
die() { fail "public ports acceptance fixture" "$*"; finish; }
# Both projects have ENVN; keep adm's original project explicit.
adm() { local command=$1; shift; env_cmd "$PROJECT" "$ENVN" "$command" "$@"; }

free_port() {
  local candidate hex
  # Put the initial warning ahead of ordinary container publications; quiet ports have named rendering.
  for candidate in $(seq 1 1023); do
    case $candidate in 22|80|443) continue ;; esac
    [ "$candidate" != "${1:-}" ] || continue
    hex=$(printf '%04X' "$candidate") || return 1
    if ! awk -v p="$hex" '$4 == "0A" { split($2,a,":"); if (a[2]==p) found=1 } END { exit !found }' /proc/net/tcp /proc/net/tcp6; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

start_marker() { # NAME PORT
  local name=$1 port=$2 existing id evidence
  existing=$(d ps -aq --no-trunc --filter "name=^/${name}\$") || return 1
  [ -z "$existing" ] || { echo "marker name already exists: $name" >&2; return 1; }
  id=$(d run -d --name "$name" --label "kedgr.e2e.fixture=$marker_owner" -p "0.0.0.0:$port:80" "$REG/e2e/web@$WEB_V1_DIGEST") || return 1
  [[ $id =~ ^[a-f0-9]{64}$ ]] || return 1
  marker_ids[$name]=$id
  evidence=$(d inspect --format '{{.Id}} {{index .Config.Labels "kedgr.e2e.fixture"}}' "$id") || return 1
  [ "$evidence" = "$id $marker_owner" ] || return 1
}

remove_marker() { # NAME
  local name=$1 id=${marker_ids[$1]:-} listing evidence
  [ -n "$id" ] || return 1
  listing=$(d ps -aq --no-trunc --filter "name=^/${name}\$") || return 1
  [ "$listing" = "$id" ] || return 1
  evidence=$(d inspect --format '{{.Id}} {{index .Config.Labels "kedgr.e2e.fixture"}}' "$id") || return 1
  [ "$evidence" = "$id $marker_owner" ] || return 1
  d rm -f "$id" >/dev/null || return 1
  listing=$(d ps -aq --no-trunc) || return 1
  if grep -Fxq -- "$id" <<< "$listing"; then return 1; fi
}

public_row() {
  local rows
  rows=$(adm checks --cluster --json) || return 1
  jq -ec '[.[] | select(.name=="public_ports")] | select(length==1) | .[0]' <<< "$rows"
}

persisted_public_ports() {
  python3 - "$RUN/cluster/state/state.db" <<'PY'
import json, pathlib, sqlite3, sys

with sqlite3.connect(pathlib.Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True) as db:
    db.execute("BEGIN")
    rows = db.execute("SELECT state, delivered_keys FROM checks WHERE environment=? AND name=?",
                      ("cluster", "public_ports")).fetchall()
    accepted = [row[0] for row in db.execute("SELECT exposure FROM accepted_public_ports ORDER BY exposure")]
if len(rows) != 1:
    sys.exit("expected exactly one persisted public_ports check")
state, raw = rows[0]
keys = json.loads(raw)
if not isinstance(keys, list) or not all(isinstance(key, str) and key for key in keys) or len(set(keys)) != len(keys):
    sys.exit("invalid persisted delivered keys")
print(json.dumps(dict(state=state, accepted_keys=accepted, delivered_keys=keys)))
PY
}

persisted_matches() { # ROW A_MODE B_MODE
  jq -e --arg a "0.0.0.0:$port_a" --arg b "0.0.0.0:$port_b" --arg am "$2" --arg bm "$3" '
    def matches($key;$mode):
      if $mode=="accepted" then (.accepted_keys|index($key)!=null) and (.delivered_keys|index($key)==null)
      elif $mode=="unaccepted" then (.accepted_keys|index($key)==null) and (.delivered_keys|index($key)!=null)
      else (.delivered_keys|index($key)==null) end;
    matches($a;$am) and matches($b;$bm) and
    (if $am=="unaccepted" or $bm=="unaccepted" then .state=="warning" else true end)' <<< "$1" >/dev/null
}

view_matches() { # ROW A_MODE B_MODE [ALLOW_TRUNCATION]
  jq -e --arg a "$line_a" --arg b "$line_b" --arg am "$2" --arg bm "$3" --argjson stored "${4:-false}" '
    def entries:
      .detail | if startswith("listening on a public address: ") then
        ltrimstr("listening on a public address: ") | split(". A listening port")[0] | split(", ")
      else [] end;
    def matches($line;$mode;$cut;$acceptedAt):
      if $mode=="accepted" then (index($line+" (accepted)")!=null or $cut) and index($line)==null
      elif $mode=="unaccepted" then
        (if index($line)!=null then $acceptedAt==null or index($line)<$acceptedAt
         else $cut and $acceptedAt==null end) and index($line+" (accepted)")==null
      else index($line)==null and index($line+" (accepted)")==null end;
    ($stored and (.detail|endswith("..."))) as $cut |
    entries as $entries |
    # A visible accepted entry proves all warning entries fit before truncation.
    ([range(0; $entries|length) | select($entries[.]|contains(" (accepted)"))][0]) as $acceptedAt |
    ($entries | matches($a;$am;$cut;$acceptedAt) and matches($b;$bm;$cut;$acceptedAt))' <<< "$1" >/dev/null
}

check_views() { # PHASE A_MODE B_MODE
  local phase=$1 am=$2 bm=$3 project rows row diagnosis doctor persisted persisted_state
  persisted=$(persisted_public_ports) || return 1
  printf '%s\n' "$persisted" > "$LOG/118-$phase-persisted.json" || return 1
  persisted_matches "$persisted" "$am" "$bm" || return 1
  persisted_state=$(jq -er '.state' <<< "$persisted") || return 1
  for project in "$PROJECT" "$peer"; do
    rows=$(env_cmd "$project" "$ENVN" checks --cluster --json) || return 1
    row=$(jq -ec '[.[]|select(.name=="public_ports")]|select(length==1)|.[0]' <<< "$rows") || return 1
    printf '%s\n' "$row" > "$LOG/118-$phase-$project-checks.json" || return 1
    # Persisted bindings and the full live doctor establish identity; detail is only a bounded display.
    view_matches "$row" "$am" "$bm" true || return 1
    jq -e --arg state "$persisted_state" '.state==$state' <<< "$row" >/dev/null || return 1
    if [ "$am" = unaccepted ] || [ "$bm" = unaccepted ]; then
      jq -e '.state=="warning"' <<< "$row" >/dev/null || return 1
    fi
    diagnosis=$(env_cmd "$project" "$ENVN" doctor --json 2>"$LOG/118-$phase-$project-doctor.stderr") || return 1
    doctor=$(jq -ec '[.checks[]|select(.name=="public_ports")]|select(length==1)|.[0]' <<< "$diagnosis") || return 1
    printf '%s\n' "$doctor" > "$LOG/118-$phase-$project-doctor.json" || return 1
    jq -e '.critical==false' <<< "$doctor" >/dev/null || return 1
    if [ "$am" = unaccepted ] || [ "$bm" = unaccepted ]; then
      jq -e '.ok==false' <<< "$doctor" >/dev/null || return 1
    fi
    view_matches "$doctor" "$am" "$bm" || return 1
  done
}

show_views() { # PHASE
  local project
  for project in "$PROJECT" "$peer"; do
    printf '  %s %s checks: ' "$1" "$project"
    cat "$LOG/118-$1-$project-checks.json" || return 1
    if jq -e '.detail|endswith("...")' "$LOG/118-$1-$project-checks.json" >/dev/null; then
      printf '  stored detail truncated; persisted bindings and the full doctor verify this run\n'
    fi
    printf '  %s %s doctor: ' "$1" "$project"
    cat "$LOG/118-$1-$project-doctor.json" || return 1
  done
}

telegram_warnings() {
  local messages
  messages=$(curl_local --fail --max-time 30 "http://$TG_LISTEN/_fake/messages") || return 1
  jq -e 'type=="array"' <<< "$messages" >/dev/null || return 1
  jq -er --arg line "$1" "$marker_names"'[.[] | select(.chat_id=="118" and (.text|contains("public_ports") and names($line) and (names($line+" (accepted)")|not)))] | length' <<< "$messages"
}

webhook_warnings() {
  local requests
  requests=$(curl_local --fail --max-time 30 "http://$HOOK_LISTEN/_fake/requests") || return 1
  jq -e 'type=="array"' <<< "$requests" >/dev/null || return 1
  jq -er --arg path "$hook_path" --arg line "$1" "$marker_names"'[.[] | select(.method=="POST" and .path==$path) | .body | fromjson |
    select(.name=="public_ports" and .state=="warning" and (.text|names($line) and (names($line+" (accepted)")|not)))] | length' <<< "$requests"
}

warning_delivered() {
  local tg hook
  tg=$(telegram_warnings "$line_a") || return 1
  hook=$(webhook_warnings "$line_a") || return 1
  [ "$tg" -ge 1 ] && [ "$hook" -ge 1 ] || return 1
  "$CLUSTER_BIN" notified "$RUN/cluster/state/state.db" public_ports warning
}

add_environment "$peer" "$ENVN" || die "cannot add the second hosted environment"
for project in "$PROJECT" "$peer"; do
  info=$(env_cmd "$project" "$ENVN" agent-info --json) || die "cannot read $project agent identity"
  jq -e --arg p "$project" --arg e "$ENVN" '.project==$p and .environment==$e' <<< "$info" >/dev/null || die "wrong hosted environment answered"
done
pass "both hosted environments answer on the selected agent"

port_a=$(free_port) || die "no low free port for A"
[ -n "$port_a" ] || die "empty port for A"
port_b=$(free_port "$port_a") || die "no low free port for B"
[ -n "$port_b" ] || die "empty port for B"
line_a="$port_a on 0.0.0.0 (published by container $marker_name from image $REG/e2e/web)"
line_b="$port_b on 0.0.0.0 (published by container $marker_b from image $REG/e2e/web)"
diagnosis=$(adm doctor --json 2>"$LOG/118-fixture-doctor.stderr") || die "cannot inspect the initial detail budget"
printf '%s\n' "$diagnosis" > "$LOG/118-fixture-doctor.json" || die "cannot save the initial inventory"
python3 - "$LOG/118-fixture-doctor.json" "$port_a" "$line_a" <<'PY' || die "initial warning detail lacks marker space; this is a fixture limit, not an acceptance failure"
import json, sys

with open(sys.argv[1]) as source:
    checks = [check for check in json.load(source)["checks"] if check["name"] == "public_ports"]
if len(checks) != 1 or "Not checked:" in checks[0]["detail"]:
    sys.exit("cannot establish the initial public-port inventory")
detail = checks[0]["detail"]
prefix = "listening on a public address: "
entries = detail[len(prefix):].split(". A listening port")[0].split(", ") if detail.startswith(prefix) else []
lower = [line for line in entries if int(line.split()[0]) < int(sys.argv[2])
         and int(line.split()[0]) not in (22, 80, 443) and not line.endswith(" (accepted)")]
size = len((prefix + ", ".join(lower + [sys.argv[3]])).encode())
if size > 509:
    sys.exit(f"initial marker would need {size} detail bytes before the producer's truncation marker")
print(f"  initial marker uses {size} of 509 available detail bytes")
PY
stop_agent || die "cannot stop the agent before preparing markers"
(umask 077; jq '.cluster.alerts={reminder:"0s",telegram:{bot_token_secret:"ACCEPT_TG",chat_id:"118"},webhook:{url_secret:"ACCEPT_HOOK"}}' "$RUN/agent.json" > "$RUN/agent.json.new") &&
  mv -f "$RUN/agent.json.new" "$RUN/agent.json" || die "cannot configure fixture alert destinations"
fixture_token=$(cat "$RUN/tg-token") || die "cannot read the fixture Telegram token"
printf '%s' "$fixture_token" | "$CLUSTER_BIN" secret "$RUN/agent.json" ACCEPT_TG || die "cannot store the fixture Telegram token"
unset fixture_token
printf 'http://%s%s' "$HOOK_LISTEN" "$hook_path" | "$CLUSTER_BIN" secret "$RUN/agent.json" ACCEPT_HOOK || die "cannot store the fixture webhook"
start_marker "$marker_name" "$port_a" || die "cannot start owned marker A"
start_agent || die "cannot start the agent with A"
wait_for "A warning in both doctors and stored checks" check_views before unaccepted absent || die "A warning missing"
show_views before || die "cannot read captured initial views"
jq -e --arg line "$line_a" --arg binding "$port_a on 0.0.0.0 " '
  .detail | ltrimstr("listening on a public address: ") | split(". A listening port")[0] | split(", ") |
  [.[] | select(startswith($binding))] == [$line]
' "$LOG/118-before-$PROJECT-doctor.json" >/dev/null || die "initial live doctor must name A exactly once with its container and image repository"
wait_for "A warning delivered to both fixture channels" warning_delivered || die "A warning not delivered"
a_tg_before=$(telegram_warnings "$line_a") || die "cannot count A's Telegram warnings"
a_hook_before=$(webhook_warnings "$line_a") || die "cannot count A's webhook warnings"
row=$(public_row) || die "cannot read the selected server row"
server=$(jq -er '.server|strings|select(length>0)' <<< "$row") || die "empty server identity"
pass "marker A warns in both environments and reaches both alert channels"

out=$(adm checks accept public_ports) || die "accepting A failed"
printf '%s\n' "$out"
grep -Fxq -- "accepted public ports on server $server:" <<< "$out" || die "accept output names the wrong server"
grep -Fxq -- "  $line_a" <<< "$out" || die "accept output omits A's publication annotation"
wait_for "A accepted through both environments" check_views accepted accepted absent || die "A was not marked accepted"
show_views accepted || die "cannot read accepted views"
stop_agent || die "cannot drain the monitor after accepting A"
a_tg_after=$(telegram_warnings "$line_a") || die "cannot count post-accept Telegram warnings"
a_hook_after=$(webhook_warnings "$line_a") || die "cannot count post-accept webhook warnings"
expect_eq "accepting A sends no new Telegram warning for A" "$a_tg_before" "$a_tg_after"
expect_eq "accepting A sends no new webhook warning for A" "$a_hook_before" "$a_hook_after"
start_agent || die "cannot restart after accepting A"
wait_for "A acceptance survives restart" check_views restarted accepted absent || die "A acceptance was lost on restart"
pass "A remains accepted across restart in both hosted environments"

stop_agent || die "cannot stop before introducing B"
start_marker "$marker_b" "$port_b" || die "cannot start owned marker B"
start_agent || die "cannot start with B"
wait_for "B warns before accepted A" check_views with-b accepted unaccepted || die "B was hidden by acceptance"
show_views with-b || die "cannot read B's views"
pass "new marker B warns before accepted A in both environments"
out=$(env_cmd "$peer" "$ENVN" checks accept public_ports) || die "second hosted admin could not accept A and B"
printf '%s\n' "$out"
grep -Fxq -- "  $line_a" <<< "$out" || die "second acceptance omits A"
grep -Fxq -- "  $line_b" <<< "$out" || die "second acceptance omits B"
wait_for "A and B accepted" check_views both accepted accepted || die "A and B were not accepted together"
pass "the second hosted administrator accepts both current markers"

stop_agent || die "cannot stop before removing A"
a_before=${marker_ids[$marker_name]:-}
[ -n "$a_before" ] || die "missing original A container ID"
remove_marker "$marker_name" || die "cannot remove owned A or prove its exact absence"
start_agent || die "cannot start without A"
wait_for "A is absent and B remains accepted" check_views without-a absent accepted || die "removed A remains in fresh views"
replacement=$(adm checks accept public_ports --json) || die "cannot replace acceptance after removing A"
jq -e --arg a "$line_a" --arg b "$line_b" '.accepted|index($a)==null and index($b)!=null' <<< "$replacement" >/dev/null || die "replacement retained A or omitted B"
stop_agent || die "cannot stop before restoring A"
start_marker "$marker_name" "$port_a" || die "cannot restore owned A on its original port"
a_after=${marker_ids[$marker_name]:-}
[ -n "$a_after" ] && [ "$a_before" != "$a_after" ] || die "restored A is not a distinct container"
start_agent || die "cannot start with restored A"
wait_for "restored A warns before accepted B" check_views restored unaccepted accepted || die "replacement failed to forget A"
show_views restored || die "cannot read restored A's views"
pass "replacement forgets removed A; restored A warns before accepted B"
printf '%s\n' "$((SECONDS - scenario_started))" > "$LOG/118-duration-seconds" || die "cannot record scenario duration"
finish
