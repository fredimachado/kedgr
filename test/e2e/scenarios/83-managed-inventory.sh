#!/bin/bash
# Managed inventory excludes unrelated workloads on the same Swarm host.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

owner="${FIXTURE_ID}.$(openssl rand -hex 8)"
foreign="$PROJECT-$ENVN-foreign"
similar="$PROJECT-$ENVN-web-main-extra"
foreign_project="$PROJECT-$ENVN-foreigncompose"
managed_project="$PROJECT-$ENVN-customdb"

# Labels permit cleanup even when a create succeeds but its command fails.
cleanup_inventory() {
  local status=$? failed=0 ids id
  if ids=$(d service ls -q --filter "label=kedgr.e2e.fixture=$owner"); then
    for id in $ids; do
      if ! d service rm "$id" >/dev/null; then
        echo "failed to remove fixture service $id" >&2
        failed=1
      fi
    done
  else
    echo "failed to list fixture services" >&2
    failed=1
  fi
  if ids=$(d ps -aq --filter "label=kedgr.e2e.fixture=$owner"); then
    for id in $ids; do
      if ! d rm -f "$id" >/dev/null; then
        echo "failed to remove fixture container $id" >&2
        failed=1
      fi
    done
  else
    echo "failed to list fixture containers" >&2
    failed=1
  fi
  if [ "$status" -eq 0 ] && [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup_inventory EXIT

for name in "$foreign" "$similar" "$PROJECT-$ENVN-web-main" "$PROJECT-$ENVN-web-worker"; do
  expect_absent "service fixture name is free" service "$name" || exit 1
done
for name in "$foreign_project" "$managed_project"; do
  existing=$(d ps -aq --filter "label=com.docker.compose.project=$name") || exit 1
  if [ -n "$existing" ]; then
    fail "Compose fixture project is free" "$name exists"
    exit 1
  fi
done
for name in "$managed_project-db-1" "$foreign_project-foreign-1"; do
  expect_absent "Compose fixture container name is free" container "$name" || exit 1
done
for name in "${managed_project}_default" "${foreign_project}_default"; do
  expect_absent "Compose fixture network name is free" network "$name" || exit 1
done

cat <<YML | write_manifest
project: $PROJECT
network: $NETWORK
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
          retries: 3
      worker:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          retries: 3
  db:
    kind: compose
    file: compose.yml
    project_name: $managed_project
YML
cat > "$MAN/compose.yml" <<YML
services:
  db:
    image: $REG/e2e/web@$WEB_V1_DIGEST
YML
cat > "$RUN/inventory-foreign-compose.yml" <<YML
services:
  foreign:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    network_mode: none
    labels:
      kedgr.e2e.fixture: $owner
YML

out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy two-role image" 0 "$code" "$out"
[ "$code" -eq 0 ] || exit 1
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy custom Compose project" 0 "$code" "$out"
[ "$code" -eq 0 ] || exit 1
for name in "$foreign" "$similar"; do
  out=$(d service create --name "$name" --label "kedgr.e2e.fixture=$owner" "$REG/e2e/web@$WEB_V1_DIGEST" 2>&1); code=$?
  expect_code "create unmanaged service $name" 0 "$code" "$out"
  [ "$code" -eq 0 ] || exit 1
done
out=$(DOCKER_HOST="unix://$SOCK" DOCKER_CONFIG="$E2E_ROOT/docker-config" "$COMPOSE_BIN" -p "$foreign_project" -f "$RUN/inventory-foreign-compose.yml" up -d 2>&1); code=$?
expect_code "create unmanaged Compose project" 0 "$code" "$out"
[ "$code" -eq 0 ] || exit 1

# This first inventory assertion reproduces the defect on the old client and agent.
json=$(adm ps --json 2>"$RUN/inventory-ps.err"); code=$?
expect_code "managed inventory answers" 0 "$code" "$(cat "$RUN/inventory-ps.err")"
if [ "$code" -eq 0 ] && jq -e --arg db "$managed_project" --arg foreign "$foreign" --arg similar "$similar" --arg project "$foreign_project" '
  type == "array" and
  any(.[]; .ref.kind == "image" and .ref.name == "web") and
  any(.[]; .ref.kind == "compose" and .ref.name == $db) and
  all(.[]; .ref.name != $foreign and .ref.name != $similar and .ref.name != $project)
' <<< "$json" >/dev/null; then
  pass "default inventory contains managed refs and excludes unmanaged fixtures"
else
  fail "default inventory contains managed refs and excludes unmanaged fixtures" "$json"
fi

text=$(adm ps 2>&1); code=$?
expect_code "managed ps table answers" 0 "$code" "$text"
if awk -v project="$managed_project" '$1 == "db" && $2 == "compose" && $4 == project { found=1 } END { exit !found }' <<< "$text"; then pass "managed table shows the Compose project"; else fail "managed table shows the Compose project" "$text"; fi
if awk '$1 == "web" && $2 == "image" && /2 services/ { found=1 } END { exit !found }' <<< "$text"; then pass "managed table summarizes image services"; else fail "managed table summarizes image services" "$text"; fi
for name in web db; do
  if awk -v name="$name" '$1 == name { found=1 } END { exit !found }' <<< "$text"; then pass "managed table contains $name"; else fail "managed table contains $name" "$text"; fi
done
for name in "$foreign" "$similar" "$foreign_project"; do
  if awk -v name="$name" '$1 == name { found=1 } END { exit !found }' <<< "$text"; then fail "managed table excludes $name" "$text"; else pass "managed table excludes $name"; fi
done
all_json=$(adm ps --all --json 2>&1); code=$?
expect_code "all inventory JSON answers" 0 "$code" "$all_json"
if [ "$code" -eq 0 ] && jq -e --arg db "$managed_project" --arg foreign "$foreign" --arg similar "$similar" --arg project "$foreign_project" '
  any(.[]; .ref.kind == "image" and .ref.name == "web") and
  any(.[]; .ref.kind == "compose" and .ref.name == $db) and
  any(.[]; .ref.name == $foreign and .managed == false) and
  any(.[]; .ref.name == $similar and .managed == false) and
  any(.[]; .ref.name == $project and .managed == false)
' <<< "$all_json" >/dev/null; then pass "all JSON includes each fixture"; else fail "all JSON includes each fixture" "$all_json"; fi
all_text=$(adm ps --all 2>&1); code=$?
expect_code "all inventory table answers" 0 "$code" "$all_text"
for name in web db "$foreign" "$similar" "$foreign_project"; do
  if awk -v name="$name" '$1 == name { found=1 } END { exit !found }' <<< "$all_text"; then pass "all table contains $name"; else fail "all table contains $name" "$all_text"; fi
done

main_name=$(d service inspect -f '{{.Spec.Name}}' "$PROJECT-$ENVN-web-main"); code=$?
expect_code "inspect main Docker service name" 0 "$code"
worker_name=$(d service inspect -f '{{.Spec.Name}}' "$PROJECT-$ENVN-web-worker"); code=$?
expect_code "inspect worker Docker service name" 0 "$code"
compose_id=$(d ps -aq --filter "label=com.docker.compose.project=$managed_project" --filter label=com.docker.compose.service=db); code=$?
expect_code "find managed Compose container" 0 "$code"
compose_name=$(d inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$compose_id"); code=$?
expect_code "inspect managed Compose project label" 0 "$code"
if jq -e --arg main "$main_name" --arg worker "$worker_name" --arg project "$compose_name" '
  any(.[]; .ref.kind == "image" and .ref.name == "web" and .managed == true and .app_key == "web" and
    any(.roles[]; .name == "main" and .docker_name == $main) and
    any(.roles[]; .name == "worker" and .docker_name == $worker)) and
  any(.[]; .ref.kind == "compose" and .ref.name == $project and .managed == true and .app_key == "db" and .docker_name == $project)
' <<< "$json" >/dev/null; then
  pass "inventory names the recorded Docker services and Compose project"
else
  fail "inventory names the recorded Docker services and Compose project" "$json"
fi
image_detail=$(adm describe web --json 2>&1); code=$?
expect_code "describe the multi-role image" 0 "$code" "$image_detail"
if [ "$code" -eq 0 ] && jq -e --arg main "$main_name" --arg worker "$worker_name" 'any(.roles[]; .name == "main" and .docker_name == $main) and any(.roles[]; .name == "worker" and .docker_name == $worker)' <<< "$image_detail" >/dev/null; then
  pass "image detail identifies both Docker services"
else
  fail "image detail identifies both Docker services" "$image_detail"
fi

detail=$(adm describe "compose:$managed_project" --json 2>"$RUN/inventory-describe.err"); code=$?
expect_code "describe the managed Compose project by canonical ref" 0 "$code" "$(cat "$RUN/inventory-describe.err")"
if [ "$code" -eq 0 ] && jq -e --arg project "$compose_name" '.ref.kind == "compose" and .ref.name == $project and .app_key == "db" and .docker_name == $project' <<< "$detail" >/dev/null; then
  pass "Compose detail preserves the canonical project ref"
else
  fail "Compose detail preserves the canonical project ref" "$detail"
fi

# Logs and describe accept the app key shown by ps as well as the project name and reference.
marker="$PROJECT-$ENVN-logs83-$(openssl rand -hex 6)"
out=$(printf '%s\n' "$marker" | d exec -i "$compose_id" sh -c 'cat > /proc/1/fd/1' 2>&1); code=$?
expect_code "write a marker to the managed Compose container" 0 "$code" "$out"
seen_marker() { d logs "$compose_id" 2>/dev/null | grep -F "$marker" >/dev/null; }
wait_for "Docker records the Compose marker" seen_marker
expect_code "Docker records the Compose marker" 0 "$?"
for name in db "$managed_project" "compose:$managed_project"; do
  out=$(adm logs "$name" --tail 50 --json 2>"$RUN/inventory-logs.err"); code=$?
  expect_code "logs $name" 0 "$code" "$(cat "$RUN/inventory-logs.err")"
  if [ "$code" -eq 0 ]; then
    if jq -e --arg marker "$marker" 'any(.[]; .role == "db" and (.message | contains($marker)))' <<< "$out" >/dev/null; then
      pass "logs $name shows the Compose marker"
    else
      fail "logs $name shows the Compose marker" "$out"
    fi
  fi
  out=$(adm describe "$name" --json 2>"$RUN/inventory-describe.err"); code=$?
  expect_code "describe $name" 0 "$code" "$(cat "$RUN/inventory-describe.err")"
  if [ "$code" -eq 0 ]; then
    if jq -e --arg project "$managed_project" '.ref.kind == "compose" and .ref.name == $project and .app_key == "db"' <<< "$out" >/dev/null; then
      pass "describe $name identifies the managed Compose app"
    else
      fail "describe $name identifies the managed Compose app" "$out"
    fi
  fi
done

mcp_dir=$LOG/mcp-83
mkdir -p "$mcp_dir" || exit 1
cat > "$mcp_dir/calls.json" <<'JSON'
[{"tool":"describe_resource","args":{"resource_name":"db"}},{"tool":"list_console_logs","args":{"resource_name":"db","tail":50}}]
JSON
out=$("$MCP_BIN" --command "$BIN mcp -e $ENVN --project $PROJECT --config $RUN/admin.json --manifest-dir $MAN" \
  --script "$mcp_dir/calls.json" --out "$mcp_dir/results.json" --timeout 60s 2>&1); code=$?
expect_code "MCP calls for app key db" 0 "$code" "$out"
if [ "$code" -eq 0 ]; then
  description=$(jq -c '.calls[0]' "$mcp_dir/results.json")
  if jq -e --arg project "$managed_project" '
    .is_error == false and (.structured | .ref.kind == "compose" and .ref.name == $project and .app_key == "db")
  ' <<< "$description" >/dev/null; then
    pass "MCP describe_resource db identifies the managed Compose app"
  else
    fail "MCP describe_resource db identifies the managed Compose app" "$description"
  fi
  records=$(jq -c '.calls[1]' "$mcp_dir/results.json")
  if jq -e --arg marker "$marker" '
    .is_error == false and any(.structured.records[]; .role == "db" and (.message | contains($marker)))
  ' <<< "$records" >/dev/null; then
    pass "MCP list_console_logs db shows the Compose marker"
  else
    fail "MCP list_console_logs db shows the Compose marker" "$records"
  fi
fi

# Exercise the same scopes and role names through the terminal interface.
out=$(drive inventory "$BIN ui -e $ENVN --project $PROJECT --config $RUN/admin.json" <<JSON
[
  {"wait_text":"Apps · managed", "timeout":"30s"},
  {"wait_text":"web", "timeout":"30s"},
  {"snapshot":"managed"},
  {"keys":["2"]}, {"wait_text":"Logs · managed"}, {"snapshot":"logs-managed"},
  {"keys":["/"]}, {"type":"db"}, {"keys":["enter"]}, {"keys":["enter"]},
  {"wait_text":"Logs → db"}, {"wait_text":"$marker","timeout":"30s"}, {"snapshot":"logs-db"}, {"keys":["esc","esc"]},
  {"keys":["1","a"]}, {"wait_text":"Apps · all"}, {"resize":"1000x40"}, {"keys":["2"]}, {"wait_text":"Logs · all"},
  {"keys":["/"]}, {"type":"$foreign"}, {"keys":["enter"]}, {"wait_text":"“"}, {"wait_text":"swarm ·"}, {"wait_text":"$foreign"}, {"snapshot":"logs-all"},
  {"keys":["esc","a"]}, {"wait_text":"Logs · managed"}, {"keys":["1"]}, {"wait_text":"Apps · managed"},
  {"keys":["a"]}, {"wait_text":"Apps · all"}, {"resize":"1000x40"},
  {"keys":["/"]}, {"type":"$foreign"}, {"keys":["enter"]}, {"wait_text":"filter: $foreign"}, {"snapshot":"foreign"},
  {"keys":["up","enter"]}, {"wait_text":"Apps → $foreign "},
  {"keys":["R"]}, {"wait_text":"restart and roll back act only on apps Kedgr deploys"}, {"snapshot":"foreign-no-action"},
  {"keys":["esc","esc","/"]}, {"type":"$similar"}, {"keys":["enter"]}, {"wait_text":"filter: $similar"}, {"snapshot":"similar"},
  {"keys":["esc","/"]}, {"type":"$foreign_project"}, {"keys":["enter"]}, {"wait_text":"filter: $foreign_project"}, {"snapshot":"foreign-compose"},
  {"keys":["esc","a"]}, {"wait_text":"Apps · managed"},
  {"keys":["/"]}, {"type":"db"}, {"keys":["enter"]}, {"wait_text":"filter: db"}, {"keys":["R"]},
  {"wait_text":"The containers of the Compose project are restarted","timeout":"30s"}, {"snapshot":"restart-db"},
  {"keys":["esc"]}, {"wait_text":"filter: db"}, {"snapshot":"restart-db-dismissed"}, {"keys":["esc"]},
  {"keys":["/"]}, {"type":"web"}, {"keys":["enter"]}, {"wait_text":"filter: web"}, {"keys":["enter"]},
  {"resize":"80x24"}, {"wait_text":"$PROJECT-$ENVN-web-main", "timeout":"30s"}, {"snapshot":"detail-main"},
  {"keys":["down","down","down","down"]}, {"wait_text":"$PROJECT-$ENVN-web-worker", "timeout":"30s"}, {"snapshot":"detail-worker"},
  {"keys":["q"]}, {"expect_exit":0}
]
JSON
); code=$?
expect_code "terminal managed and all scopes" 0 "$code" "$out"
if [ "$code" -eq 0 ]; then
  logs_managed=$(cat "$LOG/tui-inventory/out/logs-managed.txt")
  logs_all=$(cat "$LOG/tui-inventory/out/logs-all.txt")
  expect_not_contains "logs managed scope excludes foreign service" "$logs_managed" "$foreign"
  if python3 - "$LOG/tui-inventory/out/logs-all.txt" "$foreign" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
pattern = r"(?m)^│[│ ]\s*" + re.escape(sys.argv[2]) + r"[ \t]*…?│[ \t]*\r?\n│[│ ][ \t]*swarm[ \t]*·"
sys.exit(0 if re.search(pattern, text) else 1)
PY
  then pass "logs all scope includes foreign service"; else fail "logs all scope includes foreign service" "$logs_all"; fi
  managed=$(cat "$LOG/tui-inventory/out/managed.txt")
  expect_not_contains "terminal managed scope excludes foreign service" "$managed" "$foreign"
  expect_not_contains "terminal managed scope excludes similar service" "$managed" "$similar"
  expect_not_contains "terminal managed scope excludes foreign Compose project" "$managed" "$foreign_project"
  if python3 - "$LOG/tui-inventory/out/managed.txt" "$foreign" "$similar" "$foreign_project" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
rows = re.findall(r"│ [▌ ]  (\S+)", text)
sys.exit(1 if any(name.startswith(row.rstrip("…")) for row in rows for name in sys.argv[2:]) else 0)
PY
  then pass "terminal managed scope excludes unmanaged rows"; else fail "terminal managed scope excludes unmanaged rows" "$managed"; fi
  for pair in "foreign:swarm:$foreign" "similar:swarm:$similar" "foreign-compose:compose:$foreign_project"; do
    file=${pair%%:*}; rest=${pair#*:}; kind=${rest%%:*}; name=${rest#*:}
    if python3 - "$LOG/tui-inventory/out/$file.txt" "$name" "$kind" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
rows = re.findall(r"│ [▌ ]\s+\S+\s+(image|compose|swarm)\s+\S+\s+(\S+)", text)
sys.exit(0 if (sys.argv[3], sys.argv[2]) in rows else 1)
PY
    then pass "terminal all scope shows $kind $name"; else fail "terminal all scope shows $kind $name" "no matching row"; fi
  done
fi

finish
