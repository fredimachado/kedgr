#!/bin/bash
# Check the tools MCP offers for each token and when the agent cannot describe it.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

URL="http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN"
read_only='kedgr mcp offers read tools only: '
personal_reason="${read_only}the token is not an agent token, so the agent would not hold its changes for approval; give kedgr mcp a token made with kedgr token create --agent"
read_reason="${read_only}the agent token has the read scope; execute_resource_command needs deploy or admin"
older_reason="${read_only}the agent cannot describe the token; it may run an older release (upgrade it with kedgr setup)"

# mcp_case NAME CONFIG ENV [CALLS_JSON]: run the script and check the driver completed with protocol-only stdout.
mcp_case() {
  local name=$1 config=$2 env=$3 calls='[{"tool":"list_resources"}]' code
  if [ "$#" -eq 4 ]; then calls=$4; fi
  printf '%s\n' "$calls" > "$RUN/mcp-$name-calls.json" || { fail "$name script" "cannot write calls"; return 1; }
  "$MCP_BIN" --command "\"$BIN\" mcp -e $env --project $PROJECT --config \"$config\" --manifest-dir \"$MAN\"" \
    --script "$RUN/mcp-$name-calls.json" --out "$RUN/mcp-$name.json" --timeout 60s \
    > "$RUN/mcp-$name.out" 2> "$RUN/mcp-$name.err"; code=$?
  expect_code "$name: MCP driver exits successfully" 0 "$code" "$(cat "$RUN/mcp-$name.err")"
  [ "$code" -eq 0 ] || return 1
  mcp_check "$name" "stdout contains only protocol frames through EOF" '.error == null and .stdout_non_frames == 0'
}

mcp_check() {
  local name=$1 label=$2 filter=$3
  if jq -e "$filter" "$RUN/mcp-$name.json" >/dev/null; then
    pass "$name: $label"
  else
    fail "$name: $label" "unexpected results in $RUN/mcp-$name.json"
    return 1
  fi
}

only_read_tools() {
  mcp_check "$1" "lists exactly the eleven read tools" '
    (.tools | sort) == ["describe_resource", "doctor", "get_deploy_diagnostics", "get_stats",
      "list_approvals", "list_backups", "list_console_logs", "list_deploys", "list_resources", "list_servers", "wait_for_resources"]'
}

mcp_stderr() {
  local name=$1 reason=$2
  if [ -z "$reason" ]; then
    expect_eq "$name: stderr is empty" 0 "$(wc -c < "$RUN/mcp-$name.err")"
  elif printf '%s\n' "$reason" | cmp -s - "$RUN/mcp-$name.err"; then
    pass "$name: stderr explains read-only mode in one line"
  else
    fail "$name: stderr explains read-only mode in one line" "unexpected stderr in $RUN/mcp-$name.err"
  fi
}

# pending_ids prints a sorted JSON array only after a complete, successful listing.
pending_ids() {
  local status body=$RUN/mcp-pending.body
  status=$(curl_local -o "$body" -w '%{http_code}' -H "Authorization: Bearer $KEDGR_ADMIN_TOKEN" "$URL/approvals?status=pending") ||
    return 1
  [ "$status" = 200 ] || return 1
  jq -cse 'select(length == 1) | .[0] |
    select(type == "array" and all(.[]; (.id | type == "string" and length > 0))) | map(.id) | sort' "$body"
}

newest_release() {
  adm history web --json | jq -er 'first(.[] | .id | select(type == "number" and . > 0))'
}

{ echo "protected: true"; base_manifest; } | write_manifest || { fail "write protected manifest" "cannot write fixture"; finish; }
# The CLI waits for the deploy's terminal event before this scenario reads its history or lock.
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "protect the environment with a digest deploy" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

calls=$(jq -cn --arg version "$WEB_V1_DIGEST" '[
  {tool:"list_resources"},
  {tool:"execute_resource_command",args:{command:"deploy",resource_name:"web",version:$version}}
]') || { fail "build MCP calls" "jq failed"; finish; }
before=$(pending_ids) && release_before=$(newest_release) ||
  { fail "snapshot before the personal token call" "cannot read pending approvals or newest release"; finish; }
mcp_case personal "$RUN/admin.json" "$ENVN" "$calls" || finish
only_read_tools personal
mcp_check personal "reads resources and refuses the deploy as an unknown tool" '
  (.calls | length) == 2 and .calls[0].is_error == false and
  (.calls[1] | .is_error == true and .error_code == -32602 and (.text | contains("unknown tool")))'
mcp_stderr personal "$personal_reason"
after=$(pending_ids) && release_after=$(newest_release) ||
  { fail "snapshot after the personal token call" "cannot read pending approvals or newest release"; finish; }
expect_eq "personal token leaves pending approvals unchanged" "$before" "$after"
expect_eq "personal token leaves the latest release unchanged" "$release_before" "$release_after"
if adm lock status --json | jq -e '.locked == false' >/dev/null; then
  pass "personal token leaves the deploy lock free"
else
  fail "personal token leaves the deploy lock free" "lock status failed or the lock was held"
fi

mcp_case agent-deploy "$RUN/ci.json" "$ENVN" "$calls" || finish
mcp_check agent-deploy "lists the write tool" '.tools | index("execute_resource_command") != null'
mcp_check agent-deploy "reads resources and holds the deploy for approval" '
  (.calls | length) == 2 and .calls[0].is_error == false and
  (.calls[1] | .is_error == false and .structured.status == "held for approval")'
mcp_stderr agent-deploy ""
approval=$(jq -er '.calls[1].structured.approval_id | select(type == "string" and length > 0)' "$RUN/mcp-agent-deploy.json") &&
  after_agent=$(pending_ids) ||
  { fail "find the held MCP approval" "missing approval ID or pending list"; finish; }
if jq -en --arg id "$approval" --argjson before "$after" --argjson now "$after_agent" \
  '($before | index($id)) == null and $now == ($before + [$id] | sort)' >/dev/null; then
  pass "agent deploy creates exactly one pending approval with the returned ID"
  out=$(adm reject "$approval" -m "scenario cleanup" 2>&1); code=$?
  expect_code "reject the MCP approval" 0 "$code" "$out"
else
  fail "agent deploy creates exactly one pending approval with the returned ID" "pending list does not match the MCP reply"
fi

token=$(api_token mcp-read --scope read --agent) || { fail "create agent read token" "token create failed"; finish; }
case $token in
  bty."$PROJECT"."$ENVN".*) export KEDGR_MCPREAD_TOKEN=$token ;;
  *) fail "create agent read token" "token has the wrong scope prefix"; finish ;;
esac
printf '{"projects":{"%s":{"environments":{"%s":{"url":"http://%s","token_env":"KEDGR_MCPREAD_TOKEN"}}}}}\n' \
  "$PROJECT" "$ENVN" "$AGENT_LISTEN" > "$RUN/mcpread.json" ||
  { fail "configure agent read token" "cannot write CLI config"; finish; }
mcp_case agent-read "$RUN/mcpread.json" "$ENVN" || finish
only_read_tools agent-read
mcp_check agent-read "reads resources" '.calls[0].is_error == false'
mcp_stderr agent-read "$read_reason"

jq -e --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url = "http://127.0.0.1:1"' \
  "$RUN/admin.json" > "$RUN/mcp-unreachable-config.json" ||
  { fail "configure unreachable agent" "cannot write CLI config"; finish; }
mcp_case unreachable "$RUN/mcp-unreachable-config.json" "$ENVN" || finish
only_read_tools unreachable
mcp_check unreachable "resource read reports an error" '.calls[0].is_error == true'
unreachable_prefix="${read_only}cannot verify the token: agent connection failed at 127.0.0.1:1"
if [[ $(cat "$RUN/mcp-unreachable.err") == "$unreachable_prefix"* ]] && [ "$(wc -l < "$RUN/mcp-unreachable.err")" -eq 1 ]; then
  pass "unreachable: stderr explains the connection failure in one line"
else
  fail "unreachable: stderr explains the connection failure in one line" "unexpected stderr in $RUN/mcp-unreachable.err"
fi

V080ENV=${ENVN}m
v080=$RUN/v080
v080_pidfile=$RUN/agent080.pid
v080_child=

v080_containers() {
  d ps -aq --no-trunc --filter "label=berthy.project=$PROJECT" --filter "label=berthy.environment=$V080ENV"
}

v080_inventory() {
  local when=$1 ids networks volumes errfile=$v080/inventory.err
  if ! ids=$(v080_containers 2>"$errfile") || [ -s "$errfile" ]; then
    fail "v0.8.0 inventory $when" "docker ps did not return a clean inventory"
    return 1
  fi
  if [ -n "$ids" ]; then
    fail "no container is labeled $PROJECT/$V080ENV $when" "found a container for this pair"
    return 1
  fi
  pass "no container is labeled $PROJECT/$V080ENV $when"
  if ! networks=$(d network ls --format '{{.Name}}' 2>"$errfile") || [ -s "$errfile" ] ||
     ! volumes=$(d volume ls -q 2>"$errfile") || [ -s "$errfile" ]; then
    fail "v0.8.0 inventory $when" "docker network or volume inventory failed or had warnings"
    return 1
  fi
  if [[ $networks == *"$V080ENV"* || $volumes == *"$V080ENV"* ]]; then
    fail "no v0.8.0 network or volume $when" "found a name containing $V080ENV"
    return 1
  fi
  pass "no v0.8.0 network or volume $when"
}

stop_v080() {
  stop_proc "$v080_pidfile" "$v080/kedgr"
  wait "$v080_child" 2>/dev/null || true
  v080_child=
}

cleanup_v080() {
  local status=$?
  if [ -n "$v080_child" ]; then
    stop_v080
    v080_inventory "after stop" || status=1
  fi
  rm -rf -- "$v080" || status=1
  exit "$status"
}

if [ -e "$v080_pidfile" ] || [ -L "$v080_pidfile" ] || ! mkdir "$v080"; then
  fail "reserve v0.8.0 fixture paths" "fixture path already exists or cannot be created"
  finish
fi
trap cleanup_v080 EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ! mkdir "$v080/src" "$v080/state" ||
   ! head -c 32 /dev/urandom > "$v080/state.key" ||
   ! git -c safe.directory="$REPO" -C "$REPO" archive v0.8.0 | tar -x -C "$v080/src" ||
   ! find "$v080/src" -type f \( -name '*.go' -o -name go.mod -o -name go.sum \) -exec sed -i 's/\r$//' {} + ||
   ! stamped "$v080/kedgr" v0.8.0 "$v080/src"; then
  fail "build the v0.8.0 agent" "cannot prepare the state or build the release"
  finish
fi
if ! v080_version=$("$v080/kedgr" version --json) ||
   ! jq -e '.version == "v0.8.0" and .release == true' <<< "$v080_version" >/dev/null; then
  fail "check stamped v0.8.0 binary" "version did not report the v0.8.0 release"
  finish
fi
pass "stamped agent binary reports v0.8.0"

out=$("$v080/kedgr" agent token --project "$PROJECT" -e "$V080ENV" --name mcp --scope deploy --agent) ||
  { fail "create v0.8.0 agent token" "agent token failed"; finish; }
token=$(printf '%s\n' "$out" | sed -n 's/^token: //p')
entry=$(printf '%s\n' "$out" | sed -n '3p')
case $token in
  bty."$PROJECT"."$V080ENV".*) export KEDGR_MCP080_TOKEN=$token ;;
  *) fail "create v0.8.0 agent token" "token has the wrong scope prefix"; finish ;;
esac
# The context checks use a personal admin token, as in the setup-installed fixture.
admin_var=$(env_var "$PROJECT" "$V080ENV")
admin_out=$("$v080/kedgr" agent token --project "$PROJECT" -e "$V080ENV" --name context-check --scope admin) ||
  { fail "create v0.8.0 context admin token" "agent token failed"; finish; }
admin_token=$(sed -n 's/^token: //p' <<< "$admin_out")
admin_entry=$(sed -n '3p' <<< "$admin_out")
case $admin_token in
  bty."$PROJECT"."$V080ENV".*) export "$admin_var=$admin_token" ;;
  *) fail "create v0.8.0 context admin token" "token has the wrong scope prefix"; finish ;;
esac
jq -en --arg p "$PROJECT" --arg e "$V080ENV" --arg listen "$AGENT2_LISTEN" --arg sock "$SOCK" \
  --arg telegram "http://$TG_LISTEN" --arg compose "$COMPOSE_BIN" --arg dir "$v080" \
  --argjson token "$entry" --argjson admin "$admin_entry" \
  '{listen:$listen,docker_socket:$sock,telegram_api_url:$telegram,compose_command:[$compose],
    environments:[{project:$p,environment:$e,state_dir:($dir+"/state"),key_file:($dir+"/state.key"),tokens:[$token,$admin]}]}' \
  > "$v080/agent.json" &&
  jq -en --arg p "$PROJECT" --arg e "$V080ENV" --arg url "http://$AGENT2_LISTEN" \
    '{projects:{($p):{environments:{($e):{url:$url,token_env:"KEDGR_MCP080_TOKEN"}}}}}' > "$v080/cli.json" ||
  { fail "configure the v0.8.0 fixture" "cannot write agent or CLI config"; finish; }

if curl_local --max-time 2 -f -o /dev/null "http://$AGENT2_LISTEN/healthz" 2>/dev/null; then
  fail "reserve v0.8.0 agent port" "$AGENT2_LISTEN already answers /healthz"
  finish
fi
# The released agent deletes orphaned session and one-off containers for its pair during startup.
v080_inventory "before start" || finish
spawn "$v080_pidfile" "$LOG/agent080.log" "$v080/kedgr" agent --config "$v080/agent.json" || { fail "start the v0.8.0 agent" "it was not spawned"; finish; }
v080_child=$!
if ! wait_for "v0.8.0 agent" curl_local --max-time 2 -f -o /dev/null "http://$AGENT2_LISTEN/healthz" ||
   ! owned "$v080_pidfile" "$v080/kedgr"; then
  fail "start the v0.8.0 agent" "owned process did not answer /healthz"
  finish
fi
mcp_case v080 "$v080/cli.json" "$V080ENV" || finish
only_read_tools v080
mcp_stderr v080 "$older_reason"
if shape=$(jq -er '.calls[0] | select(.is_error == false) | .structured | select(has("resources")) | .resources |
  if type == "array" then "array (\(length) entries)" elif . == null then "null" else empty end' "$RUN/mcp-v080.json"); then
  printf 'v0.8.0 resources: %s\n' "$shape" >> "$LOG/agent080.log"
  pass "v080: reads resources ($shape)"
else
  fail "v080: reads resources" "missing successful resource list"
fi
if ! jq --arg p "$PROJECT" --arg e "$V080ENV" --arg var "$admin_var" \
    '.projects[$p].environments[$e].token_env = $var' "$v080/cli.json" > "$v080/context.json"; then
  fail "configure the v0.8.0 context checks" "cannot write admin CLI config"
  finish
fi

if ! "$BIN" context list --check --config "$v080/context.json" --json \
    > "$LOG/v080-context-check.json" 2> "$LOG/v080-context-check.stderr"; then
  fail "v080: context list --check" "current CLI could not check the v0.8.0 agent"
  finish
fi
if ! jq -e --arg p "$PROJECT" --arg e "$V080ENV" \
    'length == 1 and .[0].project == $p and .[0].environment == $e and .[0].check == "answers"' \
    "$LOG/v080-context-check.json" >/dev/null; then
  fail "v080: context list --check" "expected exactly one answering context for $PROJECT/$V080ENV"
  finish
fi
pass "v080: context list --check finds $PROJECT/$V080ENV answering"

picker_unused_var=$(env_var "$PROJECT-two" "$V080ENV")
unset "$picker_unused_var"
if ! jq --arg p "$PROJECT" --arg e "$V080ENV" --arg other "$PROJECT-two" --arg var "$picker_unused_var" \
    '.projects[$other].environments[$e] = (.projects[$p].environments[$e] | .token_env = $var)' \
    "$v080/context.json" > "$v080/picker.json"; then
  fail "configure the v0.8.0 picker" "cannot add the second context"
  finish
fi
cat > "$v080/picker-script.json" <<JSON
[
  {"wait_text": "Hosted listing unavailable; showing configured contexts.", "timeout": "20s"},
  {"keys": ["enter"]},
  {"wait_gone": "Choose a context", "timeout": "20s"},
  {"wait_text": "$PROJECT/$V080ENV", "timeout": "20s"},
  {"snapshot": "dashboard"},
  {"keys": ["q"]}
]
JSON
if ! "$TUI_BIN" --command "\"$BIN\" ui --config \"$v080/picker.json\"" --env KEDGR_ENV= --size 200x40 \
    --script "$v080/picker-script.json" --out "$LOG/v080-picker" --timeout 60s --redact-env "$admin_var" \
    > "$LOG/v080-picker-driver.log" 2>&1; then
  fail "v080: picker opens the configured dashboard" "see v080-picker-driver.log and the driver snapshot"
  detail_block "$(cat "$LOG/v080-picker-driver.log")"
  finish
fi
if ! grep -Fq -- "$PROJECT/$V080ENV" "$LOG/v080-picker/"*dashboard*.txt; then
  fail "v080: picker opens the configured dashboard" "dashboard snapshot is missing the context"
  finish
fi
pass "v080: picker falls back to configured contexts and opens $PROJECT/$V080ENV"

stop_v080
v080_inventory "after stop"
finish
