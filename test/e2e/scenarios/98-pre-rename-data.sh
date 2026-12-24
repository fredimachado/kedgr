#!/bin/bash
# Restore a state snapshot and copy state.db directly from the last release before the rename.
set -euo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077
started_at=$SECONDS

pre=$RUN/pre-rename
R=${ENVN}r
network=$PROJECT-$R
service=$network-web-main
network_id=
reserved=0
child=
agent_bin=
pidfile=$pre/agent.pid

die() { fail "$step" "$1"; detail_block "${2:-}"; finish; exit 1; }

# An empty result proves absence only after a successful listing without warnings.
inventory() {
  local output
  output=$(d "$@" 2>"$pre/inventory.stderr") && [ ! -s "$pre/inventory.stderr" ] || return 1
  printf '%s' "$output"
}

containers() {
  local old current
  old=$(inventory ps -aq --no-trunc --filter "label=berthy.project=$PROJECT" --filter "label=berthy.environment=$R") || return 1
  current=$(inventory ps -aq --no-trunc --filter "label=kedgr.project=$PROJECT" --filter "label=kedgr.environment=$R") || return 1
  printf '%s%s' "$old" "$current"
}

services() {
  local old current
  old=$(inventory service ls --format '{{.ID}} {{.Name}}' \
    --filter "label=berthy.project=$PROJECT" --filter "label=berthy.environment=$R") || return 1
  current=$(inventory service ls --format '{{.ID}} {{.Name}}' \
    --filter "label=kedgr.project=$PROJECT" --filter "label=kedgr.environment=$R") || return 1
  printf '%s\n%s\n' "$old" "$current" | sed '/^$/d'
}

no_volumes() {
  local listing name
  listing=$(inventory volume ls --format '{{.Name}}') || return 1
  while IFS= read -r name; do
    [[ $name != "${PROJECT}-${R}_"* ]] || return 1
  done <<< "$listing"
}

no_workload() {
  local running listed
  running=$(containers) && listed=$(services) && [ -z "$running" ] && [ -z "$listed" ]
}

agent_gone() { ! owned "$pidfile" "$agent_bin"; }

stop_agent_child() {
  if [ -n "$child" ]; then
    stop_proc "$pidfile" "$agent_bin"
    wait "$child" 2>/dev/null || true
    child=
  fi
}

stop_agent_clean() {
  local pid rc=0
  owned "$pidfile" "$agent_bin" || die "expected live $agent_bin before clean stop"
  pid=$(cat "$pidfile")
  kill -TERM "$pid" || die "cannot send SIGTERM to $agent_bin"
  wait_for "$agent_bin clean exit" agent_gone || die "$agent_bin did not exit after SIGTERM"
  wait "$child" || rc=$?
  rm -f "$pidfile"
  child=
  [ "$rc" -eq 0 ] || die "$agent_bin exited $rc after SIGTERM, want 0"
}

kill_agent_child() {
  local pid
  owned "$pidfile" "$agent_bin" || die "expected live $agent_bin before SIGKILL"
  pid=$(cat "$pidfile")
  kill -KILL "$pid" || die "cannot send SIGKILL to $agent_bin"
  wait_for "$agent_bin kill exit" agent_gone || die "$agent_bin did not exit after SIGKILL"
  wait "$child" 2>/dev/null || true
  rm -f "$pidfile"
  child=
}

remove_workload() {
  local listing id name observed
  listing=$(services) || return 1
  if [ -n "$listing" ]; then
    [[ $listing != *$'\n'* ]] || return 1
    read -r id name <<< "$listing"
    [ "$name" = "$service" ] || return 1
    # An unrelated service with these labels must never be removed.
    observed=$(d service inspect --format '{{range .Spec.TaskTemplate.Networks}}{{println .Target}}{{end}}' "$id") ||
      return 1
    grep -Fxq -- "$network_id" <<< "$observed" || return 1
    d service rm "$id" >/dev/null || return 1
  fi
  wait_for "services and containers for $PROJECT/$R to go" no_workload
}

teardown() {
  local rc=0 networks
  stop_agent_child
  if [ "$reserved" -eq 1 ]; then
    if remove_workload && no_volumes; then
      pass "teardown: no services, containers or volumes for $PROJECT/$R"
    else
      echo "  FAIL teardown: could not establish an empty workload inventory for $PROJECT/$R" >&2
      rc=1
    fi
  fi
  if [ -n "$network_id" ]; then
    if remove_environment_network "$network_id" &&
       networks=$(inventory network ls --format '{{.Name}}') &&
       ! grep -Fxq -- "$network" <<< "$networks"; then
      pass "teardown: no network $network"
    else
      echo "  FAIL teardown: could not establish that network $network is gone" >&2
      rc=1
    fi
  fi
  rm -rf -- "$pre" || rc=1
  if [ ! -e "$pre" ] && [ ! -L "$pre" ]; then
    pass "teardown: no private state or agent pid file for $PROJECT/$R"
  else
    rc=1
  fi
  return "$rc"
}

cleanup() {
  local rc=$?
  trap - EXIT
  teardown || rc=1
  exit "$rc"
}

reserve_port() {
  if curl_local --max-time 2 -o /dev/null "http://$AGENT2_LISTEN/healthz" 2>/dev/null; then
    die "$AGENT2_LISTEN already answers /healthz"
  fi
}

start_fixture_agent() {
  agent_bin=$1
  spawn "$pidfile" "$LOG/pre-rename-$2.log" "$agent_bin" agent --config "$pre/$2.json" || die "$2 agent was not spawned"
  child=$!
  if ! wait_for "$2 agent" curl_local --max-time 2 -o /dev/null "http://$AGENT2_LISTEN/healthz" ||
     ! owned "$pidfile" "$agent_bin"; then
    die "owned $2 agent did not answer /healthz" "$(tail -n 20 "$LOG/pre-rename-$2.log")"
  fi
}

# agent_config PHASE ENTRY: the agent's configuration for PHASE. Current-agent phases name the fixture's server, as every
# fixture agent on this daemon does; the old one predates the server key.
agent_config() {
  local phase=$1 entry=$2 server=
  if [ "$phase" != old ]; then server=$(fixture_server) || return 1; fi
  jq -en --arg p "$PROJECT" --arg e "$R" --arg listen "$AGENT2_LISTEN" --arg sock "$SOCK" \
    --arg telegram "http://$TG_LISTEN" --arg compose "$COMPOSE_BIN" --arg dir "$pre" \
    --arg phase "$phase" --arg net "$network" --argjson token "$entry" --arg server "$server" \
    '{listen:$listen,docker_socket:$sock,telegram_api_url:$telegram,compose_command:[$compose],
      cluster:{state_dir:($dir+"/cluster-"+$phase+"/state"),key_file:($dir+"/cluster-"+$phase+"/key")},
      environments:[{project:$p,environment:$e,state_dir:($dir+"/"+$phase+"-state"),
        key_file:($dir+"/env.key"),network:$net,tokens:[$token]}]}
     | if $server != "" then {server:$server} + . else . end' > "$pre/$phase.json"
}

check_old_token_rejected() {
  local status
  status=$(curl_local --max-time 15 -o "$pre/rejected.json" -w '%{http_code}' -H "Authorization: Bearer $old_token" \
    "http://$AGENT2_LISTEN/v1/projects/$PROJECT/environments/$R/agent") ||
    die "cannot check the old config token"
  [ "$status" = 401 ] || die "old config token returned HTTP $status, want 401"
  jq -e '.code == "unauthorized" and .message == "unauthorized"' "$pre/rejected.json" >/dev/null ||
    die "old config token was refused without the expected unauthorized diagnostic"
}

admin_token() {
  local out
  out=$("$1" agent token --project "$PROJECT" -e "$R" --name admin --scope admin) || return 1
  token=$(sed -n 's/^token: //p' <<< "$out")
  entry=$(sed -n '3p' <<< "$out")
  [[ $token == bty."$PROJECT"."$R".* ]] && jq -e '.scope == "admin"' <<< "$entry" >/dev/null
}

cli() {
  local cmd=$1
  shift
  "$BIN" "$cmd" --project "$PROJECT" -e "$R" --config "$pre/cli.json" "$@"
}

snapshot_key() {
  jq -er --arg p "$PROJECT" --arg e "$R" \
    '.key | strings | split("/") | select(length >= 4 and .[0] == $p and .[1] == $e and .[2] != "") | join("/")' <<< "$1"
}

step="1: reserve and build the released fixture"
mkdir -- "$pre" || die "fixture path already exists or cannot be created"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$pre/src" "$pre/old-state" "$pre/copy-state" "$pre/wal-state" "$pre/manifest" || die "cannot create the private fixture"
head -c 32 /dev/urandom > "$pre/env.key" || die "cannot write the fixture key"
prepare_cluster_fixture "$pre/cluster-old" &&
  prepare_cluster_fixture "$pre/cluster-copy" &&
  prepare_cluster_fixture "$pre/cluster-wal" &&
  prepare_cluster_fixture "$pre/cluster-new" ||
  die "cannot prepare separate cluster stores"
git -c safe.directory="$REPO" -C "$REPO" archive v1.0.1 | tar -x -C "$pre/src" || die "cannot archive v1.0.1"
find "$pre/src" -type f \( -name '*.go' -o -name go.mod -o -name go.sum \) -exec sed -i 's/\r$//' {} + ||
  die "cannot normalize released sources"
stamped "$pre/old" v1.0.1 "$pre/src" || die "cannot build v1.0.1"
version=$("$pre/old" version --json) &&
  jq -e '.version == "v1.0.1" and .release == true' <<< "$version" >/dev/null ||
  die "released binary did not report its stamp"
refuse_existing_fixture_name service "$service" || die "service name is already in use"
create_environment_network "$network" || die "cannot reserve the scenario network"
network_id=$(inventory network ls --no-trunc --filter "label=kedgr-e2e.fixture=$FIXTURE_ID" --format '{{.ID}} {{.Name}}' |
  awk -v name="$network" '$2 == name { print $1 }') || die "cannot identify the scenario network"
[[ -n $network_id && $network_id != *$'\n'* ]] || die "expected exactly one owned scenario network"
pass "$step reports v1.0.1"

step="2: configure the old agent"
token_var=$(env_var "$PROJECT" "$R")
admin_token "$pre/old" || die "cannot create the old config-only admin token"
old_token=$token
agent_config old "$entry" || die "cannot write the old agent config"
jq -en --arg p "$PROJECT" --arg e "$R" --arg url "http://$AGENT2_LISTEN" --arg var "$token_var" \
  '{projects:{($p):{environments:{($e):{url:$url,token_env:$var}}}}}' > "$pre/cli.json" ||
  die "cannot write the isolated CLI config"
export "$token_var=$old_token"

step="3: start the old agent with an empty inventory"
reserve_port
no_workload && no_volumes || die "expected clean service, container and volume listings"
reserved=1
pass "$step: no services, containers or volumes for $PROJECT/$R before start"
start_fixture_agent "$pre/old" old

step="4: write state and snapshot it with the old agent"
access=AKIAE2ETESTACCESS
s3_secret=e2e-test-secret-key-0123456789
region=us-east-1
secret="pre-rename-$PROJECT-$R"
expected_hash=$(printf '%s' "$secret" | sha256sum)
printf '%s' "$access" | cli secret set S3_ACCESS_KEY || die "cannot store the fixture access key"
printf '%s' "$s3_secret" | cli secret set S3_SECRET_KEY || die "cannot store the fixture secret key"
printf '%s' "$secret" | cli secret set PRE_RENAME_SECRET || die "cannot store the workload secret"
cat > "$pre/manifest/kedgr.yml" <<YML
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    env:
      secret: [PRE_RENAME_SECRET]
    roles:
      main:
        entrypoint:
          - sh
          - -ec
          - |
            printf '%s' "\$PRE_RENAME_SECRET" | sha256sum > /usr/share/nginx/html/secret.sha256
            exec nginx -g 'daemon off;'
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/secret.sha256"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
destinations:
  offsite:
    type: s3
    endpoint: http://$S3_LISTEN
    bucket: $S3_BUCKET
    region: $region
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY
state_backup:
  destination: offsite
YML
cli apply --manifest-dir "$pre/manifest" || die "the old agent could not apply the manifest"
record_deploy "$PROJECT" "$R" web --version "$WEB_V1_DIGEST" --manifest-dir "$pre/manifest" ||
  die "cannot journal the workload before deploying"
cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$pre/manifest" ||
  die "the old agent could not deploy web"
extra_out=$(cli token create extra --scope read --json) || die "cannot create the persisted read token"
extra=$(jq -er --arg prefix "bty.$PROJECT.$R." \
  '.token | strings | select(startswith($prefix) and length > ($prefix | length))' <<< "$extra_out") ||
  die "read-token response did not contain the expected token"
snapshot=$(cli state-backup --json) || die "the old agent could not write a snapshot"
old_key=$(snapshot_key "$snapshot") || die "the old agent returned an invalid snapshot key"
IFS=/ read -r _ _ old_prefix _ <<< "$old_key"
pass "$step: deployed web and wrote $old_key"

step="5: stop the old agent cleanly and check WAL files"
stop_agent_clean
old_state_files=$(ls -A "$pre/old-state") || die "cannot list the stopped old state directory"
grep -Fxq 'state.db' <<< "$old_state_files" || die "state.db missing after clean stop" "$old_state_files"
if grep -Fxq 'state.db-wal' <<< "$old_state_files" || grep -Fxq 'state.db-shm' <<< "$old_state_files"; then
  die "WAL sidecar remained after clean SIGTERM stop" "$old_state_files"
fi
pass "$step: SIGTERM exited 0 with state.db-wal and state.db-shm absent"

step="6: copy state.db (clean stop) and start the current agent"
install -m 0600 "$pre/old-state/state.db" "$pre/copy-state/state.db" || die "cannot copy state.db"
admin_token "$BIN" || die "cannot make a fresh admin token for copy path"
copy_token=$token
[ "$copy_token" != "$old_token" ] || die "copy-path config token equals old token"
agent_config copy "$entry" || die "cannot write the copy-path agent config"
reserve_port
start_fixture_agent "$BIN" copy
pass "$step"

step="6: copy path checks (token, app, drift, old token, secret deploy)"
export "$token_var=$extra"
if ! info=$(cli agent-info --json 2>&1); then
  die "the copied read token could not authenticate" "$info"$'\n'"$(tail -n 20 "$LOG/pre-rename-copy.log")"
fi
jq -e --arg p "$PROJECT" --arg e "$R" '.project == $p and .environment == $e' <<< "$info" >/dev/null ||
  die "the copied read token did not get the expected project and environment"
ps_out=$(cli ps --json) || die "cannot list apps from copied state"
jq -e 'any(.[]; .app_key == "web" and .managed == true and .ref.kind == "image" and .ref.name == "web")' <<< "$ps_out" >/dev/null ||
  die "app web from step 4 was not listed under the copied state" "$ps_out"
desc_before=$(cli describe web --json) || die "cannot describe web before redeploy"
jq -e 'any(.drift[]?; contains("berthy."))' <<< "$desc_before" >/dev/null ||
  die "expected berthy.* label drift before redeploy" "$desc_before"
check_old_token_rejected
export "$token_var=$copy_token"
listed=$(cli secret list) || die "fresh admin could not list secrets from copied state"
grep -Fxq 'name: PRE_RENAME_SECRET' <<< "$listed" || die "copied store did not name PRE_RENAME_SECRET"
cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$pre/manifest" ||
  die "the current agent could not redeploy web on copied state"
served_hash=$(cli exec web -i -- wget -qO- http://127.0.0.1/secret.sha256 </dev/null) ||
  die "redeployed web on copied state did not serve the secret hash"
[ "$served_hash" = "$expected_hash" ] || die "copied-state secret hash differs from the original"
desc_after=$(cli describe web --json) || die "cannot describe web after redeploy"
jq -e '(.drift // []) | length == 0' <<< "$desc_after" >/dev/null ||
  die "unexpected drift after redeploy on copied state" "$desc_after"
stop_agent_clean
pass "$step: read token, app web, berthy.* drift cleared on redeploy, old token 401, secret hash matches"

step="7: unclean stop (SIGKILL) with WAL and sidecar copy"
export "$token_var=$old_token"
reserve_port
start_fixture_agent "$pre/old" old
# Re-establish Berthy labels on web so this path's drift check is independent of step 6's redeploy.
cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$pre/manifest" ||
  die "old agent could not redeploy web with Berthy labels before SIGKILL"
wal_secret="pre-rename-wal-$PROJECT-$R"
printf '%s' "$wal_secret" | cli secret set PRE_RENAME_WAL_SECRET || die "old agent could not store PRE_RENAME_WAL_SECRET"
wal_extra_out=$(cli token create wal-extra --scope read --json) || die "old agent could not create wal-extra read token"
wal_extra=$(jq -er --arg prefix "bty.$PROJECT.$R." \
  '.token | strings | select(startswith($prefix) and length > ($prefix | length))' <<< "$wal_extra_out") ||
  die "wal-extra response did not contain the expected token"
kill_agent_child
wal_state_files=$(ls -A "$pre/old-state") || die "cannot list old state directory after SIGKILL"
grep -Fxq 'state.db-wal' <<< "$wal_state_files" || die "state.db-wal absent after SIGKILL" "$wal_state_files"
grep -Fxq 'state.db-shm' <<< "$wal_state_files" || die "state.db-shm absent after SIGKILL" "$wal_state_files"
wal_size=$(stat -c '%s' "$pre/old-state/state.db-wal") || die "cannot stat state.db-wal"
[ "$wal_size" -gt 0 ] || die "state.db-wal is empty ($wal_size bytes) after SIGKILL" "$wal_state_files"
install -m 0600 "$pre/old-state/state.db" "$pre/wal-state/state.db" || die "cannot copy state.db for WAL path"
install -m 0600 "$pre/old-state/state.db-wal" "$pre/wal-state/state.db-wal" || die "cannot copy state.db-wal"
install -m 0600 "$pre/old-state/state.db-shm" "$pre/wal-state/state.db-shm" || die "cannot copy state.db-shm"
admin_token "$BIN" || die "cannot make a fresh admin token for WAL path"
wal_token=$token
agent_config wal "$entry" || die "cannot write the WAL-path agent config"
reserve_port
start_fixture_agent "$BIN" wal
export "$token_var=$wal_extra"
if ! wal_info=$(cli agent-info --json 2>&1); then
  die "wal-extra read token could not authenticate after WAL copy" "$wal_info"$'\n'"$(tail -n 20 "$LOG/pre-rename-wal.log")"
fi
jq -e --arg p "$PROJECT" --arg e "$R" '.project == $p and .environment == $e' <<< "$wal_info" >/dev/null ||
  die "wal-extra token did not get the expected project and environment"
wal_ps=$(cli ps --json) || die "cannot list apps from WAL-copied state"
jq -e 'any(.[]; .app_key == "web" and .managed == true and .ref.kind == "image" and .ref.name == "web")' <<< "$wal_ps" >/dev/null ||
  die "app web was not listed under the WAL-copied state" "$wal_ps"
wal_desc_before=$(cli describe web --json) || die "cannot describe web before redeploy on WAL-copied state"
jq -e 'any(.drift[]?; contains("berthy."))' <<< "$wal_desc_before" >/dev/null ||
  die "expected berthy.* label drift before redeploy on WAL-copied state" "$wal_desc_before"
check_old_token_rejected
export "$token_var=$wal_token"
wal_listed=$(cli secret list) || die "fresh admin could not list secrets from WAL-copied state"
grep -Fxq 'name: PRE_RENAME_SECRET' <<< "$wal_listed" || die "WAL-copied store missing PRE_RENAME_SECRET"
grep -Fxq 'name: PRE_RENAME_WAL_SECRET' <<< "$wal_listed" || die "WAL-copied store missing PRE_RENAME_WAL_SECRET"
cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$pre/manifest" ||
  die "the current agent could not redeploy web on WAL-copied state"
wal_served_hash=$(cli exec web -i -- wget -qO- http://127.0.0.1/secret.sha256 </dev/null) ||
  die "redeployed web on WAL-copied state did not serve the secret hash"
[ "$wal_served_hash" = "$expected_hash" ] || die "WAL-copied secret hash differs from the original"
wal_desc_after=$(cli describe web --json) || die "cannot describe web after redeploy on WAL-copied state"
jq -e '(.drift // []) | length == 0' <<< "$wal_desc_after" >/dev/null ||
  die "unexpected drift after redeploy on WAL-copied state" "$wal_desc_after"
stop_agent_clean
pass "$step: SIGKILL left state.db-wal (${wal_size}B) and state.db-shm; current agent recovered PRE_RENAME_WAL_SECRET, wal-extra, app web, and cleared berthy.* drift on redeploy"

step="8: remove workload and restore the v1.0.1 snapshot"
remove_workload && no_volumes || die "could not establish that the old workload was removed"
if ! restore=$(KEDGR_S3_ACCESS_KEY=$access KEDGR_S3_SECRET_KEY=$s3_secret \
    "$BIN" state-restore --project "$PROJECT" --endpoint "http://$S3_LISTEN" \
    --bucket "$S3_BUCKET" --region "$region" --object "$old_key" \
    --out "$pre/new-state" --key-file "$pre/env.key" 2>&1); then
  die "restore rejected the snapshot" "$restore"
fi
grep -Fxq '  PRE_RENAME_SECRET' <<< "$restore" || die "restore did not list the stored secret"
pass "$step: restore lists PRE_RENAME_SECRET"

step="9: start the current agent on snapshot state with a fresh config-only token"
admin_token "$BIN" || die "cannot make a fresh admin token"
new_token=$token
[ "$new_token" != "$old_token" ] || die "the two config tokens are identical"
agent_config new "$entry" || die "cannot write the new agent config"
reserve_port
start_fixture_agent "$BIN" new
pass "$step"

step="10: verify snapshot-restored state"
export "$token_var=$extra"
info=$(cli agent-info --json) || die "the restored read token could not authenticate"
jq -e --arg p "$PROJECT" --arg e "$R" '.project == $p and .environment == $e' <<< "$info" >/dev/null ||
  die "the restored read token did not get the expected project and environment"
pass "$step: restored read token answers for $PROJECT/$R"

step="10: reject the old config-only token"
check_old_token_rejected
pass "$step: HTTP 401 unauthorized"

step="10: read and deploy the restored secret"
export "$token_var=$new_token"
listed=$(cli secret list) || die "fresh admin could not list secrets"
grep -Fxq 'name: PRE_RENAME_SECRET' <<< "$listed" || die "the restored store did not name the workload secret"
record_deploy "$PROJECT" "$R" web --version "$WEB_V1_DIGEST" --manifest-dir "$pre/manifest" ||
  die "cannot journal the workload before deploying"
cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$pre/manifest" ||
  die "the current agent could not deploy the restored workload"
served_hash=$(cli exec web -i -- wget -qO- http://127.0.0.1/secret.sha256 </dev/null) ||
  die "the restored workload did not serve the secret hash"
[ "$served_hash" = "$expected_hash" ] || die "restored secret hash differs from the original"
pass "$step: the served hash matches"

step="10: compare default snapshot prefixes"
snapshot=$(cli state-backup --json) || die "the current agent could not write a snapshot"
new_key=$(snapshot_key "$snapshot") || die "the current agent returned an invalid snapshot key"
IFS=/ read -r _ _ new_prefix _ <<< "$new_key"
[ "$new_prefix" = "$old_prefix" ] ||
  die "default snapshot prefix differs: v1.0.1 wrote $old_prefix; current agent wrote $new_prefix"
pass "$step: both agents wrote $old_prefix"

step="11: remove the current agent and its fixture"
trap - EXIT
teardown || die "fixture teardown failed"
pass "$step"
pass "scenario elapsed $((SECONDS - started_at))s"
finish
