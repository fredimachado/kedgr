#!/bin/bash
# Real two-host scans, central alerts, deferred freshness after a missed node slot.
set -uo pipefail
scenario_started=$SECONDS
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
export E2E_ROOT
export FS_HOME="$RUN/trivy-cluster-home"
export HOME="$FS_HOME"
bash "$REPO/test/e2e/trivyfixture/self-checks.sh" || { fail "Trivy fixture self-checks" "self-check failed"; finish; }
TWO_SERVERS_NAME=trivy-cluster
. "$REPO/test/e2e/two-servers.sh"
export HOME="$FS_HOME"
. "$REPO/test/e2e/trivy.sh"
TRIVY_LABEL=117-trivy-cluster
trivy_begin || die "cannot prepare scanner fixture"
TRIVY_STARTED=$scenario_started
# Only this fixture records completed Trivy monitor runs; production stays unchanged.
python3 - "$SRC" "$TRIVY_PRIVATE" <<'PYMONITOR' || die "cannot instrument monitor completion events"
import json
from pathlib import Path
import sys
src, dest = map(Path, sys.argv[1:])
source = src / "internal/monitor/monitor.go"
text = source.read_text(encoding="utf-8")
changes = {
    '"errors"': '"encoding/json"\n\t"errors"\n\t"os"\n\t"strings"',
    '"kedgr/internal/state"': '"kedgr/internal/state"\n\t"kedgr/internal/trivy"',
    '\tres := m.execute(ctx, check)': '''\tvar evaluatedAt time.Time
\tif strings.HasPrefix(t.name, "trivy:") {
\t\tevaluatedAt = trivy.Now()
\t}
\tres := m.execute(ctx, check)''',
    '\t\tm.notify(ctx, t, now)\n': '''\t\tm.notify(ctx, t, now)
\t\tif !evaluatedAt.IsZero() {
\t\t\tf, err := os.OpenFile("/var/lib/kedgr-faketrivy/monitor.jsonl", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
\t\t\tif err != nil { panic(err) }
\t\t\terr = json.NewEncoder(f).Encode(map[string]string{
\t\t\t\t"name": t.name, "at": evaluatedAt.UTC().Format(time.RFC3339),
\t\t\t\t"state": res.State, "detail": res.Detail,
\t\t\t})
\t\t\tcloseErr := f.Close()
\t\t\tif err != nil { panic(err) }
\t\t\tif closeErr != nil { panic(closeErr) }
\t\t}
''',
}
for before, after in changes.items():
    assert text.count(before) == 1, before
    text = text.replace(before, after)
target = dest / "monitor.go"
target.write_text(text, encoding="utf-8")
path = dest / "overlay.json"
overlay = json.loads(path.read_text(encoding="utf-8"))
overlay["Replace"][str(source)] = str(target)
path.write_text(json.dumps(overlay), encoding="utf-8")
PYMONITOR
build_home=$(getent passwd "$(id -u)" | cut -d: -f6) || die "cannot find monitor fixture build home"
[ -n "$build_home" ] || die "empty monitor fixture build home"
(
  cd "$SRC" || exit 1
  HOME="$build_home" CGO_ENABLED=0 "$GO" build -buildvcs=false -overlay "$TRIVY_PRIVATE/overlay.json" -o "$TRIVY_KEDGR" ./cmd/kedgr
) >"$LOG/trivy-monitor-build.log" 2>&1 || die "cannot build monitor completion fixture"
start_server "$server_b" || die "cannot start worker fixture"
ip_a=$(bash "$fixture" ip "$server_a") || die "cannot read scanner address"
ip_b=$(bash "$fixture" ip "$server_b") || die "cannot read worker address"
[ -n "$ip_a" ] && [ -n "$ip_b" ] || die "empty fixture address"
other_env="${ENVN}other"
node_dir=/var/lib/kedgr-node/trivy

cat >"$TRIVY_MANIFEST/kedgr.yml" <<YML
project: $PROJECT
servers:
  scanner:
    ssh: ops@$server_a
    address: $ip_a
    agent: true
  worker:
    ssh: ops@$server_b
    address: $ip_b
alerts:
  reminder: 0s
  telegram:
    bot_token_secret: TELEGRAM_BOT_TOKEN
    chat_id: "1"
  webhook:
    url_secret: ALERT_WEBHOOK_URL
apps:
  web:
    kind: image
    image: $REG/e2e/web
    placement:
      every_server: true
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
  side:
    kind: compose
    file: compose.yml
    placement:
      server: worker
  local:
    kind: image
    image: $REG/e2e/web
    placement:
      server: scanner
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML

export_setup_token() {
  local file=$1 env=$2 token token_env
  token=$(jq -ser '.[] | select(.server == "scanner") | .token // empty' "$file") || token=
  if [ -n "$token" ]; then
    token_env=$(jq -er --arg p "$PROJECT" --arg e "$env" '.projects[$p].environments[$e].token_env' "$TRIVY_CONFIG") || return 1
    export "$token_env=$token"
  fi
}
setup_cluster() {
  local label=$1
  shift
  "$TRIVY_KEDGR" setup -e "$ENVN" --binary "$TRIVY_KEDGR" --no-install-docker --manifest-dir "$TRIVY_MANIFEST" \
    --config "$TRIVY_CONFIG" --json "$@" </dev/null >"$LOG/trivy-cluster-setup-$label.json" 2>"$LOG/trivy-cluster-setup-$label.stderr" || return 1
  jq -se 'length == 2 and ([.[].server] == ["scanner","worker"]) and all(.ok)' "$LOG/trivy-cluster-setup-$label.json" >/dev/null || return 1
  export_setup_token "$LOG/trivy-cluster-setup-$label.json" "$ENVN"
}
image_result() {
  local server=$1 id=$2 findings=$3
  [[ "$id" =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
  jq -cn --argjson findings "$findings" '{mode:"vulnerable",findings:$findings}' |
    inside "$server" sh -c 'cat > "$1" && chown kedgr:kedgr "$1"' sh "/var/lib/kedgr-faketrivy/image-${id#sha256:}.json"
}
running_image() {
  local server=$1 label=$2 ids image
  ids=$(complete_listing inside "$server" docker ps -q --no-trunc --filter "label=$label") || return 1
  [[ "$ids" =~ ^[a-f0-9]{64}$ ]] || return 1
  image=$(inside "$server" docker inspect --format '{{.Image}}' "$ids") || return 1
  [[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
  printf '%s\n' "$image"
}
collect_cluster() {
  local now next at
  now=$(curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/now") || return 1
  next=$(date -u -d "$now + 1 minute" +%Y-%m-%dT%H:%M:%SZ) || return 1
  wait_trivy_state 'collector subscription' trivy_clock_waiting "$server_a" "$next" || return 1
  at=$(date -u -d "$now + 2 minutes" +%Y-%m-%dT%H:%M:%SZ) || return 1
  advance_trivy_slot "$at"
}
cluster_scanned() {
  wait_trivy_report "$server_a" succeeded "$TRIVY_SLOT" || return 1
  wait_trivy_report "$server_b" succeeded "$TRIVY_SLOT" "$node_dir" || return 1
  collect_cluster || return 1
  wait_trivy_state 'agent complete coverage' trivy_cluster_is ok 'coverage complete' scanner || return 1
  wait_trivy_state 'worker complete coverage' trivy_cluster_is ok 'coverage complete' worker
}
deliveries_are() {
  local name=$1 state=$2 want=$3 transport count
  for transport in webhook telegram; do
    count=$(trivy_delivery_count "$transport" "vulnerabilities:$name" "$state") || return 1
    [ "$count" = "$want" ] || return 1
  done
}
assert_delivery() { wait_trivy_state "$3 $2 deliveries for $1" deliveries_are "$@" || die "unexpected deliveries for $1"; }
check_workload() { wait_trivy_state "$1 $2 $3" trivy_check_is "vulnerabilities:$1" "$2" "$3" || die "wrong workload assessment"; }
other_environment_isolated() {
  local rows
  rows=$("$TRIVY_KEDGR" checks -e "$other_env" --config "$TRIVY_CONFIG" --json) || return 1
  jq -e 'type == "array" and all(.[]; (.name | startswith("vulnerabilities:")) | not)' <<<"$rows" >/dev/null
}
merged_servers() {
  local rows
  rows=$(trivy_checks) || return 1
  jq -e '.[] | select(.name == "vulnerabilities:web/main" and .state == "critical") | .detail | contains("scanner") and contains("worker")' <<<"$rows" >/dev/null || return 1
  jq -e '.[] | select(.name == "vulnerabilities:side/svc" and .state == "critical") | .detail | contains("worker") and (contains("scanner") | not)' <<<"$rows" >/dev/null
}
checks_absent() {
  local rows
  rows=$(trivy_checks) || return 1
  jq -e 'all(.[]; (.name | startswith("vulnerabilities:")) | not)' <<<"$rows" >/dev/null || return 1
  rows=$(trivy_cluster_checks) || return 1
  jq -e 'all(.[]; (.name | startswith("trivy:")) | not)' <<<"$rows" >/dev/null
}
worker_ready() {
  local rows
  rows=$(trivy_cli server list --json) || return 1
  jq -e '[.[] | select(.name == "worker" and .node == "current")] | length == 1' <<<"$rows" >/dev/null
}

setup_config_hashes() {
  local server file value
  for server in "$server_a" "$server_b"; do
    file=/etc/kedgr/agent.json
    [ "$server" = "$server_a" ] || file=/etc/kedgr/node.json
    value=$(inside "$server" sha256sum "$file") || return 1
    [[ "${value%% *}" =~ ^[a-f0-9]{64}$ ]] || return 1
    printf '%s %s\n' "$server" "${value%% *}"
  done
}
refuse_incomplete_settings() {
  local label=$1 before after downloads current_downloads rc=0
  shift
  before=$(setup_config_hashes) || die "cannot capture settings before incomplete setup"
  [ -n "$before" ] || die "empty configuration hash evidence"
  downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count downloads before incomplete setup"
  [[ "$downloads" =~ ^[0-9]+$ ]] || die "invalid download evidence"
  "$TRIVY_KEDGR" setup -e "$ENVN" --binary "$TRIVY_KEDGR" --no-install-docker \
    --manifest-dir "$agent_only" --config "$TRIVY_CONFIG" --json "$@" </dev/null \
    >"$LOG/trivy-incomplete-$label.json" 2>"$LOG/trivy-incomplete-$label.stderr" || rc=$?
  [ "$rc" = 1 ] || die "incomplete manifest $label exited $rc instead of refusing"
  jq -se 'length == 1 and (.[0] | .ok == false and .steps[-1].step == "check" and .steps[-1].status == "failed" and .steps[-1].detail == "the manifest does not cover every registered node; use a manifest that includes every registered node to change Trivy settings")' "$LOG/trivy-incomplete-$label.json" >/dev/null || die "incomplete manifest $label omitted the fixed coverage refusal"
  after=$(setup_config_hashes) || die "cannot capture settings after incomplete setup"
  current_downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count downloads after incomplete setup"
  [ "$after" = "$before" ] && [ "$current_downloads" = "$downloads" ] || die "incomplete manifest $label changed configuration or downloads"
}
assert_cluster_hour() {
  local hour=$1 server file config
  for server in "$server_a" "$server_b"; do
    file=/etc/kedgr/agent.json
    [ "$server" = "$server_a" ] || file=/etc/kedgr/node.json
    config=$(inside "$server" cat "$file") || die "cannot read saved scanner setting"
    jq -e --argjson hour "$hour" '(.cluster.trivy // .trivy // null) as $cfg | if $hour == null then $cfg == null else $cfg.hour == $hour end' <<<"$config" >/dev/null || die "full manifest did not update both scanner settings"
  done
}

trivy_health_deliveries() {
  local requests messages web tg
  requests=$(hook_requests) || return 1
  messages=$(tg_messages) || return 1
  web=$(jq -er --arg path "/trivy-server/$PROJECT/$ENVN" '[.[] | select(.method == "POST" and .path == $path) | .body | fromjson | select(.kind == "check" and (.name == "trivy:scanner" or .name == "trivy:worker"))] | length' <<<"$requests") || return 1
  tg=$(jq -er '[.[] | select(.text | contains("trivy:scanner") or contains("trivy:worker"))] | length' <<<"$messages") || return 1
  printf '%s %s\n' "$web" "$tg"
}
trivy_health_evaluated_after() {
  local events completed
  events=$(inside "$server_a" cat /var/lib/kedgr-faketrivy/monitor.jsonl) || return 1
  completed=$(jq -sce --arg after "$1" '[.[] | select(.at > $after and (.name == "trivy:scanner" or .name == "trivy:worker"))] | group_by(.name) | map(last) | select(length == 2)' <<<"$events") || return 1
  printf '%s\n' "$completed" >"$LOG/trivy-schedule-old-deadline-evaluations.json"
}
next_eleven_slot() {
  local now
  now=$(curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/now") || return 1
  [ -n "$now" ] || return 1
  python3 - "$now" <<'PYTIME'
from datetime import datetime, timedelta
import sys
now = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
at = now.replace(hour=11, minute=0, second=0, microsecond=0)
if at <= now:
    at += timedelta(days=1)
print(at.isoformat().replace("+00:00", "Z"))
PYTIME
}
saved_trivy_hour() {
  local server=$1 hour=$2 file=/etc/kedgr/agent.json config
  [ "$server" = "$server_a" ] || file=/etc/kedgr/node.json
  config=$(inside "$server" cat "$file") || return 1
  jq -e --argjson hour "$hour" '(.cluster.trivy // .trivy).hour == $hour' <<<"$config" >/dev/null
}

# Both machines use the same pinned archive and controlled clock via real SSH setup.
setup_cluster off || die "initial two-server setup failed"

# Read registration identities independently of node readiness and without stopping the agent.
worker_hostname=$(inside "$server_b" hostname) || die "cannot read worker hostname"
[ -n "$worker_hostname" ] || die "empty worker hostname"
worker_node_id=$(inside "$server_a" docker node inspect "$worker_hostname" --format '{{.ID}}') || die "cannot inspect worker Swarm node"
[[ "$worker_node_id" =~ ^[a-z0-9]{25}$ ]] || die "expected exactly one worker Swarm node ID"
printf '%s\n' "$worker_node_id" >"$LOG/trivy-registered-worker-id" || die "cannot save independent worker identity"
agent_pid=$(inside "$server_a" systemctl show kedgr.service --property=MainPID --value) || die "cannot read running agent PID"
[[ "$agent_pid" =~ ^[1-9][0-9]*$ ]] || die "agent is not running before registration reads"
inside "$server_b" systemctl is-active --quiet kedgr-node.service || die "worker is not running before registration reads"
for worker_state in running stopped; do
  if [ "$worker_state" = stopped ]; then
    inside "$server_b" systemctl stop kedgr-node.service || die "cannot stop worker for registration read"
    active=$(inside "$server_b" systemctl show kedgr-node.service --property=ActiveState --value) || die "cannot inspect stopped worker service"
    [ "$active" = inactive ] || die "worker service did not stop"
  fi
  ids=$(inside "$server_a" setpriv --reuid=kedgr --regid=kedgr --clear-groups /usr/local/bin/kedgr agent server-ids) || die "installed registration reader failed with worker $worker_state"
  printf '%s\n' "$ids" >"$LOG/trivy-server-ids-$worker_state.json" || die "cannot save registration reply"
  jq -se --arg id "$worker_node_id" 'length == 1 and .[0] == [$id]' <<<"$ids" >/dev/null || die "server-ids with worker $worker_state did not return exactly the independently captured worker ID"
  current_pid=$(inside "$server_a" systemctl show kedgr.service --property=MainPID --value) || die "cannot inspect agent after registration read"
  [ "$current_pid" = "$agent_pid" ] || die "registration read restarted or stopped the agent"
  inside "$server_a" systemctl is-active --quiet kedgr.service || die "agent stopped during registration read"
  pass "installed server-ids returns exactly the worker Swarm ID with worker $worker_state and the same live agent"
done
inside "$server_b" systemctl start kedgr-node.service || die "cannot restore worker after registration read"
wait_trivy_state 'worker readiness after registration reads' worker_ready || die "worker did not recover after registration read"

for server in "$server_a" "$server_b"; do
  install_trivy_fixture "$server" || die "cannot prepare scanner fixture"
  set_trivy_result "$server" clean || die "cannot initialize findings"
done
setup_cluster enabled --enable-trivy || die "cannot enable Trivy across the cluster"
for server in "$server_a" "$server_b"; do
  hash=$(inside "$server" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash installed scanner"
  [ "${hash%% *}" = "$TRIVY_BINARY_SHA" ] || die "wrong installed scanner"
done
# The worker follows the same metadata repair path during an unflagged node-only run.
worker_hash=$(inside "$server_b" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot capture worker scanner hash"
[ "${worker_hash%% *}" = "$TRIVY_BINARY_SHA" ] || die "unexpected worker scanner hash"
worker_metadata=$(inside "$server_b" stat -c '%u:%g %a' /usr/local/lib/kedgr /usr/local/lib/kedgr/trivy) || die "cannot capture worker metadata"
[ "$worker_metadata" = $'0:0 755\n0:0 755' ] || die "unexpected worker scanner metadata"
downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count worker baseline downloads"
[[ "$downloads" =~ ^[0-9]+$ ]] || die "invalid worker baseline download count"
inside "$server_b" systemctl stop kedgr-node.service || die "cannot stop worker before metadata fixture"
inside "$server_b" chown 1000:1000 /usr/local/lib/kedgr || die "cannot change worker install owner"
inside "$server_b" chmod 2777 /usr/local/lib/kedgr || die "cannot change worker install mode"
inside "$server_b" chmod 0644 /usr/local/lib/kedgr/trivy || die "cannot restrict worker scanner"
for phase in repaired current; do
  "$TRIVY_KEDGR" setup -e "$ENVN" --server worker --binary "$TRIVY_KEDGR" --no-install-docker \
    --manifest-dir "$TRIVY_MANIFEST" --config "$TRIVY_CONFIG" --json </dev/null \
    >"$LOG/trivy-worker-metadata-$phase.json" 2>"$LOG/trivy-worker-metadata-$phase.stderr" || die "unflagged worker metadata setup failed"
  want=changed
  [ "$phase" != current ] || want=ok
  jq -e --arg want "$want" '.ok and any(.steps[]; .step == "trivy" and .status == $want)' "$LOG/trivy-worker-metadata-$phase.json" >/dev/null || die "worker metadata repair did not converge"
  observed=$(inside "$server_b" stat -c '%u:%g %a' /usr/local/lib/kedgr /usr/local/lib/kedgr/trivy) || die "cannot inspect worker repair metadata"
  [ "$observed" = "$worker_metadata" ] || die "worker scanner metadata was not repaired"
  observed_hash=$(inside "$server_b" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash repaired worker scanner"
  current_downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count worker repair downloads"
  [ "$observed_hash" = "$worker_hash" ] && [ "$current_downloads" = "$downloads" ] || die "worker repair changed scanner bytes or downloads"
done
pass "worker metadata repair preserves scanner bytes and downloads and converges"

"$TRIVY_KEDGR" setup -e "$other_env" --server scanner --binary "$TRIVY_KEDGR" --no-install-docker \
  --manifest-dir "$TRIVY_MANIFEST" --config "$TRIVY_CONFIG" --json </dev/null \
  >"$LOG/trivy-cluster-other-setup.json" 2>"$LOG/trivy-cluster-other-setup.stderr" || die "cannot create comparison environment"
export_setup_token "$LOG/trivy-cluster-other-setup.json" "$other_env" || die "cannot read comparison credential"
# A real foreign ELF comes last; selection must keep the native build on both hosts.
machine=$(inside "$server_a" uname -m) || die "cannot read agent architecture"
worker_machine=$(inside "$server_b" uname -m) || die "cannot read worker architecture"
[ -n "$machine" ] && [ "$worker_machine" = "$machine" ] || die "this cross-build fallback requires matching native hosts"
case "$machine" in
  x86_64) other_arch=arm64 ;;
  aarch64|arm64) other_arch=amd64 ;;
  *) die "unsupported fixture architecture" ;;
esac
build_home=$(getent passwd "$(id -u)" | cut -d: -f6) || die "cannot find build home"
[ -n "$build_home" ] || die "empty build home"
foreign="$TRIVY_PRIVATE/kedgr-$other_arch"
(
  cd "$SRC" || exit 1
  HOME="$build_home" GOOS=linux GOARCH="$other_arch" CGO_ENABLED=0 "$GO" build -buildvcs=false \
    -overlay "$TRIVY_PRIVATE/overlay.json" -o "$foreign" ./cmd/kedgr
) >"$LOG/trivy-cross-build.log" 2>&1 || die "cannot cross-build the other Linux architecture"
HOME="$build_home" "$GO" version -m "$foreign" >"$LOG/trivy-cross-build-metadata.log" || die "cannot inspect cross-build metadata"
native_hash=$(sha256sum "$TRIVY_KEDGR") || die "cannot capture native setup hash"
[[ "${native_hash%% *}" =~ ^[a-f0-9]{64}$ ]] || die "invalid native setup hash"
for phase in mixed mixed-repeat; do
  setup_cluster "$phase" --binary "$foreign" || die "repeated --binary setup failed with non-native build last"
  jq -se '[.[].steps[] | select(.step == "binary")] | length == 2 and all(.status == "ok")' "$LOG/trivy-cluster-setup-$phase.json" >/dev/null || die "repeated --binary setup uploaded an already-current build"
  for server in "$server_a" "$server_b"; do
    installed_hash=$(inside "$server" sha256sum /usr/local/bin/kedgr) || die "cannot hash selected native build"
    [ "${installed_hash%% *}" = "${native_hash%% *}" ] || die "repeated --binary selected the non-native build"
  done
done
pass "repeated --binary selects native ELF with foreign build last and avoids repeat uploads"

# Keep the same agent/project/network, but omit its registered worker from a private manifest.
agent_only="$TRIVY_PRIVATE/agent-only"
mkdir -p "$agent_only" || die "cannot create agent-only manifest directory"
cat >"$agent_only/kedgr.yml" <<YML
project: $PROJECT
servers:
  scanner:
    ssh: ops@$server_a
    address: $ip_a
    agent: true
apps:
  local:
    kind: image
    image: $REG/e2e/web
    placement:
      server: scanner
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
hosted=$(inside "$server_a" cat /etc/kedgr/agent.json) || die "cannot inspect hosted environments"
jq -e --arg other "$other_env" '.environments | length == 2 and any(.environment == $other)' <<<"$hosted" >/dev/null || die "coverage fixture needs both hosted environments"
for mode in live dry; do
  dry_args=()
  [ "$mode" != dry ] || dry_args=(--dry-run)
  refuse_incomplete_settings "enable-$mode" --enable-trivy "${dry_args[@]}"
  refuse_incomplete_settings "hour-$mode" --enable-trivy --trivy-hour 4 "${dry_args[@]}"
  refuse_incomplete_settings "disable-$mode" --disable-trivy "${dry_args[@]}"
done
setup_cluster coverage-disabled --disable-trivy || die "full manifest disable failed"
assert_cluster_hour null
for mode in live dry; do
  dry_args=()
  [ "$mode" != dry ] || dry_args=(--dry-run)
  refuse_incomplete_settings "repeated-disable-$mode" --disable-trivy "${dry_args[@]}"
  refuse_incomplete_settings "first-enable-$mode" --enable-trivy "${dry_args[@]}"
done
setup_cluster coverage-hour --enable-trivy --trivy-hour 4 || die "full manifest hour change failed"
assert_cluster_hour 4
setup_cluster coverage-restored --enable-trivy --trivy-hour 2 || die "cannot restore controlled daily slot"
assert_cluster_hour 2
pass "incomplete manifests refuse explicit and repeated settings live and dry without configuration changes or downloads"

ssh -S "$private/$server_a.ssh" -O forward -R "$TG_LISTEN:$TG_LISTEN" -R "$HOOK_LISTEN:$HOOK_LISTEN" "$server_a" || die "cannot forward receivers"
config=$(inside "$server_a" cat /etc/kedgr/agent.json) || die "cannot read agent settings"
inside "$server_a" systemctl stop kedgr.service || die "cannot stop agent before receiver configuration"
jq --arg tg "http://$TG_LISTEN" '.telegram_api_url=$tg' <<<"$config" |
  inside "$server_a" sh -c 'cat > /etc/kedgr/agent.json && chown kedgr:kedgr /etc/kedgr/agent.json && chmod 0600 /etc/kedgr/agent.json' || die "cannot configure Telegram receiver"
inside "$server_a" systemctl start kedgr.service || die "cannot start agent"
wait_trivy_state 'agent API' trivy_cli checks --json || die "agent did not start"
trivy_cli secret set TELEGRAM_BOT_TOKEN <"$RUN/tg-token" >/dev/null || die "cannot set Telegram secret"
printf '%s' "http://$HOOK_LISTEN/trivy/$PROJECT/$ENVN" | trivy_cli secret set ALERT_WEBHOOK_URL >/dev/null || die "cannot set webhook secret"
# Use real cluster channels so the schedule phase can detect false scanner alerts.
scanner_setup=("$TRIVY_KEDGR" setup -e "$ENVN" --server scanner --binary "$TRIVY_KEDGR" --no-install-docker --manifest-dir "$TRIVY_MANIFEST" --config "$TRIVY_CONFIG" --json)
scanner_secret_setup=("$TRIVY_KEDGR" setup -e "$ENVN" --server scanner --manifest-dir "$TRIVY_MANIFEST" --json)
printf '%s' "http://$HOOK_LISTEN/trivy-server/$PROJECT/$ENVN" | "${scanner_secret_setup[@]}" --cluster-secret TRIVY_SERVER_HOOK >"$LOG/trivy-server-hook.json" 2>"$LOG/trivy-server-hook.stderr" || die "cannot set cluster webhook secret"
"${scanner_secret_setup[@]}" --cluster-secret TRIVY_SERVER_TG <"$RUN/tg-token" >"$LOG/trivy-server-tg.json" 2>"$LOG/trivy-server-tg.stderr" || die "cannot set cluster Telegram secret"
for file in "$LOG/trivy-server-hook.json" "$LOG/trivy-server-tg.json"; do jq -e '.ok' "$file" >/dev/null || die "cluster secret setup did not finish"; done
cat >"$private/trivy-cluster-alerts.yml" <<YML
reminder: 0s
telegram:
  bot_token_secret: TRIVY_SERVER_TG
  chat_id: "1"
webhook:
  url_secret: TRIVY_SERVER_HOOK
YML
"${scanner_setup[@]}" --cluster-alerts "$private/trivy-cluster-alerts.yml" </dev/null >"$LOG/trivy-server-alerts.json" 2>"$LOG/trivy-server-alerts.stderr" || die "cannot configure cluster scanner channels"
jq -e '.ok' "$LOG/trivy-server-alerts.json" >/dev/null || die "cluster channel setup did not finish"
pass "step 1: real SSH setup enabled verified scanners on agent and worker"

trivy_deploy web "$WEB_V1_DIGEST" || die "global web deployment failed"
trivy_deploy side || die "remote Compose deployment failed"
trivy_deploy local "$WEB_V2_DIGEST" || die "independent local deployment failed"
image_a=$(running_image "$server_a" "com.docker.swarm.service.name=$PROJECT-$ENVN-web-main") || die "cannot read agent's shared image"
image_remote=$(running_image "$server_b" "com.docker.swarm.service.name=$PROJECT-$ENVN-web-main") || die "cannot read worker's shared image"
image_side=$(running_image "$server_b" "com.docker.compose.project=$PROJECT-$ENVN-side") || die "cannot read remote Compose image"
image_b=$(running_image "$server_a" "com.docker.swarm.service.name=$PROJECT-$ENVN-local-main") || die "cannot read local independent image"
[ "$image_a" = "$image_remote" ] && [ "$image_a" = "$image_side" ] && [ "$image_b" != "$image_a" ] || die "unexpected shared or independent image identities"
remote_running=$(complete_listing inside "$server_b" docker ps --no-trunc --format '{{.ID}}' | sort) || die "cannot record remote running containers"
shared_finding='[{"advisory":"CVE-2090-11701","package":"musl","installed":"1.0","fixed":"1.1","severity":"CRITICAL"}]'
local_finding='[{"advisory":"CVE-2090-11702","package":"openssl","installed":"1.0","fixed":"2.0","severity":"CRITICAL"}]'
for server in "$server_a" "$server_b"; do
  image_result "$server" "$image_a" "$shared_finding" || die "cannot seed shared image findings"
done
collect_cluster || die "cannot publish deployed ownership before the first slot"
check_workload side/svc unknown 'coverage incomplete'
advance_trivy_slot || die "cannot advance both workers"
initial_slot=$TRIVY_SLOT
cluster_scanned || die "initial cluster scan failed"
check_workload web/main critical CVE-2090-11701
check_workload side/svc critical CVE-2090-11701
check_workload local/main ok '0 critical'
wait_trivy_state 'merged affected server names' merged_servers || die "incorrect merged scope"
other_environment_isolated || die "remote findings leaked to another environment"
for name in web/main side/svc; do assert_delivery "$name" critical 1; done
for server in "$server_a" "$server_b"; do
  records=$(trivy_invocations "$server") || die "cannot read independent scan records"
  want=$(jq -cn --arg a "$image_a" --arg b "$image_b" --arg server "$server" --arg agent "$server_a" 'if $server == $agent then [$a,$b]|sort else [$a] end') || die "cannot calculate expected images"
  jq -e --argjson want "$want" '[.[] | select(.image_id != "") | .image_id] | sort == $want' <<<"$records" >/dev/null || die "image was omitted or scanned more than once"
  [ "$(trivy_invocation_count "$server" update)" = 1 ] || die "expected one database update per host"
  jq -e 'all(.nice == 19 and .io_class == 3)' <<<"$records" >/dev/null || die "scanner priorities differ"
done
pass "step 2: independent low-priority scans deduplicate local IDs and centrally alert once with correct servers and environment"

# Keep the worker down across its expected slot, so this is a deferred-freshness outage.
old_report=$(trivy_report "$server_b" "$node_dir") || die "cannot capture worker's successful report"
expected_slot=$(jq -er .next <<<"$old_report") || die "worker report has no next slot"
worker_calls=$(trivy_invocation_count "$server_b" all) || die "cannot count worker invocations"
inside "$server_b" systemctl stop kedgr-node.service || die "cannot stop worker service"
still_running=$(complete_listing inside "$server_b" docker ps --no-trunc --format '{{.ID}}' | sort) || die "cannot list remote workloads after node stop"
[ "$still_running" = "$remote_running" ] || die "stopping node altered running workloads"
image_result "$server_a" "$image_a" '[]' || die "cannot clean the agent's shared image"
image_result "$server_a" "$image_b" "$local_finding" || die "cannot introduce independent local finding"
set_trivy_result "$server_a" clean || die "cannot advance agent generation"
TRIVY_SERVERS=("$server_a")
advance_trivy_slot || die "cannot cross missed remote slot"
[ "$TRIVY_SLOT" = "$expected_slot" ] || die "outage did not span the worker's expected slot"
wait_trivy_report "$server_a" succeeded "$TRIVY_SLOT" || die "healthy agent did not scan during outage"
collect_cluster || die "cannot collect while worker is down"
wait_trivy_state 'worker coverage warning after missed slot' trivy_cluster_is warning '' worker || die "missing worker coverage warning"
report=$(trivy_report "$server_a") || die "cannot read healthy local report"
jq -e --arg a "$image_a" --arg b "$image_b" 'any(.images[]; .id == $a and (.findings | length == 0)) and any(.images[]; .id == $b and any(.findings[]; .advisory == "CVE-2090-11702"))' <<<"$report" >/dev/null || die "local collection did not separate clean and vulnerable images"
check_workload web/main critical CVE-2090-11701
check_workload side/svc critical CVE-2090-11701
check_workload local/main critical CVE-2090-11702
assert_delivery local/main critical 1
for name in web/main side/svc; do assert_delivery "$name" ok 0; done
inside "$server_a" systemctl restart kedgr.service || die "cannot restart agent during outage"
wait_trivy_state 'restarted agent API' trivy_cli checks --json || die "agent did not recover"
check_workload web/main critical CVE-2090-11701
check_workload side/svc critical CVE-2090-11701
check_workload local/main critical CVE-2090-11702
for name in web/main side/svc; do assert_delivery "$name" ok 0; done
pass "step 3: missed worker slot leaves incidents open while healthy local collection adds an alert; restart preserves findings"

inside "$server_b" systemctl start kedgr-node.service || die "cannot restart worker"
wait_trivy_state 'authenticated node readiness' worker_ready || die "restarted worker did not answer"
collect_cluster || die "cannot exchange ownership after node restart"
wait_trivy_state 'old returned report requires a fresh scan' trivy_cluster_is warning 'fresh scan required' worker || die "old report incorrectly restored complete coverage"
[ "$(trivy_report "$server_b" "$node_dir")" = "$old_report" ] || die "node changed its old report before a new slot"
[ "$(trivy_invocation_count "$server_b" all)" = "$worker_calls" ] || die "worker caught up a missed slot"
for name in web/main side/svc; do assert_delivery "$name" ok 0; done
other_environment_isolated || die "retained remote findings leaked to comparison environment"
trivy_cluster_checks >"$LOG/trivy-cluster-returned-old-report.json" || die "cannot save reconnection coverage evidence"
pass "step 4: returned node accepts ownership but its old report remains incomplete until a newer successful slot"

image_result "$server_a" "$image_a" "$shared_finding" || die "cannot restore local shared findings"
set_trivy_result "$server_a" clean || die "cannot advance agent fixture generation"
set_trivy_result "$server_b" clean || die "cannot advance worker fixture generation"
TRIVY_SERVERS=("$server_a" "$server_b")
advance_trivy_slot || die "cannot advance fresh cluster slot"
cluster_scanned || die "fresh cluster scan did not reconcile"
[ "$TRIVY_SLOT" != "$initial_slot" ] && [ "$TRIVY_SLOT" != "$expected_slot" ] || die "worker did not scan a newer slot"
wait_trivy_state 'reconciled server contributions' merged_servers || die "fresh contributions were not reconciled"
for name in web/main side/svc local/main; do assert_delivery "$name" critical 1; assert_delivery "$name" ok 0; done
for server in "$server_a" "$server_b"; do
  image_result "$server" "$image_a" '[]' || die "cannot clear shared findings"
  set_trivy_result "$server" clean || die "cannot advance clean generation"
done
image_result "$server_a" "$image_b" '[]' || die "cannot clear local finding"
advance_trivy_slot || die "cannot advance complete clean slot"
cluster_scanned || die "complete clean cluster scan failed"
for name in web/main side/svc local/main; do
  check_workload "$name" ok '0 critical'
  assert_delivery "$name" ok 1
  assert_delivery "$name" critical 1
done
other_environment_isolated || die "clean scan changed another environment's scope"
pass "step 5: newer vulnerable reports reconcile both hosts; complete clean reports recover each logical workload once"

# Hold a real rollout between its two tasks so one bound workload has distinct IDs.
mixed_images_distinct() {
  local a b
  a=$(running_image "$server_a" "com.docker.swarm.service.name=$PROJECT-$ENVN-web-main") || return 1
  b=$(running_image "$server_b" "com.docker.swarm.service.name=$PROJECT-$ENVN-web-main") || return 1
  [ "$a" != "$b" ] || return 1
  { [ "$a" = "$image_a" ] && [ "$b" = "$image_b" ]; } || { [ "$a" = "$image_b" ] && [ "$b" = "$image_a" ]; }
}
mixed_counts() {
  local want=$1 rows
  rows=$(trivy_checks) || return 1
  jq -e --arg prefix "$want critical, 107 high" '
    [.[] | select(.name == "vulnerabilities:web/main" and .state == "critical")] |
    length == 1 and all(.detail | startswith($prefix) and contains("scanner") and contains("worker") and
      ([scan("CVE-2090-MIX-")] | length == 3))' <<<"$rows" >/dev/null
}
mixed_service=$(inside "$server_a" docker service inspect --format '{{.ID}}' "$PROJECT-$ENVN-web-main") || die "cannot read bound rollout service"
[[ "$mixed_service" =~ ^[a-z0-9]{25}$ ]] || die "invalid bound rollout service ID"
inside "$server_a" docker service update --detach --update-parallelism 1 --update-delay 24h \
  --image "$REG/e2e/web@$WEB_V2_DIGEST" "$mixed_service" >"$LOG/trivy-cluster-mixed-update.log" 2>&1 || die "cannot begin controlled distinct-image rollout"
wait_trivy_state 'different immutable web images on the two hosts' mixed_images_distinct || die "rollout did not establish distinct image IDs"
mixed_image_a=$(running_image "$server_a" "com.docker.swarm.service.name=$PROJECT-$ENVN-web-main") || die "cannot capture scanner rollout image"
mixed_image_b=$(running_image "$server_b" "com.docker.swarm.service.name=$PROJECT-$ENVN-web-main") || die "cannot capture worker rollout image"
[ "$mixed_image_a" != "$mixed_image_b" ] || die "distinct-image capture lost rollout separation"
after_service=$(inside "$server_a" docker service inspect --format '{{.ID}}' "$PROJECT-$ENVN-web-main") || die "cannot confirm rollout binding"
[ "$after_service" = "$mixed_service" ] || die "rollout replaced the bound service"
jq -cn --arg scanner "$mixed_image_a" --arg worker "$mixed_image_b" '{scanner:$scanner,worker:$worker}' >"$LOG/trivy-cluster-mixed-images.json" || die "cannot save distinct image evidence"
mixed_findings=$(jq -cn '
  [range(0;27) | {advisory:("CVE-2090-MIX-C-" + tostring),package:"lib",installed:"1",fixed:"2",severity:"CRITICAL"}] +
  [range(0;107) | {advisory:("CVE-2090-MIX-H-" + tostring),package:"lib",installed:"1",fixed:"2",severity:"HIGH"}]') || die "cannot prepare mixed-image findings"
image_result "$server_a" "$mixed_image_a" "$mixed_findings" || die "cannot seed scanner mixed-image findings"
image_result "$server_b" "$mixed_image_b" "$mixed_findings" || die "cannot seed worker mixed-image findings"
for server in "$server_a" "$server_b"; do set_trivy_result "$server" clean || die "cannot advance mixed-image generation"; done
collect_cluster || die "cannot publish mixed-image inventory"
advance_trivy_slot || die "cannot advance mixed-image scan"
cluster_scanned || die "mixed-image cluster scan failed"
wait_trivy_state 'one finding set across distinct images' mixed_counts 27 || die "finding counts still depend on image ID"
trivy_checks >"$LOG/trivy-cluster-mixed-counts.json" || die "cannot save mixed-image count evidence"
assert_delivery web/main critical 2
other_environment_isolated || die "mixed-image findings crossed environments"
mixed_changed=$(jq -c '.[0].fixed="3"' <<<"$mixed_findings") || die "cannot prepare a distinct fixed version"
image_result "$server_b" "$mixed_image_b" "$mixed_changed" || die "cannot change worker fixed version"
set_trivy_result "$server_b" clean || die "cannot advance distinct-fix generation"
advance_trivy_slot || die "cannot advance distinct-fix scan"
cluster_scanned || die "distinct-fix cluster scan failed"
wait_trivy_state 'different fixes remain separate findings' mixed_counts 28 || die "different fixed versions collapsed"
trivy_checks >"$LOG/trivy-cluster-distinct-fix-counts.json" || die "cannot save distinct-fix evidence"
assert_delivery web/main critical 2
other_environment_isolated || die "distinct-fix findings crossed environments"
pass "distinct images count 27 critical and 107 high once; a changed fix adds one finding without another transition"

# Change the saved hour through real setup after establishing an 11:00 report.
for server in "$server_a" "$server_b"; do
  zone=$(inside "$server" date +%Z) || die "cannot read schedule fixture zone"
  [ "$zone" = UTC ] || die "schedule propagation fixture requires UTC servers"
done
setup_cluster hour11 --enable-trivy --trivy-hour 11 || die "cannot set hour 11 across both servers"
for server in "$server_a" "$server_b"; do saved_trivy_hour "$server" 11 || die "hour 11 was not saved on both servers"; done
# Setup restarts both processes. Complete an authenticated collection before the
# daily boundary, because node ownership starts empty after a restart.
collect_cluster || die "cannot refresh ownership after hour 11 setup"
now=$(curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/now") || die "cannot read ownership refresh time"
collected_next=$(date -u -d "$now + 1 minute" +%Y-%m-%dT%H:%M:%SZ) || die "cannot calculate collector completion subscription"
wait_trivy_state 'completed post-setup ownership exchange' trivy_clock_waiting "$server_a" "$collected_next" || die "collector did not complete post-setup ownership exchange"
slot11=$(next_eleven_slot) || die "cannot calculate the next 11:00 slot"
[ -n "$slot11" ] || die "empty 11:00 slot"
for server in "$server_a" "$server_b"; do wait_trivy_state 'worker subscribed at hour 11' trivy_clock_waiting "$server" "$slot11" || die "worker did not use saved hour 11"; done
TRIVY_SLOT=$slot11
advance_trivy_slot "$slot11" || die "cannot advance both workers to hour 11"
cluster_scanned || die "hour 11 coverage did not complete"
before_a=$(trivy_report "$server_a") || die "cannot capture agent hour 11 evidence"
before_b=$(trivy_report "$server_b" "$node_dir") || die "cannot capture worker hour 11 evidence"
old_next=$(jq -er .next <<<"$before_a") || die "hour 11 report has no original next run"
jq -e --arg next "$old_next" '.next == $next' <<<"$before_b" >/dev/null || die "workers disagree about the hour 11 occurrence"
boundaries=$(python3 - "$old_next" <<'PYTIME'
from datetime import datetime, timedelta
import json, sys
old = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
fmt = lambda at: at.isoformat().replace("+00:00", "Z")
print(json.dumps({"after23": fmt(old - timedelta(days=1) + timedelta(hours=12, minutes=30)),
                  "expired": fmt(old + timedelta(hours=1, minutes=1)),
                  "next23": fmt(old.replace(hour=23)),
                  "following23": fmt(old.replace(hour=23) + timedelta(days=1))}))
PYTIME
) || die "cannot calculate schedule change boundaries"
after23=$(jq -er .after23 <<<"$boundaries") || die "missing post-23:00 boundary"
expired=$(jq -er .expired <<<"$boundaries") || die "missing old grace boundary"
next23=$(jq -er .next23 <<<"$boundaries") || die "missing revised occurrence"
following23=$(jq -er .following23 <<<"$boundaries") || die "missing following occurrence"
calls_a=$(trivy_invocation_count "$server_a" all) || die "cannot count agent scans before schedule change"
calls_b=$(trivy_invocation_count "$server_b" all) || die "cannot count worker scans before schedule change"
[[ "$calls_a" =~ ^[0-9]+$ && "$calls_b" =~ ^[0-9]+$ ]] && [ "$calls_a" -gt 0 ] && [ "$calls_b" -gt 0 ] || die "missing established scanner invocation evidence"
health_before=$(trivy_health_deliveries) || die "cannot capture scanner health notifications"
read -r health_web health_tg <<<"$health_before"
[[ "$health_web" =~ ^[0-9]+$ && "$health_tg" =~ ^[0-9]+$ ]] && [ "$health_web" -gt 0 ] && [ "$health_tg" -gt 0 ] || die "existing outage did not exercise both cluster receivers"
advance_trivy_slot "$after23" || die "cannot move past today's 23:00"
setup_cluster hour23 --enable-trivy --trivy-hour 23 || die "cannot change both saved hours to 23"
for server in "$server_a" "$server_b"; do
  saved_trivy_hour "$server" 23 || die "hour 23 was not saved on both servers"
  wait_trivy_state 'worker subscribed at hour 23' trivy_clock_waiting "$server" "$next23" || die "worker did not use saved hour 23"
done
advance_trivy_slot "$expired" || die "cannot cross the old 11:00 deadline and grace"
collect_cluster || die "cannot collect after the old deadline"
# Collection alone need not kick unchanged coverage. Require both completed runs.
wait_trivy_state 'both monitor evaluations after the old deadline' trivy_health_evaluated_after "$expired" || die "no completed post-deadline scanner health evaluations"
evaluations=$(cat "$LOG/trivy-schedule-old-deadline-evaluations.json") || die "cannot read completed scanner evaluations"
jq -e --arg next "$next23" 'all(.state == "ok" and (.detail | contains($next)))' <<<"$evaluations" >/dev/null || die "post-deadline scanner health evaluation failed"
if ! trivy_cluster_is ok "$next23" scanner; then
  trivy_cluster_checks >"$LOG/trivy-schedule-old-deadline-checks.json" || die "cannot capture failed agent schedule check"
  die "agent kept obsolete hour 11 coverage"
fi
if ! trivy_cluster_is ok "$next23" worker; then
  trivy_cluster_checks >"$LOG/trivy-schedule-old-deadline-checks.json" || die "cannot capture failed worker schedule check"
  die "worker kept obsolete hour 11 coverage"
fi
after_a=$(trivy_report "$server_a") || die "cannot read agent schedule override"
after_b=$(trivy_report "$server_b" "$node_dir") || die "cannot read worker schedule override"
for report in "$after_a" "$after_b"; do jq -e --arg next "$next23" '.scheduled_next == $next' <<<"$report" >/dev/null || die "revised occurrence did not survive the old deadline"; done
jq -e --argjson before "$before_a" 'del(.scheduled_next) == $before' <<<"$after_a" >/dev/null || die "agent schedule change rewrote scan evidence"
jq -e --argjson before "$before_b" 'del(.scheduled_next) == $before' <<<"$after_b" >/dev/null || die "worker schedule change rewrote scan evidence"
after_calls_a=$(trivy_invocation_count "$server_a" all) || die "cannot count agent scans after old deadline"
after_calls_b=$(trivy_invocation_count "$server_b" all) || die "cannot count worker scans after old deadline"
[ "$after_calls_a" = "$calls_a" ] && [ "$after_calls_b" = "$calls_b" ] || die "changing the saved hour started an extra scan"
health_after=$(trivy_health_deliveries) || die "cannot read post-deadline scanner notifications"
[ "$health_after" = "$health_before" ] || die "changing the saved hour sent a scanner warning or recovery"
printf '%s\n' "$boundaries" >"$LOG/trivy-schedule-boundaries.json" || die "cannot save schedule boundaries"
printf '%s\n' "$after_a" >"$LOG/trivy-schedule-agent-override.json" || die "cannot save agent schedule evidence"
printf '%s\n' "$after_b" >"$LOG/trivy-schedule-worker-override.json" || die "cannot save worker schedule evidence"
for server in "$server_a" "$server_b"; do wait_trivy_state 'worker waiting for revised occurrence' trivy_clock_waiting "$server" "$next23" || die "worker lost revised subscription"; done
TRIVY_SLOT=$next23
advance_trivy_slot "$next23" || die "cannot reach the revised 23:00 occurrence"
cluster_scanned || die "both workers did not scan at hour 23"
for server in "$server_a" "$server_b"; do
  report_dir=/var/lib/kedgr/trivy
  [ "$server" = "$server_a" ] || report_dir=$node_dir
  report=$(trivy_report "$server" "$report_dir") || die "cannot read revised-slot report"
  jq -e --arg slot "$next23" --arg next "$following23" '.status == "succeeded" and .slot == $slot and .next == $next and .scheduled_next == null' <<<"$report" >/dev/null || die "new scan retained obsolete schedule metadata"
done
health_after=$(trivy_health_deliveries) || die "cannot read revised-slot scanner notifications"
[ "$health_after" = "$health_before" ] || die "revised occurrence sent a false scanner transition"
pass "schedule setup 11 to 23 preserves both reports past the old grace, sends no alert or extra scan, then scans both at 23"

setup_cluster disabled --disable-trivy || die "cannot disable the cluster"
wait_trivy_state 'removed cluster scanner checks' checks_absent || die "disabled checks remain"
for server in "$server_a" "$server_b"; do
  file=/etc/kedgr/agent.json
  [ "$server" = "$server_a" ] || file=/etc/kedgr/node.json
  config=$(inside "$server" cat "$file") || die "cannot read disabled configuration"
  jq -e '(.cluster.trivy // .trivy) == null' <<<"$config" >/dev/null || die "server still enables Trivy"
done
calls_a=$(trivy_invocation_count "$server_a" all) || die "cannot count final agent invocations"
calls_b=$(trivy_invocation_count "$server_b" all) || die "cannot count final worker invocations"
now=$(curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/now") || die "cannot read final clock"
next=$(date -u -d "$now + 1 day" +%Y-%m-%dT%H:%M:%SZ) || die "cannot calculate disabled boundary"
advance_trivy_slot "$next" || die "cannot advance disabled cluster clock"
checks_absent || die "clock advance recreated checks"
[ "$(trivy_invocation_count "$server_a" all)" = "$calls_a" ] && [ "$(trivy_invocation_count "$server_b" all)" = "$calls_b" ] || die "disabled worker invoked scanner"
for server in "$server_a" "$server_b"; do
  records=$(trivy_invocations "$server") || die "cannot read final priority records"
  jq -e 'length > 0 and all(.nice == 19 and .io_class == 3)' <<<"$records" >/dev/null || die "an invocation missed low priorities"
done
for name in web/main side/svc local/main; do assert_delivery "$name" ok 1; done
pass "step 6: both services persist disabled settings and remain idle across another daily boundary without synthetic recovery"
finish
