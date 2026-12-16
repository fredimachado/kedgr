#!/bin/bash
# Source after lib.sh and two-servers.sh. All build and fixture state is private to that run.

trivy_cleanup() {
  local rc=$? cleanup_rc=0 pid=${TRIVY_CONTROLLER_PID:-}
  trap - EXIT
  if [ "$rc" -ne 0 ] && [ -n "${server_a:-}" ]; then
    inside "$server_a" journalctl -u kedgr.service --no-pager -n 100 >"$LOG/trivy-journal.log" 2>&1 || true
  fi
  (two_servers_cleanup "$rc") || cleanup_rc=$?
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  printf 'MEASURED %s %s seconds (including owned-fixture cleanup)\n' "${TRIVY_LABEL:-trivy}" "$((SECONDS-TRIVY_STARTED))"
  exit "$cleanup_rc"
}

wait_trivy_state() {
  local what=$1 deadline=$((SECONDS+180))
  shift
  while [ "$SECONDS" -lt "$deadline" ]; do
    if "$@" >"$private/trivy-wait.out" 2>&1; then return 0; fi
  done
  echo "$what did not arrive" >&2
  cat "$private/trivy-wait.out" >&2
  return 1
}

build_trivy_fixture() {
  TRIVY_PRIVATE="$private/trivy"
  mkdir -p "$TRIVY_PRIVATE/archive" || return 1
  local gateway ready build_home
  build_home=$(getent passwd "$(id -u)" | cut -d: -f6) || return 1
  [ -n "$build_home" ] || return 1
  gateway=$(d network inspect "${FS_NETWORK:-berthy-fakeservers}" --format '{{(index .IPAM.Config 0).Gateway}}') || return 1
  [ -n "$gateway" ] || return 1
  (
    cd "$SRC" || exit 1
    HOME="$build_home" CGO_ENABLED=0 "$GO" build -buildvcs=false -ldflags '-X main.defaultDir=/var/lib/kedgr-faketrivy' -o "$TRIVY_PRIVATE/archive/trivy" ./test/faketrivy
  ) || return 1
  TRIVY_BINARY_SHA=$(sha256sum "$TRIVY_PRIVATE/archive/trivy" | cut -d' ' -f1) || return 1
  tar -C "$TRIVY_PRIVATE/archive" -czf "$TRIVY_PRIVATE/trivy.tar.gz" trivy || return 1
  cp "$TRIVY_PRIVATE/trivy.tar.gz" "$TRIVY_PRIVATE/good.tar.gz" || return 1
  TRIVY_ARCHIVE_SHA=$(sha256sum "$TRIVY_PRIVATE/trivy.tar.gz" | cut -d' ' -f1) || return 1
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=kedgr-trivy-fixture \
    -addext "subjectAltName=IP:$gateway" -keyout "$TRIVY_PRIVATE/fixture.key" -out "$TRIVY_PRIVATE/fixture.crt" \
    >"$LOG/trivy-certificate.log" 2>&1 || return 1
  mkfifo "$TRIVY_PRIVATE/ready" || return 1
  python3 "$REPO/test/e2e/trivyfixture/controller.py" --root "$TRIVY_PRIVATE" --host "$gateway" --ready "$TRIVY_PRIVATE/ready" \
    >"$LOG/trivy-controller.log" 2>&1 &
  TRIVY_CONTROLLER_PID=$!
  ready=$(timeout 30 cat "$TRIVY_PRIVATE/ready") || return 1
  TRIVY_CLOCK_URL=$(jq -er .clock <<<"$ready") || return 1
  TRIVY_ASSET_URL=$(jq -er .asset <<<"$ready") || return 1
  TRIVY_BLOCK_ADDR=$(jq -er .block <<<"$ready") || return 1
  python3 - "$SRC" "$REPO/test/e2e/trivyfixture" "$TRIVY_PRIVATE" "$TRIVY_CLOCK_URL" "$TRIVY_ASSET_URL" "$TRIVY_ARCHIVE_SHA" "$TRIVY_BINARY_SHA" <<'PY' || return 1
import json
from pathlib import Path
import sys
src, templates, dest = map(Path, sys.argv[1:4])
replacements = dict(zip(["@CLOCK_URL@", "@ASSET_URL@", "@ARCHIVE_SHA@", "@BINARY_SHA@"], sys.argv[4:]))
overlay = {}
for name in ["pin.go", "clock.go"]:
    text = (templates / (name + ".txt")).read_text(encoding="utf-8")
    for key, value in replacements.items():
        text = text.replace(key, value)
    target = dest / name
    target.write_text(text, encoding="utf-8")
    overlay[str(src / "internal/trivy" / name)] = str(target)
assert len(overlay) == 2
(dest / "overlay.json").write_text(json.dumps({"Replace": overlay}), encoding="utf-8")
PY
  if [ -n "${1:-}" ]; then
    "$1" "$SRC" "$TRIVY_PRIVATE" || return 1
  fi
  TRIVY_KEDGR="$TRIVY_PRIVATE/kedgr"
  (
    cd "$SRC" || exit 1
    HOME="$build_home" CGO_ENABLED=0 "$GO" build -buildvcs=false -overlay "$TRIVY_PRIVATE/overlay.json" -o "$TRIVY_KEDGR" ./cmd/kedgr
  ) || return 1
  TRIVY_SERVERS=()
}

install_trivy_fixture() {
  local server=$1
  d cp "$TRIVY_PRIVATE/fixture.crt" "$server:/usr/local/share/ca-certificates/kedgr-trivy-fixture.crt" || return 1
  inside "$server" update-ca-certificates >"$LOG/trivy-ca-$server.log" 2>&1 || return 1
  inside "$server" install -d -m 0700 -o kedgr -g kedgr /var/lib/kedgr-faketrivy || return 1
  printf '%s\n' "$TRIVY_BLOCK_ADDR" | inside "$server" sh -c 'cat > /var/lib/kedgr-faketrivy/block.addr; chown kedgr:kedgr /var/lib/kedgr-faketrivy/block.addr' || return 1
  TRIVY_SERVERS+=("$server")
}

set_trivy_result() {
  local server=$1 mode=$2 findings=${3:-'[]'} generation
  generation=$(inside "$server" sh -c 'if [ -f /var/lib/kedgr-faketrivy/generation ]; then cat /var/lib/kedgr-faketrivy/generation; else echo 0; fi') || return 1
  [[ "$generation" =~ ^[0-9]+$ ]] || return 1
  TRIVY_GENERATION=$((generation+1))
  jq -cn --arg mode "$mode" --argjson findings "$findings" '{mode:$mode,findings:$findings}' |
    inside "$server" sh -c 'cat > /var/lib/kedgr-faketrivy/result.json; chown kedgr:kedgr /var/lib/kedgr-faketrivy/result.json' || return 1
  printf '%s\n' "$TRIVY_GENERATION" | inside "$server" sh -c 'cat > /var/lib/kedgr-faketrivy/generation; chown kedgr:kedgr /var/lib/kedgr-faketrivy/generation' || return 1
}

trivy_clock_state() { curl --noproxy '*' --max-time 20 -fsS "$TRIVY_CLOCK_URL/state"; }
trivy_clock_waiting() {
  local host state
  host=$(inside "$1" hostname) || return 1
  state=$(trivy_clock_state) || return 1
  jq -e --arg host "$host" --arg at "$2" '.waiters | any(.host == $host and .at == $at)' <<<"$state" >/dev/null
}

advance_trivy_slot() {
  local at=${1:-} now server
  if [ -z "$at" ]; then
    now=$(curl --noproxy '*' --max-time 20 -fsS "$TRIVY_CLOCK_URL/now") || return 1
    at=$(python3 - "$now" <<'PY'
from datetime import datetime, timedelta
import sys
now = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
at = now.replace(hour=2, minute=0, second=0, microsecond=0)
if at <= now:
    at += timedelta(days=1)
print(at.isoformat().replace("+00:00", "Z"))
PY
) || return 1
    for server in "${TRIVY_SERVERS[@]}"; do
      wait_trivy_state "scheduled worker on $server at $at" trivy_clock_waiting "$server" "$at" || return 1
    done
    TRIVY_SLOT=$at
  fi
  curl --noproxy '*' --max-time 20 -fsS --get --data-urlencode "at=$at" "$TRIVY_CLOCK_URL/advance" >/dev/null
}

trivy_report() { inside "$1" cat "${2:-/var/lib/kedgr/trivy}/state.json" | jq -ce .report; }
trivy_report_is() {
  local report
  report=$(trivy_report "$1" "${4:-/var/lib/kedgr/trivy}") || return 1
  jq -e --arg status "$2" --arg slot "$3" '.status == $status and .slot == $slot' <<<"$report" >/dev/null
}
wait_trivy_report() { wait_trivy_state "report $2 for $3" trivy_report_is "$@"; }
trivy_checks() { trivy_cli checks --json; }
trivy_cluster_checks() { trivy_cli checks --cluster --json; }
trivy_cluster_is() {
  local checks
  checks=$(trivy_cluster_checks) || return 1
  jq -e --arg name "trivy:${3:-scanner}" --arg state "$1" --arg detail "$2" '[.[] | select(.name == $name)] | length == 1 and all(.state == $state and (.detail | contains($detail)))' <<<"$checks" >/dev/null
}
trivy_check_is() {
  local checks
  checks=$(trivy_checks) || return 1
  jq -e --arg name "$1" --arg state "$2" --arg detail "${3:-}" '[.[] | select(.name == $name)] | length == 1 and all(.state == $state and (.detail | contains($detail)))' <<<"$checks" >/dev/null
}
trivy_invocations() {
  inside "$1" sh -c 'if [ -f /var/lib/kedgr-faketrivy/invocations.json ]; then cat /var/lib/kedgr-faketrivy/invocations.json; else printf "[]\n"; fi'
}
trivy_invocation_count() {
  local records
  records=$(trivy_invocations "$1") || return 1
  jq -er --arg kind "$2" --arg generation "${3:-}" '[.[] | select(($generation == "" or (.generation | tostring) == $generation) and (if $kind == "scan" then .image_id != "" elif $kind == "update" then .image_id == "" else true end))] | length' <<<"$records"
}
trivy_delivery_count() {
  local messages requests posts prefix
  if [ "$1" = webhook ]; then
    requests=$(hook_requests) || return 1
    posts=$(jq -ce --arg project "$PROJECT" --arg env "$ENVN" --arg name "$2" --arg state "$3" '[.[] | select(.method == "POST") | .body | fromjson | select(.kind == "check" and .project == $project and .environment == $env and .name == $name and .state == $state and (.text | contains($name)))]' <<<"$requests") || return 1
    jq -er 'length' <<<"$posts"
  else
    messages=$(tg_messages) || return 1
    case $3 in
      ok) prefix="✅ $PROJECT/$ENVN $2 recovered" ;;
      critical) prefix="🔴 $PROJECT/$ENVN $2: " ;;
      warning) prefix="🟠 $PROJECT/$ENVN $2: " ;;
      *) return 1 ;;
    esac
    jq -er --arg prefix "$prefix" --arg state "$3" '[.[] | select(if $state == "ok" then .text == $prefix else .text | startswith($prefix) end)] | length' <<<"$messages"
  fi
}
trivy_block_entered() {
  local state
  state=$(trivy_clock_state) || return 1
  jq -e '.entered > 0' <<<"$state" >/dev/null
}

trivy_cli() { local command=$1; shift; "$TRIVY_KEDGR" "$command" -e "$ENVN" --config "$TRIVY_CONFIG" "$@"; }
trivy_setup() {
  local label=$1 token token_env
  shift
  "$TRIVY_KEDGR" setup -e "$ENVN" --server scanner --binary "$TRIVY_KEDGR" --no-install-docker \
    --manifest-dir "$TRIVY_MANIFEST" --config "$TRIVY_CONFIG" --json "$@" </dev/null \
    >"$LOG/trivy-setup-$label.json" 2>"$LOG/trivy-setup-$label.stderr" || return 1
  jq -e '.ok' "$LOG/trivy-setup-$label.json" >/dev/null || return 1
  token=$(jq -er '.token // empty' "$LOG/trivy-setup-$label.json") || token=
  if [ -n "$token" ]; then
    token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$TRIVY_CONFIG") || return 1
    export "$token_env=$token"
  fi
}
trivy_deploy() {
  local version=()
  [ -z "${2:-}" ] || version=(--version "$2")
  trivy_cli deploy "$1" "${version[@]}" --manifest-dir "$TRIVY_MANIFEST" >"$LOG/trivy-deploy-$1.out" 2>&1 || return 1
  grep -Fq 'state: succeeded' "$LOG/trivy-deploy-$1.out"
}

trivy_begin() {
  TRIVY_STARTED=$SECONDS
  TRIVY_CONTROLLER_PID=
  trap trivy_cleanup EXIT
  start_server "$server_a" || return 1
  build_trivy_fixture "${1:-}" || return 1
  TRIVY_CONFIG="$private/cli.json"
  TRIVY_MANIFEST="$private/manifest"
  export KEDGR_CONFIG="$TRIVY_CONFIG" KEDGR_TOKEN_STORE=none
  local ip
  ip=$(bash "$fixture" ip "$server_a") || return 1
  [ -n "$ip" ] || return 1
  mkdir -p "$TRIVY_MANIFEST" || return 1
  cat >"$TRIVY_MANIFEST/kedgr.yml" <<YML
project: $PROJECT
servers:
  scanner:
    ssh: ops@$server_a
    address: $ip
    agent: true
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
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
  twin:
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
  side:
    kind: compose
    file: compose.yml
YML
  cat >"$TRIVY_MANIFEST/compose.yml" <<YML
services:
  svc:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 2s
      retries: 3
YML
}
