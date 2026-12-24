#!/bin/bash
# Kedgr APIs use a second address while Swarm and application placement keep the first.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077
start_seconds=$SECONDS

TWO_SERVERS_NAME="kedgr-address"
. "$(dirname "$0")/../two-servers.sh"
export HOME="$FS_HOME"

address_cleanup() {
  local rc=$? cleanup_rc=0
  trap - EXIT
  (two_servers_cleanup "$rc") || cleanup_rc=$?
  printf 'MEASURED 113-kedgr-address %s seconds (including owned-fixture cleanup)\n' "$((SECONDS - start_seconds))"
  exit "$cleanup_rc"
}
trap address_cleanup EXIT

pg_box=$server_a
api1_box=$server_b
start_server "$pg_box" || die "cannot start pg"
start_server "$api1_box" || die "cannot start api1"
ip_pg=$(bash "$fixture" ip "$pg_box") || die "cannot read pg address"
ip_api1=$(bash "$fixture" ip "$api1_box") || die "cannot read api1 address"
kedgr_pg=$(bash "$fixture" second-address "$pg_box") || die "cannot attach pg's second address"
kedgr_api1=$(bash "$fixture" second-address "$api1_box") || die "cannot attach api1's second address"
[ -n "$ip_pg" ] && [ -n "$ip_api1" ] && [ -n "$kedgr_pg" ] && [ -n "$kedgr_api1" ] || die "empty server address"
[ "$ip_pg" != "$kedgr_pg" ] && [ "$ip_api1" != "$kedgr_api1" ] || die "second addresses must differ"

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot create manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }
write_manifest() {
  local pg_key=
  [ "$1" != moved ] || pg_key="    kedgr_address: $kedgr_pg"
  # The repository is preloaded by setup.sh into this run's private registry.
  cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
servers:
  pg:
    ssh: ops@$pg_box
    address: $ip_pg
$pg_key
    agent: true
  api1:
    ssh: ops@$api1_box
    address: $ip_api1
    kedgr_address: $kedgr_api1
apps:
  web:
    kind: image
    image: $REG/e2e/web
    placement:
      server: api1
    roles:
      web:
        replicas: 1
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
}
write_manifest initial || die "cannot write initial manifest"
pass "step 1: pg address=$ip_pg (agent); api1 address=$ip_api1 kedgr_address=$kedgr_api1; second pg address=$kedgr_pg"

setup_all() {
  "$BIN" setup -e "$ENVN" --binary "$BIN" --no-install-docker --manifest-dir "$mdir" --config "$cfg" --json </dev/null \
    >"$private/setup-$1.json" 2>"$LOG/kedgr-address-setup-$1.stderr" || {
      jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup-$1.json" >&2
      die "setup $1 failed"
    }
  jq -se 'length == 2 and ([.[].server] == ["pg","api1"]) and all(.[]; .ok and (.steps | length > 0) and all(.steps[]; .status == "ok" or .status == "changed" or .status == "skipped"))' \
    "$private/setup-$1.json" >/dev/null || die "setup $1 did not complete both servers"
}
setup_all initial
token=$(jq -ser '.[] | select(.server == "pg") | .token | select(startswith("bty."))' "$private/setup-initial.json") || die "setup returned no admin token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env | select(length > 0)' "$cfg") || die "config names no token variable"
export "$token_env=$token"
unset token
node_listen=$(inside "$api1_box" cat /etc/kedgr/node.json </dev/null | jq -er '.listen | select(length > 0)') || die "cannot read node listen"
[ "$node_listen" = "$kedgr_api1:7711" ] || die "node listens on $node_listen"
listeners=$(complete_listing inside "$api1_box" ss -H -ltn | awk '$4 ~ /:7711$/ { print $4 }') || die "cannot list node sockets"
[ "$listeners" = "$kedgr_api1:7711" ] || die "unexpected 7711 listeners: $listeners"
node_id=$(inside "$api1_box" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read api1 node ID"
[[ "$node_id" =~ ^[a-z0-9]+$ ]] || die "expected exactly one non-empty api1 node ID"
swarm_ip=$(inside "$pg_box" docker node inspect --format '{{.Status.Addr}}' "$node_id" </dev/null) || die "cannot inspect api1 Swarm address"
[ "$swarm_ip" = "$ip_api1" ] || die "Swarm advertises $swarm_ip instead of $ip_api1"
cli doctor --json </dev/null >"$LOG/kedgr-address-doctor-baseline.json" 2>"$LOG/kedgr-address-doctor-baseline.stderr" || die "baseline doctor failed"
# oom_kills follows the whole host, so another run can turn it to a warning between the two readings.
baseline_not_ok=$(jq -ce '[.checks[] | select(.ok == false and .name != "oom_kills") | .name] | sort' "$LOG/kedgr-address-doctor-baseline.json") || die "cannot read baseline check names"
pass "step 2: setup pg/api1 ok; node.json and only 7711 socket=$node_listen; api1 Swarm Status.Addr=$swarm_ip node=$node_id"
pass "step 2: baseline not-ok checks=$baseline_not_ok"

cd "$mdir" || die "cannot enter manifest directory"
cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null >"$LOG/kedgr-address-deploy.out" 2>&1 || {
  cat "$LOG/kedgr-address-deploy.out" >&2
  die "deploy on api1 failed"
}
grep -Fq 'state: succeeded' "$LOG/kedgr-address-deploy.out" || die "deploy did not report terminal success"
ps_json=$(cli ps --json </dev/null) || die "ps failed after deploy"
jq -e '[.[] | select(.app_key == "web") | .roles[].replicas[] | select(.state == "running" and .health == "healthy" and .server == "api1")] | length == 1' <<<"$ps_json" >/dev/null || die "web is not healthy on api1"
service="$PROJECT-$ENVN-web-web"
container_id=$(complete_listing inside "$api1_box" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$service") || die "cannot list api1 containers"
[[ "$container_id" =~ ^[a-f0-9]{64}$ ]] || die "expected exactly one non-empty running web container ID on api1"
pass "step 3: deploy state: succeeded; one healthy web replica on api1 container=$container_id"

cli doctor --json </dev/null >"$LOG/kedgr-address-doctor-deployed.json" 2>"$LOG/kedgr-address-doctor-deployed.stderr" || die "doctor after deploy failed"
servers_detail=$(jq -er '[.checks[] | select(.name == "servers")] | select(length == 1) | .[0] | select(.ok) | .detail' "$LOG/kedgr-address-doctor-deployed.json") || die "servers check is not ok"
[ "$servers_detail" = 'api1 current, pg agent' ] || die "unexpected servers check: $servers_detail"
not_ok=$(jq -ce '[.checks[] | select(.ok == false and .name != "oom_kills") | .name] | sort' "$LOG/kedgr-address-doctor-deployed.json") || die "cannot read deployed check names"
[ "$not_ok" = "$baseline_not_ok" ] || die "not-ok checks changed: before=$baseline_not_ok after=$not_ok"
pass "step 4: doctor exit 0; servers ok: $servers_detail; not-ok checks unchanged=$not_ok"

old_listen=$(inside "$pg_box" cat /etc/kedgr/agent.json </dev/null | jq -er '.listen | select(length > 0)') || die "cannot read original agent listen"
[ "$old_listen" = "$ip_pg:7710" ] || die "unexpected original listen $old_listen"
write_manifest moved || die "cannot add pg kedgr_address"
code=0
"$BIN" setup -e "$ENVN" --server pg --binary "$BIN" --no-install-docker --manifest-dir "$mdir" --config "$cfg" --json </dev/null \
  >"$private/setup-refused.json" 2>"$LOG/kedgr-address-refusal.stderr" || code=$?
[ "$code" -eq 1 ] || die "moving an agent through setup returned $code, expected 1"
refusal="the agent listens on $old_listen, not on the manifest's kedgr_address $kedgr_pg: setup does not move the agent; see \"Move the agent API to kedgr_address\" in the user guide"
jq -e --arg want "$refusal" '.ok == false and .steps[-1].step == "check" and .steps[-1].status == "failed" and .steps[-1].detail == $want' \
  "$private/setup-refused.json" >/dev/null || die "setup did not give the exact M-A4 refusal"
after_listen=$(inside "$pg_box" cat /etc/kedgr/agent.json </dev/null | jq -er '.listen | select(length > 0)') || die "cannot read listen after refusal"
[ "$after_listen" = "$old_listen" ] || die "refused setup changed listen"
pass "step 5: setup exit 1, check: $refusal; agent listen unchanged=$after_listen"

config=$(inside "$pg_box" cat /etc/kedgr/agent.json </dev/null) || die "cannot read agent configuration for hand move"
printf '%s\n' "$config" | jq --arg listen "$kedgr_pg:7710" '.listen=$listen' |
  inside "$pg_box" sh -ec 'cat > /etc/kedgr/agent.json; chown kedgr:kedgr /etc/kedgr/agent.json; chmod 0600 /etc/kedgr/agent.json' || die "cannot hand-edit agent listen"
unset config
inside "$pg_box" systemctl restart kedgr.service </dev/null || die "cannot restart moved agent"
wait_for "agent at its Kedgr address" curl --noproxy '*' -fsS -o /dev/null "http://$kedgr_pg:7710/healthz" || die "moved agent did not answer"
setup_all moved
url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url | select(length > 0)' "$cfg") || die "cannot read updated CLI URL"
[ "$url" = "http://$kedgr_pg:7710" ] || die "CLI URL did not move: $url"
cli doctor --json </dev/null >"$LOG/kedgr-address-doctor-moved.json" 2>"$LOG/kedgr-address-doctor-moved.stderr" || die "doctor failed at new URL"
ps_json=$(cli ps --json </dev/null) || die "ps failed at new URL"
jq -e '[.[] | select(.app_key == "web") | .roles[].replicas[] | select(.state == "running" and .health == "healthy" and .server == "api1")] | length == 1' <<<"$ps_json" >/dev/null || die "web disappeared after agent move"
pass "step 6: hand move and setup pg/api1 ok; CLI URL=$url; doctor exit 0; ps lists healthy web on api1"

cli remove web </dev/null >"$LOG/kedgr-address-remove.out" 2>&1 || { cat "$LOG/kedgr-address-remove.out" >&2; die "remove web failed"; }
pass "step 7: remove web exit 0 after terminal event; api1 placement released"

KEDGR_CONFIG="$cfg" "$BIN" setup -e "$ENVN" --server api1 --leave --manifest-dir "$mdir" --json </dev/null \
  >"$LOG/kedgr-address-leave.json" 2>"$LOG/kedgr-address-leave.stderr" || {
    cat "$LOG/kedgr-address-leave.stderr" >&2
    jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$LOG/kedgr-address-leave.json" >&2
    die "api1 leave failed"
  }
jq -e '.ok' "$LOG/kedgr-address-leave.json" >/dev/null || die "leave did not report success"
servers=$(complete_listing cli server list --json) || die "cannot list servers after leave"
jq -e 'type == "array" and ([.[].name] | sort == ["pg"])' <<<"$servers" >/dev/null || die "successful server listing still names api1 or lost pg: $servers"
printf '%s\n' "$servers" >"$LOG/kedgr-address-servers-after-leave.json"
nodes=$(complete_listing inside "$pg_box" docker node ls --format '{{.ID}}') || die "cannot list Swarm nodes after leave"
[ -n "$nodes" ] || die "empty Swarm node listing after leave"
if grep -Fxq -- "$node_id" <<<"$nodes"; then die "api1 is still in the Swarm"; fi
pass "step 8: api1 leave exit 0; successful server list names only pg; Swarm listing excludes $node_id"
finish
