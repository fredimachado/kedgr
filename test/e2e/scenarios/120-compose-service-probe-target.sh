#!/bin/bash
# Service probes distinguish Compose projects sharing web, follow remote placement and use a running replica.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="compose service probe target"
. "$(dirname "$0")/../two-servers.sh"
export HOME="$FS_HOME"

start_server "$server_a"
start_server "$server_b"
ip_a=$(bash "$fixture" ip "$server_a") || die "cannot find A's address"
ip_b=$(bash "$fixture" ip "$server_b") || die "cannot find B's address"
inside "$server_a" docker swarm init --advertise-addr "$ip_a" >/dev/null </dev/null || die "cannot init A's Swarm"
inside "$server_a" docker swarm join-token -q worker </dev/null |
  inside "$server_b" sh -c 'read -r token && exec docker swarm join --advertise-addr "$1" --token "$token" "$2:2377"' sh "$ip_b" "$ip_a" >/dev/null ||
  die "B could not join A's Swarm"
node_b=$(inside "$server_b" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read B's node ID"
node_ready() { [ "$(inside "$server_a" docker node inspect --format '{{.Status.State}}' "$node_b" </dev/null)" = ready ]; }
wait_for "B as a ready Swarm node" node_ready || die "B did not become ready"
inside "$server_a" docker node update --label-add kedgr.server=b "$node_b" >/dev/null </dev/null || die "cannot label B"

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot make the manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }
# Service probes belong to app releases; apply alone does not install them.
cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
network: $NETWORK
servers:
  a:
    ssh: ops@$server_a
    address: $ip_a
    agent: true
  b:
    ssh: ops@$server_b
    address: $ip_b
apps:
  alpha:
    kind: compose
    file: alpha.yml
    placement: {server: b}
  beta:
    kind: compose
    file: beta.yml
    placement: {server: a}
  gamma:
    kind: compose
    file: gamma.yml
    placement: {server: a}
probes:
  alpha_named:
    service: {app: alpha, role: web, port: 80}
    interval: 5s
    timeout: 2s
    failures: 1
  alpha_only:
    service: {app: alpha, port: 80}
    interval: 5s
    timeout: 2s
    failures: 1
  beta_web:
    service: {app: beta, role: web, port: 80}
    interval: 5s
    timeout: 2s
    failures: 1
  gamma_web:
    service: {app: gamma, role: web, port: 80, path: /}
    interval: 5s
    timeout: 2s
    failures: 1
YML
for app in alpha beta gamma; do
  cat >"$mdir/$app.yml" <<YML
services:
  web:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    networks: [env]
YML
  case $app in
    alpha) echo "    container_name: $PROJECT-$ENVN-alpha-custom" >>"$mdir/$app.yml" ;;
    beta) echo '    entrypoint: ["tail", "-f", "/dev/null"]' >>"$mdir/$app.yml" ;;
    gamma) printf '    restart: "no"\n    deploy:\n      replicas: 2\n' >>"$mdir/$app.yml" ;;
  esac
  cat >>"$mdir/$app.yml" <<'YML'
networks:
  env:
    external: true
    name: ${KEDGR_NETWORK}
YML
done

"$BIN" setup -e "$ENVN" --server a --binary "$BIN" --no-install-docker \
  --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup.json" 2>"$LOG/compose-probe-setup.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup.json" >&2; die "setup failed on A"; }
token=$(jq -er '.token | select(startswith("bty."))' "$private/setup.json") || die "setup returned no token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg") || die "the config names no token variable"
export "$token_env=$token"

# The remote node serves Docker for the app's placement, as in scenario 105.
inside "$server_b" sh -c 'cat > /usr/local/bin/kedgr && chmod 755 /usr/local/bin/kedgr' <"$BIN" || die "cannot copy kedgr to B"
inside "$server_b" sh -ec 'useradd --system --no-create-home --shell /usr/sbin/nologin kedgr; usermod -aG docker kedgr' </dev/null || die "cannot add B's kedgr user"
inside "$server_a" systemctl stop kedgr </dev/null || die "cannot stop the agent"
digest=$(inside "$server_a" setpriv --reuid=kedgr --regid=kedgr --init-groups \
  /usr/local/bin/kedgr agent server-register "$node_b" "$ip_b:7711" </dev/null) || die "cannot register B"
printf '{"listen":"%s:7711","token_digest":"%s"}\n' "$ip_b" "${digest#sha256:}" |
  inside "$server_b" sh -ec 'install -d -m 755 /etc/kedgr; umask 027; cat > /etc/kedgr/node.json; chgrp kedgr /etc/kedgr/node.json' || die "cannot write B's node config"
inside "$server_b" systemd-run --quiet --unit kedgr-node-e2e --uid kedgr --gid kedgr \
  -p StateDirectory=kedgr-node -p StateDirectoryMode=0700 /usr/local/bin/kedgr node --config /etc/kedgr/node.json </dev/null || die "cannot start B's node"
node_listening() { [ "$(inside "$server_a" curl -s -o /dev/null -w '%{http_code}' "http://$ip_b:7711/v1.44/swarm" </dev/null)" = 401 ]; }
wait_for "B's node" node_listening || die "B's node did not answer"
inside "$server_a" systemctl start kedgr </dev/null || die "cannot start the agent"
wait_for "the agent" curl_local -fsS -o /dev/null "http://$ip_a:7710/healthz" || die "the agent did not answer"
cd "$mdir" || die "cannot enter the manifest directory"
for app in alpha beta gamma; do
  cli deploy "$app" --manifest-dir "$mdir" >"$LOG/compose-probe-deploy-$app.out" 2>&1 || die "cannot deploy $app"
done

# Each assertion reads one successful JSON listing; wait_for supplies polling and a failure-only watchdog.
check_state() {
  checks=$(cli checks --json </dev/null) || return 1
  jq -e --arg n "probe:$1" --arg s "$2" '[.[] | select(.name == $n)] | length == 1 and .[0].state == $s' <<<"$checks" >/dev/null
}
# Extend lib.sh's polling helper to the monitor's rebuild window, with an elapsed-time deadline.
poll_until() {
  local deadline=$((SECONDS + $1))
  shift
  while [ "$SECONDS" -lt "$deadline" ]; do
    wait_for "$@" 2>/dev/null && return 0
  done
  return 1
}
assert_probe() {
  local name=$1 want=$2 got
  if poll_until 180 "probe:$name=$want" check_state "$name" "$want"; then
    pass "$name reaches $want"
  else
    printf '%s\n' "$checks" >"$LOG/compose-probe-$name.json"
    got=$(jq -r --arg n "probe:$name" '.[] | select(.name == $n) | .state' <<<"$checks") || die "invalid checks JSON"
    fail "$name reaches $want" "want '$want', got '$got'"
  fi
}
probes_installed() {
  checks=$(cli checks --json </dev/null) || return 1
  jq -e '[.[] | .name | select(startswith("probe:"))] | sort ==
    ["probe:alpha_named", "probe:alpha_only", "probe:beta_web", "probe:gamma_web"]' <<<"$checks" >/dev/null
}
poll_until 180 "all deployed service probes" probes_installed || die "deploys did not install all four service probes"
assert_probe alpha_named ok
assert_probe alpha_only ok
assert_probe beta_web critical

# A single complete listing proves both replica identities and states before any stop or start.
gamma_project="$PROJECT-$ENVN-gamma"
gamma=$(complete_listing inside "$server_a" docker ps -a --filter "label=com.docker.compose.project=$gamma_project" \
  --filter label=com.docker.compose.service=web \
  --format '{{.Label "com.docker.compose.container-number"}} {{.ID}} {{.State}}') || die "cannot list gamma's containers"
[ "$(wc -l <<<"$gamma")" -eq 2 ] || die "gamma does not have two replicas"
replica1=$(awk '$1 == "1" && $3 == "running" {print $2}' <<<"$gamma")
replica2=$(awk '$1 == "2" && $3 == "running" {print $2}' <<<"$gamma")
[[ "$replica1" =~ ^[0-9a-f]+$ && "$replica2" =~ ^[0-9a-f]+$ ]] || die "gamma does not have running replicas 1 and 2: $gamma"
pass "gamma starts with two running replicas"
assert_gamma_states() {
  local listing
  listing=$(complete_listing inside "$server_a" docker ps -a --filter "label=com.docker.compose.project=$gamma_project" \
    --format '{{.ID}} {{.State}}') || die "cannot list gamma's states"
  expect_eq "gamma replicas are $1 and $2" \
    "$(printf '%s %s\n%s %s' "$replica1" "$1" "$replica2" "$2" | sort)" "$(sort <<<"$listing")"
}
replica_running() {
  local listing
  listing=$(complete_listing inside "$server_a" docker ps --format '{{.ID}}') || return 1
  grep -Fxq -- "$1" <<<"$listing"
}
# No readiness client sends HTTP here: a request in this window must come from gamma_web's helper.
has_request() {
  requests=$(inside "$server_a" docker logs --since "$2" "$1" </dev/null 2>&1) || return 1
  grep -Eq '"GET / HTTP/1\.[01]" 200 ' <<<"$requests"
}
assert_gamma_request() {
  local replica=$1 since=$2 label=$3
  if poll_until 180 "$label's HTTP request" has_request "$replica" "$since"; then
    assert_probe gamma_web ok
    pass "$label receives the gamma_web request"
  else
    printf '%s\n' "$requests" >"$LOG/compose-probe-$label.log"
    fail "$label receives the gamma_web request" "no GET / after the replica change within 180s"
  fi
}

t1=$(inside "$server_a" date -u +%Y-%m-%dT%H:%M:%S.%NZ </dev/null) || die "cannot read A's clock"
inside "$server_a" docker stop "$replica2" >/dev/null </dev/null || die "cannot stop replica 2"
assert_gamma_states running exited
assert_gamma_request "$replica1" "$t1" gamma_r1_running

inside "$server_a" docker start "$replica2" >/dev/null </dev/null || die "cannot start replica 2"
wait_for "gamma replica 2 running" replica_running "$replica2" || die "replica 2 did not start"
t2=$(inside "$server_a" date -u +%Y-%m-%dT%H:%M:%S.%NZ </dev/null) || die "cannot read A's clock again"
inside "$server_a" docker stop "$replica1" >/dev/null </dev/null || die "cannot stop replica 1"
assert_gamma_states exited running
assert_gamma_request "$replica2" "$t2" gamma_r2_running

inside "$server_a" docker stop "$replica2" >/dev/null </dev/null || die "cannot stop replica 2 again"
assert_gamma_states exited exited
assert_probe gamma_web critical

finish
