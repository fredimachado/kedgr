#!/bin/bash
# 103-remote-host runs one environment on two servers joined in one Swarm: the agent on s1 reaches s2's Docker through a
# kedgr node registered by hand. The fixture first checks that an overlay network carries traffic between the two
# servers' nested Docker daemons (C9), which every later step depends on. Then the CLI lists both servers and the node's
# state, places replicas on s2 and reads their health, logs, exec, a job, a failed deploy's evidence and stats there; the
# node refuses a request without its token, a container outside Kedgr's scope and a route outside its allowlist; and a
# stopped node makes s2 unreachable without stopping the agent's reads.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="remote host"
. "$(dirname "$0")/../two-servers.sh"
# two-servers.sh already isolates HOME; run.sh looks for this line in every scenario that runs setup.
export HOME="$FS_HOME"
# The background log follow of step 8 is this run's; teardown ends and reaps it before the servers go.
follow_pid=
remote_cleanup() {
  local rc=$?
  if [ -n "$follow_pid" ]; then
    kill "$follow_pid" 2>/dev/null || :
    wait "$follow_pid" 2>/dev/null || :
  fi
  two_servers_cleanup "$rc"
}
trap remote_cleanup EXIT
s1=$server_a
s2=$server_b
start_server "$s1"
start_server "$s2"
ip1=$(bash "$fixture" ip "$s1") || die "cannot find s1's address"
ip2=$(bash "$fixture" ip "$s2") || die "cannot find s2's address"
web="$REG/e2e/web@$WEB_V1_DIGEST"

# The two daemons form one Swarm. The worker token goes from s1 to s2 through a pipe, never through a variable or a log.
inside "$s1" docker swarm init --advertise-addr "$ip1" >/dev/null </dev/null || die "cannot init s1's Swarm"
inside "$s1" docker swarm join-token -q worker </dev/null |
  inside "$s2" sh -c 'read -r token && exec docker swarm join --advertise-addr "$1" --token "$token" "$2:2377"' sh "$ip2" "$ip1" >/dev/null ||
  die "s2 could not join s1's Swarm"
node1=$(inside "$s1" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s1's node ID"
node2=$(inside "$s2" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s2's node ID"
s2_ready() { [ "$(inside "$s1" docker node inspect --format '{{.Status.State}}' "$node2" </dev/null)" = ready ]; }
wait_for "s2 as a ready Swarm node" s2_ready || die "s2 did not become a ready node of s1's Swarm"

# Check C9: an attachable overlay carries ping and TCP from a container on s2 to one on s1. Everything here lives inside
# this run's two servers, and is removed before setup runs.
c9_net="$PROJECT-$ENVN-c9-$nonce"
c9_a="$PROJECT-$ENVN-c9a-$nonce"
c9_b="$PROJECT-$ENVN-c9b-$nonce"
inside "$s1" docker network create --driver overlay --attachable --opt encrypted "$c9_net" >/dev/null </dev/null || die "cannot create the C9 overlay"
inside "$s1" docker run -d --quiet --name "$c9_a" --network "$c9_net" "$web" >/dev/null </dev/null || die "cannot run the C9 container on s1"
inside "$s2" docker run -d --quiet --name "$c9_b" --network "$c9_net" "$web" >/dev/null </dev/null || die "cannot run the C9 container on s2"
addr_a=$(inside "$s1" docker inspect --format "{{(index .NetworkSettings.Networks \"$c9_net\").IPAddress}}" "$c9_a" </dev/null)
[ -n "$addr_a" ] || die "the s1 container has no address on the overlay"
c9_ping() { inside "$s2" docker exec "$c9_b" ping -c 1 -W 2 "$addr_a" </dev/null; }
c9_tcp() { inside "$s2" docker exec "$c9_b" wget -q -O /dev/null -T 5 "http://$addr_a/" </dev/null; }
if wait_for "ping over the overlay" c9_ping; then pass "C9: s2 pings s1 over the overlay"; else fail "C9: s2 pings s1 over the overlay" "no reply from $addr_a"; fi
if wait_for "TCP over the overlay" c9_tcp; then pass "C9: s2 reaches nginx on s1 over the overlay"; else fail "C9: s2 reaches nginx on s1 over the overlay" "no answer from $addr_a:80"; fi
if [ "$E2E_FAILS" -ne 0 ]; then
  inside "$s1" ip -d link show >"$LOG/remote-host-c9-s1-links.txt" 2>&1 </dev/null || :
  inside "$s2" ip -d link show >"$LOG/remote-host-c9-s2-links.txt" 2>&1 </dev/null || :
  inside "$s2" docker network inspect "$c9_net" >"$LOG/remote-host-c9-s2-network.json" 2>&1 </dev/null || :
  finish
fi
inside "$s2" docker rm -f "$c9_b" >/dev/null </dev/null || die "cannot remove the C9 container on s2"
inside "$s1" docker rm -f "$c9_a" >/dev/null </dev/null || die "cannot remove the C9 container on s1"
inside "$s1" docker network rm "$c9_net" >/dev/null </dev/null || die "cannot remove the C9 overlay"

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" "$private/empty" || die "cannot make the manifest directories"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }
# wait_until WHAT COMMAND [ARGS]: wait_for's 15 s, up to eight times, for an event Swarm or a collector takes longer to
# reach. It waits for the event, not for a fixed time.
wait_until() {
  local what=$1 round
  shift
  for round in 1 2 3 4 5 6 7 8; do
    if wait_for "$what (round $round)" "$@" 2>/dev/null; then return 0; fi
  done
  echo "$what did not happen" >&2
  return 1
}
# manifest [LINES]: web with four replicas on whichever servers Swarm picks, LINES added to its role, and an on-demand job.
manifest() {
  local lines=${1:-}
  cat > "$mdir/kedgr.yml" <<YML
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    deploy:
      start_attempts: 1
    roles:
      main:
        replicas: 4
$lines
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
jobs:
  probe:
    app: web
    command: ["true"]
YML
}

# Step 2: setup on s1 only.
"$BIN" setup -e "$ENVN" --project "$PROJECT" --host "ops@$s1" --listen "$ip1:7710" --binary "$BIN" --no-install-docker \
  --manifest-dir "$private/empty" --config "$cfg" --json </dev/null >"$private/setup.json" 2>"$LOG/remote-host-setup.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup.json" >&2; die "setup failed on s1"; }
token=$(jq -er '.token | select(startswith("bty."))' "$private/setup.json") || die "setup returned no token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg") || die "the config names no token variable"
export "$token_env=$token"
pass "setup on s1"

# Step 3, by hand: kedgr on s2, run by a kedgr user that may use Docker.
inside "$s2" sh -c 'cat > /usr/local/bin/kedgr && chmod 755 /usr/local/bin/kedgr' <"$BIN" || die "cannot copy kedgr to s2"
inside "$s2" sh -ec 'useradd --system --no-create-home --shell /usr/sbin/nologin kedgr; usermod -aG docker kedgr' </dev/null ||
  die "cannot add the kedgr user to s2"

# Step 4, by hand: register s2 on the stopped agent, read its token for step 12, and start s2's node.
cluster_dir=/var/lib/kedgr/cluster
as_kedgr() { inside "$s1" setpriv --reuid=kedgr --regid=kedgr --init-groups "$@" </dev/null; }
inside "$s1" sh -c 'cat > /usr/local/bin/fixture-cluster && chmod 755 /usr/local/bin/fixture-cluster' <"$CLUSTER_BIN" ||
  die "cannot copy fixture-cluster to s1"
inside "$s1" systemctl stop kedgr </dev/null || die "cannot stop the agent"
digest=$(as_kedgr /usr/local/bin/kedgr agent server-register "$node2" "$ip2:7711") || die "server-register failed"
digest=${digest#sha256:}
node_token=$(as_kedgr /usr/local/bin/fixture-cluster server-token "$cluster_dir/state/state.db" "$node2" "$cluster_dir/key") ||
  die "cannot read s2's node token"
[ -n "$node_token" ] || die "s2's node token is empty"
printf '{"listen":"%s:7711","token_digest":"%s"}\n' "$ip2" "$digest" |
  inside "$s2" sh -ec 'install -d -m 755 /etc/kedgr; umask 027; cat > /etc/kedgr/node.json; chgrp kedgr /etc/kedgr/node.json' ||
  die "cannot write s2's node.json"
start_node() {
  inside "$s2" systemctl reset-failed kedgr-node-e2e >/dev/null 2>&1 </dev/null || :
  inside "$s2" systemd-run --quiet --unit kedgr-node-e2e --uid kedgr --gid kedgr -p StateDirectory=kedgr-node -p StateDirectoryMode=0700 \
    /usr/local/bin/kedgr node --config /etc/kedgr/node.json </dev/null
}
# The node is up when it refuses a request without its token.
node_listening() { [ "$(inside "$s1" curl -s -o /dev/null -w '%{http_code}' "http://$ip2:7711/v1.44/swarm" </dev/null)" = 401 ]; }
start_node || die "cannot start s2's node"
wait_for "s2's node" node_listening || die "s2's node did not answer"
inside "$s1" systemctl start kedgr </dev/null || die "cannot start the agent"
wait_for "the agent" curl_local -fsS -o /dev/null "http://$ip1:7710/healthz" || die "the agent did not answer /healthz"

# Step 5: both servers, and s2's node current.
node_of_s2() { cli server list --json </dev/null | jq -r --arg s "$s2" '.[] | select(.name == $s) | .node'; }
out=$(cli server list --json </dev/null 2>&1); code=$?
expect_code "server list answers" 0 "$code" "$out"
expect_eq "server list shows s1 and s2" "$(printf '%s\n%s' "$s1" "$s2" | sort | paste -sd ' ')" "$(jq -r '[.[].name] | sort | join(" ")' <<<"$out" 2>&1)"
expect_eq "s2's node is current" current "$(jq -r --arg s "$s2" '.[] | select(.name == $s) | .node' <<<"$out" 2>&1)"

# Step 6: four replicas, at least one on s2, every running one healthy.
cd "$mdir" || die "cannot enter the manifest directory"
manifest
out=$(cli deploy web --version "$WEB_V1_DIGEST" </dev/null 2>&1); code=$?
expect_code "deploy web on two servers" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
running() { cli ps --json </dev/null | jq -c '[.[] | select(.app_key == "web") | .roles[].replicas[] | select(.state == "running")]'; }
replicas=$(running) || die "ps --json failed"
printf '%s\n' "$replicas" >"$LOG/remote-host-replicas.json"
expect_eq "four running replicas" 4 "$(jq length <<<"$replicas")"
expect_eq "a replica runs on s2" true "$(jq --arg s "$s2" 'any(.[]; .server == $s)' <<<"$replicas")"
expect_eq "every running replica is healthy" true "$(jq 'all(.[]; .health == "healthy")' <<<"$replicas")"
replica=$(jq -r --arg s "$s2" '[.[] | select(.server == $s)][0].container_id // empty' <<<"$replicas")
[ -n "$replica" ] || die "no replica on s2 to read"

# Steps 7 and 8: a request made inside s2's replica shows in its logs, read through the node, and in a follow.
request_on_s2() { inside "$s2" docker exec "$replica" wget -q -O /dev/null "http://127.0.0.1/?$1" </dev/null; }
first="kedgr-103-$PROJECT-$ENVN-first"
second="kedgr-103-$PROJECT-$ENVN-second"
request_on_s2 "$first" || die "cannot make a request inside s2's replica"
logged() { cli logs web --replica "$replica" --tail 50 </dev/null | grep -F >/dev/null "GET /?$first HTTP"; }
if wait_for "the request's log line" logged; then pass "logs --replica reads s2's replica"; else fail "logs --replica reads s2's replica" "no line for $first"; fi
# The binary itself goes to the background, not the cli function: $! is then kedgr's own PID, which the kill ends.
"$BIN" logs -e "$ENVN" --config "$cfg" web --replica "$replica" -f </dev/null >"$private/follow.out" 2>&1 &
follow_pid=$!
followed() { grep -Fq "GET /?$1 HTTP" "$private/follow.out"; }
wait_for "the follow's first line" followed "$first" || fail "logs -f streams s2's replica" "the follow never showed $first"
request_on_s2 "$second" || die "cannot make the second request inside s2's replica"
if wait_for "the followed request" followed "$second"; then pass "logs -f shows a new line from s2"; else fail "logs -f shows a new line from s2" "no line for $second"; fi
kill "$follow_pid" 2>/dev/null || :
wait "$follow_pid" 2>/dev/null
follow_pid=

# Step 9: with s1 drained, every replica runs on s2, and exec runs there. A job of an image app runs in a container of
# its own on the agent's server, s1, attached to the environment's overlay; Docker refuses that attachment on a drained
# node, so the job and kedgr run say so and leave no container, and the job runs once s1 is active again. Swarm does not
# move the replicas back, so none runs on s1 then.
all_on_s2() { running | jq -e --arg s "$s2" 'length == 4 and all(.[]; .server == $s and .health == "healthy")' >/dev/null; }
inside "$s1" docker node update --availability drain "$node1" >/dev/null </dev/null || die "cannot drain s1"
wait_until "every replica on s2" all_on_s2 || fail "draining s1 moves every replica to s2" "$(running)"
out=$(cli exec web -- wget -q -O - "http://127.0.0.1/?kedgr-103-exec" </dev/null 2>&1); code=$?
expect_code "exec runs in a replica on s2" 0 "$code" "$out"
drained="server $s1 is drained, and Docker lets no container join the environment's network there; activate it with kedgr server activate $s1"
refused_drained() {
  local what=$1
  shift
  out=$(cli "$@" </dev/null 2>&1); code=$?
  expect_code "$what is refused while s1 is drained" 1 "$code" "$out"
  if grep -Fq "$drained" <<<"$out"; then pass "$what says s1 is drained"; else fail "$what says s1 is drained" "$out"; fi
}
refused_drained "a job of web" job run probe
refused_drained "kedgr run" run web -- true
oneoffs=$(complete_listing inside "$s1" docker ps -a --format '{{.Names}}' --filter label=kedgr.oneoff) || die "cannot list s1's one-off containers"
expect_eq "the refused commands left no container on s1" "" "$oneoffs"
# A readiness check needs the overlay helper on s1, which Docker attaches to no overlay now. With none running, a deploy
# with readiness is refused before it changes a service. A restarted agent has no token of an earlier helper.
inside "$s1" sh -c 'for c in $(docker ps -aq --filter label=kedgr.helper); do docker rm -f "$c" || exit 1; done' >/dev/null </dev/null ||
  die "cannot remove s1's helper"
inside "$s1" systemctl restart kedgr </dev/null || die "cannot restart the agent"
wait_for "the agent" curl_local -fsS -o /dev/null "http://$ip1:7710/healthz" || die "the agent did not answer /healthz"
web_service() { inside "$s1" docker service inspect --format '{{.ID}} {{.Version.Index}}' "$PROJECT-$ENVN-web-main" </dev/null; }
service_before=$(web_service) || die "cannot inspect web's service"
[ -n "$service_before" ] || die "web's service has no ID"
manifest "        port: 80
        readiness:
          path: /"
refused_drained "a deploy with readiness" deploy web --version "$WEB_V2_DIGEST"
manifest
service_after=$(web_service) || die "cannot inspect web's service"
expect_eq "the refused deploy changed no service" "$service_before" "$service_after"
inside "$s1" docker node update --availability active "$node1" >/dev/null </dev/null || die "cannot reactivate s1"
if all_on_s2; then pass "no replica runs on s1 before the job"; else fail "no replica runs on s1 before the job" "$(running)"; fi
out=$(cli job run probe </dev/null 2>&1); code=$?
expect_code "a job of web runs with no replica on the agent's server" 0 "$code" "$out"
if [ "$code" -ne 0 ]; then
  inside "$s1" journalctl -u docker -n 80 --no-pager >"$LOG/remote-host-job-s1-docker.txt" 2>&1 </dev/null || :
fi

# Step 10: with s1 drained again, a deploy whose tasks fail on s2 keeps their evidence, with the server and the log tail.
inside "$s1" docker node update --availability drain "$node1" >/dev/null </dev/null || die "cannot drain s1"
manifest "        entrypoint: [\"sh\", \"-c\", \"echo broken-$nonce; exit 1\"]"
out=$(cli deploy web --version "$WEB_V1_DIGEST" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/remote-host-broken-deploy.out"
expect_code "a deploy whose tasks fail exits 1" 1 "$code" "$out"
id=$(printf '%s\n' "$out" | sed -n 's/^id: \([0-9a-f]\{32\}\)$/\1/p')
if [ -n "$id" ] && cli diagnostics "$id" --json </dev/null >"$LOG/remote-host-diagnostics.json" 2>&1 &&
  jq -e --arg s "$s2" --arg m "broken-$nonce" 'any(.diagnostics[]; .kind == "task" and .server == $s and ((.logs // "") | contains($m)))' \
    "$LOG/remote-host-diagnostics.json" >/dev/null; then
  pass "the failed task's diagnostic names s2 and holds its log tail"
else
  fail "the failed task's diagnostic names s2 and holds its log tail" "see remote-host-diagnostics.json"
fi
manifest
inside "$s1" docker node update --availability active "$node1" >/dev/null </dev/null || die "cannot reactivate s1"

# Step 11: stats list a container of s2.
stats_on_s2() { cli stats --json </dev/null | jq -e --arg s "$s2" 'any(.containers[]?; .server == $s)' >/dev/null; }
if wait_until "a stats row of s2" stats_on_s2; then pass "stats list a container on s2"; else fail "stats list a container on s2" "no row names s2"; fi

# Step 12: the node's refusals, from inside s1. Request headers go through standard input, so the token is in no
# command line.
node_get() { inside "$s1" curl -sS --path-as-is -H @- -w ' %{http_code}' "http://$ip2:7711$1" | tr -d '\n'; }
expect_eq "the node refuses a request without a token" '{"fault":"token"} 401' "$(node_get /v1.44/swarm </dev/null)"
expect_eq "the node refuses a wrong token" '{"fault":"token"} 401' \
  "$(printf 'Authorization: Bearer %s\n' bm90LXRoZS10b2tlbg | node_get /v1.44/swarm)"
foreign="foreign-$nonce"
inside "$s2" docker run -d --quiet --name "$foreign" "$web" >/dev/null </dev/null || die "cannot start the foreign container"
with_token() { printf 'Authorization: Bearer %s\n' "$node_token" | node_get "$1"; }
expect_eq "the node refuses a container outside Kedgr's scope" '{"fault":"scope"} 403' "$(with_token "/v1.44/containers/$foreign/json")"
expect_eq "the node refuses a route outside its allowlist" '{"fault":"route"} 403' "$(with_token /v1.44/swarm)"
expect_eq "the node refuses an encoded path" '{"fault":"route"} 403' "$(with_token '/v1.44/containers/a%2F..%2Fx/json')"

# Step 13: a stopped node makes s2 unreachable, and the agent keeps answering; a restarted one is current again.
node_is() { [ "$(node_of_s2)" = "$1" ]; }
inside "$s2" systemctl stop kedgr-node-e2e </dev/null || die "cannot stop s2's node"
if wait_for "s2 unreachable" node_is unreachable; then pass "a stopped node makes s2 unreachable"; else fail "a stopped node makes s2 unreachable" "node $(node_of_s2)"; fi
out=$(cli ps --json </dev/null 2>&1); code=$?
expect_code "ps answers while s2's node is down" 0 "$code" "$out"
start_node || die "cannot restart s2's node"
if wait_for "s2 current" node_is current; then pass "a restarted node is current"; else fail "a restarted node is current" "node $(node_of_s2)"; fi

finish
