#!/bin/bash
# 106-server-ops exercises kedgr server drain, activate and remove across a three-server Swarm cluster:
# s1 runs the agent (kedgr.server=s1), s2 is api1 (kedgr.server=api1), and s3 is api2 (kedgr.server=api2, tier=api).
# It first adopts a service that has no Kedgr label while it runs on api2, and verifies that adoption needs the service's
# own health check there, that server list counts its task, that drain waits for its replacement on api1, that a scale
# keeps that replacement's container though api1 does not show it to the agent, and that its first deploy labels it.
# It then deploys a replicated image role (web) on tier=api and a volume-bearing image role (cache) pinned to api1, and
# verifies:
# - drain refused on api1 while cache holds pinned data there;
# - drain on api2 moves web's tasks to api1 and prints the confirmed-health success text;
# - activate restores api2 to active (and a second activate reports ok);
# - removing cache without --volumes records retained_data so drain on api1 stays refused with the kept-data text;
# - remove refused on ready api2;
# - stopping api2's fakeserver and running remove deletes it from Swarm (docker node ls) and unregisters it from the
#   agent (kedgr server list);
# - after removing web and cache's retained volume, setup --host matching api1 --leave drains, leaves, unregisters and removes
#   api1 cleanly from both docker node ls and kedgr server list.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="server-ops"
. "$(dirname "$0")/../two-servers.sh"
# two-servers.sh already isolates HOME; run.sh looks for this line in every scenario that runs setup.
export HOME="$FS_HOME"

s1=$server_a
s2=$server_b
s3="c${scope}-$nonce"
start_server "$s1"
start_server "$s2"
start_server "$s3"
ip1=$(bash "$fixture" ip "$s1") || die "cannot find s1's address"
ip2=$(bash "$fixture" ip "$s2") || die "cannot find s2's address"
ip3=$(bash "$fixture" ip "$s3") || die "cannot find s3's address"

# Form one Swarm with a 2s dispatcher heartbeat so Swarm marks a stopped worker down promptly.
inside "$s1" docker swarm init --advertise-addr "$ip1" --dispatcher-heartbeat 2s >/dev/null </dev/null ||
  die "cannot init s1's Swarm"
join_worker() {
  local box=$1 ip=$2
  inside "$s1" docker swarm join-token -q worker </dev/null |
    inside "$box" sh -c 'read -r token && exec docker swarm join --advertise-addr "$1" --token "$token" "$2:2377"' sh "$ip" "$ip1" >/dev/null ||
    die "$box could not join s1's Swarm"
}
join_worker "$s2" "$ip2"
join_worker "$s3" "$ip3"
node1=$(inside "$s1" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s1's node ID"
node2=$(inside "$s2" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s2's node ID"
node3=$(inside "$s3" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read s3's node ID"
node_ready() { [ "$(inside "$s1" docker node inspect --format '{{.Status.State}}' "$1" </dev/null)" = ready ]; }
node_down() { [ "$(inside "$s1" docker node inspect --format '{{.Status.State}}' "$1" </dev/null)" = down ]; }
wait_for "s2 as a ready Swarm node" node_ready "$node2" || die "s2 did not become a ready node"
wait_for "s3 as a ready Swarm node" node_ready "$node3" || die "s3 did not become a ready node"

# Label api1 without tier=api at first so deploying web places both replicas deterministically on api2; we add
# tier=api to api1 right before draining api2.
inside "$s1" docker node update --label-add kedgr.server=api1 "$node2" >/dev/null </dev/null || die "cannot label s2"
inside "$s1" docker node update --label-add kedgr.server=api2 --label-add tier=api "$node3" >/dev/null </dev/null || die "cannot label s3"

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot make the manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }

cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
servers:
  s1:
    ssh: ops@$s1
    address: $ip1
    agent: true
  api1:
    ssh: ops@$s2
    address: $ip2
  api2:
    ssh: ops@$s3
    address: $ip3
apps:
  web:
    kind: image
    image: $REG/e2e/web
    placement:
      labels:
        tier: api
    roles:
      web:
        replicas: 2
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
  cache:
    kind: image
    image: $REG/e2e/web
    placement:
      server: api1
    roles:
      cache:
        replicas: 1
        volumes: ["cachedata:/data"]
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML

# Set up the agent on s1 from the manifest's s1 entry.
"$BIN" setup -e "$ENVN" --server s1 --binary "$BIN" --no-install-docker \
  --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup.json" 2>"$LOG/server-ops-setup.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup.json" >&2; die "setup failed on s1"; }
token=$(jq -er '.token | select(startswith("bty."))' "$private/setup.json") || die "setup returned no token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg") || die "the config names no token variable"
export "$token_env=$token"
pass "setup on s1 with manifest server s1"

# Install kedgr and register kedgr-node on s2 (api1) and s3 (api2).
prepare_worker() {
  local box=$1
  inside "$box" sh -c 'cat > /usr/local/bin/kedgr && chmod 755 /usr/local/bin/kedgr' <"$BIN" || die "cannot copy kedgr to $box"
  inside "$box" sh -ec 'useradd --system --no-create-home --shell /usr/sbin/nologin kedgr; usermod -aG docker kedgr' </dev/null ||
    die "cannot add the kedgr user to $box"
}
prepare_worker "$s2"
prepare_worker "$s3"

as_kedgr() { inside "$s1" setpriv --reuid=kedgr --regid=kedgr --init-groups "$@" </dev/null; }
inside "$s1" systemctl stop kedgr </dev/null || die "cannot stop the agent"
register_and_start_node() {
  local box=$1 node_id=$2 ip=$3 digest
  digest=$(as_kedgr /usr/local/bin/kedgr agent server-register "$node_id" "$ip:7711") || die "server-register failed for $box"
  digest=${digest#sha256:}
  printf '{"listen":"%s:7711","token_digest":"%s"}\n' "$ip" "$digest" |
    inside "$box" sh -ec 'install -d -m 755 /etc/kedgr; umask 027; cat > /etc/kedgr/node.json; chgrp kedgr /etc/kedgr/node.json' ||
    die "cannot write node.json on $box"
  inside "$box" systemctl reset-failed kedgr-node-e2e >/dev/null 2>&1 </dev/null || :
  inside "$box" systemd-run --quiet --unit kedgr-node-e2e --uid kedgr --gid kedgr -p StateDirectory=kedgr-node -p StateDirectoryMode=0700 \
    /usr/local/bin/kedgr node --config /etc/kedgr/node.json </dev/null || die "cannot start kedgr-node on $box"
  node_listening() { [ "$(inside "$s1" curl -s -o /dev/null -w '%{http_code}' "http://$ip:7711/v1.44/swarm" </dev/null)" = 401 ]; }
  wait_for "$box's node" node_listening || die "$box's node did not answer"
}
register_and_start_node "$s2" "$node2" "$ip2"
register_and_start_node "$s3" "$node3" "$ip3"
inside "$s1" systemctl start kedgr </dev/null || die "cannot start the agent"
wait_for "the agent" curl_local -fsS -o /dev/null "http://$ip1:7710/healthz" || die "the agent did not answer /healthz"

cd "$mdir" || die "cannot enter the manifest directory"

# Once all three servers are registered, doctor and the cluster monitor report matching Docker versions.
doctor_json=$(HOME="$RUN/doctor-no-copy" cli doctor --json </dev/null 2>"$private/doctor-versions.stderr"); code=$?
expect_code "doctor --json exits 0 with three servers registered" 0 "$code" "$doctor_json $(cat "$private/doctor-versions.stderr")"
expect_eq "doctor docker_versions is ok on 3 servers" true \
  "$(jq 'any(.checks[]; .name == "docker_versions" and .ok and (.detail | test("on 3 servers$")))' <<<"$doctor_json")"
# Wait for the cluster monitor to store docker_versions (first run), then prove its server field is empty.
docker_versions_row() {
  cli checks --cluster --json </dev/null 2>/dev/null |
    jq -e '.[] | select(.name == "docker_versions" and .server == "")' >/dev/null
}
wait_for "checks --cluster lists docker_versions with empty server" docker_versions_row ||
  die "checks --cluster did not list docker_versions with an empty server: $(cli checks --cluster --json </dev/null 2>&1)"
pass "checks --cluster lists docker_versions with empty server"

# Step 0: a service made by hand has no Kedgr label, and adoption leaves it so until its first deploy. The server list
# counts it and a drain waits for it by the service ID the environment recorded. A worker's kedgr node refuses to inspect
# a container without Kedgr's labels, so for a task there Kedgr takes Swarm's word: a running task has passed the health
# check in its own spec. Without such a check its health is not known, and the adoption is refused.
adopted_service="$PROJECT-$ENVN-handmade"
set_tier() { inside "$s1" docker node update --label-add tier=api "$1" >/dev/null </dev/null || die "cannot add tier=api to node $1"; }
drop_tier() { inside "$s1" docker node update --label-rm tier "$1" >/dev/null </dev/null || die "cannot take tier off node $1"; }
adopted_healthy_on() {
  local ids
  ids=$(complete_listing inside "$1" docker ps -q --filter health=healthy \
    --filter "label=com.docker.swarm.service.name=$adopted_service") && [ -n "$ids" ]
}
# server_tasks: the environment's task count on each server, from a successful server list; agent is s1.
server_tasks() {
  local rows
  rows=$(cli server list --json </dev/null) || return 1
  jq -c 'map({(if .agent then "agent" else .name end): .tasks}) | add | {agent, api1, api2}' <<<"$rows"
}
adopted_labels() {
  local spec
  spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$adopted_service") || return 1
  jq -c '[.Labels, .TaskTemplate.ContainerSpec.Labels | (. // {}) | keys[] | select(startswith("kedgr."))]' <<<"$spec"
}
for box in "$s2" "$s3"; do
  inside "$box" docker pull -q "$REG/e2e/web@$WEB_V1_DIGEST" >/dev/null </dev/null || die "cannot pull the image on $box"
done
inside "$s1" docker service create --detach=false --name "$adopted_service" --network "$PROJECT-$ENVN" \
  --constraint node.labels.tier==api \
  "$REG/e2e/web@$WEB_V1_DIGEST" >"$LOG/server-ops-adopted-create.out" 2>&1 </dev/null || die "cannot create the service to adopt"
cp "$mdir/kedgr.yml" "$private/kedgr.yml.without-adopted" || die "cannot keep the manifest"
cat >>"$mdir/kedgr.yml" <<YML
  adopted:
    kind: image
    image: $REG/e2e/web
    placement:
      labels:
        tier: api
    roles:
      main:
        service: $adopted_service
        health:
          test: ["CMD", "true"]
          interval: 2s
YML
out=$(cli deploy adopted --adopt --dry-run --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
expect_code "a service without its own health check is not adopted on api2" 1 "$code" "$out"
expect_contains "the refusal names the server and the missing check" "$out" \
  "cannot tell whether the service is healthy on server api2: it has no health check of its own"
inside "$s1" docker service update --detach=false --health-cmd true --health-interval 2s "$adopted_service" \
  >"$LOG/server-ops-adopted-update.out" 2>&1 </dev/null || die "cannot add a health check to the service to adopt"
wait_for "the service to adopt healthy on api2" adopted_healthy_on "$s3" || die "the service to adopt did not become healthy on api2"
out=$(cli deploy adopted --adopt --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-adopt.out"
expect_code "adopt the service made by hand" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
labels=$(adopted_labels) || die "cannot inspect the adopted service"
expect_eq "the adopted service has no Kedgr label" '[]' "$labels"
tasks=$(server_tasks) || die "server list failed with an adopted service"
expect_eq "server list counts the adopted task on api2" '{"agent":0,"api1":0,"api2":1}' "$tasks"

# The replacement on api1 cannot be healthy within 1s: its first health probe runs 2s after its container started.
set_tier "$node2"
out=$("$BIN" server drain api2 -e "$ENVN" --manifest-dir "$mdir" --timeout 1s </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-drain-adopted-short.out"
expect_code "drain does not report success before the adopted service has a replacement" 1 "$code" "$out"
expect_contains "the timeout names the adopted app and role" "$out" \
  "drained api2, but $PROJECT/$ENVN/adopted role main is not confirmed ready elsewhere after 1s"
out=$("$BIN" server drain api2 -e "$ENVN" --manifest-dir "$mdir" --timeout 2m </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-drain-adopted.out"
expect_code "a second drain waits for the adopted service" 0 "$code" "$out"
expect_contains "the second drain confirms the adopted service" "$out" "drained api2; every moved task is ready elsewhere"
adopted_healthy_on "$s2"; code=$?
expect_code "the adopted service is healthy on api1 when the drain succeeds" 0 "$code"

# A scale changes only the replica count. api1's kedgr node does not show the agent these unlabelled containers, so the
# agent takes Swarm's word for the replica it adds there, ps does not know their health and logs leaves them out.
adopted_containers() {
  complete_listing inside "$s2" docker ps -q --no-trunc --filter health=healthy \
    --filter "label=com.docker.swarm.service.name=$adopted_service"
}
adopted_ps() {
  local rows
  rows=$(cli ps --json </dev/null) || return 1
  jq -c '[.[] | select(.app_key == "adopted") | .roles[] | {desired, running, servers: [.replicas[].server], health: [.replicas[].health]}]' <<<"$rows"
}
original=$(adopted_containers) || die "cannot list the adopted service's containers on api1"
[[ $original =~ ^[0-9a-f]{64}$ ]] || die "want one healthy container of the adopted service on api1, got: $original"
out=$(cli scale adopted --replicas 2 </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-adopted-scale.out"
expect_code "scale the adopted app on api1" 0 "$code" "$out"
containers=$(adopted_containers) || die "cannot list the adopted service's containers on api1 after the scale"
expect_eq "two healthy containers run on api1 after the scale" 2 "$(wc -l <<<"$containers")"
grep -Fxq -- "$original" <<<"$containers"; code=$?
expect_code "the scale keeps the running container on api1" 0 "$code" "before: $original after: $containers"
spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$adopted_service") ||
  die "cannot inspect the adopted service after the scale"
expect_eq "the scale adds no Kedgr label to the containers" 0 \
  "$(jq '.TaskTemplate.ContainerSpec.Labels // {} | keys | map(select(startswith("kedgr."))) | length' <<<"$spec")"
tasks=$(server_tasks) || die "server list failed after the scale"
expect_eq "server list counts both adopted tasks on api1" '{"agent":0,"api1":2,"api2":0}' "$tasks"
rows=$(adopted_ps) || die "ps --json failed after the scale"
expect_eq "ps lists both replicas on api1 without their health" \
  '[{"desired":2,"running":2,"servers":["api1","api1"],"health":["unknown","unknown"]}]' "$rows"
out=$(cli logs adopted --tail 20 </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-adopted-logs.out"
expect_code "logs of the adopted app name no error for its replicas on api1" 0 "$code" "$out"
expect_eq "logs leaves out the replicas on api1" "" "$out"
out=$(cli wait adopted --timeout 30s </dev/null 2>&1); code=$?
expect_code "wait finds both adopted replicas" 0 "$code" "$out"
out=$(cli scale adopted --replicas 1 </dev/null 2>&1); code=$?
expect_code "scale the adopted app back to one replica" 0 "$code" "$out"
survivor=$(adopted_containers) || die "cannot list the adopted service's containers on api1 after scaling down"
[[ $survivor =~ ^[0-9a-f]{64}$ ]] && grep -Fxq -- "$survivor" <<<"$containers"; code=$?
expect_code "scaling down keeps one of the two running containers" 0 "$code" "before: $containers after: $survivor"

# The first deploy checks the prior version's health, whose task runs on api1 and has no label yet.
out=$(cli deploy adopted --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-adopted-deploy.out"
expect_code "the first deploy of the adopted app" 0 "$code" "$out"
labels=$(adopted_labels) || die "cannot inspect the adopted service after its first deploy"
expect_eq "the first deploy labels the service and its containers" 2 "$(jq 'map(select(. == "kedgr.app")) | length' <<<"$labels")"

# Leave the cluster and the manifest as the next steps expect them.
out=$("$BIN" server activate api2 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1) || die "cannot activate api2 again: $out"
out=$(cli remove adopted </dev/null 2>&1) || die "cannot remove the adopted app: $out"
drop_tier "$node2"
cp "$private/kedgr.yml.without-adopted" "$mdir/kedgr.yml" || die "cannot restore the manifest"
nodes_now=$(complete_listing inside "$s1" docker node inspect --format '{{index .Spec.Labels "tier"}}/{{.Spec.Availability}}' "$node1" "$node2" "$node3") ||
  die "cannot inspect the Swarm nodes"
expect_eq "only api2 has tier=api and every server is active again" "/active /active api/active" "${nodes_now//$'\n'/ }"

# Step 1: deploy web (both replicas land on api2) and cache (pinned to api1 with volume cachedata).
out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-deploy-web.out"
expect_code "deploy web on api2" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
web_before=$(cli ps --json </dev/null | jq -c '[.[] | select(.app_key == "web") | .roles[].replicas[] | select(.state == "running")]') || die "ps --json failed for web"
expect_eq "web starts with two healthy replicas on api2" true \
  "$(jq 'length == 2 and all(.[]; .server == "api2" and .health == "healthy")' <<<"$web_before")"

out=$(cli deploy cache --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-deploy-cache.out"
expect_code "deploy cache with volume on api1" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

# Add tier=api to api1 so draining api2 has another eligible server for web.
inside "$s1" docker node update --label-add tier=api "$node2" >/dev/null </dev/null || die "cannot add tier=api to s2"

# Step 2: drain refused on api1 while cache holds pinned data there.
out=$("$BIN" server drain api1 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-drain-pinned.out"
expect_code "drain refused on server holding pinned data" 1 "$code" "$out"
expect_contains "pinned data refusal carries exact text" "$out" "app $PROJECT/$ENVN/cache has data on api1"
expect_eq "api1 stays active after refused drain" active \
  "$(inside "$s1" docker node inspect --format '{{.Spec.Availability}}' "$node2" </dev/null)"

# Step 3: drain api2 moves web onto api1 and prints the confirmed-health text.
out=$("$BIN" server drain api2 -e "$ENVN" --manifest-dir "$mdir" --timeout 2m </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-drain-api2.out"
expect_code "drain api2 succeeds" 0 "$code" "$out"
expect_contains "drain prints confirmed-health success text" "$out" "drained api2; every moved task is ready elsewhere"
web_after=$(cli ps --json </dev/null | jq -c '[.[] | select(.app_key == "web") | .roles[].replicas[] | select(.state == "running")]') || die "ps --json failed after drain"
expect_eq "both web replicas now run healthy on api1" true \
  "$(jq 'length == 2 and all(.[]; .server == "api1" and .health == "healthy")' <<<"$web_after")"
srv_json=$(cli server list --json </dev/null) || die "server list failed after drain"
expect_eq "server list reports api2 drained" drain \
  "$(jq -r '.[] | select(.name == "api2") | .availability // empty' <<<"$srv_json")"

# Step 4: activate restores api2 to active, and a second activate reports ok.
out=$("$BIN" server activate api2 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-activate-api2.out"
expect_code "activate api2 succeeds" 0 "$code" "$out"
expect_contains "activate prints activated text" "$out" "activated api2"
srv_json=$(cli server list --json </dev/null) || die "server list failed after activate"
expect_eq "server list reports api2 active" active \
  "$(jq -r '.[] | select(.name == "api2") | .availability // empty' <<<"$srv_json")"

out=$("$BIN" server activate api2 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
expect_code "activate on already-active api2 exits 0" 0 "$code" "$out"
expect_contains "activate on already-active api2 reports not drained" "$out" "api2 is not drained"

# Step 5: remove cache without --volumes records retained_data, so drain on api1 is still refused with kept-data text.
out=$(cli remove cache </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-remove-cache.out"
expect_code "remove cache without --volumes succeeds" 0 "$code" "$out"
out=$("$BIN" server drain api1 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-drain-retained.out"
expect_code "drain refused on api1 while retained data names it" 1 "$code" "$out"
expect_contains "retained-data refusal carries exact text" "$out" \
  "app $PROJECT/$ENVN/cache kept its data on api1; remove its volumes or deploy it there first"

# Step 6: remove refused while api2 is ready.
out=$("$BIN" server remove api2 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-remove-ready.out"
expect_code "remove refused on ready api2" 1 "$code" "$out"
expect_contains "ready-node refusal carries exact text" "$out" \
  "api2 is ready; drain it and stop it, or use setup --leave"

# Step 7: drain api2, stop its fakeserver, wait for Swarm to mark it down, then remove api2.
cluster_state_dir=$(inside "$s1" cat /etc/kedgr/agent.json </dev/null | jq -er '.cluster.state_dir') ||
  die "cannot read cluster.state_dir from /etc/kedgr/agent.json"
registered_node_ids() {
  local snap
  snap=$(mktemp -d "$private/cluster-snap.XXXXXX") || return 1
  if ! inside "$s1" sh -ec 'cd "$1" && files=state.db; for s in state.db-wal state.db-shm; do [ -e "$s" ] && files="$files $s"; done; exec tar -cf - $files' sh "$cluster_state_dir" </dev/null | tar -xf - -C "$snap"; then
    rm -rf "$snap"
    return 1
  fi
  local ids rc=0
  ids=$(python3 -c '
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    rows = db.execute("SELECT node_id FROM servers ORDER BY node_id").fetchall()
for (nid,) in rows:
    print(nid)
' "$snap/state.db") || rc=$?
  rm -rf "$snap"
  [ "$rc" -eq 0 ] || return "$rc"
  printf '%s\n' "$ids"
}

reg_before=$(registered_node_ids) || die "cannot list registered servers before remove"
if grep -Fxq -- "$node3" <<<"$reg_before"; then
  pass "cluster store holds api2 node ID before remove"
else
  fail "cluster store holds api2 node ID before remove" "did not find $node3 in: $reg_before"
fi

out=$("$BIN" server drain api2 -e "$ENVN" --manifest-dir "$mdir" --timeout 2m </dev/null 2>&1); code=$?
expect_code "drain api2 before stop succeeds" 0 "$code" "$out"
close_forward "$s3" || die "could not close forward for $s3"
bash "$fixture" stop "$s3" || die "could not stop fakeserver $s3"
wait_for "api2 node marked down in Swarm" node_down "$node3" || die "api2 did not become down in Swarm"

out=$("$BIN" server remove api2 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/server-ops-remove-api2.out"
expect_code "remove down api2 succeeds" 0 "$code" "$out"
expect_contains "remove prints removed text" "$out" "removed api2"

# Prove api2 is absent from docker node ls, the cluster registration store, and kedgr server list using successful listings.
nodes_after=$(complete_listing inside "$s1" docker node ls --format '{{.ID}}') || die "cannot list Swarm nodes after remove"
if grep -Fxq -- "$node3" <<<"$nodes_after"; then
  fail "api2 node left docker node ls" "still found $node3 in: $nodes_after"
else
  pass "api2 node left docker node ls"
fi
reg_after=$(registered_node_ids) || die "cannot list registered servers after remove"
if grep -Fxq -- "$node3" <<<"$reg_after"; then
  fail "cluster store no longer holds api2 node ID after remove" "still found $node3 in: $reg_after"
else
  pass "cluster store no longer holds api2 node ID after remove"
fi
if grep -Fxq -- "$node2" <<<"$reg_after"; then
  pass "cluster store still holds api1 node ID after remove"
else
  fail "cluster store still holds api1 node ID after remove" "missing $node2 in: $reg_after"
fi
srv_after=$(cli server list --json </dev/null 2>"$private/srv-after.stderr"); code=$?
expect_code "server list succeeds after remove" 0 "$code" "$srv_after"
if [ -s "$private/srv-after.stderr" ]; then
  fail "server list wrote no stderr after remove" "$(cat "$private/srv-after.stderr")"
else
  pass "server list wrote no stderr after remove"
fi
expect_eq "server list no longer shows api2" false \
  "$(jq 'any(.[]; .name == "api2")' <<<"$srv_after")"

# Step 8: remove web and cache's retained volume so api1 holds no app, then leave with setup --leave.
out=$(cli remove web </dev/null 2>&1); code=$?
expect_code "remove web before api1 leave succeeds" 0 "$code" "$out"
out=$(cli remove cache --volumes </dev/null 2>&1); code=$?
expect_code "remove cache retained volume before api1 leave succeeds" 0 "$code" "$out"

"$BIN" setup -e "$ENVN" --host "ops@$s2" --leave --manifest-dir "$mdir" --json </dev/null \
  >"$LOG/server-ops-leave-api1.json" 2>"$LOG/server-ops-leave-api1.stderr"; code=$?
leave_diag=$(jq -r '.steps[]? | "\(.step): \(.status) - \(.detail)"' "$LOG/server-ops-leave-api1.json" 2>/dev/null || cat "$LOG/server-ops-leave-api1.json")
expect_code "setup --host matching api1 --leave succeeds" 0 "$code" "$leave_diag $(cat "$LOG/server-ops-leave-api1.stderr")"
expect_eq "setup --leave reports ok" true "$(jq -r '.ok // false' "$LOG/server-ops-leave-api1.json")"

nodes_after_leave=$(complete_listing inside "$s1" docker node ls --format '{{.ID}}') || die "cannot list Swarm nodes after leave"
if grep -Fxq -- "$node2" <<<"$nodes_after_leave"; then
  fail "api1 node left docker node ls" "still found $node2 in: $nodes_after_leave"
else
  pass "api1 node left docker node ls"
fi
srv_after_leave=$(cli server list --json </dev/null 2>"$private/srv-after-leave.stderr"); code=$?
expect_code "server list succeeds after leave" 0 "$code" "$srv_after_leave"
if [ -s "$private/srv-after-leave.stderr" ]; then
  fail "server list wrote no stderr after leave" "$(cat "$private/srv-after-leave.stderr")"
else
  pass "server list wrote no stderr after leave"
fi
expect_eq "server list no longer shows api1" false \
  "$(jq 'any(.[]; .name == "api1")' <<<"$srv_after_leave")"

finish
