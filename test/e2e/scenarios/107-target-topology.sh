#!/bin/bash
# 107-target-topology exercises the four-server target topology (pg as agent manager, api1 and api2 with tier=api,
# redis as worker) end to end:
# - server-by-server kedgr setup capturing every Swarm join token before each join;
# - leak search across CLI output, background ps -eo args, journalctl, /var/log/sudo-io and /var/log/auth.log for
#   join tokens, SWMTKN-1- and node tokens, plus proving a fifth throwaway server cannot join with the rotated token;
# - full kedgr setup -e across all four servers with every step reporting ok;
# - kedgr setup restarting api1's kedgr node once after node.json changed under the running process;
# - kedgr ingress apply (every_server + tier=api) and kedgr deploy placing postgres on pg, redis on redis, api on api1
#   and api2, and one connector on each API box;
# - stopping only the kedgr node on api1: ingress status still answers, counts one confirmed connector of two and names
#   the role whose health it could not check;
# - stopping api1 while api2's connector and target service stay reachable and waiting for the server:api1 critical
#   webhook alert;
# - starting api1 for the recovered alert, draining and activating api2;
# - stopping only the kedgr node on redis: the down and restart checks of the Redis app are unknown while its container
#   runs, no alert names the app, the PostgreSQL checks are judged, and server:redis alerts and recovers;
# - confirming drain pg is refused with "pg is the agent's server".
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="target-topology"
. "$(dirname "$0")/../two-servers.sh"
# two-servers.sh already isolates HOME; run.sh looks for this line in every scenario that runs setup.
export HOME="$FS_HOME"

pg_repo="$REG/$PROJECT/pg"
pg_tag="$pg_repo:v1"
pg_tagged=
redis_repo="$REG/$PROJECT/redis"
redis_tag="$redis_repo:v1"
redis_tagged=
alpine_repo="$REG/$PROJECT/alpine"
alpine_tag="$alpine_repo:v1"
alpine_tagged=
cfd_repo="$REG/$PROJECT/cloudflared"
cfd_tag="$cfd_repo:v1"
cfd_tagged=
cf_account="acct-$nonce"
cfd_owner="$FIXTURE_ID.$nonce"
api_host="api-$nonce.example.com"
cluster_hook_path="/hooks/$PROJECT/$ENVN/topology-cluster"
env_hook_path="/hooks/$PROJECT/$ENVN/topology-env"

ps_pids=()
ps_stopfile=
spare_box="e${scope}-$nonce"
spare_started=
hook_socket="$private/hook.ssh"

stop_ps_samplers() {
  local pid
  [ -z "$ps_stopfile" ] || touch "$ps_stopfile" 2>/dev/null || :
  for pid in "${ps_pids[@]}"; do
    kill "$pid" 2>/dev/null || :
    wait "$pid" 2>/dev/null || :
  done
  ps_pids=()
  ps_stopfile=
}

topology_cleanup() {
  local rc=$?
  stop_ps_samplers
  if [ -S "$hook_socket" ]; then
    ssh -S "$hook_socket" -O exit "$pg_box" >/dev/null 2>&1 || echo "could not close hook forward" >&2
  fi
  if [ -n "$spare_started" ]; then
    close_forward "$spare_box" >/dev/null 2>&1 || :
    bash "$fixture" rm "$spare_box" >/dev/null 2>&1 || { echo "could not remove $spare_box" >&2; rc=1; }
    spare_started=
  fi
  [ -z "$pg_tagged" ] || d rmi "$pg_tag" >/dev/null 2>&1 || echo "could not remove the local tag $pg_tag" >&2
  [ -z "$redis_tagged" ] || d rmi "$redis_tag" >/dev/null 2>&1 || echo "could not remove the local tag $redis_tag" >&2
  [ -z "$alpine_tagged" ] || d rmi "$alpine_tag" >/dev/null 2>&1 || echo "could not remove the local tag $alpine_tag" >&2
  if [ -n "$cfd_tagged" ]; then
    if [ "$(d image inspect --format '{{index .Config.Labels "kedgr.e2e.ingress"}}' "$cfd_tag" 2>/dev/null)" = "$cfd_owner" ]; then
      d rmi "$cfd_tag" >/dev/null 2>&1 || echo "could not remove the local tag $cfd_tag" >&2
    fi
  fi
  two_servers_cleanup "$rc"
}
trap topology_cleanup EXIT

wait_long() {
  local what=$1 rounds=$2 i
  shift 2
  for i in $(seq 1 "$rounds"); do
    if wait_for "$what" "$@" 2>/dev/null; then
      return 0
    fi
  done
  echo "$what did not arrive (logs in $LOG)" >&2
  return 1
}

# Preload postgres, redis, alpine and fakecloudflared into the run's registry.
# Ownership of each local tag is recorded only after d tag / d import creates it, so a pre-existing tag is never removed.
push_local_image() {
  local src=$1 dst=$2 flag_var=$3 existing
  existing=$(complete_listing d image ls --filter "reference=$dst" --format '{{.Repository}}:{{.Tag}}') ||
    die "could not list local images for $dst"
  [ -z "$existing" ] || die "the local tag $dst already exists"
  d image inspect "$src" >/dev/null 2>&1 || die "source image $src is missing on the daemon"
  d tag "$src" "$dst" || die "could not tag $dst"
  printf -v "$flag_var" yes
  d push -q "$dst" >/dev/null || die "could not push $dst"
}
push_local_image postgres:17-alpine "$pg_tag" pg_tagged
push_local_image redis:7-alpine "$redis_tag" redis_tagged
push_local_image alpine:3.20 "$alpine_tag" alpine_tagged

existing_cfd=$(complete_listing d image ls --filter "reference=$cfd_tag" --format '{{.Repository}}:{{.Tag}}') ||
  die "could not list local images for $cfd_tag"
[ -z "$existing_cfd" ] || die "the local tag $cfd_tag already exists"
mkdir -p "$private/cfd-stage/usr/local/bin" || die "cannot stage fakecloudflared"
install -m 755 "$CFD_BIN" "$private/cfd-stage/usr/local/bin/cloudflared" || die "cannot install fakecloudflared"
tar -C "$private/cfd-stage" -cf "$private/connector.tar" usr/local/bin/cloudflared || die "cannot tar fakecloudflared"
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.ingress=$cfd_owner" "$private/connector.tar" "$cfd_tag" >/dev/null || die "cannot import $cfd_tag"
cfd_tagged=yes
d push -q "$cfd_tag" >/dev/null || die "could not push $cfd_tag"
cfd_pinned=$(d image inspect "$cfd_tag" | jq -er --arg prefix "$cfd_repo@sha256:" \
  '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die "cannot read digest for $cfd_tag"

# Step 1: start pg, api1, api2 and redis with run-unique names and FS_OWNER.
pg_box=$server_a
api1_box=$server_b
api2_box="c${scope}-$nonce"
redis_box="d${scope}-$nonce"
start_server "$pg_box"
start_server "$api1_box"
start_server "$api2_box"
start_server "$redis_box"
ip_pg=$(bash "$fixture" ip "$pg_box") || die "cannot find pg's address"
ip_api1=$(bash "$fixture" ip "$api1_box") || die "cannot find api1's address"
ip_api2=$(bash "$fixture" ip "$api2_box") || die "cannot find api2's address"
ip_redis=$(bash "$fixture" ip "$redis_box") || die "cannot find redis's address"

ssh -M -S "$hook_socket" -fNT -o BatchMode=yes -o ExitOnForwardFailure=yes \
  -R "$HOOK_LISTEN:$HOOK_LISTEN" "$pg_box" || die "cannot forward fake webhook to pg"

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot make manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }

# Step 2: write the target-topology manifest (pg, api1, api2, redis; postgres, redis, api; every_server ingress on tier=api).
# Compose volumes live only inside the fresh fakeservers, never on the host daemon.
printf '%s\n' \
  "services:" \
  "  postgres:" \
  "    image: $pg_tag" \
  "    environment:" \
  "      POSTGRES_HOST_AUTH_METHOD: \${POSTGRES_HOST_AUTH_METHOD}" \
  '    volumes: ["data:/var/lib/postgresql/data"]' \
  "    healthcheck:" \
  '      test: ["CMD-SHELL", "pg_isready -U postgres"]' \
  "      interval: 2s" \
  "      timeout: 2s" \
  "      retries: 15" \
  "      start_period: 2s" \
  "    networks:" \
  "      - env" \
  "volumes:" \
  "  data: {}" \
  "networks:" \
  "  env:" \
  "    external: true" \
  '    name: ${KEDGR_NETWORK}' >"$mdir/postgres.yml"

printf '%s\n' \
  "services:" \
  "  redis:" \
  "    image: $redis_tag" \
  "    healthcheck:" \
  '      test: ["CMD", "redis-cli", "ping"]' \
  "      interval: 2s" \
  "      timeout: 2s" \
  "      retries: 15" \
  "      start_period: 2s" \
  "    networks:" \
  "      - env" \
  "networks:" \
  "  env:" \
  "    external: true" \
  '    name: ${KEDGR_NETWORK}' >"$mdir/redis.yml"

cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
servers:
  pg:
    ssh: ops@$pg_box
    address: $ip_pg
    agent: true
  api1:
    ssh: ops@$api1_box
    address: $ip_api1
    labels:
      tier: api
  api2:
    ssh: ops@$api2_box
    address: $ip_api2
    labels:
      tier: api
  redis:
    ssh: ops@$redis_box
    address: $ip_redis
ingress:
  cloudflare:
    account_id: $cf_account
    api_token_secret: CF_API_TOKEN
    image: $cfd_pinned
    placement:
      labels:
        tier: api
      every_server: true
apps:
  postgres:
    kind: compose
    file: postgres.yml
    stateful: true
    placement:
      server: pg
    env:
      plain:
        POSTGRES_HOST_AUTH_METHOD: trust
  redis:
    kind: compose
    file: redis.yml
    stateful: true
    placement:
      server: redis
  api:
    kind: image
    image: $REG/e2e/web
    depends_on: [postgres, redis]
    placement:
      labels:
        tier: api
    roles:
      web:
        replicas: 2
        port: 80
        hostnames: [$api_host]
        health:
          test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML

# Enable sudo I/O recording on all four servers (as in 44-setup-key-copy.sh) and send a control input
# so step 4 proves every server's sudo I/O log actually captured relayed input.
record_sudo() {
  inside "$1" sh -ec 'printf "%s\n" "Defaults log_input" "Defaults log_output" "Defaults !compress_io" "Defaults iolog_dir=/var/log/sudo-io" > /etc/sudoers.d/topology-io && chmod 0440 /etc/sudoers.d/topology-io && visudo -cf /etc/sudoers.d/topology-io' </dev/null >/dev/null
}
stdin_control="kedgr-topology-control-$nonce"
sudo_input_control() {
  printf '%s' "$stdin_control" | ssh -o BatchMode=yes -T -- "ops@$1" "sudo -n sh -c 'cat >/dev/null'"
}
for box in "$pg_box" "$api1_box" "$api2_box" "$redis_box"; do
  record_sudo "$box" || die "could not enable sudo I/O recording on $box"
  sudo_input_control "$box" || die "could not send sudo input control to $box"
done

# Step 3: set up server by server, capturing every join token before each join (S35-22). T is never echoed.
T=()
"$BIN" setup -e "$ENVN" --server pg --binary "$BIN" --no-install-docker \
  --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup-pg.json" 2>"$private/setup-pg.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup-pg.json" >&2; die "setup failed on pg"; }
expect_eq "setup --server pg reports ok" true "$(jq -r '.ok' "$private/setup-pg.json")"
token=$(jq -er '.token | select(startswith("bty."))' "$private/setup-pg.json") || die "setup returned no token on pg"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg") || die "config names no token variable"
export "$token_env=$token"
pass "setup --server pg"

# Configure cluster webhook alerts on pg so server:api1 critical/recovered alerts arrive in fakewebhook.
printf 'http://%s%s\n' "$HOOK_LISTEN" "$cluster_hook_path" |
  "$BIN" setup -e "$ENVN" --server pg --cluster-secret SERVER_HOOK \
    --manifest-dir "$mdir" --json >"$private/setup-pg-secret.json" 2>"$private/setup-pg-secret.stderr" ||
  die "failed to store SERVER_HOOK cluster secret"
cat >"$private/cluster-alerts.yml" <<YML
reminder: 0s
webhook:
  url_secret: SERVER_HOOK
YML
"$BIN" setup -e "$ENVN" --server pg --cluster-alerts "$private/cluster-alerts.yml" \
  --binary "$BIN" --no-install-docker --manifest-dir "$mdir" --config "$cfg" --json \
  </dev/null >"$private/setup-pg-alerts.json" 2>"$private/setup-pg-alerts.stderr" ||
  die "failed to configure cluster webhook alerts on pg"
pass "cluster webhook alerts configured on pg"

start_ps_sampler() {
  local box=$1 outfile=$2 okfile=$3 stopfile=$4
  : >"$outfile"
  rm -f "$okfile"
  (
    while [ ! -f "$stopfile" ]; do
      if out=$(inside "$box" ps -eo args </dev/null 2>/dev/null) && [ -n "$out" ]; then
        printf '%s\n' "$out" >>"$outfile"
        printf 'ok\n' >>"$okfile"
      fi
    done
  ) &
  ps_pids+=("$!")
}

box_of() {
  case $1 in
    pg) printf '%s' "$pg_box" ;;
    api1) printf '%s' "$api1_box" ;;
    api2) printf '%s' "$api2_box" ;;
    redis) printf '%s' "$redis_box" ;;
  esac
}

for name in api1 api2 redis; do
  box=$(box_of "$name")
  wtok=$(inside "$pg_box" docker swarm join-token -q worker </dev/null) || die "cannot read worker join token before $name"
  mtok=$(inside "$pg_box" docker swarm join-token -q manager </dev/null) || die "cannot read manager join token before $name"
  [ -n "$wtok" ] && [ -n "$mtok" ] || die "empty join token before $name"
  T+=("$wtok" "$mtok")
  unset wtok mtok

  ps_stopfile="$private/ps-$name.stop"
  start_ps_sampler "$pg_box" "$private/ps-$name-pg.log" "$private/ps-$name-pg.ok" "$ps_stopfile"
  start_ps_sampler "$box" "$private/ps-$name-join.log" "$private/ps-$name-join.ok" "$ps_stopfile"

  out_code=0
  "$BIN" setup -e "$ENVN" --server "$name" --binary "$BIN" --no-install-docker \
    --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup-$name.json" 2>"$private/setup-$name.stderr" || out_code=$?
  stop_ps_samplers
  if [ "$out_code" -ne 0 ]; then
    jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup-$name.json" >&2
    die "setup --server $name failed (exit $out_code)"
  fi
  [ -s "$private/ps-$name-pg.ok" ] || die "no successful ps -eo args sample captured on pg during $name setup"
  [ -s "$private/ps-$name-join.ok" ] || die "no successful ps -eo args sample captured on $name during $name setup"
  expect_eq "setup --server $name reports ok" true "$(jq -r '.ok' "$private/setup-$name.json")"
  expect_eq "setup --server $name every step is ok or changed" true \
    "$(jq -r '(.steps | length > 0) and all(.steps[]; .status == "ok" or .status == "changed")' "$private/setup-$name.json")"
done

# Step 4: search for leaks (CLI output, ps -eo args, journalctl, sudo-io, auth.log) and prove rotated token fails.
inside "$pg_box" sh -c 'cat > /usr/local/bin/fixture-cluster && chmod 755 /usr/local/bin/fixture-cluster' <"$CLUSTER_BIN" ||
  die "cannot copy fixture-cluster to pg"
as_kedgr() { inside "$pg_box" setpriv --reuid=kedgr --regid=kedgr --init-groups "$@" </dev/null; }

node_api1=$(inside "$api1_box" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read api1 node ID"
node_api2=$(inside "$api2_box" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read api2 node ID"
node_redis=$(inside "$redis_box" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "cannot read redis node ID"

gathered="$private/gathered.log"
: >"$gathered"
for f in "$private/setup-pg.json" "$private/setup-pg.stderr" \
  "$private/setup-pg-secret.json" "$private/setup-pg-secret.stderr" \
  "$private/setup-pg-alerts.json" "$private/setup-pg-alerts.stderr"; do
  cat -- "$f" >>"$gathered" || die "could not read captured CLI output $f"
done
for name in api1 api2 redis; do
  for f in "$private/setup-$name.json" "$private/setup-$name.stderr" \
    "$private/ps-$name-pg.log" "$private/ps-$name-join.log"; do
    cat -- "$f" >>"$gathered" || die "could not read captured log $f"
  done
done
for box in "$pg_box" "$api1_box" "$api2_box" "$redis_box"; do
  inside "$box" journalctl -b --no-pager </dev/null >"$private/journal-$box.log" ||
    die "could not read journalctl on $box"
  [ -s "$private/journal-$box.log" ] || die "journalctl output on $box was empty"
  cat -- "$private/journal-$box.log" >>"$gathered" || die "could not append journalctl from $box"

  # sudo I/O recording was enabled above, so /var/log/sudo-io must exist, be readable and hold our control input.
  inside "$box" sh -ec 'test -d /var/log/sudo-io && find /var/log/sudo-io -type f -exec cat -- {} +' </dev/null >"$private/sudo-io-$box.log" ||
    die "could not read /var/log/sudo-io on $box"
  grep -aFq -- "$stdin_control" "$private/sudo-io-$box.log" ||
    die "sudo I/O recording on $box did not capture the control input"
  cat -- "$private/sudo-io-$box.log" >>"$gathered" || die "could not append sudo-io from $box"

  # /var/log/auth.log is optional on minimal Debian; fail if it exists and cannot be read.
  inside "$box" sh -ec 'if [ -e /var/log/auth.log ]; then cat -- /var/log/auth.log; fi' </dev/null >"$private/auth-$box.log" ||
    die "could not read existing /var/log/auth.log on $box"
  cat -- "$private/auth-$box.log" >>"$gathered" || die "could not append auth.log from $box"
done
pass "gathered verified CLI output, ps samples, journalctl and sudo I/O logs from all four servers"

# fixture-cluster opens the cluster SQLite store exclusively, so stop kedgr briefly to read the registered node tokens.
inside "$pg_box" systemctl stop kedgr </dev/null || die "cannot stop agent to read node tokens"
NODE_TOKENS=()
for nid in "$node_api1" "$node_api2" "$node_redis"; do
  ntok=$(as_kedgr /usr/local/bin/fixture-cluster server-token /var/lib/kedgr/cluster/state/state.db "$nid" /var/lib/kedgr/cluster/key) ||
    die "cannot read node token for $nid"
  [ -n "$ntok" ] || die "empty node token for $nid"
  NODE_TOKENS+=("$ntok")
  unset ntok
done
inside "$pg_box" systemctl start kedgr </dev/null || die "cannot restart agent after reading node tokens"
wait_for "agent after reading node tokens" curl_local -fsS -o /dev/null "http://$ip_pg:7710/healthz" ||
  die "agent did not answer /healthz after reading node tokens"

# Pass search patterns on stdin from a here-string so tokens never appear on grep's command line; only exit 1 (not found) passes.
absent_in() {
  local status=0
  grep -aFq -f - -- "$2" <<<"$1" >/dev/null 2>&1 || status=$?
  [ "$status" -eq 1 ]
}

if absent_in "SWMTKN-1-" "$gathered"; then
  pass "no gathered line contains SWMTKN-1-"
else
  fail "no gathered line contains SWMTKN-1-" "found SWMTKN-1- (or grep error) in gathered logs"
fi

join_leak=0
for idx in "${!T[@]}"; do
  if ! absent_in "${T[$idx]}" "$gathered"; then
    join_leak=$((join_leak + 1))
    fail "no gathered line contains captured join token #$idx" "captured join token #$idx appeared in gathered logs"
  fi
done
[ "$join_leak" -ne 0 ] || pass "no gathered line contains any captured join token (${#T[@]} checked)"

node_leak=0
for idx in "${!NODE_TOKENS[@]}"; do
  if ! absent_in "${NODE_TOKENS[$idx]}" "$gathered"; then
    node_leak=$((node_leak + 1))
    fail "no gathered line contains node token #$idx" "node token #$idx appeared in gathered logs"
  fi
done
[ "$node_leak" -ne 0 ] || pass "no gathered line contains any node token (${#NODE_TOKENS[@]} checked)"
unset NODE_TOKENS

# Fifth throwaway fixture must fail docker swarm join with the first captured join token (rotated after api1 joined).
existing_spare=$(complete_listing d ps -aq --no-trunc --filter "name=^/${spare_box}\$") ||
  die "could not list Docker containers for $spare_box"
[ -z "$existing_spare" ] || die "container $spare_box already exists"
spare_vols=$(complete_listing d volume ls -q) || die "could not list Docker volumes for $spare_box"
if grep -Fxq -e "$spare_box-docker" -e "$spare_box-containerd" <<<"$spare_vols"; then
  die "a Docker storage volume for $spare_box already exists"
fi
spare_started=yes
bash "$fixture" start "$spare_box" >/dev/null || die "could not start throwaway fixture $spare_box"
if inside "$spare_box" sh -c 'command -v docker && command -v dockerd' >/dev/null; then
  inside "$spare_box" systemctl start docker </dev/null || die "could not start docker on $spare_box"
else
  bash "$fixture" install-docker "$spare_box" >"$LOG/topology-install-$spare_box.log" 2>&1 ||
    die "could not install Docker on $spare_box"
fi
ip_spare=$(bash "$fixture" ip "$spare_box") || die "cannot find spare's address"
spare_rc=0
printf '%s\n' "${T[0]}" |
  inside "$spare_box" sh -c 'read -r tok && exec docker swarm join --advertise-addr "$1" --token "$tok" "$2:2377"' sh "$ip_spare" "$ip_pg" >"$private/spare-join.out" 2>&1 || spare_rc=$?
if [ "$spare_rc" -ne 0 ] && grep -Fq -- "A valid join token is necessary to join this cluster" "$private/spare-join.out"; then
  pass "fifth throwaway fixture fails docker swarm join with rotated token"
else
  fail "fifth throwaway fixture fails docker swarm join with rotated token" "exit=$spare_rc output=$(cat "$private/spare-join.out")"
fi
unset T
bash "$fixture" rm "$spare_box" >/dev/null || die "could not remove throwaway fixture $spare_box"
spare_started=

# Step 5: run kedgr setup -e for all servers -> every step ok.
"$BIN" setup -e "$ENVN" --binary "$BIN" --no-install-docker \
  --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup-all.json" 2>"$private/setup-all.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup-all.json" >&2; die "full setup -e failed"; }
expect_eq "setup -e covers pg, api1, api2, redis in order" '["pg","api1","api2","redis"]' \
  "$(jq -sc '[.[].server]' "$private/setup-all.json")"
expect_eq "setup -e every server and every step reports ok" true \
  "$(jq -s 'length == 4 and all(.[]; .ok and (.steps | length > 0) and all(.steps[]; .status == "ok"))' "$private/setup-all.json")"

# Step 5b: a node file changed after kedgr-node started (an earlier run stopped before its restart): one restart.
inside "$api1_box" touch /etc/kedgr/node.json </dev/null || die "cannot touch node.json on api1"
for want in "changed restarted kedgr-node" "ok kedgr-node is current"; do
  "$BIN" setup -e "$ENVN" --server api1 --binary "$BIN" --no-install-docker \
    --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup-api1-stale.json" 2>"$private/setup-api1-stale.stderr" ||
    { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup-api1-stale.json" >&2; die "setup --server api1 failed after touching node.json"; }
  expect_eq "setup --server api1 after touching node.json: node step $want" "$want" \
    "$(jq -r '.steps[] | select(.step == "node") | "\(.status) \(.detail)"' "$private/setup-api1-stale.json")"
done

# Step 6: start fakecloudflare on pg, apply managed ingress, then run kedgr deploy (all apps in depends_on order).
(umask 077; openssl rand -hex 32 >"$private/cf-token") || die "cannot generate fakecloudflare token"
inside "$pg_box" sh -c 'cat > /usr/local/bin/fakecloudflare && chmod 755 /usr/local/bin/fakecloudflare' <"$CF_BIN" ||
  die "cannot copy fakecloudflare to pg"
inside "$pg_box" sh -ec 'umask 077; cat > /etc/kedgr/cf-token' <"$private/cf-token" ||
  die "cannot write fakecloudflare token on pg"
inside "$pg_box" systemctl reset-failed fakecloudflare-e2e >/dev/null 2>&1 </dev/null || :
inside "$pg_box" systemd-run --quiet --unit fakecloudflare-e2e -p StandardError=file:/tmp/fakecloudflare.log \
  /usr/local/bin/fakecloudflare -listen 127.0.0.1:0 -account "$cf_account" -token-file /etc/kedgr/cf-token -zones example.com </dev/null ||
  die "cannot start fakecloudflare on pg"
cf_serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
cf_ready() { inside "$pg_box" grep -Eq "$cf_serving" /tmp/fakecloudflare.log </dev/null 2>/dev/null; }
wait_for "fakecloudflare on pg" cf_ready || die "fakecloudflare did not start on pg"
cf_addr=$(inside "$pg_box" sed -En "s/$cf_serving/\1/p" /tmp/fakecloudflare.log </dev/null) || die "cannot read fakecloudflare address"
[ -n "$cf_addr" ] || die "fakecloudflare printed no address"

inside "$pg_box" systemctl stop kedgr </dev/null || die "cannot stop agent for cloudflare_api_url"
inside "$pg_box" cat /etc/kedgr/agent.json </dev/null |
  jq --arg url "http://$cf_addr/client/v4" '.cloudflare_api_url = $url' |
  inside "$pg_box" sh -ec 'umask 077; cat > /etc/kedgr/agent.json.new && chown kedgr:kedgr /etc/kedgr/agent.json.new && mv -f /etc/kedgr/agent.json.new /etc/kedgr/agent.json' ||
  die "cannot update cloudflare_api_url on pg"
inside "$pg_box" systemctl start kedgr </dev/null || die "cannot restart agent with cloudflare_api_url"
wait_for "agent after cloudflare_api_url" curl_local -fsS -o /dev/null "http://$ip_pg:7710/healthz" ||
  die "agent did not answer /healthz after cloudflare_api_url"
cli secret set CF_API_TOKEN <"$private/cf-token" >/dev/null 2>&1 || die "cannot set CF_API_TOKEN"

# The environment gets its own webhook, so an alert about one of its apps would reach the fake webhook.
printf 'http://%s%s\n' "$HOOK_LISTEN" "$env_hook_path" | cli secret set ENV_HOOK >/dev/null 2>&1 || die "cannot set ENV_HOOK"
cat >>"$mdir/kedgr.yml" <<YML
alerts:
  reminder: 0s
  webhook:
    url_secret: ENV_HOOK
YML

cd "$mdir" || die "cannot enter manifest directory"

out=$(cli ingress apply --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/topology-ingress-apply.out"
expect_code "ingress apply succeeds" 0 "$code" "$out"
expect_contains "ingress apply reaches succeeded state" "$out" "state: succeeded"
[ "$code" -eq 0 ] || finish

out=$(cli deploy --version "api=$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/topology-deploy-all.out"
expect_code "kedgr deploy deploys postgres, redis and api" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

ps_json=$(cli ps --json </dev/null) || die "ps --json failed after deploy"
printf '%s\n' "$ps_json" >"$LOG/topology-ps.json"
expect_eq "postgres runs healthy on pg" '["pg"]' \
  "$(jq -c '[.[] | select(.app_key == "postgres") | .roles[].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$ps_json")"
expect_eq "redis runs healthy on redis" '["redis"]' \
  "$(jq -c '[.[] | select(.app_key == "redis") | .roles[].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$ps_json")"
expect_eq "api runs two healthy replicas across api1 and api2" '["api1","api2"]' \
  "$(jq -c '[.[] | select(.app_key == "api") | .roles[].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$ps_json")"
expect_eq "connector runs 2/2 healthy on api1 and api2" '["api1","api2"]' \
  "$(jq -c '[.[] | select(.app_key == "ingress") | .roles[0].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$ps_json")"
expect_eq "connector desired/running count is 2/2" "2/2" \
  "$(jq -r '.[] | select(.app_key == "ingress") | .roles[0] | "\(.running)/\(.desired)"' <<<"$ps_json")"

cf_state=$(inside "$pg_box" curl -fsS "http://$cf_addr/_fake/state" </dev/null) || die "cannot read fakecloudflare state"
api_svc="$PROJECT-$ENVN-api-web"
target_url=$(jq -er --arg host "$api_host" '.configs[.tunnels[0].id].ingress[] | select(.hostname == $host) | .service' <<<"$cf_state") ||
  die "fakecloudflare holds no ingress rule for $api_host"
expect_eq "fakecloudflare routes $api_host to $api_svc" "http://$api_svc:80" "$target_url"
expect_eq "fakecloudflare holds proxied CNAME for $api_host" 1 \
  "$(jq --arg host "$api_host" '[.records["example.com"][] | select(.type == "CNAME" and .name == $host and .proxied == true)] | length' <<<"$cf_state")"

# cluster_alerts_matching STATE TEXT [CHECK]: whether the cluster webhook got an alert of CHECK, server:api1 by default.
cluster_alerts_matching() {
  local want_state=$1 want_text=$2 want_name=${3:-server:api1}
  hook_requests | jq -e --arg path "$cluster_hook_path" --arg st "$want_state" --arg txt "$want_text" --arg name "$want_name" '
    any(.[]; .method == "POST" and .path == $path and
      ((.body | fromjson) | .kind == "check" and .name == $name and .state == $st and (.text | contains($txt))))' >/dev/null
}
# server_node_is NAME STATE: whether kedgr server list shows the kedgr node of the server NAME in STATE.
server_node_is() {
  local servers
  servers=$(cli server list --json </dev/null) || return 1
  jq -e --arg name "$1" --arg state "$2" 'any(.[]; .name == $name and .node == $state)' <<<"$servers" >/dev/null
}

# Step 7: stop only the kedgr node on api1. Its connector keeps running, and the agent cannot read its health.
unchecked_line="role connector: the health of some connector replicas could not be checked"
connectors_confirmed() {
  local status
  status=$(cli ingress status --json </dev/null) || return 1
  jq -e '[.connector[] | [.running, .desired]] == [[2, 2]] and ((.problems // []) == [])' <<<"$status" >/dev/null
}
wait_for "two confirmed connectors" connectors_confirmed ||
  die "ingress status does not confirm both connectors: $(cli ingress status --json </dev/null 2>&1)"
status_before=$(cli ingress status --json </dev/null) || die "ingress status --json failed before stopping the node on api1"
hook_reset || die "cannot reset fake webhook before stopping the node on api1"
inside "$api1_box" systemctl stop kedgr-node.service </dev/null || die "cannot stop the kedgr node on api1"
# Nothing here ends the scenario before the node runs again.
wait_long "unreachable kedgr node on api1" 4 server_node_is api1 unreachable && node_down=yes || node_down=no
status_text=$(cli ingress status </dev/null 2>&1); text_code=$?
status_json=$(cli ingress status --json </dev/null); json_code=$?
api1_connectors=$(complete_listing inside "$api1_box" docker ps -q --filter "label=com.docker.swarm.service.name=$PROJECT-$ENVN-ingress-connector" --filter "status=running")
inside "$api1_box" systemctl start kedgr-node.service </dev/null || die "cannot start the kedgr node on api1"

expect_eq "server list shows api1 as unreachable without its kedgr node" yes "$node_down"
expect_eq "the connector on api1 keeps running without the kedgr node" 1 "$(grep -c . <<<"$api1_connectors")"
expect_code "ingress status succeeds while api1 cannot be read" 0 "$text_code" "$status_text"
expect_contains "ingress status names the role with an unchecked connector" "$status_text" "  - $unchecked_line"
expect_code "ingress status --json succeeds while api1 cannot be read" 0 "$json_code" "$status_json"
expect_eq "ingress status --json counts one confirmed connector and names the role once" "[[[1,2]],[\"$unchecked_line\"]]" \
  "$(jq -c '[[.connector[] | [.running, .desired]], .problems]' <<<"$status_json")"
expect_eq "ingress status keeps the tunnel and the routes" "$(jq -cS '[.tunnel, .cloudflare, .routes]' <<<"$status_before")" \
  "$(jq -cS '[.tunnel, .cloudflare, .routes]' <<<"$status_json")"

wait_long "current kedgr node on api1" 4 server_node_is api1 current || die "the kedgr node on api1 did not come back"
if wait_for "two confirmed connectors after the node is back" connectors_confirmed; then
  pass "ingress status confirms both connectors again and names no problem"
else
  fail "ingress status confirms both connectors again and names no problem" "$(cli ingress status --json </dev/null 2>&1)"
fi
# The interruption can be long enough for the server check to alert. The next steps wait for the same alerts, so these
# must be over before the webhook is reset.
api1_check_ok() {
  local checks
  checks=$(cli checks --cluster --json </dev/null) || return 1
  jq -e 'any(.[]; .name == "server:api1" and .state == "ok")' <<<"$checks" >/dev/null || return 1
  ! cluster_alerts_matching critical "server:api1" || cluster_alerts_matching ok "server:api1 recovered"
}
wait_long "ok server:api1 check" 8 api1_check_ok || die "the server:api1 check did not become ok after the node came back"

# Step 8: stop api1; verify api2's connector and target service still answer and wait for server:api1 critical alert.
hook_reset || die "cannot reset fake webhook before stopping api1"
close_forward "$api1_box" || die "could not close forward for api1"
bash "$fixture" stop "$api1_box" >/dev/null || die "could not stop fakeserver api1"
pass "stopped api1"

# The fakes (fakecloudflare and fakecloudflared) have no HTTP data plane, and building one is not worth it.
# Instead verify the published route and CNAME in fakecloudflare /_fake/state (above), api2's connector readiness,
# and an HTTP 200 to the exact ingress target URL from inside api2's connector network namespace while api1 is stopped.
conn_svc="$PROJECT-$ENVN-ingress-connector"
conn2_id=$(complete_listing inside "$api2_box" docker ps -q --filter "label=com.docker.swarm.service.name=$conn_svc" --filter "status=running") ||
  die "cannot find running connector container on api2"
[ "$(wc -l <<<"$conn2_id")" -eq 1 ] && [ -n "$conn2_id" ] || die "expected one running connector on api2, got: $conn2_id"
if inside "$api2_box" docker exec "$conn2_id" cloudflared tunnel --metrics 127.0.0.1:20241 ready </dev/null; then
  pass "api2 connector stays ready while api1 is stopped"
else
  fail "api2 connector stays ready while api1 is stopped" "cloudflared ready failed on api2"
fi

probe_name="$PROJECT-$ENVN-probe-$nonce"
probe_from_conn2() {
  inside "$api2_box" docker run --rm --name "$probe_name" --net "container:$conn2_id" "$alpine_tag" \
    wget -q -S -O /dev/null "$target_url/" </dev/null 2>&1 | grep >/dev/null "HTTP/1.1 200 OK"
}
if wait_for "target service answering through api2 connector namespace" probe_from_conn2; then
  pass "ingress target $target_url answers HTTP 200 from api2 connector while api1 is stopped"
else
  fail "ingress target $target_url answers HTTP 200 from api2 connector while api1 is stopped" "probe failed"
fi

if wait_long "server:api1 critical webhook alert" 8 cluster_alerts_matching critical "server:api1: server api1 is unreachable"; then
  pass "received server:api1 critical alert in fake webhook"
else
  fail "received server:api1 critical alert in fake webhook" "$(hook_requests)"
fi

# Step 9: start api1 -> recovered alert; drain api2 -> waits for readiness, exit 0; activate api2 -> ok.
bash "$fixture" start "$api1_box" >/dev/null || die "could not start fakeserver api1"
if ! inside "$api1_box" systemctl is-active --quiet docker </dev/null; then
  inside "$api1_box" systemctl start docker </dev/null || die "could not start docker on api1"
fi
open_forward "$api1_box" || die "could not reopen forward for api1"
pass "restarted api1"

if wait_long "server:api1 recovered webhook alert" 6 cluster_alerts_matching ok "server:api1 recovered"; then
  pass "received server:api1 recovered alert in fake webhook"
else
  fail "received server:api1 recovered alert in fake webhook" "$(hook_requests)"
fi

node_ready() { [ "$(inside "$pg_box" docker node inspect --format '{{.Status.State}}' "$1" </dev/null)" = ready ]; }
wait_long "api1 Swarm node ready after restart" 4 node_ready "$node_api1" || die "api1 did not become ready in Swarm"

out=$("$BIN" server drain api2 -e "$ENVN" --manifest-dir "$mdir" --timeout 2m </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/topology-drain-api2.out"
expect_code "kedgr server drain api2 exits 0" 0 "$code" "$out"
expect_contains "drain api2 confirms moved tasks ready elsewhere" "$out" "drained api2; every moved task is ready elsewhere"
api_after_drain=$(cli ps --json </dev/null | jq -c '[.[] | select(.app_key == "api") | .roles[].replicas[] | select(.state == "running")]') ||
  die "ps --json failed after draining api2"
expect_eq "both api replicas run healthy on api1 after draining api2" true \
  "$(jq 'length == 2 and all(.[]; .server == "api1" and .health == "healthy")' <<<"$api_after_drain")"

out=$("$BIN" server activate api2 -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/topology-activate-api2.out"
expect_code "kedgr server activate api2 exits 0" 0 "$code" "$out"
expect_contains "activate api2 confirms activation" "$out" "activated api2"
srv_json=$(cli server list --json </dev/null) || die "server list failed after activating api2"
expect_eq "server list reports api2 active" active \
  "$(jq -r '.[] | select(.name == "api2") | .availability // empty' <<<"$srv_json")"

# Step 10: stop only the kedgr node on redis. The agent cannot read that server, and Redis keeps running on it.
ps_json=$(cli ps --json </dev/null) || die "ps --json failed before stopping the node on redis"
# compose_check_name APP: PROJECT/SERVICE of the one service of the Compose app, as its checks are named.
compose_check_name() {
  jq -er --arg app "$1" '[.[] | select(.app_key == $app and .ref.kind == "compose") | .ref.name + "/" + .roles[].name] | if length == 1 then .[0] else error("want one service") end' <<<"$ps_json"
}
redis_name=$(compose_check_name redis) || die "ps shows no single Redis service"
pg_name=$(compose_check_name postgres) || die "ps shows no single PostgreSQL service"
unread_detail="Compose server inventory unavailable"
# The down and the restart check of a service run and are stored one after the other, so both are read from one listing.
# compose_judged NAME: whether the down check of NAME is ok, and its restart check is there and not unknown for an unread
# server.
compose_judged() {
  local checks
  checks=$(cli checks --json </dev/null) || return 1
  jq -e --arg n "$1" --arg d "$unread_detail" 'any(.[]; .name == "down:" + $n and .state == "ok") and
    any(.[]; .name == "restarts:" + $n and .detail != $d)' <<<"$checks" >/dev/null
}
# redis_unread: both Redis checks are there, and unknown because the server could not be read.
redis_unread() {
  local checks
  checks=$(cli checks --json </dev/null) || return 1
  jq -e --arg n "$redis_name" --arg d "$unread_detail" '[.[] | select(.name == ("down:" + $n, "restarts:" + $n)) | [.state, .detail]] ==
    [["unknown", $d], ["unknown", $d]]' <<<"$checks" >/dev/null
}
# wake_monitor: has the monitor read the inventory at once instead of at its three-minute timer. Count on one fresh read:
# the run of the checks five seconds later can judge the same read again. The events of a container of any Compose project on the agent's server do that. This one names a project of its
# own and no service, so the inventory lists no role for it and it gets no check, and it is gone once it has run.
pg_image=$(complete_listing inside "$pg_box" docker ps --filter "label=com.docker.compose.project=${pg_name%/*}" --format '{{.Image}}') ||
  die "cannot read the PostgreSQL image on pg"
[ -n "$pg_image" ] && [ "$(wc -l <<<"$pg_image")" -eq 1 ] || die "expected one PostgreSQL container on pg, got: $pg_image"
wake_monitor() {
  inside "$pg_box" docker run --rm --pull never --network none --label "com.docker.compose.project=$PROJECT-$ENVN-wake-$nonce"     --entrypoint true "$pg_image" </dev/null >/dev/null
}
# failed_reads: how many inventory reads the agent has logged that could not read redis.
failed_reads() {
  local journal
  journal=$(inside "$pg_box" journalctl -u kedgr.service -o cat --no-pager </dev/null) || return 1
  awk '/server unavailable for apps.*redis/ { n++ } END { print n + 0 }' <<<"$journal"
}
failed_reads_reach() { [ "$(failed_reads)" -ge "$1" ]; }
# fresh_failed_read: wakes the monitor and waits until it has read the inventory again without redis.
fresh_failed_read() {
  local reads
  reads=$(failed_reads) || return 1
  wake_monitor || return 1
  wait_long "a fresh inventory read" 4 failed_reads_reach $((reads + 1))
}
# redis_app_alerts: how many alerts name a check of the Redis app.
redis_app_alerts() {
  local requests
  requests=$(hook_requests) || return 1
  jq --arg path "$env_hook_path" --arg n "$redis_name" '[.[] | select(.method == "POST" and .path == $path) | .body | fromjson | select(.kind == "check" and (.name == "down:" + $n or .name == "restarts:" + $n))] | length' <<<"$requests"
}
wake_monitor || die "cannot cause a container event on pg"
# The checks of an app are not judged for two minutes after its deploy ends.
wait_long "judged Redis checks" 12 compose_judged "$redis_name" || die "the Redis checks were not judged before stopping the node"
wait_long "judged PostgreSQL checks" 12 compose_judged "$pg_name" || die "the PostgreSQL checks were not judged before stopping the node"

hook_reset || die "cannot reset fake webhook before stopping the node on redis"
# A die from here on leaves the node stopped: the cleanup removes the servers.
inside "$redis_box" systemctl stop kedgr-node.service </dev/null || die "cannot stop the kedgr node on redis"
redis_running=$(complete_listing inside "$redis_box" docker ps -q --filter "label=com.docker.compose.project=${redis_name%/*}" --filter "status=running") ||
  die "cannot list the containers on redis"
expect_eq "Redis keeps running without the kedgr node" 1 "$(grep -c . <<<"$redis_running")"
wake_monitor || die "cannot cause a container event on pg"
if wait_long "unknown Redis checks" 4 redis_unread; then
  pass "the Redis down and restart checks are unknown while the server cannot be read"
else
  fail "the Redis down and restart checks are unknown while the server cannot be read" "$(cli checks --json </dev/null)"
fi
unread_since=$SECONDS
if wait_long "server:redis critical webhook alert" 8 cluster_alerts_matching critical "server:redis: server redis is unreachable" server:redis; then
  pass "received server:redis critical alert in fake webhook"
else
  fail "received server:redis critical alert in fake webhook" "$(hook_requests)"
fi
# A shortfall is critical once it has lasted monitor.DownConfirm, two minutes. The alert above has used up a part of them.
confirmation_over() { [ "$SECONDS" -gt $((unread_since + 120)) ]; }
wait_long "end of the two-minute confirmation" 9 confirmation_over || die "the two-minute confirmation did not end"
# One read after the confirmation is enough for the checks to go wrong, but its log line comes before they run on it, and
# nothing shows that they have run while they stay the same. They have by the next early read, five seconds later or more.
fresh_failed_read || die "the agent logged no inventory read after the confirmation"
fresh_failed_read || die "the agent logged no second inventory read after the confirmation"
if redis_unread; then
  pass "the Redis checks stay unknown past the two-minute confirmation"
else
  fail "the Redis checks stay unknown past the two-minute confirmation" "$(cli checks --json </dev/null)"
fi
if compose_judged "$pg_name"; then
  pass "the PostgreSQL checks are judged while the redis server cannot be read"
else
  fail "the PostgreSQL checks are judged while the redis server cannot be read" "$(cli checks --json </dev/null)"
fi
expect_eq "no alert names the Redis app while its server cannot be read" 0 "$(redis_app_alerts)"

inside "$redis_box" systemctl start kedgr-node.service </dev/null || die "cannot start the kedgr node on redis"
wait_long "current kedgr node on redis" 4 server_node_is redis current || die "the kedgr node on redis did not come back"
if wait_long "server:redis recovered webhook alert" 8 cluster_alerts_matching ok "server:redis recovered" server:redis; then
  pass "received server:redis recovered alert in fake webhook"
else
  fail "received server:redis recovered alert in fake webhook" "$(hook_requests)"
fi
wake_monitor || die "cannot cause a container event on pg"
if wait_long "judged Redis checks after the node is back" 4 compose_judged "$redis_name"; then
  pass "the Redis checks are judged again once the server can be read"
else
  fail "the Redis checks are judged again once the server can be read" "$(cli checks --json </dev/null)"
fi
expect_eq "no alert named the Redis app" 0 "$(redis_app_alerts)"

# Step 11: kedgr server drain pg -> refused with "pg is the agent's server".
out=$("$BIN" server drain pg -e "$ENVN" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/topology-drain-pg.out"
expect_code "kedgr server drain pg is refused" 1 "$code" "$out"
expect_contains "drain pg refusal carries exact text" "$out" "pg is the agent's server"

finish
