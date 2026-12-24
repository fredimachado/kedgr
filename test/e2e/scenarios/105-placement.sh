#!/bin/bash
# 105-placement runs one environment across three servers joined in one Swarm: s1 runs the agent (which labels its own
# node kedgr.server=s1), s2 is labelled kedgr.server=db, and s3 is labelled kedgr.server=api and tier=api. A stateful
# Postgres Compose app runs on db, a replicated image app runs on tier=api, and an image app with a named volume runs on
# api (with Kedgr creating the volume labelled through the node). While db is drained, a deploy and a restart of Postgres
# are refused and its container keeps running. Volume backups of both data apps upload to fakes3, and
# restoring Postgres's backup lands on db with the seeded row intact. An agent of another CPU architecture than db's backs
# up and restores that volume through db's own kedgr binary. A Postgres job whose command outlives its timeout on
# db is refused another run until that command ends. An unsatisfiable label placement, a data-moving
# placement change, and kedgr migrate are each refused with their exact diagnostics and leave services, releases and
# volumes unchanged. Managed ingress connector placement is then exercised with fakecloudflare and fakecloudflared:
# every_server with tier=api starts on s3 alone, grows to s2 and s3 once s2 gains tier=api, refuses kedgr scale ingress,
# reports the global count in kedgr ps, and replaces the connector cleanly when switched to a fixed replica count.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="placement"
. "$(dirname "$0")/../two-servers.sh"
# two-servers.sh already isolates HOME; run.sh looks for this line in every scenario that runs setup.
export HOME="$FS_HOME"

# The Postgres and fakecloudflared images are pushed into this run's registry under project-scoped tags; only local tags
# this run created are removed on exit.
pg_repo="$REG/$PROJECT/pg"
pg_tag="$pg_repo:v1"
pg_tagged=
cfd_repo="$REG/$PROJECT/cloudflared"
cfd_tag="$cfd_repo:v1"
cfd_tagged=
cf_account="acct-$nonce"
cfd_owner="$FIXTURE_ID.$nonce"
placement_cleanup() {
  local rc=$?
  [ -z "$pg_tagged" ] || d rmi "$pg_tag" >/dev/null 2>&1 || echo "could not remove the local tag $pg_tag" >&2
  [ -z "$cfd_tagged" ] || d rmi "$cfd_tag" >/dev/null 2>&1 || echo "could not remove the local tag $cfd_tag" >&2
  two_servers_cleanup "$rc"
}
trap placement_cleanup EXIT

existing_pg=$(complete_listing d image ls --filter "reference=$pg_tag" --format '{{.Repository}}:{{.Tag}}') ||
  die "could not list local images for $pg_tag"
[ -z "$existing_pg" ] || die "the local tag $pg_tag already exists"
existing_cfd=$(complete_listing d image ls --filter "reference=$cfd_tag" --format '{{.Repository}}:{{.Tag}}') ||
  die "could not list local images for $cfd_tag"
[ -z "$existing_cfd" ] || die "the local tag $cfd_tag already exists"
d image inspect postgres:17-alpine >/dev/null 2>&1 || die "source image postgres:17-alpine is missing on the daemon"
pg_tagged=yes
d tag postgres:17-alpine "$pg_tag" || die "could not tag $pg_tag"
d push -q "$pg_tag" >/dev/null || die "could not push $pg_tag"

mkdir -p "$private/cfd-stage/usr/local/bin" || die "cannot stage fakecloudflared"
install -m 755 "$CFD_BIN" "$private/cfd-stage/usr/local/bin/cloudflared" || die "cannot install fakecloudflared"
tar -C "$private/cfd-stage" -cf "$private/connector.tar" usr/local/bin/cloudflared || die "cannot tar fakecloudflared"
cfd_tagged=yes
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.ingress=$cfd_owner" "$private/connector.tar" "$cfd_tag" >/dev/null || die "cannot import $cfd_tag"
d push -q "$cfd_tag" >/dev/null || die "could not push $cfd_tag"
cfd_pinned=$(d image inspect "$cfd_tag" | jq -er --arg prefix "$cfd_repo@sha256:" \
  '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die "cannot read digest for $cfd_tag"

s1=$server_a
s2=$server_b
s3="c${scope}-$nonce"
start_server "$s1"
start_server "$s2"
start_server "$s3"
ip1=$(bash "$fixture" ip "$s1") || die "cannot find s1's address"
ip2=$(bash "$fixture" ip "$s2") || die "cannot find s2's address"
ip3=$(bash "$fixture" ip "$s3") || die "cannot find s3's address"

# Form one Swarm: s1 as manager, s2 and s3 as workers. The join token passes through a pipe, never a variable or log.
inside "$s1" docker swarm init --advertise-addr "$ip1" >/dev/null </dev/null || die "cannot init s1's Swarm"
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
wait_for "s2 as a ready Swarm node" node_ready "$node2" || die "s2 did not become a ready node"
wait_for "s3 as a ready Swarm node" node_ready "$node3" || die "s3 did not become a ready node"

# Label the two workers by hand (slice 5 automates this). Leave s1 unlabelled so the agent's LabelOwnNode sets it.
inside "$s1" docker node update --label-add kedgr.server=db "$node2" >/dev/null </dev/null || die "cannot label s2"
inside "$s1" docker node update --label-add kedgr.server=api --label-add tier=api "$node3" >/dev/null </dev/null || die "cannot label s3"

cfg="$private/cli.json"
mdir="$private/manifest"
mkdir -p "$mdir" || die "cannot make the manifest directory"
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }
key_of() { sed -n 's/^key: //p' <<<"$1"; }

# Step 1: manifest with three servers, Compose pg on db, replicated web on tier=api, image cache with volume on api,
# and volume backups for pg and cache to fakes3.
# pg's named volume lives only inside fresh fakeserver s2, so the host daemon's refuse_existing_volume check does not apply.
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
  '    name: ${KEDGR_NETWORK}' >"$mdir/pg.yml"

write_placement_manifest() {
  local web_tier=${1:-api} cache_server=${2:-api} ingress_mode=${3:-}
  cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
servers:
  s1:
    ssh: ops@$s1
    address: $ip1
    agent: true
  db:
    ssh: ops@$s2
    address: $ip2
  api:
    ssh: ops@$s3
    address: $ip3
destinations:
  offsite:
    type: s3
    endpoint: http://$S3_LISTEN
    bucket: $S3_BUCKET
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY
YML
  if [ "$ingress_mode" = every_api ]; then
    cat >>"$mdir/kedgr.yml" <<YML
ingress:
  cloudflare:
    account_id: $cf_account
    api_token_secret: CF_API_TOKEN
    image: $cfd_pinned
    placement:
      every_server: true
      labels:
        tier: api
YML
  elif [ "$ingress_mode" = fixed_1 ]; then
    cat >>"$mdir/kedgr.yml" <<YML
ingress:
  cloudflare:
    account_id: $cf_account
    api_token_secret: CF_API_TOKEN
    image: $cfd_pinned
    replicas: 1
YML
  fi
  cat >>"$mdir/kedgr.yml" <<YML
apps:
  pg:
    kind: compose
    file: pg.yml
    stateful: true
    placement:
      server: db
    env:
      plain:
        POSTGRES_HOST_AUTH_METHOD: trust
  web:
    kind: image
    image: $REG/e2e/web
    placement:
      labels:
        tier: $web_tier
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
      server: $cache_server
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
backups:
  pgdata:
    app: pg
    volume: data
    destination: offsite
  cachedata:
    app: cache
    volume: cachedata
    destination: offsite
jobs:
  outlive:
    app: pg
    timeout: 10s
    command: ["sh", "-c", "[ -e /tmp/outlive.done ] && exit 0; mkfifo /tmp/outlive.fifo && cat /tmp/outlive.fifo && rm /tmp/outlive.fifo && touch /tmp/outlive.done"]
YML
}
write_placement_manifest api api

# Set up the agent on s1 from the manifest's s1 entry so setup writes agent.json server=s1 and LabelOwnNode labels s1.
"$BIN" setup -e "$ENVN" --server s1 --binary "$BIN" --no-install-docker \
  --manifest-dir "$mdir" --config "$cfg" --json </dev/null >"$private/setup.json" 2>"$LOG/placement-setup.stderr" ||
  { jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup.json" >&2; die "setup failed on s1"; }
token=$(jq -er '.token | select(startswith("bty."))' "$private/setup.json") || die "setup returned no token"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg") || die "the config names no token variable"
export "$token_env=$token"
pass "setup on s1 with manifest server s1"

# Install kedgr and a kedgr user on s2 and s3, register both on the stopped agent, and start kedgr-node on each.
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

# Store the fake S3 credentials for backups.
printf 'AKIAE2ETESTACCESS' | cli secret set S3_ACCESS_KEY >/dev/null 2>&1 || die "cannot set S3_ACCESS_KEY"
printf 'e2e-test-secret-key-0123456789' | cli secret set S3_SECRET_KEY >/dev/null 2>&1 || die "cannot set S3_SECRET_KEY"

# Step 2: server list shows s1 labelled kedgr.server=s1 by the agent, plus db and api current.
out=$(cli server list --json </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-servers.json"
expect_code "server list answers" 0 "$code" "$out"
expect_eq "s1 carries kedgr.server=s1" s1 "$(jq -r '.[] | select(.name == "s1") | .labels["kedgr.server"] // empty' <<<"$out" 2>&1)"
expect_eq "db's node is current" current "$(jq -r '.[] | select(.name == "db") | .node // empty' <<<"$out" 2>&1)"
expect_eq "api's node is current" current "$(jq -r '.[] | select(.name == "api") | .node // empty' <<<"$out" 2>&1)"
expect_eq "api carries tier=api" api "$(jq -r '.[] | select(.name == "api") | .labels.tier // empty' <<<"$out" 2>&1)"

cd "$mdir" || die "cannot enter the manifest directory"

# Step 3: deploy pg (Compose on db). Container runs on s2 only, and the committed Compose dir exists on s2.
pg_project="$PROJECT-$ENVN-pg"
out=$(cli deploy pg --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-deploy-pg.out"
expect_code "deploy pg on db" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
s2_pg=$(complete_listing inside "$s2" docker ps --format '{{.Names}}' --filter "label=com.docker.compose.project=$pg_project") || die "cannot list s2 containers"
s1_pg=$(complete_listing inside "$s1" docker ps -a --format '{{.Names}}' --filter "label=com.docker.compose.project=$pg_project") || die "cannot list s1 containers"
if [ -n "$s2_pg" ]; then pass "pg container runs on s2"; else fail "pg container runs on s2" "none found"; fi
expect_eq "no pg container on s1" "" "$s1_pg"
if inside "$s2" test -d "/var/lib/kedgr-node/compose/$pg_project" </dev/null &&
  inside "$s2" test -f "/var/lib/kedgr-node/compose/$pg_project/.kedgr-committed" </dev/null; then
  pass "s2 holds the committed Compose project directory"
else
  fail "s2 holds the committed Compose project directory" "/var/lib/kedgr-node/compose/$pg_project missing or uncommitted"
fi

# Step 4: seed a table and row in pg through exec, and flush with CHECKPOINT so the live volume archive is clean.
out=$(cli exec pg -- psql -U postgres -c 'create table t(x int); insert into t values (42); checkpoint;' </dev/null 2>&1); code=$?
expect_code "seed table t in pg through exec" 0 "$code" "$out"
out=$(cli exec pg -- psql -U postgres -tAc 'select x from t' </dev/null 2>&1); code=$?
expect_code "read row back from pg" 0 "$code" "$out"
if grep -Fxq 42 <<<"$out"; then pass "pg holds row 42"; else fail "pg holds row 42" "$out"; fi

# Step 4b: while db is drained, Docker lets no container join the environment's network there, so a deploy and a restart of
# pg are refused before they touch its container, which keeps running. kedgr server drain refuses a server that holds an
# app's data, so Docker drains it here. Once db is active again the deploy succeeds.
pg_running() { complete_listing inside "$s2" docker ps -q --no-trunc --filter "label=com.docker.compose.project=$pg_project"; }
pg_before=$(pg_running) || die "cannot list s2 containers"
[[ "$pg_before" =~ ^[0-9a-f]{64}$ ]] || die "want one pg container on s2, got '$pg_before'"
inside "$s1" docker node update --availability drain "$node2" >/dev/null </dev/null || die "cannot drain db"
for attempt in "deploy pg --manifest-dir $mdir" "deploy pg --dry-run --manifest-dir $mdir" "restart pg"; do
  # shellcheck disable=SC2086 # the words of the command; the manifest directory has no space.
  out=$(cli $attempt </dev/null 2>&1); code=$?
  what=${attempt% --manifest-dir*}
  expect_code "$what is refused while db is drained" 1 "$code" "$out"
  if grep -Fq "server db is drained, and Docker lets no container join the environment's network there; activate it with kedgr server activate db" <<<"$out"; then
    pass "$what says db is drained"
  else
    fail "$what says db is drained" "$out"
  fi
done
pg_after=$(pg_running) || die "cannot list s2 containers"
expect_eq "pg's container is unchanged and running" "$pg_before" "$pg_after"
inside "$s1" docker node update --availability active "$node2" >/dev/null </dev/null || die "cannot reactivate db"
out=$(cli deploy pg --manifest-dir "$mdir" </dev/null 2>&1); code=$?
expect_code "deploy pg once db is active again" 0 "$code" "$out"

# Step 4c: a job of pg runs as an exec on s2, which Docker cannot stop: past its timeout the command goes on. s1's Docker does
# not know that exec, so only an agent that asks s2 refuses the next run. The command blocks on a FIFO until it is fed, and
# leaves a marker on its way out so the run after it ends at once.
out=$(cli job run outlive </dev/null 2>&1); code=$?
expect_code "the job on db runs into its timeout" 1 "$code" "$out"
expect_contains "the run says it timed out" "$out" "timed out after 10s"
out=$(cli exec pg -- test -p /tmp/outlive.fifo </dev/null 2>&1); code=$?
expect_code "the timed-out job's command still runs on db" 0 "$code" "$out"
out=$(cli job run outlive </dev/null 2>&1); code=$?
expect_code "a run while the command still runs on db is refused" 1 "$code" "$out"
expect_contains "the refusal says the job is running" "$out" "job is already running"
# The write opens the FIFO, which waits for its reader; timeout bounds it if the command is gone.
out=$(cli exec pg -- timeout 30 sh -c 'echo go > /tmp/outlive.fifo' </dev/null 2>&1); code=$?
expect_code "feed the job's command so it ends" 0 "$code" "$out"
# outlive_admitted runs the job once and keeps its answer. It fails, and wait_for retries, only on the CLI's exact refusal of a
# job whose command still runs; any other answer ends the wait, and the first run admitted must succeed.
outlive_admitted() {
  local code
  cli job run outlive </dev/null >"$LOG/placement-job-rerun.out" 2>&1; code=$?
  echo "$code" >"$LOG/placement-job-rerun.code"
  ! { [ "$code" -eq 1 ] && grep -qxF "agent returned HTTP 409: job is already running" "$LOG/placement-job-rerun.out"; }
}
if wait_for "a run after the command ended" outlive_admitted; then
  expect_code "the first run admitted after the command ended succeeds" 0 "$(cat "$LOG/placement-job-rerun.code")" "$(cat "$LOG/placement-job-rerun.out")"
else
  fail "the job is admitted again once its command has ended" "$(cat "$LOG/placement-job-rerun.out")"
fi

# Step 5: deploy web (2 replicas on tier=api). Every running replica runs on api and is healthy.
out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-deploy-web.out"
expect_code "deploy web on tier=api" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
web_replicas=$(cli ps --json </dev/null | jq -c '[.[] | select(.app_key == "web") | .roles[].replicas[] | select(.state == "running")]') || die "ps --json failed for web"
printf '%s\n' "$web_replicas" >"$LOG/placement-web-replicas.json"
expect_eq "web has two running replicas" 2 "$(jq length <<<"$web_replicas")"
expect_eq "every web replica runs on api and is healthy" true "$(jq 'all(.[]; .server == "api" and .health == "healthy")' <<<"$web_replicas")"

# Step 6: deploy cache (image role with volume cachedata pinned to api). Volume on s3 carries Kedgr's scope labels.
cache_vol="${PROJECT}-${ENVN}_cachedata"
out=$(cli deploy cache --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-deploy-cache.out"
expect_code "deploy cache on api" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
vol_labels=$(inside "$s3" docker volume inspect --format '{{index .Labels "kedgr.project"}}/{{index .Labels "kedgr.environment"}}' "$cache_vol" </dev/null 2>&1) ||
  die "cannot inspect $cache_vol on s3: $vol_labels"
expect_eq "cachedata volume on s3 carries kedgr.project and kedgr.environment labels" "$PROJECT/$ENVN" "$vol_labels"
out=$(cli exec cache -- sh -ec "printf '%s' 'v-$nonce' > /data/k" </dev/null 2>&1); code=$?
expect_code "seed data inside cache volume through exec" 0 "$code" "$out"

# Step 7: run both volume backups and confirm both objects exist in fakes3.
out=$(cli backup run pgdata </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-backup-pgdata.out"
expect_code "backup run pgdata succeeds" 0 "$code" "$out"
pg_key=$(key_of "$out")
[ -n "$pg_key" ] || die "backup run pgdata printed no key"
out=$(cli backup run cachedata </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-backup-cachedata.out"
expect_code "backup run cachedata succeeds" 0 "$code" "$out"
cache_key=$(key_of "$out")
[ -n "$cache_key" ] || die "backup run cachedata printed no key"
s3_list=$(s3_objects "$PROJECT/$ENVN/") || die "cannot list fakes3 objects"
expect_eq "pgdata archive exists in fakes3" true "$(jq --arg k "$pg_key" 'any(.[]; .key == $k)' <<<"$s3_list")"
expect_eq "cachedata archive exists in fakes3" true "$(jq --arg k "$cache_key" 'any(.[]; .key == $k)' <<<"$s3_list")"

# Step 8: restore pgdata into a scratch volume on s2 and verify the row 42 from a throwaway read-only mount.
scratch="${PROJECT}-${ENVN}-restored-$nonce"
out=$(cli restore "$pg_key" --into "$scratch" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-restore-pgdata.out"
expect_code "restore pgdata into scratch volume on db" 0 "$code" "$out"
restored_from=$(inside "$s2" docker volume inspect --format '{{index .Labels "kedgr.restored-from"}}' "$scratch" </dev/null 2>&1) ||
  die "restored volume $scratch missing on s2: $restored_from"
expect_eq "restored volume on s2 carries kedgr.restored-from" "$pg_key" "$restored_from"
s1_vols=$(complete_listing inside "$s1" docker volume ls -q) || die "cannot list s1 volumes"
if grep -Fxq -- "$scratch" <<<"$s1_vols"; then fail "restored volume is absent on s1" "found $scratch on s1"; else pass "restored volume is absent on s1"; fi
verify_name="${PROJECT}-${ENVN}-verify-$nonce"
verify_cmd='cp -a /src/. /tmp/pgdata && chmod 700 /tmp/pgdata && rm -f /tmp/pgdata/postmaster.pid && pg_ctl -D /tmp/pgdata -l /tmp/pg.log -o "-k /tmp" -w start >/dev/null && val=$(psql -h /tmp -U postgres -tAc "select x from t") && pg_ctl -D /tmp/pgdata -m fast -w stop >/dev/null && printf "%s\n" "$val"'
got_row=$(inside "$s2" docker run --rm --name "$verify_name" --network none --user postgres -v "$scratch:/src:ro" --entrypoint sh "$pg_tag" -ec "$verify_cmd" </dev/null 2>&1); code=$?
expect_code "verify restored Postgres volume on s2" 0 "$code" "$got_row"
expect_eq "restored Postgres volume holds row 42" 42 "$(printf '%s' "$got_row" | tr -d '\r\n')"

# Step 8b: back up and restore pgdata on db by an agent that takes itself for another CPU architecture. That fixture build's
# volume-archive and volume-extract exit 86, as an agent's binary cannot run on such a server, and it is what the helper image
# on s2 holds. Only s2's own /usr/local/bin/kedgr, mounted over it, can do the work, so a run that succeeds used the mount.
build_other_arch_agent() {
  local build_home
  build_home=$(getent passwd "$(id -u)" | cut -d: -f6) || return 1
  [ -n "$build_home" ] || return 1
  mkdir "$private/other-arch" || return 1
  python3 - "$SRC" "$private/other-arch" "$REPO/test/e2e/tests/scenario-overlays.json" <<'PY' || return 1
import json
from pathlib import Path
import sys

src, dest, catalog = map(Path, sys.argv[1:])
replace = {}
for name, changes in json.loads(catalog.read_text(encoding="utf-8"))["105-placement"].items():
    source = src / name
    text = source.read_text(encoding="utf-8")
    for change in changes:
        assert text.count(change["before"]) == 1, change["before"]
        text = text.replace(change["before"], change["after"], 1)
    target = dest / source.name
    target.write_text(text, encoding="utf-8")
    replace[str(source)] = str(target)
(dest / "overlay.json").write_text(json.dumps({"Replace": replace}), encoding="utf-8")
PY
  (cd "$SRC" && HOME="$build_home" CGO_ENABLED=0 "$GO" build -buildvcs=false -overlay "$private/other-arch/overlay.json" \
    -o "$private/other-arch/kedgr" ./cmd/kedgr)
}
# run_agent_build FILE: replaces s1's kedgr with FILE and restarts the agent on it.
run_agent_build() {
  inside "$s1" systemctl stop kedgr </dev/null || die "cannot stop the agent to replace its binary"
  inside "$s1" sh -ec 'cat > /usr/local/bin/kedgr.e2e; chmod 755 /usr/local/bin/kedgr.e2e; mv -f /usr/local/bin/kedgr.e2e /usr/local/bin/kedgr' <"$1" ||
    die "cannot replace the agent's binary"
  inside "$s1" systemctl start kedgr </dev/null || die "cannot start the agent on the replaced binary"
  wait_for "the agent on the replaced binary" curl_local -fsS -o /dev/null "http://$ip1:7710/healthz" ||
    die "the agent on the replaced binary did not answer /healthz"
}
build_other_arch_agent || die "cannot build the agent of another CPU architecture"
run_agent_build "$private/other-arch/kedgr"
inside "$s1" /usr/local/bin/kedgr volume-archive </dev/null >/dev/null 2>&1; code=$?
expect_eq "the agent's own build cannot archive" 86 "$code"
out=$(cli backup run pgdata </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-backup-other-arch.out"
expect_code "backup run on a server of another architecture" 0 "$code" "$out"
other_key=$(key_of "$out")
[ -n "$other_key" ] || die "the backup by another architecture printed no key"
other_sha=$(sha256sum "$private/other-arch/kedgr") || die "cannot hash the fixture build"
s2_images=$(complete_listing inside "$s2" docker image ls --format '{{.Repository}}:{{.Tag}}') || die "cannot list s2 images"
if grep -Fxq -- "kedgr-helper:${other_sha:0:12}" <<<"$s2_images"; then
  pass "the helper image on db holds the agent's build"
else
  fail "the helper image on db holds the agent's build" "$s2_images"
fi
other_scratch="$scratch-other"
out=$(cli restore "$other_key" --into "$other_scratch" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-restore-other-arch.out"
expect_code "restore on a server of another architecture" 0 "$code" "$out"
got_row=$(inside "$s2" docker run --rm --name "$verify_name" --network none --user postgres -v "$other_scratch:/src:ro" --entrypoint sh "$pg_tag" -ec "$verify_cmd" </dev/null 2>&1); code=$?
expect_code "verify the volume restored on another architecture" 0 "$code" "$got_row"
expect_eq "the volume restored on another architecture holds row 42" 42 "$(printf '%s' "$got_row" | tr -d '\r\n')"
run_agent_build "$BIN"

# Helper: single Swarm service spec version index on s1 (asserts exactly one integer line).
service_version() {
  local svc=$1 out
  out=$(complete_listing inside "$s1" docker service inspect --format '{{.Version.Index}}' "$svc") || die "cannot inspect service $svc"
  [[ $out =~ ^[0-9]+$ ]] || die "expected one numeric version for $svc, got: $out"
  printf '%s' "$out"
}

# Step 9: changing web to tier=nope is refused before any service change or new release.
web_svc="$PROJECT-$ENVN-web-web"
web_ver_before=$(service_version "$web_svc")
web_hist_before=$(cli history web --json </dev/null | jq -c '[.[] | select((.id // 0) > 0) | .id]') || die "cannot read web history before"
write_placement_manifest nope api
out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-refuse-web.out"
expect_code "deploy web with tier=nope is refused" 1 "$code" "$out"
expect_contains "refusal names the unsatisfiable placement" "$out" "app web role web: no ready, active server matches its placement"
web_ver_after=$(service_version "$web_svc")
web_hist_after=$(cli history web --json </dev/null | jq -c '[.[] | select((.id // 0) > 0) | .id]') || die "cannot read web history after"
expect_eq "web service spec version is unchanged" "$web_ver_before" "$web_ver_after"
expect_eq "web release history is unchanged" "$web_hist_before" "$web_hist_after"
write_placement_manifest api api

# Step 10: moving cache from api to db is refused before any change, and db gets no cachedata volume.
cache_svc="$PROJECT-$ENVN-cache-cache"
cache_ver_before=$(service_version "$cache_svc")
write_placement_manifest api db
out=$(cli deploy cache --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-refuse-cache.out"
expect_code "deploy cache moving data from api to db is refused" 1 "$code" "$out"
expect_contains "refusal names the data-move guard" "$out" \
  "app cache keeps its data on server api; moving it to db is not supported. Back up its volumes, remove the app with its volumes, then deploy it on db and restore"
cache_ver_after=$(service_version "$cache_svc")
expect_eq "cache service spec version is unchanged" "$cache_ver_before" "$cache_ver_after"
s2_vols=$(complete_listing inside "$s2" docker volume ls -q) || die "cannot list s2 volumes"
if grep -Fxq -- "$cache_vol" <<<"$s2_vols"; then
  fail "no cachedata volume created on s2" "found $cache_vol on s2"
else
  pass "no cachedata volume created on s2"
fi
write_placement_manifest api api

# Step 11: kedgr migrate is refused on a cluster of several servers and leaves replicas and services unchanged.
ps_snapshot() {
  cli ps --json </dev/null | jq -cS '[.[] | {app: .app_key, roles: [.roles[]? | {role: .name, replicas: [.replicas[] | {id: .container_id, server: .server, state: .state}]}]}]'
}
ps_before=$(ps_snapshot) || die "cannot read ps before migrate"
svcs_before=$(complete_listing inside "$s1" docker service ls --format '{{.ID}} {{.Name}}' | sort) || die "cannot list services before migrate"
out=$(cli migrate --host "ops@$s2" --listen "$ip2:7710" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-refuse-migrate.out"
expect_code "kedgr migrate on a multi-server cluster is refused" 1 "$code" "$out"
expect_contains "migrate refusal names the one-server limit" "$out" "kedgr migrate moves an environment whose cluster has one server"
ps_after=$(ps_snapshot) || die "cannot read ps after migrate"
svcs_after=$(complete_listing inside "$s1" docker service ls --format '{{.ID}} {{.Name}}' | sort) || die "cannot list services after migrate"
expect_eq "replicas are unchanged after refused migrate" "$ps_before" "$ps_after"
expect_eq "services are unchanged after refused migrate" "$svcs_before" "$svcs_after"

# Step 12: start fakecloudflare on s1, point the agent at it, and apply managed ingress with every_server + tier=api.
# Only s3 (api) has tier=api right now, so one global connector task runs on api.
(umask 077; openssl rand -hex 32 >"$private/cf-token") || die "cannot generate fakecloudflare token"
inside "$s1" sh -c 'cat > /usr/local/bin/fakecloudflare && chmod 755 /usr/local/bin/fakecloudflare' <"$CF_BIN" ||
  die "cannot copy fakecloudflare to s1"
inside "$s1" sh -ec 'umask 077; cat > /etc/kedgr/cf-token' <"$private/cf-token" ||
  die "cannot write fakecloudflare token on s1"
inside "$s1" systemctl reset-failed fakecloudflare-e2e >/dev/null 2>&1 </dev/null || :
inside "$s1" systemd-run --quiet --unit fakecloudflare-e2e -p StandardError=file:/tmp/fakecloudflare.log \
  /usr/local/bin/fakecloudflare -listen 127.0.0.1:0 -account "$cf_account" -token-file /etc/kedgr/cf-token -zones example.com </dev/null ||
  die "cannot start fakecloudflare on s1"
cf_serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
cf_ready() { inside "$s1" grep -Eq "$cf_serving" /tmp/fakecloudflare.log </dev/null 2>/dev/null; }
wait_for "fakecloudflare on s1" cf_ready || die "fakecloudflare did not start on s1"
cf_addr=$(inside "$s1" sed -En "s/$cf_serving/\1/p" /tmp/fakecloudflare.log </dev/null) || die "cannot read fakecloudflare address"
[ -n "$cf_addr" ] || die "fakecloudflare printed no address"

inside "$s1" systemctl stop kedgr </dev/null || die "cannot stop agent to configure cloudflare_api_url"
inside "$s1" cat /etc/kedgr/agent.json </dev/null |
  jq --arg url "http://$cf_addr/client/v4" '.cloudflare_api_url = $url' |
  inside "$s1" sh -ec 'umask 077; cat > /etc/kedgr/agent.json.new && chown kedgr:kedgr /etc/kedgr/agent.json.new && mv -f /etc/kedgr/agent.json.new /etc/kedgr/agent.json' ||
  die "cannot update cloudflare_api_url on s1"
inside "$s1" systemctl start kedgr </dev/null || die "cannot restart agent with cloudflare_api_url"
wait_for "agent after cloudflare_api_url" curl_local -fsS -o /dev/null "http://$ip1:7710/healthz" ||
  die "agent did not answer /healthz after cloudflare_api_url"
cli secret set CF_API_TOKEN <"$private/cf-token" >/dev/null 2>&1 || die "cannot set CF_API_TOKEN"

conn_svc="$PROJECT-$ENVN-ingress-connector"
write_placement_manifest api api every_api
out=$(cli ingress apply --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-ingress-every-1.out"
expect_code "ingress apply with every_server + tier=api succeeds" 0 "$code" "$out"
expect_contains "ingress apply reaches succeeded state" "$out" "state: succeeded"
[ "$code" -eq 0 ] || finish

conn_spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$conn_svc") ||
  die "cannot inspect connector service $conn_svc"
expect_eq "every_server connector uses Swarm global mode" true \
  "$(jq -r '(.Mode.Global != null) and (.Mode.Replicated == null)' <<<"$conn_spec")"
conn_ps_json=$(cli ps --json </dev/null) || die "ps --json failed after first ingress apply"
printf '%s\n' "$conn_ps_json" >"$LOG/placement-ingress-ps-1.json"
expect_eq "ps --json reports 1/1 for global connector on s3" "1/1" \
  "$(jq -r '.[] | select(.app_key == "ingress") | .roles[0] | "\(.running)/\(.desired)"' <<<"$conn_ps_json")"
expect_eq "single global connector task runs healthy on api (s3)" '["api"]' \
  "$(jq -c '[.[] | select(.app_key == "ingress") | .roles[0].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$conn_ps_json")"
conn_ps_text=$(cli ps </dev/null) || die "ps text failed after first ingress apply"
expect_eq "kedgr ps shows 1/1 for ingress connector" "1/1" "$(awk '$1 == "ingress" { print $5 }' <<<"$conn_ps_text")"

# Step 13: add tier=api to s2 (db) by hand, re-apply, and confirm the global connector runs on db and api (2/2).
inside "$s1" docker node update --label-add tier=api "$node2" >/dev/null </dev/null || die "cannot add tier=api to s2"
out=$(cli ingress apply --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-ingress-every-2.out"
expect_code "re-apply ingress after labelling s2 succeeds" 0 "$code" "$out"
expect_contains "re-apply reaches succeeded state" "$out" "state: succeeded"

connector_on_two_nodes() {
  local js
  js=$(cli ps --json </dev/null) || return 1
  jq -e '.[] | select(.app_key == "ingress") | .roles[0] |
    .running == 2 and .desired == 2 and
    ([.replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort == ["api", "db"])' <<<"$js" >/dev/null
}
wait_for "global connector running healthy on db and api" connector_on_two_nodes ||
  die "global connector did not converge to db and api"
conn_ps_json=$(cli ps --json </dev/null) || die "ps --json failed after labelling s2"
printf '%s\n' "$conn_ps_json" >"$LOG/placement-ingress-ps-2.json"
expect_eq "ps --json reports 2/2 for global connector on db and api" "2/2" \
  "$(jq -r '.[] | select(.app_key == "ingress") | .roles[0] | "\(.running)/\(.desired)"' <<<"$conn_ps_json")"
expect_eq "global connector tasks run healthy on api and db" '["api","db"]' \
  "$(jq -c '[.[] | select(.app_key == "ingress") | .roles[0].replicas[] | select(.state == "running" and .health == "healthy") | .server] | sort' <<<"$conn_ps_json")"
conn_ps_text=$(cli ps </dev/null) || die "ps text failed with two global connectors"
expect_eq "kedgr ps shows 2/2 for global ingress connector" "2/2" "$(awk '$1 == "ingress" { print $5 }' <<<"$conn_ps_text")"

# Step 14: kedgr scale ingress is refused on an every_server connector and leaves its spec version unchanged.
conn_ver_before=$(service_version "$conn_svc")
out=$(cli scale ingress --replicas 2 </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-scale-ingress.out"
expect_code "kedgr scale ingress on every_server connector is refused" 1 "$code" "$out"
expect_contains "scale ingress refusal carries exact diagnostic" "$out" \
  "the connector runs on every matching server; change its placement instead"
conn_ver_after=$(service_version "$conn_svc")
expect_eq "connector service spec version is unchanged after refused scale" "$conn_ver_before" "$conn_ver_after"

# Step 15: switch to a fixed replica count; dry-run reports the replacement text, apply replaces the service, and
# the connector ends up replicated (1/1) and running.
replace_text='connector replaced: switching between every_server and a fixed replica count restarts it, so the tunnel is briefly down'
write_placement_manifest api api fixed_1
out=$(cli ingress apply --dry-run --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-ingress-replace-dryrun.out"
expect_code "ingress apply --dry-run for mode switch succeeds" 0 "$code" "$out"
expect_contains "mode-switch plan reports replacement downtime text" "$out" "$replace_text"

conn_id_before=$(complete_listing inside "$s1" docker service inspect --format '{{.ID}}' "$conn_svc") ||
  die "cannot inspect connector service ID before replacement"
[ "$(wc -l <<<"$conn_id_before")" -eq 1 ] && [ -n "$conn_id_before" ] ||
  die "expected one connector service ID before replacement, got: $conn_id_before"

out=$(cli ingress apply --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/placement-ingress-replace.out"
expect_code "ingress apply replacing global connector with replicated succeeds" 0 "$code" "$out"
expect_contains "mode-switch apply reaches succeeded state" "$out" "state: succeeded"

conn_id_after=$(complete_listing inside "$s1" docker service inspect --format '{{.ID}}' "$conn_svc") ||
  die "cannot inspect connector service ID after replacement"
[ "$(wc -l <<<"$conn_id_after")" -eq 1 ] && [ -n "$conn_id_after" ] ||
  die "expected one connector service ID after replacement, got: $conn_id_after"
if [ "$conn_id_after" != "$conn_id_before" ]; then
  pass "mode switch replaced the connector service ($conn_id_before -> $conn_id_after)"
else
  fail "mode switch replaced the connector service" "service ID stayed $conn_id_before"
fi

conn_spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$conn_svc") ||
  die "cannot inspect connector service spec after replacement"
expect_eq "replaced connector uses Swarm replicated mode with 1 replica" true \
  "$(jq -r '(.Mode.Global == null) and (.Mode.Replicated.Replicas == 1)' <<<"$conn_spec")"
conn_ps_json=$(cli ps --json </dev/null) || die "ps --json failed after replacement"
printf '%s\n' "$conn_ps_json" >"$LOG/placement-ingress-ps-replicated.json"
expect_eq "ps --json reports 1/1 for replicated connector" "1/1" \
  "$(jq -r '.[] | select(.app_key == "ingress") | .roles[0] | "\(.running)/\(.desired)"' <<<"$conn_ps_json")"
expect_eq "replicated connector runs 1 healthy replica" 1 \
  "$(jq '[.[] | select(.app_key == "ingress") | .roles[0].replicas[] | select(.state == "running" and .health == "healthy")] | length' <<<"$conn_ps_json")"
conn_ps_text=$(cli ps </dev/null) || die "ps text failed after replacement"
expect_eq "kedgr ps shows 1/1 for replicated ingress connector" "1/1" "$(awk '$1 == "ingress" { print $5 }' <<<"$conn_ps_text")"

finish
